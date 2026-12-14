---
title: "CTF Misc - SmartScreen 信誉洗白"
categories: ["misc"]
topics: ["SmartScreen 应用信誉", "MOTW 与 Zone.Identifier", "代码签名证书信誉", "哈希信誉曲线", "签名时间线对账"]
signals: ["同一证书短期内签名大量 PE 且元数据互相矛盾", "已签名文件仍带 Zone.Identifier 且 HostUrl 指向新域名", "PE 编译时间早于证书生效时间", "证书主体为空壳公司且缺少 RFC3161 时间戳", "文件哈希首次出现时间远晚于签名时间", "SmartScreen 策略被置为关闭", "下载源为直链且无 referrer、文件名为随机串", "同证书先有高下载量干净文件随后集中出现举报"]
load_when: "需要判断一个签名样本是否在洗白信誉、分析 SmartScreen 拦截与放行差异，或在 CTF 中还原证书与哈希的信誉时间线时加载本文。"
---

# CTF Misc - SmartScreen 信誉洗白

> **适用版本**：Windows 10 1809–11 25H2；SmartScreen 组件随 Edge 与 Defender 平台滚动更新
> **最后更新**：2026-12-14
> **覆盖**：SmartScreen 的判定输入、证书与哈希两条信誉账户、MOTW 触发条件、养号时间线与取证对账
> **参考**：Microsoft Learn 的 SmartScreen 与 SignTool 文档、CA/Browser Forum 代码签名基线要求、MITRE ATT&CK
> **边界**：`knowledge/misc-windows-motw.md` 讲 MOTW 的诞生、ADS 结构与容器传播，本文讲信誉如何被积累与洗白、以及证书/哈希时间线怎么对账；MOTW 只作为触发条件引用。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

SmartScreen 的题面通常给一组签名样本与下载记录，要求解释「为什么同一证书有的被拦、有的放行」。判读顺序是：先确认 MOTW 是否存在，再看证书信誉，最后看文件哈希与来源。

| 可观察信号 | 落地对象 | 判读 |
|---|---|---|
| 文件带 `Zone.Identifier` 且 `ZoneId=3` | 备用数据流 | 有 MOTW 才会走应用信誉检查，没有则本地直接运行 |
| `HostUrl=` 指向注册不足 30 天的域名 | `Zone.Identifier` 的 `HostUrl` 字段 | 新域名没有历史信誉，是洗白的常见起点 |
| 同一证书指纹在 30 天内签名几十个 PE | 证书 `Thumbprint` | 正常软件发布节奏通常个位数到十几个，数量异常 |
| 这些 PE 的 `CompanyName`、`ProductName` 各不相同 | `VS_VERSIONINFO` | 一个主体签多个「产品」，是批量养号的典型 |
| PE 的 `TimeDateStamp` 早于证书 `NotBefore` | COFF 头与证书有效期 | 编译发生在证书签发之前，说明签名是后补的 |
| 缺少 RFC3161 时间戳，或时间戳时间早于签名时间 | 签名块的 countersignature | 时间线无法自洽，常见于手工重签 |
| 文件哈希首次出现时间远晚于签名时间 | 样本库/情报平台的 first-seen | 签名后长期未流通，突然出现，符合「养好再用」 |
| `EnableSmartScreen=0` 或 `SmartScreenEnabled=Off` | 策略与用户配置 | 这是绕过而非洗白，但常与洗白样本一起出现 |
| 下载请求无 referrer、URL 为随机路径 | Web 日志/CDN 日志 | 自动化分发，缺少正常软件站点的跳转链 |
| 同证书先有若干高下载量的干净文件，随后出现举报 | 证书维度的哈希时间序列 | 干净文件是「养」出来的信誉载体 |

两条经验：

1. **签名不等于可信**。SmartScreen 看的是「这个证书/这个哈希有没有历史」，新证书和陌生哈希一样会被拦。
2. **MOTW 是总开关**。没有 MOTW 的文件通常不触发应用信誉检查，所以「绕过」和「洗白」是两条完全不同的路：前者去掉触发条件，后者把信誉做高。

## 核心知识点

### SmartScreen 的判定输入：哈希、证书、来源、流行度

应用信誉（Application Reputation）在文件执行或下载时给出三档结论：放行、警告、阻止。输入不是单一字段，而是几类信号的组合：

| 输入 | 来源 | 作用 |
|---|---|---|
| 文件哈希 | 文件本身 | 精确匹配已知样本与历史流行度 |
| 签名证书 | Authenticode 签名块 | 主体、签发者、证书年龄、该证书的历史签名量 |
| 下载来源 | `Zone.Identifier` 的 `HostUrl`、`ReferrerUrl` | 站点信誉、是否为已知分发渠道 |
| 流行度 | 遥测聚合 | 有多少台机器见过、首次见到的时间 |
| 文件名与路径 | 下载上下文 | 辅助特征，权重低但会参与聚类 |

判定发生在**有 MOTW 的前提下**。从浏览器下载、从邮件附件保存、从 ISO 挂载的镜像里取出的文件都会带 MOTW；用 U 盘拷贝、本地编译、压缩包内直接运行通常不带。这也解释了为什么「同一种样本，浏览器下载被拦，解压后运行却不拦」——不是样本变了，是触发条件变了。

策略层可以整体关掉这套检查：`HKLM\SOFTWARE\Policies\Microsoft\Windows\System` 下的 `EnableSmartScreen`（0 关闭、1 警告、2 阻止）与 `ShellSmartScreenLevel`；用户级还有 Explorer 的 `SmartScreenEnabled`。企业环境里这些键经常被下发，Triage 时先看策略，否则会把「策略关闭」误判成「信誉够高」。

### 两个独立信誉账户：文件哈希与签名证书

SmartScreen 维护两个相关联但不相等的信誉账户：

- **哈希账户**：以文件内容为单位。改一个字节、重编译一次，哈希就换了，旧信誉不继承。
- **证书账户**：以签名证书为单位。同一证书签的所有文件共享一部分「主体可信度」，但每个文件仍有自己的哈希信誉。

这带来两个直接后果：

1. 换壳、重编译、改资源都会让哈希账户归零，但证书账户还在，所以「换个马甲继续签」比「重新买证书」划算。这是洗白的动机。
2. 证书账户的信誉不是线性的。一个证书签了成千上万个文件，其中少量被举报，整体信誉会下降；反之，大量干净文件被下载会抬高主体可信度。攻击者的策略就是先用干净文件把曲线抬起来，再签恶意文件。

证书本身还有几个硬属性参与判定：主体名称、签发 CA、证书年龄、密钥用途、是否有 RFC3161 时间戳、证书链是否完整。自签证书在默认信任策略下不通过，EV 与 OV 的差别在 2018–2019 年之后被大幅削弱——新证书（包括 EV）同样需要积累声誉，具体以 Microsoft Learn 的 SmartScreen 声誉页面为准。

### MOTW：触发条件与容器收窄

MOTW 落地为 NTFS 备用数据流 `Zone.Identifier`，内容形如：

```ini
[ZoneTransfer]
ZoneId=3
HostUrl=https://example.invalid/setup.exe
ReferrerUrl=https://example.invalid/download
```

`ZoneId` 的常见取值：0 本地、1 内网、2 受信任站点、3 Internet、4 受限站点。浏览器与邮件客户端在保存文件时写入，Attachment Manager 也会写。

容器行为在 2022 年之后收窄：Windows 11 22H2（2022-11）起，挂载 ISO/IMG/VHD 后从镜像里取出的文件也会被打上 MOTW，旧的「容器即免 MOTW」结论失效。这个变化直接影响投递链：以前「ISO 里放 exe」可以绕过浏览器拦截，现在不行了，攻击者转向「云盘直链 + 诱导用户解除锁定」或「无文件执行」。

解除 MOTW 的方式（右键属性「解除锁定」、`Unblock-File`、直接删 ADS）在取证上都会留下痕迹：ADS 消失但文件创建时间与下载记录仍在，或者 `Unblock-File` 触发的 PowerShell 操作日志。CTF 里常考的就是「MOTW 被谁、在什么时候去掉」。

### 洗白时间线：养号、分发、换签

一条完整的信誉洗白链通常分四段：

| 阶段 | 动作 | 留下的证据 |
|---|---|---|
| 养号 | 用同一证书签大量无害工具，投放到下载站、论坛、网盘 | 证书指纹 → 大量 PE；下载量集中在短时间 |
| 提信誉 | 让干净文件被真实用户下载、安装、运行 | 遥测流行度上升；哈希 first-seen 早、举报少 |
| 换签 | 用同一证书签恶意载荷，或换一个同主体新证书 | 同证书下出现元数据风格突变的样本 |
| 复用 | 恶意样本走同一分发链，或换域名但保留证书 | `HostUrl` 变化、证书不变 |

时间线对账的关键是三个时间：**编译时间**（PE `TimeDateStamp`）、**签名时间**（Authenticode 签名与 RFC3161 时间戳）、**首次出现时间**（样本库/下载日志）。正常软件三者接近；洗白样本常见「编译早、签名晚、首次出现更晚」，或者「签名时间被回填到证书有效期内」。

还要注意证书有效期与时间戳的关系：没有 RFC3161 时间戳的签名，在证书过期后验签会失败（`NotTimeValid`）；有可信时间戳的签名，即使证书过期仍可验证「签名当时有效」。因此「补时间戳」本身就是一种伪装动作，检测时看时间戳服务的域名与时间是否合理。

### 检测面：证书签发量、哈希曲线、签名时间线

三个可量化的检测维度：

1. **证书维度**：同一指纹的签名文件数、时间跨度、主体名称与文件元数据的一致性、签发 CA 的异常集中。
2. **哈希维度**：first-seen、下载量、举报量的时间序列；短时间内「低举报 + 高下载」然后突变的曲线。
3. **时间线维度**：编译时间、签名时间、时间戳时间、首次出现时间的四元组是否自洽。

工程上可以做一个简单评分：证书 30 天内签名数 > 20 记 2 分；元数据公司名与证书主体不一致记 2 分；无时间戳记 1 分；`HostUrl` 域名年龄 < 30 天记 2 分；编译早于证书生效记 2 分。总分 ≥ 6 进入人工复核。阈值必须用本地语料校准，这里给的只是量级。

### 时效性：当前版本窗口与失效分层

| 状态 | 判断 | 时间/版本锚点 |
|---|---|---|
| 仍然成立 | 有 MOTW 才触发应用信誉检查，无 MOTW 的本地文件通常直接运行 | 2023–2026，Win10/11 行为一致 |
| 仍然成立 | 哈希账户按文件内容计算，重编译即归零 | 2023–2026，机制未变 |
| 条件可用 | 证书养号：同证书大量干净签名可抬高主体可信度，但受举报量反制 | 2024–2026，遥测聚合更敏感 |
| 条件可用 | EV 证书加速信誉：新证书同样要积累，加速效果有限 | 2018–2019 后逐步取消即时信誉 |
| 窗口收窄 | ISO/IMG/VHD 容器免 MOTW：Win11 22H2 起容器内文件也打 MOTW | 2022-11 起 |
| 窗口收窄 | 短周期证书（约 3 天）让「养证书」窗口变短，信誉转向签名身份 | 2024 年起 Azure Trusted Signing 类服务 |
| 窗口收窄 | 代码签名私钥必须存于硬件模块，批量签名成本上升 | 2023-06-01 起 CA/B Forum 基线要求 |
| 已失效 | 「EV 证书即免 SmartScreen 提示」的旧结论 | 2018–2019 年后不成立 |
| 已失效 | 「ISO 里放 exe 可绕过下载拦截」 | 2022-11 后失效 |
| 仅历史题 | 「首次下载即放行」的旧信誉模型 | 2015 年前后 |

结论：2026 年做信誉洗白，成本主要在证书与时间，而不是技术；检测的性价比最高点是「证书维度的签名量与元数据一致性」。

## 攻击链与解题流程

### Step 1：证书与签名基线

**目的**：拿到每个样本的签名主体、指纹、有效期与验签结果，建立证书维度的分组。

**命令**：

```powershell
Get-ChildItem .\samples\*.exe | ForEach-Object {
  $s = Get-AuthenticodeSignature $_.FullName
  [pscustomobject]@{
    Name      = $_.Name
    Status    = $s.Status
    Subject   = $s.SignerCertificate.Subject
    Thumb     = $s.SignerCertificate.Thumbprint
    NotBefore = $s.SignerCertificate.NotBefore
    NotAfter  = $s.SignerCertificate.NotAfter
  }
} | Format-Table -AutoSize
```

**判读**：按 `Thumb` 分组后看每组文件数；`Status` 为 `HashMismatch` 说明签名后被改过。

**失败分支**：`Status=NotSigned` 是未签名，不是验签失败；`Status=HashMismatch` 表示文件内容与签名不符，可能被 patch 过；`Status=UnknownError` 多为根证书缺失，导入对应根证书后复验；`Get-AuthenticodeSignature` 对目录抛 `Cannot find path`，先过滤文件。

### Step 2：哈希与四元时间线

**目的**：把编译、签名、时间戳、首次出现四个时间摆到一起，找不自洽。

**命令**：

```powershell
$f = '.\samples\a.exe'
$h = Get-FileHash $f -Algorithm SHA256
$pe = [IO.File]::ReadAllBytes($f)
$off = [BitConverter]::ToUInt32($pe, 0x3C)
$ts  = [BitConverter]::ToUInt32($pe, $off + 8)
[pscustomobject]@{
  Sha256 = $h.Hash
  CompileUTC = [DateTimeOffset]::FromUnixTimeSeconds($ts).UtcDateTime
  SignedUTC  = (Get-AuthenticodeSignature $f).TimeStamperCertificate.NotBefore
}
```

**判读**：`CompileUTC` 晚于 `SignedUTC` 属于正常；早于证书 `NotBefore` 则说明编译时证书还不存在，签名是后补的。

**失败分支**：`TimeDateStamp=0` 说明链接器用了 `/Brepro` 或手工清零，不能当编译时间；`FromUnixTimeSeconds` 对超过 2038 的值抛 `ArgumentOutOfRangeException`，改用 `FromUnixTimeSeconds` 的 64 位重载或 `AddSeconds`；时间戳证书为空表示没有 RFC3161 时间戳。

### Step 3：MOTW 与来源核对

**目的**：确认文件是否带 MOTW、来源域名与 referrer 是否可信。

**命令**：

```powershell
Get-Item .\samples\a.exe -Stream Zone.Identifier -ErrorAction SilentlyContinue |
  Select-Object -ExpandProperty Stream
Get-Content .\samples\a.exe -Stream Zone.Identifier -ErrorAction SilentlyContinue
cmd /c dir /r .\samples\a.exe
```

**判读**：`ZoneId=3` 且 `HostUrl` 是新域名，说明走的是「下载即触发」路径；没有流则本地执行不触发检查。

**失败分支**：`Get-Item : Stream Zone.Identifier was not found` 表示无 MOTW，属正常情况；FAT32/exFAT 不支持 ADS，拷贝到 U 盘再拷回会丢失流；`dir /r` 在非 NTFS 上只显示文件名。

### Step 4：信誉曲线建模

**目的**：用本地样本集还原「证书 → 文件 → 时间」的分布，找出异常突变的证书。

**命令**：

```powershell
Get-ChildItem .\samples\*.exe | ForEach-Object {
  $s = Get-AuthenticodeSignature $_.FullName
  [pscustomobject]@{
    Thumb = $s.SignerCertificate.Thumbprint
    Date  = (Get-Item $_.FullName).LastWriteTime.Date
    Hash  = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,16)
  }
} | Group-Object Thumb | ForEach-Object {
  [pscustomobject]@{
    Thumb = $_.Name
    Count = $_.Count
    Days  = ($_.Group.Date | Sort-Object -Unique).Count
    First = ($_.Group.Date | Measure-Object -Minimum).Minimum
  }
} | Sort-Object Count -Descending
```

**判读**：`Count` 大而 `Days` 小，说明短时间批量签名；`First` 与证书 `NotBefore` 接近，说明证书一签发就开始量产。

**失败分支**：`Group-Object` 对空指纹会把所有未签名样本归到一组，先过滤 `Status -ne 'NotSigned'`；`LastWriteTime` 会被拷贝重置，优先用 PE 编译时间与签名时间；样本量小于 10 时统计无意义。

### Step 5：隔离环境复现判定

**目的**：验证「同一文件在有/无 MOTW、不同策略下」的 SmartScreen 行为差异。

**命令**：

```powershell
# 在隔离虚拟机中，先确认策略未关闭
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -ErrorAction SilentlyContinue |
  Select-Object EnableSmartScreen, ShellSmartScreenLevel
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue |
  Select-Object SmartScreenEnabled
```

**判读**：策略为 0 时任何样本都不会被拦，此时的「免杀成功」没有意义；策略为 1/2 且 MOTW 存在时，观察是否弹出「Windows 已保护你的电脑」。

**失败分支**：企业镜像策略被下发为 0，需在干净 VM 上重测；无外网时 SmartScreen 查询失败，行为可能退化为「未知即拦」或「超时放行」，以实测为准；`Invoke-WebRequest` 走代理报 `407 Proxy Authentication Required`，需在直连环境复测。

## 常见变体与绕过

1. **纯哈希养号**：同一文件多渠道投放刷下载量；检测差异是哈希单一、下载来源分散，证书维度无变化。
2. **证书养号**：同证书签大量干净工具；检测差异是证书维度文件数暴增，元数据风格一致。
3. **换签复用**：干净文件养信誉，恶意文件用同主体新证书；检测差异是主体相同、指纹不同，签发时间接近。
4. **借用合法签名**：把恶意代码做成 signed loader 的旁加载 DLL；检测差异是签名有效但加载链异常。
5. **MOTW 剥离**：删 ADS 或让用户「解除锁定」；检测差异是 ADS 缺失但下载记录存在。
6. **容器投递**：ISO/IMG/VHD 内放载荷；检测差异是 Win11 22H2 后容器内文件也带 MOTW，旧结论失效。
7. **云投递/无文件**：载荷不落盘，直接内存执行；检测差异是没有文件哈希，只剩网络与进程行为。
8. **白加黑**：合法签名程序加载未签名恶意 DLL；检测差异是签名程序本身干净，DLL 无签名且路径异常。
9. **重编译改哈希**：改资源或加壳让哈希归零，再重新签名；检测差异是证书不变、哈希全变，签名时间集中。
10. **时间戳回填**：给旧样本补 RFC3161 时间戳，制造「签名当时有效」；检测差异是时间戳时间与编译时间矛盾。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `Get-AuthenticodeSignature` | 读签名状态、主体、指纹、时间戳 | 最常用的第一手来源 |
| `signtool verify /pa /all` | 严格验签，含链与时间戳 | 需 Windows SDK |
| `signtool sign /fd sha256 /tr ... /td sha256` | 生成带 RFC3161 时间戳的签名 | 仅用于授权测试 |
| `osslsigncode` | 跨平台签名/验签 | 适合 Linux 侧分析 |
| `AzureSignTool` / Trusted Signing | 云端短周期证书签名 | 信誉绑定到身份 |
| `Set-AuthenticodeSignature` | 本地签名（测试用） | 自签链默认不受信 |
| `Get-FileHash` | 计算 SHA256/MD5 | 与情报平台比对时注意算法一致 |
| `certutil -dump` | 解析证书与签名块 | 也可 `-verify` 验链 |
| `Get-Item -Stream` | 读 `Zone.Identifier` | 需要 NTFS |
| `dir /r` | 列出 ADS | 快速看是否带 MOTW |
| `dumpbin /headers` | 读 PE 时间戳与节表 | VS 环境自带 |
| pefile | 批量读 PE 元数据 | 适合脚本化 |
| sigcheck | 批量验签与版本信息 | Sysinternals |
| Process Monitor | 观察 SmartScreen 查询与文件访问 | 需管理员 |
| Wireshark / Fiddler | 抓 `smartscreen.microsoft.com` 查询 | 判断是否真的发起了信誉查询 |

只读脚本：按证书指纹聚合样本，输出签名量、时间跨度、元数据一致性与 MOTW 状态。

```powershell
# cert_cluster.ps1 —— 只读：按证书指纹聚合签名样本
param([string]$Path = '.\samples')

$rows = Get-ChildItem $Path -Filter *.exe | ForEach-Object {
  $sig = Get-AuthenticodeSignature $_.FullName
  $ver = (Get-Item $_.FullName).VersionInfo
  $motw = Get-Content $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
  [pscustomobject]@{
    Name    = $_.Name
    Thumb   = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { 'UNSIGNED' }
    Status  = "$($sig.Status)"
    Company = $ver.CompanyName
    Product = $ver.ProductName
    Motw    = if ($motw) { ($motw -join ';') } else { '' }
    Hash    = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 16)
  }
}

$rows | Group-Object Thumb | ForEach-Object {
  $companies = $_.Group.Company | Where-Object { $_ } | Sort-Object -Unique
  [pscustomobject]@{
    Thumb       = $_.Name
    Files       = $_.Count
    Companies   = $companies.Count
    Statuses    = ($_.Group.Status | Sort-Object -Unique) -join ','
    WithMotw    = ($_.Group | Where-Object { $_.Motw }).Count
    SampleNames = ($_.Group.Name | Select-Object -First 3) -join ' | '
  }
} | Sort-Object Files -Descending | Format-Table -AutoSize
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 认为「有签名就不会被拦」 | 新证书没有信誉，签名只解决完整性 | 换一台干净 VM、保留 MOTW 复测 |
| 认为 EV 证书免提示 | 2018–2019 年后新证书同样要积累 | 用新签发证书在干净环境实测 |
| 重编译后仍被拦 | 哈希账户归零，证书信誉不足以放行 | 对比新旧哈希与证书维度历史 |
| 删了 MOTW 仍被拦 | 企业策略、AppLocker 或 Smart App Control 在拦 | 查 `EnableSmartScreen`、SAC 状态与事件 |
| 自签测试显示 `UnknownError` | 根证书不受信 | 导入根证书或改用受信测试证书 |
| 证书过期后验签失败 | 没有 RFC3161 时间戳 | `signtool verify /pa /all` 看时间戳链 |
| ISO 内文件没有被拦 | 系统低于 Win11 22H2，容器不打 MOTW | 查 `winver` 与挂载行为 |
| 情报平台哈希对不上 | 用了不同算法或文件被重打包 | 统一 SHA256 并核对文件大小 |
| `LastWriteTime` 与签名时间矛盾 | 拷贝、解压重置了文件时间 | 以 PE 编译时间与签名时间为准 |

## 进阶方向

1. 在隔离环境搭建本地信誉观测：用 Procmon 与抓包记录 SmartScreen 查询的触发条件与时序。
2. 统计一批公开样本的「证书 → 文件数 → 时间跨度」分布，给出洗白判据的经验阈值。
3. 对比 Win10 21H2、Win11 22H2、Win11 24H2 对 ISO/VHD 内文件的 MOTW 行为。
4. 研究短周期证书（约 3 天）对信誉模型的影响，验证「身份绑定」是否真的替代了「证书绑定」。
5. 复现「signed loader + unsigned DLL」的加载链，观察 SmartScreen 与 EDR 各自看到什么。
6. 把证书维度特征做成 Sigma/YARA-L 规则，测误报率。

## 参考来源

- [Microsoft Defender SmartScreen](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/)（访问于 2026-12-14）
- [SmartScreen reputation for Windows app developers](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)（访问于 2026-12-14）
- [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)（访问于 2026-12-14）
- [Time Stamping Authenticode Signatures](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures)（访问于 2026-12-14）
- [CA/Browser Forum Code Signing Requirements](https://cabforum.org/working-groups/code-signing/requirements/)（访问于 2026-12-14）
- [Azure Trusted Signing](https://learn.microsoft.com/en-us/azure/trusted-signing/)（访问于 2026-12-14）
- [osslsigncode](https://github.com/mtrojnar/osslsigncode)（访问于 2026-12-14）
- [MITRE ATT&CK T1553.002: Code Signing](https://attack.mitre.org/techniques/T1553/002/)（访问于 2026-12-14）
