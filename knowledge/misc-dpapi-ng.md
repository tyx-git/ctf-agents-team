---
title: "CTF Misc - DPAPI-NG 与保护描述符"
categories: ["misc"]
topics: ["dpapi-ng", "ncryptprotect", "protection-descriptor", "gkdi", "kds-root-key", "web-credentials"]
signals: ["文件头出现 UTF-16LE 文本 SID=S-1-5-21-... 或 WEBCREDENTIALS= 形式的保护描述符", "同一份密文在任意域内用户手上都能解开，换成本地账户则报 NTE_NO_KEY", "调用方引用 ncryptprotect.dll / NCryptProtectSecret / NCryptUnprotectSecret", "Protect 目录里没有对应的 master key 文件，却存在可解的密文", "AD 配置分区出现 CN=Master Root Keys,CN=Group Key Distribution Service 下的 msKds 对象", "日志里出现对 KDS 根密钥或 DPAPI-NG 备份密钥对象的目录服务访问", "strings 输出里同时有 SID 字符串与一段高熵二进制，且两者相邻", "取证镜像里有 Computer\\SystemCertificates 与 DPAPI-NG 相关 CSP 注册，但无用户 Protect 目录"]
load_when: "加载本文的条件：遇到 Win8 以后由 CNG DPAPI 保护的密文、需要按保护描述符判断谁能解、区分 DPAPI-NG 与经典 DPAPI、或要从 KDS 根密钥推导组密钥做离线解密时。"
---

# CTF Misc - DPAPI-NG 与保护描述符

> **适用版本**：Windows 8–11 全系 / Server 2012–2025；CNG DPAPI 自 Win8 引入，API 与描述符语法至 2026 年无破坏性变更；GKDI 依赖域功能级别与 KDS 根密钥是否已创建。
> **最后更新**：2026-12-14
> **覆盖**：NCryptProtectSecret/NCryptUnprotectSecret 调用链、保护描述符语法与提供者、GKDI/KDS 根密钥、密文的本地可读线索、与经典 DPAPI 的兼容边界及审计可见性。
> **参考**：Microsoft Learn 的 CNG DPAPI 文档族（cng-dpapi / protection-descriptors / protection-providers / protected-data-format / AD 域控上的备份密钥）、NCryptProtectSecret 参考页与 MS-GKDI 协议文档。
> **边界**：与 `knowledge/misc-dpapi-masterkey.md` 分工：那篇讲「口令 → master key → blob」的经典链路与 Protect 目录，本文讲「描述符 → GKDI 组密钥」的 NG 链路；两篇都涉及凭据解封，但密钥托管方完全不同，混用工具必然失败；与 `knowledge/misc-windows-edr-telemetry.md` 的交集是 ETW 与目录服务访问的采集口径，采集细节以那篇为准。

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

1. **描述符明文**：DPAPI-NG 密文里常能直接 `strings -el` 出 `SID=S-1-5-21-...`、`WEBCREDENTIALS=...` 这类键值串；经典 DPAPI blob 里没有这种结构，只有 provider GUID。
2. **没有 master key 却可解**：用户 `Protect` 目录为空或与密文无关，但域内账户照样解封成功——说明密钥来自域（GKDI），不是本地文件。
3. **报错形态**：`NCryptUnprotectSecret` 失败常见 `NTE_NO_KEY (0x8009000D)` 或 `NTE_NOT_FOUND (0x80090011)`，指向「拿不到组密钥」，而不是「密码错」。
4. **模块线索**：调用链里出现 `ncryptprotect.dll`、`ncrypt.dll`、`cng.sys`；经典 DPAPI 则是 `crypt32.dll`、`dpapi.dll`、`msv1_0` 派生密钥。
5. **AD 侧对象**：`CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=...` 下存在 `msKds-*` 属性对象，是 GKDI 可离线的关键材料。
6. **备份密钥对象**：域内存在 DPAPI-NG 备份密钥（在 AD 中托管），它能把「无人可解」的密文救回来，是取证题的隐藏捷径。
7. **时间戳与机器绑定**：把密文拷到未入域的机器上仍能读到描述符，但解封失败；拷到同域任意工作站则成功，这是「域托管」的直接证据。
8. **提供者维度**：同一份数据在「组内任意用户」可解（SID 保护者）与「指定应用身份」可解（Web 凭据保护者）之间有明显差异，题目常以此设问「谁有权解」。
9. **注册表痕迹**：`HKLM\SOFTWARE\Microsoft\Cryptography\Protect\Providers` 与 CNG 提供者注册项可确认环境是否支持 NG 路径。
10. **事件侧**：`Microsoft-Windows-Crypto-NCrypt` 提供者会记录 CNG 调用（事件号随版本变化，以版本窗口为准）；域内对 KDS/备份密钥对象的访问体现为目录服务访问审计。

## 核心知识点

### DPAPI-NG 与经典 DPAPI 的分界

| 维度 | 经典 DPAPI | DPAPI-NG（CNG DPAPI） |
| --- | --- | --- |
| 引入版本 | Windows 2000 | Windows 8 / Server 2012 |
| 主 API | `CryptProtectData` / `CryptUnprotectData` | `NCryptProtectSecret` / `NCryptUnprotectSecret` |
| 密钥来源 | 用户口令派生的 master key（本地文件） | 保护描述符指定的保护者（域组、Web 凭据等） |
| 能否离线解 | 能（有口令/备份密钥） | 通常要域内联系 DC，除非拿到 KDS 根密钥 |
| 授权粒度 | 「当前用户」或「本机」 | 「某安全组」「某应用身份」，可跨用户 |
| 密文可读线索 | provider GUID `df9d8cd0-...` | 描述符字符串（`SID=` / `WEBCREDENTIALS=`） |
| 工具生态 | mimikatz/pypykatz/impacket 全覆盖 | 主要靠 Windows API 封装，第三方工具少 |

- 分界不是版本号而是**密钥托管方**：同一台 Win11 上两种密文可以同时存在，必须先判断是哪一种再选工具。
- 经典 DPAPI 的 blob 头是二进制结构，DPAPI-NG 的头部含可读描述符；`strings` 往往是最快的分诊手段。
- 两者 API 不互通：把 NG 密文喂给 `CryptUnprotectData` 会返回 `ERROR_INVALID_DATA (13)` 或直接解析失败；反之 `NCryptUnprotectSecret` 也拒绝经典 blob。
- 名称上的陷阱：网上把两者都叫「DPAPI」，题目描述里说「DPAPI 加密」时**不能**默认是经典链路。

### 保护描述符（protection descriptor）

- 描述符是一个 `;` 分隔的 `类型=值` 字符串，`NCryptCreateProtectionDescriptor` 把它编译成句柄，`NCryptGetProtectionDescriptorInfo` 可以再读回。
- 文档化的保护者主要两类：**AD 森林中的安全组**（以 `SID=` 表示，组内任意主体可解）与 **Web 凭据**（以 `WEBCREDENTIALS=` 表示，按应用/凭据身份授权）。
- SID 保护者要求目标 SID 在**当前森林**内可解析；跨林、跨域时解析失败会直接报错，不是权限问题。
- 描述符支持组合：多个保护者并列时，任一满足即可解封；这解释了「同一份密文两个部门都能打开」的现象。
- 描述符字符串可被篡改但不能被伪造：改掉 `SID=` 只会让解封失败，不会让攻击者获得权限；题目里「改了描述符就解开」基本是假线索。
- 语法细节（分隔符、可用的其它类型、大小写敏感性）以 `protection-descriptors` 文档与实测为准，不要凭经验硬编码。
- 取证价值：描述符直接回答「谁能解」，比尝试解密更快；先把描述符抄进笔记，再决定是否需要域内环境。

### GKDI 与 KDS 根密钥：域内密钥分发

- GKDI（Group Key Distribution）是 DPAPI-NG 的密钥后端：客户端向 DC 请求「某组在某时间片的密钥」，DC 用 **KDS 根密钥** 派生出组密钥并用它保护返回结果。
- KDS 根密钥必须先创建（`Add-KdsRootKey`），否则组保护与 gMSA 都会失败；实验中为了立刻可用，常把生效时间设到过去（`-EffectiveTime ((Get-Date).AddHours(-10))`）。
- 根密钥对象存放在 AD 配置分区的 `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...` 下，属性以 `msKds-` 前缀命名。
- 因此「拿到域控的 AD 数据 = 拿到所有组的派生密钥能力」：这是离线解密 DPAPI-NG 的唯一通用路径，也是红队关注 KDS 根密钥的原因。
- 时间片机制：组密钥按时间窗口轮换，解封旧密文需要对应窗口的密钥；离线推导时要按密文产生时间对齐窗口，否则会解出错误明文或完整性校验失败。
- 与 gMSA 共用同一套根密钥：GoldenGMSA 类工具能从根密钥推出 gMSA 口令，同理解密逻辑可延伸到组保护的密文（工具未必现成，需要自写派生）。
- 备份密钥：AD 中另有 DPAPI-NG 备份密钥，用于管理员恢复；它与 GKDI 组密钥是两条独立路径，题目给「备份密钥」时应优先走它。

### 文件格式与本地可读线索

- 受保护数据由「头部（版本/提供者标识/描述符）」+「密文载荷」组成；官方在 `protected-data-format` 页给出字段说明，但**不要背绝对偏移**，不同提供者与版本会有差异。
- 实用读法：以 UTF-16LE 搜 `SID=`、`WEBCREDENTIALS=`，命中位置前后各取若干字节，通常能直接看到完整描述符字符串。
- 头部之后是高熵二进制；用熵值扫描可以把「描述符 + 密文」的文件与普通文本/压缩包区分开。
- 流式 API（`NCryptStreamOpenToProtect` / `NCryptStreamOpenToUnprotect`）产出的格式与一次性 API 相同，只是分块处理；解题时按整文件读即可。
- 同一描述符下重复加密会得到不同密文（随机 IV/盐），因此不能靠「密文相同」判断来源，要比对描述符与时间。
- 备份/导出文件的扩展名毫无意义；判断依据是描述符是否存在，而不是 `.dat`/`.bin` 之类后缀。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 版本/年份锚点与判据 |
| --- | --- | --- |
| CNG DPAPI API 与描述符语法 | 仍然成立 | Win8–Win11、Server 2012–2025 均可用；2023–2026 无破坏性变更 |
| SID 保护者 + 域内在线解封 | 仍然成立 | 需森林内可解析该 SID 且能联系 DC；2024–2026 仍是主流用法 |
| Web 凭据保护者 | 条件可用 | 取决于目标应用是否注册了对应凭据；不是所有 NG 密文都适用 |
| KDS 根密钥离线推导 | 条件可用 | 需 AD 配置分区材料与正确时间窗口；2025–2026 的红队重点 |
| AD 托管的 DPAPI-NG 备份密钥 | 条件可用 | 需域管级访问；与 GKDI 是两条独立路径 |
| 用经典 DPAPI 工具解 NG 密文 | 已失效 | 任何版本的 mimikatz `dpapi::` 模块都不处理 NG 格式 |
| 未入域机器本地解组保护密文 | 已失效 | 无 DC 联系且无缓存组密钥时必然 `NTE_NO_KEY` |
| Win7 及更早系统上的 NG 路径 | 仅历史题 | NG 自 Win8 才有；旧系统上出现「NG 密文」说明是迁移产物或伪造 |

判断顺序：先确认描述符 → 再确认环境是否入域且能解析 SID → 最后才决定走在线 API、备份密钥还是 KDS 离线推导。

### 取证与审计：事件、目录服务访问与文件证据

- **ETW 提供者**：`Microsoft-Windows-Crypto-NCrypt` 覆盖 CNG 密钥操作，可用 `logman query providers | findstr -i ncrypt` 确认本机是否存在；具体事件号随版本变化，以版本窗口为准。
- **目录服务访问**：读取 KDS 根密钥对象或备份密钥对象会落 `4662`（需在 AD 对象上配置 SACL）；这是「有人准备离线解密」最可靠的信号。
- **进程与模块**：非系统进程加载 `ncryptprotect.dll` 并调用 `NCryptUnprotectSecret`，在 Sysmon `7 (ImageLoad)` + `10 (ProcessAccess)` 组合下可见。
- **文件证据**：描述符字符串会随密文一起落盘，用 YARA 扫 `SID=S-1-5-`（UTF-16LE 与 ASCII 两种编码）可以批量定位候选文件。
- **网络证据**：GKDI 走 RPC，抓包可见客户端与 DC 的组密钥请求；纯离线环境里这条证据不存在，可作为「是否真的解封过」的判据。
- **时间线**：KDS 根密钥创建时间与密文生成时间的关系能解释「为什么旧密文解不开」——根密钥晚于密文时，对应窗口的组密钥并不存在。

### 兼容边界：哪些旧结论仍然可用

- **仍可用**：经典 DPAPI 的一切结论（口令派生、备份密钥、LSASS 缓存）在 NG 密文上完全无效，但反过来，经典密文在 Win8+ 上仍按老路径处理。
- **仍可用**：`NCRYPT_SILENT_FLAG (0x40)` 在无人值守场景必须传，否则可能弹 UI 或直接失败；这是 NG 调用的通用要求。
- **不可用**：把 `CryptUnprotectData` 的 `CRYPTPROTECT_LOCAL_MACHINE` 思路套到 NG 上——NG 没有「本机作用域」的等价概念，只有描述符里的本地提供者（若环境支持）。
- **不可用**：假设「解不开就是口令错」；NG 的失败原因几乎总是「拿不到组密钥 / 描述符解析失败 / 无 DC 联系」。
- **易混淆**：Windows Hello/NGC 容器与 DPAPI-NG 都涉及 CNG 与 TPM，但前者是密钥容器保护，后者是数据保护；两者常常同时出现在一台机器上但不互相替代。

## 攻击链与解题流程

### Step 1：判定密文类型

**目的**：在经典 DPAPI 与 DPAPI-NG 之间先做一次硬判定，避免整条链走错。

**命令**：

```powershell
# 只读：看文件头是否是经典 DPAPI blob（版本 1 + provider GUID）
Format-Hex -Path .\sample.dat -Count 32
```

```powershell
# 只读：以 UTF-16LE 与 ASCII 两种编码找描述符关键字
Select-String -Path .\sample.dat -Pattern 'SID=S-1-5-','WEBCREDENTIALS=' -Encoding Unicode -AllMatches
Select-String -Path .\sample.dat -Pattern 'SID=S-1-5-','WEBCREDENTIALS=' -Encoding Ascii -AllMatches
```

**失败分支**：

- 两个模式都无命中且头部是 `01 00 00 00` + `df9d8cd0-...`：这是经典 DPAPI，转 `misc-dpapi-masterkey.md`。
- 头部是 `v10`/`v11` 开头：Chromium 记录前缀，既不是经典 blob 也不是 NG 描述符。
- 命中但描述符被截断（末尾没有完整键值）：文件被切片，回到题目找原始大小或完整镜像。

### Step 2：抽取并解读保护描述符

**目的**：把「谁能解」变成可验证的结论，同时确认保护者类型。

**命令**：

```text
strings -el .\sample.dat | Select-Object -First 10
SID=S-1-5-21-1111111111-2222222222-3333333333-1105
```

```powershell
# 只读：把描述符原文与 SID 解析结果并列输出
$raw = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes('.\sample.dat'))
[regex]::Matches($raw, '[A-Z]+=[^;\x00]+') | ForEach-Object { $_.Value }
```

**失败分支**：

- 只看到 `SID=S-1-5-21-...` 但末尾 SID 被截：描述符跨块，需按整个文件而不是前 4KB 搜索。
- `WEBCREDENTIALS=` 后跟不可读二进制：该值可能是 GUID 而非明文名，按 GUID 形式解析并以文档语法为准。
- 描述符里出现当前森林不存在的域 SID：跨林场景，本环境必然解不开，结论应写成「需目标林材料」。

### Step 3：确定解密路径

**目的**：在「域内在线 API / AD 备份密钥 / KDS 根密钥离线推导」三条路中选一条，并明确所需材料。

**命令**：

```powershell
# 只读：确认当前机器是否入域、能否解析描述符里的 SID
whoami /fqdn
nltest /dsgetdc:$env:USERDNSDOMAIN
```

```powershell
# 只读：确认本机 CNG 提供者与 NCrypt 相关模块存在
Get-ChildItem "$env:WINDIR\System32\ncryptprotect.dll","$env:WINDIR\System32\ncrypt.dll" |
  Select-Object Name, Length, LastWriteTime
logman query providers | Select-String -Pattern 'NCrypt'
```

**失败分支**：

- `whoami /fqdn` 报错或返回机器名：未入域，在线路径不可用；只能走备份密钥或 KDS 离线。
- `nltest` 报 `0x54b`（ERROR_NO_SUCH_DOMAIN）：DNS/网络不通，先解决可达性再谈解密。
- 找不到 `ncryptprotect.dll`：极旧系统或精简镜像，NG 路径不存在（与「Win8 才有」的结论一致）。

### Step 4：调用解封 API

**目的**：用官方 API 解封并输出明文或明确的失败码。

**命令**：

```powershell
# 只读：用 Add-Type 包一层 NCryptUnprotectSecret（示意，参数与返回值需按环境核对）
Add-Type -Namespace Ng -Name DpapiNg -MemberDefinition @'
[DllImport("ncryptprotect.dll", CharSet=CharSet.Unicode)]
public static extern int NCryptUnprotectSecret(out System.IntPtr hDescriptor,
    uint dwFlags, byte[] pbProtectedBlob, uint cbProtectedBlob,
    System.IntPtr pMemPara, System.IntPtr hWnd, out System.IntPtr ppbData,
    out uint pcbData);
'@
```

```text
# 期望输出：0 表示成功，非 0 时用 HRESULT 解码
# 0x8009000D NTE_NO_KEY          → 拿不到组密钥（未入域 / 无缓存 / 时间窗不匹配）
# 0x80090011 NTE_NOT_FOUND       → 描述符指向的提供者或对象不存在
# 0x80090010 NTE_PERM            → 权限不足（需组内主体或管理员）
```

**失败分支**：

- `0x8009000D`：最常见，按 Step 3 重新确认域可达性与 SID 解析；不要反复改口令重试。
- `0x80090011`：描述符里的组/凭据在域内不存在，可能是跨林或已被删除。
- 调用成功但明文是乱码：`NCryptUnprotectSecret` 返回的是原始字节，需按调用方的编码约定解码（常见 UTF-8 或 UTF-16LE）。

### Step 5：交叉验证结论

**目的**：用第二来源证明「解出的明文 / 判断的权限范围」是真结论，而不是偶然命中。

**命令**：

```powershell
# 只读：用另一份同描述符的密文验证同一条路径
Get-ChildItem .\samples -Filter *.dat | ForEach-Object {
  Format-Hex -Path $_.FullName -Count 16 | Out-Null
  "{0} -> {1} bytes" -f $_.Name, $_.Length
}
```

```powershell
# 只读：核对 KDS 根密钥对象是否存在（需要 RSAT/AD 查询权限）
Get-ADObject -SearchBase "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,$((Get-ADDomain).DistinguishedName)" `
  -Filter * -Properties msKds-Version, msKds-CreateTime | Select-Object Name, msKds-Version
```

**失败分支**：

- 第二份密文解不开：描述符虽同但时间窗口不同，说明组密钥已轮换，需按密文时间取对应密钥。
- `Get-ADObject` 报「拒绝访问」：非管理员/非域控，离线推导缺材料，结论应标注「未验证」。
- 两份都成功但明文互相矛盾：检查是否有一份是「已解封后二次加密」的产物（描述符可能被换过）。

## 常见变体与绕过

### 变体 1：经典 DPAPI 冒充 DPAPI-NG

题目描述写「DPAPI」但文件是经典 blob；判据是头部 provider GUID，处理方法转 `misc-dpapi-masterkey.md`，不要浪费时间找描述符。

### 变体 2：SID 保护者 + 已入域工作站

最标准的 NG 场景：任意组内用户都能解，题目考的是「怎么找到组内账户」或「描述符里 SID 对应哪个组」。

### 变体 3：Web 凭据保护者

`WEBCREDENTIALS=` 指向应用注册的凭据，权限与用户 SID 无关；解题要看应用配置而不是用户目录。

### 变体 4：仅给密文与描述符

没有域、没有根密钥，正确结论是「描述符说明谁能解，但本环境无法解封」，重点落在分析而非明文。

### 变体 5：KDS 根密钥 + gMSA 派生

给 AD 配置分区对象，要求推导组密钥或 gMSA 口令；工具链与 NG 解封共享同一条派生逻辑，需注意时间窗口参数。

### 变体 6：AD 托管的 DPAPI-NG 备份密钥

管理员恢复路径；判据是域内备份密钥对象存在，走它比走 GKDI 更直接。

### 变体 7：流式 API 产物

`NCryptStream*` 系列分块写入，文件结构与一次性 API 相同但可能分多个片段；按整文件读取再解析即可，不要按块分别解。

### 变体 8：跨林/跨域描述符

组 SID 属于另一个森林时无法解析；结论应写明「需目标林是否建立信任」，本环境报 `NTE_NOT_FOUND` 是正常结果。

### 变体 9：只有网络流量

无文件密文，只有 RPC 请求；此时考的是从 GKDI 流量识别「谁在请求哪个组的密钥」，属于流量分析而非解密。

### 变体 10：描述符被截断或损坏

只保留前若干字节，`SID=` 不完整；需要用熵与长度推断原始长度，或从其它副本恢复，不能凭残缺 SID 猜账户。

## 工具与脚本模板

1. **NCryptProtectSecret / NCryptUnprotectSecret**：NG 的官方加解密入口，参数见 `ncryptprotect.h`。
2. **NCryptCreateProtectionDescriptor / NCryptGetProtectionDescriptorInfo**：编译与回读描述符，用来验证语法。
3. **NCryptStreamOpenToProtect / NCryptStreamOpenToUnprotect**：大文件与流式场景。
4. **PowerShell + Add-Type**：无需编译工程就能 P/Invoke，适合 CTF 现场。
5. **strings / Format-Hex**：最快分诊工具，UTF-16LE 关键字优先。
6. **YARA**：批量扫 `SID=S-1-5-` 的 UTF-16LE/ASCII 变体，定位候选密文。
7. **Get-ADObject / ldp.exe**：查 KDS 根密钥与备份密钥对象。
8. **GoldenGMSA**：从 KDS 根密钥推导 gMSA 口令，派生逻辑与 NG 组密钥同源。
9. **Impacket secretsdump**：取 AD 侧材料（配置分区对象、备份密钥），不直接解 NG 密文。
10. **logman / wevtutil**：确认 `Microsoft-Windows-Crypto-NCrypt` 提供者与事件可用性。
11. **Wireshark**：识别 GKDI 的 RPC 交互，判断是否真的联系过 DC。
12. **Volatility 3**：从内存镜像恢复注册表与进程模块，验证 NG 调用是否发生过。
13. **只读核查脚本**（Python，抽取描述符并统计候选）：

```python
#!/usr/bin/env python3
"""dpaping_scan.py：只读扫描目录，找出含 DPAPI-NG 保护描述符的文件。
不调用任何解密 API，不写文件。"""
import os
import re
import sys

PATTERNS = [
    re.compile(rb"(?:S\x00I\x00D\x00=\x00S\x00-\x001\x00-\x005\x00-\x00[0-9\-\x00]{20,80})"),
    re.compile(rb"WEBCREDENTIALS=([\x20-\x7e]{4,80})"),
    re.compile(rb"SID=S-1-5-[0-9\-]{20,60}"),
]


def scan(path):
    with open(path, "rb") as f:
        data = f.read(256 * 1024)
    hits = []
    for pat in PATTERNS:
        m = pat.search(data)
        if m:
            raw = m.group(0).replace(b"\x00", b"")
            hits.append(raw.decode("ascii", "replace")[:120])
    return hits


def main(root):
    for dirpath, _, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            try:
                hits = scan(path)
            except OSError:
                continue
            if hits:
                print("%s -> %s" % (path, hits[0]))


if __name__ == "__main__":
    main(sys.argv[1])
```

> 脚本只读取文件头部并打印命中的描述符；输出即证据（谁有权限解封），不需要域环境也能跑。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 用经典 DPAPI 工具解 NG 密文 | 解析失败或 `ERROR_INVALID_DATA 13` | 两种格式与密钥托管方不同 | 先 `strings -el` 找描述符 |
| 把 `NTE_NO_KEY` 当口令错 | 反复换口令无效 | 组密钥拿不到，与口令无关 | 查域可达性与 SID 解析 |
| 在未入域机器上尝试 | 描述符可读但解封失败 | NG 默认需联系 DC | `whoami /fqdn` 确认域身份 |
| 忽略时间窗口 | 旧密文解出乱码或校验失败 | 组密钥按时间片轮换 | 按密文时间取对应窗口 |
| 把 `v10` 前缀当 NG 头 | 找不到描述符 | Chromium 记录前缀与 NG 无关 | 头部字节 + 描述符双重判断 |
| 描述符跨块只读前 4KB | 只看到半截 `SID=` | 描述符不在固定偏移 | 按整文件搜索 |
| 以为改了描述符就能提权 | 改动后必然解不开 | 描述符是「谁能解」的声明，不是密钥 | 改后重试必然失败，可作为反驳证据 |
| 用 `Get-ADObject` 无权限 | 「拒绝访问」 | 需域管或读配置分区权限 | 标注未验证，改走备份密钥 |
| 把 NGC/Hello 当 NG | 找到 TPM 容器却解不开数据 | 一个是密钥容器保护，一个是数据保护 | 看调用 API 是 NCrypt* 还是凭据提供程序 |
| 混淆备份密钥与组密钥 | 用错材料后一路失败 | 两条独立路径 | 看材料是 AD 备份密钥对象还是 KDS 根密钥 |

## 进阶方向

- **描述符语法实验**：在实验域里构造多保护者描述符，验证「任一满足即可解」的边界与解析失败时的错误码。
- **GKDI 时间片对齐**：把密文时间与 KDS 轮换窗口做成对照表，形成离线解密的排错流程。
- **备份密钥恢复路径**：完整走一遍 AD 备份密钥从导出到解封的全链路，记录每步权限要求。
- **与 gMSA 的共用派生**：用 GoldenGMSA 验证「同一根密钥推导不同对象」的机制，延伸到组保护密文。
- **审计可见性**：开启 Crypto-NCrypt 与目录服务访问审计后，对比在线解封与离线推导在日志上的差异。
- **CTF 出题**：给密文 + 一段 KDS 根密钥导出 + 一个已轮换的时间点，要求选手说明哪一份能解、为什么。

## 参考来源

1. [Microsoft Learn — CNG DPAPI](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi)（访问于 2026-12-14）
2. [Microsoft Learn — NCryptProtectSecret](https://learn.microsoft.com/en-us/windows/win32/api/ncryptprotect/nf-ncryptprotect-ncryptprotectsecret)（访问于 2026-12-14）
3. [Microsoft Learn — Protection Descriptors](https://learn.microsoft.com/en-us/windows/win32/seccng/protection-descriptors)（访问于 2026-12-14）
4. [Microsoft Learn — Protection Providers](https://learn.microsoft.com/en-us/windows/win32/seccng/protection-providers)（访问于 2026-12-14）
5. [Microsoft Learn — Protected Data Format](https://learn.microsoft.com/en-us/windows/win32/seccng/protected-data-format)（访问于 2026-12-14）
6. [Microsoft Learn — CNG DPAPI Backup Keys on AD Domain Controllers](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi-backup-keys-on-ad-domain-controllers)（访问于 2026-12-14）
7. [Microsoft Learn — MS-GKDI: Group Key Distribution Protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gkdi/)（访问于 2026-12-14）
8. [Semperis/GoldenGMSA](https://github.com/Semperis/GoldenGMSA)（访问于 2026-12-14）
