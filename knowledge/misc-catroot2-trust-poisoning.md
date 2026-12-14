---
title: "CTF Misc - CatRoot2 与 CRL 缓存信任投毒"
categories: ["misc"]
topics: ["catroot2", "catalog-signing", "crl-cache", "winverifytrust", "authenticode"]
signals:
  - "C:\\Windows\\System32\\CatRoot2\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE} 下 .cat 的 mtime 与系统安装时间不一致"
  - "catdb 只剩 edb.log 没有正常数据库文件，或体积远小于同版本基线"
  - "目标机无外网但 certutil -URLCache 里存在未过期的 CRL/OCSP 条目"
  - "Get-AuthenticodeSignature 返回 NotSigned，而 signtool verify /pa 通过（目录签名）"
  - "signtool verify 失败而 certutil -verify 通过，两者结论矛盾"
  - "Root 或 Disallowed 存储里出现非企业来源、非 Microsoft 的证书"
  - "Microsoft-Windows-CAPI2/Operational 里密集出现链构建与 URL 取回相关事件"
  - "同一个 .cat 被多个互不相关的驱动或可执行文件引用"
load_when: "遇到「文件明明没有签名却通过验证」「离线机器上吊销检查却成功」「签名结论随时间或机器变化」这类题，需要判断签名判定链依赖的本地目录库与缓存是否被人改过时读本文"
---

# CTF Misc - CatRoot2 与 CRL 缓存信任投毒

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2、Server 2008 R2 至 Server 2025；目录库布局与 `CatRoot2` 路径在这些版本上一致，具体 `.cat` 与 `catdb` 的内部格式随构建变化，以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：CatRoot2 目录库的构成与重建规则、CryptnetUrlCache 的 CRL/时间戳缓存布局、`WinVerifyTrust` 在「无嵌入签名 + 无法联网」时的判定分支、目录投放前后的取证对账。
> **参考**：Microsoft Learn 的 WinVerifyTrust / WINTRUST_DATA / 链策略 API 文档、`certutil` 与 `sigcheck` 的官方说明、MITRE ATT&CK T1553.002。
> **边界**：本文只讲「签名判定所依赖的本地信任库被改写后，判定结果怎么变」；签名本身怎么伪造、证书链怎么滥用见 `knowledge/reverse-authenticode-abuse.md`，证书与 CRL 的取证时间线见 `knowledge/misc-pki-certificate-forensics.md`。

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

1. **先分清嵌入签名与目录签名**：用 `sigcheck -a -q <file>` 看 Security Directory 是否为空；为空但有厂商名，说明走的是目录签名，验证时必须显式带目录，否则 `Get-AuthenticodeSignature` 只会回 `NotSigned`。
2. **看目录库的物理痕迹**：`C:\Windows\System32\CatRoot2\` 下按存储 GUID 分子目录，最常见的是 `{F750E6C3-38EE-11D1-85E5-00C04FC295EE}`；比较其中 `.cat` 数量、`catdb` 体积与本机 `WinSxS` 里同版本基线，改动过的目录库几乎总在 mtime 上露馅。
3. **看 catdb 的健康度**：`catdb` 是 ESE/JET 格式的索引，正常应伴随 `edb.log`、`res1.log`、`res2.log`；只剩日志没有库，或库体积骤降，通常意味着「删了让系统重建」这类操作被做过。
4. **看 URL 缓存目录**：`%LOCALAPPDATA%\Microsoft\Windows\CryptnetUrlCache\{Content,MetaData}` 与系统账户下的同名目录；每个条目按 URL 哈希命名，`certutil -URLCache` 能把哈希还原成 URL，凭此判断 CRL 是本地投的还是真的取回来的。
5. **看缓存条目时间**：正常联网机器上 CRL 条目会随下次更新刷新；条目 mtime 集中在一次开机后几分钟内、且之后再也不变，是「手工投放 + 断网固化」的典型形状。
6. **看信任存储**：`certutil -store Root`、`certutil -store Disallowed`、`certutil -store CA`；`Disallowed` 里多出一条证书等于显式不信任，会直接让 `WinVerifyTrust` 返回 `TRUST_E_EXPLICIT_DISTRUST`。
7. **看两条验证路径的差异**：`signtool verify /pa /v <file>` 走 WinVerifyTrust 全策略，`certutil -verify <file>` 只做证书与 CRL 层面的校验；两者结论不一致，几乎必然出在「目录是否参与」或「吊销检查是否被缓存满足」上。
8. **看错误码而不是看文字**：`0x800B0100`（无签名）、`0x800B0109`（根不受信）、`0x800B010A`（链构建失败）、`0x800B010C`（已吊销）、`0x800B010E`（吊销检查失败）、`0x800B0111`（显式不信任），每一个都指向不同的库。
9. **看事件日志**：`Microsoft-Windows-CAPI2/Operational` 记录链构建与 URL 取回过程，事件 ID 与字段随构建变化，取号以 `wevtutil gp Microsoft-Windows-CAPI2/Operational` 的输出为准，不要照抄别处的编号。
10. **看 ACL 而不只看内容**：目录库被改成「只有当前用户可写、SYSTEM 只读」时，内容可能完全正常，但系统再也无法更新目录库，后续所有目录签名都会停在旧状态。

## 核心知识点

### 两套信任库：目录库 CatRoot2 与 URL 缓存 CryptnetUrlCache

Windows 判断「一个文件是否被信任」时，除了文件自带的嵌入签名，还会查两个本地库，它们的分工完全不同：

- **CatRoot2 是目录库**：存放 `.cat` 目录文件及其索引 `catdb`，回答的是「这个文件的哈希是否出现在某个已签名的目录里」。它服务于驱动安装（`SetupAPI`）与内核代码完整性，也服务于用户态 `CryptCATAdmin*` 系列 API。
- **CryptnetUrlCache 是取回缓存**：存放 CRL、OCSP 响应、根证书更新（authroot.stl）与时间戳相关对象，回答的是「这张证书此刻是否被吊销」。它是 `CryptRetrieveObjectByUrl` 层级的缓存，按 URL 哈希落盘，元数据里记录过期时间。
- **两者的失效方式不同**：目录库失效意味着「本来该信任的文件不再被信任」，是拒载型故障；缓存失效意味着「本来能做的吊销检查做不了」，是放行型故障。CTF 题目给的故障现象往往能直接区分这两类。
- **两者的可见性不同**：目录库在系统目录下，普通用户不可写，改动必然涉及提权或离线挂载；缓存分布在用户配置与系统账户配置下，当前用户对自己的那份有完全控制权。
- **还有第三个库别忽略**：`authroot.stl` 是根证书 CTL，更新后落到 `Root` 存储；它既不是 `.cat` 也不是 CRL，但同样能改变「链能不能建起来」的结论，排查时要把 `certutil -verifyCTL AuthRoot` 一起看。
- **缓存的元数据才是判据**：`MetaData` 子目录里记录的是 URL、过期时间与内容长度，`Content` 里只是原始响应；只拷 `Content` 不拷 `MetaData`，验证器不会认为缓存有效。
- **谁来维护目录库**：`CryptCATAdminAddCatalog` / `CryptCATAdminRemoveCatalog` 是官方写入口，驱动安装流程（`SetupAPI`）在装完 `.inf` 后会调用它入库；绕过它直接拷文件，`catdb` 不会更新。
- **两套读取者**：用户态走 `CryptCATAdmin*`，内核走 CI 自己的目录解析，两者共享同一份 `catdb`，但对「目录是否可信」的判定标准不同——内核对目录签名本身的要求更严。

由此得到一个判断顺序：先确认现象是「该过没过」还是「不该过却过了」，再决定去看目录库还是看缓存。反过来查，会在错误的方向上耗掉大半时间。

### 目录签名：没有嵌入签名时 CI 怎么找 .cat

目录签名是「签名与文件分离」的机制，判定链比嵌入签名多两步：

- **哈希入库**：发布者先算文件哈希，写进 `.cat`，再用代码签名证书给 `.cat` 签名；`.cat` 是 PKCS#7 结构，里面是若干「哈希 + 属性」条目。
- **哈希查找**：验证方用 `CryptCATAdminCalcHashFromFileHandle` 算出同样的哈希，再用 `CryptCATAdminEnumCatalogFromDB` 在本地目录库里找匹配条目；找到后把 `.cat` 的签名结果当成文件的签名结果。
- **内核侧**：驱动加载时由代码完整性逻辑做同样的查找，所以「目录库被改」对内核驱动的效果比对用户态程序更直接——用户态至少还有「显式指定目录」这条路。
- **哈希算法**：条目里用的是发布者当时选定的摘要算法，老目录常见 SHA-1、新目录以 SHA-256 为主；算法对不上时查找会失败，看起来像「文件不在目录里」。
- **显式指定**：`signtool verify /c <catalog> <file>` 可以绕过本地目录库直接用一个 `.cat` 验证，这是区分「目录库坏了」与「目录本身没问题」的关键手段。
- **为什么 PowerShell 看不见**：`Get-AuthenticodeSignature` 只读嵌入签名、不查目录库，因此目录签名文件一律返回 `NotSigned`；这不是故障，是 API 选择的结果。
- **条目里不只是哈希**：驱动目录条目还带硬件 ID、OS 版本区间、发布者等属性，内核在匹配时会额外比较这些字段；只对上哈希不一定能通过，这也是「投毒后时灵时不灵」的常见原因。
- **目录本身也要可信**：`.cat` 自己得由受信发布者签名，且其证书链要能建到受信根；把一张自造 `.cat` 放进目录库只是第一步，链建不起来照样白搭。

取证上要记住这条：**「没有签名」和「没有嵌入签名」是两句话**。看到 `NotSigned` 就先算哈希去目录库里找，找不到才算真的没签名。

### 离线验签的软失败：revocation unknown 为什么不阻断

吊销检查是最容易被「环境」而不是「密码学」影响的一环：

- **默认策略**：`WINTRUST_DATA.fdwRevocationChecks` 缺省是 `WTD_REVOKE_NONE`，很多调用方根本不检查吊销；即使检查，链策略在无法取回 CRL 时通常给出「吊销状态未知」而不是硬失败。
- **缓存优先**：设置 `WTD_CACHE_ONLY_URL_RETRIEVAL`（`dwProvFlags` 的 `0x1000`）后，验证只查本地缓存，绝不联网；`CertGetCertificateChain` 侧对应 `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL` 与 `CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY`。
- **软失败的后果**：离线机器上「吊销状态未知」被当作非致命，于是本来该被拒的已吊销证书照样通过；这正是「投一份过期前抓下来的 CRL 进缓存」能生效的原因。
- **反向利用**：把缓存条目删掉再断网，可以让一台本来正常的机器开始报 `CERT_E_REVOCATION_FAILURE`（`0x800B010E`），用于制造「验签异常」的伪故障。
- **两种错误要分清**：`0x800B010C` 是「确实查到已吊销」，`0x800B010E` 是「不知道是否吊销」；前者说明 CRL 被成功取回并命中，后者说明取回失败，二者的处置方向完全相反。
- **主动探路**：`certutil -urlfetch -verify <file>` 会打印每个待取回 URL 的结果，能直接看出「是缓存命中了还是真的联网取回了」。
- **同一个目录还缓存别的东西**：根证书更新（`authroot.stl`）、时间戳 CA 的证书链也落在 `CryptnetUrlCache` 里；所以看到缓存条目被改，不一定是 CRL 被投，也可能是一次正常的根更新。
- **过期时间决定能不能骗过下一次**：缓存条目带有效期，投放一份已经过期的 CRL 反而会让验证器尝试联网并在失败后报 `0x800B010E`，于是「投毒」变成「制造故障」。

所以判断「缓存有没有被投毒」，不能只看验签是否成功，要看**这次成功是靠哪个条目达成的**：把缓存清空后重验，如果结论翻转，就说明此前命中了本地缓存。

### WinVerifyTrust 的策略位与返回码地图

`WinVerifyTrust` 返回 `LONG` 而不是 `HRESULT`，只有 `0` 代表成功，其余全部是错误；错误值本身就能定位到库：

| 返回码 | 含义 | 通常指向 |
| --- | --- | --- |
| `0x800B0100` | 无签名（`TRUST_E_NOSIGNATURE`） | 既无嵌入签名，目录库也查不到 |
| `0x800B0109` | 根不受信（`CERT_E_UNTRUSTEDROOT`） | Root 存储缺根，或链被截断 |
| `0x800B010A` | 链构建失败（`CERT_E_CHAINING`） | 中间证书缺失、目录库条目损坏 |
| `0x800B010C` | 已吊销（`CERT_E_REVOKED`） | CRL 命中，或被显式拉黑 |
| `0x800B010E` | 吊销检查失败（`CERT_E_REVOCATION_FAILURE`） | CRL 取不回且策略要求硬失败 |
| `0x800B0111` | 显式不信任（`TRUST_E_EXPLICIT_DISTRUST`） | Disallowed 存储里有这张证书 |
| `0x800B0004` | 主体不受信（`TRUST_E_SUBJECT_NOT_TRUSTED`） | 策略要求特定发布者，而实际不符 |

把这些码和目录库、缓存、信任存储三处一一对应，就能在拿到一个数字的瞬间决定下一步查哪里。

### 时效性：当前版本窗口与失效分层

| 档位 | 状态词 | 说明 | 年份锚点 |
| --- | --- | --- | --- |
| L1 | 仍然成立 | CatRoot2 路径与 GUID 分目录结构、CryptnetUrlCache 的 Content/MetaData 布局、`certutil -URLCache` 的可用性 | 2023–2026 |
| L2 | 条件可用 | 目录投放要求对 `CatRoot2` 有写权限，通常需要 SYSTEM 或离线挂载；在线环境下会被 TrustedInstaller 的 ACL 挡住 | 2023–2026 |
| L3 | 窗口收窄 | 开启 HVCI/VBS 后内核侧只认签名良好的目录，单纯投放自造目录不再生效，需配合 `knowledge/reverse-hvci-patchguard-bypass.md` 里的思路 | 2024–2026 |
| L4 | 已失效 | 早期「删掉 CatRoot2 让系统重建」的取巧做法在启用 WDAC 的机器上会被策略直接拦下，且重建源 `CatRoot` 仍在，删了也会被还原 | 2019 之后 |
| L5 | 仅历史题 | 依赖 `CatRoot`（非 CatRoot2）路径的老题、依赖 Windows 2000 时代目录格式的题，只在特定镜像里有意义 | 2015 之前 |

这张表的作用是回答「我这台靶机到底在哪个档」：能改 CatRoot2 不等于能骗过内核，能不能骗过内核取决于 HVCI 与 WDAC 两个开关，而不是目录库本身。

判定落在哪一档的三步：先 `Get-CimInstance -ClassName Win32_DeviceGuard` 看 `VirtualizationBasedSecurityStatus` 与 `SecurityServicesRunning`（判断 L3），再查 `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\` 下有没有策略（判断是否被 WDAC 接管），最后才看目录库的 ACL 与内容。

还有一个容易忽略的时间因素：补丁会刷新目录库，所以「mtime 新」本身不是证据；只有「mtime 新 + 没有对应补丁 + 内容与基线不同」三条同时成立，才值得往投毒方向走。历史题里最典型的误判就是把 Windows 更新的正常刷新当成攻击痕迹。

### 投毒后的取证：三条对账线

改动过的信任库，会在三个彼此独立的地方留下痕迹，三者对齐才算证据：

- **文件线**：`CatRoot2` 下 `.cat` 与 `catdb` 的 mtime、体积、`$STANDARD_INFORMATION` 与 `$FILE_NAME` 两套时间戳是否一致；只改内容不改时间戳会在 `$FILE_NAME` 上留下破绽。
- **访问线**：开启 `Audit File System` 后，对 `CatRoot2` 的写入会在 `Security` 日志里留下 4663 事件，进程名与用户 SID 直接指向操作者。
- **行为线**：`Microsoft-Windows-CAPI2/Operational` 的链构建事件与 `signtool verify` 的时间点对齐；如果一次失败验签之后目录库 mtime 变了，顺序关系本身就是证据。
- **副本线**：`vssadmin list shadows` 找到改动前的卷影副本，把 `CatRoot2` 与 `CryptnetUrlCache` 两处旧状态取出来与当前逐文件比较，能绕开「日志没开」的困境。
- **内存线**：验签发生在进程内，`WinVerifyTrust` 读取过的目录条目在进程退出后不会留在内存里；所以内存取证只能拿到「正在运行的验证器」，拿不到历史判定。
- **顺序线**：把「验签失败」「目录库 mtime 变化」「4663 写入事件」三条按时间排序，顺序决定了因果——先失败后改库是修复，先改库后失败是投毒。

反过来，如果三条线只有一条有异常，通常不是投毒，而是补丁或驱动更新造成的正常刷新——判断「正常刷新」的快捷方式是看改动是否发生在系统更新窗口内（`Get-HotFix` 的安装时间）。

## 攻击链与解题流程

### Step 1 定性：是拒载型还是放行型

**目的**：决定后面查目录库还是查缓存，避免在错误方向上穷举。

**命令**：

```powershell
$f = "C:\Windows\System32\drivers\demo.sys"
sigcheck -a -q $f
Get-AuthenticodeSignature -FilePath $f | Format-List Status, StatusMessage, SignerCertificate
certutil -verify $f
```

**失败分支**：`sigcheck` 不在 PATH 上时改用 `Get-AuthenticodeSignature` + `Get-FileHash`，但会失去目录签名信息；`certutil -verify` 对目录签名文件报 `0x800B0100` 属正常，不要当成签名缺失。

### Step 2 定位目录库现状

**目的**：拿到 `.cat` 清单与 `catdb` 健康度，建立「是否被改过」的基线。

**命令**：

```powershell
$cat = "C:\Windows\System32\CatRoot2\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
Get-ChildItem $cat | Select-Object Name, Length, LastWriteTime | Sort-Object LastWriteTime -Descending | Select-Object -First 20
Get-Acl $cat | Format-List
certutil -store Root | Select-String -Pattern "颁发者|Issuer"
```

**失败分支**：`Get-ChildItem` 报 `拒绝访问` 说明当前不是管理员，改用 `takeown`/`icacls` 之前先确认这不是题目故意设的「ACL 就是线索」；`certutil -store Root` 在受限环境可能提示需要提升。

### Step 3 复现：最小可回滚的目录投放

**目的**：在实验机上验证「目录库换掉之后判定是否翻转」，只做可回滚的改动。

**命令**：

```powershell
# 只在实验机执行；先备份整个目录库，再投放
Copy-Item "C:\Windows\System32\CatRoot2" "D:\backup\CatRoot2" -Recurse -ErrorAction Continue
# 投放自造 .cat 后，用系统 API 枚举目录，确认条目已被识别
certutil -verifyCTL AuthRoot
Get-ChildItem "C:\Windows\System32\CatRoot2" -Recurse -Filter *.cat | Measure-Object
```

**失败分支**：投放后枚举不到，多半是 `catdb` 没重建——系统不会自动扫描新增 `.cat`，必须通过 `CryptCATAdminAddCatalog` 或让驱动安装流程触发入库；直接拷文件进去通常无效。

### Step 4 验证判定翻转

**目的**：确认「结论变化」来自目录库而不是别的原因。

**命令**：

```powershell
signtool verify /pa /v "C:\Windows\System32\drivers\demo.sys"
# 清空用户级取回缓存后再验一次，观察是否翻转
certutil -URLCache
```

**失败分支**：`signtool` 返回 `0x800B0109` 说明缺根，先补根再谈目录；返回 `0x800B0111` 说明 Disallowed 里有这张证书，要先去那里找线索。

### Step 5 对账与残留判定

**目的**：把三条对账线的证据固定下来，回答「谁在什么时候改了什么」。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 50 |
  Where-Object { $_.Message -match 'CatRoot2|CryptnetUrlCache' } |
  Select-Object TimeCreated, Message
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CAPI2/Operational'} -MaxEvents 100 |
  Select-Object TimeCreated, Id, Message
(Get-Item "C:\Windows\System32\CatRoot2").LastWriteTime
```

**失败分支**：`4663` 需要先开对象访问审计，默认不开；`CAPI2/Operational` 默认可能未启用，启用本身会改变机器状态，取证阶段应优先用「已存在的日志」而不是新开通道。

## 常见变体与绕过

### 变体 1：只删不放（拒载型）

删掉或改名目标 `.cat`，让原本能加载的驱动失去目录依据。现象是「昨天还能加载，今天 `0x800B0100`」。取证看 `.cat` 数量与备份比对。

### 变体 2：只改 `catdb` 不改 `.cat`

直接编辑 ESE 索引，把某个哈希条目指向另一张 `.cat`。文件层面完全正常，只有 `catdb` 体积与页校验异常，需要用 ESE 工具打开才能发现。

### 变体 3：企业根替换

往 `Root` 存储投放自签根，使任意目录都能链到受信根。`certutil -store Root` 里出现非微软、非企业 CA 的根即为信号；这类改动在 `0x800B0109` 消失的同时会让「所有签名都通过」，反常本身是线索。

### 变体 4：复用合法发布者的目录

不改任何信任库，改用一张「已经存在于目录库里的发布者」的 `.cat`，把目标哈希塞进去。这种做法不需要提权写 `CatRoot2`，但需要 `.cat` 的私钥或一个可重签的目录。

### 变体 5：只投 CRL 缓存

往 `CryptnetUrlCache\Content` 放一份吊销前的 CRL，让已吊销证书在离线机器上看起来有效。判据：清空缓存后重验结论翻转。

### 变体 6：只投时间戳缓存

时间戳缓存决定「签名时间点是否在证书有效期内」，投放一份旧时间戳能让过期签名继续通过；`signtool verify` 加 `/tw` 关掉时间戳警告后更容易观察到差异。

### 变体 7：制造软失败伪故障

删掉缓存条目并断网，让正常机器报 `0x800B010E`。这种变体不追求「骗过验证」，而是让参赛者误以为签名被破坏，从而去修签名而不是修缓存。

### 变体 8：目录库 + WDAC 组合

用 WDAC 策略把「允许的目录」限定到某个已签目录，再替换该目录的内容。单看签名全对，只有策略文件里的发布者规则与目录内容对不上，需要 `CiTool` 或策略 XML 才能发现。

### 变体 9：改 ACL 不改内容

把 `CatRoot2` 的写权限从 TrustedInstaller 换成普通用户，让系统更新失败、目录库停在旧状态。内容正常但 mtime 长期不动，是一条很隐蔽的「时间胶囊」型证据。

### 变体 10：离线挂载镜像改库

在 PE 环境或挂载的 VHD 里改 `CatRoot2`，目标系统启动后没有任何进程写入记录。此时只能靠文件时间戳与卷影副本比对，行为日志里查不到东西。

## 工具与脚本模板

1. **`certutil`**：`-URLCache` 列/删取回缓存、`-verify` 验证书与 CRL、`-verifyCTL` 验根更新、`-store` 列信任存储。是判断「缓存里到底有什么」的首选。
2. **`signtool`**（Windows SDK）：`verify /pa /v` 走完整 WinVerifyTrust 策略并输出链细节；`/pa` 是让目录参与判定的关键开关。
3. **`sigcheck`**（Sysinternals）：`-a` 显示全部信息、`-q` 精简、`-u` 只列未签名、`-s` 递归；批量扫描系统目录找「未签名但能加载」的文件。
4. **`Get-AuthenticodeSignature`**：只读嵌入签名，用来快速区分「无签名」与「目录签名」，不能单独用来下结论。
5. **`Get-FileHash`**：算 SHA-256 送去目录库比对，是手工验证目录签名的最短路径。
6. **`certlm.msc` / `certmgr.msc`**：图形化查看 Root/CA/Disallowed，适合快速确认「有没有多出来的证书」。
7. **Process Monitor**（Sysinternals）：过滤 `Path contains CatRoot2` 或 `CryptnetUrlCache`，能看到哪个进程在什么时候读写了信任库。
8. **ESE 工具（`esentutl`）**：检查 `catdb` 的页结构与完整性，用于发现「只改索引」的变体。
9. **`wevtutil`**：`gp` 查 CAPI2 通道的实际事件清单，避免照抄别处的编号；`qe` 导出原始事件用于对账。
10. **`icacls` / `Get-Acl`**：确认 `CatRoot2` 与缓存目录的 ACL 是否被放宽，ACL 本身就是一类证据。
11. **`vssadmin list shadows`**：找卷影副本里的旧目录库，做「改动前/后」比对。
12. **`certutil -urlfetch`**：显式触发 CRL/OCSP 取回并打印 URL 与结果，用来验证「缓存是不是被绕过」。

只读巡检脚本，只输出证据，不删除、不写入任何信任库：

```powershell
param([string]$Out = "$env:TEMP\catroot2-report.txt")
$cat = "C:\Windows\System32\CatRoot2"
$cache = @(
  "$env:LOCALAPPDATA\Microsoft\Windows\CryptnetUrlCache",
  "C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache"
)
$report = [System.Collections.Generic.List[string]]::new()
$report.Add("== CatRoot2 subdirs ==")
Get-ChildItem $cat -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  $cats = Get-ChildItem $_.FullName -Filter *.cat -ErrorAction SilentlyContinue
  $db   = Get-ChildItem $_.FullName -Filter catdb -ErrorAction SilentlyContinue
  $report.Add(("{0} cats={1} catdb={2} mtime={3}" -f $_.Name, $cats.Count,
    ($(if ($db) { $db[0].Length } else { 0 })), $_.LastWriteTime))
}
$report.Add("== URL cache entries ==")
foreach ($c in $cache) {
  if (Test-Path $c) {
    foreach ($sub in "Content", "MetaData") {
      $p = Join-Path $c $sub
      if (Test-Path $p) {
        $n = (Get-ChildItem $p -ErrorAction SilentlyContinue | Measure-Object).Count
        $report.Add(("{0}\{1} entries={2}" -f $c, $sub, $n))
      }
    }
  }
}
$report.Add("== Disallowed store ==")
$report.AddRange([string[]](certutil -store Disallowed 2>&1))
$report -join "`r`n" | Set-Content -Path $Out -Encoding UTF8
Write-Output "written: $Out"
```

> 脚本只做枚举与记录：不调用 `certutil -URLCache -delete`、不写 `CatRoot2`、不导入证书。输出里 `catdb=0` 或某个 GUID 目录的 `.cat` 数量为 0 时，回去看该目录的 ACL 与卷影副本，而不是直接重建目录库——重建会抹掉证据。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把 `NotSigned` 当成没签名 | 明明能加载却显示未签名 | 目录签名不在嵌入签名里 | 算哈希后用 `CryptCATAdminEnumCatalogFromDB` 或 `signtool /pa` 复验 |
| 只删 `CatRoot2` 就以为清干净 | 重启后判定又恢复正常 | 系统会从 `CatRoot` 与更新源重建 | 同时检查 `CatRoot` 与 `WinSxS` 里的目录副本 |
| 把拷贝 `.cat` 当成入库 | 文件在目录里但枚举不到 | `catdb` 需要由系统 API 更新 | 用 `CryptCATAdminAddCatalog` 入库后再枚举 |
| 用 `certutil -verify` 代替完整验签 | 结论与 `signtool` 不一致 | 前者不查目录、策略更少 | 两条路径各跑一次，比较错误码 |
| 认为离线一定不查吊销 | 离线机器上出现「已吊销」 | 缓存里已有 CRL 条目 | `certutil -URLCache` 看条目与过期时间 |
| 清缓存后忘记记录原始条目 | 无法证明「此前命中过缓存」 | 破坏性取证顺序错 | 先导出 `certutil -URLCache` 全文再清 |
| 把正常补丁刷新当成投毒 | mtime 变了但无异常 | 更新会刷新目录库 | 对齐 `Get-HotFix` 安装时间 |
| 只看内容不看 ACL | 内容正常却再也不更新 | 写权限被改到普通用户 | `Get-Acl` 对比默认继承项 |

## 进阶方向

1. **研究 `catdb` 的 ESE 结构**：把 `.cat` 与索引条目做双向映射，可以构造「文件在、条目不在」的精细状态，用于测试验证器是否真的查库。
2. **对比 `CertGetCertificateChain` 与 `WinVerifyTrust` 的分支差异**：前者不处理目录签名、后者会，理解这个差异能解释大多数「两个工具结论不同」的题面。
3. **理解 HVCI 下的目录信任**：开启 VBS 后内核侧只认签名良好的目录，投毒的收益大幅下降，需要和 `knowledge/reverse-hvci-patchguard-bypass.md` 一起看。
4. **把时间戳与吊销分开验证**：`/tw` 与 `WTD_REVOKE_*` 是两个独立维度，分开测才能定位「到底是时间戳被投毒还是 CRL 被投毒」。
5. **建立同版本基线镜像**：取证题里最快的判据是「和干净镜像逐文件比」，事先准备一份干净 `CatRoot2` 能让对账从小时级降到分钟级。

## 参考来源

- [Catalog Files (Windows Drivers)](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files)（访问于 2026-12-14）
- [WinVerifyTrust function](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)（访问于 2026-12-14）
- [WINTRUST_DATA structure](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)（访问于 2026-12-14）
- [CertGetCertificateChain function](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain)（访问于 2026-12-14）
- [CertVerifyCertificateChainPolicy function](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy)（访问于 2026-12-14）
- [certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)（访问于 2026-12-14）
- [Sigcheck - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck)（访问于 2026-12-14）
- [Subvert Trust Controls: Code Signing Policy Modification (T1553.002)](https://attack.mitre.org/techniques/T1553/002/)（访问于 2026-12-14）
