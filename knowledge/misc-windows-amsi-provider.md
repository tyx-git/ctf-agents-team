---
title: "CTF Misc - AMSI Provider 与 COM 注册滥用"
categories: ["misc"]
topics:
  - "AMSI provider 注册表两跳"
  - "IAntimalwareProvider 接口语义"
  - "扫描结果聚合与最大严重度"
  - "CLSID InprocServer32 绑定"
  - "WOW6432Node 视图差异"
  - "1116/1117 与注册表事件"
signals:
  - "HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers 下出现非默认子键"
  - "AMSI provider 的 InprocServer32 指向 System32 以外路径"
  - "provider DLL 签名为 NotSigned 或主体不是 Microsoft"
  - "Get-MpComputerStatus 的 IsTamperProtected 为 True"
  - "32 位宿主被绕过而 64 位宿主不受影响"
  - "Sysmon 事件 13 在 AMSI\\Providers 路径上出现 ValueSet"
  - "进程除 amsi.dll 外还加载了自建 DLL 且该 DLL 导出 DllGetClassObject"
load_when: "需要从 AMSI 提供方层面影响扫描、具备管理员权限，或发现进程里加载了非系统目录且导出 DllGetClassObject 的 DLL 时加载；用于判断 provider 面是否可行、注册表改动的生效边界与检测痕迹"
---

# CTF Misc - AMSI Provider 与 COM 注册滥用

> **适用版本**：Windows 10 1809–22H2 / Windows 11 23H2–24H2（amsi.dll 10.0.19041+ / 10.0.22621+）；Defender 平台 4.18 及以上
> **最后更新**：2026-12-13
> **覆盖**：AMSI 进程内架构、provider 注册两跳、结果聚合、生效边界与 WOW64 视图、补丁式原语为何失效、检测侧事件
> **参考**：AMSI 官方文档、IAntimalwareProvider、Tamper Protection、Sysmon、AMSITrigger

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

AMSI 是**进程内**的扫描服务：宿主进程 `LoadLibrary("amsi.dll")` 之后，`AmsiInitialize` 枚举 provider、`CoCreateInstance` 把每个 provider 的 DLL 加载进同一个进程。所以"关掉 AMSI"有两条完全不同的路线——改内存里的代码页，或者改提供方。前者是 2018–2022 的主战场且已被封，后者需要管理员且受签名约束，本文只谈后者能做到什么、做不到什么。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `AMSI\Providers` 下子键数量与基线不符 | 有 provider 被增删 | 逐个解析 CLSID 看 DLL 路径 |
| `InprocServer32` 指向 `%LOCALAPPDATA%`/`C:\ProgramData` | 非系统 provider，几乎必为伪造 | `Get-AuthenticodeSignature` 查签名 |
| provider DLL 签名主体不是 Microsoft | 第三方 AV 或伪造 | 对照厂商清单确认合法性 |
| `IsTamperProtected = True` | Defender 自保护开启，改注册表会被拒 | 先判断能否关闭，再谈可行性 |
| 32 位宿主与 64 位宿主表现不一致 | 注册只写进了 WOW6432Node 视图 | `reg query ... /reg:32` 对比 |
| Sysmon 13 在 AMSI 路径上有 `ValueSet` | 注册表被改过，有事件可查 | 看 `Details` 里的旧值与新值 |
| 进程加载了自建 DLL 且导出 `DllGetClassObject` | 该 DLL 可能是 in-proc COM 服务 | 看是否被 `amsi.dll` 加载 |
| Defender 1116 的 `Threat Name` 带 AMSI 判定 | 扫描链正常工作 | 说明 provider 面尚未被破坏 |

Triage 的结论通常是三选一：**AMSI 正常**（继续找别的面）、**AMSI 被补丁**（看内存页，属于另一篇的范围）、**provider 被改**（查注册表与签名，本文范围）。

## 核心知识点

### AMSI 的进程内架构与初始化时机

`amsi.dll` 不常驻，宿主在需要扫描时才加载它（PowerShell 在启动时加载，VBScript/JScript 在 `cscript`/`wscript` 解析脚本时加载，.NET 在 `Assembly.Load` 路径上加载）。核心 API 只有几个：

| API | 作用 | 关键参数 |
| --- | --- | --- |
| `AmsiInitialize` | 建立 `HAMSICONTEXT`，**枚举并加载 provider** | `appName` 决定遥测里的宿主名 |
| `AmsiOpenSession` | 每次扫描会话 | `HAMSISESSION` |
| `AmsiScanBuffer` | 扫内存缓冲 | `buffer`/`length`/`contentName`/`result` |
| `AmsiScanString` | 扫字符串（内部转 buffer） | 同上 |
| `AmsiUninitialize` | 释放 context | — |

`AMSI_RESULT` 是枚举而非 HRESULT：`AMSI_RESULT_CLEAN=0`、`AMSI_RESULT_NOT_DETECTED=1`、`BLOCKED_BY_ADMIN` 区间 `0x4000–0x4FFF`、`AMSI_RESULT_DETECTED=0x8000`。`AmsiScanBuffer` 的返回值是 HRESULT，**扫描结论在出参里**——这个分离是后面所有"失败语义"问题的根源。

**版本窗口**：Win10 1507 起内置，Win11 全系；**当前状态**：API 未变，provider 模型未变。

### Provider 注册：注册表两跳与 CLSID 绑定

AMSI 的 provider 是标准 in-proc COM 服务，注册分两跳：

1. `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{GUID}` —— 子键名就是 CLSID，AMSI 只枚举这一层，**不读 HKCU**。
2. `HKLM\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32` —— 默认值（`(Default)`）是 DLL 路径，`ThreadingModel` 通常为 `Both`。

provider DLL 必须导出 `DllGetClassObject`、`DllCanUnloadNow`，并实现 `IAntimalwareProvider`：`Scan(IAmsiStream *stream, AMSI_RESULT *result)`、`CloseSession(ULONGLONG session)`、`DisplayName(LPWSTR *name)`。`IAmsiStream` 由 AMSI 提供，provider 通过 `GetAttribute(AMSI_ATTRIBUTE_CONTENT_NAME / CONTENT_SIZE, ...)` 与 `Read(position, size, buffer, &read)` 拉取内容。

Defender 自己的 provider CLSID 是 `{2781761E-28E0-4109-99FE-B9A127BACD19}`——它是一个**普通注册项**，和第三方 AV 的 provider 平级。这一点很关键：它没有特权，只是"默认存在且不可被普通用户删"。

**版本窗口**：Win10 1803 之后 provider 模型稳定；**当前状态**：注册结构可用，但写 `HKLM` 需要管理员，且受 Defender 自保护与 Code Integrity 双重约束。

### 结果聚合：为什么"再加一个干净 provider"没有用

`AmsiInitialize` 会把枚举到的 provider **全部**加载，`AmsiScanBuffer` 逐个调用后**取最严重的结果**（数值最大者）。所以注册一个永远返回 `AMSI_RESULT_NOT_DETECTED` 的 provider，并不能覆盖 Defender 的 `AMSI_RESULT_DETECTED`——两者取最大，仍然是检测。这是绝大多数"伪造 provider"教程失败的第一个原因。

要让聚合结果变干净，必须让真实 provider 缺席或失效：删掉它的注册项、让它的 `InprocServer32` 解析失败、或者让 `AmsiInitialize` 整体失败。而这三条都绕不开"改 HKLM + 过自保护"。

验证聚合行为不需要恶意 DLL：用 AMSI 官方测试串即可。`AmsiScanString` 扫 `AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386` 在正常机器上必须返回 `AMSI_RESULT_DETECTED`（`0x8000`）；如果返回 `0`，说明扫描链已经断了，比任何静态检查都直接。

### 生效边界：进程重启、WOW64 视图与签名

三件事决定了"改完注册表到底有没有用"：

**其一，provider 在 `AmsiInitialize` 时枚举，一个进程只枚举一次。** 已经在跑的 `powershell.exe` 不会因为注册表变了就重新加载，必须新起进程；有些宿主会把 AMSI 初始化结果缓存在静态字段里（.NET 的 `AmsiUtils` 就是），同一个 AppDomain 内更不会重来。

**其二，注册表重定向。** 32 位宿主读 `HKLM\SOFTWARE\Microsoft\AMSI\Providers` 时会被重定向到 `WOW6432Node` 视图。只写 64 位视图，`SysWOW64\WindowsPowerShell\v1.0\powershell.exe` 看不到；反之亦然。所以"我注册了但没生效"最常见的解释是视图不对，用 `reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /reg:32` 与 `/reg:64` 各查一次即可确认。

**其三，映像加载策略。** provider 是通过 COM 加载进当前进程的 DLL，能否加载取决于 Code Integrity / WDAC 与签名策略；企业环境常配"仅允许签名且路径在受控目录"的规则。微软文档没有把"provider 必须签名"写成硬性条款，但启用 CI 的环境下未签名 DLL 会被拒——这条必须在目标机上用 `Get-AuthenticodeSignature` 加进程模块列表实测，不能照搬别人的结论。

**版本窗口**：WOW64 重定向自 XP 起一致；**当前状态**：机制不变，约束来自 CI/自保护而非 AMSI 本身。

### 失效面：补丁式原语为什么被打，provider 面还剩什么

2018 年公开的 `AmsiScanBuffer` 补丁与 `amsiInitFailed` 标志位是两条经典路线，现在都已失效，且失效方式不同——理解它们有助于判断 provider 面还剩多少空间。

补丁式（改 `amsi.dll` 代码页，让 `AmsiScanBuffer` 直接返回错误码）：失效原因是**页完整性**。`amsi.dll` 是签名映像，Defender 的内存扫描会比对代码页与磁盘映像；补丁后的机器码前缀本身也是长期存在的静态特征。HVCI 下虽然不直接保护该页，但"改签名页"这个行为在 ETW-TI 的 `NtProtectVirtualMemory` 事件里非常显眼。

标志位式（让 `AmsiInitialize` 返回失败，宿主带着 `NULL` context 继续走）：失效原因是**语义补丁**。早期宿主不检查 `AmsiInitialize` 的 HRESULT，`AmsiScanBuffer(NULL, ...)` 立即返回 `E_INVALIDARG`（`0x80070057`）且**不写出参**；调用方若把未初始化的 `result` 当作 `0`（即 `AMSI_RESULT_CLEAN`）处理，就形成了 fail-open。现在的主流宿主会对 AMSI 失败告警并按阻断处理，这条链在 Windows 10 1903 之后基本不通，且失败本身会成为遥测信号。

provider 面剩下的空间在于：它**不需要改任何代码页**，行为上等价于"装了一个合法 AV 组件"，因此在"文件/内存完整性"维度上是干净的。代价是：需要管理员、需要过自保护、需要能加载的 DLL、需要新进程，而且必然在注册表上留下可枚举的痕迹。

### 检测侧：注册表事件、1116/1117 与模块加载

三层证据，任一层单独都不够：

**注册表层**：Sysmon 12（`KeyCreate`/`KeyDelete`）与 13（`ValueSet`）直接记录 `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{GUID}` 的创建和 `CLSID\{GUID}\InprocServer32` 的值写入；若开了对象访问审核（SACL），`Security` 4657 会给出旧值/新值。默认没有 SACL，所以 Sysmon 是主要来源。

**扫描结果层**：Defender 的 `Microsoft-Windows-Windows Defender/Operational` 里 **1116**（检测到恶意软件）与 **1117**（已采取行动）。AMSI 命中时 `Threat Name` 形如 `Trojan:PowerShell/...`，与文件扫描的命名空间可区分。provider 被换成"永远干净"之后，1116 会**整体消失**——"某类脚本从此不再触发 1116"本身就是一个强信号，比单条告警更有价值。

**进程层**：`amsi.dll` 的 provider 是 in-proc 加载，所以宿主进程的模块列表里会出现一个非 System32、非 Microsoft 签名的 DLL，且该 DLL 导出 `DllGetClassObject`。Sysmon 7（`ImageLoaded`）能抓到加载，`Signed`/`Signature` 字段直接给出签名状态。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/契约层（provider 枚举与结果聚合的语义是否还成立）｜L2 实现/库层（`IAntimalwareProvider`/`IAmsiStream`、Defender 自保护、COM 注册的具体版本行为）｜L3 工具/环境层（WOW64 视图、Code Integrity、进程初始化时机、遥测配置）｜L4 题型/出题层（题面要你改 provider 还是读注册表快照判成败）；聚合规则在 L1 十年不动，L3 的写入门槛却在逐年抬高。
- **L1｜provider 枚举与"取最大严重度"聚合**：仍然成立。`AmsiInitialize` 会把 `HKLM\SOFTWARE\Microsoft\AMSI\Providers` 下的 provider 全部 `CoCreateInstance` 加载，`AmsiScanBuffer` 逐个调用后取数值最大的 `AMSI_RESULT`，所以"再注册一个永远返回 `NOT_DETECTED` 的 provider"到 2026 年依然无效；要让聚合变干净只能让真实 provider 缺席或让 `AmsiInitialize` 整体失败。
- **L1｜`IAntimalwareProvider` 与 `IAmsiStream` 契约**：仍然成立。provider DLL 需导出 `DllGetClassObject`/`DllCanUnloadNow` 并实现 `Scan`、`CloseSession`、`DisplayName`，内容通过 `GetAttribute` 与 `Read(position, size, buffer, &read)` 拉取；接口自 Win10 1803 定型后未改，伪造实现的行为边界仍由"能读到多少字节"决定。
- **L2｜两跳注册（Providers 子键 + `CLSID\InprocServer32`）**：仍然成立。第一跳只用于枚举、AMSI 不读 HKCU，第二跳的默认值给 DLL 全路径、`ThreadingModel` 通常为 `Both`；结构到 2026 年没变，写 HKLM 仍要管理员，GUID 缺花括号会得到 `REGDB_E_CLASSNOTREG (0x80040154)`。
- **L2｜Defender 自保护（Tamper Protection）**：窗口收窄。`IsTamperProtected=True` 时对 `AMSI\Providers` 的写入直接返回 `Requested registry access is not allowed`，关闭需要 MDE 门户或本地管理员加重启；2023 年后企业终端默认开启，CTF 里遇到这类快照应直接按"注册表不可写"判定。
- **L2｜provider DLL 的签名与 Code Integrity**：条件可用。微软文档没有把"provider 必须签名"写成硬条款，但启用 WDAC/CI 的终端会拒绝未签名的 in-proc DLL 加载，表现是模块列表里根本没有它；这条必须在目标机上用 `Get-AuthenticodeSignature` 加进程模块列表实测，不能照搬别人的结论。
- **L3｜WOW64 注册表视图重定向**：仍然成立。32 位宿主读的是 `WOW6432Node` 视图，只写 64 位视图则 `SysWOW64` 下的 `powershell.exe` 看不到，反之亦然；`reg query ... /reg:32` 与 `/reg:64` 各查一次是唯一可靠的确认方式，正文把"注册了但没生效"归因于视图错误是对的。
- **L3｜provider 只在 `AmsiInitialize` 时枚举一次**：仍然成立。已经在跑的宿主不会因为注册表变化重新加载 provider，.NET 的 `AmsiUtils` 还会把初始化结果缓存在静态字段里，同一个 AppDomain 内更不会重来；改完注册表必须新起进程，这是 2023 年后仍最常见的"改了没用"原因。
- **L3｜把 HVCI 当成拦注册表的原因**：已失效（作为判断依据）。HVCI 约束的是内核页与驱动，与用户态写 `HKLM\SOFTWARE\Microsoft\AMSI` 没有因果关系，真正拦的是自保护与 DACL；正文专门纠正过这一点，2026 年仍有人据此误判，正确判据是 `Get-Acl` 看 DACL 与 `IsTamperProtected`。
- **L3｜1116/1117 与 provider 被换的旁证**：条件可用。AMSI 命中时 `Threat Name` 形如 `Trojan:PowerShell/...`，与文件扫描命名空间可区分；provider 被换成"永远干净"之后 1116 会整体消失，"某类脚本从此不再触发 1116"本身就是强信号，但前提是平台日志没被清、1116 通道仍开启。
- **L4｜题型**：窗口收窄。纯"伪造 provider 绕过"在 CTF 里已不常见（需要管理员加可加载 DLL，成本过高），2023 年后更多是"给注册表导出加 Sysmon 12/13 与 1116，让你判断 provider 是否被改、落到 32 还是 64 位视图"的取证题。
- **验证**：先用正文 Step 2 的探针扫 AMSI 官方测试串，正常机器必须返回 `0x8000`；返回 0 说明扫描链已断，再去 `reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /reg:32` 与 `/reg:64` 各查一次并 `Get-AuthenticodeSignature` 核对每个 provider DLL，三处一致才算当前结论成立。

## 攻击链与解题流程

### Step 1 枚举 provider 与签名

**目的**：建立基线，区分"厂商合法 provider"与"伪造项"。

**命令**：

```powershell
$root = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
    $clsid = $_.PSChildName
    $dll = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -EA SilentlyContinue).'(default)'
    $sig = if ($dll -and (Test-Path $dll)) { (Get-AuthenticodeSignature $dll).Status } else { 'N/A' }
    [pscustomobject]@{ CLSID = $clsid; DLL = $dll; Signature = $sig }
} | Format-Table -AutoSize
```

**失败分支**：`Get-ChildItem` 返回空说明键不存在（AMSI 从未初始化或系统被裁剪），改用 `reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /s`；`(default)` 取不到值时用 `(Get-ItemProperty $p).'(default)'` 或 `reg query ... /ve` 复核。

### Step 2 确认扫描链是否活着

**目的**：在动任何注册表之前证明"当前 AMSI 真的在扫"，否则后面的对比没有意义。

**命令**：

```powershell
$sig = @'
using System;
using System.Runtime.InteropServices;
public static class AmsiProbe {
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    public static extern int AmsiInitialize(string app, out IntPtr ctx);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    public static extern int AmsiScanString(IntPtr ctx, string s, string name, IntPtr session, out int result);
}
'@
Add-Type -TypeDefinition $sig
$ctx = [IntPtr]::Zero
[void][AmsiProbe]::AmsiInitialize('posture-probe', [ref]$ctx)
$r = 0
[void][AmsiProbe]::AmsiScanString($ctx, 'AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386', 'probe', [IntPtr]::Zero, [ref]$r)
"ctx=0x{0:X}  result=0x{1:X}  (0x8000=DETECTED, 0=NO PROMPT/CLEAN)" -f $ctx.ToInt64(), $r
```

**失败分支**：`Add-Type` 报 `Cannot add type. The language mode is restricted` 说明处于 CLM，改用编译好的探针 exe；`ctx=0x0` 说明 `AmsiInitialize` 失败，直接印证"AMSI 已被破坏"，无需继续看 provider。

### Step 3 判定权限与保护状态

**目的**：确认"改 HKLM 是否真的可行"，避免把时间花在会被 `Access denied` 挡住的路线上。

**命令**：

```powershell
try { Get-MpComputerStatus | Select-Object IsTamperProtected, AMSIProviderVersion, AntivirusEnabled } catch { 'Defender module unavailable' }
$acl = Get-Acl 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
$acl.Access | Where-Object { $_.RegistryRights -match 'SetValue|WriteKey' } | Select-Object IdentityReference, RegistryRights, AccessControlType
whoami /groups | Select-String -Pattern 'S-1-16-12288|S-1-16-16384|High Mandatory|System Mandatory'
```

**失败分支**：`Get-MpComputerStatus` 报 `The term ... is not recognized` 说明 Defender 模块被移除或系统非 Windows 客户端，改查 `sc query WinDefend`；若 `IsTamperProtected` 为 True 而当前不是 SYSTEM，写操作会返回 `Requested registry access is not allowed`，此路在当前会话不可行。

### Step 4 在隔离环境验证注册面

**目的**：确认"注册两跳"的结构与生效边界（是否新进程生效、是否受视图影响），而不是产出可用载荷。

**命令**：

```powershell
$lab = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{00000000-0000-0000-0000-00000000LAB0}'
$clsid = Split-Path $lab -Leaf
New-Item -Path $lab -Force | Out-Null
New-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Name '(default)' -Value 'C:\lab\provider.dll'
Set-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Name 'ThreadingModel' -Value 'Both'
reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /reg:32
reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /reg:64
```

这条命令只搭结构，不提供任何扫描逻辑；`provider.dll` 是示例路径，缺少可加载的 in-proc COM 服务时 AMSI 会拒绝它，正好用来观察"加载失败"的行为。**失败分支**：`New-Item` 报 `Requested registry access is not allowed` 说明自保护拦住了；`reg query /reg:32` 看不到刚建的项，说明写进了 64 位视图，32 位宿主不会生效。

### Step 5 检测侧复核

**目的**：确认这次改动在防守方视角留下什么，形成可交付结论。

**命令**：

```powershell
$since = (Get-Date).AddMinutes(-15)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=12,13,14; StartTime=$since} -EA SilentlyContinue |
  Where-Object { $_.Message -match 'AMSI' } |
  Select-Object Id, TimeCreated, @{n='Target';e={$_.Properties[4].Value}}
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117; StartTime=$since} -EA SilentlyContinue |
  Select-Object Id, TimeCreated, @{n='Threat';e={$_.Properties[1].Value}} -First 5
```

**失败分支**：Sysmon 未安装时第一条返回空，改用 `Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'` 确认；1116 计数为 0 有两种解释——没有恶意内容，或 provider 面已经失效，需要用 Step 2 的探针区分。

## 常见变体与绕过

1. **追加一个"永远 NOT_DETECTED"的 provider** → 结构上可行，但因结果取最大严重度而**无效**；与主线的差异是"多做一步却没有任何收益"。
2. **删除 Defender provider 注册项** → 唯一能真正让聚合变干净的路径；条件是关掉自保护（或进安全模式），且会在 Sysmon 12 里留下 `KeyDelete`。
3. **把 `InprocServer32` 改指向代理 DLL** → 保留合法签名外观，由代理转发到真实实现；条件是要有可写的签名 DLL 与导出兼容性，风险是签名校验覆盖到节区。
4. **只写 WOW6432Node 视图** → 仅影响 32 位宿主（`SysWOW64` 下的 `powershell.exe`、部分 `wscript`）；与主线差异是覆盖面减半，检测上也只看 32 位模块列表。
5. **HKCU 覆盖尝试** → AMSI 不读用户配置，注册在 HKCU 完全不生效；列出来是为了排除这条常见误判。
6. **让 `InprocServer32` 指向不存在的路径** → provider 加载失败，`AmsiInitialize` 可能整体失败，宿主若 fail-open 则形成"扫描关闭"；条件依赖宿主对 HRESULT 的处理，新版宿主会告警。
7. **provider 的 `Scan` 返回 `E_FAIL`** → 扫描出错而非"干净"，宿主行为与返回 `NOT_DETECTED` 不同；多数实现会降级为放行但记遥测。
8. **provider `Scan` 内阻塞/死锁** → AMSI 在宿主线程同步调用，可能直接把宿主挂死；这不是绕过而是自伤，仅用于研究调用模型。
9. **目标进程根本不加载 `amsi.dll`** → provider 面不存在，与主线差异是"没有可攻击的对象"，此时只剩脚本宿主层。
10. **转用 WDAC/CI 白名单外的宿主** → 相当于绕过"provider 会被加载"的前提，属于执行面选择而非 provider 篡改。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/用法 |
| --- | --- | --- |
| `reg query` | 查两跳注册与视图差异 | `/s`、`/reg:32`、`/reg:64`、`/ve` |
| `Get-AuthenticodeSignature` | 判断 provider DLL 签名 | `-FilePath`，看 `Status`/`SignerCertificate` |
| `Get-MpComputerStatus` | 自保护与 AV 状态 | `IsTamperProtected`、`AMSIProviderVersion` |
| `Autoruns` | COM 注册项总览 | `Options > Hide Signed` 后看 CLSID |
| `Process Monitor` | 观察 provider 加载与注册表读取 | 过滤 `Path contains AMSI` |
| `Process Explorer` | 看宿主进程里被加载的 DLL | 勾选 `View > Lower Pane > DLLs` |
| `AMSITrigger` | 静态定位会被 AMSI 命中的串 | `-i target.ps1 -f 3` |
| `Sysmon` | 12/13/14 与 7 | `-c config.xml` |
| `wevtutil` | 导出 Defender/PS 日志 | `qe ... /f:text` |
| `x64dbg` | 断 `amsi!AmsiScanBuffer` 看调用栈 | 在 `amsi.dll` 导出下断 |
| `API Monitor` | 观察扫描调用序列 | 过滤 `amsi.dll` |
| `PowerShell` | 探针与姿态枚举 | 见 Step 2 与下方脚本 |

```powershell
# amsi-posture.ps1 —— AMSI provider 姿态 + 双视图比对 + 签名检查
# 用法: powershell -NoProfile -File amsi-posture.ps1
# 输出: 每个 provider 的 CLSID/DLL/签名/是否在 32 位视图可见；末尾给出自保护状态
$ErrorActionPreference = 'SilentlyContinue'

function Get-Providers([switch]$Wow32) {
    $key = if ($Wow32) { 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers' }
           else        { 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' }
    $items = @(Get-ChildItem $key)
    if ($items.Count -eq 0) { return @() }
    foreach ($it in $items) {
        $clsid = $it.PSChildName
        $clsKey = if ($Wow32) {
            "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$clsid\InprocServer32"
        } else {
            "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
        }
        $dll = (Get-ItemProperty $clsKey).'(default)'
        [pscustomobject]@{
            CLSID  = $clsid
            DLL    = $dll
            Exists = if ($dll) { Test-Path $dll } else { $false }
            Sig    = if ($dll -and (Test-Path $dll)) {
                         (Get-AuthenticodeSignature $dll).Status.ToString()
                     } else { 'N/A' }
            View   = if ($Wow32) { 'x86' } else { 'x64' }
        }
    }
}

$all = @(Get-Providers) + @(Get-Providers -Wow32)
if ($all.Count -eq 0) {
    'no AMSI provider keys found (AMSI may never have initialized)'
} else {
    $all | Sort-Object CLSID | Format-Table -AutoSize
}

$tp = (Get-MpComputerStatus).IsTamperProtected
"TamperProtected = $(if ($null -ne $tp) { $tp } else { '<unknown>' })"
"amsi.dll loaded in this host = $([bool](Get-Process -Id $PID).Modules.Where({ $_.ModuleName -ieq 'amsi.dll' }))"
```

脚本只读注册表与文件，不写任何键；`SilentlyContinue` 让不存在的视图返回空数组而不是报错，`$all.Count -eq 0` 用于区分"系统没有 provider"与"两个视图都没读到"。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只加 provider 不处理真实 provider | 扫描仍返回 `0x8000` | 用 Step 2 的测试串跑一次，看 `result` |
| 写 HKCU 期望生效 | 注册项存在但扫描行为不变 | `reg query HKCU\SOFTWARE\Microsoft\AMSI /s` 后对比探针结果 |
| 32/64 视图写错 | 只有一半宿主受影响 | `reg query ... /reg:32` 与 `/reg:64` 各查一次 |
| 改完不重启宿主 | 当前进程行为不变 | 新起 `powershell.exe` 再跑探针 |
| 无签名 DLL 被 CI 拒绝 | provider 不在模块列表里 | `(Get-Process).Modules` 或 Sysmon 7 查加载 |
| 自保护下写键失败 | `Requested registry access is not allowed` | `Get-MpComputerStatus \| Select IsTamperProtected` |
| GUID 格式错（缺花括号/大小写） | `REGDB_E_CLASSNOTREG (0x80040154)` | `[guid]::Parse($clsid)` 先校验格式 |
| 假设 `AmsiScanBuffer` 返回结论 | 看到 HRESULT 为 `S_OK` 就以为放行 | 结论在 `out AMSI_RESULT`，`S_OK` 只代表调用成功 |
| 把 `E_INVALIDARG` 当"干净" | 探针 `result` 未被写入，读到 0 | 调用前显式初始化 `$r = -1`，看是否被修改 |

## 进阶方向

1. **IAmsiStream 的完整握手**：读 `IAmsiStream::GetAttribute`/`Read` 的顺序约定，理解 provider 为什么可以在 `Scan` 里只读前 N 字节做启发式——这决定了伪造实现的行为边界。
2. **自保护与 ACL**：用 `Get-Acl` 对比开启/关闭 Tamper Protection 时 `AMSI\Providers` 与 `Classes\CLSID` 的 DACL 差异，搞清"哪一层拒绝"而不是笼统说"被保护"。
3. **AMSI 的 ETW 面**：`Microsoft-Antimalware-Scan-Interface` provider 的事件字段（宿主名、内容名、结果、耗时）如何与 1116 关联，是"provider 被换"最可靠的旁证。
4. **跨宿主差异**：对比 PowerShell 5.1、`cscript`、.NET `Assembly.Load`、Office VBA 四类宿主的 AMSI 初始化时机与失败处理，找"失败即放行"的宿主。

## 参考来源

- [Antimalware Scan Interface (AMSI) portal](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) （访问于 2026-12-13）
- [IAntimalwareProvider interface](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nn-amsi-iantimalwareprovider) （访问于 2026-12-13）
- [AmsiScanBuffer function](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer) （访问于 2026-12-13）
- [AmsiInitialize function](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiinitialize) （访问于 2026-12-13）
- [InprocServer32 registry key](https://learn.microsoft.com/en-us/windows/win32/com/inprocserver32) （访问于 2026-12-13）
- [Tamper protection for security settings](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection) （访问于 2026-12-13）
- [Sysmon — Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [AMSITrigger — RythmStick](https://github.com/RythmStick/AMSITrigger) （访问于 2026-12-13）
