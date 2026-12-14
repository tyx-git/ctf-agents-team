---
title: CTF Misc - Network Provider 登录期加载
categories: ["misc"]
topics:
  - network-provider
  - providerorder
  - nplogonnotify
  - mpr
  - logon-persistence
signals:
  - "Control\\NetworkProvider\\Order 的 ProviderOrder 多出非标准项，且顺序把它排在 LanmanWorkstation 之前"
  - "Services\\<名字>\\NetworkProvider 的 ProviderPath 指向 %TEMP%、用户目录或非 System32 路径"
  - "Sysmon 7 记录 explorer.exe、svchost.exe 或 mpnotify.exe 加载 mpr.dll 之外的自定义 DLL"
  - "登录后数秒内出现 DLL 加载，父链可追到 winlogon，而用户尚未启动任何程序"
  - "net use 或访问 UNC 路径时 Process Monitor 里出现未知 provider 的 NPGetCaps 调用"
  - "存在 NetworkProvider 子键但对应服务没有可执行体，服务管理器里看不到可启动的映像"
  - "SysWOW64 下出现同名 32 位 provider DLL，而系统主体是 64 位"
  - "Security 4624 登录类型 2/10 之后立刻有 DLL 落地或网络连接，二者时间差在秒级"
load_when: "加载本文的条件：题目给出 NetworkProvider 注册表键、mpr.dll 加载记录、登录后立即执行的 DLL，或要求判断「登录期加载」与普通 DLL 旁加载的差别时。"
---

# CTF Misc - Network Provider 登录期加载

> **适用版本**：Windows 10 1809–11 25H2（`ProviderOrder` 与 `Services\<名>\NetworkProvider` 结构未变）；Server 2019/2022/2025 同构；Windows 11 24H2 起默认不再安装 SMB1 组件，影响依赖旧重定向器的 provider。
> **最后更新**：2026-12-14
> **覆盖**：MPR 与 ProviderOrder 的三层结构、`NPLogonNotify` 登录通知链、导出契约与位宽约束、WNet 触发面、凭据捕获原理（只讲结构与约束）、取证与清理。
> **参考**：Microsoft Learn 的 Network Provider 与 `NPLogonNotify` 文档、MITRE ATT&CK T1556.008、2020 年 NPPSpy 公开实现、2024–2026 的 SMB1 移除说明。
> **边界**：与 `knowledge/misc-windows-dll-sideloading.md` 的 DLL 搜索顺序与旁加载、`knowledge/misc-registry-hive-deep.md` 的注册表 hive 离线解析分工：它们讲「同名 DLL 怎么被优先加载」和「hive 怎么离线读」，本文讲「mpr.dll 按 ProviderOrder 主动加载 provider DLL」这一条登录期链路。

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

1. **顺序键被改**：`HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order` 的 `ProviderOrder` 值里出现陌生名字，或被插到 `LanmanWorkstation` 之前——顺序决定谁先拿到枚举与登录通知。
2. **ProviderPath 异常**：`HKLM\SYSTEM\CurrentControlSet\Services\<名字>\NetworkProvider` 的 `ProviderPath` 指向 `%TEMP%`、`%APPDATA%`、`C:\ProgramData` 或带空格的可写目录，而不是 `%SystemRoot%\System32\`。
3. **加载记录**：Sysmon 7 里 `explorer.exe`、`svchost.exe`、`mpnotify.exe` 的 `ImageLoaded` 出现非微软签名的 `*.dll`，且该 DLL 的导出表含 `NPGetCaps`。
4. **登录后即执行**：`Security` 4624 类型 2（交互）或 10（远程交互）之后 1–10 秒内有 DLL 落地或外联，而用户尚未启动任何程序。
5. **无服务体**：注册表有 `NetworkProvider` 子键，但 `Services\<名字>` 下没有 `ImagePath`，`sc query` 报服务不存在——provider 不需要服务主体，只有子键就够了，这是与 ServiceDll 的关键差异。
6. **WNet 触发**：执行 `net use \\host\share` 或浏览 UNC 路径时，Procmon 里出现目标 DLL 的 `Load Image`，调用栈经过 `mpr.dll` 的 `NPGetCaps`/`NPAddConnection`。
7. **位宽残留**：`C:\Windows\SysWOW64\` 下出现与 System32 同名的 provider DLL，时间戳晚于安装时间；说明投放者不确定哪个位宽的进程会先加载。
8. **登录脚本被劫持**：`NPLogonNotify` 的返回可带登录脚本，若日志里出现异常的 `\\host\netlogon\*.bat` 执行而 GPO 并未配置，可反向指向 provider。
9. **枚举顺序变化**：`net view`、`Get-PSDrive` 或资源管理器「网络」节点加载变慢/报错，说明某个 provider 的 `NPGetCaps` 返回了异常能力位。
10. **清理残影**：DLL 被删但 `ProviderOrder` 仍引用该名字，`mpr.dll` 每次枚举都会尝试加载并失败，事件里表现为重复的模块未找到。

## 核心知识点

### 三层结构：ProviderOrder、Services 键、mpr.dll

Windows 的网络重定向是**多 provider** 模型：`mpr.dll`（Multiple Provider Router）负责把 `WNet*` 调用分发给已注册的 provider。三处结构缺一不可：

| 位置 | 作用 | 典型值 |
| --- | --- | --- |
| `Control\NetworkProvider\Order` | 声明加载顺序，值为逗号分隔的 provider 名 | `RDPNP,LanmanWorkstation,webclient` |
| `Services\<名字>\NetworkProvider` | 声明 provider 本体 | `DeviceName`、`Name`、`ProviderPath`、`Class` |
| `%SystemRoot%\System32\mpr.dll` | 路由器与本进程加载器 | 由系统组件按需加载 |

以 `LanmanWorkstation` 为例，`NetworkProvider` 子键里通常有 `DeviceName=\Device\LanmanRedirector`、`Name=Microsoft Windows Network`、`ProviderPath=%SystemRoot%\System32\ntlanman.dll`（具体值以本机 `reg query` 为准）。`RDPNP` 对应 `rdpnp.dll`，`webclient` 对应 WebDAV 重定向器，服务默认手动启动。

关键点：**`ProviderOrder` 里列出的每个名字都会在枚举时被解析成 `Services\<名字>\NetworkProvider\ProviderPath` 并加载**。这意味着「注册一个 provider」只需要两处注册表 + 一个 DLL，不需要服务、不需要驱动、不需要计划任务。

### 登录时的调用链：Winlogon → MPR → NPLogonNotify

`NPLogonNotify` 是 provider 的登录通知入口，微软文档的描述是「MPR 调用该函数通知凭据管理器发生了登录事件，允许其返回登录脚本」。实测链路：

1. 用户完成交互登录，`winlogon.exe` 建立会话。
2. 登录通知阶段，MPR 依次通知 `ProviderOrder` 里的 provider（历史实现经由 `mpnotify.exe` 在用户上下文完成，现代版本的具体宿主以 Procmon 实测为准）。
3. 每个 provider 的 `NPLogonNotify` 被调用，入参带登录 LUID 与**已解密的交互登录凭据结构**（`MSV1_0_INTERACTIVE_LOGON` / `KERB_INTERACTIVE_LOGON` 一类，类型由入参指明），函数可返回登录脚本路径。
4. provider 返回后，登录继续；返回值非 0 或抛异常可能拖慢甚至破坏登录。

这就是「登录期加载」的本质：不是劫持某个文件，而是**注册进一个登录时必然被遍历的链表**。也因此它同时是持久化面与凭据面——拿到明文口令只是因为函数入参里本来就有。

### 导出契约与位宽约束

provider DLL 至少要导出：

- `NPGetCaps`：能力查询，MPR 用它判断该 provider 支持哪些 `WNet` 操作；缺失会被直接跳过。
- `NPLogonNotify`：登录通知，登录期链路的核心。
- `NPPasswordChangeNotify`：口令变更通知，改密时被调用。

其余 `NPAddConnection`、`NPGetConnection`、`NPEnumResource` 等按能力位实现，返回 `WN_BAD_*` 表示不支持即可。**只实现 `DllMain` 不够**：MPR 会用 `GetProcAddress` 找 `NPGetCaps`，找不到就不认为它是 provider，DLL 可能被 `LoadLibrary` 后立即 `FreeLibrary`——但 `DllMain` 已经执行过，这一点在取证上仍是「加载过」的证据。

位宽是硬约束：`ProviderPath` 指向的 DLL 必须与**加载它的进程**位宽一致。64 位 `explorer.exe` 加载 32 位 DLL 会失败（`193`，`ERROR_BAD_EXE_FORMAT`），反过来也一样。历史实现之所以强调 32 位，是因为早期登录通知宿主是 32 位进程；现代系统上两个位宽都可能被加载，投放时常见做法是两处各放一份同名 DLL。

### WNet 触发面：为什么 `net use` 也会加载 provider

除了登录，任何 `WNet*` 调用都会让 `mpr.dll` 在当前进程里遍历 provider：

- `net use \\host\share` → `WNetAddConnection2` → `mpr!NPAddConnection`。
- 资源管理器展开「网络」→ `WNetOpenEnum` / `WNetEnumResource` → `NPGetCaps` + 枚举函数。
- `Get-PSDrive`、`net view`、`subst` 的 UNC 解析路径同样走 MPR。

这带来两个后果：一是 provider 的 DLL 会出现在**大量不同进程**里（explorer、cmd、powershell、svchost），形成「同一 DLL 被多进程加载」的强特征；二是即使登录时没触发，用户一个 `net use` 也能引爆。反过来，如果题目里只有一个进程加载了该 DLL，说明投放者只实现了登录路径。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 注册表结构 | 仍然成立（2023–2026） | `ProviderOrder` 与 `Services\<名>\NetworkProvider` 在 10/11 全系未变，Server 2019–2025 同构 |
| L2 登录通知链 | 条件可用 | `NPLogonNotify` 仍被调用，但宿主进程与位宽随版本变化；凭据结构是否带明文取决于登录类型（交互/网络/远程交互） |
| L3 WNet 枚举触发 | 仍然成立 | `net use`、UNC 浏览、`WNetOpenEnum` 都会加载 provider，是最稳定的触发面 |
| L4 明文口令捕获 | 条件可用 | 仅交互登录路径的入参含可解出的口令；凭据类型、Credential Guard、登录方式都会影响 |
| L5 单点注册即隐蔽 | 窗口收窄（2024–2026） | `ProviderOrder` 写入与「多进程加载同一非系统 DLL」已是通用检测项，注册动作本身很难不被记录 |
| L6 依赖 SMB1 的旧 provider | 已失效 | Windows 11 24H2 起默认不再安装 SMB1 组件，依赖旧重定向器行为的 provider 会失效 |
| L7 仅历史题 | 仅历史题 | GINA/winlogon notify 时代的「登录即执行」写法；现代镜像上只剩取证价值 |

判断顺序：先确认 `ProviderOrder` 可写（管理员），再看目标位宽（`SysWOW64` 是否存在同名 DLL），最后看 EDR 是否有「provider 目录外 DLL 被 explorer 加载」的规则。三项全过才谈得上稳定。

### 取证面：键、模块、登录事件与栈

- **注册表**：`ProviderOrder` 的完整值与顺序（Sysmon 13）、`NetworkProvider` 子键的四个值（`ProviderPath` 最关键）。
- **模块**：Sysmon 7 里同一 DLL 被多进程加载，且路径不在 `System32`；`Get-Process -Module` 在 explorer 里能看到。
- **登录事件**：`Security` 4624 类型 2/10 的时间点与 DLL 首次加载时间的差值；类型 3（网络）不会触发交互式登录通知。
- **调用栈**：Procmon 的 `Load Image` 栈里有 `mpr.dll` → `NPGetCaps`，这是与「DLL 旁加载」最直接的区别。
- **派生证据**：`NPLogonNotify` 返回登录脚本时，会出现 `netlogon` 共享访问；provider 若做网络回连，`netstat`/`Sysmon 3` 的时间点紧贴登录。

## 攻击链与解题流程

### Step 1：枚举现有 provider 与顺序

**目的**：建立基线，分清系统 provider（`RDPNP`、`LanmanWorkstation`、`webclient`）与后来注册的项。

**命令**：

```powershell
# 只读：顺序与每个 provider 的声明
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' |
  Select-Object -ExpandProperty ProviderOrder
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
  ForEach-Object {
    $np = Join-Path $_.PSPath 'NetworkProvider'
    if (Test-Path $np) {
      [pscustomobject]@{
        Service  = $_.PSChildName
        Device   = (Get-ItemProperty $np -Name DeviceName -ErrorAction SilentlyContinue).DeviceName
        Path     = (Get-ItemProperty $np -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath
      }
    }
  }
```

```powershell
# 只读：当前已加载 mpr 的进程，作为「谁会加载 provider」的基线
Get-Process | Where-Object { $_.Modules.ModuleName -contains 'mpr.dll' } |
  Select-Object Id, ProcessName
```

**失败分支**：

- `Get-ItemProperty` 报 `Property ProviderOrder does not exist`：精简镜像删除了该值，`mpr` 会退化为只认内置 provider，此时注册项无效。
- 枚举很慢或报 `The network path was not found`：某个 provider 的 `NPGetCaps` 卡住/异常，先按顺序逐个禁用定位。
- 32 位 PowerShell 下看不到 `webclient`：读到了 WOW64 视图，换 64 位宿主。

### Step 2：准备 provider 探针 DLL

**目的**：验证「注册后会被加载」这一事实，先不实现任何凭据逻辑。

**命令**：

```c
// 探针：只满足 MPR 的导出契约，加载时记录一次，不处理凭据
#include <windows.h>
DWORD WINAPI NPGetCaps(DWORD ndex) { return 0; }              // 0 = 不支持任何能力
DWORD WINAPI NPLogonNotify(PLUID id, LUID *auth, /*...*/ void *p) {
    // 只记录「被调用了」，不读取、不保存入参
    return 0;                                                  // 0 = 不返回登录脚本
}
DWORD WINAPI NPPasswordChangeNotify(/*...*/ void *p) { return 0; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
```

```powershell
# 只读：核对导出名与位宽（dumpbin 需 VS 开发者环境）
dumpbin /exports .\probe.dll | Select-String 'NPGetCaps|NPLogonNotify|NPPasswordChangeNotify'
```

**失败分支**：

- `dumpbin` 看不到 `NPGetCaps`：导出用了 C++ 修饰名，需 `extern "C"` + `.def` 文件，否则 MPR 找不到。
- 编译成 x86 却放在 64 位进程会加载的路径：`LoadLibrary` 返回 `193`，Sysmon 7 里没有记录，只有进程日志里的失败。
- `NPLogonNotify` 里做耗时操作（网络、文件锁）：登录被拖慢，可能出现「登录后黑屏数十秒」的典型现象。

### Step 3：注册 provider（两处键 + DLL 落盘）

**目的**：把顺序项、声明项、文件三者就位，并保留每一步的可核对证据。

**命令**：

```powershell
# 需管理员：先建 provider 声明，再改顺序（顺序键是唯一入口）
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\ProbeNP\NetworkProvider'
New-Item -Path $svc -Force | Out-Null
Set-ItemProperty $svc -Name DeviceName   -Value '\Device\ProbeNP' -Type String
Set-ItemProperty $svc -Name Name         -Value 'Probe Network'  -Type String
Set-ItemProperty $svc -Name ProviderPath -Value '%SystemRoot%\System32\probe.dll' -Type ExpandString
Get-ItemProperty $svc
```

```powershell
# 只读核对：顺序值当前内容（改之前先备份）
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order').ProviderOrder
```

**失败分支**：

- `Set-ItemProperty` 报 `Requested registry access is not allowed`：`Order` 键 ACL 被收紧，需要 TrustedInstaller 或管理员完整令牌。
- 顺序里加了名字但枚举无变化：`ProviderOrder` 是 `REG_SZ` 而非 `REG_EXPAND_SZ`，或名字与 `Services` 下的键名大小写/拼写不一致。
- 写入 `ProviderPath` 用了相对路径：MPR 按 `LoadLibrary` 搜索顺序解析，可能加载到 `System32` 里的同名空壳，表现为「注册成功但不执行」。

### Step 4：触发登录期加载

**目的**：区分「登录通知触发」与「WNet 枚举触发」，两者的时间点与宿主完全不同。

**命令**：

```powershell
# 触发 A：注销再登录（会走 NPLogonNotify）；
# 触发 B：不注销，直接做一次 UNC 访问（会走 NPGetCaps/NPAddConnection）
net use \\127.0.0.1\IPC$ /user:test test 2>&1 | Out-String
```

```powershell
# 只读：确认 DLL 是否进了 explorer / svchost
Get-Process explorer,svchost -Module -ErrorAction SilentlyContinue |
  Where-Object { $_.ModuleName -eq 'probe.dll' } |
  Select-Object ModuleName, FileName, @{n='Proc';e={$_.ModuleName}}
```

**失败分支**：

- `net use` 报 `系统找不到指定的网络路径`（53）：provider 已加载但 `NPAddConnection` 返回不支持，属预期，不能据此判定「没加载」。
- DLL 只在 explorer 里、登录后没有任何加载：说明只走通了 WNet 路径，`NPLogonNotify` 未被调用（宿主位宽不匹配或顺序未生效）。
- 登录后立刻被踢出/黑屏：`NPLogonNotify` 返回值异常或阻塞，先改成直接 `return 0`。

### Step 5：取证对账与回滚

**目的**：把「顺序值、ProviderPath、模块加载、登录事件」四条线对齐，并确认回滚后残留。

**命令**：

```powershell
# 只读：四条线
$p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order').ProviderOrder
"ProviderOrder=$p"
Get-WinEvent -LogName Security -MaxEvents 200 |
  Where-Object { $_.Id -eq 4624 -and $_.Message -match '登录类型:\s+(2|10)' } |
  Select-Object TimeCreated, Id
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object { $_.Id -in 7031,7036,7045 } | Select-Object TimeCreated, Id
```

```powershell
# 回滚：先改顺序，再删声明与文件（顺序键是唯一入口）
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' `
  -Name ProviderOrder -Value 'RDPNP,LanmanWorkstation,webclient' -Type String
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\ProbeNP' -Recurse -Force
Remove-Item 'C:\Windows\System32\probe.dll' -Force
```

**失败分支**：

- 回滚顺序值后仍被加载：DLL 已在 explorer 里映射，需重启 explorer 或注销；单纯改键不会卸载已加载模块。
- 删 DLL 报「正在使用」：`mpr` 已把模块映射进多个进程，需按 PID 结束或重启。
- `ProviderOrder` 被写成空值：`mpr` 退化为只认内置 provider，网络位置/映射盘功能异常——改前务必备份原值。

## 常见变体与绕过

### 变体 1：只注册不实现 `NPLogonNotify`

只导出 `NPGetCaps`，靠 `net use`/UNC 浏览触发加载。机制差异：不碰登录链，加载时机由用户动作决定；检测差异是「DLL 出现在 explorer 而非登录期宿主」。

### 变体 2：双位宽同时投放

在 `System32` 与 `SysWOW64` 各放一份同名 DLL。机制差异：无论 32/64 位进程都命中；检测差异是「两份文件时间戳几乎相同」，且都能在对应进程里看到加载。

### 变体 3：复用系统 provider 名字

把 `ProviderPath` 指向自己的 DLL，名字仍是 `LanmanWorkstation`。机制差异：`ProviderOrder` 看不出异常；检测差异是 `ProviderPath` 值变化与文件签名不符，只能靠注册表值 diff 发现。

### 变体 4：顺序置前

把自己插到 `ProviderOrder` 第一位，让 MPR 先问它。机制差异：能优先拿到枚举与登录通知；检测差异是顺序值 diff，单看集合内容会漏。

### 变体 5：返回登录脚本

`NPLogonNotify` 返回一个 `\\host\netlogon\x.bat` 路径，让系统在登录后自动执行。机制差异：不落文件到本地，执行体在网络侧；检测差异是 `netlogon` 共享访问与 GPO 配置不一致。

### 变体 6：借凭据做横向

在 `NPLogonNotify` 拿到交互登录凭据后直接用于 SMB/WMI。机制差异：不需要落盘凭据；检测差异是「登录后立即出现 4624 类型 3/4648」，来源是同一台主机。

### 变体 7：清理顺序值、保留 DLL

只从 `ProviderOrder` 移除，DLL 与 `Services` 键不动。机制差异：不再自动加载，但 `net use` 仍可能按名字找到；检测差异是「键在、顺序无」，典型的半清理态。

### 变体 8：用 `Class` 伪装成凭据管理器

把 `Class` 值设成与凭据管理器一致，使注册项看起来像认证组件。机制差异：语义伪装；检测差异只能靠 `ProviderPath` 与 DLL 导出表。

### 变体 9：叠加 DLL 旁加载

provider 只负责被加载，真正的逻辑放在同目录旁加载依赖里。机制差异：主 DLL 签名正常；检测差异是「provider 目录出现额外 DLL」，需要目录级 diff。

### 变体 10：SMB1 时代的旧 provider 移植

把依赖旧重定向器行为的实现搬到现代系统。机制差异：24H2 起 SMB1 组件默认不安装，旧路径直接失效；检测差异是「注册项在、加载失败」，只能作为历史题素材。

## 工具与脚本模板

1. **reg.exe / PowerShell 注册表提供程序**：`reg query HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order`。
2. **Process Monitor**：过滤 `Operation is Load Image` 且 `Path contains mpr.dll` 或目标 DLL，抓真实加载栈。
3. **Process Explorer**：在 explorer.exe 的模块列表里找非系统 DLL，看 `Company Name` 与路径。
4. **Sysmon**：事件 7（ImageLoad）、12/13（注册表写）、3（网络连接），三线组合。
5. **API Monitor**：挂 `mpr.dll` 的 `WNet*` 与 `NPGetCaps`，看调用顺序与返回码。
6. **dumpbin /exports**：核对 `NPGetCaps`、`NPLogonNotify`、`NPPasswordChangeNotify` 是否存在且未修饰。
7. **sigcheck**：校验 provider DLL 的签名者与版本，定位非微软模块。
8. **PE-bear / CFF Explorer**：看导出表与 Machine 字段（位宽）。
9. **`net use` / `WNetAddConnection2`**：最轻量的触发面，不需要重启或注销。
10. **Event Viewer**：`Security` 的 4624（类型 2/10）与 `System` 的 7036/7045 做时间对齐。
11. **Windows SDK `npapi.h`**：provider 导出与能力位的权威定义，版本间有差异。
12. **只读核查脚本**（PowerShell，仅枚举与校验）：

```powershell
# 只读：顺序值、provider 声明、文件存在性、签名、加载进程
$order = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' `
          -ErrorAction SilentlyContinue).ProviderOrder
"ProviderOrder = $order"
foreach ($n in ($order -split ',')) {
  $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider"
  if (Test-Path $k) {
    $pp = (Get-ItemProperty $k -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath
    $full = [Environment]::ExpandEnvironmentVariables($pp)
    [pscustomobject]@{
      Name = $n; ProviderPath = $pp; Exists = (Test-Path $full)
      Signer = if (Test-Path $full) { (Get-AuthenticodeSignature $full).Status } else { 'n/a' }
    }
  } else {
    [pscustomobject]@{ Name = $n; ProviderPath = '(missing key)'; Exists = $false; Signer = 'n/a' }
  }
}
```

> 脚本只读注册表值、展开环境变量并校验文件与签名，不写键、不加载 DLL、不做网络访问。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 只建 `NetworkProvider` 子键就以为生效 | 枚举无变化、DLL 不加载 | 真正入口是 `ProviderOrder` 的顺序值 | 读 `Order` 键确认名字在其中 |
| 以为 provider 是服务 | `sc query` 报不存在 | provider 只需子键，不需要服务体 | 看 `Services\<名>` 下是否有 `NetworkProvider` 子键 |
| 位宽错配 | 加载失败、无 Sysmon 7 记录 | 32/64 位进程只能加载同宽 DLL | `dumpbin /headers` 看 Machine，与宿主进程对齐 |
| 导出名被 C++ 修饰 | MPR 认为不是 provider | 缺 `extern "C"` 或 `.def` | `dumpbin /exports` 看到的是裸名而非 `?NPGetCaps@@` |
| 相对路径写 `ProviderPath` | 加载到 `System32` 的同名空壳 | 按 `LoadLibrary` 搜索顺序解析 | 写完整 `%SystemRoot%\System32\...` 并展开核对 |
| 用类型 3 登录验证登录通知 | `NPLogonNotify` 从不触发 | 网络登录不走交互式登录通知链 | 用 4624 的类型 2/10 场景，或直接 `net use` 验证 WNet 路径 |
| 改回顺序值后 DLL 仍在 | 进程里仍能看到模块 | 已加载模块不会因改键卸载 | 重启 explorer/注销后再核对 |
| 把 `mpr.dll` 当异常模块 | 大量进程都加载它 | `mpr.dll` 是系统组件 | 只看非系统路径的 provider DLL |

## 进阶方向

- **登录通知宿主实测**：用 Procmon 抓登录期 `mpr.dll` 的调用栈，确认当前版本由哪个进程加载 provider，以及位宽。
- **凭据结构的版本差异**：研究 `NPLogonNotify` 入参在交互/远程交互/智能卡登录下的类型差异，判断哪些场景根本没有明文。
- **顺序值的解析细节**：验证 `ProviderOrder` 中重复项、空项、大小写不一致时 `mpr` 的行为，形成投放失败排查表。
- **与 Credential Guard 的关系**：分析 VBS 保护下凭据是否还会出现在 provider 入参里，确定 2023–2026 的有效边界。
- **CTF 出题**：给一份只有 `ProviderOrder` 与登录事件的镜像，要求选手判断「是 provider 还是登录脚本」——区别在于是否存在 `mpr` 加载栈。

## 参考来源

1. [Microsoft Learn — NPLogonNotify function (npapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/npapi/nf-npapi-nplogonnotify)（访问于 2026-12-14）
2. [Microsoft Learn — NPGetCaps function (npapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/npapi/nf-npapi-npgetcaps)（访问于 2026-12-14）
3. [Microsoft Learn — Network Providers](https://learn.microsoft.com/en-us/windows/win32/secauthn/network-providers)（访问于 2026-12-14）
4. [MITRE ATT&CK — T1556.008 Network Provider DLL](https://attack.mitre.org/techniques/T1556/008)（访问于 2026-12-14）
5. [gtworek/NPPSpy — network provider DLL proof of concept](https://github.com/gtworek/NPPSpy)（访问于 2026-12-14）
6. [Microsoft Learn — WNetAddConnection2 function](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection2w)（访问于 2026-12-14）
7. [Microsoft Learn — SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)（访问于 2026-12-14）
