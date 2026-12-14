---
title: CTF Misc - 打印处理器 DLL 加载
categories: ["misc"]
topics:
  - print-processor
  - spooler-persistence
  - t1547-012
  - printservice-logs
  - prtprocs
signals:
  - "注册表 Print\\Environments\\Windows x64\\Print Processors 下新增条目，Driver 值指向非 winprint.dll 的文件"
  - "C:\\Windows\\System32\\spool\\prtprocs\\x64 下出现非微软签名 DLL，mtime 与 spooler 重启时间对齐"
  - "Sysmon 7 记录 spoolsv.exe 加载的 Image 不在 prtprocs 目录，或签名缺失"
  - "驱动键 Drivers\\Version-3\\<驱动名> 的 Print Processor 值被改成自定义处理器名"
  - "System 日志 7036 显示 Print Spooler 反复启停，随后出现可疑 DLL 落地"
  - "spoolss 命名管道上出现 AddPrintProcessor 或 EnumPrintProcessors 的 RPC 调用"
  - "Windows 11 24H2+ 启用 Windows Protected Print 后处理器键仍在，但 spoolsv 不再加载该 DLL"
  - "提交打印作业后 spoolsv.exe 模块列表出现用户可写目录的 DLL，作业卡在 spooling 或直接失败"
load_when: "加载本文的条件：题目给出打印服务相关注册表、spoolsv.exe 模块列表、PrintService 事件，或要求判断「打印处理器持久化」在哪个版本成立、在哪个版本失效时。"
---

# CTF Misc - 打印处理器 DLL 加载

> **适用版本**：Windows 10 1809–11 25H2 的 x64/x86/ARM64 三套 Environments；Server 2019/2022/2025 同构；Windows 11 24H2 起 Windows Protected Print 为可选模式，会改变第三方组件的加载面。
> **最后更新**：2026-12-14
> **覆盖**：Print Processors 注册表布局、spoolsv.exe 加载时机、处理器 DLL 的导出契约、与端口监视器/打印驱动的差异、事件与目录对账、2023–2026 版本窗口。
> **参考**：Microsoft Learn 打印处理器与 Win32 打印 API 文档、MITRE T1547.012、Atomic Red Team 原子测试、2024–2026 的 Windows Protected Print 迁移说明。
> **边界**：与 `knowledge/misc-windows-dll-sideloading.md` 的 DLL 搜索顺序与旁加载、`knowledge/web-printer-ipp-web.md` 的 IPP 协议面分工：它们讲「DLL 怎么被找到」和「打印协议怎么被利用」，本文只讲「spoolsv.exe 按注册表加载处理器 DLL」这一条加载链及其取证。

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

1. **注册表新增项**：`HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\<名字>` 下出现 `Driver` 值，且文件名不是 `winprint.dll`；正常机器这份列表通常只有 `winprint` 一项。
2. **目录里多出文件**：`C:\Windows\System32\spool\prtprocs\x64` 下出现非 `winprint.dll` 的模块，`LastWriteTime` 晚于系统安装时间，且与 `spoolsv.exe` 的启动时间（System 7036）相差几秒。
3. **模块加载记录**：Sysmon 7（ImageLoad）里 `Image` 为 `spoolsv.exe`、`ImageLoaded` 指向 `prtprocs` 之外的路径，或签名状态为 `Unavailable`/`Expired`。
4. **驱动绑定点被改**：`...\Environments\Windows x64\Drivers\Version-3\<驱动名>` 的 `Print Processor` 值从 `winprint` 变成自定义名字，这是「让处理器被真正调用」的常用改法。
5. **spooler 抖动**：`Get-WinEvent -LogName System | Where-Object Id -eq 7036` 里 Print Spooler 在短时间内多次 `running`/`stopped`，而系统没有对应的打印驱动安装记录（7045 缺失）。
6. **RPC 面证据**：`\pipe\spoolss` 上出现 `RpcAddPrintProcessor` 一类调用（ETW 的 `Microsoft-Windows-RPC` 或 Procmon 的 named pipe 栈），说明投放用的是 API 而非直写注册表。
7. **作业路径异常**：提交作业后 `spoolsv.exe` 的模块列表多出用户可写目录的 DLL，作业在 `Spooling` 状态停留或报 `0x00000709`（打印机名错误）之外的通用错误。
8. **环境错位**：`Windows NT x86` 或 `Windows ARM64` 分支下出现条目，而当前系统只跑 x64 打印栈——这是跨架构投放失败留下的残留。
9. **Protected Print 差异**：Windows 11 24H2+ 开启 WPP 后，第三方处理器键存在但 `spoolsv.exe` 不再加载对应 DLL，`Get-Printer` 里只剩 IPP 类驱动。
10. **清理不彻底**：`prtprocs` 目录里的 DLL 被删，但 `Print Processors\<名字>` 键仍在，`EnumPrintProcessors` 返回名字而 `GetPrintProcessorDirectory` 找到的是空壳。

## 核心知识点

### Environments 三元组：Print Processors / Drivers / Ports

打印栈的注册表布局按**架构**分三套，键名固定为 `Windows x64`、`Windows NT x86`、`Windows ARM64`（ARM64 在 11 之后才常见）。每套下面至少有三个子面：

| 子键 | 作用 | 典型值 |
| --- | --- | --- |
| `Print Processors\<名字>` | 声明一个处理器，`Driver` 给 DLL 文件名 | `winprint` → `winprint.dll` |
| `Drivers\Version-3\<驱动名>` | 打印机驱动，`Print Processor` 指定用哪个处理器 | `Print Processor=winprint` |
| `Ports\<端口名>` | 端口，指向端口监视器 | `PortMonitor=Local Port` |

三者的关系是：**打印机（`Print\Printers\<名>`）→ 驱动 → 处理器 → 端口监视器**。攻击面在于前两层都可以被改写成「加载我的 DLL」，而第三层（端口监视器）是另一个独立的加载点，容易与本篇混淆。

`winprint.dll` 位于 `C:\Windows\System32\spool\prtprocs\x64\`（x86 在 `prtprocs\W32X86\`）。`GetPrintProcessorDirectory` 返回的就是这个目录，它按环境名取，不按系统位数取——这是跨架构投放最常踩的坑。

### 加载点：spoolsv.exe 在什么时候把 DLL 拉进来

打印处理器不是「开机无条件加载」的驱动，而是**按需解析**的库。`spoolsv.exe` 在下列时机调用 `LoadLibrary` 把处理器 DLL 载入自身地址空间：

1. spooler 启动后枚举打印环境，为已知处理器建立缓存（注册表项被读，但不一定加载 DLL）。
2. 打印作业提交、`PrintDocumentOnPrintProcessor` 被调用时，按驱动键的 `Print Processor` 找处理器并加载。
3. `EnumPrintProcessors` / `GetPrintProcessorCapabilities` 一类枚举 API 被调用时，spooler 需要拿能力信息，会实际加载。

MITRE 在 T1547.012 里的描述是「系统启动时由 spoolsv.exe 加载」，这与「spooler 服务启动 + 首次解析」在观测上等价：只要 spooler 是自动启动，重启主机后 DLL 就会进 `spoolsv.exe`。实操中更可靠的触发是重启 spooler 或提交一次作业，因为枚举缓存可能让纯注册表写入在短时间内不触发加载。

关键的实现细节：**加载即执行**。`LoadLibrary` 会跑 `DllMain`，因此即使一个导出都没实现，只要 DLL 能被解析，代码就已经执行；反之，导出缺失只会让后续作业失败，不影响首次执行。

### 处理器契约：导出函数与作业数据流

微软定义的打印处理器必须导出下列函数（名字与签名在 `printoem.h`/`winsplp.h` 一侧）：

- `OpenPrintProcessor`：作业开始时调用，返回处理器私有的上下文句柄。
- `PrintDocumentOnPrintProcessor`：核心，把假脱机文件（EMF/RAW）转成设备数据。
- `ClosePrintProcessor`：作业结束释放上下文。
- `EnumPrintProcessorDatatypesW`：声明支持的数据类型（`RAW`、`EMF`、`TEXT` 等）。
- `ControlPrintProcessor`：暂停/继续/取消的控制入口。
- `GetPrintProcessorCapabilities`：能力查询，枚举时被调用。

作业数据流是：应用 → GDI/打印驱动生成 EMF → `spoolss` 写入 `.SPL` → spooler 调处理器 → 处理器把 EMF 交给端口监视器 → 端口监视器写设备。处理器在这一链里处在「能读到整份作业内容」的位置，所以它既是持久化点，也是文档内容窃取点。

只实现 `DllMain` 的 DLL 在「加载」这一步就能执行，但会让作业在 `PrintDocumentOnPrintProcessor` 处拿到空指针并失败（事件里表现为作业错误、spooler 仍存活）。这是判断「只求执行」还是「求稳定驻留」的分界。

### 打印处理器 / 端口监视器 / 打印驱动：三个加载面

| 加载面 | 注册表位置 | 宿主 | 加载时机 |
| --- | --- | --- | --- |
| 打印处理器 | `Environments\<arch>\Print Processors\<名>` | `spoolsv.exe` | 作业提交/枚举 |
| 端口监视器 | `Environments\<arch>\Monitors\<名>` | `spoolsv.exe` | spooler 启动时枚举端口 |
| 打印驱动 | `Environments\<arch>\Drivers\Version-3\<名>` | `spoolsv.exe` 或应用 | 添加打印机/作业 |
| 打印处理器（.NET/PSA） | 由 Print Support App 承载 | `PrintSupportApp` 容器 | 24H2+ 新模型 |

三者的共同点是「合法宿主 + 非系统目录 DLL」，差异在**加载时机与稳定性**：端口监视器在 spooler 启动阶段就被枚举，最接近「开机即执行」；处理器需要作业或枚举；驱动加载受 Point and Print 限制（2021 年 PrintNightmare 之后收紧），门槛最高。

出题时若只给 `spoolsv.exe` 的模块列表，先看 DLL 路径落在 `prtprocs`、`monitors` 还是 `drivers` 目录，再反推是哪一层。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 处理器键 + DLL | 仍然成立（2023–2026） | 注册表布局与 `spoolsv.exe` 加载逻辑在 10/11 全系未变，Server 2019–2025 同构 |
| L2 直写注册表 + 重启 spooler | 条件可用 | 枚举缓存可能让加载延后；需要 `SeLoadDriver` 之外的管理员权限写 `HKLM`，且 spooler 必须是 `Automatic` |
| L3 借 `AddPrintProcessor` API | 窗口收窄 | 2023 年后 EDR 普遍监控 `spoolss` RPC 与 `prtprocs` 目录写入，成功率取决于是否被目录保护覆盖 |
| L4 端口监视器替代 | 仍然成立 | 端口监视器在 spooler 启动阶段枚举，比处理器更早触发，但需要实现 monitor 的导出集，成本更高 |
| L5 Windows Protected Print | 窗口收窄（24H2 起，2024–2026） | 启用后只用 IPP 类驱动，第三方驱动与处理器被卸载/不加载；该模式默认关闭，需管理员显式开启 |
| L6 PrintNightmare 式驱动投放 | 已失效 | 2021-06 之后 `RestrictDriverInstallationToAdministrators` 等收紧，未提权远程装驱动不再可行 |
| L7 仅历史题 | 仅历史题 | 依赖于 spooler 以 `LocalSystem` 且无目录监控的老镜像；现代镜像上只能作为「有加载、无驻留」的证据 |

判断顺序：先看 spooler 是否运行、`StartType` 是否 `Automatic`；再看是否启用 WPP（`Get-Printer` 只剩 IPP 驱动即可判定）；最后看 EDR 是否覆盖 `prtprocs` 目录写与 `spoolss` RPC。三项里任一不满足，就不要按「稳定持久化」写结论。

### 取证面：Sysmon、PrintService 通道与目录对账

- **Sysmon 7**：`spoolsv.exe` 加载的 `ImageLoaded` 是否在 `prtprocs\` 下、签名者是否为 Microsoft。这条最能直接证明「处理器 DLL 被载入」。
- **Sysmon 11/13**：DLL 落地（11）与注册表写（13）成对出现，是把「文件」和「键」绑定起来的证据。
- **System 7036/7045**：spooler 启停与异常服务安装；配合 `7031`（意外终止）判断 DLL 是否在 `DllMain` 里做了危险动作导致 spooler 崩溃。
- **PrintService 通道**：`Microsoft-Windows-PrintService/Admin` 与 `/Operational` 记录驱动/处理器加载与作业生命周期，具体事件号随版本变化，以 `wevtutil gp Microsoft-Windows-PrintService` 的输出为准。
- **目录对账**：`GetPrintProcessorDirectory` 返回的路径与注册表 `Driver` 值拼起来的完整路径必须能被解析；解析不到即「键在、文件缺」。
- **签名链**：`Get-AuthenticodeSignature` 对 `prtprocs` 下所有 DLL 逐个校验，非微软签名者即为可疑项（第三方打印厂商的处理器在正常机器上也可能存在，需要结合厂商名判断）。

## 攻击链与解题流程

### Step 1：确认打印栈现状与版本窗口

**目的**：判断目标是否还在「处理器 DLL 会被加载」的窗口内，避免把已启用 WPP 的机器当成可利用面。

**命令**：

```powershell
# 只读：服务状态、处理器列表、驱动绑定
Get-Service Spooler | Select-Object Name, Status, StartType
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' |
  ForEach-Object {
    $arch = $_.PSChildName
    Get-ChildItem "$($_.PSPath)\Print Processors" -ErrorAction SilentlyContinue |
      ForEach-Object { [pscustomobject]@{ Arch=$arch; Name=$_.PSChildName; Driver=(Get-ItemProperty $_.PSPath).Driver } }
  }
```

```powershell
# 只读：Protected Print 与目录内容
Get-Printer | Select-Object Name, DriverName, PortName
Get-ChildItem 'C:\Windows\System32\spool\prtprocs\x64' |
  Select-Object Name, Length, LastWriteTime,
    @{n='Signer';e={(Get-AuthenticodeSignature $_.FullName).SignerCertificate.Subject}}
```

**失败分支**：

- `Get-Service Spooler` 返回 `StartType=Disabled`：处理器链不会自动加载，只能等手动启动；先确认是否被策略禁用（`7036` 缺失 + 注册表 `Start` 值）。
- `Print Processors` 子键不存在：该架构环境未初始化，说明这台机器从未装过打印组件；`AddPrintProcessor` 会返回 `87`（参数错误）或 `183`。
- `Get-Printer` 只列出 IPP/类驱动且没有厂商驱动：高度疑似已开 WPP，按「窗口收窄」处理，改看端口监视器或换机制。

### Step 2：构造最小加载面（探针 DLL）

**目的**：验证「注册表 + DLL 文件名」这一对能否让 `spoolsv.exe` 把模块载入，而不是直接上完整实现。

**命令**：

```powershell
# 只读核对：确认 spooler 以 LocalSystem 运行、能读到的目录
Get-CimInstance Win32_Service -Filter "Name='Spooler'" |
  Select-Object Name, StartName, PathName, State
icacls 'C:\Windows\System32\spool\prtprocs\x64'
```

```c
// 探针：只记录一次加载事件，不实现作业处理
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        // 仅写一条标记，证明被 spoolsv.exe 加载；导出集留空
    }
    return TRUE;
}
```

**失败分支**：

- `DllMain` 里调用 `LoadLibrary`/COM/`CreateThread`：spooler 可能在加载期死锁并触发 `7031`，表现为服务反复重启而非稳定驻留。
- 编成 x86 放进 `Windows x64`：`LoadLibrary` 返回 `193`（`ERROR_BAD_EXE_FORMAT`），事件里只看到作业失败。
- 依赖非系统 CRT：`126`（`ERROR_MOD_NOT_FOUND`），因为 spooler 的工作目录不是 DLL 所在目录，隐式依赖按搜索顺序找不到。

### Step 3：投放：直写注册表或走 API

**目的**：让键与文件同时就位，分清「注册表路径」与「API 路径」在取证上的差别。

**命令**：

```powershell
# 直写（需管理员）：新增处理器条目
$env = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors'
New-Item -Path "$env\probe" -Force | Out-Null
Set-ItemProperty -Path "$env\probe" -Name Driver -Value 'probe.dll' -Type String
Get-ItemProperty "$env\probe"
```

```powershell
# 只读核对：枚举 API 是否看见它（会触发 spooler 解析）
Add-Type -Namespace W -Name P -MemberDefinition @'
[DllImport("winspool.drv", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern bool EnumPrintProcessors(string pName, string pEnv, uint lvl, System.IntPtr buf, uint cb, out uint needed, out uint returned);
'@
$need=0; $ret=0
[W.P]::EnumPrintProcessors($null,'Windows x64',1,[IntPtr]::Zero,0,[ref]$need,[ref]$ret) | Out-Null
"Needed=$need LastError=$([ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
```

**失败分支**：

- `Set-ItemProperty` 返回 `Requested registry access is not allowed`：权限不足或键 ACL 被打印策略收紧，改用 `AddPrintProcessor`（同样需要管理员）。
- 写入成功但 `EnumPrintProcessors` 看不到：写到了 WOW64 重定向视图，32 位 PowerShell 下 `HKLM\SYSTEM` 会被重定向；换 64 位宿主或用 `Sysnative`。
- `EnumPrintProcessors` 返回 `false` 且 `LastError=87`：环境名拼写错（大小写不敏感但空格敏感），或该环境没有 `Print Processors` 子键。

### Step 4：触发加载并确认宿主

**目的**：区分「只是读注册表」与「真的把 DLL 载入 spoolsv 地址空间」。

**命令**：

```powershell
# 触发：重启 spooler（会重建枚举缓存）
Restart-Service Spooler -Force
Start-Sleep -Seconds 2
Get-Process spoolsv | Select-Object Id, StartTime

# 只读：确认模块是否在 spoolsv 里
Get-Process spoolsv -Module -ErrorAction SilentlyContinue |
  Where-Object { $_.FileName -notlike 'C:\Windows\System32\*' } |
  Select-Object ModuleName, FileName
```

```powershell
# 提交一次作业（有任意打印机时）触发 PrintDocumentOnPrintProcessor
Get-Printer | Select-Object -First 1 | ForEach-Object { 'probe' | Out-Printer -Name $_.Name }
```

**失败分支**：

- 模块列表里没有目标 DLL：注册表条目未被解析（缓存未失效），改用 `EnumPrintProcessors` 再查一次，或直接调 `GetPrintProcessorCapabilities`。
- spooler 重启后 `7031` 反复出现：DLL 在加载期做了不允许的操作，简化 `DllMain` 后重试。
- 作业报 `0x00000709` 或 `0x00000005`：不是加载失败，而是打印机/权限问题；换 `AddPrintProcessor` + 枚举路径验证加载。

### Step 5：取证对账与回滚

**目的**：把「键、文件、模块、事件」四条线对上，并确认清理后哪些残留仍在。

**命令**：

```powershell
# 只读：事件与注册表并排
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object { $_.Id -in 7031,7036,7045 } |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Substring(0,90)}}
Get-WinEvent -LogName 'Microsoft-Windows-PrintService/Admin' -MaxEvents 50 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, LevelDisplayName
```

```powershell
# 回滚（需管理员）：删键 + 删文件，顺序影响残留
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\probe' -Recurse
Remove-Item 'C:\Windows\System32\spool\prtprocs\x64\probe.dll' -Force
Restart-Service Spooler -Force
```

**失败分支**：

- 删键后 `EnumPrintProcessors` 仍返回名字：spooler 内存缓存未刷新，必须重启 spooler；只删文件不删键会留下「空壳条目」。
- DLL 被 spooler 占用无法删除：先 `Restart-Service Spooler` 再删，或停机后从离线镜像删。
- 事件日志被清：`System` 会留 104（日志清除），而 `PrintService` 通道被清本身就是可疑点，可作为反向证据。

## 常见变体与绕过

### 变体 1：改驱动绑定而非新增处理器

不动 `Print Processors` 列表，只把某个已有驱动的 `Print Processor` 值改成自定义名字。检测差异：注册表写落在 `Drivers\Version-3` 而不是 `Print Processors`，只监控后者会漏。

### 变体 2：跨架构环境投放

把条目写到 `Windows NT x86`，让 32 位进程（如 `mmc.exe` 的 32 位 snap-in）触发加载。机制差异：加载宿主仍是 `spoolsv`，但触发者变成 32 位应用；检测差异是 `Sysmon 7` 的 `SourceImage` 变成 32 位进程，容易被误判为正常打印组件。

### 变体 3：端口监视器替代处理器

改 `Environments\<arch>\Monitors\<名>`，让 spooler 在启动阶段枚举端口时就加载 DLL。机制差异：比处理器更早、更稳定；检测差异是模块路径落在 `spool\monitors` 而非 `prtprocs`，且 `Monitor` 的导出集（`InitializePrintMonitor2` 等）不同。

### 变体 4：只留 DllMain 的「一次性执行」

不实现任何导出，靠 `LoadLibrary` 的 `DllMain` 执行。机制差异：作业必然失败，但执行已完成；检测差异是「spooler 加载了可疑 DLL，随后作业报错」这一组合，比稳定处理器更容易被作业错误日志暴露。

### 变体 5：走 AddPrintProcessor 而非直写

用 `winspool.drv` 的 `AddPrintProcessor` 完成「拷文件 + 建键」两件事。机制差异：由 spooler 自己写注册表与目录；检测差异是 `spoolss` RPC 与 `spoolsv.exe` 的文件写行为，而不是调用者的注册表写。

### 变体 6：签名 DLL 代理

用带有效签名的第三方打印组件做宿主，把逻辑放进同目录的旁加载依赖。机制差异：签名校验通过；检测差异转向「签名厂商与打印机型号不匹配」和 DLL 同目录的非签名依赖。

### 变体 7：借安装包/驱动包释放

把处理器键与 DLL 塞进打印机驱动安装包（INF 的 `[PrintProcessors]` 段）。机制差异：安装流程合法、由 `pnputil`/`Add-PrinterDriver` 触发；检测差异是 `setupapi.dev.log` 与驱动包内容，而不是手工注册表写。

### 变体 8：WPP 机型改走 Print Support App

Windows 11 24H2+ 启用 WPP 后，第三方 v3/v4 驱动被限制，处理器不加载。机制差异：持久化面转移到 PSA 的 MSIX 包与 AppX 激活；检测差异是 `AppModel-Runtime` 事件与包安装记录，而不是 `prtprocs` 目录。

### 变体 9：只写键不落文件（检测陷阱）

只建 `Print Processors\<名>` 而不放 DLL，`EnumPrintProcessors` 仍返回名字。机制差异：零执行；检测差异是「键在、`GetPrintProcessorDirectory` 解析不到文件」，出题时常用作干扰项。

### 变体 10：清理后留缓存

删除目录里的 DLL、保留键，spooler 未重启时模块仍在内存。机制差异：磁盘无文件、内存有模块；检测差异是 `Get-Process spoolsv -Module` 与磁盘对账不一致，内存取证可见。

## 工具与脚本模板

1. **spoolsv.exe 模块枚举**：`Get-Process spoolsv -Module`，看 `FileName` 是否在 `prtprocs\`、`monitors\`、`drivers\` 三个目录之外。
2. **EnumPrintProcessors / AddPrintProcessor**：`winspool.drv` 导出的打印处理器管理 API，参数以 `--help` 之外的方式核对，即查 Win32 文档签名。
3. **GetPrintProcessorDirectory**：返回当前环境的处理器目录，用于判断「键指向的文件是否可解析」。
4. **Sysmon**：事件 7（ImageLoad）、11（FileCreate）、13（RegistryEvent SetValue），是键—文件—模块三线绑定的最小组合。
5. **Process Monitor**：过滤 `Path contains prtprocs` 与 `Operation is RegSetValue`，抓 spooler 自己的写行为。
6. **Autoruns**：`Print Monitors` 与 `Print Processors` 两个页签可直接列出现存条目。
7. **sigcheck**：批量校验 `prtprocs` 下 DLL 的签名者与版本，定位非微软模块。
8. **wevtutil**：`gp Microsoft-Windows-PrintService` 列出通道与可用事件，避免猜事件号。
9. **Event Viewer**：`Applications and Services Logs\Microsoft\Windows\PrintService` 下的 Admin/Operational。
10. **strings / floss**：对处理器 DLL 取导出名与字符串，判断是「只 DllMain」还是真的实现了作业链。
11. **PE-bear / CFF Explorer**：看导出表是否包含 `PrintDocumentOnPrintProcessor` 等六个必需函数。
12. **只读核查脚本**（PowerShell，仅枚举与校验）：

```powershell
# 只读：处理器条目、目录文件、签名、spooler 模块四处对账
$envs = 'Windows x64','Windows NT x86','Windows ARM64'
$prt  = 'C:\Windows\System32\spool\prtprocs\x64'
foreach ($e in $envs) {
  $k = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\$e\Print Processors"
  if (Test-Path $k) {
    Get-ChildItem $k | ForEach-Object {
      $d = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
      [pscustomobject]@{ Env=$e; Name=$_.PSChildName; Driver=$d }
    }
  }
}
Get-ChildItem $prt -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ File=$_.Name; Len=$_.Length; MTime=$_.LastWriteTime
                     Signer=(Get-AuthenticodeSignature $_.FullName).Status }
}
```

> 脚本只读注册表、目录元数据与签名状态，不写键、不重启服务、不提交作业；用于 CTF 取证阶段先确认「处理器条目是否与磁盘文件一致」。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 认为注册表写完即执行 | 键已建、`spoolsv` 模块列表没有目标 DLL | 枚举缓存未失效，处理器按需加载 | 重启 spooler 或调 `EnumPrintProcessors` 后再看模块列表 |
| 位数与环境混用 | 作业失败、无加载记录 | x86 DLL 放进 `Windows x64`，`LoadLibrary` 返回 `193` | 用 `dumpbin /headers` 看 Machine 字段，与 `Environment` 对齐 |
| 32 位宿主写错视图 | `Set-ItemProperty` 成功但 64 位看不到 | WOW64 注册表重定向 | 用 64 位 PowerShell 或 `Sysnative` 路径复查 |
| 把端口监视器当成处理器 | 模块路径在 `spool\monitors` | 两者注册表位置与导出集都不同 | 看 `ImageLoaded` 的目录名与 `InitializePrintMonitor2` 导出 |
| `DllMain` 里做重活 | spooler 反复重启、`7031` | 加载期 loader lock 内调用受限 API | 精简 `DllMain`，把逻辑移到导出函数或线程 |
| 只删文件不删键 | `EnumPrintProcessors` 仍返回名字 | spooler 缓存与注册表条目独立 | 同时删键与文件，再重启 spooler 复核 |
| 已开 WPP 仍按老路径分析 | 键在、永不加载 | 24H2 的 Protected Print 只走 IPP 类驱动 | `Get-Printer` 看驱动名，配合 WPP 设置项 |
| 误把第三方厂商处理器当恶意 | 正常机器也有非微软签名 DLL | 打印机厂商自带处理器 | 交叉校验驱动包来源与 `setupapi.dev.log` |

## 进阶方向

- **加载时机实测**：用 ETW 的 `Microsoft-Windows-Kernel-Audit-API-Calls` 或 Activity Monitoring 抓 `spoolsv.exe` 的 `LoadLibrary` 序列，确定「启动枚举」与「作业提交」两条路径各自何时触发。
- **WPP 深度**：对比开启 WPP 前后 `Print Environments` 键的删改、`Get-Printer` 的驱动变化，形成 24H2 的迁移基线。
- **PSA 包模型**：研究 Print Support App 的 MSIX 清单与 `AppModel-Runtime` 事件，找出 WPP 时代的等价加载面。
- **跨层组合**：把处理器加载与 `spoolss` RPC 权限、`Point and Print` 限制放在一起，分析「能写键但不能加载」的中间态。
- **CTF 出题**：给一份只含 `Print Processors` 键与 `prtprocs` 目录的镜像，要求选手判断「是否发生过加载」——答案取决于事件与模块记录，而不是键是否存在。

## 参考来源

1. [Microsoft Learn — Introduction to print processors](https://learn.microsoft.com/en-us/windows-hardware/drivers/print/introduction-to-print-processors)（访问于 2026-12-14）
2. [Microsoft Learn — EnumPrintProcessors function](https://learn.microsoft.com/en-us/windows/win32/printdocs/enumprintprocessors)（访问于 2026-12-14）
3. [Microsoft Learn — AddPrintProcessor function](https://learn.microsoft.com/en-us/windows/win32/printdocs/addprintprocessor)（访问于 2026-12-14）
4. [MITRE ATT&CK — T1547.012 Print Processors](https://attack.mitre.org/techniques/T1547/012/)（访问于 2026-12-14）
5. [Atomic Red Team — T1547.012 atomics (GitHub)](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.012/T1547.012.md)（访问于 2026-12-14）
6. [Microsoft Learn — Windows Protected Print Mode](https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode)（访问于 2026-12-14）
7. [stmxcsr — Persistence and Privilege Escalation on Windows via Print Processors](https://stmxcsr.com/persistence/print-processor.html)（访问于 2026-12-14）
