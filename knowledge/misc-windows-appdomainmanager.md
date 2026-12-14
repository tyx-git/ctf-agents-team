---
title: "CTF Misc - .NET AppDomainManager 注入"
categories: ["misc"]
topics:
  - "AppDomainManager 配置节劫持"
  - "InitializeNewDomain 早于 Main"
  - "CLR 启动时序与 appbase 绑定"
  - "DOTNET_STARTUP_HOOKS 等价面"
  - "COR_PROFILER 环境变量"
  - "签名宿主复制与 config 落地"
  - "DET0517 检测思路"
signals:
  - "进程目录出现 MSBuild.exe.config 且内含 appDomainManagerAssembly"
  - "Sysmon 7 中 clr.dll 加载后数秒内出现 %TEMP% 路径的程序集"
  - "命令行包含 DOTNET_STARTUP_HOOKS= 或 CORECLR_ENABLE_PROFILING=1"
  - "Sysmon 11 在可写目录新建小于 4KB 的 *.exe.config"
  - ".NET Runtime 源事件 1000 报 Could not load file or assembly 且路径为临时目录"
  - "签名宿主 exe 的 SHA256 与 Program Files 原件一致但落盘路径不在 Program Files"
  - "配置文件的 appDomainManagerType 值不在 System. 或 Microsoft. 命名空间"
  - "Defender 事件 1116 的 Path 字段指向 .config 或 AppData 下的 dll"
load_when: "看到 .NET 宿主进程目录多出 exe.config、命令行带 DOTNET_/CORECLR_ 前缀变量，需要判断是 AppDomainManager 还是 startup hook 在 CLR 启动前执行时加载"
---

# CTF Misc - .NET AppDomainManager 注入

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/24H2（26100）；.NET Framework 4.6.2–4.8.1（含 4.8.1 强命名与 AMSI 集成）、.NET 6/8 CoreCLR；Sysmon 15.x；Defender 平台 4.18.x
> **最后更新**：2026-12-13
> **覆盖**：`<appDomainManagerAssembly>`/`<appDomainManagerType>` 的解析与执行时序、Framework 与 CoreCLR 的差异、当前仍可用的等价原语（startup hook、profiler 环境变量、runtimeconfig.json）、宿主复制与 config 落地边界、Sysmon 1/7/11 与 ETW DotNETRuntime 的检测面
> **参考**：Microsoft Learn `appDomainManagerAssembly` 元素与 `System.AppDomainManager` 文档、ATT&CK T1574.014、dotnet/runtime startup-hooks 设计文档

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

AppDomainManager 注入的特征不在 PE 文件本身，而在"一个正常签名的 .NET 宿主旁边多了一个 3KB 的 XML"。Triage 时先确认三件事：宿主是否被复制到可写目录、config 是否被 CLR 实际加载、加载发生的时间点是否早于业务逻辑。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 进程目录出现 `<宿主>.exe.config`，内容含 `<runtime>` 与 `appDomainManagerAssembly` | CLR 在 `_CorExeMain` 初始化默认域时解析该文件，命中即激活指定类型 | `Get-Content` 全文，取 `value` 里的程序集简单名 |
| `appDomainManagerType` 的命名空间不是 `System.*`/`Microsoft.*` | 正常业务几乎不用该配置节，非系统命名空间≈投递 | `fuslogvw` 复现绑定，看 appbase 解析结果 |
| 签名宿主（`MSBuild.exe`/`InstallUtil.exe`/`RegAsm.exe`）出现在 `%TEMP%`/`%APPDATA%` | 原目录在 Program Files 不可写，复制出来才能同目录放 config | `sigcheck -h` 与 Program Files 原件比对 SHA256 |
| Sysmon 7 中 `clr.dll`/`mscoree.dll` 加载后 1–3 秒内出现非 GAC 路径模块 | 默认域构造阶段加载，早于 `Main` | 取 `ImageLoaded` 与 `Signed` 字段，看是否同目录 |
| 命令行含 `DOTNET_STARTUP_HOOKS=<dll 路径>` | CoreCLR 的等价原语，3.0+ 生效 | 读同目录 `runtimeconfig.json` 与 `deps.json` |
| 命令行含 `COR_ENABLE_PROFILING=1` 与 `COR_PROFILER={GUID}` | Framework profiling API，需要 `ICorProfilerCallback` 实现 | 查 `HKLM\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32` |
| Application 日志 `.NET Runtime` 源事件 1000，`Could not load file or assembly` | 配置写了但程序集不在 appbase，属半失败状态 | 事件 XML 里读 `AppDomain` 与请求的程序集全名 |
| Defender 事件 1116/1117 的 `Path` 指向新 config 或 `AppData` 下 dll | 4.8 起 CLR 在程序集加载路径上接 AMSI | 对照 1116 的 `Content Name` 判断扫的是 config 还是 dll |
| Sysmon 11 在可写目录新建 `<exe>.config` 且父进程是 `explorer.exe`/`powershell.exe` | 落地动作通常由脚本或解压完成 | 关联 Sysmon 1 的 `CommandLine` 与 Sysmon 15 的流 |

补一条判据：如果宿主 exe 的版本资源 `Company` 是 Microsoft 而所在目录的 ACL 允许当前用户写（`accesschk -w` 返回 `FILE_ADD_FILE`），基本可以确定目录是为写 config 准备的，而不是正常安装路径。

## 核心知识点

### 配置节与 CLR 的解析时序

`<appDomainManagerAssembly>` 与 `<appDomainManagerType>` 必须写在 `<configuration><runtime>` 下，且文件名必须与宿主完全对齐：`<exe 名>.exe.config`。CLR 的加载顺序是 `mscoree!_CorExeMain` → 建立默认 AppDomain → 读宿主目录的 `.config` → 按 `appDomainManagerType` 激活类型 → 校验其是否继承 `System.AppDomainManager` → 调用重写的 `InitializeNewDomain` → 之后才进入用户 `Main`。

关键边界有三条：

- **appbase 决定程序集从哪里找**。默认 appbase 就是宿主 exe 所在目录，所以 config 与目标程序集必须同目录；放 GAC 需强名称，实际投递几乎不走 GAC。
- **类型必须可实例化且继承正确**。CLR 找不到类型时抛 `TypeLoadException`，进程会在 `Main` 之前直接退出，这是最好的失败信号。
- **`InitializeNewDomain` 在默认域构造期运行**，此时宿主自己的 `Main` 尚未开始，AppDomain 的 `Setup` 尚未完成，因此这里只适合加载/解压/挂 hook，不适合做长耗时工作——会拖慢宿主启动，被"启动耗时异常"这类行为检测抓到。

一个可用的最小配置骨架（`PublicKeyToken` 用 `...` 占位，实际按程序集清单填写；`Demo.Hook` 只是示例简单名）：

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Demo.Hook, Version=1.0.0.0, Culture=neutral, PublicKeyToken=..." />
    <appDomainManagerType value="Demo.Hook.Manager" />
  </runtime>
</configuration>
```

### Framework 与 CoreCLR 的能力差异

AppDomainManager 是 **.NET Framework 专属**路径。CoreCLR 没有 `SystemDomain::SetupAppDomainManager` 这一段，`AppDomain` 也被大幅裁剪（`AppDomain.CreateDomain` 在 .NET Core 上直接 `PlatformNotSupportedException`），因此把 `<appDomainManagerAssembly>` 写进 `*.dll.config` 不会有任何效果。验证方式很直接：设 `COREHOST_TRACE=1` 后运行 `dotnet <app>.dll 2>&1`，日志里只会看到 host 解析 `runtimeconfig.json`/`deps.json`，不出现 config 绑定。

CoreCLR 侧的等价入口是 **startup hook**：`DOTNET_STARTUP_HOOKS` 指向一个托管程序集，该程序集必须包含 `internal static class StartupHook` 与 `public static void Initialize()`，运行时在 `Main` 之前调用。它是环境变量驱动、进程级生效、不需要签名，但要求目标机器装了 .NET Core 3.0 以上运行时。

| 原语 | 支持运行时 | 触发载体 | 需要管理员 | 典型失败 |
| --- | --- | --- | --- | --- |
| `appDomainManagerAssembly` | Framework 4.x | 宿主目录 `*.exe.config` | 否（可写目录即可） | `TypeLoadException`，进程提前退出 |
| `DOTNET_STARTUP_HOOKS` | Core 3.0+ | 环境变量（继承给子进程） | 否 | 找不到 `StartupHook.Initialize` 时静默跳过 |
| `COR_ENABLE_PROFILING`+`COR_PROFILER` | Framework + Core | 环境变量 + COM 注册 | 写 HKLM 需管理员 | CLR 初始化失败，事件 1000 |
| `CORECLR_PROFILER_PATH` | Core 2.1+ | 环境变量 | 否 | 与 `CORECLR_ENABLE_PROFILING` 必须成对出现 |
| `runtimeconfig.json` 的 `configProperties` | Core 3.0+ | 同目录 `*.runtimeconfig.json` | 否 | 属性名写错被 host 忽略 |

### 宿主复制：为什么"无文件"其实是"少文件"

Program Files 下宿主的 config 需要管理员才能写，标准用户的投递路径是**复制签名宿主到可写目录**：拷贝不破坏 Authenticode 签名（签名是对 PE 内容的散列，不是对路径），复制后的 exe 仍然是"Microsoft 签名"，但路径变成 `%TEMP%` 或 `%APPDATA%`。这一步的检测面在 Sysmon 1（命令行 + `Image` 路径）与 Sysmon 7（`Signed` 为 `true` 但路径不在 `C:\Windows\`）。

复制宿主后需要两个文件才能真正执行：`<copy>.exe.config` 与 hook 程序集本身。所以一个更准确的描述是"磁盘上有三个文件，但没有一个是恶意的可执行 PE"——恶意逻辑在托管程序集里，静态引擎看到的是 XML 与 IL。

### Profiling API 作为替代面

`COR_ENABLE_PROFILING=1` + `COR_PROFILER={CLSID}` 让 CLR 在启动时加载 COM 组件实现 `ICorProfilerCallback2`。它比 AppDomainManager 更早（CLR 初始化阶段），且能拿到 `JITCompilationStarted` 之类的回调做 IL 改写。代价是：

- 需要注册 CLSID：`HKLM\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32`，默认值指向 DLL 路径（写 HKLM 需管理员）。
- 有 `COR_PROFILER_PATH`/`CORECLR_PROFILER_PATH` 时可不注册，但两个变量必须与 `*_ENABLE_PROFILING` 成对，否则 CLR 直接以 `0x80131700`（CLR 初始化失败）退出。
- .NET 6+ 对 profiling 组件的加载仍支持，但 `DOTNET_` 前缀变量只在 apphost 转发的场景生效——用 `dotnet.exe` 启动时，`CORECLR_*` 是可靠的那一组。

### 检测面：把三条信号串起来

单看 config 文件很容易被"某些安装器也写 config"解释掉。有效的检测是把三条弱信号组合成一条强信号（规则编号在检测工程里常记为 DET0517 一类）：

1. **文件面**：Sysmon 11 记录在非 `C:\Program Files*\` 路径创建 `*.exe.config`，且大小 < 8KB。
2. **内容面**：EDA/文件采集读到 `appDomainManagerAssembly` 或 `startupHook` 关键字（XML 关键字天然低误报）。
3. **进程面**：Sysmon 1 该宿主路径不在系统目录，Sysmon 7 显示 UTC 时间戳内加载了同目录的非签名模块。

ETW 侧用 `Microsoft-Windows-DotNETRuntime`（GUID `e13c0d23-ccbc-4d12-9319-7b12d5a215ab`），`LoaderKeyword`（0x8）给出的程序集加载事件里带 `AssemblyName` 与 `ModuleILPath`，能直接看到 `%TEMP%\Demo.Hook.dll` 这种路径。Rundown provider `Microsoft-Windows-DotNETRuntimeRundown`（GUID `A669021C-C450-4609-A035-5AF59AF4DF18`）可在事后取出完整模块清单。

```powershell
logman start dotnetload -p "Microsoft-Windows-DotNETRuntime" 0x8 -o .\dotnetload.etl -ets
# 复现后
logman stop dotnetload -ets
```

AMSI 侧：.NET Framework 4.8 起，CLR 在程序集加载路径上调用 AMSI，Defender 生成事件 1116（检出）/1117（拦截）。注意 AppDomainManager 的加载走的是 binder 而非 `Assembly.Load`，是否进 AMSI 取决于 .NET 版本与加载方式，**要用 1116 的 `Path` 字段确认实际扫到的是哪一个文件**，不要假设。

### 版本状态表

| 技术点 | 适用窗口 | 2026 年状态 |
| --- | --- | --- |
| `appDomainManagerAssembly`（Framework 4.6.2–4.8.1） | Win10 1607+ 全部版本 | 可用，未被打补丁；依赖可写目录 |
| CoreCLR 忽略该元素 | .NET Core 2.x 起 | 已失效（不是漏洞，是设计） |
| `DOTNET_STARTUP_HOOKS` | .NET Core 3.0+ / .NET 5–9 | 可用，需环境变量注入点 |
| `COR_PROFILER` 无注册路径加载 | Framework 4.x / Core 2.1+ | 条件可用，需成对变量 |
| Defender 对 AppData 下托管程序集的 ASR | 平台 4.18+，Win11 22H2+ | 部分场景拦截（ASR 规则覆盖脚本与 Office 子进程，不覆盖普通宿主） |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/契约层（.NET Framework 的配置节语义与 CoreCLR 的能力边界）｜L2 实现/库层（CLR 版本、`mscoree.dll`、host 对 `runtimeconfig.json` 的解析）｜L3 工具/环境层（宿主落地目录 ACL、AMSI 与 ETW 遥测、ASR 规则、可选特性）｜L4 题型/出题层（题面要你落地配置还是读 Sysmon 三事件判原语）；L1 的"Framework 有、CoreCLR 没有"这条分界最稳，L3 的检测面年年加码。
- **L1｜`appDomainManagerAssembly` 配置节与执行时序**：仍然成立。配置必须落在 `<configuration><runtime>` 下、文件名必须是 `<宿主>.exe.config`，CLR 的 `_CorExeMain` → 建默认域 → 读 config → 激活类型 → 校验继承 → `InitializeNewDomain` → `Main` 这条顺序到 .NET Framework 4.8.1 没有变化；类型找不到就 `TypeLoadException` 提前退出，仍是最好的失败信号。
- **L1｜CoreCLR 忽略该元素**：已失效（设计使然，不是补丁）。.NET Core 2.x 起没有 `SystemDomain::SetupAppDomainManager` 这一段，`AppDomain.CreateDomain` 直接抛 `PlatformNotSupportedException`，把配置写进 `*.dll.config` 或用 `dotnet.exe` 启动都无效；判据是 `COREHOST_TRACE=1` 的日志里只有 `runtimeconfig.json` 与 `deps.json`。
- **L2｜`DOTNET_STARTUP_HOOKS`**：仍然成立。.NET Core 3.0 到 .NET 9/10 都支持，程序集必须含 `internal static class StartupHook` 与 `public static void Initialize()`，运行时在 `Main` 之前调用；缺这两个签名会完全静默跳过，所以落地后必须用 ILSpy 核对类型与方法签名，而不是看有没有报错。
- **L2｜`COR_ENABLE_PROFILING` + `COR_PROFILER(_PATH)`**：条件可用。`CORECLR_PROFILER_PATH` 必须与 `CORECLR_ENABLE_PROFILING` 成对出现，缺一个 CLR 会以 `0x80131700` 直接退出；.NET 6+ 用 `dotnet.exe` 启动时 `CORECLR_*` 才是可靠的那一组，`DOTNET_` 前缀只在 apphost 转发的场景生效。
- **L2｜`runtimeconfig.json` 的 `configProperties`**：条件可用但收益有限。Core 3.0+ 只影响托管配置项（如 `System.GC.Server`），不能指定启动类型或加载器回调；属性名写错会被 host 静默忽略，2023 年后它更多是辅助面而不是主路径，正文把它列在等价原语表末尾是准确的。
- **L3｜复制签名宿主到可写目录**：仍然成立。Authenticode 是对 PE 内容的散列而非路径，复制后签名依旧有效，`MSBuild.exe`/`InstallUtil.exe` 出现在 `%TEMP%` 仍能通过签名检查；检测面在 Sysmon 1 的 `Image` 路径与 Sysmon 7 的 `Signed=true` 但路径不在 `C:\Windows\`，这条从 2020 年至今没变。
- **L3｜.NET Framework 4.8 起 CLR 在程序集加载路径上接 AMSI**：条件可用。走 binder 的加载与走 `Assembly.Load` 的加载在 AMSI 覆盖上并不一致，正文强调"必须用 1116 的 `Path` 字段确认实际扫到哪个文件"是对的；2024 年后 Defender 对临时目录托管程序集的拦截率上升，落地前先按 1116 反查。
- **L3｜ETW `Microsoft-Windows-DotNETRuntime` 的 LoaderKeyword**：仍然成立。`logman start ... -p "Microsoft-Windows-DotNETRuntime" 0x8` 抓到的程序集加载事件带 `AssemblyName` 与 `ModuleILPath`，能直接看到 `%TEMP%\*.dll`；该 provider 在 2023 年后字段未变，但策略禁用时整条通道为空，需要改用 Sysmon 7 兜底。
- **L3｜ASR 与可写目录策略**：窗口收窄。Defender 平台 4.18+ 与 Win11 22H2+ 的 ASR 规则覆盖脚本与 Office 子进程，不覆盖普通 .NET 宿主，所以"复制宿主 + config"在多数终端仍可行；但企业侧一旦启用"阻止可执行文件除非满足普遍性/年龄/受信任列表"，`%TEMP%` 下的宿主会被直接拦。
- **L4｜题型**：窗口收窄。CTF 里已从"写 config 落地"转为"给 Sysmon 1/7/11 与 ETW 让你判断用的是 AppDomainManager、startup hook 还是 profiler"，因为前者的前置条件（Framework 4.x 加可写目录）在容器化环境里越来越难满足。
- **验证**：`reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release` 拿到 528040（4.8）或 533320（4.8.1）确认 Framework 在位，再用 `COREHOST_TRACE=1` 起一次 `dotnet <app>.dll`，日志里若只出现 `runtimeconfig.json` 解析就说明 CoreCLR 路线不会读 config；最后用正文 Step 3 的 `fuslogvw /logpath` 复现一次绑定，日志非空才证明配置真的被解析。

## 攻击链与解题流程

### Step 1 确认目标运行时与可用宿主
**目的**：判断是走 Framework 的 config 路径，还是只能走 CoreCLR 的 startup hook。
**命令**：

```powershell
# Framework 版本（Release >= 528040 即 4.8；533320 为 4.8.1）
reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release
# CoreCLR 运行时清单
dotnet --list-runtimes 2>$null
# 可写的 .NET 宿主候选（只看存在性，不改动）
Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319" -Filter *.exe |
  Where-Object { $_.Name -in 'MSBuild.exe','InstallUtil.exe','RegAsm.exe','RegSvcs.exe' } |
  Select-Object Name,Length,LastWriteTime
```

**失败分支**：`reg query` 返回 `ERROR: The system was unable to find the specified registry key` → 机器没有 .NET Framework 4.x，转 CoreCLR 路线；`dotnet --list-runtimes` 报 `'dotnet' 不是内部或外部命令` → 只能走 Framework；两条都不通说明目标不是 .NET 宿主，换文件。

### Step 2 检查落点目录与 config 可写性
**目的**：确认同目录能否写 `<exe>.config`，以及当前是否已存在配置。
**命令**：

```powershell
$dir = "$env:TEMP\stage"; $host0 = "MSBuild.exe"; $cfg = Join-Path $dir "$host0.config"
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
Test-Path $cfg
New-Item -ItemType File -Path $cfg -Force | Out-Null   # 仅探测可写，随后删除
(Get-Acl $dir).Access | Where-Object { $_.IdentityReference -match $env:USERNAME } |
  Select-Object IdentityReference,FileSystemRights
Remove-Item $cfg -Force
# 目标目录是否允许当前用户添加文件
accesschk.exe -w "$dir" -q 2>$null
```

**失败分支**：`New-Item` 抛 `UnauthorizedAccessException`（拒绝访问）→ 该目录被 ACL 或 AppLocker 的 writable-path 规则限制，换 `%LOCALAPPDATA%`；`accesschk` 显示只有 `FILE_EXECUTE` → 需要先复制宿主到别处，不要在 Program Files 硬写。

### Step 3 放置配置并验证 CLR 是否真的解析
**目的**：确认 config 被加载而不是被静默忽略，避免把"没生效"误判成"绕过成功"。
**命令**：

```powershell
$dir = "$env:TEMP\stage"; $cfg = Join-Path $dir "MSBuild.exe.config"
@'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Demo.Hook, Version=1.0.0.0, Culture=neutral, PublicKeyToken=..." />
    <appDomainManagerType value="Demo.Hook.Manager" />
  </runtime>
</configuration>
'@ | Set-Content -Path $cfg -Encoding UTF8
# 绑定日志：默认输出到 %USERPROFILE%\AppData\Local\Microsoft\Fusion
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\fuslogvw.exe" /logpath:"$env:TEMP\fusion"
& "$dir\MSBuild.exe" -version
```

**失败分支**：宿主输出 `Microsoft (R) Build Engine version` 正常退出且 `%TEMP%\fusion` 为空 → config 名字与宿主不匹配（漏了 `.exe`），或 XML 根节点不是 `<configuration>`；出现 `System.TypeLoadException` 且堆栈指向 `System.AppDomain.Setup` → 程序集在但类型名/命名空间写错；出现 `FileNotFoundException` 且 `=== Pre-bind state information ===` 里 `LOG: Appbase` 不是预期目录 → 程序集没复制到 appbase。

### Step 4 触发执行并记录早于 Main 的证据
**目的**：拿到"执行发生在业务逻辑之前"的可验证证据，用于判断注入是否真的成立。
**命令**：

```powershell
$dir = "$env:TEMP\stage"
# 用 XPerf 采样，确认模块在进程启动后立即出现
$etl = "$env:TEMP\clr.etl"
logman start clrload -p "Microsoft-Windows-DotNETRuntime" 0x8 -o $etl -ets
& "$dir\MSBuild.exe" -version | Out-Null
logman stop clrload -ets
# 进程与模块快照（若载荷驻留）
Get-Process -Name MSBuild -ErrorAction SilentlyContinue | ForEach-Object {
  $_.Modules | Where-Object { $_.FileName -like "$env:TEMP*" } |
    Select-Object ModuleName,FileName,FileVersionInfo
}
```

**失败分支**：`logman start` 报 `Cannot create the file` → 已存在同名会话，先 `logman stop clrload -ets`；ETL 里没有任何 `LoaderKeyword` 事件 → provider 被策略禁用（`HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog`），改用 Sysmon 7 取证；`Get-Process` 空 → 宿主执行完即退出，属一次性执行，需要靠 Sysmon 1/7 而不是内存快照。

### Step 5 与检测侧对账
**目的**：确认这条链在目标遥测下留了什么，决定是否需要换原语。
**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,7,11} -MaxEvents 60 |
  Where-Object { $_.Message -match '\.config|Demo\.Hook|AppData\\Local\\Temp' } |
  Select-Object TimeCreated,Id,@{n='Msg';e={$_.Message.Substring(0,[Math]::Min(300,$_.Message.Length))}}
Get-WinEvent -LogName Application -MaxEvents 20 |
  Where-Object { $_.ProviderName -in '.NET Runtime','MsiInstaller' } | Select-Object TimeCreated,Id,ProviderName
```

**失败分支**：`Get-WinEvent` 报 `没有与该筛选器匹配的事件` → Sysmon 未安装或配置未开 11 号事件，用 `sysmon -c` 导出现有配置确认；Application 里没有 `.NET Runtime` 记录 → 说明宿主根本没创建默认域（可能是 `dotnet` 宿主而非 Framework 宿主），回到 Step 1。

## 常见变体与绕过

1. **宿主复制 + 同目录 config** → 条件：`%TEMP%` 可写、目标有 Framework 4.x → 与主线一致，差别是 exe 哈希仍与微软原件相同，签名校验通不过路径合理性检查。
2. **利用已有 config 的安装器宿主** → 条件：目标上存在自带 `.exe.config` 的第三方 .NET 程序（多为各类 upgrader）→ 差异是不需要复制 exe，但原 config 的其他节点会被覆盖，容易触发功能异常被用户发现。
3. **`DOTNET_STARTUP_HOOKS` 环境变量** → 条件：.NET Core 3.0+ → 差异是不落 config，靠父进程环境继承；检测看到的是环境变量而非文件。
4. **`COR_ENABLE_PROFILING` + `COR_PROFILER_PATH`** → 条件：Framework 或 Core，无需写 HKLM 的 `_PATH` 变体 → 差异是执行点更早（CLR 初始化期），但组件必须是 native DLL，静态特征更明显。
5. **`runtimeconfig.json` 的 `configProperties`** → 条件：Core 3.0+ 且能改同目录 runtimeconfig → 差异是只影响托管配置项（如 `System.GC.Server`），不能直接指定启动类型，多数场景只是辅助面。
6. **`Assembly.Load(byte[])` 二次落地** → 条件：已经通过 1/3/4 拿到执行 → 差异是磁盘上只有很小的 loader 程序集，主体在内存，靠 PE-sieve 找私有可执行页。
7. **`COMPLUS_` 前缀变量（Framework 专用）** → 条件：Framework 4.x → 与 `COR_*` 等价，但部分变量名在 4.8 后被忽略（如 `COMPLUS_ProfAPI_ProfilerCompatibilitySetting` 仍有效），需要逐版本验证。
8. **`.exe.config` 的 `codeBase` 重定向到 WebDAV** → 条件：目标允许出站 445/80 → 差异是程序集不落地，检测面转到 SMB/WebDAV 流量与 `WebClient` 的下载事件。
9. **ClickOnce 应用内嵌 config** → 条件：目标允许 `dfsvc` 启动 → 差异是走 `System.Deployment` 的部署清单，与 AppDomainManager 叠加时执行点更晚但更难被 config 扫描命中。
10. **通过计划任务/服务以 SYSTEM 身份启动签名宿主** → 条件：管理员 → 差异是宿主进程的父进程异常（`taskeng`/`services` 直启），Sysmon 1 的 `ParentImage` 成为主要信号。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `sigcheck`（Sysinternals） | 校验宿主签名与版本资源 | `sigcheck -h -q -nobanner <exe>` |
| `fuslogvw.exe` | 看程序集绑定失败原因 | `/logpath:<dir>`，日志在 `%LOCALAPPDATA%\Microsoft\Fusion` |
| `accesschk.exe` | 判断目录是否可写 | `accesschk -w <dir> -q` |
| `Sysmon 15.x` | 1/7/11/15 事件取证 | `sysmon -c <config>`，7 号需显式开 `ImageLoad` |
| `Process Monitor` | 追 config 的 `CreateFile`/`QueryOpen` | Filter: `Path ends with .config` |
| `PE-sieve` | 抓私有可执行页与异常模块 | `pe-sieve64.exe /pid <pid> /modules /shellc /dmode 3` |
| `dotnet-trace` | 托管运行时事件 | `dotnet-trace collect -p <pid> --providers Microsoft-Windows-DotNETRuntime:0x8` |
| `PerfView` | ETL 里看程序集加载 | `/OnlyProviders=*Microsoft-Windows-DotNETRuntime` |
| `logman` | 命令行起停 ETW 会话 | `logman start <name> -p "<provider>" <keyword> -o <etl> -ets` |
| `ILSpy` / `dnSpy` | 反编译 config 指向的程序集 | 直接拖入 dll，看 `InitializeNewDomain` 重写 |
| `Autoruns` | 查常驻自启项与 GAC 注入 | 勾选 `Verify Code Signatures` |
| `Get-WinEvent` | 关联 Sysmon 与 Application 日志 | `-FilterHashtable @{LogName='...';ID=1,7,11}` |

可复制的 Triage 脚本（Python 3.8+，只读扫描，不执行任何宿主）：

```python
#!/usr/bin/env python3
"""扫描目录树中所有 *.config，挑出含 appDomainManager 配置节的宿主。
用法: python triage_adm.py C:\\Users\\public [--json out.json]
输出: 每条一行 "宿主 | config | 类型名 | 宿主目录可写 | 宿主签名厂商"
I/O: 只读；--json 时把结果写到文件，否则打印到 stdout。
"""
import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET

KEYS = ("appDomainManagerAssembly", "appDomainManagerType", "startupHook")


def read_cfg(path):
    """返回 {配置节: value}；解析失败返回 {'_error': 原因}。"""
    try:
        tree = ET.parse(path)
    except (ET.ParseError, OSError) as exc:
        return {"_error": f"{type(exc).__name__}: {exc}"}
    found = {}
    for node in tree.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in KEYS:
            found[tag] = (node.get("value") or "").strip()
    return found


def walk(root):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.lower().endswith(".config"):
                yield os.path.join(dirpath, name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--json")
    args = ap.parse_args()
    rows = []
    for cfg in walk(args.root):
        hit = read_cfg(cfg)
        if not set(hit) & set(KEYS):
            continue
        host = cfg[: -len(".config")]
        rows.append(
            {
                "host": host,
                "host_exists": os.path.exists(host),
                "config": cfg,
                "type": hit.get("appDomainManagerType", ""),
                "assembly": hit.get("appDomainManagerAssembly", ""),
                "dir_writable": os.access(os.path.dirname(cfg), os.W_OK),
            }
        )
    out = json.dumps(rows, ensure_ascii=False, indent=2)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        for r in rows:
            print(f"{r['host']} | {r['config']} | {r['type']} | writable={r['dir_writable']}")
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
```

脚本判读：`host_exists=False` 说明 config 是孤立的（宿主已被清理或还没复制过来）；`dir_writable=True` 且宿主在 `C:\Windows\` 下是最可疑组合；`type` 非 `System.*` 直接进人审。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| config 命名为 `MSBuild.config`（少了 `.exe`） | 宿主正常启动，无任何绑定日志 | `fuslogvw /logpath:<dir>` 后重跑，目录为空即未被读取 |
| 程序集没放在 appbase | 事件 1000 `Could not load file or assembly 'Demo.Hook'` | 事件 XML 里 `Appbase` 字段与 dll 实际路径对照 |
| 用 `dotnet.exe` 启动却期望读 config | `COREHOST_TRACE=1` 只显示解析 runtimeconfig.json | `COREHOST_TRACE=1; COREHOST_TRACE_VERBOSITY=3` 跑一次，grep `appDomainManager` |
| 只设 `COR_ENABLE_PROFILING` 不设 `COR_PROFILER` | 进程以 `0x80131700` 立即退出，无业务日志 | `Get-WinEvent -ProviderName '.NET Runtime' -MaxEvents 5` 看 1026/1000 |
| 认为 4.8 的 AMSI 一定会扫到 hook 程序集 | 1116 事件里根本没有该 Path | `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';ID=1116}` 对照 `Path` |
| 在写保护目录直接写 config | `UnauthorizedAccessException`，但脚本继续往下跑 | `Test-Path` 后再 `New-Item` 探测，或 `accesschk -w` |
| 配置节写在 `<configuration>` 之外（如 `<runtime>` 平级） | XML 合法但 CLR 静默忽略 | `[xml] (Get-Content $cfg)` 能解析，但根节点必须是 `configuration`（`[xml]` 与括号之间刻意留空格，避免 Markdown 把它当链接） |
| 宿主复制后哈希变了（被编辑过） | Sysmon 1 与 `sigcheck -h` 的 SHA256 与原件不一致 | `Get-FileHash` 与 `C:\Windows\...` 原件比对，签名应仍有效 |
| `DOTNET_STARTUP_HOOKS` 指向的 dll 没有 `StartupHook.Initialize` | 完全静默，无异常无日志 | `ildasm /text` 或 `ILSpy` 查类型与方法签名，必须是 `internal static class StartupHook` + `public static void Initialize()` |

## 进阶方向

1. **CLR 内部时序**：读 CoreCLR 的 `SystemDomain::SetupAppDomainManager` 与 `AppDomain::Setup` 源码（`dotnet/runtime` 的 `src/coreclr/vm/appdomain.cpp`），把"config 解析点"与"第一个用户程序集加载点"之间的窗口量化，才能判断在窗口内挂 ETW/AMSI 的可行性。
2. **AMSI 与 CLR 的耦合**：对照 .NET Framework 4.8 的 `AmsiScanBuffer` 调用点与 Defender 的 `MpEngine.dll` 事件，弄清"哪些加载路径进 AMSI、哪些不进"。
3. **托管持久化面**：`app.config` 之外还有 `AppDomain.AssemblyResolve` 事件、`AssemblyLoadContext.Resolving`（Core），研究这些回调在正常业务里的合法用法，可降低检测规则的误报门槛。
4. **检测工程**：把 Sysmon 11 的 config 创建、Sysmon 7 的模块加载、ETW LoaderKeyword 三路数据做时间窗关联（窗口 5 秒内），量化误报率；这是把 DET0517 类规则工程化的核心。
5. **跨平台对照**：研究 Linux 上 `LD_PRELOAD` 与 `ld.so.preload` 在"启动前注入"语义上的对应关系，理解为什么 Windows 的 config 路径被视为"配置驱动"而非"劫持"。

## 参考来源

- [appDomainManagerAssembly 元素（.NET Framework 配置架构）](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element) （访问于 2026-12-13）
- [System.AppDomainManager 类](https://learn.microsoft.com/en-us/dotnet/api/system.appdomainmanager) （访问于 2026-12-13）
- [ATT&CK T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/) （访问于 2026-12-13）
- [dotnet/runtime: startup hooks 设计文档](https://github.com/dotnet/runtime/blob/main/docs/design/features/startup-hooks.md) （访问于 2026-12-13）
- [Fuslogvw.exe（程序集绑定日志查看器）](https://learn.microsoft.com/en-us/dotnet/framework/tools/fuslogvw-exe-assembly-binding-log-viewer) （访问于 2026-12-13）
- [CLR ETW Providers](https://learn.microsoft.com/en-us/dotnet/framework/performance/clr-etw-providers) （访问于 2026-12-13）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [PE-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) （访问于 2026-12-13）
