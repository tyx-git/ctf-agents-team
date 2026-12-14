---
title: "CTF Misc - 签名二进制代理执行（Signed Binary Proxy）"
categories: ["misc"]
topics:
  - "T1218 代理执行与侧加载边界"
  - "Authenticode 嵌入签名与 catalog 签名"
  - "dotnet.exe 托管程序集宿主"
  - "InstallUtil 与 RegAsm 卸载入口"
  - "父子链与 4104 检测"
signals:
  - "Sysmon 1 中 dotnet.exe 的 CommandLine 指向 %TEMP% 下的 .dll"
  - "ParentImage 为 WINWORD.EXE 或 wscript.exe，子进程为 msbuild.exe/InstallUtil.exe"
  - "命令行出现 installutil.exe 且带 /logfile= /LogToConsole=false /U"
  - "dotnet 执行时提示缺少 runtimeconfig.json 或 host policy 初始化失败"
  - "签名程序被复制到 C:\\Users\\Public 后仍能正常运行且签名状态为 Valid"
  - "Sysmon 7 中 msbuild.exe 加载了 %APPDATA% 下的程序集"
  - "Get-AuthenticodeSignature 对 System32 下某二进制报 NotSigned，但 signtool verify 通过"
  - "AppLocker/WDAC 事件 8004 允许某微软签名二进制，而 8005 拒绝了自建 exe"
load_when: "目标只允许签名程序运行（WDAC/AppLocker/EDR 白名单），需要判断能否用微软签名二进制承载 .NET 程序集或脚本时加载"
---

# CTF Misc - 签名二进制代理执行（Signed Binary Proxy）

> **适用版本**：Windows 10 22H2、Windows 11 23H2–24H2；.NET Framework 4.8、.NET 6/8 并行安装环境
> **最后更新**：2026-12-13
> **覆盖**：代理执行与侧加载的边界、Authenticode 嵌入签名与 catalog 签名差异、`dotnet.exe` 托管宿主、InstallUtil/RegAsm/RegSvcs/MSBuild 入口、白名单分层与父子链检测
> **参考**：MITRE T1218、Microsoft Learn Authenticode 与 dotnet CLI 文档、SigTool/SignTool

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

签名二进制代理的判据不在「进程名是否可疑」，而在「一个微软签名的宿主是否在执行非微软的制品」。三个要素同时成立才算：宿主签名有效、负载由命令行显式指定、父子链出现不该有的组合。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `dotnet.exe` 命令行指向 `%TEMP%`/`%APPDATA%` 下 `.dll` | 托管程序集被当可执行体 | 取程序集路径，看 Sysmon 7 的加载与 11 的落地 |
| `ParentImage` 为 Office/脚本解释器，子进程是 `msbuild.exe`/`InstallUtil.exe` | 典型代理链 | 取 `ParentCommandLine`，判断是否由文档或脚本触发 |
| `installutil.exe` 带 `/U` 与 `/logfile=` | 走卸载入口执行托管代码 | 反查程序集与 `Uninstall` 实现 |
| 命令行含 `-Embedding` 且父进程异常 | COM/宿主嵌入 PowerShell 的正常参数被滥用 | 结合 4104 看脚本块内容 |
| 签名二进制出现在用户目录且仍有效 | 复制不破坏 Authenticode | `signtool verify /pa /all` 复核，确认是发布者放行 |
| Sysmon 7 中 `msbuild.exe` 加载 `%APPDATA%` 程序集 | 内联任务或引用被替换 | 打开 `.proj`/`.csproj` 看 `UsingTask` |
| `Get-AuthenticodeSignature` 报 `NotSigned` 但文件确实签名 | catalog 签名，PowerShell 不做 catalog 查询 | 改 `signtool verify /pa /all` 或 `sigcheck -a` |
| AppLocker 8004 放行、8005 拒绝自建 exe | 白名单按发布者/路径而非哈希 | 读取生效策略确定放行维度 |
| `msiexec.exe` 由 `explorer.exe` 拉起且源为临时目录 | 安装器代理 | 查 MSI 缓存与 1040/11707 事件 |
| `regasm.exe`/`regsvcs.exe` 带 `/U` | COM 反注册入口 | 确认程序集是否有 `[ComUnregisterFunction]` |

最容易误判的是第 7 条：很多二进制是 catalog 签名（签名存放在系统 catalog 数据库而不是 PE 里），`Get-AuthenticodeSignature` 只查嵌入签名，于是返回 `NotSigned`。用错工具会得出「这个文件没签名」的错误结论，进而选错链路。

## 核心知识点

### 代理执行、侧加载与白利用的边界

三者常被混称，日志面完全不同：

| 技术 | 谁发起执行 | 落地物 | ATT&CK |
| --- | --- | --- | --- |
| 签名二进制代理 | 攻击者显式调用签名程序，程序把参数当代码执行 | 程序集、脚本、MSI、项目文件 | T1218 |
| DLL 侧加载 | 签名程序正常启动，被动加载同目录缺失 DLL | DLL | T1574.002 |
| 搜索顺序劫持 | 同上，但靠搜索路径回退 | DLL | T1574.001 |

判据一句话：代理执行里「签名程序是执行主体」，侧加载里「签名程序只是加载器」。这决定了日志：代理链在 Sysmon 1 就暴露（命令行里写着制品路径），侧加载链要看 Sysmon 7（`ImageLoaded` 在用户目录）。

代理执行的经济性在于：白名单通常按「发布者 + 路径」放行，微软签名的二进制天然在内；而它接受「任意路径的输入」这一设计缺陷无法通过签名修复——签名保证的是程序本身没被篡改，不保证它执行的输入是安全的。

### Authenticode：嵌入签名与 catalog 签名

两种存放方式：

| 类型 | 存放位置 | 复制后是否仍有效 | 校验工具 |
| --- | --- | --- | --- |
| 嵌入签名 | PE 的 Certificate Table（数据目录第 5 项） | 有效（签名覆盖 PE 哈希） | `Get-AuthenticodeSignature`、`signtool verify /pa` |
| catalog 签名 | `C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\*.cat` | 有效（按文件哈希在 catalog 中查） | `signtool verify /pa /all`、`sigcheck -a` |

关键推论：把 `C:\Windows\System32\msbuild.exe` 复制到 `C:\Users\Public\` 再执行，签名依然有效。这直接击穿「只允许 Program Files 下程序运行」的路径型白名单，而对发布者型白名单本来就是预期行为。

时间戳与吊销：签名带 RFC3161 时间戳时，证书过期后仍视为有效（验证以签名时刻为准）；吊销状态需要 CRL/OCSP 可达，离线环境的验证结果可能与联网时不同。EDR 若自行做吊销查询，把二进制复制到无网环境反而可能「更安全」。

签名覆盖范围：Authenticode 哈希覆盖 PE 头（除 CheckSum 与 Certificate Table 字段）、节表与节数据。修改版本资源（`CompanyName`、`OriginalFileName`）会破坏签名，除非改动落在哈希排除区——这属于签名格式的边缘研究，不是常规免杀手段。

### 白名单的三层放行维度

| 维度 | 典型实现 | 复制签名二进制的效果 | 规避方向 |
| --- | --- | --- | --- |
| 路径 | AppLocker FilePath 规则、EDR 目录白名单 | 失效（路径变了） | 原地利用，不复制 |
| 哈希 | WDAC Hash 规则、AppLocker FileHash | 失效（哈希不变但规则只列已知文件） | 找未列入的签名二进制 |
| 发布者 | WDAC Publisher 规则、AppLocker Publisher | **仍通过** | 复制到可写目录后执行 |

所以「目标上了 WDAC」不等于「签名程序不能用」：WDAC 的默认策略本来就放行微软签名，除非显式做了「受管安装程序」规则或 Smart App Control 的声誉拦截。Windows 11 22H2+ 的 Smart App Control 会对未知来源的未签名/低声誉程序拦截，但微软签名的系统二进制不受影响。

验证手段：`Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard` 看 `CodeIntegrityPolicyEnforcementStatus`；`Get-AppLockerPolicy -Effective -Xml` 看规则条件类型；更直接的是复制一份签名二进制到用户目录执行 `-version`，能跑就说明是发布者维度。

### dotnet.exe：现代托管程序集宿主

.NET Core/5+ 的 `dotnet.exe`（`C:\Program Files\dotnet\dotnet.exe`）是当前最好用的代理宿主之一，因为它接受「任意路径的托管程序集」：

```powershell
dotnet exec C:\Users\Public\app.dll
dotnet C:\Users\Public\app.dll        # 等价，dll 需可被 host 识别
```

前置条件比想象中多：

1. 目标目录要有 `app.runtimeconfig.json`，声明框架与版本，例如 `{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}`。缺文件时报 host policy 初始化失败（`Failed to initialize the host` / `libhostpolicy` 相关），这是「dotnet 跑不起来」的第一原因。
2. 运行时必须已安装：`dotnet --list-runtimes` 看 `Microsoft.NETCore.App`。只有 .NET Framework 的机器上 `dotnet.exe` 可能根本不存在。
3. `.NET Framework` 程序集不能直接喂给 `dotnet.exe`：它需要 CLR4 与 `mscorlib`，交给 `dotnet` 会报 `BadImageFormatException` 或框架不匹配。这类程序集要走 `InstallUtil`/`RegAsm` 或 `MSBuild`。
4. `dotnet run` 需要项目文件，`dotnet build` 需要 SDK；只有运行时（Runtime）时用 `exec`。

检测上 `dotnet.exe` 的父进程与工作目录是关键：正常开发场景父进程是终端或 IDE，异常场景父进程是 Office、`wscript.exe`、`mshta.exe`，或命令行引用的路径在 `%TEMP%`。

### InstallUtil / RegAsm / RegSvcs / MSBuild：四个托管入口

| 宿主 | 入口 | 必须满足 | 常见报错 |
| --- | --- | --- | --- |
| `InstallUtil.exe /U` | `Installer.Uninstall(IDictionary)` | 类型派生自 `System.Configuration.Install.Installer` | `No public installers with the RunInstallerAttribute.Yes attribute could be found` |
| `RegAsm.exe /U` | `[ComUnregisterFunction]` 静态方法 | 存在该特性的方法 | `RA0000: No types were unregistered`（未执行用户代码） |
| `RegSvcs.exe /U` | 反注册回调 | `System.EnterpriseServices` 程序集 | `RegSvcs cannot unregister` 类错误 |
| `MSBuild.exe <proj>` | `UsingTask` 内联任务 | 任务工厂版本匹配 | `MSB4067`、`MSB4064` |

版本窗口：

- 系统自带的 `MSBuild.exe` 位于 `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\`，只支持 `CodeTaskFactory`；`RoslynCodeTaskFactory` 需要 MSBuild 15.8+（VS 2017 15.8 或 .NET SDK），纯系统环境没有。
- `InstallUtil`/`RegAsm`/`RegSvcs` 随 .NET Framework 4.x 提供，Win10/11 默认带 4.8，因此这条链在 2026 年仍普遍可用；阻力来自 EDR 对 `InstallUtil /U` 这类参数组合的规则，而非 OS。
- 程序集位数与宿主匹配：`InstallUtil.exe` 在 `Framework64` 下只能加载 x64/AnyCPU 程序集，32 位程序集要换 `Framework` 目录下的版本。

检测特征：`InstallUtil /U` 的命令行里 `/logfile=`、`/LogToConsole=false` 是很强的组合特征（正常安装很少同时用）；`RegAsm /U` 罕见，正常部署多用 `/codebase` 注册；`MSBuild` 的异常在于项目文件路径在临时目录且项目里含 `UsingTask`。

### 命令行异常参数与父子链

| 参数/字段 | 正常场景 | 异常场景 |
| --- | --- | --- |
| `-Embedding` | 宿主程序（Office、Exchange）嵌入 PowerShell | 父进程为脚本/文档，且伴随 `-EncodedCommand` |
| `/U` | 卸载软件 | 程序集在 `%TEMP%`，父进程为 Office/WScript |
| `/logfile=` + `/LogToConsole=false` | 静默安装 | 与 `/U` 同时出现且无安装上下文 |
| `-NoProfile -WindowStyle Hidden -EncodedCommand` | 运维脚本 | 与 Office 父进程组合 |
| `dotnet exec <临时目录>` | CI 构建 | 用户会话中由 explorer/Office 拉起 |
| 工作目录 `C:\Windows\System32` 但命令行为用户目录路径 | 少见 | 刻意规避「工作目录也可疑」的规则 |

Sysmon 1 的 `OriginalFileName` 是识别「改名」的关键：把 `msbuild.exe` 改名为 `svchost.exe`，`OriginalFileName` 仍是 `MSBuild.exe`，而 `Image` 显示 `svchost.exe`，两者不一致即为伪装。复制但不改名时该字段一致，无法据此发现——这正是签名代理的隐蔽之处。

### 检测侧：从进程树到 ETW

| 事件 | 判据 |
| --- | --- |
| Sysmon 1 | `ParentImage` ∈ {`WINWORD.EXE`,`EXCEL.EXE`,`wscript.exe`,`cscript.exe`,`mshta.exe`,`rundll32.exe`} 且 `Image` ∈ {`dotnet.exe`,`msbuild.exe`,`InstallUtil.exe`,`regasm.exe`,`regsvcs.exe`} |
| Sysmon 7 | 上述宿主加载的模块路径不在 `C:\Windows\` 与 `C:\Program Files\` 下 |
| Sysmon 11 | 同进程前后出现 `.dll`/`.exe`/`.proj`/`.runtimeconfig.json` 创建 |
| 4688 | 需开启命令行审核，取 `Creator Process Name` 与 `Command Line` |
| 4104 | PowerShell 侧脚本块；`dotnet`/`msbuild` 自身不产生 4104 |
| ETW `Microsoft-Windows-DotNETRuntime` | GUID `{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}`，Loader/JIT keyword 可见程序集加载与动态方法 |
| AppLocker 8004/8005 | 白名单判定结果，8005 拒绝最直接 |

注意 4104 的边界：它只覆盖 PowerShell 引擎。`dotnet.exe` 加载的程序集、`msbuild` 编译的代码不会进 4104；若要补这一块，需要 ETW 的 CLR provider 或 EDR 的模块加载遥测。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Authenticode 嵌入签名与 catalog 签名的存放与校验语义、代理执行 T1218 与侧加载 T1574 的判据边界）｜L2 实现/库层（`dotnet.exe` 的 hostfxr/hostpolicy 与 `runtimeconfig.json`、InstallUtil/RegAsm/RegSvcs/MSBuild 的入口约定、`signtool` 与 `Get-AuthenticodeSignature` 的行为差）｜L3 工具/环境层（Win10 22H2 / Win11 23H2–24H2、.NET Framework 4.8 与 .NET 6/8 并行、WDAC 与 AppLocker 与 Smart App Control 的生效状态）｜L4 题型/出题层（白名单环境下的代理链判断题现在还在考什么）。
- **L1｜嵌入签名与 catalog 签名**：仍然成立。嵌入签名在 PE 的 Certificate Table（数据目录第 5 项），catalog 签名在 `C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\*.cat`，按文件哈希反查；`Get-AuthenticodeSignature` 只查嵌入签名，所以 System32 下 catalog 签名的二进制至今仍报 `NotSigned`，2023–2026 未变，"误判系统二进制未签名"依旧是最高频错误。
- **L1｜签名覆盖范围与三层白名单维度**：仍然成立。Authenticode 哈希覆盖 PE 头（除 CheckSum 与 Certificate Table 字段）、节表与节数据，复制到 `C:\Users\Public` 后签名依然 Valid，所以路径型规则被复制击穿、发布者型规则本就放行微软签名、哈希型规则只列已知文件；结论是"上了 WDAC"不等于"签名程序不能用"，须先读策略再下判断。
- **L2｜`dotnet.exe` 托管宿主与 `runtimeconfig.json`**：仍然成立。.NET 6/8 的 `dotnet exec <dll>` 接受任意路径程序集，但目标目录必须有同名 `.runtimeconfig.json` 声明 tfm 与 `Microsoft.NETCore.App` 版本，缺文件即 `Failed to initialize the host`/libhostpolicy 报错；而 .NET Framework 程序集喂给它必然 `BadImageFormatException`，须先 `dumpbin /clrheader` 与 `corflags` 分流。
- **L2｜InstallUtil/RegAsm/RegSvcs 三个托管入口**：条件可用。三者随 .NET Framework 4.x 提供、Win10/11 默认带 4.8，2024–2026 仍普遍可用，阻力已从 OS 缺失转为 EDR 对 `/U` 加 `/logfile=` 加 `/LogToConsole=false` 组合的规则；`RegAsm /U` 在程序集没有 `[ComUnregisterFunction]` 时只反注册（`RA0000`）而不执行代码，这是最常被误判成"链成功"的假阳性。
- **L2｜系统自带 MSBuild 只有 CodeTaskFactory**：仍然成立。`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe` 仍是 v4.0.30319，只支持 `CodeTaskFactory`，`RoslynCodeTaskFactory` 需 MSBuild 15.8+（VS 2017 15.8 或 .NET SDK）；纯系统环境上写 Roslyn 工厂会报 `MSB4067`/`MSB4064`，先跑 `MSBuild.exe -version` 确认再选工厂。
- **L3｜4104 的覆盖边界**：仍然成立。4104 只覆盖 PowerShell 引擎，`dotnet.exe` 加载的程序集与 `msbuild` 编译执行的代码都不产生 4104；这块空白只能由 `Microsoft-Windows-DotNETRuntime`（GUID `{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}`）的 Loader/JIT 关键字或 EDR 模块加载遥测补，2023–2026 这条边界未被填上。
- **L3｜VBScript 按需功能对 mshta 链的影响**：窗口收窄。Win11 24H2 起 VBScript 成为 Feature on Demand，精简镜像里 `mshta` 承载 `vbscript:` 或 `.vbs` 会因缺 `vbscript.dll` 直接失败，而 JScript、`scrobj.dll` 的 regsvr32 链不受影响；做 mshta 变体前先 `Test-Path` 探该组件，别把"24H2 上 mshta 不灵"错记成宿主整体失效。
- **L3｜AppLocker 8004/8005 与 `OriginalFileName` 对账**：仍然成立。8004 放行、8005 拒绝是白名单维度的直接实证，`Get-AppLockerPolicy -Effective -Xml` 给规则条件类型；Sysmon 1 里 `OriginalFileName` 与 `Image` 不一致仍是"改名伪装"的唯一硬判据，而复制但不改名时两者一致——这正是签名代理的隐蔽处，检测只能靠父子链与模块路径。
- **L3｜`Microsoft-Windows-DotNETRuntime` 与模块加载遥测的取舍**：条件可用。CLR provider 需要显式开 ETW 会话（`logman start` 带 provider GUID）才有数据，默认不开；在企业环境里更常见的是 EDR 的 ImageLoad 遥测，此时 Sysmon 7 的 `ImageLoaded` 落在用户目录就是替代判据，但要求模块加载事件本身被采集。
- **L4｜题型迁移**：条件可用。2023 年后这类题更常给"一台只允许签名程序运行的机器加一份 Sysmon 1/7 日志"让你指出哪条链成立、为什么被 8005 拒，而不是要求现场打包；正文 Step 1（判白名单维度）与 Step 2（判运行时与宿主存在性）仍是解题主线，Step 3 的最小制品验证是最省时的自证手段。
- **验证**：`signtool verify /pa /all /v` 对 System32 下某二进制复核（与 `Get-AuthenticodeSignature` 结果对照，看是否 catalog 签名），`dotnet --list-runtimes` 与 `Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319" -Filter *.exe` 确认宿主存在，最后 `Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 20` 看 8004 与 8005 是否成对出现。

## 攻击链与解题流程

### Step 1 判定白名单维度

**目的**：先确定放行是按路径、哈希还是发布者，避免选到必死的链路。

**命令**：

```powershell
Get-AppLockerPolicy -Effective -Xml -ErrorAction SilentlyContinue | Out-File C:\tmp\al.xml
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus
(Get-MpPreference).AttackSurfaceReductionRules_Ids -join ';'
# 复制测试：签名二进制挪到用户目录后是否仍可执行
Copy-Item "$env:WINDIR\System32\msbuild.exe" C:\Users\Public\mb.exe -Force
& C:\Users\Public\mb.exe -version
```

**失败分支**：`Get-AppLockerPolicy` 不存在 → 客户端未装 AppLocker 模块，改看事件 8004/8005 是否出现；`DeviceGuard` 命名空间无效 → 无 WDAC 遥测，白名单可能只有 EDR 侧；复制后执行报 `Access is denied` 或直接被拦 → 存在执行前拦截（ASR/Smart App Control），转 Step 2 找未被拦的宿主。

### Step 2 确认运行时与可用宿主

**目的**：确定目标上究竟能跑 .NET Core、.NET Framework 还是只有脚本宿主。

**命令**：

```powershell
dotnet --list-runtimes 2>$null
dotnet --list-sdks 2>$null
Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64" -Directory -ErrorAction SilentlyContinue |
  Select-Object Name
foreach ($n in 'InstallUtil.exe','RegAsm.exe','RegSvcs.exe','MSBuild.exe') {
  $p = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\$n"
  [pscustomobject]@{ Name=$n; Exists=(Test-Path $p); Sig=(Get-AuthenticodeSignature $p).Status }
}
```

**失败分支**：`dotnet` 不是内部或外部命令 → 只有 .NET Framework，走 `InstallUtil`/`MSBuild` 线；`Framework64` 不存在 → 32 位系统或未装 Framework，改 `Framework`；`Sig=NotSigned` → 可能是 catalog 签名，用 `signtool verify /pa /all` 复核。

### Step 3 构造最小制品并本地验证（无载荷）

**目的**：证明「宿主能执行我的制品」而不引入真实动作，降低调试成本。

**命令**：

```powershell
# .NET 8 最小控制台工程 + 只写标记文件
$dir = "C:\tmp\proxytest"; New-Item -ItemType Directory -Path $dir -Force | Out-Null
Set-Content "$dir\Program.cs" @'
using System.IO;
class P { static void Main() { File.WriteAllText(@"C:\tmp\proxy_ok.txt", "ok"); } }
'@ -Encoding UTF8
Set-Content "$dir\proxytest.csproj" @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <UseAppHost>false</UseAppHost>
  </PropertyGroup>
</Project>
'@ -Encoding UTF8
Push-Location $dir; dotnet publish -c Release -o .\out | Out-Null; Pop-Location
Get-ChildItem "$dir\out" | Select-Object Name, Length
```

**失败分支**：`error NETSDK1045: 当前 .NET SDK 不支持 net8.0` → 降 `TargetFramework` 到已装版本（`dotnet --list-sdks` 看）；`UseAppHost=false` 仍生成 `.exe` → SDK 版本行为差异，取 `out\*.dll` 即可；`dotnet publish` 需要联网还原包 → 加 `--no-restore` 或改用 `csc.exe` 直接编译（`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`）。

### Step 4 用签名宿主执行并采集父子链

**目的**：在不改宿主的前提下，确认代理链成立并记录可观测点。

**命令**：

```powershell
$out = "C:\tmp\proxyout"; New-Item -ItemType Directory -Path $out -Force | Out-Null
Copy-Item "C:\tmp\proxytest\out\*" $out -Recurse -Force
& "$env:ProgramFiles\dotnet\dotnet.exe" exec "$out\proxytest.dll"
Start-Sleep -Seconds 2
Test-Path C:\tmp\proxy_ok.txt
# 采集父子链与模块加载
$x = @"
<QueryList><Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
<Select Path="Microsoft-Windows-Sysmon/Operational">*[System[(EventID=1 or EventID=7 or EventID=11)]]</Select>
</Query></QueryList>
"@
Get-WinEvent -FilterXml $x -MaxEvents 120 -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'dotnet|proxytest' } |
  Select-Object TimeCreated, Id, @{n='M';e={$_.Message.Substring(0,140)}} | Format-List
```

**失败分支**：`Failed to initialize the host` / 缺 `runtimeconfig.json` → 把 `proxytest.runtimeconfig.json` 一并复制；`You must install .NET to run this application` → 目标机无对应运行时，改用自包含发布或换 .NET Framework 线；`proxy_ok.txt` 未生成 → 看 4688 的退出码或事件 1000，确认是加载失败还是权限问题。

### Step 5 签名与日志自检

**目的**：确认宿主签名状态、以及哪条遥测已经记录了整条链。

**命令**：

```powershell
$st = "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe"
if (Test-Path $st) {
  & $st verify /pa /all /v "$env:ProgramFiles\dotnet\dotnet.exe" 2>&1 | Select-Object -First 12
} else {
  Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Select-Object -First 1 FullName
}
Get-AuthenticodeSignature "$env:ProgramFiles\dotnet\dotnet.exe" | Format-List Status, StatusMessage, SignerCertificate
Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 20 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, @{n='M';e={$_.Message.Substring(0,120)}}
```

**失败分支**：`signtool` 找不到 → SDK 路径随版本变化，用 `Get-ChildItem` 搜或用 `sigcheck -a` 替代；`Get-AuthenticodeSignature` 报 `NotSigned` 但 signtool 通过 → 说明是 catalog 签名，属预期；AppLocker 日志通道不存在 → 未启用 AppLocker 审计，只能依赖 Sysmon/4688。

## 常见变体与绕过

1. **`dotnet exec` + 伪造 runtimeconfig** → 目标装了 .NET 6/8 运行时 → 与主线差异是需要随制品附带 `.runtimeconfig.json`，命令行极短。
2. **`dotnet` 自包含发布** → 目标无运行时但允许大文件落地 → 与主线差异是制品含完整运行时（上百 MB），Sysmon 11 会看到大量文件创建。
3. **MSBuild 内联任务（`CodeTaskFactory`）** → 仅有 .NET Framework 4.x → 与主线差异是执行发生在编译阶段，可能不落可执行文件。
4. **MSBuild + `RoslynCodeTaskFactory`** → 目标装了 VS Build Tools 或 SDK → 与主线差异是需 MSBuild 15.8+，语法与工厂名不同。
5. **InstallUtil `/U`** → 有 Framework 4.x 且能写程序集 → 与主线差异是入口在 `Uninstall`，命令行带 `/U` 与 `/logfile=`。
6. **RegAsm `/U` 或 RegSvcs `/U`** → 程序集带 COM 反注册回调 → 与主线差异是必须实现 `[ComUnregisterFunction]`，否则只反注册不执行。
7. **mshta 承载脚本** → 需要脚本宿主且 VBScript/JScript 可用 → 与主线差异是不走 .NET，命令行出现 URL 或 `vbscript:`。
8. **regsvr32 + scrobj.dll** → 需要 COM scriptlet 支持 → 与主线差异是命令行出现 `scrobj.dll`，强特征。
9. **msiexec `/q /i`** → 允许安装器执行 → 与主线差异是落地为 MSI 缓存，事件 1040/11707 可见。
10. **复制签名二进制到用户目录** → 白名单按发布者 → 与主线差异是不改命令行、只改路径，直接击穿路径型规则。
11. **借用 `-Embedding` 的宿主** → Office/COM 自动化场景 → 与主线差异是父进程是文档宿主，脚本解释器参数看起来「正常」。

## 工具与脚本模板

- **signtool**：`verify /pa /all /v` 做完整链验证（含 catalog 查询），`sign` 侧用于对照。
- **Get-AuthenticodeSignature**：快速批量校验嵌入签名，注意不做 catalog 查询。
- **sigcheck（Sysinternals）**：`-a -q` 输出签名主体、时间戳、哈希，`-h` 只看哈希。
- **Sysmon**：1/7/11 三件套，父子链与模块加载的主力遥测。
- **Process Monitor**：`Process Create` + `Load Image` + `CreateFile`，看宿主实际读了哪些文件。
- **Process Hacker / System Informer**：按进程看模块、命令行与环境变量。
- **dotnet CLI**：`--list-runtimes`、`--list-sdks`、`publish -c Release -o`，确认宿主能力与产物形态。
- **csc.exe**：`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`，无 SDK 时直接编译单文件。
- **corflags**：判断程序集是否 AnyCPU/32 位优先，决定宿主目录选 `Framework` 还是 `Framework64`。
- **ILSpy / dnSpy**：查看程序集入口点、`Installer` 派生、`ComUnregisterFunction` 特性。
- **Get-AppLockerPolicy**：`-Effective -Xml` 取生效规则，判断放行维度。
- **New-CIPolicy（ConfigCI 模块）**：生成/审计 WDAC 策略，`-Audit` 模式可看「本该拦什么」。

可复制脚本：核对候选宿主的签名与放行维度。

```powershell
<#
  Test-SignedProxy.ps1
  作用: 对一批微软签名宿主做「签名有效性 + catalog 回退 + 可复制性」三项检查，
        输出 CSV，帮助判断白名单是按路径、哈希还是发布者放行。
  用法: .\Test-SignedProxy.ps1 -Out C:\tmp\proxy.csv
  输入: 本机已安装的候选宿主路径
  输出: CSV，列 = Name, Path, Embedded, Catalog, CopiedRuns, Publisher
#>
param([string]$Out = "$env:TEMP\proxy.csv")

$candidates = @(
  "$env:ProgramFiles\dotnet\dotnet.exe",
  "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe",
  "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
  "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe",
  "$env:WINDIR\System32\mshta.exe",
  "$env:WINDIR\System32\regsvr32.exe"
)

function Get-CatalogStatus([string]$p) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse `
                    -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object FullName -match '\\x64\\' | Select-Object -First 1
    if (-not $signtool) { return 'signtool-missing' }
    $r = & $signtool.FullName verify /pa /all $p 2>&1
    if ($LASTEXITCODE -eq 0) { return 'Valid' } else { return 'Invalid' }
}

$rows = foreach ($p in $candidates) {
    if (-not (Test-Path $p)) {
        [pscustomobject]@{ Name=(Split-Path $p -Leaf); Path=$p; Embedded='absent';
                           Catalog=''; CopiedRuns=$false; Publisher='' }
        continue
    }
    $s = Get-AuthenticodeSignature -FilePath $p
    $tmp = Join-Path $env:TEMP ("sp_" + (Split-Path $p -Leaf))
    Copy-Item $p $tmp -Force -ErrorAction SilentlyContinue
    $runs = $false
    if (Test-Path $tmp) {
        try { & $tmp -version *> $null; $runs = ($LASTEXITCODE -ne $null) } catch { $runs = $false }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    [pscustomobject]@{
        Name       = Split-Path $p -Leaf
        Path       = $p
        Embedded   = $s.Status
        Catalog    = Get-CatalogStatus $p
        CopiedRuns = $runs
        Publisher  = if ($s.SignerCertificate) { $s.SignerCertificate.Subject.Split(',')[0] } else { '' }
    }
}
$rows | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host ("[+] {0} 个候选 -> {1}" -f @($rows).Count, $Out)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 用 `Get-AuthenticodeSignature` 判断 catalog 签名 | 系统二进制显示 `NotSigned`，误判为不可信 | `signtool verify /pa /all <path>` 或 `sigcheck -a` 复核 |
| 复制签名二进制后认为签名失效 | 结论与实测矛盾 | 复制到 `C:\Users\Public` 后跑 `-version`，再看 `signtool verify` |
| 只有 Runtime 没有 SDK | `dotnet publish`/`build` 报 `NETSDK` 错误 | `dotnet --list-sdks`；改用 `csc.exe` 或 `exec` |
| 漏带 `runtimeconfig.json` | `Failed to initialize the host` / `libhostpolicy` 报错 | 目标目录 `Get-ChildItem *.json`；补文件后重跑 |
| 把 .NET Framework 程序集交给 `dotnet` | `BadImageFormatException` 或框架不匹配 | `dumpbin /clrheader` 与 `corflags` 判断 CLR 版本 |
| 系统 MSBuild 用 `RoslynCodeTaskFactory` | `MSB4067`/任务工厂找不到 | `& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe" -version` |
| `RegAsm /U` 没有 `ComUnregisterFunction` | 反注册成功但自己的代码没执行 | 反编译查特性；`RA0000: No types were unregistered` |
| 只查 4104 就断言「无记录」 | dotnet/msbuild 链本来就不产出 4104 | 改为查 Sysmon 1/7/11 与 4688 |
| 用改名伪装宿主 | `OriginalFileName` 与 `Image` 不一致，反而更可疑 | `(Get-Item x.exe).VersionInfo.OriginalFilename` |

## 进阶方向

1. **Authenticode 格式细节**：读 Microsoft 的 PE 签名结构与「What is Authenticode」文档，理解哈希排除区、双签名（SHA1+SHA256）与时间戳的作用。
2. **WDAC 策略语言**：用 `New-CIPolicy` 生成策略并切到 Audit 模式，观察目标程序在「签名 + 文件规则 + 受管安装程序」三种规则下的判定差异。
3. **CLR 宿主接口**：研究 `ICLRRuntimeHost`/`hostfxr` 与 `dotnet exec` 的启动流程，理解为什么缺 `runtimeconfig.json` 会直接失败，以及能否通过环境变量（`DOTNET_ROOT`、`DOTNET_ADDITIONAL_DEPS`）改变绑定。
4. **托管入口的更多面**：`AppDomainManager`、`AssemblyLoadContext`、`ModuleInitializer` 都能在「合法宿主加载合法程序集」的框架内执行代码，读对应文档可以扩展代理面。
5. **检测工程**：把 Sysmon 1 的父子链与 Sysmon 7 的模块路径做关联规则，再叠加签名主体字段，读 SigmaHQ 中 `proc_creation_win_installutil`、`proc_creation_win_msbuild` 一类规则的设计。

## 参考来源

- [MITRE ATT&CK T1218 System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/) （访问于 2026-12-13）
- [MITRE ATT&CK T1218.004 InstallUtil](https://attack.mitre.org/techniques/T1218/004/) （访问于 2026-12-13）
- [Microsoft Learn - Authenticode](https://learn.microsoft.com/en-us/windows/win32/seccrypto/authenticode) （访问于 2026-12-13）
- [Microsoft Learn - SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) （访问于 2026-12-13）
- [Microsoft Learn - dotnet exec command](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-exec) （访问于 2026-12-13）
- [Microsoft Learn - .NET runtime configuration](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/) （访问于 2026-12-13）
- [Microsoft Learn - New-CIPolicy](https://learn.microsoft.com/en-us/powershell/module/configci/new-cipolicy) （访问于 2026-12-13）
- [Microsoft Learn - Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) （访问于 2026-12-13）
- [GitHub - icsharpcode/ILSpy](https://github.com/icsharpcode/ILSpy) （访问于 2026-12-13）
