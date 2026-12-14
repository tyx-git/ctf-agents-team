---
title: "CTF Misc - LOLBAS 执行链与日志特征"
categories: ["misc"]
topics:
  - "regsvr32 scrobj.dll 脚本宿主链"
  - "mshta 与 HTA 安全区域限制"
  - "InstallUtil 与 RegAsm 的 /U 入口"
  - "MSBuild 内联任务版本窗口"
  - "4688 命令行与 4104 日志面"
signals:
  - "命令行出现 regsvr32 且参数含 /i: 与 scrobj.dll"
  - "命令行出现 mshta 且目标为 http(s):// 或 vbscript: 内联脚本"
  - "命令行出现 InstallUtil.exe 且带 /logfile= /LogToConsole=false /U"
  - "Sysmon 1 中 ParentImage=WmiPrvSE.exe 或 mshta.exe，子进程为 cmd/powershell"
  - "certutil 或 bitsadmin 进程伴随 Sysmon 22 的陌生域名 DNS 查询"
  - "4104 的 ScriptBlockText 含 New-Object Net.WebClient 或 Start-BitsTransfer"
  - "MSBuild.exe 命令行指向 %TEMP% 下的 .proj 或 .csproj"
  - "AppLocker 事件 8004/8005 记录某二进制被允许/拒绝执行"
load_when: "目标处于 AppLocker/WDAC/受限 PowerShell 环境，需要从在册签名二进制里挑一条可执行链并预判日志暴露时加载"
---

# CTF Misc - LOLBAS 执行链与日志特征

> **适用版本**：Windows 10 22H2、Windows 11 23H2–24H2；.NET Framework 4.8 与 .NET 8 并存环境
> **最后更新**：2026-12-13
> **覆盖**：LOLBAS 分类与选型、regsvr32/mshta/InstallUtil/RegAsm/MSBuild/WMIC/msiexec 的参数级边界、AppLocker 默认规则下的可用子集、检测侧 4688/Sysmon 1/3/11/22 与 4104
> **参考**：LOLBAS Project、MITRE T1218、Microsoft Learn AppLocker 与 MSBuild 文档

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

LOLBAS 的判据核心是「父进程与命令行不匹配」：一个签名二进制在做它文档里没写的事。单看进程名没有意义（`msbuild.exe` 天天在跑），要看参数指向哪里、子进程是谁、有没有伴随落地与出网。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `regsvr32` 命令行含 `/i:` 且同时出现 `scrobj.dll` | COM scriptlet 执行链 | 取 `/i:` 后的路径/URL，判断是本地 XML 还是远程 |
| `mshta` 参数为 URL 或以 `vbscript:`/`javascript:` 开头 | HTA 或内联脚本执行 | 看安全区域与是否弹确认框；查 Sysmon 3/22 |
| `InstallUtil.exe` 带 `/U` 与 `/logfile=` | 走卸载路径执行托管代码 | 反查被加载程序集路径与 4104 |
| `MSBuild.exe` 命令行指向 `%TEMP%` 下 `.proj` | 内联任务编译执行 | 打开项目文件查 `UsingTask` 的 TaskFactory |
| `ParentImage` 为 `WmiPrvSE.exe` | WMI 创建进程，规避父子链直觉 | 查 `Microsoft-Windows-WMI-Activity/Operational` 5857/5861 |
| `certutil`/`bitsadmin` 进程伴随陌生域名解析 | 下载器行为 | Sysmon 22 取 `QueryName`，Sysmon 3 取目标 IP |
| 4104 记录 `.DownloadString(` 或 `Invoke-Expression` | PowerShell 侧下载执行 | 取 `ScriptBlockId` 串联同会话其他块 |
| AppLocker 8004/8005 出现目标二进制 | 白名单策略判定记录 | 8005 为拒绝，说明该链被规则挡住 |
| `rundll32` 第二个参数是 `dll,Export` 且 dll 在用户目录 | 导出函数代理执行 | `dumpbin /exports` 看导出签名是否匹配 |
| `wmic process call create` 出现在命令行 | WMI 远程/本地创建进程 | 确认 build：24H2 起 WMIC 默认不随系统提供 |

一个常被忽略的事实：AppLocker 的默认规则放行 `%WINDIR%\*` 与 `%PROGRAMFILES%\*`，而绝大多数 LOLBAS 恰好躺在 `System32`，所以「上了 AppLocker」并不等于「LOLBAS 不可用」。真正压住它们的是 ASR 规则、WDAC 的哈希/发布者规则，以及对脚本宿主的额外限制。

## 核心知识点

### 分类与选型：先看要什么能力

LOLBAS 站点按 function 打标签，实务上按「需要的能力」反查更有效：

| 能力 | 代表二进制 | 关键参数 | 前置条件 |
| --- | --- | --- | --- |
| 下载 | `certutil.exe` | `-urlcache -split -f <URL> <out>` | 能出网；代理需 `-p` 或系统代理 |
| 下载 | `bitsadmin.exe` | `/transfer <job> /download /priority normal <URL> <out>` | BITS 服务可用（默认可用） |
| 下载 | `curl.exe` | `-o <out> <URL>` | Win10 1803+ 内置 |
| 执行脚本 | `mshta.exe` | `<URL>`、`vbscript:...` | 安全区域允许；VBScript 引擎存在 |
| 执行 COM 脚本 | `regsvr32.exe` | `/s /n /u /i:<URL或路径> scrobj.dll` | `scrobj.dll` 可解析 |
| 执行 .NET | `InstallUtil.exe` | `/logfile= /LogToConsole=false /U <asm>` | .NET Framework 4.x；类型派生自 `Installer` |
| 编译执行 | `MSBuild.exe` | `<proj>`（内联 `UsingTask`） | 项目文件可用；对应 TaskFactory 受 MSBuild 版本约束 |
| 代理执行 | `rundll32.exe` | `<dll>,<Export>` | 导出签名匹配 `void CALLBACK(HWND,HINSTANCE,LPSTR,int)` |
| 安装器代理 | `msiexec.exe` | `/q /i <URL或路径>` | MSI 可下载；安装策略未禁 |
| 兼容层代理 | `pcalua.exe` | `-a <exe>` | 程序兼容助手存在 |

选型的三个硬问题：目标 build 上这个二进制还在不在（`wmic` 在 24H2 已默认缺席）、它的依赖是否装（VBScript 已是可按需卸载的功能）、以及白名单是按路径还是按发布者。签名发布者规则下，把 `msbuild.exe` 复制到 `%TEMP%` 仍然通过，因为签名跟着文件走。

### regsvr32 与 scrobj.dll：脚本宿主链的边界

`regsvr32` 的四个参数组合出这条链：

- `/s` 静默，不弹成功提示；
- `/n` 不调用 `DllRegisterServer`（否则会去注册 `scrobj.dll` 本身）；
- `/u` 走反注册路径；
- `/i:<cmdline>` 把参数传给 `DllInstall`，`scrobj.dll` 的 `DllInstall` 会把它当作 scriptlet 的 URL 或路径处理。

scriptlet 是一个 XML：`<scriptlet><registration progid="..." classid="{...}"/><script language="JScript"><![CDATA[ ... ]]></script></scriptlet>`。`classid` 必须是合法 GUID，`progid` 用于注册；脚本语言支持 JScript/VBScript（受本机脚本引擎可用性约束）。

限制与状态（2026 年视角）：该链在 Win10 22H2 与 Win11 23H2/24H2 上机制未变，`scrobj.dll` 仍在 `System32`；阻力来自检测而非 OS——命令行里 `scrobj.dll` 是强特征，多数 EDR 直接告警。远程 URL 依赖 URLMON/WinINet 的下载路径，受代理与 TLS 版本影响；若目标禁用了 `scrobj.dll` 的 COM 注册（少见），链直接失效。

验证方式（不带载荷）：把 `/i:` 指向一个只写日志文件的 scriptlet，观察 `%TEMP%` 是否出现该文件，同时 `Get-WinEvent` 查 4688 是否记录了完整命令行。

### mshta 与 HTA 的安全区域

`mshta.exe` 有两条用法：远程/本地 `.hta` 文件，以及 `vbscript:`/`javascript:` 内联协议。

安全区域是主要限制：mshta 按 URL 所在区域决定是否提示。Internet 区域的远程 HTA 通常弹出「打开文件 - 安全警告」，Intranet/受信任站点、或本地不带 MOTW 的 HTA 才会静默执行。所以「远程 mshta 一定静默」是错的，实际投放多用容器（ISO/IMG）剥掉 MOTW，或落到本地目录再执行。

版本窗口：Windows 11 24H2 起 VBScript 作为「按需功能」处理，微软已公布弃用时间线；若目标未安装 VBScript 引擎，`mshta vbscript:...` 会失败并报脚本引擎缺失，而 JScript 引擎仍随系统提供。判断方法：`mshta` 跑一段 `javascript:` 与 `vbscript:` 各一次，看哪条报错。

### .NET 三件套：InstallUtil / RegAsm / RegSvcs / MSBuild

这四个是「用微软签名程序加载自己的托管代码」的主力，差别在入口方法：

| 二进制 | 默认路径 | 触发入口 | 必要标记/条件 |
| --- | --- | --- | --- |
| `InstallUtil.exe` | `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\` | `/U` → `Uninstall(IDictionary)` | 类型派生自 `System.Configuration.Install.Installer` |
| `RegAsm.exe` | 同上 | `/U` → 反注册回调 | 需要 `[ComUnregisterFunction]` 静态方法，否则不执行用户代码 |
| `RegSvcs.exe` | 同上 | `/U` → 反注册回调 | 需要 `System.EnterpriseServices` 与对应特性 |
| `MSBuild.exe` | 同上（.NET Framework 4.0 版） | 构建时执行 `UsingTask` | 内联任务需 `CodeTaskFactory`（MSBuild 4.0 支持） |

关键版本约束：

- 系统自带的 `MSBuild.exe`（`v4.0.30319`）只支持 `CodeTaskFactory`；`RoslynCodeTaskFactory` 需要 MSBuild 15.8+（VS 2017 15.8 或 .NET SDK），在纯系统环境里不可用。写项目文件时用错工厂，报 `MSB4067`/`MSB4064` 之类错误，是「编译不执行」的首要原因。
- `InstallUtil /U` 的价值在于卸载路径通常不检查安装状态，直接调用 `Uninstall`；`/logfile= /LogToConsole=false` 只是把日志关掉，便于静默。
- `RegAsm /U` 若程序集没有 `ComUnregisterFunction`，会正常反注册类型库但不执行任何自定义代码 —— 这条常被误判成「方法失效」。
- 三个工具都要求目标程序集是**托管程序集**且位数/框架匹配；用 `corflags` 或 `dumpbin /clrheader` 确认。

### 下载与暂存：certutil / bitsadmin / curl / msiexec

- `certutil -urlcache -split -f <URL> <out>` 走 CryptoAPI 的 URL 缓存路径，进程网络行为对外是普通 HTTP(S)；`-decode`/`-decodehex` 用于把 base64/hex 还原成二进制。注意 `-urlcache` 在新版文档中被弱化，目标为 Server 2025 或高补丁级别时先实测再依赖。
- `bitsadmin /transfer` 依赖 BITS 服务，特点是断点续传、后台传输、可跨会话存活；`bitsadmin` 本身已被标记为弃用，PowerShell 侧 `Start-BitsTransfer` 是等价物。
- `curl.exe` 自 Win10 1803 内置，参数与 Linux 版基本一致，是最不显眼的一条（很多环境把它当运维工具）。
- `msiexec /q /i <URL>` 由 Windows Installer 服务下载并安装，进程链是 `msiexec.exe` → MSI 自定义动作；MOTW 会随下载传递，`/q` 下仍可能因签名/来源被拦。
- `expand.exe`、`tar.exe`（Win10 1803+ 的 bsdtar）用于解包，常与下载链组合。

### WMIC、msiexec 与兼容层：可用性随时间变化

- `wmic.exe`：微软自 Windows 10 21H2 起将其标记为弃用，Windows 11 24H2 起不再默认随系统安装（作为按需功能）。`wmic process call create "<cmd>"` 在旧 build 上仍是「无父子链直觉」的执行方式，但在 24H2 上会直接 `'wmic' 不是内部或外部命令`。替代是 PowerShell 的 `Invoke-CimMethod -ClassName Win32_Process -MethodName Create`。
- `msiexec.exe`：始终在册，`/q /i` 与 `/y`（反注册）都可被滥用；检测看父子链（`explorer.exe`/`winword.exe` → `msiexec.exe`）与 MSI 源路径。
- `cmstp.exe /s <inf>`：连接配置文件安装器，`/s` 静默。该二进制在部分 Windows 11 版本被移除或受策略限制，执行前先 `Test-Path C:\Windows\System32\cmstp.exe`。
- `odbcconf.exe /a {regsvr <dll>}`：ODBC 配置工具加载任意 DLL，需 DLL 导出 `DllRegisterServer`。
- `pcalua.exe -a <exe>`：程序兼容助手代理启动，属于「签名宿主 + 任意参数」的典型。
- `verclsid.exe /C {CLSID}`：按 CLSID 实例化 COM 对象做校验，可与 COM 劫持链组合（见 COM 篇）。

### 检测侧：命令行、父子链与脚本块

| 事件 | 内容 | 关键判据 |
| --- | --- | --- |
| 4688 | 进程创建 | 需要 `ProcessCreationIncludeCmdLine_Enabled=1` 才有 `CommandLine`；否则只有进程名 |
| Sysmon 1 | 进程创建 | `CommandLine`、`ParentImage`、`ParentCommandLine`、`IntegrityLevel`、`OriginalFileName` |
| Sysmon 3 | 网络连接 | `Image` 为 LOLBAS 且目的地址陌生 |
| Sysmon 11 | 文件创建 | `TargetFilename` 为 `%TEMP%`/`%APPDATA%` 下的 `.exe`/`.dll`/`.hta` |
| Sysmon 22 | DNS 查询 | `QueryName` 与 `Image` 关联，抓下载器最早的信标 |
| 4104 | PowerShell 脚本块 | `ScriptBlockText` 含 `DownloadString`、`FromBase64String`、`Invoke-Expression` |
| 8004/8005 | AppLocker 允许/拒绝 | 判断某链是否被策略挡住，比猜快 |

命令行审核的开启位置：`计算机配置 → 管理模板 → 系统 → 审核进程创建 → 在进程创建事件中包含命令行`，对应注册表 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1`。很多环境只开了 4688 没开这个开关，导致「有事件没命令行」，误判为「没有被记录」。

脚本侧的边界：4104 只覆盖 PowerShell；`cscript.exe`/`wscript.exe` 执行的 VBScript/JScript 由 AMSI 在脚本宿主进程内扫描，不进 4104。因此同一条 `.vbs` 落地，4304/4104 都不会有，能看到的只有 4688/Sysmon 1 与文件创建事件。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是「签名二进制按文档执行」这一信任模型本身，以及脚本宿主的安全区域与脚本引擎可用性；L2 实现/库层是 regsvr32 的 /i: 参数、mshta 的协议前缀、InstallUtil 与 RegAsm 的 /U 入口、MSBuild 的任务工厂；L3 工具/环境层是 4688、Sysmon 1/3/11/22、4104 与 AppLocker 8004/8005；L4 题型/出题层是「父进程与命令行不匹配」——签名程序在做文档里没写的事。
- **L1｜regsvr32 加 scrobj.dll 的机制没有变**：条件可用。四个参数 /s /n /u /i:<URL 或路径> 让 DllInstall 把参数当 scriptlet 处理，scriptlet 是带 classid 的 XML，脚本语言受本机引擎约束；2026 年在 22H2 与 23H2/24H2 上 scrobj.dll 仍在 System32，阻力来自检测而非 OS，命令行里出现 scrobj.dll 本身就是强特征。
- **L1｜mshta 的安全区域决定是否静默**：仍然成立。mshta 按 URL 所在区域决定提示，Internet 区域的远程 HTA 通常弹「打开文件 - 安全警告」，只有 Intranet、受信任站点或本地不带 MOTW 的 HTA 才静默；所以「远程 mshta 一定静默」是错的，实际投放多先用容器剥掉 MOTW 或落到本地目录再执行。
- **L2｜VBScript 引擎从 24H2 起变成按需功能**：窗口收窄。mshta vbscript: 在未装引擎的机器上报脚本引擎缺失，JScript 仍随系统提供；2024 年 5 月微软公布弃用时间线后，依赖 .vbs 与 vbscript: 的链在旧 build 上成立、在新 build 上要按发布说明实测，判断方法是用两种前缀各跑一次看哪条报错。
- **L2｜MSBuild 的内联任务受版本约束**：仍然成立。系统自带的 v4.0.30319 只支持 CodeTaskFactory，RoslynCodeTaskFactory 需要 MSBuild 15.8 以上（VS 2017 15.8 或 .NET SDK），纯系统环境里用错工厂会报 MSB4067 或 MSB4064，表现为「编译不执行」；写项目文件前先用 -version 确认版本。
- **L2｜InstallUtil 与 RegAsm 的 /U 入口条件不同**：仍然成立。InstallUtil 的 /U 调 Uninstall(IDictionary)，类型必须派生自 System.Configuration.Install.Installer；RegAsm 的 /U 需要 ComUnregisterFunction 静态方法，否则只反注册类型库不执行任何用户代码，这条常被误判成方法失效；两者都要求目标程序集是托管程序集且位数与框架匹配。
- **L2｜wmic 在 24H2 上不再默认安装**：已失效。微软自 21H2 起标记弃用，24H2 起作为按需功能提供，wmic process call create 直接报「不是内部或外部命令」；替代是 Invoke-CimMethod -ClassName Win32_Process -MethodName Create，父进程链语义也随之改变，照抄清单不看 build 是这类题的第一大坑。
- **L3｜AppLocker 默认规则放行 WINDIR 与 PROGRAMFILES**：仍然成立。绝大多数 LOLBAS 正好躺在 System32，所以「上了 AppLocker」不等于链不可用；真正压住它们的是 ASR 规则、WDAC 的哈希与发布者规则以及对脚本宿主的额外限制，判断前先用 Get-AppLockerPolicy -Effective -Xml 取实际生效面。
- **L3｜4104 只覆盖 PowerShell**：仍然成立。cscript 与 wscript 执行的 VBScript、JScript 由 AMSI 在宿主进程内扫描，不进 4104，所以同一条 .vbs 落地只有 4688、Sysmon 1 与文件创建可见；把「4104 没有记录」当成「脚本没执行」是评估检测面时最常见的错误。
- **L4｜题型判据：父进程与命令行不匹配**：仍然成立。单看进程名没有意义（msbuild 天天在跑），要看参数指向哪里、子进程是谁、有没有伴随落地与出网；高价值组合是 ParentImage 为 WmiPrvSE.exe、命令行指向 %TEMP% 下的 .proj、或 certutil 伴随陌生域名解析。
- **验证**：先 `Get-AppLockerPolicy -Effective -Xml` 与 `Get-ExecutionPolicy -List` 定策略面，再 `Test-Path C:\Windows\System32\wmic.exe` 与 `Test-Path C:\Windows\System32\cmstp.exe` 确认二进制在不在；然后用只写文件的 scriptlet 跑 `regsvr32 /s /n /u /i:C:\tmp\probe.sct scrobj.dll` 并 `Test-Path C:\tmp\probe.txt`，最后 `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688} -MaxEvents 20` 看命令行字段是否为空，为空说明只开了审核没开命令行开关。

## 攻击链与解题流程

### Step 1 确认策略实际生效面

**目的**：判断是 AppLocker、WDAC 还是仅执行策略，避免选到已被挡死的链。

**命令**：

```powershell
Get-ExecutionPolicy -List | Format-Table
Get-AppLockerPolicy -Effective -Xml -ErrorAction SilentlyContinue | Out-File C:\tmp\applocker.xml
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus
```

**失败分支**：`Get-AppLockerPolicy` 报 `未被识别为 cmdlet` → 未装 AppLocker 模块（客户端默认无），改看 `C:\Windows\System32\AppLocker` 目录与事件日志 8004/8005；`Get-CimInstance` 报 `Invalid namespace` → 该系统无 Device Guard WMI 提供者，说明只有普通执行策略；`CodeIntegrityPolicyEnforcementStatus=0` 表示 WDAC 未强制。

### Step 2 枚举本机可用的签名二进制

**目的**：在「在册 + 签名 + 存在」三条件下缩出候选，避免照抄网上清单。

**命令**：

```powershell
$names = 'mshta.exe','regsvr32.exe','rundll32.exe','installutil.exe','msbuild.exe',
         'regasm.exe','regsvcs.exe','cscript.exe','wscript.exe','certutil.exe',
         'bitsadmin.exe','msiexec.exe','wmic.exe','cmstp.exe','odbcconf.exe','pcalua.exe','curl.exe'
$c = foreach ($n in $names) {
  $sys = Join-Path $env:WINDIR "System32\$n"
  $fx  = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\$n"
  foreach ($p in @($sys,$fx)) {
    if (Test-Path $p) {
      $s = Get-AuthenticodeSignature $p
      [pscustomobject]@{ Name=$n; Path=$p; Sig=$s.Status; Signer=$s.SignerCertificate.Subject.Split(',')[0] }
    }
  }
}
$c | Format-Table -Auto
```

**失败分支**：`Signer` 为空但 `Sig=NotSigned` → 该文件可能是 catalog 签名，`Get-AuthenticodeSignature` 不做 catalog 查询，改用 `signtool verify /pa /all <path>`；路径全不存在 → 目标可能是精简版 Windows 或 Server Core，回到 Step 1 重新评估。

### Step 3 选链并做无载荷验证

**目的**：确认「参数能走到代码执行」而不先触发检测，用副作用证明链路通。

**命令**：

```powershell
# 以 regsvr32 + scriptlet 为例：scriptlet 只做文件写入，验证链路是否成立
$sc = @'
<?xml version="1.0"?>
<scriptlet>
 <registration progid="CtfProbe" classid="{11111111-2222-3333-4444-555555555555}"/>
 <script language="JScript">
  <![CDATA[ new ActiveXObject("Scripting.FileSystemObject")
            .CreateTextFile("C:\\tmp\\probe.txt", true).Write("ok"); ]]>
 </script>
</scriptlet>
'@
Set-Content -Path C:\tmp\probe.sct -Value $sc -Encoding ASCII
& "$env:WINDIR\System32\regsvr32.exe" /s /n /u /i:C:\tmp\probe.sct scrobj.dll
Test-Path C:\tmp\probe.txt
```

**失败分支**：没有 `probe.txt` 且无报错 → `/s` 吞掉了错误，去掉 `/s` 重跑看对话框；报 `0x80070005` → scriptlet 的 `classid` 非法或 COM 注册被禁；报「找不到 scrobj.dll」→ 32 位 `regsvr32` 在 `SysWOW64`，显式给全路径；目标已禁用 VBScript/JScript 引擎 → 换 `mshta` 的 JScript 内联或 `InstallUtil`。

### Step 4 落地与执行，记录可观测点

**目的**：在执行的同时采集「谁生成了谁、写了什么文件、连了哪里」三组证据。

**命令**：

```powershell
$log = "C:\tmp\lolbas-probe.csv"
& "$env:ProgramFiles\Sysinternals\Procmon64.exe" /Quiet /Minimized /BackingFile C:\tmp\lb.pml
Start-Sleep -Seconds 2
& "$env:WINDIR\System32\mshta.exe" "C:\tmp\probe.hta"   # 换成实际链
Start-Sleep -Seconds 5
& "$env:ProgramFiles\Sysinternals\Procmon64.exe" /Terminate
& "$env:ProgramFiles\Sysinternals\Procmon64.exe" /OpenLog C:\tmp\lb.pml /SaveAs C:\tmp\lb.csv
Import-Csv C:\tmp\lb.csv |
  Where-Object { $_.Operation -in 'Process Create','CreateFile','TCP Connect' } |
  Select-Object -First 40 Time of Day, Process Name, Operation, Path, Result | Format-Table -Auto
```

**失败分支**：`Process Create` 为空 → Procmon 未以管理员运行（进程事件需要提升）；HTA 弹「安全警告」→ 说明落在 Internet 区域，改为本地无 MOTW 路径或换 `regsvr32`；子进程立即退出 → 看 4688 的 `ExitStatus`（4689）或事件 1000 的异常码。

### Step 5 日志自检：确认暴露面

**目的**：在交付前知道哪条日志已经记录，决定是否降噪。

**命令**：

```powershell
$since = (Get-Date).AddMinutes(-10)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'mshta|regsvr32|installutil|msbuild' } |
  Select-Object TimeCreated, @{n='Cmd';e={($_.Message -split "`n" | Select-String '命令行|Command Line') -join ''}} |
  Format-List
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue |
  Where-Object Id -eq 4104 | Select-Object TimeCreated, @{n='Block';e={$_.Message.Substring(0,120)}}
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 100 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 1,3,11,22 } | Select-Object TimeCreated, Id, @{n='M';e={$_.Message.Substring(0,100)}}
```

**失败分支**：4688 有事件但 `Cmd` 为空 → 命令行审核开关未开，只能退化为进程名关联；4104 为空 → 未启 ScriptBlock Logging，检查 `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`；Sysmon 通道不存在 → 未安装 Sysmon，检测只能依赖 Defender 事件 1116/1117。

## 常见变体与绕过

1. **regsvr32 + scrobj.dll + 远程 scriptlet** → 能出网且目标未禁 COM 脚本 → 与主线差异是 `/i:` 指向 URL，多一次 HTTP 请求（Sysmon 3/22 可见）。
2. **mshta 远程 HTA** → URL 处于 Intranet/受信任站点，或 HTA 落地后无 MOTW → 与主线差异是需要处理安全区域与 MOTW。
3. **mshta 内联 `vbscript:`/`javascript:`** → 不落文件、VBScript 引擎可用 → 与主线差异是完全没有磁盘落地，只有命令行特征。
4. **InstallUtil `/U`** → 有 .NET Framework 4.x、程序集可落地 → 与主线差异是入口在 `Uninstall`，日志里只有 `installutil.exe` 与程序集路径。
5. **RegAsm/RegSvcs `/U`** → 程序集带 COM 反注册回调 → 与主线差异是必须写 `[ComUnregisterFunction]`，否则只反注册不执行。
6. **MSBuild 内联任务** → 系统自带 MSBuild 4.0（`CodeTaskFactory`）或装了 VS/SDK（可用 `RoslynCodeTaskFactory`）→ 与主线差异是执行发生在编译阶段，产物可能不落盘。
7. **WMIC 创建进程** → Windows 10/11 24H2 之前 → 与主线差异是父进程显示为 `WmiPrvSE.exe`，24H2 起不可用。
8. **msiexec 远程 MSI** → 能出网且安装策略允许 → 与主线差异是落地为 MSI 缓存文件，`%WINDIR%\Installer` 有痕迹。
9. **cmstp INF** → 该 build 仍带 `cmstp.exe` → 与主线差异是参数为 `.inf` 文件，静默安装连接配置。
10. **odbcconf regsvr** → 有导出 `DllRegisterServer` 的 DLL → 与主线差异是命令行极短（`/a {regsvr ...}`），易被规则漏掉。
11. **pcalua -a** → 程序兼容助手存在 → 与主线差异是宿主为 `pcalua.exe`，实际执行体是其参数指向的 EXE。

## 工具与脚本模板

- **LOLBAS Project**：按二进制/功能/参数查可用链，注意页面更新时间，别把已修复的参数当现状。
- **GTFOBins**：Linux 侧对应物，跨平台题里对照使用。
- **Atomic Red Team**：T1218 各子技术的可执行测试，用来验证检测规则而不是直接当武器。
- **SigmaHQ/sigma**：`proc_creation_win_lolbas_*` 系列规则，读字段设计比读结论有用。
- **Sysmon**：1/3/11/22 四件套，`sysmon64 -c` 确认配置包含 `NetworkConnect`、`DnsQuery`。
- **Process Monitor**：`Process Create` + `CreateFile` + `TCP Connect` 三过滤，验证 Step 4。
- **Get-AppLockerPolicy**：`-Effective -Xml` 导出实际生效规则，判断放行面。
- **sigcheck**：`sigcheck64 -a -q <path>` 或 `-h` 算哈希，确认 catalog 签名与发布者。
- **Get-AuthenticodeSignature**：批量校验（注意不做 catalog 查询，可能漏判）。
- **Process Hacker / System Informer**：看父子链与命令行，比任务管理器全。
- **Event Viewer 自定义视图**：按 4688 + `mshta|regsvr32|msbuild` 建过滤器，快速回归。
- **corflags / dumpbin**：`dumpbin /clrheader` 判断是否托管程序集，决定能否走 InstallUtil/MSBuild。

可复制脚本：枚举本机候选 LOLBAS 并标注签名与策略可见性。

```powershell
<#
  Get-LolbasInventory.ps1
  作用: 检查一批常见 LOLBAS 是否存在于本机、是否微软签名、是否被 AppLocker 显式拒绝。
  用法: .\Get-LolbasInventory.ps1 -Out C:\tmp\lolbas.csv
  输入: 本机 System32 与 .NET Framework 目录、AppLocker 生效策略（可缺省）
  输出: CSV，列 = Name, Path, Exists, SigStatus, Signer, AppLockerDenied
#>
param([string]$Out = "$env:TEMP\lolbas.csv")

$names = 'mshta.exe','regsvr32.exe','rundll32.exe','installutil.exe','msbuild.exe',
         'regasm.exe','regsvcs.exe','cscript.exe','wscript.exe','certutil.exe',
         'bitsadmin.exe','msiexec.exe','wmic.exe','cmstp.exe','odbcconf.exe',
         'pcalua.exe','curl.exe','forfiles.exe'
$dirs = @("$env:WINDIR\System32", "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319")

# AppLocker 生效策略里的拒绝规则（仅取 FilePath 条件做粗匹配）
$deny = @()
try {
    [xml]$pol = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
    $deny = $pol.AppLockerPolicy.RuleCollection.Rule |
            Where-Object { $_.Action -eq 'Deny' -and $_.Conditions.FilePathCondition } |
            ForEach-Object { $_.Conditions.FilePathCondition.Path }
} catch { Write-Verbose "AppLocker 不可用，跳过策略判定" }

$rows = foreach ($n in $names) {
    $hit = $false
    foreach ($d in $dirs) {
        $p = Join-Path $d $n
        if (-not (Test-Path $p)) { continue }
        $hit = $true
        $s = Get-AuthenticodeSignature -FilePath $p
        [pscustomobject]@{
            Name            = $n
            Path            = $p
            Exists          = $true
            SigStatus       = $s.Status
            Signer          = if ($s.SignerCertificate) { $s.SignerCertificate.Subject.Split(',')[0] } else { 'catalog-or-none' }
            AppLockerDenied = [bool]($deny | Where-Object { $p -like $_ })
        }
    }
    if (-not $hit) {
        [pscustomobject]@{ Name=$n; Path=''; Exists=$false; SigStatus='n/a'; Signer=''; AppLockerDenied=$false }
    }
}
$rows | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host ("[+] {0} 项，可用 {1} 项 -> {2}" -f @($rows).Count, @($rows | Where-Object Exists).Count, $Out)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 照抄清单不看 build | `wmic` 报不是内部或外部命令，`cmstp` 不存在 | `Test-Path C:\Windows\System32\wmic.exe` 与 `cmstp.exe` |
| `regsvr32` 少了 `/n` | 报 `DllRegisterServer` 相关错误，脚本不执行 | 补 `/n`，确认参数顺序为 `/s /n /u /i:<x> scrobj.dll` |
| 远程 mshta 期望静默 | 弹「打开文件 - 安全警告」，流程卡住 | 看 URL 区域；改本地落地或换 regsvr32 |
| VBScript 已卸载 | `mshta vbscript:` 报脚本引擎缺失 | 换 `javascript:` 或先 `Get-WindowsOptionalFeature -Online -FeatureName VBScript` |
| 用 `RoslynCodeTaskFactory` 却只有系统 MSBuild | 报 `MSB4067`/找不到任务工厂 | `& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe" -version` 看版本 |
| `RegAsm /U` 无 `ComUnregisterFunction` | 反注册成功但自己的代码没跑 | `dumpbin /exports` 或反编译看是否有该特性 |
| 4688 没有命令行 | 只有进程名，无法判定链 | 查 `ProcessCreationIncludeCmdLine_Enabled` 是否为 1 |
| 以为 4104 覆盖所有脚本 | 只有 PowerShell 有记录，vbs/js 没有 | 用 cscript 跑一段并观察 4104 是否新增 |
| `Get-AuthenticodeSignature` 判 catalog 文件 | 显示 `NotSigned`，误判为未签名 | 用 `signtool verify /pa /all <path>` 复核 |

## 进阶方向

1. **命令行语义学**：读 LOLBAS 每个条目的参数说明与对应程序文档，理解「哪个参数改变了程序用途」——这是写检测规则和选链的共同基础。
2. **AppLocker 与 WDAC 的差异**：前者按路径/发布者/哈希，后者可做签名策略与运行时约束；读 Microsoft 的 WDAC 设计文档，理解为什么「复制签名二进制」能绕过路径规则但不绕过发布者规则。
3. **脚本宿主的演进**：跟踪 VBScript 弃用时间线与 `mshta` 的替代（`mshta` 与 Edge WebView2 的关系），判断 2026 年之后哪些链会自然消亡。
4. **检测工程**：把 4688/Sysmon 1/22 与 4104 关联成「下载→落地→执行」三段，读 SigmaHQ 中 `proc_creation_win_lolbas` 规则的字段选择与误报控制。
5. **跨平台对照**：把 LOLBAS 与 GTFOBins 的「同一能力不同载体」对照，理解白名单环境下的通用选型逻辑。

## 参考来源

- [LOLBAS Project](https://lolbas-project.github.io/) （访问于 2026-12-13）
- [MITRE ATT&CK T1218 System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/) （访问于 2026-12-13）
- [Microsoft Learn - Get-AppLockerPolicy](https://learn.microsoft.com/en-us/powershell/module/applocker/get-applockerpolicy) （访问于 2026-12-13）
- [Microsoft Learn - Windows Defender Application Control](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/windows-defender-application-control) （访问于 2026-12-13）
- [Microsoft Learn - Installutil.exe (Installer Tool)](https://learn.microsoft.com/en-us/dotnet/framework/tools/installutil-exe-installer-tool) （访问于 2026-12-13）
- [Microsoft Learn - MSBuild inline tasks](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-inline-tasks) （访问于 2026-12-13）
- [Microsoft Learn - certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil) （访问于 2026-12-13）
- [Microsoft Learn - Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) （访问于 2026-12-13）
- [GitHub - redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) （访问于 2026-12-13）
