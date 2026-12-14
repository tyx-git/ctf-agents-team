---
title: "CTF Misc - MSI、ClickOnce 与 AppInstaller 投递"
categories: ["misc"]
topics:
  - "MSI CustomAction 类型位掩码"
  - "msiexec 静默安装与日志"
  - "ClickOnce 部署清单与 dfsvc"
  - "appinstaller 与 MSIX 签名要求"
  - "MsiInstaller 事件 1040/11707"
  - "安装器形态的 MOTW 传递"
signals:
  - "命令行出现 msiexec.exe /i 且参数含 /qn 或 /qb"
  - "Application 日志 MsiInstaller 源事件 1040 之后没有 11707"
  - "CustomAction 表 Type 值为 34、18、17、1 或 3072"
  - "dfsvc.exe 由 explorer.exe 拉起且命令行含 .application 路径"
  - "%LOCALAPPDATA%\\Apps\\2.0 下新建部署缓存目录"
  - "AppInstaller.exe 或 winget 打开远程 .appinstaller"
  - "Add-AppxPackage 报 0x800B0109 证书链错误"
  - "%TEMP% 出现 MSI 开头的临时目录残留且内含 exe/dll"
load_when: "捕获到安装器形态的投递（msi/application/appinstaller/msix）、需要判断自定义动作在哪一步执行、哪些安装器载体在 24H2 仍可用时加载"
---

# CTF Misc - MSI、ClickOnce 与 AppInstaller 投递

> **适用版本**：Windows 10 22H2（19045，Windows Installer 5.0）、Windows 11 23H2/24H2（22631/26100）；.NET Framework 4.6.2–4.8.1（ClickOnce/dfsvc）；MSIX/App Installer 1.22+；WiX 3.14 与 4.x
> **最后更新**：2026-12-13
> **覆盖**：MSI 的两个进程模型与 CustomAction 位掩码、`msiexec` 参数与日志取证、ClickOnce 清单签名与 `dfsvc` 进程链、`.appinstaller`/MSIX 的信任与更新语义、MOTW 在安装器上的传递边界、1040/11707 与 Sysmon 1/11 对账
> **参考**：Microsoft Learn Windows Installer Custom Action Reference、ClickOnce 安全与部署文档、App Installer 文件概述、ATT&CK T1218.007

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

安装器类投递的判据集中在"命令行参数形态 + 日志事件配对 + 表结构"三条线上。只看进程名没有意义——`msiexec.exe` 是系统组件，判断要落在它执行了哪张表里的哪一个动作。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `msiexec.exe /i <path> /qn` 且父进程是 `explorer.exe` 或浏览器 | 双击或下载后直接安装，属于典型投递触发 | 取 `Zone.Identifier` 与 MSI 的 Authenticode 签名 |
| MSI 日志里出现 `Action start ...: <名字>` 后紧跟 `Return value 3` | 该动作失败，`1603` 收尾 | 用 `msiexec /i ... /l*vx` 复现并定位动作名 |
| CustomAction 表 `Type` 为 34 / 18 / 17 / 1 / 2 | 分别对应"目录路径拼 EXE"、"已安装文件 EXE"、"已安装文件 DLL"、"Binary 表 DLL"、"Binary 表 EXE" | 导表看 `Source` 与 `Target` 指向 |
| CustomAction `Type` 含 0x400（InScript）与 0x800（NoImpersonate，合计 3072） | 延迟动作在 Installer 服务里以 SYSTEM 运行 | 查 `InstallExecuteSequence` 的排序与条件 |
| Application 日志有 1040 无 11707，随后出现 11708 | 安装开始但失败或被策略中止 | 关联 1033/1034 与 `DisableMSI` 策略 |
| `dfsvc.exe`（`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\`）被 `explorer.exe` 拉起 | ClickOnce 部署清单被外壳打开 | 读 `.application` 的 `deploymentProvider codebase` |
| `%LOCALAPPDATA%\Apps\2.0\<hash>\` 新建 | ClickOnce 应用缓存落点，常伴随机命名目录 | 比对 `manifests` 与 `Data` 子目录时间戳 |
| `AppInstaller.exe` / `winget.exe` 访问远程 `.appinstaller` | 走 App Installer 的更新通道 | 取 XML 里 `MainPackage` 的 `Uri` 与 `Publisher` |
| `Add-AppxPackage` 返回 `0x800B0109` | MSIX 证书不在信任链，安装被拒 | `certutil -verify` 检查签发链 |

补充一条：MSI 文件头是 OLE 复合文档（`D0 CF 11 E0 A1 B1 1A E1`），不是 PE。用 `Get-Content -Encoding Byte -TotalCount 8` 就能区分"真 MSI"与"改名成 .msi 的 exe"——后者在很多邮件网关与 EDR 里是完全不同的判定路径。

## 核心知识点

### MSI 的两个进程与动作执行阶段

MSI 安装不是单进程行为。`msiexec.exe /i` 启动的是 **client 进程**（用户上下文），它读取 MSI 数据库、跑 immediate 动作；真正需要提权的部分交给 **installer service**（`msiexec.exe -Embedding` 的 COM 服务，SYSTEM）。因此自定义动作按 `Type` 里的 `InScript` 位分成两类：

- **immediate**（无 0x400）：在 client 进程、用户上下文执行，能直接读所有属性，适合做探测与写用户目录。
- **deferred**（含 0x400）：在 service 进程、SYSTEM 上下文执行，**只能通过 `CustomActionData` 属性拿到参数**，直接读 `[Property]` 会得到空串——这是最常见的"动作不报错但什么也没干"的原因。
- **rollback / commit**（0x100 / 0x200）：只在事务回滚或提交阶段跑，正常安装流程里很难观测到，常被用来做"安装成功后延时落地"。

MSI 还是"数据库 + 流"的结构：`Binary` 表存 exe/dll 流，`CustomAction` 表存动作定义，`InstallExecuteSequence` 表存顺序与条件。动作是否执行由条件列（`Condition`）决定，例如 `NOT Installed`、`VersionNT >= 1000`。

### CustomAction 类型位掩码（可逐位解码）

低 3 位是可执行形态的枚举，其余位是标志。这张表在排查"为什么动作没跑/跑在谁的身份下"时直接可用：

| 位/值 | 助记名 | 含义 |
| --- | --- | --- |
| 0x001 | DLL | 从 `Binary` 表取 DLL，`Target` 是入口函数 |
| 0x002 | EXE | 从 `Binary` 表取 EXE |
| 0x003 | TextData | `Target` 是字符串，不执行 |
| 0x005 | JScript | 脚本动作，`Target` 为函数名 |
| 0x006 | VBScript | 脚本动作，依赖 VBScript 引擎 |
| 0x010 | SourceFile | 源取自安装后落盘的文件 |
| 0x020 | Directory | 源是目录路径（配合 `Property` 拼路径） |
| 0x040 / 0x080 | Continue / Async | 失败是否继续、是否异步不等待 |
| 0x100 / 0x200 | Rollback / Commit | 事务回滚/提交阶段 |
| 0x400 | InScript | 延迟（deferred）执行，进 service 进程 |
| 0x800 | NoImpersonate | 不降权，以 SYSTEM 运行 |
| 0x2000 / 0x4000 | HideTarget / TSAware | 隐藏命令行、终端服务感知 |

于是常见组合可以精确解读：`34` = `0x22` = EXE + Directory（路径由属性拼出，最常用于调 `cmd`/`rundll32`）；`18` = `0x12` = EXE + SourceFile；`17` = `0x11` = DLL + SourceFile；`3072` = `0x400 + 0x800` = 延迟 + 不降权（SYSTEM）。脚本动作 `Type=6` 在 Windows 11 24H2 上要额外考虑 VBScript 已成为按需功能（Feature on Demand），精简镜像里可能根本没有 `vbscript.dll`，动作会以 `1722` 失败。

### msiexec 参数、策略与日志

常用参数：`/i` 安装、`/x` 卸载、`/a` 管理安装（把文件释放到 `TARGETDIR`，**不执行任何自定义动作**）、`/j` 通告安装（只写注册表与快捷方式，点快捷方式才安装）、`/qn` 无界面、`/qb` 基本界面、`/passive` 进度条、`/n` 不重启、`/l*vx <log>` 全量日志。

策略面（决定"能不能装"，经常比 payload 本身更关键）：

| 注册表项 | 值 | 效果 |
| --- | --- | --- |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer` | `DisableMSI` REG_DWORD = 1/2 | 1 = 只允许已管理应用；2 = 完全禁用 |
| 同上 | `Logging` REG_SZ（如 `voicewarmupx`） | 全局开启日志，日志落 `%TEMP%\MSI*.log` |
| 同上 | `Debug` REG_DWORD = 7 | 输出调试级日志 |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer` | `AlwaysInstallElevated` = 1（同时 HKCU 也要 1） | 历史上被用于提权，现代环境默认关闭且被 ASR 覆盖 |

日志判读的关键字：`Action start <时间>: <动作名>`、`CustomActionData: <值>`、`Return value 3`（失败）、`MainEngineThread is returning 1603`。返回码语义固定：1603 致命错误、1618 已有安装在进行、1625 被策略阻止、1722 脚本动作未能运行、1633 平台不支持。

### ClickOnce：清单签名 + dfsvc 进程链

ClickOnce 由 **部署清单**（`*.application`，`asmv1:assembly/deployment` 节点）与 **应用清单**（`*.exe.manifest`）两级组成，两者都要签名，部署清单里的 `deploymentProvider codebase` 决定更新地址，`subscription` 决定是否走后台更新。执行链是：外壳打开 `.application` → `dfshim.dll` → 启动 `dfsvc.exe`（`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\dfsvc.exe`）→ `System.Deployment` 校验签名与清单 → 提示发布者 → 安装到 `%LOCALAPPDATA%\Apps\2.0\<随机 hash>\`。

关键约束：

- **必须有 .NET Framework**。Win11 仍自带 4.8.1，但 Server Core 与精简镜像可能没有，`dfsvc.exe` 不存在时提示缺少 .NET Framework。
- **清单必须签名且证书链可信**，否则提示 "Application manifest is not signed" 或直接拒绝启动。
- **在线/离线模式**：online-only 应用每次启动都要访问部署 URL，本地只缓存；installed 应用可离线启动。取证时要区分 `%LOCALAPPDATA%\Apps\2.0` 里是缓存还是完整安装。

### MSIX 与 .appinstaller：信任模型比 MSI 硬

MSIX（`.msix`/`.appx`/`.msixbundle`）的包必须签名，签名证书要能链到受信任根（自签证书需导入 `Trusted People` 或 `Trusted Root`）。安装方式：`Add-AppxPackage -Path`、双击、或 App Installer。

`.appinstaller` 是一个 XML（命名空间 `http://schemas.microsoft.com/appx/appinstaller/2018`），核心节点：

```xml
<AppInstaller Uri="https://example.invalid/app.appinstaller" Version="1.0.0.0"
              xmlns="http://schemas.microsoft.com/appx/appinstaller/2018">
  <MainPackage Name="Contoso.App" Version="1.0.0.0" Publisher="CN=Contoso"
               ProcessorArchitecture="x64" Uri="https://example.invalid/app.msix" />
  <UpdateSettings>
    <OnLaunch HoursBetweenUpdateChecks="0" />
  </UpdateSettings>
</AppInstaller>
```

`OnLaunch` 意味着"每次启动都检查更新"，这是 `.appinstaller` 真正的工程价值：更新源由 XML 指定，一旦安装成功，后续更新不再需要用户交互（但新包仍要签名校验）。检测侧看的是 `Uri` 是否指向非企业域、`Publisher` 是否与已安装包一致。

版本窗口：Windows 10 2004 之后侧载已签名 MSIX 默认允许，不再强制开发者模式；未签名包仍需开发者模式或组策略放开 `AllowAllTrustedApps`。Windows 11 24H2 对 MSIX 的签名与信任链要求没有放松，但 App Installer 的 URL 校验更严格（要求 HTTPS、`Content-Type` 与文件名匹配）。

### MOTW 在安装器上的传递边界

MOTW 是 NTFS 备用数据流（`Zone.Identifier`），**只有显式写入才会存在**。`msiexec` 从 Internet 下载的 `.msi` 会带 `ZoneId=3`，安装时触发"未知发布者"提示；但安装器解压/写出的文件是否带 MOTW，取决于写出路径是否经过 `IAttachmentExecute`/`IZoneIdentifier` 这类感知 ADS 的 API：

| 载体 | 下载文件 MOTW | 落地产物 MOTW | 说明 |
| --- | --- | --- | --- |
| MSI | 有（`ZoneId=3`） | 通常无 | Installer 服务用 `CreateFile` 写文件，不复制 ADS |
| ClickOnce | 有 | 通常无 | `dfsvc` 解包写缓存目录，不带流 |
| MSIX | 有 | 无 | 包被解到 `WindowsApps`（ACL 严格） |
| `.appinstaller` | 有 | 无 | 只是描述文件 |
| `msiexec /a` 释放 | — | 无 | 管理安装不执行动作，只解流 |

所以"安装器投递"的现实价值在于：**用户点的是安装包（有 SmartScreen 提示），但真正执行的东西不带 MOTW**。这条结论要用 `Get-Item <file> -Stream Zone.Identifier` 逐文件验证，不能凭经验断言——不同 build 的 Installer 对 ADS 的处理有差异。

### 检测面：事件配对与进程树

- **Application 日志 / `MsiInstaller` 源**：1040 安装开始、11707 安装成功、11708 安装失败、1033 产品已配置、1034 产品已移除。1040 与 11707 的时间差就是安装时长，异常短（< 2 秒）说明包很小或动作被跳。
- **Sysmon 1**：`msiexec.exe` 的子进程（`cmd.exe`、`rundll32.exe`、`powershell.exe`）是自定义动作执行的最直接信号；`ParentCommandLine` 里带 `/qn` 且 `Image` 在 `%TEMP%`。
- **Sysmon 11**：`%TEMP%\MSI*.tmp\` 下新建 exe/dll；安装结束后该目录应被删除，残留说明动作没走正常清理。
- **Sysmon 7**：`rundll32.exe` 加载 `%TEMP%` 或 `%LOCALAPPDATA%` 下的 DLL（配合 `Type=17` 的 SourceFile 动作）。
- **SmartScreen**：`.msi` 的 `ZoneId=3` 触发 AppRep 查询，判定结果落在 `Microsoft-Windows-SmartScreen/Debug`（默认未启用，`wevtutil sl` 打开）。
- **AppLocker**：8003/8004（被阻止的 exe/msi），WDAC 3077。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（MSI 数据库表结构与 CustomAction 位掩码、ClickOnce 部署清单与应用清单两级模型、MSIX 包签名语义）｜L2 实现/库层（msiexec 承载的 Windows Installer 5.0、dfsvc 与 `System.Deployment`、App Installer、WiX 3.14/4.x 的产物）｜L3 工具/环境层（Win11 24H2 的按需功能裁剪、`DisableMSI` 策略、ASR 与 SmartScreen）｜L4 题型/出题层（安装器形态投递题在 CTF 里是否还值得作为主线）。
- **L1｜CustomAction `Type` 位掩码**：仍然成立。低 3 位形态加 `0x400` InScript、`0x800` NoImpersonate 的编码自 Windows Installer 5.0（Win7 起）未变，Win11 24H2 仍是 5.0，所以 `34` = EXE+Directory、`18` = EXE+SourceFile、`17` = DLL+SourceFile、`3072` = 延迟+不降权 的解码表可直接照用；变的只是"哪个动作还能跑"。
- **L2｜脚本动作与 VBScript 按需功能**：窗口收窄。Win11 24H2 起 VBScript 是 Feature on Demand，精简镜像里可能没有 `vbscript.dll`，`Type=5/6` 的 JScript/VBScript 动作会以 `1722` 失败；用前先 `Test-Path "$env:WINDIR\System32\vbscript.dll"`，或改走 `Type=2` 的 Binary 表 EXE。
- **L2｜deferred 动作的 `CustomActionData` 语义**：仍然成立。含 `0x400` 的动作在 installer service（SYSTEM）里跑，直接读 `[Property]` 得到空串、只能拿 `CustomActionData`，这是 `/l*vx` 日志里"动作不报错但什么也没干"的第一号原因；日志里搜 `CustomActionData:` 与 `Return value 3` 的配对仍是最快定位法。
- **L3｜`msiexec /a` 管理安装**：仍然成立。`/a` 只把 `Binary` 表与文件释放到 `TARGETDIR`、不执行任何自定义动作，是"不动手安装就读 payload"的正路；`DisableMSI=1` 不拦 `/a`、`=2` 才全禁，取证时先 `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v DisableMSI` 再决定用 `/a` 还是 7-Zip/`dark.exe` 直接解 OLE 流。
- **L2｜ClickOnce 与 dfsvc**：条件可用。ClickOnce 仍依赖 .NET Framework（Win11 自带 4.8.1，Server Core 与精简镜像可能没有 `dfsvc.exe`），部署清单与应用清单都必须签名且证书链可信；2023 年后企业环境对它限制更多，但"给一个 `.application` 让你读更新源"的题不受影响。
- **L2｜MSIX 签名要求与 `0x800B0109`**：仍然成立。Win10 2004 起已签名 MSIX 侧载默认允许、不再强制开发者模式，未签名包仍需开发者模式或 `AllowAllTrustedApps`；证书不在信任链时的 `0x800B0109` 仍是最高频失败码，用 `certutil -verify -urlfetch` 查根证书是否缺失。
- **L2｜`.appinstaller` 的 `OnLaunch` 更新语义**：条件可用。App Installer 1.22+ 仍按 XML 里的 `MainPackage Uri` 与 `UpdateSettings` 决定更新源，装一次后更新不再需要交互（新包仍要过签名）；Win11 24H2 对 URL 的校验更严，要求 HTTPS 且 `Content-Type` 与文件名匹配，拿老 `.appinstaller` 在 24H2 上测往往先栽在校验而不是签名。
- **L3｜安装器落地产物的 MOTW**：仍然成立。`msiexec`、`dfsvc`、MSIX 解包都走不感知 ADS 的写入路径，下载来的包带 `ZoneId=3` 而落地产物通常无流，这正是安装器形态的工程价值；该结论必须逐文件 `Get-Item -Stream Zone.Identifier` 复核，不同 build 的 Installer 对 ADS 的处理有差异。
- **L3｜`MsiInstaller` 1040/11707/11708 与 Sysmon 1/11 对账**：仍然成立。1040 到 11707 的时间差就是安装时长，异常短说明动作被条件跳过；Sysmon 1 里 `msiexec.exe` 的子进程（`cmd`/`rundll32`/`powershell`）与 Sysmon 11 的 `%TEMP%\MSI*.tmp` 落地是自定义动作执行的最直接信号，2023–2026 这些字段未变。
- **L4｜题型迁移**：条件可用。2023 年后 CTF 里"MSI 投递"更多以"读表回答执行点与执行身份"的取证题出现，而不是真去装一个包；正文 Step 2 的 COM 只读导表与解码脚本仍是主力，`AlwaysInstallElevated` 这条历史提权路已被 ASR 与默认关闭双重覆盖，只在旧题里出现。
- **验证**：`msiexec /a <pkg>.msi /qn TARGETDIR=<dir>` 释放后用 `dark.exe -x` 或 `lessmsi x` 对照文件清单，再 `Get-AuthenticodeSignature` 看签名状态、`Test-Path "$env:WINDIR\System32\vbscript.dll"` 确认脚本动作可用性；最后 `Get-WinEvent -ProviderName MsiInstaller` 确认 1040 与 11707 是否成对出现。

## 攻击链与解题流程

### Step 1 判定安装器类型、来源与签名状态
**目的**：先确认手上是 MSI、ClickOnce 清单还是 MSIX，以及它是否带 MOTW、签名链是否完整。
**命令**：

```powershell
$p = "C:\Users\public\Downloads\sample.msi"
# 魔数：MSI 为 D0 CF 11 E0，PE 为 4D 5A
Get-Content $p -Encoding Byte -TotalCount 8 | ForEach-Object { '{0:X2}' -f $_ }
# MOTW
Get-Item $p -Stream Zone.Identifier -ErrorAction SilentlyContinue | Get-Content
# 签名与证书链
Get-AuthenticodeSignature $p | Select-Object Status,StatusMessage,@{n='Signer';e={$_.SignerCertificate.Subject}}
# 若是 ClickOnce
Get-AuthenticodeSignature "C:\Users\public\Downloads\app.application" | Select-Object Status
```

**失败分支**：魔数显示 `4D 5A` → 这是改了扩展名的 PE，不要按 MSI 处理，转 PE 静态分析；`Get-Item -Stream` 报“找不到” → 文件没有 MOTW（本地生成或已 `Unblock-File`），SmartScreen 不会介入，投递价值下降；`Status` 为 `NotSigned` → MSI 仍可安装但会弹未知发布者，ClickOnce/MSIX 则直接不可用。

### Step 2 导出表结构，定位真正执行点
**目的**：在不动手安装的前提下，把 `CustomAction`、`InstallExecuteSequence`、`Binary` 表读出来。
**命令**：

```powershell
$msi = "C:\Users\public\Downloads\sample.msi"
$out = "$env:TEMP\msi_dump"
# 管理安装：只释放文件，不执行自定义动作
& msiexec.exe /a $msi /qn TARGETDIR="$out"
Get-ChildItem $out -Recurse -Include *.exe,*.dll,*.js,*.vbs |
  Select-Object FullName,Length
# 表结构（WindowsInstaller.Installer COM，只读）
$inst = New-Object -ComObject WindowsInstaller.Installer
$db = $inst.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$inst,@($msi,0))
$view = $db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT Action,Type,Source,Target FROM CustomAction"))
$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
while ($r = $view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)) {
  '{0,-24} {1,6} {2,-40} {3}' -f `
    $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@(1)), `
    $r.GetType().InvokeMember('IntegerData','GetProperty',$null,$r,@(2)), `
    $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@(3)), `
    $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@(4))
}
```

**失败分支**：`/a` 返回 `1625`（被策略阻止）→ 目标 `DisableMSI=2`，改用 7-Zip 直接解 OLE 流；COM 调用抛 `OpenDatabase` 失败 → MSI 是差分/补丁包（`.msp`）或已损坏，用 `dark.exe -x` 解包；`CustomAction` 表为空 → 执行点全在 `InstallExecuteSequence` 的标准动作里，检查 `RemoveFile`/`DuplicateFile` 等标准表。

### Step 3 用日志验证动作在哪个身份下执行
**目的**：确认 deferred 动作是否进 service 进程、参数是否通过 `CustomActionData` 传入。
**命令**：

```powershell
$log = "$env:TEMP\msi_verbose.log"
Start-Process msiexec.exe -ArgumentList "/i `"C:\Users\public\Downloads\sample.msi`" /qn /n /l*vx `"$log`"" -Wait
Select-String -Path $log -Pattern 'Action start|CustomActionData|Return value 3|MainEngineThread is returning' |
  Select-Object -Last 40 | ForEach-Object { $_.Line }
```

**失败分支**：日志里没有 `CustomActionData` 行 → 动作是 immediate 的，参数直接来自属性表，转去查 `Property` 表；出现 `Return value 3` 且上一行是某个 `Action start` → 该动作失败，看 `Note: 1: 2262 2:` 这类错误码，2262 常是流被占用；日志里根本没有自定义动作的 `Action start` → 条件列 `Condition` 不满足（例如 `VersionNT64` 不匹配），需要改条件或换包。

### Step 4 走 ClickOnce / AppInstaller 分支取证
**目的**：确认清单的更新源、签名主体与落点，而不是盲目运行。
**命令**：

```powershell
$app = "C:\Users\public\Downloads\app.application"
[xml]$xml = Get-Content $app
$ns = @{a='urn:schemas-microsoft-com:asm.v1';d='urn:schemas-microsoft-com:asm.v2'}
Select-Xml -Xml $xml -Namespace $ns -XPath '//d:deployment/d:deploymentProvider' |
  ForEach-Object { $_.Node.codebase }
# ClickOnce 缓存落点
Get-ChildItem "$env:LOCALAPPDATA\Apps\2.0" -Directory -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 3 Name,LastWriteTime
# MSIX / appinstaller
Get-ChildItem "$env:USERPROFILE\Downloads" -Filter *.appinstaller |
  ForEach-Object { ([xml](Get-Content $_.FullName)).AppInstaller.MainPackage.Uri }
```

**失败分支**：`Select-Xml` 返回空 → 命名空间版本不同（2018 与 2021 schema），改用 `//*[local-name()='deploymentProvider']`；`Apps\2.0` 不存在 → 该机器从未跑过 ClickOnce，`dfsvc` 可能也缺失，转 Step 1 确认 .NET Framework；`.appinstaller` 解析出错 → 文件被截断，App Installer 会报 `0x8007000D`（数据无效）。

### Step 5 与事件日志对账，判断是否留下可检测链
**目的**：把 1040/11707 与 Sysmon 1/11 串起来，确认这条投递在当前遥测下暴露了多少。
**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MsiInstaller'} -MaxEvents 30 |
  Select-Object TimeCreated,Id,@{n='Msg';e={($_.Message -split "`n")[0]}}
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,11} -MaxEvents 80 |
  Where-Object { $_.Message -match 'msiexec|MSI.*\.tmp|\.appinstaller' } |
  Select-Object TimeCreated,Id,@{n='Msg';e={($_.Message -split "`n")[0..2] -join ' | '}}
```

**失败分支**：`MsiInstaller` 无事件 → 安装被策略拦住（`DisableMSI`）或用的是 `/a` 管理安装（不产生 1040/11707）；Sysmon 无 11 号事件 → 配置里 `FileCreate` 未覆盖 `%TEMP%`，需要先用 `sysmon -c` 看现有规则再决定取证方式；1040 与 11707 都存在但无 Sysmon 1 子进程 → 该包只有 immediate 动作或纯文件释放。

## 常见变体与绕过

1. **`msiexec /a` 管理安装释放** → 条件：目标允许 `/a`（不受 `DisableMSI=1` 的“已管理应用”限制）→ 差异是完全不执行自定义动作，只把 `Binary` 表的流释放到 `TARGETDIR`，检测面从进程树转到文件落盘。
2. **`/j` 通告安装** → 条件：需要"看起来已安装"但不想立刻执行 → 差异是只写注册表与快捷方式，真正执行发生在用户点快捷方式，父子进程链变成 `explorer → 目标 exe`。
3. **Type 34（EXE + Directory）指向 `System32` 下的 LOLBin** → 条件：包内不含可执行体 → 差异是全部行为由系统二进制完成，静态扫描看不到 payload。
4. **Type 3072（deferred + no-impersonate）** → 条件：需要 SYSTEM → 差异是动作在 installer service 里跑，Sysmon 1 的父进程是 `msiexec.exe`（service 实例），用户上下文缺失。
5. **Type 1/2（Binary 表内嵌）** → 条件：载荷 < 数 MB，需要单文件投递 → 差异是磁盘上除 MSI 外没有任何可疑文件，直到安装时才落地。
6. **Type 17（DLL + SourceFile）+ `rundll32` 导出函数** → 条件：需要以 `rundll32` 名义执行 → 差异是 Sysmon 7 显示 `rundll32.exe` 从安装目录加载 DLL，签名与路径不符是主信号。
7. **Type 5/6 脚本动作（JScript/VBScript）** → 条件：VBScript 引擎存在（24H2 仍默认安装，但已是按需功能）→ 差异是无 PE 落地，脚本内容在 MSI 表里，日志会打印动作名与部分脚本。
8. **UNC 路径安装 `msiexec /i \\host\share\a.msi`** → 条件：SMB 可达 → 差异是文件不落地本地，Sysmon 1 命令行含 `\\`，检测靠 SMB 流量而非文件哈希。
9. **ClickOnce online-only 部署** → 条件：目标有 .NET Framework 且能访问部署 URL → 差异是不产生 `Apps\2.0` 完整安装，载荷每次从远程拉取，更新源即 C2 面。
10. **`.appinstaller` + `OnLaunch` 自动更新** → 条件：需先装一次已签名包 → 差异是后续更新无需交互，持久化点在已安装包的 update source，而不是启动项。
11. **`Add-AppxPackage -Path` 侧载已签 MSIX** → 条件：证书已进 `Trusted People`（导入证书本身需要管理员或用户确认）→ 差异是安装目录 `WindowsApps` 权限极严，载荷在包内以受限 AppContainer 运行。
12. **MSI 通过 COM 激活 installer service（`-Embedding`）** → 条件：已有管理员上下文 → 差异是进程名相同但客户端/服务端角色不同，看 `ParentProcessId` 与命令行是否带 `/i`。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `msiexec.exe` | 安装/卸载/管理安装/日志 | `/i /x /a /j /qn /qb /l*vx <log>` |
| `Orca`（Windows SDK） | 编辑 MSI 表 | 打开 `CustomAction`/`InstallExecuteSequence` |
| `dark.exe`（WiX 3）/ `wix.exe`（WiX 4） | 反编译 MSI 到 wxs + 流文件 | `dark.exe -x <dir> -o out.wxs pkg.msi` |
| `lessmsi` | 解包 MSI 内容到目录 | `lessmsi x pkg.msi <dir>` |
| `7-Zip` | 直接浏览 OLE 复合文档 | 右键 → 打开压缩包，取 `Binary` 流 |
| `sigcheck` | 校验安装包签名与版本 | `sigcheck -h -q -nobanner pkg.msi` |
| `signtool` | 校验/签名 MSIX 与清单 | `signtool verify /pa /v pkg.msix` |
| `mage.exe`（.NET SDK） | 生成/签名 ClickOnce 清单 | `mage -Update app.application -AppManifest a.exe.manifest` |
| `MakeAppx.exe` | 打包 MSIX | `MakeAppx pack /d <dir> /p out.msix` |
| `Add-AppxPackage` | 侧载 MSIX，读取错误码 | `Add-AppxPackage -Path pkg.msix -Verbose` |
| `Process Monitor` | 追 MSI 释放文件的路径 | Filter: `Process Name is msiexec.exe` + `Operation is CreateFile` |
| `Sysmon 15.x` | 1/7/11 事件取证 | `sysmon -c <config>`，需显式开 11 号 |
| `Get-WinEvent` | 关联 1040/11707/11708 | `-FilterHashtable @{LogName='Application';ProviderName='MsiInstaller'}` |

可复制的 CustomAction 解码脚本（PowerShell 5.1+，只读，不安装）：

```powershell
<#
.SYNOPSIS  只读解析 MSI 的 CustomAction 表并逐位解码 Type。
.EXAMPLE   .\decode-ca.ps1 -MsiPath C:\tmp\a.msi
输出: 每行 "动作名 | Type=34 | 形态=EXE | 标志=Directory" 并标注是否 SYSTEM 执行。
#>
param([Parameter(Mandatory)][string]$MsiPath)

$bitMap = [ordered]@{
  0x0010 = 'SourceFile'; 0x0020 = 'Directory'; 0x0040 = 'Continue'; 0x0080 = 'Async'
  0x0100 = 'Rollback';   0x0200 = 'Commit';    0x0400 = 'InScript';  0x0800 = 'NoImpersonate'
  0x2000 = 'HideTarget'; 0x4000 = 'TSAware'
}
$formMap = @{ 1 = 'DLL(Binary)'; 2 = 'EXE(Binary)'; 3 = 'TextData'; 5 = 'JScript'; 6 = 'VBScript'; 7 = 'Install' }

$inst = New-Object -ComObject WindowsInstaller.Installer
$db = $inst.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$inst,@($MsiPath,0))
$view = $db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,
        @('SELECT Action,Type,Source,Target FROM CustomAction'))
$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)

while ($rec = $view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)) {
  $name = $rec.GetType().InvokeMember('StringData','GetProperty',$null,$rec,@(1))
  $type = [int]$rec.GetType().InvokeMember('IntegerData','GetProperty',$null,$rec,@(2))
  $src  = $rec.GetType().InvokeMember('StringData','GetProperty',$null,$rec,@(3))
  $form = $formMap[[int]($type -band 0x7)]
  $flags = foreach ($bit in $bitMap.Keys) { if ($type -band $bit) { $bitMap[$bit] } }
  $ctx = if ($type -band 0x800) { 'SYSTEM' } elseif ($type -band 0x400) { 'deferred' } else { 'user' }
  '{0,-28} Type={1,-6} 形态={2,-12} 标志={3,-40} 上下文={4} 源={5}' -f `
    $name, $type, $form, (($flags -join ',')), $ctx, $src
}
```

判读要点：`形态=TextData` 却不带 `Property` 参数，通常是探测用的占位动作；`上下文=SYSTEM` + `形态=EXE(Binary)` 是最高优先级的人审目标；`源` 为空而 `形态` 是 `DLL(Binary)`，说明入口函数名在 `Target` 列，需要再看 `Binary` 表流名。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 用 `/a` 管理安装验证 payload 行为 | 文件都出来了但什么也没执行 | 日志里搜 `Action start`，`/a` 不产生自定义动作记录 |
| 以为 deferred 动作能直接读 `[Property]` | 动作不报错但收到空串 | `/l*vx` 日志里 `CustomActionData:` 后为空即证实 |
| 把 Type 34 的路径写成绝对路径 | `1722` 失败，日志 `Error 1722` | 日志里定位动作名，改回 `Directory` 属性拼路径 |
| 假设 MSI 落地产物带 MOTW | `Get-Item -Stream Zone.Identifier` 报流不存在 | 对每个落地文件跑一次 `Get-Item -Stream` |
| ClickOnce 清单未签名 | 提示 "Application manifest is not signed" | `mage -Verify <manifest>` 或 `Get-AuthenticodeSignature` |
| MSIX 证书不在信任链 | `Add-AppxPackage` 返回 `0x800B0109` | `certutil -verify -urlfetch pkg.cer`，看根是否缺失 |
| 忽略 `DisableMSI=2` | 安装直接返回 `1625`，日志几乎为空 | `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v DisableMSI` |
| 在 24H2 精简镜像用 Type 6 脚本动作 | `1722`，`vbscript.dll` 缺失 | `Test-Path "$env:WINDIR\System32\vbscript.dll"` |
| 把 `.msp` 当完整 MSI 解析 | `OpenDatabase` 失败 | 查文件头与 `SummaryInformation` 里的 `Revision Number` |

## 进阶方向

1. **MSI 与 Installer 服务的内核侧交互**：研究 `msiserver` 如何通过 RPC 把 deferred 动作派发给 service 进程，读 `%WINDIR%\Installer` 的缓存机制（产品缓存 `*.msi` 与变换 `*.mst`），能解释"为什么卸载时还能重放动作"。
2. **ClickOnce 清单链验证**：`System.Deployment` 的签名校验顺序（部署清单 → 应用清单 → 程序集）与 `trustInfo` 节点，是理解"为什么改一个字节就启动失败"的关键；对照 `dfsvc` 的 ETW 事件可量化校验点。
3. **MSIX AppContainer 边界**：研究 `WindowsApps` ACL、`AppContainer` 能力声明（`uap:Capability`）与 `runFullTrust` 的差别，判断"装进去"与"能做什么"之间的落差。
4. **安装器类检测工程**：把 1040/11707 与 Sysmon 1 的子进程、Sysmon 11 的 `MSI*.tmp` 三路数据做时间窗关联，量化误报（正常安装器也会产生这些事件，区别在签名与路径）。
5. **打包格式的取证工具链**：`libmsi`/`msitools`（Linux 侧）与 `dark.exe` 的差异，能在无 Windows 环境下解析 MSI 表结构，适合做批量样本 triage。

## 参考来源

- [Custom Action Reference（Windows Installer）](https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-reference) （访问于 2026-12-13）
- [Summary List of All Custom Action Types](https://learn.microsoft.com/en-us/windows/win32/msi/summary-list-of-all-custom-action-types) （访问于 2026-12-13）
- [msiexec 命令行选项](https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options) （访问于 2026-12-13）
- [Windows Installer 日志（Logging）](https://learn.microsoft.com/en-us/windows/win32/msi/logging) （访问于 2026-12-13）
- [ClickOnce 安全与部署](https://learn.microsoft.com/en-us/visualstudio/deployment/clickonce-security-and-deployment) （访问于 2026-12-13）
- [App Installer 文件概述](https://learn.microsoft.com/en-us/windows/msix/app-installer/app-installer-file-overview) （访问于 2026-12-13）
- [MSIX 概述](https://learn.microsoft.com/en-us/windows/msix/overview) （访问于 2026-12-13）
- [ATT&CK T1218.007 Msiexec](https://attack.mitre.org/techniques/T1218/007/) （访问于 2026-12-13）
- [WiX Toolset](https://github.com/WiXToolset/wix) （访问于 2026-12-13）
