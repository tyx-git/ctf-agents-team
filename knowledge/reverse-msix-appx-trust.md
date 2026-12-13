---
title: "CTF Reverse - MSIX 与 AppX 信任链"
categories: ["reverse"]
topics:
  - "MSIX 的 OPC 结构与 AppxSignature 信封"
  - "证书链、Publisher 一致性与自签信任判定"
  - "sparse package 的清单在包内、可执行在包外"
  - "AppLocker / WDAC / Smart App Control 的策略差异"
  - "AppXDeploymentServer 日志与包注册检测"
  - "ms-appinstaller 协议默认禁用后的残余面"
signals:
  - "文件头为 PK，扩展名是 .msix、.appx 或 .msixbundle"
  - "包内存在 AppxManifest.xml 与 AppxBlockMap.xml，但没有任何 .exe"
  - "清单 Identity 的 Publisher 与签名证书 Subject 不一致"
  - "Application 的 Executable 指向包外相对路径，配合 -ExternalLocation 安装"
  - "安装报 0x800B0109（证书链不受信任）或 0x80073CF 族错误"
  - "AppXDeploymentServer 日志出现非商店来源的 PackageFullName"
  - "清单声明 windows.startupTask 或 windows.fullTrustProcess 扩展"
  - "命令行出现 ms-appinstaller: 前缀或 Add-AppxPackage -Register"
load_when: "分析 .msix/.appx 包、判断某台机器为何能装或装不上、需要区分签名问题与策略问题时加载本文，按层定位到证书、清单、部署策略或协议处理器。"
---

# CTF Reverse - MSIX 与 AppX 信任链

> **适用版本**：Windows 11 24H2 (26100) / Windows 10 22H2 (19045)；AppX 部署栈 10.0.26100；MakeAppx/SignTool 取 Windows SDK 10.0.26100；Smart App Control 仅 Windows 11 新装环境
> **最后更新**：2026-12-14
> **覆盖**：MSIX/AppX 的包结构、签名信封与证书链判定、sparse package 的外部位置机制、部署策略（AppLocker/WDAC/Smart App Control）与安装日志检测；不覆盖 MSI/ClickOnce、MSIX 打包工具的制作流程细节、以及商店分发与年龄分级
> **参考**：Microsoft Learn 的 MSIX 概览与包签名文档、「Grant package identity by packaging with external location」、MITRE ATT&CK T1553、Sysinternals Sigcheck 文档
> **边界**：与 `knowledge/misc-windows-msi-clickonce.md` 分工：该文讲 MSI 的安装序列、自定义动作与 ClickOnce 的部署清单，本文只讲 AppX/MSIX 这一套 OPC + 签名信封 + 包身份模型；与 `knowledge/reverse-clickonce.md` 的分工同理，ClickOnce 的信任判定与本文的包身份判定不共享代码路径，勿混用结论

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

九条信号按「包是什么 → 谁签的 → 为什么能装」排列。前四条静态即可完成，后五条要动部署栈。

1. **`PK` 头 + `.msix`/`.appx` 扩展名**
   - 看到：`Format-Hex -Count 1` 首两字节 `50 4B`，`7z l` 能直接列出内部条目。
   - 意味着：MSIX/AppX 是 OPC（Open Packaging Conventions）zip，不是 MSI 的复合文档，也不是 ClickOnce 的 `.application` 清单。
   - 下一步：`7z l pkg.msix`，先确认 `AppxManifest.xml`、`AppxBlockMap.xml`、`AppxSignature.p7x` 三件是否齐全。

2. **有清单与块映射、包内却没有 `.exe`**
   - 看到：条目里只有 `AppxManifest.xml`、`Assets\*`、`AppxBlockMap.xml`，而 `<Application Executable="...">` 指向的路径在包内不存在。
   - 意味着：这是 **sparse package**（外部位置包），可执行文件放在包外，安装时用 `-ExternalLocation` 指定目录。
   - 下一步：读清单拿 `Executable` 值，再按安装日志里的外部目录去定位真实二进制。

3. **`Identity Publisher` 与证书 Subject 不一致**
   - 看到：`Publisher="CN=Contoso"`，而 `Get-AuthenticodeSignature` 给出的 Subject 是 `CN=Contoso Ltd` 或字段顺序不同。
   - 意味着：AppX 的签名校验要求 Publisher 与证书 Subject **逐字符一致**，不一致直接判签名无效，与证书是否受信无关。
   - 下一步：`signtool verify /pa /all /v pkg.msix`，看它报的是链错误还是主体不匹配。

4. **`0x800B0109`（证书链不受信任）**
   - 看到：`Add-AppxPackage` 失败，`Get-AppxLog` 里 HRESULT 为 `0x800B0109`。
   - 意味着：签名结构可能完全正确，只是根证书不在 `LocalMachine\Root`；这是「自签包在干净机器装不上」的最常见原因。
   - 下一步：`certutil -store Root | findstr /i contoso` 确认根是否已导入；再确认是否需要进「受信任人」。

5. **`Application Executable` 是相对包外路径**
   - 看到：清单里 `Executable="bin\app.exe"`，包内无 `bin\`，但安装命令行带 `-ExternalLocation C:\staging`。
   - 意味着：包身份与二进制解耦，改包外文件不影响签名（签名只覆盖包内条目与块映射），这是该机制的核心风险点。
   - 下一步：核对块映射里是否真的没有 `bin\app.exe`；有的话就是普通包，不是 sparse。

6. **`AppXDeploymentServer` 日志出现非商店来源**
   - 看到：`Microsoft-Windows-AppXDeploymentServer/Operational` 中出现 `PackageFullName` 形如 `Name_Version_Arch__PublisherId`，`Path` 指向用户目录或临时目录。
   - 意味着：侧载安装已发生；商店安装的 `Path` 通常在 `C:\Program Files\WindowsApps`。
   - 下一步：按 `PackageFullName` 取 `InstallLocation`，对照文件系统确认实际内容。

7. **清单声明 `windows.startupTask`**
   - 看到：`<Extensions>` 下出现 `Category="windows.startupTask"` 与 `EntryPoint`、`Executable`。
   - 意味着：包安装后可在用户登录时自启，且自启项在「设置 → 应用 → 启动」里可见，属于明面持久化。
   - 下一步：核对 `TaskId` 与实际可执行文件是否一致，再看 `Get-AppxPackage` 的 `IsDevelopmentMode` 字段。

8. **`Add-AppxPackage -Register` 或 `-ExternalLocation`**
   - 看到：命令行出现 `-Register AppxManifest.xml`（松散文件注册）或 `-ExternalLocation`。
   - 意味着：前者需要开发者模式或 `AllowDevelopmentWithoutDevLicense`，后者用于 sparse 包；两者都绕过「完整签名包」的常规路径。
   - 下一步：读 `HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx` 下的 `AllowAllTrustedApps`、`AllowDevelopmentWithoutDevLicense` 判断策略档位。

9. **`ms-appinstaller:` 前缀**
   - 看到：命令行、快捷方式或网页链接出现 `ms-appinstaller:?source=...`。
   - 意味着：App Installer 的协议入口，2023 年底起微软默认禁用该协议处理器；还能用说明被策略显式放开或客户端过旧。
   - 下一步：`reg query HKCR\ms-appinstaller` 看处理器是否注册，再看 `EnableMSAppInstallerProtocol` 策略值。

## 核心知识点

### 包结构：OPC 三件套与块映射

MSIX 是 OPC 容器，最小完备集合是四件：`[Content_Types].xml`（MIME 映射）、`AppxManifest.xml`（身份与能力）、`AppxBlockMap.xml`（逐文件分块哈希）、`AppxSignature.p7x`（PKCS#7 签名信封）。前三个构成「内容」，第四个是「盖章」。

块映射的作用是把签名与内容解耦成可校验关系：每个文件按固定块大小切分，块哈希写进 `AppxBlockMap.xml`，签名覆盖块映射与内容类型表。后果有两条：

- 改包内任何一个字节，块哈希不匹配，安装时报完整性错误，而不是签名错误——两者要分清。
- 反向地，包外文件不受任何校验，这正是 sparse package 的风险来源。

清单里必看的字段：`Identity`（`Name`/`Publisher`/`Version`/`ProcessorArchitecture`）、`Properties`（`DisplayName`/`PublisherDisplayName`）、`Applications/Application`（`Id`/`Executable`/`EntryPoint`）、`Capabilities`（`runFullTrust`、`internetClient` 等）、`Dependencies`（`TargetDeviceFamily` 与框架包）、`Extensions`（`startupTask`、`fullTrustProcess`、`appExecutionAlias`）。

`ProcessorArchitecture` 与 `Dependencies` 的 `TargetDeviceFamily MinVersion` 决定能不能装：x64 包在 ARM64 上要靠模拟层，`neutral` 包才通用。

### 信任链：证书、Publisher 与根存储

AppX 的信任判定是「签名结构 → 证书链 → 主体一致性」三段，任一段失败都表现为装不上，但错误码不同：

1. **结构**：`AppxSignature.p7x` 必须存在且格式正确；缺失时错误指向「包未签名」。
2. **链**：签名证书要能链到 `LocalMachine\Trusted Root Certification Authorities`。自签证书只导入当前用户存储不生效——部署栈按机器存储判定。
3. **主体**：`Identity Publisher` 与证书 Subject 必须逐字符一致，包括 `CN=`、逗号分隔与字段顺序。`CN=Contoso, O=Contoso` 与 `CN=Contoso` 是两回事。

证书本身还要求：EKU 含 Code Signing（`1.3.6.1.5.5.7.3.3`）、Key Usage 含 Digital Signature、签名时未过期。带时间戳的签名在证书过期后仍可安装；不带时间戳的，证书一过期就装不上，这条在复现「昨天还能装、今天不行」时经常被忽略。

签名命令形态（参数是契约，不是模板配方）：

```
signtool sign /fd SHA256 /a /f cert.pfx /p <password> /tr <rfc3161-url> pkg.msix
signtool verify /pa /all /v pkg.msix
```

### sparse package：清单在包内、可执行在包外

sparse package 解决的是「未打包的 Win32 应用需要包身份」的问题：包内只放 `AppxManifest.xml`、`AppxBlockMap.xml`、`AppxSignature.p7x` 与图标资源，可执行文件留在包外目录，由 `Add-AppxPackage -ExternalLocation <dir>` 注册。

清单侧的关键写法：

- `Application` 元素带 `uap10:TrustLevel="mediumIL"` 与 `uap10:RuntimeBehavior="win32App"`（Win32 应用走 mediumIL 全信任）。
- `Executable` 是**相对于外部位置目录**的路径，不是包内路径。
- `Dependencies` 的 `TargetDeviceFamily` 需要较新的 `MinVersion`（sparse 支持起点约在 19041 之后，具体以清单 schema 与 SDK 版本为准）。

安装后 `Get-AppxPackage` 能看到该包，`InstallLocation` 指向外部目录；包内没有 exe，因此针对 `WindowsApps` 目录的检测规则对它完全无效。这是本主题最容易被漏掉的检测缺口：**默认只看 `C:\Program Files\WindowsApps` 的思路在这里失效**。

### 部署策略面：AppLocker、WDAC 与 Smart App Control

三者的作用点不同，不能互相替代：

- **AppLocker**：策略集合包含 Executable、Windows Installer、Script、Packaged app、DLL 五类。`Packaged app rules` 按包名/发布者控制 `.appx`/`.msix` 的安装与运行；但 sparse package 的包外 exe 仍受 Executable 规则约束——两层规则同时命中才算完备。
- **WDAC**：以代码完整性策略为核心，支持包规则与文件规则；`Managed Installer`（Intune/ConfigMgr 下发）会给「由受管安装器安装的包」隐含信任，这是企业里最常见的信任放大点，也是滥用面的核心。
- **Smart App Control**：Windows 11 新装的信誉判定，未签名或低信誉包直接被拒；已开启后无法只对单个包放行，只能整体关闭（且关闭后不可逆地回到评估态需要重装）。

侧载的开关在策略层：`AllowAllTrustedApps`（允许安装受信任的应用）与 `AllowDevelopmentWithoutDevLicense`（开发者模式，允许松散注册）。前者为 0 时，只有商店来源或已受信任的包能装。

### 时效性：当前版本窗口与失效分层

- **包格式与签名模型（未变）**：OPC + `AppxSignature.p7x` + Publisher 主体一致，从 Windows 8 的 AppX 到 Windows 11 的 MSIX 一路未改。这一层不会失效，只会被更上层的策略约束。
- **协议入口（2023-12 起默认禁用）**：`ms-appinstaller:` 协议处理器被微软默认关闭，用于遏制通过网页链接直接拉起安装的滥用链。当前状态：**默认失效，策略可显式恢复**。恢复后仍受包签名约束，因此它改变的是「投递路径」，不是「信任判定」。
- **sparse package（条件可用）**：机制未变，但 `-ExternalLocation` 需要清单属性正确、目标设备版本达标；企业侧若未单独立规则，包外 exe 是检测盲区。当前状态：**可用且低可见度**。
- **Smart App Control（2024–2026 收紧）**：新装 Windows 11 默认开启，未签名 MSIX 基本装不上；这一层把「自签证书 + 导入根」的实验室路径在企业外彻底堵死。
- **失效原因归类**：①协议层默认值（ms-appinstaller）；②信誉层默认值（Smart App Control）；③策略层（WDAC Managed Installer 反向放大信任）；④签名层未变。判断「为什么这台机器装不上」时按 ①②③④ 顺序排查，别一上来就怀疑包被改。

### 检测面：部署日志与包注册

主线是 `Microsoft-Windows-AppXDeploymentServer/Operational`。事件号随构建号有差异，**先枚举再固化规则**，不要照抄别处的 ID 表。稳定可用的字段：`PackageFullName`、`PackageFamilyName`、`DeploymentOperation`、`Path`、`ErrorCode`（HRESULT）、`User`。

```powershell
Get-WinEvent -LogName "Microsoft-Windows-AppXDeploymentServer/Operational" -MaxEvents 200 |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message -replace "`r`n", ' '}} |
  Format-Table -Wrap
```

辅助面三条：

- **包注册状态**：`Get-AppxPackage -AllUsers` 里出现用户目录来源的包，或 `SignatureKind` 为 `Developer`/`None`。
- **文件系统**：`WindowsApps` 目录写入只是其中一条；sparse 包要盯 `-ExternalLocation` 指定的目录，以及 `%LOCALAPPDATA%\Packages\<PackageFamilyName>` 的首次创建。
- **策略读取**：`Get-AppLockerPolicy -Effective -Xml`、`Get-CimInstance -ClassName Win32_DeviceGuard`、`HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx` 三处合起来才能说明「为什么放行/为什么拦」。

## 攻击链与解题流程

### Step 1 识别包类型与结构

**目的**：先分清是完整包、sparse 包、还是 bundle，三者的签名与安装路径不同，误判会导致后面所有结论偏移。

**命令**：

```powershell
Format-Hex .\sample.msix -Count 1 | Out-String
7z l .\sample.msix | Select-String "AppxManifest|AppxBlockMap|AppxSignature|\.exe$"
# bundle 会是 AppxBundleManifest.xml + 多个 .msix 子包
7z l .\sample.msixbundle | Select-Object -First 20
```

**失败分支**：`7z` 打不开 → 可能是加密包或非标准 OPC，改用 `MakeAppx unpack /p sample.msix /d out` 看报错；只有 `AppxManifest.xml` 没有 `AppxBlockMap.xml` → 不是可安装包，可能是打包中间产物；bundle 里子包架构齐全但主包缺失 → 装的时候会按当前架构挑，注意记录挑中的是哪个。

### Step 2 审计清单

**目的**：把「包声称要做什么」写清楚：身份、入口、能力、扩展点、依赖。这一步决定后面验证哪些行为。

**命令**：

```powershell
$m = Get-Content .\out\AppxManifest.xml -Raw
[xml]$x = $m
$x.Package.Identity | Format-List Name,Publisher,Version,ProcessorArchitecture
$x.Package.Applications.Application | Format-List Id,Executable,EntryPoint
$x.Package.Capabilities.Capability | Format-Table Name
$x.Package.Extensions | Out-String -Width 200
```

**失败分支**：XML 命名空间导致属性取不到 → 用 `Select-Xml -Namespace` 或直接正则抓 `Publisher="..."`；`Executable` 在包内不存在 → 确认是否 sparse（见 Step 3）；清单被混淆/压缩 → 先 `MakeAppx unpack` 再读，别信 `strings` 的结果。

### Step 3 验签与信任判定

**目的**：把「签名无效」拆成结构、链、主体三种，避免把证书问题误判成包损坏。

**命令**：

```powershell
signtool verify /pa /all /v .\sample.msix
Get-AuthenticodeSignature .\sample.msix | Format-List Status,StatusMessage,SignerCertificate
# 根证书是否在机器存储
certutil -store Root | Select-String -Pattern "Contoso|CN="
# 过期与时间戳
(Get-AuthenticodeSignature .\sample.msix).SignerCertificate.NotAfter
```

**失败分支**：`signtool` 报链错误但 `Get-AuthenticodeSignature` 显示 Valid → 两者用的策略不同（前者默认做吊销检查），加 `/pa` 与离线参数再比；主体不匹配 → 只能重签，不能靠导入证书解决；证书已过期且无时间戳 → 记录为「签名时效问题」，不是包问题。

### Step 4 复现安装并观察

**目的**：在隔离机跑通安装，拿到 `PackageFullName`、`InstallLocation` 与实际落盘位置，同时记录策略层的拦截。

**命令**：

```powershell
# 完整包
Add-AppxPackage -Path .\sample.msix -Verbose
# sparse 包
Add-AppxPackage -Path .\out\AppxManifest.xml -ExternalLocation C:\stage -Verbose
# 松散注册（需开发者模式）
Add-AppxPackage -Register .\out\AppxManifest.xml -DisableDevelopmentMode:$false
# 结果与错误
Get-AppxLog -All | Select-Object -Last 40
Get-AppxPackage -Name "<Identity Name>" | Format-List PackageFullName,InstallLocation,SignatureKind,IsDevelopmentMode
```

**失败分支**：`0x800B0109` → 证书链，回 Step 3；`0x80073CF9` → 注册失败，常见于同名包已存在或状态库损坏，先 `Remove-AppxPackage` 再装；`-ExternalLocation` 报参数不识 → 该构建号不支持或清单缺 `uap10` 属性，降级为完整包测试；装上了但打不开 → 看 `Event Viewer → Applications and Services Logs → Microsoft → Windows → AppXDeployment`，别只看 PowerShell 输出。

### Step 5 策略核对与检测固化

**目的**：说明「这台机器为什么允许/拒绝」，并把结论落成可复用的检测项，尤其是 sparse 包的包外路径。

**命令**：

```powershell
Get-AppLockerPolicy -Effective -Xml | Select-String "Packaged|FilePathRule" | Select-Object -First 20
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx" -ErrorAction SilentlyContinue
# 部署日志基线
Get-WinEvent -LogName "Microsoft-Windows-AppXDeploymentServer/Operational" -MaxEvents 100 |
  Group-Object Id | Sort-Object Count -Descending | Select-Object -First 10
```

**失败分支**：`Get-AppLockerPolicy` 报服务未启动 → AppLocker 服务（AppIDSvc）被禁用，策略不生效，这本身是结论；WDAC 状态字段读不出 → 用 `cipolicy` 相关工具或事件日志确认，别假定未启用；日志里事件号与预期不符 → 先按 `Id | Group-Object` 做分布，再挑高频 ID 建规则，不要照抄外部 ID 表。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价/检测面 |
|---|---|---|---|
| 自签证书 + 导入根 | 实验室或可控终端 | 需机器级根存储，非用户级 | 根存储变更本身是告警点 |
| sparse package + 外部 exe | 目标版本支持外部位置 | 包内无 exe，绕开目录白名单 | `-ExternalLocation` 命令行显眼 |
| 打包 `windows.startupTask` | 需要登录自启 | 自启项在系统设置可见 | 「启动」页出现陌生条目 |
| `windows.fullTrustProcess` | 需要全信任进程 | 由包内进程拉起全信任宿主 | 进程父子关系与包名可关联 |
| `ms-appinstaller:` 协议 | 策略已放开该协议 | 网页一键拉起安装 | 协议处理器注册与网络来源 |
| `-Register` 松散注册 | 开发者模式已开 | 不校验块映射 | 需开发者模式，企业通常关闭 |
| `.msixbundle` 多架构 | 需要跨架构投放 | 内含多个子包 | 子包签名需全部有效 |
| 框架包（Framework）形式 | 目标是补齐依赖 | 依赖包也走信任链 | 依赖关系与包名可比对 |
| 机器级预置包 | 需要全用户生效 | 走 provisioning 路径 | 预置操作有独立日志与权限要求 |

sparse package 与框架包这两条要分开看：前者把可执行放到包外，后者把依赖装成单独包。它们的共同点是「一次安装会在系统里留下多个包记录」，排查时只看主包会漏。

## 工具与脚本模板

1. **MakeAppx**：`MakeAppx unpack /p pkg.msix /d out`、`MakeAppx pack /d out /p new.msix`，官方解包/打包，能暴露 7z 看不到的 OPC 关系错误。
2. **SignTool**：`sign` 与 `verify /pa /all /v`，验签的首选；`/pa` 走默认验证策略，`/all` 校验所有签名。
3. **Get-AppxPackage**：`-AllUsers`、`-Name`、`-PackageTypeFilter`，取 `PackageFullName`、`InstallLocation`、`SignatureKind`、`IsDevelopmentMode`。
4. **Get-AppxPackageManifest**：`-Package <name>` 直接输出已安装包的清单对象，省去手工解 XML。
5. **Add-AppxPackage**：`-Path`、`-Register`、`-ExternalLocation`、`-DependencyPath`，安装路径的四种形态都在这里。
6. **Get-AppxLog**：`-All` 输出部署栈的完整错误记录，含 HRESULT 与失败阶段，比 PowerShell 的报错详细。
7. **Get-AuthenticodeSignature**：给 `Status`、`StatusMessage`、`SignerCertificate`，与 `signtool` 交叉验证策略差异。
8. **Sigcheck**：`sigcheck -a -h pkg.msix`，一次给出签名链、哈希与版本资源，适合批量过样本。
9. **7-Zip**：`7z l` 快速看 OPC 条目，注意它是按 zip 读，不校验块映射，不能用它判断包完整性。
10. **MSIX Hero**：图形化查看已安装包、依赖与清单，排查「装上了但找不到」的场景比命令行快。
11. **Process Monitor**：过滤 `Process Name is AppInstaller.exe` 或 `svchost.exe` 的 `AppXSvc` 相关操作，看安装时序。
12. **Get-AppLockerPolicy**：`-Effective -Xml` 导出实际生效策略，判断 Packaged app 规则与 Executable 规则是否同时存在。

最小体检脚本：只读解析 OPC 包，输出身份、入口、是否 sparse、签名件是否存在；不安装、不验签。

```python
#!/usr/bin/env python3
# msix_triage.py —— MSIX/AppX 包体检：只读 zip + XML，不安装
import sys, zipfile, hashlib, re
import xml.etree.ElementTree as ET

NS = {
    "f": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
    "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
    "uap10": "http://schemas.microsoft.com/appx/manifest/uap/windows10/10",
}

def inspect(path):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        man = "AppxManifest.xml"
        if man not in names:
            return {"file": path, "error": "no AppxManifest.xml (not an appx/msix)"}
        root = ET.fromstring(z.read(man))
        ident = root.find("f:Identity", NS)
        if ident is None:                       # 兼容无命名空间的裸清单
            ident = root.find("Identity")
        apps = root.findall(".//f:Applications/f:Application", NS) or root.findall(".//Application")
        entry = []
        for a in apps:
            entry.append(a.get("{http://schemas.microsoft.com/appx/manifest/uap/windows10/10}TrustLevel")
                         or a.get("TrustLevel") or "-")
        exe_names = [n for n in names if n.lower().endswith((".exe", ".dll"))]
        return {
            "file": path,
            "entries": len(names),
            "identity": {k: (ident.get(k) if ident is not None else None)
                         for k in ("Name", "Publisher", "Version", "ProcessorArchitecture")},
            "exe_in_pkg": len(exe_names),
            "exe_samples": exe_names[:5],
            "signed": "AppxSignature.p7x" in names,
            "blockmap": "AppxBlockMap.xml" in names,
            "startup_task": b"windows.startupTask" in z.read(man),
            "full_trust": b"windows.fullTrustProcess" in z.read(man),
            "trust_levels": entry,
        }

for p in sys.argv[1:]:
    r = inspect(p)
    if "error" in r:
        print(f"{p}: {r['error']}")
        continue
    i = r["identity"]
    print(f"{p}  entries={r['entries']}  pkg_exe={r['exe_in_pkg']}  "
          f"signed={r['signed']}  blockmap={r['blockmap']}")
    print(f"  Identity: Name={i['Name']} Publisher={i['Publisher']} "
          f"Version={i['Version']} Arch={i['ProcessorArchitecture']}")
    print(f"  TrustLevel={r['trust_levels']}  startupTask={r['startup_task']}  "
          f"fullTrustProcess={r['full_trust']}")
    if r["exe_in_pkg"] == 0 and r["signed"]:
        print("  [sparse?] 包内无可执行文件但已签名，检查 -ExternalLocation 用法")
```

判读三条：`pkg_exe=0` 且 `signed=True` → 高度疑似 sparse；`signed=False` → 需要开发者模式或策略放开才能装；`TrustLevel` 里出现 `mediumIL` 且 `startupTask=True` → 登录自启 + 全信任的组合，优先看。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
|---|---|---|
| 装包报 `0x800B0109`，证书看着没问题 | 根证书只在用户存储，部署栈看机器存储 | `certutil -store -machine Root` 与 `-store Root` 分别查 |
| `signtool verify` 通过但安装失败 | Publisher 与证书 Subject 不一致 | `signtool verify /v` 的 subject 行与清单逐字符比对 |
| 昨天能装今天不行 | 证书过期且签名无时间戳 | 看 `NotAfter` 与 `p7x` 是否含 RFC3161 时间戳 |
| `7z` 能解开但装不上 | 块映射哈希与内容不匹配 | `MakeAppx unpack` 报错点即篡改位置 |
| sparse 包装上了但找不到 exe | 只看 `WindowsApps` 目录 | `Get-AppxPackage` 取 `InstallLocation`，再去 `-ExternalLocation` 目录找 |
| `-ExternalLocation` 参数不识别 | 构建号或清单属性不满足 | 换完整包复现，再对照清单 `uap10` 属性与设备版本 |
| 事件日志里找不到安装记录 | 看错日志通道 | 认准 `Microsoft-Windows-AppXDeploymentServer/Operational`，不要翻 Application 通道 |
| 判断为「策略放行」但实际是无人拦 | AppLocker 服务被禁用、WDAC 未部署 | `Get-AppLockerPolicy -Effective` 报错即策略未生效 |

## 进阶方向

- **Managed Installer 的信任放大边界**：由受管安装器下发的包是否无条件获得 WDAC 信任，以及包外 exe 会不会被一起放行，公开资料说法不一，**未验证**，需在启用 WDAC 的实验环境实测。
- **sparse package 的清单最小集**：哪些 `uap10` 属性是硬性要求、哪些可以省略，随 SDK 版本变化，目前没有稳定的最小样例，需要逐版本构造验证。
- **`AppxBlockMap` 的块大小与碰撞面**：块大小是否可由攻击者控制、控制后是否影响完整性校验的粒度，属于理论面，**未验证**。
- **Smart App Control 关闭后的残留状态**：关闭后是否保留对已装未签名包的运行许可，以及重装系统外的回退路径，需实测。

## 参考来源

- [MSIX 概述 (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/msix/overview) （访问于 2026-12-14）
- [Grant package identity by packaging with external location](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/grant-identity-to-nonpackaged-apps) （访问于 2026-12-14）
- [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool) （访问于 2026-12-14）
- [Add-AppxPackage (Appx 模块)](https://learn.microsoft.com/en-us/powershell/module/appx/add-appxpackage) （访问于 2026-12-14）
- [Get-AppxPackage (Appx 模块)](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage) （访问于 2026-12-14）
- [Get-AppxPackageManifest (Appx 模块)](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackagemanifest) （访问于 2026-12-14）
- [MITRE ATT&CK T1553 Subvert Trust Controls](https://attack.mitre.org/techniques/T1553/) （访问于 2026-12-14）
- [Sigcheck (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck) （访问于 2026-12-14）
