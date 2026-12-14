---
title: "CTF Misc - 驱动签名策略、HVCI 与测试签名"
categories: ["misc"]
topics:
  - "驱动签名链 WHQL 与 Attestation"
  - "KMCS 与 Secure Boot 冲突"
  - "testsigning 与 nointegritychecks"
  - "HVCI 内存完整性约束"
  - "易受攻击驱动阻止列表"
  - "CodeIntegrity 3004 事件"
signals:
  - "bcdedit /enum {current} 显示 testsigning Yes 且桌面右下角有 Test Mode 水印"
  - "Microsoft-Windows-CodeIntegrity/Operational 出现事件 3004 且消息内含 .sys 文件名"
  - "sc start 返回 577 或 1275，驱动服务无法启动"
  - "Get-CimInstance Win32_DeviceGuard 返回 VirtualizationBasedSecurityStatus 为 2"
  - "signtool verify 报 0x800B0109 证书链不受信任"
  - "驱动 .sys 的签名主体为 Microsoft Windows Hardware Compatibility Publisher"
  - "SiPolicy.p7b 存在于 System32\\CodeIntegrity 且 CiTool -lp 列出 Driver 策略"
  - "驱动加载返回 0xC0000221 镜像校验和不匹配"
load_when: "需要加载自制或改签名驱动时判断 testsigning、Secure Boot、HVCI 能否共存，或看到 3004/577/1275 需要定位是哪一层拦截时加载"
---

# CTF Misc - 驱动签名策略、HVCI 与测试签名

> **适用版本**：Windows 10 1607–22H2、Windows 11 21H2–24H2；签名路线差异以 Win10 1607 为分界，HVCI 行为以 22H2/24H2 实测为准
> **最后更新**：2026-12-13
> **覆盖**：WHQL/Attestation/测试签名三条路线、KMCS 与 Secure Boot 的互斥关系、HVCI 的实际约束、VDBL 与 WDAC 部署、CodeIntegrity 遥测
> **参考**：微软驱动签名与 testsigning 文档、HVCI 文档、App Control 事件定义、WDK 工具文档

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

驱动签名问题几乎全部表现为"装不上"，但装不上的原因分五层：没签名、签名过期、链不受信、被策略拦、被 HVCI 拒。这五层从报错文本就能区分大半，先看错误码再动手，比反复重签省时间得多。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `sc start` 返回 `577`（0x241） | 镜像哈希不被信任，CMCS 判定失败 | `signtool verify /v /kp` 看是缺签名还是链断 |
| `sc start` 返回 `1275`（0x4FB） | 被驱动阻止列表或 WDAC 策略拒绝 | `CiTool -lp -json` 查策略名，核对驱动哈希 |
| 加载返回 `0xC0000428` | `STATUS_INVALID_IMAGE_HASH`，CI 拒绝 | 看 CodeIntegrity 3004 的文件名与策略 |
| 加载返回 `0xC0000603` | `STATUS_IMAGE_CERT_REVOKED`，证书被吊销 | 查证书吊销列表与签名时间戳 |
| 加载返回 `0xC0000221` | 镜像校验和不匹配，PE `CheckSum` 与文件不符 | 重算 CheckSum 或用 `signtool` 重签刷新 |
| `bcdedit /enum {current}` 有 `testsigning Yes` | 测试签名模式已开 | 确认 Secure Boot 关闭、证书已进受信存储 |
| 桌面水印为 `Test Mode` | 启动管理器按测试策略加载 | 水印与 BCD 值要一致，不一致说明设置未进 BCD |
| `Win32_DeviceGuard` 的 `SecurityServicesRunning` 含 `2` | HVCI 运行中，签名之外还要满足 W^X | 放弃自签路线或改用 HVCI 兼容驱动 |
| `Confirm-SecureBootUEFI` 返回 True | 固件校验链开启，测试签名通常不生效 | 只能走微软签名路线 |
| CodeIntegrity 日志里 3004 与 3099 时间相邻 | 策略刚更新就拦了驱动 | 判断是 VDBL 更新触发，而非驱动本身有问题 |

Triage 顺序：**先读错误码定位层，再看策略，最后才考虑重签**。重签解决不了 1275，也解决不了 HVCI；把这两类误判成签名问题，是这类题目最常见的卡点。

## 核心知识点

### 三条签名路线与各自的适用窗口

内核驱动的"合法签名"只有三种来源，选错路线会在目标机上直接失败：

| 路线 | 谁签 | 适用窗口 | 限制 |
| --- | --- | --- | --- |
| WHQL（HLK 认证） | Microsoft Windows Hardware Compatibility Publisher | Windows 7 至 11 全版本 | 需要 HLK 测试套件与 EV 证书，周期以周计 |
| Attestation（Dev Portal） | Microsoft 的 attestation 签名 | Windows 10 1607+ x64/ARM64 | 不支持 Win7/8，必须 EV 代码签名证书 |
| 测试签名（自签） | 本地自建 CA 或自签证书 | 任意版本，但需 `testsigning on` | 与 Secure Boot 互斥，HVCI 机器上基本不可用 |

关键的版本事实：**2015-07-29 之后签发的交叉签名证书不再被接受用于新的内核驱动**，所以"买个老证书做交叉签名"这条路在 Win10 1607 之后已经封死；Win10 1607 起的驱动必须由微软签名（WHQL 或 attestation），只有测试模式能绕过。这一条决定了现实中 BYOVD 的驱动来源永远是"别人已经签好的驱动"，而不是"自己签一个"。

签名载体分两种：嵌入签名写在 PE 的 `IMAGE_DIRECTORY_ENTRY_SECURITY`（索引 4）指向的 PKCS#7 结构里，加载时由 CI 直接校验；catalog 签名是外部的 `.cat` 文件，走 PnP 安装与驱动包校验。两者都要有全套证书链，但**加载时看的是嵌入签名**，catalog 缺失不会阻止已安装驱动加载，这解释了为什么有些驱动能装不能跑。

时间戳是延长签名寿命的唯一手段：用 RFC3161 时间戳（`signtool /tr ... /td sha256`）后，即使签名证书过期，只要时间戳时间点在证书有效期内，签名仍被视为有效。没有时间戳的证书一过期，所有用它签的驱动同时失效——这也是老驱动突然"全部装不上"的常见原因。

### KMCS 与 Secure Boot：为什么 testsigning 和它互斥

内核模式代码签名（KMCS）自 Vista x64 起强制，但真正的判定在启动时就开始了：UEFI 的 `db` 里有微软的证书，Secure Boot 用它验证启动链；Windows 启动管理器再按 BCD 里的策略决定是否接受测试签名。`testsigning` 本质是给启动管理器加一个"接受测试策略"的标志，而 Secure Boot 会先拒绝没有被 `db` 授权的策略，两者因此在同一层冲突。

实践中的三个现象要分清：

- `bcdedit /set testsigning on` 成功返回，但重启后水印不出现、驱动仍报 577：Secure Boot 把测试策略挡了，BCD 值写了也没用。
- 水印出现但驱动加载报 3004：策略生效了，但证书没进 `Trusted Root`/`TrustedPublisher`，链验证失败。
- 设置 `testsigning` 后 BitLocker 要求恢复密钥：PCR7 覆盖了 Secure Boot 状态，改动启动配置必然触发，属于预期行为而不是故障。

`nointegritychecks on` 是另一条路：它跳过 CI 的完整性检查，但**不改变签名要求**，常见组合是与 `testsigning` 或内核调试一起用。它在不同 build 上的实际效果不一致，Win11 新版本上可能被忽略，验证方式只有实测——设完之后加载一个明确不该被接受的驱动，看是否仍报 577。

内核调试器是第三条通道：`bcdedit /debug on` 加串口/网络调试配置后，附加调试器时 CI 对未签名镜像的判定会放宽。这条路不适合实战（需要第二次启动与调试连接），但在 CTF 的"给一台可重启的靶机"场景里是成本最低的方案。

### HVCI：它拦的不只是签名

HVCI（Hypervisor-Enforced Code Integrity，即"内存完整性"）把 CI 判定搬进 VBS 的 secure kernel，因此**在 guest 里改 CI 策略、改 `ci.dll` 内存都无效**——判定发生在更高的特权层。判断是否开启：

```powershell
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning
# VirtualizationBasedSecurityStatus: 0=关闭 1=已启用未运行 2=运行中
# SecurityServicesRunning: 1=Credential Guard 2=HVCI 3=System Guard
```

注册表侧对应 `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity` 的 `Enabled`（DWORD）。

HVCI 对驱动的实际约束有三条，每一条都能单独让加载失败：

1. **W^X**：内核页不能同时可写可执行。驱动里但凡有"分配内存 → 写入代码 → 改成可执行"的序列，HVCI 下会被拒或被改为不可执行，表现为加载成功但一调用就 bugcheck。
2. **可执行页必须由签名镜像支撑**：动态生成的 stub、解压后跳转的壳代码，在 HVCI 下不可执行。这条直接封死了"驱动加壳"。
3. **段属性与重定位**：可写段不能带执行属性，重定位处理必须走标准加载器路径，手工映射（Section 直接映射）在 HVCI 下会被拒。

因此 HVCI 机器上能用的 BYOVD 驱动必须是"原生编译、无自修改代码、签名有效"的那一小撮。反过来，**HVCI 开着时 testsigning 基本无效**，因为 CI 由 VBS 强制，启动管理器的测试策略不再被采信。

### 驱动阻止列表与 WDAC 策略

微软把已知脆弱驱动做成 WDAC 策略下发，落盘位置是 `%SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b`。它不是普通文件，而是序列化的 CI 策略，只能通过 `CiTool` 或 WDAC 工具链查看：

```powershell
& "$env:SystemRoot\System32\CiTool.exe" -lp -json
```

输出里若存在名为 "Microsoft Windows Driver Policy" 的条目，说明 VDBL 已生效。规则通常由两部分组成：按文件 SHA256 的哈希规则，和按签名者的发布者规则。哈希规则改一个字节就能破，但会破坏 Authenticode；发布者规则则连"同厂商其他版本"一起封，这也是为什么某些厂商的全线驱动会同时失效。

Windows 10 1903 起支持多策略格式，最多可同时激活 32 个 CI 策略，因此"只看一个 p7b"会漏判：企业环境里 VDBL 往往与自定义 WDAC 策略并存，`CiTool -lp` 才是完整视图。策略加载本身会产生 CodeIntegrity 事件 3099，用它可以确认策略是何时被更新进来的。

### 测试签名的正确打开顺序

自签驱动要跑起来，顺序不能错，错一步就是 577：

```powershell
# 1. 建自签代码签名证书（EKU 必须是 Code Signing）
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Lab Driver Signing" `
  -CertStoreLocation Cert:\LocalMachine\My -KeyUsage DigitalSignature `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3")
$cert.Thumbprint

# 2. 导出并把公钥装进两个受信存储
Export-Certificate -Cert $cert -FilePath C:\lab\drv.cer
certutil -addstore -f Root C:\lab\drv.cer
certutil -addstore -f TrustedPublisher C:\lab\drv.cer

# 3. 签名（必须先关 Secure Boot 再开 testsigning）
signtool sign /fd sha256 /a /f C:\lab\drv.pfx /p <pass> `
  /tr http://timestamp.digicert.com /td sha256 C:\lab\drv.sys
signtool verify /v /kp C:\lab\drv.sys

# 4. 打开测试签名并重启
bcdedit /set testsigning on
bcdedit /set nointegritychecks on
shutdown /r /t 0
```

三个细节决定成败：证书必须同时进 `Root`（链验证）与 `TrustedPublisher`（发布者信任），只进一个会得到 `0x800B0109` 或"签名不受信任"；`/kp` 让 `signtool` 按内核策略验证，不加它看到的"成功"是用户态的；`testsigning` 与 `nointegritychecks` 要一起设，只设前者在某些 build 上仍会因完整性检查失败而拒绝。

驱动包走 PnP 时还要 `inf2cat` 生成 catalog、`pnputil /add-driver x.inf /install` 安装；服务式加载则用 `sc create ... type= kernel` 加 `sc start`。两条路的日志面不同：PnP 装驱动主要留 `setupapi.dev.log` 与 Kernel-PnP 事件，服务式留 7045/4697 + Sysmon 6。

### 检测侧：CodeIntegrity 与驱动安装遥测

签名相关的事件集中在两条日志：

- **`Microsoft-Windows-CodeIntegrity/Operational`**：3004 是内核镜像被拒，3033 是用户态镜像被拒，3077 是策略拒绝加载（两者常同时出现），3099 是策略加载成功。3004 的 message 里带文件路径与被拒的策略名，是判断"是签名问题还是策略问题"的第一手证据。
- **System 日志 7045 / Security 4697**：服务式安装驱动时产生，字段含 `ServiceName`、`ImagePath`、`ServiceType`（`kernel driver`）、`StartType`。PnP 安装不产生 7045，要看 `C:\Windows\INF\setupapi.dev.log`。
- **Sysmon 6（DriverLoad）**：字段 `ImageLoaded`、`Signed`、`Signature`、`SignatureStatus`、`Hashes`。`SignatureStatus` 为 `Expired`/`Untrusted`/`Unavailable` 都是高价值信号；正常终端极少出现。
- **Sysmon 11（FileCreate）**：`.sys` 落到 `Users\Public`、`ProgramData`、`Temp` 会留下文件创建事件，与 6 号事件按时间关联即可还原落地路径。
- **Kernel-PnP 400/410**：设备驱动加载与启动，配合 `setupapi.dev.log` 可定位 PnP 路径的安装。
- **Defender**：1116/1117 记录检测与处置，驱动类样本通常落在 `HackTool:Win64/...` 或 `Trojan:Win64/...`。

一个容易被忽略的检测点是**签名时间戳异常**：驱动签名时间远早于文件编译时间、或签名主体与 INF 里的 `Provider` 不一致，都是"改签名/借签名"的强特征。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是内核代码签名的信任模型（WHQL 与 Attestation 两条微软签名路线、2015-07-29 之后的交叉签名截止、Secure Boot 的 db 校验）；L2 实现/库层是 HVCI 的 W^X 与可执行页约束、VDBL 策略文件与多策略共存；L3 工具/环境层是 signtool 的 /kp 校验、bcdedit、CiTool、Sysmon 6 与 CodeIntegrity 日志；L4 题型/出题层是先读错误码定位是哪一层拦的，再决定重签还是换路线。
- **L1｜2015-07-29 之后签发的交叉签名证书不再被接受**：仍然成立。Win10 1607 起新的内核驱动必须由微软签（WHQL 或 attestation），「买个老证书做交叉签名」这条路已经封死；这条直接决定现实中的 BYOVD 只能用别人已签好的驱动，自己在非测试模式机器上从头签一个不可能成立。
- **L1｜testsigning 与 Secure Boot 在同一层互斥**：仍然成立。testsigning 本质是让启动管理器接受测试策略，而 Secure Boot 会先拒绝未被 db 授权的策略，所以 bcdedit 返回成功但重启后无水印、驱动仍报 577 属预期现象；设置前先 Confirm-SecureBootUEFI，若为 True 就只能走微软签名或借已有签名。
- **L2｜HVCI 拦的不只是签名**：窗口收窄。HVCI 把判定搬进 VBS 的 secure kernel，guest 里改 CI 策略或 ci.dll 内存都无效；三条硬约束是内核页不能同时可写可执行、可执行页必须由签名镜像支撑、可写段不能带执行属性，因此动态生成 stub 与驱动加壳都不可行，新装 Win11 22H2 起默认开启的概率很高，先查 SecurityServicesRunning 是否含 2。
- **L2｜驱动阻止列表以 WDAC 策略形式下发**：仍然成立。落盘是 System32\CodeIntegrity\SiPolicy.p7b，只能通过 CiTool -lp -json 读；1903 起最多可同时激活 32 个策略，只看一个 p7b 会漏判企业自定义策略，规则分哈希与发布者两类，改一个字节能破哈希但会破坏 Authenticode，发布者规则则连同厂商其他版本一起封。
- **L2｜时间戳是延长签名寿命的唯一手段**：仍然成立。用 RFC3161 时间戳（signtool 的 /tr 加 /td sha256）后，即使证书过期，只要时间戳时间点落在证书有效期内签名仍有效；没有时间戳的证书一过期，所有用它签的驱动同时失效，这正是老驱动突然「全部装不上」的常见原因，判断时看签名时间而不是文件时间。
- **L3｜nointegritychecks 的实际效果随 build 变化**：条件可用。它跳过 CI 的完整性检查但不改变签名要求，且在 Win11 23H2/24H2（2024 年）上可能被忽略；验证方式只有实测——设完之后加载一个明确不该被接受的驱动看是否仍报 577，不要把它当成 testsigning 的替代品。
- **L3｜CodeIntegrity 3004 与 Sysmon 6 是主要遥测**：条件可用。3004 的消息带文件路径与被拒策略名，是区分「签名问题」与「策略问题」的第一手证据；3099 表示策略刚更新，与 3004 时间相邻说明是 VDBL 更新触发而非驱动本身有问题；Sysmon 6 的 SignatureStatus 出现 Expired、Untrusted 或 Unavailable 在正常终端极少见。
- **L4｜题型判据：按错误码分层而不是反复重签**：仍然成立。577 是 CMCS 判定失败（缺签名或链断）、1275 是阻止列表或 WDAC 拒绝、0xC0000428 是 CI 拒绝、0xC0000221 是 PE CheckSum 不匹配；重签解决不了 1275，也解决不了 HVCI，把这两类误判成签名问题是这类题最常见的卡点。
- **验证**：先跑 `Confirm-SecureBootUEFI`、`bcdedit /enum "{current}"` 与 `(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).SecurityServicesRunning` 三条定路线，再 `& "$env:SystemRoot\System32\CiTool.exe" -lp -json` 确认 VDBL 是否在位；最后对目标驱动跑 `signtool verify /v /kp`，加了 /kp 才算按内核策略验证，只用 /pa 得到的「成功」没有意义。

## 攻击链与解题流程

### Step 1 采集签名与虚拟化现状

**目的**：一次性拿到 Secure Boot、testsigning、HVCI、策略文件四组状态，决定后面走哪条路线。

**命令**：

```powershell
Confirm-SecureBootUEFI
bcdedit /enum "{current}"
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus
Test-Path "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"
& "$env:SystemRoot\System32\CiTool.exe" -lp -json
```

**失败分支**：`Confirm-SecureBootUEFI` 报 `Cmdlet not supported on this platform` 说明是 Legacy BIOS 启动，testsigning 可用但 Secure Boot 不存在；`Win32_DeviceGuard` 报命名空间不存在说明 VBS 组件缺失（精简系统常见），此时 HVCI 一定没开。

### Step 2 选路线：测试签名还是借签名

**目的**：在"自签 + testsigning"和"找已有签名驱动"之间做取舍，避免在注定失败的机器上反复重签。

**命令**：

```powershell
# 判断依据：SecureBoot=true 或 HVCI 运行中 -> 自签路线不可行
$sb = try { Confirm-SecureBootUEFI } catch { $false }
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$hvci = $dg.SecurityServicesRunning -contains 2
if ($sb -or $hvci) { "route=borrow-signed" } else { "route=test-sign" }
```

**失败分支**：输出 `route=borrow-signed` 但环境里没有任何第三方签名驱动，说明这台机器只能靠已有驱动，需要转向用户态技术（注入、侧加载），不要继续在驱动层耗时间。

### Step 3 本地签名与验证

**目的**：产出链完整、时间戳有效、能通过 `/kp` 校验的驱动镜像。

**命令**：

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Lab Driver Signing" `
  -CertStoreLocation Cert:\LocalMachine\My -KeyUsage DigitalSignature `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3")
Export-PfxCertificate -Cert $cert -FilePath C:\lab\drv.pfx -Password (ConvertTo-SecureString "P@ssw0rd" -AsPlainText -Force)
Export-Certificate -Cert $cert -FilePath C:\lab\drv.cer
certutil -addstore -f Root C:\lab\drv.cer
certutil -addstore -f TrustedPublisher C:\lab\drv.cer
signtool sign /fd sha256 /f C:\lab\drv.pfx /p "P@ssw0rd" /tr http://timestamp.digicert.com /td sha256 C:\lab\drv.sys
signtool verify /v /kp C:\lab\drv.sys
```

**失败分支**：`signtool verify` 报 `0x800B0109` 表示链不完整，检查证书是否进 `Root`；报 `0x800B010A` 表示找不到链，通常是自签证书缺少 `BasicConstraints`；报 `SignTool Error: No signature found` 说明签名写在了 catalog 而没嵌入 `.sys`，改用 `signtool sign /fd sha256 /a drv.cat` 并确认安装时带 catalog。

### Step 4 装载并观察首个失败点

**目的**：用最小代价确认驱动能否加载，并从错误码反推是哪一层拦截。

**命令**：

```powershell
bcdedit /set testsigning on
bcdedit /set nointegritychecks on
# 重启后：
sc.exe create Labsys type= kernel start= demand error= normal binPath= "\??\C:\lab\drv.sys"
sc.exe start Labsys
# 立即读事件
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 5 |
  Format-List TimeCreated, Id, Message
```

**失败分支**：`577` 回到 Step 3 查签名链；`1275` 查 `CiTool -lp -json` 与驱动哈希；`0xC0000428` 看 3004 的策略名；`0xC0000221` 重算 PE CheckSum；`水印不出现` 说明 Secure Boot 仍在，先关 Secure Boot 再重试。

### Step 5 回滚与日志核对

**目的**：把测试模式关掉、证书移除，确认没有残留策略与可关联日志。

**命令**：

```powershell
sc.exe stop Labsys
sc.exe delete Labsys
bcdedit /set testsigning off
bcdedit /set nointegritychecks off
certutil -delstore Root "Lab Driver Signing"
certutil -delstore TrustedPublisher "Lab Driver Signing"
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 20 |
  Where-Object Id -in 3004,3033,3077,3099 | Format-Table TimeCreated,Id -AutoSize
```

**失败分支**：`certutil -delstore` 报 `0x80092004` 表示按名称找不到证书，改用指纹删除；`sc delete` 返回 `1072` 说明驱动仍在运行，先 `sc stop`；关掉 testsigning 后系统仍显示 `Test Mode`，说明 BCD 有多份启动项，用 `bcdedit /enum all` 逐项检查。

## 常见变体与绕过

1. **只开 `nointegritychecks` 不开 `testsigning`** → 适用条件：驱动已有有效签名但完整性检查失败；差异是绕的是"完整性"不是"签名"，对未签名驱动无效。
2. **借已签名驱动的 catalog 安装** → 适用条件：目标只校验安装包不校验加载时签名；差异是能装不能跑，加载仍报 577。
3. **用 WHQL 签名的旧版本驱动替换新版本** → 适用条件：VDBL 只按哈希封了新版；差异是同厂商同型号的旧版往往不在列表里，但 HVCI 兼容性可能退化。
4. **Attestation 重签自有驱动** → 适用条件：有 EV 证书与 Partner Center 账号；差异是合法且稳定，周期 1–3 天，不支持 Win7。
5. **禁用 Secure Boot 后开 testsigning** → 适用条件：可进固件设置且 BitLocker 已暂停；差异是一次性成本高，但之后所有自签驱动可用。
6. **内核调试器通道** → 适用条件：可以重启并接调试器；差异是不改 BCD 的签名策略，仅放宽判定，适合靶机不适合实战。
7. **PnP 安装替代服务安装** → 适用条件：有完整 INF 与 catalog；差异是日志面从 7045 变成 `setupapi.dev.log` + Kernel-PnP，隐蔽性略好。
8. **把驱动放进 DriverStore 复用** → 适用条件：曾安装过同款驱动；差异是 `pnputil /enum-drivers` 能查到残留 oem*.inf，加载不再触新安装事件。
9. **改 PE CheckSum 修复 0xC0000221** → 适用条件：仅校验和被改坏、签名仍有效；差异是修完能过加载，但改文件会破签名，只对测试签名模式有效。

## 工具与脚本模板

| 工具 | 用途 | 关键参数或用法 |
| --- | --- | --- |
| `signtool` | 签名与按内核策略验证 | `sign /fd sha256 /tr <ts> /td sha256`、`verify /v /kp` |
| `inf2cat` | 为驱动包生成 catalog | `inf2cat /driver:C:\pkg /os:10_X64` |
| `MakeCab` | 打包驱动为 cab 供 Dev Portal 提交 | 配合 `.ddf` 描述文件 |
| `New-SelfSignedCertificate` | 生成测试签名证书 | `-Type CodeSigningCert` + EKU 扩展 |
| `certutil` | 导入/删除证书存储 | `-addstore -f Root`、`-delstore` |
| `pnputil` | PnP 安装驱动包 | `/add-driver x.inf /install`、`/enum-drivers` |
| `sc.exe` | 服务式装载与错误码观察 | `create type= kernel`、`qc`、`start` |
| `bcdedit` | 启动配置：testsigning/debug | `/set testsigning on`、`/enum {current}` |
| `CiTool` | 查看已激活 CI 策略 | `-lp -json` |
| Sigcheck | 批量验证签名与时间戳 | `sigcheck -a -q -s <dir>` |
| WinDbg / kd | 调试通道与内核结构核对 | `bcdedit /debug on` 后附加 |
| `Get-AuthenticodeSignature` | 脚本化验证签名状态 | `Status` 字段区分 Valid/UnknownError |

下面脚本把"能不能装驱动"的判断固化成一次性报告：输入无参，输出状态表与建议路线，不改任何配置。

```powershell
# Test-DriverSigningReadiness.ps1 —— 只读探测，输出签名环境与建议路线
$report = [ordered]@{}
try { $report.SecureBoot = Confirm-SecureBootUEFI } catch { $report.SecureBoot = $false }
$bd = (bcdedit /enum "{current}" | Out-String)
$report.Testsigning       = [bool]($bd -match 'testsigning\s+Yes')
$report.NoIntegrityChecks = [bool]($bd -match 'nointegritychecks\s+Yes')
$report.DebugEnabled      = [bool]($bd -match 'debug\s+Yes')

try {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $report.VBSStatus = $dg.VirtualizationBasedSecurityStatus
    $report.HVCI      = ($dg.SecurityServicesRunning -contains 2)
} catch {
    $report.VBSStatus = -1; $report.HVCI = $false
}

$report.PolicyFile = Test-Path "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"
$vbdl = $false
if (Test-Path "$env:SystemRoot\System32\CiTool.exe") {
    $json = & "$env:SystemRoot\System32\CiTool.exe" -lp -json 2>$null | Out-String
    $vbdl = [bool]($json -match 'Driver')
}
$report.VDBL = $vbdl

if ($report.SecureBoot -or $report.HVCI) {
    $report.Route = 'borrow-signed-only'
} elseif ($report.Testsigning) {
    $report.Route = 'test-sign-ready'
} else {
    $report.Route = 'need-testsigning-or-attestation'
}
[pscustomobject]$report | Format-List

# 现有驱动的签名状态分布，异常项单独列出
Get-ChildItem "$env:SystemRoot\System32\drivers" -Filter *.sys -ErrorAction SilentlyContinue |
    ForEach-Object { Get-AuthenticodeSignature $_.FullName } |
    Group-Object Status | Select-Object Name, Count | Format-Table -AutoSize
```

判读：`Route=borrow-signed-only` 时自签路线直接放弃；`PolicyFile=True` 但 `VDBL=False` 说明只是存在策略文件、未必是驱动阻止列表，不要误判。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只把证书装进 `TrustedPublisher` | 签名验证报 `0x800B0109` | `certutil -store Root` 与 `-store TrustedPublisher` 各查一次 |
| 用 `/pa` 而不是 `/kp` 验证内核驱动 | 显示成功但加载仍 577 | 改用 `signtool verify /v /kp` 复验 |
| 以为 `nointegritychecks` 能替代签名 | 未签名驱动仍报 577 | 设完开关后加载一个未签名驱动，观察是否仍被拒 |
| Secure Boot 开着就设 testsigning | 设置成功但水印不出现 | `Confirm-SecureBootUEFI` 与 `bcdedit /enum {current}` 对照 |
| 忽略 BitLocker 的 PCR 变化 | 重启后要求恢复密钥 | 改动前 `Suspend-BitLocker -MountPoint C: -RebootCount 2` |
| 改文件后没重算 PE CheckSum | 加载返回 `0xC0000221` | 用脚本重算 CheckSum 并回写，或直接重签 |
| 把 PnP 安装失败当成签名问题 | 7045 查不到、只有 setupapi 日志 | 读 `C:\Windows\INF\setupapi.dev.log` 末尾 200 行 |
| 只看一个 SiPolicy.p7b | 漏判企业策略导致的 1275 | `CiTool -lp -json` 列全部激活策略 |

## 进阶方向

1. **WDAC 策略结构**：把 `SiPolicy.p7b` 反序列化成 XML（`ConvertFrom-CIPolicy`），读 FileRule 的 Hash/FilePublisher/SignedPublisher 优先级，理解为什么换版本能绕过哈希规则却绕不过发布者规则。
2. **Attestation 提交流程**：读微软 Partner Center 的 driver signing 文档，搞清楚提交包结构（cab + INF + catalog）与拒绝原因编码，这是合法路线里唯一可复现的。
3. **HVCI 兼容性**：读 HLK 的 Hypervisor Code Integrity Readiness 测试项与 VBS 文档，理解哪些内核 API 在 secure kernel 下不可用，判断一个驱动"签名有效但 HVCI 下跑不起来"的原因。
4. **启动链细节**：读 UEFI Secure Boot 的 `db`/`dbx` 与 Windows 启动管理器的策略选择逻辑，解释为什么 `testsigning` 是启动期决策而不是运行期开关。
5. **检测工程**：用 3004/3099/6 号事件设计"策略更新 → 驱动加载失败 → 换驱动重试"的关联规则，这是蓝队识破 BYOVD 尝试的主要抓手。

## 参考来源

- [Driver signing（Windows drivers）](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing) （访问于 2026-12-13）
- [The TESTSIGNING Boot Configuration Option](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) （访问于 2026-12-13）
- [BCDEdit /set（启动配置参数）](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set) （访问于 2026-12-13）
- [Enable virtualization-based protection of code integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity) （访问于 2026-12-13）
- [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules) （访问于 2026-12-13）
- [App Control for Business event ID definitions](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-definitions) （访问于 2026-12-13）
- [signtool（SignTool 命令行）](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) （访问于 2026-12-13）
- [Sysmon — Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
