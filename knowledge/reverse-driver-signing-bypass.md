---
title: "CTF Reverse - 驱动签名绕过与证书滥用"
categories: ["reverse"]
topics:
  - "内核驱动签名校验链"
  - "SeLoadDriverPrivilege 与服务键"
  - "g_CiOptions 补丁与 HVCI"
  - "交叉签名退役与 Attestation"
  - "测试签名模式与安全启动"
  - "BYOVD 与驱动黑名单"
signals:
  - "sc start 返回 System error 577 has occurred（0x241 ERROR_INVALID_IMAGE_HASH）"
  - "System 日志 7045 出现 ImagePath 指向 .sys 的新服务"
  - "CodeIntegrity/Operational 出现 3004 或 3033 事件"
  - "bcdedit /enum {current} 显示 testsigning Yes"
  - "Get-CimInstance Win32_DeviceGuard 的 SecurityServicesRunning 含 2"
  - "Confirm-SecureBootUEFI 返回 True 而驱动为自签证书"
  - "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config 下 VulnerableDriverBlocklistEnable 为 1"
  - "signtool verify /kp 失败但文件属性页显示已签名"
load_when: "需要加载驱动或内核组件时加载，用于判断签名策略、HVCI 与驱动黑名单条件下哪条路仍然可走"
---
# CTF Reverse - 驱动签名绕过与证书滥用

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）；ci.dll 与 CodeIntegrity 策略；签名基线为 SHA-256 + 微软 Dev Portal
> **最后更新**：2026-12-13
> **覆盖**：NtLoadDriver 校验链 / 服务键 / 交叉签名与 Attestation / testsigning / g_CiOptions 与 HVCI / BYOVD 与黑名单；不覆盖驱动漏洞挖掘本身
> **参考**：Microsoft 驱动签名与 CI 文档、Win32 CreateService、RFC 3161、KDU 仓库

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

驱动问题必须按“机器状态 → 镜像签名 → 策略 → 加载结果”四层判断，顺序错了会得到互相矛盾的结论（例如 `/pa` 通过但加载 577）。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `sc start <name>` 返回 `System error 577` | 0x241 ERROR_INVALID_IMAGE_HASH，镜像哈希不被 CI 接受 | 先 `signtool verify /kp /c x.cat x.sys`，再看是否 testsigning |
| `sc start` 返回 `System error 1275` | 0x4FB ERROR_DRIVER_BLOCKED，被策略或黑名单拦截 | 查 `VulnerableDriverBlocklistEnable` 与 WDAC 策略 |
| `sc start` 返回 `System error 1053` | 服务未在超时内响应，多为 `type= kernel` 写错 | `sc qc <name>` 看 `TYPE` 是否是 1（KERNEL_DRIVER） |
| 事件 7045（System）出现 ImagePath 指向 `.sys` | 有新内核服务被安装 | 结合 4697（Security）与 Sysmon EID 6 看是否被加载 |
| CodeIntegrity 3004 / 3033 | 镜像加载被 CI 拒绝，含文件名与原因 | 读事件 XML 的 `File name`/`Process` 字段，区分“签名无效”与“策略阻止” |
| `bcdedit /enum {current}` 含 `testsigning Yes` | 机器处于测试签名模式 | 此时自签驱动可加载，不能作为“签名绕过成功”的证据 |
| `Win32_DeviceGuard.SecurityServicesRunning` 含 2 | HVCI（内存完整性）在运行，CI 位于 VTL1 | 所有“patch ci.dll 变量”的路线在此失效 |
| `Confirm-SecureBootUEFI` 返回 True | 安全启动开启，交叉签名与旧驱动基本无路 | 转向 testsigning（需关安全启动）或已签名的合法驱动 |
| `VulnerableDriverBlocklistEnable` 为 1 或缺失（默认启用） | 微软驱动黑名单生效 | 查 `SiPolicy.p7b` 与 `CiPolicies\Active` 下的策略文件 |
| `.sys` 有签名但证书 Subject 是个人/未知 CA | 自签或测试证书，非微软/WHQL 链 | `sigcheck -a` 看 `Verified` 与 `Signing date`，判断是否只在 testsigning 下有效 |

四层里最容易误判的是“签名有效”与“允许加载”：嵌入签名有效只说明文件没被改过，是否允许加载还取决于证书链能否到微软信任根、是否在目录签名里、是否命中黑名单、以及 HVCI 的策略。

## 核心知识点

### 1. 加载校验链：从 NtLoadDriver 到 ci.dll

用户态调用 `NtLoadDriver` 时，内核第一步不是读文件而是查权限：`SeSinglePrivilegeCheck(SeLoadDriverPrivilege, PreviousMode)`。该特权 LUID 为 10（`SE_LOAD_DRIVER_PRIVILEGE`），默认只授予 Administrators；UAC 未提权的中完整性进程即使属于管理员组也不持有它，于是直接返回 `STATUS_PRIVILEGE_NOT_HELD`（0xC0000061）。

权限通过后进入 `IopLoadDriver`：从 `HKLM\SYSTEM\CurrentControlSet\Services\<名>` 读取 `ImagePath`、`Type`、`Start`、`ErrorControl`，其中 `Type=1`（SERVICE_KERNEL_DRIVER）才是内核驱动，`Start=3` 为按需启动、`0` 为 boot 启动。随后 `MmLoadSystemImage` 创建镜像节，`MiCreateImageFileMap` 解析 PE，CI（ci.dll）在这一步回调 `CiValidateImageHeader`，对镜像做哈希、查嵌入签名、必要时回退到 catalog，并叠加策略（WDAC、黑名单、HVCI 的 VTL1 校验）。只有全部通过，`DriverEntry` 才会被调用。

`ImagePath` 的写法有硬约束：值应为 `\??\C:\path\x.sys`（`\??\` 是对象管理器前缀）或 `system32\drivers\x.sys` 这类相对 `%SystemRoot%` 的路径。写成 `C:\path\x.sys` 会得到 `0xC0000034`（STATUS_OBJECT_NAME_NOT_FOUND），因为内核按对象路径解析而不是 Win32 路径。

检测侧：`PsSetLoadImageNotifyRoutine` 注册的回调（EDR 常用）在镜像映射时就会触发，此时文件还没执行；Sysmon EID 6（DriverLoad）记录 `ImageLoaded`、`Hashes`、`Signed`、`Signature`、`SignatureStatus`。也就是说“加载被拒”与“加载成功但初始化失败”在遥测里是两回事，前者只有 CI 事件，后者才会出现 7045 + EID 6 的组合。

### 2. 签名策略的三代：交叉签名、WHQL、Attestation

**交叉签名时代（Win7 及 Win10 早期）**：驱动用厂商证书签名后，再用微软交叉证书（来自 Microsoft Code Verification Root）补一条链，使内核信任根可达。Stuxnet 使用的被盗 Realtek/JMicron 证书就属于这一代产物，2010 年之后微软逐步收紧。

**WHQL 时代**：驱动通过 HLK 测试后由微软签名，带 `WHQL` 标识。WHQL 只对 downlevel（Win7/8.1）仍是必需路径；对 Win10 及以后，微软引入 Attestation。

**Attestation 时代（Win10 1507 起）**：开发者把驱动提交到 Partner Center，微软用 EV 证书对 `.cab`/`.sys` 做 Attestation 签名并生成 `.cat`，不要求 HLK 通过。因此现代样本里常见“`.sys` 无嵌入签名 + 微软签名的 `.cat`”组合，`signtool verify /kp /c x.cat x.sys` 才是正确校验方式。

关键时间窗：Windows 10 1607（2016）起，开启 Secure Boot 的机器**不再加载**未由 Dev Portal 签名的新内核驱动，交叉签名由此失效；Windows 11 要求 Secure Boot 能力，等于彻底关闭这条路。反过来，在 Secure Boot 关闭的 Win10 上，2015 年前签发的旧驱动仍可能加载，这是老样本还能在实验环境跑起来的原因，也是“为什么我的驱动在宿主机能加载、在目标机 577”的答案。

### 3. 测试签名模式与安全启动的边界

`bcdedit /set testsigning on` 打开测试签名模式，重启后桌面右下角出现 `Test Mode` 水印，`bcdedit /enum {current}` 显示 `testsigning Yes`。在该模式下，CI 接受由“本机信任库中的证书”签名的驱动：把自签根证书装进 `Cert:\LocalMachine\Root` 与 `Cert:\LocalMachine\TrustedPublisher`，用该证书 `signtool sign /fd sha256` 后即可加载。

边界有三条：第一，Secure Boot 开启时多数平台不会进入 testsigning（固件与 bootmgr 的策略冲突），要么先关 Secure Boot，要么放弃该路线；第二，testsigning 是机器级开关，改动会写进 BCD 并留下启动配置痕迹，取证时 `bcdedit /enum all` 一眼可见；第三，它不改变“签名者不受信”的本质——只是把信任根换成了本机安装的证书，任何读取证书链的检测仍能看到自签根。

对 CTF 的意义：题目环境若允许重启并改 BCD，testsigning 是成本最低的“加载任意驱动”路径；若不允许，就必须在“已签名且未被拉黑的既有驱动”里找可用原语（见第 5 节）。

### 4. g_CiOptions 补丁与 HVCI 的分水岭

历史上禁用 DSE 的经典原语是改 `ci.dll` 的全局变量：Win7 是 `g_CiEnabled`（1 字节布尔），Win8 之后是 `g_CiOptions` 位域，把它写成 0 即关闭强制签名。写入方式依赖一个能提供任意内核写的已签名驱动（BYOVD），因为用户态没有合法接口。

这条原语的时间窗很清楚：Win8–Win10 早期在未开 HVCI 的机器上可用；Win10 引入 PatchGuard 后仍需绕过其校验周期（默认 5–10 分钟量级，且随机化）；Win10 1803+ 的 HVCI 机器上 `ci.dll` 运行在 VTL1（Secure Kernel），其数据不映射到 VTL0，`g_CiOptions` 从普通内核态不可达，写入会直接触发缺页或写保护异常。

| 版本 | 被改对象 | 写入可行性 | 结果 |
| --- | --- | --- | --- |
| Win7 SP1 | `g_CiEnabled`（1 字节布尔） | 任意内核写 | 即时生效，无 PatchGuard 覆盖 |
| Win8–Win10 1607 | `g_CiOptions`（位域） | 需先绕 PatchGuard | 生效窗口有限，常以 0x109 蓝屏收场 |
| Win10 1803+（HVCI 开） | VTL1 中的 CI 状态 | VTL0 不可达 | 无效，写入触发异常 |
| Win11 22H2+ 新装 | HVCI 默认启用 | 同上 | 基本不可行，只能改环境 |

因此“patch CI 变量”在 2026 年的价值主要是历史样本分析：看到 `ci.dll` 被改的痕迹要能解释它属于哪一代，而不是把它当作可复用的现成手法。

验证是否可用：先看 `Win32_DeviceGuard` 的 `SecurityServicesRunning` 是否含 2，再看 `msinfo32` 的“基于虚拟化的安全性”是否为“正在运行”。HVCI 开启时不要尝试 patch，转向“找已签名的合法驱动”或“关掉 HVCI 后重启”这类环境级操作；后者在 CTF 沙箱外通常不被允许，且会改变整机安全状态。

检测侧：`ci.dll` 的代码页与数据页都在 PatchGuard 的监控列表内（尤其 Win10 1903 之后），patch 后常见 `CRITICAL_STRUCTURE_CORRUPTION`（0x109）蓝屏；事件侧会先出现 CodeIntegrity 3004/3033 的“策略变更”类记录，再出现内核崩溃转储。

### 5. BYOVD：签名驱动的滥用与封堵

BYOVD（Bring Your Own Vulnerable Driver）不伪造签名，而是加载一个**签名合法但存在漏洞**的驱动，借它的 IOCTL 完成内核读写，再去做关 CI、摘 EDR 回调等操作。它绕过的不是签名校验，而是“签名 = 安全”的假设。

常见家族与状态（CVE 编号与受影响版本以厂商公告为准）：

| 驱动 | 来源组件 | 滥用原语 | 当前状态 |
| --- | --- | --- | --- |
| `dbutil_2_3.sys` | Dell BIOS 更新工具 | 任意物理内存读写 | CVE-2021-21551，2021-05 修复，已入黑名单 |
| `RTCore64.sys` | MSI Afterburner | 任意内核读写 | CVE-2019-16098，旧版本被大量用于 BYOVD |
| `gdrv.sys` | Gigabyte 工具 | 物理内存映射 | 已入微软驱动黑名单 |
| `WinRing0.sys` | OpenLibSys | I/O 端口与 MSR 访问 | 多款硬件工具捆绑，已入黑名单 |
| `iqvw64e.sys` | Intel 网络诊断 | 任意内核读写 | 旧版本被滥用，新版已修复 |

封堵有三层：微软“推荐驱动阻止规则”随 Windows 更新下发，落盘为 `C:\Windows\System32\CodeIntegrity\SiPolicy.p7b`；HVCI 机器默认启用 `VulnerableDriverBlocklistEnable`；Defender 对已知家族有 `VulnerableDriver:Win32/*` 命名。加载被拦时通常不是 577 而是 1275（ERROR_DRIVER_BLOCKED），并伴随 CodeIntegrity 3033。

### 6. 服务键、ImagePath 与错误码对照

最小服务键：`Type=1`、`Start=3`、`ErrorControl=1`、`ImagePath=\??\C:\path\x.sys`。`sc create` 的等价命令是 `sc create name type= kernel start= demand binPath= \??\C:\path\x.sys`，注意 `type=` 后面必须有空格，PowerShell 里 `type=` 不会被当成参数名而是普通字符串。

| 返回值 | 符号 | 常见原因 |
| --- | --- | --- |
| 577（0x241） | ERROR_INVALID_IMAGE_HASH | 未签名、签名无效、哈希不匹配 |
| 1275（0x4FB） | ERROR_DRIVER_BLOCKED | 命中黑名单或 WDAC 策略 |
| 0xC0000428 | STATUS_INVALID_IMAGE_HASH | 内核态 CI 拒绝（`sc` 可能显示为 577） |
| 0xC0000221 | STATUS_IMAGE_CHECKSUM_MISMATCH | 改过镜像未重算 CheckSum |
| 0xC0000034 | STATUS_OBJECT_NAME_NOT_FOUND | ImagePath 缺 `\??\` 或路径错误 |
| 1053 | ERROR_SERVICE_REQUEST_TIMEOUT | 建成了用户态服务，`DriverEntry` 不会被调用 |

`Start` 的取值直接决定可观测性：`0`（boot）在 `Kernel-Boot` 早期加载，只能从 `C:\Windows\System32\drivers` 等固定位置读；`1`（system）在会话管理器之前；`3`（demand）才由 `sc start` 触发并留下 7045。取证时若只查 7045，会漏掉 `Start=0/1` 的驱动，需同时看 `HKLM\SYSTEM\CurrentControlSet\Services` 全量与 Sysmon EID 6。

## 攻击链与解题流程

### Step 1 环境取证

**目的**：先判定机器处于哪一代签名策略下，避免把“环境允许”误当成“绕过成功”。

**命令**：

```powershell
.\kernel_sign_triage.ps1 | Format-List
bcdedit /enum "{current}" | Select-String -Pattern "testsigning|nointegritychecks|hypervisorlaunchtype"
Confirm-SecureBootUEFI
```

**失败分支**：`Confirm-SecureBootUEFI` 报 `Cmdlet not supported on this platform` 说明是 Legacy BIOS 或虚拟机未启用 UEFI，此时按“Secure Boot 关闭”处理但要记录依据；`bcdedit` 报拒绝访问需管理员权限，用 `whoami /priv | findstr SeLoadDriverPrivilege` 确认特权是否在令牌里。

### Step 2 选择路线

**目的**：在“自签 + testsigning”“已签名合法驱动”“目录签名覆盖”三条路里选一条，并明确各自的失败码。

**命令**：

```powershell
# 路线 A：自签 + testsigning（需重启，且通常需关闭 Secure Boot）
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Lab Test" `
  -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable
Export-Certificate -Cert $c -FilePath .\lab.cer
Import-Certificate -FilePath .\lab.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
signtool sign /fd SHA256 /s My /n "Lab Test" .\lab.sys
# 路线 B：判断既有驱动是否已被目录签名覆盖（cat 来自驱动包，不能全库通配）
signtool verify /kp /c C:\pkg\mydriver.cat .\lab.sys
# 路线 C：检查目标机上是否有可用的第三方签名驱动
sigcheck -a -e -s C:\Windows\System32\drivers | Select-String "Verified"
```

**失败分支**：路线 A 的 `New-SelfSignedCertificate` 在 PowerShell 5.1 上不存在（需 4.0+ 或改用 `makecert`）；签名成功但加载报 `577` 时，先确认证书同时进了 `Root` 与 `TrustedPublisher`，再确认 `testsigning` 已生效（`bcdedit /enum {current}`）；路线 B 若 `signtool` 报 `0x800B0100`，说明该文件不在任何 cat 成员表中，只能走嵌入签名；路线 C 的 `sigcheck -s` 很慢，改为只查 `Get-ChildItem C:\Windows\System32\drivers\*.sys` 中体积异常或年份老的项。

### Step 3 建服务键并加载

**目的**：用最小注册表改动触发一次内核加载，同时保留可回滚的服务键。

**命令**：

```powershell
sc.exe create labdrv type= kernel start= demand binPath= "\??\C:\lab\lab.sys" error= normal
sc.exe qc labdrv
sc.exe start labdrv
sc.exe query labdrv
```

**失败分支**：`sc start` 报 `[SC] StartService 失败 577`，立刻转 Step 4 逐层排查；报 `1058` 说明服务被禁用（`Start=4`），改回 `3`；报 `1072`（标记为删除）需重启或换服务名，`HKLM\SYSTEM\CurrentControlSet\Services` 下残留键必须先清。

### Step 4 处理加载失败

**目的**：把 577/1275/0xC0000428 三类失败分别定位到签名、策略、校验和。

**命令**：

```powershell
signtool verify /kp /v .\lab.sys                 # 嵌入签名 + 内核策略
signtool verify /kp /c lab.cat .\lab.sys         # 目录签名路径
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 20 |
  Where-Object Id -in 3004,3033 | Format-List TimeCreated,Id,Message
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config"
```

**失败分支**：`/kp` 通过但仍 577，说明问题在策略而非签名（黑名单/WDAC），查 `SiPolicy.p7b` 与 CI 事件；`0xC0000221` 说明镜像被改过且未重算校验和，用 `signtool sign` 重签或回退原始文件；若 CI 日志为空，可能事件通道未启用，用 `wevtutil sl Microsoft-Windows-CodeIntegrity/Operational /e:true` 打开后复现。

### Step 5 卸载与检测面回归

**目的**：确认加载/卸载的痕迹与防守方看到的一致，避免“跑通了但留下了整条链”。

**命令**：

```powershell
sc.exe stop labdrv
sc.exe delete labdrv
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object Id -eq 7045 | Select-Object TimeCreated,Message
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 50 |
  Where-Object Id -eq 6 | Format-List TimeCreated,Message
```

**失败分支**：`sc delete` 报 `1072` 说明服务标记删除但句柄未释放，重启后重试；7045 没记录但驱动确实加载过，检查是否用 `NtLoadDriver` 直接加载（不经过 SCM 的服务安装路径）或 `Start=0/1`，改用注册表与 EID 6 交叉验证。

## 常见变体与绕过

1. **testsigning + 自签**：改 BCD 后重启，自签驱动可加载。条件是能改启动配置并关闭 Secure Boot；差异是留下 `Test Mode` 水印与 BCD 痕迹。
2. **目录签名覆盖**：`.sys` 无嵌入签名，靠厂商 `.cat` 成员哈希通过 CI。条件是文件与 cat 成员逐字节一致；差异是改一个字节即 577，必须 `/kp` 验证。
3. **BYOVD**：加载签名合法但有漏洞的旧驱动，用其 IOCTL 完成内核读写。条件是目标机未拦截该驱动；差异是不触碰签名校验，但命中黑名单即 1275。
4. **交叉签名老驱动**：使用 2015 年前签发、带微软交叉证书的驱动。条件是 Secure Boot 关闭且系统未更新信任策略；差异是在 Win11 与 1607+ 的安全启动机器上必然失败。
5. **NtLoadDriver 直调**：自己写注册表键后直接调 `NtLoadDriver`，不经过 SCM。条件是有 `SeLoadDriverPrivilege`；差异是不产生 7045，但注册表写入与 EID 6 仍在。
6. **inbox 驱动复用**：利用系统自带驱动的合法加载路径与既有接口（如文件系统过滤器的配置面）。条件是不需要新驱动；差异是完全无签名动作，检测面转向配置与行为。
7. **pnputil 安装驱动包**：用 `.inf` 走 PnP 安装，让系统把 `.sys` 放进 DriverStore。条件是有管理员权限且 inf 结构合法；差异是留下 `setupapi.dev.log` 与驱动库记录。
8. **关闭 HVCI 后重试**：改注册表 `HypervisorEnforcedCodeIntegrity\Enabled=0` 并重启，恢复到 VTL0 可 patch 的状态。条件是能改启动配置；差异是整机安全姿态变化，且 `VirtualizationBasedSecurityStatus` 会归零。
9. **导出函数 hook**：在 `ci.dll` 的 `CiValidateImageHeader` 等导出上做 inline hook。条件是能写内核代码且无 PatchGuard/HVCI；差异是极不稳定，Win10 1903 后基本被 PatchGuard 覆盖。

## 工具与脚本模板

- **signtool 10.0.22621**：驱动必须 `verify /kp`；`/c` 指定 cat，`/v` 详细输出，`/pa` 只用于用户态文件。
- **Inf2Cat**：由 `.inf` 生成 `.cat`，`Inf2Cat /driver:C:\pkg /os:10_X64,10_ARM64`，是自建驱动包的必备步骤。
- **New-SelfSignedCertificate**：生成测试签名证书，`-Type CodeSigningCert`，再导入 Root/TrustedPublisher。
- **makecert**：老工具链里的等价物，`-r -pe -ss My -n "CN=Lab"`，新版 WDK 已不推荐。
- **bcdedit**：`/set testsigning on|off`、`/enum {current}`、`/set nointegritychecks on`（后者风险更高且常被忽略）。
- **sc.exe**：`create type= kernel start= demand binPath= "\??\..."`、`qc`、`start`、`stop`、`delete`，是加载驱动的最小工具。
- **driverquery**：`/v /fo csv` 列出已加载驱动与路径，用于确认某驱动是否真的在跑。
- **fltmc**：`fltmc filters` 列出文件系统微过滤驱动，`fltmc load/unload` 可操作 minifilter。
- **pnputil**：`/add-driver x.inf /install`、`/enum-drivers`，走 PnP 安装路径。
- **Sigcheck 2.9+**：`-a -e` 看单个驱动的签名与版本信息，`-s` 递归扫描驱动目录。
- **Get-CimInstance Win32_DeviceGuard**：命名空间 `root\Microsoft\Windows\DeviceGuard`，读 `SecurityServicesRunning` 与 `VirtualizationBasedSecurityStatus`。
- **Sysmon 15.x**：EID 6（DriverLoad）带 `Signed`、`Signature`、`SignatureStatus`，是驱动加载最直接的终端遥测。
- **KDU（研究用）**：演示 BYOVD 加载与 `g_CiOptions` 写入的可行性，仅在隔离实验环境使用。

```powershell
# kernel_sign_triage.ps1 —— 本机驱动签名环境取证
# 输入: 无; 输出: Secure Boot / HVCI / testsigning / 黑名单 / 驱动签名抽样
$ErrorActionPreference = 'Continue'
$out = [ordered]@{}

# 1. 安全启动状态
try { $out.SecureBoot = (Confirm-SecureBootUEFI) } catch { $out.SecureBoot = "Unknown($($_.Exception.Message))" }

# 2. HVCI 与 VBS 状态: SecurityServicesRunning 含 2 表示 HVCI
try {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $out.VbsStatus = $dg.VirtualizationBasedSecurityStatus
    $out.SecurityServices = ($dg.SecurityServicesRunning -join ',')
} catch { $out.VbsStatus = "Unavailable" }

# 3. testsigning 与 nointegritychecks
$bcd = (bcdedit /enum "{current}") -join "`n"
$out.TestSigning = [bool]($bcd -match 'testsigning\s+Yes')
$out.NoIntegrityChecks = [bool]($bcd -match 'nointegritychecks\s+Yes')

# 4. 驱动黑名单开关(缺失视为默认启用)
$ci = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -ErrorAction SilentlyContinue
$out.DriverBlocklist = if ($null -eq $ci.VulnerableDriverBlocklistEnable) { "default(1)" } else { $ci.VulnerableDriverBlocklistEnable }

# 5. 抽样 12 个非微软签名的驱动
$out.Drivers = Get-ChildItem "$env:SystemRoot\System32\drivers\*.sys" |
    Select-Object -First 400 |
    ForEach-Object { Get-AuthenticodeSignature $_.FullName } |
    Where-Object { $_.SignerCertificate.Subject -notmatch 'Microsoft' } |
    Select-Object -First 12 |
    ForEach-Object { "{0} | {1} | {2}" -f $_.Status, $_.SignerCertificate.Subject, (Split-Path $_.Path -Leaf) }

[pscustomobject]$out | Format-List
```

脚本 I/O：无参数，直接输出本机状态；`Sec`/`Vbs` 字段用于 Step 1 的路线选择，`Drivers` 字段给出“非微软签名但状态 Valid”的候选，可作为 BYOVD 调研的起点。抽样只取前 400 个文件以避免长时间扫描，需要全量时把 `-First 400` 去掉并接受几分钟耗时。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| `sc create` 漏写 `type= kernel` | 建成了用户态服务，`sc start` 报 1053 | `sc qc <name>` 看 `TYPE` 是否为 1（KERNEL_DRIVER） |
| `ImagePath` 没用 `\??\` 前缀 | 加载报 0xC0000034，文件明明存在 | `sc qc` 看 `BINARY_PATH_NAME`，改为 `\??\C:\...` 后重试 |
| 认为管理员权限等于特权在手 | `NtLoadDriver` 返回 0xC0000061 | `whoami /priv` 看是否列出 `SeLoadDriverPrivilege`，未提权时不存在 |
| testsigning 打开但 Secure Boot 未关 | 重启后仍 577，且无水印 | `Confirm-SecureBootUEFI` 与 `bcdedit /enum {current}` 同时看 |
| 改过 `.sys` 未重签 | 577 或 0xC0000221 | `signtool verify /kp /v`；`pefile.verify_checksum()` 看校验和 |
| HVCI 开启时 patch `g_CiOptions` | 缺页/写保护异常或立即蓝屏 | `Win32_DeviceGuard.SecurityServicesRunning` 是否含 2 |
| 只删 `.sys` 不删服务键 | 再次创建同名服务报 1073/1072 | `reg query HKLM\SYSTEM\CurrentControlSet\Services\<name>` |
| 用 `/pa` 验证驱动签名 | 得出“可加载”的错误结论 | 必须 `signtool verify /kp /c x.cat x.sys`，与 577 现象对照 |

## 进阶方向

1. **CI 与 HVCI 内部机制**：VTL1 中 Secure Kernel 如何校验镜像、`CiValidateImageHeader` 的调用点与返回码，读 Windows Internals 第 7 版安全章节与微软 VBS 文档。
2. **WDAC 策略与黑名单**：`SiPolicy.p7b` 的二进制结构、策略签名与更新通道，读微软应用控制文档的 WDAC 与驱动阻止规则章节。
3. **BYOVD 生态演化**：黑名单如何随 Windows 更新下发、哪些驱动仍可加载，跟踪微软推荐驱动阻止规则页面的版本差异。
4. **驱动漏洞挖掘**：IOCTL 接口枚举、`METHOD_NEITHER` 的指针校验缺陷、池溢出模式，读 HackSys Extreme Vulnerable Driver 一类教学驱动与相关会议论文。

## 参考来源

- [Driver signing 概览](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing) （访问于 2026-12-13）
- [Kernel-mode code signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) （访问于 2026-12-13）
- [Attestation signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation) （访问于 2026-12-13）
- [Microsoft 推荐驱动阻止规则](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules) （访问于 2026-12-13）
- [启用 HVCI（内存完整性）](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity) （访问于 2026-12-13）
- [Catalog 文件与驱动包签名](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files) （访问于 2026-12-13）
- [CreateServiceA 函数](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicea) （访问于 2026-12-13）
- [Sysmon 官方文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [KDU（Kernel Driver Utility）仓库](https://github.com/hfiref0x/KDU) （访问于 2026-12-13）
