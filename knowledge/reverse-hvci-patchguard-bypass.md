---
title: "CTF Reverse - HVCI 与 PatchGuard 绕过面"
categories: ["reverse"]
topics:
  - "HVCI 的 W^X 与 CI 策略强制"
  - "PatchGuard 检查项与 0x109 参数"
  - "已公开绕过路线的现状"
  - "数据面替代与内核缓解"
  - "HVCI/VBS 状态取证"
signals:
  - "Win32_DeviceGuard 的 SecurityServicesRunning 含 2"
  - "msinfo32 显示基于虚拟化的安全性正在运行"
  - "CodeIntegrity 事件 3033 拒绝驱动加载"
  - "蓝屏 0x109 且 Param1 指向结构类型"
  - "蓝屏 0x139 且落在内核数据结构写入"
  - "hypervisorlaunchtype 为 Auto"
  - "chkimg 报内核代码页 mismatch"
  - "驱动服务存在但镜像加载失败"
load_when: "需要判断目标机器的 HVCI/VBS 档位、评估 PatchGuard 对某条内核路线的可行性、或分析 0x109 蓝屏 dump 时加载本文"
---

# CTF Reverse - HVCI 与 PatchGuard 绕过面

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) / 24H2 (26100)，x64 与 ARM64 均适用
> **最后更新**：2026-12-14
> **覆盖**：HVCI 的代码完整性强制、PatchGuard 的检查面与触发取证、公开绕过路线的现状、数据面对抗与检测；不覆盖驱动签名策略细节与 BYOVD 驱动选型
> **参考**：Microsoft Learn「HVCI enablement」、Microsoft Learn「Virtualization-based security」、Microsoft Learn Bug Check 0x109、Microsoft 设备防护文档
> **边界**：与 `knowledge/misc-windows-driver-signing.md` 分工是本文只讲「HVCI 如何强制 CI 策略」、不展开证书链与签名工具链；与 `knowledge/pwn-windows-byovd.md` 分工是本文不重复易受攻击驱动清单与 BYOVD 载荷构造，只讨论它们与 HVCI/PG 的相互作用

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

1. **`Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard` 返回 `VirtualizationBasedSecurityStatus=2`（Running）且 `SecurityServicesRunning` 含 `2`** → 意味着 HVCI 正在强制，内核代码页不可写、未签名驱动加载会被拦 → 下一步别再试 inline hook，直接看数据面。
2. **`SecurityServicesRunning` 含 `1`** → 这是 Credential Guard，不是 HVCI → 两者常同开但语义不同，只看到 1 就断言「HVCI 开着」是最常见的误判。
3. **`msinfo32` 的「基于虚拟化的安全性」显示「正在运行」，且「已配置的服务」里包含「内存完整性」** → 与上一条互相印证，说明 hypervisor 已接管页表保护 → 下一步 `bcdedit /enum {current}` 确认 `hypervisorlaunchtype` 是否为 `Auto`。
4. **注册表 `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` 为 `1`** → 策略层已开 → 注意这个值可以被改成 0，但需要**重启**才生效，且在启用了「内存完整性」的机器上会被安全中心回滚。
5. **事件日志 `Microsoft-Windows-CodeIntegrity/Operational` 出现 3033（驱动未通过签名校验被拒绝加载）** → 说明 CI 策略在拦驱动，且是**加载期**拦截而非运行期 → 下一步看事件的 `File name` 与 `Signer` 字段，确认是未签名还是证书链不受信。
6. **蓝屏 `0x109 CRITICAL_STRUCTURE_CORRUPTION`** → PatchGuard 抓到结构被改 → 下一步 `!analyze -v` 取 `Param1`（损坏区域类型）与 `Param2`（地址），别只看 bugcheck 名字。
7. **蓝屏 `0x139 KERNEL_SECURITY_CHECK_FAILURE`** → 内核数据被写坏（常见于 KDP 只读保护 / 池头破坏）→ 与 PG 区分开：`0x139` 是「写坏了」，`0x109` 是「被校验到」。
8. **`driverquery /v` 里某驱动 `State=Stopped` 但服务仍在、事件里没有 7031** → 驱动镜像加载失败但服务注册残留 → 下一步查 `CodeIntegrity` 3033 与 `sigcheck -e` 的签名结果。
9. **`!chkimg -d nt` 报告内核代码页 mismatch，且地址落在 SSDT/回调附近** → 代码页被改过，或 PDB 与镜像不匹配 → 下一步先排除符号问题，再确认 mismatch 是否集中在同一页。
10. **机器上没有任何 ETW-TI 消费者，但 `Microsoft-Windows-Threat-Intelligence` 通道处于启用状态** → 检测面只做「记录」不做「拦截」→ 说明数据面操作（改 `_EPROCESS`、摘回调）在当前机器上仍然可行。

## 核心知识点

### HVCI 的强制模型：W^X 与 CI 策略

HVCI（Hypervisor-enforced Code Integrity）把「内核代码页只读」这件事从内核自己手里拿走，交给 hypervisor 通过二级地址转换（SLAT/EPT）强制。它带来的三条硬约束：

- **代码页不可写**：任何 `mov [code], x` 都会触发写保护 fault，`CR0.WP` 清不清都一样，因为 EPT 层面就是只读。
- **可执行页必须通过 CI 校验**：内核里动态分配的「可执行」页（例如把 shellcode 放进池里再跳过去）会被拦，因为 hypervisor 只允许「经过 CI 策略验证的镜像页」可执行。
- **驱动加载受策略约束**：未签名、测试签名、证书链不受信的驱动在加载期被拦，返回 `STATUS_INVALID_IMAGE_HASH`。

HVCI 与 VBS 的关系要分清：VBS 是「用 hypervisor 划出一个安全区」的总称，HVCI 是其中「代码完整性」这个服务。`Win32_DeviceGuard` 把两者分开报：`VirtualizationBasedSecurityStatus` 说 VBS 起没起，`SecurityServicesRunning` 说哪几个服务在跑。

一个容易忽略的点：HVCI **只管代码页**，不管数据页。`_EPROCESS`、回调数组、令牌、驱动对象这些都在可写内存里，所以「HVCI 开启 = 内核攻击不可行」是错的，正确的说法是「代码面攻击不可行」。

### PatchGuard 的检查节奏与 0x109 参数

PatchGuard 的触发统一走 `KeBugCheckEx(0x109, ...)`，四个参数里前两个最关键：`Param1` 是损坏区域类型（函数序言、处理器控制寄存器、IDT、GDT、MSR、模块链表、回调数组、服务表等，取值表以微软文档为准），`Param2` 是被检查的地址。

工程上必须记住三件事：

- **周期随机**：检查间隔是分钟级的随机值，改完当场不蓝屏完全正常，等到蓝屏时已经过去很久，因果关系容易被误判。
- **覆盖面固定**：PG 只检查它自己那张清单，清单外的结构（例如驱动对象的 `MajorFunction`、`_EPROCESS` 的多数字段）不在监控范围。
- **检查例程自身受保护**：试图 hook 检查例程或在其中做手脚，通常只会让蓝屏提前到来。

因此「绕过 PG」在实践中很少是「让 PG 失效」，而是「不碰 PG 会看的结构」。这条思路把问题从「对抗检测」变成了「选择攻击面」。

### 已公开绕过路线的现状（多数已修）

历史上公开过的路线可以归成四类，现状差异很大：

- **改 `g_CiOptions` 关掉 DSE**：在没有 HVCI 的机器上，这仍然是「加载未签名驱动」的快捷方式（`ci.dll` 的 `.data` 不在 PG 的代码校验范围）；一旦 HVCI 开启，即使改了也加载不了未签名驱动，因为 hypervisor 在更下层就拦了。
- **测试签名模式 + 自签根**：`bcdedit /set testsigning on` 需要关闭 Secure Boot 或输入密钥，企业机上通常不可行；HVCI 开启时测试签名驱动同样被拒。
- **借已签名驱动做任意写（BYOVD）**：驱动本身能加载，但它的「任意写」只能写数据页，写代码页会被 EPT 拦；所以 BYOVD 在 HVCI 时代仍然是「数据面原语」，不是「代码面原语」。
- **hook 系统调用入口（`KiSystemCall64` 一类）**：需要改代码页，HVCI 开启时直接失败；HVCI 关闭时可行，但会被 `!chkimg` 与 PG 的 `.text` 校验发现。

「多数已修」的真实含义是：这些路线在**默认配置**的现代消费设备上基本走不通，但在关闭 HVCI、关闭 Secure Boot、或使用旧构建的实验环境里仍然可复现。写报告时把「实验环境可行」写成「目标可用」是这个方向最常见的夸大。

判断自己处在哪种环境，有个简单的方法：拿一条已知会改代码页的最小操作去试。如果它在写的那一刻就失败（`0xC0000005` 或驱动返回 `STATUS_ACCESS_VIOLATION`），是 HVCI 在拦；如果写成功但过一段时间蓝屏，是 PG 在拦；如果写成功且永不蓝屏，说明这台机器两层都没生效——这三种结果对应的后续策略完全不同，值得先花五分钟做这个分类实验。

### 不触发 PG 的数据面对抗

数据面之所以是主战场，是因为它同时满足「PG 不查」与「HVCI 不管」两个条件。常见落点：

- **令牌与身份字段**：`_EPROCESS.Token`、`_EPROCESS.Protection`、`_EPROCESS.ParentPid` 这类字段都在可写内存里，改完不需要执行任何新代码。
- **回调数组**：`ObRegisterCallbacks` 注册的链表是数据；摘除它不会触发 PG，但会与 EDR 的交叉视图（`System Informer` 的回调页、`!object` 输出）产生矛盾，属于「能被发现」而非「会被 PG 抓」。
- **驱动对象的 `MajorFunction`**：同样是数据，改它等于给 IRP 加一层转发，PG 不看。
- **对象类型与句柄**：`_OBJECT_TYPE` 上的回调、句柄表的访问掩码，都是数据面。

数据面的代价是**可发现性强**：所有 EDR 都会做交叉视图，把「内核里的表」与「用户态枚举结果」对一遍。因此数据面操作要么极快（改完立刻还原），要么就得同时处理检测侧的比对逻辑。

还有一个经常被忽略的维度是**时序**。数据面改动不会立刻产生告警，但会让系统的行为出现「时间上的不一致」：例如回调被摘除后，某个进程的句柄创建不再产生事件，而它之前一直有；或者令牌被改后，进程的访问令牌在两次采样之间「跳变」。成熟的检测方案会对比同一实体在时间轴上的前后状态，单点快照看不出来的东西，时间序列能看出来。CTF 里如果给了多份不同时刻的镜像或日志，优先做时间差分而不是静态比对。

### 检测与取证：如何判断一台机器处于哪一档

判断顺序固定为四步，任一步结论不同，后续路线就不同：

1. **VBS 起没起**：`Win32_DeviceGuard.VirtualizationBasedSecurityStatus`，0 关闭 / 1 已启用未运行 / 2 运行中。
2. **HVCI 在不在**：`SecurityServicesRunning` 是否含 2；注册表 `HypervisorEnforcedCodeIntegrity\Enabled`；`msinfo32` 的「内存完整性」。
3. **CI 策略有多严**：`CodeIntegrity/Operational` 的 3033 事件、WDAC 策略（`CiTool --list-policies`）、驱动阻止列表是否启用。
4. **PG 有没有抓到过东西**：`C:\Windows\Minidump` 里的 `0x109`/`0x139`，以及 `Microsoft-Windows-Kernel-Boot` 的异常事件。

这四步的信息都来自系统自带的只读接口，不需要任何驱动，因此也适用于「只有一份内存镜像或一份 dump」的 CTF 场景——在镜像里查注册表 hive 与事件日志文件即可。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：HVCI 自 Windows 10 起可选；Windows 11 22H2 起对新装设备默认开启；Secure Boot 与 TPM 2.0 是默认开启的前提。

**当前状态分层**：

- **已失效**：在默认配置的 22H2+ 消费设备上改内核代码页（inline hook、SSDT 表项、IDT 门）。HVCI 与 PG 双重拦截。
- **已失效**：`testsigning` + 自签根加载驱动。HVCI 开启时测试签名不被接受，且 Secure Boot 会阻止关闭。
- **条件可用**：改 `g_CiOptions` 关 DSE，仅在 HVCI 关闭且未启用 WDAC 的机器上成立。
- **条件可用**：BYOVD 提供的任意写原语，只能写数据页，且需要目标驱动不在阻止列表内。
- **可用**：数据面改写（`_EPROCESS` 字段、回调数组、驱动对象），代价是可发现性。
- **仅检测面残留**：`HypervisorEnforcedCodeIntegrity\Enabled=0` 的注册表写入本身，会被安全中心记录并回滚。

**失效原因**：代码面死于 EPT 只读；驱动面死于 CI 策略与 Secure Boot；表面死于 PG 的周期性校验。

**近 24 个月（2024–2026）变化**：22H2 之后 HVCI 在 OEM 新装设备上从「可关」变成「默认开」，使大量老式 rootkit 在默认环境下第一跳就失败；2024–2025 年驱动阻止列表持续扩充，BYOVD 的可用驱动越来越少，攻击面明显向「已签名安装器滥用（BYOI）」与「纯用户态」迁移；同期 24H2 上 KDP（Kernel Data Protection）对部分内核结构的只读化范围扩大，使「改 `_EPROCESS`」这条最稳的数据面路线也开始出现需要按字段筛选的情况。

## 攻击链与解题流程

### Step 1 判定 HVCI/VBS 档位

**目的**：先把机器的保护档位钉死，否则后面所有路线选择都是猜。

**命令**：

```powershell
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, SecurityServicesConfigured
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
bcdedit /enum "{current}" | Select-String "hypervisorlaunchtype|testsigning|nointegritychecks"
```

**失败分支**：如果 `Win32_DeviceGuard` 类不存在（极简镜像或 Server Core 的精简 WMI），改从注册表 `DeviceGuard\EnableVirtualizationBasedSecurity` 与 `msinfo32` 交叉判断；如果 `hypervisorlaunchtype` 是 `Off`，那么 VBS 一定没跑，直接跳到 Step 3 的「无 HVCI」分支。

### Step 2 判定 CI 策略与驱动加载面

**目的**：确认「未签名驱动能不能加载」这个前置条件，避免在一条已经死掉的路上做逆向。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 50 |
  Where-Object Id -in 3033,3077 | Select-Object TimeCreated, Id, Message
sigcheck -e -q C:\Windows\System32\drivers\*.sys | Select-String "Unsigned|Invalid"
```

**失败分支**：如果 `CodeIntegrity` 日志被清空（事件里出现 1102），不能据此认为「没有拦截」，要用 `CiTool --list-policies` 或 WDAC 的 `SiPolicy.p7b` 直接看策略；如果 `sigcheck` 因权限失败，改用 `Get-AuthenticodeSignature`。

### Step 3 枚举 PG 覆盖面与可用写原语

**目的**：把「PG 会查什么」和「我有什么」两条线对齐，找出交集。

**命令**：

```text
kd> !chkimg -d nt
kd> lm m nt
kd> !drvobj \Driver\Target 2
# 在 IDA 里确认目标驱动的 IOCTL 是否提供任意写
```

**失败分支**：如果目标驱动只提供「写固定结构」的能力，无法写任意地址，就退回到「用结构内的字段达成目的」（例如改回调数组里的某一项），而不是硬找任意写。

### Step 4 选择路线并最小化改动

**目的**：在「代码面已死」的前提下，选一条改动最小、可恢复的数据面路线。

**命令**：

```text
kd> dt nt!_EPROCESS <addr> Token Protection
kd> dq <callback_array_addr> L8
# 改之前先备份原值，改之后立刻恢复
```

**失败分支**：如果目标字段已被 KDP 只读化（写入触发 `0x139`），换字段；如果必须改代码页才能达成目的，说明该目标在 HVCI 下无解，应在报告里明确写「当前配置下不可行」而不是硬编一个不可复现的步骤。

### Step 5 验证与取证

**目的**：确认改动生效、没有触发 PG、且能解释检测面留下了什么。

**命令**：

```powershell
Get-ChildItem C:\Windows\Minidump | Sort-Object LastWriteTime -Descending | Select-Object -First 3
wevtutil qe System /q:"*[System[(EventID=1001)]]" /c:5 /rd:true /f:text
```

```text
kd> !analyze -v          # 对 dump，看 0x109 的 Param1/Param2
```

**失败分支**：如果没有 dump（机器没配 `CrashDumpEnabled`），改用事件日志 1001（BugCheck）里的参数；如果连事件都没有，说明改动根本没触发任何东西，回到 Step 3 重新确认写原语是否真的落到了目标地址。

## 常见变体与绕过

| 变体 | 适用条件 → 差异 → 代价/检测面 |
| --- | --- |
| 关闭 HVCI 后重启 | 有管理员且能重启 → 一次性解除全部代码面限制 → 代价是重启与安全中心告警 |
| `testsigning on` + 自签根 | Secure Boot 可关 → 能加载自签驱动 → HVCI 开启时直接无效 |
| 改 `g_CiOptions` 关 DSE | 无 HVCI、无 WDAC → 不需要重启 → 只对「加载未签名驱动」有效 |
| BYOVD 驱动提供任意写 | 目标驱动不在阻止列表 → 只能写数据页 → 检测看驱动加载链与签名者 |
| 已签名安装器滥用（BYOI） | 有合法安全软件 → 用受信进程停 EDR → 检测看安装器进程树 |
| 数据面改 `_EPROCESS` 字段 | 有任意写 → PG 不查 → 检测看 KDP 与交叉视图 |
| 摘回调数组 | 有任意写 → 不触发 PG → 检测看回调交叉比对 |
| 驱动对象 `MajorFunction` 转发 | 有任意写 → 数据面、不改代码 → 检测看分发器归属 |
| 内核池溢出拿执行流 | 目标驱动有内存破坏漏洞 → 不需要改代码页即可提权 → 检测看池完整性 |
| 借 hypervisor 层漏洞 | 需要能打 hypervisor 的 0day → 完全绕过 guest 内所有缓解 → 代价极高，非 CTF 常规面 |

选型原则只有一句：**先看 HVCI 档位，再看好不好恢复**。任何需要重启的方案在 CTF 里都等于「环境重置」，在红队场景里等于「留下重启记录」，优先级永远最低。

## 工具与脚本模板

- **`Get-CimInstance Win32_DeviceGuard`**：唯一能一次性给出 VBS 状态与已运行服务的只读接口，第一条命令就该是它。
- **`msinfo32`**：图形界面交叉验证「内存完整性」，适合给非技术评审看截图。
- **`bcdedit /enum {current}`**：看 `hypervisorlaunchtype`、`testsigning`、`nointegritychecks` 三个启动项。
- **事件查看器 / `Get-WinEvent`**：`CodeIntegrity/Operational` 的 3033/3077、`System` 的 1001（BugCheck）、`Kernel-Boot` 的异常。
- **System Informer**：内核回调页能看到 EDR 注册项，与 `!object` 输出交叉比对。
- **WinDbg Preview**：`!chkimg -d nt`、`!analyze -v`、`dt nt!_EPROCESS`、`!drvobj`，dump 分析主力。
- **Driver Verifier（`verifier /standard /driver X`）**：在测试机上主动触发驱动内存破坏，用于验证池溢出路线。
- **sigcheck（Sysinternals）**：`-e` 只列未签名/无效签名，适合批量扫 `drivers` 目录。
- **CiTool / WDAC 策略工具**：`CiTool --list-policies` 看当前生效的代码完整性策略。
- **Device Guard 就绪工具（dgreadiness）**：微软官方脚本，批量评估一台机器能否启用 HVCI/VBS。
- **Volatility 3**：内存镜像里查注册表 hive 与驱动列表，离线判断档位。
- **WPR / WPA**：采集 ETW-TI 与 `Kernel-Process` 事件，确认检测面覆盖范围。

**最小体检脚本（只读）**：

```powershell
# hvci-triage.ps1 —— 一次性输出 VBS/HVCI/CI 策略/未签名驱动四项状态
# 全部为只读查询，不修改任何配置
$dg = Get-CimInstance -ClassName Win32_DeviceGuard `
      -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue

$vbs = switch ($dg.VirtualizationBasedSecurityStatus) {
    0 { 'Off' } 1 { 'Enabled(not running)' } 2 { 'Running' } default { 'Unknown' }
}
$svc = @{ 1 = 'CredentialGuard'; 2 = 'HVCI'; 3 = 'SecureLaunch'; 4 = 'SMM Firmware' }

"VBS               : $vbs"
"ServicesRunning   : " + (($dg.SecurityServicesRunning | ForEach-Object { $svc[$_] }) -join ', ')
"ServicesConfigured: " + (($dg.SecurityServicesConfigured | ForEach-Object { $svc[$_] }) -join ', ')

$hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
$hvci = (Get-ItemProperty -Path $hvciKey -ErrorAction SilentlyContinue).Enabled
"HVCI reg Enabled  : $hvci"

$boot = bcdedit /enum '{current}' 2>$null | Select-String 'hypervisorlaunchtype|testsigning|nointegritychecks'
"Boot options      : " + (($boot -join '; ').Trim())

# 只统计未签名驱动；Get-AuthenticodeSignature 在只读场景下不会访问网络
$unsigned = Get-ChildItem 'C:\Windows\System32\drivers' -Filter *.sys -ErrorAction SilentlyContinue |
    ForEach-Object {
        $s = Get-AuthenticodeSignature -FilePath $_.FullName -ErrorAction SilentlyContinue
        if ($s.Status -ne 'Valid') { "{0,-40} {1}" -f $_.Name, $s.Status }
    }
"Non-valid drivers : " + (@($unsigned).Count)
$unsigned | Select-Object -First 20
```

脚本只做查询。`Non-valid drivers` 不为 0 不代表机器可被攻破——很多驱动是 `NotSigned` 但在 HVCI 下依然不会被加载，真正要看的是 `CodeIntegrity` 3033 与阻止列表的交叉结果。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 看到 `SecurityServicesRunning` 含 1 就认为 HVCI 开着 | 1 是 Credential Guard | 找 2；或看 `msinfo32` 的「内存完整性」 |
| 改了 HVCI 注册表但没生效 | 需要重启，且可能被安全中心回滚 | 重启后复查该键，看 `DeviceGuard` 事件 |
| `testsigning on` 后仍加载失败 | HVCI 不接受测试签名 | 看 3033 事件的 `Signer` 字段 |
| 改代码页后当场正常、几十分钟后蓝屏 | PG 周期随机 | 等足够时间或看 `Minidump` 的 `0x109` |
| 把 `0x139` 当成 PG 触发 | `0x139` 是数据写坏 | 看 bugcheck 码与 `Param1`，不要混用 |
| BYOVD 写代码页失败 | EPT 只读，不关 CR0.WP 的事 | 写数据页对照，确认只有代码页失败 |
| 摘了回调但 EDR 仍在拦 | 摘的是副本或已被重注册 | 交叉视图比对回调数组与 `!object` |
| 内存镜像里注册表值是旧值 | hive 未落盘就被抓取 | 用 `windows.registry.hivelist` 与事件日志交叉 |

## 进阶方向

- **KDP 只读化的字段清单**：22H2 之后哪些 `_EPROCESS`/`_KTHREAD` 字段被划入只读池，公开资料只覆盖部分，需要逐 build 用写入实验测绘（未验证）。
- **24H2 上 HVCI 与 KDP 的交互**：两者同时生效时，数据面写入的错误路径是 `0x139` 还是静默失败，缺少系统化对照（未验证）。
- **ETW-TI 消费者的 PPL 门槛**：不同构建对消费者签名等级的要求是否变化，直接影响「检测面是否可被绕过」，需要实测（未验证）。
- **ARM64 上的 EPT 行为**：HVCI 在 ARM64 上的实现细节公开资料极少，是否与 x64 完全等价属于开放问题（未验证）。
- **hypervisor 层漏洞的可用性**：guest 内能否观测到 hypervisor 被攻破的迹象（时序、`cpuid` 异常），目前只有零散研究。

## 参考来源

- [HVCI enablement on Windows](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement) （访问于 2026-12-14）
- [Virtualization-based Security (VBS)](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs) （访问于 2026-12-14）
- [Bug Check 0x109: CRITICAL_STRUCTURE_CORRUPTION](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x109--critical-structure-corruption) （访问于 2026-12-14）
- [Win32_DeviceGuard class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-deviceguard) （访问于 2026-12-14）
- [Kernel-Mode Code Signing Policy (Windows Vista and Later)](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) （访问于 2026-12-14）
- [microsoft/Windows-driver-samples](https://github.com/microsoft/Windows-driver-samples) （访问于 2026-12-14）
- [winsiderss/systeminformer](https://github.com/winsiderss/systeminformer) （访问于 2026-12-14）
- [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
