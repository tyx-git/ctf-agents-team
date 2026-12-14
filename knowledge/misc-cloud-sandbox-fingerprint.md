---
title: "CTF Misc - 云沙箱指纹与延迟执行"
categories: ["misc"]
topics: ["云沙箱指纹", "SMBIOS 与 WMI 交叉校验", "出口 IP 与 ASN", "SubmitSamplesConsent", "延迟执行闸门"]
signals: ["Win32_ComputerSystem 的厂商与型号指向虚拟化平台", "物理内存与可用内存几乎相等且总量偏小", "磁盘型号或序列号为空、全零、含虚拟字样", "系统启动不足十分钟且用户配置文件刚创建", "出口 IP 落在云厂商 ASN 且反向解析指向云主机", "SubmitSamplesConsent 与 SpynetReporting 同时关闭", "WMI 与注册表 BIOS 信息不一致", "休眠或延迟函数返回时间远小于请求时间"]
load_when: "需要判断样本是否运行在云沙箱、设计延迟与分叉策略，或在 CTF 中还原沙箱环境识别逻辑时加载本文。"
---

# CTF Misc - 云沙箱指纹与延迟执行

> **适用版本**：Windows 10 20H1–11 25H2 客户端；Linux 侧覆盖 6.1–6.15 的 KVM/QEMU 与容器沙箱
> **最后更新**：2026-12-14
> **覆盖**：硬件与固件指纹、网络出口指纹、Defender 云查前置配置、延迟与分叉闸门，以及误报评估方法
> **参考**：Microsoft Learn 的 Win32/WMI 文档、MITRE ATT&CK、开源沙箱与反沙箱检测项目
> **边界**：`knowledge/pwn-sandbox-fingerprint.md` 讲利用侧在沙箱里做环境探测与逃逸判据，本文讲云沙箱产品的可观测面、投递侧延迟策略与 CTF 题面还原，二者共用指标但不共用流程。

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

云沙箱的指纹不是「某个 API 返回了 VMware」，而是**多个来源对同一事实的陈述不一致**。分析一台机器时按「硬件 → 系统 → 网络 → 时间」四层采样，再让四层互相印证。

| 可观察信号 | 落地对象 | 判读 |
|---|---|---|
| `Manufacturer` 为 `VMware, Inc.`、`QEMU`、`Microsoft Corporation` 且 `Model` 为 `Virtual Machine` | `Win32_ComputerSystem` | 最常见的虚拟化标识，但云主机也可能这样写 |
| `HypervisorPresent` 为 `True` 且宿主未启用 Hyper-V/WSL2 | `Win32_ComputerSystem.HypervisorPresent` | 嵌套虚拟化或云沙箱的强信号 |
| 物理内存 2–4 GB，`GlobalMemoryStatusEx` 与 `GetPhysicallyInstalledSystemMemory` 几乎相等 | SMBIOS 与内存 API | 真机通常有 BIOS 保留，差值为 0 才可疑 |
| 磁盘 `Model` 含 `VMware Virtual S`、`QEMU HARDDISK`、`Msft Virtual Disk` | `Win32_DiskDrive` | 与磁盘控制器驱动名交叉验证 |
| 磁盘 `SerialNumber` 为空、全 `0` 或长度异常 | `Win32_DiskDrive.SerialNumber` | 云盘常不暴露序列号 |
| `LastBootUpTime` 在 10 分钟内，用户目录创建时间与之一致 | `Win32_OperatingSystem` | 一次性实例的典型特征 |
| 只有一张网卡，`ifDesc` 含 `VMware`/`Hyper-V Virtual Ethernet`/`VirtualBox` | `Get-NetAdapter` | 桥接模式会掩盖 MAC，但描述仍在 |
| MAC 前缀为 `00:0C:29`、`00:50:56`、`08:00:27`、`00:15:5D`、`52:54:00` | 网卡 MAC | OUI 只能作辅助，NAT 后可伪造 |
| 首次运行 DNS 解析超时、`Invoke-RestMethod` 报 `Name or service not known` | 网络栈与 DNS | 不少沙箱默认断网或只放行白名单 |
| 出口 IP 属 AS16509、AS8075、AS396982、AS24940、AS14061 | 出口 IP 的 ASN | 云厂商 ASN 不等于沙箱，但结合 rDNS 可提权判断 |
| `SubmitSamplesConsent` 为 2 且 `SpynetReporting` 为 0 | Defender 配置键 | 分析机常主动关闭云查，防止样本外泄 |
| `HKLM\HARDWARE\DESCRIPTION\System\BIOS` 的厂商与 WMI 返回不一致 | 注册表与 WMI | 沙箱改了 WMI 但漏了硬件注册表镜像 |

两个现场经验：

1. **时间是最难伪装的维度**。硬件可以造假、MAC 可以改，但启动时长、用户配置文件时间、最近文档列表三者要同时造假成本很高。
2. **单指标必然误报**。4 GB 内存的真机大量存在，`HypervisorPresent` 在开了 WSL2 的开发者机器上也是 `True`；判据必须组合成评分。

## 核心知识点

### 三层可观测面与判据来源

| 层 | 数据来源 | 稳定性 | 被伪造难度 |
|---|---|---|---|
| 硬件/固件 | SMBIOS、`Win32_ComputerSystem`、`Win32_DiskDrive`、`Win32_BIOS` | 高 | 中（改 WMI 容易，改 SMBIOS 要改固件） |
| 系统/配置 | 注册表、服务状态、Defender 配置、用户配置文件 | 中 | 低（沙箱自己就会改） |
| 网络 | 网卡、DNS、出口 IP、TLS 指纹、代理头 | 高 | 高（受云厂商网络约束） |

三层里网络层最难伪造：沙箱运营方可以让 WMI 返回任何值，但改不了出口 IP 的 ASN 和 rDNS。因此判断顺序是「网络给强证据、硬件给中证据、系统配置只作旁证」。

### 硬件与固件指纹：SMBIOS、磁盘、CPU

`GetPhysicallyInstalledSystemMemory` 从 SMBIOS 固件表读物理内存，返回 KB；`GlobalMemoryStatusEx` 返回的是操作系统可用内存，BIOS 与驱动保留的部分会被扣掉。正常真机上前者大于后者，差值通常几十到几百 MB；云沙箱里两者常常几乎相等。该函数失败时返回 `FALSE`，`GetLastError` 可能是 `ERROR_INVALID_PARAMETER (87)`（传入空指针）或 `ERROR_INVALID_DATA (13)`（SMBIOS 数据畸形）。

固件信息的三个镜像要交叉：

- `Win32_BIOS`：`Manufacturer`、`SerialNumber`、`SMBIOSBIOSVersion`、`ReleaseDate`
- `Win32_BaseBoard`：`Manufacturer`、`Product`、`SerialNumber`
- `HKLM\HARDWARE\DESCRIPTION\System\BIOS`：`SystemManufacturer`、`SystemProductName`、`BIOSVendor`、`BIOSVersion`、`BaseBoardManufacturer`

沙箱产品往往只 hook WMI 层，注册表里的硬件镜像仍是宿主机的值。两者不一致，比任何单一字符串都可靠。

CPU 侧看 `Win32_Processor` 的 `Name`、`NumberOfCores`、`NumberOfLogicalProcessors`、`MaxClockSpeed`。云沙箱常见 1–2 vCPU、主频被写成固定值；`MaxClockSpeed` 与 `CurrentClockSpeed` 完全相等也偏可疑，但笔记本降频时会误判。

磁盘侧看 `Win32_DiskDrive` 的 `Model`、`SerialNumber`、`Size`、`InterfaceType`，以及 `HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` 下的 `0`、`1` 值（形如 `Ven_VMware_&Prod_Virtual_disk&Rev_1.0`）。后者是驱动枚举结果，比 WMI 更接近内核视图。

### 网络与出口 IP/ASN

网卡层：`GetAdaptersAddresses` 枚举全部适配器，无适配器时返回 `ERROR_NO_DATA (232)`。沙箱通常只有一张虚拟网卡，`IfType` 为 `IF_TYPE_ETHERNET_CSMACD`，描述里带虚拟化厂商名。MAC OUI 可作辅助：VMware 用 `00:0C:29`、`00:50:56`，VirtualBox 用 `08:00:27`，Hyper-V 用 `00:15:5D`，QEMU 用 `52:54:00`，Xen 用 `00:16:3E`，Parallels 用 `00:1C:42`。

出口层：先取公网 IP，再查 ASN 与 rDNS。Team Cymru 的 DNS 接口把 IP 反序拼成 `<reversed>.origin.asn.cymru.com` 的 TXT 查询，返回 `ASN | prefix | CC | registry | date`。云厂商 ASN 只能说明「托管在云上」，要结合 rDNS 是否形如 `ec2-*.compute.amazonaws.com`、`*.cloudapp.azure.com` 才能提权。常见的云 ASN：AWS `16509`、Azure `8075`、GCP `396982`、DigitalOcean `14061`、Hetzner `24940`、OVH `16276`。

DNS 行为也是指纹：沙箱常禁用外部 DNS 或只允许白名单域名，`Resolve-DnsName` 会报超时；有的沙箱返回伪造的 A 记录（如固定 `10.0.0.1`），此时解析结果与权威服务器不一致。TLS 层还能看 JA3/JA4 与证书链，代理型沙箱会做 TLS 中间人，证书签发者不是目标站点原本的 CA。

### 云查前置：SubmitSamplesConsent 与 Defender 状态

Defender 是否上传样本由两个键共同决定：

- `HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet\SubmitSamplesConsent`：0 始终提示、1 发送安全样本、2 从不发送、3 发送所有样本（取值含义以 Defender 平台版本的策略文档为准）
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet\SpynetReporting` 与策略路径 `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\MAPSReporting`

分析机常把前者设为 2、后者设为 0，目的是不让样本被回传。这个组合本身就是一个指纹，但读取动作也可能被遥测记录，因此只适合在本地一次性判断，不适合高频轮询。

配套状态用 `Get-MpComputerStatus` 看：`AMServiceEnabled`、`AntivirusEnabled`、`RealTimeProtectionEnabled`、`IsTamperProtected`、`AMRunningMode`、`AntivirusSignatureLastUpdated`。若 `WinDefend` 服务 `Start=4`、`AMRunningMode` 为 `Passive Mode`，说明机器被托管或装了第三方 AV，这类机器更可能是分析环境而不是终端用户机。

### 延迟与分叉：三闸门工程

延迟执行的目标不是「睡够时间」，而是让样本在沙箱的观察窗口内保持惰性，同时不影响真机上的可用性。可组合三道闸门：

| 闸门 | 判据 | 通过条件 | 失败代价 |
|---|---|---|---|
| 时间闸门 | 开机时长、当前时间与编译时间差 | 开机 > 10 分钟且当前时间晚于编译时间 N 天 | 沙箱加速时钟会让它秒过 |
| 交互闸门 | `GetLastInputInfo`、`GetCursorPos`、前台窗口变化 | 最近 60 秒内有真实输入 | 无人值守的真机也会被挡住 |
| 网络闸门 | DNS 解析、HTTP 探测、NTP 偏差 | 能解析指定域名且时延在范围 | 企业内网可能禁 DNS |

沙箱的应对是「加速时钟 + 模拟输入 + 放行网络」，因此单闸门都不够。更稳的做法是要求**多个闸门在同一时间窗口内同时满足**，并且用 `QueryPerformanceCounter` 与 `GetSystemTimePreciseAsFileTime` 的增量比校验时钟是否被跳变：正常机器上两者比值接近 1，`Sleep` 被 hook 跳过时，文件时间前进而 QPC 几乎不动。

分叉策略上，常见设计是「首次运行只落一个标记，二次运行才执行」。标记要放在沙箱快照不会回滚的位置（如 `%LOCALAPPDATA%` 之外的注册表项），否则每次快照恢复都算首次。这个设计对 CTF 题很友好：题面给一份「第一次运行无行为、第二次运行才出网」的样本，考的就是快照与持久化的关系。

### 时效性：当前版本窗口与失效分层

| 状态 | 判断 | 时间/版本锚点 |
|---|---|---|
| 仍然成立 | SMBIOS 与 WMI 的镜像差异：注册表 `HKLM\HARDWARE\DESCRIPTION\System\BIOS` 仍是宿主真值 | 2023–2026，Win10/11 未改该镜像 |
| 仍然成立 | 出口 IP 的 ASN/rDNS 判断，云厂商网段公开可查 | 2023–2026，ASN 分配稳定 |
| 条件可用 | `HypervisorPresent`：Win11 默认开启 VBS/HVCI 后，普通用户机也可能为 `True` | 2024–2026，Win11 24H2 默认虚拟化安全 |
| 条件可用 | 延迟执行：对固定超时的沙箱有效，对交互式沙箱与「无限期观察」平台失效 | 2025–2026，主流平台提供人工交互与长时观察 |
| 窗口收窄 | 仅查 MAC OUI：桥接、NAT、云厂商自定义 OUI 都能掩盖 | 2023 年后云沙箱普遍改为随机 MAC |
| 窗口收窄 | 仅查 `vmware` 字符串：沙箱产品改名、驱动描述被抹 | 2024–2026 样本中该手法误报率高 |
| 已失效 | 只判断内存小于 4 GB：真机 4 GB 仍大量存在，云主机也可给 8 GB | 2023 年后容量不再是指纹 |
| 仅历史题 | 依赖 `HARDWARE\ACPI\DSDT` 厂商字符串判断 VMware | 2010 年代手法，现代固件已统一 |

结论：2026 年做沙箱判定，网络层权重最高，时间层次之，硬件层只作加权；任何单指标方案都应视为不可用。

## 攻击链与解题流程

### Step 1：采集基线（只读）

**目的**：在不触发任何可疑行为的前提下，拿到硬件、系统、网络、时间四层原始值。

**命令**：

```powershell
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
[pscustomobject]@{
  Manufacturer = $cs.Manufacturer; Model = $cs.Model
  Hypervisor   = $cs.HypervisorPresent
  RAM_GB       = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
  Boot         = $os.LastBootUpTime
  UptimeMin    = [int]((Get-Date) - $os.LastBootUpTime).TotalMinutes
} | Format-List
```

**判读**：先看 `UptimeMin`，小于 10 分钟直接进入高可疑档；再看 `Hypervisor` 与 `Manufacturer` 是否互相矛盾。

**失败分支**：精简镜像上 `Get-CimInstance : Invalid class` 表示 WMI 仓储不完整，改用 `reg query "HKLM\HARDWARE\DESCRIPTION\System\BIOS"`；`The RPC server is unavailable. (0x800706BA)` 表示 `Winmgmt` 未启动，先 `Start-Service Winmgmt` 再读；非管理员读 `Win32_DiskDrive.SerialNumber` 可能为空，这是权限而非沙箱证据。

### Step 2：原生 API 交叉校验

**目的**：绕开 WMI hook，直接读 SMBIOS 与内存真实值，和 Step 1 对账。

**命令**：

```python
import ctypes
class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
k = ctypes.windll.kernel32
kb = ctypes.c_ulonglong(0)
ok = k.GetPhysicallyInstalledSystemMemory(ctypes.byref(kb))
ms = MEMORYSTATUSEX(); ms.dwLength = ctypes.sizeof(ms)
k.GlobalMemoryStatusEx(ctypes.byref(ms))
print("phys_kb", kb.value, "ok", ok, "err", ctypes.get_last_error(), "osm", ms.ullTotalPhys)
```

**判读**：`phys_kb * 1024` 与 `ullTotalPhys` 的差值小于 16 MB 时记为可疑；`ok=0` 且 `err=13` 说明 SMBIOS 被改坏。

**失败分支**：`ok=0` 且 `err=87` 是 `MEMORYSTATUSEX.dwLength` 未赋值导致的结构体长度错误；32 位进程读 64 位系统内存时 `ullTotalPhys` 可能被截断，改用 64 位解释器；`ctypes.windll` 在非 Windows 上抛 `AttributeError`，换平台对应实现。

### Step 3：判据打分与分档

**目的**：把多个弱信号合成一个可解释的分数，避免单指标下结论。

**命令**：

```powershell
$score = 0
if ($cs.HypervisorPresent) { $score += 2 }
if ($cs.Model -match 'Virtual|VMware|QEMU') { $score += 2 }
if ((Get-CimInstance Win32_DiskDrive).Model -match 'Virtual|QEMU|Msft') { $score += 2 }
if ($uptimeMin -lt 10) { $score += 2 }
if ($score -ge 6) { 'LIKELY_SANDBOX' } elseif ($score -ge 3) { 'UNCERTAIN' } else { 'LIKELY_HOST' }
```

**判读**：阈值必须在本地真机语料上校准；`LIKELY_SANDBOX` 不等于「一定在沙箱」，只表示「继续观察代价低」。

**失败分支**：判据全为 `True` 但机器是开了 WSL2 的开发机，说明 `HypervisorPresent` 权重过高，降到 1 分；`Get-CimInstance` 返回多条磁盘时 `-match` 会对数组逐项匹配，需要 `Where-Object` 先过滤。

### Step 4：闸门设计与沙箱内验证

**目的**：确认闸门在观察窗口内不触发，且真机上不会永久静默。

**命令**：

```powershell
$last = (Get-LastInputInfo).LastInputTick
$idle = [Environment]::TickCount64 - $last
$qpc = [Diagnostics.Stopwatch]::GetTimestamp()
Start-Sleep -Milliseconds 2000
$qpc2 = [Diagnostics.Stopwatch]::GetTimestamp()
"idle_ms=$idle  qpc_delta_ms=$([int](($qpc2 - $qpc) * 1000 / [Diagnostics.Stopwatch]::Frequency))"
```

**判读**：`Start-Sleep 2000` 后 `qpc_delta_ms` 远小于 2000，说明时钟被加速或 `Sleep` 被 hook；`idle_ms` 很大说明无人交互。

**失败分支**：`Get-LastInputInfo` 不是内置 cmdlet，报 `CommandNotFoundException`，改用 P/Invoke `user32!GetLastInputInfo`；`Start-Sleep` 在沙箱里被 patch 成立即返回，`qpc_delta_ms` 约为 0，这是预期现象而非脚本错误。

### Step 5：真机复测与误报评估

**目的**：把「像沙箱」变成有误报率数字的判据，而不是感觉。

**命令**：

```powershell
1..3 | ForEach-Object {
  $r = .\probe.ps1 -Json
  $r | ConvertFrom-Json | Select-Object host, score, band
}
```

**判读**：至少 3 台真机 + 2 台虚拟机，误报率 = 真机被判 `LIKELY_SANDBOX` 的比例；超过 20% 就要降权。

**失败分支**：`probe.ps1` 未签名被执行策略拦截，报 `... 无法加载，因为在此系统上禁止运行脚本`，用 `powershell -ExecutionPolicy Bypass -File`；`ConvertFrom-Json` 报 `Invalid JSON primitive`，说明脚本混入了警告输出，需把警告重定向到 stderr。

## 常见变体与绕过

1. **单指标硬判定**：只看内存或只看 MAC；检测方加一个维度就能反制，误报率也高。
2. **加权评分**：多信号求和后分档；检测差异在于权重与阈值，逆向时优先找常量表。
3. **纯时间延迟**：`Sleep` 数分钟；对固定超时沙箱有效，对加速时钟与长时观察无效。
4. **交互触发**：等鼠标移动或前台窗口变化；对无人值守真机误伤，对模拟输入的沙箱失效。
5. **首次/二次运行分叉**：落持久化标记，第二次才执行；快照回滚会让标记失效，是常见埋点。
6. **网络闸门**：解析特定域名或访问固定 URL 才继续；企业内网禁 DNS 时误伤，沙箱放行白名单时失效。
7. **原生 API 读取**：用 `NtQuerySystemInformation` 读固件表，绕开 WMI hook；检测方改为对比注册表镜像即可。
8. **环境键投毒**：伪造最近文档、用户目录、浏览器历史，让机器「像真机」；检测方看文件时间与内容一致性。
9. **Linux 容器沙箱**：`/proc/cpuinfo` 的 `hypervisor` 标志、`/sys/class/dmi/id/product_name`、cgroup 限制；与 Windows 判据不通用。
10. **只看出口 ASN**：云主机上的生产服务也会命中；必须结合 rDNS、端口开放面与行为。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| pafish | 反沙箱/反虚拟机检测样例 | 开源，适合对照判据 |
| al-khaser | 综合反分析测试集 | 覆盖面广，误报需自辨 |
| CAPEv2 | 自建沙箱与行为报告 | 可看样本在沙箱里的完整调用序列 |
| `Get-CimInstance` | 读 WMI 硬件与系统信息 | 最常用的第一手来源 |
| `systeminfo` | 快速看 OS 版本、内存、网卡 | 输出本地化，脚本解析要小心 |
| `wmic` | 老接口，Win11 24H2 起逐步移除 | 新环境改用 CIM cmdlet |
| `Get-MpComputerStatus` | Defender 运行模式与签名状态 | 判断被动模式 |
| `MpCmdRun.exe` | 签名更新与扫描 | 参数以 `-h` 为准 |
| `sigcheck` | 校验系统文件签名与版本 | Sysinternals |
| Process Monitor | 观察注册表/文件/网络访问序列 | 需管理员加载驱动 |
| Wireshark | 抓 DNS/TLS/HTTP 出口行为 | 判断是否有代理中间人 |
| `Get-NetAdapter` | 网卡描述、MAC、链路速率 | 虚拟网卡描述常暴露厂商 |
| `Resolve-DnsName` | 查 ASN TXT 与 rDNS | 支持 `-Server` 指定解析器 |
| `curl` / `Invoke-RestMethod` | 取出口 IP 与地理位置 | 依赖外网，沙箱内常失败 |

只读脚本：一次采集硬件、时间、网络三类证据，输出 JSON，不修改系统。

```python
# probe_env.py —— 只读：采集沙箱判据，输出 JSON
import ctypes, json, socket, struct, time

k32 = ctypes.windll.kernel32

class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

def memory():
    kb = ctypes.c_ulonglong(0)
    ok = k32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kb))
    ms = MEMORYSTATUSEX(); ms.dwLength = ctypes.sizeof(ms)
    k32.GlobalMemoryStatusEx(ctypes.byref(ms))
    return {"phys_kb": kb.value, "ok": bool(ok), "os_bytes": ms.ullTotalPhys,
            "err": ctypes.get_last_error()}

def timing():
    t0 = time.perf_counter(); w0 = time.time()
    time.sleep(1.0)
    return {"monotonic_delta": round(time.perf_counter() - t0, 3),
            "wall_delta": round(time.time() - w0, 3),
            "uptime_s": round(ctypes.windll.kernel32.GetTickCount64() / 1000, 1)}

def egress():
    try:
        s = socket.create_connection(("1.1.1.1", 443), timeout=3)
        ip = s.getsockname()[0]; s.close()
        return {"local_ip": ip, "route": "ok"}
    except OSError as e:
        return {"local_ip": None, "route": "fail", "error": str(e)}

print(json.dumps({"memory": memory(), "timing": timing(), "egress": egress()},
                 ensure_ascii=False, indent=2))
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 把 4 GB 真机判成沙箱 | 只看内存总量，忽略 SMBIOS 差值 | 同时打印 `phys_kb` 与 `ullTotalPhys`，看差值 |
| `HypervisorPresent=True` 就下结论 | Win11 默认 VBS/HVCI 也会置真 | 查 `Win32_DeviceGuard` 的 `VirtualizationBasedSecurityStatus` |
| WMI 报 `Invalid class` 就认为无证据 | 精简镜像缺 WMI 类 | 改读注册表 `HKLM\HARDWARE\DESCRIPTION\System\BIOS` |
| DNS 超时直接判「无网络沙箱」 | 企业内网/防火墙也会超时 | 换多个解析器与 IP 直连对比 |
| 出口 IP 是云 ASN 就判沙箱 | 生产服务也跑在云上 | 查 rDNS、开放端口、TLS 证书主体 |
| `Start-Sleep` 立即返回但时钟正常 | 测试脚本被沙箱 hook | 用 QPC 与 wall clock 双计时对照 |
| 二次运行分叉在沙箱里永远首次 | 快照回滚清掉了标记 | 把标记写到快照外或注册表 hive |
| 判据在 Win10 上通过、Win11 上失效 | 24H2 默认开启虚拟化安全与 Smart App Control | 分版本校准阈值，记录 OS build |
| `Get-PhysicallyInstalledSystemMemory` 返回 0 | 拿到的是 `BOOL` 而非内存值 | 先判返回值再读 `kb`，不要直接打印 |

## 进阶方向

1. 用 CAPEv2 自建沙箱，采集同一批样本在「断网/联网」「加速时钟/真实时钟」四种组合下的行为差异。
2. 统计主流云厂商 ASN 与 rDNS 模式，做一个可离线更新的 `ip → 是否云主机` 判据库。
3. 研究 Win11 24H2 的 VBS 默认值对 `HypervisorPresent` 判据的影响，量化误报率变化。
4. 复现「时钟跳变检测」：用 ETW 或内核回调观察 `NtDelayExecution`，对比 QPC 增量。
5. 设计一个三闸门状态机，用形式化方法证明「沙箱窗口内必不触发」。
6. 在 Linux 侧对比 KVM、Firecracker、gVisor 的 `/proc` 与 DMI 差异，做成跨平台判据表。

## 参考来源

- [MITRE ATT&CK T1497: Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)（访问于 2026-12-14）
- [GetPhysicallyInstalledSystemMemory function](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getphysicallyinstalledsystemmemory)（访问于 2026-12-14）
- [Win32_ComputerSystem class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem)（访问于 2026-12-14）
- [Win32_DiskDrive class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-diskdrive)（访问于 2026-12-14）
- [GetAdaptersAddresses function](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)（访问于 2026-12-14）
- [pafish: paranoid fish](https://github.com/a0rtega/pafish)（访问于 2026-12-14）
- [al-khaser](https://github.com/LordNoteworthy/al-khaser)（访问于 2026-12-14）
- [CAPEv2 sandbox](https://github.com/kevoreilly/CAPEv2)（访问于 2026-12-14）
- [Team Cymru IP to ASN mapping](https://www.team-cymru.com/ip-asn-mapping)（访问于 2026-12-14）
