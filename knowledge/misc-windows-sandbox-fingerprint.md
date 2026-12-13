---
title: "CTF Misc - 沙箱与 AV 环境指纹识别"
categories: ["misc"]
topics:
  - "VMware/VirtualBox 注册表指纹"
  - "CPUID 0x40000000 hypervisor 串"
  - "WDAGUtilityAccount 沙箱账户"
  - "MAC OUI 与云出口 ASN"
  - "交互与启动时长判据"
  - "反指纹分散化设计"
signals:
  - "Win32_ComputerSystem.Model 返回 VMware Virtual Platform、VirtualBox 或 Virtual Machine"
  - "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS 的 SystemBiosVersion 含 VBOX、BOCHS、SeaBIOS 或 VMware"
  - "网卡 MAC 前缀为 00:0C:29、00:50:56、08:00:27、00:15:5D 或 52:54:00"
  - "当前用户名为 WDAGUtilityAccount，或 C:\\Users 下只有该账户一个目录"
  - "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum 的 0 值含 VEN_VMWARE、VEN_VBOX 或 VEN_QEMU"
  - "GetLastInputInfo 返回的 dwTime 在十分钟内不变且 GetCursorPos 恒定"
  - "系统启动不足 600 秒但 %TEMP% 下已有多个分析器日志文件"
  - "DNS 后缀为 localdomain，或域名解析返回 0.0.0.0 与 127.0.0.1"
load_when: "样本在本地正常触发、在沙箱或 AV 环境静默时，逐项比对硬件、账户、交互与网络指纹，判断是环境识别导致休眠还是载荷本身失败"
---

# CTF Misc - 沙箱与 AV 环境指纹识别

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/24H2（26100）；对照 Ubuntu 22.04（glibc 2.35）/24.04（glibc 2.39）的容器与虚拟机特征
> **最后更新**：2026-12-13
> **覆盖**：SMBIOS/BIOS 注册表、CPUID hypervisor 叶、PCI 与磁盘枚举、账户命名、交互与启动时长、网络出口五类指纹的采集与判读；研究沙箱的反指纹伪装；Sysmon/Defender 侧的可见性边界
> **参考**：MITRE ATT&CK T1497 与 T1497.001、Microsoft Learn Coreinfo 与 Hyper-V TLFS、Pafish/al-khaser 的检测项清单、CAPE 与 FakeNet-NG 的分析环境实现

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

先在受控真机上采一份基线，再在怀疑环境里采同样一份；两者的差异才是判据。**单点命中几乎一定误报**，因为开发机常开 Hyper-V/VBS、CI 机常是模板克隆、云桌面本身就是虚拟机。下表十项按“伪造成本”从高到低排列，越靠前的项越难被沙箱清洗干净。

| 观察点 | 含义 | 下一步 |
|---|---|---|
| `Win32_ComputerSystem.Model` 为 `VMware Virtual Platform`、`VirtualBox`、`Virtual Machine` | SMBIOS 未被清洗，最常见也最易被改 | 记为弱判据，继续查固件串与磁盘枚举 |
| `HKLM\HARDWARE\DESCRIPTION\System\BIOS` 的 `SystemBiosVersion` 含 `VBOX`、`BOCHS`、`SeaBIOS`、`VMware` | 固件层未伪装，改它需要重刷 SMBIOS 表 | 与 `HKLM\HARDWARE\ACPI\DSDT` 的 OEM ID 交叉 |
| CPUID 叶 `0x40000000` 返回 `VMwareVMware`、`KVMKVMKVM`、`VBoxVBoxVBox`、`Microsoft Hv` | hypervisor 在位；`Microsoft Hv` 在开 VBS 的物理机同样出现 | Win11 24H2 必须用 `Win32_DeviceGuard` 区分 |
| 物理网卡 MAC 前缀 `00:0C:29`、`00:50:56`、`08:00:27`、`00:15:5D`、`52:54:00` | 虚拟网卡出厂 OUI | 与 DNS 后缀、默认网关一起判 |
| `...\Services\Disk\Enum` 的 `0` 值含 `VEN_VMWARE`、`VEN_VBOX`、`VEN_QEMU` | 虚拟磁盘控制器未改 | 与 `Win32_DiskDrive.Size` 对照容量是否 < 80 GiB |
| 当前用户 `WDAGUtilityAccount`，或 `C:\Users` 下仅此一个目录 | Windows Sandbox / MDAG 容器账户 | `whoami /user` 看 SID，`whoami /priv` 看特权削减 |
| 存在 `VMTools`、`VBoxGuest`、`VBoxSF`、`qemu-ga`、`SbieSvc` 服务 | 分析或隔离环境组件在装 | `sc query` 逐个确认，注意注入式沙箱服务名正常 |
| `GetLastInputInfo().dwTime` 十分钟不变且 `GetCursorPos` 恒定 | 无真人交互，自动化回放中 | 再采前台窗口标题与进程数，避免误判无人值守真机 |
| 启动时长 < 600 秒但 `%TEMP%` 已有多个日志文件 | 快照恢复后立即执行 | 比对 `InstallDate` 与 `ntoskrnl.exe` 的 `LastWriteTime` |
| DNS 后缀 `localdomain`、出口反查为云主机、`ProxyEnable=1` 指向内网 | 网络被重定向或模拟 | `Resolve-DnsName` 看是否恒返回 `0.0.0.0` |

快速判定顺序：

1. 能读到 `Model` 与 `SystemBiosVersion` 且明显是虚拟平台 → 高置信度分析环境，直接进入 Step 5 决策。
2. 硬件被清洗但磁盘枚举或 PCI 厂商 ID 仍在 → 弱伪装沙箱，按加权评分处理。
3. 硬件全干净但账户名、启动时长、`%TEMP%` 日志三项同时命中 → 大概率是快照型云沙箱。
4. 全部干净而样本仍不触发 → 停止改判环境，转去核对载荷自身（见 Step 5 失败分支）。

第二类区分点常被忽略：样本“没跑”有三种形态。进程秒退且退出码为 1 是显式检测；进程存活但无网络、无文件落地是条件等待；进程崩溃在 `main` 之前是加载器不兼容。三者对应完全不同的修法，先看退出码和崩溃模块再谈指纹。

## 核心知识点

### 硬件与固件：注册表三处读点与容量阈值

`HKLM\HARDWARE\DESCRIPTION\System\BIOS` 保存 SMBIOS 的字符串投影，常用值有 `SystemManufacturer`、`SystemProductName`、`SystemVersion`、`SystemBiosVersion`、`BIOSVendor`、`BaseBoardManufacturer`。它由内核在启动时从固件表填充，普通程序可直接读；改它需要 `VBoxHardenedLoader` 这类在引导早期介入的工具，所以“未命中”不代表干净，但“命中”几乎确定是虚拟平台。

第二处是磁盘枚举：`HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` 下名为 `0`、`1` 的值记录设备实例路径，形如 `SCSI\DISK&VEN_VMWARE&PROD_VIRTUAL_DISK\...`；QEMU 常见 `VEN_QEMU`，VirtualBox 常见 `VEN_VBOX`。第三处是 ACPI：`HKLM\HARDWARE\ACPI\DSDT` 下的子键名就是 OEM ID，VirtualBox 用 `VBOX__`，QEMU/Bochs 用 `BOCHS`，这项比 SMBIOS 更难伪造，因为改它会影响 AML 解释。

容量阈值在 2023 年后普遍失效：云沙箱已给到 8–16 GiB 内存、100 GiB 磁盘，而开发笔记本常见 16 GiB。可用的替代是**内部矛盾**而不是绝对值——16 GiB 内存配 `OptiPlex 790`（2011 年机型最大 16 GiB）尚可自洽，32 GiB 配 `HP Compaq 8200` 就矛盾；磁盘容量不是 2 的幂或不是常见 SSD 容量（如 61 GiB、99 GiB）通常来自精简化镜像。

```powershell
$bios = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
$disk = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' -Name 0
$cs   = Get-CimInstance Win32_ComputerSystem
[pscustomobject]@{
  Model=$cs.Model; Vendor=$cs.Manufacturer
  MemGiB=[math]::Round($cs.TotalPhysicalMemory/1GB,1)
  BIOS=$bios.SystemBiosVersion; Board=$bios.BaseBoardManufacturer
  Disk0=$disk.'0'
}
```

### 虚拟化层：CPUID 叶与设备厂商 ID

CPUID 叶 `0x1` 的 ECX 第 31 位是 hypervisor present 位，为 1 时读叶 `0x40000000` 得到 12 字节厂商串。常见返回：`VMwareVMware`、`KVMKVMKVM\0\0\0`、`VBoxVBoxVBox`、`Microsoft Hv`（Hyper-V 与 Windows VBS）、`XenVMMXenVMM`、`TCGTCGTCGTCG`（QEMU 纯软件模拟）。这一层由 hypervisor 直接应答，用户态无法伪造，因此是判断“是否在虚拟机上”最硬的判据；它的问题在“虚拟机不等于沙箱”，开发机、云桌面、开了 VBS 的物理机都会命中。

Windows 11 22H2 起新装机默认启用基于虚拟化的安全（VBS/HVCI），24H2 上更普遍，于是物理机的 `Microsoft Hv` 与 `Win32_ComputerSystem.HypervisorPresent=True` 都成为常态。区分方法是读 `Get-CimInstance Win32_DeviceGuard` 的 `VirtualizationBasedSecurityStatus`（0 未启用、1 已启用未运行、2 运行中）与 `SecurityServicesRunning`，若为 2 且主机名、账户、磁盘都像办公机，则更可能是物理机开 VBS 而非分析沙箱。

设备侧用 PCI 厂商 ID 交叉：`VEN_15AD` 是 VMware，`VEN_80EE` 是 VirtualBox，`VEN_1AF4` 是 virtio（QEMU/KVM 常用），`VEN_1234` 是 Bochs/QEMU 标准 VGA。注册表路径 `HKLM\SYSTEM\CurrentControlSet\Enum\PCI` 下每个设备子键都带 `VEN_xxxx&DEV_xxxx`，遍历即可；这一层常被“只改 SMBIOS”的伪装漏掉。

```powershell
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' |
  Where-Object { $_.PSChildName -match '^VEN_(15AD|80EE|1AF4|1234)' } |
  Select-Object -ExpandProperty PSChildName -First 5
Get-CimInstance Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning
```

### 账户与命名：WDAGUtilityAccount 之外的模式

`WDAGUtilityAccount` 是 Windows Sandbox 与 Microsoft Defender Application Guard 容器使用的内置账户，Win10 1903+ 的 Pro/Enterprise 与 Win11 全版本都有；它的家目录是 `C:\Users\WDAGUtilityAccount`，默认属于 `WORKGROUP`，且容器内几乎没有用户级配置。这个字符串是本地化的反面——即使系统语言是中文，账户名也不变，所以按名匹配比按显示名匹配可靠。

旧式分析机常见 `MALTEST`、`MALTEST-1`、`sandbox`、`user`、`Admin`、`John`、`virus`；主机名常见 `DESKTOP-` 加 7 位随机串（Win10/11 默认）、`WIN-` 加随机串（Server 默认）、`PC`、`WIN7`。这类模式只能做加分项：真机也可能叫 `user`，而新版沙箱会把主机名随机化成看起来正常的 `DESKTOP-XXXXXXX`。

更有辨识度的是 SID 与特权：`whoami /user` 若显示 `S-1-5-21-<随机>-<随机>-<随机>-1001` 且 `whoami /priv` 里 `SeDebugPrivilege`、`SeShutdownPrivilege` 被移除，说明进程被降权运行；沙箱常在受限令牌下启动样本以限制其破坏面。`net user` 若只有一个普通账户且无 `Administrator` 的本地化名，也偏向分析环境。

### 时间、交互与“机器刚醒来”

`GetTickCount64` 包含休眠时间，`QueryUnbiasedInterruptTime` 不包含，两者差值大说明机器经历过睡眠/快照挂起。`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime` 给出本次启动时刻；把它与 `C:\Windows\System32\ntoskrnl.exe` 的 `LastWriteTime` 比较，若启动时刻比内核文件写入时间晚不到一天，基本可以确定是刚部署或刚回滚的快照。

交互侧用 `GetLastInputInfo`：`LASTINPUTINFO.dwTime` 是最后一次输入时的 tick 计数，`GetTickCount64 - dwTime` 即空闲毫秒数。分析沙箱在自动化回放时该值长期等于启动以来的全部时长；但注意 ANY.RUN 一类平台会注入模拟鼠标轨迹，此时空闲时间会周期性归零，判据退化为“点击位置分布是否呈直线/固定点”。

时间加速是另一类强信号：沙箱为缩短分析时间会 hook `Sleep`/`NtDelayExecution` 或直接改 `KUSER_SHARED_DATA` 的时间字段。检测方法是双源比对——用 `Stopwatch`（`QueryPerformanceCounter`）与墙钟 `UtcNow` 同时测一次 `Start-Sleep -Seconds 5`，若墙钟前进 5 秒而计数器只走 0.2 秒（或反之），说明时间源被改写。

```powershell
$wall0 = [datetime]::UtcNow; $sw = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Seconds 5
$sw.Stop()
'wall={0:N2}s sw={1:N2}s' -f ([datetime]::UtcNow-$wall0).TotalSeconds, $sw.Elapsed.TotalSeconds
Add-Type @"
using System;using System.Runtime.InteropServices;
public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
public class Idle { [DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref LASTINPUTINFO p); }
"@
$i = New-Object LASTINPUTINFO; $i.cbSize = 8
[void][Idle]::GetLastInputInfo([ref]$i)
'idle_sec={0}' -f [int](([Environment]::TickCount64 - $i.dwTime)/1000)
```

### 网络出口：MAC OUI、DNS 后缀与云 ASN

物理网卡 MAC 的 OUI 是最廉价的一层：`00:0C:29`、`00:50:56` 属 VMware，`08:00:27` 属 VirtualBox（PCS Systemtechnik），`00:15:5D` 属 Microsoft Hyper-V，`52:54:00` 属 QEMU/KVM，`02:42` 属 Docker 网桥。`Get-NetAdapter -Physical` 只列物理端口，能过滤掉 VPN 与虚拟交换机；容器场景改用 `ip link` 看 `veth` 对。

DNS 侧看三件事：`Get-DnsClientGlobalSetting` 的 `SuffixSearchList` 是否含 `localdomain`；`Resolve-DnsName` 对任意外部域名是否恒返回 `0.0.0.0`/`127.0.0.1`（FakeNet-NG、INetSim 的典型应答）；`Tcpip\Parameters` 的 `NameServer` 是否指向 `10.x`/`192.168.x` 内网地址。三者任一命中说明网络被完全接管，此时“回连失败”不能反证载荷有问题。

云沙箱的出口 IP 归属公有云 ASN，反查 PTR 常见 `*.cloudapp.azure.com`、`*.compute.amazonaws.com`、`*.googleusercontent.com`。这条判据只能由服务端用，样本内做需要额外请求，反而增加噪声；更实用的是看 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 的 `ProxyEnable`/`ProxyServer`，企业代理与分析网关都会在这里留痕。

### 反指纹对抗：把检测摊到执行链上

集中式检测（进 `main` 先跑 30 项、任一命中就 `ExitProcess`）是最差形态：沙箱的行为评分会把“短时间内大量枚举注册表与硬件信息”本身标成恶意，而且一旦某项在真机误报，整个载荷静默。工程上的做法是**分散 + 惰性 + 加权**：把探测拆到不同阶段（初始化、首次网络失败、空闲 5 分钟后、第二次心跳），每项独立记分，阈值触发降级行为而不是直接退出。

分散还带来可观测性上的好处：`RegQueryValueEx` 单次调用在 ETW 与 EDR 侧几乎无感，但同一进程在 1 秒内连续读取 BIOS、磁盘枚举、PCI 枚举三个位置，会形成极强的时间聚集特征。把三次读取间隔拉到分钟级，并把其中一次改成读文件系统（`C:\Windows\System32\drivers\etc\hosts` 的修改时间），可以显著降低聚集度。

第三条原则是“用无特权 API”。`GetSystemFirmwareTable` 读 SMBIOS 原始表、`NtQuerySystemInformation` 的 `SystemFirmwareTableInformation` 类、`GetAdaptersAddresses` 都不需要管理员；而 `SetupDiGetDeviceRegistryProperty`、`WMI` 查询在受限令牌下可能失败，失败本身也是特征。选 API 时优先选调用面小、返回结构简单的。

### 检测侧：这些读取在日志里留下什么

Sysmon 不记录注册表**读**，只记录写（事件 12/13/14），所以硬件指纹读取在 Sysmon 视角是空白的——这是攻方为数不多的结构性优势。但 EDR 的用户态 hook 会拦 `RegQueryValueExW`/`NtQueryValueKey` 并做序列评分，Defender 的行为监控（`Behavior:Win32/*` 规则族）也会把“进程创建后立即枚举硬件信息且无用户交互”作为启发式输入。

文件与进程侧仍有痕迹：Sysmon 事件 1 记录进程创建时的 `CommandLine`、`ParentImage`、`IntegrityLevel`，事件 11 记录落地文件（如写出的基线 JSON），事件 22 记录 DNS 查询。若样本把指纹结果写到 `%TEMP%`，事件 11 会显示一个刚创建就以 `.json`/`.dat` 结尾的小文件，且同目录下已有分析器日志——这个组合比任何单项都更能说明“样本在给自己做环境判定”。

研究沙箱的反制设计集中在三层：固件层用 `VBoxHardenedLoader`/`VMwareCloak` 清洗 SMBIOS、ACPI、PCI 与驱动服务名；交互层注入模拟鼠标与窗口切换，让空闲时间与前台窗口分布接近真人；时间层 hook `GetTickCount`、`NtQuerySystemTime`、`Sleep` 让长时间等待瞬时完成。对应的检测方也在升级：双源计时、`QueryPerformanceCounter` 频率校验、进程启动瞬间的模块加载顺序，都是为拆穿第三层而设计的。

## 攻击链与解题流程

### Step 1 在可控真机采基线
**目的**：得到一组“正常值”，避免把开发机的 VBS、云桌面的虚拟网卡误判成沙箱。
**命令**：

```powershell
$out = Join-Path $env:TEMP ('envfp-' + $env:COMPUTERNAME + '.json')
$bios = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction SilentlyContinue
$disk = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' -Name 0 -ErrorAction SilentlyContinue
$cs   = Get-CimInstance Win32_ComputerSystem
$os   = Get-CimInstance Win32_OperatingSystem
$rec = [pscustomobject]@{
  Host=$env:COMPUTERNAME; User=$env:USERNAME
  Model=$cs.Model; Vendor=$cs.Manufacturer
  MemGiB=[math]::Round($cs.TotalPhysicalMemory/1GB,2)
  Hypervisor=$cs.HypervisorPresent
  BIOS=$bios.SystemBiosVersion; Board=$bios.BaseBoardManufacturer
  Disk0=$disk.'0'; Boot=$os.LastBootUpTime; Install=$os.InstallDate
}
$rec | ConvertTo-Json | Set-Content -Encoding utf8 $out
$rec
```

**失败分支**：`Get-CimInstance` 报 `Invalid class` 或 `Access is denied` 说明 WMI 服务被停或镜像被精简，回退 `wmic path win32_computersystem get /format:list` 与 `systeminfo`；再失败就直接 `reg query` 三个注册表位置，只靠注册表也能完成 Step 2。

### Step 2 判定虚拟化层
**目的**：用 CPUID 与设备厂商 ID 这两个用户态不可伪造的源，确定“是否虚拟机”，再区分“虚拟机”与“分析沙箱”。
**命令**：

```powershell
# Coreinfo 需提前放到本地；-v 打印 hypervisor 厂商与特性
& "$env:TEMP\Coreinfo64.exe" -v
reg query "HKLM\HARDWARE\DESCRIPTION\System\BIOS" /v SystemBiosVersion
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' |
  Where-Object { $_.PSChildName -match '^VEN_(15AD|80EE|1AF4|1234)' } |
  Select-Object -First 5 -ExpandProperty PSChildName
Get-CimInstance Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning
```

**失败分支**：`Coreinfo64.exe` 缺失或被杀软拦截时，退到 `Get-CimInstance Win32_ComputerSystem` 的 `HypervisorPresent` 与 `systeminfo` 末尾的 “Hyper-V Requirements” 段；若 `HypervisorPresent=True` 但 `VirtualizationBasedSecurityStatus=2` 且设备厂商 ID 干净，按“物理机开 VBS”处理，不要判成沙箱。

### Step 3 判定分析器账户与组件
**目的**：识别 Windows Sandbox/MDAG 容器、Sandboxie 注入、VMware/VirtualBox Guest 组件这三类最常见分析环境。
**命令**：

```powershell
whoami /user
whoami /priv | Select-String 'SeDebugPrivilege|SeShutdownPrivilege'
Get-Service | Where-Object { $_.Name -match '^(vmci|vmhgfs|VMTools|VBoxGuest|VBoxSF|VBoxMouse|QEMU-GA|SbieSvc)$' } |
  Format-Table Name,Status,StartType
Get-ChildItem C:\Users -Directory | Select-Object Name,LastWriteTime
Get-Process | Where-Object { $_.Modules.ModuleName -contains 'SbieDll.dll' } | Select-Object Id,ProcessName
```

**失败分支**：`Get-Process -Module` 在 32 位进程上会抛 `Access denied`，改用 `Get-Process -Id <pid> | Select-Object -ExpandProperty Modules` 逐进程试或在 64 位 PowerShell 里加 `-IncludeUserName`；`SbieSvc` 不存在但仍怀疑 Sandboxie 时，查 `HKLM\SYSTEM\CurrentControlSet\Services\SbieDrv` 与 `C:\Program Files\Sandboxie\SbieDll.dll` 的签名。

### Step 4 交互与时间侧验证
**目的**：确认有没有真人操作、时间是否被加速，避免把“无人值守的真机 CI”误判为沙箱。
**命令**：

```powershell
$samples = 0..5 | ForEach-Object {
  $p = [System.Windows.Forms.Cursor]::Position 2>$null
  if (-not $p) { Add-Type -AssemblyName System.Windows.Forms; $p = [System.Windows.Forms.Cursor]::Position }
  Start-Sleep -Seconds 10
  [pscustomobject]@{ T=(Get-Date).ToString('HH:mm:ss'); X=$p.X; Y=$p.Y }
}
$samples | Format-Table
"idle_min={0:N1}" -f ((Get-CimInstance Win32_PerfFormattedData_PerfOS_System).SystemUpTime/60)
```

**失败分支**：`System.Windows.Forms` 在 Server Core 上加载失败，退回 P/Invoke `GetCursorPos`；若鼠标位置在 60 秒内完全不变但前台窗口在切换，说明是脚本化交互而非真人，仍按分析环境记分。

### Step 5 决策与回归验证
**目的**：根据命中项决定载荷行为（继续/延迟/降级），并证明改动没有破坏本地触发。
**命令**：

```powershell
$base = Get-Content (Join-Path $env:TEMP 'envfp-<真机名>.json') -Raw | ConvertFrom-Json
$now  = Get-Content (Join-Path $env:TEMP 'envfp-<目标名>.json') -Raw | ConvertFrom-Json
Compare-Object `
  ($base.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) `
  ($now.PSObject.Properties  | ForEach-Object { "$($_.Name)=$($_.Value)" }) |
  Format-Table SideIndicator,InputObject -AutoSize
```

**失败分支**：本地复跑也不触发，说明问题在载荷而不是环境，回到崩溃转储与退出码；沙箱仍不触发但本地正常，说明命中的是 AV 而非沙箱——查 `Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20` 里的 1116/1117，再用 `MpCmdRun.exe -Scan -ScanType 3 -File <样本>` 复现。

## 常见变体与绕过

1. **只读 SMBIOS 就下结论** → 遇到 `VBoxHardenedLoader`/`VMwareCloak` 清洗过的镜像时全部返回真机值 → 与主线差异：必须加 CPUID 与 PCI 枚举两条独立证据链。
2. **只用 CPUID hypervisor 位** → Win11 24H2 默认开 VBS，物理机同样返回 `Microsoft Hv` → 差异：需要用 `Win32_DeviceGuard` 的 `SecurityServicesRunning` 做二次过滤。
3. **进程/服务名黑名单** → Sandboxie 通过 `SbieDll.dll` 注入宿主进程，进程名仍是 `notepad.exe` → 差异：改查模块列表与 `SbieDrv` 驱动，而不是进程名。
4. **文件路径黑名单**（`C:\agent`、`C:\sandbox`）→ 沙箱可换盘符、换目录名 → 差异：改看服务 `ImagePath` 指向的 DLL 签名主体是否为 VMware/Oracle。
5. **鼠标/键盘交互判据** → ANY.RUN 类平台注入模拟轨迹 → 差异：退化为“轨迹是否呈直线、点击间隔是否恒定”，并叠加剪贴板与前台窗口标题分布。
6. **时间加速检测** → 沙箱 hook `Sleep`/`NtDelayExecution` 让长等待瞬时返回 → 差异：用 `QueryPerformanceCounter` 与墙钟双源比对，单源会被一起 hook。
7. **网络解析失败即判沙箱** → 断网真机、内网隔离环境同样失败 → 差异：先看 `Get-NetAdapter` 的 `MediaConnectionState` 与默认网关是否存在。
8. **固定容量阈值**（内存 < 4 GiB、磁盘 < 60 GiB）→ 云沙箱已给 8–16 GiB → 差异：改用“容量与机型年代矛盾”这类内部一致性判断。
9. **布尔 OR 组合**（任一命中即退出）→ 单项误报导致整体静默，且给沙箱评分提供强特征 → 差异：改加权评分 + 延迟 300 秒再决策。
10. **把检测放在首次网络失败后** → 沙箱普遍阻断出网而真机不阻断，该事件比“启动时枚举硬件”稳定得多 → 差异：把主判据从静态属性移到运行时事件。

## 工具与脚本模板

- **Pafish**（0.6.x）— 逐项探测虚拟化、调试器、沙箱痕迹并打印命中项 — 关键参数：`pafish.exe -v` 只列结果不弹窗。
- **al-khaser** — 覆盖 VM/沙箱/AV/调试器/反汇编器的检测项集合，可当“沙箱特征词典”用 — 关键参数：`al-khaser.exe --no-wait`、`/log`。
- **VMwareCloak** — 改写 VMware 的 SMBIOS、ACPI、PCI 与驱动名，研究“硬件层伪装后的可检测面” — 关键参数：需管理员与重启，`-h` 查看分项开关。
- **VBoxHardenedLoader** — 清理 VirtualBox 的驱动、服务、注册表与 DMI 痕迹 — 关键参数：`VBoxHardenedLoader.exe -install`，卸载用 `-uninstall`。
- **Coreinfo（Sysinternals）** — 打印 CPUID、hypervisor 厂商串、缓存与 NUMA — 关键参数：`coreinfo64.exe -v`。
- **Autoruns（Sysinternals）** — 列出分析器自启项与 Guest 组件 — 关键参数：`autorunsc64.exe -a * -h -s -nobanner -accepteula`。
- **Process Explorer** — 看进程模块与签名，识别 `SbieDll.dll`、`vmhgfs.dll` 注入 — 关键参数：`Ctrl+D` 看 lower pane 的模块视图。
- **TCPView** — 观察回连是否被重定向到内网分析网关 — 关键参数：按 Remote Address 排序看是否集中在同一 `/24`。
- **FakeNet-NG** — 模拟 DNS/HTTP/TLS 应答，构造“解析恒失败”的实验环境 — 关键参数：`fakenet.exe -f config.ini`，配置里改 `DnsResponse`。
- **INetSim** — Linux 侧网络模拟，配合 KVM 做对照实验 — 关键参数：`inetsim --config /etc/inetsim/inetsim.conf`。
- **CAPE Sandbox** — 自建分析环境，验证某个指纹是否能被自家沙箱复现 — 关键参数：`cuckoo.py -d <vm> -t <sample> --memory`。
- **Wireshark** — 判断 DNS 应答是否为 `0.0.0.0`、TLS 证书是否为自签 — 关键参数：过滤器 `dns.flags.rcode != 0 || tls.handshake.type == 11`。
- **`Get-WinEvent`** — 读 Defender 1116/1117 区分“AV 拦截”与“环境识别” — 关键参数：`-LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 50`。

指纹采集脚本（PowerShell，读注册表与 CIM，输出加权评分与逐项证据；输入无需参数，输出 JSON 便于与基线比对）：

```powershell
function Get-EnvFingerprint {
  [CmdletBinding()] param([int]$Threshold = 3)
  $hits = New-Object System.Collections.Generic.List[object]
  function Add([string]$id,[int]$w,[string]$ev){ $hits.Add([pscustomobject]@{Id=$id;Weight=$w;Evidence=$ev}) }

  $bios = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction SilentlyContinue
  if ($bios.SystemBiosVersion -match 'VBOX|BOCHS|SeaBIOS|VMware') { Add 'bios' 2 $bios.SystemBiosVersion }
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
  if ($cs.Model -match 'Virtual|VMware|VirtualBox|KVM') { Add 'model' 1 $cs.Model }
  if ($cs.HypervisorPresent) { Add 'hv' 1 'HypervisorPresent=True' }
  $disk = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' -Name 0 -ErrorAction SilentlyContinue).'0'
  if ($disk -match 'VEN_(VMWARE|VBOX|QEMU)') { Add 'disk' 2 $disk }
  if ($env:USERNAME -eq 'WDAGUtilityAccount') { Add 'acct' 3 'WDAGUtilityAccount' }
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
  if ($os -and ((Get-Date) - $os.LastBootUpTime).TotalSeconds -lt 600) { Add 'boot' 1 "$($os.LastBootUpTime)" }
  $dns = (Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue).SuffixSearchList -join ';'
  if ($dns -match 'localdomain') { Add 'dns' 1 $dns }

  $score = ($hits | Measure-Object -Property Weight -Sum).Sum
  [pscustomobject]@{
    Host=$env:COMPUTERNAME; Score=[int]$score; Verdict=if($score -ge $Threshold){'likely-analysis-env'}else{'inconclusive'}
    Hits=$hits
  }
}
Get-EnvFingerprint -Threshold 4 | ConvertTo-Json -Depth 4
```

把输出重定向到 `%TEMP%\fp-<hostname>.json`，再用 Step 5 的 `Compare-Object` 与真机基线对比；`Weight` 可按自己环境的误报情况调，`Threshold` 建议先设 4 再逐步下调。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 用 `HypervisorPresent` 单独判定虚拟机 | Win11 24H2 物理机返回 `True` | `Get-CimInstance Win32_DeviceGuard \| select VirtualizationBasedSecurityStatus`，为 2 说明是 VBS 而非分析沙箱 |
| 只看 `Model` 字符串 | 伪装后可任意伪造 | `reg query "HKLM\HARDWARE\ACPI\DSDT"` 看 OEM ID 是否为 `VBOX__`/`BOCHS` |
| 把 `DESKTOP-XXXXXXX` 主机名当沙箱 | 所有 Win10/11 真机都是该格式 | `whoami /user` 看 SID 后缀是否为 1001，再叠加启动时长 |
| 依赖 `MALTEST` 一类旧账户名 | 新沙箱改为随机用户名 | `Get-ChildItem C:\Users` 看目录数与 `LastWriteTime` 是否同一分钟创建 |
| 用 32 位 PowerShell 读注册表 | 被 WOW64 重定向到 `Wow6432Node`，读不到 BIOS 值 | 改 `C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe` |
| 单源测时间加速 | `Sleep` 与 `GetTickCount` 被一起 hook，差值仍为 0 | 同时用 `QueryPerformanceCounter`、`UtcNow`、`[Environment]::TickCount64` 三源 |
| 把解析失败当沙箱铁证 | 真机断网、内网 DNS 污染同样解析失败 | `Resolve-DnsName www.microsoft.com -Server 8.8.8.8` 对照，再 `Test-NetConnection 1.1.1.1 -Port 443` |
| 认为 `Get-CimInstance` 一定能用 | 精简镜像报 `Invalid class`、WMI 服务被停 | `Get-Service Winmgmt` + `wmic os get caption` 双路验证 |
| 指纹结果写盘后忘记清理 | `%TEMP%` 留下带主机名的 JSON，成为溯源证据 | 写完立即删除并核对 `Get-ChildItem $env:TEMP -Filter 'fp-*.json'` 为空 |

## 进阶方向

1. **SMBIOS 表结构层**：直接解析 `GetSystemFirmwareTable('RSMB')` 返回的原始表，比读注册表更难被“只改注册表”的伪装骗过，需要读 SMBIOS 3.x 规范的 Type 0/1/2/4 结构。
2. **硬件时间线的因果一致性**：把 `InstallDate`、`ntoskrnl.exe` 的 `LastWriteTime`、`Win32_OperatingSystem.LastBootUpTime`、事件日志最老记录时间放在一条时间轴上，异常往往出现在“四者不成序”。
3. **虚拟化逃逸层的差异**：读 `Hyper-V TLFS` 与 VMware 的 backdoor 端口（`0x5658`、`VX` 魔数）行为差异，理解为什么 hypervisor 层的探测最难伪造。
4. **分析平台的反制演进**：读 CAPE 与 DRAKVUF 的配置项，理解“沙箱如何看自己是否被识别”，再反推哪些指纹将持续有效。

## 参考来源

- [MITRE ATT&CK T1497 Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/) （访问于 2026-12-13）
- [MITRE ATT&CK T1497.001 System Checks](https://attack.mitre.org/techniques/T1497/001/) （访问于 2026-12-13）
- [Pafish - anti-VM/anti-sandbox test suite](https://github.com/a0rtega/pafish) （访问于 2026-12-13）
- [al-khaser - anti-VM and anti-debugging test collection](https://github.com/LordNoteworthy/al-khaser) （访问于 2026-12-13）
- [FakeNet-NG - network simulation for malware analysis](https://github.com/mandiant/flare-fakenet-ng) （访问于 2026-12-13）
- [VMwareCloak - VMware SMBIOS/ACPI cloaking](https://github.com/hzqst/VMwareCloak) （访问于 2026-12-13）
- [Sysinternals Coreinfo](https://learn.microsoft.com/en-us/sysinternals/downloads/coreinfo) （访问于 2026-12-13）
- [Hyper-V Top Level Functional Specification](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/tlfs) （访问于 2026-12-13）
- [CAPEv2 - malware configuration and payload analysis](https://github.com/kevoreilly/CAPEv2) （访问于 2026-12-13）
