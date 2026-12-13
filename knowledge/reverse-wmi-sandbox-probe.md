---
title: "CTF Reverse - WMI 沙箱指纹探针"
categories: ["reverse"]
topics:
  - "root\\cimv2 关键类与字段语义"
  - "wmic 移除后的 CIM 替代路径"
  - "WMI 查询在 ETW 与进程侧的可见性"
  - "沙箱返回值的强弱特征与交叉验证"
signals:
  - "样本里出现 Win32_ComputerSystem 之类的类名常量"
  - "导入表含 wbemuuid 或使用 IWbemLocator 的 CLSID"
  - "运行期 wmiprvse.exe 首次被拉起"
  - "wmic.exe 调用在 24H2 上直接失败"
  - "ETW 出现 WMI-Activity 5859/5860 成对事件"
  - "GetSystemFirmwareTable 以 RSMB 签名读取原始 SMBIOS"
load_when: "样本在启动阶段读取硬件与系统信息、或需要在沙箱里解释一条 WMI 查询链为什么被记录时加载本文"
---

# CTF Reverse - WMI 沙箱指纹探针
> **适用版本**：Windows 10 21H2–22H2、Windows 11 22H2/23H2/24H2（26100）；`root\cimv2` 类结构在这些构建上保持稳定，变化集中在客户端工具是否预装
> **最后更新**：2026-12-14
> **覆盖**：WMI/CIM 通道上的沙箱指纹查询项、客户端的可见性（ETW 与进程）、沙箱典型返回值、与注册表及原始 SMBIOS 的交叉验证；不覆盖远程 WMI 横向与永久事件订阅
> **参考**：Microsoft WMI 文档、Win32_ComputerSystem 等 CIM 类参考、GetSystemFirmwareTable 文档、MITRE ATT&CK T1497.001
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 的分工是「指纹清单与组合判据 vs 单一数据通道的查询细节」——该文给出应当采集哪些维度、阈值与加权，本文只回答「这些值怎么通过 WMI 取到、取的时候留下什么」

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

WMI 探针的取证有两个方向：静态看「样本会不会查 WMI」，动态看「查的时候留下了什么」。前五条偏静态，后五条偏运行期。

1. **字符串里出现 `Win32_ComputerSystem`、`Win32_BIOS`、`Win32_DiskDrive` 这类类名**
   这些字符串几乎只可能来自 WMI 查询，是逆向前最直接的锚点；注意 WQL 语句常被拆成两段拼接，单看一段可能不完整。
   下一步：`rabin2 -z` 或 `strings -el` 搜 `Win32_`，同时搜 `WQL`、`SELECT * FROM`。

2. **导入表含 `wbemuuid.lib` 的符号（`CLSID_WbemLocator`、`IID_IWbemServices`）**
   这是 COM 直调 WMI 的固定痕迹；用 `WbemScripting.SWbemLocator` 的脚本宿主则表现为注册表 COM 激活。
   下一步：`dumpbin /imports` 过滤 `wbem`、`ole32`、`oleaut32`。

3. **出现 `ROOT\CIMV2` 或 `root\cimv2` 字符串**
   `IWbemLocator::ConnectServer` 的 `strNamespace` 参数；部分样本会做大小写变形以躲字符串扫描。
   下一步：`strings` 不区分大小写搜 `cimv2`，再看是否紧邻类名常量。

4. **样本调用了 `wmic.exe` 子进程**
   Win11 24H2 起 `wmic` 默认不预装，这类样本在这类宿主上会直接「找不到命令」而走进自身的失败分支——反而是行为差异点。
   下一步：`CreateProcess` 的参数串里找 `wmic`，同时检查 `System32\wbem\wmic.exe` 是否存在。

5. **导入 `GetSystemFirmwareTable` 或 `EnumSystemFirmwareTables`**
   这是绕开 WMI 直读 SMBIOS/ACPI 的路线，特征与 WMI 完全不同：没有任何 WMI 字符串，但会带 `RSMB`、`ACPI`、`FIRM` 这四个字节常量。
   下一步：`strings -a` 搜 `RSMB`，命中即按 SMBIOS 结构解析。

6. **运行期 `wmiprvse.exe` 被拉起**
   本机第一次执行 WMI 查询时由 `svchost` 启动该进程（`C:\Windows\System32\wbem\wmiprvse.exe`），之后常驻复用；冷启动场景下这是很强的信号。
   下一步：Procmon 过滤 `Process Start` 且 `Path` 含 `wbem`，或看 Security 4688 的父进程。

7. **ETW 出现 `Microsoft-Windows-WMI-Activity` 的 5859/5860 成对事件**
   5859 是操作开始、5860 是操作结束，两者用 `OperationId` 关联；5860 里带 `ClientProcessId`、`ClientMachine`、类名与结果码。
   下一步：`wpr` 或 `logman` 采集该 provider，或直接看 `Microsoft-Windows-WMI-Activity/Operational` 通道（默认关闭）。

8. **`Win32_ComputerSystemProduct.UUID` 有规律前缀**
   VMware 产物常见 `564D` 开头，QEMU/KVM 常见 `03000200` 之类的模板值，VirtualBox 常见全零或固定串；这个字段在很多模板镜像里从未随机化。
   下一步：`Get-CimInstance Win32_ComputerSystemProduct | Select UUID`，与 `Win32_ComputerSystem.Manufacturer` 对照。

9. **`Win32_DiskDrive.Model` 含厂商虚拟磁盘名**
   `VMware Virtual S`、`VBOX HARDDISK`、`QEMU HARDDISK`、`Msft Virtual Disk` 都是模板化字符串；真实机器上是具体型号。
   下一步：`Get-CimInstance Win32_DiskDrive | Select Model,Size,SerialNumber`。

10. **`Win32_VideoController.CurrentHorizontalResolution` 固定为 1024 或 800**
    这是无交互沙箱最稳定的显示面特征，且 WMI 与 GDI 两条路都能取到（详见显示指纹一篇）。
    下一步：与 `Win32_DesktopMonitor.ScreenWidth` 对照，两者不一致说明被挂钩过。

## 核心知识点

### 命名空间与类目拓扑

- 唯一入口是 `root\cimv2`：`IWbemLocator::ConnectServer(L"ROOT\\CIMV2", ...)` 拿到 `IWbemServices`，再 `ExecQuery` 执行 WQL。类不是「硬件驱动」，而是 CIM 模式（`.mof`）定义的静态映射，值在查询时由 provider 现算。
- 硬件身份四件套：`Win32_ComputerSystem`（Manufacturer/Model/TotalPhysicalMemory/NumberOfLogicalProcessors）、`Win32_BIOS`（Manufacturer/SerialNumber/SMBIOSBIOSVersion/ReleaseDate）、`Win32_BaseBoard`、`Win32_ComputerSystemProduct`（UUID/Vendor/Version）。四个类的取值来自同一份 SMBIOS，所以彼此自洽——伪造必须整体一致，只改一个会立刻露。
- 存储面：`Win32_DiskDrive`（Model/Size/InterfaceType/SerialNumber）、`Win32_LogicalDisk`（Size/FreeSpace）、`Win32_PhysicalMemory`（Capacity/Speed/PartNumber）。
- 外设面：`Win32_VideoController`、`Win32_DesktopMonitor`、`Win32_SoundDevice`、`Win32_PnPEntity`（摄像头走 `PNPClass='Camera'`）、`Win32_Battery`。无交互沙箱在这几类上通常直接返回空集，空集本身就是判据。
- 上层的 `Get-CimInstance` 与 `Get-WmiObject` 都只是这些 COM 接口的包装；`Get-WmiObject` 只存在于 Windows PowerShell 5.1，PowerShell 7 里已被移除。

### wmic 移除后的替代路径

- `wmic` 自 Windows 10 21H1 起转为按需功能（Feature on Demand），Windows 11 24H2 起默认不再预装；调用失败的返回是「不是内部或外部命令」而不是权限错误，容易被误判成执行链断裂。
- 首选替代是 `Get-CimInstance`：本机查询默认走 DCOM 而非 WinRM，不产生 5985/5986 流量；跨机才需要 `-ComputerName` 或 `New-CimSession`。
- 需要「最像正常管理脚本」时用 `Get-CimInstance -ClassName Win32_ComputerSystem`；需要「最少 PowerShell 痕迹」时直接走 COM（`CoCreateInstance` + `ConnectServer`），代价是要自己管理 `VARIANT` 与安全上下文。
- `wmic` 的输出格式（`/format:list`）与 CIM 对象不同，历史上的解析代码迁到 CIM 后常因字段名大小写或 `UInt64` 转字符串而算错。

### 可见性：ETW、进程与日志

- `Microsoft-Windows-WMI-Activity` 是内核到用户态的公共 provider：5857（provider 启动）、5858（操作失败）、5859（操作开始）、5860（操作结束，含类名、`ClientProcessId`、`ClientMachine`、结果码）、5861（永久订阅注册）。
- 该 provider 的 `Operational` 通道默认关闭，但 EDR 直接消费 ETW 会话，关通道不影响它们看到 5859/5860——所以「关日志」不是绕过手段。
- 5859/5860 用 `OperationId` 关联；只看 5860 会丢掉「查询发起后被杀」的场景。
- 进程侧：`wmiprvse.exe` 首次拉起是低噪声环境里的强信号，之后复用；`Win32_Process` 查询不会额外拉进程，但会命中同一 provider。
- 与注册表直读相比，WMI 的代价就是这三条：类名常量、`wmiprvse`、ETW 事件对。注册表路径读取只留下 `RegOpenKey` 与文件访问，ETW 面小得多。

### 沙箱典型返回值与强弱分层

- 强特征（单条即可判定）：`Win32_ComputerSystem.Manufacturer` 为 `VMware, Inc.`/`innotek GmbH`/`QEMU`/`Microsoft Corporation` 且 `Model` 含 `Virtual`；`Win32_DiskDrive.Model` 为虚拟磁盘名；`Win32_ComputerSystemProduct.UUID` 命中已知模板前缀。
- 中特征（需两条以上）：`TotalPhysicalMemory` ≤ 2 GiB 且 `NumberOfLogicalProcessors` ≤ 2；系统盘 `Size` 在 40–80 GiB 之间且 `FreeSpace` 接近总量；`InstallDate` 与 `LastBootUpTime` 相隔很近。
- 弱特征（只做加权）：`Win32_SoundDevice` 为空、`Win32_Battery` 为空、`Win32_PnPEntity` 里没有摄像头、`Win32_VideoController` 分辨率固定。
- 反例：部分评测机是真实硬件 + 新建账户，硬件面全部正常，此时只能靠用户画像与显示面（见沙箱指纹总表）判断，不要硬套厂商串。
- 组合原则：硬件强特征 ∧ 显示弱特征 ∧ 用户画像空，三者同时成立时误判率最低；只命中硬件一条时，要求用注册表路径复核。

### 交叉验证：注册表与原始 SMBIOS

- 注册表镜像：`HKLM\HARDWARE\DESCRIPTION\System\BIOS` 下 `SystemManufacturer`/`SystemProductName`/`BIOSVendor`/`BaseBoardManufacturer` 与 WMI 四件套同源；`HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` 是部分驱动的另一份缓存。
- 磁盘枚举：`HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum\0` 的值形如 `SCSI\Disk&Ven_VMware_&Prod_VMware_Virtual_S`，这一条几乎不会被虚拟化层抹掉，是磁盘面的可靠复核点。
- 完全绕开 WMI 的路线：`GetSystemFirmwareTable('RSMB', 0)` 直接拿原始 SMBIOS 表，头部为 `Used20CallingMethod/MajorVersion/MinorVersion/DmiRevision/Length`，之后是 `Type/Length/Handle` 结构链；Type 0 是 BIOS，Type 1 是 System，Type 2 是 Baseboard，Type 4 是 Processor。
- 直读的代价是必须自己解析字符串表（结构里存的是索引，不是指针），但换来零 WMI 字符串、零 `wmiprvse`、零 5859 事件。

### 时效性：当前版本窗口与失效分层

- 当前窗口：Win10 21H2–22H2、Win11 22H2–24H2 上 `root\cimv2` 的类与字段完全一致，查询代码不需要按构建分支；需要分支的只有客户端工具是否存在。
- `wmic` 已进入失效分层：24H2 默认不预装，靠它取数的样本在这类宿主上无法完成探针，失败分支会被误读成「沙箱拒绝执行」。
- `Get-WmiObject` 在 PowerShell 7 上不存在，脚本只要声明 `#requires -Version 7` 就会整段失效；迁移到 `Get-CimInstance` 是唯一稳定解。
- 检测侧在收紧：2024–2026 的 EDR 普遍把「5859/5860 里的类名组合」当规则输入（硬件四件套 + 外设空集同时出现是很强的模板判据），单纯换 API 已经不能降噪，必须换成注册表或 RSMB 直读。
- 未变的底层：WMI 的 provider 语义与 SMBIOS 数据源这几年没变，所以「从一个通道取到的值」仍可用来验证「另一个通道的值是否被挂钩」。

## 攻击链与解题流程

### Step 1 静态确认探针形态

**目的**：在跑样本之前确定它走的是 WMI、CIM 脚本还是 RSMB 直读。
**命令**：

```powershell
strings -a -n 6 .\sample.exe | Select-String -Pattern "Win32_|cimv2|RSMB|wbem"
dumpbin /imports .\sample.exe | Select-String -Pattern "wbem|ole32|sysinfoapi"
```

**失败分支**：只有类名没有 `cimv2` → 可能是脚本内嵌执行（PowerShell 反射），转到脚本层看；字符串被拆散 → 用 FLOSS 或运行时断点，别硬解静态串。

### Step 2 建立基线：干净机上先取一遍

**目的**：拿到「正常值长什么样」，否则无法判断沙箱返回值是否异常。
**命令**：在非虚拟化机器上跑工具节的 `wmi_fingerprint.ps1`，保存输出作为基线表。
**失败分支**：手上只有虚拟机 → 用 RSMB 直读的脚本取「固件层原始值」，与 WMI 值对照，先确认两条通道是否一致，再谈判据。

### Step 3 采集并合并多通道结果

**目的**：把硬件、存储、外设、显示四条面同时取到，避免单通道误判。
**命令**：同一台机器上依次跑 `Get-CimInstance Win32_ComputerSystem`、`Win32_DiskDrive`、`Win32_ComputerSystemProduct`、`Win32_VideoController`，再把注册表 `Disk\Enum` 与 `BIOS` 键的值一起打印。
**失败分支**：某类返回空集 → 先区分「没有该设备」与「provider 报错」，用 `Get-CimInstance -Class X -ErrorAction Continue` 看错误码，`0x80041010` 是类无效。

### Step 4 解释可见性代价

**目的**：判断这条探针会不会在目标环境被抓。
**命令**：

```powershell
Get-WinEvent -ListLog Microsoft-Windows-WMI-Activity/Operational | Select IsEnabled
logman start wmi -p "{1418EF04-B0B4-4623-BF7E-F74CE7DCCC6A}" -o wmi.etl -ets
```

**失败分支**：采集为空但通道显示已启用 → provider 用了不同 GUID 或权限不足；采集到 5859 却没有 5860 → 查询被中断，说明进程在等待结果时被杀，这本身就是逃逸行为的证据。

### Step 5 与显示面、用户画像合并出结论

**目的**：把 WMI 结论降级为「一条证据」，交给组合判据做最终决定。
**命令**：把 Step 3 的输出与 `GetSystemMetrics(SM_CMONITORS)`、`GetSystemMetrics(SM_CXSCREEN)`、用户目录文件数一起汇总成一张表。
**失败分支**：硬件面完全正常但显示面单一 → 不要用硬件结论覆盖显示结论；两条结论冲突时以「更难伪造的那条」为准（通常是显示面与用户画像）。

## 常见变体与绕过

表中「代价与检测面」一列是这条变体在真实环境里的主要风险，不是实现难度。

| 变体 | 适用条件 | 与主线的差异 | 代价与检测面 |
| COM 直调 `IWbemLocator` | 需要最小字符串痕迹 | 不用 `wmic`/PowerShell，类名仍需常量 | `wbemuuid` 导入与 `wmiprvse` 拉起仍可见 |
| `Get-CimInstance` 脚本 | 目标是可执行 PowerShell 的环境 | 最像管理脚本，语法冗余少 | 命令行与 4104 脚本块日志 |
| `wmic.exe` 子进程 | 宿主为 24H2 之前 | 一行命令取全字段 | 24H2 直接失败；子进程创建是强信号 |
| 只查 `Win32_ComputerSystemProduct.UUID` | 需要最低噪声 | 单类单字段，代码量最小 | 单点判定误判率高，遇到已随机化模板就失效 |
| `GetSystemFirmwareTable('RSMB')` | 需要完全绕开 WMI | 自解析 SMBIOS，无 WMI 痕迹 | `RSMB` 常量与解析代码是静态特征 |
| 注册表 `Disk\Enum` + `BIOS` 键 | 只要磁盘/厂商两项 | 零 COM、零 provider | `RegOpenKey` 序列在注册表审计里可见 |
| `SetupAPI` 枚举设备实例 | 需要外设面（摄像头/音频） | 走 `SetupDiGetClassDevs` | 枚举行为与 PnP 日志 |
| 查询结果与注册表双向核对 | 需要抗挂钩 | 两通道取同一值再比对 | 代码量翻倍，任一通道被改都报差异 |
| 延迟到用户交互后再查 | 规避「启动即探测」规则 | 查询时机挪到消息循环之后 | 时间相关性仍是遥测点 |

## 工具与脚本模板

1. **wmic**（24H2 前）—— `wmic computersystem get manufacturer,model` 一行取硬件面，注意在 24H2 上默认不存在。
2. **Get-CimInstance**（PowerShell 7 内置）—— 当前唯一稳定的本机 WMI 客户端，`-ClassName` 与 `-Filter` 覆盖绝大多数查询。
3. **Get-WmiObject**（仅 PowerShell 5.1）—— 老脚本兼容层，迁移时注意 `UInt64` 与日期字段的类型差异。
4. **CIM Studio / wbemtest**（`wbemtest.exe` 自带）—— 交互式执行 WQL，确认类名与字段名拼写，排查 `0x80041010`。
5. **WMICodeCreator**（老工具）—— 生成 C# 直调 WMI 的样板，理解 `ConnectServer` 参数顺序很方便。
6. **Procmon** —— 过滤 `Process Start` 看 `wmiprvse.exe` 首次拉起，过滤 `RegOpenKey` 看注册表路线。
7. **wpr / logman** —— 采集 `Microsoft-Windows-WMI-Activity`，验证 5859/5860 是否成对。
8. **Event Viewer** —— `Applications and Services Logs → Microsoft → Windows → WMI-Activity → Operational`，默认关闭，需要手工启用。
9. **RWEverything / 硬件信息工具** —— 独立读取 SMBIOS，用来确认 WMI 值有没有被虚拟化层改写。
10. **Sysinternals Strings（`strings64.exe -u`）** —— 提取 UTF-16 类名常量，比通用 `strings` 更贴合 Windows 二进制。
11. **dumpbin /imports** —— 确认是否链接 `wbemuuid`、`ole32`、`sysinfoapi`。
12. **Python + ctypes** —— 直接调 `GetSystemFirmwareTable`，没有任何额外依赖，适合写只读体检脚本。

下面两个脚本都只读：第一个用 CIM 采集四类指纹并分级（会被 5859/5860 记录），第二个完全绕开 WMI 直读原始 SMBIOS 表（无 WMI 痕迹）。

```powershell
# wmi_fingerprint.ps1 —— 采集沙箱相关指纹并分级（只读）
$ErrorActionPreference = 'Stop'
# 已知虚拟化 MAC 前缀，取前 8 个字符（XX:XX:XX）
$vmOui = @{ '00:50:56'='VMware'; '00:0C:29'='VMware'; '00:05:69'='VMware'
            '08:00:27'='VirtualBox'; '52:54:00'='QEMU'; '00:15:5D'='Hyper-V'
            '00:16:3E'='Xen'; '00:1C:42'='Parallels' }

$cs  = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$disk = Get-CimInstance Win32_DiskDrive
$prod = Get-CimInstance Win32_ComputerSystemProduct
$vc   = Get-CimInstance Win32_VideoController

# 强特征：厂商/型号/磁盘名/UUID 模板，任一条命中即标记
$strong = @()
if ($cs.Manufacturer -match 'VMware|innotek|QEMU|Xen|Parallels|Microsoft Corporation' -and
    $cs.Model -match 'Virtual|VirtualBox|Standard PC|HVM') { $strong += "cs:$($cs.Manufacturer)/$($cs.Model)" }
if ($disk.Model -match 'Virtual|VBOX|QEMU|Msft Virtual') { $strong += "disk:$($disk.Model)" }
if ($prod.UUID -match '^564D|^0A0A0A0A|^03000200') { $strong += "uuid:$($prod.UUID)" }

# 中特征：内存与 CPU 极小、系统盘很小
$mid = @()
if ($cs.TotalPhysicalMemory -lt 2GB) { $mid += "ram:$([math]::Round($cs.TotalPhysicalMemory/1GB,1))G" }
if ($cs.NumberOfLogicalProcessors -le 2) { $mid += "cpu:$($cs.NumberOfLogicalProcessors)" }

# 弱特征：外设为空、分辨率单一
$weak = @()
if (-not (Get-CimInstance Win32_SoundDevice)) { $weak += 'no-sound' }
if (-not (Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Camera'")) { $weak += 'no-camera' }
if ($vc.CurrentHorizontalResolution -le 1024) { $weak += "res:$($vc.CurrentHorizontalResolution)x$($vc.CurrentVerticalResolution)" }

# MAC 前缀只作降噪，不作为判据
$mac = (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE').MACAddress
$oui = if ($mac) { $vmOui[$mac.Substring(0,8)] } else { $null }

[pscustomobject]@{
    Strong = ($strong -join '; ')
    Medium = ($mid -join '; ')
    Weak   = ($weak -join '; ')
    OuiHint = $oui
    BiosSerial = $bios.SerialNumber
} | Format-List
```
```python
# smbios_probe.py —— 绕开 WMI 直读原始 SMBIOS（只读，不做任何写入）
import ctypes
import struct

# 第一个参数是 DWORD，'RSMB' 按小端解释成整数
RSMB = struct.unpack("<I", b"RSMB")[0]
k32 = ctypes.windll.kernel32
k32.GetSystemFirmwareTable.restype = ctypes.c_uint32


def raw_table() -> bytes:
    """两次调用：先问需要多大缓冲区，再取数据。"""
    n = k32.GetSystemFirmwareTable(RSMB, 0, None, 0)
    if n == 0:
        raise OSError("RSMB table unavailable")
    buf = ctypes.create_string_buffer(n)
    k32.GetSystemFirmwareTable(RSMB, 0, buf, n)
    return bytes(buf)


def string_set(table: bytes, start: int) -> tuple[list[str], int]:
    """结构体之后是双 NUL 结尾的字符串表，结构里的索引从 1 开始。"""
    j, out = start, []
    while j + 1 < len(table) and not (table[j] == 0 and table[j + 1] == 0):
        k = table.index(b"\x00", j)
        out.append(table[j:k].decode("latin-1"))
        j = k + 1
    return out, j + 2


raw = raw_table()
# 头部 8 字节：Used20CallingMethod / Major / Minor / DmiRevision / Length
table = raw[8:8 + struct.unpack_from("<I", raw, 4)[0]]

i = 0
while i + 4 <= len(table):
    stype, slen = table[i], table[i + 1]
    if stype == 0x7F or slen < 4:          # End-of-table 或结构损坏
        break
    strings, i = string_set(table, i + slen)
    if stype in (0, 1, 2):                 # BIOS / System / Baseboard
        print(f"Type{stype}: {strings}")
```

两条通道对同一台机器给出不同厂商名时，说明其中一条被改写；这一步只做仲裁，不产生新判据。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| 24H2 上 `wmic` 直接报「不是内部或外部命令」 | 21H1 起为按需功能，24H2 默认不预装 | `Test-Path C:\Windows\System32\wbem\wmic.exe`；改用 `Get-CimInstance` |
| PowerShell 7 里 `Get-WmiObject` 不存在 | 该 cmdlet 只在 5.1 提供 | `$PSVersionTable.PSVersion` 确认版本，迁移到 CIM |
| `Get-CimInstance` 返回空集但设备确实存在 | 类无效或 provider 报错被吞 | `-ErrorAction Continue` 看错误码，`0x80041010` 表示类不存在 |
| 5859 有、5860 没有 | 查询在客户端被杀或超时中断 | 用 `OperationId` 关联，确认进程退出时间 |
| 通道启用后仍抓不到事件 | provider GUID 写错或会话权限不足 | 用 `logman query providers` 确认 GUID |
| WMI 与注册表值不一致 | 其中一条被挂钩或虚拟化层改写过 | 用 RSMB 直读取第三份数据做仲裁 |
| `TotalPhysicalMemory` 与实际不符 | 该字段是可用物理内存而非安装容量 | 对照 `Win32_PhysicalMemory.Capacity` 之和 |
| 磁盘 `Size` 是字符串型导致比较出错 | WMI 的 `UInt64` 在 PowerShell 里按字符串比较 | 显式 `[uint64]` 转换后再比 |
| 用 MAC 前缀单独判定沙箱 | 部分宿主机已随机化 MAC | 只作加权，必须与硬件或显示面组合 |

## 进阶方向

- WMI 查询与 ETW 5859 的时序相关性能否被用于「探针识别」：样本自己在查询后立刻判断是否被记录，属于检测对抗的反向利用（未验证）。
- `GetSystemFirmwareTable` 的 `RSMB` 与 `FIRM` 两个签名在不同固件上的返回差异，是否可用于区分物理机与嵌套虚拟化（未验证）。
- 通过 `IWbemServices::ExecMethod` 调用 provider 方法（而非查询属性）是否产生不同的 ETW 事件形态（未验证）。
- 远程 WMI 在 DCOM 与 WinRM 两条传输下的客户端指纹差异，可作为横向阶段的判别依据（不在本文覆盖范围）。

## 参考来源

- [WMI Start Page — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/wmisdk/wmi-start-page) （访问于 2026-12-14）
- [Win32_ComputerSystem class — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem) （访问于 2026-12-14）
- [Win32_BIOS class — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-bios) （访问于 2026-12-14）
- [Win32_DiskDrive class — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-diskdrive) （访问于 2026-12-14）
- [Win32_ComputerSystemProduct class — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct) （访问于 2026-12-14）
- [Get-CimInstance — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance) （访问于 2026-12-14）
- [GetSystemFirmwareTable — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable) （访问于 2026-12-14）
- [Virtualization/Sandbox Evasion: System Checks, T1497.001 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1497/001/) （访问于 2026-12-14）
- [About Event Tracing — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) （访问于 2026-12-14）
