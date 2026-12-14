---
title: CTF Forensics - 取证工具指纹对抗
categories: ["forensics"]
topics:
  - 反取证
  - 分析环境指纹
  - 沙箱与虚拟机检测
  - 符号缓存与版本探测
  - 证据缺口
signals:
  - 内存镜像或磁盘镜像里出现 volatility3、symbol_cache、windows.pslist 等工具自身字符串
  - windows.pslist 里 python.exe 派生 cmd.exe 且子进程秒退
  - windows.svcscan 出现 WinPmem、pmem、dumpit 类临时服务
  - BIOS 取值 innotek GmbH、VMware Virtual Platform、QEMU、KVM
  - 事件日志 5857/5858/5860/5861（WMI-Activity）对应 ComputerSystem 类查询
  - USN journal 中出现 *.json.xz 符号缓存文件的 FILE_CREATE 与 FILE_DELETE
  - bam\\State\\UserSettings 下有工具路径而文件已不存在
load_when: 题目给出内存或磁盘镜像并要求判断样本是否识别出取证环境、行为为何中途改道、探测动作又留下了哪些可比对的残留时加载
---

# CTF Forensics - 取证工具指纹对抗

> 适用版本：Volatility 3 2.x（文档坐标 2.29.0，2026-12 核对）· Windows 10 1809 – Windows 11 24H2 · ATT&CK T1497 场景
> 最后更新：2026-12-14
> 覆盖：分析工具指纹的四个面、样本侧的环境识别原语、行为改道与清理动作留下的矛盾点、检测侧三方对账补洞
> 参考：Volatility 3 文档（2.29.0）、ATT&CK T1497 及其子技术、Windows 内核共享数据与 CPUID 语义，见文末 7 条链接
> **边界**：插件与命令行用法归 `knowledge/misc-volatility3.md`，镜像内文件系统解析归 `knowledge/misc-sleuthkit.md`；本篇只写「攻击者怎么识别分析环境、怎么改行为、留下什么」，不重复那两篇的工具手册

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

反取证在本题材里的落点不是"删除文件"，而是"让分析员拿到一份不完整的、且自己知道不完整的证据"。先判断镜像里同时存在两套东西：样本的行为痕迹，和采集/解析工具自己的痕迹。后者是这类题的唯一入口。

| 你看到的痕迹 | 对应的攻击侧/分析侧动作 | 下一步验证 |
| --- | --- | --- |
| `windows.pslist` 里 `python.exe` 或 `vol.exe` 的父进程是 `explorer.exe`/`cmd.exe`，且时间点紧贴样本退出 | 分析员在样本主机上直接跑工具，工具进了镜像 | `windows.psscan` 找已退出进程体，`windows.cmdline` 看命令行 |
| `windows.svcscan` 出现 `WinPmem`、`pmem`、`DumpIt`、`avml` | 采集驱动被临时加载，服务键残留 | 查 `HKLM\SYSTEM\CurrentControlSet\Services\<名>` 的 `ImagePath` 与文件是否还在 |
| `banners` 与 `windows.info` 给出的内核补丁级别对不上符号表 | 符号表版本与实际内核不匹配，解析结果不可信 | 拿 `KernelBase`、`NtBuildLab` 反查是否同一 build |
| 内存里搜到 `volatility3/symbols/windows/*.json.xz` 路径串 | 符号缓存被写到了被采集的那台机器 | 与 `$UsnJrnl` 的 `FILE_CREATE` 记录交叉验证写入时间 |
| BIOS 值 `innotek GmbH`、`VMware, Inc.`、`QEMU`、`SeaBIOS` | 样本跑在虚拟机里，自查后会走良性分支 | 看 `HKLM\HARDWARE\DESCRIPTION\System\BIOS` 与磁盘型号是否同源 |
| 事件 5857/5858/5860/5861 且 Provider 为 WMI-Activity | `Get-CimInstance Win32_ComputerSystem` 一类探测 | 用 5860 的 ClientProcessId 回溯发起进程 |
| `WHOAMI.EXE`、`SYSTEMINFO.EXE`、`WMIC.EXE` 的 Prefetch 时间紧随样本首次执行 | 起手侦察，判定当前是不是分析机 | 注意 SSD 上可能根本没有 Prefetch，改用 Amcache/BAM |
| `bam\State\UserSettings\<SID>` 有工具路径但文件与 MFT 记录都没了 | 清理不完整，只删了二进制 | `$MFT` 里找记录号与 `$SI`/`$FN` 时间差 |
| uptime 与事件 6005/6009 推算的开机时刻矛盾 | 时钟被拨或被伪造（T1497.003 一类） | `KUSER_SHARED_DATA` 的 tick 与 `SystemTime` 交叉验证 |
| 出站日志里出现 `169.254.169.254`、内网分析机名、`msdl.microsoft.com` 的 NXDOMAIN/超时 | 探测请求外泄，工具指纹的另一种残留 | `windows.netscan` + 缓存 DNS 记录 + 邻近 ARTIFACT |

识别阶段只回答三个问题：镜像里有没有"分析工具"的痕迹、样本有没有做过环境判断、判断之后行为在哪里断掉。三个问题的答案都要落到可比对的时间戳上，否则无法与题目给的删除顺序对齐。

## 核心知识点

### 分析环境指纹的四个面

一套取证环境在目标机上留下的指纹分四层，攻击者要识别环境、分析员要还原现场，都得按这四层过一遍：

1. **工具面**：进程名、命令行、加载的模块、临时服务与驱动、符号缓存目录、`.volatility`/`volatility3` 路径、`cmd.exe /c` 的调用链。这一层的残留寿命取决于是否重启——驱动服务键在注册表里能活几年。
2. **主机面**：SMBIOS/BIOS 的厂商与型号值、磁盘型号串、网卡 OUI、ACPI 表 OEMID、CPUID 的 hypervisor 位与厂商串、显示器分辨率与数量。
3. **时间面**：开机时刻、tick 计数、时钟偏移、休眠/快速启动造成的时钟跳跃，以及"进程活着的时间远短于它应有的工作量"这种统计异常。
4. **人类面**：最近输入时间、剪贴板、会话数量、`explorer.exe` 与 RDP 会话、屏幕是否被交互。

关键判断：**主机面暴露的是"平台"，工具面暴露的是"分析员"**。样本查虚拟机是为了选良性分支，查工具进程是为了知道"有人在看我"。CTF 里两者常混在一台机器上，导致矛盾点比现实更多——这是出题的主要抓手。

### 原语：读取 KUSER_SHARED_DATA 与 CPUID

这是成本最低、最不可能失败的两条环境判断原语，样本一行汇编就能做，分析员必须认识它的痕迹。

- `KUSER_SHARED_DATA` 固定映射在 `0x7FFE0000`（用户态可读、只读映射）。`SystemTime` 在 `+0x14`，由三个 `ULONG` 组成（LowPart、High1Time、High2Time），读取时必须校验高位一致；`TickCountLow` 在 `+0x00`，配合 `TickCountMultiplier`（`+0x04`）算出开机以来的毫秒数。
- `NtQuerySystemInformation(SystemTimeOfDayInformation=3)` 直接返回含 `BootTime` 的结构，比读共享页更"干净"，但也更容易被 EDR 监控。
- CPUID `leaf 1` 的 `ECX[31]` 是 hypervisor present 位；`leaf 0x40000000` 返回最大 hypervisor 叶与 12 字节厂商串。这套原语命中率极高，几乎所有沙箱都会命中。

**前置条件**：用户态无需提权，`KUSER_SHARED_DATA` 只在极少数加固配置下被限制。**留下的矛盾点**：读共享页本身不留日志，但"样本在 200 毫秒内完成了本该跑几分钟的工作"这种统计特征会留在 ETW 与进程生命周期里；如果样本为了判定时钟而调用 `GetSystemTimeAsFileTime` 后再算差值，行为会表现为"首条网络连接前有一段固定长度的静默"。

检测侧补洞：拿 `windows.info` 的 `SystemTime` 与事件日志 6005/6009 推算的开机时刻做差，镜像采集时又会写入新的 `SystemTime`，三段时钟必须能串成一条不矛盾的线。

### 原语：枚举驱动与命名设备

比 CPUID 更"讲道理"的一条：查当前加载了哪些驱动、`\Device\` 下有哪些对象、哪些服务处于 running。

- `NtQuerySystemInformation(SystemModuleInformation=11)` 返回模块基址与路径。
- `HKLM\SYSTEM\CurrentControlSet\Services` 下遍历 `ImagePath` 与 `Start`。
- `\\.\PhysicalMemory` 是否可打开，`\\.\pipe\` 下是否有已知 EDR 管道名。

**前置条件**：枚举服务键多为普通用户可读；打开物理内存需要管理员且从 Vista 起默认被禁。

**留下的矛盾点**（本题材最常用的一对）：攻击者删掉采集工具的 `.sys` 与 `.exe` 之后，服务键、`HKLM\SYSTEM\CurrentControlSet\Control\Class` 下的驱动描述、以及 `$MFT` 里已删除但记录仍可恢复的项，会与"文件不存在"直接冲突。反过来，分析员若在采集后才清工具，`$UsnJrnl` 里会是"先有工具文件的 CREATE，再有分析员的 DELETE"，时间顺序一眼可辨。

检测侧补洞：把 `windows.svcscan`、`windows.driverscan`、`windows.modules` 三份输出取交集。只出现在 `driverscan` 而不在 `svcscan` 的驱动，通常是残留的内核模块壳；只出现在 `svcscan` 而无对应模块的，是被删掉文件的临时服务。

### 原语：探测符号表版本

Volatility 3 从 2.x 起不再使用 vol2 的 profile 名，而是按内核 PDB 的 GUID/Age 去找符号缓存，缓存文件落在 `volatility3/symbols/windows/<GUID>-<age>.json.xz` 一类路径上。这带来一个新的指纹源：

- 分析员必须知道内核 build 才能选对符号；`windows.info` 里的 `KernelBase`、`NtBuildLab`、`NtMajorVersion` 就是判定依据。
- 断网环境下符号表无法下载，解析会大面积失败——这正是样本侧"早退"能否奏效的分水岭：如果分析员在联网机器上解析副本，痕迹留在分析机；如果在被采集机上解析，痕迹留在镜像里。
- 样本自身不需要知道 GUID，它只需要知道"这台机器上有没有人装过工具"。

**留下的矛盾点**：缓存文件的 `FILE_CREATE` 与样本的首次执行时间谁先谁后，决定了这台机器是"先被采集后跑样本"还是"跑完样本才采集"。CTF 里这一步经常是解题的钥匙。

检测侧补洞：在 `$MFT` 里找 `*.json.xz` 的长文件名记录，即便已被删除，记录号与 `$SI` 的 M 时间仍能定位窗口；再与 `$UsnJrnl` 的 `FILE_DELETE` 对齐。

### 制造证据缺口的三种手法

环境识别之后，样本只有三种可判读的走向，反取证题通常把其中两三种叠在一份样本里：

- **早退**：判定命中即退出，不产生行为。缺口表现为"进程创建事件有、后续文件/网络全无"。矛盾点是退出码、退出时间与启动时间之间的窗口短到不合理。
- **改道**：走另一棵行为树，留下"正常人不会做"的良性行为（比如只读一份公开文档、只 ping 一个内部地址）。缺口是两棵树只有一棵留下痕迹，但注册表/配置里同时存在两棵树的初始化数据。
- **拖时间**：`NtDelayExecution` 长睡、分片 sleep、等待用户输入（T1497.002），把行为推到沙箱超时之后。缺口是进程存活的时长与它完成的动作量严重不匹配，且 Prefetch/BAM 记录的执行时长异常。

三种手法都会留下同一种东西：**进程生命周期痕迹**。这是删不掉的，因为它不在文件系统里，而在事件日志、ETW 与会话记录里。题目问"攻击者以为抹掉了什么"，答案就是这三条。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Volatility 3 2.x 改用 symbol table + PDB GUID/Age（文档 2.29.0） | 指纹从 vol2 的 `Win10x64_19041` profile 名迁移到 `volatility3/symbols` 缓存路径 | 现役；vol2 profile 名已成为"老工具"指纹 |
| Windows 10/11 在 SSD 上默认不生成应用启动 Prefetch | 缺 Prefetch 不等于没执行，证据要转向 Amcache/BAM/SRUDB | 现役；按卷类型判断，缺失本身不可作为反证 |
| WER `LocalDumps` 只在 HKLM 生效（HKCU 不支持） | 只清用户侧配置挡不住 dump | Win11 24H2 路径一致，逐版本未验证 |
| ATT&CK T1497 于 2026-09 修订，明确"检查分析工具" | 场景预期更清晰，子技术 .001/.002/.003 分层 | 现役 |
| 内核转储类型枚举（Complete/Kernel/Small/Automatic/Active） | 采集策略影响镜像完整性，缺哪类决定"能看到什么" | 现役，Automatic 与 Kernel 内容相同但 pagefile 策略更灵活 |
| 事件 4688 需显式开启审核（含命令行需再开一项） | 默认无进程创建日志时，只能靠 Amcache/BAM 反推 | 默认关闭，启用状态要逐机确认 |

时效性结论：这套题的"失效层"是 vol2 profile 与"Prefetch 必然存在"两条旧假设；"稳定层"是 CPUID、BIOS 字符串、进程生命周期与 USN/$MFT 的三方对账——后者十年内没变过。

## 攻击链与解题流程

### Step 1 — 先给镜像建"应有行为"基线

**目的**：在找缺口之前，先确认这份镜像能不能被正确解析。符号表版本错配会把所有时间戳读错，后面的推理全部作废。

**命令**：

```bash
vol -f mem.raw banners
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist | head -60
```

**失败分支**：`windows.info` 报符号找不到，说明缓存与内核 build 不匹配。改用 `banners` 手工读 `KernelBase` 与 `NtBuildLab`，确认 build 号后单独取对应符号；若断网，`windows.pslist` 一类不需要符号的插件仍可跑，但涉及结构体解析的 `cmdline`/`svcscan` 会受限——此时改用 `psscan` + 手工解析 `_EPROCESS` 的 `ImageFileName`（偏移 `0x5A8` 附近，Win10 20H1 之后随 build 浮动，必须对照符号）。

### Step 2 — 找出攻击者的探测原语与时刻

**目的**：把"样本查了环境"这件事钉到具体时间点上，不能停在"看起来像在探测"。

**命令**：

```bash
vol -f mem.raw windows.cmdline | grep -Ei 'whoami|systeminfo|wmic|ipconfig|arp|tasklist'
vol -f mem.raw -r csv windows.registry.printkey --key 'HARDWARE\DESCRIPTION\System\BIOS' > bios.csv
vol -f mem.raw windows.netscan > net.csv
```

**失败分支**：`cmdline` 空但 `psscan` 有进程体 → 进程已退出，只能靠 `CmdLine` 的残留页或 Prefetch/Amcache 反推。此时改走磁盘镜像：`MFTECmd` 取 `$MFT`，`PECmd` 取 Prefetch，`AmcacheParser` 取 Amcache，三条时间线与内存侧 `netscan` 对齐。

### Step 3 — 定位"识别成功"之后的行为断点

**目的**：确定样本在哪一刻从行为树 A 切到行为树 B（或直接退出），这是回答"证据缺口在哪"的唯一锚点。

**命令**：

```bash
vol -f mem.raw windows.psscan --output csv > psscan.csv
vol -f mem.raw timeliner --output-dir ./tl --type CreateTime,ExitTime
vol -f mem.raw windows.handles --pid <可疑PID> | head -40
```

**失败分支**：`timeliner` 的时间全为 0，通常是符号表 version 不对导致 `_EPROCESS` 偏移错位；换成 `windows.psscan` 的原始 ExitTime 列手工比对。若进程在网络连接建立后立刻消失，用 `netscan` 的 `Created` 与 `Closed` 时间差做交叉，差值在毫秒级即为"早退"。

### Step 4 — 把断点与清理动作对齐

**目的**：区分"样本自己的反取证"和"分析员的清理"，两者时间上常常紧邻，语义完全不同。

**命令**：

```bash
fls -o 2048 -r -m / disk.dd > fls.body
grep -Ei 'volatility|symbol|WinPmem|\.json\.xz' fls.body | head
istat -o 2048 disk.dd <inode>   # 取 $SI 与 $FN 的两组时间
```

**失败分支**：`fls` 输出为空但 `fsstat` 显示 NTFS 正常 → 分区偏移错，用 `mmls` 重新取起始扇区。若文件刚被删除，`fls` 只给出 `<deleted>` 条目而没有 inode 时间，必须换成 `istat` 指向该 MFT 记录号，读 `$FILE_NAME` 属性里的四个时间（这是最后被修改的一组，停时戳与 `$STANDARD_INFORMATION` 不一致即为篡改迹象）。

### Step 5 — 用三方对账回答"缺了哪些证据"

**目的**：把 `$MFT`、`$UsnJrnl`、事件日志/Amcache 三份时间线叠在一起，输出"本该有而被抹掉"的条目清单。

**命令**：

```bash
python scan_toolprint.py mem.raw | sort -k1
MFTECmd.exe -f '$MFT' --csv . --csvf mft.csv
EvtxECmd.exe -f 'Microsoft-Windows-WMI-Activity%4Operational.evtx' --csv .
```

**失败分支**：`EvtxECmd` 报 `Invalid signature` → 日志被截断或换过文件头，改用 `windows.registry.printkey` 找解析缓存，或直接以 `$MFT` 的 `$SI` 时间兜底。若 USN 已被清空（见 USN 篇），则只能承认"删除动作本身不可考"，把结论限定在"存在缺口"而不编造删除时刻——出题人给的分往往就在这个诚实的边界上。

## 常见变体与绕过

1. **首跑探测、结果缓存**：只在第一次运行做环境判断，把结论写进 `HKCU\Software\<厂商>` 或临时文件，之后直接读缓存。日志里只有一次探测，第二次运行"跳过检测"反而更可疑。
2. **长睡代替探测**：完全不做环境判断，直接 `NtDelayExecution` 睡过沙箱超时。没有探测痕迹，但有异常的进程存活时长与零行为。
3. **只查调试器**：`IsDebuggerPresent` + `NtQueryInformationProcess(ProcessDebugPort=7)`，只针对动态分析，对内存镜像完全无效——这类样本在镜像里表现为"一切正常"，需要从磁盘侧找线索。
4. **查最近输入时间**（T1497.002）：`GetLastInputInfo` 取空闲时长，沙箱里永远是"很久没人动"。矛盾点是它调用了只在交互会话里有意义的 API，日志里却看不到会话活动。
5. **域名/主机名白名单**：`GetComputerNameEx`、`GetAdaptersAddresses` 取 DNS 后缀，命中企业域就切良性分支。残留是那些查询 API 之后紧跟的固定分支。
6. **分辨率与显示器数量**：远程会话/沙箱常是 1024x768 或单显卡。Registry 里 `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY` 会暴露真实数量。
7. **命名管道探测**：枚举 `\\.\pipe\` 找已知 EDR 管道名。这是最容易被抓的一条——管道枚举本身在 ETW 的 17/18 号文件事件里有痕迹（若开启）。
8. **驱动/模块数量异常判据**：模块数少于某阈值就认为是沙箱。这一条在现代 Windows 上误报率极高，反而是分析员可以利用的"样本作者水平"信号。
9. **时钟交叉验证**：`GetSystemTimeAsFileTime` 与 `QueryPerformanceCounter` 互算，不一致说明时钟被改过。痕迹是两次 API 的固定调用序。
10. **反向伪造**：故意留下看起来像分析环境的假痕迹（假的 Amcache 条目、假的 `volatility3` 目录），诱导分析员走向错误分支。破绽在 `$SI` 的 C 时间无法被普通 API 伪造，与 `$FN` 时间对不上。
11. **双镜像策略**：在虚拟机里跑探测、在物理机里执行核心行为，两份镜像各自都"干净"。缺口是两份镜像的主机名/域一致但网卡 OUI 不一致。

## 工具与脚本模板

| 工具 | 典型命令 | 读什么 |
| --- | --- | --- |
| Volatility 3 | `vol -f mem.raw windows.pslist` | 进程树与存活时间 |
| Volatility 3 | `vol -f mem.raw windows.psscan` | 已退出进程的进程体 |
| Volatility 3 | `vol -f mem.raw windows.svcscan` | 临时服务/采集驱动键 |
| Volatility 3 | `vol -f mem.raw windows.driverscan` | 无服务项的内核模块 |
| Volatility 3 | `vol -f mem.raw windows.registry.printkey --key ...` | BIOS/OEM/策略键 |
| Volatility 3 | `volshell -f mem.raw` | 手工遍历 `_EPROCESS`、读 `KUSER_SHARED_DATA` |
| Volatility 3 | `vol -f mem.raw windows.handles --pid N` | 进程持有的文件/管道/事件 |
| AVML | `avml mem.lime` | Linux 侧内存采集，产物留采集痕迹 |
| WinPmem | `winpmem_mini_x64.exe mem.raw` | Windows 侧采集，会装载临时驱动 |
| Sleuth Kit | `fls -o 2048 -r -m / disk.dd` | 已删除条目与 inode |
| Sleuth Kit | `istat -o 2048 disk.dd <inode>` | `$SI`/`$FN` 两组时间 |
| MFTECmd | `MFTECmd.exe -f '$MFT' --csv .` | `$MFT` 全量记录与时间戳 |
| PECmd | `PECmd.exe -d C:\Windows\Prefetch --csv .` | 执行次数、最后执行时间 |
| AmcacheParser | `AmcacheParser.exe -f Amcache.hve --csv .` | 首次出现时间与 SHA1 |
| Chainsaw | `chainsaw hunt evtx/ -s sigma/ --csv` | 事件日志批量命中 |

只读脚本：在镜像里定位"分析工具自己"的指纹串，不写任何输出文件。

```python
#!/usr/bin/env python3
# 只读：在内存镜像中定位取证工具自身留下的路径/模块名字符串
# 用法: python scan_toolprint.py mem.raw [块大小]
import mmap
import os
import sys

SIGS = [
    (b"volatility3", "Volatility 3 包路径"),
    (b"symbol_cache", "符号缓存自动模块名"),
    (b"symbol_finder", "符号查找自动模块名"),
    (b"windows.pslist", "vol3 插件调用参数"),
    (b"WinPmem", "采集驱动/工具名"),
    (b"avml", "Linux 侧采集工具名"),
    (b"\\\\.\\PhysicalMemory", "物理内存设备名"),
    (b"DumpIt.exe", "采集工具名"),
]


def scan(path, chunk=0x1000000):
    """分块扫描，块间留 4K 重叠，避免跨块漏配。"""
    size = os.path.getsize(path)
    step = max(1, chunk - 0x1000)
    hits = {}
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for off in range(0, size, step):
            blob = mm[off:off + chunk]
            for sig, desc in SIGS:
                start = 0
                while True:
                    i = blob.find(sig, start)
                    if i < 0:
                        break
                    hits.setdefault(sig, []).append((off + i, desc))
                    start = i + len(sig)
    return hits


if __name__ == "__main__":
    result = scan(sys.argv[1])
    for sig, locs in sorted(result.items()):
        print(f"== {sig.decode('ascii', 'replace')} 命中 {len(locs)} 处")
        for off, desc in locs[:5]:
            print(f"   0x{off:x}\t{desc}")
```

命中只说明"镜像里存在这段字节"，不等于工具真的执行过——字符串可能来自被采集进程的堆、也可能来自页面文件残留。必须用 `windows.pslist` 的进程与 `$UsnJrnl` 的创建记录再确认一次。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 Prefetch 缺失当成"没执行" | SSD 上 `PECmd` 只解析出少量条目 | 换 Amcache/BAM/SRUDB 三条独立来源 |
| 只看 `pslist` 不看 `psscan` | 关键进程"不存在" | 两份输出取并集，差集即已退出进程 |
| 符号表版本错配 | 所有时间戳为 0 或 1970 | `windows.info` 的 `NtBuildLab` 与符号表 GUID 对照 |
| 把虚拟机指纹当作攻击者痕迹 | 报告里写"攻击者使用了 VMware" | BIOS/OUI/CPUID 三者同源即为平台本身 |
| 用 USN 记录号直接映射文件名 | 名称张冠李戴 | 记录号复用（sequence number 变化）时必须以 MFT 为准 |
| 忽略时区与 UTC 换算 | 时间线整体偏移 8 小时 | `$SI` 与 `$FN` 都是 UTC，事件日志也是 UTC，只有工具显示层做本地化 |
| 只清 HKCU 的 WER/LocalDumps | 重新配置后 dump 照常产生 | 检查 `HKLM\Software\Microsoft\Windows\Windows Error Reporting\LocalDumps` |

## 进阶方向

1. **ETW 层补洞**：把 `Microsoft-Windows-Kernel-Process` 与 `Microsoft-Windows-Threat-Intelligence` 提供者的会话记录（若存在）当作"进程生命周期"的第二来源，对抗进程体被摘链的情况（未验证具体 provider 在不同版本上的可用性）。
2. **`KUSER_SHARED_DATA` 的读痕迹**：用硬件断点或页保护模拟检测样本对 `0x7FFE0000` 的读取，是"识别探测"最直接的证据，需要动态环境（未验证在 CTF 静态镜像中可行性）。
3. **符号缓存逆向**：从 `*.json.xz` 的存在与 GUID 反推分析员用了哪个版本的 vol3 与哪台机器下载符号，从而重建"分析时间线"，这比样本时间线更可靠。
4. **双镜像主机名一致而硬件不一致**的自动检测：写一个比对脚本，输入两份 `banners`+`windows.registry.printkey` 输出，输出"同一台主机/同一台虚拟机"的矛盾清单。
5. **三方对账自动化**：MFT × USN × 事件日志三路归一化成 `(时间, 主体, 动作)` 三元组后求差集，缺口自动浮出（未验证在 10 万条规模下的性能）。

## 参考来源

- [Virtualization/Sandbox Evasion, Technique T1497 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1497/) （访问于 2026-12-14）
- [Time Based Evasion, Sub-technique T1497.003 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1497/003/) （访问于 2026-12-14）
- [Volatility 3 Documentation (2.29.0)](https://volatility3.readthedocs.io/en/latest/) （访问于 2026-12-14）
- [Creating New Symbol Tables — Volatility 3](https://volatility3.readthedocs.io/en/latest/symbol-tables.html) （访问于 2026-12-14）
- [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
- [microsoft/avml — Azure VM Linux memory acquisition](https://github.com/microsoft/avml) （访问于 2026-12-14）
- [Velocidex/WinPmem — multi-platform memory acquisition tool](https://github.com/Velocidex/WinPmem) （访问于 2026-12-14）
