---
title: "CTF Misc - SystemModuleInformation 驱动枚举隐藏"
categories: ["misc"]
topics: ["driver-enumeration", "psloadedmodulelist", "unloaded-drivers", "kernel-objects", "rootkit"]
signals:
  - "NtQuerySystemInformation(SystemModuleInformation) 的模块数少于 \\Driver 对象目录里的键数"
  - "EnumDeviceDrivers 返回的基址在 !address 里不对应任何有名字的模块"
  - "PsLoadedModuleList 在 WinDbg 里 !list 断链或长度与 !for_each_module 不一致"
  - "MmUnloadedDrivers 里出现仍在服务的驱动名（真名残留）"
  - "driverquery / Get-CimInstance Win32_SystemDriver 有项而 SystemModuleInformation 无项"
  - "ntoskrnl 的 .data 段 !chkimg 有差异，!address 显示链表头被改"
  - "\\Driver 目录下的对象其 DriverSection 指向未入链的 _LDR_DATA_TABLE_ENTRY"
  - "内存池里存在 MZ 头但模块枚举里查不到对应映像"
load_when: "遇到「驱动确实在跑但枚举工具看不见」「两个枚举 API 结果对不上」「需要从残留结构反推被摘链驱动真名」这类题，需要判断枚举链路被谁改过、还能从哪里对账时读本文"
---

# CTF Misc - SystemModuleInformation 驱动枚举隐藏

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2、Server 2008 R2 至 Server 2025；`SystemModuleInformation` 与 `PsLoadedModuleList` 的对应关系在这些版本上一致，链表与池结构的偏移随构建变化，以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：三条驱动枚举路径的口径差异、`PsLoadedModuleList` 摘链的代价、`RTL_PROCESS_MODULES` 的缓冲与偏移坑、`MmUnloadedDrivers` 与对象目录的残留对账。
> **参考**：Microsoft Learn 的 `NtQuerySystemInformation` / `EnumDeviceDrivers` 文档、Sysinternals WinObj、NirSoft DriverView、MITRE ATT&CK T1014。
> **边界**：本文只讲「驱动已经加载之后怎么从枚举里消失，以及怎么把它找回来」；加载前的签名把关见 `knowledge/misc-windows-driver-signing.md`，怎么把已签名驱动当成武器用见 `knowledge/misc-windows-byovd.md`。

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

1. **先拿到三种口径**：`NtQuerySystemInformation(SystemModuleInformation)`（下文简称 SMI）、`EnumDeviceDrivers`、`\Driver` 对象目录；三条路的结果本来就该一致，不一致处就是题眼。
2. **看模块数而不是看名字**：SMI 返回的 `NumberOfModules` 在干净 Win10/11 上通常是两百上下，具体值随构建浮动；突然掉到个位数或比 `\Driver` 键数少很多，说明枚举被截断。
3. **看 `LoadOrderIndex` 的连续性**：`RTL_PROCESS_MODULES.Modules[i].LoadOrderIndex` 是 `0..N-1` 的序号，`0` 固定是 `ntoskrnl`；如果序号跳号或 `0` 不是内核，说明结果被过滤过。
4. **看 `FullPathName` 的 `OffsetToFileName`**：这个字段是路径中文件名的字节偏移，路径被改过而偏移没跟着改时，取出来的文件名会错位，是「手工改结构」的典型破绽。
5. **看 `\Driver` 目录与实际加载**：WinObj 里 `\Driver\<name>` 对应的 `DriverObject->DriverSection` 指向 `_LDR_DATA_TABLE_ENTRY`；对象在、链表不在，就是摘链。
6. **看 `MmUnloadedDrivers`**：这是一个环形数组，记录最近卸载过的驱动名与地址区间；如果里面的名字还在服务列表里活着，说明有人先卸载再重载或手工写过这个数组。
7. **看注册表与 WMI 口径**：`HKLM\SYSTEM\CurrentControlSet\Services\<name>`、`Get-CimInstance Win32_SystemDriver`、`sc query type= driver` 三处描述「服务」而不描述「映像」，因此即使模块被摘链，它们照样有项。
8. **看内核数据的完整性**：`!chkimg nt` 与 `!address` 对 `nt!PsLoadedModuleList` 附近的检查；摘链会改 `LIST_ENTRY` 的两个指针，周围的池头与相邻字段不变，这种「只动 16 字节」的形状很显眼。
9. **看事件与日志**：`Microsoft-Windows-CodeIntegrity/Operational` 的加载事件、Sysmon 的驱动加载事件；隐藏只影响枚举，不影响事件，两者时间对齐即证明确实加载过。
10. **看内存里的 MZ**：在 `0xfffff800` 起始的内核区间扫描 PE 头，能与枚举结果对上的才是正常模块，对不上的就是被藏的映像。

## 核心知识点

### 三条枚举路径：SMI / EnumDeviceDrivers / \Driver 对象目录

三条路看起来都在回答「有哪些驱动」，其实数据源只有两个：

- **SMI 是 `PsLoadedModuleList` 的快照**：`NtQuerySystemInformation` 在调用瞬间遍历加载顺序链表，把每个 `_LDR_DATA_TABLE_ENTRY` 转成 `RTL_PROCESS_MODULE_INFORMATION` 填进调用方缓冲区。
- **`EnumDeviceDrivers` 也是同一份链表**：`psapi.dll` 里的实现对每个条目取 `ImageBase`，返回一个 `PVOID` 数组，名字要靠 `GetDeviceDriverBaseNameA` 二次查询；所以摘链对这两个 API 同时生效。
- **`\Driver` 对象目录是另一套**：它来自对象管理器命名空间，由 `IoCreateDriver` 在加载时创建 `\Driver\<DriverName>`，链接的是 `_DRIVER_OBJECT`，与链表并非同一份数据。
- **由此得到核心判据**：链表被摘 → SMI 与 `EnumDeviceDrivers` 同时少一项，但 `\Driver` 目录仍在；只改返回值 → 两者数量对得上但与目录不符；hook API → 只有被 hook 的那个口径异常。
- **权限影响的是细节不是一致性**：受限令牌下调 `psapi` 可能只拿到部分条目，但 SMI 与 `EnumDeviceDrivers` 不会一个有一个没有；出现「一个有一个没有」就一定不是权限问题。
- **离线分析只剩两路**：内核转储里没有进程上下文，`psapi` 与 SMI 都跑不了，只能用调试器的链表遍历与对象目录两条路对账。
- **SMI 的字段裁得很狠**：只有基址、大小、序号与路径，没有节区、没有版本、没有签名信息；所以「名字对得上但地址是假的」在 SMI 里看不出来，要靠读内存验证。
- **地址不能直接信**：SMI 给的 `ImageBase` 是「加载时记录的基址」，如果条目被伪造，这个地址可能指向任何地方；用它去读内存前先确认该页可读且以 `MZ` 开头。
- **对象目录也有盲区**：没有 `DriverName` 的驱动不会在 `\Driver` 下建对象，这类驱动靠对象目录是找不到的，只能用内存扫描兜底。

这条「谁共享数据源」的差别决定了排查顺序：先用「两个 API 是否同时异常」区分「改数据」还是「改接口」，再去对应的地方验伤。

### PsLoadedModuleList 的结构与摘链代价

摘链是这类题目最经典的手法，它简单但代价明确：

- **结构**：`PsLoadedModuleList` 是一个 `LIST_ENTRY` 头，每个模块通过 `_LDR_DATA_TABLE_ENTRY.InLoadOrderLinks` 挂上去；双向循环链表，摘一项只需 `Blink->Flink = Flink; Flink->Blink = Blink`。
- **可见效果**：链表遍历立刻看不到该模块，SMI、`EnumDeviceDrivers`、`!for_each_module`、绝大多数 EDR 的驱动清单同时失效；但模块代码照样在内核里跑。
- **代价一：无法正常卸载**：卸载流程要按链表查找条目，摘链后 `NtUnloadDriver` 找不到对象，卸载请求会失败或蓝屏。
- **代价二：崩溃转储与遥测**：内核转储时按链表收集模块列表，缺失项会让 `!analyze` 的调用栈缺符号；崩溃后的分析会变得可疑。
- **代价三：完整性检查**：部分构建的 PatchGuard 会校验模块链表的一致性，摘链后可能在一个随机周期内以 `0x109` 结束系统；是否触发取决于构建，以版本窗口为准。
- **代价四：残留结构**：`_LDR_DATA_TABLE_ENTRY` 本身还在池里，`\Driver` 对象还指向它，注册表服务项还在，这三处都是对账点。
- **按名查找仍可用**：`MmGetSystemRoutineAddress` 之类按名字解析导出的接口走的是另一套路径，摘链后依然能解析到目标驱动的导出函数，这常被用来证明「驱动还在跑」。
- **节区映射还在**：条目的 `SectionPointer`、`MappedBase` 描述映像映射，摘链不动这些字段，所以基址与大小可以从残留结构里完整读出来。
- **链表自身的校验**：`ntoskrnl` 头结点固定在最前，摘链后相邻两项的 `Blink`/`Flink` 会指向不再相邻的地址，调试器遍历时报链校验错，这是「动手了」的直接证据。

所以摘链不是「隐身」，而是「把可枚举面缩小到必须先知道去哪找」。

### RTL_PROCESS_MODULES 的缓冲与偏移坑

SMI 的调用约定有明显坑，写脚本时几乎必踩：

- **两次调用**：先传小缓冲拿到 `STATUS_INFO_LENGTH_MISMATCH`（`0xC0000004`），按返回的长度重开缓冲再调一次；`NumberOfModules` 只反映本次成功填进去的数量。
- **类号**：`SystemModuleInformation` 的类号是 `11`，`SystemModuleInformationEx` 是 `73`（多了 `RTL_PROCESS_MODULE_INFORMATION_EX` 字段）；用错类号会得到完全不同的结构。
- **结构布局**：`RTL_PROCESS_MODULES = { ULONG NumberOfModules; RTL_PROCESS_MODULE_INFORMATION Modules[]; }`，每个元素含 `ImageBase`/`ImageSize`/`LoadOrderIndex`/`OffsetToFileName`/`FullPathName[256]`。
- **偏移陷阱**：`OffsetToFileName` 是相对 `FullPathName` 起始的字节偏移，不是字符串指针；缓冲区被截断或结构被改写时，这个值会越界。
- **缓冲区被改写**：如果只用一次调用并把缓冲区填很大，攻击者 hook 时仍可能过滤内容——数量对但项被换掉，需要按 `ImageBase` 与内存实际映射交叉验证。
- **序号与下标不是一回事**：`LoadOrderIndex` 是加载顺序，数组下标是填充顺序；两者不一致（尤其 `0` 项不是 `ntoskrnl`）说明结果被重排或过滤过。
- **32 位调用者的地址截断**：Wow64 进程里 `ImageBase` 会被截成 32 位，`SystemModuleInformationEx` 的字段布局也随之不同；分析 64 位内核却拿到 32 位地址时，先看调用者的位数。
- **`ImageSize` 是映像大小不是节大小**：用它划定扫描范围时按映像对齐，别按节对齐去截断，否则会漏掉 `.reloc` 之后的节。
- **尾部残留**：缓冲区里没有被填满的部分保留着上一次调用的内容，按 `NumberOfModules` 截断是唯一安全做法，多读一项就可能是伪造的诱饵。

脚本层面稳妥做法是：固定两次调用、校验 `NumberOfModules` 与返回字节数一致、再对每项做一次 `ImageBase` 可读性检查。

### MmUnloadedDrivers 与对象目录：被摘链的名字会去哪

摘链只是让名字从一条链上消失，别的地方还留着指纹：

- **`MmUnloadedDrivers`**：ntoskrnl 导出的环形数组，条目记录名字与起止地址，正常情况下每次卸载都会写入；数组满后覆盖最旧的。
- **`PiDDBCacheTable`**：内核里按「驱动名 + 时间戳」索引的表，用于判断某个驱动是否装过；伪造加载时间戳的 rootkit 常要顺手清理这里。
- **哈希桶**：CI 侧按文件哈希记录「已加载过的驱动」的结构，用于黑名单与重复校验；清掉它能让同一份被拦过的驱动重试。
- **对象目录**：`\Driver\<name>` 在驱动卸载时由 `IoDeleteDriver` 删除；摘链不等于卸载，所以对象目录里通常仍有痕迹，这是最稳的突破口。
- **池与页表**：`!poolfind` 能按池标签找到驱动分配的池块；被摘链的映像本身仍在 `\SystemRoot\System32\drivers\` 对应页上。
- **数组的容量与时间戳**：条目里除了名字与地址区间，通常还记一个时间；容量固定，写满后环形覆盖，所以「最旧的那条被挤掉」不能当成从未卸载过。
- **对象引用计数是活着的证据**：`\Driver` 对象的 `PointerCount` 与 `HandleCount` 不为零，说明有人在用；只删名字不动引用，反而是「藏得不彻底」的典型。
- **三处记录的时间窗不同**：卸载记录只看内核这一世的加载史、`System` 7045 只看服务安装、代码完整性日志只看验签通过的那次加载；时间窗交叉处才是完整的加载时间线。
- **名字被清、对象还在**：这是最常见的不彻底隐藏——清记录的人往往忘了 `\Driver` 目录，盯住对象目录就能立刻看到矛盾。

把「名字从链表里删掉」与「名字从记录里删掉」分开看，就能解释题目为什么总设两处：伪造痕迹的题目喜欢让人只清一处。

### 时效性：当前版本窗口与失效分层

| 档位 | 状态词 | 说明 | 年份锚点 |
| --- | --- | --- | --- |
| L1 | 仍然成立 | SMI 仍由 `PsLoadedModuleList` 生成；`EnumDeviceDrivers` 仍共享同一份链表；`\Driver` 目录仍是独立命名空间 | 2023–2026 |
| L2 | 条件可用 | 摘链在 Win10/11 上仍能骗过枚举，但部分构建的完整性检查会在随机周期后触发 `0x109`，需要现场验证 | 2023–2026 |
| L3 | 窗口收窄 | HVCI/VBS 不阻止数据面写入，摘链本身可做；但开启「易受攻击驱动阻止列表」的机器上，BYOVD 先被拦在加载环节，隐藏无从谈起 | 2024–2026 |
| L4 | 已失效 | 64 位系统上 hook `NtQuerySystemInformation` 需要改只读代码页，PG 与 HVCI 双重拦截，老教程的 hooks 方案不可用 | 2016 之后 |
| L5 | 仅历史题 | 依赖 32 位兼容层或「同时改 SSDT + 链表」的老 rootkit 题，只在特定镜像里有意义 | 2013 之前 |

判定档位的顺序：先确认驱动能不能加载（L3），再确认摘链后系统是否稳定（L2），最后才谈枚举结果是否可伪造（L1）。反过来判，常常把「加载失败」误当成「枚举被 hook」。

还有一个经常被忽略的点：这张表的档位是按「操作系统 + 安全特性」判的，不是按补丁号判的。同一台机器上，开没开 VBS、有没有激活动态代码完整性策略，比 Build 号更能决定哪一种手法还能用；所以每题第一步应该是查 `Win32_DeviceGuard` 与策略目录，而不是先记 Build 号。

驱动类型也会改变档位：文件系统过滤驱动挂在 `\FileSystem\Filters` 下、网络过滤驱动走 WFP，它们各有独立的枚举路径；被摘链的文件系统驱动可以用 `fltmc` 抽出来，这是按类型分路的另一个原因。

### 对账：怎么把被藏起来的驱动找回来

找回的关键是「不依赖被改过的那条数据源」，按可靠性从高到低排：

- **对象目录优先**：枚举 `\Driver`，对每项读 `_DRIVER_OBJECT.DriverSection`，得到 `_LDR_DATA_TABLE_ENTRY`，再判断它是否在链表上；对象存在而条目未入链，就是隐藏项，真名、基址、大小一次拿全。
- **注册表其次**：`HKLM\SYSTEM\CurrentControlSet\Services\<name>` 的 `ImagePath` 与 `Type`（`1` 内核驱动、`2` 文件系统驱动）能给出「应该加载什么」，与枚举结果做集合差。
- **内存扫描最后**：在 `0xfffff800` 起的内核区间按 `MZ` 特征扫描，命中后按 PE 头解析 `SizeOfImage`；这一步能抓到彻底不入链的映像，但误报多，需要用池标签与页属性过滤。
- **交叉验证**：真名、基址、大小三项要在至少两个独立来源里对上，单一来源的「看起来像驱动」不足以定案。
- **落成表格**：把结果写成 CSV（名字/基址/大小/链路状态/对象目录/注册表），比在 WinDbg 里来回翻更可靠，也方便现场多机对照。
- **对象目录要续查**：`NtQueryDirectoryObject` 一次只返回一段，拿到 `STATUS_MORE_ENTRIES` 就带 `RestartScan=FALSE` 继续取；漏掉续查会把大目录截断，看起来就像「对象也不见了」。
- **扫描前先过滤页属性**：内核区间里大量页不可读，先按 `!pte`/`!address` 过滤再找 `MZ`，能把误报压到可接受范围。

对账的产出应该是一张表：名字 / 基址 / 大小 / `InLoadOrderLinks` 是否在链上 / 对象目录是否有项 / 注册表是否有项。

## 攻击链与解题流程

### Step 1 三口径取数

**目的**：一次拿到 SMI、`EnumDeviceDrivers`、`\Driver` 目录三份清单，建立对账基线。

**命令**：

```powershell
# SMI 与 EnumDeviceDrivers 用下面的只读脚本采集；\Driver 目录用 WinObj 手工对照
Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' } |
  Select-Object Name, PathName, StartMode | Sort-Object Name
```

**失败分支**：`Win32_SystemDriver` 在受限环境被 WMI 策略禁用时改走 `sc query type= driver state= all`；PowerShell 里调用 `NtQuerySystemInformation` 需要 P/Invoke，`Add-Type` 编译失败多半是 `ConstrainedLanguage` 模式。

### Step 2 集合差定位可疑名字

**目的**：把「注册表有、枚举没有」的名字列出来，缩小范围。

**命令**：

```powershell
$smi = (Get-Content "$env:TEMP\smi.txt") -replace '^.*\\','' | ForEach-Object { $_.ToLower() }
$svc = (Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running').Name | ForEach-Object { $_.ToLower() }
Compare-Object -ReferenceObject $smi -DifferenceObject $svc | Where-Object SideIndicator -eq '=>'
```

**失败分支**：名字不匹配是常态——服务名与 `DriverName` 可以不同，`ImagePath` 里的文件名也可能被改；此时按 `ImagePath` 的文件名而不是服务名做集合运算。

### Step 3 内存层面确认链表状态

**目的**：确认是「摘链」还是「根本没加载」，这两者的处置方向完全不同。

**命令**：

```text
!for_each_module
!list -x "nt!PsLoadedModuleList"
dt nt!_LDR_DATA_TABLE_ENTRY <地址> InLoadOrderLinks
!chkimg -d nt
```

**失败分支**：`!for_each_module` 报类型信息缺失时先 `.reload /f` 并确认符号路径；`!chkimg` 对未签名的自编译内核无意义，此时改用 `!address` 看 `PsLoadedModuleList` 所在页属性。

### Step 4 从残留反推真名

**目的**：在枚举里找不到的驱动，从对象目录、卸载记录、池里把名字捞出来。

**命令**：

```text
!object \Driver
!drvobj \Driver\<name> 2
dx -r1 ((nt!_UNLOADED_DRIVERS*)&nt!MmUnloadedDrivers)
!poolfind <标签> 0
```

**失败分支**：`!object \Driver` 在部分转储里需要先 `.process`/`.context` 切入正确上下文；`dx` 依赖调试器扩展，老版本 WinDbg 用 `dt nt!_UNLOADED_DRIVERS` 手工按数组长度遍历。

### Step 5 交叉验证并出结论

**目的**：用独立来源确认「确实加载过且被隐藏」，而不是「工具本身失效」。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'} -MaxEvents 50 |
  Select-Object TimeCreated, Id, Message
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 50 |
  Where-Object { $_.Message -match 'kernel|驱动' }
```

**失败分支**：`CodeIntegrity/Operational` 未启用时读不到任何事件，别据此断言「没加载过」；改用 Sysmon 的驱动加载事件或 `System` 日志的 7045。

## 常见变体与绕过

### 变体 1：经典摘链

改 `InLoadOrderLinks` 两个指针把目标条目从链表移除。SMI 与 `EnumDeviceDrivers` 同时少一项，对象目录仍有痕迹。

### 变体 2：只改 `NumberOfModules`

不动链表，直接把返回结构里的模块数改小。现象是「数量少了但列表内容还在」，`LoadOrderIndex` 会露馅。

### 变体 3：hook 查询接口

在 `NtQuerySystemInformation` 入口过滤目标项后再转发。只影响这一个 API，`EnumDeviceDrivers` 与对象目录照旧，是最容易被识破的变体。

### 变体 4：改 `DriverSection` 指针

让 `_DRIVER_OBJECT.DriverSection` 指向一块伪造的 `_LDR_DATA_TABLE_ENTRY`，反查对象目录时拿到假名字。需要用池里真实结构做对照才能识破。

### 变体 5：抹掉 `EnumDeviceDrivers` 返回数组的元素

在返回前把数组里目标项覆盖成相邻项的基址。现象是「基址重复」，两个不同名字指向同一个映像。

### 变体 6：清 `MmUnloadedDrivers`

不是隐藏而是清痕迹，常见于「先卸载再重载」的手法；数组里出现「看似从未卸载过」的空洞，与 `System` 日志的卸载记录矛盾。

### 变体 7：伪装成合法驱动名

用与系统驱动高度相似的名字（多一个字符、换一个短横线）加载，不做任何内存修改；靠人眼误读而非技术隐蔽。

### 变体 8：只改加载时间

保留链表、只把 `_LDR_DATA_TABLE_ENTRY` 里的时间戳改成系统启动时刻之前，制造「它比系统还早」的假象；与卷影副本里的注册表时间对账即可破除。

### 变体 9：从服务侧隐藏

保留模块、删掉注册表服务项，让「服务清单」与「模块清单」反过来不一致；这类题问的是「怎么在没有服务项的情况下驱动还在跑」。

### 变体 10：摘链 + ETW 抑制

摘链的同时关掉相关 provider 的会话，让枚举与遥测同时沉默；两条路都要查，见 `knowledge/misc-etw-autologger-tampering.md`。

## 工具与脚本模板

1. **WinDbg / `kd`**：`!for_each_module`、`!list`、`!drvobj`、`!object`、`!poolfind`、`!chkimg`，是唯一能直接看链表与对象的地方。
2. **WinObj**（Sysinternals）：图形化浏览 `\Driver`、`\Device`、`\FileSystem` 命名空间，确认对象目录里到底有什么。
3. **DriverView**（NirSoft）：把已加载驱动列成表并显示地址与描述，适合快速与 SMI 结果对照；它本身也走系统枚举，被 hook 时会一起被骗。
4. **`driverquery /v`**：系统自带，走服务管理接口，用来拿「注册表口径」的清单。
5. **`sc query type= driver`**：与 `driverquery` 同源但更细，能看 `STATE` 与 `WIN32_EXIT_CODE`。
6. **`Get-CimInstance Win32_SystemDriver`**：WMI 投影，字段更适合脚本处理（`PathName`、`StartMode`、`State`）。
7. **PowerShell + P/Invoke**：调 `NtQuerySystemInformation` 与 `EnumDeviceDrivers`，是拿原始结构的最短路径。
8. **Python `ctypes`**：同样两个 API 的脚本化封装，便于把结果落成 CSV 做集合运算。
9. **Volatility 3**：在内存镜像上跑 `windows.pslist` 之外的内核模块插件，能在离线环境复现枚举差异。
10. **Process Hacker / System Informer**：内核对象与驱动页签，适合快速比对「对象存在但模块不在」。
11. **`Get-WinEvent`**：读 `CodeIntegrity/Operational` 与 `System` 7045，把「加载过」这一事实固定下来。
12. **`fltmc`**：列文件系统微过滤驱动，是「文件系统驱动」这一类被摘链时的旁证。

只读采集脚本，三条口径各取一份并做差集，不做任何写入：

```powershell
param([string]$Out = "$env:TEMP\drv-enum.txt")
$sig = @'
using System;
using System.Runtime.InteropServices;
public static class E {
  [DllImport("ntdll.dll")]
  public static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
  [DllImport("psapi.dll", SetLastError=true)]
  public static extern bool EnumDeviceDrivers(IntPtr[] bases, int cb, out int needed);
  [DllImport("psapi.dll", CharSet=CharSet.Ansi, SetLastError=true)]
  public static extern int GetDeviceDriverBaseNameA(IntPtr image, System.Text.StringBuilder name, int n);
}
'@
Add-Type -TypeDefinition $sig
$len = 1MB; $buf = [Runtime.InteropServices.Marshal]::AllocHGlobal($len); $ret = 0
$st = [E]::NtQuerySystemInformation(11, $buf, $len, [ref]$ret)
if ($st -ne 0) { Write-Output ("SMI status=0x{0:X8}" -f $st) } else {
  $n = [Runtime.InteropServices.Marshal]::ReadInt32($buf)
  Write-Output "SMI modules=$n"
}
$arr = New-Object IntPtr[] 4096; $need = 0
[void][E]::EnumDeviceDrivers($arr, 4096 * [IntPtr]::Size, [ref]$need)
$cnt = [int]($need / [IntPtr]::Size)
"EnumDeviceDrivers count=$cnt" | Out-File $Out -Encoding UTF8
for ($i = 0; $i -lt $cnt; $i++) {
  $sb = New-Object System.Text.StringBuilder 260
  [void][E]::GetDeviceDriverBaseNameA($arr[$i], $sb, 260)
  ("{0:X16} {1}" -f $arr[$i].ToInt64(), $sb.ToString()) | Out-File $Out -Append -Encoding UTF8
}
[Runtime.InteropServices.Marshal]::FreeHGlobal($buf)
Write-Output "written: $Out"
```

> 脚本只调查询接口：不 hook、不摘链、不写注册表。它本身也会被摘链或 hook 影响——这正是它的用途：把「工具看到什么」记录下来，再与对象目录、注册表比对，差异就是证据。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把「枚举少一项」当成没加载 | 注册表有服务但模块列表没有 | 摘链只影响链表，不影响加载事实 | 在内存里按基址/池标签找映像，或查加载事件 |
| 假设两个 API 数据源不同 | 只验了 SMI 就下结论 | SMI 与 `EnumDeviceDrivers` 共享链表 | 两个都跑，看是否同时异常 |
| 用服务名当驱动名比较 | 差集里全是误报 | 服务名与 `DriverName` 可以不同 | 按 `ImagePath` 文件名建集合 |
| 忽略 `OffsetToFileName` 的语义 | 解析出的文件名乱码 | 把偏移当指针用 | 按 `FullPathName` 起始加偏移取字符串 |
| 单次调用 SMI 就解析 | 结构错位或数量为 0 | 缓冲区不足未重试 | 处理 `0xC0000004` 后按返回长度重开缓冲 |
| 认为摘链后系统一定崩 | 靶机跑得好好的，就判「没摘链」 | 是否触发完整性检查取决于构建 | 以版本窗口为准，用链表实际状态判断 |
| 用 `!chkimg` 判断数据面改动 | 什么也没发现 | `!chkimg` 只比代码段 | 改用 `!address` 与 `!list` 看链表 |
| 无关工具全部一致就排除隐藏 | 所有「系统工具」都说没有 | 它们都走同一份数据源 | 必须引入对象目录或内存扫描这类独立来源 |

## 进阶方向

1. **吃透 `_LDR_DATA_TABLE_ENTRY` 的全部字段**：除了链表，`DdagNode`、`NodeModuleLink`、`LoadCount` 都会在摘链后留下不一致，能用来判断「摘过」而不只是「不在」。
2. **研究 `PiDDBCacheTable` 与哈希桶**：这两个表是「驱动是否装过」的权威记录，理解它们能解释为什么伪造时间戳常失败。
3. **对比 `SystemModuleInformationEx`**：多出的字段里含节区信息，摘链后可以按节区特征反查映像。
4. **把枚举差异做成自动化对账**：把三口径结果落成 CSV 并逐项比对，比人工翻 WinObj 快一个数量级。
5. **理解崩溃转储里的空洞**：被摘链的模块在转储里表现为「返回地址不属于任何模块」，这是 `!analyze` 报错时最直接的线索。

## 参考来源

- [NtQuerySystemInformation function](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)（访问于 2026-12-14）
- [SYSTEM_INFORMATION_CLASS enumeration](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ne-winternl-system_information_class)（访问于 2026-12-14）
- [EnumDeviceDrivers function](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-enumdevicedrivers)（访问于 2026-12-14）
- [GetDeviceDriverBaseNameA function](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getdevicedriverbasenamea)（访问于 2026-12-14）
- [WinObj - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/winobj)（访问于 2026-12-14）
- [DriverView - NirSoft](https://www.nirsoft.net/utils/driverview.html)（访问于 2026-12-14）
- [Rootkit (T1014)](https://attack.mitre.org/techniques/T1014/)（访问于 2026-12-14）
- [Volatility 3 documentation](https://volatility3.readthedocs.io/)（访问于 2026-12-14）
