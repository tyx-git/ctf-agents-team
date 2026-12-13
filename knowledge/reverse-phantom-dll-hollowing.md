---
title: "CTF Reverse - Phantom DLL Hollowing"
categories: ["reverse"]
topics:
  - "幽灵映像：映射进进程却不进模块链表"
  - "MEM_IMAGE 与 GetMappedFileName 证据的分裂"
  - "镂空后的内存与磁盘文件差异定位"
  - "SEC_IMAGE 映射、写时复制与页保护时序"
  - "与模块 Stomping、Process Hollowing 的区分"
signals:
  - "内存区域 Type 为 MEM_IMAGE，但基址不在 EnumProcessModules 的返回里"
  - "GetMappedFileName 返回一个合法系统 DLL 路径，该区域内容却与磁盘文件不同"
  - "pe-sieve 报告 phantom 或 replaced，而模块列表看起来完全干净"
  - "映像页在休眠或等待期间被改成 RW，之后跳入该映像执行"
  - "节表里某节的 VirtualSize 小于内存实际使用量，尾部出现额外代码"
  - "进程里出现 NtCreateSection + NtMapViewOfSection 的动态解析痕迹"
  - "同一 DLL 路径在 VAD 中出现两份独立映射，其中一份没有模块记录"
load_when: "样本里出现无法从模块列表解释的 MEM_IMAGE 区域、pe-sieve 报 phantom 而模块列表干净、或需要判断内存中的 DLL 是否被就地镂空替换时，加载本文做证据归因与转储重建。"
---

# CTF Reverse - Phantom DLL Hollowing

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100)；技术本身只依赖 `NtCreateSection`/`NtMapViewOfSection` 与页保护，长期可用
> **最后更新**：2026-12-14
> **覆盖**：幽灵映像的映射与镂空时序、`MEM_IMAGE` 与模块列表分裂的证据链、内存与磁盘差异的定位、转储与重建流程；不覆盖跨进程注入的完整实现细节、不覆盖内核回调的绕过
> **参考**：hasherezade/pe-sieve、hasherezade/hollows_hunter、Microsoft 的 Section 对象与内存保护文档、MITRE ATT&CK
> **边界**：与 `knowledge/misc-windows-module-stomping.md` 分工——该文覆盖覆盖已加载模块（stomping/overloading）这一族，本文只处理「映射了却不登记、登记了却不是原样」的幽灵映像这一类，两者的证据面在模块链表上有明确分界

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

- **`VirtualQueryEx` 走到一个 `Type == MEM_IMAGE` 的提交区，基址却不在 `EnumProcessModules` 的结果里** → 这是幽灵映像最强的信号：区域被标记为映像（文件背书），但没有任何模块记录指向它 → 记下 `AllocationBase`，用 `GetMappedFileNameA` 查它挂在哪个文件上。
- **`GetMappedFileName` 返回合法的系统 DLL 路径，该路径在盘上存在且签名有效，但内存内容与该文件不一致** → 文件背书是伪装而非事实，镂空就发生在这段范围内 → 按节把内存 dump 出来与磁盘文件逐节比对，先定位「哪些节变了」。
- **pe-sieve 报 `phantom` 或 `replaced`，而进程的模块列表看起来完全正常** → 两条判据走的是不同数据源：模块列表来自 PEB 链表，pe-sieve 走内存扫描；两者冲突说明有人在内存侧动手脚 → 用 `/shellcode /data 3` 让 pe-sieve 输出更细的区域与是否可执行。
- **映像页在等待期间被改成 RW，之后线程跳入该映像的地址执行** → 说明这段映像是「先铺好再激活」：写入需要写权限，执行前必须改回 RX，保护变化序列是时序证据 → 在 `NtProtectVirtualMemory` 上下断，记录 `BaseAddress`/`RegionSize`/`NewProtect` 三元组。
- **节表里某节的 `VirtualSize` 明显小于内存中该节实际被使用的字节数，节尾出现不属于原文件的代码** → 要么镂空写入越过了节的原始边界，要么重建时节的尺寸被改过 → 用解析器打印节表与磁盘文件对照，重点看 `.text`/`.rdata` 的 `VirtualSize` 与 `SizeOfRawData`。
- **进程里出现 `NtCreateSection` 与 `NtMapViewOfSection` 的动态解析痕迹，却没看到 `LoadLibrary`** → 手工映射流程：先建段、再映射视图、再自己写内容；正常加载路径的映像会伴随 `LdrLoadDll` 与注册 → 在 `ntdll!NtMapViewOfSection` 断，命中后看第一个参数是不是 `SEC_IMAGE`(0x1000000)。
- **VAD 里同一个 DLL 路径出现两份独立映射，其中一份不在模块列表** → 第二份多半就是幽灵副本；两份的 `FileObject` 指向同一文件，但一份注册进链表、一份只在内存里 → 比对两份的基址与 `AllocationBase`，再把两份的同一节分别 dump 出来比内容。
- **进程被 dump 后，某个模块的内存页哈希与磁盘不一致，且这些页的保护是 `PAGE_EXECUTE_READWRITE`** → 就地补丁或镂空写入留下 RWX，正常加载的代码页应当是 RX → 用 pe-sieve 的 `/shellcode` 与内建的哈希比对，定位第一处不一致的页。

## 核心知识点

### 「借壳」三种做法的共同点与分歧

三种被人混着叫的做法，本质都是「让载荷拥有一份看上去合法的身份」：

- **模块 Stomping**：目标模块已经通过正常路径加载并登记，攻击者把它的节内容覆盖成载荷。模块列表里有它，路径合法，签名对得上——但内存不是原样。
- **Module Overloading**：先用合法 DLL 建 `SEC_IMAGE` 段并映射，再按节写入载荷，最后把保护改成 RX 并跳到入口。同样有模块记录（如果补了登记），路径合法。
- **Phantom DLL Hollowing**：映射合法 DLL 的映像进进程，但**不登记**进模块链表，然后把映射视图里的内容镂空替换。路径合法（`MappedFileName` 照样返回真路径），模块列表里却查不到。

三者的共同点是都借用了一个真实存在、签名有效的文件作为「壳」，所以任何只检查「路径是否存在、签名是否有效」的判据都会通过。分歧点在两个维度：**是否登记**（幽灵不登记）与**内容的替换范围**（stomping 覆盖已加载的节，hollowing 是映射后再写，可能连 PE 头都改）。这两个维度直接决定了证据落在哪里：前者看模块链表，后者看内存与磁盘的差异。

### Phantom 的第一步：把幽灵 DLL 变成已加载的映像

关键动作是「手工映射」，全程不经过 `LdrLoadDll`：先 `NtCreateSection` 以 `SEC_IMAGE` 打开一个合法 DLL，得到节对象；再 `NtMapViewOfSection` 把该节映射到当前进程（或目标进程）的地址空间。`SEC_IMAGE` 是核心参数——它让内核按 PE 布局映射节，而不是按文件偏移平铺，映射出的区域 `Type` 才会是 `MEM_IMAGE`，`GetMappedFileName` 才会返回那个真路径。

正因为没走加载器，`LdrRegisterDllNotification` 这类用户态回调不会触发，PEB 的三条链表（`InLoadOrderModuleList`/`InMemoryOrderModuleList`/`InInitializationOrderModuleList`）里都没有这条记录。内核侧的映像映射通知仍然会看到一次映射事件，但用户态枚举模块看不到它，两者的差值就是「幽灵」。

这一步还有一个副作用值得记住：映射建立后，区域的保护属性来自节头（通常代码段 RX、数据段 RW），而写入载荷必须突破 RX，于是必然出现一次保护修改或一次换了权限的再映射——这也是为什么「保护变化序列」比「最终保护值」更有信息量。

### 二次 SECTION 与「文件背书」的剥离

有些实现会做两步：第一次用合法 DLL 建段并映射，先把「合法映像」的样子立起来；第二次用载荷自己建一个段（`SEC_COMMIT`，不带文件）再映射进来，或者直接在第一次映射的视图上写字。两次 section 的差别决定了事后能查到什么：

- 若内容写在**第一次的映像视图**里，区域仍是 `MEM_IMAGE`、`MappedFileName` 仍返回合法路径，但被写过的页会触发写时复制，成为私有副本；这些页在页表里已不是文件页，部分工具链下对该页查 `MappedFileName` 会返回空——同一个区域里出现「有的页有名字、有的页没名字」，是很强的镂空证据（具体表现随构建与工具版本变化，需实测确认）。
- 若内容写在**第二次的私有段**里，则这块区域 `Type` 是 `MEM_PRIVATE`，`MappedFileName` 为空，与「幽灵」是两个不同的判据；它的隐蔽性来自「和合法映像相邻」，靠地址邻近性骗过肉眼。

理解了这一点，取证时的顺序就确定了：先按 `AllocationBase` 把区域归组成模块，再看每个模块内有没有「页属性与节属性不符」的片段，最后才谈内容比对。

### 镂空与写入：RW → RX 的时序

写入必须发生在保护被放开之后、执行之前。典型序列是：`NtProtectVirtualMemory(base, size, PAGE_READWRITE)` → 逐节/逐块 `memcpy` → `NtProtectVirtualMemory(base, size, PAGE_EXECUTE_READ)` → 跳转到入口（可能先 `RtlAddFunctionTable` 注册展开信息，否则异常无法 unwind）。

这个序列里有三个可以下手的地方：一是保护修改的调用本身（断点最稳）；二是写入完成后、改回 RX 之前的窗口（此时可以 dump 到完整的明文载荷）；三是跳到入口的瞬间（此时 `RIP` 落在幽灵映像的地址范围内，而该范围不在任何模块的节里，`RtlLookupFunctionEntry` 找不到展开信息）。

如果实现图省事直接用 `PAGE_EXECUTE_READWRITE` 收尾，那么「映像页是 RWX」本身就是一个反常规信号：正常加载的映像不会有 RWX 的代码段。

### 证据链：MEM_IMAGE + 空 MappedFileName + 模块列表缺失

三个数据源各自独立，交叉起来才构成完整证据：

| 数据源 | 幽灵映像的表现 | 拿法 |
| --- | --- | --- |
| `VirtualQueryEx` 的 `Type` | `MEM_IMAGE`（伪装成功） | 遍历区域，记 `AllocationBase`/`Protect`/`State` |
| `GetMappedFileName` | 未写页返回真路径，被写页可能为空 | `psapi!GetMappedFileNameA(hProcess, addr, ...)` |
| 模块枚举 | 缺失 | `EnumProcessModules`/PEB 三条链表 |
| 内容与磁盘比对 | 不一致（镂空） | 按节 dump 后与文件逐节 hash |
| 页表/工作集 | 私有副本页比例异常高 | `QueryWorkingSetEx`（需实测校准） |

单看任何一条都会误判：只看 `Type` 会把 `MEM_IMAGE` 当成合法；只看模块列表会漏掉幽灵；只看 `MappedFileName` 会被合法路径骗过（路径是文件给的，不是内容给的）。必须至少交叉两条，其中「模块列表缺失」与「内容与磁盘不一致」是最难伪造的一对。

### 与 Process Hollowing / 模块 Stomping 的命名混淆

名字容易混，判据必须分开：

- **Process Hollowing（T1055.012）**：针对的是**进程映像**（主模块）。先挂起创建进程，再 `NtUnmapViewOfSection` 卸掉原映像，写入新映像后改 `RCX`/`ImageBaseEntryPoint` 恢复执行。证据是「主模块区域被换掉、入口点不在原模块范围内」。
- **模块 Stomping**：针对的是**已加载的普通模块**，模块仍在链表中，内容被覆盖。证据是「模块在列表里但内存与磁盘不一致」。
- **Phantom DLL Hollowing**：针对的是**不登记的映射**，模块根本不在链表里。证据是「区域是映像、有合法文件名、但没有任何模块记录」。

三者的共同后果是「内存里的东西和盘上的东西对不上」，所以 dump 与重建的手法可以复用；但定位入口的第一步完全不同：Process Hollowing 看进程主模块的入口与 `PEB->ImageBaseAddress`，Stomping 看 `EnumProcessModules` 里各模块的节哈希，Phantom 则是先找出「列表里没有但内存里像映像」的区域。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：`NtCreateSection`/`NtMapViewOfSection`/`NtProtectVirtualMemory` 属于 NT 原生接口，在 Win10 19045 与 Win11 22631/26100 上行为一致；`SEC_IMAGE` 的语义没有变过。变的是**记录粒度**：页保护变化的遥测更细、内存扫描类工具（pe-sieve 系列）的判据更全，以及部分构建上「被写过的映像页是否还报告文件名」这类细节在漂移。

**当前状态分层**：原语成立（映射与写入不受限制，普通用户权限即可对自身进程操作）；「需要额外前置条件」包括——想跨进程映射必须有目标进程的句柄与相应权限，想写入 `SEC_IMAGE` 视图必须先改保护，想执行必须先把页改成可执行（部分策略下 RW→RX 会触发告警）；「已被默认策略封堵」的一层是签名与加载策略：`SEC_IMAGE` 映射本身不做签名校验（那是在 `LdrLoadDll` 路径上做的），所以「绕过签名」这件事不成立也不需要，真正被封的是「登记」——任何依赖加载器登记的机制都看不到幽灵；「完全失效」这一层在当前构建上还轮不到，因为判据本身靠内存扫描而非加载器。

**失效原因与 2024–2026 变化**：没有针对该技术的补丁，压制来自检测侧。2024 年以后，内存扫描工具的 phantom 判定从「区域是映像且不在模块列表」扩展到「区域内容与磁盘文件不一致」「私有副本页比例」「节表与映射尺寸矛盾」的组合判据，误报下降、命中率上升；同时 CFG/CET 一类控制流保护策略，让「跳到不在任何登记模块内的地址」在开启严格模式的进程上更容易被拦（该行为随进程的缓解策略配置而定，未验证具体覆盖率）。因此 2024–2026 的实践趋势是：幽灵映射仍在用，但更多作为「外壳」给载荷造一个可信的地址来源，真正的代码执行路径往往另有安排。

## 攻击链与解题流程

### Step 1：找出「像映像但不在列表里」的区域

**目的**：先把嫌疑区域钉死，避免在整块地址空间里盲扫。

**命令**：

```text
pe-sieve64.exe /pid <pid> /shellcode /data 3 /out results
# 关注输出里的 phantom / replaced / implanted 分类与 base 地址
```

```text
0:000> !address -f:Image         # WinDbg 列出映像类型区域
0:000> lm                       # 对比模块列表，差值即嫌疑
```

**失败分支**：pe-sieve 什么都没报，`!address` 也正常。可能技术不在内存侧（例如载荷放在加密堆里，执行时解密），回到 `NtProtectVirtualMemory` 上按「新增可执行区」的时序抓。

### Step 2：确认区域的文件背书与来源

**目的**：判断这块区域挂在哪个文件上——有真路径的幽灵才具备「合法身份」这一特征。

**命令**：

```text
0:000> !vad                          # 或者用 Process Hacker 的 Memory 页看 File 列
0:000> .shell -ci "!vad" findstr /i "Image"
```

同一地址用 `GetMappedFileNameA` 查一次文件名，再与 `!address` 报告的 `Type` 对照。

**失败分支**：`GetMappedFileName` 返回空，但 `Type` 是 `MEM_IMAGE`。这本身是强证据（被写过的私有副本页），不要就此放弃；继续走 Step 3 按内容比对。

### Step 3：内存与磁盘逐节比对，定位镂空范围

**目的**：把「哪些字节被换了」缩小到节一级，后续 dump 与重建才有针对性。

**命令**：

```bash
# 从磁盘取原始文件，按节 dump 内存后逐节比较
dumpbin /headers legit.dll | findstr /i "VirtualSize SizeOfRawData"
rizin -2 -q -c 'iS' legit.dll
```

内存侧用 `pe-sieve` 的 dump 或调试器 `.writemem` 落盘，再对每个节算 hash 比较。

**失败分支**：所有节都一致。说明没有镂空，或者镂空的是 PE 头之外、节表未覆盖的尾部区域；检查 `SizeOfImage` 之后是否还有可执行的私有区（用 Step 1 的地址遍历继续往后看）。

### Step 4：在写入窗口或入口处拿明文

**目的**：镂空可能分多次写入（先写一部分、解密后再写一部分），一次静态 dump 未必完整。

**命令**：

```text
bp ntdll!NtProtectVirtualMemory
# 命中后看参数：rcx=进程句柄, rdx=&Base, r8=&Size, r9=&NewProtect
# NewProtect 为 PAGE_EXECUTE_READ 或 PAGE_EXECUTE_READWRITE 时，切换前后各 dump 一次
```

**失败分支**：断点一直不命中。可能是直接用了 `VirtualProtect`（用户态薄封装，仍会落到同一处，检查断点是否被内联钩子绕过），或者区域在映射时就已经是可写（`SEC_COMMIT` 私有段），根本不需要改保护——那就改用「写入指令」定位：对目标区域下硬件写断点（`ba w`），只在写入时停。

### Step 5：转储、修表、重建可分析样本

**目的**：把幽灵映像变成静态分析工具能打开的 PE。

**命令**：

```text
0:000> .writemem C:\dump\phantom.bin <base> L?<SizeOfImage>
# 落盘后按 PE 头修正节偏移，或交给 pe-sieve 的 dump 结果
```

重建三件事：按节表把 `PointerToRawData` 与 `VirtualAddress` 对齐、按 `SizeOfHeaders` 保留头部、重算 `CheckSum`；如果代码被搬到了私有区，还要判断入口是否原本就在映像外。

**失败分支**：dump 出来跑不起来。常见原因是只 dump 了 `SizeOfImage` 但写入越过了这个边界（节尾扩展），或 `SizeOfHeaders` 里的节表也被改过导致按表对齐就对不齐。此时改用「按 VAD 区域整段 dump + 手工按节切」，不要相信被改过的节表。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 经典幽灵映射 + 整节覆盖 | 需要可信地址来源 | 映射合法 DLL 后按节写入，不登记 | 证据齐：映像类型、文件名合法、模块缺失、内容不一致 |
| 仅改写入口附近少量字节 | 只需要跳板 | 只动几十字节，节哈希差异集中在开头 | 差异面小但仍在；入口处出现与原文件不符的跳转是硬证据 |
| 用 `SEC_COMMIT` 映射同一文件（非映像） | 想要文件背书但不要 PE 布局 | 区域 `Type` 是 `MEM_PRIVATE`，`MappedFileName` 仍可能有值 | 与「幽灵」判据不同：没有 `MEM_IMAGE`，靠文件名与模块缺失组合识别 |
| 二次 section：payload 自建段再映射 | 想彻底摆脱文件背书 | 无文件名、无映像类型，纯私有提交 | 与前几种证据面相反；只能靠「可执行私有区 + 调用来源」判定 |
| 映射进目标进程而非自身 | 跨进程投放 | 目标侧出现幽灵映像，源进程无痕迹 | 目标进程的模块列表与映射来源跨进程可见；需目标进程句柄 |
| 覆盖已加载模块（stomping） | 模块已在列表里不想额外映射 | 模块在列表，内容被换 | 与本文的判据在「是否登记」上相反，见边界文件 |
| 映射合法 DLL 但当诱饵，载荷放堆区 | 想误导分析者 | 幽灵映像本身完全干净 | 诱饵的成本是额外约 1–2MB 地址空间；真相在私有区 |
| 镂空后再改回原保护并延迟执行 | 想躲「RW→RX」序列 | 保护变化发生在极早阶段，之后长时间静默 | 时序更难抓；但写入产生的私有副本页不会消失 |
| 用事务化文件（Doppelgänging 式）绕过文件背书 | 需要一张盘上「干净」的文件 | 段来自临时被改的文件，回滚后磁盘无痕迹 | 证据只剩内存侧；文件系统日志与事务是另一条线 |

## 工具与脚本模板

- **pe-sieve**：`/pid <pid> /shellcode /data 3`，phantom/replaced 分类与区域 dump 是首选入口；对已落盘的 dump 可用 `/dmp` 模式复扫。
- **hollows_hunter**：批量扫描运行中的进程，自动 dump 可疑模块，适合在 CTF 里快速筛出被动手脚的进程。
- **Process Hacker / System Informer**：Memory 页看区域 `Type`/`Protect`/`File`，Modules 页看登记情况，两页对照就是「幽灵」的第一现场。
- **WinDbg**：`lm`/`!address -f:Image`/`!vad`，配合 `dt _PEB @$peb` 手工遍历三条模块链表。
- **Volatility 3**：`windows.malfind` 找可疑可执行区，`windows.ldrmodules` 直接比较三条链表的不一致，`windows.vadinfo` 看区域属性；对内存镜像离线分析最顺。
- **x64dbg + ScyllaHide**：动态跟踪 `NtMapViewOfSection`→`NtProtectVirtualMemory`→跳转三段，ScyllaHide 减少反调试干扰；Scylla 用于修复被搬走的导入表。
- **API Monitor**：按 API 过滤 `NtCreateSection`/`NtMapViewOfSection`/`VirtualProtect`，适合快速拿到调用参数而不必下断。
- **dumpbin / rizin**：`dumpbin /headers` 与 `iS` 打印节表，用于内存与磁盘的节级对照。
- **wpr / wpa**：采集页保护变化与映像映射事件，导出时间线，判断「映射→写→激活」的先后。
- **Sysmon / ETW（内核映像通知）**：能看到映像映射事件，与用户态模块列表做差值，是「幽灵」在遥测侧的落点。

下面这段脚本做只读枚举：把目标进程里「类型是映像、基址却不在模块列表」的区域全部列出来，并附上它挂的文件名与头部魔数——这就是幽灵映像的嫌疑清单。

```python
#!/usr/bin/env python3
"""枚举 phantom 映像嫌疑区（只读，需与目标进程同位数并以管理员运行）。"""
import ctypes
import sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_QUERY_INFORMATION, PROCESS_VM_READ = 0x0400, 0x0010
MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE = 0x1000, 0x1000000, 0x20000


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("_pad1", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD),
                ("_pad2", wintypes.DWORD)]


def module_bases(hp):
    """EnumProcessModules：返回当前进程登记过的模块基址集合。"""
    arr = (ctypes.c_void_p * 1024)()
    need = wintypes.DWORD()
    if not k32.K32EnumProcessModules(hp, arr, ctypes.sizeof(arr), ctypes.byref(need)):
        print(f"[!] EnumProcessModules 失败: {ctypes.get_last_error()}")
        return set()
    return {arr[i] for i in range(need.value // ctypes.sizeof(ctypes.c_void_p))}


def mapped_name(hp, addr):
    buf = ctypes.create_string_buffer(512)
    n = psapi.GetMappedFileNameA(hp, ctypes.c_void_p(addr), buf, 512)
    return buf.value.decode("mbcs", "replace") if n else "<空>"


def main(pid):
    hp = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    if not hp:
        print(f"[!] OpenProcess 失败: {ctypes.get_last_error()}")
        return
    bases = module_bases(hp)
    print(f"[*] 已登记模块 {len(bases)} 个")

    mbi, addr, suspects = MBI(), 0, 0
    while k32.VirtualQueryEx(hp, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        base = mbi.BaseAddress or 0
        if mbi.State == MEM_COMMIT and mbi.Type == MEM_IMAGE and mbi.AllocationBase not in bases:
            suspects += 1
            head = ctypes.create_string_buffer(2)          # 头部魔数：MZ 说明确实像 PE
            got = ctypes.c_size_t()
            k32.ReadProcessMemory(hp, ctypes.c_void_p(base), head, 2, ctypes.byref(got))
            tag = "MZ" if head.raw[:2] == b"MZ" else "--"
            print(f"[+] alloc=0x{mbi.AllocationBase or 0:012x} base=0x{base:012x} "
                  f"size=0x{mbi.RegionSize:08x} prot=0x{mbi.Protect:02x} {tag} "
                  f"file={mapped_name(hp, base)}")
        addr = base + mbi.RegionSize
        if not addr:
            break

    print(f"[*] 映像类型但未登记的嫌疑区 {suspects} 个")
    k32.CloseHandle(hp)


if __name__ == "__main__":
    main(sys.argv[1])
```

判断时把握两点：`alloc` 相同但 `base` 不同的多条记录往往属于同一个模块被拆成的多个 VAD，归组后再看是否整体不在 `bases` 里；`file=` 为 `<空>` 而 `Type` 是 `MEM_IMAGE` 的区域，大概率是被写过的私有副本页，值得单独 dump。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 内存与磁盘整文件 hash 一致，却仍可疑 | 镂空只改了少数页，或者改的是节表未覆盖的尾部 | 按节比对而不是整文件 hash；再检查 `SizeOfImage` 之后的可执行私有区 |
| `GetMappedFileName` 返回合法路径就认为区域干净 | 路径来自文件背书，与内容无关 | 对同一地址 dump 后与磁盘文件比节内容 |
| 把同一模块拆出的多个 VAD 当成多个幽灵 | `VirtualQueryEx` 按区域返回，不是按模块 | 先按 `AllocationBase` 归组，再判断整组是否在模块列表 |
| `EnumProcessModules` 漏掉 32 位模块 | WOW64 下枚举受位数影响 | 用同位数进程或改走 PEB 链表手工遍历 |
| dump 出来的映像跑不起来 | 只按 `SizeOfImage` 截断，或节表已被改 | 按 VAD 整段 dump 后手工切节，逐节核对原始 `SizeOfRawData` |
| 在 `NtProtectVirtualMemory` 断点处看不到写入 | 区域映射时就带写权限，或写入用 `SEC_COMMIT` 私有段 | 改对区域下硬件写断点（`ba w`），只在真正写入时停 |
| 把 Process Hollowing 的判据套到幽灵上 | 两者针对的对象不同（主映像 vs 未登记映射） | 先确认目标区域是不是进程主模块，再选判据 |
| pe-sieve 报 phantom 但手工枚举正常 | 扫描对象是 dump 文件而非活进程，或 pid 取错 | 确认 `/pid` 与转储来源一致，用活进程复扫一次 |

## 进阶方向

- 被写过的映像页在工作集里是否仍被标记为文件页，能否用 `QueryWorkingSetEx` 的比例指标做量化判据，需要在 19045/22631/26100 上分别校准（未验证）。
- `SEC_IMAGE` 映射是否触发内核映像加载通知、以及不同 provider 对该事件的字段完整度，随构建变化，需实测（未验证）。
- CFG/CET 在严格模式下对「跳到未登记模块地址」的拦截覆盖率，逐进程缓解策略差异大（未验证）。
- 跨进程幽灵映射在目标侧留下的 VAD 与源进程句柄的对应关系，能否通过句柄表反推投放者（未验证）。
- 事务化文件回滚后，内存侧保留的段与文件系统日志的关联强度，取证价值取决于卷配置（未验证）。

## 参考来源

- [pe-sieve（hasherezade/pe-sieve）](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [hollows_hunter（hasherezade/hollows_hunter）](https://github.com/hasherezade/hollows_hunter) （访问于 2026-12-14）
- [ZwMapViewOfSection — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwmapviewofsection) （访问于 2026-12-14）
- [ZwCreateSection — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwcreatesection) （访问于 2026-12-14）
- [Memory Protection Constants — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants) （访问于 2026-12-14）
- [MITRE ATT&CK T1055.012 — Process Hollowing](https://attack.mitre.org/techniques/T1055/012/) （访问于 2026-12-14）
- [MITRE ATT&CK T1620 — Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
- [Volatility 3 文档](https://volatility3.readthedocs.io/) （访问于 2026-12-14）
