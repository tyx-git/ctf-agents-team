---
title: "CTF Reverse - 崩溃转储与 Minidump 分析"
categories: ["reverse"]
topics:
  - "Minidump 流结构与目录"
  - "模块列表与内存映射"
  - "线程上下文与异常记录"
  - "从 dump 还原调用栈与参数"
signals:
  - "目标是 .dmp/.mdmp 文件或 Windows Error Reporting 目录"
  - "文件头是 MDMP 或含 PAGEDU64 签名"
  - "分析目标是崩溃现场而非可执行文件本身"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 崩溃转储与 Minidump 分析

> **适用版本**：Windows 7–11 用户态 Minidump（DbgHelp 6.1 起）、Windows 内核转储 `PAGEDU64`、Linux 2.6+ ELF core
> **最后更新**：2026-12-10
> **覆盖**：容器与目录解析、关键流字段、模块与 PDB 符号回填、线程上下文与异常记录、手工栈回溯、工具链与自动化脚本
> **参考**：MINIDUMP 格式规范（minidumpapiset 定义）、Microsoft 调试器文档、Breakpad 栈遍历器设计、skelsec minidump 解析库、ELF core 与 NT_PRSTATUS 约定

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

- 先看魔数：开头 4 字节是 `4D 44 4D 50` 就是用户态 Minidump，是 `50 41 47 45`（`PAGE`）就是 Windows 内核转储，是 `7F 45 4C 46` 就按 ELF core 处理。
- 再看体量：几十 KB 通常只有栈与模块头，几百 MB 才可能带完整堆页，"能不能查堆"由体积先给出答案。
- 再看来源：`WER` 目录、`LocalDumps` 注册表键、`Crashpad` 目录产出的文件名带进程名与时间戳，常被打包成压缩包给出。
- 再看完整度：有 `ExceptionStream` 就是原生崩溃现场；只有内存流而没有异常流，说明是外部工具抓的快照。
- 最后看位数：`SystemInfoStream` 的 `ProcessorArchitecture` 决定 `CONTEXT` 布局，选错架构后面全是噪声。

- 看到 `MDMP` 且 `NumberOfStreams` 大于 5，说明是完整度较高的用户态转储，下一步先导出目录表核对类型集合。
- 看到 `ExceptionCode` 为 `0xC0000005`，说明是访问违例，下一步读 `ExceptionInformation[0]` 与 `[1]` 分清读、写、执行并定位出错地址。
- 看到模块的 `CvRecord` 以 `RSDS` 开头，说明带 PDB 指纹，下一步拿 `GUID` 加 `Age` 去符号服务器或本地构建目录找同名 PDB。
- 看到某个候选返回地址落在 `SizeOfImage` 区间内，说明它是真代码地址，下一步减 1 后按模块偏移反汇编。
- 看到 `MiscInfoStream` 里 `ProcessId` 与题目环境对不上，说明 dump 来自别的进程或已被裁剪，下一步以 `SystemInfoStream` 的版本号重算偏移。
- 看到 ELF 头且 `Type: CORE`，说明是 Linux 转储，下一步用 `readelf -n` 取 `NT_PRSTATUS` 寄存器与 `NT_FILE` 映射。

判读优先级（时间不够就按下面顺序砍）：

1. 异常流：崩溃指令与异常码，决定"是不是可写内存被当成代码或指针"。
2. 模块流：地址归位，决定后面能不能落到反汇编。
3. 线程栈：还原调用链与参数。
4. 内存流：找可控数据，决定利用是否成立。
5. 系统信息与杂项流：版本与进程一致性校验，只在结论冲突时回头查。

## 核心知识点

下面六节按"容器 → 流 → 符号 → 上下文 → 栈 → 工具"推进，每一节都能独立落到一条可执行动作上。

### 1. 容器：魔数、目录与三元组

Windows 用户态转储以 `MDMP` 打头（字节序 `4D 44 4D 50`），紧跟 6 个 4 字节字段：`Version`、`NumberOfStreams`、`StreamDirectoryRva`、`CheckSum`、`TimeDateStamp`、`Flags`。
`Version` 常见值是 `0x0000A793`，不同 DbgHelp 版本略有差异，但字段顺序几十年没变，按固定偏移硬读是安全的。
`Flags` 是"能查到什么"的总闸：`0x00000002` 含全内存、`0x00000004` 含句柄、`0x00000200` 含私有读写页、`0x00010000` 含私有写拷贝页、`0x00002000` 含代码段。
Triage 型转储（`Flags` 为 0 或只置了少量位）通常只有线程栈与模块头，堆上痕迹近乎为零，先确认这点能省掉大量无用搜索。
目录是从 `StreamDirectoryRva` 起的连续数组，每项 12 字节三元组：`StreamType`、`DataSize`、`Rva`，全部 4 字节小端。
`Rva` 是相对文件起始的偏移，既不是虚拟地址也不是相对目录的偏移，手工解析第一处翻车几乎都在这里。
目录扫描的终止条件是读到 `StreamType == 0`（`MINIDUMP_END_OF_STREAM` 哨兵）或读满 `NumberOfStreams` 条。
同一类型流可以出现多次（分段内存流是典型），合并时按 `StreamType` 分组，不要用后出现的覆盖先出现的。
解析第一步永远是表驱动：先把所有 `(StreamType, DataSize, Rva)` 打印出来，再决定读哪几条。
常见编号先记这几个：3 线程、4 模块、5 内存、6 异常、7 系统信息、9 内存 64、15 杂项信息、24 线程名。
每读一条流都要校验 `Rva + DataSize` 不超过文件长度，越界说明文件被截断，后续偏移全部要重算。
内核转储换容器：`PAGEDU64` / `PAGEDUMP`，前 4 字节是 `PAGE`，紧随 `DU64` 或 `DUMP`，头部按 `0x2000` 对齐。
内核头的 `DirectoryTableBase`、`PsLoadedModuleList` 等字段给出页表基址与模块链，用户态那套流类型在这里完全不存在。
Linux 侧是 ELF `ET_CORE`：`PT_NOTE` 放寄存器与进程信息，`PT_LOAD` 放被映射页，`NT_FILE` 给出映射路径表。
同一份样本可以用不同工具交叉验证同一字段，差异通常来自对 `Rva` 语义的误读，而不是工具自身的缺陷。
写解析器时把"文件偏移"与"虚拟地址"两套命名彻底分开，变量名带 `rva` 或 `va` 后缀能避免大半错误。
残留的 `Reserved` 字段必须原样跳过，不要因为值是 0 就省略步进，否则整个数组从第一项起就错位。
结论：容器层只回答三个问题——什么类型、多大、每条流在哪，后面的分析才有地基。

### 2. 关键流与其头部字段

`ThreadListStream(3)`：头是 `NumberOfThreads` 加 `BaseRva`，之后是 `MINIDUMP_THREAD` 数组，每项含 `ThreadId`、`Teb`、`Stack`、`ThreadContext`。
`ModuleListStream(4)`：`NumberOfModules` 加 `BaseRva`，之后是 `MINIDUMP_MODULE` 数组，是"地址归位到模块"的唯一索引。
`MemoryListStream(5)`：`NumberOfMemoryRanges` 加 `BaseRva`，描述符是 `StartOfMemoryRange` 加位置描述符，适合小体积转储。
`Memory64ListStream(9)`：`NumberOfMemoryRanges` 加 `BaseRva`，描述符只剩 `StartOfMemoryRange`，数据在 `BaseRva` 之后连续排布。
读 `Memory64ListStream` 时，第 N 段的长度由第 N+1 段的起点反推，最后一段由文件尾反推，这是最容易写错的地方。
`ExceptionStream(6)`：`ThreadId` 加 `ExceptionRecord` 加 `ThreadContext`，是唯一直接给出"崩在哪条指令"的流。
`SystemInfoStream(7)`：`ProcessorArchitecture`、`MajorVersion`、`MinorVersion`、`BuildNumber`、`NumberOfProcessors`，决定该选 x86 还是 x64 的 `CONTEXT` 布局。
`MiscInfoStream(15)`：`ProcessId`、`ProcessCreateTime`、`ProcessUserTime`、`Flags1`，用来确认 dump 与题目环境是否同一进程。
`ThreadNamesStream(24)`：`ThreadId` 到线程名的映射，多线程题里能直接指出是哪个工作线程崩的。
`UnloadedModuleListStream(14)`：已卸载模块的基址与大小，回溯"崩在已卸载代码"时必查。
`MemoryInfoListStream(16)`：每段内存的 `BaseAddress`、`AllocationBase`、`Protect`、`State`，判断哪页可执行、哪页可写。
`HandleDataStream(12)`：句柄与对象类型，进程内有异常命名管道或文件句柄时能看出提权与落盘痕迹。
`BaseRva` 的语义是"数组第一个元素的位置"，不是"头部之后第一个空闲字节"，差一个头部大小就整体错位。
位置描述符由 `DataSize` 加 `Rva` 组成，凡指向变长数据的字段用的都是它，不要和目录项的三元组混淆。
字符串一律是 `MINIDUMP_STRING`：4 字节长度（单位是字节不是字符）加 UTF-16LE 内容，长度不含结尾空字符。
流在文件里的排列顺序不保证等于编号顺序，按目录顺序遍历、按类型分发才是稳的写法。
如果某条流存在但 `DataSize` 极小，通常是被裁剪过，此时以异常流与线程流为优先，其余按需再读。
结论：六个流（3、4、5 或 9、6、7）就够完成八成题目，剩下的按具体线索补读。

### 3. 模块、CodeView 与符号回填

`MINIDUMP_MODULE` 开头的四个 4 字节字段是 `BaseOfImage`、`SizeOfImage`、`CheckSum`、`TimeDateStamp`，这四个值就能唯一确定一份二进制。
`ModuleNameRva` 指向完整路径，路径里的构建目录名常常直接暴露版本、项目名甚至编译机用户名。
`CvRecord` 与 `MiscRecord` 都是位置描述符，但符号来源只看 `CvRecord`。
`CvRecord` 里的 CodeView 记录以 `RSDS`（`0x53445352`）开头：16 字节 GUID 加 4 字节 `Age` 加以空字符结尾的 PDB 路径。
老式记录是 `NB10`：`Offset`、`TimeDateStamp`、`Age`、路径四项，遇到它说明符号只能按时间戳匹配。
PDB 的查找键是 `GUID` 加 `Age` 而不是文件名，符号服务器按"PDB 名加 GUID 与 Age"组织目录，路径只用于回原始构建。
`TimeDateStamp` 加 `SizeOfImage` 能验证"手头这份可执行文件是不是产生 dump 的那份"，竞赛里给错版本很常见。
没有 PDB 时退到导出表：解析 PE `Export Directory`，把函数 `RVA` 加 `BaseOfImage`，至少能认出库函数名。
再退一步用特征：模块版本字符串、导入表顺序、编译器常量都能当指纹，配合 `strings -el` 快筛。
`SizeOfImage` 一定按页对齐，只有落在 `[BaseOfImage, BaseOfImage + SizeOfImage)` 内的地址才算代码地址。
`CheckSum` 在用户态通常是 0，别拿它当完整性依据，它由链接器可选生成。
32 位模块与 64 位模块的地址宽度不同，混合转储里要按 `SystemInfoStream` 的架构分派解析。
Linux 侧没有 PDB：看 `.note.gnu.build-id`、分离符号目录，或按 `NT_FILE` 给出的映射路径回溯发行包版本。
反查方向固定：先用区间找模块，再算 `addr - BaseOfImage` 得偏移，绝不要先猜模块名再验证。
多个模块的地址区间重叠时，按 `TimeDateStamp` 与加载顺序取最可能的那个，并在结论里标注不确定性。
符号回填后重新跑一次栈遍历，帧名从裸地址变成函数名，是"符号真的对上了"最直接的证据。
把模块表导出成"基址 大小 路径 时间戳"的清单，后面所有偏移换算都以这份清单为准。
结论：模块流的价值不是列名单，而是给出"地址到文件"的可逆映射。

### 4. 线程上下文与异常记录

x64 的 `CONTEXT` 由 `ContextFlags` 标注有效性：`0x00100000` 是 AMD64 基位，或上 `0x1`（`CONTROL`）才有 `Rip`、`Rsp`、`Rbp`、`EFlags`。
整数寄存器位是 `0x2`（`INTEGER`），含 `Rax`、`Rcx`、`Rdx`、`Rbx`、`Rsi`、`Rdi`、`R8` 到 `R15`；只带控制位时读整型寄存器会得零。
Windows x64 调用约定里前四个整数参数在 `Rcx`、`Rdx`、`R8`、`R9`，第五个起才在栈上，且栈上留了 `0x20` 字节影子空间。
`Rsp` 指向当前栈顶，但异常发生时它已落在帧建立之后，回溯起点要结合 `Rip` 与栈内容一起判断。
`MINIDUMP_THREAD.Stack` 由 `StartOfMemoryRange` 加位置描述符组成，`StartOfMemoryRange` 是这段栈的虚拟地址。
读栈必须先做"栈虚拟地址减 `StartOfMemoryRange`，再加数据 `Rva`"的换算，直接拿虚拟地址当文件偏移是最常见错误。
`ThreadContext` 同样是位置描述符；x86 与 x64 的字段偏移完全不同，先读 `SystemInfoStream` 再选布局。
x86 的 `CONTEXT` 用 `ContextFlags` 高位 `0x00010000` 标识，除 `Eip`、`Esp`、`Ebp` 外还要看段寄存器与 `EFlags`。
`MINIDUMP_EXCEPTION` 的 `ExceptionCode` 是信息量最大的数字：`0xC0000005` 访问违例、`0x80000003` 断点、`0xC000001D` 非法指令、`0xC00000FD` 栈溢出、`0xC0000409` 快速失败。
访问违例时 `ExceptionInformation[0]` 是操作类型（0 读、1 写、8 执行），`[1]` 是出错地址，写违例基本等价于"指针被改"。
执行违例（元素 0 等于 8）说明 `Rip` 跳到了不可执行页，典型于覆盖函数指针或返回地址之后的落点。
`ExceptionAddress` 是出事指令地址，减模块基址即静态分析落点；它与 `Rip` 多数情况下相同，但并不总是。
`0xC0000409` 是 `/GS` 与 `/fastfail` 共用的快速失败码，`ExceptionInformation[0]` 的次级码能区分栈 cookie 被改与主动终止。
异常流里的 `ThreadId` 才是崩溃线程，线程数组第一个未必是它，按顺序取会分析错线程。
`Teb` 地址可用于反查栈范围、TLS 与 `PEB`，多线程题里能确认崩的是不是主线程。
若 `ContextFlags` 被裁剪到只剩控制位，参数寄存器全为 0，此时只能靠栈内存反推参数。
同一个 `ExceptionAddress` 在不同架构转储里对应不同字段，写脚本时把取寄存器的逻辑按架构分支隔离。
结论：异常流给"哪条指令、什么错、什么地址"，线程上下文给"寄存器与栈"，两者必须一起读。

### 5. 手工栈回溯

起点：从异常流取 `Rip` 与 `Rsp`，再把 `Rsp` 落到某条内存流区间里，换算成文件偏移。
逐 8 字节（x64）或 4 字节（x86）读候选值，凡落在任一模块 `[BaseOfImage, BaseOfImage + SizeOfImage)` 内的都记为候选返回地址。
候选地址要减 1 再反查，因为返回地址指向 `call` 的下一条指令，常落在函数外一字节处。
提高命中率：看候选地址前一条指令是否为 `E8`（相对调用）或 `FF 15`（间接调用），是则大概率是真调用。
有符号时改用栈展开：按 `Rip` 查 PE `.pdata` 里的 `RUNTIME_FUNCTION`，再读 `UNWIND_INFO` 的 prolog 描述，比启发式扫描准得多。
栈展开会明确告诉你"当前帧保存了哪些寄存器、栈指针如何回卷"，这是唯一能处理无帧指针优化的方法。
x86 在 `/Oy` 优化下 `Ebp` 只是普通寄存器，沿 `[Ebp]` 链走会得到假帧，此时启发式扫描是唯一选择。
系统帧要单独识别：`KiUserExceptionDispatcher`、`RtlDispatchException`、`RtlpAllocateHeap` 以及 `ntdll` 段内地址通常无利用价值，但能校准栈形。
栈溢出（`0xC00000FD`）时不要按常规顺序回溯，直接从栈底往上找被连续覆盖的返回地址区。
找到可疑返回地址后回查写入者：在内存流里搜该 8 字节序列，看它是否同时出现在栈与堆，能判断溢出源。
把候选帧按地址升序与调用方向排序，再与 `kv`、`bt` 的输出对照，不一致处通常就是帧指针被破坏的位置。
每帧都记录"模块加偏移加该偏移处字节"，方便在 IDA 里一键跳转与批量核对。
若所有候选都不落在代码段，说明栈上只剩数据，转去查 `ExceptionAddress` 附近的反汇编与间接调用。
循环缓冲式栈覆盖会留下重复模式（同一地址成片出现），这本身就是"被溢出"的强证据。
32 位进程跑在 64 位系统上时，WOW64 的栈与寄存器布局要按 32 位规则处理，用 `Esp` 而不是 `Rsp`。
还原参数时优先看调用点的前几条指令有没有把寄存器落到影子空间的动作，比纯猜寄存器可靠。
栈回溯结果要能解释崩溃指令的输入来源，否则它只是"看起来像调用链"的猜测。
结论：先异常地址、再栈展开、最后启发式兜底，三层递进，任何一层能解释清楚就停止。

### 6. 工具链与推荐流程

WinDbg 打开转储用 `-z`，进调试器后 `.ecxr` 切到异常上下文，`!analyze -v` 出摘要，`kv` 出带帧指针的栈。
`!threads` 列所有线程，`~<n>s` 切到指定线程，`dt ntdll!_TEB <addr>` 看 TEB，`!peb` 看进程参数与加载路径。
符号相关命令：`.sympath` 指本地缓存、`.reload /f` 强制重载、`!sym noisy` 打开发符号噪声、`lm` 看模块是否只剩 `export`。
`.dump` 能重新生成转储，`.writemem` 能把某段内存落盘，便于拿到外部工具做字节级比对。
Breakpad 的 `minidump_stackwalk` 只要转储加符号目录，输出纯文本栈，适合脚本化批量处理。
`minidump_dump` 打印完整流结构，是核对自写解析器最省事的对照物。
Python `minidump` 库能按流遍历，直接拿到模块表、线程上下文与内存段，写自动化脚本最快。
`pefile` 解析导出表与 `.pdata`，在没有符号时把函数边界还原出来。
`objdump` 或 `llvm-objdump` 按 `--start-address` 与 `--stop-address` 反汇编指定窗口，避免全量反汇编。
Linux core 用 `gdb`、`eu-stack`、`coredumpctl info`；`readelf -n` 直接读 `NT_PRSTATUS` 里的寄存器值。
流程顺序固定：异常码与地址、模块归位、内存流找可控数据、偏移映射到静态反汇编。
只关心"能不能利用"时，重点不是崩溃本身，而是内存流里有没有被当作地址或长度使用的可控数据。
`!analyze -v` 在裁剪转储上会误报，把它当线索而不是判决，最终结论必须自己复核。
同一份转储用两种工具各跑一次栈，差异点就是结构被破坏的位置。
中间结果（流表、模块表、栈候选、可控数据偏移）都落盘成文本，换工具重来时不用重做。
时间预算有限时按"异常流、模块流、栈、堆"的顺序推进，中途任一环节给出可控性证据即可提前收口。
交付物建议：一张"地址、模块加偏移、函数、语义"的对照表，加一段能复现的解析脚本。
结论：工具替你做格式解析，判断"崩溃点是否可控"这一步永远得自己完成。

## 攻击链与解题流程

### Step 1：确认容器类型与目标架构

**目的**：确定是用户态 Minidump、Windows 内核转储还是 ELF core，并锁定 32 位与 64 位。
**命令**：`Format-Hex crash.dmp -Count 64`（或 `xxd -l 64 crash.dmp`），随后读 `SystemInfoStream` 的 `ProcessorArchitecture`。
**失败分支**：前 4 字节既非 `MDMP` 也非 `PAGE` 也非 `ELF` → 可能被压缩或加密，先看是否为压缩包内文件；是 `MDMP` 但流数为 0 → 文件被截断，换完整样本。

### Step 2：导出目录与关键流

**目的**：把 `(StreamType, DataSize, Rva)` 全列出来，确认异常流、模块流、内存流是否都在。
**命令**：`minidump_dump crash.dmp > streams.txt`，或 `python -c "from minidump.minidumpfile import MinidumpFile as M; m=M.parse('crash.dmp'); print(m.sysinfo, m.exception)"`。
**失败分支**：解析库报 `struct.error` 或偏移越界 → 目录 `Rva` 被误读，退回手工按 12 字节三元组扫描，并校验 `Rva + DataSize` 不超过文件长度。

### Step 3：异常归位到模块

**目的**：拿到 `ExceptionCode`、`ExceptionInformation` 与 `ExceptionAddress`，把地址换算成"模块加偏移"。
**命令**：`windbg -z crash.dmp -c ".ecxr; !analyze -v; lm; q"`，再用 `lm` 输出的基址区间做减法。
**失败分支**：`lm` 里没有任何区间覆盖该地址 → 地址落在堆页或 JIT 页，改查 `MemoryInfoListStream` 的可执行属性，或按 `SizeOfImage` 重建映射。

### Step 4：手工重建调用栈与参数

**目的**：从 `Rsp` 起按返回地址启发式或 `.pdata` 展开，恢复至少三层调用并取出参数寄存器。
**命令**：脚本遍历栈内存输出"栈地址到模块加偏移"列表，再与 `kv` 的输出逐帧对照。
**失败分支**：候选全为 0 或全相同 → 栈被整体覆盖，改从 `ExceptionAddress` 反查调用者，或在内存流里搜重复地址模式定位溢出点。

### Step 5：映射到静态反汇编并判定利用

**目的**：把"模块加偏移"落到反汇编，判断崩溃指令是读写还是执行，以及操作数是否可控。
**命令**：`objdump -d --start-address=0x1100 --stop-address=0x1200 target.dll`，或在 IDA 里按偏移跳转。
**失败分支**：偏移落在导出表之外且无符号 → 用 `CheckSum` 与 `TimeDateStamp` 找回对应版本二进制，或按指令特征做模式匹配定位函数。

## 常见变体与绕过

- **全内存转储**：`Flags` 置了全内存位，堆页完整；判据是文件体积远大于栈大小、内存流条目上百。
- **Triage 裁剪转储**：只有栈与模块头，堆上数据缺失；判据是内存流条目很少且模块区间外地址读不到。
- **内核转储**：签名是 `PAGE` 加 `DU64`，头部按 `0x2000` 对齐；判据是文件开头 8 字节不是 `MDMP`。
- **WER 目录打包**：附带崩溃报告、完整转储、裁剪转储等多个文件；判据是目录里同时存在以进程名命名的报告文件。
- **Crashpad 转储**：文件名是随机 GUID，元数据在附属文件里；判据是同级目录存在报告与指标子目录。
- **ELF core**：`PT_NOTE` 里是 `NT_PRSTATUS`、`NT_PRPSINFO`、`NT_FILE`；判据是 `readelf -h` 显示 `Type: CORE`。
- **二次崩溃**：异常流指向的是异常处理钩子内的二次崩溃点；判据是 `ExceptionAddress` 落在注入模块或非原始二进制内。
- **跨架构转储**：64 位进程里跑 32 位子系统，系统信息报 x64 但上下文是 32 位布局；判据是 `Rip` 与栈内容对不上而 `Eip` 对得上。

## 工具与脚本模板

    - WinDbg：`-z` 打开转储，`.ecxr` 切异常上下文，`!analyze -v` 出摘要，`kv` 出栈。
    - `minidump_stackwalk`：Breakpad 的离线栈遍历器，参数是"转储文件 + 符号目录"。
    - `minidump_dump`：打印全部流与目录项，用来核对自写解析器。
    - Python `minidump`：`MinidumpFile.parse()` 之后按流取模块表、线程上下文与内存段。
    - `pefile`：解析导出表与 `.pdata`，在无符号时还原函数边界。
    - `objdump` 或 `llvm-objdump`：按起止地址反汇编，两个地址参数必须成对给。
    - `readelf -n`：读 ELF core 的 note 段，取 `NT_PRSTATUS` 寄存器与 `NT_FILE` 映射。
    - `gdb`：`info registers`、`bt`、`x/64gx $rsp`，Linux 侧最快复现崩溃现场。
    - `symchk` 与 `.reload /f`：按 `GUID` 加 `Age` 回填 PDB，缺符号时先核对 `TimeDateStamp`。
    - `Format-Hex` 带 `-Count`：只读文件头，避免把几百 MB 的转储全量读进内存。
    - `strings -el`：按 UTF-16LE 搜模块路径与错误提示，快速判断转储来源。
    - `.writemem`：把指定虚拟地址区间落盘，供外部脚本做字节级比对。

```python
from minidump.minidumpfile import MinidumpFile
m = MinidumpFile.parse("crash.dmp")
rec = m.exception.exception_records[0] if m.exception else None
print(hex(rec.ExceptionCode), hex(rec.ExceptionAddress))
for mod in m.modules.modules:
    lo = mod.baseaddress
    if lo <= rec.ExceptionAddress < lo + mod.size:
        print(mod.name, hex(rec.ExceptionAddress - lo))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 目录项读出来全是垃圾 | 把 `Rva` 当成虚拟地址或相对偏移 | 先按文件起始加偏移读取，并用 `Rva + DataSize` 做越界校验 |
| 流数组整体错位一项 | 漏跳了头部或 `Reserved` 字段 | 严格按结构体大小步进，先打印头部再取数组 |
| `Rip` 读到 0 | `ContextFlags` 不含整数或控制位 | 检查 `0x00100001` 位，必要时改用异常流里的上下文 |
| 栈回溯全是问号 | 没有 PDB 且未加载导出表 | 用 `TimeDateStamp` 加 `SizeOfImage` 校验版本，退化到导出表扫描 |
| 堆上数据看着可控却用不上 | Triage 型转储未包含堆页 | 查 `Flags` 是否含全内存位，否则换完整转储 |
| 64 位转储用 32 位调试器打开 | 架构不匹配 | 换 x64 调试器，或纯手工按架构分派解析 |

- 验证：文件头 4 字节、`NumberOfStreams` 与目录项数三者互相吻合，且每条流都不越界。
- 验证：用 WinDbg 与自写脚本各出一份栈，帧数与模块偏移必须一致，差异必须能解释。
- 验证：`ExceptionAddress` 减模块基址后落到反汇编，指令语义要与异常码一致（写违例应对应写内存指令）。
- 验证：内存流里认定的可控数据必须能被崩溃指令引用，否则"可控"只是巧合。
- 验证：静态分析所用二进制的 `TimeDateStamp` 与 `SizeOfImage` 必须与模块流完全一致。

## 进阶方向

- 深挖 ARM64 与 WOW64 下的 `CONTEXT` 布局差异，尤其是 32 位进程在 64 位转储里的寄存器折叠规则。
- 研究 `MINIDUMP_HANDLE_DATA_STREAM` 与内核对象句柄表，从转储还原完整对象图。
- 用 `.pdata` 与 `RUNTIME_FUNCTION` 实现不依赖符号的精确栈展开，并处理尾部调用。
- 研究 `MINIDUMP_MEMORY_INFO_LIST` 的 `Protect` 与 `State` 字段，自动标出可执行与可写页。
- 把堆块与静态反汇编交叉验证，还原一条完整的释放后使用或溢出利用链。
- 对比 Windows 内核转储与 ELF core 的等价字段，抽象出跨平台解析器。
- 研究托管与 JIT 进程（.NET、Electron）在转储里的特殊流与栈形态。
- 研究转储裁剪策略对证据完整性的影响，量化"缺哪条流会导致结论不成立"。

## 参考来源

- MINIDUMP 格式规范与 minidumpapiset 结构定义
- Microsoft 调试器文档：转储分析与 WinDbg 命令参考
- Breakpad 与 minidump_stackwalk 设计文档
- skelsec 的 minidump 解析库文档
- System V ABI 中 ELF core 与 `NT_PRSTATUS` note 的约定
- Windows 内核调试文档中的转储头与物理内存描述符说明
