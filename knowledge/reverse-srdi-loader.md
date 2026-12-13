---
title: "CTF Reverse - sRDI 反射 DLL 转 Shellcode"
categories: ["reverse"]
topics:
  - "sRDI 桩的三段式结构：自定位、映射、调用"
  - "PE 映像的节映射与基址重定位算术"
  - "字符串导入与哈希化导入的解析差别"
  - "导出哈希、user_data 与 DllMain 的调用约定"
  - "sRDI 与 Donut 的适用边界及产物特征"
signals:
  - "样本用 call/pop 或 PEB 遍历取自身基址，按页回退比对 PE 签名"
  - "进程私有提交区出现带节表且权限为 RX 的映像，模块列表里却没有它"
  - "CreateRemoteThread / QueueUserAPC 的起始地址落在无模块背书的可执行内存"
  - "映像头部被清零但 0x100 之后仍有规整的 IMAGE_SECTION_HEADER"
  - "样本内没有 GetProcAddress 明文字符串却完成 API 解析"
  - "Sysmon EID 7 的 ImageLoad 记录缺少内存中实际存在的模块名"
  - "线程起始地址用 NtQueryInformationThread 取回后不落在任何模块区间"
load_when: "样本出现反射加载桩、私有内存中的 PE 映像或哈希化 API 解析迹象，需要判断是否 sRDI 产物并规划导出调用复现与内存取证时加载本文。"
---

# CTF Reverse - sRDI 反射 DLL 转 Shellcode

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100) / Server 2019 (17763)·2022 (20348)·2025 (26100)，x86 与 x64 桩语义一致
> **最后更新**：2026-12-14
> **覆盖**：sRDI 生成物的结构解析、反射加载过程复现、导出调用约定与内存侧取证；不覆盖 Donut 的 .NET hosting、不覆盖 UUID/MAC 等前置编码层
> **参考**：monoxgas/sRDI 仓库、Stephen Fewer 的 ReflectiveDLLInjection、Microsoft PE Format 文档、hasherezade/pe-sieve
> **边界**：与 `knowledge/pwn-shellcode-staged-loader.md` 分工——该文讲 staged loader 与分阶段投递的整体形态，本文只讲 sRDI 这一种「DLL→PIC shellcode」的桩结构与复现细节；与 `knowledge/misc-windows-module-stomping.md` 分工——该文讲借已加载模块外壳，本文的反射加载不进 PEB 模块链表，两者证据面不同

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

- **入口是 `call $+5` 后紧跟 `pop reg`，或先 `mov rax, gs:[0x60]` 取 PEB** → 这是反射加载器在找自己的基址：返回地址或 PEB 里的 `DllBase` 都是现成的定位锚点，随后按页向下回退比对 `IMAGE_DOS_SIGNATURE`(0x5A4D) 与 `IMAGE_NT_SIGNATURE`(0x4550) → `rizin -2 -q -c 'e asm.bits=64;pd 40' shellcode.bin`，或 `objdump -D -b binary -m i386:x86-64 -M intel shellcode.bin | head -60`。
- **有 `gs:[0x60]` 访问，却没有 `GetProcAddress`/`LoadLibraryA` 明文字符串** → 说明 API 解析走的是哈希查表（反射加载器的惯用手法），不是静态导入 → 先 `grep -a -c 'GetProcAddress' sample.bin` 确认计数为 0，再在反汇编里搜 `C1 C8 0D`（`ror eax,13`）/ `C0 C8 0D`（`ror al,13`）形态的哈希循环。
- **`CreateRemoteThread` 的 StartingAddress 落在 `MEM_PRIVATE` 的 RX 区** → 代码不在任何已映射模块内，是反射加载后原地执行 → 看 Sysmon EID 8 的 `StartAddress` 与 EID 10 的 `SourceImage`/`TargetImage`/`GrantedAccess`，再用 Process Hacker 确认该地址的 `Type=MEM_PRIVATE`、`Protect=RX`。
- **`Sysmon EID 7 ImageLoad` 里没有某模块名，但内存中存在与 `SizeOfImage` 相当的映像** → 反射加载不走 `LdrLoadDll`，因此不产生 ImageLoad 事件，这个「缺失」本身就是信号 → 用 `tasklist /m` 的模块清单与 `VirtualQueryEx` 枚举出的映像区做差集。
- **区域首字节不是 `MZ`，但偏移 0x100~0x400 后出现连续的名字都在 8 字节内的节表** → 头部被主动清零（sRDI 的 clear-header 类标志），`RtlImageNtHeader` 会直接返回 NULL → `pe-sieve /pid <pid> /shellcode /data 3 /out ./dump /json` 用节表而非头部来识别。
- **映像的 `SizeOfImage` 比实际区域小，且节与节之间出现 `FileAlignment`(0x200) 而非 `SectionAlignment`(0x1000) 的间距** → 加载器按文件对齐而非内存对齐铺节，属自实现映射 → `dumpbin /headers payload.dll` 读原始对齐值做对照。
- **线程起始地址用 `NtQueryInformationThread(ThreadQuerySetWin32StartAddress=9)` 取回后不属于任何模块区间** → 反射加载后的入口线程，模块归属为空 → 把起始地址与 `CreateToolhelp32Snapshot` 遍历出的模块基址区间逐一比对。
- **shellcode 尾部出现 `mov rcx, <立即数>` 或 `lea rcx, [rip+...]` 后才 `call rax`** → 这是「指定导出哈希」路径，不是 DllMain 路径，`rcx` 里就是 `user_data` → 在该 `call` 下断点，直接读 `rcx` 指向的缓冲区。
- **堆或 `.rdata` 里出现 36 字节 UUID 形态、17 字节 MAC 形态的可打印串** → 载荷外面还套了一层字符串编码，反射加载是第二层 → 先按 G2 的 UUID/MAC 编码篇解码，本文不重复该层细节。
- **桩里出现 `RtlAddFunctionTable` / `RtlDeleteFunctionTable` 的哈希或直接调用** → 说明作者意识到「不在模块链表里的映像无法被 `RtlLookupFunctionEntry` 找到」，主动把 `.pdata` 折算成运行时函数表注册进去，否则映像内的 `try/except` 与栈展开全废 → 在 `RtlAddFunctionTable` 的第一个参数（`FunctionTable` 指针）上取地址，直接得到该映像的 `.pdata` 基址与条目数。
- **某块 `MEM_PRIVATE` 区域的 `RegionSize` 恰好等于某个合法 DLL 的 `SizeOfImage` 向上取整到页** → 说明是用该 DLL 的节布局铺出来的「镜像形状」私有内存，常见于把合法 DLL 当模板的自实现加载器 → 用 `dumpbin /headers` 取候选 DLL 的 `SizeOfImage` 做集合比对。

## 核心知识点

### 桩的三段式结构：定位、映射、调用

sRDI 的产物是「引导桩 + 目标任务 DLL」拼在一起的一段位置无关代码。桩开工后的顺序固定：先确定自身在内存中的基址（`call $+5`/`pop`、或从 PEB 的 `Ldr` 链表取、或由使用者通过 `user_data` 直接喂进来），再从自身尾部取出紧随其后的 DLL 映像；接着用 `VirtualAlloc`（或 `NtAllocateVirtualMemory`）按 `SizeOfImage` 申请一块 `PAGE_EXECUTE_READWRITE` 的私有内存，逐节复制、修重定位、解析导入；最后按 `DllMain(hinstDLL, DLL_PROCESS_ATTACH, lpReserved)` 调用，或按导出哈希调用目标函数。

三段之间的耦合点是**尾部结构体**：桩必须知道 DLL 从哪里开始、有多大、导出哈希是多少、`user_data` 在哪。这个结构体一般在生成期写入，位置在桩与 DLL 之间或 DLL 末尾，字段布局随仓库版本变动，解析时以「桩代码里被 `mov`/`lea` 常量引用的偏移」为准，不要照抄旧文章的结构。

定位这个结构体有个省事的办法：桩在取出 DLL 之前一定会把一个「基址 + 常量偏移」算成指针，跟着这条数据流走到第一次解引用，落点就是结构体首字段。反过来，如果桩完全不读尾部结构（例如生成时就按「桩紧贴 DLL、DLL 从自身末尾开始」的固定布局），那就没有结构体可找，直接把「桩长度」当偏移用——这也是不同版本产物最难跨版本套用的地方。

还有一个常被忽略的分支：`RtlAddFunctionTable`。x64 的异常展开依赖 `.pdata` 里的 `RUNTIME_FUNCTION` 表，系统默认只在 PEB 模块链表里找；反射加载的映像不在链表里，桩要么显式注册函数表，要么这个 DLL 里的 `__try/__except`、C++ 异常、以及依赖栈展开的运行时全部失效。看到注册调用，等于白送一份 `.pdata` 基址；看不到，则要预期被测 DLL 在异常路径上行为异常。

### 反射加载器的节映射与基址重定位

映射不是简单 `memcpy`：`IMAGE_SECTION_HEADER.PointerToRawData` 是文件内偏移，`VirtualAddress` 是相对基址的 RVA，复制起点必须是 `base + VirtualAddress`，长度取 `SizeOfRawData`，但实际映射范围要按 `SectionAlignment` 上取整。`.bss` 一类 `SizeOfRawData=0` 的节只占 RVA 空间，必须显式清零，否则残留堆数据。

重定位在 `DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]`（索引 5）里，按 4KB 块组织：每块头是 `PageRVA` + `BlockSize`，随后是 16 位条目，高 4 位是类型、低 12 位是块内偏移。x64 上真正要处理的是类型 10（`IMAGE_REL_BASED_DIR64`），把 8 字节目标加上 `delta = 实际基址 - OptionalHeader.ImageBase`；x86 是类型 3（`IMAGE_REL_BASED_HIGHLOW`），加 4 字节。类型 0 是填充，直接跳过；遇到未知类型应当中止并记录，静默跳过会在后续崩在莫名其妙的地方。

节权限要按 `Characteristics` 还原：带 `IMAGE_SCN_MEM_EXECUTE`(0x20000000) 的给 `PAGE_EXECUTE_READ`，同时带 `IMAGE_SCN_MEM_WRITE`(0x80000000) 的给 `PAGE_EXECUTE_READWRITE`，其余数据节给 `PAGE_READONLY`/`PAGE_READWRITE`。很多样本干脆整块留 RWX，这既是最省事的写法，也是最强的检测信号。

这里有个与「模块重载」路线的本质差别值得记住：反射加载走的是 `VirtualAlloc` 的私有提交（`MEM_COMMIT|MEM_RESERVE` + `PAGE_EXECUTE_READWRITE`），页表项背后没有文件对象；而 `SEC_IMAGE` 映射出来的区域是 `MEM_IMAGE`，页由文件（或另一个 section）背书，`NtQueryVirtualMemory(MemoryMappedFilenameInformation)` 能问出路径。所以判断「这是不是反射加载」时，只需问一句：这块可执行内存背后有没有文件？没有，且首部或节表能对上 PE 结构，基本就定了。

### 导入解析：字符串表与哈希化导入

标准路径遍历 `DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]`（索引 1）：每个 `IMAGE_IMPORT_DESCRIPTOR` 给一个 DLL 名 RVA，`OriginalFirstThunk` 指向名字表（`IMAGE_IMPORT_BY_NAME`），`FirstThunk` 是 IAT，写回解析结果时两者都要考虑——有些加载器只改 `FirstThunk`，有些改写 `OriginalFirstThunk` 指向的同一块内存，dump 之后会看到 IAT 已被填成运行时地址。

哈希化路径不碰导入表，而是把「DLL 名哈希 → 模块基址」「函数名哈希 → 函数地址」两张表内联在桩里。常见哈希是 ror13：每个字符先 `hash = (hash >> 13) | (hash << 19)`，再 `hash += c`，结果是 32 位常量。反查时不必猜，把目标机 `kernel32.dll`/`ntdll.dll` 的导出名全量走一遍同一算法即可对号入座；这一步是复现的关键，也是样本作者最容易被指纹化的地方——哈希常量在静态视图里是一串突兀的 `mov ecx, 0x????????`。

解析导出表时要处理转发（forwarder）：`IMAGE_EXPORT_DIRECTORY` 里命中的 RVA 若落在导出目录自己的范围内，那串不是函数而是 `"NTDLL.RtlAllocateHeap"` 形式的字符串，需要递归解析一层。反射加载器如果漏了这一步，表现是「哈希命中、地址也写进去了，一调用就跳进字符串字节里」——这类崩溃点很容易被误判成哈希算错，实际是转发未展开。另外 `NumberOfNames` 为 0 的 DLL 只能按序号取，而多数哈希实现只覆盖名字，遇到这种 DLL 会全表落空。

### 导出哈希、user_data 与 DllMain 的调用约定

不指定导出时，反射加载器走 DllMain 路径，并把调用者给的参数塞进第三个形参 `lpReserved`：`BOOL DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)`。这是反射加载的通用约定，不是 sRDI 独有，所以「参数从 `lpReserved` 进来」这条在看到任何位置无关的 DLL 加载器时都成立。注意 `fdwReason` 只会有 `DLL_PROCESS_ATTACH`(1)，不会走线程 attach/detach，依赖 `DLL_THREAD_ATTACH` 的逻辑在反射加载下永远不触发。

指定导出哈希时，桩调用 `void Entry(void *user_data)`，参数在 x64 的 `rcx`、x86 的栈顶。导出哈希覆盖的是导出名（不是序号），大小写敏感，哈希算错的表现是「DLL 已经映射成功、重定位和导入都对，但调用时跳到垃圾地址」——所以要先把「映射是否成功」与「导出是否命中」分成两个观测点。

### sRDI 与 Donut 的分工边界

| 维度 | sRDI | Donut |
| --- | --- | --- |
| 输入 | 需要导出或 DllMain 的 DLL | 原生 PE 或 .NET 程序集，也支持脚本类输入 |
| 输出 | 引导桩 + 目标 DLL | 自带解密/加载逻辑的完整 shellcode，通常体积更大 |
| 参数传递 | `user_data` 指针，约定简单 | 命令行参数、类名/方法名等结构化参数 |
| 托管代码 | 不负责 CLR 初始化 | 负责 CLR hosting，能跑 .NET 程序集 |
| 长处 | 产物小、调用约定可控、适合「调一个导出」 | 覆盖面广、参数体系完整、适合整体加载 |
| 共同弱点 | 内存里都会留下可识别的 PE 结构（节表、`SizeOfImage`、RX 节） | 同上，且加载器自身特征更明显 |

CTF 里判断走哪条的依据是输入形态：给了 `.dll` 且要求「调某个导出、传一段数据进去」→ 基本是 sRDI 类；给了 `.exe`/`.NET` 程序集、要求带命令行参数跑起来 → 基本是 Donut 类。两者可以串联（sRDI 包一个已经 Donut 化的 DLL），此时要按层剥。

### 内存侧证据：从头部清零到节权限

反射加载的映像是 `MEM_PRIVATE`，不是 `MEM_IMAGE`。这一条把 sRDI 与「模块重载/幽灵 DLL」彻底区分开：后两者的区域类型仍是 `MEM_IMAGE`，只是文件背书或模块链表状态异常。取证时按这个顺序看：区域 `Type`（Private 还是 Image）、`Protect`（是否有 RX/RWX）、首字节是否是 `MZ`、0x3C 处 `e_lfanew` 是否指向合法 `PE\0\0`、节表是否可解析、`SizeOfImage` 与 `RegionSize` 是否匹配。

清头部只抹掉第一步，节表还在；清内存（出口即释放）连节表都不给留，但会让 dump 窗口极窄。真正难消的是「一块私有内存同时满足：可执行、含 PE 结构、无模块归属、被执行过」这四条的交叉——任意三条凑齐就足够可疑。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：sRDI 桩依赖的全是 win32 文档化行为（`VirtualAlloc`、PE 重定位、`LoadLibrary`/`GetProcAddress`），这些语义从 Win7 到 Win11 24H2 没有变化，所以「原语仍成立」这一层是稳的。仓库自带的预编译桩只覆盖 x86/x64，没有 ARM64 桩，跨架构要自己重编。

**当前状态分层**：原语成立；「需要额外前置条件」指三件事——桩位数必须与宿主进程一致（x64 桩进 WOW64 立即崩）、目标 DLL 不能依赖 CRT 之外的初始化顺序、DLL 若有 TLS 回调需要自行保证被调用（多数桩不处理 TLS 目录）；「已被默认策略封堵」这一层对 sRDI 不适用，它没有被补丁封堵，被封堵的是「无痕」这个假设。

**失效原因不在补丁，在遥测**：EDR 侧的通用判据是「私有内存 + 可执行 + 含 PE 结构 + 有线程在其中执行」，以及调用栈上返回地址指向无模块背书的内存（unbacked return address）。内核侧 ETW-TI 能看到远程内存分配、远程保护变更、远程写、远程线程创建这组序列；用户态 API hook 看不到 `NtAllocateVirtualMemory` 的直调，但内核回调和栈回溯仍在。具体事件 ID 随构建的 provider manifest 变化，写检测规则时按名字匹配而不是硬编 ID。

**2024–2026 的变化**：一是 CFG 早已默认开启（Win10 1803 起），间接调用目标必须是合法函数起点，反射加载的导出如果不在 CFG 表里，某些调用路径会触发 `STATUS_STACK_BUFFER_OVERRUN` 之外的快速失败，需要在目标构建上复测；二是 CET/影子栈在 Win11 22H2 之后随硬件铺开，对「改写栈上返回地址伪造调用链」这一支有限制，但对 sRDI 本身（它不改栈）影响有限；三是 Win10 22H2 的常规支持已在 2025-10 结束，老构建占样本比例下降，检测规则可以适当向 22621/22631/26100 倾斜。上游 sRDI 在 2024–2026 未见到破坏性的语义变更，但生成器行为以最新 release 实测为准。

## 攻击链与解题流程

### Step 1：判定输入是「裸桩」还是「编码后的字符串」

**目的**：确定第一层是什么。桩通常以 `call $+5`/`pop` 或 `gs:[0x60]` 开头；若开头是可打印字符或零字节，说明外面还包着编码或压缩。

**命令**：

```bash
file shellcode.bin
xxd -l 96 shellcode.bin
rizin -2 -q -c 'e asm.bits=64;pd 24' shellcode.bin
```

**失败分支**：如果 `xxd` 显示的是 UUID/MAC/IPv6 形态的可打印串，先去 G2 的编码篇解码再回到 Step 1；如果是高熵非可打印数据，按「AES/RC4 包裹」处理，找 `SystemFunction032/040` 或 `BCryptDecrypt` 的调用点，把解密后的缓冲区 dump 出来。

### Step 2：切出桩与 DLL 的边界

**目的**：拿到原始 DLL，后续静态分析与本地复现都要靠它。

**命令**：

```bash
python3 - <<'PY'
d = open('shellcode.bin','rb').read()
i = d.find(b'MZ', 1)          # 桩在前，DLL 在后，跳过偏移 0
print('dll_off=0x%x size=0x%x' % (i, len(d)-i))
PY
```

**失败分支**：找不到第二个 `MZ`。两种情况——头部被清（改按节表定位：在 0x100~0x800 之间找连续 40 字节结构，`Name` 落在 `.text`/`.rdata`/`.data`，`VirtualAddress` 单调递增），或者 DLL 被压缩/加密（回到 Step 1 的解密分支）。定位到节表后，用 `VirtualAddress` 的最小值与 `SizeOfImage` 反推 DLL 起始。

### Step 3：在调试器里复现映射过程

**目的**：确认基址、映射大小、重定位与导入是否都成功，并把「映射成功」与「导出命中」拆成两个观测点。

**命令**（x64dbg，把 shellcode 作为二进制加载到一个空进程里）：

```text
bp VirtualAlloc
bp VirtualProtect
run
# 命中 VirtualAlloc 后记录返回值 base，对 base 下内存访问断点（首字节）
# 复制完成后在 base + SizeOfImage 之前下执行断点，观察入口落到哪个 RVA
```

**失败分支**：断不到 `VirtualAlloc`。说明桩直调 `NtAllocateVirtualMemory`，改断 `ntdll` 的对应函数（同样可能被直调）；若连 ntdll 都不断，检查是否在 32 位 WOW64 进程里跑了 64 位桩——这种组合会直接崩在第一条指令。

### Step 4：dump 映像并按节重建 PE

**目的**：把运行期映像还原成可被 IDA/Ghidra 打开的 PE，且导入表可用。

**命令**：

```bash
pe-sieve /pid 1234 /shellcode /data 3 /out ./dump /json
# 或 x64dbg: 在 base 处 dump，再用 Scylla 以 OEP/入口 RVA 修复 IAT
```

**失败分支**：dump 出来的 PE 没有导入表（哈希化导入的典型表现）。不要静态猜函数名，改用运行时方案：在 `GetProcAddress`/`LdrGetProcedureAddress` 上下断，记录每次的 `(调用点 RVA, 函数名)`，再按调用点回填 IAT；命中数应该与桩里哈希常量的个数相当，对不上说明还有内联解析（例如直接读 `PEB->Ldr` 取 `DllBase` 后手算导出表）。

### Step 5：定位导出行为与载荷语义

**目的**：回答「这个 DLL 到底做什么」，而不是停在「它被反射加载了」。

**命令**：

```text
bp <base + ExportRVA>
# 命中后: rcx = user_data 指针（x64）
dump 该指针指向的内存，长度取结构体首字段或按调用点常量推断
# 同时看 r8/r9 与栈上影子空间: 若载荷是 (void*, size_t) 约定，长度在 rdx
```

**失败分支**：导出一进去就返回，逻辑在 DllMain。回到 `OptionalHeader.AddressOfEntryPoint` 对应地址下断，第三个参数（x64 的 `r8`、x86 的栈上第三个槽）是 `lpReserved`，也就是 `user_data`。仍无线索时看线程是否在等事件/管道——配置可能由外部喂入，改走网络与 IPC 的取证面。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 清头部（clear-header） | 需要躲开按 PE 头扫描的静态工具 | 映射区首部无 `MZ`，`RtlImageNtHeader` 返回 NULL | 节表仍在，`/shellcode` 模式仍可识别；导出调用需要桩自己保存 `hinstDLL` |
| 出口清内存（clear-memory） | 载荷一次性执行完就撤 | 线程退出后整个映射区消失 | dump 窗口极窄，只能靠内核/ETW 记录「映射→执行→释放」序列 |
| 导入哈希化（obfuscate-imports） | 想躲 IAT 与字符串扫描 | 无 Import 目录，调用点是裸指针常量 | 哈希循环本身是强特征；`GetProcAddress` 断点失效，需改断 `LdrGetProcedureAddress` |
| 传递 shellcode 基址（pass-base） | 载荷要自校验或自定位 | `user_data` 变成桩自身基址，载荷据此算偏移 | 便于二次解码，也让「参数为空」的假设失效 |
| 换成 x86 桩 + x86 DLL | 目标是 32 位进程或 WOW64 | 同进程内自洽，重定位类型换 HIGHLOW | 不能跨位数；在 64 位进程里跑 x86 桩直接崩 |
| 桩前再包一层解密 | 躲静态特征与熵扫描 | 首段既不是 PE 也不是桩，先解出桩再解出 DLL | 解密循环 + 密钥常量；两次权限切换增加遥测 |
| 用 APC 代替 CreateRemoteThread | 需要更「合法」的线程来源 | 线程起始地址来自 ntdll 或已有线程 | 需目标线程 alertable，除非用 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`(Win10 1903+) |
| 自写反射加载器 | 想彻底去掉 sRDI 指纹 | 映射/重定位代码自研，指纹退化为通用反射加载形态 | 实现 bug 多（`.bss`、TLS、重定位类型）；但躲开已知桩特征 |
| 改由 Donut 整体加载 | 载荷是 .NET 或需要类/方法参数 | 产物更大，自带 CLR hosting | 见 Donut 篇；产物结构与 sRDI 完全不同 |
| 只把入口页设成 RX | 减少 RWX 面积，压检测概率 | 其余页保持 RW，执行页更少 | `NtProtectVirtualMemory` 序列仍是遥测点；只看首页的扫描器确实会漏 |
| 混合路线：先 `SEC_IMAGE` 映射再拷私有内存 | 想借合法 DLL 的节布局省掉手工铺节 | 前半段是 `MEM_IMAGE`、执行区是 `MEM_PRIVATE` | 两种区域类型相邻出现本身就是强信号；见幽灵 DLL 篇的判别法 |
| 只给无导出 DLL 的 DllMain | 载荷不需要被调用，attach 即执行 | 无导出哈希，`user_data` 只能走 `lpReserved` | 复现入口从「导出」变成「EP」，断点位置要改 |

## 工具与脚本模板

- **sRDI（monoxgas/sRDI）**：`Python/ShellcodeRDI.py` 里的 `ConvertToShellcode(dll_bytes, function_hash, user_data, flags)` 直接把 DLL 转成 shellcode，`HashFunctionName("Entry")` 生成导出哈希；flag 常量名（如清头部、导入混淆、传基址）以仓库 `sRDI.h` 当前版本为准。
- **Donut（TheWover/donut）**：参数 `-a` 选架构（x86/x64/both）、`-b` 选绕过策略、`-c`/`-m` 指定类与方法、`-p` 传参；用于与 sRDI 产物做对照，参数含义以 `donut -h` 为准。
- **pe-sieve（hasherezade/pe-sieve）**：`/pid <pid> /shellcode /data 3 /out <dir> /json`，`/shellcode` 让扫描器容忍无 PE 头的可执行区，`/data 3` 提高对私有内存的覆盖。
- **hollows_hunter**：扫全机进程，等同批量跑 pe-sieve，适合在 CTF 里快速定位「哪个进程里有反射加载区」。
- **System Informer（原 Process Hacker）**：看区域 `Type`/`Protect`/`Use`，直接区分 `MEM_PRIVATE` 与 `MEM_IMAGE`，并显示线程起始地址。
- **x64dbg**：断 `VirtualAlloc`/`VirtualProtect`/`NtAllocateVirtualMemory`，用「内存访问断点」抓复制起点，是最快的复现路径。
- **rizin / Cutter**：`-b` 指定裸二进制、`e asm.bits` 指定位数，用于看桩开头的自定位与哈希循环。
- **dumpbin**：`/headers` 读对齐值与 `SizeOfImage`，`/exports` 核对导出名与序号，判断哈希覆盖的是名字还是序号。
- **Sysmon**：EID 7（ImageLoad）、EID 8（CreateRemoteThread）、EID 10（ProcessAccess），三个事件交叉即可覆盖「加载缺失但内存存在」的模式。
- **Volatility 3**：`windows.malfind` 找 `MEM_PRIVATE`+`PAGE_EXECUTE_*` 的区域，`windows.vadinfo` 看 VAD 属性；对内存镜像里已退出的进程同样有效。
- **pefile（Python）**：解析 dump 出来的 PE，校验节表、重定位目录与导入目录是否自洽。
- **LLVM objdump / llvm-readobj**：`llvm-readobj --file-headers --sections --coff-imports` 在 Linux 侧也能读 PE，适合批量脚本。
- **Windows Performance Recorder（wpr）**：`wpr -start Microsoft-Windows-Threat-Intelligence -filemode`，配合 `wpa` 看远程内存与线程序列；只做观测，不注入。
- **CyberChef**：把「十六进制 → 二进制 → 结构化拆分」串成可视化流程，处理尾部结构体与编码层时比手写脚本快。

下面是一个只做体检的内存 PE 扫描器：给定一段内存 dump，按 16 字节步进找可能被反射加载的映像，输出机器类型、节数与 `SizeOfImage`，不修改任何东西。

```python
#!/usr/bin/env python3
"""在内存 dump 中定位反射加载的 PE 映像（只读体检，不做修复）。"""
import struct
import sys

MACHINE = {0x014c: "i386", 0x8664: "amd64", 0xaa64: "arm64"}


def scan(path):
    data = open(path, "rb").read()
    hits = []
    # 不假设页对齐：反射加载可能把映像放在任意分配基址，按 16 字节步进
    for off in range(0, len(data) - 0x200, 0x10):
        if data[off:off + 2] != b"MZ":
            continue
        e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
        # e_lfanew 在真实 PE 里通常 < 0x400，越界即视为噪声
        if e_lfanew < 0x40 or e_lfanew > 0x400:
            continue
        nt = off + e_lfanew
        if data[nt:nt + 4] != b"PE\0\0":
            continue
        machine, nsec = struct.unpack_from("<HH", data, nt + 4)
        opt_size = struct.unpack_from("<H", data, nt + 0x14)[0]
        if opt_size < 0x60:
            continue
        size_of_image = struct.unpack_from("<I", data, nt + 0x50)[0]
        entry = struct.unpack_from("<I", data, nt + 0x28)[0]
        hits.append((off, MACHINE.get(machine, hex(machine)), nsec, size_of_image, entry))
    return hits


if __name__ == "__main__":
    for off, mach, nsec, soi, ep in scan(sys.argv[1]):
        print(f"off=0x{off:08x} machine={mach:<6} sections={nsec:<3} "
              f"SizeOfImage=0x{soi:<8x} EntryRVA=0x{ep:x}")
```

读结果时注意两点：同一映像内可能因为页内重复的 `MZ` 字节出现多次误报，按 `SizeOfImage` 折算后去重；`sections=0` 或 `EntryRVA` 为 0 的条目优先当作噪声排除，除非确认头部被清过。

第二个片段用于把反汇编里捞到的哈希常量反查成函数名，前提是你已经从目标机的 `kernel32.dll`/`ntdll.dll` 导出了名字列表（`dumpbin /exports` 或 `llvm-readobj --coff-exports`）。算法必须与桩一致，先拿一个已知常量验证再批量跑。

```python
#!/usr/bin/env python3
"""ror13 哈希：把导出名列表换算成 {hash: name}，用于反查桩里的常量。"""
import sys


def ror13(name: str) -> int:
    h = 0
    for ch in name.encode("ascii", "ignore"):
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF   # 循环右移 13 位
        h = (h + ch) & 0xFFFFFFFF
    return h


if __name__ == "__main__":
    table = {}
    for line in open(sys.argv[1], encoding="utf-8", errors="ignore"):
        name = line.strip()
        if name:
            table[ror13(name)] = name
    for const in sys.argv[2:]:
        key = int(const, 16)
        print(f"0x{key:08x} -> {table.get(key, '<未命中：算法或大小写不一致>')}")
```

用法是 `python3 ror13.py exports.txt 0x6A4ABC5B`，未命中通常意味着三类问题：桩用的是另一种哈希（djb2、CRC32、自定义种子）、名字被转成大写后再哈希、或者这个常量根本不是 API 哈希而是尾部结构里的偏移。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| dump 出的 PE 能打开但入口一执行就崩 | 节复制用了 `FileAlignment` 而不是 `SectionAlignment`，节之间被打包得过紧 | `dumpbin /headers` 读两个对齐值，按 `VirtualAddress` 与页边界重新铺一次 |
| 重定位后所有指针偏移同一个固定差值 | 计算 `delta` 时用了 `SizeOfImage` 或节基址，而不是 `实际基址 - ImageBase` | 在重定位循环里打印前 3 个条目的旧值/新值，差值必须是常量 |
| 断在 `VirtualAlloc` 之后没有任何复制动作 | 桩直调 `NtAllocateVirtualMemory`，用户态 hook 看不到 | 改断 `ntdll` 同名函数；若仍不断，检查是否在 WOW64 里跑了错误位数的桩 |
| `DllMain` 走到了，但 `user_data` 是空 | 桩把参数放在导出调用而非 `lpReserved`，或顺序相反 | 两个位置都下断，比较 x64 的 `rcx`/`r8`、x86 的栈槽，确认哪个非空 |
| pe-sieve 报该区域不是 PE | 头部已被清零，扫描器按 `MZ` 判定失败 | 加 `/shellcode` 参数，或按节表特征手工确认 `SizeOfImage` |
| 单步过桩后栈立刻崩 | 桩用 `call/pop` 取基址后没有恢复栈平衡，或调试器把硬件断点插进了被复制区 | 在 `pop` 之后、复制之前各设一次断点；关闭硬件断点改用软件断点 |
| 同一 DLL 被加载两次，`LoadLibrary` 返回不同句柄 | 反射加载不进 PEB 模块链表，后续正常 `LoadLibrary` 会再映射一份 | 用 `EnumProcessModules` 与 VAD 枚举对比，两份映像的基址不同即证实 |
| 导出哈希总是落空但映射完全成功 | 哈希覆盖的是导出名大小写敏感，或算的是序号 | 用目标 DLL 的导出表全量跑一遍 ror13，逐个比对常量 |
| `RtlAddFunctionTable` 调用时崩在非法指针 | 传入的 `RUNTIME_FUNCTION` 数组未按 4 字节对齐，或条目数算错 | 断在该调用，检查前两个参数的对齐与 `.pdata` 大小是否 12 的整数倍 |
| 映像在单进程里跑通，跨进程注入立即崩 | 重定位 delta 在目标进程里与本地不同，二进制的重定位缓存被复用 | 每次注入都重新算 delta，不要缓存上一次的修好结果 |

## 进阶方向

- 在 Win11 24H2 (26100) 上用 ETW-TI 抓完整的「分配→写入→改保护→建线程」序列，量化每一步的可见性差异（未验证：不同 EDR 对同一 provider 的消费策略差异很大）。
- CFG 开启时，反射加载的导出函数不在 CFG 合法目标表里，`call rax` 是否会触发进程终止，需要在 19045/22631/26100 上分别实测（未验证）。
- CET 影子栈对「反射加载 + 手工构造调用链」的约束边界：桩本身不改栈，但载荷若做栈伪造会与影子栈冲突（未验证）。
- 把 sRDI 与 Donut 串联（Donut 产物塞进 DLL 导出）时的层间指纹：两层 PE 结构叠在同一块私有内存里，扫描器按 `SizeOfImage` 取哪一层（未验证）。
- TLS 回调在反射加载下不被执行的边界：哪些运行库初始化依赖 TLS 目录、哪些依赖 DllMain，需要按目标 DLL 逐个确认（未验证）。
- ARM64 生态：现有生成器基本只出 x86/x64 桩，ARM64 需要自行重编桩并处理 `IMAGE_REL_BASED_*` 在 ARM64 上的等价类型（未验证）。

## 参考来源

- [sRDI — shellcode Reflective DLL Injection（monoxgas/sRDI）](https://github.com/monoxgas/sRDI) （访问于 2026-12-14）
- [ReflectiveDLLInjection（stephenfewer/ReflectiveDLLInjection）](https://github.com/stephenfewer/ReflectiveDLLInjection) （访问于 2026-12-14）
- [PE Format — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [NtMapViewOfSection（winternl）— Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntmapviewofsection) （访问于 2026-12-14）
- [VirtualAlloc（memoryapi）— Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) （访问于 2026-12-14）
- [pe-sieve（hasherezade/pe-sieve）](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [Donut（TheWover/donut）](https://github.com/TheWover/donut) （访问于 2026-12-14）
- [MITRE ATT&CK T1620 — Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
