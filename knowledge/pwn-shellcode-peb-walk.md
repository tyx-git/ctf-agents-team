---
title: "CTF Pwn - PEB 遍历与动态 API 解析 Shellcode"
categories: ["pwn"]
topics:
  - "PEB/TEB 偏移与 Ldr 链表遍历"
  - "导出表解析与 ROR13 名称哈希"
  - "无导入表 shellcode 的 API 定位"
  - "x64 调用约定与栈对齐"
  - "PEB 遍历的内存扫描特征"
signals:
  - "可执行内存中出现字节序列 65 48 8B 04 25 60 00 00 00"
  - "x86 代码中出现 64 A1 30 00 00 00（mov eax, fs:[0x30]）"
  - "导入表里没有 WinExec/VirtualAlloc，但运行期确实调用到了它们"
  - "反汇编出现 C1 C8 0D（ror eax, 0Dh）与逐字节自增的短循环"
  - "对同一导出目录连续读取 +0x1C、+0x20、+0x24 三个偏移"
  - "内存扫描报告私有 RX 区域且无文件后备（PE-sieve implanted_shc）"
  - "线程调用栈顶端落在无模块归属的可执行页"
load_when: "shellcode 不能带导入表、需要在无 GetProcAddress 的环境里自己定位 kernel32/ntdll 导出，或在内存里辨认 PEB 遍历特征时加载"
---

# CTF Pwn - PEB 遍历与动态 API 解析 Shellcode

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2（x86/x64）；PEB 字段偏移自 Vista 起稳定；ARM64 的 TEB 指针在 x18，本文偏移不适用
> **最后更新**：2026-12-13
> **覆盖**：TEB→PEB 偏移链、Ldr 三条链表、LDR_DATA_TABLE_ENTRY 字段、导出表四个关键偏移、ROR13 哈希、x64 栈对齐与影子空间、无导入解析的检测面
> **参考**：Microsoft Learn 的 PE 格式与 PEB 文档、Metasploit block_api 实现、hasherezade/pe-sieve 报告字段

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

题目给的注入点往往只有几十到几百字节，且注入到一个没有导入表的环境（堆、栈、Private RX 页、被劫持的线程上下文）。这时判断"能不能直接调 API"要看四件事：架构决定取 PEB 的段寄存器与偏移，调用约定决定参数放置与栈对齐，保护开关决定能不能新申请可执行页，内存属性决定载荷落在 MEM_PRIVATE 还是 MEM_IMAGE。下表按可观察证据排序，前四行决定后面所有分支。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 架构：x86 / x64 / ARM64 | 决定 PEB 取法：`fs:[0x30]`、`gs:[0x60]`、x18 | 反汇编入口，确认是 32 位还是 64 位代码段 |
| 调用约定：x64 fastcall / x86 stdcall | x64 前四参在 RCX/RDX/R8/R9，栈上留 0x20 影子空间；x86 全栈传参 | 检查调用前 `RSP % 16`，不齐则先 `sub rsp, 8` 修正 |
| 保护开关：ACG / CIG / CFG | ACG 让 `VirtualAlloc(PAGE_EXECUTE_*)` 直接返回 `0xC0000604` | `Get-ProcessMitigation -Name target.exe` 看 `DynamicCode` 与 `BinarySignature` |
| 内存属性：MEM_PRIVATE vs MEM_IMAGE | 私有 RX 页会被内存扫描器优先盯上；模块后备页需要与磁盘比对才发现 | `VirtualQuery` 看 `Type` 与 `Protect`，再决定是否走模块踩踏 |
| 导入表内容 | 有 `kernel32.dll` 导入则可以直接 `call [IAT]`，否则必须自解析 | `dumpbin /imports` 或 `objdump -p` 看导入目录 |
| 系统调用号是否硬编码 | 硬编码 `mov eax, N` 在 Win10 1903 之后跨版本概率失效 | 改为从 ntdll 导出解析 stub，或直接调用 ntdll 导出函数 |
| 字符串是否明文 | 明文的 `kernel32.dll`、`WinExec` 是 YARA 的第一命中点 | `strings -a` 自查，改为哈希比较或运行时拼接 |
| 反汇编特征 | `gs:[0x60]` 取 PEB、`ror 13` 循环、逐字节 `inc` 比较是强特征 | 用本文 YARA 片段自扫，评估是否需要打散 |
| 线程调用栈 | 载荷线程的栈顶若指向私有 RX 页，ETW-TI 与栈扫描都能看到 | 伪造返回地址到 `kernel32!BaseThreadInitThunk` 一类的合法帧 |
| 模块加载顺序假设 | 索引 0 是主模块、1 是 ntdll、2 是 kernel32、3 是 KernelBase | 不要写死索引，改为逐项哈希 `BaseDllName` |
| 页权限变化 | `NtProtectVirtualMemory` 把 RW 改 RX 会产生 PROTECTVM 事件 | Sysmon EID 8/10/25 与 ETW-TI 联合判断调用来源 |
| 环境是否被调试 | `PEB+0x02` 的 `BeingDebugged` 与 `PEB+0xBC` 的 `NtGlobalFlag` | `NtGlobalFlag & 0x70` 非零说明有调试器/堆检查 |

判据的用法是"先砍分支再动手"：如果导入表是空的且目标是 x64，就只剩自解析一条路；如果 ACG 已经打开，那么即使解析成功也没有新页可执行，必须改用已有的模块可执行页（模块踩踏或 ROP 链）。这两条任一成立，后面的步骤顺序会完全不同。

## 核心知识点

### TEB 到 PEB 的偏移链

x64 下 TEB 由 `gs` 段基址指向，PEB 指针在 `TEB+0x60`；x86 下由 `fs` 指向，PEB 在 `TEB+0x30`。这条链不需要任何导入、不需要 `GetCurrentProcess`，是 shellcode 里最廉价的自定位手段。

| 字段 | x86 偏移 | x64 偏移 | 说明 |
| --- | --- | --- | --- |
| `TEB.NT_TIB.ExceptionList` | 0x00 | 0x00 | x86 SEH 链头，x64 无此用法 |
| `TEB.NT_TIB.Self` | 0x18 | 0x30 | 自指针，可用来校验 TEB 是否读对 |
| `TEB.ClientId` | 0x20 | 0x40 | `+0x0` 是 PID，`+0x8`（x64）是 TID |
| `TEB.ProcessEnvironmentBlock` | 0x30 | 0x60 | 本文的主入口 |
| `PEB.BeingDebugged` | 0x02 | 0x02 | 字节，调试器附加时为 1 |
| `PEB.ImageBaseAddress` | 0x08 | 0x10 | 主模块基址，可反推 exe 路径 |
| `PEB.Ldr` | 0x0C | 0x18 | 指向 `PEB_LDR_DATA` |
| `PEB.ProcessParameters` | 0x10 | 0x20 | 命令行、环境块、当前目录都在这里 |
| `PEB.NtGlobalFlag` | 0x68 | 0xBC | `& 0x70` 非零常见于调试堆 |

取 PEB 的机器码只有 9 字节，但它是内存扫描的第一特征：x64 是 `65 48 8B 04 25 60 00 00 00`（`mov rax, gs:[0x60]`），x86 是 `64 A1 30 00 00 00`（`mov eax, fs:[0x30]`）。扫描器不需要理解上下文，按字节匹配即可命中，因此实际载荷里常见两种处理：一是把这条指令拆成 `mov rax, gs:[0]` 再加偏移运算，二是把整段解析器加密，运行时先解密再执行（代价见 `pwn-shellcode-scan-evasion`）。

还有一个常被忽略的校验点：`TEB.NT_TIB.Self` 在 x64 上是 `gs:[0x30]`，在 x86 上是 `fs:[0x18]`。如果某条路径里 `gs` 被改过（比如从 WOW64 进程切到 64 位上下文），先读 `Self` 并与 `gs` 基址比较，能立刻发现读错了表。

### Ldr 链表与 LDR_DATA_TABLE_ENTRY 字段

`PEB.Ldr` 指向 `PEB_LDR_DATA`，其中三条双向链表指向同一批 `LDR_DATA_TABLE_ENTRY`，只是链接字段不同。遍历用 `InMemoryOrderModuleList` 最省事，因为它的顺序就是模块的内存加载顺序，且每个节点指针指向的是链表节点本身而不是结构体首地址，取字段时要做一次减法。

| 字段 | x86 偏移 | x64 偏移 | 说明 |
| --- | --- | --- | --- |
| `PEB_LDR_DATA.Length` | 0x00 | 0x00 | ULONG，可用于粗校验 |
| `PEB_LDR_DATA.InLoadOrderModuleList` | 0x0C | 0x10 | 加载顺序 |
| `PEB_LDR_DATA.InMemoryOrderModuleList` | 0x14 | 0x20 | 内存顺序，本文主用 |
| `PEB_LDR_DATA.InInitializationOrderModuleList` | 0x1C | 0x30 | 初始化顺序 |
| `ENTRY.InLoadOrderLinks` | 0x00 | 0x00 | 节点地址 = 结构体首地址 |
| `ENTRY.InMemoryOrderLinks` | 0x08 | 0x10 | 节点地址需减去该偏移 |
| `ENTRY.DllBase` | 0x18 | 0x30 | 模块基址 |
| `ENTRY.EntryPoint` | 0x1C | 0x38 | 入口 RVA 的绝对地址 |
| `ENTRY.SizeOfImage` | 0x20 | 0x40 | 镜像大小，可用于边界校验 |
| `ENTRY.FullDllName` | 0x24 | 0x48 | `UNICODE_STRING`，`+0x4` 是 Buffer |
| `ENTRY.BaseDllName` | 0x2C | 0x58 | 同上，哈希匹配用它 |

因为节点指针指向 `InMemoryOrderLinks`，所以实际取值是 `DllBase = node + 0x20`（x64）或 `node + 0x10`（x86），`BaseDllName` 的 `UNICODE_STRING` 在 `node + 0x48`（x64）或 `node + 0x24`（x86）。这两个"加偏移"的常量是手写汇编时最容易写错的地方，也是逆向别人的 shellcode 时最快的识别点：看到 `mov rax, [rax+0x20]` 后面紧跟 `mov rcx, [rax+0x48]`，基本可以断定在做模块名匹配。

链表遍历的终止条件是回到 `PEB_LDR_DATA` 里的表头地址，不是遇到空指针——环形链表没有 NULL 结尾。典型写法是把表头地址存一份，`do { ... } while (node != head)`，或者干脆只走固定 4 项（exe、ntdll、kernel32、KernelBase）。固定项数的写法在 Windows 7 上就已经不稳：某些宿主进程会先加载 `apphelp.dll` 之类的 shim，索引会整体后移，所以正确做法永远是按名字哈希匹配。

### 导出表的四个关键偏移

拿到 `DllBase` 之后走 PE 结构：`e_lfanew` 在 `IMAGE_DOS_HEADER+0x3C`，`IMAGE_NT_HEADERS` 的 `OptionalHeader` 固定在 `+0x18`，导出目录是数据目录的第 0 项。`IMAGE_OPTIONAL_HEADER32` 的 `DataDirectory` 在 `+0x60`，`IMAGE_OPTIONAL_HEADER64` 在 `+0x70`。

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `IMAGE_DOS_HEADER.e_lfanew` | 0x3C | 指向 `IMAGE_NT_HEADERS` |
| `IMAGE_NT_HEADERS.OptionalHeader` | 0x18 | 32/64 位一致 |
| `IMAGE_OPTIONAL_HEADER32.DataDirectory[0]` | 0x60 | 导出目录 RVA/Size |
| `IMAGE_OPTIONAL_HEADER64.DataDirectory[0]` | 0x70 | 同上 |
| `IMAGE_EXPORT_DIRECTORY.NumberOfFunctions` | 0x14 | 函数总数 |
| `IMAGE_EXPORT_DIRECTORY.NumberOfNames` | 0x18 | 有名字的函数数，通常小于前者 |
| `IMAGE_EXPORT_DIRECTORY.AddressOfFunctions` | 0x1C | RVA 数组，下标无符号 |
| `IMAGE_EXPORT_DIRECTORY.AddressOfNames` | 0x20 | 名字 RVA 数组 |
| `IMAGE_EXPORT_DIRECTORY.AddressOfNameOrdinals` | 0x24 | WORD 数组，映射到 Functions 下标 |

解析顺序不能颠倒：先在 `AddressOfNames` 里线性找名字（或算哈希），拿到下标 `i`，再从 `AddressOfNameOrdinals[i]` 取出 WORD 作为 `Functions` 的下标，最后 `funcRVA = AddressOfFunctions[ordinal]`。跳过 ordinal 表直接拿 `i` 去索引 `Functions` 是最常见的实现 bug，在某些 DLL 上能跑通纯属运气。

另一个坑是转发导出（forwarded export）：当 `funcRVA` 落在导出目录自身范围内时，它指向的是 `"API-MS-WIN-xxx.L2-1-0.dll.FuncName"` 这样的字符串，不是代码。kernel32 里大量 API 都是转发到 KernelBase 的，所以 shellcode 里如果按名字硬取 `CreateFileW` 等，拿到手的是字符串地址，`call` 下去立刻崩溃。判断条件是 `funcRVA >= ExportDirRVA && funcRVA < ExportDirRVA + ExportDirSize`，命中就继续解析目标模块，或者干脆只取 kernel32 里非转发的少数几个函数（`LoadLibraryA`、`GetProcAddress`、`WinExec` 通常不是转发）。

### ROR13 名称哈希与比较约定

按字节累加的哈希让比较从"逐字符 memcmp"退化成"一个 32 位立即数比较"，省掉字符串存储，也顺带躲开明文特征。标准形式是每轮先循环右移 13 位，再累加当前字节：

```c
uint32_t h = 0;
while (*s) { h = (h >> 13) | (h << 19); h += (uint8_t)*s++; }
```

不同实现之间的差异全在输入约定上，同一份代码抄错一个约定就全部对不上：一是大小写，有的实现先 `or al, 0x20` 折成小写，有的直接按原样算，本文表格与脚本统一按原样（`.dll` 小写、函数名按导出名大小写）；二是是否把结尾 `\0` 计入，计入与不计入结果完全不同；三是模块名带不带 `.dll`。因此任何外部常量都必须用本机脚本复算后再用。

| 名称 | ROR13 值（本文脚本输出） |
| --- | --- |
| `kernel32.dll` | `0x8FECD63F` |
| `ntdll.dll` | `0xCEF6E822` |
| `LoadLibraryA` | `0xEC0E4E8E` |
| `GetProcAddress` | `0x7C0DFCAA` |
| `VirtualAlloc` | `0x91AFCA54` |
| `CreateFileA` | `0x7C0017A5` |
| `WinExec` | `0x0E8AFE98` |

`LoadLibraryA` 的 `0xEC0E4E8E` 与 `GetProcAddress` 的 `0x7C0DFCAA` 是社区里流传最广的两个值，可以用它们校验自己的实现是否与主流一致；如果算出来不一样，说明你在循环右移的方向或累加顺序上写反了（`rol` 与 `ror` 相差 19 位，结果完全不同）。

汇编层的比较循环长这样：`xor eax, eax` → 取字节 → `ror eax, 0x0D` → `add eax, ecx` → `test cl, cl` / `jnz`。这条循环的机器码里一定出现 `C1 C8 0D`，它同时也是最可靠的静态特征之一。

### 最小可用的解析流程与栈对齐

把上面几块串起来的伪代码如下，省略了错误处理但保留了所有必须的偏移与语义：

```c
// x64，位置无关，不依赖任何导入
void *peb   = __readgsqword(0x60);          // x86: __readfsdword(0x30)
void *ldr   = *(void **)((char *)peb + 0x18); // x86: +0x0C
void *head  = (char *)ldr + 0x20;             // x86: +0x14
void *node  = *(void **)head;                 // Flink
for (int i = 0; i < 4 && node != head; ++i) {
    void *base = *(void **)((char *)node + 0x20);      // x86: +0x10  -> DllBase
    void *name = *(void **)((char *)node + 0x48 + 4);  // x86: +0x24+4 -> BaseDllName.Buffer
    if (hash_wstr(name) == 0x8FECD63F) { /* kernel32 */ }
    node = *(void **)node;
}
// 解析导出：nt->OptionalHeader.DataDirectory[0] 在 x64 是 +0x70
```

调用约定部分比解析更容易出错。x64 下函数入口处 `RSP % 16 == 8`（因为 `call` 压入了 8 字节返回地址），而 `call` 指令要求调用点 `RSP % 16 == 0`，同时被调方需要 0x20 字节影子空间。所以 shellcode 里调用 API 前最常见的两条指令是 `sub rsp, 0x28` 与调用后的 `add rsp, 0x28`：0x28 = 0x20 影子空间 + 8 字节对齐修正。少了这 8 字节，`WinExec` 之类内部用到 `movaps` 的函数会直接 `0xC0000005`，而且崩在 ntdll 深处，栈回溯看起来毫无关系。

x86 下 Windows API 是 `stdcall`：参数从右往左压栈，被调方 `ret N` 清理，调用方不需要 `add esp`。如果误按 `cdecl` 写了 `add esp, N`，栈会一路抬高，循环几次后踩到自己的代码。

### 版本窗口与失效面

PEB 遍历本身没有被任何 Windows 版本"封掉"——它只是读内存，不触发内核回调。真正随版本变化的是它之后能做什么：

| 版本 / 机制 | 影响 | 现状 |
| --- | --- | --- |
| Windows 8 起 CFG（Control Flow Guard） | 间接调用目标必须是编译期登记的合法入口 | 调导出函数地址不受影响；跳到 shellcode 中间地址会触发 `0xC0000409` |
| Windows 10 1507 起 ACG（`ProcessDynamicCodePolicy`） | 禁止新建可执行私有页，`VirtualAlloc` 返回 `0xC0000604` | 需已有可执行页，或改用模块踩踏 |
| Windows 10 起 CIG（`ProcessSignaturePolicy`） | 拒绝加载未签名镜像，`0xC0000603` | 只影响 `LoadLibrary` 路径 |
| Windows 10 1809 起 ETW-TI 可用 | 需要 ELAM 驱动订阅，能看到内存分配/改权限的调用栈 | 只对大厂 EDR 落地 |
| Windows 11 22H2 起硬件强制栈保护（CET shadow stack） | 影响 ROP 型控制流劫持 | 对"解析后正常 `call` API"没有影响 |
| Windows 11 24H2 | PEB / LDR 偏移与 22H2 一致 | 未验证 ARM64 上的等价偏移 |

"当前可用"的判断依据是：ACG 与 CIG 都需要进程自身或父进程显式开启（通常由浏览器渲染进程、`.NET` 的 `EnableDynamicCodePolicy` 或 EDR 注入时设置），普通 `explorer.exe` 子进程默认不开。验证动作：`Get-ProcessMitigation -Name notepad.exe` 看 `DynamicCode` 是否为 `ON`，或在自己的进程里 `GetProcessMitigationPolicy(ProcessDynamicCodePolicy)` 读回。

### 检测侧证据：无导入解析留下了什么

解析过程本身不产生系统调用，但它的"输入"和"结果"都可观测：

- **内存字节特征**：`65 48 8B 04 25 60 00 00 00`、`64 A1 30 00 00 00`、`C1 C8 0D` 三条规则能覆盖绝大多数教科书实现。YARA 写法：`$a = { 65 48 8B 04 25 60 00 00 00 }` 加 `uint16(0) == 0x5A4D` 之类的区域约束。
- **页属性**：解析器所在的页必须是可执行页，而它写出来通常伴随一次 `NtProtectVirtualMemory`（RW→RX）。ETW-TI 的 `PROTECTVM` 事件带调用栈，栈顶落在私有页就是强证据；Sysmon 对应 EID 8（CreateRemoteThread）与 EID 25（ProcessTampering），但跨进程注入时的 EID 10 更常见。
- **代码与数据分离异常**：正常的 PE 代码段是 `MEM_IMAGE` 且有文件后备，解析器落在 `MEM_PRIVATE`。PE-sieve 的 `implanted_shc` 字段、Moneta 的 `scan_private_rx` 选项都是按这条分的。
- **执行流与模块不匹配**：进程加载的模块列表里没有任何一个的 `.text` 覆盖当前 RIP 时，基于 `RtlPcToFileHeader` 的检测会返回 NULL。EDR 在 `NtProtectVirtualMemory` 的栈上做符号化时，出现 `<unknown>` 帧就是线索。
- **行为侧**：解析完成后通常会紧跟 `VirtualAlloc`/`VirtualProtect`，形成"分配→写入→改权限→执行"的四步序列。Defender 的行为监控与多数 EDR 都针对这个序列做了关联规则，单看每一步都不算恶意，连起来才是。

## 攻击链与解题流程

### Step 1 确认架构、可用字节与保护开关
**目的**：确定载荷是 32 位还是 64 位、注入点能放多少字节、目标进程能不能新建可执行页，避免写完才发现放不下或申请不到。
**命令**：

```bash
# PE 目标：确认机器类型与导入表
file ./chall.exe
objdump -p ./chall.exe | grep -E 'Magic|DLL Name|Subsystem'
# 可控缓冲区大小：在反汇编里找拷贝长度参数
objdump -d -M intel ./chall.exe | grep -B4 -A2 'call.*memcpy\|call.*strcpy'
```

```powershell
# 保护开关（目标进程正在运行时）
Get-ProcessMitigation -Name chall.exe | Select-String -Pattern 'DynamicCode|BinarySignature|CFG'
```

**失败分支**：`Get-ProcessMitigation` 报 `DynamicCode: ON` 时不要继续走"申请新页"路线，立刻转模块踩踏或已有可执行段；若 `objdump` 显示缓冲区只有 32 字节而解析器最小实现约 80 字节，转 `pwn-shellcode-egghunter` 的分段方案；若 `file` 显示 `PE32+` 而手头样例是 32 位，所有偏移换成 x64 列重写，不要"先试试"。

### Step 2 用脚本复算目标 API 的哈希
**目的**：把要用的模块名与函数名固化成常量，并校验实现与主流约定一致，避免拿着网上的旧常量调不通。
**命令**：

```bash
python tools/ror13.py kernel32.dll ntdll.dll LoadLibraryA WinExec VirtualAlloc
# 期望 LoadLibraryA 输出 0xEC0E4E8E、GetProcAddress 输出 0x7C0DFCAA
```

**失败分支**：`LoadLibraryA` 输出不是 `0xEC0E4E8E` 说明旋转方向写反（把 `>>13 | <<19` 换成 `<<13 | >>19` 会得到另一个值），先修脚本再继续；如果目标 DLL 的导出名带后缀（如 `ApiName@12` 的 stdcall 修饰），按导出表里的原始字符串算，不要自己补装饰。

### Step 3 在本地把解析器跑通
**目的**：在真实注入之前，用指令级模拟确认 `PEB → Ldr → DllBase → ExportDir → 函数地址` 这条链每一步的寄存器值都对。
**命令**：

```bash
# 用 unicorn 起一个 x64 上下文，映射壳代码后单步跑前 200 条指令
python - <<'PY'
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
CODE = open('stage1.bin','rb').read()
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x10000000, 0x1000); uc.mem_write(0x10000000, CODE)
uc.reg_write(0x30, 0x10000)          # 伪 TEB 基址，需按真实偏移写入 PEB 指针
uc.hook_add(UC_HOOK_CODE, lambda u,a,s,d: print(hex(a)))
uc.emu_start(0x10000000, 0x10000000+len(CODE))
PY
```

**失败分支**：模拟器里第一步就 `UC_ERR_READ_UNMAPPED` 说明 `gs` 基址没设对（unicorn 用 `UC_X86_REG_GS_BASE`），不是 shellcode 的问题；如果链走通了但导出解析返回 0，先确认 `DataDirectory[0]` 的偏移用的是 0x70 而不是 0x60——这是 x64 最常写错的一个常量。

### Step 4 生成最终载荷并做位置无关与对齐检查
**目的**：确认载荷里没有绝对地址、没有依赖加载基址的重定位，且每次调用 API 前的栈对齐都正确。
**命令**：

```bash
objdump -D -b binary -m i386:x86-64 -M intel stage1.bin | grep -nE 'call|jmp' | head -40
# 统计 sub rsp/add rsp 是否成对，0x28 是 x64 的标准修正量
objdump -D -b binary -m i386:x86-64 -M intel stage1.bin | grep -cE 'sub +rsp,0x28'
```

**失败分支**：发现 `call 0x...` 的绝对目标落在低地址（`0x00401000` 一类）说明编译时按固定基址生成，改成寄存器间接调用；`sub rsp` 与 `add rsp` 数量不配对时不要靠"补一条`add`"糊过去，回到生成端检查每个调用点，否则崩溃点会漂移到任意位置。

### Step 5 过检测自检
**目的**：在交付前用真实的扫描器与日志看一遍，确认载荷不是"自己机器上能跑、上线就被摘"。
**命令**：

```powershell
# 内存扫描：只看该进程的注入与私有 RX 区域
.\pe-sieve64.exe /pid (Get-Process chall).Id /shellc /dmode 3 /json /out .\scan.json
# 事件侧：最近 5 分钟的注入与改权限相关事件
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=8,10,25} -MaxEvents 20 |
  Format-Table TimeCreated, Id, Message -Wrap
```

**失败分支**：`pe-sieve` 报 `implanted_shc` 且 `dmode 3` 为空（说明扫到但 dump 不出）通常是页已被改成 RW，属正常现象但仍是命中，需转 `pwn-shellcode-scan-evasion` 的分片方案；Sysmon 完全没有事件说明过滤器没开 `ProcessAccess`，先 `sysmon -c` 查配置再判断"没被发现"。

## 常见变体与绕过

1. **哈希换 XOR 常量比较**：把 32 位 ROR13 换成 `hash ^ 0xA5A5A5A5` 之类的单次异或 → 适用条件：只需要躲静态常量匹配 → 与主线差异是常量表不再等于公开值，但循环结构（`ror`/`add`）仍在，对行为检测零收益。
2. **按序号取 `Nt*` 函数**：不走名字表，直接用 `AddressOfFunctions[ordinal]` → 适用条件：目标函数在 ntdll 里的序号在某版本内稳定 → 差异是彻底没有字符串与哈希循环，但序号跨 Windows 版本会变（同一序号在 Win10 与 Win11 上常指向不同函数），必须锁定版本。
3. **预先解析并回填地址**：载荷里先留 `0xCCCCCCCC` 作为待填标记，注入后由宿主把真实地址写进去 → 适用条件：能有第二段代码在宿主管道里运行 → 差异是 shellcode 本体极短（只做 `call [rip+x]`），代价是引入一次"写代码页"，比自解析更容易被 PROTECTVM 事件抓到。
4. **只用 `LoadLibraryA` + `GetProcAddress` 两个导出**：解析一次 kernel32，之后全靠这两个 API 拿其余函数 → 适用条件：ACG 未开、能接受字符串 → 差异是代码量减半，但 `GetProcAddress` 是 EDR 用户态 hook 的重点对象，调用会被记录。
5. **从 `PEB.ProcessParameters` 反查已加载模块路径**：用 `RTL_USER_PROCESS_PARAMETERS` 里的 `ImagePathName` 定位主模块，再由主模块 IAT 找 kernel32 → 适用条件：主模块本身导入了需要的 API → 差异是完全不碰 Ldr 链表，但依赖主模块的 IAT 布局，题目换编译器就失效。
6. **API Set 解析**：`kernel32.dll` 的转发导出指向 `api-ms-win-*` 契约名，再解析 `apiset` 映射表 → 适用条件：必须拿到被转发的真实实现 → 差异是要多读 `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` 与 PEB 的 `ApiSetMap`（`PEB+0x68`，x64），复杂度高，CTF 里通常直接用 KernelBase 绕开。
7. **`BaseDllName` 长度 + 首字符双重过滤**：先比较 `UNICODE_STRING.Length` 是否等于 `2*len("kernel32.dll")`，再比较哈希 → 适用条件：链表里有同名混淆模块 → 差异是多了两次内存读，但把误匹配概率降到可忽略。
8. **调用 ntdll 的 `LdrGetProcedureAddress`**：不做导出表解析，直接调加载器自己的函数 → 适用条件：ntdll 已被加载（永远成立）→ 差异是代码极短，但该函数在 EDR 里是重点 hook 点，且需要先解析 ntdll 的导出，绕了一圈还是回到 PEB。
9. **32 位进程走 WOW64 的 64 位上下文**：在 32 位进程里通过 ` Heaven's Gate` 切到 64 位段执行 → 适用条件：目标进程是 WOW64 → 差异是同一份载荷需要两套偏移（`fs:[0x30]` 与 `gs:[0x60]` 同时存在），检测侧会看到段寄存器与代码位数不匹配这一强异常。
10. **把解析器放进 `PAGE_EXECUTE_READ` 的模块空洞**：解析完直接在被踩踏的模块页里执行，不申请新页 → 适用条件：ACG 开启且能写入某模块 → 差异是没有 `VirtualAlloc` 事件，但模块页与磁盘不一致会被 PE-sieve 的 `replaced`/`patched` 字段抓到。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `objdump`（binutils） | 反汇编 PE/裸二进制，确认架构与段属性 | `-D -b binary -m i386:x86-64 -M intel` |
| `dumpbin`（MSVC） | 看导入表、导出表、节属性 | `/imports /exports /headers` |
| `PE-bear` | 图形化看 DataDirectory 与导出表原始字节 | 直接定位 `Export Table` 的 RVA |
| `CFF Explorer` | 快速改 `e_lfanew`、看 `OptionalHeader` 偏移 | `NT Headers → Optional Header` |
| `x64dbg` | 单步验证 PEB 链，`gs:[0x60]` 在 dump 窗口可直接跟 | 命令栏 `dump(gs:[0x60])` |
| `WinDbg` | `!peb`、`dt ntdll!_PEB` 核对偏移 | `dt ntdll!_LDR_DATA_TABLE_ENTRY` |
| `unicorn`（Python） | 无 Windows 环境时模拟执行前若干条指令 | `UC_ARCH_X86/UC_MODE_64`，需设 `GS_BASE` |
| `speakeasy` | 模拟 shellcode 的 API 调用序列 | `-t` 指定目标，`-r` 跑裸二进制 |
| `pe-sieve` | 扫内存里的注入与 shellcode 特征 | `/pid N /shellc /dmode 3 /json /out` |
| `moneta` | 更细的私有 RX / 线程栈扫描 | `--pid N --option scan_private_rx` |
| `YARA` | 把本文的三条字节特征固化成规则 | `yara -r rule.yar <dir>` |
| `radare2` | 无符号表时手工跟 Ldr 链表 | `/x 65488b042560000000` |

下面这个脚本负责哈希复算与载荷自检，输入是模块/函数名列表和可选的载荷文件，输出是可直接写进汇编的常量与命中位置：

```python
#!/usr/bin/env python3
# ror13.py —— 复算 ROR13 名称哈希，并可选扫描载荷里的 PEB 特征
# 用法：
#   python ror13.py kernel32.dll LoadLibraryA
#   python ror13.py --scan stage1.bin
import sys

MASK = 0xFFFFFFFF

def ror13(name: str) -> int:
    """逐字节：先循环右移 13 位，再累加字节值。"""
    h = 0
    for ch in name:
        h = ((h >> 13) | (h << 19)) & MASK
        h = (h + ord(ch)) & MASK
    return h

# 三条强特征：x64 取 PEB、x86 取 PEB、ROR13 循环体
PATTERNS = {
    "peb_x64": bytes.fromhex("65488b042560000000"),
    "peb_x86": bytes.fromhex("64a130000000"),
    "ror13"  : bytes.fromhex("c1c80d"),
}

def scan(path: str) -> None:
    data = open(path, "rb").read()
    print(f"{path}: {len(data)} bytes")
    for name, pat in PATTERNS.items():
        off, hits = data.find(pat), 0
        while off != -1:
            hits += 1
            print(f"  hit {name} @ 0x{off:04x}")
            off = data.find(pat, off + 1)
        if not hits:
            print(f"  {name}: clean")

if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--scan":
        scan(sys.argv[2])
    else:
        for n in (sys.argv[1:] or ["kernel32.dll", "LoadLibraryA", "GetProcAddress"]):
            print(f"{n:20s} 0x{ror13(n):08X}")
```

脚本的 I/O 约定：名字按 UTF-8/ASCII 原样输入，输出的 8 位十六进制常量直接嵌进 `cmp eax, imm32`；`--scan` 模式只做字节级匹配，用来在交付前确认自己的载荷会不会被同一套规则命中。养成"先用它扫自己、再交给扫描器"的顺序，能省掉一轮返工。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `InMemoryOrderLinks` 节点当成结构体首地址 | `DllBase` 读出来是个小整数或非法指针 | `x64dbg` 里 `dump(gs:[0x60]+0x18)` 找 Ldr，再按 `+0x20` 取 DllBase，与 `!peb` 的输出对照 |
| x64 用了 0x60 的 `DataDirectory` 偏移 | 导出目录 RVA 是垃圾，`NumberOfNames` 巨大 | 读 `OptionalHeader.Magic`（0x20B 为 PE32+）后分支选 0x70 |
| 忘了影子空间，只 `sub rsp, 0x20` | 崩在 ntdll 的 `movaps`，异常地址与载荷无关 | 调用前在调试器里看 `rsp % 16` 是否为 0，或直接改成 0x28 |
| 名字哈希大小写混用 | 模块哈希永远不命中，循环走完 4 项后跳飞 | 用 `ror13.py` 对 `BaseDllName` 的实际字节复算，与常量比较 |
| 把转发导出当代码调用 | `call` 到 `"api-ms-win-..."` 字符串上，立刻 0xC0000005 | 判断 `funcRVA` 是否落在导出目录区间内，命中就跳过 |
| 链表遍历用 NULL 做终止条件 | 偶发死循环或在系统 DLL 里乱走 | 保存表头地址做 `while (node != head)`，并限制最大迭代次数 |
| 载荷里有绝对地址 | 换一个注入基址就崩，本机永远复现不了 | `objdump` 搜 `call 0x0040` / `mov eax, 0x40xxxx`，改为 RIP 相对或寄存器间接 |
| 32 位代码跑在 WOW64 的 64 位上下文 | `fs` 读到的是 32 位 TEB，链全错 | 在 x64dbg 的 64 位视图里看当前 CS 与 `gs` 基址是否一致 |

这些错里，前三项占了实际调试时间的大头，且症状都表现为"崩在系统 DLL 里"，很容易误判成目标环境问题。验证顺序建议固定为：先确认 PEB 链三个值（PEB、Ldr、第一个 DllBase）与 `!peb` 一致，再确认导出目录指针可读，最后才看函数地址是否落在模块范围内。

## 进阶方向

1. **加载器内部实现**：读 `ntdll!LdrpLoadDll` 与 `LdrpSnapIAT` 的公开逆向资料，理解为什么 `InMemoryOrder` 的顺序与 `InLoadOrder` 不同，以及 `KernelBase` 引入后链表多了哪一项。
2. **API Set 与契约 DLL**：研究 `PEB->ApiSetMap` 的结构（`API_SET_NAMESPACE`，x64 在 `PEB+0x68`），能解释为什么 `CreateFileW` 的导出是转发而非实现。
3. **CFG 位图与合法调用目标**：读 `LoadConfig` 目录里的 `GuardCFFunctionTable`，理解为什么"跳到导出函数地址"合法而"跳到导出函数中间"会触发终止。
4. **ETW-TI 的调用栈来源**：对照 `Microsoft-Windows-Threat-Intelligence` 的事件定义与 ELAM 订阅方式，理解检测侧为什么能在 `PROTECTVM` 上看到完整栈。
5. **跨架构差异**：对比 ARM64 上 TEB 在 x18、以及 `Ldr` 链表结构是否与 x64 一致，为未来的 ARM64 Windows 目标做准备（本文未验证）。

## 参考来源

- [PE Format - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [PEB structure (winternl.h) - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb) （访问于 2026-12-13）
- [PEB_LDR_DATA structure - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb_ldr_data) （访问于 2026-12-13）
- [LDR_DATA_TABLE_ENTRY structure - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-ldr_data_table_entry) （访问于 2026-12-13）
- [Metasploit block_api.asm（ROR13 参考实现）](https://github.com/rapid7/metasploit-framework/blob/master/external/source/shellcode/windows/x86/src/block/block_api.asm) （访问于 2026-12-13）
- [pe-sieve - GitHub](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [moneta - GitHub](https://github.com/hasherezade/moneta) （访问于 2026-12-13）
- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
