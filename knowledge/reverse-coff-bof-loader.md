---
title: "CTF Reverse - COFF 与 BOF 加载"
categories: ["reverse"]
topics:
  - "COFF 目标文件结构与 PE 映像的结构差异"
  - "内存内链接：节布局、复制与 .bss 清零"
  - "重定位类型与 REL32 系列的 +4+N 偏移算术"
  - "BOF 约定：go 入口、参数包格式与宿主符号"
  - "未解析符号的失败形态与定位方法"
signals:
  - "输入文件偏移 0 直接是 IMAGE_FILE_HEADER，没有 MZ 与 PE 签名"
  - "加载器按 NumberOfSections 循环，用 PointerToRawData 逐节复制"
  - "反汇编中密集出现 0x0004 至 0x0009 的重定位类型比较分支"
  - "符号表里同时出现 go 与 BeaconOutput/BeaconDataParse 这类名字"
  - "崩溃点停在 go 入口，且某个寄存器里是 0x1 或明显非地址值"
  - "加载器输出 failed to resolve symbol 后直接退出，不产生进程崩溃"
  - "私有内存里出现无 MZ 的连续代码页，线程起始地址落在其中"
  - "参数缓冲区头 4 字节呈网络序长度，后续字段长度递增排列"
load_when: "样本或题目给出 .obj/COFF 目标文件、出现 go 入口与 Beacon 系列符号，或加载器在做手工节复制与符号解析时，加载本文确认内存内链接细节与失败分支。"
---

# CTF Reverse - COFF 与 BOF 加载

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100)；MSVC 19.4x（VS 2022 17.x）与 clang 18/19 产出的 x86/x64 COFF 均按本文解析
> **最后更新**：2026-12-14
> **覆盖**：COFF 目标文件的结构字段、内存内链接算法、BOF 的入口与符号约定、未解析符号的失败定位；不覆盖 PE 映像加载、不覆盖回调注入的执行原语
> **参考**：Microsoft PE/COFF 规范、trustedsec/COFFLoader 仓库、Cobalt Strike 的 Beacon Object File 文档、LLVM llvm-readobj 手册
> **边界**：与 `knowledge/misc-windows-callback-injection.md` 分工——该文讲回调注入这一执行原语本身，本文只讲「代码以 COFF 形式进来后怎么在内存里被链接并调用」；与 `knowledge/pwn-shellcode-callback-execution.md` 分工——该文讲回调执行链的构造，本文不涉及线程/APC 侧的任何细节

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

- **文件偏移 0 直接是 `Machine`/`NumberOfSections` 这类 16 位字段，`MZ` 与 `PE\0\0` 都不存在** → 这是 COFF 目标文件而不是可执行映像，任何按 PE 头写的解析器都会读错字段 → `llvm-readobj --file-headers --sections --relocations obj.o`，或 `dumpbin /headers /relocations /symbols obj.o`。
- **`SizeOfOptionalHeader` 为 0** → COFF 里没有可选头，因此没有 `ImageBase`、没有 `DataDirectory`，也就不存在「导入表/重定位目录」可以遍历；所有外部依赖都只能靠符号表 → 用 `dumpbin /symbols` 过滤 `UNDEF` 与 `External` 标记。
- **加载器代码里出现「按节数循环 + `PointerToRawData` 作为源地址 + 自增的目标偏移」** → 典型的内存内链接布局：由加载器自己决定每个节落在哪，而不是由文件里的 `VirtualAddress` 决定（COFF 的 `VirtualAddress` 在 obj 里通常为 0）→ 读加载器的常量偏移，确认它是页对齐还是简单串联。
- **反汇编里密集出现与 0x0004~0x0009 比较的分支** → x64 的 `IMAGE_REL_AMD64_REL32` 与 `REL32_1..REL32_5`，偏移算术必须带 `+4+N` 修正，这是自写加载器最容易算错的地方 → 在修复函数入口下断，把每个 `(重定位地址, 值)` 记下来对照 `目标地址 - (位置 + 4 + N)`。
- **符号表里同时出现 `go` 与 `BeaconOutput`/`BeaconDataParse`/`BeaconFormatPrintf`** → 基本可以确定是 BOF（Beacon Object File），入口函数名固定为 `go`，其余是宿主必须提供的 API → `dumpbin /symbols` 里找 `External | UNDEF` 的符号集合，这一份就是宿主需要补齐的清单。
- **崩溃点停在 `go` 的第一条指令，寄存器是 0x1 或 0xcccccccc 这类值** → 说明某个外部符号没有被解析，加载器把 0 或残留值当函数地址写了进去，第一次间接调用就跳飞 → 在加载器的符号解析函数返回处下断，记录每个符号名与返回地址，返回 0 的那个就是缺口。
- **加载器打印 `failed to resolve symbol` 后干净退出，进程没有崩溃** → 这是较规范的实现（解析失败即中止），比崩溃更好排查，但也意味着载荷根本没执行 → 把它打印的符号名与 `dumpbin /symbols` 的 UNDEF 集合做差集，缺的通常是 CRT 符号而非 Beacon API。
- **私有内存中出现无 `MZ` 的连续 RX 页，且某线程起始地址落在其中** → 已经完成链接并执行，但内存里没有 PE 结构，按 PE 头扫描的规则全都会漏 → 用 `VirtualQueryEx` 按 `MEM_PRIVATE` + `PAGE_EXECUTE_*` 枚举，再读该区域首 4 字节确认不是 `MZ` 也不是常见 shellcode 前缀。

## 核心知识点

### COFF 与 PE：少了头，多了符号表

同一个 `IMAGE_FILE_HEADER` 在两个格式里都在，但 COFF 目标文件到它为止：接下来直接是节表，没有 `IMAGE_OPTIONAL_HEADER`，因此也没有 `AddressOfEntryPoint`、`ImageBase`、`SizeOfImage` 与数据目录。这意味着「入口在哪」「基址多少」「导入哪些 DLL」这三个问题在 COFF 里全部无解，必须由加载器在运行期回答。

换来的是完整符号表：`IMAGE_SYMBOL` 每条 18 字节，名字 8 字节（超过 8 字节时前 4 字节为 0、后 4 字节是字符串表偏移），随后是 `Value`、`SectionNumber`、`Type`、`StorageClass`、`NumberOfAuxSymbols`。`SectionNumber` 为 0 表示未定义（外部符号），为 -1 表示绝对值，为 -2 表示调试信息——解析时这两条特例必须单独处理，否则会把调试符号当成可重定位目标。`NumberOfAuxSymbols` 非 0 时后面跟着附属记录，**遍历时必须跳过**，这是手写解析器最常见的错位来源。

符号名超过 8 字节时走字符串表：符号表末尾先放 4 字节总长度，再是若干以 `\0` 结尾的字符串，符号里那个偏移是相对该长度字段的偏移（也就是说首个字符串的偏移是 4）。读错基准会让所有长名字指向同一段乱码，而短名字恰好正常，这个组合非常有迷惑性。

### 内存内链接：布局、复制与清零

链接的全部工作就是给每个节分配一个运行期地址，然后把重定位指向的「符号」换成真实地址。布局有两种常见做法：**页对齐串联**（每个节起始按 0x1000 上取整，最贴近真实映像）和**紧凑串联**（按 8 或 16 字节对齐，省内存但和 PE 语义不符）。CTF 里两者都见得到，判断依据是加载器里那个对齐常量。

复制规则按节头：`SizeOfRawData > 0` 时从 `PointerToRawData` 拷 `SizeOfRawData` 字节到目标；`SizeOfRawData == 0` 且 `PointerToRawData == 0` 的节是未初始化数据（`.bss`），它的长度在节头的 `PhysicalAddress`/`VirtualSize` 字段里（这是 COFF 的字段复用，不是笔误），必须显式清零。漏掉这一步的现象是「第一次运行正常，第二次运行读到上一轮残留」，在长生命周期的宿主进程里尤其明显。

节属性在 COFF 里也有 `Characteristics`，但**加载器不一定会尊重它**：很多实现干脆整块给 RWX，执行完再统一改 RX。所以「内存里这段代码的页权限与它原本的 `.text` 属性是否一致」不能用来判断加载器是否规范，只能用来判断它有没有做收尾。

### 重定位算术：REL32 的 +4+N

`IMAGE_RELOCATION` 每条 10 字节：`VirtualAddress`（节内偏移）、`SymbolTableIndex`、`Type`。x64 上要处理的是：

| 类型值 | 名称 | 写回方式 |
| --- | --- | --- |
| 0x0001 | `IMAGE_REL_AMD64_ADDR64` | 写 8 字节绝对地址 |
| 0x0002 | `IMAGE_REL_AMD64_ADDR32` | 写 4 字节绝对地址（截断） |
| 0x0003 | `IMAGE_REL_AMD64_ADDR32NB` | 写 4 字节 RVA，不带基址 |
| 0x0004 | `IMAGE_REL_AMD64_REL32` | 写 `target - (P + 4)`，`P` 是写回位置 |
| 0x0005–0x0009 | `REL32_1` … `REL32_5` | 写 `target - (P + 4 + N)`，`N` 为后缀数字 |

x86 侧对应的主力是 `IMAGE_REL_I386_DIR32`(0x0006) 与 `IMAGE_REL_I386_REL32`(0x0014)，后者同样是相对「下一条指令」的修正，只是 N 恒为 0。`REL32_N` 的后缀来自指令编码：在 `call`/`jmp` 之后还跟着 N 字节立即数或偏移时，编译器把差值算到整条指令末尾而不是 rel32 字段末尾——所以公式里必须有 `+N`，少加会让每个 `switch` 跳转表项错位 N 字节，现象是「大部分代码正常，个别分支跳进指令中间」。

实现时一律用有符号 32 位做相对量计算，写回前不要做无符号截断检查；符号解析失败时不要写 0，应当整体中止——写 0 的结果是 `call 0`，在启用 CFG 的进程里直接触发快速失败，栈上什么都没留。

### BOF 约定：go 入口与参数包

BOF 是 Cobalt Strike 定义的约定，本质是「一段被当作函数调用的 COFF」：入口符号名固定为 `go`，签名是 `void go(char *args, int len)`。加载器解析出 `go` 的地址后直接调用，`args` 指向参数缓冲区，`len` 是总长度。没有 `DllMain`、没有导出表、没有 TLS 回调、没有 C++ 静态构造——这些在 COFF 里根本没有载体。

参数缓冲区是自定格式，**没有类型标记**，靠调用方与 BOF 的解析代码互相约定：

```text
+0x00  uint32  总长度（网络序）
+0x04  ...     字段序列：字符串/二进制 = uint32 长度（网络序）+ 内容
                         整数 = uint32（网络序，4 字节，无长度前缀）
                         短整数 = uint16（网络序，2 字节）
```

宿主侧的 `BeaconDataParse(&parser, args, len)` 会把 `parser.buffer` 跳过头 4 字节、`parser.length` 设为总长度；之后 `BeaconDataInt`/`BeaconDataShort`/`BeaconDataLength`/`BeaconDataExtract` 按上面两种形态各自推进指针。复现时最容易出错的是「字符串到底带不带结尾 `\0`」——它由打包端决定，长度字段里算不算 `\0` 也要看打包端，唯一可靠的确认方式是看 `BeaconDataExtract` 之后代码有没有自己补 `\0`。

### 宿主符号：Beacon API 与未解析符号

BOF 里所有外部调用都是未定义符号，加载器必须提供实现或地址。`beacon.h` 声明的那批名字就是约定接口，常见的几类：输出类 `BeaconOutput`/`BeaconPrintf`，数据解析类 `BeaconDataParse`/`BeaconDataInt`/`BeaconDataShort`/`BeaconDataLength`/`BeaconDataExtract`，格式化缓冲区类 `BeaconFormatAlloc`/`BeaconFormatAppend`/`BeaconFormatPrintf`/`BeaconFormatToString`/`BeaconFormatReset`/`BeaconFormatFree`，令牌与信息类 `BeaconUseToken`/`BeaconRevertToken`/`BeaconIsAdmin`，以及 `toWideChar` 这类转换辅助。

符号解析的结果直接决定成败：找不到就中止是正确做法；把 0 写进去则是「一调用就飞」。所以排查顺序永远是先看加载器的符号表是否覆盖了 `dumpbin /symbols` 里的全部 UNDEF，再看重定位算得对不对——顺序反了会在正确代码上反复怀疑算术。

### 与反射 DLL 的边界

反射 DLL 加载的是完整 PE：有可选头、有 `SizeOfImage`、有导入目录、有重定位目录、入口是 `DllMain`。COFF 加载的是「节的集合 + 符号表」，入口是符号解析出来的函数，没有模块概念，也不会在 PEB 里留下任何痕迹——它连「模块」都不是。

这带来两个实际差别：一是内存扫描不能按 PE 结构找，只能按「私有可执行页 + 线程在其中执行」找；二是 COFF 里的代码没有 `.pdata` 注册，一旦抛异常或需要栈展开就会失败，所以 BOF 基本不用异常，`__try/__except` 在 BOF 里要么被编译掉要么直接崩。看到一段「无 PE 头、无异常表、被直接调用」的代码，优先考虑 COFF 而不是反射加载。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：COFF 格式本身由 PE/COFF 规范固定，MSVC 与 clang 的产出在 Win10 19045、Win11 22631/26100 上没有差别；变化的是加载器生态——Cobalt Strike 的 BOF 加载器与开源 COFFLoader 在 2024–2026 持续更新，符号集合以各自 release 的 `beacon.h` 为准。

**当前状态分层**：原语成立（内存内链接是所有实现共有的能力）；「需要额外前置条件」有三条——编译时必须关掉会引入 CRT 依赖的选项（`/GS-` 关栈保护、`/Gs-` 关栈探测、必要时 `/Zl` 不写默认库名），否则会多出 `__security_cookie`、`__chkstk`、`_fltused` 一类符号；宿主符号必须齐全；x86 与 x64 的 COFF 不能混用。「已被默认策略封堵」对 COFF 不成立，它没有对应的系统策略面。

**失效原因通常是编译选项而非补丁**：`/GL`（全程序优化）会把函数放进 COMDAT 段并可能内联掉入口，`/guard:cf` 会引入 `__guard_check_icall_fptr` 引用，C++ 编译会产生名字修饰导致按 `go` 找不到符号。这三类问题在 2024–2026 的公开 BOF 项目里依然是最高频的构建失败原因，检测侧则几乎不关心编译选项，只关心「一块无模块归属的可执行私有内存被执行」。

**近 24 个月的变化**：EDR 对「非模块背书的可执行内存 + 线程起始地址在其内」的关联判断已成常规能力，但对「无 PE 结构」这一形态的静态规则仍然依赖行为侧；同时 x64 上 CFG 默认开启（Win10 1803 起）让「符号解析成 0 后间接调用」从静默跑飞变成显式终止，反而让失败更早暴露、更好排查。

## 攻击链与解题流程

### Step 1：确认输入是 COFF，并读出全局布局

**目的**：拿到节数、符号表位置、节尺寸这些后续一切计算的输入。

**命令**：

```bash
llvm-readobj --file-headers --sections obj.o
dumpbin /headers obj.o
python3 coff.py obj.o    # 见「工具与脚本模板」中的解析器
```

**失败分支**：`llvm-readobj` 报未知格式。可能是 `.lib` 静态库（多个 COFF 被打包，需要先按归档格式拆出成员），也可能是被加了壳的 obj（极少见，但 CTF 里出现过把 obj 当容器塞加密数据的题）——先 `xxd -l 32` 看头两字节是不是 `!<arch>`。

### Step 2：列出全部未定义符号，判断宿主需要补什么

**目的**：把「缺哪个符号」变成一个可以核对的清单，而不是靠崩溃位置猜。

**命令**：

```bash
dumpbin /symbols obj.o | grep -i "UNDEF"
llvm-readobj --symbols obj.o | grep -B2 -A4 "Undefined"
```

**失败分支**：符号表为空或被裁掉（有些样本用 `strip` 或链接后重写）。此时只能从重定位表反推：每条重定位的 `SymbolTableIndex` 若指向一个名字为空的条目，就把「该重定位所在的节 + 偏移」记录下来，用调用点的上下文推断它想调什么（例如后面紧跟 `BeaconOutput` 的格式串常量）。

### Step 3：在本地写一个最小链接器把它跑起来

**目的**：验证布局与重定位假设，把静态分析变成可观测的执行。

**命令**（伪代码，伪代码里只出现结构与偏移，不出现可直接落地的加载器）：

```text
base = VirtualAlloc(NULL, total_size, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
for each section i:
    dst = base + offset[i];
    if (SizeOfRawData) memcpy(dst, buf + PointerToRawData, SizeOfRawData);
for each section i, each reloc r:
    sym = symbols[r.SymbolTableIndex];
    target = (sym.SectionNumber == 0) ? host_lookup(sym.Name)
                                      : base + offset[sym.SectionNumber-1] + sym.Value;
    patch(dst_of_reloc, target, r.Type);
entry = find_symbol("go");
((void(*)(char*, int))entry)(argbuf, arglen);
```

**失败分支**：`VirtualAlloc` 之后立刻异常。检查 `total_size` 是否按最大对齐上取整、`offset[]` 是否覆盖了 `.bss` 的长度；如果崩溃发生在 `memcpy`，多半是 `PointerToRawData + SizeOfRawData` 越过了文件尾（被截断的 obj）。

### Step 4：打包一个合法参数缓冲区并验证解析

**目的**：让 `go` 拿到它期待的数据，否则后面所有行为都是未定义。

**命令**：

```python
import struct
def pack(fields):
    body = b""
    for f in fields:
        if isinstance(f, bytes):          # 字符串/二进制：长度 + 内容
            body += struct.pack(">I", len(f)) + f
        elif isinstance(f, int):          # 整数：4 字节网络序
            body += struct.pack(">I", f)
    return struct.pack(">I", len(body)) + body
```

**失败分支**：`go` 跑进去但解析出的字段全错。九成是网络序与主机序混用，或者漏了头部那 4 字节总长度导致整个指针偏移 4 字节。用 `BeaconDataLength` 的返回值与打包时写入的长度逐个比对，第一个对不上的字段就是错位点。

### Step 5：定位载荷语义（它到底用了宿主的哪些能力）

**目的**：从「能跑」走到「知道它在干什么」，尤其是网络与文件动作。

**命令**：

```text
在 host_lookup 返回处下断，记录 (符号名, 返回地址)
在 go 内部对每个 host_lookup 返回值的使用点下断（间接 call）
观察参数：BeaconOutput 的缓冲区、BeaconInjectProcess 的 pid/句柄
```

**失败分支**：符号全部解析成功但行为极少。可能载荷把主要逻辑放进了它自己内联的 shellcode（COFF 只当引导），或者它在等参数里的一个「模式」字段。回头看 `go` 对 `args` 的分支判断，把每个分支需要的参数形态都构造一遍。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 用 x86 COFF 喂给 x64 宿主 | 想在 64 位进程里跑现成的 32 位 obj | `Machine` 不匹配，指针宽度与重定位类型全错 | 加载器若不校验 `Machine` 会直接崩在第一次解引用；校验的实现会拒绝加载 |
| 大数组放 `.bss` | 需要一块零初始化缓冲区 | 长度在 `PhysicalAddress` 而非 `SizeOfRawData`，不复制只清零 | 漏清零会读到宿主残留；清零过大可能跨越后续节的偏移 |
| 用 `/GL` 编译 | 想要更小的产物 | 函数进 COMDAT（段名含 `$`），入口可能被内联，符号被改名 | 加载器按 `go` 找不到符号；段名分组需要额外合并逻辑 |
| 加 `/guard:cf` | 想通过某些编译检查 | 引入 `__guard_check_icall_fptr` 等未定义符号 | 宿主不提供就解析失败；提供假实现则间接调用全部放行，等于关掉 CFG |
| 忘记 `/GS-` | 默认编译设置直接产 obj | 多出 `__security_cookie`/`__security_check_cookie` | 未解析即崩在函数序言；两个符号必须由宿主提供实现 |
| 用 C++ 而不是 C | 想用类与模板 | 入口被名字修饰（`?go@@YAXXZ` 一类） | 按 `go` 找不到；需要 `extern "C"` 或按修饰名解析 |
| 裁剪宿主符号表 | 想限制 BOF 的权限 | 只提供输出类 API，不提供注入类 | 载荷在调用未提供符号时失败；但失败点取决于载荷自己是否检查 |
| 把 COFF 当加载器（不是载荷） | 想做一个自带链接器的小 stub | 链接逻辑与载荷同在一段 COFF 里，需要自举 | 实现复杂度高；但成功后在内存里既无 PE 也无第二次加载痕迹 |
| 符号表被裁掉后按序号硬编码 | 想隐藏调用了哪些 API | 无名字，重定位只指向序号 | 丢掉可读性；分析方需按调用点上下文反推 |
| 混合：COFF 内联一段完整 PE | 想绕过「BOF 不能加载模块」的限制 | 内联数据节里带 PE，运行期再映射 | 体积大；内存里重新出现 PE 结构，回到反射加载的检测面 |

## 工具与脚本模板

- **dumpbin（MSVC）**：`/headers` 看文件头与节表，`/relocations` 看重定位条目与类型，`/symbols` 看符号与 `UNDEF` 标记，是 Windows 侧最快的一站式检查。
- **llvm-readobj / llvm-objdump**：跨平台，`--file-headers --sections --relocations --symbols` 全都能读，`llvm-objdump -dr` 能直接给出带重定位标注的反汇编。
- **COFFLoader（trustedsec）**：开源 BOF 加载器，用来对照符号解析与参数解析的实现细节，也是「标准行为应该长什么样」的参照。
- **CS-Situational-Awareness-BOF（trustedsec）**：一批现成 BOF 源码，适合看真实项目怎么组织符号、怎么打包参数、怎么避免 CRT 依赖。
- **Cobalt Strike**：BOF 概念与 `beacon.h` 的来源，商业工具，但其文档定义了约定本身。
- **cl.exe / clang**：`cl /c /GS- /Gs- /O2 /nologo file.c` 产最小依赖的 obj；clang 侧用 `clang -target x86_64-pc-windows-msvc -c -O2 file.c`。
- **link.exe /dump 与 lib.exe**：从 `.lib` 里拆出单个 COFF 成员，或在排查「入口被优化掉」时看链接器视角的符号。
- **rizin / Ghidra**：Ghidra 对 COFF 有原生 loader，rizin 需要指定格式；反汇编时注意所有外部调用都是「未解析的间接调用」。
- **Python struct**：写解析器最省事的工具，格式串 `'<HHIIIHH'` 对应文件头、`'<8sIIIIIIHHI'` 对应节头。
- **x64dbg**：在 `VirtualAlloc` 返回值上下内存断点抓复制，在 `go` 入口抓参数，是最快的动态确认手段。
- **Sysmon / ETW**：EID 8 与 EID 10 能覆盖「远程建线程」这一支，但 COFF 常被本进程内直接调用，此时只剩「私有可执行页 + 线程起始地址」这一组行为证据。

下面这个解析器只读文件、不做任何修复，输出节表、符号表与重定位，用来回答「这个 obj 需要宿主提供哪些符号」。

```python
#!/usr/bin/env python3
"""最小 COFF 解析器：节表 / 符号表 / 重定位（只读体检）。"""
import struct
import sys

REL64 = {0x0001: "ADDR64", 0x0002: "ADDR32", 0x0003: "ADDR32NB",
         0x0004: "REL32", 0x0005: "REL32_1", 0x0006: "REL32_2",
         0x0007: "REL32_3", 0x0008: "REL32_4", 0x0009: "REL32_5"}
REL32 = {0x0006: "I386_DIR32", 0x0007: "I386_DIR32NB", 0x0014: "I386_REL32"}


def cstr(blob, off):
    end = blob.find(b"\0", off)
    return blob[off:end].decode("ascii", "replace")


def main(path):
    d = open(path, "rb").read()
    machine, nsec, _ts, symptr, nsyms, optsz, _ch = struct.unpack_from("<HHIIIHH", d, 0)
    print(f"machine=0x{machine:04x} sections={nsec} symbols={nsyms} opt_hdr={optsz}")
    table = REL64 if machine == 0x8664 else REL32
    strtab = symptr + nsyms * 18            # 符号表之后是字符串表

    def sym_name(raw):
        if raw[:4] == b"\0\0\0\0":          # 长名字走字符串表
            return cstr(d, strtab + struct.unpack("<I", raw[4:])[0])
        return raw.split(b"\0")[0].decode("ascii", "replace")

    syms = []
    i = 0
    while i < nsyms:
        raw, val, secno, _typ, sclass, naux = struct.unpack_from("<8sIhHBB", d, symptr + i * 18)
        syms.append((sym_name(raw), val, secno, sclass))
        i += 1 + naux                        # 跳过附属记录，否则整体错位

    for idx in range(nsec):
        off = 20 + idx * 40
        name, vsize, _va, rawsize, rawptr, relptr, _lnptr, nrel, _nln, ch = \
            struct.unpack_from("<8sIIIIIIHHI", d, off)
        nm = name.split(b"\0")[0].decode("ascii", "replace")
        print(f"[{idx+1}] {nm:<10} vsize=0x{vsize:<6x} raw=0x{rawsize:<6x} relocs={nrel} ch=0x{ch:08x}")
        for r in range(nrel):
            va, symidx, rtype = struct.unpack_from("<IIH", d, relptr + r * 10)
            sname, _, secno, _ = syms[symidx]
            flag = "UNDEF" if secno == 0 else f"sec{secno}"
            print(f"    +0x{va:04x} {table.get(rtype, hex(rtype)):<12} {sname} ({flag})")


if __name__ == "__main__":
    main(sys.argv[1])
```

输出里 `UNDEF` 的符号名并集，就是宿主必须提供的接口清单；如果某个名字是 `__security_cookie`、`__chkstk`、`_fltused` 之类，说明编译选项没关干净，而不是载荷逻辑有问题。注意 `0x0006` 在 x64 上是 `REL32_2`、在 x86 上是 `DIR32`，同一个值语义不同，脚本按 `Machine` 选表；`0xAA64`（ARM64）请自行补表，否则所有类型都会打印成裸十六进制。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 符号表读出来的名字整体偏移固定字节数 | 把字符串表基准设成了 `symptr + nsyms*18`，但长名字偏移是相对「长度字段」而言 | 打印首个长名字的原始偏移值，正常情况下应等于 4 |
| 遍历符号时后半段全是垃圾 | 没有跳过 `NumberOfAuxSymbols` 指定的附属记录 | 对比 `dumpbin /symbols` 的条目总数，与解析器计数是否一致 |
| `.bss` 里的全局数组初值是随机数据 | 节头 `SizeOfRawData` 为 0，加载器只复制不分配 | 检查是否用了 `PhysicalAddress`/`VirtualSize` 作为清零长度 |
| `call` 到 `go` 里某个函数立刻崩溃 | 该函数是未定义符号，解析时写入了 0 | 在加载器符号解析返回处下断，打印返回地址，找第一个为 0 的 |
| 大部分分支正常，`switch` 跳转表项错位 1~5 字节 | `REL32_N` 的 `+4+N` 修正漏了 N | 反汇编确认重定位所在指令后面的立即数字节数，与 N 对照 |
| 明明符号都解析成功，一进 `go` 就破坏栈 | x86 `cdecl` 与 `stdcall` 的调用约定被混用，或入口被声明成无参 | 看 `go` 序言里的 `sub esp, N` 与返回前的 `ret N`（`stdcall` 带弹出字节数） |
| 32 位进程里加载 64 位 obj 直接崩在文件头解析 | `Machine` 未校验，`0x8664` 的字段被按 32 位宽度读 | 在加载器入口断言 `Machine == 0x014c`（x86）或 `0x8664`（x64） |
| 参数字符串少了最后一个字符 | 打包端把 `\0` 算进长度，解析端又按长度补了一次 | 打印长度字段与 `strlen` 结果，差值应为 1 |

## 进阶方向

- 不同 BOF 加载器对「未解析符号」的策略差异（中止 / 提供桩 / 写 0）如何影响同一份载荷的可移植性，需要跨实现实测（未验证）。
- `BeaconDataParse` 之外的自定义参数格式（无类型标记）在 2024–2026 的新项目里是否出现趋同，尚未有公开统计（未验证）。
- x64 上 COFF 代码的异常与栈展开行为：不给 `.pdata` 注册时，哪些运行库调用会静默失败、哪些直接崩，需逐项实测（未验证）。
- 把 COFF 链接结果与「无模块背书的 RX 私有页」做内存取证映射，在 26100 上的可观测字段（VAD 标记、页属性）差异（未验证）。
- ARM64 COFF 的加载：`Machine=0xAA64` 的重定位类型集合与 x64 不同，现有开源加载器基本未覆盖（未验证）。

## 参考来源

- [PE Format（含 COFF 目标文件章节）— Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [dumpbin 参考 — Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/dumpbin-reference) （访问于 2026-12-14）
- [COFFLoader（trustedsec/COFFLoader）](https://github.com/trustedsec/COFFLoader) （访问于 2026-12-14）
- [CS-Situational-Awareness-BOF（trustedsec）](https://github.com/trustedsec/CS-Situational-Awareness-BOF) （访问于 2026-12-14）
- [llvm-readobj 命令手册 — LLVM](https://llvm.org/docs/CommandGuide/llvm-readobj.html) （访问于 2026-12-14）
- [VirtualAlloc（memoryapi）— Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) （访问于 2026-12-14）
- [MITRE ATT&CK T1620 — Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
- [MITRE ATT&CK T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
