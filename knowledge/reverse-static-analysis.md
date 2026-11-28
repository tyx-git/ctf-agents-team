---
title: CTF Reverse - 静态分析与控制流重建
categories:
  - reverse
topics:
  - static analysis
  - IDA Pro
  - Ghidra
  - function recovery
  - pseudocode
  - multi-architecture
signals:
  - stripped
  - ELF
  - PE
  - IDA
  - Ghidra
  - xref
  - patch
  - ARM
  - switch table
load_when: 拿到无符号或仅剩部分符号的二进制，需要在不动运行环境的前提下定位校验函数、重建控制流与数据结构，或推出被优化过的算法。
---

# CTF Reverse - 静态分析与控制流重建

> **适用版本**: IDA Pro 9.x, Ghidra 11.x, radare2 5.x, capstone 5.x, Python 3.10+
> **最后更新**: 2026-11-28
> **覆盖**: 文件识别、函数与 xref 恢复、控制流与结构体重建、伪代码阅读、patch、编译器优化模式、x86/x64/ARM/AArch64/MIPS 静态分析
> **参考**: ctf-wiki, Hex-Rays IDAPython 文档, Ghidra Headless 文档, LIEF 文档, capstone

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [文件识别与入口定位](#文件识别与入口定位)
  - [字符串与导入表](#字符串与导入表)
  - [函数识别与重命名](#函数识别与重命名)
  - [交叉引用与数据流](#交叉引用与数据流)
  - [控制流重建](#控制流重建)
  - [结构体与类型恢复](#结构体与类型恢复)
  - [伪代码阅读](#伪代码阅读)
  - [编译器优化模式](#编译器优化模式)
  - [patch 与 NOP](#patch-与-nop)
  - [多架构静态分析](#多架构静态分析)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：样本指纹](#step-1样本指纹)
  - [Step 2：定位入口与关键函数](#step-2定位入口与关键函数)
  - [Step 3：重建控制流与数据结构](#step-3重建控制流与数据结构)
  - [Step 4：还原算法并验证](#step-4还原算法并验证)
  - [Step 5：补丁与复现](#step-5补丁与复现)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

静态分析第一步不是打开反编译器，而是回答"这是什么、谁在检查输入、检查逻辑有多大"。五分钟内完成下表并写进笔记，后续每步都基于它。

| 观察点 | 命令 | 结论与下一步 |
|--------|------|--------------|
| 文件类型 | `file ./chall` | ELF/PE/Mach-O、位数、动态/静态链接；静态链接先做符号恢复 |
| 架构与字节序 | `rabin2 -I ./chall` | x86/x64/ARM/AArch64/MIPS；ARM 需确认 ARM/Thumb |
| 保护与段 | `checksec --file=./chall`、`readelf -lW` | PIE 决定基址，可执行栈影响 patch 方式 |
| 符号剥离 | `readelf -sW ./chall \| head` | 有 `.symtab` 先吃符号红利；只剩 `.dynsym` 走 PLT |
| 字符串 | `strings -a -t x -n 5 ./chall` | `flag{`、`Wrong`、`Correct` 是最快的锚点 |
| 熵与壳 | `binwalk -E`、Detect It Easy | 熵 >7.2 且导入极少先脱壳，见 `knowledge/reverse-obfuscation-vm.md` |

```bash
readelf -h ./chall | grep -E "Entry|Type"
objdump -d ./chall --start-address=0x$(readelf -h ./chall | awk '/Entry/{print $4}') | head -40
```

Triage 的产出必须是一张"热点函数表"：地址、调用者、可疑理由（引用 flag 串、被 `strcmp` 调用、循环次数等于输入长度、含常量表）。没有这张表就直接跳 `main` 是最常见的时间浪费。ELF 的 `_start` 把 `main` 作为首参交给 `__libc_start_main`；PE 入口通常先跑 `mainCRTStartup` 再 `call main`；固件没有 loader，加载基址必须手动指定。

## 核心知识点

### 文件识别与入口定位

格式决定工具链：ELF 用 `readelf`/`rabin2`，PE 用 `pefile`，Mach-O 用 `otool`，WASM 先 `wasm2wat`。题目也可能给"被剥离的 so + 调用它的可执行文件"，真正的逻辑在 `JNI_OnLoad` 或导出函数里。

入口定位的三种可靠方法：符号还在时 `nm -C ./chall | grep -i main`；符号没了从 `_start` 顺着 `__libc_start_main` 首参回溯；全静态时找 `__libc_start_main` 实现体里 `call` 的函数指针，或查 `.init_array`。

```python
# IDAPython: 从 _start 回溯 main（glibc 动态链接、符号被剥离）
import idautils, idc, ida_funcs, ida_name

def find_main():
    ea = idc.get_name_ea_simple("main")
    if ea != idc.BADADDR:
        return ea
    sm = idc.get_name_ea_simple("__libc_start_main")
    if sm == idc.BADADDR:
        return sm
    for xref in idautils.XrefsTo(sm, 0):
        f, cur = ida_funcs.get_func(xref.frm), xref.frm
        for _ in range(32):            # 调用点前找 lea rdi, [rip+x]
            cur = idc.prev_head(cur)
            if not f or cur < f.start_ea:
                break
            if idc.print_insn_mnem(cur) == "lea" and idc.print_operand(cur, 0) == "rdi":
                tgt = idc.get_operand_value(cur, 1)
                if ida_funcs.get_func(tgt):
                    return tgt
    return idc.BADADDR

target = find_main()
if target != idc.BADADDR:
    ida_name.set_name(target, "main", ida_name.SN_FORCE)
    print(f"main -> {target:#x}")
```

32 位程序参数走栈，`_start` 里是 `push` 而非 `lea rdi`；ARM 上是 `ldr r0, =main` 后 `bl __libc_start_main`，脚本要按架构分支。

### 字符串与导入表

```bash
strings -a -t x -n 4 ./chall | grep -iE "flag|correct|wrong|input|key|password"
rabin2 -zz ./chall | head -100          # 带地址与长度
objdump -s -j .rodata ./chall | head -40
```

- `strings` 给**文件偏移**，IDA 里是**虚拟地址**，PIE 还要加载基址，三者不能混用；用 `readelf -SW` 对照 `.rodata` 的 `Offset`/`Addr` 换算。
- 宽字符加 `-e l`；Go 字符串不是 NUL 结尾，`strings` 只能看到片段。
- 导入表告诉你"不存在什么"：没有 `strcmp` 说明比较被内联，没有 `malloc` 说明全程栈操作，只有 `read`/`write` 说明是纯 syscall 风格。清单用 `objdump -T ./chall | grep GLIBC` 或 `pefile.PE(f).DIRECTORY_ENTRY_IMPORT`。

Ghidra 用 `Search > For Strings` 后按引用；IDA 用 `Alt+T` 搜索后按 `x`。同一字符串可能被多处引用，只有一处是真正的比较点，其余是日志或错误分支。

### 函数识别与重命名

反编译器对函数边界的判断依赖调用约定与栈平衡，识别错了后面全是垃圾。先让工具补齐：

```bash
idat64 -A -S"fixfuncs.py" ./chall     # IDA 批处理
r2 -A -q -c "aaa; afl~?" ./chall      # r2 函数清单
```

判断 `sub_xxx` 是否函数看四点：有 `call` 引用、以 `ret`/`jmp` 收尾、有标准序言（`push rbp; mov rbp, rsp` 或 `sub rsp, N`）、被多处引用。`__stack_chk_fail`、`__cxa_atexit`、`_init` 都是噪声，先批量改名 `LIB_*` 再忽略。

命名要带语义：`check_flag`、`decrypt_rc4`、`parse_header`、`vm_dispatch`、`g_encrypted`。IDA 里 `N` 改名、`Y` 改类型，批量用脚本：

```python
import ida_name, idc
RENAMES = {0x401230: "check_flag", 0x401400: "decrypt", 0x404060: "g_target"}
for ea, name in RENAMES.items():
    ida_name.set_name(ea, name, ida_name.SN_FORCE)
    print(f"{ea:#x} -> {idc.get_func_name(ea) or name}")
```

### 交叉引用与数据流

xref 是主线索：从"结果"反推"检查点"。

| 方向 | 用途 | IDA 操作 |
|------|------|----------|
| 字符串 → 代码 | 找到提示语所在的比较分支 | 选中字符串按 `x` |
| 全局变量 → 代码 | 找到写入目标密文的循环 | 选中 `.data` 项按 `x` |
| 函数 → 调用者 | 判断是否为校验入口 | 函数头按 `x` |

数据流的关键是"谁写了这块内存"。反编译器把全局数组显示成 `byte_404060`，必须确认它在 `.data`（运行时填、有初始化循环）还是 `.rodata`（编译期常量、可直接比对）。PLT thunk 还有参数顺序陷阱：`strcmp(input, target)` 与 `strcmp(target, input)` 语义相反，看寄存器赋值顺序，不要看函数名猜。

### 控制流重建

- **if/else 链**：`cmp` + `jcc`，分支末尾 `jmp` 汇合；`-O2` 常改成提前返回，两个分支都是 `ret`。
- **switch 跳转表**：`cmp eax, N; ja default; jmp qword [table + rax*8]`，表在 `.rodata`。IDA 常识别失败（`jmp rax` 后跟数据），手动建数组并 `Create > Switch`。
- **稀疏 switch**：编译成二分比较树，按 `cmp` 立即数还原 case 值。
- **虚函数**：`mov rax, [obj]; call qword [rax+0x10]`，偏移即 vtable 槽位，配合 RTTI 恢复类名。
- **异常**：ELF 走 `.eh_frame`/`.gcc_except_table`（LSDA），PE 走 `.pdata`/`.xdata`；catch 块通过 landing pad 进入，CFG 会断成孤岛。
- **尾调用**：`jmp sub_xxx` 而非 `call; ret`，函数边界粘连，手动 `Set function end`。

重建顺序：先函数边界，再 switch 表，最后异常边。验收标准是"反编译结果能读懂"，不是"图看起来对"。

### 结构体与类型恢复

信号是"同一基址 + 固定偏移"的重复访问：

```c
v3 = *(_DWORD *)(a1 + 8);
v4 = *(_QWORD *)(a1 + 16);
if ( *(_BYTE *)(a1 + 4) == 1 ) { ... }
```

写成结构体后伪代码立刻从 `*(_DWORD *)(a1 + 8)` 变成 `ctx->len`。IDA 在 `Local Types` 窗口按 `Insert` 新建：

```c
struct ctx {
    char magic[4];      // +0x00
    uint8_t version;    // +0x04
    uint8_t flag;       // +0x05
    uint32_t len;       // +0x08
    uint64_t data;      // +0x10
};
```

再把 `a1` 类型改成 `struct ctx *`（`Y` 键），成员访问自动重写。Ghidra 用 `Auto Structure` 或 `Create Structure`，再 `Edit Function Signature` 应用。结构来源集中在文件头（magic + 版本 + 长度 + 校验和）、网络包（长度前缀 + TLV）、链表节点、vtable。vtable 的识别技巧：连续 8 字节值都指向 `.text` 且以 `ret` 结尾，第一项通常是析构函数。

### 伪代码阅读

Hex-Rays 的输出有几类固定噪声，先学会忽略：

| 噪声 | 含义 | 处理 |
|------|------|------|
| `HIDWORD`/`LODWORD` | 类型未恢复，按 64 位硬拆 | 改参数/变量类型 |
| `v1 = v2;` 连续赋值 | 寄存器复用 | 追最后一次有效写入 |
| `JUMPOUT(0x...)` | 认为控制流不可达 | switch 表或花指令，`C` 强制代码 |
| 参数明显偏多 | 调用约定判断错 | 改 `__fastcall`/`__usercall` |

阅读顺序：先看签名和返回值，再看循环边界（`for (i = 0; i != len; ++i)` 的 `len` 从哪来），最后看循环体运算。遇到 `strcmp`/`memcmp` 找另一个参数；遇到 `scanf`/`read` 确认缓冲区大小；遇到 `sprintf` 看格式化串是否可控。常量是最好的算法指纹：`0x9E3779B9` 是 TEA 家族，256 字节查表是 S-box 或 RC4，`0xEDB88320` 是 CRC32，细节见 `knowledge/reverse-crypto-formats.md`。

### 编译器优化模式

同一段源码在 `-O0` 与 `-O2` 下几乎是两个程序：

| 源码写法 | -O0 表现 | -O2 表现 |
|----------|----------|----------|
| `if/else` | `cmp` + `jcc` + 两块 | `cmov`、分支重排、条件取反 |
| 密集 `switch` | 跳转表 | 跳转表或范围检查 + 表 |
| 稀疏 `switch` | 比较链 | 二分比较树 |
| `x / 10` | `idiv` | `imul rax, rax, 0xCCCCCCCD; shr rax, 35` |
| 小函数 | `call`/`ret` | 内联，符号消失 |
| `memset(p, 0, n)` | `call memset` | `xor` + `rep stosq` 或 SSE 写零 |
| 字符串比较 | `call strcmp` | 内联逐字节比较，长度已知时展开 |
| 循环 | 每次重读边界 | 向量化、循环展开 |

判定优化等级看序言：`push rbp; mov rbp, rsp` 几乎只在 `-O0` 出现；`-O2` 常见 `endbr64` 后直接 `sub rsp, N`，甚至无栈帧。`-fstack-protector-strong` 在 `-O2` 下对含数组的函数仍插 canary。向量化代码不要逐指令读，识别出"一次处理 16/32 字节"后按"分组加密/逐块 XOR/查表置换"三类语义理解，再回标量版本验证。

### patch 与 NOP

patch 的目的通常是跳过反调试、绕过校验或改常量。原则：先备份、最小改动、后验证。

| 架构 | NOP 编码 | 说明 |
|------|----------|------|
| x86/x64 | `90` | 多字节用 `66 90`、`0F 1F 00` |
| ARM32 | `00 00 A0 E1` | `mov r0, r0`（ARM 模式） |
| Thumb | `00 BF` | `nop` |
| AArch64 | `1F 20 03 D5` | `nop` |
| MIPS | `00 00 00 00` | `nop`（含延迟槽） |
| RISC-V | `13 00 00 00` | `addi x0, x0, 0` |

条件反转：x86 的 `74`(jz)↔`75`(jnz)、`7C`(jl)↔`7D`(jge)、`7E`(jle)↔`7F`(jg)；ARM 的 `0A`(beq)↔`1A`(bne)。改条件码比 NOP 整个分支更不容易破坏栈平衡。

IDA 内 patch：`Edit > Patch program > Change byte` 或 `Assemble`，改完 `Apply patches to input file` 才落盘。脚本：

```python
import ida_bytes
ida_bytes.patch_bytes(0x401245, b"\x90" * 6)   # 仅改数据库，落盘用 Apply patches
```

Ghidra 用 `Ctrl+Shift+G` Patch Instruction，改完 `File > Export Program`。文件级 patch 用 LIEF 换算 VA 与偏移：

```python
import lief
sec = lief.ELF.parse("./chall").get_section(".text")
print(f"vaddr={sec.virtual_address:#x} off={sec.file_offset:#x}")
# 目标 VA -> 文件偏移: off + (va - sec.virtual_address)
```

PIE 程序 patch 文件内容与运行时基址无关；但 PE 的 `CheckSum` 或固件 CRC 必须重算，否则 loader 拒绝加载。

### 多架构静态分析

| 架构 | 参数寄存器 | 返回 | 栈帧/链接 | 要点 |
|------|------------|------|-----------|------|
| x86 cdecl | 栈（右到左） | `eax` | `ebp` 链 | 调用后 `add esp, N` 清理 |
| x86-64 SysV | `rdi, rsi, rdx, rcx, r8, r9` | `rax` | `rbp` 可选 | 叶子函数常无栈帧 |
| ARM32 AAPCS | `r0-r3` | `r0` | `lr` 存返回地址 | ARM/Thumb 看地址最低位；`pc` 有 +8 偏移 |
| AArch64 | `x0-x7` | `x0` | `x29/x30` | `ret` 即 `br x30`；`adrp`+`add` 取址 |
| MIPS o32 | `a0-a3` | `v0` | `ra` | 延迟槽：`jalr` 后一条仍执行 |
| RISC-V | `a0-a7` | `a0` | `ra` | `c.` 压缩指令改变指令长度 |

ARM 两个高频坑：函数指针最低位为 1 表示 Thumb，按 ARM 解码会全是乱码（`rabin2 -I` 看 bit 0，IDA 按 `T` 切换）；`ldr r0, [pc, #0x10]` 从代码段中间的字面量池取地址，常量池可能被当成指令，IDA 用 `D` 转数据。AArch64 的 `adrp x0, page; add x0, x0, #off` 是取全局地址的标准模式，反编译器若拆成两个常量，手动合并成 `&g_target`。MIPS 的 `jalr` 延迟槽在跳转**之前**执行，反编译器有时把 `move a0, v0` 错排到调用之后。

## 攻击链与解题流程

### Step 1：样本指纹

```bash
file ./chall; checksec --file=./chall
rabin2 -I ./chall
readelf -SW ./chall | grep -E "\.text|\.rodata|\.data|\.bss"
strings -a -t x -n 5 ./chall | grep -iE "flag|correct|wrong" | head
```

产出架构、位数、链接方式、保护、可疑字符串地址、段布局。熵异常高或段名可疑（`.upx0`、`.aspack`）时先转脱壳流程。

### Step 2：定位入口与关键函数

1. 找 `main`（符号、`__libc_start_main` 回溯、`_start` 跟踪）。
2. 从提示字符串找 xref，得到输出 Correct/Wrong 的函数。
3. 反向找调用者，通常就是 `check_flag` 或 `verify`。
4. 确认输入路径：`read`/`scanf`/`fgets` 的缓冲区与长度限制，并记录调用图。

此步结束应能回答："输入从哪进来、经过哪几个函数、在哪一句被比较"。

### Step 3：重建控制流与数据结构

- 修复 switch 跳转表，消除 `JUMPOUT`。
- 为每个访问 `a1 + offset` 的函数建结构体并应用类型。
- 恢复全局数组的长度（`Edit > Data > Create array`），密文表整块导出。
- C++ 程序恢复 vtable 与 RTTI，确认实际调用的虚函数；异常边归位到对应 `try` 块。

验收标准：`F5` 结果没有看不懂的间接跳转，循环变量与数组长度都能对上。

### Step 4：还原算法并验证

三种验证手段按优先级：写等价 Python 实现并用样例对拍（无样例就构造短输入，在调试器读中间状态）；用 Unicorn 直接跑关键机器码；用 angr 符号执行跳过算法细节。适合位运算密集、手写易错场景的是 Unicorn：

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UcError
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX, UC_X86_REG_RSP

mu = Uc(UC_ARCH_X86, UC_MODE_64)
for base in (0x400000, 0x700000, 0x800000):        # 代码 / 栈 / 数据
    mu.mem_map(base, 0x10000)
mu.mem_write(0x400000, open("./chall", "rb").read(0x10000))
mu.mem_write(0x800000, b"test_input\x00")
mu.reg_write(UC_X86_REG_RDI, 0x800000)
mu.reg_write(UC_X86_REG_RSI, 10)
mu.reg_write(UC_X86_REG_RSP, 0x70f000)
try:
    mu.emu_start(0x401230, 0x401400)               # 函数起止地址
except UcError as e:
    print("emulation error:", e)
print("ret =", hex(mu.reg_read(UC_X86_REG_RAX)))
```

### Step 5：补丁与复现

- 只要程序输出正确时，改分支条件或常量即可；要交 flag 仍需写出逆算法，patch 只是验证手段。
- 记录每个 patch 的地址、原始字节、新字节、作用。
- 重算文件校验和（PE `CheckSum`、自定义 CRC），否则 loader 可能拒绝。
- 用未 patch 的原件再跑一遍 solver，确认结果不是 patch 副作用。

## 常见变体与绕过

- **静态链接**：`.symtab` 剥离后仍有大量 libc 函数体，用 FLIRT 或 Ghidra Function ID 批量认库函数，剩下的才是题目逻辑。
- **C++ 与 RTTI**：`type_info` 名字串形如 `N3FooE`，`c++filt` 可还原；vtable 首项常是 `offset_to_top` 与 `type_info`，真正的函数从 +0x10 开始。
- **Go/Rust**：Go 的函数表在 `pclntab`，用 GoReSym 恢复 `main.checkFlag` 一类符号；Rust 符号用 `rustfilt` 还原，`panic`/`unwrap` 分支是噪声。
- **分离调试信息**：给 `chall` + `chall.debug` 时用 `objcopy --add-gnu-debuglink` 或 GDB `symbol-file` 恢复符号。
- **多版本 patch diff**：`radiff2 -C` 或 Diaphora 做函数级对比，差异点就是校验逻辑。
- **反编译失败**：花指令、非对齐跳转会让 Hex-Rays 放弃，用 `C` 强制代码、`U` 取消定义、`P` 重建函数，仍失败退回汇编级。
- **WASM/.NET/Java**：换用 `wasm2wat`、dnSpy/ILSpy、jadx，不要硬套 native 反编译器。

## 工具与脚本模板

遍历 ctree 找乘法/异或，定位加密轮函数：

```python
import ida_hexrays

class FindOps(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.hits = []
    def visit_expr(self, e):
        if e.op in (ida_hexrays.cot_mul, ida_hexrays.cot_xor):
            self.hits.append((e.ea, e.opname))
        return 0

v = FindOps()
v.apply_to(ida_hexrays.decompile(0x401230).body, None)
for addr, op in v.hits[:40]:
    print(f"{addr:#x} {op}")
```

Ghidra 无头反编译全部函数：

```bash
GHIDRA_HOME=/opt/ghidra_11.3_PUBLIC
$GHIDRA_HOME/support/analyzeHeadless /tmp/ghidra_proj ctf \
  -import ./chall -scriptPath ./scripts -postScript DumpDecomp.java -deleteProject
```

```java
// scripts/DumpDecomp.java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;

public class DumpDecomp extends GhidraScript {
    @Override public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults r = ifc.decompileFunction(f, 60, monitor);
            if (r.decompileCompleted()) {
                println("// " + f.getName() + " @ " + f.getEntryPoint());
                println(r.getDecompiledFunction().getC());
            }
        }
    }
}
```

不依赖 IDA 的反汇编（capstone）：

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
data = open("./chall", "rb").read()
base, off = 0x400000, 0x1230
md = Cs(CS_ARCH_X86, CS_MODE_64)
for insn in md.disasm(data[off:off + 0x200], base + off):
    print(f"{insn.address:#08x}  {insn.bytes.hex():<16} {insn.mnemonic:<8} {insn.op_str}")
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| 伪代码全是 `JUMPOUT` | switch 表未识别 / 花指令 | 手工建表、`C` 强制代码、修边界 |
| 字符串地址对不上 | 文件偏移 vs VA vs PIE 基址混用 | `readelf -SW` 做段内换算 |
| 参数个数不对 | 调用约定判错（x86 `thiscall`） | `Y` 改为 `__thiscall`/`__usercall` |
| ARM 反汇编乱码 | Thumb/ARM 模式错 | `rabin2 -I` 看 bit 0，IDA 按 `T` |
| 结构体偏移差 4/8 字节 | 对齐与 `#pragma pack` | 按访问宽度反推，必要时 `pack(1)` |
| 全局数组内容不对 | 读到了 `.bss` | 查段属性，找初始化循环或动态 dump |
| patch 后起不来 | PE 校验和 / 文件签名 | 重算 `CheckSum` 或只 patch 内存 |
| Go 找不到 `main` | 函数表未解析 | 用 GoReSym/go_parser 恢复 `pclntab` |

验证顺序：反汇编对齐（`objdump` 与 IDA 一致）→ 函数边界正确 → 伪代码可读 → 算法对拍通过。任一步未过，不要进入下一步。

## 进阶方向

- 类型系统：IDA `Local Types` + `til`、Ghidra Data Type Manager，把结构体/枚举固化复用。
- 库识别：FLIRT、Ghidra Function ID、Lumina，解决静态链接噪声。
- 二进制 diff：Diaphora、BinDiff、`radiff2 -C`，用于 patch 分析题。
- 反编译器原理：Hex-Rays microcode、Ghidra P-Code，理解 `JUMPOUT` 与变量合并的成因。
- 与动态分析配合：静态定位候选函数，动态确认参数与返回值，见 `knowledge/reverse-dynamic-analysis.md`。

## 参考来源

- [CTF Wiki - IDA Pro](https://ctf-wiki.org/reverse/tools/static-analyze/ida/) — 访问于 2026-11-28
- [CTF Wiki - Ghidra](https://ctf-wiki.org/reverse/tools/static-analyze/ghidra/) — 访问于 2026-11-28
- [CTF Wiki - False Disassembly](https://ctf-wiki.org/reverse/platform/linux/false-disasm/) — 访问于 2026-11-28
- [IDAPython ida_bytes reference](https://python.docs.hex-rays.com/ida_bytes/index.html) — 访问于 2026-11-28
- [IDAPython ida_funcs reference](https://python.docs.hex-rays.com/ida_funcs/index.html) — 访问于 2026-11-28
- [Ghidra AnalyzeHeadless API](https://ghidra.re/ghidra_docs/api/ghidra/app/util/headless/AnalyzeHeadless.html) — 访问于 2026-11-28
- [Ghidra analyzeHeadless README](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md) — 访问于 2026-11-28
- [LIEF Documentation](https://lief.re/doc/latest/index.html) — 访问于 2026-11-28
- [Capstone disassembly framework](https://github.com/capstone-engine/capstone) — 访问于 2026-11-28
