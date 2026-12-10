---
title: "CTF Reverse - 古老 Unix 二进制：a.out、SVR4 与 Solaris/AIX 目标"
categories: ["reverse"]
topics:
  - "a.out 与 COFF 格式"
  - "SVR4 ELF 与动态链接差异"
  - "架构与 ABI 变体"
  - "反编译器识别与移植"
signals:
  - "file 显示 `a.out`、`Solaris`、`AIX`、`HP-UX` 或 `SVR4`"
  - "ELF 但 `readelf` 报奇怪的版本或 ABI"
  - "符号名带 `.symtab` 之外的私有段"
  - "题目给了古老架构（SPARC/PA-RISC/PowerPC 32）"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 古老 Unix 二进制：a.out、SVR4 与 Solaris/AIX 目标

> **适用版本**：binutils 2.40+、Ghidra 10.4/11.x、QEMU 8.x；目标覆盖 Solaris 2.5–11、AIX 4.3–7.2、HP-UX 9–11i、NetBSD 1.x（具体 loader 行为需实测）
> **最后更新**：2026-12-10
> **覆盖**：a.out/COFF/XCOFF/SOM 格式识别、SVR4 ELF 的 SUNW 私有扩展、SPARC/PA-RISC/PowerPC32 的 ABI 指纹、processor 与 compiler spec 选择、qemu 运行与函数级模拟、三步决策顺序
> **参考**：Ghidra 官方文档、Oracle Solaris 与 IBM AIX 文档、QEMU 手册、gABI 规范、NetBSD a.out(5)

**与既有文章的分工**：`reverse-static-analysis.md` 讲通用静态流程与反编译器的日常用法，`pwn-arch-platform.md` 讲跨架构利用的寄存器与调用约定；本文只处理"目标不是 Linux/Windows 主流 ELF"时，格式、字节序与工具链怎么拼。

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

**信号一：`file` 直接吐出 a.out 家族名**。输出常是 `NetBSD/i386 demand paged`、`386 compact demand paged`、`SPARC demand paged`，而不是笼统的 `a.out`。"demand paged" 对应 `ZMAGIC`，文本段按页对齐；"compact" 对应 `QMAGIC`，头部挤在文本段第一页。

**信号二：ELF 头的 OS/ABI 不是 Linux**。`readelf -h` 显示 `OS/ABI: UNIX - Solaris`（`EI_OSABI=6`）或 `UNIX - FreeBSD`（`9`），`Machine` 为 `SPARC`、`PA-RISC`、`PowerPC`。此时 `PT_INTERP` 多半指向 `/usr/lib/ld.so.1`，动态依赖是 `libc.so.1` 而不是 `libc.so.6`。

**信号三：段名或动态标签带 SUNW 前缀**。`readelf -SW` 出现 `SUNW_verdef`、`SUNW_ldynsym`、`SUNW_cap`，或 `readelf -d` 出现 `0x6xxxxxxx` 的未知 tag。这是 Solaris 链接器的正常产物，不是文件损坏。

**信号四：`readelf -h` 的版本或 flags 反常**。`Flags` 非零（如 SPARC 的 `EF_SPARC_32PLUS`）、`Version` 仍是 1、`readelf -V` 解析版本段时报错，都是旧 SVR4 链接器与现代 binutils 的解析差异。

**信号五：古老架构指纹**。`e_machine` 为 2（SPARC）、15（PA-RISC）、20（PowerPC）、43（SPARCV9）、50（IA64）；或 `file` 报 `AIX`/`HP-UX SOM`。CTF 里出现这些，要么是老题复刻，要么是故意用冷门 ABI 增加阅读成本。

Triage 决策（按序命中即停）：

1. 命中 `a.out`/`COFF`/`XCOFF`/`SOM` → 先做格式解析，见知识点 1。
2. `OS/ABI` 非 Linux 且架构是 SPARC/PPC → 先看 SUNW 私有扩展，见知识点 2。
3. 有 ELF 但反汇编错位、分支后紧跟 `nop` → 先确认延迟槽与寄存器窗口，见知识点 3。
4. `.comment`/`.ident` 有 Sun/IBM/HP 编译器串 → 按厂商选 processor 与 compiler spec，见知识点 4。
5. 静态看懂了却跑不起来 → 先搭执行环境或改函数级模拟，见知识点 5。

## 核心知识点

### 1. a.out、COFF 与 XCOFF：`struct exec` 决定一切

32 位 a.out 的文件头就是 `struct exec`，8 个 32 位字共 32 字节：`a_magic`、`a_text`、`a_data`、`a_bss`、`a_syms`、`a_entry`、`a_trsize`、`a_drsize`。魔数是八进制常量，换算成十六进制：`OMAGIC=0407→0x107`、`NMAGIC=0410→0x108`、`ZMAGIC=0413→0x10b`、`QMAGIC=0314→0xcc`。

对齐规则是全部混淆的来源：`OMAGIC` 的文本段紧跟在 32 字节头后（文件偏移 0x20），text 与 data 在文件里连续；`NMAGIC` 的文件布局相同，但内存中文本只读、与数据分页对齐；`ZMAGIC` 把 exec 头单独放在首页，文本段从页边界开始（常见 0x1000，页大小随平台，需实测），数据段再按页对齐；`QMAGIC` 是 compact 变体，头与文本共享首页。`a_text` 只算真实长度、不含填充，`a_bss` 只占内存不占文件，装载时补零。

NetBSD/FreeBSD 的变体把机器号塞进魔数高 16 位（`a_midmag` 的 `MID_*`），`file` 的字符串就是按这张表翻译的。SVR3 的 COFF 则是 20 字节文件头（`f_magic`、`f_nscns`、`f_symptr`、`f_opthdr`…）加节表；AIX 的 XCOFF 在其上再加 `.text`/`.data`/`.bss`/`.loader` 与 csect。

没有 loader 时进 Ghidra：用 `Binary` 导入整文件，手工建三块——`.text` 从 `N_TXTOFF` 给的偏移开始（`OMAGIC` 为 `0x20`，`ZMAGIC` 为页边界），`.data` 接在文本段末尾并按页对齐，`.bss` 只建块不填内容，块的基址填各自段的虚拟地址、入口填 `a_entry`。

```python
import struct, sys
d = open(sys.argv[1], "rb").read()
for e in ("<", ">"):
    m, text, data, bss, syms, entry = struct.unpack(e + "6I", d[:24])
    if m & 0xffff in (0x107, 0x108, 0x10b, 0xcc):
        print(e, hex(m & 0xffff), text, data, bss, hex(entry))
```

失败分支：文件前 4 字节既不是上述魔数也不是 `01 df`，说明不是 a.out 家族，回到 `file` 与 `readelf -h` 重新认定，别硬套 `struct exec`。

### 2. SVR4 ELF：`DT_RPATH` 与 SUNW 私有扩展

Solaris 是 SVR4 的正统继承者，ELF 主体与 gABI 一致，差异都在扩展标签上。最容易被忽略的是 `DT_RPATH`（15）与 `DT_RUNPATH`（29）的语义差：`RPATH` 会被依赖库继承，`RUNPATH` 只对直接依赖生效；Solaris 长期只用 `RPATH`，较新的链接器才跟进 `RUNPATH`（具体版本需实测）。

私有动态标签集中在 `0x60000000` 起的 OS 区间：`DT_SUNW_AUXILIARY`（辅助依赖）、`DT_SUNW_FILTER`（过滤器）、`DT_SUNW_CAP`（硬件能力）、`DT_SUNW_SYMTAB`（独立符号表）。段类型则集中在 `0x6ffffff1–0x6fffffff`：`SHT_SUNW_LDYNSYM`、`SHT_SUNW_ANNOTATE`、`SHT_SUNW_DEBUG`、`SHT_SUNW_MOVE`、`SHT_SUNW_COMDAT`、`SHT_SUNW_SYMINFO`，以及和版本机制绑定的 `SHT_SUNW_verdef`/`verneed`/`versym`。

IDA 的默认 Linux ELF loader 之所以"能凑合跑"：`PT_LOAD`、`PT_DYNAMIC`、`PT_DYNSYM` 与重定位编号（`R_SPARC_*`、`R_386_*`）都是 gABI 标准，`ld.so.1` 本来也不参与静态分析。会掉的东西只有三类：SUNW 段被当成未知段忽略、导入函数因 `libc.so.1` 缺签名而显示为 `sub_xxx`、版本符号不参与解析。

```bash
readelf -d chall | grep -E 'RPATH|RUNPATH|SUNW|FLAGS'
readelf -SW chall | grep -E 'SUNW|\.dynamic|\.dynsym|\.rela'
readelf -x .dynamic chall | head -20
```

失败分支：若 `readelf -r` 看不到 `.rela.plt`，先查是否有 `.SUNW_reloc` 把重定位汇总了；这不是文件被截断，而是 Solaris 链接器的合并策略。

### 3. 三种 ABI 的序言与返回指纹

**SPARC**：寄存器窗口是核心。`save %sp,-0x60,%sp` 开新窗口，参数在 `%o0–%o5`，第 7 个起走栈；返回用 `ret`/`retl`，实际是 `jmpl %i7+8,%g0` 与 `jmpl %o7+8,%g0`；`restore` 关窗口。看到成对的 `save`/`restore` 加 `%o7`，直接断定 SPARC。

**PA-RISC**：`b,l func,%rp` 是带链接的分支，且有一条延迟槽；返回是 `bv %r0(%rp)`（或 `bv,n` 空化版）；典型栈帧是 `stw %rp,-20(%sp)` 配 `ldo 64(%sp),%sp`；参数从 `%r26` 起算。看到 `ldo` 与 `bv %r0(%rp)`，断定 HP-UX/PA-RISC。

**PowerPC 32**：序言 `stwu r1,-N(r1)`、`mflr r0`、`stw r0,N+4(r1)`；参数 `r3–r10`，返回值 `r3`；间接调用是 `mtctr r12` 后接 `bctrl`，返回是 `blr`。看到 `stwu`+`mflr`+`blr` 三件套，断定 PPC32；若还出现以 `r2` 为基址的访存，则是 AIX XCOFF 的 TOC 模型。

还有一层位宽判断：SPARC V8 拼 32 位常量是 `sethi` 加 `or` 两步，V9 的 64 位常量要 `sethi`+`sllx`+`or` 三步，反汇编里出现 `sllx`/`addx` 就说明是 64 位 SPARC，寄存器窗口宽度与栈槽都要按 8 字节算。

```text
SPARC  : save %sp,-0x60,%sp / mov %i0,%o0 / call foo / nop / ret / restore
PA-RISC: stw %rp,-20(%sp) / ldo 0x40(%sp),%sp / b,l foo,%rp / nop / bv %r0(%rp)
PPC32  : stwu r1,-0x40(r1) / mflr r0 / stw r0,0x44(r1) / mtctr r12 / bctrl / blr
```

失败分支：若序言既没有 `save` 也没有 `stwu`，而是 `addiu $sp,$sp,-N`，那是 MIPS；不要拿寄存器窗口或 TOC 的假设去套。

### 4. 用元数据选 processor 与 compiler spec

`readelf -h` 先看四件事：`Class`（32/64）、`Data`（大小端）、`OS/ABI`、`Machine`。`e_flags` 是第二层证据：SPARC 的 `EF_SPARC_32PLUS`/`EF_SPARC_SUN_US1`、PPC 的 `EF_PPC_EMB`、MIPS 的 `EF_MIPS_ABI2` 都能缩小范围。`readelf -n` 只在 Linux 目标上有 `NT_GNU_ABI_TAG`，Solaris 目标基本为空，这本身就是一条判据。

编译器身份看字符串：`.comment` 里的 `GCC: (GNU) 2.95.3` 是 gcc 系；`Sun Workshop Compilers C 5.0`、`Sun C 5.9` 是 Sun Studio；`.ident` 段里的 `@(#)...` 是 Solaris 的 SCCS 风格标识。`ld` 版本可从 `.comment` 或 `strings` 里的 `ld: Software Generation Utilities` 拿到。

Ghidra 侧的选择：SPARC 用 32 位大端的 V8 语言或 64 位 V9 语言；PowerPC 用 `PowerPC:BE:32:default`（AIX 老版本无 `VLE`）；PA-RISC 视版本而定，部分发行版需要额外扩展，没有模块时就退回 `objdump -d -m hppa` 手工读。compiler spec 先选 `gcc`，若参数明显走栈而寄存器只用了前几个，再试 `default`。

```bash
readelf -h chall | grep -E 'Class|Data|OS/ABI|Machine|Flags'
readelf -p .comment chall 2>/dev/null; readelf -p .ident chall 2>/dev/null
strings -a chall | grep -aE '@\(#\)|Sun C|WorkShop|GCC:|ld: Software'
```

失败分支：strip 过的目标 `.comment` 常为空，改看 `.dynstr` 里的 `libc.so.1`、`libdl.so.1` 与 `_start` 的启动序列——Solaris 的启动代码里会出现 `_exithandle`，Linux 没有。

### 5. 执行：qemu-user 与 qemu-system 的边界

`qemu-user` 只实现 Linux 系统调用。即使指令集对得上，Solaris/HP-UX/AIX 的原生二进制也会在第一条 `trap` 上以 `ENOSYS` 停住，这不是文件坏了。能跑原生二进制的只有 `qemu-system-*` 加对应 OS，成本极高，所以老题的策略是"静态为主、模拟为辅"。

可行的四条路：一，纯静态反编译；二，用同架构 Linux 交叉工具链重写核心函数再跑；三，用 Unicorn 只映射 `.text`/`.rodata` 并从函数入口模拟；四，`qemu-<arch> -g` 配跨 gdb 单步。前两条最省事。

"只跑函数、跳过 main"的最小做法：gdb 连上后在入口 `starti`，手工把 `$pc` 指到目标函数，按 ABI 摆好参数寄存器与 `$sp`，再 `continue`；Unicorn 版本则是 `mem_map` 三段后 `emu_start(func_addr, ret_addr)`，把返回地址设成一个 `bkpt` 桩。

`-L` 只解决解释器与共享库的查找路径，不改变 syscall 层：Linux 交叉工具链编出的动态 ELF 配上 sysroot 就能跑，Solaris 二进制即使 `-L` 指到真的 `/usr/lib` 也仍会卡在 `ENOSYS`。

```bash
qemu-sparc -L /opt/sparc-sysroot ./chall
qemu-sparc -g 1234 ./chall & sparc-linux-gnu-gdb ./chall -ex 'target remote :1234'
qemu-ppc -strace ./chall AAAA 2>strace.log
qemu-system-sparc -M SS-5 -kernel vmlinux -append 'console=ttyS0'
```

失败分支：报 `Invalid ELF image for this architecture` 时，先分清 `sparc` 与 `sparc32plus`；`qemu-sparc` 不认 V8+ 的 32 位扩展指令，换 `qemu-sparc32plus`。

### 6. CTF 载体：常量表加一次变换

老题的 flag 很少用完整算法，常见形态是"架构相关的常量表 + 一次可逆变换"：`.rodata` 里一串按目标字节序存放的 32 位常量，代码里逐元素取出、与索引或前一项做异或/加减，最后和输入比较。SPARC/PPC/PA-RISC 都是大端，常量在文件里就是高位在前，用 `xxd` 直接读常常和反汇编里的立即数对不上——这是最常见的翻车点。

决策顺序固定为三步：先定架构（决定字节序、指令长度、延迟槽），再定格式（决定段偏移、加载基址、入口地址的含义），最后才看算法。顺序颠倒会出现"算法看懂了但常量读错"的假成功。

最小验证只要三条命令：`file` 给格式与架构的初判，`readelf -h` 确认 `Class`/`Data`/`Machine`，反汇编入口前 20 条确认序言与调用风格。三条对上再投入时间。

```bash
file chall
readelf -h chall | sed -n '1,20p'
objdump -d chall | sed -n '/<_start>:/,+20p'
```

失败分支：入口 20 条里全是 `nop`/`unimp`/非法指令，说明基址或字节序选错；a.out 的 `a_entry` 是虚拟地址，文件偏移要按段重新算，别直接当偏移用。

## 攻击链与解题流程

### Step 1：定架构与 ABI

**目的**：在花时间读代码前，先把字节序、位宽、延迟槽、调用约定四件事锁死。

**命令**：

    file chall; readelf -h chall | grep -E 'Class|Data|OS/ABI|Machine|Flags'
    strings -a chall | grep -aE '@\(#\)|GCC:|Sun C' | head
**失败分支**：`file` 报 `data` 且 `readelf` 直接失败，说明不是 ELF；回到知识点 1 按魔数判 a.out/COFF/XCOFF/SOM。

### Step 2：定格式与装载布局

**目的**：拿到每个段的文件偏移、虚拟地址、大小，供反汇编器建块。

**命令**：

    readelf -lW chall | grep -E 'LOAD|INTERP|DYNAMIC'
    python3 aout_split.py chall          # a.out 目标用脚本切段
**失败分支**：`readelf -l` 的 `LOAD` 段虚拟地址不连续或有巨大空洞，说明是 `ZMAGIC` 页对齐填充，按页补齐即可，不要当成损坏。

### Step 3：定编译器与反编译器配置

**目的**：让 Ghidra 的 processor 与 compiler spec 一次选对，避免"反编译全是错位"。

**命令**：

    readelf -p .comment chall; readelf -p .ident chall
    analyzeHeadless /proj oldunix -import chall -processor 'PowerPC:BE:32:default'
**失败分支**：Ghidra 导入后函数边界混乱，先确认基址是否等于 `PT_LOAD` 的 `p_vaddr`；a.out 目标则确认手工块是否覆盖了 `a_entry`。

### Step 4：定位常量表与校验函数

**目的**：把"输入 → 变换 → 比较"的三段结构找出来。

**命令**：

    objdump -s -j .rodata chall | head -40
    objdump -d chall | grep -nE 'cmp|beq|bne|call' | head -40
**失败分支**：`.rodata` 里没有明显常量时，改查 `.data` 与栈上初始化的表；老编译器常把常量表放在可写段就地初始化。

### Step 5：复算并验证

**目的**：把变换写成脚本，用候选输入跑通，产出 flag。

**命令**：

    python3 solve.py --arch ppc --table rodata.bin
**失败分支**：结果乱码时按顺序查字节序、常量宽度（4 还是 8）、以及变换是否带索引依赖；先固定索引为 0 验证第一字节。

## 常见变体与绕过

- **NetBSD a.out 的 `a_midmag`**：机器号在魔数高 16 位，`file` 的字符串只是翻译结果；直接读 `a_midmag >> 16` 对照 `MID_*` 表更可靠。
- **SVR3 i386 COFF**：只有 20 字节文件头加节表，没有 ELF 的段概念；用 `objdump -x` 看节表，别指望 `readelf`。
- **AIX XCOFF 与 TOC**：全局变量通过 `r2` 指向的 TOC 间接访问，函数指针指向 descriptor 而非代码入口；反编译前必须把 `r2` 基址设对，否则所有全局引用都是野地址。
- **HP-UX SOM**：HP-UX 10 之前不是 ELF，`file` 报 `HP-UX SOM`，空间名是 `$TEXT$`/`$PRIVATE$`；工具链只能用 HP 的 `chatr`/`dump`，或干脆人工读。
- **IRIX ELF 的 n32/n64**：MIPS 指令集但 ABI 与 Linux 不同，`.mdebug` 段是 stabs 风格调试信息，可当符号表用。
- **Solaris 静态二进制**：没有 `PT_INTERP`，`_start` 里直接 `exit` 兜底；这种目标反而最适合 Unicorn 整段模拟。

## 工具与脚本模板

**模板一：a.out 切段，产出 Ghidra 手工建块清单。**

    # aout_split.py：按 struct exec 切段，供 Ghidra 手工建块
    import struct, sys
    d = open(sys.argv[1], "rb").read()
    m = struct.unpack("<I", d[:4])[0] & 0xffff
    page = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x1000
    t = page if m == 0x10b else 0x20
    tx, dt, bs = struct.unpack("<3I", d[4:16])
    open("text.bin", "wb").write(d[t:t + tx])
    open("data.bin", "wb").write(d[t + tx:t + tx + dt])
    print("text off=%#x size=%#x" % (t, tx))
    print("data off=%#x size=%#x" % (t + tx, dt))
    print("bss  size=%#x" % bs)

脚本只依赖 `struct`。可选参数 `sys.argv[2]` 覆盖页大小（旧 SPARC 平台可能是 `0x2000`，需实测）；`m` 取魔数低 16 位判 `ZMAGIC`；`tx`/`dt`/`bs` 分别来自 `a_text`/`a_data`/`a_bss`。虚拟地址不在这里猜，按 `a_entry` 与 `N_DATADDR` 反推后再填进 Ghidra 的块设置。

**模板二：跨架构 gdb 直接跳函数。**

    sparc-linux-gnu-gdb ./chall \
      -ex 'target remote :1234' \
      -ex 'set $pc = 0x10a1c' \
      -ex 'set $o0 = 0x41414141' \
      -ex 'set $sp = 0x7fffe000' \
      -ex 'continue'

`$pc` 换成目标函数地址，`$o0` 按 ABI 换成 `%o0`/`%r26`/`r3`，`$sp` 指向一块可写内存。返回地址需要提前写在栈帧里，否则函数返回时会跳飞。

**模板三：按架构字节序 dump 常量表。**

    python3 -c "import struct; d=open('rodata.bin','rb').read(); \
    print([hex(x) for x in struct.unpack('>%dI' % (len(d)//4), d[:len(d)//4*4])])"

`>%dI` 是大端 32 位；PPC/SPARC/PA-RISC 都用它，MIPS 小端改成 `<`，64 位常量把 `I` 换成 `Q`。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `a_entry` 当文件偏移 | 反汇编从文件中段开始，指令全是垃圾 | `a_entry` 是虚拟地址，文本段文件偏移按 `N_TXTOFF` 另算 |
| `ZMAGIC` 未按页对齐 | 数据段字符串整体错位一页 | `ZMAGIC` 的头独占首页，文本与数据都从页边界开始；只有 `OMAGIC` 紧贴 32 字节头 |
| 用 qemu-user 跑 Solaris 二进制 | 第一条 `trap` 就 `ENOSYS` | qemu-user 只实现 Linux 系统调用，原生目标需 qemu-system 加真 OS |
| 把 SPARC 的 `%o7` 当帧指针 | 返回地址链断裂，调用图错乱 | `%o7` 是 `call` 写入的返回地址，帧链在 `%i6` |
| PPC 忽略 `r2`（TOC） | AIX 目标所有全局变量都是野地址 | XCOFF 用 `r2` 指向 TOC，反编译前必须设对基址 |
| 把 `DT_SUNW_*` 未知 tag 当损坏 | 误判文件被截断，放弃分析 | `0x60000000–0x6fffffff` 是 OS 私有区间，按 Solaris 文档解释 |

## 进阶方向

- **自写 Ghidra loader**：实现 `Loader` 接口解析 a.out/XCOFF，比每次手工建块可复用，也能顺手补上 SUNW 段的语义。
- **Unicorn 多 ABI 函数模拟器**：把 SPARC/PA-RISC/PPC 统一成"入口地址加参数数组"，用同一套 harness 批量跑校验函数。
- **Solaris `ld.so.1` 历史研究**：从 `RPATH` 到 `RUNPATH` 的语义变迁，能解释现代 Linux 上 `-Wl,-rpath` 的行为差异。
- **PA-RISC 的 nullify 位**：`b,l,n` 与延迟槽空化组合是 HP-UX 反混淆的经典难点，值得单独建模式库。
- **XCOFF 的 `.loader` 段与重定位**：`R_POS`/`R_TOC`/`R_RL` 对应 ELF 的 `RELA`，理解后可以把 AIX 目标迁到通用反编译流程。

## 参考来源

1. Ghidra 官方站点 — https://ghidra-sre.org/（访问于 2026-12-10）
2. Oracle Solaris 文档 — https://docs.oracle.com/en/operating-systems/solaris/（访问于 2026-12-10）
3. IBM AIX 文档 — https://www.ibm.com/docs/en/aix（访问于 2026-12-10）
4. QEMU 文档 — https://www.qemu.org/docs/master/（访问于 2026-12-10）
5. System V Application Binary Interface (gABI) — https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html（访问于 2026-12-10）
6. NetBSD a.out(5) 手册 — https://man.netbsd.org/a.out.5（访问于 2026-12-10）
