---
title: "CTF Reverse - PowerPC 与 SPARC：大端 RISC 的读法"
categories: ["reverse"]
topics: ["PowerPC 指令集", "SPARC 寄存器窗口", "大端数据", "调用约定"]
signals: ["文件头前 6 字节为 7F 45 4C 46 01 02，紧随的 e_machine 为 20/21（PowerPC/PPC64）或 2/18/43（SPARC 系）", "Mach-O fat 头以 CA FE BA BE 开头，且其后不是 Java class 的 minor/major 版本对", "反汇编出现 mflr r0、stw r0,4(r1)、stwu r1,-N(r1) 或 bl 后跟 mtctr/bctrl", "反汇编出现 save %sp,-96,%sp、retl、restore 三件套", "同一 4 字节常量在十六进制视图里显示成 01 00 00 00，按小端读才得到 1"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PowerPC 与 SPARC：大端 RISC 的读法

> **适用版本**：PowerPC 32/64 位 SysV ABI（含 ELFv1/ELFv2）、SPARC V8/V9；binutils 2.40+、Ghidra 11.x、rizin 0.6+、QEMU 8.x
> **最后更新**：2026-12-10
> **覆盖**：大端 PPC/SPARC 二进制的识别、指令与调用约定读法、字节序陷阱，以及从校验逻辑反推 flag 的完整流程
> **参考**：PowerPC 32-bit SysV ABI Supplement、SPARC V8 架构手册、GNU binutils 的 ppc/sparc 后端、Ghidra 处理器定义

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

**信号一：ELF 头三行定架构**。`readelf -h` 同时给出 `Class: ELF32`、`Data: 2's complement, big endian`、`Machine: PowerPC`（或 `SPARC`），而 `e_machine` 的数值是 20=PPC、21=PPC64、2=SPARC、18=SPARC32PLUS、43=SPARCV9；`file` 会直接写成 `ELF 32-bit MSB executable, PowerPC or cisco 4500` 这类一眼可读的描述。三项互相印证时不必再猜架构，直接按大端 RISC 建工程；反过来的情况是 `Data` 显示 little endian 却带着 PPC 机器码，那多半是 ppc64le 或人为改过 ELF 头。

**信号二：指令序列的强指纹**。PPC 的函数序言是 `mflr r0` → `stwu r1,-N(r1)` → `stw r0,4(r1)`，返回是 `lwz r0,4(r1)` → `mtlr r0` → `blr`；SPARC 的序言是 `save %sp,-96,%sp`，返回是 `retl` 或 `ret` + `restore`。这些助记符在 x86/ARM 里不存在，在 MIPS 里也没有 `mflr`/`save %sp` 这种写法，属于一眼定性；字节层面还可以直接搜 `7C 08 02 A6`（`mflr r0`）与 `9D E3 BF A0`（`save %sp,-96,%sp`）。

**信号三：大端让常量"看起来不对"**。比较 1 的代码，`.rodata` 里却是 `00 00 00 01`；或者十六进制视图里 4 字节常量显示成 `01 00 00 00`，按小端读成 1 恰好"看着像"，按大端读其实是 `0x01000000`。凡见到"偏移表全是 `00 00 00 xx` 且数值大得离谱""CRC 表常数像被字节反转"的段，先怀疑字节序，而不是先怀疑加密或混淆。

**信号四：工具默认模板的错位**。IDA 把文件当 x86 打开会满屏 `add [eax], al`，Ghidra 自动识别失败会落在 `x86:LE:32:default`；特征是反汇编"几乎全是合法指令"、交叉引用为零、函数边界碎成一片、`.text` 里到处是 `add`/`or` 这种一字节操作码。此时不要急着判定加壳，回头核对 Language/处理器与端序，通常一改就全对。

## 核心知识点

### 1. PPC 基础：32 个 GPR、LR/CTR 与条件寄存器

- 32 个 32 位通用寄存器 `r0–r31`、32 个 64 位 FPR；架构级的控制寄存器只有 LR（链接）、CTR（计数）、XER（溢出/进位），没有 x86 那种集中标志位。
- 固定角色：`r1` 是栈指针，`r2` 是 TOC/小数据区基址，`r13` 是线程指针（TLS），`r31` 常作帧指针；`r0` 出现在指令的 RA 字段时表示常数 0，不能当普通寄存器存值。
- 易失（caller-saved）：`r0`、`r3–r12`、LR、CTR、`cr0/cr1/cr5–cr7`；非易失：`r14–r31`、`cr2–cr4`。判据是序言里 `stw rN,...` 的 N 必然 ≥14。
- 返回地址不由硬件压栈：`bl` 把 PC+4 写进 LR，函数必须自己 `mflr r0` 再 `stw r0,4(r1)`；于是"有没有 mflr"就是"是不是非叶子函数"的强判据。
- `blr`（字 `4E800020`）跳 LR 返回；`bctrl` 跳 CTR 并把 PC+4 写 LR，是间接调用；`bcctr` 只跳 CTR 不写 LR，用于 switch 尾跳与跳表。
- `mtctr`/`mfctr` 搬计数寄存器，循环常编译成 `bdnz`（CTR 减一非零则跳，解码为 `bc 16,0,target`），看到它说明循环边界在 CTR 而不是条件寄存器。
- `stwu r1,-N(r1)`（字 `9421FFxx`）一条指令完成"旧 SP 存到新帧首"和"SP 下移"，新帧首 4 字节即 back chain，gdb 的 `bt` 靠它串栈。
- 保存 LR 的槽位固定在 `SP+4`，栈参数区从 `SP+8` 起，所以 `stwu` 的 N 至少是 8，常见 16/32/48/64。
- 条件寄存器 8 个域 `cr0–cr7`，每域 4 位 LT/GT/EQ/SO（位序 0=LT、1=GT、2=EQ、3=SO）；`cmpwi r3,0` 写 cr0，`cmpw cr7,r3,r4` 写 cr7。
- 条件分支 `beq/bne/blt/bgt/ble/bge` 默认读 cr0，带域名则读指定域（`bne cr7,label`）；`cmpwi` 有符号、`cmplwi` 无符号，同一个负数在两条路径上结论相反。
- `andi.`/`add.`/`mr.` 末尾的点表示 Rc=1，即"顺手刷新 cr0"；反汇编里成片的点指令是编译器在做零值/符号测试，不是独立比较。
- 分支位移：`b/bl` 的 LI 是 24 位、左移 2、符号扩展，范围 ±32MB；`bc` 的 BD 是 14 位、左移 2，只有 ±32KB。跨段跳转必然走 `mtctr`+`bctrl`。
- `bcl 20,31,$+4` 是"把当前 PC 取进 LR"的惯用法（BO=20 恒真、BI 被忽略），PIC 代码靠它建立基址，别当普通调用。
- `+/-` 后缀（`beq+`、`bne-`）只设预测位与 annul 位，不改跳转条件；老核上 annul 会取消下一条指令，静态按正常顺序读即可。
- 伪指令：`nop`=`ori r0,r0,0`（`60000000`）、`li r3,0`=`addi r3,0,0`（`38600000`）、`mr r3,r4`=`or r3,r4,r4`；关掉伪指令会看到更原始的形态。
- 指令定长 4 字节，主 opcode 在 bit 0–5；D 型是 `opcode|RT|RA|simm16`，X 型用 bit 21–30 作扩展 opcode，所以同一个 opcode 31 能派生几十条不同指令。
- 字节序自检：`mflr r0` 的字是 `7C0802A6`，文件里应是 `7C 08 02 A6`；若读到 `A6 02 08 7C`，说明按小端解了（或样本真是 LE 变体）。

### 2. PPC 调用约定：r3–r10、back chain、TOC 与 __eabi

- 参数：`r3–r10` 依次传前 8 个整型/指针参数；第 9 个起放在调用者栈帧的参数区，从 `SP+8` 开始，每槽 4 字节、按 8 字节补齐。
- 返回：整型/指针在 `r3`，64 位值在 `r3:r4`，浮点在 `f1`；不超过 8 字节的小结构体也压进 `r3/r4` 返回。
- 隐藏返回指针：大于 8 字节的结构体由调用者在 `r3` 传缓冲区地址，被调函数把同一地址回填 `r3`；反编译里"凭空多出来的第一个参数"就是它。
- `r11` 是环境指针（静态链），嵌套函数与 trampoline 用它；普通函数里 `r11` 被改，多半是 PLT 桩或编译器生成的跳板。
- `r12` 在 PLT 与间接调用桩里承载被调函数地址，`mtctr r12` + `bctrl` 是最典型的间接调用序列。
- 栈必须 16 字节对齐（老 ABI 只要求 8 字节，按序言的实际 N 核对），因此 `stwu r1,-N(r1)` 的 N 总是 16 的倍数。
- 帧布局固定：`0(r1)` 是 back chain、`4(r1)` 是保存的 LR、`8(r1)` 起是栈参数区，再往上是局部变量与保存的 `r14–r31`（常见从 `28(r1)` 起向下排 `r31/r30/...`）。
- 叶子函数可以不碰 LR，所以"没有 `mflr` 却有 `stw r0,4(r1)`"通常是编译器做了尾调用或内联展开，不是手写汇编的怪癖。
- `__eabi`：GCC 在 `main` 序言里插一条 `bl __eabi`，作用是初始化 `r2` 指向小数据区（`_SDA_BASE_`）；部分老工具链还会动 `r13`，现代 Linux 上 `r13` 已归 TLS。它是运行时桩，不是业务校验，读题直接跳过。
- 全局变量两种寻址：PIC 用 `lwz r9,off(r2)`（`r2` 是 `.got2` 基址）；非 PIC 用 `lis r3,0x1234; ori r3,r3,0x5678` 拼绝对地址。
- `@ha/@l` 必须配套：`lis r3,sym@ha; addi r3,r3,sym@l`，其中 `@ha` 已含 +0x8000 修正；只写 `@h` 会在 `@l ≥ 0x8000` 时整体偏低 64KB。
- `r2` 相对寻址的范围是 ±32KB（`lwz r3,-32768(r2)` 到 `32767(r2)`），超出就必须换成 `lis/ori` 或经 GOT 间接。
- PPC64 大端用 ELFv1：函数指针指向 `.opd` 里 24 字节描述符（入口/TOC/环境），标准间接调用是 `ld r12,0(r3); ld r2,8(r3); mtctr r12; bctrl`；直接跟着指针取指会跳进描述符数据。
- ELFv2（ppc64le）取消了描述符，`r12` 直接就是入口地址；判据是 `.opd` 段是否存在与 `e_flags` 的 ABI 位，两种读法不能混。
- 变参函数与 `setjmp`：调用者要把参数区留足，`va_list` 由运行时保存寄存器现场；看到 `stmw` 一口气存一大片寄存器，基本就是变参或现场保存。
- `stmw r28,off(r1)` 与 `lmw` 成对出现是旧编译器、`alloca` 或变参现场的痕迹；新编译器更倾向逐条 `stw`，两者都提示"函数很大、寄存器压力高"。
- 结构体按值传参：不超过 8 字节时塞进 `r3–r10` 的连续槽（占满一个 4 字节槽），超过 8 字节改传指针；这条与 x86-64 SysV 的"按 8 字节分类"完全不同，照搬会把参数个数数错。

### 3. SPARC 寄存器窗口与延迟槽

- 四组寄存器各 8 个：全局 `%g0–%g7`、输出 `%o0–%o7`、局部 `%l0–%l7`、输入 `%i0–%i7`；`%g0` 恒为 0，写它会被静默丢弃。
- 别名：`%sp = %o6`、`%fp = %i6`；`%o7` 存 `call` 写入的返回地址，进入被调函数后同一物理寄存器叫 `%i7`。
- `call` 不压栈，而是把调用者的 `%o0–%o7` 直接变成被调者的 `%i0–%i7`，窗口由 CWP 选择，`save` 把 CWP 减一、`restore` 加一。
- `save %sp,-96,%sp`（字 `9DE3BFA0`）分配 96 字节帧：64 字节窗口溢出区 + 24 字节传出参数区 + 8 字节填充，是最常见的序言。
- 编码上 `save` 与 `restore` 的 op3 都是 `111100`，区别只在 rd：rd≠0 是 `save`，rd=0 是 `restore`（常写成 `restore %g0,%g0,%g0`，字 `81E80000`）。
- 返回：叶子函数用 `retl`（`jmpl %o7+8,%g0`，字 `81C3E008`），非叶子用 `ret`（`81C7E008`）再 `restore`；`+8` 是因为 `call` 的延迟槽已经执行过。
- 延迟槽：`call`、`jmpl`、所有条件分支后的下一条必定执行；`nop` 占位很常见，但编译器更爱把 `mov`/`or` 塞进延迟槽，反编译会显示成"调用之后才赋值"。
- annul 位：`ba,a` 这类带 `,a` 的分支在"不跳转"时连同延迟槽一起取消；同一段代码按"总执行"读，会把一条指令算进两条路径。
- 常量构造：`sethi %hi(imm22),%rd` 装高 22 位（左移 10），`or %rd,%lo(imm10),%rd` 补低 10 位；`set 0x12345678,%o0` 就是这两条的伪指令展开；`%g1` 兼作暂存与 syscall 号，`%g7` 在 Linux 上作线程指针。

```text
物理窗口（CWP 指向当前窗口，共 8 个，循环复用）
  %g0-%g7   全局，所有窗口共享；%g0 恒 0
  %o0-%o7   传出：%o6=SP，%o7=call 写入的返回地址
  %l0-%l7   本窗口私有，调用不传递
  %i0-%i7   传入：%i6=FP，%i7=返回地址，即调用者的 %o0-%o7
```

### 4. 大端数据：常量、结构体、CRC 表与网络序

- 大端下多字节量高位在低地址：`0x01000000` 是 `01 00 00 00`，`0x00000001` 是 `00 00 00 01`；"看着像 1"的常量按大端读其实是 `0x01000000`。
- 字符串字节本身不受影响，但长度前缀、偏移表、指针数组全部受影响；`.rodata` 里成片的 `00 00 00 xx` 多半是 32 位偏移表而不是文本。
- 对齐：PPC32 SysV 与 SPARC V8 都把 `double`/`long long` 按 8 字节对齐，指针与 `int` 按 4；按 i386 那种 4 字节对齐 `double` 的布局套用，整体偏移会错。
- 位域从高位开始分配：`struct {unsigned a:4; unsigned b:4;}` 的字节 `0x12` 在大端解析为 `a=1,b=2`，小端则是 `a=2,b=1`。
- 网络序：大端机上 `htonl/ntohl` 常是空宏，二进制里看不到 `bswap`；"没看见字节交换指令"不能推断"没有网络序处理"。
- PPC 的 `lwbrx/stwbrx/lhbrx` 是显式字节反转访存，出现即说明在做端序转换（典型于读小端文件格式）；SPARC V8 没有这类指令，用 `sll/srl` 三连拼。
- CRC 表：256 项按大端存放，用 `unpack("<I")` 提取会把多项式读成字节反转值（`0x04C11DB7` ↔ `0xB71DC104`），之后查表结果全错。
- 统一口径：所有多字节读取显式写 `int.from_bytes(x,"big")` 或 `struct.unpack(">I")`；出现"差一个字节序"的异常，先回头查这一步。
- 浮点常量：大端 IEEE754 双精度在文件里按 `>d` 排布（如 `40 09 21 FB 54 44 2D 18` 即 π），用 `<d` 读会得到无意义值；单精度同理用 `>f`。

```python
import struct
raw = bytes.fromhex("01000000")
print(hex(struct.unpack(">I", raw)[0]))            # 0x01000000
print(hex(struct.unpack("<I", raw)[0]))            # 0x1
print(int.from_bytes(b"\x00\x00\x00\x01", "big"))  # 1
```

### 5. 反汇编工具配置：处理器、语言与端序开关

- `readelf -h` 先读三行：`Class`（ELF32/64）、`Data`（big endian）、`Machine`（PowerPC/SPARC），这三行决定后面所有开关。
- `e_machine` 速查：20=PowerPC、21=PowerPC64、2=SPARC、18=SPARC32PLUS、43=SPARCV9；`file` 会写成 `ELF 32-bit MSB executable, PowerPC or cisco 4500`。
- IDA：ELF 会依头自动选 `ppc`/`sparc` 处理器；裸镜像手工加载时必须在 Processor options 里显式勾 big-endian，`sparc` 模块只有大端一种。
- Ghidra 语言：`PowerPC:BE:32:default`（`:603`/`:750`/`:VLE` 按 CPU 变体）、`PowerPC:BE:64:default`、`SPARC:BE:32:default`、`SPARC:BE:64:default`；用户口里的 `PowerPC:BE:32` 只是族前缀，末尾必须落到具体变体。
- Ghidra 导入裸镜像还要填 base address，基址错会让所有 `lis/ori` 常量与 `bl` 目标整体偏移。
- `objdump` 用交叉版：`powerpc-linux-gnu-objdump -d`、`sparc-linux-gnu-objdump -d`；x86 宿主自带的 `objdump -m powerpc` 常报 `can't use supplied machine powerpc`。
- 裸镜像：`objdump -D -b binary -m powerpc -EB --adjust-vma=0x400000 fw.bin`，`-EB` 必带；SPARC 用 `-m sparc -EB`。
- `llvm-objdump -d --triple=powerpc` / `powerpc64` / `sparc` / `sparcv9`，对 VLE 与 V9 的解码通常比 binutils 全（版本需实测）。
- rizin：`rizin -a ppc -b 32 -e cfg.bigendian=true ./chall`，SPARC 换 `-a sparc`；`pd` 反汇编、`af` 重建函数、`axt` 查交叉引用。
- Capstone：`Cs(CS_ARCH_PPC, CS_MODE_BIG_ENDIAN)`、`Cs(CS_ARCH_SPARC, CS_MODE_BIG_ENDIAN)`；脚本按 `mflr`/`stwu` 扫函数边界比线性反汇编稳。
- 运行：`qemu-ppc -L /usr/powerpc-linux-gnu ./chall`、`qemu-sparc -L /usr/sparc-linux-gnu ./chall`；缺库时 `-L` 指向交叉工具链的 sysroot。
- 调试：`qemu-ppc -g 1234 ./chall` 配 `gdb-multiarch -ex "set architecture powerpc:common" -ex "target remote :1234"`；SPARC 用 `sparc:v8plus`。
- 判据：反汇编第一屏同时出现 `mflr`/`stwu`/`blr`（PPC）或 `save %sp`/`retl`（SPARC），说明端序与架构同时选对；满屏 `.long`/`unimp` 先查端序再看基址。
- `readelf -A ./chall` 读 PPC 的 ABI 属性（如 `Tag_GNU_Power_ABI_FP`），可区分硬浮点/软浮点与 64 位 ABI 变体。
- `gdb-multiarch` 的架构名要写对：PPC 32 位 `powerpc:common`、64 位 `powerpc:common64`、SPARC `sparc:v8plus`/`sparc:v9`；名字写错会连上但寄存器解读全错。
- `.rodata`/`.text` 的段权限在 Ghidra 里要手工设：常量池被当代码反编译会生成大量伪函数，先设只读再重跑分析。

### 6. 常见题型：CRC 校验、栈上拼串、延迟槽误读与 bcctr 跳表

- 大端 CRC/校验：表在 `.rodata`，初值与异或值用 `lis/ori` 拼成立即数；先按大端提表，再核对多项式是否为标准值的字节反转。
- 栈上拼串：PPC 用 `li r3,0x66; stb r3,off(r1)` 逐字节落栈，SPARC 用 `mov 0x66,%o0; stb %o0,[%fp-12]`；这类字符串在 `strings` 里完全看不到。
- 立即数即字符：`cmpwi r3,0x7b`（`{`）、`cmpwi r3,0x7d`（`}`）是逐字符比较的痕迹，按顺序读立即数即可拼出 flag。
- 延迟槽误读：SPARC `call` 后一条常是参数设置，反编译器把它算进被调函数，就会显示"参数未初始化"的假象。
- `bcctr` 跳表：PPC 的 switch 先 `lis/ori` 装表地址、`lwzx` 取项、`mtctr`、`bcctr`；表项是绝对地址或相对偏移，静态反汇编到此断流。
- SPARC 跳表：`sethi %hi(table),%g1` + `jmpl %g1+%o2,%g0`，表里是 `ba` 指令或 `.word` 偏移；`jmpl` 的 rd=0 才是纯跳转，rd≠0 是调用。
- 大端结构体校验：输入按 `struct` 逐字段读，`lwz/ld` 的偏移就是字段偏移；先按对齐规则还原布局，再解方程。
- 有符号/无符号陷阱：`cmpwi` 与 `cmplwi` 对同一个负数给出相反结论，`blt` 与 `blo` 同理；选错分支条件，整条约束会反向。
- 位运算混淆：PPC 的 `rlwinm`（循环左移 + 掩码）一条指令完成 `(x<<a)&mask`，反编译常展开成多层移位与与运算，按立即数字段还原更快。
- SPARC 的 `%g0` 陷阱：`or %g0,%o0,%o1` 是 mov，`add %g0,1,%o0` 是 `set 1`；把 `%g0` 当普通寄存器会把所有清零/复制读成运算。
- trap 反调试：PPC 的 `twi 31,r0,0` 与 SPARC 的 `ta 0` 常放在永不执行的分支里；静态看像崩溃点，动态断上去才知是死代码。
- 启动桩：`main` 开头的 `bl __eabi`、`_start` 里的 `__libc_start_main` 调用都不是业务逻辑，从第一个真正的 `stwu` 开始读。
- 位域插入用 `rlwimi`（读-改-写）：`rlwimi rD,rS,SH,MB,ME` 把 `rS` 的位段塞进 `rD`，大端位域题里 SH/MB/ME 三个立即数直接给出字段位置与宽度。
- 栈串边界：`stb` 的偏移递增就是字符串下标，遇到 `stb r0,...` 或 `stw` 清零即为结尾；长度常另存一个寄存器。
- 收尾验证：把还原出的比较链写成脚本跑候选，再用 qemu 喂输入看退出码/输出，闭环确认，而不是"看起来像"。

## 攻击链与解题流程

### Step 1：确认 ELF 头、端序与机器类型

**目的**：拿到 `Class`/`Data`/`Machine`/`Entry` 四个值，避免用 x86 模板硬啃大端 RISC。
**命令**：`readelf -h ./chall | grep -E "Class|Data|Machine|Entry"`；再 `xxd -l 16 ./chall`，确认前 6 字节是 `7f 45 4c 46 01 02`。
**失败分支**：`Data` 显示 little endian 说明样本是 LE 变体或 ELF 头被改过，回题目附件核对；`readelf` 报 `not a valid ELF` 就先 `file`/`binwalk` 看是否被截断或套了固件头。

### Step 2：选对反汇编器并修正基址

**目的**：让 `bl` 目标与 `lis/ori` 常量落在合理地址上，否则后面所有交叉引用都是错的。
**命令**：`powerpc-linux-gnu-objdump -d --start-address=0x10000000 --stop-address=0x10000400 ./chall > ppc.asm`；Ghidra 里 Language 选 `PowerPC:BE:32:default` 并填 base address，先跑一次 Auto Analysis。
**失败分支**：报 `can't use supplied machine powerpc` 说明宿主 objdump 没编 PPC 后端，换交叉工具链或 `llvm-objdump --triple=powerpc`；满屏 `.long`/`unimp` 是端序或基址错，两者各改一次做对照。

### Step 3：按序言/尾声切函数并恢复调用图

**目的**：用 `mflr/stwu` 与 `save %sp/retl` 的固定模板重建函数边界，而不是靠线性扫描。
**命令**：`grep -nE "mflr|stwu|blr|mtlr" ppc.asm | head -40`；SPARC 用 `grep -nE "save %sp|retl|restore" sparc.asm | head -40`。
**失败分支**：序言能定位但 `bl` 目标全是 0 或越界，说明重定位未应用或代码是 PIC，改按 `lwz rN,off(r2)` 的 GOT 项与 `.plt` 桩解析。

### Step 4：动态跑起来验证延迟槽与 TOC

**目的**：静态推导最不可靠的两处是 SPARC 延迟槽副作用与 PPC 的 `r2` 基址，必须在真机上对一次。
**命令**：`qemu-ppc -L /usr/powerpc-linux-gnu -g 1234 ./chall`，另开 `gdb-multiarch ./chall -ex "set architecture powerpc:common" -ex "target remote :1234"`。
**失败分支**：报 `Could not open '/lib/ld.so.1'` 是缺 sysroot，`-L` 指向交叉工具链；SPARC 换 `qemu-sparc`/`qemu-sparc32plus`，64 位换 `qemu-ppc64`。

### Step 5：还原校验逻辑并写求解脚本

**目的**：把比较链、CRC 表、结构体字段变成一个可跑的脚本，产出候选 flag。
**命令**：按 Step 3 读出的条件分支写 `solve.py`，多字节一律 `int.from_bytes(...,"big")`；跑出候选后 `qemu-ppc ./chall` 喂输入看退出码。
**失败分支**：候选全错时按序排查：CRC 表端序、`@ha/@l` 是否漏修正、SPARC 延迟槽是否被算错路径、结构体对齐是否按 8 字节。

## 常见变体与绕过

- **VLE 变长编码的 e500 固件**：Freescale e500v2 的 VLE 指令不再定长，普通 `ppc` 反汇编会在第二条就错位；Ghidra 要选 `PowerPC:BE:32:VLE`，判据是 ELF 的 `e_flags` 与满屏无法对齐的半字片段。
- **SPARC32PLUS（e_machine=18）**：V8 编码加部分 V9 特性，用 `qemu-sparc32plus` 才能跑；静态工具多数按 V8 解，遇到扩展指令会显示 unknown，需要换 `sparcv9` 目标。
- **PPC64 ELFv1 函数描述符**：间接调用先 `ld r12,0(r3)` 取入口、`ld r2,8(r3)` 取 TOC，再 `mtctr`/`bctrl`；把描述符地址当代码会跳进 `.opd` 数据。
- **PIC 基址自举 `bcl 20,31,$+4`**：`bl` 之后 `mflr r31` 拿到当前地址再减常数得到 GOT 基址；反编译器把它当普通调用，后续全局访问会全错。
- **延迟槽里再放分支**：`ba,a` 或延迟槽内嵌 `ba`，行为取决于实现细节；以 qemu 实跑为准，静态推导会把一条指令算进两条路径。
- **裸机 `sc`/`ta` 直调**：PPC Linux 用 `sc`（字 `44000002`），SPARC Linux 用 `ta 0x10` 进系统调用；syscall 号表与 x86 完全不同，别套用。
- **混合端序解析**：大端主机读小端格式（BMP/PE/协议头）时会显式反转，`lwbrx` 与 `rlwinm` 掩码就是转换点；先定位转换点再谈算法。
- **Ghidra 自动分析污染**：把 `.rodata` 当代码、把 `stwu` 后的数据当指令；导入后先按段设读写权限再重跑分析，比逐个删伪函数快。

## 工具与脚本模板

    端序与架构（先定性，再动反汇编器）
    readelf -h ./chall | grep -E "Class|Data|Machine|Entry"
    file ./chall
    xxd -l 16 ./chall                    # 7f 45 4c 46 01 02 = ELF32 大端
    readelf -A ./chall                   # PPC ABI 属性：硬浮点 / 软浮点
    readelf -n ./chall                   # 构建 ID 与 ABI tag，可反推工具链

    反汇编（交叉工具链优先，宿主 objdump 常缺后端）
    powerpc-linux-gnu-objdump -d ./chall > ppc.asm
    sparc-linux-gnu-objdump   -d ./chall > sparc.asm
    objdump -D -b binary -m powerpc -EB --adjust-vma=0x400000 fw.bin
    llvm-objdump -d --triple=powerpc ./chall
    llvm-objdump -d --triple=sparc   ./chall

    Ghidra 语言与 rizin 参数
    Language: PowerPC:BE:32:default      # 变体 :603 / :750 / :VLE
    Language: PowerPC:BE:64:default      # 大端 PPC64 ELFv1
    Language: SPARC:BE:32:default        # V9 用 SPARC:BE:64:default
    rizin -a ppc   -b 32 -e cfg.bigendian=true ./chall
    rizin -a sparc -b 32 -e cfg.bigendian=true ./chall

    动态执行与调试
    qemu-ppc   -L /usr/powerpc-linux-gnu ./chall
    qemu-sparc -L /usr/sparc-linux-gnu   ./chall
    qemu-ppc64   -L /usr/powerpc64-linux-gnu ./chall
    qemu-sparc64 -L /usr/sparc64-linux-gnu   ./chall
    qemu-ppc -g 1234 ./chall &
    gdb-multiarch ./chall -ex "set architecture powerpc:common" \
                          -ex "target remote :1234"
    gdb-multiarch ./chall -ex "set architecture sparc:v8plus" \
                          -ex "target remote :1234"

    Capstone 批扫：函数边界与端序自检
    from capstone import Cs, CS_ARCH_PPC, CS_MODE_BIG_ENDIAN
    md = Cs(CS_ARCH_PPC, CS_MODE_BIG_ENDIAN)
    data = open("chall", "rb").read()[0x1000:0x1080]
    for i in md.disasm(data, 0x1000):
        print(f"{i.address:08x}  {i.mnemonic:<8}{i.op_str}")

    固件 / 裸镜像（没有 ELF 头时）
    binwalk -e fw.bin                    # 先解包，再按文件头定性
    readelf -h fw/bin/busybox            # 路由器固件里的 PPC 用户态程序

    判据
    第一屏出现 mflr/stwu/blr 或 save %sp/retl 即端序+架构双对
    出现 .long/unimp/非法 opcode 先查端序，再查 base address

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反汇编满屏 `.long`/`unimp`，交叉引用为零 | 端序或架构选错，把大端按小端解码 | 以 `readelf -h` 的 `Data` 行为准，Ghidra 语言确认带 `:BE:`，rizin 加 `-e cfg.bigendian=true` |
| objdump 报 `can't use supplied machine powerpc` | 宿主 binutils 未编入 PPC 后端 | 改用 `powerpc-linux-gnu-objdump` 或 `llvm-objdump --triple=powerpc` |
| 反编译显示"参数在调用之后才赋值" | SPARC 延迟槽指令被算进了被调函数 | 把 `call` 后一条并入调用者，用 qemu + gdb 单步确认参数寄存器 |
| 提取的 CRC 表常数像被字节反转 | 大端表用 `unpack("<I")` 读出 | 统一 `">I"` 或先 `byteswap()`，再核对多项式是否标准值 |
| 结构体字段偏移整体错一半 | 按 i386 的 4 字节 `double` 布局套用了大端 ABI | 按 SysV PPC/SPARC 规则重算：`double`/`long long` 8 字节对齐 |
| 全局变量地址解成 0 或越界 | `lis/addi` 拼址漏了 `@ha` 的 +0x8000 修正 | 写成 `lis r3,sym@ha; addi r3,r3,sym@l`，核对低 16 位是否 ≥0x8000 |

## 进阶方向

- **AltiVec/VMX 与 VSX**：`lvx/stvx/vperm` 一类 128 位向量指令常用于 SIMD 校验题；Ghidra 的反编译质量一般，直接读汇编按向量通道推更快。
- **SPARC V9 与 VIS**：`faligndata`、`fpadd16` 等向量指令出现在图像/信号题；语言要切 `SPARC:BE:64:default`，`sllx/addx/ldx` 一出现即 V9。
- **读 ABI 原文**：PPC32 SysV ABI Supplement 的栈帧图与 SPARC psABI 的 96 字节帧逐项对照本文的偏移表，能省掉大量试错。
- **固件路线**：路由器、打印机固件里 PPC 极常见，`binwalk` 解包后先 `readelf -h` 定性，再用 `qemu-ppc -L sysroot` 跑用户态分支。
- **模拟器加速**：Unicorn 对 SPARC 提供 `UC_ARCH_SPARC`，PPC 支持需按版本核对；只跑校验函数时比整程序 qemu 快得多。
- **与 MIPS/ARM 对照**：SPARC/MIPS 都有延迟槽，PPC/MIPS 都有链接寄存器；把三者的序言/尾声模板并排记，识别速度会明显提升。

## 参考来源

- PowerPC 32-bit System V ABI Supplement：寄存器用法、栈帧与 `__eabi`/小数据区的官方定义
- PowerPC 64-bit ELF ABI：ELFv1 的 `.opd` 函数描述符与 ELFv2 的差异说明
- SPARC V8 Architecture Manual：寄存器窗口、延迟槽与指令格式的权威定义
- SPARC Compliance Definition / psABI：96 字节栈帧与参数传递约定的规范来源
- GNU binutils 的 ppc 与 sparc 后端 opcode 表：反汇编助记符与编码的对应关系
- Ghidra 的 PowerPC/SPARC 处理器定义：`PowerPC:BE:32:default` 等语言 ID 与 Sleigh 规格的来源
