---
title: MIPS / MIPS64 逆向与 CTF
categories: ["reverse"]
topics: ["MIPS 指令格式", "分支延迟槽", "HI/LO 与乘除", "gp/s8 PIC 惯例", "O32/N32/N64 ABI"]
signals: ["mips", "mipsel", "mips64", "branch delay slot", "jr ra", "addiu sp,sp", "lui gp", "0x03e00008", "0x27bd"]
load_when: 遇到 e_machine=8/9/10 的 ELF、含分支延迟槽或 gp/s8 小数据区惯例的二进制、或需要区分 O32/N32/N64 ABI 时加载
---

# MIPS / MIPS64 逆向与 CTF

> **适用版本**：MIPS32 Release 2/6、MIPS64 Release 2；binutils 2.40+；QEMU 8.x user/system mode
> **最后更新**：2026-12-05
> **覆盖**：MIPS32/MIPS64 指令格式与编码、延迟槽语义、HI/LO 与乘除、gp/s8 位置无关约定、大小端、O32/N32/N64 ABI 差异、CTF 逆向标准下手顺序
> **参考**：MIPS32 Architecture for Programmers Vol I/II、MIPS64 ABI（SysV）、Linux MIPS ELF 约定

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

`readelf -h` 的 `e_machine` 是关键：`8` = MIPS，`9` = MIPS（RS3），`10` = MIPS64。要看大小端，直接查 `EI_DATA`：`Data: 2's complement, little endian` 即 mipsel，big endian 则是 mips（路由器/IP Cam 生态多为大端 MSB 变体，和 ARM 一样存在 BE8/BE32 之争）。

字节指纹四条，命中任一即可高度怀疑：`0x03e00008`（`jr ra`，最常见函数返回）、`0x27bdffXX`（`addiu sp,sp,-N`，函数序言）、`0xafbf00XX`（`sw ra,off(sp)`）、`0x0080`系列（`move`/`bal`）。注意 MIPS 的 `nop` 是 `0x00000000`，与很多数据填充混淆，判断函数边界要看 `jr ra / nop` 对。

高风险误判点：`0x00000000` 既是 `nop` 也是常见零填充；`.rodata` 里全零段若被线性反汇编会产出大量伪 `nop`。必须以 `jr ra` 为锚点重建函数。

5 分钟命令清单：

```bash
file chall; readelf -h chall | grep -E 'Class|Data|Machine|Flags'
readelf -lW chall | grep -E 'INTERP|LOAD'      # 看解释器路径里的 mips/mipsel/mips64
# 裸镜像：先小端再大端都试一遍
mipsel-linux-gnu-objdump -D -b binary -m mips:isa32r2 --adjust-vma=0x400000 fw.bin | head -40
mips-linux-gnu-objdump   -D -b binary -m mips:isa32r2 -EB --adjust-vma=0x400000 fw.bin | head -40
# 特征扫描
mipsel-linux-gnu-objdump -d chall | grep -cE '\bnop$|\bjr\s+\$ra' | head
python3 -c "d=open('chall','rb').read(); print(d.count(b'\x08\x00\xe0\x03'), d.count(b'\x08\x00\xe0\x03'[::-1]))"
# 判断 ABI（O32 用 a0-a3 + 栈，N64 用 a0-a7 + a4/a5 传参）
readelf -d chall | grep -E 'NEEDED|SONAME'
readelf -A chall 2>/dev/null | head
```

| 现象 | 推断 |
| --- | --- |
| `e_machine=8` 且 `Class=ELF32` | MIPS32，O32 ABI |
| `e_machine=10` 且 `Class=ELF64` | MIPS64，N64 或 N32（看符号名/库路径） |
| `Data: big endian` | mips（BE），指令字节序需 `-EB` |
| 反汇编满是 `nop` 且无 `jr ra` | 字节序错（大小端搞反）或基址/起始偏移错 |
| 大量 `lui $gp,0x...; addiu $gp,$gp,...` | PIC 代码，gp 小数据区模型 |
| `bal` 后紧跟有意义的指令 | `bal` 的延迟槽被执行，是经典混淆点 |
| 解释器含 `ld.so.1` | O32；`ld64.so.1` 为 N64；`ldn32.so.1` 为 N32 |
| `jalr $t9` | PIC 间接调用，$t9 是调用目标寄存器（固定约定） |

## 核心知识点

### 三种指令格式与 opcode 表

MIPS 全部为 32 位定长（MIPS16/µMIPS16 除外，CTF 罕见），三种格式：

```
R: opcode[31:26] rs[25:21] rt[20:16] rd[15:11] shamt[10:6] funct[5:0]
I: opcode[31:26] rs[25:21] rt[20:16] imm[15:0]（符号扩展，逻辑运算零扩展）
J: opcode[31:26] target[25:0]（PC = (PC+4 & 0xF0000000) | (target<<2)）
```

高频 opcode：`0x00` SPECIAL（R 型，靠 funct 区分）、`0x02` j、`0x03` jal、`0x04` beq、`0x05` bne、`0x06` blez、`0x07` bgtz、`0x08` addi、`0x09` addiu、`0x0A` slti、`0x0B` sltiu、`0x0C` andi、`0x0D` ori、`0x0E` xori、`0x0F` lui、`0x10` COP0、`0x11` COP1、`0x1C` SPECIAL2、`0x1F` SPECIAL3、`0x20` lb、`0x23` lw、`0x24` lbu、`0x25` lhu、`0x28` sb、`0x2B` sw、`0x2F` cache。

R 型 funct：`0x00` sll、`0x02` srl、`0x03` sra、`0x08` jr、`0x09` jalr、`0x0C` syscall、`0x0D` break、`0x10` mfhi、`0x11` mthi、`0x12` mflo、`0x13` mtlo、`0x18` mult、`0x19` multu、`0x1A` div、`0x1B` divu、`0x20` add、`0x21` addu、`0x22` sub、`0x23` subu、`0x24` and、`0x25` or、`0x26` xor、`0x27` nor、`0x2A` slt、`0x2B` sltu。

反汇编里 `nop = sll $0,$0,0`（`0x00000000`），`move $d,$s = addu $d,$0,$s`（`0x00000021`+），`li` 由 `lui`+`ori` 或单条 `addiu` 合成。**立即数陷阱**：`ori/andi/xori` 是零扩展，`addiu` 是符号扩展；所以 `li 0x0000FFxx` 常用 `ori`，而负数用 `addiu`。这个区别在还原常量时极易出错。

### 分支延迟槽的完整语义

MIPS 的分支/跳转指令后紧跟的那条指令**总会被执行**（无论是否跳转）。受影响的指令：`beq/bne/blez/bgtz/bltz/bgez`、`j/jal/jr/jalr`、以及 MIPS32r2 的 `bgezal/bltzal`、`bc1t/bc1f`。语义为：先执行 `PC+4` 处指令，再更新 `PC`。`beq` 的跳转目标是 `PC+4 + (sext(imm)<<2)`——**基准是 `PC+4`，不是 `PC`**，这一点与 x86 相对跳转类似但常被误写成 `PC+8`。

对逆向的实操影响：

- `jr $ra; nop` 是标准返回；若延迟槽不是 `nop` 而是 `addiu $sp,$sp,N`，则该序言/收尾合并，删掉这条指令会破坏栈。
- 编译器把"有用工作"塞进延迟槽是常态，尤其 `jal` 后常放参数设置或 `move`。静态反汇编看起来像"调用之后才赋值"，实际是先赋值再调用。
- `lw $ra,off($sp); jr $ra; addiu $sp,$sp,N` 是最典型的函数尾声，三件套要整体识别。
- 分支到自身形成的死循环 `b .-4` 或 `j .` 常用于占位/桩函数。
- 混淆题会故意在延迟槽里放跳转指令（延迟槽内含跳转是未定义行为，不同 CPU 实现不同），CTF 中若见到，通常出题人以 QEMU 行为为准（需实测）。

### HI/LO 与乘除法

`mult/multu/div/divu` 把结果写入独立的 `HI/LO` 寄存器对（64 位乘积或 32 位商+余数），随后必须用 `mfhi/mflo` 读取。关键：`HI/LO` 不是通用寄存器，**函数调用不保证其保持**（O32 里 HI/LO 属调用者保存，且不跨调用）。这带来两个逆向含义：

1. 见到 `mult` 后必须向下找 `mflo`/`mfhi`，中间通常有 `bnez $rt, overflow_handler`（除法溢出检查）与 `teq`/`tne` 陷阱指令。
2. 编译器做 `a/b` 时会插入除零陷阱 `teq $rs,$zero`（MIPS32r2 起），逆向时别误认为用户逻辑。

移位同理：`mfhi` 常出现在 `a*b>>32` 的高位乘法还原里；`sll $t,$t,2` 是数组下标缩放；`sra $t,$t,31` 后接 `addu`/`xor` 是除数为 2 的幂时的符号修正（典型 `x/8` 展开为 `sra t,x,31; srl t,t,29; addu x,x,t; sra x,x,3`——看到这四连立刻判定为有符号除法）。

MIPS64 的乘除另有 `dmult/ddiv/daddiu/dsll` 等 D 后缀指令，且 `ld/sd` 出现即说明 64 位。`dmfc1/dmfc0` 用于搬 64 位协处理器寄存器。

### gp/s8 与 PIC 小数据区惯例

这是 MIPS 逆向最容易被忽略的一块。约定：`gp`（`$28`）指向小数据区（`.sdata`）的中点，因此任意小全局变量都可通过 `gp + [-32768, 32767]` 内的偏移访问（实际由链接器把 `.sdata` 限制在 ±32KB 内，`-G` 参数控制阈值，通常 8 或 0）。

典型序曲：`lui $gp,0x0045; addiu $gp,$gp,0x6780`（在函数序言或 `_gp` 初始化代码中），随后 `lw $v0,-0x7f20($gp)`。

`$s8`（=`$fp`）虽有帧指针之名，但 GNU/LLVM 在 MIPS 上**很少用它做帧指针**，默认用 `$sp` 相对；开启帧指针或需要 `alloca`/VLA 时 `$s8` 才出现，此时 `s8 = 旧的 sp`，所有局部变量变 `s8` 相对、且 `s8` 负偏移可能是调用者参数区。判断依据：函数序言里是否有 `move $s8,$sp`（晚出现）与 `addiu $s8,$sp,N`（先分配再取）。

PIC 的间接调用固定用 `$t9`：`jalr $t9` 或 `jal $t9`，且真实目标常由 `lui $t9,%hi(func); addiu $t9,$t9,%lo(func)` 或从 GOT 加载（`lw $t9,-0x7f00($gp)`）。这是 MIPS 特有的"调用寄存器固定"约定，逆向符号解析时要盯 `$t9` 的赋值来源。

### 大小端与 O32/N32/N64 ABI 差异

字节序有三层：ELF 头 `EI_DATA`、指令字节序、数据字节序。默认一致，但 `-EB/-EL` 与 `-m mips:isa32r2` 要配套。大端 MIPS 保留给网络设备固件；CTF 中 `mipsel`（小端）占多数。

| 维度 | O32 | N32 | N64 |
| --- | --- | --- | --- |
| 指针/长整型宽度 | 32 位 | 32 位 | 64 位 |
| `long`/`size_t` | 32 位 | 32 位 | 64 位 |
| 参数寄存器 | `a0–a3`（4 个） | `a0–a7`（8 个） | `a0–a7`（8 个） |
| 栈传参起始槽 | 第 5 个参数 | 第 9 个参数 | 第 9 个参数 |
| 返回值 | `v0`（64 位用 `v0/v1`） | `v0` | `v0`（宽值 `v0/v1`） |
| `sp` 对齐 | 8 字节 | 8 字节 | 16 字节 |
| 解释器 | `ld.so.1` | `ldn32.so.1` | `ld64.so.1` |
| `$at` 可见性 | 汇编器保留 | 同 | 同 |

N32 的辨识最麻烦：它是 64 位指令集 + 32 位指针，符号表里指针是 4 字节但寄存器是 64 位宽。判别方法：看是否有 `ld`/`sd` 且指针运算按 8 字节缩放（N32/N64），再看 `sizeof(void*)`（从 `malloc` 参数或 `memcpy` 长度推断）区分 N32 与 N64。`e_flags` 里的 `EF_MIPS_ABI_O32`(0x1000)/`EF_MIPS_ABI2`(0x20，即 N32) 位可直接读。

**`$at`（`$1`）永远被汇编器独占**，用于装 32 位常量或伪指令展开。用户代码不会显式写 `$at`，看到它几乎必然是伪指令展开的中间产物，反汇编 TO 汇编时不能被当成真实寄存器状态。

## 攻击链与解题流程

### Step 1 定字节序、位宽与 ABI

**目的**：锁定反汇编参数，避免"全是 nop"的假象。
**命令**：

```bash
readelf -h chall | grep -E 'Class|Data|Machine|Flags'
python3 -c "
d=open('chall','rb').read()
for name,sig in [('jr_ra_LE',b'\x08\x00\xe0\x03'),('jr_ra_BE',b'\x03\xe0\x00\x08')]:
    print(name, d.count(sig))
"
```
**前提**：有可读文件；裸镜像也可用字节计数法。
**失败分支**：两种 `jr ra` 计数都接近 0，说明不是 MIPS，或代码被压缩/加密；此时改查是否 Cortex-M 或 RISC-V 指纹，回到架构识别。

### Step 2 建立基址并修正反汇编

**目的**：让 `jal` 目标与 `lui/addiu` 常量对上，从而恢复字符串与全局引用。
**命令**：

```bash
mipsel-linux-gnu-objdump -D -b binary -m mips:isa32r2 \
  -EL --start-address=0 --stop-address=0x200 \
  --adjust-vma=0x400000 fw.bin
# 有符号的 ELF 直接用
mipsel-linux-gnu-objdump -d -M reg-names=32,no-aliases chall > dis.txt
```
**前提**：基址来自启动日志、链接脚本或 README。
**失败分支**：`auipc` 之类不存在，MIPS 用 `lui/%hi` 绝对寻址；若常量落在合理 `.rodata` 范围内即为基址正确，否则整体平移校正。

### Step 3 以函数边界重建控制流

**目的**：绕过零填充与延迟槽，得到真实函数列表。
**命令**：

```bash
grep -nE '\bjr\s+\$ra\b|\bjal\b|\bjalr\b' dis.txt | head -50
# 序言模式
grep -nE 'addiu\s+\$sp,\$sp,-' dis.txt | head -50
```
**前提**：Step 2 输出正确。
**失败分支**：若 `jal` 目标是奇数地址或越界，说明 `-m` 架构错误（RV 误判、或 isa32r2 应为 isa32）。

### Step 4 交叉验证动态行为

**目的**：确认延迟槽副作用与 `HI/LO` 生命周期，这类语义静态很难 100% 确定。
**命令**：

```bash
qemu-mipsel -L /usr/mipsel-linux-gnu -strace ./chall AAAA
qemu-mipsel -g 1234 ./chall & mipsel-linux-gnu-gdb ./chall \
  -ex 'target remote :1234' -ex 'b *0x400abc' -ex c -ex 'i r'
# 大端环境
qemu-mips -L /usr/mips-linux-gnu ./chall
```
**前提**：静态链接或装好跨架构 sysroot。
**失败分支**：报 `Could not open '/lib/ld.so.1'` → 解释器缺失，加 `-L` 指向 sysroot 或改用静态重编译桩；N32 题需 `qemu-mipsn32` 或 `qemu-mips64`（视内核 abi）。

### Step 5 还原运算是并验证

**目的**：把校验逻辑落成可跑脚本，验证候选 flag。
**命令**：

```python
# 从反汇编还原的示例：逐字节 (x - i) ^ 0x37 后与 .rodata 比较
tgt = bytes.fromhex("0a1b2c3d")   # 来自 .rodata
print(bytes(((t ^ 0x37) + i) & 0xff for i, t in enumerate(tgt)))
```
**前提**：运算可逆或可暴力；注意 MIPS 指令全是无符号按位运算，但 `addiu` 是符号扩展，边界值可能溢出回绕。
**失败分支**：结果乱码时按顺序排查：常量高位（`lui` 部分）是否漏、`ori/andi` 零扩展 vs `addiu` 符号扩展、`sltu` 与 `slt` 的有无符号差。

## 常见变体与绕过

**变体一：延迟槽塞入跳转或自修改。** 出题人在 `beq` 延迟槽里放 `jr`，靠 QEMU 的具体实现决定行为。应对：以 QEMU 实际执行结果为准，逐指令单步确认（`-S -g` 最稳），不要只信静态推导。

**变体二：`jalr $t9` 假符号诱导。** 链接器插入的 PLT 桩常是 `lw $t9,off($gp); jalr $t9`，若把 `off` 错算成函数偏移会跳到错误位置。应对：解析 gp 基址后按 GOT 布局读，或看 `.got` 段的动态重定位项。

**变体三：MIPS16 / microMIPS 混合。** 变长指令出现在嵌入式固件。`e_flags` 有 `EF_MIPS_ARCH_ASE_MICROMIPS`(0x02000000)。应对：objdump 用 `-m mips:micromips`；判定困难时先整段 dump 观察半字模式（microMIPS 的 16 位子集低 2 位非 11 规律与 RVC 类似但编码完全不同，勿混用）。

**变体四：`syscall` 直调（无 libc）。** 裸机/静态极简题直接用 `syscall`，号在 `$v0`，参数 `$a0–$a2`。O32 的 Linux syscall 号与 x86 完全不同（如 `write=4004`、`exit=4001`、`read=4003`——老式 `4000+` 编号），N64 是标准 5000+ 编号。应对：查 `arch/mips/kernel/scall_o32.S` 的编号表，别套用 x86 号。

**变体五：FPU/COP1 与 `mfc1` 位搬运。** 浮点比较走 `bc1t/bc1f`（有延迟槽），整数与浮点互转靠 `mtc1/mfc1` 搬位模式。逆向时若见 `mtc1 $a0,$f0; cvt.s.w $f0,$f0`，即为 int→float 的标准展开。

**变体六：利用 `lwl/lwr` 拼字节做非对齐读取。** 4 字节非对齐 load 会展开成 `lwl+lwr` 两条，混淆器也用它做指令拼接。应对：识别成对出现且偏移互补（`off` 与 `off+3`）的 `lwl/lwr`，合并为一条 `lw`。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本/包名 | 用途 | 备注 |
| --- | --- | --- | --- |
| mipsel-linux-gnu-binutils | 2.40+ | objdump/readelf/gdb | Debian: `binutils-mipsel-linux-gnu` |
| mips-linux-gnu-binutils | 2.40+ | 大端变体 | 同上 `-mips-` |
| gcc-mipsel-linux-gnu | 12+ | 生成对照反汇编 | 建立模式库最快 |
| qemu-user | 8.x | 动态执行 | 需 `qemu-mips/mipsel/mips64` 及 n32 变体 |
| qemu-system-mips | 8.x | 固件/裸机 | `-machine malta` 最常用 |
| Ghidra | 10.3+ | 反编译 | MIPS 支持成熟，注意设 `gp` 值 |
| binwalk | 2.3+ | 固件解包 | 路由器题必备 |

**可复制脚本：延迟槽感知的分支枚举。**

```python
import struct, sys
data = open(sys.argv[1], "rb").read()
base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x400000
end  = len(data) & ~3
def u32(o): return struct.unpack_from("<I", data, o)[0]
def sext(v, b): return v - (1 << b) if v >> (b-1) else v

for o in range(0, end, 4):
    w = u32(o); op = w >> 26
    pc = base + o
    if op in (0x04, 0x05):                       # beq / bne
        rs, rt, imm = (w>>21)&31, (w>>16)&31, sext(w & 0xffff, 16)
        tgt = pc + 4 + (imm << 2)
        print(f"{pc:08x}  {'beq' if op==4 else 'bne'} ${rs},${rt} -> {tgt:08x}"
              f"   [delay: {u32(o+4):08x}]")
    elif op == 0x02:                             # j
        tgt = ((pc + 4) & 0xF0000000) | ((w & 0x3FFFFFF) << 2)
        print(f"{pc:08x}  j -> {tgt:08x}   [delay: {u32(o+4):08x}]")
```

**Ghidra 设置 gp 的要点（需实测）：** 反编译 MIPS PIC 代码前，在 `Options → Program Information` 里设置 `gp` 值（通常是 `_gp` 符号地址），否则所有 `gp-relative` 全局变量都显示为未定义内存。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 大小端搞反 | 反汇编几乎全是 `nop`/非法 | 统计 `0x03e00008` 与 `0x0800e003` 出现次数，取多者 |
| 漏执行延迟槽 | 调用后参数看起来没设置、栈不平衡 | 检查 `jal` 后一指令是否被语义化；gdb 单步确认 `ra` 与 `sp` |
| 分支目标按 `PC+8` 算 | 目标偏移 4 字节，落在指令中段 | 用 `PC+4+(imm<<2)`，结果须 4 字节对齐 |
| `ori/andi` 当符号扩展 | 常量高位全 0 或全 F 错误 | 逻辑运算立即数零扩展；负数用 `addiu` |
| HI/LO 当通用寄存器跨调用保留 | 乘法结果被后续 jal 破坏后读错 | 检查 `mult` 与 `mflo` 之间是否有 `jal/jalr` |
| 忽略 `$at` 伪指令 | 把 `$at` 当用户变量，逻辑无法解释 | 反汇编加 `no-aliases`，看原始 `lui/ori/addiu` 三件套 |
| O32 与 N32 混淆 | 结构体偏移与参数位置全错一半 | 看解释器名与 `EF_MIPS_ABI2`；用 `sizeof` 探针 |
| 栈对齐假设错误 | N64 下 `sd` 触发 misaligned | O32/N32 8 字节、N64 16 字节；检查序号言减栈量 |
| 把 `teq $rs,$zero` 当用户逻辑 | 多出莫名的"比较零"分支 | 这是编译器插入的除零陷阱，可忽略 |
| `lwl/lwr` 未合并 | 出现成对互补偏移的 load，语义割裂 | 偏移差 3 且寄存器相同的 `lwl/lwr` 合并为一条 `lw` |

## 进阶方向

- **MIPS64 与 128 位运算**：`dmult`/`dmultu` 产生 128 位结果，逆向大数算法（RSA 软实现）时是核心。
- **COP0 与异常处理**：`mtc0 $k0, $Status/$Cause/$EPC`，裸机题的 trap 分发与 RISC-V 的 `mepc/mcause` 对应，可交叉理解。
- **MIPS16e2 与 microMIPS 解码器自写**：固件题常见，现成工具覆盖不全，写 16 位解码表往往比折腾工具快（需实测工具链版本）。
- **BE32 与 BE8 的区别**：ARM 生态的概念在 MIPS 上也有对应（指令与数据字节序分离），路由器固件分析时的隐藏坑。
- **与 RISC-V 对照学习**：两者都是定长 + 类 RISC，对比 `jalr` vs `jalr`、延迟槽有无，能快速迁移经验。

## 参考来源

1. MIPS32 Architecture for Programmers Volume I: Introduction — https://www.mips.com/?do-download=mips32-architecture-for-programmers-volume-i（访问于 2026-12-05）
2. MIPS32 Architecture for Programmers Volume II: The MIPS32 Instruction Set — https://www.mips.com/?do-download=mips32-architecture-for-programmers-volume-ii（访问于 2026-12-05）
3. System V Application Binary Interface — MIPS64 — https://www.linux-mips.org/pub/linux/mips/doc/ABI/abi64-v0.99.pdf（访问于 2026-12-05）
4. Linux/MIPS ELF and ABI notes — https://www.linux-mips.org/wiki/Toolchains（访问于 2026-12-05）
5. GNU Binutils MIPS options — https://sourceware.org/binutils/docs/as/MIPS-Options.html（访问于 2026-12-05）
6. QEMU System emulation: MIPS — https://www.qemu.org/docs/master/system/target-mips.html（访问于 2026-12-05）
7. MIPS syscall numbers (o32/n64) in Linux kernel — https://github.com/torvalds/linux/blob/master/arch/mips/include/uapi/asm/unistd.h（访问于 2026-12-05）
8. Ghidra MIPS processor module — https://github.com/NationalSecurityAgency/ghidra（访问于 2026-12-05）
