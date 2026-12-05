---
title: ARM32 / Thumb 逆向与 CTF
categories: ["reverse"]
topics: ["条件执行", "Thumb/Thumb2 编码", "PC 相对寻址与字面池", "AAPCS 调用约定", "编译器模式与反汇编陷阱"]
signals: ["arm32", "thumb", "armv7", "ldr r3, [pc", "push {r4, lr}", "cpsr", "beq", "bx lr", "0xe92d"]
load_when: 遇到 ARMv7/ARMv6-M 类二进制、objdump 反汇编出现错位或需要区分 ARM/Thumb 状态与 AAPCS 参数传递时加载
---

# ARM32 / Thumb 逆向与 CTF

> **适用版本**：ARMv7-A/ARMv7-M（Cortex-A7/A9、Cortex-M3/M4）、ARMv6-M；binutils 2.40+；QEMU 8.x
> **最后更新**：2026-12-05
> **覆盖**：ARM 状态与 Thumb/Thumb2 编码、条件执行与 IT 块、PC 相对寻址与字面池、AAPCS 调用约定、常见编译器模式、反汇编易错点
> **参考**：ARM Architecture Reference Manual ARMv7-A/R、AAPCS（ARM IHI 0042）、ARMv7-M ARM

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

第一信号：`readelf -h` 的 `Machine: ARM`（`e_machine=40`），`Flags` 里 `0x500`（`EF_ARM_EABI_VER5`）表示 EABI5，此时函数符号**不带** `$a/$t/$d` 后缀，符号的低位也不再标示模式。反之老式 OABI 符号如 `main$a`（ARM）、`main$t`（Thumb）会直接告诉你状态。

第二信号：字节指纹。ARM 状态函数序言高频 `e92d4xxx`（`push {r4-r11,lr}`，`STMDB sp!`），返回 `e8bd8xxx` 或 `e12fff1e`（`bx lr`）；Thumb 序言是 `b5xx`（`push {...,lr}`，如 `b510` = `push {r4,lr}`），返回 `4770`（`bx lr`）。这两种序言的字节模式差别极大，混在一起能立刻判定"混合模式二进制"。

第三信号：出现 `e59fXXXX`（`ldr rX, [pc, #imm]`）且其目标距离很近——这是字面池（literal pool）的标志性特征，ARM 独有的大规模 PC 相对常量加载。

第四信号：Cortex-M 固件以向量表开头（`sp` 初值 + Reset_Handler 地址），首 4 字节通常是 `0x2000xxxx`（SRAM 顶），第 5–8 字节是奇数地址（Thumb 位）。看到这个 8 字节模式，"ARM Cortex-M / Thumb-only" 基本可断言。

5 分钟命令清单：

```bash
file chall; readelf -h chall | grep -E 'Machine|Flags|Entry'
readelf -A chall | grep -iE 'Tag_CPU_arch|Tag_THUMB_ISA_use|Tag_ARM_ISA_use'
# 入口实际是 ARM 还是 Thumb（读入口前 8 字节）
xxd -s $(( $(readelf -h chall | awk '/Entry/{print $4}') )) -l 8 chall
# 符号表里有无 $a/$t 后缀（OABI）与 Thumb 函数
readelf -sW chall | grep -E '\$[atd]$' | head
# 用正确的模式反汇编
arm-linux-gnueabihf-objdump -d chall > dis_arm.txt
arm-linux-gnueabihf-objdump -d --start-address=0x0 -M force-thumb chall > dis_thumb.txt
# 裸二进制两种都试，看哪个不产生非法指令
arm-none-eabi-objdump -D -b binary -m arm --adjust-vma=0x08000000 fw.bin | head -40
arm-none-eabi-objdump -D -b binary -m arm -M force-thumb fw.bin | head -40
```

| 现象 | 推断 |
| --- | --- |
| `e_flags` 含 `0x4`(EF_ARM_HASENTRY) 但无 `0x2` | 入口可能为 Thumb，需按符号低位判断 |
| `Tag_THUMB_ISA_use=2` 且 `Tag_ARM_ISA_use=1` | 混合模式（ARM + Thumb-2） |
| 反汇编出现成片 `undefined`/`.word` 后再恢复 | 模式猜错（ARM 代码按 Thumb 解或反之） |
| `ldr rX, [pc, #N]` 且 N < 4KB | 字面池加载常量/函数地址 |
| `cpsr`/`apsr` 读写、`msr` 指令 | 可能涉及 PAC/特权级或旧内核代码 |
| `svc #0`（ARM）/`svc 0`（Thumb） | 系统调用，号在 `r7`（EABI） |
| 首 8 字节像 `0x2000xxxx` + 奇数地址 | Cortex-M 向量表，纯 Thumb |
| 符号名带 `$a`/`$t`/`$d` | 老式 OABI，符号后缀即状态 |

## 核心知识点

### 条件执行与标志位

ARM 状态几乎所有指令都可条件执行，编码在 `cond` 字段 `[31:28]`：`0000 eq`(Z=1)、`0001 ne`、`0010 cs/hs`、`0011 cc/lo`、`0100 mi`、`0101 pl`、`0110 vs`、`0111 vc`、`1000 hi`、`1001 ls`、`1010 ge`、`1011 lt`、`1100 gt`、`1101 le`、`1110 al`（无条件）、`1111`（NV，ARMv7 前保留，现作 `blx`/`pld`/`svc` 等扩展）。

标志位在 `CPSR`/`APSR`：`N`(bit31)、`Z`(30)、`C`(29)、`V`(28)、`Q`(27)、`IT[7:0]`(bit25:10，Thumb 专用)、`T`(bit5，Thumb 状态)、`GE`(19:16)。`C` 的标志语义按操作类型不同：加法进位、减法"无借位"（`C=1` 表示无需借位，即 `a>=b`），移位时是最后移出的位——这是还原 `adds/subs` 链时最易反的地方。

Thumb 状态没有逐指令条件位，改用 IT 块：`IT{x{y{z}}}` 后跟最多 4 条指令，各自带条件后缀（`ITE`、`ITTT`、`ITEET` 等，后缀字母 `T`/`E` 按顺序对应 True/Else）。IT 指令编码 `0xBFXX`。对逆向的影响：**一条条形如 `moveq`/`addne` 的指令在 Thumb 下属于 IT 块，脱离上下文单独反汇编不合法**；线性扫描若从 IT 块中间开始必然错。

### Thumb / Thumb2 编码体系

三种编码宽度：16 位 Thumb-1（ARMv6-M 可用）、32 位 Thumb-2（ARMv7-M/A 起）、16 位 Thumb-2（新增 `cpsid`、`cbz/cbnz` 等）。

判断 32 位 Thumb 指令的规则是**双半字判据**：读 `h1`（前半字），若 `h1 >> 11` 属于 `0b11101`、`0b11110`、`0b11111` 三类，则为 32 位指令，还需读下一个半字 `h2`。具体：`h1 & 0xF800` ∈ {`0xE800`(11101), `0xF000`(11110), `0xF800`(11111)}。这条规则是写 Thumb 反汇编器的第一条守则，也是 objdump 错位的根源。

指令范围差异（对做 Cortex-M 固件至关重要）：ARMv6-M（Cortex-M0/M0+）**只有 Thumb-1 与极少数 32 位 `bl`**，没有 `it`（`0xBF00` 段在 M0 上是预留），没有 `udiv/sdiv`，没有 `cbz`；ARMv7-M（M3/M4）有完整 Thumb-2。同一条 `0xbf08` 在 M4 上是 `it eq`，在 M0 上是未定义——逆向 M0 固件时不能用 M4 的直觉。

`bl` 在 Thumb 下是两条 16 位半字拼成的 32 位指令（`11110 S imm10 / 11 J1 1 J2 imm11`），目标地址 = `PC + 4 + (sext(imm25) << 1)`，且最低位恒 0（状态由 `blx` 的 `H` 位决定）。`bx lr` 是 `4770`；`blx lr` 是 `47F0`；`mov pc, lr` 在旧代码里也有。

### PC 相对寻址与字面池

ARM 的 `PC`（`r15`）语义是**当前指令地址 + 8**（ARM 状态），Thumb 状态是**当前指令地址 + 4**。这个 +8/+4 是 ARM 逆向的第一杀手，几乎所有"地址算不对"都源于它：`ldr r0, [pc, #0x8]` 在 ARM 下加载的是 `当前+8+8` 处的字；在 Thumb 下 `ldr r0, [pc, #4]` 加载 `当前+4+4`。

编译器把不方便用立即数表达的常量（32 位浮点、字符串地址、跳转表）集中放在函数末尾的**字面池**。典型布局：

```
0x1000  e59f0014   ldr r0, [pc, #0x14]   ; r0 = [0x1000+8+0x14] = [0x101C]
...
0x101C  00001234   .word 0x1234          ; 字面池
```

识别方法：`ldr rX, [pc, #imm]` 且 imm 使目标落在本函数尾部附近（±4KB 内），且该处数据不符合指令编码规律。`ldr rX, =0xDEADBEEF` 伪指令即由此展开。字面池里的值可能是指针，指向 `.rodata` 字符串；反汇编器常把它错解为随机指令，必须手工 `dword` 标注。

跳转表（switch）也走 PC 相对：`add pc, pc, r0, lsl #2`（ARM，注意 +8 造成的表项偏移修正）或 `tbb [pc, r0]`（Thumb-2 字节表）/`tbh [pc, r0, lsl #1]`（半字表）。`tbb` 表项是偏移量而非绝对地址，目标 = `PC + 2*offset`。

### AAPCS 调用约定

参数：`r0–r3` 传前 4 个整数/指针，第 5 个起压栈（调用者清理，栈由调用者分配）；`s0–s15`（`d0–d7`）通过 VFP 传浮点参数，`r0/r1` 兼作返回；返回值 `r0`（64 位用 `r0:r1`，浮点 `s0/d0`）。`r4–r8`、`r10`、`r11` 为被调用者保存（callee-saved），`r9` 是平台相关（PIC 下常为 `sb`/静态基址，Android 上被保留），`r12`(`ip`) 是调用内临时（PLT 桩会用它），`r13`=`sp`，`r14`=`lr`，`r15`=`pc`。

栈必须 8 字节对齐（公共接口处），函数内部可达 4 字节。典型序言/尾声：

```
push {r4, r5, r11, lr}      ; 保存 callee-saved + lr
add  r11, sp, #8            ; 帧指针（可选，-fno-omit-frame-pointer 时）
sub  sp, sp, #0x18
...
add  sp, sp, #0x18
pop  {r4, r5, r11, pc}      ; 用 pop pc 返回，而非 bx lr
```

**`pop {..., pc}` 是 ARM 最常见返回形式**，头痛点是它同时恢复 `pc`——静态反汇编里看不到 `bx lr`，Xref 分析会断链。合成时把 `pop {..,pc}` 当成 `return`。

叶子函数可能完全不建栈帧（只 `push {r4,lr}` 都不用），直接 `bx lr` 返回；尾调用优化表现为 `pop {r4,lr}; bx rX` 或直接 `b target`（ARM 的 `b` 可跨函数跳，等同于尾调用）。

可变参数与 `va_list`：AAPCS 规定前 4 个参数在寄存器，`va_start` 需把 `r0–r3` 溢出到栈上构造连续参数区——见到 `push {r0,r1,r2,r3}` 紧跟 `add r?, sp, #...` 就是 variadic 函数序言（`printf` 包装常见）。

### 常见编译器模式与反汇编易错点

以下模式在 GCC/Clang `-O2` 下稳定出现（已验证于 arm-linux-gnueabihf-gcc 11/12）：

- **小整数除法**：`x/3` 编译为 `movw r3, #0xAAAB; movt r3, #0xAAAA; smull r2,r3,r0,r3; ... lsr/asr` 的魔数乘序列。识别魔数用"乘倒数"还原法，勿当普通算术。
- **`switch` 密集**：`sub r0, r0, #base; cmp r0, #N; bhi default; tbb [pc, r0]`（Thumb2）或 `ldr pc, [pc, r0, lsl #2]`（ARM）。
- **字符串比较循环**：`ldrb r3, [r1], #1; ldrb r2, [r0], #1; cmp r3, r2; beq loop; sub r0, r3, r2` ——后置索引（post-index）`[r1], #1` 是 ARM 特征，还原为 `*p++`。
- **`and/or/xor` 与移位合并**：`and r0, r0, #0xFF; orr r0, r0, r1, lsl #8` 是打包/解包位域的标准展开，配合 `ubfx/bfi`（ARMv7）出现时更直接。
- **`strex/ldrex` 原子序列**：`ldrex r0,[r1]; add r0,r0,#1; strex r2,r0,[r1]; cmp r2,#0; bne retry`——见到即知有并发/引用计数。
- **`__aeabi_*` 库调用**：`__aeabi_idiv`、`__aeabi_uidivmod`、`__aeabi_memcpy`、`__aeabi_ldivmod` 是 ABI 层的软除法/软 64 位运算入口。反汇编里看到 `bl __aeabi_idiv` 等价于看到 `/` 运算，比解读魔数乘法省力得多。

反汇编易错点清单（全部实际踩过）：

1. **模式错位**：Thumb 代码按 ARM 解，会得到语法合法但语义荒谬的指令（因为都能解码）。判据是"返回到函数入口的 `bl` 目标是否为奇数/是否落在已知 Thumb 函数上"。
2. **ARM 用 Thumb 解**：会立刻出现成片 `.word`/`undefined`，反而好发现。
3. **`ldr` 字面池未标注**：目标地址算出来指向指令中段。
4. **`pop {pc}` 断链**：函数调用图缺失大量边。
5. **IT 块脱离上下文**：单条 `moveq` 的 `cond` 依赖前一条 `IT`；用 `objdump -M force-thumb` 从函数首地址开始反汇编可缓解。
6. **BE32/BE8 混淆**：大端 ARM（如部分路由器）指令按 BE32（每 32 位字内字节序反转）存放，与 BE8（仅数据大端）不同；`objdump -EB` 默认按 BE8，若反汇编乱码需用 `-M big-endian` 手动并考虑 BE32 转换。

## 攻击链与解题流程

### Step 1 判定入口状态与模式混合情况

**目的**：确定应按 ARM 还是 Thumb 开始，避免全盘错位。
**命令**：

```bash
ENTRY=$(readelf -h chall | awk '/Entry/{print $4}')
echo "entry=$ENTRY"
arm-none-eabi-objdump -D -b binary --adjust-vma=0x$ENTRY \
  --start-address=0x$ENTRY --stop-address=$((0x$ENTRY+16)) chall
# 或用 capstone 直接试两种模式看哪边更"合理"（有 ret/bl 等）
python3 - <<'PY'
from capstone import *
d=open('chall','rb').read(); o=0x1000   # 按实际入口改
for mode,name in [(CS_MODE_ARM,'ARM'),(CS_MODE_THUMB,'THUMB')]:
    md=Cs(CS_ARCH_ARM, mode)
    print('---',name); [print(f'{i.address:08x} {i.mnemonic} {i.op_str}') for i in md.disasm(d[o:o+16], o)]
PY
```
**前提**：知道入口；ELF 直接读 `e_entry`，裸镜像看向量表。
**失败分支**：两种模式都能解出看似合理指令时，看 `bl` 目标：Thumb 目标的符号地址是奇数（`addr|1`），ARM 是偶数；也看函数首条是否为 `push {..,lr}` 的合法形式。

### Step 2 按符号/节区拆分 ARM 与 Thumb 函数

**目的**：混合模式二进制必须分段反汇编，否则必然错位。
**命令**：

```bash
readelf -sW chall | awk '$4=="FUNC"{print $2, $8}' | sort | head -50
# 逐个函数按其实际模式反汇编（脚本见下节）
grep -c 'push.*lr' dis_thumb.txt; grep -c 'stmdb.*sp!' dis_arm.txt
```
**前提**：有符号表；strip 过的二进制只能靠 `push/bx` 模式猜测。
**失败分支**：无符号时用"顺序扫描 + 合法性打分"：对每个候选起点分别按两种模式解 8 条指令，选不含 `undefined`/`svc` 异常的分支。这一步易错，`-M force-thumb` 全量反汇编配合人工切分往往更实际。

### Step 3 解析字面池与全局引用

**目的**：恢复常量、字符串指针与跳转表，这是读懂 ARM 逻辑的 80%。
**命令**：

```bash
# 找所有 PC 相对 ldr 及其目标
arm-none-eabi-objdump -d chall | grep -nE 'ldr\s+r[0-9]+,\s*\[pc' | head -40
python3 - <<'PY'
import re
# 简化：从 objdump 输出提取 ldr rX,[pc,#imm] 并算目标
for line in open('dis.txt', encoding='utf-8', errors='ignore'):
    m = re.match(r'\s*([0-9a-f]+):\s+\S+\s+ldr\s+(r\d+),\s*\[pc,\s*#(0x[0-9a-f]+|\d+)\]', line)
    if m:
        pc = int(m.group(1), 16); imm = int(m.group(2), 0)
        print(hex(pc), m.group(2), '->', hex(pc + 8 + imm), m.group(3))
PY
```
**前提**：Step 1/2 模式已定；Thumb 下把 `+8` 改为 `+4`。
**失败分支**：算出的目标不是 4 字节对齐或落在 `.text` 中段，说明模式错或该指令是 Thumb（改成 +4 重算）。

### Step 4 动态确认调用约定与数据流

**目的**：验证参数位置、`pop {pc}` 返回与原子序列行为。
**命令**：

```bash
qemu-arm -L /usr/arm-linux-gnueabihf -strace ./chall AAAA
qemu-arm -g 1234 ./chall & arm-linux-gnueabihf-gdb ./chall \
  -ex 'target remote :1234' -ex 'b *0x10a40' -ex c \
  -ex 'info registers r0 r1 r2 r3 sp lr pc cpsr'
# Cortex-M 固件
qemu-system-arm -machine lm3s6965evb -kernel fw.bin -nographic -s -S
```
**前提**：有 QEMU 与交叉 gdb；纯 Thumb 固件可用 `-machine microbit`/`lm3s6965evb`。
**失败分支**：`-strace` 无输出说明程序没走到 syscall（可能是裸机或早退）；换在 `main` 下断点看 `argc/argv`（`r0`/`r1`）。

### Step 5 还原算法并写脚本验证

**目的**：把校验逻辑固化为可跑脚本，验证候选 flag。
**命令**：

```python
# 例：ARM 上用 ubfx 抽取 6 位再查表的变换
import string
tab = bytes.fromhex("1a2b3c4d")     # 从字面池/rodata 抄出
cand = bytes(tab[(i*7 + 3) & 0x3f] for i in range(16))
print(cand)
```
**前提**：已确认为可逆或可暴力的运算；`ubfx` 立即数（`lsb`/`width`）在 ARMv7 上是独立编码，别与 `and+lsr` 混淆。
**失败分支**：结果不可打印时，排查顺序：字面池取的是 `当前+8` 还是 `当前+4`、`ldrb` vs `ldrsb`（有符号扩展会污染高位）、`uxtb/sxtb` 是否缺省。

## 常见变体与绕过

**变体一：ARM/Thumb 交错（interworking）。** 函数间用 `blx rX` 或 `bx rX` 切换状态，`rX` 的最低位是目标状态。混淆题会不断交错，使线性反汇编完全失效。应对：以函数为粒度分段，用符号低位或 `push` 模式判定；无符号时用 capstone 双模式试探。

**变体二：`pop {pc}` + 栈上返回地址伪造。** pwn 题中栈溢出直接覆盖 `pop {pc}` 恢复的 `pc`，无需 ROP gadget 链。逆向时看到 `pop {r4,pc}` 就要标注"可控返回"。

**变体三：BE32 固件。** 路由器/老设备大端 ARM，指令按 BE32 存放（字内字节反转）。`objdump -EB` 按 BE8 解会全乱。应对：先做 BE32 预转换（每 4 字节反转），再按 `-EL` 反汇编，或直接手写转换脚本（需实测确认）。

**变体四：`ldr pc, [pc, ...]` 跳转表 + `add pc, pc, r0, lsl #2`。** ARM 老式 switch，注意 `+8` 修正：表里存的是相对偏移且计算基准是 `pc+8`。手工还原时要对齐表项数。

**变体五：M-profile 无 MMU 的裸机校验。** Cortex-M 固件直接把 flag 存在 Flash 常量区，或在 `Reset_Handler` 里逐字节比较。应对：先找向量表拿 `sp`/`Reset`，再沿 `main` 找 `ldr r?, [pc, #...]` 指向的常量块。

**变体六：NEON/VFP 做变换。** `vld1.8 {d0}, [r0]!`、`veor q0`、`vadd.i8` 批量异或/加法，反汇编为标量太慢。应对：识别 `vld1/vst1` 与 `v???.i8` 指令族，按 SIMD 通道整体建模；`vmov` 在 NEON 与 VFP 核间搬数据时用 `vmov rX, sY` 形式。

**变体七：`svc` 直调与 EABI 系统调用号。** ARM EABI 下 syscall 号在 `r7`，参数 `r0–r6`，`svc #0` 触发。老的 OABI 用 `swi #0x900000|nr` 且号在 `r0` 之后的位置——两种混用是 CTF 混淆常用手法。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本/包名 | 用途 | 备注 |
| --- | --- | --- | --- |
| arm-linux-gnueabihf-binutils | 2.40+ | objdump/readelf/gdb（Linux EABI） | Debian: `binutils-arm-linux-gnueabihf` |
| arm-none-eabi-binutils | 2.40+ | 裸机/Cortex-M | Debian: `binutils-arm-none-eabi` |
| gcc-arm-linux-gnueabihf | 12+ | 生成对照反汇编 | 建立模式库，最有效 |
| qemu-user (`qemu-arm`) | 8.x | 动态执行 Linux 题 | 需 sysroot 的 `-L` |
| qemu-system-arm | 8.x | Cortex-M 固件 | `-machine lm3s6965evb`/`microbit` |
| Ghidra | 10.3+ | 反编译 | 需手工设 ARM/Thumb 与 Thumb 下的 `lr` 语义，仍是主力 |
| capstone (`pip install capstone`) | 5.x | 脚本化双模式解码 | `CS_MODE_ARM` / `CS_MODE_THUMB` |
| idd`/Binary Ninja | 最新 | 交互逆 | Thumb2 解码质量较好（需实测版本） |

**可复制脚本：ARM/Thumb 混合线性扫描器（16/32 位 Thumb 判据 + ARM 4 字节对齐）。**

```python
import sys
from capstone import *
d = open(sys.argv[1], "rb").read()
base = int(sys.argv[2], 16); mode = sys.argv[3] if len(sys.argv) > 3 else "thumb"
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if mode == "thumb" else CS_MODE_ARM)
md.detail = False
i = 0
while i + 1 < len(d):
    if mode == "thumb":
        h1 = int.from_bytes(d[i:i+2], "little")
        wide = (h1 & 0xF800) in (0xE800, 0xF000, 0xF800)
        n = 4 if wide else 2
    else:
        n = 4
    for ins in md.disasm(d[i:i+n], base + i):
        print(f"{ins.address:08x}  {ins.bytes.hex():8s} {ins.mnemonic}\t{ins.op_str}")
        break
    else:
        print(f"{base+i:08x}  {d[i:i+n].hex():8s} .word")
    i += n
```

**技巧：用编译器当活字典。** 对任何拿不准的编码，写一段 C 用交叉 gcc 编译再看，比查手册快：

```bash
cat > t.c <<'EOF'
int f(int a, int b){ return (a >> 3) ^ (b & 0x3f); }
EOF
arm-linux-gnueabihf-gcc -march=armv7-a -mthumb -O2 -S t.c -o -
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| ARM 模式 PC 当 `当前+4` | `ldr [pc]` 目标偏移 4 字节、常量错位 | ARM 是 `+8`，Thumb 是 `+4`；用已知字面池值反推校验 |
| Thumb 32 位判据漏用 | 线性扫描从 IT 块中间开始、大量 `.word` | 用 `(h1&0xF800) in {0xE800,0xF000,0xF800}` 判决式逐条推进 |
| 把 IT 块后缀当独立条件指令 | 单条 `moveq` 语法合法但上下文缺失 | 从函数首地址反汇编；`objdump -M force-thumb` |
| 认为 Thumb 指令都能条件执行 | 写出不存在的 `addne` 等 | Thumb 无逐指令条件位，只有 IT 块内 4 条 |
| `pop {pc}` 当数据操作 | 调用图缺边、函数"没有返回" | ARM 上 `pop {...,pc}` 即 `return`；LDM 到 pc 也是 |
| Cortex-M0 用 M4 语义解读 | 把 `0xBF08` 解成 `it eq` | M0 仅 Thumb-1，`it` 与 `cbz` 不可用；核对 `Tag_CPU_arch` |
| syscall 号寄存器搞错 | `-strace` 无预期输出 | EABI 用 `r7`，OABI 用 `swi` 立即数编码 |
| 80 位 `ldrd/strd` 未 4 字节对齐 | 运行时 SIGBUS / 值错半 | AAPCS 要求 `strd` 目标 4 字节对齐（v7 起 8 字节更稳） |
| 栈对齐假设 4 字节 | 调用 `printf` 类函数崩溃 | 公共接口处强制 8 字节，检查 `sub sp, sp, #N` 的 N |
| 混淆 `sb`/`r9` | PIC 代码全局变量全错 | `r9` 在 PIC 下是静态基址；检查 `add r9, pc, #...` 或 `movw/movt` 初始化 |
| 大端按 BE8 解 BE32 固件 | 全段乱码 | 每 4 字节反转后按 `-EL` 解；用已知 `bx lr` 位置校验 |

## 进阶方向

- **ARMv8-A 的 AArch32 与 PAC/BTI**：`pac`/`aut`/`bti` 指令在 AArch32 也有实现，逆向时 `pac` 混淆返回地址。
- **TrustZone（TZ）与 `smc`**：安全世界入口通过 `smc #0`，`SCR`/`SPSR` 与普通 `cpsr` 不同，固件题可能藏 flag 在 secure 侧（仅推测，需硬件或 QEMU 支持）。
- **Cortex-M 的 MPU 与 NVIC**：逆向链接脚本、看 `VTOR`/`SCB->VTOR` 重映射，理解中断分发。
- **Unicorn 模拟执行**：`unicorn` 引擎对 ARM/Thumb 支持好，适合写"执行到校验点再 dump 内存"的脚本，比手工还原快得多。
- **对比 Thumb2 与 AArch64 编码**：A64 去掉条件执行、PC 不再是通用寄存器，理解这一断代能避免把 A64 经验误用到 A32。

## 参考来源

1. ARM Architecture Reference Manual ARMv7-A and ARMv7-R edition — https://developer.arm.com/documentation/ddi0406/latest/（访问于 2026-12-05）
2. ARMv7-M Architecture Reference Manual — https://developer.arm.com/documentation/ddi0403/latest/（访问于 2026-12-05）
3. Procedure Call Standard for the Arm Architecture (AAPCS) — https://github.com/ARM-software/abi-aa（访问于 2026-12-05）
4. ARMv6-M Architecture Reference Manual — https://developer.arm.com/documentation/ddi0419/latest/（访问于 2026-12-05）
5. GNU Binutils ARM options (force-thumb/mthumb) — https://sourceware.org/binutils/docs/as/ARM-Options.html（访问于 2026-12-05）
6. Capstone Engine documentation — https://www.capstone-engine.org/lang_python.html（访问于 2026-12-05）
7. QEMU System emulation: Arm — https://www.qemu.org/docs/master/system/target-arm.html（访问于 2026-12-05）
8. Ghidra ARM processor module — https://github.com/NationalSecurityAgency/ghidra（访问于 2026-12-05）
