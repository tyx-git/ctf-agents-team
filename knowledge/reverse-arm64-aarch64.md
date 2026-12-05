---
title: AArch64 逆向工程速查
categories: ["reverse"]
topics: ["AArch64", "ARM64", "定长指令", "PAC/BTI", "编译器模式"]
signals: ["aarch64", "arm64", "adrp", "paciasp", "ldr literal", "blr"]
load_when: 拿到 aarch64/arm64 ELF 或 iOS/macOS 二进制，需要看反汇编、还原控制流或处理指针签名时
---

# AArch64 逆向工程速查

> **适用版本**：ARMv8-A / ARMv8.1-A ~ ARMv9-A（含 v8.3 PAuth、v8.5 BTI/MTE）；工具链 binutils 2.34+、LLVM 12+、Ghidra 10.3+、IDA 7.5+
> **最后更新**：2026-12-05
> **覆盖**：定长指令编码、PC 相对寻址、寄存器与 SIMD 视图、PAC/BTI 对逆向的干扰、switch 跳表与虚调用等常见编译器模式
> **参考**：ARM A64 指令集手册（DDI0487）、AAPCS64、LLVM AArch64 后端源码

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

第一信号：`readelf -h` 的 `Machine: AArch64`，或 `file` 输出 `ELF 64-bit LSB pie executable, ARM aarch64`。若为 Mach-O，则看 `cputype 0x0100000C`。

5 分钟命令清单：

```bash
file ./target
readelf -h ./target | grep -E 'Machine|Type|Entry'
readelf -lW ./target | sed -n '1,40p'
readelf -sW ./target | grep -E ' (FUNC|OBJECT) ' | head -40
readelf -dW ./target | grep -E 'BIND_NOW|FLAGS'
objdump -d --no-show-raw-insn ./target | head -80
readelf -n ./target            # 看 GNU_PROPERTY_AARCH64_FEATURE_1_AND (BTI/PAC)
readelf --notes ./target | grep -i -E 'bti|pac'   # 发行版是否声明了 BTI/PAC
```

| 现象 | 推断 |
| --- | --- |
| 每条指令 4 字节、地址恒为 4 的倍数 | AArch64，A64 定长编码，无 Thumb 混排 |
| 大量 `adrp xN, 0x...` + `add xN, xN, #imm` | 典型 PIC 全局变量 / 字符串地址计算 |
| 函数首尾出现 `paciasp` / `autiasp` | 启用指针认证（v8.3+），返回地址被签名 |
| 函数入口是 `bti c`，间接跳转前有 `bti j/jc` | 启用 BTI 分支目标识别 |
| `ldr x8, [x0]` 后紧跟 `ldr x8, [x8, #0x18]` 再 `blr x8` | C++ 虚函数调用（vtable 偏移 0x18 = 第 3 个虚槽） |
| 出现 `br xN` 且前方有 `ldrb wN, [xN, xM]` / `ldrsw` | switch 跳表（字节偏移表或 4 字节偏移表） |
| `svc #0` 且 `x8` 装入了小立即数 | Linux 系统调用号（x8=64 write、x8=221 execve） |
| `ret` 前只有 `ldp x29, x30, [sp], #0x20` | 标准帧恢复，未被 PAC 保护 |

补一条判据：x86 混淆器/加壳器移植品常见 `stp`/`ldp` 成对出现且偏移是 16 的倍数，可作为确认"这是编译器产物而非手写汇编"的旁证。

## 核心知识点

### 1. 定长 32 位编码与字段布局

A64 所有指令都是 32 位、4 字节对齐，**不存在 Thumb/ARM 状态切换**，这让线性反汇编几乎不会跑飞——唯一的例外是内嵌数据字（literal pool、跳表）被误当指令。主要字段区：

- bit[31:25] / bit[28:25]：`op0`（指令大类），bit[31:21] 细分 `op1`。
- `Rd` 恒在 bit[4:0]，`Rn` 在 bit[9:5]，`Rm` 在 bit[20:16]。
- 立即数：`imm12` 在 bit[21:10]，`imm9` 在 bit[20:12]，`imm19` 在 bit[23:5]，`imm26` 在 bit[25:0]。

判定示例（已验证）：`0xD503233F` = `paciasp`，`0xD50323BF` = `autiasp`，`0xD65F03C0` = `ret`，`0xD503201F` = `nop`。这四个常量足以在二进制里做"函数边界"启发式扫描。

### 2. ADR / ADRP 与 PC 相对寻址全景

| 指令 | 编码特征 | 范围 | 语义 |
| --- | --- | --- | --- |
| `ADR Xd, label` | op=0，immlo=bit[30:29]，immhi=bit[23:5] | ±1MB | `Xd = PC + sign_extend(immhi:immlo)` |
| `ADRP Xd, page` | op=1，同上字段 | ±4GB | `Xd = (PC & ~0xFFF) + (imm << 12)` |
| `LDR Xt, label` | opc=bit[31:30]，imm19=bit[23:5] | ±1MB | 字面量加载，常用于常量池 |
| `B/BL` | imm26 | ±128MB | 直接跳转/调用 |
| `B.cond` / `CBZ` | imm19 | ±1MB | 条件跳转 |
| `TBZ/TBNZ` | imm14=bit[18:5] | ±32KB | 位测试跳转 |

关键细节（已验证）：ADRP 的结果是**页基址**，不是页内地址，所以编译器必然紧跟 `ADD Xd, Xd, #imm12`（或 `LDR Xt, [Xd, #imm12]`）。逆向时把 `ADRP+ADD` 合并成一条"绝对地址"，IDA/Ghidra 会自动做，脚本里要手动合并，否则会算出 `0x...000` 这种一眼假的地址。

反例（需实测）：`ADRP Xd, #0` 单独出现且后面不是 ADD，可能是 `__ehdr_start` 之类的链接器符号引用，也可能是被优化掉的空地址计算，不要强行合并。

### 3. 寄存器、调用约定与栈帧

- `X0-X7` 传参，`X0` 返回值，`X8` 间接返回结构体地址 / Linux syscall 号，`X9-X15` 调用者保存，`X16/X17`（IP0/IP1）链接器暂存，`X18` 平台保留（Darwin 上是 TSD 基址），`X19-X28` 被调用者保存，`X29` 帧指针，`X30` 链接寄存器，`SP` 独立且必须 16 字节对齐，`XZR/WZR` 为零寄存器（读恒 0，写丢弃）。
- 写 `Wn` 会**零扩展**到 `Xn` 的高 32 位，这是把 `int` 存进 `long` 的免费符号扩展修正，逆向时看到 `mov w0, w0` 不要当成废指令，它常常是把 32 位值规范化为 64 位。
- 典型序言（已验证）：

```asm
stp x29, x30, [sp, #-0x20]!   ; 前索引，sp -= 0x20，存 fp/lr
mov x29, sp
str  x19, [sp, #0x10]
sub  sp, sp, #0x30
```

典型尾声：`ldp x29, x30, [sp], #0x20` + `ret`；或 `ldp x19, x20, [sp], #0x10` 后接 `ret`。栈上传参超过 8 个整型参数时，第 9 个参数在 `[sp]`，且**调用点不会自动分配**，由调用者在 `bl` 前 `sub sp` 预留。

### 4. SIMD / NEON 视图与向量化识别

`V0-V31` 是 128 位向量寄存器，按元素宽度有别名：`Qn`(128)、`Dn`(64)、`Sn`(32)、`Hn`(16)、`Bn`(8)。`Vn.4S`、`Vn.16B`、`Vn.2D` 是"排列说明符"，反汇编里必须带。要点：

- `ld1 {v0.16b}, [x0]` / `st1`：结构加载存储，`ld1 {v0.4s, v1.4s}, [x0], #32` 一次搬 32 字节并后索引。
- `add v0.4s, v1.4s, v2.4s`：4 路 32 位并行加；`addv s0, v1.4s`：水平归约（常用于 strlen/校验和）。
- `fmla v0.4s, v1.4s, v2.s[0]`：带广播的乘加，是矩阵/哈希的典型痕迹。
- `cmeq`/`cmgt`/`tbl`/`ushr`：比较与查表；`tbl v0.16b, {v1.16b}, v2.16b` 做 16 字节 S-box 置换，见到它先怀疑 AES/SM4 之类的实现（需实测确认密钥调度）。

### 5. PAC 与 BTI 对逆向的干扰

- **PAC（v8.3+）**：`paciasp`/`pacibsp` 对 `x30` 用 SP 作 modifier 签名，`autiasp` 验证；失败则 `x30` 被"投毒"（保留高位），`ret` 会跳到非法地址。指令形态：`PACIA Xd, Xn`、`AUTIA`、`PACIZA`（modifier 为 0）、`XPACI`/`XPACD`（去掉签名位）。`paciasp` = HINT 空间编码 `0xD503233F`（已验证）。
- 逆向影响：**函数边界判断不能只看 `ret` 前的 `ldp`**，PAC 序言里 `x30` 已经被签名，动态调试时在 `ret` 处下断点会看到高位被污染的返回地址，这是正常的。
- **BTI（v8.5）**：`bti c/j/jc` 是 landing pad，编码在 HINT 空间（`0xD503245F` 等）。开启后间接分支只能落到 `bti j` 标记处，所以**给二进制打补丁插入新代码块时必须保留/添加 bti**，否则在支持 BTI 的 CPU 上直接 SIGILL。
- 静态绕过（用于 CTF/研究）：把 `paciasp`/`autiasp` 的 4 字节改成 `nop`（`0xD503201F`）；把 `bti` 改为 `nop` 只在**关闭该进程 BTI 强制**时有效（Linux 需 `prctl(PR_MTE_TCF_NONE)` 之类，或整个镜像未声明 GNU property）。
- 注意：**仅推测**——R DP/指针签名不改变控制流语义，很多 CTF 题干脆不启用；遇到 `.note.gnu.property` 里有 `AARCH64_FEATURE_1_BTI` 才需要真正处理。

### 6. 常见编译器模式：switch 跳表与虚调用

**switch 跳表（字节偏移表，已验证）**：

```asm
cmp  w0, #6
b.hi .default
adrp x1, .LJTI0
add  x1, x1, :lo12:.LJTI0
ldrb w2, [x1, w0, uxtw]      ; 取 1 字节偏移
adr  x1, .LBB0_2
add  x1, x1, w2, sxtb        ; 基址 + 有符号字节偏移
br   x1
.LJTI0:
.byte 0x20, 0x28, 0x30, ...  ; 相对 .LBB0_2 的偏移
```

**switch 跳表（4 字节表，常见于 -O2 大 case）**：`ldrsw x2, [x1, w0, uxtw #2]` + `add x1, x1, x2` + `br x1`。表项是相对表基址的 32 位有符号偏移。

**虚调用**：`ldr x8, [x0]`（取 vptr）→ `ldr x8, [x8, #0x18]`（取第 3 槽）→ `blr x8`。Itanium C++ ABI 下 vtable 头两个槽是 offset-to-top 与 typeinfo，所以**第一个用户虚函数在 +0x10**，`+0x18` 是第二个。

**PLT 桩**：`adrp x16, page; ldr x17, [x16, #off]; add x16, x16, #off; br x17`，`x16` 指向 GOT 槽本身，这是 lazy binding 的桩；`-Wl,-z,now` 时通常退化为 `adrp/add/br` 直跳。

## 攻击链与解题流程

### Step 1 分类与基线

**目的**：确定是 ELF 还是 Mach-O、是否 PIE、是否 strip，决定后续用静态还是动态为主。
**命令**：

```bash
readelf -h ./t; readelf -lW ./t | grep -E 'LOAD|GNU_RELRO'; readelf -sW ./t | wc -l
```

**前提**：有文件读权限；无 `readelf` 时用 `llvm-readobj --file-headers`。
**失败分支**：若 `readelf` 报 `Not an ELF file`，改用 `file`+`xxd` 确认是否是裸 `.bin`（见 STM32 文档）或 Mach-O（用 `otool -l`）。

### Step 2 反汇编与符号恢复

**目的**：拿到可读指令流并把 `ADRP+ADD` 折成绝对地址。
**命令**：

```bash
objdump -d --no-show-raw-insn -M no-aliases ./t > t.asm
# Ghidra 无头分析，输出伪 C 供人工核对
analyzeHeadless /tmp/gh proj -import ./t -postScript PrintC.java -deleteProject
```

**前提**：Ghidra 需要能识别 AArch64 语言定义（默认自带 `AARCH64:LE:64:v8A`）。
**失败分支**：若 Ghidra 把 literal pool 误识别成代码，用 `-processor AARCH64:LE:64:v8A` 显式指定，并手工在 `Disassemble` 里清除 `.word` 区域；IDA 则用 `Edit > Undefine` 后重新 `C`。

### Step 3 定位关键判定

**目的**：找到输入校验、flag 比较、密码分支。
**命令**：

```bash
strings -a -t x ./t | grep -iE 'flag|pass|correct|wrong|nope'
# 交叉引用：Ghidra 里对字符串地址做 References；命令行可用
objdump -d ./t | grep -n -B2 -A6 'adrp.*0x'   # 粗筛，配合符号表更快
```

**前提**：字符串未被加密/压缩；否则先看 `.rodata` 熵值。
**失败分支**：字符串被 XOR 混淆时，转为在 `main` 附近找 `bl` 到解码函数的调用，用动态断点 dump 解码后缓冲区。

### Step 4 动态验证

**目的**：确认静态推断的寄存器/分支值与实际一致。
**命令**：

```bash
qemu-aarch64 -L /usr/aarch64-linux-gnu -g 1234 ./t   # 交叉环境
gdb-multiarch -q ./t -ex 'target remote :1234' -ex 'b *0x4007a0' -ex c
```

**前提**：本机 x86 需 `qemu-user-static` 与 aarch64 sysroot；真机/容器内则直接 `gdb`。
**失败分支**：`qemu: uncaught target signal 11` 常见于用了未实现的 syscall 或依赖 `/proc`，此时改用 Docker `--platform linux/arm64` 下的原生 gdb。

### Step 5 还原算法并写求解器

**目的**：把校验逻辑变成可离线复现的脚本，产出 flag。
**命令**：用 `capstone` 反汇编片段确认编码，再按语义重写为 Python；对逐字节比较的题直接 dump 比较表。
**前提**：需要 `pip install capstone pwntools`。
**失败分支**：若校验是分支无关的哈希（如自实现 SHA），优先在动态里 hook 输入缓冲区（`b *(base+off)` + `x/64bx $x0`），而不是硬逆。

## 常见变体与绕过

- **函数指针表**：`.data.rel.ro` 里连续 8 字节函数地址，逆向时按 `ldr x8, [x1, x0, lsl #3]; blr x8` 模式还原成状态机。
- **`br` 到计算地址的混淆**：`add x1, x1, x2; br x1`，其中 `x2` 来自 `eor`/`mul` 链；用符号执行（angr + `SimProcedure`）比手算快。
- **`paciasp` + `autiasp` 缺失**：说明该函数不用 LR 签名但可能用 `paciza` 保护局部指针，别误判为普通函数。
- **`-fpatchable-function-entry`**：函数前有 4/8 字节的 `nop` 占位，热补丁框架用，逆向时可跳过。
- **big-endian AArch64（aarch64_be）**：极少见，`readelf -h` 的 `Data:` 为 `2's complement, big endian`，反汇编要加 `-EB`。
- **ILP32 ABI（aarch64_ilp32）**：指针 4 字节、`x` 寄存器仍 64 位但 ABI 按 32 位传参，见到 `ldr w0` 存取指针即怀疑（需实测）。
- **PAC 混淆过的 vtable**：`.data.rel.ro` 里函数指针高位带签名，ida 显示为 `0x...` 非法地址，需 `XPACI` 或按 48 位掩码还原（`addr & 0x0000FFFFFFFFFFFF`）。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| binutils (aarch64-linux-gnu) | 2.38+ | `objdump`/`readelf`/`objcopy` |
| LLVM | 14+ | `llvm-objdump --no-show-raw-insn`，ARM 后端更稳 |
| Ghidra | 10.3+ | 反编译，AARCH64 语言定义 |
| IDA Pro | 7.5+ | 商业，PAC/BTI 识别较好 |
| capstone | 5.x | 脚本化反汇编 |
| pwntools | 4.11+ | `pwn.asm`/`pwn.disasm`，AArch64 汇编器 |
| qemu-user-static | 7.x | 无真机跑 aarch64 ELF |

### 模板一：ADRP+ADD 折叠为绝对地址

```python
import re, subprocess
asm = subprocess.run(["objdump","-d","--no-show-raw-insn","./t"],
                     capture_output=True, text=True).stdout.splitlines()
pend = {}
for ln in asm:
    m = re.search(r"^\s*([0-9a-f]+):\s+adrp\s+x(\d+), 0x([0-9a-f]+)", ln)
    if m:
        pend[int(m.group(2))] = int(m.group(3), 16); continue
    m = re.search(r"^\s*([0-9a-f]+):\s+add\s+x(\d+), x(\d+), #0x([0-9a-f]+)", ln)
    if m and int(m.group(3)) in pend:
        print(f"{m.group(1)}: x{m.group(2)} = 0x{pend[int(m.group(3))] + int(m.group(4),16):x}")
```

### 模板二：函数边界扫描（PAC/BTI 感知）

```python
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
CODE = open("./t","rb").read()
BASE = 0x400000
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
HINTS = {0xD503233F:"paciasp", 0xD50323BF:"autiasp",
         0xD503245F:"bti c",  0xD65F03C0:"ret"}
for off in range(0, len(CODE)-4, 4):
    w = int.from_bytes(CODE[off:off+4], "little")
    if w in HINTS:
        print(hex(BASE+off), HINTS[w])
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 ADRP 当成最终地址 | 解出的字符串地址形如 `0x41f000`，读出来全是 0 | 检查下一条是否 `add xN, xN, #imm`，合并后再 deref |
| 忘记 W 写零扩展 | 明明 `mov w0, #1` 后 `ret`，调用者却拿到 `0x...0001` 高位垃圾 | `gdb` 里 `p $x0` 对比 `p $w0` |
| 把 literal pool 当代码 | 反汇编出现 `udf #0x...` 或非法 `ldr` 变体 | 用 `objdump --section=.text` 限定，或看数据是否 4 字节对齐且值像地址 |
| PAC 签名地址直接比对 | `ret` 跳到 `0x00...` 非法地址 | 断在 `autiasp` 后看 `x30`；必要时打 `nop` 补丁 |
| 栈未 16 字节对齐 | `qemu`/真机 SIGBUS，`sp=0x...8` | `gdb` 里 `p $sp % 16`，检查序言是否 `sub sp, sp, #8` |
| 混淆 `svc #0` 的调用号寄存器 | 以为是 `x0`，实际 Linux 用 `x8` | `strace -f` 或断在 `svc` 看 `x8` 值 |
| vtable 偏移算错 0x8 | 逆出的虚函数调用落到 `typeinfo`，行为诡异 | 记住 Itanium ABI 头两槽，首个用户槽在 `+0x10` |
| 误把 `bti c` 当 `nop` 打补丁 | 在启用 BTI 的内核上 `SIGILL` | `readelf -n` 查 `FEATURE_1_BTI`；真机复现一次 |

## 进阶方向

- 用 `angr` + `claripy` 对 AArch64 校验函数做符号执行，重点处理 `adrp` 的页基址语义（需要 `archinfo` 的 AArch64 支持，已验证可用但对 PAC 指令无模型）。
- 研究 MTE（v8.5）：`irg`/`addg`/`stg`/`ldg` 与 tag 检查，对堆溢出题的利用链有直接影响。
- 对比 LLVM 与 GCC 在同一源码上的 switch 降级策略（`-O2` 字节表 vs `-O3` 二分树），建立模式库。
- 恶意样本方向：AArch64 macOS/iOS 的 `__TEXT` 加密、`LC_ENCRYPTION_INFO_64`、以及 `ptrauth` 指令在 Objective-C `objc_msgSend` 桩里的使用。
- 用 `qemu-user` + `gdb-multiarch` 做半自动 trace（`record full` 不支持时改用 `rr` 的 aarch64 分支，需实测）。

## 参考来源

1. Arm Architecture Reference Manual for A-profile (DDI 0487) — https://developer.arm.com/documentation/ddi0487/latest/（访问于 2026-12-05）
2. ARM A64 ISA 指令编码速查（Stanford CS140e 讲义） — https://cs140e.sergio.bz/docs/ARMv8-A-Reference-Manual.pdf（访问于 2026-12-05）
3. Procedure Call Standard for the Arm 64-bit Architecture (AAPCS64) — https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst（访问于 2026-12-05）
4. Pointer Authentication 代码示例（ARM 官方博客） — https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog（访问于 2026-12-05）
5. BTI 与 PAC 的 GNU property 说明（binutils 文档） — https://sourceware.org/binutils/docs/ld/Options.html（访问于 2026-12-05）
6. LLVM AArch64 后端源码（指令选择与跳表降级） — https://github.com/llvm/llvm-project/tree/main/llvm/lib/Target/AArch64（访问于 2026-12-05）
7. Capstone AArch64 反汇编示例 — https://github.com/capstone-engine/capstone/tree/master/suite（访问于 2026-12-05）
8. Ghidra AARCH64 处理器模块文档 — https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/AARCH64（访问于 2026-12-05）
9. Itanium C++ ABI（vtable 布局与虚调用约定） — https://itanium-cxx-abi.github.io/cxx-abi/abi.html（访问于 2026-12-05）
