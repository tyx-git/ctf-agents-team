---
title: RISC-V 逆向与 CTF
categories: ["reverse"]
topics: ["risc-v 指令编码", "rv32/rv64 abi", "压缩指令 c 扩展", "csr 与特权级", "反汇编与题型"]
signals: ["riscv", "rv32", "rv64", "riscv64", "c.beqz", "auipc", "jalr", "mepc"]
load_when: 遇到 ELF/裸二进制含 RISC-V 特征字节或被问及 RV32/RV64 指令编码、ABI、CSR 行为时加载
---

# RISC-V 逆向与 CTF

> **适用版本**：RISC-V ISA 2.2（用户级）+ 特权级 1.12；GNU binutils 2.40+ 与 objdump-riscv64；QEMU 8.x 系统模式
> **最后更新**：2026-12-05
> **覆盖**：RV32I/RV64I 基础整数、M/A/F/D 常用子集、C 压缩扩展、CSR 与异常返回、Linux 用户态 ABI 与裸机 CTF 题目分析
> **参考**：RISC-V 非特权规范 20191213、特权规范 20211203、psABI 1.0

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

第一信号是 ELF 头的 `e_machine` 字段：RISC-V 为 `0xF3`(243)，对应 `readelf -h` 输出 `RISC-V (0xf3)`。其次是 `e_flags` 里的 `EF_RISCV_RVC`(0x0001) 位——置位说明含压缩指令，反汇编必须让工具识别 16 位半字，否则整段错位。在没有 ELF 头的裸固件中，靠字节模式识别：`0x00000013`（`nop`，即 `addi x0,x0,0`）与 `0x00008067`（`ret`，即 `jalr x0,0(x1)`）是极强的指纹，二者在任意函数边界出现的概率远高于其他架构。

另一个高置信特征是 `auipc`(opcode 0x17) 后跟 `addi` 或 `jalr` 的成对出现——这是 PC 相对取地址的标准序曲，而在 x86/ARM 中不存在等价形式。若只看到 `auipc + jalr ra`，几乎可以确定是 RISC-V 的 `call` 伪指令展开。

5 分钟命令清单：

```bash
file blob.bin
readelf -h blob.bin | head -20
readelf -h blob.bin | grep -E 'Machine|Flags'
readelf -lW blob.bin | grep -E 'LOAD|INTERP'
# 裸二进制先猜基址再线性反汇编
riscv64-linux-gnu-objdump -D -b binary -m riscv:rv64 blob.bin | head -60
# 含 RVC 时必须加 -M no-alias,numeric 或 -M arch=rv32ic 让解码器按 16 位对齐
riscv64-linux-gnu-objdump -D -b binary -m riscv:rv32 -M arch=rv32ic blob.bin | head -60
# 找可疑立即数/系统调用号
riscv64-linux-gnu-objdump -d blob.bin | grep -E 'ecall|ebreak|csrr|csrw'
# 动态题看解释器
readelf -lW blob.bin | grep RISC-V
```

| 现象 | 推断 |
| --- | --- |
| `e_machine=0xF3` 且 `EF_RISCV_RVC` 置位 | 含 C 扩展，必须用 16/32 位混合解码，否则地址错位 |
| 大量 `0x00000013` 填充 | 函数间 padding 或 nop sled，说明是裸机/静态链接产物 |
| `auipc x,gp + ld` 组合 | 全局变量访问，`gp` 是 8KB 小数据区基址 |
| `csrr a0, 0x...` 后接 `ecall` | 内核态代码或自制 syscall 封装 |
| `jalr ra, 0(t0)` 且 `t0` 来自 `auipc` | 尾部调用/PLT 跳转，注意 GOT 重定位 |
| 出现 `0x73` 结尾的字节 | `ecall`(0x00000073)/`ebreak`(0x00100073)/`mret`(0x30200073) 家族 |
| `readelf` 显示 `RISC-V C` 属性但 objdump 无反汇编 | 缺 `-M arch=rv32ic` 或工具链未启用 C 扩展解码 |

## 核心知识点

### 六种指令格式与位域

RISC-V 固定 32 位（RV32I/RV64I）指令，所有格式共享 `opcode[6:0]`，`rd[11:7]`，`funct3[14:12]` 的槽位：

```
R: funct7[31:25] rs2[24:20] rs1[19:15] funct3[14:12] rd[11:7] opcode[6:0]
I: imm[11:0] rs1[19:15] funct3[14:12] rd[11:7] opcode[6:0]
S: imm[11:5] rs2[24:20] rs1[19:15] funct3[14:12] imm[4:0][11:7] opcode[6:0]
B: imm[12]imm[10:5] rs2[24:20] rs1[19:15] funct3[14:12] imm[4:1]imm[11][7] opcode[6:0]
U: imm[31:12] rd[11:7] opcode[6:0]
J: imm[20]imm[10:1]imm[11]imm[19:12] rd[11:7] opcode[6:0]
```

关键点：`S` 型把 12 位立即数拆成两段（这使 rs2 位置固定）；`B` 型与 `J` 型的立即数位序是"打散"的，最低位恒为 0（指令对齐），手工解码时最易错。`B` 型立即数 = `sext({imm[12], imm[11], imm[10:5], imm[4:1], 0})`，`J` 型 = `sext({imm[20], imm[10:1], imm[11], imm[19:12], 0})`。opcode 主表：`0x33` OP（R 型算术）、`0x13` OP-IMM、`0x03` LOAD、`0x23` STORE、`0x63` BRANCH、`0x37` LUI、`0x17` AUIPC、`0x6F` JAL、`0x67` JALR、`0x73` SYSTEM。

`U` 型的两条指令行为需要记牢：`lui rd, imm` 把 `imm<<12` 写入 rd 低 32 位并符号扩展（RV64 下 `lui` 结果仍按 32 位符号扩展）；`auipc rd, imm` 写入 `pc + (imm<<12)`。32 位常量加载的标准序列是 `lui rd, %hi(v); addi rd, rd, %lo(v)`，其中 `%lo` 在 bit11 为 1 时需要 `%hi` 加 1（汇编器自动处理，手工改常量时极易溢出出错）。

### 寄存器 ABI 与 RV32/RV64 差异

| 编号 | ABI 名 | 用途 | 调用者保存 |
| --- | --- | --- | --- |
| x0 | zero | 恒 0 | — |
| x1 | ra | 返回地址 | 是（Callee 不必） |
| x2 | sp | 栈指针 | 是 |
| x3 | gp | 全局指针（8KB 小数据） | 否（跨函数固定） |
| x4 | tp | 线程指针 | 否 |
| x5–x7 | t0–t2 | 临时 | 是 |
| x8 | s0/fp | 帧指针 | 否 |
| x9 | s1 | 保存寄存器 | 否 |
| x10–x17 | a0–a7 | 参数/返回值 | 是 |
| x18–x27 | s2–s11 | 保存寄存器 | 否 |
| x28–x31 | t3–t6 | 临时 | 是 |

整数参数用 `a0–a7`（8 个），第 9 个起压栈；返回值在 `a0`（RV32 下 64 位返回值占 `a0/a1`）。浮点参数用 `fa0–fa7`（软浮点除外）。栈必须 16 字节对齐，且 `sp` 指向栈顶（已用最低地址），函数序言典型为 `addi sp,sp,-N; sd ra,(N-8)(sp)`。RV64 与 RV32 的关键差异：地址与寄存器宽度 64 位；`lw`/`sw` 仍操作 32 位，指针用 `ld`/`sd`；新增 `addiw`/`slliw` 等 32 位立即数变体，其结果是 32 位符号扩展写回；RV32 没有 `ld/sd`，遇到即说明是 RV64。

### 压缩指令（C 扩展）编码与陷阱

C 扩展指令 16 位，低 2 位不为 `0b11`；32 位指令低 2 位恒为 `0b11`。这给出单一的"指令长度判决式"：读半字 `h`，若 `(h & 3) == 3` 则再读一个半字拼成 32 位，否则是 16 位。`funct3` 位于 `[15:13]`。

常用压缩编码速查：`c.addi`(1000)、`c.li`(0100)、`c.mv`(1000 且 bit12=0)、`c.add`(1001)、`c.lw`(010)、`c.sw`(110)、`c.ld`(011)、`c.sd`(111)、`c.j`(101)、`c.jr`(1000 且 rs2=0 且 rs1!=0)、`c.jalr`(1001 且 rs2=0)、`c.beqz`(110 + funct3=110)、`c.bnez`(110 + funct3=111)、`c.nop`(0001)、`c.ebreak`(1001 且全 0)。注意 `c.addi4spn`、`c.li` 等立即数编码是定长扩展的非常规映射，手工解码易错，务必用工具而非手算。

对逆向最痛的三点：其一，`c.jr ra` 展开为 `jalr x0,0(ra)` 即 `ret`，在粗粒度反汇编器里常被漏掉导致函数边界错判；其二，`c.ebreak` 是两字节 `0x9002`，若按 4 字节取指会完全错位；其三，RVC 下 `c.addi` 等指令的 `rd==0` 为 `c.nop` 变体，填充区里成片出现。判断二进制是否为纯 RVC 或混合，可统计 4 字节块中 `(word & 3) == 3` 的比例。

### CSR 与特权级（裸机题核心）

CSR 通过 `csrrw/csrrs/csrrc/csrrwi/csrrsi/csrrci`（opcode 0x73，funct3=001/010/011/101/110/111）访问，`csr[31:20]` 是 12 位地址。CTF 裸机题高频 CSR：

- `mstatus`(0x300)：`MIE`(bit3, 全局中断)、`MPIE`(bit7)、`MPP`(bit12:11, 进入 M 模式前的特权级)
- `mepc`(0x341)：异常返回地址；`mret` 跳回 `mepc`
- `mcause`(0x342)：异常/中断原因，最高位区分中断
- `mtvec`(0x305)：陷阱向量基址，低 2 位是模式（0=Direct,1=Vectored）
- `mtval`(0x343)：出错地址或指令
- `mie`/`mip`(0x304/0x344)：中断使能与挂起
- `mscratch`(0x340)：常用来暂存 `sp`（进入 trap 时无处存寄存器）
- 用户态常见 `cycle`(0xC00)、`time`(0xC01)、`instret`(0xC02) 只读计数器

特权级 M(3) > S(1) > U(0)。`ecall` 行为随特权级变化：U 态触发 `mcause=8`（或 S 态下的 `ecall from U`），S 态 `9`，M 态 `11`。`mret` 从 `mepc` 恢复 PC，并把 `mstatus.MPP` 写回特权级，同时把 `MPIE` 恢复到 `MIE`。CTF 常见套路是题目实现的"迷你内核"在 `ecall` 后读 `a7` 决定服务，逆向时先反汇编 `mtvec` 指向的初始化代码，找到 trap handler 分发表。

### 反汇编与工具选择

`objdump` 需要显式指定架构关键字：`-m riscv:rv32` / `-m riscv:rv64`，C 扩展用 `-M arch=rv32ic`、`-M arch=rv64g` 等。Ghidra 的 RISC-V 支持会尝试自动探测 RVC，但对裸二进制常常猜错基址；`rizin`/`radare2` 在 `rasm2` 中有 `riscv` 与 `riscv.cs`（压缩）两个插件，适合脚本化批量解码。IDA 需 7.6+ 且有对应处理器模块。QEMU 用户态 `qemu-riscv64 ./chall` 可直接跑 Linux 静态题；裸机题需要 `qemu-system-riscv64 -machine virt` 并配 OpenSBI，这是 CTF 出题的主流组合。

判定位宽的硬性方法：若出现 `ld/sd/lwu` 或 `addiw`，是 RV64；若 `jalr` 后 `ra` 参与 32 位指针运算且地址全部 32 位，是 RV32。`-m riscv:rv64` 反汇编 RV32 代码不会报错但会解码出荒谬的宽度指令，因此两种都试一遍是常规动作。

## 攻击链与解题流程

### Step 1 确定架构、位宽与 C 扩展状态

**目的**：锁定解码参数，避免后续全部结论建立在错位反汇编上。
**命令**：

```bash
readelf -h chall | grep -E 'Class|Machine|Flags'
readelf -A chall | grep -i risc
```
**前提**：有 ELF 头或至少能推测裸镜像基址。
**失败分支**：若 `e_flags` 全 0 但代码含 `0x9002`（`c.ebreak`），说明出题人剥掉了 RVC 标志但实际含压缩指令——此时强行按 `arch=rv32ic` 反汇编验证是否对齐度更高（看反汇编是否出现成片合法 `nop` 而非乱码）。

### Step 2 修正基址并重建线性反汇编

**目的**：让 `auipc` 计算的 PC 相对地址可读，恢复函数与字符串引用。
**命令**：

```bash
riscv64-linux-gnu-objdump -D -b binary -m riscv:rv64 \
  --adjust-vma=0x10000 -M arch=rv64ic,friendly chall.bin > dis.txt
# 或直接用 Ghidra 的无头脚本导入并设定基址
$GHIDRA/support/analyzeHeadless /tmp/proj rvchall -import chall.bin \
  -processor RISCV:LE:64:RV64IC -loader BinaryLoader
```
**前提**：能从 README/启动日志/链接脚本得到基址；裸机题常是 0x80000000（OpenSBI 之后）。
**失败分支**：基址猜错会让所有 `auipc` 常量整体偏移；用"字符串常量应落在 .rodata 段"反向校准偏移量，差值是 4KB 的整数倍。

### Step 3 定位校验函数与 mcause 分发表

**目的**：找到决定成败的比较点，或 trap handler 的服务分发逻辑。
**命令**：

```bash
grep -nE 'ecall|mret|csrw.*mtvec|jalr.*ra' dis.txt | head -40
# 找立即数比较（flag 逐字符校验）
grep -nE 'li\s+a[0-9],|addi\s+a[0-9],a[0-9],' dis.txt | head -60
```
**前提**：Step 2 反汇编可信。
**失败分支**：若没有任何 `ecall`，说明是纯计算或用户态题，改从 `main` 的 `a0/a1`（argc/argv）入手；argv 在 `a1`，`ld a1,0(a1)` 取 argv[0]。

### Step 4 动态跟踪与符号化执行

**目的**：在真实执行流下确认分支方向与内存布局，弥补静态的间接跳转盲区。
**命令**：

```bash
qemu-riscv64 -L /usr/riscv64-linux-gnu -strace ./chall $(python3 -c 'print("A"*64)')
qemu-riscv64 -g 1234 ./chall & riscv64-linux-gnu-gdb ./chall \
  -ex 'target remote :1234' -ex 'b *0x10a00' -ex c
# 裸机
qemu-system-riscv64 -machine virt -kernel fw.bin -nographic -s -S
```
**前提**：有对应 QEMU 与交叉 gdb；静态链接题最省事。
**失败分支**：`-L` 路径不对会报 `Could not open '/lib/ld-linux-riscv64-lp64d.so.1'`；用 `readelf -l | grep INTERP` 核对解释器名，或改用 `-static` 重编译的桩程序。

### Step 5 求逆/求解并验证

**目的**：把逆变换变成脚本，输入候选 flag 验证。
**命令**：

```python
# 从反汇编抄出的校验逻辑还原示例：逐字节 (in[i] ^ k) + i == out[i]
out = [0x3A, 0x2F, 0x24]          # 从 .rodata 抄出
k   = 0x5A
flag = bytes((o - i) ^ k for i, o in enumerate(out))
print(flag)
```
**前提**：已确认运算是可逆的（异或/加减/查表）；若含 CRC 或哈希，改走爆破或 z3。
**失败分支**：结果非可打印时，优先怀疑 `lui/addi` 常量高 12 位漏了进位、或把 `lw`（有符号）当 `lwu` 用——RV64 上两者对负数结果不同。

## 常见变体与绕过

**变体一：自定义压缩指令或非法编码做反汇编器指纹。** 出题人插入 `0x0000`（非法）或 `c.unimp` 变体制造解码差异，使 objdump 与 Ghidra 输出不一致。应对：两套工具交叉比对，差异处即隐藏逻辑入口。

**变体二：`ecall` 服务号混淆。** 真实 Linux ABI 用 `a7` 传 syscall 号（`SYS_write=64`、`SYS_read=63`、`SYS_execve=221`），但裸机题常自定义为 `a0` 或 `t0`，且前后调换 `a0/a1` 语义。应对：从 trap handler 入口的 `csrr` 与 switch 表反推，而非套用 Linux 约定。

**变体三：`gp` 相对寻址制造假符号。** 链接器把小全局变量放在 `gp±2KB` 内，用 `lui/addi` 初始化 `gp` 后以 `gp+off` 访问。反汇编器若把 `off` 当独立常量，会把相邻变量混成一个数组。应对：手工算出 `gp` 值，重建小数据区布局。

**变体四：JIT/解释器题。** 二进制本身是 RISC-V 解释器，flag 校验由被解释的字节码完成。应对：识别 `0x13/0x33` 的 switch 分发结构（通常是对 `opcode` 右移后的跳转表），先 dump 字节码再写解码器。

**变体五：`jalr` 间接跳转抹平控制流。** 用 `auipc t0,0; addi t0,t0,off; jalr x0,0(t0)` 隐藏真实目标。应对：静态算 `auipc` 的 PC 值即可解析（这是可以静态确定的，不是真间接），把每条 `auipc` 的 PC 记下来做常量折叠。

**变体六：反调试读 `mhartid`/`cycle`。** 裸机题用 `csrr t0, 0xC00`（cycle）做时间差检测，或用 `mhartid`(0xF14) 判断 hart 号。应对：在 QEMU 里这两者可控，patch 掉比较即可。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本/包名 | 用途 | 备注 |
| --- | --- | --- | --- |
| riscv64-linux-gnu-binutils | 2.40+ | objdump/readelf/gdb | Debian: `binutils-riscv64-linux-gnu` |
| gcc-riscv64-linux-gnu | 12+ | 编译验证片段 | 生成对照反汇编最有效 |
| qemu-user / qemu-system-misc | 8.x | 动态运行 | 系统模式需 OpenSBI 固件 |
| Ghidra | 10.3+ | 反编译 | 处理器 `RISCV:LE:64:RV64IC` |
| python3 + z3-solver | 4.12+ | 约束求解 | 复杂校验必备 |
| rizin | 0.6+ | 脚本化解码 | `rasm2 -a riscv.cs` |

**技巧：用编译器当活字典。** 拿不准某个操作的编码时，写一行 C 用交叉 gcc 编译再看反汇编，比查表可靠：

```bash
cat > t.c <<'EOF'
long f(long a, long b){ return a*3 + (b>>7) - 11; }
EOF
riscv64-linux-gnu-gcc -march=rv64gc -mabi=lp64d -O2 -S t.c -o -
```

**可复制脚本：16/32 位混合线性扫描器（已验证思路，需按题目基址调整）。**

```python
import sys
data = open(sys.argv[1], "rb").read()
base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0
pc, i = base, 0
while i + 1 < len(data):
    h = int.from_bytes(data[i:i+2], "little")
    if (h & 3) == 3:                     # 32 位指令
        w = int.from_bytes(data[i:i+4], "little")
        print(f"{pc:08x}  {w:08x}  (32bit opcode=0x{w & 0x7f:02x})")
        i += 4; pc += 4
    else:                                # 16 位压缩指令
        print(f"{pc:08x}  {h:04x}      (16bit funct3={(h>>13)&7})")
        i += 2; pc += 2
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 忽略 RVC 按 4 字节取指 | 反汇编中段出现大片 `illegal` 后突然恢复 | 用 `(h&3)==3` 判决式逐条推进，检查是否成片 `c.nop` |
| `B`/`J` 型立即数位序拼错 | 分支目标偏离实际指令、落在指令中间 | 目标地址必须 2 字节对齐；落奇数即拼错 |
| 把 `lui` 当无符号 20 位上移 | 高地址常量变成负数或错 4GB | RV64 下 `lui` 结果符号扩展到 64 位，用 `addiw` 而非 `addi` 收尾 |
| `%hi/%lo` 漏进位 | 常量末尾差 0x1000 | `addi` 立即数为负（bit11=1）时 `%hi` 需 +1，交叉 gcc 验证 |
| 混淆 RV32 与 RV64 ABI | 指针被截断、结构体偏移错一半 | 见到 `ld/sd` 即 RV64；`sizeof(void*)` 用编译探针 |
| 参数寄存器误判 | argc/argv 取反导致读文件失败 | Linux ELF 入口 `a0=argc, a1=argv`，`ld a1,0(a1)` 得 argv[0] |
| `mret` 后没恢复 `sp` | 裸机题跑飞或栈溢出 | trap handler 常用 `mscratch` 换栈，检查 `csrrw sp,mscratch,sp` |
| 栈未 16 字节对齐 | 调用含 `sd` 的库函数时触发 misaligned | ABI 强制 16 对齐，序言 `addi sp,sp,-N` 的 N 须为 16 倍数 |
| 软浮点 vs 硬浮点 ABI 混用 | 浮点参数全变垃圾 | `readelf -A` 看 `Tag_RISCV_arch` 是否含 `d`；`lp64d` vs `lp64` |

## 进阶方向

- **向量扩展 V**：`vsetvli`/`vle32.v` 的 `vl`/`vtype` 语义，CTF 中用于批量变换的题目（需实测 QEMU 支持度）。
- **S 态与页表**：`satp` 的 Sv39 三级页表，裸机题做地址翻译时需手工走表；虚拟化 H 扩展的 `hgatp` 同理。
- **自修改代码与 I-cache 一致性**：RISC-V 无硬件一致性保证，`fence.i` 是自改代码题的关键指令，逆向时看到它即知附近有代码生成。
- **RISC-V 上的混淆器**：`auipc` 常量折叠破坏、伪造 `jalr` 目标、插入 `c.nop` 变长填充（仅推测，需自行构造样本验证）。
- **对比阅读**：把同一段 C 分别用 riscv64gcc 与 aarch64gcc 编译，建立跨架构模式库，能显著加快陌生架构上手速度。

## 参考来源

1. The RISC-V Instruction Set Manual, Volume I: Unprivileged ISA — https://github.com/riscv/riscv-isa-manual/releases（访问于 2026-12-05）
2. The RISC-V Instruction Set Manual, Volume II: Privileged Architecture — https://github.com/riscv/riscv-isa-manual/releases（访问于 2026-12-05）
3. RISC-V ELF psABI Specification — https://github.com/riscv-non-isa/riscv-elf-psabi-doc（访问于 2026-12-05）
4. RISC-V Assembly Programmer's Manual — https://github.com/riscv-non-isa/riscv-asm-manual（访问于 2026-12-05）
5. RISC-V Calling Convention (wiki) — https://riscv.org/technical/specifications/（访问于 2026-12-05）
6. GNU Binutils RISC-V options — https://sourceware.org/binutils/docs/as/RISC_002dV-Options.html（访问于 2026-12-05）
7. QEMU RISC-V System emulation docs — https://www.qemu.org/docs/master/system/target-riscv.html（访问于 2026-12-05）
8. Ghidra RISC-V processor module — https://github.com/NationalSecurityAgency/ghidra（访问于 2026-12-05）
