---
title: 8051 单片机固件逆向与反汇编
categories: ["reverse"]
topics: ["8051 指令集", "SFR 与位寻址", "Keil HEX/OMF 格式", "单片机题逆向"]
signals: ["8051", "keil", "c51", "sfr", "hex-record"]
load_when: 遇到 8051/STC/AT89 系列固件（.hex/.bin/OMF）、Keil C51 产物，或题目描述为单片机/嵌入式简单题需要反汇编时
---

# 8051 单片机固件逆向与反汇编

> **适用版本**：8051 兼容内核（AT89C51/52、STC89/STC12/STC15、Nuvoton N76、Silicon Labs C8051），Keil C51 v9.x，SDCC 4.x
> **最后更新**：2026-12-05
> **覆盖**：8051 指令编码与寻址、SFR/位寻址、Keil 输出格式（HEX/OMF-51）、反汇编工具链、CTF 单片机题提取链
> **参考**：Intel MCS-51 用户手册、Keil 手册、SDCC 文档；已实测：OBJ2HEX/hex2bin 流程、objdump 对 i8051 的反汇编；仅推测：STC15 私有 SFR 的具体地址未逐条核对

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

第一信号：文件是 Intel HEX 文本（每行 `:` 开头、以 `:00000001FF` 结尾），或 `.OMF`/`.OBJ` 二进制（首字节 `0x02` 或 `0x80` 起址记录），或裸 bin 中大量 `0x02 xx xx`（LJMP）与 `0x12 xx xx`（LCALL）三分体指令。

5 分钟命令清单：

```bash
# 1) 是否 Intel HEX
head -3 firmware.hex
tail -2 firmware.hex          # 正常以 :00000001FF 结束
# 2) 判断记录类型分布（00=数据 01=EOF 02=扩展段 04=扩展线性 03/05=起始地址）
awk -F: '{print substr($2,8,2)}' firmware.hex | sort | uniq -c
# 3) HEX 转 bin（按最小地址对齐，0x0000 起）
objcopy -I ihex -O binary firmware.hex firmware.bin
# 或 hex2bin -s 0000 firmware.hex
# 4) 反汇编（binutils 支持 i8051）
objdump -D -b binary -m i8051 firmware.bin > fw.asm
# 5) 粗看字符串与表格
strings -n 4 firmware.bin | head -40
xxd -l 64 firmware.bin
```

| 现象 | 推断 |
| --- | --- |
| 文本 `:10xxxx00...` 行 | Intel HEX，先转 bin 再反汇编 |
| 首行 `:020000040000FA` 等 | 带扩展线性地址（大于 64KB 的 STC15/8051+XRAM 芯片） |
| 大量 `02 00 xx` | 复位向量 LJMP，`0x0000` 固定为入口 |
| `0x0003/0x000B/0x0013/0x001B/0x0023/0x002B` 处有 LJMP | 中断向量表（INT0/T0/INT1/T1/串口） |
| 全是 `FF` 后接代码 | 未用向量区被擦除或未烧满 |
| `.OMF` 扩展名/`0x02` 模块头 | Keil 链接产物，含符号与段信息，优先解 OMF 拿函数名 |

## 核心知识点

### 存储空间与寻址方式

8051 有四个独立空间：CODE（64KB，`MOVC` 读）、DATA/IRAM（`00~7F` 直接寻址，`80~FF` 间接）、SFR（`80~FF` 直接寻址，与 IRAM 高 128 字节重叠但访问方式不同）、外部 XRAM（`MOVX @DPTR`）。

五种寻址方式编码在指令首字节：立即 `#imm`、直接 `direct`、寄存器 `@Ri`、寄存器间接、变址 `@A+DPTR`（`MOVC A,@A+DPTR` 是查表关键指令）。CTF 中最常见的加密就是 `MOVC A,@A+DPTR` 的 S-box 查表。

### 指令编码速查

- 单字节：`NOP 00`、`RR A 03`、`RL A 23`、`RLC A 33`、`SWAP A C4`、`RET 22`、`RETI 32`、`INC A 04`、`DEC A 14`、`MOV A,Rn E8+n`、`MOV Rn,A F8+n`。
- 双字节：`AJMP addr11`（`x1` 形式，首字节低 5 位+第二字节拼 11 位页内地址）、`MOV direct,#imm 75 dd ii`、`MOV A,#imm 74 ii`、`DJNZ Rn,rel D8+n rel`、`SJMP rel 80 rel`、`JC 40`、`JNC 50`、`JZ 60`、`JNZ 70`。
- 三字节：`LJMP 02 ah al`、`LCALL 12 ah al`、`CJNE A,#imm,rel B4 ii rel`、`CJNE A,direct,rel B5 dd rel`、`MOV direct,direct 85 ss dd`（注意源在前、目的在后）、`MOV DPTR,#imm16 90 ah al`。
- `MOVX @DPTR,A F0` / `MOVX A,@DPTR E0`；`MOVC A,@A+DPTR 93`；`MOVC A,@A+PC 83`。
- 位操作：`SETB bit D2 b`、`CLR bit C2 b`、`JB bit,rel 20 b rel`、`JNB bit,rel 30 b rel`、`JBC bit,rel 10 b rel`、`MOV C,bit A2 b`。

反汇编时最容易错的是 `AJMP`/`ACALL` 的 11 位页内拼接和 `MOV direct,direct` 的源/目的顺序。

### SFR 与位寻址

SFR 直接地址 `0x80~0xFF`，可位寻址的地址满足 `addr % 8 == 0`（即 `0x80,0x88,0x90,...0xF8` 起 8 位），位地址 `0x00~0x7F` 映射到 `20H~2FH` 的 RAM 位区，`0x80~0xFF` 映射到 SFR 位。

关键 SFR：

| 地址 | 名称 | 用途 |
| --- | --- | --- |
| 0x80 | P0 | 端口 0 |
| 0x88 | TCON | 定时器控制（TF1/TR1/TF0/TR0） |
| 0x89 | TMOD | 定时器模式 |
| 0x8A/0x8C | TL0/TH0 | 定时器 0 计数 |
| 0x90 | P1 | 端口 1 |
| 0x98 | SCON | 串口控制（RI/TI 在 0x98/0x99 位） |
| 0x99 | SBUF | 串口收发缓冲 |
| 0xA0 | P2 | 端口 2 |
| 0xA8 | IE | 中断使能（EA=0xAF） |
| 0xB0 | P3 | 端口 3 |
| 0xB8 | IP | 中断优先级 |
| 0xD0 | PSW | 程序状态字（CY=0xD7、AC=0xD6、OV=0xD2、P=0xD0） |
| 0xE0 | ACC | 累加器 |
| 0xF0 | B | 乘除辅助寄存器 |
| 0x81/0x82/0x83 | SP/DPL/DPH | 栈指针与数据指针 |

CTF 中 `P1`/`P3` 常用于“按键输入校验”型题目，`SBUF` 用于串口打印 flag。

### Keil C51 输出格式

- **HEX**：Intel HEX，地址字段 16 位；超过 64KB 用 type 02（扩展段）或 04（扩展线性）记录。
- **OMF-51（.OBJ）**：Keil 链接器的中间/最终产物，含 `MODULE` 头、`SEGMENT` 定义（CODE/DATA/XDATA/BIT）、`PUBLIC` 符号表、`LINE` 调试行号（编译带 `DEBUG` 时）、`FIXUP` 重定位表。`PUBLIC` 段能直接给出函数名，逆向价值远高于 HEX。
- **.M51/.LST**：链接映射文件（`.M51`）给出每个段的起止地址与符号地址；`.LST` 是汇编清单，若题目给了就是送分。

判定：文件头 4 字节若为 `0x02 0x00 0x00 0x00` 之类且后续出现 ASCII 模块名，多为 OMF；`file` 命令常报 `Intel 8051`。

### 中断向量表与启动代码

复位后 PC=0x0000，标准向量间隔 8 字节：

| 地址 | 向量 |
| --- | --- |
| 0x0000 | 复位（LJMP main） |
| 0x0003 | INT0 |
| 0x000B | Timer0 |
| 0x0013 | INT1 |
| 0x001B | Timer1 |
| 0x0023 | Serial |
| 0x002B | Timer2（8052/STC） |

启动代码通常在 `0x0030` 之后：初始化 SP（`MOV SP,#0x60`）、清零 RAM、跳 main。

## 攻击链与解题流程

### Step 1 识别格式并统一成 bin
**目的**：让所有后续工具都吃裸二进制。
**命令**：`file fw.*`；`head -3 fw.hex`；`objcopy -I ihex -O binary fw.hex fw.bin`；若为 OMF 则 `objcopy -I ihex` 不适用，改用 `link51`/`oh51` 或直接解析 OMF。
**前提**：有 binutils（`objcopy`）或 `hex2bin`/`srec_cat`。
**失败分支**：`objcopy` 报 `file format not recognized` → 可能是 OMF，转 Step 2；HEX 起始地址非 0（STC 的 bootloader 区）→ 用 `hex2bin -s 0000` 补齐或记录偏移。

### Step 2 解析 OMF/符号（有 Keil 产物时）
**目的**：拿函数名、段地址，直接把 `main`/`check_flag` 定位出来。
**命令**：
```bash
strings -n 4 fw.obj | head -60          # MODULE/SEGMENT/PUBLIC 名一目了然
# Keil 自带：oh51 fw.obj 生成 hex；.M51 映射文件里搜 "PUBLIC" / "CODE"
grep -nE 'PUBLIC|CODE|XDATA' fw.M51 | head -40
```
**前提**：题目给的是 `.obj`/`.M51`/`.LST`，而非仅 hex。
**失败分支**：只有 hex → 放弃符号，转 Step 3 纯反汇编；`strings` 无输出 → OMF 被压缩或非标准，按变体处理。

### Step 3 反汇编并定位 main
**目的**：从复位向量跟到主循环，找输入/校验逻辑。
**命令**：
```bash
objdump -D -b binary -m i8051 -M intel fw.bin > fw.asm
# 从 0x0000 找到 LJMP 目标，再跳到该地址
grep -nE '^\s+0:' fw.asm
# 看查表指令（加密题关键）
grep -nE 'movc\s+a,@a\+dptr' fw.asm
```
**前提**：bin 按 0x0000 对齐。
**失败分支**：objdump 报 `unknown architecture i8051` → 用 `-m i386` 不行，改装 `dis51`/`naken51`/IDA 的 8051 处理器模块；反汇编错位 → 从中断向量处重新对齐（每条指令边界以 `0x0003` 为锚）。

### Step 4 解查表/异或等轻量算法
**目的**：flag 常被 `MOVC A,@A+DPTR` 的 256 字节表替换，逆表即得明文。
**命令**：
```python
# 从反汇编找到 MOV DPTR,#0xNNNN，取该地址起 256 字节作为 S-box
d = open('fw.bin','rb').read()
sbox = d[0x1200:0x1300]
inv = {v: i for i, v in enumerate(sbox)}
target = bytes.fromhex('...')     # 从 CJNE 比较立即数里抄出来
print(bytes(inv[b] for b in target))
```
**前提**：已定位表地址（`MOV DPTR,#imm` 后紧跟查表）与密文（`CJNE A,#imm` 序列）。
**失败分支**：表不完整/被压缩 → 表可能分多段或在 XDATA，需 `MOVX` 读取；密文不在比较指令里 → 可能在 `SUBB`/`ADD` 循环中逐字节比对，转 Step 5。

### Step 5 还原校验循环（无查表时）
**目的**：识别 `SUBB`/`XRL`/`ADD`/`RLC` 组合，写出等价 Python。
**命令**：
```bash
grep -nE 'subb|xrl|add\s+a|rlc|swap|anl|orl' fw.asm | head -60
```
**前提**：能读懂 PSW.CY 的手工进位语义。
**失败分支**：逻辑跨中断（定时器里做比对）→ 需同时看 `0x000B` 向量函数，把 ISR 与主循环合起来读；出现 `DIV AB`/`MUL AB` → 检查是否为 CRC16 或简单哈希，直接对候选明文试算更省时。

## 常见变体与绕过

- **STC 系列 ISP bootloader**：固件开头带厂商 bootloader，真实用户代码在 `0x1000` 或按 STC-ISP 配置，先找 `LJMP 0x1000` 类跳转。
- **STC15 私有 SFR**：`0x8E`(AUXR)、`0x8F`(INT_CLKO)、`0xA2`(P_SW1) 等地址在标准 8051 中保留，objdump 会显示为非法名，按手册补表即可。
- **C8051F（Silicon Labs）**：SFR 通过 `SFRPAGE` 分页，同一地址不同页含义不同，需读 `SFRPAGE` 写入值确定上下文。
- **Nuvoton N76E003**：有 16KB APROM + LDROM，支持 IAP，`0x0000` 处常是对 APROM 的跳转。
- **加密芯片/读保护**：STC 可设“加密”位，dump 出来是随机值；CTF 一般给的是已解密 hex，不必处理。
- **SDCC 编译产物**：段名 `.area`、函数名前缀 `_f_`，汇编风格与 Keil 不同（`mov a,#0x12` 小写），符号表可通过 `sdld` 的 `.map` 获取。
- **伪指令混淆**：在代码中插入 `NOP; SJMP $` 死循环陷阱，静态反汇编会误以为失控，跳过继续看即可。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| binutils（含 i8051 目标） | >=2.30（实测 2.40） | objdump 反汇编 |
| hex2bin / srec_cat | 2.5 | HEX→bin，支持非零起始地址 |
| SDCC | 4.x | 交叉编译对照，`-mmcs51` |
| 反汇编 GUI | IDA 7.x（8051 插件）/ Ghidra（i8051 需扩展） | 交互分析、交叉引用 |
| Python | 3.8+ | 查表与校验脚本 |

### HEX→bin 并生成 256 字节表视图

```bash
#!/usr/bin/env bash
set -e
hex2bin -s 0000 "$1"                     # 产出同名 .bin，起始 0x0000
objdump -D -b binary -m i8051 -M intel "${1%.hex}.bin" > "${1%.hex}.asm"
echo "[+] smallest addr & size:"; hex2bin -l "$1"
```

```python
# xor_brute.py：对 SUBB/XRL 型校验做单字节密钥爆破
ct = bytes.fromhex('PUT_CIPHERTEXT_HEX_HERE')
for k in range(256):
    pt = bytes(b ^ k for b in ct)
    if b'flag' in pt or b'ctf' in pt:
        print(hex(k), pt)
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| AJMP 地址拼接错 | 跳转目标落在非法地址 | 按 `(PC_high<<8 & 0xF800) | (op&0xE0)<<3 | imm8` 手工核对 |
| MOV direct,direct 顺序搞反 | 变量赋值方向读错 | 对照 Intel 手册 `85 src dst` 编码 |
| 位地址与字节地址混淆 | 0x80 既像 P0 又像 RAM 0x80 | 看指令：`SETB 0x80` 是位操作，`MOV A,0x80` 是 SFR 读 |
| HEX 有扩展段记录 | 地址出现跳跃/覆盖 | `awk` 统计记录类型，逐段处理 |
| 忽略 0x0000 复位跳转 | 直接从 0x0030 反汇编错位 | 先用 LJMP 目标作为函数入口锚点 |
| 查表表长不足 256 | 逆表 KeyError | 检查 `MOV DPTR` 后的表是否被其他数据占用，或用 `A & 0x7F` 掩码 |

## 进阶方向

- 用 Ghidra 的 `8051` 语言定义 + 自定义 SFR 寄存器模型，提升伪代码质量。
- 动态仿真：`emu8051`、`jsemu`、Proteus 仿真，直接跑固件看串口输出。
- 对 STC/WCH 的 ISP 协议做逆向，提取被读保护芯片的固件。
- 结合硬件侧：逻辑分析仪抓 P1/P3 时序，还原按键序列型 flag。
- 对 Keil OMF 做完整解析，写脚本自动恢复全部 PUBLIC 符号并生成 IDA/Ghidra 符号文件。

## 参考来源

1. Intel MCS-51 指令集与架构 — https://www.keil.com/support/man/docs/is51/is51_instructions.asp（访问于 2026-12-05）
2. Keil C51 用户手册（OMF/HEX 格式） — https://www.keil.com/support/man/docs/c51/（访问于 2026-12-05）
3. binutils 目标列表（i8051） — https://sourceware.org/binutils/docs/as/8051-Syntax.html（访问于 2026-12-05）
4. SDCC 手册（mcs51 后端） — https://sdcc.sourceforge.net/doc/sdccman.pdf（访问于 2026-12-05）
5. 8051 中断向量与 SFR 速查 — https://www.8051projects.net/8051-tutorials/registers.php（访问于 2026-12-05）
6. STC 官方 ISP 工具与手册 — https://www.stcmcudata.com/（访问于 2026-12-05）
7. Silicon Labs C8051F 参考手册 — https://www.silabs.com/documents/public/reference-manuals/C8051F58x-59x-RM.pdf（访问于 2026-12-05）
8. Nuvoton N76E003 数据手册 — https://www.nuvoton.com/products/microcontrollers/8bit-8051-mcus/（访问于 2026-12-05）
9. hex2bin 工具 — https://hex2bin.sourceforge.net/（访问于 2026-12-05）
