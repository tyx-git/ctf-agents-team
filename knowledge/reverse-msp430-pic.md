---
title: "CTF Reverse - MSP430 与 PIC：单片机固件逆向"
categories: ["reverse"]
topics: ["MSP430 16 位架构与指令编码", "PIC 14 位指令字与 bank 切换", "Intel HEX / SREC 固件格式", "GPIO/UART/ADC 外设模型"]
signals: ["文件尾以 80 00、00 C0 之类的 16 位小端地址收尾（MSP430 复位向量在 0xFFFE）", "出现 0x0022、0x0160 这类 0x03FF 以内的外设绝对地址操作数；0x3FFF 这类高值常量多半是 14 位掩码，不是端口", "Intel HEX 首行是 :020000040000FA 这类扩展线性地址记录", "PIC 固件反复出现 MOVLW/MOVWF，查表处是 CALL + ADDWF PCL,F + RETLW", "反汇编对齐落在 2 字节（MSP430）或 14 位指令字（PIC）边界上"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - MSP430 与 PIC：单片机固件逆向

> **适用版本**：MSP430x2xx（G2xx/F2xx）与 MSP430x5xx/x6xx（F5529/FR5969）；PIC10/12/16 的 12/14 位指令字内核；TI MSP430 GCC 9.x~12.x 与 binutils、naken_asm 2022+、gputils 1.5+、Ghidra 10.3+、gpsim 0.31+。器件相关的地址一律以数据手册为准。
> **最后更新**：2026-12-10
> **覆盖**：两族小端 MCU 的固件识别、地址空间与向量表、Intel HEX/SREC 解析、IO 语义还原，以及按键矩阵、串口回显、状态机三类典型 flag 题的完整解题链。
> **参考**：TI SLAU144/SLAU208 用户指南、Microchip PIC16F84A 数据手册与 MPASM 手册、naken_asm 与 gputils 仓库、Ghidra 处理器模块说明。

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

**信号一：文件尾部的向量表**：MSP430 的中断向量表固定在 0xFFE0–0xFFFF，共 16 项、每项 2 字节，复位向量就是最后两个字节。裸 bin 结尾若是一串指向代码区的 16 位小端地址（常见 `xx 44`、`xx C0`、`xx B0`），且最后一项明显落在代码段而非 0xFFFF，就能断定镜像结束于 0xFFFF，基址 = 0x10000 - 文件长度。这是把裸 bin 捡回正确加载地址最快的办法，比猜 0x4400/0xC000 可靠。

**信号二：绝对地址落在外设窗口**：MSP430 的 SFR 在 0x0000–0x000F、8 位外设在 0x0010–0x00FF、16 位外设在 0x0100–0x03FF（x2xx 只到 0x01FF），这些地址只会出现在 `&ADDR`（absolute）或符号寻址的操作数位置。反汇编里若反复出现 `mov &0x0160,r15`、`bic.b #0x01,&0x0022`，说明已进入 Timer/GPIO 初始化段；`0x3FFF` 更常见于 PIC 的 14 位指令字掩码或 `ANDLW 0x3F` 一类常量，先看它被搬到哪再下结论。

**信号三：Intel HEX 的扩展线性地址记录**：TI 工具链输出的 HEX 首行几乎总是 `:020000040000FA`（类型 04，高 16 位地址置 0），第二行才是 `:10xxxx00` 数据记录，末行必须是 `:00000001FF`。若首行是高地址记录（如 `:020000040001F9`），说明镜像在 0x10000 以上，或者被分段拼接，解析时必须按记录维度累加地址而不是简单拼接字节。

**信号四：指令宽度与对齐**：MSP430 每条指令 2 或 4 字节、严格 2 字节对齐，Format I 的高 4 位 opcode 落在 0x4–0xF（0x1 段是单操作数、0x2 段是跳转）。PIC16 每条指令 14 位，HEX 里按 2 字节小端存放、只有低 14 位有效，所以按 2 字节切能切出稳定序列，按 1 字节切全是垃圾；Ghidra 若把 PIC 尾部的配置字记录解成一条怪异指令，说明加载时没剔掉配置记录，或架构选错了。

## 核心知识点

### 1. MSP430 架构：16 位小端，r0~r3 是特权寄存器

MSP430 是 16 位小端 RISC，只有 27 条核心指令，其余全是汇编器伪指令。16 个寄存器中 r0=PC、r1=SP、r2=SR、r3=CG（常量发生器），r4–r15 通用，所以大量"正常指令"其实是 r2/r3 的编码花招：`clr r4` 汇编成 `mov r3,r4`（0x4304），`mov #0xFFFF,r4` 是 0x4334，`nop` 是 `mov #0,r3`（0x4303）。反过来，启动代码里的 `31 40 xx xx`（`mov #imm,sp`，0x4031）与 `B2 40 80 5A 20 01`（`mov #0x5A80,&0x0120` 停看门狗）是最可靠的对齐锚点——这两组字节对不上，说明基址或字节序已经错了。

| 源操作数编码 | 实际值 | 源操作数编码 | 实际值 |
| --- | --- | --- | --- |
| r3，As=00 | #0 | r2，As=10 | #4 |
| r3，As=01 | #1 | r2，As=11 | #8 |
| r3，As=10 | #2 | r0，As=11 | @PC+（真立即数） |
| r3，As=11 | #0xFFFF（即 -1） | r2，As=01 | &abs（绝对地址） |

三种指令格式：Format I（双操作数）为高 4 位 opcode + 4 位源寄存器 + Ad/BW/As + 4 位目的寄存器，覆盖 `mov`/`add`/`addc`/`sub`/`cmp`/`bit`/`bic`/`bis`/`xor`/`and`；Format II（单操作数）为 9 位 opcode，含 `rrc`/`swpb`/`rra`/`sxt`/`push`(0x1200)/`call`(0x1280)/`reti`(0x1300)；Format III（跳转）为 `001` + 3 位条件 + 10 位字偏移，条件依次是 JNE/JEQ/JNC/JC/JN/JGE/JL/JMP。

两个高频陷阱：`bic` 是清位、`bis` 是置位（C=clear，S=set，记反会把 GPIO 方向读反）；`reti` 不是普通 `ret`，它先把 SR 和 PC 一起弹出，等于恢复中断前的 GIE，因此 ISR 里见到 `reti` 才算闭环。SR 的 bit3 是 GIE，`bic #0x0008,sr` 关中断、`bis #0x0008,sr` 开中断，后者就是 `eint`。

伪指令只有十来个映射，记住就能直接读编译器输出：`clr dst` = `mov #0,dst`、`inc` = `add #1,dst`、`dec` = `sub #1,dst`、`tst` = `cmp #0,dst`、`inv` = `xor #-1,dst`、`rla` = `add dst,dst`、`rlc` = `addc dst,dst`、`br src` = `mov src,pc`、`ret` = `mov @sp+,pc`（0x4130）、`pop dst` = `mov @sp+,dst`。反汇编器显示这些助记符说明它认出了映射，显示成裸 `mov/add` 则是最原始编码，两者对照可快速确认工具解对了没有。

### 2. MSP430 固件布局：0x4400、0xFFE0–0xFFFF 与 `__interrupt`

内存映射按型号分档，但结构一致：

| 范围 | 内容 |
| --- | --- |
| 0x0000–0x000F | 特殊功能寄存器 SFR |
| 0x0010–0x00FF | 8 位外设 |
| 0x0100–0x03FF | 16 位外设（x2xx 只到 0x01FF） |
| 0x1000–0x10FF | 信息 Flash A–D（校准数据、序列号） |
| 0x4400–0xFFDF | 主 Flash 代码区（x5xx/x6xx、FRAM 系列；G2xx 从 0xC000，F1xx 从 0x1100） |
| 0xFFE0–0xFFFF | 中断向量表，16 项，复位向量固定在最后两字节 |

所以"`.text` 从 0x4400 起"只对 x5xx/x6xx 成立，G2xx 的 16KB 器件是 0xC000–0xFFDF，F1xx 是 0x1100 起——判据不是记忆，而是 HEX 里最小的数据地址和链接脚本的 `ORIGIN`。向量表共 16 项、低地址在前，复位向量永远在 0xFFFE–0xFFFF，NMI 在 0xFFFC；其余项从 0xFFE0 起按型号排布，以器件手册的 "Interrupt Vector Addresses" 表为准。

自洽性判据只有一条：把末 32 字节按 16 个字解出来，若它们全部落在代码区且最高项指向函数头（不是 0x0000、不是 0xFFFF），就说明"镜像结束于 0xFFFF"这个假设成立，基址 = 0x10000 - 文件长度。这一条同时校验了基址与文件完整性，比先猜 0x4400 再碰运气省得多。

`__interrupt` 的识别靠形状：TI/GCC 的 `__interrupt(PORT1_VECTOR)` 会生成"压现场 → 服务 → `reti`"的函数，且被向量表某一项直接指向；ISR 里清标志的经典写法是 `bic.b #0x01,&0x0023`（P1IFG）。启动代码另有一个强指纹：`mov #0x5A80,&0x0120` 是向 WDTCTL 写 WDTPW|WDTHOLD 停看门狗，看到它基本可确定复位后第一条业务路径就在这里。

### 3. PIC 架构：14 位指令字、W 寄存器和 bank

PIC16 中端内核每条指令 14 位，程序存储器按"字"寻址，但 HEX 里按 2 字节小端存、只有低 14 位有效：`MOVLW 0x55` 编码 0x3055，落盘字节是 `55 30`。所有运算围绕 8 位 W 与文件寄存器 f 展开：`MOVLW k` 装常数、`MOVWF f` 写回、`MOVF f,W` 读出，指令里那个 `d` 位决定结果进 W 还是回 f。

直接寻址只用 7 位 f（0x00–0x7F），高两位由 STATUS 的 RP0/RP1 选出 bank：F877 有 4 个 bank，F84 只有 2 个，所以 `BANKSEL TRISB` 展开成 `BSF STATUS,RP0`（或先 `BCF` 再 `BSF`）。间接寻址靠 `FSR` + `INDF`。控制流更受限：`GOTO`/`CALL` 只有 11 位地址，高 2 位来自 `PCLATH`，跨 2K 页必须手工改 `PCLATH`；硬件栈只有 8 级、不占 RAM 也没有可见 SP，递归超过 8 层直接回卷，这是"看起来在算、其实返回地址已坏"的经典坑。

查表写法固定为 `CALL table` + `ADDWF PCL,F` + 一列 `RETLW k`，索引就是 W 的值；`PCL` 只有 8 位，表跨 0x100 边界同样要动 `PCLATH`：

```asm
        movlw   0x03
        call    table
        ...
table   addwf   PCL,f
        retlw   'F'
        retlw   'L'
        retlw   'A'
```

识别要点：一段连续 `RETLW` 且前面紧跟 `ADDWF PCL,f`，就是查表；`RETLW` 的值按索引顺序排列，直接 dump 成字节表即可逆。配置字不在代码里，而在 HEX 尾部地址 0x400E 的记录（字地址 0x2007，F84/F628 常见），换型号必须按数据手册核对。

### 4. 固件格式：Intel HEX、SREC 与 bin 的基址假设

Intel HEX 每条记录形如 `:LLAAAATT[data]CC`：LL 是数据字节数，AAAA 是偏移，TT 是类型（00 数据、01 结束、02 扩展段、03 起始段、04 扩展线性、05 起始线性），CC 是除冒号外全部字节之和的补码。类型 04 把高 16 位地址写进后续记录的地址空间，`...:020000040000FA` 就是"高 16 位 = 0"，这是 TI 工具的标准首行，不是镜像内容。

记录类型只有六种，解析器可以只实现其中最常用的四种：

| 类型 | 含义 | 处理方式 |
| --- | --- | --- |
| 00 | 数据记录 | 按当前高 16 位 + AAAA 落盘，字节数是 LL |
| 01 | 文件结束 | 必须存在且为最后一行，缺失说明文件被截断 |
| 02 | 扩展段地址 | 段基址左移 4 位，x86 时代遗留，TI 工具少见 |
| 04 | 扩展线性地址 | 高 16 位，`02000004` 就是它 |
| 05 | 起始线性地址 | 入口提示，部分链接器会写，可忽略 |

SREC 用字符记录：`S0` 头（常含文件名）、`S1` 16 位地址、`S2` 24 位、`S3` 32 位、`S5` 记录计数、`S7/S8/S9` 结束；地址是字节地址，长度字段含地址与校验。MSP430 的 SREC 通常带 `S3`，把它当 HEX 解析会立刻崩在第一个 `S` 上。

裸 bin 没有地址，必须假设基址。三条推断路径按可靠性排序：镜像以 0xFFFF 结束（配尾部向量）→ HEX/SREC 的最小地址 → 链接脚本（`msp430-elf-gcc -Wl,--verbose` 会打印 `FLASH (rx) : ORIGIN = 0x..., LENGTH = 0x...`）。基址错了不会报错，只会得到"合法但荒谬"的反汇编，这是本类题目最常见的自伤。

### 5. 外设与 IO：GPIO 窗口、UART 波特率与中断 flag

x2xx 的 GPIO 是每端口 7–8 个寄存器连续排布：`P1IN/OUT/DIR/IFG/IES/IE/SEL` 在 0x0020–0x0026，带内部上下拉的型号（G2xx）多一个 `P1REN` 在 0x0027；P2 在 0x0028–0x002E，P3 只有前四个（0x0018–0x001B，没有中断寄存器），地址随型号必须核对。于是 `bic.b #0x01,&0x0022` 是把 P1.0 设成输入，`bis.b #0x01,&0x0021` 是输出高电平；按键扫描就是读 `&0x0020` 后逐位 `bit.b`，flag 常被编码成"第几行第几列"的编号。

UART 的分频是整数加小数两段：`UCA0BR0/BR1` 存整数分频 N，`UCA0MCTL` 里的 UCBRFx/UCBRSx 做小数补偿。8MHz 时钟下 9600 波特对应 N=833（0x0341，即 BR1=0x03、BR0=0x41），小数部分必须查 TI 的波特率表，硬写整数分频会得到偏差超标的波特率。ADC10 走 `ADC10CTL0/CTL1`（`ENC|SC` 启动，结果在 `ADC10MEM`），模拟输入要先置 `ADC10AE0` 对应位。

定时器与中断是本类题目最容易"跑不起来"的地方：TACTL 配 `TASSEL/MC` 后到 TACCR0 触发 `TACCTL0` 的 CCIFG，若 ISR 里不清标志（或用 `TAIV` 读清零），会立刻中断风暴。静态分析时看到 ISR 只做 `add` 不做 `bic`，就要怀疑它其实靠读 `TAIV` 清标志，而不是漏写。

时钟与低功耗是读 main 的关键：`BCSCTL1/BCSCTL2/DCOCTL` 决定 MCLK/SMCLK，`bis.w #0x0010,sr` 进 LPM0、`bis.w #0x00D8,sr` 进 LPM3（SCG1|SCG0|CPUOFF 加 GIE），之后 CPU 停摆、只剩中断在推逻辑。看到 main 结尾是 `bis` 加死循环，不要以为程序没写完，全部业务都在 ISR 里。

读端口的语义也有坑：`P1IN` 读回的是引脚电平，必须先 `P1DIR` 置 0 且外部有确定电平（内部上下拉由 REN 与 OUT 配合决定），否则模拟器里恒读 0，静态分析却像是"永远不满足条件"。这也是 Step 5 里桩 I/O 时必须按候选输入而非默认值喂的原因。

### 6. 常见题型：按键矩阵、串口回显、状态机与指令流裸跑

按键矩阵型：反汇编是两层循环 + `bic.b`/`bis.b` 逐行拉低 + `bit.b` 读列，flag 每个字符由 (row, col) 编号或查表下标决定。做法是把行列扫描顺序抄成表，再按程序里的比较常量反推字符，通常不需要跑固件。

串口输出型：代码里根本没有逐字符比较，flag 是被"发送"出去的。找 UART 发送路径（写 `UCA0TXBUF`、或 `bis.b #0x08` 翻转某位模拟软件串口），在模拟器里 hook 写 TXBUF 的瞬间取数据；软件模拟串口则要按位采样还原。

状态机型：一串 `cmp`/`sub` 立即数逐字符比较，或 `tst`/`jnz` 组成的 DFA。前者抄常量即可，后者要把转移表按 `(state, input)` 还原成矩阵再求接受串，别硬跟 20 层嵌套。

把固件当指令流裸跑：MSP430 有 `reti` 恢复 SR、PIC 有 8 级栈回卷，动态跑常比静态读快。但 capstone 没有 MSP430 与 PIC 后端，实际路线是 `naken430asm`/`gpdasm` 反汇编 + 自写 50 行解释器（只实现 mov/add/cmp/jmp/call/reti），或用 Ghidra 的 emulator 只跑校验函数、把 I/O 读写桩成常量。

字长校验型：输入常被拼成 16 位字再 `add`/`xor`/`rla`，最后与一个常量比较，此时必须按字复算而不是按字节——按字节做会得到"看似只差一位"的错误结论。PIC 侧同理，但很多代码把 8 位字符两两拼字再比较，反汇编里表现为 `MOVF`+`MOVWF` 成对、中间夹 `RLF`（带进位左移）。

还有一类"自校验"：程序不比较输入，而是把自己算出的值写进 LED/串口，flag 就藏在"运行后输出序列"里。这类题静态只能确定输出格式，必须真的跑起来（解释器或 gpsim）才能拿到结果。

## 攻击链与解题流程

### Step 1：把附件统一成带基址的原始镜像

**目的**：让反汇编器用真实地址加载，避免向量表与常量表被当成代码，后面所有交叉引用才有意义。

**命令**：`file fw.*`、`head -2 fw.hex`、`objcopy -I ihex -O binary fw.hex fw.bin`；SREC 用 `srec_cat fw.s19 -motorola -o fw.bin -binary`；纯 bin 直接 `xxd -l 64` 与 `wc -c` 记录长度。

**失败分支**：`objcopy` 报 `file format not recognized` 说明不是 HEX（可能是 SREC 或纯 bin）；转出的 bin 首字节是代码中段而非函数头，说明 HEX 起始地址非 0，需用 `--change-addresses` 或按最小地址重定基址。

### Step 2：用尾部向量反推基址并定位入口

**目的**：确定加载地址与复位入口，把"从 0x0000 硬反汇编"换成"从真实 main 开始"。

**命令**：`xxd -s -32 fw.bin`，再按工具段那个向量表脚本解 16 个小端字；把最后一项当复位向量，跳到该地址取指。

**失败分支**：末尾 32 字节全是 `FF`/`00`，说明镜像被裁掉或被整块填充，改看 HEX 的最大地址记录；向量值指向镜像外，说明基址假设错了，用 HEX 最小地址重算。

### Step 3：按架构反汇编并恢复交叉引用

**目的**：拿到可读汇编与调用图，把"数据"和"指令"分开。

**命令**：MSP430 用 `msp430-elf-objdump -D -b binary -m msp430 --adjust-vma=0x4400 fw.bin > fw.asm`；PIC 用 `gpdasm -p p16f84a fw.hex`；Ghidra 选 `TI_MSP430` 或 `PIC-16` 语言（具体 id 随版本，需核对）并填基址。

**失败分支**：`-b binary` 不被单目标 binutils 接受时，先 `objcopy -I binary -O elf32-msp430` 造一个壳再反汇编；反汇编出一堆非法指令说明基址错或架构错（PIC18 是 16 位指令字，别按 14 位解）。

### Step 4：还原 IO 语义与校验算法

**目的**：把寄存器写操作翻成"点灯/按键/串口/定时"，再从比较点倒推 flag。

**命令**：在汇编里 grep `&0x00`、`&0x02`、`bis`/`bic` 找端口操作；PIC 侧 grep `MOVWF`/`BSF`/`BCF` 与 `RETLW` 序列；把常量表按地址 dump 成字节或字。

**失败分支**：找不到表，说明表被拆成 8 位存放或散落在信息 Flash，用 `xxd` 全镜像扫重复步长与高熵块；找不到字符串，说明输出是逐字节计算而非常量。

### Step 5：跑起来验证唯一性

**目的**：确认复算结果与固件行为一致，排除"多解"和"只对了一半"。

**命令**：`msp430-elf-gdb` 若带模拟器支持则 `target sim` 加载 ELF；或用 mspsim/gpsim 跑；最省事是自写解释器，只实现用到的 12 条指令，I/O 读写返回桩值。

**失败分支**：模拟器里永远走失败分支，多半是外设未建模（读输入端口得 0），把 IO 桩改成"按候选 flag 逐位喂入"；PIC 侧若程序跑飞，先查 `PCLATH` 与 8 级栈是否溢出。

## 常见变体与绕过

- **HEX 只含信息 Flash 段**：地址在 0x1000–0x10FF，是校准数据或序列号，不是用户代码；用户代码在另一段，按记录类型分开处理。
- **镜像被 0xFF 补齐到整块 Flash**：长度不再等于真实代码长度，基址推断失效，改用 HEX 最大地址或链接脚本。
- **PIC 配置字与 EEPROM 混在 HEX 里**：0x400E 的配置字、0x4200 起的 EEPROM 都不是指令，按记录地址剔掉再反汇编。
- **PIC18 被当 PIC16**：指令字变成 16 位、编码全变，判据是 `MOVLW` 的字节对从 `xx 30` 变成 `xx 0E`，换 `gpdasm -p p18f...` 重来。
- **MSP430 带 BSL/引导区**：0x1000 附近的 BSL 代码与用户代码同名同构，但它只处理 UART/SPI 协议，别把它的状态机当 flag 校验。
- **中断驱动型（LPM）**：main 里 `bis #0x00D8,sr` 进低功耗模式，全部逻辑在 ISR 里，只读 main 会以为程序什么都没干。
- **字节序陷阱**：向量表与 MSP430 指令是小端，PIC 的 HEX 是"低字节在前"的 14 位字，混用会得到镜像反转的地址。
- **flag 编在 GPIO 电平里**：程序不比较、只按输入设置输出，flag 是"能点亮某一组 LED 的输入序列"，需要按电路语义反解。

## 工具与脚本模板

反汇编 MSP430 裸镜像，关键是 `-m msp430` 与 `--adjust-vma` 给对基址：

    msp430-elf-objdump -D -b binary -m msp430 --adjust-vma=0x4400 fw.bin > fw.asm
    msp430-elf-objdump -d fw.elf | grep -nE 'reti|bis.*sr|bic.*sr'
    naken430asm -d fw.bin              # 反汇编开关以 -h 为准
    radare2 -a msp430 -b 16 fw.bin     # 进 r2 后 aaa; pdf @ 0x4400

PIC 侧用 gputils，16 进制 HEX 直接吃：

    gpdasm -p p16f84a -l fw.hex        # 反汇编并带地址，开关以 gpdasm -h 为准
    gpasm -l fw.lst fw.asm             # 需要对照时重新汇编
    gpsim -p p16f84a fw.cod            # 载入带符号的 .cod，开关以 gpsim -? 为准

Ghidra 里两种 MCU 都能直接开：MSP430 选 `TI_MSP430`（16 位小端），PIC 选 `PIC-16` 家族；导入时把基址填成 0x4400 / 0xC000，并手工把 0xFFE0 起 32 字节建成指针数组，交叉引用才会连到 ISR。

格式转换与提取，注意 HEX 转 bin 会矩形化（用 0x00 填充空洞），需要保留地址必须同时导一份映射：

    srec_cat fw.hex -intel -o fw.bin -binary
    srec_cat fw.hex -intel -o fw.s19 -motorola
    objcopy -I ihex -O binary fw.hex fw.bin
    binwalk -e fw.bin                 # 找内嵌的图片/字体/文件系统

一个够用的向量表脚本，先判断基址是否自洽，再决定要不要重定基址：

    d = open("fw.bin", "rb").read()
    for base in (0x10000 - len(d), 0x4400, 0xC000, 0x1100, 0):
        if base < 0:
            continue
        vec = int.from_bytes(d[0xFFFE - base:0x10000 - base], "little")
        print(hex(base), "->", hex(vec), "in-range" if base <= vec < 0x10000 else "BAD")

PIC 的查表常被拆成两三个函数，直接按指令流找 `RETLW` 比逐行数更稳；连续段才是表，被 `RETURN` 打断就是普通返回：

    d = open("fw.bin", "rb").read()
    w = [int.from_bytes(d[i:i+2], "little") & 0x3FFF for i in range(0, len(d) - 1, 2)]
    tbl = [x & 0xFF for x in w if (x >> 8) == 0x34]
    print(bytes(tbl).decode("latin1"))

HEX 里非代码记录要剔掉，否则配置字会被反汇编成一条怪异指令；PIC 的 CONFIG 在 0x400E（字地址 0x2007），EEPROM 多从 0x4200 起：

    for ln in open("fw.hex"):
        if ln.startswith(":") and ln[7:9] == "00" and int(ln[3:7], 16) >= 0x4000:
            print("non-code:", ln.strip())

binutils 若不吃 `-b binary`，先造一个最小 ELF 壳，再走正常的反汇编流程：

    msp430-elf-objcopy -I binary -O elf32-msp430 -B msp430 fw.bin fw.elf
    msp430-elf-objdump -d fw.elf

Ghidra 无头模式适合批量样本，处理器 id 与基址 loader 选项随版本变化，参数以 `-h` 为准：

    analyzeHeadless C:\proj fw -import fw.bin -processor TI_MSP430:LE:16:default
    # PIC 换成 PIC-16 家族；基址在 loader 选项里给，导入后把 0xFFE0 建成指针数组

每份样本固定记六项：镜像基址、复位入口、16 项向量、ISR 清单、外设地址表、常量表区间。这六项齐了，换工具或换人接手都不用重读一遍固件。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 从 0x0000 反汇编，满屏看似合法却无意义的指令 | bin 基址错，向量表被当代码 | 用尾部向量或 HEX 最小地址反推基址，再 `--adjust-vma` 重来 |
| 复位向量指向 0x0000 或 0xFFFF | 镜像被裁头，或末尾被 0xFF 填充 | 看 HEX 最大地址记录，按真实长度重算基址 |
| 反汇编出 `ADDWF PCL` 后紧跟乱码 | 查表被当成连续代码，或 `PCLATH` 未设 | 手工按 `RETLW` 序列 dump 成表，别按指令流读 |
| MSP430 指令全错位、opcode 非法 | 按 1 字节而非 2 字节对齐 | 强制偶数地址反汇编，从 0x4400/0xC000 起点校验 |
| `0x3FFF` 被当成端口或指令 | 它是 14 位掩码或数据常量，MSP430 外设地址止于 0x03FF | 看上下文：被 `and`/`ANDLW` 当掩码用的按常量处理，只有进 `&addr`/`MOVWF` 目标才是端口 |
| 模拟器里永远走失败分支 | 外设未建模，读输入端口恒为 0 | 把 I/O 桩成"按候选 flag 逐位喂入"，只验证校验逻辑 |

## 进阶方向

- 写一个最小 MSP430 解释器（27 条指令 + 向量表 + 中断），比反复读汇编快得多，也能直接对 flag 做暴力搜索。
- 给 Ghidra 补 MSP430 的 SFR/外设符号文件，让 `&0x0022` 自动显示成 `P1DIR`，伪代码可读性会跃升。
- 逆向 MSP430 的 BSL 协议（UART/SPI 帧格式与密码校验），这是真实设备提取固件的入口。
- 用 gpsim 的 stimulus 机制给 PIC 喂按键序列，把"按键矩阵型"题目做成可自动枚举的搜索。
- 对 FRAM 系列（FR5969）注意写操作语义与 Flash 不同，且代码可能直接从 FRAM 执行，基址与 x5xx 一致但擦写模型不同。

## 参考来源

- TI，《MSP430x2xx Family User's Guide》SLAU144 — https://www.ti.com/lit/pdf/slau144
- TI，《MSP430x5xx and MSP430x6xx Family User's Guide》SLAU208 — https://www.ti.com/lit/pdf/slau208
- Microchip，《PIC16F84A Data Sheet》DS35007 与《MPASM User's Guide》DS33014
- naken_asm（含 naken430asm 汇编器/反汇编器） — https://github.com/mikeakohn/naken_asm
- gputils（gpasm/gpdasm） — https://gputils.sourceforge.io/
- srecord（srec_cat） — https://srecord.sourceforge.net/
