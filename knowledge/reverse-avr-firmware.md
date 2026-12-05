---
title: AVR 固件逆向（ATmega / Arduino）
categories: ["reverse"]
topics: ["AVR 指令集", "ATmega328P", "ISP 读取固件", "熔丝位", "Arduino 固件结构"]
signals: ["avr", "atmega328p", "avrdude", "lfuse", "optiboot", "ino"]
load_when: 题目给的是 .hex/.bin 的 Arduino 或 AVR 固件，需要反汇编、读熔丝位或从芯片里 dump 程序时
---

# AVR 固件逆向（ATmega / Arduino）

> **适用版本**：ATmega328P/328PB、ATmega32U4、ATtiny85（差异处单独标注）；avr-gcc 5.x~13.x、binutils-avr 2.35+、avrdude 6.3+/7.x、simavr 1.6+、Ghidra 10.3+（AVR8 模块）
> **最后更新**：2026-12-05
> **覆盖**：ATmega 指令集与寄存器空间、Flash/SRAM/EEPROM/IO 地址空间、ISP 读固件与熔丝位、Arduino 固件的编译结构、反汇编与 CTF 解题路径
> **参考**：ATmega328P 数据手册（DS40002061）、avr-libc 用户手册、Optiboot 源码、Arduino AVR core 源码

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

第一信号：文件是 Intel HEX（首行 `:10000000...` 且地址从 `0000` 起跳）、或裸 `.bin` 长度为 32768/8192/512 的整数倍；`strings` 里出现 `avr-libc`、`Arduino`、`__ctors_end`、`__bad_interrupt`。

5 分钟命令清单：

```bash
file fw.hex fw.bin
head -3 fw.hex                       # Intel HEX 记录格式与起始地址
avr-objdump -v -f -h fw.elf 2>/dev/null | head -20   # 有 ELF 时确认 arch 与段基址
python3 - <<'PY'
d=open('fw.bin','rb').read(); print(len(d), hex(len(d)))
print('vec0',hex(int.from_bytes(d[0:2],'little')),'vec1',hex(int.from_bytes(d[2:4],'little')))
PY
avr-size --mcu=atmega328p --format=avr fw.elf 2>/dev/null
avr-objdump -d -m avr:5 fw.elf | head -60
strings -a -t x fw.bin | grep -iE 'flag|pass|ctf|arduino|optiboot'
```

| 现象 | 推断 |
| --- | --- |
| 文件 32768 字节且 `0x00` 处是 `0x940c`(`jmp`) 或 `0xc000`+ 位移(`rjmp`) | ATmega328P 的 32KB Flash 全镜像 |
| 文件 8192 字节 | ATtiny85（8KB）或引导区被裁掉的部分 |
| 头部 4 字节为 `ff ff ff ff` | 空白片或被擦除的 Flash（0xFF 为擦除态） |
| `strings` 出现 `__vector_16`、`main`、`loop` | 带符号的 Arduino 构建产物，可直接给出函数名 |
| 尾部 512 字节有独立代码且被 `BOOTRST` 复位 | optiboot 引导区（ATmega328P 在 0x7E00） |
| 出现 `0x63 0x00` 之类大段 16 位常量且前面有 `ldi` | 常量表/查表校验（如 S-box、CRC 表） |
| `avrdude` 能连上但读 Flash 全 0xFF | 熔丝位/锁位禁止读，或芯片被锁（LB=0） |

补充判据：**AVR 是哈佛结构**，代码与数据空间分离，所以字符串不会出现在 `.text` 的"数据段"里而是被 `lpm` 从 Flash 取——直接在反汇编里搜索 ASCII 常常搜不到，必须按 LPM 的 Z 指针地址去 Flash 里取。

## 核心知识点

### 1. ATmega 指令集与寄存器空间

ATmega 32 个通用寄存器 `R0-R31` 都在 CPU 内、1 周期访问；其中三对组成 16 位指针：`X=R26:R27`、`Y=R28:R29`、`Z=R30:R31`（Z 是唯一能做 `LPM`/`SPM` 间接寻址 Flash 的指针）。指令长度：绝大多数 16 位，`JMP`/`CALL`/`LDS`/`STS` 为 32 位。

核心指令（已验证）：

| 指令 | 作用 | 备注 |
| --- | --- | --- |
| `LDI Rd, K` | 装 8 位立即数 | 仅 `R16-R31` 可用 |
| `MOV/MOVW/CLR/SER` | 寄存器传送/清零/置 0xFF | `CLR`=`EOR Rd,Rd`，`SER`=`LDI Rd,0xFF` |
| `LPM R0, Z` / `LPM Rd, Z+` | 从 Flash 读一个字节 | Z 是**字地址**，读的是低/高字节 |
| `IN/OUT Rd, A` | 直接访问 I/O | A 为 0x00-0x3F（低区 I/O） |
| `LDS/STS` | 数据空间直读直写 | 32 位指令，可访问 0x20-0x8FF |
| `LD/ST (X/Y/Z)` | 间接寻址 | 支持 `+`/`-` 前后置修饰 |
| `RJMP/RCALL` | 12 位有符号相对跳转 | ±2K 字（约 ±4KB 字节） |
| `JMP/CALL` | 22 位绝对跳转 | 32 位指令，覆盖 8MB 字空间 |
| `BLE/BRCC/BRGE` 等 | 条件分支 | 7 位相对偏移 ±64 字 |
| `SBI/CBI/SBIC/SBIS` | 位操作 I/O | 只能作用在 0x00-0x1F 区 |

记住三条"AVR 特有"的事实：**没有乘法/除法指令**（编译器调用 `__mulhi3`/`__divmodhi4` 之类的库例程，见到 `rcall` 到库符号就说明是软乘除）；**没有零标志位寄存器**，`SREG` 标志位是全局的（`SREG = 0x5F`，含 `I`/`T`/`H`/`S`/`V`/`N`/`Z`/`C`），任何 32 位运算中途都可能因中断而必须重载 `SREG`——这是理解 Arduino `loop()` 里 `sei()` 上下文的关键；**R1 在 avr-gcc 的 ABI 里是被优化掉的"零寄存器"**，看到 `mov r1, r2` 常见于中断里保存临时值。

### 2. 地址空间：Flash / SRAM / EEPROM / I/O

ATmega328P 的**数据空间**布局（已验证）：

| 范围 | 用途 |
| --- | --- |
| `0x0000-0x001F` | R0-R31 寄存器文件 |
| `0x0020-0x005F` | 标准 I/O（`IN`/`OUT` 直接寻址范围 0x00-0x3F 映射到这里） |
| `0x0060-0x00FF` | 扩展 I/O（需 `LDS`/`STS`） |
| `0x0100-0x08FF` | SRAM（2KB，`RAMEND=0x8FF`） |

常见外设地址（数据空间，已验证）：`PINB=0x23`、`DDRB=0x24`、`PORTB=0x25`、`PINC=0x26`、`TCCR0A=0x24` 之外的定时器组在 `0x40` 之后（`TCCR1A=0x80`）、`UDR0=0xC6`、`UCSR0A=0xC0`、`EECR=0x3F`、`EEDR=0x40`、`EEARL=0x41`、`SPL=0x5D`、`SPH=0x5E`、`SREG=0x5F`。注意 ATtiny85 的 I/O 偏移小得多（无扩展 I/O 段），跨型号硬套地址必然出错。

**Flash 地址是字地址**：`JMP`/`CALL` 的 22 位立即数、以及 `LPM` 的 Z 指针，都以 **16 位字**为单位。所以 `0x3F00` 字 = `0x7E00` 字节。反汇编器会不会替你做换算，各家不同——`avr-objdump` 对 `jmp` 通常把操作数显示为**字地址**并在注释里给字节地址；若用 `objdump -D -b binary` 得到的结果与预期差一倍，先怀疑这个换算（需实测确认工具版本行为）。

### 3. 中断向量与复位流程

`0x0000` 是复位向量，紧跟其后是各中断向量，每个向量占 1 字（`RJMP`）或 2 字（`JMP`）。ATmega328P 的前几个：`0x0000 RESET`、`0x0002 INT0`、`0x0004 INT1`、`0x0006 PCINT0`…`0x0026 TIMER1_OVF`、`0x0034 USART_RX`、`0x0036 USART_UDRE`、`0x0038 USART_TX`。avr-libc 把它们都定义成弱符号 `__vector_N`，未使用时指向 `__bad_interrupt`（一个 `jmp 0` 的死循环）。

复位流程：`BOOTRST` 熔丝决定从 `0x0000` 还是从 Boot 区起点取指；`MCUSR` 的 `PORF/EXTRF/BORF/WDRF` 记录复位原因（Arduino core 的 `MCUSR` 处理会清掉它）。**逆向意义**：如果镜像开头不是跳转而是 `0xFF`，说明你 dump 的是从 `0x7E00` 起的引导区片段，或者芯片被擦过。

### 4. ISP 读取固件与熔丝位

ISP（In-System Programming）走 SPI：`SCK=PB5`、`MISO=PB4`、`MOSI=PB3`、`RESET` 拉低进编程模式。时序要求 `SCK ≤ f_CPU/4`（对 1MHz 内部 RC 即 ≤250kHz），实践中先用低速再提速。命令为 4 字节一帧，最后一字节返回（已验证）：

| 操作 | 帧（字节序发送） | 返回 |
| --- | --- | --- |
| 进入编程模式 | `AC 53 00 00` | 第 3 字节 `0x53` |
| 读签名 | `30 00 00 00` | `1E 95 0F`（ATmega328P） |
| 读 Flash 低字节 @字地址 A | `20 00 Ah Al` | 数据 |
| 读 Flash 高字节 @字地址 A | `28 00 Ah Al` | 数据 |
| 读 EEPROM @字节地址 | `A0 00 Ah Al` | 数据 |
| 读低熔丝 | `50 00 00 00` | 1 字节 |
| 读高熔丝 | `58 08 00 00` | 1 字节 |
| 读扩展熔丝 | `50 08 00 00` | 1 字节 |
| 读锁位 | `58 00 00 00` | 1 字节 |
| 芯片擦除 | `AC 80 00 00` | — |

熔丝位（ATmega328P，已验证）：

- 低熔丝 `0x62` = **出厂默认**：`CKSEL=0010`（内部 8MHz RC）、`SUT=10`、`CKDIV8=0`（已编程 → 8 分频）→ 实际 1MHz。
- 低熔丝 `0xFF` = **Arduino Uno** 配置：`CKSEL=1111`（外部 16MHz 晶振）、`CKDIV8=1`（不编程 → 不分频）。
- 高熔丝 `0xD9` = 出厂默认（`SPIEN=0` 启用、`BOOTSZ=11`→ 256 字、`BOOTRST=1` 不编程）。
- 高熔丝 `0xDE` = Uno：`SPIEN=0`、`EESAVE=1`、`BOOTSZ` 位读出 `11` → 256 字（512 字节）引导区从 `0x7E00` 开始、`BOOTRST=0` → 从引导区复位。
- 扩展熔丝 `0xFD` = Uno：`BODLEVEL=101` → 2.7V 欠压复位。
- 锁位 `0x3F` 表示未上锁；`LB=00` 时**禁止读回**，Flash 全读 0xFF，这是"dump 不出来"最常见的原因。

`avrdude` 一行拿全套（已验证）：

```bash
avrdude -c usbasp -p m328p -B 8 \
  -U flash:r:fw.bin:r -U eeprom:r:ee.bin:r \
  -U lfuse:r:-:h -U hfuse:r:-:h -U efuse:r:-:h -U lock:r:-:h
```

### 5. Arduino 固件结构

`.ino` 在编译前被预处理成 `.cpp`：自动生成函数原型、插入 `#include <Arduino.h>`、并把文件拼成 `sketch.ino.cpp`。核心 main 在 `arduino/hardware/avr/cores/arduino/main.cpp`（已验证）：

```cpp
int main(void) {
  init();                 // 时钟、定时器、ADC、UART 初始化
  initVariant();
  setup();
  for (;;) {
    loop();
    if (serialEventRun) serialEventRun();
  }
  return 0;
}
```

由此得到的逆向捷径：**`setup()` 只跑一次、`loop()` 无限循环**，所以反汇编里 `main` 必然是 `rcall init` → `rcall setup` → 一个循环体里 `rcall loop`。serialEvent 的存在会让循环体末尾多一次 `lds r30/r31`+`icall` 的间接调用（函数指针非空才调）。

Arduino 构建产物的典型符号：`__ctors_end`、`__do_copy_data`（把 `.data` 初值从 Flash 拷到 SRAM）、`__do_clear_bss`、`__vector_N`、`millis`、`micros`、`delay`、`Serial`。**`__do_copy_data` 是定位 `.data` 初值表的最好锚点**——它的源地址就是 Flash 里那段"看起来像代码"的常量区。

### 6. 数据在 Flash 里的两种放法

- `PROGMEM` + `pgm_read_byte()`：编译成 `LPM`，字符串/表在 Flash，反汇编看到 `lpm` 就知道该地址要按 Flash 读。
- 普通字符串常量（`const char*`、`Serial.print("...")`）：在 avr-gcc 下默认进 `.data`（因为 AVR 的 `const` 变量**不自动进 Flash**），运行期被 `__do_copy_data` 搬进 SRAM。这解释了为什么 `strings fw.bin` 能搜到提示语——它在 Flash 的 `.data` 初值段里。

## 攻击链与解题流程

### Step 1 判型与基线提取

**目的**：确定是 HEX 还是 BIN、芯片型号、Flash 大小，把内容归一成 `base=0x0000` 的镜像。
**命令**：

```bash
avr-objcopy -I ihex -O binary fw.hex fw.bin    # HEX 转 BIN
python3 -c "print(len(open('fw.bin','rb').read()))"
xxd -l 64 fw.bin
```

**前提**：需要 binutils-avr（Debian: `gcc-avr avr-libc binutils-avr`）。
**失败分支**：若 HEX 记录的地址不从 `0x0000` 开始（比如只有 `0x7E00` 段），`objcopy` 会把它放到偏移处而非开头，此时手工解析 HEX 或用 `intelhex` 库按记录地址重建 32KB 全镜像。

### Step 2 反汇编（带架构与 Thumb 无关的 AVR 模式）

**目的**：得到可读列表并定位 `main`/`setup`/`loop`。
**命令**：

```bash
avr-objdump -d -m avr:5 fw.elf > fw.asm          # 有 ELF 最佳
avr-objdump -D -b binary -m avr:5 fw.bin > fw.asm  # 裸 BIN
```

**前提**：`-m avr:5` 对应 avr5 架构（ATmega328P 属于 avr5）；ATtiny85 用 `avr:2`/`avr25`。
**失败分支**：若反汇编满屏 `udf`/`.word`，一是架构选错（换成 `avr:4`/`avr:6` 试），二是这段其实是数据表；用 `--start-address=0x0 --stop-address=0x100` 分段看。

### Step 3 定位校验逻辑

**目的**：找到读输入、比较、分支的代码。
**命令**：

```bash
grep -n -E 'lpm|lds|sts|cpse|cpi|brne|rcall' fw.asm | head -80
grep -n 'Serial\|UDR0\|0xC6' fw.asm | head       # 串口交互入口
```

**前提**：无符号时靠 `LDS/STS` 访问 `UDR0`(0xC6)、`UCSR0A`(0xC0) 识别串口读写。
**失败分支**：若程序用 `SoftwareSerial`（位操作 I/O），找 `SBI/CBI` 密集区 + `delay` 调用，按位时序手工还原。

### Step 4 模拟执行验证

**目的**：不接硬件就确认分支与内存值。
**命令**：

```bash
simavr -m atmega328p -f 16000000 fw.elf -g      # 起 gdb server
avr-gdb fw.elf -ex 'target remote :1234' -ex 'b main' -ex c
# 或者用 JS 模拟器 avr8js 在浏览器里跑，便于看串口输出
```

**前提**：`simavr` 需要 ELF（BIN 先 `avr-objcopy -I binary -O elf32-avr` 包一层并设 `--change-section-address`）。
**失败分支**：`simavr: unknown mmcu` 时用 `-m atmega328p` 的别名 `m328p`；外设未建模导致卡死时，改在 `main` 后单步，跳过 `init()`。

### Step 5 提取答案或打补丁

**目的**：拿到 flag（可能在 Flash 常量、EEPROM、或校验后的串口输出），或改分支绕过口令。
**命令**：

```bash
# 改一条 brne -> rjmp 的字节（示例：0xF401 -> 0xF001 需按实际编码核对）
python3 - <<'PY'
d=bytearray(open('fw.bin','rb').read())
off=0x1234; d[off:off+2]=(0x00F0).to_bytes(2,'little')  # rjmp .+0
open('patched.bin','wb').write(d)
PY
avrdude -c usbasp -p m328p -U flash:w:patched.bin:r
```

**前提**：改熔丝/写 Flash 需要 ISP 硬件；纯 CTF 只需产出 patched 镜像或直接读常量得 flag。
**失败分支**：写入后不启动，先查 `BOOTRST` 是否被改、以及补丁是否落在引导区导致校验和不匹配（optiboot 不校验，但某些 bootloader 会）。

## 常见变体与绕过

- **ATmega32U4 / Leonardo**：走 USB 而非 UART，固件里出现 `USB_` 前缀符号和 `Caterina` 引导区；反汇编需注意其 Flash 为 32KB、SRAM 2.5KB。
- **ATtiny85**：8KB Flash、512B SRAM，无扩展 I/O；`-m avr25` 反汇编，`RAMEND=0x25F`。
- **optiboot 512B**：位于 `0x7E00`，开头是 `jmp` 到自身初始化，末尾有 `stk_500` 之类的标号；**不要把它当成用户代码**，逆向前先按 `BOOTRST` 和地址裁掉。
- **加密/校验型题目**：固件在 `loop()` 里逐字节比对并只在成功时 `Serial.print`，绕过方式是直接把比较结果强制为真（`cpse` → `nop`/`rjmp`），或把比较表整段 dump 出来离线求逆。
- **EEPROM 藏 flag**：`eeprom_read_byte` 调到 `EECR(0x3F)` 轮询 `EEPE/EERE`，见到 `sbi 0x1F, 1` 之类位操作即定位；离线解 `eep.bin` 的字节序（小端按字节）。
- **熔丝锁死（LB=00）**：无法读回，只能高压并行编程或芯片擦除后重刷；CTF 里通常以"给的镜像就是全部"呈现，别浪费时间研究 ISP 绕过（仅推测有旁路，未验证）。
- **`.hex` 里混入 EEPROM 段**：Intel HEX 记录类型 `0x0E`（段地址）或地址跳到 `0x810000` 表示 EEPROM，用 `avr-objcopy -j .eeprom` 单独抽。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| gcc-avr / avr-libc | 5.4 / 2.0 | 编译与符号（`avr-gcc -mmcu=atmega328p`） |
| binutils-avr | 2.35+ | `avr-objdump`/`avr-objcopy`/`avr-size` |
| avrdude | 6.3+ / 7.x | ISP 读写 Flash/EEPROM/熔丝 |
| simavr | 1.6+ | 指令级模拟 + gdb stub |
| Ghidra | 10.3+ | AVR8 语言模块，反编译效果好于 objdump |
| radare2 | 5.x | `r2 -a avr -b 16 fw.bin` 快速看 |
| avr8js | 0.20+ | 浏览器内模拟，便于做题演示 |

### 模板一：把裸 BIN 包成可反汇编的 ELF

```bash
avr-objcopy -I binary -O elf32-avr -B avr:5 \
  --rename-section .data=.text,alloc,load,readonly,code \
  fw.bin fw.elf
avr-objdump -d fw.elf | head -40
```

说明：`--rename-section` 是必要的，否则 `objdump -d` 只会看到空 `.text`；`-B avr:5` 决定指令集版本。

### 模板二：Intel HEX → 32KB 全镜像 + 向量表解析

```python
import sys
from intelhex import IntelHex          # pip install intelhex
ih = IntelHex(sys.argv[1])
img = bytearray(b'\xff' * 0x8000)
for a, v in ih.items():
    if a < 0x8000:
        img[a] = v
open('fw_32k.bin', 'wb').write(img)
sp  = int.from_bytes(img[0:2], 'little')
rst = int.from_bytes(img[2:4], 'little')
print(f"SP=0x{sp:04x} RESET=0x{rst:04x} (byte 0x{rst*2:04x})")
for i in range(1, 26):                 # 前 26 个向量
    w = int.from_bytes(img[i*2:i*2+2], 'little')
    print(i, hex(w), 'rjmp' if (w >> 12) == 0xC else 'jmp')
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把字地址当字节地址 | 跳转目标差一倍，落在数据中间 | 用 `avr-objdump` 的注释列（字节）与操作数（字）对照；`--start-address` 试探 |
| 把 `.data` 初值段当代码 | 反汇编出现成片 `udf`/奇怪 `ldi` | 找 `__do_copy_data`，其源地址之后即为数据区 |
| 忽略 `R1` 的零寄存器约定 | 逆出的 `mov r1, rX` 被当成有效运算 | 查 avr-gcc ABI 文档；中断序言里常有 `mov r1, r0` 的保存动作 |
| 熔丝位读反（1=未编程） | 以为 `0x62` 是 8MHz，实际 1MHz | 对照数据手册 fuse 表，注意 `CKDIV8` 的极性 |
| 直接用 `objdump` 反汇编裸 BIN | 输出为空或只有 `.data` | 必须 `-b binary -m avr:5`，或先包 ELF |
| 混淆 I/O 地址与数据空间地址 | `IN 0x18` 与 `LDS 0x18` 指向不同物 | I/O `0x00-0x3F` 对应数据空间 `0x20-0x5F`；差 0x20 |
| 忘记 EEPROM 是独立空间 | 在 Flash 里找不到"配置串" | 抽 `.eeprom` 段或 `eeprom:r:` dump |
| 修改补丁后无符号校验 | 刷入后校验和/引导区不认 | 用 `avr-objcopy` 重新生成 HEX，别手改 HEX 记录 |

## 进阶方向

- 用 Ghidra 的 AVR8 模块做批量反编译，配合 `p-code` 插件把 `lpm` 的表读取还原成数组字面量。
- 写 simavr 的 peripheral hook，在 `UDR0` 写入时打印串口，做题时可直接看到程序输出（比接硬件快）。
- 研究 `-flto`/`-Os` 下的 Arduino 代码布局（`loop` 常被内联进 `main`），建立"找不到 loop 就是被内联"的判据。
- 侧信道方向：AVR 上 `if (secret[i] == in[i])` 的时序差可用 simavr 的周期计数精确测，用于出题/解题。
- 从熔丝位与 `BOOTSZ` 反推 bootloader 版本（optiboot 512B vs ATmegaBOOT 2KB），进而判断 Arduino IDE 版本。

## 参考来源

1. ATmega328P 数据手册（含 fuse 表、ISP 命令、内存映射） — https://ww1.microchip.com/downloads/en/DeviceDoc/ATmega328P-Data-Sheet-DS40002061B.pdf（访问于 2026-12-05）
2. avr-libc 用户手册（`PROGMEM`、`pgm_read_*`、启动代码） — https://avr-libc.nongnu.org/user-manual/（访问于 2026-12-05）
3. AVR Instruction Set Manual（指令编码与周期） — https://ww1.microchip.com/downloads/en/DeviceDoc/AVR-InstructionSet-Manual-DS40002198.pdf（访问于 2026-12-05）
4. Optiboot 源码与熔丝说明 — https://github.com/Optiboot/optiboot（访问于 2026-12-05）
5. Arduino AVR core（`main.cpp`、`wiring.c`） — https://github.com/arduino/ArduinoCore-avr（访问于 2026-12-05）
6. avrdude 手册（`-U` 语法、熔丝读写） — https://github.com/avrdudes/avrdude/wiki（访问于 2026-12-05）
7. simavr 项目（模拟器与 gdb stub） — https://github.com/buserror/simavr（访问于 2026-12-05）
8. avr8js（浏览器内 AVR 模拟） — https://github.com/wokwi/avr8js（访问于 2026-12-05）
9. Ghidra AVR8 处理器模块 — https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/AVR8（访问于 2026-12-05）
