---
title: STM32 / Cortex-M 固件逆向
categories: ["reverse"]
topics: ["Cortex-M", "STM32", "内存映射", "向量表", "固件提取"]
signals: ["stm32", "cortex-m", "0x08000000", "thumb", "vector table", "bin"]
load_when: 拿到 STM32 的 .bin/.hex 固件或 Cortex-M 裸机镜像，需要定基址、找复位入口、看外设寄存器或改成可反汇编镜像时
---

# STM32 / Cortex-M 固件逆向

> **适用版本**：STM32F0/F1/F3/F4/L4/G0/H7 系列；Cortex-M0/M0+/M3/M4/M7；arm-none-eabi-gcc 10+、binutils 2.36+、Ghidra 10.3+（ARM:LE:32:Cortex）、OpenOCD 0.11+、STM32CubeProgrammer 2.x
> **最后更新**：2026-12-05
> **覆盖**：Flash/SRAM/外设内存映射、向量表与复位流程、Thumb 入口与地址 LSB、外设寄存器访问模式、裸 .bin 的提取与反汇编
> **参考**：STM32F103/F407 参考手册（RM0008/RM0090）、Cortex-M3/M4 权威指南、ARMv7-M 架构参考手册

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

第一信号：镜像头 8 字节是"栈顶在 SRAM、复位向量在 Flash"的组合，即前 4 字节落在 `0x2000xxxx`、后 4 字节是 `0x0800xxxx` 且**最低位为 1**。这一条判据比 `file` 输出可靠得多，因为没有文件头可看。

5 分钟命令清单：

```bash
file fw.bin fw.hex fw.elf
xxd -l 64 fw.bin
python3 - <<'PY'
d=open('fw.bin','rb').read()
sp  = int.from_bytes(d[0:4],'little')
rst = int.from_bytes(d[4:8],'little')
print(f"len={len(d):#x} SP={sp:#010x} Reset={rst:#010x} thumb={rst&1}")
PY
arm-none-eabi-objdump -D -b binary -marm -Mforce-thumb --adjust-vma=0x08000000 fw.bin | head -60
strings -a -t x fw.bin | grep -iE 'stm32|hal_|freertos|flag|usb|dfu'
```

| 现象 | 推断 |
| --- | --- |
| `d[0:4]` ∈ `0x2000_0000..0x2000_FFFF` 且 `d[4:8] & 1 == 1` | 标准 Cortex-M 向量表在偏移 0，基址大概率 `0x08000000` |
| `SP` 是 `0x2000_5000` 之类整数且等于 `SRAM_BASE + size` | 芯片 SRAM 大小可由 SP 反推（F103C8 → 20KB） |
| `SP` 在 `0x1000_xxxx` | 使用了 CCM RAM（F4 的 64KB CCM，仅内核可访问） |
| 头部是 `0xFFFFFFFF` 或全 `0x00` | 镜像有偏移（丢了前 16 字节）或读保护导致全擦除态 |
| `strings` 出现 `HAL_Init`、`SystemClock_Config`、`Error_Handler` | STM32CubeMX 生成的 HAL 工程，符号名可反推 |
| `strings` 出现 `FreeRTOS`、`vTaskStartScheduler` | 有 RTOS，`main` 里 `while(1)` 不再是唯一循环 |
| 出现大量 `0x4002_xxxx`、`0x4001_xxxx` 字面量 | 外设寄存器基址，说明是裸机/寄存器级代码 |
| 文件长度 0x8000/0x10000/0x80000 | 与 Flash 容量吻合，说明是整片 dump |

补充：若头部 `SP` 落在 `0x0800_xxxx`，说明这不是"从 Flash 启动"的镜像，可能被重定位过或你漏了前置偏移；先用 `binwalk -e` 或滑动窗口扫一遍向量表模式再定基址。

## 核心知识点

### 1. 内存映射（以 STM32F103 为例，F4 见括号）

| 区域 | 起始地址 | 说明 |
| --- | --- | --- |
| 别名区（Boot 映射） | `0x0000_0000` | 由 `BOOT0/BOOT1` 决定映射到 Flash / 系统存储器 / SRAM，别名不影响物理地址 |
| Flash | `0x0800_0000` | 代码与向量表；F103C8 为 64KB（`0x0800_0000-0x0800_FFFF`） |
| 系统存储器（Bootloader） | `0x1FFF_F000` | ST 出厂 DFU/UART bootloader（F4 在 `0x1FFF_0000`） |
| 选项字节 | `0x1FFF_F800`（F1）/ `0x1FFFC000`（F4） | 读保护 RDP、写保护 WRP、`nBOOT` 等 |
| SRAM | `0x2000_0000` | F103C8 20KB（到 `0x2000_4FFF`）；F407 128KB+64KB CCM（`0x1000_0000`） |
| 外设 | `0x4000_0000` | APB1 `0x4000_0000`、APB2 `0x4001_0000`、AHB1 `0x4002_0000`（F1 的 RCC 在 APB2 即 `0x4002_1000`） |
| PPB（内核私有） | `0xE000_0000` | ITM `0xE000_0000`、DWT `0xE000_1000`、FPB `0xE000_2000`、SCS `0xE000_E000`、SCB `0xE000_ED00`、NVIC `0xE000_E100`、SysTick `0xE000_E010` |

**关键区分（已验证）**：`0x0000_0000` 是**别名**，物理上仍是 Flash；`0x0800_0000` 才是可写的物理入口。所以 Ghidra/IDA 里加载 .bin 应选 `0x08000000` 为基址，除非你确认代码按 `0x0000_0000` 链接（少见，仅用于某些 bootloader 场景）。

### 2. 向量表与复位流程

向量表第 0 项是**初始栈指针**（不是函数地址），第 1 项是 `Reset_Handler`，之后依次 `NMI`、`HardFault`、`MemManage`、`BusFault`、`UsageFault`、保留×4、`SVC`、`DebugMon`、保留、`PendSV`、`SysTick`（共 16 个系统异常），再往后是 IRQ0..n（F103 的 IRQ0 是 `WWDG`，IRQ16 起是 `EXTI0` 等）。

复位流程：内核从 `0x0000_0000`（别名）取 SP 与复位向量 → `Reset_Handler`（通常在 startup 汇编里）先 `bl SystemInit`（配时钟、`SCB->VTOR`），再 `bl __libc_init_array`（跑 `.init_array`，即 C++ 全局构造），最后 `bl main`。**逆向意义**：`SystemInit` 是"第一个外设写"的地方，`SCB->VTOR = 0x08000000` 就出现在这里——见到 `0xE000_ED08` 的写操作即可判定 VTOR 重定位。

中断处理函数命名：`xxx_IRQHandler`（HAL 风格），弱符号默认指向 `Default_Handler` 死循环。所以镜像里大量相同的 4 字节向量指向同一地址是正常的。

### 3. Thumb 入口与"地址最低位"约定

Cortex-M **只有 Thumb/Thumb-2**，没有 ARM 状态。所有代码地址的最低位（bit0）在**函数指针/向量表**里被置 1 表示 Thumb（如 `0x0800_0189`），而实际执行地址是 `0x0800_0188`。要点：

- 从向量表读出的 `Reset = 0x08000189`，真实入口是 `0x08000188`。
- `BL`/`BLX` 的目标计算自动对齐到 2 字节；`BX`/`BLX reg` 的目标 bit0 决定状态，但 M 核只能去 Thumb，写 0 会触发 `INVSTATE` 用法错误。
- 反汇编器需要显式 `-Mforce-thumb`（objdump）或"Set Thumb"（Ghidra/IDA），否则会按 ARM 解码出满屏垃圾。
- Thumb-2 是 16/32 位混合编码，`BL` 是 32 位（`f000 f800` 形式），所以**线性扫描要看 16 位半字的首位判断宽度**：`11101`/`11110`/`11111` 开头的半字属于 32 位指令。

### 4. 编译器模式：字面量池与外设访问

Cortex-M 是 load/store 架构，不能像 x86 那样对内存直接运算，所以常量都进"字面量池"（literal pool），典型代码（已验证）：

```asm
ldr r3, [pc, #8]        ; r3 = *(pc+8) = 0x40021018 (RCC_APB2ENR)
ldr r2, [r3, #0]
orr r2, r2, #4          ; 置 IOPCEN 位
str r2, [r3, #0]
...
.word 0x40021018        ; 字面量池，常放在函数末尾 bx lr 之后
```

由此推出两条实用判据：**函数末尾 `bx lr` 之后紧跟的 4 字节数据不是代码**；**对 `0x4000_0000-0x5FFF_FFFF` 的写必然是对外设**，而 `0xE000_xxxx` 是对内核寄存器。

函数序言/尾声（GCC `-O0`，已验证）：

```asm
push {r7, lr}           ; 或 push {r4, r5, r7, lr}
sub  sp, #8
add  r7, sp, #0         ; 帧指针
...
mov  sp, r7
pop  {r7, pc}           ; 直接用 pop 到 pc 完成返回
```

`-O2` 下常见 `push {r4, lr}` + 尾部 `pop {r4, pc}`；`pop {..., pc}` 是 Cortex-M 的"返回"惯用法，别误认为跳转。

### 5. 外设寄存器速查（定位 I/O 行为用）

STM32F1（`RCC=0x40021000`，`GPIOA=0x40010800`，步长 `0x400`）：

| 寄存器 | 地址 | 用途 |
| --- | --- | --- |
| `RCC_CR` | `0x40021000` | 时钟控制（HSE/PLL 使能） |
| `RCC_CFGR` | `0x40021004` | 时钟源与分频 |
| `RCC_APB2ENR` | `0x40021018` | GPIOA/B/C、AFIO、USART1 时钟使能 |
| `GPIOx_CRL/CRH` | `+0x00`/`+0x04` | 引脚模式（输入/输出/复用/模拟） |
| `GPIOx_IDR` | `+0x08` | 输入数据 |
| `GPIOx_ODR` | `+0x0C` | 输出数据 |
| `GPIOx_BSRR` | `+0x10` | 原子置位/复位 |

STM32F4（`RCC=0x40023800`，`GPIOA=0x40020000`）：`RCC_AHB1ENR=0x40023830`、`MODER=+0x00`、`OTYPER=+0x04`、`OSPEEDR=+0x08`、`PUPDR=+0x0C`、`IDR=+0x10`、`ODR=+0x14`、`BSRR=+0x18`。

典型"点灯/读按键"逆向目标：`RCC_APB2ENR` 置位 → `GPIOx_CRL` 写模式 → `GPIOx_ODR` 写电平 → 中间夹 `delay` 循环。CTF 里若 flag 由按键序列组成，逻辑必然在 `GPIOx_IDR` 读取之后的一串比较里。

### 6. 固件提取路径

- **从 .hex/.elf 得到 .bin**：`arm-none-eabi-objcopy -O binary fw.elf fw.bin`，注意这样得到的 bin 起点是**最低有内容的段**，若程序从 `0x08000000` 开始则长度吻合；否则要 `--gap-fill=0xFF` 补齐或用 `objcopy --change-addresses`。
- **从芯片 dump**：SWD（`SWDIO`/`SWCLK`/`GND`/`3V3`，`NRST` 可选）→ OpenOCD `dump_image fw.bin 0x08000000 0x10000`；或 STM32CubeProgrammer / `st-flash read`。
- **读保护 RDP**：Level 1 下调试口仍可连但 Flash 读回全 0 或被拒绝；Level 2 永久锁死（不可恢复）。**降级到 Level 0 会触发全片擦除**，所以"读出原固件"在 RDP≥1 时通常不可行（需实测具体型号，F0/F1/F4 行为略有差异）。
- **系统 bootloader**：`BOOT0=1` 进 ST 出厂 bootloader，走 USART1/USB DFU，可读 Flash（受 RDP 限制）也可整片擦除——注意这一步会毁掉原固件。

## 攻击链与解题流程

### Step 1 判定格式与基址

**目的**：把未知格式归一成"基址已知的裸镜像"。
**命令**：

```bash
for f in fw.hex fw.elf fw.bin; do [ -f $f ] && file $f; done
arm-none-eabi-objcopy -I ihex -O binary fw.hex fw.bin 2>/dev/null || true
python3 -c "
d=open('fw.bin','rb').read();print(hex(len(d)),hex(int.from_bytes(d[0:4],'little')),hex(int.from_bytes(d[4:8],'little')))"
```

**前提**：`binutils-arm-none-eabi` 已装；HEX 转换不依赖链接脚本。
**失败分支**：HEX 的扩展地址记录（type `0x04`）若把段设到 `0x0800`，`objcopy` 会保留该基址而生成稀疏镜像，转出后长度异常——改用 `intelhex` 手工铺到 `0x08000000` 偏移为 0 的缓冲区。

### Step 2 反汇编并确认 Thumb

**目的**：拿到可读列表，验证入口点与调用关系。
**命令**：

```bash
arm-none-eabi-objdump -D -b binary -marm -Mforce-thumb \
  --adjust-vma=0x08000000 fw.bin > fw.asm
sed -n '1,80p' fw.asm
```

**前提**：`-marm` 在 objdump 里表示"ARM 架构"，`-Mforce-thumb` 才真正切到 Thumb 解码；两者要同时给。
**失败分支**：若 `0x08000188` 处解出的是 `push {r7, lr}` 之类合理序言则成功；若是 `stmdaeq`/`andeq` 之类 ARM 条件码垃圾，说明漏了 `force-thumb`；若整段像数据，检查 `--adjust-vma` 是否写对（基址错不影响解码，只影响显示）。

### Step 3 定位校验/关键逻辑

**目的**：找到输入读取、比较、串口输出。
**命令**：

```bash
grep -n -E 'ldr\s+r[0-9]+, \[pc' fw.asm | head -40      # 找字面量池引用
grep -n -E '0x4001|0x4002|0xe000' fw.asm | head -40     # 外设/内核寄存器
grep -n -E 'blx?\s+0x0800' fw.asm | wc -l               # 调用密度
strings -a -t x fw.bin | grep -iE 'flag|wrong|correct|ok'
```

**前提**：HAL 工程可用符号；裸机工程靠字符串与 `UART` 寄存器（F1 的 `USART1->DR = 0x40013804`）定位。
**失败分支**：若字符串被压缩/异或，转而在 `main` 的调用链里找 `HAL_UART_Transmit`（其第一个参数是 `&huart1`，结构体里含 `Instance` 指针指向 `0x40013800`），用这个指针反查调用者。

### Step 4 动态验证

**目的**：在真实外设语义下确认分支。
**命令**：

```bash
# 有硬件：OpenOCD + gdb
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg &
arm-none-eabi-gdb fw.elf -ex 'target extended-remote :3333' -ex 'b main' -ex c
# 无硬件：Renode 或 QEMU（仅部分型号）
renode -e "machine LoadPlatformDescription @platforms/boards/stm32f4_discovery.repl; sysbus LoadBinary @fw.bin 0x08000000; start"
```

**前提**：QEMU 主线只支持极少数 STM32（`netduino2`/`stm32vldiscovery` 基于 F1/F100），F4 建议 Renode 或 Unicorn。
**失败分支**：Renode/UEM 上外设未建模导致卡在 `HAL_Init` 的 `while(__HAL_RCC_GET_FLAG(...))` 死等——此时把 PC 强制跳过该循环，或改用 Unicorn 只模拟"纯计算"段（映射 `0x0800_0000` 与 `0x2000_0000`，hook 外设读写返回期望值）。

### Step 5 还原算法 / 打补丁

**目的**：产出 flag 或可运行的修改镜像。
**命令**：

```bash
python3 - <<'PY'
d = bytearray(open('fw.bin','rb').read())
# 把 "cmp r0,#0 / bne .fail" 的 bne 改成 nop（示例偏移需先反汇编确认）
off = 0x1A2C
assert d[off:off+2] == b'\xd1\x03', d[off:off+2].hex()   # bne 的 Thumb 编码示例
d[off:off+2] = b'\x00\xbf'                                # nop
open('fw_patched.bin','wb').write(d)
PY
```

**前提**：补丁前必须核实原始字节（`assert` 那行就是防御）；`0xBF00` 是 Thumb 的 `nop`。
**失败分支**：补丁后 HardFault —— 常见于把 32 位 `b.w` 当成 16 位改（只改了前半），或改动了字面量池导致后续 `ldr` 读错；用 `objdump` 复核补丁区间。

## 常见变体与绕过

- **bootloader + app 双镜像**：`0x08000000` 是 bootloader，app 在 `0x08004000`/`0x08008000`，向量表被 `SCB->VTOR` 重定位；逆向时分别在两个基址加载。
- **H7 双 bank / 外部 QSPI**：H7 的 ITCM `0x0000_0000`、DTCM `0x2000_0000`、QSPI `0x9000_0000`；外部 Flash 里的代码常被拷到 ITCM 执行，反汇编要按拷贝目标地址看。
- **F0/L0 的 `0x0000_0000` 别名**：这些低端型号 boot 映射更灵活，`BOOT0` + 空 Flash 会自动进 bootloader，dump 时容易拿到系统存储器内容（`0x1FFF_xxxx`）而误当用户代码。
- **RDP Level 1 绕过**：公开的"电压毛刺"手法可让调试口在 RDP 检查前读出（需专用设备与多次尝试），**仅推测**对具体批次有效，别当作通用解法；CTF 一般不涉及。
- **选项字节里的 `nWRP` 写保护**：擦除前必须先解除 WRP，否则 `st-flash erase` 报错但芯片没变。
- **FreeRTOS 工程**：`main` 里只有 `xTaskCreate` 若干 + `vTaskStartScheduler`，真正的逻辑在 `prvTask` 里，符号被 strip 后要按 `pxCurrentTCB` 的栈回溯找任务入口。
- **C++ 工程**：`__libc_init_array` 会调 `.init_array` 里的构造器，全局对象的初始化逻辑藏在那里，别只看 `main`。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| arm-none-eabi-binutils | 2.36+ | `objdump -Mforce-thumb`、`objcopy` |
| arm-none-eabi-gdb | 10+ | 连 OpenOCD/ST-Link 调试 |
| OpenOCD | 0.11+ | `dump_image`、`reset halt`、Flash 编程 |
| STM32CubeProgrammer | 2.x | 选项字节/RDP 管理、读 Flash |
| Ghidra | 10.3+ | 语言选 `ARM:LE:32:Cortex`，基址 `0x08000000`，Thumb |
| IDA Pro | 7.6+ | 自动识别 Cortex-M 与向量表 |
| Renode | 1.14+ | 无硬件跑 STM32F4/F7 |
| binwalk | 2.3+ | 从混合镜像里切出固件段 |

### 模板一：把裸 BIN 变成可反编译的 ELF

```bash
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --rename-section .data=.text,alloc,load,readonly,code \
  --change-section-address .text=0x08000000 \
  fw.bin fw.elf
arm-none-eabi-objdump -d -Mforce-thumb fw.elf | head -40
```

说明：`-B arm` + `--change-section-address` 让符号与地址对齐真实 Flash；Ghidra 里则直接 `Import File` → 语言 `ARM:LE:32:Cortex` → `Options > Base Address = 0x08000000` → 在入口处 `Disassemble (Thumb)`。

### 模板二：向量表体检 + 中断名映射

```python
import struct
BASE = 0x08000000
d = open('fw.bin', 'rb').read()
sp, rst = struct.unpack_from('<II', d, 0)
print(f"SP={sp:#010x} (RAM end?)  Reset={rst:#010x} -> {rst & ~1:#010x}")
SYS = ["SP","Reset","NMI","HardFault","MemManage","BusFault","UsageFault",
       "RSVD","RSVD","RSVD","RSVD","SVC","DebugMon","RSVD","PendSV","SysTick"]
for i, name in enumerate(SYS):
    v = struct.unpack_from('<I', d, i * 4)[0]
    if i and v:
        print(f"{i:2d} {name:<12} {v:#010x} -> {v & ~1:#010x}")
# 找出所有"向量指向同一地址"的异常（Default_Handler 死循环）
from collections import Counter
vecs = [struct.unpack_from('<I', d, i*4)[0] & ~1 for i in range(16, 16+68)]
print("Default_Handler candidates:", [hex(a) for a, c in Counter(vecs).items() if c >= 3])
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 基址选成 `0x0000_0000` | 反编译里的函数地址全是 `0x0000_xxxx`，与实际 Flash 对不上 | 改基址为 `0x08000000`；用向量表第二个字复核 |
| 忘记 Thumb | objdump 输出满屏 `andeq`/`ldmdaeq` 之类条件后缀 | 加 `-Mforce-thumb`；Ghidra 里 `Set Thumb` |
| 把向量表当成代码 | `0x08000188` 处解出 `lsls r0, r0, #2` 之类无意义指令 | 首个函数应在 `Reset` 指向的地址；向量表本身应 `Undefine` |
| 把 `pop {r4, pc}` 当成跳转 | 控制流图出现"跳回随机地址"的边 | 这是返回；在 Ghidra 里把它标成 return |
| 字面量池被当指令 | 函数尾部出现 `str`/`ldr` 怪组合 | 池子在 `bx lr` / `pop {..,pc}` 之后，`Undefine` 掉 |
| .bin 少了前 16 字节 | SP 值不像 SRAM 地址，Reset 指向错位 | 与 `.hex` 起始地址对比；用 `binwalk` 扫 `0x2000_xxxx` 模式 |
| 把 `0x1FFF_xxxx` 当用户代码 | 反汇编出 ST 的 DFU 逻辑 | 那是系统存储器；用户代码只在 `0x0800_0000` 起 |
| RDP 下 dump 全 0xFF | 以为芯片空片 | 用 CubeProgrammer 看 RDP 等级；Level≥1 需先全擦（会毁固件） |
| 32 位 Thumb 指令改一半 | 补丁后 HardFault | 用 `objdump` 确认指令宽度，`b.w` 必须改 4 字节 |

## 进阶方向

- 用 Unicorn 给 `0x4000_0000` 外设区建"影子寄存器"（写入即记录），把固件的 I/O 行为抽成事件日志，再离线还原协议。
- 对 FreeRTOS 固件做栈回溯自动化：从 `pxCurrentTCB` 找任务栈，按 `0xFFFFFFFD` 异常返回帧还原每个任务的 PC。
- 研究 ST 的 `SystemInit` 与自制 bootloader 的差异（`VTOR` 写入时机、`SCB->AIRCR` 的 `VECTKEY` 写法 `0x05FA0000`），作为识别自制引导的依据。
- 差分分析：同一固件的两个版本做二进制 diff（`radiff2 -C`），定位被修补的校验分支，比从头逆快得多。
- 侧信道：STM32 的 `DWT->CYCCNT`（`0xE000_1004`）可做精确周期计数，适合做"逐字节比较"时序题的出题与解题。

## 参考来源

1. STM32F103 参考手册 RM0008（内存映射、外设寄存器） — https://www.st.com/resource/en/reference_manual/rm0008-stm32f101xx-stm32f102xx-stm32f103xx-stm32f105xx-and-stm32f107xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf（访问于 2026-12-05）
2. STM32F407 参考手册 RM0090 — https://www.st.com/resource/en/reference_manual/rm0090-stm32f405415-stm32f407417-stm32f427437-and-stm32f429439-advanced-armbased-32bit-mcus-stmicroelectronics.pdf（访问于 2026-12-05）
3. ARMv7-M Architecture Reference Manual（向量表、异常模型） — https://developer.arm.com/documentation/ddi0403/latest/（访问于 2026-12-05）
4. Cortex-M3/M4 权威指南（Joseph Yiu，在线章节） — https://www.arm.com/resources/education/books/definitive-guide（访问于 2026-12-05）
5. OpenOCD 用户手册（`dump_image`、target cfg） — https://openocd.org/doc/html/（访问于 2026-12-05）
6. STM32CubeProgrammer 文档（RDP/选项字节） — https://www.st.com/en/development-tools/stm32cubeprog.html（访问于 2026-12-05）
7. Renode 文档（STM32 平台描述） — https://renode.readthedocs.io/en/latest/（访问于 2026-12-05）
8. Ghidra ARM Cortex 处理器模块说明 — https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/ARM（访问于 2026-12-05）
9. GNU binutils objdump 手册（`-Mforce-thumb`、`--adjust-vma`） — https://sourceware.org/binutils/docs/binutils/objdump.html（访问于 2026-12-05）
