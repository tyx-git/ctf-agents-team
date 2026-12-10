---
title: "CTF Pwn - Cortex-M 固件利用：向量表、MPU 与裸机栈溢出"
categories: ["pwn"]
topics:
  - "向量表与启动流程"
  - "Thumb 与栈帧"
  - "MPU/SAU 与权限边界"
  - "QEMU 与真机调试"
signals:
  - "附件是 .bin/.hex/.elf 的 MCU 固件或给了 qemu 启动脚本"
  - "入口地址是奇数（Thumb 位）"
  - "题面提到 MPU、SAU、TrustZone-M 或 NVIC"
  - "崩溃落在地址 0x0800xxxx 或 0x2000xxxx"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Cortex-M 固件利用：向量表、MPU 与裸机栈溢出

> **适用版本**：Cortex-M0+/M3/M4/M7（ARMv6-M / ARMv7-M / ARMv7E-M），QEMU 8.x+、OpenOCD 0.12+、arm-none-eabi-gcc 13+；板级寄存器偏移与启动行为需实测
> **最后更新**：2026-12-10
> **覆盖**：裸机固件的可攻击面、栈溢出在 Thumb 下的差异、仿真复现
> **参考**：ARM 开发者文档站、ARMv7-M 架构参考手册、QEMU 与 OpenOCD 官方文档、Arm GNU 工具链

**与既有文章的分工**：本文只讲 Cortex-M 裸机侧——向量表、异常栈帧、MPU/SAU 权限边界，以及据此展开的栈溢出利用；RTOS 下的任务栈切换、堆分配器与汽车电子类目标放到 `pwn-embedded-rtos-automotive.md`，从固件镜像里抠出可分析字节的解包/提取流程放到 `reverse-firmware-extraction.md`。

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

**信号一：向量表首字像是 RAM 地址**。固件前 4 字节是初始 MSP（`0x20000000` 段内），紧随其后的复位向量是奇数地址。若前两个字互相矛盾（比如首字全是 `0xFF`），说明抓到的是被截断的升级包片段，先从 `.hex` 记录里的地址重建完整镜像。

**信号二：入口与崩溃地址落在 0x08000000 / 0x20000000 段**。这两个段分别是 STM32 类芯片的 flash 与 SRAM，崩溃停在这两个区间说明执行流还没跑出片上存储，属于最典型的裸机栈溢出场景。若地址落在 `0x40000000` 或 `0xE0000000` 段，先判断是不是外设误写或 PPB 访问异常。

**信号三：给了 qemu 启动脚本或 board 名**。题目自带 `-M lm3s6965evb`、`-M netduino2`、`-M microbit`、`-M mps2-an385` 之类参数，意味着可以直接用 gdbstub 单步、下断、读栈，不必上真机。这类题通常还能自己改内存（`set *(unsigned int*)...`），把"不可利用"变成"可利用"。

**信号四：题面点名 MPU、SAU、TrustZone-M、NVIC**。这说明出题人把"权限边界"本身当考点：可能是 MPU 区域配错导致栈可执行，也可能是 SAU 划错把 secure 的函数暴露成 non-secure 可调。先静态读初始化代码里的 RBAR/RASR/RLAR 写入值，再谈溢出。

**信号五：给了带符号的 .elf 而非裸 bin**。有 ELF 就有 `.symtab`、有节区 LMA/VMA，`print_flag` 这类函数名可能根本没被裁掉。先跑一遍符号表与字符串，往往直接拿到"该跳哪里"的答案，再回头算偏移。

Triage 决策（按序命中即停）：

1. 附件是 `.elf` 且未 strip → 直接找可疑函数符号与字符串，确定目标地址后再算栈偏移。
2. 只有 `.bin` → 按 `0x08000000` 反查向量表，推 Reset_Handler，再反汇编。
3. 有 qemu 脚本 → 先用 `-s -S` 起仿真，在 `HardFault_Handler` 下断点，喂长输入定位覆盖点。
4. 题面涉及 MPU/SAU → 先确认边界配置，判断目标区域是否可写可执行，再选 ret2func 还是 ret2gadget。
5. 以上都不成立（固件加密/签名/二次 bootloader）→ 转 `reverse-firmware-extraction.md` 先把镜像拆开。

## 核心知识点

### 1. 向量表：初始 MSP 与异常向量

- 前两个字固定是**初始 MSP**与**复位向量**，其后依次是 NMI(1)、HardFault(2)……SVC(11)、SysTick(15)，编号 16 起是外设 IRQ。
- M-profile 的向量表里存的是**绝对地址**，每个 Thumb 代码地址的 bit0 必须为 1；读出偶数说明这一槽根本没被填或指向数据。
- 上电时 CBSR/BOOT 引脚把 flash 别名到 `0x00000000`，异常从表基址取向量；运行期可用 `SCB->VTOR`（`0xE000ED08`）把表整体搬到 SRAM。
- 结论很短：**能改 VTOR 或能写表内容，就等于能决定下一次异常跳哪**，这是固件里最稳的一条控制流原语。
- 向量表长度随芯片 IRQ 数变化，末尾常补零；表后紧跟的就是 `.text` 首地址，可用来校验表基址是否对齐。

```python
import struct
raw = open("fw.bin", "rb").read()          # 假定 bin 从 0x08000000 起始
print("init MSP", hex(struct.unpack_from("<I", raw, 0)[0]))
for i in range(1, 16):                      # 1..15 = 系统异常
    v = struct.unpack_from("<I", raw, 4 * i)[0]
    print(f"vec{i:<2} {v:#010x} {'Thumb' if v & 1 else 'zero/data'}")
```

失败分支：若首字不在 `0x20000000` 区间，说明这段不是镜像起点，先按应用区偏移或 `.hex` 里的记录地址拼接，再用读出的 VTOR 值反推真实表基址。

### 2. Thumb 栈帧：8 字异常帧与 PC 槽

- 异常进入时硬件压 8 个字：`R0,R1,R2,R3,R12,LR,PC,xPSR`，R0 在最低地址，于是**PC 槽恒在帧基址 +0x18**、xPSR 在 +0x1C。
- 普通函数返回靠 `pop {r4-r7, pc}` 或 `bx lr`，PC 的值直接来自栈，覆盖到保存的 LR 槽就是一次控制流转移。
- Cortex-M 只有 Thumb：任何转移目标的 bit0 必须为 1，否则触发 UsageFault（INVSTATE）；`blx` 在 M-profile 上只用于切换状态位，实际仍按 Thumb 执行。
- 偏移算法：`off = 保存 LR 槽的地址 - 缓冲区首地址`；若要写的是异常帧里的 PC 槽，则是 `off = (帧基址 + 0x18) - 缓冲区首地址`。
- 8 字帧里 xPSR 的 bit9 是栈对齐标志，偏移算错 4 字节时常表现为对齐错误而不是跳转错误，别往 gadget 上找原因。
- 异常返回由 EXC_RETURN（`0xFFFFFFF9`/`0xFFFFFFFD` 等）决定回 MSP 还是 PSP，改它能把返回栈指针换到别处。
- 函数序言里的 `sub sp, #N` 决定了缓冲区到 SP 的真实距离，反汇编以它为准比按 C 源码数组长度估算可靠。

```python
from pwn import *
off = cyclic_find(leak_pc)            # 用 cyclic(256) 打崩，4 字节翻转复跑校验对齐
frame_pc = frame_base + 0x18          # 异常帧：R0 在帧基址，PC 在第 7 个字
payload  = flat(b"A" * off, p32(target | 1))   # 目标地址必须 |1 才进 Thumb
```

失败分支：覆盖后仍进 HardFault 且 LR 显示 `0xFFFFFFF9` 之类的 EXC_RETURN，通常是写坏了 xPSR 或栈没 8 字节对齐，补 4 字节 padding 重排 payload。

### 3. 异常、NVIC 与优先级屏蔽

- `PRIMASK`（`0xE000E410`）置 1 屏蔽除 NMI/HardFault 外的全部异常；`BASEPRI` 按优先级阈值屏蔽；`FAULTMASK` 连 HardFault 一起屏蔽，只剩 NMI 能打断。
- `HardFault_Handler` 占向量表偏移 `0x0C`，是"所有未处理 fault 的汇聚点"，改它比改任意一个 IRQ handler 都稳，因为制造一次 fault 比等待中断更容易。
- `svc #imm` 的 imm8 **硬件不使用**，handler 必须回到压栈 PC 指向的那条指令里回读；题目所谓"系统调用号"就是它，也是反查 SVC 处理表的钥匙。
- NVIC 的 `ISER/ISPR/IPR` 决定谁能否抢占；把某外设中断优先级抬到最高，可以让它在任意时刻打断主循环——这是裸机上少见的"异步控制流"入口。
- fault 状态在 `CFSR`（`0xE000ED28`）里按位区分 UsageFault/BusFault/MemManage，读它比看反汇编猜快得多。

```gdb
# gdb-multiarch 连上 qemu 之后
x/4wx 0xE000ED08          # VTOR 及相邻 SCB 字段
set *(unsigned int*)0xE000ED08 = 0x20000000   # 把向量表搬到 SRAM 开头
x/8wx 0x20000000
p/x $primask
p/x $control
```

失败分支：写 VTOR 后下一次异常仍走老表，多半是地址低 7 位没清（VTOR 有对齐要求），或当前处于 secure 态而写到的是 non-secure 别名。

### 4. MPU 与 SAU：权限边界就是攻击面

- MPU 的 `RBAR` 放基址（bit[31:5]）+ VALID(bit4) + 区域号；`RASR` 里 bit28 是 XN（不可执行）、bit[26:24] 是 AP、bit[5:1] 是 SIZE 字段——区域大小是 `2^(SIZE+1)` 字节，最小 32 字节。
- AP 编码：`0b011` 全读写、`0b010` 特权读写/非特权只读、`0b001` 仅特权读写、`0b000` 禁止访问；把栈区配成非特权可执行，等于把 shellcode 直接送上桌。
- 越界访问在 ARMv7-M 上触发 MemManage fault，在 ARMv8-M 的 secure 侧触发 SecureFault；fault 状态寄存器（`CFSR`/`SFSR`）会点名是哪个区域、哪类访问。
- SAU 用 `SAU_RNR` 选号、`SAU_RBAR` 写基址、`SAU_RLAR` 写上限 + NSC(bit1) + ENABLE(bit0)，寄存器组从 `0xE000EDD0` 起；NSC 位标出的那段是 non-secure 唯一能调进 secure 的门。
- 区域优先级按编号：编号大的覆盖编号小的，重叠区配置冲突时以高编号为准，这是 MemManage 误报最常见的来源。
- Armv8-M 的 MPU 按 secure/non-secure 分视图，同一段物理内存两侧权限可以不同，溢出跨世界时会先撞 SAU 再撞 MPU。

```c
/* 例：给 SRAM 开一个 1KB 的可读写区域（区域号 0） */
MPU->RBAR = (0x20000000u & ~0x1Fu) | (1u << 4);
MPU->RASR = (3u << 24) | (9u << 1) | 1u;   /* AP=full RW, SIZE=9 -> 1KB */
MPU->CTRL = MPU_CTRL_ENABLE_Msk | MPU_CTRL_PRIVDEFENA_Msk;
__DSB(); __ISB();
```

失败分支：刚写完 RASR 就进 MemManage，通常是基址没按 `2^(SIZE+1)` 对齐，或与背景映射重叠而更高编号区域优先——先关掉其它区域逐个验。

### 5. 内存布局、链接脚本与仿真复现

- 以 STM32 类芯片为例：`0x00000000` 是 flash 的启动别名，flash 本体 `0x08000000`，SRAM `0x20000000`，外设 `0x40000000`，PPB（SCS/NVIC/MPU/SAU）`0xE0000000`。
- `.data` 的初值放在 flash（LMA），运行时地址在 SRAM（VMA），由 startup 代码里的拷贝循环搬过去；`.bss` 只清不搬。
- `objcopy -O binary` 只保留 LMA 连续的段，符号全丢；要调试就留 ELF，要烧录才转 bin/hex。
- QEMU 常用板：`lm3s6965evb`、`netduino2`、`microbit`、`mps2-an385`、`stm32vldiscovery`；`-s -S` 起 gdbstub 并停在复位。真机侧则是 OpenOCD 接 ST-Link 再连 gdb。
- 板级模型决定了 RAM 大小与外设地址，`lm3s6965evb` 只有 64KB SRAM，payload 太长会在拷贝阶段就先撞栈。
- `-d in_asm,cpu` 打开 QEMU 执行日志，没有符号时也能看清跳转序列；gdb 的 `monitor info registers` 能读 `msp/psp/primask` 一类 M-profile 专属状态。

```bash
qemu-system-arm -M lm3s6965evb -kernel fw.elf -nographic -s -S
gdb-multiarch fw.elf -ex 'target remote :1234' -ex 'b Reset_Handler' -ex c
arm-none-eabi-readelf -l fw.elf          # 核对 LOAD 段的 LMA/VMA
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg   # 真机路线
```

失败分支：`-kernel` 起不来或 PC 停不到 Reset_Handler，先 `readelf -h` 比对 `e_entry` 与向量表复位槽，不一致就改用 `-device loader,file=fw.bin,addr=0x08000000` 装裸 bin。

### 6. 利用链：没有 system 时跳到哪

- 裸机固件不带 libc，`system` 不存在；可复用目标是固件里已有的"读 flag / 串口回显 / 解校验"函数，先 `readelf -s` 与字符串交叉定位。
- 其次才是 ROP：flash 里必然散落 `pop {r0, pc}`、`ldr r0, [sp, #x]; bx lr` 这类尾声片段，用 ROPgadget 的 `--thumb` 模式扫。
- 地址统一 `|1`；如果 gadget 落在奇数地址却按偶数填，表现就是 INVSTATE 而不是跳转失败，容易误判成"gadget 不存在"。
- 链条典型形态：`溢出 → pop {r0, pc} → r0=参数地址 → 目标函数`；参数是字符串指针时，把字符串一并写进同一段 payload 的栈上。
- 目标函数若依赖外设已初始化（UART、时钟），直接跳过去可能静默失败，先在仿真里沿原路径单步确认前置条件。
- 没有合适 gadget 时，`blx` 到函数内部跳过序言也能省一次参数设置，这类"半路入口"在 Thumb 里非常常见。
- 裸机没有 ASLR，栈上字符串地址固定，payload 里可以直接写死 SRAM 地址，不必先泄露。
- 若栈区不可执行，最终落点只能是已存在的代码，此时"能改向量表"比"能写栈"更值钱。

```python
# ROPgadget --binary fw.elf --thumb --only "pop|bx|ldr" 先筛出候选
chain = flat(b"A" * off, p32(pop_r0_pc | 1), p32(str_addr), p32(print_flag | 1))
```

失败分支：ret2func 后 PC 落在 `0x08000000` 段 +2 且立刻 HardFault，说明跳到了 Thumb 指令中间——把目标地址重新按符号表对齐后 `|1`，不要手写偏移。

## 攻击链与解题流程

### Step 1：判定固件形态与入口

**目的**：确认拿到的是 ELF、裸 bin 还是 hex，并读出初始 MSP 与复位向量，判断表基址。
**命令**：`file fw.bin; arm-none-eabi-readelf -h fw.elf; xxd -l 64 fw.bin`
**失败分支**：首字不是 RAM 地址 → 镜像不从 0 偏移开始，按 hex 记录地址或应用区偏移重拼。

### Step 2：静态恢复向量表与内存布局

**目的**：列出所有非零向量、定位 Reset_Handler 与 HardFault_Handler，读链接脚本确认段边界。
**命令**：`arm-none-eabi-objdump -d fw.elf | sed -n '/<Reset_Handler>:/,+40p'`，再 `readelf -l` 核对 LMA/VMA。
**失败分支**：反汇编一片空白 → 段没被正确映射，改用 `objdump -D -b binary -marm --adjust-vma=0x08000000`。

### Step 3：起仿真并定位覆盖偏移

**目的**：在可控环境里复现崩溃，用 cyclic 把"写到第几个字节"变成确定数字。
**命令**：`qemu-system-arm -M lm3s6965evb -kernel fw.elf -nographic -s -S`，另开 `gdb-multiarch fw.elf -ex 'target remote :1234'`，在 `HardFault_Handler` 下断后 `x/9wx $sp`。
**失败分支**：断点打不上且 PC 一开始就飞 → 向量表与 ELF 入口不一致，回到 Step 1 校正基址，别急着算偏移。

### Step 4：找可复用函数与 Thumb gadget

**目的**：确定 ret2func 的落点，或凑出一条 `pop {r0, pc}` 起头的链。
**命令**：`arm-none-eabi-nm -n fw.elf | grep -i -E "flag|print|uart"` 与 `ROPgadget --binary fw.elf --thumb --only "pop|bx|ldr"`。
**失败分支**：gadget 地址全是偶数或落在数据区 → 加 `--thumb` 并核对地址区间是否在 flash 可执行段内。

### Step 5：构造 payload 并验证控制流

**目的**：把偏移、目标地址、参数字符串拼成一次可复现的利用，并在仿真里确认 PC 命中目标。
**命令**：`python3 -c "from pwn import *; print(flat(b'A'*off, p32(t|1)))" | <发送到串口/文件输入>`
**失败分支**：命中目标函数但输出为空 → 参数寄存器没设对（r0 未指向字符串），或该函数依赖已初始化外设，改跳更早的初始化入口。

## 常见变体与绕过

- **向量表被搬进 SRAM 且 VTOR 已改**：溢出点不在主循环而在中断上下文时，先找 SRAM 里的表副本，改它比改 flash 更省事。
- **MPU 全开、栈区 XN**：不能直接跳栈上 shellcode，改为 ret2gadget 走 flash 内的既有代码，或先调 `MPU->RASR` 的写入函数放开 XN。
- **TrustZone-M 双世界**：non-secure 侧溢出只能改 non-secure 的表；要打 secure 得找 NSC 函数的参数校验缺陷（常见是指针未做范围检查）。
- **只给 `.hex` 或分段升级包**：先按 Intel HEX 记录重建连续镜像，注意记录地址回绕与 32 位扩展地址记录。
- **固件走二次 bootloader**：`0x08000000` 处是 loader，应用在 `0x08004000` 之类偏移，向量表在启动时被搬走，偏移算法要以应用自己的表为准。
- **软件栈保护（编译器 stack protector / 自定义哨兵）**：检查函数尾声有没有比对哨兵值，若有则改成覆盖函数指针或长跳表项，别硬怼返回地址。

## 工具与脚本模板

第一段用于快速把裸 bin 的向量表摊平，确认 MSP、复位向量和各异常入口是否存在：

    import struct
    raw = open("fw.bin", "rb").read()
    print("init MSP", hex(struct.unpack_from("<I", raw, 0)[0]))
    for i in range(0, 16):
        v = struct.unpack_from("<I", raw, 4 * i)[0]
        print(f"vec{i:<2} {v:#010x} {'Thumb' if v & 1 else 'zero/data'}")

第二段是两条调试通路的固定开场，`-s -S` 表示开 gdbstub 并停在复位，`-nographic` 把串口重定向到终端：

    qemu-system-arm -M lm3s6965evb -kernel fw.elf -nographic -s -S
    gdb-multiarch fw.elf -ex 'target remote :1234' -ex 'b HardFault_Handler' -ex c
    # 真机路线（ST-Link）：
    openocd -f interface/stlink.cfg -f target/stm32f1x.cfg
    gdb-multiarch fw.elf -ex 'target remote :3333' -ex 'monitor reset halt' -ex c

第三段把"符号 → 地址 → 载荷"串起来，`off` 来自 Step 3 的 cyclic 反查，`|1` 是 Thumb 位，`flat` 按小端拼接：

    from pwn import *
    fw = ELF("fw.elf")
    target = fw.symbols["print_flag"] | 1
    payload = flat(b"A" * off, p32(target))
    open("payload.bin", "wb").write(payload)

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `0x00000000` 当镜像真实基址 | 首字不像 `0x20000000` 段内地址，向量全像乱码 | M-profile 上 0 地址只是启动别名，裸 bin 按 `0x08000000` 对齐再解析 |
| 忘记地址 bit0 | 跳转后进 UsageFault（INVSTATE），PC 看似正常 | 所有代码目标统一 `|1`，含 gadget 与函数符号 |
| 用 objcopy 的 bin 配 ELF 符号调试 | 断点全部错位，反汇编对不上 | 调试加载 ELF，烧录才转 bin/hex，两者不要混用 |
| 把初始 MSP 当函数地址 | 一跳就崩在 SRAM 顶端附近 | 首字是栈顶指针不是代码，跳过它从复位向量取 |
| VTOR 写入未对齐地址 | 下一次异常直接锁死，无输出 | VTOR 低 7 位保留，按 0x80 以上 2 的幂对齐 |
| 认为 `.data` 初值已在 SRAM | 读到的参数是 0 或旧值 | 初值在 flash（LMA），需 startup 拷贝后才在 SRAM 可用 |

## 进阶方向

- 用 Unicorn 做指令级仿真替代整机 QEMU，方便读寄存器、改内存、批量跑 offset 搜索。
- 对固件里的校验函数做符号执行（angr/Triton），把"输入满足什么条件才走 flag 分支"自动解出来。
- 研究 TrustZone-M 的 NSC 边界：以 non-secure 身份构造越界指针，看 secure 侧是否漏做范围检查。
- 栈上 shellcode：在能改 MPU 或 `CONTROL` 寄存器的目标上，把执行权限与栈指针一起搬过去。
- 版本差分：同一系列固件的两个版本做函数级 diff，定位补丁点，反推 1-day 的可利用路径。

## 参考来源

1. ARM Developer Documentation（架构、处理器与工具文档总入口）https://developer.arm.com/documentation 访问于 2026-12-10
2. ARMv7-M Architecture Reference Manual（DDI 0403 最新版入口）https://developer.arm.com/documentation/ddi0403/latest/ 访问于 2026-12-10
3. QEMU Documentation（system 模式总览）https://www.qemu.org/docs/master/system/ 访问于 2026-12-10
4. QEMU Arm System emulation 目标与板级列表 https://www.qemu.org/docs/master/system/target-arm.html 访问于 2026-12-10
5. OpenOCD User's Guide https://openocd.org/doc/html/ 访问于 2026-12-10
6. Arm GNU Toolchain 下载与说明页 https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads 访问于 2026-12-10