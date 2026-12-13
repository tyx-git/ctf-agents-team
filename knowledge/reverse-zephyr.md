---
title: "CTF Reverse - Zephyr RTOS 固件逆向"
categories: ["reverse"]
topics:
  - "Cortex-M 向量表与 Zephyr 启动流程定位"
  - "设备树编译产物与 DT_ 宏到地址的映射"
  - "线程、栈与内核对象（k_thread/_kernel）"
  - "Kconfig 配置对二进制形态的影响"
  - "syscall 机制与用户态分区"
  - "Flash 提取、加载基址判定与 Ghidra 分析"
signals:
  - "偏移 0x00 的 4 字节初始 SP 落在 0x20000000 段，偏移 0x04 的 Reset 入口带 Thumb 位"
  - "镜像中出现 *** Booting Zephyr OS build 启动横幅"
  - "字符串含 k_thread、z_thread_stack_element、_kernel、z_syscall 等符号名"
  - "出现 z_arm_fault、k_sys_fatal_error、FATAL ERROR 等异常处理串"
  - "二进制含 /dts-v1/ 或 DT_N_S_、DT_NODELABEL 形式的宏残留"
  - "地址常量密集出现 0x40000000、0x50000000 等外设基址"
  - "镜像起始 0x200 字节处出现 0x96F3B83D（MCUboot image magic）"
  - "固件末尾大面积 0xFF 填充，体积在 64 KB–1 MB 之间"
load_when: "拿到 Cortex-M/RISC-V 裸机固件或 .bin/.hex，怀疑由 Zephyr 构建、需要恢复线程模型与外设访问逻辑时加载本文"
---

# CTF Reverse - Zephyr RTOS 固件逆向

> **适用版本**：Zephyr 2.7–4.x，Cortex-M0+/M3/M4/M33 与 riscv32 目标；MCUboot 1.7+ 的 image header 格式；Ghidra 11.x 的 raw binary 加载
> **最后更新**：2026-12-13
> **覆盖**：向量表判定、设备树产物还原、线程与栈结构、syscall 与用户态、Flash 提取与 Ghidra 配置、常见误判
> **参考**：Zephyr Project 官方文档、Zephyr 源码仓库、MCUboot 文档、Ghidra、CMSIS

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

- 看到固件前 4 字节是一地址且落在 `0x20000000` 段（Cortex-M 的 SRAM 基址）→ 这是初始 MSP，说明镜像从偏移 0 开始就是一个标准向量表，按裸机 Cortex-M 处理。
- 看到偏移 0x04 的值是奇数（低位置 1）→ 是 Thumb 模式的 `Reset_Handler` 地址，反汇编必须选 Thumb，否则整段代码会被解成 ARM 指令而完全不可读。
- 看到 `*** Booting Zephyr OS build v3.x.x ***` → 可直接确定是 Zephyr，且版本号对应上游 release，能据此拉取同版本源码比对函数布局。
- 看到符号名 `z_arm_fault`、`k_sys_fatal_error`、`z_thread_entry`、`z_cstart` → Zephyr 特征明确，优先按 `arch/arm/core/cortex_m/reset.S` 的启动顺序找 `z_cstart`。
- 看到字符串里有 `DT_N_S_` / `DT_NODELABEL` / `dts-v1` → 说明构建时开了设备树调试或断言把宏名带进了二进制，可反推节点与外设。
- 看到大量 `0x40000000`、`0x50000000`、`0x4001xxxx` 常量 → 是外设寄存器基址（STM32 的 APB/AHB 段），据此可判断用的是哪家 MCU 与哪些外设。
- 看到偏移 0x200 处出现 `0x96F3B83D` → 这是 MCUboot image header 的 magic，真实代码在 header 之后，且可能是 A/B 双区中的一区。
- 看到固件里成片的 `0xAA` 填充（不在文件尾而是在数据区）→ 是 `CONFIG_INIT_STACKS` 初始化过的线程栈，可用来定位栈边界与线程数量。
- 看到 `.hex`/`.bin` 体积与实际 flash 容量不匹配（缺头或缺尾）→ 提取时基址填错，需要按向量表重置值反推真实加载地址。
- 看到 ELF 而非裸 bin → 先 `readelf -S` 看有没有 `.symtab`，有符号就不要浪费时间做函数识别，直接 `nm` 导出。
- 看到成对的中断入口指针（表项两两一组：ISR 与参数）→ 是 `_sw_isr_table`，说明开了 `CONFIG_GEN_ISR_TABLES`，中断处理要从这张表反查而不是只看向量表。
- 看到数据区有一串指向 `0x2000xxxx` 的指针且每项前带状态字 → 大概率是 `k_thread` 链表，可顺着枚举全部线程与入口。
- 看到 `.rodata` 里出现 `zephyr,console` 或 `zephyr,shell-uart` 字样 → 设备树 chosen 节点被字符串化，控制台外设可据此精确定位。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 裸 bin 无基址 | 前 8 字节像 SP+入口 | 按 0x08000000（STM32）或 0x00000000（nRF）各试一次，看 xref 是否自洽 |
| 有 MCUboot header | 0x200 处有 0x96F3B83D | 跳过 0x200 再解析向量表，注意 slot 选择 |
| 有 ELF | readelf 有 .symtab | 直接 nm/objdump，不要 raw 加载 |
| 疑似带 SoftDevice | 0x00000000 段代码量与向量表不符 | 从 0x00026000/0x00027000 附近找第二个向量表 |
| 用户态启用 | 出现 `_k_syscall_table` 或 `svc` 密集 | 重点看 syscall 分发与 `k_object` 校验 |
| RISC-V 目标 | 入口不含 Thumb 位、`ecall` 指令 | 换 riscv32 little-endian，基址常 0x20000000/0x80000000 |

补测清单（按序，命中即停）：先 `xxd -l 64` 看 SP/Reset 是否合理；再 `strings -n 6 | grep -i zephyr` 找版本横幅；接着 `readelf -h` 判断是否 ELF；然后 `binwalk` 看有无嵌套压缩或 MCUboot 头；最后 `arm-none-eabi-objdump -D -b binary -marm` 试反汇编首 256 字节，确认指令密度。

## 核心知识点

### 向量表与启动流程

- Cortex-M 的向量表第 0 项是初始 MSP（不是函数指针），第 1 项是 Reset 入口，之后依次 NMI、HardFault、MemManage、BusFault、UsageFault、SVCall、PendSV、SysTick，再往后是外设 IRQ。
- Zephyr 的向量表由 `gen_isr_tables.py` 生成，放在 `.vectors` 段，符号为 `_vector_start`/`_vector_end`；表项数量由 `CONFIG_NUM_IRQS` 与设备树里的中断控制器决定。
- `Reset_Handler` 很短，只做 `bl z_cstart`（旧版本为 `__Cstart`）；`z_cstart` 才是真正的 C 入口，负责 `.data` 拷贝、`.bss` 清零、`z_sys_init_run_level`。
- 初始化分 `PRE_KERNEL_1`、`PRE_KERNEL_2`、`POST_KERNEL`、`APPLICATION`、`SMP` 五级，`SYS_INIT` 注册的函数按级别排序执行，阅读理解启动顺序必须按这个级别看。
- `z_cstart` 最后调用 `z_sys_init_run_level` 与 `bg_thread_main`/主线程入口，`main()` 在 `z_thread_entry` 里被调用，不是直接在复位流程里。
- 向量表的 IRQ 项在开启 `CONFIG_GEN_ISR_TABLES` 时指向 `isr_wrapper`，由它查 `_sw_isr_table` 再跳真实 handler；所以 IRQ 入口地址可能全都一样，这是正常的。
- `.data` 的初值在 flash 里另存一份（LMA ≠ VMA），裸 bin 反汇编时这段会被误当代码，需要在 Ghidra 里单独标记。
- 若开了 `CONFIG_XIP`（多数 flash 目标默认），代码直接在 flash 执行，RAM 只放数据；若开了 `CONFIG_CODE_DATA_RELOCATION` 或 RAM 运行，入口会先自我搬运。
- `CONFIG_BOOTLOADER_MCUBOOT` 时应用镜像偏移不是 0，向量表前会有 0x200 字节 header，`VTOR` 会被设为应用区起点。
- 判断入口最稳的办法是：把偏移 0 的 SP 值与 RAM 区间比对，再把偏移 4 的值减去 1 后作为函数地址去反汇编，看是否像一段 `bl` 序列。

```python
# vec.py —— 粗校验向量表，判断基址与架构（仅标准库）
import struct, sys
data = open(sys.argv[1], 'rb').read()
sp, reset = struct.unpack('<II', data[:8])
print('SP=0x%08x  RESET=0x%08x  thumb=%s' % (sp, reset, bool(reset & 1)))
# 常见 Cortex-M SRAM 段：0x20000000 / 0x10000000（CCM）
print('SP 合理:', 0x1FFF0000 < sp <= 0x20080000)
# 若 0x200 处是 MCUboot header，则再往后看一组
if len(data) > 0x208 and struct.unpack('<I', data[0x200:0x204])[0] == 0x96F3B83D:
    sp2, reset2 = struct.unpack('<II', data[0x200 + 0x20:0x200 + 0x28])
    print('MCUboot slot: SP=0x%08x RESET=0x%08x' % (sp2, reset2))
```

### 设备树编译产物

- Zephyr 用设备树描述硬件，`dts/<board>.dts` 经 `dtc` 预处理后与 SoC 的 `.dtsi` 合并，最终展开结果在构建目录的 `zephyr.dts`，与 C 代码同源。
- 编译期会生成 `devicetree_generated.h`，把所有节点、属性、`reg` 地址编译成 `DT_N_S_...` 宏；`DT_REG_ADDR(node)` 最终就是一个整数常量，直接内联进代码。
- 因此固件里看不到节点名，只能看到 `0x40000000` 这类绝对值；要还原「这个地址是什么外设」，必须拿同一块板的 `zephyr.dts` 反查。
- `DT_NODELABEL(uart0)`、`DT_ALIAS(led0)` 这类别名在生成的头文件里被展开成 `DT_N_S_soc_S_uart_40000000`，字符串形式若被断言打印出来，就是最好的线索。
- `reg = <0x40000000 0x1000>` 中第一个 cell 是基址、第二个是长度（`#address-cells`/`#size-cells` 决定 cell 数），长度常被用来校验推测。
- `interrupts = <...>` 与 `interrupt-parent` 决定 IRQ 号，`gen_isr_tables.py` 据此排布 `_sw_isr_table`，是定位外设 handler 的索引。
- `chosen` 节点里的 `zephyr,console`、`zephyr,flash`、`zephyr,sram` 给出控制台与内存布局，逆向时先找 console 就能定位 printf 类函数。
- 设备树还可以声明 `zephyr,memory-region`、`zephyr,code-partition`，影响链接脚本，解释为什么某些代码在非常规地址。
- 若题目给了 `.dts`/`.dtsi` 源文件，几乎等于给了外设地图：把 `reg` 地址 grep 进反汇编，能立刻给函数命名。
- `dtc -I dtb -O dts` 可以反编译 dtb；部分固件会把编译后的 dtb 作为独立 section 附带，搜 `0xD00DFEED` magic 即可。

```bash
# 从构建目录还原设备树与宏
ninja -C build dts                      # 生成 build/zephyr/zephyr.dts
grep -n "reg = <0x4" build/zephyr/zephyr.dts | head -20
grep -rn "DT_N_S_" build/zephyr/include/generated/devicetree_generated.h | head
```

### 线程、栈与内核对象

- Zephyr 的线程用 `struct k_thread` 描述，关键字段有 `thread_state`、`stack_obj`、`stack_info.start/size`、`entry`、`pEntry`、`prio`、`base.thread_state`。
- 栈对象是 `struct z_thread_stack_element` 数组（本质 `char[]`），`K_THREAD_STACK_DEFINE` 展开成对齐到 `Z_THREAD_STACK_OBJ_ALIGN` 的静态数组，符号名通常含线程名。
- `_kernel` 是全局单例，`_kernel.cpus[0].current` 指向当前线程，`ready_q` 是就绪队列；找到 `_kernel` 的地址后，所有线程都能顺着链表枚举出来。
- 创建线程走 `k_thread_create()`，参数含栈指针、栈大小、入口、参数 1/2/3、优先级、选项；在反汇编里表现为连续 7 个参数入栈/寄存器。
- `CONFIG_INIT_STACKS=y` 时栈会被填成 `0xAA`，运行一段时间后未被覆盖的区域仍是 `0xAA`，据「最后非 0xAA 地址」可算出栈使用峰值。
- `CONFIG_STACK_SENTINEL=y` 会在栈顶放哨兵，溢出时触发 `k_sys_fatal_error_handler`；逆向时看到哨兵检查代码就说明开了该选项。
- 栈大小由 `CONFIG_MAIN_STACK_SIZE`、`CONFIG_SYSTEM_WORKQUEUE_STACK_SIZE`、`K_THREAD_STACK_DEFINE` 决定，全静态分配，没有堆参与。
- 线程优先级数值越小优先级越高（协作式/抢占式取决于 `CONFIG_NUM_COOP_PRIORITIES`），`k_sched_lock` 会造成不可抢占区间，动态调试时容易误判卡死。
- `k_sem`、`k_mutex`、`k_msgq`、`k_fifo` 是常用同步原语，`k_msgq` 结构里能看到 `buffer_start`、`max_msgs`、`msg_size`，消息体里常藏校验数据。
- 系统线程固定存在：`idle`（每个 CPU 一个）、`sysworkq`、`logging`；看到 `z_idle_threads` 就能定位 idle 循环，通常包含 `arch_cpu_idle`。
- 线程名在 `k_thread.name` 里，`CONFIG_THREAD_NAME=y` 时才会写入并保留；开了 `CONFIG_THREAD_MONITOR` 还能通过 `k_thread` 链表 dump 全部线程。

### Kconfig 与二进制形态

- `.config` 文件本身不会进固件，但大量 `CONFIG_*` 会以断言字符串、日志 TAG、错误信息的形式残留，`strings | grep CONFIG_` 常能捞出十几条。
- `CONFIG_LOG=y` 会引入 `log_*` 与后端线程，二进制明显变大；`CONFIG_PRINTK=y` 才有 `printk`，纯 `LOG` 项目里找不到 printf。
- `CONFIG_ASSERT=y` 会把 `__ASSERT` 的表达式文本编进 `.rodata`，这是恢复变量名与逻辑条件的最好材料。
- `CONFIG_DEBUG`/`CONFIG_DEBUG_INFO` 打开时 ELF 里带 DWARF，即使被 strip，`.debug_*` 段也可能残留；`readelf -S` 先看有没有。
- `CONFIG_USERSPACE=y` 会引入系统调用表与 `k_object` 权限校验，代码里出现大量 `svc` 与 `z_impl_` 前缀函数。
- `CONFIG_FPU`/`CONFIG_FP_SHARING` 影响上下文切换代码，`CONFIG_ARM_MPU` 影响内存域配置，二者都会在启动早期出现写寄存器的序列。
- `CONFIG_NEWLIB_LIBC` vs `CONFIG_MINIMAL_LIBC` 决定了 `memcpy`/`strcmp` 的来源：前者是 newlib 实现（体积大、可识别），后者是 Zephyr 自带精简版。
- `CONFIG_CBPRINTF_FP_SUPPORT` 会影响格式化函数的体积与浮点常量，题目若涉及浮点校验可据此判断 printf 家族函数。
- 配置还会改变函数是否被内联：`CONFIG_SIZE_OPTIMIZATIONS` 下小函数大量内联，符号边界消失，需要靠调用图而不是符号表。

| 配置 | 二进制可见特征 | 逆向影响 |
| --- | --- | --- |
| CONFIG_USERSPACE | `_k_syscall_table`、`svc` 指令密集 | 逻辑被拆成 `z_impl_*` 与 syscall 包装 |
| CONFIG_INIT_STACKS | 数据区成片 0xAA | 可测栈深、定位线程 |
| CONFIG_ASSERT | `__ASSERT` 文本串 | 直接读到条件表达式 |
| CONFIG_LOG | `log_*` 与后端线程 | 日志格式化函数可作定位锚点 |
| CONFIG_NEWLIB_LIBC | 体积大的 memcpy/strcmp | 标准库函数可被识别库签名 |

### syscall 机制与用户态

- 只有 `CONFIG_USERSPACE=y` 时才存在系统调用路径；内核态线程调用 `k_*` 时直接走 `z_impl_k_*`，用户态线程才需要陷入。
- Cortex-M 上用 `svc` 指令陷入（异常号 11），RISC-V 上用 `ecall`；陷入后由 `z_arm_svc`/`arch_syscall_*` 按调用号分发。
- 调用号由脚本在构建期分配，落在 `_k_syscall_table` 里，表项是函数指针；`_k_syscall_table` 的地址可在 `.rodata`/`.data` 中按「连续函数指针数组」特征定位。
- `z_impl_` 前缀是内核实现，`k_` 是对外 API；用户态版本由宏生成包装，反汇编里表现为「参数搬进约定寄存器 + svc + 返回值检查」。
- 用户态线程的栈与内核对象都要通过 `k_object_access_grant` 授权，未授权访问会触发 `K_OOPS`，这是动态调试时的常见崩溃点。
- 内存域由 MPU 配置（`arm_core_mpu_dev.h` 系列），用户态只能访问被授权的区域；若题目要求「绕过校验」，MPU 配置往往就是突破口。
- `CONFIG_USERSPACE` 下 `main()` 默认仍是内核线程，除非显式 `k_thread_user_mode_enter`；不要一看到 syscall 就认为主逻辑在用户态。
- 系统调用表的存在意味着「同一函数有两份」：`z_impl_k_sem_take` 与用户态包装，交叉引用时要合并看。

### 常见 MCU 与 BSP 差异

- STM32 系列：flash 在 `0x08000000`、SRAM 在 `0x20000000`，向量表固定偏移 0；部分型号带 CCM RAM（`0x10000000`），默认堆栈不放在那里。
- nRF52 系列：flash 从 `0x00000000` 起、RAM 在 `0x20000000`；带 SoftDevice 时应用区被推后，起点由 `CONFIG_FLASH_LOAD_OFFSET` 决定（S140 上常见 `0x00026000`/`0x00027000`）。
- nRF5340 双核：app core 与 net core 各有一份镜像，net core 镜像常被塞进 app core flash 的末尾，提取时要按地址范围切开。
- ESP32 系列：Zephyr 支持分区表机制，`CONFIG_PARTITION_TABLE_OFFSET` 常见为 `0x8000`，前面还有 bootloader，裸 bin 偏移不等于运行地址。
- Cortex-M33 带 TrustZone：非安全镜像可能被别名到另一段地址（如 `0x0C000000`），加载基址必须按 NS 别名换算，否则 xref 全断。
- RISC-V 目标：基址常见 `0x80000000` 或 `0x20010000`，无 Thumb 位，反汇编器选 `RISCV:LE:32:RV32I`，指令对齐 2 字节（压缩指令）。
- 段顺序由链接脚本决定：`.vectors` → `.text` → `.rodata` → `.data`（LMA 在 flash）→ `.bss`（NOLOAD，不占文件），flash dump 里不会出现 `.bss` 内容。
- BSP 的 `board.c` 与设备树决定早期时钟与引脚复用；启动后立刻 fault，优先怀疑时钟初始化与外设基址不匹配。
- 同一块板的不同 revision 可能改 flash 大小与 RAM 布局，题目给的 `defconfig` 比板名更可信。
- `CONFIG_FLASH_LOAD_OFFSET` 非 0 时，文件内偏移与运行地址不再相等，反汇编基址必须叠加该补偿。
- 带外部 QSPI flash 的板子（nRF52840 DK 等）代码可能 XIP 执行而数据段在外部器件，dump 时要分别取两片存储。
- 判断 MCU 最快的方式：统计外设基址常量落在 `0x40000000`（STM32 APB1/AHB1）、`0x50000000`（STM32 AHB2）、`0x40000000`（nRF）等段，再结合字符串里的型号名。

| 厂商/系列 | 典型 flash 基址 | 识别特征 |
| --- | --- | --- |
| STM32F4/F7 | 0x08000000 | 外设常量集中在 0x4000/0x5000 段 |
| STM32H7 | 0x08000000 | 出现 0x30000000（D2 SRAM）引用 |
| nRF52840 | 0x00000000 | 0x4001xxxx、0x5000xxxx（GPIO/POWER） |
| nRF5340 | 0x00000000 | 两组向量表、`nrf_802154` 串 |
| ESP32 | 0x00010000 | 分区表偏移 0x8000、`esp_image` 头 |
| RISC-V 开发板 | 0x80000000 | 无 Thumb、`ecall`、压缩指令 |
| 通用 Cortex-M0+ | 0x00000000 | 向量表小、外设少、代码 < 64 KB |

### Flash 提取、基址与 Ghidra 加载

- STM32 系列 flash 映射在 `0x08000000`（部分型号别名到 `0x00000000`），nRF52 在 `0x00000000`，两者决定了 raw 加载基址。
- 从 `.hex` 转 bin 用 `objcopy -I ihex -O binary`，注意 hex 里记录的地址范围可能不连续，转换会按最小地址补齐，导致基址偏移。
- 有调试口时优先 `openocd` + `dump_image`，拿到的是真实 flash 内容，避免打包头干扰；`pyocd` 亦可。
- Ghidra 加载 raw binary 时语言选 `ARM:LE:32:Cortex`（Cortex-M）或 `RISCV:LE:32:RV32I`，基址填实际加载地址，入口填 `reset & ~1`。
- 加载后先做 `Disassemble`（不要全量 auto-analyze，先看前 256 字节），确认指令密度正常再全量分析。
- 向量表要在 Ghidra 里手工标成指针数组，才能让 IRQ handler 被识别成函数；否则中断处理全是「未定义」。
- 外设寄存器用 SVD 加载（SVD-Loader 扩展），把 `0x40000000` 段命名成 `USART1->DR` 之类，逻辑可读性提升最大。
- 若函数边界破碎（Thumb 的 `bl` 后跟字面量池），用 `-D` 反汇编对照 objdump，确认是不是把字面量当成了指令。
- 分析顺序：向量表 → 复位入口 → `z_cstart` → `main` → 字符串 xref → 校验函数。

## 攻击链与解题流程

### Step 1 提取并归一化镜像

**目的**：拿到干净、地址正确的固件字节流。
**命令**：`objcopy -I ihex -O binary app.hex app.bin && xxd -l 32 app.bin && binwalk app.bin`
**失败分支**：hex 转换后向量表不合理（SP 不在 RAM 段）时，说明 hex 起始地址不是 flash 起点，改用 `arm-none-eabi-objcopy --change-addresses` 或直接按 hex 记录的最大/最小地址重排；有 MCUboot 头则跳过 0x200。

### Step 2 判定架构、基址与入口

**目的**：让反汇编器输出可读代码，而不是一堆 `.word`。
**命令**：`python vec.py app.bin`；Ghidra 里选 `ARM:LE:32:Cortex`，base 填 `0x08000000`，entry 填 `reset & ~1`。
**失败分支**：首条指令解出来是 `push {r4, lr}` 之外的怪指令，说明 Thumb 位没清或基址错了；换 `0x00000000`/`0x08000000` 各试一次，看 `bl` 目标是否落在镜像范围内。

### Step 3 恢复符号与结构

**目的**：把裸地址变成有名字的函数与外设。
**命令**：有 ELF 时 `arm-none-eabi-nm -n app.elf > syms.txt`；无符号时按字符串 xref 建名：`strings -t x app.bin | grep -E "flag|check|key"`，再在 Ghidra 里对地址做 xref。
**失败分支**：字符串被压缩或加密（`strings` 无输出）时，改从 `k_thread`/`_kernel` 结构特征与向量表 IRQ 号反推；仍无进展则用 `CONFIG_ASSERT` 残留文本做锚点。

### Step 4 定位校验逻辑

**目的**：找到读输入、比较、输出结果的那条路径。
**命令**：由 console 的 `zephyr,console` 节点地址找 UART 寄存器 xref，回溯到调用 `printk`/`printf` 的函数，再向上找调用者。
**失败分支**：没有串口输出（`CONFIG_PRINTK` 关闭）时，改从输入源入手：按键 GPIO、I2C/SPI 外设的 `reg` 地址 xref、或 `k_msgq` 的消费者线程；也可能逻辑在中断上下文里，需要看 `_sw_isr_table`。

### Step 5 求解并动态验证

**目的**：把算法还原成脚本，或直接在模拟器里跑通。
**命令**：`qemu-system-arm -M netduinoplus2 -kernel app.elf -nographic`（或 Renode 加载同一 ELF），配合 gdb-multiarch `target remote :3333`。
**失败分支**：QEMU 缺外设模型导致卡在时钟初始化时，改用 Unicorn 只模拟校验函数（把 flash 段与 RAM 段映射好，从函数入口开始），或直接在真机/开发板上跑。

## 常见变体与绕过

- **MCUboot 双区镜像**：header 在 0x200，slot0/slot1 各一份；判据是 0x200 处有 `0x96F3B83D` 且文件尾也有相同 header，需确认运行的是哪一区。
- **带 SoftDevice 的 nRF 固件**：应用区被推到 0x00026000 之后；判据是 0x00000000 段代码量远小于文件大小，且 0x00026000 附近出现第二个向量表。
- **保留 ELF + 符号**：题目直接给 `.elf`；判据是 `readelf -S` 有 `.symtab`，直接 `nm` 即可，不需要函数识别。
- **riscv32 目标**：无 Thumb 位，入口地址为偶数；判据是首条指令解成 `auipc`/`addi` 且 `ecall` 出现在系统调用处。
- **开启 CONFIG_USERSPACE**：出现 `svc` 密集区与 `_k_syscall_table`；判据是存在连续函数指针数组且被 `svc` 后的分发代码引用。
- **TrustZone-M 非安全镜像**：`CONFIG_TRUSTED_EXECUTION_NONSECURE` 下镜像被链接到非安全别名地址；判据是向量表存在但 RAM 访问立即触发 fault，需要按 NS 别名重定位。
- **NCS/nRF Connect SDK 变体**：Zephyr 加 Nordic 私有驱动，多出 `nrfx_*` 符号；判据是字符串里同时出现 `zephyr` 与 `nrfx`。
- **固件被压缩或加密**：binwalk 熵接近 8；判据是找不到向量表但体积像正常固件，需在 bootloader 里找解压/解密例程。
- **全内联优化构建**：`CONFIG_SIZE_OPTIMIZATIONS` 下函数被大量内联；判据是符号表里函数极少但代码量很大，需按调用图分析。
- **代码在 RAM 运行**：启动早期自我搬运；判据是复位入口先做一段 `memcpy` 式循环再到主逻辑，Ghidra 里要给 RAM 段单独建块。

## 工具与脚本模板

- `arm-none-eabi-objdump -D -b binary -marm -Mforce-thumb`：无 ELF 时的反汇编兜底，`-Mforce-thumb` 强制 Thumb 解码。
- `arm-none-eabi-readelf -S/-h`：判断是否 ELF、有无符号与调试段。
- `arm-none-eabi-nm -n`：按地址排序列出符号，直接得到函数边界。
- `gdb-multiarch` + `openocd`：`dump_image flash.bin 0x08000000 0x100000` 提真实 flash。
- `pyocd`：无 OpenOCD 环境时的替代，`pyocd commander -t <target>` 后 `save`。
- `binwalk -e`：识别 MCUboot 头、嵌套压缩与 FAT/romfs。
- `unblob`：比 binwalk 更强的分片提取，处理厂商自定义头更稳。
- `Ghidra`：raw 加载 + 向量表标记 + SVD-Loader 命名外设。
- `radare2`：`r2 -a arm -b 16 -m 0x08000000 app.bin`，快速 `pd` 看指令流。
- `qemu-system-arm`：`-M netduinoplus2`/`-M microbit` 可跑部分 Zephyr 样例。
- `Renode`：外设模型比 QEMU 全，适合跑完整固件并挂 UART。
- `dtc`：`dtc -I dtb -O dts` 反编译设备树二进制。
- `imgtool`（MCUboot）：校验/剥离 image header，`imgtool verify`。

```python
# find_str_xref.py —— 在裸 bin 里找字符串并给出可能的字面量池地址
# 依赖：仅标准库；配合 Ghidra 的 "Search -> For Address" 使用
import re, sys
data = open(sys.argv[1], 'rb').read()
base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x08000000
pat = re.compile(rb'[ -~]{5,}')
for m in pat.finditer(data):
    s = m.group().decode('latin-1')
    if any(k in s.lower() for k in ('flag', 'key', 'pass', 'check', 'zephyr')):
        print('0x%08x  %s' % (base + m.start(), s))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反汇编全是 `.word` | Thumb 位没设或语言选了 ARM 而非 Cortex | 入口用 `reset & ~1`，语言选 `ARM:LE:32:Cortex` |
| 基址填 0 后所有 xref 断裂 | 实际 flash 在 0x08000000 | 按 MCU 家族改基址，验证 `bl` 目标落在镜像内 |
| 向量表看起来合理但代码是数据 | 加载到了 MCUboot header 区 | 跳过 0x200，或在 Ghidra 里对应用区建块 |
| `.data` 段被当代码 | flash 里存的是初值副本 | 标记为数据块，按链接脚本 VMA 建 RAM 块 |
| QEMU 卡在时钟初始化 | 外设模型缺失 | 换 Renode，或 Unicorn 只跑目标函数 |
| 把 SoftDevice 当应用代码 | nRF 固件前半段是协议栈 | 从第二个向量表开始分析 |
| 改了字节后校验仍过 | 校验用 CRC 而非直接比较 | 找 CRC 表/多项式常量，重算而非改值 |
| 符号地址未重定位 | ELF 的 VMA 与加载地址不同 | 按 program header 的 p_paddr 修正 |

- 验证：把 `reset & ~1` 处的字节按 Thumb 解出的第一条指令是 `bl`/`push` 类，才算入口判定正确。
- 验证：向量表第 2–15 项要么落在镜像内、要么等于同一个 `isr_wrapper` 地址，才算表结构解读正确。
- 验证：`_kernel` 结构里 `cpus[0].current` 指向的地址落在 `.bss` 且其 `stack_info.start` 在 RAM 段，才算线程模型还原正确。
- 验证：在 Unicorn 里跑到校验函数返回时，寄存器值与静态推断一致，才算算法复原正确。
- 验证：修改一个输入字节后校验结果翻转，才说明找到的是真正的判定点而非旁路分支。

## 进阶方向

- 复现 `gen_isr_tables.py`：用同一份 `zephyr.dts` 生成 `_sw_isr_table`，与固件里的表逐项比对，验证 IRQ 映射推断。
- 写一个 Zephyr 结构体恢复脚本：以 `_kernel` 魔数为锚点，按版本差异（2.7/3.x/4.x）自动匹配 `k_thread` 布局。
- 用 `CONFIG_ASSERT` 文本重建变量名：统计断言串里的表达式，反推局部变量语义，评估还原率。
- 研究 MPU 配置与用户态逃逸：在 QEMU 里改 MPU 域，验证越权访问路径，这是「绕过校验」类题的高价值方向。
- 对比不同 libc（minimal vs newlib）编译出的 `memcpy` 指纹，建立函数识别签名库。
- 探索 MCUboot 的 TLV 区：`imgtool` 能读出的 TLV 里可能带版本、哈希与自定义 tag，是隐藏数据的常见位置。
- 用差分固件（只改一个 Kconfig）对比二进制，量化配置对代码布局的影响，建立「配置→形态」映射表。

## 参考来源

- Zephyr Project 官方文档：https://docs.zephyrproject.org/latest/ （访问于 2026-12-13）
- Zephyr 源码仓库：https://github.com/zephyrproject-rtos/zephyr （访问于 2026-12-13）
- Zephyr 架构目录（启动与向量表实现）：https://github.com/zephyrproject-rtos/zephyr/tree/main/arch （访问于 2026-12-13）
- MCUboot 文档：https://docs.mcuboot.com/ （访问于 2026-12-13）
- Ghidra：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- CMSIS（Cortex-M 核心与外设规范）：https://github.com/ARM-software/CMSIS_5 （访问于 2026-12-13）
- QEMU 文档：https://www.qemu.org/docs/master/ （访问于 2026-12-13）
