---
title: "CTF Reverse - Game Boy Advance ROM：ARM7TDMI 与卡带结构还原"
categories: ["reverse"]
topics:
  - "GBA 卡带头部字段与校验和"
  - "ARM/Thumb 混合代码的识别与切换"
  - "BIOS SWI 调用与常用功能号"
  - "卡带存档类型与 DMA/I-O 寄存器"
signals:
  - "文件大小 4MB/8MB/16MB 且 0xA0 处有游戏标题 ASCII"
  - "0x00 处是 ARM 分支指令（0xEA 开头）且 0xA0 有 Nintendo logo"
  - "Ghidra 按 ARMv4T 加载后入口 0x080000C0 附近出现 SWI 0x0B/0x12"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Game Boy Advance ROM：ARM7TDMI 与卡带结构还原

> **适用版本**：GBA / GBA SP（AGB-001/101）实机与兼容掌机；ARM7TDMI 内核（ARMv4T、小端、16.78MHz）；卡带 4MB/8MB/16MB/32MB；Ghidra 11.x、arm-none-eabi-binutils 2.4x、mGBA 0.10.x
> **最后更新**：2026-12-10
> **覆盖**：卡带头部字段与双校验和、地址空间与 I/O 寄存器、ARM/Thumb 混合代码识别、BIOS SWI 功能号、存档类型判定、静态还原与 patch 路线
> **参考**：GBATEK 硬件参考、ARM7TDMI Technical Reference Manual、ARM Architecture Reference Manual（ARMv4T）、CowBite 虚拟硬件规格、Ghidra ARM 处理器模块文档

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

- 文件大小恰为 4MB/8MB/16MB/32MB 且 `0x04` 起 156 字节与固定 Nintendo logo 逐字节相同 —— 基本可判为未截断的 GBA 卡带镜像。
- `0x00` 处 4 字节是 `0xEAxxxxxx` 形态的 ARM `B`，目标几乎总是 `0x080000C0`；这 4 字节不是数据而是入口跳转，删掉它程序立刻跑飞。
- `file` 只会给出 data、`binwalk` 也切不出段 —— 别指望容器格式，GBA ROM 就是裸物理地址空间镜像，文件偏移与虚拟地址只差一个 `0x08000000`。
- 反汇编若在 `0xB5xx`/`0xBDxx` 处成片报 undefined instruction 或整段错位，说明基址或 T 位设错，而不是代码被加密。
- 卡带内密集出现 `SWI 0x05`（Thumb 编码 `0xDF05`）与常量 `0x04000130`，是典型「等 VBlank + 读按键」主循环，题目逻辑几乎都挂在这条循环上。
- `0x00` 的 B 目标落在 `0x08000000`–`0x08000010` 之内（自跳循环）说明入口被改成死循环、多半是反调试；头部 192 字节后紧跟高规律 4 字节数据则说明被插了引导块或壳，两种情况都先判真实入口再装载。

逐信号展开：

- 看到 `0xA0`–`0xAB` 的 12 字节大写 ASCII 标题与 `0xAC` 的 4 字节游戏码（如 `AGSE`）说明这是完整头，下一步查 `0xB2` 是否为 `0x96`、`0xBD` 是否自洽。
- 看到 `0x04`–`0x9F` 的 logo 被改动哪怕 1 字节，说明镜像被 patch 过或题目故意做「防 dump」，下一步与官方 156 字节逐字节比对定位改动点。
- 看到 ROM 内 ASCII `SRAM_V`/`EEPROM_V`/`FLASH_V`，说明存档库被静态链进来，下一步先按串判定介质类型，别急着追主循环。
- 看到入口附近 `SWI 0x0B`（CpuSet）或 `SWI 0x12`（LZ77UnCompVram），说明代码在搬运/解压资源，下一步先把压缩流 dump 成素材再谈逻辑。
- 看到 `0xE9xxxxxx`（ARM `LDM/STM`）与 `0xB5xx`（Thumb `PUSH`）交替出现，说明 ARM/Thumb 混编，下一步按 `BX` 目标逐段切 T 位。
- 看到 `0x0E000000`/`0x0D000000` 常量与 DMA3 寄存器同时出现，说明代码在访问备份介质，下一步先判 SRAM/EEPROM/FLASH 再看存档内容。
- 看到 ROM 里成对的 `0xAA 0x55` 写入序列与 `0x5555`/`0x2AAA` 地址，说明实现了 FLASH 命令协议，下一步按这两个魔数反查写入函数。
- 看到 `0x02000000` 起被大段 `LDR/STR` 循环填充，说明在解压或解码素材，下一步跟 `r0/r1` 找源地址与目的地址。

| 观测 | 推断 |
| --- | --- |
| 0x04 段与官方 logo 一致 | 原生卡带镜像，可直接按 0x08000000 装载 |
| 0x00 的 B 解出非 0xC0 目标 | 入口被改，Ghidra 入口按实算值设 |
| 0xB2 ≠ 0x96 | 头部被写坏或经过二次打包工具 |
| 有 SRAM_V/EEPROM_V/FLASH_V 串 | 存档介质类型已确定，优先解析存档区 |
| 0x10/0x20/0x30 高字节的 4 字节头连片 | LZ77/Huff/RL 压缩资源，先解压 |

## 核心知识点

### 1. 头部布局：0x00 分支、0x04 logo、0xA0 标题与 0xBD 校验位

GBA 卡带头共 192 字节（`0x000`–`0x0BF`），`0x080000C0` 之后才是真正入口。BIOS 上电只硬校验两件事：`0x04` 起 156 字节的 Nintendo logo，以及 `0xBD` 的补码校验位；任一不过就直接白屏，所以「改一个字节就跑不起来」是本题型最高频的第一个坑。

- `0x00`–`0x03`：32 位 ARM `B`，正常值 `0xEA00002E`，目标 = `0x08000000 + 8 + (imm24 << 2)` = `0x080000C0`。
- `0x04`–`0x9F`：Nintendo logo，156 字节固定位图，是判定「是不是 GBA ROM」最硬的指纹。
- `0xA0`–`0xAB`：12 字节标题，大写 ASCII，不足补 `0x00`，题目标题常在此埋提示。
- `0xAC`–`0xAF`：4 字节游戏码（`A`–`Z`/`0`–`9`），模拟器按它命名存档目录。
- `0xB0`–`0xB1`：2 字节厂商码，官方卡多为 `01`。
- `0xB2`：固定 `0x96`；读到别的值说明头被写坏或被重排工具动过。
- `0xB3`：主单元类型，GBA 为 `0x00`。`0xB4`：设备类型，通常 `0x00` —— 二手资料常把 `0xB4` 标成「校验和」，实际 BIOS 校验的是 `0xBD`。
- `0xB5`–`0xBB`：保留区，规范要求全 `0x00`，非零往往是打包器残留。
- `0xBC`：软件版本号，重打包时改这里可伪造「v1.1」。
- `0xBD`：补码校验位，`-(0x19 + sum(0xA0..0xBC)) & 0xFF`；注意只对它算，把 `0x00`–`0xBD` 全求和是错的。
- `0xBE`–`0xBF`：保留，必须 `0x00`。

一行复算：`rom[0xBD] = (-(0x19 + sum(rom[0xA0:0xBD]))) & 0xFF`。改完校验位再改 `0x00` 的 B 偏移时，两者要分别验证——常见假象是「校验通过但一帧都跑不到」。

### 2. 地址空间：从 0x00000000 BIOS 到 0x0E000000 备份介质

GBA 没有 MMU、没有分页，所有地址物理直连；ROM 整块映射到 `0x08000000`，所以「虚拟地址 − 0x08000000 = 文件偏移」这条换算全程成立，Ghidra 因此不需要额外装载脚本，只给基址即可。

- `0x00000000`–`0x00003FFF`：16KB BIOS，实机只读且仅能经 SWI 进入，模拟器多为 HLE 实现。
- `0x02000000`–`0x0203FFFF`：EWRAM 256KB、16 位总线，放解压后的素材与工作缓冲。
- `0x03000000`–`0x03007FFF`：IWRAM 32KB、32 位总线，栈顶固定 `0x03007F00`，IRQ 栈在 `0x03007FA0` 附近。
- `0x04000000`–`0x040003FE`：I/O 寄存器区，显示、按键、DMA、定时器、声音全在这里。
- `0x05000000`：调色板 1KB（BG 512B + OBJ 512B）；`0x06000000`：VRAM 96KB；`0x07000000`：OAM 1KB。
- `0x08000000`–`0x09FFFFFF`：卡带 ROM，最大 32MB；镜像小于容量时会在总线上镜像重复。
- `0x0D000000`：EEPROM 备份，只能经 DMA 访问，CPU 直读得到的是总线垃圾。
- `0x0E000000`：SRAM/FLASH 备份，字节/半字可直读写，是 CTF 里最常被改写的「存档」区。

关键 I/O：`0x04000000` DISPCNT、`0x04000004` DISPSTAT（bit0 为 VBlank 标志）、`0x04000130` KEYINPUT（低有效：bit0 A、bit1 B、bit2 Select、bit3 Start、bit4–7 方向、bit8 R、bit9 L）、`0x04000200` IE、`0x04000202` IF、`0x04000208` IME。
DMA 四组：`0x040000B0`(DMA0)/`0xBC`(DMA1)/`0xC8`(DMA2)/`0xD4`(DMA3)，每组 SAD/DAD/CNT_L/CNT_H；`0x0D000000` 的 EEPROM 只能走 DMA3 的 16 位传输。
BIOS 还会把当前按键镜像到 `0x03007FF8`，搜不到 `0x04000130` 时改搜这个地址。

### 3. ARM/Thumb 识别：BX 最低位、序言指纹与 T 位切换

ARM7TDMI 同时支持 32 位 ARM 与 16 位 Thumb，同一二进制里两种状态交替出现。判错一条指令的 T 位，其后整段都会错位——这是 GBA 逆向最高频的「假失败」，比加密造成的困扰更多。

- 状态由「执行」而非「地址」决定：`BX Rn`/`BLX Rn` 目标地址 bit0 为 1 切 Thumb、为 0 走 ARM；Thumb 下 `BL` 编成 `0xF000`/`0xF8xx` 两个半字。
- ARM 指纹：`BX lr` = `0xE12FFF1E`、`BLX Rn` = `0xE12FFF3n`、条件域在 bit31–28（`0xEA` 为无条件 B）、`STMFD sp!,{...,lr}` = `0xE92D4xxx`。
- Thumb 指纹：`BX Rm` = `0x4700|(Rm<<3)`、`PUSH {lr}` = `0xB500`、`PUSH {r4-r7,lr}` = `0xB5F0`、`POP {pc}` = `0xBD00`、`LDR r0,[pc,#imm]` = `0x48xx`、`MOVS r0,#imm8` = `0x20xx`、`CMP r0,#imm8` = `0x28xx`。
- Thumb 函数序言几乎总是 `PUSH {r4-r7,lr}` 或 `PUSH {lr}`，紧跟 `SUB sp,#imm`(`0xB08x`) 或 `ADD r7,sp,#imm`；ARM 序言则是 `STMFD sp!,{...}`。
- 字面池：Thumb 的 `LDR r0,[pc,#imm]` 后 4 字节对齐处就是常量/指针，读到 `0x0800xxxx`/`0x0300xxxx` 说明在取 ROM/内存地址。
- 对齐规则：Thumb 必须 2 字节对齐、ARM 必须 4 字节对齐；把 Thumb 段按 4 对齐读会得到成对错位，表现为「指令看着像但语义全错」。
- 返回地址带状态位：Thumb `BL` 编成 `0xF000`/`0xF8xx` 两个半字，返回地址落在 `lr` 且 bit0 常为 1，反推调用者时要把这条算进去。
- 函数边界：Thumb 段末尾常见 `0x46C0`(NOP) 或 `0x0000` 连片填充，`POP {pc}`/`BX lr` 之后即进入字面量池。
- 条件码只在 ARM 存在（bit31–28），Thumb 同位置是普通指令；把 ARM 条件码当 Thumb 前缀读会得到完全不同的语义。
- 定位顺序：先用入口/中断向量定 ARM 骨架，再用 `BX`/`BLX` 找跨状态调用点，最后用 `POP {pc}`/`BX lr` 收尾，逐步扩边。
- 批量技巧：用 Ghidra 的指令模式搜索全部 `bx`，取目标地址（清 bit0）统一设 `TMode=1` 后重跑分析，比逐页手翻稳定。

BIOS 与异常向量一律以 ARM 状态进入，所以 `0x08000000` 入口、IRQ handler、SWI 落点都是 ARM；从这些点向外扩张，再用 `BX` 目标切 Thumb，比全程猜 T 位稳得多。
Ghidra 里在目标地址右键改 `TMode` 上下文并重新 Disassemble；批量做法是遍历全部 `BX`/`BLX`，取其目标地址（bit0 清掉）逐个设 `TMode=1` 再重反汇编。

### 4. BIOS 调用：SWI 立即数即功能号

GBA 没有系统调用表，`SWI n` 的立即数直接就是功能号：Thumb 编码 `0xDF00|n`（反汇编显示 `swi 0x05`），ARM 编码 `0xEF000000|n`。被 SWI 包起来的功能都是「库函数黑盒」，认出来能省掉大段读汇编。

- `0x00` SoftReset：清栈回卡带头重启，题目用来自检或做多阶段；`0x01` RegisterRamReset：按 `r0` 位图清 EWRAM/IWRAM/VRAM/调色板/OAM。
- `0x05` VBlankIntrWait：等一帧，主循环节拍，`0x04` IntrWait 的常用特例。
- `0x06` Div / `0x07` DivArm：有符号除法，商在 `r0`、余数在 `r1`、绝对值商在 `r3`。
- `0x0B` CpuSet / `0x0C` CpuFastSet：`r0` 源、`r1` 目的、`r2` 控制字（bit26 填充模式、bit24 32 位访问、低 21 位长度），`0x0C` 每次搬 8 字。
- `0x11` LZ77UnCompWram / `0x12` LZ77UnCompVram：LZ77 解压，`r0` 源、`r1` 目的；源头部 4 字节为 `0x10`+24 位解压后长度。
- `0x13` HuffUnComp：哈夫曼解压；`0x14` RLUnCompWram / `0x15` RLUnCompVram：行程解压。注意 `0x14/0x15` 是 RL 而非 Huff，二手资料常把 Huff 写成 `0x14`，按 `0x13` 试。
- `0x02` Halt / `0x03` Stop：低功耗等待，会打断「主循环必然靠 VBlank」的假设，先确认节拍源再谈状态机。
- `0x08` Sqrt、`0x09`/`0x0A` ArcTan/ArcTan2、`0x0D` GetBiosChecksum：数值与自检类，常出现在反调试或成绩计算里。
- `0x0E` BgAffineSet / `0x0F` ObjAffineSet：仿射参数计算，出现在旋转/缩放的图形题，输入是结构体数组而非标量。
- `0x10` BitUnPack：把 1/2/4/8 位索引位图展开成 8 位，`r0` 源、`r1` 目的、`r2` 描述符指针。
- `0x16`–`0x18` Diff8bit/Diff16bitUnFilter：差值解滤波，是「素材看着像噪声、解完才成形」最常见的原因。
- 参数约定：输入在 `r0`–`r2`、结果在 `r0`–`r3`，`r4` 以上不被 BIOS 保存；断点直接看寄存器比读栈快。

压缩头速记：4 字节小端，最高字节 `0x10`=LZ77、`0x20`=Huff、`0x30`=RL，低 24 位是解压后大小；用这个特征扫 ROM 可把素材批量切出来。
行为差异：模拟器以 HLE 实现 BIOS，与真实 BIOS 在 `Div` 负数舍入、`SoftReset` 后 RAM 保留范围上有细微差别，做题以 HLE 结果为准即可，但写实机 payload 时要留意。

### 5. 存档类型判定：0x0E000000 区域、SRAM/EEPROM/FLASH 标记串

备份介质类型不在头部里，而是链接期由 SDK 库决定，痕迹是 ROM 中的库版本字符串：`SRAM_V`、`SRAM_F_V`、`EEPROM_V`、`FLASH_V`、`FLASH512_V`、`FLASH1M_V`（如 `EEPROM_V124`）。`strings` 一扫即可定位，比追主循环快得多。

- `SRAM_V113`：`0x0E000000` 处 32KB（镜像成 64KB），8 位读写，直接当 RAM 处理即可。
- `FLASH_V126` / `FLASH512_V131`：64KB NOR Flash，在 `0x0E000000` 上按字节写命令。
- `FLASH1M_V103`：128KB，分两个 64KB bank，靠向 `0x5555` 写 `0xB0`+bank 号切换。
- `EEPROM_V122`：位于 `0x0D000000`，512B 或 8KB，串行位协议，CPU 不能直读，必须走 DMA3 的 16 位传输。
- FLASH 写时序：`0xAA→0x5555`、`0x55→0x2AAA`、`0xA0→目标地址` 写单字节；`0x80` 进擦除态，`0x10` 全片擦、`0x30` 扇区擦；`0xF0` 复位回读模式。判据：代码里连续出现向 `0x5555`/`0x2AAA` 写魔数对。
- EEPROM 时序：先向 `0x0D000000` 写 1 位起始 + 2 位命令（`11` 读、`10` 写）+ 地址；读时再发一次 dummy 写后启动 DMA 读 9 字（512B）或 17 字（8KB）+1 字收尾。判据：DMA3 的 `CNT_H` 出现 `0x8000`（16 位）且目的在 `0x02000000`。
- 空白态判据：SRAM/FLASH 空片读 `0xFF`，EEPROM 未写时读到全 `0xFF` 位移位流；先确认空白态，再判「到底有没有存档」。
- 写入宽度：SRAM 只接受 8 位写（16 位写会被拆成两次甚至触发总线错误）；FLASH 命令阶段必须字节写，数据阶段可半字写。
- 镜像别名：`0x0E000000` 之上每 64KB 会被镜像，写 `0x0E010000` 与写 `0x0E000000` 等价，定位存档偏移时别被镜像骗。
- 存档校验：多数游戏在存档开头放魔数 + 校验和（如 4 字节 ID + 累加和），改存档必须按同算法重算，否则游戏判「存档损坏」。
- 初始数据来源：真实卡带的 SRAM 靠电池维持，ROM 出厂时是空白态；题目里「已有存档」基本都是作者手工构造后写进镜像的。
- 交叉验证：`strings` 命中库串 + 反汇编中确有对应地址的读写，两条同时成立才可下结论，只有串可能是死代码残留。

做题视角：存档区常被用来藏第二段数据（校验位、密钥、进度标记）。能跑模拟器时写一次档直接看明文最快；没有模拟器时，按上面的命令序列手写 FLASH/EEPROM 解析器也就几十行，但必须先把「读出来是 `0xFF` 还是 `0x00`」这个空白态判据确定下来。

### 6. 静态还原路线：ARMv4T 装载、T 位补齐与校验绕过

Ghidra 装载参数：语言 `ARM:LE:32:v4t`、基址 `0x08000000`、入口 `0x080000C0`（由 `0x00` 的 B 算出）。选成 `ARM:LE:32:v7` 或大端，会让 `SWI`、`LDM`、字面量池一起变成垃圾。

- 先在 `0x080000C0` 反汇编入口，识别初始化：清 BSS → 拷数据段到 IWRAM → 设栈 → 进主循环；入口几乎必然出现一段 CpuSet/CpuFastSet。
- 用 `BX`/`BLX` 目标批量标 T 位：目标地址 bit0 清掉后设 `TMode=1` 重反汇编；Thumb 段自 `0xB5xx` 起，到 `0xBDxx`(POP {pc}) 或 `0x4770`(BX lr) 结束。
- 主循环识别：`swi 0x05` 或轮询 `0x04000004` bit0 等 VBlank + 读 `0x04000130` 取键值 + `mvn`/`and` 掩码比较 + 分发到状态机；找到这条循环，题目逻辑就在某个 case 里。
- 校验函数定位：搜 `0x0800xxxx` 字面量（ROM 内校验常量）、搜 `SWI 0x06`（除法，常见于取模/CRC 变体）、搜对整片 `0x08000000` 的读循环。
- patch 顺序：先复算 `0xBD`，再改 `0x00` 的 B 偏移（若要换入口），最后核对 logo 156 字节未破；三处任一错都表现为「模拟器直接退出」。
- 导出方式：在 Ghidra 里对 `0x08000000` 段建 Memory Block 后可直接改字节导出 ROM，不必回 hex 编辑器逐字节敲。
- 交叉引用优先：从字符串与常量（`0x04000130`、标题文本、`SRAM_V`）反查引用，比从入口一路跟下去快一个数量级。
- 函数边界批量建：Thumb 用 `PUSH {...,lr}` 起、`POP {...,pc}` 止；ARM 用 `STMFD sp!,{...,lr}` 起、`LDMFD sp!,{...,pc}` 止，据此一次性标函数。
- 段划分：字面量池、压缩资源、调色板多集中在 `0x0800C000` 之后的高地址，先按引用关系划出代码区再反编译，噪声会少很多。
- 反编译兜底：Ghidra 对 ARM 常把 `SWI` 参数推断丢了，关键函数改看 Listing 原始汇编而不是 Decompiler 伪码。
- 版本对照：同系列题目若手上有官方 ROM，diff 出被修改的函数比从零读整段代码快得多。

动态配合：mGBA 的 GDB stub 可下断点看 `r0/r1` 确认 SWI 参数；no$gba 调试版能直接看 VRAM/OAM/调色板，图形题（画 flag）比静态猜快。
产物检查：patch 后的镜像重算一次头部，再在模拟器里跑过一帧并截图，确认既不白屏也不花屏才交付。

## 攻击链与解题流程

五步按「判型 → 装载 → 抓主循环 → 找校验 → patch 验证」推进，每步都给失败分支。GBA 题的失败绝大多数来自头部与 T 位，别一上来就怀疑加密；先让工具把代码反汇编正确，再谈逻辑。

### Step 1：确认是 GBA ROM 并抠出头部

**目的**：排除「只是恰好 4MB 的裸 ARM 固件」，同时拿到基址、入口与存档类型线索。
**命令**：`xxd -l 192 rom.gba` 读 B 偏移/logo/标题，`strings -n 6 -t x rom.gba | grep -E 'SRAM_|EEPROM_|FLASH'` 找存档库版本串。
**失败分支**：`0x04` 段与官方 logo 不符时，可能是截头或自定义容器，先按 `0xA0` 附近标题反搜真实起始偏移，再减去 `0xA0` 得基址。

### Step 2：按 ARMv4T 装载并切分 ARM/Thumb 区

**目的**：让反汇编器在正确 T 位下工作，避免整段错位导致「找不到主循环」。
**命令**：`analyzeHeadless <proj> <name> -import rom.gba -processor "ARM:LE:32:v4t" -loader BinaryLoader -loader-baseAddr 0x08000000`
**失败分支**：导入后显示 raw bytes 无法反汇编，是 BinaryLoader 没给 baseAddr 或处理器名误写成 `ARM:LE:32:v7`；重新导入即可，不要手工改字节。

### Step 3：抓主循环与按键分发

**目的**：定位题目状态机入口，把「整个 ROM」缩小到单个 case 分支。
**命令**：在 Ghidra 搜立即数 `0x04000130`、`0x04000004`、`0x03007FF8`，并在 Thumb 段搜 `swi 0x05` 的 `0xDF05`。
**失败分支**：搜不到键值寄存器，说明代码读的是 BIOS 镜像 `0x03007FF8` 或经函数指针间接调用，改按 `BX` 目标回溯调用者。

### Step 4：定位校验/加密与关键常量

**目的**：找到「输错就失败」的比较点，以及被加密或压缩的数据段。
**命令**：搜 `SWI 0x06`（Div）、对 `0x08000000` 的整片读循环、Thumb `CMP rX,#imm8`(`0x28xx`) 附近的 `LDR` 常量。
**失败分支**：比较点被内联成逐字节循环时，按紧邻的 `LDRB`+`CMP` 对定位，别死盯一条 `CMP`；必要时在模拟器里对输入下读断点反查。

### Step 5：复算校验并 patch 验证

**目的**：产出能过 BIOS 与题目自检的最终镜像或 flag。
**命令**：`python -c "r=bytearray(open('rom.gba','rb').read()); r[0xBD]=(-(0x19+sum(r[0xA0:0xBD])))&0xFF; open('out.gba','wb').write(r)"`
**失败分支**：patch 后白屏，按 `0xBD` → `0x00` 的 B 偏移 → logo 156 字节 → `0xB2` 是否为 `0x96` 的顺序逐项复核，而不是反复重打包。

通过标准：模拟器跑过第一帧、按键有响应、题目自检不再进失败分支，三条同时满足才算还原成功；只「不白屏」不足以判定。

## 常见变体与绕过

- **logo 被替换**：题目把 156 字节 logo 换成自定义图并依赖 HLE 模拟器跑——判据是 `0x04` 段与官方 logo 差异很大但 `0xBD` 自洽。
- **入口不在 0x080000C0**：`0x00` 的 B 指向别处，甚至指向一段 ARM 中间——判据是解出的目标地址不是 `0xC0`，此时 Ghidra 入口要按实算值设。
- **ARM/Thumb 双层壳**：入口是 ARM 解密循环，解完 `BX` 到 Thumb 段执行——判据是入口附近有整片 ROM 读 + 异或/加减，随后一条 `BX r0` 且 r0 为奇数。
- **LZ77 资源即密文**：flag 图或字模以 LZ77 压缩存放，靠 `SWI 0x12` 解进 VRAM——判据是 ROM 内 `0x10` 高字节的 4 字节头连片出现，直接按头解压即得素材。
- **自校验环**：启动时算 ROM 全片 32 位和并与末尾常量比较，`0xBD` 只是第一道门槛——判据是入口后紧跟大段 `LDR`+`ADD`+`CMP` 循环且长度与 ROM 容量相关。
- **存档区藏数据**：答案不在代码而在 `0x0E000000` 的预置存档，初始数据被编进 ROM 尾部——判据是 ROM 末尾有一段非代码、非压缩的高熵区。
- **多版本头**：同一题给多个 ROM，`0xBC` 版本号或 `0xAC` 游戏码不同，只有一份逻辑完整——判据是头部差异 + 大小相同。
- **HLE 差异题**：逻辑依赖真实 BIOS 的 `Div` 负数舍入或 `SoftReset` 后 RAM 保留——判据是同输入在 HLE 与实机 BIOS 下结果不同。

## 工具与脚本模板

- `xxd -l 192` / `hexdump -C -n 192`：直读头部 192 字节，确认 B 偏移、logo、标题、校验位。
- `strings -n 5 -t x`：定位 `SRAM_V`/`EEPROM_V`/`FLASH_V` 与提示文本，`-t x` 直接给文件偏移。
- `arm-none-eabi-objdump -D -b binary -m arm --adjust-vma=0x08000000`：无 Ghidra 时的快速反汇编，Thumb 段加 `-M force-thumb`。
- `Ghidra`（`ARM:LE:32:v4t` + BinaryLoader 基址）：主力反编译，配合 `TMode` 上下文批量切 ARM/Thumb。
- `mGBA -g <port>`：GDB stub 动态调试，断 SWI 与主循环，直接读 `r0`–`r3` 参数。
- `no$gba` 调试版：直接观察 VRAM/OAM/调色板，图形题（画 flag）首选。
- `gbafix`：重算 `0xBD` 并补 `0xB2=0x96`，也可用来校验 patch 后的头部。
- `binwalk -e`：应对「GBA 套在别的容器里」的题，切出内嵌 ROM。
- `Python struct` + `int.from_bytes`：按字段批量解析多份 ROM 的标题/游戏码/校验位。
- `radare2`/`rizin`（`e asm.arch=arm; e asm.bits=16`）：命令行批量扫 `SWI` 与 `BX`，适合先出全量交叉引用。
- `gdb-multiarch` 接 mGBA stub：`break *0x080000C0` 后脚本化打印 SWI 前后的 `r0`–`r3`，可复现地核对参数。
- `capstone`（`Cs(CS_ARCH_ARM, CS_MODE_THUMB)`）：自写扫描器批量统计 `SWI` 功能号分布，比手工翻页更可复现。

```python
import sys
d = open(sys.argv[1], 'rb').read()
imm = int.from_bytes(d[0:3], 'little', signed=True)
entry = 0x08000000 + 8 + (imm << 2)
chk = (-(0x19 + sum(d[0xA0:0xBD]))) & 0xFF
title = d[0xA0:0xAC].rstrip(b'\x00').decode('ascii', 'replace')
print(title, hex(entry), chk == d[0xBD], d[0xB2] == 0x96)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 模拟器白屏，Ghidra 看着正常 | `0xBD` 校验位没随 patch 复算 | 用 `-(0x19+sum(0xA0..0xBC))&0xFF` 重写 `0xBD` |
| 改一处 logo 就退 | BIOS 硬校验 156 字节 logo，非软检查 | 恢复官方 logo，或改用 HLE 模拟器验证逻辑 |
| Thumb 段成片 undefined | 基址/T 位未设，或按 4 字节对齐读 Thumb | 基址 `0x08000000`、目标 `TMode=1`、2 字节对齐 |
| 按 `SWI 0x14` 当 Huff 解压失败 | Huff 实际是 `0x13`，`0x14/0x15` 是 RL | 按 `0x13` 重试，或按 4 字节头高字节 `0x20` 判定 |
| EEPROM 直读全是 `0xFF` | `0x0D000000` 只能经 DMA3 访问 | 用 DMA3 16 位传输，读 9/17 字并丢弃首字 |
| 改 `0xB4` 后毫无变化 | 校验位在 `0xBD`，`0xB4` 是设备类型 | 只改 `0xBD`，保持 `0xB2=0x96`、保留区为 `0x00` |

- 验证：改完头后 `xxd -l 192` 复核 `0x00` 的 B 目标仍为 `0x080000C0`，且 `0xBD` 重算自洽。
- 验证：在模拟器里跑过第一帧（VBlank 已触发、按键有响应）再判定 patch 是否生效，不要只看「不白屏」。
- 验证：`SWI` 参数在断点处读 `r0/r1`，确认解压源在 `0x08xxxxxx`、目的在 `0x0200xxxx` 或 `0x0600xxxx`。
- 验证：存档类型判定要双向确认——ROM 内有 `EEPROM_V` 串且代码确实向 `0x0D000000` 写，缺一不算。
- 验证：patch 前后各 dump 一次 `0x08000000` 起 64 字节，确认改动只落在预期偏移，没有误伤相邻指令。

## 进阶方向

- 真实 BIOS dump 与 HLE 的差异边界：`Div`/`ArcTan` 定点舍入、`SoftReset` 后 RAM 保留范围，哪些题会因此「模拟器可过实机不过」。
- 自研 LZ77/Huff/RL 解压器与全量素材切分：如何从 `0x10/0x20/0x30` 头部扫出所有资源并重建图块与字模。
- ARM7TDMI 流水线与字面量池的静态重建：从 `LDR rX,[pc,#imm]` 反推常量表边界，处理跨段与 Thumb 2 字节对齐的字面量。
- 多 bank FLASH（`FLASH1M_V`）的 bank 切换：`0xB0`+bank 命令在静态代码里如何被识别成「两次写 0x5555」。
- 用 Unicorn 模拟 ARMv4T 跑单个函数（校验、解压），把「静态看不懂」的循环变成可观测黑盒。
- 自制 linker script 重打包：把 patch 后的段按原始地址布局回写，处理 `0x080000C0` 之后的对齐与填充。
- 与图形题结合：从 VRAM/OAM 状态反推「画 flag」逻辑，或直接用调色板 + 图块还原隐藏图。
- 卡带硬件时序还原：EEPROM 位时序、FLASH 擦除等待，如何从「读写失败但代码正确」反推到总线宽度与等待周期设置。

## 参考来源

- GBATEK（GBA 硬件技术参考，Martin Korth）：头部字段、I/O 映射、SWI 功能号、备份介质章节
- ARM7TDMI Technical Reference Manual（ARM DDI 0210）：ARM/Thumb 状态切换与异常进入
- ARM Architecture Reference Manual（ARMv4T 指令编码）：B/BX/BLX 与 Thumb 半字编码规则
- CowBite Virtual Hardware Specifications：地址空间划分与 I/O 寄存器语义
- Ghidra ARM 处理器模块文档：TMode 上下文与 BinaryLoader 基址设置
- Tonc（GBA 自制程序教程，Jasper Vijn）：主循环、DMA 与备份介质的工程视角说明
