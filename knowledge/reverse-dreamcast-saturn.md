---
title: "CTF Reverse - Dreamcast/Saturn：GD-ROM、SH-4 与 IP.BIN"
categories: ["reverse"]
topics:
  - "GD-ROM 的 TOC 与 ISO9660/多会话布局"
  - "IP.BIN 的 0x00 处 'SEGA SEGAKATANA' 与元数据字段"
  - "SH-4 指令集与延迟槽、FPU 模式"
  - "Saturn 的双 SH-2 与 SMPC 通信"
  - "1ST_READ.BIN 的 SCSI 引导与重定位"
signals:
  - "镜像偏移 0x00 含 'SEGA SEGAKATANA' 或 'SEGA SEGASATURN'"
  - "二进制为 SH-4（0xE0 起始的 mov 立即数）或 SH-2"
  - "目录里有 1ST_READ.BIN 或 0WINCEOS.BIN"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Dreamcast/Saturn：GD-ROM、SH-4 与 IP.BIN

> **适用版本**：Dreamcast（Katana SDK、KallistiOS、WinCE）与 Sega Saturn（SGL、libyaul）；Ghidra 11.x、sh-elf-binutils、Flycast/Redream 与 Yabause/Mednafen
> **最后更新**：2026-12-10
> **覆盖**：GD-ROM 的 GDI/TOC 布局、两代 IP.BIN 的元数据字段、SH-4 与 SH-2 的指令编码、Saturn 双 SH-2 与 SMPC 邮箱、1ST_READ.BIN 的加载与重打包校验
> **参考**：Marcus Comstedt 的 Dreamcast Programming 笔记、dreamcast.wiki 的 GDI 与 IP.BIN 词条、SEGA《SMPC User's Manual》、libyaul 的 ip.h/ip.sx、Renesas SH-4 与 Hitachi SH-2 指令手册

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

**信号：偏移 0x00 是 16 字节的 `SEGA SEGAKATANA `。**
这是 Dreamcast 的 IP.BIN，末尾那个空格是第 16 字节，少了它说明样本被截断或字符串是手抄的；接着看 0x60 的 16 字节引导文件名，通常是 `1ST_READ.BIN`。

**信号：偏移 0x00 是 `SEGA SEGASATURN `。**
这是 Saturn 的 IP.BIN，且整盘按大端组织；0x60 起是 112 字节游戏标题而不是文件名，加载地址在 0xE0 之后，别拿 Dreamcast 的结构体硬套。

**信号：给的是 `.gdi` 文本加若干 `trackNN.bin`。**
第一行是轨道数，之后每行六列；出现 `3 45000 4 2352 track03.bin 0` 就说明数据轨从 LBA 45000 起算，ISO9660 必须按这个偏移读。

**信号：目录里有 `1ST_READ.BIN` 或 `0WINCEOS.BIN`。**
前者是 Katana/homebrew 的常见引导名，后者是 WinCE 的引导名；但文件名由 IP.BIN 0x60 指定，先读 0x60 再按名找，别只按扩展名猜。

**信号：二进制是 16 位定长指令、`E0` 到 `EF` 的高 nibble 成片出现。**
SH-4 与 SH-2 都是 16 位定长；`mov #imm,Rn` 的指令字高 4 位恒为 0xE，Dreamcast 小端存成 `imm E0|n`，Saturn 大端存成 `E0|n imm`。

**信号：镜像里能搜到 `PRODUCED BY OR UNDER LICENSE`。**
这是 IP.BIN 0x0300-0x36FF 的 Sega 授权画面代码，ROM 会逐字节比对；改到这一段，真机和严格模拟器会直接拒绝引导。

```bash
cat disc.gdi
xxd -l 0x100 track03.bin
strings -n 8 track03.bin | grep -i -e 1ST_READ -e 0WINCEOS -e SEGAKATANA
```

## 核心知识点

### 1. GD-ROM 的 TOC 与 ISO9660/多会话布局

GD-ROM 是 12cm 光盘，低密度区按 CD 规范烧写、普通 CD 驱动器可读，高密度区把轨道间距压小、容量约 1.1GB，只有 GD-ROM 驱动器能读；两段密度靠 TOC 的 LBA 分界区分，文件系统里没有标志位。
GDI 是纯文本索引：第一行轨道数，之后每行六列 `轨道号 起始LBA 类型 扇区宽 文件名 偏移`；类型 4 是数据轨、0 是音频轨，扇区宽 2352 表示保留 12 字节同步头、4 字节头与 ECC，2048 表示已剥掉。
高密度数据轨固定从 LBA 45000 开始，这是整张盘的锚点：track03.bin 的第 0 字节就是 LBA 45000 的扇区，文件偏移等于 `(lba-45000)*2352`，换成 2048 镜像则乘 2048。
前两条轨道属于低密度区：track 1 常放壁纸、说明或额外数据，track 2 是提醒不要放进 CD 机的音频；它们不是游戏数据，别拿来做 ISO9660 解析。
有的盘在 track 3 数据轨之后接音轨（类型 0），最后一轨又回到数据轨；文件系统只认数据轨，切文件前先按类型过滤，否则会把音频扇区算进 LBA。
ISO9660 的 PVD 在数据轨第 16 个扇区；2352 镜像里用户数据从扇区 +0x10 开始，PVD 落在 `45000*2352 + 16*2352 + 0x10`；只含数据轨的 2048 镜像里是 `16*2048`，但记录里的 extent 仍是绝对 LBA。
PVD 的 0x01 是 `CD001`，0x50 是卷空间大小（8 字节 both-endian，低 32 位在前），0x9C 是根目录记录；目录记录 0x02 是 extent LBA、0x0A 是数据长度、0x19 是标志（0x02 为目录）、0x20 是名字长度、0x21 起是名字。
目录记录里的 extent 是整张盘的绝对 LBA，不是相对 track03 的偏移；直接把 track03.bin 当 ISO 挂载会去读 45000 个扇区之外，必须减 45000 或按 45000 建偏移挂载。
1ST_READ.BIN 通常是最后一个文件、落在最后一个数据轨；目录记录给的是字节数而不是扇区数，最后一块可能不足 2048，按扇区对齐读会把下一个文件的开头带进来。
判读顺序是"先定轨、再定 LBA、最后才谈文件系统"：GDI 六列与 track 大小对不上时，先算 `(末尾LBA-45000)*2352` 是否等于 track03.bin 的长度，不等就是索引或镜像被改过。
镜像若是 2048 扇区，别直接把偏移乘 2352；两种扇区宽的换算差 0x130 字节，读出来的 PVD 会整体错位，`CD001` 一定不在 0x01。

### 2. IP.BIN 的 0x00 处 'SEGA SEGAKATANA' 与元数据字段

IP.BIN 固定 0x8000 字节，占数据轨前 16 个扇区（sector 0-15），由 ROM 加载到 0x8C008000；它不是 ISO9660 文件、没有文件名，只能在数据轨最前面按扇区找。
整段分成六块：0x0000-0x00FF 元信息、0x0100-0x02FF 目录（可全零）、0x0300-0x36FF 授权画面代码、0x3700-0x37FF 区域保护槽、0x3800-0x5FFF Bootstrap 1、0x6000-0x7FFF Bootstrap 2。
元信息字段：0x00 硬件 ID 16 字节（`SEGA SEGAKATANA `）、0x10 厂商 ID、0x20 设备信息 16 字节、0x30 区域符号 8 字节、0x38 外设 8 字节、0x40 产品号 10 字节、0x4A 版本 6 字节、0x50 发售日 8 字节 `YYYYMMDD`、0x60 引导文件名 16 字节、0x70 公司名 16 字节、0x80 标题 128 字节。
0x20 的设备信息带一个校验和，但自制盘写 `0000` 也能过；这解释了为什么有些样本字段看着不对却仍能启动。
0x0300-0x36FF 是 ROM 逐字节校验的授权画面代码，运行地址 0x8C008300；ROM 先把 1ST_READ.BIN 也装到 0x8C010000，再调用这段代码显示 Sega 标志，随后跳 Bootstrap 1。
0x3700 的八个槽位对应日/美/欧等区域，每个槽前有一条分支指令跨过它；0x30 的区域字母只是声明，真正决定能否启动的是 0x3700 槽里有没有对应区域的文本。
Bootstrap 1（0x3800）只做少量硬件寄存器设置，Bootstrap 2（0x6000）负责设栈、设 VBR、关缓存，最后跳到 0x8C010000；补丁通常落在后者，而不是授权代码段。

```text
0000-00FF  元信息，字段见上
0100-02FF  目录，自制盘可全零
0300-36FF  Sega 授权画面代码，ROM 逐字节校验
3700-37FF  8 个区域保护槽，每槽前有 BRA
3800-5FFF  Bootstrap 1，设置少量硬件寄存器
6000-7FFF  Bootstrap 2，设栈/VBR 后跳 8C010000
```

Saturn 的 IP.BIN 长得像但不是同一套：0x00 同样是 16 字节硬件 ID，0x60 起的 112 字节是标题，0xD0 之后才是 0xE0 IP 大小、0xE4 主 SH-2 栈、0xEC 从 SH-2 栈、0xF0 首读地址、0xF4 首读长度，全部大端。
两个平台共用 `SEGA SEGA` 前缀，所以判平台只看 0x00 的完整 16 字节：`KATANA` 结尾带空格是 Dreamcast，`SATURN` 结尾带空格是 Saturn；解析器必须先比 16 字节再选结构体。
Saturn 的 ISO9660 系统标识同样是 `SEGA SEGASATURN`，所以从文件系统一侧也能反推平台，但别把它当成引导文件名。
0x0100-0x02FF 的"目录"在公开资料里用途不明，自制 IP.BIN 直接填零；样本里这一段非零时，先当数据而不是代码看。

### 3. SH-4 指令集与延迟槽、FPU 模式

SH-4 是 32 位 RISC，指令 16 位定长，R0-R15 通用寄存器，另有 PR（返回地址）、SR、VBR、GBR、MACH/MACL、FPUL/FPSCR；Dreamcast 主频 200MHz，运行在小端模式。
编码格式是 `1110 nnnn iiii iiii`：`mov #imm,Rn` 的指令字为 `0xE000 | (n<<8) | imm8`，立即数符号扩展到 32 位；这就是 triage 时看到的 0xE0-0xEF 高 nibble。
Dreamcast 小端，所以 `mov #1,R1`（0xE101）在镜像里是 `01 E1`；Saturn 大端是 `E1 01`，同一个指令字两种字节序，先看平台再判"0xE0 起始"。
32 位常量不直接编码，走字面量池：`mov.l @(disp,PC),Rn` 为 `0xD000 | (n<<8) | disp`，disp 以 4 字节为单位，基准是 `(PC+4) & ~3`；反汇编里成片的 `D1 xx` 后面就是常量表。
常用编码：`nop` 0x0009、`rts` 0x000B、`rte` 0x002B、`trapa #imm` 0xC300|imm、`bra disp` 0xA000|disp12（目标 `PC+4+disp*2`）、`bsr` 0xB000|disp12、`jsr @Rn` 0x400B|(n<<8)、`jmp @Rn` 0x402B|(n<<8)。
带延迟槽的分支是 JMP、JSR、BRA、BRAF、BSR、BSRF、RTS、RTE、BT/S、BF/S；分支后紧跟的那条指令先执行再跳转，反汇编器若把它当成独立基本块，xref 就会指错。
条件分支：`bt` 0x8900|disp8、`bf` 0x8B00|disp8 不带延迟槽，`bt/s` 0x8D00|disp8、`bf/s` 0x8F00|disp8 带延迟槽；只看 0x89/0x8B 会漏掉一半循环结构。
CTF 里最常见的补丁是把延迟槽改成 `nop`（0x0009）或把 `bf` 改成 `bt`；改完要确认延迟槽里没有副作用指令，否则"过校验"和"程序还能跑"只能二选一。
FPU 有 FR0-FR15 单精度寄存器，经 FPSCR.FR 切换到 XF0-XF15 另一组；DR0、DR2 直到 DR14 是双精度配对视图，FPSCR.PR 选择单/双精度模式，FPUL 负责整数与浮点之间的搬运。
访问 FPSCR/FPUL 用 `sts`/`lds`：`sts FPSCR,R6` 是 0x006A，`lds R6,FPSCR` 是 0x461A；读 FPSCR 的 PR/FR 位就能判断当前单/双精度与寄存器组。
SH-4 还有面向 3D 的向量指令：`FIPR` 做 4x4 矩阵一行与四分量向量的点积，`FTRV` 做 4x4 矩阵乘向量，`FSRRA` 求 1/sqrt；PowerVR 的顶点光照常编译成这几条。
静态分析用 Ghidra 的 `SuperH4:LE:32`、基址 0x8C010000；ELF 的 `e_machine` 是 42（EM_SH），入口应为 0x8C010000，不符合就先怀疑它不是 1ST_READ。
地址别名要分清：0x8C000000 是 P1 缓存映射，物理地址 0x0C000000；外设与 DMA 走 P2 无缓存区 0xA0000000，改内存补丁时用错别名会读到缓存里的旧值。

```text
0xE101  mov #1,R1          DC: 01 E1    Saturn: E1 01
0xD102  mov.l @(2,PC),R1   DC: 02 D1    Saturn: D1 02
0x0009  nop                DC: 09 00    Saturn: 00 09
0x400B  jsr @R0            DC: 0B 40    Saturn: 40 0B
```

### 4. Saturn 的双 SH-2 与 SMPC 通信

Saturn 用两颗 Hitachi SH7604（SH-2），各 28.6MHz，一颗主 CPU、一颗从 CPU，每颗带 4KB 缓存；没有 FPU，3D 变换靠定点与 SCU 的 DSP，别在反汇编里找浮点指令。
内存是两块 1MB：低区 LWRAM 从 0x00200000 起，高区 HWRAM 从 0x06000000 起；无缓存别名分别是 0x20200000 与 0x26000000，扩展卡在 0x22000000。
外设按 CS2 区排布：CD 块 0x25890000、SCSP 0x25B00000、VDP1 0x25D00000、VDP2 0x25F80000、SCU 0x25FE0000；SH-2 片上外设（FRT、SCI、DMA）在 0xFFFFF000 一带。
两颗 CPU 共享总线与内存，但没有缓存一致性：主 CPU 写完共享数据要清缓存，从 CPU 才能看到；跨核通信的代码里常出现对 0x20200000/0x26000000 的访问。
SMPC 是 Hitachi HD404920FS 四位单片机（Sega 料号 315-5744），负责复位、时钟、RTC、手柄轮询与从 CPU 使能；它和 SH-2 之间是一组邮箱寄存器。
邮箱寄存器全部只支持 8 位访问：IREG0-IREG6 写参数（0x20100001 起、步长 2）、COMREG 写命令（0x2010001F）、OREG0-OREG31 读结果（0x20100021 起、步长 2）、SR 读状态（0x20100061）、SF 读写握手位（0x20100063）。
发命令的顺序固定：先把参数写进 IREG，再把 SF 的 bit0 置 1，然后写 COMREG，最后轮询 SF 直到 SMPC 清零，再读 SR 与 OREG；任何一步用 32 位访问都可能总线错误。
常用命令：MSHON 0x00、SSHON 0x02、SSHOFF 0x03、SNDON 0x06、CDON 0x08、SYSRES 0x0D、CKCHG352 0x0E、CKCHG320 0x0F、INTBACK 0x10、SETTIME 0x16、SETSMEM 0x17、NMIREQ 0x18。
INTBACK（0x10）是读手柄的主路径：输入 IREG0-IREG2，输出 OREG0-OREG31 的状态与按键数据；游戏每帧调一次，SMPC 忙碌时 SF 会一直为 1。
SETTIME（0x16）写 RTC，SETSMEM（0x17）写 4 字节电池备份内存；有些题的"时间/许可证校验"就是读这两处，改时钟比改代码省事。
直接端口模式下还有 PDR1 0x20100075、PDR2 0x20100077、DDR1 0x20100079、DDR2 0x2010007B、IOSEL 0x2010007D、EXLE 0x2010007F；正常游戏很少用，出现说明在做特殊外设或手柄直读。
声音侧是 68000 加 SCSP，SMPC 用 SNDON 0x06/SNDOFF 0x07 控制它；CTF 若只考主程序校验，别在声音 CPU 上耗时间。
反汇编时先找对 0x20100063 的忙等循环：它周围就是命令分发；把 COMREG 的立即数收集起来，能直接还原这张命令表。

```text
IREG0..6 = 参数            ; 0x20100001 + 2*i
SF (0x20100063) |= 1       ; 置"命令已发出"
COMREG (0x2010001F) = cmd  ; 例: INTBACK = 0x10
while (SF & 1) ;           ; 等 SMPC 清零
status = SR (0x20100061)   ; data = OREG0..31
```

### 5. 1ST_READ.BIN 的 SCSI 引导与重定位

引导顺序是 ROM 读数据轨 sector 0-15 到 0x8C008000，解析 0x60 的文件名，按 ISO9660 把文件读进 0x8C010000，再依次执行授权画面、Bootstrap 1、Bootstrap 2，最后跳 0x8C010000。
文件读取走 BIOS 的 GD-ROM 例程，本质是 SCSI 命令块（CDB）：READ(10) 操作码 0x28，CDB+2 是 4 字节大端 LBA、CDB+7 是 2 字节大端传输扇区数；超过 0xFFFF 个扇区时用 READ(12) 0xA8。
驱动初始化阶段还会看到 TEST UNIT READY 0x00、INQUIRY 0x12、START STOP UNIT 0x1B、MODE SENSE 0x5A；CTF 里这些通常只是"光盘存在"的旁证，不必逐条模拟。
1ST_READ.BIN 是位置相关代码，链接地址就是 0x8C010000，加载器不做重定位；给的是 ELF 时先确认 `e_entry` 等于 0x8C010000，再用 `objcopy -O binary` 剥成裸镜像。
GD-ROM 上的 1ST_READ 连续加载；CD-R（MIL-CD）上 BIOS 会打散加载，文件必须先经过 scramble 处理，否则字节落到错误位置，第一条指令就飞。
判据是引导介质而不是扩展名：GDI 的 track03 是 GD 高密度区，不该 scramble；CDI/自启动 CD 的 1ST_READ 必须是 scrambled 的，反汇编前先 descramble。
很多游戏的 1ST_READ 只是壳：入口先解压或解密，真实代码搬到更高的 RAM 地址；特征是入口附近有成对的 `mov.l` 常量、循环与 `jsr @Rn`，而不是完整游戏逻辑。
0WINCEOS.BIN 是 WinCE 引导名，加载器与 Katana 不同，二进制按 WinCE 映像处理；把它当裸 SH-4 反汇编会得到一堆看似合法的垃圾。
目录记录的数据长度是字节数，读取时按 2048 向上取整；补丁后长度变化要同步改目录记录，否则加载器只装旧长度，或在末尾读到下一个文件。
校验点常藏在 Bootstrap 2：它会检查光盘类型、区域与文件长度；把这些分支 patch 成恒真比伪造整张盘省事，但要先确认校验结果没有被后续代码再次使用。

```text
ROM  read sector 0..15   -> 0x8C008000  IP.BIN
     read file @0x60     -> 0x8C010000  1ST_READ.BIN
     call 0x8C008300     -> license screen
     BRA  0x8C00B800     -> Bootstrap 1
     BRA  0x8C00E000     -> Bootstrap 2 -> JMP 0x8C010000
```

### 6. 校验点、补丁与重打包

可改与不可改要分清：0x0000-0x00FF 元信息、0x3800 之后的 Bootstrap 可以改；0x0300-0x36FF 授权画面代码有 ROM 逐字节比对，动了就拒绝引导。
换区域不是只改 0x30：Dreamcast 还要保证 0x3700 的八个保护槽里有对应区域的文本；Saturn 则是 0x40 的 area codes，且检查发生在引导早期，改晚了没用。
IP.BIN 固定 0x8000，不要缩短；1ST_READ 的长度以目录记录为准，补丁后不足 2048 的倍数就补零，变长则要重排 ISO 并更新所有受影响的 extent。
重打包 GDI 时 track03 的起始 LBA 必须仍是 45000，轨道长度要与文件大小自洽；用 ISO 工具重建时先确认它能把起始 LBA 设成 45000，否则手工改目录记录里的 extent。
自启动 CD（MIL-CD）是另一条链：低密度区放引导、1ST_READ 要 scramble、TOC 要按音频轨加数据轨排；只在模拟器里能跑不代表真机能跑。
没有全局校验和：Dreamcast 盘不做整盘 CRC，IP.BIN 的设备信息校验和可以写 0000；游戏自带的校验一般在代码里比常量，patch 比较分支而不是改存储值。
Saturn 的 0xE0 IP 大小、0xF4 首读长度必须与实际文件一致；把代码改长后忘了改长度，BIOS 只装旧长度，跳过去就是半条指令。
补丁前先备份原始 track 与 GDI 文本，重打包后逐字节比对 track03 的前 0x8000 与原始差异，确保只动了预期偏移。
先在模拟器里验证：Flycast 跑 GDI/CDI、Yabause 或 Mednafen 跑 Saturn，入口断在 0x8C010000 或 0xF0 给的地址，确认补丁字节还在。
最后再做真机/严格模拟器验证：有些校验依赖 GD-ROM 驱动器身份或区域 BIOS，模拟器直接放行；黑屏时回退到"只改元信息"的最小补丁重新定位。

## 攻击链与解题流程

### Step 1：定容器与轨道

**目的**：先分清 GDI、CDI、裸 track、ISO 与散装 BIN，避免在错误的偏移上切文件。

**命令**：`file ./chall; head -3 ./disc.gdi 2>/dev/null; ls -l ./`

**失败分支**：`file` 只报 `data` 不代表坏；扩展名与内容不符时按魔数判——GDI 是 ASCII 的轨道表，CDI 有 DiscJuggler 头，Saturn 盘在扇区 0 就是 `SEGA SEGASATURN`。

### Step 2：取 IP.BIN 与引导名

**目的**：拿到 0x60 的引导文件名与整段元数据，确定平台、加载基址与区域。

**命令**：`dd if=track03.bin of=ip.bin bs=2352 skip=45000 count=16; xxd -l 0x100 ip.bin`

**失败分支**：0x00 不是 `SEGA SEGA...` 说明 track03 不是数据轨或起始 LBA 不是 45000；回到 GDI 逐轨试，2048 扇区时 `skip` 与偏移都按 2048 重算。

### Step 3：走 ISO9660 找到文件

**目的**：按目录记录拿到 1ST_READ.BIN（或 0x60 指定的名字）的绝对 LBA 与字节长度。

**命令**：`bin2iso track03.bin track03.iso; isoinfo -i track03.iso -f | grep -i -e 1ST_READ -e 0WINCEOS`

**失败分支**：列出的 extent 比 45000 小，说明镜像已被重排或你切错了轨道；按 45000 偏移手动算，别信工具的自动探测。

### Step 4：建立反汇编视图

**目的**：让入口、字面量池与调用目标自洽，能把校验逻辑读成正常函数。

**命令**：Ghidra 选 `SuperH4:LE:32`、基址 0x8C010000；Saturn 选 `SuperH2:BE:32`、基址取 IP.BIN 0xF0；`sh-elf-objdump -D -b binary -m sh4 1ST_READ.BIN` 只用来核指令编码。

**失败分支**：满屏 `???` 是字节序或基址错；xref 断裂说明入口不是第一条指令，有的包先解压，先从 0x8C010000 线性扫到第一个合法分支再建函数。

### Step 5：打补丁并重打包验证

**目的**：定位校验分支、改字节、重打包，并确认加载器没有覆盖补丁。

**命令**：在 Ghidra 改指令后 `dd` 回写；重算目录记录长度，重组 track03 与原 GDI，起 Flycast 或 Yabause，断在 0x8C010000。

**失败分支**：黑屏先查授权区是否被动过（0x0300-0x36FF 必须原样）、文件长度是否仍是 2048 的倍数、GDI 的 track03 起始 LBA 是否被改成非 45000。

## 常见变体与绕过

- **CDI/MIL-CD 自启动盘**：不是 GDI，低密度区先引导；1ST_READ 需 scramble，按 GD 方式直接反汇编会得到打乱的字节，先 descramble。
- **单文件裸 BIN**：没有 IP.BIN 与 ISO，入口就是文件第 0 字节映射到 0x8C010000；先找指向自身的相对分支与字面量池。
- **Saturn 盘**：没有 GD-ROM，IP.BIN 在第一个数据扇区；0x60 是标题，0xF0/0xF4 才是加载地址与长度，全程按大端。
- **被 neoIP 或自制 IP.BIN 替换**：授权区可能换成自制代码，真机不启动但模拟器放行；判据是 0x300 处不是 Sega 原版代码。
- **自解压或加密的 1ST_READ**：入口是解压循环，真实代码在堆上；在解压完成后的跳转处下断，dump 内存再分析。
- **WinCE 盘**：0x60 指向 `0WINCEOS.BIN`，二进制是 WinCE 映像而非裸 SH-4；按 WinCE 加载器或 PE 处理。
- **区域锁**：Dreamcast 改 0x30 的字母不够，0x3700 的八个槽里必须有对应文本；Saturn 看 0x40 的 area codes，检查发生在引导早期。
- **多轨音频盘**：track 4 之后是音频，GDI 里类型为 0；把它们当数据切会得到噪声，先按类型过滤再算 LBA。

## 工具与脚本模板

**镜像与文件系统**
    - **gditools**：解析 GDI、按 45000 偏移提取 ISO 与文件，省掉手算
    - **gdiextract**：按轨道拆 GDI，输出可挂载的 ISO
    - **bin2iso / bchunk**：2352 与 2048 互转，注意保留 LBA 偏移
    - **isoinfo / 7z**：列 ISO9660 目录与 extent，用于核对目录记录
    - **自写 GDI 解析脚本**：六列字段加 `(lba-45000)*2352`，二十行就能跑

**静态分析**
    - **Ghidra**：`SuperH4:LE:32` 或 `SuperH2:BE:32`，基址 0x8C010000 或 IP.BIN 0xF0
    - **sh-elf-objdump**：`-b binary -m sh4` 用来核指令编码，Saturn 的 BE 代码直接在 Ghidra 里看
    - **sh-elf-gcc 与 objcopy**：把 ELF 还原成 0x8C010000 的裸二进制，便于比对

**动态与验证**
    - **Flycast / Redream**：跑 GDI/CDI，入口断点与内存 dump
    - **Yabause / Mednafen**：跑 Saturn，观察 SMPC 命令与双 SH-2 行为
    - **IP creator / scramble**：生成 IP.BIN、打乱 1ST_READ，验证自启动链

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 按 2048 直接切 track03，文件偏移全错 | GDI 里 track03 是 2352 原始扇区，用户数据在扇区 +0x10 | 用 `(lba-45000)*2352+0x10`，或先用 bin2iso 转 2048 再算 |
| 把 track03 当普通 ISO 挂载，文件名乱码 | ISO extent 是整盘绝对 LBA，track 文件却从 45000 起 | 挂载时给 45000 扇区偏移，或把 extent 统一减 45000 |
| 改了 IP.BIN 后真机不启动 | 0x0300-0x36FF 授权代码被 ROM 逐字节校验，或区域槽不匹配 | 只改 0x0000-0x00FF 与 0x3800 之后，保留授权区与区域槽 |
| Ghidra 满屏 `???`、分支目标乱跳 | 字节序或基址错：DC 小端、Saturn 大端，基址不是 0 | DC 用 LE 加 0x8C010000，Saturn 用 BE 加 IP.BIN 0xF0 |
| 延迟槽指令被当成独立基本块 | JSR/BRA/RTS 后一条属于延迟槽，先执行再跳 | 反汇编时把 branch+2 并入同一路径，交叉引用时剔除 |
| SMPC 命令等不到 SF 清零或直接死机 | 寄存器只支持 8 位访问，或先写 COMREG 后置 SF | 用单字节读写，顺序 IREG→SF→COMREG→轮询 SF |

- 验证要点一：`xxd -l 0x10` 的 16 字节必须是 `SEGA SEGAKATANA ` 或 `SEGA SEGASATURN `，含末尾空格。
- 验证要点二：0x60 的 16 字节文件名与 ISO 目录里的条目逐字一致，大小写敏感。
- 验证要点三：目录记录换算出的文件偏移加长度不超过 track03 的实际大小。
- 验证要点四：Ghidra 入口第一条应是合法 SH 指令（`mov.l`、`mov #imm`、`sts` 等），且 xref 自洽。
- 验证要点五：Saturn 的 0xE0/0xF0 值必须落在 RAM 区间，首读长度与文件实际大小一致。

## 进阶方向

- **MIL-CD 自启动链**：scramble 算法、低密度区引导与 CDI 轨道排布，是"为什么自制盘要打乱"的完整答案。
- **GD-ROM 的 TOC 伪造**：模拟器如何解析 GDI 的 45000 偏移，以及 TOC 改坏后各模拟器的不同反应。
- **SH-4 的 MMU 与缓存别名**：P1/P2/P3 区对 dump 与补丁的影响，尤其是 DMA 读到的到底是哪一份数据。
- **Saturn 的 SCU DSP**：双 SH-2 之外的第二套计算单元，几何变换与 DMA 链的调度。
- **游戏自定义文件系统**：ISO9660 之外的打包格式与压缩，常见于大作的资源包。
- **Naomi/Naomi2 街机基板**：同一套 GD-ROM 与 SH-4 血脉，但引导与 JVS 外设不同，可横向对比。
- **SH-4 向量指令与 PVR 顶点格式**：FIPR/FTRV 到 PowerVR 顶点缓冲的对应关系，逆光照或变换时有用。
- **Saturn 存档与备份内存**：SMPC 的 SETSMEM 与备份 RAM 卡，是另一条与引导无关的校验链。

## 参考来源

- Marcus Comstedt，Dreamcast Programming 的 IP.BIN 与 1ST_READ.BIN 两篇笔记，字段表与加载流程的一手整理。
- dreamcast.wiki 的 GDI format 与 IP.BIN 词条，轨道表、45000 偏移与 IP.BIN 分区表。
- SEGA《SMPC User's Manual》（1997），SH-2 接口寄存器地址、命令表与 8 位访问约束。
- Yabause wiki 的 SMPC 页与 Yabause 源码，命令值、端口寄存器与双 SH-2 行为的交叉验证。
- libyaul 的 ip.h 与 ip.sx，Saturn IP.BIN 头字段与 0xF0 首读地址的源码级依据。
- Renesas SH-4 Software Manual 与 Hitachi SH-2 指令集手册，指令编码、延迟槽与 FPU 寄存器定义。
