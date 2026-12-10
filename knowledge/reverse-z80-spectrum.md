---
title: CTF Reverse - Z80 与 8 位平台：Spectrum/Game Boy 逆向
categories: ["reverse"]
topics: ["Z80 寄存器与指令编码", "Spectrum/Game Boy/MSX 内存映射", "TAP/TZX/SNA/Z80/GB 容器格式", "模拟器断点与调试", "屏幕位图与图块数据还原"]
signals: [".tap/.tzx/.sna/.z80 后缀", "GB 头 0x104 处 CE ED 66 66", "反汇编出现 LD A,(HL)、LDIR、OUT (0FEh),A", "数据区出现 0x4000/0x5800/0x8000/0xC000 常量", "RST 10h 打印序列"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Z80 与 8 位平台：Spectrum/Game Boy 逆向
> **适用版本**：Z80 全指令集（含 CB/ED/DD/FD 前缀与未文档化指令）、ZX Spectrum 48K/128K/+2A、DMG-01/CGB、MSX1/MSX2；z80dasm、RGBDS、fuse、ZEsarUX、SameBoy、Ghidra 的当前稳定版
> **最后更新**：2026-12-10
> **覆盖**：Z80 寄存器与编码、三种平台的内存映射与 I/O、TAP/TZX/SNA/Z80/GB 容器、模拟器断点调试、四类典型题型与解位图脚本
> **参考**：Zilog Z80 用户手册、World of Spectrum 格式规范、Pan Docs、RGBDS 手册、The Complete Spectrum ROM Disassembly、MSX2 Technical Handbook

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

**信号一：后缀与固定长度**：文件落在 `.tap`/`.tzx`/`.sna`/`.z80`（ZX Spectrum）或 `.gb`/`.gbc`（Game Boy）一侧时，先用长度自证：48K 的 `.sna` 恒为 49179 字节（27 字节寄存器头 + 48 KiB RAM），`.z80` 头固定 30 字节，`.tap` 首两字节是含 flag 与校验和的块长，`.gb` 的 `0x104` 起 48 字节是任天堂 logo。后缀可以随手改，这几条长度与偏移关系改不动。

**信号二：反汇编指纹**：`LD A,(HL)`=`7E`、`LDIR`=`ED B0`、`OUT (0FEh),A`=`D3 FE`、`RST 10h`=`D7`、`DJNZ`=`10`。出现 `D3 FE` 基本可锁定 Spectrum 的 ULA；成片 `ED B0` 是在做画面或内存搬运；`D7` 前面紧跟 `LD A,n` 通常是逐字符打印。

**信号三：地址常量与图块**：成对出现的 `0x4000`/`0x5800` 指向 Spectrum 的屏幕位图与属性区；大量 `0x8000`/`0xC000` 页对齐常量更像 GB 的 VRAM/WRAM 或 MSX 的槽边界；数据区里 8 字节一组的递增位平面几乎一定是 8×8 图块。

**信号四：运行期表现**：快照载入即黑屏、边框乱闪或长鸣，说明 PC 落在数据里或 IM/SP 不对；GB 卡在 logo 滚动，是 `0x14D` 校验和或 logo 被改；输出几个字符后报 `R Tape loading error`，说明 loader 仍在等下一个磁带块。

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 文件 49179 字节，头 27 字节后是大段可读代码 | 48K SNA 快照 | 从 `0x5C00` 系统变量与 `RST 10h` 调用点找主循环 |
| 头 30 字节、offset 6 的 PC 非 0 | Z80 v1 快照 | 数据从 offset 30 起，内存基址 `0x4000` |
| `0x104` 是 `CE ED 66 66` | GB 卡带镜像 | 按 `0x148` 拆 bank，先读 `0x100` 入口 |
| 首两字节块长逐块跳完恰好到文件尾 | TAP 磁带镜像 | 取 flag=`0xFF` 的数据块，逐块验证 XOR |
| 反汇编起点附近全是 `DEFB` | 起点错位或落在位图 | 用 `RST`/`JP`/中断向量重建入口 |

五分钟检查（三条命令先定性，再决定读哪一节）：

    file sample.bin; xxd -l 64 sample.bin
    python3 -c "d=open('s.tap','rb').read(); n=int.from_bytes(d[:2],'little'); print(hex(n), d[2], d[2:2+n].hex()[:32])"
    python3 -c "d=open('g.gb','rb').read(); print(len(d), d[0x104:0x108].hex(), hex(d[0x14d]))"

## 核心知识点

### 1. Z80 架构：寄存器组、标志位与中断模式

- 主组 A/F、B/C、D/E、H/L，辅组 A'~L' 由 `EX AF,AF'`(08) 与 `EXX`(D9) 切换；IX/IY 提供带位移的索引寻址；除 SP/PC 外还有 I（IM 2 的向量高字节）与 R（刷新计数，常被拿来做反调试熵源）。
- F 位序为 S(7) Z(6) F5(5) H(4) F3(3) P/V(2) N(1) C(0)：H 只由 8 位加减产生、供 `DAA` 使用；P/V 在移位与块指令里改表"溢出"或"BC 是否为 0"；N 记录上一条是加还是减。
- 中断：IM 0 执行总线上的指令（通常是外部塞进来的 `RST`），IM 1 固定进 `0x0038`，IM 2 以 `I:总线字节` 为指针再取 2 字节入口。Spectrum 默认 IM 1，`0x0038` 就是 50 Hz 帧中断。
- 与 8080 的分界：`JR`/`DJNZ`/`LDIR`/位操作/`EX DE,HL` 都是 Z80 新增；LR35902（GB）又砍掉 IX/IY、辅组与 `EXX`，补了 `LDH`、`LD (HL+),A` 和 CB 前缀，拿 Z80 反汇编器硬解 GB 时必须核对差异。

| 指令 | 字节 | 语义要点 |
| --- | --- | --- |
| `LD A,(HL)` | `7E` | 读 HL 指向的字节，打印/取字符最常见 |
| `LD (HL),A` | `77` | 写回；配 `INC HL` 就是手写 memcpy |
| `LDIR` | `ED B0` | 复制 BC 字节 HL→DE，结束 BC=0 |
| `CP n` | `FE n` | 只改标志，Z=1 表示相等 |
| `JR e` | `18 e` | 位移相对 PC+2，-128..127（相对指令起点 -126..129） |
| `DJNZ e` | `10 e` | B 减一后非零跳转，天然 256 次循环 |
| `RST p` | `C7+p` | 调用 `0x00/08/10/18/20/28/30/38` |
| `OUT (n),A` | `D3 n` | n 在 A0-A7，A 上数据总线 |
| `BIT b,r` | `CB 40+8r+b` | 只测不改；`SET` 为 `C0+`，`RES` 为 `80+` |

### 2. 内存映射：Spectrum、Game Boy 与 MSX

Spectrum 48K 是固定映射、没有 bank，地址本身就编码了用途：

| 区间 | 长度 | 用途 |
| --- | --- | --- |
| `0x0000`–`0x3FFF` | 16 KiB | ROM，`RST 10h` 等例程与 BASIC 解释器都在这里 |
| `0x4000`–`0x57FF` | 6144 B | 屏幕位图，非行优先存放 |
| `0x5800`–`0x5AFF` | 768 B | 属性区，每 8×8 格 1 字节 |
| `0x5B00`–`0x5BFF` | 256 B | 打印机缓冲区 |
| `0x5C00`–`0x5CB5` | 182 B | 系统变量（RAMTOP `0x5CB2`、UDG `0x5C7B`、CHARS `0x5C36`） |
| `0x5CB6`–`0xFFFF` | 约 41 KiB | 用户区，BASIC 程序/变量在上，机器栈自 RAMTOP（默认 `0xFF57`）向下 |

- 像素 (x,y) 的地址为 `0x4000 | ((y&0xC0)<<5) | ((y&7)<<8) | ((y&0x38)<<2) | (x>>3)`，位号 `7-(x&7)`；这种"每 64 行一块"的三段式排布，正是直接按行读会得到斜切图像的原因。
- 属性字节：bit7 FLASH、bit6 BRIGHT、bit5-3 PAPER、bit2-0 INK；整屏 6912 字节恰好等于一个 `SCREEN$` 文件（6144 位图 + 768 属性）。
- Game Boy 是分页映射：`0x0000` ROM bank0、`0x4000` 可切换 ROM、`0x8000` VRAM（tile `0x8000`–`0x97FF`、map `0x9800`–`0x9BFF`）、`0xA000` 卡带 RAM、`0xC000` WRAM、`0xFE00` OAM、`0xFF00` I/O、`0xFF80` HRAM、`0xFFFF` IE。
- MSX 用槽（slot）而非平坦地址：`0x0000`–`0x7FFF` 是主 ROM/BIOS，`0x4000` 与 `0x8000` 是卡带常见装载点，`0xC000` 起为主 RAM；切槽写 `0xFFFF`，MSX2 的内存映射器用 `0xFC`–`0xFF` 扩展。

### 3. 平台 I/O：ULA、键盘矩阵与 GB 的 LCD 寄存器

- 48K Spectrum 的外设几乎都挂在 ULA 上，端口只按 A0=0 译码，因此约定写 `0xFE`（128K 另有 `0x7FFD`/`0x1FFD` 分页与 AY 的 `0xBFFD`/`0xFFFD`）。写 `0xFE` 时 bit0-2 决定边框颜色、bit4 驱动蜂鸣器/磁带 EAR、bit3 驱动 MIC。
- 边框寄存器只写且不影响内存，因此是天然的 1 bit 隐蔽输出通道：闪边框、按帧数编码，都能把数据带出程序。
- Spectrum 键盘是 8×5 矩阵：`IN A,(n)` 把 n 放在 A0-A7、**把当前 A 放在 A8-A15**，高字节选中半行（`0xFE`/`0xFD`/`0xFB`/`0xF7`/`0xEF`/`0xDF`/`0xBF`/`0x7F`），低 5 位为 0 表示按下。扫描前必须先 `LD A,row`，否则读到的是上一次的行。
- GB 的关键寄存器：`0xFF40` LCDC（bit7 总开关、bit4 tile 数据基址选 `0x8000`/`0x8800`、bit0 BG 开关）、`0xFF41` STAT、`0xFF44` LY（只读，轮询它等垂直消隐）、`0xFF46` DMA（写入源地址高字节，硬件搬 160 字节到 OAM）、`0xFF00` 手柄（先写 bit4/5 选方向或按键再读低 4 位）。

| 平台 | 端口/寄存器 | 典型写法 | 逆向时的用途 |
| --- | --- | --- | --- |
| Spectrum | `0xFE` 写 | `LD A,0x07` / `OUT (0xFE),A` | 边框闪变编码、蜂鸣器播旋律 |
| Spectrum | `0xFE` 读 | `LD A,0xDF` / `IN A,(0xFE)` | 读键盘，判断是否要求输入 |
| GB | `0xFF44` | `LDH A,(0x44)` | 帧同步，断点常设在这里 |
| GB | `0xFF46` | `LD A,0xC0` / `LDH (0x46),A` | OAM DMA，精灵搬运 |
| MSX | `0x98`/`0x99` | `OUT (0x99),A` | VDP 的 VRAM 地址与调色板 |

### 4. ROM 与快照容器：TAP/TZX、SNA/Z80、GB 头、MSX ROM

| 格式 | 结构 | 关键偏移/字段 | 判据与陷阱 |
| --- | --- | --- | --- |
| `.tap` | 块序列：2 字节小端长度 + flag + 数据 + 校验 | 长度含 flag 与校验；flag `0x00` 是头、`0xFF` 是数据 | 校验为含 flag 的逐字节 XOR；头块 17 字节 = type/文件名 10/长度/param1/param2 |
| `.tzx` | 带 ID 的块流 | `0x10` 标准速度、`0x11` 高速、`0x20` 暂停、`0x32` 归档信息 | 不能按 TAP 解，先按块 ID 跳过 |
| `.sna` | 27 字节寄存器头 + 48 KiB RAM | `0x00` I、`0x13` IFF2、`0x17` SP、`0x19` IM、`0x1A` 边框 | PC 不在头里，压在 SP 指向的栈顶；48K 文件恒 49179 字节 |
| `.z80` | 30 字节头（v2/v3 再跟扩展头与页块） | offset 6 的 PC；v2 扩展头 23 字节、v3 为 54/55 字节 | PC=0 才是 v2/v3；v1 压缩流以 `00 ED ED 00` 收尾 |
| `.gb`/`.gbc` | `0x100` 入口 + `0x104` logo + `0x134` 标题 | `0x143` CGB 标志、`0x147` 卡带类型、`0x148` ROM 大小、`0x14D` 头校验 | 头校验 `x=x-b-1` 遍历 `0x134`–`0x14C`；`0x14E`–`0x14F` 是全局校验（大端） |
| MSX `.rom` | 裸二进制直接映射 | `0x4000` 或 `0x8000` 装载；头部 `AB` + INIT 地址 | 无 `AB` 时按 16 KiB 页猜装载点 |

- `.z80` 的页块是"2 字节长度 + 1 字节页号 + 数据"：长度 `0xFFFF` 表示 16384 字节原样存放，否则按 `ED ED xx yy` 解压——`yy` 重复 `xx` 次；解压后每页必须正好 16384 字节，游程越界是最常见的失败原因。
- 48K 快照只存页 8/4/5（对应 `0x4000`/`0x8000`/`0xC000`），v1 的压缩标志在头字节 12 的 bit5，压缩数据固定以 `00 ED ED 00` 收尾，所以末尾四字节可以直接当完整性检查。
- GB 的 logo 是 boot ROM 逐字节比对的死锁点：改标题、改代码都会让 `0x14D` 失配，修完必须重算，否则模拟器停在滚动 logo，连入口都进不去。

### 5. 模拟与调试：反汇编器、模拟器断点与卡带视图

- 静态：`z80dasm -l <基址> -o out.asm code.bin` 做线性反汇编；`radare2 -a z80 -b 16 -m <基址> code.bin` 做交互分析；Ghidra 用 `Z80:LE:16:default` 语言导入裸二进制，注意它默认把整段当代码，需要手工切数据。
- Spectrum：fuse 直接 `fuse snap.sna`，调试器里可下断点、查看 `0x4000` 起的屏幕与 `0x5C00` 系统变量；ZEsarUX 的 ZRCP 远程协议能把断点、读内存、单步脚本化，适合批量跑多个快照。
- GB：SameBoy 自带调试器（断点、内存/VRAM 查看），BGB 的 VRAM viewer 与 tile 导出对还原图块最快；两者都能实时观察 `0xFF40`/`0xFF44`。
- 动态验证的三板斧：断在打印例程（Spectrum `0x0010`，自写打印则断在写 VRAM 的 `LD (HL),A`）、断在 bank 切换端口（`0x7FFD`、`0x1FFD`、GB 的 `0x2000`/`0x4000`）、断在输入读取（`IN A,(0xFE)`、`0xFF00`）。
- 结构性工具：`binwalk` 找嵌套压缩与附加数据，`strings -n 5` 找明文提示，`xxd` 对拍两份快照即可定位校验字段。

### 6. 常见题型：位图隐写、打印拦截、数据段 flag、bank 错乱

- **屏幕位图隐写**：flag 直接画在屏幕上，或只改属性区的 FLASH/BRIGHT 位；把 `0x4000`–`0x5AFF` 的 6912 字节按像素公式解成图，再叠属性变色即可读。
- **打印例程被拦截**：程序不走 `RST 10h`，而是把字符写进自建缓冲区、逐帧刷到屏幕；对着缓冲区 dump 往往直接得到 ASCII，比追打印调用链快得多。
- **音乐/精灵数据里的 flag**：AY/PSG 的寄存器写入流（`0xA0`/`0xA1`）、GB 的 wave RAM `0xFF30`–`0xFF3F`、tile 索引表都可能是编码后的字符序列。
- **bank 切换导致线性反汇编错乱**：Spectrum 写 `0x7FFD`/`0x1FFD`、GB 写 `0x2000`/`0x4000` 换 bank 后，同一地址的代码会变，线性反汇编必然把切换后的代码当数据，要按切换点分段重扫。
- **校验和即钥匙**：TAP 块 XOR、GB `0x14D`、SNA 的固定长度都可能被程序自检，改一个字节就"跑飞"，定位校验点往往比改逻辑省事。
- **反模拟器**：读 R 寄存器、访问未映射端口、依赖精确 T-state 的计时循环，在真机与模拟器上行为不同，静态分析时可直接 patch 掉。

## 攻击链与解题流程

### Step 1：定容器与真实基址

**目的**：把输入归到磁带镜像、快照、卡带 ROM 三类，拿到纯二进制与加载地址，避免对着容器头反汇编。
**命令**：`file`、`xxd -l 64`、`binwalk`；TAP 先按块长遍历，SNA 跳过 27 字节，Z80 看 offset 6 的 PC 决定版本。
**失败分支**：后缀与结构对不上时按固定长度猜（49179 → SNA，`0x104` logo → GB，30 字节头 → Z80），再不行就用 `binwalk` 找被前置的压缩包。

### Step 2：解包并确定段边界

**目的**：得到可线性反汇编的镜像，并给每段标注正确的内存基址。
**命令**：SNA 用 `dd if=s.sna of=ram.bin bs=1 skip=27`，基址 `0x4000`；Z80 v1 跳过 30 字节并按页块解压；GB 按 `0x4000` 切 bank；TAP 取 flag=`0xFF` 的数据块。
**失败分支**：解压后长度不是 16384 的整数倍，多半是漏了 `ED ED` 游程或把 `0xFFFF` 当成了数据；页数不符则回查硬件模式与 `0x7FFD`。

### Step 3：反汇编与入口重建

**目的**：让代码从正确入口开始，避免把数据、位图和字符串当指令。
**命令**：`z80dasm -l 0x8000 -o code.asm code.bin`；`r2 -a z80 -b 16 -m 0x8000 code.bin` 后 `pd 200`；Ghidra 选 `Z80:LE:16:default` 并手工切分数据段。
**失败分支**：大片 `DEFB` 或非法指令，说明起点错位；用 `RST`/`JP`/`CALL` 的目标、`0x0038` 中断入口、以及字符串前的 `LD HL,msg` 反推入口，双向交叉验证。

### Step 4：模拟器动态验证

**目的**：确认关键分支、打印路径与内存布局，把静态猜测变成证据。
**命令**：fuse 载入快照后断在 `0x0010`、`0x0038` 与 bank 端口；ZEsarUX 用 ZRCP 脚本化下断与读内存；GB 用 SameBoy 断在 `0xFF44` 与 `0xFF46`，随时 dump `0x8000`。
**失败分支**：一启动就跑飞，先查 SP/IM/PC（SNA 的 PC 在栈顶，需模拟 `RETN`）；GB 停在 logo 则先修 `0x14D`，再确认 `0x143` 与运行模式匹配。

### Step 5：还原输出并交叉验证

**目的**：把内存快照、打印流或数据段还原成 flag，并用第二种方法确认。
**命令**：Python 解 6912 字节位图、收集 `RST 10h` 前 A 的序列、解 PSG/wave RAM 数据、按 bank 重建完整镜像。
**失败分支**：字符不可打印时考虑 5×8 字模、UDG 偏移或属性区反色；图像错位则回查 y 的三段公式与 `0x1800` 属性偏移；两份结果不一致时以动态 dump 为准。

## 常见变体与绕过

- **压缩 loader**：TAP 前面挂一段 BASIC loader，真实代码在后续数据块里；先让模拟器跑完 loader 再 dump 内存，比手工逆 BASIC 快。
- **RLE/XOR 打包**：`LDIR` 之后常跟一段异或或递增循环；断在复制结束点直接 dump 解压结果，比反推算法稳。
- **bank 切换**：Spectrum 的 `0x7FFD`/`0x1FFD`、GB 的 MBC 写 `0x2000`/`0x4000`，线性镜像只含一个 bank，切换后的代码必须单独取页。
- **多重屏幕/第三屏**：128K 用 `0x7FFD` bit3 选屏，画面上看不见的页里可能才是真 flag。
- **属性区隐写**：位图完全正常，只有 FLASH/BRIGHT 位按模式排列；按属性字节单独出图即可。
- **打印被劫持**：`RST 10h` 被改成写缓冲区或改写 UDG，实际字符由自绘字模输出，需要解字模而不是找字符串。
- **未文档化指令**：`SLL`、`IN (C)`、`OUT (C),0` 常被当作反汇编陷阱或平台指纹，遇到时按 ED/CB 前缀逐字节确认。
- **时序与端口侧信道**：边框闪变、蜂鸣器频率、未映射端口的读值都能编码信息，静态看不到，必须跑起来采样。

## 工具与脚本模板

反汇编与模拟器：

    # 线性反汇编一页 16 KiB 代码
    z80dasm -l 0x8000 -o bank2.asm bank2.bin
    # 交互式：arch=z80，bits=16，装载地址 0x8000
    r2 -a z80 -b 16 -m 0x8000 bank2.bin
    # Ghidra：Import raw，Language 选 Z80:LE:16:default，Base Address 填 0x8000
    fuse snap.sna
    zesarux snap.sna

TAP 逐块解析（长度含 flag 与校验，XOR 必须为 0）：

    import sys
    d = open(sys.argv[1], "rb").read(); i = 0
    while i + 2 <= len(d):
        n = int.from_bytes(d[i:i+2], "little"); blk = d[i+2:i+2+n]; i += 2 + n
        x = 0
        for b in blk: x ^= b
        print("len=%4d flag=%02X xor_ok=%s" % (n, blk[0] if blk else -1, x == 0))

SNA 取 PC（PC 压在 SP 指向的栈顶，不在头里）：

    d = open("s.sna", "rb").read()
    sp = int.from_bytes(d[0x17:0x19], "little") - 0x4000
    print("PC =", hex(int.from_bytes(d[27 + sp:29 + sp], "little")))

Z80 v2/v3 页块遍历与 `ED ED xx yy` 解压（每页必须还原成 16384 字节）：

    d = open("a.z80", "rb").read()
    hlen = int.from_bytes(d[30:32], "little"); i = 32 + hlen
    while i + 3 <= len(d):
        n = int.from_bytes(d[i:i+2], "little"); page = d[i+2]; i += 3
        raw = d[i:i+16384] if n == 0xFFFF else d[i:i+n]; i += len(raw)
        out, j = bytearray(), 0
        while j < len(raw):
            if raw[j] == 0xED and j + 3 < len(raw) and raw[j+1] == 0xED:
                out += bytes([raw[j+3]]) * raw[j+2]; j += 4
            else:
                out.append(raw[j]); j += 1
        print("page", page, len(out))

Spectrum 6912 字节屏幕转 PNG（ram 为 `0x4000` 起的 6912 字节）：

    from PIL import Image
    ram = open("screen.bin", "rb").read()
    img = Image.new("RGB", (256, 192))
    for y in range(192):
        a = ((y & 0xC0) << 5) | ((y & 7) << 8) | ((y & 0x38) << 2)
        at = 0x1800 + (y >> 3) * 32
        for c in range(32):
            px, attr = ram[a + c], ram[at + c]
            for b in range(8):
                ink, paper = attr & 7, (attr >> 3) & 7
                img.putpixel((c * 8 + b, y), PAL[paper if px & (0x80 >> b) else ink])
    img.save("screen.png")

GB 头校验与 2bpp tile 展开：

    d = open("cart.gb", "rb").read()
    x = 0
    for b in d[0x134:0x14D]: x = (x - b - 1) & 0xFF
    print("hdr", hex(d[0x14D]), "calc", hex(x), "logo", d[0x104:0x108].hex())
    for y in range(8):
        lo, hi = d[0x8000 + y * 2], d[0x8000 + y * 2 + 1]
        print("".join(str(((lo >> (7 - s)) & 1) | (((hi >> (7 - s)) & 1) << 1)) for s in range(8)))

改完 GB 代码后重新组装并修头：

    rgbasm -o patch.o patch.asm
    rgblink -o out.gb patch.o
    rgbfix -v -p 0xFF out.gb

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `.sna` 载入后 PC 跳到 ROM 或 0 | SNA 头里没有 PC，它被压在 SP 指向的栈顶 | 读 `0x17` 的 SP，取 dump 内 `27+(SP-0x4000)` 的 2 字节，并模拟 `RETN` 恢复 IFF1 |
| 导出的位图整体斜切 | 按行优先读 6144 字节，忽略了每 64 行一块的三段式 | 用 `((y&0xC0)<<5)` 公式重排，属性区从 `0x1800` 偏移起算 |
| TAP 切块全部错位 | 块长包含 flag 与校验和，误减了 2 | 先算含 flag 的 XOR，校验为 0 才切下一块 |
| 改完 GB 标题就卡 logo | 未重算 `0x14D`，或 logo 被覆盖 | 重算头校验并核对 `0x104` 的 48 字节，再跑 boot ROM |
| 反汇编起点大片 `DEFB` | 起点落在数据、字模或位图里 | 从 `RST`/`JP` 目标与中断入口重建起点，交叉验证后再扩展 |
| 同一地址前后代码不一致 | 中途换了 bank，线性镜像只含当前页 | 按 `0x7FFD`/MBC 的写值分段取页，分别反汇编再拼接 |

## 进阶方向

- 用 MAME 的 Z80 核或 z80ex 写指令级解释器跑 loader，配合内存 watch 自动抓解压后的代码页。
- Z80 缺成熟符号执行框架，可先反汇编成中间表示，再把校验逻辑翻译成 Z3 约束求解输入。
- 128K/+3 的 `0x1FFD` 分页、AY-3-8910 音乐与 `.ay` 格式，是音乐类题目的主战场。
- GB 侧继续深入 CGB 双速模式、HDMA、MBC5 与 RTC，以及 `0xFF4D` 切换对时序分析的影响。
- 把 ZRCP 或调试器脚本接进流水线，做多快照 diff，自动定位解锁前后内存差异。
- 研究时序侧信道：利用边框闪变与 T-state 差异恢复逐字节比较的结果。

## 参考来源

- Zilog《Z80 CPU User Manual》，指令编码、标志位与中断模式的权威依据
- World of Spectrum 的 Z80 快照格式规范，以及 Sinclair Wiki 的 TAP、SNA 条目
- Pan Docs，Game Boy 内存映射、LCD 寄存器与卡带头字段
- RGBDS 手册，rgbasm/rgblink/rgbfix 的用法与头部修复流程
- 《The Complete Spectrum ROM Disassembly》，`RST 10h` 等 ROM 例程与系统变量地址
- MSX2 Technical Handbook，槽选择、VDP 与 PSG 端口；z80dasm、fuse、ZEsarUX、SameBoy 的源码与文档
