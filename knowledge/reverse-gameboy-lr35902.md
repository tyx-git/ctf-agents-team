---
title: Game Boy / LR35902 逆向：卡带头校验与指令解码
categories: ["reverse"]
topics: ["Game Boy 卡带头结构", "头部校验和与全局校验和修复", "LR35902 主操作码编码", "CB 前缀位操作表", "MBC1 银行切换"]
signals: ["gameboy", "gb", ".gb", "lr35902", "mbc1", "nintendo logo", "0x14d", "0x104"]
load_when: 拿到 .gb/.gbc 文件，需要判断 mapper、修校验和或反汇编启动代码时。
---

# Game Boy / LR35902 逆向：卡带头校验与指令解码

> **适用版本**：DMG-01 / CGB 卡带（.gb、.gbc），LR35902 全指令集，MBC1/MBC5 电池存档卡带
> **最后更新** 2026-12-04
> **覆盖**：卡带头 0x100–0x14F 字段、两个校验和算法与修复、主操作码与 CB 前缀编码、MBC1 banking、triage 与反汇编流程
> **参考**：Pan Docs、RGBDS 手册、izik1 GB 操作码表（见文末）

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

**第一信号**：偏移 `0x104` 起 48 字节等于 Nintendo logo（开头 `CE ED 66 66 CC 0D 00 0B`）。这串字节既是格式指纹，也是死锁点——boot ROM 逐字节校验它和 `0x14D` 的头部校验和，任一不符就停在引导 ROM 黑屏。

```bash
python3 - <<'PY'
d = open("cart.gb","rb").read()
logo = bytes.fromhex("ceed6666cc0d000b03730083000c000d0008111f8889000edccc6ee6ddddd9"
                     "99bbbb67636e0eec ccdddc999fbbb9333e".replace(" ",""))
print("size =", len(d), "align16k =", len(d) % 0x4000 == 0)
print("logo ok =", d[0x104:0x134] == logo, "entry =", d[0x100:0x104].hex(" "))
print("cart=%02X rom_size=%02X ram_size=%02X" % (d[0x147], d[0x148], d[0x149]))
x = 0
for b in d[0x134:0x14D]:
    x = (x - b - 1) & 0xFF
print("hdr file=%02X calc=%02X ok=%s" % (d[0x14D], x, d[0x14D] == x))
print("glb file=%04X calc=%04X" % (d[0x14E] << 8 | d[0x14F],
                                   (sum(d) - d[0x14E] - d[0x14F]) & 0xFFFF))
PY
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 0x104 的 logo 被改或全 0 | boot ROM 第一道校验就失败 | 先补回 48 字节原 logo，再重算 0x14D |
| 0x147 为 0x00 但文件 > 32 KiB | 头部被"肥化"，常见于合卡/改版 | 按 0x148 重算 bank 数，并在 0x4000 边界扫真实 bank 表 |
| 长度非 16 KiB 倍数 | dump 截断或开头多了 trainer | 以 logo 实际出现位置重新对齐 |
| 0x150 起全是 0xFF | PRG 加密/压缩，或 0x14D 错导致未跳转 | 修 0x14D 后单步到 0x0100 看 SP/PC |
| 启动即锁在 logo 滚动屏 | 0x143 为 0xC0 却跑在 DMG 上 | 改 0x143 为 0x00/0x80 只做静态分析 |

## 核心知识点

### 卡带头内存地图（0x100–0x14F，共 80 字节）

| 偏移 | 长度 | 字段 | 取值要点 |
| --- | --- | --- | --- |
| 0x100–0x103 | 4 | 入口点 | 规范 `00 C3 50 01`（NOP; JP $0150） |
| 0x104–0x133 | 48 | Nintendo logo | 固定，boot ROM 校验 |
| 0x134–0x143 | 16 | 标题 | CGB 游戏只用 0x134–0x142 共 15 字节 |
| 0x143 | 1 | CGB 标志 | 0x80 兼容 CGB、0xC0 仅 CGB、0x00 纯 DMG |
| 0x144–0x145 | 2 | 新授权码 | 两 ASCII 字符，如 "01" |
| 0x146 | 1 | SGB 标志 | 0x03 = 支持 SGB |
| 0x147 | 1 | 卡带类型 | 0x00 ROM only、0x03 MBC1+RAM+BATT、0x13 MBC3+RAM+BATT、0x1B MBC5+RAM+BATT |
| 0x148 | 1 | ROM 大小 | `banks = 2 << v`；0x00=32 KiB、0x05=1 MiB、0x08=8 MiB |
| 0x149 | 1 | RAM 大小 | 0x00 无、0x02 8 KiB、0x03 32 KiB（4 bank）、0x04 128 KiB |
| 0x14A | 1 | 目的地 | 0x00 日版，0x01 海外 |
| 0x14B | 1 | 旧授权码 | 0x33 = 检查 0x144 的新授权码 |
| 0x14C | 1 | 版本号 | 通常 0x00 |
| 0x14D | 1 | 头部校验和 | 覆盖 0x134–0x14C 共 25 字节 |
| 0x14E–0x14F | 2 | 全局校验和 | 大端，覆盖除自身外全部字节 |

### 两个校验和的算法

头部校验和是减法链 `x = (x - b - 1) & 0xFF`，覆盖 0x134–0x14C 共 25 字节（不是从 0x104 起）。全局校验和是全部字节求和对 0x10000 取模后减去自身两字节的值，存成大端。修头部时必须先把 0x14E/0x14F 清零再求全局和，否则把旧值算进去。

```python
def header_checksum(rom):
    x = 0
    for b in rom[0x134:0x14D]:
        x = (x - b - 1) & 0xFF
    return x

def global_checksum(rom):
    return (sum(rom) - rom[0x14E] - rom[0x14F]) & 0xFFFF

rom = bytearray(32768)
rom[0x134:0x13B] = b"CTFDEMO"
rom[0x147], rom[0x148], rom[0x149] = 0x03, 0x00, 0x02
rom[0x14D] = header_checksum(rom)
rom[0x14E] = rom[0x14F] = 0
g = global_checksum(rom)
rom[0x14E], rom[0x14F] = g >> 8, g & 0xFF
print("header of fixed rom = 0x%02X, global = 0x%04X" % (
    rom[0x14D], rom[0x14E] << 8 | rom[0x14F]))
# 期望输出:
# header of fixed rom = 0xE0, global = 0x02E7
```

### LR35902 主操作码编码

寄存器编号固定 `B=0 C=1 D=2 E=3 H=4 L=5 (HL)=6 A=7`，多数操作码是"基址 | 字段<<3 | 寄存器"的位拼接：

| 范围 | 规则 | 例 |
| --- | --- | --- |
| 0x40–0x7F | `LD dst,src` = 0x40 \| dst<<3 \| src（0x76 = HALT） | 0x47 `LD B,A`、0x7E `LD A,(HL)` |
| 0x80–0xBF | `ALU A,src` = 0x80 \| op<<3 \| src，op 依次 ADD/ADC/SUB/SBC/AND/XOR/OR/CP | 0x80 `ADD A,B`、0xB8 `CP A,B` |
| 0x04 \| r<<3 / 0x05 \| r<<3 | `INC r` / `DEC r` | 0x04 INC B、0x3D DEC A |
| 0x06 \| r<<3 | `LD r,n8`（长度 2） | 0x3E `LD A,$nn` |
| 0x01 \| rr<<4 | `LD rr,n16`（长度 3），rr: BC/DE/HL/SP | 0x21 `LD HL,$C000` |
| 0x03 \| rr<<4 / 0x0B \| rr<<4 | `INC rr` / `DEC rr` | 0x03 INC BC、0x3B DEC SP |
| 0x18 / 0x20,28,30,38 | `JR e` / `JR NZ,Z,NC,C,e`，目标 = 下一指令 + 有符号 8 位 | 0x20 0xFA 回退 6 字节 |

必须死记的短码：`0x00 NOP`、`0x10 00 STOP`、`0x22 LD (HL+),A`、`0x2A LD A,(HL+)`、`0x32/0x3A` 负向、`0xEA LD (nn),A`、`0xFA LD A,(nn)`、`0xE0 LDH (n),A`、`0xF0 LDH A,(n)`（只寻址 $FF00+n）、`0xF3 DI`、`0xFB EI`、`0xC9 RET`、`0xD9 RETI`、`0xCD CALL nn`、`0xC3 JP nn`、`0xC0/0xC8/0xD0/0xD8 RET cc`、`0x07 RLCA`、`0x0F RRCA`、`0x17 RLA`、`0x1F RRA`、`0x27 DAA`、`0x2F CPL`、`0x37 SCF`、`0x3F CCF`、`0xF9 LD SP,HL`、`0xE8 ADD SP,e`、`0xF8 LD HL,SP+e`、`0xC7+n RST`（n=0x00,0x08,…,0x38 → 0xC7,0xCF,…,0xFF）。中断向量 `$0040 VBlank / $0048 STAT / $0050 Timer / $0058 Serial / $0060 Joypad`。

### CB 前缀表与位操作

`0xCB` 是唯一前缀，后一字节拆成 `grp = op >> 6`、`idx = (op >> 3) & 7`、`reg = op & 7`：

| 组 | 范围 | 语义 | 例 |
| --- | --- | --- | --- |
| 0 | 0x00–0x3F | idx 选 RLC/RRC/RL/RR/SLA/SRA/SWAP/SRL | 0x37 `SWAP A`、0x3F `SRL A` |
| 1 | 0x40–0x7F | `BIT idx,reg`（只测位） | 0x7E `BIT 7,(HL)`、0x78 `BIT 7,B` |
| 2 | 0x80–0xBF | `RES idx,reg`（清位） | 0x86 `RES 0,(HL)` |
| 3 | 0xC0–0xFF | `SET idx,reg`（置位） | 0xFE `SET 7,(HL)` |

组 0 的 idx 顺序为 `0 RLC, 1 RRC, 2 RL, 3 RR, 4 SLA, 5 SRA, 6 SWAP, 7 SRL`，不是字母序；`(HL)` 是寄存器号 6，所以 0x2E（`SRA (HL)`）这类"读改写内存"指令在 CB 组里也存在。`SWAP` 等价 x86 `rol 4`，`SRA` 保留符号位而 `SRL` 补 0。

### MBC1 银行切换

四个写入窗口按地址区间判别、与写入值无关：

| 地址区间 | 作用 | 位宽 |
| --- | --- | --- |
| 0x0000–0x1FFF | RAM 使能，低 4 位 == 0x0A 才开 | 4 bit |
| 0x2000–0x3FFF | ROM bank 低 5 位（写 0 被静默改成 1） | 5 bit |
| 0x4000–0x5FFF | RAM bank / ROM bank 高位 | 2 bit |
| 0x6000–0x7FFF | 模式：0 = ROM banking，1 = RAM banking | 1 bit |

`0x4000` 窗口 bank = `(high << 5) | (low or 1)`；模式 1 时 `0x0000` 窗口改用 `high << 5`，这是 512 KiB/1 MiB 卡带的拼接方式。CTF 常见坑：写 0 想切 bank 0 实际得到 bank 1；bank 数超 32 忘记置高位。

## 攻击链与解题流程

### Step 1：确认容器与完整性

记录原始校验和再动手，之后每次改字段都要重算。

**前提**：拿到 `.gb`/`.gbc` 原始字节。**失败分支**：长度是 16 KiB 倍数却不是 32 KiB 倍数 → 多半漏 dump 了后半 bank 或开头多了 512 字节 trainer，按 logo 实际位置重新对齐。

```bash
python3 -c "d=open('cart.gb','rb').read(); print(len(d), d[0x104:0x134].hex()[:32])"
```

### Step 2：修头部校验和，恢复 boot 跳转

**前提**：logo 完好；被破坏需先补回 48 字节。**失败分支**：0x147 指向 MBC5 而文件只有 64 KiB → 头部被跨卡带移植过，忽略 0x147 按物理大小推断 bank 数。

```bash
python3 - <<'PY'
d = bytearray(open("cart.gb","rb").read())
x = 0
for b in d[0x134:0x14D]:
    x = (x - b - 1) & 0xFF
d[0x14D] = x
d[0x14E] = d[0x14F] = 0
g = sum(d) & 0xFFFF
d[0x14E], d[0x14F] = g >> 8, g & 0xFF
open("cart_fixed.gb","wb").write(d)
print("wrote %d bytes, hdr=%02X glb=%04X" % (len(d), x, g))
PY
```

### Step 3：定位主循环与关键比较

从 `$0150` 线性反汇编，先看 `CALL` 目标与 `$FF00` 段 IO 访问，再回到比较指令附近找 flag 输出。

**前提**：三字节/两字节指令长度判对。**失败分支**：遇到 `0xCB` 前缀没按 2 字节消费 → 指令流错位，改查表前缀长度后再推进 PC。

```bash
r2 -a gb -b 8 -q -c 'e asm.lines=false; s 0x150; pd 40' cart_fixed.gb
```

没有 radare2 时按"核心知识点"的主操作码规则手写解码器：先处理 `0xCB`（2 字节）、`0x01|rr<<4` / `0xCD` / `0xC3`（3 字节），再落到 `0x40–0x7F` 与 `op & 7` 分支。

### Step 4：模拟器断点验证

**前提**：能跑 BGB（Windows）或 SameBoy（跨平台）。**失败分支**：断点命中但寄存器与静态分析不符 → 代码被 MBC 切过 bank，先在断点前写 0x2000/0x4000 固定 bank。

```bash
python3 -c "from pyboy import PyBoy; p=PyBoy('cart_fixed.gb'); p.tick(120); print(p.memory[0xC000:0xC020].hex())"
```

### Step 5：把输出还原成明文

三种常见形态：WRAM 字节拼 ASCII、tile 索引查字符表、逐位拼进 BG map（`$9800`）。

**前提**：Step 4 已稳定跑到 flag 写入之后。**失败分支**：dump 全 0 → 输出在 HRAM（`$FF80–$FFFE`）或 OAM（`$FE00`），扩大范围；仍为空则比较常量没走通，回 Step 3。

```bash
python3 -c "d=open('wram.bin','rb').read(); print(bytes(c for c in d if 32<=c<127))"
```

## 常见变体与绕过

- **自改 logo**：真机无解，模拟器可跳过校验；CTF 给了自定义 logo 说明算法被改，按新的 25 字节重算 0x14D。
- **CGB 双 bank VRAM**：0x143 非 0 时 VRAM 有两组 8 KiB，属性表在 bank1 的 0x1800–0x1FFF，只读 bank0 看不到调色板。
- **MBC5 rumble**：卡带类型 0x1E 多一个 0x4000 写口低 3 位控制马达，ROM 高位在 bit0–7，别按 MBC1 的 2 bit 处理。
- **解压 loader**：0x150 处 `LD A,(HL+)` + `LD (DE),A` + `JR` 循环，跟到目标地址后再 dump 真实代码。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` |
| rgbds（rgbfix 修校验和） | 0.8.0 | `scoop install rgbds` / `brew install rgbds`，本机未装 |
| pyboy | 2.5.3 | `python3 -m pip install pyboy==2.5.3`，本机未联网未装 |
| BGB | 1.5.9 | `https://bgb.bircd.org/` 解压即用，本机未实测（需 GUI） |
| radare2 | 5.9.8 | `r2 -a gb -b 8 cart.gb`（内置 LR35902 插件），本机未装 |

实测环境：`python3` 不在 PATH，本机用 `python`（3.12.6）；下面脚本只用标准库。`rgbfix -v -p 0 cart.gb` 是官方修校验和做法。

### 最小可复现示例

构造 32 KiB 卡带 → 算两个校验和 → 破坏 → 修复，全程确定性输出：

```python
LOGO = bytes([
    0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B, 0x03, 0x73, 0x00, 0x83,
    0x00, 0x0C, 0x00, 0x0D, 0x00, 0x08, 0x11, 0x1F, 0x88, 0x89, 0x00, 0x0E,
    0xDC, 0xCC, 0x6E, 0xE6, 0xDD, 0xDD, 0xD9, 0x99, 0xBB, 0xBB, 0x67, 0x63,
    0x6E, 0x0E, 0xEC, 0xCC, 0xDD, 0xDC, 0x99, 0x9F, 0xBB, 0xB9, 0x33, 0x3E])
CART = {0x00: "ROM ONLY", 0x03: "MBC1+RAM+BATTERY", 0x1B: "MBC5+RAM+BATTERY"}
RAM_SZ = {0x00: 0, 0x01: 2, 0x02: 8, 0x03: 32, 0x04: 128, 0x05: 64}

rom = bytearray(32768)
rom[0x100:0x104] = bytes([0x00, 0xC3, 0x50, 0x01])
rom[0x104:0x134] = LOGO
rom[0x134:0x13B] = b"CTFDEMO"
rom[0x143], rom[0x146], rom[0x14C] = 0x00, 0x00, 0x00
rom[0x147], rom[0x148], rom[0x149] = 0x03, 0x00, 0x02
rom[0x14A], rom[0x14B] = 0x01, 0x33

def header_checksum(rom):
    x = 0
    for b in rom[0x134:0x14D]:
        x = (x - b - 1) & 0xFF
    return x

def global_checksum(rom):
    return (sum(rom) - rom[0x14E] - rom[0x14F]) & 0xFFFF

def fix(rom):
    rom[0x14D] = header_checksum(rom)
    rom[0x14E] = rom[0x14F] = 0
    g = global_checksum(rom)
    rom[0x14E], rom[0x14F] = g >> 8, g & 0xFF
    return rom

fix(rom)
print("cart=%02X (%s) rom_size=%02X (%d KiB) ram_size=%02X (%d KiB)" % (
    rom[0x147], CART[rom[0x147]], rom[0x148], 32 << rom[0x148],
    rom[0x149], RAM_SZ[rom[0x149]]))
print("title=%r cgb=%02X logo=%s" % (bytes(rom[0x134:0x13B]), rom[0x143],
                                     rom[0x104:0x108].hex(" ")))
h, g = rom[0x14D], rom[0x14E] << 8 | rom[0x14F]
print("fixed : header=%02X global=%04X ok=%s" % (
    h, g, h == header_checksum(rom) and g == global_checksum(rom)))
rom[0x14D] ^= 0xFF
rom[0x14E] ^= 0x01
print("broken: header=%02X global=%04X ok=%s" % (
    rom[0x14D], rom[0x14E] << 8 | rom[0x14F],
    rom[0x14D] == header_checksum(rom)
    and (rom[0x14E] << 8 | rom[0x14F]) == global_checksum(rom)))
rom[0x134] = ord("X")
fix(rom)
print("after title edit: header=%02X global=%04X" % (rom[0x14D], rom[0x14E] << 8 | rom[0x14F]))
# 期望输出:
# cart=03 (MBC1+RAM+BATTERY) rom_size=00 (32 KiB) ram_size=02 (8 KiB)
# title=b'CTFDEMO' cgb=00 logo=ce ed 66 66
# fixed : header=AC global=1941 ok=True
# broken: header=53 global=1841 ok=False
# after title edit: header=97 global=1941
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 修完 0x14D 仍黑屏 | logo 被改，第一道校验没过 | `d[0x104:0x134] == LOGO` 必须为 True |
| 校验和总差 1 | 循环漏了 `- 1`，或边界写成 0x14D | 用本文 `header_checksum`，区间必须 `[0x134:0x14D]`（含 0x14C） |
| 全局校验和自己算自己 | 没把 0x14E/0x14F 清零就求和 | 清零后 `sum`，再回填大端 |
| 反汇编从 0x15A 起错位 | `0xCD` 被 `op & 7 == 5` 先判成 `DEC C` | 三字节判定放在 `op & 7` 分支之前 |
| JR 目标差 2 | 相对位移基于"下一指令"地址 | `pc + 2 + off`，`off` 按有符号 8 位读 |
| MBC1 切 0 无效 | 写 0 被硬件改成 1 | `(high << 5) \| (low or 1)` 应得 1 |

## 进阶方向

- **补满 256 项主操作码 + 256 项 CB**：配合递归下降把 `CALL $xxxx` 串成控制流图，比线性扫描多恢复约 30% 代码。
- **pyboy 内存写 hook**：在 `$C000` 首次写入处暂停并 dump，比盲猜断点快得多。
- **CGB 双速模式**：`$FF4D`（KEY1）写 1 切双速，调色板题必看 bank1 的属性区。
- **静态重打包**：rgbasm 重编 `$0150` 段后 `rgbfix -v -p 0` 修回校验和，产出可运行补丁版。

## 参考来源

- [Pan Docs: The Cartridge Header](https://gbdev.io/pandocs/The_Cartridge_Header.html) —— 访问于 2026-12-04
- [Pan Docs: CPU Instruction Set](https://gbdev.io/pandocs/CPU_Instruction_Set.html) —— 访问于 2026-12-04
- [Pan Docs: MBC1](https://gbdev.io/pandocs/MBC1.html) —— 访问于 2026-12-04
- [Pan Docs: Memory Map](https://gbdev.io/pandocs/Memory_Map.html) —— 访问于 2026-12-04
- [izik1: Game Boy opcode table](https://izik1.github.io/gbops/) —— 访问于 2026-12-04
- [RGBDS 官方文档（rgbfix）](https://rgbds.gbdev.io/docs/) —— 访问于 2026-12-04
- [gbdev wiki: Gameboy Boot ROM](https://gbdev.gg8.se/wiki/articles/Gameboy_Boot_ROM) —— 访问于 2026-12-04
