---
title: CTF Reverse - NES / 6502 逆向与 iNES 解析
categories: ["reverse"]
topics:
  - iNES 文件头
  - 6502 指令编码与寻址
  - PRG 与 CHR 存储
  - mapper bank 切换
  - CHR 2bpp 图块解码
  - 反汇编器实现
signals:
  - nes
  - ines
  - "6502"
  - prg rom
  - chr rom
  - mapper
  - .nes
  - ppu
load_when: 附件是 .nes 卡带镜像或 8 位主机 ROM，需要解析 16 字节头、定位 reset 向量、反汇编 6502 并还原校验逻辑时。
---

# CTF Reverse - NES / 6502 逆向与 iNES 解析
> **适用版本** iNES 1.0 / NES 2.0（16 字节头），6502 变体 2A03（NTSC）/2A07（PAL，无 BCD），cc65 2.19，Mesen 2.0.1
> **最后更新** 2026-12-04
> **覆盖** iNES 头逐字段、6502 寻址模式与操作码位域、CHR 2bpp 图块与命名表、mapper 0/2/4 bank 模型、表驱动反汇编
> **参考** NESdev Wiki（iNES / CPU / PPU / MMC3 / NES 2.0），obelisk 6502 指令参考，cc65 与 asm6f 文档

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
**第一信号**：文件前 4 字节 `4E 45 53 1A`（`"NES"` + 0x1A EOF 字符）。`46 44 53 1A` 是 FDS 软盘镜像，`UNIF` 是 UNIF 容器，`50 4B 03 04` 说明是 zip 需先解包。
次级信号：`header[4]*16384 + header[5]*8192 + 16` 恰好等于文件长度；PRG 区大段 `FF` 说明代码集中在头部 8 KiB，其余是填充。

5 分钟检查命令（bash）：

```bash
xxd -l 16 rom.nes                      # 头 16 字节
python3 -c 'h=open("rom.nes","rb").read(16);print(h[:4],h[4]*16384,h[5]*8192,hex(h[6]),hex(h[7]),(h[7]&0xF0)|(h[6]>>4))'
stat -c %s rom.nes                     # 期望 16+PRG+CHR
# PRG 末尾 6 字节 = NMI / RESET / IRQ 向量（32 KiB PRG 时文件偏移 0x800A）
dd if=rom.nes bs=1 skip=$((16+32768-6)) count=6 2>/dev/null | xxd
strings -n 5 rom.nes | head -20        # 明文 banner / 提示语 / "Wrong!"
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `magic=NES\x1a`，PRG=32768 CHR=8192，size=40976 | 标准 NROM-256，代码基址 `$8000` | 直接从 `$8000` 线性反汇编 |
| 同尺寸但前 4 字节不是 magic | headerless（头被剥掉） | 补 `NES\x1a` + `02 01` 后重解析 |
| `header[5] == 0` | CHR RAM，图块运行时写入 `$2007` | 搜 PRG 内 16 字节 tile 模板，或 Mesen 断在 `$2007` |
| RESET 向量落在 `$C000+` 而非常规 `$8000` 附近 | 16 KiB 可切换 bank（mapper 2/4） | 先按 flags6/7 定 mapper，再换算 bank 内偏移 |
| 反汇编一大片非法操作码 | 起点错位或落在数据/图块表 | 用分支目标 + 向量重算起点，线性扫描交叉验证 |

## 核心知识点
### iNES 头 16 字节逐字段
| 偏移 | 长度 | 字段 | 取值与含义 |
| --- | --- | --- | --- |
| `0x00` | 4 | magic | `4E 45 53 1A`，即 `"NES"` + `0x1A` |
| `0x04` | 1 | PRG ROM 页数 | 单位 **16 KiB**，值 2 → 32768 B |
| `0x05` | 1 | CHR ROM 页数 | 单位 **8 KiB**，值 1 → 8192 B；0 表示用 CHR RAM |
| `0x06` | 1 | flags6 | bit0 镜像(0=水平,1=垂直)、bit1 电池 SRAM、bit2 trainer、bit3 四屏、bit4-7 mapper 低 4 位 |
| `0x07` | 1 | flags7 | bit0-1 主机类型(0=NES,2=PlayChoice,3=VS)、bit2-3 `0b10` 表示 NES 2.0、bit4-7 mapper 高 4 位 |
| `0x08` | 1 | PRG RAM 页数 | 单位 8 KiB（NES 2.0 中改为 mapper 高位 + submapper） |
| `0x09` | 1 | flags9 | bit0 TV 制式：0=NTSC，1=PAL |
| `0x0A` | 1 | flags10 | 非官方：PRG RAM 冲突、总线冲突标志 |
| `0x0B` | 5 | 填充 | 全 0 |

- mapper 号：`mapper = (flags7 & 0xF0) | (flags6 >> 4)`。例：`flags6=0x40, flags7=0x00` → `0x00 | 0x04` = **4**（MMC3）；`flags6=0x00, flags7=0x41` → `0x40 | 0` = **64**。
- trainer 存在时（`flags6 & 0x04`）在 `0x10` 处多 512 字节数据，**PRG 起点变 `0x210`**。
- PRG 装载：32 KiB 时整体映射 `$8000-$FFFF`；16 KiB 时同一镜像在 `$8000` 与 `$C000` 各出现一次。
- 向量固定位于 CPU `$FFFA-$FFFF`：`$FFFA` NMI、`$FFFC` RESET、`$FFFE` IRQ/BRK，小端。32 KiB PRG 时即文件偏移 `0x800A/0x800C/0x800E`；带 bank 的 ROM 位于**最后一个 8 KiB bank** 末尾 6 字节。

### 6502 指令编码与寻址模式
操作码 8 位按 `OOO_MMM_CC` 解读：`OOO` 选操作（LDA/STA/ADC…），`MMM` 与 `CC` 共同选寻址——`CC=01` 是访存主列，`CC=10` 是累加器/传送/增减，`CC=00` 是栈与标志位操作。

| 寻址模式 | 语法 | 长度 | 示例编码 | 有效地址/结果 |
| --- | --- | --- | --- | --- |
| 隐含 implied | `NOP` | 1 | `EA` | 无操作数 |
| 累加器 acc | `ASL A` | 1 | `0A` | 操作 A |
| 立即 imm | `LDA #$42` | 2 | `A9 42` | A ← 0x42 |
| 零页 zp | `LDA $10` | 2 | `A5 10` | `mem[$0010]` |
| 零页,X zpx | `LDA $10,X` | 2 | `B5 10` | `mem[($10+X)&0xFF]` |
| 绝对 abs | `LDA $0300` | 3 | `AD 00 03` | `mem[$0300]` |
| 绝对,X abx | `LDA $0300,X` | 3 | `BD 00 03` | `mem[$0300+X]` |
| 绝对,Y aby | `LDA $0300,Y` | 3 | `B9 00 03` | `mem[$0300+Y]` |
| (zp,X) izx | `LDA ($20,X)` | 2 | `A1 20` | 指针取自 `$20+X`/`$21+X` |
| (zp),Y izy | `LDA ($20),Y` | 2 | `B1 20` | `mem[ptr($20)+Y]` |
| 相对 rel | `BNE $8007` | 2 | `D0 F4` | `PC+2+(-12)` |
| 间接 ind | `JMP ($FFFC)` | 3 | `6C FC FF` | 仅 JMP；`($xxFF)` 回绕到 `$xx00` 取高字节 |

两条可直接写进解码器的规律（本机反汇编器已验证）：

- **LDA 家族按 `MMM|CC` 排布**：`A1` izx、`A5` zp、`A9` imm、`AD` abs、`B1` izy、`B5` zpx、`B9` aby、`BD` abx；`OOO` 换成 STA 得 `81/85/—/8D/91/95/99/9D`（STA 无立即数）。
- **分支指令公式**：`op = 0x10 | (n << 6) | (v << 5)`，`n∈{0:N,1:V,2:C,3:Z}`，`v=1` 表示该标志为 1 时跳。`BNE = 0x10|(3<<6)|0 = 0xD0`，`BEQ = 0xF0`，`BMI = 0x30`，`BCC = 0x90`。位移以 `PC+2` 为基准，范围 `-128..127`。

### CHR 2bpp 图块解码
- 8 KiB CHR = **512 个图块 × 16 字节**，第 n 块在 `n*16`。
- 每块 16 字节 = 低平面 8 字节（行 0-7）+ 高平面 8 字节（行 0-7）；像素值 `v = (plane1_bit<<1) | plane0_bit`，**bit7 是最左像素**。
- PPU 命名表 `$2000-$23FF`：32×30=960 字节 tile 索引 + 64 字节属性表；每个属性字节管 32×32 像素（4×4 tile），4 个象限各 2 bit 选调色板。
- 图案表基址由 `$2000`（PPUCTRL）bit4 选 `$0000` 或 `$1000`；精灵用 OAM 里的 8×8 或 8×16 单元。

```python
#!/usr/bin/env python3
# chr_tile.py —— CHR 2bpp <-> 8x8 像素（纯标准库）
ART = ["00011000", "00111100", "01222210", "12333321",
       "12333321", "01222210", "00111100", "00011000"]
def encode(art):                       # 8 行像素 -> 16 字节
    lo = bytes(sum((int(r[x]) & 1) << (7 - x) for x in range(8)) for r in art)
    hi = bytes(sum((int(r[x]) >> 1) << (7 - x) for x in range(8)) for r in art)
    return lo + hi
def decode(t):                         # 16 字节 -> 8x8 像素值 0..3
    return [[((t[y] >> (7 - x)) & 1) | (((t[8 + y] >> (7 - x)) & 1) << 1)
             for x in range(8)] for y in range(8)]
tile = encode(ART)
print("tile:", tile.hex(" "), "len=%d" % len(tile))
print("plane0[0]=%s plane1[0]=%s" % (format(tile[0], "08b"), format(tile[8], "08b")))
for y, row in enumerate(decode(tile)):
    print("  %d |%s|" % (y, "".join(" .o#"[v] * 2 for v in row)))
# 期望输出:
# tile: 18 3c 42 bd bd 42 3c 18 00 00 3c 7e 7e 3c 00 00 len=16
# plane0[0]=00011000 plane1[0]=00000000
#   0 |      ....      |
#   1 |    ........    |
#   2 |  ..oooooooo..  |
#   3 |..oo########oo..|
#   4 |..oo########oo..|
#   5 |  ..oooooooo..  |
#   6 |    ........    |
#   7 |      ....      |
```

### mapper 0 / 2 / 4 的 bank 模型
| mapper | 名称 | PRG 窗口 | CHR | 关键寄存器 |
| --- | --- | --- | --- | --- |
| 0 | NROM | 16 KiB 镜像到 `$8000`/`$C000`，或 32 KiB 连续 | 8 KiB ROM 或 RAM，不可切 | 无 |
| 2 | UxROM | `$8000-$BFFF` 16 KiB 可切；`$C000-$FFFF` 固定末页 | 8 KiB，不可切 | 写 `$8000-$FFFF` 低 4 位选 bank |
| 4 | MMC3 | 4×8 KiB 窗口；`$E000` 固定末 bank、`$C000` 固定倒数第二 | 2 KiB×2 + 1 KiB×4 可切 | `$8000` 选寄存器，`$8001` 写值 |

MMC3 寄存器（`$8000` 写入的 bit0-2 = R0..R7，bit6 = PRG 模式，bit7 = CHR A12 反转）：

| 地址 | 作用 |
| --- | --- |
| `$8000` | bank select：bit0-2 选目标寄存器；bit6=1 时 R6 挪到 `$C000`、R7 挪到 `$8000` |
| `$8001` | bank data：R0/R1 是 2 KiB CHR（`$0000`/`$0400` 或 `$1000`/`$1400`），R2-R5 是 1 KiB CHR，R6/R7 是 8 KiB PRG |
| `$A000` | 镜像：bit0=0 垂直、1 水平 |
| `$A001` | PRG RAM 保护：bit7 允许写、bit6 写保护 |
| `$C000` `$C001` `$E000` `$E001` | IRQ latch / reload / 关 / 开，配合 A12 上升沿做扫描线分屏 |

解题含义：**只有 `$C000-$FFFF`（mapper 2）或 `$E000-$FFFF`（mapper 4）在所有 bank 下不变**，所以校验代码与字符串表常驻那里；`$8000` 处的代码随写入变化，静态反汇编前必须先确认当前 bank。

## 攻击链与解题流程
### Step 1 —— 确认容器、PRG 映射与基址
```bash
xxd -l 48 rom.nes
python3 -c 'h=open("rom.nes","rb").read(16);print("mapper",(h[7]&0xF0)|(h[6]>>4),"prg",h[4]*16384,"chr",h[5]*8192,"trainer",bool(h[6]&4))'
```

**前提**：前 4 字节为 `NES\x1a`；文件长度与头声明一致。
**失败分支**：长度不符 → 可能是 NES 2.0（`flags7 & 0x0C == 0x08`，页数由 `0x09` 高位扩展）或 headerless，用「文件长度 - 16」反推页数；`flags6 & 0x04` 为真时 `body = 0x210`。

### Step 2 —— 取 RESET 向量，确定第一条指令
```bash
python3 - <<'PY'
d = open("rom.nes", "rb").read()
body = 16 + (512 if d[6] & 4 else 0)
prg = d[body:body + d[4] * 16384]
v = lambda o: prg[o] | prg[o + 1] << 8
print("NMI=%04X RESET=%04X IRQ=%04X" % (v(len(prg) - 6), v(len(prg) - 4), v(len(prg) - 2)))
PY
```

**前提**：PRG ≥ 16 KiB；向量在**最后一个 bank** 末尾。
**失败分支**：RESET 指向 `$8000-$FFFF` 之外说明读错 bank，或因 mapper 2/4 最后一个 16 KiB 之前的镜像区被当作固定区；全 `00`/`FF` 说明 ROM 被截断或头部声明有误。

### Step 3 —— 反汇编并定位校验点
```bash
python3 nes_parse.py > dis.txt          # 把 CODE 换成 PRG 区段即可复用
grep -nE '\b(CMP|CPX|CPY|BEQ|BNE|JSR)\b' dis.txt | head -30
```

**前提**：已拿到正确起始地址与 bank 内偏移。
**失败分支**：大量 `.db`/未知 opcode → 起点错位 1-2 字节，从下一个已知分支目标重启；`JSR` 目标落在非代码区，可能是间接跳转表（`JMP ($xx)`）或字体/图块数据。

### Step 4 —— 追算法或直接抓输出
```bash
# 抓屏路线：Mesen 打开 ROM -> Debugger -> 断在 $2007 写 -> 看 nametable / OAM
# 算法路线：把 CMP #$xx 的期望值与输入字符表对应起来
grep -n 'LDA #\$' dis.txt | head -40
```

**前提**：模拟器支持该 mapper 且 ROM 未做模拟器检测。
**失败分支**：ROM 拒绝运行 → 先修校验和或换 Mesen（默认不校验）；画面随按键/时序变化 → 用 Mesen 的 Lua 脚本注入输入序列。

### Step 5 —— 打补丁并验证
```bash
python3 - <<'PY'
d = bytearray(open("rom.nes", "rb").read())
body = 16 + (512 if d[6] & 4 else 0)
off = body + 0x0A                        # 例：JSR $8000 -> NOP NOP NOP
assert d[off:off + 3] == bytes([0x20, 0x00, 0x80]), d[off:off + 3].hex()
d[off:off + 3] = bytes([0xEA, 0xEA, 0xEA])
open("patched.nes", "wb").write(d)
print("patched at file offset 0x%04X" % off)
PY
```

**前提**：补丁长度不超过原指令长度（6502 无变长替换，只能等长覆盖或改写分支）。
**失败分支**：改完黑屏 → 破坏了向量或 CHR 数据；只改代码段，保留 `$FFFA-$FFFF` 与 CHR 区；若 ROM 自校验，需同步重算校验和。

## 常见变体与绕过
- **headerless ROM**：16 字节头被剥掉，文件长度 = PRG+CHR；页数由 `(len-16)/16384` 粗估后补头。
- **NES 2.0**：`flags7 & 0x0C == 0x08` 时 mapper 可达 4095，`0x08` 的 bit0-3 是 mapper 高 4 位、bit4-7 是 submapper，PRG/CHR 大小用 `0x09` 高 4 位做指数扩展（`size = 2^E * 128`）。按 1.0 解析会得到错误页数。
- **UNIF**：`"UNIF"` 开头，chunk 结构（`MAPR`/`PRG0`/`CHR0`），按 8 字节 chunk 名 + 4 字节小端长度遍历。
- **CHR RAM（`header[5]=0`）**：图块运行时生成；搜 PRG 内连续 16 字节且高平面多为 0 的区域，或在 Mesen 断点记录 `$2007` 写入流。
- **PRG 加密/自修改**：正常 6502 代码熵约 5.5-6.2 bit/byte，整段接近 8 说明被 XOR/压缩。用「RESET 向量必须落在 `$8000-$FFFF`」反推 XOR key。
- **反汇编错位**：数据表穿插在代码里，用递归下降 + 手工确认分支目标重建边界。
- **非官方操作码**（`0x1A/0x3A/0x80/0xEB`）：把 256 项全填表，未定义项当 1 字节 `.db` 而不是中止。
- **等长绕过校验**：`BNE`(D0) ↔ `BEQ`(F0) 只改 1 字节；`JSR`→`RTS` 写成 `60 EA EA`；`CMP #imm`(C9) → `LDA #imm`(A9) 让比较永远成功。

## 工具与脚本模板
### 依赖与版本
| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| Python | 3.12.6（**本机实测**） | `apt install python3` 或 Windows `winget install Python.Python.3.12` |
| xxd | vim-common 9.0 | `apt install xxd` |
| binutils（objdump/strings） | 2.44（**本机实测**） | `apt install binutils` |
| cc65（ca65/ld65） | 2.19 | `apt install cc65` |
| asm6f | git 2019-10 | `git clone https://github.com/freem/asm6f && cd asm6f && make` |
| py65（6502 模拟器库） | 0.8.0 | `pip install py65==0.8.0` |
| Mesen（调试器/Lua） | 2.0.1 | 取 `https://github.com/SourMesen/Mesen2/releases` 的 `linux-x64.zip` 解压即用 |
| FCEUX | 2.6.6 | `apt install fceux` |

上表中 Python 3.12.6 与 binutils 2.44 在本机 Windows（MinGW gcc 14.2.0）实跑过；`xxd`、`cc65`、`asm6f`、`py65`、`Mesen`、`FCEUX` 本机未安装，命令按 Debian/Ubuntu 写，需 Linux 或 WSL。下文示例**只依赖 Python 标准库**。

### 最小可复现示例
```python
#!/usr/bin/env python3
# nes_parse.py —— iNES 16 字节头解析 + 6502 反汇编（纯标准库，无需 ROM）
CODE = bytes([0xA9, 0x42,        # LDA #$42     立即数 imm
              0x8D, 0x00, 0x02,  # STA $0200    绝对 abs
              0xA2, 0x00,        # LDX #$00
              0xBD, 0x00, 0x03,  # LDA $0300,X  绝对变址 abx
              0x20, 0x00, 0x80,  # JSR $8000
              0x4C, 0x00, 0x80,  # JMP $8000
              0xE8,              # INX
              0xD0, 0xF4,        # BNE -12  -> $8007
              0x60])             # RTS

hdr = bytearray(16)
hdr[0:4] = b"NES\x1A"        # magic
hdr[4], hdr[5] = 2, 1        # PRG=2*16KiB, CHR=1*8KiB
hdr[6], hdr[7] = 0x00, 0x00  # flags6/flags7 -> mapper 0, 水平镜像
prg = bytearray(CODE + bytes(0x8000 - len(CODE)))
prg[0x7FFA:0x7FFC] = b"\x00\x80"   # RESET 向量 -> $8000（小端）
rom = bytes(hdr) + bytes(prg) + bytes(0x2000)

def parse_ines(b):
    assert b[:4] == b"NES\x1A", "headerless or not iNES"
    f6, f7 = b[6], b[7]
    return dict(prg=b[4] * 0x4000, chr=b[5] * 0x2000, mapper=(f7 & 0xF0) | (f6 >> 4),
                mirror="vertical" if f6 & 1 else "horizontal",
                body=16 + (512 if f6 & 4 else 0), nes2=(f7 & 0x0C) == 0x08)

info = parse_ines(rom)
print("magic=%r mapper=%d mirror=%s PRG=%d CHR=%d body=%d size=%d" % (
    rom[:4], info["mapper"], info["mirror"], info["prg"], info["chr"],
    info["body"], len(rom)))
print("reset vec @ file 0x%04X -> $%04X" % (
    info["body"] + 0x7FFA, prg[0x7FFA] | prg[0x7FFB] << 8))

LEN = {"imp": 0, "acc": 0, "imm": 1, "zp": 1, "abs": 2, "abx": 2, "rel": 1}
FMT = {"imm": "#$%02X", "zp": "$%02X", "abs": "$%04X", "abx": "$%04X,X"}
TAB = {0xA9: ("LDA", "imm"), 0xA5: ("LDA", "zp"), 0xAD: ("LDA", "abs"),
       0xBD: ("LDA", "abx"), 0xA2: ("LDX", "imm"), 0x8D: ("STA", "abs"),
       0x85: ("STA", "zp"), 0x20: ("JSR", "abs"), 0x4C: ("JMP", "abs"),
       0x60: ("RTS", "imp"), 0xE8: ("INX", "imp"), 0xEA: ("NOP", "imp"),
       0xD0: ("BNE", "rel"), 0xF0: ("BEQ", "rel")}

def disasm(code, base=0x8000):
    pc, out = 0, []
    while pc < len(code):
        mn, mode = TAB.get(code[pc], (".db", "imp"))
        n, a = LEN[mode], code[pc + 1: pc + 3]
        if mode == "rel":                    # 相对位移以 PC+2 为基准
            s = "$%04X" % ((base + pc + 2 + (a[0] - 256 if a[0] > 127 else a[0])) & 0xFFFF)
        elif n == 2: s = FMT[mode] % (a[0] | a[1] << 8)
        elif n == 1: s = FMT[mode] % a[0]
        else: s = ""
        raw = " ".join("%02X" % x for x in code[pc:pc + 1 + n])
        out.append(("%04X: %-9s %-4s %s" % (base + pc, raw, mn, s)).rstrip())
        pc += 1 + n
    return out

print("\n".join(disasm(CODE)))
# 期望输出:
# magic=b'NES\x1a' mapper=0 mirror=horizontal PRG=32768 CHR=8192 body=16 size=40976
# reset vec @ file 0x800A -> $8000
# 8000: A9 42     LDA  #$42
# 8002: 8D 00 02  STA  $0200
# 8005: A2 00     LDX  #$00
# 8007: BD 00 03  LDA  $0300,X
# 800A: 20 00 80  JSR  $8000
# 800D: 4C 00 80  JMP  $8000
# 8010: E8        INX
# 8011: D0 F4     BNE  $8007
# 8013: 60        RTS
```

## 易错点与验证
| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 反汇编第一条就错位、整段变 `.db` | 忘了 trainer 的 512 字节，或把 CHR 当 PRG | `body = 16 + (512 if h[6] & 4 else 0)`，打印应为 16 或 528 |
| CHR 解出来是竖条纹/交错 | 平面顺序搞反，或 bit 方向反了（bit7 最左） | `tile.hex(" ")` 应为 `18 3c 42 bd`，`0x18`=00011000 呈菱形顶部 |
| 分支目标总差 2 字节 | 相对位移基准是 `PC+2` 而非 `PC` | `D0 F4` 在 `$8011` 必须跳到 `$8007`（`0x8013-12`） |
| 改了 1 字节后模拟器黑屏 | 覆写了向量区或触发自校验 | 只在 `body..body+PRG-6` 范围补丁，逐字节与原 ROM 比对 |
| 把 `flags7` 的 bit2-3 当镜像位 | 那是 NES 2.0 标识，镜像在 `flags6` bit0 | 打印 `(f7 & 0x0C) == 0x08`，为真是 NES 2.0 |

## 进阶方向
- **写全 256 项 opcode 表**：未定义项也填 `(助记符, 长度)`，配合递归下降得到可靠控制流，对照 obelisk 6502 指令参考逐项校验。
- **py65 全模拟 + hook**：继承 `mpu6502`，在 `$2007`（PPUDATA）与 `$2004`（OAMDATA）写入处打日志，直接从 ROM 抽出画好的 flag。
- **ca65/ld65 round-trip**：把反汇编结果重编成 `.nes` 与原文件比较，可发现被跳过的代码段；真实 ROM 反汇编时把 `CODE` 换成 `open("rom.nes","rb").read()[body:body+0x8000]` 并把起始地址改为 bank 映射后的 CPU 地址。

## 参考来源
- [NESdev Wiki: iNES 文件头](https://www.nesdev.org/wiki/INES) —— 访问于 2026-12-04
- [NESdev Wiki: NES 2.0 头扩展](https://www.nesdev.org/wiki/NES_2.0) —— 访问于 2026-12-04
- [NESdev Wiki: CPU 与中断向量](https://www.nesdev.org/wiki/CPU) —— 访问于 2026-12-04
- [NESdev Wiki: CPU 寻址模式](https://www.nesdev.org/wiki/CPU_addressing_modes) —— 访问于 2026-12-04
- [NESdev Wiki: PPU 图案表与图块格式](https://www.nesdev.org/wiki/PPU_pattern_tables) —— 访问于 2026-12-04
- [NESdev Wiki: MMC3 寄存器](https://www.nesdev.org/wiki/MMC3) —— 访问于 2026-12-04
- [obelisk: 6502 指令集参考](https://www.nesdev.org/obelisk-6502-guide/reference.html) —— 访问于 2026-12-04
- [cc65: ca65 汇编器文档](https://cc65.github.io/doc/ca65.html) —— 访问于 2026-12-04
- [asm6f: 6502 汇编器源码](https://github.com/freem/asm6f) —— 访问于 2026-12-04
