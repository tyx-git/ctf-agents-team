---
title: "CTF Reverse - 68000 与复古平台：Amiga/Atari 二进制逆向"
categories: ["reverse"]
topics: ["68k 指令集", "Amiga hunk 格式", "寄存器模型", "模拟器调试"]
signals: ["文件头 00 00 03 F3（Amiga HUNK_HEADER）", "大端字节序，反汇编出现 move.l a7,-(sp)、lea $dff000,a6、dbra d0", "数据或立即数中出现 $DFF180 等自定义芯片地址", "无 ELF/PE 头但长度规整、按 4 字节对齐", "Atari ST 的 .PRG 头 60 1A 与 GEMDOS trap #1（4E 41）"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 68000 与复古平台：Amiga/Atari 二进制逆向

> **适用版本**：Motorola 68000/68010 与 AmigaOS 1.x–3.x 的 hunk 可执行文件、Atari TOS 1.x–4.x 的 GEMDOS `.PRG`；binutils ≥2.30、Ghidra ≥10.0、rizin ≥0.5、vamos 0.9 系列、FS-UAE 3.x、Hatari 2.x
> **最后更新**：2026-12-10
> **覆盖**：从 hunk/PRG 容器识别、68k 寄存器与指令语义，到静态反汇编、模拟器动态调试、flag 算法还原的完整链路
> **参考**：Motorola M68000PRM、Amiga NDK 3.9、Amiga Hunk 格式说明、Atari ST Profibuch；已实测：objdump/rizin 对 hunk 与 PRG 字节流的反汇编；仅推测：具体库向量号须按 NDK 的 FD 文件核对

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

**信号一：魔数 `00 00 03 F3` 开头**
文件前 4 字节是 `00 00 03 F3`，即大端 longword `0x000003F3`，这是 Amiga hunk 的 `HUNK_HEADER`。紧随其后通常是驻留库名列表（多数情况下直接是 0 longword）、hunk 表长度、首末 hunk 号和各 hunk 的 longword 长度。看到它就不要按 ELF/PE 解析，直接进入 hunk 解析路径。

**信号二：68k 反汇编指纹**
把字节流按 16 位大端字切分后反汇编，会出现 `move.l a7,-(sp)`、`lea $dff000,a6`、`dbra d0` 这类 68k 专属写法。高频机器码包括 `4E75`（rts）、`4EB9`（jsr 绝对长）、`51C8`（dbra d0）、`4E56`（link a6）。若指令长度多为 2–10 字节且地址基本为偶数，基本可确认代码按字对齐。

**信号三：`$DFF0xx` 与 `$FFxxxx` 硬件窗口**
`lea $dff000,a6` 后出现 `move.w #imm,$180(a6)`，说明在写 Amiga 自定义芯片寄存器，其中 `$DFF180` 就是 `COLOR00` 调色板首项。Atari ST 的硬件窗口在 `$FFxxxx`（调色板 `$FF8240`、屏幕基址 `$FF8200`），两组地址不同，看到哪一组即可判断平台。

**信号四：无标准头但长度规整**
文件既没有 ELF 的 `7F 45 4C 46`，也没有 PE 的 `4D 5A`，却按 4 字节或 512 字节对齐，末尾常见 `HUNK_END`（`00 00 03 F2`）或 `.PRG` 的 `60 1A` 头，说明是复古平台的可执行容器。先用 `file`、`xxd`、`binwalk` 确认容器，再决定走 hunk 解析器还是 PRG 加载器。

    file sample.bin
    xxd -l 64 sample.bin
    binwalk sample.bin
    strings -n 6 sample.bin | head -20

| 观察 | 结论 |
| --- | --- |
| 前 4 字节 `00 00 03 F3` | Amiga hunk，按表解析段 |
| 前 2 字节 `60 1A` 且长度自洽 | Atari ST `.PRG`，代码从 `$1C` 开始 |
| `7F 45 4C 46` 且 `e_machine=4` | m68k Linux ELF，可直接用 qemu |
| 高频 `4E 41` | GEMDOS `trap #1`，Atari 平台 |

## 核心知识点

### 1. 寄存器模型与寻址方式

68k 有 8 个 32 位数据寄存器 d0–d7 与 8 个地址寄存器 a0–a7；a7 是栈指针，用户态用 USP、进入内核态后切换到 SSP（由 SR 的 S 位决定）。`move.b`/`move.w` 只改写目标寄存器的低 8/16 位，高位保持原值，这是逐字节算法里最常见的误读点。

68000 是**大端**：`move.l #$12345678,d0` 的编码是 `20 3C 12 34 56 78`，hunk 长度、重定位偏移、常量表都按大端读取。地址总线 24 位（16MB），寄存器仍是 32 位；对奇数地址做字/长访问会触发 address error。

| 写法 | 语义 | 典型场景 |
| --- | --- | --- |
| `-(a7)` / `-(sp)` | 先减 4 再写入 | 保存寄存器、传参 |
| `(a0)+` | 先读取再后增 | 遍历字符串/缓冲区 |
| `d16(a6)` | a6 + 有符号 16 位偏移 | 结构体字段、库基址 |
| `(d0,pc)` | PC 相对 + d0 索引 | 跳转表、位置无关代码 |
| `$DFF180.l` | 绝对长地址 | 硬件寄存器、全局变量 |

判据：`lea` 出现的地址多为段基址或硬件窗口；`jsr -$xx(a6)` 的 a6 是库基址；栈上 `4(sp)`/`8(sp)` 是调用者压入的参数。

### 2. 指令语义与栈帧

- 后缀 `.b/.w/.l` 决定操作数宽度；`move src,dst` 方向固定，`moveq #imm,dn` 只接受 8 位立即数并**符号扩展**到 32 位（`#$80` 得到 `$FFFFFF80`）。
- `lea` 只计算有效地址、不读内存，所以 `lea $dff000,a6` 是取硬件基址的惯用法；`add/sub/and/or/eor/cmp/tst/clr` 中只有 `cmp/tst` 不写回结果。
- 条件分支看 CCR 的 N/Z/V/C/X：`beq/bne/bcs(blo)/bcc(bhs)/bmi/bpl/bgt/ble`；`dbra dn,label` 先减 1 再判，初值 N 实际循环 N+1 次。
- `jsr/bsr/rts` 负责调用返回；`link a6,#-N` 压 a6、令 a6=sp、sp-=N，局部变量用 `-4(a6)` 访问，`unlk a6` 复原。

```asm
        link   a6,#-8
        move.l d0,-4(a6)
        moveq  #0,d1
loop:   add.l  (a0)+,d1
        dbra   d0,loop
        unlk   a6
        rts
```

判据：看到 `link/unlk` 就是标准帧；`movem.l ...,-(sp)` 是批量保存；`jsr -$xx(a6)` 说明 a6 是库基址而非普通指针。

### 3. Amiga hunk 容器

- 首 longword `$000003F3` 是 `HUNK_HEADER`；随后是若干 BSTR 驻留库名，以 0 longword 结束，再是表长、首/末 hunk 号与每个 hunk 的 longword 长度。
- 布局：`$3F3` → [BSTR 驻留库名] → 0 → 表长/首/末 → 各 hunk 长度 → `$3E9`+长度+代码 → `$3EC`… → `$3F2`。
- hunk 体：`HUNK_CODE` `$3E9`、`HUNK_DATA` `$3EA`、`HUNK_BSS` `$3EB`，头后跟 longword 长度（单位 4 字节），再是数据。
- 重定位 `HUNK_RELOC32` `$3EC`：重复"偏移个数 + 目标 hunk 号 + 偏移表"，以个数 0 结束；加载器把目标 hunk 基址加到这些 longword 上。`HUNK_END` `$3F2` 收尾，另有 `$3F0` 符号、`$3F1` 调试、`$3ED/$3EE` 的 16/8 位重定位。
- `$DFF000` 起是自定义芯片寄存器：`$DFF180`=`COLOR00`、`$DFF096`=`DMACON`、`$DFF080`=`COP1LC`。
- 库调用：`jsr -$xx(a6)`，a6 为库基址；dos 的 Open 常为 `-30`、Write 为 `-48`，exec 的 OpenLibrary 为 `-552`（以 NDK 的 FD 文件为准）。
- 判据：文件偏移 4 起若是 0 longword 且表长、hunk 长度都合理，即可按 hunk 解析；不要把文件偏移直接当运行时地址。

### 4. Atari ST 与 GEMDOS 差异

- `.PRG` 头固定 28 字节（`$1C`）：前两字节 `60 1A` 是跳过头的 `BRA.S`，随后 text/data/bss/symbol 四个长度、flags、absflag；代码从 `$1C` 开始，长度之和应等于文件大小。
- flags 的 bit0 表示"无需重定位"；否则加载器按文件尾部重定位表修正绝对长字。
- GEMDOS 走 `trap #1`（机器码 `4E 41`）：功能号在 d0.w，参数压栈；`Pterm=$4C`、`Cconws=$09`、`Fopen=$3D`，BIOS/XBIOS 则用 `trap #13/#14`。
- 硬件寄存器在 `$FFxxxx`：屏幕基址 `$FF8200`、16 色调色板 `$FF8240`（每项 `$0RGB`），与 Amiga 的 `$DFFxxx` 不通用。
- 内存布局：TOS 常驻高地址 ROM，`.PRG` 载入 TPA 低端，程序基页（basepage）里有环境指针与命令行，入口处常从栈上取命令行参数。
- 判据：`60 1A` 开头且头内长度自洽 = PRG；`4E 41` 密集出现 = GEMDOS 调用密集，优先找字符串输出与输入读取。

### 5. 反汇编与模拟器选择

- objdump 必须显式给 CPU：`m68k-linux-gnu-objdump -D -b binary -m m68k:68000`；只写 `-m m68k` 会按 68020 解码，遇到 68000 上非法的扩展指令会错位。
- rizin：`rizin -a m68k -b 32 -q -c 'pd 60 @ 0' code.bin`；Ghidra 导入 raw 后语言选 `68000:BE:32:default`，按 hunk 段基址建 memory block。
- 动态：`vamos` 跑 AmigaOS CLI 程序最省事（无需 Kickstart，但只覆盖 dos/exec 子集）；`fs-uae`/`WinUAE` 需要合法 Kickstart ROM；Atari 用 `hatari`。
- Linux/m68k ELF 用 `qemu-m68k -g 1234 ./prog` 配 `gdb-multiarch`，`set architecture m68k:68000` 后 `target remote :1234`。
- 资源辅助：`binwalk` 找内嵌 IFF/压缩块，`strings -n 6` 找提示语，`xxd` 核对大端常量。
- 判据：静态反汇编对不上时先怀疑基址/对齐，而不是指令集；动态跑不起来先看缺的是 ROM、库还是 syscall。

### 6. 常见题型与切入点

- **图形/音效资源隐写**：IFF `FORM....ILBM`（`BMHD` 宽高、`CMAP` 调色板、`BODY` 位平面）或 `8SVX` 音频，flag 常藏在调色板低位、位平面 LSB 或采样低位。
- **寄存器级算法**：flag 逐字节在 d0/d1 生成，`cmp.b #imm,d0` + `bne` 失败分支；把比较立即数按顺序抄出即可逆推。
- **hunk 重定位误解**：文件中的绝对地址是未重定位值，运行时被加载器加基址；静态看到的 `jsr $00001234` 不能直接当运行时目标。
- **ROM 字符串长度前缀**：ASCII 明文可见，但前缀是 16 位大端长度（不是 `\0` 结尾，也不是 AmigaDOS BSTR 的单字节长度），按 word 读长度再切片。
- **ROM 校验和/自校验**：Kickstart 类 ROM 要求全部 32 位字之和为 `$FFFFFFFF`，改一个字节就校验失败，题目可能要求先修复再分析。
- **陷阱与反调试**：`illegal`（`4AFC`）与 `trap` 常被用来制造异常路径，静态看到 `rte` 要回到异常向量表找处理函数。

判据：资源特征（`ILBM`/`8SVX`/`CMAP`）优先查隐写；逐字节 `cmp.b #imm` 链优先按约束逆推；ASCII 可见却无 `\0` 结尾时先查长度前缀。

## 攻击链与解题流程

### Step 1：识别容器并建立偏移映射

**目的**：确认是 hunk、PRG 还是裸 ROM，并记下文件偏移、段内偏移与运行时地址的对应关系。
**命令**：

    file sample.bin
    xxd -l 64 sample.bin
    binwalk sample.bin
    python3 hunk_header.py sample.bin

**失败分支**：魔数既不匹配 `00 00 03 F3` 也不匹配 `60 1A`，先按裸 ROM 处理，用熵值和 `strings` 判断是否压缩/加密。

### Step 2：切出代码段并标注段基址

**目的**：把 `HUNK_CODE`/PRG text 段单独落到 `code.bin`，后续反汇编不再被头结构干扰。
**命令**：

    hunktool info sample.bin                 # 看每段类型、长度与偏移
    dd if=sample.bin of=code.bin bs=1 skip=$OFF count=$LEN
    dd if=sample.prg of=code.bin bs=1 skip=28   # PRG：跳过 0x1C 头

**失败分支**：`HUNK_RELOC32` 的 hunk 号越界，说明文件被截断或加密；先 `binwalk -e` 找完整副本。

### Step 3：反汇编并定位入口

**目的**：从 hunk 0 偏移 0（或 PRG text 起点）跟到主逻辑、库调用与比较循环。
**命令**：

    m68k-linux-gnu-objdump -D -b binary -m m68k:68000 --adjust-vma=0 code.bin > code.asm
    rizin -a m68k -b 32 -q -c 'pd 80 @ 0' code.bin
    grep -nE 'jsr\s+-?0x[0-9a-f]+\(a6\)|trap|dbra' code.asm | head -40
    grep -nE 'cmp\.b|cmp\.w|bne|beq' code.asm | head -40

**失败分支**：objdump 报 `unknown architecture`，装 `binutils-m68k-linux-gnu`；反汇编明显错位，确认是否从奇数地址或数据中间开始，改用 rizin 逐段试探。

### Step 4：动态跑起来并下断点

**目的**：拿到运行时寄存器/内存，确认输入缓冲、密钥与比较点。
**命令**：

    vamos sample
    fs-uae --amiga-model=A500 --kickstart_file=kick.rom
    hatari --tos tos.img sample.prg
    qemu-m68k -g 1234 ./prog
    gdb-multiarch -q -ex 'set architecture m68k:68000' -ex 'target remote :1234'

**失败分支**：vamos 缺库报 `DOS-Error`，换 FS-UAE 整机；没有 ROM 就只做静态，或用 Unicorn 2 的 M68K 后端自建执行环境。

### Step 5：还原算法并解 flag

**目的**：把 68k 语义翻译成 Python，处理大端、符号扩展、16 位计数器与进位。
**命令**：

    # 以 dbra 循环 + cmp.b 立即数为骨架，逐字节逆推
    ct = bytes.fromhex('...')          # 从 cmp.b 立即数抄出
    pt = bytes(b ^ 0x5A for b in ct)   # 按反汇编里的 eor.b 立即数
    print(pt)

**失败分支**：结果乱码，检查是否漏了重定位基址、`moveq` 符号扩展，或 `swap` 只交换 32 位寄存器的高低 16 位。

## 常见变体与绕过

- **HUNK_EXT 符号表**：带外部符号引用，`jsr` 目标显示为 `_LVOOpen` 之类；先解析 EXT 把名字贴回调用点。
- **68020/AGA 扩展**：出现 `extb.l`、`link.l`、`bfextu` 等 68020 指令，objdump 换 `-m m68k:68020`，Ghidra 换 MC68020。
- **Atari ST 无重定位 PRG**：flags bit0=1 时地址已是绝对地址，静态反汇编可直接用文件偏移 + `0x1C`。
- **Kickstart ROM**：无 hunk 头，从 ROM 基址（常见 `$F80000`）开始解码，先验校验和再跟入口跳转。
- **IFF 内嵌资源**：`FORM` 块可能被自定义 chunk 包住，先按 `FORM` + 长度遍历，再解析 `ILBM`/`8SVX`。
- **演示场景压缩壳**：hunk 开头是解压器，真实代码运行时才解出，需动态 dump 内存后二次反汇编。
- **m68k Linux ELF**：`7F 45 4C 46` 且 `e_machine=4`，可直接 qemu-m68k/gdb，别和 hunk 混为一谈。
- **字节序陷阱**：文件被工具按小端 dump 成 hex 时，粘贴常量会高低字节颠倒，重排后再比较。

## 工具与脚本模板

| 工具 | 用途 |
| --- | --- |
| `m68k-linux-gnu-objdump` | 裸字节流反汇编，务必带 `-m m68k:68000` |
| `rizin` / `radare2` | `-a m68k -b 32`，交叉引用、patch、段管理 |
| Ghidra | 语言 `68000:BE:32:default`，反编译与脚本建段 |
| `vamos` | 用户态 AmigaOS 库模拟，直接跑 CLI hunk |
| FS-UAE / WinUAE | 整机 Amiga 模拟，需要合法 Kickstart ROM |
| Hatari | Atari ST/TT/Falcon 模拟，带调试器 |
| `qemu-m68k` + `gdb-multiarch` | Linux/m68k ELF 动态调试 |
| `binwalk` | 识别与提取内嵌 IFF/压缩资源 |
| amitools（`hunktool`/`xdftool`） | hunk 解析、ADF/HDF 镜像操作 |

常用命令：

    # 反汇编（先切出代码段，vma 从 0 开始）
    m68k-linux-gnu-objdump -D -b binary -m m68k:68000 --adjust-vma=0 code.bin
    rizin -a m68k -b 32 -q -c 'aa; pd 60 @ 0' code.bin
    # hunk 结构与调用点
    hunktool info sample.bin
    grep -nE 'jsr|trap|dbra' code.asm | head -40
    # 动态运行
    vamos sample
    fs-uae --amiga-model=A500 --kickstart_file=kick.rom
    hatari --tos tos.img sample.prg
    qemu-m68k -g 1234 ./prog
    # 资源与字符串
    binwalk -e sample.bin
    strings -n 6 sample.bin | head -30

hunk 头最小解析器：

    import struct, sys
    d = open(sys.argv[1], 'rb').read()
    be = lambda o: struct.unpack_from('>I', d, o)[0]
    assert be(0) == 0x3F3, 'not a hunk file'
    off = 4
    while off < len(d) and d[off:off+4] != b'\0\0\0\0':
        n = d[off]; off += 1 + n + (n & 1)
    off += 4
    tbl, first, last = be(off), be(off+4), be(off+8); off += 12
    sizes = [be(off + 4*i) for i in range(tbl)]
    print('hunks=%d first=%d last=%d sizes=%s' % (tbl, first, last, sizes))

注意：该脚本只解头部；段体里的 `HUNK_RELOC32`/`HUNK_EXT`/`HUNK_SYMBOL` 是变长子结构，不能一律按 size 跳过，交给 `hunktool` 或按类型分别处理。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反汇编开头就是乱码/跳到非法地址 | 把 hunk/PRG 头当成了指令 | 先切容器，从段内偏移 0 反汇编 |
| `dbra` 循环少算一次 | DBcc 先减 1 再判，初值 N 跑 N+1 次 | 以减 1 后的值建模循环次数 |
| `moveq #$80` 得到 `$FFFFFF80` | moveq 对 8 位立即数做符号扩展 | 与 `andi.l #$FF` 或按有符号处理 |
| `$DFF180` 被当字符串或代码 | 它是 COLOR00 调色板寄存器 | 数据区标注硬件窗口，不反汇编 |
| 重定位后绝对地址全错 | 文件偏移 ≠ 运行地址，RELOC32 要加段基址 | 建 (hunk, offset) → vaddr 映射 |
| PRG 头 28 字节被当地址 | 代码从 `$1C` 开始 | 反汇编前 `skip=28` 或 `--adjust-vma=-28` |

## 进阶方向

- 用 Unicorn 2 的 M68K 后端写指令级模拟器，配合 hook 记录内存读写与寄存器变化。
- 解析 IFF ILBM/8SVX，做位平面到像素的还原，检查调色板低位与采样低位隐写。
- 写 Ghidra 脚本按 hunk 表建 memory block 并批量应用 RELOC32，恢复库调用符号。
- 对 Kickstart ROM 做 ROMTag 扫描与校验和修复，再把 ROM 里的绝对地址按基址重定位。
- 用 Hatari 调试器或 FS-UAE 的 gdb stub 做整机级动态分析，观察自定义芯片写入时序。
- 研究 demo 壳的解压器，定位 self-modifying code 与运行时解出的第二段代码。

## 参考来源

- Motorola《M68000 Programmer's Reference Manual》（M68000PRM），指令编码、寻址模式与异常模型。
- Amiga《ROM Kernel Reference Manual: Libraries》与 NDK 3.9，dos/exec 库向量、autodoc 与结构体布局。
- Amiga Hunk 格式说明（Dirk Stöcker 的 hunk 文档），可与 amitools 的 hunk 解析实现交叉验证。
- Atari ST Profibuch / Atari ST Internals，GEMDOS 调用、`.PRG` 头与 `$FFxxxx` 硬件寄存器。
- GNU binutils 文档，m68k 目标支持与 `objdump -m` 的 CPU 选择。
- FS-UAE、vamos、Hatari、QEMU、Ghidra 的官方文档与源码仓库。