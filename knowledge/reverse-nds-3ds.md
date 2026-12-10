---
title: "CTF Reverse - NDS 与 3DS：掌机 ROM 与 ARM 双核逆向"
categories: ["reverse"]
topics:
  - "NDS ROM 头、FNT/FAT 与 overlay 表"
  - "3DS NCSD/NCCH/ExHeader 与 CIA 容器"
  - "ARM9/ARM11 双核、ARM/Thumb 与 CP15"
  - "NCCH 加密标志、CTR 计数与密钥来源"
signals:
  - "头部 0x0C 起 4 字节 gamecode，0x15C 处 u16 为 0xCF56（Nintendo logo CRC16）"
  - "0x20 是 ARM9 ROM 偏移、0x24 是入口；0x100 落在 156 字节 logo 里，常被误当入口"
  - ".3ds/.cia 中出现 NCSD、NCCH、exheader 字符串或 ExeFS 文件名"
  - "二进制出现 0x1FF80000（3DS 的 AXI WRAM/配置内存窗口，不是 NDS 地址）或 0x03000000（NDS 共享 WRAM）"
  - "NCCH 头 0x18F 的 0x04 位（NoCrypto）：置位即明文，清零才是被加密"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - NDS 与 3DS：掌机 ROM 与 ARM 双核逆向

> **适用版本**：ndstool 2.1.x、3dstool 1.2.x、ctrtool（Project_CTR）、makerom 0.18.x、Ghidra 11.x、DeSmuME 0.9.13、GodMode9 2.x；NDS 头与 NCCH 头都是固定的 0x200 字节，字段偏移不随固件变，变的是密钥槽与签名算法
> **最后更新**：2026-12-10
> **覆盖**：NDS 的 0x200 头、FNT/FAT、overlay 与 ARM9/ARM7 双核；3DS 的 NCSD/NCCH/ExHeader/ExeFS/RomFS/CIA 与 AES-CTR 加密层；两代掌机的 ARM/Thumb 混合代码、`swi`/`svc`、CP15，以及 ndstool/3dstool/ctrtool/Ghidra/DeSmuME 的实战用法
> **参考**：GBATEK、DSiBrew、3dbrew wiki、devkitPro 与 ndstool、Project_CTR（ctrtool/makerom）、3dstool 与 GodMode9、DeSmuME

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

任天堂掌机 ROM 的识别不看扩展名，看头部三件套与地址常量：NDS 认 gamecode 与 logo CRC
`0xCF56`，3DS 认 `NCSD`/`NCCH` 魔数与 exheader，双核代码则靠 ARM/Thumb 编码和 `swi`/`svc` 区分。
先花五分钟把这些特征钉死，再决定是解包、解密还是直接反编译。

**信号一：NDS 头的三件套**：`xxd -l 0x200 game.nds`，0x0C 起 4 字节是可打印的 gamecode
（如 `ADAE`），0x15C 的 u16 应为 `0xCF56`（官方 logo 的 CRC16），0x15E 是头 CRC16。
`file` 一般只报 `data`，同时命中 gamecode 与 `0xCF56` 即可判定 NDS；注意 0x100 在 156 字节
logo 位图中段，ARM9 的偏移/入口/运行地址在 0x20/0x24/0x28，不要从 0x100 读入口。

**信号二：3DS 容器的魔数**：`.3ds`/`.cci` 的第 0x100 字节是 `NCSD`，0x120 起的分区表指向
若干 NCCH，第 0 分区通常从 0x4000 开始；单个 content 的第 0x100 字节是 `NCCH`，0x200 起是
0x400 字节 exheader。`.cia` 则是 0x2020 头 + 证书链 + ticket + TMD + content，`strings` 里
常见 `CTR-P-` 商品码与 `.code`/`banner`/`icon` 文件名。

**信号三：地址即平台指纹**：0x02000000、0x03000000 是 NDS 主 RAM 与共享 WRAM；0x1FF80000
是 3DS 的 AXI WRAM 起点（物理 0x80000 字节，用户态映射为 0x1000 的配置内存页），
0x00100000 是 3DS `.code` 的常规基址，0x1FF00000 是 DSP 内存。把这些常量当指纹，比后缀可靠。

**信号四：加密与压缩迹象**：NCCH 头 0x188 起 8 字节 flags，第 4 字节（0x18B）是 crypto method，
第 8 字节（0x18F）是位掩码：0x01 固定密钥、0x02 不挂 RomFS、0x04 NoCrypto、0x20 新 keyY 生成器。
0x04 置位表示这一段本身就是明文，清零才需要 titlekey/keyslot；`.code` 前 4 字节是 `BLZ\0` 则是 BLZ 压缩。

Triage 决策按序命中即停：

1. 命中 gamecode + `0xCF56` → NDS，`ndstool -i` 读头，按 0x20/0x24 建 memory block。
2. 命中 `NCSD`/`NCCH` → 3DS，先 `ctrtool --info` 看分区表、加密标志与 exheader 长度。
3. 命中 `BLZ\0`、`NARC`、`SARC` → 先解压/解归档，再谈反编译。
4. 只有高熵、没有任何头 → `binwalk -A` 找真实起点，怀疑切头或二次封装。
5. 全部不中 → 按裸 ARM 镜像处理，用 `bx`/`blx`、`push {lr}` 与字面量池找函数边界。

## 核心知识点

### 1. NDS ROM 结构：0x200 头、FNT/FAT 与 overlay 表

NDS ROM 是扁平布局：0x00C gamecode、0x020 ARM9 ROM 偏移、0x024 入口、0x028 运行地址、
0x02C 大小，ARM7 同构排在 0x030–0x03C；0x040/0x044 是 FNT、0x048/0x04C 是 FAT、
0x050/0x058 是 overlay 表、0x068 是 banner、0x0C0 起 156 字节 logo、0x15C 是它的 CRC16。

boot ROM 按 ROM offset 把代码读入 load address、再从 entry 跳入；ARM9 通常 0x02000000、
ARM7 0x02380000。overlay 每项 32 字节：id、RAM 地址、RAM 大小、BSS、初始化起止、文件 id、
flags（bit0 常为 LZ77 压缩）。

```python
import struct; d = open("game.nds", "rb").read()
print("gamecode", d[0x0C:0x10], "crc %#x" % struct.unpack_from("<H", d, 0x15C)[0])
for n, o in (("arm9", 0x20), ("arm7", 0x30)): print(n, "%#x %#x %#x %#x" % struct.unpack_from("<IIII", d, o))
print("FNT %#x FAT %#x" % (struct.unpack_from("<I", d, 0x40)[0], struct.unpack_from("<I", d, 0x48)[0]))
```

失败分支：0x15C 不是 `0xCF56` 且 gamecode 全零，多半是切头或改过的样本；用 FNT 的父 id
递增、文件名可打印、子表偏移落在 FNT 内反推真实头偏移，不要硬套 0x200。

### 2. 3DS 容器：NCSD、NCCH、ExHeader、CIA 与加密层

NCSD：0x100 是 `NCSD`，0x104 镜像大小（0x200 单位）、0x120 起 8 项分区表（offset+length，
同为 0x200 单位）；第 0 分区从 0x4000 开始，通常就是主程序。NCCH：0x100 是 `NCCH`、
0x104 内容大小、0x108 partition ID、0x118 program ID、0x150 商品码、0x160 exheader 哈希、
0x180 长度、0x188 起 8 字节 flags、0x1A0 ExeFS、0x1B0 RomFS。

0x200 起是 0x400 字节 exheader：0x00 为 program ID，CodeSetInfo 给出 .text/.rodata/.data 的
地址与大小；紧跟的 0x400 字节 access descriptor 是 ARM11 capability 位图。ExeFS 头也是 0x200：
0x00 起 10 个 16 字节文件项（名字 8 + 偏移 4 + 大小 4）、0xC0 起 10 个 SHA-256；`.code` 常加载到
0x00100000，可能被 BLZ 压缩。

CIA 是 `0x2020 头 + 证书链 + ticket + TMD + content`：0x00 头长、0x08 证书链长、0x0C ticket
长、0x10 TMD 长、0x14 content 长，按 0x40 对齐；ticket 的 0x1BF 附近是 titlekey，TMD 给出 content 的 id/index/type/size/hash。

加密默认是 AES-128-CTR，除非 0x18F 的 0x04（NoCrypto）置位。`menu info` 组的 keyY 取
NCCH 签名前 0x10 字节、keyX 固定槽 0x2C；`content` 组的 keyX 槽看 0x18B：0x00→0x2C、
0x01→0x25、0x0A→0x18、0x0B→0x1B。CTR 初值：version 0/2 = partition ID 反序 + M（exheader=1、
ExeFS=2、RomFS=3）+ 7 个零，version 1 = 正序 + 4 个零 + 区域偏移；CIA 的 content 段另用 titlekey 做 CBC。

### 3. ARM9/ARM11 代码：ARM/Thumb 混合与 CP15

NDS 的 ARM9 是 ARM946E-S（ARMv5TE），ARM7 是 ARM7TDMI（ARMv4T）；3DS 是双核 ARM11
MPCore（ARMv6K）加一颗 ARM946E-S 跑 ARM9 侧内核/Process9，全部小端。反编译前先确认目标核：
3DS 的 `.code` 只跑在 ARM11 上，NDS 的校验也可能分在 ARM7 里。

ARM 与 Thumb 混排：函数指针 bit0=1 表示 Thumb，`bx r3`/`blx r3` 按 bit0 切换；Thumb 函数
常以 `push {r4, lr}`（2 字节）开头，ARM 函数常以 `stmdb sp!, {...}` 或 `mov ip, sp` 开头。
Ghidra 里 ARM9 选 `ARM:LE:32:v5`、ARM11 选 `ARM:LE:32:v6`，对 Thumb 函数单独打开 TMode，
否则一条指令会被解成两条垃圾。

CP15 用 `mrc/mcr p15` 访问：c1 控制 MMU/cache，c9 配 TCM，c13 在 ARM11 上是线程指针
（用户态 TLS 页在 0x1FF82000）。NDS 的系统调用是 `swi n`：0x05 VBlankIntrWait、0x06 Halt、
0x09 Div、0x0B Sqrt、0x0C CpuSet、0x0D CpuFastSet、0x0E GetCRC16、0x11/0x12 LZ77、
0x13 Huffman、0x14/0x15 RL、0x16–0x18 diff filter；Thumb 编码是 `DF xx`，ARM 是 `EF0000xx`。
3DS 走 `svc #n`，静态分析里更常遇到的是 libctru 对 svc 的封装。

### 4. 文件系统与资源：FNT、overlay、NARC/SARC、banner

FNT 从 0x040 指向的位置开始：根目录项 8 字节（子表偏移 u32、首文件 id u16、父 id u16），
子表项首字节是"类型/长度"，bit7=1 为目录，后跟名字、u16 子表偏移、u16 首文件 id；
bit7=0 为文件，后跟名字与 u16 文件 id。FAT 每 8 字节一项（start, end），按文件 id 索引，
end 不含；overlay 不在 FAT 里，由 overlay 表单独寻址。

overlay 是按表加载到 RAM 的代码块：主程序只留分发逻辑，真正校验常藏在 overlay 里，调用点
一般是函数指针表。NARC 是 NDS 的归档（`NARC` + BTAF/BTNF/GMIF 三块），SARC 是 3DS 的归档
（`SARC` + SFAT/SFNT + 数据，节点 0x10 字节）；RomFS 里常见嵌套 SARC。

3DS 的 `banner` 是 CBMD（内嵌 CGFX 图与 CWAV 音），`icon` 是 SMDH：0x00 为 `SMDH`、
0x08 起 16 种语言的标题与发行商文本、0x2040 起大图标 0x1200 + 小图标 0x480，总长 0x36C0。
flag 文本、版本号、隐藏提示都可能直接躺在这两块里。

判据：`file` 报 data 但 `strings` 出现 `NARC`/`SARC`/`SMDH`/`CBMD`/`BLZ`，就换对应工具，
不要继续拿十六进制编辑器硬看。

### 5. 工具链：从容器到可反编译镜像

NDS 侧用 `ndstool -i` 读头、`-x` 拆出 ARM9/ARM7/overlay、`-c` 回包，它把 header 与 banner
也一并落盘；3DS 侧用 `ctrtool --info` 判容器与加密，再用 `3dstool -x` 按 cci/cia/ncch/
exefs/romfs 逐层拆，`makerom` 负责回包。

Ghidra 的语言/处理器选项是 `ARM:LE:32:v5`（ARM9）与 `ARM:LE:32:v6`（ARM11），基址取
exheader 的 CodeSetInfo 或 NDS 头的 load address；Thumb 段要单独设 TMode。动态侧用
DeSmuME 的 GDB stub（`--arm9gdb=8888`）连 ARM9，citra 的 Log 窗口过滤 `Core`/`Service`
看 NCCH 解密与 svc 调用，`binwalk -A/-E` 用来找切头与高熵段。

GodMode9 适合手工核对：挂载 `.3ds`/`.cia` 后走 "NCCH image options" 解密、再分别导出
ExeFS/RomFS，能直观看到哪个分区是明文、哪个还带加密标志。

### 6. 常见题型：六类出题思路

- **overlay 藏校验**：主 ARM9 只做分发，比较逻辑在 overlay 0/1；按 overlay 表把每块加载到
  RAM 地址、在 Ghidra 里建对应 memory block，再顺着函数指针表找调用点。
- **公开 key 解加密资源**：给 `boot9.bin`/`prod.keys`/`titlekey` 时用 ctrtool/3dstool 解；
  只给 keyX/keyY 时按 CTR 公式复现，注意 version 0/2 与 1 的初值差异。
- **`swi` 改写成打印**：把 `swi 0x05` 之类替换成 `printf` 桩，或在 unicorn 里 hook SWI 向量；
  Thumb 的 `DF xx` 与 ARM 的 `EF0000xx` 编码不同，patch 时别写错。
- **ROM 尾部填充**：NDS 按 0x800 对齐、DSi 按 0x4000，尾部 0xFF 里可能藏 flag、第二份 FAT
  或压缩包；用 `binwalk` 与熵曲线扫尾部，别只看到"文件结束"就停。
- **双核分工**：ARM7 管音频、触屏、无线，flag 可能一半在 ARM9 一半在 ARM7，或 ARM7 校验
  后通过 IPC 通知 ARM9；只反编译 ARM9 会漏掉整条分支。
- **banner/icon 隐写**：SMDH 的多语言标题、CBMD 里的 CGFX/CWAV、logo 区都是低成本的藏点。

## 攻击链与解题流程

### Step 1：判平台与容器

**目的**：把"平台 + 容器 + 是否加密"三件事定下来，避免在错误工具链上耗时间。

**命令**：`xxd -l 0x200 game.bin`；`strings -n 5 game.bin | grep -E 'NCSD|NCCH|NARC|SARC|SMDH|BLZ'`；`binwalk -E game.bin`。

**失败分支**：两类特征都不中且整文件熵高，先 `binwalk -A` 找真实起点，不要按 0 偏移硬解。

### Step 2：解容器，还原可加载镜像

**目的**：把 NDS/3DS 容器拆成 ARM9/ARM7（或 `.code`）与资源文件，并记下每段的加载地址。

**命令**：

    ndstool -x game.nds -9 arm9.bin -7 arm7.bin -y9 ovl9 -y7 ovl7
    3dstool -x -t ncch --ncch main.ncch --exefs-dir exefs --romfs-dir romfs

**失败分支**：`ctrtool` 报 hash/`no crypto`，先只看头跳过校验；`3dstool` 报分区非法，
用 `grep -abo NCCH` 或 `grep -abo NCSD` 找真实偏移，别信扩展名。

### Step 3：按真实地址建 memory block

**目的**：让反编译器把代码放在它运行时所在的地址，而不是文件偏移。

**命令**：NDS 用 0x20/0x24/0x28 三件套；3DS 用 exheader 的 text/rodata/data 地址；每个 overlay 单独建块，BSS 手动清零。

**失败分支**：函数识别率低、满屏 `dcb`/`dd`，先怀疑基址错、BLZ 没解、或 Thumb 段没开 TMode。

### Step 4：定位校验与 flag 来源

**目的**：找到比较点或变换链，而不是通读整个程序。

**命令**：`strings` 找提示语后做 xref；在 FNT/RomFS 里找 `flag`、`key`、`save` 文件名；`swi`/`svc` 附近的循环与常量表是热点。

**失败分支**：字符串被加密/压缩，改从失败分支反推；或在 DeSmuME 里对 `memcmp`/`strcmp` 下断点，倒着看输入。

### Step 5：复算或动态验证

**目的**：确认 flag 唯一、可重复，而不是碰巧对上。

**命令**：python 复写变换链打印中间值；unicorn hook SWI 跑 ARM9 片段；必要时 patch 后 `ndstool -c` 回包验证。

**失败分支**：复算与原程序不一致，取两组只差 1 字节的输入做差分，逐段对齐常量、字节序与对齐填充。

## 常见变体与绕过

- **切头/改头**：0x15C 不是 `0xCF56`、`NCSD` 不在 0x100，先用 `binwalk -A` 与全文件魔数扫描找真实起点，再平移所有偏移。
- **NDS secure area 未解**：ARM9 区起始的 secure area 在卡带上受 KEY1 流加密，密钥由 gamecode 派生；静态看开头是乱码时先确认这一段是否已解密。
- **`.3ds` 第 0 分区不是游戏**：遍历 8 个分区，找 program ID 以 `00040000` 开头、exheader 里有 `.code` 的那个，别默认 0x4000 就是主程序。
- **`.code` 被 BLZ 压缩**：前 4 字节是 `BLZ\0`，先解压再按 0x00100000 加载；直接反编译会得到满屏无效指令。
- **overlay 压缩标志**：flags bit0 置位时先 LZ77 解压，再按 RAM 地址建块；漏了这一步会把压缩数据当代码。
- **CIA 只给 content**：没有 ticket/titlekey 时跳过签名与解密，先确认 content 是不是明文 NCCH；很多题只考容器拆分。
- **RomFS 被改过**：IVFC 三层哈希会对不上，CTF 里通常只需读不需改；要回包就得重算三层哈希。

## 工具与脚本模板

`ndstool` 负责 NDS 的拆包与回包，`-i` 只读头，`-x` 按 0x20/0x24 的偏移把代码与 overlay 全部落盘：

    ndstool -i game.nds
    ndstool -x game.nds -9 arm9.bin -7 arm7.bin -y9 ovl9 -y7 ovl7 -t banner.bin -h header.bin
    ndstool -c repack.nds -9 arm9.bin -7 arm7.bin -y9 ovl9 -y7 ovl7 -t banner.bin -h header.bin

3DS 侧先用 `ctrtool --info` 判容器与加密，再决定是否要 key；`3dstool -x` 按类型逐层拆：

    ctrtool --info game.cia
    ctrtool --exefs=exefs --romfs=romfs main.ncch
    3dstool -x -t cci --cci game.3ds --ncch 0:main.ncch
    3dstool -x -t ncch --ncch main.ncch --exefs-dir exefs --romfs-dir romfs --header header.bin

`cia-unpack` 只拆 content 段；发行版没带时用 `ctrtool --contents=out` 等价替代，签名段直接丢弃：

    cia-unpack game.cia out/
    ctrtool --contents=out game.cia

Ghidra 里按核选语言，基址填 exheader 的 CodeSetInfo 或 NDS 头的 load address，Thumb 段单独开 TMode：

    Language: ARM:LE:32:v5 / ARM:LE:32:v6
    Base: exheader CodeSetInfo .text 地址 / NDS 头 0x28 的 load address
    TMode: 按 bx/blx 目标地址 bit0 判定，或对 Thumb 函数单独设置

切头与高熵段用 binwalk 快速定位，`-A` 看代码架构，`-E` 看熵拐点：

    binwalk -A game.bin
    binwalk -E game.bin

动态侧用 DeSmuME 的 GDB stub 连 ARM9，citra 的 Log 窗口看 NCCH 解密与 svc：

    desmume --arm9gdb=8888 game.nds
    gdb-multiarch -ex "target remote :8888" -ex "x/8i 0x02000000"

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 按 0x100 找 ARM9 入口，反编译出的是位图 | 0x100 在 156 字节 logo 里，入口在 0x24 | 用 0x20/0x24/0x28 读偏移、入口、运行地址 |
| 看到 0x1FF80000 就套 NDS 内存图 | 它是 3DS 的 AXI WRAM/配置内存窗口 | NDS 共享 WRAM 在 0x03000000，由 WRAMCNT 分 bank |
| NCCH 的 0x04 置位却仍去找 titlekey | 0x04 是 NoCrypto，置位即明文 | 先读 0x18F；置位就直接拆 ExeFS/RomFS |
| FNT 解出的文件名乱码或父目录成环 | 子表偏移基准错、把 u16 当 u32 | 偏移相对 FNT 起点，类型字节 bit7 判目录 |
| overlay 反编译满屏无效指令 | 没按 RAM 地址建块，或没解 LZ77 | 按 overlay 表 RAM addr 建 memory block |
| CIA 拆出的 content 不是 NCCH | 0x2020 头后各段没按 0x40 对齐 | 按四个长度字段顺序切，`grep -abo NCCH` 校验 |

## 进阶方向

- 复现 3DS 的 keyY 生成链（boot9 → keyslot → NCCH），写出只依赖样本与 keyY 的最小解密器。
- 用 unicorn 跑 NDS 的 ARM9 + SWI hook，把校验函数当黑盒做符号执行或约束求解。
- 自己实现 NARC/SARC 的打包与哈希重算，理解 0x200 对齐与 IVFC 三层的边界。
- 研究 DSi 的 modcrypt（AES-CTR，counter 取 ARM9/ARM7 的 HMAC 前 16 字节）与 TWL 分区。
- 逆向 3DS 的 Process9 签名校验（RSA-2048 + exheader access descriptor），理解 CIA 安装链。

## 参考来源

- GBATEK：NDS/DSi 头、SWI 表、overlay 表与卡带协议
- DSiBrew：DSi 卡带头扩展、modcrypt 与 digest 哈希树
- 3dbrew wiki：NCSD/NCCH/ExHeader/ExeFS/RomFS/CIA 与 AES 密钥层级
- devkitPro 的 ndstool 与 libnds：ROM 打包/解包与 NDS 侧工具链
- Project_CTR 的 ctrtool/makerom、3dstool、GodMode9：3DS 容器与安装包
- DeSmuME 与 melonDS 的 GDB stub 文档及源码：双核调试与断点
