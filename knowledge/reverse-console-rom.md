---
title: "CTF Reverse - 主机固件与 ROM：Switch NSO、PS4 PRX、Xbox XEX"
categories: ["reverse"]
topics:
  - "NSO/NRO 的压缩与段布局"
  - "PS4 SELF/PRX 解密链"
  - "Xbox XEX/XBE 的 PE 变体"
  - "3DS CIA/CCI 与 ARM11"
signals:
  - "附件是 .nso/.nro/.prx/.self/.xex/.cia"
  - "熵值接近 8，头部有 NSO0、SCE 或 XEX2 魔数"
  - "字符串出现 sce_module、nx_sdk、ExeFS、CIA"
  - "题目要求从固件里提取密钥或校验逻辑"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 主机固件与 ROM：Switch NSO、PS4 PRX、Xbox XEX

> **适用版本**：hactool 1.4.0+、nx2elf（SciresM 版）、3dstool 1.2.6、makerom 0.18、xenia master（XEX 加载器行为需实测）、lz4 1.9.x。NSO/NCCH 的字段偏移随 SDK 版本微调，标注"需实测"处一律以样本头和工具输出为准。
> **最后更新**：2026-12-10
> **覆盖**：Switch NSO/NRO 的三段布局与 LZ4 压缩位、NCA 的 AES-CTR 加密层与熵值判据、PS4 SELF 段表与 PRX 的 `sceModuleInfo`、Xbox 360 `XEX2` 头与压缩块表、旧版 XBE、3DS CIA/NCCH/ExeFS/RomFS 与 ARM9/ARM11 双核，以及"魔数分派 → 解容器 → 按架构加载 → 反推校验"的通用路线。
> **参考**：hactool 仓库与 switchbrew wiki（NSO/NCA）、psdevwiki（SELF/PRX）、xenia 的 XEX 实现与 free60 的 XEX 文档、3dbrew wiki（CIA/NCCH）、各工具仓库 README。

**与既有文章的分工**：本文只处理"游戏机厂商容器 + 可执行体"这一层，把容器还原成 ELF/PE 后交回通用逆向流程；纯固件镜像的提取与重打包（U-Boot/uImage、squashfs、SPI flash dump、UEFI 卷）不在本文范围，分别由 `reverse-firmware-extraction.md` 与 `reverse-uefi-bios-firmware.md` 负责。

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

**信号一：扩展名与魔数错配**：附件后缀是 `.nso`/`.nro`/`.prx`/`.self`/`.xex`/`.cia`，但 `file` 只报 `data`，这是厂商容器的典型表现。以 `xxd -l 0x200` 读头 512 字节，`NSO0`/`NRO0`/`XEX2`/`XBEH`/`NCCH`/`NCSD` 都是 4 字节 ASCII 魔数，`SCE\0`（`0x53434500`）则常出现在 SELF 头之后而非文件第 0 字节。

**信号二：熵高但头部仍可读**：整文件熵 7.9–8.0，但前 0x100–0x400 字节有明显结构（魔数、计数、偏移表），说明外壳未加密、只有正文被加密或压缩，这一步决定了后面是找密钥还是直接解压。纯代码段熵通常在 5.5–6.5，若整段都在 7.99 就基本可以排除"明文 ARM64 代码"。

**信号三：字符串泄露平台**：`strings -n 5` 出现 `sce_module`、`sceLibc`、`nx_sdk`、`ExeFS`、`RomFS`、`Nintendo`、`xbox360`、`libnx`、`prod.keys` 任一项即可定位平台。PS4 还会出现 `.sceModuleInfo.rodata` 这样的节名，3DS 常见 `.app`/`.code`/`.firm` 分区名。

**信号四：架构线索**：反编译器认不出函数、满屏 `dcb`/`dd`，多半是处理器或大小端选错。ARM64 的典型序言是 `stp x29, x30, [sp, #-0x??]!`，x86-64 是 `push rbp; mov rbp, rsp`，PowerPC 是 `mflr r12`，PowerPC 在 Xbox 360 上还是大端，XEX2 的每个 u32 都要按 `>` 解。

**信号五：题面提到密钥**：题目给了 `prod.keys`、`ticket`、`titlekey`、"解密后的 NCA"、"boot9" 之一，说明考的是容器解密链而不是算法逆向；反之若一个密钥都没给，九成是已解密的容器或压缩壳，直接从压缩/段表入手。

Triage 决策（按序命中即停）：

1. 4 字节魔数命中且头部有可读的段表/计数 → 容器未加密，直接解包，跳到核心知识点 1/3/4/5。
2. 头部可读但正文熵 ≥7.9 → 加密容器（NCA、SELF、CIA content），先确认题目是否给了 key；没给就按 2 的判据决定放弃解密、转静态启发。
3. 只有 `XEX2` 且块表非空 → 压缩壳，先解 LZX 块再当 PE 看，不要直接丢 IDA。
4. 命中 `XBEH` → 旧版 Xbox，32 位小端 x86，导入按哈希解析，走标准 PE 分析思路。
5. 全部不命中 → 怀疑切头或二次封装，用 `binwalk -A` + 全文件 4 字节魔数扫描找真实起点。

## 核心知识点

### 1. Switch NSO0/NRO0：三段布局与 LZ4 压缩位

`NSO0` 头固定 0x100 字节：`0x10` 起是 text/rodata/data 三个 16 字节段描述符，依次为 `file_off`、`mem_off`、`size`（解压后）、`compressed_size`（未压缩时为 0）；`0x40` 是 bss 大小，`0x44` 起 0x20 字节 build id，`0xE0` 是覆盖整份内容的 SHA-256。是否压缩只看 `0x0C` 的 flags：bit0/1/2 分别对应三段是否 LZ4，解包链条是 `hactool -t nca --exefsdir` 取出 ExeFS 里的 `main`（即 NSO），再 `nx2elf main main.elf` 重建成带 `.text/.rodata/.data/.bss` 程序头的 ELF。

```python
import struct
d = open("main.nso", "rb").read()
assert d[:4] == b"NSO0"
_, _, flags = struct.unpack("<III", d[4:16])
segs = [struct.unpack("<IIII", d[0x10 + i*0x10:0x20 + i*0x10]) for i in range(3)]
for i, (fo, mo, sz, csz) in enumerate(segs):
    print("seg%d off=%#x mem=%#x size=%#x csize=%#x lz4=%d"
          % (i, fo, mo, sz, csz, (flags >> i) & 1))
```

`NRO0` 是扁平版：头部之后没有段描述符表，三段按 0x100 对齐顺序直排，无压缩也无 bss（bss 单独在头里），可直接当裸 ARM64 镜像按基址 0 加载。

失败分支：解出的 `.text` 开头仍是 LZ4 帧（`04 22 4D 18`），说明 flags 位判反了，应按 `compressed_size` 取数据、按 `size` 输出缓冲区，而不是反过来。

### 2. Switch 加密层：NCA 的 AES-CTR 与 ticket/titlekey

零售固件把可执行体装在 `NCA` 里：头部前 0x400 字节被 `header_key` 加密，密钥区（key area）存放 titlekey 的密文，正文按段加密，crypto type 为 0=明文、1=XTS、2=CTR、3=BKTR（枚举以 hactool 实现为准）。ticket 把 titlekey 交给 titlekek 加密，`prod.keys` 里缺 `header_key` 或 `titlekek` 就卡在第一层。CTF 的三种常见形态：直接给已解密的 NCA/ExeFS；给 `prod.keys` + `.tik`；只给一个熵 7.99 的 NCA 让你判断能否继续。

判断只需两步：头部 0x200 起 0x100 字节若全 0、或能读出明文 titlekey，就是已解密；否则先算熵——AES-CTR 密文稳定在 7.99 且头尾一致，明文代码段在 5.5–6.5，且 ARM64 指令的高字节有规律可循。没有密钥、题面也不给线索时，不要在 NCA 上死磕，转去 ExeFS 文件差分、明文 `.npdm` 或字符串启发。

```python
import sys, math, collections
def ent(b):
    n = len(b) or 1
    c = collections.Counter(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())
for p in sys.argv[1:]:
    d = open(p, "rb").read()
    print(p, "head=%.2f body=%.2f" % (ent(d[:0x1000]), ent(d[0x1000:0x11000])))
```

失败分支：头部熵也很低但 hactool 报 `key not found`，说明头部本身明文、缺的是 `header_key`，此时熵判据失效，只能靠题面给的 key 文件或样本是不是 retail 加密版来区分。

### 3. PS4 SELF 与 PRX：SCE 头、段表与 sceModuleInfo

SELF 是"签名 + 可分段加密"的 ELF 外壳：文件前 0x20 字节是 SELF 头，紧跟约 0x50 字节的 SCE 头（魔数 `SCE\0`，含 metadata 偏移、头长度、ELF 大小），之后是 0x20 字节一项的段表，每项按"偏移 / 大小 / 压缩类型 / 加密类型"四字段组织，压缩以 zlib 为主，加密以 AES-128-CBC 为主（具体枚举值需实测）。把 `PT_LOAD` 段解密、解压、按 `p_offset` 拼回去就是普通 ELF，用 `\x7fELF` 与 `e_machine = 62` 认 x86-64。

PRX 是动态库变体：`e_type` 落在 SCE 自定义区间（0xFE 开头，需实测），`e_entry` 常为 0，真正的入口在 `sceModuleInfo` 段（节名常见 `.sceModuleInfo.rodata`）的 `module_start` 回调；导入导出不走字符串符号表，而是"库名 + 函数 NID 哈希"查表，IDA 里看到一堆无名字符串的调用即属此类。

```python
import struct
d = open("eboot.bin", "rb").read()
sce = d.find(b"SCE\x00", 0x08, 0x200)
print("SCE@%#x file=%#x" % (sce, len(d)))
for i in range(6):
    e = d[sce + 0x50 + i*0x20: sce + 0x70 + i*0x20]
    print(i, ["%#x" % v for v in struct.unpack("<8I", e)])
```

失败分支：`find` 返回 -1，说明样本已被题解成裸 ELF 或换成了别的 SELF 变体，先 `xxd -l 4` 确认是不是 `7F 45 4C 46`，再按普通 ELF 流程处理，不要继续套 SCE 偏移。

### 4. Xbox：XEX2 头字段、压缩块表与旧版 XBE

Xbox 360 的 `XEX2` 全部大端：`0x00` 魔数、`0x04` `ImageFlags`、`0x08` 指向头结构区的偏移，随后几个 u32 指向安全信息与可选头，字段顺序随 SDK 版本略有出入（需实测）。头结构区以 u32 计数开始，后面是"键 + 值/缓冲"条目：`ImageFlags` 决定能否被调试器附加、是否允许 Xenia 走替代加密，`LoadAddress` 给出镜像基址。压缩镜像的块表由若干 `(压缩块大小, 解压后大小)` 对组成，块数据是 LZX 变体，Xenia 自带解码器，hactool 完全不碰这一层。

旧版 Xbox 是 `XBEH`（小端、32 位 x86）：头部给基址、入口、镜像大小，其后是节表（名称、flags、虚拟地址、虚拟/原始大小、原始偏移），结构与 PE 相似但字段顺序不同；最大差异在导入——XBE 用内核库表加函数名哈希（异或/循环移位算出）解析，没有 PE 的 `.idata` 字符串导入，静态分析前先写一张哈希映射表。

```python
import struct
d = open("default.xex", "rb").read()
assert d[:4] == b"XEX2"
flags, off = struct.unpack(">II", d[4:12])
cnt, = struct.unpack(">I", d[off:off+4])
print("ImageFlags=%#x headers=%d" % (flags, cnt))
for i in range(min(cnt, 10)):
    print("  " + " ".join("%#x" % v for v in struct.unpack(">II", d[off+4+i*8:off+12+i*8])))
```

失败分支：`assert` 挂掉但文件明显是主机镜像，先查是不是 `XBEH`，或者检查 `XEX2` 魔数是否在非 0 偏移（压缩外壳）；确认大端后再解析，按小端读会得到一堆荒谬的长度。

### 5. 3DS：CIA 容器、NCCH 分区与 ARM9/ARM11 双核

`CIA` 是安装包：`0x00` 为 u32 头长（通常 `0x2020`），`0x04` 类型、`0x08` 证书链长、`0x0C` ticket 长、`0x10` TMD 长、`0x14` 内容长，之后依次是证书链、ticket、TMD，最后才是内容；内容是带 `NCCH` 头的分区，`NCCH` 头里有 8 字节分区名（`ExeFS`/`RomFS`/`.app`）。`CCI`（即 `.3ds` 整卡镜像）以 `NCSD` 魔数开头，是若干 NCCH 的容器。

`ExeFS` 里的 `.code` 是 ARM11 用户态裸镜像，常见基址 `0x00100000`（需实测），可能被 BLZ 压缩；`RomFS` 是只读文件系统，flag 文本、关卡数据、脚本都在这。两个核分工不同：ARM9 跑内核与系统进程（`ExeFS` 的 `.firm` 是它的固件），ARM11 MPCore 双核跑用户态应用，CTF 基本只考 ARM11 的 `.code`。

```text
3dstool -x -t cia  --cia game.cia --content content.ncch
3dstool -x -t ncch --ncch content.ncch --exefs-dir exefs --romfs-dir romfs
makerom -f cia -o out.cia -target t -elf app.elf -rsf app.rsf
```

失败分支：3dstool 报分区非法，说明 content 前还有一层偏移或内容被加密，用 `grep -abo NCCH` 找真实起点；`.code` 反编译全是乱码则先怀疑 BLZ 未解压，解完再定基址。

### 6. 实战路线：魔数分派 → 解容器 → 按架构加载 → 反推校验

先写一个 4 字节分派，把"这是什么"固化下来：`NSO0`/`NRO0` 走 nx2elf，`NCCH`/`NCSD` 走 3dstool，`XEX2`/`XBEH` 走 Xbox 工具链，偏移 0x20 附近的 `SCE\0` 走 SELF 解包，`\x7fELF` 直接进 IDA。分派完按架构选反编译器：Switch 是 ARM64，PS4 是 x86-64，Xbox 360 是 PowerPC 大端，Xbox 1 是 x86 32 位，3DS 是 ARM 小端。

拿到可反编译的镜像后，从 flag 形状反推：先 `strings` 找成功/失败提示，再看交叉引用定位比较点，把比较点两侧的常量表、变换后的输入抄出来写脚本复算；表驱动校验（S-box、置换表、自定义 base64）几乎都是 dump 表 + 复写一遍就能出结果，不要逐条指令硬跟。

```python
MAGIC = {b"NSO0": "switch-nso", b"NRO0": "switch-nro", b"NCSD": "3ds-cci",
         b"XEX2": "xbox360-xex", b"XBEH": "xbox1-xbe", b"\x7fELF": "elf/prx"}
def route(p):
    d = open(p, "rb").read(0x200)
    for sig, kind in MAGIC.items():
        if sig in d:
            return kind
    return "self-sce" if b"SCE\x00" in d else "unknown"
```

失败分支：所有魔数都不命中，先怀疑整体加密/压缩或题面把头部切掉了，用 `binwalk -A` 与全文件魔数扫描定位真实起点，别硬套本文流程。

## 攻击链与解题流程

### Step 1：判容器与加密状态

**目的**：确定是哪家容器、是否加密，决定"解包"还是"转静态启发"，避免在错误方向上耗时间。

**命令**：`xxd -l 0x200 game.bin`、`binwalk -A game.bin`，再跑核心知识点 2 的熵脚本。

**失败分支**：首 4 字节无魔数且熵接近 8 → 怀疑切头或二次封装，回到 Triage 第 5 条，先找真实起点再重新分派。

### Step 2：解容器，还原可执行体

**目的**：把 NSO/SELF/NCCH/XEX 还原成 ELF、PE 或裸镜像，并记下加载基址。

**命令**：

    hactool -k prod.keys -t nca --exefsdir=exefs game.nca    # 参数以 hactool -h 为准
    nx2elf exefs/main main.elf
    3dstool -x -t cia --cia game.cia --content content.ncch
    xex 解块：优先用 xenia 的 loader，或按块表自己写 LZX 解码

**失败分支**：缺 key 或头部校验失败（NSO 的 SHA-256 常被改题人改坏）→ 先 `--header` 只看头，跳过校验；仍走不通就换题目附带的明文样本。

### Step 3：按架构加载

**目的**：让反编译器用正确的处理器、字长与大小端，并把基址对齐到真实加载地址。

**命令**：IDA 选 AArch64 / x86-64 / PowerPC big-endian / ARM little-endian；Ghidra 里选对应的 language id，基址填 `LoadAddress` 或 NSO 的 `mem_off`。

**失败分支**：函数识别率极低、大量数据被当指令 → 基址错或压缩未解，回 Step 2 核对 `mem_off`/`LoadAddress`，必要时手动重建段。

### Step 4：定位校验逻辑

**目的**：找到 flag 的比较点或变换链，而不是通读全程序。

**命令**：`strings -n 6 main | grep -iE 'flag|correct|wrong|nope'`，再在 IDA 里对成功提示做交叉引用。

**失败分支**：字符串被 XOR/base64 混淆 → 改从失败分支的引用反向找，或写 Frida/unicorn 桩在关键函数打点，比对输入输出。

### Step 5：复算并验证

**目的**：用脚本复现校验，确认 flag 唯一且可重复，而不是靠猜测。

**命令**：

    python3 solve.py --input 'FLAG{test}'     # 复写变换链，打印中间值
    # 再改 1 个字节重跑，确认只有相关中间值变化

**失败分支**：复算与原程序不一致 → 取两组仅差 1 字节的输入做差分，定位到具体变换步骤，逐段对齐常量。

## 常见变体与绕过

- 只给 NSO 的 `.text` 裸段：没有段表可依，按 ARM64 基址 0 加载，用 `stp x29, x30` 序言和 `ret` 找函数边界。
- `NRO0` 伪装成 NSO：魔数对但 0x10 处其实是代码，按扁平布局顺序切三段即可，别当成段描述符解。
- 题目已把 SELF 解成 ELF：`e_type` 非标准、节头被抹掉，用程序头重建段，别依赖节名。
- PRX 入口为 0：从 `sceModuleInfo` 的 `module_start` 或导出表 NID 反查目标函数，不要从 0 开始反编译。
- XEX 双层壳：先 LZX 解块再当 PE 分析，直接丢 IDA 会得到满屏无效指令。
- CIA 缺 tmd/ticket：跳过签名校验直接拆 NCCH；反过来若偏移算错，多试 `0x2020` 与 `grep NCCH` 得到的偏移。

## 工具与脚本模板

hactool 解 NCA/ExeFS 并转 ELF，`-k` 指定 keys 文件，`-t` 指定容器类型，`--exefsdir` 输出 ExeFS 全部文件（`main` 就是 NSO）：

    hactool -k prod.keys -t nca --exefsdir=exefs --romfsdir=romfs game.nca
    hactool -k prod.keys -t xci --securedir=secure game.xci     # XCI 先拆 secure 分区
    nx2elf exefs/main main.elf

NSO 单段解压，`compressed_size` 为 0 表示该段明文，解压后按 `mem_off` 放回，得到可直接加载的扁平镜像：

    import lz4.block, struct
    d = open("main.nso", "rb").read()
    flags = struct.unpack("<I", d[0x0C:0x10])[0]
    out = bytearray()
    for i in range(3):
        fo, mo, sz, csz = struct.unpack("<IIII", d[0x10+i*0x10:0x20+i*0x10])
        raw = d[fo:fo+(csz or sz)]
        out += lz4.block.decompress(raw, uncompressed_size=sz) if (flags >> i) & 1 else raw
    open("main.bin", "wb").write(bytes(out))

NCA 头部速查，0x200 起是 key area，全 0 或出现明文 titlekey 即可判定已解密：

    xxd -s 0x0 -l 0x40 game.nca          # 魔数 NCA0/NCA2/NCA3 与版本
    xxd -s 0x200 -l 0x100 game.nca       # key area：随机=加密，全 0=明文
    xxd -s 0x400 -l 0x40 game.nca        # 段表/分区表起始，看 crypto type 字段

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 NRO 当 NSO 解 | 段描述符全 0，解压报错 | 先看魔数是 `NRO0` 还是 `NSO0`，NRO 没有段表 |
| 用熵一刀切判加密 | 压缩代码段熵也接近 8 | 压缩≠加密，先找 LZ4/LZX 块表或压缩标志位 |
| PRX 从 `e_entry` 反编译 | 入口为 0，反编译为空 | 入口在 `sceModuleInfo` 的 `module_start` |
| XEX 按小端解析 | 偏移/长度大得离谱 | `XEX2` 全大端，`struct` 用 `>` |
| 直接对 CIA 内容 binwalk | 找不到 ExeFS/RomFS | 先按 0x2020 头长拆出 NCCH，再按分区名拆 |
| NSO 的 SHA-256 校验失败 | hactool 报 hash mismatch | 改过的 NSO 很常见，跳过校验只解段 |

## 进阶方向

- 自己实现 XEX 的 LZX 变体解码，摆脱对 xenia 的依赖，顺便处理块表边界。
- 从 boot9/boot11 推导 3DS 的 keyslot 与 titlekey 生成链，理解 `prod.keys` 每一项的来源。
- 追 NCA 的 `header_key` → `key_area_key` → titlekey 派生层级，写出最小密钥集。
- 用 unicorn/QEMU 跑 NSO 的 ARM64 片段做符号执行，直接从校验函数求 flag 而不复写算法。
- 逆向 PS4 内核 elf 的 SELF 解密链与段压缩类型（以 zlib 为主，偶见其他，需实测）。

## 参考来源

1. hactool（Switch NCA/NSO/ExeFS 解包工具） — https://github.com/SciresM/hactool — 访问于 2026-12-10
2. switchbrew wiki（NSO/NRO/NCA 格式与密钥层级） — https://switchbrew.org/wiki/Main_Page — 访问于 2026-12-10
3. psdevwiki（PS4 SELF/PRX 与固件格式资料站） — https://www.psdevwiki.com/ — 访问于 2026-12-10
4. xenia（Xbox 360 模拟器，XEX 加载与解压实现） — https://github.com/xenia-project/xenia — 访问于 2026-12-10
5. free60（Xbox 360 的 XEX 格式与启动链文档） — https://free60.org/ — 访问于 2026-12-10
6. 3dbrew wiki（CIA/NCCH/ExeFS/RomFS 与 ARM9/ARM11） — https://www.3dbrew.org/wiki/Main_Page — 访问于 2026-12-10
