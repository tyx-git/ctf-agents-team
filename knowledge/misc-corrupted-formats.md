---
title: CTF Misc - 损坏文件与格式修复
categories: ["misc"]
topics:
  - file carving
  - magic bytes
  - PNG repair
  - JPEG repair
  - GIF
  - binwalk
  - CRC repair
  - file signatures
signals:
  - corrupted
  - 损坏
  - header
  - magic
  - repair
  - binwalk
  - png
  - jpeg
load_when: 题目给打不开的图片/文件、魔数错误、截断、CRC 失败或需从二进制中 carve 出文件。
---

# CTF Misc - 损坏文件与格式修复

> **适用版本**: binwalk 2.3、pngcheck 2.4、jpeginfo 1.7、Pillow 10、Python 3.12（2026）
> **最后更新**: 2026-12-14
> **覆盖**: 魔数与内部结构识别、PNG 三段 CRC 修复、JPEG/GIF/BMP 段修复、ZIP 双目录不一致、carving 与验证
> **参考**: PNG/JPEG/ZIP 规范、Corkami 图集、binwalk、pngcheck、foremost
> **边界**: 磁盘/内存镜像的整体挖掘见 `knowledge/forensics-file-carving.md`，压缩包口令与加密结构见 `knowledge/misc-archives-compression.md`，归档解析器漏洞见 `knowledge/pwn-archive-parser-libarchive.md`

---

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

这类题是“**二进制手术**”：文件头被打断/改错、长度字段错、CRC 不匹配、数据被截断。先对比规范，逐段修。

五分钟内做完：

1. `file`、`xxd` 看开头。
2. `binwalk` 看嵌套/尾部。
3. 用对应工具验证（pngcheck/jpeginfo）。
4. 找异常字段：魔数、长度、CRC、宽高。
5. 对照规范/同类正常文件 diff。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `file` 说 data | 魔数错 | 补/改文件头 |
| PNG 报 CRC | 块 CRC 错 | 重算 CRC |
| 宽高巨大 | 宽高字段改 | 修正 IHDR |
| 尾部有 `PK` | 嵌套 zip | carve |
| JPEG 只显示一半 | 截断 | 补 EOI |
| 打开报错但头正常 | 长度字段 | 查 chunk 长度 |

## 核心知识点

### 文件签名与魔数

常见：

| 格式 | 魔数 |
|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` |
| JPEG | `FF D8 FF` |
| GIF | `47 49 46 38 39 61` |
| ZIP | `50 4B 03 04` |
| PDF | `25 50 44 46` |
| ELF | `7F 45 4C 46` |
| PE | `4D 5A` |
| 7z | `37 7A BC AF 27 1C` |
| RAR | `52 61 72 21 1A 07` |
| gzip | `1F 8B` |

改魔数可能骗过 `file`，但解析器仍按真实格式读。

### PNG 结构修复

结构：签名 + IHDR + 多个 chunk + IEND。

```
[4B length][4B type][data][4B CRC]
```

修复：

- 签名错：补 `89 50 4E 47 0D 0A 1A 0A`；
- IHDR 宽高错：改回合理值（常见 0 或超大）；
- CRC 错：`zlib.crc32(type+data)` 重算；
- 缺 IEND：补空 IEND；
- 多余数据：可能是隐写/嵌套。

```python
import struct, zlib
def fix_crc(buf, off):
    ln = struct.unpack(">I", buf[off:off+4])[0]
    typ = buf[off+4:off+8]
    data = buf[off+8:off+8+ln]
    crc = zlib.crc32(typ + data) & 0xffffffff
    buf[off+8+ln:off+12+ln] = struct.pack(">I", crc)
```

### JPEG 与 EXIF 修复

- 头 `FF D8`，尾 `FF D9`；
- 段结构 `FF marker + 2B length`；
- EXIF 在 APP1，可含缩略图；
- 截断：补 `FF D9` 或按扫描数据恢复；
- 宽高在 SOF0。

工具：`jpeginfo -c`、`exiftool`、`jpeg-repair`。

### GIF 与 BMP

- GIF：`GIF89a` + 逻辑屏幕描述符 + 图像块 + `3B` 结束；
- 宽高在 LSD（小端 2B+2B）；
- 多帧：`GCE` + 图像描述符；
- BMP：`BM` + 文件大小 + 偏移 + DIB 头。

修复：宽高、全局调色板、结束符。

### 长度与 CRC 字段

几乎每个格式都有长度/校验：

- 长度错 → 解析器越界/跳过；
- CRC 错 → 报错但常可忽略；
- 大小字段与实际不符 → 截断。

策略：先按规范解析，定位第一个不一致字段。

### 文件 carving

从大二进制里提取内嵌文件：

- 按魔数扫描（`grep -abo`/`binwalk -e`）；
- 按结束符（`FF D9`、`IEND`）；
- 用 `foremost`/`scalpel`；
- 处理重叠/压缩。

### binwalk 高级用法

```bash
binwalk -e target.bin        # 提取
binwalk -Me target.bin       # 递归
binwalk -A target.bin        # 指令扫描
binwalk --dd='.*' target.bin # 全部 carve
```

注意：binwalk 的签名可能误报；用 `-v` 看偏移。

### 文件碰撞与多义文件

一个文件同时是多种格式（polyglot）：

- PNG+ZIP、GIF+JS、PDF+ZIP；
- Corkami 的 `collisions`；
- 解析器差异导致“不同工具看到不同内容”。

CTF 里可能要求“既是图片又是压缩包”。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（PNG、JPEG、GIF 的容器结构与 CRC 定义是否仍成立）｜L2 实现/库层（binwalk、pngcheck、Pillow、Kaitai Struct 的具体版本行为）｜L3 工具/环境层（libmagic 签名库、发行版自带解压器、容器里有没有 zstd）｜L4 题型/出题层（"补一个文件头"的单点修复是否已被嵌套容器与结构性损坏取代）；越靠 L1 失效越慢，越靠 L3 越容易被一次发行版升级整体带走。
- **L1｜PNG chunk 结构与 CRC32 重算**：仍然成立。IHDR/IDAT/IEND 的「4 字节长度 + 4 字节类型 + 数据 + 4 字节 CRC」布局自 PNG 1.0 未改，`zlib.crc32(type + data)` 的算法也没变，所以本文的 fix_crc 片段在 2023 年之后仍是标准解法；判据是重算后 pngcheck 2.4 不再报 chunk CRC error。
- **L1｜JPEG 段结构与 EOI 补全**：仍然成立。SOI 用 FF D8、EOI 用 FF D9、段头为「FF + 标记 + 2 字节长度」，这套定义没有被修订过；截断补 FF D9 在 2024 年的题里依然能救回半张图，但渐进式 JPEG 的多次扫描会让「补一个 EOI 就完事」失效，先确认 SOF0 还是 SOF2。
- **L1｜文件签名表本身**：条件可用。PNG 的 89 50 4E 47、ZIP 的 50 4B 03 04、7z 的 37 7A BC AF 27 1C 这些常量值没变，但签名表只负责「识别」不负责「解析」——改魔数能骗过 file，解析器仍按真实结构读，2023 年后把魔数当唯一线索的题基本都会在第二层结构上翻车。
- **L2｜binwalk 2.3.x 与 3.x 的分裂**：窗口收窄。2.3.x 的 `-e` 依赖 magic 签名库加外部解压器（unzip、sasquatch、jefferson），2.3.2 起以 root 运行还要显式 `--run-as=root`；2023 年开始的 Rust 重写版命令语义与 2.x 不完全对齐，提取能力要以 v3 的发布说明为准，靶场里稳妥做法是锁 2.3.x 或改用 `--dd` 手工切。
- **L2｜pngcheck 2.4**：仍然成立。它只读不写、按块报错，是本文「先定位再动刀」流程里唯一不会被修复动作污染的判据来源；2.4 带 APNG 的 acTL/fcTL 校验，2023 年后遇到动图题只看 IHDR 会漏掉帧序异常。
- **L2｜Pillow 10 移除 Image.ANTIALIAS**：已失效。2023-07 的 Pillow 10.0 删掉了一批 2.x 时代的别名常量，老修复脚本里的 `img.resize(size, Image.ANTIALIAS)` 在 Pillow 10/11 上直接 AttributeError；要改成 `Image.LANCZOS`，并把「能 Image.open 就算修好」换成 `verify()` 加 `load()` 两道检查。
- **L3｜file 与 libmagic 的版本差**：条件可用。用 file 做第一判据仍然成立，但 macOS 自带的 libmagic 与 Debian 的 5.44/5.45 签名库结论常不一致，同一份改过魔数的文件在一台机器上是 data、另一台是 PNG；2023 年后更稳的写法是同时看 file、`xxd -l 32` 与 binwalk 三份输出再下结论。
- **L3｜foremost 与 scalpel 的压缩盲区**：窗口收窄。两者按固定签名顺序扫，遇到 zstd/lz4 压缩、跨扇区分段的 ZIP、以及文件系统里被稀疏化的空洞基本挖不出东西；2024 年之后的题更常把载荷塞进 qcow2 或 OCI 层的 tar 里，先 binwalk 定型再按容器结构取，比无脑 carve 省时间。
- **L4｜多义文件与 polyglot**：仍然成立但场景变了。corkami 风格的 GIF+JS、ZIP+PNG 双解析仍是出题点，判据是同一段字节在两个解析器里都合法；不过 2023 年后走 Web 上传链路的题会被服务端重编码或 MIME 白名单拦住，这类题基本退回纯本地文件分析。
- **L4｜题型重心**：仍然成立。2016 到 2020 年的主流是「文件头被改了一个字节」，2023 年之后更多是「结构性损坏 + 嵌套容器 + 长度字段错位」三件套，单点补魔数的题比例明显下降，本文的 Triage 表仍然适用，但命中率不如从前。
- **验证**：`binwalk --version` 与 `pngcheck -v x.png` 确认工具链，再拿一份已知正常的 PNG 走「故意改坏 CRC → 用本文 fix_crc 重算 → pngcheck 通过」三步，全过说明 L1 路径没坏；最后 `python -c "import PIL;print(PIL.__version__)"` 确认 Pillow 是否已到 10 以上，以免脚本里还留着 ANTIALIAS。

## 攻击链与解题流程

### Step 1：识别真实格式与损伤类型

**前置条件**：题目给一个打不开的文件，或只给一段二进制/镜像，要求先判断它「本来是什么、坏了哪里」。

**命令**：

```bash
file target.bin
xxd -l 64 target.bin
pngcheck -v target.png; jpeginfo -c target.jpg
binwalk target.bin
python - <<'PY'
from pathlib import Path
b = Path('target.bin').read_bytes()
print(len(b), b[:16].hex())
print('tail', b[-16:].hex())
PY
```

先分损伤类型再动手：① 头部魔数被改（`file` 识别失败但内部结构正常）；② 长度/CRC 字段被篡改（工具报 chunk 越界或 CRC 错）；③ 文件被截断（尾部没有 `IEND`/`FFD9`/`PK\x05\x06`）；④ 多文件拼接或被塞进容器（`binwalk` 出多个偏移）。同一文件可能同时中两条，按「从头部到尾部、从结构到内容」的顺序修，别一上来就猜宽高。

**预期输出**：真实格式名、损伤类型、可疑偏移列表、尾字节是否完整。

**失败分支**：① `file` 说是 data 且内部无任何已知魔数 → 可能是自定义格式或加密，转熵分析；② 有多个候选格式 → 用 Kaitai/结构图对照字段合法性选一个；③ `binwalk` 出一堆误报 → 只保留带合法后续结构的偏移。

### Step 2：PNG 的三段 CRC 与 chunk 链修复

**前置条件**：确认是 PNG，工具报 `CRC error`、`chunk length` 或宽高异常。

**命令**：

```python
import struct, zlib
b = bytearray(open('target.png','rb').read())
assert b[:8] == b'\x89PNG\r\n\x1a\n'
off = 8
while off + 12 <= len(b):
    ln = struct.unpack('>I', b[off:off+4])[0]
    typ = b[off+4:off+8]
    data = b[off+8:off+8+ln]
    want = struct.unpack('>I', b[off+8+ln:off+12+ln])[0]
    got = zlib.crc32(typ + data) & 0xffffffff
    print(off, typ, ln, hex(want), hex(got), 'OK' if want == got else 'BAD')
    if typ == b'IDAT':
        try: zlib.decompress(data)
        except Exception as e: print('  zlib', e)
    if typ == b'IEND': break
    off += 12 + ln
```

PNG 是「长度 + 类型 + 数据 + CRC」的链：长度字段错了会导致后面所有 chunk 错位，所以**先修长度、再修 CRC**，顺序反了永远对不上。三段关键 CRC 分别是 `IHDR`（宽高/位深/颜色类型）、每个 `IDAT`（zlib 流分片）、`IEND`（空数据，CRC 固定 `AE 42 60 82`）。`IDAT` 可能被拆成多段，按顺序拼接后才能 `zlib.decompress`；解压失败说明像素数据本身损坏，只能部分恢复或从其他副本补。改宽高后必须重算 `IHDR` 的 CRC，否则解码器直接拒收。

**预期输出**：chunk 列表与每段 CRC 状态、zlib 能否解压、修正后的可打开 PNG。

**失败分支**：① 长度全对但 `zlib` 报 `incorrect header check` → 数据被 XOR/加密，转隐写或密钥题；② 修完 CRC 仍花屏 → 像素数据缺块，用 `pngcheck -v` 看哪个 `IDAT` 长度不足；③ 只有 `IHDR` 没有 `IDAT` → 是「空壳」文件，flag 可能在 chunk 注释或尾部附加数据。

### Step 3：JPEG、GIF、BMP 的段级修复

**前置条件**：JPEG 打不开/只显示上半截，或 GIF/BMP 报结构错误。

**命令**：

```bash
# JPEG：SOI 必须是 FFD8，EOI 必须是 FFD9；逐段打印 marker 与长度
python - <<'PY'
b = open('t.jpg','rb').read()
assert b[:2] == b'\xff\xd8'
i = 2
while i < len(b) - 1:
    if b[i] != 0xFF: break
    m = b[i+1]
    if m in (0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
        print(hex(i), hex(m)); i += 2; continue
    ln = int.from_bytes(b[i+2:i+4], 'big')
    print(hex(i), hex(m), ln)
    if m == 0xDA: break
    i += 2 + ln
print('tail', b[-2:].hex())
PY
# GIF：头必须是 GIF87a/GIF89a，尾是 0x3B
python -c "b=open('t.gif','rb').read(); print(b[:6], b[-1:].hex())"
```

JPEG 的核心是 marker 链：`FFD8` 开头、`FFD9` 结尾，中间 `FFC0/FFC2`（SOF）给出宽高与采样，`FFDA`（SOS）之后是熵编码数据，`FFD0–FFD7` 是重启标记（RST），**不能有长度字段**，扫描时遇到要按两字节跳过。常见修法：补齐缺失的 `FFD9`、修正 SOF 里的宽高、把被插进熵数据的伪 marker 转义（`FF00`）。GIF 看 6 字节签名与末尾 `0x3B`，LZW 最小码长在逻辑屏幕描述符后的图像描述符里，改小了图像会糊但不崩。BMP 看 `biSize`（40/108/124）与 `biHeight` 的符号（负值表示自上而下）。

**预期输出**：marker 序列、缺哪个段、补齐后能否解码。

**失败分支**：① 熵数据被截断 → 只能恢复未损部分，flag 常在可见区；② GIF 花屏但能开 → 是 LZW 码表被改，需重编码；③ BMP 头对但全黑 → 调色板或位深不匹配。

### Step 4：ZIP 双目录不一致与截断修复

**前置条件**：压缩包能列出但解压报错、CRC 错，或 `unzip` 说「找不到中央目录」。

**命令**：

```bash
zipinfo -v target.zip | head -40
unzip -t target.zip
python - <<'PY'
import struct
b = open('target.zip','rb').read()
print('EOCD', b.rfind(b'PK\x05\x06'), 'CD', b.rfind(b'PK\x01\x02'), 'LFH', b.find(b'PK\x03\x04'))
i = b.find(b'PK\x03\x04')
name_len, extra_len = struct.unpack('<HH', b[i+26:i+30])
print('first local name', b[i+30:i+30+name_len])
PY
```

ZIP 有两份元数据：每个条目的 local file header（`PK\x03\x04`）和文件末尾的 central directory（`PK\x01\x02`）+ EOCD（`PK\x05\x06`）。两者不一致时 `unzip` 会信中央目录、而某些工具信本地头——这正是「看得到文件名、解出来却是另一个文件」的成因。修法：用 `zip -FF` 重建中央目录；或手工把 EOCD 的条目数/偏移改对；CRC 错但数据完整时，用 Python `zipfile` 读原始字节后按本地头的长度字段切出内容，绕开校验。截断的包按本地头长度逐条 carve，能救多少算多少。

**预期输出**：本地头与中央目录的差异点、可解出的条目、重建后的包。

**失败分支**：① `zip -FF` 后条目丢失 → 用 `binwalk -e` 按 `PK\x03\x04` 偏移手工切；② 加密包 → 转 `misc-archives-compression` 的 bkcrack/伪加密路径；③ 目录名是乱码 → 编码位（bit 11）未置，按 GBK 重读。

### Step 5：carving、验证与 flag 提取

**前置条件**：结构修好后要确认「没漏掉藏在文件里/文件外的内容」。

**命令**：

```bash
binwalk -e --run-as=root target.bin
foremost -t png,jpg,zip,pdf -i target.bin -o out
scalpel -c scalpel.conf -o out2 target.bin
# 手工按偏移切
dd if=target.bin of=part.png bs=1 skip=$((0x1234)) count=$((0x2000))
```

carving 的判据是「签名 + 合法内部结构」：只匹配魔数会把随机字节当成文件，所以切出来必须过一遍结构校验（`pngcheck`、`unzip -t`、`file`）。`binwalk -e` 依赖 `--run-as=root` 才能解某些格式，容器里跑要先确认权限；`foremost`/`scalpel` 适合批量从镜像里捞，但会产出大量假阳性，按「能否打开 + 是否含题面关键词」筛。最后别忘三处：文件尾部附加数据（`tail -c +N`）、chunk 里的注释/文本段（`tEXt`/`zTXt`）、修好图后跑一遍 `zsteg`/`strings`。

**预期输出**：切出的候选文件列表、每个候选的校验结果、flag 或下一步线索。

**失败分支**：① `binwalk -e` 报 `Permission denied` → 加 `--run-as=root` 或用容器；② 切出的图能开但内容不对 → 偏移差了几个字节，按签名重新对齐；③ 什么都没有 → 回 Step 1 重新判断格式，可能根本不是文件损坏题。

## 常见变体与绕过


- **宽高为 0/超大**：改 IHDR/SOF。
- **CRC 被改**：重算或忽略。
- **截断**：补结束符/按块恢复。
- **多义文件**：按目标格式修。
- **加密压缩包**：见归档文件。
- **隐写**：修好后跑 stego 工具。
- **空白区藏数据**：镜像里未分配扇区用 `strings -a` 与熵扫描找。
- **音频损坏**：WAV 看 `RIFF`/`data` 长度，MP3 看 `FF FB` 帧头同步字。
- **视频损坏**：MP4 的 `ftyp`/`moov` 与 `mdat` 偏移，`ffmpeg -err_detect ignore_err` 试解。
- **OOXML 损坏**：docx/xlsx 本质是 zip，按 Step 4 修后再看 `[Content_Types].xml`。
- **PDF 损坏**：`startxref` 与 `xref` 表偏移错，用 `qpdf --check`/`mutool clean`。
- **多义文件**：同一段字节既是 PNG 又是 ZIP，按题目要求的格式修，另一份当隐藏载荷。

## 工具与脚本模板

- **file / xxd**：格式初判与字节级查看。
- **pngcheck**：PNG chunk 与 CRC 校验。
- **jpeginfo / djpeg**：JPEG 结构检查与容错解码。
- **binwalk**：签名扫描与自动提取。
- **foremost / scalpel**：批量 carving。
- **010 Editor / GHex**：模板化字节编辑。
- **Kaitai Struct**：自定义格式的结构化解析。
- **zsteg / stegsolve**：修好图后的隐写检查。
- **zip / unzip -FF**：中央目录重建。
- **qpdf / mutool**：PDF xref 修复。
- **ffmpeg**：音视频容错解码。
- **Python struct/zlib**：CRC 重算与流校验。
```bash
# 1. 识别与验证
file target.bin
pngcheck -v target.png
jpeginfo -c target.jpg
binwalk target.bin
```

```python
# 2. PNG 全量 CRC 修复
import struct, zlib
def repair_png(path):
    b = bytearray(open(path,'rb').read())
    off = 8
    while off + 12 <= len(b):
        ln = struct.unpack(">I", b[off:off+4])[0]
        typ = b[off+4:off+8]
        crc = zlib.crc32(typ + b[off+8:off+8+ln]) & 0xffffffff
        b[off+8+ln:off+12+ln] = struct.pack(">I", crc)
        if typ == b'IEND': break
        off += 12 + ln
    open(path,'wb').write(b)
```

```bash
# 3. carving
binwalk -e --dd='png:png:.*' target.bin
foremost -t png,jpg,zip -i target.bin -o out
```

```python
# 4. 改 PNG 宽高
import struct
b = bytearray(open('a.png','rb').read())
b[16:20] = struct.pack(">I", 800)   # width
b[20:24] = struct.pack(">I", 600)   # height
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 改了头仍打不开 | 其他字段也错 | 逐块检查 |
| CRC 修复后仍报错 | 长度错 | 先修长度 |
| 提取文件不全 | 结束符误判 | 按长度 carve |
| 图片花屏 | 像素数据损坏 | 部分恢复/猜 |
| binwalk 误报 | 签名巧合 | 人工确认 |
| 多义文件工具冲突 | 解析差异 | 按目标格式 |
| 只补魔数不看长度 | 后续 chunk 全错位 | 先修长度字段再修 CRC |
| 改宽高不重算 CRC | IHDR CRC 不符被拒 | 改完必须重算并写回 |
| carve 只按魔数切 | 切出大量假文件 | 切出后必须过结构校验 |

验证：工具无报错；视觉正常；嵌套文件可解。

## 进阶方向

- Kaitai Struct 自定义格式解析。
- 文件 fuzz 与崩溃分析。
- 多义文件构造。
- RAID/磁盘镜像恢复。
- 专有格式逆向。

## 参考来源

- [PNG 规范](https://www.w3.org/TR/png-3/) — 访问于 2026-12-14
- [JPEG 结构（ITU T.81）](https://www.w3.org/Graphics/JPEG/itu-t81.pdf) — 访问于 2026-12-14
- [ZIP APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) — 访问于 2026-12-14
- [Corkami 格式图集](https://github.com/corkami/pics) — 访问于 2026-12-14
- [binwalk](https://github.com/ReFirmLabs/binwalk) — 访问于 2026-12-14
- [pngcheck](http://www.libpng.org/pub/png/apps/pngcheck.html) — 访问于 2026-12-14
- [foremost](https://foremost.sourceforge.net/) — 访问于 2026-12-14
- [Kaitai Struct](https://kaitai.io/) — 访问于 2026-12-14
- [ctf-wiki 文件头](https://ctf-wiki.org/misc/picture/introduction/) — 访问于 2026-12-14
- [Gary Kessler 签名表](https://www.garykessler.net/library/file_sigs.html) — 访问于 2026-12-14
