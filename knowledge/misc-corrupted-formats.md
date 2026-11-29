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

> **适用版本**: binwalk 2.3，pngcheck 2.4，Kaitai Struct 0.10，Python 3.12（Pillow 10），GHex/010 Editor
> **最后更新**: 2026-11-28
> **覆盖**: 魔数/结构识别、PNG/JPEG/GIF 修复、CRC/长度字段、carving、binwalk 高级、文件碰撞
> **参考**: ctf-wiki 文件头, Gary Kessler 签名表, PNG 规范, Corkami, binwalk

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [文件签名与魔数](#文件签名与魔数)
  - [PNG 结构修复](#png-结构修复)
  - [JPEG 与 EXIF 修复](#jpeg-与-exif-修复)
  - [GIF 与 BMP](#gif-与-bmp)
  - [长度与 CRC 字段](#长度与-crc-字段)
  - [文件 carving](#文件-carving)
  - [binwalk 高级用法](#binwalk-高级用法)
  - [文件碰撞与多义文件](#文件碰撞与多义文件)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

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

## 攻击链与解题流程

### Step 1：识别真实格式

魔数、内部结构、工具报错。

### Step 2：对照规范

找第一个非法字段（长度/CRC/宽高/偏移）。

### Step 3：定点修复

改字节、重算 CRC、补结束符。

### Step 4：验证

工具能打开；`file` 正确；内容可读。

### Step 5：提取隐藏内容

carve、尾部数据、chunk 附加。

### Step 6：拿 flag

图片/文档/嵌套文件里。

## 常见变体与绕过

- **宽高为 0/超大**：改 IHDR/SOF。
- **CRC 被改**：重算或忽略。
- **截断**：补结束符/按块恢复。
- **多义文件**：按目标格式修。
- **加密压缩包**：见归档文件。
- **隐写**：修好后跑 stego 工具。

## 工具与脚本模板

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

验证：工具无报错；视觉正常；嵌套文件可解。

## 进阶方向

- Kaitai Struct 自定义格式解析。
- 文件 fuzz 与崩溃分析。
- 多义文件构造。
- RAID/磁盘镜像恢复。
- 专有格式逆向。

## 参考来源

- [ctf-wiki 文件头](https://ctf-wiki.org/misc/picture/introduction/) — 访问于 2026-11-28
- [Gary Kessler 文件签名](https://www.garykessler.net/library/file_sigs.html) — 访问于 2026-11-28
- [PNG 规范](https://www.libpng.org/pub/png/spec/1.2/PNG-Structure.html) — 访问于 2026-11-28
- [Corkami 格式图](https://github.com/corkami/pics) — 访问于 2026-11-28
- [binwalk](https://github.com/ReFirmLabs/binwalk) — 访问于 2026-11-28
- [pngcheck](http://www.libpng.org/pub/png/apps/pngcheck.html) — 访问于 2026-11-28
- [Kaitai Struct](https://kaitai.io/) — 访问于 2026-11-28
- [foremost](https://foremost.sourceforge.net/) — 访问于 2026-11-28
