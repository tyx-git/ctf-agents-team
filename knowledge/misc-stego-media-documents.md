---
title: CTF Misc - 隐写、媒体容器与文档取证
categories:
  - misc
  - forensics
topics:
  - image steganography
  - LSB
  - PNG chunk
  - JPEG EXIF
  - audio spectrogram
  - DTMF
  - video frames
  - PDF and OOXML
  - zip pseudo encryption
  - file carving
signals:
  - zsteg
  - steghide
  - binwalk
  - exiftool
  - LSB
  - spectrogram
  - DTMF
  - PDF
  - docx
  - pseudo encryption
  - corrupted header
  - stego
load_when: 题目给出图片、音频、视频、PDF、Office 或 ZIP 容器，需要在像素、采样点、帧、元数据或压缩包结构中找隐藏数据。
---

# CTF Misc - 隐写、媒体容器与文档取证

> **适用版本**: binwalk 2.3.x/3.x, exiftool 12.x+, zsteg 0.2.x, steghide 0.5.1, SoX 14.4, FFmpeg 6/7, qpdf 11.x, oletools 0.60+
> **最后更新**: 2026-11-28
> **覆盖**: 位平面与通道隐写、PNG chunk、JPEG/EXIF、WAV 频谱与 DTMF、视频帧与轨道、PDF/OOXML/ZIP 隐藏结构、文件雕刻与修复
> **参考**: 各工具官方文档、ctf-wiki misc 章节、Didier Stevens PDF 工具文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [容器指纹与 magic](#容器指纹与-magic)
  - [图像位平面与通道](#图像位平面与通道)
  - [PNG 结构与 chunk 级隐藏](#png-结构与-chunk-级隐藏)
  - [JPEG 与 EXIF 的隐藏面](#jpeg-与-exif-的隐藏面)
  - [音频采样级与频谱级](#音频采样级与频谱级)
  - [视频帧与轨道](#视频帧与轨道)
  - [PDF 与 OOXML 容器](#pdf-与-ooxml-容器)
  - [压缩包伪加密与结构冗余](#压缩包伪加密与结构冗余)
  - [文件雕刻与修复](#文件雕刻与修复)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：基线指纹](#step-1基线指纹)
  - [Step 2：结构与元数据扫描](#step-2结构与元数据扫描)
  - [Step 3：图像分支](#step-3图像分支)
  - [Step 4：音视频分支](#step-4音视频分支)
  - [Step 5：文档与压缩包分支](#step-5文档与压缩包分支)
  - [Step 6：雕刻、修复与验证](#step-6雕刻修复与验证)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

先判定"隐藏发生在哪一层"，再选工具。顺序固定为：文件头 → 元数据 → 结构冗余 → 像素/采样/帧 → 编码链。

```bash
file ./artifact && ls -l ./artifact
xxd ./artifact | head -4          # 前 64 字节，判断伪装/截断
exiftool -a -u -g1 ./artifact | head -60
binwalk ./artifact | head -40
```

五分钟内回答四个问题：真实类型是否与扩展名一致；文件是否"过于整齐"或尾部有多余数据；元数据里哪个字段异常；是否被加密或加壳（ZIP 报密码、PDF 有 `Encrypted`、Office 是 OLE 而非 ZIP）。

| 观察 | 第一优先动作 |
|------|--------------|
| 图片，`file` 正常 | `zsteg -a`、`exiftool`、LSB 脚本、`pngcheck` |
| 图片，`file` 报 data 或损坏 | 修头/修宽高，`binwalk` 找内嵌段 |
| 音频 | 频谱图、反向播放、LSB、`multimon-ng` |
| 视频 | `ffprobe` 元数据、抽帧差分、附件轨道 |
| PDF | `pdfdetach`、`qpdf --qdf`、`pdf-parser.py` |
| .docx/.xlsx/.pptx | 当 ZIP 解压，直接 `grep` XML |
| .doc/.xls（OLE） | `olevba`、`oleid`、`strings -el` |
| ZIP 要密码 | 先验伪加密，再 `bkcrack`、`fcrackzip` |
| 尾部有可疑数据 | `binwalk -e`、`dd` + `grep -abo` |

## 核心知识点

### 容器指纹与 magic

| 类型 | 头字节 | 说明 |
|------|--------|------|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | 8 字节签名，后接 IHDR |
| JPEG | `FF D8 FF` | 常见 `FF D8 FF E0`(JFIF)/`FF D8 FF E1`(EXIF) |
| GIF | `GIF87a`/`GIF89a` | 调色板索引，LSB 常藏在索引而非 RGB |
| WAV | `RIFF .... WAVE` | `fmt `/`data` 两个 chunk |
| MP4 | 偏移 4 处 `ftyp` | box 结构，`moov`/`mdat` |
| PDF | `%PDF-1.x` | 末尾 `%%EOF`，可多份增量更新 |
| ZIP | `PK\x03\x04` | 另有 `PK\x01\x02`、`PK\x05\x06` |
| OOXML | 同 ZIP | `[Content_Types].xml` 为标志 |
| OLE | `D0 CF 11 E0 A1 B1 1A E1` | 旧版 Office/复合文档 |

`file` 被截断或头被改时，用 `binwalk`/`xxd` 反查真实签名；反过来，把真文件头贴到隐藏数据上是最常见的伪装手法。

### 图像位平面与通道

- LSB（最低有效位）：每个通道取 bit0 拼字节，容量 = 像素数 × 通道数 / 8。
- 位平面：把 bit0–bit7 分别画成黑白图，常能直接看到文字；bit1 以上多为正常图像噪声。
- 两个大变量是通道顺序与扫描顺序：`RGB`/`BGR`、`xy`/`yx`、是否含 alpha。`zsteg` 会自动遍历这些组合。
- 调色板图（PNG-8/GIF）：隐藏位可能在**调色板索引**上，需先展开成 RGB 再取 LSB，或直接对索引取位。
- 差分：给出原图时，`ImageChops.difference` 后拉伸对比度，隐藏区域会凸显。

```python
from PIL import Image, ImageChops
a = Image.open('orig.png').convert('RGB')
b = Image.open('sus.png').convert('RGB')
d = ImageChops.difference(a, b)
d.point(lambda v: min(255, v * 32)).save('diff.png')
```

### PNG 结构与 chunk 级隐藏

PNG 由 chunk 串联：`length(4) | type(4) | data | crc(4)`，长度与 CRC 都是大端。必看 chunk：

- `IHDR`：宽高被改会导致解码失败或只显示一部分，是最常见的"图片修复"题。
- `IDAT`：可拆成多个；把额外数据塞进第二个 `IDAT` 或 `IDAT` 之后很常见。
- `tEXt`/`zTXt`/`iTXt`：文本元数据，`zTXt` 是 zlib 压缩，需解压后再看。
- `eXIf`：PNG 内嵌 EXIF，`exiftool` 能读，但有的工具会忽略。
- `acTL`/`fcTL`/`fdAT`：APNG 帧，正常看图只显示第一帧。
- 未知/私有 chunk（如 `stEg`、`prVt`）：直接把 data 取出来。

```bash
pngcheck -v img.png          # 列出所有 chunk，报 CRC/长度错误
```

宽高修复思路：IHDR 的 13 字节数据中，宽高占前 8 字节，CRC 覆盖 `IHDR` + 这 13 字节。只有高被改小（"图片只显示一半"）时，可只爆破高；CRC 匹配即命中。更快的判据是解压 `IDAT`：`raw = zlib.decompress(idat)` 应满足 `len(raw) == height * (1 + width * bpp)`，用长度反推缺失维度。

```bash
python3 - <<'EOF'
import struct, zlib
d = bytearray(open('broken.png','rb').read())
crc = struct.unpack('>I', d[29:33])[0]
for W in range(1, 4097):
    for H in range(1, 4097):
        if zlib.crc32(b'IHDR' + struct.pack('>II', W, H) + d[24:29]) & 0xffffffff == crc:
            print('width', W, 'height', H); raise SystemExit
EOF
```

### JPEG 与 EXIF 的隐藏面

JPEG 是段结构：`FF D8` 起始，`FF xx len data` 串联，`FF DA` 之后是熵编码数据，`FF D9` 结束。可藏点：

1. `APP1/EXIF`：`UserComment`、`ImageDescription`、`XPComment`（UTF-16LE）、MakerNote、缩略图。
2. 缩略图与主图不一致：把 `ThumbnailImage` 抽出来单独看。
3. `APP0/COM`：注释段，`exiftool -Comment` 或 `strings` 直读。
4. 熵编码域隐写：JSteg/F5/Outguess 改的是 DCT 系数，`zsteg` 无效，需要 `steghide`、`stegseek`、`jsteg`。
5. 尾部追加：`FF D9` 之后还有数据，`binwalk`/`dd` 切出来。

```bash
exiftool -a -u -g1 img.jpg
exiftool -b -ThumbnailImage img.jpg > thumb.jpg
exiftool -b -UserComment img.jpg | xxd | head
steghide info img.jpg                       # 是否嵌了数据、用什么算法
steghide extract -sf img.jpg -p ''          # 空密码先试
stegseek img.jpg /usr/share/wordlists/rockyou.txt
jsteg reveal img.jpg out.bin                # JSteg 类
```

`steghide` 只支持 JPEG/BMP/WAV/AU，口令可空；`stegseek` 把 `steghide` 的暴力破解做到秒级，优先用它而不是手写循环。

### 音频采样级与频谱级

WAV 的 `data` 是裸 PCM，任何"在采样值上动手"的隐写都能被直接读到。三档次序：先听（反向、变速、声道差分），再看频谱（文字/图案常画在 15–20 kHz 或低频段），最后才读采样（LSB、量化步长、静音段填充）。

```bash
soxi audio.wav
sox audio.wav -n spectrogram -X 400 -Y 1024 -o spec.png
sox audio.wav -n spectrogram -r -o spec_raw.png     # 去掉坐标轴
ffmpeg -i audio.wav -lavfi showspectrumpic=s=1920x1080:legend=1 spec2.png
sox audio.wav rev.wav reverse                        # 反向播放
sox in.wav out.wav tempo 2.0                         # 变速不变调
multimon-ng -a DTMF -t wav dtmf.wav                  # DTMF 按键音
multimon-ng -a AFSK1200 -t wav afsk.wav              # 业余无线电 AFSK
```

PCM LSB 提取（16-bit 小端）：

```python
import wave, numpy as np
w = wave.open('a.wav'); n, ch = w.getnframes(), w.getnchannels()
x = np.frombuffer(w.readframes(n), dtype='<i2')
bits = (x.astype(np.int32) & 1).astype(np.uint8)
body = bits[: len(bits) // 8 * 8]
for order in ('big', 'little'):
    print(order, np.packbits(body, bitorder=order).tobytes()[:120])
```

频谱题的高频文字常被重采样抹掉：若 `ffmpeg` 解出的采样率与 `soxi` 不一致，先按原始采样率重读，不要先做重采样。

### 视频帧与轨道

抽帧做差分：水印/文字常只在若干帧出现，或两帧叠加后可见。元数据在 `ffprobe` 的 `format.tags` 与 `streams[].tags` 里可写任意键值；MKV 能挂附件与字幕，MP4 的 `udta` box 也能塞数据。

```bash
ffprobe -v error -show_streams -show_format -of json video.mp4
ffmpeg -i video.mp4 -vsync 0 frames/%05d.png
ffmpeg -dump_attachment:t "" -i video.mkv        # 导出所有附件
ffmpeg -i video.mkv -map 0:s:0 subs.srt          # 导出字幕轨
exiftool video.mp4
```

帧数多时先按 `scene` 抽关键帧，再用 PIL 逐帧相减：

```bash
ffmpeg -i video.mp4 -vf "select='gt(scene,0.3)'" -vsync vfr key/%04d.png
```

### PDF 与 OOXML 容器

PDF 的结构是"对象 + 交叉引用表 + trailer"，因此可藏点极多：增量更新（一份文件多个 `%%EOF`，旧版本仍完整保留）、对象流压缩、嵌入文件（`/EmbeddedFile`）、`/JavaScript`、`/OpenAction`、隐藏图层（`/OCProperties`）、白色文字、注释。

```bash
pdfinfo doc.pdf
pdftotext -layout doc.pdf -
pdfimages -list doc.pdf
pdfdetach -list doc.pdf && pdfdetach -saveall doc.pdf
qpdf --qdf --object-streams=disable doc.pdf unpacked.pdf   # 流解开、可直接编辑
mutool clean -d doc.pdf clean.pdf
pdf-parser.py -a -f doc.pdf | grep -iE 'EmbeddedFile|JavaScript|OpenAction'
```

加密分两种：只设 owner 密码（用户密码为空）时 `qpdf --decrypt` 直接成功；设了 user 密码才需要爆破，先试空密码与常见弱口令。旧版本内容恢复：定位各个 `%%EOF` 偏移，`head -c` 截断后 `qpdf` 修复即可得到历史版本。

OOXML（docx/xlsx/pptx）本质是 ZIP，隐藏点在 XML 与二进制部件里：

```bash
unzip -o doc.docx -d docx/
grep -rn 'flag\|secret\|key' docx/
grep -rn 'w:vanish\|w:color w:val="FFFFFF"' docx/word/document.xml
cat docx/docProps/core.xml                 # 作者、修订、创建时间
python3 -c "import zipfile;print(zipfile.ZipFile('doc.docx').comment)"
```

- 隐藏文字：`w:vanish`（隐藏属性）或白色字 `FFFFFF`；改 `document.xml` 里对应 run 的 `w:color` 即可读。
- 隐藏工作表/行列：`xl/workbook.xml` 的 `state="hidden"`，行 `hidden="1"`。
- 修订与批注：`word/comments.xml`、`word/people.xml`；嵌入对象在 `word/embeddings/oleObject*.bin`。
- 加密 OOXML：`msoffcrypto-tool -p pass in.docx out.docx`；旧格式 `.doc/.xls` 是 OLE，用 `olevba`、`oleid`、`strings -el`。

### 压缩包伪加密与结构冗余

ZIP 的"加密"只是 header 里的 flag 位，数据本身没加密 —— 这就是伪加密。两个位置都要改：本地文件头 `PK\x03\x04` 的 general purpose flag 在偏移 **+6**，中央目录 `PK\x01\x02` 的 flag 在偏移 **+8**。bit0 = 加密标志，两处都清零即可（bit3 涉及数据描述符长度语义，不要动）。

```python
d = bytearray(open('fake.zip','rb').read())
for sig, off in ((b'PK\x03\x04', 6), (b'PK\x01\x02', 8)):
    i = 0
    while True:
        i = d.find(sig, i)
        if i < 0: break
        d[i + off] &= 0xFE
        i += 4
open('fixed.zip','wb').write(d)
```

其它结构冗余：**注释**（`unzip -z x.zip`，EOCD 之后也可藏整段数据）；**EOCD 之后追加**（`binwalk`、`grep -abo` 定位后 `dd`）；**数据描述符**（flag bit3 置位时长度写在数据后，`7z l -slt` 能看到真实大小）；**同名多条目**（`zipinfo -v` 里同一路径出现两次，后者覆盖前者，需按偏移手工取）；**已知明文攻击**（知道 ≥12 字节明文如 `flag{` 时用 `bkcrack`，比爆破快得多）。

```bash
zipinfo -v x.zip | head -60
7z l -slt x.zip
bkcrack -C x.zip -c secret.txt -p plain.txt
fcrackzip -u -D -p rockyou.txt x.zip
```

### 文件雕刻与修复

雕刻（carving）= 按签名在裸数据里切文件；修复 = 补头/补尾/改长度。两者经常连着用：先 `binwalk` 发现内嵌 PNG，切出来后才发现宽高被改。

```bash
binwalk -e artifact.bin               # v2/v3 均可，产物在 _artifact.bin.extracted/
foremost -t all -i disk.img -o carved/
scalpel -c scalpel.conf disk.img -o carved2/
grep -abo $'PK\x03\x04' blob.bin      # 直接给偏移
dd if=blob.bin of=part.png bs=1 skip=1234 count=5678
```

常见修复手法：补 PNG 签名 `printf '\x89PNG\r\n\x1a\n' | dd of=broken.png conv=notrunc`；缺 JPEG 头则补 `FF D8 FF E0 00 10 4A 46 49 46 00 01`，缺尾则追加 `FF D9`；重算 CRC 用 `zlib.crc32(type+data)` 写回 4 字节大端；补 ZIP 中央目录用 `zip -FF broken.zip --out fixed.zip`；补 PDF xref 用 `qpdf broken.pdf --qdf fixed.pdf`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（PNG chunk、JPEG 段、ZIP 头标志位、PDF 增量更新、OOXML 即 ZIP 这些容器语义是否仍成立）｜L2 实现/库层（ExifTool、binwalk、steghide/stegseek、zsteg、qpdf、FFmpeg、Pillow 的具体版本行为）｜L3 工具/环境层（发行版打包差异、Python 版本、字体与编解码器、容器里缺 GL 的 sox/ffmpeg）｜L4 题型/出题层（CTF 仍以单文件隐写为主，真实取证转向手机与云侧）；L1 几乎不动，L3 是每年翻车的地方。
- **L1｜PNG chunk 结构与宽高修复**：仍然成立。`length|type|data|crc` 的大端布局、IHDR 前 8 字节是宽高、CRC 覆盖 `IHDR` 加 13 字节数据这些性质自 PNG 1.2 起未变，2024 年后新出的 APNG 只是多了 `acTL`/`fcTL`/`fdAT` 三个 chunk，本文「PNG 结构与 chunk 级隐藏」整节可直接用；判据仍是 `pngcheck -v` 报 CRC 错、而 `zlib.decompress(idat)` 的长度反推能对上高度。
- **L1｜ZIP 伪加密的两个 flag 位**：仍然成立。本地头 `PK\x03\x04` 偏移 +6 与中央目录 `PK\x01\x02` 偏移 +8 的 general purpose flag bit0，在 2023 年后的 zip 库（libzip、Go archive/zip、Python zipfile）里语义没变，两处都清零即解；注意别碰 bit3，它决定长度字段是否走数据描述符，改错会从「能列出不能解压」变成「连列出都失败」。
- **L2｜ExifTool 13.x 的默认行为**：窗口收窄。ExifTool 12（2023 前）到 13.x（2024-05 起）的读取面没变，但 13 系列把部分 JPEG 私有标签的命名与分组挪了位置，脚本里写死 `-EXIF:UserComment` 这类路径可能取空；改用 `-a -u -g1` 全量 dump 再 grep，别赌字段名，`exiftool -b -ThumbnailImage` 抽取缩略图这条最常用的路径则一直有效。
- **L2｜binwalk 2.3.x 与 3.x 的命令分叉**：窗口收窄。3.x 是 Rust 重写，签名扫描更快，但 `-e` 自动提取在 v3 中能力受限（以 ReFirmLabs 发布说明为准），本文 Step 2 与 Step 6 里「`binwalk -e` 一把梭」在 v3 环境下可能只给你偏移不给你产物；稳妥做法是用 `binwalk` 只取偏移，再 `dd bs=1 skip=... count=...` 手工切，切完 `file` 复核，这也更符合 CTF 需要精确控制的要求。
- **L2｜steghide 0.5.1 与它的替代**：条件可用。steghide 0.5.1 自 2003 年后基本没更新，只支持 JPEG/BMP/WAV/AU，遇到渐进式 JPEG 或大文件会静默失败；真正的替代是 stegseek（复用 steghide 的格式但把口令爆破做到秒级）与 jsteg 类 DCT 工具。2023 年后的题若给 `steghide` 提示，先 `steghide info` 看有没有嵌入，再上 `stegseek` + rockyou，别手写循环。
- **L2｜Pillow 10+ 的 API 清理**：已失效（针对旧脚本）。Pillow 10（2023-07）移除了 `Image.ANTIALIAS`、`Image.LINEAR`、`Image.CUBIC` 等常量别名，本文差分示例里若写 `img.resize(..., Image.ANTIALIAS)` 会直接抛 `AttributeError`；统一改成 `Image.Resampling.LANCZOS`。同一版本还收紧了 `ImageChops` 对模式不一致的处理，差分前两边都 `.convert("RGB")` 最省事。
- **L3｜FFmpeg 6/7 的 `-vsync` 弃用**：窗口收窄。`-vsync 0` 从 FFmpeg 5.1 起被标记弃用，6/7 仍接受但告警，7.x 的部分构建里会直接报未知选项；本文抽帧命令要改成 `-fps_mode passthrough`，`-dump_attachment:t ""` 与 `select='gt(scene,0.3)'` 的写法不变。判据是抽出的帧数与 `ffprobe -count_frames` 对得上，而不是靠默认帧率猜。
- **L3｜发行版打包的编码器缺口**：条件可用。2023 年后的 Debian/Ubuntu 镜像里 `sox` 常不带 MP3/Opus 支持（专利与依赖原因），`ffmpeg` 也可能被裁到只剩基础解码器；本文音频分支依赖的 `sox ... spectrogram` 与 `multimon-ng` 需要 libsox-fmt-all 与 22050 Hz 输入，先 `sox --i -a` 与 `ffmpeg -decoders | grep -i opus` 探一次能力，再决定用哪条链。
- **L4｜题型从单层隐写转向多容器嵌套**：仍然成立但重心变化。2019 年前多是「一张 PNG 藏 LSB」，2023 年后更常见「PNG 尾接 ZIP、ZIP 注释里放 base64、解出来再是一层 PDF 增量更新」，本文「双层容器」与「PDF 多版本与图层」两节的判据价值高于任何单点工具；遇到多 `%%EOF` 先按偏移切历史版本，比直接 `qpdf --decrypt` 更快命中。
- **验证**：`exiftool -ver` 应 ≥13、`python3 -c "import PIL;print(PIL.__version__)"` 应 ≥10、`binwalk --help` 里确认 `-e` 是否仍存在，三条一起判；再拿一张已知正常的 PNG 跑 `pngcheck -v` 与 `zsteg -a` 应无报错，随后对本文的宽高修复脚本喂一张 CRC 正确的图，能原样解出宽高才算工具链在当前机器上完整。

## 攻击链与解题流程

### Step 1：基线指纹

```bash
file artifact; wc -c artifact; xxd artifact | head -4
exiftool -a -u -g1 artifact | head -80
strings -n 6 artifact | head -40
```

记录三件事：真实类型、尾部是否有非本格式数据、元数据里最可疑的一条。此步不做隐写猜测。

### Step 2：结构与元数据扫描

```bash
binwalk artifact | head -40
binwalk -e artifact
zsteg -a artifact 2>/dev/null | head -40     # 仅 PNG/BMP
```

`binwalk` 的偏移就是后续 `dd` 的依据；`zsteg` 输出里出现可打印长串或 `flag{` 就直接命中，不要继续扫全部组合。

### Step 3：图像分支

1. `pngcheck -v` 看 chunk 与 CRC；异常先修，再谈隐写。
2. `zsteg -a` 全通道全位平面；命中后用 `-E "b1,rgb,lsb,xy"` 复现单条规则，确认不是误报。
3. `exiftool` 抽缩略图/注释；与主图做差分。
4. 都不中 → 试 `steghide`（若有密码提示）、`stegseek`、`jsteg`、盲水印。
5. 仍不中 → 回到结构层：多个 `IDAT`、私有 chunk、`acTL`（APNG）、尾部追加。

### Step 4：音视频分支

音频按"听 → 频谱 → 采样"推进：先 `sox reverse` 与 `tempo`，再出频谱图，最后才写 LSB 脚本（多数题在前两步结束）。视频先 `ffprobe` 看轨道与 tag，再 `-dump_attachment`，最后抽帧差分。

### Step 5：文档与压缩包分支

PDF 走"解流 → 找对象 → 抽附件"；OOXML 走"解压 → grep XML"；ZIP 走"验伪加密 → 看注释/追加 → 爆破或已知明文"。遇到加密文档先确认是"真加密"还是"标志位加密"。

### Step 6：雕刻、修复与验证

切出来的产物必须回验：图片能被解码器完整打开、CRC 正确、尺寸与文件长度自洽。修复后再跑一遍 `binwalk`，确认没有二级嵌套。

## 常见变体与绕过

- **双层容器**：PNG 尾部接 ZIP，或 ZIP 注释里放 base64。修完第一层要重新 `file`。
- **宽高被改小**：只改高度时图像仍可解码但被截断；用 CRC 或 `IDAT` 解压长度反推。
- **CRC 被同步改掉**：CRC 不再可信，改看 `zlib.decompress` 的报错位置与 `IDAT` 长度。
- **调色板隐写**：GIF/PNG-8 的索引位，`zsteg` 可能漏；先 `convert x.gif -depth 8 rgb:x.rgb` 再取位。
- **盲水印**：DWT/DCT 域，肉眼不可见，需 `blind_watermark` 库并用原图解码。
- **频谱图被重采样**：高频文字在 44.1k→22.05k 后消失，按原始采样率重读。
- **反向/变速音频**：`sox reverse`、`tempo 0.5`；摩斯电码适合看包络而不是听。
- **PDF 多版本与图层**：增量更新保留旧内容，按 `%%EOF` 切历史版本；`/OCProperties` 里把 `OFF` 改 `ON`。
- **Office 隐藏工作表**：`workbook.xml` 的 `state="hidden"`，或 `veryHidden`。
- **伪加密变体**：只改本地头或只改中央目录，两处不一致时表现为"能列出、不能解压"。
- **ZIP 条目重名**：解压器以后者为准，需按中央目录逐条 `dd`。
- **损坏头伪装**：把 `PK` 改字节或整体 XOR，需要先嗅探熵与可打印比例。

## 工具与脚本模板

```bash
# 一键通用扫描
file a && exiftool -a -u -g1 a && binwalk a && strings -n 6 a | head
# 图片
zsteg -a img.png | head -50
zsteg -E "b1,rgb,lsb,xy" img.png | head
pngcheck -vt img.png
steghide extract -sf img.jpg -p ''
stegseek img.jpg rockyou.txt
# 音频
sox a.wav -n spectrogram -X 400 -Y 1024 -o spec.png
sox a.wav rev.wav reverse
multimon-ng -a DTMF -t wav a.wav
# 视频
ffprobe -v error -show_format -show_streams -of json v.mp4
ffmpeg -i v.mp4 -vsync 0 f/%05d.png
ffmpeg -dump_attachment:t "" -i v.mkv
# 文档
pdfdetach -saveall d.pdf
qpdf --qdf --object-streams=disable d.pdf d.qdf.pdf
unzip -o d.docx -d dx && grep -rn 'flag' dx/
# 雕刻
binwalk -e blob.bin
foremost -t all -i disk.img -o out/
```

PNG 私有 chunk 抽取（顺带打印文本 chunk）：

```python
import struct, zlib
d = open('img.png','rb').read(); i = 8
while i + 8 <= len(d):
    ln, typ = struct.unpack('>I4s', d[i:i+8]); data = d[i+8:i+8+ln]
    if typ in (b'tEXt', b'iTXt'): print(typ, data)
    if typ == b'zTXt': print('zTXt', zlib.decompress(data.split(b'\x00',1)[1]))
    if typ not in (b'IHDR', b'IDAT', b'IEND', b'PLTE', b'tRNS'): print('extra', typ, ln)
    i += 12 + ln
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| `zsteg` 全是乱码 | 扫到了正常图像的高位平面 | 只信 `b1`–`b4` + 单一通道；用 `-E` 复现 |
| 修完宽高图仍花 | 只改了 IHDR，没重算 CRC | 解析 chunk 后用 `zlib.crc32` 重写 |
| `unzip` 报 unsupported | 本地头与中央目录 flag 不一致 | 两处都清 bit0；再试 `7z x` |
| PDF 抽不出附件 | 对象在压缩对象流里 | `qpdf --qdf --object-streams=disable` 后再找 |
| `pdftotext` 无输出 | 扫描件/纯图，或白字被裁 | `pdfimages -all` 提图后 OCR |
| 频谱图看不到字 | 采样率或 FFT 窗口不合适 | 用 `sox -X 800 -Y 2048` 提高时间分辨率 |
| `multimon-ng` 无输出 | 采样率非 22050/8000 或非 wav | 先 `sox a.wav -r 22050 b.wav` 归一化 |
| 抽帧后差分全黑 | 帧未对齐或有压缩噪声 | 对齐关键帧，差分后 `point(lambda v: v*32)` |
| 雕刻出的文件打不开 | 起点偏移差几字节 | `grep -abo` 精确偏移，`dd` 时 `bs=1` |
| steghide 报密码错 | 空口令不是真空串 | 试空串、`-p ''`、以及题目给的口令 |

验证顺序：结构正确（能被标准解析器读）→ 内容完整（长度/CRC/帧数自洽）→ 语义正确（flag 格式匹配）。三步都过再提交，避免"看起来像"的误报。

## 进阶方向

- DCT/DWT 域隐写与盲水印（`blind_watermark`、OpenStego），需要原图做对照。
- 深度学习隐写分析（StegExpose、SRNet）适合判断"有没有藏"而不是"藏了什么"。
- 真实取证链：镜像 → 分区 → 文件系统 → 雕刻；与 `forensics-agent` 的分工在"是否含原始 PCAP"。
- 媒体格式深挖：MP4 box、MKV EBML、TIFF IFD 链，都是可编程解析的结构。
- 编码链衔接：本文件只负责"取出隐藏字节"，后续 base32/base85/自定义编码见 `knowledge/encodings.md`。

## 参考来源

- [ExifTool 官方文档](https://exiftool.org/) — 访问于 2026-11-28
- [Binwalk (ReFirmLabs)](https://github.com/ReFirmLabs/binwalk) — 访问于 2026-11-28
- [zsteg](https://github.com/zed-0xff/zsteg) — 访问于 2026-11-28
- [steghide](https://steghide.sourceforge.net/) — 访问于 2026-11-28
- [stegseek](https://github.com/RickdeJager/stegseek) — 访问于 2026-11-28
- [SoX 官方站点](https://sox.sourceforge.net/) — 访问于 2026-11-28
- [FFmpeg 滤波器文档](https://ffmpeg.org/ffmpeg-filters.html) — 访问于 2026-11-28
- [multimon-ng](https://github.com/EliasOenal/multimon-ng) — 访问于 2026-11-28
- [qpdf 文档](https://qpdf.readthedocs.io/) — 访问于 2026-11-28
- [Didier Stevens PDF Tools](https://blog.didierstevens.com/programs/pdf-tools/) — 访问于 2026-11-28
- [oletools](https://github.com/decalage2/oletools) — 访问于 2026-11-28
- [bkcrack](https://github.com/kimci86/bkcrack) — 访问于 2026-11-28
