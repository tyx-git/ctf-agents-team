---
title: "CTF Forensics - 文件雕复与碎片重组"
categories: ["forensics"]
topics:
  - "常见文件头尾签名与内部结构校验"
  - "binwalk/foremost/scalpel/photorec 的能力边界与参数"
  - "内嵌 zlib/deflate/gzip 流的识别与递归解包"
  - "碎片文件的顺序推断（簇链、时间戳、内容评分）"
  - "MP4 moov/mdat 与 JPEG EOI 的结构修复"
  - "carving 假阳性剔除、哈希校验与时间线回填"
signals:
  - "镜像里 grep 到 FF D8 FF 或 89 50 4E 47 开头的数据块"
  - "binwalk 输出十几个偏移，foremost 却只产出一个文件"
  - "file 命令把整块判为 data，但指定偏移处是已知 magic"
  - "PNG 缺 IEND 或 JPEG 缺 FF D9，解码器报 unexpected end of file"
  - "mp4 只能播前几秒，ffmpeg 报 moov atom not found"
  - "ZIP 头为 50 4B 03 04，但 EOCD（50 4B 05 06）缺失或相对偏移对不上"
  - "数据块中出现 78 9C / 78 DA 且 (CMF*256+FLG) % 31 == 0"
  - "同一偏移被多个签名命中（EXIF 缩略图、嵌套压缩包）"
load_when: "拿到磁盘镜像、内存转储或裸数据块，需要按签名恢复文件、修复损坏容器或判断碎片顺序时加载本文"
---

# CTF Forensics - 文件雕复与碎片重组

> **适用版本**：binwalk 2.3–3.x（v3 为 Rust 重写）、foremost 1.5.7、scalpel 2.1、testdisk/photorec 7.1–7.2、SleuthKit 4.11+、ffmpeg 6–7、exiftool 12–13
> **最后更新**：2026-12-13
> **覆盖**：签名表与内部校验、四类 carving 工具边界、压缩流递归、碎片排序、moov/EOI 修复、假阳性剔除与时间线
> **参考**：binwalk、foremost、scalpel、PhotoRec 官方文档、ISO/IEC 10918（JPEG）、ISO/IEC 15948（PNG）、ISO/IEC 14496-12（MP4）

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

carving 的本质是「在无元数据的数据流里，用结构自洽性还原文件」。判断能不能做，先看三件事：有没有可用的头/尾签名、内部长度字段是否自洽、能不能用解码器闭环验证。三者缺一，恢复出来的多半是碎片。

**判读（看到 X 说明 Y）**

- 偏移处出现 `FF D8 FF` 且后接 `E0`/`E1`（APP0/APP1），说明是 JPEG 起点；`E1` 还意味着可能带 EXIF 缩略图，后面会多出一个小 JPEG。
- 出现 `89 50 4E 47 0D 0A 1A 0A` 说明是 PNG；PNG 的每个 chunk 自带长度与 CRC，是最容易做结构校验的格式。
- 出现 `%PDF-` 且文件尾有 `%%EOF`，说明 PDF 完整；PDF 的 `startxref` 是绝对偏移，能反推文件头部位置。
- 出现 `50 4B 03 04` 说明是 ZIP 系（含 docx/xlsx/pptx/jar/apk），真正判断完整性要看 `50 4B 05 06`（EOCD）是否存在。
- 出现 `D0 CF 11 E0 A1 B1 1A E1` 说明是老式 OLE 复合文档（doc/xls/ppt/msg），不是 ZIP 系 Office。
- 出现 `4D 5A` 且 `e_lfanew` 偏移处为 `50 45 00 00`，说明是可执行 PE；两者间距异常说明头被改过。
- 出现 `1F 8B 08` 说明是 gzip，末尾 8 字节是 CRC32 + ISIZE，可用来验证解压结果。
- 出现 `78 01/78 9C/78 DA` 且 `(CMF*256+FLG) % 31 == 0`，说明是 zlib 流；这不是文件而是流，需要知道结束位置。
- 出现 `37 7A BC AF 27 1C` 说明是 7z，头部自带 NextHeaderOffset，能直接算出总长。
- 文件能被 `file` 认出但 `ffprobe`/`pngcheck` 报错，说明头完好而尾损坏，属于「可修」而非「无解」。
- 同一偏移处同时命中 JPEG 与 EXIF 缩略图，说明是嵌套而不是两个文件；缩略图通常只有几 KB。
- 高熵（>7.5）且无已知 magic，说明是加密或已压缩数据，carving 只能靠长度字段而不能靠签名。

**决策（看到 X → 下一步做什么）**

- 有完整头尾且格式自带 CRC/长度 → 直接按签名切块，用解码器验证，不必做碎片重排。
- 只有尾没有头 → 用尾部结构反推：ZIP 从 EOCD 的 central directory 反查 local header 偏移，PDF 从 `startxref` 反查。
- 头尾都有但中间断裂 → 判定为碎片化，转去按簇链/时间戳/内容评分排序。
- 熵接近 8 且无 magic → 先确认是不是加密容器（LUKS/BitLocker/VeraCrypt 头），不要浪费时间 carving。
- 同一文件被检出多次 → 去重：按 SHA-256 分组，保留最大且能完整解码的那个。
- 镜像有分区表 → 先用 `mmls` 定位分区，再在分区内 carving；直接在整盘上扫会引入大量假阳性。

**补测清单（按序执行，命中即停）**

1. `file -k image.dd` 与 `xxd -l 64 image.dd` —— 确认是整盘、分区还是单个文件系统。
2. `binwalk image.dd | head -n 40` —— 快速拿到候选偏移与类型分布。
3. `binwalk -E image.dd` —— 看熵曲线，定位压缩/加密区段与明文区段的分界。
4. `foremost -T -t all -i image.dd -o out` —— 做一遍保守 carving，拿到可信集合。
5. `photorec /d out /cmd image.dd search` —— 换引擎再跑一次，比对差异集合。
6. `mmls`/`fls -r` —— 有文件系统时优先用元数据恢复，carving 只作补充。

## 核心知识点

### 常见容器的头尾签名与结构判据

签名只是入口，真正决定能否恢复的是「内部长度字段是否自洽」。下表列出 CTF 高频格式的可用判据。

| 类型 | 头（hex） | 尾/结束判据 | 可校验结构 |
| --- | --- | --- | --- |
| JPEG | `FF D8 FF` | `FF D9`（EOI） | 段长度、SOS 后熵编码 |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `49 45 4E 44 AE 42 60 82` | 每 chunk 长度 + CRC32 |
| GIF | `47 49 46 38 39 61` | `3B`（trailer） | 块长度 |
| PDF | `25 50 44 46 2D` | `25 25 45 4F 46` | xref 偏移、对象号 |
| ZIP | `50 4B 03 04` | `50 4B 05 06`（EOCD） | local header 尺寸、CRC |
| OLE | `D0 CF 11 E0 A1 B1 1A E1` | 扇区链结束 | FAT/SAT 链 |
| PE | `4D 5A` | 节表结束 | `e_lfanew` → `PE\0\0` |
| gzip | `1F 8B 08` | CRC32 + ISIZE | 解压长度 |
| bzip2 | `42 5A 68` | `17 72 45 38 50 90` | 块 CRC |
| 7z | `37 7A BC AF 27 1C` | NextHeaderOffset | 头部长度字段 |
| ELF | `7F 45 4C 46` | 节头表 | `e_shoff`/`e_phoff` |
| SQLite | `SQLite format 3\0` | 页对齐 | 页大小 @16、页数 @28 |
| MP4 | 偏移 4 处 `66 74 79 70` | `moov` 盒完整 | box size 链 |
| RIFF | `52 49 46 46` | 偏移 4 的长度字段 | WAV/AVI 子块 |

- PNG 的 IEND chunk 是 `00 00 00 00` + `49 45 4E 44` + CRC `AE 42 60 82`，缺 CRC 的 IEND 是人为截断的典型痕迹。
- JPEG 的 EOI `FF D9` 在熵编码数据里可能偶然出现，必须靠前面的 SOF/SOS 结构确认，不能只靠搜 `FF D9`。
- ZIP 的 EOCD 里 `central directory offset` 与 `central directory size` 是绝对偏移，文件被搬动过就对不上，这是判断「是否被拼接」的核心。
- 7z 头 32 字节内含 NextHeaderOffset/NextHeaderSize，能精确算出文件总长，是最不怕截断的格式之一。
- SQLite 的页大小在偏移 16（大端 2 字节），页数在偏移 28；两者相乘即文件大小，可直接校验。
- MP4 的 box 链从偏移 0 开始，`size` 为 0 表示「一直到文件尾」，这种 box 出现在中间基本可以判定文件被截断。

### binwalk / foremost / scalpel / photorec 的能力边界

- binwalk 是**签名扫描器**，不做重排：它告诉你「偏移 X 处像 JPEG」，不保证切出来的文件能打开。
- binwalk v3 用 Rust 重写，默认拒绝以 root 解包，需显式 `--run-as=root`；v2 为 Python 实现，两者输出格式略有差异。
- `binwalk -e` 只解它能识别的容器（zip/gzip/cpio 等），`-M`（matryoshka）递归解嵌套，`-d` 限制递归深度，`-E` 画熵曲线，`-A` 扫可执行 opcode。
- foremost 按配置文件里的 header/footer 顺序**流式**扫描，内存占用小、速度快，但不支持碎片重排，也不解析文件系统。
- foremost 的 `-t` 指定类型（`jpg,png,pdf,zip,ole,exe,all`），`-T` 生成带时间戳的审计文件，`-c` 指定自定义签名。
- foremost 默认只信任「header 出现后遇到的第一个 footer」，所以嵌套/多 footer 场景容易切短——这是它和 scalpel 的主要差异之一。
- scalpel 是 foremost 的重写，配置在 `/etc/scalpel/scalpel.conf`，默认所有类型都被注释掉，必须先取消注释才生效。
- scalpel 支持 `maxsize` 与 `header/footer` 的反向匹配（`footer` 可为空表示到文件尾），内存占用比 foremost 更低。
- photorec 属于 testdisk 包，既能按签名也能参考文件系统结构；支持 500+ 格式，恢复能力通常强于纯签名工具。
- photorec 的批处理语法：`photorec /d out /cmd image.dd search`，加 `/log` 生成恢复日志；它会把碎片按「连续簇」假设拼接，不保证顺序。
- `mmls`/`fls`/`icat`（SleuthKit）走元数据路线，能恢复簇链完整的已删除文件，比 carving 精确得多；先元数据、后 carving 是正确顺序。
- 判据：如果 `fls` 能看到文件名与 inode，就**不要**用 foremost，直接 `icat` 导出。

```bash
# 1) 先看清镜像结构
mmls disk.dd
fls -r -o 2048 disk.dd | head -n 20

# 2) 元数据可用时优先恢复
icat -o 2048 disk.dd 128 > recovered_128.bin

# 3) 元数据不可用时才 carving
binwalk -E -l 64 disk.dd
binwalk -e -M -d 2 disk.dd
foremost -T -t all -i disk.dd -o out_foremost
scalpel -c /etc/scalpel/scalpel.conf -o out_scalpel disk.dd
photorec /log /d out_photorec /cmd disk.dd search
```

### 压缩流内嵌与递归识别

- zlib 头 2 字节：CMF 低 4 位为 8（deflate），`(CMF*256 + FLG) % 31 == 0` 是硬性校验；常见组合 `78 01`（最快）、`78 9C`（默认）、`78 DA`（最优）。
- FLG 的第 5 位（`0x20`）表示带 FDICT，此时头后还有 4 字节字典 id，直接从下一字节解压会失败。
- gzip 头 `1F 8B 08` 后是 FLG（`0x08` 表示带 FNAME，尾部有以 `\0` 结尾的原文件名）、MTIME(4)、XFL、OS；末尾 8 字节是 CRC32 + ISIZE。
- 裸 deflate 没有头，只能靠「尝试解压是否成功」判断，Python 用 `zlib.decompressobj(-15)`，不是 15。
- PNG 的 IDAT 是多个 chunk 的 zlib 流拼接：要先把所有 IDAT 的 data 按顺序连起来，再整体 inflate 一次。
- ZIP 的每个条目独立 deflate，条目边界由 local header 的 compressed size 决定；数据描述符（bit 3 置位）时尺寸在数据之后。
- 递归解包必须限制深度与输出体积，否则遇到 zip bomb 会把磁盘写满；`binwalk -d 2` 加 `-l` 是基本防线。
- 判据：解出来的字节熵骤降到 4 以下且出现 `%PDF-`/`PK\x03\x04`，说明命中了一层容器。

```python
import zlib
def try_inflate(buf, off):
    for wbits in (15, -15, 31):        # zlib 头 / 裸 deflate / gzip 头
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(buf[off:off + (1 << 20)])
        except zlib.error:
            continue
        if len(out) > 64:
            # unused_data 非空表示流已正常结束，可据此精确算出结束偏移
            return wbits, len(out), len(d.unused_data), len(d.unconsumed_tail)
    return None
```

### 碎片文件的顺序推断

- **元数据优先**：NTFS 的 `$MFT` data run 列表、ext4 的 extent 树、FAT 的簇链，直接给出物理顺序，不需要猜。
- NTFS data run 头部 1 字节：低 4 位是长度字段字节数，高 4 位是偏移字段字节数；偏移是相对上一个 run 的**有符号**差值。
- ext4 extent 结构里 `ee_block` 是逻辑块号，`ee_start_hi/lo` 是物理块号；按 `ee_block` 排序即得逻辑顺序。
- FAT 的簇链从目录项的起始簇开始，沿 FAT 表跳转，`0x0FFFFFFF` 为结束标记。
- **时间戳辅助**：同一文件被拆分写入时，各碎片的 MFT 修改时间通常单调递增；但被复制/恢复过就会失真，只能作弱证据。
- **内容评分**：JPEG 的 restart marker（`FF D0`–`FF D7`）按 MCU 行递增，出现顺序错乱说明碎片乱序；可用「相邻块解码不报错」作为评分函数。
- **结构自洽**：ZIP local header 里的 filename length 与 extra length 必须让下一个 header 落在合理位置；PDF 的对象号通常递增；MP4 的 box size 必须刚好衔接。
- 实践算法：把候选块两两计算「尾部 k 字节与头部 k 字节」的兼容分，再做贪心或匈牙利匹配，最后用解码器闭环验证。
- 判据：重排后 `pngcheck` 通过、`ffprobe` 能读出完整时长，才算排序正确；只靠「看起来像」不算。
- 判据：同一文件的碎片物理簇号若不连续，`filefrag -v` / `istat` 能直接给出真实顺序，优先用它而不是猜。

### MP4 的 moov/mdat 与 JPEG 的 EOI 修复

- MP4 由 box 组成：`size(4) + type(4)`，`size==1` 时后跟 8 字节 largesize，`size==0` 表示延伸到文件尾。
- `ftyp` 必在偏移 4；`moov` 含 `mvhd`/`trak`/`stbl`，其中 `stco`（32 位）或 `co64`（64 位）记录每个 chunk 的**绝对文件偏移**。
- 只要 `mdat` 被移动过，`stco` 里的偏移全部失效，表现为能解析但花屏/黑屏；修复方式是按位移量统一加 delta。
- `moov` 在文件尾部且文件被截断 → `ffmpeg` 报 `moov atom not found`；用同源参考文件的 moov 重建（`untrunc` 就是干这个）。
- `untrunc` 需要「同一设备、同一编码参数」录制的健康样本，本质是把参考 moov 的 sample 表套到损坏文件上。
- 判据：`ffprobe -v error -show_format broken.mp4` 能出版本号但 `-show_streams` 为空，说明 moov 缺失而非数据缺失。
- JPEG 的 EOI 缺失只需在末尾追加 `FF D9`，绝大多数解码器容忍；但若中间 SOS 后数据本身被截断，只能得到半张图。
- 渐进式 JPEG（SOF2 `FF C2`）有多轮 scan，每轮都以 SOS 开始，**不要**在第一个 SOS 后就判定文件结束。
- PNG 缺 IEND 可补 `00 00 00 00 49 45 4E 44 AE 42 60 82`；若 IDAT 的 CRC 错，`pngcheck -v` 会指出具体 chunk，可单独重算 CRC。
- 判据：`ffmpeg -v error -i fixed.mp4 -f null -` 无报错且时长达标，才算修复成功。

### 假阳性剔除

- 随机数据里出现 `FF D8 FF` 的概率约为 1/16777216，1 GB 镜像里期望命中约 60 次——签名命中本身几乎不构成证据。
- 最小尺寸过滤：小于 1 KB 的「JPEG」、小于 100 字节的「PDF」基本都是噪声。
- 熵过滤：解密/压缩块熵接近 8，明文段熵 3–6；对同一候选块两端做熵差，能剔掉跨界误判。
- 结构校验：PNG 的 chunk 长度累加必须等于文件长度；ZIP 的 EOCD 必须位于末尾 64 KB 内；PDF 必须有 `startxref`。
- 解码校验：`PIL.Image.open().verify()`、`pngcheck`、`ffprobe`、`file` 四者至少两者通过。
- 去重：嵌套 EXIF 缩略图会让同一区域产出两个 JPEG，按「包含关系 + 尺寸」保留外层。
- 交叉验证：同一偏移被两种签名同时命中，多半是巧合；优先选能完整解码的那个。
- 判据：`file` 输出 `data` 而解码器能打开，说明签名被破坏，应记入「需修头」而非「假阳性」。

### 哈希校验与时间线回填

- 每个恢复文件立即算 `sha256`，与题目给定哈希、IOC 列表、NSRL 白名单比对，这是「是否找对文件」最快的判据。
- `exiftool` 读内嵌时间：`DateTimeOriginal`（0x9003）、`CreateDate`（0x9004）、`OffsetTimeOriginal`（0x9011）；注意 EXIF 时间通常无时区。
- 文件系统时间：NTFS 的 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 两套时间戳，恢复后要交叉看是否被伪造。
- ext4 的 inode 有 atime/mtime/ctime/crtime 四个时间，`istat` 可直接读出，crtime 对判断创建顺序很有用。
- 时间线工具：`log2timeline.py` 产出 plaso 存储，`psort.py -o l2tcsv` 导出 CSV；小样本直接用 `mactime`。
- 回填逻辑：以文件系统时间为骨架，把恢复文件的内部时间（EXIF/PDF CreationDate）挂上去，两者不一致处就是重点。
- 判据：哈希与题目一致 + 内部时间落在文件系统时间窗内 + 能完整解码，三者同时满足才算证据闭环。

## 攻击链与解题流程

### Step 1：确认镜像边界与可用元数据

**目的**：决定走「元数据恢复」还是「签名 carving」，这一步选错会让后面全部白做。
**命令**：

```bash
file -k disk.dd
mmls disk.dd
fls -r -o 2048 disk.dd | head -n 40
```

**失败分支**：`mmls` 报无效分区表时，说明是裸文件系统或已损坏的分区表；用 `fsstat -o 0 disk.dd` 逐偏移试探，或 `testdisk` 做分区表重建后再 `fls`。

### Step 2：签名扫描与候选清单

**目的**：拿到「哪些偏移像什么」的完整清单，作为后续修复的输入。
**命令**：

```bash
binwalk -l 128 disk.dd > binwalk.txt
binwalk -E disk.dd | sort -k3 -n | tail -n 20
foremost -T -t all -i disk.dd -o out_foremost
scalpel -c ./scalpel.conf -o out_scalpel disk.dd
```

**失败分支**：若 binwalk 输出为空但 `xxd` 能看到 magic，说明签名库不含该格式；改用自定义签名（foremost `-c`）或直接写脚本扫。若 foremost 一个文件都不出，检查 `foremost.conf` 里该类型是否被注释。

### Step 3：结构修复

**目的**：把「切出来但打不开」的候选变成「能解码」的文件。
**命令**：

```bash
printf '\xff\xd9' >> broken.jpg          # 补 JPEG EOI
ffprobe -v error -show_streams broken.mp4
untrunc reference.mp4 broken.mp4
pngcheck -v broken.png
```

**失败分支**：补尾后仍报错，说明头部也损坏；用 `jpeginfo -c` 定位损坏的段，或从同源健康文件复制 SOI/APP0 段。MP4 无参考样本时，只能从 `mdat` 起始偏移与 `stsz` 记录反推，成本很高，优先找题目给的第二个文件。

### Step 4：碎片重排与解码闭环

**目的**：解决「头尾都在、中间乱序」的情况，这是本类题真正的难点。
**命令**：

```bash
filefrag -v recovered.bin        # ext4 物理块顺序
istat -o 2048 disk.dd 128        # NTFS/inode 属性
ffmpeg -v error -i candidate.mp4 -f null -   # 用解码器做最终裁判
```

**失败分支**：无元数据可依时，用内容评分脚本对候选块做贪心拼接，每拼一块就用局部解码器验一次；若始终无法闭环，退化为「按时间戳排序 + 人工看图像连续性」，并在结论里标注不确定性。

### Step 5：哈希、时间线与结论固化

**目的**：证明恢复的文件确实来自该镜像，并把时间线补齐以便回答题目问题。
**命令**：

```bash
sha256sum out_foremost/* out_scalpel/* | sort -k1 | uniq -w64 -d
exiftool -time:all -G1 recovered.jpg
log2timeline.py --status_view none timeline.plaso disk.dd
psort.py -o l2tcsv -w timeline.csv timeline.plaso
```

**失败分支**：若哈希集合里出现大量重复，说明多引擎重复产出，按 SHA-256 去重后再统计；若时间线为空，检查 plaso 是否支持该文件系统，改用 `mactime -b bodyfile`。

## 常见变体与绕过

- **文件头被擦除**：头几个字节被 0 覆盖；判据是偏移 +4 处仍符合格式内部结构（如 PNG 的 IHDR 长度 `00 00 00 0D`），靠内部字段反推而非签名。
- **只剩尾部**：判据是末尾存在 EOCD/`%%EOF`；从 central directory 的 `relative offset of local header` 反推文件起点。
- **ZIP 伪加密**：general purpose bit flag 的 bit0 置位但 local 与 central 不一致；判据是 `unzip -l` 能列目录却要密码，改 flag 字节即可。
- **分卷压缩**：判据是存在 `.z01`/`.r00` 或 ZIP 的 `PK\x07\x08` 分卷标记；必须按卷号顺序拼接后再解。
- **嵌套压缩包**：判据是解出的第一层里出现新的 `PK\x03\x04`；用 `binwalk -M -d 2` 递归，注意深度限制。
- **slack space 残留**：判据是文件逻辑大小与簇大小不成整数倍，尾部空隙里有旧文件片段；按簇边界切出后再 carving。
- **字节序反转的魔数**：判据是 `D8 FF` 而非 `FF D8`；多见于大端设备或位图数据被误存，需整体 swap 后再扫。
- **加密容器**：判据是熵 > 7.9 且头部为 LUKS/BitLocker 特征；此时只能找密钥文件，carving 无效。
- **视频 moov 缺失**：判据是 `ffprobe` 无 stream 但有 `mdat`；用 `untrunc` + 同源样本重建。
- **两文件簇交错**：判据是同一段物理区间出现两种互斥结构（JPEG 熵编码与 ZIP deflate 交替）；按簇边界拆分后分别拼接。
- **数据库 WAL 碎片**：判据是出现 `SQLite format 3` 但页内记录跨界；用 WAL 文件回放而非 carving。

## 工具与脚本模板

- `binwalk -e -M -d 2 -l 64 image.dd`：递归解包，`-d` 限深度、`-l` 限输出量，防 zip bomb。
- `binwalk -E image.dd`：熵曲线，快速定位压缩/加密区段与明文边界。
- `foremost -T -t jpg,pdf,zip -i image.dd -o out`：按类型保守扫描，`-T` 产出审计文件。
- `scalpel -c ./scalpel.conf -o out image.dd`：需先取消配置里的注释，`maxsize` 建议按题型设置。
- `photorec /log /d out /cmd image.dd search`：换引擎复核，恢复率通常更高但假阳性也更多。
- `mmls` / `fls -r -o <offset>` / `icat -o <offset> <inode>`：SleuthKit 三件套，元数据路线首选。
- `ddrescue -d -r3 src.img dst.img mapfile`：先做可靠镜像再分析，避免直接对原盘操作。
- `ewfmount evidence.E01 /mnt/ewf`：挂载 EWF 容器后按普通镜像处理。
- `file -k` / `xxd` / `strings -n 8`：快速判型与定位可读片段。
- `pngcheck -v` / `jpeginfo -c` / `ffprobe`：格式级校验器，作为 carving 结果的裁判。
- `untrunc reference.mp4 broken.mp4`：用同源样本重建 moov。
- `exiftool -time:all -G1`：读内嵌时间，回填时间线的关键输入。
- `testdisk` / `photorec`：分区表与文件系统级恢复，和 SleuthKit 互补。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。用途：签名扫描 + zlib 流探测 + 候选长度估计
import re, sys, zlib

SIGS = {
    "jpeg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "png":  (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    "pdf":  (b"%PDF-", b"%%EOF"),
    "zip":  (b"PK\x03\x04", b"PK\x05\x06"),
    "gz":   (b"\x1f\x8b\x08", None),
}

def scan(buf):
    for name, (head, tail) in SIGS.items():
        for m in re.finditer(re.escape(head), buf):
            start = m.start()
            end = buf.find(tail, start) if tail else -1
            if end != -1:
                yield name, start, end + len(tail)
            elif tail is None:
                d = zlib.decompressobj(31)      # 31 = gzip 容器
                try:
                    out = d.decompress(buf[start:start + (1 << 20)])
                    yield name, start, start + (1 << 20) - len(d.unused_data)
                except zlib.error:
                    continue

for name, start, end in scan(open(sys.argv[1], "rb").read()):
    print(f"{name:5s} off=0x{start:08x} len={end - start}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 切出的 JPEG 只有上半张 | 熵编码数据被截断，EOI 是后补的 | 检查 `ffprobe`/`jpeginfo` 报错位置，别把补尾当完整 |
| PNG 能显示但 CRC 报错 | IDAT 数据被改过或拼接错位 | `pngcheck -v` 定位 chunk，重算 CRC 或按 chunk 边界重拼 |
| ZIP 能列出目录却解压失败 | EOCD 偏移与实际不符（文件被拼接） | 用 central directory 里的偏移重建 local header 位置 |
| 同一文件出现五六份 | 多引擎重复产出 + EXIF 缩略图 | 按 SHA-256 去重，再按包含关系去掉缩略图 |
| mp4 修复后仍花屏 | `stco` 偏移没随 `mdat` 位移调整 | 计算 delta 后批量重写 chunk offset |
| 恢复的文件哈希对不上题目 | 截断或少拼了尾部簇 | 用簇对齐补齐到簇大小整数倍后再算 |
| 时间线整体偏移 8 小时 | EXIF 无时区而文件系统是 UTC | 统一换算到 UTC，并在结论里写明假设 |
| 熵曲线平坦但解不出 | 数据被异或/加密但熵未升高 | 试常见单字节异或与已知明文头对比 |

- 验证：`pngcheck -v`、`ffprobe -v error`、`PIL.Image.verify()` 至少两个通过，才算文件「可用」。
- 验证：恢复文件 SHA-256 与题目给定值一致，或与 IOC 列表命中，才算「找对了文件」。
- 验证：碎片排序结论必须能通过解码器闭环（完整时长/完整图像），不能只靠字节相似度。
- 验证：时间线回填后，内嵌时间应落在文件系统时间窗内，否则说明文件来自别处。
- 验证：同一候选若被两种签名命中，需给出选择理由（能解码/尺寸更大/结构自洽），否则记为不确定。

## 进阶方向

- 实现一个基于「边界兼容分 + 动态规划」的碎片重排器，用 JPEG restart interval 与 ZIP 长度字段做评分函数，并量化恢复率。
- 对比 binwalk/foremost/scalpel/photorec 在同一数据集上的召回与假阳性，给出按题型选工具的决策表。
- 研究 Btrfs/ZFS 的 CoW 特性对 carving 的影响：同一逻辑块可能有多个历史副本，如何枚举与择优。
- 复现 ZIP 伪加密的三种变体（local/central 不一致、bit3 数据描述符、AES 加密标记 0x9901），给出统一的判据脚本。
- 测量 `untrunc` 对参考样本的敏感度：改变分辨率/码率后 moov 重建的成功率曲线。
- 把哈希去重与时间线回填做成流水线，输出「文件 → 哈希 → 内嵌时间 → 文件系统时间」四列对照表。

## 参考来源

- binwalk 项目仓库（ReFirmLabs）— https://github.com/ReFirmLabs/binwalk （访问于 2026-12-13）
- foremost 官方站点（Kali 文档镜像）— https://www.kali.org/tools/foremost/ （访问于 2026-12-13）
- scalpel 项目仓库 — https://github.com/sleuthkit/scalpel （访问于 2026-12-13）
- PhotoRec 官方文档（CGSecurity）— https://www.cgsecurity.org/wiki/PhotoRec （访问于 2026-12-13）
- SleuthKit 文档：fls/icat/mmls — https://www.sleuthkit.org/sleuthkit/man/ （访问于 2026-12-13）
- RFC 1950: ZLIB Compressed Data Format Specification — https://www.rfc-editor.org/rfc/rfc1950.html （访问于 2026-12-13）
- RFC 1951: DEFLATE Compressed Data Format Specification — https://www.rfc-editor.org/rfc/rfc1951.html （访问于 2026-12-13）
- W3C PNG Specification (Third Edition) — https://www.w3.org/TR/png-3/ （访问于 2026-12-13）
- ffmpeg 官方文档（ffmpeg/ffprobe/ffmpeg-formats）— https://ffmpeg.org/documentation.html （访问于 2026-12-13）
