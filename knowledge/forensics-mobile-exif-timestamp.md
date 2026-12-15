---
title: "CTF Forensics - 移动端媒体时间戳与 EXIF 伪造"
categories: ["forensics"]
topics:
  - "EXIF IFD 结构与四类时间字段的写入者"
  - "缩略图与 MakerNote 这两个常被漏改的面"
  - "文件系统、MediaStore 与云备份的三方对账"
  - "重编码与容器结构暴露的编辑链"
  - "伪造粒度、单调性与时区偏移的判据"
signals:
  - "DateTimeOriginal 与 OffsetTimeOriginal 缺失而 GPS 时间是 UTC，两者换算差出整数小时"
  - "缩略图像素内容与主图不一致（同一场景不同取景或不同人）"
  - "MakerNote 中的厂商拍摄字段与主 IFD 的 DateTimeOriginal 相差数天"
  - "ext4 的 crtime 晚于 EXIF DateTimeOriginal，但 mtime 早于 ctime"
  - "MediaStore 的 date_taken 来自 EXIF，而 generation_modified 说明该行被重写过"
  - "JPEG APP1 段长度大于序列化后的 IFD 长度，尾部有多余 0x00 填充"
  - "HEIC 的 meta/iinf/iloc 指向的 EXIF item 长度与主图尺寸不匹配"
  - "XMP 的 xmp:CreateDate 与 EXIF DateTimeDigitized 冲突，或 Software 标签被清空"
load_when: "遇到手机拍摄的图片/视频时间戳互相矛盾，需要判断是相机时钟漂移、编辑工具重写还是人为改 EXIF 造成时加载本文"
---

# CTF Forensics - 移动端媒体时间戳与 EXIF 伪造

> **适用版本**：EXIF 2.2–3.0 规范区间；Android 8.0（API 26）至 Android 16 预览版、iOS 13–19 的相册与文件系统行为；HEIC/HEIF 容器覆盖 2017 年后机型。
> **最后更新**：2026-12-14
> **覆盖**：EXIF 四个时间字段与子秒/时区扩展、IFD 序列化破绽、缩略图与 MakerNote 的独立证据面、文件系统与 MediaStore 及云端的三方对账、重编码检测。
> **参考**：CIPA Exif 规范、ExifTool 标签字典、Android MediaStore 与 MediaProvider 文档、XMP 规范，链接见文末。
> **边界**：本文只写「媒体时间戳如何被改、改完在哪里露馅、如何反推编辑顺序」；音视频容器内的 pts/时长异常见 `knowledge/misc-audio-video-forensics`，移动端整体取证面与镜像层级见 `knowledge/forensics-android-forensics` 与 `knowledge/forensics-ios-forensics`。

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

| 观察到的现象 | 说明 | 下一步 |
|---|---|---|
| `DateTimeOriginal` 有值，`OffsetTimeOriginal` 缺失，但 GPS 时间是 UTC | 老机型或编辑器只写主字段；时区只能靠 GPS 反推 | 用 `GPSDateStamp`+`GPSTimeStamp` 与本地时间求差，得到真实时区 |
| 缩略图里的人和主图不是同一张 | 编辑器只替换主图、没重算 IFD1，缩略图成了「未编辑的像素快照」 | 抽缩略图单独看，作为「主图被换过」的直接证据 |
| `MakerNote` 内的时间与主 IFD 差数天 | 只改标准 tag（0x9003）而漏改厂商私有块 | 用 ExifTool 的 `-MakerNotes:all -u` 全量导出比对 |
| 文件系统 `crtime` 晚于 `DateTimeOriginal` 数天 | 拍摄时间早于文件落盘时间很正常，但反过来（拍摄晚于创建）不可能 | 结合 `btime` 与 `date_added` 判断是否为「拷回来的旧照片」 |
| `mtime < ctime` 且 `ctime` 恰在某个整点 | 元数据被程序改写过的典型形态（ctime 只能由内核更新） | 查同目录其它文件的 ctime 是否成簇，定位批量操作窗口 |
| `date_taken` 与 `date_added` 相差数月 | `date_taken` 来自 EXIF，`date_added` 是入库时间 | 说明先有文件后入库，或 EXIF 被改成旧时间后再入库 |
| `generation_modified` 非 0 且大于 1 | MediaStore 记录到内容变更 | 说明该行被重写过，不是「一次性写入」 |
| JPEG 的 APP0/APP1/APP2 段集合与机型不符 | 相机固件通常写固定段集合，缺段说明经过转码工具 | 统计段序列，与同机型样张对比 |
| HEIC 的 `iloc` 里 EXIF item 长度异常，或主图尺寸与 `ispe` 不符 | 容器被重写过，且工具没重算 box 长度 | 直接按 box 解析，别用 `strings`/老版 exiftool |
| `Software` 为空但 `Make`/`Model` 齐全 | 部分编辑器会清空 Software；相机一般会写 | 结合 DQT 与缩略图交叉判断 |

判据要成组使用：单个字段异常可能只是机型差异，**两个互相独立的证据面同时指向「改写」**才成立。

## 核心知识点

### EXIF 的四个时间字段、子秒与偏移量

JPEG 里的 EXIF 是嵌在 APP1（marker `FFE1`）中的 TIFF 结构：`Exif\0\0` 之后是 TIFF 头（`II*\0` 或 `MM\0*`，42，IFD0 偏移）。时间信息分散在两层 IFD：

| Tag | 名称 | 所在 IFD | 语义 |
|---|---|---|---|
| 0x0132 | DateTime | IFD0 | 文件最后修改时间，最容易被随手改 |
| 0x9003 | DateTimeOriginal | Exif IFD | 拍摄瞬间，取证价值最高 |
| 0x9004 | DateTimeDigitized | Exif IFD | 数字化时间，扫描仪/转存时才有区别 |
| 0x9010–0x9012 | OffsetTime / Original / Digitized | 两处 | 与 UTC 的偏移，Exif 2.31 起 |
| 0x9290–0x9292 | SubSecTime / Original / Digitized | 两处 | 亚秒，字符串形式 |
| 0x0007 / 0x001D | GPSTimeStamp / GPSDateStamp | GPS IFD | **UTC**，与本地时间字段互为校验 |

格式固定 `YYYY:MM:DD HH:MM:SS`（19 字节 + NUL），子秒是独立 ASCII 字段，偏移量形如 `+08:00`。这套设计的取证含义很直接：

- 只有 `DateTimeOriginal` 没有 `OffsetTimeOriginal` 时，**绝对时刻不可知**，只能给出「当地时间」；
- 但 `GPSTimeStamp` 是 UTC，两者一减就得到时区，若结果不是整数小时（或与设备 `persist.sys.timezone` 不符），说明至少有一个字段被改过；
- `SubSecTime` 为 `"000"` 或缺失，而同一批照片都有非零子秒，是「用工具批量重写」的常见指纹。

Exif 2.31（2016）才补上 OffsetTime 系列，Exif 2.32（2019）是小修订，Exif 3.0（2023）引入 UTF-8 与一批新 tag。老机型不写 OffsetTime 是正常的，**不能单凭缺失就判伪造**。

### IFD 结构、重复 tag 与序列化破绽

TIFF 的 IFD 是一个「条目数 + N×12 字节条目 + 下一个 IFD 偏移」的线性结构，每个条目是 `tag(u16) type(u16) count(u32) value/offset(u32)`。这带来三个可检测的破绽：

1. **重复 tag**：TIFF 规范不允许同一 IFD 内 tag 重复，但多数解析器取第一个或最后一个。伪造工具若只是「追加」而不「替换」，就会出现两个 0x9003，不同工具读出不同时间——这是最强的矛盾证据。
2. **条目顺序**：相机固件按 tag 升序写；多数编辑库（libexif、piexif）也升序，但有些工具会按插入顺序写，导致 0x0132 排在 0x010F 之前。
3. **填充与长度**：APP1 段长度由 JPEG 的 16 位长度字段给出。工具重写后若没裁剪旧数据，APP1 尾部会留一段旧 IFD 的字节（`strings` 里能看到两个不同的日期字符串）。

还有一类只在「原地覆盖」时出现：新字符串比旧字符串短，写入时补 `\0` 但没截断，于是值区里同时存在「新时间 + 旧时间残尾」，按 ASCII 提取会看到类似 `2026:03:01 10:15:00:02 08:30:00` 的粘连。

### 缩略图与 MakerNote：两个常被漏改的独立时间面

**缩略图（IFD1）**：由 `JPEGInterchangeFormat(0x0201)` 给出偏移、`JPEGInterchangeFormatLength(0x0202)` 给出长度，通常是一张 160×120 左右、**不含 APP1** 的裸 JPEG。它的价值不在时间戳（多数相机不写），而在于**像素内容是一份未经编辑的快照**：

- 主图被替换（换人、换背景）而缩略图没换 → 内容直接矛盾；
- 缩略图被重编码过 → 它的 DQT 表与主图不同源，尺寸也可能被裁；
- 工具把 IFD1 偏移写错 → 解析出的「缩略图」实际是主图的一段，长度字段与真实 JPEG 的 `FFD9` 位置对不上。

**MakerNote**：厂商私有块，位于 Exif IFD 的 0x927C。它不受 EXIF 规范约束，字段偏移随机型变化，但普遍包含拍摄模式、镜头、序列号，很多机型还带一份**独立的拍摄时间**。反取证的人通常只改标准 tag，因为改 MakerNote 需要逆向厂商格式；取证方只要用 ExifTool 的 MakerNotes 模块全量导出，就能拿到第二份时间做交叉。

要注意 MakerNote 有两种存法：相对 TIFF 头的绝对偏移，或相对 MakerNote 起点的偏移。工具在重写 APP1 时若整体搬动了数据却不修正偏移，MakerNote 会解析成乱码——**乱码本身就是「被搬动过」的信号**，不要当成「机型不支持」。

### 三方对账：文件系统、MediaStore 与云端

同一张照片在三个地方各有一份时间，且更新机制完全不同：

| 层 | 字段 | 谁在写 | 能否被普通应用改 |
|---|---|---|---|
| 文件系统 | `mtime`/`atime` | 内核，写文件时更新 | 可以（`utimes`） |
| 文件系统 | `ctime` | 内核，任何 inode 变更都更新 | **不可以**，只能靠改系统时间间接影响 |
| 文件系统 | `crtime`/`btime` | 内核，创建时写一次 | 不可以 |
| MediaStore | `date_added` | MediaProvider，入库时 | 不可以（需系统权限） |
| MediaStore | `date_modified` | MediaProvider，扫描时从 `mtime` 同步 | 间接（改文件 mtime 后触发重扫） |
| MediaStore | `date_taken` | MediaProvider，**从 EXIF 解析** | 间接（改 EXIF 后触发重扫） |
| MediaStore | `generation_modified` | MediaProvider，内容变更时自增 | 不可以 |
| 云端 | 上传时间/服务端 `creationTime` | 服务端 | 不可以 |

对账的核心是 `ctime` 与 `generation_modified` 这两个**应用改不动**的字段。典型矛盾：

- `date_taken` 被改成 2024 年，但 `date_added` 是 2026 年，`generation_modified = 2`——说明文件在 2026 年入库后又被改过一次内容（重扫把新 EXIF 读了进去）；
- `mtime` 被改成 2024 年，`ctime` 却是 2026 年——`touch -d` 只能改 mtime，ctime 由内核在 inode 更新时盖章，改不动；
- ext4 的 `crtime` 存在 inode 的额外字段里（`i_crtime` 位于 inode 基址 +0x90，`i_crtime_extra` 在 +0x94，需 `i_extra_isize` 足够大才有效），`statx` 的 `STATX_BTIME` 可直接取；f2fs 视内核版本支持 `i_crtime`，老内核没有，**缺失不等于被删**。

云备份这一层最容易被忽略：本地删了、云端还在，或者云端只同步了改过的版本。取证时必须明确「拿到的是哪一层的副本」，否则会把同步延迟当成时间线矛盾。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| EXIF 2.3 / 2.31（2016 起补 OffsetTime*） | 没有时区就只能给「当地时间」，绝对时刻不可知 | 仍是绝大多数手机的输出格式 |
| EXIF 2.32（2019） | 小修订，少量 tag 语义收紧 | Android 10+ 机型广泛存在 |
| Exif 3.0（2023） | UTF-8、新 tag、部分字段语义调整 | 新机型逐步采用，解析器兼容性参差，个别厂商实现未验证 |
| Android 10 分区存储 | 应用不能直接写 `DCIM` 路径，必须走 MediaStore | 2026 年仍是基线，绕过需 `MANAGE_EXTERNAL_STORAGE` |
| Android 11 回收站（`IS_TRASHED`/`DATE_EXPIRES`） | 删除变两阶段，多出一层过期时间 | 默认行为 |
| Android 13 `READ_MEDIA_IMAGES` 细分权限 | 批量读相册需新权限，取证侧通常走 root/adb | 默认 |
| Android 14「选定照片」部分授权 | 应用只看到用户选中的子集，DB 行数少于磁盘文件数 | 默认，会造成「DB 缺行」的误判 |
| HEIC/HEIF 成为默认 | EXIF 不再是 APP1，改为 `meta` 下的 item，老工具与 `strings` 失效 | iPhone 与多数 Android 旗舰默认 |
| `GENERATION_MODIFIED`（API 30+） | 内容变更自增，是「被重写」的直接证据 | 仍可用，但需 MediaProvider 未降级 |

最后两行是 2026 年最常见的翻车点：还在按 JPEG APP1 写解析器，遇到 HEIC 直接返回空 EXIF，于是把「没解析到」误判成「EXIF 被清空」。

### 检测侧：从重编码与容器结构反推编辑链

时间戳可以被改，**重编码的物理痕迹改不掉**：

1. **量化表（DQT）**：相机固件用固定的量化表族；`PIL`/`ImageMagick`/`ffmpeg` 各有自己的默认表。DQT 与 Make/Model 不匹配 = 一定经过二次编码。
2. **段序列**：相机通常输出 `SOI, APP0(JFIF), APP1(Exif), [APP2(ICC)], DQT, SOF, DHT, SOS`。缺 APP0、把 APP2 放到 APP1 前、或者出现 `COM` 段，都指向工具链。
3. **缩略图与主图的 DQT 差异**：同一相机生成的缩略图与主图共享同一套表；不一致说明其中一张被单独重编码。
4. **HEIF 的 box 结构**：EXIF 存在 `meta` 的 item 里，payload 前 4 字节是「到 TIFF 头的偏移」，之后才是 TIFF 结构。工具若按 JPEG 的写法塞进去，偏移字段会是 0 或错位。主图尺寸在 `ispe`，`iloc` 给出 item 的偏移与长度，二者对不上就是重写过。
5. **XMP**：`xmp:CreateDate`、`xmp:ModifyDate`、`photoshop:DateCreated`、`xmpMM:History`。很多工具只改 EXIF 不改 XMP，两边一冲突就露馅；反过来，XMP 的 `History` 里可能直接记录了几次编辑动作。

编辑链的还原顺序通常是：DQT/段序列判「重编码过」→ 缩略图判「主图被换过」→ XMP 判「用什么工具」→ EXIF 与 ctime 判「什么时候改的」。

## 攻击链与解题流程

### Step 1 只读提取、存哈希、记录源层

**目的**：先固定「这份文件是从哪一层拿到的」（原始分区、MediaStore 导出、云端下载），因为三者的时间语义不同。
**命令**：

```bash
sha256sum IMG_20260301_101500.jpg
cp IMG_20260301_101500.jpg work.jpg && chmod 0444 work.jpg
stat -c 'name=%n size=%s mtime=%y ctime=%z btime=%w' work.jpg
```

**失败分支**：`btime` 显示 `-` 说明文件系统或内核不支持 `statx` 的 btime（老 ext4 无 `i_crtime`、部分 f2fs 内核）→ 改从 inode 直接读 `i_crtime`，或在报告里写「无创建时间可用」；`sha256sum` 与镜像内计算不一致 → 说明导出过程改写过（如云盘客户端会重编码），必须回到原始镜像重新提取。

### Step 2 全字段导出并检测重复 tag

**目的**：拿到完整 tag 集合与文件内偏移，重点找重复 tag、异常顺序、`Software`/`Make`/`Model` 的空缺。
**命令**：

```bash
exiftool -G1 -a -u -j work.jpg > exif.json
exiftool -validate -warning -error work.jpg
python3 exif_dup.py work.jpg          # 自写：遍历 IFD，报告重复 tag 与其文件偏移
```

**失败分支**：`exiftool` 报 `Warning: Bad EXIF directory` → IFD 偏移越界，改用自写解析器逐字节走，往往能救回被写坏的部分；输出里完全没有 EXIF 段 → 先确认是不是 HEIC（用 `file` 看 `ftyp` 品牌），是的话换 `exiftool -ee` 或按 box 解析。

### Step 3 抽出缩略图与 MakerNote 做独立比对

**目的**：把「主图」「缩略图像素」「厂商私有时间」三份证据分开，任何两份矛盾都能定性。
**命令**：

```bash
exiftool -b -ThumbnailImage work.jpg > thumb.jpg
identify -verbose thumb.jpg | head -40
exiftool -MakerNotes:all -u -G1 work.jpg | head -40
```

**失败分支**：`ThumbnailImage` 为空 → 该机型不写 IFD1，改看主图的 `PreviewImage` 或 HEIC 的第二张 item；MakerNote 全是乱码 → 可能是偏移被搬动，用 `-ee` 深挖或按机型找已知偏移表（未验证的机型不要硬套）。

### Step 4 三方对账：文件系统、MediaStore、云端

**目的**：用应用改不动的字段（`ctime`、`generation_modified`、云端上传时间）给「改写时刻」封口。
**命令**：

```bash
sqlite3 external.db "select _id,_data,date_added,date_modified,date_taken,generation_modified,is_pending,is_trashed from files where _data like '%IMG_20260301%';"
adb shell content query --uri content://media/external/images/media \
  --projection _id:_data:date_added:date_modified:date_taken:generation_modified \
  --where "_data like '%IMG_20260301%'"
```

**失败分支**：`external.db` 里查不到该文件 → Android 14 的部分授权只让应用看到子集，但系统 DB 应有全量；若确实缺行，说明文件在扫描范围外（如 `.nomedia` 目录），改用文件系统层判据；`date_taken` 为 0 → MediaProvider 没解析出 EXIF（HEIC 或格式不支持），不能据此说「没有拍摄时间」。

### Step 5 重编码检测并反推编辑顺序

**目的**：把「改过时间」升级为「用什么工具改的、改了几次、最后留下什么」。
**命令**：

```bash
python3 - <<'PY'
d=open("work.jpg","rb").read()
i=2; segs=[]
while i < len(d)-1 and d[i]==0xFF:
    m=d[i+1]
    if m in (0xD8,0xD9): i+=2; continue
    ln=int.from_bytes(d[i+2:i+4],"big"); segs.append((hex(m),ln,hex(i)))
    if m==0xDA: break
    i+=2+ln
print(segs)
PY
```

**失败分支**：段解析在 `SOS` 处中断是正常的（熵编码数据不是段结构），不要当成文件损坏；只看到 `DQT/SOF/DHT/SOS` 没有 `APP0/APP1` → 极可能是被「最小化重编码」（工具去掉了全部元数据），此时时间只能从 ctime 与 MediaStore 取。

## 常见变体与绕过

1. **只改 `DateTimeOriginal`**：最省事也最容易露馅，`DateTime`、`DateTimeDigitized`、MakerNote 三处不动。
2. **三处全改但漏 `SubSecTime`**：同批照片都有毫秒值，改后的照片子秒为 `000` 或缺失。
3. **原地覆盖时间字符串**：新串比旧串短导致尾部残留，`strings` 能看到两个日期粘连。
4. **追加重复 tag**：伪造工具不删旧条目，不同解析器取不同值，直接矛盾。
5. **改完清空全部 EXIF**：`-all=` 一把清，反而制造「整段消失」的强信号，且 `Software` 也被清。
6. **重编码后改时间**：DQT 与段序列暴露工具链，时间再干净也没用。
7. **换主图保留缩略图**：缩略图像素就是未编辑的证据，最直观。
8. **复制旧照片的 EXIF 到新照片**：`crtime` 与 `mtime` 会暴露「文件是新的」，因为拍摄时间早于文件创建是可能的，但早于设备出厂时间不可能。
9. **改设备系统时间再拍**：EXIF 与 GPS UTC 的差值仍成立，但 `OffsetTime` 会跟着系统时区走；若设备时区被改，照片内所有时间整体平移，可用「同批次其它照片」做基线。
10. **云端替换**：本地留的是改后版本，原始版本在云端；若不取云端副本，永远看不到原图。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读安全 |
|---|---|---|
| `exiftool -G1 -a -u` | 全量 tag（含未知/重复）导出 | 是 |
| `exiftool -validate` | EXIF 结构合法性校验 | 是 |
| `exiftool -b -ThumbnailImage` | 抽 IFD1 缩略图 | 是 |
| `exiv2 -p a/-p S` | 另一套解析器做交叉验证 | 是 |
| `identify -verbose` | 图像属性与量化表 | 是 |
| `ffprobe` | HEIC/MP4 容器结构与元数据 | 是 |
| `mediainfo` | 容器级字段 | 是 |
| `sqlite3` | 查 `external.db`/`internal.db` | 是（只跑 select） |
| `adb shell content query` | 走 MediaProvider 全量查询 | 是 |
| `statx`/`stat -c %w` | 取 btime | 是 |
| `binwalk` / `xxd` | 定位 APP 段与残留 | 是 |
| `jpeginfo -c` | JPEG 结构完整性 | 是 |

**只读脚本：`exif_dump.py`（逐 IFD 打印时间 tag、文件偏移与 IFD1 位置）**

```python
#!/usr/bin/env python3
# 只读解析 JPEG 的 APP1/EXIF：打印 IFD0、ExifIFD、GPS IFD 中的时间类 tag
# 用法: python3 exif_dump.py work.jpg
import sys

TIME_TAGS = {0x0132: "DateTime", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
             0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized",
             0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized",
             0x0007: "GPSTimeStamp", 0x001D: "GPSDateStamp"}

def read_ifd(buf, tiff, off, endian, label):
    """buf 为整文件；tiff 为 TIFF 头起点；off 为相对 tiff 的 IFD 偏移"""
    n = int.from_bytes(buf[tiff + off:tiff + off + 2], endian)
    base = tiff + off + 2
    seen = {}
    for k in range(n):
        e = base + k * 12
        tag = int.from_bytes(buf[e:e + 2], endian)
        typ = int.from_bytes(buf[e + 2:e + 4], endian)
        cnt = int.from_bytes(buf[e + 4:e + 8], endian)
        val = int.from_bytes(buf[e + 8:e + 12], endian)
        seen.setdefault(tag, []).append((typ, cnt, val, e - tiff))
        if tag in TIME_TAGS:
            s = ""
            if typ == 2:                     # ASCII：>4 字节时 val 是相对 tiff 的偏移
                p = (e + 8) if cnt <= 4 else (tiff + val)
                s = buf[p:p + cnt].split(b"\x00")[0].decode("ascii", "replace")
            print(f"{label:5s} tag=0x{tag:04X} {TIME_TAGS[tag]:20s} "
                  f"typ={typ} cnt={cnt} ent@0x{e - tiff:06X} str={s!r}")
    return seen

for path in sys.argv[1:]:
    buf = open(path, "rb").read()          # 只读
    pos = buf.find(b"Exif\x00\x00")
    if pos < 0:
        print(f"{path}: 未找到 APP1/EXIF（HEIC 或已清空）"); continue
    tiff = pos + 6
    endian = "<" if buf[tiff:tiff + 2] == b"II" else ">"
    first = int.from_bytes(buf[tiff + 4:tiff + 8], endian)
    print(f"{path}: tiff@{tiff} endian={endian} ifd0@{first}")
    ifd0 = read_ifd(buf, tiff, first, endian, "IFD0")
    for tag in (0x8769, 0x8825):           # ExifIFD / GPS IFD
        for typ, cnt, val, _ in ifd0.get(tag, []):
            read_ifd(buf, tiff, val, endian, "Exif" if tag == 0x8769 else "GPS")
    print(f"IFD1 thumbnail ptr/len = {ifd0.get(0x0201)}, {ifd0.get(0x0202)}")
```

脚本只 `open(..., "rb")`，不写文件；`ENDIAN` 是模块级变量，便于把 `read_ifd` 抽出来复用。遇到 HEIC 时直接提示走容器解析，避免把「没解析到」误判成「被清空」。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把缺失 `OffsetTime` 当伪造 | 老机型本来就只写本地时间 | 用 `GPSDateStamp`+`GPSTimeStamp` 反推时区，看是否为整数小时 |
| 只用一个解析器下结论 | exiftool 与 exiv2 读出不同时间 | 至少两个解析器交叉，差异处回到字节级看重复 tag |
| 忽略 HEIC | EXIF 全空，误判「元数据被清」 | `file` 看 `ftyp` 品牌，按 `meta`/`iinf`/`iloc` 解析 |
| 把 `date_taken` 当拍摄时间 | 它只是 MediaProvider 从 EXIF 解析的结果 | 回到文件本身读 EXIF，DB 只作旁证 |
| 认为 `touch` 能改全部时间 | `ctime` 改不动，`crtime` 也改不动 | `stat` 三时间一起看，`ctime` 晚于 `mtime` 就是被改过 |
| 拿缩略图当"没改过"的证据 | 缩略图自己也可能被替换 | 比对缩略图与主图的 DQT、尺寸、内容 |
| 忽略云副本 | 本地是改后版本，结论完全反了 | 明确证据来源层，必要时取云端版本做基线 |

## 进阶方向

1. **机型指纹库**：按 Make/Model 建「相机固件写入的 tag 集合与 DQT 族」，用集合差判断是否原厂输出（部分机型样本不足，未验证）。
2. **MakerNote 逆向自动化**：用同机型多份样本对齐私有块，自动定位「第二份拍摄时间」字段。
3. **HEIF item 级取证**：`iloc`/`iinf`/`iref` 的完整解析，以及多item（主图+缩略+深度图）之间的一致性校验。
4. **MediaStore 与文件系统的双向重建**：从 `generation_modified` 序列反推重扫次数与时间窗。
5. **跨设备时间基线**：用同批次照片的 GPS UTC 差值估计设备时钟漂移，把「系统性偏移」与「人为改写」区分开。

## 参考来源

- [CIPA Exif 2.32 规范（DC-X008，英文版 PDF）](https://www.cipa.jp/std/documents/e/DC-X008-Translation-2019-E.pdf) （访问于 2026-12-14）
- [ExifTool TagNames：EXIF 标签字典](https://exiftool.org/TagNames/EXIF.html) （访问于 2026-12-14）
- [ExifTool TagNames 索引（含 MakerNotes 厂商模块）](https://exiftool.org/TagNames/index.html) （访问于 2026-12-14）
- [Android 开发者文档：MediaStore 与共享媒体存储](https://developer.android.com/training/data-storage/shared/media) （访问于 2026-12-14）
- [MediaStore.MediaColumns（DATE_TAKEN / GENERATION_MODIFIED / IS_TRASHED）](https://developer.android.com/reference/android/provider/MediaStore.MediaColumns) （访问于 2026-12-14）
- [Android ExifInterface 参考](https://developer.android.com/reference/android/media/ExifInterface) （访问于 2026-12-14）
- [Android 照片选择器（Photo Picker）文档](https://developer.android.com/training/data-storage/shared/photopicker) （访问于 2026-12-14）
- [exif-samples：多机型 EXIF 样本库](https://github.com/ianare/exif-samples) （访问于 2026-12-14）
- [W3C XMP 规范（日期与 History 字段）](https://www.w3.org/TR/xmp/) （访问于 2026-12-14）
