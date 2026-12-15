---
title: CTF Misc - OSINT 与信息搜集
categories: ["misc"]
topics:
  - OSINT
  - EXIF
  - geolocation
  - reverse image search
  - username enumeration
  - Google dorks
signals:
  - osint
  - geolocation
  - exif
  - reverse image
  - username
  - social media
  - whois
  - dork
load_when: 题目给图片/社交账号/地点/人物线索，需要元数据、反向搜图、地理定位或账号关联。
---

# CTF Misc - OSINT 与信息搜集

> **适用版本**: exiftool 12.x、whatsmyname 2.x、Sherlock 0.15+、Google/Bing/Yandex 现行检索语法（2026）
> **最后更新**: 2026-12-14
> **覆盖**: EXIF 与 GPS 换算、反向搜图平台差异、SunCalc 阴影定角、Google Dorks、CDX 归档、用户名枚举与时间线交叉验证
> **参考**: exiftool 文档、SunCalc、Google 搜索语法、Internet Archive CDX API、whatsmyname
> **边界**: 图片本身的隐写与像素级篡改见 `knowledge/forensics-mobile-exif-timestamp.md`，域名与证书资产测绘见 `knowledge/forensics-cloud.md`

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

OSINT 题通常不是“攻击”，而是“**从公开信息拼出答案**”：地点、时间、人物、账号、文件名。先列线索，再逐条验证。

五分钟内做完：

1. 提取所有元数据（EXIF、GPS、软件、作者）。
2. 看图：文字、路牌、语言、车牌、建筑风格、天气。
3. 反向搜图（Google Lens/Yandex/Bing/TinEye）。
4. 看题目给的用户名/邮箱/域名，去各平台搜。
5. 用 Google dorks 找泄露文件/目录。
6. 查 Archive.org 历史版本。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 图片带 GPS | 地点直接给 | 地图验证 |
| 无 EXIF | 被清洗 | 反向搜图/视觉线索 |
| 用户名 | 跨平台同名 | Sherlock/手动 |
| 域名 | whois/子域 | crt.sh/DNS |
| 截图有 UI | 软件/系统版本 | 时间线 |
| 文件名特殊 | 线索编码 | 解码/搜索 |

## 核心知识点

### 元数据与 EXIF

```bash
exiftool image.jpg
exiftool -a -u -g1 image.jpg     # 所有组
exiftool -b -ThumbnailImage image.jpg > thumb.jpg
```

重点字段：`GPS Latitude/Longitude`、`DateTimeOriginal`、`Make/Model`、`Software`、`Artist`、`Comment`、`UserComment`。

注意：

- GPS 是度分秒+方向，需要转十进制；
- 缩略图可能保留原图；
- XMP/IPTC 也可能有线索；
- 截图（PNG）常带 `tEXt` 块/软件名。

### 反向搜图

- **Google Lens**：通用最强；
- **Yandex**：人脸/地点强；
- **Bing Visual Search**；
- **TinEye**：找最早出现；
- **百度识图**：中文场景。

技巧：裁剪主体、提高对比度、去水印后再搜；搜局部（招牌/地标）。

### 地理定位

线索优先级：

1. 文字（路牌、店名、语言、文字方向）；
2. 车牌/交通标志/电线杆；
3. 建筑风格/植被/地形；
4. 太阳角度/阴影（时间）；
5. 车牌国家代码、电话区号。

工具：Google Maps/Street View、OpenStreetMap、GeoGuessr 训练、SunCalc（太阳位置）。

### 账号与用户名枚举

同一用户名跨平台：

```bash
sherlock username
```

或手动查：GitHub、Twitter/X、Reddit、Instagram、TikTok、Keybase、about.me。

关联：头像哈希、简介、时区、发帖时间、写作风格。

### Google Dorks

```
site:example.com filetype:pdf
site:example.com inurl:admin
intitle:"index of" "backup"
"@example.com" filetype:xlsx
site:pastebin.com "example.com"
```

用于找泄露文件、目录列表、凭据、子域。

### DNS 与 WHOIS

```bash
whois example.com
dig example.com ANY
dig +short TXT example.com
```

子域：`crt.sh`（证书透明）、`amass`、`subfinder`。

历史 DNS/IP：SecurityTrails、ViewDNS。

### 时间线与归档

- **Wayback Machine**：历史页面；
- **archive.today**：快照；
- **Google Cache**（已弱化）。

查“某时间点的页面”常能拿到已删除信息。

### 文件与文档线索

- PDF：作者、创建软件、修订历史、隐藏层；
- Office：作者、公司、最后保存者、批注；
- 图片：缩略图、编辑软件、图层（PSD）；
- 压缩包：注释、文件时间、路径。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（EXIF/TIFF 与 GPS IFD 的字段模型、反向搜图的「同图」判定、地理定位的物理约束）｜L2 实现/库层（exiftool 12.x/13.x、Sherlock、imagehash、crt.sh 与 RDAP 客户端）｜L3 工具/环境层（搜索引擎算子存活、平台登录墙与反爬、地图 API 计费、归档服务可用性）｜L4 题型/出题层（题面要的是坐标、账号、时间点，还是「线索链是否自洽」）。L1 的字段与物理约束基本不动，L3 是这一节里死得最快的一层。
- **L1｜EXIF/GPS 的字段模型**：仍然成立。GPS 以度分秒加 `N/S/E/W` 存于独立 IFD，`DateTimeOriginal`、`Make/Model`、`Software` 的标签号自 EXIF 2.3 起未变，`exiftool -n` 直接出十进制坐标；清洗工具只删主 IFD 时常漏掉缩略图 IFD 与 XMP/IPTC，正文「无 EXIF 就看缩略图与文件尾」的判断在 2023–2026 仍然有效。
- **L1｜地理定位的线索优先级**：仍然成立。文字（路牌、店名、文字方向）优先于车牌与交通标志，再退到建筑风格、植被、光影，这套优先级由物理约束决定，不随工具变化；真正变的是取证成本——街景覆盖率在 2023 年后继续下沉到县乡，但室内题与已拆除地标题仍只能靠 OSM 历史版本与卫星图交叉。
- **L2｜exiftool 12.7 至 13.x**：仍然成立。`-a -u -g1`、`-b -ThumbnailImage`、`-GPS*` 这几种调用在整个 12.x（2023–2024）与 13.x（2024 起）区间语义未变，仍是元数据的第一入口；要留意 HEIC/AVIF 与手机厂商私有段的支持随小版本增减，读不出字段时先 `exiftool -ver` 再考虑升级，别怀疑题目洗了元数据。
- **L2｜Google dorks 的算子存活**：窗口收窄。`site:`、`filetype:`、`intitle:`、`inurl:` 仍可用，但 `cache:` 随 2024 年 Google 下线搜索结果缓存入口一起失效，GHD 里大量老 dork 与「看快照」的流程需要改写；另外 `index of` 类目录列表在 2023 年后被主流托管平台默认关闭，命中率显著下降。
- **L2｜Sherlock 等用户名枚举工具**：条件可用。Sherlock 的站点清单跟着平台反爬持续漂移，2023 年后 X 与 Instagram 对未登录请求基本不给内容，枚举结果既会漏报也会因平台返回 200 的登录页而误报；正确用法是把它当候选生成器，命中后人工打开页面看头像与简介是否一致，正文「交叉头像/简介」那一步不能省。
- **L3｜平台登录墙与反爬收紧**：窗口收窄。2023-07 起 X 需登录才能浏览时间线，Instagram 与 Facebook 的未登录视图在 2024 年后进一步收缩，靠 `curl` 抓主页做账号关联的老套路大面积失效；替代是 Wayback 的历史快照、第三方聚合站与题目自带截图，判据是「直接请求返回登录页而非 404」。
- **L3｜网页缓存与归档服务**：部分已失效。Google 的缓存入口在 2024 年下线，`cache:` 与「点小三角看快照」的流程判死；Wayback Machine 仍是最稳的公开归档，但 2024-10 遭攻击后限流更明显，`archive.today` 常需过验证码，正文「查某时间点页面」要预留重试与换源时间。
- **L3｜证书透明与 RDAP**：条件可用。`crt.sh` 仍是子域枚举的首选，但 2024 年后查询排队与超时变多，量大时改用 Cert Spotter 一类接口；WHOIS 因 GDPR 大面积遮蔽，gTLD 自 2019 年起强制提供 RDAP，查注册人信息应优先走 RDAP 的结构化 JSON，而不是解析各家格式不一的 WHOIS 文本。
- **L3｜地图与街景的取用成本**：窗口收窄。Google Maps 对无 key 的脚本化访问在 2023 年后封得更紧，Street View 静态图走 API 要计费，比赛里更实际的是 OSM 瓦片加 Nominatim 反查，而 Nominatim 公共实例有每秒一次的限速，批量地理编码要先做本地缓存，否则会被直接断连。
- **L4｜题型重心迁移**：窗口收窄。2019 年前后主流是「读 EXIF 直接出坐标」的单点题，2023 年后更多是「多源交叉」题：给一张无元数据照片要求同时定时区、定街区、定拍摄方向（靠阴影与太阳角），或给一个已删账号要求用归档与证书透明还原时间线；平台收紧让自动枚举退化，人工推理的权重反而上升。
- **验证**：`exiftool -ver` 与 `exiftool -a -u -g1 target.jpg` 先确认工具版本与字段是否读全，再 `exiftool -n -GPS:all target.jpg` 取十进制坐标丢进 OSM 反查；对账号线索用 `curl -s -o /dev/null -w "%{http_code}" <profile>` 判断是否被登录墙拦截（200 但无内容即登录页），对域名则按注册局公开的 RDAP 端点取一次 `<domain>` 的 JSON，能拿到 `events` 与 `entities` 才说明注册信息未被完全遮蔽。

## 攻击链与解题流程

### Step 1：元数据、时间与 GPS 换算

**前置条件**：题目给出一张照片、一段视频或一个文档，要求定位时间/地点/设备。

**命令**：

```bash
exiftool -a -u -g1 photo.jpg | head -60
exiftool -n -GPSLatitude -GPSLongitude -GPSAltitude -DateTimeOriginal photo.jpg
exiftool -p '$GPSLatitude, $GPSLongitude, $GPSPosition' photo.jpg
python - <<'PY'
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
im = Image.open('photo.jpg')
ex = im.getexif()
for k, v in ex.items():
    print(TAGS.get(k, k), v)
PY
```

GPS 的 DMS 是三个 rational（度/分/秒），十进制度 = `d + m/60 + s/3600`，南纬/西经取负；`exiftool -n` 直接输出十进制。时间要看三处：`DateTimeOriginal`（拍摄）、`GPSDateStamp`+`GPSTimeStamp`（UTC）、`OffsetTimeOriginal`（时区）；三者不一致时以 GPS 的 UTC 为准再按时区回推。

**预期输出**：得到十进制坐标（可粘进地图）、拍摄时刻与时区、相机型号/序列号、软件版本。

**失败分支**：① 所有 EXIF 被剥（社交平台常见）→ 改看 `XMP`/`IPTC`、缩略图 EXIF、文件尾附加数据；② 只有 `DateTime` 没有 `Original` → 是修改时间，不可信，需与阴影/天气交叉验证；③ 坐标全 0 或越界 → 手写字段或占位，按「无 GPS」处理走 Step 3。

### Step 2：反向搜图与平台差异

**前置条件**：需要确认图片出处、找到原图或识别地标/文字。

**命令**：

```bash
# 先做可用性预处理：裁掉水印、放大、转 PNG
python -c "from PIL import Image; im=Image.open('p.jpg'); im.crop((0,0,im.width//2,im.height)).resize((1024,1024)).save('crop.png')"
# 四个平台分别上传（无 API，手工或脚本化浏览器）
# Yandex: https://yandex.com/images/     Bing: https://www.bing.com/visualsearch
# Google Lens: https://lens.google.com/  TinEye: https://tineye.com/
```

平台差异是解题关键：Yandex 对「被裁切/翻转/加滤镜」的容忍度最高，擅长人脸与东欧/中亚场景；Bing Visual Search 对地标、商品与图中文字 OCR 更强；Google Lens 的 OCR 与「视觉相似」最全，但对同图变体容易只给原图；TinEye 只做精确/近似哈希匹配，用来判断「这张图是否早在网上出现」。同一张图四家结果不同时，以「能给出最早时间戳」的那家为准（通常是 TinEye 或 Yandex 的存档页）。

**预期输出**：原图链接、拍摄地点候选、图中文字（路牌/店招/车牌）、相同图片的更早出现记录。

**失败分支**：① 四家都无结果 → 图是自制的/合成的，转向 EXIF 与图像内部线索（Step 3）；② 只匹配到壁纸站 → 用 `-site:` 排除图库域名再搜；③ 文字是外语 → 先 OCR（`tesseract`）再按文字搜，别按图搜。

### Step 3：地理定位：GPS、阴影与地标三路互证

**前置条件**：有坐标、或有太阳阴影/地标细节但无坐标。

**命令**：

```bash
# 有 GPS：直接反查
curl -s "https://nominatim.openstreetmap.org/reverse?lat=48.8584&lon=2.2945&format=json" \
  -H 'User-Agent: ctf-osint/1.0'
# 无 GPS：用阴影方向与长度反推太阳方位/高度，再定时刻
python - <<'PY'
from astral import LocationInfo
from astral.sun import azimuth, elevation
from datetime import datetime, timezone
loc = LocationInfo(latitude=48.8584, longitude=2.2945)
t = datetime(2024, 6, 1, 12, 0, tzinfo=timezone.utc)
print('azimuth', azimuth(loc.observer, t), 'elevation', elevation(loc.observer, t))
PY
```

阴影法的物理：已知物体高度 `h` 与影长 `L`，太阳高度角 `atan(h/L)`；影子的方位角与太阳方位角相差 180°。把「高度角 + 方位角」代入 SunCalc/astral，反解出「日期 + 时刻 + 纬度」的组合；同一地点不同季节的太阳轨迹不同，这是区分「同城不同时间」的关键。地标侧用路牌文字、车牌制式、电线杆样式、植被类型做交叉验证，不要只凭一张照片下结论。

**预期输出**：坐标或「城市级」范围、拍摄时段的可能区间、朝向（由影子/光照面推）。

**失败分支**：① 阴影被裁掉 → 用建筑立面光照面代替；② 反查坐标落在海里 → 检查 N/S、E/W 符号与 DMS 换算；③ 太阳解不唯一 → 用第二个线索（店招语言、车牌）先锁国家，再解时间。

### Step 4：账号、Dorks 与文档线索

**前置条件**：拿到用户名、邮箱、域名或一句独特文本。

**命令**：

```bash
whatsmyname -u targetuser
sherlock targetuser --timeout 10
# Google Dorks：site/inurl/intitle/filetype/intext + 精确短语 + 排除
# site:example.com inurl:admin intitle:"index of" -intext:login
# filetype:pdf "internal use only" site:example.com
# "flag{" site:pastebin.com after:2024-01-01
```

Dorks 的语法要点：`site:` 限定域、`inurl:`/`intitle:` 限定位置、`filetype:` 限定类型、`intext:` 限定正文、引号做精确短语、`-` 排除、`AROUND(n)` 邻近、`before:`/`after:` 限定日期（Google 已弃用 `cache:`/`link:`）。多个条件叠加时用空格即 AND；命中数骤降说明某个条件是错的，逐个回退。

文档侧：`docx` 的 `docProps/core.xml` 有作者/最后修改者，`pdf` 的 `Producer`/`Creator` 暴露生成工具，`xlsx` 的 `docProps/app.xml` 有公司名；这些字段常被用来关联「同一作者的其他文件」。

**预期输出**：用户名在哪些平台存在、站点内敏感文件、文档作者与组织线索。

**失败分支**：① whatsmyname 大面积误报 → 用 `--verbose` 看 HTTP 状态，只信 200 且页面含用户名的；② Dorks 无结果 → 换 Bing/Yandex 语法，Google 对 `filetype:` 的限制在收紧；③ 文档元数据为空 → 看修订记录/批注/隐藏工作表。

### Step 5：归档回溯与结论交叉验证

**前置条件**：需要「历史版本/删除内容/最早出现时间」。

**命令**：

```bash
curl -s "http://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=50&filter=statuscode:200&collapse=urlkey"
curl -s "http://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&from=2015&to=2018&fl=timestamp,original,statuscode"
curl -s "https://crt.sh/?q=%25.example.com&output=json" | head
```

CDX API 的参数：`url=` 支持 `*` 通配、`from`/`to` 限定时间、`filter=statuscode:200` 过滤、`collapse=urlkey` 去重、`fl=` 选字段。拿到 timestamp 后拼 `https://web.archive.org/web/<timestamp>/<url>` 取快照。`crt.sh` 用证书透明日志补「子域曾经存在」的证据。

**预期输出**：历史 URL 列表、快照时间线、证书里的子域集合。

**失败分支**：① CDX 返回空 → 该站从未被归档，改查 `archive.today` 或 Common Crawl；② 快照 404 → timestamp 对应的是重定向，用 `filter=statuscode:301` 单独看；③ 结论冲突 → 以「原始文件元数据 + 独立第二来源」为准，单一平台结果不算证据。

## 常见变体与绕过

- **EXIF 被清**：看缩略图/XMP/文件尾。
- **图片被裁剪**：反向搜图找原图。
- **地点在室内**：看插座/家具/语言/窗外。
- **账号私有**：看缓存/第三方聚合。
- **域名隐私保护**：查历史 WHOIS/证书。
- **时间混淆**：时区/夏令时。
- **EXIF 被剥但有缩略图**：缩略图里常保留原始 EXIF，`exiftool -b -ThumbnailImage` 导出后单独读。
- **HEIC/AVIF**：`exiftool` 支持，但部分字段名不同，先 `-a -u` 看全部。
- **视频**：`ffprobe -show_format -show_streams` 看 creation_time 与 handler_name。
- **合成图（AI 生成）**：看 `Software`/`Comment` 字段、频率域伪影，别硬套地理定位。

## 工具与脚本模板

- **exiftool**：元数据全量与 GPS 十进制输出。
- **PIL/piexif**：脚本化读写 EXIF。
- **astral / SunCalc**：太阳方位与高度角反解。
- **tesseract**：图中文字 OCR。
- **whatsmyname / sherlock**：用户名跨平台枚举。
- **CDX API / archive.today**：历史快照。
- **crt.sh**：证书透明日志里的子域。
- **crop/upscale 预处理**：反搜前的裁剪与放大。
- **Google Earth / Sentinel Hub**：历史影像与地形。
- **ffprobe**：视频时间与编码信息。
- **nominatim**：坐标反查地名。
- **mat2 / exiv2**：对照工具，验证字段是否被改写。
```bash
# 1. 元数据
exiftool -a -u -g1 target.jpg
exiftool -GPS* target.jpg
```

```python
# 2. GPS 转十进制
def dms_to_dec(dms, ref):
    d, m, s = dms
    v = d + m/60 + s/3600
    return -v if ref in ('S', 'W') else v
print(dms_to_dec((31, 14, 0), 'N'), dms_to_dec((121, 28, 0), 'E'))
```

```bash
# 3. 用户名枚举
sherlock user123 --timeout 10
```

```bash
# 4. 子域/证书
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u
```

```python
# 5. 图片哈希（找同源）
from PIL import Image
import imagehash
h = imagehash.phash(Image.open('a.jpg'))
print(h)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| GPS 解析错 | 度分秒/方向 | 用 exiftool -n |
| 搜图无结果 | 图片被压缩 | 裁剪/增强再搜 |
| 地点误判 | 连锁店同名 | 看周边细节 |
| 账号不是同一人 | 同名巧合 | 交叉头像/简介 |
| 时间对不上 | 时区 | 统一 UTC |
| 归档缺失 | 未被抓取 | 换 archive.today |
| 只看 `DateTime` | 修改时间不等于拍摄时间 | 优先 `DateTimeOriginal` 与 GPS UTC |
| 坐标符号搞反 | 定位到对角半球 | 南纬/西经为负，DMS 分别换算 |
| 反搜只用一个平台 | 漏掉变体/更早来源 | Yandex + Bing + Lens + TinEye 四家都试 |

验证：两个独立来源；地图街景一致；时间线自洽。

## 进阶方向

- 卫星图/地形分析。
- 社交媒体关系图。
- 航班/船舶追踪（ADS-B/AIS）。
- 暗网/泄露库检索（合规）。
- 自动化 OSINT 管线。

## 参考来源

- [exiftool 文档](https://exiftool.org/) — 访问于 2026-12-14
- [SunCalc](https://www.suncalc.org/) — 访问于 2026-12-14
- [astral 文档](https://astral.readthedocs.io/) — 访问于 2026-12-14
- [Google 搜索语法](https://support.google.com/websearch/answer/2466433) — 访问于 2026-12-14
- [Internet Archive CDX API](https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server) — 访问于 2026-12-14
- [whatsmyname](https://github.com/webbreacher/whatsmyname) — 访问于 2026-12-14
- [Sherlock](https://github.com/sherlock-project/sherlock) — 访问于 2026-12-14
- [crt.sh](https://crt.sh/) — 访问于 2026-12-14
- [ctf-wiki OSINT](https://ctf-wiki.org/misc/osint/) — 访问于 2026-12-14
- [Nominatim](https://nominatim.org/) — 访问于 2026-12-14
