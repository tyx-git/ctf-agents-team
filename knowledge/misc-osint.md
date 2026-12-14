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

> **适用版本**: exiftool 12.7，Python 3.12（Pillow 10），浏览器（Google/Bing/Yandex），Archive.org
> **最后更新**: 2026-11-28
> **覆盖**: EXIF/元数据、反向搜图、地理定位、账号枚举、Google dorks、DNS/WHOIS、时间线
> **参考**: ctf-wiki misc, exiftool, OSINT Framework, GHD, Sherlock

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [元数据与 EXIF](#元数据与-exif)
  - [反向搜图](#反向搜图)
  - [地理定位](#地理定位)
  - [账号与用户名枚举](#账号与用户名枚举)
  - [Google Dorks](#google-dorks)
  - [DNS 与 WHOIS](#dns-与-whois)
  - [时间线与归档](#时间线与归档)
  - [文件与文档线索](#文件与文档线索)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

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

### Step 1：收集线索

元数据、图片内容、题目文字、附件。

### Step 2：分类

地点/人物/账号/文件/时间。

### Step 3：验证

每条线索至少两个独立来源；地图/搜图/账号交叉。

### Step 4：收敛

排除矛盾线索；确定候选。

### Step 5：提交

按题目要求格式（坐标/地名/用户名/flag）。

### Step 6：复盘

记录有效线索与工具，便于同类题。

## 常见变体与绕过

- **EXIF 被清**：看缩略图/XMP/文件尾。
- **图片被裁剪**：反向搜图找原图。
- **地点在室内**：看插座/家具/语言/窗外。
- **账号私有**：看缓存/第三方聚合。
- **域名隐私保护**：查历史 WHOIS/证书。
- **时间混淆**：时区/夏令时。

## 工具与脚本模板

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

验证：两个独立来源；地图街景一致；时间线自洽。

## 进阶方向

- 卫星图/地形分析。
- 社交媒体关系图。
- 航班/船舶追踪（ADS-B/AIS）。
- 暗网/泄露库检索（合规）。
- 自动化 OSINT 管线。

## 参考来源

- [ctf-wiki Misc](https://ctf-wiki.org/misc/introduction/) — 访问于 2026-11-28
- [ExifTool](https://exiftool.org/) — 访问于 2026-11-28
- [OSINT Framework](https://osintframework.com/) — 访问于 2026-11-28
- [Google Hacking Database](https://www.exploit-db.com/google-hacking-database) — 访问于 2026-11-28
- [Sherlock](https://github.com/sherlock-project/sherlock) — 访问于 2026-11-28
- [Wayback Machine](https://archive.org/web/) — 访问于 2026-11-28
- [crt.sh](https://crt.sh/) — 访问于 2026-11-28
- [imagehash](https://github.com/JohannesBuchner/imagehash) — 访问于 2026-11-28
