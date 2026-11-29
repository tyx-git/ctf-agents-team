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
