---
title: CTF Misc - 卫星遥感与地理空间数据
categories: ["misc"]
topics:
  - GeoTIFF 的 GeoKey 与坐标变换
  - 卫星任务的波段命名与产品格式
  - SHP/KML/GeoJSON 与地图瓦片换算
  - WGS84 / GCJ-02 / UTM 坐标系统转换
  - TLE 轨道根数与太阳几何反推
signals:
  - exiftool 输出中出现 ModelPixelScaleTag / GeoKeyDirectoryTag / 34735 等 tag
  - 文件是 .tif 但 gdalinfo 报 "not georeferenced" 或坐标系为未知
  - 目录里出现 .shp/.shx/.dbf/.prj 三件套（少任一件即残缺）
  - 给出一段两行轨道根数（以 "1 " 和 "2 " 开头的 69 字符行）
load_when: 题目给 GeoTIFF/SHP/KML 等地理数据文件、给卫星影像要求定位或反推拍摄时间、或给 TLE 要求算某时刻星下点时加载本文
---

# CTF Misc - 卫星遥感与地理空间数据

> **适用版本**：GDAL 3.x、ExifTool 12.x+、python-sgp4 2.2x、pyproj 3.x、Sentinel-2 L1C/L2A（Processing Baseline 04.00+）、Landsat 8/9 Collection 2
> **最后更新**：2026-12-08
> **覆盖**：GeoTIFF 内部 tag 结构、遥感产品波段体系、矢量格式、瓦片投影换算、坐标系统差异、轨道与太阳几何反推
> **参考**：OGC GeoTIFF 1.1 规范、GDAL 文档、RFC 7946 GeoJSON、OSM Slippy map tilenames、CelesTrak TLE FAQ

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

地理数据题的入口判断只有一件事：**这个文件带不带地理参考（georeferencing）**。带参考的 TIFF 能直接算出每个像素的经纬度，没有参考的只是一张普通图片，必须靠地标比对。所以拿到文件先跑 `gdalinfo` 和 `exiftool -a -u -g1`，再决定走"算坐标"路线还是"看图找地标"路线。

与 `misc-osint.md` 的分工：那一篇讲线索收集与反向搜图/街景定位（人肉定位的方法论）；本文讲**数据本身**——文件里的投影参数、坐标系定义、轨道根数怎么换算成坐标。先按那篇的思路锁定大致区域，再用本文的公式把像素/时间精确算出来。另 `misc-radio-pager-adsb.md` 讲 ADS-B 解调、`misc-drone-gps.md` 讲 MAVLink/NMEA，都是接收端的协议层，与卫星影像的栅格数据处理不重叠。

```bash
gdalinfo target.tif | head -40          # 关键看 Coordinate System / Origin / Pixel Size
exiftool -a -u -g1 target.tif | grep -iE 'geo|tiepoint|pixel|scale|epsg|citation'
ogrinfo -so -al target.shp              # 矢量文件：图层名 + 要素数 + CRS
python -c "import tifffile;print(tifffile.TiffFile('target.tif').pages[0].tags)"
```

| 现象 | 推断 | 首试动作 |
| --- | --- | --- |
| `gdalinfo` 有 `Origin`/`Pixel Size` 且 CRS 正常 | 标准 GeoTIFF，可直接换算像素坐标 | 套 `ModelTiepoint`+`ModelPixelScale` 公式 |
| `gdalinfo` 报 `not georeferenced` 但文件是 TIFF | 地理 tag 被剥掉或本来就没写 | `tifffile` 直读 tag 列表，看 33550/33922 是否真缺 |
| `exiftool` 出现 `GeoKeyDirectoryTag` 却无 `ModelTiepoint` | 只有 GeoKey 没有仿射参数，常见于裁剪后的产物 | 找 `ModelTransformation`(34264) 或同名 `.tfw` 旁挂文件 |
| 目录里有 `.shp` 但没有 `.dbf` | 属性表被单独拿出，坐标还能读、属性全丢 | 用 `ogrinfo` 只读几何，属性去别处找 |
| 一串 69 字符、以 `1 `/`2 ` 开头的行 | TLE 两行根数 | 用 sgp4 算指定时刻的 ECEF/TEME 坐标 |
| 图片经纬度对得上但地物整体偏移几百米 | WGS84 与 GCJ-02 混淆（国内底图） | 用 eviltransform 反向纠偏后再比对 |
| 影像上有整齐的 256×256 分块痕迹 | 瓦片拼接（XYZ/TMS）产物 | 按 `z/x/y` 反算每块左上角经纬度 |
| TIFF 体积远大于像素数所需 | 内含 overview/金字塔或 COG 结构 | `gdalinfo` 看 `Overviews` 与 `LAYOUT=COG` |

---

## 核心知识点

### GeoTIFF：三组 tag 决定一切

GeoTIFF 就是在普通 TIFF 里塞了几个私有 tag。判读顺序固定：

| Tag | 十进制 ID | 类型 | 含义 |
| --- | --- | --- | --- |
| `ModelPixelScaleTag` | 33550 | DOUBLE×3 | 每像素的 X/Y/Z 尺度（地理坐标系下单位是度，投影坐标系下是米） |
| `ModelTiepointTag` | 33922 | DOUBLE×6 | `(I,J,K, X,Y,Z)`，把栅格坐标钉到地理坐标 |
| `ModelTransformationTag` | 34264 | DOUBLE×16 | 4×4 仿射矩阵，与上面两个互斥（有它就不用 tiepoint） |
| `GeoKeyDirectoryTag` | 34735 | SHORT×N | 键目录，前半是版本与键数，之后每 4 个 SHORT 一个键 |
| `GeoDoubleParamsTag` | 34736 | DOUBLE×N | 键值中 double 类型的实际数据 |
| `GeoAsciiParamsTag` | 34737 | ASCII | 键值中的字符串（以竖线分隔），**藏 flag 的高发区** |

`GeoKeyDirectory` 的结构：前 4 个 SHORT 是 `KeyDirectoryVersion, KeyRevision, MinorRevision, NumberOfKeys`，其后每 4 个 SHORT 为 `KeyID, TIFFTagLocation, Count, Value_Offset`——`TIFFTagLocation=0` 表示值就是 `Value_Offset` 本身，否则要去 34736/34737 里按偏移取。

常用 GeoKey：`1024 GTModelTypeGeoKey`（1=投影、2=地理）、`1025 GTRasterTypeGeoKey`（1=PixelIsArea、2=PixelIsPoint）、`1026 GTCitationGeoKey`（自由文本，常被塞 flag）、`2048 GeographicTypeGeoKey`（4326=WGS84）、`2054 GeogAngularUnitsGeoKey`（9102=度）、`3072 ProjectedCSTypeGeoKey`（32633=WGS84/UTM 33N）、`3076 ProjLinearUnitsGeoKey`（9001=米）。

像素→地理坐标（最常见的 tiepoint 是左上角 `(0,0,0, X0,Y0,0)`）：

```
lon = X0 + col * ScaleX
lat = Y0 - row * ScaleY      # 行号向下增大，纬度减小
```

注意 `ModelPixelScale` 的 Y 通常是正数，负号要自己加；`PixelIsPoint` 时像素坐标代表采样点中心，与 `PixelIsArea` 差半个像素——边界对齐类题目里这半像素就是错位的来源。

### 卫星任务的波段体系与产品格式

**Sentinel-2 MSI** 共 13 个波段，空间分辨率三档：B2/B3/B4/B8 为 10 m，B5/B6/B7/B8A/B11/B12 为 20 m，B1/B9/B10 为 60 m。产品分 `L1C`（大气层顶反射率）与 `L2A`（地表反射率，含 `SCL` 场景分类与 `AOT`）。命名如 `S2B_MSIL2A_20240101T030549_N0510_R075_T50SMG_...`，其中 `T50SMG` 是 MGRS 瓦片号（UTM 带 50 + 方格）。单波段文件是 `.jp2`（JPEG2000），新版也有 COG 分发。

**Landsat 8/9 OLI/TIRS**：B1 海岸气溶胶、B2 蓝、B3 绿、B4 红、B5 NIR、B6/B7 SWIR，B8 全色 15 m，B10/B11 热红外（原始 100 m，产品重采样到 30 m）。Collection 2 的 `L2SP` 产品已做地表反射率与地表温度。

**COG（Cloud Optimized GeoTIFF）**：仍是 TIFF，但要求内部分块（tiled）+ overview 金字塔 + 元数据在前部，支持 HTTP range 只取需要的块。识别看 `gdalinfo` 的 `LAYOUT=COG` 或 `IMAGE_STRUCTURE` 里的 `COMPRESSION=LZW/DEFLATE`。

判读优先级：文件名里的 `TxxXXX` / `LC08_L2SP_...` 给出瓦片与时间；`.jp2` 说明是 Sentinel-2；`.tif` 且带 `_B04` 之类后缀说明是单波段导出。

### 矢量与瓦片：SHP / KML / GeoJSON / XYZ

**Shapefile 三件套**：`.shp` 存几何、`.shx` 存索引、`.dbf` 存属性（外加可选 `.prj` 坐标系、`.cpg` 编码）。`.shp` 头 100 字节：偏移 0 的 `9994`（大端）是文件码，偏移 24 的文件长度单位是 **16-bit word**（×2 才是字节），偏移 32 的 shape type（1=Point、3=PolyLine、5=Polygon、8=MultiPoint）。每条记录前 8 字节是 `record number`（从 1 起，大端）+ `content length`（同样是 word 数），Polygon 内容里依次是 bbox（4×double）、`numParts`、`numPoints`、parts 索引数组、点坐标数组。`.shx` 每 8 字节一条，给出该记录在 `.shp` 里的偏移（单位还是 word）。

**KML/KMZ**：KML 是 XML，`<coordinates>` 里的顺序是 **`lon,lat,alt`**（与 GeoJSON 一致，与日常口语"经纬度"相反）。KMZ 就是 ZIP，里面通常是 `doc.kml` + `files/` 下的 GroundOverlay 图片。

**GeoJSON**（RFC 7946）：`FeatureCollection` → `Feature` → `geometry`，坐标顺序固定 `[经度, 纬度]`，且规范要求 WGS84；老数据里可能带 `"crs"` 字段（已废弃）。

**瓦片换算**（XYZ 方案，OSM/Google 通用，`n = 2^z`）：

```
x = floor((lon + 180) / 360 * n)
y = floor((1 - ln(tan(lat·π/180) + 1/cos(lat·π/180)) / π) / 2 * n)

lon = x / n * 360 - 180
lat = atan(sinh(π * (1 - 2*y/n))) * 180/π
```

TMS 方案的 y 轴与 XYZ 相反：`y_tms = n - 1 - y_xyz`。拼接复原时只要知道任意一块的 `z/x/y`，就能推出整幅图的范围。

### 坐标系统：WGS84、GCJ-02、UTM、CGCS2000

- **WGS84（EPSG:4326）**：GPS 原始坐标，全球通用，单位度。
- **Web Mercator（EPSG:3857）**：瓦片用的投影，单位米，只适合显示不适合量距。
- **GCJ-02**：国内地图的强制偏移（"火星坐标"），对 WGS84 加非线性偏移，量级在几百米（需实测当地偏移）。百度在此基础上再转 BD-09。CTF 里比对卫星图与国内底图时必须先纠偏。
- **UTM**：分带投影，带号 `zone = floor((lon + 180) / 6) + 1`，中央经线 `zone*6 - 183`，假东 500000 m。EPSG 编码规则：北半球 `32600 + zone`，南半球 `32700 + zone`（如 33N = 32633）。
- **CGCS2000**：中国大地坐标系，与 WGS84 在厘米级兼容（工程上常直接混用，需实测精度要求）。

判坐标系最快的办法：`gdalinfo` 的 `AUTHORITY["EPSG","xxxx"]`，或 `.prj` 里的 WKT 第一行 `PROJCS`/`GEOGCS`。只有 `GEOGCS` 说明是经纬度，`PROJCS` 说明是投影坐标（数值会是几十万米级别）。

### 轨道与太阳几何：TLE 与阴影反推

**TLE 两行根数**每行 69 字符：第 1 行第 19–20 列是历元年份、21–32 列是历元（年积日.小数）；第 2 行第 9–16 列是轨道倾角、18–25 列是升交点赤经、27–33 列是偏心率（小数点省略，前面补 `0.`）、35–42 列是近地点幅角、44–51 列是平近点角、53–63 列是平均运动（圈/天）。末位是 mod 10 校验和。

```
周期 T = 1440 / 平均运动        (分钟)
半长轴 a = (μ / n²)^(1/3)       μ=398600.4418 km³/s², n = 平均运动×2π/86400 (rad/s)
高度 h = a - 6378.137           (km)
```

`sgp4` 输出的是 TEME 坐标系（近似地心惯性），转经纬度还要做 GMST 旋转；CTF 里常见的是"给 TLE 和时间求星下点经纬度"，用 `sgp4` 拿 ECEF 后直接 `atan2` 即可。

**太阳几何**（由阴影反推时间/纬度）：

```
δ  = 23.44° × sin(360/365 × (284 + N))         # Cooper 近似，N 为年积日
H  = 15° × (TST - 12)                          # 时角，TST 为真太阳时
sin(α) = sin(φ)sin(δ) + cos(φ)cos(δ)cos(H)     # α 为太阳高度角，φ 为纬度
cos(A) = (sin(δ) - sin(α)sin(φ)) / (cos(α)cos(φ))   # A 为方位角，H>0 时 A = 360° - A
```

阴影长度 `L` 与物体高度 `h` 的关系是 `L = h / tan(α)`。反推链条：量出 `L/h` 得 `α`，再量阴影朝向得太阳方位 `A`（阴影朝向 = `A + 180°`），联立 `α` 与 `A` 即可解出 `φ` 与 `H`，`H` 换算成 UTC 时刻。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 格式/标准层（GeoTIFF 的 tag 语义、RFC 7946 的坐标顺序、TLE 的 69 字符布局）｜L2 处理库层（GDAL 3.x、python-sgp4 2.2x、pyproj 3.x、ExifTool 13.x）｜L3 数据/环境层（Sentinel-2 的处理基线、瓦片源的鉴权、卫星产品的退役）｜L4 题型层（算四角坐标、从 tag 取 flag，还是由阴影反推时间）。L1 定义了公式，L3 决定公式里的输入还对不对。
- **L1｜GeoTIFF 的三组 tag**：仍然成立。OGC GeoTIFF 1.1（2019）仍是现行标准，33550/33922/34264/34735 的编号与 DOUBLE×3、DOUBLE×6、SHORT×N 的布局未变；正文 §三组 tag 的判读顺序与 `lon = X0 + col*ScaleX`、`lat = Y0 - row*ScaleY` 可以照用，注意 ScaleY 本身通常是正数。
- **L1｜GeoJSON 与 KML 的坐标顺序**：仍然成立。RFC 7946（2016）固定 `[经度, 纬度]` 并要求 WGS84，KML 的 `<coordinates>` 同样是 `lon,lat,alt`；把顺序当"经纬度"仍是最高频的翻车点，正文 §易错点 表里"点到南极或太平洋"那条说的就是它。
- **L1｜TLE 两行根数**：窗口收窄。69 字符格式本身没变，但 CelesTrak 近年主推 OMM（CCSDS 502.0-B）替代 TLE 分发，历史 TLE 的可获取窗口在收窄；python-sgp4 仍只吃 TLE，题目给 OMM 时要自己转成两行根数再用。
- **L2｜GDAL 3.x**：条件可用。3.11（2025）的 `gdalinfo -json`、`-mdd all`、`cornerCoordinates` 输出结构稳定，但 3.9 起 COG 成为默认写路径，部分旧格式的 `AUTHORITY` 显示受 PROJ 9 数据影响；读 CRS 要以 WKT 为准，不能只看 EPSG 号。
- **L2｜python-sgp4 2.2x**：仍然成立。`Satrec.twoline2rv` 与 `sgp4(jd, fr)` 的接口未变，输出仍是 TEME，转经纬度必须自己做 GMST 旋转——2024 年后的版本里也没有"自动给 ECEF"的捷径，正文那句"把 TEME 当 ECEF 会差十几度经度"依旧成立。
- **L2｜pyproj 3.x**：仍然成立。`Transformer.from_crs(..., always_xy=True)` 在 PROJ 9 下仍是必须的，否则 axis order 会把经纬度对调；UTM 的 `32600 + zone`／`32700 + zone` 编码规则与"假东 500000 米"没变。
- **L3｜Sentinel-2 的 DN 偏移**：窗口收窄。Processing Baseline 04.00（2022-01）起 L2A 的 DN 整体加 1000，老脚本的 `/10000` 反射率换算要改成 `(DN-1000)/10000`；后续基线继续微调，具体数值以 Copernicus 产品说明为准，别照抄 2020 年的教程。
- **L3｜瓦片与底图源**：条件可用。XYZ 与 TMS 的换算公式（含 `y_tms = n - 1 - y_xyz`）没变，但 2023 年后国内公开瓦片源普遍要 token、OSM 也收紧了 UA 策略；离线题改为直接给瓦片文件，按 `z/x/y` 反算范围即可，不再需要联网拼图。
- **L3｜ExifTool 与 tifffile**：仍然成立。ExifTool 13.x（2024）的 `-a -u -g1` 仍能列出被重复写入的私有 tag，tifffile 2024.x 的 `page.tags` 接口稳定；`-b` 取二进制再 `strings` 仍是找"tag 里藏 flag"最快的一条路。
- **L4｜题型**：窗口收窄。2023 年前多是"算四角坐标、从 tag 取 flag"，2024 年后偏向"由阴影反推拍摄时间"与"用 TLE 算星下点"，纯 tag 读取题在降权；正文 §太阳几何 与 §轨道 两节的权重在上升，地标比对仍要配合 OSINT 那篇。
- **验证**：`gdalinfo target.tif | head -20` 应给出 CRS 与 Origin/Pixel Size，用正文公式算出的四角要与 `gdalinfo -json` 的 `cornerCoordinates` 对齐（误差小于 1 像素）；若报 `not georeferenced`，再用 `python -c "import tifffile;print(tifffile.TiffFile('t.tif').pages[0].tags)"` 确认 33550/33922 是否真的缺失。

## 攻击链与解题流程

### Step 1：定文件类型与是否带地理参考

> **目的**：区分"能算坐标"和"只能看图"，这一步错了后面全白做。
> **命令**：`file target.*`；`gdalinfo target.tif`；`exiftool -a -u -g1 target.tif | head -60`。
> **失败分支**：`gdalinfo` 直接报 `not recognized as a supported file format`，说明是 JP2/ECW 或加了自定义头——用 `xxd -l 64` 看魔数（TIFF 是 `II*\0` 或 `MM\0*`，JP2 是 `0000 000C 6A50 2020`）。

### Step 2：读元数据找 flag 或时间线索

> **目的**：CTF 里相当一部分题目的 flag 直接藏在 tag 自由文本里。
> **命令**：`gdalinfo -mdd all target.tif`；`exiftool -a -u -g1 -b target.tif | strings | head -50`；重点看 `ImageDescription`(270)、`Software`(305)、`DocumentName`(269)、`GTCitationGeoKey`、`GeoAsciiParamsTag`。
> **失败分支**：tag 全是标准值没有异常，转去看像素本身（LSB、波段拼接）；也可以查 TIFF 的尾部是否有多余数据（`exiftool` 报 `Warning: [minor] Trailer data after TIFF`）。

### Step 3：算出影像四角经纬度

> **目的**：把像素坐标和地理坐标建立对应，才能量地标。
> **命令**：套 `lon = X0 + col*ScaleX`；或用 `gdalinfo -json` 里的 `cornerCoordinates` 直接读。
> **失败分支**：`cornerCoordinates` 出现 `ERROR` 或负数越界，说明 `ModelPixelScale` 的 Y 符号写反了或被裁剪过；用 `gdal_translate -a_ullr` 手动指定范围后重算。

### Step 4：地标比对与定位

> **目的**：在无参考的图上，用地物几何关系（道路、跑道、河口、桥梁跨度）反查位置。
> **命令**：量图上两点像素距离 `d`，若已知等级公路宽度或跑道长度 `L_real`，则 `比例尺 = L_real / d`（米/像素）；再用 `misc-osint.md` 的方法按地物特征搜图。
> **失败分支**：多个候选地点几何都吻合时，用太阳方位角做二次筛选——不同纬度的同一时刻太阳高度角不同，阴影长度比对能筛掉一部分。

### Step 5：由阴影/太阳角度反推时间或纬度

> **目的**：题目只给一张图要求"拍摄时间"时，阴影是唯一可量化的时间证据。
> **命令**：量出物体高度 `h` 与影长 `L` 得到 `α = atan(h/L)`，套本文公式解 `φ`/`H`；用 NOAA Solar Calculator 交叉验证。
> **失败分支**：图里没有已知高度的物体时，改用"太阳方位角 vs 道路走向"——道路在真实世界的走向可从地图读出，与图上阴影方向做夹角即可。

### Step 6：轨道数据算时空位置

> **目的**：应对给 TLE + 时间求星下点、或给观测时刻反推卫星的题型。
> **命令**：`from sgp4.api import Satrec, jday` → `Satrec.twoline2rv(l1, l2)` → `sgp4(jd, fr)` 拿 TEME 位置，再转 ECEF/经纬度。
> **失败分支**：`sgp4` 抛 `SGP4_ERRORS` 说明 TLE 校验和或格式被改过——先算 mod 10 校验和，再看历元是否超出适用窗口（TLE 一般只保证数天精度，误差随历元距离快速增长）。

---

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| tag 塞 flag | GeoTIFF 元数据空位多 | 写进 `GTCitation`/`ImageDescription`/`Software` | `exiftool -a -u -b` 才能看到被隐藏的重复 tag |
| 剥离地理参考 | 只留像素不留坐标 | 删除 33550/33922/34735 | 此时必须走地标比对路线 |
| 外部 `.tfw` 世界文件 | TIFF 无 geotag | 6 行文本：`ScaleX, rot, rot, -ScaleY, X0, Y0` | 注意 Y 的负号与最后两行是左上角坐标 |
| 假坐标系 | CRS 写着 4326 但数值是米 | 把投影坐标伪装成经纬度 | 看数量级：经纬度不会超过 ±180/±90 |
| 瓦片拼接 | 256×256 分块痕迹 | 由 `z/x/y` 反算每块范围后拼贴 | 拼错一列会整体错位，用地物接缝校验 |
| GCJ-02 偏移 | 国内底图与卫星图对不上 | `eviltransform` 反向纠偏 | 偏移量随位置变化，不能用固定值平移 |
| 波段顺序伪装 | RGB 看起来像自然色但异常 | 拆波段重组（B8/B4/B3 假彩色） | 用地物光谱特征判断真实对应关系 |
| 多光谱隐写 | 单波段 LSB 看不出东西 | 把某波段整体作为位平面或直接当灰度图 | 先 `gdalinfo -stats` 看各波段直方图 |
| TLE 篡改 | 轨道参数不合理 | 改平近点角或历元 | 校验和会失配，重启算 mod 10 即露 |
| COG 分块截断 | 大文件只下到前几 MB | 只保留头部+前几块 | 缺失块解码为 0，表现为条带状黑区 |

---

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| GDAL / gdalinfo | 3.x | 读写所有栅格矢量格式，输出 CRS 与四角坐标 |
| ExifTool | 12.x+ | 列出全部 TIFF tag，含被重复写入的隐藏 tag |
| tifffile | 2024.x | 纯 Python 读 TIFF 原始 tag，绕过 GDAL 的标准化 |
| pyproj | 3.x | 任意 EPSG 之间坐标转换，含 UTM 正反算 |
| python-sgp4 | 2.2x | TLE 传播，输出 TEME 位置速度 |
| pyshp | 2.x | 纯 Python 读写 Shapefile 三件套 |
| Fiona / GeoPandas | 1.x | 矢量数据高层封装，带 CRS 管理 |
| eviltransform | — | WGS84 ↔ GCJ-02 ↔ BD-09 纠偏 |

### 直读 GeoTIFF tag（不依赖 GDAL）

```python
import sys, tifffile

GEO = {33550: "ModelPixelScale", 33922: "ModelTiepoint", 34264: "ModelTransformation",
       34735: "GeoKeyDirectory", 34736: "GeoDoubleParams", 34737: "GeoAsciiParams"}

def dump(path):
    tf = tifffile.TiffFile(path)
    page = tf.pages[0]
    print(f"size: {page.imagewidth} x {page.imagelength}, bands={len(page.shape) > 2 and page.shape[2] or 1}")
    for tag in page.tags.values():
        name = GEO.get(tag.code)
        if name:
            print(f"[geo] {tag.code} {name} = {tag.value}")
        elif tag.code in (269, 270, 305, 306, 315):
            print(f"[txt] {tag.code} {tag.name} = {str(tag.value)[:200]}")
    if 33550 in page.tags and 33922 in page.tags:
        sx, sy, _ = page.tags[33550].value
        i, j, _, x0, y0, _ = page.tags[33922].value
        print(f"UL corner: {x0:.8f}, {y0:.8f}  pixel: {sx}, {sy}")
        print(f"LR corner: {x0 + page.imagewidth * sx:.8f}, {y0 - page.imagelength * sy:.8f}")

if __name__ == "__main__":
    dump(sys.argv[1])
```

### 瓦片 z/x/y ↔ 经纬度正反算

```python
import math, sys

def lonlat_to_tile(lon, lat, z):
    n = 2 ** z
    x = int((lon + 180.0) / 360.0 * n)
    lat_r = math.radians(max(min(lat, 85.05112878), -85.05112878))
    y = int((1.0 - math.log(math.tan(lat_r) + 1 / math.cos(lat_r)) / math.pi) / 2.0 * n)
    return x, y

def tile_to_lonlat(x, y, z):
    n = 2 ** z
    lon = x / n * 360.0 - 180.0
    lat = math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * y / n))))
    return lon, lat

if __name__ == "__main__":
    if len(sys.argv) == 2:                       # "z/x/y"
        z, x, y = map(int, sys.argv[1].split("/"))
        print(tile_to_lonlat(x, y, z))
    else:
        lon, lat, z = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
        print(lonlat_to_tile(lon, lat, z))
```

### 阴影反推太阳高度角与纬度

```python
import math, sys

def declination(doy):
    return 23.44 * math.sin(math.radians(360 / 365 * (284 + doy)))

def from_shadow(h, L, shadow_az):
    """h: 物高；L: 影长（同单位）；shadow_az: 阴影指向（正北 0°，顺时针）"""
    alpha = math.degrees(math.atan(h / L))       # 太阳高度角
    return alpha, (shadow_az + 180) % 360        # 阴影反向即太阳方位

def solve(alpha, sun_az, doy, tol=2.0):
    """已知太阳高度角与方位角，反解纬度 φ 与时角 H（度），步进 0.1°"""
    d = math.radians(declination(doy))
    a = math.radians(alpha)
    for i in range(-900, 901):
        phi = math.radians(i / 10)
        cosH = (math.sin(a) - math.sin(phi) * math.sin(d)) / (math.cos(phi) * math.cos(d) + 1e-12)
        if abs(cosH) > 1:
            continue
        pred = (math.sin(d) - math.sin(a) * math.sin(phi)) / (math.cos(a) * math.cos(phi) + 1e-12)
        if abs(pred) > 1:
            continue
        cand = math.degrees(math.acos(pred))
        for A in (cand, 360 - cand):             # 上午/下午两支解
            if abs(A - sun_az) < tol:
                return i / 10, math.degrees(math.acos(cosH))
    return None

if __name__ == "__main__":
    h, L, az, doy = map(float, sys.argv[1:5])
    alpha, sun_az = from_shadow(h, L, az)
    print(f"sun altitude={alpha:.2f}° azimuth={sun_az:.2f}°")
    r = solve(alpha, sun_az, int(doy))
    print("(lat, hour angle):", r, "-> UTC hour ≈", None if not r else 12 - r[1] / 15)
```

---

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `ModelPixelScale` 的 Y 当负值用 | 纬度方向整体翻转 | Y 通常为正，写公式时自己减；用四角坐标与 `gdalinfo` 对照 |
| 忘记 `PixelIsArea` / `PixelIsPoint` 的半像素差 | 边缘对齐差半格 | 看 `1025 GTRasterTypeGeoKey` 的值 |
| 把 GeoJSON/KML 的坐标顺序当 `lat,lon` | 点到南极或太平洋 | RFC 7946 与 KML 都是 `lon,lat`，且数值范围可自校验 |
| 经纬度与投影坐标混用 | 数值几十万，明显超范围 | 经纬度不超过 ±180/±90，超了必是投影坐标 |
| UTM 带号算错 | 偏一个带，东西差 6° | `zone = floor((lon+180)/6)+1`，南半球 EPSG 用 327xx |
| 用 GCJ-02 偏移量做固定平移 | 附近地点对得上、远处全错 | 偏移是位置相关的，必须走完整转换算法 |
| TLE 历元过期仍使用 | 位置偏差几度以上 | 看 TLE 第 1 行 19–32 列的历元，与目标时刻比较 |
| 把 TEME 当 ECEF 直接算经纬度 | 经度差十几度 | 需做 GMST 旋转，或用库函数转换 |
| 瓦片 y 轴 XYZ/TMS 混用 | 地图南北翻转 | TMS 的 y 需 `n-1-y` 转换 |
| JP2 被当 TIFF 打开 | 报格式错误或读出乱码 | `xxd -l 12` 看魔数，JP2 是 `6A50 2020` |

验证顺序：先确认 CRS（经纬度还是投影）→ 再确认仿射参数方向与符号 → 然后算出四角坐标与 `gdalinfo` 对照 → 最后才做定位或时间反推。任何"位置算出来了"的结论，都要用第三个独立地标复核。

---

## 进阶方向

- **辐射定标与光谱分析**：把 DN 值按产品元数据转成反射率，用 NDVI/NDWI 指数区分植被与水体——题目给"找到水坝/农田"这类线索时比目视可靠。
- **SAR 影像判读**：Sentinel-1 GRD 的斑点噪声与几何畸变（叠掩、透视收缩）会误导地标识别，需先做地形校正。
- **轨道编目与历史 TLE 检索**：同一目标的历史 TLE 序列可用于反推机动时刻（平均运动突变点），是"给出观测数据求事件"类题目的核心。
- **极点与反经线处理**：Web Mercator 在 |lat| > 85.05° 失效，极区题目必须换极射赤面投影（EPSG:3413 等）。
- **时间同步误差量化**：阴影法反推时间对量测误差极敏感，`dα/dh` 在低太阳高度角时被放大，正午前后反推精度远高于清晨傍晚。

---

## 参考来源

1. [OGC GeoTIFF Standard](https://www.ogc.org/standards/geotiff/) — 访问于 2026-12-08
2. [GDAL Documentation](https://gdal.org/) — 访问于 2026-12-08
3. [RFC 7946: The GeoJSON Format](https://datatracker.ietf.org/doc/html/rfc7946) — 访问于 2026-12-08
4. [OpenStreetMap Wiki: Slippy map tilenames](https://wiki.openstreetmap.org/wiki/Slippy_map_tilenames) — 访问于 2026-12-08
5. [CelesTrak: Two-Line Element Set Format FAQ](https://celestrak.org/columns/v04n03/) — 访问于 2026-12-08
6. [python-sgp4 on PyPI](https://pypi.org/project/sgp4/) — 访问于 2026-12-08
7. [Sentinel-2 MSI: Resolutions and Bands](https://sentinels.copernicus.eu/web/sentinel/user-guides/sentinel-2-msi/resolutions/bands) — 访问于 2026-12-08
8. [ExifTool](https://exiftool.org/) — 访问于 2026-12-08
