---
title: CTF Misc - 二维码与条码深度修复
categories: ["misc"]
topics:
  - QR 版本与容量
  - 格式信息与版本信息
  - Reed-Solomon 纠错与交织
  - 掩码与模块放置
  - 损坏二维码修复
  - Aztec 与 Data Matrix
  - PDF417 与 Code128
  - 透视变形与分块扫描
signals:
  - 含三个回字定位角的黑白图
  - zbarimg 报 scanned 0 barcode symbols
  - ZXing NotFoundException
  - qrazybox 工作区文件
  - 条纹状条形码截图
  - 图片边缘被裁掉或反色
load_when: 附件是二维码或条形码图片、扫描器报找不到码、需要手工重建损坏模块或从多张图中拼出完整编码。
---

# CTF Misc - 二维码与条码深度修复

> **适用版本**: zbar 0.23.92、zxing-cpp 2.3、QRazyBox（Web）、python-qrcode 7.4、Zint 2.13
> **最后更新**: 2026-11-29
> **覆盖**: QR 版本/格式信息/RS 纠错/掩码/模块放置、损坏码手工重建、Aztec/DataMatrix/PDF417/Code128/EAN、透视与分块恢复
> **参考**: ISO/IEC 18004（QR）、thonky 教程、ZXing 实现、ZBar 与 Zint 文档

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [QR 版本容量与纠错等级](#qr-版本容量与纠错等级)
  - [功能图形与格式版本信息](#功能图形与格式版本信息)
  - [数据编码与 RS 交织](#数据编码与-rs-交织)
  - [掩码与模块放置](#掩码与模块放置)
  - [Aztec DataMatrix PDF417](#aztec-datamatrix-pdf417)
  - [一维码 Code128 与 EAN](#一维码-code128-与-ean)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

QR 题的常见陷阱是**用扫描器当结论**：zbarimg 扫不出就以为码坏了，其实多半是裁剪、反色或缺少静区，码本身完好。

第一信号：

- 图片里有三个 7×7 的"回"字定位角，或只有条纹（一维码）。
- `zbarimg` 输出 `scanned 0 barcode symbols`、ZXing 抛 `NotFoundException`——不是没码，是参数/预处理不对。
- 码被裁到只剩主体、边缘缺静区，或整体反色（白底黑块变黑底白块）。
- 二维码是斜的、有透视，或由多张截图拼成（每张只有一部分）。
- 分辨率不足：单个模块不到 3 像素，`zbarimg` 会静默失败。
- 出现 `qrazybox`/`QRazyBox` 工程或导出的文本矩阵。

五分钟检查清单：

```bash
file qr.png; python3 -c "from PIL import Image;im=Image.open('qr.png');print(im.size,im.mode)"
zbarimg -q --raw qr.png; echo "rc=$?"
python3 -c "import cv2;d=cv2.QRCodeDetector();print(d.detectAndDecode(cv2.imread('qr.png')))"
zbarimg -Sdisable -Sqrcode.enable qr.png   # 只开 QR，减少误检
```

| 现象 | 推断 | 首试动作 |
|---|---|---|
| 扫不出但肉眼看得到 | 静区/对比/分辨率 | 放大 3 倍、补白边、二值化 |
| 只有部分码图 | 分块题 | 拼接与逐块扫描，先看静区 |
| 有透视/旋转 | 拍摄变形 | 四点透视校正后再扫 |
| 有彩色噪点 | 掩码/logo 遮挡 | 按 H 级容错直接扫，或手工补 |
| 扫出乱码 | 编码/ECI/掩码问题 | 用 qrazybox 看格式信息 |
| 条纹码扫不出 | 一维码方向/密度 | 旋转 90°、按行降采样 |

## 核心知识点

### QR 版本容量与纠错等级

版本 1–40，边长 `17 + 4*version`（21 到 177）。纠错等级 L/M/Q/H 对应约 7%/15%/25%/30% 的码字恢复能力。同一版本下 H 级数据容量最小、块数最多——CTF 里"码很密但内容短"通常就是 H 级。

- 版本 1、L 级：26 个码字（19 数据 + 7 纠错）；版本 40、L 级：3706 个码字。
- 字节模式容量：v1-L 17 字节，v10-L 174 字节，v40-L 2953 字节。
- Micro QR：M1 11×11 到 M4 17×17，只有 1 个定位角，格式信息仅 15 位中的 3 位数据。
- 码的版本还能从"对齐图案数量"反推：`floor(v/7) + 2` 个坐标值。

### 功能图形与格式版本信息

固定图形（不计入数据区）：

- 定位图案 7×7，由 7×7 黑框、5×5 白框、3×3 黑心组成；三个角各一，第四个角不放。
- 分隔符：定位图案外侧一圈白，宽 1 模块。
- 定时图案：第 6 行与第 6 列的黑白交替，用于确定模块尺寸。
- 对齐图案 5×5（黑框 5×5、白 3×3、黑心 1×1），按坐标表放置，跳过与定位图案重叠的三处。
- 暗模块：`(8, 4*version+9)` 恒为黑。

格式信息（15 位）放在定位角两侧：5 位数据 = 2 位纠错等级 + 3 位掩码号，经 BCH(15,5)（生成多项式 `0x537`）编码后与 `0x5412` 异或。纠错等级位：L=01、M=00、Q=11、H=10。

版本信息（18 位）只在 v≥7 出现：6 位版本号 + 12 位 BCH(18,6)（同样 `0x537`），放在右上与左下定位图案旁。**损坏码修复的第一手线索就是这两位信息**：读出掩码号才能反掩码，读出等级才能算块数。

### 数据编码与 RS 交织

数据区按模式段拼接：数字 `0001`、字母数字 `0010`、字节 `0100`、汉字 `1000`、ECI `0111`、结构化追加 `0011`。每段 = 4 位模式 + 字符计数（宽度随版本组变化：v1–9 字节模式 8 位，v10–26 为 16 位）+ 数据。

收尾：最多 4 位 `0000` 终止符 → 补零到字节边界 → 交替填充 `0xEC`、`0x11`。

纠错：GF(256)、本原多项式 `0x11D`；数据码字按块分组（组内块数、每块数据码字数由版本+等级查表），每块独立算 RS 校验，再**按列交织**：先交织所有数据码字，再交织所有纠错码字。剩余位（remainder bits）按版本补 0：v2–6 为 7 位，v7–13 为 0 位，v14–20 为 3 位。

交织是手工修复最容易错的地方：改一个模块等于改一个码字，位置必须在"交织后的坐标"上算。

### 掩码与模块放置

8 种掩码，对数据模块坐标 `(row, col)` 满足条件则取反：

| 号 | 条件 | 号 | 条件 |
|---|---|---|---|
| 0 | `(r+c) % 2 == 0` | 4 | `(r/2 + c/3) % 2 == 0` |
| 1 | `r % 2 == 0` | 5 | `(r*c) % 2 + (r*c) % 3 == 0` |
| 2 | `c % 3 == 0` | 6 | `((r*c) % 2 + (r*c) % 3) % 2 == 0` |
| 3 | `(r+c) % 3 == 0` | 7 | `((r+c) % 2 + (r*c) % 3) % 2 == 0` |

掩码号写在格式信息里，扫描器读格式信息后自动反掩码；**手工修复时必须同时反掩码**，否则补对的模块也会被解错。放置顺序：从右下角起，两列一组蛇形向上/向下，跳过第 6 列（定时列），跳过所有功能图形。

### Aztec DataMatrix PDF417

- **Aztec**：中心同心方环（bullseye）+ 环绕的 mode message，层数 1–32；数据码字按位宽 6/8/10/12 bit 选 GF(64/256/1024/4096) 的 RS，mode message 用 GF(16)。带参考网格（reference grid）的版本更易定位。
- **Data Matrix**：ECC200 有 L 形实线定位边 + 交替明暗的定时边，尺寸 10×10 到 144×144；RS 用 GF(256)、本原多项式 `0x12D`；编码模式 ASCII/C40/Text/X12/EDIFACT/Base256，Base256 随机化加 `255` 偏移。
- **PDF417**：堆叠式，码字 17 模块、共 929 个值，3–90 行、1–30 列，纠错 0–8 级；行指示符（row indicator）编码行号/列数/等级，起始/终止图案固定。
- **MicroPDF417 / rMQR / Han Xin**：多为变体，先判"不是标准 QR"再换库。

### 一维码 Code128 与 EAN

- **Code 128**：107 个图案（0–106），起始码 A=103、B=104、C=105，校验和 = `(起始值 + Σ(位置*值)) % 103`，终止符 13 模块（含 2 模块终止条）。字符集 A/B/C 可在流中切换（code 99/100/101）。
- **EAN-13**：95 模块；左护线 `101`、中护线 `01010`、右护线 `101`；左侧 6 位用 L/G 两套编码，**第一位数字由左侧奇偶图案决定**；右侧统一 R 编码；第 13 位是 mod 10 校验位。
- **UPC-A/EAN-8/ITF**：结构同类，ITF 是交叉二五码，需成对数字。
- 一维码常见失败原因是"横向拉伸不足"（每模块 <2 像素）和"条纹方向错"（需旋转 90° 后按行扫描）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（ISO/IEC 18004 的版本容量、Reed-Solomon 纠错、BCH 格式信息是否仍现行）｜L2 实现/库层（zbar、zxing-cpp、python-qrcode、Zint 的具体版本行为）｜L3 工具/环境层（扫描器默认参数、动态库依赖、Web 工具可用性）｜L4 题型/出题层（给整码直接扫，还是给缺损码考手工重建）。
- **L1｜RS 纠错与 BCH 格式/版本信息**：仍然成立。GF(256)/本原多项式 0x11D、BCH(15,5) 生成多项式 0x537、18 位版本信息这些结构自第 2 版起没动过，ISO/IEC 18004:2015 只补了 Micro QR 与 ECI 的细节；zbar 0.23.92 与 zxing-cpp 2.3 都是按同一张表实现，所以"读格式信息反推掩码号与等级"这条手工修复主线到 2026 年仍然有效。
- **L2｜zbar 0.23.92 的定位**：窗口收窄。`zbarimg -q --raw` 仍是最快的命令行入口，但 0.23.92 之后项目基本只做安全修补（2023–2026 无大改），对透视、低分辨率、反色的容忍度明显低于 zxing-cpp；2023 年后的题建议 zbar 与 zxing 双跑，把 `scanned 0 barcode symbols` 当成"需要预处理"而不是"码坏了"。
- **L2｜zxing-cpp 2.3 与 pyzbar 的依赖链**：条件可用。zxing-cpp 2.3 的 `read_barcode` 一次返回格式、位置与文本，可以当主判；但 pyzbar 走 ctypes 找系统 libzbar，Windows 上 Python 3.12（2023-10）必须先把 `libzbar-64.dll` 放进 PATH 才能 import，Linux 要装 `libzbar0`，容器里经常缺，脚本要 try/except 降级到 `zxingcpp`。
- **L2｜python-qrcode 7.4 与 Zint 2.13**：条件可用。生成侧 `qrcode.make()` 的 `version`/`error_correction`/`border` 语义没变，Zint 2.13（2023-11）一条命令能出 Aztec/DataMatrix/PDF417 对照图；真正容易踩的是生成默认带 4 模块静区边框，和题给图片直接逐像素 diff 永远对不上，要比就比 0/1 模块矩阵。
- **L1｜掩码与模块放置**：仍然成立。8 种掩码条件与从右下角起两列一组蛇形向上/向下的放置顺序是规范的一部分，手工修复必须先反掩码再补模块，否则补对的模块也会被解错；变的是入口——2023 年后更多题直接给 qrazybox 工程或导出的 0/1 矩阵，而不是让你从截图里数模块。
- **L3｜QRazyBox 工作流**：仅历史题。QRazyBox 停更在 2017 年前后，纯前端 JS，本地打开仍可用，但把它当主力修复工具的题在 2023 年后明显减少；现在更常见的是"给缺损图 + 给编码规则"让你自己写 RS 重算脚本，QRazyBox 只剩可视化核对的作用。
- **L3｜分辨率与扫描器默认参数**：窗口收窄。手机拍摄题普遍单模块 2–3 px，`zbarimg` 默认不放大、不二值化会静默失败；OpenCV 4.10（2024-06）的 `QRCodeDetector` 与 contrib 的 `wechat_qrcode` 对透视更鲁棒，先放大 3 倍、补 4 模块静区、再二值化，通常比换库更有效。
- **L4｜Aztec / DataMatrix / PDF417**：条件可用。这三种是独立标准（ISO/IEC 24778、16022、15438）而非 QR 变体：zbar 0.23.92 只覆盖部分一维码与 QR（2024 年仍如此），DataMatrix 要 zxing-cpp 或 libdmtx，Aztec 基本只有 zxing 系支持；题面出现中心同心方环或 L 形实线定位边就换库，硬套 QR 流程会空耗半小时。
- **L4｜Code128 与 EAN 校验**：仍然成立。Code128 的 mod 103 校验（起始值加位置加权求和）、EAN-13 的 mod 10 与"首位由左侧奇偶图案决定"这些规则没变；一维码题九成败在每模块不足 2 px 和条纹方向错，与库版本无关，旋转 90° 后按行投影降采样仍是首选，2024 年后的变体多是在整页截图里叠噪声。
- **验证**：`zbarimg -q --raw qr.png; echo $?` 与 `python -c "import zxingcpp,cv2;print(zxingcpp.read_barcode(cv2.imread('qr.png')))"` 双跑，两者都空再进预处理；手工修完用 `qrcode` 生成一张已知内容的 v1-L 码，核对格式信息 15 位反解出的掩码号与纠错等级是否自洽，这是最快发现补错方向的方法。

## 攻击链与解题流程

### Step 1 原始证据与多扫描器交叉

```bash
zbarimg -q --raw qr.png; zbarimg -q --raw --oneshot qr.png 2>&1 | head
python3 -c "import zxingcpp;print(zxingcpp.read_barcode(__import__('cv2').imread('qr.png')))" 2>/dev/null || true
```

先确认"到底能不能扫"。不同库对裁剪/反色容忍度不同，两个都失败再进预处理。

### Step 2 预处理矩阵

```bash
python3 - <<'PY'
from PIL import Image, ImageOps
im = Image.open('qr.png').convert('L')
for name, x in [('inv', ImageOps.invert(im)), ('big', im.resize((im.width*3, im.height*3), Image.NEAREST))]:
    x.save(name + '.png')
PY
zbarimg -q --raw inv.png big.png
```

前提：码未被裁掉定位角。失败分支：放大后更糟说明是透视不是分辨率，转 Step 3。

### Step 3 几何校正与分块

```python
import cv2, numpy as np
im = cv2.imread('qr.png', 0)
pts = cv2.goodFeaturesToTrack(im, 4, 0.01, 10)   # 需实测：角落检测，失败改用轮廓
if pts is not None:
    src = np.float32([p[0] for p in pts]); dst = np.float32([[0,0],[511,0],[511,511],[0,511]])
    M = cv2.getPerspectiveTransform(src, dst)
    cv2.imwrite('warp.png', cv2.warpPerspective(im, M, (512, 512)))
```

失败分支：特征点少于 4 个（码被遮挡）→ 手工量四角；多图分块则先按静区（全白列/行）切分，再逐块扫描。

### Step 4 手工重建（qrazybox 路线）

```bash
# 无网环境可装 zxing-cpp / zbar，本地重建用像素矩阵
python3 -c "from PIL import Image;im=Image.open('qr.png').convert('1');w,h=im.size;print(w,h)"
```

在 QRazyBox 里：导入图片 → 校准网格 → 读格式信息（等级+掩码）→ 反掩码 → 逐块填已知模块 → 用 RS 纠错补剩余。要点是**先定版本**（数对齐图案/量边长），再定格式信息，最后才碰数据区。

### Step 5 解码与验证

把重建矩阵导出后跑 `zbarimg`/`zxingcpp` 双验证；若内容含 `flag{`，再用 python-qrcode 重新生成同内容码，与修复矩阵逐模块比对——差异应全部落在被擦除区域内。

## 常见变体与绕过

- **反色码**：`ImageOps.invert` 或 zbar 的 `-Sqrcode.enable` 重试；注意静区也反成黑色时需先扩白边。
- **镜像/旋转**：zbar 支持旋转，但镜像需 `cv2.flip`；镜像码的格式信息位置会变，读不出来就是镜像。
- **透视/弯曲**：四点校正；曲面（杯子、纸张弯折）需分块局部校正。
- **色彩通道藏码**：分别取 R/G/B 通道与 HSV 的 S/V 通道扫描。
- **低对比/半透明**：CLAHE 增强后二值化，或对多阈值结果批量扫描。
- **像素级破坏**：靠 H 级容错 + 手工补定位/定时/格式信息（这三个坏了扫描器连网格都定不了）。
- **多帧动画码**：连续帧各含一部分数据，按时间拼接（结构化追加模式含序号）。
- **微二维码/彩色码**：需专用解码器，别用标准 QR 参数硬扫。

## 工具与脚本模板

```python
# 1. 多预处理批量扫描（zbarimg + zxing-cpp 双引擎）
import subprocess, cv2, zxingcpp
im = cv2.imread("qr.png", cv2.IMREAD_GRAYSCALE)
cands = {"raw": im, "otsu": cv2.threshold(im, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1],
         "inv": 255 - im}
for name, img in cands.items():
    cv2.imwrite(f"_{name}.png", img)
    print(name, "zxing:", [b.text for b in zxingcpp.read_barcodes(img)])
    print(name, "zbar:", subprocess.run(["zbarimg", "-q", "--raw", f"_{name}.png"],
                                        capture_output=True, text=True).stdout.strip())
```

```python
# 2. 估模块尺寸并导出文本矩阵（供 qrazybox 对照）
from PIL import Image
im = Image.open("qr.png").convert("L")
w, h = im.size
# 需实测：用左上定位图案 7 模块宽度估 module size
row = [im.getpixel((x, h // 8)) < 128 for x in range(w)]
first = row.index(True); last = len(row) - row[::-1].index(True)
mod = (last - first + 1) / 7.0
print("module_px", round(mod, 2), "size", w, h)
```

```bash
# 3. 常用命令
zbarimg -q --raw *.png; zbarimg -Sdisable -Sqrcode.enable -q qr.png
pip install zxing-cpp; python3 -c "import zxingcpp;print(zxingcpp.read_barcodes('qr.png'))"
qr "flag{test}" > check.png            # 反向验证：能不能扫出自己生成的码
zint -b 58 -d "flag{x}" -o ean.png     # 58=EAN-13 等，需实测
```

## 易错点与验证

| 易错点 | 后果 | 如何确认假设 |
|---|---|---|
| 只信 zbar 一次结果 | 误判"码坏了" | 换 zxing-cpp 与 cv2 交叉验证 |
| 忘了静区 | 边界模块被丢 | 扫描前四周补 4 模块白边 |
| 放大用双线性 | 模块边缘糊 | 用 NEAREST，整数倍放大 |
| 未反掩码就补模块 | 补了也解错 | 先读格式信息里的掩码号 |
| 版本判错 | 对齐图案/容量全错 | 数 `(17+4v)` 边长与对齐图案数 |
| 交织位置按行算 | 纠错块全错 | 按"列交织"重排后再 RS |
| 一维码横向不足 | 静默失败 | 每模块 ≥3 像素再扫 |
| Micro QR 当标准码 | 参数全不匹配 | 看到单定位角就换库 |

验证准则：修复后的矩阵必须能被两个独立解码器读出同一文本，且 RS 校验通过（qrazybox 会显示纠错剩余）；只有肉眼比对、没有校验通过的，标"仅推测"。

## 进阶方向

- 自己实现 RS(255,k) 解码（Berlekamp-Massey / 欧几里得），对交织后的码字做删除+纠错。
- 手工重建全流程脚本化：自动读格式信息、反掩码、按块重组。
- Aztec 的 mode message 与参考网格解析。
- 多帧/结构化追加的时序拼接。
- 从频谱图、音频或视频帧中提取条码（跨模态取证）。

## 参考来源

- [QR Code Tutorial (Thonky)](https://www.thonky.com/qr-code-tutorial/) — 访问于 2026-11-29
- [ZXing](https://github.com/zxing/zxing) — 访问于 2026-11-29
- [ZXing-C++](https://github.com/zxing-cpp/zxing-cpp) — 访问于 2026-11-29
- [ZBar bar code reader](https://github.com/mchehab/zbar) — 访问于 2026-11-29
- [QRazyBox](https://github.com/Merricx/qrazybox) — 访问于 2026-11-29
- [python-qrcode](https://github.com/lincolnloop/python-qrcode) — 访问于 2026-11-29
- [Zint Barcode Generator Manual](https://zint.org.uk/manual/) — 访问于 2026-11-29
- [Information capacity and versions of QR Code (DENSO WAVE)](https://www.qrcode.com/en/about/version.html) — 访问于 2026-11-29
