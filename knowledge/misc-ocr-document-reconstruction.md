---
title: CTF Misc - OCR 与文档图像重建
categories: ["misc"]
topics:
  - tesseract psm/oem 与语言包选择
  - OpenCV 预处理管线与去斜校正
  - 点阵/七段数码管/验证码式字符识别
  - 版面分析与表格结构还原
  - ELA 与 copy-move 篡改检测
signals:
  - 题目附件是扫描件、截图、翻拍照片或 PDF 转出的位图
  - 需要从图像里读出 flag，但字符被扭曲、加噪、旋转或低分辨率
  - 图像包含表格/表单，答案藏在单元格对齐关系里
  - 同一文档出现两份图像，尺寸或压缩痕迹不一致
  - tesseract 输出大量空串或单字符乱码，conf 普遍低于 60
load_when: 题目给的是图像而非文本，需要把像素还原成可读字符串、表格或判断图像是否被改过时加载本文
---

# CTF Misc - OCR 与文档图像重建

> **适用版本**：tesseract 4.1–5.4、pytesseract 0.3.10+、OpenCV 4.8–4.10、PaddleOCR 2.7–3.x、easyocr 1.7、RapidOCR 1.3+（各识别模型对版本较敏感，具体精度标「需实测」）
> **最后更新**：2026-12-08
> **覆盖**：识别引擎选型、预处理链、非标准字符集（点阵/七段/验证码）、表格与版面还原、图像篡改取证
> **参考**：tesseract 官方文档与 `tesseract --help-psm`、PaddleOCR 仓库、OpenCV 文档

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

先分清题目要的是**识别**还是**取证**。识别类只要把像素变成字符串，预处理越激进越好；取证类要保留像素级痕迹，任何滤波、重采样、再压缩都会毁掉证据，两条链不能混跑。CTF 里最常见的翻车是：为了「让 tesseract 认得更准」先做了 `resize` + `JPEG save`，然后再去算 ELA——证据已被自己抹掉。

第二个分叉是**字符集是否属于自然语言**。七段数码管、点阵字、验证码式扭曲字符不在 tesseract 的 LSTM 训练分布里，调 `--psm` 调到天亮也不会准；这类必须走「切分 + 模板/规则匹配」。

| 现象 | 推断 |
| --- | --- |
| `tesseract` 输出为空但图像肉眼可读 | 二值化方向反了（白字黑底）或 `--psm` 选错 |
| 输出全是单字符碎片 | 版式被当成稀疏文本，试 `--psm 6/7/11` |
| 中文全变方块或空 | 缺 `chi_sim.traineddata`，或 `-l` 未指定 |
| `conf` 集中在 30–50 | 分辨率不足或 JPEG 块效应，先超分/去块 |
| 字符是七段笔画、无衬线点阵 | 非自然语言，放弃 tesseract，改模板匹配 |
| 文本行整体倾斜 3–10 度 | 需 deskew，否则行切分错位 |
| 表格线断裂、单元格错位 | 形态学提线后再做版面分析 |
| 两张图 ELA 亮度分布差异极大 | 其中一张局部被重压缩，疑似拼接 |
| 复制区域边缘出现 8×8 网格状高亮 | JPEG 块对齐暴露 copy-move |

## 核心知识点

### tesseract：psm 与 oem 的取值语义

`--psm`（page segmentation mode）共 0–13，CTF 里真正有用的是 6/7/8/11/13：

| psm | 语义 | 适用场景 |
| --- | --- | --- |
| 0 | 仅方向与脚本检测 | 先探测是否需要旋转 |
| 1 | 自动分页 + OSD | 多栏文档，慢 |
| 3 | 全自动分页（默认） | 普通文档 |
| 4 | 假定单列可变大小文本 | 杂志式排版 |
| 5 | 假定垂直排列文本 | 竖排中文/日文 |
| 6 | 假定单个统一文本块 | **最常用**，整图一块文字 |
| 7 | 视作单行文本 | 单行验证码、标题条 |
| 8 | 视作单个词 | 单词级，配合白名单 |
| 10 | 视作单字符 | 单字截图 |
| 11 | 稀疏文本，尽量找更多文本 | 水印、散落字符、截图拼贴 |
| 12 | 稀疏文本 + OSD | 带旋转的稀疏文本 |
| 13 | 原始单行（跳过内部处理） | 调试用，绕过部分布局启发式 |

`--oem`（OCR engine mode）：0 = legacy Tesseract only，1 = LSTM only，2 = legacy + LSTM，3 = 默认（按可用模型选择）。tesseract 4 之后 LSTM 是主力，`--oem 1` 结果最稳定；`--oem 0` 需要单独的 legacy 模型，5.x 的官方 tessdata 已不再提供，写「需实测」。

语言包有三档：`tessdata_fast`（体积小、速度快、精度低）、`tessdata`（默认平衡）、`tessdata_best`（LSTM 全精度，最慢最准）。CTF 里对少量字符追求准确率时直接换 `tessdata_best`，收益通常大于调参。`-l eng+chi_sim` 可叠加，但语言越多越慢且更易混淆形近字。

关键辅助参数：`-c tessedit_char_whitelist=0123456789ABCDEF`（限定字符集，对验证码极有效）、`-c tessedit_char_blacklist=`、`--dpi 300`（告诉引擎图像密度，影响行切分）、`preserve_interword_spaces=1`（保留空格，表格对齐用）。

### 预处理管线：每一步都要能解释为什么

标准链：灰度 → 去噪 → 二值化 → 去斜 → 透视校正 → 形态学清理 → （必要时）超分。

- **灰度**：`cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)`；彩色扫描件先看各通道对比度，有时单通道比灰度更好。
- **二值化**：全局 Otsu 适合光照均匀的扫描件；光照不均（翻拍、阴影）用自适应高斯或 Sauvola。`cv2.threshold(g, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)`；Sauvola 需 `scikit-image` 的 `threshold_sauvola`，窗口 15–31、`k` 取 0.2 附近。
- **极性统一**：tesseract 期望**黑字白底**。若前景像素均值 > 背景，`cv2.bitwise_not`。
- **去噪**：椒盐用中值 `cv2.medianBlur(g, 3)`；孤立小点用 `cv2.morphologyEx(..., cv2.MORPH_OPEN, np.ones((2,2)))`；不要用双边滤波做去噪后又指望保留篡改痕迹。
- **去斜（deskew）**：二值图取前景坐标 `np.column_stack(np.where(bin < 128))`，`cv2.minAreaRect` 得角度，角度 > 45 时减 90 修正；再 `cv2.warpAffine` 旋转，`borderValue=255`。
- **透视校正**：找最大四边形轮廓（`cv2.approxPolyDP`），`cv2.getPerspectiveTransform` + `warpPerspective`，用于翻拍文档。
- **超分**：`Real-ESRGAN` 的 `realesrgan-ncnn-vulkan` 或 `RealESRGAN_x4plus`，对 72 dpi 截图提升明显；但超分会**生成**笔画，取证场景禁用。

### 非自然语言字符集：点阵、七段、验证码

**七段数码管**：不做 OCR，直接按段位采样。定位每个数字的包围盒后，把它归一化成固定尺寸（如 40×80），在 7 个固定相对坐标（a–g 段中心）上取像素均值，得到 7 位布尔向量，查表映射到 0–9。段位置经验值：a=(0.5,0.08)、b=(0.88,0.28)、c=(0.88,0.72)、d=(0.5,0.92)、e=(0.12,0.72)、f=(0.12,0.28)、g=(0.5,0.5)，实现时按字体微调。刻度线、小数点要先按长宽比剔除。

**点阵字体**（LED 屏、票据打印、老式终端）：先估计点间距——对二值图做水平/垂直投影，找周期性峰值，得到网格 pitch；再按网格采样成 0/1 矩阵，与候选字模做汉明距离匹配。5×7 与 8×8 字模表在公开的 `font8x8` 一类项目里有，未知字模可用聚类反推：同一字符的多次出现必然同构。

**验证码式扭曲**：切分优先于识别。先去除干扰线（按颜色通道分离、或霍夫直线检测后抹除），再用垂直投影找字符间隙；粘连字符用 `cv2.distanceTransform` + 分水岭。识别端用模板匹配（`cv2.matchTemplate`，`TM_CCOEFF_NORMED`）通常比端到端模型更可控，因为字符集小且字形固定。

### 结构化提取：版面与表格

- `pytesseract.image_to_data(img, output_type=Output.DICT)` 返回并行字典：`level`、`page_num`、`block_num`、`par_num`、`line_num`、`word_num`、`left`、`top`、`width`、`height`、`conf`、`text`。`conf` 为 -1 表示该行是结构节点（块/段/行）而非词。按 `(block_num, par_num, line_num)` 分组即可还原行序；按 `top` 聚类可还原列。
- 表格：`img2table` 支持 `borderless` 模式（无框线靠文本对齐推断）；有线表格先用形态学提水平/垂直线——`cv2.getStructuringElement(cv2.MORPH_RECT, (w//30, 1))` 做开运算提横线，转置提竖线，两者相或得到网格，再 `cv2.findContours` 取单元格。
- 版面：`layoutparser` 提供 Detectron2 / PaddleDetection 后端，输出 `TextBlock` 的 `block.x_1/y_1/x_2/y_2/type`；轻量替代是按投影做 XY-cut 递归切分。
- 阅读顺序：多栏文档先按列切分再按行排序，否则 tesseract 会把左右栏交错读成一行。

### 篡改检测：ELA、copy-move、双压缩、PRNU

- **ELA（Error Level Analysis）**：把图以质量 Q（常用 90）重新 JPEG 编码，与原图逐像素求绝对差并放大（×15–30）。同一张图里经过不同压缩次数的区域，误差水平不同；拼接区域常出现明显亮边。局限：纯色区、已多次重存整图时几乎无效。
- **JPEG 双压缩**：看 DCT 系数直方图的周期性（Benford 式「first digit」或直方图空 bin 周期），也可用 `jpegio` 读量化表，比较不同 8×8 块的量化表是否一致——一致才可能是同一次压缩。
- **copy-move**：块匹配。把图切成 16×16 块，提取 DCT 特征，做 k-d 树近邻搜索，剔除空间上过近的匹配对；OpenCV 可用 `cv2.ORB` + `BFMatcher` 快速近似，但精确结论要靠块匹配。
- **PRNU**：传感器模式噪声，理论上最可靠，但需要同机多张参考图；CTF 里基本只在题面明示「同一相机」时才可用。近似做法是高通滤波后取残差相关性。
- **元数据**：`exiftool` 看 `Software`、`ModifyDate`、`History`、`XMP`；Photoshop 保存会写 `Photoshop` 段，部分工具会留 `Application`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（psm/oem 的编号语义、极性-dpi-倾斜三大约束、Otsu/Sauvola 与 ELA 的数学性质）｜L2 实现/库层（tesseract 5.x、pytesseract、OpenCV 4.x、PaddleOCR 3.x、Pillow、img2table 的具体版本行为）｜L3 工具/环境层（NumPy/Python 版本、tessdata 语言包分发、GPU 与 onnxruntime、题目容器镜像）｜L4 题型/出题层（要的是识别、结构化，还是「这张图是否被改」）。L1 十年不动，L2 一年一次破接口，L3 最容易被一次 `pip install -U` 整体带走。
- **L1｜psm 与 oem 的取值语义**：仍然成立。`--psm 6/7/8/11/13` 与 `--oem 1` 的编号在 tesseract 4.1 到 5.5（2024）之间没有改动，正文那张 psm 表照查；失效的是 `--oem 0`：legacy 引擎模型不在 `tessdata_best`/`tessdata_fast` 分支里，5.x 官方分发只给 LSTM，遇到老题解写 `--oem 0` 直接改成默认值重跑。
- **L1｜极性、dpi、倾斜三大约束**：仍然成立。tesseract 期望黑字白底、300 dpi 等效、水平行，这是训练分布决定的，与版本无关；白字黑底必须先 `bitwise_not`，宽度低于 800px 先放大，倾斜超过 3 度先 deskew，否则正文 Step 2 的基线输出会是空串——这条 2023 年后唯一的变化是多模态模型能直接读图，但它给不出 `conf` 与坐标，结构化仍要回到本链。
- **L2｜tesseract 5.4/5.5 的分发形态**：条件可用。5.x 主线（2024 年仍以 5.4 与 5.5 为主）的 CLI 参数没变，`--psm`/`--oem`/`-c tessedit_char_whitelist` 全部可用；但官方只发源码与少数平台包，Linux 上 `apt install tesseract-ocr` 装的常是发行版自己回填的 4.x 或 5.3，`--dpi`、`preserve_interword_spaces` 的行为要按实际 `tesseract --version` 复验，别拿文档版本当环境版本。
- **L2｜Pillow 10.0 移除旧常量**：已失效。2023-07 的 Pillow 10.0 删掉了 `Image.ANTIALIAS`、`Image.LINEAR`、`Image.CUBIC` 这批别名，正文 ELA 脚本用的 `Image.open(...).convert("RGB")` 与 `save(..., "JPEG", quality=)` 不受影响，但从老题解抄来的 `img.resize(..., Image.ANTIALIAS)` 会直接 `AttributeError`，统一换 `Image.LANCZOS` 或 `Image.Resampling.LANCZOS`。
- **L2｜NumPy 1.24/2.0 的别名清理**：窗口收窄。`np.float`/`np.int`/`np.bool` 在 1.24（2022-12）已移除，2.0（2024-06）又清掉 `np.float_`、`np.unicode_`、`np.NaN`，正文脚本里的 `np.uint8` 显式 dtype 写法不受影响，但旧题解的 `np.float` 会在导入期就炸；opencv-python 要选与 NumPy 2 兼容的 4.10 及以后 wheel，实在装不上就钉 `numpy<2` 并同步降 OpenCV。
- **L2｜PaddleOCR 3.x 的接口重排**：窗口收窄。2025-05 的 PaddleOCR 3.0 换了调用面，2.x 的 `PaddleOCR(use_angle_cls=True).ocr(img, cls=True)` 在 3.x 上要改成 `predict()` 与 `use_textline_orientation`，照抄 2.7–2.9 的脚本会 TypeError；它在正文里的定位（自然语言端到端兜底、中文与手写）没变，但跑之前先 `python -c "import paddleocr; print(paddleocr.__version__)"` 分流两套参数。
- **L2｜img2table 与版面工具链**：条件可用。`img2table` 1.x 的 `borderless` 模式仍是无线表格的省事入口，但它依赖 OpenCV 与 pytesseract 的版本组合；2024 年后 PaddleOCR 自带的 PP-Structure 表格识别在中文表单上更稳，正文 Step 4 的选型顺序应改成「先 PaddleOCR 表格、再 img2table 兜底」，`layoutparser` 的 Detectron2 后端在 Python 3.12/3.13 上基本装不动，别在比赛里现场编译。
- **L3｜tessdata 语言包与 vert 模型**：条件可用。精度优先仍选 `tessdata_best`，但它 LSTM-only，`--oem 0` 直接不可用；容器里 `apt` 装的 `chi_sim` 不代表 `chi_sim_vert` 也在，竖排题必须先 `tesseract --list-langs` 确认 vert 模型存在，否则 `--psm 5` 只会吐乱码，改走「旋转 90 度 + 普通模型」更省时间。
- **L3｜超分工具与取证链互斥**：仍然成立。Real-ESRGAN 系工具会「生成」笔画，识别链可以用、取证链绝对不能用；2023 年后手机与社交平台普遍内置超分与二次压缩，题面给的「原图」可能已被平台重存，做 ELA 前先 `exiftool` 看 `Software`/`History` 并读量化表，确认不是转存产物再下结论。
- **L4｜题型重心迁移**：窗口收窄。纯「读一段印刷体」的题在 2023 年后明显减少，多模态模型直接读图就够；剩下三类：非自然语言字符集（七段/点阵/验证码）、版面结构题（表格/多栏/坐标对齐）、以及「图是否被改」的取证题。后两类仍必须走本文的预处理与 ELA 链，因为模型给不出像素级证据与可复现命令。
- **验证**：`tesseract --version` 与 `tesseract --list-langs` 确认引擎与语言包，对同一张图跑 `tesseract chall.png - --psm 6` 与 `--psm 11` 各一次比对差异；再 `python -c "import cv2, PIL, numpy; print(cv2.__version__, PIL.__version__, numpy.__version__)"`，若 Pillow ≥10 或 NumPy ≥2 而脚本报 `AttributeError`，说明踩的是本文标记的 L2 失效项，换常量或别名而不是改算法。

## 攻击链与解题流程

### Step 1：判定题型与保真要求

> **目的**：在动手前决定走「识别链」还是「取证链」，避免污染证据。
> **命令**：`file chall.*`；`exiftool chall.*`；`python -c "import cv2;i=cv2.imread('chall.png');print(i.shape, i.dtype)"`
> **失败分支**：文件是 PDF 时先 `pdfimages -list` 看内嵌图数量与 DPI，别直接截图。

### Step 2：建立基线识别

> **目的**：用默认参数拿到第一份结果，判断差距在哪。
> **命令**：`tesseract chall.png - --psm 3 -l eng 2>/dev/null`；再 `tesseract chall.png - --psm 6`、`--psm 11` 各跑一次对比。
> **失败分支**：三次都空 → 检查极性（是否白字黑底）与分辨率（`identify` 看宽高，<800px 先放大）。

### Step 3：预处理并迭代

> **目的**：把图像拉到 tesseract 的舒适区（300 dpi 等效、黑字白底、水平行）。
> **命令**：跑下方 `prep_ocr.py`，输出 `debug/` 下的中间图逐张肉眼比对。
> **失败分支**：Otsu 产生大面积粘连时换 Sauvola；仍不行则改用 PaddleOCR 端到端试一次，判断是预处理问题还是字形问题。

### Step 4：结构化还原

> **目的**：当答案是表格/多列/带坐标的文本时，单串输出不够。
> **命令**：`pytesseract.image_to_data` 存 CSV，按 `block_num/par_num/line_num` 分组；表格走 `img2table`。
> **失败分支**：分组错乱说明行切分失败，回到 Step 3 做去斜与开运算分离文本行。

### Step 5：非标准字符集专用识别

> **目的**：七段/点阵/验证码不走通用 OCR。
> **命令**：先切分（投影或轮廓），再按段位采样或模板匹配，输出字符序列。
> **失败分支**：切分粘连时用距离变换 + 分水岭；模板缺失时对同类字符做聚类后人工标注一次。

### Step 6：若题目问「图是否被改」

> **目的**：给出可复现的取证结论，而不是「看起来像」。
> **命令**：ELA + 量化表比对 + copy-move 三件套，全部在**原图**上做，中间结果存 PNG 无损。
> **失败分支**：整图重存过导致 ELA 失效时，改看几何一致性（边缘锯齿、阴影方向、反射高光）并在报告中标注局限。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 白字黑底 | 终端截图、LED 屏 | 先 `bitwise_not` 再识别 | 不反转时 tesseract 输出空 |
| 极小分辨率 | 72 dpi 截图、缩略图 | 4× 超分或 `cv2.resize` 立方插值 | 超分后需重新二值化 |
| 强透视 | 手机翻拍文档 | 四角检测 + `warpPerspective` | 角点缺失时用霍夫线求交 |
| 弯曲页面 | 书页扫描 | 先按列估计形变再重映射 | 通用 OCR 对此很差 |
| 行间粘连 | 低质传真 | 垂直投影找谷底切开 | 切开后再逐行识别 |
| 手写体 | 笔记、白板 | PaddleOCR 手写模型或 easyocr | 通用 tesseract 基本无效 |
| 竖排中文 | 古籍、招牌 | `--psm 5` + `chi_sim_vert` | 需专门 vert 模型 |
| 七段数码管 | 仪表、计时器 | 段位采样查表 | 不要浪费 time 调 psm |
| 点阵 LED | 票据、屏显 | 网格 pitch 估计 + 字模匹配 | 先做投影自相关 |
| 验证码扭曲 | 带干扰线 | 通道分离去线 + 模板匹配 | 端到端模型对小样本不划算 |
| 表格无框线 | 排版文档 | `img2table` borderless | 依赖文本对齐质量 |
| 双压缩拼接 | 合成图 | 量化表 + ELA 双证据 | 单一证据不下结论 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| tesseract | 4.1–5.4 | 主力 OCR，`--psm`/`--oem`/`-l` |
| pytesseract | 0.3.10+ | Python 封装，`image_to_data` 取坐标与 conf |
| OpenCV | 4.8–4.10 | 预处理、形态学、透视、模板匹配 |
| PaddleOCR | 2.7–3.x | 中文/手写/表格端到端，`use_angle_cls=True` |
| easyocr | 1.7 | 多语种快速上手，GPU 可选 |
| RapidOCR | 1.3+ | onnxruntime 轻量部署，无需 GPU |
| img2table | 1.x | 表格结构还原，支持 borderless |
| scikit-image | 0.21+ | Sauvola 阈值、形态学补充 |
| exiftool | 12.x | 元数据与编辑历史 |
| jpegio | 0.2.x | 读 DCT 系数与量化表 |

第一段：预处理 + 识别一体脚本（可直接跑，输出中间图便于排查）。

```python
import sys, os, cv2, numpy as np, pytesseract

def prep(path, outdir="debug"):
    os.makedirs(outdir, exist_ok=True)
    img = cv2.imread(path, cv2.IMREAD_COLOR)
    g = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    cv2.imwrite(f"{outdir}/01_gray.png", g)
    # 若前景比背景亮，先反色，保证黑字白底
    if np.mean(g) < 110:
        g = cv2.bitwise_not(g)
    g = cv2.medianBlur(g, 3)
    bin_ = cv2.threshold(g, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]
    cv2.imwrite(f"{outdir}/02_bin.png", bin_)
    # deskew：用前景点拟合最小外接矩形
    ys, xs = np.where(bin_ < 128)
    if len(xs) > 100:
        ang = cv2.minAreaRect(np.column_stack((xs, ys)))[2]
        ang = ang - 90 if ang > 45 else ang
        if abs(ang) > 0.3:
            h, w = bin_.shape
            M = cv2.getRotationMatrix2D((w / 2, h / 2), ang, 1.0)
            bin_ = cv2.warpAffine(bin_, M, (w, h), flags=cv2.INTER_CUBIC, borderValue=255)
    cv2.imwrite(f"{outdir}/03_deskew.png", bin_)
    # 去掉孤立的 1-2 像素噪点
    bin_ = cv2.morphologyEx(bin_, cv2.MORPH_OPEN, np.ones((2, 2), np.uint8))
    return bin_

def run(path, psm=6, lang="eng", whitelist=None):
    im = prep(path)
    cfg = f"--psm {psm} --oem 1"
    if whitelist:
        cfg += f" -c tessedit_char_whitelist={whitelist}"
    txt = pytesseract.image_to_string(im, lang=lang, config=cfg)
    data = pytesseract.image_to_data(im, lang=lang, config=cfg,
                                     output_type=pytesseract.Output.DICT)
    for i, w in enumerate(data["text"]):
        if w.strip() and int(data["conf"][i]) >= 0:
            print(f'{data["left"][i]:5d},{data["top"][i]:5d} '
                  f'{data["width"][i]:4d}x{data["height"][i]:<4d} '
                  f'conf={int(data["conf"][i]):3d} {w}')
    return txt

if __name__ == "__main__":
    print(run(sys.argv[1], psm=int(sys.argv[2]) if len(sys.argv) > 2 else 6))
```

第二段：ELA 篡改检测（结果存无损 PNG，不做二次压缩）。

```python
import io, cv2, numpy as np
from PIL import Image

def ela(path, quality=90, scale=20, out="ela.png"):
    orig = Image.open(path).convert("RGB")
    buf = io.BytesIO()
    orig.save(buf, "JPEG", quality=quality)
    buf.seek(0)
    recomp = Image.open(buf).convert("RGB")
    a = np.asarray(orig, dtype=np.int16)
    b = np.asarray(recomp, dtype=np.int16)
    diff = np.abs(a - b) * scale
    diff = np.clip(diff, 0, 255).astype(np.uint8)
    cv2.imwrite(out, cv2.cvtColor(diff, cv2.COLOR_RGB2BGR))
    gray = cv2.cvtColor(diff, cv2.COLOR_BGR2GRAY)
    print("mean=%.2f p99=%d max=%d" % (gray.mean(), np.percentile(gray, 99), gray.max()))
    return diff

if __name__ == "__main__":
    import sys
    ela(sys.argv[1])
```

第三段：七段数码管按段位采样识别（先给包围盒，再查表）。

```python
SEG = {"a": (0.50, 0.08), "b": (0.86, 0.28), "c": (0.86, 0.72),
       "d": (0.50, 0.92), "e": (0.14, 0.72), "f": (0.14, 0.28), "g": (0.50, 0.50)}
DIGIT = {"abcdef": "0", "bc": "1", "abdeg": "2", "abcdg": "3", "bcfg": "4",
         "acdfg": "5", "acdefg": "6", "abc": "7", "abcdefg": "8", "abcdfg": "9"}

def read_digit(patch, thr=0.45):
    h, w = patch.shape[:2]
    on = ""
    for name, (rx, ry) in SEG.items():
        x, y = int(rx * (w - 1)), int(ry * (h - 1))
        box = patch[max(0, y - 1):y + 2, max(0, x - 1):x + 2]
        if box.mean() > thr * 255:
            on += name
    return DIGIT.get("".join(sorted(on)), "?")

# 用法：先按连通域切出每个数字的 tight bbox，再逐个 read_digit
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 忘记统一极性 | 输出空串 | 打印前景/背景均值，必要时 `bitwise_not` |
| 用 `--psm 3` 处理单行 | 输出被拆成多行乱序 | 换 `--psm 7` 或 `8` 对比 |
| 语言包不存在 | `Failed loading language` | `tesseract --list-langs` 确认 |
| 二值化后再超分 | 笔画锯齿化，识别更差 | 超分应在灰度阶段做 |
| 取证前先 resize/存 JPEG | ELA 全图均匀，无结论 | 所有中间结果存 PNG |
| 把 `conf=-1` 当低置信 | 统计口径错 | `conf < 0` 是结构节点，需过滤 |
| `image_to_data` 直接按行拼接 | 多栏文档左右交错 | 按 `block_num` 先分组 |
| 七段字形用 OCR | 0/8、5/6 混淆 | 改段位采样 |
| 表格无框线硬找轮廓 | 单元格全错 | 用 `img2table` borderless 或按文本坐标聚类 |
| 认为 ELA 高亮必是篡改 | 纯色区、文字边缘也高亮 | 需与 copy-move/量化表交叉验证 |

## 进阶方向

- 训练/微调一个小字符集模型：用 `tesseract` 的 `--train` 流程或 PaddleOCR 的 `finetune`，对固定字体的票据识别提升远大于调参。
- 研究 Sauvola 与 Otsu 在低对比度扫描件上的分界，建立「按局部方差选阈值」的自适应策略。
- 用 `jpegio` 直接读量化表与 DCT 直方图，把「双压缩」从目测变成可量化判据。
- 版面分析从 XY-cut 升级到轻量检测模型，处理多栏+图注混排。
- 把七段/点阵识别做成通用「网格自发现」流程：投影求 pitch → 聚类字模 → 自动建表。

## 参考来源

1. [tesseract-ocr docs — ImproveQuality](https://tesseract-ocr.github.io/tessdoc/ImproveQuality.html) — 访问于 2026-12-08
2. [tesseract-ocr docs — Command Line Usage](https://tesseract-ocr.github.io/tessdoc/Command-Line-Usage.html) — 访问于 2026-12-08
3. [tesseract-ocr tessdata](https://github.com/tesseract-ocr/tessdata) — 访问于 2026-12-08
4. [PaddleOCR](https://github.com/PaddlePaddle/PaddleOCR) — 访问于 2026-12-08
5. [JaidedAI EasyOCR](https://github.com/JaidedAI/EasyOCR) — 访问于 2026-12-08
6. [RapidOCR](https://github.com/RapidAI/RapidOCR) — 访问于 2026-12-08
7. [img2table](https://github.com/xavctn/img2table) — 访问于 2026-12-08
8. [OpenCV — Morphological Transformations](https://docs.opencv.org/4.x/d9/d61/tutorial_py_morphological_ops.html) — 访问于 2026-12-08
