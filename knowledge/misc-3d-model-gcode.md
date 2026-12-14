---
title: CTF Misc - 3D 模型与 G-code 数据
categories: ["misc"]
topics:
  - 二进制与 ASCII STL 结构
  - OBJ 行类型与顶点索引
  - 3MF 的 ZIP 容器布局
  - glTF 与 GLB chunk 分块
  - PLY 与点云格式
  - G-code 轨迹还原成图
  - 网格俯视图与体素投影渲染
signals:
  - 附件扩展名为 stl / obj / 3mf / glb / ply / fbx / dxf
  - 文件头 80 字节后紧跟 4 字节小端面数
  - 文本里出现 G1 X… Y… 与分号开头的 LAYER 注释
  - 文件体积满足 84 + 50 × 面数
  - 出现 SLA/切片器/3D 打印相关字样
load_when: 附件是三维模型、G-code 或点云，需要把几何数据渲染成文字/轨迹，或检查二进制冗余字段与容器附加数据时加载本文
---

# CTF Misc - 3D 模型与 G-code 数据

> **适用版本**：Python 3.10–3.13、numpy 1.24+、trimesh 5.x、numpy-stl 4.1.x、matplotlib 3.9+、open3d 0.19（需实测）
> **最后更新**：2026-12-08
> **覆盖**：STL/OBJ/3MF/PLY/glTF-GLB/FBX/DXF 结构、G-code 轨迹提取、点云、俯视投影渲染出字
> **参考**：Wikipedia STL 与 OBJ 条目、Khronos glTF 2.0 规范、Marlin G-code 文档、trimesh 官方文档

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

## 识别与 Triage

3D 题的第一原则：**先判断它是"几何数据"还是"几何数据 + 一个容器"**。前者要把坐标渲染成图才看得见答案，后者往往在容器层就已经藏了东西（80 字节头、ZIP 附加 part、GLB padding），根本不用渲染。

第一信号：

- 扩展名是 `.stl` `.obj` `.3mf` `.glb` `.gltf` `.ply` `.fbx` `.dxf`，或附件伪装成 `.bin`/`.dat` 但体积是 84 + 50n 的形状。
- `xxd` 前 128 字节出现 `solid ` / `PK\x03\x04` / `glTF` / `ply\n` / `# Blender` / `AutoCAD`。
- 文件是 ASCII 但内容全是 `G0/G1/M104` 与 `;LAYER:` 注释，说明是切片器产物而不是模型本体。
- 渲染出来的模型轮廓是**平的**（z 恒定或接近恒定），这是"三角面片当像素用"的典型特征。
- `strings` 能捞出明显不属于格式规范的英文句子，通常直接就是答案或下一步提示。

五分钟检查清单（PowerShell 与 bash 通用思路）：

```bash
xxd -l 128 model.stl                       # 1. 魔数
stat -c '%s' model.stl                     # 2. 体积
python -c "import os;n=os.path.getsize('model.stl');print((n-84)/50,(n-84)%50)"  # 3. STL 面数与余数
file model.3mf && unzip -l model.3mf       # 4. 3MF 即 ZIP
xxd -l 12 model.glb                        # 5. 期望 67 6c 54 46 02 00 00 00
head -n 20 model.gcode; grep -c '^G1' model.gcode   # 6. G-code
```

| 现象 | 推断 | 首试动作 |
| --- | --- | --- |
| `(size-84) % 50 == 0` | 标准二进制 STL | 直接按 50 字节步长解析，先看 80 字节头有没有字符串 |
| 开头 `solid ` 但后面没有 `facet normal` | 伪 ASCII STL，或厂商私有头 | 搜索 `facet normal` 出现位置，从该处按 ASCII 解析 |
| `.3mf` 解压出多个 part | 3MF 是 OPC 包，可塞额外 part | 逐个 part 看 XML，注意 `_rels/.rels` 与 `[Content_Types].xml` |
| GLB 里 JSON chunk 后面还有别的 chunk | 非标准附加 chunk | 按 length/type 逐块 dump，看 type 是不是 `BIN\0` |
| 全是 `G1 X.. Y.. E..` | 切片轨迹，坐标即画布 | 提取 XY 画折线，按 `;LAYER:` 分层 |
| 点云只有坐标没有面 | `ply` / `pcd` / `las` | 直接散点图，用 z 或强度上色 |

## 核心知识点

### 五种格式的结构速查

| 格式 | 魔数 / 首行 | 关键结构 | 可藏数据的位置 | 解析入口 |
| --- | --- | --- | --- | --- |
| STL (ASCII) | `solid <name>` | `facet normal nx ny nz` + `outer loop` + 3×`vertex x y z` + `endloop` + `endfacet` | `solid` 后面的名字、行尾空白、缩进位数 | 纯文本正则 |
| STL (binary) | 80 字节任意头 | `uint32 面数` + 每面 50 字节（3×float32 法向 + 9×float32 顶点 + `uint16` 属性） | 80 字节头整段、法向冗余 12 字节/面、属性字 2 字节/面 | `struct` / `numpy.frombuffer` |
| OBJ | `#` 注释或 `v ` | `v` / `vt` / `vn` / `f` / `o` / `g` / `usemtl` / `mtllib` | 顶点行顺序、`#` 注释、`f` 的三元组排列 | 逐行 split |
| 3MF | `PK\x03\x04` | OPC ZIP：`[Content_Types].xml`、`_rels/.rels`、`3D/3dmodel.model` | 额外 part、ZIP 注释、未压缩 extra field | `zipfile` + `xml.etree` |
| PLY | `ply` | ASCII 头 `element vertex N` / `property float x` … `end_header` 后数据 | 头部 `comment` 行、多余 property | 手写头解析 + 二进制读取 |
| glTF / GLB | `glTF` (0x46546C67) | 12 字节头 + chunk：`JSON` / `BIN\0`，各带 `length`+`type` | `BIN` chunk 的 4 字节对齐 padding、未引用 bufferView | `json` + `struct` |
| FBX | `Kaydara FBX Binary` | 二进制节点树，或 ASCII 版 `; FBX 7.4.0 project file` | ASCII 版注释、二进制版未解析节点 | `open3d` 或手工节点树 |
| DXF | `0\nSECTION` | 组码（group code）+ 值成对出现，`ENTITIES` 段存几何 | 组码 999 注释、未使用图层 | 按组码 pair 扫描 |

### 二进制 STL：80 字节头与两个冗余通道

二进制 STL 的布局是硬性的：

```
offset 0    : 80 字节 header（规范说"不应包含 solid"，实际没人遵守）
offset 80   : uint32 little-endian  = 三角面数量 n
offset 84   : n × 50 字节
```

每个面 50 字节 = 12 字节法向（3 个 float32）+ 36 字节顶点（3 个顶点 × 3 个 float32）+ 2 字节 `attribute byte count`。于是体积自检就一条：

```python
assert filesize == 84 + 50 * n
```

三个可利用点：

1. **80 字节头**是自由字段。很多导出器写 `solid binary` 或空字节，但 CTF 作者会把 flag、URL、密钥直接写进去。`head -c 80 model.stl | xxd` 是第一步。
2. **法向量是冗余的**。三角面的法向可以由顶点叉积重算，所以 12 字节/面是可以整体替换的隐藏通道。同理，某些工具把顶点坐标写进法向字段而渲染器重算后毫无异常。
3. **属性字（2 字节）**在绝大多数切片器里恒为 0，是最不显眼的通道；按 bit 读出即可得到 16 bit/面 的容量。

ASCII STL 则是纯文本，注释能力为零，所以藏数据只能靠**空白与顺序**：`vertex` 行前面的缩进空格数、小数位数、`facet normal` 的符号位，都能编码。解析时不要 `strip()` 掉这些差异。

### OBJ：行类型与索引语义

OBJ 是逐行文本，几何相关只有四类行：

```
v  x y z [w]        # 顶点
vt u v [w]          # 纹理坐标
vn i j k            # 法向
f  v1/vt1/vn1 v2/vt2/vn2 v3/vt3/vn3   # 面（可为多边形，可四元组以上）
```

两个必须记住的语义：

- 索引**从 1 开始**，且 `f` 的三个分量可以任意省略（`f 1 2 3`、`f 1/1 2/2 3/3`、`f 1//1 2//2 3//3` 都合法）。
- 索引**可以是负数**，表示"相对当前已读顶点数倒数"，`-1` 是最近一个 `v`。负数索引是最常见的"看起来正常但顺序被打乱"的载体。

CTF 里 OBJ 的经典玩法是**顶点行顺序即数据**：把 `v` 的坐标当 (x, y) 画散点图，顺序连线就是笔迹。因为 `f` 只引用索引，重排 `v` 行不会改变模型外观，只会改变数据顺序——渲染器看不出，画图看得出。

```python
vs = [tuple(map(float, ln.split()[1:4])) for ln in open('m.obj') if ln.startswith('v ')]
# 顶点顺序连接成的折线，往往就是手写体 flag
```

### 3MF：本质是 OPC ZIP

3MF 没有自定义二进制，它是 ZIP + XML。最小可用包只有三个成员：

- `[Content_Types].xml` — 声明 `.model` 的 MIME 类型
- `_rels/.rels` — 指向真正的模型 part
- `3D/3dmodel.model` — 几何：`<mesh>` 下 `<vertices><vertex x= y= z= /></vertices>` 与 `<triangles><triangle v1= v2= v3= /></triangles>`

`unzip -l x.3mf` 是最快的 triage。常见的异常：多出一个不在 `_rels` 里引用的 part（数据藏在这里）、ZIP 尾部 comment 有内容（`unzip -z`）、某个 part 的压缩方法为 store 且字节数远大于 XML 需要。

### glTF 与 GLB：chunk、accessor 与 padding

`.gltf` 是纯 JSON + 外部 `.bin`；`.glb` 把 JSON 与二进制打进一个文件：

```
0x00  magic   uint32 = 0x46546C67  ('glTF')
0x04  version uint32 = 2
0x08  length  uint32 = 整个文件字节数
0x0C  chunk0: length uint32, type uint32 = 0x4E4F534A ('JSON'), data
      chunk1: length uint32, type uint32 = 0x004E4942 ('BIN\0'), data
```

JSON chunk 用 **空格 0x20** 补齐到 4 字节边界，BIN chunk 用 **0x00** 补齐。这两个 padding 区是规范允许改写的空位（解析器按 `length` 跳过），因此在 CTF 里是首选藏点——把 `0x20` 换成任意字节不影响任何合规加载器。

读几何要顺着 `accessor` 走：`accessor.componentType`（`5126`=float32、`5123`=uint16、`5125`=uint32）、`accessor.type`（`VEC3`/`SCALAR` 等）、`accessor.count`，再经 `bufferView.byteOffset` 定位到 buffer。`accessor.min`/`max` 只是提示，不可信；真正的边界要从数据里算。

### PLY 与点云：头部声明才是格式

PLY 的头是 ASCII 的、体是二进制的，两者用 `end_header` 分隔：

```
ply
format binary_little_endian 1.0
comment made by scanner
element vertex 20000
property float x
property float y
property float z
element face 0
property list uchar int vertex_indices
end_header
```

关键点：**属性顺序由头决定，不由常识决定**。`property float x/y/z` 可能被换成 `property float nx/ny/nz` 甚至自定义属性名，此时"xyz"三列就不再是坐标。解析必须先读头再算行宽。

点云相关的另一族是 `.pcd`（头部 `VERSION`/`FIELDS`/`SIZE`/`TYPE`/`COUNT`/`WIDTH`/`HEIGHT`/`POINTS`/`DATA ascii|binary`）与 `.las`（二进制，带公开头结构，用 `laspy`）。点云题几乎总是**散点图出字**：`scatter(x, y, s=1)`，z 或强度做颜色映射。

### G-code：坐标就是画布

切片器产物是纯文本，语义只有几类：

| 指令 | 含义 | CTF 用途 |
| --- | --- | --- |
| `G0` / `G1` | 快速移动 / 直线插补，后跟 `X Y Z E F` | 主轨迹来源，`E`>0 表示挤出（实线） |
| `G2` / `G3` | 顺/逆时针圆弧，`I J` 给圆心偏移 | 少见于简单题，遇到按圆弧插值 |
| `G28` | 回原点 | 轨迹里会产生跳变，需分段 |
| `M104` / `M109` | 设置/等待喷头温度 | 温度值可编码数据 |
| `M140` / `M190` | 热床温度 | 同上 |
| `M117` | 在打印机屏幕显示字符串 | 直接藏 flag 的高频位置 |
| `;` 开头 | 注释 | 切片器元信息，也常是藏点 |

切片器会在注释里写结构化标记：PrusaSlicer 的 `;LAYER:0`、`;Z:0.2`、`;TYPE:WALL-OUTER`，Cura 的 `;FLAVOR:Marlin`、`;LAYER_COUNT:…`。这些标记的价值是把一条连续折线**切成层**：按层画图，答案往往只在某一层（或某个 z 高度）出现。

两个必做的清洗：

1. **只保留 `E > 0` 的段**。空驶（travel）会在图形上连出蜘蛛网一样的对角线，毁掉字形。
2. **按 `;LAYER:` 或 `Z` 变化分组**。同一层的 XY 才是有意义的二维轨迹。

### 渲染出字：俯视投影与体素最大投影

三维模型出字的本质是**降维**。三种常用投影：

- **顶视（XY 投影）**：丢掉 z，把三角面片填充到二维栅格。适合"平躺的浮雕字"。
- **正视（XZ 或 YZ）**：丢掉一个水平轴，适合竖立的牌子。
- **体素最大投影**：先 `voxelize`，再沿某轴取 `max`，等于把"最高的地方"压成灰度图。厚薄差异会变成明暗差异，字就浮出来了。

选错视角 = 看到一片空白，这是本类题最常见的"以为没答案"。稳妥做法是三个轴各渲一张。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（STL、OBJ、3MF、GLB 的字节布局是否仍被规范冻结）｜L2 实现/库层（trimesh、numpy-stl、open3d、zipfile 的版本行为）｜L3 工具/环境层（numpy 2.x、matplotlib 后端、切片器方言）｜L4 题型/出题层（藏点在容器冗余字段还是几何本体）。
- **L1｜二进制 STL 的 84 加 50n 布局**：仍然成立。80 字节头、紧跟小端 uint32 面数、每面 50 字节（12 字节法向加 36 字节顶点加 2 字节属性字）是冻结格式，多年来无修订；`(size-84) % 50 == 0` 仍是第一判据，80 字节头与每面 2 字节属性字也仍是首选藏点。
- **L1｜OBJ 的行语义与负索引**：仍然成立。`v`/`vt`/`vn`/`f` 四类行、索引从 1 开始、负索引表示相对当前已读顶点倒数，都是 Wavefront 原语义，没被任何后续版本取代；"顶点行顺序即数据"的玩法依赖 `f` 只引用索引这一点，同样不变。
- **L1｜3MF 即 OPC ZIP**：条件可用。`[Content_Types].xml`、`_rels/.rels`、`3D/3dmodel.model` 三件套在 3MF Core 1.x 未变，`unzip -l` 仍是最快 triage；但 1.3 之后加入的扩展 part 让"只解 model 就够"的判断失效，要逐个 part 看 rels 引用关系。
- **L1｜glTF 2.0 与 GLB 的 chunk padding**：仍然成立。magic 0x46546C67、JSON chunk 用 0x20 补齐、BIN chunk 用 0x00 补齐，都是 glTF 2.0 规范原文，Khronos 未改动；这两个 padding 区仍是合规解析器按 length 跳过的首选藏点。
- **L2｜trimesh 5.x 的加载接口**：条件可用。5.0（2023）之后 `trimesh.load_mesh` 被移除、统一走 `trimesh.load`，老脚本直接 AttributeError；正文那套"先 `xxd` 再看几何"的思路不受影响，但脚本里的加载调用要按 5.x 改。
- **L2｜numpy-stl 4.1 与 numpy 2.x**：条件可用。numpy-stl 4.1.x 自身接口稳定，但 numpy 2.0（2024-06）移除 `np.float_` 等别名后，未升级的 `from_file` 路径会直接报错；要么升库，要么把环境钉在 numpy 1.26。
- **L3｜matplotlib 与散点渲染出字**：仍然成立。把 `v` 行坐标当 (x, y) 画散点或折线仍是 OBJ 题的标准解法，`invert_yaxis` 一类调用未变；注意无显示环境下默认后端走 Agg，`show()` 不会弹窗，必须 `savefig` 才能看到结果。
- **L3｜G-code 方言与 `;LAYER:` 注释**：窗口收窄。G0/G1/M104 与分号注释仍是切片器产物，但 2024 年后主流切片器默认写出更多 `;TYPE:`、`;WIDTH:` 元数据，按固定行号切层会错位；要按注释块而不是按行数切，`grep -c '^G1'` 只作粗估。
- **L3｜点云格式读取**：条件可用。PLY 的 `element vertex` 到 `end_header` 头部稳定，手写解析最可靠；LAS 1.4 的点格式 6 到 10 需要 laspy 2.x，open3d 对 LAS 支持有限，别指望一个库通吃所有点云。
- **L4｜题型重心**：仍然成立。主战场仍是"容器冗余字段"（80 字节头、GLB padding、3MF 额外 part），渲染出字是第二落点；2023 年后新增 Draco 压缩的 glTF 与加密 part，遇到解不出几何先怀疑压缩扩展而不是坐标错误。
- **验证**：`python -c "import os;n=os.path.getsize('m.stl');print((n-84)/50,(n-84)%50)"` 验 STL 面数整除，`unzip -l x.3mf` 看 part 数，`xxd -l 12 x.glb` 期望 `67 6c 54 46 02 00 00 00`，最后 `python -c "import trimesh;print(trimesh.__version__)"` 确认是否已在 5.x。

## 攻击链与解题流程

### Step 1：判定容器层级，先取"免费"信息

> **目的**：在不理解几何的前提下，先扫掉头部、注释、容器附加物，这类信息命中率高、成本低。
> **命令**：`xxd -l 160 model.stl`；`strings -n 6 model.stl | head -50`；`unzip -l model.3mf`；`unzip -z model.3mf`。
> **失败分支**：若 `strings` 无收获且体积公式吻合，说明数据在几何里，进 Step 2；若体积公式不吻合（余数非 0），先怀疑文件被截断或头部长度不同（个别导出器会多写 4 字节），用 `n = (size-84)//50` 反推并检查尾部残字节。

### Step 2：把几何解析成顶点数组

> **目的**：得到 `(n, 3, 3)` 或 `(n, 3)` 的浮点数组，后续所有渲染都基于它。
> **命令**：二进制 STL 用 `numpy.frombuffer` 一次读完；OBJ 用逐行 split；PLY 先读头算行宽；GLB 先分 chunk 再走 accessor。
> **失败分支**：解析出 NaN 或坐标量级异常（1e30 以上）说明偏移错了 4 字节或端序反了。先试 `'>'` 大端，再试跳过头部第 80 字节之后多出的 4 字节。

### Step 3：三视角渲染，找"看起来像字"的那张

> **目的**：把三维数据变成二维图像，用人眼或 OCR 直接读。
> **命令**：见「工具与脚本模板」中的 `render_top.py`，把 `proj` 参数依次换成 `xy` / `xz` / `yz`。
> **失败分支**：三张都是均匀噪声时，改用**点云散点**（不填充面片，只画顶点）或**按 z 分层**逐层渲染；也可能是顶点顺序本身编码了折线，改用连线画法。

### Step 4：G-code 专用路径——分层 + 过滤空驶

> **目的**：把打印轨迹还原成笔迹。
> **命令**：`grep -E '^G[01] ' model.gcode` 抽出移动行，按 `;LAYER:` 分组，只保留 `E` 增大的段，`plt.plot(xs, ys, lw=0.6)`。
> **失败分支**：图形整体是一个大矩形加内部斜线，说明没过滤 travel；图形被拉伸变形，说明某轴单位是脉冲数而非毫米（检查文件头 `;UNITS` 或 `M92` 步进设置）。

### Step 5：回到容器与冗余字段做二次挖掘

> **目的**：渲染无果时，答案大概率不在几何里，而在"规范允许被改写"的位置。
> **命令**：二进制 STL 读 80 字节头与每面属性字；GLB dump 所有 chunk 并检查 padding；3MF 列出未被引用的 part；PLY 读 `comment` 行。
> **失败分支**：全部干净则考虑隐写式载荷——三角面数量与视觉复杂度严重不符（几万个面只画一个方块）、顶点坐标小数位的低位呈规律性。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 伪 ASCII STL | 开头 `solid` 但无 `facet normal` | 从第一个 `facet normal` 起按 ASCII 解析，前面当头部 | 厂商私有头常见于扫描仪导出 |
| 截断二进制 STL | 体积不满足 84+50n | 用 `(size-84)//50` 取整，尾部残字节单独看 | 残字节常是刻意附加的载荷 |
| 法向字段替换 | 渲染正常但顶点数组"缺一块" | 读每面 12 字节法向当作数据流 | 加载器会重算法向，肉眼无差 |
| 属性字位图 | 属性字非 0 且分布有规律 | 把 16 bit 按面序拼成 bitstream，再试 8bit 对齐 | 需试正序/逆序两种 bit 序 |
| OBJ 顶点乱序 | 模型外观正常但顶点顺序无规律 | 按 `v` 行序号画折线/散点 | `f` 用索引，重排 `v` 不影响外观 |
| OBJ 负索引 | `f` 里出现负数 | 负索引按"倒数第 n 个已读顶点"解析 | 解析器实现差异大，需实测 |
| 3MF 多 part | `unzip -l` 出现未引用成员 | dump 每个 part，含非 XML 的二进制 part | OPC 允许任意 part 存在 |
| 3MF ZIP 注释 | 尾部有非零 comment | `unzip -z` 或读 EOCD 后 comment 长度字段 | 常被忽略的免费通道 |
| GLB 额外 chunk | type 不是 `JSON`/`BIN\0` | 按 length 逐块 dump | 合规加载器会跳过未知 chunk |
| GLB padding 改写 | BIN chunk 尾部 1–3 字节非 0 | 定位 `chunkLength` 与 4 字节对齐差 | JSON 侧用 0x20，BIN 侧用 0x00 |
| G-code travel 未过滤 | 图上是蛛网状对角线 | 只保留 `E` 增大的段 | 也可按 `;TYPE:` 只取外墙 |
| G-code 分层出字 | 整体图糊成一团 | 按 `;LAYER:`/z 分组逐层渲染 | 答案常在单层 |
| 温度值编码 | 每层 `M104 S` 数值微小抖动 | 取整数部分或小数位拼 ASCII | 需先确认切片器是否四舍五入 |
| 点云属性重排 | 头部属性名非 x/y/z | 严格按 `property` 声明顺序解析 | 列宽由类型决定，不由名字 |
| 体素投影出字 | 顶视一片空白 | `voxelize` 后沿轴取最大投影 | 厚度差转灰度 |

## 工具与脚本模板

| 依赖 | 版本 | 用途 |
| --- | --- | --- |
| Python | 3.10+ | 全部脚本 |
| numpy | 1.24+ | 数组化解析、投影栅格 |
| matplotlib | 3.9+ | 散点/折线/俯视图渲染 |
| trimesh | 5.x | 通用加载 STL/OBJ/PLY/GLB/3MF，自带 `voxelized` |
| numpy-stl | 4.1.x | 只做 STL 时的轻量选择，`Mesh.from_file` 自动判别 ASCII/二进制 |
| open3d | 0.19（需实测） | 点云、体素、法向估计；体积大，能不用就不用 |
| laspy | 2.x | `.las` 点云 |

选型建议：**先用纯 Python 手写解析器**，因为 CTF 文件经常故意不合规，成熟库会直接抛异常或"帮你修好"从而抹掉线索；确认结构正常后再上 `trimesh` 做体素化与批量渲染。三者分工：`trimesh` 覆盖面最广（含 3MF/GLB/DXF），`numpy-stl` 在 STL 上最快且 API 极简，`open3d` 只在点云/配准/法向这类任务上才有优势。

### 二进制 STL 解析 + 俯视渲染

```python
import struct
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.collections import PolyCollection

def parse_stl(path):
    raw = open(path, "rb").read()
    n = struct.unpack("<I", raw[80:84])[0]
    expect = 84 + 50 * n
    if len(raw) < expect:
        raise ValueError(f"截断：需要 {expect} 字节，实际 {len(raw)}")
    rec = np.frombuffer(raw[84:expect], dtype=np.uint8).reshape(n, 50)
    vals = rec[:, :48].copy().view("<f4").reshape(n, 12)   # 3 法向 + 9 顶点
    tris = vals[:, 3:].reshape(n, 3, 3)
    attr = rec[:, 48:50].copy().view("<u2").ravel()       # 每面 2 字节属性
    return raw[:80], tris, attr, raw[expect:]

def render(tris, proj="xy", out="top.png"):
    i, j = {"xy": (0, 1), "xz": (0, 2), "yz": (1, 2)}[proj]
    fig, ax = plt.subplots(figsize=(10, 10), dpi=140)
    ax.add_collection(PolyCollection(tris[:, :, [i, j]], facecolors="black",
                                     edgecolors="black", linewidths=0.2))
    ax.autoscale(); ax.set_aspect("equal"); ax.axis("off")
    fig.savefig(out, bbox_inches="tight", pad_inches=0)

if __name__ == "__main__":
    header, tris, attr, tail = parse_stl("model.stl")
    print("header:", header.rstrip(b"\x00").decode("latin1"))
    print("faces:", len(tris), "attr nonzero:", int((attr != 0).sum()), "tail:", len(tail))
    for p in ("xy", "xz", "yz"):
        render(tris, p, f"view_{p}.png")
```

`facecolors="black"` + `edgecolors="black"` 是关键：填充实心，避免线框把字糊掉。若字是"反的"（白底黑字变黑底白字），把两个颜色互换即可。

### G-code 轨迹提取

```python
import re
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

MOVE = re.compile(r"^G[01]\b(.*)$")
LAYER = re.compile(r"^;LAYER:(\d+)")

def parse(path):
    layers, cur, x, y, e = {}, 0, None, None, 0.0
    for line in open(path, "r", errors="ignore"):
        line = line.strip()
        m = LAYER.match(line)
        if m:
            cur = int(m.group(1)); layers.setdefault(cur, []); continue
        m = MOVE.match(line)
        if not m:
            continue
        a = dict(re.findall(r"([XYZEF])(-?\d*\.?\d+)", m.group(1)))
        nx = float(a["X"]) if "X" in a else x
        ny = float(a["Y"]) if "Y" in a else y
        ne = float(a["E"]) if "E" in a else e
        if None not in (x, y, nx, ny) and ne > e:      # 只画挤出段
            layers.setdefault(cur, []).append(((x, y), (nx, ny)))
        x, y, e = nx, ny, ne
    return layers

def draw(layers, layer, out):
    segs = layers.get(layer, [])
    fig, ax = plt.subplots(figsize=(10, 10), dpi=140)
    for (x0, y0), (x1, y1) in segs:
        ax.plot([x0, x1], [y0, y1], color="black", lw=0.5, solid_capstyle="round")
    ax.set_aspect("equal"); ax.axis("off")
    fig.savefig(out, bbox_inches="tight", pad_inches=0)
    print(f"layer {layer}: {len(segs)} segs -> {out}")

if __name__ == "__main__":
    ls = parse("model.gcode")
    print("layers:", sorted(ls)[:5], "...", sorted(ls)[-5:])
    for layer in sorted(ls)[:40]:        # 先扫前 40 层
        draw(ls, layer, f"layer_{layer:03d}.png")
```

若文件没有 `;LAYER:`，把 `LAYER` 正则换成 `^;Z:(\d+\.?\d*)` 并按 z 分桶；两套标记都没有时按 `E` 归零（回抽）切段。

### GLB chunk 快速 dump

```python
import struct, sys

def dump_glb(path):
    b = open(path, "rb").read()
    magic, ver, total = struct.unpack("<III", b[:12])
    assert magic == 0x46546C67, f"magic 不是 glTF: {magic:#x}"
    print(f"version={ver} total={total} (file={len(b)})")
    off = 12
    while off + 8 <= len(b):
        clen, ctype = struct.unpack("<II", b[off:off + 8])
        name = {0x4E4F534A: "JSON", 0x004E4942: "BIN"}.get(ctype, f"UNKNOWN({ctype:#x})")
        print(f"  {name} len={clen} pad={(-clen) % 4} head={b[off + 8:off + 24]!r}")
        off += 8 + clen
    if off != len(b):
        print(f"  trailing {len(b) - off} bytes: {b[off:][:64]!r}")

dump_glb(sys.argv[1])
```

对 3MF 直接把 `unzip -l` 的结果与 `_rels/.rels` 里引用的 part 比对，多出来的成员即为可疑载荷。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把二进制 STL 当文本读 | `solid` 搜索失败、`strings` 全是乱码 | 先算 `(size-84)%50`，为 0 就是二进制 |
| 用 `file` 命令定论 | `file` 报 `data` 就以为损坏 | `file` 只认魔数，STL 头本就是自由字节；改看体积公式 |
| 未过滤 travel 就画 G-code | 图上出现贯穿全图的斜线 | 只保留 `E` 增大段，或按 `;TYPE:` 过滤 |
| 顶点坐标单位搞错 | 图形被压扁或拉伸成条 | 看坐标范围与 `M92`/`;UNITS`，必要时分轴归一化 |
| 投影轴选错 | 渲染结果是一片空白/一个矩形 | 三轴各渲一张，别只渲 XY |
| 填充色与背景同色 | 图看起来全白 | 换配色（黑白互换）或加 `alpha=0.6` |
| 直接信任 `accessor.min/max` | 得到空的包围盒 | 从真实顶点数组重算 min/max |
| PLY 按名字取列 | 坐标全错位 | 严格按头部 `property` 声明顺序与类型计算行宽 |
| 3MF 只解开 `.model` | 漏掉隐藏 part | 全量 `unzip -o` 到目录后逐文件看 |
| 忘了检查文件尾 | 体积比公式多出几十字节 | 显式打印 `raw[expect:]` |
| 法向与顶点顺序混淆 | 每 50 字节切错位 | 记住 3+9 个 float32 的固定排布，法向在前 |
| 圆弧指令被当直线 | 轨迹缺弧段 | `G2/G3` 需按 `I J` 做圆心插值 |

验证顺序建议：先跑「体积公式 + 魔数」两条硬判据，再跑解析脚本打印 `len(tris)` 与坐标范围，最后才看渲染图。任何一步数值不合理，先修解析而不是怀疑题目没答案。

## 进阶方向

- 体素化 + 最大投影：用 `trimesh.voxelized(pitch=…)` 得到 `VoxelGrid`，沿轴取 `max` 转灰度图，能把"厚度编码"的浮雕字从平淡的顶视图里救出来。
- 三角面拓扑异常检测：法向与叉积方向不一致的面、退化面（面积为 0）、重复顶点，都可能是数据载体；对每面算 `cross(v1-v0, v2-v0)` 与存储法向的夹角分布，异常集合往往就是 bit 流。
- G-code 的运动学反推：用 `E` 累计量与线宽反推每段的挤出体积，异常段（突然变粗/变细）可编码信息；同理 `F` 进给速度序列。
- 3D 打印文件的时间戳与切片器指纹：PrusaSlicer/Cura/OrcaSlicer 的注释模板差异可用于判断"文件是不是被改过"，进而定位被人为插入的行。
- 点云配准与差分：两份几乎相同的点云做 ICP 配准后取差集，差异点云往往就是被删掉的字符。
- 格式互转的"洗涤"风险：把 STL 转 OBJ 再转回会丢掉 80 字节头与属性字，取证时先留原始副本再操作。

## 参考来源

1. [STL (file format) — Wikipedia](https://en.wikipedia.org/wiki/STL_(file_format)) — 访问于 2026-12-08
2. [Wavefront .obj file — Wikipedia](https://en.wikipedia.org/wiki/Wavefront_.obj_file) — 访问于 2026-12-08
3. [glTF 2.0 Specification — Khronos Registry](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html) — 访问于 2026-12-08
4. [G-code dictionary — Marlin Firmware](https://marlinfw.org/docs/gcode/) — 访问于 2026-12-08
5. [trimesh documentation](https://trimesh.org/) — 访问于 2026-12-08
6. [numpy-stl on PyPI](https://pypi.org/project/numpy-stl/) — 访问于 2026-12-08
7. [struct — Interpret bytes as packed binary data — Python docs](https://docs.python.org/3/library/struct.html) — 访问于 2026-12-08
8. [numpy.frombuffer — NumPy documentation](https://numpy.org/doc/stable/reference/generated/numpy.frombuffer.html) — 访问于 2026-12-08
