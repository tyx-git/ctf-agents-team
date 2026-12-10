---
title: "CTF Reverse - 字体文件：字形表、隐藏数据与混淆字体"
categories: ["reverse"]
topics: ["TTF/OTF 结构", "字形轮廓", "隐藏数据", "混淆字体"]
signals: ["目标文件以 .ttf/.otf/.woff/.woff2 结尾，或扩展名伪装成图片/文档", "文件头为 00 01 00 00（TrueType）、OTTO（CFF）、ttcf（集合）、wOFF/wOF2", "ttx 能 dump 出异常大的 glyf/cmap/post 表", "渲染时有字符显示为方块/错位，或文本提取得到乱码"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 字体文件：字形表、隐藏数据与混淆字体

> **适用版本**：fontTools 4.x（`ttx`/`TTFont`）、OpenType 1.9 规范、W3C WOFF2 规范、FontForge 2023 系列、Pillow 10.x
> **最后更新**：2026-12-10
> **覆盖**：从 sfnt 容器与表目录解析，到 `glyf`/`cmap`/`post`/`CFF` 藏数据、混淆字体还原与批量提取脚本的完整路线
> **参考**：Microsoft OpenType 规范、Apple TrueType Reference Manual、fontTools 文档、W3C WOFF2 规范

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

**信号一：扩展名与文件头互相矛盾。** 题目给的是 `logo.png`，`xxd -l 16` 却看到 `00 01 00 00`，这就是 sfnt 的 TrueType 版本号；`OTTO` 是 CFF 轮廓，`true`/`typ1` 是老 Apple 变体，`ttcf` 是字体集合，`wOFF`/`wOF2` 是 Web 字体封装。扩展名和魔术字节不一致时一律按字体处理，先 `file` 再 `xxd`，两条结果对不上就是伪装。

**信号二：`ttx` 能 dump 出异常表。** 正常字体的 `glyf` 大小与字形数成正比，`cmap` 只有一两张子表，`post` 是固定几十字节的 v3。一旦出现几十 KB 的 `glyf` 却只有 20 个字形、`cmap` 里有一批"谁也没用"的码点、`post` 版本是 2 且带一长串自定义名字，基本可以确定 payload 就在这几张表里。

**信号三：渲染与文本提取结果错乱。** 用 `PIL.ImageFont` 或浏览器渲染时个别字符显示成方块、显示成别的字，或者 `pdftotext`、复制粘贴得到乱码，而像素本身正常——这是混淆字体的典型症状：`cmap` 把码点指到了错误的字形，或者 `glyf` 的轮廓与 `post` 里的名字不同源。

**信号四：题目只给字体和一段乱码。** 出现"给你一个字体文件与一段密文，还原明文"的描述时，路线是先把字体当码表（`cmap` 正向映射），再构造逆映射（glyphID→码点）翻译文本；若还原结果仍是乱码，则考虑轮廓顺序被重排，需用渲染网格做图像比对兜底。

## 核心知识点

### 1. 字体容器：sfnt 表目录与索引三件套

TrueType/OpenType 的物理结构是 sfnt：`uint32 sfntVersion` + `uint16 numTables` + 三个搜索参数，随后是 `numTables` 条 16 字节的表记录，每条为 `tag`（4 字节 ASCII）、`checkSum`（uint32）、`offset`（uint32，从文件起始计）、`length`（uint32，逻辑长度），按 tag 升序排列。

```text
uint32  sfntVersion        // 00 01 00 00 = TrueType, 'OTTO' = CFF
uint16  numTables
uint16  searchRange, entrySelector, rangeShift
TableRecord[numTables]:    // 每条 16 字节
    Tag     tag            // 'head' 'cmap' 'glyf' 'loca' 'post'
    uint32  checkSum       // 表内容按 uint32 求和取低 32 位
    uint32  offset         // 从文件头计数，4 字节对齐
    uint32  length         // 逻辑长度，不含 padding
```

- **顺序约束**：表记录按 tag 升序是规范强制要求，乱序虽不报错，但说明这份样本被手工重排过。
- **容器变体**：`00 01 00 00` 是 TrueType 轮廓，`OTTO` 是 CFF 轮廓，`true`/`typ1` 是老 Mach-O 时代的 Apple 变体，`ttcf` 是集合（每个子字体有自己的表目录），`wOFF`/`wOF2` 是 Web 封装。
- **对齐与空洞**：表体按 4 字节对齐补零，`length` 之外的对齐字节与两条表记录之间的空洞都不属于任何表，常规工具根本不读，是最容易被忽略的藏数据区。
索引三件套决定 `glyf` 怎么切分：`head.indexToLocFormat` 为 0 时 `loca` 是 `numGlyphs+1` 个 uint16、值需乘 2；为 1 时是 uint32 原值；`maxp.numGlyphs` 给字形总数。三者任何一处矛盾（`loca` 项数对不上、末项超过 `glyf` 长度、格式标志与实际宽度不符）都直接指向被篡改的表。WOFF 是"每张表单独 zlib 压缩 + 一张偏移表"，WOFF2 换用 brotli 并对表目录做变长编码，还允许把多个字形合并进一个 `glyf` 流（transform），所以 WOFF2 必须先解压再分析。此外 `head.checkSumAdjustment` 会把整个文件校正到常量 `0xB1B0AFBA`，改表却不改校验是"手工拼装字体"的强指纹。

### 2. 表的职责：cmap / glyf / hmtx / post / CFF

`cmap` 是码点→glyphID 的映射，一个 `cmap` 内可有多张子表，按 `platformID/encodingID` 区分；subtable 里 format 4 描述 BMP 段、format 12 描述增补平面、format 6/0 是小表直查。

- **format 4**：`segCountX2`、`endCode[]`、`startCode[]`、`idDelta[]`、`idRangeOffset[]` 五组数组，先二分找第一个 `endCode ≥ 码点` 的段，再按 `idRangeOffset` 反查；段数组本身常被当密码表。
- **format 12**：`nGroups` 个 `(startCharCode, endCharCode, startGlyphID)` 三元组，是 format 4 的 32 位扩展。
- **glyf 简单字形**：`numberOfContours ≥ 0`，坐标以增量 + 压缩 flags 存储，是藏点主战场。
- **glyf 复合字形**：`numberOfContours` 为负（常见 `-1`），只引用别的 glyphID 并带变换矩阵，本身不含坐标。
- **hmtx**：每个字形的 advanceWidth 与 leftSideBearing；项数少于 `numGlyphs` 时复用最后一项，是合法的省略写法。
- **post v2**：`glyphNameIndex[]` 加一段 Pascal 字符串区，索引 < 258 为 Macintosh 标准名，≥ 258 指向自定义名。
- **CFF / CFF2**：轮廓写成 Type2 charstring，内部有 INDEX、Top DICT、Private DICT 多层间接，`CFF2` 是可变字体版本。
- **kern / GPOS**：字距与定位表也能藏映射，但先看 `cmap`，别一上来就啃 GPOS。
- **GSUB**：连字替换（`liga`/`rlig`）是"文本对、像素错"的入口，先查 `LookupList` 再回头查 `cmap`。
- **DSIG / FFTM**：签名与时间戳表在 CTF 里基本是摆设，常被拿来当"合法"填充区藏数据。
- **`loca`**：索引表本身也是载体，短格式只存 `offset/2`、低 1 位被吃掉，恰好能藏每字形 1 bit。
- **`head`**：`indexToLocFormat`、`glyphDataFormat`、`longDateTime` 都是不影响渲染的"自由位"。
- **`OS/2` 与 `hhea`**：`fsSelection` 低位、`caretSlopeRise` 这类字段多数渲染器忽略，同样能塞数据。

判据很实用：负数是拼装字形，通常不自己藏点；`hmtx` 项数少于 `numGlyphs`（复用最后一个宽度）是合法的，反而"多出来"或长度不匹配才是篡改；`post` 索引 < 258 是标准 Macintosh 名，≥ 258 指向后面的自定义名字区，长名即 payload 候选。

### 3. 隐藏数据手法：payload 一般塞在哪

第一类是坐标低位：`glyf` 简单字形的每个点坐标是有符号增量编码，最低若干位对形状影响肉眼不可见，把 payload 比特写进 `(x & 1, y & 1)` 或低 4 位是最经典的手法。判据是渲染完全正常但坐标直方图呈现规律性，例如所有 x 都是奇数、或 y 的低两位只在 0 与 3 之间跳。

- **`glyf` 坐标低位**：按字形顺序、按轮廓顺序、按点顺序把低位拼成比特流，再按 8 位分组转字节。
- **`post` 名字表**：自定义字形名没有长度上限，v2 的字符串区即可塞 Base64，`ttx` 会原样显示成一串可疑长名。
- **`cmap` 未映射区**：加一段指向越界 glyphID 的孤立码点，正常渲染永远用不到，但字节真实存在。
- **`name` 表**：`nameID` 0–25 是标准信息，`nameID ≥ 256` 属厂商自定义，可存任意 UTF-16BE 字符串。
- **表间空洞与 padding**：表记录 offset 之间无人声明的字节、`length` 之后到 4 字节边界的补齐字节，常规工具不读。
- **伪造 `checkSum`**：重算全部校验后把 payload 附加在文件末尾并保持 `numTables` 不变，工具能正常打开，多出的部分就是数据。
- **"幽灵字形"**：`maxp.numGlyphs` 报大数、`loca` 里留着不被 `cmap` 引用的字形，画出来是乱码或全空白。
- **名字长度编码**：`post` 的 Pascal 串用首字节表示长度，把长度字节本身当数据可绕开"看来太短"的怀疑。
- **`loca` 差值**：两个相邻 `loca` 项之差就是字形长度，差值序列本身可当一维信号藏比特。
- **`head` 保留字段**：`head` 的 `flags`、`created`、`modified` 里藏着大量"无用途"位，改它们不影响渲染。
- **`cmap` 的 `language` 字段**：每张子表都有这个 16 位字段，乱填不影响多数渲染器，是廉价信道。
- **`glyf` 对齐填充**：字形之间按偶数边界补齐，`loca` 差值里的奇数空隙每字形可放 1 字节。
- **hint 指令段**：`instructionLength` 允许写一段无人执行的 hint 字节，解析器只跳过不执行。

实操顺序是：先按"表长度差 / 文件总长 > 各表长度和"找异常，再逐表按"未引用字节"过滤，最后才做比特级统计。字体工具的宽容度很高，绝大多数字节错误不会报错而是静默忽略，所以异常必须自己算，不能等解析器报错。若文件末尾多出整块数据，先确认它是不是 `DSIG` 或字体集合的第二个子字体，再下结论。

### 4. 混淆字体：让复制与 OCR 都读错

混淆字体的本质是"字形像素"与"码点语义"解耦——你看到的是一个字，复制出来是另一个字，`cmap` 就是那层翻译。最直接的是 `cmap` 一对一重映射：把 `a` 的码点指到画着 `k` 的字形，渲染出来是 `k`，复制出来却是 `a`；此时 `cmap` 的逆映射（glyphID→码点）恰好就是还原表。

- **轮廓顺序重排**：`glyf` 里字形 blob 的物理顺序与 glyphID 无关，真正顺序由 `loca` 决定；把 `loca` 数组整体置乱后像素不变、映射全错位，需按渲染结果重建 glyphID 序列。
- **`glyf` 与 `post` 名字不符**：`post` 声称某 glyphID 叫 `A`，实际轮廓画的是 `B`，工具链按名字取字形就会取错；判据是名字与渲染像素逐字比对不一致。
- **`GSUB` 连字替换**：`cmap` 正常，但 `liga`/`rlig` 把 `fi`、`ffl` 之类替换成另一个字形，静态读文本完全看不出，必须在渲染层或 `LookupList` 里恢复。
- **可变字体轴**：`fvar`/`gvar`/`CFF2` 的 blend 让同一码点在不同轴值下画出不同形状，只有把轴调到极值才露出 payload。
- **空白与方块字形**：把整段文本映射到全空白字形，屏幕上什么都不显示，复制却带走整个密文。
- **双向文本伪造**：在 `cmap` 里塞 `U+202E` 等不可见控制符，显示顺序与被复制顺序相反。
- **自定义 `cmap` 平台号**：把 `platformID` 填成 4（Unicode）之外的值，多数工具仍读，但严格解析器会跳过。
- **同形字替换**：用希腊字母、西里尔字母冒充拉丁字母，`cmap` 分组正常，肉眼与 OCR 都难分辨。
- **零宽拼接**：把多个字形用零宽连接符串起来，渲染时叠成一个字，复制出来是一串码点。
- **宽度对调**：交换两个字形的 `hmtx` advanceWidth，文本对齐看起来正常，实际字距错位。
- **复合字形拼字**：一个"字"由多个 glyphID 通过偏移拼成，拆组件才能看到隐藏的那一半。
- **私有区码点**：`cmap` 只映射到 `U+E000` 私有区，界面看着正常，复制出来的全是私用码点。
- **子表优先级**：`cmap` 头里记录顺序决定谁先被选中，把伪造子表放最前即可劫持所有工具。

还原的关键是"以像素为准"：任何工具的字符串输出都可能是被 `cmap` 骗过的结果，只有渲染出来的图像反映真实字形。把每个码点渲染成固定格子的网格图，人眼扫一遍通常 30 秒内就能看出错位规律；写脚本时先按码点升序排一遍，再按 `glyphNameIndex` 升序排一遍，两种顺序的差异就是重映射的线索。

### 5. 提取手段：四层工具，从粗到细

第一层是容器层：`ttx -l` 只列目录（tag/offset/length/checkSum），`ttx -t head -t maxp -t loca` 单表 dump，`fonttools subset` 做裁剪以观察哪些字形真正被引用。第二层是字段层：`TTFont` 直接读 `f["glyf"][name].getCoordinates(f["glyf"])` 拿坐标，`f["cmap"].tables` 遍历子表，`f["post"].glyphOrder` 拿名字顺序，`f.saveXML()` 生成完整 XML 便于 grep。

- **容器层**：`ttx -l`、`xxd`、`binwalk`，回答"有哪些表、偏移多少、哪里没被覆盖"。
- **字段层**：`TTFont` 的 `getGlyphOrder()`、`getCoordinates()`、`getBestCmap()`，回答"每个字形长什么样、映射到哪个码点"。
- **渲染层**：`PIL.ImageFont.truetype` 把字形画成固定格子拼网格图，是还原混淆字体最可靠的一步。
- **统计层**：把坐标、名字长度、`cmap` 段分布当信号做差分——两份相似字体异或、逐表算熵，异常高熵区即 payload 区。
- **交互层**：`fontforge` 适合手工看轮廓与改名，`fontforge -script` 可批量导出。
- **自动化**：把渲染网格接模板匹配或 OCR，再按字典约束纠错，可处理整篇密文。
- **批量扫描**：遍历目录下所有 `.ttf` 时先 `ttx -l` 抓 `maxp.numGlyphs` 与 `glyf` 长度做排序，异常样本自然浮到前面。
- **差异比对**：若题目同时给了"原版字体"和"改过字体"，直接按表异或，差异字节的位置就是改动点。
- **十六进制手工读**：`xxd -g 1 -s <offset> -l <len>` 对着表目录读，比写脚本快，适合验证脚本结论。
- **验证闭环**：任何提取结果都要能被"再渲染一次"复现，渲染出的像素与预期文本一致才算通过。
- **`ots-sanitize`**：浏览器同款字体消毒器，跑一遍能报出越界与不合规表，比手写校验省事。
- **`varLib`**：处理可变字体轴与实例，`gvar` 藏数据时用它生成静态实例再看。
- **`mmap` 切片**：大文件用 `mmap` 按表切片读取，避免整文件读入后偏移算错。

渲染时字号要给足（≥64 px）并关掉抗锯齿（`ImageFont.truetype` 后二值化），否则相邻字形会被抗锯齿糊成一团，网格比对必然失败。`stegano`/LSB 思路在字体上同样适用，只是载体从像素换成了坐标或名字长度。

### 6. 常见题型：五类固定套路

第一类，轮廓坐标序列：`glyf` 里每个字形的 x 坐标拼起来就是一段字节，按字形顺序排列后转 ASCII 即 flag，特征是坐标值大量落在可打印字符区间或呈明显递增。第二类，`post` 里的 Base64：`ttx` 输出中自定义字形名极长且字符集是 `A-Za-z0-9+/=`，直接拼接解码。

- **坐标藏点**：`glyf` 简单字形的点坐标序列（或低 N 位）直接就是明文。
- **`post` Base64**：字形名字串拼接后解码，注意可能按字形顺序而非字母序排列。
- **`cmap` 逆映射**：给字体与一段"看起来正常"的密文，用 glyphID→码点反向翻译。
- **`cmap` format 4 段数组当密码表**：`endCode`/`startCode`/`idDelta` 的差值被当密钥或替换表，题目通常提示"每个字符偏移"。
- **`woff2` 解压后是 zip**：`wOF2` 头之后 brotli 解出的不是字体表而是 `PK\x03\x04`，说明字体只是压缩壳。
- **`ttc` 集合多子字体**：一个文件里多个字体，标题里第几个才是真的，用 `ttx -y N` 逐个开。
- **`post` 名字乱序**：名字表顺序与 glyphID 不一致，按名字解 Base64 前先按索引重排。
- **`name` 表藏密文**：`nameID ≥ 256` 的记录里是 UTF-16BE 长串，`ttx` 会直接显示。
- **轮廓点做 QR/位图**：把所有字形按 `loca` 顺序渲染到一张大画布，拼出的图案就是二维码或位图。
- **`hmtx` 宽度序列**：advanceWidth 的差值直接当 ASCII，字距本身就是一条信道。
- **`kern` 对表**：字距对列表能编码二元组，常见于"字母对"型题目。
- **`GSUB` 单替换**：`SingleSubst` 最容易被忽略——它直接换字形，而 `cmap` 完全不变。

识别顺序建议：先看 `numTables` 是否合理，再看最大表是不是 `glyf`，最后看有没有"正常字体不该有"的表——`DSIG`、`FFTM`、超大的 `name`、以及 `cmap` 里越界到 `numGlyphs` 之外的映射。

## 攻击链与解题流程

### Step 1：确认容器类型与表清单

**目的**：确定 sfnt 版本、表数量与各表 offset/length，排除伪装与嵌套封装。
**命令**：`xxd -l 64 chall.ttf` 看魔术字节，再 `ttx -l chall.ttf` 输出表目录，与 `ls -l` 的文件大小核对末表是否越界。
**失败分支**：若 `ttx` 报 `Not a TrueType or OpenType font (bad sfntVersion)`，说明头部被改或文件被整体异或/压缩，先做 `binwalk`、熵分析，再按常见单字节异或爆破恢复 `00 01 00 00`。

### Step 2：解封装到原始 sfnt

**目的**：把 WOFF/WOFF2/TTC 还原成可直接按偏移读的单一 sfnt，避免在压缩流上做字段分析。
**命令**：`fonttools ttLib.woff2 decompress -o out.ttf chall.woff2`；TTC 用 `ttx -y 0` 指定子字体索引，或 `fonttools ttLib.ttCollection` 导出。
**失败分支**：`brotli` 解压报错说明 `wOF2` 头是伪造的，检查 offset 4 的 `flavor` 与 `totalCompressedSize` 是否自洽；若解出的是 `PK\x03\x04`，直接按 zip 处理，字体只是壳。

### Step 3：定位异常表与未引用字节

**目的**：把搜索范围从整文件收缩到一张表或一段空洞，避免盲扫。
**命令**：`ttx -t glyf -t cmap -t post -t name -t head -t maxp -o dump.ttx chall.ttf`，比对 `glyf` 实际长度与 `loca` 末项、`cmap` 子表数与 `maxp.numGlyphs`。
**失败分支**：若各表长度都自洽却仍有大量剩余字节，改用脚本按"表区间并集"求补集，补集即未声明区；若 `loca` 解析直接崩溃，按 `indexToLocFormat` 两种假设各试一次。

### Step 4：按手法提取候选 payload

**目的**：针对坐标低位、`post` 名字、`cmap` 未映射区分别取样，得到可读字符串或字节流。
**命令**：用 `TTFont` 遍历 `getGlyphOrder()` 取 `getCoordinates()`，把 x/y 的低位与坐标本身分别拼流，同时对 `post.glyphOrder` 做 Base64 解码尝试。
**失败分支**：坐标拼出的字节不可打印时，改试"差值/奇偶/高低位互换"三种编码；`post` 名字解码失败则检查是否为 UTF-16BE 或需要反转字节序。

### Step 5：还原混淆文本并交叉验证

**目的**：把密文按逆映射翻译回明文，并用渲染像素确认映射正确，避免"解出来像 flag 但错一位"。
**命令**：用 `PIL.ImageFont` 以 64 px 渲染每个码点成网格图，人工/模板识别实际字符，与 `cmap` 逆映射结果逐字比对。
**失败分支**：两者不一致说明存在 `GSUB` 连字或轮廓重排，需解析 `GSUB` 的 `LookupList`，或按 `loca` 顺序重建 glyphID 序列后再映射。

## 常见变体与绕过

- **扩展名伪装成图片**：`logo.png` 实际是 TTF，`file` 与 `xxd` 一对就露馅，不要相信后缀。
- **双重封装**：外层是合法 WOFF2，内层 brotli 解出的是 zip 或又一层 sfnt，按"解到出现 `00 01 00 00` 或 `PK` 为止"迭代。
- **表目录顺序打乱**：规范要求 tag 升序，题目故意乱序，`ttx` 仍能读，但按偏移手工解析的脚本会错位，务必按 tag 查而不是按下标。
- **`loca` 与 `maxp` 数量不符**：多出的 `loca` 项指向 `glyf` 之外的区域，那段就是 payload，按 `numGlyphs+1` 截断会丢掉它。
- **`post` v3 无名字**：v3 只有 32 字节固定头，若题目暗示"名字"，说明该字段被手工改回 v2，或被塞进了 `name` 表。
- **`cmap` 多子表冲突**：同一码点在不同子表里指向不同 glyphID，工具取第一张、渲染器可能取另一张，需逐子表枚举。
- **复合字形递归**：`numberOfContours < 0` 且组件又指向复合字形，解析要防环，否则脚本死循环。
- **坐标被整体平移**：payload 不在低位而在绝对坐标的差值里，先减去字形包围盒原点再取模。

## 工具与脚本模板

容器与表结构速查（4 空格缩进块，直接对照十六进制）：

    xxd -l 64 target.bin                  # 魔术字节与 numTables
    ttx -l target.ttf                     # 表目录：tag/checkSum/offset/length
    ttx -t glyf -t cmap -t post -o d.ttx  # 只 dump 关心的表
    fonttools ttLib.woff2 decompress -o out.ttf in.woff2
    fonttools subset in.ttf --glyphs='*'  # 裁剪，观察真实引用
    fontforge -script dump.pe target.ttf  # 批量导出轮廓/名字
    brotli -d -o raw.bin payload.br       # wOF2 手工解压
    xxd -s 0x100 -l 512 -g 1 target.ttf   # 定点看某张表头部

Python 坐标与名字提取骨架（`out.extend` 里换成任意比特表达式即可）：

```python
from fontTools.ttLib import TTFont
f = TTFont("chall.ttf", lazy=False)
print(f.keys())                                        # 表清单
glyf, out = f["glyf"], bytearray()
for name in f.getGlyphOrder():                         # 顺序即 loca 顺序
    if getattr(glyf[name], "numberOfContours", 0) > 0: # 跳过复合字形
        for c in glyf[name].getCoordinates(glyf):
            out.extend(p[0] & 1 for p in c)            # x 坐标最低位
print(bytes(out)[:64], f["post"].glyphOrder[:10])
```

单字形 blob 的字段顺序（对着 `loca` 切出来的字节从头读）：

    int16   numberOfContours     # >=0 简单字形, <0 复合字形
    uint16  endPtsOfContours[n]  # n 个轮廓终点，n = numberOfContours
    uint16  instructionLength
    uint8   instructions[...]    # 置 0 时后面直接跟 flags
    uint8   flags[...]           # x-short / y-short / repeat 三个位
    int16   xCoordinates[...]    # 增量编码，按 flags 解码
    int16   yCoordinates[...]    # 与 x 同规则
    # 复合字形改为重复: uint16 glyphID + uint16 flags + 变换参数

渲染比对（混淆字体必做，字号要大、关抗锯齿）：

    python -c "from PIL import Image,ImageFont,ImageDraw; \
    ft=ImageFont.truetype('chall.ttf',64); im=Image.new('L',(64,64),255); \
    ImageDraw.Draw(im).text((0,0),'A',font=ft,fill=0); im.save('A.png')"
    # 逐码点导出后拼网格，肉眼或模板匹配读像素真实字符

未声明区求补集（定位表间空洞与尾部附加数据的通用做法）：

    TTFont("chall.ttf", lazy=False).reader.tables  # 每个表 name/offset/length
    # 按 offset 排序、累加区间，求 [0, filesize) 的补集
    # 补集里若出现可打印串或 PK 头，直接提取

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ttx` 报 `bad sfntVersion` | 头部被改、整体异或或被压缩 | 先看 `xxd` 前 16 字节，再试单字节异或与 `binwalk` |
| 表目录读完 offset 越界 | `numTables` 或某条 `length` 被改大 | 按文件实际大小反推，逐表校验 `offset+length ≤ filesize` |
| `loca` 解析崩溃 | `indexToLocFormat` 与实际宽度不符 | 两种格式各解析一次，选末项不超 `glyf` 的那次 |
| 坐标提取全是 0 | 复合字形被当成简单字形 | 判 `numberOfContours < 0` 并递归取组件 |
| `post` 名字是 `glyph00001` | 版本是 v3 或已被工具重写 | 改看 `name` 表与 `cmap`，别在 `post` 上耗时间 |
| 还原文本仍乱码 | `cmap` 多子表冲突或存在 `GSUB` | 逐子表枚举 + 渲染像素交叉验证 |

## 进阶方向

- 用 `fontTools.ttLib.tables.otTables` 解析 `GSUB`/`GPOS` 的 `LookupList`，把连字替换还原成显式的码点序列。
- 研究可变字体 `gvar` 的 delta 编码，把轴值当额外信道；`CFF2` 的 blend 与 `vsindex` 是同类思路。
- 对大批字体做自动 triage：先算各表熵与长度分布，再聚类找出"异常表签名"，适合批量题目。
- 把渲染网格接 OCR（如 `tesseract`）做全自动混淆字体还原，再用字典约束纠错。
- 关注 sfnt 的合法扩展位（`DSIG`、`FFTM`、自定义 tag），这些是厂商保留但校验宽松的区域。
- 对比 `fonttools subset` 前后的表差异，被裁掉却仍被渲染引用的字符往往就是异常点。

## 参考来源

- Microsoft OpenType 规范（`cmap` format 4/12、`glyf`、`post`、`GSUB` 各章）
- Apple TrueType Reference Manual（sfnt 表目录、`loca` 与 `indexToLocFormat`）
- fontTools 官方文档与 `ttx` 手册（`TTFont`、`saveXML`、`subset`）
- W3C WOFF 与 WOFF2 规范（表压缩、brotli、transform）
- FontForge 官方手册（脚本模式与轮廓编辑）
- TrueType 字体逆向相关的公开 CTF 题解与教材章节