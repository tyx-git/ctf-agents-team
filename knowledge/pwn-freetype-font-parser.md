---
title: "CTF Pwn - FreeType 字体解析漏洞面"
categories: ["pwn"]
topics:
  - "TrueType/OpenType 表结构与关键表"
  - "字形轮廓与二次贝塞尔解码"
  - "CFF/Type1 解释器与 hinting"
  - "SFNT 目录与长度校验缺陷"
signals:
  - "目标上传或渲染 TTF/OTF/WOFF/WOFF2 字体文件"
  - "程序链接 freeType、gd、ImageMagick、Pillow 或浏览器字体栈"
  - "崩溃点落在 sfnt/tt/cff 解析函数或 FTL_ 相关符号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - FreeType 字体解析漏洞面

> **适用版本**：FreeType 2.4–2.13 各分支；glibc 2.27–2.35；fontTools 4.x 用于造样本；WOFF2 解码库 1.0.2 系列
> **最后更新**：2026-12-10
> **覆盖**：sfnt 表目录与长度校验、glyf 简单与复合字形、loca 索引越界、CFF INDEX 与 Type2 解释器、hinting 栈与堆布局、利用原语
> **参考**：Microsoft OpenType 规范、Apple TrueType Reference Manual、Adobe Type2 Charstring 规范、W3C WOFF 与 WOFF2 规范、FreeType 源码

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

**判读一：先看崩溃是不是发生在"信任文件头"的位置。** 字体解析的输入全部不可信，sfnt 目录里的 `numTables`、`offset`、`length` 与 `maxp.numGlyphs` 都是攻击者写的 32 位整数。崩溃若落在 `tt_face_load_*`、`cff_*`、`sfobjs` 之类函数，且栈上还能看到文件偏移，说明大概率是长度字段与真实文件长度不符导致的越界，而不是逻辑漏洞。

**判读二：区分"解析期"与"渲染期"。** 解析期只看表目录、`head`、`maxp`、`cmap` 索引，触发快、可控性强；渲染期要靠 `FT_Load_Glyph` 真正解码轮廓，才走到 `glyf` 指令、CFF 解释器和 hinting。题目若只做"上传即预览"，多数落在解析期；若日志里出现 `FT_Set_Char_Size`、`FT_Render_Glyph`，则要把 payload 埋进轮廓或 charstring。

**判读三：链路决定可控面。** 直连 FreeType 的 C 服务可控面最大，能选任意表、任意字形；经 ImageMagick、Pillow、gd 的链路中间有格式探测与尺寸限制，但常把字体当资源加载；浏览器栈额外过一层字体清洗器，很多畸形表在到达 FreeType 之前就被拒，只有绕过清洗器的变换表或旧版本才有戏。

**判读四：堆风水取决于"谁分配"。** FreeType 用自己的 `FT_Memory` 包裹 `malloc/free`，表缓存、`FT_Face`、`FT_Size`、glyph slot 的 outline 点数组都走这套分配器；请求大小由字体字段直接决定（表长、字形数、点数），因此"按字段申请、按字段拷贝"的组合几乎总是可预测的堆布局。

- 看到文件头是 `00 01 00 00`、`OTTO`、`true`、`ttcf`、`wOFF`、`wOF2` 之一，说明样本是 sfnt 家族，下一步 `xxd` 取前 12 字节核对 `numTables` 与目录项数是否自洽。
- 看到 `FT_Err_Invalid_Table`、`FT_Err_Array_Too_Large`、`FT_Err_Invalid_Offset`、`FT_Err_Invalid_Glyph_Index` 一类返回码，说明某层长度或偏移校验被触发过，下一步二分裁剪字体，找出是哪张表先被拒。
- 看到 `strings` 里有 `FreeType` 版本串或符号表里成组出现 `FT_`、`tt_`、`cff_` 前缀，说明组件与版本已锁定，下一步比对补丁前后的源码差异，确认这是"未打补丁的已知缺陷"还是自研解析器。

**落地顺序（前十分钟）**

- 先 `file` 加 `xxd` 记下容器版本、`numTables` 与实际记录数，三者不自洽就直接进"构造样本"模式。
- 再喂一份最小合法字体，确认目标走的是 `FT_New_Face` 还是 `FT_New_Memory_Face`、有没有调 `FT_Set_Char_Size`。
- 然后用版本串与符号表锁定 FreeType 分支，列清"这个版本缺哪几次长度校验"。
- 最后才改字段，一次只改一处，每处都留原始文件与 diff，方便回退。

## 核心知识点

### 1. 容器与目录：sfnt 头、16 字节表记录与 WOFF 封装

sfnt 头 12 字节：`uint32 sfntVersion`、`uint16 numTables`，再加 `searchRange`、`entrySelector`、`rangeShift` 三个只服务二分查找的参数。版本只有四种有意义：`0x00010000`（TrueType 轮廓）、`OTTO`（CFF 轮廓）、`true`（老 Apple 变体）、`ttcf`（集合，头后跟 `numFonts` 与子字体偏移数组）。

每条表记录固定 16 字节，顺序是 `tag`(4)、`checkSum`(4)、`offset`(4)、`length`(4)；规范要求记录按 tag 升序，所以查表可以对 4 字节 tag 直接二分。`offset` 从文件头起算且 4 字节对齐，`length` 是逻辑长度，不含末尾 padding。

```text
uint32 version        // 00 01 00 00 = TrueType, 'OTTO' = CFF
uint16 numTables
uint16 searchRange, entrySelector, rangeShift
Tag    tag            // 'head' 'maxp' 'cmap' 'glyf' 'loca'
uint32 checkSum
uint32 offset         // 从文件头计数，4 字节对齐
uint32 length         // 逻辑长度，不含 padding
```

`numTables` 是不可信输入：它既参与目录数组分配，又决定后续遍历次数。把它改成 `0xFFFF` 而实际只有几十条记录，读取器就会越过目录区、把表体当记录解析；反之调小会让"多出来的表"永远不被遍历，藏在里面的数据没人校验。

WOFF 是 sfnt 的压缩封装：`wOFF` 头含 `totalSfntSize`（解压后 sfnt 应占字节数）、`numTables`，以及元数据与私有块的偏移长度；表目录项换成 `tag/offset/compLength/origLength/checkSum`。解压时必须保证 zlib 实际输出长度等于 `origLength`，否则按 `origLength` 分配、却解压出更多字节，就是确定性的堆溢出。

WOFF2 换成 `wOF2` 头加 brotli 整包压缩，目录用 UIntBase128 变长整数与 tag nibble 编码，还允许对 `glyf`、`loca` 做变换（transformVersion 决定重建方式）。变换表要额外校验重建后的 `glyf` 长度与 `loca` 项数，这条路径在浏览器栈里由独立解码器承担，出错点常不在 FreeType 本体。

### 2. 核心表：head / maxp / hhea+hmtx / cmap / post

`head` 里只有两个字段对解析安全关键：`magicNumber` 必须是 `0x5F0F3CF5`，以及 `indexToLocFormat`——它等于 0 时 `loca` 是 `numGlyphs+1` 个 uint16（值需乘 2），等于 1 时是 uint32 原值。`unitsPerEm` 决定后续 F2Dot14 与 26.6 定点换算的缩放，异常值会让点坐标在大范围里抖动。

| 表 | 关键字段 | 被篡改后的后果 |
| --- | --- | --- |
| `head` | `indexToLocFormat`、`magicNumber` | `loca` 按错误宽度解读，字形偏移整体错位 |
| `maxp` | `numGlyphs`、`maxStackElements` | 字形数或解释器栈尺寸与真实数据脱节 |
| `hhea`/`hmtx` | `numberOfHMetrics` | 字距表越界读，可当地址泄露的 oracle |
| `cmap` | `segCountX2`、`idRangeOffset` | 段数组超量分配，反向偏移读到子表头之前 |
| `post` | `glyphNameIndex`、字符串区 | 名称索引越界，读到相邻堆块的残留内容 |

`maxp` 版本 `0x00010000` 用于 TrueType、`0x00005000` 用于 CFF，偏移 4 处是 `numGlyphs`。紧随其后的 `maxPoints`、`maxContours`、`maxCompositePoints`、`maxCompositeDepth`、`maxStackElements`、`maxSizeOfInstructions` 决定了执行期的静态缓冲尺寸，是"申请多大堆块"的直接来源。

`hhea` 给 `numberOfHMetrics`，`hmtx` 由 `numberOfHMetrics` 个 (advanceWidth, lsb) 加 `numGlyphs - numberOfHMetrics` 个 lsb 组成；项数不足时复用最后一项是合法省略，但 `numberOfHMetrics` 大于 `numGlyphs` 就会让 `hmtx` 读取越界。

`cmap` 结构是 `uint16 version`、`uint16 numTables`，随后 `numTables` 条 (platformID, encodingID, offset)。format 0 是 256 字节直查表；format 4 用 `segCountX2` 定位段数，再跟 `endCode[]`、`startCode[]`、`idDelta[]`、`idRangeOffset[]` 四个数组，`idRangeOffset` 是相对自身位置的字节偏移；format 6 给 `firstCode` 与 `entryCount`；format 12 给 `nGroups` 个 12 字节三元组。`post` format 2 由 `numberOfGlyphs`、`glyphNameIndex[]` 和 Pascal 字符串区组成，索引小于 258 走标准名表。

子表选择本身也是攻击面：FreeType 按 `(3,10) → (3,1) → (0,x)` 的优先级挑 Unicode 子表，而不同渲染器、不同版本的优先级并不一致。只造一张低优先级子表、却按高优先级子表的 format 去解析，就能让"本机正常、目标越界"的样本成立，这也是跨实现复现失败最常见的原因。

`post` 的字符串区没有总长前缀，最后一条名字之后剩下的字节既不属任何名字、也不会被解析器读取，天然适合放填充或第二段 payload；同理 `head` 与 `hhea` 之间、两张表之间的对齐空隙也是"合法但无人读"的区域。

### 3. 轮廓解码：glyf 简单字形、复合字形与 loca 越界

简单字形的头是 `int16 numberOfContours` 加四个 `int16` 包围盒，随后 `numberOfContours` 个 `uint16 endPtsOfContours`、`uint16 instructionLength`、指令字节、flag 数组、x/y 坐标数组。flag 的低三位是 `ON_CURVE`、`X_SHORT`、`Y_SHORT`，第四位 `REPEAT` 表示"下一位是重复次数"，一次就能把点数组撑到远大于剩余字节数的规模。

```text
int16  numberOfContours      // >= 0 简单字形, -1 复合字形
int16  xMin, yMin, xMax, yMax
uint16 endPtsOfContours[n]   // 每个轮廓的末点下标, 必须严格递增
uint16 instructionLength
uint8  instructions[instructionLength]
uint8  flags[]               // bit3 REPEAT: 后随重复次数
int8/16 x[], y[]             // 由 flag 决定宽度与是否同号
```

`loca` 是 `glyf` 的切分索引：第 i 个字形占 `[loca[i], loca[i+1])` 字节。两点检查缺一不可——`loca` 项数必须是 `numGlyphs+1`，末项必须不越过 `glyf` 表尾；只要 `loca[i+1] < loca[i]` 或末项越界，字形偏移就会飞出表外，后续按 `numberOfContours` 读包围盒时拿到的就是相邻堆块内容。

复合字形的 `numberOfContours` 为负，主体是一串组件记录：`uint16 flags`、`uint16 glyphIndex`，随后按 `ARG_1_AND_2_ARE_WORDS` 取两个 16 位还是两个 8 位参数；`ARGS_ARE_XY_VALUES` 表示参数是偏移量否则是点匹配；`WE_HAVE_A_SCALE`、`WE_HAVE_AN_X_AND_Y_SCALE`、`WE_HAVE_A_TWO_BY_TWO` 决定额外读 1、2 或 4 个 F2Dot14。`MORE_COMPONENTS` 一直循环到清零，`SCALED_COMPONENT_OFFSET` 与 `UNSCALED_COMPONENT_OFFSET` 只影响偏移缩放。

自引用与深度是这里的两条硬线：组件 `glyphIndex` 指回自己，或 A 引 B、B 引 A，递归解码不设深度上限就必然栈爆；FreeType 侧靠 `maxComponentDepth` 与内部层数限制兜底，但限制一旦被绕过，`FT_Outline` 的点数组会在递归途中反复扩张。

二次贝塞尔的落地在 `FT_Outline_Decompose`：`ON_CURVE` 点为端点，连续两个 off-curve 点在中间自动插入一个隐含的 on-curve 中点。当解析器把"细分段数"按曲线长度除以容差来算时，长度来自被篡改的坐标，段数就能被推到极大，点数组按此扩容即为可控的超大分配。

### 4. CFF/Type1：INDEX 间接层、CharStrings 与 Type2 解释器

`CFF ` 表头四个字节：`major`、`minor`、`hdrSize`、`offSize`；`hdrSize` 指明后续数据的起点，`offSize` 是 INDEX 里偏移量的字节宽度（1–4）。整套结构由 name INDEX、Top DICT INDEX、String INDEX、Global Subr INDEX 依次构成，Top DICT 再用运算符指向 charset、Encoding、CharStrings 与 Private DICT。

INDEX 是最容易写错的地方：`uint16 count`，`count == 0` 时整个结构只有 2 字节；否则跟 `uint8 offSize` 与 `count+1` 个 `offSize` 字节的偏移量，再是数据区。校验必须保证 `offSize` 在 1–4 之间、偏移量单调不减、首项为 1、末项减一等于数据长度；漏掉任意一条，`CharStrings` 里第 n 个 charstring 的起始地址就会落在任意偏移上。

```text
uint16 count                 // 0 表示空 INDEX, 后面没有 offSize
uint8  offSize               // 1..4
offset[count + 1]            // 相对数据区起点, 单调递增, 首项为 1
uint8  data[last - 1]
```

`CharStrings` 是 glyphID 到 charstring 的 INDEX，`Private DICT` 里带 `defaultWidthX`、`nominalWidthX`、`Subrs` 偏移；Type2 charstring 的 `callsubr`、`callgsubr` 会把控制流交给局部/全局子程序，子程序又可以再 `callsubr`，形成没有深度上限的调用链。

`hintmask` 与 `cntrmask` 是另一条独立的爆点：掩码字节数等于"当前 stem 数除以 8 向上取整"，stem 数由之前压栈的 `hstem/vstem/hstemhm/vstemhm` 累积。若解释器按字体声明的 hint 上限预留数组、却按实际计数写入，stem 数超限就是一个精确可控的栈或堆越界写。

Type1 与 CID 变体多一层 `Subrs` 与 `ROS`，`Type2` 的 `hintmask` 在 CID 关键字下发时行为不同；老分支里还有 `seac`、`endchar` 后的宽度解析等边角。判据是：charstring 越短、运算符越密集、`callsubr` 频次越高，越像手工构造的利用样本。

FreeType 的 CFF 加载分三层：`cff_index_init` 读 INDEX、`cff_subfont_load` 解 Top DICT 与 Private DICT、`cff_decoder_parse_charstrings` 跑 Type2 解释器。越界通常落在"INDEX 偏移数组"与"charstring 操作数栈"之间——前者决定第 n 个字形从哪里开始，后者决定解释器能压多少个数。

Type2 操作数栈在旧实现里是固定 48 项，超出就返回 invalid argument；但 hint 掩码数组是按 `maxStems` 预留的，而 `hintmask` 之前的 `hstemhm`、`vstemhm` 可以反复把 stem 计数堆高。只要"计数来源"与"预留来源"不同（一个用声明值、一个用实际累计），掩码字节就会写到数组外。

`seac` 与 `endchar` 的组合是另一条容易漏设深度限制的路径：标准编码重音合成会在一次 `endchar` 里再解码两个字形，若实现只在顶层检查递归深度，合成路径就能绕开限制。

### 5. 校验缺陷面：长度字段、重叠表、递归与炸弹

表长度与文件长度不符是第一类：`offset + length` 超过文件末尾，读取器仍按 `length` 分配与拷贝，读到的是文件尾之后的内存；`length` 为 0 或负数（按有符号解读）则让后续"按剩余长度算偏移"的算术回绕。

第二类是表重叠：两张表的 `[offset, offset+length)` 相交，其中一张被当成另一张的别名。攻击者可以让 `glyf` 的尾部落进 `hmtx`，改写一个字段同时影响两个解析器，用于绕过单表校验。

第三类是 `origLength` 与解压结果不一致，以及 `totalSfntSize` 与实际重建大小不符：前者是解压越界写，后者是按声明大小分配、按真实大小填充，二者都落在堆上。

第四类是递归复合字形自引用与 `cmap` 段数超大：`segCountX2` 写成 `0xFFFE`，段数组按 32767 项分配与遍历，而文件里只有几十字节，是典型的"按字段申请、随后越界读"。

第五类是压缩炸弹：WOFF 的 zlib 流可以解出远大于 `totalSfntSize` 的内容，WOFF2 的 brotli 同理；若实现先按声明尺寸分配再流式解压，解压器不会替你停手。

第六类是"由 `numGlyphs` 推导项数"的表：`hmtx` 的项数、`loca` 的项数、glyph 缓存数组的长度都从 `maxp` 来，把 `numGlyphs` 调大而表体不跟着变长，计算项数的乘法还会在 32 位下回绕成一个很小的值，随后按小值分配、按大值遍历。

第七类是目录项的 `offset` 未对齐或指回目录自身：`offset` 落在表目录区间时，解析器把 16 字节记录当表内容，`checkSum` 与 `length` 又被当成数据参与后续计算，形成"用元数据喂给解码器"的自指结构。

第八类是多张表共享同一段字节（同 offset、不同 tag）：别名关系让一次改写同时影响两条解析路径，常用于让"合法的那张表"通过校验、而"被执行的那张表"已越界。

除字段本身，还有三种工程性缺陷同样致命：

- 校验顺序错位：先按偏移读、后按长度验，或校验用"声明长度"而拷贝用"实际剩余长度"，两个变量之间就是缺口。
- 重复 tag：同一 tag 出现两次，二分查找取第一条、顺序遍历取最后一条，攻击者让两条内容不同即形成"校验与执行不一致"。
- 零长度与空表：`length = 0` 的表被当作不存在，但它的 `offset` 仍参与后续布局与对齐计算，偏移基址因此整体偏移。

### 6. 利用与缓解：堆原语、outline 溢出与触发路径

越界读写落在 FreeType 自己的分配器上：`FT_Memory` 把 `alloc/realloc/free` 包成函数指针，表缓存（`FT_Stream` 里的 `base`）、`FT_Face`、`FT_Size`、glyph slot 的 `FT_Outline` 点数组都由它申请。请求大小直接由字体字段推导，因此"改 `numGlyphs` 或表长 → 相邻块变大变小"的因果链是可控的。

`FT_Outline` 是最顺手的写目标：它由 `n_points`、`n_contours`、`points`、`tags`、`contours` 五个字段组成，点数组在一次 `FT_Load_Glyph` 内被扩容、被写入。若 `endPtsOfContours` 声明的点数超过实际分配的容量，写入的 x/y 坐标就是逐点可控的 32 位值。

`FT_Set_Char_Size` 与 `FT_Set_Pixel_Sizes` 会触发尺寸重算，`FT_Load_Glyph` 的 `FT_LOAD_NO_HINTING`、`FT_LOAD_NO_SCALE`、`FT_LOAD_NO_BITMAP` 会改变走哪条解码路径；同一份字体在带 hinting 与不带 hinting 下崩溃点可能完全不同，这是定位"哪个字段被当真"的快捷开关。

ASAN 下第一轮只求稳定复现：把字体裁到最小、把触发点缩到单个 `FT_Load_Glyph`，看报告里的读/写宽度与上下界。第二轮才谈利用：大量 `FT_New_Memory_Face` 制造同尺寸 face，或用大量字形把 glyph slot 缓存铺满，让越界写落在可控对象上。

泄露面比想象中窄：FreeType 的错误只返回 `FT_Error` 数值，不带偏移与大小，真正能当 oracle 的是"调用方把错误码或尺寸拼进响应"以及"渲染耗时差异"。很多 CTF 服务会把 `FT_Load_Glyph` 的返回值原样回显，这就等于送了一个一比特的读探针，可以逐字节判断越界读到的是零还是非零。

改 `memory->alloc` 是另一条路：下一次分配就会调用被覆盖的函数指针，但代价是要先拿到任意写加一个可预测地址；相比之下，只改 `glyph->outline.points` 不需要代码地址泄露，先把 `FT_Load_Glyph` 的写目标钉住更现实。

触发次数决定链长：一个连接里允许加载多少字形、允许重建多少次 `FT_Face`，直接限制能写几个字节。只有一次机会时，把所有动作压进"一次 `FT_New_Memory_Face` 加一次 `FT_Load_Glyph`"，不要在 payload 里依赖第二次解析。

覆盖目标按"下一次解引用"来排优先级，通常只有三类值得试：

- `FT_Stream` 的 `read`、`close` 函数指针：下一次读表即跳到受控地址，命中最早、但需要先泄露地址。
- glyph slot 的 `bitmap.buffer` 与 `outline.points`：下一次 `FT_Render_Glyph` 往指定地址写位图或坐标，写值较可控。
- `FT_FaceRec` 的 `num_glyphs` 与 `size` 字段：让后续索引计算越界却不触碰任何指针，适合做"静默泄露"的第一步。

缓解方面，现代构建默认开栈保护、`FORTIFY`、指针压缩与 `-fstack-clash-protection`；浏览器栈还会过字体清洗器，直接拒绝表重叠、越界 `loca`、异常 `numTables`。CTF 里若目标是浏览器，先确认清洗器版本与是否被禁用，否则把精力放回直连 FreeType 的服务端。

## 攻击链与解题流程

### Step 1：指纹与可达性确认

**目的**：确认目标真的调 FreeType、版本落在哪个分支、能否让恶意字体进入解析路径（上传、URL 拉取、内嵌附件）。
**命令**：`strings -a ./chall | grep -iE "freetype|2\.[0-9]+\.[0-9]+" ; nm -D ./chall | grep -E "FT_(New|Load|Set|Render)"`
**失败分支**：若无 `FT_` 符号但程序确实渲染字体，说明是静态链接或经第三方库封装，改查 `libgd`、`ImageMagick`、`Pillow` 的版本与其内置 FreeType；若连字体入口都没有，回到题面重新找"上传"点。

### Step 2：判定解析路径与表选择

**目的**：区分 TrueType 轮廓（`glyf`+`loca`）与 CFF 轮廓（`CFF `+Type2），决定 payload 埋在哪张表、走哪条解码器。
**命令**：`python3 -c "from fontTools.ttLib import TTFont as T; f=T('a.ttf'); print(f.keys())"` 与 `xxd -s 0 -l 16 a.ttf`
**失败分支**：表目录被裁剪到 `ttx` 都读不了时，改用手写解析脚本按 12 字节头 + 16 字节记录遍历；若 `OTTO` 与 `glyf` 同时出现，说明样本被拼装过，优先信 `maxp` 与实际表存在性。

### Step 3：本地复现与最小化

**目的**：在本机用同一版本库稳定触发崩溃，拿到 ASAN 报告里的函数名、读/写宽度与越界距离。
**命令**：`FT2_BUILD_LIBRARY=1 ./builds/unix/configure --with-zlib=no && make -j8 && ASAN_OPTIONS=abort_on_error=1 ./fuzz font.ttf`
**失败分支**：本地不崩而远程崩，先核对两端 FreeType 版本与编译选项（hinting、brotli、zlib 开关）；本地崩在解析早期（表目录阶段），说明样本还没走到目标函数，改用最小合法骨架逐表替换。

### Step 4：把崩溃变成可控原语

**目的**：确定越界写命中的对象、能否控制写入值、堆上相邻块是什么，进而构造读泄露或写原语。
**命令**：`gdb -q ./fuzz -ex "set environment MALLOC_PERTURB_=170" -ex "run font.ttf" -ex "heap" -ex "x/64gx $rsp"`
**失败分支**：写入值不可控（多为常量或结构体指针），就转向"越界读 + 错误信息回显"做地址泄露；若相邻块总是不可预测，改用大量同尺寸 face 或按字体字段精确控制分配大小来稳定布局。

### Step 5：远程利用与稳定性回收

**目的**：把本地原语对接到远程进程，处理 ASLR、分配器差异与触发次数限制，拿到 shell 或 flag。
**命令**：`python3 exp.py --host 127.0.0.1 --port 9999 --font payload.ttf --glyph 0x41 --repeat 1`
**失败分支**：远程堆布局与本地不一致，先在远程做一次同参数探测（崩溃与否、返回码、耗时）反推分配器；若目标每次连接重启进程，就放弃需要多次写入的利用链，改用单次覆盖函数指针或 GOT 的方案。

## 常见变体与绕过

- **表重叠别名**：让 `glyf` 尾部与 `hmtx` 或 `cmap` 的头部重叠，改一个字段同时骗过两个解析器；判据是两张表的区间相交且校验和都不匹配。
- **`loca` 末项越界**：把最后一项写成 `glyf` 长度之外，使末尾字形读到相邻堆块；判据是 `loca[numGlyphs]` 大于 `glyf` 表长。
- **复合字形自引用**：组件 `glyphIndex` 指向自身或形成环，递归解码一路加深；判据是组件链回溯出现重复 glyphID。
- **`cmap` 段数炸弹**：`segCountX2` 远大于文件实际容量，段数组按声明尺寸分配；判据是 `cmap` 子表长度与 `segCountX2` 明显不符。
- **hint 掩码溢出**：stem 计数超过实现预留的 hint 数组容量，`hintmask` 按实际计数写掩码字节；判据是 `hstem/vstem` 调用次数异常多且紧跟 `hintmask`。
- **charstring 子程序递归**：`callsubr` 链没有深度上限，或子程序索引指向自身；判据是 `Subrs` INDEX 很小但调用深度极大。
- **WOFF 解压炸弹**：`origLength` 或 `totalSfntSize` 声明值远小于解压输出，缓冲区溢出；判据是 `compLength` 极小、`origLength` 极大。
- **WOFF2 变换表**：`glyf` 变换后的重建长度与 `transformLength` 不符，落到重建缓冲之外；判据是 `wOF2` 且 `glyf` 的 transformVersion 非零。

## 工具与脚本模板

- `xxd -l 64 -g 1 font.ttf`：取 sfnt 头与首条表记录，核对版本、`numTables` 与第一个 tag。
- `ttx -l font.ttf`：只列表目录与长度，最快看出哪张表大得离谱、哪张表与其他表重叠。
- `python3 -m fontTools.ttLib.woff2 compress/decompress`：WOFF2 双向转换，用于确认变换表重建后的真实长度。
- `ots-sanitize font.ttf`：跑浏览器同款清洗器，判断畸形表会不会在到达 FreeType 之前被拒。
- `nm -D libfreetype.so | grep -E "tt_face|cff_"`：确认解析函数是否导出，方便下断点与定位崩溃帧。
- `gdb -ex "b tt_face_load_loca" -ex "b cff_index_init"`：在表加载与 INDEX 解析处下断，观察字段取值。
- `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`：复现期固定环境变量，避免泄漏报告淹没越界报告。
- `honggfuzz -i seeds -W out -- ./harness ___FILE___`：以合法最小字体为种子做表级变异，快速找触发点。
- `MALLOC_PERTURB_=170 MALLOC_CHECK_=3`：非 ASAN 环境下暴露 use-after-free 与堆块内容残留。
- `python3 -c` 配合 `struct.pack`：按字段直接改 `numGlyphs`、`segCountX2`、`origLength`，比重跑编译器快。
- `readelf -d` + `ldd`：确认目标链接的是系统 FreeType 还是自带静态副本，决定用哪份源码比对。

```python
import struct
def patch(path, off, data):
    b = bytearray(open(path, 'rb').read())
    b[off:off+len(data)] = data
    open(path, 'wb').write(b)
# 例: 改 maxp.numGlyphs (maxp 表偏移 + 4)
patch('a.ttf', 0x1A4, struct.pack('>H', 0xFFFF))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地 `ttx` 能读、目标直接报 invalid table | 目标有更严的表目录校验，或走的是清洗器 | 先用目标同版本库跑一遍 `FT_New_Memory_Face`，再逐字段放宽 |
| 崩在 `FT_New_Memory_Face` 而非 `FT_Load_Glyph` | payload 落在解析期字段（表长、`numTables`） | 把越界改到表目录或 `head` 阶段，减少依赖渲染调用 |
| 崩溃地址每次不同且不可控 | 越界写落在 malloc 元数据上 | 改用同尺寸 face 预铺堆，或把写目标换成 outline 点数组 |
| ASAN 报 heap-buffer-overflow 但无利用价值 | 越界是只读、且紧邻块为常量数据 | 转向"错误码/回显差异"做 oracle，或叠加另一次写 |
| 远程行为与本地不同 | FreeType 版本、zlib/brotli 开关、编译器优化不一致 | 用 `strings` 与符号确认版本，必要时在本机构建相同配置 |
| 字体在其他渲染器里正常 | 畸形表被清洗器或容错逻辑吞掉 | 关闭容错分支（如 hinting 开关）或改走未校验的表 |

- 验证：`(Get-Content font.ttf -Encoding Byte)[0..3]` 必须与声明容器一致，避免"以为在改 TTF 其实在改 WOFF"。
- 验证：改完字段后重算 `loca` 与 `checkSumAdjustment` 不总是必要，但要确认目标不校验 `magicNumber` 与校验和。
- 验证：本地复现必须与远程用同一触发入口（同一 API、同一 `FT_Load_Glyph` 标志位），否则崩溃点会漂移。
- 验证：用 `ots-sanitize` 过一遍，能提前排除"浏览器栈根本进不去"的样本。
- 验证：每次改动只动一个字段并留 diff，否则无法判断是哪个字段导致的崩溃。

## 进阶方向

- 同一份字体在 `FT_LOAD_NO_HINTING` 与默认 hinting 下走不同解释器，能否用"带 hinting 崩溃、不带正常"反推哪个字段被当真。
- `cmap` format 4 的 `idRangeOffset` 是相对自身的字节偏移，构造负向偏移能否读到子表之前的 `cmap` 头，形成受控读。
- CFF 的 `offSize` 与偏移数组校验在各分支实现不一致，能否用 `offSize = 4` 与首项非 1 的组合绕过单调性检查。
- WOFF2 变换表的 `transformLength` 与重建长度分离校验，重建缓冲的分配尺寸由哪个字段决定，是否存在整数溢出。
- 复合字形递归与 `maxComponentDepth` 的交互：限制是解析期检查还是解码期检查，能否在检查之后继续加深。
- 浏览器字体清洗器的绕过面：哪些表在清洗后被重建、哪些字段被原样透传，透传字段就是可达 FreeType 的入口。
- 把字体嵌进 PDF 或 SVG 作为二级载体，观察解析链是先解容器还是先验字体，能否绕过外层格式限制。

## 参考来源

- Microsoft OpenType 规范（表目录、`head`、`maxp`、`cmap`、`glyf`、`loca`、`post`）
- Apple TrueType Reference Manual（字形轮廓、复合字形、指令集）
- Adobe Type2 Charstring 规范（INDEX、CharStrings、hintmask、子程序）
- W3C WOFF 与 WOFF2 规范（封装头、压缩、变换表）
- FreeType 源码与文档（`sfobjs`、`ttgload`、`cffload`、`cffgload`、`ftoutln`）
- OpenType Sanitizer 项目文档（浏览器侧字体校验规则）
