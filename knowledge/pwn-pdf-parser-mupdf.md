---
title: "CTF Pwn - PDF 解析器与 MuPDF/Poppler 漏洞面"
categories: ["pwn"]
topics:
  - "PDF 对象模型与交叉引用表"
  - "流对象与过滤器解码链"
  - "字体、图像与页面资源"
  - "渲染器的内存管理与越界点"
signals:
  - "目标解析或转换 PDF（pdfinfo/pdftoppm/Mutool）"
  - "样本含异常 xref、对象流或长度不符的流"
  - "崩溃出现在 pdf_/fz_ 前缀符号或 ObjectStream 解析处"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - PDF 解析器与 MuPDF/Poppler 漏洞面

> **适用版本**：MuPDF 1.14–1.24、Poppler 0.60–24.x、pdf.js 2.x–4.x、qpdf 8–11；glibc 2.27–2.39
> **最后更新**：2026-12-10
> **覆盖**：文件结构与交叉引用、间接对象与流对象、过滤器解码链、页面树与 XObject 递归、字体与图像资源、分配器与引用计数、ASAN 定位、堆布局与利用
> **参考**：ISO 32000-1、ISO 32000-2、MuPDF 源码树、Poppler 源码树、qpdf 手册、OSS-Fuzz 语料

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

- 题面给 PDF、或给"文档转换 / 预览 / 打印 / 缩略图"接口，而附件体积远大于可见页面内容，先按解析器漏洞处理，不要先去猜内嵌 JS 引擎。
- 崩溃栈出现 `pdf_` 或 `fz_` 前缀符号指向 MuPDF，出现 `PDFDoc` / `Parser` / `XRef` / `GooString` 指向 Poppler，出现 `pdfjs` 指向 pdf.js，三者可利用面差别很大，先定阵营再谈原语。
- 输入是 base64 或 hex 包装的"文档"，先解开看有没有 PDF 头；CTF 里常把 PDF 塞进 PNG/JPEG 尾部做 polyglot，此时触发路径取决于打开方式而非文件后缀。
- 只有崩溃地址、没有可控数据时，先把目标定性为 DoS 而不是 Pwn，别把时间耗在不可达的写原语上。
- 给了 libc 或给了目标二进制，说明预期是完整利用；只给一段崩溃回显，预期通常是"构造能精确命中某个越界长度的样本"。
- 看到 `pdfinfo` / `pdftoppm` / `mutool` 被调用，说明目标是转换链而非浏览器；下一步查该工具链接的是 Poppler 还是 MuPDF，版本号决定哪些解码器与继承链存在。
- 看到样本里 xref 偏移与真实对象位置不符、或 `startxref` 指向垃圾字节，说明解析器会走重建扫描；下一步把恶意对象排到扫描顺序末尾，让恢复路径先建立一张错误对象表。
- 看到 `stream` 的 `/Length` 与 `endstream` 实际距离不等、或 `/ObjStm` 的 `/N` 与整数表项数不符，说明长度校验缺失；下一步用二分法缩小到哪个解码器读越界。

| 组件 | 栈里可认的符号 | 更常见的原语 |
| --- | --- | --- |
| MuPDF | `fz_malloc_array`、`pdf_load_obj_stm`、`fz_drop_*` | 分配乘法回绕、对象流越界、双释放 |
| Poppler | `GooString`、`XRef::fetch`、`Stream::getChars` | 字符串拼接溢出、xref 表越界 |
| pdf.js | `Lexer`、`Parser`、`Streams` | 逻辑层拒绝服务、原型链污染 |

## 核心知识点

### 1. 文件结构：头、间接对象、交叉引用与增量更新

- `%PDF-1.7` 只需出现在文件前 1024 字节内，尾部 `%%EOF` 之后允许垃圾；解析器普遍容忍前后缀垃圾，这就是把 PDF 塞进图片做 polyglot 的入口。
- 间接对象写作 `12 0 obj ... endobj`，中间是字典或数组，`obj` 与 `endobj` 之间允许任意空白与 `%` 注释。
- `trailer` 关键键：`/Root` 指向 Catalog、`/Size` 是对象号上界（决定 xref 表分配大小）、`/Prev` 是上一代 xref 的字节偏移、`/XRefStm` 在混合型文件里指向 xref 流。
- 传统交叉引用表以 `xref` 关键字开始，随后若干 `n 20` 子段（起始对象号、条目数），每项固定 20 字节：`nnnnnnnnnn ggggg n\r\n`，偏移 10 位、代数 5 位、类型 1 位，位数错位会把偏移读成别的对象。
- 类型 `f` 是空闲项，通过 `/Prev` 串成 free list；`n` 是使用中。同一 `n g` 被多次定义时只有最高代数有效，低代数是天然的"被忽略的恶意副本"。
- 交叉引用流：`/Type /XRef` 的流对象，`/W [1 4 2]` 给出每列字节宽度，`/Index [start count ...]` 给出覆盖区间，缺省等价于 `[0 Size]`。
- `/W` 各列之和乘以 `/Index` 条目数就是解码后应有长度；实际短了会读到流尾之外，长了会被静默截断，两种都是可用的越界面。
- 宽度为 0 的列表示该字段恒为默认值（常见是类型列恒为 1），实现若按 0 宽去算偏移就会与真实布局错开。
- 增量更新：新 xref 段只列被改动的对象，`/Prev` 指向上一次 xref 的偏移，形成链；解析器从最后一个 `startxref` 开始回溯。
- `/Prev` 指向自身或成环时必须做环检测，没做环检测的实现表现为无限递归或长时间卡死。
- 损坏 xref 的恢复路径：偏移非法或 `xref` 关键字缺失时，多数解析器退化为线性扫描全文件找 `\d+ \d+ obj`，重建对象表。
- 恢复路径上对象顺序、`/Length` 可信度、代数取舍全由攻击者控制，是历史上最肥的漏洞区，也是 CTF 最爱考的路径。
- `startxref` 的值必须精确指向 `xref` 关键字或 xref 流的 `obj` 起始，差几个字节就落到恢复扫描分支。
- 混合型文件（`/XRefStm`）里两套表可能对同一对象给出不同偏移，取哪一套由实现决定，这里存在"同一对象两种解析结果"的差异面。
- `xref` 的 `n 20` 子段可以乱序、可以重叠，重叠区间后写的条目覆盖先写的，这是构造两套对象表最省事的手法。
- 对象号上限由 `/Size` 决定，但恢复扫描能看到比 `/Size` 更大的对象号；实现若不扩容就直接按上界写，越界落在表尾。
- `线性化`文件在头部之后另有一份首页 xref 与 `/Linearized` 字典，解析器要同时处理两套表，两套分歧时就会读出不同对象内容。
- `/Encrypt` 字典存在时字符串与对象流要先解密，`/Length` 与实际密钥长度不符会读越界；删掉 `/Encrypt` 而保留加密标记的分支常被漏测。
- `startxref` 与 `%%EOF` 之间允许空白与注释，定位逻辑要跳过它们；跳过错位就会从一个错误偏移开始读 xref。

### 2. 对象与解析：流长度、对象流与递归

- 流对象：`stream` 之后必须紧跟 CRLF 或 LF（裸 CR 不合法），`endstream` 前的那个换行不计入数据长度。
- `/Length` 声明与实际字节不符是最经典原语：偏小则解析器读完声明长度就停，把后面内容当新 token；偏大则直接读越界到后续对象甚至文件尾之后。
- 间接 `/Length`（`/Length 15 0 R`）会触发二次解析，若该对象又指回自身就是一次递归，缺少深度限制时栈爆。
- `/ObjStm` 对象流：字典里 `/N` 是内含对象数、`/First` 是第一个对象体相对流起点的偏移，流头部是 `N` 对 `objnum offset` 的整数表。
- `/N` 与整数表实际项数不符会读越界；`/First` 大于流长会让所有对象体偏移落到流外；两者组合能把对象表指向任意堆内容。
- `/Filter` 可以是单个名字或数组，`/DecodeParms` 与之平行（单字典或数组）；长度不匹配时不同实现分别取首元素、补空字典或越界，是跨实现的差异点。
- 递归对象：`/Kids` 指回自身、数组里嵌自身、字典 `/Parent` 成环；解析期做深度优先展开的实现栈溢出，只做引用计数的实现表现为死循环。
- 名字对象里的 `#xx` 是十六进制转义，解码后可能与保留名冲突（构造出伪 `/Length`），键查表走的是解码后的名字。
- 数字：整数允许超出 32 位，实数以 `.` 分隔，部分实现直接 `strtod` 解析，超长数字串会先落进临时缓冲。
- 字符串：字面量 `(...)` 支持嵌套括号与 `\` 转义，十六进制 `<...>` 奇数位补 0；超长字符串直接进堆，是稳定的堆喷素材。
- 字典键允许重复，重复键取先取后由实现决定，可以用来让两个解析阶段看到不同值。
- 交叉引用项与真实对象可以不一致，解析器若不二次校验 `obj` 头部的对象号，就会出现"表里说 A、内容是 B"的混淆。
- 免费对象被引用时，健壮实现返回 null，脆弱实现直接按偏移去解析垃圾字节，这是最省事的伪造对象入口。
- `stream` 关键字到数据起点之间必须恰好有一个换行，多出的空白字节会被算进数据，导致后续所有偏移整体平移。
- `/Length 0` 且带 `/Filter` 时，解码器对空输入的处理分支最容易被漏测，零长分配与空指针在两处边界上表现不同。
- 对象头 `obj` 之前的空白里可以塞 NUL，用 `strlen` 比较对象号的实现会把它读成 0 号对象。
- 数组与字典允许任意嵌套深度，递归下降解析缺上限时，几万层 `[[[[…]]]]` 本身就够栈溢出。

### 3. 过滤器链：Flate、LZW、预测器与图像编解码

- `FlateDecode` 的数据是 zlib 流，常见头 `0x78 0x9C` / `0x78 0x01` / `0x78 0xDA`；少数文件省略 zlib 头只给裸 deflate，健壮实现两种都试。
- `/Predictor 2` 是 TIFF 预测器，按样本位宽做水平差分；`/Predictor 10..15` 是 PNG 预测器，每行首字节是 filter type 0–4。
- PNG 预测器的行宽由 `/Columns`、`/Colors`、`/BitsPerComponent` 算出，`Up` / `Average` / `Paeth` 还要读上一行缓冲，行宽算错就是经典堆溢出。
- `LZWDecode` 的 `/EarlyChange` 默认 1，码宽在 9–12 位间增长；用默认值去解 `/EarlyChange 0` 的流会整体错位，输出长度完全不可信。
- `ASCIIHexDecode` 以 `>` 结束、忽略空白；`ASCII85Decode` 以 `~>` 结束，`z` 表示四个 0 字节，末尾不足 5 字符要补齐。
- `RunLengthDecode`：`0..127` 后跟 `len+1` 个字面字节，`129..255` 表示重复 `257-len` 次，`128` 是 EOI。
- `DCTDecode` 走 libjpeg，`JPXDecode` 走 OpenJPEG，`JBIG2Decode` 走 jbig2dec，三者把攻击面延伸到第三方库的版本差异上。
- `CCITTFaxDecode` 是自实现传真解码：`/K` 为负是 G4、0 是 G3 一维、正数是 G3 二维，`/Columns` 与 `/Rows` 定行宽行数，`/BlackIs1` 影响位序。
- 链式解码按 `/Filter` 数组从左到右进行，前一级输出是后一级输入，中间缓冲长度通常由实现"猜一个初值再增长"。
- 核心判据：解码后的长度从不与任何声明比对。`/Length` 只约束输入字节数，解码器按内容自由膨胀，所以"按声明分配、按实际写入"的代码必然溢出。
- 解码器普遍有单次输出上限（防 zip bomb），但上限通常按总字节数而非单行字节数设，逐行解包路径仍可越界。
- 过滤器名字不区分大小写，未知过滤器应报错；把名字拼错一个字母看目标是忽略还是中止，能快速判断实现是否严格。
- zlib 输入缓冲若直接取 `/Length` 而实际流更长，解压会在 `endstream` 之前就被短读耗尽，表现为"样本坏了"而非崩溃，容易误判。
- 行首 filter type 超出 0–4 时应报错，忽略非法值当无预测直接拷贝的实现，会让整行宽从此错位。
- `/DecodeParms` 缺 `/Columns` 时按 1 还是按页宽处理，各家不同；同一个流在两家的解码输出长度可能不一致。
- LZW 字典上限 4096 项，码宽到 12 位后遇到 `Clear` 要重置；不重置的实现在超长流上会让字典无限增长。
- 图像编解码器（DCT、JPX、JBIG2）返回的输出尺寸常与 `/Width` `/Height` 声明不符，调用方按哪个分配就是溢出点。
- 过滤器允许重复，`/Filter [/FlateDecode /FlateDecode]` 要连解两轮，嵌套解压炸弹藏在这里而不是单层。

### 4. 页面与资源：页面树、内容流与 Form XObject

- Catalog 的 `/Pages` 是页面树根，`/Kids` 数组递归向下，`/Count` 声明页数但常与实际不符，遍历时不能信 `/Count`。
- 页面树深度由攻击者控制，几千层嵌套在递归遍历里就是栈溢出，在迭代遍历里是 O(n²) 的继承查找。
- `/Contents` 可以是单流或流数组，数组时按顺序拼接（中间补换行），拼接后总长用 `int` 累加就可能溢出。
- `/Resources` 是"名字 → 间接引用"的映射，下挂 `/Font`、`/XObject`、`/ExtGState`、`/ColorSpace`、`/Pattern`、`/Shading`。
- `/Resources` 可继承：本节点缺失时沿 `/Parent` 向上找，这条继承链是除 `/Kids` 之外的第二个向上遍历入口。
- Form XObject 是 `/Subtype /Form` 的流，带 `/BBox` 与 6 元仿射 `/Matrix`，内部可再引用 XObject 形成递归。
- 没有递归深度限制的实现，在 Form XObject 自引用时直接栈爆；有深度限制的实现会渲染到上限然后静默停止。
- `/Annots` 是注解数组，`/AP` 外观字典下 `/N`（普通）、`/R`（翻转）、`/D`（按下）都指向 Form XObject，渲染注解时会被执行。
- 注解路径常常跳过页面级的深度与资源检查，是同一样本的第二条渲染入口，很多限制只做在页面路径上。
- `/Pattern` 类型 1 是着色图案，带自己的 `/Resources` 与 `/Matrix`，可以再套 XObject，是又一层递归。
- `/Type /Page` 缺 `/MediaBox` 时向上继承，一路找不到就用默认纸型；继承链上的环会导致向上查找死循环。
- 内容流里的操作符由解析器逐 token 处理，栈深度、图形状态栈（`q`/`Q`）深度都应有上限，缺上限时用 `q` 刷爆栈。
- 资源字典里的名字查表用字符串比较，超长名字或大量名字会放大哈希冲突，属于性能面而非内存面，先排除再投入。
- `/Contents` 流数组里混入非流对象（例如字典）时，拼接路径必须先做类型检查，缺检查就是按类型强转后读垃圾指针。
- 页面树允许 `/Kids` 里混入 `/Pages` 与 `/Page`，遍历要按 `/Type` 分派，按位置假设类型的实现会读错结构。
- `/ExtGState` 的 `/SMask` 可引用 Form XObject，透明度组的渲染会再开一条嵌套路径，深度检查常只做在页面侧。
- `/Group` 与合成器按 `/BBox` 分配缓冲，`/BBox` 给出负宽度或超大宽度时就走到了分配与裁剪的边界。

### 5. 字体与图像：FontFile 变体、编码差异与像素解包

- 字体数据：Type1 用 `/FontFile`（eexec 加密），CFF/Type1C 用 `/FontFile3` 且 `/Subtype /Type1C`，TrueType 用 `/FontFile2`，OpenType 用 `/FontFile3` 且 `/Subtype /OpenType`。
- `/Encoding` 可以是名字（`/WinAnsiEncoding`）或差异数组 `[65 /A 66 /B]`，差异数组里的码位超出 0–255 会写到编码表外。
- `/Widths` 数组长度应与 `/FirstChar` 到 `/LastChar` 匹配，不匹配时按索引取宽度就是越界读。
- CID 字体的 `/W` 数组用 `c [w1 w2 ...]` 游程格式，解析器要自己展开，游程数量与 `/DW` 默认值决定最终数组大小。
- 复合字体 `/Subtype /Type0` 走 `/DescendantFonts` 到 `/CIDFontType0` 或 `/CIDFontType2`，`/CIDToGIDMap` 可为 `/Identity` 或流。
- CMap 流里 `begincidrange` 段数由文件控制，段数远超 `/W` 长度时展开就越界；`usecmap` 还能引入外部 CMap 做二次展开。
- 图像 XObject 是 `/Subtype /Image`，关键键 `/Width`、`/Height`、`/BitsPerComponent`（1/2/4/8/16）、`/ColorSpace`。
- `/ColorSpace /Indexed`：`[/Indexed base hival lookup]`，`lookup` 长度应为 `(hival+1) × base 分量数`；`hival` 写 255 而 lookup 只有几字节就是调色板读越界。
- `/ICCBased`：流字典里 `/N` 是分量数（1/3/4），与 profile 头不符时缓冲区按 `/N` 分配、按 profile 内容解析，两边对不上就写越界。
- 尺寸乘法：`width × height × bpc × 分量数 / 8` 若在 32 位 `int` 里算，`65535 × 65535 × 4` 直接回绕成小数。
- 回绕之后分配一小块，再按真实行宽逐行解包写出巨量数据，这是最典型也最稳定的图像溢出路径。
- `/BitsPerComponent 16` 与 `/ColorSpace /DeviceCMYK` 组合能把每像素字节数推到 8，回绕阈值更低，比 1 位图像更易命中。
- 图像解码还涉及 `/Decode` 数组与 `/ImageMask`，掩码图像不占颜色分量，尺寸计算分支与普通图像不同，是容易漏测的分支。
- Type1 的 `/FontFile` 要先按 4 字节密钥做 eexec 解密，解密结果按 512 字节对齐，对齐逻辑写错就是多读一段堆。
- `/FontFile3` 里的 `/CIDFontType0C` 是 CFF 包装的 CID 字体，先按 CFF 头取 charstrings 数，再与 `/W` 展开后的长度对齐。
- `/ToUnicode` 是 CMap 流，文本抽取时用它把码位映射到 Unicode，映射表条目数由流内容决定，不校验就是越界读。
- `/SMask` 与 `/Mask` 是可选透明通道，尺寸必须与主图一致；用主图尺寸遍历小遮罩就是越界读。

### 6. 渲染与内存：分配器、引用计数与堆布局

- MuPDF 的分配集中在 `fz_malloc`、`fz_calloc`、`fz_malloc_array`、`fz_resize_array`，其中 `fz_malloc_array(count, size)` 内部做 `count × size`。
- 部分版本只在 debug 断言里检查该乘法溢出，release 构建直接回绕成小值，这是把"尺寸可控"变成"堆溢出"的枢纽。
- `fz_buffer` 增长走 `fz_grow_buffer` 的翻倍策略，初值小、增长快，适合把受害对象挤到相邻位置。
- `fz_new_buffer_from_data` 接管所有权，重复接管或接管后又 `fz_free` 就是 double free；`fz_keep_*` 与 `fz_drop_*` 必须成对。
- 对象生命周期：`pdf_drop_obj` 在引用计数归零时释放，错误清理路径上漏 drop 是内存泄漏，多 drop 是 UAF。
- `pdf_load_obj_stm` 解析对象流时一次建出 `/N` 个对象，任一失败都要回滚，这条清理路径是双释放的高发区。
- Poppler 侧：`GooString` 是带长度前缀的堆字符串，`Object` 是 8 字节 tagged union，`Stream` 继承链上 `BaseStream` 与 `FilterStream` 层层包装解码器。
- 常见原语排序：堆缓冲区溢出（解码与像素解包路径最多）> UAF（缓存与注解）> 空指针解引用（只值得做 DoS）> 栈溢出（递归路径）。
- 利用第一步永远是 ASAN 定位：确认是写越界还是读越界、越界长度是否随某个整数字段线性变化。
- 第二步是把受害对象与溢出源放进同级 bin：用可控流长度做间隔，用大量小对象填满中间的空洞。
- 堆喷素材：小图像 XObject、短内容流、字体对象、注解外观流；PDF 里对象数量不受限，`/Size` 只影响 xref 表分配。
- 现代发行版 MuPDF 与 Poppler 默认 PIE + Full RELRO + NX，CTF 里通常给非 PIE 或关掉 FORTIFY 的构建，先确认缓解措施再选路线。
- 拿到任意写之后，优先改函数指针或虚表（C++ 的 Poppler 侧），其次改 `__free_hook` 一类历史钩子（仅老 glibc），最后才考虑返回地址。
- `fz_context` 是所有分配的第一个参数，内部挂 `fz_try`/`fz_catch` 的 `setjmp` 链；越界踩坏这条链会表现为"崩溃点随机"。
- `fz_resize_array` 扩容时先分配新块再拷贝，拷贝长度用旧尺寸；调用方传错旧尺寸就是读越界而非写越界。
- Poppler 的 `Object` 是 8 字节 tagged union，指针与整型共享存储，类型混淆后能把整数当指针解引用。
- glibc 的 tcache 让同尺寸 chunk 按 LIFO 复用，喷堆必须先排释放顺序，否则越界写会落到已被复用的块上。
- 关掉泄漏检测只是降噪，UAF 要稳定复现还得开 `quarantine_size_mb=256`，否则释放的块立刻被复用。

## 攻击链与解题流程

### Step 1：确认目标组件与版本

**目的**：确定目标链接的是 MuPDF、Poppler 还是 pdf.js，版本决定可用的解码器与已知缺陷面。
**命令**：`pdfinfo -v` / `mutool -v` / `strings target | grep -E "MuPDF|poppler|pdf.js"`，再 `ldd target` 看动态依赖。
**失败分支**：版本被裁剪或静态链接时，改用崩溃符号前缀判断阵营，再按字符串里的版权行与构建日期圈定区间。
- 静态链接的二进制里，`fz_` 符号可能被 strip，改从 `.rodata` 里搜 `MuPDF` 版本串或错误提示文案。

### Step 2：结构解构与合法性基线

**目的**：先让样本在多个工具下都能被正常打开，把"结构错误"与"内存错误"分开。
**命令**：`qpdf --check sample.pdf`、`mutool clean -d sample.pdf out.pdf`、`pdfinfo sample.pdf`。
**失败分支**：三个工具都报结构错，说明还停在解析早期；先用 `qpdf --qdf` 重排成明文再逐步回注畸形字段。
- 只保留能复现的最小对象子集，逐步删页、删资源，直到删掉任何一个对象崩溃就消失。

### Step 3：定位崩溃点与越界长度

**目的**：拿到稳定复现的崩溃栈，确认越界长度由哪个整数字段控制。
**命令**：`gdb --args mutool draw -o /dev/null sample.pdf`，崩溃后 `bt full` 与 `info registers`，再 `x/32gx $rsp`。
**失败分支**：栈被内联吃掉时用 `-O0 -g` 重编，或开 `ASAN_OPTIONS=fast_unwind_on_malloc=0` 换更完整的调用链。
- 用二分法改 `/Length`、`/Width`、`/N`、`/First`，观察崩溃地址是否线性移动，移动即长度可控。

### Step 4：把崩溃升级为可控原语

**目的**：从"越界写固定字节"推进到"越界写可控内容与可控长度"。
**命令**：`ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./mutool draw -o /dev/null sample.pdf`，配合 `MALLOC_PERTURB_=165` 观察堆填充。
**失败分支**：写入内容不可控时，改走 UAF 路线，用重复对象号或双引用构造先释放后使用。
- 记录每次崩溃时受害 chunk 与源 chunk 的相对距离，用调整流长度的方法把这个距离稳定在固定值。

### Step 5：布局、泄露与最终利用

**目的**：稳定堆布局，泄露地址，完成控制流劫持或任意写。
**命令**：`gdb -ex "b *0x..." -ex run -ex "heap chunks"`，配合多份不同喷堆密度的样本对比偏移。
**失败分支**：偏移随运行变化说明有哈希表或时间因素介入，改用固定对象号与固定插入顺序重做喷堆。
- 泄露优先走"越界读回显到输出文件"的路径，比盲写稳定；拿到基址后再做一次写即可。

## 常见变体与绕过

- **损坏 xref + 恢复扫描**：`startxref` 指向垃圾，解析器线性重建对象表；判据是 `qpdf --check` 报 xref 修复而目标不报错。
- **`/Length` 与 `endstream` 脱钩**：声明长度小于实际，多余字节被当作下一个 token；判据是十六进制视图里 `endstream` 位置与按 `/Length` 算出的位置不等。
- **对象流嵌套**：`/ObjStm` 里再引用另一个对象流的对象，`/First` 层层偏移；判据是 `/Type /ObjStm` 出现多次且 `/N` 之和大于 `/Size`。
- **递归 XObject**：Form XObject 的 `/Resources` 指回自身，渲染期无限展开；判据是 `mutool draw` 的栈深度持续上涨。
- **PNG 预测器行宽算错**：`/Columns` 与 `/Colors` 给不匹配组合，`Paeth` 滤波读上一行越界；判据是崩溃点落在预测器函数且 `/Predictor >= 10`。
- **图像尺寸乘法回绕**：`/Width 65535 /Height 65535 /BitsPerComponent 16`，32 位乘法回绕后分配极小；判据是分配尺寸远小于长宽乘积。
- **字体编码差异数组越界**：`/Encoding` 差异数组里的码位超过 255，写入编码表外；判据是 `/Differences` 长度与 `/LastChar` 不匹配。
- **CMap 段数失控**：`begincidrange` 段数远超 `/W` 数组长度，展开时越界；判据是 CMap 流解压后长度远大于声明所需。

## 工具与脚本模板

    - `mutool info` / `mutool show`：打印对象表与字典，`-g` 只列对象号，用于确认 `/Length`、`/Filter` 的真实值。
    - `qpdf --check` 与 `qpdf --qdf`：前者报 xref 修复与结构告警，后者把流解压成明文并重排对象，便于逐字段对比。
    - `pdfinfo` / `pdftoppm`：Poppler 侧最小触发面，`-r 1` 降分辨率，只走解析与首屏渲染。
    - `pdftocairo -png -f 1 -l 1`：走 cairo 后端，覆盖与 pdftoppm 不同的绘制路径。
    - `mutool draw -F txt`：只走文本抽取，用来隔离字体与 CMap 路径。
    - `gdb` 配 `set pagination off` 与 `bt full`：崩溃后先看完整栈与寄存器，再决定是否下硬件断点。
    - `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`：关泄漏检测降噪，崩溃即 abort，便于统一拿 core。
    - `AFL++` 的 `afl-fuzz -i seeds -o out -- ./mutool draw -o /dev/null @@`：文件级模糊测试，种子取最小合法 PDF。
    - `honggfuzz --persistent`：单进程反复解析，比 fork 模式更快，适合长期跑。
    - `pdf-parser.py`：按对象号抽流，`-f` 过滤、`-o` 导出，快速确认流内容与解码后长度。
    - `peepdf`：交互式查看对象、自动解压流、标出可疑键。
    - `radare2` 的 `/r pdf_`：在二进制里定位解析函数，配合版本号换算符号偏移。

```python
import re, sys
data = open(sys.argv[1], "rb").read()
objs = {}
for m in re.finditer(rb"(\d+)\s+(\d+)\s+obj", data):
    objs[int(m.group(1))] = (int(m.group(2)), m.start())
for num in sorted(objs):
    gen, off = objs[num]
    print(f"{num:6d} {gen:5d} {off:10d}")
print("total", len(objs), "size", len(data))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地能崩、远程不崩 | 远程 glibc 版本或编译优化不同，越界读落到不同页 | 用同版本镜像复现，先分清是读写越界还是断言 |
| 改了 `/Length` 就解析失败 | 有实现会校验 `/Length` 与 `endstream` 的距离并直接拒文件 | 保持 `/Length` 合法，改 `/Filter` 与解码后尺寸 |
| ASAN 报在 `memcpy` 但栈里没有业务函数 | 内联与尾调用把中间帧吃掉了 | 用 `-O0 -g` 重编，或开 `fast_unwind_on_malloc=0` |
| 崩溃点每次都不一样 | 堆喷不稳，或对象顺序受哈希表影响 | 固定对象号与插入顺序，用 `MALLOC_PERTURB_` 复验 |
| 32 位算尺寸不溢出、64 位溢出 | `int` 与 `size_t` 的整型提升规则不同 | 两种位宽都编一遍，重点看分配函数的参数类型 |
| xref 修好后漏洞消失 | 恢复扫描路径与正常路径的校验强度不同 | 保留损坏 xref，单独测恢复分支 |

- 验证：`mutool clean -d` 与 `qpdf --qdf` 各跑一遍，两个工具都接受说明结构合法，只有目标崩说明差异在解码或渲染层。
- 验证：把触发字段逐字节改大改小，崩溃地址随之线性移动，说明越界长度确实可控。
- 验证：在分配函数下断点，确认请求尺寸是否被乘法回绕成小值。
- 验证：同一输入连跑 20 次，崩溃地址稳定才说明堆布局可控。

## 进阶方向

- 对比 MuPDF 与 Poppler 对同一畸形 xref 的处理差异，找出只有一家会走恢复扫描的分支。
- 研究 `/ObjStm` 中对象号重复定义时的覆盖顺序，看能否用一个对象号劫持另一对象的解析结果。
- 追踪错误清理路径上的引用计数，找出能构造双释放的最小对象图。
- 分析 PNG 预测器里 `/Columns` 与行缓冲分配的关系，构造"行宽算小、行数巨大"的组合。
- 在 32 位构建上复现图像尺寸乘法回绕，比较 `/BitsPerComponent 16` 与 `/ColorSpace /DeviceCMYK` 的命中阈值。
- 研究 `/Indexed` 调色板 `hival` 与 `lookup` 长度脱钩后，索引映射越界读能否泄露堆指针。
- 把注解 `/AP` 外观流当作第二条渲染入口，测试它是否跳过页面级的深度限制与资源检查。

## 参考来源

- ISO 32000-1:2008 文档管理 便携式文档格式 第一部分
- ISO 32000-2:2020 文档管理 便携式文档格式 第二部分
- MuPDF 源码树中的 `pdf-` 与 `fz-` 系列解析与渲染实现
- Poppler 源码树中的 `XRef`、`Parser`、`Stream` 与 `Gfx` 子系统
- qpdf 手册中的 xref 修复与线性化说明
- OSS-Fuzz 公开的 PDF 解析器测试语料与崩溃归档
