---
title: "CTF Pwn - Expat 与 XML 解析器漏洞面"
categories: ["pwn"]
topics:
  - "XML 语法与解析状态机"
  - "实体扩展与 DTD 处理"
  - "命名空间与属性缓冲"
  - "UTF-8/UTF-16 编码边界"
signals:
  - "目标解析上传的 XML/SVG/HTML 或解析 SOAP 请求"
  - "程序链接 libexpat、lxml、Python xml.etree"
  - "崩溃出现在 XML_Parse、doContent 或 storeAtts 相关帧"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Expat 与 XML 解析器漏洞面

> **适用版本**：Expat 2.1.0–2.7.x、Python 2.7 与 3.x 的 pyexpat、libxml2 2.9–2.13（仅作对照）
> **最后更新**：2026-12-10
> **覆盖**：三段缓冲与解析状态机、属性与命名空间数组、实体与 DTD 递归、编码跨块边界、池与整数溢出、pyexpat 崩溃归因、版本差异验证
> **参考**：XML 1.0 规范、Namespaces in XML 规范、Expat 开发者文档、Expat 变更记录、OWASP XML 外部实体防护指引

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

- 先判解析器：栈里出现 `doContent`、`storeAtts`、`poolGrow`、`processInternalEntity` 任何一个就是 Expat；出现 `xmlParseDocument`、`xmlStrlen` 则是 libxml2。
- 再判入口形态：上传即解析的题多是单次 `XML_Parse` 整块喂入，长连接或流式处理才存在分块喂入，跨块边界那一类缺陷才有前提。
- 再看输入里的结构：有 `<!DOCTYPE` 才有 DTD 与实体面，只有裸元素时只剩属性面与编码面，两套构造完全不同。
- 再看属性规模：一个元素上挂几百上千个属性，说明出题人在打 `bindings` 与 `nsAtts` 的分配与索引。
- 最后看崩溃类型：`stack-overflow` 基本只能做 DoS，`heap-buffer-overflow` 或 UAF 才有利用价值，规划路线要分开。
- 兜底判断：目标只把 XML 当配置读、解析失败就退出时，优先考虑 DoS 与外部实体读文件，而不是内存破坏。

- 看到目标解析上传的 XML/SVG/HTML 或解析 SOAP 请求，说明输入完全受控，下一步先确认它用的是 Expat 还是 libxml2 系。
- 看到程序链接 libexpat、lxml、Python xml.etree，说明同一份样本要在两套实现上分别试，行为差异就是突破口。
- 看到崩溃出现在 XML_Parse、doContent 或 storeAtts 相关帧，说明已经进入解析器内部，下一步打印 `XML_ExpatVersion()` 对齐版本。

排查顺序：

- 先定版本再定策略：2.4.0 之前实体递归无上限，2.4.0 之后要先绕开放大限额。
- 先整块喂入复现崩溃，再改成分块喂入看是否只在边界崩，两种情况归因完全不同。
- 先确认崩溃是拒绝（错误码）还是破坏（ASAN 写报告），别把断言当漏洞。
- 先拿最小样本，再叠加第二个畸形字段；一次改两处只会得到无法归因的崩溃。

## 核心知识点

### 1. 解析器结构：三段缓冲、增量喂入与回调时机

- `XML_Parser` 实际是 `XML_ParserStruct *`，缓冲四兄弟：`m_buffer` 指向可解析数据起点，`m_bufferPtr` 是当前扫描位置，`m_bufferEnd` 是已填充数据末尾，`m_bufferLim` 是本次分配上限。
- `XML_Parse(parser, s, len, isFinal)` 不是零拷贝：它先调 `XML_GetBuffer(len)` 拿到写指针把 `s` 拷进去，再用 `XML_ParseBuffer(parser, len, isFinal)` 走同一套解析逻辑。
- 增量语义的核心在两指针的差：`m_bufferPtr < m_bufferEnd` 表示上一块还有没消费完的字节，这些字节可能是半个标签、半个实体引用或半个多字节字符。
- `doContent` 用 `XML_TOK_PARTIAL` 表示 token 未完结，此时把 `nextPtr` 指回 token 起点而不是报错，等下一块数据到了从头重扫这段前缀。
- 因此"喂入字节数"与"消费字节数"是两个量，`XML_GetCurrentByteIndex` 给的是消费位置，拿它当输入偏移会重复解析同一条尾部。
- `XML_GetBuffer` 的可写空间是 `m_bufferLim - m_bufferEnd`；不够时先 `memmove` 把 `m_bufferPtr..m_bufferEnd` 挪到起点，再按倍增策略 `realloc`。
- `XML_GetBuffer` 返回 NULL 只表示失败、不改变内部状态；直接往返回值写而不判空，就是标准的空指针写。
- 状态机三态：`XML_PROLOG_STATE` 由 `doProlog` 驱动处理声明与 DTD，`XML_CONTENT_STATE` 由 `doContent` 驱动并带 `startTagLevel` 计嵌套，`XML_EPILOG_STATE` 由 `doEpilog` 驱动只接受空白与注释。
- `tagStack` 是未闭合元素的栈，`XML_SetElementHandler` 注册的起始/结束回调分别在起止标签被完整解析后触发，回调运行时元素已压栈或已弹栈。
- 回调里允许做的事很有限：再次对同一个 parser 调 `XML_Parse`，或在 `XML_ParserFree` 之后继续走外层解析循环，都是 UAF 的直接来源。
- 回调收到的属性数组 `atts[]` 以"名、值"成对排布，指针指向 `m_buffer` 或 `m_dataBuf`，下一次解析可能搬移或扩容，存下来就是悬垂指针。
- `XML_SetElementHandler` 之外还有 `XML_SetCharacterDataHandler` 与 `XML_SetEntityDeclHandler`，它们的分块边界与标签边界、实体边界都不对齐。
- `XML_StopParser` 把 `m_parsingStatus.parsing` 置为 `XML_FINISHED` 或 `XML_SUSPENDED`，`XML_ResumeParser` 才恢复；Stop 后不 Resume 继续喂数据只会拿到 `XML_ERROR_FINISHED`。
- `NS_TABLE` 与命名空间前缀表只在第一个带前缀的标签出现时惰性建立，纯裸元素文档完全不走这条路径，这个差异常用来判断是否进了 ns 分支。
- `XML_ParserCreate_MM` 允许替换分配器，题目若换了分配器，崩溃栈里出现的是自定义符号，`strings` 反而比栈更容易定位。
- XML_Char 宽度影响所有尺寸计算：UTF-8 构建里 `XML_Char` 是单字节，UTF-16 构建里是双字节，而 `XML_GetBuffer` 的 `len` 永远按字节计。
- `XML_SetUserData` 存的是不归解析器管的指针，解析器只在回调里原样递回，生命周期完全由调用方负责。
- `XML_SetBase` 决定外部实体的相对路径基准，"基准目录被改写"就是相对包含逃逸的入口。
- 判据：栈里 `XML_ParseBuffer` → `doContent` → `storeAtts` 是属性路径，出现 `processInternalEntity` 或重复 `appendAttributeValue` 帧是实体路径。

### 2. 名称与属性：storeAtts、bindings 与前缀表

- 起始标签的属性解析在 `storeAtts` 里完成：先按本元素属性个数一次性分配 `bindings` 数组，再逐个属性做名字查找。
- 属性名走哈希表 `attributeIds`，命中直接复用已有节点，未命中才把名字拷进 `dtd->pool` 并新建 `ATTRIBUTE_ID`，名字长度直接决定池的分配量。
- `ATTRIBUTE_ID` 里保存 id、名字长度与指向池内名字的指针，多个元素引用同名属性时共享同一份池内字节，任何一处被破坏都会波及全文档。
- 属性值需要规范化时（含字符引用、跨行、多段拼接）先进 `dtd->pool` 再算长度，`poolAppend` 每次追加都做剩余空间检查。
- 命名空间声明 `xmlns` 与 `xmlns:p` 单独走一条路径：前缀与 URI 进 `nsAtts`，`nsAttsPower` 决定扩容倍数，`allocPrefixNum` 决定前缀表容量。
- 同一元素上重复声明同一前缀会报 `XML_ERROR_DUPLICATE_ATTRIBUTE`，老版本对"同前缀不同 URI"的检查更松，这个版本差就是构造点。
- 前缀表扩容是重分配加重算哈希，元素多而前缀各不相同时，扩容次数与总分配量都能被输入放大。
- `bindings` 的项数按属性数算而不是按"不同前缀数"算，属性多前缀少时数组里有大量重复填充，写入逻辑若按前缀数索引就越界。
- 未绑定前缀 `p:attr` 在非命名空间模式下只是普通名字，在命名空间模式下报 `XML_ERROR_UNBOUND_PREFIX`，两条路径的分配规模差一个数量级。
- `XML_GetSpecifiedAttributeCount` 只数显式写出的属性，而回调数组里还有 DTD 默认属性追加在后，两个数不是一回事，按错的那个预分配就短一截。
- 默认属性来自 `<!ATTLIST e a CDATA "v">`，由 `doProlog` 在元素出现前挂进默认值链，元素一出现就被追加到 `atts[]` 尾部。
- 重复属性检测是每个新属性与已存属性逐个比对，属性数上千时是平方级 CPU，纯 DoS 但触发很稳定。
- 属性值里出现裸 `&` 或未定义实体报 `XML_ERROR_UNDEFINED_ENTITY`，这条检查发生在值规范化之后，能绕过字符串过滤器但绕不过解析器。
- 名字字符判定要先转 UCS4 再查 `namingBitmap`，长名字的每次比较都走一遍表，名字极长时 CPU 放大同样可观。
- 在 ns 模式下 `xmlns` 本身也算一个属性参与计数，算漏它是最常见的差一错误。
- 判据：崩溃在 `storeAtts` 且分配尺寸只有几十字节，优先查 `bindings` 下标越界而不是池溢出。
- 判据：把 `xmlns:a` 在同一元素写两次，行为在版本间不一致，说明该版本的重复检查被收紧过，可用来判断目标版本区间。
- 判据：`XML_GetSpecifiedAttributeCount` 的返回值与实际能安全读的槽数不符，说明默认属性把数组后半段撑开了。
- 属性数上限只受输入规模约束，出题若限制了总字节，就必须用"短名字加超多属性"来提高属性数。

### 3. 实体与 DTD：递归展开与外部解析

- 内部实体在内容里展开走 `processInternalEntity`，在属性值里展开走 `appendAttributeValue`，两条递归路径的栈帧大小不同。
- `<!ENTITY a "&b;">` 链式展开时递归深度与嵌套层数成正比，2.4.0 之前没有深度上限，几百层就能把 8MiB 栈打穿。
- 2.4.0 引入 `XML_SetBillionLaughsAttackProtectionMaximumAmplification` 与配套阈值接口，默认放大上限 100 倍、累计展开阈值 8MiB。
- 超过限额报 `XML_ERROR_AMPLIFICATION_LIMIT_BREACH`，这类错误发生在展开阶段而不是语法阶段，报错位置常指向第一个实体引用。
- 参数实体 `%pe;` 只能在 DTD 内展开，需要 `XML_SetParamEntityParsing(XML_PARAM_ENTITY_PARSING_ALWAYS)`，否则声明被静默忽略。
- 参数实体的替换文本里可以再写声明，`<!ENTITY % a "<!ENTITY b 'x'>">` 这种二次声明是绕开"只看第一层"过滤器的标准手法。
- 外部实体 `<!ENTITY e SYSTEM "file:///etc/passwd">` 只有在注册 `XML_SetExternalEntityRefHandler` 后才会被真正读取，未注册时报 `XML_ERROR_EXTERNAL_ENTITY_HANDLING`。
- 外部 DTD 子集 `<!DOCTYPE r SYSTEM "x.dtd">` 走同一个 handler，`XML_ExternalEntityParserCreate` 创建的子解析器继承父的 handler 与 userData。
- 父子解析器不共享池，但共享 userData；在 handler 里 free 掉 userData 之后再被子解析器引用，就是跨实体的经典 UAF。
- 自引用 `<!ENTITY a "&a;">` 在属性值里展开时 `appendAttributeValue` 直接自调用，崩溃稳定但栈帧几乎不可控，通常只能做 DoS。
- 实体替换文本在 `m_dataBuf` 里展开，字符数据回调收到的分块边界与实体边界无关，按实体切分处理的业务逻辑会读到半个字符。
- `XML_SetEntityDeclHandler` 能观察每个声明，但只做黑名单的过滤器常漏掉参数实体里的二次声明与外部子集里的声明。
- 默认属性值里的实体引用在 `doProlog` 阶段就展开，此时还没有内容层回调，靠内容层过滤器拦截不到。
- 展开产生的字节先写进临时缓冲再交给内容层，临时缓冲的容量增长同样经过 `poolGrow`，放大攻击的第一现场在这里。
- 判据：栈里出现重复 `appendAttributeValue` 或 `processInternalEntity` 帧，且深度与样本里 `&` 个数线性相关，就是实体递归。
- 判据：报 `XML_ERROR_AMPLIFICATION_LIMIT_BREACH` 说明目标在 2.4.0 以上，改打"单次大值"而不是"多次放大"。
- 判据：报 `XML_ERROR_UNDEFINED_ENTITY` 但样本里明明有声明，说明声明落在被忽略的外部子集或参数实体里。
- 判据：ASAN 报 `stack-overflow` 且栈里全是同一函数地址，就是递归展开；报 `heap-buffer-overflow` 在 `poolAppend`，是替换文本长度算错。
- 出题若用"实体指向自身"做 DoS，往往同时在别处埋了内存破坏，别在第一层崩溃上停下。

### 4. 编码边界：跨块截断、BOM 与代理对

- `XML_Parse` 分块喂入时，缓冲尾部可能是半个 UTF-8 三字节序列，`doContent` 判 `XML_TOK_PARTIAL` 不消费，等下一块补齐。
- 把 `isFinal` 置 1 喂半截序列会报 `XML_ERROR_PARTIAL_CHAR`，这个错误码是判断"跨块边界"最直接的证据。
- Expat 内部用 `memmove` 把未消费字节挪回 `m_buffer` 起点，调用方自己维护偏移时若把"已喂入"当"已消费"就会漏字符或重复解析。
- `initScan` 在首块里嗅探 BOM 与编码声明：`EF BB BF` 是 UTF-8 BOM，`FF FE` 与 `FE FF` 是 UTF-16LE/BE，无 BOM 的 `00 3C 00 3F` 也能被启发式认出。
- `XML_SetEncoding` 在解析开始前覆盖编码名，但 prolog 里的 `encoding=` 声明优先；写错名字报 `XML_ERROR_UNKNOWN_ENCODING`。
- `toUcs4` 逐字节查 `BYTE_TYPE` 表，`BT_LEAD2/3/4` 起头、`BT_TRAIL` 续接，中途遇到非续接字节报 `XML_ERROR_INVALID_TOKEN`。
- 表驱动意味着一个越界字节就是一个表下标，畸形 UTF-8 在 `toUcs4` 附近的越界读是编码面最典型的崩溃形状。
- `isNameChar` 需要先转 UCS4 再按 `>> 5` 取 `namingBitmap` 分页，超过 `0x10FFFF` 的码点若不做上界检查就会越界读表。
- UTF-16 的代理对规则：`D800`–`DBFF` 必须紧跟 `DC00`–`DFFF`，落单的高位或低位都报 `XML_ERROR_INVALID_TOKEN`。
- 用字符引用写代理对 `&#xD800;` 同样被拒；但业务层若自己再做一次转义解码，代理对会以裸字节形式绕过解析器检查。
- UTF-16 按 2 字节对齐扫描，奇数长度的输入在缓冲末尾必然留 1 字节，强行 `isFinal` 就落到 `XML_TOK_PARTIAL_CHAR` 分支。
- 换行规范化在编码层就做：`\r\n` 与 `\r` 都变成 `\n`，行列号按规范化后的字节算，报错位置与原始偏移会有偏差。
- `m_dataBuf` 是字符转换的中间缓冲，容量按字符数增长，而 `XML_GetBuffer` 的 `len` 按字节计，两个单位混算就是溢出。
- UTF-16 构建下 `XML_Char` 是双字节，属性字符串长度按字节翻倍，任何按单字节 `strlen` 算长度的代码都会短一半。
- 编码声明与 BOM 冲突时以 BOM 为准，靠"声明成 UTF-8 实际喂 UTF-16"制造视图分歧是常见绕过。
- 判据：同一份样本整块喂入正常、分块喂入崩溃，问题必定在跨块状态保存，先查调用方缓冲复用。
- 判据：崩溃在 `toUcs4`、`isNameChar` 或 `namingBitmap` 附近，先把输入换成纯 UTF-8 再试，能排除编码面。
- 判据：`XML_GetCurrentByteIndex` 的返回值小于实际已喂入字节数，说明还有未消费的尾部，跨块状态就在那段尾部里。
- 若程序把解析结果再交给第二层（模板、文件名拼接、SQL），NUL 与代理对是第二层的事，别在第一层硬找。

### 5. 内存与溢出：字符串池、扩容与失败路径

- `STRING_POOL` 是块链：`blocks` 指当前块、`freeBlocks` 是复用链，`start`/`ptr`/`end` 标出块内游标，`poolGrow` 负责换块。
- `poolGrow` 先看 `freeBlocks` 有没有可复用块，没有才按固定大小 `MALLOC` 新块并把旧块挂到链尾，块大小不随需求增长。
- `poolAppend` 按 `ptr + len > end` 判断剩余空间，这个 `len` 来自属性值或实体替换文本，是纯受控量。
- 超大属性值会被拆到多个块，跨块取字符串必须走 `poolStoreString` 的返回值，自己拼 `pool->ptr` 一定会错。
- `nsAtts` 扩容按 `nsAttsPower` 翻倍，`realloc` 之后旧指针全部失效，元素里若缓存了指向旧块的 URI 指针就是 UAF。
- `XML_GetBuffer` 入参是 `int len`，老版本缺少 `len < 0` 的前置检查，负数在 `size_t` 比较里变成巨值，判断直接失效。
- `XML_GetBuffer` 的剩余空间判断把两个指针相减后转 `size_t`，缓冲被外部改坏导致差值为负时，这个判断同样失效。
- `XML_GetBuffer` 内部 `realloc` 失败会返回 NULL 且不修改原有缓冲，调用方不判空就写，等效一次空指针写。
- 分配器可替换：`XML_ParserCreate_MM` 换成自定义分配器后失败语义由题目决定，别按 glibc 的假设推。
- 回调参数生命周期只到回调返回：`atts[]` 的名与值指向内部缓冲，下一次解析可能搬移或扩容，存到全局就是悬垂指针。
- `XML_ParserFree` 只释放解析器自己持有的东西，userData 不释放；反过来在回调里 free userData 再被外层访问就是双面释放。
- `XML_SetUserData` 与 `XML_GetUserData` 是裸指针传递且没有引用计数，多线程共用一个 parser 时任何一次释放都是竞争条件。
- 名称内部化用哈希表，冲突退化为链，构造大量同桶名字可把 CPU 打满；新版本的 hash salt 接口正是为压这条放大而加。
- 池里的字符串没有长度前缀，长度靠调用方另存，一旦长度字段被改写，读会越界而写会溢出。
- 判据：ASAN 报 `heap-buffer-overflow` 且栈顶是 `poolAppend` 或 `poolStoreString`，优先怀疑替换文本与属性值长度。
- 判据：报 `allocation-size-too-big` 且栈里出现 `XML_GetBuffer`，说明长度参数直接来自不受信的字段。
- 判据：崩溃发生在扩容后的下一次写、且地址落在旧块范围内，就是扩容后旧指针没更新。
- 判据：同一样本连跑三次崩溃地址不同而调用栈相同，说明踩的是池或哈希桶这类会被重排的结构，应改用固定分配顺序的样本。
- 真实题目里能稳定拿到的原语通常是越界读泄漏与长度字段改写，直接控制 RIP 的机会远少于普通堆题。

### 6. 验证与利用：从崩溃到可读 flag

- fuzz 入口就是一次 `XML_Parse(parser, data, size, 1)`，ASAN 配 libFuzzer 一场跑几百万次，`-max_len=4096` 足以覆盖实体递归与属性膨胀。
- 崩溃分两类：`XML_ERROR_*` 是逻辑拒绝不可利用，`heap-buffer-overflow` 与 UAF 才有内存效果，`stack-overflow` 通常只能 DoS。
- 先读 ASAN 报告里的 `WRITE of size` 与访问宽度，再判断是"写一个字节"还是"写一段"，这决定后续能不能改指针。
- 最小样本裁剪用 `creduce`、`afl-tmin` 或手写 delta debug，判据是裁剪前后 ASAN 的函数栈逐帧一致。
- 符号定位：Expat 被 pyexpat 包一层时栈是 `xmlparse_Parse` → `XML_Parse` → `doContent`/`storeAtts`/`poolGrow`，Python 帧只在最外层。
- Python 侧复现用 `xml.etree.ElementTree.fromstring`、`xml.dom.minidom.parseString`、`xmlrpc.client`，三者预处理不同但底层是同一份 C 代码。
- `lxml` 走 libxml2，SVG 与 HTML 在浏览器里走 Blink 自己的解析器，崩溃栈里不会出现 `doContent`，拿 libxml2 的行为推 Expat 必然错。
- 版本对齐：`XML_ExpatVersion()` 给运行期版本，`XML_MAJOR_VERSION` 给编译期版本，两者不一致说明动态库被替换过。
- 可控性评估：能改属性值里的池指针就有机会做任意写，只能改长度就退化为越界读泄漏。
- 泄漏路线：把越界读出的字节经错误码、错误位置或后续字符串处理带出进程，是 XML 题最稳的泄露方式。
- 新版 glibc 上别死磕 `__free_hook`，优先找程序自己的函数指针表、C++ 虚表或 `_IO_FILE` 链。
- 若目标是 Python 服务，先试解析器之外的面：反序列化、模板注入、路径拼接往往比内存破坏离 flag 更近。
- 判据：本地崩而远端不崩，先比 `XML_ExpatVersion()`，版本差集中在实体限量与整数检查两处。
- 判据：ASAN 报错不在解析器帧而在 `free`，说明是 UAF 而非越界，重点转向回调参数生命周期与 userData。
- 判据：裁剪到只剩 `<!DOCTYPE` 加一个实体就崩，实体面成立；只剩一个起标签就崩，属性面成立。
- 判据：`gdb` 里 `info proc mappings` 显示堆被 ASAN 接管时，先调小 `quarantine_size_mb` 再谈稳定偏移。
- 出题人常把 flag 放在外部实体的目标位置，先试外部实体读取，再谈内存破坏，顺序反过来会浪费时间。
- 若目标进程能写盘，外部实体读出的内容还能经回显、日志、错误消息三条路带出。
- 最后一步必须落到"读到一个具体文件或一段内存"，做不到就回 Step 3 换缺陷类型，别在一条路上硬耗。

## 攻击链与解题流程

### Step 1：确认解析器身份与版本

**目的**：分清目标是 Expat 还是 libxml2，以及运行期版本是否落在实体限量生效的区间。
**命令**：`ldd ./target | grep -Ei 'expat|xml2'`，`strings -a ./target | grep -E 'doContent|storeAtts|poolGrow'`，程序内调 `XML_ExpatVersion()` 打印。
**失败分支**：静态链接看不到动态符号时改用 `strings` 搜错误消息与版本串；完全没有符号就按自写解析器处理，直接打 XML 语法面。
**判据**：出现 `XML_Parse`、`doContent` 常量即 Expat，出现 `xmlParseDocument` 即 libxml2。

### Step 2：摸清喂入方式与缓冲边界

**目的**：确定是整块解析还是分块喂入，只有分块才需要处理跨块截断这类状态缺陷。
**命令**：抓包或翻源码看 `XML_Parse` 调用点的 `len` 与 `isFinal`；对流式目标用 `socat` 手动分段发送，在 UTF-8 三字节字符中间切断。
**失败分支**：拿不到源码时用半截字符的样本探：整块喂入报 `XML_ERROR_PARTIAL_CHAR`，分块喂入正常，说明走了缓冲续传。
**判据**：同一份文档分两次发送结果一致，说明解析器自己保留了尾部状态；不一致则问题在调用方。

### Step 3：构造最小畸形样本

**目的**：一次只改一个字段，把崩溃精确归因到实体、属性或编码三条路之一。
**命令**：`python3 gen.py` 生成只含一个起标签、N 个属性和一层实体的样本，配 `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0` 跑目标。
**失败分支**：样本被拒收说明前置校验拦住了，先换另一条面（属性换实体、实体换编码）；仍被拒就检查是否有白名单 DTD 校验。
**判据**：崩溃稳定复现且栈顶落在解析函数，样本才能进入下一阶段。

### Step 4：把崩溃变成可控原语

**目的**：从"能崩"推进到"能控制长度"或"能泄漏地址"。
**命令**：`gdb -batch -ex 'run < sample' -ex 'bt' -ex 'p *(XML_Parser)parser'`，用 `cyclic` 定偏移，用 `vis_heap_chunks` 看池布局。
**失败分支**：只拿到空指针解引用时改字段让长度非零；池布局抖动就固定分配器或换同等大小的相邻对象做搭档。
**判据**：能控制一次写长度、能控制一个指针、或能稳定泄漏地址之一，即可进入利用阶段。

### Step 5：落到 flag 或提权链

**目的**：把原语换成可读的 flag 文件或一条稳定逃逸路径。
**命令**：先试外部实体读 flag，再试越界读把内容塞进错误回显；容器题补 `cat /proc/self/mountinfo` 与 `capsh --print`。
**失败分支**：读不到文件就转进程内泄漏；无法泄漏就转 RCE 后 `system("cat /flag*")`；全都不行回 Step 3 换缺陷类型。
**判据**：能读到 flag 内容或环境变量即算完成，只有崩溃不算。

## 常见变体与绕过

- **递归实体栈溢出**：`<!ENTITY a "&a;">` 或长链实体在展开时自递归，判据是栈里重复出现 `appendAttributeValue` 且深度与嵌套层数一致。
- **参数实体二次声明**：替换文本里再写 `<!ENTITY>`，只扫第一层的过滤器完全看不到，判据是 `XML_SetEntityDeclHandler` 回调次数比文本里可见的声明多。
- **外部实体读文件**：`SYSTEM` 指向本地路径或 `file://`，判据是 `strace -f -e trace=openat` 出现目标路径的真实打开。
- **属性洪泛**：单元素上千个短属性触发 `bindings` 与 `nsAtts` 反复扩容，判据是分配次数随属性数平方增长而崩溃落在 `storeAtts`。
- **跨块截断字符**：在 UTF-8 三字节序列或 UTF-16 代理对中间切开喂入，判据是整块喂入正常、分块喂入落入 `XML_TOK_PARTIAL_CHAR` 或越界读。
- **哈希桶碰撞**：构造大量同桶名字把名称内部化退化成链表，判据是解析耗时随名字数平方增长而内存不涨。
- **回调内停止解析**：handler 里 `XML_StopParser` 后再 `XML_ParserFree`，外层循环继续访问，判据是 ASAN 报 UAF 且栈里同时有 `doContent` 与 `XML_ParserFree`。
- **编码声明与 BOM 冲突**：声明 UTF-8 实际喂 UTF-16，让上层校验与下层解析看到两份不同文本，判据是两层各自的字符串长度不一致。

## 工具与脚本模板

    - `XML_ExpatVersion()`：运行期版本探针，先确认是否 2.4.0 以上再决定实体策略。
    - `-fsanitize=address,fuzzer` 构建：libFuzzer 直接喂 `XML_Parse`，`-max_len=4096 -detect_leaks=0`。
    - `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:quarantine_size_mb=8`：让越界立刻中止且布局稳定。
    - `gdb` 配 pwndbg：断在 `XML_Parse` 与 `storeAtts`，用 `p *(XML_Parser)parser` 看四个缓冲指针。
    - `python3 -c 'import xml.etree.ElementTree as E; E.fromstring(open("s","rb").read())'`：pyexpat 路径最快复现。
    - `xmllint --noent --noout`：libxml2 视图对照，看另一套实现对同一份畸形文档的容忍度。
    - `strace -f -e trace=openat,read,write`：验证外部实体是否真的触发文件读取。
    - `creduce` 或 `afl-tmin`：按 ASAN 报告裁剪样本，判据是函数栈逐帧一致。
    - `objdump -T ./target | grep -i XML_`：确认链接了哪些 Expat 接口，猜出调用方用法。
    - `socat - TCP:host:port` 或 `nc`：手动分段发送，控制跨块边界的位置。
    - `ctypes` 直接调 `libexpat.so.1`：绕开业务层，快速确认崩溃属于解析器自身。

```python
import ctypes, sys
lib = ctypes.CDLL("libexpat.so.1")
lib.XML_ParserCreate.restype = ctypes.c_void_p
lib.XML_Parse.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
lib.XML_GetErrorCode.restype = ctypes.c_int
p = lib.XML_ParserCreate(None)
data = open(sys.argv[1], "rb").read()
lib.XML_Parse(p, data, len(data), 1)
print(lib.XML_GetErrorCode(p))
lib.XML_ParserFree(p)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地正常、远端崩溃 | 两侧 Expat 版本不同，实体限量与整数检查有差异 | 打印 `XML_ExpatVersion()` 对齐版本后重跑 |
| ASAN 只报 `XML_ERROR_*` 不报越界 | 走到逻辑拒绝分支，输入没进入分配路径 | 换缺陷面：属性换实体、实体换编码 |
| 整块喂入不崩、分块喂入崩 | 跨块状态保存有误，尾部半个 token 被重复扫描 | 固定切分位置，用二分定位崩溃的块边界 |
| 栈里全是 Python 帧 | 目标走 pyexpat，符号被包装层遮住 | 直接 ctypes 调 C 库或写最小 C 驱动复现 |
| 崩溃类型是 `stack-overflow` | 实体递归只能耗尽栈，地址不可控 | 接受 DoS 或改找堆上的长度缺陷 |
| `XML_GetBuffer` 返回值被截断 | `len` 与 `size_t` 单位混算，或分配器返回 NULL 未判 | 打印实际可写长度并与请求值比对 |

- 验证：崩溃必须能由最小样本稳定复现，且 ASAN 报告里的写宽度与推测的字段一致。
- 验证：分块喂入与整块喂入的结论分开记录，两者不成立时不要互相代入。
- 验证：外部实体必须从 `strace` 看到真实的文件打开，不能只凭程序回显推断。
- 验证：版本差异要用 `XML_ExpatVersion()` 实测，不能凭报错文案猜。
- 验证：最终能读到一个具体文件或环境变量才算打通，只崩不算。

## 进阶方向

- 逐版本对比 2.4.0 前后 `appendAttributeValue` 的递归改造，找出深度限制之外的放大路径。
- 研究 `storeAtts` 在默认属性与命名空间声明同时存在时的数组布局，找出可越界的索引组合。
- 分析 `poolGrow` 的复用链在多文档长连接场景下的残留状态，看能否跨请求污染。
- 研究 UTF-16 构建下 `XML_Char` 宽度导致的长度换算差异，构造只在双字节构建上成立的溢出。
- 对比 Expat 与 libxml2 对同一 DTD 的实体展开策略，找出一份样本在两侧行为相反的分歧点。
- 用差分 fuzz 同时跑两个版本或两个实现，把"仅一侧崩溃"的样本作为回归种子。
- 研究 pyexpat 的异常桥接：解析错误如何变成 Python 异常，异常消息里会不会带出内部指针内容。
- 分析以 Expat 为基础的业务协议层（SOAP、SVG、字体配置、D-Bus 内省），看上层是否信任了解析器的长度假设。

## 参考来源

- XML 1.0 规范（W3C）
- Namespaces in XML 1.0 规范（W3C）
- Expat 开发者文档与头文件注释
- Expat 变更记录（各版本行为与接口变化）
- OWASP XML 外部实体防护指引
- libxml2 开发者文档（对照实现）
