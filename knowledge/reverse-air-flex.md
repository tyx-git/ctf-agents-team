---
title: "CTF Reverse - AIR/Flex SWF 字节码与 AVM2 还原"
categories: ["reverse"]
topics:
  - "SWF 标签流与 ABC 块"
  - "AVM2 指令与常量池"
  - "混淆、加密与加载链"
  - "反编译与动态调试"
signals:
  - "样本为 .swf（FWS/CWS/ZWS 头）或 .air 安装包"
  - "看到 DoABC/DoABC2 标签或 avm2 命名空间"
  - "工具报 ABC 解析失败或类名被混淆成单字符"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - AIR/Flex SWF 字节码与 AVM2 还原

> **适用版本**：Flash Player 9–32、AIR 1.0–32、SWF 规范 v9–v43、ffdec 19.x–20.x、RABCDAsm 1.3.x、avmplus 自带的 swfdump/abcsump
> **最后更新**：2026-12-10
> **覆盖**：SWF 头与标签流、DoABC/DoABC2 与 SymbolClass 入口、ABC 常量池与 method_body、AVM2 指令语义与作用域解析、字符串加密与域加载链、AIR/ANE 包结构与原生库、静态反编译与动态调试路线
> **参考**：SWF File Format Specification、AVM2 Overview、AVM2 Instruction Set、AIR Packaging and Signing 说明、JPEXS Free Flash Decompiler 文档、Ruffle 项目文档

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

样本先过容器这一关：前 3 字节决定是 `FWS`/`CWS`/`ZWS`，第 4 字节才是版本，第 5–8 字节的 u32 是**解压后**总长；`CWS`/`ZWS` 的头 8 字节是明文，压缩流从第 8 字节之后开始。
`.air` 与 `.ane` 都是 ZIP，但用途完全不同：前者是可安装应用，后者是给 SWF 调用的原生扩展；看包里有没有 `META-INF/AIR/application.xml` 与 `catalog.xml` 就能分开。
真正承载逻辑的是 `DoABC` 标签里的 ABC 字节码，时间轴上的 `DoAction` 属于 AVM1 老世界；CTF 里绝大多数校验在 AVM2，先数 `DoABC` 的个数与各自长度，能立刻判断是单层还是多层壳。
反编译器报错不等于样本被加密：ABC 版本号、`method_body` 的 `code_length`、`DoABC2` 的 name 字段，任何一处被改都会让工具在解析阶段退出，先用字节级工具把手算结果对齐，再谈"加固"。

- 看到样本扩展名是 `.swf` 且首字节为 `F`/`C`/`Z`，说明是标准 SWF 容器，下一步用 `swfdump -D` 或 ffdec 列标签流，确认 `DoABC` 的偏移与长度。
- 看到 `DoABC2` 且 flags 之前有一个以 0 结尾的名字（常见 `frame1`、`Main`、空串），说明是分段 ABC，下一步按标签出现顺序排列，并在反编译结果里核对脚本初始化顺序。
- 看到 `SymbolClass` 把 `tagId=0` 绑到某个类名，说明该类就是主时间轴入口，下一步直接跳它的构造函数与实例初始化。
- 看到样本解出 `application.xml` 与 `mimetype`，说明是 AIR 安装包，先读 `content` 与 `supportedProfiles` 定位主 SWF，再按需解 ANE，别在 ZIP 层反复打转。
- 看到工具报 `Invalid ABC`、`bad constant pool index`、`index out of bounds`，说明结构错位或版本被改，下一步手算 `abcMajor`、各常量池的 u30 计数与首条 `method_body` 边界，别信第一句报错。
- 看到 `CWS` 解压后长度远大于头部 u32，说明尾部被追加了数据（常见于多文件合并样本），下一步从第一个完整 SWF 边界截断。
- 看到样本里出现两段以上 `DoABC` 且 name 互不相同，说明存在模块化或多层加载，下一步先把 name 与 `SymbolClass` 的绑定列成对照表。
- 看到反编译的类列表里有 `flash.display.Sprite` 的子类却没有成员，说明该类的 `traits` 被清空，逻辑在别处或运行时注入。
- 看到 `application.xml` 的 `content` 指向一个不存在的文件，说明包被裁剪过，主 SWF 可能藏在 `assets/` 或 ANE 里。

## 核心知识点

### 1. 容器：SWF 头、标签流与 ABC 挂载

- 文件头 8 字节：3 字节签名 + 1 字节版本 + u32 文件长度。`FWS` 未压缩；`CWS` 自第 8 字节起是 zlib 流；`ZWS` 自第 8 字节起先放 5 字节 LZMA 属性，之后才是压缩数据。
- `CWS`/`ZWS` 头里的 u32 是**解压后**长度，压缩流内部的值不可信；解压结果与它不一致，说明被截断、被二次打包或被填充垃圾。
- RECT 是 5 位对齐的 bit 流，记录舞台的 xMin/xMax/yMin/yMax；随后 `frameRate` 为 u16 定点（低 8 位是小数部分），`frameCount` 为 u16。CTF 样本常是 `frameCount=1`，逻辑全压在 ABC 里。
- 标签头是 u16：高 10 位为 `code`，低 6 位为 `length`；`length == 0x3F` 时后面跟 u32 扩展长度。遇到不认识的标签必须按长度跳过，不能中断解析。
- `FileAttributes` 必须在第一个 `ShowFrame` 之前出现，`as3` 位为 1 才代表存在 AVM2；`hasMetadata` 位为真时才会有 `Metadata` 标签。
- `Metadata` 是 XML，常留 `author`、`version`、`description`，是判断样本来源、是否被二次封装的第一手线索。
- `ScriptLimits` 给出 `maxRecursionDepth` 与 `scriptTimeout`，加固样本会把它调小，让调试器里稍深的递归直接抛栈溢出。
- `DoABC` 载荷是 u32 flags + ABC 字节流；`DoABC2` 在 flags 之前多一个以 0 结尾的 name 字符串（常见 `frame1`、`Main`，也常被清空）。
- flags 里的 `lazy` 位决定该 ABC 的脚本是立即初始化还是延迟到首次引用，多个 `DoABC` 并存时，初始化顺序会直接影响最终结果。
- `SymbolClass` 把 `tagId` 映射到类名：`tagId=0` 是主时间轴绑定，`tagId>0` 绑定到对应 sprite，这就是最典型的"入口类"手法。
- `ShowFrame` 才真正推进一帧，`FrameLabel` 为帧命名，`gotoAndPlay("xxx")` 依赖它；只读标签流也能还原出完整的状态机骨架。
- `EnableDebugger`/`EnableDebugger2` 存在说明样本允许 `trace` 输出到 `mm.cfg` 指定位置，动态路线可直接复用。
- `ProductInfo` 记录生成器（如 `Adobe Flex`、`Adobe AIR`），能反推编译链与 SDK 版本，进而预判反编译器的兼容性问题。
- 版本与标签必须自洽：`FileAttributes` 要求 SWF ≥ 8，`DoABC2` 要求 ≥ 10；工具报解析失败时，先核对头部版本是否被手工改低。
- `DefineBinaryData`(87) 是任意二进制载荷的容器，内层 SWF、加密包与密钥经常塞在这里，看到就先整段 dump。
- `ExportAssets`(56) 导出符号名，决定哪些类能按名字被取到；`getDefinitionByName` 的反射调用依赖的正是它。
- `DefineSprite`(39) 里嵌套一整段标签流，时间轴绑定类常藏在 sprite 里，解析时要把子流递归展开。
- `DoInitAction`(65) 是 AVM1 的初始化动作，与 `DoABC` 并存说明两代虚拟机同时在线，逻辑可能分居两侧。
- `ImportAssets`(57)/`ImportAssets2`(71) 从别的 SWF 引入符号，是多文件共用类的老机制，缺文件时表现为类找不到。

### 2. ABC 块结构：常量池、trait 与方法体

- `abcMinor`（u16）+ `abcMajor`（u16）。常见组合是 `16.0`（SWF 9–10）与 `46.16`（Flash 11 之后）；版本不符会让工具在第一个池就读错。
- 七个常量池按固定顺序排列：`int`、`uint`、`double`、`string`、`namespace`、`ns_set`、`multiname`，每个都是 u30 计数 + 条目数组，索引 0 恒为"未指定"。
- `int`/`uint` 用变长 u30 编码（每字节 7 位，最高位为续位）；`double` 是 8 字节 IEEE754，且要单独处理"全零即 0.0"的特例；`string` 是 u30 长度 + UTF-8 字节，末尾可有 0。
- `namespace` 结构是 `kind`(u8) + `name`(string 索引)，kind 常见 `0x08` package、`0x16` packageInternal、`0x17` protected、`0x18` explicit、`0x19` staticProtected、`0x1A` private。
- `multiname` 的 kind 决定后续字段：`0x07` QName 是 ns + name，`0x0D` QNameA 同构，`0x09` Multiname 是 name + ns_set，`0x1B` MultinameL 只有 ns_set。解析器最容易在这里错位。
- `method` 池记录 `param_count`、`return_type`、参数类型、`name`、`flags`，以及可选的 `option`/`param_name`；`flags` 的 `NEED_ARGUMENTS`、`NEED_REST`、`HAS_OPTIONAL`、`HAS_PARAM_NAMES`、`SET_DXNS` 位决定后面还有哪些字段。
- 之后依次是 `metadata` 池、`instance` 池、`class` 池、`script` 池，最后才是 `method_body` 数组与 class/script 的实体定义，这个"先声明后实现"的顺序不能颠倒。
- `instance_info` 含 `name`、`super_name`、`flags`（`sealed`/`final`/`interface`）、`protectedNs`、`interface` 列表、`iinit`（构造方法索引）与 `traits`。
- `class_info` 含 `cinit`（静态初始化方法索引）与 `traits`；`iinit` 与 `cinit` 都是方法索引，反编译时分别对应构造函数和静态块。
- `trait` 有四种 kind：`slot`(0)、`method`(1)、`getter`(2)、`setter`(3)。`slot` 再分 `const` 与非 `const`，带类型名与可选默认值索引 `vindex`。
- `method_body` 才是真正的字节码容器：`max_stack`、`local_count`、`init_scope_depth`、`max_scope_depth`、`code_length` + 代码、异常表、`traits`；`code_length` 一旦对不上，后面全盘错位。
- `script_info` = `init`（方法索引）+ `traits`，`init` 就是该 ABC 的入口；AVM2 会先跑完所有 script 的 `init`，再进第一帧。
- 多个 `DoABC` 并存时按标签出现顺序依次初始化，后一个可以覆盖前一个的同名类（`ApplicationDomain` 语义），这也是"补丁式"样本的常见写法。
- 定位入口的最短路径：`script` 池最后一个 `init` → 对应 `method_body` → 看它 `getlex`/`getproperty` 了谁 → 回到 `SymbolClass` 核对类名，三步之内必有结果。
- `ns_set` 是 u30 计数 + 若干 namespace 索引，`Multiname` 靠它做多命名空间匹配；混淆样本常塞入大量空命名空间来拖慢解析。
- `metadata` 池的条目是 `name` + 若干 `item` 键值对，`[Embed]` 的源路径就落在这里，是还原内嵌资源的关键。
- `method` 的 `option` 条目含默认值索引与 kind，只有 `HAS_OPTIONAL` 位置 1 时才存在，漏解析会从这条方法起连锁错位。
- `type_name` 为索引 0 表示 `*`（任意类型），`vindex` 为 0 表示该 slot 无默认值，两个 0 含义不同，不能混用。
- `code_length` 之后紧跟异常表计数，异常表之后还有 `traits`；漏读这段会让下一条方法体的偏移全部错位。

### 3. AVM2 指令：栈机、属性解析与分支

- AVM2 是纯栈机，opcode 一字节，操作数紧跟其后。`pushstring`(0x2D) 带 u30 字符串索引，`pushbyte`(0x24)/`pushshort`(0x25)/`pushint`(0x2F)/`pushuint`(0x30)/`pushdouble`(0x31) 覆盖其余字面量。
- `getproperty`(0x66) 与 `setproperty`(0x61) 用 multiname 索引取/存对象属性；`getslot`/`setslot` 按下标访问定长槽位，混淆器常用它绕开名字解析。
- `findpropstrict`(0x5D) 沿作用域链查属性并在缺失时抛 `ReferenceError`，`findproperty`(0x5E) 只查不抛，`getlex`(0x60) 直接取词法可见的绑定；三者的差异是判断代码是否被改写过的关键。
- `getlex` 的索引是 multiname，编译期已绑定到某个作用域；反编译结果里若出现大量 `getlex` 一个不存在的名字，基本可以断定常量池被替换过。
- `callpropvoid`(0x4F) 调方法并丢弃返回值（对应 `obj.m()` 语句），`callproperty`(0x46) 保留返回值；参数个数由栈上的 `argc` 决定，反编译时按栈平衡反推。
- `constructprop`(0x4A) 走 `new` 语义（先查原型链），`constructsuper`(0x49) 调父类构造，`newfunction`(0x40) 由方法索引创建闭包，`newclass`(0x58) 运行时建类。
- `coerce`(0x80)/`coerce_a`/`coerce_s`/`convert_i` 等做类型收窄；加固样本会在关键分支前插 `coerce` 制造异常路径，动态调试时表现为莫名的 `TypeError`。
- `lookupswitch`(0x1C) 的默认偏移是相对指令起点的有符号 24 位，case 表按"大于 pivot 用低位、小于用高位"排序，手工还原最容易在这里算错。
- 异常表条目为 `from`/`to`/`target`/`exc_type`/`var_name`（各 u30），区间左闭右开；`target` 处通常紧跟一条 `findpropstrict` 去取异常对象。
- `OP_hasnext2`(0x1F) 与 `nextvalue`/`nextname` 构成 `for...in`、`for each` 的迭代器协议：`hasnext2` 把对象与索引压栈并返回布尔，取值由 `nextvalue` 完成。
- 作用域指令 `pushscope`/`pushwith`/`popscope`/`newcatch` 管理运行时作用域栈；`with` 会把对象压进作用域，导致后续名字解析全部走动态查找。
- 调试信息 `debugfile`(0xF1) 带文件路径字符串，`debugline`(0xF0) 带行号；它们不影响语义，却能恢复源码骨架，混淆器通常把它们整段删掉。
- 手工反汇编的最小闭环：按 `method_body` 的 `code_length` 切出字节流，逐条按 opcode 表推进；AVM2 没有变长前缀，错位只会出现在常量池的解释上。
- `dup`/`swap`/`pop` 是最常用的栈整形指令，平坦化代码里会成片出现，靠它们的密度能认出调度器的循环骨架。
- `jump`(0x10) 与 `ifeq`~`iffalse`(0x13–0x18) 的跳转偏移都相对当前指令起点，不是相对下一条，重算时先记当前地址。
- `call`(0x41) 调函数对象，`applytype`(0x53) 做泛型实例化，`Vector.<T>` 在字节码层就体现为一次 `applytype`。
- `newobject`(0x55)/`newarray`(0x56) 建对象与数组字面量，`newactivation`(0x57) 在闭包里捕获当前作用域。
- `dxns`(0x06)/`dxnslate`(0x07) 设置默认 XML 命名空间，Flex 生成的代码里常见，可当编译器来源的旁证。

### 4. 混淆、加密与加载链

- 标识符混淆：类名、包名、方法名被改成 `a`/`b`/`c` 这类单字符，但字符串常量池里的字面量通常还在，靠字符串反查引用点比靠名字猜快得多。
- 字符串加密：常量池里是密文，运行时由 `String.fromCharCode` 拼接、按位异或或 base64 解码还原；在 `pushstring` 附近找循环与 `xor` 就能定位解密器。
- 反射调用：`getDefinitionByName("xxx")` 加 `new` 构造，把类名藏在拼接后的字符串里；静态反编译看不到 `new Foo()`，必须顺着字符串回推。
- 域加载：`ApplicationDomain` 建子域后 `Loader.loadBytes` 载入内存 SWF，父域与子域的同名类互不干扰，形成"壳 + 载荷"两层。
- 解密加载链：外层 `DoABC` 里有一个 `ByteArray` 解密函数，解完直接喂 `loadBytes`；断点打在 `loadBytes` 的入参上，比逆推算法省一个数量级的时间。
- 二次嵌套：内层 SWF 常被压缩后逐字节嵌入，特征是外层常量池里出现 `FWS`/`CWS` 字面量或一段高熵字符串。
- 控制流平坦化：`SecureSWF` 一类工具把方法体拆成基本块 + `while(1)` + `switch(state)` 调度器，特征是单个方法的 `lookupswitch` case 数接近块数。
- 无效指令插入：在不可达路径塞未知 opcode 或错位操作数，反编译器报错退出，而 AVM2 因不执行该分支照常运行；手工反汇编时按控制流剪枝跳过。
- 常量池污染：故意让 `string` 池出现超长重复项或非法 UTF-8，触发工具越界；先用 `abcsump` 做结构校验，能快速分辨"坏"还是"被改"。
- 数值混淆：整数被拆成 `a ^ b` 或多次 `pushint` 加算术，`double` 常量被转成位模式；用常量折叠脚本批量化简，比肉眼逐条跟栈快。
- 死代码与别名：同一逻辑被复制到多个类，只有 `SymbolClass` 指向的那个是活的；先动一遍看实际加载了哪个 `DoABC`，再决定读哪份。
- 反调试：调小 `ScriptLimits`、用 `Capabilities` 探测播放器版本、`try/catch` 包住关键逻辑并检查 `getStackTrace`，一旦判定有调试器就走假分支。
- 字符串拆分：同一明文被拆成多段再拼接，`strings` 里看不到完整关键词；按 `pushstring` 的出现顺序做邻接重建。
- 反射链：`describeType`、`getQualifiedClassName` 从对象反查类名，静态分析只能看到字符串碎片，要一路跟到构造函数。
- 时间与版本门禁：`Capabilities.version`、`getTimer`、`Date` 参与密钥，跑得太快或版本不符就解错，需要打桩固定。
- 多层壳的常见层次：SWF 外皮 → 解密出内层 SWF → 内层再 `loadBytes` 一个只有 ABC 的壳，逐层剥才见真身。
- `ByteArray` 的 `readUTFBytes` 与 `writeByte` 组合是最典型的解密实现，`for` 循环里同时出现这两个调用基本可确认。

### 5. AIR/ANE：安装包与原生扩展

- `.air` 是标准 ZIP，但要求第一个条目是名为 `mimetype`、内容恰为 `application/vnd.adobe.air-application-installer-package+zip` 的未压缩文件；顺序或压缩方式不对，安装器直接拒绝。
- 必备条目：`mimetype`、`META-INF/AIR/application.xml`、`META-INF/AIR/publisherid`，以及签名目录 `META-INF/signatures.xml`；没有签名时以未签名模式运行，功能不受限。
- `application.xml` 的根节点是 `application`，`id`/`version`/`filename` 是应用标识，`initialWindow` 指向 `content`，`content` 的文本就是主 SWF 在包内的相对路径。
- `supportedProfiles` 取值 `desktop`/`mobileDevice`/`extendedMobileDevice`/`tv`；含 `mobileDevice` 的包常把逻辑下沉到 ANE，纯 SWF 反编译只能看到胶水层。
- `initialWindow` 里的 `content`、`systemChrome`、`transparent`、`visible`、`resizable`、`minSize` 决定窗口行为，CTF 里这些字段常被用来藏"输入框尺寸"之类的误导线索。
- 扩展声明 `<extensionID>` 必须与 ANE 内 `catalog.xml` 的 `id` 匹配，否则运行时报"扩展未找到"；这也是判断加载链是否断在此处的最快信号。
- ANE 同样是 ZIP：根有 `mimetype`（`application/vnd.adobe.air.native-extension+zip`）、`META-INF/ANE/extension.xml`、`catalog.xml`，以及按平台分目录的原生库。
- `catalog.xml` 用 `<extension>` + `<platform name="...">` 描述每个平台的 `.dll`/`.so`/`.framework`/`.swc`，路径区分大小写。
- 原生库目录形如 `META-INF/ANE/Android-ARM/`、`META-INF/ANE/iPhone-ARM/`；CTF 里真正的校验常在 `.so` 里，SWF 只是壳。
- AIR 的 `Content-Disposition` 与签名只影响安装校验，不加密内容；去掉签名重打包照样能跑，别把签名保护当成加密。
- `META-INF/AIR/application.xml` 与 `META-INF/ANE/extension.xml` 是两套结构，混用会出现"能解包但装不上"，判据是 `extensionID` 与 `catalog.xml` 是否成套。
- 解包顺序建议：先 `unzip -l` 看条目顺序与 `mimetype` 是否第一，再取 `application.xml` 找主 SWF，最后按需解 ANE 抽原生库。
- `application.xml` 根节点的命名空间带版本号（如 `air/application/32.0`），这个数字直接给出 AIR SDK 版本线索。
- 包内 `assets/` 放图标与内嵌资源，`content` 指向的主 SWF 通常在根目录或 `bin/`，按相对路径直接取即可。
- ANE 里的 `.swc` 是纯 AS3 静态库，解包得到的 `library.swf` 能单独反编译，与原生库无关，别混为一谈。
- `catalog.xml` 的 `<platform name="Android-ARM">` 必须与目录名逐字一致，大小写差一个字符就找不到库。

### 6. 工具路线：反编译、反汇编与动态

- `ffdec`（JPEXS Free Flash Decompiler）是首选：能列标签流、把 ABC 还原成 AS3，也支持导出 `.abc`、`.asasm` 与逐帧截图。
- ffdec 的高级设置里要打开"忽略 ABC 版本"，否则遇到被改过 `abcMajor` 的样本会在加载阶段直接失败，连标签都看不到。
- 解析失败按顺序排查：SWF 头部版本、`DoABC2` 的 name 长度、`method_body` 的 `code_length`、常量池的 u30 边界；这四处覆盖了九成报错。
- `swfdump`/`abcsump`（avmplus 自带）适合交叉验证：前者列标签，后者只解 ABC，输出比 GUI 更接近原始结构。
- `RABCDAsm` 把 ABC 反汇编成可读可改的 `.abc` 文本，改完还能汇编回去；做"改一个常量看行为"的实验时比打补丁快。
- 版本对照：`abcsump` 会打印 ABC 版本与各池计数，与 ffdec 报的数值不一致时，以十六进制手算为准。
- 动态首选 `ruffle`（开源 Flash 模拟器）或独立 `Flash Player projector`；前者跨平台、可开日志，后者兼容性最好但需要旧系统。
- 开 `trace` 输出：在 ruffle 或播放器目录放 `mm.cfg`，设 `TraceOutputFileEnable=1` 与 `ErrorReportingEnable=1`，日志落到 `flashlog.txt`。
- 断点思路：在 `Loader.loadBytes`、`ByteArray.readObject`、`getDefinitionByName`、`System.exit` 上挂钩，比逐条读字节码高效。
- 加密样本的入口不是 `DoABC`，而是它之前那段"取嵌入数据 → 解密 → `loadBytes`"的胶水代码；先定位 `loadBytes` 的调用点再往回推。
- 需要改字节流时优先改常量池字符串（长度不变或同步改 u30）；改代码长度会牵动 `code_length`、异常表与栈深度，容易全线崩。
- 交叉验证：静态反编译出的类名与字符串、`strings` 抽出的明文、动态 `trace` 的日志三方对齐，任一方缺失都说明还有一层壳没剥。
- 批量样本走命令行流水线：`ffdec -dumpSWF` → `abcsump` → `RABCDAsm` 三步，输出落盘后再逐份比对。
- `abcsump` 给池计数、`swfdump -a` 给标签定位，两份输出格式不同，一起看能快速判断错在容器层还是 ABC 层。
- 需要看渲染结果时用 ffdec 的 `-export frame` 把每帧导成图片，取证类题目常靠它找二维码或水印。
- 打开 ruffle 的详细日志，遇到静默失败先找 `VerifyError`；校验失败的位置通常就是被动过手脚的方法体。

## 攻击链与解题流程

### Step 1：判定容器、版本与压缩方式

**目的**：确认样本是 SWF 还是 AIR，拿到真实版本与解压后长度，排除截断与二次封装。
**命令**：`Format-Hex -Path .\chal.swf -Count 16` 看前 8 字节；`python -c "import zlib;d=open('chal.swf','rb').read();print(d[:4],len(zlib.decompress(d[8:])))"` 校验 `CWS`。
**失败分支**：zlib 报 `incorrect header check`，说明不是 `CWS` 或流被改过，改用 ffdec 直接打开；仍失败则按 `ZWS` 试 LZMA，或用 `binwalk` 找内层完整 SWF 重新起头。

### Step 2：列标签流，定位 ABC 与入口类

**目的**：把所有 `DoABC`/`DoABC2`、`SymbolClass`、`ScriptLimits` 的偏移与长度列出来，形成一张表。
**命令**：`swfdump -D -a chal.swf > tags.txt`，再 `Select-String -Path tags.txt -Pattern 'DoABC|SymbolClass|ScriptLimits'`。
**失败分支**：没有 `DoABC` 只有 `DoAction`，说明是 AVM1 老样本，改走 `flasm -d` 反汇编动作块；标签长度错乱则按 u16 头部重新手工切分。

### Step 3：反编译 ABC，找输入点与校验分支

**目的**：把 ABC 还原成可读 AS3，定位事件监听、文本输入与失败分支。
**命令**：`ffdec -export script -out out chal.swf`，再 `rg -n "addEventListener|Keyboard|TextField|if \(" out`。
**失败分支**：导出目录为空或只有单字符类名，回到 Step 2 核对 `DoABC` 数量与顺序；解析报错就换 `abcsump` 单独解 ABC，先分清是工具问题还是样本问题。

### Step 4：剥字符串加密与域加载壳

**目的**：拿到真正参与比较的明文常量，并把内层载荷从内存里取出来。
**命令**：对 `pushstring` 附近的密文做异或爆破 `python -c "..." `；或在 ruffle 里开 `trace`，观察 `loadBytes` 前后的 `ByteArray.length`。
**失败分支**：解密依赖时间或随机数时，固定 `Math.random` 或直接 patch 返回常量；载荷只在内存生成时，改用 AVM2 调试钩子 dump `ByteArray`。

### Step 5：复现校验并求输入

**目的**：把还原出的算法用脚本重写，反推输入或写出等价 keygen。
**命令**：`python solve.py` 输出候选值，再与原样本（或重打包版本）比对是否被接受。
**失败分支**：候选被拒，先确认比较发生在 `coerce` 之前还是之后（字符串 vs 字节数组），再核对大小端与填充；仍不对就回 Step 3 找第二处校验。

## 常见变体与绕过

- **AVM1 老壳**：外层是 `DoAction` 的 AVM1 代码，用 `loadMovieNum` 载入内层 SWF；判据是标签流里没有 `DoABC` 却有 `DoAction`。
- **双 ABC 覆盖**：两个 `DoABC` 定义同名类，后一个覆盖前一个，只看第一个会读错逻辑；判据是 `SymbolClass` 绑定的名字与后一个 `DoABC2` 的 name 一致。
- **ABC 整体加密**：`DoABC` 的载荷被异或或换表，ffdec 报常量池越界；判据是 `abcMajor` 读出天文数字或各池计数全部为 0。
- **按帧解密**：每帧 `ENTER_FRAME` 解一段字节码再 `loadBytes`，静态只有空壳；判据是 `frameCount` 远大于 1 而 `DoABC` 很小。
- **反射式入口**：`SymbolClass` 绑定的类构造里只有 `getDefinitionByName`，真逻辑在另一个域；判据是字符串池里有可疑类名而类表里没有。
- **ANE 下沉**：SWF 只做 UI，校验在 `.so` 里通过扩展接口回调；判据是 `catalog.xml` 存在且 SWF 引用了对应的 `extensionID`。
- **控制流平坦化**：方法体被 `SecureSWF` 拆成 `switch(state)` 调度器；判据是单方法的 `lookupswitch` case 数超过 20 且变量名全是 `_loc_*`。
- **无效 opcode 陷阱**：不可达分支塞非法 opcode 让反编译器崩溃；判据是 ffdec 在固定偏移报错而播放器运行正常。

## 工具与脚本模板

    - `ffdec`：JPEXS 反编译器，`-export script` 导 AS3、`-dumpSWF` 列标签，版本问题先在设置里开"忽略 ABC 版本"。
    - `swfdump`：avmplus 的标签流 dumper，`-D` 打头部、`-a` 打 ABC 摘要，适合与 GUI 结果交叉验证。
    - `abcsump`：只解 ABC，打印版本与各常量池计数，报错位置比 GUI 精确，定位结构错位首选。
    - `RABCDAsm`：`abcrex` 解包、`abcdis` 反汇编、`abcex` 汇编回写，适合"改常量再跑"的实验。
    - `flasm`：AVM1 动作块反汇编与汇编，`-d` 输出可读动作列表，老样本必备。
    - `ruffle`：开源 Flash 模拟器，可开 `trace` 与日志，跨平台，配合 `mm.cfg` 抓运行时输出。
    - `7z`/`unzip`：处理 `CWS`/`ZWS` 与 `.air`/`.ane`，`unzip -l` 先看条目顺序与 `mimetype` 是否第一。
    - `binwalk`：在嵌套样本里找内层 `FWS`/`CWS` 偏移，配合 `dd` 切出完整 SWF。
    - `CyberChef`：对常量池里的高熵字符串做异或、爆破与编码识别，快速试参数。
    - `python + zlib/lzma`：脚本化解压与重打包，改完内容必须同步回填头部 u32。
    - `xxd`/`Format-Hex`：手工核对 `abcMajor`、`code_length`、`method_body` 边界，报错定位的最后一招。

一段直接列 `DoABC` 的小脚本：

```python
import struct, zlib, sys
d = open(sys.argv[1], "rb").read()
sig, ver = d[:3], d[3]
body = zlib.decompress(d[8:]) if sig == b"CWS" else d[8:]
i, out = 0, []
while i + 2 <= len(body):
    h = struct.unpack("<H", body[i:i+2])[0]; code, n = h >> 6, h & 0x3F; i += 2
    if n == 0x3F: n = struct.unpack("<I", body[i:i+4])[0]; i += 4
    if code in (82, 72): out.append((code, i, n))
    i += n
print(sig, ver, len(body), out)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| ffdec 一打开就报 ABC 越界 | 头部版本被改低，工具按旧版规则解析 | 回填真实 SWF 版本，或开"忽略 ABC 版本" |
| 标签流解析到一半错位 | `length` 低 6 位为 0x3F 时漏读 u32 扩展长度 | 按 u16 高 10 位/低 6 位重切，未知标签按长度跳过 |
| 反编译出满屏单字符类名 | 标识符混淆，但字符串池仍是明文 | 用 `strings` 抽常量池，按字符串反查引用点 |
| `unzip` 解 AIR 报 mimetype 错误 | `mimetype` 不是第一条或用了压缩存储 | 用 `-mx0` 重打包，确保首条且不压缩 |
| 改完字节码运行就崩 | `code_length`、异常表、`max_stack` 未同步 | 只改等长常量池字符串；改代码长度必须重算全部边界 |
| 动态跑 `trace` 没有输出 | `mm.cfg` 路径不对或缺少调试标签 | 确认日志目标位置，必要时补 `EnableDebugger2` 标签 |

- 验证：解压后长度与头部 u32 一致，且 `swfdump` 能把标签流走到文件尾不报错。
- 验证：`DoABC` 的 `abcMajor`/`abcMinor` 与 `abcsump` 输出一致，各常量池计数手算能对上。
- 验证：反编译出的入口类名与 `SymbolClass` 绑定名一致，且该类确有可执行的 `init`。
- 验证：还原出的明文常量能在 `strings` 或 `trace` 日志里复现，而不是只存在于反编译文本中。
- 验证：解出的候选输入能被原样本稳定接受，换一次运行环境结果不变。

## 进阶方向

- AVM2 的 verify 阶段与解释执行边界：什么条件下走 JIT、什么条件下退回解释，直接决定断点是否命中。
- `ApplicationDomain` 的继承链与类覆盖规则，如何构造"父域可见、子域不可见"的加载顺序来藏类。
- `SecureSWF` 平坦化后的自动化还原：state 变量的编号规律与 case 排序是否可逆，能否用符号执行还原。
- 内存中 SWF 的 dump 与重建：解密后 `ByteArray` 的头部修复、长度回填与内层 `DoABC` 的再提取。
- ANE 原生库的逆向接口：扩展参数的封送格式，以及 C++ 侧校验点与 SWF 侧回调的对应关系。
- AVM1 与 AVM2 混合样本的调用边界：`ExternalInterface`、`loadMovie` 在两个虚拟机之间的可见性。
- ABC 版本演进（SWF 43 / AIR 32）新增 opcode 与旧反编译器的兼容矩阵，如何用最小样本探边界。
- 用 Ruffle 的 AVM2 实现做差分测试：同一 ABC 在官方播放器与开源实现下的行为差异，往往就是题目的坑点。

## 参考来源

- Adobe《SWF File Format Specification》（v19 及后续各版）
- Adobe《ActionScript Virtual Machine 2 Overview》
- Adobe《AVM2 Instruction Set》（avmplus 内置文档）
- Adobe《AIR Application Packaging and Signing》技术说明
- JPEXS Free Flash Decompiler 项目文档与命令行说明
- avmplus 项目自带的 `swfdump`、`abcsump` 工具说明
