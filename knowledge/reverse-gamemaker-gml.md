---
title: "CTF Reverse - GameMaker 与 GML：data.win 字节码还原"
categories: ["reverse"]
topics:
  - "data.win 的 FORM 容器与 chunk 布局"
  - "STRG/TXTR/VAR 与资源表结构"
  - "GML 字节码（CODE）的指令编码与栈机"
  - "版本差异：Undertale 时代与 2022+ 的 chunk 变化"
  - "从字节码到可读逻辑：反编译器与手工还原"
signals:
  - "文件以 'FORM' 开头且含 'GEN8' 或 'GMS2'"
  - "出现 data.win / game.ios / game.unx 文件名"
  - "字符串里有 gml_Object_ 或 gml_Script_ 前缀"
  - "GEN8 首 4 字节右移 8 位落在 12–17 的 WAD 版本号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - GameMaker 与 GML：data.win 字节码还原

> **适用版本**：GameMaker Studio 1.4（WAD 14，Undertale 一代）、GMS2.0–2.3.x、2022.x–2024.x、2026.1
> **最后更新**：2026-12-10
> **覆盖**：FORM/chunk 容器、GEN8 版本判定、STRG/VARI/FUNC/TXTR 资源表、两代 CODE 布局、GML 指令与栈机、反编译与手工还原
> **参考**：UndertaleModTool 及其 Wiki 勘误页、libgm（Rust）源码、XentaxWiki DAT/WIN 词条、GameMaker 官方手册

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

**信号：文件头是 `FORM` 而不是 `MZ`**。`data.win` 不是 PE，`file` 往往只吐出 `data` 或 `IFF`；用 `xxd -l 16` 看到 `46 4F 52 4D` 后紧跟一个等于「文件长度减 8」的 u32，基本可以确诊为 GameMaker 数据文件。

**信号：chunk 标签成串出现**。`strings -n 4` 能刷出 `GEN8`、`OPTN`、`STRG`、`TXTR`、`CODE`、`VARI`、`FUNC`，它们按固定顺序排列，第一块几乎总是 `GEN8`；标签全是大写四字母且互不重复。

**信号：mangled 名字泄漏逻辑归属**。字符串池里出现 `gml_Object_obj_door_Step_0`、`gml_Script_scr_check`，GMS2.3 之后还有 `gml_GlobalScript_init`，名字本身就把「对象事件 / 脚本」的对应关系写在脸上。

**判读：CODE 为空即走 YYC**。`CODE`、`VARI`、`FUNC` 三块同时缺失或长度被清零，说明游戏用 YoYo Compiler 编译成了原生代码，GML 已不在数据文件里，取证要转向随附可执行体。

**判读：WAD 版本决定解析器分支**。`GEN8` 首个 u32 右移 8 位得 12–17；低于 15 与不低于 15 的 CODE 布局、opcode 表完全不同，版本判错会得到「看起来合理但语义错位」的反编译结果。

**判读：跨平台同名不同壳**。Windows 是 `data.win`，Linux 是 `game.unx`，iOS 是 `game.ios`，Android 打包成 APK 内的 `game.droid`，四者格式一致，可直接互换解析器。

---

## 核心知识点

### 1. FORM 容器与 chunk 表布局

整个文件是 IFF 风格的四层结构：魔数 → 总长 → 若干 chunk → 结束。前 8 字节固定为 4 字节 ASCII `FORM` 加 4 字节 u32；这个 u32 不是负载长度，而是「文件总长减 8」，解析器通常直接拿它校验文件是否被截断或补过尾巴。

```text
偏移 0x00   46 4F 52 4D              "FORM"
偏移 0x04   ?? ?? ?? ??              文件总长 - 8（小端 u32）
偏移 0x08   47 45 4E 38  ?? ?? ?? ??  "GEN8" + 本块长度
偏移 0x10   ...                        chunk 负载
偏移 0x??   4F 50 54 4E  ...          "OPTN"
```

每个 chunk 的头部只有 8 字节：4 字节标签 + 4 字节 u32 负载长度，长度**不含**头部，且通常按 4 字节向上补齐。chunk 之间没有全局索引表，只能顺序走完，所以手工分析的第一步永远是先把 chunk 表打出来。

`STRG`、`GEN8`、`OPTN` 三块强制存在，缺任意一个都可以判为损坏或被魔改。其余 chunk 的出现与否直接编码了版本信息：`TGIN` 出现即 ≥2.2.1，`FEAT` 出现即 ≥2022.8，`PSEM`/`PSYS` 出现即 ≥2023.2，`UILR` 出现即 ≥2024.13。

读取顺序有硬依赖：`STRG` 必须最先解析，因为几乎所有名字字段都是指向它的索引；`VARI`/`FUNC` 必须早于 `CODE`，否则指令流里的变量与函数引用无法回填；`TPAG` 必须早于 `SPRT`/`BGND`/`FONT`/`EMBI`/`OPTN`。

文件尾部有时还残留全零填充，或打包器追加的校验数据。`FORM` 里的长度与实际文件大小对不上时，分别用这两个数字各走一遍 chunk 链，以能完整走到最后一块的那个为准。

### 2. GEN8 头、WAD 版本与 chunk 顺序

`GEN8` 是全局信息块，版本判定全部从这里出发。负载开头是一个 u32，右移 8 位得到 WAD 版本号（12–17），低字节是调试器标志；随后是指向 `STRG` 的游戏名与配置名索引、游戏 GUID，再往后偏移约 44 字节处是 IDE 版本四元组（major.minor.release.build）。Undertale 一代是 WAD 14 配 IDE 1.0.x；GMS2 之后 IDE 版本普遍被写成 2.0.0.0，2022+ 的版本只能靠 chunk 存在性与字段形态反推。

几个稳定可用的判据：

- WAD < 15：`CODE` 里指令紧跟每个条目的元数据；变量表每条 12 字节。
- WAD ≥ 15：指令流集中前置，条目用相对偏移指回去；变量表每条 20 字节，多出 `variable_type` 与 `variable_id`。
- ≥ 2.0.6：`TXTR` 条目多出 mipmap 层级字段，`LANG` chunk 首次出现。
- ≥ 2022.3：`TXTR` 条目多出纹理块字节数，纹理可能是 BZip2+QOI 而不是 PNG。
- ≥ 2022.9：`TXTR` 条目多出宽、高、组内索引三个 u32。
- ≥ 2024.14：GMAC 会把未使用资源在指针列表里的槽位写成 0，指针列表允许有空洞。

WAD 12–14 是「Undertale 时代」：chunk 只有十来块，没有 `GLOB`、`EMBI`、`FEAT`，opcode 还是老编码。WAD 15/16 对应 GMS2 早期到 2.3.x，opcode 已换成新表。再往后配 2022+ 的 IDE，chunk 数量涨到三十块上下，`FEDS`、`ACRV`、`SEQN`、`TAGS`、`PSEM`、`PSYS`、`UILR` 陆续加入。

紧跟 `GEN8` 的通常是 `OPTN`（全局选项：窗口尺寸、帧率、纹理组、碰撞掩码等）。`OPTN` 的字段也在漂移，2022.x 之后多出几组资源索引，读错一个字段会连带后面三个一起错位，所以它只在版本确认之后才解。

`Debugger` 标志位值得单独记录：开发版一般保留 `gml_Object_*` 全名，发行版可能在打包阶段剥离脚本名，此时只能靠 `CODE` 条目的出现顺序与 `OBJT` 的事件表对齐来推断哪个条目对应哪个事件。

### 3. STRG 字符串池与 VARI/FUNC 资源表

`STRG` 的结构最朴素也最容易被误读：一个 u32 计数，紧跟 count 个 u32 指针，每个指针指向「u32 长度 + 字节内容 + 一个 0 字节」，长度不含结尾 NUL。GMS2.3 起每条字符串起始位置前要按 4 字节对齐，整块结束时按 0x80 对齐——对齐位置算错，后面所有指针跟着错位。

另一个高频坑是：字符串池里的**顺序**不是逻辑顺序。`gml_Object_*` 与 `gml_Script_*` 混排在一起，真正的归属关系要看 `CODE` 条目名与 `SCPT`/`OBJT` 里的索引，不能靠字符串相邻来猜。

`VARI` 是变量名表，每条记录包含 name 字符串索引、`variable_type`（normal/instance/global/local/builtin 等）、`variable_id`、occurrence 计数、首个 occurrence 位置。关键在于 occurrence 链：链中每个 u32 指向下一次出现的位置（相对本字段 +4 的偏移，掩码 `0x07FF_FFFF`），而链尾那个 u32 存的不是偏移而是**字符串索引**。

所以同一段指令里 `self.hp` 与 `obj_boss.hp` 指向同一个 `Variable` 条目，具体实例类型全靠 occurrence 表回填。`FUNC` 同理，只是更简单：name 索引 + occurrence 计数 + 首位置，链尾仍存 name 索引。手工还原时若看到 `CALL` 后面那 4 字节解释不通，九成是把「下一 occurrence 偏移」当成了函数索引——它的高 8 位还塞着 ref_type。

`SCPT` 与 `OBJT` 提供「脚本名 / 对象名 → CODE 索引」的映射，GMS2.3 之后的 `gml_GlobalScript_*` 统一走 `SCPT`；`VARI` 里的内建变量（`x`、`y`、`image_index`）则靠 `variable_type=builtin` 与 `variable_id` 区分。

`TXTR` 是纹理页表：指针列表 → 每页元数据 → 指向页数据的指针。页数据首 8 字节就是判型依据：`89 50 4E 47 0D 0A 1A 0A` 是 PNG，`32 7A 6F 71`（"2zoq"，小端存放的 "qoz2"）是 BZip2+QOI，`66 69 6F 71`（"fioq"）是裸 QOI。2022.5 之后 BZip2 变体在头部多一个 u32 原始长度，偏移算错会把整页读成垃圾。

`STRG` 里的空字符串是一条长度为 0 的合法记录，不少解析器把它当成「名字不存在」，结果所有指向它的字段都显示为空。GMS2 中 `""` 是正常资源，不能拿 0 当哨兵值。

`VARI` 的 `variable_type` 决定 `POP` 的写回语义：`instance` 要先解析实例 id，`global` 直接写全局表，`builtin` 由运行时自己维护。把 `global` 当 `instance` 处理，反编译结果里所有 `global.*` 都会变成访问某个不存在的对象。

`FUNC` 还有一处误导：内建函数（`draw_text`、`string_length`）与用户脚本共用一张名字表，判断是否内建要看它有没有对应的 `CODE` 条目——没有 `CODE` 就是内建，名字只用于调试输出。

### 4. CODE chunk 的两代布局

`CODE` 是 GML 的字节码仓库，条目数约等于「所有事件 + 所有脚本」的总和。它有两种物理布局，版本判断错了会直接读崩。

WAD < 15（Undertale 时代）：先一个 u32 计数的指针列表，每个条目紧挨着 `name 索引 + u32 指令字节长度 + 指令流`。长度是字节数而非指令条数，因为 `PUSH` 类指令后面还会跟立即数。

WAD ≥ 15（GMS2 之后）：所有指令流被**集中前置**写在 chunk 前部，条目元数据排在后面，每条变成 `name 索引 + u32 字节长度 + u16 局部变量数 + u16 参数数 + i32 指令相对偏移 + u32 执行入口偏移`。参数数的高位 `0x8000` 是历史遗留标志，掩掉后才是真实参数个数；相对偏移是相对「读完该字段之后的位置」算的，不是 chunk 起点。

还有一个隐蔽差异：WAD ≥ 15 允许「子 code 条目」，多个条目共享同一段指令流（继承或事件别名）。这类条目长度非零但起点指向已有父条目，解析时要先把父条目登记进去，否则同一条指令流会被解两遍。

```text
WAD < 15  : CODE = [count][ptr...]                    每 ptr → name,len,instr...
WAD >= 15 : CODE = [整体指令流][count][ptr...]        每 ptr → name,len,locals,args,off,entry
```

无论哪一代，指令都以 4 字节为基本单位；但遇到 `PUSH Int/Long/Double/Bool` 或 `CALL`，紧跟在 4 字节后还有一个 u32 occurrence 字段，这是长度计算最容易漏掉的 4 字节。

### 5. GML 指令编码与栈机语义

一条指令固定 4 字节，**opcode 在最后一个字节**，前 3 字节是操作数，与 x86 的直觉正好相反。字节 0–1 常作 16 位立即数或实例类型；字节 2 拆成两个 4 位数据类型，低半字节是 type1、高半字节是 type2。类型枚举覆盖 short/int/long/double/bool/string/variable 等，把 type1 与 type2 对调，会让左右操作数互换，`a - b` 静悄悄变成 `b - a`。

```text
byte0 byte1 | byte2 = (type2 << 4) | type1 | opcode
PUSH Int   -> 00 00 [type] C0 | 4 字节立即数 | 4 字节 occurrence
CALL       -> [argc u16] [type=Int] D9 | 4 字节函数 occurrence
B / BT / BF-> [24 位偏移] B6 / B7 / B8
```

WAD ≥ 15 新 opcode 表（十六进制节选）：`0x07 CONV`、`0x08 MUL`、`0x09 DIV`、`0x0A REM`、`0x0B MOD`、`0x0C ADD`、`0x0D SUB`、`0x0E AND`、`0x0F OR`、`0x10 XOR`、`0x11 NEG`、`0x12 NOT`、`0x13 SHL`、`0x14 SHR`、`0x15 SET`（比较）、`0x45 POP`、`0x86 DUP`、`0x9C RET`、`0x9D EXIT`、`0x9E POPZ`、`0xB6 B`、`0xB7 BT`、`0xB8 BF`、`0xBA PUSHENV`、`0xBB POPENV`、`0xC0 PUSH`、`0xC1 PUSHL`、`0xC2 PUSHG`、`0xC3 PUSHV`、`0x84 PUSHI`、`0xD9 CALL`、`0x99 CALLV`、`0xFF BREAK`。

WAD < 15 是另一张表：算术运算整体下移 4（从 `0x04` 起），比较运算 `0x11`–`0x16` 是六个独立 opcode 而不是 `SET` 加比较类型，`POP` 是 `0x41`、`DUP` 是 `0x82`、`B` 是 `0xB7`、`BT` 是 `0xB8`、`BF` 是 `0xB9`、`RET` 是 `0x9D`、`EXIT` 是 `0x9E`、`CALL` 是 `0xDA`。两套表混用的典型症状是 `if` 全变成赋值，或所有二元运算退化成加法。

跳转偏移是 24 位小端；WAD ≥ 15 还用了宽度压缩：若 24 位中的 `0x400000` 置位，则等价于置位 `0x800000`，再从第 23 位做符号扩展得到负数偏移。

`0xFF` 是扩展指令（`BREAK`），第 0–1 字节是有符号 kind：`-1` 数组下标检查、`-2`/`-3` 数组首尾压弹、`-4` 数组容器、`-5` 设 owner、`-6`/`-7` 静态初始化标记、`-8`/`-9` 保存与恢复数组引用、`-10` nullish 判断、`-11` 资源引用（后面还跟一条 `AssetReference`）。GMS2.3 之后大量数组语义藏在这里，漏解会把数组操作误判成普通变量赋值。

运行时是一台纯栈机：`PUSH*` 系列压栈，二元运算隐式弹两个压一个，`POP` 按实例类型与引用类型把栈顶写回变量，`B`/`BT`/`BF` 做无条件与条件跳转，`PUSHENV`/`POPENV` 进出 `with` 作用域。还原逻辑时只要按栈高度做一次数据流追踪，就能把指令序列折成表达式树。

### 6. 从字节码到可读逻辑：反编译器与手工还原

主流路线是 UndertaleModTool：它一次搞定 chunk 解析、指令解码与控制流重建，输出接近原始 GML 的伪代码，并把 `gml_Object_*` 归位到对象事件面板。对付 2022+ 的新 chunk 务必用较新的构建，老版本遇到 `FEAT`、`PSEM`、`UILR` 会直接抛未知 chunk 而中断。

手工还原的路线可以固定成五条：

1. 用 `STRG` 与 `CODE` 条目名建一张「名字 → 指令起点」的表，先确定要啃哪个脚本、哪个事件。
2. 按 4 字节步进解码，把每条指令的 opcode、类型、立即数、occurrence 打成清单，跳转目标单独标注。
3. 以跳转落点为界切基本块，形成块图：`BT`/`BF` 的出边是 `if`，`B` 的回边基本就是循环。
4. 按栈高度做符号执行，把 `PUSH / 运算 / POP` 折叠成表达式；比较后紧跟 `BF` 的模式直接翻译成 `if (!expr)`。
5. 把 `PUSHV + CALL` 的配对还原成内建函数调用（`string_length`、`variable_instance_get` 之类），逻辑到此可读。

反编译结果不能全信的地方有三处：`with` 作用域的恢复（`PUSHENV` 的环境栈常被折叠错）、数组与结构体成员访问（扩展指令语义丢失后看起来像普通赋值）、以及被 GMAC 优化掉的死代码。任何一处可疑，都回到指令清单逐条比对，而不是在伪代码上继续猜。

若 `CODE` 为空则走的是 YYC：GML 先被翻译成 C++ 再编译成原生代码，此时应转向随附可执行体，按常规 x64 逆向思路处理，`gml_Object_*` 这类名字会以符号或调试串形式残留一部分。

---

## 攻击链与解题流程

### Step 1：确认容器与版本

**目的**：在动任何解析器之前先锁定三件事——是不是 GameMaker 数据文件、哪个 WAD 版本、`CODE` 是否为空。
**命令**：`xxd -l 64 data.win`；`strings -n 4 data.win | grep -E '^(GEN8|OPTN|STRG|TXTR|CODE|VARI|FUNC|FEAT|UILR)$' | head`；`python -c "import struct;d=open('data.win','rb').read();print(struct.unpack_from('<I',d,4)[0]+8, len(d))"`
**失败分支**：首 4 字节不是 `FORM` 就换思路（Unity、Godot、RPG Maker 都有各自的容器）；两个长度数字对不上说明文件被截断或尾部追加过数据，先按 FORM 里的长度把尾部切掉再解析。

### Step 2：打出 chunk 表与字符串池

**目的**：得到「chunk 名、文件内偏移、负载长度」三列，并确认 `CODE` 与 `STRG` 是否可解析。
**命令**：用 Python `struct` 写 20 行 walker，从 0x08 起按 `tag + u32 len` 递进并 4 字节对齐；再解 `STRG` 的指针列表，`strings` 交叉验证 `gml_Object_` 命中数。
**失败分支**：走到某块时长度越界或标签变成乱码，通常是漏了 4 字节对齐补齐、或碰上了自定义 loader 魔改的标签名；改用「在预期位置 ±16 字节内暴力搜四字母全大写」兜底。

### Step 3：反编译定位关键事件与脚本

**目的**：把字节码还原成人能读的 GML，找到校验输入、拼接提示串的那段逻辑。
**命令**：`UndertaleModCli dump data.win --output out/`（或 GUI 里直接导出全部 code），再在产物里搜 `keyboard_check`、`string`、`ord`、`string_length` 等常见校验 API。
**失败分支**：导出为空或大量条目报错，说明版本判定错或走了 YYC；先回 Step 1 复核 WAD 号，若确认 YYC 则切换 Ghidra 到原生目标。

### Step 4：指令级核对并抠出期望值

**目的**：当反编译结果可疑（数组访问失真、`with` 折叠错误）时，用原始指令确认比较常量与循环边界。
**命令**：对着 `CODE` 里该条目的字节流，按 4 字节解码打印 `offset / opcode / type1,type2 / imm`，把 `SET` 后紧跟 `BT`/`BF` 的位置与常量池里的立即数全部列出。
**失败分支**：指令流解到一半越界，多半是漏算了 `PUSH Int/Long/Double` 与 `CALL` 尾部那 4 字节；落点不在 4 字节边界上也同样指向长度算错。

### Step 5：复原输入并验证

**目的**：把还原出的约束解成具体输入，证明对整个链路的理解正确。
**命令**：按 Step 4 得到的约束（字符集、长度、逐位比较或异或掩码）写脚本反推；若有原版运行时，改一个常量重打包后跑一遍观察行为变化。
**失败分支**：解出的字符串不通过校验，通常是某个比较的类型被当成 int 而实际是 double，或 `SET` 前少见到一次 `CONV`；回去检查该处是否有隐式类型转换指令。

---

## 常见变体与绕过

1. **YYC 编译（`CODE`/`VARI`/`FUNC` 空）→** 数据文件里没有 GML 了，转原生二进制，优先按 `gml_Object_`、`gml_Script_` 符号与字符串定位，再回到 GML 视角理解调用关系。
2. **纹理外置（`TXTR` 页数据指针为 0）→** 检查同目录下的外部纹理文件，指针为 0 不代表损坏，只是页数据不在数据文件内。
3. **数据文件被加壳（`FORM` 头正常但 chunk 表乱）→** 找解密 stub 或直接运行时内存 dump，把解密后的整块抄下来再离线解析。
4. **GMAC 清空资源槽（2024.14+ 指针列表出现 0）→** 逻辑仍完整保留在 `CODE` 与 `VARI` 里，不要依赖 `SPRT`/`OBJT` 资源表来推断行为。
5. **魔改 chunk 标签（`GEN7`/`GENL` 之类）→** 按长度与位置推断其真实身份，或退化成「只信任 `STRG` 与 `CODE`，其余按偏移扫描」的宽松模式。
6. **版本伪装（IDE 版本被写成 2.0.0.0）→** 完全不信 `GEN8` 的版本串，改用 chunk 存在性（`TGIN`/`FEAT`/`PSEM`/`UILR`）与字段宽度反推。
7. **多平台数据文件混用 →** `data.win` 与 `game.unx` 可能字节级不同（对齐、纹理格式），分开解析，别把两者的偏移表混着用。
8. **指令流被自研混淆（异或或 opcode 置换）→** 统计 opcode 分布，把出现频率最高且落点合法的映射猜成 `PUSH`/`POP`，用「跳转必须落在指令起点」这条约束反解置换表。

---

## 工具与脚本模板

    - `xxd` / ImHex / 010 Editor：看 FORM 头与 chunk 表，按 8 字节步进核对标签与长度
    - `strings -n 4`：刷出 chunk 标签与 `gml_Object_*`、`gml_Script_*`，最快建立全局印象
    - UndertaleModTool（UTMT）：主力 GUI，全量解析、反编译 GML、导出与重打包
    - UndertaleModCli：无头批处理，`dump`/`disassemble` 适合一次性导出上百个 code 条目
    - UndertaleModLib：UTMT 的底层 C# 库，写脚本时直接遍历 code 条目与 occurrence 链
    - libgm（Rust crate）：独立实现，适合交叉验证自研 walker 有没有读偏
    - GMEdit：把导出的 GML 当源码工程打开，跨脚本跳转比读纯文本舒服得多
    - Ghidra / IDA：`CODE` 为空（YYC）时切到原生目标，按常规 x64 流程处理
    - `xdelta3` / `bsdiff`：对比两个版本的数据文件，直接定位被改动的 chunk
    - Python `struct` + 40 行 walker：把 chunk 名、偏移、长度打成表，是后续所有脚本的地基
    - `binwalk` / `foremost`：数据文件里嵌了外部纹理或音频时，先把子文件切出来
    - Frida / 内存 dump：运行时把解密后的数据从堆上抄下来，专治自研加壳

---

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| chunk 表从第二块开始全乱 | 漏了 chunk 负载的 4 字节对齐补齐 | 读长度后向上取整到 4 的倍数再前进 |
| 字符串全成乱码或空串 | 指针基准算成绝对偏移，或漏了 GMS2.3 的 4 字节对齐 | 以 chunk 起点换算，逐条对齐后再读长度 |
| `a - b` 反编译成 `b - a` | 字节 2 的 type1/type2 高低半字节搞反 | 低半字节是右操作数类型，高半字节是左操作数 |
| 所有 `if` 都变成赋值 | 用新 opcode 表去解 WAD 14，`0x15` 被当成 `SET` | 先判 WAD 版本，低于 15 走老表映射 |
| `CALL` 后 4 字节解成非法函数 | 那是 occurrence 偏移而非函数索引，高 8 位是 ref_type | 用 `FUNC` 的 occurrence 链反查并掩掉高位 |
| 指令流解到一半越界 | `PUSH Int/Long/Double` 与 `CALL` 后面还有 4 字节 | 计算条目长度时把这些尾部字段一并计入 |

验证要点：

- 用官方工具跑同一文件，把 chunk 数量、code 条目数、指令总条数与自研脚本对齐，三个数字全中才有资格谈逻辑还原。
- 抽一条语义已知的脚本手工解码前 20 条指令，确认栈高度始终非负，且 `RET` 前恰好剩一个返回值。
- 所有跳转落点必须落在指令起点上（4 字节对齐且在 `[start, start+len)` 内），出现偏移 1–3 字节即说明长度算错。
- 改一个常量重打包再运行，用行为变化反证理解正确——这是唯一能证明还原无误的实验。
- 走 YYC 路线时验证方式换成在原生二进制里找到对应字符串与调用点，而不是继续在数据文件里翻 GML。

---

## 进阶方向

- 自己写一个最小 GML 反编译器：基本块切分 → 栈式符号执行 → 结构化 `if`/`while` 还原，比读别人的实现更快建立直觉。
- 攻关 `with` 作用域与 `PUSHENV`/`POPENV` 的环境栈语义，这是现有反编译器还原度最差的一块。
- 跟进 GMS2.3 之后新增的 `SEQN`/`ACRV`/`PSEM`，这些动画与粒子数据常被用来藏配置或密钥。
- 把 walker 做成可插拔模板：新增未知 chunk 时只写它的长度与对齐规则，不动机器。
- 对比 GMAC（2024.14+）优化前后的同一份数据文件，观察被清空的资源槽如何影响还原结论。
- 研究加载后的内存布局：磁盘格式与运行时结构差异很大，做动态分析需要另一套偏移表。
- 横向对照其他 2D 引擎（Godot PCK、RPG Maker RGSS、Ren'Py RPA），用于识别伪装成 GameMaker 的样本。

---

## 参考来源

- UndertaleModTool 项目仓库及其 Wiki 中关于 data.win 格式与 VM 字节码的勘误页
- libgm：Rust 实现的 GameMaker 数据文件解析库，chunk、CODE、VARI、TXTR 各模块源码注释最详尽
- XentaxWiki 的 GameMaker DAT/WIN 词条，chunk 标签清单的原始出处之一
- GameMaker 官方手册（Manual）中关于 GML 运行时、YYC 编译器与版本历史的章节
- YoYo Games 历年 Release Notes：2.0.6、2.2.1、2.3、2022.x、2023.x、2024.x 的 chunk 变更
- Underminers 社区关于 bytecode version 15/16 与调试信息格式的整理笔记
