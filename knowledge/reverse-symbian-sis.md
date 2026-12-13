---
title: "CTF Reverse - Symbian SIS/SISX：安装包结构与 E32 映像还原"
categories: ["reverse"]
topics:
  - "SIS 头与文件记录结构"
  - "SISX 的 PKG 与内容索引"
  - "E32Image 头部与压缩标志"
  - "Carbide/IDA 下的 ARM 代码还原"
signals:
  - "文件头出现字符串 SIS 或 0x10000419 的 UID 值"
  - "SISX 内出现 0x7A 21 1D 5B 之类的 ZIP 结构或 contents.xml"
  - "识别到 E32Image 魔数 0x1000007A 或 .app/.dll 文件"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Symbian SIS/SISX：安装包结构与 E32 映像还原

> **适用版本**：Symbian OS 6.1–9.5 的 SIS（60/62/65 头）与 Symbian^3/Anna/Belle 的 SISX（70/72 头）；E32Image 的 HeaderFormat 0/1
> **最后更新**：2026-12-10
> **覆盖**：SISHeader 与文件记录表、多语言字符串表与条件安装、SISX 索引与签名段、E32Image 头与压缩类型、导入桩与 CleanupStack 惯用法、从拆包到反编译的最小流程
> **参考**：Symbian OS 安装包格式规范（SIS/SISX）、E32Image 头定义与装载器文档、Symbian OS Internals 的进程与 DLL 装载章节、ARMv5/v6 指令集参考手册、unSIS 与 siscontents 的实现说明、Ghidra 自定义加载器脚本示例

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

拿到 `.sis` / `.sisx` 先别急着丢 binwalk：Symbian 安装包是**记录式容器**而不是归档格式，魔数库对它几乎无效，按偏移手工切才是正路。建议按下面的顺序判读，先分层再动手。

- 前 4 字节为 `19 40 00 10`（小端 `0x10000419`）说明是 SIS；前 4 字节为 `7A 00 00 10` 说明外层早被拆过，当前文件已经是 E32Image，直接从映像层开始。
- 文件里能搜到可打印的 `SIS` 与成串 `0x1000xxxx` UID，属于 SIS 系；搜到 `PKG`、`contents.xml` 片段或尾部大段 DER 证书，属于 SISX 系。
- 解出的 `.app` / `.dll` / `.pyd` / `.exe` 全是 E32Image，头 4 字节固定 `7A 00 00 10`，靠 `Uid2` 区分可执行还是动态库。
- 出现 `0x100039CE` 基本可判定为可执行映像（EXE 与 APP 共用），出现 `0x10000079` 则是 DLL/PYD 形态。
- 若 `7z l` 能直接列出目录树，说明外层是 ZIP 伪装或内嵌了未压缩包，先解一层再看真实头，别在 ZIP 上套 SIS 的解析器。
- 头部 `uid4` 只是版本号，不要拿它当格式判据；真正决定解析分支的是 `uid1` 与 SISX 的索引魔数。

成员常见组合是"主程序 `.app` + 资源 `.rsc` + 若干 `.dll` + `.mif` 图标"，缺 `.rsc` 时程序仍能跑但界面全空，说明你漏了一条记录。
`fileSize` 全为 0 的成员通常是占位或目录语义，不要当成空文件直接跳过，它的名字往往就是线索。

看到 `0x10000419` 说明是 SIS 容器，下一步查 `fileCount` 与 `filePtr` 定位文件记录数组。
看到 `0x7A21D5B` 或 `contents.xml` 说明是 SISX，下一步查头部给出的文件表偏移与每条记录的压缩标志，不要套用 SIS 的 12 字节步进。
看到 `0x1000007A` 说明已到 E32Image 层，下一步读 `Uid2`、`Uid3` 与 `CompressionType`，决定直接建段还是先解压。

## 核心知识点

### 1. SISHeader 与文件记录：一切都是偏移

SIS 没有中央目录，只有一条从头部指向记录表、再从记录表指向数据的偏移链，任何一处算错后面全部错位。

- `uid1 = 0x10000419` 是 SIS 容器标识，四个字节落盘为 `19 40 00 10`，也是最可靠的入口判据。
- `uid2 = 0x1000006D` 表示"SIS 文件"这一类型；`uid3 = 0x10003A12` 是安装包自身类型；`uid4` 存放版本，低 16 位为主版本。
- `fileCount` 是 `UINT16`，**包含头部自身指出的那条记录**，因此循环必须从索引 0 开始，不能跳过第一条。
- `filePtr` 指向文件记录数组首地址，`fileDataPtr` 指向实际数据区起点；两者都是相对文件开头的绝对偏移。
- 每条记录由三个 `UINT32` 组成（12 字节）：`fileType`、`fileSize`、`filePtr`；`fileType = 0` 表示 SIS 头自身，`1` 表示普通文件，其余值留给内部段（条件、厂商、签名等）。
- 文件名不是内联的，而是记录里存一份字符串索引，去字符串表取；字符串表本身也在记录链里，形如 `SISString`。
- `SISString` 是 `UINT32 length` 加 UTF-16LE 数据，**length 是字符数不是字节数**，所以数据长度要乘 2，长度字段本身也不含在 length 内。
- 多语言版本里，字符串按语言数组下标分开存放，索引 0 通常是中性/英语，中文往往在后面的语言槽位。
- 结构体本身按 4 字节对齐，但字符串数据紧跟着长度，不做对齐填充，所以下一个字段可能出现在奇数偏移上，读的时候不要假设对齐。
- 记录里的 `filePtr` 是相对文件开头的绝对偏移，不是相对记录表或数据区的偏移；把两种语义混用是切片错位最常见的原因。
- 若头部 `uid2` / `uid3` 与预期不符，先别改解析器，核对是不是拿到了 SISX 或已被改头的包。

按这个模型写切片脚本，只要 `filePtr + fileSize` 不超过文件长度，基本能一次切干净；切出来的 `.app` 才是真正要分析的代码载体。

### 2. 语言表、条件安装与厂商字段

SIS 把"给哪台设备装什么"编码进了记录类型里，这部分是 CTF 里最容易被忽略的藏宝点。

- 语言表在头部扩展区：`UINT16 count` 紧跟 `count` 个 `UINT16` 语言 ID；SIS 60 只有单语言，SIS 6.1 之后才出现真正的多语言头。
- `SISSupportedLanguage` 数组决定字符串表的下标顺序，解析文本前必须先读它，否则会把德语当成英语、把整段 UTF-16 读成乱码。
- 条件安装记录（`SISInstallRequirement`）携带依赖 SID、版本区间与安装类型，安装器按当前设备择一执行；CTF 里常被用来藏"只在特定机型上解出的文件"。
- 厂商记录（Vendor）保存厂商名与厂商 UID，很多时候是题目唯一的提示来源，值得原样 dump 出来看。
- 同一路径可能出现多条记录：不同语言不同内容、不同依赖不同 payload，必须全部提取并逐一比较，只取第一条会漏。
- 语言字符串按"先长度后数据"顺序排列、无终止符，因此遍历时必须逐条推进，不能靠 `\0` 找边界。
- 记录表与数据区是两个独立区域，中间可能夹着未使用的填充；不要把 `fileDataPtr` 当成"数据按记录顺序紧排"的证据。
- 条件记录里可能出现嵌套依赖（A 依赖 B、B 又依赖 C），遍历时必须防环，否则会在同一记录上死循环。
- 若包内有多个同名 `.app`，用 `fileSize` 与 `Uid3` 双重比对；体积相同也可能是两份不同编译产物，SID 才是身份判据。
- 安装类型字段区分"必须装 / 可选装 / 仅升级"，`仅升级` 这一类常被用来藏与主体不同的 payload。

这类包的正确做法是先把所有记录（含条件与厂商记录）全量导出成清单，再按 `fileType` 与路径做透视，最后才决定分析哪个 payload。

### 3. SISX：索引、内嵌 PKG 与签名段

SISX 是 Symbian 9 之后的新容器，结构比 SIS 规整，但多出了签名与压缩两层，直接用 SIS 解析器会读出一堆垃圾。

- 头部 4 字节是索引魔数，文献常记作 `0x7A21D5B`，实际落盘受版本与端序影响，形如 `7A 21 xx xx`；务必先用十六进制查看器确认，再写死比较。
- 头部给出四个 UID、校验和、文件表偏移与条目数、签名段偏移与长度；先把这几个数读出来，后面所有定位都靠它们。
- 文件表每条记录包含 `fileSize`、`filePtr`、`compressionType` 与原文件名引用；`compressionType = 0` 未压缩，`1` 是 DEFLATE。
- DEFLATE 载荷是**无 zlib 头**的裸流，解压时窗口参数取 `-15`；同时喂 zlib 头和裸流是新手最常见的解法。
- 部分发行链会在 SISX 里嵌入 PKG 脚本与 `contents.xml` 风格清单，用来描述安装顺序与目标路径；直接读清单比硬啃二进制快得多。
- 签名与证书链位于文件尾部，偏移由头部给出；CTF 一般不校验签名，但尾部缺失意味着文件被截断，此时以头部声明的长度为准则。
- SISX 的文件名可能是路径而非纯文件名，导出时要清理分隔符，否则会写出目录穿越的路径。
- 索引魔数之后通常还有一段未文档化的填充，长度随版本变化，不要假设文件表紧跟魔数。
- 头部校验和覆盖索引区，CTF 里可以把它当成"文件是否被改过"的快速判据：重算出对不上就说明有人动过文件表。
- 条目数可能与实际文件数不一致（存在空洞项），遍历时以"偏移为 0 或越界"作为终止条件比死磕计数更稳。
- 同一个 SISX 内可能混着未压缩与 DEFLATE 两种条目，必须逐条看 `compressionType`，整包统一解压必然崩。

判断路线：先确认是 SIS 还是 SISX，再决定用 12 字节步进还是用头部声明偏移；两者混用必然错位。

### 4. E32Image 头：类型、SID 与压缩标志

到这一层才是真正的代码，头部字段不多，但每一个都直接决定后面能不能反编译。

```
Uid1             0x1000007A  映像魔数
Uid2             0x100039CE  EXE/APP；0x10000079 为 DLL/PYD
Uid3             SID         身份锚点
HeaderFormat     0/1         旧头 / E32ImageHeaderV
CompressionType  0/1/2       无 / DEFLATE / BytePair
ImportAddressTable / ExportDir  相对偏移 + 条目数
```

- `Uid2` 决定映像类型，`.app` 在文件系统上表现为 DLL，所以它带的是 `0x10000079` 而不是可执行类型，这一点最容易误判。
- `Uid3` 是 SID，动态库的身份；`AppDllUid` 必须返回与它相同的值，否则装载器直接拒绝加载。
- `HeaderFormat` 为 0 是旧头（S60v2 及以前），为 1 或更高时要按扩展头解析，多出异常描述符、模块版本等字段，字段偏移会整体后移。
- `CompressionType = 1` 表示 code 段整体 DEFLATE 压缩，解压后长度必须等于 `CodeSize`；对不上说明窗口参数或起始偏移错了。
- `CompressionType = 2` 是 BytePair 压缩，需要专门解压器，遇到时优先找现成工具而不是手写。
- 导入地址表与导出目录给的是相对头起点的偏移加条目数，不是绝对地址；建段时要用映像基址去加。
- 导出表按序号排列，app DLL 的第 1 项通常是 `AppDllUid`，是恢复符号时最好的起点。
- `Uid4` 只是版本，不参与分支判断；但被改过的 `Uid4` 常与"同一 SID 两个版本"的题目设定同时出现。
- 头部的校验和字段覆盖范围随 `HeaderFormat` 变化，旧头只校验部分字段，不要因为它通过就认定文件未被改动。
- `BssSize` 不是文件内容而是装载时清零的区段，切片时若把它算进长度会凭空多出一段。

头部读对之后，"解压 → 按 codeSize 切片 → 以 codeAddress 建段"三步就能得到可反汇编的裸代码。

### 5. ARM 代码还原：导入桩、运行时与两阶段构造

Symbian 二进制是 ARMv5/v6 的常规产物，麻烦不在指令集，而在它把大量逻辑藏进了桩和惯用法里。

- 导入函数不是直接调用，而是先 `BL` 到一小段桩，桩体是 `LDR PC, [PC, #-4]` 加一个字面量槽；这个槽就是导入地址表项，静态分析时把桩重命名为 `__imp_xxx`。
- 识别桩有个快速判据：连续多条 `LDR PC, [PC, #-4]` 密集排列，且字面量都指向同一片数据区，那一片基本就是 IAT。
- `__aeabi_*` 是编译器运行时，常见 `__aeabi_memcpy`、`__aeabi_memclr`、`__aeabi_uidiv`、`__aeabi_ldivmod`；先把它们标出来能砍掉大量样板。
- `NewL` / `NewLC` 是两阶段构造的入口，真正初始化在 `ConstructL`；`NewLC` 会额外把对象压进清理栈。
- `CleanupStack::PushL` 与 `PopAndDestroy` 成对出现，异常路径上的 `Pop` 是判断"这块代码是否可能抛异常"的强信号。
- `E32Main` 是进程入口，EXE 头里给了入口偏移，导出表里通常也能找到同名符号，两边交叉验证最稳。
- `AppDllUid` 只有一个返回 `TUid` 的极短函数体，汇编层看就是 `LDR R0, =0x...` 加 `BX LR`，搜这个模式能直接定位。
- 字符串定位优先于逻辑定位：Symbian 的 `.rsc` 与代码里都有大量可读文本，先从提示语反查引用点，比从入口逐层跟快得多。
- `ARM` 与 `Thumb` 混编时同一条 `BL` 的编码不同，反汇编前先确认目标地址最低位的状态位，否则会把 Thumb 代码解成乱码。
- 导出表里除 `AppDllUid` 之外的序号顺序由链接脚本决定，不要假设与头文件里的声明顺序一致。
- 若映像带异常展开表，可以从表项反推函数边界，比靠 `PUSH {R4, LR}` 猜函数起点更准。

拿到 `AppDllUid` 与 `E32Main` 两个锚点后，再用导入桩调用点（如文件读写、注册表、加密 API）画出调用图，主线就出来了。

### 6. 工具路线与最小工作流

工具链不需要多，关键是每一步都有可验证的中间产物，出错时能回退到上一层。

- 拆包层：`siscontents` 与 `sisunpack` 覆盖绝大多数 SIS，`unSIS` 适合对照实现自己写脚本；SISX 则优先看有没有 `contents.xml` 可直接读。
- 映像层：`E32ImageParser` 能读头、按 `CompressionType` 解压并导出 code/data 段；没有现成工具时用 Python 加 `zlib` 二十行能写完。
- 反编译层：IDA 选 ARM Little-endian、手动建段并设置 `codeAddress` 为基址；Ghidra 则写脚本按头字段建 memory block。
- 交叉验证层：`arm-none-eabi-objdump` 对同一段裸代码反汇编，和 IDA 结果对比，能快速发现基址或 Thumb 位错。
- 最小流程是四步：拆包拿到 `.app` → 读 E32 头确认 `Uid2`/`Uid3`/`CompressionType` → 解压并按 `codeSize` 切片 → 以 `codeAddress` 建段后定位 `AppDllUid` 与 `E32Main`。
- 每一步都留一份中间文件与长度校验值，后面出错时能立刻判断是"切错了"还是"解压错了"。
- 若目标是校验逻辑而非完整逆向，直接在解压出的裸代码里搜常量（SID、密钥、字符串），命中后只反汇编命中点周围，效率最高。
- 全流程固化成一条脚本：输入原始包，输出 `code.bin` 与一份清单（每层的偏移、长度、`Uid3`、`CompressionType`、`codeAddress`）。
- 清单至少要能让人不开图形界面就复现：任何一步的输入偏移都应来自清单而不是脚本里的字面量。
- 失败时按层回退：反汇编不对回建段查基址，解压长度不对回压缩层查窗口参数，条目错位回记录表查步进。
- 有多份样本时先批量 triage：按 `Uid3` 分组，组内按 `CodeSize` 排序，尺寸或 SID 异常的那份通常就是题目目标。

## 攻击链与解题流程

### Step 1：判定容器层与版本

**目的**：确定当前文件是 SIS、SISX 还是已经是 E32Image，避免用错解析器。
**命令**：
    xxd -l 64 target.sis
    python -c "import struct;print(hex(struct.unpack_from('<I',open('target.sis','rb').read(),0)[0]))"
**失败分支**：首 4 字节既不是 `0x10000419` 也不是 `0x1000007A`，先试 `7z l` 判断是否 ZIP 伪装；仍不行就用 `grep -abo` 搜 `SIS`/`PKG` 定位真实起点，从该偏移重新开头解析。

### Step 2：导出 SIS/SISX 文件表

**目的**：把容器里的每个成员按偏移与长度切出来，形成可复核的文件清单。
**命令**：
    python slice_sis.py target.sis out/
    ls -l out/ | sort -k5 -n
**失败分支**：条目数对但文件名乱码，说明字符串表下标读错，回退去读语言表；条目数明显偏大，说明 `fileCount` 被改过或把扩展记录当成文件记录，改用"读满 `fileCount` 或遇到非法 `fileType` 即停"的双条件。

### Step 3：提取并解压 E32Image

**目的**：把 `.app`/`.dll` 还原成未压缩的 code 段与 data 段。
**命令**：
    python e32.py out/app.bin --dump-code code.bin
    python -c "import zlib;print(len(zlib.decompressobj(-15).decompress(open('code.bin','rb').read())))"
**失败分支**：解压抛 `invalid distance` 或长度对不上 `CodeSize`，先确认是否 `CompressionType=0`（那就根本不用解），再确认是否把头部当成了数据；长度差 1–2 字节时检查是否存在对齐填充。

### Step 4：建段、修导入桩

**目的**：让反汇编器把裸代码当成正确基址上的 ARM 代码，并把桩还原成导入符号。
**命令**：
    ida64 -A -parm "base=0x80000000" code.bin
    objdump -D -b binary -m arm -M force-thumb code.bin | head -40
**失败分支**：反汇编全是 `DCB`，多半是基址或 Thumb 位错，用 `codeAddress` 重设；桩指向一片零区，说明 IAT 未被填充，只能按桩序号手工命名。

### Step 5：定位校验逻辑并验证

**目的**：找到密钥/SID/校验分支，并证明结论与二进制一致。
**命令**：
    python -c "import re;d=open('code.bin','rb').read();print([hex(m.start()) for m in re.finditer(b'\x01\x00\xa0\xe3',d)][:10])"
**失败分支**：找不到 `AppDllUid` 特征，说明提取的是另一个同名 DLL，回到 Step 2 比对所有同名成员；找到校验点但逻辑不通，检查是否存在两阶段构造导致的实际初始化在 `ConstructL`。

## 常见变体与绕过

- **单语言 SIS 60 头**：头部没有语言数组，字符串表只有一个槽位；判据是 `fileCount` 之后紧跟字符串指针而非 `UINT16` 计数。
- **多语言 SIS 6.1 头**：头部多出语言数组与扩展字段，同一路径有多份文本；判据是字符串区出现成对的 UTF-16 且首字符为 `0x00`（拉丁字母高位）。
- **SISX 带签名**：尾部有大段 DER 证书链，文件表偏移仍由头部给出；判据是尾部出现 `30 82` 开头的 ASN.1 序列。
- **未压缩 E32**：`CompressionType = 0`，code 段直接可用；判据是解压后长度恰好等于 `CodeSize` 且首条指令可读。
- **BytePair 压缩 E32**：`CompressionType = 2`，zlib 解不动；判据是解压首字节即报错且头部字段为 2。
- **嵌套安装包**：SIS 内又套一个 `.sis`，外层 `fileType` 为普通文件但内容仍是 `19 40 00 10`；判据是切出的成员首 4 字节又是 SIS 魔数。
- **扩展名伪装**：`.sisx` 实际是 ZIP、`.app` 实际是 SIS；判据只看首 4 字节，不看扩展名。
- **头部被篡改**：`uid4` 改版本、`fileCount` 改小以藏文件；判据是按声明条目读完后仍有大段未解释数据。

## 工具与脚本模板

- `xxd` / 十六进制编辑器：前 64 字节确认 UID 与版本，先分清 SIS / SISX / E32 三层。
- `siscontents`：SIS 解包主力，按记录表导出全部文件并保留原始偏移。
- `sisunpack`：老 SIS（S60v2）友好，能直接吐出 `.app` 与 `.rsc`。
- `unSIS`：跨平台实现，适合对照记录表解析逻辑自己改写。
- `E32ImageParser`：读 E32 头、按 `CompressionType` 解压并 dump code/data 段。
- `7z` / `binwalk`：只在怀疑外层是 ZIP 或内嵌固件时用，Symbian 原生格式它们解不动。
- `zlib.decompressobj(-15)`：处理无头 DEFLATE，E32 与 SISX 通用，窗口参数必须为负。
- IDA Pro（ARM Little-endian）：手动建段、设基址、批量重命名导入桩。
- Ghidra 自定义加载脚本：没有现成加载器时按头字段建 memory block 并标注入口。
- `arm-none-eabi-objdump`：对裸代码反汇编，与 IDA 结果交叉验证基址是否正确。
- `diff` / `cmp`：比对两个同名变体，快速定位被改动的字节。
- `strings -el`：按 UTF-16LE 抽字符串，正好对上 `SISString` 的编码，比默认 `strings` 命中的多。

```
import struct, sys
b = open(sys.argv[1], "rb").read()
uid1, uid2, uid3, uid4, n, fptr, dptr = struct.unpack_from("<IIIIHHH", b, 0)
assert uid1 == 0x10000419, "not a SIS"
off = fptr
for i in range(n):
    ftype, fsize, foff = struct.unpack_from("<III", b, off)
    if ftype == 1 and foff + fsize <= len(b):
        open("out_%03d.bin" % i, "wb").write(b[foff:foff + fsize])
    off += 12
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解出的文件名是乱码 | 把 `SISString` 的 `length` 当字节数 | `length` 是 UTF-16 字符数，字节数要乘 2 |
| 第二条记录起全部错位 | 忽略了 `fileCount` 含头部自身那条记录 | 从索引 0 开始按 12 字节步进，先看 `fileType` 再决定是否导出 |
| raw inflate 报 `invalid distance` | 用了 zlib 默认窗口或把头部当数据 | 用 `wbits=-15`，并从 `filePtr` 之后而不是文件开头起步 |
| IDA 里全是 `DCB` 无法反汇编 | 只按文件偏移建段，没设 `codeAddress` | 以头里的 `codeAddress` 为基址建段后再反汇编 |
| `AppDllUid` 返回值对不上 `Uid3` | `Uid3` 被改过，或提取到另一个同名 DLL | 交叉核对导出表第 1 项与头部 `Uid3`，并比对所有同名成员 |
| SISX 打开后立刻 EOF | 文件被截断，签名段缺失 | 用头部声明的尾部偏移与真实文件长度比对，判断是否只拿到前段 |

- 验证：所有切片满足 `filePtr + fileSize <= 文件长度`，且按记录顺序拼回去能覆盖数据区主体。
- 验证：E32 解压后长度恰好等于 `CodeSize`（若含 data 段则再核对 `DataSize`）。
- 验证：IDA 中第一个导入桩应为 `LDR PC, [PC, #-4]` 模式，否则基址或 Thumb 位错。
- 验证：`AppDllUid` 返回的 `TUid` 与头部 `Uid3` 完全相等。
- 验证：重新执行一遍切片脚本，两次输出哈希一致，排除脚本里的顺序依赖。

## 进阶方向

- SISX 头部索引魔数之后的填充区长度随版本变化，如何用校验和字段反推真实文件表起点？
- BytePair 压缩（`CompressionType = 2`）的解压表如何从映像里自举获得，能否不依赖外部工具复原？
- 条件安装记录里的版本区间与依赖 SID，能否构造出"只在特定设备解出 payload"的完整推理链？
- Symbian 的导出表按序号排列，如何从 `AppDllUid` 出发批量恢复其余导出符号并映射回调用点？
- 两阶段构造在异常路径上的清理栈行为，能否用来判定某段代码是否可达？
- 签名段的证书链虽不校验，其公钥与厂商字段是否能作为题目线索关联到具体 SDK 版本？
- 若目标是攻击面分析，导入桩中哪些 API（文件、注册表、网络）构成最可信的污点源？
- 厂商 UID 与签名公钥的对应关系能否用来做样本归因，把同一作者的多道题串成一条线？

## 参考来源

- Symbian OS 安装包格式规范（SIS 与 SISX 头部、记录表与签名段）
- E32Image 头定义与 Symbian 装载器文档（`E32ImageHeader`、`E32ImageHeaderV`）
- Symbian OS Internals 中关于进程、DLL 装载与清理栈的章节
- ARMv5/v6 指令集参考手册（`BL` 立即数范围与 `LDR PC, [PC, #-4]` 桩模式）
- unSIS 与 siscontents 的实现说明（记录表遍历与字符串表解码）
- Ghidra 自定义加载器脚本示例（按头字段建立 memory block）
