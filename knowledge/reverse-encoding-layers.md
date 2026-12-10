---
title: "CTF Reverse - 多层编码与压缩壳：识别顺序与剥离路线"
categories: ["reverse"]
topics:
  - "编码链识别"
  - "压缩容器魔数"
  - "壳特征与 OEP"
  - "自动剥离串联"
signals:
  - "解出的数据以 1F 8B（gzip）或 78 9C（zlib）开头"
  - "字符串里出现 ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  - ".rdata 里有非 ASCII 但长度规整的块"
  - "节名是 UPX0/UPX1、.aspack、.nsp0/.nsp1、PELOCKnt"
  - "入口点落在最后一个节且该节可写可执行"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 多层编码与压缩壳：识别顺序与剥离路线

> **适用版本**：UPX 4.2，binwalk 3.x，Detect It Easy 3.1，rizin 0.7，Python 3.12（base64/zlib/lzma/bz2）
> **最后更新**：2026-12-10
> **覆盖**：从产物形态反推编码顺序、压缩容器魔数、UPX 与 ASPack/Themida 特征、从静态解压到内存 dump 修复的完整剥离路线
> **参考**：gzip RFC 1952，zlib RFC 1950/1952，UPX 官方手册，binwalk 文档，Scylla 与 CyberChef 项目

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

**信号一：解出的数据以 `1F 8B` 或 `78 9C` 开头。** CTF reverse 里“flag 被 base64→hex→xor→gzip 套娃”的题，外层通常靠前十几个字节就能判定，先定外层再谈逆算法，能省掉一半无效爆破。取前 32 字节做十六进制对照：`1F 8B 08` 是 gzip，`78 01/5E/9C/DA` 是 zlib，`42 5A 68` 是 bzip2，`FD 37 7A 58 5A 00` 是 xz。判不准时先 `binwalk` 扫签名、再 `die` 看熵，两步交叉验证。

**信号二：字符串里出现完整 Base64 字母表。** 完整出现 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/` 这 64 个可打印字符，说明程序带了一张编码表，或嵌了一段编码后的常量。此时先统计字符集与长度：长度是 4 的倍数、末尾可能带 `=`，才按 Base64 处理；长度是 8 的倍数且只含 `A-Z2-7`，则是 Base32。若字符集几乎覆盖全部可打印字符且含标点，优先怀疑 Base85 而不是自定义表。

**信号三：`.rdata` 或 `.rodata` 里有非 ASCII 但长度规整的块。** 长度规整指块长是 16/32/64 的倍数，或按 76/64/32 字符一行整齐排列，这类块通常是嵌入的密文、压缩流或替换表。用 `rizin -zz` 或 `strings -n 8` 把可打印串按长度排序，再用 `objdump -s -j .rdata` 看它的邻居是否紧跟一张 64 字节的表。表与数据同节且相距固定，几乎可以确定是“先解表、再解码”。

**信号四：节名与入口点异常。** 节名为 `UPX0/UPX1`、`.aspack`、`.nsp0/.nsp1`、`PELOCKnt` 时直接按对应壳处理；更通用的判据是入口点落在最后一个节、该节的 `Characteristics` 同时含写与执行位，且该节虚拟大小远大于原始大小。再看导入表：只剩 `LoadLibrary`/`GetProcAddress`/`VirtualProtect` 三五个函数，说明真正的 API 是壳运行时填的。

---

## 核心知识点

### 1. 编码识别顺序

从产物形态反推，而不是从题目描述猜。判定顺序固定为：先看头部是否能命中压缩魔数，再看整体是否可打印并落在某个编码字符集内，最后才用熵区分“高熵密文”和“已压缩数据”。

四种形态对应四条路：可打印且字符集受限 → 编码；高熵且有 magic → 压缩；高熵无 magic 且长度是块长整数倍 → 分组加密；低熵但字节值集中 → 单字节 xor 或替换表。题目写的“base64→hex→xor→gzip”是加密方向的套娃顺序，剥离时必须反向走：编码 → 加密 → 压缩。

长度是最好用的交叉验证：Base64 解码后长度约为原来的 3/4，hex 精确减半，Base32 约为 5/8。任何一层解完长度对不上，就说明这一层判断错了，立即回退换候选，不要硬着头皮往下解。

熵的粗算用 `collections.Counter` 即可，不必上工具：压缩/加密数据通常 >7.2 bit/byte，自然语言 4.0–4.8，Base64 文本约 6.0，hex 文本约 4.0。熵只能辅助，不能单独定案，因为短块的统计噪声很大。

    head = data[:32]
    printable = sum(32 <= b < 127 for b in head) / len(head)
    # printable > 0.9 且字符集受限 -> 编码
    # printable < 0.3 且命中 magic -> 压缩
    # printable < 0.3 且无 magic, len % 16 == 0 -> 可能是 AES

### 2. 常见编码特征

Base64 标准表为 `A-Z a-z 0-9 + /`，填充 `=`，合法长度必为 4 的倍数；URL-safe 变体把 `+/` 换成 `-_`，解之前先做 `translate`。无填充时长度模 4 余 2 或 3，补 `=` 即可，但补错会静默产出垃圾，务必校验解码结果的可打印率。

Base32 用 `A-Z 2-7`，长度是 8 的倍数，填充只可能是 1、3、4、6 个 `=`；它比 Base64 更常出现在“只有大写和数字”的题面里。Base85 长度是 5 的倍数，字符集覆盖大量标点，ascii85 还常带 `<~ ~>` 包裹；看到满屏标点先试 Base85，别急着写自定义表。

hex 只含 `[0-9a-fA-F]` 且长度为偶数，注意 `0x` 前缀、空格与换行分隔三种写法。Base58 排除了 `0OIl+/`，长度不规整；UTF-16LE 的判据是 `xxd -g1` 里奇数偏移几乎全为 `00`，UTF-16BE 则是偶数偏移全 `00`，两者混淆会得到“看起来像乱码的乱码”。

rot13 与凯撒只动字母、保留大小写与非字母字符，用字母频率或直接枚举 26 个位移即可，不需要复杂工具。自定义替换表是标准表的置换：从二进制里抠出 64 字节常量，与标准表逐位比对，用 `bytes.maketrans` 把密文字符映射回标准表，再走标准解码。

判据汇总：先算字符集，再算长度约束，最后看解码结果的可打印率；三者一致才认定这一层，任何一项矛盾都视为误判。

### 3. 压缩容器识别

| 容器 | 头部字节 | 关键判据 |
| --- | --- | --- |
| gzip | `1F 8B 08` | FLG 在偏移 3，MTIME 在 4–7，OS 在 9 |
| zlib | `78 01/5E/9C/DA` | `(CMF<<8 \| FLG) % 31 == 0` |
| bzip2 | `42 5A 68` | 第 4 字节是块大小 `1`–`9` |
| xz | `FD 37 7A 58 5A 00` | 固定 6 字节签名 |
| lzma alone | 首字节常见 `5D` | 5 字节 props 后跟 8 字节原始长度 |
| zip | `50 4B 03 04` | 结尾另有 `50 4B 05 06` |
| 7z | `37 7A BC AF 27 1C` | 固定 6 字节签名 |
| zstd | `28 B5 2F FD` | 帧头魔数 |

zlib 头的校验很硬：CMF 低 4 位是压缩方法（8 表示 deflate），`(CMF*256+FLG) % 31` 必须为 0，不满足就是伪造头或根本不是 zlib。FLG 的 FDICT 位为 1 时，头后紧跟 4 字节字典 ID，缺字典会直接报错，这类题要去二进制里找 `inflateSetDictionary` 的调用点。

raw deflate 没有头，是“解不开但确实是压缩数据”的典型：拿候选数据直接 `zlib.decompressobj(-15)`，能吐出合理长度就算命中。注意 `-15` 是负数窗口，误写成 `15` 会被当成带 zlib 头的数据而报 `incorrect header check`。

gzip 的 FLG 位决定头后是否还有 FEXTRA、FNAME、FCOMMENT、FHCRC；带 FNAME 的样本用 `file` 看会显示原始文件名，这本身就是题目线索。多成员 gzip（一个文件里拼接多段）必须循环解到输入耗尽，只解一次会漏掉后半段。

### 4. 常见壳与定位

UPX 的指纹是节内容里的 `UPX!` 四字节和 `UPX0/UPX1` 节名：`UPX0` 的 `SizeOfRawData` 为 0 而虚拟大小很大，`UPX1` 存放压缩数据与解压 stub。`upx -d` 覆盖 2.x–4.x，失败多数是魔数被改或 stub 被替换，把 `UPX!` 改回去、并用对应版本重试往往就能解开。

手工脱 UPX 的入口是 `pushad`（`60`）到 `popad`（`61`）的窗口：在入口处对 ESP 下硬件写断点，运行到断点后单步，`popad` 之后紧跟的那条 `jmp`/`call` 目标就是 OEP。

ASPack 的节名是 `.aspack`/`.adata`，PECompact 是 `.pec`/`PEC2`，NsPack 是 `.nsp0/.nsp1/.nsp2`（`.nsp0` 同样 rawsize 为 0），PELOCK 的节名直接是 `PELOCKnt`。这些壳的导入表都只剩三五个加载器函数，可以据此与普通程序区分。

Themida/WinLicense 会把代码虚拟化，节名常被改成随机串，静态反编译基本无解，只能到内存里 dump 再修 IAT。ELF 侧的 UPX 在节头里留 `UPX!`，`readelf -S` 能看到异常大的 `PT_LOAD`，入口落在最后一个可写可执行段。

判据统一为三条：节熵 >7.2、入口节 W+X、导入表条目极少；三者同时成立就按加壳处理，先脱壳再谈算法。

版本与构建方式也会挡路：`upx -l` 能读出版本与压缩算法，`die` 的 packer 签名会直接给壳名与语言。若节名正常但 EP 依旧跳进一段解码循环，那是自定义 stub，按“读 `.rdata` 常量 + 找解压调用”处理，不要浪费时间对节名。

### 5. 剥离路线

优先级是静态优于动态：`upx -d` 能解就不动态，`binwalk -eM` 能切就不手工。静态失败再上调试器，因为动态 dump 一定伴随 IAT 修复，成本高且容易漏节。

动态到 OEP 的标准流程是：在入口下断，找 `pushad/popad` 配对或 `VirtualProtect` 调用，落到 OEP 后 dump 整个镜像而不是单个节。Linux 下用 `starti` 停在入口，再 `dump memory` 或直接用 `gdb` 跟到 `__libc_start_main` 的调用者。

dump 必须修复才可运行：Scylla 重建 IAT、修正 `SizeOfImage`、按节表重新对齐 `PointerToRawData`，并把 OEP 写回可选头。修完用 `die` 复验不再识别为壳、`strings` 能看到明文串，才算脱干净。

dump 的完整性也要检查：壳常把真实 payload 放在最后一个节或 overlay，只 dump 到 `SizeOfImage` 会切掉尾部数据。用 `die` 看节表的 raw 偏移与文件长度是否一致，不一致就把尾部一并取回。

编码层要在脱壳之后处理。壳里的字符串是加密的，先解编码只会得到一堆噪声，顺序错了会浪费大量时间。

### 6. 自动化串联

写一个“猜编码”循环：每层候选写成独立探测器，返回解码结果或 `None`，主循环取第一个成功者，并打印层号、名字、输入输出长度与熵。顺序上把 gzip/zlib/xz 这类带 magic 的探测器排在 base64/hex 之前，避免把压缩数据的偶然可打印片段误判成编码。

三重刹车必须同时存在：深度上限 12、输出长度下限 8 字节、可打印率下限（解完全不可打印且熵 >7.5 即判为加密并停止）。缺任何一条都会陷入“无限解码直到长度归零”的陷阱。

```python
def peel(data, depth=12):
    for _ in range(depth):
        for name, fn in PROBES:
            out = fn(data)
            if out and out != data and len(out) >= 8:
                print(name, len(data), len(out), out[:16].hex())
                data = out
                break
        else:
            return data
    return data
```

---

## 攻击链与解题流程

### Step 1：判定外层形态

**目的**：在写任何脚本前确定第一层是编码、压缩还是加密，避免方向性错误。
**命令**：`file sample && xxd -l 32 sample && binwalk sample && diec sample`
**失败分支**：`file` 只报 `data` 且 `binwalk` 无签名时，改看熵与长度对齐；仍无结论就按“自定义表 + 单字节 xor”处理，先找常量表。

### Step 2：静态剥离压缩壳

**目的**：拿到未加壳的原始镜像，让后续字符串与反编译有意义。
**命令**：`upx -d sample -o unpacked && upx -d --force unpacked`，ELF 用 `upx -d ./a.out`
**失败分支**：报 `not packed by UPX` 说明魔数被改，搜索 `UPX!` 还原 4 字节；报版本不支持则换对应版本 upx 或手工按 `pushad` 窗口脱。

### Step 3：动态到 OEP 并 dump

**目的**：壳无法静态还原时，从内存里取出已解压的镜像。
**命令**：x64dbg 断在入口 → 对 ESP 下硬件写断点 → 运行至 `popad` 后的 `jmp` → Scylla dump 并修复 IAT
**失败分支**：断点不命中说明壳用了异常分发或 `VirtualProtect` 重定位，改在 `VirtualProtect` 返回处下断；dump 后跑不起来就回 Scylla 重建 IAT 与节对齐。

### Step 4：逐层解编码

**目的**：按“编码 → 加密 → 压缩”的反向顺序把套娃剥到明文。
**命令**：`python peel.py flag.bin`，或 CyberChef 的 Magic 先跑一遍看候选链
**失败分支**：某层解出全不可打印时不要继续，回到 Step 1 重新判形态；怀疑换表就把标准表与样本里的 64 字节常量做 `maketrans` 比对。

### Step 5：验证与固化

**目的**：确认结果不是“看起来像 flag 的垃圾”，并把过程固化成可复现脚本。
**命令**：校验 `flag{` 前后缀、长度、字符集，再用脚本从原始附件一次性跑到明文
**失败分支**：能出 flag 但脚本不可复现，说明中间有手工修补（改字节、跳校验），把修补点写成断言并在脚本里重放。

---

## 常见变体与绕过

- **魔数被改的 UPX**：`UPX!` 被替换成任意 4 字节，`upx -d` 直接拒绝；用 `grep -abo 'UPX!'` 找不到时按节名 `UPX0/UPX1` 定位，改回魔数再解。
- **高版本或改过的 stub**：`upx -d` 报 `CantUnpackException`，换 3.x/4.x 对应版本，或用 `--force` 跳过版本校验；仍失败就手工脱。
- **自定义 stub 加加密 payload**：壳自己实现解压，`.rdata` 里既有压缩流又有 xor key；先定位 key 的引用点，静态解密后再 `binwalk -eM`。
- **多层嵌套容器**：zip 里套 gzip、gzip 里套 base64 文本；用循环剥到 `file` 稳定输出文本为止，别假设只有两层。
- **字节序颠倒**：UTF-16BE 与 UTF-16LE 混淆，`00` 落在偶数位还是奇数位决定要不要整体交换；必要时先 `bytes[1::2] + bytes[0::2]` 重排。
- **换表 Base64**：字母表被打乱，标准解码得到乱码；从二进制抠出 64 字节表，与标准表对齐后用 `maketrans` 还原。
- **编码后再加密**：base64 外层下是 AES 密文，key 硬编码在 `.rdata`；先识别外层是编码，剥掉后按块长与熵转加密路线。
- **overlay 附加数据**：真实 payload 贴在 PE 末尾而不是节内，`binwalk` 能扫到但反编译器看不到；按文件尾偏移手工切出再处理。

---

## 工具与脚本模板

先跑一遍静态指纹，四条命令覆盖绝大多数外层判定：

    file sample
    xxd -l 64 sample
    binwalk -eM sample
    diec sample

壳的判定与剥离：

    upx -d sample -o unpacked
    upx -l sample                 # 列出版本与格式
    rizin -zz unpacked            # 扫全文件字符串
    readelf -lS ./a.out | grep -i upx

Python 侧的解压入口，按 magic 分派：

    import gzip, zlib, lzma, bz2
    raw = open("blob.bin", "rb").read()
    if raw[:2] == b"\x1f\x8b": out = gzip.decompress(raw)
    elif raw[:3] == b"BZh":    out = bz2.decompress(raw)
    elif raw[:6] == b"\xfd7zXZ\x00": out = lzma.decompress(raw)
    else: out = zlib.decompressobj(-15).decompress(raw)   # raw deflate

探测器骨架，新增一层只需往列表里加函数：

    PROBES = [
        ("gzip", lambda d: gzip.decompress(d) if d[:2] == b"\x1f\x8b" else None),
        ("zlib", lambda d: zlib.decompress(d) if d[:1] == b"\x78" else None),
        ("b64",  lambda d: base64.b64decode(d, validate=True)),
        ("hex",  lambda d: bytes.fromhex(d.decode())),
    ]

CyberChef 的 Magic 适合快速试链，但它的“智能”会掩盖顺序错误；用它的输出当假设，最终仍要落到自己的脚本里复现。

`binwalk -e` 依赖外部解压器且会对每个签名都尝试提取，`-eM` 会递归扫提取产物；输出文件名带偏移，按偏移排序就是剥离顺序。只想知道有没有压缩流而不想落盘时用 `binwalk -z`，先判定再动手，能少制造一堆垃圾文件。

---

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `upx -d` 报 not packed by UPX | `UPX!` 魔数或版本字段被改 | 搜节名定位后还原 4 字节，或换对应版本重试 |
| 解 base64 得到乱码 | 换表，或这层根本不是 base64 | 抠出 64 字节表比对，并用长度模 4 复核 |
| zlib 报 incorrect header check | 无头数据被当成带 zlib 头 | 改用 `decompressobj(-15)` 走 raw deflate |
| dump 出的程序无法启动 | IAT 未重建或节未对齐 | Scylla 修复 IAT、`SizeOfImage` 与节表 |
| binwalk 只报签名不落地 | 大小为 0 或熵扫描误报 | 加 `-eM`，仍失败就按偏移手工切 |
| 解出满屏 `00` 交错 | 误把 UTF-16 当单字节 | 看 `00` 落在奇数位还是偶数位再重排 |

---

## 进阶方向

- 自实现壳（stub 带反调试、CRC 自校验）——先 patch 校验再脱，顺序反了会被反复踢出。
- 代码虚拟化壳的字节码还原：抓 handler 表，按 dispatch 模式重建语义。
- 多架构 ELF 的 UPX 变体：MIPS/ARM 上 `pushad` 不存在，OEP 定位要改看 `PT_LOAD` 与栈帧。
- 用符号执行（angr/Triton）自动走过解压 stub，避免手工单步。
- 把“猜编码 + 脱壳 + 修复”串成一条流水线，输入附件直接输出候选明文与置信度。
- 结合 Detect It Easy 的签名库自建规则，把新壳特征沉淀成可复用指纹。

---

## 参考来源

- gzip 文件格式规范（RFC 1952），含 FLG 位与可选头的完整定义。
- zlib 压缩数据格式规范（RFC 1950），含 CMF/FLG 校验与字典机制。
- UPX 官方文档与源码中的 `p_info`/`UPX!` 结构定义。
- binwalk 项目文档，签名扫描与 `-e` 提取的行为说明。
- Detect It Easy 与 Scylla 项目文档，熵判定与 IAT 重建流程。
- 《Practical Malware Analysis》中关于 packer、OEP 与内存 dump 的章节。
