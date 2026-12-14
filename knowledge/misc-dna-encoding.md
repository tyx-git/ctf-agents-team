---
title: "CTF Misc - DNA/生物序列编码隐写"
categories: ["misc"]
topics:
  - "碱基到 2 bit 的映射方案"
  - "密码子表与氨基酸层编码"
  - "FASTA/FASTQ/GenBank 格式解析"
  - "反向互补与序列变换"
  - "ORF/重复区/质量值中的隐藏信息"
signals:
  - "附件是 .fasta/.fa/.fastq/.gb 或纯 ACGT 长串"
  - "题目文本出现 A/C/G/T 四种字母且长度是 4 的倍数"
  - "序列首行以 `>` 或 `@` 开头"
  - "出现 ATG 开头、TAA/TAG/TGA 结尾的片段"
  - "题目提到「基因」「密码子」「互补链」「转录」"
  - "字符串里混有 N/R/Y/S/W/K/M 等 IUPAC 简并碱基"
  - "解码后得到可打印 ASCII 但仍有噪声前缀"
  - "附件 FASTQ 的质量行出现异常 ASCII 分布"
load_when: "目标给出生信格式文件或纯碱基序列、需要判断编码方案并还原载荷时加载本文"
---

# CTF Misc - DNA/生物序列编码隐写

> **适用版本**：标准遗传密码表（NCBI Table 1）、IUPAC 核酸简并码、FASTA/FASTQ/GenBank 平面文件格式、Biopython 1.79–1.85
> **最后更新**：2026-12-13
> **覆盖**：碱基到二进制的映射、密码子与氨基酸层、序列格式解析、反向互补、隐藏区定位与解码脚本
> **参考**：NCBI 遗传密码表、Biopython 文档、FASTA/FASTQ 格式规范、seqkit 与 EMBOSS 文档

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

### 判读信号：看到 X 说明 Y

- 看到附件以 `>` 开头、第二行起是纯 ACGT 且每 60/70/80 字符换行，说明是 FASTA，先读 header 找线索（基因名、长度、来源物种）。
- 看到每 4 行一组、`@` 开头、第三行 `+`、第四行是可打印 ASCII，说明是 FASTQ，质量行本身就是一条高熵信道。
- 看到整段只有 ACGT 且长度是 4 的倍数，说明最可能是「2 bit/碱基」方案，4 个碱基正好 1 字节。
- 看到长度是 3 的倍数且存在 ATG…TAA/TAG/TGA 结构，说明是密码子层编码，需要先翻译成氨基酸再读。
- 看到序列里混入 `N`/`R`/`Y`/`S`/`W`/`K`/`M`，说明是 IUPAC 简并码，异常碱基往往就是被改写的位。
- 看到「互补链」「反向互补」字样，说明载荷可能藏在互补序列里，直接 `translate` 成 `ATCG` 映射再解。
- 看到解码结果是可打印字符但夹杂 `\x00`，说明每字节只用了 6 bit（3 碱基→Base64），高 2 位需要另找。
- 看到序列 GC 含量异常偏高或某区段突然变化，说明该区段是被嵌入的载荷，边界即隐写起点。
- 看到题面同时给「序列」和「氨基酸串」，说明是密码子同义替换隐写，比特藏在同义密码子的选择里。
- 看到 `.gb`/`.gbk` 且含 `ORIGIN` 与数字行号，说明是 GenBank 平面文件，序列要从 `ORIGIN` 之后提取并去掉数字与空格。

### 决策：看到 X → 下一步做什么

- 纯 ACGT 且长度 % 4 == 0 → 直接按 `A=00,C=01,G=10,T=11` 解一版，不行再换其余 23 种双射。
- 长度 % 3 == 0 且有 ORF → 先翻译成氨基酸，看单字母串是否像 `flag{`。
- 有 FASTA header → 先看 header 文本本身是否藏 flag（base64/hex/坐标）。
- 有 FASTQ → 把质量行单独抽出来按 ASCII 排序/做直方图，异常字符往往是载荷。
- 序列两端有大量重复 → 重复区是填充，载荷在中间；用 `difflib` 或滑窗熵定位边界。
- 解出乱码 → 试反向互补、试倒序、试三种读框（frame 1/2/3）。
- 密码子同义替换可疑 → 固定翻译结果，比较同义密码子的选择序列，把选择当比特流。
- 有 IUPAC 简并码 → 把非 ACGT 字符当「被修改位」直接提取位置序列。

### 补测清单（按序执行，命中即止）

1. `head -3 文件` 与 `wc -l`：确认格式（FASTA/FASTQ/纯序列）与总长。
2. `grep -o '[ACGT]' | wc -l`：统计碱基总数，看是否能被 4 或 3 整除。
3. `tr -d 'ACGT\n' | fold -w1 | sort -u`：列出所有非 ACGT 字符，有则是 IUPAC 或噪声。
4. 用四种常见映射各解一次，看哪一种输出以 `flag{` 或可读英文开头。
5. 对结果做 `xxd | head`，确认是 ASCII 还是还需要二次解码（base64/hex/gzip）。
6. 若仍无果，取反向互补再全流程跑一遍。

## 核心知识点

### 碱基到二进制的映射

- DNA 四个碱基恰好对应 2 bit：`00/01/10/11`，因此 4 个碱基 = 1 字节，这是绝大多数 CTF DNA 题的基础。
- 最常用映射按字母序：`A=00, C=01, G=10, T=11`；其次是按互补配对：`A=00, T=01, C=10, G=11`（互补碱基只差最低位）。
- 24 种双射都可能出现，遇到乱码不要放弃，写循环遍历全部 24 种映射是标准做法。
- 也有「单碱基 = 1 bit」的退化方案：嘌呤（A/G）= 0、嘧啶（C/T）= 1，信息量减半但更隐蔽。
- 还有「3 碱基 = 6 bit」方案，64 个三联体正好对上 Base64 字母表，解出后需再 base64 解码。
- 混合进制方案：把序列当四进制数，每 4 位转 1 字节，与 2 bit 方案等价但实现上容易把高低位写反。
- 大小端陷阱：`A=00,C=01,G=10,T=11` 下 `ACGT` 是 `00011011` = `0x1B`；若代码按低位先填则得到 `0xD8`，两种都要试。
- 字符集大小不是 4 时（例如只有 A/T），说明是二进制退化方案或经过压缩/加密，先做熵分析再解码。
- 解码前必须去掉换行、空格、数字行号，否则会整体错位。

| 映射 | A | C | G | T | 典型来源 |
| --- | --- | --- | --- | --- | --- |
| 字母序 | 00 | 01 | 10 | 11 | 最常见 |
| 互补分组 | 00 | 10 | 11 | 01 | 生信风格 |
| 反字母序 | 11 | 10 | 01 | 00 | 变体题 |
| 嘌呤/嘧啶 | 0 | 1 | 0 | 1 | 单比特退化 |

```python
import itertools

MAPS = {
    "alpha":  {"A": "00", "C": "01", "G": "10", "T": "11"},
    "comp":   {"A": "00", "T": "01", "C": "10", "G": "11"},
    "rev":    {"T": "00", "G": "01", "C": "10", "A": "11"},
}

def dna_to_bytes(seq, table):
    seq = "".join(c for c in seq.upper() if c in "ACGT")
    bits = "".join(table[c] for c in seq)
    bits = bits[: len(bits) // 8 * 8]                 # 丢弃不足一字节的尾巴
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))

seq = "ACGTACGTGGCC"
for name, table in MAPS.items():
    out = dna_to_bytes(seq, table)
    print(name, out)
```

### 密码子表与氨基酸层

- 64 个三联体编码 20 种氨基酸 + 3 个终止符（`TAA`/`TAG`/`TGA`），起始密码子 `ATG` 同时编码甲硫氨酸。
- NCBI 标准表里 61 个有义密码子存在大量同义（简并），例如亮氨酸 6 个、丝氨酸 6 个、精氨酸 6 个。
- 同义密码子的自由选择正是隐写空间：翻译结果不变，但密码子选择可以承载比特。
- 氨基酸单字母码是 `ACDEFGHIKLMNPQRSTVWY` 共 20 个字母，恰好接近英文文本的字母表，可直接当文本读。
- 读框（frame）有三个：从第 1、2、3 个碱基开始翻译，结果完全不同，必须三个都试。
- 终止符 `*` 不是数据的结束，很多题目在终止符后继续藏内容，别提前截断。
- 线粒体遗传密码与标准表不同（如 `TGA` 编码色氨酸），题目若提到线粒体会导致整表偏移。
- 密码子表查询最容易写错的是 `TGA`：标准表里它是终止符，不是色氨酸。

```python
import itertools

BASES = "TCAG"                     # NCBI 表的碱基顺序
AA = "FFLLSSSSYY**CC*WLLLLPPPPHHQQRRRRIIIMTTTTNNKKSSRRVVVVAAAADDEEGGGG"
CODON = {"".join(t): AA[i] for i, t in enumerate(itertools.product(BASES, repeat=3))}

def translate(seq, frame=0):
    seq = seq.upper()[frame:]
    seq = seq[: len(seq) // 3 * 3]
    return "".join(CODON[seq[i:i + 3]] for i in range(0, len(seq), 3))

print(translate("ATGGCCTAA"))      # M A *
```

### 序列格式：FASTA / FASTQ / GenBank

- FASTA：`>` 开头一行 header，其后序列行可任意换行；header 里的 `ID 描述` 常被塞进 flag 片段或提示。
- FASTQ：每记录固定 4 行——`@ID`、序列、`+`（可重复 ID）、质量串；质量串长度必须等于序列长度。
- 质量值编码 Phred 分数：`Q = -10 log10(p)`，ASCII = `Q + 33`（Sanger/现代 Illumina）或 `Q + 64`（旧 Illumina 1.3–1.7）。
- 质量串是天然的隐蔽信道：正常数据应集中在 `+33`～`+40`，出现 `<33` 或 `>74` 的字符基本就是被人为写入。
- GenBank 平面文件：`LOCUS`/`DEFINITION`/`FEATURES`/`ORIGIN` 四段，序列在 `ORIGIN` 之后，带 6 位数字行号与空格需剥离。
- FASTA 允许多条记录，CTF 里常把载荷分散在多条记录的 header 或序列里，必须按记录合并。
- 文件末尾的 `*` 在蛋白质 FASTA 中表示终止，不是序列字符。
- 解析务必用 `Bio.SeqIO.parse()` 而不是手写正则，换行宽度、大小写、注释行都会让手写解析出错。

```python
from Bio import SeqIO
from Bio.Seq import Seq

# FASTA / FASTQ 通用读法
for rec in SeqIO.parse("data.fasta", "fasta"):
    print(rec.id, len(rec.seq), rec.description[:60])

# 反向互补与翻译
s = Seq("ATGGCCTAAGGT")
print(s.reverse_complement())      # ACCTTAGGCCAT
print(s.translate())               # MA*
```

### 反向互补与序列变换

- 互补规则：`A↔T`、`C↔G`；反向互补 = 先互补再整体倒序，`ATGC` 的反向互补是 `GCAT`。
- 生物上双链 DNA 的两条链互为反向互补，因此同一份信息在另一条链上是「倒序 + 互补」。
- 解题时若正链解不出，反向互补后再解一次是最低成本的一步，必须做。
- 转录：把 `T` 换成 `U` 得到 mRNA；逆转录反向操作，某些题会故意给 mRNA。
- 常见的额外变换：大小写翻转、`ACGT` 与 `TGCA` 全表替换、按密码子位置拆分（第 1/2/3 位各成一路）。
- 按位置拆分（split by position mod 3）是高频考点：三路序列各自再解一次，往往只有一路有内容。
- 序列倒序与反向互补是两种不同操作，题目说「反向」时先按倒序试，再按反向互补试。
- 序列变换后要重新检查长度整除性，倒序不改变长度但会改变读框的对齐。

### 隐藏信息定位

- ORF（开放阅读框）：从 `ATG` 起始到 `TAA`/`TAG`/`TGA` 终止的片段，是密码子层载荷最可能的落点。
- 重复区（`ATATAT...`、`CAGCAGCAG...`）通常是填充，用滑窗熵或游程长度检测即可定位边界。
- 长短不一的多条记录：长度异常的那条最可能带载荷。
- 滑窗 GC 含量突变点即隐写边界，正常基因组 GC 含量平滑变化，嵌入载荷会造成阶跃。
- 质量值异常、header 长度异常、序列中出现非标准字符，都是「被改写」的直接证据。
- 密码子使用偏好：某段序列的同义密码子分布显著偏离全序列，说明该段承载了比特。
- 定位后要按「字节对齐」重新切分：载荷起点若不是 4 的倍数，前面就是填充。
- 密码子使用偏好：真实基因有稳定的同义密码子分布，嵌入随机字节的区段会打破该分布，可用卡方检验定位。

### 编码方案与常见工具

- Biopython：`Bio.SeqIO`（读写格式）、`Bio.Seq`（反向互补/翻译/转录），是通用底盘。
- `seqkit`：命令行处理 FASTA/FASTQ，`seqkit stats` 快速看长度分布、`seqkit grep` 按模式筛记录。
- EMBOSS：`revseq`（反向互补）、`transeq`（翻译）、`getorf`（找 ORF），适合批量处理。
- `dnatool`/在线 DNA 编解码器：把 ASCII 转成 `ACGT`，逆向即可解码，注意其默认映射。
- 自写解码器的价值在于能遍历 24 种映射与 3 个读框，在线工具通常只支持一种。
- 判断映射是否正确的最快方法：解出结果里可打印字符占比 > 90% 即命中。
- 第二个判据：解出的字节里 `{`、`}`、`_` 出现频率异常高，说明载荷就是 flag 格式本身。
- `base64.b64decode` 之前先确认三联体索引表顺序（`A-Za-z0-9+/`），顺序错会让后半段整体错位。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（2bit 碱基映射、NCBI 遗传密码表、IUPAC 简并码的语义）｜L2 实现/库层（Biopython 1.7x 到 1.8x、seqkit、EMBOSS 的接口与默认行为）｜L3 工具/环境层（Python 3.12/3.13 的 wheel、题目镜像里装不装得上生物库）｜L4 题型/出题层（纯 2bit 单层题是否已被 FASTQ 质量行与同义密码子替换这类多层嵌套取代）。
- **L1｜2bit 映射与 24 种双射**：仍然成立。四碱基等于 2 bit、四碱基等于 1 字节是算术事实，A=00 到 T=11 的字母序、以及必须遍历全部 24 种双射的做法不会因为工具升级而改变；判据仍是长度能被 4 整除且某种映射下输出以可打印 ASCII 开头，2024 年的题里它依旧排在第一顺位。
- **L1｜NCBI 标准遗传密码表**：仍然成立。64 个三联体对应 20 种氨基酸加 3 个终止符，TGA 在标准表里是终止、在线粒体表里是色氨酸，这张表 2023 年后没有修订；判据是题面一旦提到线粒体或叶绿体就必须换表，否则整段翻译从第一个 TGA 起全错。
- **L1｜IUPAC 简并码**：仍然成立且用途扩展。N/R/Y/S/W/K/M 的语义自 1984 年没变，现在多了一层用法——把非 ACGT 的位置当成「被改写位」，直接提位置序列当比特流；判据是 `tr -d 'ACGT\n'` 之后剩下的字符集合是不是 IUPAC 的子集。
- **L2｜Biopython 1.78 移除 Bio.Alphabet**：已失效。2021-06 的 1.78 起 `Seq("ACGT", generic_dna)` 直接抛 TypeError，1.79 到 1.85（2023 到 2025）只接受纯字符串，网上大量老 writeup 里的写法在现版本跑不通；改法是把字母表信息丢掉，用 `Seq("ACGT")` 加显式的 `IUPACData` 常量表达约束。
- **L2｜translate 的 cds 参数**：条件可用。默认 `cds=False` 会保留终止符 `*`，长度不是 3 的倍数时只丢尾部并给 BiopythonWarning；`cds=True` 要求合法起始与单一终止，直接喂 CTF 载荷会抛 TranslationError，所以解码脚本一律关掉 cds，别指望默认值兜住。
- **L2｜FASTQ 质量行**：仍然成立。Illumina 1.8+ 固定 Phred+33，质量字符是 33 到 126 的 94 值信道，第四行长度必须等于第二行的序列长度；`Bio.SeqIO.parse(..., "fastq")` 会校验这个约束，手写按 @ 和 + 切分的脚本遇到折行或长度不等会整体错位，2023 年后的题常故意让两者差一个字符。
- **L3｜seqkit 与 EMBOSS**：条件可用。seqkit 2.x（2.6/2.8，2023 到 2024）的 `seq -r -p` 一行做反向互补仍然可用；EMBOSS 6.6 的 revseq 与 transeq 在 Ubuntu 24.04 的仓库里还有，但 transeq 的帧输出格式与 6.0 不同，脚本解析要按 6.6 的头部对齐。
- **L3｜Python 3.13 与生物库 wheel**：窗口收窄。Biopython 直到 1.84/1.85（2024 末到 2025 初）才补齐 3.13 的 wheel，题目镜像若用 3.13 加老版本会 pip 编译失败；纯解码题用标准库 `str.translate` 加手写 64 项密码子表更省事，只在真要 parse 复杂格式时才装 Biopython。
- **L4｜题型重心**：仍然成立。2019 年前后多是「给一段 ACGT 让你猜映射」，2023 年后高频的是 FASTQ 质量行、同义密码子的选择序列、以及 GenBank 注释里的坐标，单层 2bit 已退化为热身题，但仍是判断「这条序列到底是不是编码」的第一道筛子。
- **验证**：先 `python -c "import Bio;print(Bio.__version__)"` 确认版本不低于 1.80，再用 `SeqIO.parse` 读附件并断言第四行长度等于序列长度；最后按字母序映射与反向互补各解一次，输出以 `flag{` 开头才说明接线正确，两条都不对就回到 `tr -d 'ACGT\n'` 数非 ACGT 字符。

## 攻击链与解题流程

### Step 1：识别格式与清洗

**目的**：把原始文件变成一条干净的碱基串，并保留 header 与质量行等旁路信息。
**命令**：`head -5 data.fasta`；`python3 -c "from Bio import SeqIO; r=list(SeqIO.parse('data.fasta','fasta')); print(len(r), [len(x.seq) for x in r])"`。
**失败分支**：若 Biopython 解析报错，说明格式不规范（如 FASTQ 的 `+` 行缺失），改用手工清洗：`grep -v '^[>@+]' | tr -d '0-9 \n'`。

### Step 2：确定编码方案

**目的**：在 24 种映射 × 3 个读框 × 正/反向互补的组合里锁定唯一可行解。
**命令**：写循环遍历映射与方向，`print` 每种组合的前 16 字节，人工看哪一种像明文。
**失败分支**：若全部组合都是乱码，说明不是 2 bit 方案——转 Step 3 试密码子层或 6 bit 方案。

### Step 3：按层解码

**目的**：根据长度整除性选择「4 碱基/字节」「3 碱基/字母」「3 碱基/6bit」中的正确层级。
**命令**：`translate(seq, frame)` 输出氨基酸串；`seq[i:i+3]` 映射到 Base64 索引再 `base64.b64decode`。
**失败分支**：若氨基酸串全是常见字母但拼不成词，说明用错了遗传密码表（试线粒体表）或读框偏移 1。

### Step 4：后处理与二次解码

**目的**：把解码出的字节还原成最终 flag，处理压缩/编码套娃。
**命令**：`python3 solve.py | xxd | head -3`；据 magic 判断是否 `gzip`（`1f 8b`）、`zip`（`PK`）、`base64`。
**失败分支**：若字节流有 `\x00` 夹杂，说明只取了 6 bit，需要从另一路补高位，或改用 8 碱基/6 字节的分组重解。

### Step 5：验证与提交

**目的**：确认解出的明文长度、格式与题目要求一致，排除「看起来像但实际是巧合」。
**命令**：`echo "$FLAG" | grep -E '^flag\{.*\}$'`；再回读原始序列确认载荷区段边界与长度吻合。
**失败分支**：若明文缺尾部，检查是否在终止密码子处提前截断，去掉截断逻辑重跑；若多出垃圾，按可打印字符比例裁剪。

## 常见变体与绕过

- **24 种映射遍历**：同一串碱基换映射得到完全不同字节；判据是某种映射下可打印字符占比 > 90%。
- **反向互补藏信息**：正链是填充、反链才是载荷；判据是正链解码全乱码而反向互补后出现 `flag`。
- **三读框**：载荷从第 2 或第 3 个碱基开始；判据是三种读框只有一种输出完整单词。
- **同义密码子隐写**：翻译结果固定，比特藏在同义选择里；判据是氨基酸串完全相同但密码子分布异常。
- **6 bit/三联体**：3 碱基映射到 Base64 索引；判据是解码结果需要再 base64 才能读。
- **嘌呤/嘧啶单比特**：A/G=0、C/T=1；判据是序列只有两组且长度是 8 的倍数但 2 bit 解码失败。
- **质量行信道**：FASTQ 第四行被改写；判据是质量字符 ASCII 分布出现孤立异常值。
- **header 藏 flag**：序列是幌子，`>` 之后那行才是载荷；判据是 header 里有 base64/hex 特征串。
- **IUPAC 简并位**：用 N/R/Y 标记被修改的位置；判据是非 ACGT 字符出现位置构成规律序列。
- **多记录拼接**：载荷分散在多个 FASTA 记录，需按顺序拼接；判据是单条记录解码都不完整，拼起来才成句。

## 工具与脚本模板

- `Bio.SeqIO.parse(f, "fasta"/"fastq"/"genbank")`：统一读取三种格式，避免手写解析。
- `Bio.Seq.reverse_complement()` / `.translate()` / `.transcribe()`：反向互补、翻译、转录三件套。
- `seqkit stats`：一条命令给出记录数、总长、N50，快速判断数据规模。
- `seqkit grep -s -p "ATG"`：按序列模式筛记录，定位含 ORF 的那条。
- `EMBOSS revseq`：批量反向互补，`revseq -sequence in.fa -outseq out.fa`。
- `EMBOSS getorf`：批量找 ORF，`getorf -sequence in.fa -outseq orf.fa -minsize 30`。
- `EMBOSS transeq`：六读框翻译，`transeq -sequence in.fa -outseq aa.fa -frame 6`。
- `Python itertools.product("ACGT", repeat=3)`：生成 64 个密码子，用于建表或枚举。
- `xxd`/`file`：判断解码结果的真实类型（是否 gzip/zip/png）。
- `z3-solver`：当映射未知且附加约束（如必须是 flag 格式）时，把映射当变量求解。
- `dnatool` 类在线解码器：快速验证常见方案，但只支持默认映射，不能替代自写脚本。
- `tr`/`sed`：清洗换行、数字行号、空格，是最快的前处理。

```python
# deps: 标准库；用途：遍历 24 种映射 × 正反链 × 3 读框，自动挑出最像明文的结果
import itertools

BASES = "ACGT"

def clean(seq):
    return "".join(c for c in seq.upper() if c in "ACGT")

def complement(seq):
    return seq.translate(str.maketrans("ACGT", "TGCA"))

def bits_to_bytes(bits):
    bits = bits[: len(bits) // 8 * 8]
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))

def score(data):
    if not data:
        return 0.0
    printable = sum(32 <= b < 127 for b in data)
    return printable / len(data)

def brute(seq):
    seq = clean(seq)
    hits = []
    for perm in itertools.permutations(BASES):          # 24 种双射
        table = {b: format(i, "02b") for i, b in enumerate(perm)}
        for name, s in (("fwd", seq), ("revcomp", complement(seq)[::-1])):
            for frame in range(4):                      # 4 个偏移，覆盖字节对齐
                data = bits_to_bytes("".join(table[c] for c in s[frame:]))
                if score(data) > 0.9:
                    hits.append((score(data), "".join(perm), name, frame, data[:32]))
    return sorted(hits, reverse=True)

for row in brute(open("data.txt").read())[:5]:
    print(row)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解码全是乱码 | 映射或读框不对 | 遍历 24 种映射 × 4 个偏移 |
| 明文只对前半段 | 序列中有换行/数字未清洗 | 先 `tr -d '0-9 \n'` 再解码 |
| 长度不是 4 的倍数 | 尾部有填充或终止符 `*` | 截到最近的 4 的倍数并记录丢弃位数 |
| 翻译结果全是 `*` | 读框错误或用了反向链 | 换读框，或先反向互补 |
| FASTQ 解析报长度不等 | 质量行被改写导致长度变化 | 按 `+` 行手工切分，逐记录校验 |
| base64 二次解码失败 | 三联体映射未按 Base64 表对齐 | 确认索引顺序是 `A-Z a-z 0-9 + /` |
| 解出的明文像英文但拼不成句 | 高低位顺序反了 | 把每字节比特反转后再解 |

- 验证：解码结果的可打印 ASCII 占比 > 90%，且出现 `flag{`/`ctf{` 之类已知前缀，才算映射正确。
- 验证：反向互补后的解码结果与正向不同，说明两个方向都要试，不能只看一个。
- 验证：清洗后碱基总数能被 4 整除（2 bit 方案）或被 3 整除（密码子方案），否则先找丢失的填充位。
- 验证：翻译出的氨基酸序列若不含量词/`flag` 片段，说明读框或密码子表选错。
- 验证：最终明文长度与题目提示（如「flag 有 32 字节」）一致，才算没有截断。

## 进阶方向

- 统计真实基因组与 CTF 载荷的 GC 含量分布，给出「滑窗突变点检测」的可用阈值。
- 实现同义密码子隐写的编码器与解码器，验证在保持氨基酸序列不变的前提下能容纳多少比特/密码子。
- 对 24 种映射做穷举 + 打分排序，量化「可打印比例」这一启发式在不同噪声下的误判率。
- 研究 FASTQ 质量编码 Phred+33/+64 的判别方法（最小 ASCII 值 + 平台元数据），写成自动识别函数。
- 把「未知映射 + 已知明文前缀」建模成约束问题，用 z3 求解映射与偏移，比较与暴力枚举的耗时。
- 用 EMBOSS/seqkit 处理十万条记录的数据集，测量纯 Python 与命令行工具的处理时间差。

## 参考来源

- NCBI 遗传密码表（标准表与线粒体表）：https://www.ncbi.nlm.nih.gov/Taxonomy/Utils/wprintgc.cgi （访问于 2026-12-13）
- 遗传密码词条（密码子与氨基酸对应关系）：https://en.wikipedia.org/wiki/Genetic_code （访问于 2026-12-13）
- FASTA 格式说明：https://en.wikipedia.org/wiki/FASTA_format （访问于 2026-12-13）
- FASTQ 格式与 Phred 质量编码：https://en.wikipedia.org/wiki/FASTQ_format （访问于 2026-12-13）
- 碱基互补配对（反向互补的生物学依据）：https://en.wikipedia.org/wiki/Complementarity_(molecular_biology) （访问于 2026-12-13）
- Biopython 官方文档（SeqIO/Seq 用法）：https://biopython.org/docs/latest/ （访问于 2026-12-13）
- seqkit 仓库（FASTA/FASTQ 命令行处理）：https://github.com/shenwei356/seqkit （访问于 2026-12-13）
- EMBOSS 套件（revseq/transeq/getorf）：https://emboss.sourceforge.net/ （访问于 2026-12-13）
- 开放阅读框（ORF）定义：https://en.wikipedia.org/wiki/Open_reading_frame （访问于 2026-12-13）
