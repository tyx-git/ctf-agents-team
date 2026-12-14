---
title: "CTF Misc - 零宽字符与不可见文本隐写"
categories: ["misc"]
topics:
  - "零宽与不可见码位清单"
  - "二进制到零宽的映射方案"
  - "变体选择符承载数据"
  - "Unicode 规范化与传输损耗"
  - "检测、提取与清洗"
signals:
  - "文本复制后光标位置异常跳变或删字要按多次退格"
  - "文件里出现 e2 80 8b / e2 80 8c / e2 80 8d / ef bb bf"
  - "Python len() 与肉眼字符数不一致"
  - "字符串含 U+200B / U+200C / U+200D / U+FEFF"
  - "emoji 后紧跟 U+FE00–FE0F 或 U+E0100–E01EF"
  - "源码里出现 U+202A–202E 双向控制符"
  - "网页渲染的字符间距或对齐异常"
load_when: "题目文本看起来正常但字符数/字节数对不上、复制粘贴后行为异常，或怀疑不可见字符承载数据时加载"
---

# CTF Misc - 零宽字符与不可见文本隐写

> **适用版本**：Unicode 15.x 码位表；Python 3.9+（`unicodedata` 内置 Unicode 13–15，随版本变化）；web 端受浏览器/编辑器清洗策略影响
> **最后更新**：2026-12-13
> **覆盖**：不可见码位清单、2/4 符号与 base4 映射、变体选择符方案、NFC/NFD 与传输损耗、检测清洗脚本
> **参考**：UAX #15（规范化）、UAX #9（双向算法）、UAX #36（安全考量）、Trojan Source、Unicode 码表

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

### 判据

1. 文本"看起来正常"但 `len()` 比可见字符数大，说明存在零宽或组合字符，逐个 `ord()` 即可定位。
2. 字节流出现 `e2 80 8b`（U+200B）、`e2 80 8c`（U+200C）、`e2 80 8d`（U+200D）、`ef bb bf`（U+FEFF），说明是标准零宽三件套加 BOM。
3. 在终端里按退格删一个字符要按两三次，说明光标移动被零宽字符"占位"，这是最直观的人工判据。
4. 十六进制里出现 `e2 81 a0`（U+2060）、`e1 a0 8e`（U+180E）、`cd af`（U+034F），说明用了非主流不可见码位，属于刻意规避检测。
5. emoji 后紧跟 `ef b8 80`–`ef b8 8f`（VS1–VS16）或 `f3 a0 84 80` 起的 VS17–VS256，说明是变体选择符承载方案。
6. 源码里出现 `e2 80 ae`（U+202E RLO）等双向控制符，说明可能是 Trojan Source 类攻击，而非单纯隐写。
7. 页面复制到纯文本编辑器后内容"变短"或"变干净"，说明中间层（浏览器/富文本）做了不可见字符清洗。
8. 题目给的字符串在 `repr()` 里出现 `\u200b` 之类转义，说明出题人没有隐藏，直接读 repr 即可。
9. `grep -P` 能命中而 `cat` 看不出内容，说明是纯字节层差异，按 UTF-8 逐段拆。
10. 同一段文字在两台机器上宽度不同，说明用了 U+3164 HANGUL FILLER、U+FFA0 半角空白符这类"看起来是空格"的码位。

### 决策

- 有 `\u200b`/`\u200c` 且只有这两种 → 按 1 bit 映射（200B=0，200C=1）。
- 有四种零宽 → 按 base4 / 2 bit 映射，顺序必须先确定（常见 200B/200C/200D/FEFF）。
- 只有 VS 序列 → 按 `codepoint - 0xFE00`（或 `- 0xE0100 + 16`）取字节值。
- 出现双向控制符 → 先按 "显示顺序" 还原，再判断是否只是视觉欺骗而非数据承载。
- 提取出的比特流不可读 → 试 8 bit 对齐、LSB-first、以及"每 8 位反转"三种排列，不要只试一种。
- repr 里已经是转义形式 → 直接解析 `\uXXXX` 文本，不必处理真实字节。
- 全部清洗后仍对不上 → 检查是否混入了"可见同形字"（西里尔字母）而不是零宽。

### 补测清单（按序执行，命中即止）

1. `xxd` 看原始字节，确认是 UTF-8 还是 UTF-16（UTF-16 会多 `00`）。
2. `python3 -c` 打印每个字符的 `hex(ord(c))` 与 `unicodedata.name`。
3. 统计不可见码位的出现次数与顺序，判断符号表大小。
4. 试 2 符号 → 4 符号 → VS 三种解码，看哪种能出可打印文本。
5. 对结果做 base64/hex 二次解码。
6. 用 `unicodedata.normalize("NFC")` 前后对比，确认数据是否被规范化破坏。

## 核心知识点

### 1. 不可见码位清单

- U+200B ZERO WIDTH SPACE：零宽空格，属于 `Cf`，最常见的 0 比特载体。
- U+200C ZERO WIDTH NON-JOINER（ZWNJ）：阻止连字，`Cf`，常作 1 比特。
- U+200D ZERO WIDTH JOINER（ZWJ）：连接 emoji 序列，`Cf`，常作第 3 个符号。
- U+FEFF ZERO WIDTH NO-BREAK SPACE：BOM 同码位，`Cf`，作为文件头是 BOM，作为正文是隐写。
- U+2060 WORD JOINER、U+2061–U+2064 不可见运算符：`Cf`，冷门但可用。
- U+180E MONGOLIAN VOWEL SEPARATOR：Unicode 6.3 起由 `Zs` 改为 `Cf`，渲染差异大。
- U+00AD SOFT HYPHEN：`Cf`，某些字体里占位可见，慎用。
- U+034F COMBINING GRAPHEME JOINER：组合类，紧跟前一字符，位置敏感。
- U+3164 HANGUL FILLER、U+FFA0 HALFWIDTH HANGUL FILLER：显示为空白的宽字符，常用于"看不见的填充"。
- U+2800 BRAILLE PATTERN BLANK：盲文空点，显示为一个空白字形，宽度与盲文一致。
- U+FE00–U+FE0F（VS1–VS16）与 U+E0100–U+E01EF（VS17–VS256）：变体选择符，共 256 个值，天然一字节。
- U+202A–U+202E、U+2066–U+2069：双向控制/隔离符，用于视觉重排（Trojan Source）。

| 码位 | 名称 | UTF-8 字节 | 宽度 | 常见用途 |
| --- | --- | --- | --- | --- |
| U+200B | ZWSP | `e2 80 8b` | 0 | 1 bit 的 0 |
| U+200C | ZWNJ | `e2 80 8c` | 0 | 1 bit 的 1 |
| U+200D | ZWJ | `e2 80 8d` | 0 | base4 第三符号 |
| U+FEFF | ZWNBSP | `ef bb bf` | 0 | base4 第四符号 / BOM |
| U+2060 | WORD JOINER | `e2 81 a0` | 0 | 规避检测 |
| U+FE0F | VS16 | `ef b8 8f` | 0 | emoji 呈现 / 载 1 字节 |
| U+E0100 | VS17 | `f3 a0 84 80` | 0 | 载字节 16+ |

### 2. 二进制到零宽的映射方案

- 2 符号方案：`0 → U+200B`、`1 → U+200C`，每字节 8 个字符，最稳最常用。
- 4 符号方案：`00/01/10/11 → 200B/200C/200D/FEFF`，每字节 4 个字符，密度翻倍。
- 16 符号方案：从零宽集合里挑 16 个码位，每字符 4 bit，但可用码位有限且易被清洗。
- 比特顺序有两种：MSB-first（常见）与 LSB-first（部分实现），解不出时先换序。
- 有些实现会在比特流前加长度头（如 32 位大端长度），解码前要先剥头部。
- 有些实现用"零宽 = 0，正常字符 = 1"的穿插模式，此时正常文本本身也是载荷的一部分。
- 分隔符：常见用 `U+200B` 作字节间分隔会与数据冲突，正规实现不用分隔符而靠固定位宽。
- 冗余与校验：CTF 里少用，但真实工具（如 StegCloak）会带 HMAC 与压缩，解码需要对应库。

```python
ZW = {"0": "\u200b", "1": "\u200c"}

def bits_to_zw(bits: str) -> str:
    return "".join(ZW[b] for b in bits)

def zw_to_bits(s: str) -> str:
    rev = {v: k for k, v in ZW.items()}
    return "".join(rev[c] for c in s if c in rev)

def bytes_to_zw(data: bytes) -> str:
    return bits_to_zw("".join(f"{b:08b}" for b in data))

def zw_to_bytes(s: str) -> bytes:
    bits = zw_to_bits(s)
    bits = bits[: len(bits) // 8 * 8]
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))

print(zw_to_bytes(bytes_to_zw(b"flag{zw}")))   # b'flag{zw}'
```

### 3. 变体选择符方案

- 变体选择符是"附着在前一个字符上"的修饰码，渲染宽度为 0，因此不改变可见文本。
- VS1–VS16 对应 `U+FE00–U+FE0F`，只有 16 个值；VS17–VS256 对应 `U+E0100–U+E01EF`，240 个值。
- 16 + 240 = 256，正好一字节：`value = cp - 0xFE00`（cp ≤ 0xFE0F）或 `cp - 0xE0100 + 16`。
- 每个 emoji 后挂一个 VS 即编码 1 字节，肉眼完全无感，是 emoji 隐写的主流实现。
- 与"零宽三件套"的区别：VS 必须紧跟前一字符，孤立出现会被渲染为 tofu 或不显示。
- 检测要点是"前一个字符是 emoji 且紧跟 VS"，而非单纯找 VS 码位。
- 解码顺序严格按文本顺序，注意 emoji 可能本身带 ZWJ 序列（家庭/肤色），要先按 grapheme cluster 切分。

### 4. 规范化与传输损耗

- NFC/NFD 主要处理"组合字符"的合成与分解，**不会**删除 U+200B/200C/200D/FEFF。
- 但 U+034F 这类组合符在 NFD/NFC 下位置会变，可能破坏基于位置的编码。
- 常见清洗点：HTML 渲染（部分标签过滤）、富文本粘贴、JSON 序列化（保留）、终端（保留）、Word（可能删）。
- HTML 实体 `&#8203;` 在源码里是 6 个可见字符，解码后才是零宽，别在字节层找。
- JSON 里可能以 `\u200b` 转义存在，需先 `json.loads` 再处理。
- 某些 CDN/WAF 会剥离 `Cf` 类字符，导致线上载荷与本地不一致，CTF 里表现为"题目给的字符串少了几位"。
- 剪贴板/浏览器可能把连续多个相同零宽合并，长串编码会被压缩，解码前要检测长度异常。

### 5. 显示层差异

- 终端：多数终端零宽字符不占位，但复制时会被带走，是最可靠的提取环境。
- 编辑器：VS Code 默认高亮部分不可见字符（`editor.unicodeHighlight.invisibleCharacters`），打开即暴露。
- 浏览器：零宽字符参与断行与选区，双击选词行为会异常，可作为人工判据。
- 字体：U+3164 在部分字体里显示为空白但占一个汉字宽，与 U+200B 完全不同。
- 差异本身可被利用：同一段文本在 A 环境显示正常、B 环境显示重排（双向控制符）。
- 十六进制查看器永远是最可信的一层，"所见即所得"在隐写题里不成立。

### 6. 检测、提取与清洗

- 检测：遍历字符串，`unicodedata.category(c) == "Cf"` 或码位在不可见区间。
- 统计：按码位计数，符号表大小决定映射方案（2/4/16）。
- 提取：过滤出不可见字符序列，按位宽切分，再按候选方案解码。
- 容错：允许少量"可见锚点"混入（如每隔 N 位插一个正常字符），先按可见字符切段再解。
- 清洗：`re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]", "", s)`。
- 验证清洗效果：清洗前后 `len()` 差应等于统计到的不可见字符数。
- 报告：把每个不可见码位的位置与值导出成 CSV，便于回溯原始载荷。

```python
import re, unicodedata

INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u180e\u034f\ufeff]")

def scan(s: str):
    rows = []
    for i, c in enumerate(s):
        cat = unicodedata.category(c)
        if cat == "Cf" or INVISIBLE.match(c):
            rows.append((i, f"U+{ord(c):04X}", unicodedata.name(c, "?")))
    return rows

def clean(s: str) -> str:
    return INVISIBLE.sub("", s)
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 码位/标准层（`Cf` 通用类别、变体选择符范围、UAX #15 规范化语义是否变）｜L2 实现/库层（`unicodedata` 内置的 Unicode 版本、`re` 的字符类与 `str` 方法行为）｜L3 工具/环境层（编辑器高亮默认值、浏览器与富文本的清洗链路、终端渲染）｜L4 题型/出题层（2 符号、4 符号、变体选择符、同形字四种载体在 CTF 里的分布与组合）。
- **L1｜U+200B/U+200C/U+200D/U+FEFF 的 `Cf` 类别**：仍然成立。Unicode 16.0（2024-09）没有改动这几个码位的通用类别，`unicodedata.category()` 仍返回 `Cf`；正文"遍历字符 + `Cf` 与码位区间双判据兜底"的检测写法不随码表小版本变化。
- **L1｜变体选择符的 256 值编码**：仍然成立。VS1–VS16（U+FE00–FE0F）加 VS17–VS256（U+E0100–E01EF）共 256 个值，`cp - 0xFE00` 与 `cp - 0xE0100 + 16` 的换算关系在 16.0 未变；判据仍是"VS 紧跟在 emoji 之后"，孤立出现的 VS 会被渲染成 tofu 而不是载荷。
- **L2｜`unicodedata` 的 Unicode 版本随 Python 变**：窗口收窄。Python 3.13 的 `unidata_version` 是 15.1，3.9 更老，同一段文本在两个版本里"能否叫出名字、类别是否一致"可能不同；脚本里别硬编码码位名，先打印 `unicodedata.unidata_version` 再决定用名称还是区间判断。
- **L2｜NFC/NFD 与载荷存活**：仍然成立。UAX #15 的规范化只处理组合字符的合成分解，不会删除 U+200B/200C/200D；但 U+034F 这类组合符在 NFD 下位置会变，正文"位置敏感编码要先做规范化前后对比"的检查仍必须保留。
- **L2｜`re` 与 `str.isspace()` 对零宽的处理**：仍然成立。U+200B 不属于 `str.isspace()`，`split()` 不会按它切分，正则里必须显式写区间（`[\u200b-\u200f]`）；正文的清洗正则与"用 `Cf` 兜底"两段在 3.13 上行为一致。
- **L3｜编辑器默认高亮不可见字符**：窗口收窄。VS Code 1.63（2021-12）起 `editor.unicodeHighlight` 默认开启，把附件直接打开就会标出 `U+200B` 一类字符；出题侧因此更多改用截图/PDF 或 emoji+VS 载体，解题侧则先在 `xxd` 层确认字节，再回编辑器看高亮对照。
- **L3｜浏览器与富文本的清洗**：条件可用。2023 年后主流 IM/邮件/表单对 `Cf` 的剥离策略仍不一致，同一载荷经剪贴板会"变短"，正文"从原始响应字节重取、不经剪贴板"的规矩仍是第一原则；HTML 实体 `&#8203;` 与 JSON 的 `\u200b` 也要先反转义再统计。
- **L4｜题型分布**：仍然成立但载体迁移。纯 2 符号零宽仍是最常见的入门题，2023 年后 emoji + 变体选择符、同形字混排、双向控制符（Trojan Source，2021 公开）比例上升；看到 `U+202E` 先按视觉重排还原，再判断是数据承载还是纯视觉欺骗。
- **验证**：`python3 -c "import unicodedata;print(unicodedata.unidata_version)"` 记版本，统计 `Cf` 数量 N 后清洗，`len(清洗前)-len(清洗后)==N` 成立，再把解出的字节重新编码成零宽串，能作为子串在原文本中出现，才算映射方案正确。

## 攻击链与解题流程

### Step 1

**目的**：确认"不可见字符确实存在"，并拿到原始码位序列，而不是被编辑器美化后的显示结果。

**命令**：
```bash
file challenge.txt; xxd challenge.txt | head -5
python3 - <<'PY'
s = open("challenge.txt", encoding="utf-8").read()
print("chars", len(s), "bytes", len(s.encode()))
print("unique", sorted({f"U+{ord(c):04X}" for c in s})[:20])
PY
```

**失败分支**：若 `xxd` 里没有 `e2 80 8*` 但显示确实异常，改查 UTF-16（出现大量 `00`）或 UTF-8 BOM 之外的编码；若文本来自网页，先 `document.body.innerText` 复制到文件再分析，避免 HTML 层已解码。

### Step 2

**目的**：统计符号表，判定映射方案（2 符号 / 4 符号 / VS / 混合）。

**命令**：
```bash
python3 - <<'PY'
import collections, unicodedata
s = open("challenge.txt", encoding="utf-8").read()
c = collections.Counter(ch for ch in s if unicodedata.category(ch) == "Cf")
for ch, n in c.most_common():
    print(f"U+{ord(ch):04X} {unicodedata.name(ch,'?'):40s} x{n}")
PY
```

**失败分支**：若 `Cf` 类计数为 0 但 `len()` 仍对不上，说明是组合字符（`Mn`）而非 `Cf`，改统计 `category == "Mn"`；若只出现 `U+FEFF` 且位于文件头，那是 BOM，不是隐写，去掉后重新统计。

### Step 3

**目的**：按候选方案解码，先出比特流再出字节。

**命令**：
```bash
python3 - <<'PY'
s = open("challenge.txt", encoding="utf-8").read()
order = ["\u200b", "\u200c", "\u200d", "\ufeff"]
seq = [c for c in s if c in order]
print("symbols", len(seq), {hex(ord(x)): seq.count(x) for x in set(seq)})
# 2 符号
if len(order[:2]) and set(seq) <= set(order[:2]):
    bits = "".join("0" if c == order[0] else "1" for c in seq)
    data = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)//8*8, 8))
    print(data)
PY
```

**失败分支**：若解出乱码，依次试：LSB-first、4 符号 base4、剥前 32 位长度头、在文本中寻找"可见锚点"重新切段；若符号数不是 8 的倍数，说明混入了被清洗掉的字符，需从原始字节重新提取而不是从显示文本。

### Step 4

**目的**：对解出的字节做二次解码（base64/hex/压缩），并判断是否需要还原成源码。

**命令**：
```bash
python3 - <<'PY'
import base64, zlib, gzip, io
raw = open("payload.bin", "rb").read()
print("head", raw[:16].hex(), "len", len(raw))
for name, fn in [("b64", lambda b: base64.b64decode(b, validate=False)),
                 ("hex", bytes.fromhex),
                 ("zlib", zlib.decompress),
                 ("gzip", gzip.decompress)]:
    try:
        print(name, fn(raw)[:60])
    except Exception as e:
        print(name, "fail", type(e).__name__)
PY
```

**失败分支**：若全部失败且熵接近 8，说明是加密（StegCloak 类带口令），需要题目给的口令；若熵低但不可读，试单字节 XOR 并用可打印率筛；若像源码但顺序错乱，检查双向控制符。

### Step 5

**目的**：闭环验证——把解出的数据重新编码回零宽字符，与原文本逐字符比对。

**命令**：
```bash
python3 - <<'PY'
ZW = {"0": "\u200b", "1": "\u200c"}
def enc(b): return "".join(ZW[x] for byte in b for x in f"{byte:08b}")
orig = open("challenge.txt", encoding="utf-8").read()
payload = open("payload.bin", "rb").read()
carrier = enc(payload)
print("roundtrip ok:", carrier in orig, "len", len(carrier))
PY
```

**失败分支**：若 `carrier in orig` 为 False，说明位序或符号表有偏差，用"最长公共子串"定位第一处分歧位置，从而反推是 LSB-first 还是符号表映射错；若原文里载荷被分段插入，改按可见字符切段后逐段比对。

## 常见变体与绕过

- **2 符号（200B/200C）**：最基础方案；判据是不可见字符只有两种且数量恰好是 8 的倍数。
- **4 符号 base4**：每字符 2 bit；判据是四种码位计数接近均匀，解码密度是 2 符号方案的两倍。
- **变体选择符（VS1–VS256）**：每 emoji 挂 1 字节；判据是 VS 紧跟 emoji，且文本长度约为载荷的 1 倍。
- **组合字符（Mn）方案**：用 U+034F 等组合符；判据是 `category == "Mn"` 而非 `Cf`，且字符位置紧跟前一字符。
- **双向控制符（Trojan Source）**：U+202E 等重排显示；判据是源码肉眼顺序与 AST 顺序不一致，编译行为与阅读相反。
- **同形字 + 零宽混合**：可见字符是西里尔字母冒充拉丁；判据是码位落在 U+0400–U+04FF 而非 ASCII。
- **HTML 实体形式**：`&#8203;` 以 6 个可见字符存在；判据是文本里出现 `&#x` 或 `&#`，需先反转义。
- **JSON 转义形式**：`\u200b` 字面量；判据是文件里出现反斜杠 u 序列，需 `json.loads` 后才成零宽。
- **零宽 + emoji 组合**：emoji 序列里夹 ZWJ 携带数据；判据是 ZWJ 数量远超正常 emoji 连接需要。

## 工具与脚本模板

1. `xxd` / `hexdump -C` — 看原始字节，判断 UTF-8/UTF-16 与码位字节序列。
2. `python3` + `unicodedata` — 列码位、名称、类别，是最通用的检测手段。
3. `grep -P '\xe2\x80\x8b'` — 按字节直接搜零宽，绕过显示层。
4. `perl -CSD -ne 'print map { sprintf "U+%04X\n", ord } split //'` — 逐字符转码位，老环境可用。
5. `node -e` + `Buffer.from(s,'utf8')` — 在 JS 侧验证码位与字节。
6. `zwsp-steg`（npm）— 现成的零宽编码/解码实现，可直接对照方案。
7. `StegCloak`（npm）— 零宽 + 加密 + 压缩的完整方案，需要口令。
8. VS Code `editor.unicodeHighlight.invisibleCharacters` — 打开即高亮不可见字符。
9. `less -U` / `cat -v` — 终端下暴露控制字符（对 `Cf` 有限，仅作辅助）。
10. `unicodedata.normalize("NFC"/"NFD")` — 验证规范化是否影响载荷。
11. `re` 正则批量清洗 — 去除 `Cf` 后对比长度，验证统计是否自洽。

```python
#!/usr/bin/env python3
"""零宽/不可见字符通用提取器：自动判定 2 符号、4 符号与变体选择符三种方案"""
import sys, collections, unicodedata

CAND = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u180e", "\u034f"]
VS = lambda cp: 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF

def classify(text):
    inv = [c for c in text if c in CAND or VS(ord(c))]
    cnt = collections.Counter(hex(ord(c)) for c in inv)
    return inv, cnt

def decode_bits(seq, nbits, order):
    m = {c: i for i, c in enumerate(order)}
    vals = [m[c] for c in seq if c in m]
    bits = "".join(f"{v:0{nbits}b}" for v in vals)
    bits = bits[: len(bits) // 8 * 8]
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))

def decode_vs(text):
    out = []
    for c in text:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            out.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            out.append(cp - 0xE0100 + 16)
    return bytes(out)

def main(path):
    text = open(path, encoding="utf-8").read()
    inv, cnt = classify(text)
    print("invisible count:", len(inv))
    for k, v in cnt.most_common(10):
        print("  ", k, v, unicodedata.name(chr(int(k, 16)), "?"))
    sym = [chr(int(k, 16)) for k, _ in cnt.most_common()]
    if len(sym) >= 4:
        print("4-symbol:", decode_bits(inv, 2, sym[:4])[:64])
    if len(sym) >= 2:
        print("2-symbol:", decode_bits(inv, 1, sym[:2])[:64])
    if any(VS(ord(c)) for c in inv):
        print("var-selector:", decode_vs(text)[:64])

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 统计不到任何 `Cf` 字符 | 文本已被编辑器/网页清洗 | 从原始响应字节（`curl -o`）重新取，不经剪贴板 |
| 解出的比特数不是 8 的倍数 | 混入锚点或末尾被截 | 从原始字节重提，并检查长度头 |
| 解出全是乱码 | 位序用了 MSB-first 但实际是 LSB-first | 两种都试，用可打印率选优 |
| 4 符号方案解不出 | 符号顺序猜错 | 用频次 + 已知明文（如开头 `flag`）反推映射 |
| VS 提取为空 | VS 范围写错（漏了补充平面） | 同时判 `0xFE00–0xFE0F` 与 `0xE0100–0xE01EF` |
| 文件头有 BOM 被当载荷 | `U+FEFF` 混入统计 | 先剥首字节 BOM 再统计 |
| UTF-16 文本全乱 | 按 UTF-8 读 | 用 `encoding="utf-16"` 或看 `00` 间隔 |
| 清洗后长度不变 | 正则没覆盖 `Cf` 全区间 | 用 `unicodedata.category(c) == "Cf"` 兜底 |

### 验证

- 验证：提取出的不可见字符数 × 位宽 ≥ 解码出的比特数，且余数 < 8，才算对齐。
- 验证：把解出的字节重新编码回零宽串后，能作为子串出现在原文本中，才算映射方案正确。
- 验证：`len(清洗前) - len(清洗后) == 统计到的不可见字符数`，才算清洗无遗漏。
- 验证：解码结果的可打印比例 > 0.9 或能通过 base64/hex 二次解码，才算载荷定位正确。
- 验证：用另一个独立实现（如 `zwsp-steg`）交叉解码得到同样字节，才算排除自写 bug。

## 进阶方向

1. 量化三种方案的容量密度：2 符号 1 bit/char、4 符号 2 bit/char、VS 8 bit/char，并实测一段 1KB 文本能藏多少字节。
2. 研究清洗链路：把同一段载荷过一遍浏览器渲染、富文本粘贴、JSON 序列化，统计各自丢失率。
3. 复现 Trojan Source（U+202E 重排）样本，对比 `gcc -E` 输出与肉眼阅读的差异，验证"编译结果与源码相反"。
4. 构造一个"零宽 + 同形字 + 变体选择符"三层混合样本，测量单一检测规则的漏报率。
5. 分析 `unicodedata` 不同 Python 版本（3.9/3.11/3.13）内置 Unicode 版本差异，找出新增码位导致的解码偏移。
6. 实现一个带长度头 + CRC 的零宽编码器，测量在 10% 字符被清洗时的可恢复性。
7. 对常见 IM/邮件客户端做批量测试，统计哪些会剥离 `Cf`，形成"传输损耗对照表"。

## 参考来源

1. [UAX #15 - Unicode Normalization Forms](https://www.unicode.org/reports/tr15/)（访问于 2026-12-13）
2. [UAX #9 - Unicode Bidirectional Algorithm](https://www.unicode.org/reports/tr9/)（访问于 2026-12-13）
3. [UAX #36 - Unicode Security Considerations](https://www.unicode.org/reports/tr36/)（访问于 2026-12-13）
4. [Trojan Source（双向控制符攻击）](https://trojansource.codes/)（访问于 2026-12-13）
5. [Unicode 码表 - General Punctuation（U+2000 区块）](https://www.unicode.org/charts/PDF/U2000.pdf)（访问于 2026-12-13）
6. [Unicode 码表 - Variation Selectors（U+FE00 区块）](https://www.unicode.org/charts/PDF/UFE00.pdf)（访问于 2026-12-13）
7. [Wikipedia - Zero-width space](https://en.wikipedia.org/wiki/Zero-width_space)（访问于 2026-12-13）
8. [Invisible Characters 对照站](https://invisible-characters.com/)（访问于 2026-12-13）
