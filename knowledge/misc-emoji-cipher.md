---
title: "CTF Misc - Emoji 与 Unicode 隐写"
categories: ["misc"]
topics:
  - "变体选择符 VS15/VS16 承载数据"
  - "零宽字符二进制映射方案"
  - "emoji 码位段与 ZWJ/tag 序列"
  - "Unicode 规范化 NFC/NFD 的影响"
  - "同形异码与字节层还原"
signals:
  - "文本体积远大于可见字符数，`wc -c` 与终端显示长度差异明显"
  - "emoji 后面紧跟 U+FE0E 或 U+FE0F 且数量与字符数不成比例"
  - "出现 U+200B/U+200C/U+200D/U+2060/U+FEFF 等零宽字符"
  - "`xxd` 输出里反复出现 `e2 80 8b`、`e2 80 8c`、`e2 80 8d` 字节对"
  - "同一段 emoji 在不同终端里宽度不一致或显示成方框"
  - "JSON/HTML 中出现 `&#xfe0f;`、`\\ufe0f` 或 `&#8203;` 转义"
  - "文本以 U+1F3F4 开头且后续跟一串 U+E00xx（tag 字符）"
  - "复制粘贴后内容「看起来一样」但 `md5sum` 不同"
load_when: "拿到一段「看起来只有几个字符却很大」的文本、emoji 串或不可见字符可疑的字符串时加载，用于定位承载层并还原字节"
---

# CTF Misc - Emoji 与 Unicode 隐写

> **适用版本**：Unicode 15.1 码位表（2023-09）与 Unicode 16.0（2024-09）新增 emoji 段；Python 3.10–3.13 的 `unicodedata`（`unidata_version` 随版本变化）；浏览器与终端的 emoji 渲染依 Noto Emoji / Apple Color Emoji / Segoe UI Emoji 而定
> **最后更新**：2026-12-13
> **覆盖**：零宽字符二进制方案、变体选择符方案、tag 字符与 ZWJ 组合、NFC/NFD 破坏与利用、同形异码检测、字节层清洗与还原
> **参考**：UTS #51 Unicode Emoji、UAX #15 规范化、UTS #39 安全机制、confusables.txt、Python unicodedata 文档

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

### 看得见的异常

- **字符数 vs 字节数**：`python3 -c "s=open('a.txt',encoding='utf-8').read();print(len(s),len(s.encode()))"`，若两者比接近 1:3 而肉眼只见几十个字 → 大量三字节字符（CJK、emoji 或零宽）在承载数据。
- **终端宽度不一致**：同一段文本在 Windows Terminal、iTerm2、浏览器里换行位置不同 → 含 ZWJ 序列、VS16 或零宽字符，渲染器对宽度的判定不一致。
- **不可见但存在**：`grep -c $'\u200b' a.txt` 或 `grep -P '\x{200b}' a.txt` 命中 → 存在 U+200B；同理测 `\x{200c}`、`\x{200d}`、`\x{feff}`、`\x{2060}`。
- **emoji 后跟「空白」**：`🙂` 之后若跟 U+FE0F，字节上是 `f0 9f 99 82 ef b8 8f`；正常 emoji 输入法不一定会附加 VS16，成对且高频出现就是人为写入。
- **tag 字符**：字节里出现 `f3 a0 80` 开头的四字节序列（U+E0000 段），且紧跟 U+1F3F4 黑旗，是 subdivision flag 的编码习惯（如 🏴󠁧󠁢󠁳󠁣󠁴󠁿），也常被拿来藏 ASCII。
- **同形异码**：把文本里的 `a` 换成 U+0430（西里尔 а）、`o` 换成 U+03BF（希腊 ο）后肉眼无差；`unicodedata.name(c)` 会露馅。
- **复制后哈希变化**：`md5sum` 两次粘贴结果不同 → 剪贴板或编辑器做了规范化（macOS 文件系统强制 NFD），隐写被改写。
- **文件末尾异常**：正常文本以 `0a` 结尾，若末尾跟着 `ef bb bf`（BOM）或多组 `ef b8 8f`，说明是脚本追加的载荷。

### 看得见的正常

- 文本里 `\u200b` 只出现一两次、位置随机 → 更可能是网页复制残留，不足以承载 flag，先量密度再投入。
- emoji 数量 < 20 且无 VS 后缀 → 大概率只是装饰，转去查文件头/EXIF。
- 全文都是 emoji 但每个 emoji 只出现一次且无重复结构 → 可能是 emoji 替换密码（一张码表一对一），不是二进制隐写，走频率分析而不是位提取。
- 文本里同时出现 `flag{` 明文 → 先别解码，可能 flag 就在明面上，隐写是干扰项。

### 按信号选路线

- 六种零宽字符高频交替 → 零宽二进制方案，`U+200B=0`、`U+200C=1`、`U+200D`/`U+FEFF` 作分隔。
- emoji 后统一跟 U+FE0F/U+FE0E → 变体选择符 1 bit 方案，按出现顺序取 0/1。
- 每个 emoji 后跟 1–3 个不同的 VS（U+FE00–FE0F 范围内多种）→ 16 态方案，每符号 4 bit。
- 每个 emoji 后跟 U+E0100–E01EF → 240 态方案，每符号约 7.9 bit，密度最高。
- 出现 U+1F3F4 + U+E00xx 串 → tag 字符藏 ASCII，直接按 `cp - 0xE0000` 还原。
- 出现皮肤色调修饰符 U+1F3FB–1F3FF → 5 态方案，可组合成 base-5 数字。
- 文本本身是替换密码（emoji ↔ 字母）→ 用频率分析 + 已知明文（`flag{`）反推码表。
- 既不可见又不成体系 → 先怀疑是 `\u` 转义文本被二次解码，检查是否有 `%u`、`&#x`、`\x` 前缀。

### 补测清单（按序执行，命中即止）

1. `file -i a.txt` 与 `xxd a.txt | head -3`：确认编码与 BOM，排除 UTF-16/GBK 误判。
2. 字符分类统计：`collections.Counter(unicodedata.category(c))`，看 `Cf`（格式符）与 `Mn`（组合符）占比。
3. 零宽字符位置图：把每个不可见字符替换成可见占位（`.`/`-`）后打印，观察是否有规律分组。
4. 变体选择符分布：统计 U+FE00–FE0F 与 U+E0100–E01EF 的频次，判断几进制。
5. 规范化对照：对文本做 NFC 与 NFD 各一次，看长度与哈希是否变化；变化说明有组合序列参与。
6. 按候选方案各解一遍，输出的字节里搜 `flag{`、`PK`、`\x89PNG`、`7z`、`%PDF` 等 magic。

## 核心知识点

### 码位、UTF-8 字节与字符分类

- U+0000–U+007F 占 1 字节，U+0080–U+07FF 占 2 字节，U+0800–U+FFFF 占 3 字节，U+10000–U+10FFFF 占 4 字节；隐写常落在 3 字节段（零宽）与 4 字节段（emoji、tag）。
- 常用零宽的字节形态：U+200B `e2 80 8b`、U+200C `e2 80 8c`、U+200D `e2 80 8d`、U+2060 `e2 81 a0`、U+FEFF `ef bb bf`、U+180E `e1 a0 8e`（蒙古文元音分隔符，Unicode 6.3 起不再是空格）。
- 变体选择符：VS1–VS16 为 U+FE00–U+FE0F（字节 `ef b8 80`–`ef b8 8f`），VS17–VS256 为 U+E0100–U+E01EF（字节 `f3 a0 84 80` 起），后者有 240 个值，一位可带 7.9 bit。
- 字符类别：`Cf`（格式符，零宽大多属此类）、`Mn`（非间距组合符，如 U+0301、U+20E3）、`So`（其他符号，emoji 多属此类）、`Cs`（代理项，非法 UTF-8 不应出现）。
- Python 的 `unicodedata.category()`、`unicodedata.name()`、`unicodedata.combining()` 是判断「这个字符该不该出现在这里」的最快手段。
- JavaScript 里字符串按 UTF-16 码元计长度，`'🙂'.length === 2`；用 `[...str]` 或 `Array.from` 按码位切分，否则会把 emoji 切成两个半代理。
- 正则要注意：Python `re` 支持 `\u200b` 与 `\U000E0000`；JavaScript 需 `/u` 标志才能正确处理 astral 平面，`\u{1F600}` 写法才行。
- 编辑器与终端的差异：VS16 在部分终端被忽略，`🙂️`（带 VS16）与 `🙂` 显示相同但字节不同，隐藏数据正好利用这一点。

| 码位 | 名称 | UTF-8 字节 | 常见隐写用途 |
| --- | --- | --- | --- |
| U+200B | ZERO WIDTH SPACE | `e2 80 8b` | 二进制 0 |
| U+200C | ZERO WIDTH NON-JOINER | `e2 80 8c` | 二进制 1 |
| U+200D | ZERO WIDTH JOINER | `e2 80 8d` | 分隔符或 1 |
| U+2060 | WORD JOINER | `e2 81 a0` | 分隔符 |
| U+FEFF | ZERO WIDTH NO-BREAK SPACE | `ef bb bf` | BOM 伪装 / 分隔 |
| U+FE0E | VARIATION SELECTOR-15 | `ef b8 8e` | 文本呈现 = 0 |
| U+FE0F | VARIATION SELECTOR-16 | `ef b8 8f` | emoji 呈现 = 1 |
| U+E0020–E007F | TAG 字符 | `f3 a0 80 a0` 起 | 直接藏 ASCII |
| U+1F3FB–1F3FF | EMOJI MODIFIER FITZPATRICK | `f0 9f 8f bb` 起 | base-5 数字 |

### 零宽字符方案

- 基础二进制映射：`U+200B = 0`、`U+200C = 1`，八位一组转字节；分隔用 `U+200D`（词）或 `U+FEFF`（段），也可用换行。
- 双向变体：有的实现反过来（200C=0、200B=1），必须两种都试，判据是解出的字节里是否出现可打印 ASCII 比例 > 80%。
- 四态方案：`200B=00`、`200C=01`、`200D=10`、`2060=11`，密度翻倍，但要求四个字符都出现在同一段里。
- 位置型方案：零宽只表示「这里有一个 bit」，值由它插在第几个字符之后决定（奇偶位），这类没有显式分隔符，必须先用正则切出「字符 + 零宽」对。
- 结尾校验：多数工具在末尾补 `U+FEFF` 或 `U+200D U+200D` 作为终止标记，找不到终止符时按整段长度截断到 8 的倍数。
- 常见工具（zwsp-steg）的编码：先做 `btoa`（Base64），再把每个 Base64 字符的 6 bit 用零宽表示，开头会带一个「是否压缩」的标志位，所以直接按 ASCII 解会得到乱码，要先按 6 bit 重组再 Base64 解码。
- 检测思路：把零宽替换成 `0/1` 打印，看是否出现 `01100110 01101100 01100001 01100111`（"flag" 的 ASCII）这类明显模式。
- 清洗：`sed -e 's/\xe2\x80\x8b//g'` 在 Linux 下可用，但更稳的是 Python `str.translate` 删掉整个 `Cf` 类。

```python
# 零宽二进制提取：先打印位串，再按 8 位切字节
import re, sys
ZW = {'\u200b': '0', '\u200c': '1', '\u200d': '|', '\u2060': '|', '\ufeff': '|'}
s = open(sys.argv[1], encoding='utf-8').read()
bits = ''.join(ZW[c] for c in s if c in ZW)
print('bits:', bits[:200])
for chunk in bits.split('|'):
    chunk = chunk.strip()
    if len(chunk) < 8:
        continue
    chunk = chunk[:len(chunk) // 8 * 8]
    data = bytes(int(chunk[i:i + 8], 2) for i in range(0, len(chunk), 8))
    print(repr(data))
```

### 变体选择符方案

- 1 bit 方案：同一个 base emoji 后跟 `U+FE0F` 表示 1、`U+FE0E` 表示 0；正常输入法只在需要强制呈现时才加，成串出现即为写入。
- 4 bit 方案：`U+FE00 + nibble`，即 VS1–VS16 直接编码 0–15；一个 emoji 带 4 bit，一段 8 个 emoji 得一字节。
- 7.9 bit 方案：`U+E0100 + k`（k ∈ 0..239），按 240 进制累积，跨符号进位；解码时用 Python 大整数把整个序列当 base-240 数。
- 变体选择符是「组合」类字符，附着在前一个字符上，因此**不能被单独 reorder**：一旦文本经过 NFC/NFD，附着的 base 变了，VS 的数量与顺序通常保留但语义已乱。
- 判断依据：`unicodedata.category('\ufe0f')` 返回 `Mn`，`unicodedata.name('\ufe0f')` 返回 `VARIATION SELECTOR-16`；连续 VS 数量 > 2 在自然语言里几乎不可能。
- 常见工具会把 VS 序列插在「可见 emoji」与「下一个 emoji」之间，视觉上完全无缝；用 `xxd | grep -c 'ef b8 8'` 统计密度即可定位。
- 还原后通常是压缩包或图片的字节流，先看 magic：`PK\x03\x04`、`\x89PNG`、`\xff\xd8\xff`、`GIF89a`、`%PDF`。
- 若 base 是普通字母而非 emoji，VS 仍可附着（如 `a` + VS16），此时视觉完全无差，只有字节层能发现。

```python
# 变体选择符解码：支持 1bit / 4bit / 240 进制三种常见方案
import sys, unicodedata
s = open(sys.argv[1], encoding='utf-8').read()
vs = [ord(c) for c in s if 0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF]
print('vs count:', len(vs), 'range:', hex(min(vs)), hex(max(vs)) if vs else None)
bits = ''.join('1' if v == 0xFE0F else '0' for v in vs if v in (0xFE0E, 0xFE0F))
nibbles = [v - 0xFE00 for v in vs if 0xFE00 <= v <= 0xFE0F]
hi = [v - 0xE0100 for v in vs if 0xE0100 <= v <= 0xE01EF]
if bits: print('1bit bytes:', bytes(int(bits[i:i+8].ljust(8,'0'),2) for i in range(0,len(bits),8)))
if nibbles: print('4bit bytes:', bytes(int(''.join(f'{n:x}' for n in nibbles)[i:i+2].ljust(2,'0'),16) for i in range(0,len(nibbles)*2,2)))
if hi: print('base240 int:', int(''.join(f'{n:02x}' for n in hi), 16) if False else sum(n * 240**i for i, n in enumerate(reversed(hi))))
```

### emoji 组合、ZWJ 与 tag 字符

- ZWJ 序列：`👨‍👩‍👧‍👦` = U+1F468 ZWJ U+1F469 ZWJ U+1F467 ZWJ U+1F466；ZWJ 的存在让「一个 emoji」在字节上是 7 个码位，天然适合夹带。
- 合法性与渲染：ZWJ 后接非 emoji 时，渲染器通常忽略 ZWJ，视觉无变化；这就是「零宽承载」在 emoji 语境下的可行原因。
- tag 字符段 U+E0020–U+E007F 对应 ASCII 0x20–0x7F 的偏移：`chr(0xE0000 + ord(c))`；藏 `flag{...}` 只需 `''.join(chr(0xE0000+ord(c)) for c in payload)`。
- tag 字符在渲染上完全不可见，且许多编辑器会原样保留（不在 `Cf` 里，属 `Cf`? 实测 U+E0020 类别为 `Cf`），所以比零宽更「硬」。
- 皮肤色调修饰符 U+1F3FB–1F3FF 表示 5 种肤色，可当 base-5 数字；一个 emoji 组合 6 个修饰符即可表示 15625 种状态（实际渲染只取第一个）。
- keycap 序列 `1️⃣` = `1` + U+FE0F + U+20E3，U+20E3 是 COMBINING ENCLOSING KEYCAP，可作为一个额外承载位。
- 区域性指示符（U+1F1E6–U+1F1FF）两两组合成国旗；把 26 个字母映射到这 26 个码位是 emoji 替换密码的常见做法（非二进制隐写）。
- 反向问题：某些清洗工具会把 ZWJ 与 VS 一起删掉，若 flag 的字节全靠它们承载，清洗即毁证据，所以分析前先做只读拷贝。

### 同形异码与规范化

- 同形异码（homoglyph）本质是「码位不同、字形近似」：拉丁 `a` U+0061 vs 西里尔 `а` U+0430；拉丁 `o` U+006F vs 希腊 `ο` U+03BF；数字 `1` vs `l` vs `Ⅰ`（U+2160）。
- 检测靠 `unicodedata.name()` 与 Unicode 官方 confusables 表：`unicodedata.normalize('NFKC', s)` 不会把西里尔字母折叠成拉丁，必须显式查表。
- NFC：组合字符序列合成预组合字符（`e` + U+0301 → `é` U+00E9）；NFD 反向分解；NFKC/NFKD 还做兼容折叠（全角→半角、`①`→`1`）。
- 隐写被规范化破坏的典型：数据藏在组合符顺序里（`a` + U+0301 + U+0308 与 `a` + U+0308 + U+0301 字节不同但 NFC 后可能相同），NFC 一次就抹平。
- macOS 的 HFS+/APFS 对文件名强制 NFD，Linux 与 Windows 保留输入形态；跨平台拷贝文本/文件名时，隐藏数据会「自己变掉」。
- 服务器端常见 `unicodedata.normalize('NFKC', input)` 做输入清洗，任何基于兼容字符（全角、`ﬁ` 连字、`①`）的隐写在这种服务上必然失效。
- 判据：对同一字符串做 NFC 与 NFD 后 `md5` 不同，说明含可分解序列；若 NFD 后码位数量显著增加，说明藏着大量组合符。
- 同形异码用于 flag 时通常「替换而非新增」，因此字符串长度不变、`len()` 正常，只能靠 `[hex(ord(c)) for c in s]` 逐个看。

### 显示层与字节层的差异

- 终端渲染依赖字体：Noto Emoji 对 VS16 敏感，Segoe UI Emoji 会忽略部分 ZWJ；同一串在不同终端宽度不同，截图取证时不能只信肉眼。
- 浏览器 `innerText` 会丢零宽？不会，但 `textContent` 与 `innerText` 在换行与空白上不同；抓取时用 `textContent` 更接近原始码位。
- HTML 实体：`&#8203;`（U+200B）、`&#xfeff;`、`&zwnj;`、`&zwj;` 都会被浏览器解析成对应字符，源码里看不到但 DOM 里有。
- URL 与表单：浏览器会对 URL 做百分号编码，零宽字符变成 `%E2%80%8B`，抓包时按字节还原即可。
- 剪贴板：Windows 与 macOS 的富文本剪贴板可能丢掉 `Cf` 字符；用 `xclip -o -selection clipboard | xxd` 才能看到真相。
- 截图 vs 文本：题目若只给 PNG 截图，隐写一定不在「字符」层，转去查图片本身（LSB/调色板/EXIF），不要浪费时间 OCR。
- 归档：`zip` 会把文本原样存；但某些编辑器保存时自动转 NFC，交付前用 `sha256sum` 固定证据。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（码位表与规范化是否仍这样规定）｜L2 实现/库层（Python `unicodedata`、JS 字符串长度、零宽隐写库的具体版本行为）｜L3 工具/环境层（编辑器、剪贴板、终端渲染、服务端清洗）｜L4 题型/出题层（emoji 隐写题是否还常见、换成什么形态）；越靠 L1 越稳定，越靠 L3 越容易被一次编辑器或框架升级整体带走。
- **L1｜零宽字符二进制方案（U+200B/U+200C）**：仍然成立。码位与 UTF-8 字节形态由 Unicode 15.1（2023-09）与 16.0（2024-09）固定，`e2 80 8b` 与 `e2 80 8c` 不会变；判据仍是位串前 8 位为 `01100110`，对不上就先交换 0/1 映射，而不是继续往下硬解。
- **L1｜变体选择符承载（VS1–VS16 与 VS17–VS256）**：条件可用。U+FE00–FE0F 与 U+E0100–E01EF 在 Unicode 16.0 里仍是可附着、无默认语义的组合符，240 态方案的容量没有被收回；但任何一次 NFC/NFD 都会重排 base 与 VS 的归属，管道里做过 `normalize('NFC')` 的题必须先按 NFD 还原再解。
- **L1｜tag 字符藏 ASCII（U+E0020–E007F）**：窗口收窄。Emoji 16.0（2024-09）的 `emoji-test.txt` 仍只把「黑旗加区域代码」的 tag 序列列为 RGI 合法序列，其余组合在渲染端被静默忽略而字节保留；因此这类载荷只能在原始字节层取，走截图或复制粘贴必然丢。
- **L2｜Python `unicodedata` 的码位表版本**：窗口收窄。3.13（2024-10）仍停在 Unicode 15.1，3.14（2025-10）才升到 16.0.0，用 `unicodedata.name()` 判 Emoji 16.0 新码位会在 3.13 上抛 `ValueError`；跨版本脚本一律用 `name(c, '?')` 兜底，或装 `unicodedata2` 显式对齐。
- **L2｜`zwsp-steg-js` 一类零宽实现**：仍然成立。它先把数据 Base64、再把每个 Base64 字符的 6 bit 映射成零宽，这个编码顺序多年未变；直接按 8 bit 切会得到乱码，必须先按 6 bit 重组再 Base64 解码，本文 Step 3 的失败分支说的就是这一步。
- **L2｜JS 的 astral 与正则行为**：仍然成立。`'🙂'.length === 2` 与 `/u` 标志在 ES2023、ES2024 未变，Node 22（2024-04）与浏览器结果一致；不用 `[...str]` 按码位切分时，VS 与 tag 会被切成半个代理，后面统计出来的密度全错。
- **L3｜编辑器与剪贴板对 `Cf` 的保留**：窗口收窄。VS Code 与多数终端仍原样保存零宽，但 macOS 从 HFS+ 的强制 NFD 迁到 APFS 后不再一律改写，富文本剪贴板与归档工具仍会丢 `Cf`；分析前先用 `sha256sum` 固定原始副本，别用系统「另存为」。
- **L3｜服务端 NFKC 清洗**：已失效。入口做 `unicodedata.normalize('NFKC', input)` 的服务会折叠全角、连字与兼容字符，2023 年后的主流框架与 WAF 默认带这层清洗，基于兼容形式的隐写在真实目标上必然失效，只剩 CTF 自实现服务还按原文处理。
- **L4｜题型重心**：仍然成立。2023 年后 emoji 隐写从「纯零宽二进制」转向「VS 序列加多层容器」，判据是解出的字节流能被 `file` 识别成 PNG 或 ZIP；纯零宽题仍在，但通常只是第一层，后面还套着一次 Base64 或一次单字节 XOR。
- **验证**：先跑 `python3 -c "import unicodedata,sys;print(unicodedata.unidata_version,sys.version)"` 确认码位表版本，再用 `xxd -g1 a.txt` 统计 `e2 80 8` 与 `ef b8 8` 的出现密度；两处密度与可见 emoji 数量成正比，才说明承载层找对了，否则回到 Step 1 重做字符分类。

## 攻击链与解题流程

### Step 1 定位承载层

**目的**：先确认「异常字符在哪一层」，避免在错误的抽象层上解码。
**命令**：

```bash
file -i a.txt; xxd -g1 a.txt | head -5
python3 -c "import collections,unicodedata as u;s=open('a.txt',encoding='utf-8').read();print(len(s),len(s.encode()));print(collections.Counter(u.category(c) for c in s))"
```

**失败分支**：`file` 报 `ISO-8859` 或 `Non-ISO extended-ASCII` → 先 `iconv -f gb18030 -t utf-8` 转码再看；若文本是 `\u200b` 字面量（反斜杠 + u），先在代码里 `bytes(...).decode('unicode_escape')`；若内容是 HTML，先用 `html.unescape` 解实体再统计。

### Step 2 量化异常字符分布

**目的**：确定是哪种方案（几进制、有无分隔符、终止标记在哪），缩小候选。
**命令**：

```bash
python3 - <<'PY'
import sys, unicodedata as u, collections
s = open('a.txt', encoding='utf-8').read()
inv = [(i, hex(ord(c)), u.name(c, '?')) for i, c in enumerate(s) if u.category(c) == 'Cf']
print(len(inv)); [print(*x) for x in inv[:40]]
print(collections.Counter(hex(ord(c)) for c in s if u.category(c) in ('Cf','Mn')))
PY
```

**失败分支**：`Cf` 为 0 但文本仍异常 → 转查 `Mn`（组合符）与四字节字符；若异常字符全部集中在文件头/尾 → 那是 BOM 或填充，先剥掉再分析；若分布均匀但每个只出现一次 → 放弃二进制思路，走替换密码。

### Step 3 按候选方案批量解码

**目的**：一次跑完 1bit/4bit/240/二进制四套方案，用 magic 判断哪套命中。
**命令**：

```bash
python3 extract.py a.txt > cand.bin
for f in cand_*.bin; do echo "== $f"; file "$f"; xxd -l 16 "$f"; done
grep -aoE 'flag\{[^}]{1,120}\}' cand_*.bin
```

**失败分支**：四套都解不出 magic → 检查位序（MSB/LSB 反转）、字节序、以及是否先 Base64 再零宽（zwsp-steg 风格）；若解出的是可打印但无意义的串，尝试 XOR 单字节 0x00–0xFF 扫一遍；若长度总差 1–7 位，说明有起始偏移，滑动 0–7 位各试一次。

### Step 4 还原容器并取 flag

**目的**：把解码结果落成文件，按 magic 走对应的打开方式，而不是当纯文本硬看。
**命令**：

```bash
file cand.bin
unzip -l cand.bin 2>/dev/null || pngcheck -v cand.bin 2>/dev/null || binwalk cand.bin
strings -n 6 cand.bin | grep -aE 'flag|ctf'
```

**失败分支**：`file` 说 `data` → 用 `binwalk -e` 或 `foremost` 扫内嵌容器；若是 `gzip` 但解压报错，说明尾部被截断，回到 Step 3 检查终止符；若是图片但打不开，检查是否少了 PNG 的 IEND 尾。

### Step 5 验证与清洗交付

**目的**：确认 flag 唯一、可复现，并给出清洗后的干净文本便于复核。
**命令**：

```bash
python3 -c "
import unicodedata as u,hashlib
s=open('a.txt',encoding='utf-8').read()
c=''.join(ch for ch in s if u.category(ch)!='Cf')
open('clean.txt','w',encoding='utf-8').write(c)
print(hashlib.sha256(s.encode()).hexdigest()[:16], len(c))"
sha256sum cand.bin
```

**失败分支**：清洗后 flag 消失 → 说明 flag 就藏在被删的字符里，保留原始副本重解；若两次解码结果不同，检查是否有多段载荷（零宽 + VS 并存），按出现顺序分段解；若 flag 与题面给的格式不符，核对是否漏了大小写或 `-`，不要自行改写。

## 常见变体与绕过

- **纯零宽二进制**：`200B=0`、`200C=1`；判据是两者数量大致相等且总数为 8 的倍数。
- **零宽 Base64 变体**：先把字节 Base64，再把每个字符 6 bit 用零宽表示；判据是解出的 bit 流按 6 位切分后落在 `A–Za–z0–9+/` 集合内。
- **变体选择符 1bit**：`FE0E=0`、`FE0F=1`；判据是 VS 只出现这两种且紧跟在可见字符后。
- **变体选择符 4bit**：`FE00–FE0F` 全段参与；判据是出现 ≥5 种不同 VS。
- **240 态 VS**：`E0100–E01EF`；判据是字节里出现 `f3 a0 84` 起的四字节序列，且数量与可见 emoji 数量成正比。
- **tag 字符藏 ASCII**：`U+E0000 + byte`；判据是 U+1F3F4 后跟一串 U+E00xx，每个 tag 对应一个可打印字符。
- **皮肤色调 base-5**：`1F3FB–1F3FF`；判据是同一 emoji 重复出现且后面挂着不同修饰符，渲染只显示第一个。
- **同形异码替换**：Cyrillic/Greek 字母混入拉丁文本；判据是 `unicodedata.name()` 出现 `CYRILLIC`/`GREEK`，而肉眼是英文。
- **组合符叠写**：多个 U+0300–U+036F 叠在同一 base 上；判据是 NFD 后长度暴增，NFC 后哈希改变。
- **RTL override**：U+202E 让后续文本逆序显示；判据是 `xxd` 出现 `e2 80 ae`，且逻辑串与显示串顺序相反。
- **emoji 替换密码**：一张 emoji↔字母码表；判据是 emoji 种类数 ≈ 26–64，且频率分布符合自然语言。
- **ZWJ 变体选择混用**：ZWJ 当分隔、VS 当 bit；判据是两套字符同时出现且数量比固定（如 1:8）。
- **BOM 藏字节**：每个 BOM 位置代表一个 bit（有无 BOM）；判据是文件中间出现多个 `ef bb bf`。
- **HTML 实体层**：源码里是 `&#8203;` 文本；判据是原始文件可读、但 `html.unescape` 后长度暴增。

## 工具与脚本模板

- `xxd -g1 file | grep -nE 'e2 80 (8b|8c|8d|ae)|ef bb bf|ef b8 8'`：定位零宽、RTL 与 VS 的字节位置，最直接。
- `python3 -c "import unicodedata as u;print([ (hex(ord(c)),u.name(c,'?')) for c in open('a.txt',encoding='utf-8').read()])"`：逐字符列码位与名称。
- `grep -oP '\x{200b}|\x{200c}|\x{200d}|\x{feff}' a.txt | wc -l`：按类计数（GNU grep 的 `-P` 支持 `\x{}`）。
- `sed 's/\xe2\x80\x8b//g'`：快速删除 U+200B，注意 GNU sed 与 BSD sed 的 `\x` 支持差异，跨平台用 Python。
- `CyberChef`（本地 HTML）：`From Unicode` → `Strip零宽` → `From Base64` 的图形化流水线，适合快速试方案。
- `zwsp-steg-js`（npm）：标准零宽隐写实现，读它的源码能反推题目用了哪种编码顺序。
- `unidecode` / `text-unidecode`（Python）：把同形异码与全角归一，用于被替换文本的可读化。
- `unicodedata.normalize('NFC'/'NFD'/'NFKC'/'NFKD', s)`：规范化对照，四个都跑一遍看差异。
- `binwalk -e` / `foremost`：解码结果落盘后扫内嵌容器。
- `pngcheck -v`：确认解出的字节流是不是完整 PNG。
- `string-width`（npm）/ `wcwidth`（Python）：计算终端显示宽度，用于判定「显示宽度 vs 码位数量」异常。
- `fonttools`：需要检查字体里是否存在自定义 cmap 时用，属于图片/字体隐写的交叉场景。
- `sha256sum`：证据固定，避免分析过程中被编辑器改写。

```python
#!/usr/bin/env python3
# unisteg.py —— 一次性尝试零宽 / VS / tag 三种方案，输出候选字节
# 依赖：仅标准库；用法：python3 unisteg.py a.txt
import sys, unicodedata as u

s = open(sys.argv[1], encoding='utf-8').read()

ZW = {'\u200b': '0', '\u200c': '1'}
bits = ''.join(ZW[c] for c in s if c in ZW)
if bits:
    bits = bits[:len(bits) // 8 * 8]
    print('[zero-width]', bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)))

vs = [ord(c) for c in s if 0xFE0E <= ord(c) <= 0xFE0F]
if vs:
    b = ''.join('1' if v == 0xFE0F else '0' for v in vs)
    b = b[:len(b) // 8 * 8]
    print('[vs-1bit]', bytes(int(b[i:i+8], 2) for i in range(0, len(b), 8)))

nib = [ord(c) - 0xFE00 for c in s if 0xFE00 <= ord(c) <= 0xFE0D]
if len(nib) % 2 == 0:
    print('[vs-4bit]', bytes((nib[i] << 4) | nib[i+1] for i in range(0, len(nib), 2)))

tag = ''.join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007F)
if tag:
    print('[tag]', tag.encode('utf-8', 'replace'))

odd = sorted({c for c in s if u.category(c) == 'Cf' and c not in ZW})
print('[other Cf]', [(hex(ord(c)), u.name(c, '?')) for c in odd])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解码得到一堆乱码但长度是对的 | 位序反了（MSB/LSB）或 0/1 映射反了 | 先按位串打印看前 8 位是否为 `01100110`（"f"），否则翻转位序或交换 200B/200C |
| `len(s)` 与终端看到的不一致 | 终端把 VS/ZWJ 当零宽，Python 按码位计 | 以码位数为准，别用肉眼估长度 |
| 文件存盘后再读，隐写消失 | 编辑器保存时做了 NFC 或删了 `Cf` | 只读原始拷贝，用二进制工具（`xxd`）确认，不要用系统「另存为」 |
| 解出 Base64 但解不开 | 零宽方案里 6 bit 与 8 bit 混淆 | 先从位串推断分组长度：能被 6 整除且字符集在 Base64 内就是 6 bit |
| tag 字符解出全是空格 | 偏移算错（应为 `c - 0xE0000` 而非 `- 0xE0020`） | 打印 `hex(ord(c))` 与目标字符，验证 `chr(ord(c)-0xE0000) == 'f'` |
| 变体选择符解出乱序 | 文本经 NFC 后 base 变化，VS 归属错位 | 用 NFD 还原后再解，或直接按「VS 出现顺序」而不是「按 base 分组」解码 |
| 提取时程序静默退出 | 有代理项/非法字节导致 `UnicodeDecodeError` | 用 `open(..., errors='surrogatepass')` 或按 `rb` 读后手工按 UTF-8 解码 |
| 同一段文本两次哈希不同 | 剪贴板或终端做了规范化 | 从原始文件读，不经剪贴板；`sha256sum` 前后对比 |
| 零宽字符在浏览器里消失 | HTML 解析器把某些 `Cf` 当空白折叠 | 用 `textContent` 而非 `innerText`，或直接抓 `response.body` 原始字节 |

- 验证：位串前 8 位是 `01100110` 且后 8 位是 `01101100`（"fl"），才算零宽方案方向正确；否则先换映射而不是继续往下解。
- 验证：解出的字节流 `file` 命令能识别出具体类型（PNG/ZIP/JPEG），才算载荷完整；`data` 表示还差终止符或偏移。
- 验证：用两种独立实现（自写脚本 + zwsp-steg-js 或 CyberChef）解出同一结果，才算排除脚本 bug。
- 验证：`unicodedata.normalize('NFD', s)` 再 `NFC` 往返后 `sha256` 与原串一致，才说明该文本不受规范化影响、证据可靠。
- 验证：清洗后的文本 `len()` 与可见字符数一致，且 flag 原文仍在 `cand.bin` 或原始副本里，才算交付完整。
- 验证：对最终 flag 做格式校验（题面给定前缀、字符集、长度），三条都满足才提交，不要拿近似串去试。

## 进阶方向

- 写一个方案自动判别器：用位串的压缩率、字符集大小、8 位对齐后的可打印 ASCII 比例三个特征给候选方案打分，在 20 道历史题上评估准确率。
- 量化 NFC/NFD 对各类隐写方案的破坏率：同一批样本分别过 NFC、NFD、NFKC，统计仍可解的百分比，形成「方案 × 规范化」矩阵。
- 研究 tag 字符在主流编辑器（VS Code、Vim、Notepad++、浏览器 textarea）中的保留率，给出可复现的表格，用于判断题目能否用该方案出。
- 探索 240 态变体选择符的容量上限：单字符最多挂多少个 VS 而不被渲染器截断，实测 Chrome/Firefox/Safari 三端差异。
- 把同形异码检测接到 confusables.txt 上做全量映射，比较「肉眼差」与「码位差」的 ROC 曲线，找出最隐蔽的 20 组替换对。
- 研究 emoji 渲染宽度不一致导致的「隐写被肉眼误读」现象：构造同一字节序列在三种字体下的宽度差，验证是否可用于反取证。
- 分析 `innerText`/`textContent`/剪贴板三条通道对 `Cf` 字符的丢失顺序，给出「哪条通道最保真」的结论与最小复现。
- 若题目给了图片而非文本，把 OCR 结果与原始像素对比，验证是否「显示层被刻意弱化、字节层才是真载荷」。

## 参考来源

- UTS #51 Unicode Emoji（emoji 序列、变体选择符与 ZWJ 规范）：https://www.unicode.org/reports/tr51/ （访问于 2026-12-13）
- UAX #15 Unicode Normalization Forms（NFC/NFD/NFKC/NFKD 定义）：https://www.unicode.org/reports/tr15/ （访问于 2026-12-13）
- UTS #39 Unicode Security Mechanisms（同形异码与混淆检测）：https://www.unicode.org/reports/tr39/ （访问于 2026-12-13）
- Unicode 官方 confusables 表：https://www.unicode.org/Public/security/latest/confusables.txt （访问于 2026-12-13）
- 变体选择符码表（U+FE00–U+FE0F 段）：https://www.unicode.org/charts/PDF/UFE00.pdf （访问于 2026-12-13）
- Python `unicodedata` 官方文档（`category`/`name`/`normalize` 语义）：https://docs.python.org/3/library/unicodedata.html （访问于 2026-12-13）
- CyberChef 仓库（图形化编解码流水线）：https://github.com/gchq/CyberChef （访问于 2026-12-13）
- zwsp-steg-js（零宽字符隐写参考实现）：https://github.com/lorankloeze/zwsp-steg-js （访问于 2026-12-13）
