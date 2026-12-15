---
title: CTF Crypto - 密码识别与经典密码
categories:
  - crypto
topics:
  - 古典密码
  - 频率分析
  - 编码识别
  - Vigenère
  - 换位
  - CyberChef
signals:
  - 密文字母
  - 编码串
  - base64
  - 频率
  - 无密钥
load_when: 拿到一段可疑字符串/密文，不知道用了什么密码或编码时。
---

# CTF Crypto - 密码识别与经典密码

> **适用版本**: CyberChef 10.19+、Python 3.10–3.13、古典密码（Caesar/Vigenère/Playfair/Hill/换位）、现代编码（Base 系列/XX/URL/JWT）
> **最后更新**: 2026-12-14
> **覆盖**: CyberChef Magic 判定顺序、ent/binwalk 熵阈值、Kasiski 与 IC 阈值、base64 变体（URL-safe/无填充/换表）、rot47/Atbash/A1Z26、现代指纹（JWT alg:none、bcrypt $2b$、age/PGP 头）、分层解码与验证
> **参考**: CyberChef、dCode、Ciphey、pycodext、picoCTF 自定义密码题

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 只有一段字符串，没有密钥、没有代码、没有 `n/e/c`。
- 字符集落在某个明确字母表内（`A-Za-z0-9+/=`、`A-Z2-7=`、`0-9a-f`、`0/1`）。
- 字母频率肉眼偏移（大量 `E`/`T` 缺失，或 `Q`/`Z` 异常多）。
- 有分隔符（`.`/`-`/空格/`|`）或成组长度（5 字符一组、8 字符一组）。

### 5 分钟检查清单

```bash
python3 -c "s=open('c.txt').read().strip(); print(len(s), len(s)%4, len(s)%8); print(sorted(set(s)))"
file c.txt; ent c.txt            # 熵值：文本 <4.5，压缩/加密 >7.5
python3 -c "import base64;print(base64.b64decode(open('c.txt','rb').read(), validate=True)[:64])"
python3 -c "s=open('c.txt').read();from collections import Counter; c=Counter(s); print(c.most_common(5))"
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `A-Za-z0-9+/=` 且长度 %4==0 | Base64 | `b64decode(validate=True)` |
| `A-Z2-7=` 且长度 %8==0 | Base32 | `b32decode` |
| 无 `0OIl+/`，含大小写数字 | Base58 | 先试 Bitcoin 变体 |
| 可打印字符多、含 `<~ ~>` | Ascii85 | `a85decode` |
| 只有 `0`/`1`，按 5/8 分组 | 二进制/培根 | 按 5 位切映射 A/B |
| `.`/`-`/空格 | Morse | 先统分隔符再解 |
| 全大写、IC≈0.066 | 单表替换/Caesar | 频率 + `quipqiup` |
| 全大写、IC≈0.038–0.045 | Vigenère/多表 | Kasiski 求周期 |
| 二进制起始 `1f 8b`/`78 9c`/`PK` | gzip/zlib/zip | 先解压再识别 |
| 三段 `.` 分隔且 base64url | JWT | 看 header 的 `alg` |

## 核心知识点

### 1. CyberChef Magic 的判定顺序

Magic 不是「随机试」，它按固定优先级打分：

| 阶段 | 判据 | 命中后动作 | 误判风险 |
| --- | --- | --- | --- |
| 1. 文件签名 | `1f8b`/`789c`/`504b`/`ffd8` | 直接套对应解压/解析 | 低 |
| 2. 编码探测 | 字符集 + 长度模数 | From Base64/32/58/85、From Hex | 中（Base85 误判为 64） |
| 3. 熵过滤 | `ent` 值 >7.5 且非已知签名 | 判为压缩/加密，停止 | 高（短密文误判） |
| 4. 经典密码 | 字母频率 + IC | ROT13/Atbash/替换 | 中（短样本） |
| 5. 结构化文本 | JSON/XML/URL 形态 | 解析成树 | 低 |

**为什么这么排**：按「判据的确定性」从高到低排。文件签名是硬事实（`1f8b` 只能是 gzip），排第一；编码探测靠字符集与长度模数，两者独立且都容易验证，排第二；熵过滤排第三但风险最高，因为短密文的熵天然偏高，会把 20 字符的 Vigenère 误判成加密数据并停止搜索——这正是很多人「Magic 说认不出来」的真实原因；经典密码依赖频率统计，需要样本够长；结构化文本排最后，因为一旦识别成功就不再需要继续。做题时的正确用法是：**先看 Magic 停在哪一步**，停在 3 就手动降级去试经典密码，而不是换个工具重跑。

### 2. 熵阈值与工具判读

| 工具 | 输出 | 阈值 | 用途 | 陷阱 |
| --- | --- | --- | --- | --- |
| `ent` | 熵（bits/byte） | <4.5 文本；4.5–6 编码文本；>7.5 压缩/加密 | 判断「是不是还要解码」 | 短样本（<100B）不可靠 |
| `binwalk` | 内嵌文件签名 | 任意 | 找嵌套 zip/png/gzip | 对加密数据会误报 |
| `file` | 类型串 | — | 快速确认文本/二进制 | 不看内容只信魔数 |
| CyberChef Magic | 建议操作链 | — | 一键多层 | 见上一节的停止条件 |
| `chardet`/`file -i` | 编码猜测 | — | GBK/UTF-16 混淆 | 短中文串常猜错 |

**为什么这么排**：按「输入长度要求的严格程度」排。`ent` 与 `binwalk` 都对长度敏感，越长的样本结论越可信，所以列在最前并标注「短样本不可靠」；`file` 只看头部魔数，几乎零成本但只能回答「是不是二进制」；CyberChef Magic 排第四，是因为它内部就调用了前几项，属于「二次判读」；`chardet` 排最后，是因为它只在「乱码但像是文本」时才有意义。做题判据：`ent` 给出 7.9 而你手上只有 64 字节，这几乎必然是短样本偏差，继续按 Base64 试解而不是相信「加密」。

### 3. Kasiski 与 IC：求 Vigenère 周期的两个判据

| 方法 | 判据 | 有效期 | 需要的密文量 |
| --- | --- | --- | --- |
| Kasiski（重复片段间距 GCD） | 同一三元组重现的间距取 GCD | 重复片段 ≥3 次 | ≥200 字符 |
| IC 分组扫描 | 假设周期 k，把密文按 k 分组，各组 IC 平均 | 组内 IC 逼近 0.066 | ≥300 字符且 k ≤ 20 |
| Friedman 公式 | `k ≈ 0.027n/(IC_total - 0.038n + 0.065)` | 快速估周期 | ≥200 字符 |
| 卡方拟合 | 每组做 Caesar 位移的 χ² 最小值 | 定具体密钥 | 每组 ≥50 字符 |
| 已知明文 | 用 `FLAG`/`THE` 反推密钥段 | 任意长度 | 只需已知片段 |

**为什么这么排**：按「结论的强度」排。Kasiski 给出的是周期候选，可能被短重复误导，但它是唯一不依赖统计假设的方法，所以排第一作为交叉验证；IC 分组扫描排第二，因为它的判据是「组内 IC 恢复到 0.066」这个可量化的收敛；Friedman 公式排第三，只能给近似值且对 n 敏感；卡方拟合是「定具体密钥」的最终步骤，排在确定周期之后；已知明文排最后但最强——CTF 题常把 `flag{` 放在开头，直接用它推前 5–6 个密钥字符，再用 IC 补全。判据顺序：先 Kasiski + IC 两个都指向同一个 k 才可信，只看一个容易错。

### 4. Base64 的四个变体与换表

| 变体 | 字符差异 | 判据 | 解码方式 |
| --- | --- | --- | --- |
| 标准 | `+/` 且补 `=` | 长度 %4==0 | `b64decode` |
| URL-safe | `-_` 替代 `+/` | 出现 `-` 或 `_`，无 `+/` | `urlsafe_b64decode` |
| 无填充 | 长度 %4 ∈ {2,3} | 末尾无 `=` | 手动补 `=` 到 %4==0 |
| 换表 | 字母表被置换 | 解出乱码但字符集合法 | `bytes.maketrans` 换回标准表 |

**为什么这么排**：按「改动量从小到大」排。标准变体什么都不用做；URL-safe 只换两个字符，判据看一眼就能定；无填充要补 `=`，但补多少由长度模数唯一确定；换表必须知道自定义字母表，而字母表通常藏在题目代码或另一段数据里，所以排最后。第四列的判据是「解出乱码但字符集合法」——注意这与「不是 Base64」不同：`validate=True` 抛错说明字符集不合法，解出乱码才说明是换表。做题时先跑 `urlsafe_b64decode`，失败再补 `=`，都失败才怀疑换表。

### 5. rot47 / Atbash / A1Z26 / 培根：四类「无密钥」替换

| 密码 | 变换 | 字符域 | 判据 | 输出特征 |
| --- | --- | --- | --- | --- |
| ROT13 | `+13 mod 26` | `A-Za-z` | 大小写保持、字母全在域内 | 再 ROT13 还原 |
| ROT47 | `+47 mod 94` | 全部可打印 ASCII（`!`–`~`） | 出现标点混杂、字母数字比异常 | 再 ROT47 还原 |
| Atbash | `A↔Z`、`a↔z` | `A-Za-z` | 频率镜像（`E`↔`V`） | 高频字母变 `L`/`V` |
| A1Z26 | `A=1`…`Z=26` | 数字 + 分隔符 | `1-26` 范围内数字成组 | 数字串 |
| 培根 | 5 位一组映射 A/B | 二值 | 长度 %5==0，仅两种符号 | `AAAAA`=A |

**为什么这么排**：按「字符域从小到大」排。ROT13 只在字母上动，是最常见的热身；ROT47 覆盖全部可打印字符，所以「有标点也有字母」的串要优先试它；Atbash 同样是字母域但方向相反，判据是频率镜面而不是移位；A1Z26 把字母域映射到数字域，出现了分隔符与新字符集，所以判据改为「数字范围」；培根把一切压成二值，能容纳这两种符号的隐藏载体最多（大小写、字体、颜色），识别时反而最难。做题顺序：先看域（字母/可打印/数字/二值），域定了答案基本就定了。

### 6. 现代密码与序列化指纹

| 指纹 | 出现形式 | 含义 | 处理 |
| --- | --- | --- | --- |
| JWT 三段 | `xxx.yyy.zzz` 且 base64url | 头部含 `alg` | `alg:none` 时删签名段即可 |
| bcrypt | `$2a$`/`$2b$`/`$2y$` + cost + 22 字符 salt | cost 是 2 的幂 | `hashcat -m 3200` |
| Argon2 | `$argon2id$v=19$m=...,t=...,p=...` | 内存/迭代/并行参数 | `-m 34000`（argon2id） |
| age | `age-encryption.org/v1` 开头 | X25519 + ChaCha20-Poly1305 | 需私钥，无法爆破 |
| PGP | `-----BEGIN PGP MESSAGE-----` | 混合加密 | 需私钥或口令 |
| OpenSSH 私钥 | `-----BEGIN OPENSSH PRIVATE KEY-----` | 有口令可爆破 | `ssh2john` |
| PKZIP | `PK\x03\x04` | 可能带 ZipCrypto/AES | `zip2john` 定类型 |
| 7z/RAR | `7z\xbc\xaf`/`Rar!\x1a` | 压缩 + 加密 | `7z2john`/`rar2john` |

**为什么这么排**：按「能否离线爆破」排。JWT 排第一是因为 `alg:none` 是逻辑漏洞而非密码学问题，删掉签名段就能过，零成本；bcrypt/Argon2 排第二，它们有明确参数与成熟 hashcat 模式；age/PGP 排第三，它们的前提是「拿到私钥或口令」，没有私钥就完全无解，属于「先找密钥材料再看格式」；压缩包排最后，因为要先转 john 格式再破解，链路最长但最常见。做题判据：先 `head -c 40` 看头部字符串，命中哪一行就照该行的处理走，别对 `age` 一类做暴力尝试。

### 7. 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（古典密码的代数结构）｜L2 实现/库层（CyberChef、Ciphey、Python `base64`/`codecs`）｜L3 环境层（浏览器、Node、Python 版本）｜L4 题型层（纯古典题占比）。
- **L1｜单表与多表替换的数学结构**：仍然成立。Caesar 26 密钥、Affine `gcd(a,26)=1` 的 312 密钥空间、Vigenère 逐列退化都是代数事实，决定成败的是密文长度与字母表封闭性。
- **L1｜IOC 与频率判据**：仍然成立。英文 ≈0.0667、均匀 ≈0.0385 是统计常数；50 字符以下不可靠，短文本要靠 `FLAG`/`THE` 已知明文匹配。
- **L2｜CyberChef 10.19（2024）的 Magic**：条件可用。按熵与频率打分、多层 Base 仍能剥；对「Vigenère + 关键词表」仍要手工；构建要求 Node 18+。
- **L2｜Ciphey 的 Python 版**：已失效。PyPI 包停在 2021 年 5.x，旧 `numpy`/`py3dns` 在 Python 3.13 装不起来，官方已转 Rust 重写。
- **L3｜Python 3.13 的 `base64.b64decode`**：仍然成立但需注意默认 `validate=False` 会静默丢非字母表字符，识别脚本要先判字符集再解。
- **L3｜Base85 家族两个字母表**：条件可用。`b85decode`（RFC 1924 变体）与 `a85decode`（Adobe Ascii85）字符集不同，`<~ ~>` 只属于后者，先看定界符再选函数。
- **L3｜Enigma 与 Playfair 库现状**：窗口收窄。`py-enigma` 多年未更新，Python 3.13 下要自己实现转子与反射器；出题方多用自写实现。
- **L4｜题型现状**：仍然成立。picoCTF 2023–2025 仍有「分层编码 + 古典密码」入门题，但真实比赛里古典题更多是多层题的第一层。
- **验证**：`python3 -c "s=open('c.txt').read().strip(); print(len(s)%4, len(s)%8, sorted(set(s))[:20])"` 看模数与字符集，`base64.b64decode(s, validate=True)` 抛 `binascii.Error` 即非 Base64。

## 攻击链与解题流程

### Step 1：规范化并记录字符集

**前置条件**：拿到一段字符串文件（`c.txt`）或题面里的一段密文。

**命令**：

```bash
python3 - <<'PY'
s = open('c.txt').read().strip()
print('len', len(s), 'mod4', len(s) % 4, 'mod8', len(s) % 8)
chars = sorted(set(s))
print('charset', chars)
print('printable_ratio', sum(c.isprintable() for c in s) / len(s))
PY
ent c.txt
```

**预期输出**：`len 128 mod4 0 mod8 0`；`charset` 落在 `A-Za-z0-9+/=` 或 `A-Z2-7=`；`ent` 给 5.0–6.0（编码文本）。成功判据：字符集能唯一对应到某个字母表，且长度模数符合该编码的块长。

**失败分支**：
- 字符集含 `\x00`–`\x1f` 控制字符 → 是二进制而非文本，用 `xxd c.txt | head` 看十六进制，转 Step 2 的签名判定。
- `printable_ratio` ≈ 0.4 且 `ent` > 7.5 → 已加密或压缩，先试 `file` 与 `binwalk` 找签名。
- 长度模数同时满足 4 和 8 → 优先按 Base32 试（`A-Z2-7=` 是更窄的字符集，先排除更强的约束）。

### Step 2：按签名与字符集剥离编码层

**前置条件**：Step 1 已确认是文本或已定位二进制头。

**命令**：

```bash
python3 - <<'PY'
import base64, binascii
s = open('c.txt','rb').read().strip()
for name, fn in [('b64', lambda b: base64.b64decode(b, validate=True)),
                 ('b64url', lambda b: base64.urlsafe_b64decode(b + b'=' * (-len(b) % 4))),
                 ('b32', base64.b32decode),
                 ('b85', base64.b85decode),
                 ('a85', base64.a85decode),
                 ('hex', base64.b16decode)]:
    try:
        print(name, fn(s)[:48])
    except (binascii.Error, ValueError) as e:
        print(name, 'FAIL', type(e).__name__)
PY
```

**预期输出**：恰好一个函数成功并吐出可读或含已知签名的字节；其余报 `binascii.Error`。成功判据：解出内容里出现 `flag`/`{`/`1f8b`/`PK` 之一。

**失败分支**：
- 全部 `FAIL` → 字符集合法但不是这些编码，检查 `-`/`_`（Base64 换表）或 `0OIl`（Base58）。
- 只有 `b64` 成功但内容乱码 → 换表 Base64，按第 4 节用 `bytes.maketrans` 换回标准表再解。
- 解出又像另一种编码 → 循环执行本步，直到 `ent` < 4.5 或出现可读文本。

### Step 3：判断替换还是换位

**前置条件**：编码层已剥完，得到纯字母密文。

**命令**：

```python
from collections import Counter
s = open('c.txt').read()
s = ''.join(c for c in s.upper() if c.isalpha())
n = len(s)
c = Counter(s)
ioc = sum(v * (v - 1) for v in c.values()) / (n * (n - 1))
print('n', n, 'ioc', round(ioc, 4))
print(c.most_common(6))
for k in range(1, 21):
    groups = [s[i::k] for i in range(k)]
    avg = sum(
        (lambda g: sum(v * (v - 1) for v in Counter(g).values()) / (len(g) * (len(g) - 1)) if len(g) > 1 else 0)(g)
        for g in groups
    ) / k
    print(k, round(avg, 4))
```

**预期输出**：`ioc` ≈ 0.066 → 单表替换或换位（看第 4 步的字母序是否自然）；`ioc` ≈ 0.04 → 多表，`k=` 那一列在某个 k 处明显跳高（如 `k=7 avg 0.064`）。成功判据：IOC 与分组扫描给出互不矛盾的方向。

**失败分支**：
- `n < 50` → 统计不可靠，跳过此步，直接找已知明文（`flag{`、`the`）。
- 所有 k 的 avg 都接近 0.038 → 可能是同音替换或含大量噪声，改做双字母频率（`TH`/`HE`/`IN`）。
- `ioc` 很高且字母序自然 → 是换位（频率保留但顺序乱），转第 4 步的栅栏/列换位。

### Step 4：破具体密钥

**前置条件**：Step 3 已定方向（单表/多表/换位）。

**命令**：

```python
# Caesar：26 次爆破，按英文常见词打分
def caesar(s, k):
    return ''.join(chr((ord(c) - 65 + k) % 26 + 65) if c.isupper() else c for c in s)

for k in range(26):
    t = caesar(s, k)
    if any(w in t.lower() for w in ('the', 'flag', 'and')):
        print(k, t)

# Vigenère：已知周期 k，逐列做 Caesar（卡方最小）
import string
def break_vig(s, k):
    key = []
    for i in range(k):
        col = s[i::k]
        best = max(range(26), key=lambda sh: sum(
            1 for ch in caesar(col, -sh).lower() if ch in 'etaoin'))
        key.append(string.ascii_uppercase[best])
    return ''.join(key)
print('key =', break_vig(s, 7))
```

**预期输出**：Caesar 只有一个 k 使输出含 `the`/`flag`；Vigenère 输出 7 字母密钥，用它解全文得到英文。成功判据：解出文本的可读词比例 >70%。

**失败分支**：
- Caesar 无候选 → 不是移位，试 Atbash（`A↔Z`）或 ROT47（全部可打印域）。
- Vigenère 密钥解出但全文仍乱 → 周期取错（Kasiski 与 IC 必须一致），回到 Step 3 重扫。
- 单表替换无法收敛 → 用 `quipqiup` 或 `subbreaker`，并先把 `flag{}` 形态喂成已知明文。

### Step 5：验证并取 flag

**前置条件**：已解出候选明文。

**命令**：

```bash
echo "$PLAINTEXT" | grep -oiE '(flag|ctf)\{[^}]{4,}\}'
echo "$PLAINTEXT" | python3 -c "import sys,re;s=sys.stdin.read();w=re.findall(r'[A-Za-z]{2,}',s);print(len(w), len(s))"
```

**预期输出**：正则命中 `flag{...}`；英文词数与长度比例合理（≈ 每 6 字符一词）。成功判据：flag 形态正确且明文语义连贯。

**失败分支**：
- 无 flag 形态 → 明文可能还要再过一层（如取每段首字母），按题目提示再做一次提取。
- 命中但不像 flag（如 `flag{test}`） → 是中间态模板，说明还有一层未剥。
- 明文可读但 flag 位置不对 → 检查是否漏了换位后的行列读取方向（行读/列读互换）。

## 常见变体与绕过

- **多重 Base**：`base64(base32(...))`，每层都要重跑字符集判定，不能靠「解一次」。
- **自定义字母表**：Base64 换表，解出乱码但字符集合法，用 `maketrans` 换回标准表。
- **异或 + Base**：先 XOR（常见单字节）再 Base64，`ent` 会先高后低。
- **大小写/培根**：用两种字体或大小写编码，长度 %5==0 是关键判据。
- **Morse 变体**：`.`/`-` 换成 `0/1` 或 `A/B`，先归一化分隔符再解。
- **中文编码**：GBK/UTF-16 混淆，`file -i` 与 `chardet` 都可能猜错，直接按 `utf-16le`、`gbk` 逐个试。
- **URL 编码套 Base**：`%XX` 先 `unquote`，否则字符集判定必然失败。
- **压缩后加密**：`1f8b` 解出仍高熵，说明是「压缩再加密」，要分开处理两阶段。
- **JWT alg:none**：删掉第三段签名、把 `alg` 改成 `none` 即可，无需破密钥。
- **图片/音频隐写**：先 `binwalk` 找嵌入段，隐写内容常又是 Base64。

## 工具与脚本模板

### Base 自动尝试

```python
import base64, binascii
s = open('c.txt','rb').read().strip()
for name, fn in [('b64', lambda b: base64.b64decode(b, validate=True)),
                 ('b64url', lambda b: base64.urlsafe_b64decode(b + b'=' * (-len(b) % 4))),
                 ('b32', base64.b32decode),
                 ('b16', base64.b16decode),
                 ('a85', base64.a85decode),
                 ('b85', base64.b85decode)]:
    try:
        print(name, fn(s)[:64])
    except (binascii.Error, ValueError):
        pass
```

### 频率与 IOC

```python
from collections import Counter
def ioc(s):
    c = Counter(s); n = len(s)
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1)) if n > 1 else 0.0

def freq(s, top=10):
    return Counter(x for x in s.upper() if x.isalpha()).most_common(top)
```

### Vigenère 周期扫描

```python
def scan_period(s, max_k=20):
    out = []
    for k in range(1, max_k + 1):
        groups = [s[i::k] for i in range(k)]
        avg = sum(ioc(g) for g in groups) / k
        out.append((k, round(avg, 5)))
    return sorted(out, key=lambda x: -x[1])[:5]
```

### 工具清单

- `CyberChef` — Magic、From Base 系列、ROT 系列（浏览器可用）
- `ent` — 熵值判定
- `binwalk` — 内嵌文件签名扫描
- `file` — 魔数快速判定
- `dCode` — 古典密码在线识别与求解
- `quipqiup` — 单表替换自动求解
- `subbreaker` — 替换密码统计求解（Python）
- `hashcat` — bcrypt/zip/pgp 离线爆破
- `ssh2john` / `zip2john` / `rar2john` — 转 hashcat/john 格式
- `pycodext` — 上百种编码的 Python 实现
- `xxd` / `hexdump` — 十六进制查看

```python
# 只读脚本：对文件做完整分层识别（不改写任何内容）
import base64
import binascii
import math
import sys
from collections import Counter

def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())

data = open(sys.argv[1], 'rb').read()
print(f'bytes={len(data)} entropy={entropy(data):.3f}')
print('head', data[:16].hex())

for _ in range(6):
    if entropy(data) < 4.5 or b'flag' in data or b'{' in data:
        break
    for name, fn in [('b64', lambda b: base64.b64decode(b, validate=True)),
                     ('b64url', lambda b: base64.urlsafe_b64decode(b + b'=' * (-len(b) % 4)))]:
        try:
            nxt = fn(data)
        except (binascii.Error, ValueError):
            continue
        print('layer', name, '->', nxt[:40])
        data = nxt
        break
    else:
        print('no layer matched')
        break

print('final', data[:200])
```

脚本只读文件并按「熵高就继续剥、熵低就停」的循环工作，每层打印命中函数与熵变化，是判断「是不是还有一层」最直接的依据。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把编码当加密 | 解出乱码就放弃 | 先按字符集判定，再决定是不是加密 |
| 相信 Magic 的停止点 | 「认不出来」 | 停在熵过滤时手动降级试经典密码 |
| 忽略无填充 Base64 | `binascii.Error: Invalid base64` | 按 `-len(b) % 4` 补 `=` |
| 换表当损坏 | 字符集合法但乱码 | 用 `maketrans` 换回标准字母表 |
| IOC 用在短样本 | 判断成多表 | <50 字符改找已知明文 |
| Kasiski 与 IC 不一致 | 密钥解出来全文仍乱 | 两个判据必须指向同一周期 |
| Base85 选错函数 | 解出乱码或抛错 | 有 `<~ ~>` 用 `a85decode`，否则 `b85decode` |
| 对 age/PGP 做爆破 | 永远出不来 | 前提是拿到私钥，回头找密钥材料 |
| 中文编码猜错 | 乱码 | 直接逐个试 `utf-16le`/`gbk`/`big5` |

## 进阶方向

- 自动求解器（Ciphey 的 Rust 版、LLM 辅助判定）。
- 古典密码与现代编码的组合题（先剥编码再破古典）。
- 自定义密码的已知明文攻击（用 `flag{` 反推密钥结构）。
- 语音/图像隐写中的编码（先提取再识别）。
- 同音替换与多表变体（自动密钥、Gronsfeld）。

## 参考来源

- [CyberChef](https://gchq.github.io/CyberChef/) — 访问于 2026-12-14
- [dCode 密码工具](https://www.dcode.fr/) — 访问于 2026-12-14
- [Ciphey](https://github.com/Ciphey/Ciphey) — 访问于 2026-12-14
- [pycodext (PyPI)](https://pypi.org/project/pycodext/) — 访问于 2026-12-14
- [RFC 4648 - Base16/32/64 编码](https://datatracker.ietf.org/doc/html/rfc4648) — 访问于 2026-12-14
- [RFC 1924 - Base85 字母表](https://datatracker.ietf.org/doc/html/rfc1924) — 访问于 2026-12-14
- [RFC 7519 - JWT](https://datatracker.ietf.org/doc/html/rfc7519) — 访问于 2026-12-14
- [picoCTF 自定义密码逆向](https://picoctfsolutions.com/posts/custom-cipher-reversing-ctf) — 访问于 2026-12-14
