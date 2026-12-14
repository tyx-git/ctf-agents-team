---
title: CTF Crypto - 古典密码、编码与哈希缺陷
categories: ["crypto"]
topics:
  - classical cipher
  - Caesar
  - Vigenere
  - Playfair
  - Affine
  - Enigma
  - XOR
  - one-time pad
  - length extension
  - HMAC
  - CRC
signals:
  - Caesar
  - Vigenere
  - Playfair
  - Affine
  - Enigma
  - XOR
  - OTP reuse
  - length extension
  - HMAC
  - CRC32
load_when: 题目给出纯字母密文、多条等长密文、形如 H(secret||data) 的签名接口、CRC32 校验值或层层编码的字符串，需要识别古典密码、复用密钥流或伪造哈希与校验值。
---
# CTF Crypto - 古典密码、编码与哈希缺陷
> **适用版本**: Python 3.8+, PyCryptodome 3.x, hlextend 0.1+, CRC RevEng 3.x
> **最后更新**: 2026-11-28
> **覆盖**: Caesar/Atbash/Affine、Vigenere 与 Kasiski、Playfair、Enigma、XOR 与 OTP 复用、MD5/SHA1/SHA256 长度扩展、HMAC 误用、CRC 逆向、编码套壳
> **参考**: RFC 2104/1321/6234、SkullSecurity 长度扩展长文、CRC RevEng 目录、Cryptopals、CryptoHack
---
## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [单表替换：Caesar、Atbash 与 Affine](#单表替换caesaratbash-与-affine)
  - [多表替换：Vigenere 与 Kasiski](#多表替换vigenere-与-kasiski)
  - [双字母替换：Playfair](#双字母替换playfair)
  - [转轮机：Enigma](#转轮机enigma)
  - [XOR 与 OTP 复用](#xor-与-otp-复用)
  - [Merkle-Damgard 与长度扩展](#merkle-damgard-与长度扩展)
  - [HMAC 的误用面](#hmac-的误用面)
  - [CRC 的线性与伪造](#crc-的线性与伪造)
  - [编码层与密码层的剥离](#编码层与密码层的剥离)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)
---
## 识别与 Triage
古典、编码、哈希题没有参数可读，信息在密文形态与题面接口里：先量字符集、长度、熵，
再决定能否直接穷举。26/312/256 次能解决的，不要先上频率分析。

| 观察到的形态 | 大概率是 | 首选手法 |
|--------------|----------|----------|
| 仅 A–Z，长度短，分布单峰 | Caesar/Atbash/Affine/关键词表 | 26 或 312 次穷举 |
| 重复三元组，IC 落在 0.038–0.048 | Vigenere/Beaufort | 定密钥长再逐列移位 |
| 偶数长度、无单字母词、字母表 25 个 | Playfair | 5x5 方阵 + digraph 规则 |
| 五字母大写分组，字母永不解回自身 | Enigma | 转子/反射器/接线板搜索 |
| 字节串长度≈明文，`{`/`}` 位被改动 | XOR | 单字节全扫或 crib |
| 多条等长密文，无结构 | OTP 复用 | C1⊕C2 后 crib dragging |
| 源码 `md5(secret + data)` 可提交 data | 长度扩展 | hlextend/hash_extender |
| 给出 crc32 并要求构造数据 | CRC 伪造 | GF(2) 线性求解 |
| 分层 base64/hex，解一层仍乱码 | 编码套壳 | 逐层剥离 |

五分钟清单：记长度与字符集占比（`%4==0`、`%8==0`、偶数长度分别指向 Base64/32/Hex）；
找 `flag{`、`ctf{`、`PK\x03\x04` 等格式串，已知明文位置决定后续手法；读源码确认
密钥是否硬编码、是否 `secret + msg`、比较是否 `==`、MAC 是否截断；单字节 XOR 全扫
0–255 按可打印比例排序，成本极低。字母表封闭（只有 26 字母）、空格标点是否保留、
大小写是否被压平——这三条决定"古典"还是"现代"，三项成立就不要往 RSA/AES 想。
## 核心知识点
### 单表替换：Caesar、Atbash 与 Affine
- Caesar：`E(x) = (x + k) mod 26`，26 个密钥，ROT13 自逆。
- Atbash：`x -> 25 - x`，自逆，常与 Caesar 叠加成两步。
- Affine：`E(x) = (a*x + b) mod 26`，需 `gcd(a,26)=1`，密钥空间 `12*26=312`。
- 关键词表：字母表被关键词重排，穷举无效，用频率 + 短词 + quipqiup。

英文单字母频率（%）：E 12.7、T 9.1、A 8.2、O 7.5、I 7.0、N 6.7；密文短于 50 字符
时频率不可靠，优先用 `THE`/`FLAG` 做已知明文匹配。

```python
def caesar(ct, k):
    return ''.join(chr((ord(c) - 65 - k) % 26 + 65) if c.isupper() else c for c in ct)

def affine_dec(ct, a, b):
    inv = pow(a, -1, 26)                      # Python 3.8+ 支持模逆
    return ''.join(chr((inv * (ord(c) - 65 - b)) % 26 + 65) if c.isupper() else c for c in ct)
```
穷举结果按"含 `THE`/`FLAG`/可读单词"筛，不要肉眼逐条扫。

### 多表替换：Vigenere 与 Kasiski
位移随位置变化，单字母频率被抹平，突破口是密钥长度：IC 约 0.0667（英文自然语言）
对 0.0385（26 字母均匀），按长度 L 切列后若 L 猜对，每列退化成单表替换。
Kasiski 用重复三元组间距的最大公约数作候选；平均 IC 法对 L=1..20 取峰值；
逐列 26 次 Caesar 穷举取 IC 或卡方最高者。变体：Beaufort 用 `P = K - C`，
Gronsfeld 密钥是数字，Autokey 把明文接在密钥后。

```python
import string

def vig(ct, key, decrypt=True):
    out, j = [], 0
    for c in ct:
        if c.isalpha():
            s = ord(key[j % len(key)].upper()) - 65
            s = -s if decrypt else s
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + s) % 26 + base))
            j += 1
        else:
            out.append(c)
    return ''.join(out)

def ic(text):
    s = [c.lower() for c in text if c.isalpha()]
    n = len(s)
    return sum(s.count(c) * (s.count(c) - 1) for c in set(s)) / (n * (n - 1)) if n > 1 else 0.0

def keylen(ct, n=20):
    return sorted(((sum(ic(ct[i::L]) for i in range(L)) / L, L) for L in range(1, n + 1)), reverse=True)[:5]

def break_vigenere(ct, L):
    key = ''.join(max(string.ascii_uppercase, key=lambda k: ic(vig(ct[i::L], k))) for i in range(L))
    return key, vig(ct, key)
```
`vig(ct[i::L], k)` 的单字符密钥就是"整列移位 k"，IC 最高即正确移位；
密文不足 100 字符时用 Kasiski 与 IC 交叉验证，再人眼确认前几个词。

### 双字母替换：Playfair
5x5 方阵把字母两两加密，破坏单字母频率但保留 digraph 结构：密钥去重入阵、
I/J 合并、补足剩余字母；同行右移一格、同列下移一格、异行异列取矩形另两角；
明文重复字母间插 `X`，奇数末尾补 `X`。解密后要手工删填充的 `X`，
`XX` 也可能是真实字母，别无条件删。

```python
def square(key):
    s = [c for c in key.upper().replace("J", "I") if c.isalpha()]
    seen = list(dict.fromkeys(s))
    return seen + [c for c in "ABCDEFGHIKLMNOPQRSTUVWXYZ" if c not in seen]

def playfair_dec(ct, key):
    sq = square(key)
    pos = {c: i for i, c in enumerate(sq)}
    out = []
    for i in range(0, len(ct) - 1, 2):
        ra, ca = divmod(pos[ct[i]], 5)
        rb, cb = divmod(pos[ct[i + 1]], 5)
        if ra == rb:
            out += [sq[ra * 5 + (ca - 1) % 5], sq[rb * 5 + (cb - 1) % 5]]
        elif ca == cb:
            out += [sq[((ra - 1) % 5) * 5 + ca], sq[((rb - 1) % 5) * 5 + cb]]
        else:
            out += [sq[ra * 5 + cb], sq[rb * 5 + ca]]
    return ''.join(out)
```
`playfair_dec("BMODZBXDNABEKUDMUIXMMOUVIF", "playfair example")` 输出
`HIDETHEGOLDINTHETREXESTUMP`（填充 X 仍在）。密钥未知时枚举题名、作者、
`playfair`、`monarchy` 等关键词，或用明文 digraph 反推方阵。

### 转轮机：Enigma
由转子、反射器、接线板、环设置组成；每键最右转子先转，到缺口带动左邻，
存在"双步进"异常。两个结构事实最有用：反射器使加密自逆，且任何字母都不加密成
自身，这条否定大量 crib 位置，是剪枝核心；五字母分组、无空格是德军电报惯例。
密钥空间（转子顺序、初始位置、环设置、接线板）巨大，必须靠 crib 剪枝，不能盲搜。
自研实现题先核对转子接线表与反射器映射，再确认 `ring setting` 是 A=1 还是 A=0，
off-by-one 是主要坑。

```python
from enigma.machine import EnigmaMachine       # pip install py-enigma

m = EnigmaMachine.from_key_sheet(rotors='II IV V', reflector='B',
    ring_settings='B U L', plugboard_settings='AV BS CG DL FU HZ IN KM OW RX')
m.set_display('WXC')
print(m.process_text('KCH'))                  # 加解密同一操作
```
转子左右顺序与 ring/display 含义以库文档为准；对接自研实现前先加密已知串校准。

### XOR 与 OTP 复用
- 单字节 XOR：`C = P ^ k`，k 只有 256 种，全扫后按可打印比例与频率排序。
- 重复密钥：先定长度再按列退化为单字节问题；定长度用归一化汉明距离
  （Cryptopals Set 1 第 6 题），取相邻块异或后比特 1 个数的均值最小者。
- OTP 复用：同密钥流加密两条明文时 `C1^C2 = P1^P2`，密钥被消掉。

crib dragging：假设 P1 某处是 `flag{`，与 `C1^C2` 对应段异或得到 P2 片段，
判读后向前后扩展。空格启发式：`0x20 ^ 字母 = 该字母大写`，所以 `C1^C2`
落在 `A-Z/a-z` 区间的字节，很可能有一条明文是空格。

```python
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def crib_drag(c1, c2, crib, min_ratio=0.8):
    x = xor(c1, c2)
    for i in range(len(x) - len(crib) + 1):
        cand = xor(x[i:i + len(crib)], crib)
        if sum(chr(c).isalnum() for c in cand) / len(cand) >= min_ratio:
            print(f"{i:4d}  {cand}")
```
三条以上密文时用投票法：每个位置枚举 256 个候选明文字节，统计"能让其余密文
位置解出可打印字符"的票数，取最高者。

### Merkle-Damgard 与长度扩展
MD5、SHA-1、SHA-256 都是分块迭代压缩，最后一块输出即摘要；填充是先补 `0x80`、
再补 `0x00`、末尾放 64 位大端比特长度（SHA-512 为 128 位）。所以 `H(secret || data)`
泄露后无需 secret 即可续算：把已知摘要当压缩函数的中间状态，从填充之后继续喂数据，
伪造 `s || m || padding || evil` 的摘要。必须知道或爆破 secret 长度（一般 1..64），
逐个试并挑服务端接受的；伪造数据含 `0x80` 与 `\x00`，必须二进制安全，
URL 编码/JSON 转义常破坏攻击；不适用 SHA-3/BLAKE2（海绵结构）、SHA-512/256
（不同 IV 且截断）、HMAC。

```python
import hlextend                                # pip install hlextend

sha = hlextend.new('sha256')
data = sha.extend(b'&admin=1', b'user=guest', 16, known_hash_hex)
print(data, sha.hexdigest())                   # data 已含 glue padding，按字节发送
```

```bash
hash_extender --data 'user=guest' --secret 16 --append '&admin=1' \
  --format sha256 --signature <hex>
```

### HMAC 的误用面
HMAC 是 `H((K^opad) || H((K^ipad) || m))`，两次压缩，天然免疫长度扩展。
出问题的是"看起来像 HMAC"的代码：

- `H(key || msg)` 或 `md5(secret + data)`：不是 HMAC，直接长度扩展。
- 用 `==` 比较摘要：逐字节短路，可做时序侧信道，单字节最多 256 次尝试，正确写法是 `hmac.compare_digest(a, b)`。
- MAC 被截断（前 4/8 字节）：碰撞空间骤降，可离线爆破或在线枚举。
- key 为空、硬编码、等于消息或来自用户输入：等价于没有认证。
- JWT 的 alg 混淆（RS256 公钥当 HS256 密钥、`alg: none`）见 `knowledge/web-auth-jwt.md`。

判定顺序：先确认是否真是 HMAC 构造，再看比较方式，最后看 key 来源与长度。

### CRC 的线性与伪造
CRC 由 `width`、`poly`、`init`、`refin/refout`、`xorout` 唯一确定。CTF 里九成是
CRC-32/ISO-HDLC，即 zlib 的 `binascii.crc32`：`poly=0x04C11DB7, init=0xFFFFFFFF,
refin=refout=true, xorout=0xFFFFFFFF`。关键性质：对固定前缀，CRC 是后缀比特的
仿射函数（线性 + 常数），给定目标可在 4 字节后缀空间解 32 元 GF(2) 线性方程组，
比 2^32 爆破快得多，也是"构造碰撞"类题的标准解法。

```python
import binascii

def forge_crc32(msg, target, n=4):
    base = binascii.crc32(msg + b"\x00" * n) & 0xFFFFFFFF
    basis = {}
    for j in range(8 * n):
        s = bytearray(n)
        s[j // 8] = 1 << (7 - j % 8)
        v = (binascii.crc32(msg + bytes(s)) & 0xFFFFFFFF) ^ base
        x = 1 << j
        while v:
            b = v.bit_length() - 1
            if b in basis:
                v ^= basis[b][0]
                x ^= basis[b][1]
            else:
                basis[b] = (v, x)
                break
    v, x = target ^ base, 0
    while v:
        b = v.bit_length() - 1
        if b not in basis:
            return None
        v ^= basis[b][0]
        x ^= basis[b][1]
    out = bytearray(n)
    for j in range(8 * n):
        if (x >> j) & 1:
            out[j // 8] |= 1 << (7 - j % 8)
    return bytes(out)
```

参数未知时：`reveng -w 16 -s <样本1> <样本2>` 反推宽度与多项式，`-C` 直接查目录；
Python 用 `crccheck`（`Crc32.calc(data)`）；宽度 ≤8 时可枚举 256 个单字节后缀。
`refin/refout` 会改变字节内位序，抄参数别只抄 `poly`；CRC 只查错不防篡改，
任何"用 CRC 当签名"的设计都可伪造。

### 编码层与密码层的剥离
组合题一般是"外层若干编码 + 内层古典密码或 XOR"，按字符集与长度整除性剥离：

| 编码 | 判据 |
|------|------|
| Base64 | 仅 `A-Za-z0-9+/`，长度 `%4==0`，常以 `=` 结尾 |
| Base32 | `A-Z2-7`，长度 `%8==0`，`=` 填充 |
| Hex | 仅 `0-9a-fA-F`，长度为偶数 |
| URL 编码 | 大量 `%XX`，解码后字节数减半 |
| ROT13 | 字母分布像英文但不可读，自逆 |

```python
import base64, re

CANDIDATES = [
    ("b64", lambda s: base64.b64decode(s, validate=True)),
    ("b32", lambda s: base64.b32decode(s)),
    ("hex", lambda s: bytes.fromhex(s)),
    ("url", lambda s: bytes.fromhex(re.sub(r"%([0-9a-fA-F]{2})", r"\1", s)) if "%" in s else None),
]

def peel(s, depth=8):
    s = s.decode("latin-1") if isinstance(s, bytes) else s
    for _ in range(depth):
        for _, fn in CANDIDATES:
            try:
                out = fn(s.strip())
            except Exception:
                continue
            if not out or sum(chr(c).isprintable() for c in out) / len(out) < 0.9:
                continue
            try:
                s = out.decode("utf-8")
            except UnicodeDecodeError:
                continue
            break
        else:
            return s
    return s
```
剥到"可打印但语义不通"就停手，转去做古典密码 Triage，别把已是明文的内容再解一次；
多层嵌套要记录每层用了什么，写 WP 时可直接复现。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Merkle–Damgård、HMAC、CRC 的数学性质）｜L2 实现/库层（`hashlib`、pycryptodome、OpenSSL provider、`passlib`）｜L3 工具/环境层（Python 3.13、镜像的 FIPS 模式、命令行工具）｜L4 题型/出题层（长度扩展与 OTP 复用是否还常见）；L1 稳如磐石，出事的全是 L2 与 L3。
- **L1｜Merkle–Damgård 长度扩展**：仍然成立。MD5、SHA-1、SHA-256 的 `H(secret || data)` 接口仍可扩展出 `H(secret || data || padding || append)`，SHA-3、SHAKE 与 BLAKE3 因海绵或树结构不受影响；判据永远是源码里有没有 `hashlib.md5(secret + msg)` 这种拼接。
- **L2｜`hashlib` 的 MD4 依赖 OpenSSL legacy provider**：窗口收窄。OpenSSL 3.0（2021-09）起 MD4 默认不加载，Python 3.13 上 `hashlib.new('md4')` 直接抛 `ValueError`；要么加载 legacy provider，要么改用 `pycryptodome` 的 MD4，别在题解里假设系统自带 legacy。
- **L2｜HMAC 本身**：仍然成立。RFC 2104 的 `H(K⊕opad || H(K⊕ipad || m))` 结构未变，长度扩展打不穿 HMAC；被绕过的永远是"用 `H(secret||msg)` 冒充 HMAC"或截断 MAC 后逐字节比较，与库版本无关。
- **L2｜CRC32 的线性伪造**：仍然成立。CRC 是 GF(2) 上的线性变换，给定校验值反解数据仍是解线性方程组；`zlib.crc32` 与 `crcmod.mkCrcFun` 的 `initCrc`、`xorOut` 默认值不同，混用会得到差一位的结果。
- **L3｜Python 3.13 移除 `crypt` 模块**：已失效。2024-10 起 `import crypt` 报 `ModuleNotFoundError`，`/etc/shadow` 的 `$1$`、`$5$`、`$6$` 爆破脚本要换实现；`passlib` 1.7.4 同样是 2020-10 的最后发布且依赖 `crypt`，直接换 `bcrypt` 或 `cryptography` 更省事。
- **L3｜FIPS 模式下的 `hashlib`**：条件可用。Python 3.9 起要写成 `hashlib.md5(usedforsecurity=False)` 才能在 FIPS 镜像里用上；2023 年后部分 CI 镜像默认开 FIPS，脚本漏这个参数会直接抛 `ValueError`，本地却复现不了。
- **L1｜TLS 1.3 移除 MD5 与 SHA-1 签名**：已失效。RFC 8446（2018-08）删掉了 MD5、SHA-1 的签名套件，2023 年后真实协议里已经没有"用 MD5 签证书"的口子；这条只对遗留系统成立，纯古典与哈希题不受影响。
- **L4｜题型现状**：仍然成立。OTP 复用、单字节 XOR、长度扩展在 2023–2025 仍是高频入门题，但多放在多层编码之后；Enigma、Playfair 这类纯古典题占比下降，更多作为第一层出现。
- **验证**：`python -c "import hashlib; print(hashlib.algorithms_available)"` 看当前镜像有没有 md4 与 md5，再用 `hlextend` 对 `md5(secret+msg)` 做一次长度扩展，服务端接受即说明本文主路径仍然成立。

## 攻击链与解题流程
### Step 1：定性与长度
量字节长度、字符集、熵：纯字母指向古典，等长多段指向 OTP 复用，可打印且长度符合
预期指向 XOR，带 `%`/`=` 指向编码套壳。把源码、接口、多条密文列成清单决定支路。

### Step 2：单表替换
26 次 Caesar、312 次 Affine、Atbash 复合各跑一遍，用 `THE`/`FLAG` 命中；关键词表题
穷举无效，直接上 quipqiup，或用频率 + 短词迭代。

### Step 3：多表替换
先算 IC 曲线与 Kasiski 间距，两者取交集定 L，再逐列穷举拼密钥；拼出的密钥若是可读
单词基本就对了，否则换 Beaufort 或试 L±1。密钥长于密文 1/3 时 IC 失效，改已知明文。

### Step 4：结构型古典密码
Playfair 先用密文高频 digraph 与题面关键词复原方阵；Enigma 先用"无自加密"约束把
crib 摆到所有合法位置，再按转子顺序、环设置、接线板逐层剪枝，自研实现先做校准表。

### Step 5：流密码与 crib
单字节先全扫；重复密钥先定长度再按列解；OTP 复用先算 `C1^C2`，用空格启发式标候选
位置，再用 `flag{`、`the `、`and ` 拖动 crib，注意大小写翻转是空格异或的正常现象。

### Step 6：哈希签名接口
看到 `H(secret||data)` 就试长度扩展：secret 长度 1..64 逐个试，提交
`data || glue || 附加字段`。若源码用的是 HMAC，转向 key 爆破、截断 MAC 碰撞或
比较函数的时序侧信道，不要硬套长度扩展。

### Step 7：CRC 校验位
先确认多项式与 `refin/refout`（多数题就是 zlib CRC-32），用 4 字节后缀解方程；
矩阵奇异或后缀长度受限时改用 5 字节未知量，或对宽度小的 CRC 直接枚举。
提交前本地 `assert` 一次 CRC 值。

### Step 8：编码套壳收尾
剥到明文后按 `flag{...}` 格式核对，注意 `X` 填充、大小写、被吃掉的空格。
把每层变换、密钥与参数记进 WP，便于复现与复核。

## 常见变体与绕过
- **Caesar + Base64 嵌套**：先剥 Base64 得字母串再做 Caesar，反序会得到乱码。
- **Affine 参数不可逆**：`gcd(a,26)!=1` 时无解，说明真正映射在别处（如叠加 Atbash）。
- **Autokey**：密钥后半段是明文本身，先解前几位再自举扩展。
- **Playfair 变体**：6x6 方阵含数字，或 I/J 不合并；先确认字母表大小。
- **Enigma 缺接线板**：只给转子与初始位置时搜索空间骤降，可直接全枚举。
- **OTP 复用但一条已知**：`K = C1 ^ P1`，直接解另一条，不需要 crib。
- **长度扩展被过滤**：`0x80` 或空字节被拦时，改提交 base64/表单编码的原始字节。
- **CRC 参数被魔改**：`init`/`xorout` 非标准时先跑 reveng 反推，别硬套 zlib。

## 工具与脚本模板
```bash
pip install pycryptodome hlextend crccheck py-enigma
hash_extender --data 'x' --secret 16 --append '&admin=1' --format md5 --signature <hex>
reveng -w 32 -s 313233343536373839 0x<hex>
```

把"定性 → 分支 → 验证"写成 dispatch，避免每次手写穷举：

```python
def solve(blob: bytes):
    text = blob.decode("latin-1")
    if all(c.isalpha() or c.isspace() for c in text):
        return [caesar(text, k) for k in range(26)]
    if set(text) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ "):
        return [playfair_dec(text.replace(" ", ""), kw) for kw in ("playfair", "monarchy")]
    return peel(text)
```
CyberChef 位于 `tools/CyberChef_v10.19.4/`，用 Magic 与 "From Base64" 链快速排雷；
复杂组合以脚本为准，便于记录参数与批量重跑。

## 易错点与验证
| 现象 | 原因 | 处理 |
|------|------|------|
| Caesar 穷举全是乱码 | 密文其实是 Base64 或已二次加密 | 先看字符集与长度整除性 |
| IC 峰值对应多个长度 | 密文太短或密钥非周期 | Kasiski 交叉验证，取公因子 |
| Playfair 解出半句就断 | 方阵关键词错或 I/J 未合并 | 换关键词，确认字母表 25/26 |
| 长度扩展服务端 500 | glue padding 被 URL 解码破坏 | 按原始字节发送，必要时 base64 包裹 |
| 长度扩展全失败 | secret 长度猜错或其实用了 HMAC | 爆破 1..64，回读源码确认构造 |
| CRC 求解返回 None | 4 字节不可达（矩阵奇异） | 增至 5 字节未知量或换位置 |
| CRC 本地对远程错 | 字节序或 `refin/refout` 不一致 | 用题目样本反推参数，勿假设 zlib |
| OTP 拼接出乱码 | 空格异或导致的大小写翻转 | 统一大小写后再判读 |

验证顺序：本地 `assert` 目标值 → 题目样本回归 → 远程提交。保留中间产物
（剥壳字符串、候选密钥、CRC 断言），出错时能定位到层。

## 进阶方向
- 频率分析工程化：卡方统计、双/三字母频率、词形打分，替代肉眼判读。
- Enigma 全流程：接线表、双步进、Bombe 剪枝，适合写成独立脚本。
- 哈希碰撞：MD5/SHA-1 选择前缀碰撞与 CTF 中的文件伪造。
- CRC 可逆性：求"改动最少字节"的解，比追加后缀更贴近真实题。
- 交叉阅读：现代密码分流见 `references/crypto-agent.md`，编码细节见 `knowledge/encodings.md`。

## 参考来源
- [RFC 2104: HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104.html) — 访问于 2026-11-28
- [RFC 1321: The MD5 Message-Digest Algorithm](https://www.rfc-editor.org/rfc/rfc1321.html) — 访问于 2026-11-28
- [RFC 6234: US Secure Hash Algorithms](https://www.rfc-editor.org/rfc/rfc6234.html) — 访问于 2026-11-28
- [Everything you need to know about hash length extension attacks](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks) — 访问于 2026-11-28
- [hash_extender](https://github.com/iagox86/hash_extender) — 访问于 2026-11-28
- [Catalogue of parametrised CRC algorithms (CRC RevEng)](https://reveng.sourceforge.io/crc-catalogue/all.htm) — 访问于 2026-11-28
- [Cryptopals Crypto Challenges: Set 1](https://cryptopals.com/sets/1) — 访问于 2026-11-28
- [CryptoHack](https://cryptohack.org/) — 访问于 2026-11-28
- [Kasiski examination (Wikipedia)](https://en.wikipedia.org/wiki/Kasiski_examination) — 访问于 2026-11-28
- [Playfair cipher (Wikipedia)](https://en.wikipedia.org/wiki/Playfair_cipher) — 访问于 2026-11-28
- [Enigma machine (Wikipedia)](https://en.wikipedia.org/wiki/Enigma_machine) — 访问于 2026-11-28
- [PyCryptodome: Hash functions](https://pycryptodome.readthedocs.io/en/latest/src/hash/hash.html) — 访问于 2026-11-28
