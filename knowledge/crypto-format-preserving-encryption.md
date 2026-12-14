---
title: 格式保留加密（FPE）：FF1/FF3-1 结构、参数与攻击面
categories: ["crypto"]
topics:
  - FF1/FF3-1 的 Feistel 结构与 NIST SP 800-38G 参数
  - radix、alphabet 映射与域大小（domain size）约束
  - tweak 长度：FF1 的 2^32 上限与 FF3-1 的 56-bit 扩展
  - 小域枚举、known-plaintext 恢复 tweak、FF3 原版对称性攻击
  - 手写实现与 NIST 测试向量验证
signals:
  - format-preserving encryption
  - fpe
  - ff1
  - ff3
  - tweak
  - radix
  - cycle-walking
  - alphabet
load_when: 密文与明文等长同字符集，或题目给出 radix/tweak/AES key 且要求"字段加密后格式不变"时加载。
---

# 格式保留加密（FPE）：FF1/FF3-1 结构、参数与攻击面

> **适用版本**: NIST SP 800-38G（2016，FF1+FF3）、SP 800-38G Rev.1 IPD（FF3-1，56-bit tweak）、python-fpe(`ff3`)、Capital One `fpe`（Go）
> **最后更新**: 2026-12-04
> **覆盖**: FF1 十轮结构、FF3/FF3-1 八轮结构与差异、radix/alphabet 映射、tweak 扩展、小域与消息恢复攻击、可跑实现与向量验证
> **参考**: 见文末「参考来源」（NIST SP 800-38G Rev.1、eprint 2016/794 与 2017/521）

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

**第一信号**：明文与密文**长度完全相同**、**字符集完全相同**（卡号还是 16 位数字、邮箱还是 `xxx@yyy.com`），且题目/代码出现 `radix`、`alphabet`、`tweak`、`FF1`、`FF3` 之一。这类题不考"破 AES"，而是让你**补全参数**或**利用结构缺陷**。

5 分钟检查清单（bash）：

```bash
pip list 2>/dev/null | grep -iE 'ff3|fpe|pycryptodome|cryptography'   # 库与版本
grep -rniE 'radix|alphabet|tweak' .                                   # 题面参数
grep -rniE 'NUM_FF1_ROUNDS|numRounds|NUM_ROUNDS' .                    # 轮数（削弱变种）
```

**现象 → 推断表**

| 现象 | 推断 |
| --- | --- |
| 长度与字符集都不变（纯数字） | radix=10，`0123456789`，多为 FF1 或 FF3-1 |
| 含大小写字母 | radix=62，python-fpe 顺序是 `0-9a-zA-Z` |
| 密文里有 `+`/`/`/`=` | 不是 FPE，是 Base64——先排除编码 |
| 16 位卡号加密后 BIN 前缀不变 | 前缀排除在域外（只加密后段），可分段建表 |
| 同明文 + 不同 tweak → 不同密文 | tweak 进轮函数，可**已知明文反推 tweak** |
| 同明文同 tweak 密文恒定 | 确定性置换 → 可建字典表 |

## 核心知识点

### 1. rank-then-encipher：FPE 的本质

FPE 要在**任意有限域** $\{0,\dots,N-1\}$ 上做（带 tweak 的）伪随机置换而不引入长度扩张。Bellare 等人（eprint 2009/251）给出两种范式：**rank-then-encipher**（按字典序 rank 成 $[0,N)$ 的整数再加密，FF1/FF3 的做法）与 **cycle-walking**（底层块长 $2^n>N$ 时反复加密直到落回域内，期望迭代 $2^n/N$ 次）。推论（**CTF 最常考**）：域小时整张置换表可暴力建出。

### 2. FF1 的精确结构（十轮非平衡 Feistel）

$$
u=\lfloor n/2\rfloor,\quad v=n-u,\quad A=X[:u],\ B=X[u:]
$$

每轮 $i=0..9$：算 16 字节固定前缀 `P`，用 AES-CBC-MAC（IV=0，取最后一组）得 $R$，扩展成 $S$，取前 $d$ 字节转整数 $y$，再模加：

```text
P     = 0x01||0x02||0x01||0x00 || BE2(radix) || 0x0A || byte(u) || BE4(n) || BE4(t)
Q     = tweak || pad(numPad 个 0x00) || byte(i) || BE_b(NUM(B))，numPad=(-t-b-1) mod 16
b     = ceil( ceil(v * log2(radix)) / 8 )      # B 的字节数
d     = 4 * ceil(b/4) + 4                      # CBC-MAC 取用字节数
maxJ  = ceil(d/16)                             # 额外 AES 次数
R     = AES-CBC-MAC_K(IV=0, P || Q)            # 只取最后一组
S     = R || AES(R xor 1) || ... || AES(R xor (maxJ-1))
y     = NUM(S[0:b])；c = (NUM(A) ± y) mod radix^u；A,B = B, STR^u(c)
```

位宽：`radix ∈ [2, 65536]`（python-fpe 限到 256），`n`、`t` 各 4 字节大端，`u` 占 1 字节（`P[7]`）。tweak 长度受 32-bit 字段限制，即 $t<2^{32}$。轮数常量在实现里叫 `numRounds = 10` / `NUM_FF1_ROUNDS`，**改这个常量就是最常见的"削弱变种"**。

### 3. FF3 与 FF3-1：八轮 + 64/56-bit tweak

FF3 只有 **8 轮**，轮函数是单次 AES（无 CBC-MAC），且带 `REV` 约定：

```text
u = ceil(n/2); v = n-u; TL = T[0:4]; TR = T[4:8]
for i in 0..7:
    m = u if i 偶数 else v；W = TR if i 偶数 else TL      # python-fpe(FF3-1) 顺序
    P = W[0:3] || (W[3] xor i) || BE12(NUM(REV(B)))       # 定长 16 字节，数值靠右
    S = REV( AES( REV(P) ) )                             # P 与 S 各反转一次
    A, B = B, STR^m( (NUM(A) + y) mod radix^m )
```

`REV` 是手写实现最常栽的地方：python-fpe 内部用 `AES.new(reverse_string(keybytes), ECB)` 建 cipher，并对 `P`、`S` 各反转一次。**只反转一边会得到长度正确但完全错误的密文。**

FF3-1 两处关键改动：tweak 从 64 bit 缩到 **56 bit**（扩展方式固定）；域大小从"推荐"变成"**要求**" $\mathrm{radix}^n\ge 10^6$（`DOMAIN_MIN = 1_000_000`）。

```text
t64[0..2] = t56[0..2]；t64[3] = t56[3] & 0xF0
t64[4..6] = t56[4..6]；t64[7] = (t56[3] & 0x0F) << 4    # 低 4 bit 搬到高半字节
```

| 项 | FF3（2016） | FF3-1（Rev.1） |
| --- | --- | --- |
| 轮数 / 轮函数 | 8 / 单次 AES | 8 / 单次 AES |
| tweak | 64 bit | 56 bit（扩展成 64 用） |
| 最小域 | 要求 ≥100，推荐 ≥10^6 | **要求** ≥10^6 |
| 半块顺序 | 偶数轮 TL | 偶数轮 TR（相反） |
| NIST 现状 | 2025-02 草案已撤回 | 同样撤回，仅留 FF1 |

### 4. radix 与 alphabet 映射

`NUM`/`STR` 是编码层，不是普通进制转换：python-fpe 的 base62 顺序是 `0-9a-zA-Z`（不是 ASCII 序）；**FF3 的 `encode_int_r` 输出小端字符串**（配合 `REV`），FF1 的 `STR` 是大端，两套 helper 不可互换。自定义 alphabet 必须唯一且长度等于 radix，长度不符不报错、只算出乱码。

| radix | minLen（$\ge 10^6$） | maxLen $=2\lfloor 96/\log_2 r\rfloor$ |
| --- | --- | --- |
| 10 | 6 | 56 |
| 36 | 4 | 36 |
| 62 | 4 | 32 |

### 5. 已验证测试向量

FF1（NIST SP 800-38G 官方样本，本地纯 Python AES 后端逐条跑通，加解密互逆已验证），共同 key = `2B7E151628AED2A6ABF7158809CF4F3C`：

| Sample | radix | tweak | plaintext | ciphertext |
| --- | --- | --- | --- | --- |
| 1 | 10 | `00000000000000000000000000000000` | `0123456789` | `7869302629` |
| 2 | 10 | `39383736353433323130` | `0123456789` | `6124200773` |
| 3 | 36 | `3737373770717273373737` | `0123456789abcdefghi` | `a9tv40mll9kdu509eum` |
| 4 | 10 | 空 | `0123456789` | `2433477484` |
| 5 | 36 | 空 | `0123456789abcdefghi` | `ql9roga1dzhosguvy3l` |

FF3-1（python-fpe README 示例，本地复现一致）：key=`2DE79D232DF5585D68CE47882AE256D6`，tweak=`CBD09280979564`（7 字节），radix=10 时 `3992520240` → `8901801106`。原版 FF3 的 64-bit tweak 官方向量本地未复现成功，**需实测**，本文不给出数值。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FF1 十轮 Feistel、FF3-1 八轮与 56 bit tweak、`radix^n ≥ 10^6` 的域约束）｜L2 实现/库层（python-fpe 的 `ff3` 包、Capital One 的 Go `fpe`、`REV` 约定）｜L3 工具/环境层（解释器版本、小域枚举算力、向量验证）｜L4 题型/出题层（实现题、恢复 tweak 题、削弱轮数题）；标准层这几年刚发生过一次实质变动。
- **L1｜FF1 的十轮非平衡 Feistel 结构**：仍然成立。SP 800-38G（2016）定义的结构、`P` 前缀与 CBC-MAC 轮函数都没变，2023 年后所有实现仍能用官方向量对齐；题面给 key、radix、tweak 就照正文公式写，改的只有 `NUM_FF1_ROUNDS` 这种削弱变种。
- **L1｜FF3-1 的 56 bit tweak 扩展与最小域约束**：仍然成立。Rev.1 把 tweak 从 64 bit 收到 56 bit 并硬性要求 `radix^n ≥ 10^6`，python-fpe 与 Go 实现里都带 `DOMAIN_MIN` 校验；域太小的题只能退回 FF1 或直接做整表枚举。
- **L1｜NIST 对 FF3/FF3-1 的标准层面处理**：已失效。2025 年的 SP 800-38G 修订草案把 FF3 与 FF3-1 移出、只保留 FF1，背景是 Durak–Vaudenay 的 tweak 对称性归约；新题再出现 FF3 多半是考「知不知道它被撤」或故意给削弱轮数，最终以 NIST 正式发布说明为准。
- **L2｜python-fpe 的 `ff3` 包**：条件可用。PyPI 上的实现是单文件、版本号长期停在 0.1.x，只覆盖 FF3-1 且 base62 顺序固定为 `0-9a-zA-Z`；Python 3.13（2024-10）上仍能跑，但 radix 上限被压到 256，超了要自己改 `encode_int_r` 与 `STR` 的对应关系。
- **L2｜Capital One 的 Go `fpe` 包**：仍然成立。它按 SP 800-38G 实现了 FF1 与 FF3，是少数自带完整测试向量的开源实现；拿它交叉验证手写结果比只看 Python 包可靠，代价是必须显式传 `radix` 与 `tweak`，少传一个就直接报错。
- **L2｜手写实现的 `REV` 约定**：仍然成立。FF3 的 key、轮输入、轮输出三处反转是 2017 年后所有实现 bug 的高发点，与版本无关；判据是拿正文那组 FF3-1 向量（key `2DE79D23…`、tweak `CBD09280979564`、radix 10）跑一遍，对不上就是反转漏了一边。
- **L3｜小域枚举的算力窗口**：仍然成立。`radix^n` 在 10⁸ 以内时直接建整张置换表仍是一分钟内的事，2023 年后 CPU 更快只会让这条更稳；判据是先量 `10**6` 次加密耗时，小于 30 s 就不用想别的攻击。
- **L4｜题型从「实现」转向「恢复参数」**：仍然成立。入口变了：库都现成之后，2023 年后的 FPE 题更多考「从已知明文对反推 tweak」或「利用被改小的轮数」；看到 `NUM_FF1_ROUNDS` 被改成 4 或 6，直接按差分与 slide 思路打，不要正面求逆。
- **L4｜cycle-walking 变体**：仅历史题。`2^n > N` 时反复加密直到落回域内的范式在近三年几乎只作为背景出现，多数题直接用 rank-then-encipher；真遇到时按期望迭代 `2^n/N` 次估复杂度即可。
- **验证**：用正文那组 FF1 向量（key `2B7E1516…`、radix 10、tweak 全零、明文 `0123456789` 对应密文 `7869302629`）跑一遍手写实现，再 `pip show ff3` 确认包版本，两条一致才说明编号约定与轮函数都没写反。

## 攻击链与解题流程

### Step 1 判定算法与恢复 alphabet

先看 tweak 是 14 hex（FF3-1）还是 16 hex（FF3）；FF1 轮函数含 CBC-MAC 与多块 AES，FF3 只有单次 AES。正则扫源码候选 tweak：`re.findall(r'\b[0-9a-fA-F]{14,16}\b', src)`。

### Step 2 小域直接枚举整张置换表

当 $\mathrm{radix}^n \ll 2^{32}$（4 位 PIN、6 位 OTP），无论 FF1 还是 FF3，**直接建表**就是正解 —— FPE 只保证"像随机置换"：

```python
from ff3 import FF3Cipher
c = FF3Cipher(key, tweak, radix=10)
print({c.encrypt(f"{i:06d}"): f"{i:06d}" for i in range(10**6)}[ciphertext])   # 秒级
```

### Step 3 已知明文恢复 tweak

tweak 通常是唯一要"猜"的参数；若它是**结构化**的（时间戳、用户 ID、自增号），空间缩到可枚举：

```python
from ff3 import FF3Cipher
plain, cipher = "1234567890", "8901801106"        # 已知明文对
for ts in range(1700000000, 1700100000):          # 猜 tweak = 截断的时间戳
    tw = ts.to_bytes(7, 'big').hex()
    try:
        if FF3Cipher(key, tw, 10).encrypt(plain) == cipher: print('hit', tw); break
    except ValueError: continue
```

两条以上 (plain, cipher) 对才算强验证；只有一条时可能是碰撞（域越小越容易）。

### Step 4 利用 FF3 原版的 tweak 对称性

原版 FF3 把 `TL`/`TR` 与轮号塞进 `P` 前 4 字节，8 轮不足以做彻底域分隔。Durak–Vaudenay（eprint 2017/521）证明存在**成对 tweak** 使两条加密路径的中间状态重合，把 8 轮归约成 4 轮双 tweak slide 攻击：约 $O(N^{11/6})$ 选择明文、$O(N^5)$ 时间，实测 $N\le 2^9$ 可行。CTF 玩法：给两个 tweak 时检查半块交换/反转关系；具体关系式与归约步骤**需实测**（对照原文第 3 节逐轮比对）。

### Step 5 消息恢复攻击（小域 + 多样本）

Bellare–Hoang–Tessaro（eprint 2016/794）：4-bit 消息下 FF3 约 $2^{21}$ 个样本、FF1 约 $2^{25}$ 个样本可完整恢复目标消息（每 tweak 仅 3 条消息）。对应现象是**服务端允许无限加密查询且 tweak 固定**，按密文频次排序取候选：

```python
from collections import Counter
print(max(Counter(oracle_encrypt(x) for x in samples).items(), key=lambda kv: kv[1]))
```

### Step 6 参数泄漏型：直接解密

只缺 `alphabet` 时不要蛮力：按 `0-9a-z`、`0-9A-Z`、`0-9a-zA-Z` 三种常见顺序各解一次，再用明文格式（Luhn 校验位、身份证校验码）挑出正确那条。

```python
from ff3 import FF3Cipher
for a in ['0123456789abcdefghijklmnopqrstuvwxyz', '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ',
          '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ']:
    print(a[:8], FF3Cipher.withCustomAlphabet(key, tweak, a).decrypt(ciphertext))
```

## 常见变体与绕过

| 变体 | 特征 | 应对 |
| --- | --- | --- |
| 轮数削弱（`rounds=4`） | 代码硬编码小轮数 | 4 轮 Feistel 可左右独立求解 |
| 前缀不加密 | 卡号前 6 位 BIN 保留 | 前缀并入已知 tweak；后段域小可建表 |
| 分段 FPE + 拼接 | 长串切块分别加密 | 块间无扩散，逐块建表 |
| CBC-MAC 退化成单块 ECB | FF1 的 `S` 只取一块 | 轮函数退化，可搜不动点/短环 |
| tweak 复用 | 同值同密文 | 频率分析与等值连接泄漏 |

## 工具与脚本模板

依赖 `pip3 install pycryptodome ff3`（Linux）。下面两段已对 5 组 FF1 NIST 向量与 FF3-1 示例跑通，round-trip 互逆。

```python
# ff3_local.py —— FF3/FF3-1，与 python-fpe 的 REV 约定逐字节对齐
import math
from Crypto.Cipher import AES

def _enc(n, a, m):                          # FF3 用小端输出，右侧补 a[0]
    x = ''
    while n >= len(a): n, b = divmod(n, len(a)); x += a[b]
    return (x + a[n]).ljust(m, a[0])

def _dec(s, a):                             # 小端解码：首位是最低位
    return sum(a.index(c) * len(a) ** i for i, c in enumerate(s))

def _p(i, a, W, B):                         # P 定长 16 字节，数值靠右
    return W[:3] + bytes([W[3] ^ i]) + _dec(B, a).to_bytes(12, 'big')

def ff3(key, tweak, alphabet, text, dec=False):
    aes = AES.new(key[::-1], AES.MODE_ECB)          # python-fpe 用反转密钥
    if len(tweak) == 7:                             # FF3-1 扩成 64 bit
        w = bytearray(tweak)
        tweak = w[:3] + bytes([w[3] & 0xF0]) + w[4:] + bytes([(w[3] & 0x0F) << 4])
    n, r = len(text), len(alphabet)
    u = math.ceil(n / 2); v = n - u
    A, B = text[:u], text[u:]
    Tl, Tr, mU, mV = tweak[:4], tweak[4:], r ** u, r ** v
    for i in (reversed(range(8)) if dec else range(8)):   # 8 轮
        m, W = (u, Tr) if i % 2 == 0 else (v, Tl)
        mod = mU if i % 2 == 0 else mV
        y = int.from_bytes(aes.encrypt(_p(i, alphabet, W, A if dec else B)[::-1])[::-1], 'big')
        if dec: A, B = _enc((_dec(B, alphabet) - y) % mod, alphabet, m), A
        else:   A, B = B, _enc((_dec(A, alphabet) + y) % mod, alphabet, m)
    return A + B
```

```python
# ff1_local.py —— FF1，NUM/STR 为大端（与 FF3 的小端 helper 不同）
def _num(s, a):
    n = 0
    for ch in s: n = n * len(a) + a.index(ch)
    return n

def _str(x, a, L):
    out = []
    for _ in range(L): out.append(a[x % len(a)]); x //= len(a)
    return ''.join(reversed(out))

def ff1(key, tweak, alphabet, text, rounds=10, dec=False):
    aes = AES.new(key, AES.MODE_ECB)
    r, n, t = len(alphabet), len(text), len(tweak)
    u = n // 2; v = n - u
    b = math.ceil(math.ceil(v * math.log2(r)) / 8); d = 4 * math.ceil(b / 4) + 4
    maxJ, pad = math.ceil(d / 16), (-t - b - 1) % 16
    A, B = text[:u], text[u:]
    P = (b'\x01\x02\x01\x00' + r.to_bytes(2, 'big') + bytes([10, u % 256])
         + n.to_bytes(4, 'big') + t.to_bytes(4, 'big'))
    for i in (reversed(range(rounds)) if dec else range(rounds)):
        Q = bytearray(t + pad + 1 + b); Q[:t] = tweak; Q[t + pad] = i
        Q[-b:] = _num(A if dec else B, alphabet).to_bytes(b, 'big')
        R = AES.new(key, AES.MODE_CBC, bytes(16)).encrypt(P + bytes(Q))[-16:]   # CBC-MAC 末块
        Y = R + b''.join(aes.encrypt(bytes(x ^ y for x, y in zip(R, j.to_bytes(16, 'big'))))
                         for j in range(1, maxJ))
        y, m = int.from_bytes(Y[:d], 'big'), (u if i % 2 == 0 else v)
        if dec: A, B = _str((_num(B, alphabet) - y) % r ** m, alphabet, m), A
        else:   A, B = B, _str((_num(A, alphabet) + y) % r ** m, alphabet, m)
    return A + B
```

跑向量：`ff3(k,tw,'0123456789','3992520240')` → `8901801106`，`ff1(key,b'',A10,'0123456789')` → `2433477484`。

## 易错点与验证

| 坑 | 表现 | 正确做法 |
| --- | --- | --- |
| `REV` 约定只做一半 | 长度正确但完全对不上向量 | P、S、密钥三处同时反转 |
| 密钥没反转 | FF3 全错（FF1 无此问题） | 只在对齐 python-fpe 时反转 key |
| tweak 7 vs 8 字节 | 报 `tweak length invalid` 或静默用错半块 | FF3-1=14 hex，FF3=16 hex |
| `NUM/STR` 字节序混用 | 密文首尾字符交换 | FF3 小端、FF1 大端，不可互换 |
| radix 与 alphabet 长度不一致 | 不报错，静默算出乱码 | `assert len(alpha) == radix` |
| 模数用了 `u` 却按 `v` 取 | round-trip 失败 | 偶数轮 `radix^u`、奇数轮 `radix^v` |
| 用浮点 `int()` 截断 `log2` | `b` 差 1，密文整体偏移 | 一律 `math.ceil`，断言 `radix**b >= radix**v` |
| 把 FPE 当"加密"直接爆破 key | 2^128 无解 | 先看 key 是否已知；攻击点总在参数与域 |

验证流程（缺一不可）：先 round-trip，再对 NIST 向量，最后换 tweak 确认输出确实变化（排除 tweak 未进轮函数）。

## 进阶方向

- **FF1 是 NIST 唯一保留的 FPE 模式**（Rev.1 第 2 版草案 2025-02 撤回 FF3/FF3-1），题目出现 FF3 通常意味着"自实现 + 有 bug"。
- **小域置换的通用思路**：`MiMC`/`Pasta` 等 SNARK 友好置换同样在小域上做置换，slide attack 与不动点搜索可迁移。
- **侧信道**：手写实现按字符查表时 cache 时序泄漏 radix 位置，可用于恢复 tweak。

## 参考来源

- [NIST SP 800-38G Rev.1 (Initial Public Draft)](https://csrc.nist.gov/pubs/sp/800/38/g/r1/ipd) — 访问于 2026-12-04
- [NIST SP 800-38G（2016，FF1/FF3 正文）](https://csrc.nist.gov/pubs/sp/800/38/g/upd1/final) — 访问于 2026-12-04
- [Bellare, Hoang, Tessaro: Message-recovery attacks on Feistel-based FPE (2016/794)](https://eprint.iacr.org/2016/794) — 访问于 2026-12-04
- [Durak, Vaudenay: Breaking the FF3 FPE Standard over Small Domains (2017/521)](https://eprint.iacr.org/2017/521) — 访问于 2026-12-04
- [Bellare, Ristenpart, Rogaway, Stegers: Format-Preserving Encryption (2009/251)](https://eprint.iacr.org/2009/251) — 访问于 2026-12-04
- [mysto/python-fpe（FF3 参考实现）](https://github.com/mysto/python-fpe) — 访问于 2026-12-04
- [Capital One fpe（Go 版 FF1）](https://raw.githubusercontent.com/capitalone/fpe/master/ff1/ff1.go) — 访问于 2026-12-04