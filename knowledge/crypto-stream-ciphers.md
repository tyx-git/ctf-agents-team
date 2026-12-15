---
title: CTF Crypto - 流密码与 LFSR
categories: ["crypto"]
topics:
  - stream cipher
  - LFSR
  - Berlekamp-Massey
  - RC4
  - ChaCha20
  - keystream reuse
  - CTR
signals:
  - lfsr
  - stream cipher
  - rc4
  - chacha20
  - keystream
  - many-time pad
  - ctr
  - xor
load_when: 题目用异或/流密码加密、给出 LFSR 输出、RC4 密文或 CTR nonce 复用，需要恢复密钥流或密钥。
---

# CTF Crypto - 流密码与 LFSR

> **适用版本**: Python 3.12、SageMath 10.x、pycryptodome 3.19、z3 4.12（2026）
> **最后更新**: 2026-12-14
> **覆盖**: 密钥流复用、many-time pad 的 crib dragging、LFSR 与 Berlekamp-Massey、RC4 KSA/PRGA 与 Fluhrer-McGrew 偏置、ChaCha20 nonce 结构、CTR 计数器复用
> **参考**: RFC 8439、Fluhrer-McGrew 论文、CryptoHack 对称课、ctf-wiki 流密码
> **边界**: 分组密码的 CBC/ECB 结构攻击见 `knowledge/crypto-block-ciphers.md`，哈希长度扩展见 `knowledge/crypto-classic-hash.md`

---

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

流密码题的核心是“**密钥流**”：位置、来源、是否复用。先判断密文是 XOR 还是分组模式，再找 nonce/IV 管理。

五分钟内做完：

1. 看加密代码：`xor(pt, ks)`、`AES.new(key, AES.MODE_CTR, nonce=...)`。
2. 找 nonce/IV 是否固定、可预测、重复。
3. 看是否给多条密文（many-time pad）。
4. LFSR 题：收集输出序列，`BM` 求最短多项式。
5. RC4：看是否有偏置/密钥规律（WEP 风格）。
6. 看明文格式（flag{...}、JSON）做 crib dragging。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 多密文等长 | nonce 复用 | 两两异或找 crib |
| 密文与已知明文异或 | 密钥流泄露 | 解其他密文 |
| 给 LFSR 输出比特 | LFSR 还原 | BM/解方程 |
| RC4 固定前缀 | 偏置 | 统计恢复字节 |
| CTR 计数器可预测 | 密钥流可算 | 伪造 |
| `xor` 后是压缩包头 | 明文头已知 | 恢复密钥流开头 |

## 核心知识点

### 流密码模型

```
c = m ⊕ keystream
```

密钥流由密钥 + nonce/IV 生成。安全前提：**同一密钥下 nonce 永不复用**。

CTF 常见实现：

- 纯 XOR（密钥重复/固定）；
- RC4(key)；
- ChaCha20(key, nonce, counter)；
- AES-CTR(key, nonce)。

### 密钥流复用

同一密钥流加密 `m1, m2`：

```
c1 ⊕ c2 = m1 ⊕ m2
```

用 crib（已知/猜测明文）滑动即可恢复。密文多时用统计/语言模型（`xortool`）。

### Many-time pad

多条密文、同一密钥流：

1. 两两异或得 `m_i ⊕ m_j`；
2. 猜一个 crib（如 `flag{`、`the `、`{"`）；
3. 代入得到另一明文片段；
4. 迭代扩展。

```python
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
# c1 ^ c2 里找 'flag{' 的位置
```

### LFSR 基础

线性反馈移位寄存器：

```
s_{n} = c1*s_{n-1} + c2*s_{n-2} + ... + cL*s_{n-L}  (mod 2)
```

给定 2L 位输出，解线性方程组即可恢复抽头 `c_i`。特征多项式决定周期。

CTF 变体：非线性组合、多个 LFSR、带噪声（相关攻击）。

### Berlekamp-Massey

输入比特序列，输出**最短** LFSR 及其特征多项式。Sage：

```python
from sage.all import *
seq = [int(b) for b in bits]
poly = berlekamp_massey(seq)   # 或 GF(2) 上手写
```

注意：BM 需要足够长的序列（≥ 2L）；有噪声时先纠错或相关。

### 相关攻击

多个 LFSR 经非线性函数组合，若输出与某个 LFSR 相关（如 `f` 近似等于某抽头），用**快速相关攻击**：

1. 猜/穷举小 LFSR 初态；
2. 用校验方程/卷积码纠错；
3. 恢复其余。

CTF 里可能简化为“输出 = LFSR1 AND LFSR2”，用已知明文/统计。

### RC4

KSA + PRGA：

```
i = (i+1) mod 256
j = (j+S[i]) mod 256
swap(S[i], S[j])
output S[(S[i]+S[j]) mod 256]
```

偏置：

- 第 2 字节为 0 的概率约 1/128（FMS，WEP）；
- 前 256 字节有强偏置；
- 密钥相关偏置（Roos/PTW）。

CTF 常给多条不同密钥的密文，用偏置投票恢复密钥字节。

### ChaCha20 与 CTR

ChaCha20：

```
c = m ⊕ ChaCha20(key, nonce, counter)
```

CTR：

```
c = m ⊕ AES(key, nonce||counter)
```

问题：

- **nonce 复用**：同密钥流，直接 XOR；
- **counter 回绕**：重复块；
- **nonce 可预测**：不需要复用也能算；
- **密钥流截断**：只加密部分。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（异或恒等式、BM 定理、RFC 8439 的 nonce 布局）｜L2 实现/库层（pycryptodome 的 CTR 参数、z3 的编码代价、cryptography 的 ChaCha20）｜L3 工具/环境层（Python 版本、随机源、crib 工具链维护状态）｜L4 题型/出题层（给一堆密文还是给一个固定 nonce 的加密服务）。
- **L1｜密钥流复用与 many-time pad**：仍然成立。`c1⊕c2 = m1⊕m2` 是异或恒等式，与算法和版本都无关；2023 年后 CTF 里仍是最高频的一种，只是载体从“给一堆密文”变成“给一个固定 nonce 的加密接口”，判据还是密文等长且头部重复。
- **L1｜Berlekamp–Massey 与 LFSR 恢复**：仍然成立。`2L` 位输出就够定出最短 LFSR，Sage 10.7（2025-08）的 `berlekamp_massey` 接口未变；但题目给的是非线性滤波或组合生成器时，BM 只能定出线性部分，要转本文的相关攻击。
- **L1｜RC4 与 WEP 风格偏置**：仅历史题。TLS 的 RC4 套件在 1.1.0 就被移除，RFC 7465（2015-02）正式禁用，OpenSSL 3.x 把 RC4 塞进 legacy provider（默认报 unknown cipher）；CTF 里只剩“给 RC4 密钥流找偏置”的教学题，且多靠固定前缀的统计累积。
- **L1｜ChaCha20 与 CTR 的 nonce 管理**：仍然成立。RFC 7539 已被 RFC 8439（2018-06）取代，96 位 nonce 配 32 位计数器的布局没变；`cryptography` 与 pycryptodome 都按 8439 实现，同一 nonce 下两段密文异或仍然直接泄露明文异或。
- **L2｜pycryptodome 3.20（2024-05）的 AES-CTR**：条件可用。`AES.new(key, AES.MODE_CTR, nonce=..., initial_value=...)` 与老的 `counter=` 两套参数并存、语义不同；用错会把 8 字节 nonce 当成整 128 位计数器，密钥流整体错位却不报错，这是复现失败最常见的原因。
- **L2｜z3 4.12 与 4.13 解 LFSR**：条件可用。用 `BitVec` 建模异或与移位在 4.13 上仍可用，但位宽上到几千时求解会退化到分钟级；600 位以上的 GF(2) 线性系统直接上 `sympy` 或 `galois` 做高斯消元，比 z3 快两个数量级。
- **L3｜Python 3.13（2024-10）与随机源**：窗口收窄。3.13 移除 `crypt` 等模块与流密码无关，但题目若用 `random.getrandbits` 生成密钥流，MT 未变、624 个 32 位输出即可恢复状态；换成 `secrets` 或 `os.urandom` 之后就只剩复用一条路。
- **L3｜xortool 一类 crib 工具**：条件可用。这类工具依赖 Python 3 与启发式打分，2023 年后维护缓慢，新 Python 上安装要加 `--use-pep517` 或换预编译包；实战里手写字节异或加语言模型打分往往更快，工具只用来初筛。
- **L4｜题型迁移**：仍然成立但包装变化。2015–2020 以“给一坨 LFSR 输出求反馈多项式”为主；2023 年后更多是“给加密服务加固定 nonce”，把密钥流复用包装成协议题，先看 nonce 是否由服务端固定再决定用 crib 还是解方程。
- **验证**：`python -c "import Crypto; print(Crypto.__version__)"` 对齐版本后，对同一 nonce 把同一明文加密两次，密文相同即说明 CTR 或 ChaCha20 没有被内部随机化，“nonce 复用”假设成立；再把两段不同明文的密文异或，看是否出现可读片段，以此确认 crib 路线。

## 攻击链与解题流程

### Step 1：读实现并给密钥流复用定档

**前置条件**：拿到加密脚本与若干密文，先判断「密钥流是否复用」「密钥/IV 从哪来」。

**命令**：

```python
from pathlib import Path
ct = [Path(f'c{i}.bin').read_bytes() for i in range(3)]
print([len(c) for c in ct], [c[:8].hex() for c in ct])
# 两条密文异或：若同 nonce 同密钥，等于两条明文异或
x = bytes(a ^ b for a, b in zip(ct[0], ct[1]))
print(x[:64])
```

定档看三件事：算法（脚本里的 `ChaCha20.new`/`ARC4`/自己写的 LFSR）、nonce 与 counter 的构造（固定、递增、随机、取时间戳）、密钥派生（`hashlib.md5(key).digest()` 之类）。只要出现「固定 nonce」或「counter 从 0 重来」，就是密钥流复用，直接转 Step 2；如果是 LFSR，转 Step 3；RC4/ChaCha20 且只有单条密文，转 Step 4 的统计偏置。

**预期输出**：密文长度、复用判定、可用的已知明文位置。

**失败分支**：① 长度都不同 → 可能截断或多段拼接，先按最短对齐；② nonce 随机 → 放弃复用，转已知明文或结构攻击；③ 密钥每次从时间派生 → 爆破时间窗口。

### Step 2：many-time pad 与 crib dragging

**前置条件**：多条密文共享同一密钥流（或 CTR 的 counter 重放）。

**命令**：

```python
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
c1 = open('c1.bin','rb').read(); c2 = open('c2.bin','rb').read()
x = xor(c1, c2)                      # = p1 ^ p2
# crib dragging：把候选词拖到每个偏移，看异或结果是否像自然语言
for word in [b'flag', b'the ', b'and ', b'CTF{', b'is a']:
    for off in range(0, 64):
        seg = xor(x[off:off+len(word)], word)
        if all(32 <= b < 127 for b in seg):
            print(off, word, seg)
```

原理：`C1⊕C2 = P1⊕P2`，与密钥流无关。若已知 `P1` 的片段（常见词、`flag{`、JSON 头、HTTP 头），把它拖到偏移 `off`，`P2[off:off+n] = C1⊕C2⊕crib`，全可打印即命中。空格是最好的锚点：英文里空格与字母异或得到大小写互换的字母，`x ^ 0x20` 立刻暴露词边界。实际流程是「先猜短词锁定一小段 → 用它反推同位置另一条明文 → 新明文又能当 crib 继续drag」，逐段滚雪球，直到整段明文出来。

**预期输出**：两条明文的可读段落，逐步扩张到含 flag 的完整明文。

**失败分支**：① 全不可打印 → crib 语言/编码不对，试 UTF-16 或压缩头 `PK\x03\x04`；② 只有一条密文 → 无 crib，只能猜头（已知明文攻击）或用 Step 4 的偏置；③ 结果为乱码但长度对 → 明文是 base64/hex，先解码再拖。

### Step 3：LFSR 与 Berlekamp-Massey

**前置条件**：题目给 LFSR 输出比特流、或给「抽头未知」的反馈结构，要求预测后续比特或恢复初态。

**命令**：

```python
from sage.all import *
seq = [int(b) for b in '1011010011...']          # 至少 2L 位
R = berlekamp_massey(seq)                        # 返回特征多项式（Sage 内建）
print('L =', R.degree())
print('coeffs =', R.list())
# 已知抽头结构、未知初态：解 GF(2) 线性方程组
L = R.degree()
A = Matrix(GF(2), L, L, lambda i, j: seq[(i + j) % len(seq)])
b = vector(GF(2), [seq[L + i] for i in range(L)])
c = A.solve_right(b)
```

BM 的迭代步骤：维护当前多项式 `C(x)`、上一版 `B(x)`、当前阶 `L` 与位移计数 `m`，逐位算偏差 `d = s_n + Σ c_i s_{n-i}`；`d=1` 时令 `T(x)=C(x)`、`C(x) = C(x) + x^m B(x)`，若 `2L ≤ n` 则 `L = n+1-L`、`B=T`、`m=1`，否则 `m+=1`。结论：长度 `2L` 的序列足以唯一确定最短 LFSR；`L` 超过一半长度说明序列有噪或非线性，要先做相关/纠错（`sage` 的 `berlekamp_massey` 对含噪序列会给出错误多项式，这是最常见的坑）。

**预期输出**：特征多项式的阶与抽头、后续比特、或初态向量。

**失败分支**：① `L` 接近序列长度 → 序列太短或含噪，加长/多数表决；② 解出多组解 → 方程不满秩，补输出位；③ 多项式阶数不稳 → 输出被非线性滤波，换相关攻击。

### Step 4：RC4 与 ChaCha20/CTR 的结构攻击

**前置条件**：单条密文但算法固定，或需要判断「nonce 是否复用」「counter 是否回绕」。

**命令**：

```python
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for byte in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)
```

RC4 的 KSA 用密钥搅乱 `S`，PRGA 每字节输出 `S[S[i]+S[j]]`。Fluhrer-McGrew 偏置：`Z_1` 偏向 0、`Z_2` 偏向 0，`Z_256` 偏向 0，且当 `i=1` 时 `Z_i` 与 `S` 的分布有可预测偏差；已知 IV 拼密钥的 WEP/FMS 攻击就是利用「IV 首字节决定 `j`」。CTF 里更常见的是「多密文同密钥流」→ 每位置投票取众数即可恢复密钥流，样本越多越准。ChaCha20 的结构是 96-bit nonce + 32-bit counter（RFC 8439）或 64-bit nonce + 64-bit counter（原版），counter 回绕意味着同一 nonce 下两块使用同一密钥流，`C1⊕C2 = P1⊕P2`。

**预期输出**：恢复的密钥流前缀、投票结果、nonce 复用证据。

**失败分支**：① 投票不出众数 → 样本太少或被 drop 前 N 字节，按偏移对齐；② ChaCha20 nonce 每次递增 → 无复用，改打计数器回绕；③ 密文很短 → 偏置统计不显著，转已知明文。

### Step 5：解密、伪造与验证

**前置条件**：已恢复密钥流/密钥，目标是解出 flag 或伪造合法密文。

**命令**：

```python
ks = xor(c1, known_plaintext)              # 已知明文反推密钥流
pt = xor(target_ct, ks[:len(target_ct)])   # 用同一密钥流解目标
assert re.fullmatch(rb'[ -~]+', pt)
# 伪造：改密文对应位 = 改明文对应位（流密码无扩散）
forged = bytes(a ^ b for a, b in zip(target_ct, b'flag'))
```

流密码是逐字节异或，没有扩散：知道 `P1` 就能构造任意 `P1'` 对应的密文 `C1' = C1 ⊕ P1 ⊕ P1'`。验证三点：重加密得到的密文与原密文逐字节一致；明文是合法编码（UTF-8/JSON/base64）且长度符合 padding 规则；统计上密钥流没有明显周期性（避免误把重复密钥 XOR 当成流密码）。最后检查 flag 的包裹格式与题目要求，别漏掉尾部换行。

**预期输出**：明文 flag、伪造后的合法密文。

**失败分支**：① 解密后半段乱码 → 密钥流只恢复了前缀，用 crib 继续扩；② 伪造被校验拒 → 存在 MAC/HMAC，转长度扩展或密钥恢复；③ 明文含不可打印字节 → 是压缩/加密层，先解一层。

## 常见变体与绕过


- **密钥重复 XOR**：按密钥长度分组，用 `xortool`。
- **密钥流偏移**：nonce 递增导致偏移，需对齐。
- **LFSR 带噪**：相关/纠错。
- **RC4 drop N**：前 N 字节丢弃，偏置减弱。
- **ChaCha20 计数器溢出**：32 位回绕。
- **压缩+加密**：CRIME 类，长度泄露。
- **重复密钥 XOR**：按密钥长度分组，用 `xortool -l` 猜长度 + 空格频率打分。
- **密钥流偏移**：nonce 递增导致两条密文错位，按偏移对齐后再异或。
- **LFSR 带噪**：相关攻击/多数表决先纠错，再跑 BM。
- **RC4 drop N**：前 N 字节丢弃，偏置减弱，需更多样本或改用全密钥流复用。

## 工具与脚本模板

- **SageMath**：`berlekamp_massey`、GF(2) 线性方程。
- **pycryptodome**：`ARC4`/`ChaCha20` 复现。
- **xortool**：重复密钥 XOR 的长度与密钥猜测。
- **CyberChef**：XOR/crib 快速试探。
- **z3**：LFSR 抽头未知时的约束求解。
- **Python itertools**：crib 偏移暴力。
- **hexdump/xxd**：密文头尾检查。
- **scipy/numpy**：偏置统计与投票。
- **hashcat**：WEP/WPA 相关（仅授权环境）。
- **Wireshark**：抓包里的 IV 序列观察。
- **pwntools**：远程交互与逐字节预言。
- **pytest 脚本**：批量回归 payload。
```python
# 1. many-time pad 异或
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
x = xor(c1, c2)
print(x)  # 找 crib
```

```bash
# 2. xortool（单字节/重复密钥）
xortool -c 20 -l 32 cipher.bin
xortool-xor -f a.bin -f b.bin -o out.bin
```

```python
# 3. Berlekamp-Massey（Sage）
from sage.all import *
seq = [1,0,1,1,0,...]
R = berlekamp_massey(seq)
print(R)
```

```python
# 4. LFSR 解方程（GF(2)）
from sage.all import *
L = 32
# 构造矩阵，解 c
A = Matrix(GF(2), L, L, ...)
b = vector(GF(2), ...)
c = A.solve_right(b)
```

```python
# 5. RC4 偏置投票（示意）
from collections import Counter
votes = [Counter() for _ in range(256)]
for ct in cts:
    for i, b in enumerate(ct):
        votes[i][b ^ known_prefix[i]] += 1
print([v.most_common(1) for v in votes[:16]])
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| XOR 结果乱码 | 密文未对齐 | 检查长度/偏移 |
| BM 多项式不对 | 序列太短/有噪 | 加长/纠错 |
| crib 找不到 | 明文编码不同 | 试 UTF-16/压缩头 |
| RC4 投票失败 | drop/多密钥 | 调整偏移/样本 |
| CTR 解不出 | counter 起始未知 | 爆破偏移 |
| 密钥流重复 | nonce 构造错 | 打印 nonce/counter |
| 把密钥流复用当已知明文 | 两者是不同假设 | 先确认 nonce 固定/重复 |
| BM 直接跑含噪序列 | 多项式阶数错 | 先纠错或用相关攻击 |
| ChaCha20 nonce 当 12 字节乱填 | 与 counter 拼错 | 按 RFC 8439 的 96+32 布局 |

验证：重加密一致；明文格式合理；统计偏置显著。

## 进阶方向

- 快速相关攻击完整实现。
- RC4 密钥调度偏置（PTW）。
- ChaCha20 差分/侧信道。
- 压缩侧信道（CRIME/BREACH）。
- 与格/线性代数结合。

## 参考来源

- [RFC 8439（ChaCha20-Poly1305）](https://www.rfc-editor.org/rfc/rfc8439) — 访问于 2026-12-14
- [Fluhrer-McGrew 偏置](https://www.cs.cornell.edu/people/egs/615/rc4_ksaproc.pdf) — 访问于 2026-12-14
- [Berlekamp–Massey](https://en.wikipedia.org/wiki/Berlekamp%E2%80%93Massey_algorithm) — 访问于 2026-12-14
- [RC4 百科](https://en.wikipedia.org/wiki/RC4) — 访问于 2026-12-14
- [ctf-wiki 流密码](https://ctf-wiki.org/crypto/streamcipher/intro/) — 访问于 2026-12-14
- [CryptoHack 对称课](https://cryptohack.org/courses/symmetric/) — 访问于 2026-12-14
- [xortool](https://github.com/hellman/xortool) — 访问于 2026-12-14
- [SageMath 文档](https://doc.sagemath.org/) — 访问于 2026-12-14
- [相关攻击](https://en.wikipedia.org/wiki/Correlation_attack) — 访问于 2026-12-14
- [many-time pad 笔记](https://crypto.stackexchange.com/questions/2249/how-does-one-attack-a-two-time-pad) — 访问于 2026-12-14
