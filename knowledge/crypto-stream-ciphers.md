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

> **适用版本**: Python 3.12，SageMath 10.x，pycryptodome 3.19，z3 4.12
> **最后更新**: 2026-11-28
> **覆盖**: 密钥流复用、many-time pad、LFSR 与 BM、相关攻击、RC4 偏置、ChaCha20/CTR nonce 问题
> **参考**: ctf-wiki 流密码, RFC 7539, RC4 分析, BM 算法, CryptoHack 对称

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [流密码模型](#流密码模型)
  - [密钥流复用](#密钥流复用)
  - [Many-time pad](#many-time-pad)
  - [LFSR 基础](#lfsr-基础)
  - [Berlekamp-Massey](#berlekamp-massey)
  - [相关攻击](#相关攻击)
  - [RC4](#rc4)
  - [ChaCha20 与 CTR](#chacha20-与-ctr)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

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

### Step 1：读加密实现

确认算法、密钥/IV 来源、是否固定、是否复用。

### Step 2：分类

- 多条密文同密钥流 → many-time pad；
- 单密文 + 已知明文头 → 恢复前缀；
- LFSR → BM/解方程；
- RC4 → 偏置统计。

### Step 3：恢复密钥流

XOR 已知明文；crib dragging；BM 预测后续比特。

### Step 4：解密/伪造

解目标密文；或构造合法密文骗过校验。

### Step 5：拿 flag

明文里找 flag；注意 padding/编码。

### Step 6：验证

重加密得同密文；统计上自然。

## 常见变体与绕过

- **密钥重复 XOR**：按密钥长度分组，用 `xortool`。
- **密钥流偏移**：nonce 递增导致偏移，需对齐。
- **LFSR 带噪**：相关/纠错。
- **RC4 drop N**：前 N 字节丢弃，偏置减弱。
- **ChaCha20 计数器溢出**：32 位回绕。
- **压缩+加密**：CRIME 类，长度泄露。

## 工具与脚本模板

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

验证：重加密一致；明文格式合理；统计偏置显著。

## 进阶方向

- 快速相关攻击完整实现。
- RC4 密钥调度偏置（PTW）。
- ChaCha20 差分/侧信道。
- 压缩侧信道（CRIME/BREACH）。
- 与格/线性代数结合。

## 参考来源

- [ctf-wiki 流密码](https://ctf-wiki.org/crypto/streamcipher/intro/) — 访问于 2026-11-28
- [Stream cipher 百科](https://en.wikipedia.org/wiki/Stream_cipher) — 访问于 2026-11-28
- [Berlekamp–Massey](https://en.wikipedia.org/wiki/Berlekamp%E2%80%93Massey_algorithm) — 访问于 2026-11-28
- [RC4 百科](https://en.wikipedia.org/wiki/RC4) — 访问于 2026-11-28
- [RFC 7539 ChaCha20](https://www.rfc-editor.org/rfc/rfc7539) — 访问于 2026-11-28
- [xortool](https://github.com/hellman/xortool) — 访问于 2026-11-28
- [CryptoHack 对称](https://cryptohack.org/courses/symmetric/) — 访问于 2026-11-28
- [相关攻击](https://en.wikipedia.org/wiki/Correlation_attack) — 访问于 2026-11-28
