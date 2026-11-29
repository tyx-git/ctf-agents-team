---
title: CTF Crypto - 数字签名：RSA、DSA 与 ECDSA
categories: ["crypto"]
topics:
  - RSA signature
  - PKCS#1 v1.5
  - e=3 forgery
  - DSA
  - ECDSA
  - nonce reuse
  - Bleichenbacher
signals:
  - signature
  - sign
  - verify
  - ecdsa
  - dsa
  - pkcs1
  - nonce
  - e=3
load_when: 题目给出签名/验签接口、RSA 签名、DSA/ECDSA 参数或 nonce，需要伪造签名或恢复私钥。
---

# CTF Crypto - 数字签名：RSA、DSA 与 ECDSA

> **适用版本**: OpenSSL 3.x，Python 3.12（pycryptodome 3.19，ecdsa 0.18），SageMath 10.x
> **最后更新**: 2026-11-28
> **覆盖**: 教科书 RSA 伪造、e=3/Bleichenbacher、PKCS#1 v1.5、DSA/ECDSA nonce 重用与偏置、CRT 故障、哈希可延展
> **参考**: RFC 8017, ctf-wiki 签名, CryptoHack RSA, Boneh–Venkatesan, LLL 攻击

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [签名模型](#签名模型)
  - [教科书 RSA 签名伪造](#教科书-rsa-签名伪造)
  - [e=3 与 Bleichenbacher](#e3-与-bleichenbacher)
  - [PKCS#1 v1.5 细节](#pkcs1-v15-细节)
  - [DSA 与 nonce](#dsa-与-nonce)
  - [ECDSA 与 nonce](#ecdsa-与-nonce)
  - [故障与实现缺陷](#故障与实现缺陷)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

签名题的入口是“**验签逻辑**”：验的是什么、编码是否严格、nonce 从哪来。先读代码，再决定伪造还是恢复私钥。

五分钟内做完：

1. 找验签代码：`verify(m, s)` 是否直接比较 `pow(s, e, n) == m`。
2. 看是否有 hash/编码（PKCS#1 v1.5、PSS、ASN.1）。
3. DSA/ECDSA：找 `k` 的来源（随机？固定？时间？）。
4. 看能否拿到两条签名（相同 k 就恢复私钥）。
5. 看 `e` 是否为 3、`n` 是否异常、是否有 CRT 故障。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `s^e == m` 直接验 | 教科书 RSA | 伪造/乘法同态 |
| e=3 且无填充 | 立方根伪造 | 构造完全立方 |
| 签名可乘 | 同态伪造 | `s1*s2` 对应 `m1*m2` |
| 两条签名 k 相同 | nonce 重用 | 解方程恢复私钥 |
| k 有偏置/短 | 格攻击 | 收集多条签名做 LLL |
| 验签报 padding 错 | PKCS#1 v1.5 | Bleichenbacher/严格性 |

## 核心知识点

### 签名模型

- **RSA**：`s = m^d mod n`，验签 `s^e mod n == m`（或 `H(m)`）。
- **DSA**：`r = g^k mod p mod q`，`s = k^{-1}(H(m)+x r) mod q`。
- **ECDSA**：同上，`r` 是 `kG` 的 x 坐标。
- **Schnorr/EdDSA**：`s = k + x*H(R||m)`。

私钥是 `d`（RSA）或 `x`（DSA/ECDSA）。攻击目标通常是伪造签名或恢复 `x`。

### 教科书 RSA 签名伪造

无 hash/无填充时：

- **任意伪造**：选 `s`，令 `m = s^e mod n`，则 `(m, s)` 是合法签名（“存在性伪造”）。
- **乘法同态**：`s1*s2` 是 `m1*m2` 的签名。
- **小指数**：`e=3` 且 `m` 小，`s = m^{1/3}`（整数开方）。

CTF 里常要求“对指定 `m` 伪造”，若 `m` 可分解为已知签名的乘积即可。

### e=3 与 Bleichenbacher

**e=3 无填充**：构造 `m` 为完全立方数，`s = round(m^{1/3})`。

**Bleichenbacher（PKCS#1 v1.5）**：验签只检查开头 `00 01 FF...` 而不检查结尾，可把签名数放大到 `s + k*n` 使其立方后落在合法区间：

```
s' = s + k*n  →  (s')^3 的编码以 00 01 FF 开头
```

用 `k` 的搜索或直接构造。条件：`e=3`、验签不严格。

### PKCS#1 v1.5 细节

编码：`00 01 FF FF ... FF 00 <DigestInfo>`。

常见缺陷：

- 不校验 `FF` 数量；
- 不校验 `00` 分隔；
- 不比对完整 `DigestInfo`（只比 hash）；
- 允许 `00 01 00 ...`。

严格实现应重编码后整体比较。CTF 里“只比 hash”就能用任意编码伪造。

### DSA 与 nonce

DSA 签名：

```
r = (g^k mod p) mod q
s = k^{-1}(H(m) + x*r) mod q
```

**k 重用**：两条签名 `k` 相同 → `r` 相同：

```
k = (H(m1) - H(m2)) * (s1 - s2)^{-1} mod q
x = (s1*k - H(m1)) * r^{-1} mod q
```

**k 偏置/短**：`k` 只有部分比特泄露 → 格攻击（Hidden Number Problem）。

**k 可预测**：时间/计数器/PRNG 弱。

### ECDSA 与 nonce

同 DSA，只是 `r = (kG).x mod n`：

```
s = k^{-1}(H(m) + x*r) mod n
```

- **k 重用**：同式恢复 `x`；
- **k 偏置**：LLL；
- **无效曲线/参数**：`G` 不在曲线上；
- **签名可延展**：`(r, -s)` 也合法（比特币问题）。

工具：`ecdsa` 库、Sage 的 `EllipticCurve`。

### 故障与实现缺陷

- **RSA-CRT 故障**：一次错误签名可分解 `n`（`gcd(s^e - m, n)`）。
- **DSA 的 `k` 由 `rand()`**：预测 PRNG。
- **签名比较非恒定时间**：侧信道（少见）。
- **哈希可延展**：`H(m1||m2)` 长度扩展（见 hash 文件）。

## 攻击链与解题流程

### Step 1：读验签代码

确认签名方案、编码、hash、比较方式。

### Step 2：判断类型

- 无 hash/填充 → 教科书伪造；
- e=3 → 立方根/Bleichenbacher；
- DSA/ECDSA → 找 nonce 问题。

### Step 3：收集样本

两条以上签名、对应消息、公钥参数。nonce 重用需要 `r` 相同。

### Step 4：恢复/伪造

按方案解方程或 LLL；RSA 用同态/开方。

### Step 5：提交

把伪造签名发给验签接口拿 flag。

### Step 6：验证

本地 `verify` 通过；数学上 `s^e ≡ H(m)`。

## 常见变体与绕过

- **PSS 随机化**：难伪造，找 nonce/实现问题。
- **EdDSA**：`k` 由 `H(seed||m)` 确定，重用无直接泄露（但可找实现 bug）。
- **多签名聚合**：BLS 等，找 rogue key。
- **证书链**：自签/弱校验。
- **阈值签名**：份额泄露。

## 工具与脚本模板

```python
# 1. RSA 教科书伪造（e=3 完全立方）
from gmpy2 import iroot
m = 0x1234...  # 构造为完全立方
s, exact = iroot(m, 3)
assert exact
```

```python
# 2. DSA/ECDSA k 重用
q = ...
k = (h1 - h2) * inverse(s1 - s2, q) % q
x = (s1*k - h1) * inverse(r, q) % q
```

```python
# 3. Bleichenbacher e=3 搜索
for k in range(1 << 20):
    s2 = s + k*n
    c = pow(s2, 3, n)
    if c.to_bytes(...).startswith(b'\x00\x01\xff'):
        print(s2); break
```

```python
# 4. 偏置 nonce LLL（Sage）
from sage.all import *
# 构造格：已知 k 的高位/低位，求 x
M = Matrix(ZZ, ...)
M.LLL()
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 开方不精确 | m 非完全立方 | 构造 m 或换方法 |
| k 重用解不出 | 哈希未取整 | `H(m)` 截断到 q 位 |
| LLL 结果不对 | 格构造错 | 检查偏置位数/中心化 |
| 验签仍失败 | 编码不符 | 对齐 DigestInfo |
| gcd 为 1 | 非 CRT 故障 | 换样本 |
| `inverse` 报错 | 分母为 0 | 说明 k 相同/参数错 |

验证：本地验签通过；恢复的 `x` 能重现 `r`。

## 进阶方向

- Boneh–Venkatesan e=3 部分消息。
- 格攻击偏置 nonce 的完整实现。
- BLS/聚合签名 rogue-key。
- 证书透明/CT 日志。
- 侧信道（时序/功耗）。

## 参考来源

- [RFC 8017 PKCS#1](https://www.rfc-editor.org/rfc/rfc8017) — 访问于 2026-11-28
- [ctf-wiki RSA 签名](https://ctf-wiki.org/crypto/signature/rsa/) — 访问于 2026-11-28
- [CryptoHack RSA](https://cryptohack.org/challenges/rsa/) — 访问于 2026-11-28
- [DSA 百科](https://en.wikipedia.org/wiki/Digital_Signature_Algorithm) — 访问于 2026-11-28
- [ECDSA 百科](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm) — 访问于 2026-11-28
- [RSA-and-LLL-attacks](https://github.com/mimoo/RSA-and-LLL-attacks) — 访问于 2026-11-28
- [Biased nonce 论文](https://eprint.iacr.org/2019/023) — 访问于 2026-11-28
- [crypto-attacks](https://github.com/jvdsn/crypto-attacks) — 访问于 2026-11-28
