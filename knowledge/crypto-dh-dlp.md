---
title: CTF Crypto - 离散对数、DH 与 ElGamal
categories: ["crypto"]
topics:
  - discrete log
  - Diffie-Hellman
  - Pohlig-Hellman
  - small subgroup
  - ElGamal
  - discrete log algorithms
signals:
  - diffie-hellman
  - discrete log
  - dlp
  - g^x
  - prime modulus
  - Pohlig-Hellman
  - ElGamal
  - smooth
load_when: 题目给出 g^x mod p、DH 交换参数、ElGamal 密文或 DSA 公钥，需要求离散对数或利用参数/子群缺陷。
---

# CTF Crypto - 离散对数、DH 与 ElGamal

> **适用版本**: SageMath 10.x，Python 3.12（sympy 1.12），pari/gp 2.15，openssl 3.x
> **最后更新**: 2026-11-28
> **覆盖**: DLP 标准算法、Pohlig-Hellman/光滑阶、小子群与无效公钥、MOV/配对、DH 协议攻击、ElGamal
> **参考**: ctf-wiki 离散对数, CryptoHack, Pohlig–Hellman, BSGS, MOV 攻击

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [离散对数基础](#离散对数基础)
  - [标准算法](#标准算法)
  - [Pohlig-Hellman 与光滑阶](#pohlig-hellman-与光滑阶)
  - [小子群攻击](#小子群攻击)
  - [无效公钥与 DH 协议](#无效公钥与-dh-协议)
  - [MOV 与配对](#mov-与配对)
  - [ElGamal 与变体](#elgamal-与变体)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

看到 `g^x mod p`、`pow(g, x, p)`、DH 的 `A = g^a`、`B = g^b`、`shared = A^b`，就是 DLP 家族。先看**模数结构**，再看**群阶结构**。

五分钟内做完：

1. 分解 `p-1`（或 `q-1`），看是否光滑。
2. 看 `g` 的阶是否等于 `p-1`，是否在小子群。
3. 看题目有没有给多个模数/多个公钥（CRT、共同模数）。
4. 判断是“求 x”还是“求共享密钥”，后者可能不需要求 x。
5. 查是否 ElGamal（`c1=g^r`, `c2=m*y^r`）。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `p-1` 光滑 | Pohlig-Hellman | 按因子分解逐个求 |
| `g` 阶很小 | 小子群 | 直接枚举 |
| 公钥不在群内 | 无效公钥 | 用小子群泄露 |
| 给两个 DH 公钥 | 共享密钥 | 直接算 `B^a` |
| 椭圆曲线上 | ECC DLP | 转 ECC 文件 |
| 有配对描述 | MOV | 转有限域 |

## 核心知识点

### 离散对数基础

给定群 `G`、生成元 `g`、元素 `h`，求 `x` 使 `g^x = h`。常见群：

- **素数域** `F_p^*`，阶 `p-1`；
- **椭圆曲线群**（见 `knowledge/crypto-ecc.md`）；
- **有限域扩域** `F_{p^n}`；
- **整数模 n**（单位群）。

安全性依赖群阶有大素因子。若 `p-1` 光滑，DLP 容易。

### 标准算法

| 算法 | 复杂度 | 适用 |
|---|---|---|
| 暴力 | O(n) | 阶很小 |
| BSGS | O(√n) 时间/空间 | 阶 ≤ 2^40 左右 |
| Pollard rho | O(√n) 时间，O(1) 空间 | 中等阶 |
| Pohlig-Hellman | 按因子 | 光滑阶 |
| Index Calculus | 亚指数 | 大素数域 |
| NFS-DL | 亚指数 | 极大 p（竞赛少见） |

Sage 一行：

```python
x = discrete_log(Mod(h, p), Mod(g, p), ord=p-1)
```

### Pohlig-Hellman 与光滑阶

若 `n = ∏ q_i^{e_i}` 且每个 `q_i` 小，先在每个子群求 `x mod q_i^{e_i}`，再 CRT 合并：

```python
from sage.all import *
p = ...
g, h = ...
n = p - 1
factors = factor(n)
xs, mods = [], []
for q, e in factors:
    qe = q**e
    gi = pow(g, n // qe, p)
    hi = pow(h, n // qe, p)
    xi = discrete_log(Mod(hi, p), Mod(gi, p), ord=qe)
    xs.append(xi); mods.append(qe)
x = crt(xs, mods)
```

关键：分解 `p-1` 要快。用 `factor()`/`ecm`/`yafu`；`p-1` 有大素因子时此法失效。

### 小子群攻击

若 `g` 生成的是小子群（阶 `r` 很小），`x mod r` 可枚举。DH 里攻击者发**无效公钥** `g'`（阶为小因子），受害者算共享密钥时泄露 `x mod r`。

```python
# 枚举小子群元素
for x in range(r):
    if pow(g, x, p) == h:
        print(x)
```

如果 `p-1` 有多个小因子，逐个求再 CRT。

### 无效公钥与 DH 协议

DH 本身不认证，攻击面：

- **MITM**：中间人替换公钥；
- **无效公钥/小子群**：发 `g' = g^{(p-1)/r}`，泄露私钥模 r；
- **参数注入**：`p` 不是安全素数、`g=1`、`g=p-1`；
- **静态 DH 重放**；
- **共享密钥可预测**（`g^ab` 中 `a`/`b` 小）。

CTF 常见：“服务器用你的公钥算 shared secret”，你发小子群元素，拿回 `shared` 后可枚举求 `x mod r`。

### MOV 与配对

对椭圆曲线，若嵌入度 `k` 小，可用 Tate/Weil 配对把 ECDLP 转到 `F_{p^k}` 的 DLP：

```
e(P, Q) = e(xP, Q) = e(P, Q)^x
```

在 `F_{p^k}` 里求离散对数（`k` 小则可行）。Sage：

```python
E = EllipticCurve(GF(p), [a, b])
P, Q = E(Px, Py), E(Qx, Qy)
k = E.embedding_degree()
# 用 pairings 或直接 discrete_log 在扩域
```

CTF 里 MOV 题通常给“超奇异曲线 + 小 p”。

### ElGamal 与变体

ElGamal 加密：

```
c1 = g^r mod p
c2 = m * y^r mod p     (y = g^x)
```

解密：`m = c2 * (c1^x)^{-1}`。

攻击：

- **r 重用**：两条密文 `c1` 相同 → `c2_1/c2_2 = m_1/m_2`，可求比例；
- **小消息空间**：枚举 `m`；
- **无效公钥**：同 DH；
- **可延展性**：`(c1, c2*k)` 对应 `m*k`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Pohlig-Hellman、BSGS、MOV 与 DSA/ElGamal 的标准地位）｜L2 实现/库层（SageMath `discrete_log`、PARI 的 `znlog`、OpenSSL 3.x 的 DH 下限）｜L3 工具/环境层（Python 的模幂语义、TLS 1.3 的密钥交换形态）｜L4 题型/出题层（纯 DLP、无效公钥、ElGamal 复用的比例）；层越靠上失效越慢，靠下的部分一次协议升级就整体消失。
- **L1｜Pohlig-Hellman 与光滑阶**：仍然成立。按 `q_i^{e_i}` 求子群解再 CRT 的流程与 1978 年无异，SageMath 10.7（2025-08）的 `discrete_log(..., ord=n)` 内部自动做；变的是出题方式——`p-1` 全光滑的 256 位素数在 2023 年后基本见不到，题面改成"留一个 60 位左右的光滑因子"来卡复杂度。
- **L1｜BSGS 与 Pollard rho 的适用规模**：仍然成立。`O(√n)` 的界没变，`2^40` 是内存与常数决定的上限而非算力上限；2023 年后 48 位以上的阶在单机上仍不可行，遇到先查群阶结构（是否光滑、有没有小子群），而不是加内存。
- **L1｜DSA 的规范地位**：已失效（生成侧）。FIPS 186-5（2023-02）起 DSA 不再被批准用于签名生成，只允许验证既有签名；所以本文的 DSA 参数在真实系统里只剩历史遗留，CTF 里给 DSA 公钥的题仍按 5 节的 nonce 复用与参数缺陷打，不要按"标准算法"去恢复私钥。
- **L2｜OpenSSL 3.x 的 DH 参数下限**：窗口收窄。OpenSSL 3.0 起默认安全级别要求 DH ≥ 1024 位，3.4（2024-10）沿用并推荐 RFC 7919 的 ffdhe2048 以上命名组；自造 512 位 `p` 的小参数 DH 只能在靶机上跑，真实握手会直接报 `dh key too small`。
- **L2｜SageMath 的 `discrete_log` 与 PARI 后端**：仍然成立。10.7 里 `Mod(h, p)` 上的 `discrete_log` 仍优先走 PARI 的 `znlog`，大素数域上会自动降级到 index calculus；判据是 `factor(p-1)` 与求解的耗时比，如果分解比求解还慢，说明该换 CADO-NFS 而不是继续调 Sage 参数。
- **L3｜Python 的负数模幂**：仍然成立。3.8 起 `pow(g, -1, p)` 支持模逆，3.12/3.13 行为一致，本文"负数指数用逆元"那条可以放心写；但 `pow(g, -x, p)` 的语义是逆元的 x 次方，和 `pow(g, p-1-x, p)` 只在 `g` 是生成元时等价，题目给小阶 `g` 时两者会差出结果。
- **L3｜小子群攻击在真实协议里的窗口**：窗口收窄。TLS 1.3（RFC 8446）删掉了静态 DH 与自定义 DH 参数，只保留 FFDHE 命名组与 ECDHE，DH 侧的小子群只剩"服务端不校验对端公钥"这一种实现错误；CTF 里 4 节"发 `g^((p-1)/r)` 拿 shared"仍是标准解法，判据是服务端有没有把 `shared` 回显。
- **L4｜ElGamal 题型迁移**：条件可用。真实系统早就不用裸 ElGamal（被 ECIES、HPKE 取代），2023 年后 CTF 里的 ElGamal 多半是"`r` 复用求比例"或"无效公钥"，纯 DLP 求解的题反而少了；1 节"先判断求 x 还是求共享密钥"的顺序要保留。
- **L4｜MOV 与配对题**：条件可用但出题量下降。需要嵌入度 `k ≤ 6` 的超奇异曲线并自己构造参数，出题成本高，2023 年后更多被"曲线阶光滑"或"异常曲线"替代；看到 `embedding_degree()` 大于 20 就直接放弃配对路线，转去查群结构缺陷。
- **验证**：先 `openssl version` 确认 3.x 并用 `openssl dhparam -check -text -noout` 看靶场给的 `p` 位数，再在 Sage 里跑 `factor(p-1)` 与 `discrete_log(Mod(h,p), Mod(g,p), ord=p-1)`；两者耗时同量级说明本文主路径仍可用，若分解先卡住就该换工具，而不是怀疑 Pohlig-Hellman 本身。

## 攻击链与解题流程

### Step 1：识别群与参数

记录 `p, g, h`（或曲线参数），确认运算域。

### Step 2：分解群阶

`factor(p-1)`；看最大素因子位数。光滑 → Pohlig-Hellman；否则 BSGS/Pollard。

### Step 3：找结构缺陷

- 小子群：`gcd(g, p-1)` 或 `g` 的阶；
- 无效公钥：公钥是否在子群；
- 参数：`p` 是否素数、`g` 是否生成元。

### Step 4：求 x 或共享密钥

能求 x 就求；不能求就看能否绕过（比例、枚举、CRT）。

### Step 5：还原明文/flag

ElGamal 解密、DH 派生密钥解 AES、XOR 等。

### Step 6：验证

`pow(g, x, p) == h`；解密结果可读。

## 常见变体与绕过

- **多模数 CRT**：同一 `x` 在不同模数下泄露，CRT 合并。
- **有理数/小数指数**：`g` 不是整数，用模逆。
- **负数指数**：`pow(g, -x, p)` 用逆元。
- **子群阶为合数**：先分解再 PH。
- **曲线不光滑**：换 BSGS；阶太大则找参数漏洞。
- **Anomalous 曲线**（`#E = p`）：Smart 攻击，多项式时间。

## 工具与脚本模板

```python
# 1. Sage 通用 DLP
from sage.all import *
p, g, h = ...
x = discrete_log(Mod(h, p), Mod(g, p), ord=p-1)
print(x)
```

```python
# 2. Pohlig-Hellman 手写
from sage.all import *
def ph(p, g, h):
    n = p - 1
    xs, ms = [], []
    for q, e in factor(n):
        qe = q**e
        gi = pow(g, n//qe, p); hi = pow(h, n//qe, p)
        xi = discrete_log(Mod(hi, p), Mod(gi, p), ord=qe)
        xs.append(xi); ms.append(qe)
    return crt(xs, ms)
```

```python
# 3. BSGS
def bsgs(g, h, p, n):
    m = isqrt(n) + 1
    table = {pow(g, j, p): j for j in range(m)}
    factor = pow(g, -m, p)
    y = h
    for i in range(m):
        if y in table:
            return i*m + table[y]
        y = y * factor % p
```

```bash
# 4. 分解 p-1
python -c "import sympy; print(sympy.factorint(int(open('p.txt').read())))"
sage -c "print(factor(2^256-1))"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `discrete_log` 卡住 | 阶太大 | 先分解，用 PH |
| 结果不对 | `ord` 传错 | 用真实群阶 |
| `pow` 负数报错 | 未取模逆 | `pow(g, -x, p)` 或 inverse |
| PH 某因子失败 | 子群阶仍大 | 该因子用 BSGS |
| 曲线点不在群 | 参数错 | 验证 `y^2=x^3+ax+b` |
| 共享密钥算不出 | 公钥无效 | 用小子群枚举 |

验证：`pow(g, x, p) == h`；多解时结合明文格式筛选。

## 进阶方向

- Index Calculus/NFS-DL 实现。
-  anomalous 曲线 Smart 攻击。
- 配对与 MOV 完整实现。
- 多方 DH/群密钥协商。
- 与格攻击结合（小私钥）。

## 参考来源

- [ctf-wiki 离散对数](https://ctf-wiki.org/crypto/asymmetric/discrete-log/discrete-log/) — 访问于 2026-11-28
- [CryptoHack Public-Key](https://cryptohack.org/courses/public-key/) — 访问于 2026-11-28
- [Pohlig–Hellman 算法](https://en.wikipedia.org/wiki/Pohlig%E2%80%93Hellman_algorithm) — 访问于 2026-11-28
- [Baby-step giant-step](https://en.wikipedia.org/wiki/Baby-step_giant-step) — 访问于 2026-11-28
- [MOV 攻击](https://en.wikipedia.org/wiki/MOV_attack) — 访问于 2026-11-28
- [Pohlig-Hellman 详解](https://cryptologie.net/article/260/pohlig-hellman-algorithm/) — 访问于 2026-11-28
- [SageMath](https://www.sagemath.org/) — 访问于 2026-11-28
- [Crypton](https://github.com/ashutosh1206/Crypton) — 访问于 2026-11-28
