---
title: CTF Crypto - 秘密共享、同态与 MPC
categories: ["crypto"]
topics:
  - Shamir secret sharing
  - Lagrange interpolation
  - Paillier
  - homomorphic encryption
  - commitments
  - MPC
signals:
  - shamir
  - secret sharing
  - threshold
  - shares
  - paillier
  - homomorphic
  - commitment
  - lagrange
load_when: 题目给分片/门槛/同态加密或安全多方计算协议，需要插值恢复秘密或利用协议缺陷。
---

# CTF Crypto - 秘密共享、同态与 MPC

> **适用版本**: SageMath 10.x，Python 3.12（sympy 1.12，phe 1.5），OpenSSL 3.x
> **最后更新**: 2026-11-28
> **覆盖**: Shamir 门限与插值、GF(p)/GF(2^n) 秘密共享、Asmuth-Bloom、Paillier 同态、承诺、MPC 基础与攻击
> **参考**: Shamir 百科, Paillier 百科, 同态加密, 承诺方案, MPC

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [秘密共享模型](#秘密共享模型)
  - [Shamir 与拉格朗日插值](#shamir-与拉格朗日插值)
  - [GF(2^n) 与矩阵形式](#gf2n-与矩阵形式)
  - [Asmuth-Bloom 与 CRT](#asmuth-bloom-与-crt)
  - [Paillier 同态](#paillier-同态)
  - [承诺方案](#承诺方案)
  - [MPC 协议基础](#mpc-协议基础)
  - [协议缺陷](#协议缺陷)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

这类题的关键是“**份额/密文的代数结构**”：门限多少、模数是什么、能否多拿份额。先看协议，再找“份额泄露/系数泄露/复用”。

五分钟内做完：

1. 看是不是 Shamir：`f(x)` 次数 `t-1`、给 `(x_i, y_i)`。
2. 看门限与实际份额数：是否给够、是否能多要。
3. 看模数 `p` 与秘密范围；是否 GF(2^n)。
4. 看同态：Paillier `c = g^m r^n`，能否乘/加。
5. 看承诺：是否可延展/绑定失败。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `y_i = f(x_i)` | Shamir | 插值/多拿份额 |
| 份额数 < 门限 | 需额外泄露 | 找系数/低次 |
| `c = g^m * r^n mod n^2` | Paillier | 同态操作 |
| 份额公开可验证 | VSS | 找承诺缺陷 |
| 多方各持一片 | MPC | 找协议偏差 |
| 重复使用多项式 | 系数泄露 | 联立方程 |

## 核心知识点

### 秘密共享模型

把秘密 `s` 分成 `n` 份，任意 `t` 份可恢复，少于 `t` 份无信息。常见：

- **Shamir**：多项式插值；
- **Asmuth-Bloom**：CRT；
- **Blakley**：超平面交点；
- **VSS**：带承诺验证。

CTF 常见：份额不够、模数不对、随机数复用。

### Shamir 与拉格朗日插值

构造：

```
f(x) = s + a1*x + ... + a_{t-1}*x^{t-1} mod p
share_i = (x_i, f(x_i))
```

恢复 `s = f(0)`：

```python
from sage.all import *
p = ...
pts = [(x1, y1), (x2, y2), ...]
R = PolynomialRing(GF(p), 'x')
f = R.lagrange_interpolation(pts)
print(f(0))
```

手写公式：

```
s = Σ y_i * ∏_{j≠i} (0 - x_j)/(x_i - x_j)  mod p
```

注意 `x_i` 必须不同；`p` 必须大于秘密。

### GF(2^n) 与矩阵形式

秘密是比特串时用 `GF(2^n)`：份额是域元素，插值同样成立。

若份额以矩阵形式给出，可解线性方程组：

```
[1 x1 x1^2 ...] [s ]   [y1]
[1 x2 x2^2 ...] [a1] = [y2]
...
```

未知数 = 系数；份额够就解。

### Asmuth-Bloom 与 CRT

选两两互素的模数 `m_1 < ... < m_n`，秘密 `s`，随机 `A`，份额 `s + A*M` 对 `m_i` 取模。恢复用 CRT 合并 `t` 份，再对 `M` 取模。

攻击：模数选择不当（乘积不够大）、份额泄露。

### Paillier 同态

密钥：`n = p*q`，`g = n+1`（常用）。

```
加密: c = g^m * r^n mod n^2
解密: m = L(c^λ mod n^2) * μ mod n
```

同态：

- 加法：`E(m1)*E(m2) = E(m1+m2)`；
- 标量乘：`E(m)^k = E(k*m)`；
- 重随机化：乘 `r^n`。

CTF 攻击：

- **选择明文/解密 oracle**：乘 `E(k)` 看结果；
- **`g` 不合法**：`gcd(L(g^λ), n)` 泄露因子；
- **`n` 可分解**：直接解密。

### 承诺方案

`Commit(m, r)` 应隐藏且绑定。CTF 缺陷：

- 承诺可延展（`Com(m1)*Com(m2)`）；
- 打开时不校验 `r`；
- 哈希碰撞/长度扩展。

### MPC 协议基础

- **秘密分享 + 电路**：GMW/BGW；
- **混淆电路**：Yao；
- **Beaver triples**：乘法三元组；
- **零知识**：证明不泄露 witness。

CTF 里常是“简化协议”，找：

- 随机数复用；
- 份额未验证；
- 恶意参与者可偏离协议；
- 承诺可伪造。

### 协议缺陷

| 缺陷 | 后果 |
|---|---|
| 多项式次数过低 | 份额少也能解 |
| 模数小于秘密 | 取模丢失信息 |
| 随机系数复用 | 联立求差 |
| 份额 x 坐标可预测 | 多拿份额 |
| 同态未校验 | 伪造密文 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Shamir 插值、Asmuth-Bloom 的模数条件、Paillier 的同态等式）｜L2 实现/库层（`phe`、SageMath 的 `lagrange_interpolation`、sympy 的插值与 CRT）｜L3 工具/环境层（Python 版本、MP-SPDZ 之类的框架、题目给的份额服务）｜L4 题型/出题层（考份额不够还是协议偏差、有没有承诺层）。
- **L1｜Shamir 与拉格朗日插值**：仍然成立。`t` 个点唯一确定 `t-1` 次多项式、`s = f(0)` 的恢复与 `p > s` 的前提都是信息论结论，2023 年后的题仍是「份额数少于门限 + 系数复用」最省事；判据是 `x_i` 是否互异、模数是否为素数，`GF(2^n)` 上同样成立但要换域实现。
- **L1｜Asmuth-Bloom 的模数条件**：仍然成立。`m_1·…·m_t > s·m_n·…·m_{n-t+1}` 这类乘积不等式没变，出题人把 `m_i` 选小就能让 `t` 份 CRT 之后仍有多个候选；验证方式是 CRT 合并后对 `M` 取模，看结果落在哪个区间。
- **L1｜Paillier 的同态与 `g = n+1` 捷径**：仍然成立。`c = g^m·r^n mod n^2`、加法同态与标量乘都不随实现变化，`g=n+1` 让 `L()` 退化成「减一除 n」的写法仍是标准；攻击面主要在参数——`n` 只有 512 bit 时直接分解，`r` 复用或 `n` 被两个实现共享时走正文的协议缺陷路线。
- **L1｜承诺方案的绑定性**：仍然成立。Feldman/Pedersen 的绑定性依赖群阶为素数，若题目用 `Z_n^*` 且未清子群，同一份额的两个不同打开可以同时成立；这是设计层问题，2023 年后没有哪个库会替你兜底，判据是承诺用的 `g` 是否真有大素数阶。
- **L2｜`phe`（python-paillier）1.5**：窗口收窄。`phe.paillier.PaillierPublicKey.encrypt` 接口多年未变，但库本身更新停滞，Python 3.12 上装包与底层依赖的版本匹配要实测；题目只做同态乘加时用 `pow(c, ...)` 手写更快，别为了一个 `encrypt` 引入整套依赖。
- **L2｜SageMath 的 `lagrange_interpolation`**：仍然成立。SageMath 10.6（2025-04）到 10.10（2026-09）仍提供 `R.lagrange_interpolation(points)`，传入 `(x_i, y_i)` 列表、返回多项式后取 `f(0)` 即可；份额多时它比手写双重循环快，但要求环是域，`Zmod(合数)` 上会直接报错。
- **L3｜MPC 框架（MP-SPDZ 0.3 系列）**：条件可用。框架能跑通半诚实与恶意模型的两方/三方协议，但编译与本地端口配置成本高，CTF 里更多是「读协议找偏差」而不是真跑；要用时先确认编译器与 Python 版本，0.3 系列在较新发行版上常要打补丁。
- **L3｜Python 3.12+ 的随机源**：条件可用。份额系数用 `random.randrange` 生成时，题目若同时泄露少量输出就能预测；标准做法是 `secrets.randbelow`，但题目脚本往往照抄 `random`，判据是 grep `random` 而不是读协议文档。
- **L4｜题型：份额不足 + 协议缺陷**：仍然成立。纯 Shamir 插值题已经很少单独出，2023 年后更多是「VSS + 承诺 + 门限签名」组合，考的是承诺与插值的绑定是否一致；先按 Triage 表分到「份额不够」还是「协议偏差」两类，再决定要不要拆 `n`。
- **L4｜阈值签名 / MPC 钱包类题**：窗口收窄。2023 年公开的 BitForge 一类问题把 GG18/GG20 的 MtA 与 Paillier 零知识证明推到台前，之后这类题变多但实现细节强依赖具体库版本；没有源码时先确认协议版本，别拿论文里的攻击直接套。
- **验证**：`python -c "import phe;print(phe.__version__)"` 确认 paillier 库、`sage -c "print(version())"` 确认 Sage；再取题目份额跑 `f = R.lagrange_interpolation(pts); print(f(0))`，把结果代回 `y_i == f(x_i)`，全部相等才说明域与门限设置正确，否则先查模数是否是素数。

## 攻击链与解题流程

### Step 1：识别协议

Shamir/CRT/Paillier/MPC；记录参数与份额。

### Step 2：数份额

够 `t` → 直接插值；不够 → 找泄露（系数、低次、复用）。

### Step 3：构造方程

插值/线性方程组/CRT/同态操作。

### Step 4：恢复秘密

Sage 插值/解方程；Paillier 解密。

### Step 5：拿 flag

秘密即 flag 或解密密钥。

### Step 6：验证

`f(x_i) == y_i`；解密结果格式正确。

## 常见变体与绕过

- **带权门限**：不同份额权重不同。
- **动态门限**：份额可更新。
- **可验证分享**：承诺校验，找承诺缺陷。
- **多方计算**：恶意方发送错误份额。
- **同态+打包**：CRT 打包多个消息。

## 工具与脚本模板

```python
# 1. Shamir 插值（Sage）
from sage.all import *
p = 2**127 - 1
pts = [(1, 123), (2, 456), (3, 789)]
R = PolynomialRing(GF(p), 'x')
f = R.lagrange_interpolation(pts)
print(f(0))
```

```python
# 2. 手写拉格朗日
def lagrange_at_zero(pts, p):
    s = 0
    for i, (xi, yi) in enumerate(pts):
        num = den = 1
        for j, (xj, _) in enumerate(pts):
            if i != j:
                num = num * (-xj) % p
                den = den * (xi - xj) % p
        s = (s + yi * num * pow(den, -1, p)) % p
    return s
```

```python
# 3. Paillier 同态
from phe import paillier
pub, priv = paillier.generate_paillier_keypair()
c1 = pub.encrypt(10); c2 = pub.encrypt(20)
print(priv.decrypt(c1 + c2))   # 30
print(priv.decrypt(c1 * 5))    # 50
```

```python
# 4. Asmuth-Bloom CRT 恢复
from sympy.ntheory.modular import crt
ms = [97, 101, 103]
shares = [12, 34, 56]
x, M = crt(ms, shares)
print(x % (97*101*103))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 插值报错 | x 重复 | 去重/检查 |
| 秘密不对 | p 太小 | 换模数/取整 |
| 份额不够 | 门限判断错 | 数有效份额 |
| Paillier 解不出 | `g`/`λ` 错 | 用标准参数 |
| CRT 结果大 | 未对 M 取模 | 取模 |
| MPC 结果偏差 | 恶意份额 | 校验承诺 |

验证：份额回代；秘密范围合理；同态运算后解密符合预期。

## 进阶方向

- 可验证秘密共享（Feldman/Pedersen）。
- 阈值签名/门限 RSA。
- 全同态（BFV/CKKS）基础。
- 安全多方计算协议实现。
- 零知识证明（Schnorr/Groth16）。

## 参考来源

- [Shamir 秘密共享](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing) — 访问于 2026-11-28
- [秘密共享百科](https://en.wikipedia.org/wiki/Secret_sharing) — 访问于 2026-11-28
- [Paillier 密码](https://en.wikipedia.org/wiki/Paillier_cryptosystem) — 访问于 2026-11-28
- [同态加密](https://en.wikipedia.org/wiki/Homomorphic_encryption) — 访问于 2026-11-28
- [承诺方案](https://en.wikipedia.org/wiki/Commitment_scheme) — 访问于 2026-11-28
- [安全多方计算](https://en.wikipedia.org/wiki/Secure_multi-party_computation) — 访问于 2026-11-28
- [拉格朗日插值](https://en.wikipedia.org/wiki/Lagrange_polynomial) — 访问于 2026-11-28
- [SageMath](https://www.sagemath.org/) — 访问于 2026-11-28
