---
title: CTF Crypto - 后量子与格密码
categories: ["crypto"]
topics:
  - lattice
  - LWE
  - NTRU
  - Kyber
  - isogeny
  - SIDH
  - fpylll
signals:
  - ntru
  - kyber
  - lwe
  - lattice
  - isogeny
  - sike
  - knapsack
  - fpylll
load_when: 题目给格基/NTRU 密文/LWE 样本/Kyber 实现或同源曲线，需要格约化、小秘密恢复或实现缺陷利用。
---

# CTF Crypto - 后量子与格密码

> **适用版本**: SageMath 10.x，fpylll 0.6，Python 3.12（numpy），Kyber 参考实现（2023）
> **最后更新**: 2026-11-28
> **覆盖**: 格与 LLL/BKZ、NTRU、LWE 小秘密、Kyber/Dilithium 实现缺陷、SIDH 同源攻击、背包
> **参考**: Kyber 官网, NTRU, LWE 百科, fpylll, Castryck–Decru

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [格与约化](#格与约化)
  - [NTRU](#ntru)
  - [LWE 与小秘密](#lwe-与小秘密)
  - [Kyber 与实现](#kyber-与实现)
  - [同源密码与 SIDH](#同源密码与-sidh)
  - [背包与子集和](#背包与子集和)
  - [格攻击构建](#格攻击构建)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

后量子题的入口是“**结构参数**”：维度、模数、噪声、秘密分布。先判断能不能用格，再看实现是否偏离规范。

五分钟内做完：

1. 看是否 NTRU：多项式环 `Z[x]/(x^n-1)`、`h = g/f`。
2. 看是否 LWE：`b = A*s + e mod q`，`s`/`e` 小。
3. 看是否 Kyber：`n=256, q=3329`，NTT/压缩。
4. 看是否同源：曲线/同源次数。
5. 看维度是否小到可 LLL/BKZ。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `h = g * f^{-1} mod q` | NTRU | 构造格 |
| `b = A*s + e` | LWE | 对偶/ primal 格 |
| 参数 256/3329 | Kyber | 查实现偏差 |
| 曲线 + 同源 | SIDH | 查已知攻击 |
| 子集和 | 背包 | 低密度格 |

## 核心知识点

### 格与约化

格 `L = {B z : z ∈ Z^n}`，`B` 是基。LLL 求短向量，BKZ 更强。

```python
from sage.all import *
B = Matrix(ZZ, [[...], ...])
B = B.LLL()
print(B[0])   # 短向量
```

fpylll 支持大维度/BKZ：

```python
from fpylll import IntegerMatrix, LLL, BKZ
A = IntegerMatrix.from_matrix(B)
LLL.reduction(A)
BKZ.reduction(A, BKZ.Param(block_size=30))
```

CTF 常用“嵌入格”把“找小向量”转成格问题。

### NTRU

密钥：`h = g/f mod q`，`f,g` 小。加密：`c = r*h + m mod q`。

恢复 `f`：构造格

```
[ I   h ]
[ 0   q ]
```

短向量 `(f, g)`（或 `(f, c - ...)`）。Sage：

```python
B = block_matrix([[identity_matrix(n), matrix(h)], [0, q*identity_matrix(n)]])
B = B.LLL()
f = B[0][:n]
```

变体：`f` 系数 0/±1、多组密文、`q` 非素数。

### LWE 与小秘密

`b = A*s + e mod q`，`s,e` 小（高斯/均匀小）。

- **Primal 攻击**：格 `[qI 0; A I]` 找 `(e, s)`；
- **Dual 攻击**：找短向量 `v` 使 `v^T A = 0`，则 `v^T b = v^T e` 小。

```python
# primal 格（示意）
B = block_matrix([[q*identity_matrix(m), zero_matrix(m, n)],
                  [A, identity_matrix(n)]])
```

CTF 里常 `n` 小（< 80）、`q` 小、`e` 极短，直接 LLL。

### Kyber 与实现

Kyber：`n=256, q=3329`，NTT，压缩/解压。

实现缺陷：

- **压缩舍入错**：`Compress/Decompress` 边界；
- **NTT 溢出**：中间值未约简；
- **随机数复用**：`r` 重复；
- **密文未校验**：伪造/重放；
- **侧信道**：消息比较非恒定时间。

CTF 里常给“简化 Kyber”或错误参数，需按规范重实现或找偏差。

### 同源密码与 SIDH

SIDH/SIKE 用超奇异曲线同源。2022 年 Castryck–Decru 用辅助点恢复密钥（多项式时间）。CTF 可能：

- 给弱参数/泄露辅助点；
- 给错误曲线；
- 要求复现攻击思路（少见，偏研究）。

基础：`E[2^a]`、同源图、j 不变量。

### 背包与子集和

`Σ x_i a_i = s`，`x_i ∈ {0,1}`。低密度时用格：

```
[ 1 0 ... 0 a1 ]
[ 0 1 ... 0 a2 ]
...
[ 0 0 ... 1 an ]
[ 0 0 ... 0 s  ]
```

LLL 找 `(x, 0)`。密度 `d = n / log2(max a_i)`，`d < 0.94` 可解。

## 攻击链与解题流程

### Step 1：识别方案

NTRU/LWE/Kyber/同源/背包；记录参数。

### Step 2：判断可解性

维度、模数、噪声大小；查已知攻击条件。

### Step 3：构造格/方程

嵌入格、对偶格、多项式环。

### Step 4：约化

LLL 先试；失败换 BKZ/调参数/加约束。

### Step 5：恢复秘密

从短向量提取 `f/s`；验证 `h*f ≡ g`。

### Step 6：解密

用恢复的密钥解目标密文；注意编码/压缩。

## 常见变体与绕过

- **NTRU 多密文**：联立降维。
- **LWE 二元秘密**：`s ∈ {0,1}` 加约束。
- **Kyber 压缩误差**：容错解码。
- **SIDH 泄露**：辅助点/阶。
- **格维度太大**：分块/模数切换。

## 工具与脚本模板

```python
# 1. LLL（Sage）
from sage.all import *
B = Matrix(ZZ, [[...], ...])
print(B.LLL()[0])
```

```python
# 2. NTRU 格
from sage.all import *
n, q = 107, 2048
h = [...]
B = block_matrix([[identity_matrix(n), matrix(ZZ, n, n, lambda i,j: h[(i-j) % n])],
                  [zero_matrix(n), q*identity_matrix(n)]])
B = B.LLL()
print(B[0][:n])
```

```python
# 3. fpylll BKZ
from fpylll import IntegerMatrix, BKZ
A = IntegerMatrix.from_matrix(B)
BKZ.reduction(A, BKZ.Param(block_size=40))
```

```python
# 4. 背包格
from sage.all import *
a = [...]; s = ...
n = len(a)
B = block_matrix([[identity_matrix(n), matrix(ZZ, n, 1, a)],
                  [zero_matrix(1, n), matrix(ZZ, [[s]])]])
print(B.LLL())
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| LLL 慢/无结果 | 维度太大 | BKZ/降维 |
| 短向量非解 | 格构造错 | 检查嵌入/缩放 |
| NTRU 解不出 | f 不小 | 换格/多密文 |
| Kyber 解密错 | 压缩舍入 | 用规范实现 |
| 背包失败 | 密度高 | 换算法 |
| 同源攻击跑不动 | 参数大 | 找泄露 |

验证：`h*f mod q` 系数小；`A*s + e == b`；解密明文可读。

## 进阶方向

- BKZ 调参与格估计。
- 理想格/模格攻击。
- Kyber/Dilithium 侧信道。
- 同源图与 SIDH 攻击复现。
- 全同态格密码。

## 参考来源

- [Kyber 官网](https://pq-crystals.org/kyber/) — 访问于 2026-11-28
- [NTRU](https://ntru.org/) — 访问于 2026-11-28
- [LWE 百科](https://en.wikipedia.org/wiki/Learning_with_errors) — 访问于 2026-11-28
- [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography) — 访问于 2026-11-28
- [fpylll](https://github.com/fplll/fpylll) — 访问于 2026-11-28
- [Castryck–Decru 论文](https://eprint.iacr.org/2022/975) — 访问于 2026-11-28
- [SIKE 官网](https://sike.org/) — 访问于 2026-11-28
- [SageMath](https://www.sagemath.org/) — 访问于 2026-11-28
