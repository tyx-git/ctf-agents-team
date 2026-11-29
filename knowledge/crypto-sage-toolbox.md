---
title: CTF Crypto - SageMath 工具箱
categories:
  - crypto
topics:
  - SageMath
  - 数论
  - 多项式
  - 格
  - 离散对数
  - Coppersmith
signals:
  - SageMath
  - sage
  - 格
  - LLL
  - 离散对数
load_when: 需要写数论/格/椭圆曲线脚本，或把数学题快速原型化时。
---

# CTF Crypto - SageMath 工具箱

> **适用版本**: SageMath 10.x（Python 3.11+）
> **最后更新**: 2026-11-29
> **覆盖**: 环与域、多项式、矩阵、离散对数、椭圆曲线、LLL/Coppersmith、常用脚本骨架
> **参考**: SageMath 官方文档、CTF 常用模板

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

- 题目给数学公式（RSA/ECC/格/多项式）。
- 需要分解、求逆、离散对数、解方程。
- 手算 Python 不够，需要 `GF(p)`、`discrete_log`、`LLL`。

### 5 分钟检查清单

```bash
which sage || docker run --rm -it sagemath/sagemath sage -v
sage -c "print(factor(2^64-1))"
sage -c "print(GF(101)(2)^-1)"
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| RSA 小 e / 共模 | 用 `nth_root`/GCD |
| 椭圆曲线方程 | `EllipticCurve` |
| 线性同余 | `solve_mod`/CRT |
| 小根 | Coppersmith |
| 格攻击 | `LLL`/`BKZ` |

## 核心知识点

### 1. 环、域、整数

```python
p = 2^127 - 1
F = GF(p)
a = F(3)
print(a^-1, a^2, a.is_square())
R.<x> = PolynomialRing(F)
f = x^3 + 2*x + 1
print(f.roots())
```

- `ZZ`, `QQ`, `RR`, `CC`。
- `GF(p)` 有限域，`GF(p^n)` 扩域。
- `Zmod(n)` 环（非域，求逆可能失败）。

### 2. 数论

```python
n = 0x...
print(factor(n))            # 分解
print(euler_phi(n))
print(CRT([2,3,5], [3,5,7]))# 中国剩余定理
print(discrete_log(Mod(2,101), Mod(37,101)))  # 2^x = 37 mod 101
print(continfrac(1.414))    # 连分数
```

大整数分解慢时用 `ecm.factor`、`qsieve`、外部 `yafu`/`cado-nfs`。

### 3. 多项式

```python
R.<x> = PolynomialRing(GF(2))
f = x^8 + x^4 + x^3 + x + 1
print(f.is_irreducible(), f.factor())
g = f.quo_rem(x^2 + 1)
```

- `R.<x> = PolynomialRing(ZZ)` 用于 Coppersmith。
- `f.monic()`、`f.gcd()`、`f.resultant()`。

### 4. 矩阵与线性代数

```python
M = Matrix(GF(p), [[1,2],[3,4]])
print(M.det(), M.inverse(), M.rank())
print(M.kernel(), M.eigenvalues())
```

格攻击里用 `Matrix(ZZ, ...)` + `M.LLL()`。

### 5. 离散对数

```python
# 一般群
g, h = F.multiplicative_generator(), F(12345)
x = discrete_log(h, g)          # 需 h 在 <g> 中
# 已知阶
x = discrete_log(h, g, ord=F.order()-1, operation='*')
# 小步大步
x = bsgs(g, h, (0, 2^40))
```

- `discrete_log` 对 Pohlig-Hellman 友好（光滑阶）。
- 椭圆曲线：`E.discrete_log(Q)` 或 `Q.log(P)`。

### 6. 椭圆曲线

```python
E = EllipticCurve(GF(p), [a, b])
P = E(x1, y1); Q = E(x2, y2)
print(P + Q, 3*P)
print(E.order(), E.cardinality())
print(Q.log(P))                 # 离散对数
print(E.division_polynomial(3).roots())
```

- `E.set_order(n)` 可指定阶（已知时加速）。
- 异常曲线/奇异曲线用专门方法（见 ECC 篇）。

### 7. 格与 LLL

```python
M = Matrix(ZZ, [[1, 0, 0, 123],
                [0, 1, 0, 456],
                [0, 0, 1, 789]])
B = M.LLL()
print(B)
```

- `M.BKZ(block_size=20)` 更强更慢。
- Coppersmith 小根：

```python
R.<x> = PolynomialRing(Zmod(N))
f = (m + x)^e - c
root = f.small_roots(X=2^40, beta=0.5)[0]
```

需要 `f.monic()` 且 `beta` 合适。

### 8. 其他常用

```python
print(gcd(a,b), xgcd(a,b), inverse_mod(a,m))
print(Mod(a,m).sqrt())          # 模平方根
print(crt([a,b],[m1,m2]))
print(continued_fraction(x).convergents())
```

## 攻击链与解题流程

### Step 1：形式化题目

把条件写成方程/同余/格。

### Step 2：选工具

- 纯数论 → `ZZ`/`GF`。
- 多项式小根 → Coppersmith。
- 线性关系 → LLL。
- 椭圆曲线 → `EllipticCurve`。

### Step 3：原型验证

用小参数跑通，再放大。

### Step 4：优化

- 换算法（`discrete_log_rho`、`bsgs`）。
- 并行/外部工具（cado-nfs、msieve）。
- 减少维度/用 BKZ。

## 常见变体与绕过

- **Sage 未装**：用 Docker `sagemath/sagemath`。
- **`small_roots` 无解**：调 `beta`/`X`/多项式。
- **`discrete_log` 卡住**：阶不光滑，换 `bsgs`/Pohlig-Hellman 分解。
- **LLL 结果不对**：检查格基维度/权重。
- **Python 版本冲突**：`sage -python` 而非系统 python。

## 工具与脚本模板

### RSA 基础模板

```python
from sage.all import *
n, e, c = ...
# 小 e 开方
m = Integer(c).nth_root(e)
# 共模
g = gcd(n1, n2); p = g; q = n1 // p
d = inverse_mod(e, (p-1)*(q-1))
m = power_mod(c, d, n)
print(bytes.fromhex(hex(m)[2:]))
```

### Coppersmith 模板

```python
R.<x> = PolynomialRing(Zmod(N))
f = (m0 + x)^e - c
f = f.monic()
roots = f.small_roots(X=2^48, beta=0.49)
print(roots)
```

### LLL 模板

```python
M = Matrix(ZZ, basis)
B = M.LLL()
for row in B:
    print(row)
```

### 离散对数（光滑阶）

```python
F = GF(p)
g = F(primitive_root(p))
x = discrete_log(F(h), g)
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| `Zmod` 当域 | 求逆报错 | 用 `GF(p)` |
| 多项式未 monic | `small_roots` 失败 | `f.monic()` |
| `beta` 不对 | 无根 | 调 `beta`/`X` |
| 格基权重错 | LLL 无短向量 | 加权重/调整 |
| 大数分解超时 | 卡住 | 换算法/外部工具 |
| 字节转换丢前导 0 | flag 缺字符 | 用 `long_to_bytes` 补 |

## 进阶方向

- 数域筛与 ECM 调参。
- 理想格/多项式环上的 NTRU 攻击。
- 椭圆曲线配对（Tate/Weil）。
- 用 `fpylll` 做 BKZ 调优。

## 参考来源

- [SageMath 官网](https://www.sagemath.org/) — 访问于 2026-11-29
- [SageMath 文档](https://doc.sagemath.org/) — 访问于 2026-11-29
- [SageMath 参考手册](https://doc.sagemath.org/html/en/reference/index.html) — 访问于 2026-11-29
- [Coppersmith 方法](https://doc.sagemath.org/html/en/reference/polynomial_rings/sage/rings/polynomial/polynomial_modn_dense_ntl.html) — 访问于 2026-11-29
- [fpylll](https://github.com/fplll/fpylll) — 访问于 2026-11-29
