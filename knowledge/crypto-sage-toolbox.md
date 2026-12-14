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

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 数学/算法层（LLL、Coppersmith、离散对数的复杂度前提）｜L2 实现/库层（SageMath 的 `small_roots`、`Matrix.LLL`、`discrete_log` 具体行为）｜L3 工具/环境层（安装渠道、Docker 镜像、Python 解释器）｜L4 题型/出题层（还给不给纯数学式、复现是否要求固定版本）；Sage 每年发三个左右版本，L2 的漂移速度远快于 L1。
- **L1｜LLL 与 Coppersmith 小根**：仍然成立。LLL 的多项式时间界、Coppersmith 的 `X < N^{beta^2/delta}` 条件都是数学结论，2023 年后的格题仍按同一套权重构造；真正要小心的是维度——`Matrix(ZZ)` 的维数上一百后，裸 LLL 的常数因子比理论复杂度更致命，降维比换算法有效。
- **L1｜离散对数与 Pohlig-Hellman**：仍然成立。光滑阶时 `discrete_log` 的成本由最大素因子决定，这个判据不随 Sage 版本变化；2023 年后出题人更爱给 128-bit 素数阶群，此时先 `factor(order)`，不光滑就直接放弃这条路线，别在 `discrete_log` 里干等。
- **L2｜`PolynomialRing(Zmod(N))` 上的 `small_roots`**：条件可用。SageMath 10.6（2025-04）到 10.10（2026-09）接口未变，但多项式必须 `monic()`、`beta` 要匹配「因子占 N 的比例」，合数环上的求逆会抛 `ZeroDivisionError`；返回空列表通常不是无解，而是 `X` 给大了或 `beta` 差一档。
- **L2｜`Matrix.LLL()` 与 `BKZ(block_size=)`**：仍然成立。Sage 10.x 底层仍是 fplll，`BKZ(block_size=20)` 到 `40` 是 CTF 常用档位，再往上收益递减而耗时陡增；维度很大时改用 flatter 这类独立 LLL 实现，把矩阵导出成文本喂进去，比在 Sage 里硬等快得多。
- **L2｜`factor`/`ecm.factor` 与外部分解器**：条件可用。`factor(n)` 走 PARI，几百 bit 的模数会直接卡死；60–80 bit 的因子用 `ecm.factor` 仍是首选，再大要挂 cado-nfs 或 yafu；公开记录停在 RSA-250（829 bit，2020 年），超过 1024 bit 的 `n` 别指望本地算力。
- **L3｜安装渠道：apt / conda / Docker**：窗口收窄。发行版仓库里的 `sagemath` 往往落后一到两个大版本，用 `apt policy sagemath` 看实际版本；conda-forge 与官方 `sagemath/sagemath` 镜像能拿到 10.x，题目复现要把版本号写死，别用会漂移的 `latest`。
- **L3｜Docker 镜像 `sagemath/sagemath`**：条件可用。镜像体积在 GB 级，首次拉取慢且没有 GPU 支持，适合「本地没装 Sage」的应急路径；脚本里固定 `10.6`/`10.8` 这类 tag 并把工作目录挂进去，而不是把文件复制进容器再丢结果。
- **L3｜`sage -python` 与系统解释器混用**：条件可用。直接 `python3 script.py` 再 `import sage.all` 在多数发行版上会报 `ModuleNotFoundError`，统一用 `sage -python script.py` 或把脚本存成 `.sage`；需要装包时也走 `sage -pip`，把依赖装进 Sage 自带的 site-packages，避免两个解释器互相看不见。
- **L4｜题型：纯数学题与「格 + 自定义协议」**：仍然成立。CTF 里「给公式求根或求离散对数」的题一直在，2023 年后更多把格嵌进自定义签名或 PRNG 里，考的是「先把协议化成线性关系再套 LLL」，Sage 只是计算器；遇到纯数学题先手算规模，别一上来就 `factor`。
- **验证**：`sage -c "print(version())"` 看版本，`sage -c "print(Matrix(ZZ,[[1,0,0,123],[0,1,0,456],[0,0,1,789]]).LLL())"` 看 LLL 是否正常，`sage -c "R.<x>=PolynomialRing(Zmod(15));print((x^2+1).small_roots(X=2))"` 看 `small_roots` 是否可用，三步都通过再套本文模板。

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
