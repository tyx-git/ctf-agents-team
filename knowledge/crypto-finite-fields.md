---
title: CTF Crypto - 有限域与模运算
categories: ["crypto"]
topics:
  - finite field
  - GF(2^n)
  - CRT
  - quadratic residue
  - Tonelli-Shanks
  - polynomial arithmetic
  - linear algebra
signals:
  - gf(2^
  - finite field
  - crt
  - legendre
  - square root
  - polynomial
  - mod p
  - matrix
load_when: 题目出现 GF(2^n)、多项式、模平方根、CRT 组合或 GF(2) 线性方程组，需要域运算与代数工具。
---

# CTF Crypto - 有限域与模运算

> **适用版本**: SageMath 10.x，Python 3.12（sympy 1.12），pari/gp 2.15
> **最后更新**: 2026-11-28
> **覆盖**: 模运算与 CRT、二次剩余/Tonelli-Shanks、GF(p)/GF(2^n) 运算、多项式、GF(2) 线性代数、AES 域
> **参考**: ctf-wiki 基础, 有限域百科, Tonelli–Shanks, CRT, 二次剩余

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [模运算基础](#模运算基础)
  - [CRT 与中国剩余](#crt-与中国剩余)
  - [二次剩余与开方](#二次剩余与开方)
  - [GF(p) 与生成元](#gfp-与生成元)
  - [GF(2^n) 与多项式](#gf2n-与多项式)
  - [GF(2) 线性代数](#gf2-线性代数)
  - [AES 域与 S 盒](#aes-域与-s-盒)
  - [常见协议缺陷](#常见协议缺陷)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

这类题不一定有“攻击”，更多是“**把域运算写对**”：多项式、矩阵、开方、CRT。先确定域与表示。

五分钟内做完：

1. 看模数是素数还是 `2^n`，是 `GF(p)` 还是 `GF(2^n)`。
2. 看元素表示：整数、多项式、字节数组（AES）。
3. 看是否需要开方/求逆/解方程。
4. 看是否有多个同余式（CRT）。
5. 看是否 GF(2) 上的线性方程组（矩阵/高斯消元）。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `y^2 = x^3 + ...` | 椭圆曲线 | 见 ECC 文件 |
| `x^2 ≡ a mod p` | 二次剩余 | Tonelli-Shanks |
| 多组 `x ≡ a_i mod n_i` | CRT | 合并 |
| 字节查表 | GF(2^8) | 用 AES 域 |
| 多项式系数 0/1 | GF(2)[x] | Sage 多项式环 |
| 一堆线性方程 | GF(2) 矩阵 | 高斯消元 |

## 核心知识点

### 模运算基础

- 逆元：`pow(a, -1, m)`（Python 3.8+）或扩展欧几里得。
- 费马小定理：`a^{p-1} ≡ 1 mod p`（p 素数，a 不整除 p）。
- 欧拉定理：`a^{φ(n)} ≡ 1`。
- 阶：`ord(a)` 是使 `a^k ≡ 1` 的最小 k。

注意负数取模、`gcd` 不为 1 时无逆元。

### CRT 与中国剩余

解：

```
x ≡ a1 (mod n1)
x ≡ a2 (mod n2)
...
```

若 `n_i` 两两互素：

```python
from sympy.ntheory.modular import crt
x, mod = crt([n1, n2, ...], [a1, a2, ...])
```

Sage：`crt([a1,a2],[n1,n2])`。

不互素时需合并时检查一致性（`a1 ≡ a2 mod gcd`）。

CTF 用途：RSA 多模数、HNP、部分泄露恢复。

### 二次剩余与开方

`a` 是模 `p` 二次剩余 ⇔ `a^{(p-1)/2} ≡ 1`（Legendre 符号）。

开方：

- `p ≡ 3 mod 4`：`x = a^{(p+1)/4}`；
- `p ≡ 1 mod 4`：Tonelli-Shanks；
- `p` 合数：CRT + 每个素数幂。

```python
# Sage
R = Integers(p)
sqrt(R(a))
```

Tonelli-Shanks 需要找非剩余 `z`，迭代求根。

### GF(p) 与生成元

`GF(p)` 是素数域。生成元 `g` 的阶为 `p-1`。找生成元：分解 `p-1`，对每个素因子 `q` 检查 `g^{(p-1)/q} != 1`。

用途：DH、ElGamal、离散对数（见 `knowledge/crypto-dh-dlp.md`）。

### GF(2^n) 与多项式

`GF(2^n)` 元素是次数 `< n` 的二进制多项式，模一个不可约多项式。

```python
from sage.all import *
F.<x> = GF(2^8, modulus=x^8 + x^4 + x^3 + x + 1)
a = F.fetch_int(0x57)
b = F.fetch_int(0x83)
print(a * b)          # 域乘
print((a*b).integer_representation())
```

关键操作：加法=XOR，乘法=多项式乘模不可约多项式，逆元=扩展欧几里得。

CTF 常见：自定义 GF(2^n) 实现有 bug（不可约多项式选错、逆元错）。

### GF(2) 线性代数

很多题化成 `A x = b` over GF(2)：

```python
from sage.all import *
A = Matrix(GF(2), m, n, rows)
b = vector(GF(2), ...)
x = A.solve_right(b)
```

若不满秩，用 `A.right_kernel()` 找自由变量，枚举/约束。

CTF 用途：LFSR、线性反馈、CRC 逆推、位级加密。

### AES 域与 S 盒

AES 的 `GF(2^8)` 用 `x^8+x^4+x^3+x+1`。S 盒 = 逆元 + 仿射变换。

攻击：自定义 S 盒/简化轮、差分/线性分析、积分攻击。CTF 里常给“简化 AES”，需要逆 S 盒或代数求解。

### 常见协议缺陷

- **模数非素数**：`n` 可分解。
- **小阶元素**：`g` 的阶小。
- **CRT 故障**：一次错误泄露因子。
- **参数不一致**：两端用不同模数/曲线。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（CRT 合并、Tonelli-Shanks、GF(2^n) 的域公理、GF(2) 线性代数）｜L2 实现/库层（SageMath 的 `GF`/`Matrix`、sympy 的数论函数、Python 内建模逆）｜L3 工具/环境层（解释器版本、`m4ri` 后端、内存与稀疏规模）｜L4 题型/出题层（手算域运算题、读有 bug 的自定义实现题、AES 简化 S 盒题）；L1 这几十年不变，变化全在「用哪个库把域写对」。
- **L1｜CRT 合并（含不互素情形）**：仍然成立。中国剩余定理与「先验 `a1 ≡ a2 mod gcd` 再合并」的规则是纯代数，sympy 的 `crt` 语义 2023 年后也没改；但它在模数不互素且不一致时返回 None 而不是抛异常，脚本里要显式判空，别把 None 当成解。
- **L1｜Tonelli-Shanks 与 `p ≡ 3 (mod 4)` 捷径**：仍然成立。开方算法只依赖域结构与 `p` 的形式，`p ≡ 3 (mod 4)` 时 `a^{(p+1)/4}` 一步出结果，其余情况迭代求非剩余；算法不会失效，失效的只会是「把合数模当素数域」的实现。
- **L2｜SageMath 10.x 的 `GF(2^n)` 与整数转换**：条件可用。10.x 仍支持 `GF(2^8, modulus=...)` 并保留多项式表示，但 `fetch_int`/`integer_representation` 已逐步让位给 `from_integer`/`to_integer`；跨版本脚本按实际运行的弃用告警切换，急着跑题时用 `PolynomialRing` 手搓更稳。
- **L2｜sympy 1.13（2024）的数论函数**：仍然成立。`sympy.ntheory` 的 `crt`、`sqrt_mod`、`n_order` 在 1.13 上接口未变，仍是免依赖路线；注意 `sqrt_mod` 对合数模只给一个解，要拿全部解得自己按每个素因子幂开方再用 CRT 组合。
- **L3｜Python 内建的 `pow(a, -1, m)`**：仍然成立。3.8 起支持模逆，3.12/3.13 上行为不变，省掉 gmpy2 依赖；只有在 4096 bit 以上的热循环里才值得换成 gmpy2 2.2（2024），否则内建版本足够。
- **L3｜GF(2) 线性代数的规模上限**：窗口收窄。几千阶以内 Sage 的 `Matrix(GF(2))` 仍是首选，2023 年后题面常见上万阶的稀疏系统，`solve_right` 会直接吃满内存；改用位压缩的 bitset 高斯消元，或确认 Sage 是否走了 `m4ri` 后端再决定。
- **L3｜自定义 GF(2^n) 的不可约多项式**：仍然成立。把 `x^8+x^4+x^3+x+1` 写成别的八次多项式、导致「域其实不是域」是近三年仍高频的坑；判据是对随机非零元素求逆后乘回是否为 1，不到位就说明模多项式可约。
- **L4｜题型从手算转向读实现**：仍然成立。入口变了：有限域题从「手算 CRT」变成「读一段有 bug 的域实现并补它」，2024 年后又多了一层「用 Sage 还是手写」的取舍；纯手算只留在入门赛。
- **L4｜AES 域与简化 S 盒题**：条件可用。给自定义 S 盒做代数求解仍是常见变体，但 2023 年后更多题直接把 S 盒换成随机双射，逼你走差分或积分分析；先测 `S(0)` 是否等于 `0x63`、逆元结构是否成立，再决定用逆 S 盒还是做统计。
- **验证**：先 `python -c "import sympy; print(sympy.__version__)"`，再跑 `crt([4, 6], [3, 5])` 看是否返回 `(4, 15)`；随后在 `GF(2^8)` 里取随机元素求逆再乘回，结果等于 1 才说明不可约多项式与表示都没写错。

## 攻击链与解题流程

### Step 1：确定代数结构

域、模数、元素表示、运算定义。

### Step 2：把问题写成方程

同余、多项式、矩阵、开方。

### Step 3：选工具

Sage 优先；小规模手写；GF(2) 用矩阵。

### Step 4：求解

CRT/开方/高斯消元/多项式 gcd。

### Step 5：还原明文

代入协议，解出密钥/明文。

### Step 6：验证

回代方程；检查范围。

## 常见变体与绕过

- **非互素 CRT**：合并检查。
- **模 p^k 开方**：Hensel 提升。
- **不可约多项式未知**：从乘法表反推。
- **GF(2^n) 表示混淆**：整数 vs 多项式。
- **矩阵奇异**：多解/无解分析。

## 工具与脚本模板

```python
# 1. CRT
from sympy.ntheory.modular import crt
x, mod = crt([17, 13, 19], [3, 5, 7])
print(x % mod)
```

```python
# 2. Tonelli-Shanks（Sage）
from sage.all import *
p = ...
a = ...
x = sqrt(Mod(a, p))
assert (x*x - a) % p == 0
```

```python
# 3. GF(2^8) 运算
from sage.all import *
F.<x> = GF(2^8, modulus=x^8+x^4+x^3+x+1)
a = F.fetch_int(0x57); b = F.fetch_int(0x83)
print(hex((a*b).integer_representation()))
print(hex((a^-1).integer_representation()))
```

```python
# 4. GF(2) 解方程
from sage.all import *
A = Matrix(GF(2), [[1,0,1],[0,1,1],[1,1,0]])
b = vector(GF(2), [1,0,1])
try:
    print(A.solve_right(b))
except ValueError:
    print(A.right_kernel())
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 开方报错 | 非二次剩余 | 检查 Legendre |
| CRT 无解 | 不互素/不一致 | 先合并检查 |
| GF(2^n) 乘错 | 不可约多项式不同 | 确认 modulus |
| 逆元不存在 | gcd≠1 | 分解/换元素 |
| 矩阵无解 | 方程矛盾 | 检查构造 |
| AES 结果错 | 字节序/域表示 | 对齐 integer_representation |

验证：回代方程；乘法表一致；结果在域内。

## 进阶方向

- 椭圆曲线配对（见 ECC）。
- 多项式分解（Cantor-Zassenhaus）。
- 有限域上的离散对数（小特征）。
- 代数攻击（Gröbner 基）。
- 格与 CRT 结合。

## 参考来源

- [ctf-wiki 密码学基础](https://ctf-wiki.org/crypto/basic/introduction/) — 访问于 2026-11-28
- [有限域百科](https://en.wikipedia.org/wiki/Finite_field) — 访问于 2026-11-28
- [Tonelli–Shanks](https://en.wikipedia.org/wiki/Tonelli%E2%80%93Shanks_algorithm) — 访问于 2026-11-28
- [中国剩余定理](https://en.wikipedia.org/wiki/Chinese_remainder_theorem) — 访问于 2026-11-28
- [二次剩余](https://en.wikipedia.org/wiki/Quadratic_residue) — 访问于 2026-11-28
- [有限域算术](https://en.wikipedia.org/wiki/Finite_field_arithmetic) — 访问于 2026-11-28
- [SageMath](https://www.sagemath.org/) — 访问于 2026-11-28
- [CryptoHack 入门](https://cryptohack.org/courses/intro/) — 访问于 2026-11-28
