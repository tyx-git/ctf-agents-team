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

> **适用版本**: SageMath 10.x、sympy 1.12、Pari/GP 2.15、Python 3.12（2026）
> **最后更新**: 2026-12-14
> **覆盖**: 模运算与 CRT 非互素合并、Tonelli-Shanks 开方、Hensel 提升、GF(2^n) 多项式基/正规基、AES S-box 仿射变换、BSGS
> **参考**: ctf-wiki 密码学基础、有限域百科、Tonelli–Shanks、BSGS、AES 规范
> **边界**: 椭圆曲线上的群运算见 `knowledge/crypto-ecc.md`，格上的线性代数见 `knowledge/crypto-lattice-basics.md`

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

### Step 1：确定代数结构与元素表示

**前置条件**：题目给同余式、多项式、矩阵或「GF(2^n) 上的乘法」，先确认在哪个代数结构里算。

**命令**：

```python
from sage.all import *
p = 2**8
F.<x> = GF(2^8, modulus=x^8 + x^4 + x^3 + x + 1)   # AES 域
a = F.fetch_int(0x57)
print(a, a.integer_representation(), a.polynomial())
print(a.multiplicative_order())                      # 生成元判据
```

四件事定档：① 模数是素数还是合数（`is_prime`），合数就不是域；② 元素是整数还是多项式（`fetch_int` 与 `polynomial()` 互转）；③ 不可约多项式是否给定（GF(2^n) 的乘法结果完全依赖它）；④ 元素编码（小端/大端、字节序），AES 里 `0x57` 与 `x^6+x^4+x^2+x+1` 是同一元素的不同写法。结构选错，后面所有计算都白做。

**预期输出**：域类型、模数、元素表示、乘法规则、生成元。

**失败分支**：① 模数非素数 → 换 `Zmod` 或先分解；② 不可约多项式未知 → 从乘法表反推（见变体）；③ 编码不统一 → 先用小例子对齐 `integer_representation`。

### Step 2：CRT 与非互素合并

**前置条件**：多组同余式 `x ≡ a_i (mod m_i)`，模数可能不互素。

**命令**：

```python
from sympy.ntheory.modular import crt
print(crt([3, 5, 7], [17, 13, 19]))          # 互素：直接出唯一解
from math import gcd
def crt2(a1, m1, a2, m2):
    g = gcd(m1, m2)
    if (a2 - a1) % g: return None            # 不一致 -> 无解
    l = m1 // g * m2
    # x = a1 + m1 * t，解 (m1/g) t ≡ (a2-a1)/g (mod m2/g)
    t = ((a2 - a1) // g * pow(m1 // g, -1, m2 // g)) % (m2 // g)
    return (a1 + m1 * t) % l, l
```

两个模数不互素时，解存在的充要条件是 `a1 ≡ a2 (mod gcd(m1,m2))`；满足时解在模 `lcm` 下唯一。逐对合并即可处理任意多组。CTF 里常见「模数共享因子」的 RSA 共模攻击（`gcd(n1,n2)>1` 直接分解），以及「flag 分段同余」需要先合并再转字节。注意负数取模统一到 `[0, m)`。

**预期输出**：合并后的 `(x, M)`，或「无解」判定。

**失败分支**：① 判无解但题面说可解 → 同余式抄错或模数顺序反；② 解不唯一 → 模数实际不互素且约束不足，需要更多方程；③ 结果超范围 → 取模后再转字节。

### Step 3：模开方：Tonelli-Shanks 与 Hensel 提升

**前置条件**：需要解 `x^2 ≡ a (mod p)` 或 `(mod p^k)`。

**命令**：

```python
from sage.all import *
p = ...
a = ...
print(legendre_symbol(a, p))          # 1 有解，-1 无解，0 整除
x = sqrt(Mod(a, p))                   # Sage 内部即 Tonelli-Shanks
assert (x*x - a) % p == 0
```

Tonelli-Shanks 的步骤（`p` 为奇素数，`p-1 = Q·2^S`，`Q` 奇）：① 若 `p ≡ 3 (mod 4)`，直接 `x = a^((p+1)/4)`；② 否则找非二次剩余 `z`（`legendre_symbol(z,p) == -1`）；③ 置 `c = z^Q`、`x = a^((Q+1)/2)`、`t = a^Q`、`m = S`；④ 当 `t ≠ 1`，找最小 `i` 使 `t^(2^i) = 1`，令 `b = c^(2^(m-i-1))`，更新 `x = x·b`、`t = t·b²`、`c = b²`、`m = i`；⑤ 返回 `x`（另一个解是 `p-x`）。模 `p^k` 用 Hensel：先解模 `p`，再按 `x_{n+1} = x_n - f(x_n)/f'(x_n)` 逐次提升，`f'(x) = 2x` 在 `p` 奇時可逆。

**预期输出**：两个平方根，回代验证。

**失败分支**：① Legendre 为 -1 → 无解，检查 `a` 是否被改；② `p` 是 2 的幂 → TS 不适用，用 Hensel 或直接枚举低位；③ 模合数 → 先分解再 CRT 合并。

### Step 4：GF(2^n) 多项式基、正规基与 AES S-box

**前置条件**：题目在 `GF(2^8)`/`GF(2^128)` 上做乘法，或要求实现 AES 的 S-box。

**命令**：

```python
def xtime(a):                      # GF(2^8) 乘 x，模 0x11B
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a

def gmul(a, b):                    # 俄农乘法
    r = 0
    while b:
        if b & 1: r ^= a
        a = xtime(a); b >>= 1
    return r

def sbox(a):
    inv = pow_gf(a)                # a^-1（0 映射到 0）
    return inv ^ rotl8(inv,1) ^ rotl8(inv,2) ^ rotl8(inv,3) ^ rotl8(inv,4) ^ 0x63
```

AES 的 S-box 是「GF(2^8) 求逆 + 仿射变换」：`s = b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63`，其中 `b = a^{-1}`（`a=0` 时 `b=0`）。多项式基把元素写成 `Σ a_i x^i`，乘法后对不可约多项式取模（AES 用 `x^8+x^4+x^3+x+1`，即 `0x11B`）；正规基把元素写成 `Σ a_i α^{2^i}`，平方变成循环移位，适合硬件但和整数表示不对应。两者转换靠基变换矩阵，题目混用时要先统一。

**预期输出**：乘法/求逆结果、S-box 表项、与标准实现一致。

**失败分支**：① 结果与标准表差一位 → 不可约多项式或字节序错；② `a=0` 求逆崩 → 显式映射到 0；③ 正规基下乘法错 → 先转多项式基再算。

### Step 5：GF(2) 线性代数、BSGS 与验证

**前置条件**：方程可写成 `A x = b`（GF(2) 或 GF(p)），或需要在群里求离散对数。

**命令**：

```python
from sage.all import *
A = Matrix(GF(2), [[1,0,1],[0,1,1],[1,1,0]])
b = vector(GF(2), [1,0,1])
try:
    x = A.solve_right(b)
except ValueError:
    print('no solution; kernel =', A.right_kernel())
# BSGS：g^x = h (mod p)
import math
def bsgs(g, h, p, n):
    m = math.isqrt(n) + 1
    table = {pow(g, j, p): j for j in range(m)}
    factor = pow(g, -m, p)
    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * factor % p
```

GF(2) 上先看秩：`A.rank()` 与增广矩阵秩比较，判无解/唯一/多解；多解时通解 = 特解 + 核空间。BSGS 的复杂度 `O(√n)`，`m = ceil(√n)`，婴儿步存 `g^j`，巨人步乘 `g^{-m}`；群阶未知时先用 `n = p-1` 或曲线阶，太大就换 Pollard rho。验证三件套：回代方程、检查结果落在域内、与独立实现（sympy/Pari）对拍。

**预期输出**：解向量或离散对数、核空间、对拍一致。

**失败分支**：① 矩阵奇异且无解 → 检查方程是否抄错；② BSGS 内存爆 → 换 Pollard rho 或分块；③ 群阶未知 → 先 `factor` 或 `E.order()`。

## 常见变体与绕过


- **非互素 CRT**：合并检查。
- **模 p^k 开方**：Hensel 提升。
- **不可约多项式未知**：从乘法表反推。
- **GF(2^n) 表示混淆**：整数 vs 多项式。
- **矩阵奇异**：多解/无解分析。
- **非互素 CRT**：先 `gcd` 判一致性，再按 `lcm` 合并。
- **模 p^k 开方**：Hensel 逐次提升，`f'(x)` 需可逆。
- **不可约多项式未知**：用乘法表反推（候选多项式逐个试到结合律成立）。
- **GF(2^n) 表示混淆**：整数与多项式互转用 `fetch_int`/`integer_representation`。
- **矩阵奇异**：区分「无解」与「多解」，后者给核空间。

## 工具与脚本模板

- **SageMath**：`GF`/`sqrt`/`Matrix`/`discrete_log`。
- **sympy**：`crt`、`ntheory` 小规模对照。
- **Pari/GP**：`ffgen`/`sqrt` 交叉验证。
- **Python pow**：模逆与快速幂基线。
- **gmpy2**：大数加速。
- **numpy**：GF(2) 矩阵批量运算。
- **z3**：小参数约束求解。
- **openssl**：AES S-box 对拍。
- **xxd**：字节序检查。
- **pytest**：回归每条脚本。
- **CyberChef**：AES 域运算可视化。
- **pari/gp 脚本**：大域元素打印。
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
| CRT 不判互素 | 解出错误值 | 先 `gcd` 再合并 |
| TS 用在 p=2^k | 算法不适用 | 改 Hensel 或枚举 |
| AES 字节序反 | S-box 表错位 | 对齐 `integer_representation` |

验证：回代方程；乘法表一致；结果在域内。

## 进阶方向

- 椭圆曲线配对（见 ECC）。
- 多项式分解（Cantor-Zassenhaus）。
- 有限域上的离散对数（小特征）。
- 代数攻击（Gröbner 基）。
- 格与 CRT 结合。

## 参考来源

- [ctf-wiki 密码学基础](https://ctf-wiki.org/crypto/basic/introduction/) — 访问于 2026-12-14
- [有限域百科](https://en.wikipedia.org/wiki/Finite_field) — 访问于 2026-12-14
- [Tonelli–Shanks](https://en.wikipedia.org/wiki/Tonelli%E2%80%93Shanks_algorithm) — 访问于 2026-12-14
- [中国剩余定理](https://en.wikipedia.org/wiki/Chinese_remainder_theorem) — 访问于 2026-12-14
- [二次剩余](https://en.wikipedia.org/wiki/Quadratic_residue) — 访问于 2026-12-14
- [Hensel 提升](https://en.wikipedia.org/wiki/Hensel%27s_lemma) — 访问于 2026-12-14
- [BSGS](https://en.wikipedia.org/wiki/Baby-step_giant-step) — 访问于 2026-12-14
- [AES 规范（FIPS 197）](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) — 访问于 2026-12-14
- [SageMath](https://www.sagemath.org/) — 访问于 2026-12-14
- [CryptoHack 入门](https://cryptohack.org/courses/intro/) — 访问于 2026-12-14
