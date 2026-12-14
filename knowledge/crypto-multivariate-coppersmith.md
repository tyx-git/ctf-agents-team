---
title: "CTF Crypto - 多元 Coppersmith 与格基小根求解"
categories: ["crypto"]
topics:
  - "Coppersmith 小根"
  - "Howgrave-Graham 定理"
  - "多元多项式格构造"
  - "resultant 与 Gröbner"
  - "Coron 方法"
  - "部分密钥泄露"
signals:
  - "已知明文满足 f(x) ≡ 0 mod N 且 x 有界（x < N^(1/d)）"
  - "RSA 题给出 p 或 q 的高位/低位比特、或 e 很大/很小"
  - "出现两个及以上未知量构成的方程组，且各自有独立上界"
  - "题面提示 stereotyped message、related message 或 shared prime"
  - "单变量 Coppersmith 脚本跑不出解，需要换成多元构造"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - 多元 Coppersmith 与格基小根求解

> **适用版本**：SageMath 10.x + fpylll 0.6.x（LLL/BKZ 行为随精度与参数变化，需实测）
> **最后更新**：2026-12-09
> **覆盖**：单变量小根回顾、多元格构造与线性无关条件、Coron 与 Herrmann-May 思路、resultant/Gröbner 收尾、常见 RSA 变形、失败模式诊断
> **参考**：Coppersmith 1996、Howgrave-Graham 1997、Coron 2004、May 的综述与公开实现

**与既有文章的分工**：`lattice-crypto.md` 讲 LLL/BKZ 基础与 HNP，`crypto-knapsack-subset.md` 讲背包；本文专攻"多元小根"的格构造、判定与收尾，是单变量 Coppersmith 的进阶篇。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**信号一：多项式在某模数下有小根。** 题面给出 `f(x) ≡ 0 (mod N)`，或 `f(x) ≡ 0 (mod p)` 而 p 未知但整除 N，未知量 x 存在明显上界（如 `x < 2^100` 而 N 为 1024 bit）。这类题优先单变量 `small_roots`，参数取对即可出解。

**信号二：部分密钥泄露。** 给出 p 或 q 的高位比特或低位比特，例如"已知 p 的高 512 位"、"已知 q 的低 8 位"。高位泄露可归约为单变量小根；低位泄露会同时出现 `mod 2^k` 与 `mod N` 两个约束，处理方式不同。

**信号三：多元方程组且各有独立上界。** 两个及以上未知量 `x, y, z`，各自小于对应的 `N^(α_i)`，且方程数不少于未知量数。单变量方法无法直接套用，需要构造多元格并讨论线性无关性。

**信号四：题面关键词。** `stereotyped message`（明文含固定前缀/后缀）、`related message`（明文间有已知线性变换）、`shared prime`（两组模数共享素因子）。前两个对应小根与 Franklin-Reiter，后者应优先走 batch GCD。

**信号五：单变量失败。** 用 `small_roots` 跑不出解，或解出的短向量回代不满足原方程，说明界过紧或缺少 shift 多项式，应考虑多元构造。

**信号六：e 与 d 异常。** e 很小（3、5、17）时可能根本不需要格，直接整数开方或 Franklin-Reiter；e 很大而 d 很小时转 Wiener/Boneh-Durfee，不要硬套 Coppersmith。

Triage 决策（按序命中即停）：

1. 两模数 `N1, N2` 大概率共享素因子 → 先算 `gcd(N1, N2)`，命中即结束，不进格。
2. 只有一个未知量且界满足 `x < N^(1/d)`（d 为多项式次数）→ 单变量 `small_roots`，beta 按未知因子规模确定。
3. 未知量 ≥ 2 且方程数 ≥ 未知量数 → 走 Coron 或多元 shift 构造，先试 `defund/coppersmith` 的 `small_roots`。
4. 明文间存在已知线性关系且 e 小 → 先试 Franklin-Reiter 的相关消息攻击，小 e 时无格也能解。
5. 已知 p 的低位并带 `2^k` 约束 → 用 `p = p_low + 2^k * x` 回代，或先按 `mod 2^k` 缩小候选集再小根。
6. 以上均不命中 → 重审题面，检查是否漏掉方程、界是否算错、模数是否本身可分解。

## 核心知识点

### 1. 单变量回顾：Howgrave-Graham 条件

Howgrave-Graham 定理给出判据：若整系数多项式 g 满足 `g(x0) ≡ 0 mod N^m`，且 `||g(xX)|| < N^m / sqrt(格维)`，则 `g(x0) = 0` 在整数上严格成立。实践上这条判据被 `small_roots` 完全封装。

```python
# SageMath 单变量小根；beta 为 N 中未知因子的规模比例
N = 0x...                       # 待处理模数
beta = 0.5                      # 设 p ~ N^0.5
PR.<x> = PolynomialRing(Zmod(N))
f = (x + M) ^ e - C             # 例：stereotyped message
roots = f.small_roots(X=2^100, beta=beta, epsilon=0.05)
print(roots)                    # 返回整数根列表
```

失败分支：返回空列表通常不是"无解"，而是 X 超过可达界或 epsilon 太小导致格维爆炸；先把 X 减半、epsilon 放宽到 0.1 复测。

### 2. 可达界与 beta、m/t 的选择

单变量可达界约为 `x < N^(beta^2/delta)`，delta 为多项式次数。beta 取未知因子占 N 的比例（分解 N 时 p ~ N^0.5 → beta=0.5）。m 增大拓宽界但格维线性增长，t 控制 x 的平移项数量，经验区间 `m=3~8`。

```python
# 观察界随 m 的变化，判断当前参数是否够用
def bound_bits(N, beta, delta, m):
    return int(N ** (beta**2 * m / delta)).bit_length()

for m in (2, 4, 6, 8):
    print(m, bound_bits(N, 0.5, 1, m))
```

失败分支：m 翻倍后仍失败，多半是 beta 估错（例如 p 实际只有 N^0.25）；先从题面或小模数试除推断真实比例。

### 3. 多元难点：线性无关性不保证

单变量时 shift 多项式 `x^i * N^(m-i) * f^i` 的系数矩阵天然满秩；多元时不同 shift 生成的单项式大量重叠，格基出现线性相关，LLL 约化后拿到的若干向量可能落在同一子空间，无法提供足够独立的多项式。

```python
from sage.all import *
R.<x, y> = PolynomialRing(ZZ)
polys = [x*y - 1, x + y - 3]
mons = sorted({m for p in polys for m in p.monomials()})
M = Matrix(ZZ, [[p.monomial_coefficient(m) for m in mons] for p in polys])
print(M.rank(), len(mons))      # rank < 列数 即存在自由度
```

失败分支：rank 满秩却约化不出短向量，说明单项式集合选窄了，需要补 `x*y` 一类交叉项的 shift。

### 4. 多元格构造：shift 多项式与单项式集合

多元构造把目标多项式乘上单项式 `x^i y^j` 与 `N^k` 的组合，使其在根处仍 `≡ 0 mod N^m`，再按统一单项式顺序排成矩阵。关键是让所有 shift 的单项式集合呈"阶梯状"，尽量减少重叠。

```python
# 把一组多项式按单项式展开成格：行是多项式，列是单项式
def to_lattice(polys, mons):
    return Matrix(ZZ, [[p.monomial_coefficient(m) for m in mons] for p in polys])

mons = list({m for p in polys for m in p.monomials()})
B = to_lattice(polys, mons)
print(B.dimensions())          # (nrows, ncols)
```

失败分支：格维超过 60 后 LLL 明显变慢且结果不稳定，应优先降 m 或削减 shift，而不是硬等或直接上 BKZ。

### 5. Coron 方法：两变量与 x*y 替换

Coron 2004 处理 `f(x,y) ≡ 0 mod N` 的两变量情形，可行界约 `XY < N^(2/(3*delta))`。核心技巧是把 `x*y` 当作单个变量做线性化，把二次项降为一次，从而压缩格维；成立要求 f 关于 x、y 的线性项系数可逆，且两变量代数独立。

```python
R.<x, y, z> = PolynomialRing(ZZ)
f = x*y + 3*x + 5*y - 0x1234    # 原方程
fl = f.subs({x*y: z})           # 把 x*y 换为 z，降到线性
print(fl)                       # 解出 z0 后回代 x0*y0 = z0
```

失败分支：线性化后方程数少于变量数，说明缺第二个独立多项式；补 shift 或用 resultant 消元，而不是继续加大 m。

### 6. Herrmann-May 与 e 小/e 大的边界

e 很小时 `m^e ≡ c mod N` 常常直接整数开方，根本不需要格；Herrmann-May 的价值在于把多元小根用于 `f(x,y) = (x+a)(y+b) - N` 这类乘法结构，通过线性化把次数压进可约化范围。e 很大而 d 很小时则应转 Wiener/Boneh-Durfee。

```python
from gmpy2 import iroot
m, exact = iroot(c, 3)          # e=3 且 m^3 < N 时秒解
assert exact, "m^3 >= N，改用 small_roots(X=2^(nbits/3))"
```

失败分支：`iroot` 返回 not exact 说明 `m^e > N`，此时用 `small_roots` 而非继续整数开方；若 e 也很大，先算 d 的上界判断是否走 Wiener。

### 7. resultant 与 Gröbner 收尾

格只负责产出"更短的整系数多项式"，真正求根要靠 resultant 消元或 Gröbner 基。resultant 适合两变量两方程；Gröbner 适合三变量以上或方程数多于变量数。任何候选根都必须回代原方程验证。

```python
from sympy import symbols, resultant, factor
x, y = symbols('x y')
g1 = x**2 + y**2 - 25
g2 = x*y - 12
r = resultant(g1, g2, y)       # 消去 y，只剩 x 的多项式
print(factor(r))
```

失败分支：resultant 得到恒零多项式说明两多项式有公因子、不独立；再取一个短向量重试，或改用 `ideal.groebner_basis()`。

### 8. 部分密钥泄露与混合模数

已知 p 高位时令 `p = p_high + x`，由 `p | N` 得 `f(x) = p_high + x ≡ 0 mod p`，是标准单变量小根（beta=0.5）。已知 p 低位时 `p = p_low + 2^k * x`，同时受 `mod 2^k` 与 `mod N` 约束，直接把大界丢进 `Zmod(N)` 会失败。

```python
low_bits = 64
PR.<x> = PolynomialRing(Zmod(N))
f = p_low + 2**low_bits * x     # 低位已知，猜高位
roots = f.small_roots(X=2^448, beta=0.5, epsilon=0.03)
p = int(p_low + 2**low_bits * roots[0]) if roots else None
assert p and N % p == 0
```

失败分支：低位泄露时 x 的界常远大于可达界，需先按 `mod 2^k` 缩小 p 的候选空间，再回代 N 做整除筛选。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 方法层（Howgrave-Graham 条件、Coppersmith 可达界、Coron 界是否仍成立）｜L2 实现/库层（SageMath 的 `small_roots`、defund 实现、fpylll 的 LLL/BKZ）｜L3 工具/环境层（Python 大整数、格维与内存、Singular 后端）｜L4 题型/出题层（RSA 部分泄露、多元方程组、e 异常的分布）；界是死的，实现与题型在变。
- **L1｜Howgrave-Graham 条件与单变量可达界**：仍然成立。`g(x0)≡0 mod N^m` 且 `||g(xX)||<N^m/sqrt(dim)` 的判据、以及 `x<N^(beta^2/delta)` 的可达界都没有变化，2023 年后的 `small_roots` 仍按这套参数工作；界算错仍是返回空列表的第一大原因。
- **L1｜Coron 的两变量界**：仍然成立。`XY<N^(2/(3δ))` 与把 `x*y` 线性化的技巧是 2004 年的结论，至今没有更一般的多项式时间替代；变量多于两个时仍要靠 shift 多项式与 resultant/Gröbner 收尾，正文第 5、7 节的路线未过时。
- **L2｜SageMath 10.4 的 small_roots**：条件可用。`X`、`beta`、`epsilon` 参数仍在，返回空列表通常不是无解而是界过紧；先把 `X` 减半、`epsilon` 放宽到 0.1 复测，再考虑多元构造，别一上来就加大 `m`。
- **L2｜defund/coppersmith 的多元实现**：条件可用。该仓库多年未更新，SageMath 10.x 上常要小改 `PolynomialRing` 与 `small_roots` 的调用；`small_roots(X=(2^200,2^200), m=3, d=2)` 仍是主流入口，跑不通先看接口而不是怀疑数学。
- **L2｜fpylll 0.6 的 LLL/BKZ**：仍然成立。SageMath 的 `Matrix.LLL` 仍以 fplll 为后端，`delta` 与 `BKZ(block_size=...)` 的语义未变；格维超过 60 后结果不稳定，多元构造失败时先降 `m` 或删冗余 shift，而不是直接上 BKZ。
- **L3｜Python 3.11+ 的整数转字符串上限**：窗口收窄。3.11（2022-10）起 `int` 与 `str` 互转默认限制 4300 位十进制，Python 3.13（2024-10）仍默认开启；2048 位模数只有 617 位十进制不触发，但打印大 resultant 系数或乘积时会抛 `ValueError`，脚本应统一 `hex()` 或显式放宽。
- **L3｜格维与容器的内存边界**：窗口收窄。2024 年后 CTF 容器常见 2–4 GB 内存，多元格维到 60 以上时 LLL 的系数膨胀很容易撞线；正文“降 `m` 或削 shift”的建议比换 BKZ 更有效，先算 `dim` 再决定。
- **L4｜RSA 部分密钥泄露题**：仍然成立。高位泄露归约到单变量小根、低位泄露带 `2^k` 约束，仍是 2023–2025 的高频题；顺序仍是先 GCD 与小因子排查，再 `small_roots`，最后才多元构造。
- **L4｜纯单变量 Coppersmith 题**：窗口收窄。出题人现在更常给两个未知量或额外约束，单变量 `small_roots` 退化成中间步骤；只会调 `epsilon` 不够，resultant 收尾与回代验证才是分水岭。
- **L4｜e=3 直接开方题**：仅历史题。`m^3<N` 的送分题仍在，但 2023 年后更多是 `m^e>N` 需要 `small_roots`，或 e 很大转 Wiener/Boneh–Durfee；看到 e=3 先用 `iroot` 验证，失败再进格。
- **验证**：先用 `f.small_roots(X=2**100, beta=0.5, epsilon=0.05)` 跑一个已知根的玩具多项式，确认返回根且 `f(root)%N==0`；再 `python -c "import sys;print(sys.get_int_max_str_digits())"` 确认大整数打印策略，并用 `Matrix(ZZ,[[1,0],[0,1]]).LLL()` 检查 fplll 后端可用。

## 攻击链与解题流程

### Step 1：确认模数结构与未知量上界

**目的**：把题面还原成"模数 + 多项式 + 界"三件套，确定是单变量还是多元。

**命令**：

```python
print(N.nbits())                       # 模数规模
assert N % p_guess == 0 or True        # 已知部分密钥时先试整除
print(len(coeffs), degree)             # 多项式次数决定界
```

**失败分支**：界算不出来说明还没理解泄露结构，回到题面找"已知多少位""明文长度"等硬信息。

### Step 2：先做廉价排查（GCD 与整除）

**目的**：shared prime、小因子这类攻击成本极低，必须在进格之前排除。

**命令**：

```python
from math import gcd
for i in range(len(Ns)):
    for j in range(i + 1, len(Ns)):
        g = gcd(Ns[i], Ns[j])
        if 1 < g < Ns[i]:
            print("shared prime", i, j, g)
```

**失败分支**：全部 gcd 为 1 且无小因子，才继续走 Coppersmith；否则说明该题不是多元小根题型。

### Step 3：单变量 small_roots 试跑

**目的**：能用单变量解决的绝不写多元格，先用内置函数探底。

**命令**：

```python
PR.<x> = PolynomialRing(Zmod(N))
f = (prefix * 2**k + x)**e - c
roots = f.small_roots(X=2**k, beta=0.5, epsilon=0.05)
print(roots)
```

**失败分支**：空结果先放宽 epsilon 到 0.1、X 缩小 2 倍；仍失败则记录参数，进入多元构造。

### Step 4：多元构造与格约化

**目的**：对多未知量情形构造 shift 矩阵，用 LLL/BKZ 取短向量。

**命令**：

```python
load("coppersmith.sage")               # defund 实现
PR.<x, y> = PolynomialRing(Zmod(N))
f = (x + a) * (y + b) - N
roots = small_roots(f, (2**200, 2**200), m=3, d=2)
print(roots)
```

**失败分支**：LLL 返回的向量范数接近 `N^m` 而非远小于它，说明格构造没抓到足够短的组合；提高 m 或补交叉项 shift。

### Step 5：收尾求解与验证

**目的**：把短向量转成多项式，消元求根，回代验证。

**命令**：

```python
g1, g2 = vec_to_poly(B[0]), vec_to_poly(B[1])
r = resultant(g1, g2, y)               # sympy 或 Sage resultant
for x0 in r.roots():
    y0 = solve(g1(x=x0), y)
    assert (x0 + a) * (y0 + b) == N     # 必须回代
```

**失败分支**：resultant 恒零 → 换短向量；根不在界内 → 界算错；回代不成立 → 构造阶段 `N^k` 项漏乘。

## 常见变体与绕过

- **stereotyped message**：明文 = 固定前缀 || 未知 || 固定后缀，构造 `f(x) = (prefix * 2^k + x)^e - c mod N`；注意展开后次数为 e，界按 `N^(1/e)` 而非 `N^(1/2)`。
- **related message（Franklin-Reiter）**：`m2 = a*m1 + b`，直接 `gcd(x^e - c1, (a*x+b)^e - c2)` 得到线性因子；e 小时不要上格，纯代数更快。
- **shared prime**：两组 `(N_i, e_i, c_i)` 共享 p，`gcd(N_i, N_j)` 即得；这是 batch GCD 而非 Coppersmith，别混用。
- **部分密钥泄露（低位）**：混合 `2^k` 与 `N` 约束，先枚举 `mod 2^k` 分支再做小根，分支数控制在 `2^(k/2)` 量级。
- **双变量偏移**：`p = p0 + x, q = q0 + y` 且 x、y 都小，构造 `f(x,y) = (p0+x)(q0+y) - N`，两变量同界时用对称 shift 减维。
- **隐式方程**：题面不给显式多项式，需自己从 `c = m^e mod N` 与明文格式拼 f；拼错（尤其移位位数）是最高频失败原因。
- **大 e / 小 d**：转 Wiener 或 Boneh-Durfee；多元小根在这里通常无效，别把 `d` 当小根硬解。

## 工具与脚本模板

### SageMath 内置 small_roots

```python
PR.<x> = PolynomialRing(Zmod(N))
f = x**3 + 7*x + 11            # 任意整系数多项式
r = f.small_roots(X=2**80, beta=0.5, epsilon=0.05)
print(r)                       # 参数：X 上界，beta 因子比例，epsilon 精度
# epsilon 越小格越大；X 超过可达界时静默返回 []
```

### defund/coppersmith 的 smod 与多变量入口

```python
load("coppersmith.sage")       # 提供 smod / small_roots 封装
N = 0x...
PR.<x, y> = PolynomialRing(Zmod(N))
f = (x + 0xdead) * (y + 0xbeef) - N
roots = small_roots(f, (2**200, 2**200), m=3, d=2)
print(roots)                   # 返回 [(x0, y0), ...]
```

### fpylll 直接调用

```python
from fpylll import IntegerMatrix, LLL
B = IntegerMatrix.from_matrix(M)       # M 为 Sage 整数矩阵
LLL.reduction(B, delta=0.99)
for i in range(min(3, B.nrows)):
    print(list(B[i]))                  # 观察前几行的范数
```

### 短向量还原为多项式

```python
def vec_to_poly(row, mons, bounds):
    # row 已按 X 缩放，还原系数需除以各单项式的 X 乘积
    out = 0
    for c, m in zip(row, mons):
        scale = prod(b**e for b, e in zip(bounds, m.exponents()[0]))
        out += (Integer(c) // scale) * m
    return out
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| X 取得超过可达界 | `small_roots` 静默返回 `[]`，无报错 | 按 `N^(beta^2/d)` 重算上界，X 留 10% 余量 |
| beta 用 1.0 | p 只有 N^0.5 却按整模数估界，界被高估 | beta 取未知因子比例，分解 N 场景取 0.5 |
| 多元漏乘 N^k | 短向量回代不满足 `≡ 0 mod N^m` | 每个 shift 显式乘 `N^(m-k)` 并检查次数 |
| 单项式集合重叠 | 格 rank 小于行数，约化后无短向量 | 去重并补交叉项，先打印 `M.rank()` |
| 只用第一个短向量 | resultant 恒零或多解不全 | 取前 3~5 个短向量两两联立 |
| 混用浮点计算 | 大数精度丢失或溢出 | 全程 `ZZ`/`Integer`，禁用 float |
| 忘记回代验证 | 声称解出但 `pow(m, e, N) != c` | 每个候选根代回原方程并检查 `N % p == 0` |

## 进阶方向

- Boneh-Durfee 与 Herrmann-May 线性化结合，处理 `d < N^0.292` 的边界提升。
- 用 `msolve` 或 Singular 替代 Sage 的 Gröbner 计算，应对 4 变量以上的消元。
- BKZ block size 与格维的权衡：40 维内 LLL 足够，超过后从 BKZ-20 起步。
- 把 triage、界计算、构造、收尾串成脚本，减少手算 beta 与移位位数的错误。
- 对比 `defund/coppersmith` 与其它公开实现的 shift 策略差异（需实测，不同版本行为可能不同）。

## 参考来源

1. [defund/coppersmith — 多元 Coppersmith 的 Sage 实现](https://github.com/defund/coppersmith)，访问于 2026-12-09。
2. [coppersmith.sage 源码](https://github.com/defund/coppersmith/blob/master/coppersmith.sage)，访问于 2026-12-09。
3. [Heninger & Coppersmith 小根讲义（IAS）](https://www.ias.edu/sites/default/files/Heninger-Coppersmith_1.pdf)，访问于 2026-12-09。
4. [Athena CTF Wiki — Lattice Attacks](https://wiki.athena-ctf.com/docs/crypto/asymmetric/lattice-attacks)，访问于 2026-12-09。
5. [IACR Cryptology ePrint Archive（论文检索入口）](https://eprint.iacr.org/)，访问于 2026-12-09。
6. [SageMath 官方文档](https://doc.sagemath.org/)，访问于 2026-12-09。
