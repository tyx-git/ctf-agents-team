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

> **适用版本**: SageMath 10.4–10.10（Python 3.11+）、fpylll 0.6、fplll 5.4
> **最后更新**: 2026-12-14
> **覆盖**: 环与域的选择（ZZ/GF/Zmod/PolynomialRing）、离散对数与 `algorithm=` 参数、Coppersmith 的 `small_roots(beta, epsilon)`、LLL 的 delta/fp 精度、矩阵 BKZ、椭圆曲线、RSA/PRNG 模板
> **参考**: SageMath 官方文档与参考手册、Coppersmith 原始论文、fpylll 文档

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

- 题目给数学公式（RSA/ECC/格/多项式/PRNG），需要符号或大整数计算。
- 需要分解、求逆、离散对数、解模方程、求小根。
- 手写 Python 不够：需要 `GF(p)` 的域语义、`discrete_log`、`LLL`、`small_roots`。
- 本机 `python3 -c "import sage"` 报 `ModuleNotFoundError`。

### 5 分钟检查清单

```bash
which sage || echo "no sage"
sage -c "print(version())"
sage -c "print(GF(101)(2)^-1)"
sage -c "print(factor(2^64-1))"
sage -python -c "import fpylll; print(fpylll.__version__)" 2>/dev/null
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| RSA 小 e / 共模 / 低指数 | 数论脚本 | `nth_root`、GCD、Coppersmith |
| 椭圆曲线方程 + 点 | ECC | `EllipticCurve`、`Q.log(P)` |
| 线性同余/CRT | 模方程 | `solve_mod`、`crt` |
| 「小根」「部分明文」 | Coppersmith | `small_roots(X, beta)` |
| 线性关系 + 短向量 | 格 | `Matrix(ZZ).LLL()`/`BKZ` |
| `import sage` 失败 | 解释器错 | 用 `sage -python` |
| 求逆抛 `ZeroDivisionError` | 用 `Zmod` 而非 `GF` | 换域 |

## 核心知识点

### 1. ZZ / QQ / GF / Zmod / PolynomialRing 的选择陷阱

| 结构 | 语义 | 求逆 | 典型用途 | 陷阱 |
| --- | --- | --- | --- | --- |
| `ZZ` | 整数环 | 仅 ±1 | 大整数、格基 | 除法返回有理数 |
| `QQ` | 有理数域 | 非零即可 | 精确分数 | 分母膨胀 |
| `GF(p)` | 素域 | 非零即可 | RSA/离散对数 | `p` 必须素数 |
| `GF(p^n)` | 扩域 | 非零即可 | AES 域、椭圆曲线 | 元素是多项式 |
| `Zmod(n)` | 剩余类环 | 仅与 n 互素 | 模运算 | 合数下求逆失败 |
| `PolynomialRing(GF(p))` | 多项式环 | 首一多项式 | 因式分解 | 未 monic 时除法有余式 |
| `PolynomialRing(Zmod(N))` | 合数环多项式 | 首项可逆才行 | Coppersmith | 中间系数不可逆即崩 |

**为什么这么排**：按「代数性质强度」从强到弱排。`GF(p)` 是域，任何非零元素可逆、可做除法、可解线性方程；`Zmod(n)` 只是环，`n` 为合数时大量元素不可逆，Coppersmith 在 `Zmod(N)` 上算多项式 GCD 时如果中间系数碰到不可逆元就会抛 `ZeroDivisionError`；`PolynomialRing(Zmod(N))` 更是如此，所以必须 `monic()` 后再 `small_roots`。判据：需要「除以任意非零元」时用 `GF`；只是「模 N 的同余运算」用 `Zmod`；一旦涉及多项式求根与 GCD，先确认首项系数与 N 互素。

```python
p = 2^127 - 1
F = GF(p)
a = F(3)
print(a^-1, a^2, a.is_square())

R.<x> = PolynomialRing(F)
f = x^3 + 2*x + 1
print(f.roots())

try:
    Zmod(15)(3)^-1
except ZeroDivisionError as e:
    print('Zmod 合数求逆失败:', e)
```

### 2. 离散对数与 `algorithm=` 参数

| 场景 | 调用 | 复杂度 | 备注 |
| --- | --- | --- | --- |
| 一般有限域 | `discrete_log(h, g)` | 取决于阶 | 自动选算法 |
| 光滑阶 | `discrete_log(h, g, ord=o)` | Pohlig-Hellman | 最大素因子决定成本 |
| 小范围 | `bsgs(g, h, (0, 2^40))` | O(√N) | 范围已知时最快 |
| 素数阶大群 | `discrete_log_rho(h, g, ord=o)` | O(√o) | Pollard rho |
| 椭圆曲线 | `Q.log(P)` | 同上 | 先确认阶光滑 |
| 已知私钥范围 | `discrete_log(..., bounds=)` | 区间 BSGS | 部分 Sage 版本支持 |

**为什么这么排**：按「已知信息」排。什么都不知时让 `discrete_log` 自动选；知道群阶就先 `factor(ord)`，光滑则 Pohlig-Hellman 天然最快；知道解在小区间时 BSGS 只需 √区间；素数阶大群只能 rho；椭圆曲线把 `log` 挂在点上。判据：先跑 `factor(order)`，最大素因子 < 2^40 时直接 `discrete_log`，否则考虑题目是否泄露了私钥范围或 nonce 复用。

```python
F = GF(101)
g, h = F(2), F(37)
print(discrete_log(h, g))                  # 2^x = 37 mod 101
print(discrete_log(h, g, ord=100, operation='*'))
print(bsgs(g, h, (0, 100)))
```

注意：`discrete_log` 的参数顺序是「目标, 底数」，与直觉相反；`ord=` 是底数的阶，不是群的阶。

### 3. Coppersmith 的 `small_roots(beta, epsilon)`

`small_roots(X=..., beta=..., epsilon=...)` 求 `f(x) ≡ 0 mod b` 的小根，其中 `b ≥ N^beta`，`|x| ≤ X`。可解条件大致是 `X < N^{beta²/d}`（`d` 为多项式次数）。

| 参数 | 含义 | 取值建议 | 错配后果 |
| --- | --- | --- | --- |
| `X` | 根的绝对上界 | 按题面泄露位数取 2^k | 给小漏根，给大爆维度 |
| `beta` | 未知因子占 N 的比例 | 已知 p≈N^0.5 时 0.5 | 差一档就无解 |
| `epsilon` | LLL 精度调节 | 默认 `beta/8` | 太小维度爆炸 |
| `f.monic()` | 首一化 | 必须 | 不 monic 抛异常 |
| 环 | `PolynomialRing(Zmod(N))` | 合数 N 时注意可逆性 | 中途 `ZeroDivisionError` |

**为什么这么排**：按「参数对结果的决定性」排。`X` 是硬约束，超过理论界必然无解；`beta` 决定格维度与可解区间的宽度，最常见的错误是把「已知 p 的低位」题写成 `beta=0.5` 却按 `beta=0.4` 跑；`epsilon` 只影响性能，通常在无解时微调；`monic()` 是语言层面的硬要求；环的选择影响是否会中途崩。判据：`small_roots` 返回空列表时，先按 `2^(leak_bits)` 重算 `X`，再把 `beta` 往「真实因子比例」靠一档。

```python
N = 0x...
R.<x> = PolynomialRing(Zmod(N))
f = (m0 + x)^e - c
f = f.monic()
roots = f.small_roots(X=2^48, beta=0.49, epsilon=0.02)
print(roots)
```

### 4. LLL 的 delta 与 fp 精度

Sage 的 `Matrix.LLL()` 底层是 fplll，默认 `delta=0.99`（近似因子）。`fp` 指浮点 LLL：快但可能不准；`proved` 指带证明的模式，慢。

| 参数 | 默认 | 影响 | 何时改 |
| --- | --- | --- | --- |
| `delta` | 0.99 | 越接近 1 越短但越慢 | 差一点出解时调 0.999 |
| `algorithm` | `'fpLLL:wrapper'` | 精度/速度权衡 | 数值不稳时换 `'fpLLL:proved'` |
| `fp` | `'double'` | 大数溢出会不准 | 系数 >2^53 用 `'mpfr'` |
| `eta` | 0.51 | Lovász 条件 | 一般不动 |
| 维度 | — | 决定一切 | >100 先降维 |
| 权重列 | 手加 | 调整目标向量突出度 | 短向量不够短时 |

**为什么这么排**：按「调参收益」排。`delta` 是最直接的旋钮，0.99→0.999 常能把「刚好不够短」变成命中；`algorithm` 与 `fp` 解决「数值精度导致的假短向量」；`eta` 极少需要动；维度不是参数而是问题本身，超过 100 维时调参不如降维；权重列是格构造层面的事，属于「先构造对再调」。判据：结果范数离目标差一点点 → 调 `delta`；结果随运行波动 → 换 `proved`/`mpfr`。

```python
M = Matrix(ZZ, basis)
B = M.LLL(delta=0.999)
print(B[0].norm())
# 数值不稳时
B = M.LLL(algorithm='fpLLL:proved', fp='mpfr')
```

### 5. 矩阵 BKZ

`M.BKZ(block_size=β)` 比 LLL 强，β 越大越慢。Sage 内部转调 fpylll。

| β | 相对耗时 | 适用维度 | 典型用途 |
| --- | --- | --- | --- |
| 10–20 | 秒级 | ≤60 | 轻微加强 LLL |
| 20–30 | 十秒级 | 60–90 | LWE 教学题 |
| 30–40 | 分钟级 | 90–120 | NTRU 缩参 |
| 40–60 | 十分钟+ | 120–160 | 需先降维 |
| 60+ | 小时级 | >160 | 一般换 fpylll/g6k |
| `BKZ.Param` | — | — | 需控制 `max_loops` |

**为什么这么排**：按「β 与耗时的非线性关系」排。β 每加 10，耗时约翻 3–5 倍，而短向量质量提升递减；20–30 是 CTF 最常见的档位，因为多数题在 90 维以内；到了 40 以上，Sage 的高层封装开始成为瓶颈，直接换 fpylll 并显式设 `max_loops` 更可控。判据：先 LLL，看范数与目标差多少，再按表选 β；不要在 200 维上直接 `BKZ(60)`。

```python
from fpylll import IntegerMatrix, BKZ
A = IntegerMatrix.from_matrix(basis)
BKZ.reduction(A, BKZ.Param(block_size=30, max_loops=8))
print(A[0])
```

### 6. 椭圆曲线与 `set_order`

```python
E = EllipticCurve(GF(p), [a, b])
P = E(x1, y1); Q = E(x2, y2)
print(P + Q, 3*P)
print(E.order())
E.set_order(n)                 # 已知阶时跳过计数
print(Q.log(P))                # 离散对数
```

| 操作 | 方法 | 注意 |
| --- | --- | --- |
| 曲线阶 | `E.order()` | 大素数域可能很慢 |
| 指定阶 | `E.set_order(n)` | 必须与真实阶一致 |
| 离散对数 | `Q.log(P)` | 阶光滑才快 |
| 除多项式 | `E.division_polynomial(m)` | 用于扭点计算 |
| 扭点 | `E.torsion_points()` | 大阶时慢 |
| 同源 | `E.isogeny(kernel)` | 需先算核多项式 |

**为什么这么排**：按「调用顺序」排。先建曲线才能做点运算；`order()` 是后续一切的前提但可能极慢，所以已知阶时用 `set_order` 跳过；`log` 依赖阶的分解；除法多项式与扭点是同源/SIDH 的基础；`isogeny` 最后。判据：`E.order()` 超过 30 秒没返回时，题目通常已经给了阶或给了足够信息用 `set_order`。

### 7. RSA/PRNG 的常用骨架

```python
from sage.all import *

n, e, c = ...
# 小 e 开方（无填充）
m = Integer(c).nth_root(e, truncate_mode=True)[0]
# 共模
g = gcd(n1, n2)
if 1 < g < n1:
    p, q = g, n1 // g
    d = inverse_mod(e, (p - 1) * (q - 1))
    m = power_mod(c, d, n1)
# 低指数 + 部分已知
R.<x> = PolynomialRing(Zmod(n))
f = (m0 + x)^e - c
print(f.monic().small_roots(X=2^40, beta=0.5))
```

| 题型 | 判据 | 首选方法 |
| --- | --- | --- |
| 小 e 无填充 | `e` 小且 `m^e < n` | 直接开方 |
| 共模 | 两个 n 共享因子 | GCD |
| 低指数 + 已知高位 | 泄露 m 的高位 | Coppersmith |
| 广播 | 同一 m、多个 n、e=3 | CRT + 开方 |
| 相关消息 | 两条密文线性相关 | Franklin-Reiter |
| PRNG 预测 | 输出是 LCG/MT | 解线性方程/恢复状态 |

**为什么这么排**：按「信息泄露类型」排。无填充小 e 只需整数开方；共模只需 GCD，是零成本；已知部分明文才需要 Coppersmith；广播是「同一明文多模数」的 CRT 组合；相关消息需要多项式 GCD；PRNG 属于完全不同的建模路线。判据：先看 `e` 与 `n` 的关系，再看是否泄露明文位。

### 8. 时效性：当前版本窗口与失效分层

- **分层口径**：L1 数学层（LLL、Coppersmith、离散对数的复杂度前提）｜L2 实现层（`small_roots`、`Matrix.LLL`、`discrete_log` 行为）｜L3 环境层（安装渠道、Docker 镜像、解释器）｜L4 题型层（纯数学题 vs 格嵌协议）。
- **L1｜LLL 与 Coppersmith**：仍然成立。LLL 的多项式时间界、`X < N^{beta²/d}` 条件是数学结论；维度上百后常数因子比理论复杂度更致命，降维优先。
- **L1｜离散对数与 Pohlig-Hellman**：仍然成立。光滑阶时成本由最大素因子决定；2023 年后更爱给 128-bit 素数阶群，先 `factor(order)` 再决定。
- **L2｜`small_roots` 接口**：条件可用。SageMath 10.6（2025-04）到 10.10（2026-09）接口未变，但需 `monic()`，`beta` 要匹配因子比例，合数环求逆会抛 `ZeroDivisionError`。
- **L2｜`Matrix.LLL()` 与 `BKZ`**：仍然成立。底层仍是 fplll；β=20–40 是常用档，再高收益递减；大维度改用 flatter 独立实现。
- **L2｜`factor`/`ecm.factor`**：条件可用。`factor` 走 PARI，几百 bit 会卡死；60–80 bit 因子用 `ecm.factor`，更大用 cado-nfs/yafu。
- **L3｜安装渠道**：窗口收窄。发行版 `sagemath` 常落后一两个大版本，`apt policy sagemath` 看版本；conda-forge 与官方镜像能拿 10.x，复现要写死版本。
- **L3｜Docker 镜像**：条件可用。GB 级、首次拉取慢，适合应急；固定 `10.6`/`10.8` tag 并挂载工作目录。
- **L3｜`sage -python` 与系统解释器**：条件可用。`python3 script.py` 再 `import sage.all` 多数报 `ModuleNotFoundError`；统一 `sage -python`，装包用 `sage -pip`。
- **L4｜题型**：仍然成立。纯数学题一直在，2023 年后更多把格嵌进签名/PRNG，考「先化成线性关系再套 LLL」。
- **验证**：`sage -c "print(version())"`、`sage -c "print(Matrix(ZZ,[[1,0,0,123],[0,1,0,456],[0,0,1,789]]).LLL())"`、`sage -c "R.<x>=PolynomialRing(Zmod(15));print((x^2+1).small_roots(X=2))"` 三步都通过再套模板。

## 攻击链与解题流程

### Step 1：形式化题目

**前置条件**：拿到题面与附件，能识别数学结构。

**命令**：

```python
from sage.all import *

# 把题面变量落到 Sage 对象上，先做类型检查
n = Integer(n_str, 16 if n_str.startswith('0x') else 10)
print(n.nbits(), n.is_prime())
F = GF(p)
R.<x> = PolynomialRing(F)
print(R)
```

**预期输出**：`n.nbits()` 与题面位数一致；`n.is_prime()` 给出真假；多项式环打印正常。成功判据：所有变量都有明确类型（`Integer`/`GF` 元素/多项式），没有隐式 Python int。

**失败分支**：
- `GF(p)` 报「p 必须是素数」→ 题目给的是合数模，改 `Zmod(N)`。
- `Integer(...)` 报 invalid literal → 十六进制没带 `0x` 或含空格。
- 变量太多理不清 → 先写一页纸的形式化（未知量、方程、已知量），再进 Sage。

### Step 2：选择工具并做小参数原型

**前置条件**：已知未知量与方程。

**命令**：

```python
from sage.all import *

# 例：先在小素数域上验证「线性关系 + LLL」思路
p_small = 101
basis = Matrix(ZZ, [[p_small, 0, 0, 37],
                    [0, p_small, 0, 51],
                    [0, 0, p_small, 73],
                    [1, 1, 1, 0]])
print(basis.LLL()[0])
```

**预期输出**：小参数下 LLL 第一行给出预期的短向量（例如 `(k1,k2,k3, 残差)`）。成功判据：小参数下能手工验证结果正确。

**失败分支**：
- 小参数都对不上 → 构造错了，回 Step 1 检查格基。
- 小参数对、放大失败 → 维度/系数尺度问题，加权重列。
- 完全不知选哪个工具 → 按 Triage 表逐行排除。

### Step 3：放大到真实参数

**前置条件**：小参数原型通过。

**命令**：

```python
from sage.all import *
load('small_proto.sage')      # 复用已验证的构造

M = build_lattice(n, e, c)    # 同构放大
B = M.LLL()
print(B[0].norm().n())
if B[0].norm() < target_bound:
    print('短向量命中')
```

**预期输出**：范数明显小于随机格的高斯启发式，且向量结构符合预期（如 `(e_vec, s_vec)`）。成功判据：能从短向量中提取出秘密并验证方程。

**失败分支**：
- 范数没有下降 → 换 `delta=0.999` 或加权重。
- 维度太大跑不动 → 降维（减少样本）或 BKZ 小 β。
- 短向量结构不对 → 转置/符号/缩放错，回 Step 2。

### Step 4：求解与校验

**前置条件**：已得到候选秘密。

**命令**：

```python
from sage.all import *

s = extract_secret(B[0])
assert (A * s + e - b) % q == 0
m = Integer(s[0])
print(bytes.fromhex(hex(m)[2:]).decode('utf-8', 'ignore'))
```

**预期输出**：断言通过，解出的明文含 `flag{`。成功判据：明文可读且格式正确。

**失败分支**：
- 断言失败 → 短向量是另一组基组合，遍历 `B` 的前几行。
- 明文乱码 → 字节序/前导零问题，用 `long_to_bytes` 固定长度。
- 解出多个候选 → 用第二个方程/校验位筛选。

### Step 5：性能兜底（外部工具与并行）

**前置条件**：Sage 内跑不通或超时。

**命令**：

```bash
# 大整数分解交给外部
cado-nfs.py -t all n.txt
yafu "factor(@)" -batchfile n.txt
# 大维度 LLL 交给 flatter
flatter -o red.txt basis.txt
# 离散对数交给 pari/gp 或自定义 rho
sage -python -c "from sage.all import *; print(discrete_log_rho(h, g, ord=o))"
```

**预期输出**：外部工具给出因子/约化基/离散对数；回到 Sage 继续后处理。成功判据：结果能代入原方程验证。

**失败分支**：
- cado-nfs 跑数小时无果 → 模数 > 800 bit，改找题目泄露。
- flatter 输出基与 Sage 不兼容 → 手工解析文本再 `Matrix(ZZ, ...)`。
- 全部超时 → 回 Step 1 重新审题，通常有未用的已知条件。

## 常见变体与绕过

- **Sage 未装**：Docker `sagemath/sagemath`，或 conda-forge。
- **`small_roots` 无解**：调 `beta`/`X`/`epsilon`，确认 `monic()`。
- **`discrete_log` 卡住**：`factor(ord)` 看光滑性，换 `bsgs`/`rho`。
- **LLL 结果不对**：检查格基维度/权重/转置。
- **Python 版本冲突**：统一 `sage -python`。
- **系数溢出**：`fp='mpfr'` 或 `algorithm='proved'`。
- **大维度 BKZ 太慢**：降维或改用 fpylll/g6k。
- **合数环求逆失败**：`Zmod` 换 `GF`，或先分解 N。
- **多项式 GCD 崩溃**：`monic()` 后再算，避免首项不可逆。
- **字节转换丢前导零**：`long_to_bytes(m, k)` 指定长度。

## 工具与脚本模板

### RSA 基础模板

```python
from sage.all import *

n, e, c = ...

m = Integer(c).nth_root(e, truncate_mode=True)[0]   # 小 e 无填充
g = gcd(n1, n2)                                     # 共模
if 1 < g < n1:
    p, q = g, n1 // g
    d = inverse_mod(e, (p - 1) * (q - 1))
    m = power_mod(c, d, n1)
print(bytes.fromhex(hex(int(m))[2:]))
```

### Coppersmith 模板

```python
from sage.all import *

R.<x> = PolynomialRing(Zmod(N))
f = (m0 + x)^e - c
f = f.monic()
roots = f.small_roots(X=2^48, beta=0.49, epsilon=0.02)
print(roots)
```

### LLL 模板

```python
from sage.all import *

M = Matrix(ZZ, basis)
B = M.LLL(delta=0.999)
for row in B[:5]:
    print(row.norm().n(), row)
```

### 离散对数（光滑阶）

```python
from sage.all import *

F = GF(p)
g = F(primitive_root(p))
x = discrete_log(F(h), g, ord=p - 1, operation='*')
print(x)
```

### 工具清单

- `SageMath` — 环/域/多项式/LLL/ECC 一体化
- `fpylll` — 大维度 BKZ 与枚举
- `fplll` — LLL 底层实现
- `flatter` — 快速 LLL（大维度）
- `cado-nfs` — 大整数分解
- `yafu` — 中等规模分解
- `PARI/GP` — 数论函数与离散对数
- `g6k` — 高维筛法（BKZ 加速）
- `sympy` — 轻量符号计算
- `z3-solver` — 约束求解兜底
- `pwntools` — 远程交互与字节打包
- `cypari2` — Sage 与 PARI 的桥

```python
# 只读脚本：给多项式与参数，估算 small_roots 的可行区间
import math

def coppersmith_bound(N_bits, degree, beta):
    # X < N^{beta^2 / d}
    expo = beta ** 2 / degree
    return expo, int(N_bits * expo)

for beta in (0.3, 0.4, 0.5):
    for d in (1, 2, 3):
        expo, bits = coppersmith_bound(1024, d, beta)
        print(f'beta={beta} d={d}  X < 2^{bits}bit')
```

脚本只做数量级估算：先看题目泄露的位数能否落在 `2^{bits}` 以内，再决定是否值得跑 `small_roots`；估出来是负位或个位数，说明参数组合不可能，直接换思路。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| `Zmod` 当域 | 求逆抛 `ZeroDivisionError` | 用 `GF(p)` |
| 多项式未 monic | `small_roots` 失败/异常 | `f.monic()` |
| `beta` 不对 | 无根 | 按因子比例调一档 |
| `X` 过大 | 维度爆炸/超时 | 按泄露位数取`2^k` |
| LLL 结果乱 | 短向量非目标 | 加权重/检查转置 |
| `discrete_log` 卡住 | 阶不光滑 | 换 `bsgs`/`rho` |
| 用系统 python | `ModuleNotFoundError` | `sage -python` |
| 字节转换丢零 | flag 缺字符 | `long_to_bytes(m, k)` |
| 大数分解超时 | 卡住 | 外部工具或重新审题 |

## 进阶方向

- 数域筛与 ECM 调参（cado-nfs 参数）。
- 理想格/多项式环上的 NTRU 攻击。
- 椭圆曲线配对（Tate/Weil）与同源计算。
- 用 `fpylll` 做 BKZ 调优与 g6k 筛法。
- Coppersmith 的多变量推广（coron 方法）。

## 参考来源

- [SageMath 官网](https://www.sagemath.org/) — 访问于 2026-12-14
- [SageMath 文档](https://doc.sagemath.org/) — 访问于 2026-12-14
- [SageMath 参考手册](https://doc.sagemath.org/html/en/reference/index.html) — 访问于 2026-12-14
- [Coppersmith 方法（Sage 实现文档）](https://doc.sagemath.org/html/en/reference/polynomial_rings/sage/rings/polynomial/polynomial_modn_dense_ntl.html) — 访问于 2026-12-14
- [fpylll](https://github.com/fplll/fpylll) — 访问于 2026-12-14
- [flatter](https://github.com/keeganryan/flatter) — 访问于 2026-12-14
- [cado-nfs](https://gitlab.inria.fr/cado-nfs/cado-nfs) — 访问于 2026-12-14
- [SageMath 10.10 发布说明](https://doc.sagemath.org/html/en/installation/index.html) — 访问于 2026-12-14
