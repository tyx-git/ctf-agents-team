---
title: CTF Crypto - 后量子与格密码
categories:
  - crypto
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

> **适用版本**: SageMath 10.x、fpylll 0.6、Python 3.11–3.13、Kyber round-3 与 ML-KEM（FIPS 203）、Dilithium round-3 与 ML-DSA（FIPS 204）
> **最后更新**: 2026-12-14
> **覆盖**: 格与 LLL/BKZ 参数、NTRU 格构造、LWE 小秘密与对偶攻击、Kyber 的 NTT/压缩参数与实现缺陷、Dilithium 拒绝采样、SIDH 与 Castryck–Decru、背包低密度格、fpylll 用法
> **参考**: Kyber 规范、FIPS 203/204、NTRU、LWE 百科、fpylll、Castryck–Decru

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

后量子题的入口是「结构参数」：维度 n、模数 q、噪声分布、秘密分布。先判断能不能用格，再看实现是否偏离规范。

### 第一信号

- 多项式环 `Z[x]/(x^n-1)` 或 `Z[x]/(x^n+1)` 且给出 `h = g·f⁻¹`。
- `b = A·s + e mod q`，`s`/`e` 被描述为「小」。
- 参数 `n=256, q=3329`（Kyber）或 `n=256, q=8380417`（Dilithium）。
- 曲线 + 同源次数 + 2 的幂阶扭点（SIDH）。
- 子集和：给一组整数 `a_i` 与目标和 `s`。

### 5 分钟检查清单

```text
1. 判方案：NTRU / LWE / Kyber / Dilithium / SIDH / 背包
2. 记参数：n、q、噪声宽度 σ、秘密分布、样本数 m
3. 估可解性：n 与 q 的比值、m 是否过定、密度 d
4. 找偏差：随机数复用、压缩边界、未约简的 NTT 中间值
5. 选路线：格（LLL/BKZ）优先，实现缺陷其次
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `h = g·f⁻¹ mod q` | NTRU | 构造 `[I h; 0 q]` 格 |
| `b = A·s + e` 且 e 小 | LWE | primal/dual 格，估 BKZ β |
| 参数 256/3329 | Kyber | 先查实现偏差再谈格 |
| 参数 256/8380417 | Dilithium | 查拒绝采样与签名泄露 |
| 曲线 + 同源 + 2^a 扭点 | SIDH | 套 Castryck–Decru |
| 子集和 + 密度 <0.94 | 背包 | 低密度格 |
| 给「教学版 Kyber」 | 缩参 | 先按规范重实现 |

## 核心知识点

### 1. 格、LLL 与 BKZ 的参数选择

格 `L = {B·z : z ∈ Z^n}`，求短向量。LLL 多项式时间但只能拿到近似；BKZ 用块大小 β 换质量。

| 维度 n | LLL 是否够 | 推荐 β | 依据 |
| --- | --- | --- | --- |
| ≤ 40 | 够 | 不需要 | 根 Hermite 因子 δ≈1.02 已能命中 |
| 40–80 | 多数够 | 20–30 | 目标向量明显短于高斯启发式 |
| 80–120 | 不够 | 30–50 | 需 BKZ 才有 δ<1.01 |
| 120–200 | 不够 | 50–80 | 每轮耗时分钟级 |
| >200 | 视结构 | 80+ 或放弃 | 优先找参数缺陷 |
| n=256, q=3329 | 几乎不可能 | >400 | lattice-estimator 量级 |

**为什么这么排**：按「LLL 失效的维度」分段。LLL 的质量随维度指数退化，40 维以内根 Hermite 因子还够用；到 80 维左右，若目标向量（如 LWE 的 `(e, s)`）长度只是比高斯启发式短几倍，LLL 就找不到，必须上 BKZ；120 维以后每增加 20 维，β 要涨 15–20 才能维持同样的 δ。最后一行是「标准参数不可格攻击」的判据：如果 n=256、q=3329，直接放弃格攻击去审计实现，这是 2023 年后题型的常见分界。

BKZ 的 `block_size` 不是越大越好：默认 `max_loops` 有限，跑完不等于收敛。做法是记录每轮的最短向量范数，若连续几轮不变才算稳定；维度 >120 时先用小 β 试 30 秒，看范数与高斯启发式之比，再决定加不加。

```python
from fpylll import IntegerMatrix, LLL, BKZ

A = IntegerMatrix.from_matrix(B)
LLL.reduction(A)
BKZ.reduction(A, BKZ.Param(block_size=40, max_loops=8))
print(A[0])   # 最短向量
```

### 2. NTRU 的格构造与多密文

密钥 `h = g/f mod q`，`f,g` 系数小（0/±1 或小高斯）；加密 `c = r·h + m mod q`。

恢复 `f`：构造

```text
[ I   H ]
[ 0   qI ]
```

其中 `H` 是 `h` 的循环矩阵。短向量 `(f, g)`（或 `(f, c−…)`）。

| 条件 | 可解性 | 做法 |
| --- | --- | --- |
| n ≤ 107，q=2048 | 可解 | 直接 LLL |
| n=167，q=8192 | 边界 | BKZ β≈30 |
| 多组密文 | 更易 | 联立降维 |
| f 系数 0/±1 | 更易 | 加约束/枚举小项 |
| q 非素数 | 需小心 | 先分解 q |
| 标准 NTRU 参数 | 不可 | 找实现缺陷 |

**为什么这么排**：按「维度可行性」排。n≤107 时循环矩阵只有 214 维，LLL 在分钟级内可解；n=167 时维数到 334，需 BKZ 才能压住；多组密文相当于把同一 `f` 的多个约束联立，等价于降维，排第三是因为它常被忽略；`f` 的稀疏性（0/±1）能加枚举约束，进一步降低搜索；`q` 非素数时格构造要改成 Smith 标准形，容易算错；标准参数（n=509+）下格攻击不可行，题目若有解必是实现缺陷（随机数复用、`f` 泄露）。

```python
from sage.all import *

n, q = 107, 2048
h = [...]                       # 长度 n 的列表
B = block_matrix([[identity_matrix(n), matrix(ZZ, n, n, lambda i, j: h[(i - j) % n])],
                  [zero_matrix(n), q * identity_matrix(n)]])
B = B.LLL()
f = B[0][:n]
assert all(abs(int(x)) <= 1 for x in f)
```

### 3. LWE：primal、dual 与 BKZ 参数

`b = A·s + e mod q`，`s, e` 小。

| 攻击 | 目标 | 格 | 适用条件 |
| --- | --- | --- | --- |
| Primal | 直接找 `(e, s)` | `[[qI, 0], [A, I]]` | m 过定、n 小 |
| Dual | 找 `v` 使 `vᵀA=0` | `[[qI, Aᵀ], [0, I]]` | m 大、s 稀疏 |
| BDD | 最近向量 | 同上 | e 很小 |
| 小秘密枚举 | `s ∈ {0,1}` | 加约束 | 二元/三值 |
| 多样本合并 | 降维 | 联立 | 同 key 多组 |
| 噪声泄露 | 直接解 | 无格 | 题面给 e 部分 |

**为什么这么排**：按「已知信息」排。Primal 最通用，只要 m 足够过定就能把 `(e, s)` 变成唯一短向量；Dual 在 m 很大、s 稀疏时更优，因为它先消去 s；BDD 是 primal 的变体，用最近平面；小秘密枚举把 `s` 的取值空间压到 2^n 或 3^n，常与 LLL 结合；多样本合并是「同一 key 加密多次」的天赐条件；噪声泄露则完全不需要格。判据：先数 m 与 n，m ≥ 2n 时考虑 primal，m ≫ n 时考虑 dual。

BKZ 参数的经验线：目标向量长度 `λ` 与高斯启发式 `GH` 的比值 `r = λ/GH`，若 `r < 1` 则格攻击可行，需要的 β 大致随 `log r` 反比增长；n=64、q=97、二元秘密的教学题 LLL 就够；n=80、q=2048、高斯噪声 σ=8 通常需要 β≈40。

### 4. Kyber：NTT、压缩与实现缺陷

Kyber 参数：`n=256, q=3329, k∈{2,3,4}`，NTT 用 128 次单位根，压缩 `Compress_d(x) = round(2^d/q · x) mod 2^d`。

| 缺陷 | 现象 | 利用 |
| --- | --- | --- |
| 压缩舍入边界 | 解密偶尔错 1 bit | 容错解码/多次提交 |
| NTT 中间值未约简 | 系数 >q 后回绕 | 构造触发溢出 |
| 随机数复用 | 两次封装同 r | 直接恢复消息 |
| 未校验密文 | 可伪造/重放 | 选择密文攻击 |
| 消息比较非恒定时间 | 时序泄漏 | 逐位恢复 |
| 简化实现漏乘逆 | 解密失败 | 反推密钥 |

**为什么这么排**：按「利用成本」排。压缩舍入是最常见的实现偏差（参考实现的 `poly_compress` 边界写错），只需重复提交；NTT 溢出要求攻击者能控制输入系数；随机数复用一旦出现就是秒杀；未校验密文是协议级问题；时序泄漏需要大量样本；漏乘逆是「教学实现」的典型错误。判据：先看题目给的是不是标准 `kyber_ref`，若参数被改（如 `q=7681`）就直接按规范重算 NTT 表。

FIPS 203（2024-08）与 round-3 的关键差异：ML-KEM 直接取 `K = K̄`，round-3 是 `K = KDF(K̄‖H(c))`。两者公钥/密文长度相同，只能靠共享密钥是否等于 `K̄` 区分。

### 5. Dilithium：拒绝采样与签名泄露

Dilithium 签名 `(z, c)`，`z = y + c·s1`，其中 `y` 从 `[-γ1+1, γ1]` 均匀采样，随后做拒绝采样保证 `‖z‖∞ < γ1 − β`。

| 泄露点 | 后果 | 利用 |
| --- | --- | --- |
| 拒绝采样被跳过 | z 分布偏移 | 格攻击恢复 s1 |
| y 复用 | 两次签名相减消 y | 直接解 s1 |
| 未检查 `‖z‖∞` | 接受异常签名 | 伪造 |
| hint 泄露 | w1 高位泄露 | 恢复密钥 |
| 非恒定时间比较 | 时序 | 逐步恢复 |

**为什么这么排**：按「数学后果的严重性」排。y 复用是致命：`z1 − z2 = c1·s1 − c2·s1`，解得 s1；跳过拒绝采样会让 z 的分布偏离均匀，可用格的统计攻击恢复；未检查范数是实现错误；hint 泄露属于 ML-DSA 的 `w1Encode` 细节；时序排最后因为样本需求大。

### 6. SIDH 与 Castryck–Decru 的影响

SIDH/SIKE 用超奇异曲线同源，公钥含 `E_A, φ_A(P_B), φ_A(Q_B)`。2022-07 Castryck–Decru 用「黏性同源」把密钥恢复压到多项式时间，SIKE 全部参数集被攻破，NIST 随即移出候选。

| 阶段 | 状态 | CTF 含义 |
| --- | --- | --- |
| 2020 前 | 安全 | 题面考同源图/扭点 |
| 2022-07 | 攻破 | 给公钥即可恢复私钥 |
| 2023–2026 | 教学题 | 多为「复现攻击思路」 |
| 弱参数 | 仍可打 | 小素数/泄露辅助点 |

**为什么这么排**：按时间线排。2020 前 SIDH 题考的是同源计算与 j 不变量；2022-07 之后标准参数直接套现成脚本；2023 年后新题基本不再考 SIDH 本身，而是考「你知不知道它已经被攻破」；弱参数（小素数、泄露辅助点）仍可用经典同源攻击，排在最后是因为它不依赖 Castryck–Decru。判据：题目给完整公钥（含 `φ(P_B), φ(Q_B)`）时，直接查攻击脚本而不是算同源。

### 7. 背包与低密度子集和

`Σ x_i·a_i = s`，`x_i ∈ {0,1}`。密度 `d = n / log₂(max a_i)`，`d < 0.94` 时低密度格可解。

| 密度 d | 可解性 | 方法 |
| --- | --- | --- |
| < 0.94 | 可解 | LLL |
| 0.94–1.0 | 边界 | BKZ + 枚举 |
| > 1.0 | 不可 | 需额外信息 |
| 有重复/结构 | 可变 | 先化简 |
| 模版本 | 需变换 | 格缩放 |
| 小 n（<40） | 可枚举 | MITM |

**为什么这么排**：按密度阈值与可解性排。0.94 是 Lagarias–Odlyzko 的经典界，低于它时目标向量就是格中突出短向量，LLL 在低维下即可命中；0.94–1.0 是边界带，短向量不再突出，需要 BKZ 加部分枚举才能区分；大于 1 时子集和不唯一，格方法根本失效，只能从题面找额外信息；重复元素与超递增结构可以先化简，把维度压下来；模版本要先把 `s mod q` 展开成整数再建格；n<40 时 MITM 的时间复杂度 2^(n/2) 反而比格更划算。判据：先算 d，落在哪一行就走哪一行的方法。

### 8. 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（困难问题与标准）｜L2 实现层（Kyber 参考实现、fpylll、SageMath 行为）｜L3 环境层（Python、numpy、Sage 混装）｜L4 题型层（缩参教学实现 vs 标准参数）。
- **L1｜SIDH/SIKE**：已失效。Castryck–Decru（2022-07）用黏性同源把 SIKE 全部参数集压到小时级，NIST 随后移出候选；今天题面写 SIDH 时攻击是现成脚本。
- **L1｜NTRU**：条件可用。未被 NIST 选为标准 KEM（2022 选 Kyber），不是被攻破而是没被标准化；`[I h; 0 q]` 取 `(f,g)` 的做法不变。
- **L2｜Kyber v3.02 与 FIPS 203**：窗口收窄。2024-08 定稿的 ML-KEM 取 `K = K̄`，round-3 是 `K = KDF(K̄‖H(c))`；长度相同，只能靠共享密钥判定。
- **L2｜fpylll 0.6 的 BKZ**：仍然成立。`BKZ.Param(block_size=β, flags=BKZ.AUTO_ABORT)` 签名未变；默认 `max_loops` 有限，需记录 δ 判收敛。
- **L2｜lattice-estimator**：仍然成立。n=64 用 LLL 够、n=256/q=3329 需 β>400，这个量级判断 2023–2026 未变。
- **L3｜SageMath 10.x 与 numpy 2.x**：窗口收窄。Sage 10.x 自带 numpy 与 fpylll，外部 pip 混装会在 numpy 2.0（2024-06）后 ABI 冲突。
- **L3｜Python 3.11+ 整数转字符串上限**：窗口收窄。默认 4300 位，打印大矩阵会抛 `ValueError`；脚本开头放宽 `sys.set_int_max_str_digits`。
- **L4｜题型迁移**：仍然成立。2018–2021 多为缩参跑 LLL；2023 年后标准参数题改成考实现缺陷与采样器。
- **验证**：`python -c "import fpylll; print(fpylll.__version__)"` 与 `sage -c "print(version())"` 确认环境；再拿 n=32、q=97 的教学 NTRU 跑 60 秒 LLL，看首行范数是否落在 `sqrt(n)·σ` 量级。

## 攻击链与解题流程

### Step 1：判定方案与参数

**前置条件**：拿到题目附件/源码/远程接口，能读到参数。

**命令**：

```python
import re

src = open('chall.py', encoding='utf-8', errors='ignore').read()
for pat in (r'n\s*=\s*(\d+)', r'q\s*=\s*(\d+)', r'sigma\s*=\s*([\d.]+)'):
    print(pat, re.findall(pat, src))
```

**预期输出**：`n`、`q`、`σ`、样本数 `m`、秘密分布。成功判据：能写出「方案 + n + q + m + 噪声宽度」五元组。

**失败分支**：
- 源码被混淆 → 从密文长度反推：Kyber 密文 768/1088/1568，Dilithium 签名 2420/3293/4595。
- 参数在远程服务里 → 用两次不同输入观察长度/结构变化。
- 完全无参数 → 按「是否多项式环/是否曲线」先分类。

### Step 2：估算可解性

**前置条件**：Step 1 的五元组已知。

**命令**：

```python
import math

def gh(n, q):
    # 高斯启发式：格中最短非零向量期望长度
    return math.sqrt(n / (2 * math.pi * math.e)) * q ** (1.0 / n)

n, q, m, sigma = 80, 2048, 160, 8
lam = math.sqrt(n) * sigma
print('lambda =', round(lam, 2), 'GH =', round(gh(n, q), 2), 'ratio =', round(lam / gh(n, q), 3))
```

**预期输出**：`ratio < 1` 说明目标向量短于随机格，格攻击可行；`ratio` 越小球向量越突出。成功判据：ratio 与后续 BKZ 实际结果方向一致。

**失败分支**：
- ratio ≫ 1 → 格攻击不可行，转实现缺陷（随机数/压缩/时序）。
- 公式假设不符（非均匀/非整格）→ 改用 lattice-estimator 的脚本。
- 维度 >200 → 先降维（联立多组样本）再估。

### Step 3：构造格

**前置条件**：确定攻击类型（primal/dual/NTRU/背包）。

**命令**：

```python
from sage.all import *

# LWE primal
m, n, q = 160, 80, 2048
A = matrix(ZZ, m, n, A_list)
B = block_matrix([[q * identity_matrix(m), zero_matrix(m, n)],
                  [A, identity_matrix(n)]])
B = B.LLL()
print(B[0])
```

**预期输出**：LLL 后第一行短向量，形状为 `(e, s)`（前 m 个是噪声，后 n 个是秘密）。成功判据：`A*s + e ≡ b (mod q)` 且 `‖e‖` 与 σ 同量级。

**失败分支**：
- 第一行不是解 → 缩放因子错（`q` 前的系数要按 σ 调）。
- 维度太大 LLL 超时 → 先减 m（取前 2n 行），或换 fpylll BKZ。
- 秘密是二元 → 加约束后重跑，或先跑 LLL 再枚举小坐标。

### Step 4：约化与调参

**前置条件**：格已构造，LLL 未出解或解不唯一。

**命令**：

```python
from fpylll import IntegerMatrix, LLL, BKZ
from fpylll.algorithms.bkz2 import BKZReduction

A = IntegerMatrix.from_matrix(B)
LLL.reduction(A)
for beta in (20, 30, 40, 50):
    BKZ.reduction(A, BKZ.Param(block_size=beta, max_loops=4))
    print(beta, A[0])
```

**预期输出**：随 β 增加，第一行范数下降；到某个 β 后稳定。成功判据：范数降到 `sqrt(n)·σ` 量级且稳定。

**失败分支**：
- 范数不降 → 格构造错（缩放/转置），回 Step 3。
- 卡在某个 β → 增加 `max_loops` 或换 BKZ 2.0（`BKZReduction`）。
- 时间超预算 → 接受近似解，用「部分密钥 + 枚举」补全。

### Step 5：恢复秘密并验证

**前置条件**：已拿到短向量。

**命令**：

```python
from sage.all import *

s = vector(ZZ, B[0][-n:])
e = vector(ZZ, B[0][:m])
assert (A * s + e - b) % q == 0
print('s =', list(s)[:10], '...')
print('e norm =', e.norm().n())
```

**预期输出**：断言通过，`‖e‖` 与题目噪声宽度一致，`s` 呈现预期分布（小整数/二元）。成功判据：`A·s + e ≡ b` 且用 `s` 能解密目标密文。

**失败分支**：
- 断言失败但范数很小 → 短向量是格的另一组基组合，取 `B` 的其他行再试。
- `s` 不在预期范围 → 符号/模数方向反了。
- 解密仍失败 → 检查明文编码（Kyber 的压缩位、NTRU 的居中表示）。

## 常见变体与绕过

- **NTRU 多密文**：联立降维。
- **LWE 二元秘密**：`s ∈ {0,1}` 加约束或枚举。
- **Kyber 压缩误差**：容错解码，多次提交取多数。
- **SIDH 泄露**：辅助点/阶，套 Castryck–Decru。
- **格维度太大**：分块、模数切换、取子格。
- **样本不足**：用结构（循环/理想格）补维度。
- **噪声不均匀**：先估 σ，再调缩放。
- **背包带模**：先把模方程展开成整数。
- **Dilithium y 复用**：两次签名相减直接解 `s1`。
- **参数被改**：按规范重算 NTT 表/压缩常数。

## 工具与脚本模板

### Sage LLL

```python
from sage.all import *
B = Matrix(ZZ, [[...], ...])
print(B.LLL()[0])
```

### NTRU 格

```python
from sage.all import *
n, q = 107, 2048
h = [...]
B = block_matrix([[identity_matrix(n), matrix(ZZ, n, n, lambda i, j: h[(i - j) % n])],
                  [zero_matrix(n), q * identity_matrix(n)]])
print(B.LLL()[0][:n])
```

### fpylll BKZ

```python
from fpylll import IntegerMatrix, BKZ
A = IntegerMatrix.from_matrix(B)
BKZ.reduction(A, BKZ.Param(block_size=40))
```

### 背包格

```python
from sage.all import *
a = [...]; s = ...
n = len(a)
B = block_matrix([[identity_matrix(n), matrix(ZZ, n, 1, a)],
                  [zero_matrix(1, n), matrix(ZZ, [[s]])]])
print(B.LLL())
```

### 工具清单

- `SageMath` — LLL/BKZ、多项式环、GF 运算
- `fpylll` — 大维度 BKZ/枚举
- `lattice-estimator` — 攻击复杂度估算
- `kyber-py` / `pqcrypto` — Kyber/Dilithium 参考实现
- `sympy` — 小规模数论与多项式
- `z3-solver` — 小秘密约束求解
- `numpy` — 大矩阵预计算
- `g6k` — 高强度筛法（BKZ 加速）
- `flatter` — 快速 LLL 实现
- `pwn` — 远程交互
- `hashcat` — 已知明文时的离线校验
- `cypari2` — PARI 绑定

```python
# 只读脚本：估算 LLL/BKZ 是否可能（高斯启发式比值）
import math

def gh(n, q, det=None):
    if det is None:
        det = q ** n
    return (det ** (1.0 / n)) * math.sqrt(n / (2 * math.pi * math.e))

def feasibility(n, q, sigma, m, secret='small'):
    lam = math.sqrt(n) * sigma if secret == 'gauss' else math.sqrt(n) / 2
    ratio = lam / gh(m + n, q)
    if ratio < 0.7:
        return 'LLL 可能足够', ratio
    if ratio < 1.0:
        return '需要 BKZ', ratio
    return '格攻击不可行，转实现缺陷', ratio

for args in [(64, 97, 1.5, 64, 'gauss'), (80, 2048, 8, 160, 'gauss'),
             (256, 3329, 1.0, 512, 'gauss')]:
    print(args[:4], feasibility(*args))
```

脚本只算可行性，不建格：输入 n/q/σ/m 输出「LLL/BKZ/放弃」三档，用来决定是否值得花时间搭格，还是直接审计实现。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 缩放系数错 | 短向量非解 | `q` 前乘 σ 或 1/σ |
| 矩阵转置 | 维度对不上 | LWE 用 `[qI 0; A I]` |
| NTRU 循环方向 | `h[(i-j)]` 写反 | 用 Toeplitz 验证 |
| Premature BKZ | 维度小却跑大 β | 先 LLL 再升 β |
| 未设 max_loops | 以为收敛其实截断 | 记录每轮 δ |
| Kyber 版本混用 | 共享密钥对不上 | 区分 round-3 与 FIPS 203 |
| 整数打印上限 | ValueError | `sys.set_int_max_str_digits` |
| 噪声估计错 | 阈值判错 | 先看密文分布 |
| 同源参数误判 | 套错攻击 | 先确认是否 2022 后标准参数 |

## 进阶方向

- BKZ 调参与格估计（lattice-estimator 源码）。
- 理想格/模格攻击与循环结构利用。
- Kyber/Dilithium 侧信道与故障注入。
- 同源图与 SIDH 攻击复现（Castryck–Decru 实现）。
- 全同态格密码与 NTRU 的标准化进展。

## 参考来源

- [Kyber 官网](https://pq-crystals.org/kyber/) — 访问于 2026-12-14
- [FIPS 203（ML-KEM）](https://csrc.nist.gov/pubs/fips/203/final) — 访问于 2026-12-14
- [FIPS 204（ML-DSA）](https://csrc.nist.gov/pubs/fips/204/final) — 访问于 2026-12-14
- [NTRU](https://ntru.org/) — 访问于 2026-12-14
- [Learning with errors（百科）](https://en.wikipedia.org/wiki/Learning_with_errors) — 访问于 2026-12-14
- [fpylll](https://github.com/fplll/fpylll) — 访问于 2026-12-14
- [Castryck–Decru 论文](https://eprint.iacr.org/2022/975) — 访问于 2026-12-14
- [lattice-estimator](https://github.com/malb/lattice-estimator) — 访问于 2026-12-14
