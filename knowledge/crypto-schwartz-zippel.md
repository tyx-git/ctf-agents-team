---
title: CTF Crypto - Schwartz–Zippel 引理与多项式恒等检测
categories: ["cryptography"]
topics:
  - Schwartz–Zippel 引理与度数界
  - 多项式恒等测试的随机化判定
  - 低次求值伪造与验证点集合
  - Fiat–Shamir 挑战点绑定
  - Freivalds 矩阵乘法验证
signals:
  - 验证器只在有限个点上比对多项式求值
  - 挑战点是常量或可由攻击者选择
  - 小有限域 GF(2^8) 配合高次数多项式
  - 需要判定两个黑盒接口是否同一多项式
load_when: 遇到只做少量点求值的多项式验证器、随机化恒等测试或需构造能通过点校验的伪造多项式时
---

# CTF Crypto - Schwartz–Zippel 引理与多项式恒等检测

> **适用版本**：通用（不依赖库版本）；示例基于 Python 3.10+ 与 SageMath 10.x
> **最后更新**：2026-12-08
> **覆盖**：Schwartz–Zippel 引理的陈述与证明骨架、单变量特例、CTF 中五类用法、拉格朗日伪造构造、`d/q` 概率估算、Fiat–Shamir 绑定失效
> **参考**：Schwartz 1980、Zippel 1979、Freivalds 1977、Fiat–Shamir 1986、Ben-Sasson et al. FRI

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

Schwartz–Zippel 不是一个"加密算法"，而是**一条概率上界**，因此它在 CTF 里从不出现在题目名字里。它出现在验证器的两处：一是"我抽查几个点，如果都对就认为多项式相同"，二是"挑战点由我（验证者）随机选，但随机源被我搞坏了"。

识别信号是**验证器只接触多项式的少量求值**。如果一个协议在 `q` 阶域上验证一个次数 `d` 的多项式，却只查了 `k` 个点，那么作弊者只需构造一个在这 `k` 个点上与真值一致、在其他点上不同的多项式即可——拉格朗日插值保证这样的多项式存在（次数 < `k` 时唯一，次数 ≥ `k` 时有无穷多个）。验证器要通过，唯一的屏障是 `k` 个点"没被猜中"，而这正是 Schwartz–Zippel 给出概率的地方。

第二类信号是**域的规模**。`q = 2^128` 时 `d/q` 小到可以忽略；`q = 2^8` 或 `q = 257` 时，一个 `d = 2^10` 的多项式被随机点命中零的概率高达 `1 - (1-1/256)^{1024} ≈ 98%`——这不是攻击，这是正常现象。CTF 出题人用 `GF(2^8)` 做 FRI 玩具实现时，健全性参数往往已经崩了。

| 题目特征 | 推断 |
|---|---|
| 验证器源码出现 `for _ in range(k): x = rand(); assert f(x)==g(x)` | 直接是 Schwartz–Zippel 场景，找 `k` 与 `d/q` 的关系 |
| 挑战点 `x` 是常量、时间戳、或 `hash(题目名)` | Fiat–Shamir 未绑定承诺，可预计算使多项式为零的点 |
| 出现 `GF(2^8)`、`GF(257)`、`p = 65537` 等小域 | `d/q` 可能不可忽略，尝试随机撞点或构造低权重多项式 |
| 要求提交多项式系数，验证器在固定点集求值比对 | 拉格朗日插值伪造，自由度 = `d+1-k` |
| 出现 `Freivalds`、`AB=C`、矩阵乘法抽查 | 随机向量 `r` 的验证，注意 `r` 是否可预测 |
| Merkle/FRI 折叠层数与查询次数远小于安全参数 | 折叠后度数估计错误，健全性误差 `≈ d/q` 累积 |
| 挑战由 `sha256(commitment)` 导出但域约简不当 | `mod q` 后分布偏斜，或 `q` 非素数导致不可逆 |
| 协议里有 `sumcheck` 且每轮只查一个点 | Sumcheck 的健全性每轮 `d/q`，轮数 × `d/q` 是可乘的 |

Triage 顺序：**先数验证点个数 `k`，再估多项式次数 `d` 与域大小 `q`，最后看挑战点是否真的随机**。三者任一失守即可攻。

## 核心知识点

### 引理陈述与证明骨架

设 `F` 是域，`q = |F|`，`f ∈ F[x_1,...,x_n]` 是非零多项式，对每个变量的度数上界为 `d`（总度数 `D = n·d`）。则

```
Pr_{r ← F^n} [ f(r) = 0 ] ≤ D / q
```

证明用对变量个数的归纳。`n = 1` 时，非零一元多项式最多 `d` 个根，故概率 ≤ `d/q`。归纳步：把 `f` 写成关于 `x_1` 的多项式 `f = Σ_{i=0}^{d} c_i(x_2,...,x_n) · x_1^i`，取最高非零系数 `c_k`。若 `c_k(r_2,...,r_n) ≠ 0`（由归纳假设，失败概率 ≤ `(D-k)/q`），则 `f(·, r_2,...,r_n)` 是 `x_1` 的 `k` 次非零多项式，至多 `k` 个根（概率 ≤ `k/q`）。两者相加得 `D/q`。

要点在于**上界是 `D/q` 而不是 `d/q`**：当变量多时，总度数 `D = n·d` 会让界变松。CTF 里若验证器对 `n` 元多项式只查一个点，成功率下界是 `1 - n·d/q`，比单变量版本差 `n` 倍。

引理的**反面**同样重要：它说的是"随机点命中零的概率小"，不是"随机点一定能区分"。若 `f` 在域上处处为零（作为函数），则任何点都命中——例如 `x^q - x` 在 `GF(q)` 上恒为零。这解释了为什么多项式恒等检测必须比较**系数**或使用**次数 < q** 的多项式；次数 ≥ `q` 时函数值与系数不再一一对应。

### 单变量特例与多项式恒等测试

单变量情形：次数 ≤ `d` 的非零多项式在 `F_q` 中最多 `d` 个根。这不是 Schwartz–Zippel 的推论，而是它的**基础情形**，Schwartz–Zippel 是它在多元上的推广。

CTF 用法一：**黑盒恒等测试**。给两个求值接口 `A(x)`、`B(x)`（可能是两个合约、两个服务、两个混淆过的函数），判定它们是否同一多项式。正确做法是在 `F_q` 中随机取 `x`，比较 `A(x)` 与 `B(x)`。错误做法是只试 `x = 0, 1`——攻击者只需构造 `f(x) = x(x-1)·h(x)` 就能在这两点都为零而与真值不同。

误差分析：若 `A ≠ B`，`A - B` 次数 ≤ `d`，随机点命中根的概率 ≤ `d/q`。取 `k` 个独立随机点，失败概率 ≤ `(d/q)^k`。要让失败概率低于 `2^-128`，需要 `k ≥ 128 / log2(q/d)`。`q = 2^128`、`d = 2^20` 时 `log2(q/d) = 108`，`k = 2` 已足够；`q = 2^8`、`d = 2^7` 时 `log2(q/d) = 1`，需要 `k = 128` 个点——这就是小域的代价。

一个常被忽略的细节：**随机点必须来自均匀分布**。若验证器用 `random.randrange(q)` 但 `q` 是 `2^64` 而实现用了 32 位种子，实际熵只有 32 位，`k` 个点的有效独立度大幅下降。

### 低次求值伪造与验证点集合

这是 CTF 里最直接的攻击。场景：验证器持有真多项式 `f` 的承诺（或哈希），要求你提交一个多项式 `g`，然后它在点集 `S = {s_1,...,s_k}` 上检查 `g(s_i) == f(s_i)`。攻击者不知道 `f`，但知道 `S`（因为 `S` 常是公开的，或由公开随机源导出）。

若 `deg(g) < k`，拉格朗日插值给出**唯一**的 `g`，它由 `k` 个点完全确定——攻击者无法自由构造。若 `deg(g) ≥ k`，则存在无穷多个 `g` 通过检查：任取 `h(x) = Π_{i}(x - s_i)`，令 `g' = g + h·t(x)` 对任意 `t` 都满足 `g'(s_i) = g(s_i)`。自由度是 `deg(t) + 1`。

CTF 的利用方式因此分两种：

1. **验证器允许多项式次数 ≥ k**：直接加 `h·t`，选 `t` 使 `g'` 具有某种可利用性质（例如在另一个被检查的点上取值不同，或系数全为零以外的东西）。这是 FRI/Ligero 健全性分析的原始模型：验证者查询 `k` 个位置，作弊者构造一个"只在被查位置正确"的码字。
2. **验证器限制次数 < k 但 `S` 可预测**：此时唯一性成立，但攻击者可以**预计算** `S` 上的正确值（如果 `f` 的某些信息泄露，比如低次系数公开），再用插值构造 `g`。这类题的关键是找 `f` 的信息泄露点，而非硬碰 `S`。

FRI 的健全性正是第 1 种：证明者提交一个低次多项式，验证者在随机点查询；若证明者提交的不是低次多项式，则它在一个随机点上"看起来像低次"的概率 ≤ `d/q`（单轮），`l` 轮后 ≤ `(d/q)^l`。**这就是为什么 FRI 的查询次数 `l` 与域大小 `q` 必须一起选**：`q = 2^128`、`d = 2^20` 时单轮 `2^-108`，`l = 2` 就够；`q = 2^64` 时需要 `l = 3`；`q = 2^32` 时需要 `l = 5`。

### `d/q` 的概率估算

把常用的参数组合列成表，`ε = d/q` 是单次随机点失败概率，`l` 次独立查询后 `ε^l`：

| 域大小 `q` | 次数 `d` | 单轮 `ε = d/q` | `l=1` 成功 | `l=2` | `l=4` | 备注 |
|---|---|---|---|---|---|---|
| `2^128` | `2^20` | `2^-108` | 可忽略 | 可忽略 | 可忽略 | 生产级参数 |
| `2^64` | `2^20` | `2^-44` | 可忽略 | 可忽略 | 可忽略 | 单轮已够，多轮是冗余 |
| `2^32` | `2^20` | `2^-12` | `2^-12` | `2^-24` | `2^-48` | 需 `l ≥ 3` 达 128 位 |
| `2^16` | `2^10` | `2^-6` | `1/64` | `1/4096` | `2^-24` | CTF 玩具实现常见 |
| `2^8` | `2^7` | `1/2` | `0.5` | `0.25` | `0.0625` | 健全性已崩，直接撞 |
| `2^8` | `2^10` | `>1`（界饱和为 1） | ≈1 | ≈1 | ≈1 | 界无意义，多项式在域上可能恒零 |

最后一行提醒：当 `d ≥ q` 时 `d/q ≥ 1`，上界退化为平凡。此时多项式可能在整个域上为零（`x^q - x` 的倍数），任何点检查都通过。**CTF 里"小域 + 高次数"的题，先检查 `d` 是否 ≥ `q`**，若是则直接构造恒零多项式。

估算时还要注意 `d` 是**总度数**而非单变量度数。多变量场景 `D = n·d`，`n = 10`、`d = 2^8`、`q = 2^16` 时 `D/q = 2^10/2^16 = 2^-6`，与单变量 `d = 2^10` 相同——但 `D` 的估计常被出题人写错，把 `n·d` 当成 `d`。

### Fiat–Shamir 与挑战点绑定

非交互式证明用哈希把交互"压缩"：挑战 `c = H(commitment, statement)`。若 `c` 的输入**不包含承诺**，攻击者可以在承诺之前就算出 `c`，然后构造一个在 `c` 处为零的多项式——这正是 Schwartz–Zippel 的反面利用：**攻击者自选使多项式为零的点**。

三种典型破坏：

1. **挑战是常量**（`c = 42`）：攻击者取 `g(x) = f(x) - f(c)` 的倍数，或直接令 `g(c)` 等于期望值。
2. **挑战只哈希了 statement 没哈希 commitment**：攻击者先算 `c`，再构造承诺使其在 `c` 处取期望值。这在 KZG/Groth16 的弱 Fiat–Shamir 变体里出现过（"Frozen Heart" 类漏洞）。
3. **挑战域约简偏斜**：`c = int(H(...)) % q` 当 `q` 不是 `2^256` 的因子时，低位有偏。若 `q` 接近 `2^256` 偏差可忽略；若 `q = 2^8`，`c` 的分布严重不均，攻击者可以瞄准高概率的 `c` 值构造。

修复方式是标准 Fiat–Shamir：`c = H(domain_sep || commitment || statement || ...)`，且 `q` 为素数、约简用拒绝采样或宽约简。CTF 里看到 `c = hash(bytes.fromhex(commit))` 但 `commit` 可为空、或 `c` 由题目固定，基本可以直接打。

### Freivalds 算法

验证 `AB = C`（`n×n` 矩阵，`F_q` 上）的随机化算法：取随机向量 `r ∈ F_q^n`，验证 `A(Br) == Cr`。代价 `O(n^2)` 而非 `O(n^3)`。

正确性：若 `AB ≠ C`，令 `D = AB - C ≠ 0`，则 `Dr = 0` 的概率 ≤ `1/q`（因为 `D` 的某个非零行 `d_i` 满足 `d_i · r = 0` 的概率 ≤ `1/q`，用 Schwartz–Zippel 的单变量特例）。`k` 次独立试验后 ≤ `q^-k`。

CTF 变体：验证器只做一次 Freivalds 检查且 `q` 很小（如 `q = 2`），成功率 `1/2`——重复提交直到通过即可。或者 `r` 由固定种子生成，攻击者可预测 `r` 后构造 `C` 使 `Cr = ABr` 但 `C ≠ AB`（取 `C = AB + E`，`E` 满足 `Er = 0`，即 `E` 的行都正交于 `r`）。

Freivalds 与 Schwartz–Zippel 同族：都是"用随机线性泛函检测矩阵/多项式是否为零"，`Dr = 0` 的概率界就是单变量 Schwartz–Zippel。理解这一点后，很多"随机化验证"的题可以统一处理。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Schwartz–Zippel 界、FRI/sumcheck 的健全性、Freivalds）｜L2 实现/库层（Python 的 `random` 与 `secrets`、numpy 的 RNG、SageMath 的域构造）｜L3 工具/环境层（Python 版本、`PYTHONHASHSEED`、CTF 平台的随机源）｜L4 题型/出题层（少量点验证器、可预测挑战、小域玩具实现）；L1 的概率界不随版本变，L2/L3 的随机源才是真正的失守点。
- **L1｜Schwartz–Zippel 的 D/q 上界**：仍然成立。界是总度数 D=n·d 除以域大小，不是单变量次数除以 q，这一条自 1980 年起没变；CTF 里九成的误判来自把 D 当成 d，从而高估了验证器的健全性。
- **L1｜小域叠加高次数导致界退化**：仍然成立。`d ≥ q` 时上界饱和为 1，`x^q − x` 在 GF(q) 上处处为零，任何点检查都通过；2023 年后的 FRI 玩具实现仍常见 `GF(2^8)` 配 d=2^10，先查 d 与 q 的大小关系再谈攻击。
- **L1｜Fiat–Shamir 的挑战绑定**：窗口收窄。2022 年 Frozen Heart 披露后，主流证明系统已把 commitment 纳入 challenge 哈希，公开实现里的弱 FS 基本被修；CTF 则继续故意写成 `c=H(statement)`，判据是 challenge 的输入是否包含承诺。
- **L2｜Freivalds 的 AB=C 抽查**：仍然成立。随机向量 r 使 `Dr=0` 的概率不超过 1/q，k 次独立后不超过 q^-k；真实系统多改用 sumcheck，但 q=2 且只查一次的玩具验证器通过率仍有 1/2，重复提交即可。
- **L2｜Python `random` 的 MT19937**：窗口收窄。`random.randrange(q)` 在 q 非 2 的幂时有模偏，且 624 个 32 位输出足以恢复内部状态；2023 年后题目普遍改用 `secrets.randbelow`，看到 `random` 就直接走状态恢复。
- **L2｜numpy 的 RNG**：条件可用。`np.random.seed(0)` 与 `RandomState` 仍可预测，numpy 2.0（2024-06）起推荐 `default_rng` 但并未移除旧接口；题目若用 numpy 抽验证点，先确认是不是固定种子。
- **L3｜Python 版本与随机源**：仍然成立。`PYTHONHASHSEED` 的随机化只影响 `hash()`，与 `random` 模块无关，3.12/3.13 都没有把 MT19937 换成 CSPRNG；把"哈希随机化"当成随机源安全性是常见误判。
- **L3｜SageMath 10.x 的域构造**：仍然成立。`GF(2^8,'a')`、`GF(257)` 与 `PolynomialRing` 的构造语义在 10.x 不变，`random_element()` 用的是 Sage 自身的 PRNG、可被固定种子复现——这既是复现题目的便利，也是出题人埋点的来源。
- **L4｜sumcheck/FRI 参数题**：条件可用。2023 年后 sumcheck 因 Jolt、Spartan 一类系统回潮，题面从"抽查 k 个点"变成"每轮 d/q 累乘"，判据是轮数乘上单轮界是否仍低于可接受阈值。
- **验证**：先数验证器实际求值的点数 k、再从源码估次数 d 与域大小 q，若 d/q 不小于 2^-20 就构造一个在公开点集上插值、次数不低于 k 的多项式提交，accept 即说明验证器没有约束次数或挑战点可预测。

## 攻击链与解题流程

### Step 1：定位验证器的"点数"

> **目的**：数清验证器实际接触了多少个求值点，这是所有后续估算的分母。
> **命令**：`grep -n "for .* in range\|assert\|==" verify.py`，逐行标注每个 `assert` 对应的求值点；对远端协议用 `nc` 记录它索要了哪些 `x`。
> **失败分支**：若验证器把点藏在编译产物里，改用 `strings`/反编译定位常量数组，或对远端做"同一点重复提交"观察是否有缓存行为。

### Step 2：估算 `d`、`q`、`k` 三个参数

> **目的**：判断 `d/q` 是否可忽略，决定走"猜点"还是"构造"。
> **命令**：在源码里找域定义（`GF(2**8)`、`p = 257`、`mod q`）与次数上界（`deg`、`DEGREE`、`n`）。
> **失败分支**：若 `d` 未显式给出，用提交一个随机多项式并观察验证器是否因次数过高拒绝，二分出上界。

### Step 3：判断挑战点是否可预测

> **目的**：若 `S` 可预测，攻击从"概率"变成"确定"。
> **命令**：对比两次运行的挑战点是否相同；检查 `c = H(...)` 的输入是否包含承诺；用固定输入跑两次 `sha256` 比对。
> **失败分支**：若挑战真随机且 `d/q` 可忽略，放弃该路径，转 Step 5 找实现层的 `mod` 偏斜或次数检查绕过。

### Step 4：构造通过验证点集的多项式

> **目的**：产出一个在 `S` 上与真值一致、整体不同的多项式。
> **命令**：用 [工具与脚本模板](#工具与脚本模板) 的 `lagrange_forge.py`；若次数受限，改用 `g + h·t` 加扰动。
> **失败分支**：若验证器还检查系数哈希，则需要找哈希与求值的绑定漏洞（通常是先哈希后求值，顺序可换）。

### Step 5：小域撞点或恒零多项式

> **目的**：在 `d ≥ q` 或 `q` 很小时，用最朴素的方式通过。
> **命令**：构造 `g(x) = x^q - x`（在 `GF(q)` 上恒零）或 `g = f·(x^q - x)`；对 `GF(2^8)` 直接随机试 256 个点。
> **失败分支**：若验证器用 `q` 为素数且 `d < q`，恒零构造失效，回到 Step 4。

### Step 6：本地复现概率并打远端

> **目的**：确认成功率后批量提交，避免盲试。
> **命令**：写 50 行模拟器统计 `k` 次试验的通过率，与 `(d/q)^k` 对比；远端用循环提交直到 flag。
> **失败分支**：实测通过率远低于理论值，说明 `S` 不是均匀随机（可能落在子域或仿射子空间），检查 `rand` 的实现。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| 固定点集伪造 | 验证点 `S` 公开可预测 | 拉格朗日插值构造 `g`，`deg(g) ≥ k` 时加 `h·t` | 自由度 `deg(t)+1` |
| 小域撞点 | `q ≤ 2^16` 且 `d/q` 不可忽略 | 直接随机提交，期望 `q/d` 次通过 | `GF(2^8)` 几乎必中 |
| 恒零多项式 | `d ≥ q` | `g = x^q - x` 或 `f·(x^q-x)` | 需确认验证器不做系数检查 |
| 常量挑战 | `c` 硬编码或由题目名导出 | 构造在 `c` 处取期望值的多项式 | 最简单的一类 |
| 承诺未绑定 | `c = H(statement)` 未含 commitment | 先算 `c` 再构造承诺 | "Frozen Heart" 同类 |
| 约简偏斜 | `c = H(...) % q` 且 `q` 远小于 `2^256` | 瞄准高概率 `c` 值 | 需统计实际分布 |
| 次数检查绕过 | 验证器只查 `deg` 字段不验系数 | 声称低次但提交高次多项式 | 常见于 JSON 接口 |
| Freivalds 单次 | `q = 2` 且只验一次 | 重复提交至 50% 命中 | 或预测 `r` 构造 `E` |
| Sumcheck 轮数不足 | 每轮只查一个点且轮数 < 安全参数 | 逐轮构造使该点为零的多项式 | 误差 `≈ (d/q)^rounds` |
| FRI 折叠度数误估 | 折叠后仍按原次数估计 | 提交"看起来低次"的码字 | 查询次数 `l` 不足时必中 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| Python `random` / `secrets` | 3.10+ | 生成均匀随机点，注意 `secrets.randbelow` 避免偏斜 |
| SageMath | 10.x | `PolynomialRing(GF(q))` 做插值与次数运算 |
| `sympy` | 1.12 | 符号多项式运算、`interpolate` 快速验证 |
| `numpy` | 1.26 | Freivalds 的矩阵乘法与随机向量生成 |
| `z3-solver` | 4.12 | 把"通过 k 个点"编码成约束求解 |
| `gdb` / `radare2` | 14 / 5.x | 从二进制里挖验证点常量数组 |

```python
# sz_bound.py —— 计算 d/q 与多轮失败概率
from fractions import Fraction

def fail_prob(q: int, d: int, rounds: int) -> Fraction:
    """单轮失败上界 min(d/q, 1)，多轮独立相乘。"""
    single = min(Fraction(d, q), Fraction(1))
    return single ** rounds

for q, d in [(2**128, 2**20), (2**64, 2**20), (2**32, 2**20),
             (2**16, 2**10), (2**8, 2**7), (2**8, 2**10)]:
    p1 = fail_prob(q, d, 1)
    print(f"q=2^{q.bit_length()-1:<3} d=2^{d.bit_length()-1:<3} "
          f"eps={float(p1):.3e}  l=2:{float(fail_prob(q,d,2)):.3e} "
          f"l=4:{float(fail_prob(q,d,4)):.3e}")
```

```python
# lagrange_forge.py —— 在已知点集上伪造多项式（纯 Python，GF(p)）
def inv(a, p): return pow(a, p - 2, p)

def lagrange(p, xs, ys):
    """返回系数列表（低次在前），满足 f(xs[i]) = ys[i] mod p。"""
    n = len(xs)
    coeffs = [0] * n
    for i in range(n):
        # 构造第 i 个拉格朗日基多项式的分子
        num = [1]
        den = 1
        for j in range(n):
            if j == i:
                continue
            num = poly_mul(num, [-xs[j] % p, 1], p)
            den = den * (xs[i] - xs[j]) % p
        scale = ys[i] * inv(den, p) % p
        for k, c in enumerate(num):
            coeffs[k] = (coeffs[k] + scale * c) % p
    return coeffs

def poly_mul(a, b, p):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = (out[i + j] + x * y) % p
    return out

def poly_eval(c, x, p):
    acc = 0
    for coef in reversed(c):
        acc = (acc * x + coef) % p
    return acc

# 示例：验证器只在 x=1,2,3 检查，真值未知但已泄露为 10,20,30
p, xs, ys = 65537, [1, 2, 3], [10, 20, 30]
g = lagrange(p, xs, ys)
assert all(poly_eval(g, x, p) == y for x, y in zip(xs, ys))
# 加扰动：h(x)=(x-1)(x-2)(x-3)，g' = g + h*t 仍通过
h = poly_mul(poly_mul([-1 % p, 1], [-2 % p, 1], p), [-3 % p, 1], p)
print("forged coeffs:", g)
print("perturbation h:", h)
```

```python
# fri_soundness.py —— FRI 单轮健全性误差与查询次数选择
import math

def queries_for(q_bits: int, d_bits: int, target_bits: int = 128) -> int:
    per_round = q_bits - d_bits          # log2(q/d)，需 >0
    if per_round <= 0:
        return float("inf")              # 界饱和，任何查询都不保证
    return math.ceil(target_bits / per_round)

for q_bits, d_bits in [(128, 20), (64, 20), (32, 20), (16, 10), (8, 7)]:
    print(f"q=2^{q_bits} d=2^{d_bits} -> l = {queries_for(q_bits, d_bits)}")
```

```python
# freivalds.py —— AB=C 的随机化验证与绕过
import random

def freivalds(A, B, C, p, k=1):
    n = len(A)
    for _ in range(k):
        r = [random.randrange(p) for _ in range(n)]
        Br = [sum(B[i][j] * r[j] for j in range(n)) % p for i in range(n)]
        Cr = [sum(C[i][j] * r[j] for j in range(n)) % p for i in range(n)]
        if [sum(A[i][j] * Br[j] for j in range(n)) % p for i in range(n)] != Cr:
            return False
    return True

# 绕过：给定 r，构造 E 使 E·r = 0（取 E 每行为 r 的正交向量）
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 `D = n·d` 当成 `d` | 多变量题的成功率估高 `n` 倍 | 打印变量个数与单变量度数，手算 `D/q` |
| 忽略 `d ≥ q` 的饱和 | 算出的概率 `>1` 却仍按公式用 | 加 `min(ε, 1)`，并检查多项式是否恒零 |
| 随机点不独立 | 多轮失败率远高于 `(d/q)^l` | 记录实际点序列，检查是否有重复或种子复用 |
| 用 `random.random()` 取域元素 | 低位偏斜，`q` 非 2 的幂时尤甚 | 改用 `secrets.randbelow(q)` |
| 拉格朗日插值分母为零 | `xs` 有重复点，`inv(0)` 抛异常 | 先 `assert len(set(xs)) == len(xs)` |
| 忘记 `mod p` 归一化 | 系数巨大但求值正确，哈希比对失败 | 每步取模，输出前 `% p` |
| 混淆系数比较与求值比较 | 验证器比系数、你却只保证点上一致 | 读验证器代码确认比较对象 |
| FRI 折叠后次数算错 | 查询次数选少，健全性不足 | 用 `deg_after = ceil(deg/2)` 逐轮重算 |
| 挑战点哈希域未分隔 | 不同协议共用哈希导致可重放 | 检查 `H` 输入是否有 domain separator |
| Freivalds 用 `q=2` 只验一次 | 50% 概率误判 | 重复 `k ≥ 128` 次或换大域 |

## 进阶方向

- **Sumcheck 协议的健全性**：每轮 `d/q` 误差的累积与变量顺序有关，研究"先验高次变量"能否放大误差，参考 Auron/LogUp 的改进。
- **Ligero 与 Aurora**：把"查询 `k` 个点"换成"查询 `k` 个线性组合"，健全性分析从 Schwartz–Zippel 迁移到距离-重量不等式，是与 FRI 互补的一支。
- **代数量子化与 SNARK 的 `q` 选择**：小域 SNARK（如 `q = 2^64` 的 Mersenne 素数）为了 FFT 效率牺牲 `d/q`，研究多轮查询与重复承诺如何补回安全裕度。
- **多项式恒等测试的确定性算法**：`q` 足够大时可用 `k = d+1` 个点确定，但 CTF 里更常见的是"用更少的点 + 结构假设"，找结构假设的破绽比增加点数更快。
- **符号执行求逆验证器**：把"通过验证"编码成 `z3` 约束，让求解器直接给出系数，适用于验证逻辑复杂但次数界清晰的目标。

## 参考来源

1. [Schwartz, Fast probabilistic algorithms for verification of polynomial identities (1980)](https://dl.acm.org/doi/10.1145/322217.322225) — 访问于 2026-12-08
2. [Zippel, Probabilistic algorithms for sparse polynomials (1979)](https://link.springer.com/chapter/10.1007/3-540-09519-5_73) — 访问于 2026-12-08
3. [Freivalds, Probabilistic machines can use less running time (1977)](https://www.sciencedirect.com/science/article/pii/0004370277901518) — 访问于 2026-12-08
4. [Fiat–Shamir, How to prove yourself (1986)](https://link.springer.com/chapter/10.1007/3-540-47721-7_12) — 访问于 2026-12-08
5. [Ben-Sasson et al., Proximity Gaps for Reed–Solomon Codes (FRI soundness)](https://eprint.iacr.org/2020/654) — 访问于 2026-12-08
6. [Wikipedia: Schwartz–Zippel lemma](https://en.wikipedia.org/wiki/Schwartz%E2%80%93Zippel_lemma) — 访问于 2026-12-08
7. [Wikipedia: Freivalds' algorithm](https://en.wikipedia.org/wiki/Freivalds%27_algorithm) — 访问于 2026-12-08
8. [Trail of Bits: Frozen Heart vulnerability write-up](https://blog.trailofbits.com/2022/04/18/the-frozen-heart-vulnerability-in-plonk/) — 访问于 2026-12-08
