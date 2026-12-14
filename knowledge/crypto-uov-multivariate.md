---
title: "CTF Crypto - UOV 与多变量签名攻击"
categories: ["crypto"]
topics:
  - "多变量公钥（MQ）"
  - "UOV 油醋结构"
  - "Kipnis-Shamir 攻击"
  - "公钥结构泄露"
  - "欠定系统求解"
  - "签名伪造"
signals:
  - "公钥是一组有限域上的二次多项式方程组 P_i(x)"
  - "题面出现 Oil、Vinegar、UOV、Rainbow、MQ 等字样"
  - "要求伪造签名或从公钥恢复等价的油醋分解"
  - "变量个数与方程数比例异常（欠定或油空间可探测）"
  - "给出若干 (msg, sig) 对要求分析签名结构"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - UOV 与多变量签名攻击

> **适用版本**：SageMath 10.x（以线性代数与消元为主）；参数安全性随 m/n 比与域大小变化，需实测
> **最后更新**：2026-12-09
> **覆盖**：MQ/UOV 结构、签名与验证流程、Kipnis-Shamir 与 UOV 攻击、公钥泄露与等价密钥、欠定系统求解、CTF 题型
> **参考**：UOV 原始论文、Kipnis-Shamir 攻击、corCTF 2023 Oil-Spill writeup、2024 UOV 密钥恢复论文

**与既有文章的分工**：`crypto-pq-advanced.md` 把多变量列为后量子候选一笔带过；本文专攻 UOV 类题型的攻击面：从公钥结构到伪造签名。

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

**信号一：公钥呈现为二次型矩阵组**
题面给出 `m` 个 `n` 元二次多项式，或以三元组 `(P1, P2, P3)` 的形式给出系数，暗示上三角块结构 `P = [[P1,P2],[0,P3]]`；这是 UOV 私钥形状被"保留"到公钥的直接痕迹。与 RSA/ECC 题不同，这里没有模幂、没有曲线，全是 GF(q) 上的线性代数。

**信号二：题面出现 UOV / Oil / Vinegar / Rainbow / MQ 字样**
一旦见到 Oil、Vinegar、UOV、Rainbow、MQ、multivariate 这类词，直接按本文路线走，不要浪费时间找哈希碰撞或随机数漏洞。Rainbow 可视为分层 UOV，底层油空间攻击同样适用。

**信号三：n 与 m 的比例落在 UOV 典型区间**
标准 UOV 取 `n = v + o`、`o ≈ m`，因此 `n ≈ 2m`。若题中 `n ≈ 2m`，Kipnis-Shamir 路线最直接；若 `n ≫ 2m`（如 n=160, m=60），油空间维度过大，需换 Reconciliation/Intersection，代价随 `o` 上升，需实测。

**信号四：验证只做求值，签名却很短**
验证函数形如 `all(P_i(sig) == H(msg)_i)`，即直接代数求值；而签名长度等于 `n`。这说明安全性完全压在"解 MQ 方程组难"上，一旦油空间泄露，求原像退化成线性代数。

**信号五：附带泄露（向量和、单向量、P(g) 值）**
题面常额外给出 `o + g`、`P(g)`、或多组 `(msg, sig)`。给 `(msg,sig)` 对意味着可从已知原像反推结构；给 `o+g`（`g` 为二元向量）则可用 LLL 分离——这正是 corCTF 2023 Oil-Spill 的形态。

Triage 决策（按序命中即停）：

1. 有泄露向量 `o+g` 或 `P(g)` → 先解线性方程 + LLL 还原 `o`，再补全整个油空间。
2. 无泄露但 `n ≈ 2m` → 直接上 Kipnis-Shamir，求组合矩阵的核空间逼近油向量。
3. `o` 远大于 `m` → 先做维数压缩（Intersection/Reconciliation），或直接欠定求解 + guessing。
4. 只要求伪造一条签名 → 不必恢复完整私钥，拿到任一油向量即可构造线性系统。
5. 以上皆不通 → 检查是否存在变量数少于方程数的过定结构，或题目自带弱参数（小 q）。

## 核心知识点

### 1. MQ 与 UOV 的油醋划分

公钥是映射 `P: GF(q)^n → GF(q)^m`，每个分量 `P_i` 是二次型，可用上三角矩阵写成 `P_i(x) = x^T P_i x`。UOV 把 `n` 个变量切成油变量（`o` 个）与醋变量（`v` 个），私钥要求油变量之间没有二次交叉项，因此油子空间 `O` 对整个方程组是"零化"的：任意 `o ∈ O` 都有 `P_i(o) = 0`。这种结构让签名方能先随机定醋变量、再线性解油变量。

```python
q, n, m = 251, 106, 44
F = GF(q); v, o = n - m, m
# 私钥形状：P = [[P1, P2], [0, P3]]，最后 o 个坐标为油变量
def form(P1, P2, P3):
    P = block_matrix(F, [[P1, P2], [zero_matrix(F, o, v), P3]])
    return P
# 油向量 e（前 v 位为 0）满足 e^T P e = 0 对所有 P 成立
```

注意三点：其一，二次型的矩阵表示不唯一，同一多项式对应 `P` 与 `P^T` 两种上/下三角约定，攻击代码里统一使用 `P + P.T` 的对称形式可消除歧义；其二，油子空间是"整体零化"的，不是某个单点为零，所以判定条件应是整个子空间上逐点成立；其三，公钥泄漏的往往不是原始 `O`，而是与 `O` 同构的某个等价子空间，只要它能零化所有 `P_i` 就足以伪造签名。

失败分支：若把 `n-m` 误解为油维度（应为醋维度 `v = n-m`），后续矩阵尺寸全错，表现为 `block_matrix` 直接报形状不匹配，此时回到题面确认哪一组坐标被零化。

### 2. 签名与验证：求原像而非加密

签名就是求 `P(x) = H(msg)` 的一组解；验证只是把候选解代回多项式。签名方利用油空间：取随机 `c`，在 `c + O` 这个仿射子空间里解一个关于油坐标的线性系统即可。

```python
def verify(P_list, msg, sig, H):
    return vector(F, [P(sig) for P in P_list]) == H(msg)

def sign(P_list, O, target):
    c = random_vector(F, n)
    A = matrix(F, [O * (P + P.T) * c for P in P_list])
    b = vector(F, [t - c * P * c for t, P in zip(target, P_list)])
    return c + A.solve_right(b) * O
```

失败分支：`A.solve_right` 抛 "not solvable" 说明 `c` 取到了退化点或 `O` 维数不足；换随机 `c` 重试即可，若连续失败则检查 `O` 是否真的零化所有 `P_i`。

工程上的要点：签名系统的系数矩阵只依赖 `c` 与公钥，与目标哈希无关，因此同一 `c` 下的矩阵可以复用（批量伪造多组签名时分块预分解 `A` 更快）；另外 `P_i(c + Δ)` 展开后关于 `Δ` 是一次项 `c^T(P_i+P_i^T)Δ`，这正是"油方向让二次项消失"的代数体现——如果代码里保留了 `Δ^T P Δ`，说明 `Δ` 没有取在 `O` 内。

### 3. 公钥为何泄露油空间

`P` 与私钥之间只差可逆线性变换，油空间 `O` 作为"不变量"被带进公钥：存在非平凡线性子空间，其上任一向量 `z` 满足所有 `z^T (P_i + P_i^T) z` 关系退化。直观地说，油方向上的二次型都"塌掉"了，于是某些组合矩阵 `Σ a_i (P_i + P_i^T)` 必然奇异，其核空间里就藏着油向量。

```python
import itertools
def kernel_of_combo(Pm, coeffs):
    M = sum(c * (P + P.T) for c, P in zip(coeffs, Pm))
    return M.right_kernel()

# 小 m 时可直接暴力探测组合系数
for coeffs in itertools.product(F, repeat=2):
    K = kernel_of_combo(Pm, list(coeffs) + [0] * (len(Pm) - 2))
    if K.dimension() > 0:
        print(K.dimension(), K.basis())
        break
```

失败分支：核空间维度看起来"很大"但基向量并不落在油空间内——这是因为奇异组合矩阵多解，需要额外用二次关系（`o` 必须同时零化每个 `P_i`）筛掉伪向量，切勿直接拿核基当油基。

从线性代数角度再看一遍这条泄露路径会更清楚：私钥里的 `P_i` 在油坐标上是零块，即 `O^T P_i O = 0`（对任意油方向成立），而公钥只是私钥在坐标系变换 `T` 下的像。于是 `(T^{-1}O)` 这个子空间对公钥满足同样的零化关系——它没有被变换消灭，只是被"藏"起来了。攻击者要做的就是在公钥里重新找到这个子空间，而找它的抓手是"组合矩阵必然退化"这一代数事实：因为油方向上所有二次型都塌成零，只要组合系数选对，`Σ a_i(P_i+P_i^T)` 就会在油方向上出现零特征结构。这一步不依赖 `q` 的大小，只依赖 `m` 与 `o` 的相对规模，所以小 `m` 的 CTF 题几乎必被打穿。

### 4. Kipnis-Shamir 攻击

当 `v ≈ m`（即 `n ≈ 2m`）时，可以把"油向量零化所有二次型"写成一组关于 `o` 坐标的二次方程，再通过线性化（把二次单项式当新变量）转成大型线性系统。矩阵形式是：对每个 `i`，`(P_i + P_i^T) o` 落在油空间的正交补里，所有这样的约束联立即可求解。维数越大越需要消元/线性化技巧，实践中常先降成 `m` 个方程再解核。

```python
# 关键：组合公钥矩阵，找同时被零化的方向
def ks_step(Pm):
    A = Pm[1] + Pm[1].T
    B = Pm[0] + Pm[0].T
    # 解 A * o = 0 与 B * o = 0 的公共核
    K1, K2 = A.right_kernel(), B.right_kernel()
    return K1.intersection(K2)

K = ks_step(Pm)
print(K.dimension(), K.basis())
```

失败分支：公共核维数为 0 说明组合选错或 `m` 太小以至于约束过强；改为在 `F_q` 上遍历线性组合 `a·A + b·B`，取核维数最大的那一组（这就是经典 KS 的随机化重启）。

KS 的完整版本比"两两求交"更重，但思想一致：把 `(P_i+P_i^T)o` 视为 `o` 的线性像，并注意这些像必须落在同一个低维子空间中，于是对 `i = 1..m` 的像向量并成矩阵后取其列空间，再从列空间与核空间的对偶关系里读出 `o`。当 `v = m` 时该方程组的解空间恰好是油空间；`v > m` 时解空间变"胖"，需要额外约束或做多次采样平均。这也是为什么 CTF 出题偏爱 `n ≈ 2m`：正好落在 KS 最锋利的位置。

补充一个实操细节：KS 的矩阵方程规模是 `m·n × n` 量级，`n` 上百时直接 `solve_right` 仍可行（几秒到几十秒），但若 `n` 上千就应改用稀疏核计算或分块消元，否则内存先炸。

### 5. UOV / Reconciliation / Intersection 的适用区间

三种路线本质都在找油空间，但代价随 `o/m` 比变化。`o ≈ m`：UOV 攻击（KS）多项式时间可解；`o` 略大于 `m`：Reconciliation 先恢复部分油向量再补全；`o ≫ m`：Intersection 通过多次求交把维数压回可算范围。选择错误的表现是脚本跑几小时不出结果，而不是报错。

```python
def choose_attack(n, m):
    o = n - m
    if o <= m + 8 and n <= 2 * m + 16:
        return "Kipnis-Shamir：解油空间的矩阵方程"
    if o <= 2 * m:
        return "Reconciliation：先恢复单向量再补全"
    return "Intersection：多次降维求交，代价随 o 上升"

print(choose_attack(106, 44))
print(choose_attack(160, 60))
```

失败分支：按 `n ≈ 2m` 选 KS 却迟迟不收敛，多半是 `o` 实际略大于 `m`（如 o = m+2），此时应改用 Reconciliation，先用一个泄露向量把维数压下去。

### 6. 欠定系统与等价密钥

当方程数 `m` 少于变量数 `n` 时，解集是一个正维簇，可直接高斯消元后用自由变量参数化，再对少量自由变量做 guessing。另一条更省事的思路是等价密钥：公钥乘以任意可逆变换 `S` 仍然是一组合法公钥，攻击只需恢复"某个"等价分解，不必命中原始私钥。

```python
def solve_underdet(Pm, target, keep=None):
    keep = keep or (n - m)
    A = matrix(F, [[P[i] for i in range(keep)] for P in [p + p.T for p in Pm]])
    b = vector(F, target)
    return A.solve_right(b)   # 自由度 keep 维，剩余坐标后续枚举

S = random_matrix(F, n, n)
assert S.is_invertible()
Pm2 = [S.T * P * S for P in Pm]   # 等价公钥，验证结果一致
```

失败分支：`solve_right` 报无解，通常是 `target` 的位序（小端/大端、按字节还是按十六进制）与题面不一致；先拿一组已知 `(msg, sig)` 反验 `H(msg)` 的字节解释方式。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（油醋结构的代数性质与 MQ 求原像）｜L2 实现/库层（Sage 的核空间与消元、单向量补全的参考实现）｜L3 工具/环境层（有限域线性代数、字节流解析）｜L4 题型/出题层（给不给泄露向量、参数故意压在 KS 的甜点区）。
- **L1｜UOV 的油空间零化性质**：仍然成立。油子空间上所有二次型恒为零是构造层面的代数事实，与 q、n、m 的具体取值无关；正文第 1 节"判定条件应是整个子空间逐点成立"这句话，2024 年后的题仍按它筛。
- **L1｜Kipnis-Shamir 攻击**：条件可用。`v ≈ m`（即 `n ≈ 2m`）时把二次方程线性化求公共核仍是最短路径，复杂度随 m 多项式增长；但 2023 年后不少题把 `o` 调到 `m+2` 以上，正文第 5 节的分支判断比硬套 KS 更重要。
- **L2｜单向量补全（2024 的 One Vector 结果）**：仍然成立。拿到任意一个油向量后用 `attack(G, v)` 逐层补全到 m 维，是 corCTF 2023 Oil-Spill 之后最实用的工具，参考实现依赖 Sage 的 `right_kernel`；正文工具节的 `complete_oil` 就是它的精简版。
- **L2｜Rainbow 类参数**：仅历史题。Rainbow 在 2022 年被 Beullens 的差分攻击打穿后退出了 NIST 候选，2023 年后的新题极少直接给 Rainbow 公钥；但分层油醋结构仍会以"多层 UOV"出现，正文变体一的逐层剥离照样能用。
- **L2｜NIST 附加签名的参数收紧**：条件可用。UOV/QR-UOV 进入 NIST 后量子附加签名第二轮（2024 年名单）后，公开参数表普遍取 q=256、n 上百、o≈m 的保守配置；CTF 几乎不用这种参数，看到 `q=251`、`n=106`、`m=44` 这种小数字反而说明是故意留的可破实例。
- **L3｜SageMath 10.x 的线性代数**：仍然成立。`right_kernel`、`block_matrix`、`matrix(F, n, n, list)` 的语义在 10.x 没变，正文脚本可直接跑；`solve_right` 对不满秩矩阵抛错比老版本更严格，Step 4 的 `A` 不满秩时要显式换随机 `c` 重试。
- **L3｜小域 q = 2/3 的暴力组合**：仍然成立。组合矩阵的系数空间只有 q^m，q=2 时几十个组合就够，直接枚举比随机化重启更省事；正文变体四的判断在 2024 年后的题里仍成立，但要注意 q=2 时 `P + P.T` 会把交叉项系数翻倍。
- **L4｜题型分布**：窗口收窄。2023 年 corCTF 的 Oil-Spill 之后，"给泄露向量 o+g 与 P(g)"成了标准开场，纯 KS 题减少；2024–2025 更多是"给验证脚本不给公钥"或"给多组 (msg, sig)"，正文 Step 2 的优先级高于 Step 3。
- **验证**：对恢复出的油空间基 `O` 逐根基向量断言 `o·P_i·o == 0`（对每个 i 都要过），再用正文 Step 4 在 `c + O` 上解一次线性系统并把结果代回题目的 `verify`；两条都过才算油空间正确，只看核维数大于 0 会把伪向量当成油向量。

## 攻击链与解题流程

### Step 1：解析参数与公钥形状

**目的**：确定 `q, n, m` 以及公钥是三元素块结构还是逐项系数列表。
**命令**：`q, n, m = 251, 106, 44; F = GF(q); PM = [...]`，用 `matrix(F, n, n)` 逐个重建并检查 `P.is_symmetric()`（若对称则先转上三角）。
**失败分支**：字节流长度与 `n*n*m` 不整除，说明每项只存上三角，需按 `n*(n+1)//2` 切分。

### Step 2：判定是否有泄露向量

**目的**：看能否跳过 KS 直接拿油向量。
**命令**：若给出 `og = o + g` 与 `y = P(g)`，构造 `M = matrix([og*(P+P.T) for P in PM])`、`v = vector([og*P*og + yi])`，再 `M.solve_right(v)` 加 LLL。
**失败分支**：LLL 结果不含 ±1 向量，说明 `g` 不是二元向量或方程写错符号，回退到 `P(og)-y` 的推导重写。

### Step 3：恢复油空间

**目的**：得到 `O` 的一组基（`m × n` 矩阵）。
**命令**：有单向量时用 `attack(G, v)` 补全；无泄露时用 KS 公共核 `A.right_kernel().intersection(B.right_kernel())` 并随机化重启。
**失败分支**：补全后断言 `o*P*o == 0` 失败，说明基向量只零化了部分 `P_i`，需对每个 `P_i` 逐个校验并剔除。

### Step 4：构造并求解签名线性系统

**目的**：在仿射子空间 `c + O` 中解出目标哈希的原像。
**命令**：`A = matrix([O*(P+P.T)*c for P in PM])`，`b = target - [c*P*c]`，`s = A.solve_right(b)`，答案 `c + s*O`。
**失败分支**：无解时换随机 `c`（重试十余次）；仍失败说明 `O` 维数不足或 `O` 不是真油空间。

### Step 5：回验并提交

**目的**：确认签名通过题目自带的 verify。
**命令**：`assert [ans*P*ans for P in PM] == list(target)`；再本地跑一遍 `verify(PM, msg, ans, H)`。
**失败分支**：断言过但服务端拒绝，往往是提交时十六进制大小写/填充位数不一致，按题面 `%02x` 逐字节输出。

**流程串联时的三个提醒**：第一，Step 2 与 Step 3 是"可选加速"与"保底主力"的关系：有泄露向量时优先走 LLL 单向量路线，因为它把 `n` 维搜索压到 `(n-m)` 维核空间上，LLL 就能跑动；没有泄露时不要硬凑，直接 KS。第二，Step 3 得到的 `O` 只要满足零化性质即可，允许它与真实私钥的油空间不同——这正体现了等价密钥的思想，题目的 verify 只关心求值结果。第三，Step 4 的 `c` 可以随便取，但若 `A` 恰好不满秩（概率约 `q^{-1}` 级别，小 `q` 时值得注意），换一个 `c` 重来比调参快得多。

## 常见变体与绕过

**变体一：Rainbow 分层结构**
多层油醋，最后一层的油变量对前层表现为醋变量；攻击时从最底层开始逐层剥离，观感上像解一串小 UOV。

**变体二：只给验证脚本，不给公钥多项式**
从 `verify` 源码反推系数矩阵，或利用 `sig` 已知对做插值恢复 `P_i`，本质上仍是恢复二次型。

**变体三：附带多组 (msg, sig) 对**
已知原像可用来验证候选油空间的正确性，也能直接线性反解部分行空间，减少 guessing 量。

**变体四：小域 q = 2 或 q = 3**
组合空间极小，KS 的随机化重启几乎必然枚举到奇异组合，甚至可直接暴力全体线性组合。

**变体五：参数退化成 m = n（方阵）**
此时系统可能唯一可解，转换思路为直接解 MQ（Gröbner/XL），不要死磕油空间。

## 工具与脚本模板

```python
from sage.all import *
q, n, m = 251, 106, 44
F = GF(q)
PM = [random_matrix(F, n, n) for _ in range(m)]   # 占位，替换真实公钥
PM = [P + P.T for P in PM]                        # 对称化

def find_oil(Pm):
    return Pm[0].right_kernel().intersection(Pm[1].right_kernel())

O = find_oil(PM)          # m x n 油空间基
assert O.rank() > 0
```

```python
c = random_vector(F, n)
target = vector(F, [F.random_element() for _ in range(m)])
A = matrix(F, [O * P * c for P in PM])
b = target - vector(F, [c * P * c for P in PM])
sig = c + A.solve_right(b) * O
assert [sig * P * sig for P in PM] == list(target)
```

脚本骨架的用途：先跑通"找核 → 定 c → 解线性系统 → 回验"闭环，再替换成题目的真实公钥与目标哈希。若 `find_oil` 返回零维，遍历 `a*Pm[0] + b*Pm[1]` 的系数组合再取核。

**字节流解析的通用写法。** 多数题面不直接给多项式，而是 `m * n * n` 个 GF(q) 元素按序转成十六进制串。稳妥写法是维护一个游标并逐段切片，避免手算偏移：

```python
def reader(data, F):
    off = [0]
    def take(k):
        seg = data[off[0]:off[0] + k]
        off[0] += k
        return [F(x) for x in seg]
    return take

take = reader(data, F)
PM = [matrix(F, n, n, take(n * n)) for _ in range(m)]   # 若为对称存法改 n*(n+1)//2
y  = vector(F, take(m))
```

当长度不整除时可先尝试 `n*(n+1)//2` 的上三角紧凑存法，再考虑是否忽略对角元之外的一半。解析错误在这类题里占失败原因的大头，先打印长度与 `len(data) % (n*n)` 的余数，比盲目调参有效。

**单向量补全的封装。** 若已用 LLL 拿到一个 `o ∈ O`，可直接调用社区实现补全整个油空间（`attack(G, v)`：先用 `J = [v*g for g in G]` 取核压缩到 `B`，再在限制 `B*g*B^T` 上求核，逐层扩到 `m` 维）：

```python
def complete_oil(G, v):
    J = matrix([v * g for g in G])
    B = matrix(J.right_kernel().basis())
    B2 = []
    for g in G:
        for b in (B * g * B.T).kernel().basis():
            if not B2 or b not in span(B2):
                B2.append(b)
        if len(B2) == len(G):
            break
    return matrix(B2) * B          # (m x n) 油空间基
```

该封装对 `G` 取对称化后的 `P + P.T`；若传入未对称的 `P`，第一步核空间就对不上，表现为 `B2` 始终填不满 `m` 维。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 公钥未对称化 | `P+P.T` 后系数翻倍导致方程不成立 | 统一用 `P+P.T`，二次型求值用 `x*P*x` 前先确认约定 |
| 油/醋维数颠倒 | `block_matrix` 尺寸报错或核维数为 0 | `v = n-m` 是醋维度，油维度等于 `m` |
| 把核空间直接当油空间 | 断言 `o*P*o==0` 部分失败 | 逐个 `P_i` 校验并剔除伪造向量 |
| 哈希字节序错误 | 验证永远不通过但方程有解 | 用已知 `(msg,sig)` 反推 `H` 的编码方式 |
| LLL 未做中心化 | 找不到 ±1 短向量 | 目标向量减去 `1/2`，再做 `2*L` 缩放 |
| 参数选择错误 | 脚本长时间无输出 | 按 `o/m` 比在 KS/Reconciliation/Intersection 间切换 |

## 进阶方向

**进阶方向清单**

- 把 KS 的随机化重启与线性化结合，处理 `o` 略大于 `m` 的边界参数，观察成功率随重启次数的曲线。
- 研究 2024 年"单向量恢复 UOV 密钥"的结果：只需一个油向量即可补全整个油空间，是 Oil-Spill 类题的核心工具。
- 对比 Rainbow 与 UOV 的攻击差异，理解分层结构为何在 2022 年被彻底攻破。
- 用 Gröbner 基（`sage.rings.polynomial.multi_polynomial_ideal`）与 XL 算法解小参数 MQ，建立"直接解 vs 结构攻击"的代价对照。
- 关注多变量签名在 NIST 后量子标准化中的进展，理解参数收紧对 CTF 出题的影响。

## 参考来源

1. https://affine.group/writeup/2023-07-CorCTF-OilSpill — corCTF 2023 Oil-Spill 官方 writeup（UOV 攻击实例：泄露向量 + LLL + 油空间补全），访问于 2026-12-09
2. https://doi.org/10.1007/978-3-031-62746-0_5 — One Vector to Rule Them All: Key Recovery from One Vector in UOV Schemes（2024），访问于 2026-12-09
3. https://ia.cr/2023/1131 — 单向量补全油空间的原始论文（由上述 writeup 引用），访问于 2026-12-09
4. https://github.com/pi-r2/OneVector — 上述论文的参考实现，`attack(G, v)` 函数出处，访问于 2026-12-09
5. https://blog.evilmuff.in/oil-spill/ — Oil-Spill 出题人 writeup，含 UOV 背景与攻击推导，访问于 2026-12-09
6. https://eprint.iacr.org/ — IACR Cryptology ePrint Archive 主页，检索 UOV/MQ 最新进展，访问于 2026-12-09
