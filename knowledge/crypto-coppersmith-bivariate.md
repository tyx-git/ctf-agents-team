---
title: "CTF Crypto - 双变量 Coppersmith 与多项式小根"
categories: ["crypto"]
topics:
  - "Howgrave-Graham 定理与格上小根的可判定条件"
  - "双变量线性化与 resultant 消元流程"
  - "Coron 界 XY < W^{2/(3δ)} 与参数含义"
  - "格基构造、monomial 排序与缩放因子"
  - "失败诊断、参数调优与多多项式求 GCD"
signals:
  - "题目给出 p 或 q 的高位/低位比特，形如 p = p0 + x 且 x 很小"
  - "RSA 中两个未知量同时出现在同一多项式中，如 (a+x)(b+y) = N"
  - "题面出现 Coppersmith / small_roots / LLL / 已知部分密钥"
  - "e 很小且明文有已知前缀，密文为 m^e mod N"
  - "给出 dp、dq 或 d 的低位，且未知量上界明显小于模长"
  - "单变量 small_roots 报错或无解，但未知量明显不止一个"
  - "题目提示「p 与 q 共享高 512 位」或「q 是 p 的线性函数」"
load_when: "需要从部分位泄露或双未知量代数关系中恢复 RSA 因子/明文，且未知量上界远小于模长时加载"
---

# CTF Crypto - 双变量 Coppersmith 与多项式小根

> **适用版本**：SageMath 9.x–10.x（`small_roots` 仅单变量）、fpylll 0.5+、flatter 0.6+；适用于 RSA 部分密钥暴露、双未知量乘积等式、小指数已知前缀场景
> **最后更新**：2026-12-13
> **覆盖**：Howgrave-Graham 判据、双变量线性化、Coron 界推导、格构造与缩放、失败诊断、可复制 Sage 模板
> **参考**：Coppersmith 1996、Howgrave-Graham 1997、Coron 2004、Sage 文档、fplll/flatter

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

Coppersmith 类题目的本质是：**已知的信息量够不够把未知量压到根的界以下**。先算界，再写格；界不够时任何参数调优都是白费。

### 判据：看到 X 说明 Y（10 条）

1. 题给 `p = p0 + x` 且 `x < 2^b`，同时给了 `N` → 单变量 `f(x) = p0 + x` 整除 `N`，用 `small_roots(X=2^b, beta=0.5)`。
2. 题给 `N = (p0 + x)(q0 + y)`，`x, y` 都小 → 双变量问题，`f(x,y) = (p0+x)(q0+y) - N`，`W ≈ N`，界约为 `XY < N^{2/3}`。
3. 题给 `p` 的低 `k` 位（`p ≡ p0 mod 2^k`）→ 转成 `f(x) = p0 + 2^k·x`，仍是单变量，但 `beta` 与 `X` 需重算。
4. 题给 `e = 3` 且明文有已知前缀 `m = m0 + x` → `f(x) = (m0+x)^3 - c mod N`，单变量，`X` 由未知字节数决定。
5. 题给 `dp = d mod (p-1)` → `e·dp - 1 = k(p-1)`，`k < e`，对每个 `k` 解单变量线性方程，是枚举而非格。
6. 题给两个变量的线性关系（`y = a·x + b`）→ 可代入降为单变量，不必用双变量格，先化简再决定。
7. 未知量上界乘积超过 `W^{2/3}`（δ=1）→ 双变量直接失败，需要更多已知位或改用其它结构（如 Fermat、共模）。
8. 题目给的已知位数刚好在理论界边缘 → 必须调 `m`（ multiplicity）与 `t`（extra shifts），并准备多组参数重试。
9. `small_roots` 返回空列表但 `f` 在本地确有根 → 检查 `beta` 是否设成 1.0（默认 1.0 只适用于模数为素数且首一多项式）。
10. 出现"多项式有两个未知数但次数都很低" → 优先考虑 resultant 消元路线，而不是硬套单变量 API。

### 决策：看到 X → 下一步做什么（6 条）

- 只有一个未知量 → 用 Sage `small_roots`，先按 `X < N^{beta^2/δ}` 估界，再决定 `beta`。
- 两个未知量且相互独立 → 构造 `f(x,y)`，算 `W`，验证 `XY < W^{2/3}`，再上双变量格。
- 两个未知量但有线性关系 → 先代入消元，降为单变量，成本低一个数量级。
- 界差一点（差 2–8 位）→ 尝试增大 `m` 到 4–6、加 `t` 个额外移位，或改用 `flatter` 加速 LLL。
- 界差很多 → 放弃格攻击，找题目里是否有额外泄露（低位数、共模、相关消息）。
- 得到多个候选根 → 用 `N % (p0+x) == 0` 或回代原多项式验证，只保留整除的那个。

### 补测清单（按序执行，命中即止）

1. 用 `N.nbits()` 与已知位数算出 `X`、`Y` 的实际上界，写成 `2^b` 而不是猜测。
2. 在 Sage 里先跑单变量版本，确认 `f` 的根确实存在（用已知 `p` 验证构造是否正确）。
3. 计算 `W = max(|coef| · X^i · Y^j)`，核对 `XY < W^{2/3}` 是否成立。
4. 用 `m=1, t=0` 跑最小格，看 LLL 后最短向量是否已能消元；不行再升维。
5. 检查 `f` 关于 `x`（或 `y`）的首项系数在 `mod N` 下是否可逆，不可逆先做变换。
6. 若 resultant 为 0 或常数，换 monomial 排序、加移位、或取第 3/第 4 短向量重试。

## 核心知识点

### 1. Howgrave-Graham 与"小根"的可判定条件

- 设 `f(x,y)` 是整系数多项式，`(x0, y0)` 满足 `f(x0,y0) ≡ 0 mod N` 且 `|x0| < X, |y0| < Y`。
- 构造的多项式 `g` 若满足 `g(x0,y0) ≡ 0 mod N` 且 `|g(x0,y0)| < N`，则必有 `g(x0,y0) = 0`（整系数上真正为零）。
- Howgrave-Graham 把"函数值小"转成"系数向量短"：若 `||g(xX, yY)|| < N / sqrt(dim)`，则 `|g(x0,y0)| < N` 成立。
- 于是问题变成：在由 `{x^i y^j f^k N^{m-k}}` 张成的格中找短向量，短到满足上述范数界。
- 这就是 LLL 的用武之地：LLL 保证找到长度不超过 `2^{(dim-1)/4} · det^{1/dim}` 的向量。
- 维度 `dim` 与行列式 `det` 都随 `m` 增大而增大，二者博弈决定了可行的参数区间。
- 关键结论：能否成功取决于 `X·Y` 与 `N` 的相对大小，而不是绝对位数；2048 位模长下 `X·Y` 只需小于约 `N^{2/3}`。
- 若 `g` 在 `(x0,y0)` 处为零，则 `g` 是 `f` 的"整数倍关系"的候选，可通过求 `gcd` 或 `resultant` 提取因子。
- 该判据是充分条件，不是必要条件：有时范数略超界也能碰巧成功，但不可依赖。
- 单变量情形退化为 `X < N^{beta^2/δ}`，其中 `beta` 是"`f` 的根对应因子占 `N` 的比例"，RSA 分解时取 0.5。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 单变量、因子占一半 | `X < N^{0.25}` | `small_roots(beta=0.5)` |
| 双变量乘积等式 | `XY < N^{2/3}` | 双变量格 + resultant |
| 已知位数不足 | `XY > N^{2/3}` | 找额外泄露或换攻击 |
| 首项不可逆 | `gcd(lc, N) > 1` | 直接得到因子（意外收获） |

```python
# 依赖：SageMath。单变量基线：确认构造与界，再迁移到双变量
N = 0x...            # 模数
p0 = 0x...           # p 的已知高位
b = 200              # 未知位数
R.<x> = PolynomialRing(Zmod(N))
f = p0 + x
roots = f.monic().small_roots(X=2**b, beta=0.5, epsilon=0.02)
print(roots)         # 期望 [x0]，且 N % (p0 + x0) == 0
```

### 2. 双变量线性化与 resultant 消元

- 双变量 `f(x,y)` 直接求根没有现成 API，标准路线是"造格 → LLL → 得到两条独立的小值多项式 → 消元"。
- LLL 输出的最短向量对应多项式 `g1(x,y)`，次短对应 `g2(x,y)`，二者在 `(x0,y0)` 处同时为 0。
- 消元：把 `g1, g2` 看作关于 `y` 的多项式，取 `Res_y(g1, g2)` 得到只含 `x` 的多项式 `h(x)`。
- `h(x)` 的根包含 `x0`，用 `h.roots()` 或 `gcd` 提取，再回代 `g1` 求 `y0`。
- 若 `g1, g2` 有公因子（例如都等于 `f` 的倍数），resultant 恒为 0，此时必须换向量或升维。
- 实践技巧：不只取前两条，取前 4–6 条两两组合做 resultant，取非零且次数合理的那个。
- 另一种消元：先对 `x` 求 resultant，或直接用 Sage 的 `ideal(g1, g2).groebner_basis()`（小规模可行）。
- `f` 的常数项若是 `-N`，则 `f(x0,y0) = 0` 在整数上成立（不是模意义），这让 `W` 的估计更直接。
- 双变量格的 monomial 集合必须与系数向量一一对应，排序错位会导致 `LLL` 结果无法还原成多项式。
- 提取多项式时用 `matrix * monomial_vector`，并保持同一套 `(i,j)` 索引表。
- 若 `h(x)` 的次数异常高（> 20），说明格质量差，先降 `X`/`Y` 或增大 `m`。

```python
# 依赖：SageMath。构造双变量格并 LLL（骨架，参数 m/t 需按题调）
def bivariate_lattice(N, f, X, Y, m=2, t=1):
    R.<x, y> = PolynomialRing(ZZ)
    polys, monos = [], set()
    for k in range(m + 1):
        for i in range(m - k + 1):
            for j in range(m - k + 1):
                g = x**i * y**j * N**(m - k) * f**k
                polys.append(g)
                monos |= set(g.monomials())
    # 额外移位：只沿 x 或只沿 y，换取更大的格
    for k in range(m + 1):
        for i in range(1, t + 1):
            for g in (x**i * N**(m - k) * f**k, y**i * N**(m - k) * f**k):
                polys.append(g)
                monos |= set(g.monomials())
    monos = sorted(monos, key=lambda mon: (mon.degree(x) + mon.degree(y), mon))
    B = Matrix(ZZ, [[p.monomial_coefficient(mon) * X**mon.degree(x) * Y**mon.degree(y)
                     for mon in monos] for p in polys])
    return B, monos, polys
```

### 3. Coron 界与参数含义

- Coron（2004）证明：对整系数 `f(x,y)`，若 `XY < W^{2/(3δ)}`（`δ` 为每个变量的次数），可在多项式时间内求出所有小根。
- `W = max |a_ij| X^i Y^j`，即把 `f` 按 `X, Y` 缩放后系数的最大绝对值。
- 对 `f(x,y) = (p0+x)(q0+y) - N`（`δ=1`）：`W ≈ max(N, p0·Y, q0·X, XY) ≈ N`，故界为 `XY < N^{2/3}`。
- 于是"已知 `p` 的高 `a` 位、`q` 的高 `b` 位"要求 `a + b ≥ (2/3)·log2(N)` 左右；对 1024 位 `N` 即两段未知共 341 位。
- 若只有一个变量未知（`Y=1`），界退化为 `X < N^{2/3}`，与单变量 `beta=0.5` 的 `N^{1/4}` 不同，原因是这里用了更强的结构（两个因子都已知部分）。
- `δ` 增大（多项式次数高）会让界迅速变差，所以能用一次多项式就不要用二次。
- `W` 的估计必须用缩放后的系数；直接拿 `N` 当 `W` 在 `f` 有巨大常数项时偏乐观。
- 理论界是渐近的，实际参数下 LLL 维度有限，通常要留 2–8 位的余量。
- `m` 增大提高成功率但维度按 `(m+1)(m+2)/2` 增长，`m=4` 时已是 15 维，`m=6` 时 28 维。
- `t`（额外移位）增加少量维度换成功率，经验上 `t=1–3` 足够，过大反而因行列式膨胀失败。
- LLL 的 `delta` 参数（0.75–0.99）也影响结果，Sage 默认 0.99（`fpLLL` 的 `delta`）。

```python
# 依赖：SageMath。估界：先算 W，再判断 XY 是否低于 2/3 次方
N = 0x...
p0 = 0x...; q0 = 0x...
X = 2**300; Y = 2**300
W = max(N, p0 * Y, q0 * X, X * Y)          # f = (p0+x)(q0+y) - N 的缩放系数上界
import math
bound = W ** (2 / 3)
print("XY =", X * Y, " bound =", bound, " ok =", X * Y < bound)
```

### 4. 格构造与缩放的正确姿势

- 多项式集合：`{x^i y^j f^k N^{m-k}}`，其中 `k = 0..m`，`i,j = 0..m-k`，保证每条形如 `N^{m-k} f^k` 都在模 `N^m` 意义下为 0。
- 缩放：第 `(i,j)` 列乘 `X^i Y^j`，使短向量对应"函数值小"而非"系数小"。
- monomial 顺序必须统一：构造矩阵、取向量、还原多项式三处用同一个 `monos` 列表。
- 行列式估计：`det ≈ N^{m·dim_eff} · X^{...} Y^{...}`，维度越大 LLL 找到的向量越短但 `det^{1/dim}` 也越大，需平衡。
- 实践中先跑 `m=1`（3 维）看是否已成功；很多 CTF 题因为已知位够多，`m=1` 就够。
- `m=1` 时多项式为 `{N, xN, yN, f}` 一类，LLL 后通常只有 1–2 条有用向量，故常需 `m≥2`。
- 用 `flatter` 替代 Sage 内置 LLL 可在 40+ 维时快一个数量级，且数值更稳。
- 整数矩阵优于浮点：Sage 的 `Matrix(ZZ, ...)` 走 `fplll` 的整数路径，避免精度问题。
- 若系数达 `10^600` 量级，LLL 会明显变慢，可先对 `N^{m-k}` 做约简或改用 `fpylll` 的 `BKZ`。
- 还原多项式：`g = sum(coef * mon for coef, mon in zip(vec, monos))`，注意 `vec` 已按缩放后的坐标，需除以 `X^i Y^j` 或用未缩放的 monomial 求值。

### 5. 失败诊断与参数调优

- 症状一：LLL 后最短向量代入 `(x0,y0)` 不为 0 → 界不够，升 `m` 或确认 `X,Y` 没估大。
- 症状二：resultant 恒为 0 → 两条向量线性相关（都是 `f` 的倍数），取第 3、4 条重试。
- 症状三：resultant 是常数 → 消元把根消掉了，改对 `y` 求 resultant 或换向量组合。
- 症状四：`h(x)` 无整数根但有一个"接近"的根 → 说明 `g1,g2` 只在模 `N` 意义下为零，未达到整数零，需更强参数。
- 症状五：解出多个候选 `x0` → 用 `N % (p0+x0) == 0` 过滤，或回代 `f` 检查。
- 症状六：`f` 关于 `x` 的首项系数与 `N` 不互素 → 这本身就是因子泄露，直接 `gcd` 收工。
- 调参顺序：先 `X,Y` 是否高估 → 再 `m` 从 1 升到 4 → 再 `t` → 最后换 `flatter`/`BKZ`。
- 若理论界差 1–2 位，可尝试"猜测若干未知位"：把 `X` 除以 `2^g`，枚举 `2^g` 种猜测，总成本 `2^g × LLL`。
- 有时把 `f` 乘以 `x` 或 `y` 的幂（额外移位）比增大 `m` 更有效，维度增长更慢。
- 记录每次尝试的 `(m, t, dim, det^{1/dim}, 最短向量范数)`，才能判断是"界不够"还是"参数没调对"。

### 6. CTF 典型题面与对应构造

- **已知 p 高位**：`f = p0 + x`，`beta=0.5`，`X = 2^{未知位数}`，单变量。
- **p、q 各知一段高位**：`f = (p0+x)(q0+y) - N`，双变量，界 `XY < N^{2/3}`。
- **已知 p 低位**：`p ≡ p0 mod 2^k`，令 `p = p0 + 2^k x`，`X = 2^{nbits-k}`。
- **小指数已知前缀**：`f = (m0 + x)^e - c mod N`，次数 `e`，`δ=e` 使界变差，`e=3` 时 `X < N^{1/9}` 量级。
- **相关消息（Franklin–Reiter）**：两条密文 `c1 = m^e`、`c2 = (m+a)^e`，构造 `gcd` 多项式，本质是单变量消元。
- **dp 泄露**：`e·dp - 1 = k(p-1)`，枚举 `k ∈ [1, e)` 解 `p`，不需要格。
- **部分密钥暴露**：已知 `d` 的低 `n/4` 位，用 `e·d - 1 = k·φ(N)` 构造双变量（`k` 与 `p+q`）。
- **多素因子**：`N = p·q·r` 且知其中两段，把 `f` 降到两变量，`beta` 取 `1/3` 附近。
- **模数非方自由**：`N = p^2 q` 时 `φ` 计算不同，但 `f` 的构造仍是整除关系，`W` 需重估。
- 判断题目属于哪一类，只需问：**未知量有几个、出现在什么次数的项里、已知位的总长度是多少**。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Howgrave-Graham 判据与 Coron 界是否仍是可引用的充分条件）｜L2 实现/库层（SageMath `small_roots`、fpylll、flatter 的接口与默认参数）｜L3 工具/环境层（Sage 的安装形态、大维数 LLL 的内存与平台时限）｜L4 题型/出题层（已知高位/低位、dp 泄露、部分密钥题的比例）；越靠 L3 越容易被一次发行版升级或内存上限整体带走。
- **L1｜Howgrave-Graham 判据与 `XY < W^{2/3}`**：仍然成立。这是"格上小根"的充分条件，Coron 2004 的界到 2026 年没有被推翻；会变的是参数估计——题面的"已知位数"要按 `N.nbits()` 换算成 `X·Y` 再与界比，不能直接照抄 1.2 节 1024 位模长下的 341 位。
- **L2｜SageMath 的 `small_roots` 只支持单变量**：仍然成立。SageMath 10.7（2025-08）里 `f.small_roots()` 仍是单变量入口，双变量必须自己写 2 节的格构造加 resultant；把 `(p0+x)(q0+y)-N` 塞进 `small_roots` 不会报"多变量不支持"，只会返回空列表，这是本批最容易误判的一步。
- **L2｜`small_roots` 的 `beta` 默认 1.0**：仍然成立。Sage 10.x 没有改这个默认值，RSA 分解场景必须显式 `beta=0.5`，否则同样返回空列表而不是异常；`epsilon` 只影响维度选择与耗时，不改变可解性，调参时先固定 `beta` 再动 `X`。
- **L2｜flatter 0.6 与 fpylll 0.6.x**：条件可用。40 维以上 `flatter` 比 Sage 内置 LLL 快一个数量级，但它是命令行工具、吃文本矩阵，要自己把 `Matrix(ZZ)` 导出成整数行再读回；fpylll 的 BKZ 在 60 维以上耗时不可控，1.4 节"`m=4` 时 15 维"的经验值仍然有效，别一上来就上 BKZ。
- **L3｜SageMath 10.x 的安装形态**：窗口收窄。官方发行以 conda、源码、Docker 为主，pip 侧是拆分的 `sagemath-standard`（10.7 在 PyPI 上有包，但缺 optional 组件与 `sage` 命令）；Windows 原生没有官方二进制、只能 WSL 或 Docker，2 节的模板在原生 Windows 的 Python 里跑不起来，这是最常见的"本地复现失败"。
- **L3｜大维数 LLL 的内存与平台时限**：窗口收窄。`m=6` 已是 28 维、系数上千位，Sage 走 fplll 的整数路径，单次 LLL 在 8 GB 机器上可能十几分钟；CTF 平台普遍限 5–10 分钟，1.5 节"先 `m=1` 再升维"要补一句：先估维度和系数位数，再决定是否换 `flatter`。
- **L4｜RSA 部分位泄露题**：仍然成立但界在收紧。单变量只需已知 `N^{1/4}`，题面给得越少越出不了题，所以 2023 年后更常见的是"`p`、`q` 各知一段高位"的双变量形态；1.6 节九类题面里 dp 泄露与相关消息两类根本不需要格，先判这两类能省一半时间。
- **L4｜`RsaCtfTool` 的 Coppersmith 覆盖面**：条件可用。它集成的仍是 `partial_q`、`partial_d` 几条单变量路线，双变量要自己喂 `m`/`t`；用它扫一遍可以排除"参数泄漏类"误判，但别指望它替你调格，1.5 节的调参顺序仍要手跑。
- **验证**：先 `sage --version` 记下版本，再在 Sage 里跑 `R.<x> = PolynomialRing(Zmod(N)); (p0+x).monic().small_roots(X=2**b, beta=0.5)` 看是否返回根，随后用 2 节模板跑 `m=1`、`t=0` 的最小格并观察 LLL 后最短向量能否直接消元；两步都过说明 L1/L2 仍成立，失败先回头查 `X` 是否高估，而不是加参数。

## 攻击链与解题流程

### Step 1：把题面翻译成多项式方程

**目的**：确定未知量个数与每个未知量的上界，这是选择单变量还是双变量的唯一依据。
**命令**：在 Sage 中 `R.<x> = PolynomialRing(Zmod(N)); f = p0 + x; print(f)`，并 `print(len(bin(x0)))` 确认上界。
**失败分支**：若未知量之间不独立（如 `y = a·x + b`），先代入消元；若方程本质是"两个乘积相等"，改写成 `f = g - h` 后再估计次数。

### Step 2：算界并与理论值比较

**目的**：在写格之前判断是否值得做，避免在不可能的参数上浪费算力。
**命令**：`python -c "X=2**b1;Y=2**b2;W=N;print(X*Y < W**(2/3))"`（双变量）或 `print(X < N**0.25)`（单变量 `beta=0.5`）。
**失败分支**：界不满足时，回题面找额外已知位；若确实不够，改用枚举猜测低 `g` 位（`2^g` 次重跑），或判断题目本意是 Fermat/共模。

### Step 3：构造格并 LLL

**目的**：得到在 `(x0,y0)` 处取小值的多项式向量。
**命令**：`B, monos, polys = bivariate_lattice(N, f, X, Y, m=2, t=1); B = B.LLL(); print(B[0].norm())`。
**失败分支**：维度超 30 且跑不动时用 `flatter`（`flatter B.txt B_red.txt`）；LLL 后向量仍过长时升 `m` 到 3–4 或加 `t`；若出现零向量，检查 `monos` 去重与列对齐。

### Step 4：resultant 消元并求根

**目的**：把两条短向量化成单变量多项式，求出 `x0` 再回代。
**命令**：`h = g1.resultant(g2, y); print(h.roots())`，或用 `ideal(g1,g2).groebner_basis()`。
**失败分支**：`h` 为 0 时换第 3/4 条向量；`h` 为常数时改对 `x` 消元；`h` 次数过高时先 `h = h // h.content()` 再因式分解。

### Step 5：验证并还原明文/因子

**目的**：确认候选根真的对应因子或明文，而不是消元产生的伪根。
**命令**：`p = p0 + int(x0); assert N % p == 0; print(p)`，随后常规 RSA 解密。
**失败分支**：`N % p != 0` 时把 `h` 的所有整数根都试一遍，包括负根与 `x0 + N` 形式；仍不行则回到 Step 3 升维。

## 常见变体与绕过

- **已知 p 高位**：`f = p0 + x`；判据是题面给出 `p` 的十六进制前缀与 `x < 2^b`，单变量即可。
- **p、q 各知高位**：`f = (p0+x)(q0+y) - N`；判据是两个未知量分别出现在两个因子中，需双变量格。
- **已知低位**：`p = p0 + 2^k·x`；判据是题面给 `p & ((1<<k)-1)`，`X` 随 `k` 变化。
- **小指数前缀**：`f = (m0+x)^e - c`；判据是 `e=3/5` 且明文有可猜头，`δ=e` 使界收紧。
- **相关消息**：两条密文对应线性相关的明文；判据是 `gcd(f1, f2)` 直接给出线性因子，不需 LLL。
- **dp/dq 泄露**：`e·dp ≡ 1 mod (p-1)`；判据是给出 `dp` 且 `e` 小，枚举 `k` 即可。
- **部分密钥暴露**：已知 `d` 低位；判据是 `d` 的位数明显小于 `N`，用 `ed - 1 = kφ(N)` 构造双变量。
- **多素因子**：`N = p·q·r`；判据是 `N` 有三个素因子，`beta` 与界都要按最小因子重算。
- **首项不可逆**：`gcd(lc(f), N) > 1`；判据是 `f.monic()` 报错或 `inverse_mod` 失败，往往直接泄露因子。
- **模数非方自由**：`N = p^2·q`；判据是 `N` 开方接近整数，`φ(N)` 公式需改成 `p(p-1)(q-1)`。

## 工具与脚本模板

- SageMath `small_roots(X=..., beta=..., epsilon=...)`：单变量唯一官方入口，`epsilon` 控制精度与维度的权衡。
- SageMath `f.monic()`：把首项系数归一，`beta<1` 时必需。
- SageMath `Matrix(ZZ, ...).LLL()`：整数 LLL，默认 `delta=0.99`。
- `fpylll`：细粒度控制 LLL/BKZ 参数，适合大维度与精度敏感场景。
- `flatter`：快速 LLL 实现，命令行 `flatter in.txt out.txt`，40 维以上优势明显。
- `defund/coppersmith`：现成的双变量/多变量脚本，直接改 `f, X, Y, m, t` 即可用。
- `jvdsn/crypto-attacks`：含 `small_roots` 与双变量实现的 Python 库，可读性最好。
- `mimoo/RSA-and-LLL-attacks`：经典教学脚本合集，适合对照理解格构造。
- `sympy.resultant`：小规模多项式的符号消元，快速验证 resultant 是否退化。
- `PARI/GP` 的 `polrootsmod` / `factor`：对还原出的一元多项式快速求根与因式分解。
- `RsaCtfTool`：集成部分 Coppersmith 变体，先用它扫一遍常见构造。
- `xxd`/`binascii`：核对已知前缀的字节序，避免高位/低位混淆。

```python
#!/usr/bin/env python3
# 依赖：SageMath（sage -python solve.sage）。完整双变量流程骨架
from sage.all import *

def solve(N, p0, q0, bx, by, m=2, t=1):
    R.<x, y> = PolynomialRing(ZZ)
    f = (p0 + x) * (q0 + y) - N
    X, Y = 2**bx, 2**by
    B, monos, _ = bivariate_lattice(N, f, X, Y, m, t)
    B = B.LLL()
    # 取前若干短向量还原成多项式，两两求 resultant
    polys = []
    for row in B[:6]:
        g = sum(int(c) * mon for c, mon in zip(row, monos))
        polys.append(g)
    for i in range(len(polys)):
        for j in range(i + 1, len(polys)):
            h = polys[i].resultant(polys[j], y)
            if h == 0 or h.degree(x) == 0:
                continue
            for r in h.roots(ZZ):
                x0 = int(r[0])
                p = p0 + x0
                if p > 1 and N % p == 0:
                    return p, N // p
    return None

if __name__ == "__main__":
    print(solve(0x..., 0x..., 0x..., 300, 300))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `small_roots` 返回空 | `beta` 用了默认 1.0 | RSA 分解场景必须 `beta=0.5` |
| 双变量格 LLL 后无短向量 | `X`/`Y` 高估，实际未知位数更少 | 用真实上界，宁可小一点再补猜 |
| resultant 恒为 0 | 取到的两条向量都是 `f` 的倍数 | 取第 3–6 条向量或加 `t` 移位 |
| 消元后无整数根 | 向量只在模 `N` 下为零，未达整数零 | 升 `m`、降 `X/Y`、换 `flatter` |
| 解出的 `p` 不整除 `N` | 根是伪根或 `x0` 符号取反 | 同时试 `-x0` 与 `x0 + N` |
| `f.monic()` 报错 | 首项系数与 `N` 不互素 | 直接 `gcd`，通常已拿到因子 |
| LLL 极慢 | 维度 > 35 或系数超 1000 位 | 换 `flatter` 或先降 `m` |
| 矩阵与 monomial 错位 | 构造/还原用了两套排序 | 全程复用同一个 `monos` 列表 |

验证：`N % p == 0` 且 `p.bit_length()` 与题面给定位数一致，才算"因子正确"。
验证：还原的 `(x0,y0)` 代入 `f` 后等于 0（整数意义），才算"根正确"。
验证：单变量情形先用已知 `p` 造测试用例跑通，再换真题，才算"流程可用"。
验证：同一 `(m,t)` 重跑两次结果一致，才算"LLL 输出稳定"。
验证：resultant 的次数 ≤ 理论界对应次数，才算"消元未发散"。
验证：明文还原后用 `pow(m, e, N) == c` 回代，才算"端到端正确"。

## 进阶方向

- 实现 Coron 界的数值验证：随机生成满足 `XY < W^{2/3}` 的实例，统计成功率随余量的变化曲线。
- 对比 `m` 与 `t` 的增长对成功率/耗时的边际收益，给出 1024 位模长下的推荐参数表。
- 把双变量消元换成 Gröbner 基，测试 3–4 变量情形的可行维度上限。
- 研究"猜测若干位 + 降维"的混合策略，量化 `2^g` 猜测与 LLL 成本的平衡点。
- 复现部分密钥暴露（已知 `d` 低位）的完整双变量构造，并与 Boneh–Durfee 的单变量版本对比界。
- 测试 `flatter` 与 `fpylll` 在 50 维、1000 位系数下的实际耗时与成功率差异。
- 分析"相关消息 + 小指数"何时能用 resultant 直接消元、何时必须上格。

## 参考来源

- SageMath 官方文档：多项式环与 `small_roots` 接口，https://doc.sagemath.org/html/en/reference/polynomial_rings/ （访问于 2026-12-13）
- SageMath 主页：安装与 `sage -python` 用法，https://www.sagemath.org/ （访问于 2026-12-13）
- defund/coppersmith：双变量与多变量 Coppersmith 现成实现，https://github.com/defund/coppersmith （访问于 2026-12-13）
- jvdsn/crypto-attacks：Coppersmith 与格攻击的 Python 实现合集，https://github.com/jvdsn/crypto-attacks （访问于 2026-12-13）
- mimoo/RSA-and-LLL-attacks：RSA 格攻击教学脚本，https://github.com/mimoo/RSA-and-LLL-attacks （访问于 2026-12-13）
- fplll：LLL/BKZ 参考实现，Sage 的整数格后端，https://github.com/fplll/fplll （访问于 2026-12-13）
- flatter：快速 LLL 实现，适合大维度格，https://github.com/keeganryan/flatter （访问于 2026-12-13）
- Wikipedia：Lenstra–Lenstra–Lovász 格基约简，https://en.wikipedia.org/wiki/Lenstra%E2%80%93Lenstra%E2%80%93Lov%C3%A1sz_lattice_basis_reduction_algorithm （访问于 2026-12-13）
- Wikipedia：Resultant，消元与结式的定义，https://en.wikipedia.org/wiki/Resultant （访问于 2026-12-13）
