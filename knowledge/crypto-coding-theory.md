---
title: CTF Crypto - 纠错码与 McEliece
categories: ["crypto"]
topics:
  - Reed-Solomon
  - BCH
  - Hamming code
  - convolutional code
  - LDPC
  - McEliece
  - Niederreiter
  - syndrome decoding
signals:
  - Reed-Solomon
  - Hamming
  - BCH
  - LDPC
  - McEliece
  - Berlekamp-Massey
  - error correction
  - syndrome
  - Goppa
  - Viterbi
  - erasure
  - generator matrix
load_when: 题目出现生成矩阵/校验矩阵、伴随式、纠错参数 (n,k,t)、Goppa 或 GRS 结构、密文长度等于码长时加载。
---

# CTF Crypto - 纠错码与 McEliece

> **适用版本**: SageMath 10.x / Python 3.11 / galois 0.4 / reedsolo 1.7
> **最后更新**: 2026-11-29
> **覆盖**: 线性码与伴随式译码、Hamming/BCH/RS 与 BM-Forney、卷积码与 Viterbi、LDPC、McEliece/Niederreiter 及其结构攻击
> **参考**: Google CTF 2024 crypto-mceliece、Wieschebrink 2006、Bernstein-Lange-Peters 2008

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [线性码与伴随式](#线性码与伴随式)
  - [Hamming 与 BCH](#hamming-与-bch)
  - [Reed-Solomon 与 Berlekamp-Massey](#reed-solomon-与-berlekamp-massey)
  - [Erasure 与混合译码](#erasure-与混合译码)
  - [卷积码与 Viterbi](#卷积码与-viterbi)
  - [LDPC](#ldpc)
  - [McEliece 与 Goppa 码](#mceliece-与-goppa-码)
  - [Niederreiter 与签名](#niederreiter-与签名)
  - [结构攻击：GRS 与 Wieschebrink](#结构攻击grs-与-wieschebrink)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

五分钟内做完：

1. 抓参数：`[n,k,d]`、纠错数 `t`、域是 `GF(2)` 还是 `GF(q)`。密文长度等于码长 → 码字型题；等于 `n-k` → 伴随式型题。
2. 找 `G` 或 `H`：`k×n` 是生成矩阵，`(n-k)×n` 是校验矩阵，二者互为对方的零空间。题目只给“公钥矩阵”时先判满秩与形状。
3. 算 `H c^T`：全零说明拿到的是合法码字，问题在信息位映射；非零就是真正的伴随式。
4. 估成本：`C(n,t)` 能否枚举？`n=60,t=3` 只有 34220 次，直接爆；爆不动再看结构攻击。
5. 找“不自然”：交织会让错误有周期、puncturing 会让列数少一截、级联码会让秩掉到 `2k-1` 型。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 题给 `n,k,t` 且密文长 `n` | 经典纠错题 | 求最近码字 |
| 密文长 `n-k` | Niederreiter / 伴随式 | 解 `H e = s` |
| 公钥是随机 `k×n` 二元矩阵 | McEliece 型 | 判 GRS/Goppa 结构 |
| 有评价点 `α_i` 或 `v_i` | RS / GRS | BM + Forney |
| 比特流错误有周期 | 交织 / 卷积码 | 去交织 + Viterbi |
| 出现 `x^8+x^4+x^3+x^2+1` | BCH / CRC | 求根 + BM |

## 核心知识点

### 线性码与伴随式

码 `C = {mG}`，`G` 是 `k×n` 行满秩矩阵；校验矩阵 `H` 为 `(n-k)×n`，满足 `G H^T = 0`。码距 `d = min_{c≠0} wt(c)`，纠错能力 `t = ⌊(d-1)/2⌋`。

接收字 `y = c + e`，`s = H y^T = H e^T`。译码就是解这个欠定方程组并加最小重量约束。上界 `d ≤ n-k+1`（Singleton），取等者称 MDS，RS 是常见 MDS 族。

```python
from itertools import combinations
def min_dist(G, n):
    k = len(G)
    return min(sum(any(G[r][j] for r in rows) for j in range(n))
               for i in range(1, k+1) for rows in combinations(range(k), i))
```

信息集译码（Prange）：取 `k` 列可逆解出 `m`，验剩余 `n-k` 位是否为零；成功概率约 `C(n-k,t)/C(n,t)`，小参数一次即中。

### Hamming 与 BCH

Hamming `(2^m-1, 2^m-1-m, 3)`：`H` 的列取遍全部非零 `m` 位向量，于是伴随式数值就是出错列号（按二进制读）。`m=3` 即 `(7,4)`。

BCH：`n = 2^m-1`，设计距离决定 `t`，生成多项式 `g(x) = lcm(m_1(x),…,m_{2t}(x))`，`m_i` 为 `α^i` 的最小多项式。译码三步：`S_i = r(α^i)`（`i=1..2t`）、BM 求错误定位多项式 `Λ(x)`、Chien 搜根后 Forney 求错误值。

二元 BCH 有免费关系 `S_{2i} = S_i^2`，实际独立伴随式只需 `t` 个；把 `S` 补全再用通用 BM 结果一致。`g(x)` 必整除 `x^n-1`，题目给 `g` 求 `t` 时因式分解数共轭根即可。

### Reed-Solomon 与 Berlekamp-Massey

`RS[n,k]` over `GF(q)`：`c_i = f(α_i)`，`deg f < k`，`d = n-k+1`，纠错上限 `t = ⌊(n-k)/2⌋`。

关键方程（key equation）：

```
Λ(x) S(x) ≡ Ω(x)  (mod x^{2t}),   deg Ω < deg Λ ≤ t
```

`Λ(x) = Π_j (1 - X_j x)`，`X_j = α^{i_j}` 为错误位置，`S(x) = Σ_{i=1}^{2t} S_i x^{i-1}`。

```python
def bm(S, q):
    C, B, L, m, b = [1], [1], 0, 1, 1
    for n in range(len(S)):
        d = S[n]
        for i in range(1, L + 1):
            d = (d + C[i] * S[n-i]) % q
        if d == 0:
            m += 1
            continue
        T = C[:]
        coef = d * pow(b, -1, q) % q
        C = C + [0] * (len(B) + m - len(C))
        for i, bi in enumerate(B):
            C[i+m] = (C[i+m] - coef * bi) % q
        if 2 * L <= n:
            L, B, b, m = n + 1 - L, T, d, 1
        else:
            m += 1
    return C[:L+1], L
```

Forney 求值：`e_j = -X_j^{1-k_0} · Ω(X_j^{-1}) / Λ'(X_j^{-1})`，`k_0 = 1` 时化为 `-Ω/Λ'`。符号约定各实现不同，编码验证一遍最稳。

### Erasure 与混合译码

已知位置的错误称 erasure。设 `ν` 个未知错误、`e` 个 erasure，可解条件 `2ν + e ≤ n-k`——erasure 只花“半份预算”。

做法：构造 `Γ(x) = Π_{erased}(1 - X_i x)`，令 `Λ(x) = Γ(x)·λ(x)` 代入关键方程解出 `λ`，再 Forney。Sage 里直接 `decoder.decode_to_code(r, erasures_pos=pos)`。

CTF 中 erasure 常伪装成“某些字符是 `?`”或“信道删除了已知下标”，先按 erasure 处理比重跑 BM 便宜。

### 卷积码与 Viterbi

参数 `(n, k, K)`，`K` 为约束长度。常用 `k=1, n=2`，生成多项式写八进制，如 `(7,5)` 即 `g1 = 111`、`g2 = 101`。状态数 `2^{K-1}`，Viterbi 每步为每个状态保留最优路径。

```python
# 硬判决 Viterbi，rate 1/2
def viterbi(rx, g1, g2, K):
    nst, INF = 1 << (K - 1), 10**9
    cost, back = [0] + [INF] * (nst - 1), []
    for i in range(0, len(rx), 2):
        nc, bk = [INF] * nst, [None] * nst
        for s in range(nst):
            if cost[s] >= INF:
                continue
            for bit in (0, 1):
                reg = (bit << (K - 1)) | s
                o1 = bin(reg & g1).count("1") & 1
                o2 = bin(reg & g2).count("1") & 1
                d = cost[s] + (o1 != rx[i]) + (o2 != rx[i+1])
                ns = ((s << 1) | bit) & (nst - 1)
                if d < nc[ns]:
                    nc[ns], bk[ns] = d, (s, bit)
        cost, back = nc, back + [bk]
    s, bits = cost.index(min(cost)), []
    for layer in reversed(back):
        s, bit = layer[s][0], layer[s][1]
        bits.append(bit)
    return bits[::-1]
```

复杂度 `O(L · 2^{K-1})`，`K ≤ 9` 时纯 Python 可跑。题目给打孔表时先按图样补回比特再译码。

### LDPC

`H` 稀疏（行重、列重都很小），主译码是置信传播 / 比特翻转。CTF 规模通常 `n ≤ 200`，直接 `GF(2)` 高斯消元解 `H e = s` 比写 BP 快得多；只有 `n` 很大且错误密集时 BP 才有优势。

QC-LDPC 的 `H` 由循环置换块拼成，可在 `GF(2)[x]/(x^z-1)` 上用多项式消元，避免构造巨型矩阵。

### McEliece 与 Goppa 码

私钥：二元 Goppa 码 `Γ(g(x), L)`，`deg g = t`，支撑集 `L ⊂ GF(2^m)` 且 `g(α) ≠ 0`。公钥 `G_pub = S·G·P`，`S` 为 `k×k` 可逆矩阵，`P` 为 `n×n` 置换——乘完后看起来像随机码。

加密 `c = m·G_pub + e`，`wt(e) = t`。解密：`P^{-1}c` → Patterson 译码（扩展 Euclid 求 `√`）→ 左乘 `S^{-1}`。

经典参数（`m` 为 `GF(2^m)` 的扩张次数）：

| 参数 `(n,k,t)` | `m` | 说明 |
|---|---|---|
| `(1024,524,50)` | 10 | 历史题最常见的“小”参数 |
| `(2048,1024,50)` | 11 | 中等，公钥约 256 KB |
| `(3488,2720,64)` | 12 | 大参数，CTF 里基本不会真跑 ISD |

安全比特随 ISD 进展持续下调，具体数值标**未验证**，实题以题面参数为准。

若题目给出 `t` 大于 `⌊(n-k)/2⌋` 且噪声重量确实超界，McEliece 本身不可解——此时攻击点在密钥结构或实现，不在译码。

### Niederreiter 与签名

Niederreiter 直接把码当校验矩阵用：`H_pub = S·H·P`，密文 `s = H_pub·x^T`，`wt(x) = t`。与 McEliece 是同一码的两种表示，密文只有 `n-k` 位，短得多。

解码即“找伴随式的小重量原像”。基于码的签名（CFS、Wave、Durandal、LESS）都建立在这一步上；CTF 若出现“验证只检查伴随式相等”，关键看是否限制 `wt(e)` 与是否绑定消息——不校验重量就能任取 `e` 伪造。

### 结构攻击：GRS 与 Wieschebrink

GRS 码 `[n,k]` over `GF(q)`：`G` 的第 `i` 行是 `(v_j α_j^i)_j`。Sidelnikov-Shestakov：把 `G` 的行两两逐坐标相乘（Schur 积）得到 `G²`，当 `n` 足够大时 `rank(G²) = 2k-1`；这个秩异常就是结构指纹。

Google CTF 2024 crypto-mceliece 的 `square_dimension(G)` 正是该秩。Wieschebrink 攻击针对“GRS 的子码”：公钥经过 shorten/puncture 后仍是 GRS 子码，Schur 维数掉到 `2(k-a)+r-a-2` 这类带修正量的值，于是可先用穷举 puncture 找出随机列。

恢复 `α` 的套路（该题 solve.sage）：由 `M[0][i]/M[1][i]` 比值构造 `alpha[i] = c/(c-b)`，再用 2×2 比值递推 `alpha[i] = (A·alpha[q] - alpha[p])/(A-1)`。拿到 `α` 后 `codes.GeneralizedReedSolomonCode(alpha, k)` + `GRSBerlekampWelchDecoder` 解码，最后 `pubkey.solve_left(codeword)` 还原消息。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（线性码、RS 与 BCH、McEliece 的数学是否仍成立）｜L2 实现/库层（SageMath、`galois`、`reedsolo`、`commpy` 的版本与 API）｜L3 工具/环境层（Python 3.11–3.13、容器镜像、NumPy 与 SciPy 版本）｜L4 题型/出题层（码基题还有没有人出）；L1 全是代数，失效只发生在 L2 与 L3。
- **L1｜线性码与伴随式译码**：仍然成立。`s = H y^T` 与最小重量约束是定义，Prange 信息集译码的成功概率 `C(n-k,t)/C(n,t)` 也不变；`n = 60`、`t = 3` 只有 34220 种错误图样，直接枚举仍是首选，别一上来就上结构攻击。
- **L1｜RS 与 BCH 的 BM-Forney 流程**：仍然成立。`t = ⌊(n-k)/2⌋`、二元 BCH 的 `S_{2i} = S_i^2`、`g(x)` 整除 `x^n - 1` 这些关系与实现无关；Chien 搜根加 Forney 求错误值的三步在任何版本上都能照跑。
- **L2｜SageMath 10.x**：条件可用。10.0（2023-05）到 10.4（2024-07）的 `ReedSolomonCode` 与 `BCHCode` 接口稳定，但 10.4 起默认 Python 3.11 以上，老脚本的整数除法与 `print` 要改；容器里直接跑 `sagemath/sagemath:10.4` 比自建环境省事。
- **L2｜`galois` 0.4（2024）**：条件可用。纯 Python 的 `GF(2^m)` 与 `GF(p^m)` 实现能替代 Sage 做 BM 与 Forney，但域较大（`m = 13` 以上）时性能掉得厉害；McEliece 那类从 `GF(2^11)` 起步的参数题还是得回 Sage。
- **L1｜McEliece 与 Niederreiter 的标准化状态**：窗口收窄。NIST 在 2025-03-11 公布的第 4 轮结论（NIST IR 8545）里只标准化 HQC，Classic McEliece 是被"暂缓"而非入选；所以 CTF 里的 McEliece 全是教学参数或自造 GRS，Wieschebrink 2006 的结构攻击仍是主解。
- **L3｜`reedsolo` 与 `commpy` 的维护状态**：条件可用。`reedsolo` 1.7（2022-10）纯 Python、够用；`commpy` 的 Viterbi 多年未更新，Python 3.13 下要重装匹配的 SciPy 才能导入，卷积码题最好自己写二十行的 Viterbi。
- **L3｜NumPy 2 与老题解脚本**：窗口收窄。NumPy 2.0（2024-06）删掉了一批别名（`np.float_`、`np.int0` 之类），2019 年前后写的纠错码脚本会在导入阶段就抛 `AttributeError`；跑老 wp 前先 `pip install "numpy<2"` 或用独立虚拟环境隔离。
- **L4｜题型现状**：仍然成立。Google CTF 2024 的 crypto-mceliece 说明码基题还在出，但 2023 年后更多是"交织与 puncturing 之后的差错控制"和"结构攻击"，常规纠错译码题退化成第一层。
- **验证**：`sage -c "print(version())"` 或 `python -c "import galois; print(galois.__version__)"` 确认环境，再对题目给的 `H` 算一次 `H * y` 并与题面伴随式比对，不相等就说明码长或域参数取错了。

## 攻击链与解题流程

### Step 1：判型与取参数

`n=2^m-1` → BCH/Hamming；`n=q-1` 且有评价点 → RS；公钥 `k×n` 随机二元 → McEliece；密文长 `n-k` → Niederreiter。先把 `(n,k,t,q)` 写下来。

### Step 2：先按线性码硬解

小 `t` 直接枚举 `C(n,t)` 或跑 ISD；系统码形式下前 `k` 位就是消息。这一步常被跳过，但 `t=3, n=60` 只 34220 次，比推结构快。

### Step 3：结构判定

对公钥算 Schur 积秩：接近 `2k-1` → GRS 型；对 BCH/RS 看是否存在评价点或生成多项式。秩既不等于 `2k-1` 也不等于 `min(k(k+1)/2, n)` 时，八成做过 shortening/puncturing。

### Step 4：纠错 / 解码

GRS 用 `GRSBerlekampWelchDecoder`，BCH/RS 用 BM+Forney，卷积用 Viterbi，LDPC 用消元。解码目标是把 `y` 拉回最近码字 `c`。

### Step 5：取消息

`m = G.solve_left(c)`；非系统码要乘 `(G G^T)^{-1} G`。注意逆置换 `P^{-1}`、字节序与 padding。

### Step 6：失败回退

ISD 跑不动 → 换结构攻击；结构攻击维数不对 → 先补列（puncture/shorten 的逆操作）；补列仍不对 → 检查交织，去交织后重算秩；全都不行 → 看是不是 erasure 伪装成错误。

## 常见变体与绕过

- **交织（interleaving）**：错误按列重复，`H` 变块矩阵；按周期拆行后单独解。
- **级联码**：外码 RS + 内码卷积，先内后外，内层解完再喂外层。
- **puncturing / shortening**：公钥少列，Schur 公式要带 `a = max(2k+r-n, 0)` 修正，先穷举补回。
- **删除/插入错误**：不是替换错误，需 Levenshtein 对齐 + 动态规划，或把 `?` 当 erasure 再解。
- **非二元 RS（`GF(2^8)`）**：本原多项式约定 `0x11d` 与 `0x11b` 不同，选错全盘皆错。
- **QC-MD 变体**：`H` 为循环块，用多项式环消元，别直接上几千阶矩阵。
- **公钥被系统化**：`[I|A]` 形式下消息取前 `k` 位，但错误位置随列置换变化，要重算。

## 工具与脚本模板

```python
# 1. GF(2) 下解 H e = s，枚举重量 t
from itertools import combinations
import numpy as np
def syndrome_decode(H, s, t):
    n = H.shape[1]
    for idx in combinations(range(n), t):
        e = np.zeros(n, dtype=int); e[list(idx)] = 1
        if ((H @ e) % 2 == s).all():
            return e
    return None
```

```python
# 2. Sage：线性码最近码字
from sage.all import *
C = codes.LinearCode(matrix(GF(2), G))
D = codes.decoders.LinearCodeSyndromeDecoder(C, maximum_error_weight=t)
cw = D.decode_to_code(vector(GF(2), r))
m = G.solve_left(cw)
```

```python
# 3. GRS 结构判定：Schur 积维数
def square_dimension(G):
    rows = [G[i] for i in range(G.nrows())]
    prods = [rows[i].pairwise_product(rows[j])
             for i in range(len(rows)) for j in range(i, len(rows))]
    return matrix(prods).rank()
```

```python
# 4. RS 编码自检：确认评价点顺序与系数约定
q, n, k = 257, 255, 223
alpha = [pow(3, i, q) for i in range(n)]
coef = [0x66, 0x6c, 0x61, 0x67]          # 低次在前
ev = lambda x: sum(c * pow(x, i, q) for i, c in enumerate(coef)) % q
cw = [ev(a) for a in alpha]
# 对 cw 加 2 个错再走 BM/Forney，能还原 coef 说明约定正确
```

```bash
# 5. 工具速查
pip install galois reedsolo            # GF(2^m) 与 RS 编解码
sage -c "print(codes.GRSBerlekampWelchDecoder)"   # 确认 Sage 接口名
```

`reedsolo.RSCodec(nsym).decode(msg)` 直接纠 `⌊nsym/2⌋` 个错，但 `nsym` 是校验位个数，别和题面的 `t` 混用。

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 解出 `e` 但 `H e ≠ s` | 矩阵按 `n×(n-k)` 存 | 转置后再乘 |
| BM 结果 `deg Λ > t` | 伴随式个数不足 | 补到 `2t` 个 |
| RS 解码全乱码 | 评价点顺序与编码相反 | 反转 `α` 序列试一次 |
| Viterbi 路径全零 | 初态没固定为 0 | 固定初态、必要时约束终态 |
| McEliece 解密失败 | `wt(e) > t` | 确认题面的 `t` 是纠错数不是 `n-k` |
| Schur 秩恒为满秩 | 码不是 GRS 或 `n` 太小 | 回 ISD 路线 |

验证方式：自造 `c = mG` 并加 `t` 个错误，跑通全链再上真实数据；必须同时满足 `H @ c == 0` 与 `wt(e) == t`，只验一个很容易自欺。

## 进阶方向

- Information Set Decoding（Prange/Stern/Dumer/MMT）的实现与剪枝，理解参数真实成本。
- Goppa 码 Patterson 译码与 `GF(2^m)` 上平方根的计算。
- 码基签名的 Fiat-Shamir 结构与重量校验缺失攻击。
- GRS 的 `α` 恢复在高维下的替代算法（Möbius 变换、Schur 二次型）。
- 与格的交叉：`Z_q` 上的码、Lee 重量、BDD 归约，见 [lattice-crypto.md](lattice-crypto.md)。

## 参考来源

- [McEliece cryptosystem — Wikipedia](https://en.wikipedia.org/wiki/McEliece_cryptosystem) — 访问于 2026-11-29
- [Attacking and defending the McEliece cryptosystem (Bernstein-Lange-Peters, 2008)](https://eprint.iacr.org/2008/318) — 访问于 2026-11-29
- [Cryptanalysis of the Niederreiter scheme based on GRS subcodes (Wieschebrink, 2006)](https://eprint.iacr.org/2006/166) — 访问于 2026-11-29
- [Google CTF 2024 quals crypto-mceliece 题解与 solve.sage](https://github.com/google/google-ctf/tree/main/2024/quals/crypto-mceliece) — 访问于 2026-11-29
- [SageMath coding theory 文档](https://doc.sagemath.org/html/en/reference/coding/index.html) — 访问于 2026-11-29
- [reedsolo — PyPI](https://pypi.org/project/reedsolo/) — 访问于 2026-11-29
- [galois — 有限域与编码库](https://mhostetter.github.io/galois/latest/) — 访问于 2026-11-29
- [Berlekamp–Massey algorithm — Wikipedia](https://en.wikipedia.org/wiki/Berlekamp%E2%80%93Massey_algorithm) — 访问于 2026-11-29
