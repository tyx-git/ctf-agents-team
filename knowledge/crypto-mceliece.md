---
title: "CTF Crypto - 码密码：McEliece 与 Goppa 码"
categories: ["crypto"]
topics:
  - "McEliece 的 SGP 密钥变换与加解密"
  - "二元 Goppa 码的生成矩阵与校验矩阵"
  - "Niederreiter 变体与等价性"
  - "信息集解码的复杂度阶梯"
  - "小参数攻击与实现缺陷"
signals:
  - "题面给出 (n, k, t) 三元组，如 n=3488、k=2720、t=64"
  - "公钥是一个 k×n 的 0/1 矩阵，或按行 base64/hex 打包的长串"
  - "密文是长度 n 的比特向量，解密接口只返回消息或报错"
  - "出现 Goppa / support / g(x) / parity-check / syndrome 等词"
  - "出现 S、P、scramble、permutation 等密钥变换字段"
  - "参数明显偏小：n ≤ 100、t ≤ 10、m ≤ 6"
  - "出现 information set decoding / Stern / Prange 的提示或计时接口"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---
# CTF Crypto - 码密码：McEliece 与 Goppa 码

> **适用版本**：McEliece 1978 原始方案；二元 Goppa 码 `Γ(g(x), L)`，`deg g = t`、`L ⊂ GF(2^m)`；Classic McEliece 第 4 轮参数 `mceliece348864/460896/6688128/6960119/8192128`（及 `f` 快速密钥变体）；NIST PQC 标准化进程中的候选
> **最后更新**：2026-12-13
> **覆盖**：SGP 密钥变换与加解密、Goppa 码构造、Niederreiter 等价、ISD 复杂度、参数与安全级别、小参数与实现缺陷攻击
> **参考**：McEliece 1978、Classic McEliece 规范、NIST PQC、liboqs、SageMath coding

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

码密码的题面几乎一定会给矩阵或长度参数，识别成本低；难点在于判断"这题是让你解码，还是让你绕开解码"。

1. 看到 `(n, k, t)` 且 `k` 接近 `n`（`n-k = m*t`）、`t` 是 50–130 的量级 → 标准 McEliece 参数，攻击面在实现缺陷而非参数。
2. 看到公钥是 `k×n` 的 0/1 矩阵且前 `k` 列是单位阵 → **系统化形式** `[I_k | T]`，说明密钥已做行变换，原始 `G` 不可见。
3. 看到 `n ≤ 64`、`t ≤ 4` → 小参数题，直接枚举错误位置 `C(n,t)` 或用 ISD。
4. 看到密文长度等于 `n` 且汉明重量约 `t` → 这是错误向量 `e` 直接暴露的"弱加密"，先算 `wt(c)`。
5. 看到解密接口对"重量不合法"返回不同错误 → 解码 oracle，可逐位构造 `e`。
6. 看到 `t = 1` → Goppa 码退化为汉明码，校验矩阵每列非零，综合症直接定位错误位。
7. 看到 `m` 很小（`m ≤ 8`）→ `GF(2^m)` 可穷举，Goppa 多项式 `g(x)` 可暴力枚举。
8. 看到公钥里有大量重复列或零列 → 生成矩阵退化，`k` 名不副实，可直接解线性方程组。
9. 看到 `S` 是单位阵、`P` 是恒等置换（题面/源码泄漏）→ 公钥就是 Goppa 码的生成矩阵，用 `H` 直接解码。
10. 看到题目把 `g(x)` 的系数或 `L` 的片段写进元数据 → 重建 `H`，一步解码。

### 看到 X → 下一步做什么

| 观测 | 下一步动作 | 理由 |
| --- | --- | --- |
| `t = 1` | 用 `H` 的列定位错误 | 汉明码可唯一纠错 |
| `n ≤ 40` | 枚举 `C(n,t)` 个错误模式 | 组合数可承受 |
| `k` 接近 `n` | 解 `H e = s` 的低重量解 | `n-k` 小，方程少 |
| 公钥非系统化 | 先做高斯消元成 `[I|T]` | 统一表示再攻击 |
| 解密报错有差异 | 做 padding/重量 oracle | 逐位恢复 `e` |
| `g(x)` 泄漏 | 重建 `H`，`s = H c^T` | 直接解码 |
| `S`/`P` 泄漏 | 还原 `G`，用 Goppa 解码器 | 绕开公钥 |

### 补测清单（按序执行，命中即止）

1. 量 `wt(c)`：若接近 `t`，说明密文可能就是错误向量本身。
2. 检查公钥是否系统化：`G[:, :k] == I_k`。
3. 计算 `n - k` 与 `m*t`：相等说明是 Goppa 码的标准维数。
4. 试 `t = 1` 的快速解码（综合症找列）。
5. 用 `numpy`/Sage 对 `G` 求秩，确认 `rank == k`。
6. 搜索二进制/源码里的 `g(x)` 系数、`L` 或 `S`/`P`。

## 核心知识点

### 5.1 McEliece 加密结构

密钥生成：取二元 Goppa 码 `C`，生成矩阵 `G`（`k×n`），随机取可逆矩阵 `S`（`k×k`）与置换矩阵 `P`（`n×n`），公钥 `G' = S G P`，私钥 `(S, G, P)` 或等价的 `(g(x), L)`。

- 加密：`c = m G' + e`，`m ∈ GF(2)^k`，`e ∈ GF(2)^n` 且 `wt(e) = t`。
- 解密：先 `c P^{-1} = m S G + e P^{-1}`，`e P^{-1}` 仍是重量 `t` 的错误；用 Goppa 解码器纠错得到 `m S`；再乘 `S^{-1}` 得 `m`。
- `S` 的作用是打乱行空间，`P` 的作用是打乱列顺序；二者合起来让公钥看起来像随机线性码。
- 公钥通常以**系统化形式** `[I_k | T]` 发布，`T` 为 `k×(n-k)`，这样公钥只需存 `T`（Classic McEliece 的 pk 大小就是 `k(n-k)/8` 字节）。
- 安全性依赖"随机线性码的解码是 NP 难的"与"Goppa 码与随机码在多项式时间内不可区分"两个假设。
- 消息空间是 `GF(2)^k`，没有 padding，所以同一 `m` 每次加密结果不同（`e` 随机）。
- 若 `e` 被复用（同一 `e` 加密两条消息），`c1 + c2 = (m1 + m2) G'`，直接解线性方程组。
- `S` 必须可逆且随机；若 `S = I`，公钥就是 `G P`，码结构完全暴露。

### 5.2 Goppa 码与生成矩阵

二元 Goppa 码 `Γ(g(x), L)`：`L = (α_0, ..., α_{n-1})` 是 `GF(2^m)` 中互不相同的元素，`g(x)` 是 `GF(2^m)` 上 `t` 次多项式，且 `g(α_i) ≠ 0`。

- 校验矩阵（`t × n`，元素在 `GF(2^m)`）：`H_{i,j} = α_j^i / g(α_j)`，`i = 0..t-1`。
- 把每个 `GF(2^m)` 元素展开成 `m` 位，得到 `mt × n` 的二元矩阵 `H_bin`。
- 码 `C = { c ∈ GF(2)^n : H_bin c^T = 0 }`，维数 `k ≥ n - m t`，最小距离 `d ≥ 2t + 1`。
- 生成矩阵可由 `H_bin` 的零空间得到，也可以直接用 `g(x)` 与 `L` 构造。
- `n` 最大为 `2^m`（`L` 取遍 `GF(2^m)`），Classic McEliece 取 `n` 略小于 `2^m` 以避开 `g` 的根。
- 若 `g(x)` 在 `L` 中有根，该列无法定义，必须剔除，`n` 相应变小。
- `t = 1` 时 `H` 只有一行（展开成 `m` 行），即汉明码的校验矩阵，可纠 1 位错。
- 解码用 Patterson 算法（二元 Goppa 码的专用译码），复杂度 `O(n t)`。

```python
# 依赖: SageMath 9.x；构造二元 Goppa 码并验证参数
from sage.all import *

m, t = 3, 1
F = GF(2**m, 'a')
R = PolynomialRing(F, 'x'); x = R.gen()
g = x + F.gen()**3
L = [e for e in F if e != 0 and g(e) != 0]
n = len(L)
H = matrix(F, t, n, lambda i, j: L[j]**i / g(L[j]))
Hb = matrix(GF(2), m * t, n,
            lambda r, j: (F(H[r // m, j]).polynomial())[r % m])
C = codes.LinearCode.from_parity_check_matrix(Hb)   # 旧版: LinearCodeFromCheckMatrix
print("n,k,d =", C.length(), C.dimension(), C.minimum_distance())
```

- Sage 的 `codes.GoppaCode(g, L)` 可直接构造（若可用），否则手工拼 `H` 更可控。
- `H_bin` 的秩可能小于 `mt`，此时 `k = n - rank(H_bin)` 略大于 `n - mt`。
- 检查 `minimum_distance()` 是否 `≥ 2t+1`，可验证构造是否正确。

### 5.3 Niederreiter 变体与等价性

Niederreiter 用校验矩阵而非生成矩阵：

- 公钥 `H' = S H P`（`S` 为 `(n-k)×(n-k)` 可逆，`P` 为置换）。
- 加密：`c = H' e^T`，`e` 是重量 `t` 的向量；解密：解 `H' e^T = c` 得 `e`，再还原消息。
- 与 McEliece 在安全性上等价（有多项式时间的双向归约），但密文更短（`n-k` 位 vs `n` 位）。
- CTF 里若只给 `H'` 与 `c`，就是 Niederreiter：目标是求低重量解 `e`。
- 若给了 `S`、`P` 却"忘了"给 `H`，可从 `H' = S H P` 反推 `H = S^{-1} H' P^{-1}`，仍需 `S` 可逆。
- 系统化 `H'` 常写成 `[A | I_{n-k}]`，此时 `e` 的求解与 McEliece 的对偶问题同构。
- 若 `t` 大于码的纠错能力，解码会失败——这是 CTF 中"参数被改坏"的常见信号。

### 5.4 信息集解码（ISD）

ISD 是攻击码密码的通用框架：随机选 `k` 列作为"信息集"，若错误不落在其中，就能用线性代数解出消息。

- **Prange（1962）**：选 `k` 列，若这 `k` 列无错，解 `m` 后校验 `wt(e) = t`。成功率 `C(n-t, k)/C(n, k)`，复杂度约 `2^(t log2(n/t))`。
- **Stern（1989）**：把列分成两块，用碰撞找低重量组合，复杂度降到 `2^(0.5 t log n)` 量级。
- **MMT（2011）/ BJMM（2012）**：多层次碰撞与"生日"结构，进一步降指数；Classic McEliece 的安全评估以这些算法为准。
- 复杂度对参数极敏感：`n=3488, t=64` 的经典安全级约 `2^140`；`n=100, t=10` 只有 `2^20` 量级。
- ISD 只需要公钥 `G'`，不需要 `g(x)`，所以它是"黑盒攻击"。
- 实现 ISD 的关键是**列置换 + 高斯消元**的高效实现，`GF(2)` 上用位运算（`numpy` 的 `uint64`）能快 50 倍。
- CTF 中若 `n ≤ 200`、`t ≤ 12`，手写 Prange 加剪枝通常够用。

| 算法 | 年份 | 复杂度（指数部分） | 适用 |
| --- | --- | --- | --- |
| Prange | 1962 | `t·log(n/t)` | 小参数、教学 |
| Stern | 1989 | `0.5·t·log n` | 中等参数 |
| MMT | 2011 | 更低阶项 | 大参数评估 |
| BJMM | 2012 | 进一步降低 | Classic McEliece 安全裕度 |
| 现代变体 | 2016+ | 精细到具体比特 | 参数选择与标准化 |

### 5.5 参数与安全级别

Classic McEliece 第 4 轮参数（`m` 为扩域次数，`n = 2^m - 根数`，`k = n - m t`）：

| 参数集 | m | n | k | t | 公钥大小（约） | NIST 级别 |
| --- | --- | --- | --- | --- | --- | --- |
| mceliece348864 | 12 | 3488 | 2720 | 64 | 255 KiB | 1 |
| mceliece460896 | 13 | 4608 | 3360 | 96 | 512 KiB | 3 |
| mceliece6688128 | 13 | 6688 | 5024 | 128 | 1020 KiB | 5 |
| mceliece6960119 | 13 | 6960 | 5413 | 119 | 1022 KiB | 5 |
| mceliece8192128 | 13 | 8192 | 6528 | 128 | 1295 KiB | 5 |

- 公钥大小主体是系统化矩阵 `T`，约 `k(n-k)/8` 字节，验证：`3488` 组为 `2720×768/8 = 261120` B。
- `n-k` 不是 8 的倍数时（如 `6960119` 的 `1547` 位/行），实现会做 32 位对齐打包，实际字节数略大于该式。
- 安全裕度来自 ISD 的比特复杂度，而非"`t` 越大越安全"的单调关系。
- `m` 增大让 `n` 增大，但 `GF(2^m)` 运算变慢；密钥生成是主要瓶颈（`f` 变体用更快的密钥生成换更大公钥）。
- 参数被削弱（`n` 减半、`t` 减半）时，ISD 复杂度指数下降，CTF 常在此处设题。
- 若题目给了 `(n, k, t)` 但 `k != n - m*t`，说明码不是标准 Goppa 码，可能被截短（punctured）或扩展。

### 5.6 小参数攻击

- `t = 1`：综合症 `s = H c^T` 等于出错列；在 `H` 的列里查 `s` 即得位置。
- `t = 2`、`n ≤ 100`：列对的异或等于 `s`，用哈希表把 `O(n^2)` 降到 `O(n)`。
- `t` 小、`n` 大：拆成 `t/2 + t/2` 的 meet-in-the-middle，空间 `C(n, t/2)`。
- `n - k` 很小：`H` 的行数少，方程欠定，解空间大，可用线性代数直接找低重量解。
- 生成矩阵有重复列：`G'` 的秩小于 `k`，消息不唯一，任取一个解即可。
- `e` 的随机源弱：若 `e` 由 `random.getrandbits(n)` 生成后未筛重量，可能 `wt(e) != t`，解码器行为异常但可预测。
- 公钥未系统化且 `P = I`：`G' = S G`，行空间与 `G` 相同，用 `g(x)` 重建 `H` 后直接解码。

```python
# 依赖: SageMath；t=1 与 t=2 的快速解码（小参数 CTF 常用）
from sage.all import *

def decode_t1(H, s):
    # H 的列中找等于 s 的那一列
    for j in range(H.ncols()):
        if H.column(j) == s:
            return j
    return None

def decode_t2(H, s):
    from itertools import combinations
    cols = {tuple(H.column(j)): j for j in range(H.ncols())}
    for j in range(H.ncols()):
        need = tuple(s - H.column(j))
        if need in cols and cols[need] != j:
            return j, cols[need]
    return None
```

- `t=2` 的哈希表版本把 `O(n^2)` 降到 `O(n)`，`n=1000` 时从秒级降到毫秒级。
- 若 `H` 是 `GF(2^m)` 上的 `t×n` 矩阵，先展开成二元 `mt×n` 再做列比较。
- `t ≥ 3` 时改用 meet-in-the-middle：把 `t` 拆成 `1 + (t-1)`，对 `(t-1)` 元组建表。

### 5.7 实现缺陷

- **公钥非系统化**：`G'` 直接是 `S G P`，`S` 随机但未做行化简；对 `G'` 做高斯消元可恢复 `[I|T]`，不改变安全性，但若 `S` 也泄漏就直接崩。
- **`P` 复用**：同一 `P` 用于多条密文，`c_i P^{-1}` 的错误位置分布相同，可做统计攻击。
- **`e` 未校验重量**：加密时 `wt(e) != t`，解密器可能返回错误结果而不报错，形成 oracle。
- **解码失败信息泄露**：`decoding failed` 与 `invalid ciphertext` 分开返回，可用来判断猜测的 `e` 是否正确。
- **`g(x)` 低次**：`deg g < t` 时码的纠错能力下降，`H` 的秩变小，可直接解方程。
- **`L` 含重复元素**：`H` 出现相同列，码的维数上升，`k` 与实际不符。
- **随机数固定**：`e` 由固定 seed 生成，重放可复现，`c1 + c2` 消去 `e`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 算法层（McEliece/Niederreiter 的等价性、Goppa 码参数与 Patterson 译码是否成立）｜L2 实现/库层（Classic McEliece 参数集、liboqs、SageMath coding 的接口）｜L3 工具/环境层（公钥体积、附件限额、GF(2^m) 运算速度）｜L4 题型/出题层（小参数硬解、实现缺陷、ISD 计时题的比例）；码的数学部分二十年没动，标准与工具链才是变量。
- **L1｜SGP 变换与 McEliece/Niederreiter 等价**：仍然成立。`G'=SGP`、`H'=SHP` 的公钥形态与两者的多项式时间归约未变，2023 年后的 CTF 仍先做高斯消元化到 `[I_k|T]` 再谈攻击；`S` 或 `P` 泄露时直接还原 `G`，不必碰 ISD。
- **L1｜二元 Goppa 码与 Patterson 译码**：仍然成立。`H_{i,j}=α_j^i/g(α_j)` 的构造、`d≥2t+1` 的界与 `O(n t)` 的 Patterson 译码都没变；正文里 `t=1` 退化成汉明码、`m≤8` 可穷举 `g(x)` 的判据仍可直接用。
- **L2｜Classic McEliece 第 4 轮参数集**：条件可用。`mceliece348864/460896/6688128/6960119/8192128` 仍是事实标准，但未进入 2024-08 定稿的 FIPS 203/204/205；比赛里遇到这些 `(n,k,t)` 应视为“标准参数”，攻击面在实现而非参数。
- **L2｜liboqs 的实现可用性**：条件可用。liboqs 0.10（2024）仍随仓库提供 `mceliece348864` 等 KEM，可用来对拍加解密；但发行版打包常裁剪算法集，脚本开头先 `oqs.get_enabled_kem_mechanisms()` 确认，别假设系统一定带。
- **L2｜SageMath 10.x 的 coding 接口**：窗口收窄。`codes.LinearCode.from_parity_check_matrix` 仍是入口，正文提到的旧名 `LinearCodeFromCheckMatrix` 已不可用；`codes.GoppaCode(g,L)` 若在当前版本不可用，就按正文手拼 `H_bin` 再求零空间。
- **L3｜公钥体积与附件限额**：窗口收窄。3488 组公钥约 255 KiB、8192128 组约 1.3 MiB，base64 打包再涨三分之一；2024 年后多数比赛附件限 10–20 MiB，解析前先用 `k(n-k)/8` 估算长度，能提前发现布局错误。
- **L3｜GF(2^m) 与小 m 穷举**：条件可用。`m≤8` 时 `GF(2^m)` 可枚举、`g(x)` 能暴力找根，但 SageMath 构造大扩域很慢；2023 年后的题更常把 `m` 压到 3–6，直接手算或 numpy 位运算比调 Sage 更快。
- **L4｜小参数 ISD 题**：仍然成立。`n≤200、t≤12` 时手写 Prange 加剪枝仍够用，正文第 5.4 节的复杂度阶梯没有被新算法推翻；2023 年后纯 ISD 题变少，更多是“参数被改坏”或“解码 oracle”。
- **L4｜按标准参数硬打**：已失效。`n=3488、t=64` 的经典安全级仍在 2^140 量级，任何比赛时限内都打不动；看到标准参数应立刻转实现缺陷或密钥泄露，调 ISD 参数只会浪费时间。
- **L4｜实现缺陷题**：仍然成立。公钥未系统化、`P` 复用、`e` 未校验重量、解码错误信息可区分，这几类仍是 2023–2025 的主力；正文第 5.7 节的清单比任何参数攻击都更常命中。
- **验证**：先 `python -c "import oqs;print('mceliece348864' in oqs.get_enabled_kem_mechanisms())"` 确认实现存在，再用 SageMath 检查 `n-k==m*t` 与 `rank(H_bin)`（或 `k=n-rank`）；两条都过才说明拿到的是标准 Goppa 码，否则按截短或扩展码处理。

## 攻击链与解题流程

### Step 1：解析参数与公钥形态

**目的**：确定 `(n, k, t)`、公钥是否系统化、密文长度与重量，决定是"解码"还是"线性代数"。
**命令**：
```bash
python3 - <<'PY'
import re, pathlib
src = pathlib.Path("chall.py").read_text()
print(re.findall(r"\(?\s*(n|k|t|m)\s*=\s*\d+", src)[:12])
c = int(open("c.txt").read().strip(), 2)
print("ct bits", c.bit_length(), "wt", bin(c).count("1"))
PY
```
**失败分支**：公钥是 base64/hex 打包时，先 `base64 -d` 再按 `k` 行、`(n-k)/8` 字节切分；若长度对不上，试 `n` 位补齐与行优先/列优先两种布局。

### Step 2：检查是否系统化并求秩

**目的**：把公钥化到 `[I_k | T]`，同时确认 `rank(G') == k`。
**命令**：
```bash
sage -python -c "
from sage.all import *
G = matrix(GF(2), [[int(b) for b in l.strip()] for l in open('G.txt')])
print('rank', G.rank(), 'shape', G.nrows(), G.ncols())
print('systematic?', G[:, :G.nrows()] == identity_matrix(GF(2), G.nrows()))"
```
**失败分支**：`rank < k` 时说明有重复列或零列，直接取行空间的基，把消息维度降到 `rank`；系统化失败时用 `G.echelon_form()` 手动化，注意列置换要同步记录。

### Step 3：求综合症并解低重量方程

**目的**：把"解码"变成"求 `H e^T = s` 且 `wt(e) = t`"。
**命令**：
```bash
sage -python - <<'PY'
from sage.all import *
# H 由公钥的对偶空间给出，或由 g(x), L 重建
H = matrix(GF(2), ...)
c = vector(GF(2), [...])
s = H * c
print("syndrome weight", s.hamming_weight())
PY
```
**失败分支**：`H` 不可得时用 `G'` 的零空间构造 `H`（`G'.right_kernel_matrix()`）；若 `t` 太大无法枚举，转 ISD（Step 4）。

### Step 4：按参数选解码器（暴力/ISD/Patterson）

**目的**：在 `C(n,t)`、ISD 与结构化解码之间选成本最低的路线。
**命令**：
```bash
python3 -c "
from math import comb
for n,t in [(100,4),(200,8),(3488,64)]:
    print(n,t,'C(n,t)=2^%.1f'%(comb(n,t).bit_length()))"
```
**失败分支**：`C(n,t)` 超过 `2^40` 时放弃枚举，改用 Prange（随机信息集 + 高斯消元）；若题目给了 `g(x)`/`L`，直接用 Patterson 或 Sage 的 `decode_to_code`，不要走 ISD。

### Step 5：还原消息并验证

**目的**：确认求出的 `e` 使 `c + e` 落在码空间，且 `m = (c+e)` 的信息位正确。
**命令**：
```bash
sage -python - <<'PY'
from sage.all import *
# 校验：H*(c+e) == 0 且 wt(e) == t
assert (H * (c + e)).is_zero() and e.hamming_weight() == t
m = (c + e)[:k]          # 系统化形式下前 k 位即消息
print(bytes(int("".join(map(str, m[i:i+8])), 2) for i in range(0, k, 8)))
PY
```
**失败分支**：`H(c+e) != 0` 说明 `e` 求错（重量对但位置不对），回到 Step 4 换算法；`m` 解出乱码时检查比特序（MSB/LSB）与 `S` 是否被算反（应先 `S^{-1}` 再取消息）。

## 常见变体与绕过

- **t=1 汉明码**：Goppa 码退化；判据是 `H` 展开后每列非零且 `d=3`。
- **t=2 列对碰撞**：`s = h_i + h_j`；判据是哈希表能在 `O(n)` 内找到列对。
- **系统化公钥**：`G' = [I|T]`；判据是前 `k` 列为单位阵。
- **非系统化 + P=I**：`G' = S G`；判据是对 `G'` 消元后行空间与 `G` 一致。
- **Niederreiter 形式**：只给 `H'` 与 `c`；判据是密文长度 `n-k` 而非 `n`。
- **截短码（punctured）**：`n` 比 `2^m` 小很多；判据是 `k != n - m*t`。
- **e 复用**：两条密文 `c1+c2 = (m1+m2)G'`；判据是 `c1+c2` 落在 `G'` 的行空间。
- **解码 oracle**：失败信息可区分；判据是不同 `c` 返回不同错误串/耗时。
- **S 泄漏**：题面给了 `S`；判据是 `S*G` 能复现公钥。
- **低次 g(x)**：`deg g < t`；判据是 `H` 的秩小于 `m*t`。

## 工具与脚本模板

| 工具 / 命令 | 用途与关键参数 |
| --- | --- |
| `codes.GoppaCode(g, L)`（Sage） | 直接构造 Goppa 码，`g` 为多项式、`L` 为支撑 |
| `codes.LinearCode.from_parity_check_matrix(H)` | 由 `H` 建码，`H` 可为 `GF(2)` 或 `GF(2^m)` 展开 |
| `G.right_kernel_matrix()` | 由生成矩阵求校验矩阵 |
| `G.echelon_form()` | 系统化，配合列置换记录 `P` |
| `C.decode_to_code(c)` | Sage 内置译码，小参数可直接用 |
| `galois`（Python 包） | `GF(2**m)` 运算，脱离 Sage 环境复现 |
| `numpy`（`uint64`） | 位矩阵高斯消元，比纯 Python 快 50× |
| `liboqs` | Classic McEliece 参考实现，生成测试向量对照 |
| `PQClean` | 干净的 C 实现，读 `crypto_kem/mceliece*/` 的打包格式 |
| `classic.mceliece.org` 的参考代码 | 官方 `mceliece*/` 参数与 KAT |
| `Magma`（商业） | `GoppaCode`、`Decode`，工业级译码器 |
| `itertools.combinations` | 小 `t` 的错误位置枚举 |

```python
# 依赖: SageMath 9.x；最小可跑的 Goppa 码加密 + 综合症解码（玩具参数）
from sage.all import *
from itertools import combinations

m, t, k_dim = 3, 2, None
F = GF(2**m, 'a')
R = PolynomialRing(F, 'x'); x = R.gen()
g = x**2 + x + F.gen()               # 需保证 g 在 L 上无根
L = [e for e in F if e != 0 and g(e) != 0]
n = len(L)
H = matrix(F, t, n, lambda i, j: L[j]**i / g(L[j]))
Hb = matrix(GF(2), m * t, n,
            lambda r, j: (F(H[r // m, j]).polynomial())[r % m])
C = codes.LinearCode.from_parity_check_matrix(Hb)
G = C.generator_matrix()
k_dim = G.nrows()

msg = vector(GF(2), [1] * k_dim)
e = vector(GF(2), [0] * n); e[0] = 1; e[1] = 1     # 重量 t=2
c = msg * G + e
s = Hb * c

for pos in combinations(range(n), t):               # 暴力找错误位置
    cand = vector(GF(2), [0] * n)
    for p in pos: cand[p] = 1
    if Hb * cand == s:
        print("error at", pos, "msg ok:", (c + cand) == msg * G)
        break
```

- 玩具参数下 `C(n,t)` 很小，可直接枚举；真实参数要换 Prange/ISD。
- 若 `g` 在 `L` 上有根，`H` 构造会除零，需先剔除该元素。
- Sage 的 `C.decode_to_code` 对 Goppa 码会用 Patterson，参数合法时比 ISD 快得多。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 综合症算出来是 0 | `c` 本来就是合法码字（`e` 被消掉） | 检查密文是否被截断或 `e` 未加 |
| 枚举出的 `e` 重量对但校验不过 | 比特序（MSB/LSB）或列序不同 | 用 `H` 的列与 `s` 逐位对齐 |
| `k` 与 `n - m*t` 不等 | 码被截短/扩展，或有重复列 | 用 `rank(H)` 重算真实维数 |
| 解出的消息是乱码 | 忘了乘 `S^{-1}` 或取了错误的 `k` 位 | 系统化形式下消息在信息位 |
| `H` 构造报除零 | `g(α_j) = 0` | 从 `L` 中剔除该元素，`n` 减 1 |
| ISD 跑不出结果 | 参数被低估（`n` 大、`t` 大） | 先算 `C(n,t)` 的比特数，超 `2^40` 换路线 |
| 公钥行数不是 `k` | 打包时按字节而非按位 | 用 `n/8` 字节/行重新切分 |

- 验证：只有当 `H(c + e) = 0` 且 `wt(e) = t`，才算解出合法错误向量。
- 验证：只有当 `(c + e)` 的前 `k` 位（系统化下）能还原出可读消息，才算 `m` 正确。
- 验证：只有当 `g(α_j) != 0` 对所有 `j` 成立，才算 Goppa 码构造合法。
- 验证：只有当 `rank(G') == k` 且 `k = n - rank(H_bin)`，才算参数自洽。
- 验证：只有当 `C(n,t)` 的比特数小于可用算力预算，才算暴力枚举可行。

## 进阶方向

1. 实现 Prange 与 Stern 两版 ISD，在同一 `(n,k,t)` 下比较实测时间，验证指数差距。
2. 用 Sage 复现 Patterson 译码，对比 `decode_to_code` 的结果，理解 Goppa 码的结构化解码。
3. 构造 `P` 复用的两条密文，设计统计攻击恢复错误位置分布。
4. 研究 `n = 2^m` 与 `n < 2^m` 两种支撑选择对最小距离的影响。
5. 分析 `f` 变体（快速密钥生成）为什么公钥更大，量化 `S` 的稀疏性代价。
6. 用 `liboqs` 的 KAT 验证自实现的打包格式，排查字节序问题。
7. 研究量子环境下 ISD 的加速（Grover），估算安全级别的变化。

## 参考来源

- McEliece, "A Public-Key Cryptosystem Based on Algebraic Coding Theory", DSN Progress Report 1978（访问于 2026-12-13）
- Classic McEliece 官方站点（规范、参数、参考实现）：https://classic.mceliece.org/ （访问于 2026-12-13）
- NIST Post-Quantum Cryptography 项目页：https://csrc.nist.gov/projects/post-quantum-cryptography （访问于 2026-12-13）
- Wikipedia, "McEliece cryptosystem"：https://en.wikipedia.org/wiki/McEliece_cryptosystem （访问于 2026-12-13）
- Wikipedia, "Goppa code"：https://en.wikipedia.org/wiki/Goppa_code （访问于 2026-12-13）
- liboqs（Open Quantum Safe 的算法集合，含 Classic McEliece）：https://github.com/open-quantum-safe/liboqs （访问于 2026-12-13）
- PQClean（干净的 C 实现与 KAT）：https://github.com/PQClean/PQClean （访问于 2026-12-13）
- SageMath 编码理论文档：https://doc.sagemath.org/html/en/reference/coding/index.html （访问于 2026-12-13）
- Prange, "The use of information sets in decoding cyclic codes", IRE Transactions 1962（访问于 2026-12-13）
