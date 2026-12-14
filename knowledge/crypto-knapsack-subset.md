---
title: "CTF Crypto - 背包与子集和问题"
categories: ["crypto"]
topics:
  - "knapsack"
  - "subset sum"
  - "Merkle-Hellman"
  - "low-density attack"
  - "LLL"
  - "MITM"
signals:
  - "题面给出一串大整数公钥 a_i 与一个目标整数 s"
  - "要求输出 0/1 向量 x 使 sum(a_i * x_i) == s"
  - "len(a) 与 max(a_i) 的比特长度接近（低密度）"
  - "s 与 sum(a)/2 同一数量级"
  - "出现 Merkle-Hellman、knapsack、superincreasing 字样或参数 w、q"
  - "附件只有 pubkey.txt 与 ciphertext.txt，无 RSA/ECC 结构"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - 背包与子集和问题

> **适用版本**：SageMath 10.x、fpylll 0.6.x、z3 4.13.x、Python 3.11+（小版本需实测）
> **最后更新**：2026-12-08
> **覆盖**：子集和识别、超递增与 Merkle–Hellman、Shamir 攻击、低密度格攻击、MITM、带模/有界/多重变体
> **参考**：Lagarias–Odlyzko 1985、Shamir 1982、Coster 等 1992

**与既有文章的分工**：`crypto-pq-advanced.md` 只用约 5 行把背包列为「被格攻击淘汰的后量子候选」，`lattice-crypto.md` 仅有「低密度背包攻击」一小节讲基构造；本文不复述 LLL 原理与 BKZ 基础，专攻「从题面识别 → 选哪条攻击路线 → 如何实现与判错」。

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

背包题面极朴素：一个整数列表、一个目标整数、一句「求选哪些」。真正的 triage 是量三个量。

**量 1：规模 n 与比特长 B。** 记 `n = len(a)`、`B = max(a).bit_length()`、密度 `d = n / B`。`n < 40` 且 `B < 40` 直接 DFS 或 MITM，不要上格；`n ≈ B`（`d ≈ 1`）是密码学背包，多半有 Merkle–Hellman 结构或需 Shamir；`n > 2B` 密度极低，格攻击几乎必成；`n > 100` 且无额外参数时先怀疑题面漏了 `q`/`w`。

**量 2：`s` 与 `sum(a)` 的关系。** `s ≈ sum(a)/2` 说明解平衡（约一半物品被选），天然适合 MITM 与格攻击；`s ≪ sum(a)` 说明解稀疏，格的 `x_i ∈ {0,1}` 判定更干净。

**量 3：模数痕迹。** 若 `s < max(a_i)`，一定取了模，题目漏写 `mod q`，去附件找 `q`、`w`、`n`（Merkle–Hellman 里的 `n` 常指物品数，别与模数混淆）。

**Triage 决策（按序命中即停）**

1. 序列严格超递增（`a_i > sum(a[:i])`）→ 贪心，O(n)。
2. 给了 `q` 与 `w`，或给了私钥序列 → 直接解密。
3. 无 `q`/`w` 但 `n ≈ B` 且 `s` 像模运算结果 → Shamir 枚举 `q`。
4. `d < 0.94` → 低密度 LLL。
5. 格打不出、解不唯一、有额外约束，且 `n ≤ 60` → MITM；`n ≤ 100` 带约束 → z3 / CP-SAT。

**常被忽略的信号**：公钥相邻项比值近似常数，说明原始超递增序列被同一个 `w` 乘过（比值不变），这是 Merkle–Hellman 的指纹，直接走 Shamir。

## 核心知识点

### 1. 问题定义与可解性

给定公钥 `a_0..a_{n-1}` 与目标 `s`，求 `x_i ∈ {0,1}` 使 `Σ a_i x_i = s`。这是 NP 完全的 subset sum；难易完全由密度决定：`d = n / log2(max a_i)` 越小，格越容易；`d → 1` 时退化为指数级搜索。判定「这题能不能格」比写代码更重要，阈值见第 8 小节。

### 2. 超递增序列与贪心

定义：`a_i > Σ_{j<i} a_j`（严格大于）。性质：表示唯一，贪心从大到小必得解——若 `s ≥ a_i` 则 `a_i` 必选，否则剩项总和不够。

```python
def greedy(a, s):
    a = sorted(a); x = [0] * len(a)
    for i in range(len(a) - 1, -1, -1):
        if s >= a[i]:
            s -= a[i]; x[i] = 1
    return x if s == 0 else None   # s != 0 表示并非超递增或取了模
```

失败分支：`None` 时不要怀疑代码，转 Shamir 或格。

### 3. Merkle–Hellman 体制

参数：超递增私钥 `b`；模数 `q > Σ b_i`（必须严格大于总和，否则解密不唯一）；乘数 `w` 满足 `gcd(w,q)=1`；公钥 `a_i = w·b_i mod q`。加密 `s = Σ a_i x_i mod q`；解密先算 `s' = w^{-1}s mod q`，因 `Σ b_i x_i < q` 取模是恒等，再贪心。

```python
def mh_decrypt(a, s, q, w):
    t = (pow(w, -1, q) * s) % q
    return greedy(a, t)
```

若出题人把 `q` 取得略小于总和，解密会得到「错误但看似合理」的 0/1 向量，必须回代 `sum(a_i x_i) % q == s` 才能发现。

### 4. Shamir 攻击：已知参数与未知参数

**已知 `q`、`w`**：`b_i = a_i·w^{-1} mod q`，排序后检查超递增即可。判别式必须两条同时成立：`b` 严格超递增，且 `sum(b) < q`——只满足前者说明 `q` 猜错。

**未知 `q`、`w`**：Shamir 1982 的结论是「知道 `q` 即可多项式时间恢复 `w`」，而 `q` 可枚举，因 `max(a_i) < q < 2·max(a_i)`。对固定 `q` 构造 `n+1` 维格：前 `n` 行为 `e_i` 且末列放 `a_i`，最后一行为全 0 且末列放 `q`。格中向量形如 `(x_0..x_{n-1}, Σa_i x_i + kq)`；LLL 约化后短向量的末维即候选 `w`，前 `n` 维是 `w·b_i/q` 的小量。逐行取末维当 `w`，反算并验证超递增。

```python
def shamir(a, q, delta=0.99):
    n = len(a); M = Matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1; M[i, n] = a[i]
    M[n, n] = q
    for row in M.LLL(delta=delta).rows():
        w = abs(row[n])
        if w in (0, 1) or gcd(w, q) != 1:
            continue
        winv = pow(w, -1, q); b = sorted(ai * winv % q for ai in a)
        if all(b[i] > sum(b[:i]) for i in range(1, n)) and sum(b) < q:
            return w, b
    return None
```

复杂度瓶颈在枚举 `q`：候选约 `max(a_i)` 个，60 位以上不可穷举。实战靠三条捷径——附件泄露 `q` 位长；`q` 略大于 `sum(b)` 时用 `sum(a)/w` 反推；`n ≤ 40` 时分块枚举。每轮一次 LLL 为 `O(n^4 log B)` 量级。

### 5. 低密度格攻击（Lagarias–Odlyzko 1985）

`d < 0.9408` 时格中几乎必然存在对应解的短向量。经典构造（`n+1` 维）：对角放 `1`，末列放 `-a_i`，最后一行前 `n` 列放 `1`、末列放 `-s`；或用缩放 `N` 改善数值条件。

```python
def low_density(a, s, N=1):
    n = len(a); M = Matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1; M[i, n] = N * a[i]
    for j in range(n):
        M[n, j] = 1
    M[n, n] = N * s
    for row in M.LLL(delta=0.99).rows():
        xs = list(row[:n])
        if all(v in (0, 1) for v in xs) and sum(a[j]*xs[j] for j in range(n)) == s:
            return xs
        vals = set(xs)
        if len(vals) == 2:                     # 偏移形态 {lo, hi}
            lo, hi = min(vals), max(vals)
            c = [(v - lo) // (hi - lo) for v in xs]
            if all(v in (0, 1) for v in c) and sum(a[j]*c[j] for j in range(n)) == s:
                return c
    return None
```

**解的形态判定**（最易误判处）：前 `n` 维全 `0/1` 且和为 `s` → 命中；只取 `{lo,hi}` → 做 `(v-lo)/(hi-lo)` 仿射还原；出现 `{0,1,-1}` → 基向量符号写反，取绝对值重试；整行为 0 或是基向量本身 → 无效，换下一行。

**参数取舍**：`delta=0.99` 是速度/质量折中，`0.999` 质量更好但慢 2–5 倍，`n > 80` 先用 `0.99` 试一发；失败时把 `N` 提到 `2^(B-n)` 改善数值条件。`eta` 只在 BKZ 中有意义，LLL 不必设。密度实测：`d < 0.90` 基本一次成功；`0.90–0.94` 需调 `N` 或 BKZ-20/30；`d ≥ 0.95` 且无结构时格不现实。

### 6. 中间相遇与 Schroeppel–Shamir

按 `n/2` 拆分，枚举两半子集和，哈希左半后扫右半找 `s - s_right`，时间与空间均 `O(2^{n/2})`。

```python
def mitm(a, s):
    h = len(a) // 2
    def enum(arr):
        out = {0: 0}
        for i, v in enumerate(arr):
            out.update({k + v: m | (1 << i) for k, m in list(out.items())})
        return out
    L, R = enum(a[:h]), enum(a[h:])
    for sr, mr in R.items():
        if s - sr in L:
            ml = L[s - sr]
            return [(ml >> i) & 1 for i in range(h)] + [(mr >> i) & 1 for i in range(len(a) - h)]
    return None
```

`n = 60` 时两侧各 `2^30 ≈ 1.07e9` 项，Python dict 每项约 100 字节，需 100 GB 级，必爆。Python 可行边界是单侧 `≤ 2^24`（`n ≤ 48`）。应对：一侧再折半改排序数组 + 双指针，空间降到 `2^{n/4}`；或用 Schroeppel–Shamir——四个 `2^{n/4}` 列表做堆式归并，时间 `O(2^{n/2})`、空间 `O(2^{n/4})`，实现复杂但 `n = 60` 可行。

### 7. 变体：带模、有界、多重

**带模背包** `s = Σ a_i x_i mod m`：`m` 未给出时解不唯一，格攻击验证要改成 `% m` 比较；若 `s < max(a)` 而 `m` 未知，先假设 `m > sum(a)`（退化为普通背包），失败再枚举「略大于 `max(a)` 的素数」。

**有界背包** `x_i ∈ [0,k]`：直接 LLL 会解出负数，正确做法是把 `a_i` 复制 `k` 份转成标准 0/1 背包，`n` 变 `n·k`，密度随之升高可能越过 0.94 阈值，此时优先 z3。

**多重背包**每物品有份数上限 `c_i`：同上展开；**分组背包**每组至多选一个：加约束 `Σ_{i∈G} x_i ≤ 1`，格攻击无法表达，直接 CP-SAT。

### 8. 阈值速查

一句话总结路线：超递增→贪心；有 `q`/`w`→直接解密；`n ≈ B` 无参数→Shamir；`d < 0.90`→LLL 一次过；`0.90–0.94`→LLL 调 `N` 或 BKZ-20/30；`d ≥ 0.95` 且 `n ≤ 48`→MITM；带额外约束→z3（必设 timeout）。这六档覆盖了 CTF 中九成背包题，选错档比写错代码更常见。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 算法层（子集和的困难性与密度阈值是否变化）｜L2 实现/库层（SageMath、fpylll、z3、CP-SAT 的具体版本行为）｜L3 工具/环境层（Python 大整数、CTF 容器内存与时限）｜L4 题型/出题层（纯背包、Merkle–Hellman、带约束混合题的比例）；格攻击失效最慢，环境与出题风向变得最快。
- **L1｜低密度阈值 d<0.9408**：仍然成立。这是 Lagarias–Odlyzko 1985 的渐近结论，2023 年后没有任何版本改动它；但 `d=n/log2(max a)` 要先统一单位，把十进制位数当比特长会把 0.94 判成 0.5 而白跑 LLL。
- **L1｜Merkle–Hellman 与 Shamir 攻击**：仅历史题。该体制 1982 年就被 Shamir 攻破，现实中不再部署；CTF 里仍按正文第 4 节枚举 `q∈(max(a),2·max(a))`，但 2023 年后更常见的是只给公钥与密文、把 `q` 藏在附件位长里。
- **L2｜SageMath 10.4 的 Matrix.LLL 与 fpylll 0.6**：仍然成立。SageMath 10.x 仍以 fplll 为后端，`delta=0.99` 合法、`BKZ(block_size=30)` 接口未变，正文的 `low_density` 构造可直接跑；只有 `delta` 逼近 1 时耗时才会明显上升。
- **L2｜z3 4.13 的 0/1 约束求解**：条件可用。`Int` 加 `Or(x==0,x==1)` 在 n≤100 且有额外约束时仍能出解，但必须 `set("timeout", 60000)`；纯无约束背包交给 z3 通常比 LLL 慢几个数量级，别把它当首选。
- **L2｜Python 的 pow(w,-1,q) 模逆**：仍然成立。3.8 起支持三参数 `pow`，Python 3.13（2024-10）仍可用，正文 Shamir 脚本不必退回 `gmpy2.invert`；只有题目环境是 3.7 及更早时才需要改。
- **L2｜OR-Tools CP-SAT 处理分组与多重背包**：条件可用。格攻击表达不了 `Σ_{i∈G} x_i ≤ 1` 这类约束，正文第 7 节的做法要换成 CP-SAT；它在 2024–2025 的 9.x 版本里仍是这类题最稳的兜底，但同样要设时限。
- **L3｜MITM 的内存边界**：窗口收窄。n=48 单侧 2^24 个 Python dict 项已接近现实上限，2024 年后 CTF 容器常见 2–4 GB 内存，n=60 的经典 MITM 必定 OOM；要么用 Schroeppel–Shamir 把空间降到 2^(n/4)，要么直接换 z3。
- **L3｜SageMath 与系统 Python 的包隔离**：条件可用。比赛镜像里的 `sage` 自带解释器，系统 `pip install z3-solver` 装不到 Sage 环境里；写脚本前先 `sage -c "import z3"` 探测，否则正文 Step 6 的兜底代码在 sage 下会 ImportError。
- **L4｜纯低密度背包送分题**：窗口收窄。2023 年后出题人普遍把 `n` 推到 100 以上或把 `d` 压到 0.95 附近，让一次 LLL 不再稳定成功；现在更常见的是“背包 + 模数/分组/已知位”的混合题，先按密度选路线比调 `delta` 更重要。
- **L4｜超递增贪心题**：仍然成立。给私钥序列或严格超递增公钥的题仍是入门位，2024 年后依然出现；判据是 `a_i > Σ_{j<i} a_j` 且 `s ≤ Σa_i`，命中就 O(n) 结束，不要上格。
- **验证**：`sage -c "print(matrix(ZZ,[[1,2],[3,4]]).LLL())"` 确认 LLL 可用，`python -c "import z3;print(z3.get_version_string())"` 确认 z3 版本；再对本题算 `d=n/max(a).bit_length()`，d<0.94 才走格，0.90–0.94 先调 `N` 或 BKZ-30 再决定。

## 攻击链与解题流程

### Step 1：数据规整与量纲计算

**目的**：把附件读成 `a` 与 `s`，算出 `n`、`B`、`d`、`sum(a)`，决定路线。
**命令**：

```python
a = [int(x) for x in open("pubkey.txt").read().split()]
s = int(open("ciphertext.txt").read().strip())
n, B = len(a), max(a).bit_length()
print(n, B, n / B, s, sum(a), s / sum(a))
```

**失败分支**：若为多行矩阵，说明是多重/分组背包，先 reshape；若 `s > sum(a)` 且无模数说明，检查是否把十六进制串当十进制读了。

### Step 2：结构判别

**目的**：确认是否超递增、是否 Merkle–Hellman 公钥。
**命令**：

```python
print(all(a[i] > sum(a[:i]) for i in range(1, n)), sorted(a) == a)
print([round(a[i+1] / a[i], 3) for i in range(min(n - 1, 6))])   # 比值恒定即 MH 指纹
```

**失败分支**：超递增为真但 `s > sum(a)`，说明取了模，回到 Step 1 找 `q`；超递增为假但比值近似常数，直接进 Step 4。

### Step 3：直接解

**目的**：最低成本拿 flag。
**命令**：

```python
x = greedy(a, s) if s <= sum(a) else None
print(x and sum(sorted(a)[i] * x[i] for i in range(n)) == s)
```

**失败分支**：返回 `None` 或验证不符，不要硬调参数，进 Step 4。

### Step 4：Shamir 枚举 q

**目的**：在 `max(a) < q < 2·max(a)` 内找使私钥超递增的 `q`。
**命令**：

```python
for q in range(max(a) + 1, 2 * max(a)):
    r = shamir(a, q)
    if r:
        print("q =", q, "w =", r[0]); break
```

**失败分支**：全区间无果说明 `q` 超出该区间（找附件里的位长提示），或本题不是 Merkle–Hellman，进 Step 5。

### Step 5：低密度格攻击

**目的**：`d < 0.94` 时直接恢复 0/1 向量。
**命令**：

```python
xs = low_density(a, s) or low_density(a, s, N=1 << max(0, B - n))
print(xs and sum(ai * xi for ai, xi in zip(a, xs)) == s)
```

**失败分支**：两次 `N` 都失败，`delta` 提到 `0.999` 再跑；仍失败用 `M.BKZ(block_size=30)`；`d` 已近 0.95 就别耗时间，进 Step 6。

### Step 6：MITM / 约束求解兜底

**目的**：格失效时用指数级但确定的方法。
**命令**：

```python
xs = mitm(a, s)
if xs is None:
    from z3 import Int, Or, Solver, Sum, sat
    X = [Int(f"x{i}") for i in range(n)]
    so = Solver(); so.add([Or(X[i] == 0, X[i] == 1) for i in range(n)])
    so.add(Sum([a[i] * X[i] for i in range(n)]) == s); so.set("timeout", 60000)
    xs = [so.model()[X[i]].as_long() for i in range(n)] if so.check() == sat else None
```

**失败分支**：`n > 48` 时 MITM 会 OOM，改 Schroeppel–Shamir 或直接 z3；z3 超时说明约束太松，补「解个数」「已知若干位」等信息。

### Step 7：还原明文与验证

**目的**：把 0/1 向量转成 flag 并做最终校验。
**命令**：

```python
bits = "".join(map(str, xs))
print(bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)))
assert sum(ai * xi for ai, xi in zip(a, xs)) == s
```

**失败分支**：字节不可打印说明比特序反了（试 `bits[::-1]` 或按小端打包）；验证不成立说明拿到伪解，回 Step 5 换 `delta`。

## 常见变体与绕过

| 变体 | 题面特征 | 攻击调整 | 常见坑 |
| --- | --- | --- | --- |
| 标准 Merkle–Hellman | 给 `q`、`w`、公钥、密文 | `w^{-1}` 后贪心 | `q < sum(b)` 导致折返 |
| 只给公钥与密文 | 无 `q`/`w`，`n ≈ B` | Shamir 枚举 `q` | 枚举下界漏 `+1` |
| 低密度背包 | `d < 0.94`，无结构 | LLL + 形态判定 | 把 `{lo,hi}` 当 `0/1` 直接验 |
| 高密度背包 | `n > B`，`d > 1` | MITM 或 z3 | 误以为格一定行 |
| 带模背包 | `s < max(a)` | 验证里加 `% m` | `m` 未给出时忘记枚举 |
| 有界背包 | `x_i ∈ [0,k]` | 展开成 `k` 份重复物品 | 展开后 `d` 变大导致 LLL 失效 |
| 多重背包 | 每物品多份 | 展开或用 CP-SAT | 份数上限读错 |
| 分组背包 | 每组至多选一个 | 加 `Σ_{i∈G} x_i ≤ 1` | 组内互斥约束遗漏 |
| 稀疏解背包 | 少数 `x_i = 1` | 调大 `N`，解更易凸显 | 稀疏时短向量可能全 0 |
| 带噪声背包 | 题面称「传输有误码」 | 先纠错再解或放宽验证 | 直接 LLL 得不到精确 0/1 |

## 工具与脚本模板

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| SageMath | 10.x | `Matrix(ZZ,...).LLL()`、`BKZ()` | 首选，语法最短 |
| fpylll | 0.6.x | 独立 LLL/BKZ，可调 `delta`、`eta` | 需另装 `cysignals` |
| sympy | 1.13.x | 小规模 `diophantine`、矩阵 | `n > 20` 极慢，仅调试 |
| z3-solver | 4.13.x | 带约束的 0/1 求解 | 必须设 `timeout` |
| ortools | 9.x | CP-SAT 精确覆盖/背包 | 大规模约束更强 |
| Python | 3.11+ | 胶水、`pow(x,-1,m)` | 3.8+ 支持负指数模逆 |

**模板 A：低密度 LLL（fpylll 版，便于调参）**

```python
from fpylll import IntegerMatrix, LLL

def lll_attack(a, s, delta=0.99):
    n = len(a); M = IntegerMatrix(n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1; M[i, n] = a[i]
    for j in range(n):
        M[n, j] = 1
    M[n, n] = s
    LLL.reduction(M, delta=delta)
    for r in range(n + 1):
        xs = [M[r, j] for j in range(n)]
        if all(v in (0, 1) for v in xs) and sum(a[j]*xs[j] for j in range(n)) == s:
            return xs
    return None
```

**模板 B：z3 带额外约束**

```python
from z3 import Int, Or, Solver, Sum, sat

def z3_solve(a, s, extra=None, timeout_ms=60000):
    X = [Int(f"x{i}") for i in range(len(a))]
    so = Solver()
    so.add([Or(X[i] == 0, X[i] == 1) for i in range(len(a))])
    so.add(Sum([a[i] * X[i] for i in range(len(a))]) == s)
    if extra:
        so.add(extra(X))
    so.set("timeout", timeout_ms)
    if so.check() != sat:
        return None
    m = so.model()
    return [m[X[i]].as_long() for i in range(len(a))]
```

## 易错点与验证

| 易错点 | 现象 | 根因 | 修正 |
| --- | --- | --- | --- |
| `q` 取成 `max(a)` | 私钥不超递增 | 须严格 `q > max(a_i)` | 从 `max(a)+1` 起枚举 |
| 忘记 `q > sum(b)` | 解出伪明文 | 取模折返 | 解密后验 `sum(b) < q` |
| LLL 后不回代 | 输出随机 0/1 串 | 短向量不唯一 | 必须验 `sum == s` |
| 把 `{0,c}` 当解 | 验证和不符 | 末行偏移未还原 | 做 `(v-lo)/(hi-lo)` |
| `N` 缩放太小 | LLL 找不到短向量 | 数值条件差 | `N = 1 << (B - n)` |
| MITM 直接开 dict | 内存爆 | `2^30` 项过多 | 单侧限 `2^24` 或 Schroeppel–Shamir |
| 比特序搞反 | flag 乱码 | 端序不同 | 试 `bits[::-1]` 与逐字节反转 |
| 有界背包直接 LLL | 解出负数 | 忽略 `x_i` 范围 | 展开成重复物品或加约束 |
| `delta` 设 1.0 | 精度溢出 | LLL 要求 `delta < 1` | 用 `0.99` / `0.999` |
| z3 不设 timeout | 进程挂死 | 搜索空间爆炸 | 必设并接受 `unknown` |

**验证三件套**（每次得到候选解都跑）：回代 `sum(a_i x_i) == s`（或 `% m` 版）；检查 `x_i` 落在题目给定范围；解转字节后 `flag{`/`CTF{` 可打印。三条全过才算解出；只过前两条说明解不唯一，用 flag 格式做二次筛选。

## 进阶方向

- **Coster 等 1992 的改进格**：加入已知 `x_i` 等额外信息，把阈值推到 `d < 0.94` 以上，值得复现对比成功率。
- **BKZ 块大小权衡**：同一批随机实例上测 `block_size` 20/30/40 的成功率与耗时，形成自己的参数表。
- **Schroeppel–Shamir 工程化**：四列表堆归并的常数优化，目标 `n = 60` 时内存压到 4 GB 内。
- **带噪声/带权背包**：格攻击对「解不精确满足」的鲁棒性，以及纠错码预处理的可能性。
- **被淘汰的历史体制**：Chor–Rivest 背包、Okamoto–Tanaka–Uchiyama 的密度 1 体制，理解它们为何被 Shamir/LLL 击穿。
- **迁移「未知模数」思路**：Shamir 的「枚举模数 + 格找乘数」可用于部分泄露模数的 RSA 类场景。

## 参考来源

### 1. Lagarias, J. C., Odlyzko, A. M. — Solving low-density subset sum problems (1985)
https://www.ams.org/journals/mcom/1985-44-169/S0025-5718-1985-0771040-6/ 访问于 2026-12-08

### 2. Shamir, A. — A polynomial-time algorithm for breaking the basic Merkle-Hellman cryptosystem (1982)
https://ieeexplore.ieee.org/document/4568238 访问于 2026-12-08

### 3. Merkle, R., Hellman, M. — Hiding information and signatures in trapdoor knapsacks (1978)
https://ieeexplore.ieee.org/document/1055927 访问于 2026-12-08

### 4. Coster, M. J., et al. — Improved low-density subset sum algorithms (1992)
https://link.springer.com/article/10.1007/BF00196793 访问于 2026-12-08

### 5. fpylll 文档 — LLL and BKZ reductions
https://fpylll.readthedocs.io/en/latest/ 访问于 2026-12-08

### 6. SageMath 文档 — Matrix.LLL / BKZ
https://doc.sagemath.org/html/en/reference/matrices/sage/matrix/matrix_integer_dense.html 访问于 2026-12-08

### 7. Schroeppel, R., Shamir, A. — A T=O(2^{n/2}), S=O(2^{n/4}) algorithm for certain NP-complete problems (1981)
https://epubs.siam.org/doi/10.1137/0218012 访问于 2026-12-08

### 8. CTF Wiki — 背包问题（knapsack）
https://ctf-wiki.org/crypto/asymmetric/knapsack/ 访问于 2026-12-08

### 9. z3 Guide — Arithmetic theory
https://microsoft.github.io/z3guide/docs/theories/Arithmetic/ 访问于 2026-12-08
