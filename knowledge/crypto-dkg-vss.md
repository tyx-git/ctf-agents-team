---
title: "CTF Crypto - 分布式密钥生成与 VSS"
categories: ["crypto"]
topics:
  - "Shamir 分享与拉格朗日重构"
  - "Feldman/Pedersen VSS 的承诺与验证"
  - "DKG 轮次、投诉阶段与公钥偏置"
  - "阈值签名中的份额校验与非重用"
  - "损坏份额与 Berlekamp-Welch 纠错"
signals:
  - "题面给出 n 组 (x_i, y_i) 份额与阈值 t"
  - "公开多项式系数承诺 C_k = a_k*G"
  - "DKG 消息分为 commitments / shares / complaints 三类"
  - "份额索引从 0 开始，或第 0 个份额恰为目标秘密"
  - "验证式 y_i*G == Σ_k C_k*i^k"
  - "份额数量少于阈值但多项式次数低于声称值"
  - "签名服务返回部分签名，且两次使用相同 nonce"
  - "share 数值远小于模数，呈小系数或低熵"
load_when: "目标出现上述信号、需要判断份额可重构、承诺不一致或 DKG 被偏置时加载本文"
---

# CTF Crypto - 分布式密钥生成与 VSS

> **适用版本**：Shamir 1979、Feldman VSS（FOCS'87）、Pedersen VSS（CRYPTO'91）、Gennaro 等 DKG（1999）、FROST（RFC 9591，2024）、GG18/GG20 阈值 ECDSA（2018–2020）
> **最后更新**：2026-12-13
> **覆盖**：拉格朗日重构、Feldman/Pedersen 承诺验证、DKG 投诉阶段缺陷、阈值签名 nonce 复用、Berlekamp-Welch 纠错与小系数攻击
> **参考**：RFC 9591（FROST）、Shamir 1979、Feldman 1987、Pedersen 1991、Gennaro 等 1999、FROST 参考实现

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

- 看到 `n` 组 `(x_i, y_i)` 且题面给出阈值 `t`，先按 Shamir 处理：秘密是 `f(0)`，任何 `t` 个份额都能重构。
- 看到份额数 `k < t` 却仍要求恢复，说明多项式次数被高估（有系数为 0）或题面另有泄漏，先做有限差分降次。
- 看到 `C_k = a_k * G` 的公开列表与验证式 `y_i*G == Σ C_k * i^k`，说明是 Feldman VSS，承诺可验证但不隐藏系数。
- 看到 `C_k = a_k*G + b_k*H` 与两套份额，说明是 Pedersen VSS，隐藏性强但需要 `log_G H` 未知的前提。
- 看到 DKG 消息里有 `complaints` 字段但没有任何"重新计算份额"的代码，说明投诉阶段是假的，合格集变化后份额仍按旧集合累加。
- 看到份额索引是 `0, 1, ..., n-1`，说明第 0 个份额就是秘密本身，直接读。
- 看到 `y_i` 的比特长度远小于 `q`（如 32 位而 `q` 是 256 位），说明系数是小整数，可用格或 BSGS 直接解出。
- 看到重构代码在整数域上插值而不是 `mod q`，说明小份额场景下可能直接得到明文秘密。
- 看到阈值签名服务对同一消息返回两个部分签名，说明 nonce 可能复用，两式相减即可解私钥。
- 看到参与者可以在看到他人承诺后再提交自己的多项式，说明存在公钥偏置（DKG bias）空间。

判读之后的决策：

- 份额齐全且 `k >= t` → 先直接拉格朗日重构 `f(0)`，不要急着找漏洞。
- 份额不足 → 查索引 0、查多项式次数、查是否用了 `mod q` 之外的模数。
- 有公开承诺 → 逐个验证份额，定位被篡改的那一份，再用纠错解码。
- 有 DKG 交互 → 先确认"先承诺后揭示"是否被强制执行，否则攻击公钥偏置。
- 有部分签名 → 检查 nonce 是否复用、是否绑定消息、是否校验份额。
- 小系数 → 转 `fpylll`/Sage 的 LLL，或对每个 `a_k` 做小范围离散对数。

按序补测清单（命中即止）：

1. 直接用前 `t` 个份额插值，看是否得到可读明文或合法公钥。
2. 检查是否有 `x = 0` 的份额，有则直接取 `y`。
3. 用公开承诺验证每个份额，统计不合法份额数量 `e`。
4. 若 `n >= t + 2e`，跑 Berlekamp-Welch 纠错。
5. 检查 `a_k` 是否小整数，尝试 BSGS 求 `log_G C_k`。
6. 若走阈值签名，收集同一 nonce 的两个部分签名。

## 核心知识点

### 1. Shamir 分享与拉格朗日重构

- 多项式 `f(x) = a0 + a1 x + ... + a_{t-1} x^{t-1} mod q`，`a0` 是秘密，`q` 为素数且大于秘密空间。
- 份额是 `(i, f(i))`，`i ∈ {1, ..., n}`；`i = 0` 会直接给出秘密，是最常见的实现错误。
- 重构公式：`s = Σ_{i∈S} y_i * λ_i`，`λ_i = Π_{j∈S, j≠i} j/(j-i) mod q`。
- 只要 `|S| >= t` 就能重构；`|S| = t-1` 时秘密在 `q` 个候选中均匀分布，信息论安全。
- 若实际多项式次数 `d < t-1`（高次系数为 0），则 `d+1` 个份额即可重构，阈值形同虚设。
- 有限差分可快速检测次数：对相邻份额做 `t` 阶差分，若提前全零说明次数不足。
- 重复索引会使拉格朗日分母为 0，实现里通常直接抛异常或返回错误值。
- 份额常用 `(i, y_i)` 或 `i || y_i` 序列化，注意 `i` 是否被编码进字节流，否则无法对齐。
- 若 `q` 不是素数（如 `2^k`），拉格朗日插值失效，需要用 CRT 或环上方法。
- 若份额是整数而非模 `q` 元素，且 `a_i` 都很小，整数插值可能直接给出秘密而不需要模运算。

```python
# 拉格朗日重构：shares = [(x_i, y_i), ...]，模 q
def lagrange_at_zero(shares, q):
    s = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i == j:
                continue
            num = num * (-xj) % q
            den = den * (xi - xj) % q
        s = (s + yi * num * pow(den, -1, q)) % q
    return s

# 用时先确认 len(shares) >= t，且 x_i 互不相同、均不为 0
```

### 2. Feldman 与 Pedersen VSS

| 方案 | 承诺形式 | 隐藏性 | 绑定性 | 验证式 |
| --- | --- | --- | --- | --- |
| Shamir（无承诺） | 无 | 信息论安全 | 无 | 无 |
| Feldman VSS | `C_k = a_k G` | 计算隐藏（依赖 DL） | 计算绑定 | `y_i G == Σ C_k i^k` |
| Pedersen VSS | `C_k = a_k G + b_k H` | 完美隐藏 | 计算绑定 | `y_i G + y'_i H == Σ C_k i^k` |
| FROST DKG | `C_{i,k} = a_{i,k} G`（每个参与者一组） | 计算隐藏 | 计算绑定 | 同上，另加投诉校验 |
| 加法分享（无 VSS） | 无 | 无 | 无 | 无，任意坏份额直接污染密钥 |

- Feldman 的 `C_0 = a0 G` 就是群公钥，验证份额的同时公开了公钥，这是设计意图而非泄漏。
- Feldman 不是完美隐藏：承诺 `a_k G` 在 `a_k` 小时可被离散对数求出，这正是 CTF 的常见入口。
- Pedersen 的完美隐藏依赖 `H` 的离散对数未知；若实现里 `H = cG` 且 `c` 已知，隐藏性退化为计算隐藏。
- Pedersen 验证需要第二套份额 `y'_i = g(i)`，实现里常只给一套，导致验证式无法成立。
- 承诺列表长度必须等于 `t`；多一个或少一个都会让 `i^k` 的幂次错位，验证恒失败或恒通过。
- 验证式里的 `i^k` 要在同一模数下计算；混用 `mod q` 与 `mod p` 是最常见的"验不过"原因。
- 承诺点必须做在曲线与子群检查，否则可用无效曲线点伪造份额（见 `crypto-small-subgroup`）。
- VSS 只保证"份额与承诺一致"，不保证"承诺对应的是有意义的多项式"；系数全 0 也是合法承诺。
- 投诉阶段的作用是剔除坏 dealer；若实现只记录投诉但不重算 `Q`，攻击者仍能用坏份额污染最终密钥。

### 3. DKG 轮次与投诉阶段

- 标准三轮：广播承诺 → 私发份额 → 广播投诉/公开合格集，最后由合格集的份额求和得到个人私钥份额。
- 最终私钥 `x = Σ_{j∈Q} a_{j,0}`，公钥 `Y = Σ_{j∈Q} C_{j,0}`，个人份额 `s_i = Σ_{j∈Q} f_j(i)`。
- 投诉逻辑必须满足：投诉成立则 dealer 被剔除，且所有参与者用新 `Q` 重算自己的 `s_i`。
- 最常见的实现缺陷：剔除 dealer 后没有重算 `s_i`，导致各人份额对应不同的 `Q`，签名永远失败或在特定组合下泄露。
- 第二个缺陷：投诉阶段允许"无条件投诉"而不要求证据，恶意参与者可剔除诚实 dealer，把合格集压缩到自己控制的范围。
- 第三个缺陷：`Q` 的大小低于阈值 `t` 时没有中止，剩余参与者用不足的份额签名，等价于降低阈值。
- 公钥偏置（DKG bias）：最后一个提交多项式的参与者可在看到他人承诺后挑选自己的 `a_{j,0}`，使 `Y` 落入期望的子群或带上已知偏移。
- 修复是"先承诺后揭示"：所有参与者在同一轮提交 `H(C_{j,0})`，下一轮才揭示 `C_{j,0}`，使偏置不可行（Gennaro 等 1999）。
- FROST 的 DKG 额外要求每个参与者验证收到的份额与广播承诺一致，并在聚合阶段校验每个部分签名。
- 若 DKG 的随机数来自可预测源（时间戳、`random` 未播种），攻击者可预知 `a_{j,0}` 并反推他人份额。

### 4. 阈值签名中的 DKG 缺陷

- 阈值 ECDSA/Schnorr 的签名是 `s = r + c*x` 的分布式计算；任何一次 nonce 复用都会暴露 `x`。
- 同一 nonce 两个部分签名：`s1 - s2 = (c1 - c2) * x` → `x = (s1 - s2)/(c1 - c2)`，与单机 ECDSA 完全一致。
- GG18/GG20 的 MtA（乘法转加法）子协议若接受"零份额"密文，恶意方可在多次签名后提取对方私钥份额，这类攻击在 2023 年由 Fireblocks 以 Alpha-Rays 名义披露。
- BitForge（2023）披露了 GG-18、GG-20、Lindell17 与 MuSig 实现中的零份额类缺陷，核心都是"参与方未校验对方贡献是否为 0"。
- 部分签名必须绑定 `session_id` 与消息；不绑定则可重放到另一会话，或把两次签名拼成一次合法签名。
- 聚合者若不校验部分签名对应的承诺，恶意参与者可提交精心构造的部分签名，使最终签名在攻击者已知的偏移上成立。
- 阈值签名的"静态 vs 动态"合格集：动态剔除参与者后若不更新拉格朗日系数，签名会失败并可能泄露份额。
- 非交互式 DKG（如 FROST 的两轮变体）把投诉压缩成"加密份额 + 证明"，实现中证明校验缺失等价于无投诉阶段。
- 份额校验必须用 `s_i G == Σ C_{j,k} i^k`；只校验"份额长度/格式"等于没校验。

```python
# 同一 nonce 的两个部分签名 -> 直接恢复私钥
# s = r + c*x (mod q)，r 相同、c 不同
x = (s1 - s2) * pow(c1 - c2, -1, q) % q
assert x * G == Y
# 若 r 也未知但两次 r 相同，上式仍然成立，不需要求 r
```

### 5. 损坏份额与 Berlekamp-Welch 纠错

- 场景：`n` 个份额中有 `e` 个被篡改，仍要恢复次数 `< t` 的多项式。
- 可纠错条件：`n >= t + 2e`；超过这个界只能枚举错误位置（组合爆炸）。
- 构造：找 `Q(x)`（次数 `< t+e`）与首一 `E(x)`（次数 `e`），满足 `Q(x_i) = y_i * E(x_i)` 对所有 `i`。
- 这给出 `n` 个线性方程，未知数 `(t+e) + e` 个；`n >= t+2e` 时方程组有唯一解。
- 解出后 `f(x) = Q(x)/E(x)`，`E` 的根就是错误位置。
- 若错误是"整份份额被替换成随机值"，BW 有效；若错误是"索引错位"，先对齐索引再解码。
- 若 `e` 未知，从 `e = 0` 递增尝试，直到方程组有解且 `E` 整除 `Q`。
- 特殊情况：某份额的 `y_i = 0` 但 `x_i != 0` 不一定是错误，可能是多项式恰好在 `i` 处取 0。
- 若份额来自不同 `Q`（DKG 投诉未重算），BW 无法纠错，因为根本不存在单一多项式。
- 实现时用 Sage 的 `matrix(GF(q), ...).solve_right()`，注意方程组可能欠定，需要额外约束 `E` 首一。

```python
# Berlekamp-Welch 的方程构造（Sage）：n >= t + 2e
# 未知量：[q_0..q_{t+e-1}, e_0..e_{e-1}]，E 首一，故 x^e 系数为 1
rows, rhs = [], []
for (xi, yi) in shares:
    row = [xi**k for k in range(t + e)] + [-yi * xi**k for k in range(e)]
    rows.append(row)
    rhs.append(yi * xi**e)
M = Matrix(GF(q), rows)
sol = M.solve_right(vector(GF(q), rhs))
Q = sum(sol[k] * x**k for k in range(t + e))
E = x**e + sum(sol[t + e + k] * x**k for k in range(e))
f = Q // E            # 必须整除，否则说明 e 估计错误
secret = f(0)
```

### 6. 小系数与低熵份额

- Feldman 承诺 `C_k = a_k G`：若 `a_k < 2^32`，用 BSGS 在 `O(2^16)` 内求出 `a_k`。
- 更一般地，若所有 `a_k` 都小于 `2^b` 且 `b` 较小，可用格：构造 `(a_k, C_k)` 的隐藏数问题实例。
- 若份额本身很小（`y_i < 2^b`），整数插值可能不需要模 `q` 就恢复秘密，先试 `f(0)` 的有理数插值。
- 若 `q` 是 `2^k`，Shamir 不成立；但小系数场景下仍可用逐位求解。
- 若系数被截断（只取低 `b` 位）而承诺用完整值，验证会失败，但差值恰好是可预测的，可用于恢复。
- 若 DKG 的随机多项式系数由弱 PRNG 生成，且种子可枚举，则直接重放生成过程即可得到全部份额。
- 若 `H` 的离散对数已知（Pedersen 中 `H = cG`），第二套份额的隐藏性失效，可用 `y'_i - c*y_i` 消去。
- 份额的"熵"要看分布而不是长度：全零系数、常数多项式、只有一个非零系数都是低熵情形。
- 校验方法：对每个 `C_k` 尝试 BSGS 到 `2^32`，命中即说明系数小。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Shamir 1979、Feldman/Pedersen VSS 与 RFC 9591 的协议定义是否仍成立）｜L2 实现/库层（FROST 实现、GG18/GG20 的 MtA、Python 的模逆接口）｜L3 工具/环境层（随机源、份额序列化、服务端会话）｜L4 题型/出题层（手写插值题与阈值签名服务题的比例）；越靠 L4 越跟着标准走，越靠 L3 越容易被一次运行时或库升级带走。
- **L1｜Shamir 的 t-of-n 信息论安全**：仍然成立。1979 年的结论与模数选择无关，参与份额数等于 `t-1` 时秘密在 `q` 个候选里均匀分布，到 2026 年没有反例；会变的是实现细节——1 节"份额索引从 0 开始"这类错误占了 CTF 里 DKG 题的大半，先查 `i = 0` 再看密码学。
- **L1｜Feldman VSS 不是完美隐藏**：仍然成立。`C_k = a_k G` 在 `a_k` 小时可被离散对数解出，这是方案性质而非实现 bug，FROST 沿用同一构造并接受这个折中；所以 2 节"小系数 + BSGS"的入口永远有效，判据是 `a_k` 的比特长度是否明显小于 `q`。
- **L1｜Pedersen VSS 的完美隐藏前提**：仍然成立。隐藏性依赖 `log_G H` 未知，`H = cG` 且 `c` 已知就退化为计算隐藏；题面给两套份额 `y_i`、`y'_i` 时先查 `H` 的来源，这条判据不随库版本变化，也解释了为什么 2 节对比表里只有 Pedersen 标"完美隐藏"。
- **L2｜RFC 9591（FROST，2024）的 DKG**：仍然成立。FROST 把"先广播系数承诺、再私发份额"固化成可验证流程，2024 年成为 IETF 标准后照 RFC 实现的题变多；对照 3 节的三轮结构能看出题目删了哪一段，缺"投诉后重算合格集"的题基本都落在 3 节第三条缺陷上。
- **L2｜GG18/GG20 的 MtA 与 Alpha-Rays**：窗口收窄。2023 年 Fireblocks 披露的 GG18/GG20 缺陷集中在 MtA 接受零份额密文，主流库此后加了范围证明；老版本实现仍能在靶机上复现，新题若出现"零份额"，先按 4 节的 nonce 复用路线判断是不是同一类问题，再决定要不要复现 MtA。
- **L3｜`pow(den, -1, q)` 的可用性**：仍然成立。Python 3.8 起三参数 `pow` 支持模逆，3.12/3.13 未变，1 节的拉格朗日模板可以直接跑；但仍要处理 `den == 0`（份额索引重复）的异常，真实实现遇到重复索引通常直接抛错，脚本里别让它静默返回 0。
- **L3｜随机源与可预测系数**：窗口收窄。CPython 3.12/3.13 的 `random` 仍不是密码学安全 RNG，DKG 题若用 `random.getrandbits` 生成多项式系数，3 节"随机数可预测"的路线照样成立；真实实现必须用 `secrets` 或 OS CSPRNG，2023 年后这条是审计硬要求，题面给"时间戳播种"就是在送分。
- **L4｜阈值签名题的重心**：仍然成立但形态变了。2023 年后 CTF 的 MPC 题从"手写 Shamir 插值"转向"给一个阈值签名服务 + 若干部分签名"，考点落在 nonce 复用与合格集重算；4 节的 `s1 - s2 = (c1 - c2)x` 仍是最短路径，插值反而只在份额不全时才用得上。
- **L4｜Berlekamp-Welch 纠错的出题频率**：仅历史题。要求 `n >= t + 2e` 且错误位置未知，构造门槛高，2023 年后很少单独出；现在的题更愿意直接给"被篡改的份额 + 公开承诺"，用 2 节的逐个验证定位即可，不必上纠错解码。
- **验证**：先取 `t` 个份额用 1 节模板插值得到 `f(0)`，确认它是合法公钥或可读明文；再用公开承诺逐份验证 `y_i*G == Σ C_k*i^k`，全部通过说明本文 2 节的 VSS 路径仍成立，失败则先查 `i^k` 的模数是否与承诺同域（`mod q` 还是 `mod p`），这是 2 节列的头号"验不过"原因。

## 攻击链与解题流程

### Step 1

**目的**：解析份额/承诺的数据结构与参数（`q`、`t`、`n`、索引约定）。
**命令**：`python3 -c "import json;d=json.load(open('dkg.json'));print(d.keys(), len(d['shares']))"`。
**失败分支**：若字段是二进制，用 `xxd -g1` 看长度：32 字节大概率是 `mod q` 标量，33/65 字节是压缩/非压缩点；用 `base64 -d` 或 `protoc --decode_raw` 解嵌套结构。

### Step 2

**目的**：用公开承诺验证每个份额，定位坏份额。
**命令**：`sage -c 'G=...; ok=[(i, y*G == sum(C[k]*i^k for k in range(t))) for i,y in shares]'`。
**失败分支**：若全部验不过，先怀疑模数或曲线参数不一致（`q` vs `p`、`G` 的阶），用一条"题面声称合法"的份额反推正确的 `q` 与 `G`；若只有少数验不过，记为错误集 `E`。

### Step 3

**目的**：按份额数量选择重构或纠错。
**命令**：`sage -c 'print(lagrange_at_zero(shares[:t], q))'`；份额带错时 `sage bw.sage`。
**失败分支**：若 `k < t`，检查是否有 `x=0` 的份额、多项式是否降次（有限差分）、是否用了整数插值；若 `n >= t+2e` 但 BW 无解，说明错误不是"值被替换"而是"索引/集合不一致"，回到 Step 1 核验 `Q`。

### Step 4

**目的**：承诺可解时，直接求系数，绕过份额。
**命令**：`sage -c 'for C in Cs: print(discrete_log(C, G, ord=2**32))'`。
**失败分支**：BSGS 超时说明系数不小，改 `fpylll` 的 CVP 求解；若 `a_k` 是 256 位满域，则此路不通，转 DKG 交互层（投诉、偏置、弱随机）。

### Step 5

**目的**：拿到私钥份额后完成签名/解密，验证是否为目标秘密。
**命令**：`python3 -c "print(hex(secret))"` 后与题面公钥比对：`secret*G == Y`。
**失败分支**：若 `secret*G != Y`，说明重构出的是偏移值或错误集合；用 `Y - secret*G` 判断是否差一个已知量（如 `C_0` 的偏移），必要时对 `k` 个候选秘密批量验证。

## 常见变体与绕过

- **索引 0 份额**：dealer 从 0 开始编号；判据是 `shares[0][0] == 0` 且其 `y` 直接满足 `y*G == Y`。
- **多项式降次**：高次系数为 0；判据是 `t-1` 阶有限差分提前归零。
- **模数不一致**：份额用 `mod p`、承诺用 `mod q`；判据是验证式全部失败但重构值落在 `[0,p)`。
- **整数插值**：未取模导致小份额直接暴露；判据是 `f(0)` 为小整数且无模运算痕迹。
- **Feldman 小系数**：`a_k < 2^32`；判据是 `C_k` 可在秒级 BSGS 内求出离散对数。
- **Pedersen 生成元泄漏**：`H = cG` 且 `c` 公开；判据是两套份额满足线性关系 `y'_i = c*y_i`。
- **投诉不重算**：`Q` 变化后份额未更新；判据是不同参与者提交的部分签名无法聚合。
- **DKG 公钥偏置**：最后提交者可挑选多项式；判据是重复运行 DKG 得到相关公钥 `Y' = Y + ΔG`。
- **阈值降级**：`|Q| < t` 未中止；判据是少于 `t` 个参与者仍能产出合法签名。
- **Nonce 复用**：两次部分签名 `r` 相同；判据是 `s1 - s2` 能被 `c1 - c2` 整除得到稳定 `x`。
- **零份额污染**：参与方接受值为 0 的贡献；判据是签名结果与"缺一个份额"时的预测一致。
- **弱随机系数**：`a_k` 由 `random` 生成；判据是同种子重放能得到相同承诺。

## 工具与脚本模板

- `sage -c '...'`：`GF(q)` 上的插值与线性方程组，`EllipticCurve` 上做承诺验证。
- `sage -c 'discrete_log(C, G, ord=2**32)'`：小系数场景的 BSGS，`ord` 控制搜索上界。
- `pip install fpylll`：系数不够小时改格的 CVP/SVP 求解。
- `pip install py_ecc`：`multiply`/`add` 做点运算，适合脚本化验证份额。
- `pip install pwntools`：`remote()` 跑 DKG 多轮交互，`recvuntil` 对齐消息边界。
- `pip install z3-solver`：把"份额满足某多项式"写成约束，找最小修改集。
- `pip install ecdsa`：验证 `secret*G == Y`，以及从部分签名恢复私钥。
- `python -m json.tool dkg.json`：格式化 DKG 消息，确认 `commitments`/`shares`/`complaints` 字段。
- `xxd -g1 share.bin`：判断标量/点的编码长度与字节序。
- `nc target 1337`：手工跑一轮 DKG 或阈值签名，记录每步回包。
- `grep -rn -E "lagrange|interpolat|complaint|qualified" .`：定位重构与投诉逻辑，重点看 `Q` 变化后是否重算。
- ZcashFoundation/frost 参考实现：对照 `dkg` 模块的份额校验与投诉处理。

```python
# vss_check.py —— 份额校验 + 降次检测 + 索引 0 检测
# 依赖：py_ecc（点运算）或替换为 Sage 的 EllipticCurve
def check_shares(shares, commitments, t, q, mul, add):
    """返回 (不合法份额索引, 是否含 x=0 份额)"""
    bad, zero_idx = [], None
    for (xi, yi) in shares:
        if xi % q == 0:
            zero_idx = xi
        lhs = mul(yi, G)
        rhs = None
        for k, C in enumerate(commitments[:t]):
            term = mul(pow(xi, k, q), C)
            rhs = term if rhs is None else add(rhs, term)
        if lhs != rhs:
            bad.append(xi)
    return bad, zero_idx

def degree_drop(shares, q):
    """有限差分提前归零 -> 实际次数不足"""
    ys = [y for _, y in sorted(shares)]
    for d in range(1, len(ys)):
        ys = [(ys[i+1] - ys[i]) % q for i in range(len(ys) - 1)]
        if all(v == 0 for v in ys):
            return d
    return len(shares) - 1
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 重构值与公钥不符 | 用了错误的 `q` 或 `G` | 用 `secret*G == Y` 反验，先确认曲线参数 |
| 所有份额都验不过 | 承诺列表长度与 `t` 不符 | 检查 `len(C) == t`，多/少一个都会错位 |
| 只有部分份额验不过 | 被篡改或来自另一 `Q` | 统计错误集，`n >= t+2e` 时跑 BW |
| BW 无解 | 错误不是"值替换"而是集合不一致 | 回到 Step 1 核对 dealer 集合与投诉结果 |
| 少于 `t` 份额也能恢复 | 多项式降次 | 用有限差分确认实际次数 |
| 份额 `x=0` 直接是秘密 | 编号从 0 开始 | 直接读该份额，跳过插值 |
| 部分签名无法聚合 | 投诉后未重算份额 | 检查 `Q` 变化后是否重算 `s_i` |
| 两次签名得到稳定 `x` | nonce 复用 | `x = (s1-s2)/(c1-c2)` 直接恢复 |

- 验证：`secret*G == Y` 成立才算重构成功，不能只看结果"像明文"。
- 验证：所有份额的 `y_i*G == Σ C_k i^k` 都成立，才算承诺与份额一致。
- 验证：BW 解出的 `Q` 必须被 `E` 整除，否则 `e` 估计错误。
- 验证：`len(C) == t` 且 `i^k` 的模数与份额同域，才算参数对齐。
- 验证：同一 nonce 的两个部分签名解出的 `x` 在两个方程上都成立，才算 nonce 复用确认。

## 进阶方向

- 动态 DKG（参与者集合变化）下的份额重算协议，验证"剔除后不重算"是否必然导致签名失败。
- FROST 两轮 DKG 的安全边界：加密份额的证明能否被替换为无效证明而不被发现。
- 阈值 ECDSA 的 MtA 子协议中"零份额"检测的通用方法，对照 Alpha-Rays/BitForge 的攻击面。
- 非素数模数（`2^k`、`n = pq`）上的秘密分享，CRT 重构与拉格朗日失效的替代方案。
- 份额的主动安全：抗恶意 dealer 的 VSS（如 Pedersen 的强绑定变体）在 CTF 小参数下的可攻击性。
- 用小系数格攻击解 Feldman 承诺，量化 `a_k` 上界与 LLL 维数的关系。
- 阈值签名中的"部分签名可聚合性"形式化验证，构造反例的自动化搜索。

## 参考来源

- RFC 9591, The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures，https://www.rfc-editor.org/rfc/rfc9591.html （访问于 2026-12-13）
- ZcashFoundation/frost 参考实现（DKG 与份额校验），https://github.com/ZcashFoundation/frost （访问于 2026-12-13）
- Shamir, How to Share a Secret, Communications of the ACM 22(11), 1979（无公开链接，按名称引用）（访问于 2026-12-13）
- Feldman, A Practical Scheme for Non-interactive Verifiable Secret Sharing, FOCS 1987（无公开链接，按名称引用）（访问于 2026-12-13）
- Pedersen, Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing, CRYPTO 1991（无公开链接，按名称引用）（访问于 2026-12-13）
- SageMath 官方文档（有限域、多项式与线性代数），https://doc.sagemath.org/ （访问于 2026-12-13）
- Boneh, Shoup，A Graduate Course in Applied Cryptography（秘密分享与阈值密码章节），https://toc.cryptobook.us/ （访问于 2026-12-13）
- Wikipedia，Shamir's Secret Sharing（参数与插值公式对照），https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing （访问于 2026-12-13）
