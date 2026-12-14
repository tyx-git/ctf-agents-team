---
title: "CTF Crypto - 隐藏数问题与 ECDSA nonce 格攻击"
categories: ["crypto"]
topics:
  - "ECDSA 签名方程与 nonce 泄露形式"
  - "HNP 到格（CVP / embedding）的规约构造"
  - "已知高位/低位泄露与多位泄露的 Howgrave-Graham 处理"
  - "格参数调优、样本数与成功概率的关系"
  - "DSA / EdDSA / SM2 的差异与陷阱"
signals:
  - "题目给出多组 (r, s, h) 签名并声称 nonce 的某些比特已知"
  - "源码里出现 random.randint、getrandbits 截断、k = h + x 之类的非常规 nonce 生成"
  - "同一 r 出现在两条签名中（nonce 完全重用）"
  - "签名数量 N 与泄露位数 l 满足 N*l 略大于私钥位数"
  - "题目附带 lattice/sage 提示词或要求安装 fpylll、sagemath"
  - "响应中含有 recover_k、partial_k、static_k 一类函数名"
load_when: "目标出现多组 ECDSA/DSA 签名、nonce 部分已知或疑似弱随机时加载本文"
---

# CTF Crypto - 隐藏数问题与 ECDSA nonce 格攻击

> **适用版本**：通用数学攻击，与库版本无关；实践覆盖 Python 3.8–3.13 + fpylll、SageMath 9.3–10.5，曲线以 secp256k1 / P-256 / SM2 为主
> **最后更新**：2026-12-13
> **覆盖**：ECDSA 方程变形、HNP 格构造、CVP 与 embedding 两种解法、多比特泄露的 Howgrave-Graham、参数调优、DSA/EdDSA 差异
> **参考**：SEC1 v2、FIPS 186-5、Howgrave-Graham 1997、Boneh–Venkatesan 1996、fpylll 文档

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

看到下面这些现象，先别急着跑 LLL，先把「泄露模型」问清楚——模型错了，后面所有格都是白搭。

- 看到一次 `sign()` 返回的 `r` 在两个不同 `s` 里重复出现 → nonce 完全重用，直接 `k = (h1-h2)/(s1-s2)`，不需要格，一分钟出私钥。
- 看到 `k = getrandbits(256) & ((1<<128)-1)` 或 `k = int.from_bytes(os.urandom(8))` → nonce 只有 128 位甚至 64 位，属于「非均匀小 nonce」而非经典 HNP，优先试小值枚举或格，但样本需求不同。
- 看到 `k >> l` 被打印、被 assert、被当返回值给出 → 高位泄露，标准 HNP，`l` 就是泄露位数。
- 看到 `k & mask` 被给出或题目只给 `k mod 2^t` → 低位泄露，需要把方程两边乘 `2^{-t}` 做变换，不能直接套高位模板。
- 看到题目给出完全自由选择的 `k`（比如 `k = int(input())`）→ 这是「nonce 可控」而不是 HNP，选 `k=1` 直接解方程即可，别误判。
- 看到签名数量 3–20 条而私钥 256 位 → 单条泄露约 16–80 位，典型 HNP，样本数与位数要凑够 `N*l > 256`。
- 看到 `h = sha256(msg)` 但消息可以自选且哈希被截断 → 注意 `h` 的位宽，截断会改变不等式右端常数项。
- 看到代码里用 `random.seed(time)` 或 `random.seed(os.getpid())` → 先试 MT19937 状态恢复（`randcrack`），比格快得多。
- 看到 curve 是 SM2 且给出 `k` 的高位 → 方程结构相同，但 SM2 的 `e` 是 `ZA||M` 的哈希，别把 `h` 算错。
- 看到题面出现 `nonce`、`lattice`、`partial`、`MSB`、`LSB`、`hidden number` 任意两个词 → 直接进本文的攻击链。

按序执行的补测清单（命中即止）：

1. 先检查 `r` 是否有重复；有则走 nonce 重用，跳过全部格内容。
2. 检查 nonce 生成代码，确认泄露是「高位」「低位」「小范围」还是「与私钥线性相关」。
3. 数一下样本数 `N` 与泄露位数 `l`，判断 `N*l` 是否显著大于 256（经验值 ≥ 288 较稳）。
4. 若 `N*l` 不足，回题面找是否还有额外约束（如 `k` 落在某区间、`k` 有已知前缀）。
5. 用一组样本先做小规模验证：把已知私钥的模拟数据喂进模板，确认能恢复再上真实数据。
6. 若 LLL 出不来，换 embedding 法、调 `delta`、换 `fpylll` 的 BKZ block size，再不行改用 CVP 的 Babai 最近平面。

## 核心知识点

### ECDSA 方程与 nonce 泄露的数学形式

- 签名方程：`s = k^{-1}(h + r*d) mod n`，其中 `d` 是私钥、`k` 是 nonce、`h` 是消息哈希截断到 `n` 的位宽。
- 变形为 `k = s^{-1}*h + s^{-1}*r*d mod n`，这是 HNP 的标准输入形式：未知量 `d`，系数 `a_i = r_i * s_i^{-1}`，常数 `b_i = h_i * s_i^{-1}`。
- 高位泄露（MSB）：已知 `k_i` 的高 `l` 位，写成 `k_i = K_i + e_i`，其中 `K_i` 是已知高位左移后的值，`|e_i| < 2^{256-l}`。
- 低位泄露（LSB）：已知 `k_i mod 2^l`，写成 `k_i = 2^l * K_i + e_i`，`e_i < 2^l`，需要把方程整体乘 `2^{-l}` 才能转成 HNP。
- 泄露不等式统一为 `|a_i*d + b_i - K_i| < B`，`B = 2^{256-l}`（高位）或 `2^l/2`（低位），`B` 越小越容易。
- 私钥范围恒为 `[0, n)`，`n ≈ 2^256`，这就是格中「短向量」的来源。
- ECDSA 的 `r` 本身是 `(k*G).x mod n`，与 `k` 非线性，所以只能从代数方程反向利用泄露，不能从 `r` 推 `k`。
- 若 `k` 完全均匀随机，攻击不可行；HNP 的全部威力来自「`k` 的熵 < 256 位」。
- 单条样本的泄露信息量约为 `l` 位，恢复 256 位私钥的经验下界是 `N*l ≳ 256 + log2(n)`，实测 `N*l ≈ 288–320` 成功率较高。
- 参数 `l` 越小（泄露越少），需要的样本越多，且格的维度 `N+1` 越大，LLL 时间指数上升。
- `h` 必须按 `n.bit_length()` 截断：`h = int.from_bytes(sha256(m).digest(),'big') >> (256 - n.bit_length())`，截断错一位结果全错。
- 群阶 `n` 是曲线参数里的 order，不是素数域 `p`，两者在 secp256k1 上不同，混用会得到「解出的 d 看起来随机」的假象。

### 格构造：CVP 与 embedding 两种等价视角

- 目标：找 `d` 使所有 `|a_i*d + b_i - K_i|` 同时很小，这是一个「近似公共向量」问题。
- 构造格 `L` 由行向量张成：第一行 `[n, 0, ..., 0]`，第 `i+1` 行 `[a_i, B, 0, ...]`（`B` 作为对角缩放），最后一行 `[b_1-K_1, 0, ..., B]` 形式需按具体写法调整。
- 更常用的统一写法：基矩阵维度 `(N+1) x (N+1)`，对角放 `B`，第一列放 `a_i`，最后一列放 `b_i - K_i`，再附一行 `n` 处理模约减。
- CVP 视角：目标向量 `t = (K_1-b_1, ..., K_N-b_N)`，在格 `L'`（由 `[n,0..]` 与 `[a_i, B..]` 张成）中找距 `t` 最近的向量，其系数含 `d`。
- embedding 视角（Kannan embedding）：把 `t` 追加为基的一行，乘一个大常数 `M`，LLL 后短向量最后一维为 `M` 的那一行即解。
- 实践中 embedding 更稳，因为 `fpylll` 直接给 LLL 归约后的基，取「最后一维绝对值等于 `M`」的行即可。
- 缩放因子 `B` 必须与真实误差同量级：`B` 取 `2^{256-l}` 会让误差项与格向量等长；取太小会把真解放大失败，取太大会让短向量不唯一。
- `M`（embedding 常数）经验取 `B` 或 `n` 的 1/10，太大导致 LLL 数值溢出、太小导致目标向量不短。
- LLL 的 `delta` 参数（`fpylll` 默认 0.99）在维度 > 60 时可降到 0.75 提速，用 BKZ-20 收尾更稳。
- 维度 `N+1` 超过 80 时纯 LLL 容易失败，改用 BKZ block size 20–30，或先做 `N` 的子集筛选。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| `r` 重复 | 两条签名 `r` 相同 | 直接代数求 `k`，跳过格 |
| 高位泄露 | `k >> l` 已知，`l ≥ 8` | 标准 HNP，`B = 2^{256-l}` |
| 低位泄露 | `k & ((1<<l)-1)` 已知 | 方程乘 `2^{-l}` 后转高位模板 |
| 小 nonce | `k < 2^t`，`t ≤ 64` | 先试枚举/BSGS，再上格 |
| 样本不足 | `N*l < 256` | 找额外约束或换攻击面 |
| 泄露与 `d` 线性相关 | `k = c*d + e` | 直接解线性同余，无需格 |

### 多比特/非均匀泄露：Howgrave-Graham 与 CVP 的推广

- 当每条签名泄露的位数不同（比如 `k` 的分布是三角分布而非均匀），不能用一个统一 `B`，要按每条样本的误差上界 `B_i` 分别缩放对角元。
- Howgrave-Graham 定理给出「短向量对应多项式小根」的充分条件：`||g(xX)|| < n^{m}/sqrt(dim)` 时，整系数多项式在整数上成立。
- 对 HNP，这等价于要求 `B < n^{1-1/N}` 的某种变体，样本越多对 `B` 的要求越松，但维度代价更大。
- 当泄露是「区间」而非「位」时（如 `k ∈ [L, R]`），令 `K_i = (L+R)/2`，`B_i = (R-L)/2`，直接代入同一模板。
- 当泄露是「模 `m` 的余数」（`k ≡ c_i mod m`）时，先做 CRT 合并再构造，或把 `m` 放进格的第一行做整除约束。
- 部分题目给的是 `k` 的汉明重量约束（`k` 的 popcount 很小），这属于「稀疏 nonce」，用格 + 枚举组合，不在标准 HNP 范围。
- 若 `d` 本身有结构（如 `d < 2^128`），把 `d` 的界并入格，相当于多加一条「私钥短」的约束，能显著降维。
- 校验方式：解出 `d` 后回代至少 3 条签名验证 `s*k ≡ h + r*d (mod n)`，只验 1 条可能是巧合。

```python
# HNP 标准构造（高位泄露），依赖 fpylll
from fpylll import IntegerMatrix, LLL
n = curve.order
B = 1 << (256 - l)          # 误差上界
M = n // 4                  # embedding 常数
N = len(sigs)
mtx = IntegerMatrix(N + 2, N + 2)
for i, (r, s, h, K) in enumerate(sigs):
    a = (r * pow(s, -1, n)) % n
    b = (h * pow(s, -1, n)) % n
    mtx[i, 0] = n
    mtx[i, i + 1] = B
    mtx[N, i + 1] = (K - b) % n
    mtx[N + 1, i + 1] = 0
mtx[N, 0] = 0
mtx[N + 1, N + 1] = M
LLL.reduction(mtx, delta=0.99)
```

### 参数调优：B、M、delta 与样本数

- `B` 取「真实误差上界」而非「理论上界」：若已知 `k` 高 128 位，误差是 `2^128` 量级，`B = 2^128`；取 `2^140` 会让格向量不再显著短。
- `M` 决定短向量的「最后一维」是否等于 `M`；`M` 太大 LLL 数值爆，太小则目标行与其他行混淆，经验 `M = B` 或 `M = n // 2^{l/2}`。
- `delta` 从 0.99 起步；维度 > 60 且失败时降到 0.75 重跑，再不行上 `BKZ.reduction(mtx, BKZ.Param(block_size=20))`。
- 样本数 `N` 不是越多越好：`N` 翻倍让维度翻倍，LLL 复杂度约 `O(N^3 log^2)`，且短向量可能被「假解」抢占。
- 筛选策略：先按泄露量 `l_i` 排序，优先用 `l_i` 最大的 `N` 条，凑够 `N*l ≈ 300`。
- 若一次 LLL 出多行候选，逐行取最后一维绝对值等于 `M` 的行，回代验证，取唯一满足者。
- 负值处理：`(K - b) % n` 后仍可能得到 `n - x`，embedding 后短向量可能对应 `-d`，验证时同时试 `d` 和 `n-d`。
- 数值精度：`fpylll` 用 double，维度 > 100 时 `B` 与 `n` 的比值不能超过 `2^500`，否则精度损失导致归约无效。

### DSA / EdDSA / SM2 的差异

- DSA 方程与 ECDSA 同形：`s = k^{-1}(h + x*r) mod q`，`q` 是 160/224/256 位子群阶，HNP 模板可直接套用，只把 `n` 换成 `q`。
- DSA 的 `h` 截断规则更严格：只取 SHA 输出的最左 `min(q.bit_length(), hash_bits)` 位，截断错会导致常数项偏移。
- EdDSA（Ed25519）的 nonce 是 `SHA512(prefix || msg)` 的确定性派生，没有随机性，HNP 不适用；但若实现把 `prefix` 换成低熵值，则退化为「nonce 可预测」，走格或直接解方程。
- Ed25519 的方程是 `s = r + H(R||A||M)*a mod L`，`a` 需先从种子派生，直接解出的是 `a` 不是种子。
- SM2 的 `e = SM3(ZA || M)`，`ZA = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)`，ID 默认 `1234567812345678`，算错 `e` 会让 `d` 完全错。
- SM2 的 `r = (e + x1) mod n`，与 ECDSA 的 `r = x1 mod n` 不同，**签名方程仍是 `s = (1+d)^{-1}(k - r*d)`**，与 ECDSA 形式不同，套模板前必须重推。
- 通用校验：任何曲线，解出 `d` 后用 `d*G == P` 验证，比回代签名更快排除错误。

```python
# 低位泄露 → 高位模板的变换
t = 64                                   # 已知低 64 位
inv = pow(2**t, -1, n)
for i, (r, s, h, low) in enumerate(sigs):
    a = (r * pow(s, -1, n) * inv) % n     # 乘 2^{-t}
    b = (h * pow(s, -1, n) * inv) % n
    K = low * inv % n                     # 已知低位本体
    # 此时 |a*d + b - K| < 2^t * inv，量级 1/2^192，可当高位模板用
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（HNP 的数学、ECDSA 签名方程、`N*l ≳ 256` 的经验界是否仍成立）｜L2 实现/库层（fpylll 的 LLL/BKZ、ecdsa 与 cryptography 的 nonce 生成策略）｜L3 工具/环境层（弱随机源、SM2 国密栈、SageMath 与格库的安装）｜L4 题型/出题层（高位/低位/区间泄露是否还这么出）；HNP 是纯数学，L1 十年不动，变的是「真实现场还能不能拿到弱 nonce」。
- **L1｜HNP 与样本数经验界**：仍然成立。Boneh–Venkatesan 的结论与 Howgrave-Graham 的短向量条件不随实现变化，`N*l ≳ 256` 仍是恢复 256 位私钥的门槛，实测 288–320 bit 最稳；2023–2026 的题仍然按这个不等式设样本数，样本不足时唯一出路是找额外约束而不是换格库。
- **L1｜ECDSA 方程与 h 截断**：条件可用。FIPS 186-5（2023-02）里 ECDSA 仍是批准算法，同时把确定性 ECDSA（RFC 6979）纳入批准范围；真实系统用 RFC 6979 或 CSPRNG 生成 k，所以 HNP 在真实目标上只剩「实现 bug + 有偏 k」这一条路，题面里能自己选 k 的场景基本只存在于自写靶场。
- **L1｜nonce 完全重用**：仍然成立。两条签名共享同一个 r 时 `k = (h1-h2)/(s1-s2)` 可直接代数求解，这一步不需要格，2023–2026 的题里仍是最高优先级的检查项；正文「先查 r 是否重复、再谈格」的顺序没有变，先跑格的人往往白花半小时。
- **L2｜fpylll 0.6.x 的 LLL/BKZ**：仍然成立。`IntegerMatrix` + `LLL.reduction` 的接口在 2023–2026 保持稳定，`delta` 默认 0.99；正文「维度 > 60 降 delta、> 80 换 BKZ-20」仍是调参主线，装不上 fpylll 时用 Sage 的 `IntegerMatrix.LLL` 等价替代（底层同为 fplll）。
- **L2｜`ecdsa` 与 `cryptography` 的 nonce 策略**：窗口收窄。纯 Python 的 `ecdsa` 允许注入 `randrange` 与自定义 `hashfunc`，是造「高位泄露」训练数据最快的路径；`cryptography` 43.x（2024-07）把 nonce 生成完全封在 `RAND_bytes` 里，想复现可控 k 必须回到纯 Python 手写签名方程，别指望高层库提供 hook。
- **L2｜`Crypto.PublicKey.ECC`（3.20，2024-05）**：条件可用。该模块能签名但 nonce 由内部随机数决定、不对外暴露，所以拿它生成「k 的某些位已知」的题面数据会让正文的格构造对不上号；正确用法是用它生成密钥与验签，nonce 与签名方程自己在 `int` 上重写一遍。
- **L3｜弱随机源与 MT19937**：仍然成立。Python 3.12/3.13 的 `random` 仍是 MT19937，拿到 624 个 32-bit 输出即可完全恢复状态，NumPy 2.0 的 `RandomState` 也还是同一算法；正文「先试状态恢复、再上格」的排序在 2023–2026 依然正确，`random.seed(time)` 类题目比 HNP 快一个数量级。
- **L3｜SM2 国密栈**：条件可用。SM2 的 `e = ZA || M` 哈希结构没变，2023 年后国内比赛多用 `gmssl` 3.x 的 Python 绑定，其默认用户标识是 `1234567812345678`；手写 ZA 时漏掉或改掉这个常量会让 h 全错，格解出的 d 看起来随机，排查成本极高。
- **L4｜题型**：仍然成立。2023–2026 仍是「给 3–20 条签名 + k 的高/低位」的主形态，但分叉出两类新变体：区间泄露（`k ∈ [L,R]`）与私钥偏短（`d < 2^128`），后者把界并入格能显著降维；正文「多比特/非均匀泄露」一节正好是这两类的入口，先判断泄露模型再建格仍是铁律。
- **验证**：先 `python -c "import fpylll; print(fpylll.__version__)"` 与 `sage --version` 确认格库与代数环境，再用已知私钥造 8 条 k 高位泄露 32 bit 的签名喂进正文模板，恢复出的 d 必须能回代至少 3 条签名满足 `s*k ≡ h + r*d (mod n)`，能回代才算主路径在本机成立。

## 攻击链与解题流程

### Step 1：确认 nonce 泄露模型并清洗数据

**目的**：把题面给的「部分信息」翻译成统一的 `(a_i, b_i, K_i, B)` 四元组，避免用错公式。

**命令**：

```bash
python -c "
from hashlib import sha256
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
r,s,h = 0x11,0x22,0x33
a = r*pow(s,-1,n)%n; b = h*pow(s,-1,n)%n
print(hex(a), hex(b))
"
```

**失败分支**：若 `pow(s,-1,n)` 抛 `ValueError`，说明 `s` 与 `n` 不互素（极罕见，通常是数据抄错或 `n` 用了素数域 `p`）；改用 `gcd(s,n)` 检查，非 1 则换 `n` 的值重试。

### Step 2：判断是否需要格，还是可直接代数求解

**目的**：用最小代价拿 flag，避免把一分钟的题做成三小时。

**命令**：

```python
from collections import Counter
rs = Counter(r for r,s,h in sigs)
dup = [r for r,c in rs.items() if c > 1]
print("重复 r:", dup)
if dup:
    r = dup[0]; (r1,s1,h1),(r2,s2,h2) = [x for x in sigs if x[0]==r][:2]
    k = (h1-h2) * pow(s1-s2,-1,n) % n
    d = (s1*k - h1) * pow(r1,-1,n) % n
```

**失败分支**：无重复 `r` 且 nonce 生成代码看不到任何截断，说明泄露可能藏在「`k` 与消息相关」或「`k` 复用自固定池」，回到题面找 `k` 的来源，必要时用已知明文对 `k` 做穷举（`k < 2^32` 时）。

### Step 3：构造格并按泄露类型缩放

**目的**：把「近似公共向量」问题塞进 LLL，让短向量直接编码私钥。

**命令**：

```bash
sage -python hnp.py --sigs sigs.json --bits 128 --mode msb --delta 0.99
# 或纯 fpylll：
python hnp_fpylll.py --n 0xFFFF... --B 0x1000... --M 0x4000...
```

**失败分支**：若 LLL 跑完没有「最后一维等于 `M`」的行，先降 `delta` 到 0.75 重跑；仍失败则把 `B` 放大 4 倍（误差估计偏保守会导致真解被压得太短而排不进前几行），再失败则改 CVP 用 Babai 最近平面。

### Step 4：从短向量恢复私钥并回代验证

**目的**：排除「短向量是假解」的情况，确保 `d` 正确。

**命令**：

```python
cands = []
for i in range(mtx.nrows):
    row = [mtx[i, j] for j in range(mtx.ncols)]
    if abs(row[-1]) == M:
        cands.append(row[0] % n)
for d in set(cands) | {n - c for c in cands}:
    if all((s*k - h - r*d) % n == 0 for r,s,h,k in zip(rs_, ss_, hs_, ks_)):
        print("d =", hex(d))
```

**失败分支**：若多个候选都通过 1–2 条验证但互不相等，说明样本里混了错误数据（如某条 `h` 截断错），用 RANSAC 思路每次剔除一条重跑，直到剩余样本给出一致 `d`。

### Step 5：把 `d` 转成 flag 并交叉验证

**目的**：CTF 里 `d` 往往不是最终答案，需要按题面编码（hex / bytes / 与 `p` 异或）。

**命令**：

```python
from Crypto.Util.number import long_to_bytes
print(long_to_bytes(d))
# 或 d 是 AES 密钥时：
# key = sha256(long_to_bytes(d)).digest()[:16]
```

**失败分支**：若 `long_to_bytes(d)` 不是可打印 ASCII，检查题面是否要求 `d mod p`、`d` 的字节序（大端/小端）、或 `d` 先做 `sha256` 再取前 16 字节；若都不对，回 Step 4 检查是否解出了 `n-d`。

## 常见变体与绕过

- **nonce 完全重用**：两条签名 `r` 相同，`k = (h1-h2)/(s1-s2)`；判据是两条签名的 `r` 字节完全相同。
- **nonce 线性相关**：`k_i = c + i*step`，相邻 `k` 差固定；判据是连续签名的 `s` 呈现规律性，可先用 `k_i - k_{i+1}` 构造差分方程消去 `d`。
- **nonce 与私钥线性相关**：`k = u*d + v`，代入签名方程得 `s*(u*d+v) = h + r*d`，直接解一元同余；判据是题目给 `k` 的生成公式而非「部分比特」。
- **高位泄露但带噪声**：`k >> l` 有 ±1 的误差；判据是回代时 `|a*d+b-K|` 略大于 `B`，把 `B` 乘 2 并加一条冗余样本。
- **低位泄露 + 模 2 的幂**：`k mod 2^t` 已知但 `t` 不是 8 的倍数；判据是 `k` 的位宽不被 8 整除，变换时用 `2^t` 而非 `256`。
- **非相邻样本**：题目只给第 1、3、7 条签名；判据是签名序号缺失，格构造不受影响，只需保证 `a_i, b_i` 对应正确。
- **私钥本身短**：`d < 2^128`；判据是 `d*G` 的 x 坐标看似随机但题面暗示「弱私钥」，把 `d` 的界作为额外约束，或直接 BSGS。
- **曲线阶非素数**：`n` 有小因子；判据是 `n` 可分解，先在小因子子群上解 `d mod q`，再 CRT 合并。
- **哈希未截断**：`h` 用了完整 512 位 SHA512；判据是 `h > n`，必须先 `h % n` 或按位右移，否则方程不成立。
- **SM2 方程套 ECDSA 模板**：直接套会得到错的 `d`；判据是曲线参数含 `a=FFFFFFFE...`，必须用 `s = (1+d)^{-1}(k-rd)` 重推。

## 工具与脚本模板

- `fpylll`：`LLL.reduction(mtx, delta=0.99)`，纯 Python 绑定，适合维度 ≤ 100 的 HNP。
- `fpylll` BKZ：`BKZ.reduction(mtx, BKZ.Param(block_size=20, max_loops=4))`，维度 80–150 时比 LLL 成功率高。
- `SageMath`：`Matrix(ZZ, ...).LLL()`，语法更顺，`solve_left` 可做 CVP 后处理。
- `SageMath` 的 `IntegerLattice`：`IntegerLattice(B).closest_vector(t)`，一行做 CVP。
- `ecdsa` 库：`SigningKey.from_secret_exponent`，用于本地生成模拟样本验证模板。
- `pycryptodome`：`Crypto.Util.number.long_to_bytes`、`inverse`，处理编码与模逆。
- `sympy.ntheory.modular.crt`：CRT 合并多子群结果。
- `gmpy2`：`invert`、`iroot`，大数运算比原生 `pow` 快 3–5 倍。
- `randcrack`：`RandomCracker(32).submit(...)`，MT19937 状态恢复，`k` 由 `random` 模块生成时优先。
- `z3-solver`：`Solver()` 处理「`k` 落在离散集合」的非标准约束。
- `python-flint`：`fmpz_mat` 的 LLL，比 Sage 轻量，适合脚本化。
- 一行验证：`python -c "from ecdsa import SECP256k1; print(SECP256k1.order)"` 确认 `n` 值。

```python
# 最小可跑模板：msb 泄露 + embedding，依赖 fpylll
from fpylll import IntegerMatrix, LLL, BKZ
from hashlib import sha256

def hnp_msb(n, sigs, l, delta=0.99, bs=0):
    N = len(sigs)
    B = 1 << (n.bit_length() - l)
    M = B
    m = IntegerMatrix(N + 2, N + 2)
    for i, (r, s, h, K) in enumerate(sigs):
        a = r * pow(s, -1, n) % n
        b = h * pow(s, -1, n) % n
        m[i, 0] = n
        m[i, i + 1] = B
        m[N, i + 1] = (K - b) % n
    m[N + 1, N + 1] = M
    if bs:
        BKZ.reduction(m, BKZ.Param(block_size=bs))
    else:
        LLL.reduction(m, delta=delta)
    out = []
    for i in range(m.nrows):
        if abs(m[i, N + 1]) == M:
            out.append(m[i, 0] % n)
    return out
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| LLL 跑完没有任何行最后一维等于 `M` | `B` 与实际误差量级不符，真解不够短 | 把 `B` 按误差上界重算，或乘 2–4 倍重跑 |
| 解出的 `d` 回代全不通过 | `h` 未按 `n` 位宽截断，常数项整体偏移 | 用 `h >> (256 - n.bit_length())` 重算 `b_i` |
| 多个候选都通过 1 条验证 | 维度太低，短向量不唯一 | 增加样本到 `N*l ≈ 300`，或提高 `delta` |
| 程序报 `pow(s,-1,n)` 无解 | 传入的 `n` 是素数域 `p` 而非群阶 | 从曲线参数取 `order`，别用 `p` |
| 低位泄露套高位模板得到随机 `d` | 未做 `2^{-l}` 变换，方程两边量级错 | 先乘 `2^{-t}` 再代入，见核心知识点的代码块 |
| SM2 题解出错误 `d` | 方程形式与 ECDSA 不同（`(1+d)^{-1}`） | 按 SM2 规范重推，别硬套模板 |
| BKZ 跑了几小时没结果 | 维度 > 120 且 `B` 估计过小 | 先做样本子集筛选，降到 60–80 维再跑 |

- 验证：解出的 `d` 满足 `d*G == P`（公钥）才算对，仅回代 1 条签名可能是巧合。
- 验证：至少 3 条独立签名的 `s*k ≡ h + r*d (mod n)` 同时成立，才排除「某条数据脏」。
- 验证：把同一 `d` 代回「没参与格构造」的留出样本，全部通过才算真正恢复。
- 验证：模拟数据（自选 `d`、自造 `k`、按 `l` 截断）能 100% 恢复，才说明模板参数对。
- 验证：LLL 输出的短向量范数与 `B*sqrt(N)` 同量级，若大一个数量级说明归约不充分。

## 进阶方向

- 研究「部分比特 + 已知汉明重量」的混合约束：用 `popcount(k)=w` 做额外过滤，观察所需样本数能否从 `N*l≈300` 降到 200 以下。
- 测试 `B` 的自适应选取：用前 10 条样本估计误差经验分布，取 95 分位作为 `B`，对比固定理论界的成功率。
- 把 HNP 推广到「`k` 服从截断高斯」：此时误差非均匀，标准 embedding 不再最优，可试加权格（每行对角乘 `1/sigma_i`）。
- 实验 `BKZ` 的 `block_size` 与维度关系：在 60/80/100 维上扫描 `block_size ∈ {10,15,20,25,30}`，记录成功率与耗时曲线。
- 对比「先筛样本再构造」与「全样本 + 高维格」两条路线的实际耗时，找出 `N` 的拐点。
- 研究 SM2 nonce 泄露的专门构造：`(1+d)^{-1}` 让方程非线性化，需要把 `1+d` 作为新未知量做变量替换，验证能否复用同一 embedding。
- 探索「nonce 由弱 PRNG 生成但状态部分已知」的混合攻击：先用 `randcrack` 恢复 MT 状态，把剩余不确定性作为小误差代入 HNP。

## 参考来源

- SEC1 v2: Elliptic Curve Cryptography, Certicom Research — https://www.secg.org/sec1-v2.pdf （访问于 2026-12-13）
- FIPS 186-5: Digital Signature Standard (DSS), NIST — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf （访问于 2026-12-13）
- Howgrave-Graham, "Finding Small Roots of Univariate Modular Equations Revisited", 1997 — https://link.springer.com/chapter/10.1007/BFb0024458 （访问于 2026-12-13）
- Boneh & Venkatesan, "Hardness of Computing the Most Significant Bits of Secret Keys in Diffie-Hellman and Related Schemes", CRYPTO 1996 — https://link.springer.com/chapter/10.1007/3-540-68697-5_11 （访问于 2026-12-13）
- Nguyen & Shparlinski, "The Insecurity of the Digital Signature Algorithm with Partially Known Nonces", 2002 — https://link.springer.com/article/10.1007/s00145-002-0021-3 （访问于 2026-12-13）
- fpylll 文档（LLL/BKZ 参数） — https://fpylll.readthedocs.io/ （访问于 2026-12-13）
- SageMath 官方文档（IntegerLattice、LLL） — https://doc.sagemath.org/html/en/reference/ （访问于 2026-12-13）
- GB/T 32918 SM2 椭圆曲线公钥密码算法（国密标准说明） — https://www.oscca.gov.cn/ （访问于 2026-12-13）
