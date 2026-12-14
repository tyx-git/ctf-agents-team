---
title: STARK 与 FRI：算术化、低度测试与证明伪造
categories: ["crypto"]
topics: ["stark", "fri", "air", "merkle commitment", "low-degree test", "zero-knowledge"]
signals: ["stark", "fri", "air", "merkle", "proof forgery", "low degree", "field extension"]
load_when: 当题目给出 STARK/FRI 验证器或证明文件，要求利用域参数、承诺或查询抽样的缺陷伪造证明时加载。
---

# STARK 与 FRI：算术化、低度测试与证明伪造

> **适用版本**：FRI/STARK（Ben-Sasson 等 2018 协议）、Winterfell 0.13【需实测】、Plonky2；示例 Python 3.12.6【已验证】
> **最后更新**：2026-12-04
> **覆盖**：AIR 算术化、域扩张与低度测试、FRI 折叠、Merkle 承诺、查询抽样与安全参数、STARK/SNARK 对比、CTF 伪造路径
> **参考**：STARK/FRI 论文、ethSTARK、Winterfell、stark101、Anatomy of a STARK（文末 8 条）

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

**第一信号**

- 附件含 `verify.py`、`verifier.rs` 或 `proof.json`，字段出现 `commitments`、`queries`、`fri`、`trace`。
- 源码出现 `modulus`、`blowup`、`num_queries`、`fold`、`merkle`、`transcript` 等标识符。
- 目标是「让 verify 输出 True / 返回 flag」，而不是恢复某个密钥：攻击面是证明系统本身。
- Rust 依赖 `winterfell`/`winter-prover`，JS 出现 `starknet`、`@scure/starknet`，Python 出现 `stark101` 风格的教学实现。

**5 分钟命令清单**

```bash
ls -la; find . -maxdepth 3 -type f \( -name '*verif*' -o -name '*prover*' -o -name '*fri*' \)
grep -nE 'p *=|modulus|blowup|rate|num_queries|n_queries|fold|merkle|sha256|blake' verify.py
grep -nE 'assert|raise|return False|return True' verify.py | head -40
python3 - <<'PY'
p = 18446744069414584321
print("2-adicity:", ((p - 1) & -(p - 1)).bit_length() - 1)
PY
```

**现象→推断**

| 现象 | 推断 |
|---|---|
| 证明含多层哈希路径、体积随 trace 对数增长 | 典型 FRI/STARK，重点看折叠与查询 |
| verify 只检查长度或恒返回 True | 验证器桩，构造最小/空证明即可 |
| 域模数小于 2^32，或没有扩张域 | 域太小，挑战可枚举、碰撞易找 |
| `num_queries` ≤ 8 且 blowup ≤ 2 | 安全位不足，可重掷承诺做 grinding |
| Merkle 用 `a+b mod p`、XOR 或截断哈希 | 承诺可锻，伪造路径或碰撞 |
| trace 行数不是 2 的幂 | 补零、zerofier 或域索引存在实现缺陷 |

**证据等级**：本文 `【已验证】` 表示在 Python 3.12.6 实跑；`【需实测】` 表示依赖具体库版本或参数；`【仅推测】` 表示待验证的攻击猜想。未标注处为协议定义或论文结论。

## 核心知识点

### 算术化：执行轨迹与 AIR

- 轨迹是矩阵 `T ∈ F^{n×w}`：n 步、w 个寄存器；每列插值成次数小于 n 的多项式 `f_j(x)`，在域 `D={ω^0,…,ω^{n-1}}` 上取轨迹值。
- 转移约束 `P_k(T_i, T_{i+1}) = 0`（i=0..n-2）；边界约束 `f_j(ω^i) = pub_j`。Fibonacci 例子：寄存器 (a,b)，约束 `a_{i+1}=b_i`、`b_{i+1}=a_i+b_i`，轨迹 1,1,2,3,5,8,…。
- 转移约束只在前 n-1 个点为零，故除以 zerofier：常见约定排除末行，`Z_T(x)=(x^n-1)/(x-ω^{n-1})`；若实现排除首行则分母为 `x-1`，必须与代码一致。
- 商 `Q_k=P_k/Z_T` 的次数不超过 `(d_k-1)(n-1)`，d_k 为约束度数；组合 `C(x)=Σ γ^k Q_k(x)` 后对 C 做低度测试，即证明全部约束成立。
- 公开输入必须同时进入边界约束与 transcript，否则同一证明可复用于不同 statement。

### 域、域扩张与低度测试

- FRI 需要光滑的 2-adic 域：`p-1=2^s·m`，求值域是阶为 `2^k` 的子群。Goldilocks `p=2^64-2^32+1`（s=32）、BabyBear `p=15·2^27+1`（s=27）、Mersenne-31 `p=2^31-1`（s=1，需 circle group）。
- 低度测试：给定 oracle `f:D→F`，判定 `deg f < d`，其中 `|D|=n=ρ^{-1}d`，ρ 为 rate（blowup 的倒数）。
- Schwartz–Zippel：非零多项式 deg d 在 F 上最多 d 个根，随机点误判概率不超过 `d/|F|`。基域只有 64 bit 时，挑战应取自扩张域 `F_{p^2}`/`F_{p^3}`，否则安全上限约 64 bit【需实测】。
- 查询安全位工程估算：`q·log2(1/ρ)`；ρ=1/8、q=30 约 90 bit。严格界含 proximity gap 与哈希碰撞项，见 FRI 论文定理【仅推测：具体实现需按论文重算】。
- 域元素编码必须唯一且定长（如 Goldilocks 用 8 字节小端），否则同一个值有多种承诺表示。

### FRI 折叠：x → x²

- 把 f(x) 拆成偶奇部分：`f(x)=f_e(x²)+x·f_o(x²)`，`deg f_e, f_o < d/2`。
- 验证者给 α，证明者提交 `f_1(y)=f_e(y)+α·f_o(y)`，`deg f_1 ≤ ⌊(d-1)/2⌋`；重复 log2 d 轮后得到常数。
- 一致性等式：`f_1(x²) = (f(x)+f(-x))/2 + α·(f(x)-f(-x))/(2x)`；验证者需同时打开 x 与 -x（层大小为 m 时索引 i 与 i+m/2）。
- 每层做 Merkle 承诺；α 必须由承诺后的 transcript 哈希导出（Fiat–Shamir），否则证明者可先看 α 再选多项式。
- 度数为奇数时折叠只保证向下取整减半：15→7→3，不是 15→8。

### Merkle 承诺与查询抽样

- 叶子是域元素的规范编码，节点 `H(left‖right)`；根写入 transcript。建议域分离标签，避免叶子与内部节点歧义。
- 层大小为 m 时，打开索引 i 需要镜像 i+m/2 的值以及两条路径；验证者重算根并检查折叠等式。
- 绑定依赖碰撞阻力；截断哈希、线性哈希（XOR/加法）、不绑定索引都会让承诺可锻。
- 查询索引由 FS 从 transcript 导出，证明者不可预知；若查询固定为 `0..q-1`，只需伪造这些位置。
- 安全性 = 查询未命中的概率 + 哈希碰撞概率；常见目标 100–128 bit，q 与 blowup 按此选择。

### STARK 与 SNARK 的差异

| 维度 | STARK | SNARK |
|---|---|---|
| 设置 | 透明，仅需哈希与公开随机 | Groth16 需可信设置；PLONK 需 SRS |
| 假设 | 抗碰撞哈希（后量子） | 配对或离散对数（非后量子） |
| 证明大小 | 数十至数百 KB【需实测】 | 数百 B 至数 KB【需实测】 |
| 证明时间 | O(n log n) FFT，无 MSM | 以 MSM 为主 |
| 验证 | O(log² n) 哈希 | O(1) 配对 |
| 递归 | 哈希友好 | 曲线与配对友好 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FRI 低度测试、折叠等式与 Schwartz–Zippel 界）｜L2 实现/库层（Winterfell、Plonky2/Plonky3、哈希与 transcript 的具体版本行为）｜L3 工具/环境层（Rust MSRV、离线靶机、Python 教学实现的版本）｜L4 题型/出题层（stark101 教学题、Rust verifier 伪造题还是 zkVM 传参题）。
- **L1｜FRI 低度测试与可靠性界**：仍然成立。2018 年的协议定理不变，`deg f < d` 的误判概率仍由 `d/|F|` 控制；但工程上把 `q·log2(1/ρ)` 当安全位在 blowup 与 proximity gap 边上偏乐观，题目给 `num_queries ≤ 8` 且 `blowup ≤ 2` 时基本可以直接打。
- **L1｜域选择与 2-adicity**：仍然成立。Goldilocks `p = 2^64-2^32+1`（2-adicity 32）与 BabyBear `15·2^27+1`（27）仍是主流求值域；Mersenne-31 `p = 2^31-1` 的 2-adicity 只有 1，必须配 circle group，2023 年后 Plonky3 一系正是这么做的，看到 `p = 2^31-1` 就不能套普通 FRI 的 `ω^k` 子群。
- **L2｜Winterfell 0.13（2025）的 transcript 变更**：窗口收窄。0.13.0（2025-06-13）把 OOD 求值改成只吸收一次进 transcript，属于 breaking change，0.13.1（2025-07-19）修了 `rand_vector` 在 `n = 0` 时的 panic 并把 MSRV 提到 Rust 1.87；题目锁 0.12 时挑战顺序与 0.13 不同，照本文重放 transcript 会对不上。
- **L2｜Winterfell 没有零知识模式**：仍然成立。0.13.1 依旧不对 trace 加随机化、不对承诺加盐，证明里带着执行轨迹的求值，手握 proof 就能读回 witness；所以“伪造证明骗过 verify”与“从 proof 反推 witness”是两类题，本文的伪造路径只解决前者。
- **L2｜Plonky2 到 Plonky3/stwo 的参数迁移**：窗口收窄。2024 年起新实现普遍改用 `log_blowup`/`num_queries` 的显式参数与 Poseidon 或 Blake3 的 transcript，Plonky2 时代写死参数组合的脚本在 Plonky3 里不再等价；读参数要按代码里的实际常量，不要按老旧教程里的默认值。
- **L2｜哈希与 Fiat–Shamir 绑定**：仍然成立。SHA-256 仍是教学实现的默认，Rust 侧多用 Blake3（Winterfell 的 `RandomCoin` 默认就是 Blake3），真正决定安全性的是 transcript 有没有吸收公开输入与电路描述；不吸收就能跨 statement 重用证明，这条与库版本无关。
- **L3｜Rust 工具链 MSRV**：窗口收窄。winterfell 0.13 要求 Rust 1.87（2025-05 发布），Ubuntu 24.04 自带 1.75，`cargo build` 会直接失败；离线靶机要预置 toolchain 或 vendor 依赖，2024 年前的老题在 CI 上也常因此编译不过。
- **L3｜Python 3.12.6 的教学实现**：仍然成立。stark101 风格的纯 Python verifier 在 3.12 跑通，本文 5 分钟清单里的 `grep -nE 'p *=|blowup|num_queries'` 照跑即可；3.13（2024-10）的移除项与本题无关，4300 位的整数转字符串限制也碰不到 64 位域元素。
- **L4｜题型迁移**：条件可用。2019–2021 多为 stark101 教学题（改一个参数让 verify 通过），2023 年后出现“给 Rust verifier 与 proof.json 让你伪造”，2024–2026 更常是 zkVM（RISC Zero、SP1）的 host 与 guest 分离题，攻击面从 FRI 参数转到传参与公开输入绑定。
- **验证**：先用 `python3 -c "p=2**64-2**32+1; print(((p-1)&-(p-1)).bit_length()-1)"` 确认域的 2-adicity，再 `grep -n "num_queries\|log_blowup\|rate" verify.py` 对齐参数，最后 `cargo tree -i winterfell` 或 `pip show` 锁定版本；三者与本文假设不符时按实际参数重算安全位，再决定伪造策略。

## 攻击链与解题流程

### Step 1 读验证器、锁定参数

- **目的**：拿到域 p、扩张次数、trace 长度 n、度数上限 d、blowup、查询数 q、哈希与 FS 顺序。
- **命令**：
```bash
sed -n '1,240p' verify.py
grep -nE 'def |assert|degree|blowup|queries|transcript|hash' verify.py
python3 verify.py proof.json; echo "exit=$?"
```
- **前提**：有源码或可本地运行验证器；能生成诚实证明作为基线。
- **失败分支**：只有二进制→黑盒改字段观察报错；没有 prover→按 AIR 定义自写最小 prover。

### Step 2 审计 AIR 约束覆盖

- **目的**：确认转移、边界、末行、公开输入都被约束，且 zerofier 与域匹配。
- **命令**：`grep -nE 'constraint|boundary|transition|zerofier|last' *.py`；把轨迹末行改成任意值，重新生成证明再跑 verify。
- **前提**：能改轨迹并重新生成证明。
- **失败分支**：约束完整→转向 FRI 参数与承诺层；prover 不可改→只做验证器输入变异。

### Step 3 审计 FRI 参数与挑战生成

- **目的**：计算安全位，寻找小域、低 q、α 可预测、缺少最终度数检查等弱点。
- **命令**：`python3 -c 'import math; q=30; rho=1/8; print(q*math.log2(1/rho))'`（按实际 q、ρ 替换）；`grep -nE 'random|seed|sha256|alpha|challenge' verify.py`。
- **前提**：知道 q 与 blowup；能读到 α 生成代码。
- **失败分支**：参数达标→查 Merkle 绑定、编码与索引计算。

### Step 4 构造伪造证明

- **目的**：用最小改动让 verify 接受错误 statement（错误输出、错误公开输入或跳过检查）。
- **命令**：复制诚实 prover，改轨迹、多项式或承诺；用验证器同款 FS 重算 α 与查询索引，本地循环直到通过。
- **前提**：已定位至少一个缺口；伪造可离线重试。
- **失败分支**：单点缺口被其他检查兜住→组合利用（小域加固定查询）或改攻承诺碰撞。

### Step 5 本地复验与提交

- **目的**：确保提交的 proof 在原始验证器与远程环境都稳定通过。
- **命令**：`python3 verify.py forged.json && echo OK`；对 proof 做字节级比对，确认编码（大小端、是否取模）。
- **前提**：远程使用同一 verifier 与参数。
- **失败分支**：远程随机挑战或限时→固定种子/拦截 RNG；仍失败→回 Step 2 重新审计约束。

## 常见变体与绕过

- **缺边界约束**：只校验转移关系，任何满足递推的初始值都被接受；伪造轨迹把输出改成目标值。
- **末行未约束**：转移只跑 i<n-1，最后一行的寄存器可任意；把 flag 编码进末行。
- **域太小**：p 为 16/32 bit 且无扩张域，α 空间小；枚举 α 或解方程构造能过查询的多项式。
- **查询太少或固定**：q=1–4 或索引写死 `range(q)`；重掷承诺做 grinding，命中概率约 `(1-δ)^q`。
- **承诺可锻**：Merkle 用 `a+b mod p`、XOR、截断 SHA 或不绑定索引；构造碰撞或复用路径。
- **FS 弱绑定**：α 只哈希公开输入、不哈希承诺，或先给 α 后提交；证明可在 statement 间移植。
- **折叠实现错**：用 `f_e+α·x·f_o`、漏掉 1/(2x) 因子或镜像索引用 `i^1`；prover 与 verifier 一起错时可能被绕过。
- **拒绝服务式**：超大 n 或畸形编码让 verifier 崩溃并默认放行（少见，需实测）。

## 工具与脚本模板

### 依赖与版本

| 工具/包 | 版本 | 用途 | 标准库替代 |
|---|---|---|---|
| Python | 3.12.6【已验证】 | 运行下方示例 | — |
| sympy | 1.13.x【需实测】 | 插值、多项式除法 | 手写 Horner 加 `pow(a,p-2,p)` |
| numpy | 2.x【需实测】 | 批量求值与 FFT | 列表推导加纯 Python 循环 |
| winterfell | 0.13.x【需实测】 | Rust STARK 参考实现 | 无 |
| stark101 | 教学快照【需实测】 | 分步教学实现 | 无 |

### 最小可复现示例

纯标准库，`python3 fri_demo.py` 直接运行；输出由固定 LCG 与 SHA-256 标签决定，无随机性。

```python
#!/usr/bin/env python3
# 纯标准库 FRI 折叠 + 低度测试（Goldilocks 域，域大小 32，度数上限 16）
# α 用固定标签哈希模拟 Fiat–Shamir；真实协议必须吸收承诺与公开输入
import hashlib

P = 2**64 - 2**32 + 1      # Goldilocks, 2-adicity = 32
G, K = 7, 5                # 生成元，域大小的指数
N = 1 << K
W = pow(G, (P - 1) >> K, P)
assert pow(W, 1 << (K - 1), P) == P - 1

def horner(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % P
    return acc

def trim(coeffs):
    while len(coeffs) > 1 and coeffs[-1] == 0:
        coeffs.pop()
    return coeffs

def fold(coeffs, alpha):
    even, odd = coeffs[0::2], coeffs[1::2]
    out = []
    for i in range(max(len(even), len(odd))):
        e = even[i] if i < len(even) else 0
        o = odd[i] if i < len(odd) else 0
        out.append((e + alpha * o) % P)
    return trim(out)

def merkle_root(vals):
    layer = [hashlib.sha256(v.to_bytes(8, "little")).digest() for v in vals]
    while len(layer) > 1:
        layer = [hashlib.sha256(layer[i] + layer[i+1]).digest()
                 for i in range(0, len(layer), 2)]
    return layer[0].hex()

def lcg(seed):
    x = seed
    while True:
        x = (x * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        yield x

g = lcg(20261204)
coeffs = [next(g) % P for _ in range(16)]
coeffs[-1] |= 1

print("field p =", P, "| 2-adicity =", 32)
print("omega order check: omega^16 == p-1 ->", pow(W, 16, P) == P - 1)
print("initial: deg =", len(coeffs) - 1, "| domain size =", N)

a1 = int.from_bytes(hashlib.sha256(b"fri-round-1").digest(), "big") % P
a2 = int.from_bytes(hashlib.sha256(b"fri-round-2").digest(), "big") % P
f1 = fold(coeffs, a1)
f2 = fold(f1, a2)
print("round 1: deg =", len(f1) - 1, "| domain size =", N // 2, "| alpha1 = 0x%016x" % a1)
print("round 2: deg =", len(f2) - 1, "| domain size =", N // 4, "| alpha2 = 0x%016x" % a2)

evals = [horner(coeffs, pow(W, i, P)) for i in range(N)]
inv2 = pow(2, P - 2, P)
folded = []
for i in range(N // 2):
    x = pow(W, i, P)
    fx, fnx = evals[i], evals[i + N // 2]
    folded.append(((fx + fnx) * inv2 + a1 * (fx - fnx) * pow(2 * x, P - 2, P)) % P)
direct = [horner(f1, pow(W, 2 * i, P)) for i in range(N // 2)]
print("fold consistency max diff =", max((a - b) % P for a, b in zip(folded, direct)))
print("low-degree check (deg <= 3 after 2 folds):", "PASS" if len(f2) - 1 <= 3 else "FAIL")

bad = coeffs + [next(g) % P for _ in range(16)]
bad[-1] |= 1
bad_deg = max(i for i, c in enumerate(bad) if c)
b1 = fold(bad, a1)
b2 = fold(b1, a2)
print("malicious poly: initial deg =", bad_deg)
print("  round 1 deg =", len(b1) - 1, "| round 2 deg =", len(b2) - 1)
print("  low-degree check:", "FAIL (deg %d > 3)" % (len(b2) - 1) if len(b2) - 1 > 3 else "PASS")

print("merkle root (first 16 hex) =", merkle_root(evals)[:16])

# 期望输出:
# field p = 18446744069414584321 | 2-adicity = 32
# omega order check: omega^16 == p-1 -> True
# initial: deg = 15 | domain size = 32
# round 1: deg = 7 | domain size = 16 | alpha1 = 0xdb262357a5f2b18d
# round 2: deg = 3 | domain size = 8 | alpha2 = 0xd94609f5ebb69f1b
# fold consistency max diff = 0
# low-degree check (deg <= 3 after 2 folds): PASS
# malicious poly: initial deg = 31
#   round 1 deg = 15 | round 2 deg = 7
#   low-degree check: FAIL (deg 7 > 3)
# merkle root (first 16 hex) = 61ac811ddc610c3d
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
|---|---|---|
| 把 trace 域大小 n 当成 FRI 求值域大小 | blowup 与度数上限算错，误收或误拒 | 打印 n、d、N=n·blowup、ρ=d/N 与约束度数逐项核对 |
| α 在承诺前生成 | 证明者可先看挑战再选多项式 | 记录 transcript 中承诺与 α 的先后，单测重放顺序 |
| Merkle 镜像索引用 `i^1` 代替 `i+n/2` | 打开失败或错误接受 | n=8 时逐点测试 i=0..7，检查 `-ω^i` 的索引 |
| 域元素编码不唯一（未取模、大小端混用） | 同一值两个承诺，root 不匹配 | 固定向量 {0,1,p-1} 的 8B 小端编码做回归 |
| 折叠度数按 d/2 向上取整 | 度数多 1，最终常数检查误判 | 用 15→7→3 的已知序列回归 |
| 查询数按每轮 q 重复计算安全位 | 安全位高估，实际可伪造 | 统计 proof 中实际打开次数，按 `q·log2(1/ρ)` 重算 |
| 忽略 Fiat–Shamir 的 grinding 成本 | 误判攻击不可行 | 估算重掷次数 `(1-δ)^{-q}`，与实际算力比较 |

## 进阶方向

- **DEEP 采样**：在域外随机点求值并绑定，提升 proximity gap 与安全位，减少查询数。
- **扩张域与塔式域**：Goldilocks 二次/三次扩张、BabyBear 四次扩张；挑战取自扩张域是 128 bit 安全的前提。
- **BaseFold/Binius**：用折叠式承诺替代 Merkle，二进制域上做 FRI，证明更小、更适合递归。
- **递归 STARK 与 IVC**：内层证明验证电路化，注意曲线与哈希循环、内层参数复用风险。
- **形式化验证**：用 Lean/Coq 证明 verifier 的可靠性，或对 FS transcript 做符号化检查。
- **攻击面扩展**：证明者 DoS、序列化歧义、跨 statement 重放、聚合证明中的子证明替换。

## 参考来源

1. STARK 论文（Ben-Sasson, Bentov, Horesh, Riabzev, 2018）：https://eprint.iacr.org/2018/046
2. FRI 论文（Fast Reed–Solomon IOP of Proximity, 2017）：https://eprint.iacr.org/2017/1347
3. ethSTARK Documentation：https://eprint.iacr.org/2021/582
4. Plonky2: Fast Recursive Arguments with PLONK and FRI：https://eprint.iacr.org/2022/1355
5. Winterfell（Facebook/Meta STARK 实现）：https://github.com/facebook/winterfell
6. stark101 教学仓库：https://github.com/starkware-industries/stark101
7. Anatomy of a STARK（Alan Szepieniec）：https://aszepieniec.github.io/stark-anatomy/
8. Plonky2 仓库：https://github.com/0xPolygonZero/plonky2

访问于 2026-12-04
