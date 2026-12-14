---
title: "CTF Crypto - Sumcheck 协议与 GKR"
categories: ["crypto"]
topics:
  - "多线性扩展与 sumcheck 轮次"
  - "GKR 分层电路与逐层归约"
  - "随机挑战可预测性与 Fiat-Shamir"
  - "度数上界与验证者代价"
  - "CTF 中的伪造证明构造"
  - "复杂度参数与实现库"
signals:
  - "交互日志每轮一个一元多项式，共 n 轮，阶数不超过 2"
  - "验证者维护 claim 链：claim ← g_i(r_i)，最后与 f(r) 比较"
  - "代码出现 prove_sumcheck、round_polys、final_claim、SumcheckProver"
  - "源码出现 mle、eq、chi、multilinear、fold 等多线性扩展记号"
  - "GKR 特征：layer、wiring、add_i、mult_i、V_0..V_d"
  - "证明大小 O(n·d)，验证者只做 O(n·d) 次域运算却声称验证 2^n 个点"
  - "挑战由 rand()、seed(time)、固定常量或小域随机数生成"
  - "域为 2^31-1 或 257 等小素数，可靠性界 n·d/|F| 偏弱"
load_when: "目标给出 sumcheck/GKR 证明、验证者只做少量域运算、或随机挑战可预测/未绑定转录时加载本文"
---

# CTF Crypto - Sumcheck 协议与 GKR

> **适用版本**：Sumcheck（LFKN 1992）与 GKR（STOC 2008）；实现参考 Plonky3、OpenVM、SP1、Stone、arkworks 的 sumcheck/GKR 模块，Thaler《Proofs, Arguments, and Zero-Knowledge》第 4–6 章
> **最后更新**：2026-12-13
> **覆盖**：多线性扩展、sumcheck 轮次与代价、GKR 逐层归约、挑战可预测性、伪造证明构造、复杂度参数
> **参考**：Thaler 教材、Plonky3、OpenVM、SP1、Stone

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

Sumcheck 题的结构高度固定：n 轮一元多项式 + 一条 claim 链 + 最后一次 `f(r)` 求值。识别之后，胜负几乎只取决于两件事——挑战能不能预测、最后一轮谁算 `f(r)`。

### 看到 X 说明 Y（判据）

- 交互记录里每轮一个一元多项式（2 或 3 个系数），轮数等于变量个数 n → 标准 sumcheck。
- claim 序列满足 `claim_{i+1} = g_i(r_i)` 且 `g_i(0) + g_i(1) = claim_i` → 看到这两条等式就等于看到协议本体。
- 源码出现 `prove_sumcheck`、`round_polys`、`final_claim`、`SumcheckProver`、`sumcheck` crate → 直接按该库的 API 找参数。
- 出现 `mle`、`eq`、`chi`、`multilinear`、`fold`、`fix_variables` → 多线性扩展层，攻防都在这一层。
- GKR 特征：`layer`、`wiring`、`add_i`、`mult_i`、`V_0..V_d`、`bookkeeping` → 逐层归约，最后落到输入层承诺。
- 证明对象很小（几 KB）而声称验证了 `2^n` 个点（n ≥ 20）→ 验证者只做了 `O(n·d)` 次运算，这就是 sumcheck 的复杂度不对称。
- 最后一轮出现对 `f(r_1,...,r_n)` 的直接求值（查表、承诺打开、电路重算）→ 这是唯一的「锚点」，其余都可伪造。
- 挑战由 `rand()`、`seed(time)`、`srand(0)`、固定常量生成 → 可预测，协议可靠性直接归零。
- 挑战由 `hash(transcript)` 生成，但 transcript 没吸收公开输入与电路描述 → 可跨 statement 重用。
- 域是小素数（`2^31-1`、`257`、`65537`）→ 可靠性界 `Σ deg_i / |F|` 可能只有 `10^-6` 级，可反复试。
- 证明 JSON 形如 `{"rounds": [{"coeffs": [c0, c1, c2]}, ...]}` → 字段名直接暴露轮数与度数。
- 验证者代码里 `assert len(coeffs) <= deg + 1` 缺失 → 度数无界，Schwartz-Zippel 失效。

### 看到 X → 下一步（决策）

- 挑战可预测（时间种子/固定值）→ 直接倒推构造整条链，声称任意 `H`，见「核心知识点」的伪造段。
- 挑战来自 `hash(transcript)` 且绑定了全部消息 → 转攻 `f(r)` 的求值路径：表是否可信、承诺是否校验。
- 最后一轮 `f(r)` 由 prover 提供 → 伪造 `f` 的求值，无需碰协议本身。
- 度数上界未检查 → 构造高次多项式在 `0,1,r` 三点匹配真值，使中间校验通过而实际和错误。
- GKR 的 `add_i/mult_i` 由 prover 给出且未验证 → 直接指定任意 wiring，把电路变成任意函数。
- 输入层未与 witness 承诺绑定 → 用任意输入层值，证明「存在满足条件的 witness」但不必是真的。
- 挑战空间小（|F| < 2^40）→ 计算成功概率，必要时重复 ≤ 1/p 次直到通过。
- 所有环节都严格 → 回到「电路本身有 bug」（欠约束），改用 PLONK/Halo2 那套思路找自由变量。

### 按序补测清单（命中即止）

1. 数轮数与每轮系数个数，确定 `n` 与 `deg`，与电路变量数对照。
2. 用题目代码跑一次诚实证明，确认 verifier 接受，记录每轮 `g_i` 与 `r_i`。
3. 打印 verifier 的随机源（`getrandbits`/`random`/`hash`），判断是否可复现。
4. 把最后一轮的 `f(r)` 改成常量 0，看重跑后是否仍通过（判断是否由 prover 提供）。
5. 把某一轮 `g_i` 的系数个数加 1，看是否被度数检查拦下。
6. 改 `claim_0` 为错误值，观察在第几轮被拒，定位校验最弱的环节。
7. 检查 GKR 的 `add_i/mult_i` 是否由 verifier 自行计算，还是从 proof 里读。

## 核心知识点

### 多线性扩展与 sumcheck 的基本轮次

- 多线性扩展：给定真值表 `f: {0,1}^n → F`，定义 `f̃(x) = Σ_b f(b)·χ_b(x)`，`χ_b(x) = ∏_i (x_i·b_i + (1-x_i)(1-b_i))`。
- `f̃` 对每个变量次数 ≤ 1，因此在任意点求值只需 `2^n` 次乘加，或沿 n 个方向折叠。
- 协议目标：证明 `H = Σ_{x ∈ {0,1}^n} f(x)`，verifier 只做 `O(n·d)` 次域运算。
- 第 i 轮：prover 发送 `g_i(X_i) = Σ_{x_{i+1..n} ∈ {0,1}} f(r_1,...,r_{i-1}, X_i, x_{i+1},...,x_n)`，次数 ≤ `deg_i`。
- verifier 先查 `g_i(0) + g_i(1) = claim_{i-1}`，再取随机 `r_i ← F`，令 `claim_i = g_i(r_i)`。
- 最后一轮 verifier 亲自算 `f(r_1,...,r_n)`，与 `claim_n` 比较；锚点就在这一步。
- 完备性：诚实 prover 每轮都满足等式；可靠性：`Pr[作弊通过] ≤ Σ deg_i / |F|`。
- 通信量 `n` 个多项式，每个 `deg_i + 1` 个域元素；`n = 20`、`deg = 2` 时约 60 个元素。
- 朴素 prover 每轮遍历 `2^{n-i}` 个点，总计 `O(2^n)`；Thaler 的 bookkeeping 让额外空间降到 `O(n)`。
- 度数上界是证明的一部分：没有 `deg_i` 检查，prover 可以用高次多项式在有限个查询点上「打补丁」。
- 真值表若来自电路，`f(r)` 的求值本身是 `O(S)`，GKR 把这步继续递归，避免 verifier 直接算。

### GKR 分层电路与逐层归约

- 电路分层 `L_0`（输入）到 `L_d`（输出），每层宽度 `2^k`，门只连相邻两层。
- 用 wiring predicate `add_i, mult_i: {0,1}^{2k} → {0,1}` 描述第 i 层的连接关系，电路公开则 predicate 公开。
- 输出层声明：`Ṽ_d = Σ_x add_d(x)·(Ṽ_{d-1}(x_a) + Ṽ_{d-1}(x_b)) + mult_d(x)·Ṽ_{d-1}(x_a)·Ṽ_{d-1}(x_b)`。
- 对每层跑一次 sumcheck，把「两个 `Ṽ_{d-1}` 求值」归约成下一层的两个求值点。
- 用随机线性组合 `α·v1 + v2` 把两个点合并成一个，代价是每层多一个挑战与两个求值。
- 总复杂度：prover `O(S log S)`，verifier `O(d log S)`，通信 `O(d log S)`，`S` 为门数。
- verifier 必须自己算 `add_i/mult_i` 的 MLE；若从 proof 里读，prover 可把任意函数伪装成电路。
- 输入层求值必须与 witness 承诺（Merkle/多项式承诺）一致，这是 GKR 与外部 statement 的唯一连接点。
- 层数 `d` 越大、每层越窄，verifier 的 `d log S` 越大；宽而浅对 verifier 更友好。
- 若把多层压成一层做一次大 sumcheck，prover 时间会退化到 `O(2^n)`，失去 GKR 的意义。
- 与 sumcheck 单独使用时一样，GKR 的每轮挑战都必须绑定该轮之前的所有消息。

### 随机挑战的可预测性与 Fiat-Shamir 结合

- 交互式模型下 `r_i` 由 verifier 真随机；非交互（Fiat-Shamir）下 `r_i = H(claim, i, g_1..g_i)`。
- 一旦 `r_i` 可预测，prover 就能从终点 `f(r)` 倒推整条链，对**任意**声称的 `H` 构造通过验证的证明。
- 倒推公式（`deg = 1`）：给定 `g_i(0)+g_i(1)=claim_i` 与 `g_i(r_i)=claim_{i+1}`，解得 `b = (claim_i - 2·claim_{i+1})·(1-2r_i)^{-1}`，`a = claim_{i+1} - b·r_i`。
- 退化点：`r_i = (p+1)/2` 时 `1 - 2r_i ≡ 0`，该轮无解，实现里必须重新采样（否则协议本身不可靠）。
- 挑战落在 `{0,1}`（小域随机或 `% 2`）→ 与校验点重合，攻击成本为零。
- 转录只绑 `g_i` 不绑电路描述/公开输入 → 同一证明可挪到另一电路或另一 statement。
- 域太小（`|F| = 257`）时，可靠性 `n·d/|F|` 可能大于 1，作弊一次就成功。
- Fiat-Shamir 的正确姿势：`H(protocol_tag, field, circuit_hash, public_inputs, round_index, previous_messages...)`。
- 若挑战在收齐全部 `g_i` 后才生成（批量挑战），prover 可先自适应再一次性出证明，等价于可预测。
- 实践中「可预测」常来自 `random.seed(int(time.time()))`、`srand(0)`、Docker 镜像里硬编码的种子。

### 常见实现缺陷与复杂度陷阱

- 度数上界 `deg_i` 未校验 → 可靠性证明失效，prover 可用高次多项式在 `0,1,r` 三点插值任意值。
- 最后一轮 verifier 用 prover 给的 `f(r)` 而不是自己算 → 整个锚点失效，伪造无需任何代数。
- 求值点未归约（`r_i ≥ p`）→ `r_i` 与 `r_i mod p` 表示同一点但哈希不同，可制造转录歧义。
- 用整数/浮点模拟域运算 → 溢出与精度误差，`g_i(0)+g_i(1)` 在边界上不等。
- 轮数 `n` 与电路变量数不一致（多一轮/少一轮）→ 最后一轮锚点对不上，攻击者可利用多出的自由度。
- `claim_0` 直接取 prover 输入而未与公开输出绑定 → 证明的是「某个和」，不是「这个电路的和」。
- 朴素 prover `O(2^n)` 在 `n = 24` 就爆内存；bookkeeping 版本时间不变但空间 `O(n)`。
- 验证者只检查最后一轮、跳过中间 `g_i(0)+g_i(1)` → 中间层完全自由。
- 空多项式（系数个数 0）或长度不匹配未拒绝 → 解析层越界，可注入额外字节。
- GKR 的 `add_i/mult_i` 由 prover 提供且不校验承诺 → 任意 wiring，电路可变成恒真函数。

### 攻击构造：伪造 sumcheck 证明

- 前提：挑战 `r_1..r_n` 可预测，且 `f(r)` 由 verifier 自己算（最严苛的情形）。
- 目标：对任意 `H ≠ Σ f` 构造 `g_1..g_n`，使 verifier 全部接受。
- 做法：从 `claim_n = f(r)` 出发，对 `i = n-1..0` 任选 `claim_i`（`i = 0` 时取 `claim_0 = H`），解出 `g_i`。
- 每轮的 `g_i` 由两个线性方程唯一确定（`deg = 1`），所以只需解 2×2 线性系统，无需任何搜索。
- 结果：`g_i(0)+g_i(1) = claim_i` 与 `g_i(r_i) = claim_{i+1}` 同时成立，最后 `claim_n = f(r)` 也成立。
- 这说明当挑战可预测时，sumcheck 的可靠性不是「降低」而是「完全消失」——任何 `H` 都能过。
- 若 `deg = 2`，每轮多一个自由度，同样可解；度数越高越容易，与「度数检查」的必要性互相印证。
- 若挑战不可预测，同样的倒推在 `r_i` 揭晓后失效：`g_i` 必须在 `r_i` 之前提交，成功概率 ≤ `deg/|F|`。
- GKR 场景下把同一构造逐层套用：每层用一个假 `Ṽ` 值倒推，最后在输入层用假的 witness 承诺圆上。

```python
# 依赖: 纯 python3.8+；演示「挑战可预测 => 任意 H 可伪造」
from itertools import product
import random

p = 2**61 - 1
n = 6
table = [(i * i + 3) % p for i in range(2**n)]   # 任意多线性 f 的真值表

def f_at(r):
    idx = 0
    for b in r:
        idx = (idx << 1) | b
    return table[idx]

def partial(fixed):
    s, free = 0, [i for i in range(n) if i not in fixed]
    for bits in product([0, 1], repeat=len(free)):
        idx = 0
        for i in range(n):
            bit = fixed[i] if i in fixed else bits[free.index(i)]
            idx = (idx << 1) | bit
        s += table[idx]
    return s % p

def forge(r, claim0):
    """从 f(r) 倒推，构造通过验证的 g_i；claim0 可以是任意值"""
    gs, nxt = [None] * n, f_at(r)
    for i in range(n - 1, -1, -1):
        cur = claim0 if i == 0 else random.randrange(p)
        b = (cur - 2 * nxt) * pow(1 - 2 * r[i], -1, p) % p
        a = (nxt - b * r[i]) % p
        gs[i], nxt = (a, b), cur
    return gs

def verify(r, gs, claim0):
    claim = claim0
    for i, (a, b) in enumerate(gs):
        if (a + (a + b)) % p != claim % p:
            return False
        claim = (a + b * r[i]) % p
    return claim == f_at(r)

r = [random.randrange(p) for _ in range(n)]      # 攻击者已知的挑战
real = sum(table) % p
gs = forge(r, 12345)                              # 声称和为 12345
print("真实和 =", real, "伪造通过 =", verify(r, gs, 12345))
```

| 场景 | 判据 | 动作 |
|---|---|---|
| 挑战固定种子 | 两次运行 `r_i` 相同 | 倒推构造，声称任意 `H` |
| 挑战来自哈希 | 转录字段可枚举 | 先删字段找绑定缺失 |
| `f(r)` 由 prover 给 | 改最后一轮仍通过 | 伪造锚点，无需碰协议 |
| 度数未检查 | 系数多一个仍通过 | 高次多项式在三点插值 |
| 轮数多一轮 | 多出的轮无对应变量 | 用额外自由度吸收误差 |
| 小域 `p = 257` | 可靠性界 > 1 | 重复查询直到通过 |
| GKR wiring 可注入 | 改 `add_i/mult_i` 仍通过 | 把电路换成恒真函数 |

```bash
# 先数轮数与每轮系数个数，判断协议参数
python3 - <<'PY'
import json
d = json.load(open("transcript.json"))
print("轮数 =", len(d["rounds"]), "度数集合 =", {len(r["coeffs"]) - 1 for r in d["rounds"]})
print("挑战来源字段 =", [k for k in d if "seed" in k or "rand" in k])
PY
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（sumcheck 的可靠性界、GKR 的逐层归约结构）｜L2 实现/库层（Plonky3、Winterfell、arkworks 的接口与 transcript 顺序）｜L3 工具/环境层（Rust MSRV、离线靶机、Python 教学实现）｜L4 题型/出题层（手写 sumcheck、Rust verifier 伪造题，还是 zkVM 的传参题）。
- **L1｜Sumcheck 的可靠性界**：仍然成立。1992 年的协议定理不变，作弊通过概率仍被 `Σ deg_i / |F|` 控制；2023 年后小域实现靠扩张域取挑战补安全位，题目若在 31 位基域取挑战且 `n·deg` 约为 `2^10`，单次成功率约 `2^-21`，重试几百次就能过。
- **L1｜GKR 的分层归约**：仍然成立。分层电路加 wiring predicate 的结构自 2008 年未变，`add_i`/`mult_i` 必须由 verifier 自己算多线性扩展，这一点仍是判定漏洞的核心；2024 年后 zkVM 把 GKR 放到外层、内层换 logup，攻击面整体外移到传参与公开输入绑定。
- **L2｜Plonky3 的 sumcheck 接口**：窗口收窄。2024 年起 Plonky3 成为主流 Rust 实现，把 `round_polys` 改成 `SumcheckProver` 加求值回调，轮数不再显式传参；照本文“数一元多项式个数等于变量数”的判据时要从 `challenges.len()` 反推 `n`，按数组长度硬编码的老脚本会读错。
- **L2｜同族 Winterfell 0.13（2025）的 transcript 变更**：窗口收窄。0.13.0（2025-06-13）起 OOD 求值只吸收一次进 transcript，0.13.1（2025-07-19）修 `rand_vector` 的 panic 并把 MSRV 提到 Rust 1.87；它虽走 AIR 加 FRI 而非 GKR，但 transcript 顺序变化同样会让本文“重放挑战”的脚本失效。
- **L2｜小域与扩张域挑战的取样位置**：条件可用。Mersenne-31 只有 31 位，2023 年后实现普遍从 `F_{p^2}` 或 `F_{p^4}` 取挑战；verifier 若仍在基域取样，Schwartz–Zippel 只给 31 位安全，可以直接枚举或找碰撞，判定点就是 `challenge = rand() % p` 这类代码。
- **L2｜度数上界检查**：仍然成立。每轮的 `len(coeffs) <= deg+1` 必须由 verifier 自己查，缺这一行 prover 就能用高次多项式在 `0`、`1`、`r` 三点打补丁；这条与库版本无关，自己写 verifier 的题目最常漏。
- **L3｜Rust 工具链 MSRV**：窗口收窄。Plonky3 与 winterfell 0.13 都要求 Rust 1.87（2025-05）以上，Ubuntu 24.04 自带 1.75，老题在离线靶机上常直接编译失败；要么预置 toolchain，要么 vendor 依赖，别在现场等 cargo 更新。
- **L3｜Python 3.12 与 3.13 的教学实现**：仍然成立。Thaler 教材风格的纯 Python sumcheck 在 3.12 跑通，本文补测清单前四条（数轮数、打印随机源、把末轮求值改成 0、多加一个系数）都能直接跑；3.13（2024-10）的移除项与本题无关，域元素也远小于 4300 位的转换上限。
- **L4｜题型迁移**：条件可用。2018–2021 是“手写 sumcheck 让你证明错误的和”，2023 年后改成“给 Rust verifier 或 proofs.json 让你伪造”，2024–2026 更多是 zkVM 的 host 传参与公开输入未绑定，本文“挑战可预测”与“转录未绑定”两条判据仍是最先要看的。
- **验证**：先跑一次诚实证明确认 verifier 接受并打印每轮 `g_i` 与 `r_i`，再把末轮的 `f(r)` 换成常量 0、把某轮系数个数加 1、把 `claim_0` 改成错误值各试一次；三次里任一仍通过，就说明本文对应的伪造路径在当前实现上还活着。

## 攻击链与解题流程

### Step 1 · 识别协议与参数

**目的**：确认是 sumcheck / GKR，拿到 `n`、`deg`、域 `p` 与轮数，决定攻击面。
**命令**：`python3 -c "import json;d=json.load(open('proof.json'));print(len(d['rounds']), [len(x['coeffs']) for x in d['rounds']][:5])"`。
**失败分支**：字段名对不上时看服务端源码的 `verify` 入口，`grep -n "round\|fold\|mle\|claim"`；二进制题目用 `rizin -A -qc 'afl~sum'` 找符号。

### Step 2 · 复现诚实流程

**目的**：确认自己算的 `g_i` 与题目一致，尤其真值表的索引顺序（大端/小端）。
**命令**：`python3 -c "from prover import honest; print(honest(r)[1] == sum(table) % p)"`。
**失败分支**：索引顺序反了会让 `f(r)` 与 `g_i` 都对不上，改 `idx = (idx << 1) | bit` 为 `idx |= bit << i` 再试。

### Step 3 · 探测挑战来源

**目的**：判断 `r_i` 是系统随机、时间种子还是转录哈希。
**命令**：`grep -rn "random\|seed\|urandom\|getrandbits\|hashlib\|sha256" --include=*.py .`；`strace -e getrandom,gettimeofday ./chal`。
**失败分支**：完全随机且不可预测时放弃伪造，转 Step 4 找 `f(r)` 求值路径的漏洞。

### Step 4 · 选择伪造点

**目的**：在「挑战可预测」「`f(r)` 由 prover 提供」「度数/轮数未校验」「GKR wiring 未验证」中挑最省力的一个。
**命令**：`python3 probe.py --proof proof.json --field final_eval --mutate constant`。
**失败分支**：所有点都被校验时，转向电路层欠约束（自由变量），或寻找小域下的概率攻击。

### Step 5 · 构造并本地复验

**目的**：产出可提交的 `proof.json`，在本机 verifier 上通过后再打远端。
**命令**：`python3 forge.py --r "$(cat challenges.txt)" --claim 0 --out proof.json && python3 verify.py proof.json`。
**失败分支**：本地过、远端不过时比对域参数与 `f(r)` 的求值顺序（层序、变量序），必要时逐轮打印 claim 定位第一处偏差。

## 常见变体与绕过

- **时间种子挑战**：`seed(time())`；判据是同一秒内两次运行挑战完全相同。
- **固定种子**：`srand(0)` / `seed(1337)`；判据是重启后挑战序列不变。
- **小域挑战**：`|F| = 257`；判据是重复几十次总有一次通过。
- **挑战落 0/1**：`% 2` 或 `randint(0,1)`；判据是 `r_i ∈ {0,1}` 直接与校验点重合。
- **`f(r)` 由 prover 给**：判据是改最后一轮求值后仍通过。
- **度数未检查**：判据是系数个数加 1 仍被接受。
- **轮数不符**：多一轮；判据是多出的那一轮没有对应变量，锚点仍能凑上。
- **转录未绑电路**：判据是同一证明换 `circuit_hash` 仍通过。
- **GKR wiring 可注入**：判据是改 `add_i/mult_i` 后证明仍通过。
- **输入层无承诺**：判据是任意 witness 都能生成通过的证明。
- **批量挑战**：收齐 `g_i` 后才给 `r`；判据是 prover 在单次交互内可自适应。
- **空/短多项式**：解析层不校验长度；判据是截断 `coeffs` 后不报错。

## 工具与脚本模板

- `pip install sumcheck`（若可用）/ 直接读 Plonky3 的 `sumcheck` 模块：对齐轮次与度数语义。
- `cargo add ark-sumcheck`（arkworks）：`prove`/`verify` 参考实现，参数即攻击面。
- `python3 -m pwn` / `pwntools`：与远端交互，逐轮抓 `g_i` 与 `r_i`。
- `rizin -A -qc 'afl~sum' ./chal`：从二进制里找 sumcheck 符号。
- `grep -rn "seed\|random" .`：定位随机源，这是最高优先级的检查。
- `sage -python`：解 2×2 线性系统、做域上求逆，伪造脚本的主力。
- `jq`：批量改 `proof.json` 的轮次与系数，做变异测试。
- `strace -e getrandom,gettimeofday`：观察随机源系统调用。
- `docker history` / `strings`：查镜像里是否硬编码了种子。
- `pytest` + `hypothesis`：对 verifier 做随机输入测试，找未校验字段。
- `gdb` 断点 `verify`：直接改内存里的 `r_i` 观察分支。
- `snarkjs` 不适用；GKR 场景用 `openvm`/`sp1` 的 verifier 作对照实现。

依赖：`python3.8+`（`pow(x, -1, p)` 需要）、`sage`（可选）、`pwntools`。下面脚本把「挑战来源探测」做成可复用检查。

```python
#!/usr/bin/env python3
# 依赖: 纯 python3；判定挑战是否可预测/可复现
import hashlib, os, random, subprocess, sys

def weak_rng(seed=None):
    random.seed(seed if seed is not None else 0x1337)
    return [random.randrange(1 << 61) for _ in range(8)]

def transcript_rng(parts):
    out, h = [], b""
    for i, part in enumerate(parts):
        h = hashlib.sha256(h + len(part).to_bytes(4, "big") + part).digest()
        out.append(int.from_bytes(h, "big") % (1 << 61))
    return out

def main():
    a, b = weak_rng(), weak_rng()          # 同种子两次
    print("[+] 固定种子可复现:" , a == b)
    print("[+] 当前时间种子样本:", weak_rng(int(__import__("time").time()))[:2])
    print("[+] 转录绑定示例:", transcript_rng([b"g1", b"pub"])[:2])
    # 远端探测：同一请求连发两次，比较挑战序列
    if len(sys.argv) > 1:
        outs = [subprocess.run([sys.argv[1]], capture_output=True).stdout for _ in range(2)]
        print("[+] 远端两次挑战相同:", outs[0] == outs[1])

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 诚实证明也过不了 | 真值表索引顺序（大端/小端）不一致 | 两种 `idx` 构造都试，先用 `n=2` 对齐 |
| `g_i(0)+g_i(1)` 差一个常数 | 域运算用了整数而非模 `p` | 所有加减乘都取模，求逆用 `pow(x,-1,p)` |
| 倒推时除零 | `r_i = (p+1)/2` 使 `1-2r_i = 0` | 重新采样 `r_i`，或改用 `deg = 2` 增加自由度 |
| 伪造在本地过、远端不过 | 域参数或轮数不同 | 逐轮打印 claim 对比，定位第一处偏差 |
| 挑战复现不出来 | 转录 absorb 顺序或哈希不同 | 按源码顺序重放，注意长度前缀 |
| `f(r)` 对不上 | 最后一轮用错求值点（少一轮/多一轮） | 打印 `r` 长度与 `n` 对比 |
| 小域下概率攻击失败 | 成功概率 `n·d/|F|` 估算错 | 按 `1/p` 计算期望次数，写循环重试 |

- 验证：诚实 prover 的 `claim_n` 必须逐轮等于 `g_i(r_i)`，最后等于 `f(r)`，才算协议复现正确。
- 验证：伪造证明必须让 verifier 返回 True，且声称的 `H ≠ Σ f`，才算真正伪造成功。
- 验证：挑战探测要能证明「同一种子两次运行挑战相同」，才算确认可预测。
- 验证：度数检查缺失要用「系数个数 +1 仍通过」证明，而不是读代码猜测。
- 验证：GKR 的 wiring 注入要让同一个证明在两个不同电路上都通过，才算确认未绑定。

## 进阶方向

- 实现 bookkeeping 版 sumcheck，把 `n = 20` 的 prover 内存从 `O(2^n)` 降到 `O(n)`，测量实际耗时曲线。
- 构造「度数无界」的反例：用高次多项式在 `0,1,r` 三点插值，量化通过概率与 `deg` 的关系。
- 复现 GKR 的完整两层电路，验证 `add_i/mult_i` 未绑定时能否把任意函数伪装成电路。
- 研究 Fiat-Shamir 转录的最小编译：逐个删掉绑定字段，测量伪造成功率的跳变点。
- 在小域（`p = 257`）上做可靠性实验，验证 `n·d/|F|` 界与实际作弊成功率是否吻合。
- 对比 Plonky3、OpenVM、SP1 的 sumcheck 转录实现，找出各自多绑/少绑的字段。

## 参考来源

- Justin Thaler, Proofs, Arguments, and Zero-Knowledge（第 4–6 章）：https://people.cs.georgetown.edu/jthaler/ProofsArgsAndZK.pdf （访问于 2026-12-13）
- Plonky3（sumcheck 与 STARK 实现）：https://github.com/Plonky3/Plonky3 （访问于 2026-12-13）
- OpenVM（zkVM，含 sumcheck/GKR 组件）：https://github.com/openvm-org/openvm （访问于 2026-12-13）
- SP1（zkVM）：https://github.com/succinctlabs/sp1 （访问于 2026-12-13）
- Stone Prover（STARK 实现）：https://github.com/starkware-libs/stone-prover （访问于 2026-12-13）
- arkworks 生态（ark-sumcheck 等）：https://github.com/arkworks-rs （访问于 2026-12-13）
- Plonky2：https://github.com/0xPolygonZero/plonky2 （访问于 2026-12-13）
- PLONK 论文（Fiat-Shamir 绑定与转录设计的对照参考）：https://eprint.iacr.org/2019/953 （访问于 2026-12-13）
