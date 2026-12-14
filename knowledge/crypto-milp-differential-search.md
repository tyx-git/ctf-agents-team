---
title: "CTF Crypto - MILP/SAT 自动差分轨迹搜索"
categories: ["crypto"]
topics:
  - "MILP 建模"
  - "活跃 S 盒计数"
  - "差分轨迹"
  - "SAT/SMT 求解器"
  - "截断差分"
  - "轮数缩减"
signals:
  - "题目给出自定义分组密码/轻量密码，要求评估差分安全性"
  - "题面出现 active S-box、differential trail、MILP、SAT 等术语"
  - "要求找出 N 轮高概率差分对或证明某轮数无有效轨迹"
  - "给了密码规范却没给实现，需要自建模型"
  - "要求计算最小活跃 S 盒数下界"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - MILP/SAT 自动差分轨迹搜索

> **适用版本**：Python 3.11+ + SageMath（CBC/Gurobi 求解器）；求解时长随轮数指数增长，需实测
> **最后更新**：2026-12-09
> **覆盖**：MILP 基础与建模、S 盒 DDT 约束、XOR/线性层建模、活跃 S 盒下界、SAT/SMT 替代路线、轨迹回读与攻击衔接
> **参考**：Mouha 等 MILP 方法论文、Speck 自动搜索论文、CLAASP 工具文档、公开讲义

**与既有文章的分工**：`crypto-symmetric-cryptanalysis.md` 讲 AES 结构与经典差分，本文专攻"自动化搜索"这一方法论：建模、求解与结果解读，适用于任何自定义轻量密码。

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

**信号一：题目给了密码规范而不是密文。** 描述里出现分组长度、轮函数、S 盒表、置换/旋转参数、密钥扩展，但只给一段 20 行的伪代码或一张 S 盒表，没有现成库实现。这类题的目的通常不是"解出 flag"，而是让你用自动化方法求出安全性下界，再决定能否构造攻击。

**信号二：题面直接点名方法论。** 出现 `active S-box`、`differential trail`、`MILP`、`SAT`、`CP-SAT`、`truncated differential`、`probability bound` 等术语，说明出题人希望看到建模过程，而非手工推几轮差分。此时手推容易在第 3 轮就因为变量爆炸放弃。

**信号三：要求证明某个轮数"够安全"或"不够安全"。** 典型问法是"能否找到 6 轮概率大于 2^-40 的差分"或"证明 5 轮最小活跃 S 盒数 ≥ 10"。前者是概率最优轨迹搜索，后者是纯计数优化问题，目标函数不同但模型骨架相同。

**信号四：给了密码却要求缩减轮数攻击。** 题目附一个多轮加密服务，同时暗示"最后一轮可爆破"。这往往意味着需要一条覆盖 r-1 轮的差分轨迹，最后 1 轮用密钥恢复（guess last round key）完成攻击，轨迹本身必须可信。

Triage 决策（按序命中即停）：

1. 有 S 盒表且有线性层参数 → 直接走 MILP 最小活跃 S 盒路线，先判定轮数是否可打。
2. 密码是 ARX/旋转异或为主、S 盒很小或无 S 盒 → 优先 SAT/CryptoMiniSat，异或子句编码比 MILP 紧。
3. 只需要"存在性"（是否有 ≤k 活跃的轨迹）而非最优值 → SAT 二分判定，通常比 MILP 快一个量级。
4. 需要具体差分值与概率，不只是活跃计数 → MILP 用整数变量编码 DDT，或先求出活跃模式再局部枚举。
5. 题目只给二进制/服务，没有规范 → 先逆向 S 盒，拿到表后再回到第 1 步；若无表则本文不适用。
6. 建模两小时内跑不出结果 → 降轮数、放宽为截断差分、换求解器，并按"需实测"记录，不要交未验证的结论。

## 核心知识点

### 1. MILP 的三个要素与变量类型

一个差分搜索模型由三部分组成：变量（每个比特或每个字的差分状态）、约束（S 盒允许转移、线性层位连接、轮间变量复制）、目标函数（通常是活跃单元数量）。变量类型的选择直接决定模型能否收敛：位级差分用二进制变量；S 盒输入输出若只关心是否为零，用二进制 dummy；若要精确差值，用取值 0..2^n-1 的整数变量。概率或权重是连续变量，用于加权目标。求解器方面，CBC 免费但慢，Gurobi 快 10 到 100 倍且对大规模模型更稳，学术环境可申请免费 license，本地无 license 时用 CBC 也能跑小轮数。

```python
import pulp

m = pulp.LpProblem("diff", pulp.LpMinimize)
x = pulp.LpVariable.dicts("x", range(8), cat="Binary")   # 位级差分变量
p = pulp.LpVariable("p", lowBound=0, cat="Continuous")   # 概率/权重
m += pulp.lpSum(x.values())          # 目标：最小化活跃位数量
m += x[0] + x[1] - x[2] >= 0         # 一条逻辑约束
m += x[3] + x[4] <= 1
status = m.solve(pulp.PULP_CBC_CMD(msg=0))
print(pulp.LpStatus[status], {k: v.value() for k, v in x.items()})
```

失败分支：把本应是二进制变量写成 `cat="Integer"` 且未加上下界，求解器返回 0/1 之外的整数，回读时被当成活跃位导致轨迹非法。

### 2. S 盒 DDT：从差分分布到允许转移

差分分布表（DDT）是全部 S 盒约束的来源。对 n 比特 S 盒，`DDT[a][b] = #{x : S(x) ^ S(x^a) = b}`。建模时只关心哪些 (a,b) 非零，因为非零即"允许"，零即"禁止"。两条必须硬编码的性质：a=0 时只有 b=0 允许；S 盒是双射时 a≠0 对应 b=0 恒不出现（DDT 第一列除首行外全零）。若题目没给 S 盒而给了置换表或加密脚本，先反推 DDT 再建模型，不要凭猜测写约束。

```python
S = [0x6, 0x4, 0xC, 0x5, 0x0, 0x7, 0x2, 0xE,
     0x1, 0xF, 0x3, 0xD, 0x8, 0xA, 0x9, 0xB]
n = 4
ddt = [[0] * (1 << n) for _ in range(1 << n)]
for a in range(1 << n):
    for x in range(1 << n):
        ddt[a][S[x] ^ S[x ^ a]] += 1
print("非零项", sum(1 for r in ddt for v in r if v))
print("a!=0 且 b=0 的计数", sum(ddt[a][0] for a in range(1, 1 << n)))
```

失败分支：直接对全表取"非零集合"却漏掉 a=0 行，模型于是允许"输入差分为零、输出差分非零"，凭空造出低活跃轨迹。

### 3. 凸包差分传播约束与 dummy 变量

有了非零点集，可以用凸包（convex hull）把它转成一组线性不等式，作为 MILP 约束使用。对每个 S 盒，取所有允许点 (a, b) 的凸包，`Polyhedron.inequalities()` 给出的每条 `A·(a,b) ≤ c` 即一条合法约束。n 比特时不等式数量可接受；8 比特 S 盒的凸包不等式可能上千条，此时退化到"逐位截断 + 逻辑条件"写法，或改用 SAT。判断某个 S 盒是否活跃需要 dummy 二进制变量 d：当 d=0 时强制输入输出全零，当 d=1 时至少一位非零，用大 M 法把两侧约束统一。

```python
from sage.all import Polyhedron, QQ

n, S = 4, [0x6, 0x4, 0xC, 0x5, 0x0, 0x7, 0x2, 0xE,
           0x1, 0xF, 0x3, 0xD, 0x8, 0xA, 0x9, 0xB]
ddt = [[sum(S[x] ^ S[x ^ a] == b for x in range(1 << n)) for b in range(1 << n)]
       for a in range(1 << n)]
pts = [(a, b) for a in range(1 << n) for b in range(1 << n) if ddt[a][b]]
P = Polyhedron(vertices=pts, base_ring=QQ)
for ie in P.inequalities():
    print(list(ie.A()), ie.b())   # 逐条转成 MILP 约束
```

失败分支：把凸包不等式直接套在整数变量上却忘了 a=0 行也被凸包"平滑"，必须额外加等式约束 `a=0 ⟹ b=0`，否则允许集被放大。

### 4. XOR 与线性层的位级建模

线性层在 GF(2) 上可分解为异或网络与比特置换。单个异或 `x1 ^ x2 = x3` 需要四个不等式才能精确刻画，缺一条就会允许非法组合（四位全 1）。线性层若含旋转，只是变量下标的重映射，不新增约束；若含 MixColumns 式矩阵，先展开成 xtime 的异或链再逐位编码。分支（一个变量进两个 S 盒）必须复制成两个独立变量并加等式，绝不能共用同一变量，否则模型会错误地"共享"差分值。

```python
from pulp import *

m = LpProblem("xor", LpMinimize)
a, b, c = [LpVariable(v, cat="Binary") for v in ("a", "b", "c")]
m += 0                       # 纯判定，无目标
m += a + b - c >= 0
m += a - b + c >= 0
m += -a + b + c >= 0
m += a + b + c <= 2          # 四条合起来才等于 a^b=c
m.solve(PULP_CBC_CMD(msg=0))
print("a,b,c =", a.value(), b.value(), c.value())
```

失败分支：只写 `a + b - c >= 0` 一条，则 a=b=c=1 与 a=b=1,c=0 都可行，求解器给出不满足异或的"轨迹"。

### 5. 目标函数：最小活跃 S 盒下界与轮数上限

经典问法是"r 轮至少有多少个活跃 S 盒"。目标函数写成所有轮、所有 S 盒的 dummy 之和并最小化，解出的最优值就是该轮数下的下界。由此推出概率上界：若单个活跃 S 盒的最大差分概率为 p_max，则任意 r 轮轨迹概率不超过 p_max^N。把 log2 拿出来，若 N·log2(p_max) 远小于攻击可行性阈值（例如数据量 2^40），说明这个轮数已经打不动；反之若解出的 N 很小，就可以继续找具体轨迹。注意这是"所有轨迹"的上界，单条最优轨迹的实际概率通常严格更低。

```python
from math import log2

p_max = max(max(r) for r in ddt) / (1 << n)   # 单 S 盒最大差分概率
n_active = int(round(sum(v.value() for v in y.values())))
exp = round(log2(p_max) * n_active)
print(f"{n_active} 个活跃 S 盒 -> 概率上界约 2^{exp}")
```

失败分支：用 DDT 平均值代替最大值，得到"平均概率上界"，数值偏小；一旦据此判定"够安全"，结论方向就是错的。

### 6. 截断差分与概率上界的关系

截断差分只跟踪"某位置是否活跃"，不跟踪具体差值，因此它的可行解集合是精确差分解集合的超集。这带来两个后果：一是模型小、求解快，适合快速判断轮数；二是解出的活跃模式不能直接当攻击用的差分对，必须再在模式内枚举具体值。上界推导方向是安全的：截断模型的最优值 ≤ 精确模型的最优值不成立（截断更松，最小值更小），所以由截断解算出的 p_max^N 仍是有效上界。

```python
# 截断模型：只保留"是否为 0"的二进制标记，不建具体差值
act = {}
for r in range(nr):
    for i in range(ns):
        act[r, i] = pulp.LpVariable(f"a_{r}_{i}", cat="Binary")
# 传播方向：上一轮输出活跃 -> 本轮 S 盒输入至少一位活跃
for r in range(nr - 1):
    for i in range(ns):
        m += act[r, i] <= pulp.lpSum(bit_in[r + 1][i])
```

失败分支：把截断解直接当成可用的 (Δin, Δout) 交给攻击脚本，实际加密后差分不匹配，白跑一轮密钥恢复。

### 7. SAT/SMT 路线：CNF 编码与求解器选择

SAT 路线把"允许的 (a,b) 对"编码成 CNF：每个被禁止的组合对应一个子句，活跃数上限用基数约束（cardinality constraint）表达。CryptoMiniSat 原生支持异或子句，对 ARX 或异或密集的线性层优势明显；python-sat 提供统一接口与多种后端。判定"是否存在 ≤k 个活跃 S 盒的 r 轮轨迹"时，SAT 只需可满足性，配合对 k 二分往往比 MILP 优化快。反之，需要精确目标值、或变量涉及多值整数（精确 DDT）时，MILP 建模更自然。SMT（z3）适合需要算术推理或与实现代码混合验证的场景，但纯布尔搜索不如专用 SAT。

```python
from pysat.solvers import CryptoMinisat
from pysat.card import CardEnc, EncType

s = CryptoMinisat()
def var(r, i, b):                  # (轮, S 盒, 位) -> 变量号
    return 1000 * r + 10 * i + b + 1
s.add_clause([-var(0, 0, 0), -var(0, 0, 1), var(0, 1, 0)])   # 禁止组合示例
s.add_clause([var(0, 0, 0), var(0, 0, 1), -var(0, 1, 0)])
cnf = CardEnc.atmost(lits=[var(0, 0, 0), var(0, 0, 1)], bound=1, encoding=EncType.seqcounter)
for cl in cnf.clauses:
    s.add_clause(cl)
print("SAT" if s.solve() else "UNSAT", s.get_model())
```

失败分支：基数约束写成两两互斥的子句对，活跃数一多子句数平方膨胀，求解器在 5 轮以上就内存溢出；应改用顺序计数器或总加法器编码。

### 8. 轨迹回读：把求解结果变成可用的差分对

求解器返回的是变量赋值，必须翻译回密码语义：每轮每个 S 盒的输入差分、经 DDT 得到的输出差分、线性层作用后的下一轮输入。若某个 (a,b) 在 DDT 中有多个输出候选（概率不同），选概率最大的那个，并记录乘积概率。回读后务必做两步验证：一是把 Δin 喂给题目提供的加密脚本（或自建参考实现），确认 Δout 一致；二是检查每轮活跃 S 盒数与非零约束一致。只有通过验证的轨迹才可用于最后一轮密钥恢复。

```python
trail, prob = [], 1.0
for r in range(nr):
    row = []
    for i in range(ns):
        a = int(round(ain[r][i].value()))
        b = max(range(1 << n), key=lambda v: (ddt[a][v], -v))
        row.append((a, b, ddt[a][b]))
        if a:
            prob *= ddt[a][b] / (1 << n)
    trail.append(row)
for r, row in enumerate(trail):
    print(r, [(a, b) for a, b, _ in row], "p=%.2e" % prob)
```

失败分支：用求解器给出的 b 变量直接当输出差分，但模型里 b 只是"活跃标记"，值域并未约束，回读结果与真实 DDT 不符。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 方法层（DDT、凸包约束、截断差分上界这些数学结论是否仍成立）｜L2 实现/库层（SageMath 的 MILP 后端、PuLP、Gurobi、python-sat 的版本行为）｜L3 工具/环境层（容器内存、墙钟、Sage 与系统 Python 的隔离）｜L4 题型/出题层（自定义轻量密码的安全评估题是否还常见）；建模方法稳定，求解器与环境是最易过期的一层。
- **L1｜DDT 非零集与凸包约束**：仍然成立。对所有允许转移 `(a,b)` 取凸包再转线性不等式的方法没有变化，4 比特 S 盒仍只需几十条约束；8 比特 S 盒的凸包可能上千条，正文“降级到逐位截断或 SAT”的建议仍是正确做法。
- **L1｜截断差分只给上界**：仍然成立。截断模型是精确差分解集的超集，由 `p_max^N` 推出的概率上界方向安全，但解出的活跃模式不能直接当 `(Δin,Δout)` 用于密钥恢复；正文第 6 节的这条警告在 2023 年后仍是最高频的误用。
- **L2｜SageMath 10.4 的 MixedIntegerLinearProgram**：条件可用。默认后端仍是 CBC，`Polyhedron.inequalities()` 仍能生成凸包约束；但 CBC 在 8 比特 S 盒 5 轮以上的模型上极易超时，Sage 自带的求解器只适合 3–4 轮的快速校准。
- **L2｜PuLP 的建模接口**：条件可用。`LpVariable(cat="Binary")` 与四条异或不等式在 PuLP 2.x 上行为未变，正文骨架可直接跑；但 CBC 返回可行解时不区分“最优”与“超时截断”，回读前必须单独检查求解状态。
- **L2｜Gurobi 12（2024）的加速**：条件可用。对 8 比特 S 盒与 6 轮以上的模型，Gurobi 12 通常比 CBC 快一到两个数量级，学术 license 仍可申请；比赛环境没有 license 时只能降轮数或换 SAT，别在无 license 的机器上硬等。
- **L2｜python-sat 的 CryptoMiniSat 后端**：仍然成立。异或子句与 `CardEnc.atmost` 的基数约束仍是 ARX/异或密集密码的首选，存在性判定比 MILP 优化快一个量级；基数约束要用顺序计数器编码，两两互斥子句在 5 轮就会撑爆内存。
- **L3｜求解器的内存与墙钟**：窗口收窄。2024 年后 CTF 容器常见 2–4 GB 内存、10–30 分钟时限，5 轮 8 比特 S 盒的 MILP 很容易撞线；先跑 3–4 轮测单轮开销，再决定是否加轮或换求解器。
- **L3｜SageMath 与系统 Python 的隔离**：条件可用。SageMath 10.4 自带解释器，`pip install pulp` 装到系统 Python 时 `sage -python` 里 import 不到；统一用 `sage -pip` 安装，或直接在 Sage 的 `MixedIntegerLinearProgram` 里建模。
- **L4｜轻量密码安全评估题**：仍然成立。2023-02 NIST 选定 Ascon 为轻量密码标准后，自定义 S 盒加置换层的题型仍常见；题面通常直接给 S 盒表与轮数，正文 Step 1 的“先参数化再建模”仍是主线。
- **L4｜手工推 3 轮差分题**：仅历史题。现在给自定义密码的题基本都要求自动化搜索，手推在第 3 轮就变量爆炸；2023 年后的 writeup 里 MILP/SAT 已是默认工具，不会建模反而比不会推差分更致命。
- **验证**：`python -c "import pulp;print(pulp.__version__, pulp.listSolvers(onlyAvailable=True))"` 与 `sage -c "print(MixedIntegerLinearProgram().get_backend())"` 确认可用后端；再对一个已知 4 比特 S 盒跑 1 轮最小活跃模型，解出的最小活跃数应与手算 DDT 一致。

## 攻击链与解题流程

### Step 1：提取规范并参数化

**目的**：把题面文字/伪代码转成机器可读的参数（分组长度、S 盒、线性层、轮数、密钥调度），后续所有脚本只依赖这份参数。

**命令**：`python milp_diff.py --spec toy.json --rounds 4 --objective active`

**失败分支**：规范里轮数从 0 还是从 1 开始、密钥扩展是否含"空轮"没确认，模型轮数与实际加密错位一轮，最终轨迹无法用于攻击。

### Step 2：构建 DDT 与约束库

**目的**：生成所有 S 盒允许转移，并把它们转成不等式或 CNF 片段，缓存成文件避免每次重算。

**命令**：`sage ddt_hull.sage --sbox sbox.txt --out hull.json`

**失败分支**：S 盒是 8 比特而凸包不等式上千条，直接全量塞入导致模型过大；应改为按活跃模式分块或切换 SAT。

### Step 3：求最小活跃 S 盒下界

**目的**：快速回答"这个轮数能不能打"。若下界推出的概率上界已低于可行性阈值，直接转 Step 5 的结论输出，不必找具体轨迹。

**命令**：`python milp_diff.py --spec toy.json --rounds 5 --objective active --solver cbc`

**失败分支**：CBC 在 30 分钟内无解，误判为"不存在轨迹"；应区分 UNSAT 与超时，超时需降轮数或换 Gurobi 后重跑。

### Step 4：搜索概率最优轨迹

**目的**：在给定轮数下找到实际概率最高的轨迹，或验证某条候选轨迹可达。

**命令**：`python milp_diff.py --spec toy.json --rounds 4 --objective prob --exclude prev.json`

**失败分支**：目标函数直接对概率做非线性乘积，MILP 无法表达；应对 log 概率求和，或逐轮固定活跃模式后局部枚举。

### Step 5：回读轨迹并衔接攻击

**目的**：把轨迹转成 (Δin, Δout) 与每轮活跃位置，交给密钥恢复脚本，或整理成"轮数是否足够"的结论文本。

**命令**：`python recover.py --trail trail.json --rounds 4 --guess-last-round`

**失败分支**：轨迹概率是理论上界，实际数据量不够导致差分对凑不齐；需按 1/p 估算样本量并确认题目 oracle 允许的查询次数。

## 常见变体与绕过

- **密钥调度含空轮**：某些轻量密码的密钥扩展中有"只加常数不加密钥"的轮，差分在这些轮不受密钥影响，模型可跳过，但轮数与攻击轮数要重新对齐。
- **S 盒未直接给出**：题目给的是加密脚本或二进制，需先逆向出 256 字节表，再按第 2 节方法建 DDT；不要用相似算法的公开 S 盒代替。
- **ARX 无 S 盒**：没有 DDT 可建，活跃单元变成"加法器的进位链"，此时 SAT/CP-SAT 比 MILP 自然，约束写成逐位进位的布尔关系。
- **多轨迹拼接**：单条轨迹概率不够时，可用多条低概率轨迹覆盖同一差分对（差分聚类），总概率相加；模型上表现为多次求解加排除约束。
- **出题人给了不可信的"安全轮数"**：题面声称 8 轮安全，但模型解出 5 轮就有 2^-20 的轨迹，此时以自己模型的结果为准，并在结论中给出活跃 S 盒数与上界推导。
- **截断差分直接当答案**：若题目只要求"证明存在高概率差分"，截断模型即可；若要求具体差分值，必须回到精确模型并回代验证。

## 工具与脚本模板

主流组合是 SageMath 的 `MixedIntegerLinearProgram`（默认 CBC）+ PuLP（Python 原生建模）+ python-sat（SAT 路线）+ CLAASP（现成的对称原语模型库，可直接生成 MILP 文件交给求解器）。CLAASP 适合标准结构（AES、Speck、Ascon 等），自定义密码仍需自己写约束生成器。下面的骨架把"读规范、建 DDT、拼轮、求解、回读"串成一条线，实际使用时按密码结构替换线性层部分。

```python
import json, pulp
from math import log2

spec = json.load(open("toy.json"))
S, n = spec["sbox"], spec["sbox_bits"]
ddt = [[sum(S[x] ^ S[x ^ a] == b for x in range(1 << n)) for b in range(1 << n)]
       for a in range(1 << n)]
m = pulp.LpProblem("trail", pulp.LpMinimize)
act = {(r, i): pulp.LpVariable(f"a{r}_{i}", cat="Binary")
       for r in range(spec["rounds"]) for i in range(spec["nsbox"])}
m += pulp.lpSum(act.values())
build_rounds(m, act, spec, ddt)          # 按线性层结构补约束
m.solve(pulp.PULP_CBC_CMD(msg=0, timeLimit=1800))
print("status", pulp.LpStatus[m.status], "active", sum(v.value() for v in act.values()))
```

调用约定：`--objective active` 求下界，`--objective prob` 在活跃模式固定后求最高概率，`--exclude` 传入已解轨迹以枚举次优解。CBC 建议设 `timeLimit`，Gurobi 则设置 `MIPGap` 容忍度；两者都要在结论里注明"未达最优"的可能。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 漏建 a=0 ⟹ b=0 约束 | 解出"零输入差分、非零输出差分"的轨迹 | 显式加等式约束，或在 DDT 生成时剔除非法行 |
| 异或只写一条不等式 | 出现 a=b=c=1 之类不满足异或的赋值 | 使用完整四条不等式，或用 XOR 子句交给 CryptoMiniSat |
| 分支变量共用 | 同一差分值被两个 S 盒"共享"，活跃数偏低 | 每个分支复制独立变量并加相等约束 |
| 目标函数用具体差值 | 语义错误，最小化的是数值而非活跃数 | 目标应为 dummy 变量之和 |
| 用平均概率代替最大概率 | 概率上界偏小，误判"安全" | 取 DDT 全局最大值，按 p_max^N 推导 |
| 截断解直接当差分对 | 实际加密后 Δout 不匹配 | 在活跃模式内枚举具体值并回代验证 |
| 超时当作 UNSAT | 误报"不存在轨迹" | 区分状态码，超时降轮数或换求解器重跑 |
| 忽略密钥调度空轮 | 模型轮数与实际加密错位 | 单独建模 key schedule，标出空轮 |

验证清单：解出的每条轨迹都要过"DDT 一致性检查 + 参考实现回代 + 概率乘积重算"三关；下界结论要附求解器状态、耗时与是否达到最优；引用出题人给出的轮数时必须与自己的模型结果对照，不一致时以可复现的模型输出为准。

## 进阶方向

- 把 MILP 扩展到线性轨迹搜索：线性掩码的活跃 S 盒计数与差分对偶，模型骨架几乎相同，只需换 LAT 表。
- 用 CP-SAT（OR-Tools）替代纯 MILP：整数域上的表约束表达 DDT 更直接，适合 8 比特 S 盒。
- 结合差分聚类：对同一输入差分的多条轨迹求和概率，能显著提升实际攻击成功率，模型上需要迭代排除。
- 自动轮数缩减：从最大轮数向下二分，配合 UNSAT 证明找到"第一条不可打轮数"，比逐轮手算高效。
- 与实现联动：把轨迹生成器接上题目 oracle，自动回代验证并估算所需明文对数量，形成端到端流水线。

## 参考来源

1. https://claasp.readthedocs.io/en/latest/cipher_modules/models/milp/milp_model.html （CLAASP MILP 模型文档），访问于 2026-12-09
2. https://eprint.iacr.org/2023/622.pdf （CLAASP：对称原语自动分析库论文），访问于 2026-12-09
3. https://github.com/fukai6/milp_speck （基于 MILP 的 Speck 差分/线性搜索框架），访问于 2026-12-09
4. https://eprint.iacr.org/2013/547.pdf （S 盒结构相关密钥 MILP 安全评估论文），访问于 2026-12-09
5. https://coin-or.github.io/pulp/ （PuLP 线性规划建模文档，含 CBC 调用说明），访问于 2026-12-09
6. https://pysathq.github.io/ （Python-SAT 文档与 CryptoMiniSat 接口），访问于 2026-12-09
