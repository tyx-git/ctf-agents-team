---
title: "CTF Misc - 赔率/博彩类题目的数学建模"
categories: ["misc"]
topics:
  - "三种赔率表示与隐含概率"
  - "抽水、返还率与去水概率"
  - "凯利公式与分数凯利仓位"
  - "套利对冲与线性规划"
  - "PRNG 预测与洗牌偏差"
signals:
  - "题目给出小数赔率如 1.85 / 2.10 并要求下注"
  - "服务端用 random.seed(time.time()) 或 seed(int(time())) 生成结果"
  - "页面或 API 出现 balance / bet / payout / odds 字段"
  - "题目要求最大化 N 局之后的资金余额"
  - "规则文本出现抽水、返还率、让球、平局退款"
  - "响应里返回骰子点数、牌面、轮盘数字序列"
  - "限注提示 Maximum bet exceeded"
load_when: "题目涉及下注、赔率、资金曲线、随机结果预测或概率建模时加载"
---

# CTF Misc - 赔率/博彩类题目的数学建模

> **适用版本**：通用数学建模，不绑定具体语言；示例用 Python 3.9+（`statistics`、`numpy`、`scipy.optimize.linprog`）与 MT19937 状态恢复工具
> **最后更新**：2026-12-13
> **覆盖**：赔率换算、抽水剥离、凯利与分数凯利、套利线性规划、PRNG 可预测性、期望值与破产概率
> **参考**：Kelly 1956 原始论文、Wikipedia（Kelly criterion / Arbitrage betting / Mathematics of bookmaking）、Python `random` 文档、randcrack 项目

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

### 判据

1. 看到 `odds: 1.85` 这类小于 10 且大于 1 的浮点，说明是欧洲小数赔率，隐含概率直接取倒数。
2. 看到 `-110`、`+150` 这种带符号整数，说明是美式赔率，负号表示热门、正号表示冷门。
3. 看到 `5/2`、`7/4` 这种斜杠格式，说明是英式分数赔率，换算小数要 `+1`。
4. 看到多个结果的隐含概率之和显著大于 1（如 1.06），说明平台抽水约 6%，不是"数据错误"。
5. 看到 `random.seed(int(time.time()))` 或 `seed(time())`，说明结果可预测，先爆破种子而不是研究概率。
6. 看到 `random.shuffle(deck)` 且牌序会回传，说明可以用已知牌序反推 MT19937 状态。
7. 看到 `balance` 只在服务端维护、下注金额可小数，说明存在浮点精度与四舍五入可利用点。
8. 看到"必须盈利到 X 才能拿 flag"，说明这是资金曲线问题，凯利/马丁格尔的选择决定成败。
9. 看到限注 `max_bet` 且远小于所需资金，说明单一策略不够，必须组合多账户/多市场。
10. 看到服务器回传"上一局结果"而客户端只需提交"下一局预测"，说明核心是序列预测而非下注数学。

### 决策

- 隐含概率和 >1 → 先算抽水比例，把概率归一化再谈 EV，直接比较小数赔率是错的。
- 存在可预测 PRNG → 放弃概率模型，转去恢复状态（MT19937 需 624 个 32 位输出）。
- 只有单一结果可下注 → 判断 EV 正负；EV≤0 时应求解"最少局数达成目标"，而非盲目加倍。
- 有多个互斥结果且赔率不满足 `Σ1/d < 1` → 不存在无风险套利，改求凯利最优增长。
- 目标函数是"达到 X 的概率最大"而非"期望最大" → 用动态规划/蒙特卡洛，凯利不再最优。
- 出现限注 → 把注额当作约束加入线性规划，而不是事后截断。

### 补测清单（按序执行，命中即止）

1. `curl` 拉一次规则页，提取全部赔率数字与限注字段。
2. 抓 20–50 局结果，做频次统计与卡方检验，判断是否接近均匀。
3. 检查服务端时间戳精度（秒/毫秒），决定种子爆破空间大小。
4. 把结果序列喂给 MT19937 检测（624 个 32 位输出即可全恢复）。
5. 计算 `Σ(1/d)`，判定是否存在套利空间。
6. 用蒙特卡洛跑 10 万次目标策略，先看破产概率再上真环境。

## 核心知识点

### 1. 三种赔率表示与隐含概率

- 小数赔率（Decimal）`d`：投入 1 单位，赢时返还 `d`（含本金），隐含概率 `p = 1/d`。
- 美式赔率（American）：负数 `-X` 表示需押 `X` 赢 100，`p = X/(X+100)`；正数 `+Y` 表示押 100 赢 `Y`，`p = 100/(Y+100)`。
- 英式赔率（Fractional）`a/b`：赢 `a` 需押 `b`，小数赔率 `d = a/b + 1`，隐含概率 `p = b/(a+b)`。
- 香港赔率 = 小数赔率 − 1（只算净赢）；马来/印尼赔率带符号，换算时注意方向。
- 隐含概率不是真实概率，它含抽水与平台对风险的定价，不能直接当 EV 输入。
- 三种格式互相可逆，混淆格式会让 EV 差一个数量级，这是最高频的低级错误。
- 返还率（payout ratio）R = 1/Σ(1/d_i)，R<1 的部分即抽水。

| 格式 | 示例 | 转小数赔率 | 隐含概率 |
| --- | --- | --- | --- |
| 小数 | 2.50 | 2.50 | 0.400 |
| 美式负 | -150 | 1 + 100/150 = 1.667 | 0.600 |
| 美式正 | +250 | 3.50 | 0.286 |
| 英式 | 3/2 | 2.50 | 0.400 |
| 香港 | 1.50 | 2.50 | 0.400 |

```python
def to_decimal(odds, fmt="decimal"):
    if fmt == "decimal":
        return float(odds)
    if fmt == "american":
        o = float(odds)
        return 1 + (100 / abs(o) if o < 0 else o / 100)
    if fmt == "fractional":
        a, b = map(float, str(odds).split("/"))
        return a / b + 1
    if fmt == "hongkong":
        return float(odds) + 1
    raise ValueError(fmt)
```

### 2. 抽水、返还率与去水概率

- 若所有互斥结果的隐含概率之和为 `S = Σ(1/d_i)`，则平台返还率 `R = 1/S`，抽水 `= 1 - R`。
- 归一化真实概率估计：`p_i = (1/d_i) / S`，这是"按比例去水"，假设平台在各结果上加同等边际。
- 更精细的做法是按结果弹性分配抽水（favourite-longshot bias），冷门被抽得更狠，CTF 里一般不需要。
- `S = 1` 是公平盘；`S < 1` 存在套利；`S` 越大抽水越重。
- 二元盘常见 `S ≈ 1.05–1.07`，即抽水 5%–7%。
- 大小球/让球盘的 `S` 计算要先把"走水（push）"结果按退款处理，再算剩余两项。
- 平台显示"返还率 97%"通常指 R，等价于 S≈1.031。

### 3. 凯利公式与分数凯利

- 二元下注，赔率 `d`（净赔率 `b = d - 1`），胜率 `p`，则最优下注比例 `f* = (p(b+1) - 1)/b = (p·d - 1)/(d - 1)`。
- `f* ≤ 0` 表示无正 EV，不该下注；`f* = 1` 表示全仓（几乎不该出现）。
- 凯利最大化的是资金的**对数期望增长率**，不是单局期望值；这是它与"押最大 EV"最本质的区别。
- 实际使用分数凯利 `k·f*`（k=0.25–0.5），以降低参数估计误差带来的回撤。
- 若 `p` 是估计值而非真值，高估 1% 的胜率就足以让满凯利长期亏损。
- 多结果时用向量凯利：`f = Σ^{-1}(p·d - 1)`，其中 `Σ` 是结果协方差矩阵。
- 限注场景下 `f = min(f*, max_bet/balance)`，不要为了"用完限注"而下注。
- 连续亏损后的资金 `B_n = B_0·Π(1 + f·x_i)`，`x_i` 为每局净收益率。

```python
def kelly_fraction(p: float, d: float, cap: float = 1.0) -> float:
    b = d - 1.0
    if b <= 0:
        return 0.0
    f = (p * d - 1.0) / b
    return max(0.0, min(f, cap))
```

### 4. 套利与对冲

- 无风险套利条件：`Σ 1/d_i < 1`，即所有结果都买一份能保证收回 >1。
- 下注分配：按 `s_i ∝ 1/d_i` 分配总额，则任一结果实现时回收相等，收益率 `= 1/S - 1`。
- 例：两项赔率 2.10 与 2.10，`S = 0.952`，投 100 分两份各 50/2.10…更准确是 `s_i = T·(1/d_i)/S`。
- 两平台价差套利（arbitrage betting）本质同上，只是 `d` 来自不同平台。
- 对冲（hedging）不是套利：已持有头寸后反向建仓，锁定利润但收益率低于理论套利。
- 限注与手续费会吃掉小额套利，计算时必须把 `max_bet` 与提现费带入。
- `S` 极接近 1 的"伪套利"常见于含 push（走水）的盘口，未处理退款会算出虚假收益。

```python
def arb_stakes(odds, total=1000.0):
    inv = [1.0 / d for d in odds]
    s = sum(inv)
    if s >= 1:
        return None, s            # 无套利
    stakes = [total * (1.0 / d) / s for d in odds]
    payouts = [st * d for st, d in zip(stakes, odds)]
    return stakes, payouts[0] - total   # 净利恒定
```

### 5. 随机性：PRNG 恢复与可预测

- Python `random` 是 MT19937，内部状态 624 个 32 位字，拿到 624 个连续 32 位输出即可完整恢复。
- `random.random()` 只暴露 53 位（两次 32 位输出拼成），恢复需要 `getrandbits(32)` 级别的原始输出，或 624 个 `random()` 后用 untemper 推导。
- `random.randint(a,b)` 有拒绝采样，不是直接截断，恢复难度高于 `getrandbits`。
- `random.seed(time.time())` 的种子空间等于时间窗口秒数，常见做法是前后偏移 ±3600 秒穷举。
- 服务端时间可用 HTTP `Date` 头、报错页时间、TLS 证书时间三者交叉估计，误差常在秒级。
- `random.shuffle` 用 Fisher-Yates，牌序回传时可用"已知前几张"约束状态，缩短恢复所需样本。
- 一旦状态恢复，后续所有结果可离线预测，此时下注策略退化为"全押正 EV 局"。

```python
# 依赖: pip install randcrack
from randcrack import RandCrack
rc = RandCrack()
for x in leaked_32bit_outputs[:624]:
    rc.submit(x)
print(rc.predict_getrandbits(32))     # 下一输出
```

### 6. 期望值、方差与破产概率

- 单局 EV `= p·(d-1) - (1-p)`（单位注额）；`EV>0` 只是必要条件，不是充分条件。
- 达到目标资金 `G` 的概率与"先破产"的概率构成竞速问题，可用鞅/随机游走近似。
- 固定注额下的破产概率近似 `(q/p)^(B/u)`，`p` 胜率、`q=1-p`、`u` 单注额；下注越粗，破产越快。
- 马丁格尔（输就翻倍）在无限资金假设下"必赢"，但限注与有限资金让它的期望仍是负的，且破产概率接近 1。
- 目标函数决定策略：最大化期望 → 押正 EV 最大者；最大化达标概率 → 常用"大胆下注"（bold play）而非凯利。
- 方差估计用 `np.var` 或解析式 `p(1-p)(d)^2`，方差大时资金曲线回撤剧烈。
- 用 10 万次蒙特卡洛跑策略，比解析式更可信，尤其涉及限注与非线性目标。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（赔率换算、凯利公式、套利条件这些数学性质）｜L2 实现/库层（Python `random` 的 MT19937、NumPy 的 Generator、SciPy 的 linprog/lstsq）｜L3 工具/环境层（浮点舍入、服务端限注与延迟、种子精度）｜L4 题型/出题层（纯数学建模，还是 PRNG 预测加资金曲线）；L1 基本不会失效，真正会变的是 L2 的随机数默认实现与 L3 的平台约束。
- **L1｜三种赔率换算与隐含概率**：仍然成立。小数/美式/英式互转是定义不是实现（`-X` → `1+100/X`，`a/b` → `a/b+1`），任何年份都成立；失效风险只在平台改了展示口径，2023 年后不少题把香港赔率与小数赔率混用，看到 `1.50` 先确认它是不是净赔率，差一个 1 会让 EV 差一倍。
- **L1｜抽水与返还率**：仍然成立。`S = Σ(1/d_i)` 与 `R = 1/S` 是账面恒等式，与平台和语言都无关；CTF 里常见 S 落在 1.05–1.07，在 Python 3.12（2023-10）下按比例去水（`p_i = (1/d_i)/S`）就够用，别去拟合 favourite-longshot bias——那是真实博彩的研究课题，出题人不会埋这层。
- **L2｜`random.seed(time.time())` 的可爆破性**：窗口收窄。只有 `seed(int(time.time()))` 是秒级可枚举（2^31 空间），而 `seed(time.time())` 传的是 float，CPython 会先取 `abs(hash(x))` 再初始化 MT19937，按整数秒去试完全对不上；Python 3.12（2023-10）上实测 `random.Random(1.5)` 与 `random.Random(abs(hash(1.5)))` 序列相同，必须知道秒并在该秒内按微秒重算 hash 才能命中。
- **L2｜MT19937 状态恢复**：仍然成立。Python 3.13（2024-10）的 `random` 模块仍是 MT19937，624 个连续 32 位输出即可还原状态，randcrack 1.x 与手写 untemper 都能用；但 NumPy 2.x 的 `default_rng()` 是 PCG64，序列来自 `numpy.random` 时这套恢复完全无效，先判题目用的是 `random` 还是 `numpy.random`。
- **L2｜scipy.optimize.linprog 的方法默认值**：窗口收窄。有界下注与多市场配置本质是线性规划，SciPy 1.11（2023-06）起把 `method='simplex'` 与 `'interior-point'` 标为弃用、默认走 highs；照抄 2019 年教程里的写法会拿 DeprecationWarning，是否升级为异常取决于 SciPy 小版本，直接不写 method 或显式 `highs` 最稳。
- **L3｜浮点与四舍五入**：条件可用。服务端用 float 记 balance、注额允许小数时，`0.1+0.2` 类误差会被马丁格尔翻倍反复放大；Python 3.12（2023-10）的 `round()` 是银行家舍入，和出题人用 C 的 `printf("%.2f")` 可能差一分，脚本里统一走 `decimal.Decimal` 并显式 `ROUND_HALF_UP`。
- **L3｜限注与延迟**：窗口收窄。2023 年后的交互题普遍加 `max_bet` 与每局 sleep，本文"先算凯利再下注"的脚本必须把注额截到 `min(f*·balance, max_bet)` 并计入等待时间，否则 60 秒的题跑到 200 局直接超时；先用 5 局量单局往返毫秒数，再决定并行多账户还是减少局数。
- **L4｜凯利与资金曲线**：条件可用。凯利最大化对数增长率这个结论不变，但 CTF 的目标函数常是"达到 X 的概率最大"而非"期望最大"，这时满凯利反而降低达标概率；改用 0.25–0.5 倍分数凯利，并先用 NumPy 2.x（2024-06 起）的 `default_rng` 跑 10 万次蒙特卡洛看破产概率，再决定倍率。
- **L4｜题型迁移**：窗口收窄。2018 年前后是"算出 EV 就出 flag"，2023 年后主流变成"服务端 PRNG + 限注 + 资金曲线"三件套，纯赔率换算只作为第一步；题面只给赔率表却没有交互接口时，先怀疑还有没下发的附件或接口说明。
- **验证**：先 `python -c "import scipy;print(scipy.__version__)"` 确认 linprog 会走 highs，再抓 20 局结果算频次并用 `scipy.stats.chisquare` 看是否近均匀；若题面给了种子线索，用 `random.Random(int(t)).random()` 对首局输出做一次比对，命中即证明是秒级种子，不命中就按 float 种子路径或直接反推状态处理。

## 攻击链与解题流程

### Step 1

**目的**：把题目规则变成可计算的模型——列出所有互斥结果、赔率格式、限注、退款规则。

**命令**：
```bash
curl -s http://target/api/rules | tee rules.json | jq .
# 逐字段确认: outcomes / odds / max_bet / min_bet / push_rule / rounds
jq '{n: (.outcomes|length), sum_inv: ([.odds[] | 1/. ] | add), max_bet}' rules.json
```

**失败分支**：若规则页是前端渲染，用 `curl` 抓 API 而不是 HTML；若赔率随下注动态变化，先固定一次快照，不要混用不同时刻的赔率算 `S`。

### Step 2

**目的**：算清抽水与真实 EV，判断"这是概率题还是随机数题"。

**命令**：
```bash
python3 - <<'PY'
odds = [1.85, 2.10]
S = sum(1/d for d in odds)
p = [(1/d)/S for d in odds]
print("S=%.4f 抽水=%.2f%% 归一化概率=%s" % (S, (1-1/S)*100, [round(x,4) for x in p]))
for d, pi in zip(odds, p):
    print(d, "EV=%.4f" % (pi*(d-1) - (1-pi)))
PY
```

**失败分支**：若 `S < 1`，先别急着高兴——检查是否有 push 或"平局退款"条款，退款项会让名义套利变成亏损。

### Step 3

**目的**：判定结果的随机源。可预测则转向状态恢复，不可预测才进入策略优化。

**命令**：
```bash
# 采样 30 局，看分布与自相关
python3 - <<'PY'
import json, collections
xs = [r["result"] for r in json.load(open("samples.json"))]
c = collections.Counter(xs)
print(c, "n=", len(xs))
print("卡方近似:", sum((v - len(xs)/len(c))**2/(len(xs)/len(c)) for v in c.values()))
PY
# 若怀疑时间种子
python3 - <<'PY'
import random, time
target = 123456789
base = int(time.time())
for off in range(-3600, 3601):
    random.seed(base + off)
    if random.getrandbits(32) == target:
        print("seed hit:", base + off); break
PY
```

**失败分支**：若种子爆破无果，改试毫秒种子（空间放大 1000 倍，需并行）或 `os.urandom`（不可预测，转 Step 4）；若服务端返回的是"洗牌后的牌堆"，用已知位置反推而不是爆破种子。

### Step 4

**目的**：构造策略。三条路线：套利（S<1）、凯利（正 EV 可重复）、状态恢复后全押（可预测）。

**命令**：
```bash
python3 - <<'PY'
from scipy.optimize import linprog
# 最大化 1/S 的等价形式: min sum(s_i) s.t. s_i*d_i >= 1
odds = [2.10, 2.10]
A = [[-d if j == i else 0 for j, d in enumerate(odds)] for i in range(len(odds))]
res = linprog([1]*len(odds), A_ub=A, b_ub=[-1]*len(odds), bounds=[(0,None)]*len(odds))
print(res.x, "总投入", sum(res.x), "净利", 1-sum(res.x))
PY
```

**失败分支**：若 `linprog` 返回 infeasible，说明 `S ≥ 1`，套利不存在；若存在但受 `max_bet` 限制导致总投入不足，改用多账户/多轮累积，并重算资金曲线。

### Step 5

**目的**：执行并验证盈利，处理限速、浮点与最终 flag 条件。

**命令**：
```bash
python3 - <<'PY'
import requests, time
S = requests.Session()
for rnd in range(200):
    for attempt in range(5):
        try:
            r = S.post("http://target/api/bet", json={"amount": amt, "pick": pick}, timeout=5)
            if r.status_code == 200: break
        except Exception: time.sleep(1)
    bal = r.json().get("balance")
    if bal and bal > TARGET: break
PY
```

**失败分支**：若因限速返回 429，插入指数退避而不是硬重试；若余额因浮点精度差 0.01 未达标，检查是否可用最小注额做一次"精度补齐"；若服务端拒绝小数注额，改用整数倍缩放整体策略。

## 常见变体与绕过

- **美式赔率混入**：同一接口既返 `1.85` 又返 `-110`；判据是数值出现负号或绝对值大于 100，需按字段格式分派换算。
- **包含 push 的三项盘**：平局退款；判据是 `S` 用两项算小于 1、三项算大于 1，必须把退款结果从 EV 中剔除。
- **种子为毫秒**：`seed(int(time.time()*1000))`；判据是秒级爆破全失败但结果序列稳定，需把空间乘 1000。
- **种子被截断**：`seed(int(time.time()) % 10000)`；判据是种子在 0–9999 内循环，可用 20 局结果反查而非时间窗口。
- **洗牌不随机**：`random.shuffle` 前忘了 seed 或用了固定 seed；判据是两次会话牌序完全相同。
- **randint 偏差**：用 `int(random.random()*n)` 替代 `randrange`，分布轻微不均；判据是 10 万次采样卡方显著偏高。
- **浮点四舍五入套利**：押 0.004 被截断成 0 但仍记一笔；判据是余额出现非整数累积偏移，可反复刷取。
- **串关相关性**：同一场比赛的"胜"与"大球"被当独立事件相乘；判据是串关赔率高于单关乘积，存在正 EV 组合。
- **马丁格尔陷阱**：输就翻倍直到限注；判据是资金曲线在长连败后直接归零，期望不因加倍改变。
- **"预测下一局"接口无状态**：服务端每次重新 seed；判据是同一秒内多次请求结果不同，说明种子含其他熵，转概率路线。

## 工具与脚本模板

1. `python3` + 标准库 `random` — 复现 MT19937，`getrandbits(32)` 与 `randint` 行为差异必须分清。
2. `randcrack` — 提交 624 个 32 位输出后预测后续值，`pip install randcrack`。
3. `numpy.random` — 快速做 10 万次蒙特卡洛，`np.random.default_rng(seed)` 比旧接口更可控。
4. `scipy.optimize.linprog` — 套利仓位求解，约束写法见上文示例。
5. `sympy` — 解析求解小规模 EV/无差异方程，避免手推符号错误。
6. `jq` — 从规则/结果 JSON 里抽赔率与限注，`jq '[.odds[]|1/.]|add'` 一行算 `S`。
7. `curl -s` — 拉规则与下注接口，配合 `-H 'Content-Type: application/json'`。
8. `pandas` — 结果序列的频次、自相关、卡方，`value_counts()` 一行出分布。
9. `matplotlib` — 画资金曲线与回撤，直观判断策略是否在"用运气换收益"。
10. `pwntools` — 远程交互式下注（非 HTTP 场景），`remote()` + `recvuntil` 解析余额。
11. `hypothesis` — 属性测试赔率换算函数，随机生成三种格式互相转换验证一致性。

```python
#!/usr/bin/env python3
# 依赖: pip install numpy scipy randcrack
import math
import numpy as np
from scipy.optimize import linprog

def implied(odds):
    """返回 (抽水比例 S, 归一化概率, 返还率 R)"""
    inv = [1.0 / d for d in odds]
    S = sum(inv)
    return S, [x / S for x in inv], 1.0 / S

def kelly(p, d):
    b = d - 1.0
    return max(0.0, (p * d - 1.0) / b) if b > 0 else 0.0

def best_arb(odds, max_bet=None):
    """线性规划：最小总投入使每个结果的回收 >= 1"""
    n = len(odds)
    A = [[-odds[i] if i == j else 0.0 for i in range(n)] for j in range(n)]
    bounds = [(0, max_bet)] * n if max_bet else [(0, None)] * n
    res = linprog([1.0] * n, A_ub=A, b_ub=[-1.0] * n, bounds=bounds)
    return (None, res.fun) if not res.success else (res.x, 1.0 - res.fun)

def simulate(p, d, f, rounds=10000, bankroll=1000.0, rng=None):
    rng = rng or np.random.default_rng(0)
    wins = rng.random(rounds) < p
    for w in wins:
        stake = bankroll * f
        bankroll += stake * (d - 1) if w else -stake
        if bankroll < 1e-9:
            return 0.0
    return bankroll

if __name__ == "__main__":
    odds = [2.10, 2.10]
    S, p, R = implied(odds)
    print(f"S={S:.4f} R={R:.4f} p={[round(x,4) for x in p]}")
    print("kelly(p=0.55,d=2.10) =", round(kelly(0.55, 2.10), 4))
    stakes, profit = best_arb(odds)
    print("arb stakes:", stakes, "profit:", profit)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| EV 算出巨大正值 | 把小数赔率当净赔率（少减 1） | 统一 `profit = stake*(d-1)` |
| 套利条件误判 | 用小数赔率求和而非倒数和 | 判据必须是 `Σ(1/d) < 1` |
| 满仓后快速归零 | 用满凯利且 `p` 是估计值 | 改 1/4 或 1/2 凯利并做参数敏感性分析 |
| 种子爆破无结果 | 种子含毫秒或额外熵 | 先确认 `seed()` 入参表达式，再定空间 |
| MT19937 恢复失败 | 提交的是 `randint` 而非 32 位原始输出 | 换用 `getrandbits(32)` 样本或 untemper |
| 资金差 0.01 不达标 | 浮点累加误差 | 用 `Decimal` 或整数分单位记账 |
| 动态赔率下策略失效 | 快照与提交时刻不一致 | 提交时回读赔率并重算注额 |
| 蒙特卡洛与实盘差很多 | 忽略限注/退款/手续费 | 把全部约束写进模拟器再验证 |

### 验证

- 验证：三种赔率格式互相转换后，隐含概率误差必须小于 1e-9，才算换算函数正确。
- 验证：`S` 与平台公布的返还率一致（差值 < 0.5%），才算抽水计算正确。
- 验证：蒙特卡洛 10 万次的平均增长率与凯利解析式的 `p·ln(1+f(d-1)) + q·ln(1-f)` 误差 < 2%，才算模型一致。
- 验证：PRNG 恢复后连续预测 10 局全部命中，才算状态真的恢复（3 局命中可能只是巧合）。
- 验证：套利脚本在真实两份报价上执行后，任一结果实现的回收差额 < 0.1%，才算无风险。

## 进阶方向

1. 实现 favourite-longshot bias 的去水模型，对比"按比例去水"与"按弹性去水"对 EV 判断的差异。
2. 用向量凯利对三项盘做最优仓位求解，验证与逐项独立凯利的结果差异。
3. 构造一个"限制 max_bet 后套利不可行"的样例，求多轮累积下的最优投入序列（动态规划）。
4. 研究目标为"最大化达标概率"时的 bold play 与凯利的分界点，用蒙特卡洛画出策略边界。
5. 复现 `random.shuffle` 的牌序预测：给定前 10 张牌，约束 MT19937 状态空间并测量恢复所需最少样本。
6. 测量不同语言 PRNG（Python MT19937 / Node xorshift128+ / Java LCG）在"时间种子"下的可恢复性差异。
7. 把浮点精度问题做成实验：以 0.001 为最小单位反复下注，统计余额偏移的累积速率。

## 参考来源

1. [Wikipedia - Kelly criterion](https://en.wikipedia.org/wiki/Kelly_criterion)（访问于 2026-12-13）
2. [Wikipedia - Arbitrage betting](https://en.wikipedia.org/wiki/Arbitrage_betting)（访问于 2026-12-13）
3. [Wikipedia - Mathematics of bookmaking](https://en.wikipedia.org/wiki/Mathematics_of_bookmaking)（访问于 2026-12-13）
4. [Python 3 文档 - random 模块（MT19937）](https://docs.python.org/3/library/random.html)（访问于 2026-12-13）
5. [Wikipedia - Mersenne Twister](https://en.wikipedia.org/wiki/Mersenne_Twister)（访问于 2026-12-13）
6. [randcrack - Python random module cracker](https://github.com/tna0y/Python-random-module-cracker)（访问于 2026-12-13）
7. [SciPy 文档 - scipy.optimize.linprog](https://docs.scipy.org/doc/scipy/reference/generated/scipy.optimize.linprog.html)（访问于 2026-12-13）
8. [Wikipedia - Expected value](https://en.wikipedia.org/wiki/Expected_value)（访问于 2026-12-13）
