---
title: "CTF Misc - 扑克/概率博弈类 CTF"
categories: ["misc"]
topics:
  - "牌型判定与胜率计算"
  - "随机数可预测与 PRNG 状态恢复"
  - "下注策略与期望值建模"
  - "蒙特卡洛模拟与对手模型"
  - "洗牌实现缺陷与种子时间攻击"
signals:
  - "题目要求「猜下一张牌」或「预测下一局结果」"
  - "服务端返回 `random.seed`、`mt_rand`、`java.util.Random` 相关行为"
  - "交互中出现 `bet`/`call`/`raise`/`fold` 等动词"
  - "附件含 `shuffle(` 调用且种子来自 `time()`/`os.urandom` 混用"
  - "题面给出手牌与公共牌并要求算胜率或最优下注额"
  - "出现 `1326`、`2598960`、`52` 等扑克常量"
  - "对局可重复且同一时间窗口内牌序相同"
  - "要求最大化资金曲线或达到某个筹码阈值"
load_when: "目标出现上述信号、需要算牌型/胜率、恢复 PRNG 状态或设计下注策略时加载本文"
---

# CTF Misc - 扑克/概率博弈类 CTF

> **适用版本**：Texas Hold'em 标准规则；Python 3.8–3.13 `random`（MT19937）、PHP 7/8 `mt_rand`、Java 8–21 `java.util.Random`（48 位 LCG）
> **最后更新**：2026-12-13
> **覆盖**：牌型与胜率、期望值与凯利下注、MT19937/LCG 状态恢复、洗牌缺陷、蒙特卡洛验证
> **参考**：Poker probability 词条、Texas hold'em 词条、treys/deuces/phevaluator 仓库、randcrack 仓库、Kelly criterion 词条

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

### 判读信号：看到 X 说明 Y

- 看到题目要求「预测下一张牌」，且服务端不重置洗牌，说明牌堆状态可被推断，优先找 PRNG 而非算概率。
- 看到牌序在同一秒内重复出现，说明种子是 `int(time.time())`，暴力枚举时间窗口即可复现整副牌。
- 看到源码里 `random.shuffle(deck)` 且 `random.seed(...)` 参数可控或可猜，说明是 MT19937 状态恢复题，只需 624 个 32 位输出。
- 看到 `mt_rand(0, 51)` 这类 PHP 调用，说明是 MT19937 的 PHP 变体，用 `php_mt_seed` 爆破种子而不是直接套 Python 的恢复脚本。
- 看到 `new Random(seed)` 且返回 `nextInt(52)`，说明是 48 位 LCG，两个连续输出即可解出内部状态。
- 看到交互里出现 `bet`/`call`/`raise`，说明是资金博弈题，考点是期望值或下注额而非牌型本身。
- 看到题面给出 52 张牌常量和 `2598960`，说明要求精确组合数，直接算牌型分布即可。
- 看到「达到 1000000 筹码」这类目标，说明需要正期望策略 + 资金管理，押错一次就归零的莽法会失败。
- 看到服务端每次发牌都重新 `seed()` 或用 `os.urandom`，说明随机性不可破，转去算胜率或用规则漏洞。
- 看到平局处理、边池、all-in 规则被提及，说明实现里可能有分池计算错误，优先审这部分代码。

### 决策：看到 X → 下一步做什么

- 牌序可重复 → 记录同一时刻两次发牌序列，比对是否同构，确认种子是时间后本地枚举 ±3600 秒。
- 有 `shuffle` 且无种子泄漏 → 收集至少 624 个 32 位输出（或能反推的牌索引），用 randcrack 恢复状态。
- 只能看到牌面索引 → 把「牌 → 随机数」的映射写成方程，用拒绝采样还原 `getrandbits` 的原始输出。
- 纯概率题 → 直接枚举组合或蒙特卡洛，别去猜服务端实现。
- 资金博弈题 → 先建 EV 模型，再用凯利公式定下注比例，最后用模拟验证破产概率。
- 对手策略固定 → 反推其阈值（何时 fold），构造针对性剥削策略。
- 规则实现可疑 → 审分池、平局、边池、盲注扣除顺序，这些是「白拿筹码」的常见入口。

### 补测清单（按序执行，命中即止）

1. 读源码找 `random`/`mt_rand`/`Random`/`shuffle`/`seed`，确认随机源类型与种子来源。
2. 连续请求 5 次发牌，记录牌序；若两次完全相同，基本坐实「种子未变」。
3. 若种子是时间，用 `python -c "import time; print(int(time.time()))"` 对齐服务端时钟，枚举窗口。
4. 若是 MT19937，先确认输出是 32 位整型还是被 `%52` 截断，后者需要额外还原步骤。
5. 算胜率前先确认规则（无限注/限注、是否有 ante、平局如何分池），规则错则 EV 全错。
6. 用蒙特卡洛跑 10 万局验证你的解析解，误差应在 0.5% 以内。

## 核心知识点

### 牌型判定与胜率计算

- 52 张牌 = 4 花色 × 13 点数；起手组合 `C(52,2)=1326`，同构起手只有 169 种（13 对 + 78 同花 + 78 非同花）。
- 五张牌组合 `C(52,5)=2598960`；七张牌组合 `C(52,7)=133784560`，七张牌型需枚举 21 个五张子集取最大。
- 五张牌型频次：同花顺 40（含皇家同花顺 4）、四条 624、葫芦 3744、同花 5108、顺子 10200、三条 54912、两对 123552、一对 1098240、高牌 1302540。
- 牌型比较必须按「类别 → 关键点数序列 → 踢脚」三级比较，只比类别会在同类型对决中判错。
- 顺子特例：`A2345` 是合法顺子且 A 当 1 用（轮子），`TJQKA` 是最大顺子；两者不能互换。
- 同花与顺子同时成立时判同花顺，代码里先判同花顺再判四条，顺序错了会把同花顺降级。
- 起手胜率参考：AA 对 KK 约 82% 对 18%；AKs 对 22 接近五五开；AA 对随机手牌约 85%。
- 翻牌后胜率估算「四二法则」：剩两张公共牌时 `胜率 ≈ 4 × outs%`，只剩河牌时 `≈ 2 × outs%`，outs ≤ 9 时误差很小。
- outs 要打折：对手可能拿到更强听牌时，你的 outs 里有一部分是「假 outs」，需按组合数扣除。
- 七张牌评估器（treys/deuces）把牌编码成整数位掩码，查表 + 位运算，比纯 Python 快两个数量级。

```python
from itertools import combinations
from collections import Counter

RANKS = "23456789TJQKA"
SUITS = "shdc"

def rank5(cards):
    """返回可比较的元组，越大越强。cards 形如 ['As','Kd',...]"""
    rs = sorted(RANKS.index(c[0]) for c in cards)
    suits = {c[1] for c in cards}
    flush = len(suits) == 1
    uniq = sorted(set(rs))
    straight = len(uniq) == 5 and uniq[-1] - uniq[0] == 4
    if uniq == [0, 1, 2, 3, 12]:                 # A2345 轮子
        straight, uniq = True, [12, 3, 2, 1, 0]
    cnt = Counter(rs).most_common()
    shape = sorted((c for _, c in cnt), reverse=True)
    if straight and flush: return (8, uniq[::-1])
    if shape[0] == 4:      return (7, [r for r, c in cnt if c == 4])
    if shape[:2] == [3, 2]: return (6, [r for r, c in cnt if c == 3])
    if flush:              return (5, rs[::-1])
    if straight:           return (4, uniq[::-1])
    if shape[0] == 3:      return (3, [r for r, c in cnt if c == 3])
    if shape[:2] == [2, 2]: return (2, sorted([r for r, c in cnt if c == 2], reverse=True))
    if shape[0] == 2:      return (1, [r for r, c in cnt if c == 2])
    return (0, rs[::-1])

print(rank5(["As", "Ks", "Qs", "Js", "Ts"]))     # (8, [...]) 皇家同花顺
```

### 期望值与下注决策

- 底池赔率（pot odds）= 需要跟注额 / (当前底池 + 跟注额)；跟注的盈亏平衡胜率就等于这个比值。
- 跟注 EV = `p × 底池 - (1-p) × 跟注额`，`p` 为胜率；EV > 0 才值得跟。
- 加注 EV 要把「对手弃牌概率」乘进去：`EV = f×底池 + (1-f)×(p×(底池+加注) - (1-p)×加注)`。
- 期望值是线性可加的，但方差不是；CTF 里「一次定胜负」的题要按对数效用而非纯 EV 决策。
- 隐含赔率：听牌时当前 EV 可能为负，但成牌后能赢更多，需把未来街的收益折算进来。
- 位置价值：后位可以多看一次对手动作，同样的手牌在后位的 EV 高于前位，量化时给后位加 5%–10%。
- 弃牌不是零 EV：弃牌 EV 恒为 0（已投入的筹码是沉没成本），这是新手最常算错的地方。
- 多路底池里胜率按「击败所有对手」计算，不能用单挑胜率替代。

### 资金管理与凯利公式

- 凯利公式：`f* = (b·p - q) / b`，其中 `b` 是净赔率（赢 1 注赢 b）、`p` 胜率、`q = 1-p`。
- 等赔率（b=1）时简化为 `f* = 2p - 1`：胜率 55% 时下注 10% 资金。
- 扑克跟注场景 `b = 底池 / 跟注额`，代入后 `f*` 表示「应投入资金的比例」，不是「下注额」。
- 全押（f=1）只在 `p=1` 时最优；实务上用 1/4 到 1/2 凯利，把破产概率压到可接受范围。
- 对数效用下最大化 `E[log(W)]` 与凯利等价，可用模拟直接验证：分别跑 f=0.1/0.25/0.5 的资金曲线。
- 过度下注（f > f*）的长期增长率反而下降，`f = 2f*` 时增长率为 0，这是「赢面大却越玩越少」的数学原因。
- 有限筹码时要考虑「破产吸收壁」：即使 EV 为正，仓位过大也会在方差中先归零。
- CTF 里目标常是「达到 N 筹码」，属于「首次通过时间」问题，最优策略是「达标前激进、接近目标时保守」。

### 随机数可预测：MT19937 与 LCG

- MT19937 状态是 624 个 32 位字，输出经过 tempering（`y ^= y>>11; y ^= (y<<7)&0x9d2c5680; ...`），逆变换可还原状态字。
- 拿到 624 个连续 32 位输出即可完全恢复状态，之后所有输出可预测；`randcrack` 与 `mersenne-twister-recover` 都实现了这一步。
- Python `random` 的 `getrandbits(k)` 取输出的高 k 位；`randrange(n)` 走 `_randbelow`，会**拒绝采样**，所以「牌索引」不是原始输出。
- 从牌索引反推：记录 `k = n.bit_length()`，把每次 `_randbelow` 的接受/拒绝序列当约束，用搜索在小空间内还原（牌数 ≤ 52 时可行）。
- `random.shuffle(x)` 是 Fisher-Yates 逆序实现，第 i 步用 `_randbelow(i+1)`，从洗牌结果可反推每一步的随机索引。
- PHP `mt_rand` 同为 MT19937 但播种是 `init_genrand(seed)` 单参数变体，与 Python 的 `init_by_array` 不同，恢复脚本不可混用。
- Java `java.util.Random` 是 48 位 LCG：`s = (s*0x5DEECE66D + 0xB) & ((1<<48)-1)`，`nextInt(52)` 由高位推导，两个输出足以解出 s。
- 种子是 `int(time.time())` 时，枚举范围通常 ±86400 秒就够；先对齐服务端时区与时钟偏差。
- `secrets`/`os.urandom` 是 CSPRNG，无种子可猜，遇到就放弃 PRNG 路线。
- 检测方法：同一输入跑两次得到相同牌序即「种子固定」，不同但同秒内相同即「时间种子」。

```python
# deps: pip install randcrack
from randcrack import RandCrack
import random

# 目标：用 624 个 32 位输出重建 Python 的 MT19937 状态
rc = RandCrack()
obs = [random.getrandbits(32) for _ in range(624)]   # 真实场景来自服务端泄漏
for v in obs:
    rc.submit(v)
print(rc.predict_getrandbits(32))                     # 与下一个输出一致即成功

# 时间种子暴力：服务端用 int(time.time()) 播种时
import time
def replay(seed, n):
    r = random.Random(seed)
    deck = list(range(52))
    r.shuffle(deck)
    return deck[:n]

now = int(time.time())
for delta in range(-3600, 3601):
    if replay(now + delta, 5) == [12, 33, 7, 41, 2]:   # 观测到的前五张
        print("seed =", now + delta)
        break
```

### 对手建模与信息利用

- 对手策略若写死（例如「手牌强度低于阈值就弃牌」），可直接反推阈值并用中等牌力诈唬。
- 剥削策略：对手弃牌过多就提高诈唬频率；对手跟注过多就只价值下注。
- 混合策略是防被剥削的关键，但 CTF 里对手通常是确定性程序，纯剥削最优。
- 信息利用优先级：已知对手底牌 > 已知牌堆 > 已知对手策略 > 历史统计。
- 牌面读取（tell）在程序对局里等价于「响应时间/额外字段泄漏」，抓包看是否返回了不该返回的字段。
- 贝叶斯更新：用对手的动作序列更新其手牌分布，`P(手牌|动作) ∝ P(动作|手牌) × P(手牌)`。
- 样本量陷阱：100 手牌内观察到的胜率偏差不足以证明偏差存在，至少 10000 手再下结论。
- 对手的下注尺度同样是信息：小额下注多表示弱牌或试探，超额下注多表示两极化范围，按尺度对分布加权。

### 模拟验证与数值稳定性

- 蒙特卡洛胜率：随机发 10 万局，统计胜负平，标准误约 `sqrt(p(1-p)/n)`，n=1e5 时约 0.16%。
- 解析解与模拟解必须互相印证，只信一种容易在规则细节（平局分池）上出错。
- 随机模拟要用固定种子，否则每次跑出的结论不同，无法复现。
- 浮点比较牌型时老老实实用整数元组，别用 `0.85` 这种浮点分数排序。
- 大样本模拟优先用 numpy 向量化，纯 Python 循环 1e6 局会跑到分钟级。
- 结果要报告置信区间，而不是只报一个点估计。
- 平局概率在多人底池里不可忽略（3 人以上常到 2%–5%），模拟时必须显式统计「tie 半分」。
- 要把标准误压到 0.1% 需要约 25 万局，纯 Python 循环会跑到分钟级，先向量化再谈精度。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判断随机源 | 源码出现 `random`/`mt_rand`/`Random` | 选对应恢复脚本 |
| 判断种子 | 同秒重复牌序 | 枚举时间窗口 |
| 判断题型 | 有 bet/call 交互 | 转 EV + 凯利 |
| 判断规则 | 有无平局分池、边池 | 先读实现再算 |
| 验证结论 | 解析解 vs 模拟解 | 误差 < 0.5% 才算对 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（德州扑克规则、牌型组合数、凯利公式、MT19937 与 48 位 LCG 的数学结构）｜L2 实现/库层（Python `random` 的 `_randbelow`、PHP `mt_rand` 播种、`java.util.Random`、`randcrack`/`php_mt_seed`/`treys` 这些具体库）｜L3 工具/环境层（解释器与 JDK 版本、`pwntools` 长连接、数值库行为）｜L4 题型/出题层（纯概率题、随机数预测题、规则漏洞题）。L1 是数学，永不过期；这一节真正的失效都发生在 L2 与 L4。
- **L1｜牌型组合数与频次表**：仍然成立。`C(52,2)=1326`、`C(52,5)=2598960`、五张牌型频次（同花顺 40、四条 624、葫芦 3744、同花 5108、顺子 10200）全部是纯组合数学，与实现无关；2023–2026 任何一年用 `itertools.combinations` 枚举一遍都能复现，`sum(频次)` 必须等于 2598960，这是最便宜的自我校验。
- **L1｜规则细节决定 EV**：仍然成立。`A2345` 轮子顺子、平局按 0.5 计、边池按 all-in 金额分层，这三条是德州扑克规则本身而非某个库的行为；CTF 里「解析解与模拟解差 3%」的根因几乎总是把平局当输或把边池当单池，先对齐规则再谈数值。
- **L1｜MT19937 与凯利公式的数学前提**：仍然成立。624 个 32 位字的状态、tempering 可逆、48 位 LCG 的 `s=(s*0x5DEECE66D+0xB) mod 2^48`，以及凯利 `f*=(b·p-q)/b`，都不随年份变化；所以「题能不能做」取决于服务端用什么生成器、输出以什么形式泄漏，而不是公式本身。
- **L2｜Python `random` 的 `_randbelow`**：仍然成立。`random.shuffle` 是 Fisher-Yates 逆序、第 i 步调 `_randbelow(i+1)` 并带拒绝采样，`getrandbits(k)` 取高位，这套实现从 CPython 3.8 到 3.13（2024-10）没有改动；因此「直接把 52 个牌索引喂 randcrack」必然失败的判断依然成立，正确姿势是先还原拒绝采样序列。
- **L2｜PHP `mt_rand` 与 `php_mt_seed`**：条件可用。PHP 的 MT19937 是单参数 `init_genrand` 播种变体，与 Python 的 `init_by_array` 不兼容，必须用 `php_mt_seed` 而不是 Python 恢复脚本；PHP 7.1 起默认播种方式变化、`mt_srand($seed, MT_RAND_PHP)` 保留旧序列，具体弃用状态以目标 PHP 8.x 的发布说明为准，做题前先确认 PHP 主版本。
- **L2｜Java 的 48 位 LCG**：窗口收窄。`java.util.Random(seed).nextInt(52)` 仍是 48 位 LCG、两个连续输出可反解状态，这条在 JDK 8 到 21 都成立；但 JDK 17（2021-09，JEP 356）引入 `RandomGenerator` 接口后，新代码更常用 `SplittableRandom`、`ThreadLocalRandom` 或 `RandomGeneratorFactory`，它们不是同一 LCG，拿到新版源码要先确认类名再选恢复算法。
- **L2｜`numpy.random.default_rng` 换掉了生成器**：已失效（针对 MT 套路）。NumPy 1.17（2019-07）起 `default_rng` 默认走 PCG64，状态与输出结构都与 MT19937 不同，`np.random.seed()` 的 legacy 路径仍在但新代码少用；2023 年后若附件里出现 `default_rng`，624 输出恢复法直接作废，转去做规则漏洞或数值题。
- **L3｜解释器与 `pwntools` 的版本面**：条件可用。Python 3.12/3.13 与 `pwntools` 的组合坑集中在 `remote()` 与 `recvuntil()` 的字节处理上，较老的 pwntools 在新解释器上可能 import 失败或行为异常；本地先跑通最小连接脚本、确认 `python -V` 与服务端镜像一致，再去写自动对局逻辑，否则会把环境问题误判成协议问题。
- **L3｜`randcrack` 一类恢复工具**：条件可用。`randcrack`、`mersenne-twister-recover`、`php_mt_seed` 都是社区维护的小工具，接口多年未变但更新节奏很慢；它们对「输出是 32 位原始值」这一前提零容错，遇到被 `%52` 截断或被 `_randbelow` 拒绝采样污染的数据，要么自己还原要么上 z3 约束求解，别指望工具自适应。
- **L4｜题型重心从「预测」转向「规则」**：窗口收窄。2019 年前后扑克题的标配是时间种子或 624 输出恢复，2023 年后出题人更倾向两种走法：把随机源换成 CSPRNG/PCG64 逼你去算胜率与下注策略，或在边池、平局、`int()` 截断赔付里埋逻辑漏洞；拿到题先判随机源类型，不可破就立刻换赛道，别在熵上硬耗。
- **验证**：`python -c "import random;print(random.Random(1).getrandbits(32))"` 在 3.8–3.13 上应给出同一数值，用它确认解释器与恢复脚本同源；再用 `sum(牌型频次)==C(52,5)` 与「已知种子重放洗牌前 5 张与服务端一致」两条判据交叉验，最后跑 10 万局蒙特卡洛与解析胜率对齐到 0.5% 以内才算模型可用。

## 攻击链与解题流程

### Step 1：判定题目属于「概率题」还是「随机数题」

**目的**：避免在可预测随机数上白算概率，或在纯概率题上硬找种子。
**命令**：`grep -rnE 'random|mt_rand|Random|shuffle|seed|urandom' ./src`；无源码时连续请求两次同场景，比对牌序。
**失败分支**：若两次牌序不同且找不到随机源，改抓包看服务端是否返回了种子/牌堆哈希；仍无线索则按纯概率题处理。

### Step 2：还原随机数生成链

**目的**：确定「种子 → 状态 → 索引 → 牌面」的每一层变换，找出可观测的输出。
**命令**：本地写 `random.Random(seed)` 重放洗牌，与观测牌序对齐；PHP 用 `php_mt_seed <first_output>`。
**失败分支**：若牌索引经过取模/拒绝采样无法直连，改用「约束搜索」：把每步索引当未知数，用 z3 或暴力在小范围内求解。

### Step 3：恢复状态并预测

**目的**：拿到全量状态后预测接下来的牌，从而在关键局必胜。
**命令**：`randcrack` 喂 624 个输出后 `predict_getrandbits`；LCG 用两个 `nextInt` 反解 48 位状态再前推。
**失败分支**：若输出不足 624 个，先想办法多拿（多开几局、请求「看牌」接口），或利用「牌面只有 52 种」的低熵做格搜索。

### Step 4：建立下注/对局策略

**目的**：把「知道下一张牌」转化为筹码增长，而不是只知道信息却押错额度。
**命令**：`f = (b*p - (1-p))/b` 算凯利比例，`bet = int(bankroll * min(f, 0.25))`；用 10000 次模拟验证破产概率。
**失败分支**：若规则限注或要求整数下注，取 `max(1, floor(bankroll * f))` 并向下取整；若目标是最小局数达标，改激进策略。

### Step 5：自动对局与容错

**目的**：把上述步骤串成脚本，能在服务端状态漂移时自动重同步。
**命令**：`pwntools` 的 `remote()` 起长连接，每局解析牌面 → 更新状态 → 决策 → 发送，异常时 `close()` 重连。
**失败分支**：若中途预测失效（服务端重洗牌），立刻停止下注、只观察，重新收集输出直到恢复状态再继续。

## 常见变体与绕过

- **时间种子**：`random.seed(int(time.time()))`；判据是同一秒内两次牌序完全相同，枚举 ±1 小时即可命中。
- **种子来自 PID**：`seed(os.getpid())`；判据是重连后牌序变化但同进程内稳定，枚举 PID 范围（通常 < 4194304）。
- **拒绝采样模糊**：`randrange(52)` 不是原始输出；判据是直接用 624 个索引喂 randcrack 失败，需还原 `_randbelow` 的接受序列。
- **洗牌算法错用**：`deck.sort(key=lambda _: random.random())` 不是均匀洗牌；判据是牌序分布可统计出偏差，可用排序键的可预测性攻击。
- **PHP mt_rand 截断**：`mt_rand(0,51)` 结果经过取模；判据是恢复脚本对不上，改用 `php_mt_seed` 或状态格搜索。
- **Java LCG**：`new Random(seed).nextInt(52)`；判据是输出呈现 48 位 LCG 的线性关系，两个连续值即可解。
- **重复用同一副牌**：牌堆不重洗，只移动指针；判据是已出现的牌不再出现，可做「排除法」推剩余牌。
- **平局分池错误**：实现把平局当庄家赢；判据是相同牌型对决时筹码异常流向，专挑平局局面下注。
- **边池计算错误**：all-in 后未正确分层；判据是多人 all-in 时筹码总量不守恒，可用小额 all-in 触发。
- **赔率四舍五入**：赔付按 `int()` 截断；判据是长期 EV 系统性偏向一方，构造刚好越界的下注额套利。

## 工具与脚本模板

- `treys`：纯 Python 七张牌评估器，`Evaluator().evaluate(cards, board)` 返回可比较整数，安装 `pip install treys`。
- `deuces`：C 加速的牌型库，`Card.new('As')` + `Evaluator`，百万局模拟速度最快。
- `phevaluator`：另一个高性能评估器，`evaluate_cards("AsKsQsJsTs")` 直接返回等级。
- `randcrack`：`RandCrack().submit(v)` 喂 624 个 32 位输出后预测，MT19937 恢复首选。
- `mersenne-twister-recover`：从部分输出恢复 MT 状态，适合输出有缺失的场景。
- `php_mt_seed`：命令行爆破 PHP `mt_rand` 种子，`./php_mt_seed <output>`。
- `z3-solver`：把 LCG/取模关系写成约束，解出种子或内部状态，适合输出被截断的场景。
- `numpy`：向量化蒙特卡洛，`np.random.default_rng(seed)` 可复现。
- `pwntools`：`remote()`/`recvuntil()` 写自动对局脚本。
- `itertools.combinations`：枚举 `C(52,2)`/`C(52,5)`，算精确组合数与时，注意 2598960 全枚举约几秒。
- `collections.Counter`：统计牌频与牌型分布，快速核对解析解。
- `secrets`：写自己的模拟服务端时用它，避免重蹈被测代码的覆辙。

```python
# deps: pip install treys
# 用途：算给定手牌对随机手牌的胜率（蒙特卡洛），并给出凯利下注比例
import random
from itertools import combinations
from treys import Card, Evaluator

ev = Evaluator()
hero = [Card.new("As"), Card.new("Ah")]
deck = [Card.new(r + s) for r in "23456789TJQKA" for s in "shdc"
        if Card.new(r + s) not in hero]

def equity(hero, board, n=20000, seed=1):
    rng = random.Random(seed)
    win = tie = 0
    for _ in range(n):
        rest = deck[:]
        rng.shuffle(rest)
        villain, community = rest[:2], rest[2:7]
        h = ev.evaluate(community, hero)
        v = ev.evaluate(community, villain)
        win += h < v          # treys 里分数越小越强
        tie += h == v
    return (win + tie / 2) / n

p = equity(hero, [])
pot, call = 1000, 200
b = pot / call                       # 净赔率
f = (b * p - (1 - p)) / b            # 凯利比例
print(f"equity={p:.3f} kelly={f:.3f} bet={int(10000 * min(max(f, 0), 0.25))}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 胜率算出 > 100% 或 < 0 | 平局未按 0.5 计入或重复计数 | 用 `win + tie/2` 归一，最后除以总局数 |
| 牌型比较总是平局 | 只比较了类别没比较踢脚 | 返回完整元组 `(类别, 关键点数序列)` |
| randcrack 预测不准 | 输入不是 32 位原始输出 | 还原 `getrandbits(32)` 再喂，或改用格搜索 |
| 时间种子枚举失败 | 服务端时钟/时区偏差 | 用服务端返回的时间戳对齐，扩大窗口到 ±86400 |
| 凯利比例 > 1 | 赔率 `b` 用了「含本金」而非净赔率 | `b` 必须是净赢倍数，等赔率时 b=1 |
| 模拟结果每次不同 | 未固定随机种子 | `random.Random(seed)` 或 `np.random.default_rng(seed)` |
| 分池后筹码不守恒 | 边池/平局实现有 bug | 构造三人 all-in 局面，核对总额与各方应得 |

- 验证：解析算出的牌型频次总和必须等于 `C(52,5)=2598960`，差 1 都说明分类漏了。
- 验证：蒙特卡洛胜率与解析胜率之差小于 0.5%，才算模型正确。
- 验证：用已知种子重放洗牌，前 5 张与服务端完全一致，才算随机链还原成功。
- 验证：凯利比例代入模拟后，`f=0.25` 的资金曲线应长期跑赢 `f=0.5`（对数增长更高、回撤更小）。
- 验证：自动对局脚本连续跑 50 局不崩且筹码单调上升，才算策略稳定。

## 进阶方向

- 写一个「牌索引 → MT 输出」的求解器，处理 `_randbelow` 的拒绝采样，测出恢复 52 张牌所需的最少观测数。
- 对 `sort(key=random.random())` 这种错误洗牌做分布检验（卡方/KS），量化它与 Fisher-Yates 的偏差。
- 用 numpy 向量化实现七张牌评估，与 treys 对比 1e6 局的耗时与结果一致性。
- 构造「边池 + 平局」的组合测试用例集，系统性找出分池实现的错误分支。
- 研究不同凯利分数下的「首次达标时间」分布，验证「接近目标时降杠杆」是否真的更优。
- 把 LCG 截断问题写成 z3 约束，比较「格攻击」与「SMT 求解」在 48 位状态上的耗时差异。

## 参考来源

- Poker probability（五张牌型频次与概率表）：https://en.wikipedia.org/wiki/Poker_probability （访问于 2026-12-13）
- Texas hold'em（规则、下注轮次与边池）：https://en.wikipedia.org/wiki/Texas_hold_%27em （访问于 2026-12-13）
- Kelly criterion（公式、对数效用与过度下注）：https://en.wikipedia.org/wiki/Kelly_criterion （访问于 2026-12-13）
- treys 仓库（纯 Python 七张牌评估器）：https://github.com/ihendley/treys （访问于 2026-12-13）
- deuces 仓库（C 加速牌型评估）：https://github.com/worldveil/deuces （访问于 2026-12-13）
- PokerHandEvaluator（phevaluator，多语言高性能评估）：https://github.com/HenryRLee/PokerHandEvaluator （访问于 2026-12-13）
- randcrack 仓库（MT19937 状态恢复）：https://github.com/tna0y/Python-random-module-cracker （访问于 2026-12-13）
- mersenne-twister-recover 仓库（部分输出恢复）：https://github.com/eboda/mersenne-twister-recover （访问于 2026-12-13）
- Python random 模块源码（`_randbelow` 与 `shuffle` 实现）：https://github.com/python/cpython/blob/main/Lib/random.py （访问于 2026-12-13）
