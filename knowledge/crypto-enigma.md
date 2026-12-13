---
title: "CTF Crypto - Enigma 转子机与古典机电密码"
categories: ["crypto"]
topics:
  - "转子/反射器/接线板（Steckerbrett）的信号通路与置换表示"
  - "每次按键的步进、缺口（notch）与双步进"
  - "已知明文 crib 与 Bombe 的 menu/矛盾判定"
  - "转子顺序、起始位置、Ringstellung 的联合搜索与打分"
  - "M4 四转子、薄反射器与 Lorenz（Tunny）的区别"
  - "脚本化穷举：IC 打分、crib 匹配与 hill-climbing"
signals:
  - "密文全为大写字母、按 5 字母分组、无空格无标点"
  - "字母频率接近均匀，重合指数 IC 约 0.038 而非自然语言的 0.076"
  - "题目出现 Enigma / rotor / reflector / Stecker / Walzenlage 等词"
  - "给出 3 个罗马数字转子型号（I–V 或 VI–VIII）与 3 个字母的起始位置"
  - "密文中没有任何字母加密成自身（无不动点）"
  - "出现 M4 / Beta / Gamma / B Thin / C Thin 等海军四转子术语"
  - "附带 crib 或德语常用词（WETTER、OBERKOMMANDO、KEINEBESONDEREN）"
load_when: "目标出现无空格大写密文、转子机参数或 crib，需要判断是直接穷举、crib 定位还是 M4 专项搜索时加载本文"
---

# CTF Crypto - Enigma 转子机与古典机电密码

> **适用版本**：Enigma I（3 转子 + 反射器 B/C）、Enigma M3、海军 M4（4 转子 + 薄反射器 B Thin/C Thin）；转子型号 I–VIII 与商用型 ETW 差异；脚本按标准接线实现
> **最后更新**：2026-12-13
> **覆盖**：信号通路与置换表示、步进与双步进、Bombe 与 crib 逻辑、参数搜索与打分、M4/Lorenz 边界、脚本化穷举
> **参考**：Rejewski 的置换方法、Turing 的 Bombe 设计、Bletchley Park 资料、Crypto Museum 接线表、CyberChef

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

Enigma 题的判定门槛很低：无空格大写密文 + 参数描述。真正花时间的是「参数给了多少、缺的那部分怎么搜」。

判读清单（看到 X 说明 Y）：

- 看到密文按 5 字母分组、只含 A–Z，说明这是电传时代的产物，优先怀疑 Enigma 或一次性密码本。
- 看到 IC 落在 0.036–0.040，说明字母已被充分打散，属于「每次按键都换置换」的机器密码，不是维吉尼亚。
- 看到敌人从不加密成自身（任意位置 `c_i != p_i`），说明是 Enigma 这类反射器结构，这条性质可直接排除错误设置。
- 看到题目给三个罗马数字（如 `IV III II`）与三个字母（如 `XWB`），说明转子顺序与起始位置已知，只剩接线板与环设置要搜。
- 看到 `Ringstellung` 或 `Grundstellung` 两个词，说明作者照搬了真实流程，环设置会影响缺口位置，不能忽略。
- 看到 `M4`、`Beta`、`Gamma`、`B Thin`，说明是四转子海军型，希腊转子不步进，搜索空间只比三转子的位置空间大 26 倍（希腊转子 26 种）。
- 看到密文长度上万且带 crib，说明是真实历史报文，攻击方式是 Bombe 式矛盾搜索而非暴力。
- 看到题目同时给反射器和接线板（10 对），说明参数已全给，直接实现解密即可，是「读题题」不是「密码题」。
- 看到密文里有数字或小写，说明不是原版 Enigma，可能是作者自制的变体或用 `X` 代替空格后再分组的。
- 看到「Lorenz」「Tunny」「SZ40」字样，说明是流密码而非转子机，攻击方式完全不同，别套 Enigma 脚本。

决策清单（看到 X → 下一步做什么）：

- 转子型号 + 起始位置已知、接线板未知 → 先假设无接线板用 IC 打分跑一遍，多数 CTF 题就到此为止。
- 接线板已知、转子顺序未知 → 枚举 `5×4×3 = 60` 种顺序，每种跑 17576 个位置，用 IC 选出候选。
- 完全不知道接线板但有 crib → 用 crib 做「不可能位置」剪枝，等价于简化版 Bombe。
- 环设置（Ringstellung）未知 → 把 26³ 的环设置与位置合并搜索会爆，改用 crib 定位后再反推环设置。
- 给了 M4 参数 → 先把希腊转子与薄反射器固定，退化到三转子问题再搜。
- 密文很短（< 100 字符）→ IC 不可靠，改用 bigram 打分或已知明文片段匹配。
- 有服务端加解密接口 → 优先测「同一字母在不同位置是否加密成自身」来确认型号，再做选择明文攻击。

补测清单（按序执行，命中即止）：

1. 统计 IC 与字母频率，确认是机器密码而非单表替换。
2. 检查是否存在 `c_i == p_i` 的位置（若给了明文片段），有则说明不是标准 Enigma。
3. 用已知参数（若给全）实现解密，验证输出是否为可读德语/英语。
4. 若无接线板假设下 IC 最高值仍低于 0.055，说明接线板存在，转 crib 方法。
5. 检查缺口是否被作者关闭（连续按键时转子是否真的步进），自制止步进的变体很常见。
6. 若给了两份用同一设置的密文，先做「同设置不同明文」的联合打分，信噪比更高。

## 核心知识点

### 机械结构与信号通路

- 信号顺序：键盘 → 接线板（Steckerbrett）→ ETW（入口轮）→ 右转子 → 中转子 → 左转子 → 反射器 → 左 → 中 → 右 → ETW → 接线板 → 灯。
- 每个转子是一个 26 阶置换，正向用接线表，反向用其逆；反射器是一个「无不动点的对合」。
- 接线板把 10 对字母两两交换，是自逆置换；它不随按键变化，是全局固定的。
- ETW 在 Enigma I 上是恒等映射；商用型与 Swiss K 用 `QWERTZUIOASDFGHJKPYXCVBNML` 的键盘序，型号不同结果不同。
- 转子 I 接线为 `EKMFLGDQVZNTOWYHXUSPAIBRCJ`，II 为 `AJDKSIRUXBLHWTMCQGZNPYFVOE`，III 为 `BDFHJLCPRTXVZNYEIWGAKMUSQO`。
- 转子 IV 为 `ESOVPZJAYQUIRHXLNFTGKDCMWB`，V 为 `VZBRGITYUPSDNHLXAWMJQOFECK`。
- 反射器 B 为 `YRUHQSLDPXNGOKMIEBFZCWVJAT`，反射器 C 为 `FVPJIAOYEDRZXWGCTKUQSBNMHL`。
- 环设置（Ringstellung）把转子的字母环相对核心旋转，等价于在位置与接线之间加一个偏移，影响缺口触发点。
- 因为反射器是对合，整机加密是「同一置换的逆」，所以加密与解密用同一套设置，无需反向操作。
- 转子型号决定了缺口位置：I 在 Q、II 在 E、III 在 V、IV 在 J、V 在 Z，VI–VIII 有两个缺口（Z 与 M）。

### 步进机制与双步进

- 每次按键**先步进再加密**，顺序写反会让所有结果整体偏移一位，是最常见实现错误。
- 右转子每次都步进；右转子从缺口位置离开时带动中转子；中转子在缺口位置时带动左转子。
- 双步进（double stepping）的成因：中转子自己处在缺口位置时，即使右转子没有带动它，它也会在下次按键时前进，并同时带动左转子。
- 正确的实现是「先判断中转子是否在缺口，再判断右转子是否在缺口」，两个判断不能合并成一次。
- 转子 I 的缺口字母是 Q，含义是「显示 Q 时下一次按键会带动下一个转子」，不是「显示 R 时」。
- 环设置会平移缺口：环设置为 `R` 时，缺口触发点从 Q 变成 Q 之后第 17 个字母，搜索时必须按环值重算。
- M4 的希腊转子（Beta/Gamma）不步进，只有三个主转子参与步进，这与三转子机的差别只在多一层置换。
- 自实现时用一个 `step()` 函数集中处理，任何在加密循环里直接 `pos += 1` 的写法都会漏掉双步进。
- 验证步进是否正确：用 AAA 起始位置连续按 26 次，观察右转子回到 A 时中转子是否前进一格。
- 若题目把缺口全部关闭（所有转子永远只右转），搜索空间退化为「固定置换 + 位置偏移」，可用单表方法解。

```python
# 依赖: 无 —— 最小 Enigma I 实现，含双步进
ROT = {"I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
       "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
       "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V")}
REF_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

class Enigma:
    def __init__(self, rotors, pos, ring=(0, 0, 0), plug=""):
        self.w = [ROT[r][0] for r in rotors]
        self.n = [ord(ROT[r][1]) - 65 for r in rotors]
        self.p = list(pos); self.r = list(ring)
        self.s = {ord(a) - 65: ord(b) - 65 for a, b in zip(plug[::2], plug[1::2])}
        for k, v in list(self.s.items()):
            self.s[v] = k
    def step(self):
        if self.p[1] == self.n[1]:                  # 中转子在缺口 → 双步进
            self.p[0] = (self.p[0] + 1) % 26
            self.p[1] = (self.p[1] + 1) % 26
        elif self.p[2] == self.n[2]:
            self.p[1] = (self.p[1] + 1) % 26
        self.p[2] = (self.p[2] + 1) % 26
    def fwd(self, i, c):                            # 正向过第 i 个转子
        off = self.p[i] - self.r[i]
        x = (c + off) % 26
        x = ord(self.w[i][x]) - 65
        return (x - off) % 26
    def enc(self, ch):
        self.step()
        c = self.s.get(ord(ch) - 65, ord(ch) - 65)
        for i in (2, 1, 0): c = self.fwd(i, c)
        c = ord(REF_B[c]) - 65                      # 反射器：对合映射，正向即可
        for i in (0, 1, 2):
            off = self.p[i] - self.r[i]
            x = (c + off) % 26
            x = self.w[i].index(chr(x + 65))
            c = (x - off) % 26
        c = self.s.get(c, c)
        return chr(c + 65)
```

### 置换性质与数学结构

- 整机在固定位置下是一个 26 阶置换 `E`，且因为是反射器结构，`E` 是「无不动点的对合」：`E = E^{-1}` 且 `E(x) != x`。
- 无不动点性质是 Bombe 的核心约束：任何让某个字母加密成自身的设置都是错的。
- Rejewski 的方法利用「双联置换」`AD`、`BE`、`CF` 的循环结构：同一位置下两个不同按键的置换复合，其循环长度分布是设置的不变量。
- 转子顺序只影响置换的复合次序，环设置与起始位置只影响偏移，因此搜索可以分层：先定顺序，再定位置，最后定接线板。
- 接线板是在置换两端各加一个自逆置换：`E = S · R · S`，其中 `R` 是转子+反射器部分。
- 这个结构意味着接线板不会改变 `R` 的循环结构，只改变具体字母，因此可以先用循环结构筛掉大量候选。
- 位置数 17576（26³）与顺序数 60（5×4×3）相乘得约 105 万种，纯 Python 每秒可跑数千种，可接受。
- 加上环设置 26³ 后膨胀到 18.5 亿，必须靠 crib 剪枝，不能全枚举。
- M4 的希腊转子把位置空间再乘 26，总数约 2700 万，需要先固定希腊转子顺序（通常只有 2 种）。
- 若题目给的是「同一个密钥加密两条不同明文」，两条密文的同位置字母对也满足无不动点约束，剪枝效率翻倍。

### Bombe 与 crib 逻辑

- crib 是一段已知或猜测的明文，必须足够长（通常 10–25 字符）且包含多个字母重复，才能形成「menu」。
- menu 把 crib 与密文逐位对齐，建立字母之间的连接图；图中出现闭环（loop）时才能用矛盾判定剪枝。
- Bombe 枚举转子顺序与中转子位置，对每个假设检查：在该位置下，所有连接是否会导致某个字母被加密成自身。
- 一旦出现 `某字母 → 自身`，该假设立即被排除，这在硬件上靠 26 路电路并行完成。
- 停机条件：某个假设下所有连接都自洽，Bombe 停机，输出候选设置，再由人工复核接线板。
- 现代 CTF 的「软件 Bombe」其实就是对每个候选设置做无不动点检验 + crib 逐位匹配，规模小得多。
- crib 的选取技巧：优先选含重复字母的短语，如 `WETTER`（两个 T、两个 E），能形成更多闭环。
- 若 crib 位置未知，把它在密文上滑动，每个位置跑一次筛选，代价线性上升但完全可行。
- 接线板会让精确匹配失败，所以不能用「crib 完全匹配」做判据，只能用「不出现不动点」做弱判据，再靠语言模型排序。
- 无接线板时，Bombe 的判定退化为「crib 精确匹配」，此时直接写暴力脚本比模拟 Bombe 更快。

### 搜索策略与打分

- 第一层筛选用无不动点：对每个位置假设，检查 crib 的每一位是否满足 `c_i != p_i`（在对应接线板假设下）。
- 第二层用 IC：解出全密文后算重合指数，德语明文的 IC 约 0.076，随机约 0.038，0.06 以上就很有希望。
- 第三层用 bigram/trigram 频率：CTF 明文常是英文，用 `TH`、`HE`、`ING` 的命中数排序比 IC 更稳。
- 第四层用人工可读性：把前 20 个候选解密结果打出来扫一眼，通常一眼就能认出。
- 无接线板时，60 种顺序 × 17576 位置 = 105 万次全解密，Python 约几分钟，`numpy` 向量化可降到几十秒。
- 有接线板时，把接线板假设压缩到「crib 涉及的字母」上，常见做法是只枚举 crib 里出现过的字母的配对。
- 环设置未知时，先假设环全零跑一遍，若 IC 上不去再按 `ring = (pos - crib_offset) mod 26` 反推。
- Hill-climbing 适合接线板规模大的变体：随机交换一对连线，保留打分上升的改动，几十步收敛。
- 打分函数要归一化长度，否则长文本天然占优；用「每字符平均对数概率」而非总和。
- 多进程按转子顺序分片，`multiprocessing.Pool(6)` 就能把百万级搜索压到分钟级。

### M4 与 Lorenz 的边界

- M4 增加第四个转子（Beta 或 Gamma）与薄反射器（B Thin / C Thin），希腊转子不步进，位置固定。
- 薄反射器与普通反射器的接线不同，不能混用；用错反射器会导致所有候选都不收敛。
- M4 的搜索空间约为三转子的 26×2 倍，实际靠「希腊转子位置固定、只需枚举 26 种」控制在千万级。
- Lorenz SZ40/42（Tunny）不是转子机：它是 12 个轮（10 个密钥轮 + 2 个电机轮）驱动的异或流密码，作用在 Baudot 电传码上。
- Lorenz 的攻击靠统计：密钥流由 5 个轮的两两异或构成，周期性明显，可用「同一字母重复出现」的差分定位轮位。
- 区分方法：Enigma 密文长度任意、字母表 26；Lorenz 密文按 Baudot 5 位编码、常见 32 符号、且允许出现数字与空格。
- 若题目给的密文是 5 位二进制分组，直接排除 Enigma，往 Lorenz/Tunny 方向找。
- Bletchley 的 Colossus 专为 Lorenz 设计，与 Bombe 是两套完全不同的机器，不要混为一谈。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 参数全给 | 转子、位置、环、接线板都有 | 直接实现解密，注意双步进 |
| 只缺接线板 | 有转子与位置 | 先假设无接线板跑 IC |
| 只缺顺序 | 给了三个字母 | 枚举 60 种顺序 × 17576 |
| 只给 crib | 无任何参数 | 软件 Bombe：不动点剪枝 + bigram |
| M4 | 出现 Beta/Gamma | 固定希腊转子后退化 |
| 5 位二进制 | 非 26 字母 | 转 Lorenz/Tunny，别用本文脚本 |

## 攻击链与解题流程

### Step 1 确认型号与字母表

**目的**：把「26 字母转子机」与「32 符号流密码」分开，避免在错误方向上花时间。

**命令**：`python -c "s=open('c.txt').read().strip();print(len(s), sorted(set(s))[:40])"`，再用 `python ic.py --text c.txt` 算重合指数。

**失败分支**：若符号集大于 26 或含数字，改用 Baudot/Lorenz 路线；若含小写，先把大小写统一并剔除分隔符，确认是否为人造变体。

### Step 2 还原已知参数

**目的**：把题目给出的转子、位置、环设置、接线板结构化，缺哪项记哪项。

**命令**：`python parse.py --desc desc.txt --json`，输出 `{"rotors": [...], "pos": "...", "ring": "...", "plug": "..."}`，缺项置 `null`。

**失败分支**：若描述里转子写成 `Walzenlage IV III II`（德语），按「左→右」还是「右→左」会有歧义，两种都跑，用 IC 判定；若位置写 `Grundstellung` 而环写 `Ringstellung`，注意两者是不同参数。

### Step 3 分层搜索

**目的**：按「顺序 → 位置 → 环 → 接线板」的代价从低到高逐层收敛，每层用上一层的候选做输入。

**命令**：`python search.py --rotors "I II III" --pos-range all --score ic --top 50`，输出候选 JSON 供下一步。

**失败分支**：若最高 IC 只有 0.042，说明接线板不可忽略，切到 crib 模式 `--crib WETTER --bombe`；若所有候选 IC 都接近 0.038，检查步进实现是否漏了双步进（整体错位会让打分完全平坦）。

### Step 4 接线板与环设置收敛

**目的**：在候选设置上恢复 10 对连线与环偏移，得到可读明文。

**命令**：`python hill.py --cand cand.json --crib WETTERVORHERSAGE --iters 200`，或按 crib 反推 `ring = (pos - idx) % 26`。

**失败分支**：hill-climbing 停滞时把打分换成 trigram 对数概率并重启多次；若接线板只有 6 对（部分题目简化），把枚举上限调到 `C(26,2)` 的组合数。

### Step 5 明文验证与复现

**目的**：确认明文是题目要的文本，且从附件到 flag 的流程可一键重跑。

**命令**：`python solve.py --all`，输出明文后用 `grep -o "FLAG{[^}]*}"` 提取。

**失败分支**：若明文可读但有个别字母错位，说明环设置差 1，扫描 `ring` 每维 `-2..+2`；若整段不可读但 IC 高，说明反射器型号用错（B/C 或 Thin 变体）。

## 常见变体与绕过

- **无接线板简化版**：题目省略 Steckerbrett；判据是描述里没有 10 对字母，直接 105 万次暴力即可。
- **转子停转**：作者关掉步进；判据是同一字母在相同位置总加密成同一字母，退化为单表替换。
- **固定缺口位置**：转子缺口被改到 A；判据是双步进几乎每键都发生，位置周期变成 26 而非 676。
- **环设置并入位置**：题目只给 Ringstellung 不给 Grundstellung；判据是两个参数名只出现一个，把环当位置搜索。
- **M4 希腊转子**：多一层不步进的置换；判据是出现 Beta/Gamma 与 Thin 反射器，固定后再搜。
- **自制止步进变体**：只在每 26 键步进一次；判据是密文呈现 26 字符周期的统计异常。
- **X 代空格**：明文用 `X` 填补空格；判据是解密结果里 X 异常多，替换回空格再读。
- **多份同设置密文**：两条密文共享密钥；判据是题目给两个文件与同一组参数，联合打分提升信噪比。
- **反射器替换**：用 C 或 Thin 反射器；判据是 B 反射器下所有候选都不收敛，换 C 重跑。
- **Lorenz 伪装成 Enigma**：题目名写 Enigma 但给 5 位二进制；判据是符号集为 32 且分组长度为 5，转 Tunny 方法。
- **密钥表复用**：每天同一 Grundstellung 加密多条；判据是位置字段在多条密文中相同，可做多密文联合攻击。

## 工具与脚本模板

- 自写 Python 实现（本文模板）：最可控，便于插入打分与剪枝，建议作为主力。
- `py-enigma`（PyPI）：现成的 Enigma 类实现，参数命名与真实型号一致，适合快速对照。
- `CyberChef`：内置 Enigma 操作，可交互式试参数，适合验证转子接线是否正确。
- `dCode` 的 Enigma 在线工具：支持接线板与环设置，适合手工核对单条报文。
- `Crypto Museum` 的接线表：I–VIII 转子与 B/C/Thin 反射器的权威来源，实现前先对表。
- `numpy`：把 26 个字母的打分向量化，IC 与 bigram 计算快两个数量级。
- `multiprocessing`：按转子顺序分片跑 60 路，百万级搜索压到分钟级。
- `tqdm`：给长搜索加进度条，方便判断该不该中断换策略。
- `itertools.permutations`：`permutations("IVIII", 3)` 直接生成 60 种顺序，避免手写下标错误。
- `re`/`grep`：从解密结果里提取 `FLAG{...}` 或德语关键词，批量筛候选。
- `Bletchley Park` 的公开资料：Bombe 的 menu 构造与停机逻辑，写软件 Bombe 时的参考。
- `M4 Project` 的公开说明：海军四转子报文的实际参数格式，理解 M4 题面的捷径。

```python
# 依赖: 无 —— 无接线板情形下的全空间搜索 + IC 打分
from itertools import permutations
from enigma_min import Enigma          # 复用上面的最小实现

def ic(text):
    from collections import Counter
    n = len(text)
    return sum(v * (v - 1) for v in Counter(text).values()) / (n * (n - 1))

ct = open('cipher.txt').read().strip()
best = []
for order in permutations(["I", "II", "III"]):
    for a in range(26):
        for b in range(26):
            e = Enigma(order, (a, b, 0))
            pt = ''.join(e.enc(ch) for ch in ct)
            best.append((ic(pt), order, (a, b, 0), pt))
best.sort(reverse=True)
for score, order, pos, pt in best[:5]:
    print(round(score, 4), order, pos, pt[:60])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解密结果整体偏移一位 | 先加密后步进，顺序反了 | 把 `step()` 放到 `enc()` 最前面 |
| 长文本完全不可读但 IC 偏高 | 漏了双步进 | 按「中转子缺口优先」重写步进逻辑 |
| 所有候选 IC 都约 0.038 | 接线板存在但被忽略 | 转 crib/软件 Bombe 路线 |
| 只有个别字母错 | 环设置差 1 | 对 `ring` 三维各扫 `-2..+2` |
| 反射器 B 下不收敛 | 型号是 C 或 Thin | 换接线表并把位置重搜一遍 |
| 转子顺序反了 | 德语 `Walzenlage` 的左右约定 | 两种顺序都跑，用 IC 选 |
| M4 解不出 | 希腊转子被当成会步进 | 固定希腊转子位置，只步进三个主转子 |
| 密文含 X 过多 | 空格被替换成 X | 解密后把 X 换回空格再读 |

验证（满足才算完成）：

- 验证一：在某组设置下，密文中不存在任何 `c_i == p_i` 的位置（对全部已知明文片段），才算设置自洽。
- 验证二：解密结果的 IC 高于 0.060（英文/德文），且前 100 字符可人工读出单词，才算明文正确。
- 验证三：用同一设置加密明文能逐字节还原密文，才算加解密双向一致（排除只对了一半的实现）。
- 验证四：把转子起始位置从 A 开始连按 26 次，中转子恰好前进一格且双步进在缺口处触发一次，才算步进实现正确。
- 验证五：换一个独立实现（如 CyberChef 或 py-enigma）对同一参数得到相同密文，才算接线表无误。

## 进阶方向

- 用 Rejewski 的循环结构方法实现「仅凭密文」恢复转子顺序，验证循环长度分布在 60 种顺序下的可分性。
- 写一个软件 Bombe：给定 crib 自动构造 menu 图，统计闭环数与剪枝率，测不同 crib 长度下的搜索代价。
- 对 M4 的 Thin 反射器做接线表交叉验证，找出「B Thin 与 B 混用」时打分函数的典型失败模式。
- 用真实的 Bletchley 报文（公开档案）跑一遍全流程，量化 IC 与 bigram 两种打分在长文本上的差异。
- 实现 Lorenz 的统计攻击最小版本，验证「同一字母重复出现」的差分定位法在 2000 字符内是否收敛。
- 研究接线板对 hill-climbing 收敛性的影响，画出「接线对数—收敛步数」曲线，找出临界规模。
- 把 Enigma 的置换表示成 26×26 矩阵，验证「位置变化等价于共轭」这一代数性质，并据此设计更快的搜索。

## 参考来源

- Enigma 机器词条（结构、转子接线、步进与双步进）：https://en.wikipedia.org/wiki/Enigma_machine （访问于 2026-12-13）
- Bombe 词条（menu、矛盾判定与停机逻辑）：https://en.wikipedia.org/wiki/Bombe （访问于 2026-12-13）
- Enigma 的密码分析（Rejewski 方法与 Bletchley 流程）：https://en.wikipedia.org/wiki/Cryptanalysis_of_the_Enigma （访问于 2026-12-13）
- Lorenz 密码词条（SZ40/42 与 Tunny 的区别）：https://en.wikipedia.org/wiki/Lorenz_cipher （访问于 2026-12-13）
- 波兰密码局（Rejewski、Zygalski 的早期破译）：https://en.wikipedia.org/wiki/Polish_Cipher_Bureau （访问于 2026-12-13）
- Crypto Museum 的 Enigma 专题（型号与接线表）：https://www.cryptomuseum.com/crypto/enigma/index.htm （访问于 2026-12-13）
- Bletchley Park 官方站点（Bombe 与 Colossus 的历史资料）：https://www.bletchleypark.org.uk/ （访问于 2026-12-13）
- GCHQ CyberChef（Enigma 操作的交互式实现）：https://github.com/gchq/CyberChef （访问于 2026-12-13）
