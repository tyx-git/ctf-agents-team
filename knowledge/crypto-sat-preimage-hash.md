---
title: CTF Crypto - SMT/SAT 约束求解破哈希原像
categories: ["crypto"]
topics:
  - 哈希函数轮函数的位向量编码（MD5 / SHA-1 / SHA-256）
  - z3 BitVec 建模与 bit-blast 性能特征
  - DIMACS CNF 导出与 CryptoMiniSat / kissat / cadical 求解
  - 带附加约束的原像（定长、定字符集、定前缀、多方程）
  - SMT 与 GPU 爆破（hashcat）的分工边界
signals:
  - 题面出现 `H(x) == target` 且 x 的字符集或长度被明确限制
  - target 为 32 个 hex（MD5）、40 个 hex（SHA-1）、64 个 hex（SHA-256）
  - 未知量只有几十到一百多 bit，其余部分（前缀/后缀/填充）已知
  - 给了若干组 `hash(x_i) == y_i` 需要同时满足，形成方程组
  - 附件里出现 `z3`、`from z3 import *`、`Solver()` 或 `p cnf` 字样的脚手架
  - 题目限时 5–30 分钟，且目标串是「截断哈希」（前 2–4 字节相等）
load_when: 当目标是「给定哈希值反推满足额外约束的原像」、且未知比特数在 SAT 可解范围内（约 ≤ 200 bit 结构良好的单块）时加载本文；纯口令爆破请走 hashcat 流程
---

# CTF Crypto - SMT/SAT 约束求解破哈希原像

> **适用版本**：z3 4.8–4.13、pysat 1.8、CryptoMiniSat 5.11、kissat 3.x、cadical 1.9/2.x、hashcat 6.2.6；Python 3.10–3.12
> **最后更新**：2026-12-08
> **覆盖**：MD5/SHA-1/SHA-256 单块与多块原像的 BitVec 编码、Tseitin 导出 CNF、bit-blast 调优、带约束原像、方程组建模、SMT 与 GPU 爆破的分界
> **参考**：z3 GitHub、FIPS 180-4、RFC 1321、pysat 文档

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

哈希原像题和「已知约束求变量」题长得像，但建模对象是**压缩函数的轮运算**而不是几个代数关系，因此第一件事是判断「未知比特有多少、落在第几块」。未知比特 ≤ 128 bit 且集中在单块时 SAT 通常可解；跨 3 块以上、或未知比特 > 256 且没有结构时，SAT 基本解不动，要及时切到 GPU 或找协议层弱点。下面的现象表用于 30 秒内分流。

| 现象 | 推断 |
|---|---|
| `target` 32 hex，代码里出现 `hashlib.md5`，未知量 5–10 字节 | MD5 单块原像，z3 可解，先建 BitVec 模型 |
| `target` 64 hex，命名含 sha256，未知量是完整 32 字节口令 | 不要用 SAT；走 hashcat `-m 1400` |
| 未知量是 `x` 且题面给出 `len(x)==4`、`x.isalnum()` | 约束原像，未知仅 32 bit，z3 秒级 |
| 给了 `n` 组 `md5(x + str(i)) == y_i`，同一个 `x` | 多块/多方程，先合并成一个大 BitVec 再切片，注意 padding 位置随长度变化 |
| 已经知道消息 95% 的字节，只有中间几个字节未知 | SAT 最优场景，直接编码整块 |
| 目标是「哈希前 4 字节等于某值」 | 截断原像，SAT 会把它当软约束，实际用 hashcat 更快 |
| 题目给了 `Solver()` 但 `check()` 一直 `unknown` 或跑 30 分钟无结果 | 模型太宽（未知比特过多）或没调用 `bit-blast` tactic |
| 出现 `p cnf ...` 附件，或要求提交 `.cnf` | 需要自己 Tseitin 导出，用 CryptoMiniSat/kissat |
| 目标是 SHA-1 且只有单块 | 可行但与 MD5 同量级；SHA-256 单块原像代价再高一个数量级 |
| 已知 `p`、`q` 之类的代数结构（RSA） | 走 `crypto-rsa`，不是本文；SAT 只在「纯位运算无代数捷径」时最优 |

分流原则：**能代数化简的先化简**（模运算、线性关系、CRC），剩下的才交给 SAT。SAT 的代价由「加法器个数 × 轮数」决定，不是由「哈希名字」决定。

## 核心知识点

### 压缩函数的统一建模：512 位块 + 状态更新

所有 Merkle–Damgård 哈希在 SAT 视角下都是同一个形状：把消息补齐到 512 bit 的整数倍，每块展开成 16 个 32 bit 字，跑固定轮数的 ARX（add-rotate-xor）更新，最后把链值当新的初值。建模时只需要三样东西：

- **字提取**：MD5 是小端（`W[i] = block[4i:4i+4]` 按 little-endian），SHA-1/SHA-256 是大端。
- **轮常量表**：MD5 的 `T[i] = floor(2^32 * abs(sin(i+1)))`，SHA-256 的 `K[i]` 是前 64 个素数立方根小数部分的前 32 bit（硬编码表，不要现场算浮点）。
- **长度字段**：MD5/SHA-1 是 64 bit little-endian 比特长度，SHA-256 是 64 bit big-endian；SHA-512 是 128 bit big-endian。长度字段的字节序写错是最常见的「模型永远 UNSAT」原因。

单块原像的未知量就是这 512 bit 里的一段连续区间。若前缀固定、后缀固定、中间 `k` 字节未知，直接把整块建成 `BitVec('blk', 512)`，再用 `Extract` 切出未知段加等式约束，比手工拼 16 个独立变量更省事，也更利于 `solve-eqs` 消元。

### MD5 轮函数的位向量编码要点

MD5 每轮 16 步，共 64 步，状态是 4 个 32 bit 字 `a,b,c,d`：

```
F = (b & c) | (~b & d)          g = i
G = (d & b) | (~d & c)          g = (5i + 1) mod 16
H = b ^ c ^ d                   g = (3i + 5) mod 16
I = c ^ (b | (~d))              g = (7i) mod 16
tmp = d; d = c; c = b
b = b + RotateLeft(a + F + T[i] + X[g], s[i])
a = tmp
```

编码要点：

1. `~b` 在 z3 里是 32 bit 按位取反，等价于 `b ^ 0xFFFFFFFF`，不要用 Python 的 `~`（会得到负数）。
2. `RotateLeft` 用 `z3.RotateLeft(x, n)`，**不要**手写成 `(x << n) | LShR(x, 32-n)`——后者在 bit-blast 后是等价电路，但会阻止 z3 把旋转识别成纯布线，CNF 规模翻倍。
3. 常量相加时直接写 `a + F + T[i] + X[g]`，z3 会把 Python int 强制转成同宽 BitVecVal；若常量 ≥ 2^32 会抛异常，先 `& 0xFFFFFFFF`。
4. 最后输出 `a0+a, b0+b, c0+c, d0+d` 四个 32 bit 值，按小端拼成 128 bit 才是摘要。
5. 64 步全是 32 bit 模加，每次加法在 CNF 里约 80–120 个子句，单块 MD5 的 CNF 规模经验值 10 万–30 万子句（需实测）。

对 CTF 来说，**块数**才是难度旋钮：1 块可行，2 块通常数小时到不可行，3 块以上别试。

### SHA-1 / SHA-256 的差异点

SHA-1 用 80 步、5 个状态字、大端字序；SHA-256 用 64 步、8 个状态字，且有两层 σ 函数：

```
σ0(x) = ROTR7(x) ^ ROTR18(x) ^ SHR3(x)      // 小写，消息扩展用
σ1(x) = ROTR17(x) ^ ROTR19(x) ^ SHR10(x)
Σ0(x) = ROTR2(x) ^ ROTR13(x) ^ ROTR22(x)    // 大写，轮内用
Σ1(x) = ROTR6(x) ^ ROTR11(x) ^ ROTR25(x)
Ch(e,f,g)  = (e & f) ^ (~e & g)
Maj(a,b,c) = (a & b) ^ (a & c) ^ (b & c)
```

消息扩展 `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]` 让未知量在 16 个初始字之间扩散。这带来两个后果：

- **只改 1 个消息字**也会污染全部 64 个 `W[t]`，无法靠「只编码前几轮」偷懒。
- `SHR` 必须用 `z3.LShR`（逻辑右移），Python 的 `>>` 在 BitVec 上也是算术/逻辑按宽度决定，显式写 `LShR` 更安全。

SHA-256 单块完整原像的 SAT 代价比 MD5 高约一个数量级，实践中只在「未知比特很少」（例如已知 28 字节、只差 4 字节）时才用 SAT。

### bit-blast 与 CNF：Tseitin 变换与 `p cnf`

z3 的 `sat` 后端本质是 CDCL，输入必须是 CNF。`bit-blast` tactic 把 BitVec 公式转成布尔电路，再由 `tseitin-cnf` 把每个门变成变量 + 子句：

- `AND(a,b) = c` → `(¬a ∨ ¬b ∨ c) ∧ (a ∨ ¬c) ∧ (b ∨ ¬c)`，3 子句。
- `XOR(a,b) = c` → 4 子句；CryptoMiniSat 额外支持 `x` 行，可把 XOR 链压成一条。
- 全加器 `sum = a ⊕ b ⊕ cin`、`cout = Maj(a,b,cin)`，32 bit 加法约 32×(4+3+3) ≈ 320 子句；这是整个编码的成本主体。

DIMACS 格式：首行 `p cnf <变量数> <子句数>`，每行一条子句，以 `0` 结尾，变量从 1 开始编号，负号表示取反。写文件时不要有空行和注释之外的杂质，kissat/cadical 对 `c ` 开头的注释行是容忍的。导出后用 `cadical file.cnf proof.drat` 或 `kissat --relaxed file.cnf` 求解，SAT 时输出 `v` 行给出模型，UNSAT 时给 `s UNSATISFIABLE`。

### 建模性能的三个杠杆

- **位宽**：能用 8/16 bit 建模的子问题不要用 32 bit。很多 CTF 的自定义哈希就是 `uint8_t` 溢出，32 bit 建模会让搜索空间虚高 2^24。
- **消元**：`Then('simplify','solve-eqs','bit-blast','sat')` 比裸 `Solver()` 快，因为 `solve-eqs` 会把形如 `x == expr` 的等式直接代入，消掉自由变量；`simplify` 会折叠常量并合并重复子表达式。
- **分块**：多块消息先解第一块（把中间链值当未知），再固定链值解第二块；若第一块本身无解就整体无解，避免一次性建 1024 bit 的巨型公式。

另外两个实用参数：`z3.set_param("sat.threads", 8)` 开多线程（CryptoMiniSat 后端未必生效，需实测）；`s.set("timeout", 600000)` 给 10 分钟上限，配 `unknown` 分支做降级。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（MD5/SHA-1/SHA-256 的轮函数与原像抗性）｜L2 实现/库层（z3、pysat、CryptoMiniSat、kissat、cadical 的编码与求解行为）｜L3 工具/环境层（Python 版本、GPU 与 hashcat、题目限时）｜L4 题型/出题层（还给不给单块原像、是否改成 oracle 或截断哈希）；可行性由未知比特数决定，不是由求解器版本决定。
- **L1｜MD5 原像抗性**：仍然成立。已知最好的完整 MD5 原像攻击约 2^123.4（Sasaki-Aoki，2009 年前后），远没到「赛时反推任意 128 bit 明文」的程度；SAT 之所以能解题，是因为题面把未知量压到几十 bit，而不是哈希本身被破，这个区分在 2026 年仍然是判断该不该开 SAT 的第一问。
- **L1｜SHA-1 与 SHA-256 原像**：仍然成立。SHA-1 的完整原像仍是 2^160 量级（SHAttered 破的是碰撞不是原像），SHA-256 更无实用进展；正文「SHA-256 单块代价比 MD5 高一个数量级」的经验值仍适用，但只对未知比特很少的场景成立。
- **L1｜多块原像的不可行性**：仍然成立。SAT 代价按「加法器个数 × 轮数」增长，单块 MD5 已经是 10 万–30 万子句，第二块把中间链值变未知后基本无解；正文「1 块可行、2 块数小时、3 块别试」的分界 2023 年后没有被新求解器推翻。
- **L2｜z3 4.13 的 BitVec 编码**：仍然成立。`RotateLeft` 与 `LShR` 的语义、`Extract` 切块、常量要 `& 0xFFFFFFFF` 这些细节都没变；4.13（2024 年前后，具体日期以 RELEASE_NOTES 为准）之后 `Tactic('simplify')` 与 `solve-eqs` 仍是提速主力，而把旋转手写成移位会让 CNF 规模翻倍。
- **L2｜`Goal.dimacs()` 与 Tseitin 导出**：条件可用。`Then('simplify','bit-blast','tseitin-cnf')` 后逐条写 `goal.dimacs()` 仍是导出 CNF 的标准路径，但规模随位宽爆炸，变量数过 5e7 或文件超几百 MB 就该回退到 z3 的 `sat` 后端；CryptoMiniSat 5.11 的 XOR 行对 XOR 密集公式仍有数量级优势。
- **L3｜kissat 3.x 与 cadical 2.x 的命令行方言**：窗口收窄。两者都读 DIMACS，但 `kissat --relaxed`、`cadical proof.drat` 的参数不通用，SAT Competition 的冠军实现也逐年轮换；脚本里不要把二进制名写死，先探测 `kissat`/`cadical`/`cryptominisat5` 哪个在 PATH 里，再拼命令行。
- **L3｜hashcat 6.2.6 与 GPU 分界**：条件可用。`-m 0`/`-m 100`/`-m 1400` 的模式号未变，GPU 爆破仍是「未知空间超过 2^40」时唯一可行的路径；但租用算力的价格波动大，先 `hashcat -b` 测本机速率再估时间，别按网上旧数据排期。
- **L3｜Python 3.12 与 z3-solver 的轮子**：窗口收窄。2023-10 发布的 Python 3.12 需要较新的 `z3-solver` 才有 cp312 轮子，旧版本会退化到源码编译并可能缺 `libz3`；环境里固定 4.13 起的版本或直接用官方镜像，能省掉一半「装不上」的时间（是否命中以 pip 下载到的 wheel tag 为准）。
- **L4｜题型：从单块原像到「约束 + oracle」**：条件可用。2023 年后纯「给 32 位 hex 反推 5 字节」的题变少，更多是给字符集或前缀约束、给多组方程、或给一个带校验的服务；SAT 仍是未知比特不超过 128 bit 时的最优解，但先要判断能不能代数化简（CRC、模运算、线性关系）。
- **L4｜截断哈希题**：仅历史题（作为 SAT 题）。「前 2–4 字节相等」这类题在 2015 年前后常见，现在基本被 hashcat 或直接暴力取代；真遇到就按 Step 6 走 GPU，不要在 z3 里把截断当软约束硬解。
- **验证**：`python -c "import z3;print(z3.get_version_string())"` 与 `hashcat -I` 确认两个后端在位；再用 `md5(b'AAAA')` 的目标跑一遍本文模板，能解出 `AAAA` 才说明端序、长度字段与填充写对了，之后才换真题目标。

## 攻击链与解题流程

### Step 1：确认是「原像 + 约束」而不是碰撞

> **目的**：排除 `crypto-hash-collision` 的路线，确定 SAT 值得投入。
> **命令**：`python -c "import hashlib;print(hashlib.md5(b'test').hexdigest())"` 对照题面 target 的长度与命名；`grep -rn "md5\|sha1\|sha256" challenge/`。
> **失败分支**：若题面给的是两个不同消息的同一哈希（碰撞），转碰撞攻击；若给的是 `H(a) xor H(b)` 之类的差值，先看能否用长度扩展（见 `crypto-classic-hash`）。

### Step 2：数清未知比特与块数

> **目的**：决定 1 块 SAT、多块 SAT，还是直接放弃 SAT。
> **命令**：手算 `ceil((len(msg)+9)/64)`；在附件里定位未知字段的偏移；`xxd` 看已知明文与填充位置。
> **失败分支**：未知 > 200 bit 且落在 2 块以上 → 转 Step 6；若长度字段也未知，把它并进未知 BitVec，但要在模型里加 `bits % 8 == 0` 之类的约束剪枝。

### Step 3：用 z3 建单块 BitVec 模型

> **目的**：拿到第一个可运行的 `Solver`，先求「无约束原像」验证编码正确。
> **命令**：用本文模板 `md5_block_preimage()`，先设 `target = md5(b'AAAA...')` 自测，能解出 `AAAA` 再改真 target。
> **失败分支**：自测就 UNSAT 说明填充/端序写错——优先查长度字段字节序、`X[g]` 的小端切分、常量是否被 `& 0xFFFFFFFF`。

### Step 4：加业务约束并调优

> **目的**：把题面的字符集、前缀、长度、方程组全部写进 `add()`，并让求解时间落进赛时。
> **命令**：`s.set("timeout", 900000)`；`Tactic('simplify')` 先跑一遍看公式规模；加 `x < 0x7f7f7f7f` 之类剪枝。
> **失败分支**：`unknown` 或超时 → 减少未知位（把已知字节硬编码进块而不是留成变量）、换 `SolverFor("QF_BV")`、或改走 CNF + CryptoMiniSat。

### Step 5：导出 CNF 交给外部 SAT 求解器

> **目的**：CryptoMiniSat 对 XOR 密集公式比 z3 快数倍，且能多机并行。
> **命令**：`Goal().add(f)` → `Then('simplify','bit-blast','tseitin-cnf')` → 遍历 `goal.dimacs()` 写文件 → `cryptominisat5 --verb 1 out.cnf`。
> **失败分支**：CNF 超过 500 MB 或变量数 > 5e7 → 编码粒度太细，改回 z3 的 `sat` 后端，或只编码前若干轮做「部分原像」。

### Step 6：SAT 不可行时的降级路径

> **目的**：把不可能变成可能，避免在一道题上烧掉整场时间。
> **命令**：`hashcat -m 0 -a 3 target.txt ?a?a?a?a?a`（MD5 5 字符）；`john --format=raw-md5`；查 `crypto-classic-hash` 的长度扩展。
> **失败分支**：口令空间 > 2^40 → 找题面里的结构弱点（固定前缀、可预测 nonce、弱 salt），而不是硬爆。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| 单块约束原像 | 未知 ≤ 128 bit 且集中在一块 | 整块 `BitVec(512)` + `Extract` 约束 | z3 通常秒到分钟级 |
| 多块未知中段 | 前缀已知、后接未知、再接下个块 | 只把未知段建成变量，padding 位置随长度固定 | 长度一变 padding 位置就变，必须按真实长度建 |
| 多方程同解 | 给了 `n` 组 `H(x||i)==y_i` | 同一个 `x` 变量复用到 n 个压缩函数，`add` 全部等式 | 交叉约束反而加速求解 |
| 截断目标 | 只要前 2–4 字节相等 | 加 `Extract(31,16,out)==0xabcd` 而非全等 | SAT 会退化成「随便找一个」，此时 GPU 更快 |
| 自定义 ARX 哈希 | 题目自带 `x = rotl(x,7) ^ k; x += m` 循环 | 直接按源码逐行转 BitVec，位宽按源码 `uint32_t` | 这类题 SAT 是唯一可行路线 |
| 带 `%` 的混合哈希 | 轮函数里有 `x % 1000000007` | 用 `URem`，但搜索空间被非 2 幂模数破坏，加界约束 | 优先尝试把模运算换成不等式分段 |
| SHA-1 单块 | target 40 hex，未知少 | 复用 SHA-256 骨架，改 5 字状态与 80 步 | 成本与 MD5 同量级 |
| 带 salt 的库函数 | `hashlib.pbkdf2_hmac` / `scrypt` | SAT 不可行（迭代上千轮） | 转 GPU，或找 salt 固定时的预计算 |
| 求解器拒解 | z3 返回 `unknown` | 换 `SolverFor("QF_BV")`、加 timeout、或 `bit-blast` 后交 CMS | `unknown` 不代表 UNSAT |
| 模型存在但校验失败 | 解出的 x 代回 Python 哈希不对 | 端序或填充错，用自测用例回归 | 见易错点表 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| z3 / z3-solver | 4.8–4.13 | BitVec 建模、`Solver`、tactic 链 |
| pysat | 1.8 | CNF 构造、调用 Cadical/Kissat 的 Python 封装 |
| CryptoMiniSat | 5.11 | 支持 XOR 子句的 CDCL，ARX 公式首选 |
| kissat | 3.x | 纯 CNF 求解器，内存占用低，适合大 CNF |
| cadical | 1.9 / 2.x | 带 DRAT 证明输出，便于验证 UNSAT |
| hashcat | 6.2.6 | 无约束/短口令原像的 GPU 爆破 |
| SageMath | 10.x | 做代数前置化简（线性化、CRC 反推） |

MD5 单块原像模板（可直接跑，改 `KNOWN_PREFIX` 与 `target`）：

```python
import math, struct, z3

M32 = 0xFFFFFFFF
SHIFT = ([7,12,17,22]*4) + ([5,9,14,20]*4) + ([4,11,16,23]*4) + ([6,10,15,21]*4)
KTAB = [int(abs(math.sin(i+1)) * (1 << 32)) & M32 for i in range(64)]

def md5_compress(block):
    """block: 512-bit BitVec. returns 128-bit BitVec (little-endian digest)."""
    X = [z3.Extract(32*i+31, 32*i, block) for i in range(16)]   # little-endian words
    a0 = z3.BitVecVal(0x67452301, 32); b0 = z3.BitVecVal(0xefcdab89, 32)
    c0 = z3.BitVecVal(0x98badcfe, 32); d0 = z3.BitVecVal(0x10325476, 32)
    a, b, c, d = a0, b0, c0, d0
    for i in range(64):
        if i < 16:
            f = (b & c) | (~b & d); g = i
        elif i < 32:
            f = (d & b) | (~d & c); g = (5*i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d;          g = (3*i + 5) % 16
        else:
            f = c ^ (b | (~d));     g = (7*i) % 16
        tmp = d; d = c; c = b
        b = b + z3.RotateLeft(a + f + KTAB[i] + X[g], SHIFT[i])
        a = tmp
    return z3.Concat(a0+a, b0+b, c0+c, d0+d)   # 高 32 位是 d

def solve_md5_prefix(target_hex, prefix=b"flag{", suffix=b"}", unknown_len=6):
    """已知前缀/后缀，求未知字节；返回整条消息 bytes 或 None。"""
    msg_len = len(prefix) + unknown_len + len(suffix)
    total = ((msg_len + 9 + 63) // 64) * 64
    assert total == 64, "模板只演示单块，多块需循环压缩"
    blk = z3.BitVec("blk", 512)
    s = z3.SolverFor("QF_BV")
    # 已知字节硬编码，未知字节只约束字符集
    for i, byte in enumerate(prefix):
        s.add(z3.Extract(8*i+7, 8*i, blk) == byte)
    for i in range(unknown_len):
        off = len(prefix) + i
        bv = z3.Extract(8*off+7, 8*off, blk)
        s.add(z3.Or(*[bv == ord(ch) for ch in "abcdefghijklmnopqrstuvwxyz0123456789"]))
    for i, byte in enumerate(suffix):
        off = len(prefix) + unknown_len + i
        s.add(z3.Extract(8*off+7, 8*off, blk) == byte)
    # MD5 padding: 0x80 then zeros then 64-bit little-endian bit length
    s.add(z3.Extract(8*msg_len+7, 8*msg_len, blk) == 0x80)
    for off in range(msg_len+1, 56):
        s.add(z3.Extract(8*off+7, 8*off, blk) == 0)
    s.add(z3.Extract(511, 448, blk) == (msg_len * 8) << 56)   # LE: 长度落在最后一个字节
    s.add(md5_compress(blk) == int(target_hex, 16))
    if s.check() != z3.sat:
        return None
    val = s.model().eval(blk).as_long()
    return val.to_bytes(64, "little")[:msg_len]

if __name__ == "__main__":
    import hashlib
    print(solve_md5_prefix(hashlib.md5(b"flag{abc123}").hexdigest(), b"flag{", b"}", 6))
```

SHA-256 单块骨架（省略常量表，实际用时把 `K` 填满 64 项）：

```python
import z3
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5]  # ... 需补满 64 个

def rotr(x, n): return z3.RotateRight(x, n)

def sha256_compress(block):
    W = [z3.Extract(32*(15-i)+31, 32*(15-i), block) for i in range(16)]  # big-endian
    for t in range(16, 64):
        s0 = rotr(W[t-15], 7) ^ rotr(W[t-15], 18) ^ z3.LShR(W[t-15], 3)
        s1 = rotr(W[t-2], 17) ^ rotr(W[t-2], 19) ^ z3.LShR(W[t-2], 10)
        W.append(s1 + W[t-7] + s0 + W[t-16])
    h = [z3.BitVecVal(v, 32) for v in
         (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)]
    a, b, c, d, e, f, g, hh = h
    for t in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = hh + S1 + ch + K[t] + W[t]
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        mj = (a & b) ^ (a & c) ^ (b & c)
        t2 = S0 + mj
        hh, g, f, e, d, c, b, a = g, f, e, d + t1, c, b, a, t1 + t2
    out = [(x + y) for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return z3.Concat(*out)   # 256-bit, big-endian
```

z3 公式导出 CNF（交给 CryptoMiniSat）：

```python
import z3
blk = z3.BitVec("blk", 512)
target = 0x0123456789abcdef0123456789abcdef  # 换成真实目标
f = md5_compress(blk) == target              # 任意 BitVec 等式
g = z3.Goal(); g.add(f)
sub = z3.Then('simplify', 'bit-blast', 'tseitin-cnf')(g)[0]
cnf_lines = list(sub.dimacs())               # 首行 'p cnf V C'，其后每行子句
open("out.cnf", "w").write("\n".join(cnf_lines) + "\n")
# 然后: cryptominisat5 out.cnf  或  kissat out.cnf
```

pysat 侧构造小 CNF 并求解（用于自定义 ARX 或验证导出结果）：

```python
from pysat.formula import CNF
from pysat.solvers import Cadical195   # 类名随 pysat 版本变化，需实测

cnf = CNF()
cnf.append([1, 2])          # x1 or x2
cnf.append([-1, 3])
cnf.append([-3])
cnf.to_file("toy.cnf")      # 写出 p cnf 格式
with Cadical195(bootstrap_with=cnf.clauses) as s:
    print(s.solve(), s.get_model())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 长度字段字节序写反 | 自测用例就 UNSAT，或解出的消息代回哈希不符 | 用 `hashlib.md5(b"")` 的固定向量回归：`d41d8cd98f00b204e9800998ecf8427e` |
| 忘记 `0x80` 填充位 | 只要消息恰好 55/56 字节附近就错 | 取 55、56、64 字节三个边界各跑一次自测 |
| MD5 字是 little-endian | target 全等但模型 UNSAT | `struct.unpack("<4I", digest)` 与 `md5_compress` 输出逐字比对 |
| SHA-256 用了 `>>` 而非 `LShR` | 高位符号扩展导致结果偏移 | 单独测 `sigma0(0x80000000)` 与手算值比较 |
| `~` 用在 Python int 上 | 常量变负数，z3 抛 `ArithRef` 类型错 | 全部常量 `& 0xFFFFFFFF` 后再进表达式 |
| 多块只压了第一块 | 解出的中间值代回哈希不对 | 打印每块压缩后的链值，与逐步 `hashlib` 内部状态对齐 |
| 未知段跨越 padding 区 | 解出「合法」但题目校验失败 | 先固定 `msg_len` 再建未知区，别让未知量覆盖 padding |
| `check()` 返回 `unknown` 当成 UNSAT | 误判无解放弃 | 打印 `s.reason_unknown()`，加 timeout 观察是否只是超时 |
| 字符集约束写成大 Or 拖慢求解 | 求解时间从秒级变分钟级 | 用 `x >= 0x61`、`x <= 0x7a` 的范围约束替代枚举，或按 ASCII 表建查找 |
| CNF 变量编号从 0 开始 | kissat 报 parse error | DIMACS 变量必须从 1 起，`tseitin-cnf` 的输出已保证 |
| 目标哈希大小写/带 `0x` | `int(target,16)` 正常但比较错位 | 统一 `target.lower().strip().removeprefix("0x")` |

## 进阶方向

- **部分轮次原像**：只编码 MD5 前 16/32 步，SAT 秒解，用于验证「题目是不是只做了截断轮」；再逐步加轮观察耗时曲线，估计全 rounds 可行性。
- **XOR 感知求解**：把 ARX 公式直接写成 XOR 链 + 加法器，输入 CryptoMiniSat 的 `x` 行，实测比 Tseitin 后的 4 子句 XOR 快 2–5 倍（需实测）。
- **代数预处理**：对 `H(K || m)` 型构造，先用差分/线性近似把未知量降到 32–64 bit，再交 SAT；纯 SAT 硬扛 256 bit 以上不现实。
- **GPU-accelerated SAT**：HashClash、MD5 专用 GPU 原像搜索（如 `md5_collision` 工具链）用于 2^40 量级空间，SAT 用于结构化约束。
- **建模框架化**：把「源码 → BitVec」写成一个小 DSL（`x = rotl(x,7) ^ k` 直译），可复用到白盒密码与自定义 VM 校验（见 `crypto-whitebox`）。

## 参考来源

1. [Z3Prover/z3](https://github.com/Z3Prover/z3) — 访问于 2026-12-08
2. [z3 API documentation](https://z3prover.github.io/api/html/) — 访问于 2026-12-08
3. [pysathq/pysat](https://github.com/pysathq/pysat) — 访问于 2026-12-08
4. [msoos/cryptominisat](https://github.com/msoos/cryptominisat) — 访问于 2026-12-08
5. [arminbiere/kissat](https://github.com/arminbiere/kissat) — 访问于 2026-12-08
6. [arminbiere/cadical](https://github.com/arminbiere/cadical) — 访问于 2026-12-08
7. [RFC 1321: The MD5 Message-Digest Algorithm](https://www.rfc-editor.org/rfc/rfc1321) — 访问于 2026-12-08
8. [FIPS 180-4: Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) — 访问于 2026-12-08
