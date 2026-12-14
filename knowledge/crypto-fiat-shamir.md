---
title: "CTF Crypto - Fiat-Shamir 变换缺陷"
categories: ["crypto"]
topics:
  - "交互式 Sigma 协议到 NIZK 的编译"
  - "挑战哈希的绑定范围与域分离"
  - "弱挑战、可预测挑战与挑战空间截断"
  - "Last Challenge Attack 与实现遗漏"
  - "验证器审计判据与伪造脚本"
signals:
  - "verifier 源码出现 challenge = H(...) 或 keccak256(abi.encodePacked(...))"
  - "证明结构为 (commitment, challenge, response) 三元组"
  - "同一 commitment 被服务端用两个不同 challenge 应答"
  - "challenge 由时间戳、区块号、自增 nonce 或用户输入决定"
  - "哈希结果被 % 2、& 0xff 或只取单字节后当作挑战"
  - "验证函数未把 public input、合约地址、chainid 拼进 transcript"
  - "PLONK/Bulletproofs 实现中 transcript 未包含最后一个 commitment"
load_when: "目标出现上述信号、需要判断 Fiat-Shamir 编译是否可伪造或重放时加载本文"
---

# CTF Crypto - Fiat-Shamir 变换缺陷

> **适用版本**：Schnorr/EdDSA（RFC 8032、RFC 8235）、Bulletproofs（2017/1066 及其 2020–2024 各语言实现）、PLONK（2019/953）、Groth16、Frozen Heart 披露（2022-04）
> **最后更新**：2026-12-13
> **覆盖**：FS 变换的绑定要求、弱挑战与可预测挑战、挑战空间截断、Last Challenge Attack、跨语句重放、审计判据与伪造脚本
> **参考**：Fiat–Shamir 原始论文（CRYPTO'86）、RFC 8235、RFC 8032、Bulletproofs eprint 2017/1066、PLONK eprint 2019/953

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

- 看到 `(R, e, s)` 或 `(A, c, z)` 三元组且验证形如 `sG == R + eX`，说明这是 Fiat-Shamir 编译后的非交互 Sigma 协议，攻击面在 `e` 的计算。
- 看到 `e = int(sha256(...).hexdigest(), 16) % q`，说明挑战被约简到标量域；若 `q` 远小于 2^256 属正常，若只取 `digest()[:1]` 则直接降级为 8 位挑战。
- 看到 `keccak256(abi.encodePacked(msg.sender, amount))` 这类只哈希业务字段的写法，说明证明没有绑定 verifier 语境，可跨合约、跨链重放。
- 看到验证函数里 `e` 是外部传入参数而不是函数内重算，说明 verifier 根本不做 FS 编译，任意三元组都能通过（自查 `verify(R,e,s)` 签名）。
- 看到服务端在收到 commitment 后返回两次挑战（或允许重试同一会话），说明承诺可重用，属于 special soundness 的逆向利用，两个 transcript 即可提取私钥。
- 看到 `challenge = H(public_input, A, B)` 但漏掉 `C`（最后一个承诺），说明命中 Last Challenge Attack 的典型形态：遗漏项可由证明者自由选取以满足验证方程。
- 看到 Python 里用 `hash()`、`random.random()`、`time.time()` 生成挑战，说明挑战熵与可预测性都不成立，直接判死。
- 看到 `e ∈ {0,1}`、`e & 1`、`e % 2` 或显式 `challenge_space = 2`，说明单次可靠性误差只有 1/2，可枚举/重试。
- 看到 Bulletproofs 的 `y`、`z` 挑战计算只喂入部分承诺，说明范围证明可被伪造到任意值（Frozen Heart 一类）。
- 看到 PLONK 的 transcript 只追加了 `[a, b, c]` 而未追加 quotient commitment 与 opening proof，说明 verifier 方程里存在自由变量。

判读之后按以下决策走：

- 三元组 + 自算挑战 → 先做绑定矩阵，找"哪个元素没进哈希"，优先攻击遗漏的承诺。
- 挑战由外部传入 → 无需破哈希，直接自选 `e`、反推 `R = sG - eX`，一步伪造。
- 挑战可预测（时间戳/计数器）→ 离线复现同一 `e`，用同一 `R` 生成对目标语句有效的证明。
- 挑战空间小（≤2^32）→ 离线 grinding 到 `e = 0`，此时 `R = sG` 即成立，完全不需要私钥。
- 承诺可重用 → 收集两个 `(e_i, s_i)`，解 `x = (s1 - s2) / (e1 - e2) mod q`。
- 绑定完整但缺域分离 → 转跨合约/跨会话重放，把合法证明搬到另一个 verifier 或另一条链。
- 全部正确 → 放弃 FS 层，转向底层假设（小群、无效曲线、nonce 复用），见 `crypto-sigma-protocols`。

按序补测清单（命中即止）：

1. 把 `e` 改成 0，用 `R = sG` 提交，看是否通过（检验挑战是否真的被校验）。
2. 用同一 `(R, s)` 换一个 public input 提交，看是否通过（检验语句绑定）。
3. 用同一证明对另一条消息 `m'` 重放，看是否通过（检验消息绑定）。
4. 把证明原样搬到另一个合约地址/链上提交（检验域分离）。
5. 统计 100 次挑战的取值分布，看是否为满域随机（检验熵与截断）。
6. 截断 transcript 的最后 32 字节重算挑战，看 verifier 是否仍接受（检验尾部遗漏）。

## 核心知识点

### 1. FS 变换的形式与成立前提

- 交互式 Sigma 协议固定三动：prover 发承诺 `a`，verifier 发均匀挑战 `e ← C`，prover 发响应 `z`；验证关系记作 `Verify(x, a, e, z) ∈ {0,1}`。
- FS 编译把 `e` 换成 `e = H(x, a, ...)`，其中 `x` 是语句（公钥、public input），省略号是所有必须绑定的语境。
- 安全论证分两步：ROM 下把 `H` 当随机预言机；可靠性来自 special soundness（同一 `a` 两个不同 `e` 可提取 witness）。
- HVZK 由模拟器保证：模拟器先选 `e`、再选 `z`、反算 `a`；FS 后模拟器必须能"编程" `H(a) = e`，这要求 `a` 在 `e` 之后才确定或 `a` 不被哈希。
- FS 并非对所有交互协议都可靠。Canetti 等（STOC 2019）指出需要协议的 round-by-round soundness；对多轮、非公有币、承诺可重排的协议存在反例。
- 公有币是硬前提：若 verifier 的消息依赖 witness（例如带隐私的 challenge），FS 编译后证明者可自行生成 challenge，可靠性归零。
- 挑战必须取自足够大的域：Schnorr 取 `Zq`（`q ≈ 2^252` 以上）， pairing 方案取 `Z_r`；取 `{0,1}` 时可靠性误差 1/2。
- FS 输出的是 argument of knowledge，不是 proof：可靠性依赖计算假设（DL、RSA、SIS），不是信息论。
- 编译后 transcript 是公开的，任何未入哈希的字段都等价于"证明者可控的自由变量"。
- 同一协议在不同曲线/不同参数下不能共用域分离标签，否则跨参数重放。

### 2. 挑战必须绑定的四类输入

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 未绑定承诺 `a` | `e = H(x, m)`，`a` 只出现在验证等式 | 自选 `e`、`s`，反推 `a = sG - eX`，直接伪造 |
| 未绑定语句 `x` | 换公钥仍通过 | 由 `X' = X + tG` 构造 `s' = s + et`，对相关公钥伪造 |
| 未绑定消息 `m` | 同一证明对任意 `m'` 通过 | 作为签名重放，横向打所有接受该证明的接口 |
| 未绑定语境（地址/链/协议版本） | 跨合约、跨链通过 | 在 A 合约拿证明，到 B 合约领奖 |
| 未绑定会话 | 认证协议中重放旧证明 | 重放攻击，绕过登录/提权 |
| 绑定顺序错误 | `e` 在最后一个承诺之前算出 | 该承诺可自由选取，等价于未绑定 |

- 四类输入是 `a`（全部承诺）、`x`（语句/public input）、`m`（消息或会话 nonce）、`ctx`（域分离标签）。
- "全部承诺"包含中间轮：Bulletproofs 的 `A`、`S`、`T1`、`T2`，PLONK 的 `[a]`、`[b]`、`[c]`、`[z]`、`[t_lo]`、`[t_mid]`、`[t_hi]`、`[W_ζ]`、`[W_ζω]`。
- 绑定顺序不可交换：`e` 必须在所有承诺都确定后计算，否则最后那个承诺变成自由变量。
- 域分离至少包含：协议名、版本、曲线/群标识、verifier 地址或 chainid、会话 id。
- 绑定不足的判据是"能否在不知道 witness 的情况下让等式成立"，而不是"有没有调用哈希函数"。
- 用 `H` 的输出直接当标量时，必须明确字节序与约简方式；混用大端/小端会让绑定形同虚设（两边算出不同 `e`）。
- 结构化 transcript（如 Merlin/STROBE）通过 append 全量消息降低遗漏风险，但 append 顺序仍要人工核对。
- 绑定矩阵的做法：列出 transcript 所有字段，逐个做"改 1 bit 是否改变 `e`"的实验。

```python
# 重算 challenge：确认 verifier 到底绑定了哪些字段
import hashlib
def challenge(public_input, commitments, tag=b"plonk-v1"):
    t = hashlib.sha256()
    t.update(tag)                                  # 域分离标签
    t.update(int(public_input).to_bytes(32, "big"))
    for c in commitments:                          # 必须含最后一个 opening
        t.update(c if isinstance(c, bytes) else int(c).to_bytes(32, "big"))
    return int.from_bytes(t.digest(), "big") % q

# 用法：把 verifier 内部用到的字段按同序喂入，比对结果是否一致
# 若删掉 commitments[-1] 仍能得到相同 e，说明该承诺未被绑定
```

### 3. 弱挑战与可预测挑战

- "弱"指挑战不满足均匀、不可预测、不可控三条中的任意一条，而不是指位数少。
- 典型实现：`e = int(time.time()) % q`、`e = block.number % q`、`e = session_counter`、`e = random.getrandbits(8)`。
- 时间戳类挑战可离线枚举：把服务器时钟误差窗口（通常 ±300 s）内的每个值都试一遍。
- 计数器类挑战可预测：先发一次请求拿到 `e = n`，下一次必为 `n+1`，可提前算好 `R`。
- 用户可控挑战最致命：`/verify?challenge=0` 直接把 `e` 设成 0，`R = sG` 即通过。
- 挑战为 0 的退化情形必须单独测：多数实现只在 `e != 0` 时才安全。
- 若 `e` 由 `hashlib.md5` 或 `hash()` 生成，先不论可预测性，抗碰撞与抗第二原像已经不成立。
- 挑战复用（同一 `e` 用于多个会话）使 special soundness 反向可用：两个响应即可提取私钥。
- 判据：同一 `R` 能否在不同会话拿到不同 `e`；能则在两次应答间解线性方程。

```python
# 缺陷 verifier：e = H(X, m)，未绑定承诺 R
e = H(X, msg)          # 攻击者可离线算出
s = 0x1234             # 任意选取
R = s * G - e * X      # 反推承诺
assert s * G == R + e * X   # 验证恒成立，且全程不知道私钥 x
```

### 4. Last Challenge Attack 与实现遗漏

- Last Challenge Attack 指 transcript 尾部元素未参与挑战计算，证明者可反解该元素满足验证方程。
- 在 Bulletproofs 中，若 `y`、`z` 的派生遗漏 `A`、`S`，攻击者可构造使内积论证恒成立的证明，范围证明失效。
- 在 PLONK 中，若 quotient commitment 或两个 opening proof 未入 transcript，验证方程里的对应项可被自由选择。
- 该模式在 2022-04 由 Trail of Bits 以 Frozen Heart 名义披露，影响 Girault、Bulletproofs、PlonK 的多语言实现。
- 判据不是"代码里有没有 hash"，而是"验证方程里每个自由变量是否都在 hash 输入里出现过一次"。
- 手工核对方法：把 verify 等式写成 `Σ coef_i * var_i = 0`，逐个 `var_i` 检查其是否出现在 transcript。
- 批量核对方法：对 transcript 每个字段做"清零后重算 `e`"，`e` 不变者即为未绑定字段。
- 结构化 transcript 库也可能出问题：append 顺序与 verifier 读取顺序不一致时，等价于字段错位绑定。
- 修复不是补一个 hash，而是保证"先 append 全部、再 squeeze 挑战、再算下一个承诺"的严格交替。

```python
# 逐字段扰动测试：找出未被绑定的 transcript 元素
base = compute_challenge(fields)
for i in range(len(fields)):
    mutated = list(fields)
    mutated[i] = b"\x00" * len(fields[i])
    if compute_challenge(mutated) == base:
        print(f"field[{i}] 未参与挑战计算 -> 可作为自由变量")
```

### 5. 挑战空间、截断与取模偏差

| 实现写法 | 有效挑战空间 | 后果 |
| --- | --- | --- |
| `int(sha256(...).hexdigest(), 16) % q` | `Zq`（≈2^252） | 正常 |
| `sha256(...).digest()[0]` | 2^8 | grinding 到 `e=0` 约 256 次 |
| `... % 2` / `... & 1` | 2 | 期望 2 次即得 `e=0`，直接伪造 |
| `int(...) % 2**32` | 2^32 | 单次可靠性误差 2^-32，可接受但偏弱 |
| `random.getrandbits(k)` | 2^k 且不可复现 | 可预测，且不满足 FS 的可验证性 |
| `int(...) % (q-1)` | 少一个点 | 偏差可忽略，但属于实现错误 |

- 挑战空间直接决定"单次可靠性误差"，`e=0` 是可利用的退化点：`R = sG` 无需 witness。
- 截断到 8 位时，伪造成本约 256 次哈希，是完全可接受的攻击成本。
- 取模偏差（modular bias）在 `q` 接近 2^256 时可忽略；当 `q` 只有 128 位而哈希 256 位时偏差显著，但通常不是 CTF 的得分点。
- 挑战必须满域均匀：用 `int.from_bytes(h, "big") % q` 且 `q > 2^128` 才算合格。
- 若 verifier 从网络读 `e` 而不校验范围，`e = 0` 与 `e = q` 都要试（后者等价于 0）。
- 负数挑战（某些语言 `%` 语义为负）会绕过 `0 <= e < q` 的检查，注意 Python 与 C 的差异。
- 泛型实现里 `challenge_size` 参数被设成 1 字节（如某些嵌入式库），等价于 8 位挑战。

### 6. 重放、域分离与跨语境搬运

- NIZK 默认只对"语句 + 消息 + 语境"有效，语境不绑定就等于证明可迁移。
- 链上最常见的搬运路径：A 协议 verifier → B 协议 verifier，因为两者都用 `keccak256(abi.encodePacked(user, amount))`。
- 跨链搬运：Ethereum 与 L2 共用同一 verifier 字节码，但 `chainid` 未入 transcript，签名在两条链都有效。
- 会话搬运：认证协议中证明只绑定用户名，不绑定服务端随机数，可重放到另一会话。
- 修复范式：`e = H(tag, chainid, address(this), user, nonce, commitments...)`，`nonce` 单调且服务端存储。
- 重放与"承诺重用"不同：前者是搬走合法证明，后者是骗服务端对同一承诺发两个挑战。
- 判据：把证明的上下文改一个字段（地址、链、用户）后本地重放，仍通过即缺域分离。
- FS 与签名方案的边界：Schnorr 签名本身就是"对消息的 FS 证明"，把签名当通用 NIZK 用就会丢消息绑定。

### 7. 代码审计判据

- 定位 `challenge` 的所有赋值点，确认没有从函数参数、环境变量、全局状态取值。
- 确认哈希输入包含：语句、全部承诺、消息/会话、协议标签、地址与链 id。
- 确认 `e` 的约简是满域 `mod q` 且 `q` 为大素数，不是 `% 2^k`、不是单字节。
- 确认验证端重算 `e`，而不是相信证明里携带的 `e`（三元组第二项常被直接使用）。
- 确认验证方程覆盖所有承诺，没有"只验证一部分"的短路分支。
- 确认曲线点做了子群检查与在曲线检查，否则 FS 正确也挡不住无效曲线攻击。
- 确认随机数 `r` 每次新鲜（`secrets.randbelow(q)`），复用 `r` 会泄露 `x`。
- 确认 transcript 的 append 顺序与读取顺序一致，没有字段错位。
- 确认没有"调试模式"分支跳过 `e` 校验（`if not self.debug`）。
- 确认合约升级/代理场景下 verifier 地址变化也被绑定，否则旧证明可打到新实现。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FS 变换的可靠性前提、special soundness 的提取式、挑战域的均匀性）｜L2 实现/库层（RFC 8032/8235 的写法、Bulletproofs 与 PLONK 的 transcript、Solidity verifier 模板）｜L3 工具/环境层（Python 的 `hash()` 与随机源、`encodePacked` 的编码歧义、grinding 成本）｜L4 题型/出题层（手写 verifier 题、链上合约题、跨语句重放题）。
- **L1｜FS 变换的可靠性前提（公有币 + 足够大的挑战域）**：仍然成立。Canetti 等 2019 的反例只针对多轮、非公有币的协议，Schnorr/EdDSA 这类三动 Sigma 在随机预言机模型下依旧成立；判据是挑战必须由 verifier 内部重算，凡是外部传入 `e` 的实现根本没做 FS 编译。
- **L1｜特殊可靠性推出的「两个 transcript 提私钥」**：仍然成立。`x = (s1-s2)/(e1-e2) mod q` 是纯线性代数，与年份和曲线无关；前提是同一个承诺能拿到两个不同挑战，只要服务端允许同一会话重试，这条就一直可用。
- **L2｜RFC 8032 EdDSA 与 RFC 8235 Schnorr NIZK 的挑战绑定**：仍然成立。这两份 2017 年的文档都把承诺 `R`、语句（公钥）、消息一起喂进哈希，是「正确写法」的现成参照；拿它逐项对照题面，缺哪一项就是攻击点。
- **L2｜Bulletproofs 实现的 transcript 派生**：窗口收窄。2017/1066 原文里 `y`、`z` 只喂部分承诺，Frozen Heart（2022-04）披露后主流库都补了 append，但 2023 年后仍有 Solidity verifier 复用旧模板；判据是 `A`、`S`、`T1`、`T2` 是否全部进哈希。
- **L2｜PLONK/Groth16 的生成式 verifier 合约**：条件可用。snarkjs 0.7.x 一侧的模板在 2023 年后多数已修，剩下的洞集中在「手改过 public input 拼装」的项目里；重点看 `abi.encodePacked` 是否漏了 chainid 与 `address(this)`，漏了就能跨链或跨合约搬运。
- **L3｜Python 的 `hash()` 与 `random` 当挑战源**：已失效。CPython 自 3.x 起对 str 的 `hash()` 按进程加盐、且 3.12/3.13 上没有任何关闭随机化的可靠开关，用它生成挑战的 verifier 连自己都无法复现；这类题现在只能按「挑战可预测」而非「哈希可复现」来打。
- **L3｜`keccak256(abi.encodePacked(...))` 的拼接歧义**：仍然成立。变长参数按紧凑编码拼接后，`("a","bc")` 与 `("ab","c")` 得到同一摘要，2023 年后仍是跨语句伪造的常见入口；修法是换 `abi.encode`，而判据是同一摘要能否对应两组不同的字段切分。
- **L3｜挑战截断与 grinding 成本**：条件可用。`digest()[0]` 这种 8 位挑战期望 256 次哈希就能 grind 到 `e=0`，2024 年后多核让 32 位截断的 grinding 也变得现实；判据是先量一次哈希耗时，再乘上挑战空间大小看是否落在题限内。
- **L4｜题型重心外移**：仍然成立。形式变了：2023 年后纯「把 `e` 改成 0」的送分题减少，更多是把 FS 缺陷藏在「链上 verifier 加跨合约重放」里，需要同时读 Solidity 与 Python 两侧；只读单侧往往看不出哪个字段没被绑定。
- **验证**：先把挑战改成 0、用 `R = sG` 提交一次，通过即说明 verifier 没校验挑战；再把 transcript 的每个字段逐个清零重算挑战，`e` 不变的那个字段就是自由变量——两步都在几分钟内跑完。

## 攻击链与解题流程

### Step 1

**目的**：定位 verifier 及其挑战计算式，确认是 FS 编译还是外部传参。
**命令**：`grep -rn -E "challenge|keccak256|sha256|verify\(" --include=*.sol --include=*.py --include=*.rs --include=*.go .`
**失败分支**：若只有字节码，用 `solc --ir` 或 `slither . --print data-dependency` 还原数据流；Python 打包产物用 `uncompyle6`/`pycdc`；仍不可读则从一次合法交易的 `input` 按 ABI 解出字段顺序，用长度与 32 字节对齐猜结构。

### Step 2

**目的**：建立"transcript 字段 × 是否绑定"的矩阵，找出自由变量。
**命令**：`python3 fs_matrix.py transcript.json --verifier challenge.py`（逐字段清零重算，输出未绑定项）。
**失败分支**：若哈希是 Poseidon/Keccak 自定义实现，先用 `pycryptodome` 或 `eth-hash` 对齐；若字节序不符，用一条已知合法证明反推序列化规则（大端/小端、是否 `abi.encodePacked`、是否带长度前缀）。

### Step 3

**目的**：优先构造"遗漏承诺"型伪造，若绑定完整则转挑战空间截断。
**命令**：`sage -c 'q=...; e=H(X,m); s=Mod(7,q); R=s*G-e*X; print(s*G==R+e*X)'`。
**失败分支**：若全部字段都被绑定，统计 200 次挑战取值：若 `|C| ≤ 2^32`，grinding 到 `e=0` 后用 `R=sG` 提交；若挑战满域，转协议层（承诺重用、OR 分支未绑定、重放）。

### Step 4

**目的**：先本地复现"伪造被接受"，再打远端，避免盲打。
**命令**：`forge test --match-test testForge -vvv` 或 `cast call $VERIFIER "verify(bytes,uint256[])(bool)" $PROOF "[1,2]"`。
**失败分支**：若本地拒绝而远端接受，说明参数或版本不同（`q`、哈希域、编译优化），用远端 revert reason 反推；若远端也拒绝，回到 Step 2 重算绑定矩阵，重点检查 `e` 的约简与字节序。

### Step 5

**目的**：FS 层无解时，改攻协议层——承诺重用与跨语境重放。
**命令**：`nc target 1337` 并发两次请求同一 `r`，或把 A 合约的证明原样提交到 B 合约。
**失败分支**：若服务端每次强制新 `r` 且绑定会话 id，检查 OR 证明中"假分支"的语句是否进入 transcript：漏绑即可用模拟器伪造另一分支，再构造两分支并存的证明。

## 常见变体与绕过

- **挑战未绑定承诺**：`e` 只哈希语句与消息；判据是 `a` 可由 `sG - eX` 反算且验证通过。
- **挑战未绑定语句**：换公钥仍通过；判据是对 `X' = X + tG` 用 `s' = s + et` 构造的证明被接受。
- **挑战未绑定消息**：一个证明可签任意消息；判据是把 `m` 改成 `m'` 后返回 true。
- **挑战空间截断**：`% 2` 或取单字节；判据是 200 次采样只出现 2 或 256 个不同值。
- **Last Challenge Attack**：transcript 尾部承诺未入哈希；判据是清零末字段后重算的 `e` 不变。
- **非密码学哈希**：用 `hash()`、`random`、`time`；判据是同一输入在不同进程得到不同 `e` 或 `e` 完全可预测。
- **域分离缺失**：无 `chainid`/`address(this)`/`tag`；判据是证明搬到另一合约地址仍被接受。
- **多轮协议漏绑中间轮**：折叠方案的 cross term 未入 transcript；判据是伪造的中间承诺不影响 `e`。
- **FS 用在非公有币协议**：challenge 依赖 witness；判据是证明者可自行生成合法 `e` 并让验证通过。
- **证明者可影响挑战**：接口允许先提交 `e` 后提交 `a`；判据是 `a` 在 `e` 之后计算仍被接受。
- **哈希到域的不当约简**：截断到 128 位后 `mod q`；判据是挑战分布出现可见偏差或安全性按位下降。

## 工具与脚本模板

- `grep -rn -E "challenge|keccak256|sha256|transcript" .`：定位挑战计算点，先看赋值右侧的输入列表。
- `semgrep --lang python -e '$X = $H(...)' --json`：批量抓取哈希赋值语句，人工筛 challenge 相关。
- `python3 -c "import hashlib;print(hashlib.sha256(b'...').hexdigest())"`：逐字节重算 transcript，验证绑定范围。
- `sage -c '...'`：在 `Zq` 上做 Schnorr 等式推导，反算 `R`、验证 `sG == R + eX`。
- `pip install py_ecc`：BLS12-381 点运算，复现 pairing 验证方程与 G1/G2 序列化。
- `snarkjs plonk verify vk.json proof.json public.json`：判断证明格式、public input 数量与验证路径是否与源码一致。
- `snarkjs groth16 verify vk.json proof.json public.json`：Groth16 场景下快速判定证明是否被接受。
- `cast call <verifier> "verify(bytes,uint256[])(bool)" <proof> <inputs>`：直接对链上 verifier 做只读验证。
- `forge test -vvv --match-test testForge`：本地复现伪造，`-vvvv` 可看到 revert 位置。
- `slither . --print data-dependency`：合约数据流，追 `e` 的来源。
- `pip install z3-solver`：当验证方程部分字段已知，用约束求解找满足条件的 `(e, s)`。
- `xxd -g1 proof.bin`：检查字段边界、字节序与是否有长度前缀。

```python
# fs_audit.py —— 输入 transcript 字段列表，输出绑定矩阵与最小伪造建议
# 依赖：pycryptodome 或 hashlib；Schnorr 部分需 py_ecc 或 Sage
import hashlib

def H(tag: bytes, *parts: bytes) -> int:
    t = hashlib.sha256(tag)
    for p in parts:
        t.update(p)
    return int.from_bytes(t.digest(), "big")

def bind_matrix(tag, fields, q):
    base = H(tag, *fields) % q
    rows = []
    for i, f in enumerate(fields):
        mutated = list(fields)
        mutated[i] = b"\x00" * len(f)
        rows.append((i, len(f), H(tag, *mutated) % q != base))
    return base, rows

def forge_without_witness(e, s, G, X):
    """缺陷 verifier：e 未绑定承诺，则 R 可反推，无需私钥"""
    return s * G - e * X

if __name__ == "__main__":
    # 典型调用：字段顺序必须与 verifier 内部一致
    fields = [bytes.fromhex(x) for x in ["01" * 32, "02" * 32, "03" * 32]]
    base, rows = bind_matrix(b"plonk-v1", fields, q=21888242871839275222246405745257275088548364400416034343698204186575808495617)
    for i, ln, bound in rows:
        print(f"field[{i}] len={ln} bound={bound}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地重算的 `e` 与 verifier 不一致，证明永远不通过 | 字节序或序列化方式不同（`abi.encodePacked` vs `abi.encode`） | 用一条已通过的合法证明反推序列化，逐字段比对 hex |
| 改 1 bit 后 `e` 不变 | 该字段未进入哈希，属未绑定 | 把它列为自由变量，尝试反解满足验证方程 |
| `e = 0` 时证明异常通过 | 挑战允许为 0，`R = sG` 无需 witness | 检查 `0 < e < q` 的取值校验 |
| 挑战只出现几百种取值 | 被 `% 2^k` 或取单字节截断 | 统计分布，按 `1/|C|` 估算 grinding 成本 |
| 合法证明搬到另一条链仍有效 | transcript 未绑 `chainid` | 检查域分离字段，直接跨链重放 |
| 两个 transcript 的 `R` 相同、`e` 不同 | 承诺被复用（服务端或客户端） | 解 `x = (s1-s2)/(e1-e2) mod q` |
| 验证通过但协议仍被盗 | FS 只保证 proof of knowledge，不保证业务逻辑 | 区分"证明有效"与"语句为真"，检查 public input 来源 |

- 验证：把 transcript 每个字段逐个清零，`e` 必须全部改变；有一个不变即说明存在自由变量，才算完成绑定审计。
- 验证：用 `verify(R, e, s)` 传入自选 `e = 0` 与 `R = sG`，若返回 true，则伪造路径成立，不需要再找哈希碰撞。
- 验证：同一证明对 `m'`、`X'`、另一合约地址三种变形分别提交，全部被拒才算绑定完整。
- 验证：统计 200 次挑战，`min` 与 `max` 覆盖 `[0, q)` 的大部分，且不同值数量接近 200，才算满域。
- 验证：伪造脚本本地跑通且远端回包为 success/true，才算攻击成功；仅本地跑通不算。

## 进阶方向

- 折叠方案（Nova/ProtoStar）的 FS：challenge 是否绑定全部 cross terms 与松弛因子，可用"清零中间承诺"实验判定。
- FS 的可组合性：多个证明并行时的 transcript 复用，构造跨证明的挑战碰撞。
- simulation-extractability：恶意证明者能否在看到他人证明后产出新的有效证明（malleability）。
- 挑战派生用 Poseidon 时的代数攻击：低轮 Poseidon 的插值攻击会连带破坏 FS。
- FS with aborts（Dilithium 类）：拒绝采样缺失导致的分布泄露，与 FS 挑战绑定的交互。
- 挑战空间与格签名的安全性换算：`|C|` 与 forking lemma 的紧致性损失，量化伪造成本。
- 哈希到域的规范性：`hash_to_field` 的 `L` 参数与偏差，参考 RFC 9380 的做法。

## 参考来源

- RFC 8235, Schnorr Non-interactive Zero-Knowledge Proof，https://www.rfc-editor.org/rfc/rfc8235.html （访问于 2026-12-13）
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA)，https://www.rfc-editor.org/rfc/rfc8032 （访问于 2026-12-13）
- Bunz 等，Bulletproofs: Short Proofs for Confidential Transactions and More，https://eprint.iacr.org/2017/1066 （访问于 2026-12-13）
- Gabizon, Williamson, Ciobotaru，PLONK: Permutations over Lagrange-bases for Oecumenical Noninteractive arguments of Knowledge，https://eprint.iacr.org/2019/953 （访问于 2026-12-13）
- Trail of Bits 博客，Frozen Heart 漏洞披露系列（2022-04），https://blog.trailofbits.com/ （访问于 2026-12-13）
- iden3/snarkjs 仓库（PLONK/Groth16 验证前端），https://github.com/iden3/snarkjs （访问于 2026-12-13）
- Boneh, Shoup，A Graduate Course in Applied Cryptography（第 19 章 Sigma 协议），https://toc.cryptobook.us/ （访问于 2026-12-13）
- zkcrypto/bellman 仓库（Groth16 的 Rust 实现，可对照 transcript 写法），https://github.com/zkcrypto/bellman （访问于 2026-12-13）
