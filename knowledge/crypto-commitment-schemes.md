---
title: "CTF Crypto - 承诺方案：Pedersen、向量与 KZG"
categories: ["crypto"]
topics:
  - "Pedersen 承诺的同态性与绑定性来源"
  - "向量承诺与内积论证（IPA/Bulletproofs）"
  - "KZG 的 SRS、打开与配对验证方程"
  - "trusted setup 泄漏与承诺伪造"
  - "Merkle 承诺与 KZG 的工程取舍"
signals:
  - "脚本出现 pow(g, m, p) * pow(h, r, p) % p 形式的 commit/reveal 两阶段"
  - "题目附带 trusted_setup.json、*.ptau、powers_of_tau 或 g1_lagrange 文件"
  - "交互日志里出现 commitment/opening，且 r 由客户端本地随机生成"
  - "verifier 出现 e(C, H) == e(G, H)^m 或 pairing / bn128 / bls12_381 关键字"
  - "同一个 commitment 对应两组不同 (m, r)，或 r 跨会话复用"
  - "服务端对 invalid opening 与 commitment mismatch 返回不同错误或耗时不同"
  - "承诺值为 32/48 字节 hex，同时出现 Merkle proof / path / index 字段"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - 承诺方案：Pedersen、向量与 KZG

> **适用版本**：Pedersen/RSA 承诺无版本边界；KZG 参考实现 c-kzg-4844 v1.x、consensus-specs v1.4–v1.5；PLONK 电路 snarkjs 0.7.x；Bulletproofs（Rust `bulletproofs` 4.x、Python `py_ecc`）；BLS12-381 与 BN254 参数不可混用
> **最后更新**：2026-12-13
> **覆盖**：绑定/隐藏性定义、Pedersen 同态与伪造、向量承诺与内积论证、KZG 的 SRS 与配对验证、setup 泄漏与打开伪造、与 Merkle 承诺的取舍
> **参考**：Pedersen 1991、KZG 2010、Bulletproofs (ePrint 2017/1066)、PLONK (ePrint 2019/953)、EIP-4844、RFC 9380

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

承诺方案的题面通常不出现 "commitment" 这个词，而是以 `commit` / `open` / `verify` 三个函数、或 "先交哈希再交原文" 的交互形式出现。先按下面的判读取特征，再决定攻击面在**绑定性**（能否把同一承诺打开成两个值）还是**隐藏性**（能否从承诺反推消息）。

1. 看到 `pow(g, m, p) * pow(h, r, p) % p`、`m*G + r*H`、`g**m * h**r` → 是 Pedersen 承诺，攻击面在 `log_g h` 是否已知。
2. 看到 `trusted_setup.json`、`*.ptau`、`powers_of_tau`、`g1_lagrange`、`tau` 字段 → 是 KZG/PLONK 类多项式承诺，先查 SRS 是否泄了 τ 或超界次幂。
3. 看到 `e(C - v*G, H) == e(pi, tauH - z*H)`、`pairing_check`、`bn128`、`bls12_381` → 双线性承诺，攻击面在配对等式少项、子群未校验、负指数。
4. 看到 `commit` 之后服务端才返回 challenge → 经典 commit-reveal，若 challenge 只依赖承诺而不依赖消息，隐藏性可能被字典攻击。
5. 看到 `r` 由服务端给出、或全题固定为 `1`/`0xdeadbeef` → 隐藏性消失，可直接枚举 `m` 求 `r`。
6. 看到验证端只做 `C == g^m * h^r`，没有做 `C` 的曲线点/子群校验 → 小群或无效曲线攻击，可用 CRT 逐位恢复。
7. 看到同一承诺被复用（两次会话 `C` 相同）→ 大概率 `r` 被复用或消息被固定，先试 `C1 - C2` 消去盲因子。
8. 看到 `Merkle proof` 但叶序、树高或 `index` 由客户端控制 → 承诺重排/索引越界，可拿别的叶子冒充。
9. 看到向量承诺对 `a = [a_0..a_{n-1}]` 打开单个坐标，且 `n` 非 2 的幂 → padding 位可能被当作有效位。
10. 看到 `open` 返回 `(m, r)` 而 `m` 是 256 位整数且被 `mod p` 截断 → 检查是否存在整数溢出/负值归一化差异，可制造两种编码。

### 看到 X → 下一步做什么

| 观测 | 下一步动作 | 理由 |
| --- | --- | --- |
| `h = g^k` 或 `H = k*G` 且 k 可从题面推出 | 直接算 `C * g^{-m'}` 得新承诺 | 绑定性直接归零 |
| SRS 里有 `tau^i` 且 `i > d` | 构造 d+1 次多项式伪造 opening | 次数上界被破坏 |
| 验证式只有一侧有 `z` | 补项后重放，尝试 `z` 任意 | 验证方程不完整 |
| `r` 空间小于 `m` 空间 | 枚举 `r` 求 `m` | 隐藏性不成立 |
| 承诺点未校验在曲线上 | 换成低阶点做 CRT | 无效曲线 |
| 承诺值是 hex 但长度不是 32/48/64 | 先确认编码（压缩/未压缩/LE） | 编码歧义常是考点 |
| 题目给了 `proof.json` 但没有 `verifier.sol` | 反推公开输入顺序 | 公开输入绑定错位 |

### 补测清单（按序执行，命中即止）

1. `python3 -c` 复算一次 `commit(m, r)`，确认题面公式与代码一致（含取模方向）。
2. 检查 `g`、`h`、`G_i` 的来源：是否由 `hash_to_curve` 生成，还是硬编码的小整数。
3. 检查群阶：`p-1` 是否光滑、曲线阶是否素数、是否有 cofactor。
4. 检查 SRS 的幂次上界与 `degree` 声明是否匹配。
5. 用同一 `(m, r)` 跑两次验证，确认 verifier 是否幂等（非幂等即可重放）。
6. 检查错误分支：`invalid opening` 与 `bad commitment` 是否被区分，区分即可做 oracle。

## 核心知识点

### 1.1 定义与安全模型

- **承诺**是两阶段协议：`commit(m, r) -> C`，`open(C, m, r) -> {0,1}`。安全性拆成两半，考试通常只考一半。
- **绑定性（binding）**：不存在 PPT 敌手输出 `C` 与两组 `(m, r) != (m', r')` 都能通过验证。计算绑定的前提是离散对数难解或哈希抗碰撞。
- **隐藏性（hiding）**：`C` 不泄漏 `m`。Pedersen 是**完美隐藏**（`r` 均匀时 `C` 与消息独立分布），哈希承诺是**计算隐藏**。
- 反过来，哈希承诺是**完美绑定 + 计算隐藏**；Pedersen 是**完美隐藏 + 计算绑定**。二者不可兼得，这是 CTF 里判断"该攻哪一侧"的第一依据。
- **同态性**：`commit(m1,r1) * commit(m2,r2) = commit(m1+m2, r1+r2)`。Σ 协议、Bulletproofs、KZG 的批量打开都靠它。
- **equivocable / trapdoor commitment**：知道陷门的人可以把 `C` 打开成任意值。它在安全证明的模拟器里合法，若在真实协议里保留了陷门就是漏洞。
- **提取器（extractor）**：绑定性的形式化要求存在提取器从承诺中抽出唯一的 `m`。实现里如果 `C` 不是群元素，提取器失效，攻击随之而来。
- 承诺必须绑定**上下文**：`C = H(domain || m || r)`。缺 domain separation 时，跨协议的承诺可以互换。
- CTF 中约 80% 的承诺题漏洞在绑定性侧，20% 在隐藏性侧（低熵消息 + 可枚举盲因子）。

### 1.2 Pedersen 承诺

`C = g^m * h^r mod p`，或曲线写法 `C = m*G + r*H`。绑定性归约：若能打开 `(m, r)` 与 `(m', r')`，则 `g^(m-m') = h^(r'-r)`，即 `log_g h = (m-m')/(r'-r) mod ord(g)`。

- `h` 必须由 `hash_to_curve("pedersen_h")` 之类方式生成，保证没人知道 `log_g h`。若题目直接给 `h = g^k`，绑定性当场归零。
- 群阶必须是素数。`Z_p^*` 的阶是 `p-1`（偶数，必有 2 阶元），曲线若不取素数阶子群则含小阶点。
- 完美隐藏依赖 `r` 在 `[0, ord)` 上均匀。若 `r` 从 `random.getrandbits(32)` 取，隐藏性只剩 32 位。
- 同态加法要防**消息范围溢出**：`m` 是模 `ord` 的，两个大 `m` 相加会回绕，Bulletproofs 的范围证明就是为堵这个洞。
- 打开时必须重算 `C` 而不是只比较 `m`。只比 `m` 的实现在多处被重绑定。
- 若 `C` 以字节串拼接 `str(m)||str(r)` 再哈希，长度不固定会产生**拼接歧义**（`m=1,r=23` 与 `m=12,r=3`）。

```python
# h = g^k 时的重绑定：把 C 打开成任意 m'
p = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1  # 示例素数
g, h, k = 5, pow(5, 12345, p), 12345
C = pow(g, 42, p) * pow(h, 777, p) % p
m2 = 99
C2 = C * pow(g, m2 - 42, p) % p      # 等价于 commit(m2, 777)
print(pow(C2, 1, p) == pow(g, m2, p) * pow(h, 777, p) % p)  # True
```

- 验证端若用 `C == pow(g,m,p)*pow(h,r,p)%p`，上面这招一定成立；若 verifier 维护了 `m` 的白名单，则只能伪造 `r`。
- 曲线版本还要检查 `G != H`、`G` 与 `H` 不在同一循环子群、`C` 在曲线上。

### 1.3 向量承诺与内积论证

向量承诺把 `a = (a_0..a_{n-1})` 压成一个群元素：`C = Σ a_i * G_i + r * H`。打开单个坐标时给出 `a_j` 与辅助值，验证者用 `C - a_j*G_j` 检查剩余部分的承诺。

- **IPA（Inner Product Argument）**：把 `⟨a, b⟩` 的证明从 `O(n)` 降到 `O(log n)`，每轮折半并发送两个群元素，挑战 `x` 由 `H(L, R)` 派生。
- **Bulletproofs 范围证明**：把 `v ∈ [0, 2^n)` 拆成比特向量 `a_L`，构造 `a_R = a_L - 1`，再用 IPA 证明 `⟨a_L, 2^i⟩ = v` 且每位是 0/1。
- 向量承诺的**位置绑定**依赖 `G_i` 之间无已知线性关系。若 setup 里 `G_i = α^i * G`（KZG 风格），则位置索引可以被多项式插值绕过。
- challenge 必须绑定 `G` 向量本身。Fiat–Shamir 只哈希 `(C, L, R)` 而漏掉 `G`，攻击者可替换 `G` 让旧证明通过。
- `n` 非 2 的幂时要 padding，padding 位若参与内积，证明的是扩展向量而非原向量。
- 打开多个坐标时，随机线性组合的系数必须由 verifier 提供，否则可构造抵消。

```python
# 检查向量承诺基是否线性相关（n 较小时直接解线性方程组）
from sage.all import GF, matrix, vector
q = 21888242871839275222246405745257275088548364400416034343698204186575808495617
Gs = [...]  # 题面给的 n 个基点的 x 坐标
M = matrix(GF(q), len(Gs), 1, Gs)   # 若秩 < n，则存在线性关系
print(M.rank())
```

- 拿到线性关系 `Σ c_i G_i = O` 后，可把 `C` 打开成 `a + c`，因为 `Σ (a_i + c_i) G_i = C`。
- 批量打开 `k` 个位置时的证明大小是 `O(k)`，KZG 用随机点聚合到 `O(1)`，代价是需要配对。

### 1.4 KZG 多项式承诺

给定 `d` 次多项式 `f(x) = Σ f_i x^i` 与 SRS `{τ^i G}_{i=0..d} ∪ {τ^i H}_{i=0..d}`：

- 承诺：`C = f(τ) * G = Σ f_i * (τ^i G)`。
- 打开在 `z` 处：商多项式 `q(x) = (f(x) - f(z)) / (x - z)`，证明 `π = q(τ) * G`。
- 验证：`e(C - f(z)*G, H) == e(π, τH - z*H)`。左边是 `(f(τ)-f(z))G`，右边是 `q(τ)(τ-z)H`，两边都等于 `(τ-z)q(τ) * e(G,H)`。
- `f(z)` 是**公开输入**，必须被 verifier 用 `z` 重新计算或由 `C` 绑定，否则可换 `f(z)` 与 `π` 同时满足。
- 批量打开：用随机点 `γ` 聚合 `f_i`，证明 `Σ γ^i (f_i(x) - y_i)/(x - z_i)`，`γ` 必须由 transcript 派生。
- **次数上界**由 SRS 长度隐含。若 SRS 有 `d+2` 项，可承诺 `d+1` 次多项式，与 `d` 次的承诺不可区分（同群元素），但打开时能通过。
- Fiat–Shamir 挑战点 `z` 必须绑定 `C` 与所有公开输入；只哈希 `C` 时存在"先选 `z` 再选 `f`"的伪造。

| 维度 | Merkle 树 | Pedersen 向量承诺 | KZG |
| --- | --- | --- | --- |
| 证明大小 | `O(log n)` 哈希 | `O(log n)` 群元素 | `O(1)` 群元素 |
| 验证代价 | `O(log n)` 哈希 | `O(n)` 或 `O(log n)` | 2 次配对 |
| 是否需要 setup | 否 | 否（需生成基） | 是（trusted setup） |
| 同态性 | 无 | 有 | 有（多项式级） |
| 后量子安全 | 是 | 否 | 否 |
| 典型场景 | 状态根、空投白名单 | Bulletproofs、Monero | PLONK、EIP-4844 blob |

### 1.5 trusted setup 的失效模式

- **τ 泄漏**：直接算 `q(τ)`，任意 `(z, y)` 都能造出通过验证的 `(C, π)`。
- **SRS 次幂超界**：能承诺高于声明次数的多项式，破坏 "degree bound"，PLONK 中表现为可以塞入未约束的列。
- **ceremony 中间文件**：`powers_of_tau` 的分段文件若来自单个参与者的贡献，可能残留该参与者的熵。
- **`g2` 侧缺失**：只有 `{τ^i G}` 没有 `{τ^i H}` 时无法验证，但若题目自己补了 `τH`，等于泄漏 `τ` 的一阶信息。
- **拉格朗日基与单项式基混用**：`g1_lagrange` 用于求值形式，若 verifier 按单项式下标取值，承诺与系数错位。
- **setup 未绑定 degree**：`trusted_setup.json` 里的 `setup_g1` 长度与电路 `n` 不一致时，多出的点就是自由度。
- **toxic waste 重用**：同一个 ceremony 输出被两个协议共用，攻击者只需在一个协议里拿到泄漏。

### 1.6 打开伪造的类型学

- **重绑定**：知道 `log_g h`、或 `h` 与 `g` 线性相关，可对任意 `m'` 造 `r'`。
- **盲因子复用**：同一 `r` 下两个承诺 `C1/C2`，`C1/C2 = g^(m1-m2)`，直接求 `m1-m2`。
- **子群混用**：`C` 落在小阶子群（阶 `q` 为小素数）时，`C^q = 1`，用 CRT 逐位恢复。
- **配对等式缺项**：验证式漏掉 `z*H` 或写成 `e(C, H) == e(π, τH)`，可令 `z=0` 绕过。
- **点编码歧义**：压缩点与非压缩点、`y` 与 `-y` 两种编码被当作不同承诺，导致同一 `C` 有两种解释。
- **负指数**：`f(z)` 传入负数时，某些实现用 `pow(g, -1)` 得到逆元，绕过范围检查。
- **KZG 的 `z` 未绑定**：`z` 由 prover 选且未进 transcript，可对任意 `z` 用同一个 `(C, π)`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Pedersen 1991 与 KZG 2010 的安全性质是否仍成立）｜L2 实现/库层（py_ecc、c-kzg-4844、snarkjs 的接口语义与配对行为）｜L3 工具/环境层（SageMath 版本、BN254 与 BLS12-381 参数、EIP-4844 之后的链上 KZG）｜L4 题型/出题层（纯 Pedersen 重绑定题与 PLONK/KZG 电路题的比例）；越靠 L1 失效越慢，越靠 L3 越容易被一次硬分叉或库升级整体带走。
- **L1｜Pedersen 的完美隐藏 + 计算绑定**：仍然成立。1991 年 CRYPTO 的构造只依赖离散对数难解，三十多年没有被削弱；真正变的是 `h` 的生成方式——RFC 9380（2023-08 定稿）之后应写成 `hash_to_curve` 派生，题面若直接给 `h = g^k`，正文 1.2 节的"重绑定"仍是第一解法。
- **L1｜KZG 打开等式与 trusted setup 的数学**：仍然成立。`e(C - f(z)G, H) == e(π, τH - zH)` 与"次数上界由 SRS 长度隐含"这两条与实现无关；工程侧已被标准化——EIP-4844 在 2024-03 的 Dencun 升级上主网，主网 blob 承诺就是 KZG，`c-kzg-4844` v1.x 的 `verify_kzg_proof` 可以直接对着题面的验证式跑。
- **L2｜c-kzg-4844 与 consensus-specs 的 SRS 格式**：条件可用。v1.x 只吃固定 4096 点的 G1 setup 与压缩点编码，题面给 `.ptau`/`powers_of_tau` 裸文本时要先转成 `g1_monomial` 与 `g1_lagrange` 两套基；1.5 节的"拉格朗日基与单项式基混用"在库层面不会报错，只会让打开验证恒失败，这是最容易误判成"算法失效"的一处。
- **L2｜py_ecc 的 `pairing()` 返回 FQ12**：条件可用。`normalize()` 前后比较结果不同，未归一化直接 `==` 在 bn128 上是假阴性高发点；这条与库版本无关而属于 API 语义，套 1.4 节的验证式之前先用一对已知通过的 `(C, π)` 校准一次，否则会把"实现没问题"误判成"配对缺项"。
- **L3｜BN254 与 BLS12-381 的参数不能混用**：已失效（在真实系统里）。EIP-4844 之后以太坊固定 BLS12-381 的 4096 点 setup，BN254 只留在 EVM 预编译与老 Groth16 电路；把 1.3 节 bn128 的 `curve_order` 常量抄到 BLS12-381 题上会得到全错的承诺，判据是阶是否等于 `21888242871839275222246405745257275088548364400416034343698204186575808495617`。
- **L3｜SageMath 的 `matrix(GF(q), ...).rank()`**：仍然成立。1.3 节的"基向量线性相关检测"在 SageMath 10.7（2025-08 发布）上行为不变，`n ≤ 32` 时秒级；`n` 上百后模运算主导，应改判结构（`G_i` 是否形如 `α^i G`）而不是硬算满秩，否则秩计算本身会比攻击更慢。
- **L3｜KZG ceremony 之后的 toxic waste 假设**：窗口收窄。2023 年的多方 ceremony 之后，"SRS 里残留单个参与者熵"在真实链上已被"至少一个诚实参与者"假设排除，1.5 节的 `τ` 泄漏只能出现在自建 setup 的教学题；判据是题面是否直接给了 `tau` 字段或分段的 `powers_of_tau` 中间文件。
- **L4｜出题形态迁移**：仍然成立但重心变化。2015–2019 的题多是"给一个 `C` 让你重绑定"，2023 年后更多是"给 `proof.json` 却缺 `verifier.sol`"或直接给 circom 电路，考点从代数缺陷移到公开输入绑定与次数上界；拿到 `snarkjs 0.7.x` 的产物先跑 `snarkjs zkey verify` 排除电路侧问题。
- **L4｜Merkle 承诺作为对照项**：条件可用。1.4 节对比表里 Merkle 是唯一后量子安全的选项，状态根的事实标准到 2025 年仍是 Merkle-Patricia 树，替换方案的落地时间以各次硬分叉说明为准；CTF 里的 Merkle 题几乎都是索引/叶序绑定错误，而不是哈希被攻破。
- **验证**：先 `pip show py_ecc` 与 `sage --version` 记下版本，再用题面的 `(m, r)` 复算一次 `C = g^m * h^r` 与服务端比对，最后用 `normalize` 后的 `pairing` 跑一遍 1.4 节的验证式；三点全过说明 L1/L2 路径在当前环境仍成立，任一点失败先查曲线参数是 BN254 还是 BLS12-381，而不是怀疑算法。

## 攻击链与解题流程

### Step 1：提取承诺结构与参数

**目的**：拿到群、生成元、盲因子生成方式、验证公式的**逐字实现**，而不是题面描述。
**命令**：
```bash
python3 - <<'PY'
import re, pathlib
src = pathlib.Path("chall.py").read_text()
for pat in [r"def commit.*?\n\n", r"def verify.*?\n\n", r"pow\([^\n]+\)", r"G\s*=\s*[^\n]+"]:
    print(re.findall(pat, src, re.S)[:3])
PY
```
**失败分支**：源码被混淆或只有二进制时，改用 `strings -n 6 chall | grep -E "commit|open|tau|G1"` 与动态插桩；若连二进制都没有，只能从交互日志反推，先固定输入观察 `C` 是否线性变化。

### Step 2：本地复现一次承诺与验证

**目的**：确认公式（取模方向、字节序、是否压缩点）与题面一致，建立可信基线。
**命令**：
```bash
sage -python -c "
p=101; g=2; h=pow(g,7,p)
m,r=3,5; C=pow(g,m,p)*pow(h,r,p)%p
print(C==pow(g,m,p)*pow(h,r,p)%p)"
```
**失败分支**：复现值与服务器不一致时，逐一排除编码（`int.from_bytes` 的 endianness）、曲线（`bn128` vs `bls12_381`）、基点（`G` 是否被 `cofactor` 乘过）。仍不一致就抓两次请求做差分，确认 `r` 是否服务端注入。

### Step 3：定位安全性缺口（绑定 or 隐藏）

**目的**：在"伪造打开"和"反推消息"之间选一条可行的路。
**命令**：
```bash
python3 -c "
from sage.all import GF, discrete_log
# 若 h = g^k 且 k 小，直接求 k
print(discrete_log(GF(101)(h), GF(101)(g)))"
```
**失败分支**：DL 求不出且 `r` 不可枚举时，转向子群攻击：先分解 `ord(G)`，`factor(ord(G))`，若含小因子 `q`，把 `C` 投影到 `q` 阶子群上做逐位恢复；若阶是素数，改查 SRS/基向量是否线性相关。

### Step 4：构造伪造并本地自验

**目的**：在离线环境跑通伪造的 `(m', r')` 或 `(C, π)`，避免污染远程会话计数。
**命令**：
```python
# KZG：τ 泄漏后对任意 (z, y) 造 (C, pi)
tau = 12345678901234567890
z, y = 7, 42
# f(x) = y + (x - z) * q(x)，取 q(x) = 1 最简单
f_tau = y + (tau - z) * 1
C = f_tau            # 乘 G 后的标量表示
pi = 1               # q(tau) = 1
print(C, pi)         # 代入 e(C - yG, H) == e(pi, tauH - zH) 应成立
```
**失败分支**：验证仍失败说明 `f(z)` 被 verifier 重算或 `z` 被 transcript 绑定。此时改走"次数超界"路线：用 `τ^(d+1)` 构造与零多项式不可区分的承诺，再在 `d+1` 次上打开。两条都失败则回到 Step 3 找隐藏性缺陷。

### Step 5：远程提交并固化 exp

**目的**：把离线伪造变成可重放的解题脚本，并处理服务端的会话隔离。
**命令**：
```bash
python3 solve.py --host 127.0.0.1 --port 1337 --m 99 --r 777 | tee flag.log
```
**失败分支**：远程拒绝但本地通过，通常是参数被服务端重新采样（`r` 服务端给、`C` 服务端算）。改为"由服务端出题、我们只提交 `(m, r)`"的模式重放 Step 4 的方程；若服务端每次换群，则在一次会话内完成全部步骤，不要跨连接复用 `C`。

## 常见变体与绕过

- **h = g^k 的伪 Pedersen**：作者为省事令 `h` 与 `g` 线性相关；判据是 `pow(h, 1, p)` 能写成 `pow(g, k, p)` 且 `k` 很小或在题面出现。
- **低熵盲因子**：`r` 只有 16/32 位；判据是同一 `m` 的两次提交 `C` 只差一个可枚举范围，且 `C1/C2` 落在小集合内。
- **小阶子群注入**：`C` 未校验阶，攻击者提交 `q` 阶点；判据是服务端对同一 `m` 的不同 `C` 返回不同 `r`，且 `C^q == 1`。
- **验证式缺 z 项**：KZG verifier 写成 `e(C, H) == e(π, τH)`；判据是 `z=0` 时证明仍通过，或改 `z` 不影响结果。
- **SRS 次数超界**：`trusted_setup` 的 `g1` 长度 > 电路度数 +1；判据是 `len(setup["g1_monomial"])` 比 `degree` 大。
- **配对未做子群检查**：`bls12_381` 上接受非素数阶点；判据是构造 `(0, y)` 低阶点后验证不报错。
- **Merkle 索引越界**：`index` 未与叶序绑定；判据是交换两个叶子的 `path` 仍通过验证。
- **向量承诺基线性相关**：`G_i = α^i G` 且 `n` 很小；判据是对 `G_i` 求秩小于 `n`。
- **Fiat–Shamir 漏绑公开输入**：challenge 只哈希 `C`；判据是改 `m` 不同时 `challenge` 不变。
- **Pedersen 消息未编码长度**：`m||r` 拼接歧义；判据是 `m=1,r=23` 与 `m=12,r=3` 生成相同 `C`。

## 工具与脚本模板

| 工具 / 命令 | 用途与关键参数 |
| --- | --- |
| `sage -python` | 有限域、椭圆曲线、`discrete_log`、`matrix().rank()`，承诺题通用 |
| `py_ecc`（`pip install py_ecc`） | `bn128`/`bls12_381` 的 `multiply`、`pairing`、`normalize`，适合手写 KZG 验证 |
| `c-kzg-4844` | 官方 KZG 实现，`verify_kzg_proof(commitment, z, y, proof)` 可直接对照题面 |
| `snarkjs` | `snarkjs zkey verify` / `groth16 verify`，检查 PLONK/Groth16 公开输入错位 |
| `circom` | 重编译电路，确认约束数量与 `trusted_setup` 度数匹配 |
| `cast`（Foundry） | `cast keccak`、`cast to-hex`，处理 transcript 与域分离字符串 |
| `zkcrypto/bls12_381`（Rust） | 子群检查 `is_torsion_free()`，验证是否漏校验 |
| `arkworks`（Rust） | `ark-ec` 的 `AffineRepr::mul_bigint`，批量打开复现 |
| `openssl bn` | 大数模幂手算，确认取模方向 |
| `pari/gp` | `znorder`、`znlog`，比 Sage 更快求小群阶 |
| `gdb` + `python` 脚本 | 二进制题里 hook `commit` 函数，dump 内部 `r` |

```python
# 依赖: pip install py_ecc
# 用 py_ecc 复现 KZG 打开/验证，定位 verifier 缺项
from py_ecc.bn128 import G1, G2, multiply, add, pairing, curve_order, neg

def commit(coeffs, tau_powers):
    return add(*[multiply(tau_powers[i], c % curve_order) for i, c in enumerate(coeffs)])

def open_at(f, z):
    # q(x) = (f(x) - f(z)) / (x - z)，用多项式长除法
    q, rem = [0] * (len(f) - 1), f[0]
    for i in range(1, len(f)):
        q[i - 1] = rem
        rem = f[i] + z * rem
    return q, rem           # rem 即 f(z)

f = [3, 0, 5]              # f(x) = 3 + 5x^2
z = 7
q, y = open_at(f, z)
print("f(z) =", y, "q =", q)
```

- 验证 `e(C - y*G1, G2) == e(pi, tau*G2 - z*G2)` 时，注意 `py_ecc` 的 `pairing` 返回 `FQ12`，比较前先 `normalize`。
- 若题面是 `bn128`，`curve_order` 用 `21888242871839275222246405745257275088548364400416034343698204186575808495617`。
- 批量打开时先用 `gamma = int(keccak(C || zs || ys), 16)` 复算聚合系数，确认服务端是否用了同一 transcript。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地复现的 `C` 与服务器差 1 个字节 | 点压缩标志位（`0x02/0x03`）或字节序 | 先 `hex()` 对比长度，再试 `int.from_bytes(..., "little")` |
| `discrete_log` 超时 | 群阶是大素数，DL 不可行 | 改走子群/线性相关，不要死磕 DL |
| 伪造的 `r'` 是负数 | 模运算归一化差异 | 统一 `% curve_order`，并检查 verifier 是否接受负值 |
| KZG 验证通过但取不到 flag | 公开输入 `y` 被二次校验 | 用 verifier 自己的 `f(z)` 复算，必要时改 `z` |
| 配对验证在 `bn128` 上总失败 | `G2` 的系数顺序（`b1, b0`）写反 | 用官方测试向量校准一次 |
| Merkle 伪造通过但服务端报 `bad index` | 索引与叶序绑定在另一处 | 同时提交 `path` 与 `index`，观察是否重新计算 |
| 多次尝试后连接被断 | 服务端限制尝试次数 | 每次尝试新建会话，或先在本地跑通 20 次 |

- 验证：只有当本地 `verify(C', m', r')` 返回真，且**同一个** `C'` 在远程也被接受，才算攻破绑定性。
- 验证：只有当 `tau` 泄漏后能对**任意** `(z, y)` 生成通过验证的 `(C, π)`，才算攻破 KZG setup。
- 验证：只有 `rank({G_i}) < n` 且据此构造的打开被 verifier 接受，才算命中基向量线性相关。
- 验证：只有 `C1 * C2^{-1} = g^{m1-m2}` 能在 `m` 的可枚举范围内解出唯一值，才算命中盲因子复用。
- 验证：只有把 `z` 换成任意值后旧证明仍通过，才算命中 "z 未绑定"。

## 进阶方向

1. 用 Sage 实现 Bulletproofs 的完整 IPA，测量 `n=64` 时证明大小与验证时间，验证 `O(log n)` 结论。
2. 构造一个 SRS 次数超界的 PLONK 电路，观察 `snarkjs` 是否在 `zkey verify` 阶段报错，定位真实的次数检查点。
3. 在 `bls12_381` 上复现 "非素数阶点" 攻击，量化 `is_torsion_free()` 缺失带来的伪造自由度。
4. 研究 KZG 批量打开的聚合系数选择，构造 `γ` 可预测时的抵消攻击。
5. 对比 `Merkle` 与 `Verkle` 在状态证明上的开销，理解 Ethereum 为何转向 Verkle（IPA 类承诺）。
6. 实现一个 trapdoor commitment，并在模拟器中观察"陷门只在证明里存在"的边界条件。
7. 测试不同库对负指数 `pow(g, -1, p)` 的处理，整理跨库差异表。

## 参考来源

- Pedersen, "Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing", CRYPTO 1991：https://link.springer.com/chapter/10.1007/3-540-46766-1_9 （访问于 2026-12-13）
- Kate, Zaverucha, Goldberg, "Constant-Size Commitments to Polynomials and Their Applications", ASIACRYPT 2010 （访问于 2026-12-13）
- Bulletproofs 论文（Bünz 等，ePrint 2017/1066）：https://eprint.iacr.org/2017/1066 （访问于 2026-12-13）
- PLONK 论文（Gabizon, Williamson, Ciobotaru，ePrint 2019/953）：https://eprint.iacr.org/2019/953 （访问于 2026-12-13）
- EIP-4844（blob 交易与 KZG 承诺）：https://eips.ethereum.org/EIPS/eip-4844 （访问于 2026-12-13）
- RFC 9380（Hashing to Elliptic Curves）：https://www.rfc-editor.org/rfc/rfc9380.html （访问于 2026-12-13）
- py_ecc 仓库：https://github.com/ethereum/py_ecc （访问于 2026-12-13）
- Ethereum consensus-specs（KZG 与 trusted setup 参考实现）：https://github.com/ethereum/consensus-specs （访问于 2026-12-13）
- SageMath 官方文档：https://doc.sagemath.org/ （访问于 2026-12-13）
