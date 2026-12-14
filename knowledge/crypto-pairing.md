---
title: CTF Crypto - 双线性配对与 BLS
categories: ["crypto"]
topics:
  - pairing
  - BLS signature
  - BN254
  - BLS12-381
  - Miller loop
  - rogue key attack
  - subgroup check
  - Ethereum precompile
signals:
  - pairing
  - bilinear
  - BLS
  - BN254
  - BLS12-381
  - alt_bn128
  - Miller loop
  - aggregate signature
  - rogue key
  - hash_to_curve
  - G2 point
  - proof of possession
load_when: 题目出现 `e(aP,bQ)=e(P,Q)^{ab}` 形式的验证式、BLS/聚合签名、BN254 或 BLS12-381 常数、Ethereum pairing precompile 时加载。
---

# CTF Crypto - 双线性配对与 BLS

> **适用版本**: SageMath 10.x / py_ecc / arkworks 0.4 / gnark
> **最后更新**: 2026-11-29
> **覆盖**: 配对定义与性质、Tate/Weil/ate 与 Miller loop、BN254 与 BLS12-381、BLS 签名聚合、rogue key/PoP、子群检查、Ethereum precompile
> **参考**: BLS12-381 For The Rest Of Us、eip-197/1108、ZK Hack IV Supervillain

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [双线性映射与安全假设](#双线性映射与安全假设)
  - [曲线参数与 embedding degree](#曲线参数与-embedding-degree)
  - [Tate、Weil 与 ate 配对](#tateweil-与-ate-配对)
  - [最终指数与 GT 结构](#最终指数与-gt-结构)
  - [BLS 签名与聚合](#bls-签名与聚合)
  - [Rogue key 与 PoP](#rogue-key-与-pop)
  - [子群检查与 cofactor](#子群检查与-cofactor)
  - [配对等式构造](#配对等式构造)
  - [Ethereum precompile](#ethereum-precompile)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

五分钟内做完：

1. 认曲线：出现 `21888242871839275222246405745257275088696311157297823662689037894645226208583` → BN254；出现 `0x1a0111ea…` 或 48/96 字节压缩点 → BLS12-381；出现 `ecPairing` / `0x08` → 链上 precompile。
2. 抄下验证式：`e(P,Q)=e(R,S)`、`e(g1,σ)=e(pk,H(m))`、还是 `Π e(...)=1`。等式两边的点分别在哪个群（G1/G2）决定能构造什么。
3. 看公钥/签名来源：是否用户可注册、是否验证 PoP、是否检查子群、是否允许 `O`（无穷远点）。
4. 找“未绑定”：消息有没有进 hash、DOMAIN 分隔符有没有、聚合时消息是否相同。
5. 估难度：能直接把等式化成加法关系就赢；需要解 DL 就换路。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `e(g1,σ)=e(pk,H(m))` | 标准 BLS | 看 pk 是否可注册 |
| `Π e(P_i,Q_i)=1` | 聚合验证 / precompile | 找可消去的项 |
| 公钥由用户提交且无 PoP | rogue key | 构造抵消公钥 |
| 常数 `r` 为 254/255 位 | BN254 / BLS12-381 | 确认 G2 编码顺序 |
| 出现 `hash_to_curve` 但不带 DST | 域分离缺失 | 跨协议重放 |
| 48/96 字节十六进制点 | 压缩点 | 解压再验子群 |

## 核心知识点

### 双线性映射与安全假设

配对 `e: G1 × G2 → GT`，三个群阶均为素数 `r`，满足：

- 双线性：`e(aP, bQ) = e(P,Q)^{ab}`
- 非退化：`e(P,Q) ≠ 1`（`P,Q` 非单位元时）
- 可计算：Miller loop 多项式时间

推论（CTF 最常用的三条）：`e(P, O) = 1`、`e(-P, Q) = e(P,Q)^{-1}`、`e(P, Q+R) = e(P,Q)·e(P,R)`。把验证式搬到指数上，几乎所有“伪造签名”题都是在解加法方程。

安全假设：CDH 在 G1/G2 中困难，而 DBDH 类假设在 GT 中依赖 DL 困难。GT 的元素是 `F_{p^k}` 中的 `r` 阶子群元素，写出来是 `k` 个系数，体积是 G1 点的 `k/2` 倍。

### 曲线参数与 embedding degree

嵌入次数 `k` 是最小的使 `r | p^k - 1` 的正整数，配对值落在 `μ_r ⊂ F_{p^k}^*`。

BN254（alt_bn128，以太坊用）：

```
p = 36x^4 + 36x^3 + 24x^2 + 6x + 1
r = 36x^4 + 36x^3 + 18x^2 + 6x + 1
x = 4965661367192848881,  k = 12
曲线 y^2 = x^3 + 3
```

`p = 21888242871839275222246405745257275088696311157297823662689037894645226208583`，
`r = 21888242871839275222246405745257275088548364400416034343698204186575808495617`。

BLS12-381：

```
p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624
    1eabfffeb153ffffb9feffffffffaaab
r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
x = -0xd201000000010000,  r = x^4 - x^2 + 1,  k = 12
曲线 y^2 = x^3 + 4（G2 在 sextic twist 上）
```

G1 是 `E(F_p)[r]`，G2 是 twist 上 `r` 阶子群。两个曲线都不是素数阶群，`#E(F_p) = h·r` 带 cofactor——这正是子群攻击的入口。

BN254 的 G2 编码顺序是“虚部在前”：`(x_c1, x_c0, y_c1, y_c0)`，各 32 字节；与 BLS12-381 的 `(x_c0, x_c1, …)` 相反，混用必错。

### Tate、Weil 与 ate 配对

- **Tate**：`e_T: E(F_q)[r] × E(F_{q^k})/rE → μ_r`，只需一个点在基域，第二个点可以不在 `E[r]` 里，实现便宜。
- **Weil**：`e_W: E[r] × E[r] → μ_r`，反对称，`e_W(P,P)=1`，需要两点都在 `r`-torsion。
- **ate**：`e_A(Q,P)` 参数顺序与 Tate 相反，Miller loop 长度取 `t-1`（`t` 为 Frobenius 迹），在 BLS/BN 上更短。
- **optimal ate**：把 loop 拆成 `|x|` 位 + Frobenius 修正，BN 用 `6x+2`，BLS12 用 `x`。

Miller loop 骨架（`f_{s,P}` 用除子等价）：

```
f = 1, T = P
for bit in bits(s)[1:]:
    f = f^2 · l_{T,T}(Q) / v_{2T}(Q)
    T = 2T
    if bit: f = f · l_{T,P}(Q) / v_{T+P}(Q); T = T + P
```

`l` 是切线/割线在 `Q` 处的取值，`v` 是竖直线取值。实现里把 `/v` 延迟到最后（分母消去技巧），CTF 手算时可以用 `f` 的比值形式。

### 最终指数与 GT 结构

Miller loop 得到的是 `F_{p^k}` 里的元素，必须做最终幂才落到 `μ_r`：

```
e(P,Q) = f_{r,P}(Q)^{(p^k-1)/r}
```

`k=12` 时分解为 `(p^6-1)(p^2+1)·(p^4-p^2+1)/r`：前两段便宜（Frobenius + 一次求逆），最后一段是“hard part”。

CTF 意义：**比较配对值时必须在最终幂之后比**；只比 Miller loop 输出的未约化值会得到不同结论。反过来，如果题目泄露了 Miller loop 中间值（未做最终幂），可以直接拿它做双线性运算而不必求逆——这是常见“送分点”。

### BLS 签名与聚合

`sk = x ∈ Z_r`，`pk = xG1`（minimal-pubkey-size 变体里 `pk = xG2`、`σ = xH(m)` 落在 G1）。

```
sign:   σ = x · H(m)          H: {0,1}* → G2
verify: e(G1, σ) = e(pk, H(m))
等价:   e(-G1, σ) · e(pk, H(m)) = 1
```

聚合：`σ_agg = Σσ_i`，验证 `e(G1, σ_agg) = Π e(pk_i, H(m_i))`。同消息聚合更简单：`e(G1, σ_agg) = e(Σpk_i, H(m))`。

CTF 关注点：
- `H` 必须把消息、公钥、域分隔符都吃进去；少了任何一项就有跨上下文重放/替换。
- 聚合验证若写成 `Π e(...) = 1` 且允许 attacker 选点，可用 `e(P, Q)·e(-P, Q) = 1` 抵消（把两项配成一对）。
- 签名可延展：`σ' = σ + T`（`T` 为 torsion 点）在缺子群检查时可能仍通过，取决于实现是否 cofactor clearing。

### Rogue key 与 PoP

朴素聚合（`pk_agg = Σ pk_i`，验证 `e(G1,σ)=e(pk_agg,H(m))`）没有 PoP 时：

1. 攻击者拿到 `Σ_honest pk_i`；
2. 注册自己的公钥 `pk_adv' = pk_adv - Σ_honest pk_i`（G1 上做减法即可）；
3. 用自己的私钥签 `σ = x_adv·H(m)`；
4. 全网聚合后 `Σpk = pk_adv`，验证通过——攻击者单方面代表所有人。

PoP 的作用：注册时要求提交 `Π_i = x_i · R`（`R` 为固定点）并验证 `e(Π_i, G) = e(R, pk_i)`，证明持有私钥。

ZK Hack IV Supervillain 的漏洞在于 PoP 用了**线性**形式 `Π_i = (i+1)·x_i·R`。于是攻击者可取 `Q̃9 = Q9 - Σ_{i<9} Q_i`（等价 `x9' = x9 - Σx_i`），再伪造 `Π_rogue = 10·x9·R - 10·Σ (i+1)^{-1}Π_i`，验证式 `e(Π, G) = e(10R, Q̃9)` 成立。教训：PoP 的挑战必须随机（Fiat-Shamir），不能是公开常数。

### 子群检查与 cofactor

`#E(F_p) = h·r`，`h ≠ 1`。攻击者可以提交 `P + T`（`T` 为 `h` 的小阶 torsion 点），它“在曲线上”但不是 `r` 阶。

- G1 的 cofactor：BN254 为 1（`h=1`，无需检查）；BLS12-381 的 G1 cofactor 较大，需 `[h]P == O` 或 `r·P == O` 检查。
- G2 的 cofactor 更大，几乎所有实现都必须显式查。
- 缺少检查时的典型后果：哈希到曲线/公钥解压后可注入 torsion 分量，使聚合验证中的配对项相互抵消，或让同一签名对多个消息有效（依赖实现，具体构造标**未验证**）。

工程上的等价做法：`P.is_on_curve() and P * r == O`；或直接 `P = P * h`（cofactor clearing）后再用。BLS12-381 的快速子群检查用 endomorphism 把 `r·P == O` 降到一次 scalar mult（G1 约 1.2 倍成本，G2 约 2 倍）。

### 配对等式构造

目标：给定约束求点。常用恒等式：

- `e(P, Q) = e(P', Q')` ⇔ 若 `Q' = aQ` 则 `P' = a^{-1}P`（需知道 `a`）。
- `e(P, Q) = 1` ⇔ `P = O` 或 `Q = O` 或 `P,Q` 线性相关（后者要解 DL，一般不现实）。
- 验证 `e(A,B) = e(C,D)` 且 `B = D` ⇒ `A = C`，于是可把题目变成 G1 上的加法。
- 若题面允许提交 `pk` 且验证是 `e(pk, H(m)) = e(G1, σ)`，取 `pk = O` 时右边必须 `σ = O`——若实现接受 `O`，直接空签名通过（“identity 公钥”漏洞，多见于未拒绝零点的实现）。

Reverse pairing 问题：给 `t ∈ GT` 求 `P` 使 `e(P,Q)=t`，等价于 GT 里的 DL，通常不可行；CTF 里出现时实质是“`t` 由某个已知小私钥算出”，用 BSGS 在 `Z_r` 上搜索私钥范围即可（`√range` 步）。

### Ethereum precompile

alt_bn128 三个 precompile（地址 `0x06/0x07/0x08`）：

| 地址 | 功能 | 输入 | 输出 |
|---|---|---|---|
| `0x06` | ecAdd | 2×64 字节 | 64 字节 |
| `0x07` | ecMul | 64 + 32 字节 | 64 字节 |
| `0x08` | ecPairing | `k×192` 字节 | 32 字节（1/0） |

pairing 输入每对 `192 = 64(G1) + 128(G2)`，返回 `1` 当且仅当 `Π e(P_i, Q_i) = 1`。gas：EIP-197 为 `100000 + 80000k`，EIP-1108 降为 `45000 + 34000k`。

CTF 形态：题目给 Solidity verifier 与链上状态，要求构造 `proof` 让 `verifyProof` 返回 true。常见破法：找 `k=0`（空输入返回 1）、找可抵消对、利用 G2 坐标编码顺序把某点写成 `O`（全零 128 字节在部分实现里被当作无穷远点）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（双线性性质、Tate 与 ate 配对、最终幂是否仍成立）｜L2 实现/库层（py_ecc、arkworks、gnark 以及链上 precompile 的地址与编码）｜L3 工具/环境层（Sage 的扩展域、压缩点解析）｜L4 题型/出题层（BLS 聚合还是自实现配对）；L1 的代数几十年不动，变化几乎全在「哪条曲线、哪个 precompile、哪套编码」。
- **L1｜双线性 `e(aP,bQ) = e(P,Q)^{ab}` 与三条推论**：仍然成立。`e(P,O)=1`、`e(−P,Q)=e(P,Q)^{−1}`、`e(P,Q+R)=e(P,Q)·e(P,R)` 让几乎所有伪造签名题退化成解加法方程，这条与曲线和库版本无关；先把验证式搬到指数上，再决定要不要解离散对数。
- **L1｜BN254（alt_bn128）的安全裕量**：窗口收窄。254 位基域在数域筛改进后的估值只有约 100 位，2019 年后新协议普遍转 BLS12-381，2023 年后连以太坊的新用途也走 BLS12-381；CTF 仍高频用 BN254 只是因为常数短、手算方便，别把它当现代默认曲线。
- **L1｜hash_to_curve 与域分隔符（RFC 9380）**：条件可用。2023-08 定稿后 DST 字符串的构造有明确格式，题目若抄旧草案的 `hash_to_curve` 会缺 `QUUX-V01-CS02` 一类前缀；缺 DST 或 DST 被跨协议共用时，本文的跨上下文重放路线成立，反之不必在这上面耗时间。
- **L1｜Miller loop 与最终幂的顺序**：仍然成立。比较配对值必须在最终幂之后，只比未约化值会得出相反结论；反过来题目若泄露 Miller loop 中间值，可以直接拿它做双线性运算而不必求逆，这个送分点与实现无关。
- **L2｜BLS12-381 的两套点编码**：仍然成立。压缩点 48 与 96 字节、flag 位定义、以及 G2 的 `(x_c0,x_c1)` 与 BN254 的 `(x_c1,x_c0)` 顺序相反，混用必错；这套编码由 ZCash 与以太坊生态固定多年，跨库搬运时逐字段核对字节序比读文档快。
- **L2｜以太坊 precompile：BN254 的 0x06–0x08 与 EIP-2537 的 BLS12-381**：窗口收窄。BN254 的 `ecAdd`、`ecMul`、`ecPairing` 自 Byzantium 起就在，2019 年 Istanbul 的 EIP-1108 只是降价；2025-05 的 Pectra 又加了 EIP-2537 的 BLS12-381 precompile（0x0b–0x11），链上配对不再只能选 alt_bn128，读合约题先看调用地址再判曲线。
- **L2｜py_ecc 的 `bn128` 与 `optimized_bls12_381` 两套 API**：条件可用。py_ecc 6.x 起把 BLS12-381 的优化实现单列，`pairing()` 返回的 GT 元素仍需显式 `final_exponentiate`；照老教程写 `pairing(Q, P)` 时注意 ate 配对的参数顺序是反的，否则会得到「值不同但都合法」的假失败。
- **L3｜SageMath 10.x 的 `GF(p^k)` 与 `EllipticCurve`**：仍然成立。手算小实例的 Miller loop、构造 sextic twist、验证子群阶，仍是在 Sage 里最省事；`p` 是 381 位时扩展域运算慢，先降到 toy 曲线验证公式再上真参数。
- **L4｜题型：BLS 聚合与 rogue key 及 PoP**：仍然成立。2023 年后的配对题多考「公钥可注册但没验 PoP」「消息没进哈希」「聚合时消息相同」，本文 rogue key 与子群检查两节是主战场；纯数学伪造（直接解离散对数）几乎不是出题方向。
- **L4｜「自己实现配对」题**：仅历史题。2018–2020 年还有要求手写 Miller loop 的题，现在基本直接给 py_ecc 或链上 verifier；遇到要求实现 final exponentiation 的题先估时间成本，通常不如直接调库再伪造输入。
- **验证**：跑 `python -c "from py_ecc.optimized_bls12_381 import G1, G2, pairing; print(len(str(pairing(G2, G1))))"` 确认库路径与配对方向可用，再用一条 toy 曲线验证 `e(aP,bQ) == e(P,Q)^{ab}`；链上题则 `grep -n "ecPairing" Contract.sol` 定位调用地址，落在 0x06–0x08 是 BN254、0x0b 起才是 EIP-2537 的 BLS12-381。

## 攻击链与解题流程

### Step 1：还原验证式

把 Solidity/Python/Sage 里的 `verify` 抄成数学式，标出每个变量是公开、可提交还是常量。特别注意点是否经过 `negate`、是否先乘 cofactor。

### Step 2：判可攻击面

| 条件 | 攻击 |
|---|---|
| pk 可注册、无 PoP | rogue key |
| 无子群检查 | torsion / `O` 注入 |
| 消息未进 hash | 重放 |
| 聚合式可拆项 | 抵消对 |
| 私钥空间小 | GT 上 BSGS |

### Step 3：构造抵消

把验证式写成 `Π e(P_i, Q_i) = 1`，然后找两项满足 `P_j = -P_i` 或 `Q_j = -Q_i`。用户可控的 `pk` 通常是最自由的那一项。

### Step 4：本地验证

在 Sage/py_ecc 里复现 `e` 并断言 `e(P,Q)·e(-P,Q) == 1`。不要只信论文式——编码顺序、negate 方向、是否最终幂都会改变结论。

### Step 5：提交

链上题用 `cast call` 先模拟再 `cast send`；题目给二进制服务时注意 48/96 字节压缩点的 flag 位（BLS12-381 最高位表示压缩，次高位表示 y 的奇偶）。

### Step 6：失败回退

抵消不成 → 看是否要求 `H(m)` 与 `pk` 绑定；子群检查过严 → 转向 PoP 的线性结构；都堵死 → 检查私钥是否小空间，转 BSGS/Pollard。

## 常见变体与绕过

- **batch verification**：`Π e(pk_i, H(m_i))` 若允许重复项，可把两条签名组合成一条。
- **minimal-pubkey-size 变体**：`pk ∈ G2`、`σ ∈ G1`，构造方向整体互换，别照抄 G1 版本的公式。
- **hash_to_curve 的 DST 缺失**：同一 `H` 被两个协议共用 → 跨协议签名重用。
- **压缩点解析宽松**：不校验 `y` 奇偶位或允许 `x ≥ p` 时，同一 `x` 可解析出两个点，破坏“签名唯一”。
- **Frobenius 加速实现**：`π(P)` 与 `[p]P` 在 G2 上一致，若实现直接信 `π` 而不查子群，可构造非 `r` 阶点。
- **Solana/aptos 等链的 alt_bn128**：输入编码一致但 gas 不同，注意 32 字节左填充。
- **配对与哈希混用**：`e(H(m), G)` 与 `e(G, H(m))` 在高阶实现里等价，但参数顺序不同会导致 G1/G2 类型错误，先跑通再谈攻击。

## 工具与脚本模板

```python
# 1. py_ecc：BN254 配对验证
from py_ecc.bn128 import G1, G2, pairing, multiply, add, neg, curve_order
assert pairing(multiply(G2, 5), multiply(G1, 7)) == pairing(multiply(G2, 7), multiply(G1, 5))
# 验证 e(aG1, bG2) = e(G1, G2)^{ab}
```

```python
# 2. Sage：Tate 配对（需要 r-torsion 点）
p, r, k = 21888242871839275222246405745257275088696311157297823662689037894645226208583, \
          21888242871839275222246405745257275088548364400416034343698204186575808495617, 12
E = EllipticCurve(GF(p), [0, 3])
assert E.order() % r == 0
# P 取 E(GF(p)) 中 r 阶点，Q 取 E(GF(p^12)) 中同阶点
val = P.tate_pairing(Q, r, k)      # 自动含最终幂
assert val ** r == 1
```

```python
# 3. 抵消对构造（通用骨架）
# 目标 Π e(P_i, Q_i) = 1，令 P_2 = -P_1, Q_2 = Q_1 即可
pts = [(P1, Q1), (neg(P1), Q1)]
assert pairing(Q1, P1) * pairing(Q1, neg(P1)) == FQ12.one()
```

```bash
# 4. 链上排查
cast call 0x0000000000000000000000000000000000000008 \
  "0x$(python -c 'print("00"*192)')" --rpc-url $RPC   # 空输入 → 1
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 配对值恒为 1 | 输入点阶不是 `r` | 检查 `r·P == O` |
| G2 解压失败 | `(c0,c1)` 顺序反了 | 按曲线规范换序 |
| 链上 precompile 返回 0 | 输入长度不是 192 倍数 | 补齐并检查 G2 虚部在前 |
| `e(aP,bQ) ≠ e(P,Q)^{ab}` | 未做最终幂 | 比较前先 `^( (p^12-1)/r )` |
| 聚合验证通过但签名错 | 有项被抵消 | 逐项打印 |
| 私钥 BSGS 跑不完 | 范围估大 | 先算 `√range` 再决定 |

验证方式：先跑 `e(G1,G2)^{ab}` 与 `e(aG1,bG2)` 的等式断言，再逐步替换成题目参数；每次只改一个变量，否则无法定位是编码问题还是攻击构造问题。

## 进阶方向

- optimal ate 的 loop 参数推导（`6x+2` 的 Frobenius 修正项）。
- BLS12-381 子群检查的 endomorphism 加速与批量验证。
- 配对友好的 SNARK verifier（Groth16 的 `e(A,B)=e(α,β)e(C,δ)` 结构）。
- 其他曲线族：BW6、CP6 与 `k=24` 场景。
- 与 ECC 基础题的边界：如果只涉及曲线群运算、无 `e(·,·)`，转 [crypto-ecc.md](crypto-ecc.md)。

## 参考来源

- [BLS12-381 For The Rest Of Us](https://hackmd.io/@benjaminion/bls12-381) — 访问于 2026-11-29
- [Upgrading Ethereum — 2.9.2 Curve BLS12-381](https://eth2book.info/latest/part2/building_blocks/bls12-381) — 访问于 2026-11-29
- [Faster Subgroup Checks for BLS12-381 (ePrint 2019/814)](https://eprint.iacr.org/2019/814) — 访问于 2026-11-29
- [draft-irtf-cfrg-bls-signature-06](https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-06.html) — 访问于 2026-11-29
- [EIP-197: Precompiled contracts for alt_bn128 pairing](https://eips.ethereum.org/EIPS/eip-197) — 访问于 2026-11-29
- [EIP-1108: alt_bn128 gas cost reduction](https://eips.ethereum.org/EIPS/eip-1108) — 访问于 2026-11-29
- [ZK Hack IV Supervillain 题解（rogue key + 线性 PoP）](https://sylvainpelissier.gitlab.io/posts/2024-01-24-zk-hack-iv-supervillain/) — 访问于 2026-11-29
- [py_ecc — Ethereum 曲线与配对实现](https://github.com/ethereum/py_ecc) — 访问于 2026-11-29
