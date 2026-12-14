---
title: "CTF Crypto - Bulletproofs 范围证明与内积论证"
categories: ["crypto"]
topics:
  - "内积论证的承诺结构与递归折半"
  - "范围证明的比特分解与多项式恒等"
  - "Fiat-Shamir 挑战生成与转录绑定"
  - "聚合证明与批量验证"
  - "恶意证明者的伪造条件"
  - "dalek/libsecp256k1-zkp API 与参数"
signals:
  - "证明长度 674 字节，或含 A/S/T1/T2/taux/mu/t̂ 字段"
  - "证明 JSON 含 L、R 两个等长点数组，长度为 ⌈log2(n)⌉"
  - "源码出现 prove_single、verify_single、prove_multiple、BulletproofGens"
  - "曲线为 curve25519/ristretto255 或 secp256k1，提交形如 V = vG + γH"
  - "范围位数 n 为 8/16/32/64，生成元数量为 2n"
  - "挑战由 SHA256/Keccak 派生，但哈希输入只有 A/S/T，没有 V"
  - "聚合证明的 m 与生成元 party_capacity 不一致"
  - "证明可被截断（L/R 数组变短）后仍通过验证"
load_when: "目标出现范围证明/机密交易/聚合证明，需要判断证明是否可伪造或还原被承诺金额时加载本文"
---

# CTF Crypto - Bulletproofs 范围证明与内积论证

> **适用版本**：Bulletproofs（eprint 2017/1066）、dalek bulletproofs 4.0–4.1、curve25519-dalek 4.x、libsecp256k1-zkp rangeproof、Monero RingCT 与 Grin 的 64 位范围证明
> **最后更新**：2026-12-13
> **覆盖**：内积论证折半、范围证明多项式恒等、Fiat-Shamir 转录绑定、聚合证明、伪造条件、库 API 参数
> **参考**：eprint 2017/1066、dalek bulletproofs、curve25519-dalek、libsecp256k1-zkp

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

Bulletproofs 题的入口是「一份 674 字节左右的证明 + 一个承诺值」。先确认是范围证明还是通用内积论证，再确认挑战是否绑定了承诺与生成元——90% 的 CTF 漏洞出在后者。

### 看到 X 说明 Y（判据）

- 证明长度 674 字节且 `n = 64` → 单范围证明的常见序列化长度；`n` 每减半一次，`L/R` 各少一个点，总长度约减 64 字节。
- 证明 JSON 含 `A`、`S`、`T1`、`T2`、`taux`、`mu`、`t_hat`、`L[]`、`R[]` → 标准 Bulletproofs 字段，可按字段名直接定位实现。
- `L`、`R` 数组长度都是 6（`n = 64`）或 5（`n = 32`）→ 内积论证的折半轮数 `⌈log2 n⌉`。
- 源码出现 `BulletproofGens::new(n, m)`、`prove_single`、`verify_single` → dalek 系实现，参数 `n` 必须与证明范围一致。
- 出现 `secp256k1_rangeproof_verify` / `secp256k1_pedersen_commit` → libsecp256k1-zkp，常用于 Elements 系链。
- 承诺形如 `V = v·G + γ·H` 且 `H` 由 `G` 的哈希导出（nothing-up-my-sleeve）→ Pedersen 承诺，`γ` 是 blinding。
- 证明里只有 `V` 没有 `v` 明文 → verifier 不知道金额，攻击目标是「让 verifier 接受超范围的值」。
- 转录只 hash 了 `A`、`S`、`T1`、`T2`，没有 `V` → 承诺未绑定，进入伪造路线。
- 挑战是 128 位截断（`u128`/`uint128`）→ 存在 `2^64` 级 grind 空间，需评估是否现实。
- 生成元由 prover 在运行时传入而非固定常量 → 内积论证完全可伪造，属最严重形态。
- 聚合证明里 `m` 个证明共用 `y, z`，但 `V_j` 未逐个绑定 → 存在证明移植。
- 源码直接 `assert_eq!(proof.len(), 674)` 或按固定长度解析 → 可尝试截断/追加字节制造解析错位。

### 看到 X → 下一步（决策）

- 有 `V` 无 `γ`，且 `γ` 由弱随机生成（时间戳、`rand()`、固定值）→ 先恢复 `γ`，再用 BSGS 在 `[0, 2^32)` 求 `v`。
- `γ = 0` 或 `V` 等于 `vG` → 直接对 `V` 求离散对数，CTF 的 `v` 通常小于 `2^40`。
- 转录缺 `V` → 先做「同一证明换不同 `V` 是否通过」，通过即证明移植成功。
- `L`、`R` 可截断 → 测试 `n` 从 64 改 32/16 后验证是否仍过，命中即降级范围。
- 生成元可注入 → 直接构造使 `<a,b> = 任意值` 的生成元，无需解任何难题。
- `t̂` 未与 `V` 做群上校验（只查标量关系）→ 构造 `t̂` 满足标量式但破坏承诺。
- 验证者不检查 `V` 是否为无穷远点或是否在曲线上 → 用零承诺/扭曲点绕过。
- 所有检查都在 → 回到「低熵 blinding + 小范围离散对数」，这是最稳的正面解法。

### 按序补测清单（命中即止）

1. 数一下证明字节数与 `L/R` 长度，确定 `n` 与轮数。
2. 用官方库（dalek/libsecp256k1-zkp）跑一次 verify，确认基线通过并记录错误信息。
3. 把 `V` 换成 `V + G`，重跑验证；若通过则承诺未绑定。
4. 把 `L`、`R` 各删一个元素并调整长度前缀，看解析层是否放行。
5. 检查 `γ` 的来源：`os.urandom` / `thread_rng` 才是正常，`time()`/`random()` 需继续。
6. 把范围位数从 64 改成 8 重新验证，看 verifier 是否使用 vk 中的 `n` 而非 prover 声明的 `n`。
7. 把 `V` 设为曲线无穷远点 `(0,1)`，看是否被接受为合法承诺。

## 核心知识点

### 内积论证的承诺结构与递归折半

- 目标：证明 `c = <a, b>`，其中 `a, b ∈ F^n`，承诺 `A = <a, G> + <b, H>`，`G, H` 是公开的生成元向量。
- 每轮发送 `L_i = <a_L, G_R> + <b_R, H_L> + <a_L, b_R>·u_i` 与对称的 `R_i`，把维度折半。
- 折半规则：`a' = a_L·u + a_R·u^{-1}`，`b' = b_L·u^{-1} + b_R·u`，内积在折半后保持不变。
- 最后一轮直接发送 2 个标量 `a, b`，验证者检查 `c = <a, b>` 与承诺一致。
- 通信量 = 4 个承诺点（`A, S, T1, T2`）+ `2⌈log2 n⌉` 个 `L/R` 点 + 3 个标量（`t̂, taux, mu`），`n = 64` 时共 16 个点 + 3 个标量。
- 验证代价主要是 2n 个固定基点的多标量乘，用 Pippenger 可降到亚线性常数因子。
- 挑战 `u_i` 必须绑定 `A`、`c`（或 `P`）与全部生成元；少绑定一个就能换承诺。
- 若 `G`、`H` 由 prover 提供，攻击者取 `G' = G + Δ`，同一 `a` 下承诺改变，内积不变 → 伪造成立。
- dalek 的 `InnerProductProof` 把 `L`、`R` 存成 `Vec<CompressedRistretto>`，`verify` 时重算 `P`。
- 内积论证的可靠性依赖 `u_i` 随机；固定 `u = 1` 会让折半退化成恒等变换，`<a,b>` 完全不受约束。

### 范围证明的比特分解与多项式恒等

- 要证明 `v ∈ [0, 2^n)`：取 `a_L ∈ {0,1}^n` 为 `v` 的二进制分解，`a_R = a_L - 1`，则 `<a_L, 2^n> = v`。
- 承诺 `V = v·G + γ·H` 把值隐藏在群元素里，verifier 全程不知道 `v`。
- 随机 `s_L, s_R` 构造 `l(X) = a_L - z·1 + s_L·X`、`r(X) = y^n ∘ (a_R + z·1 + s_R·X) + z^2·2^n`。
- `t(X) = <l(X), r(X)> = t_0 + t_1·X + t_2·X^2`，其次数恰好 2，所以只需承诺 `T1, T2`。
- 关键恒等式：`t_0 = δ(y,z) + z^2·v`，其中 `δ(y,z) = (z - z^2)·<1, y^n> - z^3·<1, 2^n>`。
- verifier 不知道 `v`，于是用群等式校验：`t̂·G + taux·H = z^2·V + δ·G + x·T1 + x^2·T2`。
- `taux = τ1·x + τ2·x^2`，`mu = α + ρ·x`，两者是 `T1/T2` 与 `A/S` 的 blinding 线性组合。
- 位数 `n` 必须由 verifier 决定：若 prover 声明 `n = 8` 而 verifier 用 `n = 64` 的 `2^n`，恒等式两侧对不上，通常直接失败。
- 生成元数量 `2n`：`G_i` 与 `H_i` 各 `n` 个；dalek 的 `BulletproofGens::new(capacity, party_capacity)` 要求 `capacity` 是 2 的幂且 `≥ n`。
- `party_capacity` 是聚合方数，每个 party 拿 `2n` 个生成元，越界会 panic 或复用生成元（复用即漏洞）。

### Fiat-Shamir 挑战生成与转录绑定

- 标准顺序：`y, z ← H(A, S, V)`；`x ← H(T1, T2)`；`w ← H(A, S, T1, T2, t̂, taux, mu)`；`u ← H(w, ...)`。
- 每个挑战必须在对应承诺之后派生，否则 prover 可以「先看挑战再选承诺」。
- `V` 必须进入 `y, z` 的哈希输入；漏掉 `V` 就是 Frozen Heart 类问题的核心。
- 生成元 `G, H` 与协议标识（domain separator）也必须进入转录，否则跨曲线/跨协议可重用。
- 用字符串拼接哈希且无长度前缀 → `("ab","c")` 与 `("a","bc")` 同输入，可构造歧义转录。
- 挑战截断到 128 位：`2^64` 次 grind 才能偏置一个挑战，实践上不可行，但若截断到 32 位则可爆破。
- 若 `y` 由 `A`、`S` 之外的量影响（例如把 `V` 放在 `x` 之后才 absorb），prover 可自适应。
- 攻击形态：在组合协议（金额平衡、多输出）里，若范围证明不绑定 `V`，可把 `V` 换成另一金额并调整其余证明，制造通胀。
- 修复范式：transcript 固定顺序 absorb 协议名、曲线参数、生成元、`V`、`A`、`S`、`T1`、`T2`、`t̂`、`taux`、`mu`。
- 复现方法：在 Python 里用 `hashlib` 逐步重算挑战，与库打印的挑战逐字节比对，差一位就是绑定缺失。

### 聚合证明与批量验证

- 聚合把 `m` 个范围证明合并成一次 `nm` 维内积论证，`y, z` 共享，`V_j` 各自独立。
- `A_j`、`S_j` 仍按 `m` 线性增长，`L/R` 只有 `⌈log2(nm)⌉` 对，`t̂_j` 有 `m` 个。
- 通信从 `O(m log n)` 降到 `O(log(nm) + m)`，单证明均摊随 `m` 增大而下降。
- 批量验证：把 `m` 个群等式用随机权重线性组合，一次多标量乘完成。
- 若批量权重固定（全 1）或来自弱随机，可构造两项相互抵消的伪造证明。
- 聚合时 `party_index` 必须绑定到用户；不绑定则可把别人的 `V_j` 与自己的证明拼在一起。
- dalek 的 `prove_multiple` 接受 `&[u64]` 与 `&[Scalar]` 盲化因子，长度必须一致，否则 panic。
- 聚合证明的 `m` 与 `party_capacity` 不一致时，生成元会越界或复用，是常见配置漏洞。

### 恶意证明者的可行伪造条件

- 条件一：挑战不绑定 statement（`V`、生成元、`n`）→ 证明移植，最省力。
- 条件二：生成元可注入 → 直接令 `<a, b>` 等于任意目标，无需任何代数工作。
- 条件三：`n` 由 prover 控制 → 用 `n = 8` 的证明冒充 64 位范围，实际只证明 `v < 256`。
- 条件四：不检查 `V` 是无穷远点或不在曲线上 → 零承诺或扭曲点让等式恒成立。
- 条件五：blinding 复用或可预测 → `V` 可预测，`v` 落到可枚举范围后用 BSGS。
- 条件六：`L/R` 数量未校验 → 截断 IPA，验证者用错的 `P` 仍可能通过（实现按固定长度解析时更常见）。
- 条件七：只检查标量式 `t̂ = δ + z^2 v + ...` 而没做群上校验 → `v` 未知时该式无法验证，说明实现根本没绑 `V`。
- 条件八：`t̂` 未做范围检查，允许 `t̂ ≥ q` 的非规范编码 → 部分实现解析成 `t̂ mod q`，产生歧义。

### 实现库 API 与参数

- dalek：`BulletproofGens::new(64, 1)` 生成单方 64 位生成元；`RangeProof::prove_single(&bp_gens, &pc_gens, &mut transcript, v, &v_blinding, n, &mut rng)`。
- `RangeProof::verify_single(&bp_gens, &pc_gens, &mut transcript, &proof, &commitment, n)` 返回 `Result<(), ProofError>`。
- `PedersenGens::default()` 的 `B`、`B_blinding` 由 `hash_to_curve("PedersenGens")` 派生，不能自定义（自定义即漏洞）。
- `RangeProof::to_bytes()` 输出定长字节串（`n = 64` 的常见实现为 674 字节）；`from_bytes` 会校验长度与点合法性。
- 聚合：`prove_multiple(&bp_gens, &pc_gens, &mut transcript, &values, &blindings, n, &mut rng)`，`values` 长度即 `m`。
- libsecp256k1-zkp：`secp256k1_rangeproof_verify(ctx, &min, &max, commit, proof, plen, extra, elen, gen, gens)`，`min/max` 给 verifier 额外约束。
- Monero 用 64 位单证明 + Borromean 旧格式并存，`extra` 字段是转录一部分，漏了就等于不绑定。
- Grin/Mimblewimble 把 `V` 与 kernel 签名绑定，范围证明只负责 `v ∈ [0, 2^64)`，通胀靠共识层平衡。

| 场景 | 判据 | 动作 |
|---|---|---|
| 674 字节证明 | `n = 64` 单范围证明 | 按字段解析，先跑官方 verify |
| `V` 不在转录 | 换 `V` 仍通过 | 证明移植，改金额 |
| 生成元可注入 | 源码里 `G/H` 由参数传入 | 构造任意内积 |
| `n` 由 prover 给 | 改 `n` 后仍通过 | 降级到 8 位范围 |
| blinding 可预测 | `γ` 来自时间/固定值 | BSGS 恢复 `v` |
| 聚合 `m` 未绑定 | 换 `V_j` 仍通过 | 拼接他人份额 |
| `L/R` 可截断 | 少一个点仍通过 | 伪造 IPA |

```python
# 依赖: hashlib；复现 dalek 风格的转录，检查 V 是否绑定
import hashlib, struct

def challenge(label: bytes, *items: bytes) -> int:
    h = hashlib.sha256()
    h.update(label)                       # 域分隔符
    for it in items:
        h.update(struct.pack(">I", len(it)))  # 长度前缀，防拼接歧义
        h.update(it)
    return int.from_bytes(h.digest(), "big")

V = bytes.fromhex("aa" * 32)
A, S = bytes.fromhex("bb" * 32), bytes.fromhex("cc" * 32)
y_with_v = challenge(b"bp", V, A, S)
y_without = challenge(b"bp", A, S)
print("绑定 V 时 y =", hex(y_with_v)[:18])
print("未绑定 V 时 y =", hex(y_without)[:18])
# 若实现算出的是 y_without，则同一 proof 可套到任意 V
```

```bash
# 按 32 字节切分，逐个打印偏移，与源码字段顺序对照（不预设总长度）
xxd -g1 -l 128 proof.bin
python3 - <<'PY'
d = open("proof.bin", "rb").read()
print("len =", len(d), "前 4 个点 =", [d[i:i+32].hex()[:16] for i in range(0, 128, 32)])
print("尾部标量数 =", (len(d) - 2) % 32, "（0 表示整份是点+标量的紧凑拼接）")
PY
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（内积论证与范围证明的多项式恒等是否仍成立）｜L2 实现/库层（dalek bulletproofs、curve25519-dalek、libsecp256k1-zkp 的 API 与默认参数）｜L3 工具/环境层（Rust 工具链、Python 求解器、链上序列化格式）｜L4 题型/出题层（"从零伪造范围证明"是否还常见）；L1 是数学性质，真正失效的永远在 L2 与 L4。
- **L1｜内积论证的递归折半**：仍然成立。eprint 2017/1066 的 `⌈log2 n⌉` 轮折半、`a' = a_L·u + a_R·u^{-1}` 与 `b'` 的对称式都没变，`n = 64` 时 `L`、`R` 各 6 个点，证明长度指纹仍是正文 Triage 的第一判据。
- **L1｜范围证明的 `t_0 = δ(y,z) + z^2·v` 恒等式**：仍然成立。这条群等式是验证方唯一的校验点，`t̂·G + taux·H = z^2·V + δ·G + x·T1 + x^2·T2` 两侧对不上就直接失败；`n` 必须由 verifier 决定，prover 声明 `n = 8` 而 verifier 用 `2^64` 必然对不上。
- **L1｜Monero 的 674 字节单证明**：仅历史题。Monero 在 2020-10 的 CLSAG 升级后，又于 2022-08 的网络升级里全面切到 Bulletproofs+，64 位范围证明降到 576 字节；674 字节这个指纹只对 2018–2020 的老交易和自实现题有效，别拿它当标准 Bulletproofs 的通用判据。
- **L2｜dalek bulletproofs 4.x 的 `BulletproofGens`**：条件可用。4.0 与 4.1 搭 `curve25519-dalek` 4.x，`BulletproofGens::new(capacity, party_capacity)` 要求 `capacity` 是 2 的幂且不小于 `n`，越界直接 panic；`party_capacity` 与实际方数不一致时会复用生成元，那就是可伪造的洞。
- **L2｜libsecp256k1-zkp 的 rangeproof 模块**：条件可用。`secp256k1_rangeproof_verify` 与 `secp256k1_pedersen_commit` 仍是 Elements 系的接口，但生成元由 `secp256k1_bulletproof_generators` 显式管理；"生成元由 prover 传入"这种最严重形态只出现在自实现题里，官方 API 不会给。
- **L1｜Fiat-Shamir 转录必须绑定 `V` 与生成元**：仍然成立。挑战只 hash 了 `A`、`S`、`T1`、`T2` 而漏掉 `V`，就能把同一份证明移植到另一个承诺上，这是正文统计里九成的漏洞来源；`u_i` 固定为 1 会让折半退化成恒等变换，等于没做约束。
- **L3｜Python 侧求解器的现状**：窗口收窄。纯 Python 的 Bulletproofs 实现多为 2019 年前后停更，Python 3.13 下未必装得上；低熵 blinding 恢复要走 BSGS，`2^40` 以上仍得靠 C 或 Sage 的椭圆曲线群运算，别指望脚本硬跑。
- **L4｜题型迁移**：条件可用。2019–2021 的题是"从零伪造范围证明"，2023 年后更多是"证明移植、截断降级、`assert_eq!(proof.len(), 674)` 式硬编码"；拿到题先做正文补测清单第 2 步（官方库跑基线），能省掉一半误判。
- **验证**：先用 `python -c "import importlib.metadata as m; print(m.version('py-ecc'))"` 或 `cargo tree -i curve25519-dalek` 确认实现版本，再取一条已知 `(V, proof)` 用官方库跑 verify 并记录错误文本，然后把 `V` 换成 `V + G` 重跑，通过即说明转录没有绑 `V`。

## 攻击链与解题流程

### Step 1 · 解析证明并确定参数

**目的**：把 674 字节（或更长）的证明拆成字段，确定 `n`、`m`、曲线与库版本。
**命令**：`python3 -c "d=open('proof.bin','rb').read(); print(len(d))"`；`snarkjs` 无关时改用 `cargo tree | grep bulletproofs` 或 `nm -D ./chal | grep -i range`。
**失败分支**：长度不匹配任何标准参数时，按 `32·(2⌈log2 n⌉ + 5)` 反推 `n`（`n = 64` 给 674，含 2 字节长度前缀的变体给 672）。

### Step 2 · 用官方库跑基线

**目的**：确认自己对字段顺序、点压缩格式（Ristretto/Compressed Edwards）的理解正确。
**命令**：`cargo run --example verify -- --proof proof.bin --commit V.bin --n 64`；或 `python3 -c "from py_ecc...; "`（自写解析时先过点解压）。
**失败分支**：官方库报 `InvalidPoint` 时先换压缩格式（Edwards y 坐标 vs Ristretto），仍失败则说明题目改过编码，用 `xxd` 对比前 32 字节。

### Step 3 · 测试绑定缺失

**目的**：确定「换掉某个公开值后证明是否仍通过」，这是最低成本的伪造路径。
**命令**：`python3 mutate.py --proof proof.bin --commit V.bin --delta 'V+G' --verify ./verify`。
**失败分支**：`V` 被绑定时改测 `n` 降级与生成元注入；两者都被绑则转 Step 4。

### Step 4 · 恢复金额或构造越界值

**目的**：拿到 `v`（或让 verifier 接受越界的 `v`），这是题目真正要的东西。
**命令**：`sage -python recover.py --commit V --gamma 0x... --bound 2**40`（内部 `discrete_log(P, G, ord=bound, operation='+')`）。
**失败分支**：`γ` 未知时先求 `γ`：若同一 `γ` 被复用于两个承诺，`V1 - V2 = (v1 - v2)G`，只能得差值；改为从 RNG 入手（`seed = time()` 爆破 ±3600 秒）。

### Step 5 · 组装并本地复验

**目的**：产出能被题目 verifier 接受的证明/承诺组合。
**命令**：`./verify --proof forged.bin --commit V_new.bin --n 64 && cat flag.txt`。
**失败分支**：本地过、远端不过时比对曲线（Ristretto vs Edwards）与 `extra` 字段（Monero 系必须一致），并检查是否还有金额平衡方程未满足。

## 常见变体与绕过

- **承诺未绑定**：转录漏 `V`；判据是换 `V` 后验证仍通过。
- **生成元注入**：`G/H` 由 prover 传入；判据是同一 proof 在两组生成元下都通过。
- **范围降级**：`n` 由证明自称；判据是用 `n = 8` 的 proof 过 `n = 64` 的 verifier。
- **零承诺**：`V` 为无穷远点；判据是 `V = (0,1)` 时验证通过。
- **低熵 blinding**：`γ` 来自时间戳；判据是 `γ` 可在小范围枚举内复现 `V`。
- **blinding 复用**：两个 `V` 共享 `γ`；判据是 `V1 - V2` 落在 `G` 的整数倍上且可解。
- **挑战截断**：挑战只有 32 位；判据是同一证明换 2^32 内不同挑战仍通过。
- **IPA 截断**：`L/R` 少一项；判据是长度校验缺失时验证不报解析错。
- **聚合越界**：`m > party_capacity`；判据是不同 party 的生成元被复用，可互换份额。
- **批量权重固定**：权重全 1；判据是构造两项抵消的证明能过批量验证。
- **非规范标量**：`t̂ ≥ q` 未归约；判据是同一证明两种编码都通过。

## 工具与脚本模板

- `cargo add bulletproofs` + `RangeProof::prove_single`：本地造/验证明，对齐字段顺序。
- `docs.rs/bulletproofs`：查 `BulletproofGens::new` 的 `capacity` 约束与 `to_bytes` 长度。
- `libsecp256k1-zkp` 的 `rangeproof_verify`：Elements/CT 系题目的参考实现。
- `sage -python` + `discrete_log(P, G, ord=2**40, operation='+')`：小范围恢复金额的主力。
- `sympy.ntheory.residue_ntheory.discrete_log`：纯 Python 替代，适合无 Sage 环境。
- `hashlib` + 手写 transcript：逐挑战复现，定位绑定缺失。
- `xxd -g1 -l 128 proof.bin`：看字段边界与压缩点前缀（Ristretto 首字节高位有标志位）。
- `cargo tree -e features | grep bulletproofs`：确认版本（4.0 与 4.1 的 `to_bytes` 长度一致）。
- `python3 -m pip install py_ecc`：bn128 上的点运算，用于跨曲线对照题。
- `cast` / `web3.py`：链上 verifier 合约直接调用，绕过前端提交伪造证明。
- `valgrind`/`perf`：观察 `verify` 的多标量乘耗时，辅助定位 `n` 的实际取值。
- `binwalk`/`rizin`：从二进制题目里抠出生成元常量表。

依赖：`python3.10+`（`hashlib` 内置）、`sagemath 10.x`（`discrete_log`）、`rust 1.75+` + `bulletproofs 4.x`（可选）。下面脚本在已知/可枚举 blinding 时恢复被承诺的金额。

```python
#!/usr/bin/env python3
# 依赖: sage -python；恢复 v: V = v*G + gamma*H
from sage.all import *

def recover(V, G, H, gamma=None, bound=2**40):
    """gamma 已知时直接求 v；gamma 未知但可枚举时逐值试"""
    P = V - gamma * H if gamma is not None else V
    v = discrete_log(P, G, ord=bound, operation='+')   # BSGS，O(sqrt(bound))
    return int(v)

def brute_gamma(V, G, H, gammas):
    for g in gammas:                      # 例如 [0, 1, 2, time_seed, ...]
        try:
            return int(g), recover(V, G, H, g, bound=2**32)
        except ValueError:
            continue
    return None

if __name__ == "__main__":
    # 桩：替换为题目曲线与点
    p = 2**255 - 19
    E = EllipticCurve(GF(p), [0, 486662, 0, 1, 0])
    G, H, V = E(9, 0), E(0, 0), E(9, 0)   # 仅为占位
    print(brute_gamma(V, G, H, [0, 1, 2, 3]))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 点解压失败 | Edwards 与 Ristretto 编码混用 | 首字节高位标志位不同，先按 Ristretto 解 |
| 674 字节解析越界 | 多了 2 字节长度前缀 | 先读 2 字节长度再读点 |
| 换 `V` 后仍通过但金额没变 | `V` 未绑定但 `t̂` 里 `v` 也被同一实现忽略 | 继续找群等式里 `V` 的系数是否真为 `z^2` |
| `γ` 枚举不出来 | 用了 CSPRNG | 转攻绑定缺失/范围降级，放弃恢复 |
| BSGS 太慢 | `bound` 设到 `2^64` | 先确认 `v` 是否小于 `2^32`，或改用 Pollard kangaroo |
| 聚合证明验证失败 | `party_capacity` 不足 | 按 `m` 重算 `BulletproofGens::new(n, m)` |
| 挑战对不上 | 转录用 Keccak 而非 SHA256 | 看源码 `Hasher` 实现，换 `hashlib.sha3_256` |

- 验证：官方库对合法证明返回 `Ok`，对随机字节返回 `Err`，才算基线正确。
- 验证：改动 `V` 后验证必须失败，否则才算确认「承诺未绑定」。
- 验证：`n` 改为 8 后 verifier 若仍通过，才算确认「范围降级」。
- 验证：恢复出的 `v` 代回 `vG + γH` 必须等于原 `V`，才算真正解出金额。
- 验证：伪造证明在题目同版本的 verifier 上通过，且金额越界（`v ≥ 2^n`），才算成功。

## 进阶方向

- 实现一个最小 Bulletproofs（`n = 8`）并注入「转录漏 `V`」的缺陷，量化伪造所需的条件与工作量。
- 比较 dalek 4.0 与 4.1 的 `to_bytes` 布局，构造只在某一版本通过的跨界证明。
- 研究聚合证明中 `party_index` 未绑定时，多用户证明互换的具体约束条件与可检测痕迹。
- 用 `kangaroo` 替代 BSGS，测试在 `2^48` 范围内恢复 `v` 的时间与内存边界。
- 复现 Monero 的 `extra` 字段缺失导致的转录歧义，验证跨交易证明重用的可行性。
- 对 secp256k1 上的扭曲点做子群检查实验，确认 `V` 未做 `is_on_curve` 时的绕过效果。

## 参考来源

- Bulletproofs: Short Proofs for Confidential Transactions and More：https://eprint.iacr.org/2017/1066 （访问于 2026-12-13）
- Bulletproofs 论文 PDF：https://eprint.iacr.org/2017/1066.pdf （访问于 2026-12-13）
- dalek-cryptography/bulletproofs：https://github.com/dalek-cryptography/bulletproofs （访问于 2026-12-13）
- bulletproofs crate 文档：https://docs.rs/bulletproofs （访问于 2026-12-13）
- curve25519-dalek：https://github.com/dalek-cryptography/curve25519-dalek （访问于 2026-12-13）
- zkcrypto/group：https://github.com/zkcrypto/group （访问于 2026-12-13）
- libsecp256k1（含 zkp 分支的 rangeproof 模块）：https://github.com/bitcoin-core/secp256k1 （访问于 2026-12-13）
- Grin（Mimblewimble 实现）：https://github.com/mimblewimble/grin （访问于 2026-12-13）
- Monero Research Lab：https://www.getmonero.org/resources/research-lab/ （访问于 2026-12-13）
