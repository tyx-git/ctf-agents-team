---
title: "CTF Crypto - BLS 聚合签名与 rogue-key"
categories: ["crypto"]
topics:
  - "配对与 BLS 验证方程"
  - "聚合签名与 rogue-key 攻击"
  - "proof of possession 与消息增强"
  - "hash-to-curve 与域分离"
  - "子群校验与退化情形"
  - "实现差异与 CTF 套路"
signals:
  - "签名长度 48 字节（G1 压缩）或 96 字节（G2 压缩）"
  - "代码出现 e(pk, H(m)) == e(G, sig) 形式的配对验证"
  - "公钥或签名被 aggregate / combine / sum 聚合"
  - "曲线为 BLS12-381 或 BN254，标量域阶约 2^255"
  - "出现 hash_to_curve / hash_to_field / expand_message_xmd / DST 关键字"
  - "验证前没有做子群检查（r*P == O）"
  - "同一消息由多方签名后聚合验证"
  - "签名者可被任意第三方构造，但验证依然通过（rogue-key 特征）"
load_when: "题目出现 BLS 签名、聚合签名或多签验证，且未检查 PoP/子群/消息绑定时加载本文"
---

# CTF Crypto - BLS 聚合签名与 rogue-key

> **适用版本**：draft-irtf-cfrg-bls-signature-05、RFC 9380（hash-to-curve）、py_ecc 5.x–7.x、zkcrypto/bls12_381、blst 0.3.x、noble-curves 1.x
> **最后更新**：2026-12-13
> **覆盖**：BLS 三方程、聚合与 rogue-key、PoP 与消息增强、hash-to-curve 与 DST、子群/无穷远点校验、实现差异
> **参考**：Boneh–Lynn–Shacham 2001、Boneh–Gentry–Lynn–Shacham 2003、RFC 9380、BLS 签名草案、py_ecc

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

**判据（看到 X 说明 Y）**

1. 看到签名是 48 字节（`G1`）或 96 字节（`G2`）的压缩点，说明是配对友好曲线上的 BLS，而不是 ECDSA（64–72 字节 DER）。
2. 看到验证式写成 `e(pk, H(m)) == e(G, sig)` 或 `e(sig, G) == e(H(m), pk)`，说明是 BLS 基本方案；等式两边的群顺序决定实现是否写反。
3. 看到 `aggregate_pk = sum(pk_i)`、`aggregate_sig = sum(sig_i)`，说明存在聚合签名，**同一消息聚合时 rogue-key 立刻可用**。
4. 看到曲线参数里出现 `BLS12-381`、`BN254`、`bls12_381`、`G1/G2/GT`，说明配对可用，标量域阶 `r ≈ 2^255`。
5. 看到 `hash_to_curve`、`hash_to_field`、`expand_message_xmd`、`DST`，说明消息到点的映射是标准流程，漏洞更可能出在绑定与校验而不是哈希。
6. 看到反序列化后没有 `r*P == O` 或 `is_in_subgroup`，说明子群校验缺失，可以塞进小阶/不在主子群的点。
7. 看到代码接受 `pk = O` 或 `sig = O`（无穷远点），说明 `e(O, Q) = 1` 会让验证无条件通过，这是最廉价的一个洞。
8. 看到「多个公钥加起来验证一条消息」，且没有 PoP、没有消息增强、没有唯一性检查，说明 rogue-key 是预期解法。
9. 看到 `verify(agg_pk, m, agg_sig)` 但 `m` 没有和 `pk` 列表绑定，说明可以把别人的签名挪到自己的公钥上（消息/公钥绑定缺失）。
10. 看到题目自己实现了一个「小曲线 + 配对」的教学版 BLS，说明 `GT` 里的 DLP 可能直接可解，先算 `#GT` 的分解。
11. 看到 `verify` 只做一次 `pairing` 比较就返回布尔，说明子群、无穷远、消息绑定三处大概率都没查，按 Step 2 逐项试。
12. 看到 `H(m)` 的输出是 32 字节标量而不是 96 字节 `G2` 点，说明映射实现写错，签名与消息退化成线性关系。

**决策（看到 X → 下一步做什么）**

- 有聚合、同一条消息、无 PoP → 直接构造 rogue key，别去碰哈希。
- 有 PoP 但 PoP 验证的是 `e(pk, H(pk))` → 检查 `pk` 是否被绑定进消息，未绑定则 PoP 可被重放/替换。
- 子群校验缺失 → 先试 `pk = O, sig = O`，再看能否用小阶点做「验证通过但与消息无关」。
- 消息哈希直接 `int(hashlib.sha256(m)) % p` 而不是 hash-to-curve → 说明点可能不在曲线上，转无效曲线/小群路线。
- 曲线是 BLS12-381 且 `r` 正常 → 放弃在 `GT` 里解 DLP，专注协议层的绑定缺陷。
- 曲线是自造的小配对（`p` 64 位以内）→ 先在 `GT` 里做 DLP 恢复 `sk`，比协议攻击快。
- 验签代码里 `G` 与 `H(m)` 的群搞反 → 先用标准测试向量确认实现对，再谈攻击。
- 看到标量域阶 `r` 小于 2^80 → 直接对 `GT` 做 `discrete_log` 恢复 `sk`，比任何协议攻击都快。

**补测清单（按序执行，命中即止）**

1. 签名/公钥的字节长度是否为 48/96？命中 → 确认 BLS12-381 的两个群。
2. 验证式是否只比较配对值、没有任何其它检查？命中 → 试无穷远点。
3. 是否有 PoP 或消息增强？没有 → rogue-key。
4. 反序列化是否做子群检查？没有 → 小阶点/无效点。
5. 哈希到点是否用 RFC 9380 的 `hash_to_curve`？不是 → 检查点是否真在曲线上。
6. 标量域阶 `r` 是否小于 2^80？是 → 直接解 DLP 恢复私钥。

## 核心知识点

### BLS 的三个方程

- 密钥生成：`sk ← Z_r`，`pk = [sk]G1`（48 字节压缩），签名 `σ = [sk]H(m)`（`H(m) ∈ G2`，96 字节）。
- 验证方程：`e(pk, H(m)) == e(G1, σ)`，其中 `e: G1 × G2 → GT` 是非退化双线性配对。
- 双线性是全部安全性的来源：`e([a]P, [b]Q) = e(P, Q)^{ab}`，所以 `e([sk]G1, H(m)) = e(G1, [sk]H(m))`。
- 签名的唯一性：对固定 `(sk, m)`，`σ` 是唯一的（`GT` 里没有随机性），因此 BLS 签名天然是确定性的、不可延展的。
- 群的选择可以互换：`pk ∈ G2`、`σ ∈ G1` 也是合法变体（以太坊共识层用 `pk ∈ G1`、`σ ∈ G2`，因为 `G1` 更短）。
- BLS12-381 的参数：`r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`（255 位素数），`G1` 压缩 48 字节、`G2` 压缩 96 字节。
- 压缩点首字节的最高位是压缩标志，次高位是 `y` 的奇偶/符号位；反序列化必须先剥标志位再解 `y`。
- 验证时若 `H(m)` 落在 `G1` 而 `σ` 在 `G2`，方程要写成 `e(H(m), pk) == e(σ, G2)`，群顺序写反会恒为假。
- 配对值在 `GT ⊂ F_{p^12}`，比较时用 `FQ12` 元素相等，不要序列化成字节再比（不同实现的规范形式不同）。
- `GT` 是 `F_{p^12}` 中阶为 `r` 的子群，单个元素 576 字节；`GT` 乘法比 `G1`/`G2` 贵一个数量级以上，批量验证要先在线性组合上合并，最后只算两次配对。
- 配对本身发现不了「`σ` 不在 `G2` 主子群」：只要点还在曲线上，`e(G1, σ)` 照样算得出来，所以子群检查必须发生在解压/反序列化阶段。
- 压缩点的标志位在首字节最高三位：`0x80` 压缩、`0x40` 无穷远、`0x20` 为 `y` 的排序位；解析前先 `& 0x1f` 取有效位，否则 `x` 会带上标志位变成非法点。

### 聚合签名与 rogue-key 攻击

- 同一消息聚合：`σ_agg = Σ σ_i`，`pk_agg = Σ pk_i`，验证 `e(pk_agg, H(m)) == e(G1, σ_agg)`。
- rogue-key 攻击：攻击者先看到诚实方公钥 `pk_1`，再注册 `pk_2 = [a]G1 - pk_1`（`a` 自选）。
- 于是 `pk_1 + pk_2 = [a]G1`，攻击者单独持有 `a`，可以对**任意消息**生成「聚合签名」并通过验证，完全不需要诚实方参与。
- 关键点：`pk_2` 是一个格式合法、能通过单点校验的公钥；攻击者当然不知道 `pk_2` 对应的私钥（那需要求离散对数），但他不需要。
- 攻击成立的两个条件：**同一消息**聚合 + **没有** PoP/消息增强/公钥去重。
- 不同消息聚合（BN06 的方案）在 plain public-key 模型下已被证明安全，不需要 PoP；这就是为什么「不同消息」的实现不该被这条打穿。
- 若实现把 `pk_agg` 缓存或跨会话复用，攻击窗口更大：一次 rogue 注册可以反复伪造。
- BN06 的边界要记清：不同消息聚合不需要 PoP，但「同一条消息只出现一次」仍必须检查，否则聚合就退化回同消息模式，rogue-key 立刻复活。
- 去重若按字节比较，同一公钥的两种压缩写法（`y` 的排序位不同但点等价）可能绕过；必须按点等价类去重，而不是按 48/96 字节串。
- 防御的核心不是「检查公钥在曲线上」，而是让每个参与者证明自己知道对应的私钥（PoP），否则公钥就是可以随便构造的代数对象。

### proof of possession 与消息增强

- PoP：注册时要求提交 `pop = [sk]H(pk)`，验证 `e(pk, H(pk)) == e(G1, pop)`；这样 `pk_2 = [a]G1 - pk_1` 就没法通过，因为攻击者不知道 `pk_2` 的私钥。
- 消息增强（augmentation）：签名对象改成 `pk ‖ m`，即 `σ = [sk]H(pk ‖ m)`；聚合时每条签名都绑定自己的公钥，rogue 构造失效。
- 两种防御不等价：PoP 在注册时一次性验证，augmentation 在每次签名时绑定；混用要注意 `H` 的输入编码必须可无歧义解析。
- 拼接歧义：`pk ‖ m` 若没有长度前缀，`(pk=0x01, m=0x23)` 与 `(pk=0x0123, m=空)` 可能哈希到同一点，用固定长度编码即可消除。
- PoP 本身也有坑：若 PoP 的 `H(pk)` 用了和签名不同的 DST，验签端可能接受跨协议的重放。
- 去重：`pk_agg` 里若允许同一公钥出现两次，攻击者可以放大自己公钥的权重（`2*pk_2`），在某些阈值场景里凑出多数。
- 阈值 BLS（如 drand、以太坊验证者）必须同时要 PoP 与消息绑定，否则一个恶意参与者就能伪造整个聚合。
- 阈值场景下更精确的说法：`t` 个签名者聚合时，PoP 保证「只能由知道各自私钥的人构造聚合公钥」；少了它，`t-1` 个恶意参与者加上 1 个诚实公钥就能越权代表全体。
- 检查清单：注册是否有 PoP？签名是否绑定 `pk`？聚合是否检查公钥唯一？消息编码是否无歧义？

### hash-to-curve 与域分离

- RFC 9380 定义 `hash_to_field` + `map_to_curve` + `clear_cofactor` 三段式；BLS12-381 的套件是 `BLS12381G1_XMD:SHA-256_SSWU_RO_` 与 `BLS12381G2_XMD:SHA-256_SSWU_RO_`。
- `expand_message_xmd` 用 SHA-256 生成 `L` 字节的伪随机串，再模 `p` 得到两个域元素，最后 `map_to_curve`（SSWU）映射到曲线。
- `RO` 表示随机预言机模式（两个域元素 + 相加），`NU` 表示 non-uniform（单元素、更快但安全性假设更弱）。
- DST（domain separation tag）是必须的：不同协议必须用不同 DST，否则跨协议签名可重放；BLS 草案的 ciphersuite ID 例如 `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`、`..._POP_`、`..._AUG_`。
- 后缀 `NUL_` / `POP_` / `AUG_` 对应基本方案、PoP 方案、消息增强方案，选错后缀等于换了一套协议。
- `clear_cofactor` 是 `hash_to_curve` 的最后一步：BLS12-381 的 `G1` cofactor 为 `0x396c8c005555e1568c00aaab0000aaab`，`G2` 的 cofactor 更大，不清 cofactor 会落到小子群里。
- 若题目把 `H(m)` 实现成 `int(sha256(m)) % p` 再 `lift_x`，点可能不在曲线上（一半概率），实现要么失败要么悄悄换 `b` —— 这直接变成无效曲线攻击。
- 域分离还包括「签名对象」的域：同一把密钥不能同时用于签名和加密，`DST` 里要写清用途。
- `expand_message_xmd` 的输出长度 `len_in_bytes` 由 `L = ceil((2 * ceil(log2(p)) + 128) / 8)` 决定，实现里硬编码错长度会直接对不上 RFC 9380 附录 J 的测试向量。
- 以太坊共识层把 `domain` 与 `message` 组成 `SigningRoot` 后再签，等价于在应用层做一次域分离；审计时不能只看 BLS 库，还要看这一层。
- `map_to_curve` 用 SSWU：先把域元素映射到与 `E` 同构的曲线 `E'`，再用同源映射回到 `E`；所以「自己写 `lift_x(sha256(m))` 近似」永远对不上标准测试向量。

### 子群校验与退化情形

- `G1`/`G2` 的阶是 `r * cofactor`，反序列化后的点必须验证 `[r]P == O`，否则它可能在小子群里。
- 无穷远点 `O` 是最简单的退化：`e(O, Q) = 1 = e(P, O)`，于是 `pk = O, σ = O` 对任意消息都验证通过。
- 小阶点：`G1` 的 cofactor 是 3 的倍数关系（`cofactor = 3 * 11^2 * 10177 * 859267 * 52437899` 的乘积结构），小阶点可枚举，能用它构造「验证通过但与 `m` 无关」的签名。
- 不在曲线上的点：若反序列化只解 `x`、不检查 `y² = x³ + 4`，攻击者可以给出任意 `x`，签到「另一条曲线」上。
- 批量验证时若用随机线性组合 `Σ γ^i (…)`，任何一项退化都会被随机系数掩盖，反而更难查；先逐条验，再批量。
- 验证方还必须检查 `sig != O` 与 `pk != O`，只做子群检查不够，因为 `O` 在主子群里。
- 以太坊共识层的实现（`blst`、`py_ecc`）在反序列化时默认做子群检查，但「从字节恢复点」的第三方库未必。
- 若题目给的是「压缩点 + 自写解压」，重点看解压后有没有 `if not is_infinity and not in_subgroup: reject`。
- `G1` 的 cofactor 为 `h1 = 3 * 11^2 * 10177 * 859267 * 52437899`（即 `0x396c8c005555e1568c00aaab0000aaab`）；`[h1]P` 会把任意曲线点压进主子群，因此「先清 cofactor 再验签」不能替代「拒绝非子群点」。
- 子群检查要在解压后立刻做，而不是等配对算完再查：小阶点只要参与了双线性运算，就已经可能让验证式在小子群里恒成立。
- `G2` 的 cofactor 比 `G1` 大得多（约 2^508），手写子群检查一律用 `[r]P == O` 最省事，别试图把 cofactor 硬编码进代码。

### 实现差异与 CTF 常见套路

- `py_ecc` 的 `G2ProofOfPossession` 类默认走 PoP 方案（签名对象含 `pk`），而 `py_ecc.bls.G2Basic` 是基本方案；选错类等于换协议。
- `blst` 的 `blst_p1_uncompress` 只做解压，子群检查要另外调 `blst_p1_in_g1`。
- `noble-curves` 的 `bls12_381` 默认做子群检查，但 `Point.fromHex` 与 `fromAffine` 的行为不同，前者会校验。
- zkcrypto 的 `bls12_381` crate 里 `G1Affine::from_compressed` 会返回 `CtOption`，`is_some()` 为假说明点非法。
- 自研「小配对」是 CTF 常见形态：`p` 只有 32–64 位，`GT` 的阶可分解，直接用 `discrete_log` 在 `GT` 里恢复 `sk`。
- 另一种常见形态：验证式写对但 `H(m)` 用 `m` 的哈希直接当标量（`σ = [sk] * hash(m)` 而非 `[sk]H(m)` 到点），此时签名与消息是线性关系，可用两组签名解方程。
- 还有一种：聚合时对签名做**异或**而不是群加，导致 `σ_agg` 与 `pk_agg` 失去双线性关系，验证恒真或恒假。
- 另有一种：`hash_to_curve` 忘了 `clear_cofactor`，`H(m)` 落到 `G2` 的小子群，`[r]H(m) == O`，此时签名对 `m` 的依赖被极大削弱。
- 以太坊生态用 `py_ecc` 生成测试向量、`blst` 做生产实现，跨实现一致性本身就是这类题最常见的一道「隐藏校验」。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（BLS 三方程与双线性是否仍成立）｜L2 实现/库层（py_ecc、blst、zkcrypto/bls12_381、noble-curves 的校验强度）｜L3 工具/环境层（曲线参数、压缩点格式、域分离）｜L4 题型/出题层（还是不是"同消息聚合加无 PoP"）；L1 几乎不动，L2 里"默认做不做子群检查"才是胜负手。
- **L1｜BLS 验证方程与双线性**：仍然成立。`e(pk, H(m)) == e(G1, σ)` 与 `e([a]P, [b]Q) = e(P, Q)^{ab}` 是 2001、2003 两篇论文的代数性质；标准化层面草案 `draft-irtf-cfrg-bls-signature-05` 之后一直没转 RFC，所以判据只能落在具体库的 ciphersuite 常量上。
- **L1｜hash-to-curve 与域分离**：窗口收窄。RFC 9380（2023-08）统一了 `expand_message_xmd`、`hash_to_field` 与 DST 的用法；2023 年前的题常写 `int(hashlib.sha256(m).hexdigest(), 16) % p`（点根本不在曲线上），按 RFC 9380 实现的服务端不会再给这个口子。
- **L1｜同一消息聚合与 rogue-key 的边界**：仍然成立。同消息聚合且没有 PoP 时，`pk_2 = [a]G1 - pk_1` 依旧能伪造聚合签名；BN06 证明的是"不同消息聚合不需要 PoP"，这条边界没变，Ethereum 共识层用 BLS12-381 加 PoP 正是因为它按同消息聚合处理。
- **L2｜blst 0.3.x 的 `key_validate`**：条件可用。blst 0.3.13（2024）的 `PublicKey::key_validate` 默认做子群与无穷远点检查，塞小阶点的路子直接失败；但 `Signature` 一侧要显式调用校验，"只验配对不验点"的实现仍然中招。
- **L2｜py_ecc 7.x 的校验缺口**：仍然成立。`py_ecc` 把压缩点解压与子群检查分成两步，CTF 脚本里不写 `r*P == O` 就等于没查；正文"验证前没有做子群检查"的判据对 `py_ecc` 6.x–7.x 都成立，换成 blst 就不成立。
- **L3｜压缩点标志位**：条件可用。48/96 字节压缩点首字节最高三位 `0x80`、`0x40`、`0x20` 的约定未变，但 `noble-curves` 1.x（2024）与 blst 0.3.x 对非法点解压直接抛错，"改标志位让它解成等价点"的窗口收窄；只有老实现（`py_ecc` 5.x 一带）才可能放行。
- **L3｜曲线参数与群阶**：仍然成立。BLS12-381 的 `r` 仍是 255 位素数，`GT ⊂ F_{p^12}` 里解 DLP 不现实；正文"标量域阶 `r < 2^80` 就直接对 `GT` 做离散对数"的判据仍是最快的分流，先算 `r.bit_length()` 再选路线。
- **L4｜题型迁移**：条件可用。2018–2021 的 BLS 题以"从零实现 rogue-key"为主，2023 年后更多变成"PoP 绑定缺失、消息与公钥未绑定"的协议审计；正文 Triage 的十二条判据里第 3、8、9 条仍然最常命中。
- **验证**：`python -c "import py_ecc; print(py_ecc.__version__)"` 确认版本，再用同一组 `(pk, m, σ)` 分别跑 `py_ecc.bls.verify` 与 blst 的 verify，然后给 `σ` 加一个不在主子群的点看两边是否都拒绝，只有 blst 拒绝就说明本文的子群判据只对后者成立。

## 攻击链与解题流程

### Step 1：认出方案与群的位置

**目的**：确定 `pk`、`σ`、`H(m)` 各在 `G1` 还是 `G2`，以及用的是基本/PoP/增强哪种 ciphersuite。
**命令**：

```python
from py_ecc.bls import G2ProofOfPossession as bls_pop
from py_ecc.bls import G2Basic
print(len(bls_pop.SkToPk(sk)))        # 48，说明 pk 在 G1
print(len(bls_pop.Sign(sk, b"m")))    # 96，说明 σ 在 G2
print(bls_pop.DST)                   # 看 ciphersuite ID 后缀 NUL_/POP_/AUG_
```

**失败分支**：长度是 48/48 → `σ` 在 `G1`（`G1ProofOfPossession` 类），验证式要换成 `e(H(m), pk) == e(σ, G2)`；长度是 96/96 且 `GT` 元素 576 字节 → 可能是 BN254 的变体，先确认曲线参数；`DST` 为空或自造 → 说明是教学实现，转 Step 2 直接找绑定缺陷。

### Step 2：检查验证式的每一处校验

**目的**：把「配对相等」之外的所有检查列出来，缺口就是攻击面。
**命令**：

```python
  # 逐项确认：子群、无穷远、消息绑定、pk 去重
assert sig != G2_inf and pk != G1_inf          # 是否真的写了
assert multiply(sig, r) == G2_inf              # 子群检查
assert e(pk, H(m)) == e(G1, sig)               # 主方程
```

**失败分支**：`sig == O` 直接通过 → 伪造 `(pk=O, σ=O)`，收工；子群检查缺失但主方程仍要成立 → 用小阶 `pk` 让 `e(pk, H(m))` 落在小子群里，再枚举 `σ`（`r` 很小时可行）；消息未绑定 → 把别人的 `σ` 挪到自己的 `pk` 上，需要解一个标量关系 `σ' = (a/b)σ`。

### Step 3：判定聚合模式

**目的**：区分「同一消息聚合」「不同消息聚合」「阈值聚合」，三者攻击面完全不同。
**命令**：

```python
  # 同一消息: e(sum(pk_i), H(m)) == e(G1, sum(sig_i))
  # 不同消息: prod(e(pk_i, H(m_i))) == e(G1, sum(sig_i))
print(len(msgs), len(pks), agg_verify(agg_pk, msgs[0], agg_sig))
```

**失败分支**：不同消息聚合 → rogue-key 不成立（BN06 已证安全），改查消息编码歧义与公钥去重；阈值聚合 → 先看阈值 `t` 与参与者数 `n`，若 `t` 小且无 PoP，构造 `t` 个恶意公钥即可；聚合公钥被缓存 → 找缓存 key 是否含消息。

### Step 4：构造 rogue key 或退化点

**目的**：在不掌握诚实方私钥的前提下，造出一个能通过验证的 `(pk, σ)`。
**命令**：

```python
a = randrange(1, r)
rogue_pk = add(multiply(G1, a), multiply(honest_pk, r - 1))   # a*G1 - pk1
forged_sig = sign_with_scalar(a, msg)                         # 用 a 签
assert agg_verify(add(honest_pk, rogue_pk), msg, forged_sig)
```

**失败分支**：注册接口要求 PoP → 改走消息增强缺口，或找 PoP 的 `H(pk)` 是否用了可预测的 DST；`pk` 被要求「未注册过」→ 用 `pk_2 = [a]G1 - pk_1` 的新 `a` 重新造，公钥每次都不同但都合法；聚合前有去重但没排序 → 看是否能通过大小写/压缩标志位造出「字节不同、点相同」的重复公钥。

### Step 5：验证并提取 flag

**目的**：确认伪造的签名被目标验证器接受，再把结果转成 flag。
**命令**：

```python
assert verify(agg_pk, msg, forged_sig)
print(flag if server_accepts else "换 a 重试")
```

**失败分支**：本地通过、远端失败 → 远端可能用了不同的 `DST` 或不同的 `H`，先用一条诚实签名对齐参数；远端返回「签名格式错误」→ 检查压缩标志位与 `y` 的符号位；远端返回「公钥非法」→ 说明有子群检查，回到 Step 2 找别的缺口。

## 常见变体与绕过

- **同消息聚合无 PoP**：最标准的 rogue-key；判据是 `verify(sum(pk), m, sum(sig))` 且注册接口不收 PoP。
- **PoP 存在但 DST 错误**：PoP 用 `H(pk)` 的 DST 与签名不同；判据是两处 `DST` 常量不一致，可跨协议重放。
- **消息增强缺长度前缀**：`pk ‖ m` 可歧义解析；判据是两条不同 `(pk, m)` 拼出同样字节串，哈希相同。
- **无穷远点**：`pk = O` 或 `σ = O`；判据是验证函数没有 `is_infinity` 检查，`e(O, H(m)) == 1`。
- **小阶公钥**：`pk` 落在 `G1` 的小子群；判据是 `[r]pk != O` 但 `[cofactor]pk == O`，验证式在小子群里恒成立。
- **不在曲线上的点**：反序列化只解 `x`；判据是 `y² != x³ + 4` 仍被接受，可转到无效曲线。
- **哈希当标量**：`σ = [sk * H(m)]G1` 而不是 `[sk]H(m)`；判据是两条签名满足线性关系 `σ_1/σ_2 = H(m_1)/H(m_2)`。
- **聚合用异或**：`σ_agg = σ_1 ⊕ σ_2`；判据是聚合结果不是群元素（长度对但解压失败），验证多半恒真。
- **`GT` 里 DLP 可解**：自造小曲线，`r` 小于 2^64；判据是 `factor(r)` 全小素数，直接 `discrete_log` 恢复 `sk`。
- **批量验证的随机系数复用**：`γ` 固定而非每次随机；判据是代码里 `gamma` 是常量，可构造「单项抵消」的伪造。
- **压缩标志位未清**：解压时把首字节整个当 `x`；判据是同一个点有两种字节表示，可绕过公钥去重。
- **域分离缺失**：同一密钥同时用于 PoP 与签名；判据是 `H(pk)` 与 `H(m)` 的 `DST` 相同，PoP 可被当签名重放。

## 工具与脚本模板

1. `py_ecc.bls.G2ProofOfPossession`：PoP 方案的参考实现，`Sign`/`Verify`/`Aggregate` 都有。
2. `py_ecc.bls.G2Basic`：基本方案，用来对拍「有没有绑定 `pk`」。
3. `py_ecc.optimized_bls12_381`：底层 `G1`、`G2`、`pairing`、`add`、`multiply`，手搓 rogue key 用。
4. `py_ecc.bls.g2_primitives.pubkey_to_G1` / `G1_to_pubkey`：压缩字节与群元素互转。
5. `zkcrypto/bls12_381`（Rust）：`G1Affine::from_compressed` 自带子群检查，可作行为参照。
6. `supranational/blst`：`blst_p1_uncompress` + `blst_p1_in_g1`，生产级实现的行为基准。
7. `noble-curves`（JS）：`bls12_381.G1.ProjectivePoint.fromHex` 的校验行为对照。
8. `hash_to_curve` 测试向量：RFC 9380 附录 J 的 BLS12381G1/G2 向量，验证实现是否正确。
9. `bls_signature` 草案的 ciphersuite ID 表：确认 `NUL_`/`POP_`/`AUG_` 后缀选对。
10. `pairing(pk, H(m)) == pairing(G1, sig)`：手写验证，排查群顺序。
11. `multiply(P, r) == INF`：子群检查的一行实现。
12. `factor(r)`：小曲线场景先看 `r` 是否可分解，决定要不要解 DLP。
13. `sha256(pk + m)`：复现「没有 hash-to-curve」的退化实现。
14. `long_to_bytes` / `bytes_to_long`：flag 与标量互转。
15. `py_ecc.bls.G2ProofOfPossession.Aggregate`：多签名聚合的参考行为，观察它如何拼 `DST` 与消息。
16. `pairing(G1, sig) * pairing(pk, H(m)) ** -1 == 1`：把等式改写成「乘积为 1」，调试配对与批量验证时更直观。

```python
  # rogue_key.py —— 依赖: py_ecc（pip install py_ecc）
from py_ecc.bls.g2_primitives import G1_to_pubkey, pubkey_to_G1
from py_ecc.optimized_bls12_381 import G1, add, multiply, curve_order as r

def forge_rogue_pubkey(honest_pk_bytes, a):
    """构造 pk2，使 pk1 + pk2 = [a]G1；a 由攻击者任意选取"""
    pk1 = pubkey_to_G1(honest_pk_bytes)
    neg_pk1 = multiply(pk1, r - 1)              # -pk1
    rogue = add(multiply(G1, a), neg_pk1)       # a*G1 - pk1
    return G1_to_pubkey(rogue), add(pk1, rogue)

def verify_aggregate(pk_agg, msg_point, sig, pairing):
    """主方程: e(pk_agg, H(m)) == e(G1, sig)"""
    return pairing(pk_agg, msg_point) == pairing(G1, sig)

  # 用法:
  # rogue_bytes, pk_agg = forge_rogue_pubkey(honest_pk_bytes, a)
  # 用 a 作为私钥对任意 msg 签名，得到 sig；pk1 + rogue_bytes 的聚合公钥即可验证通过
  # assert verify_aggregate(pk_agg, hash_to_G2(msg), sig, pairing)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地验证通过、远端拒绝 | 两边的 `DST`/ciphersuite 不同 | 用同一条诚实签名对齐 `DST` 与 `H`，再改数据 |
| `pairing` 比较恒为假 | `G1`/`G2` 顺序写反，或点不在正确群 | 用 RFC 9380 测试向量确认实现，再对齐方程 |
| rogue key 造出来但验证失败 | 聚合是「不同消息」模式，BN06 下本来安全 | 先确认消息是否同一条，不同消息改查编码歧义 |
| `pk` 解压报错 | 压缩标志位没剥，或 `y` 不在曲线上 | 首字节 `& 0x1f` 取标志，用库函数解压而不是手写 |
| 小阶点提交后验证仍失败 | 实现做了子群检查 | 改用 `O` 或消息绑定缺口，别再堆点 |
| 聚合签名长度对但解压失败 | 实现用异或而不是群加 | 反推聚合逻辑，转「线性关系」攻击 |
| `GT` 里 `discrete_log` 跑不动 | 用了标准 BLS12-381，`r` 是 255 位素数 | 放弃 DLP 路线，专注协议层 |
| PoP 通过但聚合仍被拒 | PoP 与聚合用了不同 `DST` | 统一 ciphersuite ID，或找 `H(pk)` 可预测的缺口 |

验证：

1. 伪造的聚合签名必须在**目标验证器**上通过，本地 `pairing` 相等只是必要条件。
2. rogue 构造后要验证 `pk_1 + pk_2 == [a]G1`，这是攻击成立的核心等式，不成立说明标量算错。
3. 子群检查的判据是 `[r]P == O` 且 `P != O`，两个条件都要满足才算「点在主子群里」。
4. `hash_to_curve` 的输出必须与 RFC 9380 测试向量逐字节一致，才算实现正确。
5. 无穷远点攻击要确认验证器确实接受 `O`（而不是在解压阶段就拒绝）。
6. 最终 flag 必须由远端返回，本地推演只能作为路线依据。

## 进阶方向

1. 自己实现一个最小 BLS：在 `y² = x³ + 4` 的 BLS12-381 `G1` 上做 `hash_to_curve` + 配对，逐字节对齐 `py_ecc`，彻底搞清三方程的群位置。
2. PoP 的形式化：写出「有 PoP 但 `H(pk)` 的 DST 可预测」时，攻击者如何用一次诚实 PoP 重放到另一协议，给出具体字节。
3. 消息增强的编码歧义：构造两条不同 `(pk, m)` 拼出同一字节串的例子，量化「长度前缀」到底挡住了什么。
4. 批量验证的随机性：实现固定 `γ` 与随机 `γ` 两版，构造一个只在固定 `γ` 下成立的伪造，测出成功率。
5. 阈值 BLS 的 rogue 变体：在 `t-of-n` 场景下，用 `t` 个恶意公钥 + 1 个诚实公钥构造聚合，研究 `t` 的边界。
6. 自造小配对曲线：取 64 位 `p` 的配对友好曲线，测 `GT` 里 `discrete_log` 的实际耗时，给出「多小才可解」的经验阈值。
7. 压缩点格式的边界：对 `G1`/`G2` 各造 10 个非法压缩串（标志位组合、非曲线 `y`、小阶点），记录 `blst`、`zkcrypto`、`noble` 的接受矩阵。
8. 聚合器的内存安全：在一个接受「重复公钥」的聚合器上，用同一 `pk` 重复 `k` 次把权重放大到 `k`，测出阈值被突破的最小 `k`。

## 参考来源

- Boneh, Lynn, Shacham, Short Signatures from the Weil Pairing, ASIACRYPT 2001（BLS 原始论文，按题名检索）（访问于 2026-12-13）
- Boneh, Gentry, Lynn, Shacham, Aggregate and Verifiably Encrypted Signatures from Bilinear Maps, EUROCRYPT 2003（聚合与 rogue-key 的源头，按题名检索）（访问于 2026-12-13）
- RFC 9380: Hashing to Elliptic Curves（`hash_to_curve`、`expand_message_xmd`、BLS12-381 套件与测试向量）— https://www.rfc-editor.org/rfc/rfc9380 （访问于 2026-12-13）
- IRTF CFRG: BLS Signatures 草案（ciphersuite ID、PoP/AUG 方案定义）— https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/ （访问于 2026-12-13）
- ethereum/consensus-specs（共识层 BLS 的 `Sign`/`Verify`/`Aggregate` 规范与测试向量）— https://github.com/ethereum/consensus-specs （访问于 2026-12-13）
- ethereum/py_ecc（`G2ProofOfPossession`、`G2Basic`、底层配对实现）— https://github.com/ethereum/py_ecc （访问于 2026-12-13）
- zkcrypto/bls12_381（Rust 实现，`from_compressed` 的子群检查行为）— https://github.com/zkcrypto/bls12_381 （访问于 2026-12-13）
- supranational/blst（生产级 C 实现，`blst_p1_in_g1` 等校验接口）— https://github.com/supranational/blst （访问于 2026-12-13）
- paulmillr/noble-curves（JS 实现，`fromHex` 的校验行为对照）— https://github.com/paulmillr/noble-curves （访问于 2026-12-13）
