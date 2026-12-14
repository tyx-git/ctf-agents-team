---
title: "CTF Crypto - 可验证随机函数 VRF"
categories: ["crypto"]
topics:
  - "VRF 的唯一性、伪随机性与可验证性"
  - "ECVRF 的哈希到曲线与 suite 字符串"
  - "证明生成与验证方程"
  - "域分离、nonce 与重放"
  - "与签名、PRF、MAC 的边界"
signals:
  - "协议返回 proof 与 beta（或 pi 与 hash）两个字段，proof 为 80 字节"
  - "suite 字段形如 ECVRF-EDWARDS25519-SHA512-TAI 或 ECVRF-P256-SHA256-TAI"
  - "验证代码出现 U = s*G - c*PK、V = s*H - c*Gamma 形式的等式"
  - "同一个 alpha 两次调用返回不同 proof，但 beta 完全相同"
  - "出现 hash_to_curve / try_and_increment / expand_message_xmd 函数名"
  - "抽签或选举逻辑用 hash 输出的前 N 位决定是否中签"
  - "server 提供 verify(pk, alpha, proof)，而 beta/中签结果由客户端提交"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---
# CTF Crypto - 可验证随机函数 VRF

> **适用版本**：RFC 9381（2024-02 起，取代 draft-irtf-cfrg-vrf-15）；较早实现可能停在 draft-03/draft-15，`beta` 与 cofactor 处理不同；Ed25519 suite（cofactor 8）、P-256 suite（cofactor 1）；go-algorand 自带 `crypto/vrf`，Trillian 的 VRF 接口另有实现
> **最后更新**：2026-12-13
> **覆盖**：VRF 三元性质、suite 与哈希到曲线、证明五元组与验证方程、cofactor 与域分离、确定性 nonce、与签名/PRF 的区别、实现差异
> **参考**：RFC 9381、RFC 9380、RFC 8032、cfrg/draft-irtf-cfrg-vrf、go-algorand、Trillian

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

VRF 题的特征是"随机但可验证"：服务端给 `(proof, beta)`，客户端或第三方能用公钥验证 `beta` 确实由 `alpha` 派生。CTF 里它常被包装成"抽奖""选举""可验证洗牌"。

1. 看到输出里 `proof` 与 `beta` 成对出现，且 `proof` 长度 80 字节（Ed25519）或 81 字节（P-256 压缩点）→ ECVRF。
2. 看到 `suite_string` / `suite` 字段，值为 `0x03` 或 `ECVRF-EDWARDS25519-SHA512-TAI` → RFC 9381，先确认实现对应哪个 draft。
3. 看到验证式 `U = s*B - c*PK`、`V = s*H - c*Gamma` → 标准 ECVRF 验证，攻击面在 `c` 的重算是否绑定了全部点。
4. 看到 `beta = SHA512(Gamma)` 或 `beta = H(cofactor * Gamma)` → beta 只依赖 `Gamma`，替换 `Gamma` 但不改 `c/s` 可能仍通过（若 `c` 重算漏项）。
5. 看到 `alpha` 由客户端自由提供且用于抽签 → 可"grinding"：本地枚举 `alpha` 直到中签，再提交。
6. 看到同一 `alpha` 的 `beta` 恒定但 `proof` 每次不同 → 用了随机 nonce（draft-03 风格），弱 RNG 时可恢复私钥。
7. 看到 `pk` 由用户提交且未校验在素数阶子群 → 小阶点攻击，`beta` 可预测。
8. 看到 `proof` 被截断/拼接（`Gamma||c||s` 无长度前缀）→ 解析歧义，可构造字节重排。
9. 看到"验证通过即发放奖励"且无 `alpha` 绑定到用户 → 重放同一 `proof` 给多个身份。
10. 看到 `hash_points` 的实现只哈希 `(U, V)` 而漏掉 `Gamma`、`PK` → Fiat–Shamir 挑战不完整，可伪造。

### 看到 X → 下一步做什么

| 观测 | 下一步动作 | 理由 |
| --- | --- | --- |
| `c` 未绑定 `PK` | 换 `PK` 重算 `c` | 挑战不完整即可伪造 |
| `c` 未绑定 `Gamma` | 固定 `c/s` 换 `Gamma` | beta 与 proof 脱钩 |
| cofactor 未处理 | 用 8 阶点做 `Gamma` | 小群让 `c` 可预测 |
| `alpha` 自由 | 枚举 `alpha` 找中签 | VRF 的 grinding |
| `beta` 由客户端给 | 直接提交目标 beta | 服务端未复算 |
| nonce 随机且 RNG 弱 | 收集两条同 `k` 的 proof | `s1-s2 = (c1-c2)x` |
| 无 domain separation | 跨协议重用 proof | 同一 `(PK, alpha)` 语义漂移 |

### 补测清单（按序执行，命中即止）

1. 用同一 `(pk, alpha)` 连发两次，比较 `beta` 是否一致、`proof` 是否变化。
2. 把 `proof` 里的 `Gamma` 换成 `-Gamma`（或换编码），看是否仍通过。
3. 把 `pk` 换成小阶点（Ed25519 上 `(0,1)` 是 1 阶点），看验证是否报错。
4. 改 `alpha` 一个字节，确认 `beta` 变化且无法用旧 proof 通过。
5. 检查 `c` 的重算输入：是否包含 suite、`PK`、`H`、`Gamma`、`U`、`V` 全部六项。
6. 检查 `beta` 的计算是否用了 cofactor 乘过的 `Gamma`。

## 核心知识点

### 3.1 定义与三元性质

VRF 是四元组 `(KeyGen, Evaluate, Prove, Verify)`，输入 `(SK, alpha)` 输出 `(beta, pi)`，任何人可用 `PK` 验证 `pi` 证明 `beta = F(SK, alpha)`。

- **可验证性**：`Verify(PK, alpha, beta, pi) = 1` 当且仅当 `beta` 正确。
- **唯一性（uniqueness）**：给定 `(PK, alpha)`，不存在两个不同的 `beta` 都能配上有效 `pi`。这比签名强：签名允许多个有效签名，VRF 的输出必须唯一。
- **伪随机性（pseudorandomness）**：不知道 `SK` 时，`beta` 与随机不可区分；即使攻击者能查询任意 `alpha` 的 `(beta, pi)` 也不行（自适应查询下仍成立）。
- **可信唯一性 vs 计算唯一性**：ECVRF 达到的是计算唯一性 + 可验证的伪随机性。
- VRF 输出通常再哈希成 `beta`，真正参与业务的是 `beta` 的某几位，因此**域分离**和**输出截断规则**是主要攻击面。
- VRF ≠ 签名：签名不要求唯一（Ed25519 是确定性的所以看起来唯一，但 Schnorr 随机 nonce 下不唯一）；VRF ≠ PRF：PRF 不可公开验证；VRF ≠ MAC：MAC 需要共享密钥。
- 常见组合：`VRF(SK, alpha) -> beta` 作为抽签种子，`alpha = round || user_id`；若 `round` 未绑定，可跨轮重放。

### 3.2 suite 字符串与哈希到曲线

RFC 9381 用 `suite_string` 把一个 VRF 实例固定到具体的曲线、哈希与编码：

- `ECVRF-EDWARDS25519-SHA512-TAI`：曲线 edwards25519，`q = 2^252 + 27742317777372353535851937790883648493`，cofactor 8，TAI = try-and-increment。
- `ECVRF-P256-SHA256-TAI`：NIST P-256，cofactor 1，SHA-256。
- `ECVRF-EDWARDS25519-SHA512-ELL2`：用 RFC 9380 的 `expand_message_xmd` + 简化 SWU 映射（ELL2），比 TAI 更"常量时间友好"。
- `suite_string` 必须进入**每一次**哈希：`hash_to_curve`、`hash_points`、`nonce_generation`。漏一次就有跨 suite 混淆。
- TAI 的循环上限由实现定（常见 256 次），超限要返回错误，不能静默回退到 `0`。
- `hash_to_curve` 的输入是 `(suite, PK, alpha)`；`PK` 参与哈希是 ECVRF 与普通 hash-to-curve 的关键区别，防止不同公钥下 `H` 相同。
- P-256 的 `try_and_increment` 用 `0x01 || suite || 0x00 || PK || alpha || ctr` 作为哈希输入，`ctr` 为单字节。
- 若实现用 `hash_to_curve(alpha)` 而漏掉 `PK`，两个不同公钥对同一 `alpha` 得到同一 `H`，可做跨用户伪造。

```python
# 依赖: hashlib；演示 TAI 的哈希输入拼接顺序（RFC 9381 5.4.1.1）
import hashlib

def hash_to_try_increment(suite: bytes, pk: bytes, alpha: bytes, q: int, max_ctr=256):
    for ctr in range(max_ctr):
        h = suite + b"\x01" + pk + alpha + bytes([ctr])   # 顺序敏感
        digest = hashlib.sha512(h).digest()
        y = int.from_bytes(digest, "little") % q
        if y:                      # 简化：实际要做 y^2+... 的曲线判定
            return y
    raise ValueError("TAI exceeded max_ctr")
```

- 各实现的 `ctr` 起始值与字节序不同（`little` vs `big`），跨库比对时先对齐再谈攻击。
- `ELL2` 套件要求 `expand_message_xmd` 的 `DST` 精确匹配，`DST` 写错会让两套实现产出不同 `H`。

### 3.3 证明生成：五元组

以 Ed25519 suite 为例，`SK = (x, pk_prefix)`，`PK = x*B`：

1. `H = ECVRF_hash_to_curve(suite, PK, alpha)`。
2. `Gamma = x * H`。
3. `k = ECVRF_nonce_generation(SK, h_string)`，`h_string = point_to_string(H)`；RFC 9381 用 `SHA512(SK[32:64] || h_string)` 截断到 `q`。
4. `U = k * B`，`V = k * H`。
5. `c = ECVRF_hash_points(H, Gamma, U, V)`，同时把 `PK` 与 `suite` 一起哈希。
6. `s = (k + c * x) mod q`。
7. `proof = (Gamma, c, s)`，`beta = SHA512(cofactor * Gamma)`（TAI suite 下 `cofactor=8`）。

排版陷阱：`proof` 的序列化是 `Gamma(32) || c(16) || s(32)`，`c` 只有 16 字节。

- 确定性 nonce 的好处是可复现、无 RNG 依赖；坏处是 `SK` 前缀泄漏即等价于 nonce 泄漏。
- 若实现改成随机 `k`，就必须处理 `k` 复用：两条 proof 共用 `k` 时 `s1 - s2 = (c1 - c2) * x`，直接解 `x`。
- `c` 截断到 128 位是设计选择，不影响安全性，但会影响与 `hash_points` 的比对（多字节/少字节都错）。
- `s` 必须规约到 `[0, q)`；部分实现返回 `s < 2^256` 未规约值，验证端若直接比较会拒绝合法 proof。

```python
# 依赖: 无（伪代码，用整数模拟群运算）——演示 nonce 复用如何恢复 x
# s1 = k + c1*x, s2 = k + c2*x  =>  x = (s1 - s2) / (c1 - c2) mod q
q = 2**252 + 27742317777372353535851937790883648493
s1, s2, c1, c2 = 111, 222, 7, 9
x = (s1 - s2) * pow(c1 - c2, -1, q) % q
print("recovered x =", x)   # 只要 k 相同，两条 proof 就够
```

### 3.4 验证方程与 cofactor

验证者收到 `(PK, alpha, proof)`：

1. 校验 `PK` 是合法曲线点且在素数阶子群内（对所有 suite 都必要）。
2. `H = hash_to_curve(suite, PK, alpha)`。
3. 解析 `proof = (Gamma, c, s)`，校验 `Gamma` 在曲线上、`s < q`。
4. `U = s*B - c*PK`，`V = s*H - c*Gamma`。
5. `c' = hash_points(H, Gamma, U, V)`（含 `PK` 与 `suite`）。
6. 接受当且仅当 `c' == c`。
7. `beta = SHA512(cofactor * Gamma)`。

- **cofactor 处理**：Ed25519 的 `Gamma` 可能落在 8 阶陪集里，RFC 9381 要求在计算 `beta` 与 `hash_points` 前乘 cofactor（或等价地强制 `Gamma` 在主子群）。漏做时，`Gamma` 的小阶分量不会被 `c` 约束。
- **子群校验缺失**：攻击者提交 `PK = (0, 1)`（1 阶点）时 `c*PK = O`，验证式退化为 `U = s*B`，`V = s*H - c*Gamma`，可任意构造 `Gamma` 让 `beta` 命中目标。
- **负号**：`U = s*B - c*PK` 与 `U = s*B + c*PK` 只差 `PK` 的符号；若 `PK` 被换成 `-PK`（即 `q-1` 倍），两种写法都可能通过，造成"公钥取反"攻击。
- **`Gamma` 的编码**：压缩点有 `0x02/0x03` 前缀与 `y` 坐标；未压缩点有 64 字节。混用会导致 `hash_points` 输入不同。
- **`c` 的字节序**：`hash_points` 输出取前 16 字节后的整数解释（大端），实现若用小端会与规范不符。

### 3.5 域分离、nonce 与重放

- **域分离**：`suite_string` 必须进入所有哈希。否则同一条 proof 可在两个应用间互换（如"抽奖"与"投票"共用密钥）。
- **`alpha` 绑定**：业务上 `alpha` 应含 `round || user_id || purpose`；只含 `user_id` 时，可跨轮复用同一 proof 反复中签。
- **nonce 确定性**：RFC 9381 的 nonce 由 `SK` 前缀与 `H` 派生，天然抗 RNG 故障；若实现用 `random.randrange`，则要检查是否有偏置（`% q` 的模偏置）。
- **重放**：验证方若只校验 proof 合法性、不校验 `alpha` 新鲜性，攻击者可用旧 `(alpha, proof)` 反复领奖。
- **跨身份重放**：`alpha` 不含身份时，A 的中签 proof 可给 B 用。
- **截断输出**：业务取 `beta[:2]` 决定中签时，攻击者离线枚举 `alpha` 的 `2^16` 空间即可找到中签值（grinding），这不是实现 bug 而是协议设计缺陷。
- **确定性 beta 的隐私**：`beta` 对同一 `alpha` 恒定，若 `alpha` 含敏感信息，`beta` 就是可关联标识符。

### 3.6 与签名、PRF、MAC 的边界

| 原语 | 可公开验证 | 输出唯一 | 需要共享密钥 | 典型误用 |
| --- | --- | --- | --- | --- |
| VRF | 是 | 是（计算意义） | 否 | 用 beta 当会话密钥 |
| 签名（Schnorr/EdDSA） | 是 | 否（随机 nonce 下） | 否 | 把签名当 VRF 用，输出可锻造 |
| PRF（HMAC） | 否 | 是 | 是 | 把 HMAC 输出当公开随机源 |
| MAC | 否 | 是 | 是 | 用 MAC 做抽签，无法向第三方证明 |
| 哈希承诺 | 是 | 是 | 否 | 承诺值当随机数，可被 grinding |

- "用签名代替 VRF"是常见错误：Schnorr 签名 `(R, s)` 中 `R` 随 nonce 变化，同一消息可有多个有效签名，唯一性不成立。
- "用 `H(SK || alpha)` 代替 VRF"：无法公开验证，且 `SK` 泄漏即全崩。
- VRF 的输出不可直接当密钥：`beta` 是公开的，任何看到 proof 的人都能算出。
- 多方场景要的是 **DVRF / 分布式 VRF**（阈值 VRF），单方 VRF 在密钥泄露时无审计性。

### 3.7 实现差异

| 实现 | suite / 版本 | 差异点 | 风险 |
| --- | --- | --- | --- |
| RFC 9381 参考代码 | 9381 | `beta = H(cofactor*Gamma)`、`c` 16 字节 | 基准 |
| draft-irtf-cfrg-vrf-03 | 早期 | `proof = (Gamma, c, s)` 但 `beta` 有时用 `H(Gamma)` | 与 9381 互不兼容 |
| go-algorand `crypto/vrf` | Ed25519 | 自定义 `HashToCurve`，`proof` 长度与 9381 略有差异 | 跨链验证失败 |
| Trillian VRF | P-256 | 用 `crypto/ecdsa` 点运算 | 子群校验依赖调用方 |
| libsodium（实验分支） | Ed25519 | 未合并主线，API 不稳定 | 版本漂移 |

- 跨实现比对时先对齐 `suite_string`、`beta` 的 cofactor 处理、`c` 的字节长度三件事。
- draft-03 的 `hash_points` 输入顺序与 9381 不同，proof 不能跨版本复用。
- 若题目给了 `suite` 却没给版本号，用 `proof` 长度反推：80 字节多为 9381 Ed25519。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（ECVRF 的证明与验证方程、唯一性）｜L2 实现/库层（RFC 9381、go-algorand、Trillian 的 suite 与字节格式）｜L3 工具/环境层（Ed25519 库的 API、哈希拼接与字节序）｜L4 题型/出题层（抽签/选举外壳下缺了哪一项绑定）。
- **L1｜ECVRF 的验证方程与唯一性**：仍然成立。`U = s·B - c·PK`、`V = s·H - c·Gamma`、`c' == c` 这套判定是 Schnorr 类证明的直接推论，2024 年定稿的 RFC 9381 没有改动数学部分；唯一性仍是"计算意义"上的，不等同于签名。
- **L2｜RFC 9381（2024-02）取代 draft-15**：窗口收窄。定稿后 suite 字符串、`c` 的 16 字节截断、`beta = H(cofactor·Gamma)` 都被固定，draft-03 的 proof 与 9381 不能互换；2023 年前的题若按 draft-03 出，正文"用 proof 长度反推版本"仍是第一步。
- **L2｜TAI 与 ELL2 两套 hash_to_curve**：条件可用。RFC 9380（2023-08）的 `expand_message_xmd` 加简化 SWU（ELL2）是常量时间友好的路径，TAI 的循环次数会泄漏 alpha 信息；RFC 9381 两套都收，但跨实现比对时 DST 与 ctr 起始值必须逐字节对齐。
- **L2｜go-algorand 的 `crypto/vrf`**：条件可用。它是生产级 Ed25519 VRF，但自定义了 `HashToCurve`，proof 长度与 RFC 9381 的 80 字节不完全一致；2023 年后的跨实现题若拿 Algorand 的 proof 喂给 9381 验证器，先对齐 suite 与 cofactor 处理。
- **L2｜Trillian 的 P-256 VRF**：条件可用。它用 `crypto/ecdsa` 的点运算，子群校验依赖调用方自己补；RFC 9381 的 P-256 suite 要求校验 `PK` 在素数阶子群内，这一步在 Trillian 路径上必须显式做，正文"子群未校验"的攻击面因此更常见。
- **L3｜cryptography 40.0（2023）的 `public_bytes_raw()`**：仍然成立。取 32 字节 Ed25519 公钥从 40.0 起有稳定 API，老写法 `public_bytes(Encoding.Raw, PublicFormat.Raw)` 仍可用但不推荐；正文 Step 2 的本地复现脚本按新 API 写即可，`cryptography` 43（2024）未改这一层。
- **L3｜libsodium 主线**：窗口收窄。libsodium 的 VRF 至今只在实验分支，主线 1.0.x 没有公共 `crypto_vrf` API，正文实现差异表里"未合并主线、API 不稳定"的判断在 2023 年后依然成立；要生产级 VRF 就用 go-algorand 或 CFRG 参考代码。
- **L4｜题型分布**：仍然成立。2023 年后 VRF 题的主流仍是抽签/选举外壳：alpha 可 grinding、`c` 漏绑 PK 或 Gamma、cofactor 未乘、beta 由客户端提交；RFC 9381 定稿反而让出题人更容易写"只错一项"的实现，正文 Step 3 的逐项删除法最省时间。
- **验证**：用同一 `(PK, alpha)` 连发两次，`beta` 必须逐字节相同而 `proof` 可不同；再把 `PK` 换成 `(0,1)` 这类小阶点，正规实现必须拒绝；最后改 `alpha` 一个字节，旧 proof 必须失效——三条都过才说明 suite、cofactor 与域分离都没写错。

## 攻击链与解题流程

### Step 1：识别 suite 与 proof 结构

**目的**：确定曲线、cofactor、`c` 长度与 `beta` 定义，否则后续方程全部对不上。
**命令**：
```bash
python3 - <<'PY'
import binascii
proof = bytes.fromhex("...")   # 从服务端抓到的 proof
print(len(proof), binascii.hexlify(proof[:8]))
# 80 字节 = Gamma(32)+c(16)+s(32)；81 字节多为 P-256 压缩点
PY
```
**失败分支**：长度对不上时，先试 `Gamma(32)+c(32)+s(32)=96`（draft 变体）与 `81+32+32`（未压缩点）；仍不对就搜二进制里的 `suite_string` 常量（`strings -n 8 chall | grep -i ecvrf`）。

### Step 2：本地复现 beta

**目的**：确认 `beta` 的派生方式（是否乘 cofactor、是否再哈希），建立"正确 proof 长什么样"的基线。
**命令**：
```python
# 依赖: pip install cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import hashlib
sk = Ed25519PrivateKey.generate()
pk = sk.public_key().public_bytes_raw()
print(pk.hex(), hashlib.sha512(b"demo").hexdigest()[:16])
```
**失败分支**：无法用库直接复现时，用 Sage 手工实现 edwards25519 的点加与标量乘（`EdwardsCurve`），逐步对比中间量 `H`、`Gamma`、`U`、`V`，定位哪一步与规范不同。

### Step 3：找验证式的缺口

**目的**：确认 `c` 是否绑定 `PK`、`Gamma`、`U`、`V`，`beta` 是否绑定 `Gamma`。
**命令**：
```bash
python3 -c "
import hashlib
def hp(*pts): return hashlib.sha512(b''.join(pts)).digest()[:16].hex()
print(hp(b'P','H','G','U','V'))   # 逐个去掉一项，看服务端是否仍接受
"
```
**失败分支**：服务端复算严格时，转向"公钥/Multi-sig 侧"：替换 `PK` 为 `-PK`、或提交不在子群的点；再不行就查 `alpha` 是否可枚举（grinding），这条路不依赖实现缺陷。

### Step 4：构造伪造或恢复私钥

**目的**：拿到能通过验证的 `(beta, proof)`，或直接恢复 `x` 后自签。
**命令**：
```python
# nonce 复用：两条 proof 解 x
q = 2**252 + 27742317777372353535851937790883648493
x = (s1 - s2) * pow(c1 - c2, -1, q) % q
assert (s1 - (c1 * x + k)) % q == 0     # k 需已知或用两条方程联立
```
**失败分支**：`k` 未知时用两条方程消元需要知道 `k` 的生成方式；若不可行，改走"`c` 未绑定 Gamma"路线：固定 `(c, s)`，枚举 `Gamma` 使 `beta` 命中目标（`Gamma = x*H` 不可控，但若 `c` 不含 `Gamma` 则 `beta = H(Gamma)` 可自由选）。两条都不通则回到 Step 3 找子群点。

### Step 5：重放/越权并固化 exp

**目的**：把伪造的 proof 用到业务接口上，处理 nonce/轮次绑定。
**命令**：
```bash
python3 solve.py --url http://127.0.0.1:8080/api/draw --proof "$(cat proof.hex)" --alpha "round=7&uid=victim"
```
**失败分支**：若 `alpha` 绑定了 `round`，改写 `round` 后重算 `beta` 不可行（无 `SK`），改为在**同一轮**内对多个 `uid` 复用 proof（`alpha` 不含 `uid` 时成立）；若服务端校验 `beta` 与 `uid` 的映射，则只能走 Step 4 的私钥恢复。

## 常见变体与绕过

- **`c` 漏绑 `PK`**：换公钥仍通过；判据是新 `PK` 下 `c'` 与旧 `c` 相同。
- **`c` 漏绑 `Gamma`**：`beta` 与 `proof` 脱钩；判据是替换 `Gamma` 后 `beta` 变化但验证仍返回 1。
- **`beta` 由客户端提交**：服务端不复算；判据是提交任意 64 字节 hex 都被接受。
- **cofactor 未乘**：小阶 `Gamma` 参与哈希；判据是 `8*Gamma == O` 时验证仍通过。
- **子群未校验**：`PK` 可为小阶点；判据是 `(0,1)` 作为 `PK` 不报错。
- **随机 nonce 弱**：两条 proof 的 `U` 相同；判据是 `U1 == U2` 而 `c1 != c2`。
- **`alpha` 可 grinding**：抽签概率可提升；判据是同一用户可提交任意多次 `alpha`，中签率随次数线性上升。
- **域分离缺失**：跨应用复用 proof；判据是同一 `(PK, alpha)` 在两个接口都能过验证。
- **proof 无长度前缀**：拼接歧义；判据是 `Gamma||c||s` 重排（如 `c` 前移 1 字节）仍被解析成功。
- **`s` 未规约**：合法 proof 被拒或非法 proof 被收；判据是 `s + q` 版本的 proof 行为不同。

## 工具与脚本模板

| 工具 / 命令 | 用途与关键参数 |
| --- | --- |
| `cryptography`（Python） | `Ed25519PrivateKey.public_bytes_raw()` 取 32 字节 PK，`sign/verify` 做对照 |
| `hashlib.sha512` | 复算 `beta`、`hash_points` 的输入拼接 |
| `pyca/ed25519` 参考实现 | 手工点运算，验证 `Gamma`/`U`/`V` |
| `go-algorand`（`crypto/vrf`） | 真实 VRF 实现，`vrf.Prove`/`vrf.Verify` 对照字节格式 |
| `Trillian` VRF | P-256 suite 的工业实现 |
| `cfrg/draft-irtf-cfrg-vrf` 的 `poc/` | 官方 Python 伪代码，最接近规范 |
| `sage -python` | `EdwardsCurve` 手工点乘、求 `q`、`discrete_log` |
| `xxd -g 1` | 逐字节看 proof 布局 |
| `jq` | 解析 JSON transcript，提取 `proof`/`beta`/`alpha` |
| `pwntools` | 交互式重放，`recvuntil(b"alpha=")` |
| `openssl dgst -sha512` | 独立复算 `beta`，排除库差异 |
| `base64 -d` | 处理 URL-safe base64 的 proof 字段 |

```python
# 依赖: pip install cryptography
# 最小 ECVRF（Ed25519 风格）验证骨架，用于比对服务端行为
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

SUITE = b"\x04"          # ECVRF-EDWARDS25519-SHA512-TAI 的 suite 字节
COFACTOR = 8

def beta_of(gamma_compressed: bytes) -> bytes:
    return hashlib.sha512(gamma_compressed).digest()

def hash_points(pk: bytes, h: bytes, gamma: bytes, u: bytes, v: bytes) -> bytes:
    return hashlib.sha512(SUITE + b"\x02" + pk + h + gamma + u + v).digest()[:16]

# 关键检查：把 pk 换成小阶点 (0,1) 时，正规实现必须拒绝
tiny_pk = bytes.fromhex("0100" + "00" * 30)
try:
    Ed25519PublicKey.from_public_bytes(tiny_pk)
    print("[!] 库接受了可疑公钥编码，需手工做子群校验")
except Exception as exc:
    print("[-] 拒绝:", exc)
```

- 该骨架只做"输入解析 + 哈希拼接"，点运算用库；CTF 里通常只需要定位**哪一项没进哈希**。
- 若 `beta` 与服务端差一个 cofactor，先把 `Gamma` 乘 8 再哈希，对比是否一致。
- 判定 `c` 是否含 `PK`：用两个不同 `PK` 跑同一 `alpha`，看 `c` 是否变化。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `beta` 与服务端不一致 | 少乘 cofactor，或 `Gamma` 编码用未压缩 | 先试 `8*Gamma`，再试 64 字节未压缩编码 |
| 验证常量失败 | `c` 字节序（大端/小端）或截断长度不同 | 用规范测试向量校准一次 |
| 两条 proof 的 `Gamma` 相同 | 确定性 nonce + 同一 `alpha` | 正常现象，不能用它做 nonce 复用 |
| `U` 相同但 `c` 不同 | 随机 nonce 复用（RNG 故障） | `x = (s1-s2)/(c1-c2)` |
| `PK` 换成小阶点仍过 | 缺子群校验 | 检查 `8*PK == O` 是否被拒 |
| 旧 proof 新轮次仍有效 | `alpha` 未绑定轮次 | 检查 `alpha` 组成 |
| `s` 加 `q` 后被拒 | 未做模规约 | 统一 `s % q` |

- 验证：只有当 `c' == c` 且 `beta` 与服务端逐字节相同，才算复现了 VRF。
- 验证：只有当换 `PK` 后 `c` 不变（且服务端接受），才算命中"`c` 漏绑 `PK`"。
- 验证：只有当 `8*Gamma == O` 的 proof 被接受，才算命中 cofactor 缺失。
- 验证：只有当两条 proof 的 `U` 相同且 `c` 不同、并能解出 `x`，才算命中 nonce 复用。
- 验证：只有当同一 proof 在第二个 `round` 仍被接受，才算命中重放。

## 进阶方向

1. 用 Sage 完整实现 ECVRF 并跑 RFC 9381 的测试向量，量化 TAI 与 ELL2 在失败率上的差异。
2. 实现一个缺 `PK` 绑定的 `hash_points`，构造跨用户伪造，测量所需查询次数。
3. 构造阈值 VRF（2-of-3），观察单点密钥泄露时唯一性如何退化。
4. 研究 `beta` 的截断熵：业务只取 2 字节时，grinding 的期望尝试次数与成本。
5. 对比 go-algorand 与 RFC 9381 的 proof 字节格式，整理兼容性矩阵。
6. 分析 `hash_to_curve` 的侧信道（TAI 的循环次数泄漏 `alpha` 信息），设计常量时间替代。
7. 把 VRF 与 Bulletproofs 结合做"可验证抽签"，检查输出绑定是否足够。

## 参考来源

- RFC 9381, "Verifiable Random Functions (VRFs)"：https://www.rfc-editor.org/rfc/rfc9381.html （访问于 2026-12-13）
- RFC 9380, "Hashing to Elliptic Curves"：https://www.rfc-editor.org/rfc/rfc9380.html （访问于 2026-12-13）
- RFC 8032, "Edwards-Curve Digital Signature Algorithm (EdDSA)"：https://www.rfc-editor.org/rfc/rfc8032.html （访问于 2026-12-13）
- CFRG VRF 草案仓库（含参考伪代码）：https://github.com/cfrg/draft-irtf-cfrg-vrf （访问于 2026-12-13）
- IETF Datatracker 上的 VRF 草案页：https://datatracker.ietf.org/doc/draft-irtf-cfrg-vrf/ （访问于 2026-12-13）
- go-algorand（`crypto/vrf` 生产实现）：https://github.com/algorand/go-algorand （访问于 2026-12-13）
- Google Key Transparency（VRF 用于目录承诺）：https://github.com/google/keytransparency （访问于 2026-12-13）
- libsodium（含实验性 VRF 接口）：https://github.com/jedisct1/libsodium （访问于 2026-12-13）
- Wikipedia, "Verifiable random function"：https://en.wikipedia.org/wiki/Verifiable_random_function （访问于 2026-12-13）
