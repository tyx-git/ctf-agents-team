---
title: CTF Crypto - Schnorr/EdDSA 签名：nonce、绑定与密钥替换
categories:
  - crypto
topics:
  - Schnorr 签名与 Fiat-Shamir
  - Ed25519/EdDSA 参数
  - nonce 复用与偏置
  - 隐藏数问题与格
  - 密钥替换与 rogue key
  - 余因子与签名延展性
  - MuSig 多签
signals:
  - Schnorr / Ed25519 / EdDSA
  - s = r + e*x 形式
  - R||S 64 字节
  - BIP-340 tagged hash
  - nonce / k 复用
  - clamp / cofactor
  - 验签接口
load_when: 题目给出 Schnorr/Ed25519 签名与公钥、签名 oracle 或验证脚本，需要伪造签名、恢复私钥或绕过验证。
---

# CTF Crypto - Schnorr/EdDSA 签名：nonce、绑定与密钥替换

> **适用版本**: Python 3.8+, PyNaCl 1.5+, SageMath 9.x+（格片段标注"需实测"）
> **最后更新**: 2026-11-29
> **覆盖**: Schnorr 协议与 Fiat-Shamir、Ed25519 参数与编码、nonce 复用/偏置与 HNP、密钥替换、rogue key、余因子与延展性、MuSig
> **参考**: RFC 8032 (EdDSA)、RFC 8235 (Schnorr NIZK)、ed25519.cr.yp.to、Taming the many EdDSAs

目录
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**第一信号**
- 签名长度 64 字节（`R||S`，各 32 字节），或给两个大整数 `(r, s)`；曲线参数出现 `2^255-19`、`L = 2^252 + 27742317777372353535851937790883648493`、`secp256k1` 的 `p = 2^256-2^32-977`。
- 代码含 `sha512`、`clamp`、`scalarmult`、`encode_point`、`H(R||A||M)`、`tagged_hash`。
- 题目提供签名 oracle，或同一条消息被多次签名；签名的 `R` 有重复/近似。
- 场景是"登录协议""多签/聚合签名""盲签""验签服务"，目标是伪造管理员签名或让验签通过。
- 依赖库：`nacl.signing`、`ed25519-dalek`、`libsodium`、Python `ecdsa`。

**5 分钟检查清单**
```python
sig = bytes.fromhex('...'); R, S = sig[:32], sig[32:]
L = 2**252 + 27742317777372353535851937790883648493
print(len(sig), int.from_bytes(S, 'little') < L)
# Ed25519 压缩点：最高位是 x 的符号位
print(hex(int.from_bytes(R, 'little') & ((1 << 255) - 1)))
```
```bash
grep -nE "hashlib|nonce|H\(|curve|L =|scalar|sign" chal.py
grep -rnE "from_bytes|power|inverse|randrange|randint" *.py | head -30
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 两个签名 `R` 相同 | nonce 复用 | `a=(s1-s2)/(e1-e2)` 直接解私钥 |
| `R` 不同但 `s` 与 `e` 线性相关 | nonce 偏置 | HNP + 格约简 |
| 验签只算 `sG == R + eP`，`e` 由消息决定 | 弱 Fiat-Shamir | 选择 `R,s` 构造伪造 |
| 验签可接受 `S + L` | 未检查 `S<L` | 签名延展 |
| 公钥允许低阶/单位元点 | cofactor 未检查 | 伪造/绕过 |
| 签名后 `A` 未参与哈希 | 密钥替换 | DSKS 构造新公钥 |
| 多签聚合直接 `P=P1+P2` 不绑定 | rogue key | 抵消受害公钥 |
| 只取 `R.x` 丢弃 y 奇偶 | BIP-340 语义 | 奇偶调整后验签 |

## 核心知识点

### 1. Schnorr 协议与 Fiat-Shamir

三遍协议：证明者选 `r←Z_L`，承诺 `R=rG`；验证者给挑战 `c`；证明者回 `s=r+c·x`。验证方检查 `sG = R + c·P`（`P=xG`）。完备性来自 `sG=(r+cx)G=R+cP`；可靠性来自两次不同挑战可解出 `x`。

Fiat-Shamir 把 `c` 换成哈希：`e=H(R||m||P)`、`s=r+e·x`。**必须把 `R`（以及 `P`）绑进哈希**；若 `e=H(m)` 而不含 `R`，攻击者可先选 `e`，再取任意 `s` 反解 `R=sG-eP`，从而对任意消息伪造——这是"弱 Fiat-Shamir"的经典破法。

### 2. Ed25519 参数、clamp 与编码

| 参数 | 值 |
| --- | --- |
| 域 `p` | `2^255-19` |
| 群阶 `L` | `2^252 + 27742317777372353535851937790883648493` |
| 余因子 | `8` |
| 基點 `B` | `y=4/5` 对应点 |
| 哈希 | SHA-512 |

密钥生成：`h=SHA512(seed)`，`a = clamp(h[0:32])`，clamp 为 `k[0]&=248; k[31]&=127; k[31]|=64`（清低 3 位、清最高位、置次高位），`A=aB`，前缀 `prefix=h[32:]`。

签名：`r=SHA512(prefix||M) mod L`，`R=rB`，`S=(r+SHA512(R||A||M)·a) mod L`。签名确定性、不需要随机数——这正是"nonce 复用题"在 Ed25519 上少见、在 Schnorr/ECDSA 上常见的原因。

验证：`[8]S·B = [8]R + [8]H(R||A||M)·A`（RFC 8032 的 cofactor 乘法版本）；也有实现用 `SB=R+hA` 且不乘 8，两者对合法签名等价，对恶意点不同——这就是"many EdDSAs"的兼容性裂缝。

### 3. nonce 复用与偏置：从等式到格

同一 `r` 签两条消息：`s1=r+e1·a`、`s2=r+e2·a` ⇒ `a=(s1-s2)/(e1-e2) mod L`，`r=s1-e1·a`。这条式子对 Schnorr、ECDSA、DSA 通用，只要 `e` 的定义一致。

偏置 nonce：`k_i = a + b·i` 或 `k_i` 的高位已知/低位为零，则 `s_i = k_i + e_i·x` 给出线性方程 `s_i - e_i·x ≡ k_i (mod L)`。把已知部分移到右边，未知量很小（如 8 bit），就得到 HNP（Hidden Number Problem），用格：

```text
B = [[L, 0, ..., 0, 0],
     [0, L, ..., 0, 0],
     ...
     [e_1, e_2, ..., e_n, 1/L]]
```

目标向量含 `(s_i - known_i)`，用 LLL 恢复 `x`。数据量约 `n ≈ log2(L)/bits_leaked`；128-bit 曲线、8-bit 泄露约需 32–40 条签名。

### 4. 密钥替换、rogue key 与多签

- **DSKS（Duplicate Signature Key Selection）**：给定合法签名 `(R,s)` 与消息 `m`，攻击者可声明公钥 `P' = e^{-1}(sG - R)`（`e=H(R||m)`），使同一签名在 `P'` 下也有效。凡"公钥由对方提供、签名由对方验证"的协议都可能被替换。
- **Rogue key**：多签 `P = P1 + P2` 时，攻击者选 `P2 = P2' - P1`，聚合成 `P2'`，从而单独控制聚合公钥。修复：聚合哈希 `P = H(L||P1)P1 + H(L||P2)P2`（MuSig），并绑定会话。
- **MuSig2**：两轮、支持并发会话，输出是普通 Schnorr 签名；安全性依赖 OMDL 假设（eprint 2020/1261）。

### 5. 延展、余因子与伪造边界

- **`S+L` 延展**：`S` 与 `S+L` 给出同一 `sG`，验证方若不检查 `S<L` 就会接受两个不同签名字节串（RFC 8032 §8.4 讨论）。对"签名唯一性/去重"类题可直接绕过。
- **单位元/低阶点**：若 `A` 可为 identity 或小阶点，`R=SB` 对任意 `S` 都满足 `SB=R+0`，验证通过。要求验证方检查 `A` 不属于小阶子群、`R` 是合法点。
- **无效曲线**：验证方不校验点是否在曲线上时，可把 `P` 换成另一条曲线上的点，降低离散对数难度。
- **哈希歧义**：`H(R||A||M)` 未做长度前缀时，不同 `(R,A,M)` 拼接可碰撞（RFC 8235 建议 4 字节长度前缀），用于跨上下文重放。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Schnorr 三动协议、Fiat-Shamir、EdDSA 参数与验签等式）｜L2 实现/库层（PyNaCl、libsodium、Python `ecdsa` 在严格性上的差异）｜L3 工具/环境层（Sage 的曲线模型、BIP-340 的 tagged hash、题面给的验签服务）｜L4 题型/出题层（nonce 复用题还剩多少、实现缺陷题是否成为主流）。
- **L1｜Schnorr 的 `s = r + e·x` 与提取**：仍然成立。同一 `R` 两个挑战直接解 `x = (s1-s2)/(e1-e2)` 是代数恒等式，2023 年后的题里只要服务端允许重试就还能一击必杀；判据是 `R` 是否每次新鲜，与曲线和库版本无关。
- **L1｜弱 Fiat-Shamir（`e = H(m)` 不含 `R`）**：仍然成立。先选 `e` 再取任意 `s` 反解 `R = sG - eP` 的伪造不需要任何私钥，到 2026 年仍是 Schnorr 题的第一顺位检查项；修复也简单——把 `R`、`A`、`m` 一起喂进哈希，或按 RFC 8235 的 NIZK 形式做。
- **L1｜Ed25519 的确定性 nonce**：仍然成立。RFC 8032（2017-01）用 `SHA512(prefix||M)` 派生 `r`，所以「nonce 复用」在标准 Ed25519 上几乎不出现，正文把它归到 Schnorr/ECDSA 一侧是对的；遇到 Ed25519 题先怀疑 `S<L`、子群、`A` 未绑定这些实现层问题，而不是找重复 `R`。
- **L1｜`S + L` 签名延展**：条件可用（只对自实现 verifier）。`S` 与 `S+L` 给出同一个 `sG`，RFC 8032 的验签等式本身不强制检查 `S<L`，所以「签名唯一性」类题仍可打；但主流库已收紧——PyNaCl 1.5 底下的 libsodium 会拒绝非规范 `S`（以库源码为准），这条只在题目自己写的 Python 验签里活着。
- **L1｜余因子与低阶点**：仍然成立。`[8]S·B = [8]R + [8]H(...)·A` 与不乘 8 的 `SB = R + hA` 对合法签名等价、对恶意点不同，这个「many EdDSAs」的裂缝不随版本消失；判据是 verifier 有没有做 `A` 的小阶子群检查，题目只给一串 `A` 字节时基本都没做。
- **L2｜BIP-340 的 tagged hash 与 `R.x` 编码**：仍然成立。2020-01 定稿的 BIP-340 只传 `R.x`、用 `SHA256("BIP0340/challenge"||...)` 派生挑战，Taproot（2021-11）之后这套编码成了 secp256k1 上的默认；题面给 64 字节 `R||S` 还是 32 字节 `R.x` 决定解析分支，抄错就永远验不过。
- **L2｜PyNaCl 1.5 的验签严格性**：条件可用。`nacl.signing.VerifyKey.verify` 走 libsodium，默认拒绝非规范 `S` 与非法点，做「伪造」题时它往往比题目脚本更严；反过来 `nacl.bindings.crypto_core_ed25519_is_valid_point` 可以当点校验的 oracle，用来判断题目是否漏了子群检查。
- **L3｜题面给的验签服务**：窗口收窄。2023 年后的比赛更愿意给一个带速率限制、只回 true/false 的验签接口，而不是给完整公钥和大量签名；能拿到的 oracle 从「无限次」变成「几十次」，nonce 复用类攻击要靠连接复用或并发才凑得够两个 transcript。
- **L4｜题型：nonce 复用 vs 实现缺陷**：条件可用。2016–2020 的 Schnorr/Ed25519 题以 nonce 复用和 HNP 为主，2023 年后重心移到验签实现（不查 `S<L`、不查子群、header 不进哈希、MuSig 不绑 key）；正文的 HNP 与格那节仍然可用，但要先确认题目给的是「有偏 nonce」而不是「根本没验签」。
- **L4｜MuSig 与 rogue key**：仍然成立（作为考点）。`P = P1 + P2` 不绑定的聚合仍是送分点，MuSig2 的两轮协议在 CTF 里少见但已在真实钱包落地；判据是聚合系数里有没有 `H(L||Pi)`，没有就可以直接抵消受害者的公钥。
- **验证**：`python -c "import nacl;print(nacl.__version__)"` 与 `openssl version` 确认底座，然后对题目签名跑 `int.from_bytes(S,'little') < L` 与 `[8]S·B == [8]R + [8]e·A` 两个断言；若 `S>=L` 也能通过验签，说明 verifier 漏了规范检查，正文的延展攻击仍可用。

## 攻击链与解题流程

### Step 1：识别方案与解析签名

确认是 Schnorr 还是 EdDSA：Ed25519 的 `S` 是小端 32 字节、`R` 是压缩点；Schnorr（BIP-340）只传 `R.x`（32 字节）并在验签时按奇偶恢复 `R`。确认 `e` 的哈希输入，抄下 `L` 常量。失败分支：签名是 DER（ECDSA）→ 转 `knowledge/crypto-ecc.md`。

### Step 2：收集签名并检测非随机性

```python
from collections import Counter
Rs = [s[:32] for s in sigs]
print(Counter(Rs).most_common(3))      # 完全相同即 nonce 复用
# 偏置检测：把 (s, e) 投影到 k = s - e*x 的分布上（x 未知时看 s 的低位分布）
print([int.from_bytes(s[32:], 'little') & 0xFF for s in sigs])
```

同一 `R` 出现两次即可直接解私钥；`s` 低位呈现规律（全偶、递增）提示偏置。

### Step 3：解私钥（复用）

```python
def solve_reuse(s1, e1, s2, e2, L):
    a = (s1 - s2) * pow(e1 - e2, -1, L) % L
    return a

a = solve_reuse(11, 7, 23, 13, L)       # 示例：s1=r+7a, s2=r+13a
print(a, (11 - 7 * a) % L)              # 私钥 a 与 nonce r
```

拿到 `a` 后按方案签名目标消息；若题目只要求"伪造"，也可用 `a` 直接算 `S`。

### Step 4：偏置 nonce 的格恢复（Sage，需实测）

```python
# n 条签名，每条泄露 k 的低 8 bit：k_i = s_i - e_i*x = low_i + 256*t_i
L = 2**252 + 27742317777372353535851937790883648493
B = Matrix(QQ, n + 1, n + 1)
for i in range(n):
    B[i, i] = L
    B[n, i] = e[i]
B[n, n] = QQ(1, L)
target = vector(QQ, [ (s[i] - low[i]) for i in range(n) ] + [0])
sol = B.solve_right(target)          # 或 LLL 后取短向量
print(sol[-1] * L)                    # 期望得到 x
```

前提：泄露位数与签名条数满足 `n·bits > log2(L)`，且 `e_i` 已知。失败分支：泄露 1–2 bit 时需要上百条签名，先把 oracle 调够；若 nonce 完全随机则此路不通。

### Step 5：伪造/延展并提交

- 复用/格恢复：直接签目标消息。
- 弱 FS：任选 `s`，算 `R=sG-eP`，注意 `R` 必须是合法曲线点（约一半概率，失败就换 `s`）。
- 延展：`S' = S + L`，若服务不检查 `S<L` 即通过。
- 密钥替换：按 `P' = e^{-1}(sG-R)` 生成新公钥并提交。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| BIP-340 | `e = tagged_hash("BIP0340/challenge", R.x||P.x||m)`，只发 32 字节 `R.x`；奇数 `y` 需翻转 |
| Schnorr 变体 `s=k-e*x` | 验证式变 `sG+eP=R`，解私钥时符号要跟着改 |
| Ed25519 非严格验证 | 接受 `S+L`、不查小阶点、批验证不一致 |
| MuSig/MuSig2 | 聚合键绑定 `H(L||Pi)`；并发会话 nonce 管理 |
| 阈值/盲签 | 部分签名组合、盲化因子泄漏 |
| 会话密钥 | 同一 `k` 跨会话复用，与普通复用等价 |
| 消息解析差异 | 同一签名字节，服务与库对消息的规范化不同（JSON/UTF-8） |

## 工具与脚本模板

**Ed25519 从 seed 复算（验证参数理解）**

```python
import hashlib
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
def clamp(h32):
    k = bytearray(h32)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    return int.from_bytes(k, 'little')
seed = bytes(range(32))
h = hashlib.sha512(seed).digest()
a, prefix = clamp(h[:32]), h[32:]
# 其余需 ed25519 点运算；用 PyNaCl 交叉验证
from nacl.signing import SigningKey
sk = SigningKey(seed); print(sk.verify_key.encode().hex())
```

**验签式自检**

```python
def schnorr_verify(P, R, s, e, G, n):
    # sG == R + eP
    return s * G == R + e * P       # Sage 点运算
```

**需实测**：Sage 的 `EllipticCurve` 点运算与题目实现是否同一条曲线、同一坐标约定；不同库对 `R` 的压缩编码可能差一个符号位。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| `L` 常量写错一位 | 解出的 `a` 全错 | 逐字核对 RFC 8032 的 L |
| `mod L` 与 `mod p` 混用 | 中间结果看似合理但验签失败 | 标量运算用 L，点坐标用 p |
| 小端/大端 | `S` 解析错 | Ed25519 全小端，BIP-340 用大端 |
| `R` 是 x 还是压缩点 | 验签不过 | 看实现是否补 `y` 奇偶 |
| clamp 当成普通截断 | 公钥对不上 | `k[0]&=248, k[31]&=127, k[31]|=64` |
| 忽略 cofactor | 恶意点通过 | 验证式乘 8，并检查小阶 |
| HNP 格未中心化 | LLL 出不来短向量 | 先减均值/取模居中 |
| 符号方向 | `s=r-e*x` 与 `s=r+e*x` | 由验证式反推，不可假设 |

**如何确认假设**

1. 用恢复的 `a` 复算公钥 `A=aB`，与题目公钥逐字节相等。
2. 用恢复的 `a` 对已知消息签名，`R` 与题目签名一致（Ed25519 确定性）。
3. 伪造签名必须过题目的 `verify` 函数，而不是自己写的近似版。

## 进阶方向

- ROS 攻击：Fiat-Shamir 多签在并发会话下的困难问题，与 MuSig2 的设计动机直接相关。
- 非可延展性与严格验证：对比 RFC 8032、ZIP-215、Ed25519ph/ctx 的差异。
- 阈值 Schnorr（FROST）与 DKG，CTF 里常以"部分签名聚合"出现。
- Ed448 / Ed25519 的 cofactor 处理差异，及批验证的安全边界。
- 盲 Schnorr 与匿名凭证：盲化因子复用等价于 nonce 复用。

## 参考来源

- [RFC 8032: EdDSA（Ed25519 参数、签名与验证）](https://www.rfc-editor.org/rfc/rfc8032.html) — 访问于 2026-11-29
- [RFC 8235: Schnorr Non-interactive Zero-Knowledge Proof](https://www.rfc-editor.org/rfc/rfc8235.html) — 访问于 2026-11-29
- [Ed25519 官方主页（确定性签名与安全目标）](https://ed25519.cr.yp.to/) — 访问于 2026-11-29
- [Taming the many EdDSAs (eprint 2020/1244)](https://eprint.iacr.org/2020/1244) — 访问于 2026-11-29
- [BIP-340 nonce 复用攻击推导](https://b10c.me/blog/009-schnorr-nonce-reuse-challenge/) — 访问于 2026-11-29
- [MuSig2: Simple Two-Round Schnorr Multi-Signatures (eprint 2020/1261)](https://eprint.iacr.org/2020/1261) — 访问于 2026-11-29
