---
title: CTF Crypto - MAC 伪造族
categories: ["crypto"]
topics:
  - CBC-MAC 长度扩展与定长前提
  - CMAC/OMAC 子密钥与 GF(2^128) doubling
  - GMAC/GHASH 的 H 恢复与 nonce 重用伪造
  - Poly1305 的 clamping 与一次性密钥重用
  - HMAC / KMAC 的构造性弱点与 EtM/MtE/E&M 差异
signals:
  - 服务提供 `mac(msg)` oracle 但不提供加密，或只接受定长消息
  - 两次 GMAC/GCM 输出使用相同 nonce，tag 不同，密文不同
  - 题面给出 Poly1305 的 `r`、`s` 或同密钥下的两组 `(msg, tag)`
  - 校验逻辑里是 `H(K||m)` 而不是 HMAC，且 length extension 可行
  - 附件出现 `AES-CMAC`、`OMAC`、`GMAC`、`Poly1305`、`KMAC` 字样
  - 密文与 tag 拼接顺序可疑（`encrypt-and-MAC` / `MAC-then-encrypt`）
  - 报错信息区分「padding 错」与「tag 错」（MtE 的 padding oracle）
  - 协议里 tag 长度被截断到 4–8 字节，且可重复查询
load_when: 目标是伪造/篡改认证标签（MAC/tag），或发现 nonce 重用、密钥重用、长度扩展条件时加载本文；分组模式本身与 CBC/CTR 的 oracle 攻击见 crypto-block-ciphers
---

# CTF Crypto - MAC 伪造族

> **适用版本**：Python 3.10–3.12、pycryptodome 3.19–3.21、cryptography 42–44、SageMath 10.0–10.4；算法标准 RFC 4493（CMAC）、NIST SP 800-38D（GCM/GMAC）、RFC 7539/8439（Poly1305-AES/ChaCha20-Poly1305）、NIST SP 800-185（KMAC）
> **最后更新**：2026-12-08
> **覆盖**：CBC-MAC/CMAC/GMAC/Poly1305/KMAC/HMAC 的伪造路径、nonce 与密钥重用的代数恢复、EtM/MtE/E&M 的安全性排序、可复现脚本
> **参考**：NIST SP 800-38B/38D、RFC 8439、RFC 4493、NIST SP 800-185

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

MAC 题的入口永远是「我能不能拿到一个 tag，以及这个 tag 是在什么约束下算出来的」。三种约束最有价值：**消息长度可变**（长度扩展）、**nonce/密钥复用**（代数恢复内部状态）、**只对明文认证**（配合 padding oracle）。先确认 oracle 的输入输出形状，再决定攻击族；不要一上来就猜密钥。

| 现象 | 推断 |
|---|---|
| `mac(m)` 接受任意长度，且实现是裸 CBC-MAC | 长度扩展，构造 `m ‖ (T ⊕ m')` 使 tag 等于 `E(m')` |
| oracle 只接受恰好 16 字节，但目标是 32 字节消息 | 单块 oracle + CBC-MAC 扩展，两问即可伪造 |
| 两次 GCM 加密用同一 96-bit nonce | 先解 GHASH 多项式求 `H`，再对任意消息算 tag |
| 拿到 Poly1305 的 `(m1,t1)`、`(m2,t2)`，`r` 复用 | 由 `t1-t2` 反解 `r`（带 clamping 过滤），再算 `s` |
| 校验代码写 `sha256(key + msg)[:16]` | secret-prefix MAC，长度扩展（`crypto-classic-hash`） |
| 代码里 `hmac.new(key, msg, sha256)` | HMAC 本身不可长度扩展，转去找密钥泄露或比较侧信道 |
| tag 只比较前 4 字节且无速率限制 | 截断 tag 爆破，2^32 次但可并行；先看能否降维 |
| 解密失败时区分「bad padding」与「bad mac」 | MtE + padding oracle，走 `crypto-block-ciphers` 的 oracle 链 |
| 出现 `KMAC128(K, X, L, S)` 且 `S` 可控 | 域分离字符串注入；若 `S` 被拼进输入则长度扩展仍可能 |
| 给了 `E_K(0)` 或 `L` 值 | CMAC 子密钥可现算，直接伪造任意消息 |

注意分工：**本文只讲「标签怎么伪造」**；CBC 的 padding oracle、CTR 的 nonce 重用导致明文泄露、GCM 的认证解密流程，都在 `crypto-block-ciphers`。两者会在 GCM 处重叠，本文只取「tag 侧」。

## 核心知识点

### CBC-MAC：只有定长才安全

CBC-MAC 定义：`T = E_K(...E_K(E_K(M1 ⊕ IV) ⊕ M2)... ⊕ Mn)`，标准 IV 取 0。它的安全性证明要求**所有被认证消息等长**，因为链式结构使 tag 成为「可拼接的状态」：

给定单块消息 `M1` 的 tag `T = E_K(M1)`，对任意块 `B`，有

```
MAC(M1 ‖ (T ⊕ B)) = E_K((T ⊕ B) ⊕ T) = E_K(B)
```

于是「单块限制的 oracle」可以被用来算任意两块消息的 tag：想伪造 `X ‖ Y`，先查 `T_X = MAC(X)`，再查单块 `Y ⊕ T_X` 得到 `E_K(Y ⊕ T_X)`，这正是 `MAC(X ‖ Y)`。两问完成伪造，无需密钥。

变长 CBC-MAC 还有更直接的拼接伪造：已知 `T1 = MAC(M1)`、`T2 = MAC(M2)`（等长），则 `MAC(M1 ‖ (T1 ⊕ M2)) = T2`。CTF 里常见「oracle 允许变长」+「目标是某个两段消息」的组合。

### CMAC/OMAC：子密钥堵住扩展

CMAC 用两个子密钥消除长度扩展：

```
L  = E_K(0^128)
K1 = L·x      (GF(2^128) 上乘 x，即左移一位，溢出则 xor 0x87)
K2 = L·x^2
若最后一块完整:  T = E_K(Mn ⊕ K1 ⊕ 链值)
否则先补 10*:     T = E_K((Mn ‖ 0x80…) ⊕ K2 ⊕ 链值)
```

`x` 乘法就是 GF(2^128) 的 doubling：`dbl(v) = (v << 1) ^ (0x87 if v >> 127 else 0)`，多项式为 `x^128 + x^7 + x^2 + x + 1`（0x87）。填充规则 `10*` 保证「完整块」与「带填充的短块」不会碰撞。

CTF 里 CMAC 的可攻击点通常不在算法，而在**实现**：把 `K1`/`K2` 算错（用了大端 `0x87` 方向反了）、对空消息没做特判、或把 CMAC 当 CBC-MAC 用（同样密钥同时做加密与认证，导致 `E_K` 可被 oracle 借用）。

### GMAC/GHASH：nonce 重用等于交出 H

GCM 的认证部分：`H = E_K(0^128)`，`J0 = IV ‖ 0^31 ‖ 1`（96-bit nonce），

```
S = GHASH_H(A ‖ C ‖ len(A) ‖ len(C))
T = S ⊕ E_K(J0)
```

GHASH 是 GF(2^128) 上的多项式求值：把每个 16 字节块当系数，`S = ((...(X1·H ⊕ X2)·H ⊕ ...)·H ⊕ Xn)·H`，即 `S = Σ Xi · H^(n-i+1)`。

**nonce 重用**（同一 key、同一 IV，两条不同消息）给出：

```
T1 ⊕ T2 = GHASH_H(A1,C1) ⊕ GHASH_H(A2,C2)
```

右边是 `H` 的多项式，次数 = 最大块数。解这个 GF(2^128) 上的多项式方程得到 `H`（可能有多个根，用「再取一组」或「H 必须来自 E_K(0)」过滤；实战中直接暴力验证候选）。拿到 `H` 后，任意消息的 tag 都能算——但还差 `E_K(J0)`；由 `T1 ⊕ GHASH_H(A1,C1) = E_K(J0)` 直接得到。于是**完全伪造**，包括对任意 AAD 和密文。

96-bit nonce 是标准情形；若 IV 非 96 bit，`J0 = GHASH_H(IV ‖ 0^s ‖ len(IV))`，此时 `J0` 依赖 `H`，需要先解 `H` 再算，攻击链多一步但结论不变。

### Poly1305：clamping 与一次性密钥

Poly1305 对每条消息用一次性密钥 `(r, s)`，`r` 是 128 bit 但被 clamp：

```
r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
```

即清除特定 22 个 bit（每 4 字节的最高位与最低 2 位），把 `r` 限制在小系数集合里，保证多项式乘法的安全性。计算：

```
a = ((((c1·r + c2)·r + c3)·r + ...) mod (2^130 - 5))
T = ((a + s) mod 2^128)
```

**密钥重用**（同 `r,s` 认证两条消息）给出 `T1 - T2 ≡ a1 - a2 (mod 2^128)`，而 `a1 - a2 ≡ (h1 - h2)·r (mod p)`，`p = 2^130-5`。由于 `a ∈ [0,p)`，只掌握 mod 2^128 的差，需要枚举 4 个候选：

```
d  = (T1 - T2) mod 2^128
k ∈ {d, d + 2^128, d + 2·2^128, d + 3·2^128}   # 落在 [0,p) 的那些
r_cand = (h1 - h2)^{-1} · k mod p
保留满足 clamp 的 r_cand
s = (T1 - a1) mod 2^128
```

拿到 `(r,s)` 后即可对任意消息造 tag。若题目只给「同 key 的 ChaCha20-Poly1305 两条密文」，`r,s` 由 `E_K(nonce)` 的前 32 字节派生，nonce 不同则 `r,s` 不同——这时攻击点转成 AEAD 的 nonce 重用（明文异或），不是 Poly1305 本身。

### HMAC、KMAC 与「构造性」弱点

HMAC：`H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ m))`。它**天然免疫长度扩展**，因为攻击者要扩展的是内层输入，而外层又把内层摘要整个再哈希一次，扩展内层不会得到合法外层输入。CTF 里 HMAC 出问题几乎都是：

- 密钥比 block size 短，`K' = K ‖ 0*`，无影响但可用于确认密钥长度；
- 比较用 `==` 且可测时间（侧信道，见 `misc-side-channel`）；
- 把 HMAC 的输出当加密密钥复用（cross-protocol）。

**secret-prefix MAC** `H(K ‖ m)` 才是长度扩展的经典受害者：知道 `len(K)` 后可以构造 `m ‖ pad(len(K)+len(m)) ‖ extra` 并续算。KMAC 用 cSHAKE 的域分离参数 `N="KMAC"`、`S`（customization）和 `right_encode(L)` 绑定输出长度，天然抵抗长度扩展；但若实现把用户可控的 `S` 直接拼进输入、或忽略 `L`，仍可能产生跨上下文碰撞。CTF 里 KMAC 出现频率低，见到时先确认 `S` 是否被写入 frontmatter。

### 三种组合模式的安全性排序

- **Encrypt-and-MAC**（SSH 风格，MAC 算在明文上）：MAC 泄露明文的结构信息（例如相等前缀），且不保证密文完整性；某些构造下可做选择性篡改。
- **MAC-then-Encrypt**（TLS ≤1.2 的 CBC 套件）：先 MAC 再加密，攻击者看不到 tag 但能触发 padding 错误；POODLE/Lucky13 一类的 padding oracle 把它打穿。
- **Encrypt-then-MAC**（IPsec、现代 AEAD）：先加密再对密文算 MAC，接收方**先验 tag 再解密**，天然免疫 padding oracle，是唯一推荐顺序。

CTF 判据：如果服务在解密后先检查 padding 再检查 tag，且两种错误返回不同，那就是 MtE + oracle，走 `crypto-block-ciphers`；如果先验 tag，则 oracle 不存在，转去找 nonce 重用或密钥泄露。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 算法层（CBC-MAC/CMAC/GMAC/Poly1305/HMAC 的构造性结论是否变化）｜L2 实现/库层（pycryptodome、cryptography、OpenSSL 的接口与默认值）｜L3 工具/环境层（TLS 版本、tag 长度策略、常量时间比较）｜L4 题型/出题层（MtE、nonce 重用、截断 tag 哪类还常见）；MAC 的代数性质几乎不动，组合模式与库默认值变得最快。
- **L1｜CBC-MAC 的定长前提**：仍然成立。变长裸 CBC-MAC 的拼接伪造是链式结构性质，NIST SP 800-38B 仍只对定长消息给安全证明；正文第 2 节的“两问伪造”在任何实现了裸 CBC-MAC 的 oracle 上都成立，与年份无关。
- **L1｜CMAC 的 K1/K2 子密钥**：仍然成立。RFC 4493 与 SP 800-38B 的 `L=E_K(0)`、GF(2^128) doubling（溢出 xor `0x87`）规则未变；2023 年后实际比赛的 bug 仍集中在“完整块用 K1、填充块用 K2”写反，或把大端 `0x87` 方向搞错。
- **L1｜GHASH 的 nonce 重用恢复 H**：条件可用。数学上同 key 同 nonce 的两条消息足以解出 `H` 并补齐 `E_K(J0)`，但真实 TLS 1.3（RFC 8446）记录层用 64 位序列号构造 nonce，浏览器与 OpenSSL 不会复用；只有自实现 GCM 封装才给这个机会。
- **L1｜Poly1305 的 clamp 与一次性密钥**：仍然成立。clamp 掩码 `0x0ffffffc0ffffffc0ffffffc0fffffff` 与 mod `2^130-5` 的代数关系未变，RFC 8439 仍是现行标准；同 `(r,s)` 认证两条消息即可反解 `r`，但 ChaCha20-Poly1305 的 `r,s` 由 `E_K(nonce)` 派生，nonce 不同就换密钥。
- **L2｜pycryptodome 3.20/3.21 的 MAC 接口**：仍然成立。`Crypto.Hash.CMAC.new(key, cipher=AES)`、`Crypto.Hash.Poly1305`、`AES.MODE_GCM` 在 3.19–3.21 间未变，正文脚本可直接跑；GCM 默认 `mac_len=16`，要截断 tag 得自己取 `digest()[:n]`。
- **L2｜cryptography 42–44 的 AEAD 与 CMAC**：仍然成立。`AESGCM`、`ChaCha20Poly1305`、`CMAC` 仍在 hazmat 层，2024 年的 44.x 没有改动这些类的语义；但老脚本若依赖 Blowfish/CAST5 一类已弃用算法做 MAC，升级前要按发布说明核对。
- **L3｜tag 截断策略**：窗口收窄。SP 800-38D 允许最短 32 位的 GCM tag，但 2024 年后主流库默认 128 位、多数封装也不接受短 tag；CTF 里 4 字节 tag 的题要手动截断比较，不能指望 `AESGCM.decrypt` 直接支持。
- **L3｜常量时间比较**：仍然成立。`hmac.compare_digest` 在 Python 3.13（2024-10）仍是标准做法；用 `==` 比较 tag 的脚本本地能过、远端会因时序差异偶发失败，正文的伪造脚本提交前应统一替换。
- **L4｜MAC-then-Encrypt 加 padding oracle 题**：仅历史题。真实 TLS 1.3 已全 AEAD，1.2 的 CBC 套件也被浏览器逐步禁用；CTF 仍按正文第 6 节出题，但 2023 年后更多改成 EtM 漏检、tag 截断或 nonce 重用。
- **L4｜GMAC/GCM nonce 重用题**：仍然成立。自实现封装加固定 96 位 nonce 仍是 2023–2025 的高频题，判据是两条密文 nonce 相同而 tag 不同；先按正文解 `H`，再由 `T1⊕GHASH_H(A1,C1)` 拿到 `E_K(J0)`。
- **验证**：先用 RFC 4493 的 CMAC 测试向量与 RFC 8439 的 Poly1305 向量各跑一遍，再与 `openssl mac -cipher AES-128-CBC CMAC` 用同一密钥和消息比对；三者一致说明库与环境语义未变，若 openssl 报 `MAC parameter error` 则说明该版本不支持这组参数。

## 攻击链与解题流程

### Step 1：确定 MAC 算法与 oracle 形状

> **目的**：把「能问什么」变成攻击面清单。
> **命令**：`grep -rn "hmac\|cmac\|gmac\|poly1305\|mac(" src/`；抓一次正常交互看 tag 长度（16 字节→CMAC/GMAC/Poly1305，32 字节→HMAC-SHA256）。
> **失败分支**：tag 长度非标准（如 8 字节截断）→ 先记录，可能要走截断爆破或长度扩展后截断比对。

### Step 2：测长度可变性与边界

> **目的**：区分「定长安全实现」与「变长裸 CBC-MAC」。
> **命令**：分别提交 0、1、15、16、17、32 字节消息，观察是否报错、tag 是否变化；16 字节边界最关键。
> **失败分支**：只接受 16 字节 → 记住这个约束，Step 4 的单块 oracle 攻击正需要它；全部拒绝 → oracle 可能带前缀，先摸清前缀长度。

### Step 3：判断 nonce / 密钥是否复用

> **目的**：GMAC 与 Poly1305 的重用是「直接算出密钥材料」级别的漏洞。
> **命令**：连发两次相同明文，比较密文与 tag；若密文相同说明 nonce 固定；若是 GCM，记录 `(A, C, T)` 三元组两组以上。
> **失败分支**：nonce 每次随机 → 放弃重用路线，回到长度扩展或实现 bug。

### Step 4：按算法执行对应伪造

> **目的**：用最少查询拿到目标消息的合法 tag。
> **命令**：CBC-MAC 用 `T_forge = query(single_block(Y ⊕ T_X))`；GMAC 用 Sage 解多项式求 `H`；Poly1305 用候选枚举求 `r`。
> **失败分支**：伪造出的 tag 被拒 → 检查是否还有 AAD、长度字段、或 tag 截断；GMAC 注意 `len(A)‖len(C)` 的 bit 长度编码（64-bit big-endian 各半）。

### Step 5：验证并解释器化

> **目的**：确认伪造不是巧合，并写成可复用的 exploit。
> **命令**：本地用 pycryptodome 复现同一 tag：`CMAC.new(key, ciphermod=AES)`、`modes.GCM`；对比字节级一致。
> **失败分支**：本地算不出 → 说明实现有额外变换（如 hex 编码后再 MAC、tag 再哈希），逐层剥。

### Step 6：拿 flag 后回填知识

> **目的**：记录该题的「信号 → 算法」映射，供下次秒判。
> **命令**：把 oracle 形状、nonce 行为、所需查询数写进题解；若是实现 bug（如 CMAC 子密钥算错），记录具体错法。
> **失败分支**：无。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| 变长 CBC-MAC 拼接 | oracle 接受任意长度 | `MAC(M1‖(T1⊕M2)) = T2` | 两块等长时最干净 |
| 定长 oracle 扩展 | 只收 16 字节、目标 32 字节 | 查 `MAC(X)` 再查 `MAC(Y⊕T_X)` | 两问即伪造 |
| GCM nonce 重用 | 同 key 同 IV 两次加密 | 解 `GHASH_H` 多项式求 `H`，再取 `E_K(J0)` | 需要 ≥2 组；块数越多方程次数越高 |
| GCM 短 tag | tag 截断到 32/64 bit | 直接爆破剩余位，或找 H 后离线算 | 有速率限制时先算 H |
| Poly1305 密钥重用 | 同 `(r,s)` 两组 `(m,t)` | 枚举 4 个候选 `k`，clamp 过滤求 `r` | 再算 `s`，之后任意伪造 |
| ChaCha20-Poly1305 nonce 重用 | 同 nonce 两条密文 | 明文异或泄露，且 `r,s` 相同可直接伪造 | 属 AEAD 层，见 `crypto-block-ciphers` |
| secret-prefix `H(K‖m)` | 代码用 `sha256(key+msg)` | 长度扩展，需知道 `len(K)` | 与 `crypto-classic-hash` 重叠 |
| CMAC 子密钥错误 | 实现里 `K1`/`K2` 用错或 `0x87` 方向反 | 反推实现后按错误规则计算 | 需要能本地复现 |
| KMAC 域分离缺失 | `S` 用户可控且被拼进输入 | 构造跨上下文碰撞，或伪造 `L` | 罕见，见到先读实现 |
| MtE + padding oracle | 先解密后验 tag，错误可区分 | 逐字节恢复明文再重算 MAC | 走 `crypto-block-ciphers` |
| EtM 但比较非常量时间 | tag 比较用 `==` | 逐字节计时爆破 tag | 需要低噪声网络，见 `misc-side-channel` |
| 空消息特判缺失 | `mac(b"")` 返回异常值 | 用空消息 tag 当「零状态」推导链值 | 常见于自定义 MAC |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| pycryptodome | 3.19–3.21 | `CMAC`、`modes.GCM`、`modes.OCB` 参考实现 |
| cryptography | 42–44 | `AESGCM`、`Cipher`、`hmac` 对比实现 |
| SageMath | 10.x | GF(2^128) 多项式求根、GHASH 代数恢复 |
| z3 | 4.8–4.13 | 未知量少的 tag 方程直接求解 |
| hashpumpy | 1.2 | secret-prefix MAC 的长度扩展（SHA 系列） |
| pwntools | 4.11–4.13 | oracle 交互与批量查询 |
| CyberChef | 10.x | 手工验证 CMAC/GMAC 中间值 |

Poly1305 密钥重用恢复 `r`（Sage，构造 4 个候选后 clamp 过滤）：

```python
P = (1 << 130) - 5
MASK = (1 << 128) - 1
CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff
F = GF(P)
R.<x> = PolynomialRing(F)

def coefs(msg):
    return [int.from_bytes(msg[i:i+16] + b"\x01", "little") for i in range(0, len(msg), 16)]

def recover_rs(m1, t1, m2, t2):
    c1, c2 = coefs(m1), coefs(m2)
    # h(r) = ((c0*r + c1)*r + ...)，对应多项式 Σ ci * r^(n-1-i)
    def poly(c):
        return sum(F(ci) * x**(len(c) - 1 - i) for i, ci in enumerate(c))
    d = (t1 - t2) & MASK
    for k in (d, d + (1 << 128), d + 2 * (1 << 128), d + 3 * (1 << 128)):
        if k >= P:
            continue
        roots = (poly(c1) - poly(c2) - F(k)).roots(multiplicities=False)
        for r in roots:
            ri = int(r)
            if ri & ~CLAMP & ((1 << 128) - 1):   # 不满足 clamp 的直接丢
                continue
            a1 = poly(c1)(r)
            s = (t1 - int(a1)) & MASK
            return ri, s
    return None
```

GMAC nonce 重用：由两组 `(A, C, T)` 恢复 `H` 与 `E_K(J0)`：

```python
# Sage: GF(2^128)，模多项式 x^128 + x^7 + x^2 + x + 1（系数按升幂排列）
_B.<z> = GF(2)[]
G = GF(2**128, modulus=_B([1, 1, 1, 0, 0, 0, 0, 1] + [0]*120 + [1]))
R.<H> = PolynomialRing(G)

def gi(b):                      # 16 字节 -> GF(2^128) 元素
    return G.fetch_int(int.from_bytes(b, "big"))

def words(aad, ct):
    out = [aad[i:i+16] for i in range(0, len(aad), 16)]
    out += [ct[i:i+16] for i in range(0, len(ct), 16)]
    out.append((len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big"))
    return out

def ghash_poly(aad, ct):
    ws = words(aad, ct)
    n = len(ws)
    return sum(gi(w) * H**(n - 1 - i) for i, w in enumerate(ws))

def recover_h(a1, c1, t1, a2, c2, t2):
    f = ghash_poly(a1, c1) - ghash_poly(a2, c2) - gi((t1 ^ t2).to_bytes(16, "big"))
    for h in f.roots(multiplicities=False):
        if h != 0:
            return h
    return None
```

拿到 `H` 后，任意 `(A', C')` 的 tag 为 `GHASH_H(A',C') ⊕ T1 ⊕ GHASH_H(A1,C1)`——不需要 `E_K(J0)`。

CBC-MAC 长度扩展（用 oracle 伪造两段消息）：

```python
def forge_two_block(oracle, X: bytes, Y: bytes) -> bytes:
    """oracle(block16) -> tag16，只接受恰好 16 字节；目标 MAC(X||Y)。"""
    assert len(X) == 16 and len(Y) == 16
    tx = oracle(X)
    return oracle(bytes(a ^ b for a, b in zip(Y, tx)))   # = E(Y ^ T_X) = MAC(X||Y)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 GMAC 的 `J0` 当成 nonce 本身 | 恢复出的 `E_K(J0)` 代回算不对 | `J0 = IV‖0^31‖1` 仅对 96-bit IV 成立，其他长度要 GHASH |
| GHASH 的位序反了 | 求出的 `H` 无解或根全不合法 | 用已知 key 本地跑 `AESGCM`，取出 `H=E_K(0)` 对照 |
| 长度字段用字节数而非 bit 数 | 多项式常数项错，`H` 求不出 | `len(A)*8`、`len(C)*8`，各 8 字节 big-endian |
| Poly1305 忘记 clamp 过滤 | 候选 `r` 有 4 个，选错则 `s` 也错 | 校验 `r & ~CLAMP == 0`，再代回两组 tag |
| 把 `t1-t2` 直接当 `k` | 只有 1/4 概率对 | 必须枚举 4 个候选并逐个验证 |
| CBC-MAC 用了非零 IV | 扩展公式里 `T` 偏移不对 | 先问空消息的 tag，确认 IV 是否为 0 |
| 忽略 AAD | 伪造的 tag 总差一段 | 构造时把 AAD 块放在密文块之前 |
| tag 截断后直接全等比较 | 本地算出 16 字节但线上只要 4 字节 | 比较时按服务端长度截断 |
| CMAC 空消息特判 | `mac(b"")` 结果与公式不符 | 单独测空消息，CMAC 空消息 tag 是 `E_K(K2)` 类特例，需实测 |
| 常量时间比较误判 | 计时攻击噪声大，误以为无侧信道 | 本地同机复现，统计 1000 次均值 |
| 把 HMAC 当可扩展 | 构造出的消息被拒 | HMAC 不适用长度扩展，改查密钥复用 |

## 进阶方向

- **GHASH 求根的多解问题**：块数 `n` 大时多项式有 `n` 个根，用第三组 `(A,C,T)` 交叉验证可在 O(1) 内唯一定位 `H`。
- **GCM 短 tag 的批量伪造**：拿到 `H` 后离线枚举 2^32 个候选 tag 前缀不现实，但若协议只校验 1 字节，可直接构造碰撞。
- **AEAD 的组合缺陷**：ChaCha20-Poly1305 在 nonce 重用下既泄露明文又泄露 `r`，把两条攻击链串起来可解「只给密文不给 tag」的题。
- **MAC 与加密共用密钥**：CBC-MAC + CBC 加密同密钥时的 cross-protocol 攻击（把 MAC 的中间状态当密文块用），CTF 偶见。
- **实现层 fuzzing**：用 property-based test 对比 pycryptodome 与自写实现，找子密钥/填充/端序 bug，是出题人最常埋点的地方。

## 参考来源

1. [NIST SP 800-38B: CMAC](https://csrc.nist.gov/pubs/sp/800/38/b/final) — 访问于 2026-12-08
2. [NIST SP 800-38D: GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) — 访问于 2026-12-08
3. [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439) — 访问于 2026-12-08
4. [RFC 4493: The AES-CMAC Algorithm](https://www.rfc-editor.org/rfc/rfc4493) — 访问于 2026-12-08
5. [NIST SP 800-185: SHA-3 Derived Functions (cSHAKE/KMAC)](https://csrc.nist.gov/pubs/sp/800/185/final) — 访问于 2026-12-08
6. [RFC 2104: HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104) — 访问于 2026-12-08
7. [pycryptodome documentation](https://pycryptodome.readthedocs.io/en/latest/) — 访问于 2026-12-08
8. [SageMath reference manual](https://doc.sagemath.org/html/en/reference/) — 访问于 2026-12-08
