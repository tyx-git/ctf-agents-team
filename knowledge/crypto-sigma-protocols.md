---
title: "CTF Crypto - Sigma 协议与知识证明"
categories: ["crypto"]
topics:
  - "Schnorr/Okamoto/Guillou-Quisquater 三动协议"
  - "OR 证明与布尔组合的挑战拆分"
  - "比特分解与范围证明的绑定关系"
  - "模拟器、提取器与可靠性误差"
  - "验证器实现缺陷与证明伪造"
signals:
  - "交互流程为 commitment → challenge → response 三动"
  - "验证方程形如 sG == R + eX 或 z^e == R * J^c"
  - "证明含多个 (R_i, e_i, z_i) 且要求 Σ e_i == e"
  - "服务端对同一 R 返回两个不同 e（重试或并发）"
  - "范围证明按 bit 分解，每 bit 一个 OR 证明"
  - "verifier 未做在曲线检查或子群检查"
  - "challenge 由 verifier 生成但 PRNG 种子固定"
load_when: "目标出现上述信号、需要判断 Sigma 协议能否伪造或提取 witness 时加载本文"
---

# CTF Crypto - Sigma 协议与知识证明

> **适用版本**：Schnorr（CRYPTO'89，RFC 8235 给出 NIZK 形式）、Okamoto（CRYPTO'92）、Guillou-Quisquater（CRYPTO'88）、Cramer-Damgård-Schoenmakers OR 证明（CRYPTO'94）、Bulletproofs（2017/1066）
> **最后更新**：2026-12-13
> **覆盖**：三动协议的代数结构、OR 与范围证明的构造、模拟器/提取器的互逆用法、验证器六类实现缺陷、伪造与提取脚本
> **参考**：RFC 8235、Schnorr 1989、Okamoto 1992、Cramer-Damgård-Schoenmakers 1994、Bulletproofs eprint 2017/1066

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

- 看到"先发一个群元素、再收一个标量、再发一个标量"的三次交互，先按 Sigma 协议归类，再确认语句是 DL、e-th root 还是两个 DL 相等。
- 看到验证式 `sG == R + eX`，说明是 Schnorr 族（DL 知识）；若还有 `sH == R2 + eY`，说明是 Chaum-Pedersen（相等 DL）。
- 看到 `z^e == R * J^c (mod n)` 且 `n` 是 RSA 模数，说明是 Guillou-Quisquater（e-th root 知识），注意 `e` 同时是公钥指数与挑战，容易混淆。
- 看到 `X = x1G + x2H` 且响应是 `(z1, z2)` 两个标量，说明是 Okamoto，witness 不唯一，提取器给出的是等价 witness 而非原 witness。
- 看到多个分支 `(R_i, e_i, z_i)` 且 `Σ e_i == e (mod q)`，说明是 Cramer-Damgård-Schoenmakers OR 证明；缺这个求和检查即可伪造任意分支。
- 看到范围证明对每个 bit 做 OR 证明，说明是比特分解型；必须再检查"比特承诺之和 == 数值承诺"这一步是否存在。
- 看到 verifier 直接用证明里携带的 `e` 而不重算，说明挑战未被校验，`e = 0` 即可伪造。
- 看到只比较序列化字节而不做解码后校验，说明可能存在非规范编码或曲线外点。
- 看到服务端允许"重试 challenge"或"并发同一 R"，说明承诺重用，两个 transcript 可提取私钥。
- 看到 `pow(z, e, n)` 中 `e` 来自网络且未限范围，说明 `e = 0` 让 `z^0 = 1`，等式退化为 `1 == R`。
- 看到验证只比较 `z` 的序列化字节而不解码成群元素，说明存在编码层绕过（非规范点、前导零、压缩标志位）。
- 看到同一 `R` 被两个语句或两个分支共用，说明承诺跨语境复用，可用一次承诺喂多次验证。

判读之后的决策：

- 有交互且能控制 `e` → 直接取 `e = 0` 或自选 `e`，反推 `R`，不需要 witness。
- 同一 `R` 两个 `e` → 走提取路线，解 `x = (z1 - z2)/(e1 - e2) mod q`。
- 多分支 OR → 先查 `Σ e_i` 是否被校验，再查每个分支的语句是否都进了 transcript。
- 范围证明 → 先查比特与数值的线性关系，再查 `v < 2^k` 的上界是否真的被约束。
- 验证器完整 → 转实现层（子群、无效曲线、编码），见 `crypto-small-subgroup`。
- 只有签名接口 → 注意 Schnorr 签名就是"对消息的 FS 证明"，可尝试把签名当 NIZK 重放。
- 群参数可疑（非素数阶、未清 cofactor、生成元阶不明）→ 先做点校验测试，再谈协议逻辑。

按序补测清单（命中即止）：

1. 提交 `e = 0` 与 `R = zG`，看是否通过。
2. 提交 `z + q` 或 `z + n`，看是否仍通过（响应范围检查）。
3. 把 `R` 换成无穷远点或单位元，看是否通过。
4. 并发两次请求，记录是否复用同一 `R`、是否给出不同 `e`。
5. 对 OR 证明提交 `Σ e_i != e` 的组合，看是否被拒。
6. 构造 `v >= 2^k` 的范围证明，看 verifier 是否接受。

## 核心知识点

### 1. 三动协议与三条性质

- 完备性：诚实证明者按协议执行，验证者必接受；这是唯一"必须成立"的性质。
- special soundness：存在提取器，输入同一承诺 `R` 的两个接受 transcript `(R,e1,z1)`、`(R,e2,z2)`（`e1 ≠ e2`），输出 witness。
- HVZK：存在模拟器，只输入语句 `X` 与随机 `e`，输出与真实 transcript 同分布的 `(R,e,z)`。
- 三者组合出"知识证明"：可靠性给 soundness，HVZK 给零知识，FS 编译给非交互。
- Schnorr 的群参数：`G` 为素数阶 `q` 的循环群生成元，`q` 至少 256 位；`x ← Zq`，`X = xG`。
- 承诺 `R = rG`，`r ← Zq` 必须每次新鲜；`r` 复用直接泄露 `x = (z1 - z2)/(e1 - e2)`。
- 响应 `z = r + e x mod q`，验证 `zG == R + eX`；`z` 的分布与 `r` 无关，这是零知识的来源。
- 可靠性误差为 `1/q`（`e` 均匀取 `Zq`）；交互式下一轮即 2^-252，非交互下不可重试。
- Okamoto 用两个生成元 `G, H`（`log_G H` 未知），`X = x1G + x2H`，witness 是二维的，提取器给出等价 witness。
- Chaum-Pedersen 证明 `log_G X == log_H Y`，承诺两个点、一个响应，验证两式同时成立；常用于 DVRP/VRF 的中间步骤。
- Guillou-Quisquater 在 `Z_n^*` 上证明知道 `J` 的 `e` 次根：承诺 `R = r^e mod n`，响应 `z = r * s^c mod n`，验证 `z^e == R * J^c mod n`。
- 群运算的实现细节（是否为素数阶、是否清 cofactor）决定这些等式是否真的绑定 witness。

| 协议 | 关系 | 承诺 | 响应 | 验证式 |
| --- | --- | --- | --- | --- |
| Schnorr | `X = xG` | `R = rG` | `z = r + ex` | `zG == R + eX` |
| Okamoto | `X = x1G + x2H` | `R = r1G + r2H` | `z1, z2` | `z1G + z2H == R + eX` |
| Chaum-Pedersen | `log_G X == log_H Y` | `R1 = rG, R2 = rH` | `z = r + ex` | `zG == R1 + eX` 且 `zH == R2 + eY` |
| GQ | `s^e == J (mod n)` | `R = r^e mod n` | `z = r s^c mod n` | `z^e == R J^c mod n` |
| OR（2 分支） | `X0` 或 `X1` 的 DL | `R0, R1` | `z0, z1, e0, e1` | `Σe_i == e` 且逐分支成立 |
| 比特证明 | `b ∈ {0,1}` | `R0, R1` | 同上 | `Σe_i == e`，`R_{1-b}` 由模拟器生成 |

```python
# Schnorr 的模拟器与提取器是同一组方程的两种用法
# 已知: q, G, X = xG
# 模拟器(不需要 x): 选 e, z <- Zq, 令 R = zG - eX  -> (R, e, z) 与真实 transcript 同分布
R_sim = z * G - e * X
# 提取器(需要两个 transcript): x = (z1 - z2) * inverse(e1 - e2, q) % q
x = (z1 - z2) * pow(e1 - e2, -1, q) % q
assert x * G == X
```

### 2. OR 证明与挑战拆分

- Cramer-Damgård-Schoenmakers 的核心：真实分支用真随机 `r_b` 生成 `R_b`，假分支用模拟器生成 `(R_{1-b}, e_{1-b}, z_{1-b})`。
- 挑战拆分：先算总挑战 `e = H(R0, R1, ...)`，再令 `e_b = e - e_{1-b} mod q`，真实响应 `z_b = r_b + e_b x_b`。
- 关键不变量是 `e0 + e1 ≡ e (mod q)`；verifier 必须显式校验，否则可把两个分支都做成"真实"或都做成"假"。
- 模拟器在 OR 证明里是"合法工具"：假分支的 `R` 由 `zG - eX` 反算，这在 witness 未知时也能做。
- 常见缺陷一：只校验每个分支的 `z_iG == R_i + e_iX_i`，漏掉求和检查 → 取任意 `z0, e0`，反算 `R0`，再令 `e1 = e - e0` 同理构造，两分支同时"成立"。
- 常见缺陷二：`e = H(R0)` 只哈希第一个分支 → 第二个分支的 `R1` 完全自由。
- 常见缺陷三：分支语句 `X_i` 未进入 transcript → 可把"证明我知道 X0 的私钥"改成"我知道 X0' 的私钥"。
- 常见缺陷四：允许 `e_i` 为负或超出 `[0, q)` → `Σ e_i ≡ e` 在模意义下成立但语义错误。
- OR 证明是 witness-indistinguishable，不一定是零知识；若需要 ZK 还要加模拟器可编程的承诺。
- 推广到 1-out-of-n：`Σ_{i=1}^n e_i == e`，n-1 个分支用模拟器，真实分支用 `e_b = e - Σ_{i≠b} e_i`。
- AND 组合更简单：每个语句独立证明，但挑战必须一次性绑定所有承诺，不能分轮。

```python
# 缺陷 verifier：漏掉 Σe_i == e 的检查 -> 两个分支都能"证明"
e0, z0 = 111, 222                      # 任选
R0 = z0 * G - e0 * X0                  # 反算承诺
e1 = (e - e0) % q                      # 让求和恰好成立（若 verifier 不查，可任意取）
z1 = 333
R1 = z1 * G - e1 * X1
# 若 verifier 只查逐分支等式，则这里两分支都通过，而攻击者没有任何私钥
```

### 3. 比特分解与范围证明

- 目标：证明承诺 `C = vG + rH` 中 `v ∈ [0, 2^k)`，不泄露 `v`。
- 步骤一：对每个 bit 生成承诺 `C_i = b_i G + r_i H`，并用 OR 证明 `b_i ∈ {0,1}`（`C_i` 或 `C_i - G` 的 DL 已知）。
- 步骤二：证明线性关系 `Σ 2^i C_i - C == (Σ 2^i r_i - r) H`，即证明该差值是 `H` 的已知倍数（一个以 `H` 为基的 Schnorr）。
- 缺步骤二时，攻击者可让 `b_i` 与 `v` 完全无关，范围证明对 `v` 不构成任何约束。
- 缺步骤一时，攻击者可直接取 `C_i = 2^i v G + ...`，用负数或超界值绕过上界。
- 常见缺陷：`k` 取得太小（如 8 位）而业务上限是 2^32，导致 `v` 可回绕。
- 常见缺陷：`C_i` 的盲因子 `r_i` 未参与线性关系证明，攻击者可任意调 `r_i` 让等式成立。
- 常见缺陷：`v` 为负时用 `q - |v|` 表示，若 verifier 只比较整数大小会误判。
- Bulletproofs 不用比特分解，改用内积论证；其"范围"依赖承诺绑定与 `y, z` 挑战的完整性，攻击面转到 FS 层（见 `crypto-fiat-shamir`）。
- 验证时必须检查：`k` 与业务上限一致、`Σ 2^i C_i - C` 的 DL 证明存在、每个 `C_i` 的 OR 证明的 `Σe_i == e` 成立。
- 实现上易错的是位序：`2^i` 与 `2^{k-1-i}` 混用会让 `v` 的映射错位，但仍能通过自洽验证。

### 4. 模拟器、提取器与可靠性误差

- 模拟器是"没有 witness 也能造 transcript"的算法；提取器是"两个 transcript 能造 witness"的算法，两者互为逆用。
- 攻击者视角：能控制 `e`（或让 `e` 在 `R` 之前确定）时，模拟器就是伪造器。
- 防御者视角：`e` 必须均匀随机且在 `R` 之后产生，模拟器才无法编程。
- 交互式可靠性误差 `1/|C|`；`|C| = 2` 时单轮 1/2，重试 20 轮才到 2^-20，成本极低。
- FS 编译后可靠性误差不再可重试（因为 `e` 由 transcript 决定），但代价是依赖 ROM 与绑定完整性。
- Okamoto 的提取器输出的是 `(x1', x2')` 满足 `x1'G + x2'H = X`，不保证等于原 witness；这在"witness 唯一性"要求下是安全隐患。
- GQ 的提取器需要在 `Z_n^*` 中求 `e` 次根，若 `gcd(e, φ(n)) ≠ 1` 则提取失败，说明参数选择本身影响可靠性。
- "证明我知道 `x`"与"证明 `X` 属于某语言"不同：前者需要 PoK，后者只需要 membership，混用会给出错误的安全预期。
- 在 CTF 中，"提取"往往就是解题：服务端作为证明者复用 `r`，两次响应即可解出 `x`。
- 在 CTF 中，"模拟"往往是伪造：服务端作为验证者允许客户端先给 `e`，即可用模拟器造证明。

### 5. 验证器实现缺陷

- 缺在曲线检查：外部点 `P` 未验证 `y^2 == x^3 + ax + b`，可注入无效曲线点，把 DL 降到小群（见 `crypto-small-subgroup`）。
- 缺子群检查：`P` 在曲线上但阶为小因子 `r`，攻击者用 CRT 逐位恢复私钥。
- 接受无穷远点：`X = O` 时任意 `z, R = zG` 都满足 `zG == R + eX`；`R = O` 且 `e = 0` 同样退化。
- 不校验 `e` 范围：`e = 0` 让 `R = zG` 成立；`e = q` 与 0 等价。
- 不校验 `z` 范围：`z + q` 给出同一群元素，签名可延展（malleability），可绕过"签名唯一"的去重逻辑。
- 非规范编码：同一群元素有多种序列化（压缩/非压缩、前导零、`y` 与 `-y`），verifier 只比字节会接受伪造。
- 生成元不一致：prover 用 `G`，verifier 用 `G' = cG`，等式在不该成立时成立。
- 哈希输入缺语句：`e = H(R)` 未含 `X`，可对相关公钥 `X' = X + tG` 用 `z' = z + et` 伪造。
- 把 `e` 当公钥指数（GQ）时未检查 `gcd(e, φ(n))`，导致验证方程有多解。
- 验证顺序错误：先检查业务条件再验证明，导致"先泄flag后验证"的逻辑漏洞。

### 6. 证明的可延展性与重放

- Schnorr 签名 `(R, z)` 中 `z` 加 `q` 不改变验证结果，但改变字节 → 可绕过基于签名字符串的去重。
- `(R, z)` 与 `(-R, -z + ...)` 在某些实现下等价，注意 `e` 的符号约定。
- OR 证明的 transcript 中分支顺序可交换，若 verifier 不绑定顺序，可重排后重放。
- 证明不绑定会话时，可在同一服务的不同连接间重放（认证绕过）。
- 证明不绑定消息时，Schnorr 签名可被当作"对任意消息的证明"。
- 交互式协议缺少 `session_id` 时，可做并发攻击（同一 `R` 喂两个不同 `e`），直接提取。
- 修复范式：`e = H(tag, session_id, statement, commitments, message)`，且服务端持久化 `session_id` 与已用 `R`。
- 签名/证明的字节表示不唯一（压缩点高位标志、前导零、`y` 与 `-y`）时，语义相同的两个副本会得到不同哈希，可绕过按字节去重。
- 同一公钥在多协议复用且无域分离标签时，一个协议的证明可被另一个协议当作合法输入。

### 7. 群参数与库默认值核对

- 素数阶 `q` 必须整除曲线阶；`G` 的阶必须恰为 `q`，不是曲线阶的因子即可。
- cofactor 不为 1 的曲线（Curve25519、Ed25519 的孪生曲线）必须先清 cofactor 或做子群检查，否则小阶点可用。
- `q` 的选择影响可靠性误差：`q` 小于 2^160 时，单次伪造概率已不可忽略（对离线攻击者）。
- 生成元不唯一：`G' = cG` 也是生成元，若 prover 与 verifier 各用一个，等式会"意外成立"。
- 库的默认曲线常与题面不同（`secp256k1` vs `prime256v1`），先打印 `E.order()` 与 `G.order()` 核对。
- 序列化默认压缩/非压缩：`point.hex()` 在多数库返回非压缩 65 字节，链上常用压缩 33 字节，混用即验证失败。
- 标量编码的字节序（大端/小端）必须与哈希输入一致，否则 `e` 与 `z` 对不上。
- 部分库默认对 `z` 取 `mod n` 而不报错，另一些直接拒绝，行为差异会掩盖真实漏洞。
- 验证顺序影响可利用性：先验点、再验方程、最后验业务，任一顺序颠倒都可能产生绕过。
- 测试向量：用一条官方实现生成的合法证明做基准，再逐字段替换，定位"哪一步与官方不同"。
- 参数应写进 transcript：曲线名、`q`、`G`、协议版本，缺一项就少一层绑定。
- 若题面给了 `p`、`a`、`b` 但没给 `q`，先用 `E.order().factor()` 找大素因子，`q` 往往是它。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（三动协议、special soundness、HVZK、Fiat-Shamir 编译）｜L2 实现/库层（Bulletproofs、`py_ecc`、Sage 的群运算、各 verifier 的校验项）｜L3 工具/环境层（服务端并发与限速、挑战生成用的 PRNG）｜L4 题型/出题层（手写 OR 证明还剩多少、是否换成找 verifier 缺陷）。
- **L1｜Schnorr 三动与验证式 `zG == R + eX`**：仍然成立。完备性、special soundness、HVZK 三条性质与提取器公式 `x = (z1-z2)/(e1-e2)` 都是代数结论，2023 年后没有变化；RFC 8235（2017）给出的 NIZK 形式仍是把交互式协议转非交互的标准写法。
- **L1｜弱 Fiat-Shamir**：仍然成立。`e` 不绑定 `R`（或只哈希第一个承诺）时，先选 `e` 再反解 `R` 即可伪造，这条和曲线、库版本无关；判据是 transcript 里的 `e` 由 verifier 重算，还是直接采信证明里携带的值。
- **L1｜OR 证明的 `Σe_i == e`**：仍然成立。Cramer-Damgård-Schoenmakers（1994）的挑战拆分不变量没变，漏掉求和检查就能让两个分支同时成立；2023 年后的题仍把它当第一顺位检查项，其次是每个分支的语句有没有进 transcript。
- **L1｜范围证明的比特绑定**：仍然成立。`Σ2^i·C_i - C` 必须是 `H` 的已知倍数，缺这一步时 `b_i` 与 `v` 完全脱钩；2023 年后 Bulletproofs 换成内积论证，但「承诺绑定 + 挑战完整」两个条件没有变。
- **L2｜Bulletproofs 实现的 Frozen Heart 类缺陷**：窗口收窄。2022 年公开的 Frozen Heart 问题让一批 verifier 的 FS transcript 缺了生成元与承诺，之后主流库陆续修复；今天拿到自实现 verifier 仍要逐项核对挑战里包含了哪些元素，别假设「用了 Bulletproofs 就安全」。
- **L2｜Guillou-Quisquater 的 `z^e == R·J^c mod n`**：条件可用。等式本身成立，但 `e` 同时是公钥指数与挑战，题目若让 `e` 从网络传入且不限制范围，取 `e=0` 就退化成 `1 == R`；Python 3.12（2023-10）的 `pow(z, e, n)` 三参语义未变，防御要写在范围检查上。
- **L3｜服务端的并发与限速**：窗口收窄。2023 年后的平台普遍限制连接数与重试次数，「同一 `R` 拿两个挑战」要靠在单连接里并发提交或利用服务端预生成挑战；先数清一次会话能拿到几个 `e`，再决定走提取还是走 `e=0`。
- **L3｜挑战生成用的 PRNG**：条件可用。用 `random` 而非 `secrets` 生成 `e` 时，连续几个挑战可以预测，配合 HVZK 模拟器就能离线造 transcript；Python 3.13（2024-10）的 `random` 种子行为未变，这类题只能靠读源码发现。
- **L4｜题型：手写 OR 证明 vs verifier 缺陷**：窗口收窄。2018–2021 年常见「自己实现一个 OR 证明」的题，2023 年后更多是给一个真实的 Bulletproofs/PlonK verifier 找 FS、编码或范围检查的缺陷；正文的六类 verifier 缺陷清单仍是最有效的 checklist。
- **L4｜`e=0` 与 `z+q` 快速检查**：仍然成立。提交 `e=0`、`z+q`、无穷远点这三个探针仍能在几分钟内分辨「协议逻辑错」还是「实现漏检查」，2026 年没有哪个框架会自动帮你挡；命中任一即可直接构造伪造，不必再读协议。
- **验证**：把题目的验签式抄成三行断言（`zG == R + eX`、`Σe_i == e`、`R` 与 `X` 的点校验），逐条注释掉再重放同一份 transcript，哪一条去掉后能通过就说明缺陷在那；再用 `python -c "import sys;print(sys.version)"` 确认运行版本，排除库级自动校验的干扰。

## 攻击链与解题流程

### Step 1

**目的**：判定协议族与验证方程，确认语句类型（DL / 相等 DL / e-th root / OR）。
**命令**：`grep -rn -E "verify|challenge|commit|randbelow|pow\(" --include=*.py --include=*.sage --include=*.sol .`
**失败分支**：若只有二进制，用 `strings` 找 `mod q`、`inverse`、`G` 常量；若协议在远端，先用 `nc` 手工跑一轮，记录每步字节长度（32 字节标量 vs 33/65 字节点）以推断字段。

### Step 2

**目的**：测挑战是否可控，优先尝试 `e = 0` 与自选 `e`。
**命令**：`python3 -c "print(0)" | nc target 1337`，或改客户端把 challenge 固定为 0。
**失败分支**：若 `e` 由服务端随机且不可控，改测承诺重用：并发 2 条连接，比对 `R` 是否相同；若不同，转 Step 3 的提取路线。

### Step 3

**目的**：在承诺重用时提取 witness。
**命令**：写脚本连两次，收集 `(R, e1, z1)`、`(R, e2, z2)`，`sage -c 'x=(z1-z2)/(e1-e2)'`。
**失败分支**：若服务端每次换 `R`，检查是否 `R` 由弱随机数生成（时间戳、`random` 未播种），用同种子复现 `r` 后直接算 `x = (z - r)/e`。

### Step 4

**目的**：协议层无解时，转验证器缺陷（子群、无效曲线、编码、范围）。
**命令**：`sage` 构造小阶点：`P = (n//r)*G`，提交 `R = P` 观察是否被接受。
**失败分支**：若点校验完整，检查 OR/范围证明的组合式（`Σe_i`、线性关系），用缺项伪造；仍失败则回到 Step 1 重新确认协议族。

### Step 5

**目的**：拿到 witness 或通过验证后，完成业务目标（签名伪造、提权、取 flag）。
**命令**：用提取的 `x` 本地生成合法证明：`sage -c 'R=r*G; e=H(R,X,m); z=r+e*x'`，提交。
**失败分支**：若业务还要求绑定消息/会话而证明未含，构造跨消息重放；若服务端校验 `z` 范围，注意 `z` 取 `[0,q)` 且不要加 `q`。

## 常见变体与绕过

- **挑战可控**：verifier 接受客户端给的 `e`；判据是 `e=0, R=zG` 直接返回 true。
- **承诺重用**：同一 `R` 配两个 `e`；判据是两次响应不同而 `R` 字节完全一致。
- **弱随机 `r`**：`r` 由时间戳或线性同余生成；判据是用同种子重放能得到相同 `R`。
- **OR 求和漏检**：只查逐分支等式；判据是自造 `e0+e1 != e` 仍通过。
- **OR 分支语句未绑定**：`e` 只哈希 `R_i`；判据是换掉 `X_1` 后证明仍通过。
- **范围证明缺线性关系**：只证每 bit ∈{0,1}；判据是 `v` 与 bit 承诺之和不等仍通过。
- **无穷远点/单位元**：`X = O` 或 `R = O`；判据是提交零点后任意 `z` 都通过。
- **未校验 `z` 范围**：`z + q` 仍通过；判据是同一证明的两份字节都被接受。
- **非规范点编码**：压缩与非压缩混用；判据是同一坐标的两种编码都被接受。
- **GQ 指数混用**：挑战 `c` 与公钥指数 `e` 混；判据是 `gcd(c, φ(n)) != 1` 时仍能构造通过。
- **验证顺序错误**：先发奖励后验证；判据是非法证明也能触发副作用。
- **符号约定不一致**：`z = r + ex` 与 `z = r - ex` 混用；判据是同一实现在不同版本/两端之间验证结果相反。

## 工具与脚本模板

- `sage -c '...'`：在 `Zq` 与椭圆曲线上做等式推导，`EllipticCurve(GF(p), [a,b])` 建曲线、`G.order()` 查阶。
- `pip install py_ecc`：BLS12-381 与 secp256k1 的点运算，适合快速复现验证式。
- `pip install ecdsa`：secp256k1 的签名/验签，用来对照 Schnorr 与 ECDSA 的差异。
- `pip install gmpy2`：GQ 场景下的大数模幂与求逆，比纯 Python `pow` 快一个量级。
- `pip install pwntools`：`remote()` 交互式跑多轮协议，`recvuntil` 切分字段。
- `nc target 1337`：手工跑一轮，确认字段顺序与长度。
- `pip install z3-solver`：当 `e` 部分可控或需要联立多个等式时求可行解。
- `sympy.ntheory.residue_ntheory`：求离散对数（小群）、`nthroot_mod` 求模根。
- `xxd -g1 resp.bin`：检查点编码是 33 字节压缩还是 65 字节非压缩。
- `openssl dgst -sha256 -binary`：生成 transcript 哈希，与实现对齐字节序。
- `cast call`/`forge test`：链上 verifier 的只读验证与本地复现。
- `curl -s "http://target/verify?e=0"`：HTTP 型 verifier 的参数注入测试。
- `pip install pycryptodome`：无 Sage 环境下做模幂、求逆与哈希字节对齐。

```python
# sigma_toolkit.py —— Schnorr 伪造/提取二合一
# 依赖：无（纯整数运算）；点运算用 py_ecc 或 Sage 替换 mul/add
def schnorr_forge_given_e(e, z, G, X, mul, add, neg):
    """e 可控时反推承诺：R = zG - eX"""
    return add(mul(z, G), neg(mul(e, X)))

def schnorr_extract(z1, e1, z2, e2, q):
    """同一 R 的两个 transcript -> 提取 x"""
    return (z1 - z2) * pow(e1 - e2, -1, q) % q

def or_verify(e, branches, q):
    """branches: [(R_i, e_i, z_i, X_i)]，返回是否通过"""
    if sum(b[1] for b in branches) % q != e % q:
        return False                      # 这一行缺失就是 OR 证明的伪造点
    return all(mul(b[2], G) == add(b[0], mul(b[1], b[3])) for b in branches)

if __name__ == "__main__":
    q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    print("extracted x =", schnorr_extract(11, 5, 29, 9, q))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `e=0` 时证明通过 | verifier 不校验挑战范围 | 显式检查 `0 < e < q`，并拒绝退化承诺 |
| 同一 `R` 两次响应不同却都通过 | 承诺未一次性使用 | 服务端记录已用 `R`，或强制 `session_id` |
| OR 证明两分支都"真" | 漏 `Σe_i == e` | 求和检查必须在逐分支检查之前 |
| 范围证明对任意 `v` 通过 | 缺比特与数值的线性关系 | 增加 `Σ2^i C_i - C` 的 DL 证明 |
| 换公钥仍通过 | `e` 未绑定语句 | `e = H(tag, X, R, m, ctx)` |
| `z + q` 仍通过 | 响应未做范围/唯一性检查 | 规范化 `z ∈ [0,q)`，签名去重按群元素而非字节 |
| 小阶点被接受 | 缺子群检查 | 检查 `order(P) == q` 或 `q*P == O` 且 `P != O` |
| 曲线外点被接受 | 缺在曲线检查 | 解码后先验 `y^2 == x^3 + ax + b` |

- 验证：`e = 0, R = zG` 被拒才算挑战校验有效。
- 验证：`z` 与 `z + q` 只有一份被接受，才算响应规范化。
- 验证：`Σe_i != e` 的 OR 组合被拒，才算求和检查存在。
- 验证：`v >= 2^k` 的范围证明被拒，才算上界真实生效。
- 验证：并发两次请求的 `R` 不同，才排除承诺重用。
- 验证：小阶点 `P = (n/r)G` 被拒，才算子群检查到位。

## 进阶方向

- Okamoto 的 witness 不唯一性对"唯一性签名"（如 VRF）的影响，构造两个等价 witness 产出不同签名。
- GQ 在 `gcd(e, φ(n)) != 1` 时的提取失败率，量化参数选择对可靠性的实际削弱。
- OR 证明的可组合性：1-out-of-n 在 n 很大时的挑战拆分偏差与实现泄漏。
- 范围证明的"无上界"变体：只证非负（`v >= 0`）在模 `q` 下是否可能。
- 批量验证（batch verification）的随机线性组合能否被恶意证明者利用，构造"部分失败但整体通过"。
- 交互式协议在并发环境下的 session 管理，参考 TLS 1.3 的 transcript 绑定方式。
- 把 Sigma 协议编译到透明证明系统（Bulletproofs/PlonK）时，挑战绑定的等价性验证。
- 批量验证的随机线性组合：能否让 `k` 个证明中恰好一个失败而整体通过。

## 参考来源

- RFC 8235, Schnorr Non-interactive Zero-Knowledge Proof，https://www.rfc-editor.org/rfc/rfc8235.html （访问于 2026-12-13）
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA)，https://www.rfc-editor.org/rfc/rfc8032 （访问于 2026-12-13）
- Bunz 等，Bulletproofs: Short Proofs for Confidential Transactions and More，https://eprint.iacr.org/2017/1066 （访问于 2026-12-13）
- Boneh, Shoup，A Graduate Course in Applied Cryptography（Sigma 协议与知识证明章节），https://toc.cryptobook.us/ （访问于 2026-12-13）
- iden3/snarkjs 仓库（Groth16/PLONK 验证实现），https://github.com/iden3/snarkjs （访问于 2026-12-13）
- zkcrypto/bellman 仓库（Rust 版 Groth16），https://github.com/zkcrypto/bellman （访问于 2026-12-13）
- py_ecc 仓库（椭圆曲线与配对运算的 Python 实现），https://github.com/ethereum/py_ecc （访问于 2026-12-13）
- SageMath 官方文档（有限域、椭圆曲线与离散对数），https://doc.sagemath.org/ （访问于 2026-12-13）
