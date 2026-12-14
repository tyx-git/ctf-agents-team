---
title: "CTF Crypto - GCM nonce 重用与 GHASH 伪造"
categories: ["crypto"]
topics:
  - "GHASH 有限域乘法与标签计算结构"
  - "nonce 重用恢复 H 与双明文异或"
  - "任意密文标签伪造的代数构造"
  - "96 位 nonce 特例与非 96 位 J0 派生"
  - "AES-GCM-SIV 与 nonce 派生差异"
signals:
  - "题目给出多组 (nonce, ciphertext, tag) 且 nonce 重复"
  - "源码里出现 AESGCM、GCM.encrypt、modes.GCM 等调用且 nonce 由计数器或固定值生成"
  - "tag 长度不是 16 字节（如 12 字节截断标签）"
  - "服务器返回 wrong tag / decryption failed 且可重复查询"
  - "题目提供 encryption oracle，可自选明文并要求返回 whole 密文"
  - "密文长度与明文长度相等且只多出 tag（无 padding 痕迹）"
load_when: "目标出现 AES-GCM、nonce 复用、tag 校验或可伪造认证标签的加密接口时加载本文"
---

# CTF Crypto - GCM nonce 重用与 GHASH 伪造

> **适用版本**：通用算法缺陷，与库版本弱相关；实践覆盖 OpenSSL 1.1.1–3.4、pycryptodome 3.10–3.21、Java 8–21 的 `GCMParameterSpec`
> **最后更新**：2026-12-13
> **覆盖**：GHASH 代数结构、nonce 重用恢复 H、标签伪造、J0 派生与 96 位特例、SIV 差异、截断标签
> **参考**：NIST SP 800-38D、McGrew–Viega 2004、RFC 8452、RFC 5116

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

- 看到密文长度 = 明文长度且尾部多 16 字节 → 典型 AEAD（GCM/CCM/EAX），先确认 tag 是整块还是截断。
- 看到 `nonce` 字段在多次加密中重复（哪怕只有两条）→ 直接进入 GHASH 恢复，这是最高优先级信号，< 10 行代码可解。
- 看到 `nonce = counter`、`nonce = b"\x00"*12`、`nonce = long_to_bytes(i)` → 重用几乎是必然，先抓两条同 nonce 的密文。
- 看到 `AES.new(key, AES.MODE_GCM, nonce=...)` 且 nonce 由用户输入 → 可主动构造重用，拿 oracle 反复加密同一 nonce 的不同明文。
- 看到服务端对 `decrypt()` 只回 `ok/fail` 而不回明文 → 认证标签伪造题的典型形态，需要构造「合法但语义未知」的密文。
- 看到 `tag[:12]`、`tag[:8]`、`mac_len` 参数 → 截断标签，伪造难度下降 `2^{8k}` 倍，先算剩余安全位。
- 看到题目给了 `H`、`J0`、`mask` 之类的中间量 → 不是让你恢复 H，而是直接做标签伪造，跳到攻击链 Step 4。
- 看到 `ciphertext` 与 `tag` 是分开的两个字段而不是拼接 → 注意伪造时两个字段都要同步改，只改密文必然失败。
- 看到 AAD 参与加密（如 `header`、`aad`、`associated_data`）→ AAD 也进 GHASH，伪造时 AAD 长度必须与原请求一致，否则 `len(A)` 块变化导致整体偏移。
- 看到算法名是 `AES-GCM-SIV` 或 `ChaCha20-Poly1305` → 前者对 nonce 重用有抵抗（派生 per-nonce key），后者是 Poly1305 不是 GHASH，换文章。

按下述顺序补测（命中即止）：

1. 抓两条同 nonce 的密文，比较长度是否相同；不同则说明明文长度不同，GHASH 需要按较短者对齐。
2. 若只有一条密文，找是否存在 encryption oracle 能让你再要一条同 nonce 的。
3. 检查 nonce 长度：12 字节走特例 `J0 = nonce || 0^31 || 1`，非 12 字节需先算 `J0 = GHASH_H(nonce || pad || len)`。
4. 检查 tag 是否截断；若截断到 4 字节，即使不恢复 H 也能爆破伪造。
5. 若 `H` 未知且只有一条密文，看是否能拿到明文（known plaintext），有明文即可直接解出 `H`。
6. 若服务端回显解密后的明文，攻击目标从「伪造标签」变成「构造合法密文读任意块」，优先做 `C' = C ⊕ mask` 的位翻转。

## 核心知识点

### GCM 的加密与标签计算结构

- GCM 用 CTR 模式加密：`C_i = P_i ⊕ E_K(J0 + i)`，计数器从 `J0 + 1` 开始，`J0` 是初始计数器块。
- 标签计算：先算 `S = GHASH_H(A || pad(A) || C || pad(C) || len(A) || len(C))`，再 `T = E_K(J0) ⊕ S`。
- `A` 是 AAD，`pad(X)` 补零到 16 字节整数倍；`len(A)`、`len(C)` 是 64 位大端比特长度，拼成一个 16 字节块。
- GHASH 是 GF(2^128) 上的多项式求值：`GHASH_H(X_1..X_m) = Σ X_i * H^{m-i+1}`，乘法用 `x^128 + x^7 + x^2 + x + 1` 约减。
- 域的「乘法」不是整数乘法：按位与后做移位约减，`H` 是这个域里的一个元素，通常写作 `H = E_K(0^128)`。
- 关键代数性质：`GHASH` 对 `X_i` 是线性的（在 GF(2) 上），所以密文差分 `ΔC` 会线性映射到标签差分 `ΔT`。
- 96 位 nonce 特例：`J0 = nonce || 0x00000001`，无需 GHASH，这是绝大多数实现的默认路径。
- 非 96 位 nonce：`J0 = GHASH_H(nonce || 0^{s+64} || [len(nonce)]_64)`，`s = 128*ceil(len/128) - len`，这条路径是「nonce 长度攻击」的入口。
- GCM 的认证覆盖 AAD 与密文，但不覆盖 nonce 本身；nonce 重用不会让标签「自动」失效，这正是攻击可行的原因。
- 标签截断：NIST 允许 128/120/112/104/96/64/32 位，截断后伪造成功率变为 `2^{-t}`（`t` 为保留位数）。
- GCM 对「同 key 下 nonce 唯一」的要求是**绝对**的，不是概率性的；重用两次就泄露 `H` 的全部信息。

### nonce 重用：恢复 H 与两条明文的异或

- 两条同 nonce 同 key 的密文 `C1, C2`，密钥流完全相同，故 `P1 ⊕ P2 = C1 ⊕ C2`，这一步不需要任何密钥。
- 若已知一条明文（known plaintext），立刻得另一条明文：`P2 = C2 ⊕ C1 ⊕ P1`。
- 标签差分给出 `H` 的方程：`T1 ⊕ T2 = GHASH_H(A1||C1||L1) ⊕ GHASH_H(A2||C2||L2) ⊕ (E_K(J0) ⊕ E_K(J0))`，最后一项抵消。
- 若两条密文的 AAD 与长度都相同，差分化为 `T1 ⊕ T2 = GHASH_H(0...0 || ΔC || 0...0)`，即 `ΔT = ΔC * H^k`（`k` 为 ΔC 所在块的位置权重）。
- 单块情形（`len(C) = 16`）：`ΔT = ΔC * H`，直接 `H = ΔT * ΔC^{-1}`（GF(2^128) 逆元）。
- 多块情形：`ΔT = Σ ΔC_i * H^{m-i+1}`，得到关于 `H` 的一元多项式，次数等于块数，用 `sagemath` 的 `PolynomialRing(GF(2^128))` 求根。
- 恢复 `H` 后即可算 `E_K(J0) = T ⊕ GHASH_H(...)`，进而对任意密文重算标签。
- 注意 `E_K(J0)` 只在同一 `J0` 下有效；换 nonce 就要重新算 `J0`，除非你能反推 `E_K`（不可能）。
- 两条密文长度不同时，较短者补零到较长者，但 `len(C)` 块不同，多项式常数项要按各自长度分别处理。
- 若 AAD 不同，`ΔT` 里会混入 `ΔA * H^{m+n+1}` 项，需要把 AAD 也纳入多项式，或让两条密文的 AAD 完全相同。

### 任意密文的标签伪造

- 已知 `H` 与 `E_K(J0)` 后，对任意目标密文 `C'`：`T' = E_K(J0) ⊕ GHASH_H(A' || pad || C' || pad || len(A') || len(C'))`。
- 若只改密文不改长度，`len` 块不变，`GHASH` 的差分是线性的：`T' = T ⊕ GHASH_H(0 || ΔC || 0)`，计算量 O(块数)。
- 若长度变化，`len(C)` 块变化会额外贡献一项 `Δlen * H`，容易漏算，务必用完整 GHASH 重算而不是只算差分。
- AAD 长度变化同理：`len(A)` 在最后一块的高 64 位，改了 AAD 长度必须重算整个 GHASH。
- 伪造目标通常是「让服务端解出含 flag 的明文」，此时需要先知道目标明文对应的密文，靠 `C' = P' ⊕ keystream`，而 keystream 由 `E_K(J0+i)` 给出——这部分仍不可知，除非你能让服务端自己加密。
- 更常见的 CTF 目标：伪造一个「合法」的密文让服务端返回 `ok`，或者篡改已有密文的某个块使其解密为指定值（bit-flipping），后者只需 `ΔC = ΔP`，不需要 H。
- 若目标是「改 AAD 但保持标签合法」，用 `ΔT = ΔA * H^{m+n+1}` 精确补差，这是 AAD 未绑定场景的经典利用。
- 若服务端只校验 tag 不校验长度，还可以做「截断密文」攻击：去掉尾部块后重算 `len(C)` 并补标签。
- 全部伪造的前提是「服务端复用同一 key 与同一 nonce」；若每次会话重新生成 key，攻击退化为「同会话内多次加密」。

```python
# GF(2^128) 乘法与求逆（多项式基，GCM 约定）
R = 0xE1000000000000000000000000000000

def gf_mul(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z

def gf_pow(x, e):
    r = 1 << 127          # 乘法单位元是 1（即 0x8000...0 的表示需注意）
    while e:
        if e & 1: r = gf_mul(r, x)
        x = gf_mul(x, x); e >>= 1
    return r
```

### 96 位特例与非 96 位 nonce 的 J0 派生

- 96 位（12 字节）nonce 是 GCM 的「快路径」：`J0 = nonce || 0x00000001`，实现里通常直接拼，不调用 GHASH。
- 非 96 位 nonce 时 `J0 = GHASH_H(nonce || 0^{s+64} || [len(nonce)]_64)`，其中 `s = 128*ceil(len(nonce)*8/128) - len(nonce)*8`。
- 这条路径下 `J0` 依赖 `H`，而 `H` 又需要 `E_K(0)`，形成「先有鸡还是先有蛋」；nonce 重用攻击里不影响，因为 `J0` 相同则 `E_K(J0)` 抵消。
- 但伪造标签时需要重算 `J0`（换 nonce 时），此时必须知道 `H` 与 `nonce` 长度；如果 nonce 长度不是 12 字节，很多脚本会算错。
- 实践陷阱：`cryptography` 库对非 12 字节 nonce 会自动走 GHASH 派生，而某些自制实现直接 `nonce + b'\x00\x00\x00\x01'` 截断/补齐，导致与服务端不一致。
- 若题目允许自选 nonce 长度，可以构造「两个不同 nonce 得到相同 J0」的碰撞，这属于进阶利用，需要解 GHASH 方程。
- 非 96 位 nonce 还会让 `J0` 的计数器从 `inc32(J0)` 开始，`inc32` 只加低 32 位，溢出不影响高 96 位。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 同 nonce 两条密文 | nonce 字节完全相同 | 先算 `P1⊕P2`，再解 H |
| 单条密文 + 已知明文 | 题面给了明文或明文可猜 | 直接 `H = ΔT/ΔC` |
| AAD 相同、长度相同 | 两请求 AAD 与长度一致 | 差分多项式只剩 ΔC 项 |
| AAD 不同 | 两请求 AAD 有差异 | 把 ΔA 并入多项式 |
| tag 截断 | tag 长度 < 16 | 爆破剩余位或降低难度 |
| 只有解密 oracle | 只回 ok/fail | 目标改为伪造合法密文 |

### AES-GCM-SIV 与模式差异

- AES-GCM-SIV（RFC 8452）在加密前用 `nonce` 与 `key` 派生 per-nonce 密钥：`K' = AES_K(nonce || counter)`，再拿 `K'` 做 GCM。
- 因此 nonce 重用**不会**泄露 `H`：两次加密用的 `H'` 不同，`ΔT` 里含 `E_{K'}(J0)` 项，无法抵消。
- GCM-SIV 的标签是「先算 synthetic IV 再加密」，认证强度依赖 `POLYVAL` 而不是 GHASH，两者域不同（`POLYVAL` 用 `x^128 + x^127 + x^126 + x^121 + 1`）。
- CCM 用 CBC-MAC 做认证，nonce 重用同样致命，但泄露的不是 `H` 而是 CBC-MAC 的中间状态，攻击脚本完全不同。
- EAX 用 CTR + OMAC，nonce 重用泄露 OMAC 的掩码，伪造方式与 GCM 类似但域运算换成 AES 调用。
- ChaCha20-Poly1305 的 Poly1305 密钥由 `ChaCha20(key, nonce, 0)` 派生，nonce 重用会泄露 Poly1305 的一次性密钥，同样可伪造，但数学是模 `2^130-5` 而非 GF(2^128)。
- 选型判据：算法名带 `SIV` 则 nonce 重用攻击失效，看到 `SIV` 直接换攻击面（如密钥派生、AAD 绑定）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（GHASH 的 GF(2^128) 线性、nonce 重用泄露 H、J0 派生、截断标签的安全位）｜L2 实现/库层（pycryptodome 的 `MODE_GCM`、`cryptography` 的 `AESGCM`、OpenSSL 3.x、GCM-SIV）｜L3 工具/环境层（服务端只回 ok/fail 的判定、线上限速、本地爆破算力）｜L4 题型/出题层（抓包题、主动构造重用的服务题、位翻转读明文题）。
- **L1｜GHASH 的线性与 nonce 重用恢复 H**：仍然成立。`ΔT = ΔC·H^k` 是域上多项式求值的直接推论，与库实现无关；两条同 nonce 密文配一条已知明文仍是十行代码解完，2023 年后没有任何库能靠版本升级规避它。
- **L1｜96 位 nonce 的 `J0` 特例**：仍然成立。`J0 = nonce‖0^31‖1` 的快路径写在 SP 800-38D 里，所有主流实现照此；真正会算错的是非 96 位 nonce 走 GHASH 派生那条，脚本里 `s` 的补零长度经常写反。
- **L1｜截断标签的安全边际**：条件可用。标准允许 128 到 32 位的若干档，32 位截断下伪造成功率 2⁻³²，本地爆破可行、线上受请求速率限制；判据是先读服务端返回的 tag 长度再估请求数，别拿 16 字节的预期去套 4 字节的接口。
- **L2｜`cryptography` 的 `AESGCM` 与底层 `modes.GCM`**：窗口收窄。高层 `AESGCM` 只接受 16 字节 tag，要复现截断标签题必须降到 `Cipher` 加 `modes.GCM(iv, tag, min_tag_length=...)`，且下限是 4 字节；2023 年后新版对它的一致性校验更严，本地能跑通不代表远程同版本。
- **L2｜pycryptodome 3.20（2024-05）的 `AES.MODE_GCM`**：仍然成立。`nonce=` 与 `mac_len=` 接口未变，`mac_len` 可直接给 4–16 字节，是复现截断标签题最省事的入口；注意它默认 16 字节，忘了改会在本地「伪造成功」而远程失败。
- **L2｜AES-GCM-SIV（RFC 8452）**：仍然成立。作为替代方案，它先由 nonce 派生 per-nonce 密钥再走 GCM，nonce 重用不会泄露共享的 H，认证用的是 POLYVAL、域也不同；看到算法名带 SIV 就直接换攻击面，别硬套 GHASH 脚本。
- **L3｜服务端只回 ok/fail 的判定与位翻转**：仍然成立。认证伪造题的目标是让服务端返回 ok 而不是解出明文，配合 `ΔC = ΔP` 的位翻转连 H 都不需要；2023 年后仍是这类题的主流形态，前提是能拿到一段合法密文做基准。
- **L3｜线上爆破速率**：窗口收窄。截断标签爆破在本地是秒级，但 2023 年后平台普遍按 IP 或会话限速（常见每分钟几十次），32 位标签的 2³² 次请求已不现实；要么找 oracle 泄漏 H，要么改打长度截断与 AAD 未绑定。
- **L4｜题型：主动构造 nonce 重用**：仍然成立。形态换了：抓包拿两条同 nonce 密文的老套路仍有效，2024 年后更常见的是「给你一个自选 nonce 的加解密服务」，考的是主动要求同 nonce 加密不同明文，而不是从流量里碰运气。
- **验证**：本地用同一 key 与同一 12 字节 nonce 对两条不同明文各加密一次，确认 `P1⊕P2 == C1⊕C2` 成立、且单块情形下 `ΔT·ΔC⁻¹` 能解出稳定的 H；两条都对，说明本地 GHASH 脚本与服务端约定一致。

## 攻击链与解题流程

### Step 1：确认 nonce 重用并取出两条密文

**目的**：拿到 `(nonce, AAD, C, T)` 四元组至少两份，且 nonce 相同。

**命令**：

```bash
python - <<'EOF'
import re, json
raw = open("capture.txt","rb").read()
# 假设格式为 nonce(12) || ct || tag(16)
for i in range(0, len(raw), 12+32+16):
    blk = raw[i:i+12+32+16]
    print(blk[:12].hex(), blk[12:-16].hex(), blk[-16:].hex())
EOF
```

**失败分支**：若抓包只有一条密文，尝试用 encryption oracle 主动请求第二条（同 nonce）；若服务端强制随机 nonce，改走「已知明文 + 单条密文」路线，用 `H = (T ⊕ T_known)/(C ⊕ C_known)`。

### Step 2：计算明文差分或确认已知明文

**目的**：确定攻击是「恢复 H 伪造标签」还是「直接读明文」。

**命令**：

```python
c1 = bytes.fromhex("..."); c2 = bytes.fromhex("...")
d = bytes(a ^ b for a, b in zip(c1, c2))
print(d)
# 若 flag 格式已知（如 "flag{"），用 crib 对齐：
known = b"flag{"
pos = d.find(bytes(a ^ b for a,b in zip(c1[:5], known)))
print("crib offset:", pos)
```

**失败分支**：若 `d` 全零，说明两条密文完全相同（可能是同一请求重放），换一组数据；若 `d` 无可用 crib，直接进入 Step 3 解 H，不依赖明文。

### Step 3：由标签差分恢复 H

**目的**：把 `ΔT` 与 `ΔC` 的多项式关系解成 `H`。

**命令**：

```python
from sage.all import GF, PolynomialRing
F = GF(2**128, name='a', modulus=x**128 + x**7 + x**2 + x + 1)
R = PolynomialRing(F, 'H')
H = R.gen()
# 单块：dT = dC * H
# 多块：dT = sum(dC_i * H**(m-i+1))
poly = sum(F(dc_i) * H**(m - i) for i, dc_i in enumerate(dcs)) - F(dT)
roots = poly.roots()
print(roots)
```

**失败分支**：若多项式无根，检查块序（GHASH 是「先到的块乘高次幂」）、检查是否漏了 `len` 块、检查 AAD 是否参与；若仍无根，说明两条密文的 `J0` 不同（nonce 长度不同或实现派生不同），回到 Step 1 重取数据。

### Step 4：算 `E_K(J0)` 并构造伪造标签

**目的**：得到「任意密文 → 合法标签」的函数。

**命令**：

```python
def ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i+16].ljust(16, b'\x00')
        y = gf_mul(y ^ int.from_bytes(blk,'big'), h)
    return y

Ek_j0 = int.from_bytes(t1,'big') ^ ghash(H, aad1 + pad + c1 + pad + lens)
def forge(c, aad=b""):
    s = ghash(H, aad + pad(aad) + c + pad(c) + lenblk(aad,c))
    return (Ek_j0 ^ s).to_bytes(16,'big')
```

**失败分支**：若伪造的标签被服务端拒绝，先核对 `lenblk` 的构造（高 64 位是 AAD 比特长度、低 64 位是密文比特长度）；再核对 `pad` 是否把 AAD 与密文分别补齐；最后确认服务端是否额外校验了 nonce 复用（少数实现会记录已用 nonce）。

### Step 5：提交伪造结果并验证

**目的**：把数学结果变成服务端可接受的请求，拿 flag。

**命令**：

```bash
curl -s -X POST http://target/decrypt \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @payload.bin -o resp.txt
xxd resp.txt | head
```

**失败分支**：若返回仍是 `fail`，把 `payload.bin` 拆成 nonce/ciphertext/tag 三段分别用 `xxd` 核对长度（常见错误是 tag 被当成密文的一部分）；若返回 `ok` 但无明文，说明攻击目标应是「让服务端自己解出目标密文」，改走密文替换而非标签伪造。

## 常见变体与绕过

- **单块密文重用**：`len(C) = 16`，`H = ΔT * ΔC^{-1}` 一步出；判据是密文恰好 16 字节。
- **多块密文重用**：多项式次数 = 块数，用 `roots()` 求；判据是密文长度 > 16 且标签差分非单块可解。
- **AAD 未参与校验**：实现只对密文算 GHASH；判据是改动 AAD 后服务端仍返回 `ok`。
- **截断标签**：tag 只保留 8 字节；判据是响应里 tag 字段长度 8，攻击从「解 H」变成「爆破 2^64 或解 H 后直接算」。
- **nonce 计数器复用**：`nonce = counter % 2^32`，加密次数超限后回绕；判据是大量请求后出现重复 nonce，需要主动打满计数器。
- **跨会话 nonce 重用**：服务重启后计数器归零；判据是两次连接的第一条密文 nonce 相同。
- **固定 nonce 的 KDF 派生**：`nonce = sha256(secret)[:12]` 恒定；判据是所有请求 nonce 字节一致，直接重用攻击。
- **GCM 与非 GCM 混用**：服务端同一 key 同时用于 GCM 与 CBC；判据是两种密文格式共存，可做跨模式密钥重用攻击（见 AEAD 误用一文）。
- **nonce 长度非 12 字节**：`J0` 走 GHASH 派生；判据是 nonce 长度 8/16，需先算 `J0` 再算 `E_K(J0)`。
- **服务端校验 nonce 唯一性**：少数实现维护已用 nonce 集合；判据是重放同 nonce 返回 `nonce reused`，此时改用「已知明文 + 单条密文」路线。

## 工具与脚本模板

- `pycryptodome`：`AES.new(key, AES.MODE_GCM, nonce=n)`，`encrypt_and_digest`，本地复现用。
- `cryptography`：`AESGCM(key).encrypt(nonce, data, aad)`，注意它拒绝小于 8 字节的标签。
- `sagemath`：`GF(2**128, modulus=...)` + `PolynomialRing` 求根，处理多块重用最省事。
- `galois` 库：`galois.GF(2**128)`，纯 Python 实现的 GF 运算，无需 Sage。
- `python-gcm`（第三方）：`GCM` 类的 `ghash` 实现，可对照自写代码。
- `openssl enc`：不支持 GCM 命令行直接加密，用 `openssl speed` 验证库版本即可。
- `xxd` / `hexdump -C`：核对 nonce/ciphertext/tag 的字节边界，最常出错的地方。
- `pwntools`：`remote()` + `p.recvuntil`，交互式 oracle 攻击的胶水。
- `z3-solver`：把 `H` 与未知明文建模成位向量方程，适合「无明文但有结构约束」的场景。
- `binascii.crc_hqx`：不相关但常被误用于校验，提醒 GHASH 不是 CRC。
- `gmpy2`：`invert` 在 GF(2^128) 下不可直接用，需自写多项式逆元（扩展欧几里得）。
- 一行验证：`python -c "from Crypto.Cipher import AES; print(AES.MODE_GCM)"` 确认库可用。

```python
# 完整最小伪造脚本：已知两条同 nonce 密文 → 恢复 H → 伪造任意密文标签
from Crypto.Util.number import long_to_bytes, bytes_to_long

R = 0xE1000000000000000000000000000000
def gf_mul(x, y):
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1: z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z

def gf_inv(x):
    r, p = 1, x
    for _ in range(127):
        p = gf_mul(p, p)
        r = gf_mul(r, p)
    return r          # x^(2^128-2) = x^{-1}

def ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i+16].ljust(16, b"\x00")
        y = gf_mul(y ^ bytes_to_long(blk), h)
    return y

def lens(aad, ct):
    return (len(aad)*8).to_bytes(8, "big") + (len(ct)*8).to_bytes(8, "big")

def pad16(b):
    return b + b"\x00" * (-len(b) % 16)

# 单块重用：dT = dC * H
dc = bytes_to_long(xor(c1, c2))
dt = bytes_to_long(xor(t1, t2))
H = gf_mul(dt, gf_inv(dc))
Ek = bytes_to_long(t1) ^ ghash(H, pad16(aad) + pad16(c1) + lens(aad, c1))
def forge(ct, aad=b""):
    return long_to_bytes(Ek ^ ghash(H, pad16(aad) + pad16(ct) + lens(aad, ct)), 16)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 多项式无根 | 块序反了（GHASH 首个块乘最高次幂） | 用 `H**(m-i)` 而非 `H**(i+1)` 重写 |
| 恢复的 `H` 回代标签不对 | `len(A)`/`len(C)` 拼反（高 64 位是 AAD） | 按 `len(A)||len(C)` 顺序重拼 |
| 伪造标签始终 `fail` | AAD 被 pad 成整块但 `len` 用了未 pad 长度 | `len` 用原始比特长度，pad 只影响数据块 |
| 解出的 `H` 每次都不同 | 两条密文 `J0` 不同（nonce 长度不同） | 确保 nonce 字节完全相同再取差分 |
| 单块公式用到多块数据 | `ΔT = ΔC*H` 只对单块成立 | 块数 > 1 时用多项式求根 |
| GF 逆元算错 | 用整数模逆 `pow(x,-1,2**128)` 代替多项式逆 | 用 `x^(2^128-2)` 或扩展欧几里得 |
| `E_K(J0)` 复用换 nonce 失败 | `E_K(J0)` 与 nonce 绑定 | 换 nonce 必须重算 `J0` 与 `E_K(J0)` |

- 验证：用恢复的 `H` 重算两条原始密文的标签，均与抓包一致，才算 `H` 正确。
- 验证：伪造一个「与原密文完全相同」的请求能通过，说明 `E_K(J0)` 与 GHASH 实现无误。
- 验证：改动一个密文比特后，伪造标签的差分恰好等于 `ΔC * H^k`，说明块权重正确。
- 验证：`gf_mul(H, gf_inv(H)) == 1`（即 `1 << 127` 的表示），确认逆元实现正确。
- 验证：非 12 字节 nonce 场景下，用完整 `J0` 派生重算的标签与库输出一致。

## 进阶方向

- 研究「nonce 长度可变导致 J0 碰撞」：构造两个不同长度 nonce 使 `GHASH_H` 输出相同 `J0`，验证能否绕过服务端的 nonce 唯一性检查。
- 测试截断标签下的最优策略：当 tag 只留 4 字节，比较「解 H 后伪造」与「随机爆破」的期望请求数。
- 探索 GCM-SIV 的降级实现：若实现把 per-nonce key 派生写错（如漏了 counter），验证是否重新退化为可重用攻击。
- 分析「AAD 长度变化」对伪造的影响：构造 AAD 长度不同但 GHASH 输出相同的碰撞，测试服务端是否只校验标签。
- 对比 GHASH 与 POLYVAL 的域结构差异，写出一个能在两者间转换的脚本，用于 GCM-SIV 题。
- 实验「部分密钥已知」场景：若 `H` 的高 64 位已知，能否把多项式降维求解。
- 探索硬件实现（AES-NI + PCLMULQDQ）下的常量时间差异，作为侧信道题的入口。

## 参考来源

- NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC — https://csrc.nist.gov/pubs/sp/800/38/d/final （访问于 2026-12-13）
- McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)" — https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/proposed-modes/gcm/gcm-spec.pdf （访问于 2026-12-13）
- RFC 8452: AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption — https://www.rfc-editor.org/rfc/rfc8452 （访问于 2026-12-13）
- RFC 5116: An Interface and Algorithms for Authenticated Encryption — https://www.rfc-editor.org/rfc/rfc5116 （访问于 2026-12-13）
- Joux, "Authentication Failures in NIST version of GCM" — https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf （访问于 2026-12-13）
- pycryptodome 文档（GCM 模式 API） — https://pycryptodome.readthedocs.io/en/latest/src/cipher/modern.html （访问于 2026-12-13）
- Python cryptography 文档（AESGCM） — https://cryptography.io/en/latest/hazmat/primitives/aead/ （访问于 2026-12-13）
- SageMath 有限域文档 — https://doc.sagemath.org/html/en/reference/finite_rings/ （访问于 2026-12-13）
