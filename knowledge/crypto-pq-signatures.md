---
title: CTF Crypto - 后量子签名：ML-DSA/Dilithium、Falcon、SLH-DSA 与 NTRU 签名
categories:
  - crypto
topics:
  - ML-DSA/Dilithium 构造与参数
  - Falcon 与 NTRU 格陷门
  - SPHINCS+/SLH-DSA 哈希签名
  - 拒绝采样与 nonce 复用
  - 签名编码、hint 与验证边界
  - 缩小参数下的格攻击
signals:
  - dilithium
  - ML-DSA / FIPS 204
  - falcon / NTRU lattice
  - SPHINCS+ / SLH-DSA
  - 8380417 / gamma1
  - hint / omega
  - WOTS+ / FORS
load_when: 题目出现后量子签名的公钥/签名数据、缩小的格参数、签名 oracle 或参考实现代码，需要恢复私钥、伪造签名或绕过验证。
---

# CTF Crypto - 后量子签名：ML-DSA/Dilithium、Falcon、SLH-DSA 与 NTRU 签名

> **适用版本**: Python 3.8+（`hashlib`/`numpy`）、SageMath 9.x+（格片段）、liboqs 0.10+（交叉验证）；格约简片段标注"需实测"
> **最后更新**: 2026-12-03
> **覆盖**: ML-DSA 密钥/签名布局与拒绝采样；Falcon 的 NTRU 格与 ffSampling；SLH-DSA 的 WOTS+/FORS/hypertree；NTRU 签名陷门；缩参格攻击与实现缺陷
> **参考**: FIPS 204、FIPS 205、Dilithium round-3 规范、Falcon v1.2 规范、SPHINCS+ r3.1 规范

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
- 签名长度落在 `2420 / 3309 / 4627` 字节 → ML-DSA-44/65/87；`666` 或 `1280` 字节左右且首字节在 `0x30–0x3F` → Falcon-512/1024；`7856 / 17088 / 16224 / 35664 / 29792 / 49856` → SLH-DSA 各参数集。
- 常数 `8380417`（`2^23-2^13+1`）、`12289`（Falcon 的 `q`）、`γ1=2^17` 或 `2^19`、维数对 `(k,l)=(4,4)/(6,5)/(8,7)`。
- 代码出现 `poly_uniform_gamma1`、`rej_uniform`、`sample_in_ball`、`make_hint`、`power2round`、`decompose`。
- 代码出现 `ffSampling`、`samplerz`、`fG - gF = q`、`hash_to_point`。
- 代码出现 `wots`、`fors`、`hypertree`、`ADRS`、`xmss`。
- 题目给出签名服务 + 公钥，或两份同消息/同随机数的签名。

**5 分钟检查清单**
```python
sig = open('sig.bin','rb').read()
print(len(sig), sig[:4].hex())
# ML-DSA 长度 → 参数集；Falcon 首字节 0x30|log2(n)
SIZES = {2420:'ML-DSA-44', 3309:'ML-DSA-65', 4627:'ML-DSA-87',
         7856:'SLH-DSA-128s', 17088:'SLH-DSA-128f', 29792:'SLH-DSA-256s'}
print(SIZES.get(len(sig), 'unknown / variable-length (Falcon?)'))
```
```bash
grep -nE "8380417|12289|gamma1|hint|rej_|sample_in_ball|wots|fors|fSampling" *.py *.c *.h 2>/dev/null | head -40
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 两条签名的 `z` 相同或差值是"小多项式倍数" | 实现缓存了 `y`（nonce 复用） | `z1-z2=(c1-c2)s1`，环上除法解 `s1` |
| `n`/`q` 远小于标准（如 `q=97`、`n=32`） | 缩参教学实现 | 直接在 NTRU/Module-LWE 格上 LLL/BKZ |
| 只给 `h`（Falcon 公钥）与 `n≤64` | NTRU 格维数可约 | 构造 `[[qI,0],[H,I]]` 取短向量 `(g,-f)` |
| 签名验证不查 `‖z‖∞` 与 `#1(h)≤ω` | 验证边界缺失 | 提交畸形 `z`/`h` 绕过或泄露 |
| `tr`/`μ` 未绑定公钥或 context | 弱 Fiat-Shamir 变体 | 跨密钥/跨上下文重放 |
| SPHINCS+ 同一叶被签两次 | WOTS+ 一次性密钥复用 | 从两条链值恢复 WOTS+ 私钥 |
| 签名长度可变且首字节 `0x3X` | Falcon 压缩编码 | 解析 `nonce‖s2`，注意 6-bit/12-bit 打包 |

## 核心知识点

### 1. ML-DSA/Dilithium：结构与参数

环 `R_q = Z_q[x]/(x^256+1)`，`q = 8380417`。密钥：`pk = ρ‖t1`，`sk = ρ‖K‖tr‖s1‖s2‖t0`，其中 `t = A·s1 + s2`，`t = t1·2^13 + t0`（`power2round`，`d=13`），`tr = H(pk)`。

| 参数集 | `(k,l)` | `η` | `τ` | `β=τη` | `γ1` | `γ2` | `ω` | `pk` | `sig` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | (4,4) | 2 | 39 | 78 | `2^17` | `(q-1)/88` | 80 | 1312 | 2420 |
| ML-DSA-65 | (6,5) | 4 | 49 | 196 | `2^19` | `(q-1)/32` | 55 | 1952 | 3309 |
| ML-DSA-87 | (8,7) | 2 | 60 | 120 | `2^19` | `(q-1)/32` | 75 | 2592 | 4627 |

签名 `σ = c̃‖z‖h`：`c̃ = H(μ‖w1)` 取 `λ/4` 字节（32/48/64），`z = y + c·s1`，`h` 为 hint 位图（`k` 个多项式、每个 `ω` 位）。验证：`‖z‖∞ < γ1-β`、`#1(h) ≤ ω`、`c̃ == H(μ‖UseHint(h, A·z - c·t1·2^13))`。

### 2. Falcon：NTRU 格与 GPV 采样

`n ∈ {512,1024}`、`q = 12289`。私钥 `(f,g,F,G)` 满足 `fG - gF = q`，`‖(f,g)‖ ≈ 1.17√q`；公钥 `h = g·f^{-1} mod q`（负循环卷积）。

签名：`c = HashToPoint(nonce‖m)`，用 `ffSampling` 在 Gram 矩阵 `G = B·B*`（`B = [[g,-f],[G,-F]]`）下采样 `(s1,s2)`，使 `s1 + s2·h = c mod q` 且 `‖s‖` 极小。签名字节 = 头字节（`0x30 + log2(n)`）`‖nonce(40B)‖压缩 s2`，故长度可变。

验证：重算 `c`，检查 `‖(s1,s2)‖² ≤ β²`（Falcon-512 的 `β² = 34034726`，1024 为 `70265242`），再 `s1 = c - s2·h mod q` 并复核范数。

### 3. SPHINCS+/SLH-DSA：WOTS+、FORS 与超树

纯哈希、无陷门，安全性只依赖哈希。结构：`FORS`（`k` 棵高 `a` 的树）选出 `k` 个叶 → `d` 层 XMSS 超树（每层高 `h/d`）认证 → 每层用 WOTS+ 签下层根。

| 参数集 | `n` | `h` | `d` | `a` | `k` | `sig` |
| --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-128s | 16 | 63 | 7 | 12 | 14 | 7856 |
| SLH-DSA-128f | 16 | 66 | 22 | 6 | 33 | 17088 |
| SLH-DSA-256s | 32 | 64 | 8 | 14 | 22 | 29792 |

WOTS+（`w=16`）：`len1 = 8n/log2(w)`，`len2 = 3`，`len = len1+len2`（`n=32` 时 67）。私钥是 `len` 个随机值，公钥是每条链走 `w-1` 步的结果——**一条链只能签一个消息**，复用即泄露。

### 4. NTRU 签名与格陷门

NTRU 签名（NTRUSign、Falcon 前身）用格 `Λ = {(u,v): u + v·h ≡ 0 mod q}`，`det Λ = q^n`，短向量 `(g,-f)`。签名 = 对 `c` 做最近平面/Babai 取整得到 `(s1,s2)`；`(s1,s2)` 与 `(f,g)` 同处一格，故签名本身泄露陷门信息。

- **NTRUSign 的塌陷**：每次签名都发布"格中一个较短向量"，累积后可用"学习平行六面体"类攻击恢复基（Nguyen–Regev）。
- **Falcon 的修复**：改为离散高斯采样（`ffSampling`），使签名分布与格无关；`nonce` 保证不同消息不复用同一 `c`。

### 5. 拒绝采样、nonce 与编码

`y ← ExpandMask(ρ'', nonce)`，`z = y + c·s1` 只有当 `‖z‖∞ < γ1-β` 时才发布——这就是 `Fiat-Shamir with aborts`。任何让 `y` 可预测/可复用的实现都会退化：

- 确定性签名（`rnd` 全零）+ 缓存 `y` → 两次签名共享 `y`；
- 用弱 RNG 生成 `rnd` → 可预测 `y`，配合 `z` 直接解 `s1`；
- 拒绝循环次数被计时/计数泄露 → 侧信道推断 `s1` 系数大小。

### 6. 判定表

| 已知 | 未知 | 可行路径 |
| --- | --- | --- |
| 同一 `y` 的两条 ML-DSA 签名 | `s1` | `s1 = (z1-z2)/(c1-c2)` 在 `R_q` 中求逆 |
| Falcon 公钥 `h`（缩参 `n`） | `(f,g)` | NTRU 格 LLL，取最短向量 |
| 一条 Falcon 签名 + 复用的 `nonce` | `(f,g)` | 差分 `(Δs1,Δs2)` + 格约简（需实测） |
| 两条同叶 SPHINCS+ 签名 | WOTS+ 链值 | 沿链补步恢复 `sk`，重签任意消息 |
| 标准参数、无实现缺陷 | 私钥 | 不要盲试格攻击，回到代码找缺陷 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Fiat–Shamir with aborts 与 WOTS+ 的一次性是否仍成立）｜L2 实现/库层（FIPS 204/205 定稿文本、Falcon 官方实现、liboqs 的字节序）｜L3 工具/环境层（Python 的 hashlib 与浮点、编译选项对 Falcon 的影响）｜L4 题型/出题层（大参数格攻击还是验证边界缺失）。
- **L1｜FIPS 204 的 ML-DSA 参数与签名长度**：仍然成立。2024-08 定稿后参数集 (k,l)=(4,4)/(6,5)/(8,7)、q=8380417、γ1=2^17 或 2^19 全部固定，签名 2420/3309/4627 字节仍是最省时的参数集判据，先量长度再谈攻击。
- **L2｜Dilithium3 3293 与 ML-DSA-65 3309 的长度判据**：窗口收窄。round-3 的挑战种子固定 32 字节，final 改成 λ/4 即 32/48/64 字节，于是 ML-DSA-65 的签名从 3293 变成 3309；差 16 字节就是版本不匹配的信号，按 3309 去切 z 与 h 才不会错位。
- **L2｜hint 与验证边界**：条件可用。参考实现验证 ‖z‖∞ < γ1−β 与 #1(h) ≤ ω，但不少教学实现只验最后一条 c̃；FIPS 204 没有把这些检查写成可选，删掉它就是可伪造点，判据是 make_hint 与 use_hint 的位图长度以及参数 ω。
- **L2｜Falcon 的标准地位**：条件可用。Falcon 至今没有 FIPS 编号，NIST 的 FN-DSA 草案进度以发布说明为准；工程实现集中在官方 C 实现与 liboqs，q=12289、n 取 512 或 1024、首字节 0x30+log2(n) 的判据不变，但照标准写解析器这条路不存在，只能照 v1.2 规范。
- **L2｜Falcon 浮点采样与可移植性**：窗口收窄。ffSampling 走浮点，规范允许不同实现产出不同但都合法的签名，跨机器比对签名字节毫无意义，必须按验证方程判；官方实现提供软件浮点编译选项换取可移植性，换环境就要重新生成基线。
- **L2｜FIPS 205 的 WOTS+ 一次性**：仍然成立。一次性签名的性质不随标准化改变，同一叶签两条消息即泄露链值差；2024-08 定稿只是把参数集固定为 128s/128f/192s/192f/256s/256f，签名长度 7856/17088/16224/35664/29792/49856 仍是最好的 Triage 依据。
- **L2｜缩参实现的格攻击**：条件可用。q=97、n=32 这类教具的格维数不到 100，LLL 几分钟出结果；参数一到 n=256、q=8380417，BKZ 需要 β>400，2023–2026 的算力仍不可行，只能转实现缺陷。
- **L3｜Python 3.12 的 hashlib 与 SHAKE**：仍然成立。hashlib.shake_256 从 3.6 起可用，FIPS 204/205 的 XOF 直接对应，手写签名验证不需要第三方库；3.12 起 hashlib 走 OpenSSL 后端，FIPS 模式下 SHAKE 仍在允许列表内，不必降级成纯 Python 实现。
- **L4｜题型迁移**：仍然成立。2024-08 之后的新题以给 (z, h, c) 三元组找验证边界与缩参教具为主，大参数 ML-DSA 的格攻击在 CTF 里从来没成为主路径；看到 2420 字节签名先查验证实现，别先搭 BKZ。
- **验证**：python -c "import hashlib; print(len(hashlib.shake_256(b'').digest(64)))" 确认 XOF 可用，再按签名长度 2420/3309/4627 对 FIPS 204 参数表定参数集，最后 grep -nE "make_hint|use_hint|rej_uniform|wots" 目标源码看验证分支是否齐全；openssl list -signature-algorithms 在 3.5 以上能直接看到本机是否已带 ML-DSA。

## 攻击链与解题流程

### Step 1：识别方案与切分字段

先按长度/首字节定方案，再按规范切字段。失败分支：长度既不匹配固定表也无 Falcon 头 → 可能是"掺入噪声/自定义打包"的魔改版本，回到代码里找 `pack`/`unpack`。

```python
sig = open('sig.bin','rb').read(); pk = open('pk.bin','rb').read()
print(len(pk), len(sig), sig[:48].hex())    # pk 长度 1312/1952/2592 直接反查参数集
print(pk[:32].hex())                        # 前 32 字节是 rho
```

### Step 2：检测 nonce/`y` 复用（ML-DSA）

把两条签名的 `z` 段取出比较。相同即 `y` 复用；不同但差值只有少数项非零，说明 `c1-c2` 稀疏。

```python
# 两条签名共享 y：z1 - z2 = (c1 - c2) * s1  (mod q, 环 R_q)
q = 8380417
d = [(a-b) % q for a, b in zip(z1, z2)]
print(sum(1 for v in d if v), len(d))     # 非零系数个数 ≈ 2*τ
```

### Step 3：环上除法恢复 `s1`（Sage，需实测）

`c1-c2` 是系数在 `{-1,0,1}` 的小多项式，几乎总可逆；`R_q` 中求逆后在 `x^256+1` 上还原 `s1`，再按 `‖s1‖∞ ≤ η` 过滤。

```python
q = 8380417; n = 256
R.<x> = PolynomialRing(GF(q))
Rx.<x> = R.quotient(x^n + 1)
c1 = Rx(list(c1_coeffs)); c2 = Rx(list(c2_coeffs))
s1 = (Rx(list(z1)) - Rx(list(z2))) / (c1 - c2)
coeffs = [int(v) if int(v) <= q//2 else int(v) - q for v in s1.list()]
print(max(abs(v) for v in coeffs), coeffs[:8])   # 期望 <= eta(2/4)
```
失败分支：`gcd(c1-c2, x^n+1) != 1` 时不可逆 → 换一对签名，或用扩展欧几里得手工求逆。

### Step 4：缩参 Falcon 的 NTRU 格攻击

只给 `h`（`q` 小、`n` 小）时，直接构造格并找最短向量。

```python
# h 为负循环卷积：H[i][j] = h[(i-j) mod n]（符号按实现约定）
n, q = 32, 97
H = matrix(ZZ, n, n, lambda i, j: h[(i - j) % n])
B = block_matrix([[q*identity_matrix(ZZ, n), 0], [H, identity_matrix(ZZ, n)]])
B = B.LLL()
for row in B.rows():
    u, v = vector(ZZ, row[:n]), vector(ZZ, row[n:])
    if max(map(abs, u)) <= 2 and max(map(abs, v)) <= 2:
        print('candidate (g,-f) =', u, v)
```
前提：`n ≤ 64` 或 `q` 很小，使 `(g,-f)`（范数 `≈1.17√q`）成为格中最短向量。失败分支：`n=512` 时 LLL 不够，需 BKZ 并利用 `fG-gF=q` 的结构。

### Step 5：SPHINCS+ 叶复用

同一 `(layer, tree, leaf)` 被签两条消息 → 各链的 base-w 步数不同 → 步数小的那条链可继续哈希补齐到 `w-1`，直接得到该链私钥元素；攒够链值即可重算 WOTS+ 公钥并伪造。判定：比较两条签名的 `ADRS` 前缀。

```python
def base_w(msg, w=16, out_len=64):   # n=32 时 len1=64；w=16 即逐 nibble 取数
    bits = int.from_bytes(msg, 'big')
    return [(bits >> (4*(out_len-1-i))) & 0xF for i in range(out_len)]
print(base_w(bytes(range(32)))[:8])
```

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| ML-DSA 确定性签名 | `rnd=0` 时 `ρ''=H(K‖μ)`；同消息签名恒定，不同消息不复用 `y` |
| HashML-DSA（预哈希） | `M' = OID‖PH(M)`，`ctx` 最长 255 字节；`ctx` 未绑定可跨协议重放 |
| Dilithium round-2 vs round-3 | `γ1`、`ω`、`c̃` 长度与 hint 编码不同，混用会解析错位 |
| Falcon 压缩格式 | `s2` 系数落在 `[-2047,2047]`，用 6-bit 低位 + 变长高位；先解头再按 `n` 切 `nonce` |
| FN-DSA（FIPS 206 草案） | 与 Falcon 同源，编码/`nonce` 长度有调整，以草案为准 |
| SPHINCS+ robust vs simple | `robust` 对 `R` 做位掩码，链值不可直接比较，但叶复用仍致命 |
| 缩参教学实现 | `q=97/257`、`n=16/32`，格攻击必然可行，先算维数再找实现 bug |

## 工具与脚本模板

**环上乘法（纯 Python）与求逆（交给 Sage）**

```python
def ring_mul(a, b, n, q):                 # Z_q[x]/(x^n+1)
    r = [0]*(2*n-1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                r[i+j] = (r[i+j] + ai*bj) % q
    for i in range(2*n-2, n-1, -1):       # x^n = -1
        r[i-n] = (r[i-n] - r[i]) % q
    return r[:n]
# 求逆：R.<x> = PolynomialRing(GF(q)); Rx.<x> = R.quotient(x^n+1); inv = Rx(list(f))^-1
print(ring_mul([1,2]+[0]*30, [3]+[0]*31, 32, 97)[:4])
```

**liboqs 交叉验证（确认自己复现的签名合法）**

```bash
pip install liboqs-python 2>/dev/null
python3 - <<'PY'
import oqs
s = oqs.Signature("Dilithium3")
pk = s.generate_keypair(); sig = s.sign(b"flag")
print(len(pk), len(sig), s.verify(b"flag", sig, pk))
PY
```

**需实测**：`liboqs` 算法名随版本变化（`Dilithium3` / `ML-DSA-65`）；负循环矩阵索引方向（`h[(i-j)%n]` 或 `h[(j-i)%n]`）必须与题目一致，反了会得到错误短向量。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `t1` 当成完整 `t` | 验证恒失败 | `t = t1·2^13 + t0`，`d=13` |
| `γ2` 用错参数集 | 拒绝条件永不满足 | 44 用 `(q-1)/88`，65/87 用 `(q-1)/32` |
| 环上除法忘了折叠 `x^256=-1` | 逆多项式错误 | 乘法后高次项减到低位 |
| `c̃` 长度按 `λ/8` 算 | 切片错位 | 是 `λ/4` 字节（32/48/64） |
| Falcon `h` 方向搞反 | LLL 找不到短向量 | 用 `f·h = g` 校验候选 `(g,-f)` |
| 把签名差值当整数相减 | 出现巨大系数 | 全在 `mod q` 下运算，再中心化 |
| SPHINCS+ 只比 `leaf` 不比 `tree` | 误判复用 | 比较完整 `ADRS` |
| 用标准参数硬跑 BKZ | 永远跑不完 | 先确认 `n`/`q` 是否被缩小 |

**如何确认假设**

1. 用恢复的 `s1` 复算 `t = A·s1 + s2`，与公钥 `t1` 的 `power2round` 结果逐系数相等。
2. 用恢复的私钥对题目挑战消息签名，产出的 `c̃` 与题目签名一致（确定性模式下应完全相同）。
3. 伪造签名必须过题目自带的 `verify`（含 hint 校验）。

## 进阶方向

- 侧信道：拒绝采样循环次数、`hint` 生成分支、掩码实现的功耗/缓存痕迹。
- 结构化格攻击：Module-LWE 的模块维数 `k,l` 与 `η` 如何决定 BKZ 块大小。
- 批验证：实现里"一条合法即可整体通过"的短路缺陷。
- Falcon 的浮点 `ffSampling` 精度问题（`RCDT` 表被替换/截断导致分布偏移）。
- 哈希签名的一次性密钥管理与状态泄漏（XMSS/LMS 索引复用）。

## 参考来源

- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final) — 访问于 2026-12-03
- [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final) — 访问于 2026-12-03
- [CRYSTALS-Dilithium Round-3 规范（参数、拒绝采样与 hint）](https://pq-crystals.org/dilithium/data/dilithium-specification-round3.pdf) — 访问于 2026-12-03
- [pq-crystals/dilithium 参考实现（sign.c 中的 rej 循环）](https://github.com/pq-crystals/dilithium) — 访问于 2026-12-03
- [Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU（v1.2）](https://www.falcon-sign.info/falcon.pdf) — 访问于 2026-12-03
- [SPHINCS+ r3.1 规范（WOTS+/FORS/hypertree）](https://sphincs.org/data/sphincs+-r3.1-specification.pdf) — 访问于 2026-12-03
- [NIST 后量子标准获批公告（FIPS 203/204/205）](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) — 访问于 2026-12-03
- [CRYSTALS-Dilithium 论文（eprint 2017/633）](https://eprint.iacr.org/2017/633) — 访问于 2026-12-03
- [NTRU Prime 项目主页（NTRU 格与参数背景）](https://ntruprime.cr.yp.to/) — 访问于 2026-12-03
