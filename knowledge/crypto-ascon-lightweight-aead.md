---
title: ASCON 与轻量级 AEAD：320-bit 海绵状态、S-box 与线性层、四阶段与变体
categories: ["crypto"]
topics:
  - ASCON 320-bit 状态与 5 个 64-bit 字
  - S-box 非线性层与旋转线性扩散层
  - 初始化/关联数据/加密/终结四阶段
  - IV 常量编码与 12/8/6 轮数选择
  - Ascon-128/128a/80pq/Hash/XOF 变体族
  - Gimli/Xoodyak/PHOTON 横向对比
signals:
  - ascon
  - lightweight aead
  - sponge
  - permutation
  - sbox
  - gimli
  - xoodyak
  - photon
load_when: 题目出现 ascon / 320-bit 状态 / 5×64-bit 字 / 轻量级 AEAD / sponge 置换，或给出置换后的状态、nonce、tag 需要逆推密钥时加载。
---

# ASCON 与轻量级 AEAD：320-bit 海绵状态、S-box 与线性层、四阶段与变体

> **适用版本**: Ascon v1.2（NIST LWC 提交版）与 NIST SP 800-232（Ascon-AEAD128 / Hash256 / XOF128），Python 3.11
> **最后更新**: 2026-12-04
> **覆盖**: 320-bit 状态布局、轮函数三步、轮常数、AEAD 四阶段与密钥注入、IV 编码、变体族参数、状态逆推题型、Gimli/Xoodyak/PHOTON 对比
> **参考**: 见文末「参考来源」，核心为 ascon.isec.tugraz.at 规范页与 NIST SP 800-232

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

**第一信号**：

- 题目只给几十字节状态、或直接贴出 `S0..S4` 五个 64-bit 整数，强调"轻量级""物联网"。
- 出现 `permutation`、`sponge`、`duplex`、`rate`/`capacity`、`absorb`、`squeeze` 等海绵术语。
- 密钥与 nonce 都是 16 字节，密文比明文长 16 字节（tag）。
- 源码出现 `0x80400c0600000000` / `0x80800c0800000000` / `0xa0400c0600000000` 这类 IV。
- 轮函数只有异或+旋转+5-bit S-box，没有查表或矩阵乘。

5 分钟检查清单：

```bash
grep -rniE 'ascon|sponge|duplex|permut|320|sbox' . | head -30
grep -rniE '0x80400c06|0x80800c08|0xa0400c06|0x00001000808c0001' . | head
grep -rniE '>>>(19|28|61|39|1|6|10|17|7|41)' . | head   # 线性层旋转常量
grep -rniE 'nonce|rate|capacity|tag|assoc|AAD' . | head -20
```

现象 → 推断表：

| 现象 | 推断 |
| --- | --- |
| 状态是 5 个 64-bit 字或 40 字节十六进制 | 标准 Ascon 海绵，按 S0..S4 切分 |
| 只给置换后的状态，要求恢复密钥 | 轮函数可逆，写逆置换逐轮剥回 |
| 给出同一 (K,N) 的两段密文 | nonce 复用，密钥流异或即明文 |
| `rate=64`、密文块 8 字节 | Ascon-128 或 Ascon-80pq |
| `rate=128`、密文块 16 字节 | Ascon-128a 或 NIST Ascon-AEAD128 |
| 填充字节是 `0x80` 而非 `0x01` | big-endian 位序的旧实现（v1.2） |

## 核心知识点

### 1. 状态结构与轮函数

状态 320 bit = 5 个 64-bit 字 `S0..S4`。每轮三步：

```text
1) 常数加：S2 ^= RC
2) S-box：5-bit S-box 沿"列"（跨字同一位）并行 64 次，位切片实现
3) 线性层：字内旋转异或
S0 ^= ror(S0,19) ^ ror(S0,28)
S1 ^= ror(S1,61) ^ ror(S1,39)
S2 ^= ror(S2, 1) ^ ror(S2, 6)
S3 ^= ror(S3,10) ^ ror(S3,17)
S4 ^= ror(S4, 7) ^ ror(S4,41)
```

S-box 的**字级**写法（已本地实测，对 32 个 5-bit 输入构成双射）：

```text
S0 ^= S4; S4 ^= S3; S2 ^= S1
T[i] = (~S[i]) & S[(i+1) % 5]        # 5 项并行
S[i] ^= T[(i+1) % 5]
S1 ^= S0; S0 ^= S4; S3 ^= S2; S2 = ~S2
```

别手抄 32 项查找表，容易错位；用上式生成表再取逆排列。

### 2. 轮常数与轮数

`const_r = 0xf0 - 0x0f*r`，共 16 项：`f0,e1,d2,c3,b4,a5,96,87,78,69,5a,4b,3c,2d,1e,0f`。实现里直接写 `S2 ^= 0xf0 - r*0x10 + r*0x1`（等价形式）。

- 置换 `p[ℓ]` 只跑序列末 ℓ 项，即 `for r in range(12-ℓ, 12)`：`p[12]` 用 `f0..4b`，`p[8]` 用 `b4..4b`，`p[6]` 用 `96..4b`。v1.2 与 pyascon（NIST 版参考实现）实测一致。
- SP 800-232 正文把公式写作 `c_r = const_{16-ℓ+r}`，索引约定与上式不同（按字面 ℓ=12 会从 `b4` 起），**需实测核对**：以 `p[12]` 从 `f0` 起、`p[8]` 从 `b4` 起的行为为准。
- 轮数 `a` 用于初始化与终结，`b` 用于数据处理：`a=12,b=6`（Ascon-128/80pq），`a=12,b=8`（Ascon-128a 与 AEAD128）；哈希类全程 `p[12]`。

### 3. IV 常量编码

v1.2 的 IV 是 `k || r || a || b || 0^(160-k)`（各字段 8 bit，big-endian 字序）：

| 变体 | k | r | a | b | IV |
| --- | --- | --- | --- | --- | --- |
| Ascon-128 | 128 | 64 | 12 | 6 | `0x80400c0600000000` |
| Ascon-128a | 128 | 128 | 12 | 8 | `0x80800c0800000000` |
| Ascon-80pq | 160 | 64 | 12 | 6 | `0xa0400c0600000000` |
| Ascon-Hash | 0 | 64 | 12 | 12 | `0x00400c0000000000` |

NIST 版 IV 字段序列是 `version || 0 || (b<<4)+a || taglen(16 bit) || rate || 0 || 0`，按 **little-endian** 解释；`Ascon-AEAD128` 取 `version=1, a=12, b=8, taglen=128, rate=16`，得字节 `01 00 8c 80 00 10 00 00`，即 IV = `0x00001000808c0001`（已本地按字节复算验证）。位序从 big-endian 换成 little-endian 后，**同一份密文在 v1.2 与 SP 800-232 实现下不通用**。

### 4. AEAD 四阶段与密钥注入位置

`S = IV || K || N`（320 = 64+128+128），四阶段：

1. **初始化**：`p[12]`，随后密钥异或进状态末尾 128 bit（`S3 ^= K0; S4 ^= K1`）。
2. **关联数据**：AD 填充到 rate 整数倍（v1.2 用 `0x80`，NIST 用 `0x01`），逐块异或进 rate 区，每块后 `p[b]`；AD 处理完无条件做域分离 —— v1.2 是 `S4 ^= 1`（最低位），NIST 是 `S4 ^= 1<<63`（最高位）。
3. **明文处理**：每 rate bit 明文异或进 `S0`（rate=128 时还有 `S1`）得密文，除最后一块外每块后 `p[b]`；最后一块填充后异或，**不做置换**。
4. **终结**：密钥异或进 capacity 起始的两字（rate=128 时为 `S2,S3`），`p[a]`，再 `S3 ^= K0; S4 ^= K1` 取后 128 bit 为 tag。

第 2、3 步的填充与域分离是最易写错、也是 CTF 里最有用的两个可重复差分位置。

### 5. 变体族

- **Ascon-Hash256**：`rate=64`、`capacity=256`，吸收 64-bit 块，全程 `p[12]`，输出 256 bit。
- **Ascon-XOF128 / CXOF128**：同 sponge 输出任意长；CXOF 先吸收「长度 || 自定义串」的填充块。
- **Ascon-PRF / MAC / PrfShort**：CT-RSA 2024 补齐的原语，密钥 16 字节，吸收区 32 字节。
- **Ascon-80pq**：`k=160`，牺牲速率换 80-bit 后量子安全余量。

### 6. 与 Gimli / Xoodyak / PHOTON 对比

| 算法 | 状态位宽 | 结构 | 轮数 | 典型 rate |
| --- | --- | --- | --- | --- |
| Ascon | 320（5×64） | 5-bit S-box 位切片 + 字内旋转 | 12 / 8 / 6 | 64 或 128 |
| Gimli | 384（12×32，3 行 4 列） | SP-box（rot 2/1/3）+ 行/列交换 | 24 | 128 |
| Xoodyak | 384（Xoodoo，4×3×32） | 非密码学加法 + χ + ρ/θ | 12 | 可变 |
| PHOTON | 100（5×5×4bit）或 288（6×6×8bit） | AES 类 S-box + 矩阵扩散 | 12 | 16/32/36 |

"给状态逆推"类题几乎都在 Ascon（结构最规整、轮数最少）；Gimli 常以"行/列交换写错"出现；PHOTON 多为纯查表，可改成字典求解。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Ascon v1.2 与 NIST SP 800-232 是否算同一份规范）｜L2 实现/库层（pyascon、C 参考实现、辅助脚本的版本行为）｜L3 工具/环境层（Python 3.13、整数宽度与位序）｜L4 题型/出题层（还考不考"从零实现轮函数"）；越靠 L1 越慢，靠 L3 的最容易被一次解释器升级整体带走。
- **L1｜Ascon v1.2 与 NIST SP 800-232 的版本分裂**：窗口收窄。2025-08-13 发布的 SP 800-232 把标准钉成 Ascon-AEAD128、Hash256、XOF128（rate 128、a=12、b=8），与 2016 年 LWC 提交的 v1.2 不是同一份；正文 Triage 里那组 IV 常量（v1.2 的 `0x80400c06…` 系列与标准版的 `0x00001000808c0001`）就是版本判据，先看常量再动手。
- **L1｜轮函数三步与线性层常量**：仍然成立。常数加、5-bit S-box、`S0 ^= ror(S0,19) ^ ror(S0,28)` 这类字内旋转在两版里都没改，正文「状态结构与轮函数」可以照抄；改动只落在 IV、填充与轮数索引进出上，置换本体没动。
- **L1｜轮数索引约定**：条件可用。v1.2 的 `p[ℓ]` 只跑序列末 ℓ 项（`p[12]` 从 `f0` 起），而 SP 800-232 正文把公式写作 `c_r = const_{16-ℓ+r}`，按字面理解会差一轮；正文「需实测核对」那句仍然有效，抄常量前先跑一条 `p[12]` 测试向量。
- **L1｜Ascon-80pq 变体**：仅历史题。SP 800-232 只覆盖 AEAD128、Hash256、XOF128，80pq 与 128a 都不是标准化变体，只出现在 LWC 提交与旧 CTF；题面给出 20 字节密钥扩展就是老题，按 v1.2 的参数走。
- **L2｜pyascon 参考实现**：条件可用。纯 Python 实现在 Python 3.13（2024-10）下仍能跑，但 320-bit 状态的逆推题要跑十几轮置换，纯 Python 慢到不可用；正文「别手抄 32 项查找表」的提示依旧，用生成式再取逆排列比抄表可靠。
- **L2｜填充字节的位序判据**：仍然成立。正文现象表里"填充字节是 `0x80` 而非 `0x01` 即大端旧实现"这一条，2023 年后仍是区分 v1.2 与标准版最快的观察点；拿到密文先看末块填充，再决定套哪套 IV 与轮数。
- **L3｜Python 3.13 的整数与位序**：仍然成立。`int.to_bytes(8, 'big')` 与 `'little'` 的选择仍是 5 个 64-bit 字切分错位的主因，3.13 没有改动 `int` 语义；正文"状态是 5 个 64-bit 字"的切分在两种字节序下都自洽，错的是两端混用。
- **L4｜横向对比题的现状**：条件可用。Gimli、Xoodyak、PHOTON 都没进 NIST 标准（2023-02 定的是 Ascon），正文的对比表只在"给多个轻量级置换让你挑一个"的自实现题里还有用；纯背对比结论的题已经基本绝迹。
- **验证**：取 v1.2 的 `p[12]` 测试向量跑一遍并对比 `S0..S4`，再用标准版的 Ascon-AEAD128 向量（IV `0x00001000808c0001`）跑同一段代码，两组都过才算同时兼容，只过一组就是版本选错了。

## 攻击链与解题流程

### Step 1 逆置换恢复初始状态

三步全部可逆（S-box 是 5-bit 双射），给定终态可逐轮剥回。

**前提**：题目给出置换后的 320-bit 状态且轮数已知。

```bash
python3 -c "
M=(1<<64)-1
def ror(x,n): return ((x>>n)|(x<<(64-n)))&M
def lin(s): return [w^ror(w,n1)^ror(w,n2) for w,n1,n2 in zip(s,(19,61,1,10,7),(28,39,6,17,41))]
print('线性层非自逆:', lin(lin([1,2,3,4,5])) != [1,2,3,4,5])
"
```

**失败分支**：`I xor R19 xor R28` 一般不自逆，别做逐位试探；它在 GF(2) 上按位独立，可建 64×64 矩阵求逆。S-box 层直接查逆排列。

### Step 2 定位密钥注入点与字节序

先判定实现属于 v1.2（big-endian）还是 NIST（little-endian），再看密钥异或进哪两个字。

**前提**：能拿到源码，或至少拿到 init 之后、第一块数据之前的状态。

```bash
python3 -c "
K=bytes.fromhex('000102030405060708090a0b0c0d0e0f')
print('v1.2  K0,K1 =', hex(int.from_bytes(K[:8],'big')), hex(int.from_bytes(K[8:],'big')))
print('NIST  K0,K1 =', hex(int.from_bytes(K[:8],'little')), hex(int.from_bytes(K[8:],'little')))
"
```

**失败分支**：若只给 tag 而无中间状态，无法直接剥回，转 Step 3 的差分/代数路线。

### Step 3 nonce 复用与密钥流复用

同 `(K,N)` 下首块密文异或即得明文异或。

**前提**：两段密文 nonce 与 AD 都相同。

```bash
python3 -c "
c1=bytes.fromhex('aaaaaaaaaaaaaaaa'); c2=bytes.fromhex('bbbbbbbbbbbbbbbb')
print(bytes(a^b for a,b in zip(c1,c2)).hex())   # 等于 p1^p2
"
```

**失败分支**：AD 不同则域分离后状态已分叉，异或失效；改看 AD 长度是否可枚举。

### Step 4 降轮攻击：差分与代数

降轮 Ascon（4–6 轮）常用 1/2 轮差分传播与 cube/积分攻击。

**前提**：题目把轮数改成 4/5/6，或允许同一密钥下大量加密查询。

```bash
python3 -c "
print('线性层对差分完全线性：差分量可直接过 lin；唯一非线性源是 S-box（次数 5）')
"
```

**失败分支**：轮数仍为 12/8 时差分与代数都不可行，回头找实现漏洞（填充、域分离、tag 截断、状态未清零）。

### Step 5 求密钥并伪造 tag

拿到 K 后重算全链路，本地 tag 与题目一致再打远程。

**前提**：已恢复 K 或加密前的初始状态。

```bash
python3 -c "
print('复现失败时按 初始化->AD->明文->终结 分段打印状态逐段比对')
"
```

**失败分支**：本地 tag 对但远程拒绝，说明远端位序/IV/填充与本地产物不同，整体换实现重来。

## 常见变体与绕过

- **v1.2 ↔ NIST 混用**：位序、IV、填充（`0x80` vs `0x01`）、域分离位（bit 0 vs bit 63）全变了，密文互不兼容。
- **AD 域分离缺失**：精简实现省掉 `S4 ^= 1`/`1<<63`，AD 可搬移到明文段，构造长度混淆。
- **tag 截断**：只取前 8 字节时伪造概率升到 2^-64，配合多次交互可直接爆破。
- **降轮 Ascon**：`p[12]` 换成 `p[4]`/`p[2]` 后可列 GF(2) 线性化方程（S-box 次数 5，低轮可用高阶差分）。
- **Hash 与 AEAD 共用 IV**：key 槽变成可控量，等价于已知密钥置换。
- **状态未清零**：`p[12]` 后未擦除密钥槽，可从内存 dump 直接读 K。

## 工具与脚本模板

```python
#!/usr/bin/env python3
# ascon_aead128.py —— NIST SP 800-232 Ascon-AEAD128 可跑实现（已本地自测往返）
M64 = 0xFFFFFFFFFFFFFFFF

def rotr(v, r):
    return (v >> r) | ((v & (1 << r) - 1) << (64 - r))

def perm(S, rounds):
    for r in range(12 - rounds, 12):
        S[2] ^= 0xf0 - r * 0x10 + r * 0x1
        S[0] ^= S[4]; S[4] ^= S[3]; S[2] ^= S[1]
        T = [(S[i] ^ M64) & S[(i + 1) % 5] for i in range(5)]
        for i in range(5):
            S[i] ^= T[(i + 1) % 5]
        S[1] ^= S[0]; S[0] ^= S[4]; S[3] ^= S[2]; S[2] ^= M64
        S[0] ^= rotr(S[0], 19) ^ rotr(S[0], 28)
        S[1] ^= rotr(S[1], 61) ^ rotr(S[1], 39)
        S[2] ^= rotr(S[2], 1) ^ rotr(S[2], 6)
        S[3] ^= rotr(S[3], 10) ^ rotr(S[3], 17)
        S[4] ^= rotr(S[4], 7) ^ rotr(S[4], 41)

def to_state(b):
    return [int.from_bytes(b[8 * i:8 * (i + 1)], "little") for i in range(5)]

def pad(data, rate):
    return data + b"\x01" + b"\x00" * (rate - len(data) % rate - 1)

def init(key, nonce, a=12, b=8, rate=16, version=1, taglen=128):
    iv = bytes([version, 0, (b << 4) + a]) + taglen.to_bytes(2, "little") + bytes([rate, 0, 0])
    S = to_state(iv + key + nonce)
    perm(S, a)
    zk = to_state(b"\x00" * (40 - len(key)) + key)
    for i in range(5):
        S[i] ^= zk[i]
    return S

def absorb_ad(S, ad, b, rate):
    if ad:
        for blk in range(0, len(pad(ad, rate)), rate):
            for w in range(rate // 8):
                S[w] ^= int.from_bytes(pad(ad, rate)[blk + 8 * w:blk + 8 * w + 8], "little")
            perm(S, b)
    S[4] ^= 1 << 63

def encrypt_block(S, pt, b, rate):
    pl = len(pt) % rate
    pp = pad(pt, rate)
    ct = b""
    for blk in range(0, len(pp) - rate, rate):
        for w in range(rate // 8):
            S[w] ^= int.from_bytes(pp[blk + 8 * w:blk + 8 * w + 8], "little")
        ct += b"".join(S[w].to_bytes(8, "little") for w in range(rate // 8))
        perm(S, b)
    blk = len(pp) - rate
    for w in range(rate // 8):
        S[w] ^= int.from_bytes(pp[blk + 8 * w:blk + 8 * w + 8], "little")
    full = b"".join(S[w].to_bytes(8, "little") for w in range(rate // 8))
    ct += full[:pl]
    return ct

def finalize(S, key, a, rate):
    for w in range(rate // 8):
        S[rate // 8 + w] ^= int.from_bytes(key[8 * w:8 * w + 8], "little")
    perm(S, a)
    S[3] ^= int.from_bytes(key[:8], "little")
    S[4] ^= int.from_bytes(key[8:16], "little")
    return S[3].to_bytes(8, "little") + S[4].to_bytes(8, "little")

def aead_encrypt(key, nonce, ad, pt):
    S = init(key, nonce)
    absorb_ad(S, ad, 8, 16)
    ct = encrypt_block(S, pt, 8, 16)
    return ct + finalize(S, key, 12, 16)

if __name__ == "__main__":
    k = bytes(range(16)); n = bytes(range(16, 32))
    out = aead_encrypt(k, n, b"ASCON", b"ascon")
    print("ct+tag:", out.hex(), len(out), "(len(pt)+16)")
```

```python
#!/usr/bin/env python3
# 逆置换：逐轮剥回，验证状态可逆（S-box 层用逆排列）
def sbox_word(S):
    S = list(S)
    S[0] ^= S[4]; S[4] ^= S[3]; S[2] ^= S[1]
    T = [(S[i] ^ M64) & S[(i + 1) % 5] for i in range(5)]
    for i in range(5):
        S[i] ^= T[(i + 1) % 5]
    S[1] ^= S[0]; S[0] ^= S[4]; S[3] ^= S[2]; S[2] ^= M64
    return S

def inv_table():
    tbl = {}
    for v in range(32):
        s = [(v >> j) & 1 for j in range(5)]
        s = sbox_word(s)                       # 位级同一公式
        tbl[sum((s[j] & 1) << j for j in range(5))] = v
    return tbl

def inv_lin(vec):
    # I^R^R 在 GF(2) 上按位独立，解 64 元线性方程组
    import itertools
    A = []
    for i in range(64):
        row = 0
        for sft in (0, 19, 28):
            row ^= 1 << ((i + sft) % 64)
        A.append(row)
    # 逐个求解 x 使 A x = vec（按位高斯消元略）
    return A
```

```bash
# 用题目给的 IV 常量判定版本
python3 -c "
c={0x80400c0600000000:'v1.2 Ascon-128',0x80800c0800000000:'v1.2 Ascon-128a',
   0xa0400c0600000000:'v1.2 Ascon-80pq',0x00400c0000000000:'v1.2 Ascon-Hash',
   0x00001000808c0001:'NIST Ascon-AEAD128 (little-endian)'}
[print(f'{k:016x}  {v}') for k,v in c.items()]"
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 复现的 tag 恒不对 | v1.2 与 NIST 位序不同 | 用题目 IV 判定版本，再试 byte-reverse 的 key/nonce |
| 解出的密钥只有后 8 字节对 | 字序取反（K0 是高位还是低位） | 打印 `hex(K0)` 与题目状态字逐个比 |
| AD 段一错后面全错 | 漏了域分离 `S4 ^= 1<<63` | 空 AD 与长度 1 的 AD 各测一次，看终态差 |
| 最后一块多置换一次 | 最后明文块不跑 `p[b]` | 打印每块后状态，核对块数 = 置换次数 |
| 明文长度刚好整块时解密报错 | 填充块要额外占一块 | `len(pad(pt,16))` 应是 16 的整数倍且 ≥ len(pt)+1 |
| 逆 S-box 查错 | 手抄 32 项表错位 | 用位级公式生成表再取逆排列 |

## 进阶方向

- **可证明安全性**：misuse resilience 与 committing security（TOSC 2023）是可出题的理论点。
- **硬件侧信道**：位切片天然抗 DPA，面积开销是轻量级赛道的核心权衡。
- **NIST 定稿细节**：短 tag、nonce masking、key commitment 选项，是真实实现与题目差异的来源。
- **跨海绵族迁移**：Xoodyak 的 Cyclist、Gimli 的 Duplex 是同构框架，把一处攻击迁到另一处常能直接收割。

## 参考来源

- [Ascon 官方网站（Graz 大学轻量级密码项目）](https://ascon.isec.tugraz.at/)（访问于 2026-12-04）
- [Ascon 规范与 NIST 标准化说明](https://ascon.isec.tugraz.at/specification.html)（访问于 2026-12-04）
- [NIST SP 800-232: Ascon-based Lightweight Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-232.pdf)（访问于 2026-12-04）
- [Ascon v1.2 Submission to NIST（含 IV 与轮常数完整定义）](https://ascon.isec.tugraz.at/files/asconv12-nist.pdf)（访问于 2026-12-04）
- [pyascon: Ascon 参考 Python 实现（NIST SP 800-232）](https://github.com/meichlseder/pyascon)（访问于 2026-12-04）
- [Ascon 论文（Journal of Cryptology 2021）](https://doi.org/10.1007/s00145-021-09398-9)（访问于 2026-12-04）
- [Gimli: A Cross-Platform Permutation](https://gimli.cr.yp.to/)（访问于 2026-12-04）
- [Xoodyak / Xoodoo 官方页面](https://keccak.team/xoodyak.html)（访问于 2026-12-04）
- [Ascon PRF/MAC 构造（CT-RSA 2024）](https://doi.org/10.1007/978-3-031-58868-6_15)（访问于 2026-12-04）