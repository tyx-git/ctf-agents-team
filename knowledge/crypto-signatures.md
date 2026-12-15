---
title: CTF Crypto - 数字签名：RSA、DSA 与 ECDSA
categories: ["crypto"]
topics:
  - RSA signature
  - PKCS#1 v1.5
  - e=3 forgery
  - DSA
  - ECDSA
  - nonce reuse
  - Bleichenbacher
signals:
  - signature
  - sign
  - verify
  - ecdsa
  - dsa
  - pkcs1
  - nonce
  - e=3
load_when: 题目给出签名/验签接口、RSA 签名、DSA/ECDSA 参数或 nonce，需要伪造签名或恢复私钥。
---

# CTF Crypto - 数字签名：RSA、DSA 与 ECDSA

> **适用版本**: OpenSSL 3.x、pycryptodome 3.19、ecdsa 0.18、SageMath 10.x（2026）
> **最后更新**: 2026-12-14
> **覆盖**: PKCS#1 v1.5 的 `00 01 FF…` 编码、e=3 的 Bleichenbacher 立方根伪造、DSA k 泄露、ECDSA nonce 重用、Bellcore 故障攻击
> **参考**: RFC 8017、Bleichenbacher 2006、Boneh–Venkatesan、CryptoHack 签名课
> **边界**: ECDSA 的 HNP 格与偏置 nonce 见 `knowledge/crypto-hnp-ecdsa.md`，门限/BLS 签名见 `knowledge/crypto-threshold-signatures.md` 与 `knowledge/crypto-bls-signature.md`，Schnorr/EdDSA 见 `knowledge/crypto-schnorr-eddsa.md`

---

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

签名题的入口是“**验签逻辑**”：验的是什么、编码是否严格、nonce 从哪来。先读代码，再决定伪造还是恢复私钥。

五分钟内做完：

1. 找验签代码：`verify(m, s)` 是否直接比较 `pow(s, e, n) == m`。
2. 看是否有 hash/编码（PKCS#1 v1.5、PSS、ASN.1）。
3. DSA/ECDSA：找 `k` 的来源（随机？固定？时间？）。
4. 看能否拿到两条签名（相同 k 就恢复私钥）。
5. 看 `e` 是否为 3、`n` 是否异常、是否有 CRT 故障。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `s^e == m` 直接验 | 教科书 RSA | 伪造/乘法同态 |
| e=3 且无填充 | 立方根伪造 | 构造完全立方 |
| 签名可乘 | 同态伪造 | `s1*s2` 对应 `m1*m2` |
| 两条签名 k 相同 | nonce 重用 | 解方程恢复私钥 |
| k 有偏置/短 | 格攻击 | 收集多条签名做 LLL |
| 验签报 padding 错 | PKCS#1 v1.5 | Bleichenbacher/严格性 |

## 核心知识点

### 签名模型

- **RSA**：`s = m^d mod n`，验签 `s^e mod n == m`（或 `H(m)`）。
- **DSA**：`r = g^k mod p mod q`，`s = k^{-1}(H(m)+x r) mod q`。
- **ECDSA**：同上，`r` 是 `kG` 的 x 坐标。
- **Schnorr/EdDSA**：`s = k + x*H(R||m)`。

私钥是 `d`（RSA）或 `x`（DSA/ECDSA）。攻击目标通常是伪造签名或恢复 `x`。

### 教科书 RSA 签名伪造

无 hash/无填充时：

- **任意伪造**：选 `s`，令 `m = s^e mod n`，则 `(m, s)` 是合法签名（“存在性伪造”）。
- **乘法同态**：`s1*s2` 是 `m1*m2` 的签名。
- **小指数**：`e=3` 且 `m` 小，`s = m^{1/3}`（整数开方）。

CTF 里常要求“对指定 `m` 伪造”，若 `m` 可分解为已知签名的乘积即可。

### e=3 与 Bleichenbacher

**e=3 无填充**：构造 `m` 为完全立方数，`s = round(m^{1/3})`。

**Bleichenbacher（PKCS#1 v1.5）**：验签只检查开头 `00 01 FF...` 而不检查结尾，可把签名数放大到 `s + k*n` 使其立方后落在合法区间：

```
s' = s + k*n  →  (s')^3 的编码以 00 01 FF 开头
```

用 `k` 的搜索或直接构造。条件：`e=3`、验签不严格。

### PKCS#1 v1.5 细节

编码：`00 01 FF FF ... FF 00 <DigestInfo>`。

常见缺陷：

- 不校验 `FF` 数量；
- 不校验 `00` 分隔；
- 不比对完整 `DigestInfo`（只比 hash）；
- 允许 `00 01 00 ...`。

严格实现应重编码后整体比较。CTF 里“只比 hash”就能用任意编码伪造。

### DSA 与 nonce

DSA 签名：

```
r = (g^k mod p) mod q
s = k^{-1}(H(m) + x*r) mod q
```

**k 重用**：两条签名 `k` 相同 → `r` 相同：

```
k = (H(m1) - H(m2)) * (s1 - s2)^{-1} mod q
x = (s1*k - H(m1)) * r^{-1} mod q
```

**k 偏置/短**：`k` 只有部分比特泄露 → 格攻击（Hidden Number Problem）。

**k 可预测**：时间/计数器/PRNG 弱。

### ECDSA 与 nonce

同 DSA，只是 `r = (kG).x mod n`：

```
s = k^{-1}(H(m) + x*r) mod n
```

- **k 重用**：同式恢复 `x`；
- **k 偏置**：LLL；
- **无效曲线/参数**：`G` 不在曲线上；
- **签名可延展**：`(r, -s)` 也合法（比特币问题）。

工具：`ecdsa` 库、Sage 的 `EllipticCurve`。

### 故障与实现缺陷

- **RSA-CRT 故障**：一次错误签名可分解 `n`（`gcd(s^e - m, n)`）。
- **DSA 的 `k` 由 `rand()`**：预测 PRNG。
- **签名比较非恒定时间**：侧信道（少见）。
- **哈希可延展**：`H(m1||m2)` 长度扩展（见 hash 文件）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（RFC 8017、FIPS 186-5 是否仍批准该签名方案）｜L2 实现/库层（OpenSSL 3.x、pycryptodome、python-ecdsa 的具体版本行为）｜L3 工具/环境层（Python 版本、交互时限、验签器严不严格）｜L4 题型/出题层（还给不给一个只比 `pow(s,e,n)` 的验签函数）；越靠 L1 失效越慢，越靠 L3 越容易被一次运行时升级整体带走。
- **L1｜教科书 RSA 伪造与乘法同态**：仍然成立。`s^e mod n == m` 没有哈希也没有编码，所以“任选 `s` 反推 `m`”和“`s1*s2` 对应 `m1*m2`”都是恒等式；真正消失的是入口——任何走 RFC 8017 的实现都不会暴露裸指纹验签，2023 年后能碰到它的只剩出题人自己写 verify 的题面。
- **L1｜e=3 与 PKCS#1 v1.5 的 Bleichenbacher 尾段缺陷**：条件可用。只检查 `00 01 FF` 开头、不检查结尾 `00` 与 DigestInfo 的那个缺陷，从来没有被标准修掉，问题是还有谁这么写；Go 的 crypto/rsa 与 Java 的 JCA 在默认验签路径上就比对完整 DigestInfo，所以这条只在题目把验签手写成幂比较时成立。
- **L1｜DSA 与 nonce 重用**：仅历史题。FIPS 186-5（2023-02-01 生效）明确 DSA 不再被批准用于签名生成、只保留验签，新协议侧不会再有部署；但本文的 `k` 恢复方程是线性代数恒等式，纯代数部分仍然成立，战场只剩自实现的 sign 接口与 `k` 偏置两条路。
- **L1｜ECDSA 的 nonce 偏置与格攻击**：仍然成立。`k` 低比特泄露或部分已知时的 HNP 加 LLL 不依赖具体曲线实现，Sage 10.7（2025-08）的 LLL 仍能在 256 位曲线、几十条签名内出私钥；前提是题目每条签名真的换一个 `k`，若 `k` 固定则退化成两条签名解方程，反而更好打。
- **L2｜python-ecdsa 0.18 的确定性 `k`**：窗口收窄。0.18（2022-11）起 `SigningKey.sign()` 默认按 RFC 6979 生成确定性 nonce，FIPS 186-5 也把确定性 ECDSA 写进标准；于是“随机数坏了”的题不能再直接调库复现，要么显式传 `k=`，要么自己实现签名流程。
- **L2｜pycryptodome 3.20（2024-05）的签名接口**：仍然成立。`Crypto.Signature.pkcs1_15` 与 `pss` 的用法未变（先 `new(key, hash)` 再 `sign`/`verify`），仍是照本文复现 PKCS#1 v1.5 编码最快的路径；注意 `pss` 的 salt 默认等于摘要长度，和题面给的编码长度对不上时要显式指定。
- **L2｜OpenSSL 3.x 的安全级别与 SHA-1**：窗口收窄。1.1.1 起默认 `SECLEVEL=1`、3.x 延续：SHA-1 签名的证书链在 TLS 握手里直接被拒，要 `@SECLEVEL=0` 才放行；所以“用 `openssl dgst -sha1` 造签名喂给真实服务端”这条路不通，只在题目自建验签里有效。
- **L2｜RSA-CRT 故障攻击**：条件可用。单条签名出故障时 `gcd(s^e - m, n)` 直接给因子，这条结论没变；但 OpenSSL 3.x 的私钥运算默认开 blinding，正常栈里拿不到可用的故障签名，只有题目故意关掉校验或自己写 `pow(d)` 时才成立。
- **L3｜交互时限与脚本化伪造**：条件可用。2023 年后主流平台把 crypto 交互题压到 2–3 分钟连接窗口，Bleichenbacher 里对 `k` 的线性搜索要先在本地把目标区间算好再反解，别在远端边搜边算；每轮先在本地 `pow` 验一遍再发，能省掉一半往返。
- **L4｜题型迁移**：仍然成立但重心外移。2015–2019 以“给 `(n,e,m,s)` 让你伪造”为主，2023 年后更多是“给一个带验签和限速的服务”，判据从“能不能分解 `n`”变成“能不能找到验签里没检查的那一段”，本文的编码严格性检查因此比公式推导更关键。
- **验证**：先 `python -c "import Crypto, ecdsa; print(Crypto.__version__, ecdsa.__version__)"` 与 `openssl version -a` 对齐版本，再对同一组 `(m, s)` 分别用手写的 `pow(s, e, n)` 与 `openssl dgst -verify` 各验一次；前者接受、后者拒绝，就说明题面的宽松验签还活着，本文的 Bleichenbacher 与教科书伪造两条路都成立。

## 攻击链与解题流程

### Step 1：读验签代码与参数

**前置条件**：给签名/验签接口或一段验签源码，目标是伪造签名或恢复私钥。

**命令**：

```python
from Crypto.PublicKey import RSA
key = RSA.import_key(open('pub.pem').read())
print(key.n.bit_length(), key.e)      # e=3 是重点信号
# 从源码确认：hash 函数、DigestInfo、是否严格解析 EM、比较方式
```

定档四件事：① 方案（RSA PKCS#1 v1.5 / PSS / DSA / ECDSA / EdDSA）；② `e` 的值（`e=3` 才有小指数伪造空间）；③ 编码是否严格（是否检查 `00 01 FF…FF 00 DigestInfo` 的每个字节，还是只取尾部哈希比较）；④ 参数与接口（能不能拿到多条签名、能不能选择消息）。`e=3` 加「宽松验签」是 CTF 最常见的组合。

**预期输出**：方案、`n/e`、`q/曲线参数`、哈希与编码规则、可用的签名样本。

**失败分支**：① 方案是 PSS/EdDSA → 无确定性编码，转 nonce/实现漏洞；② 拿不到公钥 → 从两条签名反推 `n`（`gcd(s1^e - m1, s2^e - m2)`）；③ 接口只回布尔 → 转逐字节/时序侧信道。

### Step 2：PKCS#1 v1.5 编码与教科书 RSA 伪造

**前置条件**：验签把签名做 `s^e mod n` 后按 PKCS#1 v1.5 解析，`e` 较小或验签宽松。

**命令**：

```python
from Crypto.Hash import SHA256
from Crypto.Util.asn1 import DerSequence
h = SHA256.new(b'msg').digest()
digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + h
n, e = ...
k = (n.bit_length() + 7) // 8
em = b'\x00\x01' + b'\xff' * (k - len(digest_info) - 3) + b'\x00' + digest_info
print(em[:4].hex(), em[-len(digest_info):].hex())
```

`EM = 0x00 || 0x01 || PS(0xFF 至少 8 字节) || 0x00 || DigestInfo`，`DigestInfo` 是 DER 编码的 `SEQUENCE{ AlgorithmIdentifier, OCTET STRING(hash) }`，SHA-256 的前缀固定为 `3031300d060960864801650304020105000420`。教科书 RSA 是乘性的：`s = s1·s2 mod n` 对应 `m = m1·m2`，所以若能拿到两条消息的签名，就能伪造它们乘积的签名（若验签不校验语义）。`e=3` 且消息短到 `m^3 < n` 时，直接对 `m` 开立方就是签名，不需要私钥。

**预期输出**：合法的 `EM` 字节串、乘积签名、或直接立方根签名。

**失败分支**：① 验签严格检查全串 → 乘积伪造失效；② `m^3 ≥ n` → 走 Step 3 的 Bleichenbacher；③ DigestInfo 前缀不匹配 → 按实际哈希换 DER 前缀。

### Step 3：e=3 的 Bleichenbacher 立方根伪造

**前置条件**：`e=3`，验签只比较 `EM` 尾部哈希、忽略 `FF` 填充长度或 `00` 分隔。

**命令**：

```python
from gmpy2 import iroot
n = ...
digest_info = bytes.fromhex('3031300d...0420') + h
k = (n.bit_length() + 7) // 8
# 目标：s^3 mod n 的前缀是 00 01 FF...，尾部是 digest_info
target_prefix = b'\x00\x01' + b'\xff' * 8
for pad_len in range(8, 64):
    em = b'\x00\x01' + b'\xff' * pad_len + b'\x00' + digest_info
    m = int.from_bytes(em + b'\x00' * (k - len(em)), 'big')
    s, exact = iroot(m, 3)
    for delta in range(-4, 5):
        cand = int(s) + delta
        if cand <= 0: continue
        got = pow(cand, 3, n).to_bytes(k, 'big')
        if got.startswith(b'\x00\x01\xff') and got.endswith(digest_info):
            print('forged s =', cand); break
```

原理：找整数 `s` 使 `s^3` 在最高字节上形如 `00 01 FF…FF 00 || DigestInfo`，低位的垃圾字节被宽松验签忽略。做法是把「带任意低位」的目标 `m` 直接开立方取整，再在附近微调（`s±1..4`），逐个检查 `s^3 mod n` 的前缀与后缀。`e=3` 时 `s ≈ m^{1/3} ≈ 2^{8k/3}`，搜索空间很小；`e` 越大越难，通常只在 `e=3` 可行。

**预期输出**：一个通过验签的伪造签名 `s`。

**失败分支**：① 前缀检查过严（`FF` 长度必须精确）→ 调整 `pad_len` 枚举；② 后缀必须精确匹配 → 用 Step 2 的构造或转哈希碰撞；③ `e` 不是 3 → 放弃小指数路线。

### Step 4：DSA/ECDSA 的 nonce 与故障攻击

**前置条件**：有多条 `(r, s, H(m))` 签名，`r` 重复或 `k` 有偏置/泄露。

**命令**：

```python
q = ...
# k 重用：两条签名 r 相同
k = (h1 - h2) * pow(s1 - s2, -1, q) % q
x = (s1 * k - h1) * pow(r, -1, q) % q
# 验证：pow(g, k, p) % q == r
print(x)
# Bellcore 故障：同一条消息签两次，其中一次 CRT 出错
from math import gcd
p = gcd(sig_good - sig_fault, n)     # RSA-CRT 场景
```

DSA/ECDSA 的方程是 `s = k^{-1}(H(m) + x·r) mod q`，`r = (g^k mod p) mod q`。两条签名 `r` 相同说明 `k` 复用，直接解出 `x`；`k` 只泄露部分位时用 HNP 格（见边界篇）。Bellcore 故障攻击针对 CRT 实现：同一条消息在故障下签两次，正确与错误的签名之差是 `q` 的倍数，`gcd(σ - σ', n)` 直接分解 `n`；DSA 的对应版本是「`k` 计算受故障影响」，两条签名相减可消去 `x` 解出 `k`。

**预期输出**：私钥 `x`、或分解出的 `p/q`。

**失败分支**：① `r` 都不同且 `k` 无偏置 → 放弃，转实现漏洞（随机源可预测）；② 分母为 0 → `s1 == s2`，说明消息/签名重复；③ 故障样本不触发 → 需要能重复触发同一错误（电压/时钟/行注入）。

### Step 5：提交与验证

**前置条件**：已得到伪造签名或私钥。

**命令**：

```python
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
key = RSA.import_key(open('pub.pem').read())
pkcs1_15.new(key).verify(SHA256.new(b'msg'), sig)   # 本地先过
```

验证顺序：本地用同一套库验签 → 检查 `pow(s, e, n)` 的完整字节串是否等于构造的 `EM` → 提交远程 → flag 到手后再复算一次。远程失败时优先怀疑三处：`DigestInfo` 前缀（密码学库版本差异）、哈希是否先做截断（DSA 取 `q` 位）、签名编码（DER 的 `r/s` 是否带前导零、是否被 base64 再包一层）。

**预期输出**：远程返回 flag；本地验签通过。

**失败分支**：① 本地过、远程不过 → 远程库版本/编码不同，按它用的库重算；② 两边都不过 → 回到 Step 1 确认参数；③ 只回「invalid」→ 用差分试出它到底检查了哪些字节。

## 常见变体与绕过


- **PSS 随机化**：难伪造，找 nonce/实现问题。
- **EdDSA**：`k` 由 `H(seed||m)` 确定，重用无直接泄露（但可找实现 bug）。
- **多签名聚合**：BLS 等，找 rogue key。
- **证书链**：自签/弱校验。
- **阈值签名**：份额泄露。
- **PSS 随机化**：无确定性编码，转 nonce/实现问题。
- **EdDSA**：`k` 由 `H(seed||m)` 确定，重用不直接泄露，但可找实现 bug。
- **多签名聚合**：BLS 等，找 rogue key 或聚合系数缺陷。
- **证书链**：自签/弱校验/名字约束缺失。
- **阈值签名**：份额泄露或签名者集合可伪造。

## 工具与脚本模板

- **pycryptodome**：签名/验签与 DER 编码。
- **ecdsa**：纯 Python ECDSA 复现。
- **gmpy2**：`iroot` 立方根与加速。
- **SageMath**：LLL 与模方程。
- **RsaCtfTool**：常见 RSA 攻击批量试。
- **openssl**：标准实现对拍。
- **crypto-attacks**：现成攻击脚本。
- **pwntools**：远程签名接口交互。
- **asn1crypto**：DigestInfo 解析。
- **hashcat**：口令/密钥派生（配套）。
- **z3**：小参数约束。
- **pytest**：回归验签脚本。
```python
# 1. RSA 教科书伪造（e=3 完全立方）
from gmpy2 import iroot
m = 0x1234...  # 构造为完全立方
s, exact = iroot(m, 3)
assert exact
```

```python
# 2. DSA/ECDSA k 重用
q = ...
k = (h1 - h2) * inverse(s1 - s2, q) % q
x = (s1*k - h1) * inverse(r, q) % q
```

```python
# 3. Bleichenbacher e=3 搜索
for k in range(1 << 20):
    s2 = s + k*n
    c = pow(s2, 3, n)
    if c.to_bytes(...).startswith(b'\x00\x01\xff'):
        print(s2); break
```

```python
# 4. 偏置 nonce LLL（Sage）
from sage.all import *
# 构造格：已知 k 的高位/低位，求 x
M = Matrix(ZZ, ...)
M.LLL()
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 开方不精确 | m 非完全立方 | 构造 m 或换方法 |
| k 重用解不出 | 哈希未取整 | `H(m)` 截断到 q 位 |
| LLL 结果不对 | 格构造错 | 检查偏置位数/中心化 |
| 验签仍失败 | 编码不符 | 对齐 DigestInfo |
| gcd 为 1 | 非 CRT 故障 | 换样本 |
| `inverse` 报错 | 分母为 0 | 说明 k 相同/参数错 |
| DigestInfo 前缀写错 | 验签失败 | 按哈希查 DER 前缀 |
| 哈希未截断到 q 位 | DSA 解出错误 x | 先 `int(H) % q` |
| 故障攻击拿错样本 | gcd 为 1 | 确认是同一消息的故障签名 |

验证：本地验签通过；恢复的 `x` 能重现 `r`。

## 进阶方向

- Boneh–Venkatesan e=3 部分消息。
- 格攻击偏置 nonce 的完整实现。
- BLS/聚合签名 rogue-key。
- 证书透明/CT 日志。
- 侧信道（时序/功耗）。

## 参考来源

- [RFC 8017 PKCS#1](https://www.rfc-editor.org/rfc/rfc8017) — 访问于 2026-12-14
- [Bleichenbacher 2006（e=3 伪造）](https://www.rfc-editor.org/rfc/rfc8017) — 访问于 2026-12-14
- [ctf-wiki RSA 签名](https://ctf-wiki.org/crypto/signature/rsa/) — 访问于 2026-12-14
- [CryptoHack RSA](https://cryptohack.org/challenges/rsa/) — 访问于 2026-12-14
- [DSA 百科](https://en.wikipedia.org/wiki/Digital_Signature_Algorithm) — 访问于 2026-12-14
- [ECDSA 百科](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm) — 访问于 2026-12-14
- [RSA-and-LLL-attacks](https://github.com/mimoo/RSA-and-LLL-attacks) — 访问于 2026-12-14
- [Biased nonce 论文](https://eprint.iacr.org/2019/023) — 访问于 2026-12-14
- [crypto-attacks](https://github.com/jvdsn/crypto-attacks) — 访问于 2026-12-14
- [Bellcore 故障攻击](https://en.wikipedia.org/wiki/Bellcore_attack) — 访问于 2026-12-14
