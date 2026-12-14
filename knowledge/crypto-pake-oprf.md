---
title: CTF Crypto - PAKE 与 OPRF：口令认证、盲化求值与离线字典
categories:
  - crypto
topics:
  - balanced PAKE（SPEKE/EKE/SPAKE2）
  - augmented PAKE 与 OPAQUE
  - OPRF / VOPRF / POPRF 构造
  - RSA 盲签名与去盲
  - 离线字典与预计算攻击
  - DLEQ 缺失与恶意服务器
  - 静态 DH oracle 与 Cheon 攻击
signals:
  - PAKE / OPAQUE / SPAKE2 / SPEKE / EKE / SRP
  - OPRF / BlindEvaluate / unblind
  - 注册与登录两阶段协议
  - 服务器只存 verifier / envelope
  - 盲化因子 r 与 r^{-1}
  - 口令字典 / 在线限流
load_when: 题目出现注册/登录两阶段口令协议、OPRF 求值接口或盲签名，需要离线枚举口令、伪造凭证或恢复 OPRF 私钥。
---

# CTF Crypto - PAKE 与 OPRF：口令认证、盲化求值与离线字典

> **适用版本**: Python 3.8+（`hashlib`/`hmac` 即可）、cryptography 41+、SageMath 9.x+（群片段标注"需实测"）
> **最后更新**: 2026-12-03
> **覆盖**: PAKE（SPEKE/EKE/SPAKE2/OPAQUE）、OPRF 盲化求值、RSA 盲签名去盲、离线字典与预计算、DLEQ 校验、静态 DH oracle 攻击
> **参考**: RFC 9497 (OPRF)、RFC 9807 (OPAQUE)、RFC 9382 (SPAKE2)、RFC 9474 (RSA Blind)、RFC 2945 (SRP)、eprint 2018/163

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
- 协议分两段：`register/enroll`（往服务器存东西）与 `login/auth`（一次往返），双方各算一半。
- 代码/题面出现 `OPAQUE`、`SPAKE2`、`SPEKE`、`EKE`、`SRP`、`J-PAKE`、`aPAKE`、`verifier`、`envelope`。
- OPRF 原语痕迹：`Blind`、`BlindEvaluate`、`Unblind`、`Finalize`、`evaluated_element`；服务器只做一次 `k*X` 或 `X^k mod N`。
- 不自然的盲化 RSA：`r^e * m mod n`、签名后 `* r^{-1}`、验 `s^e == m`。
- 数据库里只有 `salt`+`verifier`，或只有 `client_public_key` 与 `masking_key` 加密的 blob，既无明文口令也无 `H(pw)`。
- 题目附件含口令字典（`rockyou.txt`）或明说"最多在线猜测 N 次"。

**5 分钟检查清单**
```bash
grep -nE "oprf|opaque|spake|speke|srp|blind|unblind|envelope|verifier|BlindEvaluate" chal.py
grep -nE "pow\(|inverse|hkdf|salt|nonce" chal.py | head -20; ls -la *.json wordlist.txt 2>/dev/null
```
```python
import re
src = open('chal.py', encoding='utf-8').read()   # 是否存了能离线验证口令的材料
for pat in [r'g\*\*H', r'pow\(.*H\(', r'H\(salt', r'masking_key']: print(pat, bool(re.search(pat, src)))
print('proof', 'VerifyProof' in src, 'rate_limit', 'rate' in src)   # 无 proof → 恶意服务器攻击
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 服务器只存 `H(pw)` 或 `H(salt\|\|pw)` | 非 augmented，等价口令 | 拿到库即离线字典 |
| 服务器存 `v = g^{H(salt,pw)}`（SRP） | augmented | 需一次在线会话，或找 verifier 泄漏点 |
| `BlindEvaluate(x)` 无频率限制 | OPRF 沦为离线验证 oracle | 离线字典 / 预计算表 |
| 客户端不校验 DLEQ proof | 恶意服务器可伪造求值 | 逐候选试 Finalize |
| `r` 固定或被重放 | 盲化因子复用 | 两次求值成比例，解出关系 |
| SPEKE 里 `pw` 直接当指数 | 弱口令落小子群 | 枚举 `pw mod ord(P)` |
| 注册时客户端可自选公钥/envelope | 身份未绑定 | 恶意客户端冒充或降级 |

## 核心知识点

### 1. PAKE 的两个安全等级

| 类型 | 服务器存什么 | 库泄漏后 | 代表 |
| --- | --- | --- | --- |
| balanced PAKE | 无（或仅等价口令的 `H(pw)`） | 立即离线字典 | SPEKE、EKE、SPAKE2、J-PAKE |
| augmented aPAKE | verifier / envelope，不能直接验口令 | 仍需一次在线交互 | SRP、OPAQUE |

字典攻击三档：**离线**（本地枚举）、**在线**（每猜一次跑一次协议，可限流）、**预计算**（全口令建表摊销）。OPAQUE 的目标是"库被攻破也不能批量枚举"，关键在 OPRF——口令必须先经服务器私钥 `k` 求值才得 `rw`。

### 2. SPEKE / EKE / SPAKE2 的构造

- **SPEKE**：口令映射成群元素 `P = H_to_group(pw)`（或指数 `pw^2 mod p`）；A 发 `P^a`、B 发 `P^b`，共享 `P^{ab}`。攻击者需从 `g^{pw·a}` 反推 `pw`（解 DLP）；但弱口令使 `P` 落小子群，或 `pw` 可枚举时直接比对。
- **EKE**：用 `k=H(pw)` 加密 `g^a`，即 `E_k(g^a)`。经典破法是**分区攻击**：密文长度随明文变化时按长度二分候选集；对策是定长填充 + 先 hash 公钥。
- **SPAKE2**（RFC 9382）：`w` 为口令派生标量，固定点 `M,N` 的离散对数未知：
  `X = x·G + w·M`，`Y = y·G + w·N`，`K = h·x·(Y − w·N) = h·y·(X − w·M)`。
  见 `X` 无法分离 `x` 与 `w`；若 `M,N` 的离散对数已知（CTF 常见："M 其实是 2G"），方案直接崩掉。

### 3. OPAQUE（aPAKE）的骨架

注册：客户端经服务器算 `rw = OPRF_k(pw)`，派生 `randomized_pwd = Extract("", rw)`；再展开出 `client_private_key`（上传服务器）、`masking_key`、`auth_key`、`export_key`；上传 `client_public_key` 与 `masking_key` 加密的 `envelope`（含私钥与服务器公钥）。

登录一次往返 + 一次 MAC：`KE1 = credential_request(BlindedElement, client_nonce, A)` → 服务器回 `evaluated`、`envelope`、`server_nonce`、`B` → 客户端去盲得 `rw'`、解 envelope、算 `dh1 = DH(a,B)`、`dh2 = DH(b,A)`、`dh3 = DH(a,b)`，`ikm = dh1‖dh2‖dh3‖mac`，HKDF 展开 `session_key`/`client_mac_key`/`server_mac_key`/`export_key`。

漏洞几乎总在：`ikm` 漏项、MAC 未覆盖 transcript、`envelope` 不可认证、OPRF 私钥可查。HKDF 标签（`HandshakeSecret`/`SessionKey`/`ClientMAC`/`ServerMAC`/`ExportKey`）须逐字对照 RFC 9807 §6.4（**需实测**，draft 之间标签有变动）。

### 4. OPRF：DH 版与 RSA 盲版

**DH-OPRF（Kaliski/Ford）**，`H` 把输入哈希到素数阶群：
```
client:  x = HashToGroup(input);  r ← Z_q^*;   blinded = r·x
server:  evaluated = k·blinded
client:  unblinded = r^{-1}·evaluated = k·HashToGroup(input)
output = Hash(I2OSP(len(input),2)‖input‖I2OSP(len(unblinded),2)‖unblinded‖"Finalize")
```
RFC 9497 的 `contextString = "OPRFV1-" ‖ I2OSP(mode,1) ‖ "-" ‖ identifier`，`mode` 为 `0x00`/`0x01`/`0x02`（OPRF/VOPRF/POPRF）；VOPRF 另返回 DLEQ 证明 `(c,s)`，生成式 `s = r − c·k`。

**RSA 盲签名**（RFC 9474）：`m' = m·r^e mod n`，服务器回 `s' = m'^d mod n`，客户端 `s = s'·r^{-1} mod n`，验 `s^e ≡ m (mod n)`。`r` 须 `gcd(r,n)=1` 且绝不重用；核心边界是 **one-more forgery**——只做 `ℓ` 次查询却得到 `ℓ+1` 个合法签名。

### 5. 判定表：能不能离线验证口令

| 手中的材料 | 可离线验证 | 结论 |
| --- | --- | --- |
| `H(pw)`、`H(salt‖pw)`、`SHA256(pw)` | 是 | 直接字典，无需任何交互 |
| `v = g^{H(salt,pw)}` | 否（还需 `u`、`A`、`B`） | 找一次在线会话，或找 `H(salt‖pw)` 泄漏 |
| OPRF 私钥 `k` | 是 | 自算 `rw`，解 envelope |
| 无限流 `BlindEvaluate(x)` | 是（每候选一查） | 逐候选求值比对 |
| 只有 `client_public_key`+`envelope` | 否 | 只能打协议逻辑或侧信道 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（SPAKE2、OPAQUE、OPRF、RSA 盲签名的 RFC 定稿状态）｜L2 实现/库层（opaque-ke、libopaque、cryptography 的原语覆盖）｜L3 工具/环境层（Python 包生态、`pow(x,-1,n)`、构建系统）｜L4 题型/出题层（两阶段口令协议还是裸 OPRF oracle）；本文最大的时效变化是 2023–2025 年这批 RFC 全部定稿。
- **L1｜SPAKE2（RFC 9382，2023-09）**：仍然成立。`X = xG + wM`、`Y = yG + wN`、`K = h·x·(Y − wN)` 的结构定稿后不再变，固定点 `M`、`N` 的离散对数不可知是唯一安全前提；题目若自造 `M = 2G`，方案当场崩掉，这与 RFC 无关。
- **L1｜OPAQUE（RFC 9807，2025-07）**：条件可用。定稿后 HKDF 标签（`HandshakeSecret`、`SessionKey`、`ClientMAC`、`ServerMAC`、`ExportKey`）与 `ikm = dh1‖dh2‖dh3‖mac` 的拼接顺序固定，本文「标签逐字对照」的提醒可以简化为「按 RFC 9807 核对」；但它只是 Informational，实现仍可能落后于草案时代的变体。
- **L1｜OPRF 与 VOPRF（RFC 9497，2023-12）**：仍然成立。`contextString = "OPRFV1-" ‖ mode ‖ "-" ‖ identifier`、`mode` 取 0x00/0x01/0x02、Finalize 的 I2OSP 长度前缀都已固定；客户端校验 DLEQ 后本文 Step 4 的恶意服务器攻击即失效，不校验则依然成立。
- **L1｜RSA 盲签名（RFC 9474，2023-09）与 one-more forgery**：仍然成立。`m' = m·r^e`、`s = s'·r^{−1}`、验 `s^e ≡ m` 三段不变，边界仍是「只查 ℓ 次却要 ℓ+1 个签名」；`r` 必须 `gcd(r,n)=1` 且绝不重用，`r` 固定或来自弱 PRNG 时本文 Step 3 仍可直接打。
- **L2｜`opaque-ke`（Rust）与 `libopaque`（C）**：条件可用。Rust 侧 `opaque-ke` 按 RFC 定稿改过 ciphersuite 名与序列化，2.x 的示例代码在新版本上编不过；C 侧 `libopaque` 同样处在从草案迁到 RFC 的接口期，工程题照抄旧 demo 前先看 release note。
- **L2｜cryptography 43（2024-07）的原语覆盖**：窗口收窄。`cryptography` 至今不提供 PAKE 与 OPRF 原语，ECC 与 RSA 运算只能自己拼；43.0 起把 ARC4、TripleDES 等低强度算法迁到 `hazmat.decrepit.ciphers`（以 changelog 为准），用它们模拟老协议的脚本会 ImportError。
- **L3｜Python 3.8+ 的 `pow(x, -1, n)`**：仍然成立。模逆内建后，盲化与去盲的两行代码不必再手写扩展欧几里得；3.13 行为未变，`gcd(r,n)!=1` 时抛 `ValueError`，正好用来筛非法盲化因子。
- **L3｜`pysrp` 一类老包与 Python 3.12**：已失效。2023-10 的 Python 3.12 移除 `distutils`，只靠 `setup.py` 的老包在 `pip install` 阶段就会失败；要复现 RFC 2945 与 RFC 5054 的 SRP 题，改用纯 `pow` 手写 `v = g^{H(salt,pw)}`，十几行就够。
- **L4｜题型：注册与登录两阶段且只存 verifier**：仍然成立。2023 年后这类题更多直接把 OPRF 私钥 `k` 或 `BlindEvaluate` 接口给出来，考的是「能不能离线验证口令」这个判定而不是协议细节；先跑本文 Step 1 的家族识别，再决定打 oracle 还是打协议逻辑。
- **L4｜静态 DH oracle 与 Cheon 类攻击**：仅历史题。128 位群上 `2^20` 次查询只降约 10 bit，现实不可行；只有 64 位 toy 群且允许大批量查询时才值得投入，2023 年后的题基本不再用这个方向。
- **验证**：先 `grep -nE "oprf|opaque|spake|srp|blind|envelope|verifier" chal.py` 做家族识别，再跑一次自检——`pow(pow(r, e, n) * m % n, d, n) * pow(r, -1, n) % n == m` 成立即盲化去盲互逆；最后看 `session_key` 派生前是否把 `dh1`、`dh2`、`dh3`、`mac` 全喂进 HKDF，漏项即本文 Step 3 的路线成立。

## 攻击链与解题流程

### Step 1：判定家族与抽参数

```python
import re
src = open('chal.py', encoding='utf-8').read()
fams = {'OPAQUE':'opaque','SPAKE2':'spake2','SPEKE':'speke','EKE':'eke','SRP':'srp','BlindEvaluate':'oprf'}
print([v for k, v in fams.items() if re.search(k, src, re.I)])
```
失败分支：题面只是"登录接口"→ 找 `/register` 与 `/login` 两个 handler，注册落库字段就是攻击面（存了什么决定能否离线）。

### Step 2：OPRF oracle → 离线字典

前提：任意 `input` 可求值，且拿到目标 `envelope`（或任何由 `rw` 派生的值）。
```python
def try_password(pw, env, oracle):
    mk = expand(oracle(pw), b'MaskingKey', 32)   # 标签按实现取
    try:    return open_envelope(env, mk)         # AEAD 解封，失败=口令错
    except Exception: return None

for i, pw in enumerate(wordlist):
    if try_password(pw, env, oracle): print('hit:', i, pw); break
```
失败分支：oracle 限流 → 转在线攻击；envelope 绑定了会话 nonce → 固定 nonce 后重放。

### Step 3：盲化因子复用与去盲错误

`r` 固定或来自弱 PRNG 时，两条输入的 `BlindedElement` 成比例 `B1/B2 = x1/x2`，可消去盲化。若实现把去盲写成乘法（`s = s' * r mod n`）而非乘逆元，验证式退化为 `s^e = m·r^e`，选 `r` 使右侧成为易于伪造的值即可。
```python
# 错误实现自检：unblind 用 r 而非 r^{-1} 时
assert pow(s, e, n) == m * pow(r, e, n) % n   # 成立即证明实现有洞
```

### Step 4：DLEQ 缺失 → 恶意服务器暴力客户端

客户端不验 `(c,s)` 时，攻击者（题目里的"恶意服务器"）对每个候选给伪造的 `evaluated`，客户端去盲得 `u'`、派生 `rw'`、解 envelope/算 MAC——只有正确口令才会一致。若客户端**校验** DLEQ，则必须已知 `k`，攻击面退回 Step 2。

### Step 5：静态 DH oracle 与 Cheon 攻击（需实测）

`BlindEvaluate` 本质是"给 `X` 回 `kX`"的静态 DH oracle。Brown–Gallant/Cheon 类攻击使 `q` 次查询把群安全性降约 `log2(q)/2` bit（RFC 9497 §7.2.3）。128-bit 群 + `2^20` 查询仅降 10 bit，不现实；但 toy 群（64-bit `p`）且可大批量查询时需要认真评估：查询 `g^{x_i}` 得 `g^{k·x_i}`，`x_i` 间有线性关系时可化成 SDH/HNP 实例。

### Step 6：EKE 分区 / SPEKE 小子群

- EKE：盯密文长度、是否压缩、base64 填充；按长度切分候选集，重复到单元素。
- SPEKE：`P = g^{pw}` 且 `pw` 小时 `P` 落小阶子群，`P^a` 取值集合极小 → 枚举 `pw mod ord(P)`。
- 通用：口令未做规范化时同一口令有多种字节形态（`NFKC`/小写/去空白），按服务器实际存储的那一种枚举。

### Step 7：提交

用恢复的口令或 `rw` 走真实协议拿 `export_key`/会话密钥解题；或伪造 `client_mac_key` 过服务端校验。**必须**用题目自带 `verify()` 判定，不要用自己写的近似版。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| SRP-6a | `x=H(salt‖H(I‖":"‖P))`、`v=g^x`、`B=kv+g^b`、`S=(B−kg^x)^{a+ux}`；`u=H(A‖B)` 为 0 时 `S` 退化 |
| J-PAKE（RFC 8236） | 两轮 ZK 证明，口令只进挑战；少绑一项即可伪造 |
| OPAQUE 变体 | 早期 draft 的字段/标签不同；缺 `client_mac_key` 校验即降级 |
| POPRF | 多一个 public input `y`；客户端能影响 `y` 时同一口令产生多值 |
| 单侧认证 | 服务器不证明自己持有 verifier → 可离线枚举服务器 |
| 口令即密钥 | `key = sha256(pw)` 直接加密，与无 PAKE 等价 |

## 工具与脚本模板

**DH-OPRF 全流程（玩具群自洽实现，可用 RFC 9497 向量对拍）**
```python
import hashlib, os
p, q, g = 2**255 - 19, (2**255 - 19 - 1) // 2, 2      # 换成题目群参数
def h2g(x): return pow(g, int.from_bytes(hashlib.sha512(b'H2G'+x).digest(),'big') % q, p)
def blind(x):
    r = int.from_bytes(os.urandom(32),'big') % (q-1) + 1
    return r, pow(h2g(x), r, p)                        # blinded = r·H(x)
def finalize(x, u):
    ub = u.to_bytes((u.bit_length()+7)//8, 'big')
    t = len(x).to_bytes(2,'big') + x + len(ub).to_bytes(2,'big') + ub
    return hashlib.sha512(t + b'Finalize').digest()
k = 0x1234deadbeef
r, B = blind(b'password123'); u = pow(pow(B, k, p), pow(r, -1, q), p)
assert u == pow(h2g(b'password123'), k, p)              # 去盲正确性
print(finalize(b'password123', u).hex()[:32])
```

**RSA 盲签名去盲自检**
```python
from math import gcd
n, e, d, r = 0xC0FFEE, 65537, 0xBEEF, 7        # 占位参数，换成题目值
m = int.from_bytes(b'admin', 'big'); assert gcd(r, n) == 1
s = pow(m * pow(r, e, n) % n, d, n) * pow(r, -1, n) % n
assert pow(s, e, n) == m % n                    # 不成立即顺序/取模写错
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| `H(pw)` 直接当群元素 | `pow` 结果不在子群 | 用 `HashToGroup`/`hash_to_curve`，不能取哈希整数 |
| 去盲乘 `r` 而非 `r^{-1}` | 结果差 `r^2` | 标量运算在 `mod q` 上取逆 |
| `r` 复用或为零 | 两次求值成比例 | 每次新 `r`，且 `r ≠ 0 mod q` |
| RSA 盲化漏 `mod n` | 大数越界、去盲失败 | 先 `m*r^e % n` 再幂 |
| `gcd(r,n) ≠ 1` | 去盲异常，甚至泄漏因子 | 生成时拒绝不互素的 `r` |
| OPAQUE `ikm` 少一项 | MAC 永远不过 | 核对项数与顺序（含 `mac`） |
| 缺长度前缀 | `Finalize` 与标准不一致 | 输入与元素均 2 字节大端长度前缀 |

**如何确认假设**
1. 用 RFC 9497 附录 A 的 `ristretto255-SHA512` 向量对拍 `Blind`/`Finalize`，通过即实现理解正确。
2. 字典命中后用该口令重跑完整协议，`export_key` 必须与题目给的一致。
3. 伪造凭证必须过题目 `verify()`；自写的等价检查不算数。

## 进阶方向

- OPAQUE 后量子化（`X25519+ML-KEM`）与 `export_key` 向 TLS 1.3 exporter 的绑定。
- POPRF 在 Privacy Pass / MDOC 中的公开输入未绑定。
- 侧信道：`BlindEvaluate` 常数时间与 `pow` 的 Montgomery 定时泄漏（RFC 9497 §7.4）。
- Cheon 攻击边界：`q` 次查询折损 `log2(q)/2` bit，何时真打穿 128-bit。

## 参考来源

- [RFC 9497: Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups](https://www.rfc-editor.org/rfc/rfc9497.html) — 访问于 2026-12-03
- [RFC 9807: The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol](https://datatracker.ietf.org/doc/rfc9807/) — 访问于 2026-12-03
- [RFC 9382: SPAKE2, a Password-Authenticated Key Exchange](https://www.rfc-editor.org/rfc/rfc9382.html) — 访问于 2026-12-03
- [RFC 9474: RSA Blind Signatures](https://www.rfc-editor.org/rfc/rfc9474.html) — 访问于 2026-12-03
- [RFC 2945: The SRP Authentication and Key Exchange System](https://www.rfc-editor.org/rfc/rfc2945.html) — 访问于 2026-12-03
- [RFC 8236: J-PAKE: Password-Authenticated Key Exchange by Juggling](https://www.rfc-editor.org/rfc/rfc8236.html) — 访问于 2026-12-03
- [OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks (eprint 2018/163)](https://eprint.iacr.org/2018/163) — 访问于 2026-12-03
- [The Static Diffie-Hellman Problem (eprint 2004/306)](https://eprint.iacr.org/2004/306) — 访问于 2026-12-03
- [RFC 5054: Using SRP for TLS Authentication](https://www.rfc-editor.org/rfc/rfc5054.html) — 访问于 2026-12-03
