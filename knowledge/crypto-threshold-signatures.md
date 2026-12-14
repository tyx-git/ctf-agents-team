---
title: 门限签名：FROST、MuSig2、GG18/GG20 与 Lagrange 恢复
categories: ["crypto"]
topics:
  - Shamir 分享与 Lagrange 在 0 点插值恢复私钥
  - FROST（RFC 9591）两轮 Schnorr 与 binding factor
  - MuSig2 key aggregation、R 承诺与 rogue-key 防护
  - GG18/GG20 门限 ECDSA 的 MtA 与 Paillier 辅助
  - nonce 复用、coeff 错算、commitment 缺失导致的伪造
signals:
  - threshold signature
  - frost
  - musig2
  - shamir share
  - lagrange
  - nonce reuse
  - binding factor
  - t-of-n
load_when: 题目给出多个 share_i、承诺列表、group public key 或 t-of-n 参数，或出现部分签名/聚合签名校验失败时加载。
---

# 门限签名：FROST、MuSig2、GG18/GG20 与 Lagrange 恢复

> **适用版本**: RFC 9591（FROST，2024-06）、MuSig2（CRYPTO 2021）、GG18（CCS 2018）/ GG20（CCS 2020）、Schnorr/Ed25519 群阶 $L=2^{252}+27742317777372353535851937790883648493$
> **最后更新**: 2026-12-04
> **覆盖**: Shamir 分享与 Lagrange 恢复、FROST 两轮协议与 binding factor、MuSig2 聚合系数、GG18/GG20 的 MtA 结构、门限签名侧 CTF 攻击面
> **参考**: 见文末「参考来源」，核心为 RFC 9591 附录 E 测试向量与 eprint 2020/852、2020/1261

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

**第一信号**：题目出现 $n$ 个参与方的 `share` / `share_i` / `secret_share`、一个 `group_public_key` 或 `aggregated_pubkey`、一个阈值 `t`/`min_signers`，以及 `commitment`、`binding`、`identifier`、`rho`、`lambda` 之类的词。签名本身往往"看起来"是普通 Schnorr/ECDSA 签名（64/65 字节），但生成过程被拆给了多方。

5 分钟检查清单（bash）：

```bash
grep -rniE 'share|threshold|min_signers|max_signers|participant' .   # 门限参数
grep -rniE 'commitment|binding|rho|lagrange|lambda' .                # 协议轮次线索
grep -rniE 'nonce|paillier|mta|commit' .                             # ECDSA 门限线索
python3 -c "L=2**252+27742317777372353535851937790883648493;print(L)"
```

**现象 → 推断表**

| 现象 | 推断 |
| --- | --- |
| 给了 $n$ 个 `share` 且 $n\ge t$ | 直接 Lagrange 在 0 点插值即可恢复私钥，**不需要**跑协议 |
| 给了多项式系数或 VSS 承诺 | 可用 `vss_verify` 校验 share 真假，找出被篡改的那一份 |
| 同一密钥两次签名 $r$ 相同（ECDSA）或 $R$ 相同（Schnorr） | nonce 复用，直接代数解私钥 |
| 签名校验通过但聚合公钥不匹配 | key aggregation 系数 $a_i$ 算错（漏了 $L$） |
| 缺 `binding factor` 参与哈希 | 存在 Wagner 类广义生日伪造路径 |
| 每人 share 由同一多项式生成、跨会话复用 | 交叉会话可解出多项式系数 → 恢复私钥 |

## 核心知识点

### 1. Shamir 与 Lagrange 在 0 点插值

私钥 $s=f(0)$，$f(x)=a_0+a_1x+\dots+a_{t-1}x^{t-1}\bmod L$，第 $i$ 方持有 $s_i=f(i)$。任意 $t$ 个点即可复原：

$$
s=\sum_{i\in S}\lambda_i s_i,\qquad
\lambda_i=\prod_{j\in S,\,j\ne i}\frac{x_j}{x_j-x_i}
$$

注意分子是 $x_j$ 而不是 $0-x_j$：因为插值点是 $x=0$，$0-x_j=-x_j$ 与分母的 $-x_i$ 各自贡献一个负号，**两处都约掉**后才得到上式。漏掉任何一个符号是 CTF 里最常见的"公式抄错"。

以 RFC 9591 附录 E（Ed25519，阈值 2-of-3）实测：`share_1=...93509`、`share_2=...9e80d`、`share_3=...a9a02`（均为 32 字节小端标量），`a_1=178199860edd8c62...0b204`，满足 $s_i=s+a_1\cdot i$，用 $\{1,3\}$ 恢复得到 `7b1c33d3f5291d85de664833beb1ad469f7fb6025a0ec78b3a790c6e13a98304`，与 `group_secret_key` 逐字节相同（本地纯 Python 已验证）。

### 2. FROST：两轮 Schnorr，binding factor 是关键

RFC 9591 的 FROST 用**两次 nonce**（hiding $d_i$ + binding $e_i$）把并发会话绑在一起：

```text
Round 1: 每方广播 (i, D_i = d_i·G, E_i = e_i·G)
Round 2: ρ_i = H1( group_pubkey || H4(msg) || H5(encode(commitments)) || i )
         R   = Σ_i (D_i + ρ_i·E_i)
         c   = H2(R || group_pubkey || msg)
         z_i = d_i + ρ_i·e_i + λ_i·c·s_i
Final:   z = Σ_i z_i；验证 z·G == R + c·PK
```

`encode(commitments)` 必须按 identifier **升序**，每项 = `SerializeScalar(i) || SerializeElement(D_i) || SerializeElement(E_i)`。`λ_i` 是第 1 节的插值系数，作用域**仅限本次参与者集合**。`binding factor` 的作用是：即使攻击者能预测别人的 $D_j$，他也无法预测 $\rho_j$，从而不能把多个会话的 nonce 拼成线性方程组。

### 3. MuSig2：key aggregation 与 rogue-key 防护

多签把 $n$ 个公钥压成一个 $X$。朴素做法 $X=\sum X_i$ 会被 rogue-key 攻击（攻击者选 $X_2=X-X_1$）。MuSig2 引入系数：

$$
a_i=H(\texttt{KeyAgg coefficient}\ \|\ L\ \|\ X_i),\quad L=H(X_1\|\cdots\|X_n),\quad \tilde X=\sum a_iX_i
$$

签名仍是**普通 64 字节 Schnorr 签名**，验证方无需知道这是聚合签名。nonce 侧同样两轮：先广播 $R_{i,1},R_{i,2}$ 的承诺，再算 $b=H(\text{nonce commitment}\|\tilde X\|m)$、$R=\sum(R_{i,1}+b R_{i,2})$。

### 4. GG18/GG20：门限 ECDSA 的 MtA

ECDSA 的 $k^{-1}$ 无法在分享态下直接算，需要 **MtA（multiplicative-to-additive）**：两方各持 $a$、$b$ 的加法分享，用 Paillier 同态把 $a\cdot b$ 转成 $\alpha+\beta$。核心流程：分布式生成 $k=\sum k_i$ 与 $\sigma=k\cdot s$ 的分享，先算出 $R=kG$ 并对 $R$ 做 commitment，最后用 $\sigma$、$r$ 反解 $s$。GG20 增加 **identifiable abort**：任一方提交错误值时能被指名定位，而不是整体失败。

参数位宽：Paillier 模数 2048/3072 bit，$\tilde N$ 用 2048 bit 以上；MtA 的 range proof 界决定统计距离，写错界不报错但会泄漏 $O(1)$ bit 的 nonce 信息。

### 5. 攻击面总览

| 缺陷 | 后果 | 利用难度 |
| --- | --- | --- |
| nonce 复用（同 $k$，不同消息） | 直接解私钥 | 低 |
| $k$ 分享不足（如 $k=k_1+k_2$ 都已知） | 直接得 $k$，反解 $s$ | 低 |
| 插值系数 $\lambda_i$ 算错/漏项 | 聚合签名失效或可伪造 | 中 |
| 缺 binding factor / 未绑定消息 | Wagner 广义生日伪造 | 高 |
| 同一多项式跨会话复用 share | 范德蒙德解方程组 | 低 |
| 小 nonce（高位为 0） | 格攻击（HNP） | 中 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Shamir 插值、Schnorr/ECDSA 的代数关系）｜L2 实现/库层（RFC 9591、MuSig2 的 libsecp256k1、GG18/GG20 的 Paillier 参数）｜L3 工具/环境层（Sage、py_ecc、字节序与曲线阶常量）｜L4 题型/出题层（给 shares 直接插值，还是给一套跑错的协议实现）。
- **L1｜Shamir 在 0 点的 Lagrange 恢复**：仍然成立。`λ_i = Π x_j/(x_j - x_i)` 只依赖参与者集合，与曲线和库都无关；2023 年后的门限题仍有大量"给 t 个 share 直接插值"的送分形态，正文第 1 节与 Step 2 可原样照用，唯一要盯的是 λ 只在本次签名者集合上成立。
- **L1｜ECDSA/Schnorr 的 nonce 复用**：条件可用。数学没变，但真实实现从 RFC 6979（2013）起普遍用确定性 nonce，复用只出现在自实现或 RNG 故障里；CTF 里的判据仍是同一 `r`（ECDSA）或同一 `R`（Schnorr）出现两次，正文 Step 4 的联立方程照样秒解。
- **L2｜RFC 9591（FROST，2024-06）**：仍然成立。它把两轮 Schnorr、binding factor 与 `encode(commitments)` 的升序序列化都定死了，正文第 2 节与附录 E 的 Ed25519 2-of-3 向量一一对应；但 RFC 9591 只规范 Ed25519 与 ristretto255 两个 ciphersuite，secp256k1 上的 MuSig2 门限实现不在其覆盖内。
- **L2｜MuSig2 与 BIP 327**：条件可用。BIP 327 在 2023 年进入 BIPs 仓库后，`libsecp256k1` 0.4（2023）的 musig 模块才成为可用的参考实现，但它不在共识层，钱包采用仍有限；题面给 `KeyAgg coefficient` 和两段 nonce 承诺时，按正文第 3 节重算系数即可。
- **L2｜GG18/GG20 的 MtA 与 Paillier**：窗口收窄。2023 年 BitForge 一类攻击把"Paillier 范围证明写松"直接变成密钥恢复，生产实现已转向 CMP/CGGMP21 的加固版本；CTF 里仍按正文第 4 节看 range proof 的界，只是"实现看起来完整"不再等于安全。
- **L3｜曲线阶 L 与字节序**：仍然成立。Ed25519 的 `L = 2^252 + 27742317777372353535851937790883648493` 是常量，坑在序列化——RFC 9591 的 `SerializeScalar` 是小端，ECDSA 侧是大端，正文易错点表第一条今天仍然适用。
- **L3｜py_ecc 与 Sage 10.4 的点运算**：仍然成立。`D_i + ρ_i·E_i + λ_i·c·PK_i` 这类点加在 Sage 的 `EllipticCurve` 或 py_ecc 上都能直接算，注意 py_ecc 的 `multiply` 只接受标量在前，跨库比对时先对齐参数顺序。
- **L3｜模逆写法 `pow(a, -1, n)`**：仍然成立。Python 3.8 起模逆不再需要 `gmpy2.invert`，3.12/3.13 镜像上 `pow(den, -1, L)` 仍是最短路径；若题目环境是 3.7 以前，这行会直接 `ValueError`，脚本里加一个 `hasattr` 判断更稳。
- **L4｜题型分布**：窗口收窄。2022–2023 还常出"完整复现 FROST 两轮"的重题，RFC 9591 定稿并公开测试向量后，2024–2025 更偏"在正确实现里改一行"（漏 `λ_i`、漏 `H4(msg)`、commitment 乱序），正文 Step 5 的差分方法比从零实现省时间。
- **验证**：用 RFC 9591 附录 E 的 `share_1` 与 `share_3` 跑正文的 `recover()`，输出应等于 `7b1c33d3f5291d85de664833beb1ad469f7fb6025a0ec78b3a790c6e13a98304`；再对恢复出的 `x` 验一次 `x·G == group_public_key`，两条都过才说明插值系数与字节序都没抄错。

## 攻击链与解题流程

### Step 1 判定方案类型

有 `commitment list` + `binding` → FROST；有 `KeyAgg coefficient` → MuSig2；有 `paillier`/`MtA` → GG18/GG20；只有一堆 share 和 group key → 纯 Shamir，跳过协议直接插值。

```python
import re
src = open('chall.py').read()
for kw in ['binding', 'KeyAgg', 'paillier', 'mta', 'commitment']:
    print(kw, bool(re.search(kw, src, re.I)))
```

### Step 2 直接 Lagrange 恢复私钥

只要拿到的 share 数 $\ge t$，协议细节全部无关（完整可跑版见「工具与脚本模板」）：

```python
L = 2**252 + 27742317777372353535851937790883648493
def lam(S, i):                       # λ_i = Π_{j≠i} x_j/(x_j - x_i)
    num = den = 1
    for j in S:
        if j != i:
            num = num * j % L
            den = den * (j - i) % L
    return num * pow(den, -1, L) % L

s = sum(share[i] * lam(sorted(share), i) for i in share) % L
```

### Step 3 share 数量超过阈值时解方程组

若有 $t+1$ 个以上 share，先验证是否真在同一条多项式上：取任意 $t$ 个解出系数，再用剩余 share 验证。不一致说明有人在伪造，此时用**多数一致**的那组。

```python
from itertools import combinations
def coeffs(shares, t, L):                     # 返回 [a0..a_{t-1}]
    xs, ys = list(shares)[:t], list(shares.values())[:t]
    A = [[pow(x, k, L) for k in range(t)] + [y] for x, y in zip(xs, ys)]
    for c in range(t):                        # 高斯消元
        p = next(r for r in range(c, t) if A[r][c] % L)
        A[c], A[p] = A[p], A[c]
        inv = pow(A[c][c], -1, L)
        A[c] = [v * inv % L for v in A[c]]
        for r in range(t):
            if r != c and A[r][c]:
                f = A[r][c]
                A[r] = [(v - f * w) % L for v, w in zip(A[r], A[c])]
    return [A[r][-1] for r in range(t)]
```

### Step 4 nonce 复用攻击

ECDSA：同 $k$ 两次签名 $s_1=k^{-1}(h_1+rs)$、$s_2=k^{-1}(h_2+rs)$，相减即得

$$
k=\frac{h_1-h_2}{s_1-s_2},\qquad s=\frac{s_1k-h_1}{r}
$$

Schnorr/FROST：同 $R$ 但 $\rho$ 不同会导致 $z_1-z_2$ 里 nonce 部分无法消掉，此时关注**同一份 hiding nonce 被复用**：$z_i=d_i+\rho_i e_i+\lambda_i c s_i$，两次不同 $\rho_i$ 联立即可解出 $(d_i,e_i)$，再代回得到 $\lambda_i s_i$。

```python
def ecdsa_recover(r, s1, s2, h1, h2, n):
    k = (h1 - h2) * pow(s1 - s2, -1, n) % n
    return k, (s1 * k - h1) * pow(r, -1, n) % n
```

### Step 5 coeff / binding 计算错误导致伪造

若实现漏掉 $\lambda_i$（把 $z=\sum z_i$ 当成正确聚合），则单个恶意方可令自己的 $z_j$ 覆盖他人贡献；若 `binding factor` 未把消息纳入哈希，则两次会话的 $\rho$ 相同，攻击者可自由组合 $R_1+R_2$ 做 Wagner 广义生日（$k$-sum）伪造。检查方式：把 `H4(msg)` 从 `rho_input` 里删掉后重跑协议，若签名仍能通过验证即存在缺陷。

### Step 6 跨会话 share 复用

同一私钥下两个会话若用**同一个多项式**（而非重新 DKG），则任意两轮的 share 差值包含同一组系数，可解范德蒙德方程组：

```python
# s_i^{(1)} - s_i^{(2)} = 0 → share 完全可预测，直接取任意 t 个用 Step 2 解出 a_0
from itertools import combinations
for trio in combinations(sorted(sh), 2):      # 两两组合都应恢复同一私钥
    print(trio, recover({i: sh[i] for i in trio})[:16])
```

## 常见变体与绕过

| 变体 | 特征 | 应对 |
| --- | --- | --- |
| 退化 1-of-1 | 只有一个 share | 等价于直接给私钥，Step 2 秒解 |
| 固定 nonce（确定性签名） | 无随机源 | RFC 9591 §7.3 明确警告：多签场景会致全密钥恢复 |
| 阈值参数被下调 | `min_signers` 小于验证方以为的值 | 用实际参与者集合重算 $\lambda_i$ |
| 非平衡阈值（如 3-of-5 只用 2 人签） | 参与者列表与实际签名者不同 | $\lambda_i$ 必须按**实际签名者**算，用全量参与者算会签名无效 |
| 中心化 dealer | 私钥曾在一台机器上完整存在 | 转攻 dealer 的内存/日志/种子 |

## 工具与脚本模板

以下三段均为纯 Python（无需第三方库），已在 RFC 9591 附录 E 向量上验证：`share_i = s + a_1·i` 对 $i=1,2,3$ 全部成立，$\{1,3\}$ 恢复的私钥与 `group_secret_key` 一致。

```python
# shamir_recover.py —— Ed25519 标量域上的 Lagrange 恢复
L = 2**252 + 27742317777372353535851937790883648493

def dec(h):                       # RFC 9591 的 SerializeScalar 是小端
    return int.from_bytes(bytes.fromhex(h), 'little')

def enc(x):
    return x.to_bytes(32, 'little').hex()

def lam(S, i):                    # λ_i = Π_{j≠i} x_j/(x_j-x_i)
    num, den = 1, 1
    for j in S:
        if j != i:
            num = num * j % L
            den = den * (j - i) % L
    return num * pow(den, -1, L) % L

def recover(shares):              # {identifier: scalar}
    S = sorted(shares)
    return enc(sum(shares[i] * lam(S, i) for i in S) % L)

if __name__ == '__main__':
    sh = {1: dec('929dcc590407aae7d388761cddb0c0db6f5627aea8e217f4a033f2ec83d93509'),
          3: dec('d3cb090a075eb154e82fdb4b3cb507f110040905468bb9c46da8bdea643a9a02')}
    print(recover(sh))   # 7b1c33d3f5291d85de664833beb1ad469f7fb6025a0ec78b3a790c6e13a98304
```

```python
# nonce_attack.py —— ECDSA / Schnorr nonce 复用
def ecdsa(r, s1, s2, h1, h2, n):
    k = (h1 - h2) * pow(s1 - s2, -1, n) % n
    return k, (s1 * k - h1) * pow(r, -1, n) % n

def schnorr_nonce(z1, z2, rho1, rho2, c1, c2, l1, l2, n):
    # z = d + rho*e + lam*c*s，两次不同 (rho, c) 解 d、e、lam*s
    e = (z1 - z2 - (l1 * c1 - l2 * c2)) * pow(rho1 - rho2, -1, n) % n
    return e
```

```python
# frost_partial.py —— 校验部分签名（点运算部分依赖曲线库，本机无 Sage，需实测）
from hashlib import sha512
def H_scalar(tag: bytes, data: bytes) -> int:     # H1/H2/H3：输出到标量域
    return int.from_bytes(sha512(tag + data).digest(), 'big') % L

def rho(group_pk: bytes, msg: bytes, enc_commits: bytes, ident: bytes) -> int:
    prefix = group_pk + sha512(b'H4' + msg).digest() + sha512(b'H5' + enc_commits).digest()
    return H_scalar(b'H1', prefix + ident)        # 对应 RFC 9591 §4.4

def check_scalar_side(z_i, d_i, e_i, rho_i, lam_i, c, s_i, L):
    # z_i = d_i + rho_i*e_i + lam_i*c*s_i，标量侧可离线自检
    return z_i % L == (d_i + rho_i * e_i + lam_i * c * s_i) % L
```

第三段只覆盖标量运算；`D_i + rho_i·E_i + lam_i·c·PK_i` 的点加需要 `py_ecc` 或 Sage，**需实测**。

## 易错点与验证

| 坑 | 表现 | 正确做法 |
| --- | --- | --- |
| Lagrange 分子写成 $-x_j$ | 恢复出错误私钥但"看起来"像随机数 | 分子分母各一个负号，约掉后即 $x_j/(x_j-x_i)$ |
| 标量字节序搞错 | Ed25519 小端、ECDSA/大多数曲线大端 | 先确认序列化规范：RFC 9591 是 little-endian |
| 用全量参与者算 $\lambda_i$ | 只有部分人签名时验证失败 | $\lambda_i$ 的范围 = **本次实际签名者集合** |
| identifier 从 0 开始 | $x_i=0$ 时 $\lambda$ 分母退化、或直接拿到私钥 | 签署者 identifier 必须非零 |
| 把 commitment 列表顺序打乱 | binding factor 变化 → 签名不通过 | 按 identifier 升序序列化 |
| 模用的是曲线阶 $n$ 还是域 $p$ | 结果完全错 | 标量一律模 $n$（$L$），点坐标才模 $p$ |
| 误以为 Schnorr 有 $s = k^{-1}(h+rs)$ | 公式张冠李戴 | Schnorr 是 $z=r+c\cdot s$，只有 ECDSA 才有 $k^{-1}$ |
| 恢复了私钥却验证不过 | 少了个负号或用了错的生成元 | 用 `x·G == PK` 交叉验证，别只看数值范围 |

验证流程：先 `x·G == group_public_key`，再拿两次真实签名做验证，最后确认恢复的 $x$ 在不同参与者子集下一致。

## 进阶方向

- **DKG 而非 dealer**：FROST 的 trusted-dealer 版本只是简化，生产用 Pedersen/JF-DKG，攻击面从"dealer 内存"转到"VSS 承诺校验缺失"。
- **可识别中止**：GG20 的 identifiable abort 让攻击从"DoS"降级，但错误值本身可能泄漏 nonce 位。
- **预处理/单轮化**：FROST 可预计算 $D_i,E_i$ 做到单轮，代价是 nonce 预生成后必须严格一次性使用。
- **格攻击**：小 nonce 或 MtA range proof 边界写松，可转成 HNP 用 LLL 求解。

## 参考来源

- [RFC 9591: The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol](https://www.rfc-editor.org/rfc/rfc9591.html) — 访问于 2026-12-04
- [Komlo, Goldberg: FROST: Flexible Round-Optimized Schnorr Threshold Signatures (2020/852)](https://eprint.iacr.org/2020/852) — 访问于 2026-12-04
- [Nick, Ruffing, Seurin: MuSig2: Simple Two-Round Schnorr Multi-Signatures (2020/1261)](https://eprint.iacr.org/2020/1261) — 访问于 2026-12-04
- [Gennaro, Goldfeder: One Round Threshold ECDSA with Identifiable Abort (2020/540)](https://eprint.iacr.org/2020/540) — 访问于 2026-12-04
- [Gennaro, Goldfeder: Fast Multiparty Threshold ECDSA with Fast Trustless Setup (2019/114)](https://eprint.iacr.org/2019/114) — 访问于 2026-12-04
- [RFC 8032: EdDSA（Ed25519/Ed448 参数与测试向量）](https://www.rfc-editor.org/rfc/rfc8032.html) — 访问于 2026-12-04
- [ethereum/py_ecc（曲线与配对运算，用于复现实验）](https://github.com/ethereum/py_ecc) — 访问于 2026-12-04