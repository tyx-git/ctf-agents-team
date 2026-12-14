---
title: CTF Crypto - 椭圆曲线攻击（ECC / ECDSA）
categories:
  - crypto
topics:
  - "elliptic curve"
  - "invalid curve"
  - "small subgroup"
  - "Smart attack"
  - "anomalous curve"
  - "twist attack"
  - "ECDSA nonce"
  - "Montgomery curve"
  - "Edwards curve"
signals:
  - "EllipticCurve"
  - "ECDSA"
  - "nonce reuse"
  - "anomalous"
  - "trace one"
  - "invalid curve"
  - "small subgroup"
  - "twist"
  - "Curve25519"
  - "Ed25519"
load_when: Crypto 题给出曲线参数、点坐标或 ECDSA 签名，需要按群阶缺陷选择 Smart、invalid curve、small subgroup、twist 或 nonce 格攻击。
---

# CTF Crypto - 椭圆曲线攻击（ECC / ECDSA）

> **适用版本**: SageMath 9.x–10.x, Python 3.8+, PyCryptodome 3.x, PARI/GP 2.15+
> **最后更新**: 2026-11-28
> **覆盖**: 曲线参数与点运算、群阶/余因子、invalid curve、small subgroup、Smart attack、twist attack、ECDSA nonce 复用与偏置、Montgomery/Edwards 曲线、Sage 模板
> **参考**: Smart (1999)、Biehl–Meyer–Müller (2000)、Jager–Schwenk–Somorovsky (2015)、RFC 7748/8032、SafeCurves

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [曲线参数与点运算](#曲线参数与点运算)
  - [群阶与余因子](#群阶与余因子)
  - [Invalid Curve Attack](#invalid-curve-attack)
  - [Small Subgroup Attack](#small-subgroup-attack)
  - [Smart Attack 与异常曲线](#smart-attack-与异常曲线)
  - [Twist Attack 与二次扭曲线](#twist-attack-与二次扭曲线)
  - [ECDSA nonce 复用与偏置](#ecdsa-nonce-复用与偏置)
  - [Montgomery 与 Edwards 曲线](#montgomery-与-edwards-曲线)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：参数提取与曲线复原](#step-1参数提取与曲线复原)
  - [Step 2：识别群阶与攻击面](#step-2识别群阶与攻击面)
  - [Step 3：选择攻击路线](#step-3选择攻击路线)
  - [Step 4：恢复私钥与验证](#step-4恢复私钥与验证)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

第一信号是题面出现 `p, a, b, G, Q` 五个量，或者直接给一行 `E = EllipticCurve(GF(p), [a, b])`。第二类信号是"服务端只返回共享密钥的 x 坐标"——这几乎必然是 Montgomery ladder 题，攻击面在 twist 或小阶点。第三类是多组 `(r, s, z)` 签名，走 ECDSA nonce 路线。

五分钟内完成：

1. 复原曲线：有 `a, b` 直接用；只给两个点时解线性方程反推 `a, b`。
2. 算群阶 `E.order()` 并分解，判断是否异常（`#E == p`）、是否光滑、余因子 `h` 多大。
3. 看交互接口收什么：完整点 `(x, y)`、只有 `x`、还是任意字节串。
4. 看有没有点校验：是否检查点在曲线上、是否检查 `h*P != O`、是否检查坐标范围。
5. 有签名就看 `r` 是否重复、`k` 是否可预测、`z` 的截断位数。

| 观察到的现象 | 优先路线 |
|--------------|----------|
| `#E(Fp) == p`（trace 1） | Smart attack，p 进椭圆对数 |
| `#E` 分解后最大因子很小 | Pohlig-Hellman，Sage `discrete_log` 直接吃 |
| 完整点、无校验、余因子 `h > 1` | small subgroup，取 `d mod l` 后 CRT |
| 只校验 `y^2 = x^3 + ax + b'` 用了固定 `a` | invalid curve，换 `b` 造小阶点 |
| 只接受 `x` 坐标（x-only ladder） | twist attack，选光滑扭曲线 |
| `4a^3 + 27b^2 == 0` | 奇异曲线，节点/尖点参数化到 `Fp*` 或 `Fp` |
| 多次签名、`r` 重复或 `k` 偏短 | ECDSA nonce 复用 / HNP + 格 |
| `n < 2^40` 或群阶接近光滑 | BSGS / Pollard rho 直接打 |
| `n | p^k - 1` 且 `k` 很小 | MOV / Frey–Rück 配对约化 |

## 核心知识点

### 曲线参数与点运算

短 Weierstrass 形式：`y^2 = x^3 + a*x + b (mod p)`，要求 `p > 3` 且判别式 `4a^3 + 27b^2 != 0`。点集加上无穷远点 `O` 构成阿贝尔群，`O` 是单位元。仿射运算：

```text
倍点  λ = (3x1^2 + a) / (2y1)          x3 = λ^2 - 2x1      y3 = λ(x1 - x3) - y1
加点  λ = (y2 - y1) / (x2 - x1)        x3 = λ^2 - x1 - x2  y3 = λ(x1 - x3) - y1
```

注意倍点公式里出现 `a`，加点公式里只有坐标——这正是 invalid curve 能成立的根本原因：实现若只在初始化时取 `a`，攻击者换 `b` 后运算仍然自洽。

只给两个点反推参数（两点都在同一条 `y^2 = x^3 + ax + b` 上）：

```python
# P1=(x1,y1), P2=(x2,y2) 在同一曲线上，x1 != x2
a = ((y1**2 - x1**3) - (y2**2 - x2**3)) * inverse_mod(x1 - x2, p) % p
b = (y1**2 - x1**3 - a * x1) % p
assert (y1**2 - (x1**3 + a*x1 + b)) % p == 0
```

Sage 中所有点运算都封装好了：

```python
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
E = EllipticCurve(GF(p), [a, b])
P, Q = E([x1, y1]), E([x2, y2])
R = P + Q; S = 12345 * P
P.order()            # 需要先知道群阶，通常用 E.order()
E.random_point()     # 依赖已知群阶，大曲线会慢
```

点校验的三件事，缺一即漏洞：坐标在 `[0, p-1]` 内、满足曲线方程、`h*P != O`（即落在素数阶子群）。第三项最常被忘。

### 群阶与余因子

`#E(Fp) = h * n`，`n` 为大素数，`h` 为余因子。Hasse 界：`|#E - (p+1)| <= 2*sqrt(p)`，可用来快速判断 `E.order()` 的结果是否合理。

- `E.order()` 走 SEA/PARI，几百位的 `p` 通常秒级；若题目已给阶，用 `E.set_order(n)` 跳过计算，否则 `random_point()` 会重复算阶。
- 光滑阶：直接 `discrete_log(Q, P, ord=n, operation='+')`，Sage 内部自动做 Pohlig-Hellman，无需手写。
- 结构：`E.abelian_group()` 给出 `Z/n1 x Z/n2`，可用来确认生成元与是否存在多因子。
- `#E == p` 时曲线称为 anomalous（trace 1），ECDLP 可多项式时间求解，见 Smart attack。
- `h > 1` 时若协议不校验子群，攻击者可用阶为 `l | h` 的点把私钥泄露成 `d mod l`。

### Invalid Curve Attack

前提：实现收到点后不做曲线方程校验，且加法/倍点只用固定 `a`。攻击者选 `b' != b`，在 `E': y^2 = x^3 + a*x + b'` 上找小阶点 `P_l`。设备用私钥 `d` 计算 `d*P_l`，结果落在 `E'` 的 `l` 阶子群里，共享密钥的 x 坐标即泄露 `d mod l`。收集足够多互素 `l` 后 CRT 还原 `d`：

```python
def collect_d_mod_l(oracle, p, a, nbits, primes):
    """oracle(P) -> d mod ord(P)，返回 (d, 模数)"""
    rems, mods = [], []
    for l in primes:
        for b2 in range(1, 400):
            E2 = EllipticCurve(GF(p), [a, b2])
            if E2.order() % l:
                continue
            P = (E2.order() // l) * E2.random_point()
            if P == E2(0) or P.order() != l:
                continue
            rems.append(oracle(P)); mods.append(l)
            break
        if prod(mods) > 2**nbits:
            break
    return crt(rems, mods)
```

要点：`b'` 要足够多才能覆盖各个 `l`；`P.order() == l` 必须断言，否则 `(order//l)*R` 可能仍是 `O` 或阶为 `l` 的倍数。历史来源是 Biehl–Meyer–Müller 的差分故障攻击，Jager 等把它落到 TLS-ECDH 的实际协议上。

### Small Subgroup Attack

比 invalid curve 更弱的前提：点确实在原曲线上，但协议没做子群检查。若 `h > 1`，取阶 `l | h` 的点（或把任意点乘 `n` 投到 `h`-torsion），响应泄露 `d mod l`。

```python
h = E.order() // n
for l in h.prime_divisors():
    P = (E.order() // l) * E.random_point()   # 阶为 l 的小阶点
    assert P.order() == l
    # 提交 P，从返回值/共享密钥中解出 d mod l
```

Edwards/Montgomery 曲线有现成小阶点：Ed25519 上 `(0, 1)` 是单位元、`(0, -1)` 阶 2、`(±1, 0)` 阶 4。Curve25519 的 8 阶点可直接由 `u = 0, 1, -1` 及两个 8 阶 u 坐标枚举（用 `E.division_polynomial(8)` 求根更稳，别硬编码常量）。

关键细节：X25519 会 clamp 私钥（`a[0] &= 248`，即 `d ≡ 0 mod 8`），所以 8 阶子群对 X25519 无效——这也是 SafeCurves 把小阶点单独列为安全指标的原因。但对未 clamp 的自定义协议，`d mod 8` 仍然可用。

### Smart Attack 与异常曲线

条件极强但极常见：`#E(Fp) == p`。此时 `E` 是 anomalous 曲线，`trace = p + 1 - #E = 1`。

原理：把 `E` 提升到 `Qp`（保持 `a, b` 不变），`p * P~` 落进形式群 `E1(Qp) ≅ pZ_p`，该群同构于加法群。取椭圆对数 `φ(R) = -x(R)/y(R)`，它在 `E1` 上是线性的，于是

```text
d ≡ φ(p*Q~) / φ(p*P~)  (mod p)
```

```python
from random import randrange

def smart_attack(P, Q, p):
    E = P.curve()
    Eqp = EllipticCurve(Qp(p, 2),
                        [ZZ(t) + randrange(p) * p for t in E.a_invariants()])
    Pl = [R for R in Eqp.lift_x(ZZ(P[0]), all=True) if GF(p)(R[1]) == P[1]][0]
    Ql = [R for R in Eqp.lift_x(ZZ(Q[0]), all=True) if GF(p)(R[1]) == Q[1]][0]
    xP, yP = (p * Pl).xy()
    xQ, yQ = (p * Ql).xy()
    return ZZ((-xQ / yQ) / (-xP / yP)) % p
```

三个必须遵守的点：精度至少 `Qp(p, 2)`（`p*P~` 的赋值恰为 1）；选 lift 时 y 的符号必须与模 `p` 的原点一致，否则得到的是 `-d`；`p = 2, 3` 时 `a_invariants` 与短形式不适用，需单独处理。

### Twist Attack 与二次扭曲线

对 `E: y^2 = x^3 + a*x + b`，取非二次剩余 `d`，二次扭曲线为 `E^d: y^2 = x^3 + a*d^2*x + b*d^3`，且

```text
#E + #E^d = 2p + 2
```

两条曲线的阶互补，所以"主曲线安全"不代表扭曲线安全。x-only 实现（Montgomery ladder）根本不知道输入点在哪条曲线上：给定 `x`，`x^3 + A*x^2 + x` 是二次剩余时落在 `E`，否则落在扭曲线。若扭曲线阶光滑，就能在扭曲线里解 ECDLP，把私钥泄露成 `d mod ord`。

```python
def twist(p, a, b):
    d = 2
    while kronecker(d, p) != -1:      # 找非二次剩余
        d += 1
    E2 = EllipticCurve(GF(p), [a * d**2 % p, b * d**3 % p])
    return d, E2, E2.order()
```

判据：`E2.order().factor()` 全是小素数即可打；配合 CRT 收集多个扭曲线/小阶点的剩余。SafeCurves 的 twist-security 指标衡量的正是"扭曲线最大素因子是否足够大"。

### ECDSA nonce 复用与偏置

签名：`r = (k*G).x mod n`，`s = k^{-1}(z + r*d) mod n`。两条签名用同一 `k`：

```python
k = (z1 - z2) * inverse_mod(s1 - s2, n) % n
d = (s1 * k - z1) * inverse_mod(r, n) % n
assert (k * G).xy()[0] % n == r
```

`k` 有偏置（短 nonce、固定前缀、时间戳派生）时转为 HNP + 格，矩阵构造与缩放见 `knowledge/lattice-crypto.md`，此处不重复。工程上常见的入口：

- `r` 完全重复：`k` 相同或 `k2 ≡ -k1`，后者不能直接用上式，要联立 `s1*k = z1 + r*d` 与 `s2*(-k) = z2 + r*d`。
- `k` 由 `random.randrange` 之类弱 PRNG 产生：先恢复 PRNG 状态再逐条重算 `k`。
- 只泄露 `k` 的高若干位或低若干位：HNP，位宽 `l` 与签名条数满足 `l * m > n.bit_length()` 量级即可。
- `z` 的截断：FIPS 186 取哈希最左 `n.bit_length()` 位，CTF 脚本常直接 `int(hash, 16) % n`，两者在哈希长于 `n` 时不同，会导致 `d` 差一个常数倍。

### Montgomery 与 Edwards 曲线

Montgomery 形式 `B*v^2 = u^3 + A*u^2 + u`，`B = 1` 时常用 x-only 阶梯算法；Curve25519 取 `A = 486662`，`p = 2^255 - 19`，`#E = 8*l`。

Twisted Edwards 形式 `a*x^2 + y^2 = 1 + d*x^2*y^2`，Ed25519 取 `a = -1`，`d = -121665/121666`，同样 `h = 8`。两种形式双有理等价：

```text
Montgomery -> Edwards:  y = (u - 1)/(u + 1),  x = u/v
Edwards -> Montgomery:  u = (1 + y)/(1 - y),  v = u/x
```

实践要点：

- 转成 Weierstrass 再交给 Sage 最省事：`EllipticCurve(GF(p), [0, A, 0, 1, 0])` 即 `y^2 = x^3 + A*x^2 + x`。
- x-only 只能拿到 `u`，恢复 `v` 需开方；Ed25519 验签需要完整点，不要只搬 `u`。
- Ed25519 签名带 `R` 与 `S`，公钥是压缩点（y 加 1 bit 符号位），解析时先取 `y`，再由 `x^2 = (y^2 - 1)/(d*y^2 + 1)` 解 `x` 并选符号。
- 小阶点检查必须做：`h*P != O`，否则低阶公钥可伪造签名（Ed25519 自身有 cofactor 检查，自定义协议常常没有）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（invalid curve、small subgroup、Smart 的数学前提与 RFC 7748/8446 的校验要求）｜L2 实现/库层（SageMath 的 `E.order()`/`set_order`、pycryptodome 的 ECC 边界）｜L3 工具/环境层（Python 模逆与断言、曲线参数来源、服务端接口形态）｜L4 题型/出题层（给全参数题与只给共享密钥题的比例）；越靠 L3 越随协议实现变化，越靠 L1 越稳定。
- **L1｜invalid curve 的成立条件**：仍然成立。加法公式只依赖 `a` 不依赖 `b`，换 `b'` 造小阶点在数学上永远可行；收窄的是真实协议——TLS 1.3（RFC 8446）要求校验对端公钥在曲线上，OpenSSL 3.x 默认做点校验，题面里"服务端不校验"才是可利用前提。
- **L1｜small subgroup 与余因子**：仍然成立。`h*P != O` 这条检查是最常被忘的第三项，1 节把它列为"缺一即漏洞"到今天没变；Curve25519 由 RFC 7748 设计成曲线与扭曲线阶都只有 4/8 倍余因子，且要求拒绝全零共享密钥，所以 X25519 上的 small subgroup 只剩"不检查全零输出"这一种。
- **L1｜Smart attack 的适用面**：仍然成立。`#E = p` 的多项式时间攻击自 1999 年未变，SageMath 10.7（2025-08）的 `Qp(p, 2)` 加 `lift_x` 仍能复现模板；判据是先 `E.order() == p`，`#E = p ± 1` 不要硬套，那种情况应先试 Pohlig-Hellman。
- **L2｜SageMath `E.order()` 的代价**：条件可用。10.7 走 SEA/PARI，几百位 `p` 秒级；但 512 位以上的随机曲线要几十秒，题面已给阶时用 `E.set_order(n)` 跳过，否则 `random_point()` 会重复算阶，1 节"五分钟做完"很容易变成十分钟。
- **L2｜pycryptodome 的 ECC 边界**：条件可用。3.20（2024-05）的 `Crypto.PublicKey.ECC` 覆盖 NIST 曲线的密钥生成与 ECDSA 签名，但没有任意点加/倍点 API；1 节两点反推 `a`、`b` 必须在 Sage 里做，把 pycryptodome 当点运算库会卡在点对象构造上。
- **L2｜ECDSA nonce 与 RFC 6979**：仍然成立。`s = k^{-1}(h + r*d)` 与 nonce 复用公式没变，RFC 6979 的确定性 `k` 被多数库可选支持，所以"重复 `r`"在真实系统里更多来自虚拟机快照或 fork，而不是随机数缺陷；CTF 里给多组 `(r, s, z)` 的题仍按 6 节的格攻击打。
- **L3｜Python 3.12 的模逆与断言**：仍然成立。`inverse_mod` 与三参数 `pow(x, -1, p)` 都能用，1 节反推 `a` 的公式在 3.12/3.13 上直接跑；但 `assert` 在 `python -O` 下会被去掉，脚本里不要用它做曲线方程校验，改成显式 `if ...: raise`。
- **L3｜Montgomery/Edwards 题的环境依赖**：窗口收窄。x-only ladder 的题少了自己实现 ladder 的必要，`libsodium` 与 `cryptography` 都做了常量时间实现；但 twist attack 依赖"只校验 x"，而 RFC 7748 的实现会同时在扭曲线上算点，所以 4 节的 twist 路线只在题目自写的 ladder 上成立。
- **L4｜题型重心移到服务端封装**：仍然成立但形态变化。2018–2021 多给完整 `p, a, b, G, Q`，2023 年后更多是"只返回共享密钥 x 坐标"或"给一个 ECDSA 签名服务"，Triage 第一信号从参数表变成接口行为；1 节第 3、4 条（收了什么、校验了什么）比算阶更该先看。
- **L4｜异常曲线题的出法**：条件可用。`#E = p` 的曲线要自己构造，2023 年后更常见的是"参数看起来随机但恰好 trace 1"，判据是 `E.order()` 与 `p` 是否相等；这类题不必上格也不必配对，先算阶再决定路线。
- **验证**：`sage -c "E=EllipticCurve(GF(p),[a,b]); print(E.order(), factor(E.order()), E.embedding_degree())"` 记录阶、分解与嵌入度，再用同一个 `P` 算一次 `d*P` 与题面共享密钥比对；三行都符合预期说明本文的攻击面判读仍成立，`E.order()` 卡住就先 `E.set_order` 或直接用题面给的阶。

## 攻击链与解题流程

### Step 1：参数提取与曲线复原

```python
p = int(param['p']); a = int(param['a']); b = int(param['b'])
assert is_prime(p) and (4*a**3 + 27*b**2) % p != 0
E = EllipticCurve(GF(p), [a, b])
G = E([gx, gy]); Q = E([qx, qy])
```

只给点时用上一节的线性方程反推 `a, b`。若题目给的 `p` 不是素数（合数模），先因式分解，在 `Z/nZ` 上用 CRT 分解成多个素数域分别求，再合并私钥。

### Step 2：识别群阶与攻击面

```python
N = E.order()
print(N, factor(N), N == p, N % p)
print(E.abelian_group())
```

按判据分流：`N == p` → Smart；`N` 光滑 → `discrete_log`；`N == h*n` 且接口收点 → small subgroup / invalid curve；接口只收 `x` → twist；有签名 → ECDSA。

### Step 3：选择攻击路线

1. **异常曲线**：Smart attack，一条 `Qp` 提升即可，`O(p)` 复杂度。
2. **光滑阶**：`discrete_log(Q, P, ord=N, operation='+')`；卡住时先 `factor(N)` 确认最大素因子位数。
3. **小阶点**：枚举 `l | h` 或 `l` 很小的扭曲线点，逐次取剩余，最后 `crt`。
4. **invalid curve**：固定 `a` 换 `b'`，扫 `b'` 找含目标 `l` 的曲线，同样 CRT。
5. **twist**：x-only 接口优先，构造 `E^d` 挑光滑阶。
6. **奇异曲线**：`4a^3 + 27b^2 == 0` 时 Sage 会拒绝构造，需手工参数化——节点映到 `Fp*`（阶 `p-1`），尖点映到 `Fp`（阶 `p`，加法群，DLP 平凡）。
7. **签名类**：先查 `r` 重复，再查 `k` 偏置走格，最后查 PRNG。
8. **小群直接打**：`n < 2^40` 用 BSGS 或 Pollard rho，别上格。

### Step 4：恢复私钥与验证

```python
# CRT 合并各分支剩余
d, M = crt(rems, mods)
assert M > n                      # 模数积必须超过私钥空间
d %= n
assert d * G == Q                 # 曲线上的硬验证
```

签名题的验证是"用 `d` 重算某条签名的 `k`，检查 `(k*G).x mod n == r`"，比只比 `d*G == Q` 更能发现 `z` 截断错误。

## 常见变体与绕过

- **点校验只做了一半**：只检查 `y^2 == x^3 + a*x + b` 但用攻击者给的 `b`，等价于没校验；或者只检查范围不检查方程。
- **坐标不在域内**：提交 `x >= p` 或负坐标，部分实现用大整数直接运算，等价于在 `Z` 上算再取模，可构造出曲线外的点。
- **压缩点未验证**：只给 `x` 加一个符号位，实现开方后不校验，得到的两候选点可能都不在原曲线上。
- **`r` 相同但 `k` 相反**：`k` 与 `n-k` 产生同一个 `r`，直接套复用公式会算出错误 `d`。
- **哈希截断差异**：`int(hash, 16)` 与"取最左 `n.bit_length()` 位"不等价，跨曲线（如 P-256 配合 SHA-512）时必错。
- **合数模曲线**：`p` 非素数时群结构不是域上曲线，需要 CRT 拆分后逐素数域处理。
- **`p = 2, 3` 或二进制域**：短 Weierstrass 形式失效，需用一般 Weierstrass 或 `GF(2^m)` 上的 `y^2 + xy = x^3 + ax^2 + b`。
- **MOV 友好曲线**：`n | p^k - 1` 且 `k` 小（超奇异曲线常见 `k <= 6`），用 Tate/Weil 配对把 ECDLP 降到 `Fp^k` 的 DLP。
- **扭曲 Edwards 的 `a != -1`**：转换公式与阶计算都要重推，不能套 Ed25519 常量。

## 工具与脚本模板

```python
# 通用骨架：复原 -> 算阶 -> 分流
p, a, b = ...
E = EllipticCurve(GF(p), [a, b])
N = E.order(); print(N, factor(N))
G = E([gx, gy]); Q = E([qx, qy])

# 光滑阶直接解
d = discrete_log(Q, G, ord=N, operation='+')

# BSGS（小群，避免 factor 卡住）
# from sage.groups.generic import bsgs
# d = bsgs(G, Q, (0, N), operation='+')

# l-torsion 点：division polynomial 求根
R.<x> = PolynomialRing(GF(p))
roots = (E.division_polynomial(l)).roots(multiplicities=False)
```

```bash
# 常用
sage -python solve.py       # 纯 Python 语法 + Sage 库
sage solve.sage             # 预处理语法（^ 自动转 **，R.<x> 可用）
factor(n)                   # 命令行里也能直接调
```

写题脚本的三条约定：所有 `inverse_mod` 显式写模数；每次 CRT 后断言模数积 `> n`；拿到 `d` 立刻 `assert d*G == Q`，不要等提交 flag 才发现错。

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| `E.order()` 卡住 | 大 `p` 上 SEA 慢或点在错误曲线上 | 题目给了阶就 `E.set_order(N)`；先确认 `a, b` |
| `lift_x` 返回空 | 该 `x` 在主曲线上无解（落在扭曲线） | 换点，或确认是否本就该用 twist |
| Smart 算出 `n - d` | lift 时 y 符号取反 | 用 `GF(p)(R[1]) == P[1]` 过滤，或结果取 `n - d` 验证 |
| Smart 结果乱码 | `Qp` 精度不足或 `p` 太小 | 提到 `Qp(p, 3)`；`p <= 3` 单独处理 |
| CRT 后 `d*G != Q` | 某个 `l` 实际不是点的阶 | 断言 `P.order() == l`，剔除不合格点 |
| 小阶点无效 | 实现做了 clamp 或 `h*P` 检查 | 换 invalid curve / twist；X25519 上放弃 8 阶子群 |
| `discrete_log` 不返回 | 群阶含大素因子 | 先 `factor(N)`；大因子只能 Pollard rho 或换攻击面 |
| 签名算出的 `d` 差常数倍 | `z` 截断方式不同 | 按 FIPS 取最左 `n.bit_length()` 位重算 |
| `inverse_mod` 报错 | 模数不互素（`s1 == s2` 或 `r == 0`） | 说明 `k` 复用退化，回到联立方程而非求逆 |

验证顺序：先在 Sage 里用题目参数重建曲线并断言 `G`、`Q` 在曲线上；再本地用已知 `d` 自造数据跑通攻击脚本；最后打远程。每一步都打印中间量（`N` 的分解、每个 `l` 的剩余、CRT 模数积），否则出错时无法判断是模型错还是数据错。

## 进阶方向

- **配对攻击**：Tate/Weil 配对、embedding degree、MOV 与 Frey–Rück 的适用边界。
- **同源与同源密码**：SIDH/CSIDH 类题目的 isogeny 计算，Sage 的 `EllipticCurveIsogeny` 是入口。
- **侧信道与偏置 nonce**：LadderLeak 证明不到 1 bit 的 nonce 泄露即可恢复私钥；Minerva/TPM-Fail 是同类现实案例。
- **形式化点校验**：SEC 1 与 RFC 7748/8032 对"收到点必须验证什么"的规定，是审计协议题的对照标准。
- **交叉阅读**：格与 HNP 细节见 `knowledge/lattice-crypto.md`；整体密码题分流见 `references/crypto-agent.md`。
- **练习**：CryptoHack 的 ECC 章节按 "点运算 → 群阶 → 异常曲线 → 扭曲线 → 无效曲线" 递进，适合逐项打基础。

## 参考来源

- [Smart, The Discrete Logarithm Problem on Elliptic Curves of Trace One (J. Cryptology, 1999)](https://doi.org/10.1007/s001459900052) — 访问于 2026-11-28
- [Biehl, Meyer, Müller, Differential Fault Attacks on Elliptic Curve Cryptosystems (CRYPTO 2000)](https://doi.org/10.1007/3-540-44598-6_8) — 访问于 2026-11-28
- [CRYPTO 2000 论文全文 PDF](https://iacr.org/archive/crypto2000/18800131/18800131.pdf) — 访问于 2026-11-28
- [Jager, Schwenk, Somorovsky, Practical Invalid Curve Attacks on TLS-ECDH (ESORICS 2015)](https://dl.acm.org/doi/10.1007/978-3-319-24174-6_21) — 访问于 2026-11-28
- [NVD: CVE-2020-0601（Windows CryptoAPI 曲线参数未校验）](https://nvd.nist.gov/vuln/detail/CVE-2020-0601) — 访问于 2026-11-28
- [RFC 7748: Elliptic Curves for Security (X25519/X448)](https://www.rfc-editor.org/rfc/rfc7748) — 访问于 2026-11-28
- [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032) — 访问于 2026-11-28
- [SafeCurves: choosing safe curves for elliptic-curve cryptography](https://safecurves.cr.yp.to/) — 访问于 2026-11-28
- [LadderLeak: Breaking ECDSA With Less Than One Bit of Nonce Leakage (CCS 2020)](https://eprint.iacr.org/2020/615) — 访问于 2026-11-28
- [SageMath EllipticCurve 接口源码 ell_generic.py](https://github.com/sagemath/sage/blob/develop/src/sage/schemes/elliptic_curves/ell_generic.py) — 访问于 2026-11-28
