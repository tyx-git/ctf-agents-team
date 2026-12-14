---
title: CTF Crypto - 环签名 LSAG/CLSAG/Borromean 与可链接性
categories: ["crypto"]
topics:
  - ring signature
  - LSAG
  - key image 双花检测
  - 无条件匿名性
  - CLSAG 与 RingCT
  - Borromean 环签名
signals:
  - ring signature
  - lsag
  - key image
  - borromean
  - clsag
  - 匿名集
  - 可链接性
load_when: 题目给出公钥环与 (key image, c0, s[]) 签名、要求判断同一私钥的两次签名或恢复签名者，需要复现 LSAG/CLSAG/Borromean 并分析匿名集与链接性。
---

# CTF Crypto - 环签名 LSAG/CLSAG/Borromean 与可链接性

> **适用版本**: 曲线 secp256k1（$p,n$ 均为 256 bit），协议对应 Monero v0.15 之前的 LSAG、之后的 CLSAG、v0.9 之前的 Borromean range proof；示例在 Python 3.12 上仅用标准库
> **最后更新** 2026-12-04
> **覆盖**: LSAG 挑战环与非交互化、key image 的构造与双花检测、无条件匿名性与可链接性的边界、环大小对安全与体积的影响、CLSAG 的压缩原理、Borromean 的 AND 组合、hash-to-point 细节
> **参考**: AOS 环签名、LSAG 论文、Monero CLSAG 论文、Maxwell 的 Borromean 说明、Zero to Monero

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

第一信号是签名里出现**两段式结构**：一个曲线点（key image $I$）+ 一个标量数组 $s[0..k-1]$，且题目同时给了 $k$ 个公钥。第二信号是代码里出现 `hash_to_point`、`Hp`、`key_image`、`ring`、`decoys` 这些名字。第三信号是要求回答“这两笔交易是否同一人发的”，这就是在考链接性。

```bash
grep -nE 'key_?image|hash_to_point|ring|decoys|borromean|clsag' *.py *.rs *.go 2>/dev/null | head
python3 - <<'PY'
import re, pathlib
s = pathlib.Path("challenge.py").read_text()
print("环长度候选:", re.findall(r"ring\s*=\s*\[[^\]]*\]", s)[:2])
print("是否出现 s 数组:", bool(re.search(r"s\s*=\s*\[0\]\s*\*", s)))
PY
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 环长 $k=1$ | 退化为普通 Schnorr，匿名性为零 | 直接对唯一公钥解离散对数或验签 |
| 给了两个签名、同一环、同一 $I$ | 同一私钥，可链接 | 比对 $I$ 即可，无需私钥 |
| 给了两个签名、同一环、不同 $I$ | 不同私钥（或伪造） | 检查 $I = x\,H_p(P)$ 是否落在曲线上 |
| 公钥列表里有重复点 | 匿名集实测变小 | 去重后重算真实 $k$ |
| 验证函数里 `I` 未做曲线/子群检查 | 可注入无效点做伪造 | 试小阶点或非曲线点 |
| 题目要求“找出签名者” | 攻击者已知 $k-1$ 个私钥 | 剩下那个就是签名者（环只是混淆） |

---

## 核心知识点

### LSAG 定义与挑战环

环签名是 1-out-of-$n$ 的匿名签名：私钥 $x_\pi$ 对应公钥 $P_\pi = x_\pi G$，签名者把 $P_\pi$ 混进 $n$ 个公钥的环 $\mathcal{R}=\{P_0,\dots,P_{n-1}\}$，产出可验证但不可追溯的签名。LSAG（Linkable Spontaneous Anonymous Group）在此之上加一个 **key image**

$$I = x_\pi \cdot H_p(P_\pi),$$

其中 $H_p:\mathbb{E}\to\mathbb{E}$ 是 hash-to-point。因为 $H_p(P)$ 只与公钥有关，同一私钥在同一公钥上的 $I$ 恒定，从而提供**可链接性**（linkability）。

签名流程（AOS 挑战环 + Fiat-Shamir）：选 $\alpha \leftarrow \mathbb{Z}_n$，令 $L_\pi=\alpha G$、$R_\pi=\alpha H_p(P_\pi)$，$c_{\pi+1}=H(m,L_\pi,R_\pi)$；对 $i=\pi+1,\dots,\pi+n-1$（模 $n$）取随机 $s_i$，

$$L_i = s_iG + c_iP_i,\qquad R_i = s_iH_p(P_i) + c_iI,\qquad c_{i+1}=H(m,L_i,R_i);$$

最后闭合 $s_\pi = \alpha - c_\pi x_\pi \bmod n$，输出 $\sigma=(I,c_0,s_0,\dots,s_{n-1})$。验证时用 $c_0$ 出发把环走一圈，若回到 $c_0$ 则接受。**注意挑战必须同时绑定环与消息**，否则可换环重放。

### 匿名性与可链接性的边界

LSAG 的匿名性是**计算性**的：在随机预言机 + DDH 假设下，$\sigma$ 的分布与 $\pi$ 无关；密钥泄露或 $n-1$ 个私钥已知时匿名性立即崩塌（剩下那个必是签名者）。而可链接性是**无条件**的——它不依赖任何假设，只是 $I$ 的确定性函数。所以“无条件匿名”是营销话术：LSAG 提供的是无条件**可链接**、计算性**匿名**。CTF 里这两条分别对应两类题：恢复签名者（找匿名性漏洞，如环重复、$k$ 太小、泄漏 $s_\pi$）与判定双花（比对 $I$）。

### 环大小、体积与安全参数

签名体积 $=33+32+32n$ 字节（$I$ 压缩 33、$c_0$ 32、每个 $s_i$ 32）：$n=2$ 时 129 byte，$n=5$ 时 225 byte，$n=11$ 时 417 byte。Monero 长期用 $n=11$（10 个 decoy），2019 年后统一到 $n=16$。匿名集的实际大小受**环成员分布**影响：若 decoy 从整个链上均匀抽，攻击者可用“输出年龄”等启发式把真实匿名集压到远小于 $n$（Monero 的 empirical chain-reaction 分析把有效匿名集估到个位数）。最小安全建议 $n\ge 11$，且 decoy 必须从与真实输入同分布的历史输出中抽。

### CLSAG：从 $O(n)$ 到 $O(n)$ 但常数减半

CLSAG（Compact Linkable Spontaneous Anonymous Group）把 LSAG 的每个 $s_i$ 与承诺绑定：引入聚合公钥 $\tilde{D}=\sum_i$ 的 key-vector 形式，把每轮的 $L_i,R_i$ 用同一组挑战压缩成两个标量，签名大小约为 LSAG 的 $60\%$（$n=16$ 时从 544 byte 降到约 336 byte），同时支持 RingCT 的金额承诺 $C_i=a_iG+b_iH$。数学上的关键恒等式是

$$\tilde{D} = \sum_{i} c_i \cdot D_i,\qquad D_i = 8\,(b_i H_p(P_i)),$$

验证时只需一次多点乘（multiscalar multiplication），这也是它在链上省 gas 的原因。

### Borromean 环签名

Borromean 把 $n$ 个独立的 1-out-of-2 环用 AND 组合，一次证明“每个环里恰好有一个为真”，签名是 $\sigma=(\text{每个环的 }c_0,\ s_{i,0}, s_{i,1})$。早期 Monero 用它做 range proof：把金额的每一位表示成 2 个承诺，用 Borromean 证明每位恰好落在 $\{0,1\}$ 之一。体积 $=32n+32$ 字节量级（$n$ 位），被 Bulletproofs 取代后降到 $O(\log n)$。CTF 里常见“给 Borromean 签名与承诺，求出隐藏金额”，解法是把每位的两个承诺相减得到 $C_i - 2^iG$，再判其是否为 $0$ 或 $H$ 的倍数。

### hash-to-point 与曲线细节

$H_p$ 必须把点映射到点：Monero 用 Keccak 输出 32 字节当 $x$ 坐标，测试 $x^3+7$ 是否二次剩余（$p\equiv3\pmod4$ 时开方为 $\text{rhs}^{(p+1)/4}$），取偶 $y$ 保证唯一。若曲线余因子 $h>1$（如 Edwards25519），必须乘 $h$ 清余因子，否则小阶点可让 $I$ 恒等从而破坏链接性。secp256k1 的余因子为 1，可以省略；但**点必须在曲线上**且非无穷远，这一检查漏掉就是可伪造漏洞。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（key image 的确定性与 AOS 挑战环是否仍成立）｜L2 实现/库层（Monero 从 LSAG 到 CLSAG 的版本线、Bulletproofs 替换 Borromean、hash-to-point 细节）｜L3 工具/环境层（Python 的模逆、Keccak 与 SHA3 的域分离、曲线库的子群检查）｜L4 题型/出题层（复现签名还是判链接性、求隐藏金额）。
- **L1｜key image 的可链接性**：仍然成立。I = x·Hp(P) 是私钥与公钥的确定性函数，不依赖任何计算假设，同一私钥两次签名必然同 I；CTF 判双花只要比 I，2026 年也没变，前提是验证方检查了 I 在曲线上且不在小子群。
- **L1｜LSAG 的匿名性边界**：条件可用。匿名性是计算性的（DDH 加随机预言机），k=1 直接退化成 Schnorr，环内公钥重复或 decoy 分布偏斜都会把有效匿名集压到个位数；真实链上的 chain-reaction 分析给出的有效匿名集就是个位数，所以环大就匿名从来是营销口径。
- **L2｜LSAG 与 CLSAG 的版本分界判据**：窗口收窄。CLSAG 随 2020-10 的 v0.17（Oxygen Orion）网络升级启用，v0.15 及更早的链上交易仍是 LSAG；按旧口径去解析历史区块会错，判据是交易版本号与 RingCT 类型，而不是本地钱包版本。
- **L2｜Monero 的环长下限**：窗口收窄。n=11 是 2018-10 起的强制下限，2022-08 的 Fluorine Fermi 升级（协议 v15、钱包 v0.18）提到 16；LSAG 的体积公式 33+32+32n 因此多出 160 字节，CLSAG 约省四成，解析时按交易所在高度选公式。
- **L2｜Borromean 被 Bulletproofs 取代**：仅历史题。2018-10 的升级用 Bulletproofs 替换 Borromean range proof，2022 年又换成 Bulletproofs+；今天只有老题与教学代码出现 32n+32 的 Borromean，但每位两个承诺相减再判 0 或 H 的倍数的解法不变。
- **L2｜hash-to-point 的曲线细节**：仍然成立。Monero 用 Keccak 输出 32 字节当 x 坐标、对 x³+7 开方、取偶 y，p 模 4 余 3 时用 (p+1)/4 开方的公式不变；Edwards25519 余因子 8 必须清，secp256k1 余因子为 1 可省，但点在曲线上且非无穷远这条检查任何一条都不能省。
- **L3｜Python 的模逆与 Keccak 差异**：条件可用。pow(x, -1, n) 从 3.8 起内置，环签名脚本不必再引 gmpy2；但 hashlib.sha3_256 是 NIST 版填充（0x06），Monero 用的是原版 Keccak（0x01），对同一输入结果不同，用错就永远对不上 key image。
- **L3｜曲线库的子群检查**：窗口收窄。secp256k1 的 C 库与 py_ecc 在 2023 年后都提供了点校验接口，但默认路径不一定做子群检查；自己写验证函数时要显式调曲线方程检查与阶检查，否则小阶点能伪造 I。
- **L4｜题型迁移**：仍然成立。2023–2026 的环签名题从复现 LSAG 转向给 RingCT 金额承诺求隐藏值和判定两笔交易是否同一人，后者只要比 I；纯签名伪造题只剩缩参教具，看到 33 字节点加一堆 32 字节标量就先数环长。
- **验证**：python3 -c "print(pow(3,-1,7))" 确认解释器不低于 3.8，grep -nE "key_?image|hash_to_point|clsag|borromean" 目标源码定位协议族，再用 python3 -c "import hashlib; print(hashlib.sha3_256(bytes(32)).hexdigest()[:16])" 与题目给的 Hp 输出对照，对不上就说明用的是 Keccak 原版而不是 SHA3。

## 攻击链与解题流程

### Step 1 - 解析签名结构并确认环

```bash
python3 - <<'PY'
import ast, pathlib
src = pathlib.Path("challenge.py").read_text()
tree = ast.parse(src)
print([n.targets[0].id for n in tree.body if isinstance(n, ast.Assign)][:10])
PY
```

**前提**：签名以整数列表或十六进制给出；**失败分支**：只有二进制 blob 时按“33 字节压缩点 + 32 字节标量”切片，长度不匹配说明是 CLSAG（每轮多一个 $D$）而非 LSAG。

### Step 2 - 判断环长与匿名集

$k$ 由 $s$ 数组长度确定；公钥去重后才是真实 $k$。$k=1$ 时 $c_0=H(m,\alpha G,\alpha H_p(P))$、$s_0=\alpha-c_0x$，退化为 Schnorr，可用已知 $P$ 与 $s_0,c_0$ 直接解出 $x$。**前提**：能拿到全部公钥点；**失败分支**：题目只给 $s$ 不给环，则需从链上/日志里恢复环，或转而攻击验证器（见 Step 5）。

### Step 3 - 用 key image 做双花/同源判定

同一个 $I$ 出现在两笔签名里 ⇒ 同一私钥在同一公钥上 ⇒ 双花。判定是纯比对，不需要任何私钥：

```bash
python3 -c "a=open('sig1.hex').read();b=open('sig2.hex').read();print('同一 I:',a[:66]==b[:66])"
```

**前提**：两个签名引用同一环（$I$ 只在同一 $H_p(P_\pi)$ 下才可跨环比较）；**失败分支**：跨环的 $I$ 不可比（同样的私钥在不同环里 $H_p$ 相同但环变了不影响 $I$，然而对手可能用不同 $H_p$ 域分隔构造不可链接变体）。

### Step 4 - 已知部分私钥时定位签名者

若题目给出 $x_j$（某个环成员的私钥），对每个 $j$ 计算 $s_jG + c_jP_j$ 与 $s_jH_p(P_j)+c_jI$，检查是否满足挑战链；若环里只有一个是未知的，那它就是签名者——**匿名性只对不知道任何成员私钥的观察者成立**。**前提**：至少知道 $k-1$ 个私钥或其中之一；**失败分支**：全部未知时只能解离散对数，曲线阶 256 bit 不可行，改走实现漏洞。

### Step 5 - 攻击验证器的实现缺陷

常见三类：(a) 未检查 $I$ 在曲线上 —— 注入非曲线点使 `hash` 行为异常；(b) 未检查 $I$ 的小阶 —— 取 $I=\mathcal{O}$ 后 $R_i$ 与 $I$ 无关，可任意造 $s_i$；(c) 挑战未绑定环 —— 换一组公钥重放。验证式写成标量比较时，还要确认比较的是**模 $n$ 的等值**而不是整数等值。

```bash
python3 - <<'PY'
# 复现 (a)：I 换成不在曲线上的点，看验证器是否直接抛异常而非拒绝
print("若验证器只做标量加法不校验曲线方程，此处应在验签前 assert(y*y % P == (x**3+7) % P)")
PY
```

**前提**：能读到验证器源码或与之交互；**失败分支**：验证器做了子群与曲线检查（Monero 的实现都做了），只能回到数学层，用重复公钥或小环降匿名集。

---

## 常见变体与绕过

1. **AOS / 1-out-of-n（无可链接性）**：去掉 $I$，只留挑战环。两次签名不可关联，题目会要求“证明两次是同一人”从而指向实现泄露（如复用 $\alpha$）。
2. **不可链接环签名**：$I$ 改为 $x\cdot H_p(P, \text{epoch})$，跨 epoch 不可比；CTF 里给两个 epoch 的签名时链接性失效，改看 $L_i$。
3. **重复 $\alpha$ 泄露**：两次签名复用 $\alpha$ 时 $s_\pi-s_\pi' = -(c_\pi-c_\pi')x$，立即解出 $x$，与 ECDSA 的 nonce 复用同构。
4. **环内重复公钥**：$P_i=P_j$ 让两个位置共享同一私钥，签名者可同时“闭合”两处，匿名集虚高但真实熵不增。
5. **CLSAG 的 $D_i$ 未绑定环**：省掉 $\tilde{D}$ 的聚合会让金额承诺可替换，构造出金额为负的交易。
6. **Borromean 的位承诺未校验**：每位只验 $c$ 链不验 $C_i-2^iG\in\{0,H\}$，可伪造任意金额。
7. **验证器把 $c_0$ 与走完一圈的 $c$ 用整数比较**：$c$ 未取模 $n$ 时可用 $c+n$ 绕过等值判断（等价于签名可塑性）。

---

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 | 说明 |
|---|---|---|---|
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` | 示例只用标准库 `hashlib` |
| ecdsa | 0.19.0 | `pip install ecdsa==0.19.0` | 现成的 secp256k1 点运算（本机未实测） |
| pycryptodome | 3.20.0 | `pip install pycryptodome==3.20.0` | Keccak 与 `ECC` 点类（本机未安装） |
| SageMath | 10.4 | `conda install -c conda-forge sage` | `EllipticCurve` + `discrete_log`（本机未安装） |
| monero-python | 1.1 | `pip install monero==1.1` | 解析真实 Monero 交易与 ring（本机未实测） |

### 最小可复现示例

纯标准库实现 secp256k1 上的 LSAG 签名/验证，演示篡改失败、同私钥可链接、换签名者 $I$ 变化、$k=1$ 退化：

```python
import hashlib, time

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def padd(A, B):
    if A is None:
        return B
    if B is None:
        return A
    (x1, y1), (x2, y2) = A, B
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if A == B:
        lam = 3 * x1 * x1 % P * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)

def smul(k, A):
    R = None
    k %= N
    while k:
        if k & 1:
            R = padd(R, A)
        A = padd(A, A)
        k >>= 1
    return R

def enc(A):
    return (b"\x02" if A[1] % 2 == 0 else b"\x03") + A[0].to_bytes(32, "big")

def hash_to_point(A):
    for ctr in range(256):
        x = int.from_bytes(hashlib.sha256(enc(A) + bytes([ctr])).digest(), "big") % P
        rhs = (pow(x, 3, P) + 7) % P
        if pow(rhs, (P - 1) // 2, P) != 1:
            continue
        y = pow(rhs, (P + 1) // 4, P)
        return (x, y if y % 2 == 0 else P - y)
    raise RuntimeError("hash_to_point failed")

def challenge(msg, L, R):
    return int.from_bytes(hashlib.sha256(msg + enc(L) + enc(R)).digest(), "big") % N

def det(tag, i):
    return int.from_bytes(hashlib.sha256(tag + str(i).encode()).digest(), "big") % N

def lsag_sign(msg, ring, priv, s):
    k = len(ring)
    Hp = [hash_to_point(Pk) for Pk in ring]
    I = smul(priv[s], Hp[s])
    alpha = det(b"alpha", s)
    c, ss = [0] * k, [0] * k
    c[(s + 1) % k] = challenge(msg, smul(alpha, G), smul(alpha, Hp[s]))
    i = (s + 1) % k
    while i != s:
        ss[i] = det(b"nonce", i)
        L = padd(smul(ss[i], G), smul(c[i], ring[i]))
        R = padd(smul(ss[i], Hp[i]), smul(c[i], I))
        c[(i + 1) % k] = challenge(msg, L, R)
        i = (i + 1) % k
    ss[s] = (alpha - c[s] * priv[s]) % N
    return I, c[0], ss

def lsag_verify(msg, ring, sig):
    I, c0, ss = sig
    c = c0
    for i, Pk in enumerate(ring):
        L = padd(smul(ss[i], G), smul(c, Pk))
        R = padd(smul(ss[i], hash_to_point(Pk)), smul(c, I))
        c = challenge(msg, L, R)
    return c == c0

priv = [int(hashlib.sha256(b"key%d" % i).hexdigest(), 16) % N for i in range(5)]
ring = [smul(x, G) for x in priv]
msg = b"CTF ring signature demo"

t0 = time.perf_counter()
sig = lsag_sign(msg, ring, priv, 2)
t_sign = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter()
ok = lsag_verify(msg, ring, sig)
t_ver = (time.perf_counter() - t0) * 1000
I, c0, ss = sig
print(f"secp256k1 p 位长 = {P.bit_length()}  n 位长 = {N.bit_length()}")
print(f"环大小 k = {len(ring)}  真实签名者下标 = 2  匿名集 = {len(ring)}")
print("key image I.x 前 32 hex = " + f"{I[0]:064x}"[:32])
print("挑战 c0 前 16 hex = " + f"{c0:064x}"[:16] + "   标量 s[0] 前 16 hex = " + f"{ss[0]:064x}"[:16])
print(f"签名体积 = {33 + 32 + 32 * len(ring)} byte  (I 33 + c0 32 + k*32)  验证 = {ok}")
print(f"耗时: 签名 {t_sign:.0f} ms  验证 {t_ver:.0f} ms  (纯 Python 大数, 生产用 libsecp256k1)")
print(f"篡改消息 = {lsag_verify(msg + b'!', ring, sig)}  篡改 c0 = {lsag_verify(msg, ring, (I, (c0 + 1) % N, ss))}"
      f"  篡改 s[0] = {lsag_verify(msg, ring, (I, c0, [ss[0] ^ 1] + ss[1:]))}")
sig2 = lsag_sign(b"another message", ring, priv, 2)
sig3 = lsag_sign(msg, ring, priv, 3)
print(f"同一私钥二次签名 key image 相同 = {sig2[0] == I} -> 可链接（双花可被识别）")
print(f"换真实签名者下标 3 key image 不同 = {sig3[0] != I}")
print(f"环大小 1 验证 = {lsag_verify(msg, [ring[2]], lsag_sign(msg, [ring[2]], [priv[2]], 0))}  但匿名集 = 1，身份暴露")
```

```text
# 期望输出（本机 Python 3.12.6 实跑；只有“耗时”随机器浮动）
secp256k1 p 位长 = 256  n 位长 = 256
环大小 k = 5  真实签名者下标 = 2  匿名集 = 5
key image I.x 前 32 hex = baa6a29c0856d02d0172ed48af9d6fec
挑战 c0 前 16 hex = 14013780b6d9e144   标量 s[0] 前 16 hex = 648f8e193a06c307
签名体积 = 225 byte  (I 33 + c0 32 + k*32)  验证 = True
耗时: 签名 729 ms  验证 748 ms  (纯 Python 大数, 生产用 libsecp256k1)
篡改消息 = False  篡改 c0 = False  篡改 s[0] = False
同一私钥二次签名 key image 相同 = True -> 可链接（双花可被识别）
换真实签名者下标 3 key image 不同 = True
环大小 1 验证 = True  但匿名集 = 1，身份暴露
```

读法：`key image 相同 = True` 是链接性的全部机制——验证者只需比 $I$。$k=1$ 时验证仍返回 `True` 却毫无匿名性，这是“签名合法 ≠ 协议安全”的典型例子。

---

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 自己的实现验签失败但题目给的签名能过 | 挑战没绑定环/消息，或 $H_p$ 缺域分隔 | 逐轮打印 $L_i,R_i$ 的压缩编码，与参考实现对拍 |
| 换签名者下标后 $I$ 不变 | 私钥相同 | 打印 $x_\pi$ 确认下标指向的私钥确实不同 |
| `hash_to_point` 死循环 | 未处理 $x^3+7$ 非二次剩余，或 $p\not\equiv3\pmod4$ | 断言 256 次尝试内必成功，失败即曲线参数错 |
| 验签通过但 $I$ 不是合法点 | 验证器未检查曲线方程与子群 | 注入 $y$ 取非根的点，合法实现应拒绝 |
| 环长 16 但匿名集只有 2 | decoy 复用/分布偏差 | 统计环成员出现频率，重复即虚高 |
| CLSAG 解析长度对不上 | 每轮多了 $D_i$（32 字节） | 按 $33+32+32k+32k$ 切分验证 |
| 两次签名 $s$ 相同 | 随机数复用 $\alpha$ | 比对 $s_i$，相同则 $x=(s_\pi-s_\pi')/(c_\pi'-c_\pi)$ 直接算出 |

---

## 进阶方向

- **MLSAG / RingCT**：多层环签名把输入金额与输出金额一起隐藏，签名矩阵 $n\times m$ 的挑战链是 CTF 的常见“抄写题”。
- **Triptych / Lelantus**：用 $O(\log n)$ 的多项式承诺把环大小从 16 提到 $2^{16}$，代价是证明更复杂。
- **后量子环签名**：基于格的 RST（Raptor 系）与基于对称的构造，安全性不依赖 DDH，但签名体积在 10 KB 量级。
- **不可链接环签名**：用 epoch 绑定的 $I$ 实现“可追责但不可跨期链接”，是电子投票的核心原语。
- **匿名集实证分析**：Monero 的 chain-reaction / 输出年龄启发式说明“名义 $n$”与“有效 $n$”差距巨大，值得单独读。

---

## 参考来源

- [How to Leak a Secret (Rivest, Shamir, Tauman) — 环签名原始论文](https://link.springer.com/chapter/10.1007/3-540-45682-1_32) — 访问于 2026-12-04
- [Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups (Liu, Wei, Wong)](https://eprint.iacr.org/2004/027) — 访问于 2026-12-04
- [Compact Linkable Spontaneous Anonymous Group Signatures (CLSAG)](https://eprint.iacr.org/2019/654) — 访问于 2026-12-04
- [Zero to Monero: 第 3 章 环签名与 key image](https://www.getmonero.org/library/Zero-to-Monero-2-0-0.pdf) — 访问于 2026-12-04
- [Borromean Ring Signatures (Maxwell, Poelstra)](https://github.com/Blockstream/borromean_paper) — 访问于 2026-12-04
- [Monero 文档：Ring Signature 与 Key Image](https://www.getmonero.org/resources/moneropedia/ringsignatures.html) — 访问于 2026-12-04
- [SEC 2: Recommended Elliptic Curve Domain Parameters (secp256k1)](https://www.secg.org/sec2-v2.pdf) — 访问于 2026-12-04
- [Fiat-Shamir 变换的安全性讨论 (2016/771)](https://eprint.iacr.org/2016/771) — 访问于 2026-12-04
