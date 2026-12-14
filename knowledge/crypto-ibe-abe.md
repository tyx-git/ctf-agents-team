---
title: 基于身份的加密与属性加密：Boneh-Franklin IBE、Waters IBE、KP-ABE / CP-ABE
categories: ["crypto"]
topics:
  - 配对群 G1×G2→GT 的双线性与非退化性验证
  - Boneh-Franklin IBE 的 FullIdent 与 d_id = s·H1(id)
  - Waters / Boneh-Boyen IBE 的去随机预言机构造
  - KP-ABE 访问树的自顶向下多项式分享
  - CP-ABE 的 LSSS 矩阵与属性份额重构
signals:
  - ibe
  - abe
  - pairing
  - bilinear
  - master secret
  - lsss
  - access tree
  - h1 to curve
load_when: 题目出现 pairing / e(P,Q) / d_id / 主密钥 / 属性集合 / 访问策略矩阵，或给出"用身份直接加密"的密文时加载。
---

# 基于身份的加密与属性加密：Boneh-Franklin IBE、Waters IBE、KP-ABE / CP-ABE

> **适用版本**: Boneh-Franklin IBE（CRYPTO 2001，eprint 2001/090）、Waters IBE（Eurocrypt 2005）、GPSW KP-ABE（CCS 2006）、Waters CP-ABE（eprint 2008/290）、py_ecc / pypbc / Sage 10.x
> **最后更新**: 2026-12-04
> **覆盖**: 配对群结构与验证、BF-IBE 全流程、Waters 与 Boneh-Boyen 无 ROM 构造、访问树与 LSSS 两套秘密分享、配对类 CTF 攻击面与可跑脚本
> **参考**: 见文末「参考来源」，核心为 eprint 2001/090（BF-IBE 原文）与 eprint 2008/290（CP-ABE LSSS 构造）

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

**第一信号**：题目把"加密给某个身份"与"解密需要某个密钥"拆成两个 API（`encrypt(msg, id)` / `extract(id)` / `decrypt(ct, sk)`）；或直接给出 `e(P,Q)`、`pairing`、`G1/G2/GT`、`P_pub`、`d_id`、`attrs`、`policy`、`M`（矩阵）。私钥形如 $d_{id}=s\cdot H_1(id)$，或属性密钥是 $(K,L,K_x)$ 三元组，基本可锁定 IBE/ABE。

5 分钟检查清单（bash）：

```bash
grep -rniE 'pairing|weil|tate|bn128|bls12|pypbc|py_ecc' . | head -30
grep -rniE 'master|msk|extract|d_id|P_pub|multiply|scalar' . | head -30
grep -rniE 'policy|access|tree|attr|lsss|matrix|threshold' . | head -30
grep -rniE 'oracle|query|input\(' . | head -20      # 有无自由预言机
```

现象 → 推断表：

| 现象 | 推断 |
| --- | --- |
| 有 `e(` / `pairing(`，两群元素进、一 GT 元素出 | 配对类方案，先确认 $G_1,G_2$ 是否对称 |
| `extract(id)` 返回长度恰为一个群元素（bn128 为 64 字节） | 私钥是 $sH_1(id)$，不是指数形式的标量 |
| $H_1$ 实现为 `hash→int % q` 再 `multiply(P, ·)` | **致命**：$H_1(id)=aP$ 且 $a$ 已知，可直接反推 $s$ |
| 密文是 $(U,V,W)$ 三段、$V$ 与消息等长 | BF-IBE FullIdent |
| 密文含矩阵 `M` 的行到属性映射 | CP-ABE（LSSS） |
| 每个属性一个 $K_x$、每叶一个 $C_y$ | KP-ABE（访问树） |

## 核心知识点

### 1. 配对群：双线性、非退化、可计算

$G_1=\langle P\rangle$、$G_2=\langle Q\rangle$、$G_T$ 为 $q$ 阶循环群，映射 $e:G_1\times G_2\to G_T$ 满足

$$e(aP,\ bQ)=e(P,Q)^{ab},\qquad e(P+P',Q)=e(P,Q)e(P',Q),\qquad e(P,Q)\neq 1_{G_T}$$

三性必验：**双线性**、**非退化**、**可计算**。对称配对（Type 1）用超奇异曲线加 distortion map $\psi(x,y)=(-x,iy)$ 把 $G_1$ 映到 $E(\mathbb F_{p^2})$ 的 trace-zero 子群，才能算 $e(P,P)$；非对称配对（Type 3，bn128/bls12-381）$G_1\neq G_2$，**不能**把两个 $G_1$ 点直接喂给 pairing。

玩具实例（已本地实测）：$p=43$、$E:y^2=x^3+x$、$r=11$、$k=2$，取 $P=((4,0),(5,0))$、$Q=((0,10),(35,35))\in E(\mathbb F_{p^2})$，得 $e(P,Q)=(18,8)$，$e^{11}=1$ 且 $e(3P,5Q)=e^{15}$。完整实现见「工具与脚本模板」。

### 2. Boneh-Franklin IBE（FullIdent）

主密钥 $s\in\mathbb Z_q^*$，$P_{pub}=sP$：

- **Setup**：选 $e,G_1,G_T,P,q$ 与 $s$；$H_1:\{0,1\}^*\to G_1^*$，$H_2:G_T\to\{0,1\}^n$，$H_3:\{0,1\}^n\times\{0,1\}^n\to\mathbb Z_q^*$，$H_4:\{0,1\}^n\to\{0,1\}^n$。
- **Extract**：$d_{id}=s\cdot H_1(id)\in G_1$（PKG 签发的私钥就是一个群点）。
- **Encrypt**$(m,id)$：随机 $\sigma\leftarrow\{0,1\}^n$，$r=H_3(\sigma,m)$，
  $$U=rP,\quad V=\sigma\oplus H_2\big(e(H_1(id),P_{pub})^r\big),\quad W=m\oplus H_4(\sigma)$$
- **Decrypt**：$\sigma=V\oplus H_2(e(d_{id},U))$，$m=W\oplus H_4(\sigma)$，再验 $U\stackrel{?}{=}H_3(\sigma,m)P$。

正确性：$e(d_{id},U)=e(sH_1(id),rP)=e(H_1(id),P)^{sr}=e(H_1(id),sP)^r$。记 $g_{id}=e(H_1(id),P_{pub})$，则 $V$ 只用到 $g_{id}^r$。BasicIdent 省掉 $W$ 与 $H_3/H_4$，只到 IND-ID-CPA；FullIdent 升到 IND-ID-CCA。安全性归约到 **BDH**，在 ROM 下证明。

### 3. Waters IBE 与 Boneh-Boyen：去掉随机预言机

$H_1$ 直映到 $G_1$ 在 ROM 下安全，但真实实现里 hash-to-curve 很容易写错（见 Step 2）。Waters 用**可编程身份向量**替代 ROM：身份编码成 $n$ 比特，Setup 公开 $(g_1=g^\alpha,g_2,h_1..h_n\in G)$，$H(ID)=g_2\prod_{i:ID_i=1}h_i$，安全性基于**判定性 BDH（DBDH）**，无需 ROM，代价是公钥含 $n$ 个群元素、密文多一个 $g^t$。Boneh-Boyen（eprint 2004/072）用类似技巧做**选择身份**安全，公钥更短但模型更弱。见到"公钥里几十个 $h_i$"基本是 Waters 系。

### 4. KP-ABE：访问树与自顶向下分享

密文贴**属性集合** $\gamma$，密钥绑**访问树** $\mathcal T$，内部节点是 $(k,n)$ 门限，根节点对应秘密 $s$。

- 分享：节点拿到 $q_{node}(0)$，构造 $k-1$ 次多项式使 $q(0)=q_{parent}(\text{index}(node))$，子节点得 $q(\text{index})$。
- 叶 $x$ 得份额 $q_x(0)$；密钥侧 $D_x=g^{q_x(0)}H(att(x))^{r_x}$、$R_x=g^{r_x}$；密文侧 $C_x=g^{q_x(0)}$、$C_x'=H(att(x))^{q_x(0)}$。
- 解密：取满足树的叶集 $S$ 与系数 $\omega_x$（$\sum\omega_x q_x(0)=s$），
  $$\prod_{x\in S}\big(e(D_x,C_x)/e(R_x,C_x')\big)^{\omega_x}=e(g,g)^{\alpha s}$$

**阈值写成 $k$ 而非多项式次数 $k-1$ 是最常见的实现 bug**，多给一个叶就能解出。

### 5. CP-ABE：LSSS 矩阵与属性份额

密文贴**访问策略**，密钥绑**属性集合**，方向与 KP-ABE 相反。Waters 的 LSSS 构造：策略是 $\ell\times n$ 矩阵 $M$ 加行到属性映射 $\rho:[\![\ell]\!]\to\mathcal U$。

- 取随机向量 $\vec v=(s,v_2,\dots,v_n)$，第 $i$ 行份额 $\lambda_i=M_i\cdot\vec v$。
- 密文：$C=m\,e(g,g)^{\alpha s}$，$C'=g^s$，$C_i=g^{\beta\lambda_i}H(\rho(i))^{-r_i}$，$D_i=g^{r_i}$。
- 密钥（属性集 $S$）：$K=g^\alpha g^{\beta t}$，$L=g^t$，$K_x=H(x)^t$。
- 解密：求行集 $I$ 与 $\omega_i$ 使 $\sum_{i\in I}\omega_iM_i=(1,0,\dots,0)$，则 $\sum\omega_i\lambda_i=s$，
  $$\prod_{i\in I}\big(e(C_i,L)e(D_i,K_{\rho(i)})\big)^{\omega_i}=e(g,g)^{\beta ts}$$
  再与 $e(C',K)=e(g,g)^{\alpha s}e(g,g)^{\beta ts}$ 相除即得 $e(g,g)^{\alpha s}$。

**越权判定就是"$\omega_i$ 是否存在"**。CTF 里"给了不该有的属性却能解"，八成是实现方没做这个判定，而按属性名直接求和。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Boneh-Franklin 的 BDH 归约、LSSS 与访问树的秘密分享是否仍成立）｜L2 实现/库层（py_ecc、pypbc、charm-crypto、cpabe 的具体版本与存活状态）｜L3 工具/环境层（bn128 与 BLS12-381 的曲线参数、SageMath 的配对支持、以太坊预编译）｜L4 题型/出题层（配对题是否还常见、是否已缩成实现 bug 题）；这是本文里分层最悬殊的一节，L1 稳固而 L2 几乎全线停产。
- **L1｜Boneh-Franklin IBE 与 BDH 归约**：仍然成立。2001 年方案的 `d_id = s·H1(id)` 与三段密文 `(U,V,W)` 结构没有被动摇，FullIdent 到 IND-ID-CCA 的归约也仍以 BDH 为假设；2023–2026 的题里识别入口仍然是「加密给身份、解密要另一把钥匙」这两个 API 分开。
- **L1｜hash-to-curve**：窗口收窄（规范已统一）。RFC 9380（2023-08）把 `H1: {0,1}* → G1` 的构造标准化为 `hash_to_field` 加 SSWU/elligator2，正文点名的「`hash→int % q` 再乘 P」仍是最常见的致命实现 bug，但它现在有了可对照的标准实现，判据从「凭经验怀疑」变成「对照 RFC 9380 的域分离标签」。
- **L1｜后量子迁移**：窗口收窄。FIPS 203/204/205 在 2024-08 定稿后，长期机密性场景开始偏向 ML-KEM/ML-DSA，而配对类 IBE/ABE 没有对应的后量子构造；CTF 解题不受影响，但「这套方案还能用多久」的答案已经从「能用」变成「看威胁模型与数据保存期」。
- **L2｜`py_ecc` 7.x**：窗口收窄。`py_ecc` 6.0 起把 `py_ecc.bn128` 标为 deprecated，7.x 只保留 `optimized_bn128` 与 `bls12_381`，老脚本的导入路径需要改写；它到 2023–2026 年仍只覆盖这两条曲线，遇到正文那种 p=43 的超奇异玩具曲线仍得自己写 Miller 循环。
- **L2｜`pypbc`**：已失效。`pypbc` 0.1 停在 2018 年，依赖 PBC 0.5.14 的 C 库与 Python 2 风格的绑定，在 Python 3.12（2023-10）上 pip 装不上、源码编译也过不了新版构建工具；要么退回旧 Docker 镜像，要么改用 `py_ecc` 或手写配对，别再把它写进解题脚本的默认依赖。
- **L2｜`charm-crypto` / `cpabe`**：仅历史题。这两套 ABE 参考实现都是 Python 2 时代产物，`charm` 最后更新在 2018 年前后，Bethencourt 的 `cpabe` 依赖 PBC 0.5.14 与旧版 GMP；2023–2026 的题基本改成「给公式让你手写」，不再附带可运行的 ABE 库，见到这两个名字就按「读源码复现」而不是「跑通它」处理。
- **L3｜以太坊 `alt_bn128` 预编译**：仍然成立。EIP-196/197 的 `ecAdd`/`ecMul`/`ecPairing` 从 2017 年至今未改，G1 点仍是 64 字节，「私钥/密钥是一个群元素」的判据继续有效；但 bn128 的有效安全位只有约 100 bit，2023 年后的新设计普遍改 BLS12-381，遇到 128 bit 安全声明要打折扣。
- **L3｜SageMath 10.x 的配对支持**：仍然成立。Sage 至今没有通用的 Weil/Tate 配对 API，正文的玩具实例（p=43、r=11、k=2）仍需手写 Miller 循环；这也正是「配对题先在小域手算验证双线性、再上大曲线」这条建议在 2023–2026 依然有效的原因，Sage 只帮你做群运算与模幂。
- **L4｜题型**：条件可用。IBE/ABE 在 CTF 里始终小众（配对运算慢、题面长），2023–2026 的出场率明显低于格与 RSA；一旦出现，攻击面高度集中在实现 bug：H1 可逆、阈值写成 k 而非 k-1、越权不判 ω 是否存在，正文 Step 2 的三条判据比方案本身更值钱。
- **验证**：`python -c "import py_ecc; print(py_ecc.__version__)"` 确认 7.x 的导入路径，再用 `e(2P, 3Q) == e(P, Q)**6` 在一张小域曲线上手验双线性，最后用 `pypbc` 的导入失败与否反推依赖栈（装不上就说明必须走手写配对），三条合起来才确定本文主路径可用。

## 攻击链与解题流程

### Step 1 摸清群与配对类型

先判断对称配对（Type 1，$G_1=G_2$，常见玩具曲线 $y^2=x^3+x$）还是非对称（bn128 / bls12-381）。非对称下通常是 `pairing(G2pt, G1pt)`，写反会报错或静默给错结果。

```python
from py_ecc.bn128 import G1, G2, pairing, multiply
a, b = 7, 11
assert pairing(multiply(G2, b), multiply(G1, a)) == pairing(G2, G1) ** (a * b)
assert pairing(G2, G1) != 1                    # 非退化
```

### Step 2 审 $H_1$：hash-to-curve 还是"派标量再乘生成元"

IBE 类题目最高频的致命错误：

```python
def H1(identity):
    a = int(hashlib.sha256(identity.encode()).hexdigest(), 16) % q
    return multiply(P, a)          # 实质是 a*P，a 可自算
```

则 $d_{id}=s\,a\,P$，$a$ 已知，$s$ 可从**标量乘**恢复（加法群，不是点除法）：

```python
a = int(hashlib.sha256(IDENTITY.encode()).hexdigest(), 16) % q
Ppub = multiply(d_id, pow(a, -1, q))      # = s*P
```

若 $H_1$ 是真 hash-to-curve（`py_ecc` 的 `hash_to_curve`、Sage 的 `random_point()` 再限定子群），$a$ 不可得，转 Step 3。

### Step 3 用 BDH 或泄漏的预言机拿主密钥

**(a)** `extract` 是自由预言机：取 $d_1=sH_1(id_1)$、$d_2=sH_1(id_2)$，若 $H_1$ 输出落在低维子空间或 $q$ 有小因子，用 Pohlig-Hellman 分解；**(b)** 有解密预言机（CCA 面）：对 FullIdent 用 $U$ 重加密做有效性查询，回退成 BasicIdent 的 CPA 攻击。**小 $q$ 直接 Pollard-rho**，玩具曲线 $r=11$ 手算即得。

### Step 4 伪造任意身份私钥并解目标密文

拿到 $s$ 后 $d_{id^*}=s\cdot H_1(id^*)$，代 BF-IBE 解密式（$e(d_{id},U)=e(H_1(id),P_{pub})^r$）：

```python
def decrypt(d_id, U, V, W):
    sigma = xor(V, H2(pairing(d_id, U)))
    m = xor(W, H4(sigma))
    assert multiply(P, H3(sigma, m) % q) == U, "校验失败：r 或 H3 对不上"
    return m
```

只有单个 $d_{id}$ 且目标密文身份不同时，只能解发给自己身份的密文，反向走 Step 5。

### Step 5 ABE 侧：构造能张成 $(1,0,\dots,0)$ 的属性集

```python
M = matrix(GF(q), [[1,1,0],[0,1,1],[1,0,1],[0,0,1]])   # 4x3 示例
sol = M.matrix_from_rows([0,2,3]).solve_right(vector(GF(q), [1,0,0]))
print(sol)                                             # 即 omega_i
```

有解即属性足够；无解说明实现方漏判，跳到 Step 6。

### Step 6 打实现 bug：阈值计数、属性名、策略未绑定

- **门限门写错**：$t$ 个属性能过的门按 $t-1$ 实现，多给一个叶直接重构 $s$。
- **属性名未规范化**：`"Admin"`/`"admin "`/`"ADMIN"` 在 $H(x)$ 里不同，但用 `in` 子串匹配时 `"admin"` 命中 `"superadmin"`。
- **密文未绑定策略**：若 $(M,\rho)$ 不参与完整性校验，替换成宽松策略后用自己的属性解。
- **验证**：解出的 $m$ 回代加密，密文逐段相等才算真解出。

## 常见变体与绕过

| 变体 | 差异点 | 打法 |
| --- | --- | --- |
| BasicIdent | 无 $H_3/H_4$，仅 CPA | 复用 $\sigma$ 构造区分器 |
| FullIdent | $(U,V,W)$ 三元组 | 主攻 $H_1$ 实现与 $H_2$ 输出截断 |
| Waters IBE | 公钥含 $h_1..h_n$ | 查 $n$ 与身份长度、$h_i$ 是否恒等 |
| Boneh-Boyen | selective-ID | 身份先固定则直取该路径 |
| KP-ABE（访问树） | 密钥带策略树 | 造叶子数刚好超阈值的属性集 |
| CP-ABE（LSSS） | 密文带矩阵 $M$ | 解 $\omega_i$ 线性方程或替换 $\rho$ |
| 多权威 ABE | 各权威独立 Setup | 找份额未交叉校验的权威（eprint 2010/351） |
| 对称玩具曲线 | $y^2=x^3+x$ | 用 $\psi$ 算 $e(P,P)$ |

## 工具与脚本模板

**A. 纯 Python 玩具配对（无依赖，已本地实测）**

在 $\mathbb F_{p^2}=\mathbb F_p[i]/(i^2+1)$ 上实现 Miller + Tate 配对，并附 distortion map：

```python
p, r, N = 43, 11, 44
ONE, ZERO, INF = (1, 0), (0, 0), None
def fmul(x, y): return ((x[0]*y[0]-x[1]*y[1]) % p, (x[0]*y[1]+x[1]*y[0]) % p)
def fadd(x, y): return ((x[0]+y[0]) % p, (x[1]+y[1]) % p)
def fsub(x, y): return ((x[0]-y[0]) % p, (x[1]-y[1]) % p)
def fneg(x):    return ((-x[0]) % p, (-x[1]) % p)
def imul(v):    return ((-v[1]) % p, v[0] % p)          # i * v
def finv(x):
    ni = pow((x[0]*x[0]+x[1]*x[1]) % p, -1, p)
    return ((x[0]*ni) % p, ((-x[1])*ni) % p)
def fpow(x, k):
    res, base = ONE, x
    while k > 0:
        if k & 1: res = fmul(res, base)
        base = fmul(base, base); k >>= 1
    return res
def padd(P, Q):
    if P is INF: return Q
    if Q is INF: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2:
        if fadd(y1, y2) == ZERO: return INF
        num, den = fadd(fmul((3,0), fmul(x1,x1)), ONE), fmul((2,0), y1)
    else:
        num, den = fsub(y2, y1), fsub(x2, x1)
    lam = fmul(num, finv(den))
    x3 = fsub(fsub(fmul(lam,lam), x1), x2)
    return (x3, fsub(fmul(lam, fsub(x1,x3)), y1))
def pmul(P, k):
    R, Q, k = INF, P, k % N
    while k > 0:
        if k & 1: R = padd(R, Q)
        Q = padd(Q, Q); k >>= 1
    return R
def line(A, B, Q):                      # 直线/垂直线归一化求值
    xA, yA = A; xB, yB = B
    if xA == xB and fadd(yA, yB) == ZERO: return fsub(Q[0], xA)
    if A == B: lam = fmul(fadd(fmul((3,0), fmul(xA,xA)), ONE), finv(fmul((2,0), yA)))
    else:      lam = fmul(fsub(yB,yA), finv(fsub(xB,xA)))
    l = fsub(fsub(Q[1], yA), fmul(lam, fsub(Q[0], xA)))
    R = padd(A, B)
    return l if R is INF else fmul(l, finv(fsub(Q[0], R[0])))
def miller(P, Q, n):
    f, T = ONE, P
    for bit in bin(n)[2:][1:]:
        f = fmul(fmul(f, f), line(T, T, Q)); T = padd(T, T)
        if bit == '1':
            f = fmul(f, line(T, P, Q)); T = padd(T, P)
    return f
def tate(P, Q): return fpow(miller(P, Q, r), (p*p-1)//r)

P = ((4, 0), (5, 0)); Q = ((0, 10), (35, 35))
assert tate(P, Q) == (18, 8)                                  # 实测值
assert fpow(tate(P, Q), r) == ONE                             # 阶为 r
assert tate(pmul(P, 3), pmul(Q, 5)) == fpow(tate(P, Q), 15)   # 双线性
def ehat(A, B): return tate(A, (fneg(B[0]), imul(B[1])))      # psi: (-x, iy)
assert ehat(pmul(P, 3), pmul(P, 4)) == fpow(ehat(P, P), 12)   # 对称配对
```

## 易错点与验证

| 坑 | 表现 | 正确做法 |
| --- | --- | --- |
| 配对参数顺序写反 | 报类型错，或结果恒为 1 | 非对称固定 `(G2, G1)`；对称才可同群 |
| 用 $G_1$ 点当 $G_2$ 用 | 双线性检验失败但不报错 | 先断言 $e(P,Q)\neq1$ 且 $e(2P,Q)=e(P,Q)^2$ |
| 把"点除法"当标量除 | `d_id / H1(id)` 抛异常或给乱值 | 加法群里 $s=a^{-1}\cdot d_{id}$ 用**标量乘** |
| $H_1$ 未落进 $r$ 阶子群 | $e(H_1(id),P_{pub})$ 阶不为 $r$，$V$ 解不出 | hash-to-curve 后乘余因子（cofactor clearing） |
| 模 $q$ 与模 $p$ 混用 | $U=rP$ 差一个乘法，验签不过 | 标量模群阶 $q$（bn128 为 `curve_order`），坐标才模 $p$ |
| 字节序写错 | 32 字节点序列化两端颠倒，反序列化出的点不在曲线上 | 统一大端；`is_on_curve` 自检 |
| GT 元素用字符串比较 | $\mathbb F_{p^{12}}$ 塔式表示下 `str` 不等价 | 用库的 `==` 或统一成同一基下系数 |
| ABE 阈值 $t$ 与次数 $t-1$ 混淆 | 少一个属性解出、多一个反而不行 | 明确"任意 $t$ 个"，多项式次数 $t-1$ |
| LSSS 只看属性个数 | 行数够了却解不出 | 必须解线性方程组判是否张成 $(1,0,\dots,0)$ |
| 浮点混进模运算 | `pow(x,-1,q)` 前用了 `/` 得 float 报错 | 全程整数，除法用 `pow(a,-1,q)` |

## 进阶方向

- **去 ROM 的可证明安全**：DBDH 归约与 Lewko-Waters 双系统加密，把 ABE 从选择性安全推到完全安全。
- **多权威 / 去中心化 ABE**（eprint 2010/351）：各权威独立 Setup 无中央权威，CTF 里常表现为多个 $g^{\alpha_i}$ 拼接。
- **内积加密（IPE）**：密钥对应 $\vec v$、密文对应 $\vec x$，解密得 $\langle\vec x,\vec v\rangle$，攻击面变成"密钥线性组合绕过策略"。
- **配对实现细节**：$\mathbb F_{q^{12}}$ 塔式扩张、final exponentiation、Miller loop 的 line 归一化——手写 pairing 最易错又难自检之处。

## 参考来源

- [Identity-Based Encryption from the Weil Pairing (Boneh–Franklin, CRYPTO 2001, eprint 2001/090)](https://eprint.iacr.org/2001/090) — 访问于 2026-12-04
- [Efficient Identity-Based Encryption Without Random Oracles (Waters, Eurocrypt 2005, eprint 2004/180)](https://eprint.iacr.org/2004/180) — 访问于 2026-12-04
- [Attribute-Based Encryption for Fine-Grained Access Control of Encrypted Data (GPSW, CCS 2006, eprint 2006/309)](https://eprint.iacr.org/2006/309) — 访问于 2026-12-04
- [Ciphertext-Policy Attribute-Based Encryption: An Expressive, Efficient, and Provably Secure Realization (Waters, eprint 2008/290)](https://eprint.iacr.org/2008/290) — 访问于 2026-12-04
- [Fuzzy Identity-Based Encryption (Sahai–Waters, Eurocrypt 2005, eprint 2004/086)](https://eprint.iacr.org/2004/086) — 访问于 2026-12-04
- [Decentralizing Attribute-Based Encryption (Lewko–Waters, eprint 2010/351)](https://eprint.iacr.org/2010/351) — 访问于 2026-12-04
- [py_ecc: Python 实现的 bn128 / bls12-381 配对与曲线运算](https://github.com/ethereum/py_ecc) — 访问于 2026-12-04