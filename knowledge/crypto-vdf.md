---
title: CTF Crypto - 可验证延迟函数 VDF 与顺序计算
categories: ["crypto"]
topics:
  - verifiable delay function
  - RSA 重复平方
  - Wesolowski 证明
  - Pietrzak 折半证明
  - 时间锁谜题
signals:
  - vdf
  - repeated squaring
  - 2^t mod n
  - wesolowski
  - pietrzak
  - time-lock
  - unknown order
load_when: 题目出现 y = x^(2^T) mod N、要求“顺序算 T 次平方”、给出 (l, π) 证明或时间锁谜题，需要判定模数是否可分解并决定走捷径还是老实顺序计算。
---

# CTF Crypto - 可验证延迟函数 VDF 与顺序计算

> **适用版本**: Python 3.12（示例仅用标准库 hashlib/gcd/pow），gmpy2 2.1.5 与 Sage 10.4 为可选加速；模数遵循 RFC 8017 的 `p,q ≡ 3 (mod 4)`
> **最后更新** 2026-12-04
> **覆盖**: VDF 三元组与顺序性假设、RSA 群重复平方 `y = x^(2^T) mod N`、Wesolowski 单元素证明、Pietrzak 折半证明、模数可分解/素数的捷径、小模数找环加速、链式与陷门变体
> **参考**: Boneh-Bünz-Fisch 综述、Wesolowski 2018/623、Pietrzak 2018/627、RSW96 时间锁、RFC 8017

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

第一信号是**平方循环**而不是 `pow(x, e, N)`：出现 `for _ in range(T): y = y*y % N`。第二信号是证明只有两三个整数：Wesolowski 的 $(l,\pi)$ 或 Pietrzak 的 $\mu$ 列表。第三信号是 $N$ 的生成过程被隐藏——VDF 的全部安全性来自“没人知道 $\varphi(N)$”。看到 `T = 2**35` 这种写法先别急着跑，先查 $N$ 能否分解。

```bash
grep -oE '[0-9]{6,}' challenge.py | sort -u | head -20        # 捞出全部大整数
python3 -c "import sympy;print(sympy.factorint(int(input()),limit=10**6))" <<< "$N"
python3 -c "N=int(input());print('N mod 4 =',N%4,'bits =',N.bit_length())" <<< "$N"
grep -nE 'pi|proof|mu|lam|phi' server.py | head                # 交付物是结果还是证明
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| $N$ ≤ 64 bit，或由两个 6 位素数相乘 | 顺序性不存在 | 分解取 $\lambda(N)$，一步 `pow` 出结果 |
| 给出 `p`、`q`、`d` 任一 | 陷门 VDF，作者留了捷径 | 用 `pow(2,T,lam)` 缩指数，别真循环 |
| 只有 $N,x,T,y$，$T \ge 2^{20}$，$N$ 为 2048 bit | 真顺序计算题 | 老实累乘，或分摊到多个输入上并行 |
| 给 $(l,\pi)$ 且 $l < 2^{32}$ | 证明参数过弱 | 试小 $l$ 的离散对数伪造 $\pi$ |
| $\mu$ 列表长度 = $\log_2 T$ | Pietrzak 证明 | 按折半关系逐轮验，勿逐元素平方 |
| `gcd(x,N) != 1` | 泄露分解 | `gcd` 直接得 $p$，题结束 |

---

## 核心知识点

### 定义与顺序性假设

VDF 是三元组 $(\mathsf{Setup},\mathsf{Eval},\mathsf{Verify})$：$\mathsf{Setup}(\lambda,T)\to(ek,vk)$，$\mathsf{Eval}(ek,x)\to(y,\pi)$ 必须用 $T$ 个顺序步，$\mathsf{Verify}(vk,x,y,\pi)$ 只需 $\mathrm{poly}(\lambda)$。三条性质：**顺序性**（任何并行机器算 $y$ 都 $\ge T$ 步）、**唯一性**（每个 $x$ 只有一个可接受 $y$）、**可验证性**。

标准实例化取 RSA 模数 $N=pq$，$p,q\equiv 3 \pmod 4$ 且 $p=2p'+1$，于是二次剩余群 $\mathrm{QR}_N$ 的阶 $p'q'$ 为奇数且未知，平方映射在该群上是双射，唯一性成立。求值即

$$y = x^{2^{T}} \bmod N .$$

**重复平方本身不可并行**：$y_{i+1}=y_i^2$ 有严格数据依赖，多核只能同时算多个不同的 $x$。这是 CTF 里最常见的误解。

### 参数与工作量估算

2048 bit 模数下 GMP 的单次 modmul 约 4–8 μs，即单核 $\approx 1.5\times10^{5}$ 次平方/秒：$T=10^{6}$ 约 7 秒，$T=10^{8}$ 约 11 分钟，$T=2^{35}\approx3.4\times10^{10}$ 需数月。演示取 $p=1000003,\ q=1000033$，$N=1000036000099$（40 bit），$T=2048$，单次 modmul 约 0.1 μs。

安全参数：Wesolowski 的 $l$ 必须 $>2^{\lambda}$（$\lambda=128$ 时取 128 bit 素数），Pietrzak 的挑战 $\rho$ 同样需 $\ge\lambda$ bit；$T$ 的上界由应用决定，随机信标用 30 秒级 $T$，Chia 用 10 分钟级。

### Wesolowski 证明

取素数 $l$、$q=\lfloor 2^{T}/l\rfloor$、$r=2^{T}\bmod l$，证明为

$$\pi=x^{q}\bmod N,\qquad \text{验证}\quad \pi^{l}\cdot x^{r}\equiv y \pmod N .$$

验证只要一次 $l$ 次幂 + 一次 $r$ 次幂，都是 $O(\lambda)$ bit 指数。工程要点是**不能把 $2^{T}$ 写成整数**（$T=2^{35}$ 时指数有 4 GB），要在平方循环里同步维护 $\mathrm{rem}_i=2^{i}\bmod l$：

$$\pi_{i+1}=\pi_i^{2}\cdot x^{c_i},\qquad c_i=1 \iff 2\,\mathrm{rem}_i\ge l .$$

这与 $q_{i+1}=2q_i+c_i$ 等价，额外开销只有 $1.5$ 倍左右（乘法次数 = $l$ 的汉明重量）。$l=\mathsf{Hash}(y)$ 经 hash-to-prime 得到，必须绑定 $y$（最好还绑定 $N,T$），否则可跨实例复用证明。

### Pietrzak 证明

要求 $T=2^{k}$。第 $i$ 轮陈述 $(x_i,y_i,T_i)$ 满足 $y_i=x_i^{2^{T_i}}$，证明者发中点 $\mu=x_i^{2^{T_i/2}}$，挑战 $\rho=\mathsf{Hash}(x_i,y_i,\mu,T_i)$，双方更新

$$x_{i+1}=\mu\cdot x_i^{\rho},\qquad y_{i+1}=\mu^{\rho}\cdot y_i,\qquad T_{i+1}=T_i/2 .$$

正确性：$x_{i+1}^{2^{T_i/2}}=\mu^{2^{T_i/2}}\cdot x_i^{\rho 2^{T_i/2}}=y_i\mu^{\rho}=y_{i+1}$。共 $\log_2 T$ 轮，终止时检查 $y=x^{2}$。证明大小 $\log_2 T$ 个 $\mathbb{Z}_N$ 元素（$T=2048$ 时 11 个、40 bit 模数下 55 byte），证明者总代价 $\approx 2T$ 次平方，验证者 $O(\log T)$ 次模幂。

### 模数性质决定一切

安全性等价于“$\varphi(N)$ 不可得”。三个致命情形：(a) $p,q$ 泄露或 $N$ 可分解；(b) $N$ 是素数，$\varphi=N-1$；(c) $N$ 光滑，Pollard-$p-1$/ECM 秒破。拿到 $\lambda(N)=\mathrm{lcm}(p-1,q-1)$ 后由 $x^{\lambda}\equiv 1$，

$$y = x^{\,2^{T}\bmod\lambda(N)}\bmod N ,$$

一次 `pow` 结束。附带的两个免费泄露：$\gcd(x,N)\ne1$ 直接给因子；$T\ge1$ 时 $y$ 的 Jacobi 符号恒为 1（$J(x)^{2^{T}}=1$），故 $y\in\mathrm{QR}_N\subseteq J_N$，$N$ 可分解时可用商群 $J_N/\mathrm{QR}_N$ 区分 $x$ 是否二次剩余。

### 链式 VDF 与陷门

链式：$x_{i+1}=\mathsf{Hash}(y_i)$，$y_{i+1}=x_{i+1}^{2^{T}}$，输出接回输入，既不可并行也不能“算一半存下来复用”，是随机信标的标准构造。陷门 VDF：知道 $d=(2^{T})^{-1}\bmod\varphi$ 时一步得 $y^{d}$，代价是必须信任模数生成者销毁 $\varphi$；CTF 给陷门时通常要求开 $2^{T}$ 次根而非正着平方。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（VDF 三性质与 Wesolowski/Pietrzak 的证明结构）｜L2 实现/库层（模数生成约定、gmpy2、chiavdf）｜L3 工具/环境层（Python 大整数、分解与素性判定工具）｜L4 题型/出题层（顺序性是否真的成立，还是模数与证明参数留了后门）。
- **L1｜VDF 的顺序性与唯一性**：仍然成立。唯一性依赖 `QR_N` 的阶为奇数、平方映射是双射，所以 `p, q ≡ 3 (mod 4)` 不是风格而是前提；2023 年后若给 `p ≡ 1 (mod 4)`，`2^T` 在 λ 上不可逆，唯一性直接不成立，正文 Step 5 的"多解消歧"就是为这种情形准备的。
- **L1｜Wesolowski 单元素证明**：仍然成立。`π = x^q`、验证 `π^l · x^r = y` 的结构没变，安全性仍取决于 l 的位数与它是否绑定 `(x, y, T)`；正文"l 必须 > 2^λ"在 2024 年后的实现里仍是硬约束，弱 l 题只需枚举小素数就能伪造。
- **L1｜Pietrzak 折半证明**：条件可用。要求 `T = 2^k` 这一点在实现里没被放宽，2023 年后仍有题用非 2 的幂的 T 来卡人；正文"先补齐到 2^⌈log2 T⌉"仍是最省事的绕法，证明大小仍是 `log2 T` 个 `Z_N` 元素。
- **L2｜Python 标准库的指数缩减**：仍然成立。知道 λ 后一次 `pow(x, pow(2, T, lam), N)` 就把 T 次平方压成毫秒级，3.12/3.13 上行为一致；`pow(2, -T, lam)` 求 `2^T` 次根需要 λ 奇，否则 `ValueError`，正文 Step 5 的失败分支今天仍然准确。
- **L2｜gmpy2 2.1.5 与 2.2.x**：仍然成立。2048 位模数下单次 modmul 仍是微秒级，正文"单核约 1.5×10^5 次平方/秒"的量级没变；真正变的是硬件，同一条链式 VDF 在 2024 年的服务器上比 2018 年的基准快数倍，"T 对应多少墙钟时间"必须现场实测。
- **L2｜drand 的链式 VDF 加门限 BLS**：条件可用。30 秒一轮的随机信标是 VDF 最主要的工程落地，2023 年后仍在运行；但它用链式构造（`x_{i+1} = Hash(y_i)`）而不是单次 RSA 平方，CTF 里拿它的参数去套 `y = x^(2^T)` 会对不上。
- **L3｜chiavdf 的类群路径**：条件可用。Chia 的 Proof of Time 用 1024 位判别式的类群，`chiavdf` 至今是可跑的参考实现；类群没有可信设置问题，但也没有"分解模数"这条捷径，正文"模数性质决定一切"只适用于 RSA 路径。
- **L3｜sympy 1.13/1.14 的 `factorint(limit=)`**：仍然成立。Triage 阶段用它跑 10^5 的试除仍是最快的一行命令，1.13（2024-07）到 1.14 都没改这个接口；但它对 1024 位半素数会一直跑下去，脚本里必须带 `limit` 与超时。
- **L4｜题型分布**：窗口收窄。2023 年后"给 2048 位 N 与 2^40 的 T 硬算"的题基本消失，出题改成给可分解或素数的 N，或者给一个证明校验不完整的验证器；正文 Step 2 的分解检查与 Step 4 的证明伪造是现在的主路，硬算只在小 T 的自校验里用。
- **验证**：先用 40 位玩具参数把 `pow(x, pow(2, T, lam), N)` 与循环平方的结果对齐一次，再断言 `pow(π, l, N) * pow(x, pow(2, T, l), N) % N == y`；最后把 `T` 改成 `T+1` 重验，仍能通过就说明挑战没绑定 `T`，正文的伪造路线成立。

## 攻击链与解题流程

### Step 1 - 抓全参数并确认交付物

```bash
python3 - <<'PY'
import re, pathlib
src = pathlib.Path("challenge.py").read_text()
for n in ("N", "x", "T", "y", "l", "pi", "p", "q"):
    print(n, "=", re.findall(rf"{n}\s*=\s*([0-9A-Za-z_()^*]+)", src)[:3])
PY
```

**前提**：有源码或附件；**失败分支**：只有远程交互时用 `nc` 手工抄参数，并**先确认 $T$ 的位长**——`2^T` 与 `T` 差一个数量级就足以把“算得完”变成“算不完”。

### Step 2 - 判定模数可分解性

代价从低到高：`gcd(x,N)` → 小因子试除（$10^6$）→ Fermat（$p\approx q$）→ Pollard-$p-1$（$p-1$ 光滑）→ ECM → NFS。

```bash
python3 - <<'PY'
from math import gcd, isqrt
N = 1000036000099
a = isqrt(N) + 1
for _ in range(10**6):
    b = isqrt(a*a - N)
    if b*b == a*a - N:
        print("Fermat:", a - b, a + b); break
    a += 1
print("gcd 检查:", gcd(5, N))
PY
```

**前提**：$p,q$ 相近时 Fermat 迭代次数约 $|p-q|^2/4\sqrt{N}$；**失败分支**：$N$ 为两个 1024 bit 随机素数时所有通用分解不可行，承认顺序性成立，转 Step 4。

### Step 3 - 有 $\varphi$ 走指数缩减

$$\lambda=\mathrm{lcm}(p-1,q-1),\qquad y=x^{\,2^{T}\bmod\lambda}\bmod N .$$

`pow(2, T, lam)` 把指数压到 $O(\log\lambda)$ bit，2048 bit 模数下毫秒级。**前提**：$x$ 与 $N$ 互素（否则先 gcd 分解）；$N$ 为素数时 $\lambda=N-1$ 直接可用。**失败分支**：给的 $p,q$ 与 $N$ 不符（$pq\ne N$）说明还有一层混淆，先断言 $pq=N$；$\lambda$ 为偶数时 $2^{T}$ 不可逆，需按 2-adic 分解处理（见易错点表）。

### Step 4 - 无陷门时顺序求值 + 出证明

```bash
python3 - <<'PY'
N, x, T, l = 1000036000099, 5, 2048, 51151
pi, rem = 1, 1
for _ in range(T):
    pi = pi*pi % N
    rem *= 2
    if rem >= l:
        pi, rem = pi*x % N, rem - l
y = pow(x, 1 << T, N)
print("rem == 2^T mod l:", rem == pow(2, T, l))
print("pi^l * x^r == y:", pow(pi, l, N)*pow(x, rem, N) % N == y)
PY
```

**前提**：$T$ 可在可接受时间内跑完；**失败分支**：验证失败几乎总是 $\mathrm{rem}$ 更新顺序写反（必须“先加倍再比较再减”），或 $l$ 不是由同一个 $y$ 派生。

### Step 5 - 从 $y$ 反推 $x$（$2^{T}$ 次根）

$$x=y^{\,2^{-T}\bmod\lambda}\bmod N,\qquad \gcd(2^{T},\lambda)=1 .$$

**前提**：$\lambda$ 已知且为奇数（这正是 $p,q\equiv3\pmod 4$ 的意义）；命令为 `pow(y, pow(2,-T,lam), N)`。**失败分支**：$p\equiv1\pmod4$ 时 $\lambda$ 偶、$2^{T}$ 不可逆，`pow(2,-T,lam)` 抛 `ValueError`，只能开 $2^{T}/\gcd(2^{T},\lambda)$ 次根并面对多解，用额外泄露的比特或 Jacobi 符号消歧。

---

## 常见变体与绕过

1. **素数模数伪装**：生成时漏了第二个素数。判据 `isprime(N) and N % 4 == 1`，此时 $\varphi=N-1$ 已知。
2. **光滑模数**：$N$ 由多个小素数相乘，`factorint(N, limit=10**5)` 非平凡即破。
3. **小模数找环**：$N<2^{80}$ 时平方序列必然循环，用 Brent 把 $T$ 次平方降到 $O(\sqrt{N})$。原理：$y_i=x^{2^{i}}$ 的周期整除 $\mathrm{ord}(x)$，找到 $y_i=y_j$（$i<j$）即可推出 $2^{j}\equiv2^{i}\pmod{\mathrm{ord}(x)}$，进而恢复周期或用中国剩余定理降 $T$。
4. **弱 $l$ 伪造**：$l$ 固定为小素数（3、5、17）时，任选 $\pi$ 反推 $y'=\pi^{l}x^{r}$，小群可暴力凑出与给定 $y$ 相等。
5. **挑战不绑定 $y$**：$l$ 若只由 $x$ 派生，同一 $\pi$ 可在不同 $y$ 上重复用；判据是协议里 $y$ 是否进入 hash。
6. **时间锁与 VDF 混淆**：RSW96 的 $y=(x+2^{T})\bmod N$ 型构造有加法掩码，$N$ 可分解即可解；VDF 的 $y=x^{2^{T}}$ 无掩码，不可分解时只能顺序算。区分就看有没有加法项。

---

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 | 说明 |
|---|---|---|---|
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` | 示例只用标准库 `hashlib`/`math.gcd`/内置 `pow` |
| gmpy2 | 2.1.5 | `pip install gmpy2==2.1.5` | 2048 bit modmul 提速 3–5 倍（本机未实测） |
| sympy | 1.14.0（本机实测） | `pip install sympy==1.14.0` | `factorint`/`isprime`/`n_order` 做 Triage |
| pycryptodome | 3.20.0 | `pip install pycryptodome==3.20.0` | `Crypto.Util.number.getPrime` 造模数（本机未安装） |
| SageMath | 10.4 | `conda install -c conda-forge sage` | `Mod(x,N)^(2^T)` 与 `factor()`（本机未安装） |

### 最小可复现示例

纯标准库，`python3 vdf.py` 直接跑：40 bit 模数上做 $T=2048$ 次平方，打印 $N$、$T$、耗时，并给出 Wesolowski / Pietrzak 两种证明与已知 $p,q$ 的捷径对照。

```python
import hashlib, time
from math import gcd

p, q, x, T = 1000003, 1000033, 5, 2048
N = p * q
def seq_eval(x, T, N, cnt):
    y = x % N
    for _ in range(T):
        y = y * y % N
        cnt[0] += 1
    return y

def is_prime(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True

def hash_to_prime(y, N, bits=16):
    for nonce in range(4096):
        blob = y.to_bytes(64, "big") + N.to_bytes(64, "big") + nonce.to_bytes(4, "big")
        cand = int.from_bytes(hashlib.sha256(blob).digest()[:2], "big") | 1 | (1 << (bits - 1))
        if is_prime(cand):
            return cand
    raise RuntimeError("no prime")

def wes_prove(x, T, l, N, cnt):
    pi, rem = 1, 1
    for _ in range(T):
        pi = pi * pi % N
        rem *= 2
        if rem >= l:
            pi, rem = pi * x % N, rem - l
            cnt[0] += 1
        cnt[0] += 1
    return pi, rem

def wes_verify(x, y, T, l, pi, N):
    return pow(pi, l, N) * pow(x, pow(2, T, l), N) % N == y

def piet_round(x, y, mu, T):
    r = int.from_bytes(hashlib.sha256(b"".join(v.to_bytes(64, "big") for v in (x, y, mu, T))).digest(), "big")
    return pow(x, r, N) * mu % N, pow(mu, r, N) * y % N

cnt = [0]
t0 = time.perf_counter()
y = seq_eval(x, T, N, cnt)
t_seq = (time.perf_counter() - t0) * 1000
print(f"N = {N} ({N.bit_length()} bit)  x = {x}  T = {T}")
print(f"[1] 顺序求值 y = {y}  modmul = {cnt[0]}  耗时 {t_seq:.2f} ms")

lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)
t0 = time.perf_counter()
y_cheat = pow(x, pow(2, T, lam), N)
print(f"[2] 已知 p,q: pow(x, 2^T mod lambda, N) = {y_cheat}  与 y 一致 = {y_cheat == y}  耗时 {(time.perf_counter() - t0) * 1000:.3f} ms")

l = hash_to_prime(y, N)
cnt2 = [0]
t0 = time.perf_counter()
pi, rem = wes_prove(x, T, l, N, cnt2)
print(f"[3] Wesolowski l = {l}  r = 2^T mod l = {rem}  modmul = {cnt2[0]}  耗时 {(time.perf_counter() - t0) * 1000:.2f} ms")
print(f"    pi = {pi}  验证 pi^l * x^r == y : {wes_verify(x, y, T, l, pi, N)}  (篡改 pi+1 -> {wes_verify(x, y, T, l, pi + 1, N)})")

xx, yy, tt, mus = x, y, T, []
t0 = time.perf_counter()
while tt > 1:
    mu = xx
    for _ in range(tt // 2):
        mu = mu * mu % N
    mus.append(mu)
    xx, yy = piet_round(xx, yy, mu, tt)
    tt //= 2
print(f"[4] Pietrzak 轮数 = {len(mus)}  最终 y == x^2 : {yy == xx * xx % N}  证明 = {len(mus) * ((N.bit_length() + 7) // 8)} byte  耗时 {(time.perf_counter() - t0) * 1000:.2f} ms")

print(f"[5] 陷阱 gcd(x, N) 当 x = p: gcd({p}, {N}) = {gcd(p, N)} -> 立即分解 N")
```

```text
# 期望输出（本机 Python 3.12.6 实跑；只有“耗时”数值随机器浮动，其余行确定性可复现）
N = 1000036000099 (40 bit)  x = 5  T = 2048
[1] 顺序求值 y = 81244923998  modmul = 2048  耗时 0.22 ms
[2] 已知 p,q: pow(x, 2^T mod lambda, N) = 81244923998  与 y 一致 = True  耗时 0.007 ms
[3] Wesolowski l = 51151  r = 2^T mod l = 19369  modmul = 3079  耗时 0.38 ms
    pi = 775197836629  验证 pi^l * x^r == y : True  (篡改 pi+1 -> False)
[4] Pietrzak 轮数 = 11  最终 y == x^2 : True  证明 = 55 byte  耗时 0.76 ms
[5] 陷阱 gcd(x, N) 当 x = p: gcd(1000003, 1000036000099) = 1000003 -> 立即分解 N
```

读法：`modmul = 3079` 说明 Wesolowski 证明者比纯求值（2048）多约 50% 的平方-乘；Pietrzak 的 11 轮把证明压到 55 byte，但证明者要多付一倍平方。

---

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| $\mathrm{rem}$ 与 `pow(2,T,l)` 不符 | 先比较后加倍，或少减一次 $l$ | 断言 `rem == pow(2,T,l)`，$T$ 取 3/7/2048 三档都过 |
| 篡改 $T$ 后验证仍通过 | 挑战未绑定 $N,T$ | 把 $T$ 改 $2T$ 重跑验证，必须失败 |
| 多进程跑平方没有加速 | $y_{i+1}=y_i^2$ 串行 | 改算 $k$ 个不同 $x$，吞吐才线性增长 |
| 2048 bit 上 $10^{8}$ 次要几小时 | 单次 modmul 约 5 μs | `timeit` 单测 `y*y % N` 再乘 $T$ 估算 |
| `pow(2,T,lam)` 得 0 | $\lambda$ 偶时 $2^{T}$ 退化为 0 | 打印 `lam % 2`，为 0 时先按 2-adic 拆分 |
| `pow(2,-T,lam)` 抛 `ValueError` | $\lambda$ 偶、2 不可逆 | 先算 `g = gcd(2**T, lam)` 再用 `pow(2//g,-T,lam//g)` 开部分根 |
| Pietrzak 轮数 ≠ $\log_2 T$ | $T$ 不是 2 的幂 | 断言 `T & (T-1) == 0`，否则先补齐到 $2^{\lceil\log_2 T\rceil}$ |

---

## 进阶方向

- **后量子 VDF**：同源（isogeny）与格基构造试图摆脱“未知阶群 + RSA”，代价是证明更大、验证更慢。
- **随机信标**：drand 用 30 秒链式 VDF 配合门限 BLS 提供不可预测性，是 VDF 最主要的工程落地。
- **VDF 与 PoS**：Chia 的 Proof of Time 用 VDF 参与出块，硬件加速（GPU/FPGA 重复平方）会让安全假设漂移。
- **可验证延迟加密**：VDF 与时间锁组合，实现“未来某时刻才可解”的密文，安全性依赖顺序性而非密钥保管（并行加速的最好下界也只到 $T/\mathrm{poly}(\log N)$）。

---

## 参考来源

- [A Survey of Two Verifiable Delay Functions (Boneh, Bünz, Fisch)](https://eprint.iacr.org/2018/712) — 访问于 2026-12-04
- [Efficient Verifiable Delay Functions (Wesolowski)](https://eprint.iacr.org/2018/623) — 访问于 2026-12-04
- [Simple Verifiable Delay Functions (Pietrzak)](https://eprint.iacr.org/2018/627) — 访问于 2026-12-04
- [Verifiable Delay Functions (Boneh, Bonneau, Bünz, Fisch)](https://eprint.iacr.org/2018/601) — 访问于 2026-12-04
- [Time-lock puzzles and timed-release crypto (Rivest, Shamir, Wagner, 1996)](https://people.csail.mit.edu/rivest/pubs/RSW96.pdf) — 访问于 2026-12-04
- [RFC 8017: PKCS #1 RSA Cryptography Specifications v2.2](https://www.rfc-editor.org/rfc/rfc8017) — 访问于 2026-12-04
- [Chia VDF Competition 参考实现](https://github.com/Chia-Network/vdf-competition) — 访问于 2026-12-04
- [drand 文档：可验证随机信标](https://docs.drand.love/) — 访问于 2026-12-04
