---
title: CTF Crypto - RSA 攻击与参数恢复
categories:
  - crypto
topics:
  - RSA
  - Wiener attack
  - Boneh-Durfee
  - Coppersmith
  - Håstad broadcast
  - padding oracle
signals:
  - RSA
  - small e
  - common modulus
  - multi-prime
  - dp leak
  - Wiener
load_when: 题目给出 n/e/c 或 RSA 脚本与公钥，且参数异常（e 过小或极大、n 可分解、泄露 dp/dq、明文部分已知、存在解密 oracle）。
---

# CTF Crypto - RSA 攻击与参数恢复

> **适用版本**: SageMath 9.x+, Python 3.8+, PyCryptodome 3.x, gmpy2 2.1+
> **最后更新**: 2026-11-28
> **覆盖**: 小 e、共模、公因数、Fermat、Wiener、Boneh-Durfee、Håstad、Coppersmith 小根、dp/dq 泄露、padding oracle、related message、多素数
> **参考**: Boneh 综述、CryptoHack RSA 专题、SageMath small_roots 文档、mimoo/RSA-and-LLL-attacks

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [参数与符号约定](#参数与符号约定)
  - [弱参数：小 e、共模、公因数](#弱参数小-e共模公因数)
  - [小私钥：Wiener 与 Boneh-Durfee](#小私钥wiener-与-boneh-durfee)
  - [部分信息泄露与 Coppersmith](#部分信息泄露与-coppersmith)
  - [消息关联：Håstad 与 Franklin-Reiter](#消息关联håstad-与-franklin-reiter)
  - [填充与交互：padding oracle](#填充与交互padding-oracle)
  - [多素数 RSA](#多素数-rsa)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：参数提取](#step-1参数提取)
  - [Step 2：低成本检查](#step-2低成本检查)
  - [Step 3：分解与 d 恢复](#step-3分解与-d-恢复)
  - [Step 4：Coppersmith 小根模板](#step-4coppersmith-小根模板)
  - [Step 5：交互 oracle](#step-5交互-oracle)
  - [Step 6：验证与解码](#step-6验证与解码)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

RSA 题的信息量集中在四样东西：`n`、`e`、`c`，以及题目额外给的“泄露物”（p/q 的片段、dp、d 的片段、oracle 接口）。先把参数抄下来对照下表选路线，再动手写脚本；多数题在第一步就能定攻击类型。

| 观察到的现象 | 首选攻击 |
|--------------|----------|
| `e=3` 且明文短（`m^e < n`） | 直接开 e 次方根 |
| 同一 `m`、同一 `n`、多个互素 `e` | 共模攻击（扩展欧几里得） |
| 多组 `(n_i, c_i)` 共用一个小的 `e` | Håstad 广播（CRT + 开根） |
| 多个 `n` 之间存在公共因子 | 批量 GCD |
| `gcd(c, n) > 1` | 直接拿到 p |
| `e` 极大（与 n 同量级） | Wiener；失败再 Boneh-Durfee |
| `p`、`q` 很接近 | Fermat 分解 |
| `n` 有 30+ 个小素因子 | 试除 / ECM |
| 给了 `dp` 或 `dq` | 单因子恢复后 CRT 解密 |
| 给了 `p` 的高位或 `m` 的高位 | Coppersmith 小根 |
| 有解密/验签 oracle | padding oracle、奇偶 oracle |

零成本判断先跑一遍，能省掉大部分弯路：

```python
from math import gcd
from sympy import isprime
from gmpy2 import iroot

print("bits:", n.bit_length(), "e:", e, "gcd(c,n):", gcd(c, n))
print("n 是平方:", iroot(n, 2)[1], "n 是素数:", isprime(n))
print("小因子:", [p for p in (2, 3, 5, 7, 11, 13, 17, 19) if n % p == 0])
```

`e` 的形状同样有信息：`e=3` 指向小指数族攻击，`e=65537` 说明是标准实现（问题多半在参数生成），`e` 位数接近 `n` 说明 `d` 很小，`e` 是偶数或与 `phi` 不互素说明实现有 bug。

## 核心知识点

### 参数与符号约定

- `n = p*q`，`phi = (p-1)*(q-1)`，`lambda = lcm(p-1, q-1)`；用 `phi` 或 `lambda` 求出的 `d` 都能正确解密。
- `c = m^e mod n`，要求 `m < n`；若明文更长，题目会分块，恢复后要按块拼接。
- CRT 解密：`dp = d mod (p-1)`，`dq = d mod (q-1)`，`m1 = c^dp mod p`，`m2 = c^dq mod q`，再 CRT 合并。
- 恢复顺序固定为：**先分解 n，再求 d，最后解 m**。任何一步拿到因子都可以跳过后续。

| 已知量 | 求法 |
|--------|------|
| `p, q` | `phi=(p-1)(q-1)`，`d=inverse(e,phi)` |
| `phi` 与 `n` | `p+q = n-phi+1`，解 `x^2-(p+q)x+n=0` |
| `d` 与 `e` | `k=e*d-1`，对 `k` 的因子试除可概率性分解 `n` |
| `dp` 或 `dq` | 见“部分信息泄露”一节 |
| 明文前后缀 | Coppersmith 小根 |

已知 `d` 反推因子：`k = e*d-1` 是 `phi` 的倍数，写成 `2^s*t` 后随机取 `g` 算 `g^t` 再反复平方，出现非平凡 `gcd(x-1, n)` 即分解成功，多试几个底数即可。

### 弱参数：小 e、共模、公因数

**小 e 直接开根**。`e=3` 且消息短到 `m^3 < n` 时，密文就是普通整数幂，没有模回绕：

```python
from gmpy2 import iroot
from Crypto.Util.number import long_to_bytes
m, ok = iroot(c, 3)
assert ok and int(m) ** 3 == c
print(long_to_bytes(int(m)))
```

`e=3` 但 `m^3 > n` 时走 Coppersmith（已知部分明文）或 Håstad（多组密文），不要硬开根。

**共模攻击**。同一 `n`、同一 `m`、两个互素的指数 `e1/e2`，用 Bézout 系数把两个密文乘起来即可消掉指数：

```python
from gmpy2 import gcdext, invert
g, a, b = gcdext(e1, e2)          # g = a*e1 + b*e2，须为 1
if a < 0: c1, a = invert(c1, n), -a
if b < 0: c2, b = invert(c2, n), -b
m = pow(int(c1), int(a), n) * pow(int(c2), int(b), n) % n
```

若 `gcd(e1,e2)=g>1`，上式先得到 `m^g`，再对 `g` 开根（`g` 小则 `iroot`，否则回到 Coppersmith）。

**公因数与批量 GCD**。两组模数共用一个素数时，`gcd(n1,n2)` 直接给出因子；题目给几十上百个公钥时用乘积树一次性筛：

```python
from math import gcd, prod
def batch_gcd(ns):
    P = prod(ns)
    return [gcd(n, P // n) for n in ns]    # 结果 1 或 n 表示无公共因子
```

### 小私钥：Wiener 与 Boneh-Durfee

`d` 偏小时，`e/n` 的连分数展开会在某一项收敛到 `k/d`（`e*d - 1 = k*phi`）。Wiener 的界是 `d < N^0.25/3`：

```python
from math import isqrt
def cf_expansion(a, b):
    while b:
        q, a, b = a // b, b, a % b
        yield q

def wiener(e, n):
    p0, p1, q0, q1 = 0, 1, 1, 0            # 收敛子 p/q
    for a in cf_expansion(e, n):
        (p0, p1), (q0, q1) = (p1, a * p1 + p0), (q1, a * q1 + q0)
        k, d = p1, q1
        if k == 0 or (e * d - 1) % k:
            continue
        s = n - (e * d - 1) // k + 1       # s = p + q
        r = isqrt(s * s - 4 * n)
        if r * r == s * s - 4 * n:          # 判别式为平方即分解成功
            return d, (s + r) // 2, (s - r) // 2
```

Boneh-Durfee 把界推到 `d < N^0.292`：取 `A=(N+1)/2`，把 `e*d ≡ 1 mod phi` 改写成模 `e` 的二元小根问题 `f(x,y)=x*(A+y)+1`，小根 `(x0,y0)` 对应 `(k, (p+q)/2)`，再用 Herrmann-May 线性化 + LLL 求解。工程上直接用现成实现，不要手推格：

```bash
git clone https://github.com/mimoo/RSA-and-LLL-attacks
sage boneh_durfee.sage        # 改顶部 N、e、delta = 0.292
```

判据：`e` 与 `n` 同量级、`d` 明显小于 `n^0.292`、且 Wiener 失败（连分数无有效收敛子）。`d` 再大就只剩格方法的变体或题目另留后门。

### 部分信息泄露与 Coppersmith

**dp / dq 泄露**。`e*dp ≡ 1 (mod p-1)`，于是对任意 `a` 有 `a^(e*dp) ≡ a (mod p)`，取 GCD 即可：

```python
from math import gcd
def factor_with_dp(n, e, dp):
    for a in range(2, 40):
        if 1 < (p := gcd(pow(a, e * dp, n) - a, n)) < n:
            return p, n // p
    for k in range(1, e):                   # 兜底：枚举 k
        p = (e * dp - 1) // k + 1
        if (e * dp - 1) % k == 0 and n % p == 0:
            return p, n // p
```

只给 `dq` 时把 `e*dq` 换进去即可得到 `q`。若同时给了 `dp、dq、qinv`，直接用 CRT 解密，不必分解。

**已知 p 高位**。设 `p = p_high + x`，未知部分 `|x| < 2^k`，`beta=0.5` 表示“因子约为 N 的一半”：

```python
PR.<x> = PolynomialRing(Zmod(n))          # sage
roots = (p_high + x).small_roots(X=2^k, beta=0.5)
if roots:
    p = p_high + int(roots[0]); q = n // p
    assert p * q == n
```

**已知 m 高位或固定前缀**。`beta=1`，多项式为 `(known + x)^e - c`：

```python
PR.<x> = PolynomialRing(Zmod(n))          # sage
for r in ((m_high + x)^e - c).small_roots(X=2^k, beta=1.0):
    print(bytes.fromhex(hex(m_high + int(r))[2:]))
```

**已知 d 的低位**。`e*d0 - 1 ≡ k*(n - p - q + 1) (mod 2^L)`，枚举 `k ∈ [1, e)` 得到 `p+q` 的模 `2^L` 值，再在模 `2^L` 下解 `x^2 - (p+q)x + n` 的小根，最后用候选 `p` 验证整除；格构造与参数调节见 `knowledge/lattice-crypto.md`。

### 消息关联：Håstad 与 Franklin-Reiter

**Håstad 广播**。同一个 `m`、相同小 `e`、不同模数，CRT 后 `m^e` 作为整数小于所有模数之积，可以直接开根：

```python
from sympy.ntheory.modular import crt
from gmpy2 import iroot
M, _ = crt(ns, cs)
m, ok = iroot(int(M), e)
assert ok, "模数乘积不够大，或存在填充"
print(bytes.fromhex(hex(int(m))[2:]))
```

题面若对每组加了不同的线性填充（`m_i = a_i*m + b_i`），CRT 得到的不再是纯 `m^e`，要改成“多项式 CRT + 多元小根”：在每个模数下构造 `(a_i*x+b_i)^e - c_i`，CRT 合并系数后对合并多项式求小根。

**Franklin-Reiter 相关消息**。同一 `n`、同一 `e`，两条明文满足 `m2 = m1 + r`，两个密文对应的多项式有公因子 `x + m1`：

```python
R.<x> = PolynomialRing(Zmod(n))           # sage
g = gcd(x^e - c1, (x + r)^e - c2)     # 结果形如 x + m1
m1 = int(-g[0])
```

`m2 = a*m1 + b` 的变体先做线性变换再 gcd；`e=3` 时也可直接消元得到一元二次方程求解。

### 填充与交互：padding oracle

三类 oracle 的判据与代价：

| oracle 返回 | 攻击 | 查询量级 |
|-------------|------|----------|
| 解密是否“填充合法” | Bleichenbacher（PKCS#1 v1.5） | 千次到百万次 |
| 明文的奇偶性 / 最低位 | 奇偶 oracle，二分 | `n.bit_length()` 次 |
| 明文是否 `< B`（OAEP 首字节） | Manger 攻击，区间收缩 | 数百次 |

奇偶 oracle 的骨架（先确认 oracle 返回的是“最低位为 1”还是“小于 n/2”，两者分支相反）：

```python
def parity_oracle_decrypt(n, e, c, oracle):
    lo, hi, cur = 0, n, c
    for _ in range(n.bit_length() + 1):
        cur = cur * pow(2, e, n) % n       # 明文变成 2*m mod n
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if oracle(cur) else (lo, mid)
    return lo
```

PKCS#1 v1.5 的 oracle 只回答“解密后是否以 `00 02` 开头”，用区间交集不断缩小 `m` 的范围；CTF 里常把它简化成“返回 True/False”或“解密异常与否”，此时把区间更新写成通用形式，不要照抄论文里的六步。

### 多素数 RSA

`n = p*q*r`（或多于三个）时，`phi = (p-1)(q-1)(r-1)`，其余流程不变：

```python
from Crypto.Util.number import inverse
from math import prod
phi = prod(p - 1 for p in primes)
m = pow(c, inverse(e, phi), n)
```

分解手段按因子大小选：因子都小（几十 bit）用试除或 `factor(n, limit=2^20)`；中等大小用 ECM（`ecm.factor(n)`）；一个因子远小于另一个时 ECM 仍最优。给了一个因子时，剩下两个的乘积就是 `n // p`，回到两素数流程。注意 `e` 必须与每个 `p_i-1` 互素，否则 `d` 不存在。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（RSA 的代数恢复与 Bleichenbacher/Manger 的攻击前提是否仍成立）｜L2 实现/库层（pycryptodome、gmpy2、SageMath 的 `small_roots`/`inverse` 具体行为）｜L3 工具/环境层（Python 版本、Sage 发行版、题目镜像的默认配置）｜L4 题型/出题层（还给不给裸参数、oracle 有没有限额）；L1 失效最慢，L3 一次镜像升级就能让脚本整体报废。
- **L1｜Wiener 与 Boneh-Durfee 的小私钥界**：仍然成立。`d < N^0.25/3` 与 `d < N^0.292` 是定理不是实现，2023 年后的题里 `e` 与 `n` 同量级仍是「d 偏小」的第一判据；变化只在使用侧——正文那套 clone `mimoo/RSA-and-LLL-attacks` 再跑 `boneh_durfee.sage` 的路径基于 SageMath 9.5 时代的格构造，搬到 10.x 上要按仓库说明改参数，别直接照抄 `delta=0.292`。
- **L1｜PKCS#1 v1.5 padding oracle**：窗口收窄。区间收缩与「填充合法/非法」的二分逻辑仍然成立，但真实协议已无可用的 RSA 密钥传输——TLS 1.3（RFC 8446，2018-08）删掉了 RSA 密钥交换，TLS 1.2 的实现也普遍统一了错误与耗时；今天只在自实现解密服务上按 Step 5 打，判据仍是两类错误可区分。
- **L1｜奇偶 oracle 与 Manger 攻击**：仍然成立。奇偶二分只需 `n.bit_length()` 次查询，OAEP 首字节判据也只是模运算性质，两者都不随库版本变化；唯一容易翻车的是分支方向——先确认 oracle 返回的是「最低位为 1」还是「小于 n/2」，正文那句提醒到 2026 年依然是第一个坑。
- **L2｜SageMath 的 `PolynomialRing(Zmod(n))` 与 `small_roots`**：条件可用。SageMath 10.6（2025-04）到 10.10（2026-09）的 `small_roots(X=, beta=)` 签名未变，但 `Zmod(n)` 是环不是域，系数求逆会抛 `ZeroDivisionError`，多项式必须 `monic()`；`beta` 只有「因子约 N 的一半」和「整模数」两档有明确语义，写错不报错、只返回空列表。
- **L2｜pycryptodome 的 `Crypto.Util.number`**：仍然成立。3.20（2024-05）之后 `long_to_bytes`/`inverse`/`getPrime` 行为未变，仍是脚本里最稳的一层；注意它按最小大端字节输出，`hex()` 切片在明文高位为 0 时会丢掉前导零，解码 flag 一律以 `long_to_bytes` 为准。
- **L2｜gmpy2 的 `iroot`/`gcdext`**：条件可用。`iroot` 返回的 `(root, exact)` 这一对仍是共模与小 e 的主路径，但 gmpy2 2.x 对负数的偶次根直接抛错，`e=3` 且 `c` 未归一到 `[0,n)` 时脚本会中断；替代是 `sympy.integer_nthroot`，慢一个数量级但容错更好。
- **L3｜Python 3.11+ 的 int↔str 4300 位上限**：窗口收窄。2022-10 起默认限制生效，RSA 题里 `print(n)`、`json.dump` 大整数、甚至把大整数拼进字符串都会抛 `ValueError`；脚本开头 `sys.set_int_max_str_digits(0)`，或全程走 `hex()` 与 `to_bytes()`，否则本地 3.10 能跑、远程 3.12 镜像直接崩。
- **L3｜1024-bit 模数的可分解边界**：窗口收窄。公开分解记录停在 RSA-250（829 bit，2020 年），1024-bit 的通用模数仍在能力之外，但 512-bit 以下用 Sage 的 `factor` 或 ECM 几分钟就能出因子；看到 256–512 bit 的 `n` 先跑试除与 ECM，不要一上来就写 Coppersmith。
- **L4｜从「给参数」到「给 oracle 与限额」**：条件可用。2015–2019 的 RSA 题多是直接给 `n/e/c`，2023 年后的比赛更多给带速率限制的解密或验签接口，Bleichenbacher 动辄百万次查询会被配额挡住；先测单次往返延迟，再决定打 oracle 还是回去找参数生成 bug。
- **L4｜生成脚本 bug 型（多素数、`dp` 泄露、共享素数）**：仍然成立。这类题由出题人写错 `getPrime` 或 CRT 产生，与库版本无关；判据仍是先 `gcd(c,n)`、再批量 `gcd(n_i,n_j)`、再看 `e*dp-1` 能否整除出 `p-1`，Step 2 的「越便宜越先做」顺序在 2026 年依然是最优解。
- **验证**：`sage -c "print(version())"` 确认 Sage 版本，`python -c "import Crypto,gmpy2,sympy;print(Crypto.__version__,gmpy2.version(),sympy.__version__)"` 对表；再拿题目 `n` 依次试 `gcd(c,n)` 与 `iroot(c,3)`，最后对已知 `p_high` 跑一次 `small_roots(X=2^k, beta=0.5)`，返回非空且 `p*q==n` 才说明 Step 4 模板在当前环境仍可用。

## 攻击链与解题流程

### Step 1：参数提取

从 `output.txt`、`pub.pem`、`enc.py` 三处收集：模数、指数、密文、以及脚本里任何“多给了一点”的变量（`dp`、`hint`、`p >> 200`）。

```python
import re
from Crypto.PublicKey import RSA
key = RSA.import_key(open("pub.pem", "rb").read())
nums = dict(re.findall(r"(\w+)\s*=\s*(\d+)", open("output.txt").read()))
print(key.n, key.e, nums.keys())
```

有 `enc.py` 时逐行读加密逻辑：`getPrime` 的位数、是否有 `next_prime`、是否对 `m` 做了填充或分段——这三处决定后面能走哪条路。

### Step 2：低成本检查

按“越便宜越先做”的顺序：`gcd(c,n)` → 小因子试除 → 完全幂 → 多模数 GCD → `e` 与 `phi` 关系 → `e` 大小。全部失败再上分解算法。

```python
from math import gcd
from gmpy2 import iroot
for k in (2, 3, 5, 7):
    if iroot(n, k)[1]: print("n 是完全幂", k, iroot(n, k)[0])
print("gcd(n1,n2) =", gcd(n1, n2) if "n2" in dir() else None)
```

### Step 3：分解与 d 恢复

| 条件 | 工具 | 备注 |
|------|------|------|
| `|p-q|` 小 | Fermat | 迭代到 `a^2-n` 为平方 |
| 有小因子 | 试除 / `sympy.factorint` | 先跑一遍 |
| 中等因子 | ECM（`ecm.factor`） | 20–60 bit 因子最有效 |
| 通用大数 | yafu / msieve / CADO-NFS | 交给外部工具，别用纯 Python |
| 已公开的模数 | factordb | `https://factordb.com/` |
| 有 `d` | `e*d-1` 拆解 | 概率性，多试几轮 |

```python
from math import isqrt
def fermat(n, limit=1 << 22):
    a = isqrt(n) + (isqrt(n) ** 2 < n)
    for _ in range(limit):
        b = isqrt(a * a - n)
        if b * b == a * a - n:
            return a - b, a + b
        a += 1
```

Fermat 只适合“两因子接近”；`p`、`q` 差得远时迭代次数爆炸，立刻换 ECM。

### Step 4：Coppersmith 小根模板

把泄露量统一写成 `已知 + x`，再决定 `beta` 与 `X`。模板如下，只改前两行：

```python
# sage
n, e, c = Integer(n), Integer(e), Integer(c)
known, kbits = Integer(m_high), 64     # 已左移到正确位权 / 未知位数
PR.<x> = PolynomialRing(Zmod(n))
roots = ((known + x)^e - c).small_roots(X=2^kbits, beta=1.0, epsilon=0.02)
if roots:
    print(bytes.fromhex(hex(known + int(roots[0]))[2:]).decode(errors="replace"))
```

`epsilon` 控制格维度：默认值常常维度不够，`0.05` 稳但慢，`0.01` 快但可能失败。失败先调小 `epsilon`（放宽），仍失败再怀疑 `X` 给大了。

### Step 5：交互 oracle

先用一条合法密文测通连接与返回格式，再写攻击循环。每条查询都要记录，方便回放：

```python
from pwn import remote
io = remote("host", 1337)
def oracle(ct):
    io.sendlineafter(b"> ", hex(ct).encode())
    return b"True" in io.recvline()        # 判据按题面改

m = parity_oracle_decrypt(n, e, c, oracle)
```

超时与限速要处理：本地先跑小规模验证分支方向，再上远程；远程每步加 `sleep` 或复用连接，避免被断开后前功尽弃。

### Step 6：验证与解码

任何恢复出的 `m` 都要回代验证，再转字节：

```python
from Crypto.Util.number import long_to_bytes
assert pow(m, e, n) == c, "解不对，回到 Step 3 检查因子"
print(repr(long_to_bytes(m)))
```

明文可能被填充过（前导零、固定头部、`\x00` 分隔），`long_to_bytes` 会丢掉前导零，重新拼装时按题目格式补；flag 一般能用正则 `[A-Za-z0-9_]+{[^}]+}` 直接抓出来。

## 常见变体与绕过

- **单素数 / 完全幂**：`n` 是素数时 `phi = n-1`；`n = p^2` 或 `p^k` 时先 `iroot` 再 `phi = p^(k-1)*(p-1)`。
- **素数复用**：同一 `p` 出现在多个模数里，批量 GCD 一击必中，比任何分解算法都快。
- **`p-1` 光滑**：Pollard `p-1` 可用；Sage 里 `factor(n)` 会自动尝试，也可显式 `ecm.factor`。
- **不平衡因子**：`p` 只有 200 bit、`q` 有 1000 bit 时，ECM 比 GNFS 快得多。
- **`e` 与 `phi` 不互素**：`g = gcd(e, phi) > 1` 时 `d` 不存在；先求 `m^g`，再对 `m^g` 开 `g` 次根（`g` 小）或走小根。
- **CRT 故障注入**：两次解密结果一次错一次对时，`gcd(m_wrong^e - c, n)` 直接给出因子，这是 Bellcore 攻击的 CTF 版。
- **重加密 / 乘法同态**：拿到 `E(m*k)` 与 `E(m)` 后相乘可得 `E(m^2*k)`，配合 oracle 做 blinding。
- **e=3 无填充签名伪造**：验签只比较“开三次方后的前缀”时，可构造 `sig^3` 满足前缀的签名（Bleichenbacher 式 lax 解析问题），CTF 里常简化为直接对目标值取整开方。

## 工具与脚本模板

```bash
# 一键尝试常见攻击（先跑它，命中率不低）
python3 RsaCtfTool.py --publickey pub.pem --private
python3 RsaCtfTool.py -n <n> -e <e> --uncipher <c>
# 分解
yafu "factor(<n>)" && sage -c "print(factor(<n>))"
curl "http://factordb.com/api?query=<n>"
# Wiener / Boneh-Durfee
python3 -c "import owiener; print(owiener.attack(e, n))"
git clone https://github.com/mimoo/RSA-and-LLL-attacks && sage boneh_durfee.sage
```

常用常量：`gmpy2.iroot`（整数开根）、`Crypto.Util.number.inverse/long_to_bytes`、`sympy.ntheory.modular.crt`、`sage.all` 的 `small_roots` 与 `factor`。写脚本时把 `n/e/c` 与所有 hint 集中放在文件头，方便改参数重跑。

解题骨架（把各分支串起来）：

```python
from Crypto.Util.number import long_to_bytes, inverse

def solve(n, e, c, factors):
    for p, q in factors:                           # factors 来自任一分解分支
        m = pow(c, inverse(e, (p - 1) * (q - 1)), n)
        if pow(m, e, n) == c: return long_to_bytes(m)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| 解出的明文是乱码 | 明文分块或带填充 | 按题目块大小切分，逐块转字节 |
| `pow(m,e,n) != c` | 因子错 / `d` 用了错的模 | 检查 `p*q==n`，改用 `lambda` 重算 `d` |
| `long_to_bytes` 少前导零 | 整数丢前导 `\x00` | 按已知长度 `zfill` 补齐 |
| Coppersmith 返回空 | `X` 过大或 `beta` 设错 | 降 `X`、核对因子大小、调 `epsilon` |
| 连分数跑完没结果 | `d` 超过 `N^0.25/3` | 换 Boneh-Durfee 或找别的泄露 |
| oracle 攻击结果偏移 | 分支方向反了 | 用一个已知明文校准，交换 `lo/hi` 更新 |

验证顺序：`p*q==n` → `pow(m,e,n)==c` → 字节串可打印 → flag 正则匹配。四步全过再提交；任何一步失败都说明前面的假设有问题，不要靠“改一位试试”蒙。

## 进阶方向

- 格方法与部分密钥暴露（Boneh-Durfee 变体、已知 `d` 高位、多变量小根、模 `2^L` 的 Coppersmith）见 `knowledge/lattice-crypto.md`，本文只给调用方式。
- 对称密码的填充 oracle、模式误用见 `knowledge/crypto-block-ciphers.md`；两者共享“oracle 二分/区间收缩”的思路。
- 签名侧攻击（PKCS#1 v1.5 验签、哈希碰撞、盲签名）与 RSA 加密侧高度同源，遇到验签代码要一起读。
- 参数生成缺陷（共用素数、弱随机源、结构化素数）通常要结合 PRNG 分析与批量统计，单题单脚本很难覆盖。
- 练习路径：CryptoHack 的 RSA 专题按 Starter → Primes → Public exponent → Padding → Signatures 递进，做完一轮基本覆盖本文所有分支。

## 参考来源

- [Twenty Years of Attacks on the RSA Cryptosystem (Boneh)](https://www.ams.org/notices/199902/boneh.pdf) — 访问于 2026-11-28
- [CryptoHack RSA Challenges](https://cryptohack.org/challenges/rsa/) — 访问于 2026-11-28
- [CryptoHack Public-Key Cryptography Course](https://cryptohack.org/courses/public-key/) — 访问于 2026-11-28
- [SageMath: small_roots for polynomials over Z/nZ](https://doc.sagemath.org/html/en/reference/polynomial_rings/sage/rings/polynomial/polynomial_modn_dense_ntl.html) — 访问于 2026-11-28
- [mimoo/RSA-and-LLL-attacks (Boneh-Durfee 实现)](https://github.com/mimoo/RSA-and-LLL-attacks/) — 访问于 2026-11-28
- [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) — 访问于 2026-11-28
- [RFC 8017: PKCS #1 v2.2](https://datatracker.ietf.org/doc/html/rfc8017) — 访问于 2026-11-28
- [Wiener's attack (Wikipedia)](https://en.wikipedia.org/wiki/Wiener%27s_attack) — 访问于 2026-11-28
- [Coppersmith's attack (Wikipedia)](https://en.wikipedia.org/wiki/Coppersmith%27s_attack) — 访问于 2026-11-28
