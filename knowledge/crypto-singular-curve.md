---
title: "CTF Crypto - 奇异椭圆曲线与异常曲线"
categories: ["crypto"]
topics:
  - "判别式与奇异点判定"
  - "节点与尖点的乘法群/加法群同构"
  - "异常曲线与 Smart 攻击"
  - "Frobenius trace 与曲线阶计算"
  - "超奇异判据与嵌入度前奏"
  - "曲线参数校验缺失"
signals:
  - "Sage 中 E.discriminant() 返回 0 或 E.is_singular() 为 True"
  - "E.order() 恰好等于基域大小 p（#E(Fp) = p，trace = 1）"
  - "题目给出 p, a, b 与 G、P 坐标，但从不给出曲线阶 n"
  - "4*a^3 + 27*b^2 在模 p 下等于 0"
  - "点满足 y^2 = x^3 + a*x + b 但 3*x^2 + a 与 2*y 同时为 0"
  - "加密脚本从输入读取 a、b，没有断言曲线阶为素数"
  - "E.order() 分解出若干小因子，子群上 discrete_log 秒解"
  - "Sage 抛 ArithmeticError: invariants define a singular curve"
load_when: "目标给出短 Weierstrass 参数却未校验曲线阶与判别式，或 Sage 报曲线奇异、order 等于 p 时加载本文"
---

# CTF Crypto - 奇异椭圆曲线与异常曲线

> **适用版本**：SageMath 9.0–10.4（EllipticCurve / lift_x / Qp 接口）、Python 3.8+、PARI/GP 2.15+、OpenSSL 3.0+（默认执行显式参数校验）
> **最后更新**：2026-12-13
> **覆盖**：判别式与奇异点、节点/尖点群同构、异常曲线 Smart 攻击、trace 与阶计算、超奇异判据、参数校验缺失
> **参考**：Silverman《The Arithmetic of Elliptic Curves》、SEC 1 v2、SafeCurves、SageMath 参考手册、RFC 6090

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

**判据（看到 X 说明 Y）**

1. 看到 `E.discriminant() == 0` 说明曲线在基域上奇异，群律在奇点处退化，但**非奇异点集仍是群**，题目照样能定义「点乘」。
2. 看到 `4*a**3 + 27*b**2 % p == 0` 且 `a, b` 是非零小整数，说明出题人显式构造了奇异曲线（最常见的是把 `a = -3*b` 之类的恒等式凑出来）。
3. 看到 `E.order() == p`，说明 Frobenius trace `t = p + 1 - #E = 1`，这是**异常曲线（anomalous curve）**，Smart 攻击一步到位。
4. 看到 `E.trace_of_frobenius() == 0`（`p > 3` 时等价于 `#E = p + 1`），说明曲线超奇异，配对攻击把 DLP 降到 `F_{p^k}`，转 crypto-mov-attack。
5. 看到题目只给 `(p, a, b, G, P)` 而不给 `n = ord(G)`，说明作者依赖「阶是素数」这一未验证假设，十有八九 `ord(G)` 含小因子。
6. 看到奇异点坐标满足 `3*x0^2 + a ≡ 0` 与 `2*y0 ≡ 0 (mod p)` 同时成立，说明 `y0 = 0`、`x0` 是 `x^3 + a*x + b` 的重根 —— `p > 3` 时必然如此。
7. 看到 `a == 0 and b == 0`（即 `y^2 = x^3`），说明是**尖点**，群同构于 `(F_p, +)`，私钥只是一个模 `p` 的除法。
8. 看到 `E.abelian_group()` 返回 `Z/nZ + Z/mZ` 且 `m | n`，说明群不循环；`ord(G)` 可能远小于 `#E`，直接拿 `#E` 当模数会错。
9. 看到曲线参数来自文件/输入（`a = int(open(...).read())`），说明可以注入 `b` 破坏判别式 —— 参数校验缺失类题目的入口。
10. 看到 `discrete_log` 在原始曲线上跑几分钟不动、但 `E.order()` 分解后全是 20 位以内素数，说明其实是 Pohlig–Hellman 场景，别误判成奇异。

**决策（看到 X → 下一步做什么）**

- `discriminant == 0` → 先求重根，区分节点（二重根）与尖点（三重根），再选同构映射，见核心知识点第二、三节。
- `E.order() == p` → 立刻写 Smart 攻击，不要试图分解阶，`p` 是素数时 `#E` 本身就是素数。
- `trace == 0` → 算 `k = ord_n(p)`，`k ≤ 6` 就用 MOV，否则回头查 `E.order()` 是否真有很小的素因子。
- 曲线在 `F_p` 上正则但题目把点升到 `F_{p^2}` → 计算点所在域的阶，嵌入度按扩域算。
- 只给了 `x` 坐标（Montgomery/x-only 接口）→ 先恢复两个候选 `y`，两条分支都跑一遍，用最终验证式筛掉错的。
- `E.order()` 未知且 `p` 有 160 位以上 → 用 `E.order()`（Sage 走 SEA）算出阶，再判断属于哪类曲线，不要盲目 BSGS。
- 服务器对超界点返回报错、对合法点返回结果 → 这不是奇异曲线题，转小群/无效曲线（crypto-small-subgroup）。

**补测清单（按序执行，命中即止）**

1. `E.discriminant() == 0`？命中 → 走奇异曲线路线。
2. `E.order() == p`？命中 → 走 Smart 攻击。
3. `E.trace_of_frobenius() == 0`？命中 → 走 MOV 配对。
4. `E.order().factor()` 是否含 `≤ 2^40` 的因子？命中 → 走 Pohlig–Hellman + CRT。
5. `E.abelian_group()` 是否非循环、`ord(G) < #E`？命中 → 先把 `G` 的阶算出来当作模数。
6. 以上全部落空 → 曲线是普通的素数阶曲线，回到本题的泄漏点（nonce、部分比特、实现缺陷）。

## 核心知识点

### 判别式与奇异点

- 短 Weierstrass `y^2 = x^3 + a*x + b`（要求 `p > 3`）的判别式是 `Δ = -16*(4*a^3 + 27*b^2)`；`Δ = 0` 当且仅当曲线奇异，实战里直接判 `(4*a^3 + 27*b^2) % p == 0`。
- 奇异点 `(x0, y0)` 是满足 `f = y^2 - x^3 - a*x - b`、`∂f/∂x = -(3x^2 + a)`、`∂f/∂y = 2y` 同时为 0 的点。
- `p > 3` 时 `2*y0 ≡ 0` 强制 `y0 = 0`，于是 `x0` 必是 `x^3 + a*x + b` 的**重根**；用 `gcd(x^3 + a*x + b, 3*x^2 + a)` 的次数即可判定。
- 二重根 + 单根 = 节点（node）；三重根 = 尖点（cusp）。短 Weierstrass 的 `x^2` 系数恒为 0，所以三重根只能是 `x0 = 0`，即 `a = b = 0`。
- `a = b = 0` 时曲线是 `y^2 = x^3`，奇点 `(0,0)`，此时 `Δ = 0` 且 `E.is_singular()` 为真；Sage 里对这类曲线调用 `E.order()` 会走通用计数，一般直接给 `p`。
- 判别式在整数上非零、模 `p` 后为零是最常见的「看起来正常」的陷阱：`a, b` 都是小整数时，`4*a^3 + 27*b^2` 恰好等于 `p` 或其倍数。
- 长 Weierstrass 形式 `y^2 + a1*x*y + a3*y = x^3 + a2*x^2 + a4*x + a6` 的判别式必须用 `E.discriminant()` 算，只对 `(a, b)` 判会漏；Sage 的 `E.a_invariants()` 返回 `(a1, a2, a3, a4, a6)`。
- `p = 2, 3` 时短形式不适用，必须换长形式或直接枚举点集（`p` 小时可行）。
- 奇异曲线上，`E_ns`（去掉奇点的非奇异点集合）在「弦切法」下构成交换群，但恒等元不是无穷远点而是奇点方向，Sage 的 `E(0)` 语义会变。
- 出题人通常不会把 `G` 取在奇点上（那样群律失效），但校验输入时仍要排除 `P == singular_point`。

```python
p, a, b = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff, -3, 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
E = EllipticCurve(GF(p), [a, b])
print(E.discriminant() == 0, E.is_singular())   # (False, False) 才是正常曲线
print(E.order() == p)                            # True 即异常曲线
print(E.trace_of_frobenius())                     # 1 <=> #E = p
print(E.order().factor()[:4])
```

### 节点（nodal）：同构到乘法群

- 节点曲线的形状是 `y^2 = (x - x0)^2 * (x + 2*x0)`：重根 `x0` 与单根 `-2*x0`，因为短形式 `x^2` 系数为 0 强制两根之和为 0。
- 平移 `u = x - x0` 后得 `y^2 = u^2 * (u + β)`，其中 `β = 3*x0`（也可写成 `β = -a - 3*x0^2` 的等价式，实算时用 `β = 3*x0` 最省事）。
- 令 `s^2 = β`：若 `β` 是 `F_p` 的二次剩余（**split node**），映射 `t = (y + s*u)/(y - s*u)` 把 `E_ns(F_p)` 同构到 `F_p^*`（阶 `p - 1`）。
- 若 `β` 非二次剩余（**non-split node**），`s` 落在 `F_{p^2}`，同一个 `t` 落到 `F_{p^2}^*` 中范数为 1 的子群，阶为 `p + 1`。
- 关键结论：**奇异曲线上的 ECDLP 退化成有限域乘法群的 DLP**，`p - 1` 或 `p + 1` 一光滑就直接解。
- `t` 的取法不唯一：用 `(y - s*u)/(y + s*u)` 得到的是逆元，解出的 `k` 取相反数模 `ord`；实战两种都试，用 `k*G == P` 校验。
- `y = s*u` 的点（即 `t` 的分母为零）对应奇点方向/无穷远，遇到直接换点。
- 节点情形下 `ord` 不是曲线阶而是 `p - 1`（split）或 `p + 1`（non-split），这是最容易搞错的常量。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 节点 split | `Δ=0` 且 `GF(p)(3*x0).is_square()` 为真 | 映射到 `F_p^*`，对 `p-1` 分解后解 DLP |
| 节点 non-split | `Δ=0` 且 `3*x0` 非二次剩余 | 在 `GF(p^2)` 中取 `s`，落到阶 `p+1` 的范 1 子群 |
| 尖点 | `a == 0 and b == 0` | `(x,y) ↦ x/y` 同构到 `(F_p, +)`，`k = (x_P/y_P) / (x_G/y_G)` |
| 异常 | `E.order() == p`（trace 1） | 提升到 `Q_p` 做 Smart 攻击 |
| 超奇异 | `trace_of_frobenius() == 0` | 转 MOV 配对攻击 |
| 阶光滑 | `E.order().factor()` 全为小素数 | Pohlig–Hellman + CRT，不必碰几何 |

```python
R = GF(p)
x0 = <x^3 + a*x + b 的重根>
s  = R(3 * x0).sqrt()          # 无解 -> non-split，改在 GF(p^2) 取根
def to_mul(P):
    x, y = P.xy()
    u = x - x0
    return (y + s * u) / (y - s * u)   # 落在 R^* 或 GF(p^2) 的范 1 子群
k = discrete_log(to_mul(P), to_mul(G), ord=p - 1)
```

### 尖点（cuspidal）：同构到加法群

- 短 Weierstrass 下尖点只能是 `a = b = 0`，曲线 `y^2 = x^3`，奇点 `(0,0)`，判别式 `Δ = 0`。
- 映射 `(x, y) ↦ x / y` 是 `E_ns(F_p)` 到 `(F_p, +)` 的同构；逆映射 `t ↦ (t^{-2}, t^{-3})`（`t = 0` 对应无穷远）。
- 于是 `P = k*G` 变成一次除法：`k ≡ (x_P / y_P) * (y_G / x_G) (mod p)`，**完全没有离散对数**。
- 若题目给的曲线经过平移/缩放才变成 `y^2 = x^3`，先做变量替换再套公式；变换是 `x = X + x0, y = Y` 的平移。
- 尖点曲线在 `p` 很小时也可能以「`a = 0`、`b = 0` 但基域是 `F_{p^2}`」的形式出现，此时公式在扩域里同样成立（用扩域除法）。
- 尖点群阶是 `p`（`F_p` 情形），不是 `p - 1`；`p` 是素数时它就是素数阶群，但**结构是循环加法群**，DLP 平凡。
- 验证式：`k*G == P` 必须成立；若只差一个符号，检查是否把 `x/y` 写成了 `y/x`。

### 异常曲线与 Smart 攻击

- 异常曲线：`#E(F_p) = p`，等价于 Frobenius trace `t = 1`（因为 `#E = p + 1 - t`）。
- Smart 攻击的思路：把 `E` 提升到 `Q_p` 上（保持 `a, b` 不变，必要时加 `p` 的扰动修正），在 `p`-进域里 `p * P̃` 落在形式群的核里，用形式群对数 `log` 把点乘法变成加法。
- 关键公式：对 `p * P̃ = (x, y)`，取 `φ(P) = -x / y`（形式群参数的一阶项），则 `φ(k*P) ≡ k * φ(P) (mod p)`，于是 `k = φ(Q) / φ(P) mod p`。
- 提升的坑：`E` 在 `Q_p` 上可能奇异（判别式被 `p` 整除），需要把 `a, b` 加 `p` 的随机倍数扰动，`Eqp = EllipticCurve(Qp(p, 2), [ZZ(t) + randint(0,p)*p for t in E.a_invariants()])` 是标准写法。
- 精度：`Qp(p, 2)` 通常够用，求 `p * P̃` 后 `x, y` 的 `p`-进赋值必须 ≥ 1；不够就把精度提到 3 并重试。
- 提升后必须校验「`P̃` 模 `p` 还原成 `P`」：`lift_x` 会给两个 `y` 候选，用 `GF(p)(y_candidate) == P.xy()[1]` 筛。
- `p` 很大（256 位）时 Sage 的 `Qp` 运算会慢但可接受；先用 `ZZ` 化系数，避免有理数爆炸。
- 与「`#E = p` 但 `p` 非素数」的情形区分：基域不是域时整个理论失效，先确认 `is_prime(p)`。
- 如果 `Q` 不在由 `P` 生成的子群里（`ord(Q) != ord(P)`），Smart 给出的 `k` 只对 `P` 的分量有意义，先算 `G.gcd` 或用 `P.order()` 归一。

### 阶与 trace：Schoof、SEA 与直接计数

- `E.order()` 在 Sage 中对大 `p` 走 SEA（Schoof–Elkies–Atkin），`p` 到 256 位也能在秒级给出；手写 Schoof 只在教学场景需要。
- `E.trace_of_frobenius()` 返回 `t = p + 1 - #E`；`t = 1` 是异常，`t = 0` 是超奇异（`p > 3`），`|t| ≤ 2*sqrt(p)`（Hasse 界）。
- `E.abelian_group()` 给出 `(Z/n1) × ... × (Z/nk)`，`n1 | n2 | ...`；判定群是否循环比只看 `#E` 更可靠。
- `p` 很小（< 2^40）时直接枚举点或用 `E.order()` 的暴力分支，别浪费时间写 SEA。
- `p` 是 64 位以内且需要多次询问时，预计算 `E.order().factor()` 缓存起来，省掉重复 SEA。
- `ord(G)` 未必等于 `#E`：先 `n = G.order()`，若 `n` 不是素数，用 `n = n // gcd(n, ...)` 或 Sage 的 `factor` 拆开。
- 判断 `Q` 是否在 `<G>` 里：`Q in E` 只保证在曲线上，`Q.order() % G.order() == 0` 才说明有可能。
- `#E` 与 `p` 只差 1 是异常曲线的特征；`#E = p + 1` 是超奇异的特征；两者只差 2，别看错符号。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（判别式、群同构、Smart 与 MOV 是否仍成立）｜L2 实现/库层（SageMath、PARI/GP 对奇异曲线的构造与拒绝行为）｜L3 工具/环境层（真实协议栈只认 named curve、离线靶机的 Sage 版本）｜L4 题型/出题层（还给不给 `(p,a,b,G,Q)`、参数是否从输入注入）；越靠 L1 越稳定，L3 一变整条路径就没有入口。
- **L1｜判别式与奇异点判定**：仍然成立。`(4*a^3 + 27*b^2) % p == 0` 是纯代数判据，Sage 10.7（2025-08）的 `E.discriminant()` 仍返回 `-16(4a^3+27b^2)`；`p > 3` 时 `2*y0 ≡ 0` 强制 `y0 = 0`，用 `gcd(x^3+a*x+b, 3*x^2+a)` 的次数就能分节点与尖点。
- **L2｜SageMath 拒绝构造奇异曲线**：窗口收窄。9.x 起 `EllipticCurve(GF(p), [a, b])` 遇到 `Δ = 0` 会直接抛 `ArithmeticError: invariants define a singular curve`，本文“先建对象再问 discriminant”的顺序跑不通；改成先在整数层面取模判定，再手写弦切法，以本地 Sage 版本实测为准。
- **L1｜节点与尖点的群同构**：仍然成立。split node 同构到 `F_p^*`（阶 `p-1`）、non-split 落到范数为 1 的子群（阶 `p+1`）、尖点同构到 `(F_p, +)`，这三条是经典结论；实战判据只看 `β = 3*x0` 是否二次剩余，`t = (y+s*u)/(y-s*u)` 取反号只影响 `k` 的符号。
- **L1｜异常曲线与 Smart 攻击**：仍然成立。`#E = p`（即 trace = 1）时用 p-adic 椭圆对数把 ECDLP 降到多项式时间，2023 年后仍是国赛与强网杯的固定考点；判据只有一条 `E.order() == p`，命中就直接写提升，不要试图分解 `p`。
- **L1｜超奇异判据与 MOV 归约**：条件可用。trace = 0（`p > 3` 时等价 `#E = p+1`）只是必要条件，能不能打要看嵌入度 `k = ord_n(p)` 是否不超过 6；`k` 一大配对域 `F_{p^k}` 就算不动，这条要按 `k` 实测再决定，不能看到超奇异就上配对。
- **L2｜SageMath 10.7（2025-08）的求阶路径**：仍然成立。`E.order()` 仍走 SEA（底层 PARI/GP 2.15+），128–256 位素域在秒级；`E.trace_of_frobenius()` 与 `E.abelian_group()` 接口未变，本文补测清单六条可以原样照跑，只是 10.x 默认 Python 3.11+，整除与打印要按 3.x 写。
- **L2｜PARI/GP 对奇异曲线的拒绝**：条件可用。`ellinit` 允许奇异参数但会给出警告，`ellorder`/`elllog` 这类函数直接算不出结果，所以别指望用 GP 兜底问“奇异曲线的阶”；`p-1`、`p+1`、`p` 这三个常量必须按节点类型自己推。
- **L3｜OpenSSL 3.x 的曲线参数来源**：已失效。真实协议栈只用 named curve，RFC 8446 的 TLS 1.3 只接受 named group，显式参数 `(p, a, b)` 在握手层没有位置；所以“给一组奇异参数让你解 ECDLP”只存在于自实现服务，在 openssl 侧找不到入口。
- **L3｜离线靶机的 Sage 版本窗口**：条件可用。Sage 10.x 各小版本对 `Qp` 精度默认值与 `lift_x` 返回值类型有过调整，Smart 攻击里 `Qp(p, prec)` 的精度给低了会解出错误 `k`；脚本里显式传精度，并在开头 `print(version())` 留痕。
- **L4｜参数校验缺失题型**：仍然成立。2019–2022 多是“给 `(p,a,b,G,Q)` 让推曲线类型”，2023 年后更常见“`a`、`b` 从 stdin 读入、只断言结果在曲线上”，本文识别清单里“参数注入破坏判别式”那一条直接变成主路径。
- **验证**：先 `sage -c "print(version())"` 对齐版本，再把题面参数代入 `(4*a^3+27*b^2) % p`、`E.order() == p`、`E.trace_of_frobenius()` 三个式子各跑一次，三个输出分别指向节点同构、Smart 或 MOV；任一步抛 singular 异常，就改手写点运算，不要在 Sage 里硬构造。

## 攻击链与解题流程

### Step 1：拿到曲线并判奇异

**目的**：在动手算 DLP 之前，先确定曲线属于「奇异 / 异常 / 超奇异 / 普通」哪一类，避免用错工具浪费时间。
**命令**：

```python
p, a, b = ...
E = EllipticCurve(GF(p), [a, b])
print(is_prime(p), E.discriminant() == 0, E.is_singular())
print(E.order(), E.order() == p, E.trace_of_frobenius())
```

**失败分支**：`is_prime(p)` 为假 → 基域不是域，整个 ECC 模型失效，改走 `Z/nZ` 上的合数模攻击（把 `n` 分解后对每个素因子分别建模，或直接用 `gcd` 信息）。`E.discriminant()` 报 `ArithmeticError` → 参数不是合法的长/短 Weierstrass，检查是不是 Montgomery/Edwards 形式，先用 `EllipticCurve_from_cubic` 或双有理映射转过来。

### Step 2：求重根并区分节点/尖点

**目的**：奇异曲线必须先知道奇点类型，节点和尖点的同构目标完全不同（乘法群 vs 加法群）。
**命令**：

```python
R = GF(p); Px = R['x'].gen()
f = Px**3 + a*Px + b
print(f.gcd(3*Px**2 + a))      # 次数 1 -> 节点；次数 2 -> 尖点（短形式下退化）
print(f.roots())                # 直接看重根
```

**失败分支**：`f.roots()` 在 `F_p` 上无解但 `f` 与导数不互素 → 重根落在 `F_{p^2}`，节点是 non-split 或基域取错；换 `E.change_ring(GF(p**2))` 再求根，映射目标改成 `F_{p^2}` 的范 1 子群。`gcd` 次数为 0 但 `discriminant == 0` → 参数是长 Weierstrass，改用 `E.division_polynomial(2)` 的根。

### Step 3：按类型选同构并解 DLP

**目的**：把曲线上的 `k` 转成有限域/整数上的简单方程。
**命令**：

```python
  # 尖点
k = (ZZ(P[0]) / ZZ(P[1])) * (ZZ(G[1]) / ZZ(G[0])) % p
  # 节点 split
s = R(3 * x0).sqrt(); k = discrete_log(to_mul(P), to_mul(G), ord=p - 1)
  # 异常
k = smart_attack(G, P, p)
```

**失败分支**：`discrete_log` 在 `p - 1` 上卡住 → `p - 1` 不光滑，改用 `F_{p^2}` 的 `p + 1` 分支（non-split）或先做部分 Pohlig–Hellman 拿小因子。`s = R(3*x0).sqrt()` 抛 `ValueError` → 确认是 non-split，转 `GF(p**2)`。Smart 返回的 `k` 不满足 `k*G == P` → 提升点选错 `y` 候选，或精度不够。

### Step 4：交叉验证

**目的**：奇异/异常曲线的公式都带一个「符号或分支」的自由度，必须用独立路径确认。
**命令**：

```python
assert k * G == P
  # 第二条独立路线：小 p 时用 BSGS / 暴力
assert k == discrete_log_bsgs(P, G, ord=G.order())
```

**失败分支**：`k*G != P` 但 `(k+ord)*G == P` → 把结果模 `ord` 归一。两次结果差一个负号 → 映射取反了，用 `-k % ord`。两条路线在小 `p` 上不一致 → 说明 Step 1 的曲线分类错了，回退重判。

### Step 5：把 `k` 转成明文/flag

**目的**：题目通常把 flag 编码进私钥或点坐标，最后的解码方式决定答案形态。
**命令**：

```python
from Crypto.Util.number import long_to_bytes
print(long_to_bytes(int(k)))
print(bytes.fromhex(hex(int(P[0]))[2:]))
```

**失败分支**：`long_to_bytes` 出来是乱码 → 检查 `k` 是否要按小端解释，或 flag 被异或/哈希过（试 `sha256(long_to_bytes(k))`、`md5`）。明文长度对不上 → 私钥可能是 `k` 的某个字节切片，按题目给的位宽截断。

## 常见变体与绕过

- **节点 non-split**：`3*x0` 不是二次剩余，同构目标变成 `F_{p^2}` 中范 1 子群；判据是 `GF(p)(3*x0).is_square()` 返回 `False`，且 `p + 1` 光滑时秒解。
- **尖点伪装**：曲线写成 `y^2 = x^3 + a*x + b` 且 `a = b = 0`；判据是 `E.a_invariants() == (0,0,0,0,0)`，`k` 直接是一次除法。
- **奇异但基域扩到 `F_{p^2}`**：`Δ` 在 `F_p` 为 0、在 `F_{p^2}` 非 0；判据是 `E.change_ring(GF(p**2)).is_singular()` 返回 `False`，此时按普通曲线处理。
- **异常曲线 + 压缩点**：只给 `x` 坐标；判据是输入长度等于 `ceil(bits(p)/8)` 且无 `y`，先解 `y^2 = x^3 + a*x + b` 得两个候选，两条都跑 Smart。
- **异常曲线 + `p` 大但精度不足**：`Qp(p, 2)` 下 `p * P̃` 的 `y` 赋值不够；判据是 `phi` 分母含 `p` 因子导致 `ZeroDivisionError`，把精度提到 `Qp(p, 3)` 或 `4`。
- **`#E = p` 但基域是 `F_{p^n}`**：`n > 1` 时 `#E = p^n` 才是异常；判据是 `E.base_field().degree() > 1`，Smart 公式里的 `p` 要换成 `p^n`。
- **`trace = 1` 被误算成 `trace = 0`**：`#E = p + 1 - t`，`t = 1` 与 `t = 0` 只差 1；判据是 `E.order() - p` 的符号，`0` 是异常、`1` 是超奇异。
- **群不循环**：`E.abelian_group()` 返回两个因子；判据是 `E.order() != G.order()`，此时模数必须用 `G.order()`。
- **参数注入（非数学漏洞）**：`a, b` 可控时把曲线变成奇异曲线；判据是输入能改到判别式为 0，直接套本文路线，等价于 CVE-2020-0601 那类「显式参数未校验」的现实版本。
- **`p` 是合数**：`is_prime(p)` 为假，`GF(p)` 直接报错；判据是构造环 `Zmod(p)` 后出现零因子，改走「对每个素因子分解 + CRT」或 `gcd` 泄漏路线。

## 工具与脚本模板

1. `E.discriminant()` / `E.is_singular()`：最快判奇异，`0`/`True` 即命中。
2. `E.order()`：Sage 内部走 SEA，256 位 `p` 秒级；结果直接与 `p` 比较判异常。
3. `E.trace_of_frobenius()`：拿 `t`，`1` = 异常、`0` = 超奇异。
4. `E.abelian_group()`：看群结构，判断 `ord(G)` 是否等于 `#E`。
5. `E.division_polynomial(2).roots()`：长 Weierstrass 下找 2-挠点/奇异点的替代手段。
6. `E.lift_x(x, all=True)`：给 `x` 求 `y` 候选，异常曲线恢复点用。
7. `Qp(p, 2)` + `EllipticCurve(Qp, ...)`：Smart 攻击的提升域，精度 2–4。
8. `discrete_log(a, g, ord=n)`：Sage 通用 DLP，`n` 光滑时走 Pohlig–Hellman。
9. `GF(p)(v).sqrt()`：判二次剩余并取根，节点 split/non-split 分流用。
10. `factor(E.order())` / FactorDB：看阶是否光滑，决定 PH 还是几何攻击。
11. `pari/gp`：`ellinit([a,b],p)`、`ellcard(E)`、`ellorder(E,P)`，交叉验证 Sage 的阶。
12. `jvdsn/crypto-attacks`：现成的 `smart_attack`、奇异曲线与 MOV 实现，可直接对照。
13. `openssl ecparam -param_enc explicit -check`：检查现实实现是否接受显式参数（对应 CVE-2020-0601 类问题）。

```python
  # smart_attack.py —— 依赖: sage 9.0+
  # 适用: #E(F_p) == p（trace = 1）的异常曲线
from random import randint

def smart_attack(P, Q, p):
    E = P.curve()
    # 提升到 Q_p，随机扰动系数避免判别式被 p 整除导致提升奇异
    Eqp = EllipticCurve(Qp(p, 3), [ZZ(t) + randint(0, p) * p for t in E.a_invariants()])

    def lift(point):
        cands = Eqp.lift_x(ZZ(point.xy()[0]), all=True)
        for c in cands:
            if GF(p)(c.xy()[1]) == point.xy()[1]:
                return c
        raise ValueError("lift failed: 提高 Qp 精度后重试")

    pP, pQ = p * lift(P), p * lift(Q)
    xP, yP = pP.xy()
    xQ, yQ = pQ.xy()
    phiP, phiQ = -xP / yP, -xQ / yQ      # 形式群参数的一阶项
    return ZZ(phiQ / phiP) % p

if __name__ == "__main__":
    E = EllipticCurve(GF(p), [a, b])
    assert E.order() == p
    k = smart_attack(G, P, p)
    assert k * G == P
    print(k)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `E.discriminant()` 非 0 但手算 `4a^3+27b^2` 为 0 | 曲线是长 Weierstrass 或 `a, b` 不是短形式参数 | 用 `E.a_invariants()` 重新取参，别用文件里的原始 `a, b` |
| `E.order()` 报错 `singular curve` | Sage 拒绝给奇异曲线计数 | 手工算：节点用 `p-1`/`p+1`，尖点用 `p` |
| Smart 攻击 `phi` 分母为 0 | 提升点的 `y` 候选选错，或精度不够 | 逐候选校验 `GF(p)(y) == P.xy()[1]`，精度提到 3–4 |
| `k*G != P` 但 `k` 看着合理 | 同构映射取反 / 模数用了 `#E` 而非 `ord(G)` | 试 `-k % ord`；模数统一用 `G.order()` |
| non-split 节点在 `F_p` 里 `sqrt` 失败 | `3*x0` 非二次剩余 | 换 `GF(p**2)`，用 `(y + s*u)/(y - s*u)` 的范 1 子群 |
| 时间全花在 `discrete_log` 上 | 误把普通素数阶曲线当异常曲线 | 先跑补测清单，`E.order() == p` 是硬门槛 |
| `p` 不是素数却用 `GF(p)` | PyCryptodome/Sage 对合数模行为不一致 | `is_prime(p)` 先判；合数模走 CRT 分解 |
| 尖点公式结果差 `p` 倍 | `x/y` 与 `y/x` 写反 | 用 `k*G == P` 反查，或两式都试 |

验证：

1. 奇异点判定必须同时满足「判别式为 0」和「`3*x0^2 + a ≡ 0` 且 `2*y0 ≡ 0`」才算真奇异，只满足判别式说明参数取错。
2. 节点映射后必须验证 `to_mul(P) ** ord == 1`（`ord` 取 `p-1` 或 `p+1`），否则域/阶选错。
3. 尖点路线必须满足 `k * G == P`，且 `k` 在 `[0, p)` 内，两个条件同时成立才算成功。
4. Smart 攻击必须在小 `p`（如 40 位）的已知 `k` 上自测通过，再上真题。
5. `E.order()` 与 pari 的 `ellcard` 结果一致，才可信 SEA 的输出。
6. 最终 `k` 能解出可读 ASCII 或与题目给的哈希对得上，才算真正解完。

## 进阶方向

1. 形式群对数的二阶项：推导 `φ(P) = -x/y` 的下一项修正，解释为什么 `p * P̃` 只保留一阶项就够，以及精度不足时误差如何进入 `k`。
2. 超奇异 + 异常的组合判定：构造一条 `p` 进制域上的曲线，使 `#E = p^n` 且 `n > 1`，验证 Smart 公式里把 `p` 换成 `p^n` 是否仍然成立。
3. 显式参数注入的现实复现：用 OpenSSL 3.x 加载一组自定义曲线参数，验证它是否执行 `EC_GROUP_check`，对应 CVE-2020-0601 的校验缺失模式。
4. 未知阶曲线的攻击：只给 `p` 和点、不给 `a, b` 时，如何用 `Pollard rho` + 局部 `#E` 估计反推群阶，写一个能在 64 位 `p` 上跑的脚本。
5. 奇异曲线的 `F_{p^2}` 同构：把 non-split 节点的映射与 `F_{p^2}` 的范映射对齐，验证两种写法给出同一个 `k`。
6. Schoof 的最小实现：用 `E.division_polynomial(l)` + 模 `l` 的 Frobenius 特征多项式，对 32 位 `p` 复现 `trace_of_frobenius`。
7. 扭曲曲线（twist）与奇异曲线的边界：什么时候 `E` 正则但 `twist` 奇异，以及这种情形下 invalid-curve 攻击是否仍成立。
8. Montgomery/Edwards 形式转 Weierstrass 后再判奇异：验证双有理映射在奇点处是否退化，写出转换脚本并对拍 Sage 的 `EllipticCurve`。

## 参考来源

- SEC 1: Elliptic Curve Cryptography, Version 2.0（曲线与点校验、`EC_GROUP_check` 的规范依据）— https://www.secg.org/sec1-v2.pdf （访问于 2026-12-13）
- SEC 2: Recommended Elliptic Curve Domain Parameters, Version 2.0 — https://www.secg.org/sec2-v2.pdf （访问于 2026-12-13）
- SafeCurves: choosing safe curves for elliptic-curve cryptography（异常/超奇异与 twist 安全判据）— https://safecurves.cr.yp.to/ （访问于 2026-12-13）
- RFC 6090: Fundamental Elliptic Curve Cryptography Algorithms — https://www.rfc-editor.org/rfc/rfc6090 （访问于 2026-12-13）
- SageMath 参考手册：Elliptic Curves over Finite Fields（`order`、`trace_of_frobenius`、`lift_x` 接口）— https://doc.sagemath.org/html/en/reference/arithmetic_curves/ （访问于 2026-12-13）
- jvdsn/crypto-attacks（`smart_attack`、奇异曲线与 MOV 的 Python 实现）— https://github.com/jvdsn/crypto-attacks （访问于 2026-12-13）
- Standard curve database（标准曲线参数、cofactor、嵌入度查询）— https://neuromancer.sk/std/ （访问于 2026-12-13）
- Silverman《The Arithmetic of Elliptic Curves》(GTM 106) 第 III 章 §3.3「Singular cubic curves」（纸本专著，无稳定在线链接）（访问于 2026-12-13）
- Nigel Smart, The Discrete Logarithm Problem on Elliptic Curves of Trace One, J. Cryptology 12(3), 1999（异常曲线攻击的原始论文，按题名检索）（访问于 2026-12-13）
