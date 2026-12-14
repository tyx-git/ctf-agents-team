---
title: "CTF Crypto - MOV/Frey–Rück 配对攻击"
categories: ["crypto"]
topics:
  - "嵌入度与配对约化的前提"
  - "Tate 配对与 Weil 配对"
  - "小嵌入度曲线与超奇异弱点"
  - "配对归约后的有限域 DLP"
  - "Frey–Rück 变体与参数判据"
signals:
  - "Sage 中 Zmod(n)(p).multiplicative_order() 很小（≤ 6）"
  - "曲线超奇异，E.order() == p + 1 且 trace_of_frobenius() == 0"
  - "曲线形如 y^2 = x^3 + b 且 p % 3 == 2"
  - "曲线形如 y^2 = x^3 + a*x 且 p % 4 == 3"
  - "题目出现 pairing / MOV / 嵌入度 / Frey-Rück / 配对 等关键字"
  - "点阶 n 满足 p^k ≡ 1 (mod n)，k 为 2/3/4/6"
  - "E.order() 的素因子很大，但 p 与该素因子不互素地落在小扩域里"
  - "题目直接给出 e(P, Q) 的值或一个 pairing 计算接口"
load_when: "曲线阶含大素因子导致直接 DLP 不可行，但 p 模该素因子的乘法阶很小时加载本文"
---

# CTF Crypto - MOV/Frey–Rück 配对攻击

> **适用版本**：SageMath 9.0–10.4（`weil_pairing` / `tate_pairing` / `change_ring`）、PARI/GP 2.15+、py_ecc（BLS12-381 等配对友好曲线）
> **最后更新**：2026-12-13
> **覆盖**：嵌入度计算、Weil/Tate 配对方程、MOV 归约、Frey–Rück 等价形式、超奇异曲线族、目标域 DLP 代价
> **参考**：Miller 1986、Menezes–Okamoto–Vanstone 1993、Frey–Rück 1994、SageMath 参考手册、RFC 9380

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

1. 看到 `Zmod(n)(p).multiplicative_order()` 返回 2、3、4、6 这类小整数，说明嵌入度小，配对约化可行 —— 这是 MOV 的**唯一硬门槛**。
2. 看到 `E.order() == p + 1`（`p > 3` 的素域），说明曲线超奇异，`#E = p + 1` 且大素因子 `n` 的嵌入度必为 2，配对约化到 `F_{p^2}`。
3. 看到曲线是 `y^2 = x^3 + b`（`j = 0`）且 `p % 3 == 2`，说明它超奇异，`k = 2`，是 CTF 里最典型的「送分」曲线。
4. 看到曲线是 `y^2 = x^3 + a*x`（`j = 1728`）且 `p % 4 == 3`，同样超奇异，`k = 2`。
5. 看到题目点出现在 `F_{p^2}` 上而曲线系数在 `F_p` 里，说明点所在域的阶才是 `q`，嵌入度要对 `q = p^f` 取模算，不能只对 `p` 算。
6. 看到 `n` 是一个 200 位以上的素数且 `n | p^2 - 1`，说明 `p^2 ≡ 1 (mod n)`，可以只在 `F_{p^2}` 上做 DLP。
7. 看到 `E.order()` 分解后有个大因子 `n`、同时 `p - 1` 与该因子有公因子，说明 `k = 1`，`n | p - 1`，直接落到 `F_p^*`，比 MOV 还便宜。
8. 看到题目给出 `e(P, Q)` 的数值或要求「用配对恢复 k」，说明作者已经替你选了配对，重点变成在目标域里解 DLP。
9. 看到 `gcd(n, p) != 1`，说明曲线异常（`#E = p`），配对在 `n = p` 时退化，**不能**用 MOV，转 Smart 攻击。
10. 看到 `E.is_supersingular()` 为真但 `#E != p + 1`，说明基域不是素域（`F_{p^f}`），超奇异判据要按 `trace ≡ 0 (mod p)` 重新算。

**决策（看到 X → 下一步做什么）**

- `k ≤ 6` 且 `p^k` 的位宽在 1024 位以内 → 走 MOV，先 base change 到 `GF(p^k)` 再算配对。
- `k > 6` 但 `n` 有小因子 → 放弃配对，先做 Pohlig–Hellman 把大素数阶部分剥离。
- `k = 2` 且 `p` 有 512 位以上 → `F_{p^2}` 是 1024 位域，`discrete_log` 可能跑不动，改「部分 PH + 小因子配对」。
- `E.order() == p` → 立刻停手，异常曲线走 Smart，配对无意义。
- 配对结果恒为 1 → `R` 落在 `<P>` 里（`e(P, P) = 1`），重抽 `R` 或改 Tate 配对。
- `weil_pairing` 报域错误 → 没 `change_ring(GF(p^k))`，Weil 配对要求两个点都在 `n`-挠群里。
- 点只给了 `x` 坐标 → 先解 `y^2 = x^3 + a*x + b` 得两候选，再各跑一次 MOV，用验证式筛。

**补测清单（按序执行，命中即止）**

1. `P.order()` 是否为素数？否 → 先分解，用 PH。
2. `gcd(n, p) == 1`？否 → 异常曲线，转 Smart。
3. `Zmod(n)(p).multiplicative_order()` 是否 ≤ 6？是 → MOV。
4. `E.is_supersingular()`？是 → 确认 `k` 是否为 2，超奇异 `p>3` 素域下恒为 2。
5. `p**k` 的位宽是否 ≤ 1024？否 → 先剥小因子，或确认 `n` 是否光滑。
6. 以上都失败 → 回到本题泄漏点（nonce、部分比特、实现缺陷），配对路线作废。

## 核心知识点

### 嵌入度与配对约化的前提

- 设 `P ∈ E(F_q)` 的阶为素数 `n`，`gcd(n, q) = 1`。嵌入度定义为满足 `n | q^k - 1` 的最小正整数 `k`，等价于 `k = ord_n(q)`。
- 几何含义：`n`-挠群 `E[n] ≅ (Z/n)^2` 在 `F_{q^k}` 上才「分裂」出全部 `n²` 个点；`μ_n ⊂ F_{q^k}^*`，配对值只能落在 `k` 次扩域里。
- 若 `n | q - 1`（`k = 1`），配对值就在 `F_q^*` 里；这是最便宜的情形，往往题目根本没意识到自己踩了坑。
- 若 `E` 是超奇异曲线且 `q = p > 3`，则 `#E = p + 1`；对 `n | p + 1` 且 `n > 2` 有 `p ≡ -1 (mod n)`，故 `p^2 ≡ 1`，于是 `k = 2`，不会更大。
- 普通（ordinary）曲线的 `k` 由 CM 判别式与 `n` 共同决定，`k ≤ 6` 是「异常巧合」，CTF 里通常靠出题人显式构造。
- `q` 是点所在域的基数，不是曲线系数域：点在 `F_{p^2}` 上时 `q = p^2`，`k` 要对 `p^2` 取模算，否则会算出 2 倍的错误值。
- 约化成立的另一个前提是 `n` 为素数或至少 `n | #E`；`n` 与 `#E` 有公因子但 `n ∤ #E` 时配对值恒落在真子群里，得到的是 `k mod (n / gcd)`，需要额外处理。
- 代价分两段：配对计算是 `O(log n)` 次 `F_{q^k}` 乘法（Miller 循环），目标域 DLP 是指数级指标演算（index calculus），后者才是瓶颈。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 超奇异素域 | `p>3` 且 `#E = p+1` | `k = 2`，base change 到 `GF(p^2)` 后 Weil/Tate 配对 |
| `j = 0` 曲线 | `y^2 = x^3 + b`，`p % 3 == 2` | 同上，`k = 2`，注意 `b` 不能为 0 |
| `j = 1728` 曲线 | `y^2 = x^3 + a*x`，`p % 4 == 3` | 同上，`k = 2` |
| `k = 1` | `n \| p - 1` | 直接 `discrete_log` 在 `F_p^*`，跳过配对 |
| 异常曲线 | `#E = p`，`gcd(n,p)!=1` | 配对退化，转 Smart 攻击 |
| `k` 较大 | `ord_n(p) > 6` | MOV 不可行，回退 PH/BSGS |

```python
p, a, b = ...
E = EllipticCurve(GF(p), [a, b])
P = E(Gx, Gy)
n = P.order()
print(is_prime(n), gcd(n, p), factor(n)[:3])
k = Zmod(n)(p).multiplicative_order()      # 嵌入度
print(k, p**k < 2**1024, E.is_supersingular())
```

### Tate 配对与 Weil 配对

- Weil 配对 `e_n: E[n] × E[n] → μ_n` 是双线性、交错（`e_n(P,P) = 1`）、非退化的；`e_n(P, Q) = 1 ∀Q ⇔ P = O`。
- 计算方式：Miller 算法，`e_n(P, Q) = (-1)^n * f_{n,P}(Q) / f_{n,Q}(P)`，两次 Miller 循环，常数比 Tate 大一倍。
- 约化 Tate 配对 `t_n: E(F_{q^k})[n] × E(F_{q^k})/nE → μ_n`，用一次 Miller 循环加最终幂：`t_n(P, Q) = f_{n,P}(D_Q)^{(q^k-1)/n}`。
- 工程差别：Tate 配对允许第二个参数不是 `n`-挠点（只要不是 `n` 的倍数），Weil 配对要求两个点都属于 `E[n]`，否则直接报错。
- Sage 接口：`P.weil_pairing(Q, n)` 与 `P.tate_pairing(Q, n, k)`，两者都要求 `P`、`Q` 定义在包含 `μ_n` 的域上，必须先 `change_ring(GF(q**k))`。
- 交错性带来的陷阱：想拿 `e(P, P)` 作为「非平凡值」一定失败，必须另取独立点 `R`。
- 双线性给出核心等式：`Q = m*P ⇒ e(Q, R) = e(P, R)^m`，于是 `m = log_{e(P,R)} e(Q,R)`，DLP 从曲线搬到 `μ_n ⊂ F_{q^k}^*`。
- 配对值落在 `μ_n`，阶恰好是 `n`；若算出 `e(P,R)^n != 1`，说明 `n` 或域选错了，先停下检查。
- Tate 配对的最终幂会消掉 Miller 值里的 `n` 次幂「模糊因子」，所以就算 `f_{n,P}` 只算到常数倍也不影响结果。

```python
q, k, n = p, 2, P.order()
Fk = GF(q**k, 'a')
Ek = E.change_ring(Fk)
Pk = Ek(P)
R  = Ek.random_point() * (Ek.order() // n)
while R.order() != n:                       # 清理 cofactor，保证阶为 n
    R = Ek.random_point() * (Ek.order() // n)
ePR = Pk.weil_pairing(R, n)
assert ePR**n == 1 and ePR != 1             # 非退化检查
```

### MOV 归约的完整推导

- 输入：`E/F_q`、`P`（阶 `n`）、`Q = m*P`；目标：求 `m mod n`。
- 第一步取 `k = ord_n(q)`，把 `E` 与 `P, Q` 都提升到 `F_{q^k}`，此时 `μ_n ⊂ F_{q^k}^*`，配对可用。
- 第二步取随机点 `R ∈ E(F_{q^k})`，用 `R ← (h/n) * R0`（`h = #E(F_{q^k})`）清 cofactor，使 `ord(R) = n` 且 `R ∉ <P>`。
- 第三步算 `α = e(P, R)`、`β = e(Q, R)`；由双线性 `β = α^m`。
- 第四步在 `F_{q^k}^*` 里解 `m = log_α β`，指标演算的复杂度关于 `q^k` 亚指数。
- 第五步 `m` 天然落在 `[0, n)`，直接 `m*P == Q` 验证；若失败说明配对退化或 `R` 选得不好。
- 若 `#E(F_{q^k})` 难算（`q^k` 很大），可用 `h = #E(F_q) * (q^k - 1)/(q - 1)` 的上界替代，只要能整除即可。
- 若 `R` 与 `P` 线性相关，`e(P,R) = e(P,P)^a = 1`，后面所有计算归零；这是实战最常见的「配对返回 1」。
- 目标域的 DLP 可以用「部分 PH」加速：先把 `n` 分解，对每个小素因子在 `F_{q^k}` 里解，再 CRT；`n` 不光滑时才必须硬上指标演算。

### Frey–Rück 攻击与 m-可分性

- Frey–Rück 1994 的原始形式不写配对：利用 `n | q^k - 1` 时 `E[n]` 的 `m`-可分性与 Kummer 扩张，把 `E` 上的 DLP 送到 `F_{q^k}^*` 的一个子群里。
- 结论与 MOV 完全同型：适用条件、目标域、复杂度都一致；差别只在「用函数域的除子类群论证」还是「用配对显式构造」。
- CTF 里几乎不会真的去实现 Frey–Rück 的原文构造，工程上直接用 Tate 配对即可，二者给出同一个 `m`。
- 名字里的「Frey–Rück」常出现在题目描述里作为提示词，看到它等价于看到「嵌入度小」。
- 该攻击对超椭圆曲线（genus 2）也有推广，`F_{p^2}` 上的曲线经 Weil 下降（GHS）可以降到 genus 2 曲线再打。
- 与 MOV 的差别在「`n` 是否整除 `#E`」的边界处理上：Frey–Rück 的表述对 `n | #E` 更宽容，实际实现里仍建议先确认 `n = ord(P)`。
- 若 `n` 与 `q` 不互素（异常曲线），两者都失效，因为 `E[n]` 不再分裂、配对退化。

### 超奇异曲线：`k` 的取值与参数族

- 素域 `p > 3` 上超奇异 ⇔ `trace ≡ 0 (mod p)`；由 Hasse 界 `|t| ≤ 2√p < p` 得 `t = 0`，即 `#E = p + 1`。
- 这类曲线的大素因子 `n` 满足 `k = 2`（`n > 2` 时），所以 MOV 的目标域固定是 `F_{p^2}`。
- 两个标准族：`y^2 = x^3 + b`（`p ≡ 2 mod 3`）与 `y^2 = x^3 + a*x`（`p ≡ 3 mod 4`），都带自同构 `j = 0` / `j = 1728`。
- `j = 0` 曲线的自同构群阶为 6，`j = 1728` 为 4，这两个额外自同构会让某些「随机化」步骤退化，取 `R` 时要避开 `P` 的轨道。
- 非素域上判超奇异要看 `E.trace_of_frobenius() % p == 0`，不能只看 `#E == q + 1`。
- 超奇异曲线的 `#E(F_{p^2}) = (p+1)^2`（`t = 0` 时的标准结论），清 cofactor 时可以直接用这个值。
- 反过来，若题目给的是配对友好曲线（BLS12-381，`k = 12`），`k` 太大不是漏洞而是设计目标，别硬套 MOV。

### 配对计算与目标域 DLP 的代价

- Miller 循环长度是 `log₂ n`，每一次迭代做一次点加、一次点倍、一次 `F_{q^k}` 乘法；`k` 大时域乘法是主要开销。
- `F_{p^2}` 上的 DLP 用 PARI 的 `fflog`（指标演算），`p` 到 128 位一般秒级，256 位可能到分钟级，512 位以上基本不可行。
- 「部分 PH」是实战主力：`n` 分解出 20–40 位的小因子，对每个因子在 `F_{p^k}` 里解 DLP（域小、指标演算快），CRT 拼回。
- 若 `n` 有 2 个以上大素因子，先分别对每个素因子做配对，再 CRT；这等价于把大 DLP 拆成若干个「小域 + 大指数」的问题。
- `F_{p^2}` 里的元素用 `GF(p**2, 'a')` 构造，`a^2 = -1` 之类的模多项式由 Sage 自动选；想控制变量名用 `GF(p**2, 'i', modulus=x**2+1)`。
- 域太大时 `discrete_log` 会静默跑很久，先 `print(p**k)` 看位宽，位宽 > 2048 时直接换策略。
- 一旦拿到 `m`，务必用 `m*P == Q` 而不是 `α^m == β` 验证，后者可能因 `α` 的阶小于 `n` 而给出错误的小解。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 算法层（嵌入度判据、MOV 归约、超奇异曲线的 k=2 结论是否变化）｜L2 实现/库层（SageMath 的配对接口、PARI 的指标演算、py_ecc 的 BLS12-381）｜L3 工具/环境层（域位宽、`E.order()` 耗时、cofactor 清理）｜L4 题型/出题层（超奇异送分题、BLS 曲线题、部分 PH 题的比例）；配对数学几乎不动，域大小与工具耗时决定实战可行性。
- **L1｜嵌入度 k=ord_n(q)**：仍然成立。`n|q^k-1` 的定义与 MOV 的归约路径未变，`k≤6` 仍是可行门槛；要点是 `q` 取点所在域的基数，点在 `F_{p^2}` 上时按 `q=p^2` 算，否则会把 k 算成两倍。
- **L1｜超奇异曲线的 k=2**：仍然成立。`p>3` 素域上 `#E=p+1` 与 `k=2` 的结论未变，`y^2=x^3+b`（`p%3==2`）与 `y^2=x^3+ax`（`p%4==3`）两个族仍是送分题；2023 年后出题人仍靠这两族构造“嵌入度意外很小”的入口。
- **L1｜Weil/Tate 配对的双线性**：仍然成立。`Q=mP` 推出 `e(Q,R)=e(P,R)^m` 是数学性质，Tate 允许第二参数不在 `n`-挠群、Weil 不允许，这个工程差别在 SageMath 10.4 里仍照旧；`e(P,P)=1` 的交错性陷阱也仍在。
- **L2｜SageMath 10.4 的 pairing 接口**：仍然成立。`P.weil_pairing(Q,n)` 与 `P.tate_pairing(Q,n,k)` 仍要求先 `change_ring(GF(q**k))`，`discrete_log` 仍委托 PARI；两点不同属 `n`-挠群时 Weil 仍直接抛错，改用 Tate 即可。
- **L2｜PARI 的指标演算与 fflog**：条件可用。`F_{p^2}` 上 p 到 128 位仍秒级、256 位到分钟级、512 位基本不可行；大域上 `discrete_log` 会静默跑很久，正文“先 `print(p**k)` 看位宽”的判据仍是第一道闸。
- **L2｜py_ecc 与 BLS12-381**：仍然成立。BLS12-381 的 `k=12` 是设计目标而非漏洞，用 py_ecc 验证配对等式仍可行；别把配对友好曲线误判成 MOV 题，`k>6` 时正文的决策树直接指向 PH/BSGS。
- **L3｜E.order() 与 cofactor 清理**：窗口收窄。大 `p` 上 `E.order()` 走 SEA 可能很慢，`E(F_{p^2})` 的阶更慢；正文用 `R*(Ek.order()//n)` 清 cofactor 的写法仍标准，但在 2024 年后的容器里要给这一步单独设超时。
- **L3｜p≥512 位的 k=2 曲线**：窗口收窄。目标域到 1024 位后指标演算不可行，部分 PH 只能剥小因子；2023 年后这类题多改成“`n` 光滑”或“给部分比特”，纯 MOV 已经打不动，早判早换路线。
- **L4｜真实协议里的 MOV**：仅历史题。NIST 曲线与 secp256k1 都是普通曲线且嵌入度很大，超奇异曲线只在配对与同构场景出现；CTF 里的超奇异题是出题人显式构造，不代表现实协议有同类弱点。
- **L4｜看到 pairing 就套 MOV**：已失效。2023 年后更多题给的是 BLS12-381 或配对接口本身，考目标域 DLP 或实现 bug；先算 `k` 再决定，`k>6` 时配对路线作废，回到 nonce 或部分比特泄露。
- **验证**：先在一组已知超奇异参数上跑 `sage -c "E=EllipticCurve(GF(101),[0,3]);P=E(1,2);n=P.order();print(n,gcd(n,101),Zmod(n)(101).multiplicative_order())"`，应看到 k=2；再对目标曲线重复同样三步，`k≤6` 且 `gcd(n,p)==1` 才继续，最后用 `P.weil_pairing(R,n)**n==1` 且值非 1 确认非退化。

## 攻击链与解题流程

### Step 1：算出点阶与嵌入度

**目的**：确认 `n` 是素数、`gcd(n,p)=1`，并拿到 `k = ord_n(p)`，这一步决定 MOV 是否可行。
**命令**：

```python
P = E(Gx, Gy); n = P.order()
print(factor(n)); print(gcd(n, p))
k = Zmod(n)(p).multiplicative_order()
print("k =", k, "bits(p^k) =", (p**k).nbits() if k <= 8 else "huge")
```

**失败分支**：`n` 不是素数 → 先 `factor(n)` 做 Pohlig–Hellman，只对最大的素因子部分考虑配对；`gcd(n,p) != 1` → `#E` 被 `p` 整除，曲线异常，转 crypto-singular-curve 的 Smart 攻击；`Zmod(n)(p)` 报 `ZeroDivisionError` → 同上，`p` 与 `n` 不互素。

### Step 2：判断曲线族并预估 `k`

**目的**：用曲线族的结构交叉验证 `k`，避免 `multiplicative_order` 算错（`n` 取错时它会给出误导性小值）。
**命令**：

```python
print(E.is_supersingular(), E.order() == p + 1, E.order() == p)
print(j_invariant := E.j_invariant(), p % 3, p % 4)
for kk in range(1, 9):
    if (p**kk - 1) % n == 0:
        print("first k:", kk); break
```

**失败分支**：两种方法给出的 `k` 不一致 → 差异必为 `n` 的真因子造成的，改用 `n = P.order()` 且先确认 `n | #E`；`E.order()` 在超大 `p` 上很慢 → 跳过，直接用 `kk` 循环试 `n | p^k - 1`（最多试到 8）。

### Step 3：base change 并取合法的第二点

**目的**：把曲线提升到 `F_{p^k}`，使 `μ_n` 存在，并找到一个与 `P` 独立的 `n`-挠点 `R`。
**命令**：

```python
Fk = GF(p**k, 'a'); Ek = E.change_ring(Fk)
Pk, Qk = Ek(P), Ek(Q)
R = Ek.random_point()
R = R * (Ek.order() // n)
while R.order() != n: R = Ek.random_point() * (Ek.order() // n)
print(Pk.weil_pairing(R, n) != 1)     # True 才可用
```

**失败分支**：`Ek.order()` 计算超时 → 用 `#E(F_{q^k})` 的公式（超奇异时 `(p+1)^k` 的近似）或直接跳过 cofactor 清理，改用 `R = Ek.random_point()` 并检查 `R * n == Ek(0)`；`weil_pairing` 抛 `ValueError: points must be in the n-torsion` → `R` 的阶不对，改 Tate 配对 `Pk.tate_pairing(R, n, k)`。

### Step 4：在目标域里解离散对数

**目的**：把曲线 DLP 变成 `F_{p^k}^*` 里的乘法 DLP。
**命令**：

```python
alpha = Pk.weil_pairing(R, n)
beta  = Qk.weil_pairing(R, n)
m = ZZ(discrete_log(beta, alpha)) % n     # PARI 指标演算
```

**失败分支**：`discrete_log` 长时间无输出 → 先 `factor(n)`，对每个小素因子 `l` 用 `beta**(n//l)`、`alpha**(n//l)` 解出 `m mod l`，CRT 拼；域位宽过大 → 放弃完整解，改「小因子部分解 + 剩下部分用 BSGS 在曲线上补」；`alpha` 的阶小于 `n` → `R` 与 `P` 相关，回 Step 3 重抽。

### Step 5：验证并转换输出

**目的**：确认 `m` 正确并把私钥变成 flag。
**命令**：

```python
assert m * P == Q, "配对解错，回 Step 3 换 R"
from Crypto.Util.number import long_to_bytes
print(long_to_bytes(int(m)))
```

**失败分支**：`m*P != Q` 但 `alpha**m == beta` → `α` 的阶是 `n` 的真因子，解出的是 `m mod ord(α)`，需要补上缺失的模数（再做一次不同 `R` 的配对并 CRT）；`long_to_bytes` 乱码 → 试小端、试 `sha256(long_to_bytes(m))`、试把 `m` 当坐标而非私钥。

## 常见变体与绕过

- **超奇异 `k = 2`**：`#E = p + 1` 且 `p > 3`；判据是 `E.is_supersingular() and E.order() == p + 1`，目标域固定 `GF(p**2)`。
- **`j = 0` 族**：`y^2 = x^3 + b`，`p % 3 == 2`；判据是 `E.j_invariant() == 0` 且 `b != 0`，`k = 2`。
- **`j = 1728` 族**：`y^2 = x^3 + a*x`，`p % 4 == 3`；判据是 `E.j_invariant() == 1728`，`k = 2`。
- **`k = 1` 的「意外」**：`n | p - 1`，配对值直接落在 `F_p^*`；判据是 `(p - 1) % n == 0`，此时 `discrete_log` 在 `GF(p)` 里做，比 MOV 快一个量级。
- **点在扩域上**：曲线系数在 `F_p`、点坐标在 `F_{p^2}`；判据是 `P[0].parent() != GF(p)`，嵌入度对 `q = p^2` 算，`k` 可能变成 1 或 2 的约数。
- **Tate 替代 Weil**：Weil 要求两点都在 `E[n]`，Tate 只要求第二个参数不被 `n` 整除；判据是 `weil_pairing` 抛异常而 `tate_pairing(Q, n, k)` 正常返回。
- **配对恒为 1**：`R` 与 `P` 线性相关，或曲线在 `F_{q^k}` 上 `n`-挠群秩为 1；判据是 `alpha == 1`，重抽 `R` 或改用 `R = Ek.random_point() * (Ek.order() // n)` 之外的随机化。
- **`n` 光滑**：根本不需要配对，Pohlig–Hellman 直接出；判据是 `max(factor(n)) < 2**40`，别把时间浪费在 Miller 循环上。
- **GHS / Weil 下降**：曲线定义在 `F_{p^2}` 上，DLP 被降到 `F_p` 上的 genus 2 超椭圆曲线；判据是 `E.base_field().degree() == 2` 且 `k` 很小，属于进阶路线。
- **只有 `x` 坐标（压缩点）**：判据是输入长度等于 `ceil(bits(p)/8)`，先解 `y^2 = x^3 + a*x + b` 得两个候选，两条都跑一次配对，用 `m*P == Q` 筛。
- **`n` 是 2 的幂**：`μ_{2^t}` 的 DLP 是纯加法问题（`GF(2)` 上的线性代数），判据是 `n & (n-1) == 0`，可以手算。
- **自同构导致的轨道退化**：`j = 0` 曲线有 6 阶自同构，`R` 若落在 `P` 的 `Aut` 轨道上仍可能给 `alpha = 1`；判据是连续多次 `alpha == 1`，换 `R` 的生成方式。

## 工具与脚本模板

1. `P.order()`：拿点阶，MOV 的一切都建立在 `n = ord(P)` 上。
2. `Zmod(n)(p).multiplicative_order()`：算嵌入度，最省事的写法。
3. `E.is_supersingular()`：判超奇异，配合 `E.order() == p+1` 交叉验证。
4. `E.change_ring(GF(p**k, 'a'))`：配对前必做的 base change。
5. `P.weil_pairing(Q, n)`：Weil 配对，要求两点都在 `n`-挠群。
6. `P.tate_pairing(Q, n, k)`：Tate 配对，第二个参数可非 `n`-挠点，更宽容。
7. `Ek.random_point()` + cofactor 清理：构造与 `P` 独立的 `n`-挠点。
8. `discrete_log(beta, alpha)`：`F_{p^k}` 上的指标演算（PARI `fflog`）。
9. `factor(n)`：先看 `n` 是否光滑，决定用 PH 还是配对。
10. `GF(p**k, 'a', modulus=...)`：控制扩域模多项式，`p ≡ 3 mod 4` 时可用 `x^2+1`。
11. `pari/gp`：`ellinit`、`ellcard`、`fflog`，与 Sage 交叉验证。
12. `py_ecc`：BLS12-381 的配对实现，验证「配对友好曲线」上的方程。
13. `jvdsn/crypto-attacks`：现成的 MOV/Frey–Rück 脚本可对照。
14. `Integer.nbits()`：估算目标域位宽，决定是否值得跑。

```python
  # mov_attack.py —— 依赖: sage 9.0+（GF(p^k) 与 weil_pairing）
def mov_attack(E, P, Q, verbose=False):
    p = E.base_field().characteristic()
    n = P.order()
    assert is_prime(n) and gcd(n, p) == 1, "先处理非素数阶或异常曲线"
    k = Zmod(n)(p).multiplicative_order()
    if verbose:
        print(f"n = {n}\nk = {k}\nbits(p^k) = {(p**k).nbits()}")
    Fk = GF(p**k, 'a')
    Ek = E.change_ring(Fk)
    Pk, Qk = Ek(P), Ek(Q)
    order_k = Ek.order()
    for _ in range(200):
        R = Ek.random_point() * (order_k // n)      # 清 cofactor
        if R.order() != n:
            continue
        alpha = Pk.weil_pairing(R, n)
        if alpha == 1:                               # R 与 P 线性相关
            continue
        beta = Qk.weil_pairing(R, n)
        m = ZZ(discrete_log(beta, alpha)) % n
        if m * P == Q:
            return m
    raise RuntimeError("配对一致退化：改用 tate_pairing 或换基域")

  # 用法
  # E = EllipticCurve(GF(p), [a, b]); P = E(Gx, Gy); Q = E(Qx, Qy)
  # print(mov_attack(E, P, Q, verbose=True))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `weil_pairing` 报 `points must be in the n-torsion` | 没 base change，点在 `F_p` 上而 `μ_n` 在扩域里 | `Ek = E.change_ring(GF(p**k))`，两点都换过去 |
| 配对结果恒为 1 | `R` 与 `P` 同属一个循环子群（`e(P,P)=1`） | 重抽 `R`，或先验证 `alpha != 1` 再继续 |
| `k` 算成 2 但实际是 6 | 对 `p` 取模而不是对点所在域 `q = p^f` 取模 | 用 `E.base_field().order()` 代替 `p` |
| `discrete_log` 输出一个比 `n` 大的数 | 目标域里 `alpha` 的阶是 `p^k - 1` 的因子 | 结果 `% n`，并用 `m*P == Q` 复核 |
| 超奇异判定为真但 `k = 2` 不成立 | 基域不是素域，`#E != p+1` | 用 `trace_of_frobenius() % p == 0` 重判 |
| `GF(p**k)` 构造卡死或内存爆 | `k` 大且 `p` 大，域元素太大 | 先 `print((p**k).nbits())`，超过 2048 位换策略 |
| 在异常曲线上套配对 | `n = p`，`E[n]` 不分裂，配对退化 | 先判 `E.order() == p`，转 Smart |
| `alpha**m == beta` 但 `m*P != Q` | `alpha` 的阶小于 `n`，解不唯一 | 补一次不同 `R` 的配对，对两个模数 CRT |

验证：

1. `e(P, R)^n == 1` 且 `e(P, R) != 1` 同时成立，才说明配对值与 `R` 都选对了。
2. `k` 必须同时满足 `p^k ≡ 1 (mod n)` 与 `p^j ≢ 1 (mod n)`（`j < k`），双向检验才算算对。
3. 求出的 `m` 必须满足 `m * P == Q`，而不仅是 `alpha**m == beta`。
4. 小 `p` 场景下用暴力/BSGS 对拍一次，两者一致才可信。
5. Weil 与 Tate 两条路线给出同一个 `m`，才能排除实现层面的域/阶错误。
6. `m` 解出的明文可读、或与题目给的哈希匹配，才算真正完成。

## 进阶方向

1. 手写 Miller 算法：对 `y^2 = x^3 + b`、`p ≡ 2 mod 3` 的小曲线实现 `f_{n,P}` 与最终幂，验证与 Sage 的 `tate_pairing` 逐位一致。
2. 部分 PH + 配对的混合：把 `n` 分解成 3 个大素因子，对每个因子在 `F_{p^2}` 里解 DLP，测量 CRT 前后的总耗时差。
3. Frey–Rück 原文的 `m`-可分性构造：对 `n | p^2 - 1` 显式写出从 `E(F_p)` 到 `F_{p^2}^*` 的同态，并与配对结果对拍。
4. GHS / Weil 下降：取 `F_{p^2}` 上的超奇异曲线，下降到 `F_p` 上的 genus 2 曲线，比较两条路线的 DLP 代价。
5. 配对友好曲线的边界：在 BLS12-381（`k = 12`）上算一次 Miller 循环，测量 `F_{p^12}` 乘法的实际开销，说明为什么 `k` 大反而安全。
6. 嵌入度 1 的构造：找出满足 `n | p - 1` 且 `n | #E` 的曲线族，验证此时「配对 = `F_p^*` 里的 DLP」这一退化是否成立。
7. 非素域上的 MOV：`E/F_{p^2}` 且 `n | p^4 - 1`，验证 `k` 与 `q = p^2` 的关系，并测试 Sage 在 `GF(p^4)` 上的性能拐点。
8. 配对与扭曲安全：同一曲线的二次扭曲 `E'` 上 `k` 是否相同，构造一个 `E` 安全而 `E'` 不安全的例子。

## 参考来源

- RFC 9380: Hashing to Elliptic Curves（`hash_to_curve`、`expand_message_xmd`，配对友好曲线的配套规范）— https://www.rfc-editor.org/rfc/rfc9380 （访问于 2026-12-13）
- SEC 1: Elliptic Curve Cryptography, Version 2.0（曲线参数与点校验）— https://www.secg.org/sec1-v2.pdf （访问于 2026-12-13）
- SafeCurves: choosing safe curves for elliptic-curve cryptography（嵌入度、twist 与超奇异判据）— https://safecurves.cr.yp.to/ （访问于 2026-12-13）
- SageMath 参考手册：Elliptic Curves over Finite Fields（`weil_pairing`、`tate_pairing`、`change_ring`）— https://doc.sagemath.org/html/en/reference/arithmetic_curves/ （访问于 2026-12-13）
- jvdsn/crypto-attacks（MOV/Frey–Rück、Smart 等攻击的 Python 实现）— https://github.com/jvdsn/crypto-attacks （访问于 2026-12-13）
- ethereum/py_ecc（BLS12-381 等配对友好曲线的配对实现）— https://github.com/ethereum/py_ecc （访问于 2026-12-13）
- Standard curve database（标准曲线参数、嵌入度与 cofactor 查询）— https://neuromancer.sk/std/ （访问于 2026-12-13）
- Menezes, Okamoto, Vanstone, Reducing Elliptic Curve Logarithms to Logarithms in a Finite Field, IEEE Trans. IT 39(5), 1993（MOV 原始论文，按题名检索）（访问于 2026-12-13）
- Frey, Rück, A Remark Concerning m-Divisibility and the Discrete Logarithm in the Divisor Class Group of Curves, Math. Comp. 62(206), 1994（Frey–Rück 原始论文，按题名检索）（访问于 2026-12-13）
