---
title: "CTF Crypto - p-adic 赋值与 LTE 引理"
categories: ["crypto"]
topics:
  - "v_p 赋值的性质与等号条件"
  - "LTE 引理的三种情形（奇素数、p=2 奇偶）"
  - "二项式展开的模幂与高阶项截断"
  - "p-adic 对数/指数与 Hensel 提升"
  - "RSA 中的 p-1 光滑性与因子恢复"
signals:
  - "题目给出形如 2^n - 1、a^k - b^k 的表达式并要求求某素因子的指数"
  - "模数是素数幂 p^k 或 N = p^2·q，需要开 k 次方"
  - "题面出现 v_p、p-adic valuation、LTE、lifting the exponent"
  - "已知 p | x - y 且要求 x^n - y^n 中 p 的幂次"
  - "需要在模 p^k 下解 x^e ≡ c 并枚举所有根"
  - "RSA 中 p-1 或 p+1 是光滑数，需要 Pollard p-1/p+1"
  - "代码里用整数开方判断 N 是否为完全幂"
load_when: "题目涉及素数幂模数、幂差分解、p-adic 求根或 p-1 光滑性，需要精确计算素因子指数时加载"
---

# CTF Crypto - p-adic 赋值与 LTE 引理

> **适用版本**：与实现版本无关；适用于素数幂模数 `p^k`、RSA 变形模数 `N = p^2 q`、Pollard p-1/p+1、以及 SageMath 9.x–10.x 的 `Zp`/`log`/`exp` 接口
> **最后更新**：2026-12-13
> **覆盖**：v_p 运算、LTE 三情形、二项式模幂、p-adic 对数指数、Hensel 提升、RSA 场景下的因子恢复
> **参考**：Wikipedia p-adic valuation / LTE lemma / Hensel's lemma、Sage p-adics 文档、PARI/GP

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

p-adic 类题目的共同特征是：**答案不是某个数，而是某个数里 p 的指数**。先把"求指数"翻译成"求 v_p"，绝大多数题就变成了套公式。

### 判据：看到 X 说明 Y（10 条）

1. 题目要求"求 `2^n - 1` 中素因子 `p` 的幂次" → 直接是 `v_p(2^n - 1)`，先检查 `p | 2^ord - 1` 再用 LTE。
2. 题面出现 `v_p(...)`、`valuation`、`LTE`、`lifting the exponent` → 明确是赋值题，按三种情形分流。
3. 模数 `N` 开平方/开立方后接近整数 → `N` 是素数幂，先做整数开方确认，再走 `p^k` 下的求根。
4. 题给 `N = p^2·q` 且 `p` 很小 → 直接对 `N` 试除小素数，或在 `p^2` 上用 Hensel。
5. 已知 `p | x - y` 且要求 `x^n - y^n` 的分解 → LTE 主情形，答案 = `v_p(x-y) + v_p(n)`。
6. `p = 2` 且 `n` 为偶数 → 必须用 `v_2(x-y) + v_2(x+y) + v_2(n) - 1`，用奇素数公式会差一项。
7. 题目要求"对 `x^e ≡ c mod p^k` 求所有根" → 根数 = `gcd(e, φ(p^k))`（在可解前提下），逐根 Hensel 提升。
8. RSA 中 `p-1` 的所有素因子都小于 `10^6` → 光滑数，Pollard p-1 直接出因子，不需要格。
9. 表达式是 `a^n + b^n` 且 `n` 为奇数、`p | a + b` → 用加法版 LTE，`v_p = v_p(a+b) + v_p(n)`。
10. 数值巨大但只在模 `p^k` 下有意义（如 `(1+p)^n mod p^2`）→ 二项式展开保留前两项即可，别做完整幂运算。

### 决策：看到 X → 下一步做什么（6 条）

- 只需求一个指数 → 先判 `p | x - y` 是否成立；不成立时 LTE 不适用，改用阶与离散对数。
- `p = 2` → 单独走 `n` 奇偶分支，先把 `v_2(x-y)` 与 `v_2(x+y)` 都算出来。
- 模 `p^k` 求根 → 先解 `mod p`，检查 `gcd(e, p-1)` 有几个根，再对每个根做 Hensel。
- `N` 疑似素数幂 → `gmpy2.iroot(N, k)` 逐个 `k` 试，命中即得 `p`，`φ` 用 `p^{k-1}(p-1)`。
- 需要求大指数 `2^n mod p` 的阶 → 先算 `ord_p(2)`，再用 `n mod ord` 化简，最后套 LTE。
- 光滑性判断 → 对 `p-1` 做小素数试除到 `B`，若余数为 1 即 `B`-光滑，可用 Pollard p-1。

### 补测清单（按序执行，命中即止）

1. 用 `vp(n, p)` 手算两三个小例子，确认题目要的确实是赋值而不是余数。
2. 检查 `p | x - y` 与 `p ∤ x, p ∤ y` 三个前提是否同时成立。
3. 若是 `p = 2`，确认 `n` 的奇偶并分别套公式，与暴力小例子对拍。
4. 若涉及 `mod p^k`，先用 `p` 小规模枚举验证根数，再做提升。
5. 若涉及 RSA，先算 `gcd(N, small_prime)` 与 `N` 的整数开方，排除平凡情形。
6. 最后用暴力小参数（如 `p=3, n=5`）复算一遍公式，确认没有漏项。

## 核心知识点

### 1. v_p 赋值的性质与等号条件

- 定义：`v_p(n)` 是 `n` 的素因数分解中 `p` 的指数，即最大的 `k` 使 `p^k | n`；约定 `v_p(0) = +∞`。
- 乘法性：`v_p(ab) = v_p(a) + v_p(b)`，对有理数可延拓为 `v_p(a/b) = v_p(a) - v_p(b)`。
- 加法不等式：`v_p(a + b) ≥ min(v_p(a), v_p(b))`。
- 等号条件：当 `v_p(a) ≠ v_p(b)` 时取等号；两者相等时可能更大（发生"进位"），这正是 LTE 要处理的核心。
- 幂：`v_p(a^n) = n·v_p(a)`。
- 整除判据：`v_p(a) ≥ k ⟺ p^k | a`，这是把赋值翻译回同余的桥梁。
- `v_p(a - b) ≥ k ⟺ a ≡ b mod p^k`，因此 LTE 本质是"同余能提升多少位"。
- 对 `p = 2` 有额外结构：`v_2(a^2 - b^2) = v_2(a-b) + v_2(a+b)`，因为 `a^2-b^2=(a-b)(a+b)` 且两因子可同时为偶。
- 赋值的三角不等式可迭代：`v_p(a+b+c) ≥ min(...)`，用于多项式展开的逐项估计。
- 计算 `v_p` 的最快方式是循环除，`p` 很大时先用 `a % p` 判断再除。
- 注意 `v_p(-a) = v_p(a)`，符号不影响赋值。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 求 `v_p(x^n - y^n)` | `p \| x-y` 且 `p∤xy` | LTE 主公式 |
| `p = 2` 且 `n` 偶 | `x,y` 同奇偶 | 加 `v_2(x+y)` 并减 1 |
| `p ∤ x-y` | 无公因子 | 改用阶/离散对数 |
| 模 `p^k` 求根 | `gcd(e, p-1)` 个根 | 逐根 Hensel |

```python
# 依赖：无。v_p 与 LTE 的最小实现，可直接对拍暴力结果
def vp(n: int, p: int) -> int:
    if n == 0:
        return 10**9
    n, k = abs(n), 0
    while n % p == 0:
        n //= p
        k += 1
    return k

def lte(x: int, y: int, n: int, p: int) -> int:
    """前提：p | x-y, p ∤ x, p ∤ y, n >= 1"""
    assert (x - y) % p == 0 and x % p and y % p
    if p == 2:
        if n % 2 == 1:
            return vp(x - y, 2)
        return vp(x - y, 2) + vp(x + y, 2) + vp(n, 2) - 1
    return vp(x - y, p) + vp(n, p)

# 对拍：小参数暴力
for p in (2, 3, 5, 7):
    for x in range(1, 40):
        for y in range(1, 40):
            if (x - y) % p or x % p == 0 or y % p == 0:
                continue
            for n in range(1, 9):
                assert lte(x, y, n, p) == vp(x**n - y**n, p)
print("ok")
```

### 2. LTE 引理的三种情形

- 奇素数主情形：`p` 为奇素数，`p | x - y`，`p ∤ x`，`p ∤ y`，`n ≥ 1`，则 `v_p(x^n - y^n) = v_p(x - y) + v_p(n)`。
- 证明思路：`x^n - y^n = (x-y)·S`，其中 `S = Σ x^{n-1-i} y^i`；模 `p` 有 `S ≡ n·y^{n-1}`，故 `p | S ⟺ p | n`，再对 `n` 归纳。
- 加法版（`n` 为奇数，`p | x + y`）：`v_p(x^n + y^n) = v_p(x + y) + v_p(n)`。
- `p = 2`、`n` 为奇数：`v_2(x^n - y^n) = v_2(x - y)`，此时 `n` 的因子不贡献。
- `p = 2`、`n` 为偶数：`v_2(x^n - y^n) = v_2(x - y) + v_2(x + y) + v_2(n) - 1`。
- 前提不可省：`p ∤ x, p ∤ y` 保证 `x, y` 是单位；若 `p | x`，直接有 `v_p(x^n - y^n) = 0`（因为 `y^n` 不被 `p` 整除）。
- 若 `p ∤ x - y`，则 `x^n ≡ y^n` 不成立，`v_p = 0`，LTE 不适用。
- 常用特例：`v_p((1+p)^n - 1) = 1 + v_p(n)`（`p` 奇），因为 `v_p((1+p)-1) = 1`。
- 另一个特例：`v_2(3^n - 1) = 1 + v_2(n)`（`n` 偶）或 `1`（`n` 奇）。
- `v_2(5^n - 1) = 2 + v_2(n)`（`n` 偶），因为 `v_2(5-1)=2`、`v_2(5+1)=1`，代入公式 `2+1+v_2(n)-1 = 2+v_2(n)`。
- 该引理在 CTF 中主要用于"已知左边整除关系反推 `v_p(x-y)`"或"证明某指数至少多大"。

### 3. 二项式展开与模幂截断

- `(1 + p·u)^n = 1 + n·p·u + C(n,2)·p²·u² + ...`，第 `k` 项含 `p^k`。
- 模 `p²` 时只需前两项：`(1+p·u)^n ≡ 1 + n·p·u mod p²`。
- 因此 `v_p((1+p)^n - 1) = 1 + v_p(n)`，这就是二项式版本对 LTE 的直观解释。
- 一般地 `(a + p·t)^n ≡ a^n + n·a^{n-1}·p·t mod p²`，可用于"已知 `a^n mod p²` 反解 `t`"。
- 高阶展开 `(1+p)^p ≡ 1 + p² mod p³`，故 `v_p((1+p)^p - 1) = 2`（`p` 奇），这是"提升一位"的最小例子。
- 对 `p = 2`，`(1+2)^2 = 9`，`v_2(9-1) = 3`，而 `1 + v_2(2) = 2` 不成立——这正是 `p=2` 需要额外项的原因。
- 截断原则：要算到 `p^k` 精度，展开到第 `k` 项即可，后续项都含 `p^{k}` 以上。
- 组合数 `C(n,2)` 的 `p` 赋值可大于 0，所以"第几项"要看 `v_p(C(n,j)) + j`，不能只看 `j`。
- 在模 `p^k` 下做幂运算时，先把底数写成 `a + p·t` 形式，再展开，通常比直接 `pow` 更易读。
- 若 `a` 本身可被 `p` 整除，先提取 `p` 的幂次化为单位，再展开。

```python
# 依赖：无。演示模 p^2 的二项式截断与 LTE 的一致性
def check_binomial(p, n, u=1):
    # (1 + p*u)^n mod p^2 应等于 1 + n*p*u mod p^2
    lhs = pow(1 + p * u, n, p * p)
    rhs = (1 + n * p * u) % (p * p)
    assert lhs == rhs, (p, n, lhs, rhs)
    # 同时 LTE 给出 v_p((1+p*u)^n - 1) = 1 + v_p(n)（p 奇，u 与 p 互素）
    return True

for p in (3, 5, 7, 11):
    for n in range(1, 30):
        check_binomial(p, n)
print("binomial ok")
```

### 4. p-adic 对数、指数与 Teichmüller 提升

- `log(1+x) = x - x²/2 + x³/3 - ...`，在 `v_p(x) ≥ 1`（`p` 奇）或 `v_2(x) ≥ 2` 时收敛。
- `exp(x) = 1 + x + x²/2! + ...` 在 `v_p(x) > 1/(p-1)` 时收敛，即 `p ≥ 3` 时 `v_p(x) ≥ 1`，`p = 2` 时 `v_2(x) ≥ 2`。
- 二者互逆：`log(exp(x)) = x`，`exp(log(1+x)) = 1+x`，在收敛域内成立。
- `log` 把乘法群 `1 + pZ_p` 同构到加法群 `pZ_p`，于是"求离散对数"变成"做除法"。
- 关键性质（奇素数）：`v_p(log(1+x)) = v_p(x)`，即对数保持赋值，这让赋值计算可以直接平移。
- Teichmüller 代表元：对 `x ∈ Z_p^×`，存在唯一 `ω(x)` 满足 `ω(x)^{p-1} = 1` 且 `ω(x) ≡ x mod p`。
- 单位分解：`x = ω(x)·⟨x⟩`，其中 `⟨x⟩ ∈ 1 + pZ_p`，于是 `log(x) = log(⟨x⟩)` 有定义。
- 这给出"模 `p` 的离散对数 + p-adic 对数"两段式求解，是 `p-adic` 离散对数算法的基础。
- 在 CTF 中更常见的用法是：把 `a^n mod p^k` 用 `exp(n·log(a))` 表达，从而对 `n` 做线性求解。
- 注意 `p = 2` 时收敛域更严，`v_2(x) ≥ 2` 才能取 `log(1+x)`，否则需先平方一次。

### 5. Hensel 提升：从 mod p 到 mod p^k

- 目标：已知 `f(a) ≡ 0 mod p`，求 `a_k` 使 `f(a_k) ≡ 0 mod p^k`。
- 单根条件：`f'(a) ≢ 0 mod p` 时，提升唯一且可迭代；`f'(a) ≡ 0` 时可能无提升或有多个分支。
- 迭代公式：设 `f(a_i) ≡ 0 mod p^i`，令 `t ≡ -f(a_i)/p^i · (f'(a_i))^{-1} mod p`，则 `a_{i+1} = a_i + t·p^i`。
- 每步只多算一位 `p` 进制数字，总共 `k-1` 步，复杂度 `O(k·poly(log p))`。
- 对 `f(x) = x^e - c`：`f'(x) = e·x^{e-1}`，在 `p ∤ e·x` 时可逆。
- 根的总数：若 `gcd(e, p-1) = g`，模 `p` 有 `g` 个根（当 `c` 是 `e` 次剩余），每个都唯一提升，故模 `p^k` 有 `g` 个根。
- 若 `p | e`，情况退化：可能出现"根数暴增"或"无根"，需要单独分析，典型例子是 `x^p ≡ c mod p^2`。
- `p = 2` 且 `e` 为偶数时要小心，`f'(a)` 恒为偶，单根条件失效，需要先做变量替换。
- 提升后必须回代验证 `pow(root, e, p**k) == c % p**k`，否则说明中途 `t` 算错。
- Hensel 与 LTE 的联系：`v_p(f(a_i))` 每轮恰好增加 1，正是"提升一位"的赋值表述。

```python
# 依赖：无。Hensel 提升求 x^e ≡ c (mod p^k) 的根
def hensel_root(c, e, p, k, a0):
    """a0 为 mod p 的一个根；返回 mod p^k 的唯一提升"""
    pk = p
    a = a0 % p
    for _ in range(k - 1):
        f = (pow(a, e, pk * p) - c) % (pk * p)
        assert f % pk == 0, "a 不是 mod p^i 的根"
        t = (-(f // pk) * pow(e * pow(a, e - 1, p) % p, -1, p)) % p
        a = (a + t * pk) % (pk * p)
        pk *= p
    assert pow(a, e, pk) == c % pk
    return a

# 示例：x^3 ≡ 5 mod 7^4
r = hensel_root(c=5, e=3, p=7, k=4, a0=3)
print(r, pow(r, 3, 7**4), 5 % 7**4)
```

### 6. RSA 场景：p-1 光滑性与因子恢复

- Pollard p-1：若 `p - 1` 是 `B`-光滑（所有素因子 ≤ `B`），取 `a = 2^{lcm(1..B)}`，则 `a ≡ 1 mod p`，`gcd(a-1, N)` 给出 `p`。
- 实现上用连续幂：`a = pow(a, j, N)` 对 `j = 1..B` 逐步累乘，等价于算 `lcm`。
- 若 `p - 1` 有一个大素因子 `q`，可尝试提高到 `B2` 只对 `q` 单独补乘（stage 2）。
- 对偶的 p+1 方法用 Lucas 序列，适用于 `p + 1` 光滑的情形。
- 判断光滑性：对 `p-1` 试除到 `10^6`，若余数为 1 则 `B = 10^6` 的 p-1 必成功。
- LSU/CTF 常见变体：`N = p^2·q`，此时 `φ(N) = p(p-1)(q-1)`，`e` 与 `φ` 不互素时解密需在 `p^2` 上做 Hensel。
- 素数幂模数：`N = p^k` 时 `φ = p^{k-1}(p-1)`，且 `p = iroot(N, k)`，`k` 从 2 枚举到 `log2(N)`。
- 若已知 `p | x - y` 对某个可构造的 `x, y`，则 `gcd(x - y, N)` 直接给因子；LTE 用来判断"该 `gcd` 里到底有几个 `p`"。
- `v_p(x^n - y^n) = v_p(x-y) + v_p(n)` 可用于"已知 `x^n - y^n` 被 `N` 整除"时反推 `v_p(x-y)`，进而判定 `p` 的归属。
- 若 `e` 与 `φ` 不互素（如 `e = 2`），`m^e ≡ c mod N` 的根可能多于 1 个，需要 CRT 组合后逐个验证明文格式。
- 解密失败不等于无解：先在 `mod p` 与 `mod q` 分别求根，再用 CRT 合并，这是"素数幂 + 非互素指数"的标准套路。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（v_p 运算与 LTE 三情形是否仍成立）｜L2 实现/库层（SageMath 的 p-adic 接口、PARI/GP、gmpy2）｜L3 工具/环境层（Python 版本、大整数转换上限、计算耗时）｜L4 题型/出题层（纯套公式还是与 RSA 变体、Coppersmith 混合）；本章几乎全是 L1，失效只发生在「用哪个工具算」上。
- **L1｜LTE 奇素数主情形**：仍然成立。`p` 奇、`p|x−y`、`p∤x`、`p∤y`、`n≥1` 时 `v_p(x^n−y^n) = v_p(x−y) + v_p(n)`，这是纯整数性质，与任何实现无关；三前提缺一条就归零或改路，别硬套。
- **L1｜`p = 2` 的偶数分支**：仍然成立。`n` 偶时 `v_2(x^n−y^n) = v_2(x−y) + v_2(x+y) + v_2(n) − 1`，多出的 `v_2(x+y)` 项不能省；误用奇素数公式会差一项，这是本题型最高频的错解。
- **L1｜模 `p^k` 求根数 = gcd(e, φ(p^k))**：仍然成立。可解前提下根数由 `gcd(e, p^{k-1}(p-1))` 给出，再逐根 Hensel 提升；`gcd(e, φ)` 大于 1 时不要指望唯一解，枚举根本身就是题目的一部分。
- **L1｜二项式展开的模幂截断**：仍然成立。模 `p²` 只需前两项 `(1+p·u)^n ≡ 1 + n·p·u`，要算到 `p^k` 精度就展开到第 k 项；截断按 `v_p(C(n,j)) + j` 判断而不是只看 `j`，这条独立于工具，手算和脚本都一样。
- **L2｜SageMath 10.x 的 `Zp` 与 `Qp` 的 `log`、`exp`**：窗口收窄。p-adic 对数只在 `v_p(x−1) ≥ 1` 且 `p` 为奇素数时按预期收敛，`p = 2` 要用更高精度或干脆二项式展开；10.0（2022-05）到 10.4（2024）的 `Zp(p, prec)` 接口稳定，但收敛条件不会因为版本变而放宽。
- **L2｜gmpy2 的 `iroot` 判素数幂**：仍然成立。`N` 疑似 `p^k` 时用 `gmpy2.iroot(N, k)` 逐个试远稳于 `int(N ** (1/k))` 的浮点误差；`φ = p^{k-1}(p-1)` 随后直接可得，比格攻击便宜几个数量级。
- **L2｜PARI/GP 的 `valuation()` 与 Sage 对拍**：仍然成立。GP 一直内建 `valuation(x, p)`，命令行一行就能与 Sage 的 `valuation()` 或手写 `vp()` 交叉验证；`valuation(2^100-1, 3)` 这类大指数场景比 Python 循环除快得多。
- **L3｜Python 3.11+ 的 int↔str 4300 位限制**：窗口收窄。2022-10 起 `print(2**20000)`、`str(huge)` 抛 `ValueError`，而赋值题最爱直接打印大整数中间量；脚本开头 `sys.set_int_max_str_digits(0)`，或改用 `hex()`、`bit_length()` 输出。
- **L4｜题型：纯 LTE 套公式题**：条件可用。入门赛仍在出「给 `2^n−1` 求某素因子幂次」的直给题，但 2023 年后的中高难度题更多把 LTE 当引理嵌进 RSA 变体（`N = p^2·q`、`p−1` 光滑），此时先判模数结构再决定用不用 LTE。
- **L4｜p-1 光滑性与 Pollard p-1**：仍然成立。`p−1` 的最大素因子小于 `10^6` 时 Pollard p-1 仍能几秒出因子，这条与版本无关；先用 `sympy.factorint(p-1, limit=10**6)` 验光滑性，再决定要不要上 Pollard，比盲跑分解快。
- **验证**：用题目参数跑一次小规模对拍——`p ∈ {2,3,5,7}`、`x` 与 `y` 小于 40、`n` 小于 9，断言 `lte(x,y,n,p) == vp(x**n - y**n, p)` 全过；再 `sage -c "print(valuation(3**40-2**40, 5))"` 与 `gp -q` 里的 `valuation(3^40-2^40, 5)` 对照，一致即说明公式与工具都没漂。

## 攻击链与解题流程

### Step 1：把题目目标翻译成赋值问题

**目的**：确认要求的量是 `v_p(expr)` 还是某个具体的数，避免用错工具。
**命令**：`python -c "from sympy import factorint;print(factorint(2**20-1))"`，手工验证 `v_p` 与题面数字是否吻合。
**失败分支**：若题面要的是"模多少余几"而不是指数，则本文不适用，转同余/CRT 方法。

### Step 2：核查 LTE 前提

**目的**：`p | x-y`、`p ∤ x`、`p ∤ y` 三条前提决定公式是否成立，错一条结果就全错。
**命令**：`python -c "x,y,p=...,...,...;print((x-y)%p, x%p, y%p)"`，三个值必须分别是 0、非 0、非 0。
**失败分支**：`p | x` 时直接得 `v_p = 0`（除非 `y` 也被 `p` 整除，需先约去公因子）；`p ∤ x-y` 时改算阶 `ord_p(x/y)`。

### Step 3：按 p 的奇偶与 n 的奇偶选公式

**目的**：`p = 2` 与 `n` 偶数是唯一会多出 `v_p(x+y) - 1` 项的分支，必须先分流。
**命令**：`python -c "print(lte(x,y,n,p))"`，再用 `vp(x**n - y**n, p)` 对拍小参数。
**失败分支**：对拍不一致时，检查是否 `n` 的奇偶判断写反，或 `x + y` 忘记取绝对值导致负号影响。

### Step 4：把结论用于求根/求因子

**目的**：把赋值结论转成实际可用的 `p^k` 模数、Hensel 根或 `gcd` 因子。
**命令**：`python -c "print(hensel_root(c,e,p,k,a0))"`；或 `python -c "from math import gcd;print(gcd(x**n-y**n, N))"`。
**失败分支**：`gcd` 返回 1 或 `N` 时，说明 `p` 不整除该表达式或同时整除两个因子；改换 `x, y` 的构造，或对 `N` 做小素数试除。

### Step 5：回代验证并组合明文

**目的**：确认求出的根/因子真的满足原同余式，再用 CRT 与解密还原 flag。
**命令**：`python -c "assert pow(m, e, N) == c; print(bytes.fromhex(hex(m)[2:]))"`。
**失败分支**：验证失败时，检查是否遗漏其它分支根（`gcd(e, p-1) > 1` 时有多解），把每个根都组合一遍再筛选可打印明文。

## 常见变体与绕过

- **p = 2、n 偶**：多出 `v_2(x+y) - 1` 项；判据是 `x, y` 同为奇数且 `n` 偶，套奇素数公式会少 1。
- **加法版 LTE**：`n` 为奇数且 `p | x + y`；判据是表达式为 `x^n + y^n`，指数换成 `v_p(x+y)+v_p(n)`。
- **p ∤ x - y**：LTE 完全不适用；判据是 `(x-y) % p != 0`，需改用 `ord_p(x·y^{-1})`。
- **素数幂模数**：`N = p^k`；判据是 `iroot(N, k)` 为整数，`φ` 用 `p^{k-1}(p-1)`。
- **N = p²q**：`φ` 与 `e` 可能不互素；判据是 `gcd(e, φ) > 1`，需在 `p²` 上 Hensel 求根再 CRT。
- **多项式根数爆炸**：`p | e` 时 `x^e ≡ c mod p^k` 的根数不受 `gcd(e, p-1)` 约束；判据是 `e % p == 0`，需单独枚举。
- **Teichmüller 分解**：`x = ω(x)·⟨x⟩`；判据是需要在 `Z_p^×` 上做离散对数，先拆成模 `p` 部分与 `1+pZ_p` 部分。
- **p-adic 对数求解指数**：`a^n ≡ b mod p^k`；判据是 `a ≡ 1 mod p`，则 `n ≡ log(b)/log(a) mod p^{k-1}`。
- **光滑性不足**：`p-1` 有一个大素因子；判据是试除到 `10^6` 后余数仍 > 1，改用 stage 2 或 ECM。
- **负指数/有理数**：`v_p(a/b)` 需延拓定义；判据是表达式含除法，先分别算分子分母的赋值再相减。

## 工具与脚本模板

- `python -c "while n%p==0: n//=p"`：手写 `v_p`，无依赖，适合快速验证。
- `sympy.factorint(n)`：小整数分解，用来确认赋值与素因子结构。
- `gmpy2.iroot(N, k)`：判断并求 `k` 次整数根，识别素数幂模数。
- `gmpy2.gcd` / `math.gcd`：Pollard p-1 与幂差分解的收尾步骤。
- SageMath `Zp(p)`：p-adic 数域，直接支持 `log`、`exp`、`valuation`。
- SageMath `Zp(p, prec=k)`：指定精度的 p-adic 环，用于 `mod p^k` 求根。
- SageMath `x.nth_root(e, all=True)`：在有限域/整数环中枚举全部 `e` 次根。
- PARI/GP `znlog`、`sqrt`、`factormod`：模 `p` 下的离散对数与求根，速度快。
- `pow(base, exp, mod)`：Python 内建模幂，Hensel 每步都用它。
- PARI/GP `polrootspadic(f, p, k)`：直接在 `Z_p` 上求多项式的根，省去手写提升。
- `crypto-attacks`：含 Pollard p-1、Hensel 相关实现的 Python 库。
- `RsaCtfTool`：先用它扫一遍，覆盖素数幂、小 `d`、共模等常见 RSA 变体。

```python
#!/usr/bin/env python3
# 依赖：无（仅标准库）。用 LTE 反推因子并做 Hensel 求根
from math import gcd

def vp(n, p):
    n, k = abs(n), 0
    while n % p == 0:
        n //= p
        k += 1
    return k

def factor_via_lte(N, x, y, n):
    """若 p | x-y 且 p | N，gcd(x^n - y^n, N) 会带出 p 的幂"""
    d = gcd(pow(x, n, N) - pow(y, n, N), N)
    return d, vp(d, 2) if d > 1 else 0

def hensel(c, e, p, k, a0):
    pk, a = p, a0 % p
    for _ in range(k - 1):
        f = (pow(a, e, pk * p) - c) % (pk * p)
        t = (-(f // pk) * pow(e * pow(a, e - 1, p) % p, -1, p)) % p
        a, pk = (a + t * pk) % (pk * p), pk * p
    return a

if __name__ == "__main__":
    # 自检：p=7, x=3, y=10, n=5 -> v_7(3^5-10^5)
    print(vp(3**5 - 10**5, 7), 1 + vp(5, 7))
    print(hensel(c=5, e=3, p=7, k=4, a0=3))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 算出的指数比暴力小 1 | `p=2` 且 `n` 为偶数，漏了 `v_2(x+y)-1` | 单独走 `p=2` 分支并对拍 |
| `v_p(x^n-y^n)` 结果为 0 但题面说能整除 | `p ∤ x-y`，LTE 前提不成立 | 改算 `ord_p(x/y)` 再判断 |
| Hensel 提升中途断言失败 | 初值 `a0` 不是 `mod p` 的根 | 先穷举 `mod p` 的所有根 |
| 模 `p^k` 只解出一个根 | `gcd(e, p-1) > 1` 时本应多根 | 枚举 `mod p` 全部根分别提升 |
| `iroot` 判定素数幂误报 | 浮点开方精度不足 | 用 `gmpy2.iroot` 的精确整数版本并回代 |
| Pollard p-1 无结果 | `p-1` 含大素因子，非光滑 | 提高 `B` 或改用 stage 2/ECM |
| p-adic log 报不收敛 | `p=2` 时要求 `v_2(x) ≥ 2` | 先平方或换变量再取对数 |
| 负号导致赋值错 | `v_p(-a) = v_p(a)` 但代码里未取绝对值 | 计算前统一 `abs()` |

验证：`vp(x**n - y**n, p)` 与 `lte(x,y,n,p)` 在 100 组小参数上完全一致，才算"公式实现正确"。
验证：Hensel 提升后的根满足 `pow(root, e, p**k) == c % p**k`，才算"提升成功"。
验证：`gmpy2.iroot(N, k)` 返回 `(p, True)` 且 `p**k == N`，才算"素数幂判定成立"。
验证：Pollard p-1 得到的 `d` 满足 `1 < d < N` 且 `N % d == 0`，才算"因子有效"。
验证：CRT 合并后的明文满足 `pow(m, e, N) == c`，才算"根组合正确"。
验证：对同一 `n` 的两种算法（LTE 与暴力小例）结果一致，才算"没有分支遗漏"。

## 进阶方向

- 实现 stage 2 的 Pollard p-1，测量 `B1=10^6` 下对随机 `p-1` 的成功率曲线。
- 对比 `x^e ≡ c mod p^k` 在 `p | e` 与 `p ∤ e` 两种情形的根数分布，给出统一的计数公式。
- 用 p-adic 对数实现 `a^n ≡ b mod p^k` 的指数求解，并与暴力 `mod p` 离散对数对比复杂度。
- 研究 Teichmüller 分解在 `p = 2` 时的退化形式，构造"单位分解失败"的反例。
- 把 LTE 用于构造"幂差分解"的自动化脚本：给定 `N` 与一组 `(x, y, n)` 批量试 `gcd`。
- 分析 `N = p^2 q` 下 `e` 与 `φ` 不互素时的完整解密流程（Hensel + CRT + 多解筛选）。
- 验证 `v_p(C(n,j))` 的 Kummer 定理实现，用于精确截断二项式展开的项数。

## 参考来源

- Wikipedia：Lifting-the-exponent lemma，LTE 三种情形与证明，https://en.wikipedia.org/wiki/Lifting-the-exponent_lemma （访问于 2026-12-13）
- Wikipedia：P-adic valuation，赋值的定义与基本性质，https://en.wikipedia.org/wiki/P-adic_valuation （访问于 2026-12-13）
- Wikipedia：Hensel's lemma，提升条件与迭代公式，https://en.wikipedia.org/wiki/Hensel%27s_lemma （访问于 2026-12-13）
- Wikipedia：p-adic number，p-adic 展开与收敛性，https://en.wikipedia.org/wiki/P-adic_number （访问于 2026-12-13）
- SageMath 官方文档：p-adic 数与多项式求根接口，https://doc.sagemath.org/html/en/reference/padic/ （访问于 2026-12-13）
- Wikipedia：Smooth number，光滑数与 Pollard p-1 的前提，https://en.wikipedia.org/wiki/Smooth_number （访问于 2026-12-13）
- Wikipedia：Pollard's rho algorithm，与 p-1 方法互补的因子分解，https://en.wikipedia.org/wiki/Pollard%27s_rho_algorithm （访问于 2026-12-13）
- jvdsn/crypto-attacks：Pollard、Hensel 与模根求解的实现合集，https://github.com/jvdsn/crypto-attacks （访问于 2026-12-13）
