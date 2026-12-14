---
title: "CTF Crypto - 小群攻击与无效曲线"
categories: ["crypto"]
topics:
  - "群阶分解与 Pohlig-Hellman"
  - "小子群约束与点校验缺失"
  - "无效曲线攻击与 CRT 恢复私钥"
  - "扭曲曲线攻击与 cofactor"
  - "Curve25519/Ed25519 的低阶点"
  - "实现库的校验行为差异"
signals:
  - "服务端接受任意点坐标并返回 d*P 或它的 x 坐标"
  - "曲线 #E 分解出小因子，cofactor h > 1"
  - "代码里没有 assert P in E / E.is_on_curve(P) 这类校验"
  - "Curve25519/Ed25519 实现，cofactor = 8，未做全零输出检查"
  - "接口只返回成功/失败，或只回传截断的共享密钥"
  - "实现只固定曲线参数 a，b 来自输入或可被替换"
  - "私钥 d 的位宽已知（如 256 位），可用 CRT 拼接出唯一值"
  - "Sage 中 E.order().factor() 出现 2、3、5、7、11 等小素数"
load_when: "题目允许提交任意点、只返回 d*P 的部分信息，或曲线 cofactor 大于 1 且实现未做点校验时加载本文"
---

# CTF Crypto - 小群攻击与无效曲线

> **适用版本**：SageMath 9.0–10.4、Python 3.8+（`sympy.ntheory.modular`）、libsodium 1.0.18+、OpenSSL 3.0+、BoringSSL（X25519 全零检查）
> **最后更新**：2026-12-13
> **覆盖**：群阶分解与 PH、小子群约束、无效曲线、扭曲攻击、Curve25519 cofactor、CRT 恢复私钥、库校验行为
> **参考**：RFC 7748、RFC 8032、SEC 1 v2、SafeCurves、Biehl–Meyer–Müller 2000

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

1. 看到服务端收点、返回值形如 `d*P` 的坐标（或哈希后的一位/两位），说明这是一个**逐次询问的 oracle**，小群攻击的前提成立。
2. 看到 `E.order().factor()` 里出现 2、3、5、7、11、13 这类小素数，说明曲线群有小子群，可以直接用曲线自身的点做「小子群约束」。
3. 看到 `cofactor > 1`（Curve25519 / Ed25519 为 8，Curve448 为 4），说明存在阶为 2/4/8 的低阶点，是否可利用取决于实现有没有做子群校验。
4. 看到 `assert P in E`、`E.is_on_curve(P)`、`n*P == E(0)` 三行中**缺任意一行**，说明点校验不完整，无效曲线或小子群至少有一条路。
5. 看到点加/点倍公式里只出现 `a`（如 `a = -3`、`a = 486662`），`b` 只在构造时用一次，说明攻击者可以换 `b` 构造「同 `a` 不同曲线」，这是无效曲线攻击的硬条件。
6. 看到接口返回「点是否在曲线上」以外的错误信息，或返回 `d*P` 但把 `y` 截断成 `x`，说明信息量被压缩，需要用多个小因子逐个取模。
7. 看到私钥 `d` 的位宽固定（256/384 位），说明只要凑够 `∏ l_i > 2^256` 的同余式就能 CRT 出唯一解。
8. 看到验证代码里有 `h*P == O`（`h` 为 cofactor）但没有 `n*P == O`，说明只做了 cofactor 清理，没做「点在主子群里」的检查，仍可能被无效曲线绕过。
9. 看到 Ed25519 验签未拒绝小阶公钥 `A`，说明存在公钥代换类问题，但**单独伪造签名仍受哈希约束**，不要指望一步到位。
10. 看到 `p` 很大但 `#E` 只有 50 位，或者 `#E` 有 2^20 级别的因子，说明可以直接 BSGS，不必上无效曲线。

**决策（看到 X → 下一步做什么）**

- 有 oracle 且 `#E` 含小因子 → 先试**曲线自身**的小阶点，成本最低。
- 曲线自身 `#E` 是素数（`h = 1`）但服务端不校验点 → 转无效曲线，换 `b` 造小阶子群。
- 接口只给 `x` 坐标（Montgomery/x-only）→ 用扭曲曲线 `E'` 上的点，`#E' = 2p + 2 - #E`，同样找小因子。
- 每个小因子都拿到了 `d mod l` → 立刻 CRT，`∏ l > 2^bits(d)` 就收工；不够就继续找更大的 `l`。
- 服务端会拒绝不在曲线上的点 → 说明有校验，改走「曲线自身小阶点 + cofactor 清理」路线。
- 拿到 `d` 后先 `d*G == 公开公钥`，对上了再解密，别急着解 flag。
- 响应里只有「成功/失败」布尔 → 这是判定 oracle，退化成逐比特泄露，改用二分/逐位攻击，不是 CRT 路线。

**补测清单（按序执行，命中即止）**

1. `E.order().factor()` 是否含 ≤ 2^40 的因子？命中 → 曲线内小子群。
2. `E.order()` 是否素数且 `cofactor == 1`？是 → 只能走无效曲线。
3. 服务端是否接受 `(x, y)` 且不做 `is_on_curve`？命中 → 无效曲线。
4. 服务端是否只收 `x`？命中 → 扭曲曲线。
5. 私钥位宽是否已知、`∏ l` 是否够大？决定了要收集多少轮。
6. 以上都失败 → 目标库里其实做了完整校验，回到题目的其它泄漏点（时序、错误码、nonce）。

## 核心知识点

### 群阶分解与 Pohlig–Hellman

- Pohlig–Hellman 把 `n = ∏ l_i^{e_i}` 上的 DLP 拆成每个 `l_i^{e_i}` 子群上的子问题，总代价 `O(Σ e_i (log n + √l_i))`。
- 实现要点：把 `G, P` 同时乘 `n / l_i^{e_i}` 投影到 `l_i^{e_i}` 阶子群，在该子群里解出 `d mod l_i^{e_i}`，最后 CRT。
- `√l_i` 那一步用 BSGS（Sage 的 `discrete_log` 自动选），`l_i` 小于 `2^40` 时基本秒级。
- 子群投影会丢掉「不属于该子群」的分量，所以每个因子必须独立算，不能复用同一对点。
- CRT 的前提是模数两两互素（素因子幂天然互素），且 `∏ l_i^{e_i} > d` 才能唯一确定 `d`。
- 若 `#E` 光滑但 `ord(P)` 只是其中一部分，模数要用 `ord(P)` 的分解，不是 `#E` 的。
- 一个常见误区：`E.order()` 光滑不代表 `G` 的阶光滑；先 `G.order()` 再分解，别省这一步。
- PH 与「小群攻击」在数学上是同一件事，区别只在于「点是不是合法的」：合法点做 PH 是正常算法，非法点做 PH 是攻击。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 曲线内小阶点 | `#E` 含小因子 `l` | 取 `P = (h/l) * random_point`，用 `d*P` 解 `d mod l` |
| 无效曲线 | `h = 1` 或校验缺失 | 固定 `a`、换 `b`，在 `E'` 上找 `l` 阶点 |
| 扭曲曲线 | 接口只给 `x` | 用 `E'`（`#E' = 2p+2-#E`）上的点 |
| 私钥范围已知 | `d < 2^256` | 收集 `∏ l > 2^256` 后 CRT |
| 响应是布尔 | 只有成功/失败 | 改逐比特判定，不是 CRT |

```python
  # Pohlig-Hellman（Sage）：n 光滑时把 DLP 拆开
from sympy.ntheory.modular import crt
res, mods = [], []
for l, e in factor(n):
    pe = l**e
    Gi, Pi = G * (n // pe), P * (n // pe)      # 投影到 l^e 阶子群
    res.append(ZZ(discrete_log(Pi, Gi, ord=pe)))
    mods.append(pe)
d = ZZ(crt(res, mods)[0]) % n
assert d * G == P
```

### 小子群约束（small subgroup confinement）

- 定义：攻击者提交一个**阶为小素数 `l`** 的合法点 `P_l`，拿到 `d*P_l`，于是 `d mod l` 可暴力/BSGS 求出。
- 前提只有两个：该点确实在曲线上，且服务端没有拒绝它（很多实现只检查「在曲线上」，不检查「在主子群里」）。
- 构造 `l` 阶点：`P_l = (h / l) * R`，`h = #E`，`R` 为随机点；若结果不是 `l` 阶就重抽。
- 只要 `l` 是 `#E` 的因子且 `l ∤ h`，就一定能造出来；`#E` 素数时这条路走不通，才需要无效曲线。
- 服务端若返回 `d*P_l`，信息量是 `d mod l`；若返回 `(d*P_l).x` 的哈希，同样可用（枚举 `l` 个候选比对）。
- 防御：验证 `n*P == O`（`n` 为主子群阶），或直接拒绝所有非主子群点；只做 `is_on_curve` 是不够的。
- 一个容易忽略的点：`l = 2` 通常最便宜，能直接拿到 `d` 的奇偶性，对后续 CRT 与分支搜索都省事。
- 若 `l` 很小（2、3），一轮就能定一个比特以上，但要凑够 `∏ l > 2^bits(d)` 往往需要几十轮不同 `l`。

### 无效曲线攻击（invalid curve）

- 机制：椭圆曲线点加公式里只用到 `a`（短 Weierstrass 的 `x³ + a*x + b` 中 `b` 只影响「点是否在曲线上」），所以固定 `a`、任意换 `b`，公式仍然给出某个群 `E'_b` 上的正确运算。
- 攻击者选 `x, y`，反算 `b' = y² - x³ - a*x mod p`，得到一条新曲线 `E'`，其阶 `#E'` 通常有不同的小因子。
- 对每个想要的小素因子 `l`，反复换 `b'` 直到 `l | #E'`，再在 `E'` 上取 `l` 阶点提交。
- 得到 `d mod l` 后 CRT；因为各轮用的 `l` 互素，拼起来就是 `d mod ∏ l`。
- 硬条件：服务端**不校验点是否在原曲线上**，且点加实现确实只用 `a`。若实现把 `b` 也带进公式（如某些射影坐标写法），攻击失效。
- 该攻击最早由 Biehl、Meyer、Müller 在 2000 年针对「故障/无效曲线」提出，是智能卡时代的经典。
- 与「小群攻击」的关系：无效曲线是「造一个合法的小阶点」，小群攻击是「用已有的小阶点」，后者是前者的子集。
- 防御：点校验 + 子群校验 + 使用带 `b` 的完整公式（如 Montgomery ladder 天然只用曲线常数，需额外校验）。

### 扭曲曲线攻击（twist）

- 对 `x`-only 接口（X25519 风格），给定 `x` 后 `y` 有两个解，一个在 `E` 上，一个在二次扭曲 `E'` 上。
- `E'` 的阶满足 `#E + #E' = 2p + 2`（`p` 为基域大小），所以 `#E'` 的小因子与 `#E` 完全不同。
- 若实现不做「点是否在 `E` 上」的检查（x-only 本来就没法检查），攻击者提交 `E'` 上的小阶点，同样拿到 `d mod l`。
- Curve25519 的 `#E = 8*l`（`l ≈ 2^252`），twist 的阶是 `4*l'`（`l'` 为另一个 253 位素数），所以 twist 上有 4 阶点可用。
- 防御：X25519 的标准做法是**clamp 标量**（`d` 强制为 8 的倍数）并**拒绝全零输出**，两者缺一不可。
- clamp 让 `d ≡ 0 (mod 8)`，阶为 8 的点直接乘成无穷远，所以不再泄露 `d mod 8`；但如果实现自己实现标量乘、忘了 clamp，泄漏立刻回来。
- twist 攻击也适用于「压缩点」格式的接口：解压时若接受 `y` 不在 `E` 上的点，等于给了攻击者 `E'` 的入口。

### Curve25519 / Ed25519 的 cofactor 与低阶点

- Curve25519：`p = 2^255 - 19`，`#E = 8 * l`，`l = 2^252 + 27742317777372353535851937790883648493`（素数），cofactor 为 8。
- Ed25519 用同一条曲线的 Edwards 形式，cofactor 也是 8；验签若用 cofactored 方程 `[8][S]B = [8]R + [8][k]A`，对小阶 `A` 的容忍度更高。
- 小阶点（`u` 坐标，来自公开测试向量）：`0`（2 阶）、`1`（4 阶）、`p-1`、以及两个 8 阶点 `325606250916557431795983626356110631294008115727848805560023387167927233504` 与 `39382357235489614581723060781553021112529911719440698176882885853963445705823`。
- 这些常量用之前必须验证：`P = E.lift_x(u)`，确认 `P.order()` 是 2/4/8 再用，不同曲线模型（Montgomery vs Edwards）的 `u` 语义不同。
- RFC 7748 明确要求：X25519 输出为全零时必须报错，因为全零意味着输入是低阶点（共享密钥退化为 0）。
- clamp 的三个操作：`k[0] &= 248`、`k[31] &= 127`、`k[31] |= 64`；它保证标量是 8 的倍数且最高位固定，副作用是 `d` 的高位信息被固定。
- Ed25519 的公钥是 `A = [s]B` 的压缩形式，若验签不检查 `A` 是否在主子群，某些多方协议（聚合、批量验证）里可以用小阶 `A` 制造「验证通过但签名与他人无关」的效果。
- 单独用小阶 `A` 伪造一条签名需要满足 `R = -[k]A` 且 `k = H(R‖A‖m)`，是概率 1/2^252 的不动点问题，**不构成实际攻击**；写题解时不要夸大成「一行伪造」。

### 实现库行为与防御

- OpenSSL 3.x 的 `EC_POINT_oct2point` + `EC_GROUP_check` 默认做曲线校验，但显式参数（`-param_enc explicit`）历史上出过问题（CVE-2020-0601 的同类模式）。
- libsodium 的 `crypto_scalarmult` 会拒绝全零输出（返回 -1），但 `crypto_scalarmult_curve25519` 的原始接口不拒绝低阶输入。
- BoringSSL 在 X25519 里对全零输出返回错误；Go 的 `crypto/ecdh` 会检查点是否在曲线上并拒绝低阶点。
- Python 的 `cryptography` 库在 `EllipticCurvePublicKey.from_encoded_point` 时会做曲线校验，但**不检查子群**（对 cofactor 曲线）。
- 自研实现最常见的漏洞组合：`is_on_curve` 有、`n*P == O` 没有；或者只对 `y` 做了范围检查（`0 <= y < p`）。
- 防御清单：点校验 → 子群校验（`n*P == O`）→ cofactor 清理（`h*P`）→ 拒绝无穷远点 → 拒绝全零共享密钥。
- 只做 cofactor 清理（`P ← h*P`）而不做子群校验，仍会接受「`h` 倍之后落在主子群里」的无效曲线点，两者不能互相替代。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Pohlig–Hellman、无效曲线、扭曲曲线的数学前提）｜L2 实现/库层（SageMath、libsodium、OpenSSL、sympy 的具体校验行为）｜L3 工具/环境层（交互时限、私钥位宽、oracle 返回形态）｜L4 题型/出题层（还给不给任意点、返回 `dP` 还是只返回布尔）。
- **L1｜Pohlig–Hellman 与群阶分解**：仍然成立。`n = ∏ l_i^{e_i}` 的拆分与 CRT 拼回是纯算法，Sage 10.7（2025-08）的 `discrete_log` 仍自动选 BSGS，`l_i` 不超过 `2^40` 时秒级；判据是 `E.order().factor()` 的最大素因子，不是“曲线看起来够大”。
- **L1｜无效曲线攻击（Biehl–Meyer–Müller）**：条件可用。固定 `a`、换 `b` 造同 `a` 小阶曲线的做法没变，但要求目标既不校验 `is_on_curve` 也不绑定曲线参数；2023 年后 OpenSSL 3.x、libsodium 与 Go 的 crypto/ecdh 都做了点校验或参数绑定，这条路只活在自实现服务里。
- **L1｜Curve25519 低阶点与全零输出**：窗口收窄。RFC 7748 要求实现检查全零共享密钥，libsodium 1.0.18 的 `crypto_scalarmult` 对全零返回 -1，TLS 1.3（RFC 8446 §7.4.2）更要求直接 abort；所以“提交小阶点看响应”只对没做检查的题目成立。
- **L1｜Ed25519 的非严格验签**：条件可用。RFC 8032 要求严格解码 `S` 与 `A`，但部分链上实现仍接受非规范 `S` 或忽略小阶 `A`（ZIP-215 一派的宽松解析），2023 年前后仍在生产代码里出现；判据是同一签名改一个高位比特后是否还验得过。
- **L2｜libsodium 1.0.18 及以后**：仍然成立。`crypto_scalarmult` 与 `crypto_scalarmult_ed25519` 都会拒绝小阶点与全零输出，是最快的本地基线；题目若声称“库已校验”，先在本地用同版本复现一次，对不上说明它用的是别的语言绑定。
- **L2｜SageMath 10.7（2025-08）的接口稳定性**：仍然成立。`E.order().factor()`、`E.is_on_curve()`、`G.order()` 未变，128–256 位素域求阶走 SEA 秒级；但 `E.abelian_group()` 在大曲线上会退化到极慢路径，用它判“群是否循环”时只在小曲线上跑。
- **L2｜OpenSSL 3.x 的点解码校验**：条件可用。`EC_POINT_oct2point` 会检查点在曲线上，走 octet-string 解码的路径天然挡掉无效曲线；但直接设坐标一类的路径是否校验随版本而变，判断“目标库帮我挡了”必须在对应版本上实测，不能照文档推断。
- **L2｜sympy 1.13（2024-07）的 crt**：仍然成立。`sympy.ntheory.modular.crt` 仍返回 `(res, mod)` 二元组，模数非互素时返回空列表；所以 CRT 前必须确认各 `l_i` 两两互素（素因子幂天然满足），否则空结果会被误读成“解不出来”。
- **L3｜交互时限与轮数估算**：条件可用。2–3 分钟连接窗口决定了能问多少轮，`∏ l_i > 2^bits(d)` 要先算清需要几个因子再开跑；256 位私钥用 2、3、5、7 这类小因子凑不满，必须找 `2^40` 量级的子群，成本差一个数量级。
- **L4｜题型迁移**：仍然成立。2018–2022 多为“给曲线参数、oracle 返回 `dP`”；2023 年后常见“只回 x 坐标”或“只回布尔”的压缩 oracle，分别对应本文的扭曲曲线分支与逐比特分支，先看响应形态再选攻击路线。
- **验证**：先 `sage -c "print(version())"` 对齐版本，再对题面曲线跑 `E.order().factor()`、`E.is_on_curve(P)`、`G.order()` 三条；同时用一个已知低阶点喂给目标接口，如果它照常返回共享密钥而本地 `crypto_scalarmult` 判为无效，说明目标没做子群检查，本文的小子群路线仍成立。

## 攻击链与解题流程

### Step 1：摸清 oracle 的输入输出

**目的**：确定「能不能提交任意点」「返回什么信息」「有没有校验」，这三点决定后续走哪条分支。
**命令**：

```bash
nc target 1337            # 先手工交互，记录提示语与输入格式
python3 -c "print('x y' )" | nc target 1337   # 确认是否接受十六进制/十进制
```

**失败分支**：连接超时或需要 POW → 先解决 POW（`hashcash`），协议是 JSON 就先抓一份样例；服务端对畸形输入直接断开 → 说明点解析有校验，改用「合法但小阶」的点探测（第一次先发 `G` 本身，确认基线响应）。

### Step 2：分解群阶并列出可用小因子

**目的**：知道 `#E` 有哪些小素因子，决定是曲线内攻击还是必须造无效曲线。
**命令**：

```python
E = EllipticCurve(GF(p), [a, b])
fac = E.order().factor()
print(fac, E.order() == p, gcd(8, E.order()))
print([l for l, e in fac if l < 2**40])
```

**失败分支**：`E.order()` 太大算不动 → 用 `p` 附近的 Hasse 区间 + 小因子试除，或直接对候选 `l` 做「`l | #E` 概率筛」（随机点乘 `#E_guess/l`）；`#E` 是素数 → 直接跳到 Step 3 的无效曲线分支。

### Step 3：构造小阶点（曲线内或无效曲线）

**目的**：拿到一个阶为 `l` 的点，且服务端会接受它。
**命令**：

```python
l = 7
while True:
    P = E.random_point() * (E.order() // l)
    if P != E(0) and P.order() == l:
        break
  # 无效曲线分支：固定 a，换 b
b2 = (y*y - x**3 - a*x) % p
E2 = EllipticCurve(GF(p), [a, b2]); print(E2.order().factor())
```

**失败分支**：`E.order() % l != 0` → 该 `l` 不可用，换下一个；无效曲线连试 200 次都没有小因子 → 换 `l` 的集合（优先 2、3、5、7、11），或改用 twist；服务端拒绝该点 → 说明校验存在，回到 Step 1 重新确认是「曲线校验」还是「子群校验」，后者可以用 `h` 倍点绕过。

### Step 4：逐因子取模并用 CRT 拼接

**目的**：把每轮的 `d mod l` 合成完整的 `d`。
**命令**：

```python
from sympy.ntheory.modular import crt
res, mods = {}, {}
for l, P_l in my_points.items():
    R = oracle(P_l)                     # 返回 d*P_l
    res[l] = ZZ(discrete_log(R, P_l, ord=l))
d = ZZ(crt(list(res.values()), list(res.keys()))[0])
```

**失败分支**：`∏ l < 2^bits(d)` → 解不唯一，补更多因子或对候选做区间搜索；某个 `l` 上 `discrete_log` 报错 → 该点阶不是 `l`（可能 `l² | #E`），改用 `ord=P_l.order()` 并把模数换成 `l^e`；`crt` 报不互素 → 有小因子重复，去重后再拼。

### Step 5：验证私钥并解出明文

**目的**：确认 `d` 就是服务端的私钥，再走解密流程。
**命令**：

```python
assert d * G == pub, "CRT 结果不对，回 Step 4 补因子"
print(bytes.fromhex(hex(int(d))[2:]))
```

**失败分支**：`d*G != pub` 但 `(d + ∏l)*G == pub` → 模数乘积不够，补因子；`d*G == -pub` → 符号问题，试 `∏l - d`；明文乱码 → flag 可能由 `d` 派生（`sha256(d)`、`d` 的坐标点），按题目描述换解码。

## 常见变体与绕过

- **曲线内小阶点**：`#E` 含小因子；判据是 `E.order() % l == 0` 且 `l < 2^40`，一轮拿 `d mod l`。
- **无效曲线（同 `a` 换 `b`）**：`#E` 素数但实现只用 `a`；判据是服务端接受 `(x, y)` 且 `b' = y² - x³ - ax` 能构造出含小因子的 `#E'`。
- **扭曲曲线**：接口只给 `x`；判据是返回的共享密钥只有 `x` 分量，用 `#E' = 2p + 2 - #E` 找小因子。
- **`l²` 因子**：`#E` 含 `l²` 时一轮能拿 `d mod l²`；判据是 `E.order() % (l*l) == 0`，模数要写 `l**e` 不是 `l`。
- **判定 oracle**：只返回「成功/失败」；判据是响应只有布尔值，改用逐比特泄露 + 二分，不适用 CRT。
- **哈希后的 oracle**：返回 `sha256(d*P)` 的前缀；判据是输出定长且不可逆，改为枚举 `l` 个候选比对哈希。
- **Montgomery ladder 自研实现**：只用 `x`、不做 clamp；判据是代码里没有 `& 248` 之类的位运算，低阶 `u` 直接泄露 `d mod 8`。
- **混合坐标实现**：点加用射影坐标但 `b` 被预先算进常量；判据是换 `b` 后服务端报「点不在曲线上」，说明无效曲线被堵死，转 twist。
- **cofactor 清理代替子群校验**：实现只做 `h*P`；判据是代码里出现 `P * h` 而无 `P * n`，仍可用无效曲线点。
- **Ed25519 小阶公钥**：验签不拒绝小阶 `A`；判据是 `A.order()` 很小且验签通过，但单独伪造仍受哈希约束，只在多方/批量场景放大。

## 工具与脚本模板

1. `E.order().factor()`：列小因子，决定攻击面。
2. `E.random_point() * (n // l)`：造 `l` 阶点，重抽直到 `P.order() == l`。
3. `E.is_on_curve(x, y)` / `P in E`：复现服务端的校验逻辑，判断它漏了哪一步。
4. `discrete_log(R, P, ord=l)`：小群里的 DLP，`l` 小时秒解。
5. `sympy.ntheory.modular.crt`：CRT 拼接，返回 `(value, modulus)`。
6. `E.change_ring(GF(p))` + `EllipticCurve(GF(p), [a, b2])`：无效曲线构造。
7. `E.lift_x(u)`：从 `u` 坐标恢复点，用来验证小阶点常量。
8. `P.order()`：确认构造出的点阶正好是 `l`，不要用 `#E` 代替。
9. `E.abelian_group()`：看群结构，判断 `l` 是否真出现在主子群里。
10. `pari/gp`：`ellorder(E, P)`、`ellcard(E)`，与 Sage 交叉验证。
11. `openssl ec -check` / `EC_GROUP_check`：验证现实实现是否做点校验。
12. `python3 -c "from Crypto.Util.number import long_to_bytes"`：最后一步转明文。
13. `netcat` / `pwntools.remote`：与 oracle 交互，pwntools 更适合批量轮询。
14. `jvdsn/crypto-attacks`：现成的 invalid curve / small subgroup 脚本可对照。

```python
  # invalid_curve.py —— 依赖: sage + sympy
  # 场景: 服务端固定 a、接受任意 (x, y)、返回 d*P（或它的 x 坐标）
from sympy.ntheory.modular import crt

def find_curve_with_factor(a, base_b, p, l, tries=2000):
    """固定 a，随机换 b，找一条 #E' 被 l 整除的曲线"""
    for _ in range(tries):
        E2 = EllipticCurve(GF(p), [a, (base_b + randrange(1, p)) % p])
        if E2.order() % l == 0 and E2.order() % (l * l) != 0:
            return E2
    raise RuntimeError(f"找不到含因子 {l} 的曲线，换 l")

def small_point(E2, l):
    n = E2.order()
    while True:
        P = E2.random_point() * (n // l)
        if P != E2(0) and P.order() == l:
            return P

def attack(a, b, p, primes, oracle):
    residues, moduli = [], []
    for l in primes:
        E2 = find_curve_with_factor(a, b, p, l)
        P = small_point(E2, l)
        R = oracle(P)                        # 服务端算 d*P
        residues.append(ZZ(discrete_log(E2(R), P, ord=l)))
        moduli.append(l)
    d = ZZ(crt(residues, moduli)[0])
    return d, moduli

  # 用法：primes 取到 prod(primes) > 2**256，d 即为私钥
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `discrete_log` 返回 0 或报错 | 提交的点阶不是 `l`（`l²` 整除 `#E`，或点被清成无穷远） | 先 `P.order() == l` 断言，`l²` 情形把模数改成 `l^e` |
| CRT 结果对不上公钥 | `∏ l` 小于私钥位宽，解不唯一 | 补因子直到 `∏ l > 2^bits(d)`，再验证 `d*G == pub` |
| 服务端拒绝所有无效曲线点 | 实现做了 `is_on_curve` 校验 | 改曲线内小阶点，或转 twist/x-only 分支 |
| 无效曲线的 `#E'` 总没有小因子 | `p` 与 `a` 决定了 `#E'` 的分布，小因子出现概率低 | 换更多 `b`、换更大 `l` 集合，或优先试 `l = 2, 3` |
| 拿到的 `d mod l` 每隔几轮冲突 | 服务端每次用的私钥不同，或 `b` 取值被缓存 | 确认 oracle 是同一会话；每次记录实际提交的 `(a, b, x, y)` |
| 小阶点常量在 Edwards 模型上不成立 | Montgomery `u` 与 Edwards `y` 的转换公式不同 | 先用 `E.lift_x` / `montgomery_to_edwards` 验证 `P.order()` |
| X25519 攻击拿不到泄漏 | 实现做了 clamp，`d` 是 8 的倍数 | 确认有没有 clamp，没有 clamp 才能用低阶点 |
| `d*G != pub` 但 `d` 能解密 | 公钥用了不同基点或不同曲线 | 检查题目的 `G` 是否就是标准基点，`pub = d*G` 用的哪条曲线 |

验证：

1. 每个提交的点必须满足 `P.order() == l` 且 `P in E2`，两个断言都过才算构造成功。
2. 每个 `d mod l` 必须满足 `(d mod l) * P == R`，逐个回验，不能只看总 CRT。
3. CRT 结果必须满足 `d * G == pub`（或题目定义的公钥关系），这才是唯一可信判据。
4. 用小参数（`p` 32 位、`l` 3–7）完整跑一遍，与暴力 `d` 对拍，确认脚本逻辑无误。
5. `∏ l > 2^bits(d)` 必须在草稿里算清楚，否则解出的只是同余类。
6. 服务端若对同一输入返回不同结果，先排查是不是每次新建会话/重新生成私钥，攻击链才成立。

## 进阶方向

1. 无 `b` 的射影公式：找出哪些点加公式完全不依赖 `b`，据此判断某实现是否天然易受无效曲线攻击，并写一个「只喂 `x`」的测试。
2. `l²` 情形的提升：当 `#E` 含 `l²` 时，如何只用一轮 `d*P`（`P` 阶 `l²`）恢复 `d mod l²`，与两轮 `l` 的比较代价。
3. 判定 oracle 的逐比特恢复：把「成功/失败」形式的 oracle 建模成隐位泄露，写一个能在 256 轮内恢复 `d` 的脚本并统计轮数。
4. twist 与 cofactor 的交叉：对 Curve448（cofactor 4）复现低阶点列表，验证 `#E + #E' = 2p + 2` 在 `p = 2^448 - 2^224 - 1` 上的数值。
5. 库行为矩阵：对 OpenSSL 3.x、libsodium、Go `crypto/ecdh`、Python `cryptography` 分别提交低阶点与不在曲线上的点，记录「接受/拒绝/报错」的差异表。
6. Ed25519 批量验证：构造一个含小阶 `A` 的批量验证场景，验证「cofactored 方程 + 不查子群」是否真的能通过，量化概率。
7. 无效曲线在 Montgomery 形式下的推广：推导 `By² = x³ + Ax² + x` 中换 `B` 的效果，说明为什么 `x`-only 接口必须靠 clamp + 全零检查兜底。

## 参考来源

- RFC 7748: Elliptic Curves for Security（X25519/X448、clamp 规则、全零输出检查）— https://www.rfc-editor.org/rfc/rfc7748 （访问于 2026-12-13）
- RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)（Ed25519、cofactor 与验签方程）— https://www.rfc-editor.org/rfc/rfc8032 （访问于 2026-12-13）
- SEC 1: Elliptic Curve Cryptography, Version 2.0（点校验与子群校验的规范依据）— https://www.secg.org/sec1-v2.pdf （访问于 2026-12-13）
- SafeCurves: choosing safe curves for elliptic-curve cryptography（twist 安全、cofactor 与低阶点讨论）— https://safecurves.cr.yp.to/ （访问于 2026-12-13）
- SageMath 参考手册：Elliptic Curves over Finite Fields（`random_point`、`order`、`lift_x`、`abelian_group`）— https://doc.sagemath.org/html/en/reference/arithmetic_curves/ （访问于 2026-12-13）
- jvdsn/crypto-attacks（invalid curve、small subgroup 等脚本）— https://github.com/jvdsn/crypto-attacks （访问于 2026-12-13）
- Standard curve database（各标准曲线的 cofactor 与群阶）— https://neuromancer.sk/std/ （访问于 2026-12-13）
- Biehl, Meyer, Müller, Differential Fault Attacks on Elliptic Curve Cryptosystems, CRYPTO 2000（无效曲线攻击的思想源头，按题名检索）（访问于 2026-12-13）
- libsodium 文档：`crypto_scalarmult` 对全零输出的处理 — https://doc.libsodium.org/advanced/scalar_multiplication （访问于 2026-12-13）
