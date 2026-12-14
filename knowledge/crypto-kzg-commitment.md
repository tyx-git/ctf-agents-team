---
title: "CTF Crypto - KZG 多项式承诺"
categories: ["crypto"]
topics:
  - 多项式承诺
  - KZG10
  - 可信设置
  - 配对验证
  - EIP-4844
signals:
  - 题目出现 SRS / powers of tau / τ 相关常量
  - 提供 setup / commit / open / verify 四个函数
  - 承诺与打开证明都是 G1 点（压缩后 48 字节）
  - 验证式写成两次 pairing 相等，或 GT 里乘积为 1
  - 出现 trusted_setup / g1_lagrange / g2_tau / blob 等命名
  - 题干要求对同一个承诺给出两个不同的打开值
  - 出现 EIP-4844 / point evaluation precompile / 0x0a
load_when: "遇到以多项式承诺、可信设置、配对验证为核心的密码题，或需要在 KZG 上伪造或双开证明时加载本文"
---

# CTF Crypto - KZG 多项式承诺

> **适用版本**：BLS12-381 与 BN254 上的 KZG10 实现（c-kzg-4844、py_ecc、arkworks、daira/kzg）均适用
> **最后更新**：2026-12-13
> **覆盖**：KZG10 的承诺/打开/验证方程，SRS 与可信设置，Fiat–Shamir 挑战点绑定，批量打开，EIP-4844 工程细节，以及 τ 泄露、实现漏项、系数截断、SRS 退化四类 CTF 攻击
> **参考**：Kate–Zaverucha–Goldberg, ASIACRYPT 2010；EIP-4844；c-kzg-4844；py_ecc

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

**判据（命中 ≥2 条即按 KZG 处理）**

1. 题目出现 `srs`、`setup`、`powers of tau`、`[τ^i]G1` 这类字眼，或给出一长串群点作为公开参数。
2. 代码里同时有 `commit(f)`、`open(f, z)`、`verify(C, z, y, π)` 三个函数，且 `f` 的系数是 `F_r` 元素。
3. 验证式形如 `e(C - [y]G1, G2) == e(π, [τ]G2 - [z]G2)`，或等价的「两个 `GT` 元素相乘等于 1」。
4. 承诺值是 `G1` 上的点（48 字节压缩），打开证明也是 `G1` 点，验证需要 `G2` 上的点。
5. 出现 `trusted_setup`、`g1_lagrange`、`g2_tau`、`kzg_ceremony`、`blob` 等以太坊生态命名。
6. 题干要求「对同一个承诺给出两个不同的 `(z, y, π)`」——这是绑定性攻击的标准提问方式。
7. 挑战点 `z` 由 `hash(...)` 生成，但哈希输入可疑地只有 `y` 或只有 `f`。
8. 题目给的多项式次数上界与 SRS 长度不一致，或 `commit` 对系数长度没有任何断言。
9. 曲线参数被替换成小曲线/异常曲线，或 `#E` 只有一两百位——说明出题人想让你先解 `τ` 的 DLP。
10. 出现 `point_evaluation_precompile`、地址 `0x0a`、`blob_kzg_commitment`，说明在考 EIP-4844 的链上验证路径。
11. 承诺值出现在「地址」「存储槽」「calldata」等链上上下文里，且与 blob 数据一起出现，同样是 EIP-4844 路径。

**决策树**

- `τ` 以标量形式出现在源码/环境变量/日志里 → 直接走双开路线（Step 3A），不用碰配对。
- `τ` 只以 `[τ]G1`、`[τ]G2` 出现 → 先判曲线是否异常、`#E` 是否光滑；能解 DLP 就解，解不动再转实现绕过。
- SRS 退化（`[τ^0]G1 == [τ^1]G1`，即 `τ = 1`）→ 承诺只绑定系数和，构造系数和相同的两个多项式即可双开。
- `τ` 安全但 `verify` 少项（漏 `-[y]G1`、漏 `-[z]G2`、两边同时用 `G2`）→ 走实现绕过，`C = O, π = O` 往往直接通过。
- `commit` 静默截断超长系数 → 用 `f` 与 `f + x^m·h` 共享同一个 `C`，但求值不同，等价于双开。
- 挑战点可预测或被攻击者控制 → 检查能否配合任意一组「弱绑定」的哈希输入重放证明。
- 题目只要求「证明公开多项式在某点的值」且 `f` 已知 → 这是诚实路径，老老实实算 `q(x)` 提交即可，别过度设计。

**补测清单**

- 用 `C = O`、`π = O`、`y = 0`、`z = 0` 四种退化值各跑一次 `verify`，记录哪些组合被接受。
- 把 `z` 换成 `0` 或 `τ`（若泄露），观察除法是否出现除零或余数非零。
- 把 `π` 换成随机点和小阶点，确认实现是否做 `G1` 子群检查。
- 提交系数个数超过 SRS 长度的多项式，看是抛异常还是静默截断。
- 若协议用了 Fiat–Shamir，逐项删掉哈希输入里的 `C`、`z`、`y`、域分隔符，看证明能否重放。
- 把 `verify` 里的比较改成打印两个 `GT` 元素，确认比较的是群元素而不是序列化字节。

## 核心知识点

### KZG 的定位与角色分工

- KZG10 是 Kate、Zaverucha、Goldberg 在 ASIACRYPT 2010 提出的**常数大小**多项式承诺：承诺一个群元素，打开证明也一个群元素，验证只要两次配对。
- 它承诺的对象是多项式 `f(x) = Σ a_i x^i`，被 PLONK、EIP-4844 blob、部分 zkVM 用作「对一批数据的低次性证明」。
- 角色只有三个：**Setup** 产出 SRS、**Committer** 算承诺与打开、**Verifier** 用配对校验。
- 安全性分两半：**绑定性**（同一 `C` 只能对应一个多项式，计算意义下依赖 `q-SDH`）与**可靠性**（验证通过则存在次数 ≤ n 的多项式与 `C` 一致）。
- 与 Merkle 承诺相比，证明从 O(log n) 降到 O(1)，代价是需要配对曲线和一次可信设置。
- 由于依赖配对，KZG 只能跑在 BLS12-381、BN254 这类 pairing-friendly 曲线上，这也是 CTF 里常常同时考曲线攻击的原因。
- 常见同名词：`powers of tau`（SRS 生成仪式）、`Lagrange form`（直接在求值域上承诺）、`blob`（EIP-4844 的数据块）。
- CTF 里几乎不会真跑仪式，通常是硬编码一段 SRS 或让你在进程内 `setup(n)`，因此 `τ` 的泄漏面比真实协议大得多。
- 同一套 KZG 代码可以只用于「低次性证明」（如 blob），也可以用于「求值证明」（如 zkVM 的承诺），两者的验证式相同但威胁模型不同。
- 判断题目是不是 KZG，最快的信号不是名字而是**验证式**：出现两次 `pairing` 且其中一项含 `[τ]G2 - [z]G2`，基本可以直接确认。

### 承诺、打开与验证的三个方程

- Setup：取 `τ ← F_r`，公开 `SRS = ([τ^0]G1, [τ^1]G1, …, [τ^n]G1, [τ]G2)`，`τ` 必须销毁。
- 承诺：`C = [f(τ)]G1 = Σ a_i · [τ^i]G1`，注意这只是 SRS 的线性组合，不需要知道 `τ`。
- 打开：给定 `z`，令 `y = f(z)`，构造商多项式 `q(x) = (f(x) - y) / (x - z)`，证明 `π = [q(τ)]G1`。
- 校验式：`e(C - [y]G1, G2) == e(π, [τ]G2 - [z]G2)`。
- 成立的原因：`f(τ) - y = q(τ)(τ - z)`，两边在 `G1` 上取标量乘，再用配对的双线性把乘法搬进 `GT`。
- 等价改写：`e(C - [y]G1, G2) · e(-π, [τ]G2 - [z]G2) == 1`，批量验证时把所有项乘起来。
- `C`、`z`、`y` 三个量必须同时绑定：少绑 `C` 可以重放，少绑 `z` 可以重开，少绑 `y` 则任意值都能过。
- 商多项式的系数用**合成除法**从高次往低次推：`q_{i-1} = a_i + q_i · z`，边界 `q_n = 0`。

| 量 | 所在群 | 作用 |
| --- | --- | --- |
| `C` | `G1` | 承诺，绑定多项式系数 |
| `π` | `G1` | 打开证明，绑定 `q(τ)` |
| `[τ]G2` | `G2` | 验证密钥，绑定 `τ` |
| `z` | `F_r` | 打开点，交给验证方 |
| `y` | `F_r` | 声称的函数值 `f(z)` |
| `τ` | `F_r` | 秘密，泄露即绑定性失效 |

```python
def synthetic_divide(coeffs, z, y, MOD):
    # 纯 python：q(x) = (f(x) - y) / (x - z)，系数按升幂存放
    a = coeffs[:]
    a[0] = (a[0] - y) % MOD          # 先减掉 y 得到 f(x) - y
    q = [0] * (len(a) - 1)           # 商比 f 低一次
    for i in range(len(a) - 1, 0, -1):
        q[i - 1] = a[i] % MOD
        a[i - 1] = (a[i - 1] + z * q[i - 1]) % MOD
    return q, a[0]                   # 余数必须为 0
```

### 可信设置与 SRS 的四种形态

- **单点形态**：`[τ^i]G1 (i=0..n)` 加一个 `[τ]G2`，只够做单点打开，验证式就是上面那条。
- **Lagrange 形态**：直接给 `[L_i(τ)]G1`，承诺「求值向量」而不是系数向量，EIP-4844 的 blob 用的是这一种。
- **仪式产物**：`kzg_ceremony` 之类的多方计算输出了几千万个点，按文件切成 `g1_lagrange` 与 `g2_tau` 分发。
- **现算形态**：CTF 最常见的 `def setup(n): tau = random.randrange(r); ...`，风险在于 `tau` 可能被 `print`、被断言、或随机源可预测。
- SRS 至少要 `n + 1` 个 `G1` 点；安全的 `commit` 必须拒绝 `len(coeffs) > len(srs)`，否则出现截断语义。
- 真实仪式只要**任一个**参与者销毁了自己的 `τ` 份额，最终 `τ` 就不可恢复；CTF 里不会有这种保证。
- `τ` 泄露的后果要说准：知道 `τ` 的人可以对同一 `C` 给出任意多个打开值（选择 `y`，反解 `π`），但**第三方**光有 `C` 仍无法反推 `f(τ)`，那是 DLP。
- 反过来，如果一个 SRS 里所有 `[τ^i]G1` 都相等，那 `τ = 1`，承诺退化成 `[Σ a_i]G1`，绑定性几乎为零。
- 还有一类「半可信设置」：SRS 由题目现算，但只公开前 `n/2` 个点，却允许提交 `n` 次多项式，本质上是逼你利用越界系数。
- 真实仪式会附带每个点的知识证明（`G2` 上的配对检查），CTF 给的 SRS 通常没有这些附件，不要把时间花在验证 SRS 合法性上。

### Fiat–Shamir 与挑战点绑定

- 非交互版本里 `z` 必须由哈希生成，否则验证方没法相信「打开点不是事后挑的」。
- 正确写法：`z = H(域分隔符 ‖ C ‖ y ‖ 公开输入) mod r`，缺任何一项都会削弱绑定。
- 弱绑定的典型症状：`z = H(y)`、`z = H(f)`、`z` 由 `random.seed(time.time())` 产生，或干脆由选手输入。
- 只靠 `H(y)` 时，攻击者可以先选定 `y` 再凑 `z`；若同时 `verify` 漏项，往往一步到位。
- 还有一个反向错误：哈希输入包含 `π`，形成循环定义，实现只能退化成「猜一个 `z` 再自洽」，安全性反而更差。

```python
import hashlib

def derive_challenge(C_bytes, y, r, dst=b"KZG-v1"):
    # 正确写法：域分隔符 + 承诺 + 声称值，三者全部绑定
    h = hashlib.sha256(dst + C_bytes + y.to_bytes(32, "big")).digest()
    return int.from_bytes(h, "big") % r
```

- 批量打开时，随机系数 `γ_i` 也必须来自哈希，且包含每一个 `(C_i, z_i, y_i)`。
- 若 `γ_i` 可预测或允许取 0，那么只要其中一个方程成立，整批验证就可能通过。

### 批量打开与多点打开

- 多点打开：要证 `f(z_1)=y_1, …, f(z_k)=y_k`，先做插值多项式 `I(x)` 与消失多项式 `Z(x)=Π(x-z_i)`，再令 `q(x)=(f(x)-I(x))/Z(x)`。
- 多点验证：`e(C - [I(τ)]G1, G2) == e(π, [Z(τ)]G2)`，其中 `[I(τ)]G1`、`[Z(τ)]G2` 都由 SRS 线性组合得到。
- 批量打开（batch opening）是另一回事：对多个 `(C_i, z_i, y_i)` 取 `γ_i`，把 `C = Σ γ_i C_i`、`y = Σ γ_i y_i` 合并成一次验证。
- 合并后 `z_i` 不同，因此需要把 `[q_i(τ)(τ-z_i)]G1` 也线性组合起来，实现上通常要求所有 `z_i` 相同，否则要额外处理不同的 `z`。
- 批量验证的失败定位很难，遇到「批量偶尔失败」先怀疑某个 `γ_i` 为 0 或某个 `π_i` 越界。
- 单点打开与多点打开可以互相化归：多点打开本质上就是对消失多项式 `Z(x)` 做一次单点打开，只是 `[Z(τ)]G2` 需要额外算。

| 模式 | 证明个数 | 需要 SRS | 常见 bug |
| --- | --- | --- | --- |
| 单点打开 | 1 | `[τ^i]G1` + `[τ]G2` | 漏 `-[y]G1` |
| 多点打开 | 1 | 同上 | 插值多项式系数算错 |
| 批量打开 | n 个合并 | 同上 | `γ_i` 未绑定/可为 0 |
| 聚合打开 | 1 | 同上 | 分母 `(τ-z_i)` 处理不一致 |

### EIP-4844 与链上验证路径

- `blob` 是 4096 个 `F_r` 元素（每个 32 字节），合计 128 KiB，随交易传播但只保留约 18 天。
- 每个 blob 对应一个版本化哈希 `versioned_hash = 0x01 ‖ sha256(commitment)[1:]`，链上用这个哈希索引承诺。
- 承诺就是 KZG 承诺 `C = [blob(τ)]G1`，blob 被解释成**求值形式**（Lagrange 基）的多项式，而不是系数形式。
- 交易里必须同时带 `blob_kzg_commitment` 与 `blob_kzg_proof`，后者是对 `z = versioned_hash` 转成的域元素的打开。
- 链上通过预编译地址 `0x0a` 的 `point_evaluation_precompile` 验证，输入为 `versioned_hash ‖ z ‖ y ‖ commitment ‖ proof` 五段。
- 预编译返回 `1` 表示通过，失败则整个调用 revert；gas 固定，不随 blob 大小变化。
- CTF 里考这条路径时，输入布局错位（例如把 `z` 与 `y` 顺序颠倒、少写一段）常能让「本该失败」的验证看起来通过。
- 由于 `z` 由版本化哈希决定，攻击者无法自由选点，所以 EIP-4844 场景下的双开要回到 `τ` 泄漏或实现层去找。
- blob 的系数域阶是 `BLS_MODULUS`，与 BLS12-381 的标量域阶 `r` 相同，误用 BN254 的 `r` 会算出一堆看似合理但完全错的点。

### 安全假设与攻击面速查

- 绑定性 ← `q-SDH`：给定 SRS，没人能在不知道 `τ` 的情况下对同一 `C` 造出两个不同 `y` 的打开。
- 可靠性 ← `t-SDH` 与次数上界：验证通过只说明「存在某个次数 ≤ n 的多项式」，不说明它就是你以为的那个。
- 因此**次数检查**是协议层职责，不是 KZG 自带的；CTF 里常故意省掉它。
- 群检查（`C`、`π` 都在 `G1` 主子群内，非无穷远）属于实现层，省掉就给小群攻击与无穷远点留门。
- `GT` 元素的比较必须用群相等，不要比较十六进制串——不同库的 `FQ12` 系数顺序可能不同。
- 配对的两个参数顺序不能想当然，`e(G2, X)` 与 `e(X, G2)` 在不同库里签名不同，对拍一次最稳。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（KZG10 的绑定性假设与 EIP-4844 的验证方程是否变化）｜L2 实现/库层（c-kzg-4844、py_ecc、arkworks 的具体行为）｜L3 工具/环境层（可信设置文件、blob 保留期、预编译地址与 gas）｜L4 题型/出题层（双开、漏项、弱 Fiat–Shamir 哪类还常见）；配对数学最稳，工程细节与链上环境最容易整体过期。
- **L1｜KZG10 的绑定性（q-SDH）**：仍然成立。Kate–Zaverucha–Goldberg 2010 的假设与验证式 `e(C-[y]G1,G2)=e(π,[τ]G2-[z]G2)` 未被攻破，2023 年后的 CTF 攻击面仍在 `τ` 泄露、验证漏项与次数截断，而不是配对本身。
- **L1｜EIP-4844 的 point evaluation 路径**：仍然成立。2024-03-13 Dencun 主网激活后，版本化哈希 `0x01‖sha256(C)[1:]`、`blob_kzg_proof` 与 `0x0a` 预编译的布局沿用至今；`z` 由版本化哈希决定，攻击者不能自由选点，双开要回到 `τ` 或实现层。
- **L2｜BLS12-381 与 BN254 的分工**：条件可用。EIP-4844 固定 BLS12-381 与 `BLS_MODULUS`，而 0x06–0x08 的 BN254 预编译只为兼容旧合约保留；把 BN254 的标量域阶套到 blob 上会得到“看似合理但全错”的点，正文的域参数表要以曲线为准。
- **L2｜c-kzg-4844 的 Python 绑定**：仍然成立。`ckzg` 在 2024–2025 仍随共识规范更新，`blob_to_kzg_commitment` 与 `verify_kzg_proof` 可以直接当 oracle；注意它读的 `trusted_setup.txt` 是 4096 个 Lagrange 形式的 G1 点加 65 个 G2 点，长度对不上会直接报错。
- **L2｜py_ecc 手搓 KZG**：仍然成立。纯 Python 的 BLS12-381 配对仍是 CTF 最省事的路线，SageMath 只负责合成除法与插值；两个库的 `FQ12` 系数顺序不同，比较 `GT` 必须用群相等，不能比十六进制串。
- **L3｜blob 的约 18 天保留期**：窗口收窄。执行层只保留约 4096 个 epoch 的 blob，早期链上数据不能直接从执行层节点取回；复现 2024 年后的 blob 题要自备 trusted setup 与本地 blob，或改用 beacon 节点的归档接口。
- **L3｜可信设置的来源**：条件可用。2023 年 Ethereum KZG 仪式的产物仍是当前 `trusted_setup.txt` 的来源，但 CTF 更常见的是进程内 `setup(n)` 并顺手 `print(tau)`；先 `grep -n tau` 再决定是否解 DLP，比盲上配对快得多。
- **L3｜0x0a 预编译的固定成本**：仍然成立。`point_evaluation_precompile` 的 gas 固定为 50000、输入固定五段，2024 年后没有随 blob 大小变化；CTF 里输入顺序错位（`z` 与 `y` 颠倒、少一段）常让“本该失败”的验证看起来通过。
- **L4｜CTF 的 KZG 题型**：仍然成立。2023 年后 zk 主题比赛把“双开/漏项/弱 Fiat–Shamir/系数截断”做成入口，真正需要解配对 DLP 的题反而少；拿到代码先跑 `C=O`、`π=O` 四种退化值，比读论文更快定位。
- **L4｜用 BN254 复刻 blob 的旧题**：仅历史题。EIP-4844 之前的多项式承诺题常用 BN254/alt_bn128，2024 年后新题基本按 BLS12-381 出；老 writeup 里的点压缩格式与 `FQ12` 顺序不能直接搬到 blob 题上。
- **验证**：用 py_ecc 与 `ckzg` 对同一组 `(C,z,y,π)` 各验一次，两边都返回 True 才说明曲线与字节序一致；再用 `python -m dis` 或 `grep -c pairing` 确认 `verify` 真的调了配对，而不是只比较序列化字节。

## 攻击链与解题流程

### Step 1：定位接口与 SRS

- **目的**：确认 `setup/commit/open/verify` 的签名、返回格式、`τ` 与挑战点的来源，画出数据流。
- **命令**：`grep -n "def \(setup\|commit\|open\|verify\)\|tau\|srs\|blob" *.py`，再用 `python -m dis` 看 `verify` 的字节码是否真调了配对。
- **失败分支**：源码不可见（远端服务）→ 用补测清单前两条做黑盒探测；`verify` 与本地实现不一致 → 抓一次真实请求的 `C`/`π` 字节做对拍。

### Step 2：判定 τ 是否可得

- **目的**：在「恢复秘密」和「绕过验证」两条路线里二选一，别一上来就硬解 DLP。
- **命令**：`python solve.py --recover-tau`，内部先分解 `#E`，再对 `[τ]G1` 或 `[τ]G2` 跑 `discrete_log`。
- **失败分支**：`#E` 剩 200 位以上的大因子且曲线非异常 → 放弃 DLP，转 Step 3B；`τ` 在远端 → 检查 SRS 是否退化（`[τ^i]G1` 全相等即 `τ=1`），退化就直接构造系数和相同的两个多项式。

### Step 3：构造伪造证明（两条路线）

- **目的**：按 Step 2 的结论选路线——`τ` 已知走双开，`τ` 不可得走实现绕过，不要两条路混着试。
- **命令**：路线 A `python solve.py --double-open --poly f.txt --z1 2 --z2 3`；路线 B `python solve.py --forge --mode missing-term|weak-fs|truncate|small-subgroup`。
- **失败分支**：路线 A 被「只允许打开一次」挡住 → 改成同一个 `z`、两个不同 `y`；路线 B 四种模式本地都不过 → 回 Step 1 核对曲线参数与压缩点格式。

### Step 4：本地复现验证式

- **目的**：在提交前确认「伪造证明确实满足那一条等式」，而不是碰运气。
- **命令**：`python -c "from kzg import verify; print(verify(C, pi, y, z, tau_g2))"`，同时打印 `e(C-[y]G1, G2)` 与 `e(π, [τ]G2-[z]G2)` 两个 `GT` 元素。
- **失败分支**：两个 `GT` 元素不等但远端通过 → 远端实现与本地不同，逐字段打印 SRS、`z`、`y` 的字节序；本地通过但远端拒绝 → 检查是否有额外的次数/长度断言。

### Step 5：提交并写清解释

- **目的**：拿到 flag，并让 writeup 里的攻击成立链条可复现。
- **命令**：`python solve.py --submit --host <ip> --port <port>`，或把 `C/z/y/π` 按题目协议序列化后 `nc` 发送。
- **失败分支**：提交被拒但本地验证通过 → 协议序列化层（十六进制大小写、压缩标志位、点顺序）出错，用远端回显的第一个点反序列化对拍。

## 常见变体与绕过

- **τ 直接泄漏**：源码里 `tau = 0x...`、日志打印、或环境变量带出，直接双开，最省事的一类。
- **SRS 退化**：`setup` 里 `tau` 取了 1 或 0，所有 `[τ^i]G1` 相同，承诺只绑定系数和，构造两个和相同但求值不同的多项式即可。
- **验证漏项**：`verify` 写成 `e(C, G2) == e(π, [τ]G2)`，`[y]G1` 与 `[z]G2` 都没了，取 `C = O`、`π = O` 两侧同为 1，任意 `(z, y)` 都过。
- **次数上界缺失**：协议声称证明「低次多项式」，但没人检查 `len(coeffs)`，提交高次多项式让求值偏离预期。
- **系数截断/回绕**：`commit` 只遍历 `coeffs[:len(srs)]` 或对下标取模，两个不同多项式共享同一个 `C`，双开成立。
- **弱 Fiat–Shamir**：挑战点只哈希 `y` 或可被预测，配合漏项可以重放或预先构造。
- **批量打开随机系数可零**：`γ_i` 由 `random` 生成且未排除 0，单点伪造能混过整批验证。
- **τ 部分泄露**：只给了 `[τ]G2` 或仪式中间值的标量形式，配合几组等式就能解出 `τ`，之后回到双开。
- **承诺被复用为身份**：题目拿 `C` 当用户公钥却不绑定消息，可以拖别人的 `C` 来重放打开证明。
- **Lagrange 形式与系数形式混用**：`commit` 按系数组合、验证方却按求值点理解，等于承诺了另一个多项式。
- **子群/无穷远检查缺失**：`π` 或 `C` 取小阶点或 `O`，配对退化成 1，验证恒真。
- **曲线被换**：SRS 所在曲线是异常或奇异曲线，先解 `τ` 的 DLP，再回到 τ 已知路线。
- **EIP-4844 预编译**：链上 `point_evaluation_precompile` 的输入布局写错（版本化哈希、field element 编码），可能让返回值恒为 1。

## 工具与脚本模板

- `py_ecc`：BLS12-381 的群运算与配对，装完就能手搓 KZG，最适合 CTF。
- `c-kzg-4844`：以太坊官方 C 实现与 Python 绑定，`blob_to_kzg_commitment`、`verify_kzg_proof` 可直接当 oracle。
- `daira/kzg`：Rust 的 KZG10 参考实现，读源码比读论文快。
- `arkworks-rs/poly-commit`：Rust 通用多项式承诺库，KZG、IPA、Marlin 都有。
- `ethereum/research`：Python 研究代码，含 KZG 与 PLONK 的教学实现。
- `zkcrypto/bls12_381`：Rust 底层曲线运算，用来对齐压缩点格式最靠谱。
- `pkcs11`? 不用；换 `pyblst`/`blst`：高性能配对，批量验证时省时间。
- `SageMath`：`PolynomialRing(F_r)` 做合成除法、拉格朗日插值、离散对数，一步到位。
- `sympy.div`：快速核对手算的商多项式。
- `hashlib` + `secrets`：复现或测试 Fiat–Shamir 挑战点绑定强度。
- `python -m dis` / `gdb`：确认 `verify` 到底调了几次配对、有没有条件短路。
- `kzg-ceremony` 仓库：真实 powers of tau 产物与文件格式，做差分测试用。
- `ethereum/consensus-spec-tests`：官方 KZG 测试向量集，本地实现与它对拍最省事。
- `nc` / `pwntools`：提交证明，注意协议里的字节序与压缩标志位。

```python
from py_ecc.optimized_bls12_381 import G1, G2, multiply, add, pairing
r = 52435875175126190479447740508185965837690552500527637822603658699938581184513

def setup(n, tau):                     # tau 必须事后销毁
    return [multiply(G1, pow(tau, i, r)) for i in range(n + 1)], multiply(G2, tau)

def commit(srs, coeffs):               # C = [f(tau)]G1
    C = None
    for a, P in zip(coeffs, srs):
        C = add(C, multiply(P, a % r)) if C else multiply(P, a % r)
    return C

def verify(C, pi, y, z, tau_g2):       # e(C-[y]G1, G2) == e(pi, [tau-z]G2)
    lhs = pairing(G2, add(C, multiply(G1, (-y) % r)))
    rhs = pairing(add(tau_g2, multiply(G2, (-z) % r)), pi)
    return lhs == rhs
```

- 复用时把上面的 `synthetic_divide` 与一个 `poly_eval` 拼进来，`open_proof = commit(srs, synthetic_divide(f, z, y)[0])` 即可。
- 注意 `py_ecc` 的 `pairing` 参数顺序是 `(G2 点, G1 点)`，与论文写法相反，对拍一次再写死。

## 易错点与验证

| 现象 | 根因 | 处理 |
| --- | --- | --- |
| `verify` 对任何输入都返回 True | 漏掉 `-[y]G1` 项，两边同时退化为 1 | 打印两个 `GT` 元素，把 `y` 逐项回代 |
| 同一 `C` 能出两个不同 `y` 的证明 | `τ` 泄漏 / SRS 退化 / 系数被截断 | 检查 `setup` 与 `commit` 的系数处理 |
| 本地算的 `π` 在远端验证失败 | 曲线参数或压缩点格式不同 | 对比 SRS 第一个点与 `G1` 生成元 |
| 合成除法余数不为 0 | `z` 用了错误模数，或 `y != f(z)` | 断言 `poly_eval(coeffs, z) == y` |
| 配对结果与论文式对不上 | `pairing` 参数顺序写反 | 按库签名传参，别凭记忆 |
| 批量验证偶尔失败 | 随机系数 `γ_i` 为 0 或未绑定 | 用非零随机系数并写进 transcript |
| 挑战点与远端不一致 | 哈希输入的字节序或域分隔符不同 | 用同一 `C_bytes` 十六进制对拍 |
| 次数检查被绕过 | `commit` 静默截断超长系数 | 断言 `len(coeffs) <= len(srs)` |
| 商多项式中间量溢出 | 每一步没取模，Python 大整数把问题掩盖了 | 每步都对 `MOD` 取模 |
| 点算出来但配对报错 | 误用 BN254 的 `r` 处理 BLS12-381 数据 | 打印 `r` 与 `#E` 对拍 |
| 承诺与证明用了不同 SRS 前缀 | 两处 `srs` 变量被截断成不同长度 | 统一传同一个 SRS 对象 |

- 验证：`poly_eval(coeffs, z) % r == y` 才算打开点与值一致。
- 验证：`synthetic_divide(...)` 的余数为 `0` 才算商多项式正确。
- 验证：把 `C`、`π`、`y`、`z` 换成补测清单里的退化值后 `verify` 仍然拒绝，才算实现安全。
- 验证：本地复算出的 `GT` 元素与远端日志逐字节相等，才算参数一致。
- 验证：两个不同 `y` 对**同一个** `C` 都能通过，才算真的拿到双开，而不是换了个承诺。
- 验证：恢复出的 `τ` 代回 `[τ]G1 == srs[1]`，才算 DLP 解对。

## 进阶方向

- 读 `q-SDH` 假设的归约，把「`τ` 泄露 ⇒ 绑定性失效」与「第三方从 `C` 反推 `f(τ)` 需要 DLP」这两件事分清。
- 追 PLONK 的完整 transcript，看 KZG 的打开点如何被 Fiat–Shamir 绑定到所有公开输入。
- 研究 EIP-4844 的 `point_evaluation_precompile`（地址 `0x0a`）的输入布局与失败语义，这是链上唯一直接暴露 KZG 的入口。
- 对比多点打开与批量打开：一个把多个点压进一个 `π`，一个把多个证明压进一次配对，验证式与 bug 面完全不同。
- 横向比较 KZG、IPA/Bulletproofs、FRI：可信设置 vs 透明设置，O(1) vs O(log n) 证明。
- 试着构造「能通过验证但不存在对应多项式」的例子，理解为什么必须由协议层补次数上界。
- 用 `c-kzg-4844` 的测试向量做差分测试，把本地实现与官方实现对拍到完全一致。
- 读 `c-kzg-4844` 里数据可用性采样（DAS）的设计，理解为什么 blob 必须用 KZG 而不是 Merkle 承诺。

## 参考来源

1. [EIP-4844: Shard Blob Transactions](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-4844.md)（访问于 2026-12-13）
2. [ethereum/c-kzg-4844](https://github.com/ethereum/c-kzg-4844)（访问于 2026-12-13）
3. [ethereum/py_ecc](https://github.com/ethereum/py_ecc)（访问于 2026-12-13）
4. [daira/kzg](https://github.com/daira/kzg)（访问于 2026-12-13）
5. [arkworks-rs/poly-commit](https://github.com/arkworks-rs/poly-commit)（访问于 2026-12-13）
6. [ethereum/research](https://github.com/ethereum/research)（访问于 2026-12-13）
7. [PLONK: Permutations over Lagrange-bases for Oecumenical Noninteractive arguments of Knowledge](https://eprint.iacr.org/2019/953)（访问于 2026-12-13）
8. [ethereum/consensus-specs](https://github.com/ethereum/consensus-specs)（访问于 2026-12-13）
9. [ethereum/kzg-ceremony](https://github.com/ethereum/kzg-ceremony)（访问于 2026-12-13）
