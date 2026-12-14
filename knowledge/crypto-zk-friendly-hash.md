---
title: ZK 友好哈希：Poseidon / Pedersen / Rescue / MiMC
categories: ["crypto"]
topics:
  - Poseidon 的 Hades 置换与参数（t、RF、RP、α）
  - 轮常量的 Grain LFSR 生成与 MDS 矩阵
  - circomlib 中 Poseidon(2)/Poseidon(3) 的写法
  - Pedersen 哈希（BabyJubjub）与 Rescue-Prime、MiMC 对比
  - reduced-round 代数攻击与 Gröbner/插值
  - Merkle 树、nullifier 语义与原像/碰撞题
signals:
  - poseidon
  - hades permutation
  - mds matrix
  - circomlib
  - pedersen babyjubjub
  - rescue-prime
  - mimc
  - nullifier
load_when: 出现 Poseidon/Pedersen/MiMC 的常量表或 Merkle/nullifier 结构，需要复现哈希或求原像时加载。
---

# ZK 友好哈希：Poseidon / Pedersen / Rescue / MiMC

> **适用版本**: circomlib（master）、Poseidon 论文（eprint 2019/458）、SageMath 10.x、circom 2.1+
> **最后更新**: 2026-12-04
> **覆盖**: Hades 置换、轮常量与 MDS、circomlib 调用、Pedersen/BabyJubjub、Rescue-Prime 与 MiMC、降轮攻击、Merkle/nullifier 题型、复现与求逆脚本
> **参考**: Poseidon（2019/458）、Rescue-Prime（2020/1143）、MiMC（2016/492）、iden3/circomlib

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

### 第一信号

- 题面或合约里出现 `poseidon(...)`、`hash([a, b])`、`Pedersen(256)`，且**没有**给出算法细节。
- 附件里有一大坨十六进制常量，长度接近 `t * (RF + RP)`。
- 出现 `BN254`、`BabyJubjub`、`circom`、`snarkjs`、`groth16` 等 ZK 栈关键词。
- 构造 Merkle 树并要求"换一个叶子得到相同的根"或"证明我知道 preimage"。
- nullifier / commitment 成对出现：`commitment = H(nullifier, secret)`。
- 哈希是域元素，且给了 3 组以上 `(输入, 输出)`。

### 5 分钟检查清单

```bash
ls | grep -iE 'circom|snark|poseidon|pedersen'                      # 0) 认栈
python3 -c "p=21888242871839275222246405745257275088548364400416034343698204186575808495617; print(p.bit_length())"  # 1) 认域 BN254 Fr
python3 -c "print(len(open('constants.txt').read().split()))"       # 2) 常量个数, 反推 t 与 RP
```

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 常量长度 = `t*(RF+RP)` | 标准 Poseidon，参数可枚举 | 用 `poseidon-hash.info` 对表锁定 (t, α, RF, RP) |
| 输出 1 个域元素、输入 2 个 | `t=3`（2 rate + 1 capacity） | 复现 `permute([0, a, b])[0]` |
| 出现 `a=168700, d=168696` | BabyJubjub 上的 Pedersen | 曲线点累加，最后取 x 坐标 |
| 轮数被改成 2~4 轮 | reduced-round，故意留代数攻击口 | 展开成多项式方程组，Gröbner 求根 |
| 哈希输出 2 个域元素 | Pedersen 返回点坐标 (x, y) | digest 取 x，别把 y 也拼进去 |

## 核心知识点

### Poseidon 的 Hades 置换

状态是 `t` 个域元素（`t = rate + capacity`），作用在素数域 `F_p`。Hades 由三类轮组成：

- **ARK**：`state[i] += C[r*t + i]`。
- **S-box**：`x → x^α`，需 `gcd(α, p−1) = 1` 才是双射。BN254 Fr 上 `p−1` 被 3 整除，故常用 `α = 5`；`α = 3` 在该域不合法。
- **MDS**：`t×t` Cauchy 矩阵，保证任一分量影响全部输出。

轮结构是**半轮全长 → RP 个部分轮 → 半轮全长**：`[RF/2 个 full round：S 作用全部 t 个元素] + [RP 个 partial round：S 只作用 state[0]] + [RF/2 个 full round]`。

`RF` 恒为 8（4+4），可变的是 `RP`。论文 128-bit 安全、α=5、255-bit 域下 `t=3` 取 `RF=8, RP=57`；`t` 变大时 `RP` 按表下调。**实战判据**：`RP = len(C)/t − RF`，不要猜。

### 轮常量（Grain LFSR）与 MDS 矩阵

轮常量由 **Grain LFSR** 确定性生成，不是随机采样：

1. 80-bit 状态依次写入 2 bit 域类型、4 bit S-box 类型、12 bit `n`、12 bit `t`、10 bit `RF`、10 bit `RP`，其余 30 bit 置 1。
2. 丢弃前 160 bit 预热，之后每步取 2 bit 做 rejection sampling，落在 `[0, p−1]` 才接受。
3. 依次产出 `(RF + RP) * t` 个常量。

参数写错一位就和 circomlib 对不上，复现后必须用官方测试向量校验首个输出。MDS 用 Cauchy 结构 `M[i][j] = 1/(x_i + y_j)`，其中 `x_i = i`、`y_j = t + j`（写成 `j` 就全错）。Cauchy 矩阵任意子式非零，这正是 MDS 性质的来源。

### circomlib 里的 Poseidon(2)/Poseidon(3)

```circom
pragma circom 2.0.0;
include "poseidon.circom";

template Example() {
    signal input a;
    signal input b;
    signal output h;
    component p = Poseidon(2);   // 2 个输入 -> t = 3
    p.inputs[0] <== a;
    p.inputs[1] <== b;
    h <== p.out;
}
```

- 状态是 `[0, inputs...]`：**capacity 在 state[0]**，rate 是后 `n` 个。`Poseidon(2)` 对应 `t=3`，`Poseidon(3)` 对应 `t=4`。
- 输出取置换后的 `state[0]`，不是整个状态。
- 常量来自 `poseidon_constants.circom` 的 `POSEIDON_C(t, i)`，`nRoundsF = 8`、`nRoundsP = 57` 写死在生成脚本里。
- `Poseidon(1)`（`t=2`）最省约束，常用于 Merkle 叶子，但安全裕度更低。

### Pedersen 哈希（BabyJubjub）

BabyJubjub 是 BN254 上的 twisted Edwards 曲线 `a*x^2 + y^2 = 1 + d*x^2*y^2`，`a = 168700`、`d = 168696`，标量域即 BN254 的 Fr。

流程：消息按 **4 bit** 切窗（256 bit → 64 窗），第 `i` 窗取 `chunk = bits[4i:4i+4]` 选出预计算基点 `B_i`，累加 `chunk * B_i`，输出结果点的 `(x, y)`，digest 取 **x**。circomlib 的 `pedersen.circom` 用 `EscalarMulWindow` / `Multiplexer` 拼装，单次约 1000+ 约束。它有加法同态（`H(a)+H(b)` 有结构），别拿它当绑定承诺。

### Rescue-Prime 与 MiMC

- **MiMC**：`x → x^3 + k + c_i`，单 S-box、无 MDS，靠约 `ceil(log_3 p) ≈ 110` 轮撑安全性。最省约束，但代数次数增长慢、易被插值攻击；`MiMC-2n/n` 用 Feistel 处理多输入。
- **Rescue-Prime**：每轮两个互逆 S-box（`x^α` 与 `x^{1/α}`）夹 MDS，正反向都便宜，轮数比 MiMC 少一个量级：128-bit、255-bit 域、`t=3` 时约 `RF = 8`、`RP ≈ 22`（以实现的常量表为准）。
- **Poseidon**：单一 S-box + MDS + 大量 partial 轮，约束数约为 Rescue 的 60%，是当前 zk-SNARK 生态默认选择。

共同弱点：**部分轮的 S-box 只作用一个分量**，其余分量被当线性输入，方程组能压成低维高次系统。

### reduced-round 代数攻击与插值

给定 `r` 轮 Poseidon，把每轮展开成多项式，得到关于初始 `(x0..x_{t-1})` 的方程组：

- **插值攻击**：rate-1 sponge 在 `r` 轮后输出对输入的单变量次数约 `α^{r/2}`；轮数少时直接插值恢复。MiMC 与少轮 Poseidon 的经典死法。
- **Gröbner 攻击**：把 `y_i = x_i^5` 线性化后 `degrevlex` 求基；复杂度随 `RP` 指数增长，`RP ≥ 30` 基本打不动。
- **CICO 问题**：只约束部分输入/输出分量，比完整原像容易，是论文评估轮数下界的标准模型；CTF 的"降轮 Poseidon"通常就是它。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Poseidon/Rescue/MiMC 的轮函数、常量生成规则与安全论证是否仍被采用）｜L2 实现/库层（circomlib、circomlibjs、Solidity 版 Poseidon 的具体版本行为）｜L3 工具/环境层（circom 编译器、snarkjs、Node 与 SageMath 版本）｜L4 题型/出题层（降轮哈希、常量表复现、nullifier 语义题）；越靠 L1 越不容易被版本带走，越靠 L3 越容易被一次工具链升级整体推翻。
- **L1｜Poseidon 的 Hades 置换与 α 取值**：仍然成立。BN254 Fr 上 p−1 被 3 整除，S-box 指数只能取 5 而不能取 3，这条约束由域本身决定、与任何库版本无关；2023 年后的 Poseidon2 也只改线性层与轮常量派生，α 的选取规则不变。
- **L1｜Grain LFSR 轮常量生成**：仍然成立。常量由 80-bit 状态按域类型/α/t/RF/RP 逐位确定，2019/458 之后没有改动，参数写错一位就对不上 circomlib；但 2023 年的 Poseidon2（ePrint 2023/323）换了常量派生方式，题面写 Poseidon2 时不能套本文的常量表。
- **L2｜circomlib 的 Poseidon(2)/Poseidon(3)**：仍然成立。circomlib 2.0 起 `Poseidon(nInputs)` 仍是 t=n+1、RF=8、RP=57 写死在生成脚本里，接口未变；风险在生态分叉，2023 年后大量项目改用 `poseidon-lite`、Solidity 预编译版或 Poseidon2，看到 `hash([a,b])` 要先确认实现来源再谈复现。
- **L2｜Pedersen over BabyJubjub（a=168700、d=168696）**：条件可用。曲线参数与 4-bit 窗口累加没有变，但 circomlib 的 `pedersen.circom` 用 `EscalarMulWindow`/`Multiplexer` 拼装、单次 1000+ 约束，成本是 Poseidon 的数倍；2023 年后新电路基本用 Poseidon 做承诺，Pedersen 主要剩在 Merkle 与加法同态题里。
- **L2｜MiMC 的全轮与降轮**：窗口收窄。ePrint 2016/492 的 `x→x^3+k+c_i` 在约 110 轮（ceil(log_3 p)）下仍被认为安全，但 CTF 给的多是 10–20 轮的玩具参数，插值与 Gröbner 求解在 2023–2024 的公开工作里已能稳定打穿；判据是轮数，不是库。
- **L2｜Rescue-Prime**：条件可用。两个互逆 S-box 夹 MDS，轮数比 MiMC 少一个量级，代数安全性更好；但 2023 年后生态支持明显弱于 Poseidon，遇到 Rescue 题要先从实现里抠常量表，别默认 circomlib 有现成模板。
- **L3｜SageMath 10.x 复现置换**：仍然成立。`PolynomialRing(GF(p))`、`pow(x,d,p)` 与 `inverse_mod` 的语义在 10.x（2023-05 起的 10.0 线）不变，Step 2 的 permute 可以直接跑；注意 10.x 打包的 Python 版本更高，老脚本里依赖 `long` 的写法会直接语法错误。
- **L3｜Node 与 circomlibjs 的复现路径**：窗口收窄。`circomlibjs` 用 BigInt 生成 witness 与哈希，Node 18 已于 2025-04 结束维护，镜像普遍升到 Node 20/22 后，锁在旧版 `snarkjs 0.6` 的脚本要先升到 0.7.x 再谈兼容。
- **L4｜降轮 Poseidon 与 CICO 题型**：仍然成立，且仍是主流出法。参数判据是 `RP = len(C)/t − RF`，出题人通常把 RP 从 57 砍到 2–4 留代数攻击口；2023 年后这类题开始与 Groth16 电路合并出，单给常量表的纯复现题比例下降。
- **验证**：先数常量条数确认 `t*(RF+RP)`（t=3、RF=8、RP=57 时应为 195），再用 circomlibjs 的 buildPoseidon 对 (1,2) 求值并与自写 permute 的首元素比对，两者一致才说明常量表与轮顺序都对。

## 攻击链与解题流程

### Step 1 · 认参数（t / α / RF / RP / 域）

```python
raw = [int(x, 16) for x in open('constants.txt').read().split()]
for t in range(2, 9):
    for RP in range(1, 100):
        if len(raw) == t * (8 + RP):
            print(f"t={t}, RF=8, RP={RP}")
```

**前提**：常量全部落在 `[0, p)` 且数量恰为 `t*(RF+RP)`。
**失败分支**：数量对不上 → 可能只给了 MDS 或部分 C；改用 `poseidon-hash.info` 按 `(t, p, α, security)` 查官方参数。

### Step 2 · 用 Sage 复现置换

```python
p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
t, RF, RP, alpha = 3, 8, 57, 5

def permute(st, C, M):
    st, rc = list(st), 0
    def ark():
        nonlocal rc
        for i in range(t): st[i] = (st[i] + C[rc * t + i]) % p
        rc += 1
    def mds():
        nonlocal st
        st = [sum(M[i][j] * st[j] for j in range(t)) % p for i in range(t)]
    ark()
    for _ in range(RF // 2):
        st = [pow(x, alpha, p) for x in st]; mds(); ark()
    for _ in range(RP):
        st[0] = pow(st[0], alpha, p); mds(); ark()
    for _ in range(RF // 2):
        st = [pow(x, alpha, p) for x in st]; mds(); ark()
    return st
```

**前提**：拿到完整 `C` 与 `M`（可从 `poseidon_constants.circom` 抠）。
**失败分支**：与官方向量不符 → 九成是 **ARK/S-box 顺序**错（有的实现是 S→M→ARK），或 MDS 乘了转置。

### Step 3 · 求逆（拿到完整状态时）

```python
d = inverse_mod(alpha, p - 1)          # 逆 S-box 指数: pow(x, d, p)

def inv_round(st, rc, M_inv):          # 与 permute 逐段相反: ark -> mds -> sbox
    st = [(st[i] - C[rc * t + i]) % p for i in range(t)]
    st = [sum(M_inv[i][j] * st[j] for j in range(t)) % p for i in range(t)]
    return [pow(x, d, p) for x in st]
```

**前提**：泄露了完整 `t` 元状态（含 capacity），或 rate 覆盖了全部输出。
**失败分支**：只给 rate 输出 → capacity 未知，置换不可逆，转 Step 4。

### Step 4 · 小空间原像 / 降轮求根

```python
target = 0xdeadbeef
for g in range(2**20):                       # A. 输入熵小，直接爆破
    if permute([0, g, 0], C, M)[0] == target:
        print("found", g); break

R.<u> = PolynomialRing(GF(p))                # B. 轮数降到 3，展开成多项式
st = [0, u, 0x1234]
for _ in range(3):
    st = [pow(v, 5, p) for v in st]
print(st[0].degree())
```

**前提**：输入熵 ≤ 2^32，或轮数 ≤ 4。
**失败分支**：次数爆炸（`α^RF`）→ 走 Gröbner，把每轮 S-box 拆辅助变量后 `degrevlex` 求基。

### Step 5 · 验证并拼 flag

```python
assert permute([0, root, 0], C, M)[0] == target
print(int(root).to_bytes(32, 'big').lstrip(b'\x00'))
```

**前提**：唯一根落在合法输入域（32 字节可打印）。
**失败分支**：多根 → 用长度/字符集约束过滤；都合法说明题有碰撞，两个都试。

## 常见变体与绕过

| 变体 | 现象 | 处理 |
| --- | --- | --- |
| Poseidon2 | 线性层与常量都变了 | 以 eprint 2023/323 与实现仓库为准，别套旧表 |
| 缺 domain separation | 叶子与内部节点同用 `Poseidon(2)` | 把内部节点当叶子填，造 Merkle 第二原像 |
| nullifier 复用 | `nullifierHash` 未绑定 secret | 同一 nullifier 可重放，题眼在二次取款 |
| 只校验 x 坐标 | Pedersen 出 (x,y)，代码只比 x | 取 `(x, −y)` 构造等价承诺 |
| 短输入 | 输入远小于域位宽 | 直接暴力或格上小根攻击，不必打轮函数 |
| 自定义 S-box | `x^7` 或查表 | 先验 `gcd(α, p−1)=1`，否则不双射，直接找碰撞 |

## 工具与脚本模板

```python
# poseidon_repro.py — 构造 MDS + 单向置换 + 向量校验
p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
t, RF, RP, alpha = 3, 8, 57, 5
C = []                                    # (RF+RP)*t 个，来自 circomlib
M = [[pow((i + t + j) % p, p - 2, p) for j in range(t)] for i in range(t)]   # Cauchy, 勿改写 j

def permute(st):
    st, rc = list(st), 0
    def ark():
        nonlocal rc
        for i in range(t): st[i] = (st[i] + C[rc * t + i]) % p
        rc += 1
    for _ in range(RF // 2):                    # 前半 full rounds
        ark(); st[:] = [pow(x, alpha, p) for x in st]
        st[:] = [sum(M[i][j] * st[j] for j in range(t)) % p for i in range(t)]
    for _ in range(RP):                         # partial rounds
        ark(); st[0] = pow(st[0], alpha, p)
        st[:] = [sum(M[i][j] * st[j] for j in range(t)) % p for i in range(t)]
    for _ in range(RF // 2):                    # 后半 full rounds
        ark(); st[:] = [pow(x, alpha, p) for x in st]
        st[:] = [sum(M[i][j] * st[j] for j in range(t)) % p for i in range(t)]
    return st

if __name__ == '__main__':
    print(permute([0, 1, 2]))
```

```python
# merkle_forge.py — 缺 domain separation 时的第二原像
def leaf_pad(x): return permute([0, x, 0])[0]
def node(l, r):  return permute([0, l, r])[0]
print(leaf_pad(node(0x11, 0x22)) == node(0x11, 0x22))   # True 即哈希冲突
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 复现向量对不上 | ARK/MDS/S-box 顺序不同 | 用 `t=2, RF=8` 的官方向量逐元素比对 |
| `pow(x, alpha, p)` 出现碰撞 | `gcd(α, p−1) ≠ 1` | `gcd(5, p-1) == 1`；BN254 上 α 不能取 3 |
| Cauchy 矩阵与常量表不一致 | 用了 `y_j = j` 而非 `t + j` | 逐元素对拍已知 MDS |
| Merkle 根差一位 | 叶子/内部节点少了 capacity 位的 0 | 统一 `permute([0, a, b])[0]` |
| Pedersen 结果只有 254 bit | x 落在 Fr 内但有效位更少 | `bit_length()` 检查，别按 256 bit 切 |
| 逆置换结果不对 | `d = inverse_mod(α, p−1)` 只对双射 α 成立 | 验证 `pow(pow(x,α,p), d, p) == x` |

## 进阶方向

- Poseidon2 的线性层改造（对角 + 循环矩阵）为何能把 `RP` 砍掉约 2/3。
- 代数次数下界与 CICO 攻击复杂度：理论最小 `RP` 的推导方式。
- Gröbner + XL 打 `RP < 20` 的实例，观察 degree of regularity 的拐点。
- 海绵容量参数：`capacity = 1` 时的 2nd-preimage 难度。

## 参考来源

- [Poseidon: A New Hash Function for Zero-Knowledge Proof Systems](https://eprint.iacr.org/2019/458)（访问于 2026-12-04）
- [Rescue-Prime: a Standard Specification (SoK)](https://eprint.iacr.org/2020/1143)（访问于 2026-12-04）
- [MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity](https://eprint.iacr.org/2016/492)（访问于 2026-12-04）
- [iden3/circomlib — Poseidon 与 Pedersen 电路实现](https://github.com/iden3/circomlib)（访问于 2026-12-04）
- [Poseidon 官方参数库（t / α / RF / RP 对照表）](https://poseidon-hash.info)（访问于 2026-12-04）
- [circomlib circuits 目录（poseidon.circom / pedersen.circom）](https://github.com/iden3/circomlib/tree/master/circuits)（访问于 2026-12-04）
