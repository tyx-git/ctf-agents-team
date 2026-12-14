---
title: "CTF Crypto - SIDH 同源密钥恢复攻击"
categories: ["crypto"]
topics:
  - "SIDH/SIKE"
  - "同源图与超奇异同源"
  - "Castryck-Decru 攻击"
  - "GPST 自适应攻击"
  - "扭变点与 Kerber-Declercq 硬化"
  - "同原像问题"
signals:
  - "题目参数是两条超奇异椭圆曲线 E_A、E_B 与两个映射 phi_A、phi_B 的像点"
  - "素数 p 形如 2^a * 3^b ± 1（SIDH/SIKE 特征）"
  - "题面出现 isogeny、supersingular、torsion point 等词"
  - "存在 oracle 只回答同源像是否满足某性质（自适应攻击特征）"
  - "要求在多项式时间内恢复 Alice 的秘密同源或私钥"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - SIDH 同源密钥恢复攻击

> **适用版本**：SageMath 9.5+（Castryck-Decru 公开实现基于 9.5 开发）；SIDH 参数集 SIKEp434/SIKEp503/SIKEp610/SIKEp751 均受此攻击影响
> **最后更新**：2026-12-09
> **覆盖**：SIDH 协议结构与为什么被攻、扭变点与同源图、Castryck-Decru 密钥恢复原理、GPST 自适应攻击、公开实现复现、CTF 题型与防御侧硬化
> **参考**：Castryck-Decru 原文与 KU Leuven 博客、公开 SageMath 实现、GPST 论文、SIKE 竞赛资料

**与既有文章的分工**：`crypto-pq-advanced.md` 把 SIKE 当作“已被攻破的后量子候选”一句话带过；本文专攻攻击本身：原理、复现与 CTF 变体。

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

SIDH 题的外观极其固定：**一条素数 `p` 的形状**比任何题面描述都可靠。`p = 2^a·3^b − 1`（SIDH 取 −1，SIKE 亦同）或 `p = 2^a·3^b + 1`（部分变体与 toy 参数）出现时，先按同源题处理，再回头读题面。

**信号一：素数形如 `2^a * 3^b ± 1`，且 `a/b` 都在 100 以上。**
SIKEp434 是 `2^216·3^137 − 1`，p503 是 `2^250·3^159 − 1`，p610 是 `2^305·3^192 − 1`，p751 是 `2^372·3^239 − 1`。看到这种量级的 `a`、`b`，基本可以直接判定是 SIDH/SIKE 家族，不需要看代码。反过来，若 `a`、`b` 只有个位数（例如 `p = 2^4·3^3 − 1 = 431`），那是出题人给的 toy 参数，攻击脚本要按小素数重跑一遍而不是直接套 p434。

**信号二：公钥是三元组 `(E, φ(P), φ(Q))`。**
SIDH 的公钥从来不是“一个点”或“一个矩阵”，而是“一条曲线 + 两个像点”。题面若给出 `EA, phiA_PB, phiA_QB` 这样的变量名，或者给出两段 `F_{p^2}` 上的坐标对，就是标准 SIDH 公钥。只有曲线没有像点时，那是纯同源计算题（求 `j` 不变量），不是密钥恢复题。

**信号三：题面出现 isogeny / supersingular / torsion point / SIKE / SIDH 任一关键词。**
此时不要被“后量子”三个字吓住。2022 年 8 月之后，标准 SIDH 的密钥恢复已经是**多项式时间**问题，CTF 里出现它几乎必然是“让你跑公开实现”，而不是“让你发明攻击”。

**信号四：存在 oracle，只回答“你给的同源像对不对”。**
这是 GPST 自适应攻击（2016）的形态：服务端用你的输入算共享密钥，再用某种可观测差异（报错 / 超时 / 返回的 `j` 是否等于某值 / flag 是否解出）回答一个比特。此类题不一定需要 Castryck-Decru；先按“逐位泄露”做，成本更低。

**信号五：给的是“错误参数”或“扭曲线上的点”，要求判断哪一侧可攻。**
攻击对 `2^a` 侧与 `3^b` 侧并不对称，且实现里存在 theta 坐标与 Frobenius 扭变的符号选择。出题人常把 `p` 换成 `2^a·3^b + 1`、或把起点曲线从 `y² = x³ + x` 换成其二次扭，逼你判断“这条实例该走哪条路”。

Triage 决策（按序命中即停）：

1. 有标准 SIKEp 参数 + 完整公钥（曲线与两组像点）→ 直接上 Castryck-Decru 公开实现，目标是恢复 `2^a` 侧秘密同源（Alice 私钥）。
2. 参数是 toy（`a, b ≤ 20`）→ 用同源图暴力 / `isogenies_prime_degree` 枚举核，不必上 CD；先在小参数上验证协议理解是否正确。
3. 只有 oracle、没有完整公钥 → 走 GPST 自适应攻击，逐位恢复 `α` 的 MSB，注意先测 oracle 的“可观测差异”到底是什么。
4. 公钥只给了一侧像点、或像点阶数被校验过 → 先检查是否还能构造“同阶但不同挠结构”的点；不行则转纯同源计算（求 `j(E/<P+αQ>)` 的离散对数式搜索）。
5. 参数形状不标准（`+1`、非超奇异、`a` 与 `b` 不互素）→ 先验证 `#E = (p+1)²` 与 `E[2^a]`、`E[3^b]` 是否存在，再决定攻哪一侧。

## 核心知识点

### 1. SIDH 的协议骨架

SIDH 固定一条超奇异曲线 `E_0: y² = x³ + x`（`j = 1728`，在 `F_{p²}` 上迹为 0，故 `#E_0 = (p+1)²`），固定 `2^a`-挠基 `P_A, Q_A` 与 `3^b`-挠基 `P_B, Q_B`。Alice 取 `α ∈ Z/2^a`，做核为 `⟨P_A + [α]Q_A⟩` 的 `2^a`-同源 `φ_A`；Bob 取 `β ∈ Z/3^b`，做核为 `⟨P_B + [β]Q_B⟩` 的 `3^b`-同源 `φ_B`。

公钥是 `(E_A, φ_A(P_B), φ_A(Q_B))` 与 `(E_B, φ_B(P_A), φ_B(Q_A))`。**关键点**：Alice 的公钥里带着 Bob 的挠点在她曲线上的像，反之亦然。这不是协议设计的冗余，而是让对方能接着算共享曲线所必需的——也正是攻击的入口。

```python
p = 2**216 * 3**137 - 1                      # SIKEp434
F.<i> = GF(p**2, modulus=x**2 + 1)
E0 = EllipticCurve(F, [1, 0])                # y^2 = x^3 + x, j = 1728
assert E0.order() == (p + 1)**2              # 超奇异 ⇔ 迹为 0
PA, QA = E0.torsion_basis(2**216)            # 2^a-挠基
PB, QB = E0.torsion_basis(3**137)            # 3^b-挠基
assert PA.order() == 2**216 and PB.order() == 3**137
```

失败分支：`E0.order()` 不等于 `(p+1)**2` 时说明题目的曲线不是超奇异的（或 `p` 抄错），SIDH 的攻击前提直接不成立，转 [crypto-ecc.md](crypto-ecc.md) 的普通 ECC 路线；`torsion_basis` 抛错说明该阶的挠子群不满秩，通常是 `p ≡ 1 mod 4` 导致 `E_0` 上 `2`-挠结构异常。

### 2. 共享曲线为什么可交换

两条路径的核在同构意义下给出同一条曲线：Alice 先走 `φ_A` 再用 Bob 的核像做剩余同源，Bob 先走 `φ_B` 再用 Alice 的核像，终点 `j` 相同。这依赖同源的“平行四边形交换”，与 CDH 的交换性同源但**不等价**——SIDH 的安全性不是标准 CDH，而是“带辅助点的同源问题”，这一点后来成了致命伤。

```python
alpha = randint(1, 2**216 - 1); beta = randint(1, 3**137 - 1)
phiA = E0.isogeny(PA + alpha*QA)
EA, phiPA, phiQA = phiA.codomain(), phiA(PB), phiA(QB)   # Alice 公钥分量
phiB = E0.isogeny(PB + beta*QB)
EB, phiPB, phiQB = phiB.codomain(), phiB(PA), phiB(QA)   # Bob 公钥分量
# Bob 用 Alice 的公钥算共享曲线
jB = EA.isogeny(phiPA + beta*phiQA).codomain().j_invariant()
# Alice 用 Bob 的公钥算共享曲线
jA = EB.isogeny(phiPB + alpha*phiQB).codomain().j_invariant()
assert jA == jB
```

失败分支：`jA != jB` 时先查系数作用在哪一侧——`β` 必须乘在 `φ_A(Q_B)` 上而不是 `φ_B(Q_B)` 上，`α` 同理；这是抄公式最常见的错位。另外 `isogeny()` 接受的是“核生成元”，传 `[α]·Q` 与传 `P + αQ` 结果不同，勿混。

### 3. 为什么被攻：辅助点泄露了 2-adic 结构

`φ_B` 的次数是 `3^b`，与 `2` 互素，因此它在 `E_0[2^a]` 上是单射：`φ_B(P_A), φ_B(Q_A)` 构成 `E_B[2^a]` 的一组基。攻击者拿到的不是一个抽象曲线，而是“一条曲线 + 一组来自 `E_0` 的、带明确来源标记的 `2^a`-挠基”。Castryck-Decru 的洞察是：**这组点把 `E_B` 与 `E_0` 通过一条 `3^b`-同源绑死了**，于是可以造出一个高维同源把它“接回去”，从而反解 Alice 的 `2^a`-同源。

Weil 配对给出一个立刻可验证的约束：

```python
eA = phiPB.weil_pairing(phiQB, 2**216)
assert eA == PA.weil_pairing(QA, 2**216)**(3**137)   # e(φP, φQ) = e(P,Q)^deg φ
```

失败分支：等式不成立说明给出的像点不是同一条同源的像（题面可能混了 `φ_B` 与 `φ_B̂`，或者点被缩放了一个单位），此时“来源一致性”已破，反而可以先用配对值反推 `deg φ_B mod 2^a` 来定位题目构造。

### 4. Castryck-Decru 的核心：把实例塞进高维同源

攻击的骨架是 **Kani 的粘合-分裂（glue-and-split）**：在 `E_0 × E_B` 这个二维阿贝尔簇上，利用已知的 `2^a`-挠像构造一条 `(2^a, 2^a)`-同源，使其核是一个“可对角化”的极大 isotropic 子群；粘合后再分裂，就得到 `E_0` 与 `E_B` 之间那条未知 `2^a`-同源的信息。整个链条在二维里用 `(2,2)`-同源一步步走，每步只需要决定一个 2-挠核，共 `a` 步。

```python
# 结构示意（真实实现在 richelot_aux / theta 模块里，此处只表达“逐步走链”的形状）
def walk_chain(E_start, E_target, tors_images, a):
    """从 E_start 出发，每步在三个 2-挠方向里选一个，走 a 步到 E_target。
    真实实现用 theta 坐标 + Richelot 同源，这里用玩具维度的可行性检查代替。"""
    cur, path = E_start, []
    for k in range(a):
        cands = [P for P in cur(0).division_points(2) if P != cur(0)]
        assert len(cands) == 3          # 一条曲线的 2-挠只有 3 个非平凡点
        path.append(cands)
    return path
```

失败分支：把 `a` 直接当步数跑大参数会瞬间卡死（每步都有 `3` 个分支，`3^a` 不可枚举）——真实攻击的剪枝来自“已知挠像必须对上”，一旦某步三个方向都通不过一致性检查，说明这一侧不是可攻侧（见第 6 节），应换 `3^b` 侧或换起点曲线。

### 5. 逐位恢复与“同原像问题”

CD 攻击在恢复 `α` 时并不需要解离散对数：它恢复的是整条同源链，`α` 作为副产品从核生成元读出来。这一步与 **同原像问题（preimage / torsion-point problem）** 是同一件事的两种表述——给 `φ(P)` 求 `φ` 或 `P`。GPST 与后续工作把“带辅助点的同源问题”拆成“同源问题 + 同原像问题”，并证明后者在 SIDH 的参数下并不难，这是整个领域转向的起点。

```python
# 小参数下“同原像”可以直接暴力，用来验证攻击链条是否自洽
p_toy, a_toy, b_toy = 2**4 * 3**3 - 1, 4, 3        # p = 431
Ft = GF(p_toy**2, modulus=x**2 + 1, names="i")
Et = EllipticCurve(Ft, [1, 0])
pat, qat = Et.torsion_basis(2**a_toy)
found = []
for al in range(2**a_toy):
    ph = Et.isogeny(pat + al*qat)
    found.append((al, ph.codomain().j_invariant()))
assert len({j for _, j in found}) >= 1              # 不同 al 可能给同一条曲线
```

失败分支：toy 参数下多个 `α` 给出同一个 `j`（同构而非相等），直接比较 `j` 会误判“恢复成功”；必须比较 `codomain()` 的同构映射或直接比较核子群，否则在真实参数上会把“曲线对、私钥错”当成通过。

### 6. Frobenius、扭变与 theta distortion

`E_0: y² = x³ + x` 在 `p ≡ 3 mod 4` 时有 `j = 1728` 与自同构 `ι: (x,y) ↦ (−x, iy)`。攻击需要知道 `End(E_0)` 才能启动“粘合-分裂”，而 `End` 的具体形态依赖 `p mod 4` 与起点曲线的选择。实现里还有一层 **theta distortion**：二维 theta 坐标必须选对“哪个坐标取哪个符号”，选错等价于把极化乘了一个 `(1,−1)`，粘合出来的簇不是目标簇，表现为链在第二步就崩。**哪一侧可攻**由此决定：

- `p ≡ 3 mod 4` + 标准 `E_0`：`2^a` 侧（Alice）是主攻方向，这是 CD 原文与公开实现的默认路径。
- `p ≡ 1 mod 4` 或起点换成 `E_0` 的二次扭：Frobenius 在 `2`-挠上的作用变了，`2^a` 侧可能不再“可对角化”，需要改攻 `3^b` 侧（后续工作已把奇数次侧补齐，但实现支持度要实测）。

```python
def which_side(p, E):
    """粗判可攻侧：只看素数形状与曲线 j，不替代实现里的实际检验。"""
    if p % 4 == 3 and E.j_invariant() == 1728:
        return "2^a side (Alice) — CD 默认路径"
    if p % 4 == 1:
        return "需检查 Frobenius 在 2-挠上的特征值，可能转 3^b side"
    return "起点曲线非标准，先确认 End(E) 是否已知"

def on_twist(E, xP):
    """给一个 x 坐标，判断点落在 E 还是其二次扭上。"""
    for tag, EE in (("E", E), ("E^twist", E.quadratic_twist())):
        if EE.is_x_coord(xP):
            return tag
    return "neither"
```

失败分支：`on_twist` 返回 `E^twist` 而题目声称给的是 `E` 上的点，说明题面把扭曲线当成了主曲线（或 `p` 的 `mod 4` 与预期相反）；此时不要改代码去“凑”，先把扭曲线上的点映射回来再走链，否则 theta 坐标的符号选择永远是错的（需实测具体映射）。

### 7. GPST 自适应攻击：oracle 差一位

2016 年的 Galbraith-Petit-Shani-Ti 攻击先于 CD 六年：它不要求完整公钥，只要求一个能回答“共享密钥对不对”的 oracle。攻击者把 `φ_A(P_B)` 篡改成 `φ_A(P_B) + [2^{a−k}]·T`（`T` 是某个 `2^a`-挠点），让 Bob 算出的共享曲线变成“只有当 `α` 的第 `k` 位为某值时才落在攻击者可预测的集合里”。每次查询泄露一位，`a` 次查询恢复整个 `α`。

当时的共识是：只要在解封装前校验“提交的挠点阶数正确”，GPST 就被堵死——SIKE 规范确实加了这层 `n`-挠阶检查。后续工作证明这不够：攻击者可以提交**阶数正确但挠结构错**的点（例如来自扭曲线、或落在错误的 Frobenius 特征空间），阶检查照过，泄露照旧。CD 之后这条线被重新审视，`3^b` 侧与带校验的变体被陆续补齐。

```python
def gpst_oracle(phiA, PB, QB, alpha, k, a):
    """最小 oracle 模型：Bob 用攻击者提交的点算共享 j，回答‘是否为预期值’。
    真实题目里 oracle 可能是报错/超时/flag 是否解出，先测可观测差异再写攻击。"""
    T = (2**(a - k)) * QB                       # 只影响第 k 位以上
    guess_bit = 0
    j0 = phiA.codomain().isogeny(phiA(PB) + alpha*phiA(QB) + T).codomain().j_invariant()
    j1 = phiA.codomain().isogeny(phiA(PB) + alpha*phiA(QB) - T).codomain().j_invariant()
    return (j0 == j1), guess_bit                # 相等 ⇒ 该位不敏感，换 k
```

失败分支：`j0 == j1` 说明这一位对该篡改不敏感（`T` 落进了核里或阶不够），必须换 `k` 或换 `T` 的取法；连续多个 `k` 都不敏感，通常是 oracle 本身做了“阶检查 + 曲线比对”，转第 5 步的 CD 路线。

### 8. 防御侧：Kerber-Declercq 硬化与替代方向

CD 攻击吃的是“固定的、`End` 已知的起点曲线 + 公开的挠像”。硬化思路就是抽掉这两块砖：

- **Kerber-Declercq 硬化**：不再用固定的 `E_0`，而是让每条密钥对在自己的“起点曲线”上生成，且该曲线的自同态环对攻击者不可得；这样粘合-分裂无从锚定。代价是密钥生成与参数分发变复杂。
- **不发布挠像**：任何去掉辅助点的协议变体（例如只给曲线不给像点）都退化成普通同源问题，但共享密钥也就算不出来了——需要重设计。
- **替代方向**：`SQIsign` 系列（基于同源的自同态环与 `2^a`-同源签名）与 QEDgroup 相关工作不依赖 SIDH 的辅助点结构，是 SIDH 崩塌后同源密码的主要续命路线。

```python
# 硬化方向示意：起点曲线随机化后，攻击者拿不到 End(E_start)，CD 无法启动
def hardened_start(p, F):
    for _ in range(200):
        a, b = F.random_element(), F.random_element()
        E = EllipticCurve(F, [a, b])
        if E.order() == (p + 1)**2 and E.j_invariant() not in (0, 1728):
            return E                     # 需实测：随机曲线未必 End 未知，要查自同态环
    raise RuntimeError("no supersingular start found")
```

失败分支：随机采到的“超奇异”曲线其实与 `E_0` 同构（`j` 撞上 1728/0），硬化形同虚设；判断条件是 `E.is_isomorphic(E0)`，命中就重采。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（SIDH 的困难假设、同源问题、Castryck-Decru 的多项式时间结论）｜L2 实现/库层（SageMath 的 `isogeny`/`torsion_basis`、公开 CD 实现的 theta 与 Richelot 模块）｜L3 工具/环境层（内存与运行时间、参数档位 SIKEp434/751）｜L4 题型/出题层（还给不给标准参数、有没有改成 toy 或硬化变体）。
- **L1｜带辅助点的同源问题（SIDH 的困难假设）**：已失效。2022-08 的 Castryck-Decru 攻击把标准 SIDH 的密钥恢复降到多项式时间，SIKEp434/503/610/751 四个参数集全部受影响；今天看到 `2^a·3^b ± 1` 的素数不再意味着「后量子安全」，只意味着「该跑公开攻击」。
- **L1｜纯同源问题（无挠点辅助）**：仍然成立。攻击吃的是公钥里附带的 `2^a`-挠像，只有曲线 `j` 不变量、没有任何像点时问题回到一般同源问题，仍是超多项式难度；判据是公钥是不是 `(E, φ(P), φ(Q))` 三元组。
- **L1｜GPST 自适应攻击（2016）**：仍然成立。它只需要一个「回答同源像是否满足某性质」的 oracle，逐位恢复 `α` 的 MSB，成本远低于 CD 攻击；2023 年后带 oracle 的题仍按它设计，先测可观测差异（报错、超时、返回的 `j`）再决定要不要上 CD。
- **L1｜Weil 配对一致性**：仍然成立。`e(φ(P), φ(Q)) = e(P, Q)^{deg φ}` 是自检第一道关，像点抄错、`φ` 与 `φ̂` 混用、点被缩放都会在这一步暴露；它也是判断「题目给的像点是不是同一条同源的像」最快的方法。
- **L2｜公开 Castryck-Decru Sage 实现**：窗口收窄。实现基于 SageMath 9.5 时代的 API（theta 结构与 Richelot 同源模块），在 10.x 上常因函数改名或返回值变化跑不起来；两条路——用 Docker 固定 9.5 镜像，或按仓库 README 打补丁，别在 10.10（2026-09）上硬改。
- **L2｜SageMath 的 `isogeny`/`torsion_basis`**：仍然成立。SageMath 10.6（2025-04）到 10.10 的 `E.isogeny(kernel)`、`E.torsion_basis(n)` 接口未变，`torsion_basis` 在挠子群不满秩时抛错的行为也一致；大参数下 `E.order()` 会走 SEA 很慢，题目应显式 `E.set_order((p+1)^2)`。
- **L3｜运行时间与内存**：条件可用。p434 的 CD 攻击在原论文口径下是单机分钟级，p751 要小时级与更大内存；CTF 平台常见 8–16 GB 的内存上限，跑 p751 前先估峰值，必要时回到 p434 的等价小参数验证脚本链路。
- **L3｜NIST PQC 标准化状态**：已失效（作为「SIKE 将被标准化」的依据）。2024-08 定稿的 FIPS 203/204/205 只包含 ML-KEM、ML-DSA、SLH-DSA，SIDH/SIKE 不在任何标准里；看到「新协议仍在用 SIDH」的说法要直接怀疑，替代是纯同源签名（SQIsign 一类，进展以 NIST 附加签名轮次为准）。
- **L4｜题型：从「实现 SIDH」到「跑公开攻击」**：条件可用。2022 年前这类题考协议实现，2023 年后基本变成「给公钥跑 CD」，2024 年后又出现「参数被改成 `+1`、起点曲线换成二次扭、只给一侧像点」的判断题；先按 Triage 五步命中即停，不要默认标准参数。
- **L4｜toy 参数题**：仍然成立。`a, b ≤ 20` 的小参数下用 `isogenies_prime_degree` 枚举核或直接在同源图上 BFS 就能解，不必上 CD；这类题 2023 年后仍是新手向主力，也是验证「协议理解是否正确」最便宜的方式。
- **验证**：先跑 `sage -c "p=2^216*3^137-1;print(p.nbits())"` 并用 `E0.order() == (p+1)^2` 确认超奇异性，再用 `phiP.weil_pairing(phiQ,2^a) == P.weil_pairing(Q,2^a)^(3^b)` 验像点来源，两步都过才值得投入 CD 攻击。

## 攻击链与解题流程

### Step 1：锁定协议与参数形状

**目的**：确认是 SIDH/SIKE，并确定可攻侧与参数规模。

**命令**：

```python
from sage.all import *
p = 2**216 * 3**137 - 1
F.<i> = GF(p**2, modulus=x**2 + 1)
E0 = EllipticCurve(F, [1, 0])
print(p % 4, E0.order() == (p + 1)**2, (p + 1) % (2**216 * 3**137))
```

**失败分支**：`E0.order() != (p+1)**2` 直接说明不是超奇异实例，停手转普通 ECC；`p % 4 == 1` 时记下“默认 2^a 侧可能不适用”，Step 3 要用。

### Step 2：在 toy 参数上跑通协议

**目的**：用 `p = 431` 这类小参数验证自己对公钥格式、系数作用侧的理解，避免在大参数上白跑几小时。

**命令**：

```python
p, a, b = 2**4 * 3**3 - 1, 4, 3        # 431
F.<i> = GF(p**2, modulus=x**2 + 1)
E0 = EllipticCurve(F, [1, 0])
PA, QA = E0.torsion_basis(2**a); PB, QB = E0.torsion_basis(3**b)
al, be = 5, 7
phiA, phiB = E0.isogeny(PA + al*QA), E0.isogeny(PB + be*QB)
j1 = phiA.codomain().isogeny(phiA(PB) + be*phiA(QB)).codomain().j_invariant()
j2 = phiB.codomain().isogeny(phiB(PA) + al*phiB(QA)).codomain().j_invariant()
assert j1 == j2, "系数作用侧搞反了"
```

**失败分支**：断言失败说明 `α`/`β` 乘错了侧；toy 参数上都不通就不要碰 p434，先修理解。

### Step 3：判定可攻侧与扭变

**目的**：决定跑 `2^a` 侧还是 `3^b` 侧，并检查像点是否落在扭曲线上。

**命令**：

```python
print(which_side(p, E0))                    # 见核心知识点 6
print(on_twist(EA, phiPA[0]))               # 给 x 坐标
print(phiPB.order() == 2**216, phiQB.order() == 2**216)   # 像点阶是否被校验过
```

**失败分支**：像点阶不是 `2^a`（题面缩放过点）时，先恢复缩放因子再谈攻击；`on_twist` 落在 `E^twist` 上时按第 6 节把点映回。

### Step 4：跑 Castryck-Decru 公开实现

**目的**：用 `GiacomoPope/Castryck-Decru-SageMath` 恢复 Alice 的秘密 `2^a`-同源（即 `α`）。

**命令**：

```bash
git clone https://github.com/GiacomoPope/Castryck-Decru-SageMath
cd Castryck-Decru-SageMath
sage attack.py            # 入口脚本与参数顺序以仓库 README 为准；先跑 SIKEp434
# 注意：首次运行会消耗大量内存与数小时 CPU，建议先在 toy 参数上确认链路
```

**失败分支**：脚本报“cannot glue”或链在中途崩，八成是 theta distortion 符号或可攻侧选错，回 Step 3；内存不足时换更小参数集（p434 → 自建 `a=100` 级别参数）先验证链路。

### Step 5：恢复私钥并取 flag

**目的**：把恢复出的同源转成 `α`，再按题目给的密文解出明文。

**命令**：

```python
# 攻击输出通常是“核生成元”或“同源链”，两者都能读出 alpha
K = PA + alpha_rec*QA
assert E0.isogeny(K).codomain().j_invariant() == EA.j_invariant()
# 用 alpha 重算共享曲线，解封装
shared = EB.isogeny(phiPB + alpha_rec*phiQB).codomain().j_invariant()
print(shared)          # 与题目密文派生密钥对齐后解密
```

**失败分支**：`j` 对得上但解密失败，通常是共享密钥派生用了 `j` 的编码形式（字节序 / `F_{p²}` 系数顺序）不一致，不是攻击错；按题目实现逐字节比对。

## 常见变体与绕过

- **只给 Bob 公钥打 Alice**：CD 的默认方向。若题目只给 `(E_A, φ_A(P_B), φ_A(Q_B))`，也能对称地打 `3^b` 侧，但需要支持奇数次侧的后续实现，公开仓库未必覆盖，需实测。
- **参数换成 `2^a·3^b + 1`**：`p ≡ 1 mod 4`，`E_0` 的 `2`-挠结构与 `End` 都变，标准实现直接报错；先按第 6 节判侧，或改用出题人给的起点曲线重算 `End`。
- **像点被缩放**：题目把 `φ_A(Q_B)` 乘了一个单位 `u`，公钥仍“合法”，但攻击的配对一致性检查失败。先用 `e(φP, φQ)/e(P,Q)^{3^b}` 反推 `u`。
- **加了阶检查的 oracle 题**：GPST 的原始篡改会被挡；改用“同阶不同挠结构”的点（扭曲线上的点、错误特征空间的点），若仍被挡则退化为纯 CD。
- **给错误曲线要求判断**：题面给两条曲线问“哪条是 `E_A`”，本质是扭变判别；用 `is_x_coord` + `j` 比对即可，不要跑同源。
- **toy 参数直接枚举**：`a, b ≤ 16` 时同源图只有几千个节点，BFS 比 CD 快得多，别把玩具题做成大炮打蚊子。
- **把 SIDH 换成 CSIDH**：CSIDH 的交换群结构不吃 CD 攻击，看到 `class group`、`ideal`、`commutative` 就换思路（本文不覆盖）。

## 工具与脚本模板

```python
# 1. 协议自检：一条实例是否自洽（任何 SIDH 题先跑这个）
def sidh_selfcheck(p, a, b, al, be, base=(1, 0)):
    F = GF(p**2, modulus=x**2 + 1, names="i")
    E0 = EllipticCurve(F, [base[0], base[1]])
    assert E0.order() == (p + 1)**2, "not supersingular / wrong p"
    PA, QA = E0.torsion_basis(2**a); PB, QB = E0.torsion_basis(3**b)
    phiA, phiB = E0.isogeny(PA + al*QA), E0.isogeny(PB + be*QB)
    j1 = phiA.codomain().isogeny(phiA(PB) + be*phiA(QB)).codomain().j_invariant()
    j2 = phiB.codomain().isogeny(phiB(PA) + al*phiB(QA)).codomain().j_invariant()
    return j1 == j2
```

```python
# 2. 同源图 BFS：toy 参数的密钥恢复（不依赖 CD）
def bfs_key_recovery(E0, EA, ell, depth):
    from collections import deque
    seen, q = {E0.j_invariant(): 0}, deque([(E0, 0)])
    while q:
        E, d = q.popleft()
        if d == depth:
            continue
        for K in E(0).division_points(ell):
            if K.is_zero():
                continue
            E2 = E.isogeny(K).codomain()
            if E2.j_invariant() not in seen:
                seen[E2.j_invariant()] = d + 1
                q.append((E2, d + 1))
    return seen.get(EA.j_invariant())
```

```python
# 3. 像点一致性检查（判断题目是否缩放了辅助点）
def check_images(P, Q, phiP, phiQ, deg, n):
    lhs = phiP.weil_pairing(phiQ, n)
    rhs = P.weil_pairing(Q, n)**deg
    return lhs == rhs, lhs / rhs        # 比值即缩放因子的幂
```

```bash
# 4. 公开实现的最小复现流程
git clone https://github.com/GiacomoPope/Castryck-Decru-SageMath && cd Castryck-Decru-SageMath
sage --version        # 需 9.5+，低版本缺 theta / isogeny 接口
sage attack.py        # 参数集与并行选项以 README 为准
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 系数作用侧搞反 | `jA != jB`，玩具参数都算不通 | `β` 乘在 `φ_A(Q_B)` 上，`α` 乘在 `φ_B(Q_A)` 上，不要交叉 |
| 把“同构”当“相等” | 曲线 `j` 对上但私钥错 | 比较核子群或显式同构映射，别只比 `j_invariant()` |
| 大参数直接枚举核 | 脚本几分钟无输出后 OOM | `2^216` 次枚举不可行，必须走 CD 或 BFS（仅 toy） |
| `p % 4` 未检查 | 公开实现报 theta/glue 错误 | 先 `which_side`，`p ≡ 1 mod 4` 时换侧或换起点曲线 |
| 像点被缩放未察觉 | 配对一致性断言失败 | 用 `lhs/rhs` 反推缩放因子再还原 |
| 忽略阶检查仍用原始 GPST | oracle 全部返回失败 | 改用同阶不同挠结构的点；不行则转 CD |
| toy 参数套 p434 脚本 | 脚本内硬编码 `a=216, b=137` | 参数必须与题目 `p` 同步改，`torsion_basis` 的阶也要改 |
| 共享密钥编码不一致 | 攻击成功但解不出 flag | 核对 `F_{p²}` 系数顺序与字节序，按题目实现比对 |

验证方式：先在 toy 参数上让 `sidh_selfcheck` 返回 `True`，再用同一套函数处理题目参数；每次只改一个量（`p`、`a`、`b`、起点曲线），否则无法区分是参数问题还是攻击构造问题。

## 进阶方向

- Castryck-Decru 的 `(2,2)`-同源链与 theta 坐标实现细节（`richelot_aux` 的粘合公式）。
- 奇数次侧（`3^b`）的补齐：Maino-Martindale 与 Robert 的两条独立路线。
- 同原像问题的通用框架：把 SIDH、SIDH 变体与 CSIDH 的辅助点风险统一表述。
- Kerber-Declercq 硬化的参数代价与 QEDgroup / SQIsign 的安全性论证。
- 与 [crypto-finite-fields.md](crypto-finite-fields.md) 的衔接：`F_{p²}` 上的挠基计算与配对实现。

## 参考来源

1. [An efficient key recovery attack on SIDH — KU Leuven COSIC 博客](https://www.esat.kuleuven.be/cosic/blog/an-efficient-key-recovery-attack-on-sidh/) — 访问于 2026-12-09
2. [Castryck-Decru Sike Attack（数学概览，MIT 镜像）](https://math.mit.edu/~drew/CastryckDecruSikeAttack.pdf) — 访问于 2026-12-09
3. [Implementing the Castryck-Decru SIDH key recovery attack in SageMath — Fox-IT](https://www.fox-it.com/nl/research/implementing-the-castryck-decru-sidh-key-recovery-attack-in-sagemath) — 访问于 2026-12-09
4. [GiacomoPope/Castryck-Decru-SageMath（公开 SageMath 实现）](https://github.com/GiacomoPope/Castryck-Decru-SageMath) — 访问于 2026-12-09
5. [Implementing the Castryck-Decru SIDH key recovery attack in SageMath — NCC Group](https://www.nccgroup.com/research/implementing-the-castryck-decru-sidh-key-recovery-attack-in-sagemath/) — 访问于 2026-12-09
6. [An efficient key recovery attack on SIDH — ePrint 2022/975](https://eprint.iacr.org/2022/975) — 访问于 2026-12-09
