---
title: "CTF Crypto - Nova Folding 与递归证明攻击"
categories: ["crypto"]
topics:
  - "folding scheme"
  - "Nova / Cyclefold"
  - "R1CS 与 Relaxed R1CS"
  - "IVC（增量计算验证）"
  - "承诺与随机性"
  - "跨曲线攻击"
signals:
  - "题目给出 Nova/Supernova/SuperNova 或 folding 相关实现代码"
  - "出现 relaxed R1CS、commitment、cross term 等结构体"
  - "挑战随机性由 Fiat-Shamir 本地生成且可复现"
  - "题目要求伪造一个能通过 IVC 验证的新证明"
  - "代码里两条曲线互相承诺（cycle of curves），或 MIMC/Poseidon 缺一轮常量"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Crypto - Nova Folding 与递归证明攻击

> **适用版本**：Nova 原论文（2021）与开源实现（microsoft/Nova、sonobe）；不同实现的 relaxed R1CS 字段命名有差异，需实测
> **最后更新**：2026-12-09
> **覆盖**：folding scheme 原理、Nova/ Cyclefold 两条曲线结构、relaxed R1CS 与 cross term、IVC 验证逻辑、Fiat-Shamir 与跨曲线攻击面、CTF 题型
> **参考**：Nova 论文（eprint 2021/370）、microsoft/Nova、sonobe（PSE）

**与既有文章的分工**：`crypto-zkp.md` 讲通用 zkSNARK 与电路编写；本文专攻 Nova 系 folding/IVC 实现中的攻击面：从折叠结构到伪造证明。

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

先判断题目属于"算法题"还是"实现审计题"。Nova 系题目极少让人硬算 witness，绝大多数是验证逻辑有缺口，或 Fiat-Shamir 的哈希输入不完整。

**信号一：代码里出现 folding 相关命名**
出现 `fold`、`Nova`、`SuperNova`、`CycleFold`、`RelaxedR1CS`、`cross_term` 等标识符，或 `Cargo.toml` 里依赖 `nova-snark`、`sonobe`、`arecibo`。
先判断题目给的是"完整实现"还是"参数文件"：只有实现类题目存在代码级攻击面，纯参数题应转去看曲线参数与哈希常量。

**信号二：结构体里出现 (u, E, W) 三元组**
relaxed R1CS 实例常写成 `{ comm_W, comm_E, u, X }`，其中 `u` 是标量。
这是 folding 与普通 R1CS 最直接的分水岭——普通 R1CS 只有 witness 与公开输入，没有松弛标量与误差向量。

**信号三：挑战值 r 可在本地重算**
verifier 用 transcript 哈希生成 `r`，而 transcript 只喂了部分公共输入。
能本地复现 `r` 说明哈希输入确定且封闭，缺字段即可被挑选，详见知识点 5。

**信号四：两条曲线互相承诺**
出现 Pallas/Vesta 或 BN254/Grumpkin 之类的 cycle；一条曲线上的承诺在另一条曲线上被验证。
字段类型在两条曲线间搬运处，是最容易出现"字节相同、语义不同"混淆的位置，也是常被忽略的检查盲区。

**信号五：题目要求伪造而非求原像**
要求"给出能通过 IVC verify 的新证明/新实例"，而不是解出 witness 中的 flag。
这类题几乎必然打验证逻辑而非底层数学难题，优先审计 verifier 的检查项是否完整、顺序是否正确。

补充一条经验：真正的 Nova 实现里 `r` 会被塞进 zkSNARK 的公开输入，因此"`r` 可任意改"只在简化版或教学版成立。看到 `FoldingScheme::verify` 里 `r` 直接来自 `proof` 结构体而非重算，基本可以确定题目是可操纵的。

反之，若 `r` 由 `transcript.squeeze()` 现场生成且 transcript 完整，就不要在 `r` 上浪费时间，转去查初始实例绑定与承诺绑定性。

Triage 决策（按序命中即停）：

1. 能定位 FS transcript 的字段列表且存在缺项 → 走"缺字段伪造折叠实例"路线，成本最低。
2. verifier 只检查最终 folded 实例 → 检查 cross term `T` 是否被真正约束、初始实例是否被绑定。
3. 承诺方案是自实现或可替换 → 找绑定性（binding）缺口，或利用 hash 承诺无同态性。
4. 两条曲线字段混用或承诺跨曲线 → 走跨曲线字段/常量混淆。
5. 以上都不成立 → 老实算 witness，或转向实现层 side channel（步数上限、序列化差异、debug 断言）。

## 核心知识点

### 1. Folding：把两个实例折成一个

证明者持有两个 relaxed R1CS 实例 `(u1,E1,W1)`、`(u2,E2,W2)`，取随机 `r`，先算交叉项 `T = Az1∘Bz2 + Az2∘Bz1 - u1·Cz2 - u2·Cz1`。
再折叠出 `u' = u1 + r·u2`、`E' = E1 + r·T + r²·E2`、`W' = W1 + r·W2`。注意 `T` 必须被额外承诺，它是唯一携带两实例相乘信息的量。

关键性质：verifier 不做向量运算，只做标量与群元素运算，因此 N 步 IVC 的验证成本被摊销成 O(1)。

```text
fold(u1,E1,W1, u2,E2,W2, r):
  T  = cross_term(u1,E1,W1, u2,E2,W2)
  u' = u1 + r*u2
  E' = E1 + r*T + r^2*E2
  W' = W1 + r*W2
  return (u', E', W')
```

失败分支：若实现里 T 只按 A/B 项计算而漏掉 `u·C` 项，折叠实例仍能通过本地自洽断言，但跨实现验证会失败——CTF 里这常被反过来用于构造"自洽但错误"的实例。

### 2. Nova 的双曲线结构

Nova 把 IVC 的 verifier 电路放在附曲线（secondary，Vesta）上，主证明与 folding 发生在主曲线（primary，Pallas）上。
两条曲线的标量域互为对方的基域，因此"在一条曲线上算承诺、在另一条曲线上验证其群运算"不需要昂贵的非原生域模拟，这就是 cycle of curves 的作用。

具体流向是：主曲线折叠 `(u,E,W)` 与承诺 → 把承诺作为附曲线电路的公开输入 → 附曲线电路验证承诺并输出新的实例承诺 → 下轮再回主曲线。
正因为两端域大小相同，代价才从"模拟外域运算"降到"一次同构搬运"，这也是 Nova 相比早期递归方案快一个数量级的原因。

失败分支：若题目只实现一条曲线、把 verifier 电路也放在同一曲线上，`Fq`/`Fr` 混用不会被自动发现，必须人工比对类型标注与特征值。

CTF 里判断是否双曲线的快办法：看群运算的模数个数。Pallas 与 Vesta 的特征值不同，`p` 与 `q` 都会出现在代码或常量表里；只出现一个模数就是单曲线实现，跨曲线攻击面直接消失，此时应转向 FS 或承诺。

### 3. Relaxed R1CS 与 cross term

普通 R1CS 要求 `Az∘Bz = Cz`；relaxed 版本引入标量 `u` 与误差向量 `E`，放松为 `Az∘Bz = u·Cz + E`。
新增的 `u`、`E` 正是让"两个实例线性组合后仍可验证"的代数开关：组合后等式左侧多出的交叉项被 `T` 吸收，右侧多出的项被 `E` 吸收。

```rust
pub struct RelaxedR1CSInstance<G: Group> {
    pub comm_W: Commitment<G>,
    pub comm_E: Commitment<G>,
    pub u: G::Scalar,
    pub X: Vec<G::Scalar>,
}
```

cross term `T` 来自两个实例相乘时的交叉项，是折叠过程中唯一需要额外承诺的量；`comm_T` 若没进 transcript，`r` 就可被事后挑选。
反之若 `comm_T` 进了 transcript 但 `comm_E` 没进，攻击者仍可在两个候选 `E` 间做选择，效果类似。
还有一处容易漏：`u` 与公开输入 `X` 若只承诺其一，攻击者可以改另一个而保持 `comm` 不变——折叠等式对 `(u, X)` 是线性的，改动会传导到 `E'`，只要 `E'` 未被固定就有解。

失败分支：实现把 `u` 固定为 1（"半松弛"），折叠后的实例仍满足原始 R1CS，攻击者可用未松弛实例替换松弛实例来绕过 `E` 的检查。

### 4. IVC 验证逻辑

N 步计算只产生一个最终折叠实例：prover 每步 fold 一次，verifier 最终检查 `(u, E, W)` 的承诺与一个针对 folding 关系的 zkSNARK 证明，成本与 N 无关。
CTF 出题点常在于：把最终实例的 `u` 当可信输入，或跳过对初始实例的检查，或允许 `r` 由证明方自带。

```python
def ivc_verify(vk, z0, zi, proof):
    assert proof.u == 1 and proof.u_prev == 1   # 常见但可被绕过的假设
    folded = fold(proof.running, proof.step, proof.r)
    assert folded.u == proof.u
    assert snark_verify(vk, folded, proof.pi)
    return zi == hash_chain(z0, proof.steps)
```

注意最后一行：把 `zi` 与哈希链对比是"应用层"检查，真正的密码学保证只在 `snark_verify` 里；两者不一致时优先怀疑后者被绕过。

失败分支：若 `r` 由 prover 提供且未被 snark 公开输入约束，verifier 会接受任意 `r` 对应的折叠结果——现实实现里 `r` 常直接取自 proof 结构体。

### 5. Fiat-Shamir 与 transcript

交互式协议中 `r` 由 verifier 随机给出；非交互化后 `r = H(transcript)`。
transcript 必须包含全部公共输入：vk、两个实例及其承诺、`comm_T`、以及轮次/域名分隔符。漏喂任何一项，prover 就能在算完 `T` 之后再挑 `r`。

```python
import hashlib
def challenge(*parts: bytes) -> int:
    h = hashlib.sha256(b"nova-v1").digest()   # 域名分隔符
    for p in parts:
        h = hashlib.sha256(h + p).digest()
    return int.from_bytes(h, "big")
# 漏掉 comm_T 时：r 可在 T 计算之后挑选
```

实战定位法：在 `challenge()` 入口打日志，把被哈希的字节串逐个打印，与文档声明的 transcript 布局逐项比对；再看 `verify` 侧是否用同一顺序重算——顺序错位与缺字段同样致命。

失败分支：只喂 `H(u1, u2, comm_W)` 而漏 `comm_T`/`comm_E` 时，攻击者固定其余字段解出 `r`，使 `E' = E1 + r·T + r²·E2` 落到目标承诺上。

### 6. 跨曲线承诺与字段混淆

cycle 结构下 Pallas 的基域与 Vesta 的标量域是同一个域，但实现里常写成两个不同的类型别名（如 `Fq` 与 `Fr`）。
混用后果：同一个字节串在一侧被当标量、另一侧被当基域元素，序列化能过、语义已错，承诺绑定随之失效；这类 bug 不会被类型系统拦住，只能靠审计或差分测试发现。

另一种常见退化：承诺从 Pedersen 换成自实现 hash（无同态、无绑定），folding 的代数关系直接崩塌，verifier 却只比对 hash 值。
判据很简单：承诺必须是群元素且同态，折叠等式里的 `E1 + r·T + r²·E2` 才能在承诺层面被验证；否则整个 folding 只是"看起来像"。

失败分支：简化版 Nova 用 `hash(W)` 代替群承诺时，可用长度扩展或哈希碰撞绕过检查——需实测题目的哈希构造。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（折叠等式与 IVC 定义是否仍然成立）｜L2 实现/库层（microsoft/Nova、arecibo、sonobe 的结构体与 trait 细节）｜L3 工具/环境层（Rust 版本、`pasta_curves` 与 `arkworks` 组合、Cargo.lock）｜L4 题型/出题层（是否还把题出成「伪造一个能过 verifier 的实例」）；层越靠上失效越慢，越靠下越容易被一次依赖升级整体带走。
- **L1｜relaxed R1CS 的 (u,E,W) 折叠等式**：仍然成立。`u′ = u1 + r·u2`、`E′ = E1 + r·T + r²·E2`、`W′ = W1 + r·W2` 出自 Nova 论文（eprint 2021/370），2023 年后的 SuperNova、HyperNova、Sangria 都保留同一形状，「两实例线性组合后仍可验证」的推理不必改；唯一要盯的是把 `u` 固定为 1 的半松弛变体，它会让 `E` 检查被未松弛实例绕过去。
- **L1｜cross term `T` 的承诺缺失**：仍然成立。`T` 是折叠里唯一携带两实例相乘信息的量，没进 transcript 或没被承诺，`r` 就能在算完 `T` 之后挑选，这是本文 Triage 第一条路线至今有效的原因；判据是 verifier 侧 `fold()` 与 prover 侧 `commit_T` 的字段集合不一致。
- **L1｜Fiat-Shamir 挑战只喂部分公共输入**：仍然成立。这类缺陷属于哈希输入不完整，与曲线和库版本无关，2023–2024 年审计与赛题里仍反复出现；本地能重算出 `r` 就说明 transcript 闭合，缺字段即可伪造，验证成本只有一次字段比对。
- **L2｜microsoft/Nova 原仓库与 `nova-snark` crate**：窗口收窄。原仓库在 2023 年后基本冻结，维护重心转到 argumentcomputer/arecibo 与 PSE 的 sonobe，`RelaxedR1CSInstance` 字段、`FoldingScheme` trait 名和 feature gate 都随 fork 变化；题目给 `Cargo.toml` 时必须先确认实际解析到哪个实现，别照旧教程的 API 名硬改。
- **L2｜sonobe 的 Nova / Sangria / HyperNova 后端**：条件可用。CycleFold（eprint 2023/1192）把附曲线上的 verifier 电路抽成可复用组件，sonobe 随后按 folding 变体拆成不同 type alias，换后端就要改 `comm_T` 的类型与曲线参数；跨曲线字段混淆只在题目真实现了双曲线时成立，单曲线版用 Pallas/Vesta 两个不同特征值即可排除。
- **L3｜`pasta_curves` 与 `arkworks` 的大版本组合**：条件可用。Pallas/Vesta 的 `p`、`q` 特征值从 2020 年定稿后未变，但 crate 大版本会改序列化格式与 `Group::Scalar` 关联类型，arkworks 0.5（2024）与 0.4 的 `PrimeField` 接口不兼容；题目锁了 `Cargo.lock` 就按锁定版本跑，要求你 `cargo update` 时优先钉回 0.4 系，免得编译错误被误读成逻辑漏洞。
- **L3｜Rust 工具链与 `generic_const_exprs`**：窗口收窄。Nova 系代码大量依赖 nightly 的常量泛型，2023-12 的 Rust 1.75 之后 stable 仍不提供该特性；容器里只装 stable 时先看 `rust-toolchain.toml` 固化的通道，缺 nightly 就把长度检查改成运行时断言，别因为编译失败判定题目不可解。
- **L4｜题型从「求 witness」转向「伪造 verifier」**：仍然成立且更极端。2024 年后的 folding 题几乎都写成「给你一个简化 verifier，伪造能通过 IVC verify 的实例」，本文 Triage 五步（FS 缺字段→cross term 未约束→承诺绑定性→跨曲线→老实算）顺序仍适用，先查初始实例绑定远比去解格或离散对数划算。
- **L4｜教学简化版（单曲线 + hash 承诺）**：仅历史题。2021–2022 年常见用 `hash(W)` 顶替 Pedersen 承诺的写法，2023 年后新题基本换成真群承诺或直接给 arkworks 电路；若仍遇到 hash 承诺版本，主攻面是长度扩展与碰撞而不是折叠代数，「承诺必须同态」的判据在这里退化成一次可绕过的哈希比较。
- **验证**：在题目仓库 `grep -rn -e absorb -e squeeze -e challenge src/` 把 prover 与 verifier 的 transcript 字段列成两列，差集非空即仍在本文 Step 2 射程内；再 `cargo tree -i nova-snark` 与 `cargo tree -i pasta_curves` 确认实际版本，最后用一条被篡改的 `comm_T` 跑 `cargo test`，verifier 拒绝才说明检查完整。

## 攻击链与解题流程

以下五步是通用骨架，实际题目的差异通常只体现在 Step 2 的字段列表与 Step 4 的验证入口上。若时间紧张，可直接从 Step 2 切入：FS 漏字段是出现频率最高的一类，且验证成本极低——只需比对 prover 与 verifier 两侧的哈希输入集合。

每一步都建议留痕：命令、输出摘要、以及"这一步排除了什么"。Nova 题目的攻击面窄但分支多，靠排除法收敛比靠灵感可靠。

### Step 1：识别实现与版本

**目的**：确认题目是 Nova 原版、Cyclefold 还是 sonobe 封装，决定攻击面落在 transcript、cross term 还是承诺方案。

**命令**：`grep -rn "RelaxedR1CS\|comm_T\|cross_term\|fold" --include=*.rs .`，再读 `Cargo.toml` 锁定版本，对照上游源码看是否被裁剪。
同时确认构建模式与断言开关：`debug_assertions`、`#[cfg(debug_assertions)]` 包住的检查在 release 下全部消失。

还要记录三件事：曲线名与域特征值、transcript 用的哈希、以及承诺是否用群元素。这三项决定了后面能走哪条路——任一项与上游不同，就说明题目是改写版而非原版，攻击面也随之改变。

**失败分支**：源码被裁到只剩二进制 → 转接口探测，从序列化格式反推字段顺序与数量。

### Step 2：定位 transcript 的喂入字段

**目的**：找出 `r` 的哈希输入集合，判断是否漏字段。

**命令**：搜索 `challenge`/`transcript`/`absorb`/`append` 的所有调用点，画一张"哪些字段进了哈希"的对照表。
对照表至少包含：`vk`、`(u1,E1)` 承诺、`(u2,E2)` 承诺、`comm_T`、轮次编号、域名分隔符。缺哪列，就在 Step 3 用哪列做自由度。

**失败分支**：哈希用自定义 sponge（Poseidon/MIMC）→ 需复现轮常量，见变体章节的缺轮常量攻击。

### Step 3：构造自洽的错误实例

**目的**：在漏字段前提下，让折叠后的 `(u', E')` 与 prover 想要的 witness 一致。

**命令**：写小脚本解 `r`，使 `comm(E1 + r·T + r²·E2)` 等于目标承诺；`r` 自由可选时直接取满足等式的值。
若目标承诺固定、`r` 只有一个自由度，就把 `r` 当作未知量解二次方程；无解时改用 `u'` 或 `W'` 做第二自由度。

**失败分支**：`r` 被 snark 电路约束（真正的 Nova）→ 转为攻击 `T` 的计算遗漏或承诺绑定。

### Step 4：伪造 IVC 证明并本地验证

**目的**：先本地跑通 verify，再对齐远程 verifier 的检查序列。

**命令**：`cargo run --release --bin verify -- --proof forged.json`，记录每条 assert 的先后与断言内容。
把本地 verifier 的检查项抄成清单，逐条标注"能否绕过"；远程通常就是同一份代码，只是输入通道不同。

**失败分支**：本地与远程版本不同 → 以远程报错文本为准，逐字段对齐序列化布局。

### Step 5：提交与收敛

**目的**：通过远程校验拿 flag。

**命令**：`nc host port < forged.bin` 或提交 JSON；失败时保留响应做差分。
差分重点：报错发生在解析阶段还是验证阶段。解析失败说明字段布局不符，验证失败说明攻击点选错，回到 Step 2 重判。

**失败分支**：远程有额外检查（初始实例、步数上限、曲线参数）→ 回 Step 1 补对应绕过。

## 常见变体与绕过

题干里出现"验证通过即可"而没提"证明零知识"时，几乎可以确定考点在验证完整性而非密码学强度。

- **缺字段 FS**：最经典的一类。transcript 少喂 `comm_T` 或 `comm_E`，即可在算完 `T` 后挑 `r`。
- **错误松弛实例**：`u` 固定为 1 或 `E` 恒为零向量；verifier 不校验 `u` 语义时直接放过，折叠链看似自洽。
- **链上验证合约**：EVM 版 verifier 常把 pairing/预编译地址与曲线参数写死，替换参数可能让 `ecPairing` 返回 true（具体实现需实测）。
- **实现版降级**：debug 构建跳过 assert，或 `#[cfg(test)]` 分支被误编译进 release；先看 `Cargo.toml` 的 release profile。
- **MIMC/Poseidon 缺轮常量**：哈希退化导致 transcript 可碰撞，效果等价于 FS 漏字段，且更难被发现。
- **承诺可替换**：Pedersen 换成纯 hash，失去同态性后 folding 等式可被伪造，verifier 仍只比对 digest。

## 工具与脚本模板

**模板一：Python 模拟 folding 与挑 r**

```python
# 玩具版：标量域 mod p，验证 E' = E1 + r*T + r^2*E2 的可操纵性
p = 2**61 - 1
def fold(u1, E1, u2, E2, T, r):
    return (u1 + r*u2) % p, (E1 + r*T + r*r*E2) % p
# r 未进 transcript 时，给定目标 E_target 解二次方程：
# r^2*E2 + r*T + (E1 - E_target) = 0  (mod p)
```

**模板二：定位 FS transcript**

```text
1. grep -rn "absorb\|append\|update" src/ | grep -i "transcript\|fs"
2. 列出每个 absorb 的实参，与 verifier 侧重算处逐项对齐
3. 缺项 → 记录缺失字段名，进 Step 3 构造
```

模板一只验证"代数上可操纵"，不模拟群承诺；把它接到真实曲线时，需要把 `E` 换成群元素、把解方程换成解离散对数不可行的等式——通常改成直接选取 `r` 而非反解。

更直接的办法是在 `challenge()` 里打日志，打印被哈希的字节串，与文档声明的 transcript 布局逐项比对；需实测题目的哈希是否加了域名分隔符。

若题目不给源码只给二进制，可以走差分路线：构造两个仅在某个字段上不同的输入，观察 `r` 是否变化。变则说明该字段进了 transcript，不变则说明漏喂——这一步比读汇编快得多，且结论直接可用于 Step 3 构造。

另一个常用手法是"零字段测试"：把 `comm_T` 置为群单位元、`E` 置零，看 verifier 是否仍接受。教学版实现常漏掉对单位元的显式拒绝，因为默认承诺校验只比相等不比非平凡性。

## 易错点与验证

易错点的共性是"把上游实现的行为当成规范"，而题目往往恰好改了其中一处。

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 relaxed R1CS 当普通 R1CS | 断言 `Az∘Bz = Cz` 恒失败 | 补上 `u·Cz + E` 两项，`u` 为标量 |
| 混淆 Pallas/Vesta 字段类型 | 序列化能过、验证却不过 | 打印两域特征值，确认基域/标量域对应关系 |
| 认为 `r` 一定被电路约束 | 本地改 `r` 后 verifier 仍通过 | 查 snark 公开输入是否含 `r`；不含即可操纵 |
| 忽略初始实例检查 | 折叠链自洽但起点伪造 | 校验 `(u0,E0)` 承诺与初始公开输入绑定 |
| 用 hash 承诺替代群承诺 | 折叠等式代数上不成立 | 确认承诺同态性，或直接攻击 hash 绑定 |
| 本地跑通就提交 | 远程因版本差异拒绝 | 以远程 verifier 的 assert 顺序为准逐项对齐 |

验证顺序建议：先验证结构（字段数、类型宽度），再验证代数（折叠等式是否成立），最后验证协议（transcript 是否完整）。顺序颠倒时容易在错误层面反复试错。

## 进阶方向

- 读 Nova 论文的 folding 正确性与可靠性证明，找出"随机性只用于交叉项"这一前提被破坏时的构造。
- 自己实现 Cyclefold 的 verifier circuit，体会字段在两条曲线间搬运时的类型转换点。
- 研究 SuperNova/Supernova 的非均匀 IVC，检查不同指令的折叠是否共享同一 transcript。
- 跟踪 microsoft/Nova 的公开 issue 讨论，从维护者的修复 diff 反推历史攻击面。
- 把 folding 与 lookup/decider 结合的实现（如 sonobe 的 decider）作为下一类审计目标。

## 参考来源

以上链接均为官方论文或官方文档入口；具体到某个实现的字段命名与序列化布局，请以仓库当前代码为准，不确定处一律标注"需实测"。

1. https://eprint.iacr.org/2021/370 — Nova: Recursive Zero-Knowledge Arguments from Folding Schemes（访问于 2026-12-09）
2. https://github.com/microsoft/Nova — microsoft/Nova 官方实现与 issue 讨论（访问于 2026-12-09）
3. https://sonobe.pse.dev/folding-and-sonobe.html — Folding and sonobe（访问于 2026-12-09）
4. https://sonobe.pse.dev/design/novacyclefold-circuit.html — Nova + CycleFold 电路设计（访问于 2026-12-09）
5. https://sonobe.pse.dev/usage/fold.html — sonobe fold 使用文档（访问于 2026-12-09）
6. https://sonobe.pse.dev/ — sonobe 文档首页（PSE）（访问于 2026-12-09）
