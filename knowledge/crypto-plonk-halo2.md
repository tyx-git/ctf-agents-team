---
title: "CTF Crypto - PLONK/Halo2 约束系统漏洞"
categories: ["crypto"]
topics:
  - "PLONK 门方程与选择子错位"
  - "置换论证与 copy constraint 断裂"
  - "公开输入与 instance 列绑定"
  - "Fiat-Shamir 转录与挑战顺序"
  - "Halo2 lookup、自定义门与 region 语义"
  - "欠约束定位与恶意 prover 构造"
signals:
  - "仓库含 circom 源码、.zkey、verification_key.json 或 .ptau"
  - "verification_key.json 里 \"protocol\" 字段为 \"plonk\""
  - "Rust 依赖出现 halo2_proofs、halo2、pse/halo2 或 pasta_curves"
  - "源码出现 constrain_equal、assign_advice、create_gate、meta.lookup"
  - "Verifier 合约里 IC 数组长度与 nPublic 不一致"
  - "transcript absorb 只喂了 commitment，没喂 public inputs"
  - "MockProver 对人为构造的非法 witness 返回 Ok"
  - "证明 JSON 中 A/B/C/Z/T 点全为零或 (0,1)"
load_when: "目标给出 zk-SNARK 电路/验证器代码、需要判断证明是否可伪造、或发现公开输入未被约束时加载本文"
---

# CTF Crypto - PLONK/Halo2 约束系统漏洞

> **适用版本**：PLONK（eprint 2019/953）与 snarkjs 0.6–0.7 / circom 2.0–2.2、halo2_proofs 0.1–0.4 与 PSE fork、gnark 0.9–0.12、arkworks 0.4–0.5
> **最后更新**：2026-12-13
> **覆盖**：门方程与选择子、置换/copy constraint、公开输入绑定、Fiat-Shamir 转录缺陷、Halo2 lookup 与自定义门、欠约束定位与伪造构造
> **参考**：eprint 2019/953、Halo2 Book、snarkjs、circom、gnark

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

约束系统题的核心不是「破密码学」，而是「找一个让 verifier 满意的赋值」。先确认栈（circom/snarkjs、Halo2、gnark、arkworks），再确认漏洞层级：电路欠约束 > 公开输入未绑定 > 转录缺陷 > 证明层伪造。

### 看到 X 说明 Y（判据）

- 目录里有 `.circom` + `circuit.zkey` + `verification_key.json` → circom 2.x + snarkjs；先看 vk 的 `"protocol"` 是 `"plonk"` 还是 `"groth16"`。
- 存在 `*.ptau` 且体积 ≥ 2^k 级别 → PLONK/KZG 类，SRS 大小直接决定电路上限，也决定能否自造 zkey。
- `verification_key.json` 含 `Qm`, `Ql`, `Qr`, `Qo`, `Qc`, `S1`, `S2`, `S3`, `X_2`, `nPublic` → 标准 PLONK vk，字段缺失即攻击面。
- Rust 依赖出现 `halo2_proofs` / `pasta_curves` → Halo2，入口是 `impl Circuit<F>` 的 `configure` 与 `synthesize`。
- 源码里有 `meta.create_gate` 但表达式没有乘选择子 → 门对所有行生效，是强约束，通常不是漏洞；反过来「选择子算了但没用」才是。
- 出现 `constrain_equal(a, b)` 且 `a`、`b` 分属两列但其中一列未 `enable_equality` → 在 halo2 官方实现会 panic，在魔改 fork 里常常静默失效。
- `meta.lookup` 的 table 列没有填满 2^k 行 → 未赋值行默认 0，等价于「0 在表里」，可用来绕过范围检查。
- `instance` 列存在但没有任何 `constrain_equal` 或 `q_pi * (advice - instance)` 绑定 → 公开输入可任意指定。
- 验证器合约的 `require(publicSignals.length == nPublic)` 缺失 → 多余公开信号被静默忽略。
- 电路把 `out` 赋成 `x * x` 却从未把 `out` 与任何 instance 绑定 → 输出不影响验证结果，statement 可伪造。
- 哈希挑战只 absorb 了 `A`、`B`、`C`，没 absorb `publicInputs` → 存在跨 statement 重用证明的空间。
- 证明文件和 `public.json` 同时给出而电路源码缺失 → 只能做验证器层攻击（零证明、点替换、长度错位）。

### 看到 X → 下一步（决策）

- 有完整电路源码 → 先做「输出反推」：从每个 public 输出出发，看它被哪条约束固定，缺哪条就攻哪条。
- 只有验证器合约 → 先读 pairing 前系数：`PI` 项是否参与，`nPublic` 是否校验，点是否在曲线上（`isOnCurve`）。
- 有 `.zkey` 无源码 → `snarkjs zkey export verificationkey` 拿 vk，再看能否用 `snarkjs plonk verify` 复现，转去伪造公开输入。
- 发现 `nPublic` 与实际信号数不一致 → 构造多余信号，逐个试是否被忽略，命中即伪造 statement。
- 发现 MockProver 接受非法 witness → 直接写恶意 witness 求满足约束的赋值，通常在 1–2 个自由变量上手工解。
- 发现挑战生成早于承诺 → 走 Last Challenge Attack 路线，自造 quotient 承诺。
- 发现 table 未填满 → 用 0 值构造被证明的值，常见于 `LessThan` 与 `IsZero` 的边界。
- 什么都看不出 → 先跑 `snarkjs plonk verify` 确认基线通过，再逐字节改 proof，观察报错位置定位解析逻辑。

### 按序补测清单（命中即止）

1. `jq . verification_key.json` 看协议、曲线、`nPublic`、域参数是否齐全。
2. 用 `snarkjs plonk verify vk.json public.json proof.json` 跑通基线，记录耗时与返回。
3. 把 `public.json` 中每个值 +1，重复验证，若仍通过则公开输入未绑定。
4. 在 `public.json` 末尾追加一个元素，若仍通过则长度未校验。
5. 把 `proof.json` 中所有 G1/G2 点替换成 `["0","1"]`（无穷远点），看是否被接受。
6. 读电路源码，对每个 `signal output` 搜 `===`、`<==`、`constrain_equal`，确认有约束落点。
7. 用 `MockProver` 或 `snarkjs` 的 `--verbose` 看约束行号，定位「哪一行没有约束」。

## 核心知识点

### PLONK 的门方程与选择子

- 标准门方程：`q_L·a + q_R·b + q_O·c + q_M·a·b + q_C + PI(X) = 0`，五项选择子加公开输入多项式。
- `q_L/q_R/q_O/q_M/q_C` 在 setup 阶段被固定进 vk；prover 只能选 witness，不能改选择子。
- 选择子必须取 0/1：非布尔选择子会让「关闭的门」以非零权重生效，等价于额外约束，通常只会让证明失败。
- 真正可利用的是**错位**：`q_O` 被编码到错误的列、`q_M` 写成 `q_L`，导致目标 wire 完全自由。
- 常量列 `q_C` 若被误设为 0，`x = 5` 这类常数约束消失，prover 可任取 `x`。
- 公开输入多项式 `PI(X) = Σ pi_i · L_i(X)`，`L_i` 是第 i 行的 Lagrange 基；行号与电路布局必须严格一致。
- 一条约束只覆盖一行；`2^k` 行里未被任何选择子激活的行是「自由行」，可放任意值（只要 copy constraint 不牵连）。
- 自定义门写成「选择子 × 表达式向量」：`create_gate` 返回的每个表达式都必须带选择子，否则变成全局约束（安全但低效）。
- 反向漏洞：`q_custom` 被算出但从未传给 `create_gate`，门等于没定义。
- 常见手写 verifier 错误：用 `q_L·a + q_R·b + q_O·c + q_M·a·b + q_C` 但漏掉 `PI(ζ)` 项，公开输入完全不参与校验。

### 置换论证与 copy constraint 断裂

- 置换 σ 把 3n 个单元分成等价类，同一类共享一个 witness 值，这是「变量复用」的唯一机制。
- Grand product 检查：`Z(ωX)·∏(w_i + β·id_i + γ) = Z(X)·∏(w_i + β·σ_i + γ)`。
- 边界条件 `Z(ω^{n+1}) = 1` 必须用 `ω^{n+1} = ω` 这个点，写成 `Z(1) = 1` 是经典实现错误，会让最后一行逃逸。
- 漏一条 `constrain_equal` → 两个逻辑上同一个变量的 cell 变成独立变量，攻击者分别赋值即可。
- 只约束 `a` 与 `c`、漏掉 `b` 是最常见的三选二错误，尤其在手写 gadget 里。
- 复制到 `instance` 列时，instance 也必须进入置换；只把 advice 互相复制、不连 instance，公开输入就悬空。
- halo2 的 `enable_equality(column)` 必须对参与 copy 的每一列调用，否则 `constrain_equal` 直接 panic（旧版本）或静默无效（fork）。
- `AssignedCell` 用完即弃：region 内 `assign_advice` 的返回值没被 `constrain_equal` 接住，值就只存在于 witness 里。
- 组合 gadget 时复用 `Cell` 索引到错误列（同名变量不同列），编译器不报错，约束落空。
- 检查手法：把两个本应相等的 cell 赋成不同值，`MockProver` 若仍 `Ok` 就是断裂。

### 公开输入与 instance 绑定

- circom 的 `signal input` 默认 private，`component main {public [x]}` 才把 `x` 放进 `publicSignals`。
- PLONK 验证时 `PI(ζ)` 由公开输入线性组合算出，必须同时进入 linearization 与最终 pairing 两侧。
- 自研 verifier 的经典漏洞：只在计算 `PI(ζ)` 时用了公开输入，但最终等式里没有 `PI(ζ)` 项 → 任意公开输入都通过。
- snarkjs 的 `verify` 会校验 `publicSignals.length === vk.nPublic`；合约里手写的 verifier 常常漏掉这条 `require`。
- 合约若用 `uint256[] memory publicInputs` 且循环上界写死成常量，多余元素被忽略 → 可附加无关信号。
- Halo2 的 instance 是独立列，必须用 `q_pi * (advice - instance) = 0` 或 `constrain_equal` 绑定。
- `q_pi` 选择子未 `enable` 或未 `assign` → 整列 instance 不产生任何约束。
- 攻击形态：保持 proof 不变，只改 `public.json`，若验证仍过则 statement 完全伪造成功（余额、身份、哈希前像任选）。
- 反向检查：把公开输入改成域外值（≥ p）或负数编码，看 verifier 是否做范围/规范化检查。

### Fiat-Shamir 转录与挑战顺序

- PLONK 的挑战链：`α`（quotient 分割）→ `β, γ`（置换）→ `ζ`（求值点）→ `v`（批量 opening）。
- 每个挑战必须在「它要绑定的承诺」之后 absorb：先 `A`、`B`、`C`，再 `β, γ`；先 `T` 的三段，再 `ζ`。
- 若 `ζ` 在 `T` 承诺之前生成 → prover 可先看 `ζ` 再构造 `T`，Last Challenge Attack 可在部分电路中伪造。
- 若公开输入不进 transcript → 同一份 proof 可能绑到另一个 statement（取决于 verifier 把 PI 放在哪一步）。
- 若缺少 domain separator（协议名、曲线、电路指纹）→ 跨电路/跨协议证明重用。
- 用字符串拼接哈希且无长度前缀 → `("ab","c")` 与 `("a","bc")` 撞同一输入，可构造歧义转录。
- 挑战取模：`hash % p` 在 p ≈ 2^254 时偏差可忽略；若实现用 32 位模数或截断，偏差可爆破。
- 弱随机源（`time(NULL)`、`rand()`、固定种子）→ 挑战可离线预测，prover 能针对固定点构造多项式。
- 修复范式：transcript 固定顺序 absorb 所有公开值 + 所有承诺 + 协议标识，挑战只从 transcript 派生。

### Halo2 的 lookup、自定义门与 region

- lookup 约束写法：`meta.lookup(|meta| vec![(input_expr, table_expr)])` 配 `TableColumn`，input 必须是 advice 表达式。
- table 列必须用 `assign_fixed` 填满 2^k 行；未填行默认 0，等价于「0 恒在表中」，范围检查形同虚设。
- `q_lookup` 必须是布尔选择子（`Selector`），否则可构造非 0/1 值让 lookup 恒成立。
- `Selector` 分 simple（单列）与 complex（多列乘积），complex selector 的表达式若写错列，等价于换了一个门。
- region 是赋值的作用域，`Rotation::cur()/next()/-1` 跨 region 边界会读到未初始化 cell；官方实现对未赋值 cell 报错，fork 可能返回 0。
- `create_gate` 的表达式里漏掉 `q` 因子 → 门对所有行生效，通常导致证明失败而不是漏洞。
- `ConstraintSystem::enable_equality` 影响 copy 约束的可用性，也影响 `Selector` 的复用规则。
- `Circuit::without_witnesses` 用于生成 vk，若 `configure` 依赖 witness（例如按 witness 决定门数量）→ vk 与 pk 不一致，部分实现不校验这一点。
- 检查手法：`MockProver::run` 后用 `verify()` 看约束错误；再用「非法 witness 应失败」的反向测试确认真有约束。

### 欠约束定位与恶意 prover 构造

- 定位流程：列出每个 public 输出 → 找它参与的约束 → 找约束里的自由变量 → 判断能否独立赋值。
- 自由变量计数：电路行数 `2^k` × 列数 减去独立约束数，剩余自由度就是可伪造空间。
- 恶意 witness 测试：把输出设成目标值，其余变量随便填，`MockProver` 通过即欠约束。
- 常见缺失：范围检查（`Num2Bits`/`LessThan`）、非零性检查（`IsZero` 反向）、布尔性检查、除法分母非零。
- 域回绕是把柄：`balance - amount` 在 `F_p` 里为负等价于 `p + balance - amount`，没有 range check 就永远「足够」。
- 零证明测试：PLONK 的 pairing 在两侧都是无穷远点时恒成立，若 verifier 不检查点非零/在曲线上，全 0 证明直接过。
- 伪造公开输入：保持 proof 不变改 `public.json`，比构造完整假证明便宜得多，优先试。
- statement 伪造成功后，把目标（flag 条件、余额、白名单）写成满足约束的赋值，再让 verifier 接受。

| 场景 | 判据 | 动作 |
|---|---|---|
| circom + zkey | vk 有 Qm/Ql/Qr/Qo/Qc | 逐门核对选择子与输出绑定 |
| 输出未被约束 | 改 public.json 仍通过 | 构造满足约束的任意输出 |
| `nPublic` 未校验 | 多加一个 public signal 仍通过 | 附加信号伪造 statement |
| instance 未绑定 | 改 instance 值仍通过 | 任意公开输入攻击 |
| table 未填满 | 证明 0 值恒成立 | 绕过范围检查 |
| ζ 早于 T | 转录里挑战顺序可见 | 自造 quotient 承诺 |
| 零证明通过 | 点全为 (0,1) 仍 verify | 直接伪造任意 statement |

```circom
pragma circom 2.1.6;
// 典型欠约束：只约束了差值非零，没做范围检查
template BalanceCheck() {
    signal input balance;
    signal input amount;
    signal output ok;
    signal diff;
    diff <== balance - amount;          // 域内减法，负数会回绕成 p - x
    signal inv;
    inv <== 1 / diff;                   // 只证明 diff != 0
    ok <== 1;
}
component main {public [balance, amount]} = BalanceCheck();
// 攻击：amount = balance + 1 时 diff = p - 1 != 0，约束全部满足
```

```rust
// 依赖: halo2_proofs 0.3+, pasta_curves
use halo2_proofs::{dev::MockProver, pasta::Fp, plonk::Circuit};
fn hunt<C: Circuit<Fp>>(circuit: C, k: u32, instance: Vec<Vec<Fp>>) {
    let prover = MockProver::run(k, &circuit, instance).unwrap();
    // 期望：非法 witness 必须让 verify() 返回 Err
    match prover.verify() {
        Ok(()) => println!("欠约束：非法 witness 通过了约束系统"),
        Err(errs) => println!("约束生效，失败行数 = {}", errs.len()),
    }
}
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（门方程、置换论证、公开输入绑定是否仍成立）｜L2 实现/库层（circom 与 snarkjs、halo2_proofs、gnark、arkworks 的版本行为）｜L3 工具/环境层（Node、`jq`、验证脚本的默认检查）｜L4 题型/出题层（给完整电路还是只给 verifier）；L1 的约束语义几乎不变，收窄全在「工具链换了几代、默认检查变严了」。
- **L1｜PLONK 门方程与选择子**：仍然成立。`q_L·a + q_R·b + q_O·c + q_M·a·b + q_C + PI(X) = 0` 出自 eprint 2019/953，2024 年后的 UltraPlonk 与各类 fork 仍兼容这个形状；真正可利用的仍是选择子错位与 `q_C` 被误设，而不是方程本身。
- **L1｜置换论证与 copy constraint 断裂**：仍然成立。漏一条 `constrain_equal` 就让两个逻辑上同一的变量变成独立变量，Grand product 的边界条件 `Z(ω^{n+1}) = 1` 写成 `Z(1) = 1` 仍是手写实现的经典错误；判据始终是「本应相等的两个 cell 赋不同值后 verifier 是否还过」。
- **L1｜公开输入必须进 `PI(ζ)` 与最终 pairing**：仍然成立。只在算 `PI(ζ)` 时用了公开输入、最终等式里却没有这一项，任意公开输入都能通过，这是跨 circom、gnark、Halo2 的通用漏洞；改 `public.json` 后验证仍过即命中。
- **L1｜零证明（点全为 `(0,1)`）**：条件可用。PLONK 的 pairing 在两侧都是无穷远点时恒成立，verifier 不检查点在曲线上或非零就会被全 0 证明打穿；2023 年后 `snarkjs` 导出的 Solidity verifier 已内建曲线检查，手写合约仍是高发区。
- **L2｜circom 2.1.8 与 snarkjs 0.7.x**：仍然成立。这是 2023–2024 年的事实标准组合，`snarkjs plonk verify vk.json public.json proof.json` 与 `zkey export verificationkey` 的 CLI 名未变；但 snarkjs 0.7 起对 `publicSignals.length` 与 `vk.nPublic` 的一致性更严，旧题的多余信号技巧会直接报错而不是静默通过。
- **L2｜circom 2.2.x 的 `--O2` 与 signal 消除**：窗口收窄。新版编译器的优化会消除未被约束的输出信号，`nPublic` 与电路布局随之变化；用旧 `.zkey` 配新编译器产出的 `r1cs` 会尺寸不符，先 `snarkjs r1cs info` 对齐再谈漏洞。
- **L2｜halo2_proofs 0.3.0（2024-03）**：窗口收窄。0.3 起 `MockProver`、`Value`、`AssignedCell` 的 API 与 0.1/0.2 有出入，`enable_equality` 未调用时 `constrain_equal` 的 panic 行为在 PSE fork 里也被改过；题目锁 `halo2_proofs = "0.3"` 就按 0.3 的语义读，别拿 0.1 的教程判断这里该不该 panic。
- **L3｜Node 22（2024-04）与 snarkjs 的模块加载**：条件可用。snarkjs 0.7 的 witness generator 仍是 wasm 加 ESM，Node 22 对 `require` 与 ESM 混用的限制更严，老脚本要改成 `import` 或在 `package.json` 里声明 `"type": "module"`；本地跑不通先查 Node 版本，不要怀疑证明。
- **L4｜题型：从完整电路审计到只给 verifier**：窗口收窄。2023 年后更多只给 `verification_key.json`、`public.json` 与合约，此时攻击面收缩到公开输入绑定与 precompile 调用地址；有完整源码的题仍按「输出反推约束」走，两条路线的成本差一个数量级。
- **L4｜MockProver 反向测试法**：仍然成立。把本该失败的非法 witness 喂进 `MockProver::run` 再 `verify()`，仍是五分钟内定位欠约束的标准手法；`assert_satisfied` 通过即说明约束真缺，比读代码快。
- **验证**：`jq .protocol verification_key.json` 确认是 `plonk` 还是 `groth16`，再 `snarkjs plonk verify vk.json public.json proof.json` 跑通基线；随后把 `public.json` 每个值加 1 重跑、末尾再追加一个元素重跑，两者仍通过就分别对应公开输入未绑定与长度未校验。

## 攻击链与解题流程

### Step 1 · 判定栈与协议

**目的**：把题目收敛到唯一实现（circom/snarkjs、Halo2、gnark），从而确定攻击面在电路层还是验证器层。
**命令**：`jq -r '.protocol, .nPublic, .curve' verification_key.json`；`grep -rn "halo2_proofs\|create_gate\|constrain_equal" --include=*.rs .`。
**失败分支**：vk 字段残缺时改用 `snarkjs zkey export verificationkey circuit.zkey vk.json` 重新导出；仍失败则从合约 ABI 反推（`nPublic = IC.length - 1`）。

### Step 2 · 建立基线并确认验证路径

**目的**：拿到「合法证明必过、非法证明必败」的基线，后续每次改动才有对照。
**命令**：`snarkjs plonk verify verification_key.json public.json proof.json`；合约侧用 `cast call $VERIFIER "verifyProof(uint256[24],uint256[1])" ...`。
**失败分支**：基线不过说明输入被规范化过（十进制/十六进制、G2 点顺序），先用 `snarkjs zkey export soliditycalldata` 生成标准 calldata 对齐格式。

### Step 3 · 定位未绑定项

**目的**：找出「改了也不影响验证结果」的输入，这是最省力的伪造入口。
**命令**：`python3 mutate.py public.json proof.json --fields all --verify 'snarkjs plonk verify vk.json {pub} {proof}'`。
**失败分支**：所有字段都被绑定时，转去读电路源码做输出反推；若无源码，改攻 Fiat-Shamir 顺序与点校验。

### Step 4 · 构造满足约束的赋值或伪造 proof

**目的**：把「未绑定」变成「任意 statement 通过」，产出可提交的 proof/public 组合。
**命令**：`python3 forge.py --vk vk.json --target-public '["1337"]' --out proof.json`（内部用 py_ecc 复现转录并做零证明/点替换）。
**失败分支**：零证明被拒说明 verifier 检查了点合法性，改为保留原 `A/B/C`、只改 `T` 与求值，或用欠约束自由变量重算 witness 后本地 `snarkjs plonk prove`。

### Step 5 · 本地复验再提交

**目的**：确保伪造物在题目同版本 verifier 上通过，避免格式差异导致误判。
**命令**：`snarkjs plonk verify verification_key.json forged_public.json forged_proof.json && cat forged_public.json`。
**失败分支**：本地过、远端不过时，比对 verifier 版本（solidityverifier 的 pragma 与库版本）与曲线参数，重点查 G2 坐标顺序与 `negate` 约定。

## 常见变体与绕过

- **输出未绑定**：`out` 有赋值无约束；判据是改 `public.json` 中该输出后验证仍通过。
- **范围检查缺失**：`Num2Bits`/`LessThan` 没接；判据是提交 `p + small` 仍满足「小于」。
- **布尔性缺失**：bit 只约束在域内不约束 0/1；判据是 bit 取 `p-1` 时约束仍成立。
- **常数约束丢失**：`q_C = 0`；判据是改动被「固定」的常量后证明仍通过。
- **instance 悬空**：Halo2 里 instance 列无 `q_pi`；判据是改 instance 值后 `MockProver` 仍 `Ok`。
- **table 稀疏**：lookup 表未填满 2^k；判据是被证明值取 0 时恒过。
- **转录缺公开输入**：挑战只绑承诺；判据是同一 proof 换 public 仍过。
- **挑战顺序错误**：`ζ` 早于 `T`；判据是能构造出让 `T(ζ)` 自洽的假商多项式。
- **点校验缺失**：verifier 不查 `isOnCurve` 与无穷远点；判据是全 0 点证明通过。
- **`nPublic` 未校验**：多余信号被忽略；判据是 `public.json` 多一项仍过。
- **selector 复用错列**：complex selector 引用错列；判据是某行约束在错误列上生效，目标列自由。
- **vk 与 pk 不一致**：`without_witnesses` 依赖 witness；判据是本机 prove 出的证明在题目 verifier 上不过。

## 工具与脚本模板

- `snarkjs plonk verify vk.json public.json proof.json`：最小验证命令，先跑通基线。
- `snarkjs zkey export verificationkey circuit.zkey vk.json`：从 zkey 提 vk，字段名即攻击面清单。
- `snarkjs zkey export solidityverifier circuit.zkey Verifier.sol`：拿合约，读 pairing 与 `require` 逻辑。
- `snarkjs zkey export soliditycalldata public.json proof.json`：生成标准 calldata，对齐 G2 坐标顺序。
- `circom circuit.circom --r1cs --wasm --sym`：生成 `.sym` 用于把约束行号映射回源码信号名。
- `snarkjs r1cs info circuit.r1cs`：看约束数、wire 数、public 数，估算自由度。
- `MockProver::run(k, &circuit, instance)` + `verify()`：Halo2 下最快发现「非法 witness 通过」。
- `cargo test --features dev-graph` + `CircuitLayout`：可视化行/列布局，找自由行。
- `py_ecc`（`pip install py_ecc`）：复现 bn128/bn254 的 G1/G2 运算与 pairing，造零证明。
- `cast`（foundry）：`cast call` 直接打 verifier 合约，绕过前端。
- `jq`：批量改 `public.json` 字段做变异测试。
- `halo2_proofs::dev::cost`：统计约束数与 degree，判断是否存在「多算但没用」的门。

依赖：`node 18+` + `snarkjs 0.7`、`circom 2.1+`、`python3` + `py_ecc`、`rust 1.75+` + `halo2_proofs`。下面脚本对 `public.json` 做逐字段变异，定位未绑定输入。

```python
#!/usr/bin/env python3
# 依赖: py_ecc, subprocess；用途：找出改了也不影响验证的公开输入
import json, subprocess, sys, tempfile, os

VK, PUB, PROOF = "verification_key.json", "public.json", "proof.json"
CMD = ["snarkjs", "plonk", "verify", VK, "{pub}", "{proof}"]

def verify(pub_path):
    return subprocess.run([c.format(pub=pub_path, proof=PROOF) for c in CMD],
                          capture_output=True).returncode == 0

def main():
    base = json.load(open(PUB))
    assert verify(PUB), "基线不通过，先对齐格式"
    free = []
    for i in range(len(base)):
        for delta in (1, -1, 7):
            mutated = list(base)
            mutated[i] = str(int(base[i]) + delta)
            path = os.path.join(tempfile.mkdtemp(), "public.json")
            json.dump(mutated, open(path, "w"))
            if verify(path):          # 该字段未被绑定
                free.append(i)
                print(f"[+] 未绑定字段 #{i}: {base[i]} -> {mutated[i]}")
                break
    # 追加一个多余信号，测试是否校验长度
    extra = base + ["1"]
    path = os.path.join(tempfile.mkdtemp(), "public.json")
    json.dump(extra, open(path, "w"))
    print("[+] 长度校验缺失" if verify(path) else "[-] 长度已校验")
    print("自由字段:", free)

if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 本地 verifier 通过、合约不通过 | G2 坐标顺序或 negate 约定不同 | 用 `export soliditycalldata` 生成标准 calldata 对比 |
| 改了公开输入验证反而失败 | 该输入确实进了 `PI(ζ)` | 转攻未绑定的输出或 instance |
| 零证明被拒 | verifier 检查了点合法性 | 保留原承诺点，只改求值与商多项式 |
| `MockProver` 永远 Ok | 该电路用 `MockProver` 不做 keygen，忽略 vk 一致性 | 同时测一个「显然非法」的 witness 作对照 |
| 挑战复现不出来 | 转录 absorb 顺序或域分隔符不同 | 逐字节 dump transcript，与源码 `absorb` 顺序对齐 |
| 挑战能复现但 proof 不过 | 求值点 `ζ` 用了未归约的域元素 | 检查 `from_str`/`Fr.fromHexString` 的归约 |
| lookup 测试总过 | table 列未填满，0 默认命中 | 用非 0 值测试，或先填满 table |

- 验证：非法 witness（把输出改成任意值）必须让 `MockProver::verify()` 返回 `Err`，否则才算确认欠约束。
- 验证：改动 `public.json` 任一字段后验证必须失败，否则才算确认「未绑定」。
- 验证：伪造 proof 在原版 `snarkjs` 与题目合约上都要通过，才算真正可提交。
- 验证：转录复现要能逐挑战对上源码打印值，才算复现成功。
- 验证：zero-proof 测试要求证明里至少一个点非无穷远时被拒，才能排除「verifier 完全不检查」。

## 进阶方向

- 写一个「自由变量计数」脚本：从 `.r1cs` 读约束矩阵，用线性代数算零空间维数，量化欠约束程度。
- 对 Last Challenge Attack 做可复现实验：在最小 PLONK 电路上删掉 `T` 的 absorb，测量伪造成功所需尝试次数。
- 复现 Frozen Heart 类问题：把 transcript 的 generator 或 statement 从哈希输入中移除，观察跨 statement 复用是否成立。
- 用 `halo2` 的 `CircuitLayout` 画 2^k 行地图，标出无选择子覆盖的行，统计可自由赋值的 cell 数。
- 研究 `without_witnesses` 依赖 witness 时 vk/pk 不一致的利用条件，构造能过 verifier 的证明。
- 对 gnark 的 PLONK 实现做同样审计：`frontend.NewSchema` 的 public/private 划分与 `Verify` 的 `nPublic` 检查。

## 参考来源

- PLONK: Permutations over Lagrange-bases for Oecumenical Noninteractive arguments of Knowledge：https://eprint.iacr.org/2019/953 （访问于 2026-12-13）
- Halo2 Book（zcash）：https://zcash.github.io/halo2/ （访问于 2026-12-13）
- zcash/halo2 仓库：https://github.com/zcash/halo2 （访问于 2026-12-13）
- PSE halo2 fork：https://github.com/privacy-scaling-explorations/halo2 （访问于 2026-12-13）
- iden3/snarkjs：https://github.com/iden3/snarkjs （访问于 2026-12-13）
- iden3/circom：https://github.com/iden3/circom （访问于 2026-12-13）
- ConsenSys/gnark：https://github.com/ConsenSys/gnark （访问于 2026-12-13）
- arkworks 生态：https://github.com/arkworks-rs （访问于 2026-12-13）
- Zcash Protocol Specification（Orchard/Halo 2 章节）：https://zips.z.cash/protocol/protocol.pdf （访问于 2026-12-13）
