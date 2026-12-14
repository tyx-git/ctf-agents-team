---
title: CTF Crypto - 零知识证明与电路审计
categories: ["crypto"]
topics:
  - zero knowledge proof
  - circom
  - R1CS
  - Groth16
  - PLONK
  - snarkjs
  - witness forgery
  - circuit audit
signals:
  - circom
  - snarkjs
  - zk
  - R1CS
  - Groth16
  - PLONK
  - witness
  - circuit
  - nullifier
  - trusted setup
  - verifier.sol
  - proof.json
load_when: 题目给出 circom 电路、R1CS/zkey、verifier.sol 或 proof.json，需要在本地复现证明、伪造 witness 或审计欠约束。
---

# CTF Crypto - 零知识证明与电路审计

> **适用版本**: circom 2.1.6+，snarkjs 0.7.x，circomlib 2.0，Node 20，SageMath 10.x（BN254 参数）
> **最后更新**: 2026-11-29
> **覆盖**: ZK 三性质与 Fiat-Shamir、R1CS/witness 布局、Circom 语法陷阱、snarkjs 全流程、Groth16 与 PLONK 差异、toxic waste、欠约束漏洞与假 witness、nullifier 双花、链上 verifier
> **参考**: circom 文档, snarkjs, RareSkills 欠约束系列, Groth16/PLONK 论文, circomspect

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [ZK 三性质](#zk-三性质)
  - [R1CS 与 witness](#r1cs-与-witness)
  - [Circom 语法](#circom-语法)
  - [snarkjs 流程](#snarkjs-流程)
  - [Groth16 与 PLONK](#groth16-与-plonk)
  - [可信设置与 toxic waste](#可信设置与-toxic-waste)
  - [电路漏洞清单](#电路漏洞清单)
  - [构造假 witness](#构造假-witness)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

ZK 题的入口是“**电路 + 证明 + 验证者**”三件套。先确定验证发生在哪一层（链上 `verifier.sol`、Python 脚本、远程服务），再决定是“造一个能过约束的假 witness”还是“直接改公开输入”。

五分钟内做完：

1. 收集产物：`.circom`、`.r1cs`、`.zkey`、`verification_key.json`、`proof.json`、`public.json`、`verifier.sol`。
2. `snarkjs r1cs info` 看约束数、wire 数、公开输入数、标签数。
3. 读 `component main {public [...]}`，确认哪些 signal 真正对验证者可见。
4. 扫 `<--`、`assert(`、`if (`、`Num2Bits`、`LessThan`，这些是欠约束高发点。
5. 明确目标：伪造 proof、超额取款、复用 nullifier、伪造 Merkle 路径、改 public input。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 只给 `verifier.sol` + proof | 链上验证 | 看 pairing 检查但 public input 顺序 |
| 有 `.zkey` 无 `.ptau` | 只能 prove 不能重做 setup | 直接 `wtns calculate` |
| `<--` 后无 `===` | 欠约束 | 改对应 signal |
| `assert(x < 2**64)` | 只做 witness 检查 | 直接给大数 |
| 余额/金额无范围检查 | 域内溢出 | 用 `p-1` 表示负数 |
| 出现 nullifier 数组 | 双花 | 看链上是否置位、是否绑定 secret |

## 核心知识点

### ZK 三性质

| 性质 | 定义 | 被破坏时 |
|---|---|---|
| 完备性 | 真命题 + 诚实证明者 → 验证通过 | 一般不会坏，坏了是 bug |
| 可靠性 | 假命题通过的概率 ≤ negl | 直接伪造 proof |
| 零知识 | 存在模拟器 S，`view` 与 `S(stmt)` 不可区分 | 泄露 witness，通常不是 CTF 目标 |

`knowledge soundness` 是加强版：存在提取器，能从通过的证明者那里抽出 witness。CTF 里真正要打的是**可靠性**，不是零知识。

Σ-protocol 三段：`a = rG`（commit）→ `e`（challenge）→ `z = r + e·x`（response）。**special soundness**：两条同 `a` 不同 `e` 的接受记录可解出 `x`。Fiat-Shamir 用 `e = H(statement || a)` 去掉交互；一旦 `H` 的输入漏掉 statement 或某个承诺，就会出现：

- **弱 Fiat-Shamir**：`e = H(a)`，同一 proof 可搬到任意 statement（Frozen Heart 类问题，2022 年披露，影响多个 PlonK 实现）。
- **重放**：链上没记 nullifier / nonce。

### R1CS 与 witness

每条约束是

```
⟨a_i, w⟩ · ⟨b_i, w⟩ = ⟨c_i, w⟩,   w = (1, x_pub, x_priv, 中间信号)
```

- 一次乘法 = 一条约束，加减法免费（并入线性组合）。
- 约束次数只能是 2，所以范围检查只能比特分解：`n` 位 → `n` 条约束（lookup 可降）。
- `w[0] = 1` 是常数项，公开输入从 `w[1]` 开始，顺序由 `main {public [...]}` 声明决定。
- `snarkjs r1cs print circuit.r1cs circuit.sym` 打印每条约束对应的信号名，审计第一步。

| 文件 | 内容 | 用途 |
|---|---|---|
| `.r1cs` | 约束系统（binary） | 审计、`wtns check` |
| `.sym` | signal ↔ wire 下标 | 定位假 witness 偏移 |
| `.wtns` | witness 向量（binary） | 伪造目标 |
| `.zkey` | proving key（含 CRS） | prove |
| `vk.json` | `nPublic`、`IC[]`、`alpha/beta/gamma/delta` | 验证 |
| `proof.json` | `pi_a/pi_b/pi_c` | 提交 |

### Circom 语法

```circom
pragma circom 2.1.6;
include "circomlib/circuits/comparators.circom";

template Check() {
    signal input a;        // 默认 private
    signal input b;
    signal output out;
    signal t;

    t <-- a * b;           // 只赋值，不产生约束（漏洞源头）
    t === a * b;           // 补上约束才安全
    out <== t + 1;         // 赋值 + 约束
    assert(a != 0);        // 只在生成 witness 时检查，不进 R1CS
}

component main {public [a]} = Check();
```

- `<--` / `-->`：只赋值；`<==` / `==>`：赋值 + 约束；`===`：只有约束。
- `signal` 不可变；`var` 是编译期变量，可任意改。
- `for` 在编译期展开；`if` 的条件必须是编译期常量，否则要改写成 `sel * A + (1-sel) * B` 并约束 `sel ∈ {0,1}`。
- `component` 的 input 必须显式连接（漏接编译报错）；output 漏接不报错，默认 0 且无约束。
- `Num2Bits(n)` 只保证“分解出的 n 个 bit 拼起来等于输入”，不保证输入 < 2^n 之外的东西；旧版 `Num2Bits` 还能被“别名攻击”，需要 `AliasCheck`（circomlib 里 `Num2Bits_strict`）。

### snarkjs 流程

```bash
circom circuit.circom --r1cs --wasm --sym -o build
snarkjs r1cs info build/circuit.r1cs

# 一次性可信设置（CTF 通常已给，跳过前 6 行）
snarkjs powersoftau new bn128 12 pot12_0.ptau -v
snarkjs powersoftau contribute pot12_0.ptau pot12_1.ptau --name=me -e="seed"
snarkjs powersoftau prepare phase2 pot12_1.ptau pot12_final.ptau -v
snarkjs groth16 setup build/circuit.r1cs pot12_final.ptau c_0.zkey
snarkjs zkey contribute c_0.zkey c_final.zkey --name=me -e="seed"
snarkjs zkey export verificationkey c_final.zkey vk.json

snarkjs wtns calculate build/circuit.wasm input.json w.wtns
snarkjs groth16 prove c_final.zkey w.wtns proof.json public.json
snarkjs groth16 verify vk.json public.json proof.json
snarkjs zkey export solidityverifier c_final.zkey verifier.sol
snarkjs zkey export soliditycalldata public.json proof.json
```

关键点：

1. `wtns calculate` 只跑 wasm，**不检查约束**；必须 `snarkjs wtns check circuit.r1cs w.wtns`。
2. `public.json` 的顺序 = `main {public [...]}` 声明顺序，链上 `IC` 下标与之对应。
3. 想换电路必须重做 setup，因为 `.zkey` 与 `.r1cs` 绑定。
4. `snarkjs wtns export json w.wtns` 得到明文 witness，是假 witness 的定位依据。

### Groth16 与 PLONK

| 维度 | Groth16 | PLONK |
|---|---|---|
| 可信设置 | 每电路一次 MPC | 通用 SRS，可更新 |
| 约束系统 | R1CS | PLONKish（自定义门 + 置换） |
| proof 大小 | 3 个群元素（A∈G1, B∈G2, C∈G1） | 约 9 个 G1 元素 + 若干求值（未验证具体数） |
| 验证开销 | 3 次 pairing | 约 2 次 pairing + MSM（未验证） |
| 电路改动 | 重做 setup | 换电路即可 |

Groth16 验证等式（`a_i` 为公开输入）：

```
e(A, B) = e(α, β) · e( (Σ_i a_i(βu_i + αv_i + w_i)) / γ , γ ) · e(C, δ)
```

**可延展性**：对任意标量 `s`，令

```
B' = B + s·δ₂,   C' = C − s·A
```

则 `e(A, B') = e(A,B)·e(A, sδ₂)`，而 `e(C', δ) = e(C, δ)·e(−sA, δ)`，两边的增量都是 `e(A, δ)^s`，正好抵消。所以“给一个合法 proof，要求提交另一个不同的 proof”这类题，用这条恒等式直接过。

### 可信设置与 toxic waste

Groth16 的 CRS 由 `τ, α, β, γ, δ` 生成，这五个数就是 toxic waste。任一项泄露的后果：

| 泄露项 | 后果 |
|---|---|
| `τ` | 可在 `τ` 处对任意 witness（不论是否满足约束）求商多项式 `h(τ)`，直接伪造 proof |
| `α, β` | 可重算 `A, B` 抵消公开输入项，伪造任意 statement |
| `γ = 1` | `IC` 项退化，公开输入不再被绑定 |
| `δ = 1`（`vk.delta2 == G2 生成元`） | `C` 可自由调整，验证等式退化 |

CTF 常见泄漏形态：

- 仪式命令用了 `-e="test"` 之类可猜的熵 → 本地重放即可得到同一组参数。
- 只做了 `phase1`、没 `prepare phase2`，参数结构异常。
- `tauG1` 里 `τ` 很小，`BSGS` / `baby-step giant-step` 直接解离散对数。

### 电路漏洞清单

| # | 漏洞 | 典型代码 | 利用方式 |
|---|---|---|---|
| 1 | 欠约束 | `t <-- a*b;` 无 `===` | `t` 取任意值 |
| 2 | `assert` 当约束 | `assert(in < 2**64)` | witness 生成时直接给大数（若 wasm 被改/绕过） |
| 3 | 无范围检查 | 余额、金额直接加减 | 用 `p-1` 当 `-1`，`balance + (p-1) ≡ balance-1` |
| 4 | public 未绑定 | `component main = T();` 全 private；或 verifier 忽略 `nPublic` | 改 `public.json` |
| 5 | nullifier 未绑 secret | `nullifier <== H(secret)` 但 `secret` 无约束 | 任意造 nullifier，重复取款 |
| 6 | Merkle 路径未校验 | 只算 root 不 `===` 比较 | 伪造任意路径 |
| 7 | index bit 未约束 | `pathIndex[i]` 未做 0/1 检查 | 自由选左右子树 |
| 8 | 算术溢出 | 域内回绕 | `2^253 * 4` 变小 |
| 9 | 输出未约束 | `out <-- f(x)` | 输出自由，下游全错 |
| 10 | 悬空 component | output 未连接 | 默认 0，等于约束缺失 |

第 3 条是最常见的“超额取款”：电路里 `newBalance <== balance - amount`，只加了 `balance >= amount` 的 `LessThan(64)`，但 `amount` 本身没做 64 位范围检查，于是 `amount = p - 1` 让 `balance - amount` 回绕成 `balance + 1`。

### 构造假 witness

路线 A：直接改 `.wtns` 二进制。每个信号是 32 字节小端（BN254），顺序与 `witness.json` 一致。

```python
data = bytearray(open("witness.wtns", "rb").read())

def find(val: int):
    b = int(val).to_bytes(32, "little")
    return [i for i in range(len(data) - 32) if data[i:i+32] == b]

print(find(5))          # 候选偏移
data[108:140] = (10).to_bytes(32, "little")   # 覆盖 out
open("exploit.wtns", "wb").write(data)
```

要点：

1. 先用 `snarkjs wtns export json` 拿到下标，再用 `.sym` 把下标映射到信号名，最后用上面的 `find()` 反查字节偏移。
2. 值可能重复，从后往前改，改完立刻 `snarkjs wtns check`。
3. 只能改**没有约束**的信号；改被约束的信号会 check 失败（但这本身就是判断约束是否存在的实验）。
4. 头部结构：magic `wtns` + 版本 + 段表，段 2 是数据区；不同 snarkjs 版本头部长度略有差异，所以用搜索而不是硬编码偏移。

路线 B：不改 witness，改 statement。若 verifier 只校验 `public.json` 的前几项、或链上 `IC` 长度没校验，直接构造 `public.json` 与已有 proof 匹配。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Σ-protocol、Fiat–Shamir、Groth16/PLONK 的数学性质）｜L2 实现/库层（snarkjs 0.7、circomlib 2.0、导出的 Solidity verifier）｜L3 工具/环境层（Node、EVM 预编译与链上 gas、本地链工具）｜L4 题型/出题层（假 witness、nullifier 双花、公开输入错位）；L1 的漏洞永远不会被补，L2/L3 的差异才是 PoC 跑不起来的真正原因。
- **L1｜Σ-protocol 与 Fiat–Shamir**：仍然成立。三段式 `a=rG`、`e`、`z=r+e·x` 与 special soundness 不随实现变化；2022 年 Frozen Heart 之后主流库已把 commitment 纳入 challenge 哈希，但 CTF 仍大量故意写成 `e=H(statement)`，判据是 challenge 的输入里有没有承诺。
- **L1｜Groth16 可延展性**：仍然成立。对任意标量 s 取 `B'=B+s·δ₂`、`C'=C−s·A` 仍能得到另一份合法 proof，与库版本无关；只能在应用层把 proof 与 statement 绑定，题目若要求"提交第二份不同 proof"就是直接套这条。
- **L2｜snarkjs 0.7.x 全流程**：仍然成立。`powersoftau`→`groth16 setup`→`zkey contribute`→`export verificationkey` 的命令链未变；`zkey export solidityverifier` 输出现已是 0.8.x pragma 并依赖 `Pairing` 库，接进老合约前先看导出文件的 pragma 再定编译器版本。
- **L2｜PLONK 与通用 SRS**：条件可用。PLONK 的通用 SRS 可复用、换电路不必重做仪式，但 snarkjs 的 PLONK 实现自 0.7 后基本冻结，2023 年后新项目多转 Halo2 与 Plonky3；CTF 里的 PLONK 题更常考"自定义门约束写错"而不是证明系统本身。
- **L2｜链上 verifier 与 BN254 预编译**：仍然成立。BN254 的 pairing/ecAdd/ecMul 预编译在 2019 年 EIP-1108 降价后一直是链上验证的最省路径，绝大多数题也把曲线锁死在 bn128；2025 年 Pectra 引入 BLS12-381 预编译（EIP-2537）后才有第二条路，CTF 迁移很慢。
- **L3｜Node 与 ffjavascript**：窗口收窄。snarkjs 依赖 ffjavascript 的 BigInt 与 `worker_threads`，Node 18 于 2025-04 结束维护，镜像升到 Node 20/22 后锁在 0.6 线的脚本会先撞运行时问题；复现前先跑 `snarkjs --version`。
- **L3｜Foundry 与本地链**：条件可用。Foundry 1.x（2025 年起）的 cheatcode 名称与 `forge test` 默认行为与 0.2 线不同，老 PoC 直接编译会报未知 cheatcode；纯离线题可以只用 `python3` 复现 pairing 等式，不必起链。
- **L4｜计分板型 ZK 题**：仍然成立但变难。2023 年后更多题只给 `.zkey` + `verifier.sol` 而不给 `.circom`，逼你从 `.sym` 与 `wtns export json` 反推信号布局；目标也从"伪造 proof"扩到"超额取款/重复领取"，需要同时读合约。
- **L4｜nullifier 双花**：仍然成立。`nullifier <== H(secret)` 但 secret 未约束、或链上 `used[nullifier]` 在转账之后才置位，这两类写法在 2023 年后的链上题里依旧高频；判据是置位与余额扣减的先后顺序。
- **验证**：`snarkjs zkey verify circuit.r1cs pot_final.ptau circuit_final.zkey` 能过说明仪式链完整，`snarkjs wtns check circuit.r1cs w.wtns` 能过说明 witness 满足全部约束，两条都过再谈伪造路线。

## 攻击链与解题流程

### Step 1：本地复现

用题目给的 `input.json` 跑通 `wtns calculate → prove → verify`。跑不通说明产物版本不匹配，先解决环境。

### Step 2：确认验证层

链上：读 `verifier.sol` 的 `nPublic`、`IC.length`、pairing 预编译调用；脚本：读 `verify(vk, public, proof)` 的入参顺序。

### Step 3：静态审计

按“电路漏洞清单”逐条扫。重点看 `<--` 附近有没有 `===`、每个算术结果有没有配套范围检查。

### Step 4：选路线

- 有欠约束 → 假 witness（路线 A）。
- 公开输入没绑定 → 改 `public.json`（路线 B）。
- 只要求“另一个 proof” → Groth16 可延展（`B' = B + sδ₂`）。
- 有 nullifier → 看链上是否真的置位、是否绑定 `secret`。

### Step 5：造 witness 并 check

改完必须 `snarkjs wtns check` 通过，否则证明阶段会被 zkey 里的约束拒绝。

### Step 6：prove + verify

本地 `groth16 verify` 通过后再打远程。链上提交用 `soliditycalldata`，注意 G1/G2 坐标顺序（`pi_b` 是 `[[x_c1,x_c0],[y_c1,y_c0]]`）。

### Step 7：失败回退

`wtns check` 失败 → 说明该信号被约束，换第 1/2/9 类漏洞；verify 失败但 check 通过 → 是公开输入顺序或 vk 不匹配。

## 常见变体与绕过

- **Groth16 可延展**：`B' = B + s·δ₂`、`C' = C − s·A`，proof 变但 statement 不变。
- **弱 Fiat-Shamir**：转录哈希漏掉 public input，proof 可跨 statement 复用。
- **链上只校验部分公开输入**：Solidity verifier 手改过 `nPublic`，或 `require` 只查了数组长度。
- **递归证明**：外层电路没有把内层 `vk` 哈希约束进 public input，可换内层电路。
- **Pedersen 承诺**：绑定性依赖离散对数；曲线光滑或点不在素数阶子群时可打开任意值。
- **nullifier 复用**：`mapping(bytes32 => bool)` 未置位、或只在本合约置位而跨合约共享 proof。

## 工具与脚本模板

```bash
# 1. 环境（Node 20）
npm i -g snarkjs
# circom 需从源码或 release 安装
circom --version    # 2.1.x
```

```bash
# 2. 审计三连
snarkjs r1cs info circuit.r1cs
snarkjs r1cs print circuit.r1cs circuit.sym
snarkjs wtns export json w.wtns
```

```python
# 3. 检查 vk 结构：IC 长度必须等于 nPublic + 1
import json
vk = json.load(open("vk.json"))
assert len(vk["IC"]) == vk["nPublic"] + 1, "IC 长度异常，公开输入可能未绑定"
print(vk["nPublic"], vk["delta2"])
```

```python
# 4. 域溢出构造（BN254 scalar field）
p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
amount = p - 1          # 表示 -1
balance = 1
print((balance - amount) % p)   # 2，等价于 balance + 1
```

```bash
# 5. 链上提交
snarkjs zkey export soliditycalldata public.json proof.json
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `wtns check` 失败 | 改了被约束的信号 | 只改 `<--` 且无 `===` 的信号 |
| `prove` 报错 | witness 长度或 zkey 不匹配 | 用同一套编译产物 |
| `verify` 失败 | `public.json` 顺序错 | 按 `main {public [...]}` 顺序重排 |
| 链上 revert | G2 坐标顺序反了 | 用 `soliditycalldata`，别手拼 |
| 约束数暴涨 | 范围检查位数过大 | 换 lookup / 分段检查 |
| 找不到 signal 偏移 | `.sym` 与 `.wtns` 不同版本 | 重新 compile 后再 export |
| `assert` 明明该拦截 | wasm 被替换/未走 wasm | 直接构造 witness，绕开生成器 |

验证顺序永远是：`wtns check` → 本地 `groth16 verify` → 远程/链上。三者中任一失败都要回到上一步，不要跳步。

## 进阶方向

- 自定义门与 lookup（PlonKup、Halo2、Plonky2）。
- 递归与聚合（Nova、ProtoGalaxy、Groth16 聚合）。
- zkVM 约束审计：指令表是否覆盖全部 opcode、内存一致性检查。
- 可信设置仪式的可验证性（`snarkjs powersoftau verify`）。
- 与格/后量子的边界：ZK 的可靠性建立在离散对数/配对假设上，和 Dilithium 那套 Fiat-Shamir-with-aborts 不是同一套分析；PQC 签名题走 `crypto-pq-advanced.md`。

## 参考来源

- [circom 官方文档](https://docs.circom.io/) — 访问于 2026-11-29
- [snarkjs](https://github.com/iden3/snarkjs) — 访问于 2026-11-29
- [Hacking Underconstrained Circom Circuits](https://rareskills.io/post/underconstrained-circom) — 访问于 2026-11-29
- [Groth16 论文](https://eprint.iacr.org/2016/260) — 访问于 2026-11-29
- [PLONK 论文](https://eprint.iacr.org/2019/953) — 访问于 2026-11-29
- [circomspect 静态分析器](https://github.com/trailofbits/circomspect) — 访问于 2026-11-29
- [circomlib](https://github.com/iden3/circomlib) — 访问于 2026-11-29
- [0xPARC ZK 学习资源](https://learn.0xparc.org/) — 访问于 2026-11-29
