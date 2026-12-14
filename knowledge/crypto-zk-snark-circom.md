---
title: ZK-SNARK 与 Circom 电路：R1CS、Groth16 与欠约束漏洞
categories: ["crypto"]
topics:
  - R1CS 约束形式与 witness 生成
  - Groth16 setup/prove/verify 与 trusted setup
  - Circom 语法、signal 与 constraint 语义
  - Poseidon 与 MiMC 在电路中的必要性
  - 欠约束、信号未约束、公开输入误用
  - 伪造 proof 与提取 witness 的题型路径
signals:
  - circom
  - r1cs
  - groth16
  - snarkjs
  - witness
  - poseidon
  - under-constrained
  - trusted setup
load_when: 题目给出 .circom 源文件、.r1cs/.zkey/.wtns、verifier.sol、proof.json，或要求伪造零知识证明、绕过电路约束时加载。
---

# ZK-SNARK 与 Circom 电路：R1CS、Groth16 与欠约束漏洞

> **适用版本**: circom 2.1.x / 2.2.x（最新 2.2.4）、snarkjs 0.7.x、circomlib 2.0、Node 20、BN254（alt_bn128）
> **最后更新**: 2026-12-04
> **覆盖**: R1CS 与 QAP、witness 语义、Groth16 三要素与 pairing 等式、Circom 算符陷阱、四类电路漏洞、伪造 proof 与 witness 提取、本地复现脚本
> **参考**: 见文末「参考来源」，核心为 Groth16 原论文 ePrint 2016/260 与 iden3/circom 仓库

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

**第一信号**：

- 目录里有 `.circom`、`.r1cs`、`.zkey`、`.wtns`、`verifier.sol`、`verification_key.json`、`proof.json`、`public.json` 的任意组合。
- 题目要求"证明你知道满足 X 的 preimage，但不要告诉我 X"。
- 合约里出现 `pairing`、`G1Point`、`G2Point`、`scalar_mul`、`negate`。
- 约束写成 `signal input` / `signal output` / `<==` / `===`，第一行是 `pragma circom 2.x`。

5 分钟检查清单：

```bash
ls -R . | head -40
grep -rniE 'pragma circom|<==|===|signal (input|output)' --include=*.circom . | head -40
grep -rn 'component main' --include=*.circom .          # 看 main 的公开信号列表
snarkjs r1cs info circuit.r1cs 2>/dev/null | head     # 约束数 / 公开输入数
grep -rnE 'assert|Num2Bits|LessThan|IsZero' --include=*.circom . | head -30
```

现象 → 推断表：

| 现象 | 推断 |
| --- | --- |
| 有 `.circom` 但无 `.zkey` | 需自己 trusted setup，或题目只要解方程 |
| 有 `verifier.sol` + `proof.json` + `public.json` | 目标是伪造 proof 骗过 verifier |
| 电路里 `<--` 多于 `<==` | 优先查欠约束：赋值没进约束系统 |
| 只有 `signal input` 没有 `signal output` | 公开输入误用，攻击者可塞任意 witness |
| `Num2Bits(n)` 的 n 小于实际值域 | 位宽不足，可溢出绕过 |
| 哈希用 `Poseidon` 而非 `SHA256` | 电路友好哈希，约束少但需注意域内碰撞 |
| verifier 里 `publicSignals.length == N` | 公开输入个数固定，可据此反推电路结构 |

## 核心知识点

### 1. R1CS 与 QAP

每条约束形如 `⟨a_i, w⟩ · ⟨b_i, w⟩ = ⟨c_i, w⟩`，其中 `w = [1, public..., private_witness...]` 是完整赋值向量，`a_i,b_i,c_i` 是稀疏系数向量。所有约束合并成 QAP：存在 `A(x),B(x),C(x)` 与 `Z(x)=∏(x-i)`，使 `A(x)B(x)-C(x) = H(x)Z(x)`。

关键事实：**乘法门才产生约束**，加减法免费（只是系数向量相加），故约束数 ≈ 乘法次数；`x*y === z` 是 1 条约束，`===` 不引入新信号但产生约束。电路"欠约束"= 约束方程组解空间维度大于设计者预期 —— 这是所有 Circom CTF 漏洞的根。

BN254 scalar field：`p = 21888242871839275222246405745257275088548364400416034343698204186575808495617`，运算全模 p，负数是 `p - x`。

### 2. Groth16 三阶段

```text
setup(σ)  → pk, vk        # 依赖电路，一次性，含 toxic waste
prove(pk, w) → π = (A, B, C)    # A,C ∈ G1, B ∈ G2，共 3 个群元素
verify(vk, x, π) → 单条 pairing product 等式
e(A, B) = e(α, β) · e( (Σ_i a_i·(βu_i + αv_i + w_i)) / γ , γ ) · e(C, δ)
```

snarkjs 先把公开输入线性组合成 `vk_x = ic[0] + Σ x_i·ic[i+1]`，再校验 `e(A,B) = e(α,β)·e(vk_x,γ)·e(C,δ)`（3 次 pairing）。`α,β,γ,δ,τ` 是 toxic waste，泄漏即可任意伪造 proof；CTF 给出 toxic waste 或单方 setup 时，直接按公式造 π。

### 3. Poseidon 与 MiMC

电路里 `SHA256` 要几万约束，Poseidon 只需几百：

- **Poseidon**（ePrint 2019/458）：状态宽 `t`、S-box 指数 `α`（BN254 上 `α=5`）、`R_F` 全轮 + `R_P` 部分轮；每轮 `ARK` 加常数 → `S-box` → `MDS` 矩阵乘。circomlib 提供 `Poseidon(nInputs)`。
- **MiMC**（ePrint 2016/492）：`x ← (x + k + c_i)^3` 迭代，约束极少，但代数次数低、易被插值攻击。

安全含义：两者都在素域内构造，存在代数关系。若电路只哈希而没约束输入位宽，攻击者可在 `[0,p)` 内找另一个等价输入，或利用低次性做 Gröbner 基求解 —— 具体可行性**需实测**，不同参数集结论差异大。

### 4. Circom 语法与约束语义

```circom
pragma circom 2.1.6;
template Multiplier() {
    signal input a;   signal input b;
    signal output c;  signal mid;
    mid <== a * b;    // 赋值 + 生成约束
    c <-- a * b;      // 只赋值，不生成约束（危险）
    c === mid;        // 只生成约束，不赋值
}
component main {public [a]} = Multiplier();
```

| 写法 | 赋值 | 加约束 |
| --- | --- | --- |
| `<==` | 是 | 是 |
| `<--` | 是 | 否 |
| `===` | 否 | 是 |
| `-->` | 是（仅组件输出） | 否 |

`component main {public [a]}` 决定哪些信号进 `public.json`；未列出的 input 依然是 witness 的一部分，攻击者可控但不公开。

### 5. 常见电路漏洞四类

1. **欠约束（under-constrained）**：用 `<--` 赋值却没补 `===`。典型：`out <-- in / 2` 但缺 `2*out === in`，witness 生成器随便填也能过。
2. **信号未约束**：中间 signal 声明了但没进任何约束，snarkjs 会填 0 或随机值，后续逻辑形同虚设。
3. **公开输入误用**：本应 private 的信号被 `main {public [...]}` 暴露，或把 public 信号当可信常量用。
4. **位宽/范围缺失**：`Num2Bits(8)` 后没做 range check，或 `LessThan` 复用同一 component 导致信号冲突。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（R1CS 约束形式、QAP、Groth16 验证等式）｜L2 实现/库层（circom 编译器、snarkjs 0.7、circomlib 2.0 的实际行为）｜L3 工具/环境层（Node 版本、wasm 与内存、Docker 镜像、沙箱配额）｜L4 题型/出题层（欠约束、toxic waste、伪造 proof 的出法）；L1 十年不变，L3 一次 Node 大版本升级就能让整条流水线跑不起来。
- **L1｜R1CS 与 QAP**：仍然成立。每条约束仍是 `⟨a,w⟩·⟨b,w⟩=⟨c,w⟩`，乘法才产生约束、加减免费，这一模型自 2016 年 Groth16 起没变；解析 `.r1cs` 二进制时只需按 magic 与 version 头判断格式，section 布局跨版本稳定。
- **L1｜Groth16 三阶段与 pairing 等式**：仍然成立，但生态重心转移。验证等式在 BN254 上仍由 3 次 pairing 完成，本文 Step 4 的伪造路线不变；真实项目 2023 年后大量转向 PLONK/Halo2/Plonky3，Groth16 主要活在链上验证成本敏感的合约与 CTF 里。
- **L2｜snarkjs 0.7.x**：仍然成立。`r1cs info`、`wtns calculate`、`wtns check`、`groth16 verify` 的命令与语义未变，且 `wtns calculate` 依旧只跑 wasm 不校验约束——这正是本文"先造 witness 再补约束"路线的前提；跨 0.6/0.7 迁移以 `snarkjs --help` 的子命令名为准。
- **L2｜circom 2.1.x 的编译产物**：条件可用。2.1 起的匿名组件与 tag 语法、以及 `--O0/--O1/--O2` 优化等级都会改变约束数与 wire 顺序，用旧教程的 `.sym` 下标去改 `.wtns` 会定位错位；审计前先用与出题人相同的编译参数重编一次。
- **L2｜circomlib 2.0 的 Num2Bits/LessThan**：仍然成立，但别假设一定存在。`Num2Bits_strict`（含 AliasCheck）仍是位宽题的标准解法，`LessThan` 复用同一 component 仍会信号冲突；circomlib 自 2.0 后更新放缓，2023 年后不少题自带裁剪过的库，`include "circomlib/..."` 可能直接找不到文件。
- **L2｜toxic waste 与可猜熵**：条件可用。`snarkjs zkey contribute -e="test"` 这类可重放的熵仍是热门出法，本地重放就能得到同一组 τ/α/β/γ/δ；若仪式做了 `prepare phase2` 且熵不可猜，这条路只剩 `δ=1` 或 `nPublic=0` 两种退化形态。
- **L3｜Node 20/22 与 wasm witness**：窗口收窄。witness 生成依赖 Node 的 BigInt 与 worker_threads，Node 18 于 2025-04 EOL，镜像升到 20/22 后锁在旧版 snarkjs 与 ffjavascript 的脚本要先升级再复现，否则报的是 worker 路径错误而不是约束错误。
- **L3｜内存与沙箱配额**：窗口收窄。2^20 约束的 `.zkey` 常达数 GB 到十几 GB，CTF 给的 4 GB 沙箱只能跑 `wtns calculate` 与 `groth16 verify`，跑不了 `groth16 setup`；题目没给 `.zkey` 时按"只解方程"而不是"重做 setup"规划。
- **L4｜欠约束题型**：仍然成立，仍是最常见入口。`<--` 赋值缺 `===`、signal 未进约束、公开输入误用、位宽缺失四类里前两类占多数；2023 年后出现 circomspect、Ecne 一类静态检测工具，出题人也开始把洞藏进库函数而非主电路。
- **验证**：`snarkjs r1cs info circuit.r1cs` 记下约束数与 public 数，再用 `grep -c '<--' *.circom` 对照可疑赋值点，最后 `snarkjs wtns check circuit.r1cs w.wtns` 复核；三步都通过才说明本文 Step 3 的假 witness 在这份电路上可行。

## 攻击链与解题流程

### Step 1 静态审计 `.circom`

把所有 `<--`、未进约束的 signal、`===` 的两侧列出来对照。

**前提**：拿到源码。

```bash
python3 - <<'PY'
import re,pathlib
for f in pathlib.Path('.').rglob('*.circom'):
    s=f.read_text()
    print(f, '<--:',len(re.findall(r'<--',s)), '约束:',len(re.findall(r'<==|===',s)))
PY
```

**失败分支**：约束数远大于可疑赋值数，说明漏洞在语义层（范围/公开性），转 Step 2。

### Step 2 用 snarkjs 摸清电路结构

确认约束数、公开输入数、witness 长度，判断攻击面大小。

**前提**：有编译产物 `.r1cs`；没有就先 `circom circuit.circom --r1cs --wasm --sym`。

```bash
snarkjs r1cs info circuit.r1cs && snarkjs r1cs print circuit.r1cs circuit.sym | head -40
snarkjs zkey export verificationkey circuit_final.zkey vk.json
python3 -c "import json;v=json.load(open('vk.json'));print('nPublic=',v['nPublic'],'ic=',len(v['ic']))"
```

**失败分支**：`snarkjs` 不可用时不要硬装，直接按 `.r1cs` 二进制头（magic `r1cs` + version + nSections）解析，或纯靠源码推理。

### Step 3 构造满足约束但违反语义的 witness

针对欠约束点，手算一组让所有 `===` 成立、但语义错误的赋值。

**前提**：已定位到某条约束缺失。

```bash
python3 - <<'PY'
p=21888242871839275222246405745257275088548364400416034343698204186575808495617
for r in (2, p-2): print(r, r*r % p)      # x^2 === 4 有两个根，选非预期那个
PY
```

**失败分支**：witness 过了但 proof 被拒，说明缺的约束在 verifier 侧（`nPublic` / `ic` 长度不匹配），回 Step 2。

### Step 4 伪造 Groth16 proof

已知 toxic waste 或可解离散对数时，直接按验证等式造 `(A,B,C)`。

**前提**：有 `vk.json`，且知道 `α,β,γ,δ` 之一，或 `nPublic=0` 使 `vk_x=ic[0]` 可控。

```bash
python3 -c "
import json;vk=json.load(open('vk.json'))
print(vk['vk_alpha_1'][:2], vk['vk_beta_2'][0][:2], vk['nPublic'], len(vk['ic']))
# A=alpha1,B=beta2,C=0 时 e(A,B)=e(alpha,beta)，只需 vk_x 落在单位元"
```

**失败分支**：`nPublic>0` 且 `vk_x` 无法归零时捷径失效，改用 Step 3 换真 witness 正常 prove。

### Step 5 本地验证并打远程

用 `snarkjs groth16 verify` 与题目给的 verifier 双向确认。

**前提**：已有 `proof.json` / `public.json`。

```bash
snarkjs groth16 verify vk.json public.json proof.json && echo PASS
snarkjs groth16 fullprove input.json circuit_js/circuit.wasm circuit_final.zkey p2.json pub2.json
```

**失败分支**：`fullprove` 报 "Assert Failed" 说明 witness 违反约束，回 Step 3；`verify` 报 `Invalid proof` 而 witness 正常，检查是否用错 zkey（`_0000` vs `_final`）。

### Step 6 直接提取 witness（不伪造）

若题目只要求给出满足电路的输入，绕开整个 proof 系统。

**前提**：约束可手算求解（线性/低次）。

```bash
python3 -c "
p=21888242871839275222246405745257275088548364400416034343698204186575808495617
c=1234567; x=c*pow(3,p-2,p)%p
print('3x=c 的解', x, '回代', 3*x%p)"
```

**失败分支**：约束含哈希或高次 S-box 时手算不可行，退回 Step 3 找欠约束，或用 sagemath 做 Gröbner 基。

## 常见变体与绕过

- **`<--` + 缺失 `===`**：最经典欠约束，witness 任意，prove 仍成功。
- **`assert` 被移除**：`assert` 只在 witness 生成时检查，不进约束系统，绕过 wasm 直接构造 witness 即可。
- **component 复用**：同一 `Num2Bits` 实例被多次 `<==`，最后一次覆盖前面，前序约束失效。
- **`LessThan` 位数不足**：`LessThan(8)` 比较 250 位域元素时被截断。
- **公开输入个数可改**：verifier 未校验 `publicSignals.length`，可少传或多传。
- **`nPublic = 0`**：`ic` 只有 1 项，`A=α, B=β, C=0` 直接通过。
- **代数攻击**：MiMC 低次数，用插值或解方程从公开输出反推输入。

## 工具与脚本模板

```python
#!/usr/bin/env python3
# vkx_check.py —— 纯 python 复算 vk_x，校验 public.json 与 vk 是否自洽
import json, sys
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
inv = lambda a: pow(a, P - 2, P)

def add(p1, p2):
    if p1 is None or p2 is None: return p2 or p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0: return None
    lam = (3 * x1 * x1 * inv(2 * y1) if p1 == p2 else (y2 - y1) * inv(x2 - x1)) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)

def mul(k, pt):
    r, q = None, pt
    while k:
        if k & 1: r = add(r, q)
        q = add(q, q); k >>= 1
    return r

def vk_x(vk, pub):
    assert len(pub) == vk["nPublic"], f"nPublic 不匹配: {len(pub)} vs {vk['nPublic']}"
    acc = tuple(map(int, vk["ic"][0][:2]))
    for i, s in enumerate(pub):
        acc = add(acc, mul(int(s) % P, tuple(map(int, vk["ic"][i + 1][:2]))))
    return acc

if __name__ == "__main__":
    a = sys.argv[1:] or ["vk.json", "public.json"]
    print("vk_x =", vk_x(json.load(open(a[0])), json.load(open(a[1]))))
```

```python
#!/usr/bin/env python3
# poseidon_try.py —— 用 circomlib 参数本地复算，与 witness 比对（需 npm i circomlib）
import json
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

def poseidon_hash(inputs, t=3, alpha=5, rf=8, rp=57):
    c = json.load(open("node_modules/circomlib/poseidon/poseidon_constants.json"))
    M = [[int(x, 16) for x in row] for row in c["M"]]
    C = [int(x, 16) for x in c["C"]]
    state = [0] * t
    for i, v in enumerate(inputs): state[i + 1] = v % P
    mix = lambda s: [sum(M[i][j] * s[j] for j in range(t)) % P for i in range(t)]
    idx = 0
    for r in range(rf + rp):
        state = [(state[i] + C[idx + i]) % P for i in range(t)]; idx += t
        if r < rf // 2 or r >= rf // 2 + rp:
            state = [pow(x, alpha, P) for x in state]   # 全轮
        else:
            state[0] = pow(state[0], alpha, P)          # 部分轮
        state = mix(state)
    return state[0]

if __name__ == "__main__":
    print("h =", poseidon_hash([1, 2]))
```

```bash
# 从零编译到验证的最小链路
circom circuit.circom --r1cs --wasm --sym
snarkjs powersoftau new bn128 12 pot12_0000.ptau -v
snarkjs powersoftau prepare phase2 pot12_0000.ptau pot12_final.ptau
snarkjs groth16 setup circuit.r1cs pot12_final.ptau circuit_0000.zkey
snarkjs zkey contribute circuit_0000.zkey circuit_final.zkey -e="random"
snarkjs zkey export verificationkey circuit_final.zkey vk.json
node circuit_js/generate_witness.js circuit_js/circuit.wasm input.json witness.wtns
snarkjs groth16 prove circuit_final.zkey witness.wtns proof.json public.json
snarkjs groth16 verify vk.json public.json proof.json
```

```bash
# 找欠约束：导出 witness 后逐条代回 r1cs
snarkjs wtns export json witness.wtns witness.json
snarkjs r1cs print circuit.r1cs circuit.sym | grep -n 'unconstrained' | head
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| `fullprove` 成功但远程 verify 失败 | zkey 与 vk 不是同一份 setup | 用 zkey 重新导出 vk，与手上的 vk.json 逐字段比对 |
| 改了 witness 但 proof 不变 | 改的信号没进约束 | `snarkjs r1cs print` 搜该信号名，为空则未约束 |
| `<--` 后补了 `===` 仍可绕过 | `===` 两侧含未约束中间信号 | 把约束链代回 witness，逐条验 `⟨a,w⟩·⟨b,w⟩=⟨c,w⟩` |
| `LessThan` 结果恒真 | 输入超位宽被截断 | 用 `p-1` 当输入测一次 |
| Poseidon 本地值与 witness 不符 | 参数集 t 或轮数不同 | 从 `node_modules/circomlib` 取常量，别抄网上表格 |
| `public.json` 项数不对 | `main {public [...]}` 漏列/多列信号 | `len(public) == vk.nPublic` 断言 |
| 合约通过但本地 verify 失败 | 合约用 precompile 的 negate 形式 | 比对 `vk_delta_2` 与 negate 后的坐标 |

## 进阶方向

- **PLONK / Halo2**：无 trusted setup、自定义门，CTF 新题常见迁移方向。
- **递归 SNARK**：proof 里嵌 proof，易出现"内层欠约束、外层照样认"的组合漏洞。
- **形式化验证**：`ecne`、`circomspect` 可自动检测欠约束信号，出题与解题双向利器。
- **代数攻击**：MiMC/Poseidon 的低次数在明文-密文对上可做插值或 Gröbner 基。

## 参考来源

- [Groth16: On the Size of Pairing-based Non-interactive Arguments (ePrint 2016/260)](https://eprint.iacr.org/2016/260)（访问于 2026-12-04）
- [iden3/circom: zkSnark circuit compiler](https://github.com/iden3/circom)（访问于 2026-12-04）
- [iden3/snarkjs: zkSNARK implementation in JavaScript & WASM](https://github.com/iden3/snarkjs)（访问于 2026-12-04）
- [iden3/circomlib: Circom 标准电路库（Poseidon、MiMC、位运算）](https://github.com/iden3/circomlib)（访问于 2026-12-04）
- [Poseidon: A New Hash Function for Zero-Knowledge Proof Systems (ePrint 2019/458)](https://eprint.iacr.org/2019/458)（访问于 2026-12-04）
- [MiMC: Minimal Multiplicative Complexity Hashing (ePrint 2016/492)](https://eprint.iacr.org/2016/492)（访问于 2026-12-04）
- [PLONK: Permutations over Lagrange-bases (ePrint 2019/953)](https://eprint.iacr.org/2019/953)（访问于 2026-12-04）
- [0xPARC zk-bug-tracker: 真实电路漏洞集合](https://github.com/0xPARC/zk-bug-tracker)（访问于 2026-12-04）
- [ecne: 自动化检测 Circom 欠约束](https://github.com/franklynwang/ecne)（访问于 2026-12-04）