---
title: "CTF Crypto - 全同态加密 TFHE/CKKS 与参数攻击"
categories: ["crypto"]
topics:
  - "LWE/TFHE 密文结构与自举"
  - "CKKS 近似算术、缩放与噪声预算"
  - "小参数 LWE 的格攻击"
  - "解密 oracle 与自适应查询"
  - "密文压缩、随机数与平凡密文伪造"
signals:
  - "密文为 (a, b) 且 b = <a,s> + m + e mod q"
  - "多项式环上的 (a(X), b(X)) 密文，模 X^N+1"
  - "参数中出现 scale、rescale、level、noise budget"
  - "公开 bootstrapping key / key-switch key / evaluation key"
  - "服务端提供解密并返回比较结果或符号位的接口"
  - "密文压缩字段为 seed + body 两段"
  - "LWE 维度 n < 512 或模数 q < 2^32"
load_when: "目标出现上述信号、需要判断 FHE 参数是否可破或密文是否可伪造时加载本文"
---

# CTF Crypto - 全同态加密 TFHE/CKKS 与参数攻击

> **适用版本**：BFV（2012）、BGV（2012）、CKKS（ASIACRYPT 2017）、TFHE（2016–2018，TFHE-rs 1.x）、OpenFHE 1.0+、Microsoft SEAL 4.x
> **最后更新**：2026-12-13
> **覆盖**：LWE/TFHE 密文结构、CKKS 缩放与噪声预算、小参数格攻击、解密 oracle、压缩与平凡密文伪造、自举密钥恢复
> **参考**：TFHE 原始论文与 TFHE-rs、OpenFHE、Microsoft SEAL、HomomorphicEncryption.org 标准、lattice-estimator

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

- 看到密文是两个向量 `(a, b)` 且 `b = <a,s> + m + e mod q`，说明是 LWE 家族；先读出 `n`、`q`、`e` 的分布，参数决定一切。
- 看到 `b = <a,s> + μ + e` 且 `μ` 是 `[0,1)` 上的实数（torus），说明是 TFHE/TLWE，消息编码在高位，解密需要取整。
- 看到多项式 `(a(X), b(X))` 且 `b = a*s + m + e mod (X^N+1)`，说明是 RLWE（BFV/BGV/CKKS）；`N` 通常是 2 的幂（4096–65536）。
- 看到 `scale`、`rescale`、`level`、`chain of moduli`，说明是 CKKS；近似算术意味着"解密结果带误差"是设计行为，不是漏洞。
- 看到公开的 `bootstrapping key`、`key-switch key`、`relin key`、`galois key`，说明评估密钥公开；它们本身就是秘密的加密，可作为大量 LWE 样本。
- 看到服务端返回 `noise budget` 或"剩余噪声位数"，说明可以据此做自适应查询，逼近解密边界。
- 看到解密接口返回布尔值（比较结果、符号位、是否解密成功），说明是受限解密 oracle，可用二分或 BKW 类方法恢复秘密。
- 看到密文压缩字段是 `seed || body`，说明 `a` 部分由 PRNG 展开；若 seed 复用，两个密文的 `a` 相同。
- 看到 `n < 512` 或 `q < 2^32` 或 `e` 恒为 0，说明格攻击或线性求解可直接打穿。
- 看到"提交密文即解密"且不校验密文结构，说明平凡密文 `(0, m)` 可直接读出明文。
- 看到 BFV/BGV 的 `t`（明文模数）与 `q` 的比值过小，说明噪声预算不足，乘法后解密失败可被利用。
- 看到密文序列化里 `a` 部分长度是 `n*8` 字节而 `b` 只有 8 字节，说明只加密了一个标量，可逐元素独立攻击。
- 看到加密接口允许调用者提供随机数种子或随机数，说明确定性加密可被复现，能直接构造相同 `a`。

判读之后的决策：

- `e = 0` 或极小 → 先解线性方程组 `s = A^{-1} b`，不要上格。
- `n` 小、样本多 → 直接 LLL/BKZ，构造 `(e, s)` 短向量。
- 有解密 oracle → 先测返回粒度（明文/一位/布尔），再决定二分还是 BKW。
- 有公开评估密钥 → 把 BSK/KSK 展开成 LWE 样本，样本数翻倍后重估格攻击成本。
- 有压缩 seed → 比对两段密文的 seed 是否相同，相同则 `a` 抵消。
- 密文无校验 → 直接提交 `(0, m)` 或 `(c0, 0)` 的平凡密文。
- 全部参数正常 → 转业务层：同态性质导致的可延展性、电路隐私缺失、密钥管理。

按序补测清单（命中即止）：

1. 提交 `a = 0, b = m` 的平凡密文，看是否被解密为 `m`。
2. 用同一 `a` 的两个密文相减，看是否得到 `m1 - m2`。
3. 检查 `e` 是否为 0（`b - <a,s>` 恰为整数/恰为消息）。
4. 用 `fpylll` 对 `n` 个样本做 LLL，看是否出现 `(e, s)` 短向量。
5. 翻转密文最低位，看解密结果是否只变一点（可延展性）。
6. 检查压缩密文的 seed 是否重复。

## 核心知识点

### 1. LWE 与 TFHE 的密文结构

- LWE 密文：`(a, b) ∈ Z_q^n × Z_q`，`b = <a, s> + m + e mod q`，`s` 是秘密向量（常为二进制或三值），`e` 是小噪声。
- 解密：`m = b - <a, s> mod q`，再按消息编码方式解码；噪声只要小于 `q/2` 就能正确取整。
- TFHE 在环面 `T = R/Z` 上工作，`b = <a, s> + μ + e mod 1`，`μ` 是 `[0,1)` 的消息，通常取 MSB 若干位。
- TLWE 的 `n` 常取 630–1024，`N`（TRLWE 的环维度）常取 1024–2048，分解基 `B_g = 2^4..2^7`。
- TRLWE：`b(X) = a(X)*s(X) + m(X) + e(X) mod (X^N + 1, 1)`，多项式系数同样在环面上。
- TRGSW 是自举密钥的载体：把 `s` 的每一位编码成一组 TRLWE 样本，用 gadget 分解实现外积。
- 自举（bootstrapping）：用盲旋转把噪声"刷新"，代价是 ACC 上 `2N` 个系数的多项式乘法；噪声预算不足时自举失败。
- 消息编码位置决定攻击面：TFHE 消息在高位，低位全是噪声；CKKS 消息是近似值，误差与 `scale` 相关。
- 若 `a` 全为 0（"平凡密文"），`b` 就是明文本身；多数库会在解密前做结构校验，缺失即漏洞。
- 同态加法直接相加两个密文，噪声相加；同态乘法用 relinearization，噪声按 `q/t` 放大。

```python
# TLWE 解密与平凡密文：b - <a,s> = m + e
def tlwe_decrypt(a, b, s, q=1 << 32):
    return (b - sum(ai * si for ai, si in zip(a, s))) % q

# 若 a 全 0，则 b 直接是 m + e；若 e 也很小，取高位即明文
trivial = ([0] * n, m << (32 - k))
```

### 2. 参数选择与格攻击边界

| 参数情形 | 判据 | 推荐攻击 |
| --- | --- | --- |
| `e = 0` | `b - <a,s>` 恰为消息 | 线性方程组 `s = A^{-1} b mod q` |
| `n ≤ 128`、`q ≤ 2^32` | 维度小、模数小 | LLL 直接求短向量 |
| `n ≤ 512`、样本数 `m ≥ n` | 样本充足 | BKZ（block size 20–40） |
| 秘密为二进制/三值 | `s_i ∈ {0,1}` 或 `{-1,0,1}` | 小秘密缩放技巧，降低格维数 |
| 有公开 KSK/BSK | 每份评估密钥都是 `s` 的加密 | 合并样本，重估 BKZ 成本 |
| CKKS 低 level | `q` 很小、`Δ` 很大 | 直接按标量近似解密 |
| 噪声远小于 `q/2` | 高位稳定、低位随机 | 取高位即可恢复消息 |

- LWE 的原始攻击格（primal）：构造 `(m+n) × (m+n)` 格，短向量为 `(e, s)` 或 `(e, s, 1)`。
- Kannan embedding：把 `b` 作为目标向量，用 CVP 求最近向量，适合噪声稍大的情形。
- 对偶攻击（dual）：构造 `A` 的左核，适用于样本少但 `q` 大的情形。
- 小秘密（binary/ternary）让 `s` 的范数远小于随机，格攻击成本显著下降；这也是"参数没变但秘密分布变窄"的常见 CTF 设定。
- 样本数 `m` 不是越多越好：超过 `n` 后边际收益递减，但可以平均噪声。
- 噪声上界决定 BKZ 的 block size：`σ` 越小，所需 block size 越小，`n = 256` 时常常秒解。
- 若 `q` 是 2 的幂且消息在高位，可直接右移截断低位噪声，不需要格。
- `lattice-estimator` 可给出给定 `(n, q, σ)` 下的预估安全位数，用于判断"这题参数是不是故意的"。

```python
# Sage：LWE primal attack，m 个样本，短向量应为 (e, s)
# A: m x n, b: m, q: modulus
M = Matrix(ZZ, m + n, m + n)
for i in range(m):
    M[i, i] = q
    for j in range(n):
        M[i, m + j] = A[i][j]
for j in range(n):
    M[m + j, m + j] = 1
L = M.LLL()
for row in L.rows():
    if row[m] != 0 and max(abs(x) for x in row[m:]) < q // 4:
        cand = [x % q for x in row[m:]]
        # 验证 <a, cand> 与 b 的差是否就是小噪声
```

### 3. CKKS 的近似算术与噪声预算

- CKKS 的明文是复数向量，编码成多项式后用 `scale = Δ` 放大，密文为 `(c0, c1)`，`c0 + c1*s ≈ Δ*m + e`。
- 解密后除以 `Δ` 得到 `m + e/Δ`，误差是设计的一部分；"解密不精确"不是漏洞，除非误差被放大到能改变业务语义。
- 乘法后 `scale` 变成 `Δ^2`，必须 `rescale`（除以一个模数素数）回到 `Δ`，同时消耗一个 level。
- `level` 用尽后不能再乘；实现里若不检查 level 就解密，低 level 的密文 `q` 很小，噪声占比大。
- 噪声预算 `log2(q/|e|)`；预算为负时解密结果完全随机，此时"解密成功"本身就是信息。
- CKKS 的密文可延展：加上 `Enc(0)` 或乘一个标量，明文随之线性变化，若业务把密文当承诺就会失效。
- 若服务端返回解密结果的四舍五入值，攻击者可构造两个只差 `ε` 的密文，用返回值差异做二分。
- `scale` 管理错误（忘记 rescale、重复 rescale）会让明文被放大/缩小 `Δ` 倍，表现为"解密结果差一个常数因子"。
- BFV/BGV 是精确算术，噪声增长由 `q/t` 控制；`t` 太小时乘法后噪声超过 `q/2`，解密回绕。

```python
# CKKS 噪声预算估计：level L、模数链 Q、scale Δ
import math
def noise_budget_bits(q_level, err_norm, scale):
    # 粗略：预算 = log2(q) - log2(|e|) - log2(scale)
    return math.log2(q_level) - math.log2(err_norm) - math.log2(scale)

# 若 budget < 0，解密结果与明文无关；此时任何"解密成功"的判定都不可信
```

### 4. 解密 oracle 与自适应查询

- 完整解密 oracle：提交任意密文返回明文 → 直接提交平凡密文 `(0, m)`，或提交 `(0, b)` 读出 `b`。
- 一位 oracle（返回最高位/符号位）：等价于 LWE 的 decision oracle，可用二分恢复 `<a,s>` 的取值。
- 比较 oracle（返回 `m > threshold`）：对同一密文做二分，恢复明文需要 `log2(q)` 次查询。
- 有效性 oracle（返回"解密成功/失败"）：泄露噪声是否越过 `q/2`，可用来估计 `|e|` 的边界，配合选择密文逼近。
- 若 oracle 支持"返回解密后的低 k 位"，可直接用 `k` 位一组恢复消息，避免格攻击。
- 查询次数受限时，优先做"噪声边界"探测：构造 `b = <a,s> + m + e'`，让 `e'` 恰好把结果推过 `q/2`。
- 自适应查询的关键是保持 `a` 不变、只改 `b`，这样 `<a,s>` 是常量，二分只针对它。
- 若 oracle 对密文做了规范化（重新加密/刷新噪声），二分失效，转"多密文联合"求解。
- 若 oracle 只对"合法加密"生效，先用自己的公钥加密再提交，确认是否接受外部密文。

### 5. 密文压缩、随机数与平凡密文

- TFHE-rs/SEAL 的压缩把 `a` 部分用 seed 展开，只存 `seed || b`；seed 复用会让两个密文的 `a` 完全相同。
- 两个同 `a` 的密文相减：`b1 - b2 = (m1 - m2) + (e1 - e2)`，`<a,s>` 抵消，直接得到明文差。
- 加密随机数 `r` 复用（同一 `a` 或同一多项式）等价于流密码 nonce 复用，是确定性泄露。
- "平凡密文" `(0, m)` 在任何没有结构校验的解密接口上都能直接读出 `m`；这是 CTF 里最快的通关方式。
- BFV/BGV 中 `(m, 0)` 也是合法密文（`c0 = m, c1 = 0`），解密得 `m`，不需要公钥。
- 密文可延展性：`(c0, c1) + (c0', c1')` 对应明文相加；`k*(c0, c1)` 对应明文乘 `k`；业务若用密文做票据即可伪造。
- 若服务端用密文哈希做去重，延展性可绕过（同一明文有多种密文编码）。
- 自举密钥公开时，攻击者可把 BSK 当作"秘密的加密样本"：每个 TRGSW 元素都含 `s_i` 的 LWE 样本。
- 密钥切换密钥 KSK 是 `s` 在 `s` 下的加密（带 gadget 分解），样本量足以把 `n` 的有效维度翻倍。

### 6. 自举与密钥恢复的组合攻击

- TFHE 的自举密钥 BSK 含 `s` 的每一位的 TRGSW 加密；把每个 TRGSW 展开可得 `N` 个 TLWE 样本。
- 样本量增加后，原本"安全"的 `n = 630` 参数在格攻击下的有效维度可能下降到可解范围。
- 若 `s` 的分布是二进制且 BSK 提供了 `s_i` 的加密，可用"密钥偏差"（key bias）方法直接读位。
- 自举过程中的 ACC 若暴露（例如返回中间密文），可直接解出测试多项式的结果，恢复 `s` 的位。
- 噪声刷新失败时的错误信息（"bootstrapping failed"）与噪声预算有关，可作为有效性 oracle。
- 若实现允许"跳过自举"，长时间同态计算后噪声会超过 `q/2`，解密结果回绕，可被预测。
- 密钥恢复后，所有历史密文可解；CTF 中通常只需解一个目标密文。
- 自举密钥的噪声分布若比正常样本更小，格攻击的残差上界更低，能显著降低所需 block size。
- 若评估密钥只按"公开参数"处理而不计入安全强度，实际安全位数会低于方案声称值。
- 密钥切换密钥可把高维 RLWE 秘密拆成多个低维实例，逐个击破再拼接。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（LWE/TFHE/CKKS 的代数性质与敌手模型）｜L2 实现/库层（TFHE-rs、SEAL、OpenFHE 的序列化与参数校验）｜L3 工具/环境层（Sage、fpylll、numpy 与镜像版本）｜L4 题型/出题层（给参数算安全位数还是给服务做 oracle）；L2 的一次大版本就可能让正文的密文解析整段作废。
- **L1｜零噪声 LWE 的线性求解**：仍然成立。`e = 0` 或 `e` 落在极小的已知集合时，`b - <a,s>` 就是消息，`s = A^{-1}b mod q` 一次解完；这与库和年份无关，2023 年后的题反而更爱把 `e` 设成 0，先算维度再决定上不上格。
- **L1｜TFHE 平凡密文 (0, m)**：条件可用。数学上 `a = 0` 时 `b` 就是 `m + e`，但 TFHE-rs 1.0.0（2025-02-26）与 OpenFHE 1.2（2024-06）都在反序列化时校验维度、模数与参数集，裸数组会被拒；命中率取决于题目自写的解码器有没有做结构校验。
- **L1｜CKKS 的近似解密与噪声预算**：仍然成立。`scale`、`rescale`、`level` 是方案设计而非缺陷，"解密不精确"本身不是漏洞；2023 年后新题更常把"误差改变了业务语义"当突破口，正文第 3 节的 `log2(q/|e|)` 估算仍是判断结果"一半真还是全随机"的最快手段。
- **L2｜TFHE-rs 1.x**：窗口收窄。1.0.0 才把 x86 CPU 后端的高层 API 定为稳定版，0.x 时代的参数集与序列化不保证兼容；CTF 若给的是 0.x 导出的密文，先看 `safe_serialization` 的版本头能不能被 1.x 直接读，不行就按字段手工解。
- **L2｜Microsoft SEAL 4.1（2023）**：仍然成立。BFV/BGV/CKKS 三套 API 与压缩密文 `seed || b` 的布局没变，正文第 5 节"seed 复用即 a 相同"仍按它验证；4.1 之后序列化带版本头，跨版本读密文要先重新序列化一次。
- **L2｜OpenFHE 1.2（2024-06）**：条件可用。1.2.0 在 2024-06-26 发布，1.2.2（2024-10-28）修了 clang++ 的逆 NTT 与扩展 RLWE 参数；它对参数集与 `level` 的校验比 SEAL 严，正文里"低 level 直接解密"的路径要先确认题目用的是不是裸实现。
- **L2｜lattice-estimator**：条件可用。给定 `(n, q, σ)` 出安全位数的能力在 2023 年后仍是判断"参数是不是故意留弱"的首选，但它默认按标准 LWE 估计，不把公开的 BSK/KSK 计入样本数；正文第 6 节"评估密钥让维度翻倍"要自己改样本量再跑一遍。
- **L3｜NumPy 2.0（2024-06）**：窗口收窄。2.0 移除了 `np.float_`、`np.int0`、`np.bool8` 等别名，正文工具表里"用 numpy 批量处理样本矩阵"的老脚本若写了 `np.int` 会直接 `AttributeError`；改内置 `int` 或 `np.int64` 即可，`np.linalg.solve` 本身没变。
- **L3｜Sage 10.4 与 fpylll**：仍然成立。`Matrix(ZZ, ...).LLL()` 与 `BKZ(block_size=30)` 的接口没变，几百维以内单机可跑；Sage 10.4（2024）之后 `Matrix(GF(q)).solve_right` 对奇异矩阵更严格，正文 Step 3 的线性求解要先判秩。
- **L4｜题型迁移**：仍然成立但重心变化。2023 年后 FHE 题从"给参数让你估安全位数"转向"给一个带解密接口的服务"，正文 Step 2 的平凡密文与可延展性测试比格攻击更常直接通关；真上格的题 `n` 基本都压到 256 以内。
- **验证**：先在同一服务上连发两次加密，比较压缩密文的 seed 前缀是否相同；再提交 `a` 全零、`b` 为目标值的密文，看返回是否等于 `b` 的高位；最后用 `xxd -g1` 确认 `a` 的元素宽度与模数 `q` 的字节数一致，三者都对上才说明正文的密文结构假设成立。

## 攻击链与解题流程

### Step 1

**目的**：识别方案族与参数（LWE/RLWE、`n`、`N`、`q`、`σ`、消息编码位置）。
**命令**：`python3 -c "import json;d=json.load(open('params.json'));print(d)"` 或 `grep -rn -E "n=|q=|scale|modulus" --include=*.py --include=*.cpp .`
**失败分支**：若参数藏在二进制里，用 `strings | grep -E "^[0-9]{3,5}$"` 找 `n`，用长度推断 `q`（32/64 位）；若只有服务端，用一次加密回包的长度反推 `n` 与 `q` 的字节数。

### Step 2

**目的**：测试平凡密文与可延展性，优先走"不破密码学"的捷径。
**命令**：`python3 -c "print(0,0,0)" | nc target 1337`（`a=0, b=m`）。
**失败分支**：若服务端拒绝全零 `a`，改为构造 `(a, b + Δ)` 的偏移密文，看解密结果是否线性变化；若仍拒绝，进入 Step 3 的真实攻击。

### Step 3

**目的**：判断噪声是否为零或极小，能线性求解就不上格。
**命令**：`sage -c 'A=Matrix(GF(q), A_rows); print(A.solve_right(vector(b)))'`。
**失败分支**：若解出的 `s` 不能让 `b - <a,s>` 落在小范围，说明噪声不可忽略，转 Step 4 的格攻击。

### Step 4

**目的**：用小参数格攻击恢复 `s`。
**命令**：`sage lwe.sage`（primal 格 + `LLL`），必要时 `fpylll` 的 `BKZ(block_size=30)`。
**失败分支**：若 LLL 找不到短向量，增加样本数或改用 Kannan embedding；若维度太大（`n > 1024`），改用对偶攻击或利用 BSK/KSK 的额外样本；仍失败说明参数正常，转 oracle 路线。

### Step 5

**目的**：用恢复的 `s` 解密目标密文，或伪造合法密文通过业务校验。
**命令**：`python3 -c "print(b - sum(a_i*s_i for ...) mod q)"`。
**失败分支**：若解密结果不是可读明文，检查消息编码（高位/低位、`Δ` 缩放、是否先 rescale）；若业务还要求密文绑定用户，利用同态性质构造 `Enc(m) + Enc(0)` 的等价密文绕过。

## 常见变体与绕过

- **平凡密文**：`(0, m)` 被直接解密；判据是提交后返回 `m` 本身。
- **零噪声 LWE**：`e = 0`；判据是 `b - <a,s>` 恰为消息，方程组可解。
- **小参数**：`n ≤ 256`、`q ≤ 2^32`；判据是 LLL 在秒级返回短向量。
- **小秘密**：`s_i ∈ {0,1}`；判据是格攻击所需 block size 明显低于随机秘密。
- **seed 复用**：压缩密文共用 `a`；判据是两段密文前缀相同，相减得明文差。
- **加密随机数复用**：同一 `r` 加密两条消息；判据是 `a` 相同而 `b` 不同，异或得消息差。
- **CKKS 缩放错误**：漏 rescale 或重复 rescale；判据是解密结果差 `Δ` 的整数倍。
- **低 level 解密**：不检查 level 就用小 `q` 解密；判据是噪声占比异常大，结果随机但"成功"。
- **可延展伪造**：`Enc(m) + Enc(0)`；判据是密文不同但解密结果相同。
- **BSK/KSK 泄漏**：评估密钥公开；判据是样本数远超 `n`，格攻击维度可降。
- **解密 oracle 粒度**：只返回符号位；判据是同一密文二分可改变返回值。
- **自举失败泄漏**：返回 "bootstrapping failed"；判据是不同密文的失败率与噪声相关。
- **空 `a` 向量**：`a` 全零但 `b` 非零；判据是解密结果与 `b` 的高位完全一致。

## 工具与脚本模板

- `sage -c '...'`：`Matrix(ZZ, ...)` + `LLL()` 做 LWE 原始攻击，`GF(q)` 上解线性方程组。
- `pip install fpylll`：`BKZ.reduction` 调 block size，适合 `n` 稍大的实例。
- `python -m pip install lattice-estimator`：给定 `(n, q, σ)` 输出预估安全位数，先判断"值不值得打"。
- TFHE-rs（`github.com/zama-ai/tfhe-rs`）：本地复现 TFHE 参数与密文格式，验证平凡密文是否被接受。
- OpenFHE（`github.com/openfheorg/openfhe-development`）：CKKS/BFV 的参考实现，对照 `scale`/`level` 行为。
- Microsoft SEAL（`github.com/microsoft/SEAL`）：BFV/BGV 参数与压缩密文格式的事实标准。
- `pip install numpy`：批量处理样本矩阵，`np.linalg.solve` 做整数域预处理。
- `pip install pwntools`：`remote()` 跑多轮 oracle 交互。
- `pip install z3-solver`：当部分秘密已知，约束求解剩余位。
- `python -m json.tool cipher.json`：格式化密文，确认 `a`、`b`、`seed` 字段。
- `xxd -g1 ct.bin`：判断 `a` 是 32 位还是 64 位元素，以及是否有 seed 前缀。
- `nc target 1337`：手工提交平凡密文/偏移密文，观察返回。
- `pip install pycryptodome`：实现 TLWE/RLWE 的模运算与序列化对照，快速复现题面参数。

```python
# fhe_triage.py —— 平凡密文、seed 复用、线性可解性三连测
# 依赖：无（纯 Python）；格攻击部分见 Sage 片段
def trivial_ciphertext(m, n):
    """a = 0, b = m: 无结构校验时直接解密为 m"""
    return [0] * n, m

def seed_reuse(ct1, ct2):
    """压缩密文：seed 相同 -> a 相同 -> b 相减即明文差"""
    return ct1["seed"] == ct2["seed"], (ct1["b"] - ct2["b"])

def linear_solvable(samples, q, n):
    """e = 0 时用前 n 个样本解线性方程组（模 q）"""
    A = [row[:n] for row in samples[:n]]
    b = [row[n] for row in samples[:n]]
    # 仅示意：真实实现用 Sage 的 Matrix(GF(q)).solve_right
    return A, b

if __name__ == "__main__":
    a, b = trivial_ciphertext(0x1337, 8)
    print("trivial ct:", a, hex(b))
    print("seed reuse:", seed_reuse({"seed": 1, "b": 10}, {"seed": 1, "b": 7}))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 平凡密文被拒 | 服务端校验了 `a` 非零或密文结构 | 改用 `(a, b+Δ)` 偏移密文，或先正常加密再同态加 `Enc(0)` |
| 解密结果差常数倍 | 消息编码在高位/低位理解错 | 看 `scale` 与位移量，尝试 `>> k` 或 `/ Δ` |
| LLL 找不到短向量 | 噪声相对 `q` 太大或维度太高 | 加样本、用小秘密缩放、或改 BKZ/对偶攻击 |
| 格攻击成功但解不出明文 | 解出的是 `s` 的等价类（差一个模数） | 用 `b - <a,s>` 验证残差是否为小噪声 |
| 两个密文相减无结果 | `a` 不同（seed 未复用） | 先对齐 `a`，或用同态减法再解密 |
| 解密"成功"但结果随机 | 噪声预算为负（低 level） | 检查 level 与 `q`，不要把随机当明文 |
| 自举报错 | 噪声超过自举可纠正范围 | 减少乘法深度，或直接攻击密钥而非走正常流程 |
| oracle 只回一位 | 接口做了截断 | 二分或按位恢复，注意查询次数上限 |

- 验证：提交 `(0, m)` 得到 `m`，才算平凡密文路径成立。
- 验证：解出的 `s` 满足所有样本的残差 `|b - <a,s>| < q/4`，才算格攻击成功。
- 验证：两个密文的 `a` 逐元素相等，才可断言 seed/随机数复用。
- 验证：CKKS 解密结果与预期明文之差小于 `1/Δ` 量级，才算缩放理解正确。
- 验证：噪声预算 `log2(q/|e|) > 0` 时"解密成功"才有意义。

## 进阶方向

- 用 BSK/KSK 扩充样本后重估 TFHE 参数的实际安全位数，量化"评估密钥公开"的代价。
- 解密 oracle 的最小查询数：给定返回粒度（明文/符号/比较），推导恢复 `s` 的信息论下界。
- CKKS 的近似解密与业务语义：误差多大时"投票/金额"能被改变，构造可复现的篡改实验。
- 压缩密文 seed 的熵与重用检测：在二进制协议里自动识别 seed 前缀。
- 自举失败的侧信道：失败率与噪声分布的关系能否反推 `s` 的位。
- BFV/BGV 的 `t` 与 `q` 比值对乘法深度的影响，构造"深度刚好越界"的解密回绕。
- 同态 MAC / 可验证计算与 FHE 的组合，检查密文完整性是否被真正绑定。
- 密文压缩 seed 的熵：若 seed 只有 32 位，直接枚举即可重建 `a`，等价于明文泄露。

## 参考来源

- TFHE-rs 仓库（TFHE 的 Rust 实现，含参数与密文压缩），https://github.com/zama-ai/tfhe-rs （访问于 2026-12-13）
- OpenFHE 仓库（CKKS/BFV/BGV 参考实现），https://github.com/openfheorg/openfhe-development （访问于 2026-12-13）
- Microsoft SEAL 仓库（BFV/BGV 与压缩密文格式），https://github.com/microsoft/SEAL （访问于 2026-12-13）
- lattice-estimator 仓库（LWE 参数安全位数估算），https://github.com/malb/lattice-estimator （访问于 2026-12-13）
- HomomorphicEncryption.org，Homomorphic Encryption Standard（参数与安全级别），https://homomorphicencryption.org/ （访问于 2026-12-13）
- FHE.org 社区（方案对比与实现索引），https://fhe.org/ （访问于 2026-12-13）
- Wikipedia，Learning with errors（LWE 定义与攻击面），https://en.wikipedia.org/wiki/Learning_with_errors （访问于 2026-12-13）
- SageMath 官方文档（整数矩阵、LLL 与有限域线性代数），https://doc.sagemath.org/ （访问于 2026-12-13）
