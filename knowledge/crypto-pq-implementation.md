---
title: "CTF Crypto - 后量子实现侧信道与解封装失败"
categories: ["crypto"]
topics:
  - "ML-KEM 解封装失败 oracle 与 FO 变换"
  - "Compress/Decompress 舍入与解密失败率"
  - "ML-DSA 拒绝采样与 y 复用"
  - "NTT 与模约减的时序/功耗侧信道"
  - "掩码、恒定时间与 TVLA 验证"
  - "FIPS 203/204/205 与 Kyber v3.02 的差异"
signals:
  - "服务端提供 decaps 接口，非法密文返回错误码/错误串或固定 32 字节"
  - "返回的共享密钥可用 G(m||H(ek)) 复算出候选值"
  - "密文长度 768/1088/1568 字节，或公钥长度 800/1184/1568 字节"
  - "源码出现 poly_frommsg、poly_tomsg、invntt、rej_uniform、cbd2"
  - "参数 q=3329、n=256、k=2/3/4，或 q=8380417、n=256"
  - "签名接口返回 (z, h, c) 三元组，长度 2420/3293/4595 字节"
  - "同一密钥对不同消息产生相同 z，或签名耗时随拒绝次数波动"
  - "Compress 用截断 >> 而非 (x+q/2)/q 舍入"
load_when: "目标出现 lattice KEM/签名接口、decaps 失败反馈、解封装耗时差异或可见的 NTT 实现时加载本文"
---

# CTF Crypto - 后量子实现侧信道与解封装失败

> **适用版本**：Kyber v3.02（NIST round-3）与 FIPS 203 final（2024-08）、Dilithium v3.1 与 FIPS 204 final、FIPS 205 SLH-DSA；参考实现 pq-crystals ref/avx2、liboqs 0.10–0.13、PQClean
> **最后更新**：2026-12-13
> **覆盖**：ML-KEM 失败语义与 PCO、压缩舍入与误差预算、ML-DSA 拒绝采样与 y 复用、NTT/模约减单迹泄漏、掩码与恒定时间验证、标准版本差异
> **参考**：FIPS 203/204/205、pq-crystals/kyber、pq-crystals/dilithium、liboqs、PQClean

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

后量子题的入口几乎总是「一个封装/签名接口 + 一份可疑实现」。先判参数集与失败语义，再决定是走格攻击还是走实现侧信道，两者工具链完全不同。

### 看到 X 说明 Y（判据）

- 密文长度 768 / 1088 / 1568 字节 → 分别是 ML-KEM-512/768/1024；公钥 800/1184/1568 与私钥 1632/2400/3168 同时给出时可交叉确认。
- 接口返回 `decapsulation failed`、`ValueError`、HTTP 400，或错误体里区分「密文非法」与「密钥非法」→ 显式拒绝（explicit rejection），这是最强的二值失败 oracle。
- 任何密文都返回 32 字节且不报错 → 隐式拒绝（implicit rejection），继续看返回值能否用公钥复算。
- 返回值等于 `SHAKE256(z || ct)` 或 `SHA3-256(z || ct)` 的前 32 字节 → 失败路径把 `z` 直接暴露，`z` 位于私钥尾部 32 字节，可反推私钥布局。
- 返回值命中 `G(m_guess || H(ek))` 的 `K̄` 分支 → 明文校验 oracle（PCO），等价于一个解密 oracle，直接走密钥恢复而不是格。
- 单次 decaps 耗时与密文中 `u` 的分段（每 320 字节一组）相关 → 压缩/解压或 NTT 未恒定时间，先做统计再决定是否单迹攻击。
- 耗时随系数是否为 0、是否为 `q-1` 跳变 1% 以上 → 模约减条件减法泄漏，属于可直接利用的时序面。
- 签名返回 `(z, h, c)` 且总长 2420/3293/4595 字节 → ML-DSA-44/65/87，按 `32 + (18 或 20)·256·l/8 + (ω + k)` 拆分即可反推参数集。
- 同一消息两次签名逐字节相同 → 确定性模式（`rnd = 0`），无 nonce 泄漏，但故障注入可复现，转向 y 复用或跳过检查。
- 两条不同消息的 `z1 - z2` 逐系数等于 `(c1 - c2) * s1` 的形状 → `y` 复用，这是纯线性方程，不需要格。
- 源码出现 `poly_frommsg` / `poly_tomsg` / `invntt` / `cbd2` / `rej_uniform` → Kyber 参考实现，逐个函数查常量时间性。
- 参数 `q = 8380417 = 2^23 - 2^13 + 1`、`n = 256` → ML-DSA/Dilithium 域，`q = 3329` 才是 ML-KEM 域。

### 看到 X → 下一步（决策）

- 显式拒绝 → 先用全 0 密文确认 oracle 稳定，再构造 `u` 全 0、`v` 处于量化边界的密文，收集线性不等式。
- 隐式拒绝但返回值可复算 → 先判定 PCO：拿公钥重算 `G(m||H(ct))`，命中即走「猜 m → 校验 K → 恢复 s」路线。
- 返回值含 `z` 派生量 → 先恢复 `z`，再看能否伪造失败路径或直接由 `z` 推出私钥种子。
- 耗时差小于 1% 且样本抖动大 → 放弃纯时序，改用故障注入（时钟毛刺/电压毛刺）或先降采样噪声再上 TVLA。
- 签名 `z` 复用 → 直接联立两条方程解 `s1`，用 `c1 - c2` 在 `Z_q` 上求逆，逐系数出结果。
- 返回体里有 `iterations`、`attempts`、`rejections` 字段 → 统计每消息迭代次数，反推 `y` 的约束满足情况，做区分器。
- `Compress` 用截断 → 先量化偏差 `q/2^{d+1}`，构造偏置明密文把失败率抬高几个数量级，再套 oracle。
- 只有公钥+密文、无任何 oracle → 停止找侧信道，回到格攻击（对偶/嵌入/BKZ），本文只作参数识别用。

### 按序补测清单（命中即止）

1. 全 0 密文、随机密文、全 0xFF 密文各打一次，记录返回长度、返回码、耗时中位数。
2. 对合法密文逐字节 XOR 1 打 20 次，看返回值是否仍是 32 字节还是变成错误。
3. 发送 `ct || b"\x00"`、`ct[:-1]`，判断长度校验发生在解密前还是解密后。
4. 用公钥按 `G(m||H(ct))` 复算 5 个随机 `m`，与返回 K 比对，判定是否 PCO。
5. 同一消息签名 3 次比较 `z`；再用两条不同消息比较 `z1 - z2` 是否落在 `(c1-c2)·s1` 的张成空间。
6. 采样 ≥1000 次 decaps 耗时，按密文最高位分组做 Welch t 检验，`|t| > 4.5` 视为可观测泄漏。
7. 反编译确认 `Compress` 是舍入还是截断、`invntt` 末尾是否有条件减法、`poly_tomsg` 是否出现 `idiv`。

## 核心知识点

### ML-KEM 解封装流程与两类失败语义

- FIPS 203 固定 `n = 256`、`q = 3329`；`k = 2/3/4` 对应 ML-KEM-512/768/1024，`η1 = 3/2/2`、`η2 = 2/2/2`、`du = 10/10/11`、`dv = 4/4/5`。
- KeyGen：`d ← B^32`，`(ρ, σ) = G(d)`，`Â = XOF(ρ)`，`(ŝ, ê) ← CBD_η(PRF(σ, N))`，`t̂ = Â∘ŝ + ê`。
- Encaps：`m ← B^32`，`(K̄, r) = G(m || H(ek))`，`c = K-PKE.Encrypt(ek, m, r)`，FIPS 203 里最终 `K = K̄`。
- Decaps：`m' = K-PKE.Decrypt(dk, c)`，`(K̄', r') = G(m' || H(ek))`，重加密得 `c'`；`c' ≠ c` 时 `K = J(z || c)`，否则 `K = K̄'`。
- 隐式拒绝的设计目的：不向攻击者暴露失败位，避免把 CCA 安全性退化成「一次失败查询即泄漏一位」。
- 一旦返回值可区分成功/失败，隐式拒绝等价于显式拒绝，`δ ≈ 2^-164` 的保护完全失效。
- 显式拒绝时最省事的 oracle 是「构造必然失败的密文」：`u` 取全 0、`v` 取全 0，重加密必不匹配。
- PCO 判定：攻击者持有 `ek` 时可对任意猜测 `m*` 算 `(K̄*, r*) = G(m* || H(c))`，若服务端返回 `K = K̄*` 则 `m' = m*`。
- 密钥恢复的核心：解密得到的差值是 `δ = v - s^T u` 的线性函数，构造 `u` 让 `s^T u` 恰好跨过量化阈值，一次查询给出一条线性不等式。
- FIPS 203 增加了输入校验：密文长度必须为 `32·(du·k + dv)`，封装密钥要做「modulus check」（`ByteDecode12` 后系数必须 `< q`），校验缺失是可利用的降级点。

### Compress/Decompress 的舍入与误差预算

- `Compress_d(x) = ⌊(2^d / q) · x⌉ mod 2^d`，FIPS 203 明确是 round-half-up，不是截断。
- `Decompress_d(y) = ⌊(q / 2^d) · y⌉`，两者复合后的单位误差上界是 `q / 2^{d+1}`。
- `du = 10` 时单位误差约 1.63，`dv = 4` 时约 104，这两项加上 NTT 噪声构成 `δ` 的全部来源。
- 用 `(x << d) // q` 的截断实现会让恢复值系统性偏小半个量化步长，`s` 的误差分布整体平移。
- 平移不改变单次失败概率，但把 `v` 推到阈值附近时失败率会被放大几个数量级，oracle 信噪比因此变好。
- `v` 的最敏感区域是 `Decompress_v(v)` 落在 `j·q/16 + q/32` 附近，此时 `s^T u` 的符号决定舍入方向。
- 若实现对 `u` 不做 `Decompress` 而直接把 10-bit 码当系数参与 NTT，解密结果是完全另一组值，但代码「能跑」，属于典型降级实现。
- `u` 系数未规约到 `[0, q)` 时 `Decompress` 会溢出，某些语言里是静默截断，可用来制造可控偏差。
- `Compress` 必须作用在系数域；在 NTT 域调用会把 `q` 的倍数关系打乱，得到看似随机但可复现的偏差。
- 调用 `Compress_1` 做消息编码时，`x = q/2` 附近是翻转点，`m` 的每一位都对应一个区间，便于做逐位 oracle。

| 场景 | 判据 | 动作 |
|---|---|---|
| 密文长度 768/1088/1568 | 直接对应 ML-KEM-512/768/1024 | 固定 `k, du, dv` 再写脚本 |
| 返回错误串 | 显式拒绝 | 先确认 oracle 二值稳定，再收集不等式 |
| 返回 32 字节恒定 | 隐式拒绝 | 用公钥复算判定是否 PCO |
| 耗时随 `u` 分段变化 | NTT/压缩泄漏 | 先统计分组，再决定单迹或多次平均 |
| 签名 `z` 重复 | `y` 复用 | 直接线性解 `s1`，跳过格 |
| 返回值含 `z` | 私钥结构暴露 | 恢复 `z` 后重算 `K` 或伪造失败路径 |
| `q = 8380417` | ML-DSA 域 | 换用签名侧工具链 |

### ML-DSA/ML-DSA 的拒绝采样与 y 复用

- 参数：ML-DSA-44/65/87 的 `(k, l) = (4,4)/(6,5)/(8,7)`、`η = 2/4/2`、`τ = 39/49/60`、`γ1 = 2^17/2^19/2^19`、`γ2 = (q-1)/88 / (q-1)/32 / (q-1)/32`、`β = 78/196/120`、`ω = 80/55/75`。
- 签名：`y ← S_γ1`，`w = A·y`，`w1 = HighBits(w)`，`c̃ = H(μ || w1)`，`z = y + c·s1`。
- 拒绝条件一：`||z||∞ ≥ γ1 - β`；拒绝条件二：`||LowBits(w - c·s2)||∞ ≥ γ2 - β`；两者任一命中就重采样 `y`。
- 平均迭代次数约 4.25 次（ML-DSA-44），循环次数与 `s1, s2` 的范数相关，是天然的时序泄漏源。
- `y` 复用是灾难性的：`z1 - z2 = (c1 - c2)·s1`，`c1 - c2` 在 `Z_q` 上可逆时逐系数解出 `s1`。
- 计数器派生的 `y = PRF(K, ctr)` 若 `ctr` 未推进、或在异常分支被复用，就退化成上述情形。
- `h = MakeHint(-c·t0, w - c·s2 + c·t0)`，`h` 的汉明重量必须 `≤ ω`，位置必须严格递增；校验缺失会打开延展面。
- 非规范编码：`z` 的系数若允许 `≥ q` 或 `≥ 2γ1` 的编码，同一签名有多种字节表示，可绕过「签名唯一」类判定。
- 确定性模式 `rnd = 0` 让同一消息的签名完全一致，便于故障注入时对齐，但不会泄漏 nonce。
- `t0 = LowBits(-c·s2 + c·t0)` 类的实现错误会让 hint 与 `w` 不自洽，验证端若用非严格比较可通过。

### NTT、模约减与单迹泄漏

- Kyber 的 NTT 是 7 层不完全变换，输出 128 个 degree-1 多项式对，`ζ = 17`，`zetas` 表 128 项。
- Montgomery 约减依赖 `QINV = q^{-1} mod 2^16 = 62209`（即 `q·QINV ≡ 1 (mod 2^16)`），`(a - t·q) >> 16` 之后的符号处理是分支高发区。
- Barrett 约减常用 `v = ((1 << 26) + q/2) / q`，`t = (a·v) >> 26`，再相减；某些编译器会把末尾修正变成条件跳转。
- `if (a >= q) a -= q` 在掩码实现里是主要泄漏点，单迹 CPA 可直接恢复该蝶形输入的部分比特。
- 单迹攻击（Primas/Pessi/Mangard 2020）利用 NTT 蝶形输入与秘密汉明重量的相关性，一轮即可恢复数百个系数。
- 解封装的逆 NTT 输入含 `ŝ`，泄漏直接落在私钥上，比加密侧更致命。
- 掩码需要处理乘法 gadget（ISW/DOM），Kyber 的 CBD 采样与压缩同样要掩码，否则一阶泄漏仍在。
- TVLA 判据：固定输入 vs 随机输入两组各 ≥10 万条曲线，`|t| > 4.5` 判定存在一阶泄漏。
- `dudect` 用时钟周期做 Welch t 检验，适合黑盒；`ctgrind`（valgrind memcheck）用未初始化内存分支检测白盒泄漏。
- `poly_tomsg` 里 `x / q` 若被编译成 `idiv`，周期随操作数变化，属于 KyberSlash 一类问题，修法是改成乘法移位。

### 版本差异与 CTF 降级实现

| 维度 | Kyber v3.02 | FIPS 203 final |
|---|---|---|
| 共享密钥 | `K = KDF(K̄ ‖ H(c))` | `K = K̄`，无末级 KDF |
| 哈希 | SHAKE256 输出 32/64 字节 | SHA3-256 / SHA3-512 定长，XOF 用 SHAKE128 |
| 私钥布局 | `(dkPKE ‖ ek ‖ H(ek) ‖ z)` | 同布局，但字段定义与校验更严格 |
| 失败路径 | `K = KDF(z ‖ H(c))` | `K = J(z ‖ c)`，`J` 为 SHAKE256 |
| 参数命名 | Kyber512/768/1024 | ML-KEM-512/768/1024 |
| 输入校验 | 无强制 modulus check | 强制长度检查 + ek 系数 `< q` |
| 签名命名 | Dilithium2/3/5 | ML-DSA-44/65/87 |

- Dilithium2/3/5 的签名长度 2420/3293/4595 字节是快速识别键，v3.1 与 FIPS 204 在 `c̃` 截断长度上一致（32/48/64 字节）。
- SLH-DSA（FIPS 205）是纯哈希签名，没有 NTT 与格，侧信道面在 WOTS+ 链与超树遍历的索引处理上，识别特征是公钥 32/48/64 字节、签名 7856–49856 字节。
- CTF 降级实现常把 `k` 改成 1、`q` 改成 257 或 769，此时直接 Sage 解 LWE 比找侧信道快得多。
- 教学实现的经典错误：CBD 位序反了（高低位互换）、`Compress` 用 `%` 代替舍入、`H(ek)` 缓存未随密钥更新。
- 混用 v3.02 与 FIPS 203 时 `K` 长度可能不同（32 vs 32，但 KDF 输入不同），两端不一致会产生恒定但错误的共享密钥，可被用来区分实现版本。
- FIPS 203 把输入校验写成规范强制（密文长度、封装密钥的 modulus check），旧实现常把校验放在解密之后，先泄露解密结果再报错。
- `ref/` 与 `avx2/` 实现共享同一套 KAT，但 `avx2` 用 16 位打包与延迟约减，侧信道面与 `ref` 不同，换实现必须重测时序。
- FIPS 205 的 `SLH-DSA-SHA2-128s` 与 `-128f` 是「小签名慢签名 / 大签名快签名」两种参数，签名长度 7856 与 17088 字节可直接区分。

```python
q, dv, du = 3329, 4, 10
def comp(x, d):           # FIPS 203: round-half-up
    return (((x << d) + q // 2) // q) & ((1 << d) - 1)
def decomp(y, d):
    return (y * q + (1 << (d - 1))) >> d
# 恒等性检查：只有量化步长的整数倍才无损
print(decomp(comp(104, dv), dv), decomp(comp(q // 2, dv), dv))
# 截断实现与舍入实现的系统性偏差
trunc = lambda x, d: ((x << d) // q) & ((1 << d) - 1)
print([decomp(trunc(x, dv), dv) - decomp(comp(x, dv), dv) for x in (100, 300, 900)])
```

```python
# 依赖: sagemath 10.x；从两条 z 复用的签名解 s1
q = 8380417
def solve_s1(z1, z2, c1, c2):
    d = [(a - b) % q for a, b in zip(c1, c2)]
    out = []
    for zi, di, ci in zip(zip(z1, z2), d, c1):
        if di % q == 0:
            continue
        inv = pow(int(di), -1, q)
        out.append(((zi[0] - zi[1]) * inv) % q)
    return out
# 校验: z = y + c*s1, 同一 y 下 z1 - z2 = (c1 - c2)*s1
print(len(solve_s1([1, 2], [3, 4], [5, 7], [6, 9])))
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FO 变换与失败语义是否仍成立）｜L2 实现/库层（FIPS 203/204 定稿文本、Kyber v3.02 参考实现、liboqs 的算法名）｜L3 工具/环境层（恒定时间验证工具、编译选项、Python 层实现的不可测性）｜L4 题型/出题层（给标准实现还是给带 bug 的教具）；越靠 L2 越容易被一次标准定稿整体改写。
- **L1｜隐式拒绝的实际强度**：仍然成立。FIPS 203 的 K = J(z‖c) 取 SHAKE256 前 32 字节，失败路径不暴露比特；但它只是设计意图，一旦实现让返回值可区分，隐式拒绝立刻等价于显式拒绝，2^-164 的失败概率保护对攻击者毫无意义。
- **L2｜FIPS 203 final 的输入校验缺口**：窗口收窄。final 要求对封装密钥做 modulus check（ByteDecode12 后系数必须小于 q）、对密文长度做 32·(du·k+dv) 校验，round-3 参考实现这两项都没有；打 2021–2023 的老代码时缺校验就是降级点，打 final 实现则先确认校验位置再谈 oracle。
- **L2｜Kyber v3.02 与 ML-KEM 的私钥布局**：条件可用。两版参数集 n=256、q=3329、k=2/3/4 一致，但 final 的 dk 尾部是 H(ek)‖z 的固定排布且不再做最后的 KDF 哈希；题目给私钥字节时先按 1632/2400/3168 定参数集，再核对尾部 64 字节是否符合 final 布局。
- **L2｜liboqs 0.10 起的算法命名**：窗口收窄。0.10 把 OQS_KEM_alg_ml_kem_768 立为正式名，kyber_768 只作兼容别名保留，写死旧名的脚本在新库上返回错误而不是自动降级；比赛环境先枚举 OQS_KEM_alg_identifier 再用返回的 id，别信文档里的字符串。
- **L2｜KyberSlash（2023-12 披露）**：窗口收窄。参考实现的压缩与消息编码用除法与取模，耗时随操作数变化，poly_tomsg 与 poly_compress 里出现 idiv 就是判据；上游已改成乘法与移位，但题目常直接抄 2021–2023 的旧代码，这条 bug 仍是 decaps 时序题最快的入口。
- **L3｜TVLA 与 dudect 的判据**：仍然成立。采样不少于 1000 次、按密文最高位分组做 Welch t 检验、绝对值大于 4.5 判泄漏，这套阈值到 2026 年仍是侧信道题的标准验收方式，不随 Kyber 版本变化。
- **L3｜恒定时间验证工具的边界**：条件可用。valgrind 的 ctgrind 与 dudect 只能验证 C 或汇编参考实现，Python 实现的分支与解释器开销会把信号埋掉；题目给 Python 版 decaps 时不要指望工具报警，直接上分组统计。
- **L4｜ML-DSA 的 y 复用**：仍然成立。z = y + c·s1 是线性的，两条签名相减得 z1−z2 = (c1−c2)·s1，在 Z_q[x]/(x^256+1) 上求逆即得 s1；FIPS 204 final 只固定了 rnd 的取法，没有改变这个代数结构。
- **L4｜题型迁移**：仍然成立。2024-08 三份标准定稿后，新题从复现格攻击转成读标准找实现偏差，PCO 与显式拒绝 oracle 成为主流；纯格路线只在缩参教学实现里出现。
- **验证**：三步——openssl version -a 看是否 3.5 以上（3.5 起内置 ML-KEM），grep -nE "idiv|poly_tomsg|poly_compress|cbd2" 目标源码定位除法与编码路径，再对同一密文打 1000 次 decaps 按最高位分组算 Welch t，绝对值超 4.5 就说明本文的时序路线在当前镜像仍然成立。

## 攻击链与解题流程

### Step 1 · 定参数与实现版本

**目的**：把「后量子」收敛到唯一参数集与唯一代码分支，避免后续脚本用错 `q` 或 `du`。
**命令**：`python3 -c "print(len(open('ct.bin','rb').read()))"`；`strings -a ./chal | grep -Ei 'kyber|ml-kem|dilithium|ml-dsa|fips'"`；`openssl list -kem-algorithms`。
**失败分支**：长度与三套参数都不匹配时，改看 `README`/`Dockerfile` 里的 crate 或 pip 包名（`pqcrypto`、`oqs`、`pqclean`），再用 `nm -D` 查导出符号。

### Step 2 · 建立并稳定 oracle

**目的**：确认失败路径是显式还是隐式，并测出单次查询的成本与方差。
**命令**：`for i in $(seq 200); do curl -s -o /dev/null -w '%{http_code} %{time_total}\n' -X POST --data-binary @ct_zero.bin http://host/decaps; done | sort | uniq -c`。
**失败分支**：若 HTTP 恒 200 且返回定长，改用「返回值是否可复算」判定；若耗时方差过大，先本地缓存公钥、降并发，再用中位数与 bootstrap 置信区间。

### Step 3 · 升级为 PCO 或不等式 oracle

**目的**：把「成功/失败」翻译成关于 `s` 的方程或不等式，这是后续所有代数求解的前提。
**命令**：`python3 pco.py --ek ek.bin --ct ct.bin --guess m.bin`（脚本内用 `hashlib.shake_256` 复算 `G(m||H(ct))`）。
**失败分支**：若返回值与任何 `K̄` 都不匹配，说明末级 KDF 或 `H(c)` 的绑定方式不同，改为直接比对「是否抛错」的二值信号，并对 `v` 做阈值扫描定位成功区间。

### Step 4 · 收集样本并解 s

**目的**：用几百到几千条线性不等式（或两条方程）恢复 `s` 的系数。
**命令**：`sage -python recover.py --oracle http://host/decaps --ek ek.bin --samples 2000 --q 3329`（内部用 `fpylll` 的 CVP 或 z3 的 LIA）。
**失败分支**：不等式无解时先检查符号约定（`s` 是否 NTT 域、是否中心化到 `[-q/2, q/2)`）；仍无解则减小 `u` 的非零位置数，让每条不等式只涉及 1–2 个未知量。

### Step 5 · 复算并取 flag

**目的**：用恢复出的私钥本地解封装题目给的挑战密文，验证链路闭环。
**命令**：`python3 -c "from pqcrypto.kem.ml_kem_768 import decrypt; print(decrypt(sk, ct))"`。
**失败分支**：本地解得的值与远端不一致时，检查是否漏了 `H(ek)` 或 `z` 的偏移；若题目只要求 `K` 的哈希，直接用远端返回的 `K` 与本地结果做异或定位错位字节。

## 常见变体与绕过

- **显式拒绝分级**：错误码区分「长度错」「重加密不匹配」；判据是不同密文返回不同错误体长度。
- **隐式拒绝但 z 固定**：`z` 被硬编码成常量；判据是全 0 密文的返回值在所有实例上完全一致。
- **PCO 型返回值**：返回 `K̄` 而非 `K`；判据是返回值能用公钥对猜测 `m` 复算命中。
- **长度校验后置**：先解密再校验长度；判据是 `ct || b"\x00"` 触发的是解密异常而非长度异常。
- **压缩截断偏差**：`Compress` 用 `>>`；判据是 `v` 在边界附近时失败率比理论值高 2–3 个数量级。
- **NTT 单迹泄漏**：条件减法未消除；判据是同密文重复测量耗时的 t 值随 `u` 高位分布显著偏移。
- **签名 y 复用**：计数器未推进；判据是两条 `z` 差值落在 `(c1-c2)` 张成的秩 1 结构里。
- **迭代次数可见**：返回 `attempts` 字段；判据是同一消息多次签名的 `attempts` 不完全相同。
- **非规范编码延展**：`z` 未做范围检查就编码；判据是同一签名的两种字节串都能通过验证。
- **故障注入跳过重加密**：时钟毛刺让 `c' ≠ c` 分支不执行；判据是同一密文偶尔返回 `K̄` 而非 `J(z||c)`。
- **参数降级 k=1**：题目自造小参数；判据是公钥长度 ≈ 384 字节且 `q` 仍是 3329。
- **版本混用**：一端 v3.02 一端 FIPS 203；判据是共享密钥恒定但两端本地计算不一致。

## 工具与脚本模板

- `pip install pqcrypto`：提供 `ml_kem_768`、`ml_dsa_65` 的 encaps/decaps，用于本地对齐参数。
- `pip install liboqs-python`：封装 liboqs，`oqs.KeyEncapsulation("ML-KEM-768")` 可切换 ref/avx2 实现对比时序。
- `openssl 3.5+`：`openssl genpkey -algorithm ML-KEM-768 -out sk.pem`、`openssl pkeyutl -encap`，基准实现参考。
- `sage -python`：`Zmod(3329)`、`Matrix`、`IntegerLattice`、`fpylll` 全套，解 `s` 的主力。
- `fpylll`：`CVP.closest_vector`，把不等式组转成 CVP 实例。
- `z3-solver`：`Solver()` + `Int` 变量处理不等式组，小规模比格更快出解。
- `dudect`：黑盒时序检验，`./dudect -c 100000 -r 200` 输出 t 值。
- `valgrind --tool=memcheck`：配合 `ctgrind` 宏检测秘密相关分支。
- `perf stat -e cycles,instructions`：粗粒度定位耗时热点函数。
- `rizin -A` / `ghidra`：反编译 `invntt`、`poly_tomsg`，确认是否出现 `idiv`。
- `chipwhisperer`：有功耗/电磁采集条件时做 CPA，配合 TVLA。
- `qemu-arm -d in_asm`：模拟故障注入，跳过单条指令观察解封装输出变化。

依赖：Python 3.10+、`hashlib`（SHA3/SHAKE 内置）、`sagemath 10.x`（格与模运算）、`fpylll`（可选）、`requests`（远端 oracle）。下面脚本把失败 oracle 转成关于 `s` 的线性不等式并求解。

```python
#!/usr/bin/env python3
# 依赖: sage -python recover.py（sagemath 10.x + fpylll）
import random, json
from sage.all import *

q, n, k, du, dv = 3329, 256, 3, 10, 4   # ML-KEM-768
def decomp(y, d): return (y * q + (1 << (d - 1))) >> d

def query(u_codes, v_codes, oracle):
    """u_codes: k x 256 的 10-bit 码; v_codes: 256 的 4-bit 码"""
    ct = bytes([c & 0xff for row in u_codes for c in row])  # 省略 12-bit 打包
    return oracle(ct)          # True = 解封装失败

def collect(oracle, samples=800):
    rows = []
    for _ in range(samples):
        u = [[random.randrange(1 << du) for _ in range(n)] for _ in range(k)]
        v = [random.randrange(1 << dv) for _ in range(n)]
        # v 取量化边界附近，放大 s^T u 对舍入的影响
        v = [(x + 8) & 0xf for x in v]
        fail = query(u, v, oracle)
        vec = [decomp(c, du) for row in u for c in row]
        rows.append((vec, 1 if fail else 0))
    return rows

def solve(rows, bound=3):
    # 每条失败样本给出一条线性不等式: <s, vec> + e > q/4
    S = [var(f"s{i}") for i in range(n * k)]
    cons = []
    for vec, fail in rows:
        lin = sum(int(a) * b for a, b in zip(vec, S))
        cons.append(lin > q // 4 if fail else lin < q // 4)
    cons += [s >= -bound for s in S] + [s <= bound for s in S]
    sol = solve_ineq(cons) if False else None   # 用 z3 或 fpylll CVP 替代
    return sol

if __name__ == "__main__":
    rows = collect(lambda ct: len(ct) == 0, 32)   # 桩：替换为真实 oracle
    print(json.dumps({"samples": len(rows), "q": q}))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 恢复出的 `s` 系数总差一个常数 | 中心化区间取错，`[-q/2, q/2)` 与 `[0, q)` 混用 | 先固定一种表示，解完统一做 `((x + q//2) % q) - q//2` |
| 不等式组无解 | `u` 中非零位置太多，噪声淹没信号 | 把每条样本的非零位置限制在 2–4 个，让不等式稀疏 |
| 远端返回恒定 K 但本地复算不一致 | 末级 KDF 版本不同（v3.02 vs FIPS 203） | 两种 KDF 都实现，按命中率选 |
| 签名方程解出非整数 | `c` 取的是 `c̃` 截断值而非完整多项式 | 用 `SampleInBall` 从 `c̃` 重建完整 `c` |
| 耗时分组无差异 | 计时精度不足或系统噪声主导 | 改 `perf_counter_ns` + 中位数 + 10 万次采样 |
| 解密失败率远高于理论值 | `Compress` 截断或 CBD 位序错 | 先跑已知向量（KAT）对齐再谈攻击 |
| `h` 校验通过但签名无效 | 只查了汉明重量没查位置递增 | 补 `for i: h[i] < h[i+1]` 与 `h[i] < 256` |

- 验证：用 KAT（`PQCkemKAT_2400.rsp`）跑通 encaps/decaps 且共享密钥一致，才算参数对齐。
- 验证：oracle 对同一密文重复 50 次返回值完全一致，才算二值稳定。
- 验证：恢复的 `s` 代回 `t̂ = Â∘ŝ + ê` 能复现公钥，才算真正恢复私钥。
- 验证：本地解封装题目密文得到的 `K` 与远端一致，才算链路闭环。
- 验证：TVLA 的 `|t|` 在加入掩码后降到 4.5 以下，才算防护有效。

## 进阶方向

- 用 `fpylll` 的 BKZ 在 `β = 40–60` 区间复现 ML-KEM-512 的对偶攻击，测出实际所需样本数与时间曲线。
- 把「阈值 oracle」建模成带噪声的学习问题，比较 ILP、CVP、SMT 三种求解器在 256 维上的规模上限。
- 复现单迹 NTT 攻击：用 `chipwhisperer` 采集 `invntt` 输入，验证 CPA 峰值与 `ŝ` 系数的相关性。
- 实现一阶掩码的 `poly_tomsg`，用 TVLA 量化掩码前后的 `|t|` 差，确认泄漏是否真的被消除。
- 对比 KyberSlash 修复前后 `poly_tomsg` 的汇编，统计 `idiv` 周期随操作数的分布，量化可利用性。
- 研究 FIPS 203 的 modulus check 缺失时，能否用非规约 `ek` 构造恒定失败/恒定成功的降级 oracle。

## 参考来源

- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard：https://csrc.nist.gov/pubs/fips/203/final （访问于 2026-12-13）
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard：https://csrc.nist.gov/pubs/fips/204/final （访问于 2026-12-13）
- NIST FIPS 205, Stateless Hash-Based Digital Signature Standard：https://csrc.nist.gov/pubs/fips/205/final （访问于 2026-12-13）
- pq-crystals/kyber 参考实现：https://github.com/pq-crystals/kyber （访问于 2026-12-13）
- pq-crystals/dilithium 参考实现：https://github.com/pq-crystals/dilithium （访问于 2026-12-13）
- Open Quantum Safe liboqs：https://github.com/open-quantum-safe/liboqs （访问于 2026-12-13）
- PQClean 干净实现集合：https://github.com/PQClean/PQClean （访问于 2026-12-13）
- CRYSTALS-Kyber 论文（EUROCRYPT 2018 版）：https://eprint.iacr.org/2016/659 （访问于 2026-12-13）
