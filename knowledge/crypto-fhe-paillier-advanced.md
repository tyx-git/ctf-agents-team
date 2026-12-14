---
title: CTF Crypto - Paillier 与同态加密：oracle、阈值与噪声
categories:
  - crypto
topics:
  - Paillier 构造与解密
  - 加法同态与重随机化
  - 解密 oracle 与选择密文
  - 阈值 Paillier
  - BFV 参数与噪声
  - CKKS 近似算术
  - python-paillier
signals:
  - 模 n^2 的密文
  - g = n+1
  - L(x) = (x-1)/n
  - decrypt oracle / 同态服务
  - BFV / CKKS / SEAL
  - 噪声预算
load_when: 题目出现模 n^2 的密文、加法同态服务或解密 oracle，或涉及 BFV/CKKS 参数与噪声的 FHE 题。
---

# CTF Crypto - Paillier 与同态加密：oracle、阈值与噪声

> **适用版本**: Python 3.8+, python-paillier 1.5+, gmpy2 2.1+；Sage 与 SEAL 片段标注"需实测"
> **最后更新**: 2026-11-29
> **覆盖**: Paillier 构造与正确性、加法/标量同态、重随机化、解密 oracle 与选择密文、非法 g 分解、阈值 Paillier、BFV/CKKS 参数与噪声预算
> **参考**: Paillier EUROCRYPT'99 原文、python-paillier 文档、HE Security Standard、BFV/CKKS/近似数攻击论文

目录
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**第一信号**
- 密文比特长度约为模数 `n` 的 2 倍（`n` 1024 bit → 密文 2048 bit），且参数是合数模。
- 代码出现 `pow(g, m, n*n) * pow(r, n, n*n) % (n*n)`、`L = lambda x: (x-1)//n`、`lcm(p-1, q-1)`、`invert(L(pow(g, lam, n2), n), n)`。
- 服务提供 `encrypt` / `add` / `mul` / `decrypt` 接口，且 `decrypt` 有"不能解密 flag"的过滤条件。
- 参数出现 `poly_modulus_degree`、`coeff_modulus`、`scale`、`noise_budget`（BFV/CKKS 的 SEAL/HEAAN 风格）。
- 依赖库：`phe`、`lightphe`、`tenseal`、`seal`、`openfhe`；或题目自称"同态计算服务"。

**5 分钟检查清单**
```python
from phe import paillier
pub, priv = paillier.generate_paillier_keypair(n_length=1024)
print(pub.n.bit_length(), pub.g == pub.n + 1, pub.n_square.bit_length())
c1, c2 = pub.encrypt(5), pub.encrypt(3)
print(priv.decrypt(c1), priv.decrypt(c1 + c2), priv.decrypt(c1 * 7))
print((c1.ciphertext() * c2.ciphertext()) % pub.n_square == pub.encrypt(8).ciphertext())
```
```bash
grep -nE "n\*n|n\*\*2|L\(|lcm|lambda|decrypt|encrypt|flag" chal.py
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 密文 2k bit、模数 k bit | Paillier | 索要加密/解密接口 |
| `g = n+1` | 简化版 Paillier | 直接用 μ 公式 |
| `g` 随机且未验证 | 一般 Paillier | 检查 `g` 是否泄露因子 |
| oracle 拒绝 `m == flag`，其余返回明文 | 值过滤 oracle | `c·E(-a)` 平移绕过 |
| oracle 只回 true/false | 判定 oracle | 用同态构造等价性测试 |
| 分片 `d_i` + 拉格朗日组合 | 阈值 Paillier | 收集 t 个分片或找分片泄漏 |
| 参数过小（n<1024 bit） | 可分解 | ECM/Fermat/格 |
| `noise_budget` 被打印 | 参数/噪声泄漏 | 估算密钥恢复条件 |
| 密文乘法被直接支持 | 不是纯 Paillier | 查是否 Damgård-Jurik 或 FHE |

## 核心知识点

### 1. Paillier 构造与正确性

取素数 `p,q`，`n=pq`，`λ=lcm(p-1,q-1)`，`g=n+1`（简化版）。

- 加密：`c = g^m · r^n mod n²`，`r←Z_n^*`。
- `L(x) = (x-1)/n`；`μ = L(g^λ mod n²)^{-1} mod n`。
- 解密：`m = L(c^λ mod n²) · μ mod n`。

正确性的关键恒等式：`(1+n)^m ≡ 1+mn (mod n²)`，且 `r^{nλ} ≡ 1 (mod n²)`（`λ` 是 `Z_{n²}^*` 中随机部分的阶）。于是 `c^λ ≡ (1+mn)^λ ≡ 1+λmn (mod n²)`，`L` 抽出 `λm`，再乘 `μ` 得 `m`。安全性归约到 DCR（判定合数剩余类）假设；`g` 必须满足 `gcd(L(g^λ mod n²), n)=1`，否则 `μ` 不存在。

### 2. 加法同态与重随机化

| 运算 | 密文操作 | 明文效果 |
| --- | --- | --- |
| 加法 | `E(m1)·E(m2) mod n²` | `m1+m2 mod n` |
| 标量乘 | `E(m)^k mod n²` | `k·m mod n` |
| 减法 | `E(m1)·E(m2)^{-1}` 或 `·E(-m2)` | `m1-m2` |
| 重随机化 | `E(m)·r^n`（换新 `r`） | 同一 `m` 的新密文 |

**重随机化是绕过"密文只能用一次/必须是原始密文"检查的核心手段**：同一明文的两个密文在计算上不可区分，但字节不同。注意标量乘会让明文 `mod n`——若 `k·m ≥ n` 就发生回绕，攻击时要么控制 `k`，要么先加密 `n-k`。

### 3. 解密 oracle 与选择密文

CTF 里的 Paillier 题八成是"decrypt oracle 有过滤"，按语义分类：

1. **值过滤**（`m == flag` 或 `m` 含子串则拒绝）：用同态平移 `c' = c·E(-a)`，得到 `m-a`；若仍被过滤就换 `a`，直到返回值不含敏感子串，再加回 `a`。
2. **前缀/范围过滤**（`m` 落在某区间则拒绝）：二分——维护区间 `[lo,hi]`，提交 `E(flag-middle)` 看是否越界，按响应收缩；每次查询把区间减半。
3. **布尔 oracle**（只回 `true/false`）：把"是否等于猜测值"变成"解密结果是否为 0"，即提交 `E(flag)·E(-guess)`，`true` ⇔ `flag==guess`。
4. **部分泄露**（只回 `m mod 2^k` 或 `m` 的某几位）：逐段恢复，注意同态只能做加法/标量乘，取位要靠 oracle 自己的行为设计。
5. **拒绝一切非原始密文**：找重随机化/序列化差异（同一密文不同字节编码）、或直接攻击参数（弱素数、非法 `g`）。

### 4. 非法 g 与参数攻击

- **`g` 不合法**：一般 Paillier 只要求 `g` 的阶含 `n` 的因子。若 `g` 选得使 `g^λ mod n²` 与 `n` 不互素，`gcd(L(g^λ), n)` 可能直接给出 `p` 或 `q`。拿到 `g` 后先算 `gcd(g^n - 1 mod n²? no)`——更直接的做法：`gcd(g^{λ'} - 1, n)` 对候选 `λ'`（用 `φ(n)` 不可知时，用 `g^{n} - 1` 与 `n` 求 gcd 也可暴露因子，视 `g` 的阶而定）。
- **弱素数**：`p-1` 光滑（Pollard p-1）、`p,q` 相近（Fermat）、共模（多组 `n` 有公因子）。
- **`r` 复用/固定**：密文确定性，直接比明文；`r=1` 时 `c=1+mn`，一次解密都不用就能 `(c-1)/n` 得 `m`。
- **私钥泄漏**：泄漏 `λ` 等价于泄漏 `φ(n)` 的一半信息，可用 `λ` 分解 `n`（`λ` 是 `p-1,q-1` 的公倍数）。

### 5. 阈值 Paillier 与 FHE 参数

**阈值 Paillier**：私钥 `λ` 用 Shamir 分片成 `d_i`，每个参与方算 `c^{d_i} mod n²`，再由 `t` 个分片做拉格朗日插值得到 `c^λ`，最后 `L`+`μ` 解密。CTF 攻击面：拿到 `t` 个分片直接组合；分片在传输中明文；组合中心被替换分片（需验证）；`t=1` 时退化为普通 Paillier。

**BFV**：`RLWE` 上做整数模 `t` 运算，密文模 `q`，噪声 `e` 随乘法增长；参数表（示例）：`poly_modulus_degree=4096`、`coeff_modulus` 总位宽 `~109 bit`、`t=1024`、`σ=3.2`。乘法后需 `relinearization` 控制密钥尺寸。

**CKKS**：近似实数/复数运算，密文带 `scale=2^p`，乘法后 `rescale` 截断模数并吸收噪声；精度损失约每层 1 bit。`noise_budget` 用完即结果不可信。

攻击方向：参数过小 → 直接格攻击 RLWE（转 `knowledge/lattice-crypto.md`）；解密结果可见 → 近似数攻击（Li-Micciancio, EUROCRYPT 2021）可恢复密钥；噪声泄漏/`noise_budget` 打印 → 推断密钥或做区分。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Paillier 正确性恒等式与 DCR 假设、同态运算表、阈值分片的可组合性）｜L2 实现/库层（python-paillier 的 `phe`、gmpy2、SEAL/OpenFHE/TenSEAL 的参数校验）｜L3 工具/环境层（Python 大整数上限、交互轮数、平台超时）｜L4 题型/出题层（oracle 过滤题、同态服务题、FHE 参数题）；L2 里停更的库是这一节最先变旧的部分。
- **L1｜Paillier 的加法同态与正确性恒等式**：仍然成立。`(1+n)^m ≡ 1+mn (mod n²)` 与「λ 是随机部分的阶」这两条是 1999 年起的数学事实，2026 年不会变；题面给 `g = n+1` 就照 μ 公式直接实现，判据是 `L(g^λ mod n²)` 与 `n` 互素。
- **L1｜重随机化绕过「密文只能用一次」的检查**：仍然成立。`c·r^n` 换掉随机数后明文不变、字节全变，这是同态性质而不是某个库的特性；判据是服务端比较的是密文字节还是解密后的值，比较字节的题一律先试重随机化再谈参数攻击。
- **L2｜python-paillier（`phe`）1.5.x**：窗口收窄。上游自 2020 年后基本停更，最新仍停在 1.5.x，Python 3.13（2024-10）上能 import 但对 gmpy2 的 ABI 越来越敏感；装不上就按正文公式手写二十行 `pow` 加 `L` 函数，Paillier 本身比它的 Python 绑定长寿得多。
- **L2｜Microsoft SEAL 4.x 与 OpenFHE 1.x 的参数表**：条件可用。正文那组 `poly_modulus_degree=4096`、`coeff_modulus` 总位宽约 109 bit、`t=1024` 是 SEAL 3.x 时代的示例，SEAL 4.1（2023）之后对安全级校验更严，4096 阶配这个位宽已属边缘；跑之前用 `CoeffModulus::MaxBitCount` 反查该阶数在目标安全级下允许的总位宽。
- **L2｜CKKS 的 rescale 与噪声预算**：仍然成立。每层乘法大致损失 1 bit 精度、预算耗尽即结果不可信，这条经验在 OpenFHE 与 TenSEAL 上都没变；但各库打印预算的函数名不同（SEAL 叫 `invariant_noise_budget`），题面给什么名字就按什么名字读，别硬套。
- **L3｜Python 大整数与 `n²` 的规模**：条件可用。1024 bit 的 `n` 对应 2048 bit 的 `n²`，纯 Python 仍是毫秒级；但 Python 3.11 起 `int` 转字符串默认上限 4300 位，脚本里 `print(c)` 会直接抛 ValueError，统一走 `hex()` 或先放宽 `sys.set_int_max_str_digits`。
- **L3｜二分恢复的交互轮数**：窗口收窄。恢复 20 位以内的明文要 log₂(2^20) 约 20 轮，2023 年后多数平台把单题交互压到 30–60 次并要求单次往返小于 1 s；先测一次 RTT 再决定二分深度，否则会被超时打断在半路。
- **L4｜题型从「oracle 过滤」转向「同态服务」**：仍然成立。攻击面换了：2019–2022 的题多是「decrypt 有值过滤」，2023 年后更多是「只回密文的同态计算服务」，正文第 4 节的非法 g、小模数、`r` 复用比 oracle 那节更常用。
- **L4｜阈值 Paillier 与投票/拍卖场景**：仅历史题。这类题近三年在线上赛明显减少，出现的多是 `t=1` 退化或分片明文传输的简化版；遇到时先确认 `t` 与分片是否真的分散在多方，别一上来就写拉格朗日插值。
- **验证**：`python -c "import phe; print(phe.__version__)"` 确认库版本后，用 `generate_paillier_keypair(1024)` 造一对密钥，验证 `decrypt(encrypt(5)+encrypt(3))==8` 与 `decrypt(encrypt(5)*7)==35` 两条同时成立，才说明同态路径与重随机化都没被新版本改掉。

## 攻击链与解题流程

### Step 1：识别方案与参数

读 `chal.py`，确认是 Paillier（`n²`、`L` 函数）还是 FHE（多项式模、`scale`）。记录 `n`、`g`、`n²`、oracle 接口签名与过滤条件。失败分支：若是 RSA 同态（`c=m^e` 乘法同态）→ 转 `knowledge/crypto-rsa.md`。

### Step 2：分析 oracle 语义

```python
from phe import paillier
pub, priv = paillier.generate_paillier_keypair()
flag = 12345
c = pub.encrypt(flag)
print(priv.decrypt(c))                       # 原始密文
print(priv.decrypt(c + pub.encrypt(-1)))     # 平移后：flag-1
print(priv.decrypt(c * 2))                   # 标量乘：2*flag
print(priv.decrypt(c + pub.encrypt(0)))      # 加零会重随机化，字节变化、明文不变
```

对每个接口记录：返回明文/布尔/长度/异常；拒绝条件是什么；是否检查密文"新鲜度"。这决定后续构造。

### Step 3：同态构造绕过过滤

以"拒绝 `m==flag`"为例：`c' = c · E(-1)`，解密得 `flag-1`，不触发过滤，服务返回即可恢复。若过滤是"含 flag 前缀"，就用 `E(-a)` 把敏感段移出，或先乘以大标量让明文回绕（`k·m mod n`）再解。

### Step 4：二分/逐位恢复

```python
lo, hi = 0, 2**20                       # 已知 flag 位数上限
for _ in range(20):
    mid = (lo + hi) // 2
    c2 = c * pub.encrypt(-mid)          # 明文 = flag - mid
    ok = oracle(c2)                     # 谓词：flag - mid >= 0 或 < 阈值
    if ok: lo = mid
    else: hi = mid
print(lo)
```

前提：oracle 的谓词与"解密值是否越界"单调相关。失败分支：谓词不单调（如只判等）→ 改回 Step 3 的平移/标量法。

### Step 5：验证与提交

恢复的明文需满足题目格式（`flag{...}`），并且用公钥重新加密应等于原始密文（在 `r` 未知时只能验证"解密回同一明文"）。若是阈值题，用 `t` 个分片组合后解密目标密文。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| Damgård-Jurik（`s>1`） | 模 `n^{s+1}`，支持密文乘法；同态公式相应改变 |
| 加法 ElGamal / 椭圆曲线版 | `c=(g^m h^r, g^r)`，攻击面转为 DLP |
| 阈值 Paillier 拍卖/投票 | 分片组合、`t-of-n` 合谋、验证缺失 |
| FHE 计算服务 | 返回密文结果，需找解密入口或参数弱点 |
| CKKS 精度泄漏 | 结果精度/`noise_budget` 反映密钥信息 |
| BFV 参数过小 | 直接格攻击或枚举噪声 |
| Paillier + 签名 | 同态明文恢复与签名伪造组合 |
| 固定随机数 `r` | 确定性加密，直接对比/字典 |

## 工具与脚本模板

**非法 g 求因子（需实测：是否暴露取决于 g 的阶）**

```python
import math
def factor_from_g(n, g):
    # 若 g 的阶含 n 的素因子，g^n-1 与 n 的 gcd 可能给出因子
    return math.gcd(pow(g, n, n * n) - 1, n)
```

**阈值组合（t 个分片，需实测）**

```python
# shares: [(x_i, c^{d_i} mod n^2)]；每个参与方输出部分解密 c^{d_i}
def lagrange_at_zero(xs, xi, mod):
    """L_i(0) = prod_{j!=i} (-x_j)/(x_i-x_j)，在给定模数下取模"""
    num = den = 1
    for xj in xs:
        if xj == xi:
            continue
        num = num * (-xj) % mod
        den = den * (xi - xj) % mod
    return num * pow(den, -1, mod) % mod

def combine(n2, shares):
    xs = [x for x, _ in shares]
    acc = 1
    for x, share in shares:
        acc = acc * pow(share, lagrange_at_zero(xs, x, n2), n2) % n2
    return acc              # 得到 c^lambda；随后 L(acc)*mu mod n 解密
```

注意：不同题目的分片指数域可能是 `mod n` 而不是 `mod n²`，组合前先确认方案约定，并用已知明文自测；若组合结果解密失败，多半是系数模数或分片编号（`x_i` 是否从 0 开始）不一致。

**CKKS/BFV 噪声粗估**：`log2(noise_budget) ≈ log2(q) - log2(scale) - 常数`；乘法后噪声约乘 `t·n`（BFV），可用它判断题目参数是否故意给到临界。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| `L(x)` 不整除 | 解密结果乱 | `x≡1 mod n` 才成立；检查是否用错 `n` |
| `λ` 与 `φ` 混用 | 私钥算错 | `λ=lcm(p-1,q-1)`，`φ=(p-1)(q-1)` |
| `μ` 不存在 | `gcd≠1` | `g` 非法或参数特殊，先查 `gcd(L(g^λ),n)` |
| `r` 与 `n` 不互素 | 加密/解密异常 | 采样后检查 `gcd(r,n)==1` |
| 密文越界 | 同态结果错 | 全程 `mod n²`，别在 `mod n` 里算 |
| 负数/回绕 | 明文巨大无意义 | 结果在 `[0,n)`，负数即 `n-x` |
| 减法写成加法 | 偏移错 | `E(-m)` 或密文求逆元 |
| 阈值插值系数错 | 组合失败 | 用 `(0 - x_j)/(x_i - x_j)` 的乘积 |

**如何确认假设**

1. `priv.decrypt(pub.encrypt(x)) == x` 对若干 `x` 成立（含负数与 `x≥n` 的回绕）。
2. 同态恒等式 `D(E(a)E(b)) = a+b`、`D(E(a)^k) = ka` 成立，且重随机化不改变明文。
3. oracle 恢复出的 flag 与题目格式一致；若题目给校验接口，用其复核。

## 进阶方向

- DCR 假设与 Paillier 的 CCA 安全性：为什么必须"重随机化 + 完整性校验"才能抗选择密文。
- 近似数 FHE 的安全性：Li-Micciancio 攻击说明"解密结果可见"会破坏 IND-CPA，需 `IND-CPA^D` 类新定义。
- 阈值/FHE 的组合协议：拍卖、隐私集合求交、联邦学习推理中的 oracle 设计缺陷。
- 噪声洪泛与参数选择：`q`、`t`、`σ` 的权衡，SEAL 参数表与实践建议。
- 后量子 Paillier 替代（基于 LWE 的加法同态），以及 CTF 中的玩具参数攻击。

## 参考来源

- [Paillier (EUROCRYPT '99): Public-Key Cryptosystems Based on Composite Degree Residuosity Classes](https://link.springer.com/chapter/10.1007/3-540-48910-X_16) — 访问于 2026-11-29
- [python-paillier 文档（API 与安全注意事项）](https://python-paillier.readthedocs.io/en/develop/) — 访问于 2026-11-29
- [Homomorphic Encryption Security Standard v1.1](https://homomorphicencryption.org/standard/) — 访问于 2026-11-29
- [Fan & Vercauteren: Somewhat Practical Fully Homomorphic Encryption (BFV, eprint 2012/144)](https://eprint.iacr.org/2012/144) — 访问于 2026-11-29
- [Cheon et al.: Homomorphic Encryption for Arithmetic of Approximate Numbers (CKKS, eprint 2016/421)](https://eprint.iacr.org/2016/421) — 访问于 2026-11-29
- [Li & Micciancio: On the Security of HE on Approximate Numbers (eprint 2020/1533)](https://eprint.iacr.org/2020/1533) — 访问于 2026-11-29
