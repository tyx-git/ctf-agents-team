---
title: CTF Crypto - 椭圆曲线进阶攻击
categories:
  - crypto
topics:
  - 异常曲线
  - 奇异曲线
  - 无效曲线
  - 配对
  - ECDSA 偏置 nonce
  - Ed25519
signals:
  - EllipticCurve
  - ECDH
  - ECDSA
  - 曲线参数
  - 小阶点
load_when: 题目给椭圆曲线参数/ECDH/ECDSA，基础离散对数不可行时使用。
---

# CTF Crypto - 椭圆曲线进阶攻击

> **适用版本**: 短 Weierstrass、Montgomery、Edwards 曲线；ECDSA/ECDH/EdDSA
> **最后更新**: 2026-11-29
> **覆盖**: 异常曲线 Smart 攻击、奇异曲线、无效曲线/小阶点、MOV/配对、Pohlig-Hellman、ECDSA 偏置 nonce 格攻击、Ed25519 小阶
> **参考**: crypto-ecc 基础篇、SageMath 文档、ECDSA 格攻击文献

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 给 `p, a, b, G, Q`，求私钥。
- `#E(Fp) == p`（异常曲线）。
- 判别式 `4a^3+27b^2 == 0`（奇异）。
- ECDH 服务不校验点是否在曲线上。
- ECDSA 签名 nonce 有偏/部分已知。

### 5 分钟检查清单

```python
E = EllipticCurve(GF(p), [a, b])
print(E.discriminant(), E.order(), p)
print(E.is_singular())
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `E.order() == p` | Smart 攻击 |
| 判别式为 0 | 奇异曲线（node/cusp） |
| 服务接受任意点 | 无效曲线攻击 |
| 阶光滑 | Pohlig-Hellman |
| 嵌入度小 | MOV/配对 |
| nonce 高位相同 | 格攻击 |

## 核心知识点

### 1. 异常曲线（#E = p）：Smart 攻击

利用 p-adic 提升到 `Q_p`，把 ECDLP 转成形式群上的加法：

```python
def smart_attack(P, Q, p):
    E = P.curve()
    Eqp = EllipticCurve(Qp(p, 2), [ZZ(t) + randint(0, p)*p for t in E.a_invariants()])
    P_Qp = Eqp.lift_x(ZZ(P.xy()[0]))
    Q_Qp = Eqp.lift_x(ZZ(Q.xy()[0]))
    p_times_P = p * P_Qp
    p_times_Q = p * Q_Qp
    x_P, y_P = p_times_P.xy()
    x_Q, y_Q = p_times_Q.xy()
    phi_P = -(x_P / y_P)
    phi_Q = -(x_Q / y_Q)
    k = phi_Q / phi_P
    return ZZ(k) % p
```

适用：`#E(Fp) = p`（anomalous）。若 `#E = p ± 1` 等，先试 Pohlig-Hellman。

### 2. 奇异曲线

判别式 0 时曲线退化：

- **node**（有节点）：同构于 `Fp*` 或 `Fp* × Fp*`，DLP 转乘法群。
- **cusp**：同构于加法群 `Fp`，DLP 直接线性。

```python
# 判断节点/尖点并映射
# node: 用斜率参数 t，x = ...
```

Sage 中 `E.is_singular()` 只给布尔，需要手写映射。

### 3. 无效曲线攻击（ECDH）

服务用固定私钥 `d`，接受攻击者的点 `P'`（不在原曲线上）。若 `P'` 在一条阶有小因子的曲线上，共享密钥泄露 `d mod r`。

步骤：

1. 找 `b'` 使曲线 `y^2 = x^3 + ax + b'` 的阶含小因子 `r`。
2. 发点 `P'`（阶 r）。
3. 从响应/共享密钥恢复 `d mod r`。
4. CRT 合并多个 r。

防御：校验点在曲线上、`cofactor` 乘法、压缩点校验。

### 4. 小阶点与扭曲

- 曲线阶 `n = h * r`，h 大时用 small subgroup。
- 扭曲曲线（twist）上点不在原曲线，但共享 x 坐标；若实现只校验 x，可能落入弱曲线。

### 5. MOV 与配对

嵌入度 `k` 小（如 k ≤ 6）时，用 Tate/Weil 配对把 ECDLP 降到 `Fp^k` 的 DLP：

```python
k = E.embedding_degree()
if k <= 6:
    # 用 pairing 归约
```

`embedding_degree()` 大时不可行。

### 6. Pohlig-Hellman

阶光滑时分解为小素数阶子问题：

```python
n = E.order()
print(factor(n))
# 对每个小因子 r，求 Q_r = (n/r)Q, P_r = (n/r)P，解 d mod r
```

Sage 的 `discrete_log` 通常自动做；卡住时手动分步。

### 7. ECDSA 偏置 nonce（格）

签名 `s = k^-1 (h + r d)`。若 `k` 的高位已知/固定：

```text
k_i = k_known + e_i,  |e_i| < B
```

构造格（HNP）：

```python
# 已知 k 的高位，未知低位
# 用 LLL 求 d
```

工具：`fpylll`、`ecdsa-nonce-reuse` 脚本。nonce 完全重用则 `d = (s1*k - h1)/r1`。

### 8. Ed25519 / Curve25519

- Ed25519 用扭曲 Edwards 曲线，小阶点可导致密钥泄露（若未校验）。
- X25519 只处理 x 坐标，低阶点使共享密钥为 0。
- 检查 `point * 8 != identity`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Smart 攻击、奇异曲线同构、RFC 8032 的 Ed25519 验证规则）｜L2 实现/库层（SageMath 的 `Qp` 提升、fpylll 的 HNP 格、配对库）｜L3 工具/环境层（Sage 的安装形态与 `Qp` 精度、随机数源）｜L4 题型/出题层（自造 Weierstrass 题与标准曲线题的比例）；层越靠下，越容易被一次库升级或标准实现替代。
- **L1｜Smart 攻击的 p-adic 提升**：仍然成立。把异常曲线上的 ECDLP 化成形式群对数的推导没有版本依赖，SageMath 10.7（2025-08）的 `Qp(p, 2)` 仍能跑 1 节模板；要注意 `Qp` 在 9.2 之后默认 `type='capped-abs'`，精度给 2 可能不够，先用 `p*P` 的结果是否落在形式群里验证。
- **L1｜奇异曲线的 node/cusp 同构**：仍然成立。判别式为 0 时 node 同构于 `Fp*` 或 `Fp* × Fp*`、cusp 同构于加法群，这条代数结论不变；Sage 只给 `is_singular()` 布尔，映射仍要手写，2 节的留白不是文档缺失而是没有通用 API，题面给 `4a^3 + 27b^2 == 0` 就是在提示这条。
- **L1｜Ed25519 的小阶点**：窗口收窄。RFC 8032 的验证规则与 8 个小阶点的存在没变，但主流库（libsodium、OpenSSL 3.x）已拒绝小阶点或强制 cofactor 乘法；4 节"Ed25519 小阶"只在题目自写的验证器上成立，判据是先看它调的是库函数还是自己写的 `s*B == R + H(R,A,m)*A`。
- **L2｜SageMath 随机提升写法的边界**：条件可用。1 节模板里 `[ZZ(t) + randint(0,p)*p for t in E.a_invariants()]` 的写法在 10.7 上仍能跑，但 `a_invariants()` 对 Montgomery/Edwards 曲线返回的系数含义不同；换成短 Weierstrass 形式再提升，别直接套到 Edwards 上。
- **L2｜fpylll 与 ECDSA 偏置 nonce 的格**：仍然成立。HNP 的格在 3–8 组签名时维数很小，fpylll 0.6.x 与 Sage 的 `Matrix(QQ).LLL()` 都能秒解；真正卡人的是 `k` 的已知位要和签名公式对齐，错一位就解不出 `d`，这比格本身更容易出错。
- **L2｜配对库的选择**：条件可用。MOV 归约需要小嵌入度曲线，`E.embedding_degree()` 仍可用，但 Tate/Weil 配对要自己实现；py_ecc 只给 bn128/bls12_381 的固定配对，构造不出题面的自定义曲线，5 节"`k ≤ 6` 才可行"仍是硬门槛。
- **L3｜SageMath 10.x 的安装形态**：窗口收窄。官方发行以 conda、源码、Docker 为主，pip 侧是拆分的 `sagemath-standard`（10.7 在 PyPI 上有包但缺 optional 组件）；Windows 原生没有官方二进制、要 WSL 或 Docker，1 节的 `Qp` 模板在原生 Windows Python 里跑不起来。
- **L3｜ECDSA 随机数源的责任转移**：仍然成立但责任转移。OpenSSL 3.x 用 DRBG 生成 `k`，2020 年后服务端基本不再出现"随机数偏置"，剩下的 nonce 复用来自 VM 快照、fork 与容器克隆；题目若给"同一消息两次签名"，先算 `s1 - s2` 而不是上格。
- **L4｜从自造 Weierstrass 转向标准曲线**：仍然成立。2023 年后更多题直接给 Curve25519/Ed25519 参数并问"这里为什么能伪造"，考的是标准文档里的实现约束（cofactor、全零输出、低阶点）而不是自造曲线；本文 4 节与 7 节因此比 1 节更常被命中。
- **L4｜MOV/配对题的出题频率**：仅历史题。要构造嵌入度 `k ≤ 6` 的超奇异曲线并让 `p` 足够大，出题成本高，2023–2026 基本被"低熵 nonce + 格"和"小阶点"替代；遇到 `embedding_degree()` 很大就直接放弃配对，转 Pohlig-Hellman。
- **验证**：先 `sage -c "E=EllipticCurve(GF(p),[a,b]); print(E.discriminant(), E.order(), E.embedding_degree())"` 判定是异常、奇异还是小嵌入度，再用 1 节的 `Qp` 模板对已知 `P, Q` 跑一次 Smart 攻击并回代 `k*P == Q`；回代成立说明本文 L1/L2 路径仍可用，`Qp` 侧失败先调精度而不是换算法。

## 攻击链与解题流程

### Step 1：读参数

`p, a, b, G, Q`；判断曲线类型与阶。

### Step 2：算阶/判别式

```python
E.order(); E.discriminant(); factor(E.order())
```

### Step 3：选攻击

| 条件 | 攻击 |
| --- | --- |
| 阶 = p | Smart |
| 判别式 0 | 奇异曲线映射 |
| 阶光滑 | Pohlig-Hellman |
| 嵌入度小 | MOV |
| 服务不校验点 | 无效曲线 |
| nonce 偏置 | 格 |

### Step 4：实现

先用小参数验证，再打真实参数。

## 常见变体与绕过

- **`E.order()` 慢**：用 `E.set_order(n)`（已知 n）。
- **曲线定义在 `Zmod(n)` 非域**：先分解 n。
- **点压缩**：需 `lift_x` 恢复 y。
- **混合曲线**：Edwards ↔ Montgomery 转换。
- **nonce 只知部分位**：调格维度/权重。

## 工具与脚本模板

### Smart 攻击

```python
p = ...
E = EllipticCurve(GF(p), [a, b])
P, Q = E(Gx, Gy), E(Qx, Qy)
d = smart_attack(P, Q, p)
```

### 无效曲线

```python
# 找 b' 使 #E' 含小因子
for b2 in range(1, 100):
    E2 = EllipticCurve(GF(p), [a, b2])
    n = E2.order()
    if n % 2 == 0:
        P2 = E2.random_point() * (n // 2)
        # 发送 P2，恢复 d mod 2
```

### ECDSA nonce 重用

```python
d = (s1 * k - h1) * inverse_mod(r1, n) % n
```

### HNP 格（示意）

```python
M = Matrix(ZZ, [
    [n, 0, 0, 0],
    [0, n, 0, 0],
    [r1, r2, 1, 0],
    [s1, s2, 0, B],
])
B = M.LLL()
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 用 `GF(p)` 但 p 非素数 | 报错/错误结果 | 先分解/换域 |
| `lift_x` 选错 y | 结果错 | 两个 y 都试 |
| 阶算错 | 攻击失效 | 用 `set_order` 或 SEA |
| 忽略 cofactor | 小阶点无效 | 乘 cofactor |
| 格维度/权重错 | LLL 无解 | 调 B/加方程 |
| 点不在曲线 | Sage 报错 | 用 `E(x, y, check=False)` |

## 进阶方向

- 配对攻击实现（Tate/Weil）。
- 曲线同源（isogeny）密码。
- 侧信道 + ECDSA。
- 形式群与 p-adic 方法。

## 参考来源

- [SageMath 椭圆曲线文档](https://doc.sagemath.org/html/en/reference/curves/index.html) — 访问于 2026-11-29
- [MOV attack 背景](https://en.wikipedia.org/wiki/MOV_attack) — 访问于 2026-11-29
- [无效曲线攻击](https://www.iacr.org/archive/crypto2003/27210361/27210361.pdf) — 访问于 2026-11-29
- [ECDSA nonce 重用](https://github.com/tlsfuzzer/python-ecdsa) — 访问于 2026-11-29
- [Ed25519 小阶点](https://cr.yp.to/ecdh.html) — 访问于 2026-11-29
