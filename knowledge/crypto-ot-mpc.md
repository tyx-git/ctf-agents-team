---
title: "CTF Crypto - 不经意传输与恶意安全 MPC"
categories: ["crypto"]
topics:
  - "RSA 与 DDH 两类 1-out-of-2 OT 构造"
  - "OT 扩展：IKNP、KOS 与 Silent OT"
  - "半诚实与恶意安全模型的差距"
  - "cut-and-choose 与一致性检查"
  - "PSI/OPRF 与协议重放缺陷"
signals:
  - "交互消息为 (N, e) 后跟两个大整数，再跟两条等长密文"
  - "协议里出现 S = yG + cH、PK0·PK1 = h 形式的群元素校验"
  - "服务端选项字段只有 0/1，且返回一条而非两条明文"
  - "日志出现 OT extension / base OT / seed / matrix transpose 等字样"
  - "同一会话被重复初始化，或 base OT 的 seed 复用"
  - "PSI 结果只返回交集大小，但服务端对元素顺序敏感"
  - "消息长度不等长且未 padding，密文长度直接泄露明文长度"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---
# CTF Crypto - 不经意传输与恶意安全 MPC

> **适用版本**：RSA-OT（Bellare–Micali/EGL 风格）与 Naor–Pinkas 2001 无版本边界；Chou–Orlandi 2015；IKNP 2003 / KOS15 / SoftSpokenOT；libOTe v1.x、emp-ot、MP-SPDZ v0.3.x；RSA 参数以 2048 位、e=65537 为默认，e=3 是 CTF 高频异常
> **最后更新**：2026-12-13
> **覆盖**：1-out-of-2 OT 的两类构造、OT 扩展与 base OT、半诚实/恶意安全差距、cut-and-choose、PSI 与 OPRF、协议重放与消息顺序缺陷
> **参考**：Naor–Pinkas 2001、Chou–Orlandi 2015、IKNP 2003、KOS 2015、libOTe、MP-SPDZ、RFC 8017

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

OT 题在 CTF 里极少以 "oblivious transfer" 命名，更多是"二选一取数""隐私求交""安全比较"这类业务包装。真正的判据在于**消息拓扑**：发送方持有两个值、接收方只应得到一个，且双方的输入互相不可见。

1. 看到服务端先发 `(N, e)`、收到一个整数 `v` 后回两条等长大整数 → RSA-OT，攻击面在 `v` 的构造与 `x0/x1` 是否随机。
2. 看到客户端发 `g^x`、`h/g^x` 两个群元素，服务端回两组 `(g^r, m·PK^r)` → Naor–Pinkas OT，攻击面在服务端是否校验 `PK0·PK1 == h`。
3. 看到 `S = yG + cH` 且 `H` 由 CRS 给出 → Chou–Orlandi 风格，攻击面在 `log_G H` 是否泄漏、`c` 是否只有 0/1。
4. 看到 `seed`、`base OT`、`extend`、`transpose` 关键字 → OT 扩展，攻击面在 base OT 的 malicious 安全与 seed 复用。
5. 看到"取交集大小"且返回一个整数 → PSI，攻击面在哈希域、元素编码与大小侧信道。
6. 看到 `cut-and-choose`、`commit`、`open`、`check` 阶段 → 恶意安全 MPC，攻击面在检查集与执行集的比例、以及检查是否覆盖全部份额。
7. 看到两边各发一半 `k_i`、最后 `xor` 或 `add` 得结果 → 秘密分享型 MPC，攻击面在 `k_i` 的重用与顺序错位。
8. 看到 `m0/m1` 长度不等但密文等长 → 发送方做了固定长度 padding，攻击面在 padding 的边界字节。
9. 看到同一 `(N, e, x0, x1)` 在两次连接中完全相同 → 一次性密钥被复用，第二次可解出另一条消息。
10. 看到服务端把"选择"编码成 `b ∈ {0,1}` 并直接索引数组 → 索引越界或负索引，直接读到两条。

### 看到 X → 下一步做什么

| 观测 | 下一步动作 | 理由 |
| --- | --- | --- |
| `e = 3` 且 `x_i` 很小 | 对 `v - x_i` 开三次方 | 小消息无填充 |
| `x0 == x1` | 直接对两分支各求一次 | 两分支可解 |
| 服务端无 `PK0·PK1` 校验 | 造 `PK0 = PK1` 尝试双解 | NP 的核心检查缺失 |
| `H` 的离散对数出现在源码 | 用已知 `k` 平移 `S` 解另一支 | CO15 的 CRS 泄漏 |
| base OT 的 seed 固定 | 重放扩展矩阵，恢复对方选择位 | 扩展 OT 的种子即密钥 |
| PSI 返回交集大小 | 用单元素查询做二分 | 大小侧信道 |
| 密文长度随明文变化 | 先做长度指纹 | 未 padding |

### 补测清单（按序执行，命中即止）

1. 用同一个选择位连发两次，比较服务端返回是否完全一致（一致即确定性，可离线爆破）。
2. 把选择位改成 `2`、`-1`、`0x100`，看是否越界读到数组外。
3. 检查 `N` 的位数与 `e`：`N < 512` 位、`e = 3`、`e = 1` 都是红旗。
4. 抓包比对两次会话的 `v`/`S`/`PK`，确认是否每次新鲜。
5. 对返回的两条密文做 `xor`/`sub`，看是否共享同一随机数。
6. 把发送方的两条消息互换后重放，观察接收方是否察觉（不察觉即缺绑定）。

## 核心知识点

### 2.1 OT 的定义与安全模型

- **1-out-of-2 OT**：发送方输入 `(m0, m1)`，接收方输入 `c ∈ {0,1}`，输出 `m_c`。正确性要求 `m_c` 正确；隐私要求发送方不知道 `c`、接收方不知道 `m_{1-c}`。
- 半诚实（semi-honest）模型假设双方按协议执行但会记录 transcript；恶意（malicious）模型允许任意偏离，必须加**一致性检查**或 cut-and-choose。
- OT 是 MPC 的"原子操作"：任何两方计算都可由 OT + 对称加密完成（Yao 的 GMW 编译）。
- **OT 与公钥加密同构**：任何能实现"二选一解密"的 PKE 都能改造成 OT，所以 OT 的漏洞往往就是 PKE 的漏洞。
- **一次性**：每次 OT 必须使用新鲜随机数。CTF 中最常见的失分点是"重放同一会话求解另一条消息"。
- **模拟器视角**：安全定义要求存在模拟器只凭自己的输入与输出就能生成对方视角。检查实现时，凡是不在模拟器里的信息（如另一条消息的哈希）都是泄漏。
- **接收方隐私**是弱隐私（sender 不知道 c），**发送方隐私**是强隐私（receiver 不知道另一条）。很多题只保证前者。
- 组合使用时 OT 的输出必须被**绑定到会话**（session id、counter），否则可跨会话拼接。
- 1-out-of-n OT 通常由 `log n` 次 1-out-of-2 拼成，或直接用 Naor–Pinkas 的多项式插值版本。

### 2.2 RSA OT（Bellare–Micali / EGL）

发送方 Alice 持 `(m0, m1)`，接收方 Bob 持 `c`：

1. Alice 生成 RSA 密钥 `(N, e, d)`，公开 `(N, e)` 与两个随机数 `x0, x1 ∈ Z_N^*`。
2. Bob 取随机 `k`，计算 `v = (x_c + k^e) mod N`，发送 `v`。
3. Alice 对 `i ∈ {0,1}` 计算 `k_i = (v - x_i)^d mod N`，发送 `(m0 + k0, m1 + k1)`。
4. Bob 用 `k` 从第 `c` 条中减去，得到 `m_c`；另一条里的 `k_{1-c}` 不是 `e` 次幂的根，Bob 无从还原。

安全性的全部依据是：`v - x_{1-c}` 在 `Z_N^*` 中**不是** `e` 次剩余的概率极高。一旦这个前提被破坏，两条消息同时泄漏。

- 若 `x0 == x1`，则 `k0 == k1`，Bob 直接用同一个 `k` 解两条。
- 若 `e = 3` 且 `x_i` 很小、`k` 也很小，则 `v - x_i` 是小立方数，直接开方。
- 若 Alice 复用 `(x0, x1)`（跨会话不换），Bob 第二次可以构造 `v` 让两支都成立。
- 若 `N` 可分解（小 `N`、共享素数），Bob 直接算 `d`。
- 若 `m_i` 未 padding 且 `m_i + k_i` 已知，可利用 `m_i` 的低熵做格攻击或直接猜。

```python
# RSA-OT 的经典失效：x0 == x1 时两条消息同时泄漏
N, e, d = 3233, 17, 2753    # 玩具参数；真实题给 2048 位且 d 未知
x0 = x1 = 1234
k = 42
v = (x0 + pow(k, e, N)) % N
k0 = pow((v - x0) % N, d, N)          # 与 k1 完全相同
assert k0 == pow((v - x1) % N, d, N) == k
print("v =", v, "x0 == x1 -> 两支同解，第二条消息也泄漏")
```

- 实践中先用 `e` 与 `N` 的大小做红旗判断，再检查 `x0/x1` 是否在题面里被固定。
- 若题面给了 `d` 或 `p, q`，则整题退化为"已知私钥解两条"，无需构造。
- 若 `e` 与 `φ(N)` 不互素（`gcd(e, φ) > 1`），开根有多个解，可枚举。

### 2.3 DDH 与 Naor–Pinkas / Chou–Orlandi

**Naor–Pinkas（2001）**：公开 `(g, h = g^a)`，`a` 未知。

- 接收方选 `x`，发 `PK_c = g^x`、`PK_{1-c} = h / g^x`。
- 发送方对 `i ∈ {0,1}` 取随机 `r_i`，回 `(g^{r_i}, m_i · PK_i^{r_i})`。
- 接收方用 `x` 解第 `c` 组：`m_c = C_c / (g^{r_c})^x`。
- **关键检查**：发送方必须验证 `PK_0 · PK_1 == h` 且 `PK_0 != PK_1`。缺失时，恶意接收方可令 `PK_0 = PK_1`（此时 `h = PK^2`，需要 `h` 是二次剩余且接收方知道 `PK` 的离散对数关系），或构造使两条密文同键的退化实例。
- 若 `g` 的阶不素（DH 群用小素数或 `p-1` 光滑），DDH 假设失效，可直接判定 `PK` 的指数。

**Chou–Orlandi（2015）**：用一个 CRS 元素 `H`（`log_G H` 未知）把接收方的选择"扭曲"进群元素。

- 接收方发 `S = yG + cH`。当 `c=0` 时 `S` 与 `G` 同分布；`c=1` 时 `S` 落在陪集 `yG + H` 上。
- 发送方用 `S` 派生两条消息的掩码，接收方只能解出与 `c` 对应的那条，因为另一条需要 `log_G H`。
- 攻击面一：`H = kG` 且 `k` 泄漏（源码硬编码、`H` 由小整数生成）时，接收方可解两条。
- 攻击面二：`c` 只允许 0/1，若实现用 `S = yG + c*H` 且 `c` 可传任意整数，则 `c=2` 会落到另一个陪集，可能触发未定义行为。
- 攻击面三：`y` 复用（同一 `y` 跨会话）时，`S1 - S2 = (c1-c2)H`，直接暴露 `c` 的差分。

```python
# CO15 的 CRS 泄漏：已知 H = k*G 后可解两条
from sage.all import *

q = 2**255 - 19
E = EllipticCurve(GF(q), [0, 486662, 0, 1, 0])
G = E.gens()[0]
k = 12345
H = k * G
y, c = 999, 1
S = y * G + c * H
# 已知 k，则另一支的掩码也能算出：S - H = yG + (c-1)H
print((S - H) == y * G)   # c=1 时成立，等价于知道 c
```

### 2.4 OT 扩展：IKNP → KOS → Silent OT

base OT 的代价是公钥操作，扩展 OT 用少量 base OT + 对称原语生成海量 OT。

- **IKNP 2003**：`κ` 次 base OT 生成 `κ × m` 的种子矩阵，接收方位向量 `r`，通过列异或把选择位编码进矩阵；发送方拿到 `q_i = t_i ⊕ (r_i · s)`。
- **安全性**：半诚实下成立；恶意接收方可通过相关一致性攻击（correlated OT）破坏，需要 KOS15 的**相关性检查**。
- **KOS15**：在 IKNP 基础上加 `χ` 扩展的一致性校验，用随机线性组合验证 `q` 与 `t` 的关系，把恶意安全代价降到约 1.5×。
- **SoftSpokenOT / Silent OT**：用伪随机生成器替代部分 base OT，通信量降到常数级，但依赖 LPN 假设与更复杂的参数。
- **CTF 常见坑**：base OT 的 seed 被打印/复用 → 整个扩展矩阵可重算，接收方选择位全暴露。
- **矩阵转置**：实现里对 `κ × m` 矩阵做 `transpose` 时，若 `m` 不是 `κ` 的倍数，padding 列会泄漏真实长度。
- **相关性检查**：若校验用的随机系数可预测（固定 seed），恶意方可以构造通过检查的 `q`。

### 2.5 恶意安全：cut-and-choose 与一致性

半诚实安全的协议在恶意方手里几乎必然崩，因为恶意方可以：
- 发送格式合法但语义错误的值（如 `PK` 不在群里、`v` 不是合法密文）；
- 在 cut-and-choose 中让"被检查的电路"正确、"被执行的电路"错误；
- 选择性中止（selective abort）以泄漏一位信息。

标准修补：

1. **输入一致性检查**：发送前用承诺绑定输入，`commit` 后再 `open`，且承诺要绑定会话。
2. **cut-and-choose**：生成 `s` 份电路/份额，随机选 `s/2` 份公开检查，其余执行。检查集必须由**对方**的随机数决定，不能自选。
3. **份额一致性**：同一输入的份额在所有电路中必须相同，否则可混合攻击（mix-and-match）。
4. **输出校验**：接收方对输出做 MAC 或哈希校验，防止发送方在最后一步翻转结果。
5. **选择性中止防护**：比较类协议要用"先承诺后揭示"的两轮结构，避免一方看完对方输出再决定是否中止。

| 方案 | 假设 | 通信复杂度 | 恶意安全 | 典型实现 |
| --- | --- | --- | --- | --- |
| RSA-OT | RSA/DDH | `O(1)` 公钥操作 | 需额外校验 | 教学、老题 |
| Naor–Pinkas | DDH | `O(1)` 群元素 | 需 `PK0·PK1` 检查 | 多数库的 base OT |
| Chou–Orlandi | DDH + RO | `O(1)` | 需 CRS 与域分离 | emp-ot |
| IKNP | 相关 OT | `O(κ)` | 否（半诚实） | 老版本扩展 |
| KOS15 | 相关 OT + RO | `O(κ)` + 校验 | 是 | libOTe 默认 |
| Silent OT | LPN + RO | `O(1)` amortized | 是（带参数） | libOTe `SilentOT` |

### 2.6 PSI、OPRF 与重放

- **PSI（隐私求交）**：双方各持集合，只输出交集。常见构造是 OPRF：接收方对每个元素算 `H(x)^k`，发送方用同一 `k` 处理自己的集合，比对哈希。
- **OPRF 的坑**：若 `k` 固定且服务端允许任意查询，攻击者可以离线暴力枚举小空间（手机号、身份证号），PSI 退化为哈希表。
- **大小侧信道**：只返回交集大小时，攻击者用单元素集合做二分，`log|S|` 次查询即可还原整个集合。
- **元素编码**：`str(x)` 与 `int(x)` 编码不同会导致交集漏判；若服务端做归一化（`strip()`、`lower()`），可利用归一化差异做碰撞。
- **重放**：PSI 的请求若不绑定 nonce，攻击者可重放旧请求得到旧结果，或拼接两次部分结果。
- **MPC 的轮次绑定**：多方协议中每条消息必须带 `(session_id, round, sender_id)`，缺失时可将 A 的消息转发给 B 做反射攻击。
- **承诺顺序**：`commit` 必须在收到对方承诺之后才 `open`，否则最后一方可以挑值。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（OT 定义与 RSA、Naor–Pinkas、CO15 构造是否仍成立）｜L2 实现/库层（libOTe、emp-ot、MP-SPDZ 的类与参数）｜L3 工具/环境层（Python 大整数、`pow(x,-1,n)`、编译器）｜L4 题型/出题层（包装成「二选一取数」「隐私求交」还是直接给 OT 实现）；L1 的数学几乎不动，失效集中在「真实库早就不这么写了」。
- **L1｜RSA-OT 依赖的「非 e 次剩余」前提**：仍然成立。Bellare–Micali/EGL 的安全性全压在 `v − x_{1−c}` 不是 e 次剩余上，`x0 == x1`、`e = 3` 配小消息、跨会话复用 `(x0,x1)` 三个破法都还成立；真实实现按 RFC 8017 走 OAEP，不给裸 RSA，所以这条只在自实现题里有效。
- **L1｜Naor–Pinkas 缺 `PK0·PK1 == h` 校验**：仍然成立。缺这条校验时恶意接收方可令 `PK0 = PK1` 拿到两条明文，这是 2001 年论文里的经典检查，至今仍是实现审计第一判据；判据是发送端代码里有没有这行群元素乘法比对，而不是看协议叫什么名字。
- **L1｜Chou–Orlandi 的 CRS 元素 `H` 与陪集**：条件可用。CO15 仍是 libOTe 里 base OT 的主力，真实库用随机 oracle 生成 `H`、`log_G H` 不可知；只有题面把 `H = kG` 的 `k` 硬编码进源码、或 `S = yG + cH` 允许 `c` 取任意整数时，本文 Step 2 与 Step 3 的路线才成立。
- **L1｜cut-and-choose 的检查集必须由对方随机决定**：仍然成立。检查集自选、检查不覆盖全部份额、同一输入的份额不一致这三类错误在 2023 年后的恶意安全题里仍是最常见缺口；判据是 `commit`/`open` 的随机数由谁采样，而不是生成了几份电路。
- **L2｜libOTe 1.x 的协议分层**：窗口收窄。libOTe 1.x 把 IKNP、KOS、SoftSpokenOT、SilentOT 拆成独立的 protocol 类，构造参数里 `malicious` 从布尔变成模板参数，2020 年前后的示例代码直接编不过；题目贴老代码时按实际头文件改，别照抄 `IKNP<...>` 的模板实参。
- **L2｜Silent OT / SoftSpokenOT 的常数通信路线**：条件可用。Silent OT（2020）与 SoftSpokenOT（2022）把 base OT 次数压到常数级，是今天恶意安全 OT 扩展的默认参考，但依赖 LPN 参数选择，CTF 题几乎不实现；看到 `silent` 或 `subfield` 字样才值得去查参数。
- **L2｜MP-SPDZ 0.3 系列与 emp-ot**：窗口收窄。MP-SPDZ 0.3 系列仍在维护，但恶意安全模式要用命令行协议开关指定，0.2 时代的脚本参数对不上；emp-ot 长期停在 2020 年前后的接口，新版 GCC 与 Clang 下多半要自己打补丁，具体以各自 release note 为准。
- **L3｜Python 3.8+ 的 `pow(x, -1, n)`**：仍然成立。模逆内建后，RSA-OT 里构造 `v`、去盲、求 `k_i` 都不必再写扩展欧几里得；3.13 行为未变，`pow(x, -1, n)` 在 `gcd(x,n)!=1` 时抛 `ValueError`，正好可以用来判 `x0` 是否合法。
- **L3｜RSA 默认参数（2048 位、e=65537）**：窗口收窄。RFC 8017 仍允许 `e = 3`，但真实服务从 2023 年起普遍要求 3072 位以上并禁用小指数，CTF 里 `e = 3` 反而成了高频红旗；做题时先看 `N` 位数与 `e`，两者都异常就直接走开三次方，别去跑通用分解。
- **L4｜题型：把 OT 包成业务接口**：仍然成立。2023 年后 OT 题很少自称 oblivious transfer，更多写成「二选一取数」「隐私求交返回交集大小」「安全比较返回大小关系」，本文消息拓扑判据（发送方持两值、接收方只该得一个）仍是唯一可靠的识别方式。
- **验证**：先用 `grep -nE "PK0|PK_0|blind|evaluated" chal.py` 确认走的是 NP、CO15 还是 RSA-OT，再手工算一遍 `pow(pow(r, e, N) * m % N, d, N) == m` 验证盲化去盲互逆；最后连发两次同一选择位，返回完全一致即说明缺新鲜随机数，本文 Step 1 的重放路线成立。

## 攻击链与解题流程

### Step 1：判定 OT 家族与消息拓扑

**目的**：确认是 RSA 型、DDH 型还是扩展 OT，决定后续所有攻击的坐标系。
**命令**：
```bash
python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 1337), 3)
print(s.recv(4096)[:200])          # 首包：N,e 还是 g,h
s.sendall(b"0\n")
print(s.recv(4096)[:200])          # 次包：一条还是两条
PY
```
**失败分支**：首包是二进制时改用 `scapy` 抓包并 `hexdump -C`；若协议是 JSON/HTTP，直接 `curl -v` 看字段名（`pk0`、`c`、`msg`）。仍无法判定就在本地跑一次已知实现（emp-ot 的 `ot_send/ot_recv`）对比字节模式。

### Step 2：提取参数并做红旗检查

**目的**：把 `N`、`e`、`g`、`h`、`H`、`x_i`、`y` 全部落成整数，逐项看是否有小值/复用。
**命令**：
```bash
python3 -c "
from math import gcd
N=0x00c1e2...; e=3
print('bits', N.bit_length(), 'e', e, 'gcd(e,N)', gcd(e,N))
print('trial-div up to 1e6:', [p for p in range(2,1000000) if N%p==0][:3])"
```
**失败分支**：`N` 太大无法试除时，查 `N` 是否在 factor-db（`factordb.com` 的离线镜像不联网不可用，改查题面是否给了 `p`/`q` 的线索）。DDH 型则检查群的阶：`factor(ord(G))`，若有小因子立即转小群攻击。

### Step 3：构造"双解"输入

**目的**：让两条消息同时可解，这是 OT 题的核心目标。
**命令**：
```python
# RSA-OT：令 v 使 v - x0 与 v - x1 同时是 e 次剩余
# 当 x0 == x1 时取 v = x0 + w^e 即可；否则需要 x0 - x1 是 e 次剩余
from sage.all import GF, discrete_log
N, e, x0, x1 = 3233, 3, 5, 8
w = 7
v = (x0 + pow(w, e, N)) % N
print("v-x0 =", (v-x0) % N, " v-x1 =", (v-x1) % N)  # 后者一般不是 e 次剩余
```
**失败分支**：`x0 != x1` 且差值不是 `e` 次剩余时，双解不可行，改走"重放"路线：记录第一次会话的 `(v, c0)`，在同一 `(N, e, x0, x1)` 下用另一个 `c` 再跑一次，若服务端复用参数即可得另一条。两条都不通则转向分解 `N`（若 `N` 小或共享素数）。

### Step 4：恢复另一条消息并验证

**目的**：确认拿到的确实是 `m_{1-c}` 而不是随机噪声（OT 的"垃圾分支"会给随机值）。
**命令**：
```bash
python3 solve.py --mode dual --host 127.0.0.1 --port 1337 | tee ot.log
strings ot.log | grep -E "flag\{|CTF\{" 
```
**失败分支**：解出的值看起来是随机数，说明双解失败（`k_{1-c}` 不是合法根）。此时用**已知明文校验**：若 `m_0` 已知（如题面给了样例），把 `m0 + k0` 反推 `k0`，再检查 `k0^e mod N == v - x0`；相等才说明分支合法，否则换攻击面。

### Step 5：固化利用并处理会话隔离

**目的**：把攻击写成一次会话内完成的可重放脚本，避免服务端每连接换参数。
**命令**：
```bash
for i in 1 2 3; do python3 solve.py --host 127.0.0.1 --port 1337; done | grep -o "flag{[^}]*}"
```
**失败分支**：多连接下参数变化导致失败，改为在**单连接**内完成"取第一条 → 关闭 → 重连前先缓存参数"的顺序；若服务端强制一次连接只能取一条，则利用 `c` 的越界值（`2`、`-1`）在单次请求内读两条。

## 常见变体与绕过

- **e=3 无填充**：`v - x_i` 是小立方数；判据是 `integer_nthroot(v-x_i, 3)` 返回整数且立方回代相等。
- **x0 == x1 复用**：两支同解；判据是两次 `k_i` 相同，或 `(m0+k0)-(m1+k1) == m0-m1`。
- **Naor–Pinkas 缺 `PK0·PK1` 校验**：接收方可构造退化公钥；判据是服务端接受 `PK0 == PK1`。
- **CO15 的 H 泄漏**：`H = kG` 的 `k` 在源码里；判据是 `H` 的坐标能用 `k*G` 复现。
- **base OT seed 复用**：扩展矩阵可重算；判据是两次会话的 `seed` 字段相同。
- **PSI 大小侧信道**：只回交集大小；判据是查询单元素时返回 0/1 且耗时稳定。
- **索引越界**：`c` 未做范围检查；判据是 `c=2` 返回非错误页。
- **密文共享随机数**：两条密文 `xor` 后呈明文差分；判据是 `C0 ⊕ C1 == m0 ⊕ m1`。
- **承诺未绑定会话**：跨会话重放 `open`；判据是旧 `open` 在新 `session_id` 下仍被接受。
- **cut-and-choose 检查集自选**：检查永远通过；判据是连续多次提交同一电路都不被抽中。

## 工具与脚本模板

| 工具 / 命令 | 用途与关键参数 |
| --- | --- |
| `libOTe`（C++） | `ObliviousTransfer/` 下 `KosOtExtReceiver`，对照恶意安全实现 |
| `emp-ot`（C++） | `emp::OTNP`、`emp::ChouOrlandi`，base OT 的参考实现 |
| `MP-SPDZ` | `./compile.py -F 64` 编译 MPC 电路，观察 OT 轮次 |
| `OpenMined/PSI` | PSI 服务端，测大小侧信道 |
| `scapy` | `sniff(filter="tcp port 1337")` 抓帧，做 transcript 对比 |
| `tcpdump -X` | 十六进制转储，确认字段边界 |
| `pwntools` | `remote()` + `recvuntil()`，写交互 exp |
| `sage -python` | 群阶分解、`discrete_log`、二次剩余判定 |
| `sympy.ntheory.residue_ntheory` | `nthroot_mod` 批量求 e 次根 |
| `gmpy2` | `iroot` 快速开方，判断小立方数 |
| `openssl rsautl -raw` | 手工 RSA 运算，验证 `v - x_i` 的结构 |
| `cryptography`（Python） | `rsa.RSAPrivateNumbers` 复现密钥，验证 `d` 是否正确 |

```python
# 依赖: pip install pycryptodome gmpy2
# 判定并攻击 RSA-OT 的 e=3 无填充变体
from gmpy2 import iroot
from Crypto.Util.number import long_to_bytes

def attack_small_e(N, e, x0, x1, v, c0, c1, e_bits=3):
    for xi, ct in ((x0, c0), (x1, c1)):
        t = (v - xi) % N
        root, exact = iroot(t, e)
        if exact:
            m = (ct - int(root)) % N
            print("[+] branch xi=%d -> %r" % (xi, long_to_bytes(int(m))[-32:]))
        else:
            print("[-] xi=%d not an e-th residue" % xi)

# 示例：x0 == x1 时两支都能解
attack_small_e(3233, 3, 5, 5, 5 + 343, 1000, 2000)
```

- 脚本依赖 `gmpy2`（`iroot` 比 `sympy` 快一个量级），大数题先把 `N` 读成 `int` 再跑。
- 若 `e=65537`，`iroot` 不可行，改用"检查 `v-x_i` 是否与 `N` 共享因子"（`gcd`）或转向分解 `N`。
- 判定分支合法性的通用方法：`pow(k_i, e, N) == (v - x_i) % N`，相等才是有效根。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解出的"另一条消息"是乱码 | 该分支不是 `e` 次剩余，`k_i` 是垃圾 | 先用 `pow(k_i,e,N)` 校验根是否合法 |
| 两次连接结果不同 | 服务端每次换 `x0/x1` 或 `N` | 单连接内完成，或先固定参数再攻击 |
| `nthroot_mod` 报无解 | `v - x_i` 非剩余 | 换 `v` 的构造，或改攻 `N` 的分解 |
| Naor–Pinkas 双解失败 | `PK0·PK1 != h` 被服务端拒绝 | 先算 `h` 是否等于 `g^a`，确认 `a` 是否已知 |
| 越界索引被拦截 | 服务端做了范围检查 | 试 `-1`、`0x100`、`True`（Python 的 `bool` 是 `int`） |
| PSI 查询很慢 | 服务端对每个元素做 OPRF | 改批量查询，或只做单元素二分 |
| cut-and-choose 总被抽中检查 | 检查集由发送方自选 | 记录抽中率，低于 1/2 即说明可预测 |

- 验证：只有当 `pow(k_i, e, N) == (v - x_i) mod N` 且解出的 `m_i` 有语义（可打印/带格式），才算拿到真实分支。
- 验证：只有当同一 `(N, e, x0, x1)` 下两次不同 `c` 都能解出，才算命中参数复用。
- 验证：只有当 `PK0·PK1 == h` 且 `PK0 != PK1` 的检查确实缺失（服务端接受退化对），才算命中 NP 校验缺失。
- 验证：只有当 `H` 能被 `k*G` 复现且 `k` 来自题面，才算命中 CO15 的 CRS 泄漏。
- 验证：只有当 PSI 的 `log|S|` 次查询能稳定还原集合，才算大小侧信道成立。

## 进阶方向

1. 用 libOTe 跑 KOS15 与 Silent OT，测量 `2^20` 次 OT 的通信量与 CPU 时间，验证"扩展比 base 便宜两个量级"。
2. 构造一个缺失 `PK0·PK1` 检查的 Naor–Pinkas 变体，量化接收方能多拿多少比特。
3. 复现 KOS15 的相关性检查，尝试用固定 seed 让检查通过，理解 `χ` 扩展的必要性。
4. 实现一个 PSI 的大小侧信道攻击，测量查询次数与集合大小的关系。
5. 研究 cut-and-choose 中"检查集比例"与恶意方成功概率的公式，验证 `s/2` 是最优。
6. 把 OT 与 Yao 混淆电路串起来，观察 OT 输入的一致性检查如何影响整体安全。
7. 对比不同库对 `c` 越界的处理（抛异常、返回 0、返回两条），整理跨实现差异。

## 参考来源

- Naor, Pinkas, "Efficient Oblivious Transfer Protocols", SODA 2001（访问于 2026-12-13）
- Chou, Orlandi, "The Simplest Protocol for Oblivious Transfer", LATINCRYPT 2015：https://eprint.iacr.org/2015/267 （访问于 2026-12-13）
- Ishai, Kilian, Nissim, Petrank, "Extending Oblivious Transfers Efficiently", CRYPTO 2003 （访问于 2026-12-13）
- Keller, Orsini, Scholl, "Actively Secure OT Extension with Optimal Overhead", CRYPTO 2015（访问于 2026-12-13）
- libOTe 仓库：https://github.com/osu-crypto/libOTe （访问于 2026-12-13）
- emp-toolkit（含 emp-ot）：https://github.com/emp-toolkit/emp-ot （访问于 2026-12-13）
- MP-SPDZ 仓库：https://github.com/MP-SPDZ/MP-SPDZ （访问于 2026-12-13）
- RFC 8017（RSA 的 PKCS#1 v2.2，含 OAEP/PSS 与填充规则）：https://www.rfc-editor.org/rfc/rfc8017.html （访问于 2026-12-13）
- OpenMined PSI 实现：https://github.com/OpenMined/PSI （访问于 2026-12-13）
