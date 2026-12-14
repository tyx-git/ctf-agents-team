---
title: CTF Crypto - 故障注入与侧信道密码分析
categories: ["crypto"]
topics:
  - fault attack
  - RSA-CRT
  - differential fault analysis
  - timing attack
  - cache side channel
  - power analysis
  - masking
  - countermeasure
signals:
  - fault attack
  - RSA-CRT
  - Bellcore
  - DFA
  - timing attack
  - side-channel
  - glitch
  - power analysis
  - CPA
  - DPA
  - Flush+Reload
  - faulty signature
load_when: 题目给出错误签名、同一消息的多次测量时间、功耗/EM 轨迹或缓存访问序列，且实现细节（CRT、末轮、比较函数）暴露时加载。
---

# CTF Crypto - 故障注入与侧信道密码分析

> **适用版本**: SageMath 10.x / Python 3.11 / numpy / ChipWhisperer 5.x / phoenixAES
> **最后更新**: 2026-11-29
> **覆盖**: 故障模型、RSA-CRT Bellcore、RSA 签名故障、AES DFA、时序攻击、缓存侧信道、CPA/DPA、掩码与盲化
> **参考**: Boneh-DeMillo-Lipton 1997、Kocher 1996、Dusart 2003、Flush+Reload USENIX'14

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [故障模型分类](#故障模型分类)
  - [RSA-CRT 与 Bellcore](#rsa-crt-与-bellcore)
  - [RSA 签名故障与公钥恢复](#rsa-签名故障与公钥恢复)
  - [AES 差分故障分析](#aes-差分故障分析)
  - [时序攻击](#时序攻击)
  - [缓存侧信道](#缓存侧信道)
  - [功耗与 EM：CPA/DPA](#功耗与-emcpadpa)
  - [掩码与盲化](#掩码与盲化)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

五分钟内做完：

1. 分类输入：是**错误输出**（错签名/错密文）、**时间数据**、**功耗轨迹**，还是**缓存地址序列**。四类打法完全不同。
2. 对错误输出先做一次 `gcd`：`gcd(s - s', N)` 秒杀 CRT 故障，这是最高性价比的一步。
3. 看同一消息是否有“一正一错”：有 = Bellcore；只有错误 = 用 `s'^e - m`。
4. 看实现：CRT？最后一轮无防护？比较用 `memcmp`？查表 AES？任何一项都对应一条已知攻击。
5. 估数据量：时序至少要几十条同输入测量；CPA 要几百到几千条轨迹；DFA 只要 2–4 条错误密文。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 两条签名同消息、值不同 | CRT 单分支故障 | `gcd(s-s', N)` |
| 签名验签失败但格式正常 | 故障签名 | `gcd(s'^e-m, N)` |
| 密文只有 4 字节异常 | AES DFA | 逆 S 盒过滤 key |
| 响应时间随输入前缀变化 | memcmp / 提前返回 | 逐字节爆破 |
| trace 是浮点数组 | 功耗/EM | 对齐后 CPA |
| trace 是地址/时间戳 | 缓存 | 还原本地索引 |

## 核心知识点

### 故障模型分类

| 模型 | 表现 | 常见注入手段 |
|---|---|---|
| 单比特翻转 | 中间值偏 1 bit | 电压/时钟毛刺、激光 |
| 单字节随机化 | 一字节变未知值 | 电磁脉冲、Rowhammer |
| 指令跳过 | 整个分支不执行 | 时钟毛刺打在 `if` 上 |
| 整轮跳过 | 少算一轮 | 强毛刺、欠压 |
| 持久故障 | 之后所有输出都错 | 硬件退化、寄存器卡死 |

CTF 里这些通常被抽象成“给你若干错误输出，位置/轮次未知”。可解性取决于：能否定位故障位置（DFA 靠差分自洽性）、能否拿到正确参照（Bellcore 靠一正一错）。

### RSA-CRT 与 Bellcore

CRT 签名：`s_p = m^{d_p} mod p`、`s_q = m^{d_q} mod q`，再 CRT 合成 `s mod N`。

若 `s_p` 在计算中出错（单比特翻转最典型），合成后的 `s'` 满足：

```
s' ≡ s_p'  (mod p)   ← 错
s' ≡ s_q   (mod q)   ← 对
s'^e ≡ m   (mod q)   但  ≠ m (mod p)
```

于是 `p | (s'^e - m)` 而 `q ∤ (s'^e - m)`，得

```
p = gcd(s'^e - m, N)
```

有正确签名 `s` 时更直接：`p = gcd(s - s', N)`。拿到 `p` 后 `q = N/p`、`d = e^{-1} mod (p-1)(q-1)`，全盘皆输。

注意：故障若发生在 CRT 合成**之后**（`s` 直接翻转），上述关系不成立，此时 `gcd` 返回 1 或 `N`——这是判断故障位置最便宜的探针。

### RSA 签名故障与公钥恢复

只有错误签名、没有正确签名、也不知道消息时：

1. 用 `gcd(s'^e - m, N)`（需要消息 `m` 是已知/可猜的，比如 PKCS#1 v1.5 padding 的固定部分）。
2. 若 `m` 未知，枚举 `e` 个小候选、或利用 `m` 的填充结构（`\x00\x01\xff…`）做部分匹配。
3. 若一次故障影响了**多个**签名，可对多组 `(s_i', m_i)` 取 `gcd` 的交集；单次故障常常只泄一个因子。

变体：故障发生在 `d_p` 计算（如平方乘跳步）但签名值本身“看起来”正确——需要先用 `pow(s, e, N) == m` 验签，失败才认为有故障。

恢复私钥后仍要确认：`pow(pow(m, d, N), e, N) == m`，且 `d` 对应的 `p,q` 能整除 `N`。

### AES 差分故障分析

目标轮次：第 9 轮 MixColumns 输出、第 10 轮 SubBytes 之前（“最后一轮输入”）。单字节故障经 `ShiftRows + MixColumns` 扩散为密文中的**一整列 4 字节**差分。

流程：

1. 取一条正确密文 `C` 与若干条（通常 2–4 条）同明文、同故障位置的错误密文 `C*`。
2. 对受影响的 4 个字节，逐字节猜最后一轮子密钥 `k`，用 `S^{-1}(C_i ⊕ k) ⊕ S^{-1}(C_i* ⊕ k)` 应等于该列**逆 MixColumns 后**的单字节差分 `δ`。
3. 枚举 `δ ∈ [1,255]` 与 `k ∈ [0,255]`，若某 `(δ,k)` 让 4 个字节同时自洽，则 `k` 几乎唯一。
4. 对 4 组覆盖 16 字节的故障重复，拼出最后一轮密钥，再做 `InvKeyExpansion` 得主密钥。

关键不等式：单字节差分 `δ` 只影响 4 字节，所以过滤强度是 `(256×256)/256^4` 级别的，一两条轨迹就够。

`phoenixAES` 把上述搜索自动化（输入正确密文 + 若干错误密文，要求故障位置一致；它会自筛不一致的轨迹）。与它配套的 `JeanGrey` 负责密钥扩展回推。

### 时序攻击

**平方乘**：`d` 的每一位决定是否多做一次模乘，时间序列与汉明重量/操作数规模相关。Kocher 1996 的做法：对每个候选密钥前缀模拟运算序列，与实测时间做相关，取最大者——需要多条同输入或已知输入的测量。

**Montgomery ladder**：每步固定两次乘，时序在结构上恒定；但模约简、分支预测、缓存仍可能泄漏。

**memcmp / 提前返回**：比较 `flag` 与输入时逐字节短路，响应时间与“匹配前缀长度”单调相关。

```python
# 逐字节爆破（每字节取多轮取中位数，抗噪声）
best = bytearray()
for pos in range(32):
    ts = []
    for c in range(256):
        t = median(timeit(probe, best + bytes([c])) for _ in range(30))
        ts.append(t)
    best.append(argmax(ts))
```

**其他经典泄漏**：RSA 解密的 `d` 分支、DH 的模幂、压缩函数的分支、`==` 提前返回、异常路径长度、`sys.exit` 时机。

**统计要求**：单次差异常在微秒级，需要中位数/截尾均值、Welch t 检验、以及固定输入分布；跑 `n=1000` 次后仍无分离，说明实现做了常数时间处理或噪声压过信号。

### 缓存侧信道

**Flush+Reload**：攻击者与受害者共享同一物理页（如共享库），`clflush` 后计时重载该地址——命中快（<100 cycle），未命中慢（>200 cycle）。AES 的 T-table 每条 1KB，索引由 `S(plaintext⊕k)` 的高位决定，通过观察哪条 cache line 被访问，可把 key 字节的搜索空间从 256 降到 16 或 4。

**Prime+Probe**：无共享内存时，用 evict set 占满 LLC，受害者访问后探测哪个 set 变慢。跨核、跨 VM 可用，噪声更大。

**CTF 形态**：给一段地址序列或每次加密的 set 编号，反推 `key ⊕ plaintext` 的高位；或者给一个“预置数据”接口，直接读泄漏的偏移。

### 功耗与 EM：CPA/DPA

功耗模型：中间值的汉明重量 `HW(v)` 或汉明距离 `HD(v_prev, v_next)`。

**CPA**（相关功耗分析）：

1. 选一个中间值，如 AES 第一轮 `v = S(plain[i] ⊕ k)`。
2. 对每个 `k` 猜值，算 `HW(v)` 序列（长度 = 轨迹数）。
3. 与每条轨迹某个采样点（或全部点）求 Pearson 相关，取 `argmax`。

```python
import numpy as np
def cpa(traces, hw, key_guess_range=range(256)):
    traces = np.asarray(traces, dtype=float)      # (N, T)
    best = []
    for k in key_guess_range:
        model = np.array([hw[pt[i] ^ k] for pt in plaintexts])
        corr = np.corrcoef(model, traces.T)[0, 1:]  # 与所有采样点
        best.append(np.max(np.abs(corr)))
    return int(np.argmax(best))
```

**DPA**：用选择函数 `D` 把轨迹分两组，求均值差 `mean(D=1) - mean(D=0)`，峰值对应正确假设，计算量比 CPA 小、噪声容忍度略高。

**对齐**：轨迹抖动会让峰值抹平，先用互相关/最大峰对齐，再压缩成均值曲线。**去噪**：多次平均、带通滤波、只看 S 盒输出附近的窗口。

### 掩码与盲化

| 防护 | 原理 | 绕过 |
|---|---|---|
| 布尔掩码 `v ⊕ r` | 一阶 DPA 失效 | 二阶/高阶 CPA、组合函数 |
| 算术掩码 `v + r mod 2^n` | 抗 HW 模型 | 对齐误差、glitch |
| RSA 盲化 `m·r^e` | 时序/故障不可预测 | 只防被动，不防主动故障 |
| 标量随机化 `k+r·n` | ECC 时序 | 仍受缓存/功耗影响 |
| 双算校验 / CRC | 检测故障 | 双重故障、跳过校验指令 |
| 常数时间比较 | 抗 memcmp | 需全程常数时间，编译器优化可能破坏 |

CTF 常见“反转”：题目给了掩码实现与两条轨迹，考的是**二阶 CPA**——先用两个采样点的联合统计（乘积或条件均值）把掩码消掉。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Bellcore 的 gcd 关系、AES 单字节故障的扩散代数、相关功耗的统计模型）｜L2 实现/库层（phoenixAES、JeanGrey、OpenSSL 的盲化、`cryptography` 的常数时间原语）｜L3 工具/环境层（解释器计时精度、numpy API、虚拟化与共享 CPU 的噪声）｜L4 题型/出题层（错误输出题、纯时序题、真机毛刺题）；能真机复现的那一层收缩最快。
- **L1｜RSA-CRT 的 Bellcore 判据**：仍然成立。`gcd(s-s', N)` 与 `gcd(s'^e-m, N)` 都是纯代数推论，与库版本无关；2023 年后依旧是「一正一错签名」题的最高性价比第一步，`gcd` 返回 1 或 N 说明故障落在 CRT 合成之后，这条探针本身就能定位故障点。
- **L1｜AES 单字节故障的 DFA 扩散关系**：仍然成立。末轮输入的单字节差分经 ShiftRows 加 MixColumns 扩散成一整列 4 字节差分，是与 AES 规范绑定的性质，只要题面是标准 AES-128 且故障落在第 9 轮 MixColumns 之后；换成简化轮或自定义 S 盒后这套差分就不自洽了。
- **L2｜phoenixAES 与 JeanGrey**：窗口收窄。这两个是 2017–2019 年定型的分析脚本，PyPI 上版本有限、依赖老式写法；在 Python 3.13（2024-10）上先试装再决定，装不上就照正文第 3 步手写「逆 S 盒 + 枚举 δ 与末轮子密钥」的两重循环，二三十行足够，算法比工具长寿。
- **L2｜OpenSSL 3.x 的盲化与常数时间原语**：窗口收窄。2023 年后的 3.2/3.4 对 RSA 私钥运算默认开 blinding、对 ECDSA 用固定基点的常数时间实现，真机上的明文幂时序题基本失效；CTF 里还能打的只剩题目自己写的 `pow(m, d, n)` 分支，看到题目直接调库就该换攻击面。
- **L2｜`cryptography` 一类库的对比与哈希**：仍然成立。它不对用户代码里的 `==`、`memcmp` 或异常路径做任何保护，逐字节短路比较题在 2023 年后仍可用，判断依据是响应时间是否随匹配前缀长度单调变化，而不是库自身的版本号。
- **L3｜缓存侧信道（Flush+Reload/Prime+Probe）**：条件可用。x86 上 `clflush` 仍可用、命中与未命中的周期差依旧存在，但 2023 年后云环境普遍开 KPTI 与 core scheduling，跨核 Prime+Probe 噪声显著变大；CTF 形态几乎只剩「给一段地址序列或 set 编号让你反推索引」，不需要真跑。
- **L3｜Python 计时精度与噪声**：窗口收窄。`time.perf_counter` 的纳秒分辨率够用，但容器化与共享 CPU 下抖动常在几十微秒，正文的「每字节 30 次取中位数」在多租户环境要提到 200–1000 次；判据是同一输入重复测量时四分位距是否明显小于目标信号差。
- **L3｜numpy 2.x 对 CPA 脚本的影响**：窗口收窄。几百到几千条轨迹做 8 位 S 盒 CPA 的采样量估计仍成立，但 numpy 2.0（2024-06）之后 `np.corrcoef` 与矩阵转置的旧写法要重核维度，旧片段里的 `traces.T` 广播假设在 2.x 上容易静默给出错误形状而不是报错。
- **L4｜纯远程时序题**：窗口收窄。公网 RTT 抖动让 memcmp 逐字节题在线上几乎不可做，2023 年后多数改成「本地给一个二进制让你写利用」或换成缓存/分支预测的抽象模型，仍走网络的一律先量往返延迟再决定是否值得采样。
- **L4｜真机故障注入题**：仅历史题。ChipWhisperer 5.x 一类硬件在线上赛基本不可复现，近三年只出现在线下、硬件赛道或作为题目背景；线上题给的都是「2–4 条错误密文 + 一段实现」，按本文的故障模型分类去套即可。
- **验证**：拿一条正确签名与一条同消息的错误签名跑 `gcd(s-s', N)`，结果落在 1 与 N 之间即 Bellcore 仍可打；再 `python -c "import timeit; print(timeit.timeit(lambda: pow(2, 65537, 2**2048), number=200))"` 量单次模幂耗时，用它反推时序题需要的最小采样次数。

## 攻击链与解题流程

### Step 1：判断泄漏类型

错输出 → 故障类；时间/轨迹/地址 → 被动类。先跑最便宜的：`gcd`、`pow(s,e,N)==m`、字节差分计数。

### Step 2：还原参数

RSA 拿 `N,e`，AES 拿明文/密文对与轮数，时序拿测量方法（是否同输入、是否含网络延迟），功耗拿采样率与触发点。

### Step 3：选最小数据量的攻击

| 数据 | 首选 |
|---|---|
| 一对正误签名 | Bellcore，`gcd` 一次 |
| 2–4 条错误密文 | DFA + 逆 S 盒 |
| 100 条时间 | 逐字节 memcmp |
| 1000 条轨迹 | CPA 单点 |

### Step 4：构造求解

故障类转成数论（`gcd`、CRT）或有限域（差分表）；被动类转成统计（相关、t 检验、聚类）。

### Step 5：验证中间结果

每个恢复出的字节都回代：`S^{-1}(C_i⊕k)` 与故障差分自洽；RSA 的 `p` 必须整除 `N`；时序的候选必须在独立数据集上复现。

### Step 6：失败回退

`gcd` 得 1 → 故障不在 CRT 分支，改试 `s'^e - m`；DFA 过滤不出唯一 key → 故障可能跨两轮或位置不同，先按差分位置聚类；CPA 无峰 → 检查对齐、字节序、汉明重量还是距离模型。

## 常见变体与绕过

- **双重故障**：两个分支同时出错，`gcd` 返回 `N`；需要解方程组或换签名。
- **故障在 CRT 合成后**：`gcd` 无效，转“错误签名 + 已知消息”的部分因式分解（如 Coppersmith 小根）。
- **DFA 故障位置未知**：先算每条错误密文与正确密文的差分字节集合，按 4 字节分组聚类。
- **AES-192/256**：末轮结构相同，但 `InvKeyExpansion` 需要更多轮子密钥，别忘了。
- **SM4 / PRESENT**：DFA 原理可迁移，S 盒差分表不同。
- **时序被网络噪声淹没**：改为本地/同机测量，或用“多次取最小值”而非均值。
- **功耗轨迹未对齐**：先做峰值对齐 + 重采样，再 CPA；否则相关被抹平。
- **掩码实现**：一阶 CPA 无效时，试二阶（两点联合）或模板攻击。

## 工具与脚本模板

```python
# 1. Bellcore：一正一错
from math import gcd
p = gcd(s - s_faulty, N)
assert N % p == 0 and 1 < p < N
q = N // p
d = pow(e, -1, (p - 1) * (q - 1))
print(pow(pow(m, d, N), e, N) == m)
```

```python
# 2. 只有错误签名
cand = gcd(pow(s_faulty, e, N) - m, N)
if cand in (1, N):
    # 尝试去掉 padding 的固定前缀，或换 e
    pass
```

```python
# 3. AES DFA 单列过滤（示意：4 字节同列，δ 为逆 MC 后差分）
def filter_column(c_good, c_faulty, sbox_inv, mc_inv_diff):
    if sum(a != b for a, b in zip(c_good, c_faulty)) != 4:
        return set()
    cand = set(range(256))
    for delta in range(1, 256):
        ok = {k for k in range(256)
              if all(sbox_inv[c ^ k] ^ sbox_inv[f ^ k] == delta
                     for c, f in zip(c_good, c_faulty))}
        if len(ok) == 1:
            cand &= ok
    return cand
```

```python
# 4. 时序/功耗通用统计
import numpy as np
def welch(a, b):
    return (a.mean() - b.mean()) / np.sqrt(a.var(ddof=1)/len(a) + b.var(ddof=1)/len(b))
```

```bash
# 5. 工具
pip install phoenixAES              # DFA 最后一轮
pip install pysca chipwhisperer     # 轨迹分析 / 采集
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `gcd` 返回 `N` | 两个分支都错 | 换签名或解方程 |
| `gcd` 返回 1 | 故障不在 CRT 分支 | 试 `s'^e-m` |
| DFA 候选集为空 | 故障不在最后一轮 | 按差分聚类重新定位 |
| CPA 峰值在噪声位 | 轨迹未对齐 | 先峰值对齐再相关 |
| 时间差只有 1 微秒 | 测量噪声大 | 取最小值/中位数、增加样本 |
| 恢复的 `d` 验签失败 | `p,q` 顺序或 `λ` 用错 | 用 `(p-1)(q-1)` 而非 `lcm` |

验证方式：RSA 必须满足 `p*q == N` 且 `pow(pow(m,d,N),e,N) == m`；DFA 必须让两组独立故障解出同一把末轮密钥；侧信道结论必须在留出数据上复现，只在一组数据上成立的峰值通常是过拟合。

## 进阶方向

- 激光/EM 故障的定位与同步（与硬件文档 [misc-side-channel.md](misc-side-channel.md) 互补）。
- 二阶 CPA 与掩码组合函数的构造。
- 故障攻击的代数化：把 DFA 写成 SAT/SMT 求解。
- 常数时间实现的验证方法（ctgrind、dudect）。
- 后量子实现的侧信道：NTT 的访问模式泄漏与掩码。

## 参考来源

- [On the Importance of Checking Cryptographic Protocols for Faults (Boneh-DeMillo-Lipton, 1997)](https://link.springer.com/chapter/10.1007/3-540-69053-0_6) — 访问于 2026-11-29
- [Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS (Kocher, 1996)](https://www.paulkocher.com/doc/TimingAttacks.pdf) — 访问于 2026-11-29
- [Differential Fault Analysis on A.E.S (Dusart-Letourneux-Vivolo, 2003)](https://eprint.iacr.org/2003/010) — 访问于 2026-11-29
- [Flush+Reload 原始研究（Gruss 博士论文 Part I，含该章）](https://gruss.cc/files/phd_thesis_part1_only.pdf) — 访问于 2026-11-29
- [SideChannelMarvels/Deadpool — phoenixAES 等工具集](https://github.com/SideChannelMarvels/Deadpool) — 访问于 2026-11-29
- [ChipWhisperer — 功耗/故障采集平台](https://github.com/newaetech/chipwhisperer) — 访问于 2026-11-29
- [pysca — 侧信道分析工具](https://github.com/ikizhvatov/pysca) — 访问于 2026-11-29
