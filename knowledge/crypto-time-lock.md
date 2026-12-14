---
title: "CTF Crypto - 时间锁谜题与可验证延迟"
categories: ["crypto"]
topics:
  - "顺序平方假设与 RSW 时间锁构造"
  - "解谜的重复平方法与因数分解捷径"
  - "Wesolowski 与 Pietrzak VDF 的证明/验证"
  - "参数选择与延迟估计"
  - "并行加速的边界与区块链时间戳"
signals:
  - "题面给出 2048 位 N 与巨大指数 t，要求计算 x^(2^t) mod N"
  - "文字出现 time-lock / sequential squaring / VDF / delay 等词"
  - "验证式形如 g^(2^T) == y，或 y = pow(g, 1 << T, N)"
  - "出现 l = Hash(g, y, T)、pi = g^(floor(2^T/l)) 的证明字段"
  - "出现 halving、mu、2^(T/2)、递归折半的 Pietrzak 结构"
  - "服务端把 phi(N) 或 p、q 的片段写进日志/配置"
  - "题目强调不可并行、但允许提交一次结果"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---
# CTF Crypto - 时间锁谜题与可验证延迟

> **适用版本**：Rivest–Shamir–Wagner 1996 原始构造；Wesolowski（ePrint 2018/623）与 Pietrzak（ePrint 2018/627）两族 VDF；Chia 的 `chiavdf` v1.x 与 VDF 竞赛实现；RSA-2048 模数、GMP 6.x 为常见基线
> **最后更新**：2026-12-13
> **覆盖**：顺序平方假设、RSW 时间锁与解谜、CRT/分解加速边界、Wesolowski 与 Pietrzak 的证明方程、参数与延迟估算、并行加速的现实上限
> **参考**：RSW 1996、Wesolowski 2018、Pietrzak 2018、chiavdf、vdfresearch.org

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

时间锁题的题面往往很"诚实"：直接说"顺序计算 t 次平方"。真正的解法不是硬算，而是找**能绕开顺序性**的漏洞——分解 `N`、`gcd(x,N)>1`、`x` 的阶很小、或 VDF 的证明校验不完整。

1. 看到 `N` 是 2048 位、`t` 是 `10^7`~`2^40` 这种量级，且要求 `pow(x, 2**t, N)` → RSW 时间锁，先查 `N` 能否分解。
2. 看到 `gcd(x, N) != 1`（哪怕概率极低）→ 直接拿到 `N` 的因子，时间锁当场失效。
3. 看到 `N` 由多道题共用、或 `N` 的生成脚本里 `p`、`q` 有小素数 → 共享素数攻击。
4. 看到 `t` 只有 `10^5` 以内 → 直接跑重复平方，几秒内出结果。
5. 看到 `x` 是 `1`、`-1`、或小阶元素 → `x^(2^t)` 很快进入不动点，无需 `t` 次。
6. 看到 `l = H(g, y, T)` 且 `l` 是"素数"→ Wesolowski VDF，攻击面在 `l` 是否真素数、是否绑定了 `(g, y, T)`。
7. 看到 `mu = g^(2^(T/2))` 与递归验证 → Pietrzak VDF，攻击面在 `T` 的奇偶处理与挑战 `r` 的绑定。
8. 看到验证方"自己算 `φ(N)` 再检查 `g^(2^T mod φ) == y`"→ 验证方持有陷门，可能通过侧信道/日志泄漏 `φ`。
9. 看到 `N` 是素数而非合数 → `φ(N) = N-1` 已知，时间锁退化为一次模幂。
10. 看到题目允许"提交 `t` 次平方的中间检查点"→ 检查点可用于时间-内存权衡，也可能直接泄漏解。

### 看到 X → 下一步做什么

| 观测 | 下一步动作 | 理由 |
| --- | --- | --- |
| `gcd(x, N) > 1` | 直接分解 `N`，算 `φ` | 时间锁失去意义 |
| `N` 位数 < 1024 | `yafu` / `cado-nfs` 分解 | 现代算力可及 |
| `t < 10^8` | 直接循环平方 | 单核分钟级 |
| `x` 阶为 `2^k` 且 `k < t` | 直接判 `y = 1` | 平方链进入不动点 |
| `l` 很小或非素数 | 伪造 `π`，令 `π^l * g^r == y` | Wesolowski 可靠性依赖 `l` 为大素数 |
| 挑战 `r` 未绑定 `mu` | 复用旧 `r` 通过验证 | Pietrzak 的 FS 缺陷 |
| 验证方给 `phi` 提示 | 用 `2^t mod φ` 一步算完 | 有陷门即无延迟 |

### 补测清单（按序执行，命中即止）

1. `gcd(x, N)`、`gcd(x+1, N)`、`gcd(x-1, N)` 三连，找平凡因子。
2. 试除到 `10^6`，再看 `N` 是否在共享素数库里（多题比对）。
3. 用 `factor(N)` 的小指数方法（Pollard p-1、ECM）跑 60 秒。
4. 检查 `N` 是否素数（`is_prime`），或是否为 `p^2`、`p*q` 且 `p≈q`（Fermat）。
5. 计算 `ord(x)` 的候选：`x^2`、`x^4` 是否很快回到 1。
6. 量一下 `t`：`t.bit_length()`，若 `t < 2^27` 直接开跑。

## 核心知识点

### 4.1 顺序平方假设与 RSW 构造

RSW（1996）时间锁：选 `N = p*q`（`p,q` 保密），公开 `(N, x, t)`，谜题 `y = x^(2^t) mod N`。

- 求解者必须做 `t` 次**串行**平方：`y_0 = x`，`y_{i+1} = y_i^2 mod N`。每次平方依赖上一次结果，无法并行。
- 掌握 `φ(N)` 的人可一步算出：`e = 2^t mod φ(N)`，`y = x^e mod N`。这就是"陷门"。
- 安全性依赖**顺序平方假设**：在不知道 `φ(N)` 的前提下，任何并行算法都无法显著快于 `t` 次串行平方。
- 该假设**未经证明**，且允许"时间-内存权衡"：预存 `√t` 个检查点可把在线时间降到 `√t`，代价是 `√t` 次离线平方与存储。
- 若 `x` 与 `N` 不互素，`gcd(x,N)` 直接给出因子，谜题即刻可解——出题人几乎总会忽略这一点。
- 若 `x` 的乘法阶是 `2^k`（`k` 小），则 `t > k` 时 `y = 1`，无需计算。
- RSW 还给出 "timed-release crypto" 变体：把消息用 `y` 加密，只有在未来某个时刻完成平方才能解密。
- 重复平方的**不可并行**只是计算模型层面的；大整数乘法本身可以并行（FFT/NTT、多核），所以更快的硬件带来常数级加速。

### 4.2 解谜：重复平方与中间量

暴力解就是 `t` 次模平方。工程上要注意：

- Python 的 `pow(x, 1 << t, N)` 会试图构造 `2^t` 这个巨大整数，`t > 30` 时直接爆内存——必须写循环。
- `gmpy2` 的 `powmod` 对固定模数有加速，但仍需 `t` 次调用；C 层循环比 Python 快 5–20 倍。
- 用 Montgomery 乘法减少取模开销，`N` 为奇数时 Montgomery 形式比 Barrett 更快。
- 中间结果不要全部保存（`t` 大时内存爆炸），只在需要时间-内存权衡时存 `√t` 个检查点。
- `t` 的二进制展开对"平方链"没有帮助：`x^(2^t)` 的指数是 2 的幂，只有平方没有乘法。
- 若 `t` 是 2 的幂，可以写成 `((x^2)^2)...`，仍是 `t` 次平方，没有捷径。
- 若题目要求提交中间检查点，检查点本身可用来验证你的计算路径，也可能让验证方反推 `t`。

```python
# 依赖: gmpy2（pip install gmpy2）；纯 Python 版本把 mpz 换成 int
import gmpy2
from gmpy2 import mpz

def sequential_square(x, t, N, checkpoint_every=0):
    y = mpz(x) % N
    cps = {}
    for i in range(t):
        y = (y * y) % N
        if checkpoint_every and i % checkpoint_every == 0:
            cps[i] = int(y)
    return int(y), cps

# 1e6 次 2048 位平方在现代 CPU 上约 1 秒量级
print(sequential_square(2, 10**6, (1 << 2048) - 159)[0].bit_length())
```

- 计时先跑 `10^5` 次外推：`总时间 ≈ 单次平方时间 × t`，据此决定是否值得硬算。
- 若 `t` 大到不可算（`2^40` 量级），必须转向分解或找陷门，不要浪费机时。

### 4.3 因数分解与 CRT 的加速边界

拿到 `N = p*q` 后，一切变成一次模幂：

- `φ(N) = (p-1)(q-1)`，`e = pow(2, t, φ(N))`，`y = pow(x, e, N)`。
- 也可用 CRT：分别算 `y_p = x^(2^t mod (p-1)) mod p`、`y_q`，再合并，速度快约 4 倍（两个半长模数）。
- `λ(N) = lcm(p-1, q-1)` 比 `φ(N)` 更小，指数更短，但结果相同（因为 `x` 与 `N` 互素时 `x^λ ≡ 1`）。
- `x` 与 `N` 不互素时 CRT 仍然成立（`gcd(x,p)=p` 的退化情形），此时 `y_p = 0`。
- 部分分解也有用：知道 `N` 的一个小因子 `p`，可把模数降到 `N/p` 上算一部分，剩余部分仍需硬算。
- 分解难度决定攻击成本：`N` 为 512 位 → 分钟级；1024 位 → 现代 ECM/NFS 数小时到数天；2048 位 → 不可行。
- 共享素数：多道题共用同一个 `p` 时，`gcd(N1, N2)` 直接出因子，成本几乎为零。
- Fermat 分解：`p` 与 `q` 接近时 `N = a^2 - b^2`，枚举 `a` 几次即可。

```python
# 依赖: 无（标准库）；共享素数 + Fermat 两个零成本捷径
from math import gcd, isqrt

def shared_prime(N1, N2):
    g = gcd(N1, N2)
    return g if 1 < g < N1 else None

def fermat(N, rounds=10**6):
    a = isqrt(N) + 1
    for _ in range(rounds):
        b2 = a * a - N
        b = isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None

print(fermat(1000003 * 1000033))   # 近素数，几十轮内出结果
```

### 4.4 Wesolowski VDF

公开 `(N, g, T)`，`y = g^(2^T)`。证明者要给一个**短**证明，验证者只做 `O(1)` 次模幂。

- 证明者算 `l = H(g, y, T)` 并取为 `λ` 位素数（实际实现取 128 或 256 位），`r = 2^T mod l`，`q = floor(2^T / l)`，`π = g^q`。
- 验证者检查：`π^l * g^r == y (mod N)`。
- 正确性：`q*l + r = 2^T`，所以 `π^l * g^r = g^(q*l + r) = g^(2^T)`。
- `l` 必须是**大素数**：若 `l` 光滑或很小，证明者可用中国剩余定理拼出 `π` 而不做 `T` 次平方。
- `l` 必须由 `(g, y, T)` 经哈希派生并**绑定全部三项**；只哈希 `y` 时，可换 `T` 或换 `g` 复用旧 `π`。
- Fiat–Shamir 的 `l` 要含 `N`（不同模数下同一 `(g,y,T)` 的证明不可互换）。
- 验证者还必须校验 `π` 的合法性（`0 < π < N`、`gcd(π, N) = 1`），否则 `π = 0` 等退化值可绕过。
- 该 VDF 是**可公开验证**的；Pietrzak 的证明更短但验证更贵。

### 4.5 Pietrzak VDF

同样 `y = g^(2^T)`，证明者递归折半：

- 发送 `mu = g^(2^(T/2))`，把原命题拆成两个 `T/2` 的命题：`(g, mu)` 与 `(mu, y)`。
- 验证者给随机挑战 `r`，定义 `g' = g^r * mu`、`y' = mu^r * y`，递归验证 `(g', y', T/2)`。
- 递归到 `T = 1` 时直接检查 `y == g^2`。
- 总证明大小 `O(log T)` 个群元素，验证代价 `O(log T)` 次模幂。
- 挑战 `r` 必须由 `(g, mu, y, T)` 派生；漏掉 `mu` 时可固定 `r` 复用证明。
- `T` 为奇数时折半要处理 `(T-1)/2` 与 `(T+1)/2` 的不对称，实现常在这里出错（多算或少算一次平方）。
- 与 Wesolowski 相比：Pietrzak 不需要大素数假设，但证明更长、验证更慢。
- 若实现把递归深度写死（如只支持 `T = 2^k`），奇数 `T` 会被错误接受。

### 4.6 参数与延迟估计

- 2048 位模数、GMP 优化实现：单次平方约 `0.5–1 µs`，`10^6` 次约 `1 s`，`10^9` 次约 `15 min`，`2^40 ≈ 1.1×10^12` 次约 `10 天`量级（单核）。
- 4096 位模数慢约 3–4 倍；1024 位快约 2–3 倍。
- GPU/ASIC 对大整数乘法有常数级加速（2–10×），但**不改变串行结构**。
- 时间-内存权衡：预存 `√t` 个检查点，在线时间降到 `√t`，离线预计算仍是 `t - √t` 次平方——总工作量不变，只是把延迟挪走。
- 安全参数：Wesolowski 的 `l` 取 128 位素数时，伪造成功概率约 `2^-128`；取 64 位则降到 `2^-64`，CTF 里常见弱化到 32 位。
- 延迟估计要用**目标机器**实测：同一 `N` 在竞赛服务器与本机的速度可能差 5 倍。

### 4.7 区块链时间戳与难度调整

- 区块链上的 VDF 用于"可验证延迟"：出块间隔、随机信标（如 Ethereum 的 RANDAO + VDF 提案）。
- 验证者需要"快速验证"能力，所以链上只存 `π`，不重算 `2^T`。
- 时间戳给了外部时钟，但 VDF 保证的是"至少经过 T 次串行操作"，不是墙钟时间——攻击者可用更快的硬件缩短实际耗时。
- 难度调整：`T` 需随全网算力调整，否则出块变快；这引入了"VDF 难度预言机"的信任问题。
- 与 PoW 的区别：PoW 可并行（算力越大越快），VDF 在设计上不可并行（只能靠单核速度）。
- Chia 的 `chiavdf` 用类群（class group）而非 RSA 模数，避免可信设置；CTF 里若见到 `-1024`、`-2048` 判别式，那是类群 VDF。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（顺序平方假设与 VDF 的证明方程）｜L2 实现/库层（gmpy2、chiavdf、RSA 模数的生成约定）｜L3 工具/环境层（分解工具、Sage 的素性判定、Python 大整数行为）｜L4 题型/出题层（真的硬算，还是参数留洞或证明校验不全）。
- **L1｜RSW 顺序平方假设**：仍然成立。1996 年的构造到今天没有被实用的并行算法打破，"必须做 t 次串行平方"仍是工程事实；真正松动的是时间-内存权衡——预存 √t 个检查点能把在线延迟压到 √t，正文把它写成"总工作量不变"是准确的。
- **L1｜Wesolowski 证明方程**：仍然成立。`π^l · g^r = y` 的正确性只依赖 `q·l + r = 2^T`，与实现无关；收窄的是参数——`l` 必须是 128 位以上的素数，2023 年后仍能见到 `l` 只取 32 位甚至固定小素数的题，正文 4.4 节的伪造路线照旧。
- **L1｜Pietrzak 折半证明**：条件可用。证明大小 `O(log T)` 与验证代价都没变，但它要求 `T = 2^k`，奇数 `T` 要按 `(T-1)/2` 与 `(T+1)/2` 拆；正文 4.5 节"递归深度写死"的坑在 2024 年后的题里仍是主要失败点。
- **L2｜gmpy2 的模平方循环**：仍然成立。`mpz` 的 `y = y*y % N` 比纯 Python 快 5–20 倍，2.1.5 与 2.2.x 行为一致；但 `gmpy2.powmod(x, 1<<t, N)` 同样会先构造 `2^t`，`t > 30` 时内存先炸，正文"必须写循环"的结论今天仍然成立。
- **L2｜chiavdf 与类群路径**：条件可用。Chia 主网 2021 上线后 `chiavdf` 仍是类群 VDF 的参考实现，判别式常用 1024 位；它与 RSA 模数路径的密文与证明格式完全不同，CTF 里见到 `-1024`、`-2048` 判别式才往这边想，别把 `vdf_prove` 的参数硬套到 RSA 题上。
- **L3｜yafu 与 cado-nfs 的分解边界**：条件可用。2023 年后 512 位模数仍是分钟级、1024 位仍是"有资源才谈"、2048 位依旧不可行；正文"1024 位数小时到数天"偏乐观，实际按 ECM 先跑 60 秒、再决定要不要上 NFS 更稳。
- **L3｜Python 3.12/3.13 的大整数行为**：仍然成立。`pow(x, 2**t, N)` 的爆内存与 3.11 引入的 int↔str 4300 位限制是两件事，换到 3.13 也不会好转；脚本里凡是把 `t` 直接写进指数的地方，先 `t.bit_length()` 判一下再决定路线。
- **L3｜Sage 10.4 与 pari 的素性判定**：仍然成立。判 `N` 是否素数、算 `ord(x)` 仍是零成本 Triage，`is_prime` 默认走 BPSW 加一次 Miller-Rabin，对 CTF 规模足够；注意 `factor(N)` 在 1024 位上会静默跑很久，必须配超时。
- **L4｜题型分布**：窗口收窄。纯"硬算 2^40 次平方"的题在 2023 年后基本绝迹，出题人自己也跑不完；现在的题要么参数留洞（N 素数、可分解、共享素数、小阶 x），要么考证明伪造（l 未绑定 T、π 未校验范围），正文 Step 1 的零成本检查比 Step 3 的计时更值钱。
- **验证**：先跑 `gcd(x, N)`、`gcd(x±1, N)` 与 `t.bit_length()`，再用 10^5 次平方实测单次耗时外推总时间；走 VDF 路线时最后必须验 `pow(π, l, N) * pow(g, r, N) % N == y`，再把 `T` 换成 `2T` 重验一次，验证必须失败才算 `l` 真的绑定了 `T`。

## 攻击链与解题流程

### Step 1：解析参数并做零成本检查

**目的**：在花任何机时之前，排除 `gcd`、共享素数、小 `t` 三类"免费解"。
**命令**：
```bash
python3 - <<'PY'
from math import gcd
N = int(open("n.txt").read().strip(), 16)
x, t = int(open("x.txt").read().strip()), int(open("t.txt").read().strip())
print("bits", N.bit_length(), "t", t, "t.bits", t.bit_length())
print("gcd(x,N)", gcd(x, N), "gcd(x+1,N)", gcd(x+1, N))
print("N is prime?", pow(2, N-1, N) == 1)
PY
```
**失败分支**：`gcd` 全为 1 且 `N` 是合数时进入 Step 2；若 `N` 疑似素数，先 `is_prime` 确认——素数 `N` 的 `φ` 已知，直接跳到 Step 3。

### Step 2：尝试分解

**目的**：拿到 `p, q` 就能把 `t` 次平方压成一次模幂。
**命令**：
```bash
yafu "factor($(cat n.txt))" -threads 8 -plan custom -pretest 60
# 或
cado-nfs.py --server-threads 8 n.txt
```
**失败分支**：`N` ≥ 1024 位且无共享素数时，ECM/NFS 在 CTF 时限内不可行，转 Step 3 判断是否硬算；若 `p`、`q` 接近，先跑 Fermat（`fermat(N, 10**7)`）；若 `p-1` 光滑，跑 Pollard p-1。

### Step 3：估算硬算成本并决定路线

**目的**：用 `10^5` 次平方外推总时间，避免在不可行的 `t` 上浪费机时。
**命令**：
```bash
python3 -c "
import time, gmpy2
N=gmpy2.mpz(2)**2048-159; x=gmpy2.mpz(3); n=10**5
s=time.time()
for _ in range(n): x=(x*x)%N
dt=time.time()-s
print('per-square %.3f us' % (dt/n*1e6), 'total_days', dt/n*2**40/86400)"
```
**失败分支**：预估超过 24 小时就放弃硬算，改查题目是否给了 `phi` 片段、检查点、或允许提交"部分进度"；也可检查 `x` 的阶（`x^(2^k) == 1`）以便直接得 `y=1`。

### Step 4：构造 VDF 证明（若题目要求）

**目的**：不仅要算出 `y`，还要给出验证者接受的 `π`，这需要 `q = floor(2^T / l)` 与 `g^q`。
**命令**：
```bash
sage -python - <<'PY'
N, g, T = 101*113, 2, 10          # 玩具参数
l = 103                            # 实际由 H(g,y,T) 取大素数
r = pow(2, T, l); q = (2**T - r)//l
y = pow(g, pow(2, T, (101-1)*(113-1)), N)   # 已知因子时
pi = pow(g, q, N)
print(pow(pi, l, N) * pow(g, r, N) % N == y)  # 应输出 True
PY
```
**失败分支**：`l` 的计算必须与服务端一致（哈希输入顺序、字节长度、素数化方式）；不一致时用 `π^l * g^r` 反推正确 `l` 的候选（枚举小素数）。若题目用 Pietrzak，改为逐层折半并提交 `mu` 序列。

### Step 5：提交并用独立路径复核

**目的**：确认解在服务端可验证，且不是"本地算错方向"。
**命令**：
```bash
python3 submit.py --y "$(cat y.hex)" --pi "$(cat pi.hex)" | tee vdf.log
python3 -c "
pi=int(open('pi.hex').read(),16); l=int(open('l.txt').read()); r=int(open('r.txt').read())
g=int(open('g.txt').read()); y=int(open('y.hex').read(),16); N=int(open('n.txt').read(),16)
print('proof ok:', pow(pi,l,N)*pow(g,r,N)%N == y)"
```
**失败分支**：服务端拒绝时，先复核 `l` 的派生（最容易错），再复核 `y` 是否被要求是"压缩点/字节串"编码。若 `t` 大而题目只要 `y`，直接提交 `y`；若要求 `π` 而 `t` 太大，则必须先在 Step 2 拿到因子，否则该题在时限内无解。

## 常见变体与绕过

- **gcd(x,N)>1**：`x` 与 `N` 不互素；判据是 `gcd` 返回非平凡因子。
- **共享素数**：多题复用 `p`；判据是 `gcd(N1,N2) > 1`。
- **Fermat 近素数**：`p`、`q` 只差几千；判据是 `isqrt(N)` 附近枚举几百轮即得平方差。
- **p-1 光滑**：`p-1` 只有小因子；判据是 Pollard p-1 在 `B=10^5` 内出结果。
- **小阶 x**：`x` 的阶是 `2^k`；判据是 `pow(x, 1<<k, N) == 1` 且 `k < t`。
- **N 为素数**：`φ(N)=N-1` 公开；判据是 `is_prime(N)` 为真或 `pow(2,N-1,N)==1`。
- **l 未绑定 T**：换 `T` 复用 `π`；判据是同一 `π` 在两个 `T` 下都通过。
- **l 取小素数/非素数**：可 CRT 伪造；判据是 `l` 只有几十位或 `is_prime(l)` 为假。
- **Pietrzak 的 T 奇偶错误**：奇数 `T` 被当作偶数处理；判据是 `T` 为奇数时验证仍通过且递归深度少一层。
- **检查点重用**：题目接受中间值；判据是提交 `y_{i}` 后服务端直接返回后续结果。

## 工具与脚本模板

| 工具 / 命令 | 用途与关键参数 |
| --- | --- |
| `gmpy2` | `mpz` 模平方循环，`powmod` 快速模幂，比纯 Python 快 5–20× |
| `sage -python` | `factor()`、`is_prime()`、`discrete_log()`，参数检查一条龙 |
| `yafu` | `factor(N)`，`-pretest 60` 先跑小因子，`-plan custom` 控制 ECM/NFS |
| `cado-nfs.py` | 大整数 NFS 分解，`--server-threads` 控制并行度 |
| `pari/gp` | `factor(N)`、`znorder(Mod(x,N))`，阶与因子都便宜 |
| `chiarvdf`（`chiavdf`） | 类群 VDF 参考实现，含 `vdf_prove`/`vdf_verify` |
| `vdf-competition` 仓库 | 优化的顺序平方实现（GMP/汇编） |
| `pow(x, e, N)` | 已知 `φ` 后的一步模幂 |
| `crt`（sympy） | `crt([yp, yq], [p, q])` 合并 CRT 结果 |
| `time` / `perf stat` | 实测单次平方耗时，外推总时间 |
| `gdb` + `call pow` | 二进制题里直接调用其内部模幂函数 |

```python
# 依赖: 无（标准库）；Wesolowski VDF 的最小证明/验证（玩具参数）
from hashlib import sha256

def vdf_prove(g, T, N, p=None, q=None):
    two_T = 1 << T
    if p and q:
        phi = (p - 1) * (q - 1)
        y = pow(g, pow(2, T, phi), N)
        q_l = None
    else:
        y, q_l = g, None
        for _ in range(T):
            y = y * y % N
    l = int.from_bytes(sha256(f"{g}|{y}|{T}|{N}".encode()).digest(), "big") | 1
    r = pow(2, T, l)
    qq = (two_T - r) // l
    pi = pow(g, qq, N)
    return y, l, r, pi

def vdf_verify(g, y, T, N, l, r, pi):
    return pow(pi, l, N) * pow(g, r, N) % N == y % N

y, l, r, pi = vdf_prove(2, 12, 101 * 113, 101, 113)
print(vdf_verify(2, y, 12, 101 * 113, l, r, pi))   # True
```

- 真实参数下 `l` 必须取 128 位**素数**：`l = next_prime(H(...) & mask)`，否则可靠性不成立。
- 没有 `p, q` 时 `q = floor(2^T/l)` 依然要做 `T` 次平方得到 `y`，证明无法绕过延迟。
- 验证端务必检查 `1 < pi < N` 且 `gcd(pi, N) == 1`。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `pow(x, 2**t, N)` 卡死/爆内存 | 构造了 `2^t` 这个巨大整数 | 改成循环平方 |
| 本地算出的 `y` 服务端不认 | `x`、`N` 的字节序或 hex 前缀处理不同 | 统一 `int(s, 16)`，去掉 `0x` |
| 分解出 `p` 后结果仍不对 | 用了 `φ` 但 `x` 与 `N` 不互素 | 改 CRT 分模计算 |
| Wesolowski 验证失败 | `l` 的哈希输入顺序/长度与服务端不同 | 用 `π^l*g^r` 反推 `l` 候选 |
| 同一 `π` 换 `T` 仍通过 | `l` 未绑定 `T` | 检查 `l` 的派生输入 |
| Pietrzak 在奇数 `T` 出错 | 折半未处理奇偶 | 用 `T/2` 与 `T-T/2` 两段 |
| 共享素数没查出来 | 只比对了 `N` 的位数 | 对所有同批 `N` 两两 `gcd` |

- 验证：只有当 `gcd(x, N) > 1` 且据此算出的 `y` 与服务端一致，才算命中平凡因子。
- 验证：只有当 `pow(x, 2^t mod φ, N) == y` 且 `φ` 来自真实分解，才算走通陷门路线。
- 验证：只有当 `π^l * g^r mod N == y` 对服务端给出的 `(l, r)` 成立，才算构造出有效 VDF 证明。
- 验证：只有当 `l` 为素数且位数达到约定安全级，才算证明不可伪造。
- 验证：只有当 `t` 次平方的实测耗时与预估在同一量级，才算延迟估计可信。

## 进阶方向

1. 用 `chiavdf` 跑类群 VDF，测量 2048 位类群与 RSA-2048 的单次平方耗时差异。
2. 实现时间-内存权衡（存 `√t` 检查点），验证总工作量不变但延迟降低的结论。
3. 构造 `l` 未绑定 `T` 的 Wesolowski 变体，测量伪造一条证明所需的查询次数。
4. 复现 Pietrzak 在奇数 `T` 下的折半，检查递归深度与验证等式。
5. 对大整数乘法做 NTT 优化，量化"单次平方"的硬件上限，理解并行加速边界。
6. 研究共享素数在多题场景下的批量检测（`gcd` 两两组合的复杂度）。
7. 分析"难度调整"对 VDF 安全性的影响：`T` 由谁定、可否被操纵。

## 参考来源

- Rivest, Shamir, Wagner, "Time-lock Puzzles and Timed-release Crypto", 1996：https://people.csail.mit.edu/rivest/pubs/RSW96.pdf （访问于 2026-12-13）
- Wesolowski, "Efficient Verifiable Delay Functions"（ePrint 2018/623）：https://eprint.iacr.org/2018/623 （访问于 2026-12-13）
- Pietrzak, "Simple Verifiable Delay Functions"（ePrint 2018/627）：https://eprint.iacr.org/2018/627 （访问于 2026-12-13）
- chiavdf（Chia 的类群 VDF 实现）：https://github.com/Chia-Network/chiavdf （访问于 2026-12-13）
- Chia VDF 竞赛仓库（优化实现与基准）：https://github.com/Chia-Network/vdf-competition （访问于 2026-12-13）
- VDF Research（VDF 研究资料汇总）：https://vdfresearch.org/ （访问于 2026-12-13）
- Wikipedia, "Verifiable delay function"：https://en.wikipedia.org/wiki/Verifiable_delay_function （访问于 2026-12-13）
- GMP 官方手册（大整数乘法与模幂实现细节）：https://gmplib.org/manual/ （访问于 2026-12-13）
- Ethereum Research（VDF 与随机信标讨论）：https://ethresear.ch/ （访问于 2026-12-13）
