---
title: CTF Crypto - 大整数分解工具链
categories: ["crypto"]
topics:
  - 分解算法谱系与适用边界（rho / p-1 / p+1 / ECM / QS / NFS）
  - yafu 与 cado-nfs 的调度、参数与耗时预期
  - 特殊结构分解（Fermat、共享因子、p、q 高位已知、小 d）
  - 比赛时限内的算法选择决策表
signals:
  - RSA 题给出 256–1024 bit 的 n，且 p、q 无明显代数关系
  - n 只有 60–100 位十进制，或明显可被小素数整除
  - 多个 n 出现在同一题里（可能共享素因子）
  - p 与 q 的差很小，或 n 接近某个完全平方数
  - 附件里 mi 很小、e 很大（Wiener 场景），或给了 dp、dq 的部分位
  - "factor(n) 在 Sage 里跑了十分钟没有输出"
  - 题目提示 n 是「两个相近素数之积」或「p-1 很光滑」
load_when: 需要分解大整数 n、或判断该用 rho/p-1/ECM/QS/NFS 中的哪一个时加载本文；RSA 的攻击面全景（padding、广播、共模）请走 crypto-rsa
---

# CTF Crypto - 大整数分解工具链

> **适用版本**：yafu 1.34/2.0x、cado-nfs 3.0.0、msieve 1.53、GMP-ECM 7.0.5、PARI/GP 2.15、SageMath 10.0–10.4、gmpy2 2.1.x–2.2.x
> **最后更新**：2026-12-08
> **覆盖**：算法谱系与边界、yafu/cado-nfs/msieve/GMP-ECM 的命令与参数、特殊结构分解、赛时阈值、Pollard rho 与 Fermat 的自实现
> **参考**：yafu 源码仓库、cado-nfs 文档、GMP-ECM 手册、RSA Factoring Challenge 记录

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

分解题的第一判断不是「n 多大」，而是「n 有没有结构」。同样是 512 bit，一个带 60 bit 小因子的 n 用 ECM 几分钟出结果，一个两因子均衡的 512 bit 半素数在赛时不可能分解。所以拿到 n 后先做三件事：量位数、试小因子、看题目上下文有没有给出 `p` 的信息（高位、低位、`dp`、`e` 与 `phi` 的关系）。本文只讲「怎么把 n 拆开」；拆开之后怎么用（共模、低指数、padding）见 `crypto-rsa`。

| 现象 | 推断 |
|---|---|
| `n.bit_length()` ≤ 128 且无小因子 | Pollard rho 秒级；直接 `yafu "factor(n)"` |
| 128–200 bit，两因子均衡 | SIQS 区间，`yafu` 的 `siqs()` 几分钟到几小时 |
| 256–512 bit，两因子均衡且无结构 | NFS 才能做，赛时基本放弃，除非 cado-nfs 有预计算 |
| `n % 3 == 0` 或能被前 10000 个素数整除 | 试除即可，先跑 `factorint` 的 trial division |
| 给了多个 n，且都很大 | 先两两 `gcd`，`crypto-rsa` 的共模攻击前置步骤 |
| `isqrt(n)**2 - n` 是完全平方 | Fermat，p、q 极近，秒级 |
| n 的十进制表示接近 `10^k` 的整数倍，或 p 由固定模板拼接 | 猜 `p` 的位模式，用 Coppersmith 补全 |
| `e` 很大（接近 n）、`d` 很小 | 不是分解问题，走 Wiener / Boneh-Durfee，见 `crypto-rsa` |
| 题面给 `p>>200`、`q & ((1<<64)-1)` 之类 | 部分密钥暴露，Coppersmith 或格，不是纯分解 |
| Sage `factor(n)` 卡住无输出 | 它在内部试 ECM 多曲线，换 yafu 显式指定算法 |
| n 是 `p^a * q` 或 `p^2 * q` 形式 | 先 `iroot` 检测完全幂，再对剩余部分分解 |

经验：**CTF 里 90% 的分解题靠 rho 与 Fermat**，剩余 9% 靠小因子 ECM，只有极少数需要 SIQS。把 NFS 当作「不可能」处理，先花 3 分钟找结构。

## 核心知识点

### 算法谱系与复杂度

各算法的期望代价写作「关于最小因子 p 或 n 的函数」，这决定了它们的适用区间：

- **试除**：`O(π(B))` 次除法，B 取 10^4–10^6，成本可忽略，永远先跑。
- **Pollard rho**：生日悖论，期望 `O(sqrt(p))` 次模乘。p 有 40 bit 时约 2^20 次，毫秒级；p 有 60 bit 时 2^30 次，几十秒。
- **Pollard p-1**：若 `p-1` 是 B-smooth（所有素因子 ≤ B），代价 `O(B log B)` 次模幂。B=10^6 时约几秒，能捞出 20–25 bit 的「光滑」因子，偶然能捞到 40 bit 的。
- **Williams p+1**：与 p-1 对偶，条件是 `p+1` 光滑，用于 p-1 不光滑但 p+1 光滑的场合。
- **ECM**：在随机椭圆曲线上做 p-1，代价 `exp(sqrt(2 ln p ln ln p))`，只依赖因子大小、与 n 无关。标准曲线数下：20 位因子秒级、30 位因子分钟级、40 位因子数小时、50 位因子需集群。
- **二次筛 QS**：`L_n[1/2, 1]`，实践中 100 位十进制（330 bit）以内可行，RSA-100 在 1991 年被 QS 分解。
- **数域筛 NFS**：`L_n[1/3, 1.923]`，唯一的 100+ 位通用算法。RSA-250（829 bit）在 2020 年被分解，消耗约 2700 core-years。

关键直觉：**ECM 的代价只看因子大小，QS/NFS 的代价看 n 的大小**。所以 1024 bit 的 n 如果带一个 40 位因子，ECM 仍能在几小时内拿下；而 200 bit 的均衡半素数只能靠 QS。

### yafu：自动调度与显式指定

yafu 的核心价值是 `factor(n)` 内部的调度器：先试除，再 rho，再 p-1，再 ECM（按 20/25/30/35 位递增 B1），最后降到 QS。常用子命令：

```
yafu-x64.exe "factor(9037762929200315810951)"
yafu-x64.exe "siqs(340282366920938463463374607431768211457)"
yafu-x64.exe "ecm(12345678901234567890123456789012345678901234567890)"
yafu-x64.exe "pm1(12345678901234567890123456789012345678901234567890)"
yafu-x64.exe "rho(12345678901234567890123456789012345678901234567890)"
yafu-x64.exe "fermat(5959)"
```

要点：

- Windows 版二进制名 `yafu-x64.exe`，Linux 从源码 `make NFS=1` 编译，`NFS=1` 才会带上 `nfs()`。
- 参数用 `-threads 8`、`-R`（随机化 rho 多项式）、`-v`（详细输出）、`-batchfile in.txt`（每行一个数，批量分解，比赛多实例时最有用）。
- `factor()` 对 90 位以上会主动转 QS；若只想快速扫小因子，用 `-plan custom` 配合 `pretest` 限制。
- 输出末尾的 `***factors found***` 段里 `prp` 表示 probable prime、`prpNN` 的数字是位数；`ans` 行是完整因子列表。
- yafu 单线程 QS 效率一般，多核靠 `-threads`，但 SIQS 的并行加速比在 8 线程后明显衰减（需实测）。

### cado-nfs：分布式 NFS

cado-nfs 是当前开源 NFS 实现的事实标准，Python 驱动 + C 内核：

```
cado-nfs.py 9037762929200315810951
cado-nfs.py n=9037762929200315810951
cado-nfs.py --server http://localhost:8080
cado-nfs.py --client-threads 8 --server-threads 8 1234...789
cado-nfs.py --workdir /tmp/cado --poll 5 1234...789
```

- 默认参数会读 `parameters/factor/params.cNN`（NN 为十进制位数），自动选 polyselect 范围与 sieve 参数；网格/集群部署时 `--server` 起 HTTP 协调端，其他机器 `--client` 拉任务。
- `--workdir` 保留中间文件，重跑可以续算；分解成功后结果写在 workdir 下的 `n.factors`（每行一个因子），文件名细节以 `--help` 为准，需实测。
- 耗时参考：120 位十进制（400 bit）在 8 核上约几小时；155 位十进制（512 bit）单机不现实；CTF 里若 n ≤ 100 位十进制可以试，超过就别开。
- 与 yafu 的关系：yafu 的 `nfs()` 历史上内嵌 msieve 的 NFS，能力弱于 cado-nfs；能装 cado 就用 cado。

### 特殊结构：比通用算法快几个数量级

**Fermat 分解**：若 `p` 与 `q` 接近，`n = a^2 - b^2 = (a-b)(a+b)`，从 `a = ceil(sqrt(n))` 起逐个试 `a^2 - n` 是否完全平方。迭代次数约 `(p+q)/2 - sqrt(n)`，当 `|p-q| < n^{1/4}` 时可在秒级完成。判据：`n` 的 `isqrt` 平方与 n 的差很小。

**共享素因子**：多个 n 两两求 `gcd`，`gcd(n1, n2) > 1` 直接出因子。比赛里给了 3 个以上 n 时必做，成本 O(k^2) 次 gcd。

**p、q 高位相同**：`p = q + delta` 且 delta 小，等价于 Fermat；若已知 `p` 的高 `k` 位，用 Coppersmith 求小根，需要 `k ≥ n.bit_length()/4` 才有把握，`>= n.bit_length()/2` 时几乎必成。

**完全幂**：`n = p^a` 时 `iroot(n, a)` 直接出；`n = p^2 * q` 时先开平方拿到 p，再分解 q。检测所有 `a ≤ log2(n)`。

**小 d / 大 e**：不是分解，但常与分解题混在一起。Wiener 判据 `d < n^{0.25}/3`；Boneh-Durfee 到 `d < n^{0.292}`，需要格。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（rho/p-1/ECM/QS/NFS 的复杂度边界与纪录是否仍成立）｜L2 实现/库层（yafu、cado-nfs、GMP-ECM、gmpy2、SageMath 的版本与命令语法）｜L3 工具/环境层（Windows 运行库、Python 的整数转字符串限制、容器内存与时限）｜L4 题型/出题层（赛时分解题是否还出「无结构的大 n」）；这一节的 L1 十年没有实质变化，失效几乎全部落在「工具装不装得上」。
- **L1｜算法谱系与适用边界**：仍然成立。rho 的 `O(√p)`、p-1 对 `p-1` 光滑的依赖、ECM 只看因子大小、QS 的 `L[1/2]` 与 NFS 的 `L[1/3]` 都没变；公开纪录仍是 RSA-250（829 bit，2020 年，约 2700 core-years），2023–2026 没有新纪录改变「512 bit 均衡半素数赛时不可能」这条判断，别把希望押在算法进步上。
- **L1｜Fermat 与共享因子**：仍然成立。`n = a² - b²` 在 `|p-q| < n^{1/4}` 时秒级出解，多个 n 两两 `gcd` 是 `O(k²)` 次大整数除法，这两条都是纯代数；正文「90% 的题靠 rho 与 Fermat」在 2023–2026 依然成立，先花 3 分钟找结构仍比调 NFS 参数划算。
- **L1｜完全幂与小因子**：仍然成立。`n = p^a` 用 `iroot` 检测、`n = p²q` 先开方再分解剩余，试除前 10^4 个素数的成本可忽略；这些检查在 2023–2026 的题里仍是第一步，`factorint` 之类的库会自己做但顺序不透明，显式手跑一遍才能确定「没有结构」而不是「没找到」。
- **L2｜yafu 1.34/2.0x 的调度器**：条件可用。`factor()` 的「试除 → rho → p-1 → ECM（按位递增 B1）→ QS」顺序没变，`-threads`、`-batchfile` 仍可用；但 Windows 二进制 `yafu-x64.exe` 依赖 AVX2 与 MSYS2 运行库，缺 `libgmp-10.dll` 时直接起不来，Linux 侧还要 `make NFS=1` 才带 `nfs()`，先确认二进制能跑再谈算法，这条在 2023–2026 的容器镜像里仍是最常见的翻车点。
- **L2｜cado-nfs 3.0.0**：条件可用。它是当前唯一实用的开源 NFS，`--workdir` 续算与 `--server`/`--client` 分布式仍是主线，成功后因子写在 workdir 下的 `n.factors`；但 3.0.0 在 2023–2026 年间仍是唯一可用的稳定版，对 Python、CMake、GMP 的最低版本要求较高，容器里常要先补依赖，100 位十进制以上才值得开，低于这个量级纯属浪费。
- **L2｜SageMath 10.4（2024-07）的 `factor()`**：窗口收窄。它对 ≤ 100 位十进制会自动在 PARI 与 ECM 之间调度，再往上转 QS 并可能长时间无输出；正文「Sage 卡住就换 yafu 显式指定算法」的劝告在 10.x 上仍然正确，因为它不打印中间进度，看不出「正在跑 ECM 还是已经卡死」，赛时判断成本比换工具高。
- **L3｜Python 3.11+ 的 int↔str 上限**：窗口收窄。3.11（2022-10）起 `int`↔`str` 默认限制 4300 位，2048 bit 的 `n` 直接 `print(n)` 或 `str(c)` 会抛 `ValueError`，3.12（2023-10）/3.13（2024-10）均未放宽；分解脚本开头必须 `sys.set_int_max_str_digits(0)` 或全程 `hex()`，否则本地调试就崩，更别说把因子写进日志。
- **L3｜`gmpy2` 2.2.x 与 `sympy` 1.13**：条件可用。`gmpy2` 2.2 要求 GMP 6.2+ 与 MPFR 4.x，多数 Linux 有预编译轮子而 Windows 常要自己编；纯 Python 的 `sympy.factorint`（1.13，2024-07）在 60 bit 以上明显慢于 `gmpy2` 与 yafu，只适合做小因子预筛，别拿它当主分解器。
- **L3｜容器内存与时限**：窗口收窄。SIQS 的矩阵阶段内存随位数平方增长，2023 年后的平台普遍给 2–4 GB 与 5–10 分钟，128–160 bit 的均衡半素数在容器里常是「内存先炸而不是时间先到」；先把 ECM 曲线数调小、确认没有小因子再开 QS，比盲目加线程更有效。
- **L4｜题型**：仍然成立。2023–2026 的 RSA 分解题仍是「给 n 让你找人肉结构」（近素数、共享因子、小 d、部分位已知），纯暴力 NFS 题基本绝迹；出题人更爱把结构藏在 `dp`、`hint` 或多组 n 里，正文那 10 行现象表比算法本身更值钱，先读题面再动手。
- **验证**：`python -c "import sys, gmpy2; print(sys.get_int_max_str_digits(), gmpy2.version())"` 确认转换上限与 GMP 版本，再对一个已知带 60 bit 因子的数分别跑 `yafu-x64.exe "factor(n)"` 与 `cado-nfs.py n --workdir /tmp/cado`，前 30 秒应能看到 rho/ECM 起跑，两者给出的因子集合一致才说明主链路成立。

## 攻击链与解题流程

### Step 1：量化 n 并做免费的前置检查

> **目的**：用零成本手段排除「有结构」的情况。
> **命令**：`python -c "import gmpy2;n=int(open('n.txt').read());print(n.bit_length(), gmpy2.is_prime(n), gmpy2.iroot(n,2))"`；再跑 `sympy.factorint(n, limit=10**6)` 或 `factorint` 的试除阶段。
> **失败分支**：若 n 有 ≤ 20 bit 的因子，直接除尽后对余因子重新评估；若 `is_prime(n)` 为真说明题面给错了（n 本身就是素数，phi = n-1）。

### Step 2：跑共享因子与小因子扫描

> **目的**：多 n 场景下这一步经常直接结束战斗。
> **命令**：`python -c "from math import gcd;..."` 对全部 n 两两 gcd；`yafu-x64.exe -batchfile ns.txt -threads 8`。
> **失败分支**：无共享因子且 yafu 的 rho 阶段 60 秒无果 → 说明最小因子 > 50 bit，进 Step 3。

### Step 3：按 n 的规模选主算法

> **目的**：把算力投给正确的算法，避免在 512 bit 均衡半素数上白等。
> **命令**：≤ 200 bit 用 `yafu "siqs(n)"`；≥ 200 bit 且怀疑有小因子用 `ecm`；有「相近」提示用 `fermat`。
> **失败分支**：SIQS 跑 30 分钟无结果 → 停掉，转 ECM 扫 30–40 位因子；ECM 也空 → 判定为均衡半素数，回到题面找结构（见 Step 5）。

### Step 4：用 ECM 逐级提升 B1

> **目的**：ECM 的代价只与因子大小相关，是唯一能「赌」的算法。
> **命令**：`echo $N | ecm -c 100 11000` → `-c 300 50000` → `-c 700 250000` → `-c 1800 1e6`，每级跑完看是否 stage 1 命中。
> **失败分支**：B1 到 1e6 仍无因子，说明最小因子 > 35 位；继续升到 3e6/11e6 的收益在赛时内不划算，转 Step 5 或放弃。

### Step 5：回到题面找结构，而不是加算力

> **目的**：CTF 的 512/1024 bit n 一定是「有结构」的，纯算力无解。
> **命令**：检查 `p` 是否由 `getPrime(256)` 拼接、是否 `p = next_prime(2^512 + k)`、是否给了 `dp` 的低位、是否 `e` 与 `phi` 不互素。
> **失败分支**：确认完全随机且均衡 → 该题考的不是分解，检查 RSA 参数误用（共模、低指数、广播），见 `crypto-rsa`。

### Step 6：验证因子并复原私钥

> **目的**：避免「分解对了但代回去解不出明文」的低级失败。
> **命令**：`assert p*q == n`；`d = pow(e, -1, (p-1)*(q-1))`；`m = pow(c, d, n)`；`long_to_bytes(m)`。
> **失败分支**：`pow(e,-1,phi)` 抛 `ValueError` 说明 `gcd(e,phi) != 1`，需用 `e` 的每个因子分别开方（`crypto-rsa` 的「e 与 phi 不互素」小节）。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| Fermat 近因子 | `abs(p-q) < n**0.25` | 从 `isqrt(n)` 起试 `a^2-n` 是否平方 | 迭代数约 `(p+q)/2-sqrt(n)`，可用连分数加速 |
| 共享素因子 | 多个 n，任一 gcd > 1 | 两两 `gcd`，或批量乘积树 gcd | 给了 3 个 n 时优先做 |
| p-1 光滑 | `p-1` 的素因子都小 | `ecm -pm1 1e7` 或 yafu `pm1()` | 换 B1 多试几档，成本低 |
| p+1 光滑 | p-1 不光滑但 p+1 光滑 | `ecm -pp1 1e7` | 少见的「对偶」情形 |
| 完全幂 | `n = p^k` | `gmpy2.iroot(n,k)` 对 k=2..bitlen 试 | 先判 `is_power`，避免白跑 QS |
| p、q 高位已知 | 题面泄露 `p >> 200` | Coppersmith 小根，Sage 的 `small_roots` | 泄露位数 ≥ n 的一半时几乎必成 |
| 小 d 大 e | `e` 接近 n、`d` 很小 | Wiener 连分数；更强用 Boneh-Durfee 格 | 不属于分解，但常同题出现 |
| 多素数模 | `n = p*q*r`，位数更短 | 每个因子更小，rho/ECM 反而更快 | `phi = (p-1)(q-1)(r-1)`，别漏项 |
| 强素数陷阱 | 题面声称 p、q 是 safe prime | 实际 `p-1` 有大因子，p-1 法失效 | 改 ECM 而非继续加大 B1 |
| 伪素数 / Carmichael | `is_prime` 误判 | 用 `gmpy2.is_prime` 的 Miller-Rabin + `is_bpsw_prp` | 分解后 `assert p*q==n` 会暴露 |
| n 由字符串拼接 | `p = int(prefix + rand + suffix, 16)` | 按模板建多项式，Coppersmith 或直接枚举 | 常见于「自定义素数生成」题 |
| 时间锁题 | 明确写「n 无法分解」 | 考的是协议层，不是分解 | 及时止损，别烧整场 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| yafu | 1.34 / 2.0x | 自动调度 factor/siqs/ecm/pm1/fermat |
| cado-nfs | 3.0.0 | 分布式 NFS，100+ 位十进制 |
| msieve | 1.53 | 老牌 QS/NFS，yafu 的后端之一 |
| GMP-ECM | 7.0.5 | 纯 ECM/p-1/p+1，可脚本化批量曲线 |
| PARI/GP | 2.15 | `factorint(n)` 一行分解，交互方便 |
| SageMath | 10.x | `factor(n)`、`small_roots`、格攻击一站式 |
| gmpy2 | 2.1/2.2 | `iroot`、`gcd`、`is_prime` 的高速实现 |
| sympy | 1.12 | `factorint(limit=...)` 做分段试除 |

Pollard rho（Brent 版）+ p-1，纯 gmpy2，可直接跑：

```python
import gmpy2, random
from gmpy2 import gcd, mpz

def pollard_rho(n, seed=2, max_iter=1 << 22):
    """Brent's cycle finding. 期望 O(sqrt(p)) 次模乘。"""
    n = mpz(n)
    if n % 2 == 0:
        return 2
    y, c, m = mpz(seed), mpz(1), mpz(128)
    g, r, q = mpz(1), mpz(1), mpz(1)
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(m, r - k)):
                y = (y * y + c) % n
                q = q * abs(x - y) % n
            g = gcd(q, n)
            k += m
        r *= 2
        if r > max_iter:
            return None
    if g == n:                      # 回退：逐个重算
        while True:
            ys = (ys * ys + c) % n
            g = gcd(abs(x - ys), n)
            if g > 1:
                break
    return int(g) if g != n else None

def pollard_pm1(n, B1=100000):
    """p-1 光滑时有效。B1 越大越慢，但覆盖更大的光滑界。"""
    n = mpz(n)
    a = mpz(2)
    for p in primes_upto(B1):
        pk = p
        while pk * p <= B1:
            pk *= p
        a = pow(a, pk, n)
    g = gcd(a - 1, n)
    return int(g) if 1 < g < n else None

def primes_upto(B):
    sieve = bytearray([1]) * (B + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(B ** 0.5) + 1):
        if sieve[i]:
            sieve[i*i::i] = bytearray(len(sieve[i*i::i]))
    return [i for i in range(2, B + 1) if sieve[i]]

def factor(n, B1=100000):
    n = mpz(n)
    out = []
    for p in primes_upto(10000):     # 先试除
        while n % p == 0:
            out.append(int(p)); n //= p
    while n > 1:
        if gmpy2.is_prime(n):
            out.append(int(n)); break
        d = pollard_pm1(n, B1) or pollard_rho(n)
        if d is None:
            out.append(("unfactored", int(n))); break
        out.append(int(d)); n //= d
    return sorted(out)

if __name__ == "__main__":
    print(factor(9037762929200315810951))
```

Fermat 分解（带连分数加速的简化版）：

```python
import gmpy2
from gmpy2 import isqrt, is_square

def fermat(n, max_iter=1 << 24):
    n = gmpy2.mpz(n)
    if n % 2 == 0:
        return 2, int(n // 2)
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        if is_square(b2):
            b = isqrt(b2)
            return int(a - b), int(a + b)
        a += 1
    return None

if __name__ == "__main__":
    p, q = 1000000007, 1000000009
    print(fermat(p * q))     # 迭代 ~ 数步即出
```

GMP-ECM 逐级扫描（bash，比赛时按顺序跑，命中即停）：

```bash
N=$(cat n.txt)
for cfg in "11000 100" "50000 300" "250000 700" "1000000 1800"; do
  set -- $cfg
  echo "[*] B1=$1 curves=$2"
  echo "$N" | ecm -c $2 $1 && break
done
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 `n` 当十进制读入 | 分解结果 `p*q != n` | `assert p*q == n`，并打印 `n.bit_length()` 对照题面 |
| Fermat 只试几十次就放弃 | 差一点就出结果 | 打印迭代次数与 `(p+q)/2-isqrt(n)` 的量级 |
| rho 在小因子上死循环 | `max_iter` 到了返回 None | 加 `max_iter` 上限并换 `c` 重试，或先试除到 10^5 |
| p-1 的 B1 设太小 | 明明光滑却捞不到 | 用 `-pm1 1e7` 与 `-pm1 1e8` 各跑一次对比 |
| ECM 曲线数不足 | 概率性失败被当成无解 | 每级至少 `-c 100`，30 位因子建议 700 条 |
| 多因子模漏了 phi 项 | 私钥解出的明文是乱码 | `phi = prod(pi-1)`，逐一检查因子个数 |
| Sage `factor` 静默超时 | 没有输出也没有错误 | 外面套 `alarm()` 或改用 yafu 的显式算法 |
| 忽略 `gcd(e, phi) != 1` | `pow(e,-1,phi)` 抛异常 | 先 `print(gcd(e,phi))`，非 1 时走开方分支 |
| 分解出合数因子 | `is_prime` 未复查 | 每个因子过一遍 `gmpy2.is_prime`，合数继续分解 |
| 输出用 `//` 丢掉精度 | 大数被截断 | 全程 `gmpy2.mpz`，不要混用 float |
| cado-nfs 中途 Ctrl-C | workdir 缺文件，续算失败 | 用 `--workdir` 固定目录，别删中间产物 |
| 把 prp 当成确定素数 | 极小概率出错 | 最终 `assert p*q==n` 兜底 |

## 进阶方向

- **Coppersmith 自动化**：把「已知 p 的高/低位」统一成 `f(x) = p0 + x` 的小根问题，Sage 的 `small_roots(X=2^k, beta=0.5)` 参数选择是主要门槛。
- **批量 GCD 树**：n 数量到几百时，用乘积树 + 一次大 gcd 代替 O(k^2)，参考 `fastgcd` 与 `batchgcd` 实现。
- **ECM 参数调优**：按 GMP-ECM 官方表选 `(B1, curves)`，40 位因子用 `B1=3e6, 9000 curves` 量级；多机时用 `-q` 静默 + 退出码驱动调度。
- **NFS 多项式选择**：cado-nfs 的 `polyselect` 阶段对总耗时影响可达 20%，CTF 里通常用默认参数即可，不必手调。
- **非 RSA 场景的分解**：DSA 的 `p-1` 光滑、Paillier 的 `n` 分解、格密码的模数，都可复用本文工具链，只是后续步骤不同。

## 参考来源

1. [yafu (bbuhrow/yafu)](https://github.com/bbuhrow/yafu) — 访问于 2026-12-08
2. [cado-nfs (INRIA)](https://gitlab.inria.fr/cado-nfs/cado-nfs) — 访问于 2026-12-08
3. [GMP-ECM](https://gitlab.inria.fr/zimmerma/ecm) — 访问于 2026-12-08
4. [msieve](https://github.com/radii/msieve) — 访问于 2026-12-08
5. [PARI/GP documentation](https://pari.math.u-bordeaux.fr/doc.html) — 访问于 2026-12-08
6. [SageMath reference manual](https://doc.sagemath.org/html/en/reference/) — 访问于 2026-12-08
7. [RSA Factoring Challenge](https://en.wikipedia.org/wiki/RSA_numbers) — 访问于 2026-12-08
8. [gmpy2 documentation](https://gmpy2.readthedocs.io/en/latest/) — 访问于 2026-12-08
