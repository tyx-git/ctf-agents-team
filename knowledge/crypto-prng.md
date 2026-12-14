---
title: CTF Crypto - PRNG 预测与状态恢复
categories:
  - crypto
topics:
  - MT19937
  - LCG
  - Java Random
  - Dual_EC_DRBG
  - RC4
  - 时间种子
signals:
  - mt19937
  - mersenne twister
  - untemper
  - randcrack
  - lcg
  - java.util.Random
  - dual_ec_drbg
  - rc4
  - seed
  - predictable
load_when: 题目连续给出随机数输出、种子疑似时间戳或固定值，或密钥、token、nonce 由 rand()/Random/RC4 派生，需要恢复内部状态并预测后续值。
---

# CTF Crypto - PRNG 预测与状态恢复

> **适用版本**: CPython 3.8–3.13, libstdc++ 11–14 / MSVC 19.x `<random>`, OpenJDK 8–21, randcrack 0.3.x, gmpy2 2.2
> **最后更新**: 2026-11-28
> **覆盖**: MT19937 状态恢复、Python 与 C++ 实现差异、LCG 参数恢复、Java Random、Dual_EC_DRBG、RC4 与时间种子
> **参考**: Wikipedia Mersenne Twister, cppreference `<random>`, CPython random.py, OpenJDK Random.java, Dual EC 论文

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [MT19937 状态机与 temper](#mt19937-状态机与-temper)
  - [从 624 个输出恢复状态](#从-624-个输出恢复状态)
  - [不同语言实现的 MT19937 差异](#不同语言实现的-mt19937-差异)
  - [少于 624 个输出的场景](#少于-624-个输出的场景)
  - [LCG 参数恢复](#lcg-参数恢复)
  - [Java Random 与 48 位截断 LCG](#java-random-与-48-位截断-lcg)
  - [Dual_EC_DRBG 与后门](#dual_ec_drbg-与后门)
  - [RC4 与时间种子](#rc4-与时间种子)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：确认 PRNG 类型](#step-1确认-prng-类型)
  - [Step 2：整理输出与已知明文](#step-2整理输出与已知明文)
  - [Step 3：恢复状态或种子](#step-3恢复状态或种子)
  - [Step 4：预测并验证](#step-4预测并验证)
  - [Step 5：还原密钥或明文](#step-5还原密钥或明文)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

PRNG 题的第一信号是：随机数被直接打印，或被拿去当密钥、掩码、token、验证码。看到 `random`、`rand`、`mt_rand`、`Random`、`srand(time(NULL))` 这类来源，先假设它可预测。

五分钟内要完成的事：

1. 读源码或反汇编，找算法常量：`0x9908b0df`（MT19937）、`0x5DEECE66D`（Java）、`1103515245`（glibc rand）、`6364136223846793005`（Knuth LCG）。
2. 确认输出粒度：是原始 32-bit 字、截断位、浮点数，还是映射到字符集/模数后的值。
3. 数一下能拿到多少连续输出，是否达到 624（MT）或 3（LCG）的门槛。
4. 找种子来源：时间戳、PID、固定字符串、`os.urandom`，还是题目给定。
5. 找已知明文或已知输出：`flag{`、协议头、固定 padding，用来验证预测。

| 观察到的情况 | 判断 | 主攻方向 |
|--------------|------|----------|
| 624 个连续 32-bit 输出 | MT19937 裸流 | untemper 后直接克隆状态 |
| 输出是 `0.x` 浮点或 `randint` 结果 | 经过高层 API 变换 | 先反推原始 32-bit 字 |
| 线性递推、模数已知或未知 | LCG | 差分求 `a`，gcd 技巧求模数 |
| Java/PHP/.NET 生成的 token、重置密码 | 语言内置 PRNG | 48-bit 状态恢复；mt_rand 种子 |
| 密钥 = 时间戳字符串 | 时间种子 | 时间窗内爆破种子，用已知明文校验 |
| 密钥流由 RC4 生成、IV 可疑 | 流密码误用 | 密钥重用 XOR；弱 IV 恢复密钥 |
| 椭圆曲线参数 + 30 字节输出 + 常数点 | Dual_EC_DRBG | 已知 `d` 时枚举 2^16 分支 |

## 核心知识点

### MT19937 状态机与 temper

MT19937 的状态是 624 个 32-bit 字加一个索引，周期 2^19937−1。每输出 624 次触发一次 twist，把整块状态推进一格：

```text
x = (state[i] & 0x80000000) | (state[i+1] & 0x7fffffff)
state[i] = state[i+397] ^ (x >> 1) ^ (0x9908b0df if x & 1 else 0)
```

输出前再做一次 temper，四步移位异或，全部是双射：

```python
def temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9d2c5680
    y ^= (y << 15) & 0xefc60000
    y ^= y >> 18
    return y & 0xffffffff
```

逆函数不能写成 `y ^ (y >> 11)`：右移异或会把高位"渗"到低位，必须按位从高到低还原；左移异或则相反，从低到高。下面的实现逐位复原，对任意 32-bit 输入都成立：

```python
def undo_right(y, s):                 # 逆 y ^= y >> s
    x = 0
    for i in range(31, -1, -1):
        b = (y >> i) & 1
        if i + s < 32:
            b ^= (x >> (i + s)) & 1
        x |= b << i
    return x

def undo_left(y, s, mask):            # 逆 y ^= (y << s) & mask
    x = 0
    for i in range(32):
        b = (y >> i) & 1
        if i - s >= 0 and (mask >> i) & 1:
            b ^= (x >> (i - s)) & 1
        x |= b << i
    return x

def untemper(y):
    y = undo_right(y, 18)
    y = undo_left(y, 15, 0xefc60000)
    y = undo_left(y, 7, 0x9d2c5680)
    return undo_right(y, 11)
```

`mt19937_64` 是另一个引擎：状态 312 个 64-bit 字，temper 移位为 29/17/37，上面四个常量全部不适用。

### 从 624 个输出恢复状态

拿到 624 个连续的原始 32-bit 输出后，逐个 untemper 就得到整块状态；再构造一个 `Random` 并设置内部状态即可预测。CPython 用 `setstate`，元组第一位是版本 3，第三位 `624` 表示"下次取数先 twist"：

```python
import random
st = [untemper(v) for v in leak[:624]]
g = random.Random()
g.setstate((3, tuple(st + [624]), None))
assert g.getrandbits(32) == leak[624]      # 需要至少 625 个值才能校验
print([g.getrandbits(32) for _ in range(4)])   # 应等于 leak[625:629]
```

如果不想依赖 CPython 内部状态，也可以自己实现 twist 往前推，或者用 randcrack 的 `predict_getrandbits`。注意 randcrack 要求提交的是 `getrandbits(32)` 语义的值，`randint`、`random()`、字符映射都必须先还原成原始字，否则喂进去的是"错位的状态"。

### 不同语言实现的 MT19937 差异

同为 MT19937，播种方式不同会导致"同种子不同流"，这是跨语言搬状态最常见的翻车点：

| 实现 | 种子初始化 | 输出变换 | 坑 |
|------|-----------|----------|----|
| CPython `random` | `seed(int)` 走 init_by_array（种子按 32-bit 小端分块）；无参用 `os.urandom`；str/bytes 先 sha512 | `getrandbits(32)` 即裸流；`random()` 拼 53 bit | 与 C++ 同种子序列不同 |
| C++ `std::mt19937` | `seed(uint32)` 走 init_genrand：`state[0]=seed`，`state[i]=1812433253*(state[i-1]^(state[i-1]>>30))+i` | `operator()` 返回 temper 后的 32-bit | `uniform_int_distribution` 在 libstdc++/libc++/MSVC 下算法不同，不能假设缩放关系 |
| numpy `RandomState` | 标量种子走 init_genrand（与 C++ 一致）；数组种子走 init_by_array | `randint(0, 2**32, dtype=uint32)` 是裸流 | `default_rng` 是 PCG64，不是 MT |
| PHP `mt_rand` | `mt_srand(int)` 取 32-bit 种子 | 输出随 `mt_rand(min,max)` 的取模方式变化 | 7.1 起算法有修正；未调用 `mt_srand` 时用内部熵 |

实测可以确认两条流确实不同（同一"种子 0"）：

```text
CPython random.Random(0).getrandbits(32) -> 3626764237, 1654615998, 3255389356
std::mt19937(0) / numpy RandomState(0)  -> 2357136044, 2546248239, 3071714933
```

C++ 标准还规定：默认种子 5489 的第 10000 次输出必须是 `4123659995`，可用来确认目标二进制没有魔改引擎。

另外，C++ 的 `std::uniform_int_distribution` 不属于引擎，跨标准库实现不一致；CTF 里遇到 C++ 程序，优先从反汇编里读它实际用的缩放公式，而不是猜。

### 少于 624 个输出的场景

- **浮点输出**：`random.random()` 由两个原始字拼成 53 bit，公式为 `((a >> 5) * 2**26 + (b >> 6)) / 2**53`。每个 double 只泄露两个字的 27/26 位高位，低 5/6 位未知，需要枚举 2^11 组合再用后续输出筛选。
- **截断输出**：只给高位或低位时，恢复状态是 CVP/HNP 问题，用格（fpylll/Sage）或分支定界求解，工具如 LattiCG。
- **小种子空间**：时间戳、PID、4 位 PIN、固定字符串，直接爆破种子比恢复状态快得多。
- **块错位**：有 1248 个输出但不知道块起点时，枚举错位量 0..623，对每个候选 untemper 后 twist 一次，用后半段校验。

### LCG 参数恢复

线性同余发生器 `x_{n+1} = a·x_n + c mod m`。已知模数时，用三个连续输出：

```text
a = (x2 - x1) · (x1 - x0)^(-1) mod m
c = (x1 - a·x0) mod m
```

模数未知时，利用二阶差分不变量：令 `t_i = x_{i+1} - x_i`，则 `m | t_{i+1}·t_{i-1} - t_i^2`，对多组取 gcd 即可：

```python
from math import gcd

def recover_lcg(xs, m=None):
    t = [b - a for a, b in zip(xs, xs[1:])]
    if m is None:
        m = 0
        for i in range(1, len(t) - 1):
            m = gcd(m, t[i+1] * t[i-1] - t[i] * t[i])
    a = (t[1] * pow(t[0], -1, m)) % m        # Python 3.8+ 支持模逆
    c = (xs[1] - a * xs[0]) % m
    assert all((a * xs[i] + c) % m == xs[i+1] for i in range(len(xs) - 1))
    return a, c, m
```

`gcd` 的结果可能是 `m` 的小倍数（模数为 2 的幂时尤其常见），需要按已知位宽取出真正的因子；若 `gcd(t[0], m) != 1` 则无逆元，换相邻三项或换一组。

### Java Random 与 48 位截断 LCG

`java.util.Random` 是 48-bit LCG：`A = 0x5DEECE66D`，`C = 0xB`，`M = 2^48`。`next(bits)` 返回新状态的高 `bits` 位：

```text
nextseed = (oldseed * A + C) & (2^48 - 1)
return nextseed >>> (48 - bits)
```

关键推论：

- `nextInt()` 等价 `next(32)`，直接泄露 32 位，剩下 16 位未知；两个连续输出即可爆破 2^16 找回状态。
- `nextInt(bound)` 在 bound 为 2 的幂时返回 `(bound * next(31)) >> 31`；否则走拒绝采样取模，泄露更少，bound 为奇数时要用格或 MITM。
- `new Random(seed)` 并不是直接使用种子，而是 `(seed ^ A) & (2^48-1)`。
- OpenJDK 8+ 的 `new Random()` 用 `seedUniquifier() ^ System.nanoTime()`，不能只按 `currentTimeMillis` 猜；毫秒种子多见于老版本、Android 或显式 `new Random(System.currentTimeMillis())`。

```python
A, C, M = 0x5DEECE66D, 0xB, 1 << 48

def java_next(s):
    s = (s * A + C) & (M - 1)
    return s, s >> 16                      # nextInt() 取高 32 位

def java_state(o0, o1):                    # 两个连续 nextInt() 输出
    for low in range(1 << 16):
        s0 = (o0 << 16) | low
        if (((s0 * A + C) & (M - 1)) >> 16) == o1:
            return s0
```

`nextDouble()` 是 `(((long)next(26) << 27) + next(27)) / 2^53`，两次调用消耗两个状态，反推时要按这个切分。

### Dual_EC_DRBG 与后门

Dual_EC_DRBG 用 P-256 上的两个点 `P`、`Q` 构造 DRBG，`Q = d·P`，`d` 由标准制定方掌握：

- 状态更新：`s_{i+1} = x(s_i · P)`，取 x 坐标并丢弃低 16 bit（保留 240 bit）。
- 输出：`r_i = x(s_{i+1} · Q)`，截断到 30 字节。
- 后门：知道 `d` 时，从 `r_i` 枚举 2^16 个可能的 x 坐标补全点 `R`，则 `x(d^{-1}·R)` 就是新状态 `s_{i+1}`，此后可预测全部输出；不知道 `d` 只能解 ECDLP。
- `Q` 的生成方式从未公开；SP 800-90A Rev.1（2015）已移除该 DRBG；Juniper ScreenOS 事件中被实际利用。

CTF 变体通常给 `d`、给 `Q = d·P` 的关系，或把曲线换成小素数域（直接建表遍历所有点）。P-256 的 `p ≡ 3 (mod 4)`，解压点只需要一个模幂：

```python
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

def x_to_point(x):
    rhs = (x**3 - 3 * x + b) % p
    y = pow(rhs, (p + 1) // 4, p)
    return y if (y * y - rhs) % p == 0 else None
```

攻击循环：`for low in range(1 << 16): R = x_to_point((r << 16) | low)`，对非 `None` 的 `R` 计算 `d^{-1}·R`，取 x 坐标作为候选状态，用下一个输出校验。

### RC4 与时间种子

RC4 的 KSA 把密钥揉进 256 字节置换，PRGA 每字节输出一个置换项。它本身不是 PRNG，但常被当作密钥流发生器，问题集中在两处：

- **密钥重用**：同一密钥流加密两段明文，`c1 ^ c2 = m1 ^ m2`，直接抵消。
- **弱 IV**：WEP 用 `IV || key` 当密钥，24-bit IV 在约 5000 个包后就会碰撞，且 FMS 攻击能从前几个字节恢复密钥。
- **统计偏差**：第一个输出字节为 0 的概率约为 2/256（第二字节同理），远高于均匀分布，长密钥流上的偏差可导致明文恢复。

时间种子是另一半战场：`srand(time(NULL))`、`mt_srand(time())`、`new Random(Environment.TickCount)`、甚至 `key = str(int(time.time()))`。种子空间就是时间窗内的秒数，几百到几千次爆破即可，关键是拿到一个已知明文做校验。

```python
def rc4(key, data):
    S, j = list(range(256)), 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for ch in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(ch ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

assert rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"   # 官方测试向量
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（MT19937 状态机与 LCG 递推是否仍成立）｜L2 实现/库层（CPython 的 random、numpy 的 bit generator、java.util.Random、libstdc++ 与 MSVC 的 mt19937）｜L3 工具/环境层（randcrack、Dual_EC 的移除、RC4 进 legacy provider）｜L4 题型/出题层（裸 624 输出还是截断与浮点之后的输出）。
- **L1｜MT19937 的 624 字状态恢复**：仍然成立。状态机与 temper 自 1997 年未变，CPython 的 random、PHP 的 mt_rand、std::mt19937 是同一套；randcrack 0.3 仍按 624 个连续 32 位字喂状态，判据不变，难点只在拿到连续的原始字而不是被截断或映射过的值。
- **L2｜CPython 的 random.seed(int) 走 init_by_array**：仍然成立。3.8–3.13 都是 version=2 的 init_by_array，不是 C 的 srand，所以拿 C 版 MT 复现 Python 序列必然错；复现要用 random.Random(seed)，跨语言时先确认种子注入函数而不是只对齐种子值。
- **L2｜numpy 的 bit generator 分叉**：窗口收窄。np.random.default_rng() 自 numpy 1.17 起默认 PCG64，已经不能用 untemper 恢复；而 np.random.RandomState 与 np.random.rand 仍是 MT19937，判据是看代码里用的是 RandomState 还是 default_rng。
- **L2｜java.util.Random 的 48 位 LCG**：条件可用。next(31) 的截断 LCG 恢复没变，但 Java 17（2021-09，JEP 356）引入 RandomGenerator 接口，新代码可能用 L64X128MixRandom 一类算法；先看类名是不是 java.util.Random 或 ThreadLocalRandom，再决定能不能套 48 位恢复。
- **L2｜C++ random 的跨实现差异**：窗口收窄。std::mt19937 的 seed(uint32_t) 是标准化的 init_genrand，但 seed_seq 版本、以及 MinGW 下 random_device 恒定的实现，会让同一种子在 libstdc++ 13 或 14 与 MSVC 19.x 上产出不同序列；跨平台复现必须锁实现，不能只锁种子。
- **L1｜Dual_EC_DRBG**：仅历史题。SP 800-90A Rev.1（2015-06）已移除该 DRBG，OpenSSL 更早就删了；今天只出现在自实现题里，判据仍是 30 字节输出、常数点 P 与 Q、已知 Q 的离散对数，枚举高 16 位分支的做法没变。
- **L2｜RC4 的可用性**：窗口收窄。RFC 7465（2015-02）禁止 TLS 使用 RC4，OpenSSL 3.0（2021-09）把它挪进 legacy provider，openssl enc -rc4 默认直接报 unknown cipher；CTF 里的 RC4 题都是自实现或直接给密钥流，不依赖系统库。
- **L3｜时间种子爆破**：仍然成立。srand(time(NULL)) 或 int(time.time()) 的时间窗仍可枚举，按正负 300 秒扫一遍配合已知明文 flag{ 校验即可；前提是题面能给出大致时间（文件名、date 输出、比赛公告），给不出就退回固定种子字典。
- **L4｜题型迁移**：仍然成立。2016–2020 的给 624 个输出裸题在 2023–2026 已基本绝迹，改成给截断位、浮点或模运算后的值，untemper 仍是核心但预处理占了主要工作量；看到 0 到 1 之间的小数先反推 32 位字，别直接套逆函数。
- **验证**：python -c "import random; r=random.Random(0); print([r.getrandbits(32) for _ in range(3)])" 与目标实现的同种子输出逐字比对，再用 python -c "import numpy; print(numpy.__version__, type(numpy.random.default_rng().bit_generator).__name__)" 确认是 PCG64 还是 MT19937，两步都对上才说明本文的恢复路径在当前环境成立。

## 攻击链与解题流程

### Step 1：确认 PRNG 类型

先找常量，再找调用点。`grep -a` 二进制里的 `0x9908b0df`、`0x5deece66d`、`1103515245`，或看 Python 源码里 `random.seed(...)` 的参数来源。同时确认输出是否经过取模、字符映射、浮点转换——这决定了要还原到哪一层。

### Step 2：整理输出与已知明文

把输出按"每个原始 32-bit 字"重新对齐，标注是否有拒绝采样造成的跳过。收集已知明文（`flag{`、magic、JSON 前缀）和时间线索（服务器时间、文件 mtime、HTTP `Date` 头）。

### Step 3：恢复状态或种子

- MT19937：624 个原始字 → untemper → `setstate`；块错位就枚举偏移。
- LCG：3 个连续值求 `a`、`c`；模数未知用 gcd 技巧。
- Java：2 个 `nextInt()` 爆破 2^16；`nextInt(bound)` 走格或 MITM。
- 时间种子：在 `[t0-Δ, t0+Δ]` 内爆破，Δ 取几分钟到一天。

### Step 4：预测并验证

先验证已知的下一段输出，再往后推。验证失败优先怀疑三件事：块错位、输出被变换过、种子初始化方式与假设不同（见上文对照表）。

### Step 5：还原密钥或明文

密钥流 XOR 回密文；伪造 token 或验证码；恢复被 PRNG 生成的 AES-CTR nonce 后解全部密文。此时攻击已经回到常规密码分析，随机性只提供入口。

## 常见变体与绕过

- **输出取模**：`rand() % 1000`、`randint(1, 6)` 只保留部分信息，先还原"取模前的值"再用格或分支定界。
- **只给高位/低位**：MT 截断走 CVP；Java `nextInt(bound)` 用 2^16 分支或格。
- **种子混入常量**：`seed(time ^ 0xdeadbeef)` 这类仍可爆破，把常量并进候选生成即可。
- **fork 后不重新播种**：父子进程共享同一随机流，可作为对齐块起点的参照。
- **RC4-drop-n**：跳过前 n 字节再比较，n 常见 256/768/3072。
- **PHP 版本差异**：7.1 前后 `mt_rand` 算法不同，先确认版本；未调用 `mt_srand` 时不可预测。
- **.NET `Random`**：减法发生器，种子默认 `Environment.TickCount`，按毫秒窗爆破。
- **V8 `Math.random`**：xorshift128+，5 个连续 double 可恢复状态，属于另一套工具链。
- **多 PRNG 混用**：分别恢复，注意两者消耗顺序与交叉调用，别把 A 的输出当 B 的状态。

## 工具与脚本模板

```bash
pip install randcrack z3-solver pycryptodome gmpy2
```

randcrack 的最短路径（输入必须是裸 32-bit 字）：

```python
from randcrack import RandCrack
rc = RandCrack()
for v in leak[:624]:
    rc.submit(v)
print(rc.predict_getrandbits(32))     # 第 625 个输出
```

手动恢复 + 交叉验证模板：

```python
import random
st = [untemper(v) for v in leak[:624]]
g = random.Random()
g.setstate((3, tuple(st + [624]), None))
print([g.getrandbits(32) for _ in range(4)])    # 与 leak[624:628] 对比
```

C++ 侧取样，用来确认目标引擎的裸流（也用于验证上面的常量）：

```cpp
#include <cstdio>
#include <random>
int main(void) {
    std::mt19937 g(0);
    for (int i = 0; i < 3; i++) std::printf("%u\n", g());
    return 0;
}
// 输出 2357136044 / 2546248239 / 3071714933
```

时间种子爆破骨架：

```python
for seed in range(t0 - 600, t0 + 600):
    ks = rc4(str(seed).encode(), ct[:16])
    if ks == known_plain[:16]:
        print("seed =", seed)
        break
```

Dual_EC 的关键一步已在上文给出：`x_to_point` 解压候选点，再乘 `d^{-1}` 取 x 坐标，用下一段输出筛掉错误分支。

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| 预测值与实际不符 | 624 个输出不是块起点 | 取 1248 个输出枚举错位，或从播种后第一个输出开始收 |
| 同种子序列对不上 | CPython 用 init_by_array，C++ 用 init_genrand | 按各自实现初始化，不要跨语言搬状态 |
| `getrandbits(32)` 能恢复，`randint` 不行 | 高层 API 有拒绝采样/取模 | 先反推原始字，或直接用候选状态整体校验 |
| Java 只给 `nextInt(bound)` | 高位截断 + 拒绝采样 | 用格/MITM，先确认 bound 是否为 2 的幂 |
| 时间爆破全失败 | 时区/时钟偏移；`new Random()` 用 nanoTime | 扩大窗口；改用状态恢复而非猜种子 |
| 求出的 `a` 代不回原序列 | `gcd(x1-x0, m) != 1` 或 gcd 返回 m 的倍数 | 多取几组三元组，对 gcd 取因子 |
| Dual_EC 解压全失败 | 候选 x 不在曲线上 | 只保留 `x_to_point` 非 None 的分支，用下一输出筛 |
| RC4 解出乱码 | 密钥编码错、漏了 drop-n | 试 bytes/hex 两种密钥，补 drop 偏移 |

验证顺序固定为：本地同种子重放 → 对比已知输出 → 预测下一段 → 再解密。每一步都保留种子与输出片段，出问题时能定位到是初始化、对齐还是变换。

## 进阶方向

- 格与截断 PRNG：HNP/CVP 建模，见 `knowledge/lattice-crypto.md`。
- Dual_EC 的完整后门推导与 SP 800-90A Rev.1 的移除理由，是"标准中的随机性"最好的案例。
- 现代发生器：PCG64（numpy `default_rng`）、`xoshiro256**`、ChaCha20，恢复思路与 MT 完全不同。
- 熵源攻击：时间、PID、MAC、ASLR 提供的熵远小于 48/19937 bit，可作为种子搜索的先验。
- 与 `knowledge/crypto-rsa.md` 中的 DSA/ECDSA nonce 复用属于同一类"随机性失败"，攻击入口不同但结论一致：随机数一旦可预测，密钥就不再是秘密。

## 参考来源

- [Mersenne Twister - Wikipedia](https://en.wikipedia.org/wiki/Mersenne_Twister) — 访问于 2026-11-28
- [std::mersenne_twister_engine - cppreference](https://en.cppreference.com/w/cpp/numeric/random/mersenne_twister_engine) — 访问于 2026-11-28
- [CPython Lib/random.py](https://github.com/python/cpython/blob/main/Lib/random.py) — 访问于 2026-11-28
- [Python random 模块文档](https://docs.python.org/3/library/random.html) — 访问于 2026-11-28
- [OpenJDK java.util.Random 源码](https://github.com/openjdk/jdk19/blob/967a28c3d85fdde6d5eb48aa0edd8f7597772469/src/java.base/share/classes/java/util/Random.java) — 访问于 2026-11-28
- [java.util.Random API 文档](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html) — 访问于 2026-11-28
- [Cracking the Odd Case of Randomness in Java - elttam](https://www.elttam.com/blog/cracking-randomness-in-java) — 访问于 2026-11-28
- [LattiCG: recovering Java Random seeds with lattice reduction](https://github.com/mjtb49/LattiCG) — 访问于 2026-11-28
- [Dual_EC_DRBG - Wikipedia](https://en.wikipedia.org/wiki/Dual_EC_DRBG) — 访问于 2026-11-28
- [Dual EC: A Standardized Back Door (eprint 2015/767)](https://eprint.iacr.org/2015/767) — 访问于 2026-11-28
- [NIST SP 800-90A Rev.1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final) — 访问于 2026-11-28
- [randcrack: Python random module cracker](https://github.com/tna0y/Python-random-module-cracker) — 访问于 2026-11-28
- [RC4 - Wikipedia](https://en.wikipedia.org/wiki/RC4) — 访问于 2026-11-28
- [Weaknesses in the Key Scheduling Algorithm of RC4 (FMS)](https://www.cs.cornell.edu/people/egs/615/rc4_ksaproc.pdf) — 访问于 2026-11-28
- [Breaking PHP's mt_rand() with 2 values - Lexfo](https://blog.lexfo.fr/php-mt-rand-prediction.html) — 访问于 2026-11-28
- [Predicting the next Math.random() in Java](https://franklinta.com/2014/08/31/predicting-the-next-math-random-in-java) — 访问于 2026-11-28
