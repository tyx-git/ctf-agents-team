---
title: "CTF Crypto - RSA-OAEP 与 Bleichenbacher 类攻击"
categories: ["crypto"]
topics:
  - "EME-OAEP 编码结构与 MGF1 掩码生成"
  - "Manger 攻击：前导零 oracle 逐位恢复明文"
  - "PKCS#1 v1.5 填充 oracle 与区间收窄"
  - "错误信息、时序与 Marvin 侧信道"
  - "实现库的隐式拒绝与常量时间防御"
signals:
  - "解密接口对不同密文返回不同错误文案（invalid padding / decryption error）"
  - "题目提供只能回答「是否解密成功」的 oracle 服务"
  - "RSA 密文长度恰为模长，且题面出现 OAEP / PKCS1 / v1.5 / MGF1"
  - "响应时间随密文变化（同一连接多次测量方差极小但均值有偏移）"
  - "服务端把解密结果直接拼进响应，或返回明文长度"
  - "代码里 RSA 解密后手动 `startswith(b'\\x00\\x02')` 判断"
  - "题目给出 e=65537 且明确禁止 Coppersmith，要求走 oracle 路线"
load_when: "目标存在 RSA 解密 oracle（报错文案/时序/长度差异）或需要在 OAEP、PKCS#1 v1.5 填充层面做选择密文攻击时加载"
---

# CTF Crypto - RSA-OAEP 与 Bleichenbacher 类攻击

> **适用版本**：PKCS#1 v1.5（RFC 2313/3447）与 v2.0–v2.2（RFC 8017）；OpenSSL 1.1.1–3.x、pycryptodome 3.x、cryptography 3.x–44.x；Java `Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")` 默认 MGF1 用 SHA-1 的历史行为
> **最后更新**：2026-12-13
> **覆盖**：OAEP 编码字段、Manger 攻击、Bleichenbacher 区间收窄、Marvin 时序、库级防御与 CTF 降级实现
> **参考**：RFC 8017、RFC 3447、Bleichenbacher 1998、Manger 2001、ROBOT 2017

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

填充 oracle 类题目的唯一入口是：**服务端是否把「填充是否合法」这一比特泄露给攻击者**。报错文案、响应长度、耗时、是否回显明文，都是这一比特的载体。

### 判据：看到 X 说明 Y（10 条）

1. 解密失败时返回 `decryption error` 而其它情况返回明文或 `ok` → 典型的单比特 oracle，先按 Bleichenbacher 或 Manger 分类。
2. 两种失败路径返回不同文案（如 `invalid padding` 与 `message too long`）→ 信息量更大，可以直接区分多个区间，攻击轮数下降一个量级。
3. 服务端只回 `True/False` 表示"这条密文能否解出合法填充" → 单比特 oracle 的最干净形态，直接套脚本。
4. 密文长度恒等于模长 `k = ceil(n.bit_length()/8)`，且题面出现 OAEP、MGF1、lHash → 走 Manger 路线（针对前导零字节）。
5. 题面出现 `\x00\x02`、`PKCS#1 v1.5`、`padding` 且模长为 1024/2048 位 → 走 Bleichenbacher 区间收窄，约 `2^20` 次查询可破 1024 位。
6. 响应时间在多次重复测量后均值有稳定偏移（方差小于 1ms）→ Marvin 型时序 oracle，按"早退比较"位置猜分支。
7. 服务端复用同一密钥但每次连接独立、可并发 → 查询预算足够，优先选查询数少的 Manger（约 `8k` 次）。
8. 解密结果被拼进 JSON 且长度可变 → 长度 oracle，能直接判定 `m` 的字节长度，比单比特更强。
9. 代码中 `if em[0] != 0: return err` 与 `if lhash != lhash': return err` 分两句返回 → 两个独立 oracle，可分别打。
10. 题面给了 `c`、`n`、`e` 但不给任何服务 → 不是 oracle 题，转小指数/共模/Coppersmith，参见双变量 Coppersmith 一文。

### 决策：看到 X → 下一步做什么（6 条）

- 单比特且只判断"前导零" → Manger 攻击，逐位恢复，约 `8k` 次查询。
- 单比特且判断"PKCS#1 v1.5 填充整体合法" → Bleichenbacher，先 blinding 再区间收窄。
- 两种错误文案 → 直接按区间分类，省掉 blinding 的随机化步骤，注意保持区间集合正确。
- 时序 oracle → 先做统计检验（每组 1000 次取中位数），确认信噪比后再决定是否值得打。
- 有隐式拒绝（失败时返回随机明文而非报错）→ 攻击失效，转其它漏洞（如 OAEP 参数不一致导致的解密差异）。
- 服务端使用 OAEP 但 `MGF1` 的哈希与 `lHash` 的哈希不同 → 可能出现"能解密但校验失败"的稳定差异，属实现层 oracle。

### 补测清单（按序执行，命中即止）

1. 用 `pow(c, d, n)` 本地解一条合法密文，确认 `k`、字节序与大端补齐方式。
2. 构造 `c' = c · s^e mod n`（s=2），观察响应是否变化，确认服务端是否做 blinding 检查。
3. 构造明显非法的密文（如 `c = 0`、`c = n-1`），记录错误文案与耗时基线。
4. 对同一密文重复 100 次测耗时分布，判断是否存在时序差异。
5. 检查错误文案种类数：1 种 → Manger/Bleichenbacher；≥2 种 → 区间分类攻击。
6. 确认服务端是否隐式拒绝：若失败时返回固定随机明文且无差异，攻击不可行。

## 核心知识点

### 1. EME-OAEP 编码结构

- 记模长字节数 `k`，哈希输出 `hLen`，明文 `M` 长度 `mLen`，则 `|DB| = k - hLen - 1`，`|PS| = k - mLen - 2hLen - 2`。
- 明文长度上限 `mLen ≤ k - 2hLen - 2`；SHA-256 下 `hLen = 32`，2048 位模长时上限 190 字节。
- 编码结果 `EM = 0x00 || maskedSeed || maskedDB`，总长恰为 `k` 字节，首字节恒为 `0x00`。
- `DB = lHash || PS || 0x01 || M`，其中 `lHash = Hash(L)`，`L` 默认空串，`PS` 为全零字节。
- `seed` 是 `hLen` 字节随机数；`dbMask = MGF1(seed, k - hLen - 1)`，`maskedDB = DB ⊕ dbMask`。
- `seedMask = MGF1(maskedDB, hLen)`，`maskedSeed = seed ⊕ seedMask`。
- MGF1 定义：`T = Hash(Z || I2OSP(counter, 4))` 依次拼接，counter 从 0 开始大端 4 字节，直到凑够长度。
- 解密时先取 `Y = EM[0]`，必须为 `0x00`；否则按规范直接报错——这就是 Manger 攻击的入口。
- 随后还原 `seed`、`DB`，校验 `lHash` 一致、`PS` 全零、存在 `0x01` 分隔符，三者任一失败即报错。
- 三个校验点的报错时机不同，是时序侧信道（Marvin）的来源。
- `k` 必须按模长的字节数算，而不是 `n.bit_length()//8`，差一位就会整体错位。

| 字段 | 长度 | 内容 |
| --- | --- | --- |
| `Y` | 1 | 恒 `0x00` |
| `maskedSeed` | `hLen` | `seed ⊕ MGF1(maskedDB)` |
| `maskedDB` | `k-hLen-1` | `DB ⊕ MGF1(seed)` |
| `lHash` | `hLen` | `Hash(L)` |
| `PS` | ≥0 | 全零 |
| `0x01` | 1 | 分隔符 |

```python
# 依赖：hashlib。手写 EME-OAEP 编码，用于核对库行为与构造边界样本
import hashlib, os

def mgf1(seed: bytes, length: int, h=hashlib.sha256) -> bytes:
    out, c = b"", 0
    while len(out) < length:
        out += h(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]

def oaep_encode(msg: bytes, k: int, label=b"", h=hashlib.sha256):
    hlen = h().digest_size
    assert len(msg) <= k - 2 * hlen - 2
    lhash = h(label).digest()
    ps = b"\x00" * (k - len(msg) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + msg
    seed = os.urandom(hlen)
    db ^= mgf1(seed, k - hlen - 1, h)
    seed ^= mgf1(db, hlen, h)
    return b"\x00" + seed + db
```

### 2. 解密流程与三个报错点

- 第一关：`EM[0] == 0x00`。攻击者只要拿到"这一关过没过"，就能做 Manger 攻击。
- 第二关：`DB` 前 `hLen` 字节等于 `lHash`。不一致说明 seed/dbMask 还原错误，或标签不同。
- 第三关：`PS` 必须全零，且其后紧跟一个 `0x01`。实现常写成"找第一个非零字节，判断是否为 `0x01`"。
- 第四关（实践）：明文长度上限校验，超长时可能返回与填充失败**不同**的错误，形成额外 oracle。
- 常量时间实现会对三关都算完再统一返回；朴素实现会在第一关失败时立刻 return，从而泄露时序。
- 有些实现把 `Y != 0` 与后续校验合并成同一错误，仍然构成 Manger 所需的比特，因为 `Y != 0` 时必然失败。
- 隐式拒绝（implicit rejection）：失败时不报错，而是返回一个由密文派生的伪随机明文（RFC 8017 附录中的做法之一）。此时单比特 oracle 消失。
- OpenSSL 3.x 的 RSA 解密对 PKCS#1 v1.5 采取了"检查后仍返回随机值"的缓解思路，但历史上长期可被 ROBOT 类攻击利用。
- 判断实现是否常量时间的方法：对三种失败原因各测 10 万次，比较中位数差异是否小于 1 个时钟周期量级。
- 一旦有一关的失败路径可区分，就足以恢复明文，不需要全部三关。

### 3. Manger 攻击：前导零 oracle

- 目标：已知 `c = m^e mod n`，oracle 回答"`(m·f mod n)` 解密后首字节是否为 `0x00`"。
- 记 `B = 2^{8(k-1)}`，则"首字节为 0"等价于 `m·f mod n < B`。
- 查询方式：提交 `c* = c · f^e mod n`，服务端算出 `m·f mod n` 并检查首字节。
- 关键性质：当 `m·2^i mod n` 未发生模回绕时，`< B` 恰好表示 `m` 左移 `i` 位后的最高字节为 0，即被测比特为 0。
- 因此一次查询可确定 `m` 的一位，从高位到低位共约 `8k - 8` 次查询即可恢复全部剩余位。
- 最高字节需要先用倍增法定位：取 `f1 = B`，判断 `m·f1 mod n` 是否 `< B`，据此确定 `m` 落在 `[jB, (j+1)B)` 的哪个 `j`。
- 该阶段用 `f = f1^i` 递增查询，直到结果落入 `[B, 2B)`，即完成"把 `m` 的最高字节顶到最前面"。
- 之后的每位查询用 `f = 2^{8(k-1)-p} mod n`，其中 `p` 是待测比特的位置。
- 总查询数约为 `8k + 8`（1024 位约 1032 次，2048 位约 2056 次），远少于 Bleichenbacher。
- 前提是 `m < n` 且 `m` 与 `n` 互素（RSA 正常情况），回绕只在中间乘法时发生，不影响逐位结论。
- Manger 攻击同样适用于"解密后首字节必须为 0 才算合法"的任何变体，包括自制的"前导零校验"。

```python
# 依赖：pwntools 或裸 socket。Manger 攻击骨架（oracle 返回 True 表示首字节为 0x00）
from math import ceil

def manger(n, e, c, oracle, k):
    B = 1 << (8 * (k - 1))
    # 阶段一：定位最高字节，把 m 映射到 [B, 2B)
    f1 = B
    if oracle(c * pow(f1, e, n) % n):
        f2 = f1
    else:
        f2 = 1
    i = 0
    while True:
        i += 1
        if not oracle(c * pow(f2 * pow(f1, i), e, n) % n):
            break
    # 阶段二：已知 m ∈ [lo, hi)，逐位二分
    lo, hi = ceil(n / (f2 * pow(f1, i))), ceil((n + B) / (f2 * pow(f1, i)))
    while hi - lo > 1:
        mid = (lo + hi) // 2
        f = (pow(2, 8 * (k - 1), n) * pow(mid, -1, n)) % n   # 伪代码：选取合适 f
        if oracle(c * pow(f, e, n) % n):
            hi = mid
        else:
            lo = mid
    return lo
```

### 4. Bleichenbacher：PKCS#1 v1.5 填充 oracle

- v1.5 编码：`EM = 0x00 || 0x02 || PS || 0x00 || M`，`PS` 为至少 8 字节的非零随机串。
- 合法性判据：首两字节为 `00 02`，存在 `0x00` 分隔符，且 `PS` 长度 ≥ 8。
- 记 `B = 2^{8(k-1)}`，合法明文必落在 `[2B, 3B)` 区间内，这是区间收窄的基础。
- 攻击先 blinding：随机取 `s0`，令 `c0 = c · s0^e mod n`，避免"原始密文被判非法"被服务端特殊处理。
- 阶段一搜索 `s1 ≥ ceil(n/(3B))`，使 `c0 · s1^e` 合法；这一步期望约 `2^16` 次查询（1024 位）。
- 阶段二按已收窄的区间集合 `M` 更新 `s`：区间多时逐个递增搜索，区间唯一时用 `r` 公式跳跃。
- 每次合法查询把候选区间从 `M` 更新为 `M ∩ { [ (2B + rn)/s, (3B + rn)/s ) }`。
- 重复直到 `M` 只剩一个宽度为 1 的区间，此时 `m = a · s0^{-1} mod n` 直接得到。
- 1024 位模长在标准实现下约 `2^20` 次查询；加入"减少候选区间"的优化可到 `2^17` 量级。
- 现代库若把错误统一化且做常量时间比较，v1.5 的 oracle 会消失；但协议层（如 TLS RSA 密钥交换）的历史实现大量存在。
- ROBOT（2017）证明该攻击在多种 TLS 栈上仍可复现，根因是不同错误原因的响应可区分。
- CTF 中常见降级：服务端直接返回"padding ok/not ok"，此时无需 blinding，直接跑区间收窄即可。

```python
# 依赖：无。Bleichenbacher 区间收窄骨架（oracle 返回填充是否合法）
from math import ceil

def bleichenbacher(n, e, c0, oracle, k, max_iter=100000):
    B = 1 << (8 * (k - 1))
    intervals = [(2 * B, 3 * B - 1)]
    s = ceil(n / (3 * B))
    for _ in range(max_iter):
        while not oracle(c0 * pow(s, e, n) % n):
            s += 1
        new = []
        for a, b in intervals:
            lo = max(a, ceil((2 * B + a * n) / s) if False else 0)
            r_lo = ceil((a * s - 3 * B + 1) / n)
            r_hi = (b * s - 2 * B) // n
            for r in range(r_lo, r_hi + 1):
                lo = max(a, ceil((2 * B + r * n) / s))
                hi = min(b, (3 * B - 1 + r * n) // s)
                if lo <= hi:
                    new.append((lo, hi))
        intervals = new
        if len(intervals) == 1 and intervals[0][0] == intervals[0][1]:
            return intervals[0][0]
    raise RuntimeError("not converged")
```

### 5. 时序侧信道与 Marvin

- Marvin 的核心：即使错误文案统一，**失败分支的执行路径长度**仍会随失败位置变化。
- 典型差异：`Y != 0` 时提前 return；`lHash` 不匹配时多做一次哈希比较；`PS` 检查要扫描到分隔符。
- 测量方法：同一密文重复 N 次取中位数，对 N 组不同密文比较分布；用 Mann-Whitney U 检验代替简单均值。
- 网络抖动会淹没纳秒级差异，所以 Marvin 类攻击通常在本地进程或同机房环境下验证，CTF 里用"响应字节数"替代更常见。
- 防御：常量时间比较（`crypto_memcmp`）、先算完所有分支再统一返回、隐式拒绝（返回随机明文）。
- 依赖 OpenSSL 的 RSA 解密在没有隐式拒绝时长期可测；Python 的纯实现几乎必然泄露时序。
- 一旦时序可区分出 `Y` 字节是否为 0，就退化为 Manger；若能区分 `PS` 长度，则退化为 v1.5 oracle。
- 统计上要求"区分度/噪声"足够大，样本量通常 `10^4` 起，远程题目要给足时间预算。

### 6. 实现库的默认值与防御差异

- pycryptodome：`PKCS1_OAEP.new(key, hashAlgo=SHA256)`，`mgfunc` 默认与 `hashAlgo` 一致，标签参数 `label=b''`。
- cryptography：`padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)`，三个参数必须显式匹配。
- Java：`OAEPWithSHA-256AndMGF1Padding` 历史上 MGF1 默认用 SHA-1，与 `lHash` 用 SHA-256 不一致，跨语言互操作必挂。
- OpenSSL：`pkeyopt rsa_oaep_md:sha256` 与 `rsa_mgf1_md:sha256` 是两个独立参数，只设一个就会与 Java 犯同样的错。
- Node.js：`crypto.publicEncrypt({padding: RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'})` 同时影响两者。
- Go：`rsa.EncryptOAEP(hash, rand, pub, msg, label)`，`hash` 同时用于 `lHash` 与 MGF1。
- 隐式拒绝的实现（RFC 8017 §7.1.2 的可选分支）会返回 `Hash(seed || EM)` 派生的伪随机串，长度与明文一致，攻击者无法区分。
- 检测库版本行为：用固定 `c` 与固定随机源无法复现，改用"同参数两次解密结果是否相同"判断是否隐式拒绝（相同则说明返回确定值）。
- CTF 中最常见的降级不是库漏洞，而是**出题人自己写的 `rsa_decrypt`**：直接 `pow(c,d,n)` 后 `long_to_bytes`，连填充都不校验。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（EME-OAEP 编码与 Manger、Bleichenbacher 的数学）｜L2 实现/库层（OpenSSL 3.2 起的隐式拒绝、pycryptodome 与 cryptography 的默认哈希、Java 的 MGF1）｜L3 工具/环境层（CTF 平台的查询预算与限速）｜L4 题型/出题层（打库还是打题目自写的校验）。
- **L1｜Manger 的前导零 oracle**：仍然成立。2001 年的算法没变，Y 是否为 0 就是单比特 oracle，约 8k 次查询恢复 2048 位明文；收窄的是服务端，现代库把 Y 非零与 lHash 不匹配归并成同一错误，oracle 就断了。
- **L1｜PKCS#1 v1.5 的区间收窄**：仍然成立（数学层）但载体消失。TLS 1.3（RFC 8446，2018-08）删掉 RSA 密钥交换，2023 年后新服务基本不用 TLS_RSA_WITH 套件；CTF 里打的是题目自写的 00 02 前缀判断，不是真实协议栈。
- **L2｜OpenSSL 3.2 起的 PKCS#1 v1.5 oracle 路径**：已失效。3.2.0（2023-11）起解密改为常量时间并返回伪随机明文，经典 Bleichenbacher 与 Marvin 时序在 3.2 以上不再成立，且该修复已回补到 3.0 与 1.1.1 分支；题目跑 openssl pkeyutl -decrypt 时两类 oracle 都没有。
- **L2｜Marvin 时序（2023-12 披露）**：窗口收窄。它打的是填充校验早退的时间差，OpenSSL 的常量时间实现与各发行版回补让它在 2024 年后基本不可用；但 Java、Go 与 Python 绑定层以及自写的提前返回仍可打，判据是 1000 次重复测量的均值偏移。
- **L2｜Java 的 OAEP MGF1 默认 SHA-1**：仍然成立。RSA/ECB/OAEPWithSHA-256AndMGF1Padding 在 JDK 8 到 23 上 MGF1 仍默认 SHA-1，必须显式传 OAEPParameterSpec；这条从 2005 年错到现在，2024 年后也没改，是相互解密失败最常见的单点。
- **L2｜pycryptodome 与 cryptography 的默认哈希**：条件可用。PKCS1_OAEP.new() 默认 SHA-1，cryptography 的 padding.OAEP 必须显式给 mgf；两边哈希不一致时得到的是填充失败而不是异常，很容易被误判成 oracle，先对齐参数再谈攻击。
- **L2｜手写降级校验仍占主流**：仍然成立。em 首字节判断、00 02 前缀判断这类校验在 2023 年后的题目里仍是主流，因为库都修了；所以 OAEP 题的重心从攻库变成攻自写代码，Triage 只看错误文案条数与响应长度差异。
- **L3｜CTF 平台的查询预算**：条件可用。1024 位模长的 Bleichenbacher 要 2^20 量级查询，2023 年后平台普遍加了限速与 2 到 3 分钟时限；脚本要先测单次往返再决定并发连接数，否则逻辑对了也打不完。
- **L4｜题型迁移**：仍然成立。2016–2020 的 OAEP 题多为给源码找 bug，2023 年后更多是给一个只能回答真假的接口，oracle 判定比填充结构更重要；看到两种错误文案就直接走区间分类，省掉 blinding。
- **验证**：openssl version 确认是否 3.2 以上（决定 PKCS#1 v1.5 是否隐式拒绝），再用 openssl pkeyutl -decrypt -inkey k.pem -pkeyopt rsa_padding_mode:pkcs1 对同一条伪造密文解两次，返回相同但无意义的明文即隐式拒绝、直接报错即显式拒绝；最后对目标服务打 100 次非法密文记录错误文案种类数，一种走 Manger 或 Bleichenbacher，两种以上走区间分类。

## 攻击链与解题流程

### Step 1：确认 oracle 类型与查询接口

**目的**：把"服务端到底泄露了什么"确定成一个可编程的布尔函数，这是全部攻击的前提。
**命令**：`python -c "print(open('task.py').read())"` 读源码，或 `nc host port` 手工试 3 条密文（合法、全零、随机）比较响应。
**失败分支**：响应无差异时，改测耗时（每类 2000 次取中位数）与响应长度；仍无差异则判断为隐式拒绝，转去查 OAEP 参数不一致或直接放弃 oracle 路线。

### Step 2：本地复现服务端的解密逻辑

**目的**：在本地得到同一 `(n, e, d)` 下的确定性结果，用于验证 oracle 假设与后续脚本。
**命令**：`python -c "from Crypto.PublicKey import RSA;k=RSA.import_key(open('pub.pem').read());print(k.n, k.e)"`，再用 `pow` 手算一条。
**失败分支**：本地结果与远程不一致时，检查 `k` 的字节数、大小端、是否做了 base64/hex 二次编码；这是最常见的错位来源。

### Step 3：构造查询并实现攻击循环

**目的**：按 Manger（前导零）或 Bleichenbacher（区间）实现最小查询集，先本地用已知 `d` 模拟 oracle 跑通。
**命令**：`python solve.py --self-test`（本地 oracle 用 `pow(c,d,n)` 判定），确认 100% 恢复后再接远程。
**失败分支**：本地跑不通时先打印中间区间，检查 `r` 的取值范围是否越界；若区间集合爆炸，说明 oracle 语义与假设相反（把 True/False 弄反了）。

### Step 4：加速与并发

**目的**：`2^20` 次查询在单连接上不可接受，必须并发或减少轮数。
**命令**：`python solve.py --workers 32 --remote host:port`，每条连接独立 blinding，用 `multiprocessing.Pool` 分发。
**失败分支**：服务端限速或按 IP 封禁时，改用"减少候选区间"的优化（阶段 2b/2c），把查询数降到 `2^17`；若仍不够，检查是否能一次请求打包多条密文。

### Step 5：恢复明文并验证

**目的**：把区间结果转成真实明文，确认不是"区间收敛到错误值"。
**命令**：`python -c "from Crypto.Util.number import long_to_bytes;print(long_to_bytes(m))"`，再 `grep -o 'flag{[^}]*}'`。
**失败分支**：解出的字节流不是合法填充结构时，说明 blinding 因子 `s0` 未正确回代（应为 `m · s0^{-1} mod n`），或 `k` 少算一字节。

## 常见变体与绕过

- **单错误文案**：所有失败返回同一字符串，但耗时不同；判据是重复测量的中位数分布有稳定偏移，转 Marvin/时序。
- **双错误文案**：`padding error` 与 `length error` 分开；判据是两条文案可区分，攻击可省去 blinding 且区间更新更快。
- **长度 oracle**：返回明文长度或响应长度随明文变化；判据是响应字节数不同，可直接二分明文长度再定位内容。
- **仅校验首字节**：实现只检查 `EM[0] == 0`，不校验 `lHash`；判据是任意 `c` 都能通过，直接 Manger 逐位恢复。
- **隐式拒绝**：失败时返回伪随机明文；判据是同一非法密文两次解密结果不同，单比特 oracle 消失。
- **OAEP 参数错配**：`lHash` 用 SHA-256、MGF1 用 SHA-1；判据是标准实现能加密但目标端解不出，或反之，可构造"能解但不校验"的差异。
- **标签不匹配**：`label` 非空但实现忽略了它；判据是把 label 改成任意值仍能解密成功，说明 `lHash` 比较被跳过。
- **e=3 无填充**：根本不走 oracle，`m^3 < n` 直接开立方；判据是 `c` 的立方根为整数，转小指数攻击。
- **共模 + 相同明文**：同一 `n` 下不同 `e` 的密文；判据是两组 `(e_i, c_i)` 共享 `n`，用扩展欧几里得合并。
- **TLS 场景**：RSA 密钥交换的 `ClientKeyExchange` 可被反复探测；判据是服务端在握手失败阶段返回不同 alert，转 ROBOT 式探测。

## 工具与脚本模板

- `openssl pkeyutl -decrypt -inkey k.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -in c.bin`：完整指定 OAEP 三个参数，缺一不可。
- `openssl rsautl -decrypt -inkey k.pem -in c.bin`：v1.5 填充解密，用来对照报错行为。
- `openssl pkeyutl -encrypt -pubin -inkey pub.pem -pkeyopt rsa_padding_mode:none -in m.bin`：裸 RSA，构造任意 `EM` 做 oracle 探测。
- `from Crypto.PublicKey import RSA` + `RSA.construct((n, e, d))`：手上有 `n,e,d` 时快速重建私钥。
- `pow(c, d, n)`：最直接的本地 oracle 模拟，配合 `long_to_bytes(m).rjust(k, b"\x00")` 补齐。
- RsaCtfTool：在 oracle 路线走不通时快速试小指数、共模、维纳等经典攻击。
- `pwntools` 的 `remote()` / `process()`：把 oracle 封装成函数，支持 `recvuntil` 精确切分。
- `multiprocessing.Pool` 或 `asyncio`：并发发查询，Bleichenbacher 必需。
- SageMath：区间运算与 CRT 合并，`ceil`/`floor` 用有理数避免浮点误差。
- `tlsfuzzer`：ROBOT 类 TLS oracle 的现成测试套件，用于验证服务端是否可被 Bleichenbacher 打。
- `openssl s_client -cipher RSA -tls1_2`：确认服务端是否仍支持 RSA 密钥交换。
- `time.perf_counter_ns()` + `statistics.median`：时序测量的最小工具组合。

```python
#!/usr/bin/env python3
# 依赖：pwntools。把远程 oracle 包装成布尔函数，并做最小自检
from pwn import remote, context

context.log_level = "error"

class Oracle:
    def __init__(self, host, port, n, e, k):
        self.io = remote(host, port)
        self.n, self.e, self.k = n, e, k

    def query(self, c: int) -> bool:
        self.io.sendlineafter(b">", hex(c).encode())
        line = self.io.recvline().strip()
        return b"ok" in line or b"1" in line   # 按题目实际响应调整

    def check(self, c: int) -> int:
        """返回解密后首字节为 0 的判定，用于 Manger"""
        return 1 if self.query(c) else 0

if __name__ == "__main__":
    # 自检：用已知 d 的本地模拟 oracle 验证攻击脚本，再切换远程
    n, e, d = 0, 65537, 0
    assert e == 65537
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 攻击跑完得到乱码 | `k` 少算一字节，整体错位 | 用 `(n.bit_length()+7)//8` 并逐字节打印 `EM` |
| 区间收窄永远不收敛 | oracle 的 True/False 语义弄反 | 先用已知合法密文标定返回值 |
| Manger 逐位恢复错位 | 忘记 blinding 或 `s0^{-1}` 未回代 | 最后一步乘 `s0^{-1} mod n` |
| 解密结果前导零丢失 | `long_to_bytes` 去掉高位零 | `.rjust(k, b"\x00")` 补齐 |
| OAEP 本地能解远程不能 | `mgf1` 与 `lHash` 用了不同哈希 | 三个参数分别核对，Java/OpenSSL 尤其注意 |
| v1.5 判定一直失败 | 忘了 `PS` 至少 8 字节非零 | 合法性判断要包含长度约束 |
| 时序攻击测不出差异 | 单次测量噪声大于信号 | 每组 ≥1000 次取中位数，用 U 检验 |
| 并发后结果错乱 | 多连接共享同一 blinding 因子 | 每连接独立 `s0`，或串行化单连接 |

验证：本地模拟 oracle 上 Manger 恢复的 `m` 与 `pow(c,d,n)` 完全一致，才算"逐位逻辑正确"。
验证：Bleichenbacher 收敛后区间宽度恰为 1，且 `m` 的字节流以 `00 02` 开头，才算"区间正确"。
验证：解出的明文重新按 OAEP/v1.5 编码后加密，密文等于原始 `c`，才算"端到端闭环"。
验证：oracle 标定用 10 条合法 + 10 条非法密文，返回全对，才算"语义确认"。
验证：远程攻击查询数与理论值同量级（Manger ≈ 8k，v1.5 ≈ 2^20），才算"没有额外泄露导致误判"。
验证：同一密文重复 5 次攻击结果一致，才算"攻击确定，而非统计巧合"。

## 进阶方向

- 在本地复现 Marvin：给 OpenSSL 3.x 与纯 Python 实现分别测 `Y` 字节失败路径的耗时差，量化可检测阈值。
- 实现"减少候选区间"优化，测量 Bleichenbacher 在 2048 位模长下的实际查询数（目标 < 2^18）。
- 构造 OAEP 参数错配（SHA-1 MGF1 + SHA-256 lHash）的双实现互通实验，观察哪些组合能形成稳定 oracle。
- 研究隐式拒绝的伪随机明文生成式，验证其是否真的与随机不可区分（统计检验）。
- 复现 TLS 1.2 RSA 密钥交换的 ROBOT 探测流程，记录不同栈的 alert 差异。
- 对 e=3 且部分明文已知的场景，联合使用 oracle 与 Coppersmith 降低查询数。
- 用差分功耗/缓存侧信道替代网络时序，探索本地进程场景下 OAEP 校验的空间。

## 参考来源

- RFC 8017：PKCS #1 v2.2，RSA-OAEP 编码与 EME-PKCS1-v1_5 的权威定义，https://www.rfc-editor.org/rfc/rfc8017 （访问于 2026-12-13）
- RFC 3447：PKCS #1 v2.1，OAEP 与 MGF1 的早期规范，https://www.rfc-editor.org/rfc/rfc3447 （访问于 2026-12-13）
- Wikipedia：Bleichenbacher's attack，区间收窄攻击的经典描述，https://en.wikipedia.org/wiki/Bleichenbacher%27s_attack （访问于 2026-12-13）
- Wikipedia：Padding oracle attack，填充 oracle 的一般化说明，https://en.wikipedia.org/wiki/Padding_oracle_attack （访问于 2026-12-13）
- Wikipedia：Optimal asymmetric encryption padding，OAEP 字段与 MGF1 结构，https://en.wikipedia.org/wiki/Optimal_asymmetric_encryption_padding （访问于 2026-12-13）
- RsaCtfTool：RSA 各类攻击的集成工具，https://github.com/Ganapati/RsaCtfTool （访问于 2026-12-13）
- OpenSSL 官方仓库：RSA 填充实现与常量时间比较，https://github.com/openssl/openssl （访问于 2026-12-13）
- tlsfuzzer：TLS 协议测试套件，含 ROBOT 类 oracle 探测，https://github.com/tlsfuzzer/tlsfuzzer （访问于 2026-12-13）
