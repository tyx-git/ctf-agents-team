---
title: CTF Crypto - 对称密码分析与利用
categories:
  - crypto
topics:
  - ECB
  - CBC
  - CTR
  - GCM
  - padding oracle
  - 积分攻击
signals:
  - AES
  - ECB
  - CBC
  - nonce
  - padding
  - 分组密码
load_when: 题目给分组密码/模式/密文预言机，或需要从加密接口恢复明文/密钥。
---

# CTF Crypto - 对称密码分析与利用

> **适用版本**: AES/DES/3DES/SM4、ECB/CBC/CTR/CFB/OFB/GCM；pycryptodome 3.20–3.23、cryptography 43–46、OpenSSL 3.0–3.5
> **最后更新**: 2026-12-14
> **覆盖**: ECB 逐字节与剪切粘贴、CBC 位翻转与 IV 可控、padding oracle 三类预言机、CTR/GCM nonce 重用（含 GHASH H 恢复）、ECB 块对齐与块大小探测、Square 积分攻击、2DES MITM、RC4 偏差
> **参考**: Cryptopals、NIST SP 800-38D、ctf-skills modern-ciphers、PadBuster 源码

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

- 服务提供 `encrypt()`/`decrypt()` 预言机，任意输入返回密文/明文/错误码。
- 密文长度按 16（或 8）字节增长，或相同明文块产出相同密文块。
- 有 `nonce`/`iv` 参数且可控制或复用。
- 解密报错区分 `padding`/`auth`/`length` 三类。
- 题面给出源码，能看到 `AES.new(key, AES.MODE_*)`。

### 5 分钟检查清单

```python
# 1. 测块大小：输入 b"A"*k，k=1..64，密文长度跳变点即块边界
# 2. 测 ECB：加密 32 个相同字节，看前两块是否相同
# 3. 测 IV：是否固定、可否传入、解密时是否复用
# 4. 测错误：padding 错误与 MAC 错误能否区分（状态码/长度/耗时）
# 5. 测对齐：可控前缀 + 秘密后缀，看块边界在哪
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 相同块重复 | ECB | 逐字节或剪切粘贴 |
| 解密报错分两类 | padding oracle | 逐字节恢复明文 |
| nonce 固定/可传相同值 | CTR/GCM 重用 | keystream 或求 H |
| 只有密文 + IV | CBC + 位翻转 | 改 IV/前一块 |
| 密文长度与输入严格线性 | 无压缩，块对齐可算 | 求前缀偏移 |
| 4 轮自实现 AES | Square 积分 | 猜末轮子密钥 |
| 错误耗时差异明显 | 时间侧信道 oracle | 统计阈值判据 |

## 核心知识点

### 1. ECB 逐字节恢复与随机前缀

```python
def oracle(pt):  # 返回 AES-ECB(prefix + pt + secret)
    return AES_ECB(key, prefix + pt + secret)

block = 16
known = b""
for i in range(len_secret):
    pad = b"A" * ((block - 1 - len(known)) % block)
    target = oracle(pad)[len(pad):][:block]
    for c in range(256):
        if oracle(pad + known + bytes([c]))[len(pad):][:block] == target:
            known += bytes([c])
            break
```

前缀不可控（随机前缀）时，先求偏移：固定输入 `b"A"*k`，找到「两块相同的偏移」对应的 k，偏移 `offset = k - block` 的模值；再让可控字节正好填满前缀所在块的剩余空间。判据是随 k 增加，第一次出现重复块时的 k 减去块大小即前缀长度 mod 16。

### 2. ECB 剪切粘贴与块对齐

`profile_for(email)` 典型实现 `email=<input>&uid=10&role=user`，目标是让 `role=admin` 落在独立块上：

```text
email=AAAAAAAAAAadmin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b&uid=10&role=
```

| 步骤 | 输入 | 输出块（16B） |
| --- | --- | --- |
| 1 对齐 | `A`*10 + `admin` + `\x0b`*11 | `...admin\x0b*11` |
| 2 取 admin 块 | 取第 2 块 | `admin\x0b*11` |
| 3 合法用户 | `A`*13 | `...&uid=10&role=` |
| 4 拼接 | 用户密文前 2 块 + admin 块 | `role=admin\x0b*11` |
| 5 提交 | 解密后 role 解析为 admin | 通过 |

**为什么这么排**：按「构造顺序依赖」排。必须先有步骤 1 才能得到「把 admin 顶到块首、尾部用 PKCS#7 合法填充」的块；步骤 3 是为了让合法明文恰好以 `role=` 结尾，使拼接后 admin 块直接接在 `role=` 后面；步骤 4 只能取前两块，因为第三块是 `user`；步骤 5 的解析器对 `\x0b` 的处理（多数按 `&` 切分后忽略尾部）决定利用是否成立。若解析器严格校验 `=` 数量，这条链会失败，需改走「把 admin 塞进 email 字段并利用重复键」的变体。

### 3. CBC 位翻转与 IV 可控

`C_i = E(P_i ⊕ C_{i-1})`，所以改 `C_{i-1}` 的某字节会让 `P_i` 对应字节翻转同样差值；改 IV 则只影响第一块。

| 目标位置 | 改哪个 | 副作用 |
| --- | --- | --- |
| 第一块明文字节 j | IV[j] | 无（IV 不参与完整性） |
| 第 i 块明文字节 j | `C_{i-1}[j]` | 第 i−1 块对应字节变垃圾 |
| 最后一块（含 padding） | 前一块 | 破坏 padding 时解密报错 |
| 整块替换 | 换整块 | 需已知明文/密文对 |

**为什么这么排**：按「副作用范围」排。改 IV 最干净，但只有服务把 IV 单独传给攻击者时才可用；改前一块会连带破坏上一块，所以必须选择「被破坏的块无关紧要」的位置（如 `comment=` 字段）；最后一块涉及 padding，改动要算准，否则解密直接失败；整块替换要求已获得合法密文块（常见于 CBC + 可注册用户的场景）。CTF 判据：先确认服务器是否接受攻击者传入的 IV，接受则第一块随便改，不接受则只能动密文块。

### 4. padding oracle 的三类预言机

padding oracle 的本质是「解密结果对 padding 是否合法给出 1 bit」。预言机形态决定脚本写法：

| 预言机类型 | 判据信号 | 实现要点 | 典型坑 |
| --- | --- | --- | --- |
| 状态码型 | HTTP 200/400、`True/False` | 直接布尔 | 代理吞掉错误码 |
| 长度型 | 响应体长度/JSON 字段差异 | 比较长度而非内容 | gzip 压缩使长度趋同 |
| 时间型 | 响应耗时差异（如 5ms vs 50ms） | 多次采样取中位数 | 网络抖动需 20+ 次 |
| 异常型 | 服务端 traceback 泄漏 | 解析报错文本 | 生产模式关闭 traceback |
| 二次加密型 | padding 错误导致重加密失败 | 观察后续请求后果 | 有状态服务难复现 |
| 盲型 | 只能看到成功/失败 | 结合错误累积 | 需完整 256 次尝试/字节 |

**为什么这么排**：按「信号质量」从好到差排。状态码型最稳定，一次请求一次判定；长度型次之，要处理压缩与服务端模板差异；时间型最脆弱，必须多次采样，但真实协议中（如 TLS CBC）它常是唯一信号；异常型依赖开发环境；二次加密型与盲型属于「信号被削弱」的场景，需要更多请求。判据：先发两次「必定 padding 错误」与「必定合法」的请求，记录状态码/长度/耗时，差值明显的那个维度就是预言机。

逐字节恢复（PKCS#7）：

```python
def recover_block(prev, block):
    out = bytearray(16)
    for pad in range(1, 17):
        for guess in range(256):
            crafted = bytearray(prev)
            crafted[-pad] = guess
            for j in range(1, pad):
                crafted[-j] = out[-j] ^ pad
            if oracle(bytes(crafted) + block):
                # 0x01 歧义：pad>1 时该字节也可能命中 0x02 等
                out[-pad] = guess ^ pad
                break
    return bytes(out)
```

`pad == 1` 时存在「猜中 0x01」与「猜中 0x02、0x02」两种合法情况，标准处理是先把倒数第二字节改成已知值再验证一次，排除误判。

### 5. CTR nonce 重用：keystream 恢复

`C = P ⊕ KS(nonce, counter)`。两个密文用同一 nonce：

```python
ks = xor(c1, c2)          # = p1 ⊕ p2，不含密钥
# crib dragging：猜 p1 片段 → 得 p2 片段 → 迭代收敛
```

| 已知条件 | 能恢复 | 方法 |
| --- | --- | --- |
| 任一明文全知 | 全部另一段明文 | 直接 XOR |
| 只有片段明文 | 对应片段 | 滑窗比对 |
| 明文是英文/JSON | 大部分 | crib dragging + 语言模型 |
| 明文结构固定 | 关键字段 | 已知明文头 |
| 有 3 段以上密文 | 更快收敛 | 两两 XOR 投票 |
| nonce 由计数器导出 | 预测下一 nonce | 反推计数器 |

**为什么这么排**：按「已知信息量」排。全知明文是零成本；片段明文靠位置对齐；语言模型适合短文本；结构固定适合 JSON/HTML 报错页；多段密文用统计投票能显著降低 crib 的盲目性；nonce 可预测则是从「重用」升级为「预测」，属于更强攻击。判据：题目给两份密文时先做 `c1 ⊕ c2`，若结果里出现可读片段，说明是 CTR 而非 CBC。

### 6. GCM nonce 重用：Forbidden Attack 恢复 H

同一 nonce 下两条消息的 tag 满足：

```text
T1 ⊕ T2 = (C1 ⊕ C2) · H² ⊕ (len1 ⊕ len2) · H
```

这是 GF(2^128) 上的二次方程，可解出 GHASH 密钥 `H`，进而对任意伪造密文计算合法 tag：

```python
from sage.all import GF, PolynomialRing
F = GF(2**128, 'x'); x = F.gen()
# 把 tag 差分、密文差分、长度差分转成多项式系数
# 解 H 的两根，用第三条消息验证哪根正确
```

| 条件 | 是否可行 | 说明 |
| --- | --- | --- |
| 同一 nonce 两条消息 | 可解 H | 二次方程两解，需第三组验证 |
| 同一 nonce 三条消息 | 直接验证 | 代入 H 检查 tag |
| 不同 nonce | 不可行 | 无方程 |
| 短 tag（32/64 bit） | 可伪造概率高 | 暴力补 tag 位 |
| AAD 相同 | 方程更简单 | AAD 项抵消 |
| 长度不同 | 引入 len·H 项 | 必须按 bit 长度编码 |

**为什么这么排**：按「方程可解性」排。两组消息给二次方程，两个根需要用第三条密文区分；三条消息可以直接代入验证，避免歧义；不同 nonce 完全没有约束；短 tag 是另一种路线（概率伪造）；AAD 与长度是方程里的附加项，处理错会导致 H 解错。做题时先把 `T1⊕T2` 与 `C1⊕C2` 对齐，若 `C1⊕C2` 全零说明是同明文，方程退化为只含长度项。

### 7. ECB 块对齐与块大小探测

| 探测目标 | 方法 | 判据 |
| --- | --- | --- |
| 块大小 | 输入 k 字节，看密文长度跳变 | 16/8 字节 |
| 是否有前缀 | 相同输入加密两次 | 前缀长度稳定/随机 |
| 随机前缀长度 | 找重复块首次出现 | `k mod 16` |
| 秘密长度 | 逐字节增加到跨块 | 密文增长点 |
| 是否 PKCS#7 | 最后一块解密 | 填充字节数 |
| 是否有压缩 | 长重复输入 | 密文长度不增 |

**为什么这么排**：按「依赖顺序」排。块大小是一切的前提；前缀是否存在决定要不要先求偏移；随机前缀长度决定对齐填充数；秘密长度决定循环次数；padding 规则决定最后一块怎么处理；压缩会破坏「长度线性」假设，必须最先排除。判据：`len(ct) == 16 * ceil((len(prefix)+len(pt)+len(secret))/16)` 成立才说明无压缩。

### 8. Square 积分攻击与 2DES MITM

4 轮 AES 的积分性质：固定 255 个字节、让某字节遍历 256 个值，经过 3 轮后该位置所有值的异或为 0。步骤：

1. 收集 256 组密文（同一位置遍历）。
2. 猜最后一轮子密钥的一个字节（256 种）。
3. 逆 Sbox/ShiftRows/MixColumns 后，检查 256 个值的异或是否为 0。
4. 命中的候选再逐字节扩展，最后反推主密钥。

2DES MITM：`E_k1(P) = D_k2(C)`，对 2^56 个 k1 建表，再对 k2 查表，空间换时间到 2^56。

| 攻击 | 前提 | 复杂度 | 备注 |
| --- | --- | --- | --- |
| Square（4 轮） | 自实现 AES、可加密 | 256×16 次查询 | 0CTF 2016 经典题 |
| Square（5 轮） | 同上 | 需部分解密 + 猜测 | 计算量涨 2^8 |
| 2DES MITM | 已知明文密文对 | 2^56 时间 + 2^56 空间 | 需 2 组验证 |
| RC4 FMS | WEP 大量 IV | 统计偏差 | 现代少用 |
| 重复密钥 XOR | 密钥短 | 频率分析 | 分列后按语言判据 |

**为什么这么排**：按「前提强度」排。Square 需要能自由加密并知道轮数；2DES MITM 只需要一对已知明密文；RC4 FMS 需要海量 IV 样本；重复密钥 XOR 需要足够长的密文做频率分析。判据：题面给「4 轮 AES 实现 + 加密接口」时直接走 Square；给「DES 两次加密 + 已知明文」时走 MITM。

### 9. 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（模式与攻击的数学性质）｜L2 实现层（OpenSSL、pycryptodome、cryptography 行为）｜L3 环境层（Python 版本、镜像、限速）｜L4 题型层（自实现服务 vs 真实协议栈）。
- **L1｜CBC padding oracle**：仍然成立。这是「错误可区分」带来的性质；真实协议面在收窄——TLS 1.3（RFC 8446）已无 CBC 套件，2023 年后基本只剩自实现服务。
- **L1｜ECB 逐字节与剪切粘贴**：仍然成立。判据只看块重复；2023–2025 入门题仍大量用 `profile_for(email)`。
- **L1｜CTR/GCM nonce 重用**：条件可用。数学没变，但 TLS 1.3 记录层 nonce 由序列号构造，不会复用；只有题面出现固定 nonce 才值得套。
- **L1｜Square 四轮积分**：窗口收窄。完整四轮 AES 积分题在 2023 年后已少见，多换成「自实现 4 轮分组密码」的换皮题。
- **L2｜OpenSSL 3.x legacy provider**：窗口收窄。3.0（2021-09）起 DES/RC4/Blowfish 移入 legacy provider，`openssl enc -des-ecb` 默认报 unknown cipher；3.4/3.5 仍是这个行为。
- **L2｜pycryptodome 3.20–3.23**：仍然成立。`AES.MODE_ECB/CBC/CTR/GCM` 与 `pad/unpad` 无破坏性变化，仍是首选。
- **L2｜cryptography 43–46**：窗口收窄。43.0（2024）把 TripleDES/ARC4 移入 `hazmat.decrepit`，3DES 题留在 pycryptodome 更省事。
- **L3｜pycrypto（2013 停更）**：已失效。Python 3.11 起不再暴露 `longintrepr.h`，源码编译直接失败；改用 pycryptodome。
- **L3｜PadBuster**：条件可用。最后一版停在 2019 年前后，依赖 Perl 5 的 LWP 与 `MIME::Base64`，新镜像默认不带。
- **L4｜出题形态**：仍然成立但重心变化。2015–2019 是「给密文推模式」，2023 年后更多是「带限速与校验的 oracle 接口」，远程题普遍限 30–60 秒。
- **验证**：`openssl version -a` 确认 3.x 与 legacy provider；`python -c "import Crypto; print(Crypto.__version__)"`；同一 16 字节明文分别走 `openssl enc -aes-128-ecb` 与 pycryptodome，密文逐字节相同才算等价。

## 攻击链与解题流程

### Step 1：探测块大小与模式

**前置条件**：已连上预言机，能发任意长度输入并拿到密文。

**命令**：

```python
def probe(oracle):
    lens = {}
    for k in range(0, 65):
        lens[k] = len(oracle(b"A" * k))
    block = min(k for k in range(1, 33)
                if lens[k] - lens[k-1] > 0 and lens[k] != lens[k-1])
    ct = oracle(b"A" * 32)
    blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
    ecb = len(blocks) != len(set(blocks))
    return block, ecb
```

**预期输出**：`block=16, ecb=True/False`；若 `ecb=True` 且前两块相同，说明是 ECB。成功判据：块大小明确、ECB 判定与后续脚本一致。

**失败分支**：
- 长度完全不跳变 → 服务端有压缩或流式处理，改用固定长输入观察差值。
- 每次都出现随机前缀 → 先求前缀偏移再判定，不能直接比较块。
- oracle 报输入长度上限 → 用最小输入（16 的倍数 + 1）逐步加。

### Step 2：定位预言机信号

**前置条件**：已知模式；需要确认 padding 错误是否可区分。

**命令**：

```python
import statistics, time

def oracle_quality(dec):
    good = dec(b"\x00" * 16 + known_ct)   # 合法
    bad  = dec(b"\x00" * 16)              # 大概率 padding 错误
    t = []
    for f in (good, bad):
        samples = []
        for _ in range(10):
            s = time.perf_counter(); f(); samples.append(time.perf_counter() - s)
        t.append(statistics.median(samples))
    return t
```

**预期输出**：两类响应在状态码、长度或中位耗时上至少一个维度有稳定差异。成功判据：差异可复现（重复 10 次方向一致）。

**失败分支**：
- 三维度都无差异 → 该接口不是 oracle，回 Step 1 找其他接口（注册/登录）。
- 只有耗时差异但抖动大 → 采样 30 次以上并用 Mann-Whitney 检验。
- 服务有 WAF 限速 → 加退避，或换低并发 + 更长超时。

### Step 3：按条件选择攻击

**前置条件**：已有模式判定与 oracle 信号。

**命令**：

```text
ECB + 可控前缀            → 逐字节恢复（核心 1）
ECB + profile_for 结构    → 剪切粘贴（核心 2）
CBC + IV 可控/可改密文    → 位翻转（核心 3）
CBC + 错误可区分          → padding oracle（核心 4）
CTR/GCM + nonce 复用      → keystream / 求 H（核心 5、6）
4 轮 AES + 加密接口       → Square 积分（核心 8）
```

**预期输出**：选定一条路径并写出对应的最小复现脚本（本地先跑通）。成功判据：本地用已知 key 复现成功，再迁移到远程。

**失败分支**：
- 本地成功远程失败 → 检查是否随机前缀、是否有额外编码（base64/hex）、字节序。
- 多条路径都像 → 先用一条跑 1 字节验证信号，再全量。

### Step 4：逐字节恢复与校验

**前置条件**：oracle 与模式确认；已知目标字段。

**命令**：

```python
def recover(oracle, ct, block=16):
    prev, cur = ct[-2*block:-block], ct[-block:]
    out = bytearray(block)
    for pad in range(1, block + 1):
        for guess in range(256):
            crafted = bytearray(prev)
            crafted[-pad] = guess
            for j in range(1, pad):
                crafted[-j] = out[-j] ^ pad
            if oracle(bytes(crafted) + cur):
                out[-pad] = guess ^ pad
                break
    return bytes(out)
```

**预期输出**：恢复出最后一块明文（如 `admin=True` 或 `flag{...}` 的片段）。成功判据：恢复的明文能通过服务端的业务校验（如登录成功）。

**失败分支**：
- 第一个字节就 256 次全失败 → 密文块位置错（可能含 IV 或前缀），重新切块。
- 中途某字节 256 次无命中 → pad=1 的 0x01 歧义或服务器缓存了请求，加随机化。
- 恢复出乱码 → padding 判据是「解密成功」但明文被二次编码，检查 base64。

### Step 5：nonce 重用与 GCM 伪造

**前置条件**：发现同一 nonce 对应多条密文；或题目给出固定 nonce。

**命令**：

```python
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# CTR：两段密文异或得到明文异或
d = xor(c1, c2)
# GCM：解 T1^T2 = (C1^C2)·H^2 + (len1^len2)·H
```

**预期输出**：CTR 下 `d` 中出现可读片段；GCM 下 Sage 解出两个 H 候选，用第三条消息验证其一。成功判据：伪造的密文被服务端接受（GCM）或恢复出完整明文（CTR）。

**失败分支**：
- CTR 的 `d` 全是随机字节 → nonce 实际不同（编码差异），打印 nonce 原始字节比对。
- GCM 方程无解 → 长度未按 bit 计、AAD 未计入、tag 被截断。
- 伪造被拒 → 检查 tag 的字节序与 GCM 的 96-bit IV 默认构造。

## 常见变体与绕过

- **随机前缀**：先求前缀长度再对齐（核心 7）。
- **只返回 bool**：布尔盲注，逐位/逐字节恢复。
- **CBC + HMAC**：先看 MAC 是否覆盖 IV；不覆盖则 IV 可改。
- **GCM 短 tag**：32/64 bit tag 可概率伪造。
- **AEAD 降级**：诱导协商到无认证模式（协议层）。
- **oracle 被 WAF 限速**：分块、退避、换时段。
- **明文二次编码**：base64/hex 套在密文外，先剥一层。
- **密文带 HMAC 但 key 复用**：同一 key 既加密又 MAC 时可能长度扩展。
- **ECB 加密的 cookie**：直接块替换（同长度字段互换）。
- **CTR 计数器可预测**：nonce 可控时预测下一段 keystream。

## 工具与脚本模板

### ECB 检测

```python
def is_ecb(ct, block=16):
    blocks = [ct[i:i+block] for i in range(0, len(ct), block)]
    return len(blocks) != len(set(blocks))
```

### CBC 翻转

```python
def flip(ct, offset, old, new):
    ct = bytearray(ct)
    ct[offset] ^= old ^ new
    return bytes(ct)
```

### Padding oracle 骨架

```python
def oracle(ct):
    return decrypt(ct) is not None  # 或状态码/长度判据

def recover_block(prev, block, block_size=16):
    out = bytearray(block_size)
    for pad in range(1, block_size + 1):
        for guess in range(256):
            crafted = bytearray(prev)
            crafted[-pad] = guess
            for j in range(1, pad):
                crafted[-j] = out[-j] ^ pad
            if oracle(bytes(crafted) + block):
                out[-pad] = guess ^ pad
                break
    return bytes(out)
```

### CTR 重用

```python
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

p1_xor_p2 = xor(c1, c2)   # crib dragging 起点
```

### 工具清单

- `pycryptodome` — AES/DES 各模式，CTF 首选
- `cryptography` — 高层 AEAD，注意 43+ 的 decrepit 迁移
- `pwntools` — 远程交互与打包
- `SageMath` — GF(2^128) 多项式求解（GCM）
- `PadBuster` — 老牌 padding oracle（Perl）
- `padbuster.py` / `padoracle` — Python 替代
- `openssl enc` — 快速对照与格式转换
- `CyberChef` — 手工验证 XOR/块对齐
- `xxd`/`hexdump` — 块边界检查
- `z3-solver` — 复杂约束（多轮密钥）求解
- `hashcat` — 已知明文时的离线校验
- `aes-ctf-tool` — 积分攻击辅助

```python
# 只读脚本：给定密文与块大小，输出块对齐诊断
def diagnose(ct, block=16):
    n = len(ct)
    print(f'len={n} blocks={n/block:.2f} remainder={n % block}')
    blocks = [ct[i:i+block] for i in range(0, n, block)]
    dups = {}
    for i, b in enumerate(blocks):
        dups.setdefault(b, []).append(i)
    repeats = {k: v for k, v in dups.items() if len(v) > 1}
    print(f'重复块组数={len(repeats)}')
    for b, idx in list(repeats.items())[:5]:
        print(f'  块 {b.hex()} 出现于 {idx}')
    if n % block:
        print('末尾不足一块：可能是 IV 拼接或 base64 未解')
    return repeats
```

脚本只做「块级统计」，不发起请求：先确认长度是块倍数、有没有重复块，再决定是走 ECB 逐字节还是 CBC 翻转；`remainder != 0` 通常意味着密文前拼了 IV 或没做 base64 解码。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 块边界算错 | 猜测错位/全失败 | 打印长度与块索引 |
| pad=1 的 0x01 歧义 | 某字节误判 | 改倒数第二字节二次验证 |
| IV 位置搞错 | 翻转错块 | 确认 IV 是否在密文头部 |
| nonce 编码差异 | 重用未触发 | 打印原始 nonce 字节比对 |
| GCM 长度按字节 | H 解错 | 按 bit 长度乘 8 |
| AAD 未计入 | 方程无解 | 把 AAD 项加回 GHASH |
| 随机前缀未对齐 | 逐字节乱码 | 先求前缀偏移 mod 16 |
| 远程限速 | 脚本超时 | 退避 + 低并发 |
| 二次编码未剥 | 明文乱码 | 先 base64/hex 解码 |

## 进阶方向

- AES 差分/线性攻击与自实现 Sbox 的代数攻击。
- 白盒 AES 逆向（DFA 故障注入）。
- 侧信道（缓存时序、功耗）与 Constant-time 实现差异。
- 自定义分组密码的差分/积分分析。
- TLS 记录层的降级与 CBC 模式历史漏洞。

## 参考来源

- [Cryptopals 挑战](https://cryptopals.com/) — 访问于 2026-12-14
- [NIST SP 800-38D（GCM 规范）](https://csrc.nist.gov/publications/detail/sp/800-38d/final) — 访问于 2026-12-14
- [ctf-skills - modern ciphers](https://github.com/ljagiello/ctf-skills/blob/3347ebc05d3b8d227cfe6749d4aa90dffb3b0a93/ctf-crypto/modern-ciphers-2.md) — 访问于 2026-12-14
- [AES CTF tool](https://hofill.me/blog/aes-ctf-tool) — 访问于 2026-12-14
- [PadBuster](https://github.com/AonCyberLabs/PadBuster) — 访问于 2026-12-14
- [pycryptodome 文档](https://pycryptodome.readthedocs.io/en/latest/) — 访问于 2026-12-14
- [RFC 8446（TLS 1.3）](https://www.rfc-editor.org/rfc/rfc8446) — 访问于 2026-12-14
- [SageMath GF 文档](https://doc.sagemath.org/html/en/reference/finite_rings/sage/rings/finite_rings/finite_field_prime_modn.html) — 访问于 2026-12-14
