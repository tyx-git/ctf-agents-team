---
title: CTF Crypto - 分组密码与工作模式攻击
categories:
  - crypto
topics:
  - AES
  - DES / 3DES
  - SM4
  - block cipher modes
  - padding oracle
  - nonce reuse
signals:
  - AES
  - ECB
  - CBC
  - CTR
  - GCM
  - PKCS#7
  - IV
  - nonce
load_when: 遇到 AES/DES/3DES/SM4 密文、ECB/CBC/CTR/GCM 模式参数、IV 或 nonce 复用、或存在解密/填充 oracle 时加载。
---

# CTF Crypto - 分组密码与工作模式攻击

> **适用版本**: PyCryptodome 3.x、gmssl 3.x、OpenSSL 3.x、SageMath 10.x
> **最后更新**: 2026-11-28
> **覆盖**: AES/DES/3DES/SM4 与 ECB/CBC/CTR/CFB/OFB/GCM；ECB oracle、CBC 字节翻转、padding oracle、nonce 重用、已知明文/密钥恢复
> **参考**: NIST SP 800-38A / SP 800-38D、CryptoHack Symmetric Cryptography、PyCryptodome 文档

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [分组算法速查](#分组算法速查)
  - [工作模式与可攻击性](#工作模式与可攻击性)
  - [PKCS#7 填充](#pkcs7-填充)
  - [三类 oracle](#三类-oracle)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：判定算法与模式](#step-1判定算法与模式)
  - [Step 2：定位可控点与 oracle](#step-2定位可控点与-oracle)
  - [Step 3：ECB 逐字节恢复](#step-3ecb-逐字节恢复)
  - [Step 4：CBC 翻转与填充 oracle](#step-4cbc-翻转与填充-oracle)
  - [Step 5：CTR 与流式模式 nonce 重用](#step-5ctr-与流式模式-nonce-重用)
  - [Step 6：GCM nonce 重用与伪造](#step-6gcm-nonce-重用与伪造)
  - [Step 7：密钥恢复与验证](#step-7密钥恢复与验证)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

分组密码题的关键几乎从不在算法本身，而在**模式 + 参数管理 + oracle**：AES 没有被实用攻破，被攻破的都是 ECB 的确定性、CBC 的可延展性、CTR/GCM 的 nonce 管理。

| 线索 | 判断 | 入口 |
| --- | --- | --- |
| 密文长度是 16 的倍数，块在重复 | ECB | 分块统计、逐字节恢复 |
| 给出 16 字节 `iv`，密文块逐块依赖 | CBC | 字节翻转、padding oracle |
| 有 `nonce` / `counter`，密文长度等于明文 | CTR/CFB/OFB | nonce 重用、比特翻转 |
| 尾部 16 字节 tag，密文长度 = 明文 + 16 | GCM | nonce 重用 → 恢复 H、伪造 tag |
| 错误信息区分“填充错误”与“解密失败” | padding oracle | 逐字节解密 |
| 服务端返回任意输入的密文 | 选择明文 oracle | ECB 恢复、CBC 构造 |
| 给了 key / key 由弱随机生成 | 密钥恢复 | 爆破、`random.seed` 预测 |
| 明文与密文等长且有重复密钥流迹象 | 流式模式 | 已知明文 XOR |

```python
ct = bytes.fromhex(open("cipher.txt").read().strip())
n = len(ct)
blocks = [ct[i:i+16] for i in range(0, n, 16)]
print("len:", n, "mod16:", n % 16, "mod8:", n % 8)
print("distinct:", len(set(blocks)), "total:", len(blocks))
```

零成本判断：`mod16 != 0` 基本排除 128-bit 分组的 ECB/CBC；有重复块一定是 ECB（16 字节块在几 KB 数据里自然碰撞概率可忽略），DES/3DES 的 8 字节块要更谨慎，碰撞更容易出现。

## 核心知识点

### 分组算法速查

| 算法 | 分组 | 密钥 | 结构 | CTF 要点 |
| --- | --- | --- | --- | --- |
| AES | 128 bit / 16 B | 128/192/256 bit | SPN，10/12/14 轮 | 无实用破解，攻击全在模式与实现 |
| DES | 64 bit / 8 B | 56 bit（8 B 含校验位） | Feistel，16 轮 | 56 bit 可爆破；4 个弱密钥、6 对半弱密钥 |
| 3DES | 64 bit / 8 B | 112/168 bit | EDE | 2-key 仅 112 bit 密钥；64 bit 分组易做碰撞/生日攻击 |
| SM4 | 128 bit / 16 B | 128 bit | 32 轮 SPN | 分块粒度同 AES，`gmssl` 有实现 |
| AES-GCM | 128 bit | 128/256 bit | CTR + GHASH | tag 16 B，nonce 96 bit |

DES 的互补性 `E_k(m) 的补 = E_k̄(m 的补)` 让暴力搜索空间减半；弱密钥满足 `E_k = D_k`，遇到“加密等于解密”的现象先怀疑弱密钥。SM4 题目常改 S 盒或减少轮数，此时按 SPN 结构做差分/积分分析，标准 SM4 本身没有实用攻击。

### 工作模式与可攻击性

| 模式 | IV/nonce | 并行 | 填充 | 主要问题 |
| --- | --- | --- | --- | --- |
| ECB | 无 | 加解密都可 | 需要 | 确定性，块可重排/复制/删除 |
| CBC | 需要，应随机 | 仅解密 | 需要 | 字节翻转、padding oracle、固定 IV |
| CFB | 需要 | 仅解密 | 不需要 | 流式，IV 重用即密钥流重用 |
| OFB | 需要 | 不可 | 不需要 | keystream 与明文无关，重用最致命 |
| CTR | 需要，必须唯一 | 可 | 不需要 | nonce/counter 重用、比特翻转 |
| GCM | 96-bit nonce | 可 | 不需要 | nonce 重用 → 恢复 H 与 tag 伪造 |

三条通用判据：解密是否需要处理填充（CBC/ECB 需要，才能做 padding oracle）；相同明文前缀是否产生相同密文（只有 ECB 是）；密文长度是否等于明文长度（流式模式是，分组模式会因填充多出 1..bs 字节）。

### PKCS#7 填充

- 填充字节数 `n = bs - len(m) % bs`，取值 1..bs，每字节都等于 `n`；明文正好整块时补一整块 `0x10`。
- 校验：最后一个字节 `n ∈ [1, bs]` 且末尾 `n` 字节都等于 `n`；`n = 0` 非法。
- 弱实现只检查最后一个字节，此时 oracle 更容易打；强实现会用常量时间比较多字节。

```python
def pkcs7_pad(m, bs=16):
    n = bs - len(m) % bs
    return m + bytes([n]) * n

def pkcs7_unpad(m, bs=16):
    n = m[-1]
    if not 1 <= n <= bs or m[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return m[:-n]
```

### 三类 oracle

| oracle | 输入 | 输出 | 典型用途 |
| --- | --- | --- | --- |
| 填充 oracle | 任意密文 | 填充是否合法 | CBC 逐字节解密 |
| 解密 oracle | 任意密文 | 明文或明文格式校验 | 直接取明文、构造密文 |
| 加密 oracle | 任意明文 | 密文 | ECB 恢复、CBC 构造、碰撞统计 |

优先级：加密 oracle 最强（能给任意明文加密就能做 ECB 恢复和 CBC 拼接），解密 oracle 次之，填充 oracle 最弱但只要有 1 bit 信息就能逐字节解 CBC。若错误信息被统一，还可尝试时间差（先解填充再验 MAC 会慢）和长度差。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（模式本身是否仍成立）｜L2 实现/库层（OpenSSL、pycryptodome 的具体版本行为）｜L3 工具/环境层（Python、CTF 运行时、默认配置）｜L4 题型/出题层（题面给的是真实协议还是自实现 oracle）；越靠 L1 失效越慢，越靠 L3 越容易被一次环境升级整体带走。
- **L1｜CBC padding oracle**：仍然成立。这是"错误可区分"导致的密码学性质，不随库版本变化；真正收窄的是真实协议——TLS 1.3（RFC 8446，2018-08）已移除 CBC 套件，所以现代目标基本只剩自实现服务，题面里出现 `hex`/`base64` 回显 + 两种错误信息就是本文 Step 4 的场景。
- **L1｜ECB 逐字节恢复**：条件可用。算法本身没问题，但真实系统从 2019 年后新协议基本不再使用 ECB（NIST SP 800-38A 仍收录该模式，只是工程上被弃用），CTF 里仍是高频题型（L4 仍然成立）；判定依据是同一明文块加密后密文块重复，与库版本无关。
- **L1｜GCM nonce 重用与认证密钥恢复**：条件可用。数学性质仍然成立，但真实 TLS 1.3 记录层用 64 位序列号构造 nonce（RFC 8446 §5.3），浏览器/OpenSSL 不会给你复用机会；CTF 里这类题几乎都是自实现封装，看到"固定 nonce 常量 + 自己拼 AAD"才值得套用本文 Step 6。
- **L2｜OpenSSL 3.x 的 legacy provider**：窗口收窄。2021-09 的 3.0 起 DES、RC4、MD4、Blowfish 等移入 legacy provider，`openssl enc -des-ecb` 在默认配置下直接报 `unknown cipher`；要么加 `-provider legacy -provider default`，要么把脚本改成 pycryptodome，别在题目环境里赌系统 openssl 的编译选项。
- **L2｜pycryptodome 3.20（2024-05）**：仍然成立。`AES.MODE_ECB/CBC/CTR/GCM` 接口未变，仍是 CTF 脚本的首选；注意它不提供 `MODE_PGP` 之外的兼容层，从 pycrypto 迁过来的老脚本要改 `pad`/`unpad` 调用点。
- **L3｜Python 3.11+ 的大整数转换上限**：窗口收窄。2022-10 起 `int`↔`str` 默认限制 4300 位，RSA 题里 `print(n)`、`str(c)` 会抛 `ValueError`；脚本开头加 `sys.set_int_max_str_digits(0)`，或全程 `hex()`/`to_bytes()`，否则本地能跑、远程镜像换成 3.12 就崩。
- **L3｜Python 3.13 移除 `crypt` 模块**：已失效。2024-10 起 `import crypt` 报 `ModuleNotFoundError`，依赖 `crypt.crypt()` 做 DES-crypt/`$1$` 校验的老题脚本要换 `passlib`；纯算法题不受影响，但"读 `/etc/shadow` 爆破"类 misc 脚本会直接挂。
- **L4｜出题形态迁移**：仍然成立但重心变化。2015–2019 的题多为"给一段密文让你推模式"，2023 年后更多是"给一个带校验/限速的 oracle 接口"，本文 Step 2 的 oracle 判定比模式识别更关键；遇到真实协议栈（TLS、SSH）时优先怀疑实现层漏洞而不是模式本身。
- **验证**：`openssl version -a` 确认是否为 3.x 并检查 legacy provider；`python -c "import Crypto; print(Crypto.__version__)"` 确认 pycryptodome 版本；再用 `openssl enc -aes-128-ecb -K 00.. -nopad` 与 pycryptodome 对同一块明文各加密一次，密文一致才说明两条路径等价。

## 攻击链与解题流程

### Step 1：判定算法与模式

- 分组大小：`n % 16 == 0` 优先 AES/SM4，`n % 8 == 0` 考虑 DES/3DES，两者都除不尽考虑流式模式或编码未解码。
- 重复块：有重复即 ECB；无重复但有 `iv`/`nonce` 段落按 CBC/CTR 继续。
- 参数名：`iv`、`nonce`、`counter`、`tag`、`aad` 直接暴露模式。
- 本地复现：题目给了 `encrypt()` 就调用两次，比较相同输入是否得到相同输出。

```python
def detect_mode(enc, bs=16):
    a, b = enc(b"A" * 64), enc(b"A" * 64)
    if a != b:
        return "randomized: CBC/CTR/GCM"
    blocks = [a[i:i+bs] for i in range(0, len(a), bs)]
    return "ECB" if len(set(blocks)) < len(blocks) else "CBC with fixed IV"
```

### Step 2：定位可控点与 oracle

- 输入位置：`encrypt(user_input + flag)` 是 ECB byte-at-a-time 的经典形态；`user_input` 在 flag 之后则要先解决对齐。
- IV 可控性：可控 IV 等于能任意改写第一块解密输入，CBC 翻转的最短路径。
- oracle 信号：返回值、异常类型、HTTP 状态码、响应长度、耗时。逐字节攻击前先用两种明显不同的密文（合法/非法）标定信号。
- 记录查询日志（输入、输出、耗时），远程题出错时能回放定位。

```python
def probe(oracle, ct):
    try:
        return "ok", oracle(ct)
    except Exception as e:
        return "err", type(e).__name__
```

### Step 3：ECB 逐字节恢复

原理：把未知明文挤成某块的最后一位，构造 256 个候选块与目标块比对；每恢复一字节，填充长度减一。

```python
def ecb_recover(oracle, bs=16, offset=0, maxlen=256):
    out = b""
    for _ in range(maxlen):
        pad = bs - 1 - len(out) % bs
        idx = offset + len(out) // bs
        target = oracle(b"A" * pad)[idx*bs:(idx+1)*bs]
        for g in range(256):
            if oracle(b"A" * pad + out + bytes([g]))[idx*bs:(idx+1)*bs] == target:
                out += bytes([g])
                break
        else:
            return out                      # 全部 256 个都不匹配，说明秘密结束
    return out
```

秘密前有固定前缀时，先补 `(-len(prefix)) % bs` 个 A 把秘密顶到块边界，再把 `offset` 设为对齐后前缀占的块数 `(len(prefix) + 补长) // bs`；没有前缀就保持 `offset=0`。遇到 ECB 拼接伪造（如 `user=...;role=user`），直接重排/复制块即可：

```python
blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
forged = blocks[0] + blocks[2] + blocks[1]   # 具体顺序看明文布局
```

### Step 4：CBC 翻转与填充 oracle

CBC 解密 `P_i = D(C_i) ⊕ C_{i-1}`，所以改 `C_{i-1}` 的第 j 字节会让 `P_i` 第 j 字节按相同差值翻转；改 IV 则翻转 `P_0`。代价是 `C_{i-1}` 整块解出来变成随机垃圾，只适合“前一块不重要”或“破坏可接受”的题。

```python
def cbc_flip(ct, block, offset, orig, want, bs=16):
    ct = bytearray(ct)
    ct[(block - 1) * bs + offset] ^= orig ^ want
    return bytes(ct)
```

padding oracle 解密的核心是恢复中间值 `I_i = D(C_i)`，再用 `I_i ⊕ C_{i-1}` 得到明文。逐字节从尾到头：把已知低位设成 `pad`，暴力枚举当前字节让填充合法；返回的明文末尾仍带 PKCS#7 填充，交给 `pkcs7_unpad` 去掉。

```python
def padding_oracle_decrypt(ct, oracle, bs=16):
    blocks = [ct[i:i+bs] for i in range(0, len(ct), bs)]
    plain = b""
    for bi in range(len(blocks) - 1, 0, -1):
        prev, cur = blocks[bi-1], blocks[bi]
        inter = bytearray(bs)
        for pad in range(1, bs + 1):
            idx = bs - pad
            for g in range(256):
                t = bytearray(prev)
                t[idx] = g
                for j in range(idx + 1, bs):
                    t[j] = inter[j] ^ pad
                if not oracle(bytes(t) + cur):
                    continue
                if pad == 1:                     # 排除 0x02 0x02 这类歧义
                    t[idx-1] ^= 1
                    if not oracle(bytes(t) + cur):
                        continue
                inter[idx] = g ^ pad
                break
        plain = bytes(i ^ p for i, p in zip(inter, prev)) + plain
    return plain                              # 块 0 把 iv 当 prev 再跑一遍
```

### Step 5：CTR 与流式模式 nonce 重用

- CTR：`C = P ⊕ E_K(counter)`；同一 nonce 下密钥流相同，两条密文异或即两条明文异或。
- OFB：keystream 只依赖 key 与 IV，与明文无关，重用一次就全泄。
- CFB：`C_i = P_i ⊕ E_K(C_{i-1})`，重用 IV 时首块密钥流相同。
- 比特翻转：CTR/OFB 下改密文第 j 位只影响明文第 j 位，后续块不受影响；CFB 中被改的块还会污染下一块密钥流，需按块修正。

```python
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

ks = xor(c1, b"flag{")                        # 已知明文前缀 → 密钥流前缀
print(xor(c2, ks))

def crib_drag(c1, c2, word):                  # 无已知明文时滑动猜测
    x = xor(c1, c2)
    for i in range(len(x) - len(word) + 1):
        g = xor(x[i:i+len(word)], word)
        if all(32 <= ch < 127 for ch in g):
            print(i, g)
```

### Step 6：GCM nonce 重用与伪造

GCM = CTR 加密 + GHASH 认证，`T = E_K(J0) ⊕ GHASH_H(A, C)`。同一 key + nonce 下 `E_K(J0)` 相同，两条消息的 tag 异或就消掉了它，只剩 H 的多项式方程；解出 H 后可按任意密文重新计算 tag。96-bit nonce 时 `J0 = nonce || 0^31 || 1`，其他长度先对 nonce 做 GHASH。

```python
# sage
R.<x> = PolynomialRing(GF(2))
F.<a> = GF(2**128, modulus=x**128 + x**7 + x**2 + x + 1)
S.<H> = PolynomialRing(F)

def ghash(aad, ct, h):                        # aad/ct 为 16 字节块的整数列表
    blen = (len(aad) * 128) << 64 | (len(ct) * 128)
    s = F(0)
    for b in aad + ct + [blen]:
        s = (s + F(b)) * h                    # Horner：每块先异或再乘 H
    return s

def recover_h(m1, m2):                        # m = (aad, ct, tag)，同一 key+nonce
    f = ghash(m1[0], m1[1], H) + F(m1[2]) + ghash(m2[0], m2[1], H) + F(m2[2])
    return f.roots(multiplicities=False)[0]   # 一般唯一；多解就逐个试 tag

h = recover_h(m1, m2)
ej0 = F(m1[2]) + ghash(m1[0], m1[1], h)       # 恢复 E_K(J0)
forged = (ej0 + ghash(aad2, ct2, h)).to_integer()
```

### Step 7：密钥恢复与验证

- 低熵密钥：4 位 PIN、时间戳、`random.seed(time.time())` 可预测，先爆破再谈模式攻击。
- DES/3DES：56 bit 全空间用专用硬件，CTF 里更常见的是“密钥来自小字符集”或 2-key 3DES 的 MITM。
- 双 DES 的 MITM 模板（只适用于密钥空间可枚举的场景）：

```python
from Crypto.Cipher import DES

def mitm_2des(pt, ct, keys):
    tab = {DES.new(k, DES.MODE_ECB).encrypt(pt): k for k in keys}
    for k in keys:
        mid = DES.new(k, DES.MODE_ECB).decrypt(ct)
        if mid in tab:
            return tab[mid], k                 # (k1, k2)
```

- 验证：`assert dec(enc(m)) == m`，再拿第二组明文/密文对确认，避免 MITM 与填充攻击的假阳性。

## 常见变体与绕过

- ECB 前缀对齐：先补 `(-len(prefix)) % bs` 个 A 把秘密顶到块边界，再把 `offset` 设为对齐后前缀块数；前缀长度未知就先扫描重复块。
- ECB 块拼接：块可任意重排、复制、删除，构造 `admin=true` 的 token 或跳过某段检查。
- CBC 固定 IV：相同明文得到相同密文，等价于确定性加密，可用字典比对识别明文。
- CBC 的 IV 当密钥用：IV 泄露即密钥泄露；IV 可控时第一块明文可任意构造。
- padding oracle 弱化版：只校验最后一字节、把 `0x00` 当合法、用长度差代替错误码，都可照样逐字节恢复。
- CBC-MAC 长度扩展：MAC 取最后一块密文时，可拼接块伪造（无长度前缀的经典缺陷）。
- CTR 计数器回绕：同一 nonce 下超过计数器位宽后密钥流重复，等价于 nonce 重用。
- GCM tag 截断：只比较前 4 字节时伪造成功率为 `2^-32`，可多次尝试或结合解密 oracle。
- AEAD 降级：服务端同时支持 GCM 与 CBC，诱导降级到无认证模式再做翻转。
- 3DES 弱密钥：`E_k = D_k`，遇到“加密结果等于解密结果”先检查密钥是否全 0/全 1/交替位模式。

## 工具与脚本模板

```bash
pip install pycryptodome gmssl
openssl enc -aes-128-cbc -d -K <hex-key> -iv <hex-iv> -in ct.bin
python3 -c "from Crypto.Cipher import AES; print(AES.new(b'0'*16, AES.MODE_ECB).block_size)"
```

PyCryptodome 不自动处理填充：CBC/ECB 要自己 `pad`/`unpad`，GCM 用 `encrypt_and_digest` / `decrypt_and_verify`；`gmssl` 的 SM4 需要 `set_key` 后再 `crypt_ecb`/`crypt_cbc`，且默认不做填充。在线题优先用 `pwn.remote` 封装 oracle，本地题先用 `openssl`/Python 复现参数。

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from pwn import remote

def make_enc(key):                            # 本地复现：与题目参数完全一致
    return lambda pt: AES.new(key, AES.MODE_ECB).encrypt(pad(pt, 16))

def make_oracle(io):                          # 远程 oracle：True 表示填充合法
    def oracle(ct):
        io.sendlineafter(b"> ", ct.hex().encode())
        return b"ok" in io.recvline()
    return oracle

io = remote("host", 1337)
recovered = padding_oracle_decrypt(ct, make_oracle(io))
print(recovered)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 密文长度不是块整数倍 | 流式模式，或 base64/hex 未解码 | 先确认编码，再判模式 |
| 测不到重复块 | 明文太短或每块都不同 | 用 64+ 字节可控输入重测 |
| 逐字节恢复最后一位错 | 填充/块索引算错 | 用已知前缀校验 `pad` 与 `idx` |
| padding oracle 卡住 | `0x01` 歧义或 oracle 抖动 | 加二次确认与重试 |
| 翻转后整块乱码 | CBC 前一块被破坏 | 只翻不重要的块，或改用 oracle |
| nonce 重用却解不出 | counter 起始值不同 | 先对齐偏移再 XOR |
| GCM 解 H 无根 | 长度块或 AAD 算错 | 核对 bitlen 与块序 |
| 爆破太慢 | 密钥空间估错 | 先确认熵来源（时间戳/字典） |

验证顺序：本地复现加密 → 用已知明文验证密钥流/中间值 → 远程攻击 → 用第二个样本交叉验证。任何一步跳过都可能把“攻击失败”误判成“题目无解”。

## 进阶方向

- 侧信道：AES 查表实现的 cache 时序、T 表访问模式泄露；CTF 偶见，密码学课程常考。
- 认证模式：CCM/EAX/SIV 与 AES-GCM-SIV 的 nonce 误用抵抗，对比 GCM 的脆弱点。
- 结构攻击：DES 互补性、3DES 中间相遇、AES 减轮版本的积分/差分攻击。
- 协议层：TLS 记录层分块、JWT 的 AES-CBC-HMAC、Flask cookie 签名与加密的衔接。
- 交叉参考：RSA 侧的 PKCS#1 v1.5 填充 oracle 见 `knowledge/crypto-rsa.md`；格攻击与 LLL 细节见 `knowledge/lattice-crypto.md`，本文件不重复。

## 参考来源

- [NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final) — 访问于 2026-11-28
- [NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) — 访问于 2026-11-28
- [CryptoHack - Symmetric Cryptography course](https://cryptohack.org/courses/symmetric/) — 访问于 2026-11-28
- [CryptoHack - AES challenges](https://cryptohack.org/challenges/aes/) — 访问于 2026-11-28
- [PyCryptodome - AES API documentation](https://www.pycryptodome.org/src/cipher/aes.html) — 访问于 2026-11-28
- [PyCryptodome - Classic modes of operation](https://www.pycryptodome.org/src/cipher/classic.html) — 访问于 2026-11-28
- [AES-CBC Padding Oracle Attack](https://chosenplaintext.dev/padding-oracle/) — 访问于 2026-11-28
- [Key recovery attacks on GCM](https://www.elttam.com/blog/key-recovery-attacks-on-gcm) — 访问于 2026-11-28
- [AES-GCM and breaking it on nonce reuse](https://frereit.de/aes_gcm/) — 访问于 2026-11-28
- [CBC Padding Oracle](https://book-of-gehn.github.io/articles/2018/10/28/CBC-Padding-Oracle.html) — 访问于 2026-11-28
- [Block cipher mode of operation - Wikipedia](https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation) — 访问于 2026-11-28
- [Galois/Counter Mode - Wikipedia](https://en.wikipedia.org/wiki/Galois/Counter_Mode) — 访问于 2026-11-28
