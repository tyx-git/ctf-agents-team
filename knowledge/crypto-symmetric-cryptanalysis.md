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

> **适用版本**: AES/DES/3DES/SM4、ECB/CBC/CTR/CFB/OFB/GCM
> **最后更新**: 2026-11-29
> **覆盖**: ECB 逐字节、CBC 翻转/IV、padding oracle、CTR nonce 重用、GCM 伪造、Square 积分攻击、MITM、RC4 偏差
> **参考**: Cryptopals、ctf-skills modern-ciphers、AES CTF tool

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

- 提供 `encrypt()`/`decrypt()` 预言机。
- 密文长度与明文块对齐（16 字节）。
- 相同明文块产生相同密文块（ECB）。
- 有 `nonce`/`iv` 且可复用。
- 解密报错区分 padding/认证失败。

### 5 分钟检查清单

```python
# 1. 测 ECB：加密 32 个相同字节，看前两块是否相同
# 2. 测长度：逐字节增加输入，看密文增长点
# 3. 测 IV：是否固定/可控/复用
# 4. 测错误：padding 错误与 MAC 错误是否可区分
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 相同块重复 | ECB |
| 解密报错分两类 | padding oracle |
| nonce 固定 | CTR/GCM 重用 |
| 只有密文+IV | CBC 翻转 |
| 4 轮 AES | Square 积分攻击 |

## 核心知识点

### 1. ECB 逐字节恢复

```python
def oracle(pt):  # 返回 ECB 加密
    return AES_ECB(key, prefix + pt + suffix)

# 对齐：先填到边界，再逐字节猜
block = 16
known = b""
for i in range(len(secret)):
    pad = b"A" * (block - 1 - (len(known) % block))
    target = oracle(pad)[len(pad)//block*block :][:block]
    for c in range(256):
        if oracle(pad + known + bytes([c]))[:block] == target:
            known += bytes([c]); break
```

变体：前缀不可控时先求前缀偏移（逐字节增加输入看块变化）。

### 2. ECB 剪切粘贴

若 `profile_for(email)` 生成 `email=...&uid=...&role=user`，可构造块对齐，把 `admin` 块拼进去：

```text
email=AAAAAAAAAAadmin\x0b\x0b...&uid=10&role=
```

### 3. CBC 位翻转

`C_i = E(P_i xor C_{i-1})`，改 `C_{i-1}` 的某字节 → `P_i` 对应字节翻转：

```python
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
crafted = xor(cipher, b"\x00"*15 + bytes([ord('a') ^ ord('b')]))
```

改 IV 可翻转第一块。注意会破坏前一块明文。

### 4. CBC padding oracle

解密后 padding 校验泄露 1 bit。经典逐字节：

```python
def pad_ok(ct):
    return "padding" not in decrypt(ct)

# 从最后一块开始，构造两块：C' + C_target
# 猜 P[i] = pad ^ C'[i]
```

工具：`padbuster`、`padoracle`（Python）。

### 5. CTR nonce 重用

`C = P xor keystream`，两次加密同一 nonce：

```python
ks = xor(c1, c2)          # = p1 xor p2
# crib dragging 恢复
```

已知一段明文可直接得 keystream，解密其他密文。

### 6. GCM nonce 重用（Forbidden Attack）

同一 nonce 下两条消息的认证标签：

```text
T1 xor T2 = (C1 xor C2) * H^2 + (len1 xor len2) * H
```

可解出 `H`（GHASH 密钥），进而伪造任意密文标签：

```python
# 解多项式求 H（GF(2^128)）
from sage.all import GF
F = GF(2**128, 'x'); x = F.gen()
# 构造方程求 H
```

### 7. Square / 积分攻击

4 轮 AES 可用“积分”性质：固定 256 个明文，一字节遍历，经过 3 轮后某位置和为零。0CTF 2016 的 `aes` 题即四轮积分攻击。

步骤：

1. 猜最后一轮子密钥字节。
2. 逆 Sbox/ShiftRows 后检查 256 个值的异或为 0。
3. 逐字节恢复，再反推主密钥。

### 8. 其他

- **2DES MITM**：`E_k1(P) == D_k2(C)`，空间换时间。
- **RC4 偏差**：前几字节偏差、`FMS` 攻击 WEP。
- **重复密钥 XOR**：按密钥长度分列，频率分析。
- **Feistel**：轮函数可逆，注意轮密钥顺序。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（模式与攻击的数学性质是否仍成立）｜L2 实现/库层（OpenSSL、pycryptodome、cryptography 的具体版本行为）｜L3 工具/环境层（Python 版本、竞赛镜像、预言机限速）｜L4 题型/出题层（题面是自实现服务还是真实协议栈）；越往下越容易被一次镜像升级整体带走。
- **L1｜CBC padding oracle**：仍然成立。这是"错误可区分"带来的密码学性质，与库版本无关；真正收窄的是真实协议面——TLS 1.3（RFC 8446）已无 CBC 套件，所以 2023 年后的题基本只剩自实现服务，正文 Step 4 的逐字节恢复仍是主力。
- **L1｜ECB 逐字节恢复与剪切粘贴**：仍然成立。判定只看 16 字节块是否重复，与密钥和库版本都无关；真实系统 2019 年后新协议不再用 ECB，但 2023–2025 的入门题仍大量用 `profile_for(email)` 这一形态，正文第 1、2 节可照抄。
- **L1｜CTR/GCM 的 nonce 重用**：条件可用。`C1 xor C2 = P1 xor P2` 与 GHASH 求 H 的数学没变，但真实 TLS 1.3 记录层的 nonce 由 64 位序列号构造，不会给复用机会；只有题面出现固定 nonce 常量或自己拼 AAD 时，才值得套正文第 5、6 节。
- **L1｜Square 四轮积分攻击**：窗口收窄。性质本身没变，但 0CTF 2016 之后完整四轮 AES 积分题在 2023 年后的新赛中已少见，多数换成"给 4 轮自实现分组密码"的换皮题；遇到时仍按正文第 7 节猜末轮子密钥、验 256 值和为 0。
- **L2｜OpenSSL 3.x 的 legacy provider**：窗口收窄。3.0（2021-09）起 DES、RC4、MD4、Blowfish 移入 legacy provider，`openssl enc -des-ecb` 默认报 unknown cipher，3.4/3.5 仍是这个行为；脚本要么加 `-provider legacy -provider default`，要么直接换 pycryptodome。
- **L2｜pycryptodome 3.20–3.23**：仍然成立。`AES.MODE_ECB/CBC/CTR/GCM` 与 `pad/unpad` 在这几个版本间没有破坏性变化，仍是本文脚本的首选；反倒是 `cryptography` 43（2024）已把 TripleDES/Blowfish/ARC4 标为弃用，3DES 题更要留在 pycryptodome。
- **L3｜pycrypto（2013 停更）**：已失效。Python 3.11 起构建环境不再暴露 `longintrepr.h`，老 pycrypto 从源码编译直接失败，本文提到的"从 pycrypto 迁过来"的脚本在 3.12/3.13 镜像上连装都装不上；正确路径是装 pycryptodome 并改 `import Crypto`。
- **L3｜PadBuster 与 padoracle 一类现成工具**：条件可用。PadBuster 已多年未更新（最后一版停在 2019 年前后），依赖 Perl 5 的 LWP 与 `MIME::Base64`，新镜像默认不带；本文 Step 4 的三十行 Python 骨架反而更稳，2023 年后建议用 pwntools 自写。
- **L4｜出题形态迁移**：仍然成立但重心变化。2015–2019 是"给密文推模式"，2023 年后更多是"给带限速和校验的 oracle 接口"，正文 Step 2 的 oracle 判定比模式识别更值钱；远程题普遍限 30–60 秒，脚本要先测单次查询耗时再定并发。
- **验证**：`openssl version -a` 看是否 3.x 并确认 legacy provider 是否编进来，`python -c "import Crypto; print(Crypto.__version__)"` 确认 pycryptodome 版本，再用同一 16 字节明文分别走 `openssl enc -aes-128-ecb -K ... -nopad` 与 pycryptodome 的 ECB，密文逐字节相同才说明两条路径等价。

## 攻击链与解题流程

### Step 1：确定模式

看块大小、重复块、IV/nonce 处理。

### Step 2：找预言机

加密/解密/校验接口，错误信息差异。

### Step 3：选攻击

| 条件 | 攻击 |
| --- | --- |
| ECB + 可控前缀 | 逐字节 |
| CBC + 可改密文 | 位翻转 |
| CBC + padding 错误可区分 | padding oracle |
| CTR/GCM + nonce 重用 | keystream / H 恢复 |
| 4 轮 AES | 积分攻击 |

### Step 4：实现与验证

先本地复现，再打远程。

## 常见变体与绕过

- **随机前缀**：先找前缀长度，再对齐。
- **只返回 bool**：布尔盲注。
- **CBC + HMAC**：先看 MAC 是否覆盖 IV。
- **GCM 短 tag**：穷举/伪造。
- **AEAD 降级**：协商到无认证模式。
- **填充 oracle 被 WAF**：限速、分块。

## 工具与脚本模板

### ECB 检测

```python
def is_ecb(ct):
    blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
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
    return decrypt(ct) is not None  # 或状态码

def recover_block(prev, block):
    out = bytearray(16)
    for pad in range(1, 17):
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
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
p1 = xor(c1, c2)  # 与 p2 异或
# 已知 p1 片段 → keystream → 解 p2
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 块边界算错 | 猜测错位 | 打印长度/块索引 |
| 填充值范围 | 最后一块特殊 | 处理 0x01 特例 |
| IV 位置 | 翻转错块 | 第一块改 IV |
| nonce 编码 | 重用未触发 | 确认字节序/编码 |
| GCM 长度编码 | H 解错 | 按 bit 长度乘 8 |
| 远程超时 | 脚本中断 | 加重试/限速 |

## 进阶方向

- AES 差分/线性攻击。
- 白盒 AES 逆向。
- 侧信道（缓存/功耗）。
- 自定义分组密码的差分分析。

## 参考来源

- [Cryptopals 挑战](https://cryptopals.com/) — 访问于 2026-11-29
- [ctf-skills - modern ciphers](https://github.com/ljagiello/ctf-skills/blob/3347ebc05d3b8d227cfe6749d4aa90dffb3b0a93/ctf-crypto/modern-ciphers-2.md) — 访问于 2026-11-29
- [AES CTF tool](https://hofill.me/blog/aes-ctf-tool) — 访问于 2026-11-29
- [NIST GCM 规范](https://csrc.nist.gov/publications/detail/sp/800-38d/final) — 访问于 2026-11-29
- [padbuster](https://github.com/AonCyberLabs/PadBuster) — 访问于 2026-11-29
