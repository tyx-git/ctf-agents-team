---
title: CTF Crypto - 哈希碰撞与长度扩展
categories:
  - crypto
topics:
  - MD5 碰撞
  - SHA-1 碰撞
  - 长度扩展
  - HMAC
  - 生日攻击
  - 魔术哈希
signals:
  - MD5
  - SHA1
  - hash
  - MAC
  - 碰撞
load_when: 题目比较哈希/MAC、要求两个不同输入同哈希，或存在 secret-prefix MAC。
---

# CTF Crypto - 哈希碰撞与长度扩展

> **适用版本**: MD5、SHA-1、SHA-256、CRC32、PHP 弱比较
> **最后更新**: 2026-11-29
> **覆盖**: MD5/SHA-1 碰撞、长度扩展攻击、HMAC 误用、生日/截断碰撞、魔术哈希、工具链
> **参考**: corkami/collisions、fastcoll、hashpump/hlextend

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

- `md5($a) == md5($b)` 且 `$a != $b`。
- `hash(secret + msg)` 作为 MAC。
- 只比较前 N 位哈希。
- 要求上传两个同哈希文件。
- PHP `==` 比较哈希字符串。

### 5 分钟检查清单

```bash
# 1. 看哈希算法与比较方式（== / === / hash_equals）
# 2. 判断是否 secret-prefix
# 3. 是否截断（前 6 位/前 8 位）
# 4. 是否允许二进制/文件上传
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `md5(a)==md5(b)` 且可控 | 碰撞或魔术哈希 |
| `hash(secret||msg)` | 长度扩展 |
| 只比前几位 | 生日攻击 |
| 文件哈希相同 | MD5/SHA-1 碰撞 |
| `0e` 开头 | PHP 弱比较 |

## 核心知识点

### 1. MD5 碰撞

MD5 已被攻破，任意两个不同消息可同哈希：

```bash
# fastcoll：给定前缀生成碰撞对
fastcoll -p prefix.bin -o out1.bin out2.bin
md5sum out1.bin out2.bin   # 相同
```

- **corkami/collisions**：各种文件格式的碰撞构造（PDF/JPEG/PNG/ZIP）。
- 选择前缀碰撞（chosen-prefix）可用 `fastcoll` 的扩展或 `md5collgen`。
- 文件上传题：两文件同 MD5 但内容不同（一个正常、一个恶意）。

### 2. SHA-1 碰撞

SHAttered（2017）给出两个 PDF 同 SHA-1。CTF 中用现成碰撞文件即可；自行构造成本高。

### 3. 长度扩展攻击

Merkle–Damgård 结构（MD5/SHA-1/SHA-256）中：

```text
H(secret || msg || padding || append) 可仅由 H(secret || msg) 与 len(secret||msg) 推出
```

即 secret-prefix MAC 可伪造。

工具：

```bash
# hashpump（需长度）
hashpump -s <sig> -d <data> -a <append> -k <keylen>
# hlextend（Python）
```

```python
import hlextend
sha = hlextend.new('sha256')
new_msg = sha.extend(b'&admin=1', b'user=guest', 16, b'<原签名hex>')
print(sha.hexdigest())
```

条件：知道 `len(secret)`；不知道也能爆破（常见 8–32）。

### 4. HMAC 误用

- 用 `hash(secret + msg)` 当 MAC → 长度扩展。
- 用 `hash(msg + secret)` → 可被碰撞/暴力。
- 比较用 `==` → 时序或类型混淆（PHP `0e`）。
- `hash_equals` 才安全。

### 5. 生日攻击与截断

比较前 n 位（如 6 位十六进制 = 24 bit）：生成约 `2^(n/2)` 个输入即可碰撞。

```python
import hashlib, os
seen = {}
while True:
    x = os.urandom(8)
    h = hashlib.md5(x).hexdigest()[:6]
    if h in seen:
        print(seen[h], x); break
    seen[h] = x
```

### 6. PHP 魔术哈希

PHP `==` 会把 `"0e123"` 与 `"0e456"` 都转成 0：

```text
md5("240610708") = 0e462097431906509019562988736854
md5("QNKCDZO")   = 0e830400451993494058024219903391
```

数组绕过：`md5([])` 为 `null`，`null == null`。

### 7. CRC32 碰撞

CRC32 线性，可构造同 CRC 不同内容（用于 ZIP/PNG 校验）：

```python
# 用 crc32 逆向补丁 4 字节
```

工具：`crc32-collision`、`zhanghai/crc32`。

### 8. 其他哈希

- **SHA-256 长度扩展**：同样适用（Merkle–Damgård）。
- **SHA-3/BLAKE2**：海绵结构，不适用长度扩展。
- **bcrypt/argon2**：慢哈希，重点在爆破/参数。
- **JWT**：`alg=none`/弱密钥（见 JWT 篇）。

## 攻击链与解题流程

### Step 1：确认算法与用法

源码/响应/长度。

### Step 2：判断攻击类型

| 条件 | 攻击 |
| --- | --- |
| 两输入同哈希 | 碰撞 |
| `hash(secret+msg)` | 长度扩展 |
| 截断比较 | 生日 |
| PHP `==` | 魔术哈希/数组 |
| 文件校验 | 格式碰撞 |

### Step 3：构造 payload

- 碰撞：fastcoll/corkami。
- 长度扩展：hashpump/hlextend。
- 魔术哈希：现成字符串。

### Step 4：验证

本地先跑通，再打远程（注意 URL 编码/二进制传输）。

## 常见变体与绕过

- **secret 长度未知**：爆破 1–64。
- **append 需 URL 编码**：注意 `&`/`=`。
- **二进制安全**：用 `--data-binary`/base64。
- **双重哈希**：`md5(md5(x))` 仍可用碰撞。
- **加盐**：盐在末尾时长度扩展失效。
- **HMAC 正确实现**：转攻密钥长度/弱密钥。

## 工具与脚本模板

### fastcoll

```bash
fastcoll -p prefix.bin -o a.bin b.bin
md5sum a.bin b.bin
```

### hlextend

```python
import hlextend
h = hlextend.new('sha1')
sig = bytes.fromhex("...")
msg = b"user=guest"
new = h.extend(b"&admin=1", msg, 16, sig)
print(new, h.hexdigest())
```

### 生日攻击

```python
import hashlib, os
def collide(nbytes=3):
    seen = {}
    while True:
        x = os.urandom(8)
        h = hashlib.sha256(x).digest()[:nbytes]
        if h in seen: return seen[h], x
        seen[h] = x
```

### 魔术哈希

```text
240610708  -> 0e462097431906509019562988736854
QNKCDZO    -> 0e830400451993494058024219903391
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 长度算错 | 扩展失败 | 含 padding 的总长 |
| 二进制被截断 | 签名不对 | 用 raw bytes |
| URL 编码破坏 | 服务端解析不同 | 按服务端编码 |
| 碰撞文件被检测 | 内容校验 | 用选择前缀碰撞 |
| PHP 版本差异 | 魔术哈希失效 | PHP 8 `==` 仍对数字字符串 |
| 忽略 HMAC | 扩展无效 | 确认不是 HMAC |

## 进阶方向

- 选择前缀碰撞与文件格式伪造。
- SHA-256 碰撞研究进展。
- 哈希长度扩展在 JWT/OAuth 中的利用。
- 碰撞 + 反序列化组合。

## 参考来源

- [corkami/collisions](https://github.com/corkami/collisions) — 访问于 2026-11-29
- [fastcoll](https://github.com/brimstone/fastcoll) — 访问于 2026-11-29
- [hlextend](https://github.com/stephenbradshaw/hlextend) — 访问于 2026-11-29
- [hlextend（长度扩展）](https://github.com/stephenbradshaw/hlextend) — 访问于 2026-11-29
- [SHAttered](https://shattered.io/) — 访问于 2026-11-29
- [MD5 碰撞维基](https://en.wikipedia.org/wiki/MD5#Collision_vulnerabilities) — 访问于 2026-11-29
