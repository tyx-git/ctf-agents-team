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

> **适用版本**: fastcoll、hashclash、hlextend、hashpump、Python 3.12（2026）
> **最后更新**: 2026-12-14
> **覆盖**: MD5 选择前缀碰撞、SHA-1 SHAttered、secret||msg 长度扩展、HMAC 误用、PHP 0e 魔术哈希、CRC32 线性伪造
> **参考**: corkami/collisions、fastcoll、SHAttered、hlextend、PHP 弱比较文档
> **边界**: 碰撞的构造原理与分组密码结构见 `knowledge/crypto-block-ciphers.md`，口令爆破与 hashcat 模式见 `knowledge/misc-password-cracking.md`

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

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（抗碰撞性、Merkle–Damgård 结构这类密码学性质是否还成立）｜L2 实现/库层（hashpump、hlextend、fastcoll 等具体工具的版本状态）｜L3 工具/环境层（PHP 版本、OpenSSL 的编译选项、`hash_equals` 是否默认）｜L4 题型/出题层（碰撞文件上传、长度扩展伪造 admin 是否还常见）；L1 几乎不再变化，本题材的失效几乎全部集中在 L3 的语言与库版本上。
- **L1｜MD5 碰撞**：仍然成立。2004 年之后 MD5 的抗碰撞性就没了，`fastcoll` 对给定前缀生成碰撞对仍是秒级，chosen-prefix 构造要几分钟到几小时但已属普通算力可完成；2023–2026 的题里 `md5sum` 一致的两个文件依旧是最便宜的入口，corkami 那套 PDF/ZIP/PNG 碰撞文件也仍然可用。
- **L1｜SHA-1 碰撞**：窗口收窄。SHAttered（2017）与 2020 年的 chosen-prefix 结果之后，自造 SHA-1 碰撞的成本虽降到 GPU 可承受量级，但仍高于赛时预算；NIST 在 2022 年底的算法迁移计划里把 SHA-1 的全面退役定在 2030 年，所以「用现成碰撞 PDF」仍是 2023–2026 的标准打法，自造不是。
- **L1｜长度扩展**：仍然成立。这是 Merkle–Damgård 结构（MD5/SHA-1/SHA-256）的性质而非实现 bug，只要 MAC 写成 `hash(secret || msg)` 就存在；SHA-3、BLAKE2、BLAKE3 用海绵结构先天免疫，判断入口仍是正文那句「看到 secret-prefix 就先算 keylen」，2023–2026 年间也没有任何库版本能改变这条结构判据。
- **L2｜hashpump**：已失效（作为首选链路）。hashpump 的最后一个版本停在 2015 年前后，源码直接调 OpenSSL 的 MD5 低级接口，OpenSSL 3.x（2021-09 起）把这些 API 标为 deprecated，2023 年后的主流发行版普遍开了 `OPENSSL_NO_DEPRECATED`，源码直接编不过；替代是用纯 Python 的 hlextend 重跑同一组 `sig/data/append/keylen`。
- **L2｜hlextend**：仍然成立。它是纯 Python 实现，MD5/SHA-1/SHA-256/SHA-512 四种状态都能续写，Python 3.13（2024-10）上不依赖任何 C 扩展；正文那段 `sha.extend(b'&admin=1', ...)` 的调用签名未变，赛后交脚本时比 hashpump 更省事。
- **L2｜PHP 弱比较 `0e`**：窗口收窄。PHP 8.0（2020-11）改写了数字与字符串的比较规则：`0 == "abc"` 由 true 变 false，但 `"0e123" == "0e456"` 这类两侧都是数字字符串的情况仍相等，所以 `md5($x) == 0` 只有在哈希真以 `0e` 开头时才成立；PHP 8.4（2024-11）未再改这条语义，但题面换 8.x 镜像后老 payload 会大面积失效。
- **L2｜`hash_equals` 与 HMAC**：仍然成立。HMAC 的 ipad/opad 结构不受长度扩展影响，`hash_equals` 从 PHP 5.6 起就提供常数时间比较；PHP 8.4（2024-11）与主流框架都默认走 HMAC 或 AEAD，正文的「HMAC 误用清单」到 2023–2026 年只剩「看代码里有没有自己拼 secret」这一条还有命中率。
- **L3｜截断哈希与生日攻击**：仍然成立。只比前 N 位时复杂度是 16^(N/2) 量级，前 6 位十六进制的空间约 1.7×10^7，生日界落在 2^12 次尝试，单机秒级；2023–2026 的题基本按这个窗口出，改 N 只改时间不改可行性，注意 `substr` 取的是 hex 还是 raw 二进制。
- **L3｜二进制文件上传与框架校验**：条件可用。WAF 与框架层从 2023 年起默认拒绝二进制、强制 `hash_equals`、并对上传做 MIME 嗅探，MD5 碰撞文件上传题因此更多出现在自写 Flask/PHP 校验脚本的靶场里；拿真实 CMS 打之前先确认它比对的是 `md5_file` 还是内容哈希再算签名。
- **L4｜题型**：仍然成立。碰撞文件上传、长度扩展伪造 admin、截断哈希碰撞三类在 2023–2026 仍是 Crypto/Web 的常规题；变化是出题人把场景缩到「自写校验脚本 + 只比前几位」，正文的 5 分钟检查清单（比较方式、是否 secret-prefix、是否截断）仍是三行判完。
- **验证**：跑 `php -v` 确认 7.x 还是 8.x（决定 `0e` 题的 payload 形态），`python -c "import hlextend; print(hlextend.__file__)"` 确认长度扩展链路在，再用 `fastcoll` 生成一对文件后 `md5sum` 两者必须一致，三条都过才说明本文主路径在当前环境成立。

## 攻击链与解题流程

### Step 1：确认算法与 MAC 构造

**前置条件**：题目比较两个哈希/MAC，或服务端用 `hash(secret + msg)` 做签名。

**命令**：

```python
import hashlib
print(hashlib.md5(b'a').hexdigest())
print(len(hashlib.md5(b'').digest()))        # 16 字节 / 32 hex
# 判定构造：拿到源码或从长度反推
# md5(secret+msg)  -> 长度扩展（Merkle–Damgård）
# md5(msg+secret)  -> 长度扩展失效，改碰撞或截断
# hmac(key,msg)    -> 实现正确则不可扩展
```

先分清三件事：算法（MD5/SHA-1/SHA-256/CRC32）、拼接顺序（`secret||msg` 才能扩展）、比较方式（`==`/`===`/`substr`/二进制比较）。`==` 在 PHP 里会把 `0e` 开头的字符串当科学计数法，是魔术哈希的入口；`hash_equals` 才是安全比较。若响应里直接回显哈希，可用来验证每条 payload 是否按预期生效，先本地复现再打远程。

**预期输出**：算法与拼接顺序、可扩展性判定、已知哈希值。

**失败分支**：① 是 HMAC 正确实现 → 放弃扩展，转密钥长度/弱密钥；② `secret` 在末尾 → 扩展无效，转选择前缀碰撞；③ 哈希被截断到 8 位 → 转生日攻击。

### Step 2：长度扩展：补齐 glue padding 再追加

**前置条件**：`hash(secret || msg)` 且已知 `secret` 长度（或可爆破 1–64）。

**命令**：

```bash
hashpump -s <原签名hex> -d 'user=guest' -a '&admin=1' -k 16
```

```python
import hlextend
h = hlextend.new('sha1')
sig = bytes.fromhex('...')                 # 原签名
msg = b'user=guest'
new = h.extend(b'&admin=1', msg, 16, sig)  # secret 长度 16
print(new)                                  # 含 glue padding 的新消息
print(h.hexdigest())                        # 新消息的签名
```

原理：MD5/SHA-1/SHA-256 都是 Merkle–Damgård 结构，内部状态就是哈希值本身。给定 `H(secret||msg)`，把该哈希当作初始状态、从 `len(secret)+len(msg)` 的位置继续压缩 `append`，中间必须补上原始消息的 glue padding（`0x80` + 若干 `0x00` + 64 位长度），服务端重新计算 `hash(secret || msg || glue || append)` 时正好得到同一个签名。关键细节：`secret` 长度未知就爆破 1–64，每个长度对应不同的 glue 长度，逐个试；glue padding 里有 `\x00`，HTTP 传输要走 `--data-binary`/URL 编码，否则被截断。

**预期输出**：带 glue 的新消息 + 对应签名，服务端校验通过。

**失败分支**：① 所有 secret 长度都失败 → 构造不是 `secret||msg`，回 Step 1；② 服务端拒绝二进制 → 改 base64 通道或换碰撞路线；③ 签名仍不对 → padding 长度位算错（按比特数而非字节数）。

### Step 3：MD5 选择前缀碰撞与 SHA-1 SHAttered

**前置条件**：要求「两段不同内容、同一哈希」，且能控制消息前缀。

**命令**：

```bash
# 选择前缀碰撞：两个文件共享 prefix，碰撞块不同
fastcoll -p prefix.bin -o a.bin b.bin
md5sum a.bin b.bin
# 需要「内容不同但都合法」时用 hashclash 的 UniColl（同前缀不同后缀）
```

```python
from binascii import hexlify
data = open('a.bin','rb').read()
print(len(data), data[:32].hex())
```

fastcoll 生成的是 128 字节的碰撞块，两个文件在第 19 字节附近不同但 MD5 相同；`-p` 把任意前缀拼进两个文件，所以「同一前缀 + 不同后文」可以做到。若题目比较的是「上传的 PDF 与展示的 PDF」，用 SHAttered 的两个 PDF（同 SHA-1 不同内容）；若比较的是文件后缀/格式，用 corkami 的格式碰撞（同 MD5 的 PNG/ZIP 对）。传输二进制时全程用 base64 或 `--data-binary`，`curl -d` 会在 `\x00` 处截断。

**预期输出**：两个哈希相同、内容不同的文件；服务端接受。

**失败分支**：① 前缀受限 → 用 UniColl 的同前缀变体；② SHA-256 要求碰撞 → 现实不可行，转长度扩展或逻辑漏洞；③ 上传被内容检测 → 用格式碰撞（polyglot）让两边都能解析。

### Step 4：魔术哈希、弱比较与 CRC32 线性

**前置条件**：PHP `==` 比较、截断比较，或 CRC32 校验可被改写。

**命令**：

```php
var_dump('0e462097431906509019562988736854' == '0e830400451993494058024219903391'); // true
var_dump(md5('240610708'));   // 0e462097431906509019562988736854
```

```python
# CRC32 线性：crc(x) 是 GF(2) 上的线性映射，可解出 4 字节修正量
import zlib, itertools
def crc32(b): return zlib.crc32(b) & 0xffffffff
target = 0xdeadbeef
base = b'A' * 16
# 对 32 个比特位分别翻转，构造 32x32 影响矩阵，解线性方程组
```

PHP 的 `==` 对「数字字符串」做数值比较：两个 `0e` 开头的 MD5 都等于 0，`240610708` 与 `QNKCDZO` 是经典组合；PHP 8 收紧了「字符串 vs 数字」但两个纯数字字符串之间仍是数值比较，所以 `0e` 对 `0e` 仍成立。数组绕过（`md5([]) === null`）、`hash_equals` 的时序侧信道是相邻题型。CRC32 是线性的：`crc(a⊕b) = crc(a)⊕crc(b)`（等长、同初值），所以能通过解 32×32 的 GF(2) 方程组把任意 4 字节改成目标 CRC，常用于「改文件内容但保留校验值」。

**预期输出**：`true` 的比较结果、CRC 匹配的伪造文件。

**失败分支**：① `===` 严格比较 → 魔术哈希失效，转碰撞；② CRC 带初值/长度参与 → 线性关系破坏，回到暴力 4 字节；③ `hash_equals` → 无侧信道，放弃。

### Step 5：本地验证与远程交付

**前置条件**：payload 已构造，准备打远程。

**命令**：

```bash
# 本地先按服务端逻辑复算
python -c "import hashlib;print(hashlib.md5(b'secret'+open('new.bin','rb').read()).hexdigest())"
# 二进制安全传输
curl -s --data-binary @new.bin http://target/api -H 'Content-Type: application/octet-stream'
```

验证清单：本地复算的哈希与预期一致；glue padding 长度按比特算（`len*8`）；远程传输后服务端收到的字节数等于本地文件大小；比较函数确认是 `==` 而非 `===`。远程失败时优先怀疑编码（URL/base64/表单）与截断（`\x00`、`&`、`=`），其次才是碰撞本身。

**预期输出**：远程返回 flag 或「认证通过」。

**失败分支**：① 字节数不符 → 传输层截断，改 base64；② 哈希不符 → secret 长度猜错，重跑 1–64；③ 被 WAF 拦 → 拆分请求或换字段。

## 常见变体与绕过


- **secret 长度未知**：爆破 1–64。
- **append 需 URL 编码**：注意 `&`/`=`。
- **二进制安全**：用 `--data-binary`/base64。
- **双重哈希**：`md5(md5(x))` 仍可用碰撞。
- **加盐**：盐在末尾时长度扩展失效。
- **HMAC 正确实现**：转攻密钥长度/弱密钥。
- **secret 长度未知**：1–64 全爆破，每条对应不同 glue。
- **append 含特殊字符**：`&`/`=`/`\x00` 必须 URL 编码或 base64。
- **二进制安全**：`--data-binary`、`files=` 上传，别用 `-d`。
- **双重哈希**：`md5(md5(x))` 仍可用同一碰撞块。

## 工具与脚本模板

- **fastcoll**：MD5 选择前缀碰撞。
- **hashclash**：UniColl/生日碰撞变体。
- **hlextend / hashpump**：长度扩展。
- **corkami/collisions**：格式碰撞 polyglot。
- **SHAttered 样本**：SHA-1 碰撞 PDF。
- **hashcat**：口令类哈希（配套 `misc-password-cracking`）。
- **PHP CLI**：本地验证弱比较。
- **zlib.crc32**：CRC32 线性伪造。
- **SageMath**：GF(2) 线性方程求解。
- **xxd/binwalk**：碰撞块字节对比。
- **Burp**：二进制请求改包。
- **Python hashlib**：复算与回归。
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
| 忘了 glue padding | 扩展签名不对 | 补 `0x80`+零+64 位长度 |
| 用 `curl -d` 传二进制 | 在 `\x00` 截断 | 改 `--data-binary` |
| 把 HMAC 当 `secret||msg` | 扩展无效 | 先确认实现 |

## 进阶方向

- 选择前缀碰撞与文件格式伪造。
- SHA-256 碰撞研究进展。
- 哈希长度扩展在 JWT/OAuth 中的利用。
- 碰撞 + 反序列化组合。

## 参考来源

- [corkami/collisions](https://github.com/corkami/collisions) — 访问于 2026-12-14
- [fastcoll](https://github.com/brimstone/fastcoll) — 访问于 2026-12-14
- [hashclash](https://github.com/cr-marcstevens/hashclash) — 访问于 2026-12-14
- [hlextend](https://github.com/stephenbradshaw/hlextend) — 访问于 2026-12-14
- [SHAttered](https://shattered.io/) — 访问于 2026-12-14
- [MD5 碰撞维基](https://en.wikipedia.org/wiki/MD5#Collision_vulnerabilities) — 访问于 2026-12-14
- [Length extension 百科](https://en.wikipedia.org/wiki/Length_extension_attack) — 访问于 2026-12-14
- [PHP 类型比较表](https://www.php.net/manual/en/types.comparisons.php) — 访问于 2026-12-14
- [CRC32 线性](https://en.wikipedia.org/wiki/Cyclic_redundancy_check) — 访问于 2026-12-14
- [ctf-wiki 哈希](https://ctf-wiki.org/crypto/hash/) — 访问于 2026-12-14
