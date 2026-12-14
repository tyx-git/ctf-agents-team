---
title: CTF Crypto - ASN.1/DER 解析与编码层绕过
categories:
  - crypto
topics:
  - ASN.1 BER/DER/CER
  - TLV 与 tag/length 编码
  - OID 与 AlgorithmIdentifier
  - PKCS#1 / PKCS#8 / SPKI
  - X.509 证书结构
  - 解析歧义与签名绕过
signals:
  - .der/.crt/.pem/.p12 或 base64 长串
  - 30 82 开头 / SEQUENCE
  - openssl asn1parse / pyasn1 / asn1crypto
  - OID 1.2.840.113549
  - BEGIN RSA PUBLIC KEY / BEGIN PUBLIC KEY
  - 证书校验 / 签名伪造
load_when: 题目给出 DER/PEM 证书、密钥或签名 blob，或验证逻辑涉及 ASN.1 解析、OID 比较、长度字段与证书链校验。
---

# CTF Crypto - ASN.1/DER 解析与编码层绕过

> **适用版本**: OpenSSL 3.x, Python 3.8+, pyasn1 0.5+, asn1crypto 1.5+
> **最后更新**: 2026-11-29
> **覆盖**: BER/DER/CER 差异、TLV 与高 tag 号、长度编码、INTEGER/OID/BIT STRING、PKCS#1/PKCS#8/SPKI、X.509、解析歧义（长度/编码/多重解析）与签名绕过
> **参考**: ITU-T X.690、RFC 8017 (PKCS#1 v2.2)、OpenSSL 文档、MFSA 2014-73 (CVE-2014-1568)

目录
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**第一信号**
- 附件是 `.der`/`.crt`/`.cer`/`.key`/`.p12`/`.pem`，或题目里给一段 base64（PEM 去头尾即 DER）。
- 裸字节以 `30 82`、`30 81`、`30 83` 开头（SEQUENCE + 长形式长度）；PEM 头为 `BEGIN CERTIFICATE`/`BEGIN RSA PUBLIC KEY`/`BEGIN PUBLIC KEY`/`BEGIN PRIVATE KEY`。
- 代码出现 `openssl asn1parse`、`pyasn1`、`asn1crypto`、`Crypto.Util.asn1`、`read_tlv`、`DerSequence`、`decode_digest_info`。
- 题目要求"伪造签名""绕过证书校验""OID 白名单""同一证书被两个解析器接受"，或服务返回 `nested asn1 error`/`Invalid length`/`wrong tag`。
- 签名验证代码里把 ASN.1 解析结果与"原始字节"混用（先 hash 原始字节，再解析出摘要比较）。

**5 分钟检查清单**
```bash
openssl asn1parse -inform DER -in task.der -i
openssl x509 -in cert.pem -text -noout | grep -E "Public Key Algorithm|Signature Algorithm|Subject Alternative"
python -c "print(open('task.der','rb').read(64).hex())"
```
```python
from asn1crypto import x509, keys, cms, pem
# 自动识别 PEM/DER
with open('cert.der','rb') as f:
    obj = x509.Certificate.load(f.read())
print(obj.native.keys())          # tbs_certificate / signature_algorithm / signature_value
print(obj['tbs_certificate']['subject_public_key_info'].native)
```

**现象与推断**

| 观察 | 推断 | 下一步 |
| --- | --- | --- |
| `30 82 XX XX` | DER SEQUENCE，长度 2 字节 | 全量解析，记偏移 |
| `02 01 00` / `02 03 01 00 01` | INTEGER 0 / 65537 | 找 n、e 或 version |
| `03 82 ... 00 30 82` | BIT STRING 首字节 00，内含 DER 公钥 | 用 `-strparse` 二次解析 |
| `06 09 2A 86 48 86 F7 0D 01 01 01` | OID rsaEncryption | 看 AlgorithmIdentifier 的 parameters |
| `06 03 2B 65 70` | OID 1.3.101.112 (Ed25519) | 注意"无参数"约定 |
| `06 07 2A 86 48 CE 3D 02 01` | OID id-ecPublicKey | parameters 为曲线 OID |
| 长度字段 > 实际剩余字节 | 截断或被拼接 | 检查是否多重解析入口 |
| 同一 blob 两种工具解出不同结构 | parser differential | 攻击验证方所用的那一个 |

## 核心知识点

### 1. TLV 与 tag 编码

每个元素是 **T + L + V**，tag 一个字节拆成三段：

| 位 | 含义 |
| --- | --- |
| bit 7–6 | class：`00` universal、`01` application、`10` context-specific、`11` private |
| bit 5 | `1` 表示 constructed（内容由子 TLV 组成），`0` 表示 primitive |
| bit 4–0 | tag number；等于 `0x1F` 时进入高 tag 号形式，后续字节 base-128 续接（首字节 bit7=1 表示还有） |

常见 universal tag：`0x02` INTEGER、`0x03` BIT STRING、`0x04` OCTET STRING、`0x05` NULL、`0x06` OID、`0x13` PrintableString、`0x0C` UTF8String、`0x10` SEQUENCE、`0x11` SET、`0x17` UTCTime、`0x18` GeneralizedTime。`[0]` context tag 在 `30` 开头结构里随处可见（X.509 的 version/validity 等）。

### 2. 长度编码：BER 宽松，DER 唯一

| 形式 | 编码 | 说明 |
| --- | --- | --- |
| 短形式 | `L < 0x80`，直接写 1 字节 | `30 05` = SEQUENCE 长 5 |
| 长形式 | `0x80 \| n` 后跟 n 字节大端长度 | `30 82 01 0A` = 长 266 |
| 不定长 | `0x80` + 内容 + `00 00` (EOC) | 仅 BER，DER/CER 禁止 |

DER 的硬约束：必须 definite、长度必须最短、INTEGER 必须最短字节、SET OF 必须按 DER 排序、BOOLEAN 只能 `00`/`FF`、字符串用受限类型、时间必须带 `Z`。**解析器"接受 BER 变体"就是大多数 CTF 绕过的入口**——验证方用严格 DER，签名方/应用方用宽松解析，或者反过来。

### 3. INTEGER / OID / BIT STRING 细则

- INTEGER 是二进制补码：正数若最高位为 1 必须前置 `00`（`02 02 00 FF` = 255），负数前置 `FF`。BER 允许冗余前导 `00`（`02 03 00 00 05` 仍为 5），DER 不允许。**同一数值的多种编码**是"签名覆盖字节 vs 解析出数值"分歧的根源。
- OID 编码：前两段合并为 `40*a+b`（要求 `b<40`）；后续每段 base-128，末字节 bit7=0。`1.2.840.113549.1.1.1` → `2A 86 48 86 F7 0D 01 01 01`；`1.2.840.10045.2.1` → `2A 86 48 CE 3D 02 01`；`1.3.101.112` → `2B 65 70`。
- BIT STRING：首字节是"未使用位数"（`00` 表示整字节对齐），之后才是位串；SPKI 里装公钥时几乎总是 `03 <len> 00 <DER>`。
- AlgorithmIdentifier 是 `SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`；RSA 传统上要求 `NULL`，EdDSA 要求**省略** parameters，ECDSA 放曲线 OID。"参数写法不一致"是跨库互操作失败的常见原因。

### 4. 容器结构：从 PKCS#1 到 X.509

| 结构 | 顶层 | 关键字段 |
| --- | --- | --- |
| PKCS#1 公钥 | `SEQUENCE` | `INTEGER n`, `INTEGER e` |
| PKCS#1 私钥 | `SEQUENCE` | version, n, e, d, p, q, dp, dq, qinv, otherPrimeInfos |
| SPKI（X.509 公钥） | `SEQUENCE` | `AlgorithmIdentifier`, `BIT STRING`（内含 PKCS#1 公钥） |
| PKCS#8 私钥 | `SEQUENCE` | version, `AlgorithmIdentifier`, `OCTET STRING`（内含算法私钥） |
| X.509 证书 | `SEQUENCE` | `tbsCertificate`, `AlgorithmIdentifier`, `BIT STRING` 签名 |
| PKCS#7/CMS | `SEQUENCE` | version, digestAlgorithms, contentInfo(signedData)… |

三组最容易混的 PEM 头：`BEGIN RSA PUBLIC KEY` = PKCS#1（只有 n,e）；`BEGIN PUBLIC KEY` = SPKI；`BEGIN RSA PRIVATE KEY` = PKCS#1 私钥；`BEGIN PRIVATE KEY` = PKCS#8。若服务只接受其中一种而你能控制输入，就出现了类型混淆空间。

### 5. 解析歧义与绕过面向

1. **长度歧义**：BER 允许不定长与冗余长形式；若验证方只读前 `n` 字节、后续字节被忽略，可在合法签名后**追加垃圾**。CVE-2014-1568（BERserk）即 NSS 对签名中 ASN.1 值的宽松解析，使 PKCS#1 v1.5 签名可被伪造（MFSA 2014-73 明确写"lenient parsing of ASN.1 values"）。
2. **多重解析**：同一段字节，TLS 栈按 X.509 解、应用按 PKCS#7/CMS 解，或先解析再重新编码（`parse → re-encode → verify`），攻击者构造两解不一致的 blob。
3. **OID 比较 bug**：字符串前缀/后缀匹配、只比较前几段、把 `1.2.840.113549.1.1.11` 与 `.1.1.5` 混淆。
4. **DigestInfo 参数**：RFC 8017 要求 `DigestInfo.digestAlgorithm.parameters` 必须是 NULL；不检查参数或允许缺失，就可能换算法/OID 冲突。
5. **BIT STRING 未用位**：忽略 unused bits 校验，签名尾部可塞数据。
6. **OPTIONAL/缺省字段**：缺 `basicConstraints` 被当成 CA、缺 `keyUsage` 被放行。
7. **证书字段重复**：多个 CN/SAN 时不同库取不同项（"最后一个 CN" vs "第一个"）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（X.690 的 BER/DER 编码规则是否仍成立）｜L2 实现/库层（OpenSSL、pyasn1、asn1crypto、cryptography 的解析严格度）｜L3 工具/环境层（Python、发行版 OpenSSL 版本、默认校验策略）｜L4 题型/出题层（"同一字节流两种解析"还考不考）；越靠 L1 越稳，靠 L2 的解析器差分最容易被一次依赖升级打散。
- **L1｜BER 宽松解析与 DER 唯一编码的分歧**：仍然成立。X.690 里 DER 要求定长、最短长度、INTEGER 最短字节、SET OF 排序，只要验证方与签名方用了不同严格度的解析器，"同一数值多种编码"就能绕；这是结构性缺陷，2023 年后依旧成立。
- **L1｜INTEGER 冗余前导与 BIT STRING 未用位数**：仍然成立。`02 03 00 00 05` 在 BER 下仍是 5，BIT STRING 首字节的未用位数一旦被忽略，SPKI 里嵌的公钥就能整体移位；正文「INTEGER / OID / BIT STRING 细则」这一节与库版本无关。
- **L2｜OpenSSL 3.x 的 `asn1parse` 与 `-strparse`**：窗口收窄。1.1.1 已于 2023-09-11 EOL，3.4（2024-10）成为主线，`-strparse` 仍在，但 3.0 起走 provider 架构后对畸形长度报错更早；想复现宽松解析要显式 `-inform BER`，不能指望默认容忍。
- **L2｜pyasn1 0.5+ 与 asn1crypto 1.5+ 的严格度差**：条件可用。pyasn1 的 `der` 解码器默认接受不定长（`0x80` 加 EOC），asn1crypto 更接近严格 DER；正文「解析器差分」这条路要求两个库都跑并对比结构，只跑一个会漏掉主解。
- **L2｜cryptography 迁到 Rust 解析器**：窗口收窄。自 3.4（2021）起 X.509 与 PKCS 解析走 Rust 实现，43.0（2024-07）与 OpenSSL 3.4 在"尾随字节、多重解析"上的行为已经不同；跨库比对必须实测，不能按 OpenSSL 的宽松度推断。
- **L3｜Python 3.13 的 `ssl` 默认安全等级**：条件可用。3.13 的 `ssl.create_default_context()` 仍按 OpenSSL 3.x 的安全等级拒绝 SHA-1 签名与弱密钥，"用 MD5 签证书"的路子已死；纯 ASN.1 编码层绕过不受影响，但验证逻辑得自己写。
- **L3｜X.509 证书链的现代默认**：窗口收窄。2023 年后主流校验路径普遍要求 CA 证书带 basicConstraints CA:TRUE 与 keyUsage，v1 证书、缺扩展的中间 CA 都会被拒；`openssl verify -x509_strict` 能复现这套严格检查。
- **L4｜题型现状**：条件可用。2014 年 BERserk 那一代"签名覆盖原始字节、解析却取数值"的题仍在出，但形式从"给证书"变成"给两个解析入口的源码"；正文按偏移记录 TLV 的流程比记历史编号更有用。
- **验证**：`openssl asn1parse -inform DER -in task.der -i` 记下每个 TLV 的偏移，再用 `python -c "from asn1crypto import x509; print(x509.Certificate.load(open('task.der','rb').read()).native.keys())"` 跑一遍，两边偏移与字段数一致才说明没有被多重解析。

## 攻击链与解题流程

### Step 1：解析成带偏移的树

```bash
openssl asn1parse -inform DER -in task.der -i
# 输出形如 0:d=0 hl=4 l=681 cons: SEQUENCE
# 定位到 BIT STRING 后，用其 offset 做二次解析，例如 -strparse 229
```

前提：拿到原始 DER 字节（不是重新编码过的）。失败分支：`asn1parse` 报 `Error in encoding` 时先用 `-inform PEM`，或先手工修长度字段。

### Step 2：语义化并 dump

```python
from asn1crypto import x509
c = x509.Certificate.load(open('task.der','rb').read())
tbs = c['tbs_certificate']
print(tbs['version'].native, tbs['serial_number'].native)
print(tbs['subject'].native)                       # dict，含 common_name
print(tbs['extensions'].native)                    # basic_constraints / key_usage 等
print(c['signature_algorithm']['algorithm'].dotted)  # 1.2.840.113549.1.1.11
```

### Step 3：找解析差异点

读验证方代码（或黑盒提交畸形 blob 看报错），回答三个问题：① 它解析的是原始字节还是重新编码的字节？② 它校验了哪些字段（OID、长度、NULL、未用位）？③ 它是否把"解析成功"当成"结构合法"？任一为"否"就是入口。

### Step 4：构造编码变体

```python
def tlv(tag, body, len_bytes=None):
    n = len(body)
    if len_bytes is None:                      # 最短编码（DER 合法）
        if n < 0x80:
            return bytes([tag, n]) + body
        k = (n.bit_length() + 7) // 8
        return bytes([tag, 0x80 | k]) + n.to_bytes(k, 'big') + body
    # 强制 k 字节长形式，可制造非最短编码（DER 非法、BER 接受）
    return bytes([tag, 0x80 | len_bytes]) + n.to_bytes(len_bytes, 'big') + body

# 1) 冗余长形式：30 81 05 ...（DER 非法、BER 合法）
# 2) 追加垃圾：合法签名后接 00 00 / 任意字节
# 3) INTEGER 前导零：02 03 00 00 05
# 4) OID 换写法：1.2.840.113549.1.1.5 与 1.1.11 混用测试
```

### Step 5：验证并提交

用 `openssl verify -CAfile`、目标服务的验签接口、或本地复现的验证函数测试每个变体；记录"哪个解析器接受、哪个拒绝"。成功标志是同一 blob 在验证方通过而在日志/另一解析器下呈现不同语义。

失败分支：对方用严格 DER + 完整字段校验 → 放弃编码层绕过，转向逻辑漏洞（自签名信任、未校验 EKU、证书链拼接、时间/序列号回绕）。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| 证书链拼接 | 把自签 CA 附在链尾，验证方不回查根 |
| 类型混淆 | 同时被当作证书与 CMS/PKCS#7 解析 |
| PEM 头伪造 | 改 `BEGIN/END` 标签让加载器选错解析路径 |
| 算法 OID 替换 | 把 `sha256WithRSA` 换成弱哈希或未知 OID，验证方回退 |
| 参数缺失/NULL | EdDSA 无参数、RSA 要 NULL，错配导致校验分支不同 |
| JWT `x5c` | base64url 里嵌 DER 证书，库版本不同解析不同 |
| PKCS#12 | 密码保护 + 多证书，常作"取私钥"入口 |
| 截断长度 | 只解析前缀、忽略尾部，签名覆盖范围缩小 |

## 工具与脚本模板

**严格 DER 检查器（发现非最短编码）**

```python
def walk(bs, off=0, end=None, depth=0):
    end = len(bs) if end is None else end
    while off < end:
        tag = bs[off]; off += 1
        ln = bs[off]; off += 1
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0:
                raise ValueError('indefinite length at %d (BER only)' % off)
            raw = bs[off:off+n]; off += n
            L = int.from_bytes(raw, 'big')
            if raw[0] == 0 or L < 0x80:
                print('non-minimal length at', off, raw.hex())
        else:
            L = ln
        print('  '*depth, hex(tag), 'len', L, 'at', off)
        if tag & 0x20:
            walk(bs, off, off+L, depth+1)
        off += L
```

**OpenSSL 常用命令**

```bash
openssl x509 -inform DER -in c.der -out c.pem
openssl asn1parse -in c.pem -i -dump
openssl pkey -pubin -in pub.pem -text -noout
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1
```

`asn1c`/`pyasn1-codec` 生成解析器需实测：先用 ASN.1 模块文本描述结构，再编译；题目给的常常是残缺 schema，手写 TLV 解析更快。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 PEM 当 DER 解析 | `asn1parse` 报错 | 去头尾、base64 解码后再解析 |
| 偏移按字符算 | `-strparse` 位置全错 | 偏移是**字节**偏移，基于原始 DER |
| BIT STRING 忘跳首字节 | 内层解析 tag 不对 | `03 len 00` 后才是内容 |
| 长度含 T/L | 解析越界 | L 只计 V 的长度 |
| 重编码后验签 | 签名失效 | 验签必须用原始字节 |
| 多解析器结果不同就慌 | 不知以哪个为准 | 以**验证方**实际调用的库为准 |
| 只测一种变体 | 报"绕不过" | 长度/编码/结构三类各测一遍 |

**如何确认假设**

1. 本地 `TLV 解析 → 重新编码`，与原字节逐字节一致，说明没有隐藏的非规范编码。
2. 用 `openssl asn1parse` 与 `asn1crypto` 双工具对照，两者对同一 blob 的结构描述应一致；不一致处就是攻击点。
3. 变体被验证方接受后，把同一 blob 喂给严格解析器并记录差异，作为漏洞证据。

## 进阶方向

- BERserk 类漏洞的完整论文与利用（PKCS#1 v1.5 + 宽松解析），以及后续在 Java/Python 生态的复现。
- Parser differential 系统化研究：TLS 栈、CMS、S/MIME 对同一字节的语义分歧。
- ASN.1 语法模糊测试（AFL + asn1c 生成的 parser），CTF 里多表现为"崩溃即 flag"。
- 证书路径校验（RFC 5280）细节：name constraints、policy constraints、CRL/OCSP。
- 后量子证书 OID（ML-DSA/SLH-DSA）的编码差异，属于新兴出题点。

## 参考来源

- [ITU-T X.690: ASN.1 编码规则（BER/CER/DER）](https://www.itu.int/rec/T-REC-X.690) — 访问于 2026-11-29
- [RFC 8017: PKCS #1 v2.2（RSA 结构与 DigestInfo）](https://www.rfc-editor.org/rfc/rfc8017.html) — 访问于 2026-11-29
- [OpenSSL asn1parse 手册](https://docs.openssl.org/3.0/man1/openssl-asn1parse/) — 访问于 2026-11-29
- [asn1crypto：Python ASN.1 库](https://github.com/wbond/asn1crypto) — 访问于 2026-11-29
- [MFSA 2014-73: RSA Signature Forgery in NSS (CVE-2014-1568)](https://www.mozilla.org/en-US/security/advisories/mfsa2014-73/) — 访问于 2026-11-29
- [CTF Wiki - 证书格式（PEM/DER 转换）](https://ctf-wiki.org/crypto/certificate/introduction/) — 访问于 2026-11-29
