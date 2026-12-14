---
title: PKI 证书与 CT 日志取证
categories: ["misc"]
topics:
  - X.509 v3 字段与关键扩展 OID（SAN/keyUsage/EKU/basicConstraints）
  - DER 与 PEM 互转及 openssl x509 离线取证
  - CSR、CA 签名与证书链 / name constraints
  - SCT（RFC 6962）结构与 crt.sh 检索
  - OCSP/CRL、PKCS#12 与 JKS 提取
signals:
  - x.509
  - openssl x509
  - subjectaltname
  - certificate transparency
  - sct
  - crt.sh
  - pkcs12
  - p12 / jks / cer 附件
load_when: 题目给出证书、CSR、p12/jks，或要求从 CT 日志反查资产时，按本卡解析与追踪。
---

# PKI 证书与 CT 日志取证

> **适用版本**: OpenSSL ≥ 1.1.1（3.x 亦可）、keytool（JDK 8+）；解析全离线，仅 crt.sh 需出网
> **最后更新**: 2026-12-04
> **覆盖**: X.509 v3 字段与 OID、DER/PEM、openssl 取证、CSR 与 CA 签名、链与 name constraints、SCT、crt.sh、OCSP/CRL、PKCS#12/JKS
> **参考**: RFC 5280、RFC 6962、RFC 6960、certificate.transparency.dev、docs.openssl.org

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 附件含 `.cer` / `.crt` / `.pem` / `.der` / `.p12` / `.pfx` / `.jks` / `.csr`。
- `file` 报 `Certificate, Version=3`；报 `data` 则多半是 DER 二进制。
- 文本首行为 `-----BEGIN CERTIFICATE-----` 或 `-----BEGIN PRIVATE KEY-----`。
- 描述出现 "certificate transparency"、"SAN"、"intermediate"、"CA 签发"。
- 流量里出现 `application/pkix-cert`、`application/x-pkcs12`、`application/pkcs10`。
- 给了域名却访问不了，却要求"从公开日志找子域名"。

### 5 分钟检查清单

```bash
file cert.*
openssl x509 -in cert.cer -inform DER -noout -subject -issuer -dates 2>/dev/null
openssl x509 -in cert.pem -noout -text | head -60
openssl x509 -in cert.pem -noout -ext subjectAltName
keytool -list -v -keystore s.jks -storepass changeit 2>/dev/null | head -40
```

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `openssl x509` 报 `unable to load certificate` | 输入是 DER，需 `-inform DER` | 转 PEM 后重解析 |
| `-text` 里 SAN 含一串内网域名 | 证书是资产测绘金矿 | 提取全部 DNS 名并解析 |
| 出现 `CT Precertificate SCTs` 扩展 | 证书被提交到 CT 日志 | 解析 SCT，按 log_id 反查日志 |
| `basicConstraints: CA:FALSE` 但签发者是中间 CA | 正常叶证书，链需补齐 | 用 AIA 的 `caIssuers` 下载中间证书 |

## 核心知识点

### X.509 v3 关键字段

- `tbsCertificate` 含 version、serialNumber、signature、issuer、validity、subject、SPKI、extensions；外层 `signatureAlgorithm` 必须与 tbs 内一致，不一致即算法混淆类问题。
- `validity` 用 UTCTime（≤2049）或 GeneralizedTime（≥2050），格式 `YYMMDDHHMMSSZ`；序列号最长 20 字节。
- `subject`/`issuer` 是 RDNSequence，同一 RDN 多值用 `+` 连接，OpenSSL 打印顺序与 DER 顺序相反。

```bash
openssl x509 -in cert.pem -noout -serial -subject -issuer -dates -fingerprint -sha256
openssl asn1parse -in cert.pem -i | sed -n '1,25p'
```

### 关键扩展 OID

| OID | 名称 | 用途 |
| --- | --- | --- |
| 2.5.29.17 | subjectAltName | SAN：DNS/IP/URI/email，现代校验只看这里 |
| 2.5.29.15 | keyUsage | digitalSignature/keyEncipherment/certSign 位 |
| 2.5.29.37 | extKeyUsage | serverAuth(1.3.6.1.5.5.7.3.1)、clientAuth(.2)、codeSigning(.3) |
| 2.5.29.19 | basicConstraints | `CA:TRUE/FALSE` + pathlen |
| 2.5.29.14 | subjectKeyIdentifier | SKI，链匹配常用 |
| 2.5.29.35 | authorityKeyIdentifier | AKI，指向签发者 SKI |
| 2.5.29.31 | cRLDistributionPoints | CRL 地址 |
| 2.5.29.32 | certificatePolicies | 策略 OID，CTF 常藏串 |
| 1.3.6.1.5.5.7.1.1 | authorityInfoAccess | OCSP + caIssuers URL |
| 1.3.6.1.4.1.11129.2.4.2 | SCT List | 嵌入式签名时间戳列表 |

- SAN GeneralName 类型：`dNSName[2]`、`rfc822Name[1]`、`uniformResourceIdentifier[6]`、`iPAddress[7]`、`directoryName[4]`、`otherName[0]`；`iPAddress` 是 4/16 字节裸二进制，按长度判 IPv4/IPv6。
- Precert Poison OID 为 `1.3.6.1.4.1.11129.2.4.3`，值为 critical + NULL，出现在预证书里。

### DER 与 PEM 互转及 openssl 取证开关

- PEM = Base64(DER) 加 `-----BEGIN CERTIFICATE-----` 头尾与每行 64 字符折行（RFC 7468）；转换只改编码不改签名，可无损往返。
- `-modulus` 与私钥 `openssl pkey -noout -modulus` 对比可确认配对（CTF 最常见检查）；`-pubkey` 可再喂 `openssl pkey -pubin -text -noout` 看曲线或 RSA 位数。

```bash
openssl x509 -in cert.pem -outform DER -out cert.der     # PEM -> DER
openssl x509 -in cert.der -inform DER -out cert.pem      # DER -> PEM
openssl asn1parse -inform DER -in cert.der -i -dump | head
openssl x509 -in c.pem -noout -text -pubkey -modulus -ocsp_uri
```

### CSR、CA 签名与证书链

- CSR（PKCS#10）含 `certificationRequestInfo`（subject、SPKI、attributes）与自签名，**不含** issuer 与有效期。
- 证书 = CA 用私钥对 tbsCertificate 签名；CTF 常要求自己当 CA 签一张。
- 链：叶 → 中间 → 根，靠 issuer/subject 与 AKI/SKI 连接，缺中间时用 AIA `caIssuers` 补齐。
- `name constraints`（2.5.29.30）限制子树可签发域名/IP，只对 CA 生效；解析错误的 `permittedSubtrees` 会导致越权签发。

```bash
openssl req -in req.csr -noout -text
openssl x509 -req -in r.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -out r.pem
openssl verify -CAfile ca.pem -untrusted inter.pem leaf.pem
```

### SCT（RFC 6962）与 crt.sh

- SCT = `version(1)` + `log_id(32)` + `timestamp(8, 毫秒)` + `extensions(2字节长度+内容)` + `DigitallySigned`（hash alg + sig alg + len + sig）。
- 嵌入点两处：TLS 扩展 18；X.509 扩展 `1.3.6.1.4.1.11129.2.4.2`（SCT List：2 字节总长，再逐条 2 字节长度 + SCT）。
- `log_id` 是日志公钥的 SHA-256，可到日志列表（Google Argon/Xenon 等）反查；Merkle Tree Leaf 为 `version=0, leaf_type=0, timestamp(8), entry_type(2)=0, ASN.1Cert(3字节长度+证书)`。
- crt.sh 支持按域名、组织、序列号、证书 SHA-256 检索，`output=json` 给结构化结果。

```bash
openssl x509 -in c.pem -noout -text | awk '/CT Precertificate SCTs/,0' | head -20
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
curl -s "https://crt.sh/?Serial=$(openssl x509 -in c.pem -noout -serial | cut -d= -f2)&output=json" | jq .
```

### OCSP、CRL 与 PKCS#12/JKS

- OCSP（RFC 6960）：`-resp_text` 看状态；响应签名者须是 issuer 或 EKU 含 OCSPSigning 的委托响应者。
- CRL：`openssl crl -in list.crl -inform DER -noout -text`，看 `revokedCertificates` 的序列号与时间。
- PKCS#12：`-nodes -info` 一把梭；JKS 用 `keytool -list -v`，转 PKCS#12 用 `keytool -importkeystore`。

```bash
openssl pkcs12 -in bundle.p12 -nodes -out all.pem -info
openssl ocsp -issuer inter.pem -cert leaf.pem -url "$(openssl x509 -in leaf.pem -noout -ocsp_uri)" -resp_text
keytool -importkeystore -srckeystore s.jks -destkeystore s.p12 -deststoretype PKCS12
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（RFC 5280 的字段与扩展 OID、RFC 6962/9162 的 SCT 结构、签名与链验证规则）｜L2 实现/库层（OpenSSL 3.x 的 `x509`/`asn1parse`、`cryptography`、JDK `keytool`、PKCS#12/JKS 容器实现）｜L3 工具/环境层（系统信任库、CA/B 基线要求与证书有效期、OCSP/CRL 服务存活、crt.sh 限流）｜L4 题型/出题层（给证书解字段、给域名查 CT、还是考弱参数与越权签发）。L1 十年不动，L2 改命令，L3 是这一节真正的失效来源。
- **L1｜X.509 v3 字段与关键扩展 OID**：仍然成立。`subjectAltName`(2.5.29.17)、`keyUsage`(2.5.29.15)、`extKeyUsage`(2.5.29.37)、`basicConstraints`(2.5.29.19)、`AIA`(1.3.6.1.5.5.7.1.1) 的编号与语义由 RFC 5280 固定，2023–2026 没有任何改动；正文那张 OID 对照表可以直接当字典用，`iPAddress` 的 4/16 字节裸二进制判定同样不受库版本影响。
- **L1｜SAN 取代 CN 做主机名校验**：仍然成立。现代客户端只认 SAN，CN 在 2017 年后已从主机名匹配里退出（Chrome 58 起），所以「CN 写着 flag 但 SAN 为空」的证书在浏览器里必然报错；CTF 里判断证书是否「能用」时先看 SAN，再看 `extKeyUsage` 是否含 `serverAuth`，别被 subject 的漂亮字符串骗过去。
- **L1｜SCT 结构与 RFC 9162**：仍然成立。SCT 的 `version+log_id(32)+timestamp(8)+extensions+DigitallySigned` 布局自 RFC 6962 起未变，RFC 9162（2021-12）只是把它升级为 v2 并沿用同一编码；正文的「外层 OCTET STRING 头要剥掉再按 2 字节长度切」仍是解析失败的首要原因，2023 年后的证书一样适用。
- **L2｜OpenSSL 3.x 的取证命令面**：仍然成立。`openssl x509 -noout -text -ext subjectAltName -ocsp_uri`、`asn1parse -i -dump`、`verify -untrusted`、`pkcs12 -nodes -info` 在 3.0（2021-09）到 3.4（2024-10）之间没有破坏性变更；唯一要改的是习惯——`openssl rsa` 在 3.x 里已不推荐，取公钥/看模数统一用 `openssl pkey`，`-modulus` 的输出仍带前导零，比对时要先统一大小写与去零。
- **L2｜CA/B 证书有效期三连降**：窗口收窄。SC-081v3 于 2025-04-11 通过，2026-03-15 起公开信任 TLS 证书上限从 398 天降到 200 天，2027-03-15 降到 100 天，2029-03-15 降到 47 天；这意味着题面里「有效期两年」的样本只可能是 2026 年 3 月前签发或自签 CA，做时间线推理时要用签发日反推规则，而不是默认一年。
- **L2｜OCSP 退场与 CRL 回潮**：窗口收窄。CA/B 在 2024 年把 OCSP 响应改为可选，Let's Encrypt 于 2025 年停止提供 OCSP（具体日期以官方公告为准），于是 `-ocsp_uri` 为空、`openssl ocsp` 请求超时变成常态；正文第 6 节的 OCSP 取证要先判空再 fallback 到 CRL 与短有效期策略，别再默认每张公开证书都有 OCSP 端点。
- **L2｜JDK `keytool` 与 JKS/PKCS#12**：仍然成立。JDK 9 起默认 keystore 类型就是 PKCS12，但 `keytool -list -v -keystore x.jks` 仍能读老 JKS（`FE ED FE ED` 魔数），`-importkeystore` 转换命令从 JDK 8 到 JDK 21/23 都没变；注意 JDK 21 起强算法默认值收紧，用弱口令或 1024 位 RSA 的旧 keystore 可能直接报算法不可用。
- **L3｜crt.sh 的可用性**：窗口收窄。crt.sh 仍是按域名、序列号、组织反查 CT 的首选，但 2024 年后排队与超时明显变多，`output=json` 大结果集容易断；正文 Step 5 的横向枚举应预留 certspotter 一类替代源，并在脚本里给单次请求设超时，否则一道题会卡在等 JSON 上。
- **L3｜信任库与 `verify` 的默认行为**：条件可用。OpenSSL 3.x 不再把缺 `basicConstraints` 的自签证书当 CA，`openssl verify -CAfile` 的行为比 1.1.1 更严格；同时发行版信任库路径分裂（Debian 系在 `/etc/ssl/certs`，RHEL 系在 `/etc/pki/tls/certs`），写脚本时用 `openssl version -d` 取默认目录，别把路径写死。
- **L4｜题型重心迁移**：窗口收窄。2018 年前后流行「解 SCT 看时间戳」的纯解析题，2023 年后更多转向三类：给域名从 CT 里挖隐藏子域、给弱参数证书考 RSA 分解或 ECDSA nonce 复用、给 JKS/p12 考口令与容器格式；私有 CA 不提交 CT，所以遇到自签链要立刻切回字段与签名路线，别在 crt.sh 上耗时间。
- **验证**：`openssl version` 确认是否 3.x，对样本跑 `openssl x509 -in cert.pem -noout -dates -ext subjectAltName -ext authorityInfoAccess`，再 `openssl verify -CAfile root.pem -untrusted inter.pem leaf.pem` 看链是否闭合；最后把证书的 `notBefore`/`notAfter` 相减，若超过 200 天就说明它是 2026-03-15 之前签发或自签样本，可直接据此判断题目年代。

## 攻击链与解题流程

### Step 1 判型与解码

```bash
file cert*; head -c 40 cert.pem | xxd | head -2
openssl x509 -in cert.pem -noout -text || openssl x509 -inform DER -in cert.der -out cert.pem
```

**前提**: 拿到证书文件本体。
**失败分支**: 报 `no start line` 且 `file` 说 `data` —— 可能是截断 PEM 或裸 SPKI，用 `openssl asn1parse -inform DER` 看首字节 `30 82` 判断完整性。

### Step 2 抽字段找线索

```bash
openssl x509 -in cert.pem -noout -subject -issuer -serial -dates
openssl x509 -in cert.pem -noout -text | grep -iE 'DNS:|IP Address:|URI:|email:'
```

**前提**: 已转成 PEM。
**失败分支**: SAN 全是公网域名 —— 转 Step 5 做 CT 横向扩展，或看 `certificatePolicies` 的 OID 里是否藏 base32。

### Step 3 补链与验签

```bash
openssl x509 -in leaf.pem -noout -ext authorityInfoAccess
openssl verify -CAfile root.pem -untrusted inter.pem leaf.pem
openssl x509 -in leaf.pem -noout -modulus | md5sum; openssl pkey -in k.pem -noout -modulus | md5sum
```

**前提**: 有 AIA 或题目给了中间/根证书。
**失败分支**: 报 `unable to get issuer certificate` 且无 AIA —— 把中间证书当信任锚，或加 `-partial_chain`。

### Step 4 解 SCT / 找 CT 记录

```bash
openssl x509 -in cert.pem -noout -text | awk '/CT Precertificate SCTs/,0' | head -30
curl -s "https://crt.sh/?Serial=$(openssl x509 -in cert.pem -noout -serial | cut -d= -f2)&output=json" | jq .
```

**前提**: 证书含 SCT 扩展，或已知序列号。
**失败分支**: 无 SCT（私有 CA 不提交 CT）—— 改用 subject/issuer 里的组织名去 crt.sh 模糊搜。

### Step 5 从 CT 日志挖隐藏资产

```bash
curl -s 'https://crt.sh/?q=%25target.example&output=json' | jq -r '.[].name_value' | sort -u > subs.txt
curl -s 'https://crt.sh/?q=target.example&output=json' | jq -r '.[] | [.serial_number,.common_name] | @tsv'
dig +short $(head -5 subs.txt)
```

**前提**: 允许出网访问 crt.sh。
**失败分支**: 返回 `[]` 或超时 —— 换 `?Identity=`、`?O=`、`?Serial=`，或用 certspotter / censys 公开接口。

## 常见变体与绕过

- **只有私钥没证书**：`openssl pkey -in k.pem -pubout` 得公钥；RSA 私钥的 CRT 参数里可能藏 flag。
- **证书与私钥不配对**：用 `-modulus` 或 `openssl pkey -pubin` 比对，题目常故意给错。
- **自签名冒充 CA**：`basicConstraints` 缺失时 OpenSSL 3.x 默认不当 CA，需 `-CAfile` 显式信任。
- **PEM 里塞多张证书**：`openssl crl2pkcs7 -nocrl -certfile all.pem | openssl pkcs7 -print_certs -text` 一次全解。
- **证书里藏二进制**：`certificatePolicies` 的 CPS URI、SAN 的 `otherName` 常被塞 base64/zip。
- **弱 RSA 模数**：`-modulus` 后 RsaCtfTool 分解，再签同名证书；ECDSA nonce 复用则两张同 key 证书 r 相同即恢复私钥。
- **JKS 口令为空**：`keytool -list -keystore s.jks` 直接回车。

| 变体 | 判别 | 处理 |
| --- | --- | --- |
| `.p7b` 链文件 | `file` 报 PKCS#7 | `openssl pkcs7 -print_certs -text` |
| `.der` 无 PEM 头 | 首字节 `30 82` | `-inform DER` |
| 双层 Base64 套娃 | 文本里出现两段 base64 | 逐层解码后再判型 |

## 工具与脚本模板

```bash
#!/usr/bin/env bash
# 证书一站式取证：判型 -> PEM -> SAN/AIA/公钥/SCT
set -u
f=${1:?usage: cert_probe.sh <cert>}; t=$(mktemp -d)
if head -c 20 "$f" | grep -q BEGIN; then cp "$f" "$t/c.pem"
else openssl x509 -inform DER -in "$f" -out "$t/c.pem" || exit 1; fi
p=$t/c.pem
openssl x509 -in "$p" -noout -subject -issuer -serial -dates
for e in subjectAltName keyUsage extendedKeyUsage authorityInfoAccess; do
  echo "== $e =="; openssl x509 -in "$p" -noout -ext "$e" 2>/dev/null
done
openssl x509 -in "$p" -noout -pubkey | openssl pkey -pubin -noout -text | head -3
openssl x509 -in "$p" -noout -text | awk '/CT Precertificate SCTs/,0' | head -20
rm -rf "$t"
```

```python3
#!/usr/bin/env python3
# 解析证书内嵌 SCT List(1.3.6.1.4.1.11129.2.4.2)：sct_dump.py cert.pem
import struct, sys, datetime
from cryptography import x509

OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
cert = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
tbs = cert.extensions.get_extension_for_oid(OID).value.value
if tbs[0] == 0x04:                       # 剥掉外层 OCTET STRING 头
    tbs = tbs[4:] if tbs[1] & 0x80 else tbs[2:]
i = 0
while i + 2 <= len(tbs):
    n = struct.unpack(">H", tbs[i:i + 2])[0]
    sct, i = tbs[i + 2:i + 2 + n], i + 2 + n
    ts = struct.unpack(">Q", sct[33:41])[0]
    print(sct[1:33].hex(), datetime.datetime.utcfromtimestamp(ts / 1000), "UTC")
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| `openssl x509` 报 `unable to load certificate` | 输入为 DER 或 PKCS#7 | `file` + `openssl asn1parse -inform DER` |
| SAN 印刷为空但浏览器可用 | 未指定扩展名，输出被筛掉 | `-text` 全文搜 `Subject Alternative Name` |
| `verify` 失败但证书看着正常 | 缺中间证书或根不在信任库 | `-untrusted inter.pem` 显式补链 |
| SCT 时间差 8 小时 | SCT 是毫秒 UTC | `date -u -d @<秒>` 复核 |
| 解出的 SCT 长度不对 | 外层 OCTET STRING 头没剥 | 跳过 `04 82 xx xx` 再按 2 字节切 |
| p12 报 `mac verify error` | 口令错或文件是 JKS 伪装 | `head -c 4`：JKS magic 为 `FE ED FE ED` |

## 进阶方向

- 用 `cryptography` / `asn1crypto` 写自定义扩展解析，处理 `otherName` 里的任意 ASN.1。
- 验证 SCT 签名：按 log_id 找日志公钥，对 `DigitallySigned` 做 ECDSA/RSA 校验。
- Merkle 包含证明：`get-sth` + `get-proof-by-hash` 验证证书确在某棵树叶子。
- 弱参数攻击：小模数 RSA 分解、ECDSA nonce 复用/lattice、`name constraints` 绕过导致越权签发。

## 参考来源

- [RFC 5280: Internet X.509 PKI Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280)（访问于 2026-12-04）
- [RFC 6962: Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962)（访问于 2026-12-04）
- [RFC 6960: OCSP](https://www.rfc-editor.org/rfc/rfc6960)（访问于 2026-12-04）
- [RFC 7468: Textual Encodings of PKIX](https://www.rfc-editor.org/rfc/rfc7468)（访问于 2026-12-04）
- [How CT works - certificate.transparency.dev](https://certificate.transparency.dev/howctworks/)（访问于 2026-12-04）
- [openssl-x509 手册](https://docs.openssl.org/master/man1/openssl-x509/)（访问于 2026-12-04）
- [openssl-pkcs12 手册](https://docs.openssl.org/master/man1/openssl-pkcs12/)（访问于 2026-12-04）
