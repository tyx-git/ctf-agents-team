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
