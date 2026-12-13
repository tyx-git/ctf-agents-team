---
title: "CTF Forensics - PCAP 中的 TLS 解密与明文恢复"
categories: ["forensics"]
topics:
  - "SSLKEYLOGFILE 主密钥日志的生成、格式与注入 Wireshark"
  - "TLS 1.2 的 RSA 密钥传输与 ECDHE 不可解的判据"
  - "TLS 1.3 握手加密、HelloRetryRequest 与 KeyUpdate"
  - "会话复用、PSK、session ticket 对解密的影响"
  - "QUIC/HTTP3 的 Initial 密钥与 keylog 标签"
  - "证书链、SNI 元数据与解密失败分支"
signals:
  - "tshark -Y tls.handshake.type==1 能过滤出 ClientHello"
  - "记录层以 16 03 01 或 16 03 03 开头，其后大量 17 03 03 应用数据"
  - "ServerHello 的 cipher suite 为 0x002F/0x0035/0x009C/0x009D 等 TLS_RSA_WITH_* 套件"
  - "握手流中出现 ServerKeyExchange（handshake type 12）"
  - "存在主密钥日志文件，行首为 CLIENT_RANDOM 或 CLIENT_HANDSHAKE_TRAFFIC_SECRET"
  - "UDP 443 上出现首字节 0xC0 起始的 QUIC 长头包，版本字段 0x00000001"
  - "证书 Subject/SAN 与 ClientHello 的 server_name 扩展不一致"
  - "Wireshark Protocol 列显示 TLSv1.3 但 Payload 仍是 Encrypted Application Data"
load_when: "pcap 中出现 TLS/QUIC 握手与加密应用数据，需要判断能否用 keylog 或服务器私钥还原明文时加载本文"
---

# CTF Forensics - PCAP 中的 TLS 解密与明文恢复

> **适用版本**：Wireshark/tshark 4.0–4.6（`tls.*` 字段命名）、OpenSSL 1.1.1–3.5、NSS/BoringSSL 系浏览器、Go 1.16+ 的 KeyLogWriter、Node.js 12.19+
> **最后更新**：2026-12-13
> **覆盖**：SSLKEYLOGFILE 全链路、TLS1.2 私钥可解边界、TLS1.3 与复用、QUIC keylog、证书/SNI 元数据、解密失败分支
> **参考**：RFC 8446、RFC 5246、RFC 9001、Wireshark TLS Wiki、Mozilla NSS Key Log Format、OpenSSL keylog 回调文档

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

先跑 `tshark -r cap.pcap -q -z io,phs` 看协议层级占比，再看 `Statistics > Conversations > TCP` 的端口分布。不要一上来就去找 keylog——先确认哪些流本来就**不需要解密**（明文 STARTTLS、明文 DNS、HTTP/3 的 Initial 里的 SNI）。

**判读（看到 X 说明 Y）**

- 记录层首字节 `0x16 0x03 0x01` 且长度字段合理，说明这是握手记录；但 `0x0301` 是 legacy 版本号，TLS1.3 的 ClientHello 也用 `0x0301`，**不能据此判版本**，要看 supported_versions 扩展（43）里是否含 `0x0304`。
- ServerHello 之后立刻出现 `0x14 0x03 0x03 0x00 0x01 0x01`（ChangeCipherSpec 哑包）且后面紧跟 `0x17` 记录，说明是 TLS1.3 的兼容性填充，密钥状态未变。
- ClientHello 与 ServerHello 之间只有两个记录，之后全是 `0x17`，且 ServerHello 里的 cipher 是 `0x1301/0x1302/0x1303`，说明是 TLS1.3，握手消息已加密。
- ServerHello 返回 `0x002F/0x0035/0x009C/0x009D` 这类 `TLS_RSA_WITH_*`，且握手流中**没有** ServerKeyExchange，说明密钥传输型握手，拿到服务器 RSA 私钥即可全程解密。
- 握手流中出现 ServerKeyExchange（handshake type 12），说明是 DHE/ECDHE，服务器长期私钥只用于签名，抓包+私钥无法还原会话密钥。
- 一条 TCP 流里出现两次 ClientHello（第二次的 random 不同），说明发生了重协商或客户端证书认证后的重新握手，需要两套密钥材料。
- UDP 443 上首字节 `0xC0–0xFF` 且固定位 0x40 置位，说明是 QUIC 长头；`0xC0` 是 Initial，`0xD0` 是 0-RTT，`0xE0` 是 Handshake，`0xF0` 是 Retry。
- 题目给了 `.log`/`.txt` 且内容含 `CLIENT_RANDOM`、`CLIENT_TRAFFIC_SECRET_0` 字样，说明是 NSS 格式主密钥日志，直接注入 Wireshark 即可。
- 题目给了 `.p12/.pfx/.key` 且证书为 RSA，说明走私钥路线；证书为 ECDSA 且握手是 ECDHE 时，私钥路线直接判死。
- 证书 issuer 与 subject 相同、有效期为负数天、SAN 为空，说明是自签名/临时证书，常见于 C2 或中间盒拦截，解密路线要按拦截器处理。
- Protocol 列已经是 `TLSv1.3` 但 Info 列写着 `Application Data`，说明 Wireshark 认得协议但拿不到密钥，此时唯一出路是 keylog。

**决策（看到 X → 下一步做什么）**

- 有 ServerKeyExchange → 放弃私钥路线，立刻转 keylog；若题目没给 keylog，改从 DNS/SNI/证书/时间戳做侧信道。
- 无 ServerKeyExchange 且有 RSA 套件 → 找私钥：证书一起给的 `.p12`、`server.key`、`id_rsa`，或从 pcap 的 SMB/HTTP 传输里再捞一次。
- 给了 keylog 但解不开 → 先比对 `client_random` 是否在 keylog 里，再查 pcap 是否含 ClientHello。
- 只有 UDP 443 → 先解 QUIC Initial 取 SNI/ALPN，再判断是否需要 1-RTT 的 keylog。
- 只有中间片段、缺 ClientHello → 放弃该流解密，转 `Follow TCP Stream` 看长度特征 + 证书时间线。
- 有 `NewSessionTicket` 且 ClientHello 带 41 扩展 → 判定为复用握手，keylog 必须是本次复用时写出的那份。

**补测清单（按序执行，命中即停）**

1. `tshark -r cap.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.random` —— 拿到 client_random 清单。
2. `tshark -r cap.pcap -Y "tls.handshake.type==12"` —— 有输出则私钥路线出局。
3. `tshark -r cap.pcap -Y "tls.handshake.type==4"` —— 有 NewSessionTicket 说明存在复用可能。
4. `grep -c CLIENT_RANDOM keys.log` + `grep <random> keys.log` —— 判断 keylog 是否覆盖本次握手。
5. `tshark -r cap.pcap -Y "quic"` —— 确认是否还有 HTTP/3 旁路。
6. `tshark -r cap.pcap -Y "tls.alert_message"` —— 有 alert 说明连接被中断，明文可能不完整。

## 核心知识点

### SSLKEYLOGFILE 的产生、格式与注入

- 行格式为 `<LABEL> <client_random_hex> <secret_hex>`，空格分隔、LF 结尾；`#` 开头是注释，Wireshark 解析时跳过，可以留任意备注。
- 标签集合由 NSS 定义：`CLIENT_RANDOM`（TLS≤1.2）、`CLIENT_EARLY_TRAFFIC_SECRET`、`CLIENT_HANDSHAKE_TRAFFIC_SECRET`、`SERVER_HANDSHAKE_TRAFFIC_SECRET`、`CLIENT_TRAFFIC_SECRET_0`、`SERVER_TRAFFIC_SECRET_0`、`EXPORTER_SECRET`、`EARLY_EXPORTER_SECRET`。
- TLS1.2 且为 ECDHE 时，`CLIENT_RANDOM` 行的第三字段是派生后的 **master secret**（48 字节），不是 48 字节 premaster；Wireshark 对两种来源都能处理，但自己写脚本时别搞混。
- 产生方式：Firefox/Chromium 认环境变量 `SSLKEYLOGFILE`（NSS/BoringSSL 内置）；`openssl s_client -keylogfile keys.log`；Node.js `node --tls-keylog=keys.log`。
- Python 不认环境变量，必须显式 `ctx.keylog_filename = "keys.log"`（3.8+）；`requests`/`urllib3` 默认不接线，所以用 requests 抓的流量默认没有 keylog。
- Go 同样不认环境变量，要设置 `tls.Config.KeyLogWriter`（Go 1.16+ 才有该字段）。
- 注入 Wireshark：`Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename`；tshark 用 `-o tls.keylog_file:/abs/path/keys.log`（4.x 键名，旧版为 `ssl.keylog_file`）。
- 多份日志可 `cat a.log b.log | sort -u > all.log` 合并，重复行不报错；同一 client_random 的多行会以后出现者为准。
- 权限问题极常见：root 写出的 `0600` keylog，普通用户启动的 Wireshark 读不到且**不报错**，只是继续显示 Encrypted。
- 验证是否真的读入：`tshark -r x.pcap -o tls.keylog_file:k.log -Y "tls.app_data" -T fields -e tls.app_data | head -n 3`，能出十六进制明文才算成功。

```bash
# 采集侧：让客户端吐出 keylog
SSLKEYLOGFILE=/tmp/keys.log firefox https://target/ &
openssl s_client -connect target:443 -servername target -keylogfile /tmp/keys.log </dev/null

# 分析侧：先确认协议层级与握手
tshark -r cap.pcap -q -z io,phs
tshark -r cap.pcap -Y "tls.handshake.type==1" \
  -T fields -e frame.number -e tls.handshake.random -e tls.handshake.extensions_server_name

# 注入 keylog 后确认能否出明文
tshark -r cap.pcap -o tls.keylog_file:/tmp/keys.log \
  -Y "tls.app_data" -T fields -e ip.dst -e tcp.dstport -e tls.app_data | head -n 3
```

### TLS1.2 的私钥可解边界：RSA 与 (EC)DHE

- 只有密钥传输型套件（`TLS_RSA_WITH_AES_128_CBC_SHA`=0x002F、0x0035、0x009C、0x009D）才用服务器公钥加密 48 字节 premaster，服务器私钥可解。
- 判据是 ServerHello 之后**没有** ServerKeyExchange；一旦出现 type 12，说明是 DHE/ECDHE，长期私钥仅用于签名，会话密钥由临时私钥协商，拿包+私钥也算不出。
- ECDHE 参数在 ServerKeyExchange 里：curve_type=3（named_curve）、曲线 id `0x0017`=secp256r1、`0x0018`=secp384r1、`0x001D`=x25519；X25519 的公钥是裸 32 字节。
- 私钥路线还要求 pcap 含 ClientKeyExchange（type 16），否则拿不到被加密的 PMS；截断包经常恰好缺这一段。
- Wireshark 的 RSA Keys list 是五元组 `ip,port,protocol,keyfile,password`；tshark 对应 `-o "tls.keys_list: 10.0.0.5,443,http,/path/server.key"`。
- 私钥来源优先级：题目直接给的 `server.key` > `.p12` 里导出的（`openssl pkcs12 -in s.p12 -nodes -nocerts`）> pcap 中 HTTP/SMB 明文传输的密钥文件。
- 若证书是 ECDSA 而套件是 `TLS_ECDHE_ECDSA_*`（0xC02B/0xC02C），即使拿到 ECDSA 私钥也解不开应用数据，因为密钥交换不在证书密钥上。
- TLS1.2 允许重协商：同一 TCP 内第二个 ClientHello 会换一套密钥，若两次都走 RSA，同一私钥仍可解两段，但要分别指定。
- 解出后校验点：明文里应能读到 `GET /`、`Host:`、HTTP 状态行；若读出的是随机字节，说明密钥错配（最常见是把 ECDSA 私钥当 RSA 用）。

| 场景 | 判据（抓包可见） | 动作 |
| --- | --- | --- |
| TLS1.2 + RSA 密钥传输 | 有 ServerHello，无 ServerKeyExchange，套件 0x002F/0x009C | 导入服务器私钥 |
| TLS1.2 + DHE/ECDHE | 出现 ServerKeyExchange(12)，套件 0xC02F/0xC030/0x009E | 私钥无用，转 keylog |
| TLS1.3 | ServerHello 后紧跟 CCS 哑包，再出现 EncryptedExtensions(8) | 只能靠 keylog |
| 会话复用 | ClientHello 带 pre_shared_key(41) 或 session_ticket(35) | keylog 必须是本次握手写出的 |
| QUIC/HTTP3 | UDP 443，长头首字节 0xC0 | Initial 免密可解，1-RTT 需 keylog |

### TLS1.3：握手即加密，keylog 是唯一路径

- ServerHello 之后除 CCS 兼容哑包外，EncryptedExtensions(8)、Certificate(11)、CertificateVerify(15)、Finished(20) 全在 `0x17` 记录里，用 handshake traffic secret 加密。
- 派生链：`HKDF-Extract(0, 0) → early_secret`，`derive_secret(early, "derived")` 再与 ECDHE 共享密钥 `HKDF-Extract` 得 handshake_secret，再分 `c hs traffic`/`s hs traffic`，最后 `c ap traffic`/`s ap traffic`。
- 因此服务器私钥在 TLS1.3 下**完全无效**：RSA 私钥只用于 CertificateVerify 的签名验证，不参与任何密钥派生。
- keylog 的匹配键仍是 ClientHello 里的 32 字节 client_random；只抓到 ServerHello 之后的片段，即使给了完整 keylog 也无法关联，因为索引键缺失。
- HelloRetryRequest：ServerHello.random 固定为 `CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C`，此时第一份 ClientHello 的密钥材料作废。
- KeyUpdate(24) 之后用 `CLIENT_TRAFFIC_SECRET_1`、`_2`……；只有 `_0` 时，KeyUpdate 之后的应用数据解不开，表现为同一条流「前半段明文、后半段密文」。
- 0-RTT（early_data 扩展 42）用 `CLIENT_EARLY_TRAFFIC_SECRET`；服务端拒绝 0-RTT 时客户端会重发，pcap 里出现两份相同请求，别把被拒的那份当最终结果。
- TLS1.3 的证书是加密的，所以「从证书读主机名」这条只有在解密后成立；未解密时只能看 SNI。
- 判断是否 1.3：`tshark -Y "tls.handshake.extensions_supported_version == 0x0304"`，比对 cipher 是否落在 0x1301–0x1305。

### 会话复用、PSK 与 ticket

- TLS1.2 复用：ClientHello 的 session_id 非空或带 session_ticket(35)，ServerHello 回相同 session_id，此时无 ServerKeyExchange 也**不代表**能用私钥解。
- TLS1.3 复用：服务端在握手完成后用 NewSessionTicket(4) 下发（一条连接可发多张），客户端下次在 ClientHello 带 pre_shared_key(41) 与 psk_key_exchange_modes(45)。
- 复用握手的 client_random 是**新的**，keylog 必须包含这次复用握手写出的 secret；拿上一次完整握手的 keylog 解不开，这是最常见的翻车点。
- 复用判据：ClientHello 有 41 扩展且 modes 里是 `psk_dhe_ke(1)`；ServerHello 里出现 selected_identity 且没有 Certificate 消息。
- ticket 内容是服务端加密的会话状态（stek 加密），与 keylog 无关，不要试图把 ticket 本身解开——它不是密文容器而是不透明 blob。
- `psk_dhe_ke` 同时带 ECDHE 时，即使拿到 PSK 也需要 DHE 份额；只有 `psk_ke` 是纯 PSK，安全性完全依赖 ticket。
- 反向取证价值：NewSessionTicket 的 ticket_lifetime 与 ticket_age_add 可判断客户端何时复用、复用了多少次。
- Wireshark 对复用的处理：keylog 命中时 `tls.app_data` 依然可解，Info 列会显示 `Application Data` 而非 `Continuation Data`。

### QUIC / HTTP3 的解密

- QUIC 走 UDP 443（也可能自定义端口），长头首字节 0x80 位为 1、固定位 0x40 为 1，类型位 0x30：0=Initial、1=0-RTT、2=Handshake、3=Retry；版本 `0x00000001` 为 v1。
- Initial 包用**固定 salt** 派生密钥，不需要 keylog：v1 salt = `38762cf7f55934b34d179ae6a4c80cadccbb7f0a`，`HKDF-Extract(salt, client 初始 DCID)` 再 `HKDF-Expand-Label(..., "client in"/"server in")`。
- 所以即使题目不给 keylog，Initial 的 CRYPTO 帧里也能解出 ClientHello，直接读 SNI、ALPN、supported_versions。
- Handshake 与 1-RTT 必须 keylog；QUIC 的 keylog 行首标识是 **client 初始 DCID 的十六进制**，不是 client_random，这是和 TLS 最大的差异。
- 0-RTT 用 `CLIENT_EARLY_TRAFFIC_SECRET`，1-RTT 用 `CLIENT_TRAFFIC_SECRET_0`/`SERVER_TRAFFIC_SECRET_0`；标签写错不会报错，只会解出乱码。
- v1 与 draft-29 的 salt 不同（draft 用 `c3eef712c72ebb5a11a7d2432bb46365bef9f502`），版本字段 `0xFF00001D` 表示 draft-29；salt 用错时解出的是随机字节而非解码失败。
- 连接迁移后 DCID 变化但 1-RTT 密钥不变，Wireshark 需要把同一四元组的多个 CID 归到一条流里看。
- HTTP/3 头部用 QPACK 压缩，QUIC 解完后 Wireshark 直接给出 `http3.headers` 的 `:path`/`:authority`；只看得到 Initial 时不会有 http3 层。
- 判据：`tshark -r cap.pcap -Y "quic.long.packet_type==0"` 有输出且量大，说明是 HTTP/3 流量。

```python
import hmac, hashlib
# QUIC v1 Initial 密钥派生（仅演示 client in 方向，服务端同理换 "server in"）
SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
SALT_D29 = bytes.fromhex("c3eef712c72ebb5a11a7d2432bb46365bef9f502")

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def expand_label(secret, label, length=16):
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:length]

initial = hkdf_extract(SALT_V1, bytes.fromhex("0123456789abcdef"))  # client 初始 DCID
key = expand_label(initial, b"quic key"); iv = expand_label(initial, b"quic iv")
hp  = expand_label(initial, b"quic hp")
print(key.hex(), iv.hex(), hp.hex())
```

### 证书链、SNI 与元数据

- SNI 在 ClientHello 的 server_name 扩展(0)，TLS1.3 也是明文（除非 ECH），是最稳的目标域字段。
- 证书 Subject CN 与 SAN 列表可能与 SNI 不同：CDN 回源、泛域名 `*.example.com`、一张证书挂多个域名，都是常态。
- 对比命令：`tshark -Y "tls.handshake.extensions_server_name" -T fields -e tls.handshake.extensions_server_name` 对 `-e x509sat.uTF8String`。
- 自签名或异常证书：issuer==subject、有效期极短、SAN 为空、序列号为 1，常见于 C2 与中间盒。
- SCT 扩展(18) 与 OCSP stapling 状态(5) 的内容可作时间线锚点：证书签发时间与 pcap 首包时间对齐可排除伪造。
- ALPN 扩展(16) 决定上层协议（h2/http/1.1/h3/dot），ALPN 与端口不符时通常是隧道或打洞。
- JA3/JA4 指纹（套件、扩展、曲线顺序的哈希）可区分客户端工具：curl、openssl s_client、python-requests 的 JA3 各不相同。
- ECH 生效时外层 SNI 是掩护域名，真实 SNI 在加密的 inner ClientHello 里，只有 keylog 能看。
- 证书 notBefore/notAfter 与 pcap 时间窗对比，能判断抓包是否在证书有效期内，进而判断是否为事后重放。

### 解密失败的分支

- 现象：Preferences 填了 keylog，Protocol 列依旧 `Application Data`，且无任何报警。
- 分支 A 密钥错配：keylog 与 pcap 不是同一次会话。用 client_random 交集比对即可判定，交集为空就是拿错了文件。
- 分支 B 缺 ClientHello：pcap 从中间开始，Wireshark 无法用 random 索引 keylog；补救只能去找同批次的另一个 pcap。
- 分支 C 记录截断：`tls.record.length` 大于实际 `frame.len - 5`，说明 snaplen 太小或包被 editcap 切过，重组必然失败。
- 分支 D 中间盒拦截：一条 TCP 里出现两段独立握手，第二段证书不同；需要拦截器的私钥或两套 keylog。
- 分支 E KeyUpdate 缺标签：只有 `_0` 没有 `_1`，表现为前段能解后段不能。
- 分支 F QUIC 参数错：salt 用错（v1 vs draft-29）或 keylog 标识用了 SCID 而非 DCID。
- 分支 G STARTTLS：SMTP/LDAP/PostgreSQL 先明文协商再升级，需要先在明文段拿到主机名，再把私钥按端口映射（`Decode As`）。
- 分支 H DTLS：UDP 上的 DTLS1.2 走 `dtls` 协议字段，`tls.keylog_file` 同样生效但过滤条件要换成 `dtls.app_data`。

## 攻击链与解题流程

### Step 1：协议画像与材料清点

**目的**：确定哪些流可解、手里有什么（keylog / 私钥 / 什么都没有），避免在不可解的方向上浪费时间。
**命令**：

```bash
tshark -r cap.pcap -q -z io,phs
tshark -r cap.pcap -T fields -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -Y "tls.handshake.type==1" | sort -u
```

**失败分支**：若 `io,phs` 只显示 `data`，说明端口非 443 或记录层被分片；用 `-d tcp.port==8443,tls` 强制解码，或在 GUI 里 `Decode As > TLS`。若一个 TLS 流都没有，转去查 DNS/HTTP 旁路，别硬解密。

### Step 2：注入密钥材料

**目的**：把 keylog 或私钥挂到解析器上，并立即验证是否生效。
**命令**：

```bash
# keylog 路线
tshark -r cap.pcap -o tls.keylog_file:/tmp/keys.log -Y "tls.app_data" | head -n 5
# 私钥路线（RSA Keys list 的 uat 格式：ip,port,protocol,keyfile,password）
tshark -r cap.pcap -o "tls.keys_list: 10.0.0.5,443,http,/tmp/server.key," -Y "http.request"
```

**失败分支**：keylog 不生效先查三件事——文件路径是否绝对路径、Wireshark 进程能否读到（权限）、pcap 里 client_random 是否在 keylog 中。私钥不生效则用 `openssl rsa -in server.key -check` 确认密钥与证书匹配（`openssl x509 -noout -modulus` 比对模数）。

### Step 3：还原应用层对象

**目的**：把解密后的字节还原成可读请求与可导出的文件，而不是停在十六进制。
**命令**：

```bash
tshark -r cap.pcap -o tls.keylog_file:k.log -Y "http.request" \
  -T fields -e http.host -e http.request.uri -e http.user_agent
tshark -r cap.pcap -o tls.keylog_file:k.log --export-objects http,./out
tshark -r cap.pcap -o tls.keylog_file:k.log -Y "http2.headers" -T fields -e http2.headers.name
```

**失败分支**：HTTP/2 若只看到 `http2.data` 而无 headers，说明 HPACK 动态表因丢包错位，改用 `Follow > TCP Stream` 导出原始字节再手工拆帧；若导出对象为空但能看到明文长度，多半是 chunked 编码，需按 `Transfer-Encoding` 重组。

### Step 4：处理复用、QUIC 与重协商分支

**目的**：覆盖 Step 2/3 解不开的那部分流量，避免漏掉主 flag。
**命令**：

```bash
tshark -r cap.pcap -Y "tls.handshake.type==4" -T fields -e frame.number -e tls.handshake.ticket_lifetime
tshark -r cap.pcap -Y "quic.long.packet_type==0" -T fields -e quic.tls.handshake.extensions_server_name
tshark -r cap.pcap -o tls.keylog_file:k.log -Y "quic" -T fields -e quic.frame_type
```

**失败分支**：QUIC 只解出 Initial 时，从 `quic.tls.handshake.extensions_server_name` 取 SNI，再回 DNS 记录与证书时间线做侧信道；重协商场景把第二段 ClientHello 的 random 单独去 keylog 里找，找不到就说明只有第一段材料。

### Step 5：交叉验证与产物固化

**目的**：证明解出来的明文确实来自目标会话，而不是同 IP 的其它连接或残留缓冲。
**命令**：

```bash
sha256sum ./out/* 2>/dev/null
tshark -r cap.pcap -o tls.keylog_file:k.log -Y "http.response.code>=200" \
  -T fields -e frame.time -e ip.dst -e http.content_length | sort | head
```

**失败分支**：若导出文件哈希与题目给定哈希不符，先确认是否被 gzip 压缩（`file` 判断后 `zcat`）；若时间线对不上，检查 pcap 时间戳是 UTC 还是本地，`tshark -t ud` 与 `-t ad` 各跑一次再比。

## 常见变体与绕过

- **只有客户端 keylog、没有服务端**：机制上 TLS1.3 的 `CLIENT_TRAFFIC_SECRET_0` 已足够解客户端方向；判据是 `tls.app_data` 能出请求但响应仍是 Encrypted。
- **keylog 被截断只剩 CLIENT_RANDOM**：说明是 TLS1.2 且写入时进程被杀；判据是文件里没有 `_HANDSHAKE_TRAFFIC_SECRET` 行，此时 1.3 流量全废、1.2 仍可解。
- **TLS1.2 但套件是 RSA**：题目故意给「看起来现代」的抓包；判据是 `tls.handshake.ciphersuite == 0x002f` 且无 type 12。
- **HelloRetryRequest**：random 固定值 `CF21AD74...`；判据是 ServerHello.random 十六进制完全等于该常量，此时要以第二次 ClientHello 为准。
- **0-RTT 重放**：客户端先发 early data 再被拒重发；判据是同一 URI 在短时间内出现两次，且第一次所在包的 `quic.long.packet_type` 或 `tls.handshake.type` 不同。
- **KeyUpdate**：同一流前后段加密强度不同；判据是 `tls.record.opaque_type==23` 之后突然出现无法解码的段，且 keylog 里最大编号只到 `_0`。
- **NSS 与 OpenSSL 标签差异**：老工具只写 `CLIENT_RANDOM`；判据是文件里完全没有 `TRAFFIC_SECRET` 字样，此时 1.3 一定解不开。
- **中间盒重协商**：一条 TCP 两段证书；判据是 `x509sat.uTF8String` 在同一条流里出现两组不同 issuer。
- **QUIC draft-29**：版本字段 `0xFF00001D`；判据是 Wireshark 显示 `QUIC (draft-29)`，salt 必须换成 draft 常量。
- **DTLS 1.2 over UDP**：判据是 `dtls.handshake.type` 有输出而 `tls` 无输出，过滤条件要整体换协议名。
- **明文 STARTTLS 升级**：判据是同一流前半段有 `220`/`250` 响应、后半段才是 `0x16`；需要给端口单独配私钥。

## 工具与脚本模板

- `tshark -o tls.keylog_file:<path>`：无 GUI 注入主密钥日志，最常用的一条。
- `tshark -o "tls.keys_list: <ip>,<port>,<proto>,<keyfile>,"`：注入 RSA 私钥，端口写 `443`，proto 写 `http`。
- `tshark -Y "tls.handshake.type==1" -T fields -e tls.handshake.random`：批量导出 client_random，用于和 keylog 求交集。
- `tshark --export-objects http,./out` / `--export-objects smb,./out`：把解密后的传输对象直接落盘。
- `editcap -A "2026-01-01 00:00:00" -B "2026-01-01 01:00:00" in.pcap out.pcap`：按时间窗裁剪，排除干扰流。
- `openssl s_client -connect host:443 -keylogfile k.log -servername host`：手工复现并同步产出 keylog。
- `openssl pkcs12 -in server.p12 -nodes -nocerts -out server.key`：从 PKCS#12 提取明文私钥。
- `openssl x509 -noout -modulus -in cert.pem | openssl md5` 与 `openssl rsa -noout -modulus -in server.key | openssl md5`：确认证书与私钥配对。
- `ssldump -r cap.pcap -k keys.log -d`：轻量替代解析器，keylog 直接可用（`-k`）。
- `curl`/`nghttp2`/`h2load`：在有 keylog 的环境下复现 HTTP/2 请求，用于确认服务端行为。
- `pyshark` / `scapy`：脚本化抽取字段，注意 pyshark 依赖 tshark 二进制。
- `nss` 的 `certutil`、`pk12util`：处理 NSS 数据库里的证书与私钥。
- `ja3`/`ja4` 计算脚本：按 ClientHello 字段生成客户端指纹，用于归因而非解密。

```python
#!/usr/bin/env python3
# 依赖：纯标准库。用途：比对 keylog 与 pcap 的 client_random 交集，定位「解不开」的原因
import re, subprocess, sys

pcap, keylog = sys.argv[1], sys.argv[2]
out = subprocess.run(
    ["tshark", "-r", pcap, "-Y", "tls.handshake.type==1",
     "-T", "fields", "-e", "tls.handshake.random"],
    capture_output=True, text=True, check=True).stdout
pcap_randoms = {line.strip().replace(":", "").lower() for line in out.splitlines() if line.strip()}

keylog_randoms = set()
for line in open(keylog, encoding="utf-8", errors="ignore"):
    if line.startswith("#") or not line.strip():
        continue
    parts = line.split()
    if len(parts) >= 2 and len(parts[1]) == 64:
        keylog_randoms.add(parts[1].lower())

hit = pcap_randoms & keylog_randoms
print(f"pcap 握手数={len(pcap_randoms)} keylog 条目={len(keylog_randoms)} 交集={len(hit)}")
for r in sorted(hit):
    print("MATCH", r)
if not hit:
    print("结论：keylog 与 pcap 不匹配 —— 不是同一次会话，或 pcap 缺 ClientHello")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 配了 keylog 仍全是 Encrypted 且无提示 | 文件权限不可读，Wireshark 静默失败 | 用 `tshark -o tls.keylog_file` 复测，排除 GUI 配置问题 |
| 部分流能解、部分不能 | keylog 只覆盖了其中一次会话（复用/重协商） | 按 client_random 逐流比对，而不是整包判断 |
| TLS1.3 配了服务器私钥依旧解不开 | 1.3 应用密钥不经过证书私钥 | 放弃私钥路线，改找 keylog 或做侧信道 |
| QUIC 解出乱码 | salt 用错版本，或 keylog 标识用了 SCID | 先确认版本字段，再用初始 DCID 匹配 |
| 导出对象比预期少 | 响应是 chunked 或 HTTP/2 多路复用 | 按 stream id 分别导出，或看 `http2.data.data` |
| 明文出现重复请求 | 0-RTT 被拒后客户端重发 | 以 Finished 之后的那份为准 |
| keylog 行数是 0 字节 | 客户端根本没接线（Python requests、Go 默认） | 换 `openssl s_client` 或改代码设置 keylog 回调 |
| 时间线全错一小时 | pcap 时间戳时区与题目假设不一致 | `tshark -t ud` 与 `-t ad` 各导一次对比 |

- 验证：`tshark ... -Y "tls.app_data" -T fields -e tls.app_data` 输出非空且能以 ASCII 读出 `GET`/`POST`/`HTTP/1.1`，才算解密成功。
- 验证：导出对象的 `sha256sum` 与题目给的哈希一致，或文件能被 `file` 正确识别，才算还原成功。
- 验证：keylog 的 client_random 集合与 pcap 的交集数等于目标流数，才算「覆盖完整」而非「碰巧解了一条」。
- 验证：QUIC 侧必须能读到 `http3.headers` 的 `:path` 才叫解到应用层，只解出 Initial 只能算拿到 SNI。
- 验证：时间线用 `frame.time_epoch` 与证书 notBefore 对比，落在区间内才算证据可用。

## 进阶方向

- 用 `qlog` 与 pcap 对照：同一连接的 qlog 导出后与 Wireshark 的 QUIC 事件逐帧比对，验证密钥更新时机。
- 测量 keylog 的实际泄露面：在自建 nginx + BoringSSL 上跑 100 次会话，统计 keylog 行数与标签覆盖，找出「哪些握手不写 secret」。
- 复现中间盒拦截：用 mitmproxy 做 TLS 终止，观察 pcap 中两段握手的证书差异与 ALPN 变化。
- ECH 实测：开启 ECH 的客户端与服务端，对比 keylog 有无时 Wireshark 能读到的 SNI 字段差异。
- 研究 TLS1.3 的 0-RTT 重放窗口：构造被拒与接受两种服务端策略，观察 pcap 里 early data 的记录长度与时间差。
- 把解密流程脚本化：从 pcap 自动产出 `stream -> 解密后明文 -> 对象文件 -> 哈希清单`，用于批量赛题。

## 参考来源

- RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3 — https://www.rfc-editor.org/rfc/rfc8446.html （访问于 2026-12-13）
- RFC 5246: The Transport Layer Security (TLS) Protocol Version 1.2 — https://www.rfc-editor.org/rfc/rfc5246.html （访问于 2026-12-13）
- RFC 9001: Using TLS to Secure QUIC — https://www.rfc-editor.org/rfc/rfc9001.html （访问于 2026-12-13）
- RFC 9114: HTTP/3 — https://www.rfc-editor.org/rfc/rfc9114.html （访问于 2026-12-13）
- Wireshark Wiki: TLS — https://wiki.wireshark.org/TLS （访问于 2026-12-13）
- Mozilla NSS: Key Log Format — https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format （访问于 2026-12-13）
- OpenSSL 文档：SSL_CTX_set_keylog_callback — https://docs.openssl.org/master/man3/SSL_CTX_set_keylog_callback/ （访问于 2026-12-13）
- RFC 8448: Example Handshake Traces for TLS 1.3 — https://www.rfc-editor.org/rfc/rfc8448.html （访问于 2026-12-13）
