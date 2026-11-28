---
title: CTF Forensics - 网络流量与 pcap 分析
categories:
  - forensics
topics:
  - pcap analysis
  - tshark
  - flow tracking
  - object export
  - HTTP reconstruction
  - DNS tunneling
  - TLS decryption
  - FTP
  - SMB
  - steganography
  - USB HID
  - wireless
signals:
  - .pcap
  - .pcapng
  - .cap
  - http
  - dns
  - tls
  - ftp
  - smb
  - usb
  - "802.11"
load_when: 题目给出 pcap/pcapng 抓包、要求还原 HTTP/FTP/SMB 内容、分析 DNS 隧道、解密 TLS 或解码 USB/无线流量时加载。
---

# CTF Forensics - 网络流量与 pcap 分析

> **适用版本**: Wireshark/tshark 4.2–4.6, tcpdump 4.99+, Zeek 6.x–8.x, aircrack-ng 1.7+, Python 3.10+ (scapy/dpkt)
> **最后更新**: 2026-11-28
> **覆盖**: pcap 过滤、流追踪、导出对象、HTTP/DNS/TLS/FTP/SMB 还原、流量隐写、无线/USB、取证脚本
> **参考**: tshark man page、pcap-filter、Wireshark CaptureFilters、Wireshark TLS 文档、Display Filter Reference

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [抓包格式与元数据](#抓包格式与元数据)
  - [tshark 过滤语法](#tshark-过滤语法)
  - [流追踪与导出对象](#流追踪与导出对象)
  - [HTTP 与 DNS 还原](#http-与-dns-还原)
  - [TLS 解密](#tls-解密)
  - [FTP 与 SMB 还原](#ftp-与-smb-还原)
  - [流量隐写与 USB 取证](#流量隐写与-usb-取证)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：识别与哈希](#step-1识别与哈希)
  - [Step 2：全局统计](#step-2全局统计)
  - [Step 3：按题型分流](#step-3按题型分流)
  - [Step 4：导出与还原](#step-4导出与还原)
  - [Step 5：时间线与关联](#step-5时间线与关联)
  - [Step 6：验证与提交](#step-6验证与提交)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

pcap 题的输入通常是一个几百 MB 到几 KB 的文件，题面只给"分析流量，找到 flag"。先把"流量里有什么协议"搞清楚，再决定是导出对象、追流、解密还是解码。

五分钟清单：

1. `file a.pcap` + `sha256sum a.pcap`；`capinfos a.pcap` 看包数、时间范围、链路类型、snaplen。
2. `tshark -r a.pcap -q -z io,phs` 看协议层次，一眼判断是 HTTP、DNS、TLS、SMB 还是自定义 TCP。
3. `tshark -r a.pcap -q -z endpoints,ip` 与 `-z conv,tcp` 找最大的会话。
4. `grep -a 'flag{' a.pcap`、`strings -a a.pcap | grep -i 'flag{'` 先碰运气，明文协议常常直接命中。
5. 记录第一个包的时间与时区（pcap 时间戳是 UTC，题面常按本地时间描述）。

| 输入特征 | 题型 | 首选命令 |
|----------|------|----------|
| 大量 `GET /`、`POST /` | HTTP 对象还原 | `--export-objects http,out` |
| 单字符/超长 DNS 查询 | DNS 隧道 | `-Y dns -T fields -e dns.qry.name` |
| `TLS Client Hello` 多 | 解密/SNI/证书 | `-o tls.keylog_file:...` |
| `FTP` 命令与 `ftp-data` | 凭据与文件 | `-Y ftp -T fields` |
| `SMB2` 大量读写 | 文件导出 | `--export-objects smb,out` |
| `URB_INTERRUPT` + 8 字节负载 | USB HID | 解码脚本 |
| `radiotap` / `802.11` | 无线 | `airdecap-ng` 解密 |
| 只有 `data.data` | 自定义/隐写 | 按端口抽负载 |

## 核心知识点

### 抓包格式与元数据

| 格式 | 魔数 | 说明 |
|------|------|------|
| pcap | `d4 c3 b2 a1` / `a1 b2 c3 d4` | 经典格式，全局头含 snaplen 与链路类型 |
| pcapng | `0a 0d 0d 0a` | 多接口、多 section，含注释与接口统计 |
| pcapng（gzip） | `1f 8b` | 少数工具直接压缩输出 |
| ERF | 特定头 | 硬件采集卡格式，tshark 可读 |

`capinfos a.pcap` 输出里重点看 `Number of packets`、`Capture duration`、`Snapshot length`、`Link type`（EN10MB 以太网、LINUX_SLL、RAW IP、IEEE802_11_RADIO）。snaplen 太小会截断应用层数据，导致"导出对象只有半截"。

```bash
capinfos a.pcap                 # 时间范围、包数、接口、snaplen
editcap -A "2026-11-01 08:00:00" -B "2026-11-01 09:00:00" a.pcap part.pcap
mergecap -w merged.pcap a.pcap b.pcap
```

### tshark 过滤语法

两套语法不能混用：`-f` 是 BPF 捕获过滤器（在读取时生效，语法见 pcap-filter），`-Y` 是 Wireshark 显示过滤器（在解析后生效）。写错位置最常见的报错是 `Invalid capture filter` 或 `Invalid display filter`。

```bash
tshark -r a.pcap -f "tcp port 80" -Y "http.request.method == \"POST\"" -T fields -e frame.number -e ip.src
tshark -r a.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0"
tshark -r a.pcap -Y "frame.len > 1400 && ip.src == 10.0.0.5"
tshark -r a.pcap -Y "http.response.code >= 400 || tls.alert_message"
```

常用字段：`ip.src`、`ip.dst`、`tcp.srcport`、`tcp.dstport`、`frame.time_epoch`、`frame.len`、`tcp.stream`、`http.host`、`http.request.uri`、`http.request.full_uri`、`http.user_agent`、`http.file_data`、`dns.qry.name`、`dns.a`、`dns.txt`、`tls.handshake.extensions_server_name`、`data.data`。

`-z` 统计类选项与 `-q` 搭配，避免每包一行：

```bash
tshark -r a.pcap -q -z io,stat,1
tshark -r a.pcap -q -z conv,tcp
tshark -r a.pcap -q -z endpoints,ip
tshark -r a.pcap -q -z io,phs
tshark -r a.pcap -q -z follow,tcp,ascii,3
```

字段名以本机版本为准：`tshark -G fields | grep -iE 'usbhid|ja3|x509'`。

### 流追踪与导出对象

`tcp.stream` 是同一 TCP 连接的序号，`-z follow,tcp,ascii,N` 直接还原会话；二进制用 `raw`，HTTP 用 `http` 模式。追流适合看自定义协议与"一问一答"式隐写。

`--export-objects` 是效率最高的手段：HTTP 会把响应体按 URI 落盘（自动处理 gzip/deflate 与 chunked），SMB 会把读写的文件落盘。同名文件会被覆盖，先按 task 分目录。

```bash
mkdir -p http_out smb_out
tshark -r a.pcap -q --export-objects http,http_out
tshark -r a.pcap -q --export-objects smb,smb_out
ls -lS http_out | head
```

导出对象为空时先确认：端口是否非标准（`-d tcp.port==8080,http` 解码为 HTTP）、是否 HTTP/2 或 QUIC、是否被截断、是否需要解密。

### HTTP 与 DNS 还原

HTTP 还原三件套：URL 列表、请求/响应体、头部里的凭据。`http.file_data` 是响应体原始字节，可能仍是 gzip，导出对象会解压，手工抽要自己解。

```bash
tshark -r a.pcap -Y "http.request" -T fields -e frame.number -e ip.src -e http.host -e http.request.full_uri -e http.user_agent
tshark -r a.pcap -Y "http.request.method==\"POST\"" -T fields -e http.file_data | tr -d ':\n' | xxd -r -p | head -c 400
tshark -r a.pcap -Y "http.authorization" -T fields -e http.authorization
```

`Basic` 认证的值是 Base64，`echo <b64> | base64 -d`。`Cookie` 与 `Set-Cookie` 常在 `http.cookie`/`http.set_cookie` 字段里，会话劫持题必看。

DNS 看三件事：查询名（隧道/外带）、响应地址（C2 解析）、TXT 记录（数据回传）。隧道判据是"同一域名下大量长随机标签"或"每秒固定频率查询"。

```bash
tshark -r a.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head
tshark -r a.pcap -Y "dns.qry.type==16" -T fields -e frame.number -e dns.qry.name -e dns.txt
tshark -r a.pcap -Y "dns.qry.name contains \"example.com\"" -T fields -e dns.qry.name | awk '{print length, $0}' | sort -rn | head
```

DNS 数据的还原顺序按 `frame.number` 排，别按抓包文件里 `sort -u` 后的字母序。

### TLS 解密

TLS 本身不隐藏元数据：SNI、证书、JA3、包长与时间都能看出"访问了谁、用了什么客户端"。题目给 `SSLKEYLOGFILE` 或服务器私钥时才能解内容。

```bash
tshark -r a.pcap -Y "tls.handshake.extensions_server_name" \
  -T fields -e frame.time -e ip.dst -e tls.handshake.extensions_server_name | sort -u
tshark -r a.pcap -o tls.keylog_file:sslkeys.log -Y "http.request" -T fields -e http.host -e http.request.uri
tshark -r a.pcap -o tls.keys_list:"10.0.0.5,443,http,/path/server.key" -Y "http" -T fields -e http.request.uri
```

- **keylog 文件**：浏览器 `SSLKEYLOGFILE` 导出，一行一个 `CLIENT_RANDOM <rand> <master>`；tshark 4.x 对 TLS 1.3 也支持。
- **RSA 私钥**：只能解 RSA 密钥交换的会话；TLS 1.3 与 ECDHE 无效。
- **TLS 1.3 + ECH**：SNI 也被加密，只能靠 IP、证书链长度、包时序推测。
- **证书**：`-Y "tls.handshake.type==11"` 抓 Certificate 消息，字段名以 `-G fields | grep x509` 为准；从证书的 CN/SAN 反查域名。

握手失败、`Alert`、`Client Hello` 后立刻 RST，往往是扫描或探测；统计 `tls.handshake.type==1` 的源数量可以量化扫描。

### FTP 与 SMB 还原

FTP 是明文：`ftp.request.command` + `ftp.request.arg` 直接给用户名、密码、文件名。数据传输走另一条 TCP（PASV/EPSV），需要从 `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)` 算端口，或直接筛 `ftp-data`。

```bash
tshark -r a.pcap -Y "ftp.request.command" -T fields -e frame.number -e ip.src -e ftp.request.command -e ftp.request.arg
tshark -r a.pcap -Y "ftp-data" -T fields -e data.data | tr -d ':\n' | xxd -r -p > ftp_out.bin
```

SMB：`smb2.filename` 给文件名，`--export-objects smb` 落盘。SMB3 的加密共享（`smb2.transform.header`）没有会话密钥解析不了，此时只能看元数据与文件大小。

```bash
tshark -r a.pcap -Y "smb2.cmd==5" -T fields -e frame.number -e smb2.filename
tshark -r a.pcap -q --export-objects smb,smb_out
```

凭据类协议还有 Kerberos（`kerberos.CNameString`）、LDAP 简单绑定、Telnet、SNMP community、Redis/Mongo 明文命令；都可用 `-Y <proto>` + `-T fields` 快速过一遍。

### 流量隐写与 USB 取证

隐写常见载体：

| 载体 | 判据 | 提取 |
|------|------|------|
| ICMP 负载 | `icmp.type==8` 的 `data.data` | 按序拼接后解码 |
| DNS TXT/CNAME | 异常 TXT 或长标签 | `-e dns.txt` 按帧序还原 |
| TCP 载荷 | 非标准端口、`data.data` | 抽 hex 拼接 |
| 包间隔 | 固定/编码化的 `frame.time_delta` | 阈值转 0/1 |
| TTL / IP ID | 序列呈模式化取值 | `-e ip.ttl` 转二进制 |
| HTTP 头 | 自定义头、头顺序 | 按行提取 |
| 文件尾 | pcap 末尾附加数据 | `binwalk` / `foremost` |

USB HID 键盘流量：每个 `URB_INTERRUPT in` 包 8 字节，`[modifier, reserved, key1..key6]`。按键 usage ID 0x04–0x1d 对应 a–z，0x1e–0x27 对应 1–0，`modifier` 的 bit1（0x02）是左 Shift，bit5（0x20）是右 Shift。只取非零 key，避免重复上报。

```bash
tshark -G fields | grep -iE 'usbhid\.data|usb\.capdata'   # 先确认字段名
tshark -r usb.pcap -Y "usbhid.data" -T fields -e usbhid.data   # 4.x 字段名
tshark -r usb.pcap -Y "usb.capdata" -T fields -e usb.capdata   # 旧版字段名
```

无线：802.11 需要先解密——WEP 直接 `airdecap-ng -w <key>`，WPA/WPA2 用 `airdecap-ng -e <ssid> -p <passphrase>`（需要抓到 4 次握手，`-Y eapol` 确认），或 `hcxpcapngtool` 转 hashcat 格式离线爆破。解密后才是普通以太网流量。

## 攻击链与解题流程

### Step 1：识别与哈希

```bash
file a.pcap && sha256sum a.pcap
capinfos a.pcap
tshark -r a.pcap -q -z io,phs
```

如果 `io,phs` 只有 `Frame → Ethernet → IPv4 → TCP → data`，说明是自定义协议，直接进入追流；如果有 `HTTP`/`DNS`/`TLS`，按对应章节走。

### Step 2：全局统计

```bash
tshark -r a.pcap -q -z conv,tcp | head -20
tshark -r a.pcap -q -z endpoints,ip | head -20
tshark -r a.pcap -q -z io,stat,10
```

看三样：谁和谁通信最多（外联 C2）、哪个时间段流量突增（外带/扫描）、哪个端口不是常见服务。`conv,tcp` 的 Bytes 列排序能直接找到大文件传输。

### Step 3：按题型分流

| 题面 | 路线 |
|------|------|
| "登录密码" | FTP/Telnet/HTTP Basic/LDAP/SNMP 凭据字段 |
| "下载了什么文件" | `--export-objects http/smb`，再看 `ftp-data` |
| "黑客的域名" | DNS 查询、SNI、HTTP Host |
| "数据怎么带出去" | DNS 隧道 / ICMP / 自定义 TCP |
| "加密流量" | keylog/私钥，否则退到元数据 |
| "键盘输入" | USB HID 解码 |
| "无线密码/内容" | eapol 握手 + 字典/已知口令解密 |
| "flag 藏在包里" | `strings`、`binwalk`、文件尾附加 |

### Step 4：导出与还原

```bash
mkdir -p out
tshark -r a.pcap -q --export-objects http,out
tshark -r a.pcap -q --export-objects smb,out
tshark -r a.pcap -Y "data.data" -T fields -e data.data | tr -d ':\n' | xxd -r -p > blob.bin
binwalk blob.bin
```

导出后先 `file` 全部对象，再看 `ls -lS` 最大文件；CTF 的 flag 常在图片、压缩包、SQLite、文本里。blob 解不出就先按端口分组抽，再逐个 `binwalk`。

### Step 5：时间线与关联

```bash
tshark -r a.pcap -Y "http.request || dns.qry.name || ftp.request.command" \
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e _ws.col.Info | sort -n | head -50
```

先看首次外联，再看数据外带的方向（src 是内网还是外网），最后与题目给的主机日志对齐。时间戳统一到 UTC，再换算题面时区。

### Step 6：验证与提交

还原出的内容要能复现：给出 `frame.number`、`tcp.stream`、导出命令；如果 flag 来自拼接/解码，写出每一步的中间值。只有"strings 命中"的结论要标"未验证"，因为字符串可能来自未发送的缓冲区或截断数据。

## 常见变体与绕过

- **HTTP/2 与 QUIC**：HTTP/2 在 tshark 里是 `http2` 字段（`http2.headers`），QUIC 是 UDP 443，未解密时只能看 SNI/包长。
- **gzip/chunked**：`http.file_data` 仍是压缩/分块原文，用导出对象，或 `-e http.content_encoding` 判断后手工解。
- **非标准端口**：`-d tcp.port==8080,http` 强制解码；否则 HTTP 会被当成 `data`。
- **TLS 1.3**：握手证书加密，SNI 之外的元数据更少；有 keylog 才能解。
- **SMB3 加密**：没有会话密钥时 `--export-objects smb` 为空，改看文件名与大小。
- **DNS over HTTPS**：看起来是普通 TLS，需按 SNI/证书识别解析器域名。
- **截断抓包**：snaplen 小导致对象不完整；用 `tcp.reassembled.length` 检查重组长度。
- **重复/重传**：`tcp.analysis.retransmission` 会造成重复数据，拼接前先去重。
- **VLAN/PPPoE 双层封装**：`-Y "vlan"`、`-Y "pppoe"` 逐层剥。
- **IPv6**：`ipv6.src`/`ipv6.dst`，别只写 `ip.addr`。
- **无线加密**：WPA3/SAE 抓包无法离线爆破，只能靠已知口令或端点日志。
- **隐写混合**：TTL + 包间隔 + 负载三段编码，单看一段得不出 flag。

## 工具与脚本模板

```bash
# 一站式概览
capinfos a.pcap
tshark -r a.pcap -q -z io,phs
tshark -r a.pcap -q -z conv,tcp
tshark -r a.pcap -q -z endpoints,ip

# HTTP 对象与凭据
tshark -r a.pcap -q --export-objects http,http_out
tshark -r a.pcap -Y "http.authorization || http.cookie" -T fields -e frame.number -e http.authorization -e http.cookie

# 追流与重组
tshark -r a.pcap -q -z follow,tcp,ascii,0
tshark -r a.pcap -Y "tcp.stream==0" -T fields -e data.data | tr -d ':\n' | xxd -r -p > stream0.bin

# Zeek 批量日志
zeek -r a.pcap Log::default_writer=ascii
cat conn.log http.log dns.log | head -30
```

```python
# 按 TCP 流重组负载（scapy）
from scapy.all import rdpcap, TCP, Raw

streams = {}
for p in rdpcap("a.pcap"):
    if p.haslayer(TCP) and p.haslayer(Raw):
        key = (p["IP"].src, p[TCP].sport, p["IP"].dst, p[TCP].dport)
        streams.setdefault(key, bytearray()).extend(bytes(p[Raw].load))
for k, v in sorted(streams.items(), key=lambda kv: -len(kv[1]))[:5]:
    print(k, len(v), bytes(v[:80]))
```

```python
# USB HID 键盘解码
import string, sys

MAP = string.ascii_lowercase + "1234567890"
def decode(hexline):
    b = bytes.fromhex(hexline.replace(":", ""))
    if len(b) < 8:
        return ""
    mod, key = b[0], b[2]
    if key == 0:
        return ""
    ch = MAP[key - 0x04] if 0x04 <= key <= 0x27 else ""
    if not ch:
        return ""
    if mod & 0x02 or mod & 0x20:
        return ch.upper()
    return ch

out = []
for line in sys.stdin:
    out.append(decode(line.strip()))
print("".join(out))
```

```bash
# 用法：先抽字段，再交给解码器
tshark -r usb.pcap -Y "usb.capdata" -T fields -e usb.capdata | python3 hid.py
```

```python
# DNS 隧道按帧序拼接
import subprocess
rows = subprocess.check_output([
    "tshark", "-r", "a.pcap", "-Y", "dns.qry.name",
    "-T", "fields", "-e", "frame.number", "-e", "dns.qry.name"
], text=True).splitlines()
parts = []
for line in rows:
    num, name = line.split("\t", 1)
    parts.append((int(num), name.split(".")[0]))
print("".join(p for _, p in sorted(parts)))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| `--export-objects` 为空 | 非标准端口 / HTTP2 / 已加密 | `-d` 强制解码，或先解密 |
| 导出对象只有一半 | snaplen 截断或重组未完成 | 看 `tcp.reassembled.length` 与 capinfos |
| 显示过滤器报语法错 | 把 BPF 写成 `-Y` | `-f` 用 pcap-filter，`-Y` 用 Wireshark 语法 |
| DNS 拼接乱序 | 按字母序而非帧序 | 用 `frame.number` 排序 |
| 时间差 8 小时 | pcap 时间戳是 UTC | 统一 UTC 再对题面 |
| HTTP 正文乱码 | gzip/chunked 未解 | 用导出对象，或按 `content-encoding` 解 |
| 同一对象多个版本 | 同名文件被覆盖 | 每次导出换目录，或按 `tcp.stream` 分 |
| TLS 解不出 | 无 keylog / ECDHE | 只能做元数据分析 |
| USB 解码错位 | 取了 `usbhid.data` 的填充字节 | 8 字节对齐，跳过 reserved |
| 无线解不出 | 没抓全 4 次握手 | `-Y eapol` 确认，或找已知口令 |

验证顺序：文件哈希 → 协议栈统计 → 单包定位 → 重组/导出 → 内容 `file` 与哈希。任何"flag 在 strings 里"的结论，都要给出包号与字段，必要时 `-Y "frame.number==N" -x` 看 hex。

## 进阶方向

- Zeek 脚本化：`conn.log`/`http.log`/`dns.log` 与 JA3、`ssl.log` 关联，做批量外联判定。
- 流量侧写：JA3/JA4 指纹、包长分布、上下行比例识别工具与 C2 框架。
- 隧道检测：DNS 熵值与查询频率、ICMP 负载长度、TLS 记录长度异常。
- 解密：keylog 采集、服务器私钥、TLS 1.3 密钥派生；企业侧 SSL inspection 的证书链分析。
- 与主机取证联动：把 pcap 的时间线与 [Windows 取证](forensics-windows.md)、[Linux 内存取证](forensics-linux-memory.md) 对齐。

## 参考来源

- [tshark manual page](https://www.wireshark.org/docs/man-pages/tshark.html) — 访问于 2026-11-28
- [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html) — 访问于 2026-11-28
- [Wireshark CaptureFilters wiki](https://wiki.wireshark.org/CaptureFilters) — 访问于 2026-11-28
- [Wireshark TLS wiki](https://wiki.wireshark.org/tls) — 访问于 2026-11-28
- [Wireshark Display Filter Reference](https://www.wireshark.org/docs/dfref/) — 访问于 2026-11-28
- [HackTricks: USB keystrokes](https://hacktricks.wiki/en/generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/usb-keystrokes.html) — 访问于 2026-11-28
- [ctf-usb-keyboard-parser](https://github.com/TeamRocketIst/ctf-usb-keyboard-parser) — 访问于 2026-11-28
