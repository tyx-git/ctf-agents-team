---
title: "CTF Reverse - DoH 与 DoT 隐蔽信道"
categories: ["reverse"]
topics:
  - "RFC 8484 的两种请求形态与报文结构"
  - "RFC 7858 的帧结构与 853 端口画像"
  - "借公共解析器出网的可达性与策略面"
  - "查询名与响应体承载数据的分片约束"
  - "本地 DNS 日志缺口与解析器白名单检测"
signals:
  - "进程直连 853/tcp，或对已知解析器域名发起 443 连接且无对应明文 DNS 查询"
  - "Sysmon EventID 22 无记录，但进程随后访问了外部域名"
  - "HTTPS 请求的 Content-Type 为 application/dns-message，或 GET 带 ?dns= 参数"
  - "TLS 证书 CN 属于公共解析器，SNI 与访问的业务域名无关"
  - "内网 DNS 转发器日志出现按客户端维度的查询缺口"
  - "固定周期的小请求且响应体长度稳定，呈轮询形态"
  - "UDP 53 流量归零但仍能解析外部域名"
load_when: "发现主机绕过本地 DNS 直接向公共解析器发起 HTTPS/853 连接、或用 DoH/DoT 承载非 DNS 数据时，需要判断信道可达性、分片上限与检测缺口时加载本文"
---

# CTF Reverse - DoH 与 DoT 隐蔽信道

> **适用版本**：RFC 8484（DoH）、RFC 7858（DoT）、RFC 8310（部署建议）、RFC 9250（DoQ）；Windows 11 23H2·24H2 与 Server 2022 的 DoH 客户端、Ubuntu 24.04 的 systemd-resolved 255、macOS 15
> **最后更新**：2026-12-14
> **覆盖**：DoH/DoT 的报文与帧结构、公共解析器出网的可达性判断、用查询名与响应体承载数据的约束、检测缺口与旁证；不覆盖证书签发流程、解析器自身的高可用部署
> **参考**：RFC 8484、RFC 7858、RFC 8310、Google Public DNS 与 Cloudflare 1.1.1.1 的 DoH 文档
> **边界**：与 `knowledge/misc-dnssec.md` 分工——该文讲 DNSSEC 的签名链与验证失败形态，本文只讲「加密 DNS 作为出网信道」的构造条件与观测面；走递归解析器、靠权威服务器收发的 TXT/AAAA 隧道属于同组 DNS 隧道主题，本文只在对比处一句带过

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

- **看到**：`conn.log` 里出现 `id.resp_p = 853` 且伴随 TLS 握手 → **意味着**：DoT，绕过了本地 53 端口的解析链路 → **下一步**：`zeek-cut id.orig_h id.resp_h server_name < ssl.log`，把 853 会话与 `dns.log` 的客户端集合做差集。
- **看到**：`http.log` 的 `content_type` 是 `application/dns-message` → **意味着**：标准 DoH POST，报文就是 DNS wire format → **下一步**：导出请求体，用 Step 3 的解析脚本还原 QNAME/QTYPE。
- **看到**：GET 请求带 `?dns=` 且值是可打印字符集的长串 → **意味着**：RFC 8484 的 GET 形态，base64url 无填充编码 → **下一步**：取参数值补 `=` 到 4 的倍数后解码，得到完整 DNS 报文。
- **看到**：`Sysmon EventID 22` 对该进程完全无记录，但 `EventID 3` 显示它连了外部 443 → **意味着**：解析在进程内完成，没走 DNS Client 接口 → **下一步**：按进程维度导出 3 号事件的 `DestinationHostname`，与 22 号事件的集合比对。
- **看到**：TLS 的 `server_name` 是解析器域名（`dns.google`、`cloudflare-dns.com` 一类），但业务访问的是别的域 → **意味着**：443 上跑的是 DoH，SNI 只暴露解析器 → **下一步**：记录该 SNI 与目标 IP 的配对，作为「解析器使用」基线。
- **看到**：UDP 53 出网归零，内网转发器无对应查询，但业务仍能解析 → **意味着**：客户端已切到加密 DNS，本地日志出现结构性缺口 → **下一步**：在网关侧统计「53 查询数 / 443 连接数」比值，找比值突变的客户端。
- **看到**：固定 30–60 秒一次的小 POST，响应体长度几乎恒定 → **意味着**：轮询式信道，DoH 只是外衣 → **下一步**：算间隔变异系数与响应体长度方差，判断是否人为节律。
- **看到**：客户端在拿到 ECHConfig 前先做了一次 DoH 查询 → **意味着**：ECH 与 DoH 联动，SNI 后续不可见 → **下一步**：把首次 DoH 查询的目标解析器记入指纹，后续用 IP+JA4 关联。
- **看到**：`openssl s_client -connect RESOLVER:853` 握手成功但后续数据帧立即断开 → **意味着**：853 可达但被中间设备做协议识别，或服务端要求会话复用 → **下一步**：换 `kdig +tls` 复测，判断是客户端实现问题还是策略拦截。
- **看到**：同一客户端对同一解析器域名的高频短连接（每次新建 TLS） → **意味着**：实现没做连接复用，或刻意用一次性连接降低关联性 → **下一步**：统计会话数与请求数的比值，正常 DoH 客户端长期保持单连接。

## 核心知识点

### DoH 的两种请求形态与报文结构

RFC 8484 只规定了传输外壳，载荷仍是 RFC 1035 的 DNS 报文。两种形态：

- **POST**：`Content-Type: application/dns-message`，请求体是完整 wire format；响应同为 `application/dns-message`。
- **GET**：`?dns=` 后接 base64url（**无填充**）编码的同一份报文，URI 长度受限，适合小查询。

语义上有两个易错点。其一，DNS 层的失败（NXDOMAIN、SERVFAIL）在 HTTP 层仍是 `200`，判断成败必须解析报文头里的 `RCODE`，不能看状态码。其二，HTTP 缓存与 DNS TTL 是两套机制：响应可带 `Cache-Control: max-age`，值通常取报文中最小的 TTL，中间代理据此缓存——这意味着「同名重复查询」会被 HTTP 层吃掉，隧道必须每包换名。

报文头 12 字节固定：`ID(2) | FLAGS(2) | QDCOUNT(2) | ANCOUNT(2) | NSCOUNT(2) | ARCOUNT(2)`。`FLAGS` 里 `RD`（期望递归）与 `RCODE` 低 4 位是最常被用到的两个字段。

### DoT 的帧结构与 853 端口画像

DoT 是「TLS 上跑 RFC 1035 的 TCP 形态」：`853/tcp`，TLS 握手后每个 DNS 报文前加 **2 字节大端长度前缀**，因此天然支持长报文与流水线，不需要 EDNS0 去扩 UDP 缓冲。

工程特征很稳定：一条长连接、周期性小帧、TLS 会话复用；与 DoH 相比少了 HTTP 语义层，报文长度分布更接近原始 DNS。代价是端口画像过于固定——853 在多数企业出口是显式封禁项，这也是 DoT 在实战里比 DoH「更容易被一刀切」的原因。

RFC 8310 区分了两种信任模型：机会式（不校验证书，仅加密）与严格式（校验证书 + 指定解析器身份）。机会式在检测上更麻烦，因为它对中间人完全无抵抗，一旦被劫持就是静默降级；严格式会因证书不符直接失败，反而留下可观测的握手失败。

### 借公共解析器出网：可达性与策略面

用公共解析器（Cloudflare、Google、Quad9 一类）做 DoH 出口，前提只有一条：到解析器 443 的 egress 可达。常见阻碍按出现频率排序：

1. 出口只放行企业解析器 IP/域名——此时换解析器直接不可达，特征表现为「TLS 握手超时」而非「DNS 失败」。
2. 出口做 SNI 白名单——解析器域名不在白名单内，握手在 ClientHello 后被重置。
3. 出口做 JA4/UA 组合检测——非浏览器客户端连解析器属于统计上的少数派。
4. 解析器侧对单 IP 做 QPS 限速——表现为间歇性 `429` 或超时。

绕开这些的策略空间其实很窄：自建 DoH 端点（自有域名 + 合法证书）能过 SNI 白名单，代价是域名与证书暴露；把 DoH 端点藏在自己业务域名的子路径下，则要求该域名本身被允许。无论哪种，**「用哪家解析器」这个事实在 TLS 层是明文的**（SNI + 证书），ECH 之后才会退化为 IP + 指纹。

### 用查询名与响应体承载数据

两个方向的容量不对称：

- **上行（查询名）**：受 RFC 1035 限制，单个 label ≤ 63 字节、完整域名（含点）≤ 253 字节。base32 编码后每字节输入要 8/5 字节输出，实际每个查询能塞的原始数据通常只有几十到一百多字节。名字越长越显眼，是检测的第一入口。
- **下行（响应体）**：TXT 记录可以有多段字符串，单条报文理论上可到 64KB；DoH 走 HTTP/2 时可以一次拿完，DoT 走 2 字节长度前缀同样支持长报文。但「一条 40KB 的 TXT」在任何解析器日志里都是异常，容量与隐蔽性直接冲突。

实用折中是把下行切成几百字节的段，用序号在应用层重组；上行只放「请求哪个段 + 少量确认」。这样上行名字短、下行稳定，代价是往返次数上升，而往返次数又会被 QPS 限速与节律检测抓住。

### 检测缺口：本地 DNS 日志与解析器白名单

加密 DNS 的核心影响不是「看不见域名」，而是**本地解析链路出现结构性缺口**：客户端自己在 443/853 上完成解析，内网转发器、DNS 防火墙、基于 DNS 的威胁情报全部失明。于是检测必须换锚点：

- 会话层：`conn.log` 的 853 与到已知解析器 IP 的 443；`http.log` 的 `application/dns-message`。
- 进程层：Sysmon `EventID 3` 的 `DestinationHostname`，与 `EventID 22` 做集合差；差集即「进程内解析」。
- 指纹层：解析器域名的 SNI、证书签发者、JA4/JA4S；ECH 后只剩 IP 与指纹。
- 策略层：解析器白名单（只允许企业解析器）、封 853、对未知 DoH 端点做 TLS 拦截。

需要强调的是，DoH 到公共解析器并不等于「解析过程对所有人都不可见」：解析器自己看得到查询，权威服务器也看得到递归过来的请求。真正的隐私边界在解析器，ODoH（RFC 9230）才有意义地把解析器也隔开。

### 时效性：当前版本窗口与失效分层

| 能力 | 版本窗口 | 2026 状态 | 失效或生效的原因 |
| --- | --- | --- | --- |
| DoH over 443 到公共解析器 | RFC 8484 起 | 可用 | 只需 443 出网，多数企业默认放行 |
| DoT over 853 | RFC 7858 起 | 条件可用 | 853 常被出口策略显式封禁 |
| 自建 DoH 端点（自有域名 + 证书） | 持续 | 可用 | 需过 SNI 白名单，域名与证书暴露 |
| DoQ（853/udp） | RFC 9250 起 | 条件可用 | 客户端与服务端支持面都窄 |
| ODoH | RFC 9230 起 | 条件可用 | 需要代理，生态与部署成本高 |
| 用 DoH 承载非 DNS 数据 | 持续 | 条件可用 | 受查询长度与 QPS 限速约束 |
| 明文 DNS 日志作为判据 | 长期 | 已失效（对内置 DoH 客户端） | 解析在进程内完成，日志无记录 |

近 24 个月（2024–2026）的变化：Windows 11/Server 2022 把 DoH 变成可策略配置的客户端能力，企业侧「默认明文」的前提不再成立；浏览器内置 DoH 与 ECH 联动，使 SNI 这一层判据在部分流量上失效；检测重心因此从「域名」转向「解析器身份 + 进程行为 + 指纹」。同时，自建 DoH 端点在红队侧的使用上升，因为它能同时满足「过白名单」和「可控节律」，代价是证书与 DNS 记录留在公开审计面上。

## 攻击链与解题流程

### Step 1 确认 egress 与解析器可达性

**目的**：先回答「这条路通不通」，避免在不可达的前提上做形态设计。

**命令**：
```bash
curl -sS -o /dev/null -w '%{http_code} %{time_total}\n' \
  -H 'Content-Type: application/dns-message' \
  --data-binary @query.bin https://dns.example/dns-query
openssl s_client -connect RESOLVER_IP:853 -servername dns.example </dev/null | head -5
```

**失败分支**：443 超时 → 出口策略封了该 IP/域名，换解析器或改自建端点。握手后立刻断开 → 疑似 SNI 白名单或协议识别，用真实浏览器访问同一端点做对照。853 失败但 443 成功 → DoT 被单独封禁，直接放弃 DoT。

### Step 2 构造最小查询并核对语义

**目的**：确认报文格式、`RCODE` 语义与 `Content-Type` 处理都符合 RFC，避免把「服务端不支持」误判为「网络不通」。

**命令**：
```text
构造: 12 字节头 (ID=固定值, FLAGS=0x0100, QD=1) + QNAME + QTYPE + QCLASS
发送: POST，Content-Type/Accept 均为 application/dns-message
判读: HTTP 200 + 报文 RCODE==0 → 成功；RCODE==3 → NXDOMAIN，属正常响应
```

**失败分支**：返回 415 → `Content-Type` 不被接受，改 GET 形态。返回 400 → 报文构造错（最常见是忘了 `QCLASS=1` 或名字少了结尾的 `\x00`）。返回 200 但报文为空 → 端点在做代理转发，检查是否需要 `?dns=` 而非 body。

### Step 3 校验响应体、TTL 与缓存行为

**目的**：确认下行容量与缓存策略，决定分片大小与是否需要每包换名。

**命令**：
```text
同一 QNAME 连发两次，比较:
  1) 响应报文 ANCOUNT 与 RDATA 长度
  2) HTTP 头 Cache-Control / Age
  3) 两次响应字节是否完全一致
```

**失败分支**：第二次命中缓存（`Age` 增长、内容一致）→ HTTP 层缓存生效，必须每包换名，代价是上行名字变长。TTL 被改写成很小值 → 解析器在压缓存，可放心复用名字但 QPS 会受限。报文被截断（`TC=1`）→ 改用 TCP 形态的 DoT 或减小响应段。

### Step 4 设计上下行分工与节律

**目的**：在「上行名字短、下行段稳定」之间取平衡，并让节律不呈机械周期。

**命令**：
```text
上行: 只放 <会话号 4B><段序号 2B> 的 base32，控制 label ≤ 40
下行: 每段 ≤ 512B，序号单调，缺段即重传（应用层补，不依赖传输层）
节律: 基础间隔 s，抖动 [s, s*1.5)；连续失败时指数退避但上限受限于 edns/解析器
```

**失败分支**：上行名字被规则命中（长度 + 字符集）→ 缩短 label、改字符集、把序号编码进子域层级。下行段丢失率高 → 降段长或改 DoT 长连接。节律被统计检出 → 增大抖动区间，但要注意抖动只改分布形状，下限仍可测。

### Step 5 观测缺口与回退路径

**目的**：确认在自己的观测面上留下了什么，并准备一条在 DoH 被封时仍可用的路径。

**命令**：
```bash
tshark -r cap.pcap -Y 'tls.handshake.type==1' -T fields -e ip.dst -e tls.handshake.extensions_server_name | sort | uniq -c
zeek -r cap.pcap local && zeek-cut id.orig_h id.resp_h id.resp_p < conn.log | sort | uniq -c | sort -rn | head
```

**失败分支**：JA4 与浏览器差异明显 → 换客户端栈，或把 DoH 流量混进真实浏览器会话。解析器域名被拉黑 → 改自建端点，但要先确认证书链完整。所有 443 出网被拦 → 退回明文 DNS（此时本地日志重新有记录，等于把缺口换成了暴露）。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| DoH POST（标准） | 443 可达 | 报文在 body，URI 固定 | `Content-Type` 明文可见；代理可拦 |
| DoH GET（`?dns=`） | 中间设备只解析 body | 报文进 URI，日志会记录长 URL | URL 长度与 base64url 字符集是强特征 |
| DoT 853 长连接 | 853 未被封 | TLS 上直接跑长度前缀帧 | 端口画像极固定，一刀切即失效 |
| DoQ 853/udp | 双方支持 | QUIC 流多路复用 | 支持面窄；UDP 853 少见即异常 |
| 自建 DoH 端点 | 可控域名 + 证书 | 完全掌控节律与响应体 | 证书与 DNS 记录公开；域名信誉需养 |
| DoH 藏在业务子路径 | 该域名被允许 | 与真实业务共用域名与证书 | 需要真实业务兜底，否则路径一眼假 |
| DoH JSON API | 端点提供非标准接口 | 用 `?name=&type=` 查，不走 wire format | 返回 JSON，解析简单但形态独特 |
| ODoH（代理转发） | 有可用代理 | 解析器看不到客户端 | 生态小；两跳增加延迟与失败点 |
| 系统级 DoH 策略 | 终端可改配置 | 走操作系统 DoH 客户端 | 策略可被组策略锁死；模板集中在注册表 |

变体的选择逻辑与 DoH 本身无关，取决于**出口允许什么**：允许 443 就选 DoH，允许 853 就选 DoT，两者都封就只能回到明文 DNS（并接受本地日志恢复可见）。自建端点看起来最自由，实际上把「隐蔽」换成了「曝光」——域名、证书、解析器 IP 全在公开数据里。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `dig`（BIND 9.18+） | 原生 DoH 查询 | `+https=/dns-query`、`+short` |
| `kdig`（Knot） | DoT/DoH 查询 | `+tls`、`+tls-host=`、`+https` |
| `curl` | 手工构造 RFC 8484 请求 | `-H 'Content-Type: application/dns-message'`、`--data-binary` |
| `q`（natesales/q） | 轻量 DoH/DoT 客户端 | `-t TXT`、`@https://...` |
| `dog`（ogham/dog） | 带 DoT/DoH 的 dig 替代 | `-t TXT`、`@tls://...` |
| `dnscrypt-proxy` | 本地加密解析转发 | `listen_addresses`、`server_names` |
| `openssl s_client` | 手工 DoT 握手与证书检查 | `-connect host:853`、`-servername` |
| `tshark` | 字段级提取 SNI 与 853 会话 | `-Y`、`-e tls.handshake.extensions_server_name` |
| `Zeek` | `conn.log`/`ssl.log`/`http.log` 关联 | `id.resp_p`、`content_type` |
| `mitmproxy` | 代理侧看 DoH 请求体 | `--set connection_strategy=lazy` |
| `Get-DnsClientDohServerAddress` | 枚举 Windows 的 DoH 模板 | 无参；配合 `netsh dns show encryption` |
| Wireshark | 手工看帧结构与长度前缀 | 显示过滤 `tcp.port == 853` |

最小查询脚本（只发一条 TXT 查询并解析答案，不做隧道分片与重传）：

```python
# doh_probe.py —— 体检：向 RFC 8484 端点发一条 TXT 查询，打印 RCODE 与答案
# 用法: python doh_probe.py https://dns.example/dns-query tunnel.example.tld
import struct, sys, urllib.request

def build_query(name, qtype=16, qid=0x4242):          # 16 = TXT
    """12 字节头 + QNAME + QTYPE + QCLASS，RD=1"""
    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("idna")
                      for p in name.rstrip(".").split("."))
    return hdr + labels + b"\x00" + struct.pack("!HH", qtype, 1)

def skip_name(buf, off):
    """跳过可能带压缩指针的域名，返回其后的偏移"""
    while True:
        ln = buf[off]
        if ln == 0:
            return off + 1
        if (ln & 0xC0) == 0xC0:                        # 压缩指针占 2 字节
            return off + 2
        off += 1 + ln

def parse(resp):
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", resp[:12])
    off = 12
    for _ in range(qd):
        off = skip_name(resp, off) + 4                 # 跳过 QTYPE + QCLASS
    answers = []
    for _ in range(an):
        off = skip_name(resp, off)
        rtype, _, ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        rdata, off = resp[off:off + rdlen], off + rdlen
        if rtype == 16:                                # TXT：若干 <len><bytes> 段
            i, parts = 0, []
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln])
                i += 1 + ln
            answers.append((ttl, b"".join(parts)))
    return flags & 0x000F, answers                     # 低 4 位即 RCODE

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("用法: python doh_probe.py <endpoint> <name>")
    endpoint, name = sys.argv[1], sys.argv[2]
    req = urllib.request.Request(
        endpoint, data=build_query(name),
        headers={"Content-Type": "application/dns-message",
                 "Accept": "application/dns-message"})
    with urllib.request.urlopen(req, timeout=8) as r:
        body = r.read()
        print("HTTP %d  %s  %d bytes" % (r.status, r.headers.get("Content-Type"), len(body)))
    rcode, answers = parse(body)
    print("RCODE =", rcode, "(0=NOERROR 3=NXDOMAIN 2=SERVFAIL)")
    for ttl, data in answers:
        print("ttl=%-5d len=%-5d %r" % (ttl, len(data), data[:48]))
```

判读要点：`RCODE=3` 是正常响应而不是网络错误；`ANCOUNT=0` 但 `RCODE=0` 说明该名字确实没有记录；如果端点对同一名字返回不同答案，说明前面有解析器池在做负载均衡，节律统计必须按端点而非按 IP 归并。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 把 `RCODE=3` 当成请求失败 | DNS 层失败在 HTTP 层仍是 200 | 解析报文头低 4 位，而不是看状态码 |
| `curl` 报 415 Unsupported Media Type | 缺 `Content-Type: application/dns-message` | 显式加头并检查 `Accept` 是否一致 |
| 报 400 且只在部分名字上出现 | QNAME 末尾漏 `\x00`，或 label 超过 63 字节 | 用解析脚本回读自己构造的报文 |
| 同名第二次查询拿不到新数据 | HTTP 缓存按 `max-age` 生效 | 看 `Age`/`Cache-Control`，每包换名 |
| 853 握手成功但无数据 | 双方对帧结构理解不同（缺 2 字节长度前缀） | 抓包看首个应用层字节是否为长度高字节 |
| 以为 DoH 到公共解析器就完全不可见 | 解析器与权威服务器仍看得到查询 | 在权威侧查日志，能查到即非端到端隐蔽 |
| 内置 DoH 客户端在 Sysmon 22 上无记录即认为「没解析」 | ETW 的 DNS 事件挂在客户端接口上 | 用 `EventID 3` 的 `DestinationHostname` 交叉验证 |
| ECH 生效后仍按 SNI 做解析器白名单 | 内层域名不可见，规则输入缺失 | 改用目标 IP + JA4 + 证书签发者三元组 |

## 进阶方向

- **DoH 端点的自动发现**：SVCB/HTTPS 记录里的 `dohpath`（RFC 9461）让客户端无需硬编码路径即可找到 DoH 端点，这意味着「同一域名下突然出现 DoH 流量」会变成常态，基于固定端点名单的检测需要重做（未验证落地比例）。
- **ECH 与 DoH 的耦合观测**：客户端必须先取 ECHConfig 才能发 ECH，这个「先 DoH 后 ECH」的时序是可以被单点观测的；能否用它反推「哪些流量即将进入不可见状态」，目前只有机制依据，缺少公开的规模化验证。
- **ODoH 的两跳归因**：代理与目标分离后，单点日志都不完整，跨两跳的关联需要额外标识；这条路径上的可用性与成本尚未量化（未验证）。
- **DoH 上的应用层复用**：把 HTTP/2 多路复用与长轮询结合，可以在一条连接上压多个逻辑信道而不增加连接数，代价是响应体长度分布变得可聚类；这条思路的检测特征还没有公开对照数据。
- **解析器侧的 QPS 与配额模型**：不同公共解析器对单 IP 的限速策略差异很大，直接影响隧道吞吐。做容量规划前必须在目标网络实测，不能套用文档值。

## 参考来源

- [RFC 8484: DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484) （访问于 2026-12-14）
- [RFC 7858: Specification for DNS over Transport Layer Security (TLS)](https://www.rfc-editor.org/rfc/rfc7858) （访问于 2026-12-14）
- [RFC 8310: Usage Profiles for DNS over TLS and DNS over DTLS](https://www.rfc-editor.org/rfc/rfc8310) （访问于 2026-12-14）
- [RFC 9250: DNS over Dedicated QUIC Connections](https://www.rfc-editor.org/rfc/rfc9250) （访问于 2026-12-14）
- [RFC 9230: Oblivious DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc9230) （访问于 2026-12-14）
- [RFC 9461: Service Binding Mapping for DNS Servers（dohpath）](https://www.rfc-editor.org/rfc/rfc9461) （访问于 2026-12-14）
- [Google Public DNS: DNS-over-HTTPS 官方文档](https://developers.google.com/speed/public-dns/docs/doh) （访问于 2026-12-14）
- [Cloudflare 1.1.1.1: DNS over HTTPS 文档](https://developers.cloudflare.com/1.1.1.1/dns-over-https/) （访问于 2026-12-14）
