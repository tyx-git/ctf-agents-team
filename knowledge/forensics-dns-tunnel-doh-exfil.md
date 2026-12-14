---
title: "CTF Forensics - DNS 隧道与 DoH 外传"
categories: ["forensics"]
topics:
  - "QNAME/TXT/CNAME 承载数据的原语与容量上限"
  - "权威服务器、递归解析器与日志持有者"
  - "QNAME 熵、唯一子域数与字节比的量纲分析"
  - "DoH/DoT 加密后的端点侧证据迁移"
  - "隧道流量的检测侧补洞与速率指纹"
signals:
  - "同一父域下出现大量高熵、长度接近上限的子域"
  - "zeek dns.log 中 rcode 全为 NOERROR 且 TTL 高度一致"
  - "qtype 为 TXT 或 NULL 的查询占比异常升高"
  - "单条 DNS 查询的 QNAME 长度集中在 50–63 字节"
  - "客户端对单一解析器 IP 的 443 连接持续且流量对称"
  - "解析器日志里存在未被任何业务域引用的 NS 委派"
  - "conn.log 上下行字节比接近 1 的 DNS 会话"
  - "同源 IP 在短窗口内产生数千个唯一子域"
load_when: "pcap 或解析器日志出现高熵子域、长 TXT、异常 qtype 分布，或需要判断 DNS 隧道在 DoH/DoT 环境下还剩哪些证据时加载本文"
---

# CTF Forensics - DNS 隧道与 DoH 外传
> **适用版本**：DNS 见 RFC 1035；EDNS0 见 RFC 6891；DoT 见 RFC 7858；DoH 见 RFC 8484；隧道工具以 iodine / dnscat2 / dnstt 的公开行为为准。
> **最后更新**：2026-12-14
> **覆盖**：DNS 隧道的数据承载面、日志持有链、量纲分析，以及 DoH/DoT 之后的证据迁移；不覆盖 DNS 缓存投毒与 DNSSEC 签名伪造。
> **参考**：文末 8 条，含 RFC 1035、RFC 8484、zeek dns 脚本与 dnstt 文档。
> **边界**：与 `knowledge/forensics-network.md` 分工——那篇做连接与会话统计，本篇只做「名字与载荷」这一层；与 `knowledge/dns.md` 的协议细节互补，后者讲解析流程。

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

DNS 隧道之所以是反取证的常客，是因为它复用了一条几乎所有网络都必须放行的协议：53 端口、UDP、小包、无状态。而它留下的痕迹又极其结构化——名字本身就是密文。

| 观察到的现象 | 初步判断 | 下一步 |
|---|---|---|
| 父域下出现数千个只出现一次的子域 | 隧道或 DGA | 先算熵与长度分布 |
| QNAME 长度密集在 55–63 字节 | 定点塞满，贴合标签上限 | 看是否 base32 字符集 |
| 大量 TXT 且响应体很长 | 下行通道 | 统计 response 长度分布 |
| 所有查询 rcode 均为 NOERROR | 权威在攻击者手里，不存在 NXDOMAIN | 反查权威 NS 归属 |
| TTL 全部相同（常见 0 或 1） | 刻意避免缓存 | 与正常域 TTL 分布对比 |
| 查询全部经同一个内部解析器 | 出网被封，只能借道转发 | 去解析器侧要 query log |
| 客户端直连 8.8.8.8:443 且长连接 | DoH 绕行本地解析器 | 转端点侧取证 |
| DNSSEC 记录缺失但父域有 DS | 非常规接入 | 确认是否自建权威 |

判定的第一步不是算熵，而是问「谁持有日志」。同一条隧道，在旁路 pcap 里是明文可见的，在 DoH 里只剩一个到解析器的 TLS 连接；证据的位置决定了分析的起点。先把日志来源盘清楚（交换机镜像 / 解析器 / 权威 / 端点），再决定用哪套判据。

## 核心知识点

### 原语：把数据塞进 QNAME、TXT 与 CNAME

DNS 是唯一「名字」与「响应」都能承载体、且几乎所有网络都放行的协议。四个可用的承载位：

1. **QNAME 子域**（上行主力）：把载荷编码进标签。单个标签上限 63 字节，整个域名上限 253 字节，因此一次查询的理论载荷约 200 字节量级，实际常用 30–60 字节以避开异常检测。
2. **TXT 响应**（下行主力）：单条 TXT 的字符串段上限 255 字节，可多段串联；EDNS0 允许 1232–4096 字节的 UDP 响应，超出则回落 TCP。
3. **CNAME 链**：把数据编进目标名，适合低速、隐蔽的短消息通道。
4. **NULL / 私有 qtype**：部分实现用非常规类型绕过按 qtype 的过滤，但兼容性差，容易被解析器丢弃。

编码上有硬约束：标签字符必须是 LDH（字母数字与连字符），因此二进制必须转 base32（5 位/字符）或 base64url（6 位/字符），且不能用 `A`–`Z` 之外的符号。这条约束意味着隧道流量**在结构上必然高熵**，即使传输层被加密，名字的统计特征也不会消失——这是本类题目最重要的一个不变量。

### 编码与吞吐的边界

| 编码 | 每字符有效位 | 100 字节载荷所需字符 | 备注 |
|---|---|---|---|
| base32 | 5 | 160 | 大小写不敏感，最稳，膨胀 1.6× |
| base64url | 6 | 134 | 膨胀 1.33×，但含 `-`/`_`，部分域不接受 |
| base16/hex | 4 | 200 | 膨胀 2×，几乎不用于生产隧道 |
| 自定义字典 | 可变 | 取决于字典 | 熵会降低，反而更易被统计检出 |

实际吞吐被三个上限卡死：单标签 63 字节、全名 253 字节、以及递归解析器的查询速率限制。iodine 默认约几十 KB/s 量级，dnscat2 更低；想拉大文件必须开多个并发「会话」并轮换子域，而并发一高，唯一子域计数就会爆——这正是检测侧的抓手。

反过来，想慢下来的攻击者会拉长间隔、复用子域、降低熵（改用英文单词字典）。这类低速隧道在流量层面几乎无损，只能靠「子域唯一性」与「业务域白名单」两条弱判据，且需要很长的观察窗口。

### 解析器与递归：日志被谁持有

隧道能否成立，取决于三件事是否同时为真：出网 53 可达、递归能追到攻击者的权威、以及缓存不吞掉查询。

- **权威在自己手里**：攻击者注册一个域并把自己的 NS 指过去，于是所有查询都能拿到 NOERROR 与自定义响应。这是隧道最常见的前提。
- **递归链**：客户端→内部解析器→根/TLD→攻击者权威。任何一跳拦住（如出口只允许到内部解析器、或解析器对未知域限速），隧道就退化。
- **缓存**：TTL 设为 0 或 1 可以避免缓存吞查询，但「全域名 TTL 一致且极短」本身就是异常特征。

日志的持有者依次是：客户端存根（几乎不记）、内部解析器（query log，最有价值）、权威（攻击者侧，通常拿不到）、以及旁路 pcap（若镜像在正确位置）。CTF 里最常见的缺口是「只给了 pcap 没给解析器日志」或反过来，此时必须显式说明推论强度下降。

一个容易被忽略的点：**递归解析器的 cache 命中不会产生上游查询**。如果只有上游日志，隧道里重复的子域会被缓存吞掉一部分，导致「子域数」被低估；反之若 TTL 为 0，上游日志会完整保留全部查询。

### 字节比与 flow 统计：加密之后仍然可用的量纲

一旦流量进了 DoH，名字不可见，但**体积与时序的统计特征仍然存在**，这是 2026 年最实用的判据：

- **上下行比**：正常网页浏览以 HTTP 响应为主，且伴随大量并发连接；DNS 隧道的会话里，若走 DoH（一个长连接复用），表现为「小包持续、双向均衡」。
- **包长分布**：隧道查询包集中在 MTU 以下的小尺寸，且尺寸接近均匀分布（因为定长编码）；正常 DNS 有大量短查询（A 记录）与少量长响应（TXT/HTTPS）。
- **连接并发**：iodine 类工具会开大量短连接或复用少量长连接，两种极端都偏离正常解析器的行为。
- **周期性**：交互式 shell 类隧道的心跳非常规律，间隔标准差极小。

这些量纲的优点是不依赖解密；缺点是**只能证明「可疑」，不能证明「内容」**。报告里必须写成「符合隧道形态」，而不是「传输了某文件」。

### DoH 之后的证据迁移：端点侧与解析器侧

DoH（RFC 8484）把 DNS 报文塞进 HTTPS 的 body，端口 443，因此网络侧只能看到「到某个解析器的 TLS 连接」。证据随之迁移：

1. **解析器侧的 query log**：如果 DoH 目标是内部部署的 DoH 网关（企业自建），日志仍在，只是入口从 53 变成 443。这是最好的情况。
2. **公共解析器的 DoH 端点**：Cloudflare `1.1.1.1` / `dns.google` 等，网络侧看不到查询名，且公共解析器不会把日志给你。此时只能依靠端点侧（浏览器/系统解析缓存、进程连接表）。
3. **端点侧**：连接目标 IP、TLS SNI（若未启用 ECH）、连接时长、以及进程名。`netstat`/`ss` 只能给当下的连接，历史需要 EDR 或防火墙日志。
4. **DNSSEC / 委派痕迹**：即使查询不可见，攻击者仍需有一个权威 NS 存在。`dig NS` 与父域委派记录是**不需要解密**的证据，很多题目就是靠这一步定性的。

再往前一步，dnstt 这类工具直接**在 DoT/DoH 之上建隧道**：DNS 报文本身加密，隧道载荷在 DNS 报文里，等于双层封装。此时网络侧只剩「到某解析器的持续流量」，判据退化为纯流量形态；能定性的只有端点侧与解析器的部署事实。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 明文 DNS/53 出网 | 隧道最经典路径 | 企业出口普遍只放行内部解析器，直连 53 已少见 |
| EDNS0（RFC 6891） | 大 UDP 响应提升下行吞吐 | 普及；1232 字节是事实上的安全上限 |
| TCP/53 回落 | 绕开 UDP 限速做大数据下行 | 多数解析器仍支持，是常被忽略的通道 |
| DoT（RFC 7858，853） | 加密查询 | 常被出口防火墙按端口拦，可用性低于 DoH |
| DoH（RFC 8484，443） | 查询名对网络不可见 | 浏览器默认启用后成为主流绕行方式 |
| doh-canary 域（`use-application-dns.net`） | 策略侧探测 DoH 能力 | 仍是 Firefox 生态的既有机制 |
| dnstt 等 DoH/DoT 隧道 | 隧道本体进入加密层 | 活跃项目；网络侧只剩流量形态 |
| ECH（RFC 9849，2026-03） | DoH 连接的 SNI 也可能不可见 | Cloudflare 生态主导，端点证据进一步收缩 |
| 高速率检测阈值 | 传统 500+ 查询/分钟的判据 | 低速隧道可轻松压到阈值以下，单靠速率会漏 |

## 攻击链与解题流程

### Step 1 定位隧道域与其权威

**目的**：先把「属于攻击者的那一层命名空间」找出来，后面所有统计都以它为桶。

**命令**：

```bash
# 从流量里提取所有被查询的名字，按二级域聚合
tshark -r case.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk -F. '{n=NF; print $(n-1)"."$n}' | sort | uniq -c | sort -rn | head -20
# 对可疑域查委派与权威
dig +short NS suspicious.example
dig +trace suspicious.example | head -20
# 是否被 DNSSEC 覆盖
dig +dnssec +short DS suspicious.example
```

**失败分支**：若聚合后没有任何域显著突出，说明查询分散在大量父域（DGA 或轮换），此时改按「客户端 IP × 时间窗」聚合，而不是按域。若 `dig` 无外网，改用 pcap 里的 NS 响应记录还原委派链。

### Step 2 QNAME 熵与长度分布

**目的**：把「看起来怪」量化成可比较的数字。熵是最便宜的一刀，但必须与长度联合看。

**命令**：

```bash
# 每条查询的最左标签长度
tshark -r case.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk -F. '{print length($1)}' | sort -n | uniq -c | tail -20
# 字符集检查：是否只用了 base32 字母表
tshark -r case.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk -F. '{print $1}' | grep -o . | sort | uniq -c | sort -rn | head
```

**失败分支**：熵高不等于隧道——CDN 的随机化子域（`d111111abcdef8.cloudfront.net`）同样高熵。区分点是「唯一子域数与业务量是否匹配」以及「是否伴随长 TXT 响应」。若长度分布呈单峰且贴近 63，才更可信。

### Step 3 解析器日志与上游比对

**目的**：确认真实查询量与缓存影响，避免用 pcap 的样本量下结论。

**命令**：

```bash
# BIND 的 query log（需开启 querylog）
grep -c 'suspicious\.example' /var/log/named/query.log
# unbound 的统计
unbound-control stats_noreset | grep -E 'num.query|num.answer'
# zeek 汇总：按 client 与 qtype
zeek-cut id.orig_h qtype_name rcode < dns.log | sort | uniq -c | sort -rn | head
```

**失败分支**：解析器未开 query log 时无解，只能以上游权威侧数据替代；两者都缺时，用 pcap 中「响应是否命中缓存」的 TTL 递减来判断哪些查询真的走了递归。注意 TTL 递减的查询才代表真实上游交互。

### Step 4 字节比与 flow 形态

**目的**：在没有明文名字的场景下给出可用判据。

**命令**：

```bash
# zeek conn.log：按目的 IP 统计上下行字节与连接数
zeek-cut id.orig_h id.resp_h id.resp_p orig_bytes resp_bytes < conn.log \
  | awk '$3==443 {o[$2]+=$4; r[$2]+=$5; c[$2]++} END {for (k in o) printf "%s conns=%d up=%d down=%d ratio=%.2f\n", k, c[k], o[k], r[k], o[k]/r[k]}' \
  | sort -t= -k2 -rn | head -20
# 包长分布
tshark -r case.pcap -Y "ip.addr==203.0.113.10 && tcp.port==443" -T fields -e frame.len \
  | sort -n | uniq -c | sort -rn | head -15
```

**失败分支**：若 443 上同时混有正常业务（如浏览器多标签），单看聚合比会失真。必须按「五元组 × 时间窗」切分，或用 SNI 分组。若 SNI 被 ECH 隐藏，则退化为按连接时长与包长分布分类。

### Step 5 端点侧补洞

**目的**：当网络侧只剩加密流量时，端点是被遗忘但常常有效的证据源。

**命令**：

```bash
# 当前连接与进程归属（仅现场，历史需 EDR/防火墙日志）
ss -tunp | grep -E ':443|:853' | head
# 系统解析缓存（Windows）
ipconfig /displaydns | Select-String -Pattern 'suspicious'
# 浏览器 DoH 配置与 canary 结果
reg query "HKLM\SOFTWARE\Policies\Mozilla\Firefox" /v DNSOverHTTPS
```

**失败分支**：容器或只读镜像里没有 `ss` 与 EDR 时，端点侧作废；此时应把结论降级为「流量形态可疑」，并在报告里明确写出缺失的证据源，而不是把推测写成事实。

## 常见变体与绕过

1. **iodine 类 IP-over-DNS**：建 tun 设备跑 IP，特征是大量短会话与稳定心跳，吞吐较高。
2. **dnscat2 命令通道**：交互式 shell，靠 TXT 下行，节奏明显，适合凭据外传而非大文件。
3. **dnstt 的 DoT/DoH 隧道**：隧道跑在加密 DNS 之上，网络侧只剩到解析器的持续流量。
4. **TXT 分片下行**：单条响应塞多段 TXT，靠 EDNS0 拉大 UDP，避免 TCP 回落被记。
5. **CNAME 链低速信道**：每次只带几个字节，熵低，几乎不触发统计告警。
6. **NS 委派子域**：把 `x.attacker.com` 委派给自建权威，父域查询由攻击者完全控制，也便于「合法外观」。
7. **DGA 轮换父域**：每天换一批父域，靠注册量摊薄单域查询数，检测只能按「唯一域数」而不是「单域量」。
8. **Resolvers 前置**：客户端只与内部解析器通信，隧道由解析器代为递归，出网侧完全干净。
9. **TCP/53 长连接**：以 TCP 承载大数据下行，绕过 UDP 的响应上限与速率策略。
10. **降熵与限速**：改用英文单词字典、拉长间隔到分钟级，专打基于速率的检测。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
|---|---|---|
| `tshark` | 抽 QNAME / qtype / 响应长度 | 用 `dns.flags.response` 区分方向 |
| `zeek` | `dns.log` / `conn.log` / `ssl.log` | `dns.log` 含 rcode 与 TTL |
| `dig` / `kdig` | 查 NS/DS/TXT 与委派 | `+trace` 看递归路径 |
| `dnstop` | 实时按域统计查询量 | 适合现场快速定位 |
| `passivedns` | 从 pcap 还原 DNS 应答对 | 产出「谁解析了什么」 |
| `RITA` | 长窗口流量行为分析 | 找周期性 beacon |
| `iodine` / `dnscat2` / `dnstt` | 复现隧道（仅授权环境） | 用来自建对照样本 |
| `tcpdump` | 过滤 53 与 853/443 | 注意镜像位置 |
| `unbound-control` | 解析器统计 | 判断缓存对查询量的影响 |
| `duckdb` | 大 pcap 转 Parquet 后聚合 | 比逐包脚本快 |
| `jq` | 处理 JSON 形式的 DNS 日志 | 批量提字段 |
| `ss` / `Get-NetTCPConnection` | 端点当前连接 | 仅现场 |

**只读脚本：从 zeek dns.log 算 QNAME 熵、长度与唯一性**

```python
#!/usr/bin/env python3
# 用法: python3 dns_tunnel_stats.py dns.log
#   输入为 zeek 的 TSV dns.log（可含 #fields 头）
# 目的: 按父域聚合，输出子域唯一率、平均长度、香农熵与 TXT 占比，用于区分隧道与正常随机子域。只读。
import sys, math, collections

def entropy(s):
    """逐字符香农熵，base32 随机名通常接近 5.0，正常词形约 3.0–3.6"""
    if not s:
        return 0.0
    cnt = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

def main(path):
    fields, parent_agg = None, collections.defaultdict(
        lambda: {"subs": set(), "lens": [], "ent": [], "txt": 0, "n": 0})
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.strip().split("\t")[1:]
                continue
            if not line.strip() or not fields:
                continue
            row = dict(zip(fields, line.rstrip("\n").split("\t")))
            name = (row.get("query") or "").strip().rstrip(".").lower()
            if not name or name.startswith("-"):
                continue
            parts = name.split(".")
            if len(parts) < 3:          # 只看有子域的，根域与二级域直接跳过
                continue
            parent = ".".join(parts[-2:])
            sub = ".".join(parts[:-2])
            a = parent_agg[parent]
            a["subs"].add(sub)
            a["lens"].append(len(sub))
            a["ent"].append(entropy(sub.replace(".", "")))
            a["n"] += 1
            if (row.get("qtype_name") or "") == "TXT":
                a["txt"] += 1

    print(f"{'parent':<28}{'queries':>8}{'uniq':>7}{'uniq%':>8}{'avglen':>8}{'entropy':>9}{'txt%':>7}")
    for p, a in sorted(parent_agg.items(), key=lambda kv: -len(kv[1]["subs"]))[:25]:
        n = a["n"]
        print(f"{p:<28}{n:>8}{len(a['subs']):>7}"
              f"{100*len(a['subs'])/n:>7.1f}%"
              f"{sum(a['lens'])/len(a['lens']):>8.1f}"
              f"{sum(a['ent'])/len(a['ent']):>9.2f}"
              f"{100*a['txt']/n:>6.1f}%")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
    else:
        main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把高熵子域直接判为隧道 | CDN 与云服务的随机化子域同样高熵 | 看唯一率是否随业务量线性增长、是否有长 TXT 下行 |
| 只用速率阈值 | 低速隧道天然不触发 | 改看子域唯一性与 TTL 一致性 |
| 忽略缓存导致的查询量低估 | 解析器日志少于 pcap | 对比 TTL 递减与 cache 命中统计 |
| 把 NOERROR 当正常 | 隧道权威永不返回 NXDOMAIN | 与同网段正常域的 rcode 分布对比 |
| 在 DoH 环境里声称看到了查询名 | 证据不存在 | 明确写出「名字不可见」，改用体积形态 |
| 把回源/解析器 IP 当终端 | 归因错位 | 用客户端侧连接表与 NAT 日志对齐 |
| 认为 53 一定可达 | 很多出口只放行内部解析器 | 查防火墙策略与失败连接记录 |

## 进阶方向

- 用 TCP/53 与 EDNS0 的组合建模「合法大响应」与「隧道大响应」的区分（未验证：需真实样本标定）。
- 把 beacon 周期检测（RITA 思路）套到 DoH 长连接上，替代失效的 qname 判据。
- 研究 DoH 网关的自建方案：把日志落点从网络移回解析器，是当前最稳的补洞手段。
- 端点侧证据（进程、解析缓存、DoH 策略注册表）值得系统化，尤其是只给磁盘镜像的题目。
- 低速、低熵、低频的「三低隧道」目前几乎无强判据，可尝试用父域注册时间与证书签发时间的相关性做旁证（未验证）。

## 参考来源

- [RFC 1035: Domain Names - Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035.html) （访问于 2026-12-14）
- [RFC 6891: Extension Mechanisms for DNS (EDNS(0))](https://www.rfc-editor.org/rfc/rfc6891.html) （访问于 2026-12-14）
- [RFC 8484: DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484.html) （访问于 2026-12-14）
- [RFC 7858: Specification for DNS over TLS (DoT)](https://www.rfc-editor.org/rfc/rfc7858.html) （访问于 2026-12-14）
- [Zeek: DNS 日志脚本与字段](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html) （访问于 2026-12-14）
- [dnstt: DNS tunnel over DoH/DoT](https://www.bamsoftware.com/software/dnstt/) （访问于 2026-12-14）
- [iodine: IP-over-DNS tunnel](https://github.com/yarrick/iodine) （访问于 2026-12-14）
- [MITRE ATT&CK T1071.004: DNS](https://attack.mitre.org/techniques/T1071/004/) （访问于 2026-12-14）
