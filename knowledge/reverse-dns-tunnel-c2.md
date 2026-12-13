---
title: "CTF Reverse - DNS TXT 与 AAAA 隧道"
categories: ["reverse"]
topics:
  - "TXT/AAAA/CNAME 的载荷上限与编码选择"
  - "label 63 与 FQDN 253 的分片边界"
  - "递归解析器缓存、否定缓存与速率限制"
  - "权威侧最小实现与 NS 委派"
  - "检测面：长度、熵、唯一子域比与 NXDOMAIN"
signals:
  - "同一父域下唯一子域比接近 1，几乎每个查询名都不同"
  - "label 长度集中在 40–63，字符集为 base32 或 base64url"
  - "TXT 查询占比异常高，A/AAAA 与 TXT 比例失衡"
  - "响应 TTL 固定为极小值，或答案被截断后立即改用 TCP 53"
  - "单一客户端对同一权威域的 QPS 稳定且与业务无关"
  - "内网转发器日志出现集中指向同一组 NS 记录的密集查询"
  - "NXDOMAIN 比例出现两个极端（接近 0 或接近 1）"
  - "同一父域下出现大量三段及以上、层级固定的长名字"
load_when: "抓到密集的 TXT/AAAA 查询、需要从 pcap 还原隧道载荷与序号，或要判断某条 DNS 信道在目标网络是否仍可达时加载本文"
---

# CTF Reverse - DNS TXT 与 AAAA 隧道

> **适用版本**：RFC 1035（DNS 报文）、RFC 3596（AAAA）、RFC 6891（EDNS0）、RFC 2308（否定缓存）；BIND 9.18+ / dnsdist 1.8+ / Zeek 6.x，Windows 11 24H2 与 Ubuntu 24.04 客户端侧
> **最后更新**：2026-12-14
> **覆盖**：TXT/AAAA/CNAME 的承载能力、编码与分片边界、递归解析器的缓存与限速约束、权威侧实现要点、pcap 侧的可算指标；不覆盖 DNSSEC 签名链、Anycast 部署与商业 DNS 防火墙策略配置
> **参考**：RFC 1035、RFC 2308、RFC 6891、MITRE ATT&CK T1071.004、iodine 与 dnscat2 项目文档
> **边界**：与 `knowledge/misc-dnssec.md` 分工——该文讲签名验证与验证失败的形态，本文只讲「把数据塞进 DNS 名字与答案」的工程约束与检测指标；走 HTTPS/853 的加密 DNS 信道属于同组 DoH/DoT 主题，本文只在对比处一句带过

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

- **看到**：`dns.log` 里某个父域下 `query` 几乎条条不同，唯一子域比接近 1 → **意味着**：查询名在被当作数据载体，正常业务不会这样查 → **下一步**：`zeek-cut query < dns.log | grep '\.example\.com$' | awk -F. '{print length($1)}' | sort -n | uniq -c`，先看长度分布。
- **看到**：label 长度集中在 40–63，字符集只有 `a-z2-7` → **意味着**：base32 编码，单包原始载荷被压到 25–39 字节 → **下一步**：取前若干条名字的首个 label，按 base32 解码验证可打印率。
- **看到**：TXT 查询占比超过 30%，而对照组流量里 TXT 极少 → **意味着**：下行在用 TXT 承载，上行可能配 A/AAAA → **下一步**：统计 `qtype_name` 分布，把 TXT 与 A/AAAA 的 QPS 分开画。
- **看到**：响应 `TC=1` 后客户端立刻改走 `53/tcp` → **意味着**：单包响应超过 UDP 限值，隧道在放大下行段 → **下一步**：`tshark -Y 'dns.flags.truncated == 1' -T fields -e dns.qry.name`，统计触发的名字长度。
- **看到**：答案 TTL 是 0 或 1 秒 → **意味着**：隧道主动压缓存，牺牲解析器缓存换实时性 → **下一步**：对比同一名字两次查询的 `Age`/TTL 衰减，确认是否被解析器强制抬高。
- **看到**：NXDOMAIN 比例接近 1 且集中在同一父域 → **意味着**：用「名字是否存在」编码 1 bit，无答案承载 → **下一步**：注意否定缓存（SOA MINIMUM）会拖慢到近乎不可用，先算往返间隔。
- **看到**：单个客户端对某权威域的 QPS 稳定在个位数且昼夜不变 → **意味着**：人为节律，与用户行为无关 → **下一步**：按 `(id.orig_h, parent_domain)` 做 QPS 时序，找方差极小的序列。
- **看到**：名字固定为三段结构（`<序号>.<数据>.<父域>`）→ **意味着**：作者把序号与载荷分层放置，便于服务端排序 → **下一步**：按首个 label 排序后拼接剩余部分，验证能否还原出连续文件头。
- **看到**：内网转发器日志里出现对陌生 NS 记录的高频查询 → **意味着**：隧道域做了独立委派，流量绕开主解析链路 → **下一步**：`dig +trace` 或 `dig NS <父域>`，确认委派点与权威 IP 归属。
- **看到**：全部查询都成功（RCODE=0）却拿不到有效载荷 → **意味着**：中间有 DNS 代理在应答（改写或黑洞），不是真权威回复 → **下一步**：比对 `dig @权威IP` 与 `dig @本地解析器` 的答案，判断是否被中间层劫持。

## 核心知识点

### 可用记录类型与每包载荷上限

四种常见承载面，容量与可用性差别很大：

- **TXT**：RDATA 由若干 `<len><bytes>` 段组成，每段 ≤255 字节，一条记录可拼多段，理论上限 64KB；实际受 UDP 与解析器策略限制。TXT 是下行主力，也常被用于上行（把数据放进 QNAME 后仍用 TXT 查询）。
- **AAAA**：16 字节 → 32 个十六进制字符，正好塞进一个 label；上行常用，单包信息量小但形态自然（IPv6 普及后 AAAA 查询不再异常）。
- **A**：4 字节 → 8 个十六进制字符，容量太小，多用于「1 bit 确认」或短序号。
- **CNAME**：载荷在目标名字里，递归解析器会把整条链解开并带回，容量接近 QNAME 上限；但链式解析会让日志里出现额外名字，反而增加暴露。

上游（客户端 → 权威）的硬约束是 RFC 1035 的名字长度：单个 label ≤ 63 字节，完整域名（含分隔点）≤ 255 字节，去掉父域与层级点后，真正能放数据的通常只有 100–180 字节，base32 编码还要再打 5/8 的折扣。这是所有 DNS 隧道吞吐上限的根源。

### 编码、分片与重组边界

编码选择直接决定字符集特征：base32 只用 `a-z2-7`，最稳但膨胀 1.6 倍；base64url 用 `A-Za-z0-9-_`，膨胀 1.33 倍，但大小写混排在下游日志里更扎眼；十六进制最稳但膨胀 2 倍。

分片要考虑三处边界：**label 边界**（≤63，编完后不能超）、**名字边界**（≤255，含父域）、**UDP 边界**（EDNS0 通告值，实践常用 1232，超出则 `TC=1` 回退 TCP）。DTF（DNS flag day）之后，1232 已成事实标准，按 512 设计的旧实现会频繁触发截断。

重组靠应用层：序号放在固定位置（首个 label 或固定的二级 label），服务端按序号拼接；缺失段必须由应用层重传，因为 DNS 本身只有「查询-应答」，没有可靠传输语义。把序号与载荷混在同一个 label 里是常见做法，但会让长度分布失去整齐的阶梯，反而更容易被长度规则命中。

### 递归解析器：缓存、否定缓存与速率

隧道的实际瓶颈往往不在权威侧，而在递归解析器：

- **缓存键**是 `(name, type, class)`。同名同类型重复查询直接命中缓存，权威侧看不到——所以隧道必须每包换名，这也正是「唯一子域比接近 1」这一指标的物理来源。
- **否定缓存**（RFC 2308）按 SOA 的 MINIMUM 与 TTL 取小值缓存 NXDOMAIN。用「存在/不存在」编码 1 bit 的方案会被这个机制拖死，尤其在权威侧把 SOA MINIMUM 设大的时候。
- **速率限制**出现在两端：解析器侧对单客户端 QPS 限流（超限丢包或返回 SERVFAIL），权威侧常配 RRL（响应速率限制）防放大。两者的表现不同——前者是「查询发不出去」，后者是「发出了没回应」。
- **QNAME minimisation**（RFC 9156）让中间解析器按层级逐段查询，中间层看到的名字不完整；但最终到达权威的名字仍是完整的，所以对隧道本身无影响，只影响中间节点的可观测性。

### 权威侧最小实现要点

要让隧道域真正可控，需要三件事：父域里把子域委派给自建 NS（`NS` 记录 + 胶水 `A` 记录）、权威侧对任意 QNAME 都返回权威应答（`AA=1`，避免被当成缓存穿透）、以及正确处理 EDNS0 的 OPT 伪记录（至少回显通告的 payload size）。

实现细节里最容易翻车的是「通配符」：用 `*.tunnel.example` 的通配 A/TXT 能让任意名字都有答案，省掉逐名配置，但代价是 NXDOMAIN 恒为 0——这既是检测指标，也意味着「名字不存在」这条信息通道被自己废掉了。反过来，逐名动态应答需要服务端能对任意名字即时构造答案，工程复杂度更高但指标更自然。

另一个细节是 TTL：设 0 能让解析器尽快回源，但部分解析器会把 0 抬到自己的最小值（常见 1–5 秒），实际节律仍受此约束。设大值则会与「每包换名」策略冲突（名字不同，缓存本来就不命中），所以 TTL 的作用主要在「让解析器别缓存答案体」而不是「让查询别被缓存」。

### 检测面：五个可算指标

把流量折成五个数，基本就能定性：

1. **唯一子域比** = 唯一子域数 / 总查询数。业务流量通常远小于 1（同一 API 反复查），隧道接近 1。
2. **label 长度分布**：均值与最大值。隧道集中在 40–63，业务多集中在 5–25。
3. **字符集与熵**：base32 的字符集极窄但熵高（接近 log2(32)=5 bits/char），业务名字常含连字符、数字混排、语义词。
4. **qtype 分布**：TXT 占比异常，或 AAAA 与 A 的比例偏离该网络的基线。
5. **NXDOMAIN 比例**：接近 0（通配符）或接近 1（1 bit 编码）都是异常，业务通常落在中间且稳定。

Zeek 的 `dns.log` 直接提供 `query`、`qtype_name`、`rcode_name`、`answers`、`TTLs` 字段，足够算前四个；第五个需要 `rcode_name` 聚合。要注意的是这些指标都依赖「能看到明文 DNS」——一旦客户端切到 DoH/DoT，本地就只剩连接元数据，指标体系整体失效。

### 时效性：当前版本窗口与失效分层

| 能力 | 版本窗口 | 2026 状态 | 失效或生效的原因 |
| --- | --- | --- | --- |
| TXT 双向隧道 | RFC 1035 起 | 可用 | 需自控权威域与 NS 委派，机制未变 |
| AAAA 上行 | RFC 3596 起 | 可用 | IPv6 普及让 AAAA 查询不再异常 |
| NULL 记录承载 | 旧实现 | 已失效（多数环境） | 解析器与防火墙普遍不转发 type 10 |
| NXDOMAIN 单比特 | RFC 2308 起 | 条件可用 | 否定缓存按 SOA MINIMUM 拖慢往返 |
| EDNS0 大报文下行 | RFC 6891 起 | 条件可用 | 1232 为事实上限，超出即 `TC=1` 回退 |
| 泛解析降噪 | 持续 | 可用但有代价 | NXDOMAIN 恒 0，指标异常反而明显 |
| 走公共解析器转发 | 持续 | 条件可用 | 受缓存、QPS 限制与解析器日志约束 |
| 企业 DNS 代理环境 | 持续 | 已失效（常见） | 强制走代理解析器，未知权威被拦或改写 |

近 24 个月（2024–2026）的变化集中在两侧夹击。客户端侧，加密 DNS 在终端上普及，明文 DNS 的采集点从「终端」退到「解析器出口」，很多组织因此把 DNS 全量导流到统一解析器，隧道域根本到达不了自建权威；权威侧，RRL 与 Anycast 的默认部署让「单点高频查询」更容易被限速。与此同时，明文 DNS 仍是内网最普遍的协议，DNS 隧道在内网横向与受限出网场景里依然是最便宜的选择——它的成本优势来自「53 端口几乎从不被封」，而不是来自隐蔽性。

## 攻击链与解题流程

### Step 1 选域并完成 NS 委派

**目的**：让隧道子域的查询真正落到自己可控的权威服务器，而不是被父域的解析器应答。

**命令**：
```bash
dig +short NS t1.example.com          # 期望返回自建 NS 名
dig +short A ns1.tunnel-host.tld      # 胶水记录，确认是可路由 IP
dig @ns1.tunnel-host.tld TXT probe.t1.example.com +norecurse
```

**失败分支**：`NS` 返回空 → 委派未生效或未传播，等 TTL 过期；返回的 NS 名解析不到 → 缺胶水记录。权威侧收到查询但 `AA=0` → 服务端没把自己当权威，检查 zone 配置里是否声明了该子域。

### Step 2 权威侧起最小应答并验证语义

**目的**：确认「任意名字都能得到权威应答」且 EDNS0 行为正确，这是后续分片设计的前提。

**命令**：
```text
对任意 QNAME 返回: 头部 AA=1、RCODE=0、ANCOUNT>=1
QNAME 不存在时: 返回 NXDOMAIN + SOA（供否定缓存使用）
带 OPT 伪记录时: 回显 payload size，不认识的 option 用空 option 回应
验证: dig +norecurse @权威IP 随机名 TXT  → 看 flags 里是否有 aa
```

**失败分支**：`dig` 报 `communications error` → 53/udp 未放行或被上游拦截。返回 `REFUSED` → zone 未包含该名字。返回 `SERVFAIL` → 服务端构造应答时字段长度算错（最常见是 TXT 段的长度字节写成总长）。

### Step 3 设计编码与单包载荷

**目的**：在「名字长度上限」与「编码膨胀」之间定一个稳定的单包容量，避免运行期频繁截断。

**命令**：
```text
原始块大小 B，base32 后 8B/5，留出序号与分隔点开销
约束: ceil(8B/5) + len(dot) + len(seq_label) <= 63
取 B = 30 → 编码 48 字符 + 序号 4 字符 → 56，安全
下行: 每段 <= 512B，TXT 多段拼接，序号单调
```

**失败分支**：名字超 63 被解析器直接 `FORMERR` → 降 B 或把序号挪到上层 label。响应被截断 → 降下行段长；仍截断则确认 EDNS0 是否被中间设备剥掉。解码后出现乱码 → 检查是否把分隔点算进编码（`.` 不是 base32 字符集）。

### Step 4 加应用层可靠性与序号

**目的**：DNS 没有重传语义，必须自己补「缺段检测 + 重发」，否则大文件永远拼不起来。

**命令**：
```text
上行: <seq 4B>.<base32(chunk)>.<父域>
下行: TXT 段内前置 seq 与总段数
客户端: 记录已确认 seq 集合，超时未确认则重发（超时取 2×RTT，上限 2s）
服务端: 保存最近 N 段，重复 seq 幂等返回
```

**失败分支**：重传风暴导致解析器限速 → 增大超时并加指数退避。序号乱序但数据完整 → 说明解析器池多出口，按 seq 排序即可，不必强求顺序到达。文件名/长度头丢失 → 把元信息放进首个固定 seq（如 seq=0），并在服务端做长度校验。

### Step 5 压测、观测与回退

**目的**：测出目标网络下的真实吞吐与可观测特征，并准备在委派被拦时的替代路径。

**命令**：
```bash
tshark -r cap.pcap -Y 'dns' -T fields -e dns.qry.name -e dns.qry.type -e dns.flags.rcode | head -200
zeek -r cap.pcap local && zeek-cut query qtype_name rcode_name answers < dns.log | head -50
# 指标：唯一子域比 / 平均 label 长 / TXT 占比 / NXDOMAIN 比例
```

**失败分支**：唯一子域比明显低于预期 → 有中间层在缓存，检查是否被强制走统一解析器。NXDOMAIN 比例异常高 → 通配符没配好或服务端对未知名返回了 NXDOMAIN，按 Step 2 修正。QPS 上不去且无错误 → 撞上解析器限速，降频或改用多父域分摊。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| TXT 下行 + AAAA 上行 | 通用 | 上行信息量小、下行容量大 | AAAA 比例偏离基线；TXT 占比异常 |
| 纯 TXT 双向 | 解析器不缓存 | 上下行同类型，实现简单 | TXT 比例极高，形态单一 |
| A 记录承载 | 需要极短控制信令 | 每包 4 字节，只够序号或确认 | 容量太小，QPS 被迫拉高 |
| CNAME 承载 | 需要链式解析 | 载荷在目标名字里，容量接近上限 | 日志里出现额外名字，暴露链结构 |
| NULL 记录 | 老式实现 | 无长度限制的原始字节 | 多数解析器/防火墙不转发，基本不可用 |
| 泛解析 + 通配应答 | 需要任意名字可达 | 免逐名配置，吞吐稳定 | NXDOMAIN 恒 0，这一项指标反而刺眼 |
| 序号分层放置 | 名字较长时 | 序号单独占一个 label | 层级固定，结构易被规则匹配 |
| EDNS0 大 payload | 双向都支持 | 单包下行更大，减少往返 | 中间设备可能剥 OPT 或强制 1232 |
| 53/tcp 回退 | UDP 被截断或限速 | 长连接、无截断 | 53/tcp 少见即异常；连接时长暴露 |
| 多父域轮换 | 单一域被拉黑 | 按会话分散到多个委派域 | 运维成本高；CT/WHOIS 关联仍可聚合 |

变体的取舍几乎只围绕一个变量：**单包能装多少**。装得越少，QPS 越高，越容易被频率与长度指标抓住；装得越多，名字越长越规整，越容易被字符集与长度规则抓住。中间那条窄带就是「每包 30–40 字节原始数据、label 50 字符上下、QPS 个位数」。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `dig` | 逐条验证 QNAME/RCCODE/AA | `+norecurse`、`@权威IP`、`+short` |
| `kdig`（Knot） | 带 EDNS0 控制的查询 | `+bufsize=`、`+tcp`、`+nsid` |
| `tshark` | 字段级提取查询名与 RCODE | `-Y 'dns'`、`-e dns.qry.name` |
| `Zeek` | `dns.log` 全字段与批量统计 | `query`、`qtype_name`、`answers` |
| `tcpdump` | 53/udp 与 53/tcp 采集 | `-s 0`、`-w`、`port 53` |
| Wireshark | 手工看 TXT 段结构与截断 | 显示过滤 `dns.qry.type == 16` |
| `iodine` / `iodined` | 完整隧道实现（对照用） | `-f`、`-P`、`-T` 类型选择 |
| `dnscat2` | 命令通道形态对照 | `--dns server=`、`domain=` |
| `dns2tcp` | TXT/NULL 承载对照 | 配置文件里的 `resources` |
| BIND `named` | 权威侧参考实现 | zone 文件、`allow-query`、`rrl` |
| `dnsdist` | 权威前置与 RRL/限速实验 | `addRLAction`、`setMaxQPS` |
| `dnstap` | 权威侧结构化日志 | 输出到文件后按 QNAME 聚合 |

最小统计与解码脚本（只读：统计指标 + 还原 TXT 载荷，不实现隧道）：

```python
# dns_metrics.py —— 体检：算唯一子域比/标签长度/字符集/熵，或还原 TXT 载荷
# 用法: python dns_metrics.py queries.txt t1.example.com
#       python dns_metrics.py --txt answers.txt
import base64, math, sys
from collections import Counter

def shannon(s):
    """单标签的字符熵，bits/char；base32 的随机数据应接近 5"""
    if not s:
        return 0.0
    c = Counter(s)
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in c.values())

def classify(label):
    cs = set(label)
    if cs <= set("abcdefghijklmnopqrstuvwxyz234567"):
        return "base32"
    if cs <= set("0123456789abcdef"):
        return "hex"
    return "other"

def report(names, parent):
    subs = [n[: -len(parent) - 1] for n in names if n.endswith("." + parent)]
    if not subs:
        print("没有以 %s 结尾的查询名，检查父域拼写" % parent)
        return
    labels = [lb for s in subs for lb in s.split(".") if lb]
    print("查询数            : %d" % len(subs))
    print("唯一子域比        : %.3f   (隧道接近 1)" % (len(set(subs)) / len(subs)))
    print("标签平均/最大长度 : %.1f / %d" % (sum(map(len, labels)) / len(labels), max(map(len, labels))))
    print("字符集分布        : %s" % dict(Counter(map(classify, set(labels)))))
    print("最高标签熵        : %.2f bits/char" % max(shannon(lb) for lb in labels))

def decode_txt(lines):
    """lines 来自 dig +short TXT，按出现顺序拼接后尝试解码"""
    raw = b""
    for line in lines:
        for seg in line.strip().split('" "'):
            raw += seg.strip('"').encode()
    for name, dec in (("base32", lambda s: base64.b32decode(s + "=" * (-len(s) % 8))),
                      ("base64", lambda s: base64.b64decode(s + "=" * (-len(s) % 4)))):
        try:
            out = dec(raw.decode())
        except Exception:
            continue
        head = out[:16]
        if head[:4] == b"\x7fELF" or head[:2] == b"PK" or all(32 <= c < 127 for c in head):
            return name, out
    return "raw", raw

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1].startswith("--txt"):
        mode, lines = "txt", open(sys.argv[2], encoding="utf-8").read().splitlines()
        enc, data = decode_txt(lines)
        print("编码猜测: %s / 解出 %d 字节" % (enc, len(data)))
        print(data[:200].decode("latin-1", "replace"))
    elif len(sys.argv) == 3:
        names = [l.strip().rstrip(".").lower()
                 for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
        report(names, sys.argv[2].lower())
    else:
        sys.exit("用法: python dns_metrics.py <queries.txt> <parent_domain> | --txt <answers.txt>")
```

判读基准：唯一子域比 > 0.9、平均 label 长度 > 35、TXT 占比偏离基线、最高熵 > 4.2，四条同时成立基本可定性为隧道；单独一条可能是 CDN 或随机子域业务，必须结合 qtype 与 NXDOMAIN 比例看。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 权威侧收到了查询，客户端却拿到 `SERVFAIL` | 应答里 `ANCOUNT` 与实际 RR 数不符，或 TXT 段长度字节写成段总长 | 用 `dig` 逐个字段比对，先从单段 TXT 试起 |
| 同一名字第二次查询权威侧没收到 | 递归解析器缓存命中（键为 name/type/class） | 每包换名；对比 `dig @解析器` 与 `dig @权威` 的命中情况 |
| NXDOMAIN 方案吞吐极低 | RFC 2308 否定缓存按 SOA MINIMUM 生效 | 查权威 SOA 的 MINIMUM 值，或改走「问 A 拿 TXT」的方案 |
| 大 TXT 响应总被截断 | UDP payload 超 1232 或中间设备剥掉 OPT | `kdig +bufsize=4096` 对比；看 `TC` 位是否置位 |
| 名字超 63 字节被 `FORMERR` | 忘了算序号与分隔点开销 | 用解析脚本回读自己构造的名字，测量实际长度 |
| base32 解码后整体错位 | 把序号也算进了编码段，或大小写被下游规范化 | 固定序号位置；确认解析器没有做 0x20 编码转换 |
| 唯一子域比算出 0.2，明显偏低 | 统计时把父域部分也算进子域，或混入了其他业务名字 | 严格按 `.parent` 后缀切分后再算 |
| 抓到大量 TXT 但没有有效载荷 | 中间 DNS 代理在应答（黑洞或改写） | 比对 `dig @权威` 与 `dig @本地` 的答案与 TTL |

## 进阶方向

- **QNAME 压缩与多级承载**：把数据分散到多个 label 与子域层级，能绕开「单 label 长度」规则，但会让名字结构异常规整。哪一层的长度分布最不容易被规则命中，缺少公开的对照数据（未验证）。
- **EDNS0 选项承载**：NSID、COOKIE、PADDING 等选项都在头部之外，部分实现会原样回显。用它承载数据可以完全避开 QNAME 的长度与字符集指标，但需要两端都支持且中间设备不剥选项（未验证可行性）。
- **DoH 与 DNS 隧道的分野**：走 DoH 的隧道绕过递归解析器，但要求客户端能直连 443；走明文 DNS 的隧道依赖委派链，但几乎不被端口封禁。两条路径的取舍在「出口策略」而不是「协议优劣」，需要按目标环境实测。
- **解析器池与序号乱序**：多出口解析器会让同一隧道的查询从不同源 IP 到达权威，序号排序在应用层必须做对；这条路径上的丢包模式与单出口差异有多大，尚未量化。
- **DNS 代理的改写行为**：企业 DNS 代理常对应答做改写（TTL 抬升、CNAME 展平），这会让「按 TTL 判断是否被代理」失效；需要构造专门的探针记录来识别代理介入点。

## 参考来源

- [RFC 1035: Domain Names - Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035) （访问于 2026-12-14）
- [RFC 2308: Negative Caching of DNS Queries (DNS NCACHE)](https://www.rfc-editor.org/rfc/rfc2308) （访问于 2026-12-14）
- [RFC 6891: Extension Mechanisms for DNS (EDNS(0))](https://www.rfc-editor.org/rfc/rfc6891) （访问于 2026-12-14）
- [RFC 3596: DNS Extensions to Support IP Version 6](https://www.rfc-editor.org/rfc/rfc3596) （访问于 2026-12-14）
- [RFC 9156: DNS Query Name Minimisation to Improve Privacy](https://www.rfc-editor.org/rfc/rfc9156) （访问于 2026-12-14）
- [MITRE ATT&CK T1071.004: Application Layer Protocol - DNS](https://attack.mitre.org/techniques/T1071/004/) （访问于 2026-12-14）
- [iodine: IPv4 over DNS tunnel 项目](https://github.com/yarrick/iodine) （访问于 2026-12-14）
- [dnscat2: encrypted C2 over DNS 项目](https://github.com/iagox86/dnscat2) （访问于 2026-12-14）
