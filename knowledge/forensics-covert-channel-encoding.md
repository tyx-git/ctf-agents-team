---
title: "CTF Forensics - ICMP/DNS/HTTP 隐蔽信道"
categories: ["forensics"]
topics:
  - "载荷编码与协议字段的容量边界"
  - "熵、包长与时序的统计判据"
  - "DNS/ICMP/HTTP 字段滥用清单"
  - "DoH 与加密信道后的可见面"
  - "载荷还原与完整性校验顺序"
signals:
  - "dns.qry.name 中单个 label 长度长期接近 63 字节"
  - "同一父域下唯一子域数量在数分钟内达到数百"
  - "ICMP echo 的 data.icmp_payload 长度固定且内容高熵，或与系统 ping 默认模式不符"
  - "dns.resp.type 中 TXT/NULL 占比异常，且响应字节数远大于查询字节数"
  - "conn.log 中单流 orig_bytes/resp_bytes 比值长期稳定在 1:10 以上"
  - "HTTP 请求头出现大小写混乱、字段顺序固定、Cookie 值长度异常"
  - "frame.len 呈严格双峰分布（如 1200 与 60），且中间没有过渡"
load_when: "流量里出现高熵字段、异常长域名或固定长度小包时，用于判断是否隐蔽信道并决定从哪一层开始还原"
---

# CTF Forensics - ICMP/DNS/HTTP 隐蔽信道

> **适用版本**：ICMP（RFC 792）、DNS（RFC 1035 + EDNS0）、DoH（RFC 8484）、HTTP/1.1 与 HTTP/2（RFC 9113）、IPv6（RFC 8200）；工具行为以 tshark 4.x、Zeek 5.x+ 为参照，具体字段可用性以版本为准。
> **最后更新**：2026-12-14
> **覆盖**：攻击方把数据塞进协议字段、时序或包长里制造「流量正常但语义缺失」的缺口；取证方如何用熵、边界与统计把载荷还原出来。
> **参考**：RFC 792/1035/8484/9113/8200、Zeek 文档、dnscat2 与 iodine 实现；逐条见文末「参考来源」。
> **边界**：与 `forensics-network` 分工——通用抓包与对象导出在那边；与 `dns` 分工——正查/反查与解析链路在 `dns`，本文只讲「把 DNS 当载波」的编码与还原。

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

隐蔽信道的题面往往只有一句「公司出口流量异常」。先按字段边界定位载波，再谈解码。

| 判据 | 说明 |
| --- | --- |
| `dns.qry.name` 的 label 长度贴近 63 字节上限 | 正常域名很少做满，做满通常是按字节切割载荷 |
| 同一父域下唯一子域数暴涨 | 每个子域承载一段数据，父域只是容器 |
| `dns.resp.type == 16/10` 且响应远大于查询 | TXT/NULL 常被当作回传通道，比例失衡说明在下载 |
| `icmp.type` 只有 8 而 `icmp.type` 3 缺失 | 单向外传（只发不回），或防火墙拦了回程 |
| `data.icmp_payload` 长度恒定且内容高熵 | 与系统 ping 的默认填充（Linux 56 字节递增模式）不符 |
| `frame.len` 双峰且峰间无过渡 | 载荷被 padding 到固定尺寸，长度信道被抹掉 |
| `http.request.method` 与 `http.request.uri` 长度比例异常 | URI/Cookie 里塞 base64 时，长度分布偏离正常浏览 |
| `tls.handshake.extensions_server_name` 是公共 DoH 域名 | 后续内容无法在网络侧解开，只能转端点取证 |
| `conn.log` 的 `orig_bytes`/`resp_bytes` 比值稳定 | 稳定的上下行比例是隧道心跳与分块传输的特征 |

## 核心知识点

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/生效窗口 | 对取证的影响 | 2026 年现状 |
| --- | --- | --- | --- |
| DNS 隧道（TXT/NULL/CNAME） | 2000 年代起，dnscat2/iodine 成熟 | 递归日志与被动 DNS 可还原域名，载荷可解 | 仍有效；但公共递归普遍限制长域名与高频查询，成功率取决于解析器策略 |
| DoH（RFC 8484） | 2018 起，2019 后浏览器默认逐步启用 | 查询内容进入 TLS，网络侧只剩「连了解析器」 | 主流浏览器默认可用；取证只能靠端点日志、代理日志、解析器侧日志 |
| DoT（RFC 7858） | 2016 起 | 同上，端口 853 特征明显 | 企业出口常封 853，DoH 走 443 更难封 |
| ICMP 隧道 | 长期存在，工具多 | 需放行 ICMP，很多网络已禁 | 云环境与内网常禁 ICMP echo，可用性下降 |
| HTTP 头/URI 信道 | HTTP/1.1 时代 | 代理与 WAF 日志可还原 | 仍有效；WAF 对超长头与异常字符有拦截 |
| HTTP/2 HPACK 索引信道 | 2015 后 | 头部字段值被压缩，抓包需解码 HPACK | 需 `http2` 解析器；索引选择本身可编码，检测难度高 |
| IPv6 流标签（20 bit） | RFC 6437 起 | 逐包可变，flow 侧完全不可见 | 多数实现置 0 或随机化，能否用作载波取决于路径设备是否归一化 |
| 包长/时序信道 | 一直存在 | 只能靠统计，看不到「内容」 | 仍有效；padding 与抖动可削弱，但会抬高字节数 |

### 编码载体与协议字段的硬边界

任何信道都要受协议字段的物理上限约束，先算容量再判断可能性：

| 载体 | 单次容量 | 约束来源 |
| --- | --- | --- |
| DNS label | 63 字节 | RFC 1035 名称编码 |
| DNS 全名 | 255 字节 | 含长度字节与点分隔 |
| DNS TXT 字符串 | 单串 255 字节，多串可拼接 | 受响应报文大小限制（UDP 常 1232，TCP 可到 64 KB） |
| ICMP echo 载荷 | 受 MTU 限制，常见 56（Linux）/32（Windows） | 系统 ping 默认值，偏离即异常 |
| ICMP 时间戳字段 | 12 字节（三个 32 位） | RFC 792 type 13/14 |
| HTTP 头字段值 | 实现上限（常见 8 KB/字段） | 服务器与代理配置 |
| TCP 选项填充 | 数十字节/包 | 选项区 40 字节上限 |
| IPv6 流标签 | 20 bit/包 | RFC 8200 头部 |

推论：

- 用 DNS label 传数据，**每个 label 最多 63 字节**，实际工具常用 40–50 字节以避开解析器限制；看到 60+ 的 label 就该怀疑。
- 用 TXT 回传时，响应大小受 EDNS0 缓冲与传输方式限制；若看到 UDP 上接近 4096 的响应，说明客户端宣告了大缓冲。
- ICMP 载荷若远大于默认值（例如 1000+ 字节），既可能是隧道，也可能只是 `ping -s`，必须结合内容熵判断。

### 熵与统计判据

不要用绝对阈值，用**同数据集内的相对基线**：

- 香农熵（按字节）：随机数据的理论上限 8 bit/byte；base64 文本约 5.9–6.0 bit/char（因为字符集 64 个），base32 约 4.7–5.0，hex 约 3.9–4.0。
- 正常域名：英文单词 + 数字，通常 3.0–3.8 bit/char；隧道子域常在 4.5 以上。
- 判据组合：`熵高 + 长度贴近上限 + 唯一子域多`，三条同时成立才高置信；单看熵会被 CDN 随机串误伤。
- 卡方检验：对字符分布做均匀性检验，base64 编码的随机字节近似均匀，自然语言显著偏离。
- 字节比：`resp_bytes / orig_bytes` 长期恒定，是下载型隧道的特征；正常 DNS 的比值波动大。
- 包长分布：隧道为了维持会话常用固定长度；用直方图看是否双峰、峰间是否空档。

### 字段滥用清单

| 协议 | 字段 | 可塞内容 | 采集侧可见性 |
| --- | --- | --- | --- |
| DNS | QNAME 各级 label | 任意字节（base32 最稳） | 递归/被动 DNS 全见 |
| DNS | TXT/NULL/CNAME 的 RDATA | 任意字节 | 递归日志常只记类型，需抓包 |
| DNS | EDNS0 padding | 无（用于抹长度） | 只影响长度统计 |
| ICMP | echo 载荷 | 任意字节 | 需抓包；flow 只剩字节数 |
| ICMP | type 13/14 时间戳字段 | 12 字节/次 | 少见，规则容易漏 |
| ICMP | type 3 内嵌原报文 | 约 28 字节 | 反射式外传，需看 `icmp.embedded` |
| HTTP | URI 路径/查询串 | base64url | 代理与 WAF 日志可见 |
| HTTP | Cookie/自定义头 | base64 | 需解头部；HTTP/2 下需 HPACK 解码 |
| HTTP | 分块扩展（chunk extension） | 任意文本 | 多数代理不记录 |
| TCP | ISN | 32 bit/连接 | 只能靠统计（ISN 随机性被破坏） |
| IPv6 | 流标签 | 20 bit/包 | flow 侧不可见，需逐包 |

### 时序与长度信道

当字段被严格校验、无处可塞时，攻击方退到「什么时候发」和「发多大」：

- **包间隔编码**：用固定两个延迟值表示 0/1，接收端按阈值判决。判据：间隔直方图呈双峰，且峰的间距稳定。
- **长度调制**：用包长表示 4–8 bit。判据：长度取值集合很小（如只有 8 种），与业务流量不符。
- **抖动抹除**：发送端加随机抖动抵抗检测，代价是吞吐下降；此时看**互相关**而非单包间隔。
- **心跳**：长时间静默后固定间隔的小包，是维持 NAT 映射的常见手段，也是「信道存在」的强证据。
- **检测难点**：时序信道没有「内容」可解，只能证明存在性；CTF 里通常给出发送端脚本或足够长的样本才能还原。

### 采集侧覆盖面

- **DNS 侧**：企业递归日志通常记录 QNAME、QTYPE、RCODE，足以还原基于域名的隧道；但 DoH/DoT 之后，同一份日志只剩「客户端连了哪个解析器」。
- **DoH 的旁证**：客户端进程日志、浏览器 DoH 配置、代理的 CONNECT 记录、解析器侧（若自建）日志；网络侧只能看 SNI 与流量节奏。
- **ICMP 侧**：很多云与内网默认丢弃 echo，信道直接不可用；能用的场景往往也开了审计。
- **flow 侧**：NetFlow/IPFIX 只有字节数与包数，能看出「有异常量的 DNS」，但看不到载荷；采样还会让短流整体消失。
- **端点侧**：唯一能同时拿到「进程 + 明文 + 目标」的位置；CTF 里若给了主机镜像，优先在端点找发送脚本与日志。

## 攻击链与解题流程

### Step 1 定位候选载波

**目的**：在几十种协议里先缩小到 1–2 个可疑协议，避免全量解码。

**命令**：

```bash
tshark -r case.pcap -q -z io,phs
tshark -r case.pcap -Y "dns" -T fields -e dns.qry.name | awk '{print length($0)}' | sort -n | uniq -c | tail
tshark -r case.pcap -Y "icmp" -T fields -e icmp.type -e data.len | sort | uniq -c | sort -rn | head
```

**失败分支**：`io,phs` 里 DNS 占比很低但流量不小——载波可能在 HTTP 头或时序；若 ICMP 完全缺失，说明被过滤，转 DNS/HTTP。

### Step 2 抽取可疑字段

**目的**：把载波字段导出成可解码的文本流，并保留顺序与时间。

**命令**：

```bash
tshark -r case.pcap -Y "dns.qry.name contains \"evil.example\"" \
  -T fields -e frame.time_epoch -e dns.qry.name -e dns.resp.type -e dns.resp.len \
  -E separator='|' > /tmp/dns.txt
tshark -r case.pcap -Y "icmp.type==8" -T fields -e frame.time_epoch -e data.data > /tmp/icmp.txt
```

**失败分支**：`data.data` 为空——tshark 只对部分协议暴露 `data`，改用 `-x` 导出 hex 后手工切；若字段被分片，先做 IP 重组（`-o ip.defragment:TRUE`）。

### Step 3 还原编码

**目的**：确定 base32/base64/hex/自定义映射与位序，得到字节流。

**命令**：

```bash
cut -d'|' -f2 /tmp/dns.txt | sed 's/^[^.]*\.//' | tr -d '\n' > /tmp/labels.txt
python3 - <<'PY'
import base64, binascii
s = open('/tmp/labels.txt').read().strip()
for name, fn in (('b32', lambda x: base64.b32decode(x + '=' * (-len(x) % 8))),
                 ('b64', lambda x: base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))),
                 ('hex', binascii.unhexlify)):
    try:
        out = fn(s)
        print(name, '->', out[:40])
    except Exception as exc:
        print(name, '失败', type(exc).__name__)
PY
```

**失败分支**：三种都失败——可能是自定义字母表、按位异或或先压缩；用已知魔数（`PK`、`\x1f\x8b`、`MZ`）反推映射；若前 4 字节仍不像任何头，尝试把 label 顺序反转（部分工具从后往前拼）。

### Step 4 完整性校验与拼接

**目的**：确认解出的字节流顺序正确、没有丢段。

**命令**：

```bash
python3 - <<'PY'
import base64
raw = base64.b32decode(open('/tmp/labels.txt').read().strip() + '=' * 4)
print('长度', len(raw), '前 8 字节', raw[:8].hex())
if raw[:2] == b'PK':
    open('/tmp/out.zip', 'wb').write(raw)   # 仅在确认为 zip 时落盘
    print('已写出 zip，可用 unzip -l 校验')
PY
unzip -l /tmp/out.zip 2>/dev/null | head
```

**失败分支**：解出内容乱序——检查工具是否带序号字段（常见 4 字节序号前缀），按序号重排；若 CRC 校验失败，说明中间缺包，回到 Step 2 检查丢包计数。

### Step 5 归属与时间线

**目的**：回答「谁在传、传了多久、传了什么量级」，把信道与主机行为对齐。

**命令**：

```bash
tshark -r case.pcap -Y "dns" -T fields -e ip.src -e frame.time_epoch -e dns.qry.name \
  | awk -F'\t' '{c[$1]++; if(!($1 in f)) f[$1]=$2} END {for (k in c) print k, c[k], f[k]}' | sort -k2 -rn | head
```

**失败分支**：源 IP 全是 NAT 出口——只能定位到出口，需结合 DHCP/NAT 日志回落主机；若无主机侧证据，结论只能写到「某出口在 X 时段外传约 Y KB」。

## 常见变体与绕过

### 变体 1 ICMP echo 载荷直传

- 原语：把分片数据塞进 echo 的 data 字段，靠 seq 排序。
- 前置：路径放行 ICMP echo 且不回显限制。
- 矛盾点：载荷长度恒定、内容高熵；`icmp.seq` 严格递增而正常 ping 的 seq 也是递增，需靠内容区分。
- 检测补洞：对 `icmp.type==8` 的 payload 算熵，与同网段正常 ping 基线对比。

### 变体 2 ICMP 时间戳字段编码

- 原语：用 type 13/14 的三个 32 位字段承载 12 字节。
- 前置：目标响应时间戳请求（多数系统默认不响应）。
- 矛盾点：字段值与真实时间不符；请求频率高。
- 检测补洞：这类包总量极小，规则常漏；对 `icmp.type` 13/14 单独计数。

### 变体 3 DNS TXT 回传

- 原语：查询用 A 记录，响应带 TXT 承载数据。
- 前置：递归允许 TXT 且未被策略拦截。
- 矛盾点：响应字节数远大于查询；`dns.resp.type` 分布异常。
- 检测补洞：统计每父域的 TXT 响应总字节，与查询次数比值。

### 变体 4 DNS NULL/CNAME 记录

- 原语：用 NULL（type 10）或长 CNAME 承载，避开 TXT 白名单。
- 前置：递归不限制未知类型。
- 矛盾点：NULL 记录在正常流量中几乎不出现。
- 检测补洞：对 `dns.qry.type` 做稀有类型告警。

### 变体 5 多级 label 分段

- 原语：把数据切到多个 label，拼起来才是完整块。
- 前置：名称总长不超过 255。
- 矛盾点：label 数固定（如恒为 4 段）、每段长度接近。
- 检测补洞：统计每条查询的 label 数与长度方差。

### 变体 6 DoH POST 体内藏数据

- 原语：把查询塞进 DoH 的 POST body，网络侧只见 TLS。
- 前置：客户端可直连解析器 443。
- 矛盾点：与解析器之间的流量持续且体积与业务不符；`tls` 侧只有 SNI。
- 检测补洞：端点侧查进程与 DoH 配置；网络侧按「目标 IP + 高频短连接」筛选。

### 变体 7 HTTP Cookie / 自定义头

- 原语：每个请求带一段 base64，服务端回包在响应头里回传。
- 前置：代理不裁剪头部，WAF 不拦。
- 矛盾点：Cookie 长度稳定、字符集接近 base64；头部顺序固定。
- 检测补洞：导出 `http.cookie` 与 `http.request.line`，按长度与熵排序。

### 变体 8 HTTP/2 HPACK 索引

- 原语：用「选哪个动态表索引」编码，负载本身是合法头部。
- 前置：双方共享 HPACK 动态表状态。
- 矛盾点：头部字段值正常但索引序列异常；需解码 HPACK 才可见。
- 检测补洞：用支持 HPACK 的解析器导出索引序列，做序列熵分析——未验证在大流量下的稳定性。

### 变体 9 包长 + 时序混合

- 原语：包长表示高位、间隔表示低位，单看任一项都不明显。
- 前置：链路稳定，抖动可控。
- 矛盾点：长度集合小且间隔呈量化分布；两者联合熵高。
- 检测补洞：对 (长度, 间隔) 做二维直方图，找规则网格。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `tshark` | 字段抽取 | `-T fields -e` 组合；`-o ip.defragment:TRUE` 先重组 |
| `tcpdump` | 现场抓包 | `-s 0` 抓全包，否则载荷被截断 |
| Zeek | 连接与 DNS 日志 | `dns.log` 的 `query`/`qtype_name`/`rcode_name` 可直接统计 |
| `scapy` | 构造与解析 | 适合写自定义解码器，注意它是库不是命令行 |
| CyberChef | 交互式解码 | 支持 base32/base64/异或链，适合快速试错 |
| `binwalk` | 载荷识别 | 对解出的 blob 判类型（zip/png/elf） |
| `foremost` | 文件 carving | 仅在确认有内嵌文件时使用 |
| dnscat2 | 隧道实现（对照） | 看它的分帧与序号字段，便于反推格式 |
| iodine | DNS 隧道（对照） | 用 TUN 封装 IP，包长与频率特征明显 |
| `nfdump` | flow 侧对照 | 只能看字节数与包数，用于量级校验 |
| `suricata` | 规则侧验证 | `dns_query` 关键字可写长域名告警 |

只读脚本：从标准输入读文本（域名或 hex 载荷），计算每行熵并标记可疑项，不写文件。

```python
#!/usr/bin/env python3
# 只读：对 stdin 的每行文本计算香农熵，标出高熵行；不修改任何文件
import math
import sys
from collections import Counter

def entropy(s: str) -> float:
    if not s:
        return 0.0
    cnt = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

def main() -> None:
    rows = [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
    if not rows:
        print("stdin 为空：先 tshark -T fields -e dns.qry.name 导出", file=sys.stderr)
        return
    scored = [(entropy(r), len(r), r) for r in rows]
    base = sum(s for s, _, _ in scored) / len(scored)
    print("样本", len(scored), "平均熵 %.3f" % base)
    hot = [x for x in scored if x[0] > base + 0.5 or x[1] >= 50]
    print("可疑行", len(hot))
    for e, n, r in sorted(hot, reverse=True)[:10]:
        print("  熵 %.3f 长度 %3d  %s" % (e, n, r[:80]))
    if len(hot) > len(scored) * 0.5:
        print("提示：过半样本可疑，基线可能整体异常，改与同类正常流量对比")

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 直接用绝对熵阈值 | CDN 随机串被误报 | 用同数据集基线，或先剔除已知 CDN 父域 |
| 把 label 顺序拼反 | 解出内容错位、魔数不对 | 试正序/倒序两种拼接，看哪种出现 `PK`/`\x1f\x8b` |
| 忽略 EDNS0 缓冲 | 响应被截断，误判为丢包 | 看 `dns.opt.udp_size` 与实际响应长度 |
| 用 `data.data` 取 ICMP 载荷 | 字段为空 | 改用 `-x` 取 hex，按 IP 头长度切偏移 |
| 把 DoH 当普通 HTTP | `http` 解析器无输出 | 确认是否 443/TLS；转端点或解析器侧 |
| 忘记 IP 分片重组 | 载荷缺段、CRC 失败 | `-o ip.defragment:TRUE` 后重抽 |
| 把心跳当业务流量 | 固定间隔小包被忽略 | 统计长时间静默后的首个包间隔 |

## 进阶方向

1. 对 (包长, 间隔) 做二维聚类，自动区分「长度信道」「时序信道」「混合信道」——未验证在小样本上的召回率。
2. 用 HPACK 索引序列做信道检测，需要能导出索引的解析器；目前公开工具支持有限，属未验证方向。
3. 把 DNS 递归日志与端点 DNS 缓存对齐，定位 DoH 之后的真实查询——依赖端点可见性。
4. 对 ICMP type 13/14 这类冷门类型建立基线，减少规则漏报。
5. 用流量重构（包长序列 → 字符序列）反推自定义编码表，适合只给样本不给工具的题。

## 参考来源

- [RFC 792: Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792.html) （访问于 2026-12-14）
- [RFC 1035: Domain Names - Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035.html) （访问于 2026-12-14）
- [RFC 8484: DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484.html) （访问于 2026-12-14）
- [RFC 9113: HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) （访问于 2026-12-14）
- [RFC 8200: Internet Protocol, Version 6 (IPv6) Specification](https://www.rfc-editor.org/rfc/rfc8200.html) （访问于 2026-12-14）
- [dnscat2：DNS 隧道实现与协议分帧参考](https://github.com/iagox86/dnscat2) （访问于 2026-12-14）
- [iodine：DNS 隧道实现](https://github.com/yarrick/iodine) （访问于 2026-12-14）
- [Zeek 文档：协议日志与脚本框架](https://docs.zeek.org/) （访问于 2026-12-14）
