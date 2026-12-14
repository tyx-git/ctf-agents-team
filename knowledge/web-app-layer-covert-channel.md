---
title: CTF Web - 应用层隐蔽信道
categories: ["web"]
topics: ["隐蔽信道", "HTTP 头序", "HTTP/2 优先级", "TCP 时间戳", "统计检测"]
signals: ["HTTP/1.1 头顺序在请求间稳定但与浏览器指纹模板不符", "同名请求头重复次数超过正常客户端", "同一会话内头名大小写反复漂移（X-Request-Id 与 x-request-id 混用）", "HTTP/2 请求的 priority/weight 组合偏离默认分布", "TCP TSval 增量不随时钟单调、呈编码节律", "Cookie 值长度恒定但字符熵明显偏高", "请求间隔与某个头字段取值存在相关性", "中间代理归一化头序后，后端应用仍看到原始顺序"]
load_when: "当需要在不新增协议的前提下用合法字段携带比特，或需要判断头序、重复头、优先级、TSval 是否被用作隐蔽信道时加载。"
---

# CTF Web - 应用层隐蔽信道

> **适用版本**：HTTP/1.1 见 RFC 9112，HTTP/2 见 RFC 9113，优先级见 RFC 9218，TCP 时间戳见 RFC 7323；中间件归一化行为以具体版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：头序/大小写/重复头编码、HTTP/2 优先级与 HPACK、TCP TSval 编码、容量与纠错、多采集点统计检测。
> **参考**：RFC 9110、RFC 9113、RFC 9218、RFC 7323、RFC 7541、OWASP WSTG。
> **边界**：与 `knowledge/web-http2-stream-layer.md` 的分工：该文讲 HTTP/2 协议层的并发与帧序攻击面，本文讲把数据编码进合法字段（头序、优先级、TSval）的隐蔽信道与统计检测。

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

1. **头序模板不符**：HTTP/1.1 请求头的顺序在同一客户端上稳定，但与已知浏览器指纹库（如 Chrome/Firefox 的固定顺序）不一致。头序是 TLS/JA3 之外另一条客户端指纹，脚本客户端的顺序往往「过于整齐」或「完全随机」。
2. **重复头计数**：同一请求里 `X-Forwarded-For`、`Cookie`、`X-Request-Id` 等头出现多次。正常客户端很少重复发同名头；重复头是天然的比特载体（出现/不出现、出现次数）。
3. **头名大小写漂移**：HTTP/1.1 头名大小写不敏感，但真实客户端通常保持固定风格。同一会话内 `X-Request-Id` 与 `x-request-id` 交替出现，说明有程序在按位控制大小写。
4. **HTTP/2 优先级异常**：请求携带非默认的 `priority` 参数（weight 1–256、depends_on、exclusive），且组合分布与浏览器默认（通常全默认或按资源类型固定）不符。RFC 9218 的可扩展优先级把 `priority` 头变成显式字段，也是载体。
5. **TSval 节律异常**：TCP 时间戳选项的 TSval 应随时钟单调递增（通常 1ms 或 10ms 粒度）。抓包看到 TSval 增量呈固定模式（如 1,2,4,8 或与请求序号相关），说明被用于编码。
6. **Cookie 长度恒定**：Cookie 值长度长期不变但内容每次不同，且字符集覆盖全 Base64 字母表。正常会话 cookie 通常由服务端随机生成、长度固定但熵也高，需要结合「是否被业务读取」判断。
7. **请求间隔与字段相关**：把请求间隔与某个头字段的取值做相关性分析，若间隔随字段值变化（例如字段末位为 1 时间隔加倍），说明时序也在承载信息。
8. **采集点不一致**：前端代理/WAF 归一化后的头序与后端应用读到的原始头序不同。这种「同一请求两种视图」是头序信道存在的前提，也是检测的突破口——在后端埋点记录原始顺序即可发现。
9. **HPACK 动态表异常**：HTTP/2 的 HPACK 动态表索引使用模式异常（大量自定义头被反复索引/驱逐），可能被用作跨请求的隐蔽状态通道。
10. **TLS 记录长度规律**：应用层数据被填充到固定 TLS 记录长度，或记录长度与请求内容存在固定映射，属于更底层的隐信道，需要 pcap 才能看到。

## 核心知识点

### 可编码载体清单

| 载体 | 协议层 | 单次容量 | 鲁棒性 | 检测难度 |
| --- | --- | --- | --- | --- |
| 头顺序 | HTTP/1.1 | log2(n!) 比特 | 中（代理可能重排） | 低（对比指纹库） |
| 头名大小写 | HTTP/1.1 | 1 比特/头 | 低（HTTP/2 强制小写） | 低 |
| 重复头 | HTTP/1.1 | 每次 1–2 比特 | 中（代理可能合并） | 低 |
| 头值空白/引号 | HTTP/1.1 | 少量 | 低（解析器可能裁剪） | 中 |
| HTTP/2 priority | HTTP/2 | 每流 8+ 比特 | 高（端到端保留） | 中（需解码帧） |
| HPACK 索引模式 | HTTP/2 | 每请求数比特 | 中（依赖连接状态） | 高 |
| TCP TSval | TCP | 每包 32 比特 | 高（端到端通常保留） | 高（需 pcap） |
| 请求间隔 | 时序 | 每请求数比特 | 低（受网络抖动影响） | 高（统计） |
| URI 路径分段 | HTTP | 每段数比特 | 高 | 中（日志可见） |

选择载体的原则：**容量 × 鲁棒性 ÷ 可见性**。头序容量小但极易实现；TSval 容量大但需要原始套接字或内核支持；HTTP/2 优先级介于两者之间，且多数日志不记录。

### HTTP/1.1 头序、重复头与空白

HTTP/1.1 不要求头顺序，代理和服务器通常按收到顺序解析，但很多中间件会重排（例如按字母序、按白名单优先级）。头序编码的可行性取决于「端到端是否保留原始顺序」：

- **保留**：Nginx 默认按配置的 `underscores_in_headers` 与内部结构处理，转发时顺序可能变化；Envoy 默认保留；直接连 Tomcat/Jetty 通常保留。
- **重排**：部分 CDN、WAF、HTTP 客户端库会归一化。归一化后头序信道失效，但「重复头被合并」也会破坏重复头信道。

实现上，头序编码把「n 个头的排列」映射到整数：`rank = permutation_index(headers)`，每次请求发送一个 rank，接收端按同一套头名列表解码。容量是 `log2(n!)`，n=8 时约 15 比特，n=12 时约 29 比特。缺点是头序必须与真实客户端模板「大致像」，否则一眼假。

重复头编码更简单：`X-Cache: hit` 出现 1 次表示 0，出现 2 次表示 1；或 `Cookie` 分片数量表示数值。缺点是很多代理会合并重复头（用逗号连接），合并后信息丢失。

### HTTP/2 优先级与 HPACK 侧信道

HTTP/2 的优先级有两套：

- **RFC 7540 的优先级树**：`HEADERS` 帧带 `E`（exclusive）、`depends_on`、`weight`。这套机制在 RFC 9113 中被标记为 deprecated，Chrome 2020 年起不再发送优先级树，转而使用 RFC 9218 的 `priority` 头（`u=0-7` 紧急度、`i` 增量）。
- **RFC 9218 可扩展优先级**：`priority: u=3, i` 这样的头字段，值域有限但组合多，可作为低容量载体。

优先级作为载体的优势是「端到端保留」：中间代理通常不重写 priority 树，且大多数访问日志不记录它。检测需要解析 HTTP/2 帧或读取 `priority` 头，普通 WAF 看不到。

HPACK 动态表是另一条路：HPACK 用索引表示头字段，动态表在连接内共享。通过控制「哪些头被索引、索引顺序、何时驱逐」，可以在连接状态里编码信息。容量小、实现复杂，但极难被日志发现。

### TCP 时间戳与时钟偏斜

TCP 时间戳选项（RFC 7323）的 TSval 由发送方时钟生成，通常每毫秒递增。理论上接收方可以用 TSval 估算 RTT 和时钟偏斜。把它当载体的前提是：

- 发送方控制 TSval（原始套接字、eBPF、内核模块，或用户态 TCP 栈）；
- 接收方能读到 TSval（抓包或原始套接字）；
- 中间设备不重写 TSval（NAT 通常不改，部分防火墙会清零）。

编码方式：把数据映射到 TSval 的低位，或让 TSval 增量按比特模式变化。检测方式：抓包统计 TSval 差值分布，正常应集中在 1ms/10ms 的整数倍附近；若差值呈 2 的幂、斐波那契或与请求序号相关，即可疑。

CTF 中这条链路通常以「给了 pcap，要求提取隐藏数据」的形式出现：先看 `tcp.options.timestamp.tsval` 序列，再做差分和去噪。

### 容量、鲁棒性与纠错

隐蔽信道的工程问题不是「能不能编码」，而是「编码后还能不能解码」：

- **同步**：接收端要知道比特边界。头序信道按请求同步，TSval 按包同步，优先级按流同步。
- **纠错**：网络抖动、代理重排、丢包都会破坏比特。常用重复码（每比特发 3 次）、汉明码、CRC 校验。
- **速率**：容量越大的载体通常越底层、越难实现。头序每请求十几比特，TSval 每包 32 比特但需要内核权限。
- **可否认性**：信道内容应看起来像正常随机值。头序信道如果排列过于随机反而不像人，需要混入固定模板。

实战中通常「低容量 + 高冗余」：每个请求只带 1–2 比特，重复 3 次，接收端多数表决。这样即使 30% 的请求被代理重排，仍能恢复。

### 检测：多采集点对比与统计检验

单点日志很难发现隐信道，因为每个字段单看都合法。有效方法是多采集点对比：

1. **前端 vs 后端**：在 WAF/代理和后端应用分别记录头序、重复头、priority，比较两者差异。
2. **客户端指纹库**：把头序、头名大小写、默认头集合与已知浏览器模板比对，算相似度。
3. **时间序列检验**：对 TSval 差值、请求间隔做自相关和分布检验，找非随机模式。
4. **熵与压缩率**：对可疑字段做熵估计和压缩率测试（真随机不可压缩，编码数据可压缩）。
5. **跨会话一致性**：同一客户端在不同会话中使用同一编码表，字段分布会保持稳定；正常客户端不会。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| HTTP/1.1 头序编码 | HTTP/1.1 长期 | 端到端保留头序 | 条件可用，代理重排即失效 |
| 重复头编码 | HTTP/1.1 长期 | 代理不合并重复头 | 条件可用 |
| 头名大小写编码 | HTTP/1.0/1.1 | 仅 HTTP/1.1 | 条件可用，HTTP/2 强制小写后失效 |
| HTTP/2 优先级树 | RFC 7540（2015） | 客户端发送 PRIORITY | 已边缘化，RFC 9113 标记 deprecated |
| RFC 9218 priority 头 | RFC 9218（2022） | 客户端/服务端支持 | 条件可用，覆盖率有限 |
| HPACK 动态表侧信道 | RFC 7541（2014） | 连接内状态可控 | 条件可用，实现复杂 |
| TCP TSval 编码 | RFC 7323（2014 修订） | 发送方控制 TSval | 条件可用，需原始套接字/内核权限 |
| 时序编码 | 通用 | 低抖动网络 | 条件可用，易被噪声破坏 |
| ECH 隐藏 SNI | TLS 1.3 扩展 | 双方支持 | 条件可用，与本文载体叠加，以版本窗口为准 |

## 攻击链与解题流程

### Step 1：确定采集点与归一化行为

**目的**：找到「从客户端到服务端」哪些中间件会重排/合并头，确认信道是否可行。

**命令**：

```bash
# 用回显端点观察服务端实际收到的头顺序与重复头
curl -sS https://target.example/echo \
  -H 'X-A: 1' -H 'X-B: 2' -H 'X-C: 3' -H 'X-A: 4' \
  --trace-ascii /tmp/trace.txt >/dev/null
grep -n '^=> Send header' -A 20 /tmp/trace.txt
```

```bash
# 对比经过代理与直连源站的头序差异
curl -sS https://target.example/echo -H 'X-A: 1' -H 'X-B: 2' | jq '.headers'
curl -sS http://<origin-ip>/echo -H 'Host: target.example' -H 'X-A: 1' -H 'X-B: 2' | jq '.headers'
```

**失败分支**：回显端点不存在 → 用 `curl --trace-ascii` 看客户端发出的顺序，再用抓包看服务端收到；代理重排 → 换直连源站或改用 HTTP/2 priority/TSval；重复头被合并 → 放弃重复头载体。

### Step 2：选择载体与编码表

**目的**：根据容量需求和链路鲁棒性，选定 1–2 个载体并定义比特映射。

**命令**：

```python
# 仅演示头序编码表：把 3 个头的 6 种排列映射到 0-5
from itertools import permutations

HEADERS = ["X-Client", "X-Trace", "X-Biz"]
TABLE = {perm: i for i, perm in enumerate(permutations(HEADERS))}
REVERSE = {v: k for k, v in TABLE.items()}

def encode(value: int) -> list[str]:
    return list(REVERSE[value % len(TABLE)])

print(encode(4), "->", TABLE[tuple(encode(4))])
```

**失败分支**：头序被打乱 → 改用重复头或 H2 priority；排列数不够 → 增加头数量（容量按 log2(n!) 增长）；目标对未知头直接拒绝 → 只用业务已有头（`Accept`、`Accept-Language`、`X-Requested-With`）。

**残留证据/检测点**：请求头顺序与浏览器指纹库的相似度低于阈值；非标准头 `X-Client`/`X-Trace` 在业务前端代码中找不到引用。

### Step 3：构造编码器与解码器

**目的**：实现比特流到载体的映射，并加入同步与冗余。

**命令**：

```python
# 仅演示比特分帧：每字节加 3 位重复码 + 1 位奇偶校验
def bits_of(data: bytes) -> list[int]:
    return [(b >> i) & 1 for b in data for i in range(7, -1, -1)]

def with_redundancy(bits: list[int], repeat: int = 3) -> list[int]:
    out = []
    for b in bits:
        out.extend([b] * repeat)
    return out

def majority(chunk: list[int]) -> int:
    return 1 if sum(chunk) * 2 > len(chunk) else 0

stream = with_redundancy(bits_of(b"CTF"))
print("carrier bits:", len(stream), "payload bits:", len(bits_of(b"CTF")))
```

**失败分支**：冗余过高导致请求数暴涨 → 降到 2 次重复 + CRC；同步丢失 → 每帧加固定前导码（如 `10101010`）；解码误码率高 → 改用更强纠错或降低速率。

**残留证据/检测点**：同一字段值的熵随请求序号周期性变化；请求体/头部的压缩率异常偏高（编码数据可压缩，真随机不可压缩）。

### Step 4：传输与节律控制

**目的**：按可控速率发送编码后的请求，避免触发频率规则。

**命令**：

```python
# 仅演示发送节律：每请求间隔 2-6 秒随机，符合人工浏览节奏
import random, time

def pace(n: int):
    for i in range(n):
        time.sleep(random.uniform(2.0, 6.0))
        print("send", i)  # 占位，不含网络实现

pace(10)
```

**失败分支**：频率规则触发 → 拉长间隔并混入真实页面请求；网络抖动导致时序载体失真 → 放弃时序载体，改用头序/优先级；请求被缓存 → 加随机查询参数或 `Cache-Control: no-cache`。

### Step 5：多采集点验证与残留核查

**目的**：确认接收端能正确解码，并核对各采集点的字段是否一致。

**命令**：

```bash
# 抓包提取 TSval 序列，检查差分分布
tshark -r covert.pcap -Y 'tcp.options.timestamp' -T fields \
  -e frame.number -e tcp.stream -e tcp.options.timestamp.tsval \
  | awk -F'\t' 'NR>1 && $2==prev {d[$3-prevv]++} {prev=$2; prevv=$3} END {for (k in d) print k, d[k]}' | sort -n
```

```bash
# 从访问日志统计头序指纹（需日志记录 raw header order）
jq -r '.headers | keys_unsorted | join(",")' headers.jsonl | sort | uniq -c | sort -rn | head
```

**失败分支**：日志不记录头序 → 在后端加临时中间件打印原始顺序；pcap 无 TSval → 确认抓包点是否经过 NAT/防火墙清零；解码失败 → 回 Step 3 检查比特序与端序。

**残留证据/检测点**：同一客户端的头序排列分布熵远低于随机（正常客户端几乎是固定排列）；重复头计数呈二值化；TSval 差分出现非时钟节律的峰；HTTP/2 priority 字段在访问日志中缺失但帧里存在。

## 常见变体与绕过

1. **头序编码**：用 n 个头的排列承载 `log2(n!)` 比特。实现简单、无需特殊权限；缺点是任何头序归一化都会破坏它。
2. **重复头编码**：同名头出现次数表示数值，或「有/无」表示比特。缺点是代理合并重复头后信息丢失。
3. **头名大小写编码**：`X-Token` 与 `x-token` 表示 0/1。HTTP/1.1 合法，HTTP/2 强制小写后完全失效。
4. **空白与引号编码**：头值前后的空格数、引号有无、逗号后空格数表示比特。多数解析器会裁剪空白，鲁棒性差。
5. **Cookie 分片**：把数据拆到多个同名 Cookie 或 Cookie 的多个键值对，长度恒定、内容随机。服务端按顺序拼接。
6. **HTTP/2 优先级树**：用 `depends_on`/`weight`/`exclusive` 的组合编码。端到端保留好，但 RFC 9113 已弃用该机制，新客户端不再发送。
7. **RFC 9218 priority 头**：`priority: u=0-7, i` 的组合，值域小但可与请求类型绑定；检测需读头字段。
8. **HPACK 动态表索引**：通过控制头字段的索引/未索引编码与动态表驱逐顺序传递状态。容量极小、实现复杂，但日志完全看不到。
9. **TCP TSval 编码**：用时间戳低位或增量模式承载数据。容量大，但需要控制发送端 TCP 栈，普通应用层做不到。
10. **时序编码**：请求间隔的细微差异表示比特。实现零成本，但受网络抖动影响大，只适合低速率、高冗余场景。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| curl | 头序构造与 trace | `--trace-ascii` 记录发出的原始头序 |
| h2load | HTTP/2 并发与优先级测试 | `-n 100 -c 10 -m 10` |
| nghttp | HTTP/2 客户端 | `-H'priority: u=3'`、`-v` 看帧 |
| tshark | TSval 与帧解析 | `-Y 'tcp.options.timestamp' -e tcp.options.timestamp.tsval` |
| Wireshark | 图形化 TCP 选项分析 | 列 `tcp.options.timestamp.tsval` |
| Scapy | 构造原始包 | `IP()/TCP(options=[('Timestamp',(1,0))])` |
| mitmproxy | 头序观察与改写 | `--set upstream_cert=false` |
| Burp Suite | 手动头序调整 | Repeater 中拖动头顺序 |
| Python h2 | HTTP/2 帧级编程 | `H2Connection.send_headers(..., priority_exclusive=...)` |
| Nginx | 头转发行为验证 | `proxy_pass_request_headers on` |
| Zeek | conn/http 日志关联 | `conn.log` 的 `orig_bytes`/`resp_bytes` |
| RITA | 时序与信标分析 | 按目标聚合间隔分布 |

只读脚本（解析 `curl --trace-ascii` 输出，统计头序与重复头）：

```python
#!/usr/bin/env python3
# 只读分析：从 curl trace 中提取请求头顺序，统计重复头与顺序指纹
import re, sys
from collections import Counter
from pathlib import Path

HDR = re.compile(r'^([A-Za-z0-9-]+):\s*(.*)$')

def parse(path):
    orders, dup = [], Counter()
    current = []
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s.startswith("=> Send header"):
            if current:
                orders.append(tuple(current))
            current = []
            continue
        m = HDR.match(s)
        if m:
            current.append(m.group(1))
            dup[m.group(1).lower()] += 1
    if current:
        orders.append(tuple(current))
    return orders, dup

def main(path):
    orders, dup = parse(path)
    print("requests:", len(orders))
    for o in orders[:5]:
        print(" order:", o)
    print("repeated:", {k: v for k, v in dup.items() if v > len(orders)})
    print("distinct_orders:", len(set(orders)))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "trace.txt")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 修正 |
| --- | --- | --- | --- |
| 代理重排头序 | 解码全错 | 对比客户端 trace 与服务端回显 | 换直连或改用 H2 priority |
| 重复头被合并 | 计数恒为 1 | 抓包看服务端收到的头 | 改用头序或 Cookie 分片 |
| HTTP/2 大小写失效 | 大小写编码无效 | 确认协议版本 | HTTP/2 下放弃该载体 |
| TSval 被防火墙清零 | 差分恒为 0 | tshark 看 tsval 字段 | 换载体或换路径 |
| 时序抖动过大 | 误码率高 | 统计间隔方差 | 提高冗余、降低速率 |
| 头序过于随机 | 与浏览器指纹差异大 | 对比指纹库 | 混入固定模板头 |
| HPACK 实现错误 | 连接被重置 | 用 nghttp -v 看帧 | 遵循 RFC 7541 状态机 |
| 忽略日志留存 | 以为无记录 | 查代理/后端原始头日志 | 假设头序会被记录并评估暴露 |

## 进阶方向

1. **跨层叠加**：头序 + TSval + 时序三层同时编码，单层容量小但叠加后速率提升；检测方需要同时拿到应用层日志和 pcap 才能完整还原。
2. **自适应载体选择**：运行时探测代理是否重排头序/合并重复头，自动切换到可用载体；工程上需要一套能力探测与反馈闭环。
3. **纠错码优化**：用喷泉码（fountain code）替代固定重复码，在丢包/重排严重的链路上保持吞吐；代价是解码延迟。
4. **HPACK 状态机利用**：研究动态表驱逐策略与索引空间的编码潜力，构造日志不可见的连接内信道；实现难度高，公开研究少。
5. **检测侧建设**：把「头序指纹 + 重复头计数 + priority 分布 + TSval 差分」做成统一特征，按客户端基线做异常评分；这是目前最实用的防御方向。

## 参考来源

- [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
- [RFC 9113: HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)（访问于 2026-12-14）
- [RFC 9218: Extensible Prioritization Scheme for HTTP](https://www.rfc-editor.org/rfc/rfc9218.html)（访问于 2026-12-14）
- [RFC 7323: TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323.html)（访问于 2026-12-14）
- [RFC 7541: HPACK Header Compression](https://www.rfc-editor.org/rfc/rfc7541.html)（访问于 2026-12-14）
- [MDN: HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers)（访问于 2026-12-14）
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)（访问于 2026-12-14）
- [Wireshark User's Guide](https://www.wireshark.org/docs/)（访问于 2026-12-14）
