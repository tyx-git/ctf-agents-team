---
title: CTF Web - SSE/长轮询节律伪装
categories: ["web"]
topics: ["SSE", "长轮询", "beacon 信道", "节律伪装", "连接侧检测"]
signals: ["Content-Type 为 text/event-stream 但响应体只有 data 行与注释行", "retry 字段恒定且与站点其他 SSE 端点不同", "事件 id 严格单调递增且步长固定", "单连接持续超过 300 秒而服务端 CPU 曲线平坦", "同一账号并发连接数恰好等于浏览器单域上限 6", "长轮询请求在整 30 秒返回 204 或空体且间隔恒定", "代理配置出现临时的 X-Accel-Buffering: no 或 proxy_buffering off", "EventSource 请求每次都缺少 Last-Event-ID"]
load_when: "当需要建立服务端持续推送的低频信道，或需要判断 text/event-stream 与长轮询流量是否为 beacon 伪装时加载。"
---

# CTF Web - SSE/长轮询节律伪装

> **适用版本**：SSE 以 WHATWG HTML 现行标准为准（EventSource），长轮询依赖 HTTP/1.1 或 HTTP/2 的流式响应；代理行为以 Nginx/Envoy 具体版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：EventSource 事件格式伪装、长轮询 hold 节律、代理缓冲与压缩的破坏面、连接时长与事件 id 的检测。
> **参考**：WHATWG HTML Server-sent events、RFC 9112、RFC 9110、MDN EventSource、Nginx proxy 模块文档。
> **边界**：与 `knowledge/web-webshell-traffic.md` 的分工：该文讲请求-响应式的 webshell 流量家族，本文讲 SSE/长轮询这种「服务端持续推送」信道的节律伪装与连接侧证据。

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

1. **只有 data 没有 event**：响应 `Content-Type: text/event-stream`，但整段流里只有 `data:` 行和以 `:` 开头的注释保活行，没有 `event:` 命名事件。正常业务 SSE 通常用命名事件区分消息类型，纯 data 流更像单向 beacon。
2. **retry 值异常**：`retry:` 字段固定为 3000/5000/10000 等整数值，且与站点其他 SSE 端点不一致。`retry` 是客户端重连间隔，正常实现通常用默认值或按网络状况调整。
3. **事件 id 规整**：`id:` 严格单调递增，步长固定为 1，且不与任何业务主键对应。正常事件 id 往往是数据库自增 ID、UUID 或时间戳，步长不会如此均匀。
4. **连接时长与 CPU 背离**：单连接持续 5 分钟以上，但服务端 CPU、内存曲线完全平坦。说明服务端在 hold 或定时发保活注释，而非持续计算。
5. **并发数贴上限**：同一账号/同一 IP 的 SSE 并发连接数恰好是 6（HTTP/1.1 浏览器单域连接上限），多一个都没有。这是「每个标签页一条 EventSource」的典型形态。
6. **长轮询整秒返回**：请求在 29.9–30.1 秒返回 204 或空体，间隔高度规整。正常长轮询的返回由消息到达触发，时长分布应接近指数分布，而不是尖峰。
7. **代理配置临时变更**：Nginx 配置或响应头出现 `X-Accel-Buffering: no`、`proxy_buffering off`、`proxy_cache off`，且变更时间与可疑流量出现时间接近。SSE 必须关缓冲，这一步往往会留下配置 diff。
8. **缺少 Last-Event-ID**：EventSource 断线重连时会自动带 `Last-Event-ID`，正常客户端几乎必然出现；如果所有重连请求都不带，说明客户端是手写 HTTP 流或刻意关闭了续传。
9. **响应字节速率恒定**：每秒字节数长期稳定在几十字节（仅注释保活），没有业务消息的突发。正常推送流应有明显的消息到达突发。
10. **访问日志矛盾**：access log 中该请求的 `body_bytes_sent` 很小，但 `request_time` 很长；普通业务请求很少同时满足这两个条件。

## 核心知识点

### EventSource 协议要素与可伪装点

SSE 的线格式非常简单，由若干行组成，空行分隔事件：

```text
: keep-alive
retry: 5000
id: 42
event: message
data: {"type":"sync","v":1}
data: 第二行 data 会拼接到同一事件
```

可伪装点：

- **注释行**：以 `:` 开头，客户端忽略，可用于保活。保活内容可以伪装成业务注释（` : ping`、`: heartbeat`）。
- **retry**：重连间隔，毫秒。设成与站点其他 SSE 一致的值最自然。
- **id**：事件 ID，客户端重连时通过 `Last-Event-ID` 回传。可以用业务主键格式（如 `evt_20261214_001`）而不是纯数字。
- **event**：事件类型。声明业务已有的事件名（`message`、`update`、`notification`）比自造名字更隐蔽。
- **data**：载荷，可多行。密文放这里时要注意 SSE 按行解析，Base64 不能含换行。

服务端只需保持连接、按 `\n\n` 分隔事件、定期写注释即可。真正的难点不在协议，而在代理层是否让你保持长连接。

### 长轮询的 hold、超时与幂等

长轮询的模型是「客户端发请求 → 服务端 hold 住 → 有消息或超时后返回」。关键参数：

| 参数 | 典型值 | 作用 | 检测含义 |
| --- | --- | --- | --- |
| hold 时长 | 20–30s | 避免代理超时，平衡实时性 | 整秒返回是强特征 |
| 返回码 | 200 + 消息 / 204 无消息 | 区分有无数据 | 恒定 204 说明纯保活 |
| 重试间隔 | 0–1s | 客户端立即再请求 | 间隔过短会被限流 |
| 幂等键 | 请求 ID / 游标 | 防止重复消费 | 缺失会导致消息重复 |

长轮询与 SSE 的本质差异：长轮询是「短连接反复建」，SSE 是「长连接持续推」。前者在访问日志里留下大量同 URL 请求，后者只留一条但时长很长。检测侧要分别建模。

### 代理缓冲、压缩与 HTTP/2 的破坏面

SSE 最常见的失败不是协议错，而是中间层把流缓冲了：

- **Nginx `proxy_buffering on`（默认）**：响应先写入缓冲区，攒够 `proxy_buffer_size` 才发给客户端，SSE 变成「卡住不动」。需要 `proxy_buffering off` 或 `X-Accel-Buffering: no`。
- **gzip 压缩**：`gzip on` 会对 `text/event-stream` 生效（取决于 `gzip_types`），压缩器需要攒数据，进一步延迟。通常要 `gzip off` 或从 `gzip_types` 移除。
- **HTTP/2**：多路复用本身不破坏流式，但部分代理的流控窗口小，长流会被窗口阻塞；`proxy_buffering` 在 HTTP/2 下依然生效。
- **CDN**：多数 CDN 对 `text/event-stream` 有特殊处理（不缓存、保持连接），但边缘节点空闲超时可能 60–120s，需要心跳。
- **负载均衡**：长连接会粘在某个后端，滚动发布时被切断；需要客户端自动重连。

CTF 题里如果 SSE 请求「一直转圈不返回」，先查这三项，而不是怀疑代码。

### 心跳、重连与事件 id 语义

心跳频率要小于最严格的空闲超时。常见链路：

1. 浏览器 → CDN：CDN 空闲超时通常 60–120s，心跳 15–30s。
2. CDN → 负载均衡：类似。
3. 负载均衡 → 应用：Nginx `proxy_read_timeout` 默认 60s，心跳必须小于它。

事件 id 的语义要自洽：如果 id 是「消息序号」，断线重连后服务端应从 `Last-Event-ID + 1` 继续推；如果 id 是「时间戳」，格式要与业务时间字段一致。很多实现只递增 id 但不做续传，检测方一看 `Last-Event-ID` 被忽略就能判定是伪 SSE。

### 检测：连接时长、事件 id 与字节速率

三个维度的组合最有辨识度：

- **连接时长分布**：正常 SSE 与页面会话同寿命（分钟级，随页面关闭而断）；C2 信道倾向于 24×7 常驻，且会在断线后秒级重连。
- **事件 id 连续性**：跨连接的 id 是否连续。正常服务端按业务事件递增；伪通道如果每次重连重置 id，连续性会断。
- **字节速率**：正常推送有消息突发，伪通道的速率曲线接近常数（只有保活注释）。

把这三条做成同一张时间轴，几乎不需要内容解密就能区分。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| EventSource / SSE | WHATWG 现行标准，浏览器普遍支持 | 服务端流式输出、代理不缓冲 | 可用 |
| 注释行保活 | 协议原生 | 无 | 可用 |
| `retry` / `Last-Event-ID` 伪装 | 协议原生 | 客户端按规范实现 | 可用 |
| 长轮询 hold 30s | 通用 | 代理超时 > 30s | 可用 |
| fetch + ReadableStream 流式读取 | Fetch 标准，现代浏览器 | 需 `response.body` 可读 | 可用 |
| HTTP/2 Server Push | RFC 7540（2015） | 浏览器支持 | 已失效，Chrome 106 起移除 |
| multipart/x-mixed-replace 流 | 通用（旧式） | 浏览器/客户端支持 | 条件可用，兼容性差 |
| CDN 边缘长连接 | 各厂商版本差异大 | 空闲超时与套餐相关 | 条件可用，以版本窗口为准 |

## 攻击链与解题流程

### Step 1：确认服务端流式输出能力

**目的**：判断目标是否支持 SSE/流式响应，以及中间层是否会缓冲。

**命令**：

```bash
# -N 关闭 curl 缓冲；观察首字节时间与后续行到达间隔
curl -N -sS https://target.example/api/events \
  -H 'Accept: text/event-stream' \
  -H 'Cookie: session=<placeholder>' \
  --max-time 30 -w '\n---\nfirst_byte=%{time_starttransfer} total=%{time_total}\n'
```

```bash
# 检查响应头是否带缓冲/压缩指示
curl -sSI https://target.example/api/events \
  -H 'Accept: text/event-stream' | tr -d '\r' | \
  grep -Ei 'content-type|cache-control|x-accel-buffering|content-encoding|transfer-encoding'
```

**失败分支**：首字节在 30s 后才到 → 代理缓冲，尝试加 `X-Accel-Buffering: no` 请求头（部分 Nginx 认）或换端点；响应被 gzip → `Accept-Encoding: identity`；返回 405 → 换 GET 或检查方法白名单。

### Step 2：构造事件格式与 id 语义

**目的**：让事件流在语法与语义上都像站点真实推送。

**命令**：

```python
# 仅演示事件序列化；不含任何业务数据
def sse_event(evt_id: str, event: str, payload: str, retry_ms: int = 5000) -> str:
    lines = [f"id: {evt_id}", f"event: {event}", f"retry: {retry_ms}"]
    for line in payload.splitlines() or [""]:
        lines.append(f"data: {line}")
    return "\n".join(lines) + "\n\n"

print(sse_event("evt_20261214_0001", "message", '{"type":"sync","v":1}'))
```

**失败分支**：事件名不被客户端识别 → 改用 `message` 默认事件；id 含非法字符 → 只用可见 ASCII，避免冒号与换行；`retry` 被代理剥离 → 放到首个事件里而非响应头。

**残留证据/检测点**：`id` 步长固定为 1 且与业务主键无关；`retry` 值与站点其他 SSE 端点不一致；事件载荷长度恒定。

### Step 3：服务端 hold 与保活实现

**目的**：维持连接不被超时切断，同时控制 hold 时长贴近业务。

**命令**：

```python
# 仅演示 SSE 保活骨架（asyncio），不含业务逻辑
import asyncio

async def stream(writer, queue: asyncio.Queue, keepalive: float = 20.0):
    try:
        while True:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=keepalive)
                writer.write(f"id: {item['id']}\nevent: message\ndata: {item['data']}\n\n".encode())
            except asyncio.TimeoutError:
                writer.write(b": keep-alive\n\n")  # 注释行保活
            await writer.drain()
    except (ConnectionResetError, asyncio.CancelledError):
        pass
```

**失败分支**：连接在 60s 被断 → 心跳降到 20s 并确认 `proxy_read_timeout`；CPU 因空转升高 → 用队列阻塞而不是轮询；多进程部署下队列不共享 → 换 Redis Pub/Sub 或粘性会话。

**残留证据/检测点**：保活注释的间隔方差接近零；服务端日志中该连接无对应业务查询；`Last-Event-ID` 从未被读取。

### Step 4：客户端消费与断线续传

**目的**：验证客户端能正确处理事件、自动重连，并让重连行为贴近浏览器。

**命令**：

```javascript
// 浏览器端 EventSource：仅演示消费与重连，不含外传逻辑
const es = new EventSource("/api/events", { withCredentials: true });
es.onmessage = (e) => {
  const msg = JSON.parse(e.data);
  console.log("event", e.lastEventId, msg.type);
};
es.onerror = () => {
  // 浏览器会自动按 retry 重连；此处只记录状态
  console.warn("reconnecting, readyState=", es.readyState);
};
```

**失败分支**：浏览器因 CORS 拒绝 → 同源部署或补 `Access-Control-Allow-Origin` 与 credentials；`onerror` 后不重连 → 检查服务端是否返回 204（EventSource 收到 204 会停止重连）；断线后事件重复 → 用 `Last-Event-ID` 做去重。

**残留证据/检测点**：重连请求缺少 `Last-Event-ID`；重连间隔固定为 retry 值且无抖动；同一页面会话内 EventSource 数量异常。

### Step 5：代理层验证与日志取证

**目的**：确认端到端不缓冲、不被压缩，并核对连接侧日志是否自洽。

**命令**：

```bash
# 查看 Nginx 实际生效的缓冲与超时配置
nginx -T 2>/dev/null | grep -nE 'proxy_buffering|proxy_read_timeout|gzip_types|X-Accel-Buffering'
```

```bash
# 从访问日志找「长 request_time + 小 body_bytes_sent」的请求
awk '{ if ($10+0 > 60 && $11+0 < 200) print $7, $10, $11, $1 }' /var/log/nginx/access.log | head -30
```

**失败分支**：`nginx -T` 无输出 → 容器内可能无权限，改读 `/etc/nginx/conf.d/*.conf`；日志字段顺序不同 → 先 `head -1` 确认 `$request_time`/`$body_bytes_sent` 的位置；CDN 侧日志缺失 → 用响应头 `cf-ray`/`x-cache` 判断是否经过边缘。

## 常见变体与绕过

1. **纯 SSE 长连接**：一条 `text/event-stream` 连接常驻，事件按需推送。优点是实现简单、代理兼容好；缺点是连接时长本身是检测点。
2. **fetch + ReadableStream**：不用 EventSource，改用 `fetch` 读取 `response.body` 流并自行解析。好处是可自定义请求头、可 POST；坏处是没有自动重连，需要自己实现。
3. **长轮询**：每次 hold 20–30s 后返回，客户端立即再请求。优点是兼容任何 HTTP 基础设施；缺点是请求量大，访问日志里同 URL 高频出现。
4. **multipart/x-mixed-replace**：老式流式响应，浏览器用 `<img>` 或 XHR 消费。现代浏览器支持差，但绕过只认 `text/event-stream` 的规则。
5. **chunked + 注释保活**：不用 SSE，直接 `Transfer-Encoding: chunked` 持续写小 chunk，内容为注释或空行。检测方若只匹配 `text/event-stream` 会漏。
6. **事件 id 业务化**：把 id 换成订单号/时间戳格式（`ORD-20261214-0001`），并在重连时正确回传 `Last-Event-ID`。这层伪装能骗过「id 是否连续」的规则。
7. **retry 自适应**：根据网络错误率动态调整 retry，模拟真实客户端的退避行为，而不是恒定 5s。
8. **双通道**：SSE 只做下行推送，上行用普通 POST。这样 SSE 流量更纯粹（只有 data），POST 混在业务请求里。
9. **sendBeacon 单向外带**：用 `navigator.sendBeacon` 或图片像素发送短数据，不需要保持连接；容量小，适合低频心跳而非交互。
10. **HTTP/2 Server Push 回退**：Push 已在主流浏览器移除，不能再作为通道；若见到仍声称用 Push 的方案，按已失效处理。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| curl | 流式响应观察 | `-N` 关闭缓冲，`-w` 看首字节时间 |
| httpie | 可读的流式请求 | `http --stream GET URL` |
| mitmproxy | 流式响应改写 | 注意 `stream_large_bodies` 设置 |
| Chrome DevTools | EventStream 面板 | Network → 选中请求 → EventStream |
| Nginx | 缓冲与超时配置 | `proxy_buffering off; proxy_read_timeout 3600s;` |
| ss | 查看长连接 | `ss -tn state established` |
| tcpdump | 抓取 chunk 到达节律 | `-s 0 -w sse.pcap tcp port 443` |
| tshark | chunk 时间线 | `-Y 'http' -T fields -e frame.time_relative` |
| Python sseclient | SSE 客户端测试 | `sseclient.SSEClient(url)` |
| Postman | 手动流式调试 | 关闭「自动跟随重定向」 |
| k6 | 并发长连接压测 | `--vus 6 --duration 5m` |
| Loki/Grafana | 连接时长与速率面板 | LogQL 按 path 聚合 |

只读检测脚本（从 Nginx access log 提取长连接与事件 id 连续性）：

```python
#!/usr/bin/env python3
# 只读分析：找长 request_time + 小响应体的请求，并统计同 URL 间隔
import re, statistics, sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

LOG = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<m>\S+) (?P<path>\S+)[^"]*" '
    r'(?P<code>\d{3}) (?P<bytes>\S+) "[^"]*" "[^"]*" (?P<rt>[\d.]+)'
)

def main(path):
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        m = LOG.search(line)
        if not m:
            continue
        rt, nbytes = float(m.group("rt")), int(m.group("bytes") or 0)
        if rt > 60 and nbytes < 512:
            rows.append((m.group("path"), rt, nbytes, m.group("code")))
    print(f"long-small requests: {len(rows)}")
    for r in rows[:20]:
        print(r)
    per_path = defaultdict(list)
    for p, rt, _, _ in rows:
        per_path[p].append(rt)
    for p, v in per_path.items():
        if len(v) >= 5:
            print(f"{p}: n={len(v)} median={statistics.median(v):.1f}s stdev={statistics.pstdev(v):.2f}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "access.log")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 修正 |
| --- | --- | --- | --- |
| 忘记关代理缓冲 | 客户端长时间收不到数据 | `curl -N` 看首字节时间 | `proxy_buffering off` 或 `X-Accel-Buffering: no` |
| 心跳大于空闲超时 | 连接每 60s 断一次 | 对照 `proxy_read_timeout` 与心跳间隔 | 心跳设为超时的 1/3–1/2 |
| 事件 id 每次重置 | 重连后重复消费 | 抓包看 `Last-Event-ID` 与服务端日志 | 服务端持久化游标 |
| retry 值被忽略 | 重连间隔与设置不符 | DevTools 看重连时间 | 确认事件格式与浏览器实现 |
| 返回 204 后不重连 | EventSource 停止 | 检查响应码 | 改为 200 + 注释行 |
| gzip 压缩流 | 数据延迟、分块异常 | 响应头 `Content-Encoding` | 对 `text/event-stream` 关闭 gzip |
| 多进程队列不共享 | 消息丢失或串会话 | 查看进程模型与队列实现 | Redis Pub/Sub 或粘性会话 |
| 忽略 CORS credentials | 浏览器拒收事件 | Console 的 CORS 报错 | 同源部署或正确配置 ACAO/ACAC |

## 进阶方向

1. **事件流内容塑形**：按真实业务消息大小分布填充 data 行，让字节速率曲线与业务重合；这是对抗「恒定速率」检测的关键。
2. **多路复用与连接池**：用 HTTP/2 单连接承载多个逻辑流，降低并发连接数；需代理支持流式多路复用且不缓冲。
3. **断线续传的语义一致性**：把 `Last-Event-ID` 与业务游标打通，让重连看起来像正常消息补偿，而不是新会话。
4. **边缘计算承载**：把 SSE 端点放到边缘函数（Cloudflare Workers 等），缩短首字节时间并混入平台流量；平台侧日志归属是新的取证点。
5. **与长轮询的自动切换**：根据代理行为自动在 SSE 与长轮询之间切换，保持任务连续性；工程复杂度主要在状态机与去重。

## 参考来源

- [WHATWG HTML: Server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html)（访问于 2026-12-14）
- [MDN: Using server-sent events](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events)（访问于 2026-12-14）
- [MDN: EventSource](https://developer.mozilla.org/en-US/docs/Web/API/EventSource)（访问于 2026-12-14）
- [RFC 9112: HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html)（访问于 2026-12-14）
- [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
- [Nginx: ngx_http_proxy_module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)（访问于 2026-12-14）
- [Fetch Standard](https://fetch.spec.whatwg.org/)（访问于 2026-12-14）
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)（访问于 2026-12-14）
