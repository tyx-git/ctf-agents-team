---
title: CTF Web - 慢速分块与 chunk 扩展
categories: ["web"]
topics: ["HTTP/1.1 chunked", "WAF 检查超时", "慢速投递", "chunk-ext", "流式解析"]
signals: ["单请求持续数十秒且请求体很小", "WAF 日志 body 为空但后端收到完整参数", "nginx error.log 出现 client_body_timeout", "pcap 中 chunk-size 长期为 1–16 字节", "chunk 扩展字段异常长或包含编码数据", "同一 TCP 连接上后续请求绕过 body 规则", "后端 worker 长时间占用且 Established 连接数上升", "WAF 报 inspection timeout 或 body too large 而源站返回 200"]
load_when: "遇到 WAF 对请求体检查超时、慢速分块、chunk 扩展字段或流式后端时读取"
---

# CTF Web - 慢速分块与 chunk 扩展
> **适用版本**：HTTP/1.1（RFC 9112）；nginx 1.20+、Apache httpd 2.4.x、HAProxy 2.x、ModSecurity 2.9/3.x；各厂商 WAF 的检查超时与缓冲上限以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：chunked 线格式、慢速投递命中的三类超时、chunk-ext 夹带、边收边执行的后端、检测与取证口径。
> **参考**：RFC 9112 §7.1、RFC 9110 §10.1、nginx `client_body_timeout` 文档、Apache `mod_reqtimeout` 文档、ModSecurity 参考手册（详见文末）。
> **边界**：与 `knowledge/web-http2-desync.md` 的分工：该文讲 H2→H1 降级、CL/TE 冲突与请求走私，本文只讲时间维度（慢速）与 chunk 扩展字段造成的检查窗口绕过，不重复走私矩阵。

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

先确认三个事实：请求是不是 chunked、慢在哪一段、谁在缓冲。下面每条都是「看到什么 → 指向什么」的可判定信号。

- 访问日志 `$request_time` 为 30–300 秒而 `$request_length` 只有几百字节 → 典型慢速分块或慢速头，不是大文件上传。
- WAF 审计日志 `request_body` 长度为 0、`body_truncated=1`，但源站应用日志里参数完整 → WAF 检查窗口被拖过，后端收全了 body。
- nginx `error.log` 出现 `client_body_timeout` 或返回 408，同时上游 `upstream_response_time` 很短 → 超时发生在客户端到前置层，需区分是攻击失败还是已放行。
- `pcap` 里同一 TCP 流的 chunk-size 长期是 `1`、`2`、`3` 字节，相邻 chunk 间隔 2–10 秒 → 人工节律，不是正常浏览器行为。
- chunk 扩展字段 `;ext=...` 长度超过 64 字节，或内容呈 base64/hex 特征 → 用 chunk-ext 夹带数据或做 WAF 解析器错位。
- WAF 日志出现 `request body inspection timeout`、`body too large`、`inspection skipped`，而同一请求在源站返回 200 → 检查被跳过而不是被拦截。
- 同一 keep-alive 连接上第一个请求正常、后续请求的 body 规则不生效 → 连接复用导致 WAF 只检首包或状态串线。
- 后端 PHP-FPM/Node/Go 进程 CPU 占用不高但 worker 被长期占用、`ss -tnp` 显示大量 ESTAB 连接停在 `CLOSE-WAIT` 之外 → 慢速读占用连接池。
- 响应头 `Transfer-Encoding: chunked` 与请求的 `Content-Length` 同时出现，且前置层与源站返回码不同 → 先按走私面排查，再回到慢速面。
- 攻击流量集中在同一 URL、同一参数名，chunk 大小呈固定序列（如 8/8/8/…）→ 脚本化慢速投递而非正常客户端。
- 同一请求在 WAF 与源站日志中的 body 长度、状态码不一致 → 检查窗口或缓冲层差异，这类矛盾应作为残留证据/检测点保留。

## 核心知识点

### chunked 的线上语法与三个可观测点

RFC 9112 §7.1 的线格式可以拆成四段：`chunk-size [ chunk-ext ] CRLF chunk-data CRLF`，最后一个 `0` 大小的 chunk 后跟可选的 `trailer-section`，再以 CRLF 结束。攻击面不在语义，而在「谁解析哪一段」。

- chunk-size 是十六进制且不带 `0x`，但部分实现接受前导 `0`、大小写混合、甚至 `+` 前缀；WAF 与后端对非法 size 的容忍度不同，容忍差异本身就是探测点。
- chunk-ext 从 `;` 开始到 CRLF 结束，语法是 `token [ "=" token ]`；绝大多数应用框架直接丢弃，但代理、WAF、日志组件可能保留原始行。
- trailer 段在 `0` chunk 之后，只有声明了 `Trailer` 且中间件允许时才可能被读取；多数 WAF 完全不解析 trailer。
- 观测点一：TCP 分段与到达时间；观测点二：WAF 审计日志里记录的 body 长度与原始字节；观测点三：后端读取 body 的起始与结束时间。
- 不要把 chunked 与 `Content-Length` 混为一谈：前者没有总长度，代理无法在不缓冲全部数据的前提下做完整 body 检查，这正是时间窗存在的根因。

### 慢速投递命中的三类超时

慢速不是「把请求发得很慢」这么笼统，而是分别命中三个不同层的计时器，任何一层先到期都会改变结果。

| 超时层 | 典型配置 | 计时语义 | 到期结果 |
| --- | --- | --- | --- |
| 前置 Web 服务器读 body | nginx `client_body_timeout`，默认 60s | 相邻两次读操作之间的空闲时间，不是请求总时长 | 408，连接关闭 |
| 前置 Web 服务器读 header | nginx `client_header_timeout`，默认 60s | 两次读 header 之间 | 408，连接关闭 |
| Apache 请求读取 | `mod_reqtimeout`，默认 header=20-40s、body=20s、MinRate=500 | 按速率下限动态放宽 | 408 或 400 |
| WAF 检查超时 | 各厂商不同，常见 1–10s 或按字节窗口 | 从收到首字节或 header 结束开始计时 | 跳过 body 检查、放行或直接 403 |
| 上游读超时 | nginx `proxy_read_timeout`、HAProxy `timeout server` | 与上游两次读之间 | 502/504 |

关键差别是「存储转发」与「流式检查」。存储转发型 WAF 必须收全 body 才能放行，慢速只会拖长自己的队列；流式型 WAF 常设检查窗口（前 N KB 或前 N 秒），窗口结束后剩余字节直接透传。攻击者要的是后者，或者前置层已缓冲、WAF 只看缓冲区截断部分而源站继续读原始流。

### chunk 扩展字段的夹带面

chunk-ext 是 HTTP/1.1 里少数「协议允许但业务不解释」的字段，适合做两件事：携带标记、制造解析器分歧。

- 语法上 `;name=value` 可以出现多次，value 允许 token 字符；base64 的 `=` 出现在 value 里通常可被接受，但部分严格解析器会拒绝第二个 `=`。
- WAF 若按「读一行 chunk-size 直到 CRLF」实现，会把整行（含扩展）计入检查；若只取第一个空格前的十六进制，则扩展内容对其不可见，但对后端日志可见。
- 代理重写 chunked 时通常会丢弃扩展字段；因此 chunk-ext 只在「前置层保留原始请求行」或「需要污染 WAF 日志/缓存键」时有意义。
- 用扩展字段携带数据不会进入应用参数，不能直接造成注入；它的价值是旁路信道、探测中间件实现、以及在 CTF 中证明「WAF 与后端看到了不同的字节」。
- 若响应侧也回显 chunk-ext 或 `Trailer`，说明链路中存在不剥离扩展的中间件，可作为进一步利用的判据。

### 边收边执行的后端形态

同样的慢速流，在缓冲型后端只是慢；在流式后端会变成「WAF 还没看完，应用已经执行了一部分」。

- PHP：`php://input` 可流式读取；`enable_post_data_reading=Off` 时 `$_POST` 为空但 `php://input` 仍可读，FPM 的 `fastcgi_request_buffering off` 会让请求体边到边转发。
- Node.js：`req.on('data')` 逐段触发；如果在 `data` 回调里就解析并写文件、发下游请求，首段到达即产生副作用。
- Go：`io.Copy`/`io.ReadAll` 之前先 `json.NewDecoder(r.Body).Decode` 会边读边解析，超长字段在读完前就可能分配内存。
- Python WSGI：`wsgi.input` 是否流式取决于服务器（gunicorn/uwsgi/waitress 行为不同），不可一概而论，需以部署版本验证。
- Java Servlet：容器通常按 `Content-Length` 或 chunked 读完整 body 后才交给 `getInputStream()`，流式面较窄，但 Spring 的 `ServerRequest.bodyToFlux` 在 WebFlux 下是流式的。
- 判据：在后端处理函数入口打时间戳，对比 WAF 放行时间与首段 body 到达时间；若处理函数先于 WAF 日志落盘，说明执行早于检查完成。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 慢速 chunk 投递 | HTTP/1.1（RFC 2616 起） | WAF 有 body 检查超时且后端流式读取 | 条件可用：主流云 WAF 已加最小速率与总时长限制，需按厂商实测 |
| chunk-ext 夹带 | HTTP/1.1 | 前置层保留原始 chunk 行或日志组件记录原文 | 条件可用：多数反代会重写 chunked，价值主要在探测与日志污染 |
| 纯慢速 DoS（Slowloris） | HTTP/1.0/1.1 时代 | 无 `mod_reqtimeout`、无 `client_header_timeout` 的裸服务 | 已失效：nginx/Apache/HAProxy 默认与云 WAF 均内置头超时 |
| TE 与 CL 混用 | RFC 9112 §6.3 | 前后端对冲突头选择不一致 | 多数已修复：现代反代拒绝或统一处理，仅在老旧组合中条件可用 |
| HTTP/2 DATA 帧慢速 | RFC 7540/9113 | 服务端无流级最小速率限制 | 条件可用：HTTP/2 无 chunked 语法，但 DATA 帧同样可拉长检查窗口 |
| gzip + chunked 组合 | HTTP/1.1 | WAF 不解压或只解压首段 | 条件可用：需与压缩体绕过配合，单独使用命中率低 |

### 残留证据/检测点清单

慢速分块的痕迹分布在四个位置，取证时要交叉比对而不是只看一处。

- 访问日志：nginx `$request_time`、`$request_length`、`$upstream_response_time` 三元组；Apache `%D` 与 `%I`/`%O`。
- 错误日志：`client_body_timeout`、`request body read timeout`、`upstream timed out`；记录的是「哪一层先放弃」。
- WAF 审计日志：`request_body` 长度、`body_truncated`、`inspection_time_ms`、规则命中列表；重点看「放行但 body 为空」的组合。
- 数据包：`tcpdump -i any -s 0 -w slow.pcap 'tcp port 80'` 后按流统计 chunk-size 序列与到达间隔；这是最直接的残留证据/检测点。
- 主机侧：`ss -tnp state established '( sport = :80 or sport = :443 )'` 看长连接；`strace -f -p <worker>` 看 `read()` 的间隔。
- 应用侧：PHP-FPM `slowlog`（`request_slowlog_timeout`）会记录执行超过阈值的栈，能区分「读 body 慢」与「业务慢」。

## 攻击链与解题流程

### Step 1 建立 chunked 基线

**目的**：确认目标接受 `Transfer-Encoding: chunked`，并记录正常 chunk 下的响应时间、状态码与回显位置，作为后续慢速对照。

**命令**：

```python
# baseline_chunked.py：最小 chunked 客户端，只发 3 个 chunk，无延迟
import socket
host, port = "127.0.0.1", 8080
body = b"a=1&b=2"
chunks = [body[i:i+2] for i in range(0, len(body), 2)]
req = b"POST /echo HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\r\n" % host.encode()
s = socket.create_connection((host, port), timeout=10)
s.sendall(req)
for c in chunks:
    s.sendall(b"%x;probe=base\r\n" % len(c) + c + b"\r\n")
s.sendall(b"0\r\n\r\n")
print(s.recv(65535).decode("latin-1"))
```

**失败分支**：若返回 400/411 或直接断开，说明前置层要求 `Content-Length` 或禁用了 chunked；改用 `curl --http1.1 -H "Transfer-Encoding: chunked" --data-binary @file` 复核，仍失败则目标不在本文攻击面内，转 `knowledge/web-http2-desync.md` 的走私面。

### Step 2 测量 WAF 检查窗口

**目的**：判断 WAF 是「收全再检」还是「窗口后透传」，并测出窗口大概对应多少字节或多少秒。

**命令**：

```bash
# 固定 1 字节 chunk，逐秒发送，观察响应是否在发送完成前出现
for i in $(seq 1 20); do printf '1\r\nA\r\n'; sleep 1; done | \
  curl -sS -v --http1.1 -H "Transfer-Encoding: chunked" \
       -H "Content-Type: application/x-www-form-urlencoded" \
       --data-binary @- http://target/echo -o /tmp/slow.out -w '%{http_code} %{time_total}\n'
```

**失败分支**：若 20 秒内就被 403/408 截断，说明 WAF 或前置层有总时长限制；把间隔降到 0.2–0.5 秒、总时长压到限制以内重测。若响应始终等 body 结束才返回，说明是存储转发型，慢速无法跳过检查，应转向 chunk-ext 探测（Step 3）。

### Step 3 用 chunk-ext 做字节级对照

**目的**：验证前置层与后端是否看到同一份 chunk 行；若 WAF 取数逻辑与后端不同，可在扩展字段里放标记并在回显端确认。

**命令**：

```python
# chunk_ext_probe.py：扩展字段携带不同标记，观察谁回显、谁丢弃
import socket
host, port = "127.0.0.1", 8080
s = socket.create_connection((host, port), timeout=10)
s.sendall(b"POST /echo HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" % host.encode())
for tag, data in [(b"alpha", b"x=1"), (b"beta", b"y=2")]:
    s.sendall(b"%x;mark=%s\r\n" % (len(data), tag) + data + b"\r\n")
    s.sendall(b"0\r\n\r\n")
    print(tag.decode(), s.recv(4096).decode("latin-1").split("\r\n\r\n")[-1])
    break
```

```bash
# 同时抓包，确认扩展字段是否原样上线
tcpdump -i any -s 0 -A 'tcp port 8080' | grep -E '^[0-9a-f]+;'
```

**失败分支**：若抓包显示扩展字段被重写为裸 `size\r\n`，说明中间件剥离了 chunk-ext；此时该信道不可用，改用 trailer 或 body 内分隔符。若后端直接 400，说明应用容器对扩展语法严格，退化为单字节 chunk 计时。

### Step 4 验证流式后端的执行时序

**目的**：确认后端是否在 body 未收全时已产生可观测副作用（写临时文件、发下游请求、返回部分响应），这是「慢速绕过检查」真正有价值的判据。

**命令**：

```bash
# 本地复现：PHP-FPM 关闭请求缓冲，处理函数先写标记文件再读 php://input
php -S 127.0.0.1:8081 -t /tmp/slowlab &
curl -sS --http1.1 -H "Transfer-Encoding: chunked" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data-binary @- http://127.0.0.1:8081/stream.php <<'EOF'
5
a=1&
5
b=2&
0

EOF
sleep 1; ls -l /tmp/slowlab/marker 2>/dev/null || echo "marker not created"
```

**失败分支**：若 marker 在 body 结束后才出现，说明后端也是缓冲型；此时慢速只影响 WAF 队列，不能造成「先执行后检查」。若 marker 立即出现但 WAF 仍 403，说明 WAF 在流式检查中同步阻断，需要把恶意语义拆到后段 chunk，只让前段通过规则。

### Step 5 复核日志与时间线

**目的**：把 WAF、前置层、后端三份日志按时间对齐，确认请求到底在哪一层被放行、哪一层先超时，为报告留下可复现证据。

**命令**：

```bash
# 抽取同一 trace id 的三层记录（示例字段名按实际日志调整）
grep "$TRACE" /var/log/nginx/access.log | awk '{print "nginx", $4, $7, $9, $NF}'
grep "$TRACE" /var/log/modsec_audit.log | grep -E 'request_body|inspection|Rule'
journalctl -u php-fpm --since "10 min ago" | grep -E 'slowlog|request'
```

**失败分支**：若日志中没有统一 trace id，用源 IP + 时间窗 + URL 关联；若 WAF 日志延迟落盘，先以 pcap 时间为准，再标注「日志时钟与抓包时钟存在偏移」。若三层日志互相矛盾，优先相信 pcap 的字节序与 TCP 时间戳。

## 常见变体与绕过

1. **单字节 chunk**：每个 chunk 只发 1 字节，最大化请求数量与解析开销；条件是前置层没有最小 chunk 数或总时长限制，代价是总耗时极长。
2. **随机 chunk 大小 + 随机 sleep**：大小在 1–64 字节间随机、间隔 0.5–3 秒随机，规避基于固定节律的检测；差异是更难被统计规则命中，但连接占用时间不变。
3. **chunk-ext 携带 base64**：把数据切成小块放进 `;x=<base64>`，后端丢弃扩展、WAF 日志保留原文；条件是中间件不重写 chunk 行。
4. **Trailer 携带字段**：在 `0` chunk 后发送 `X-Debug: ...`，部分 WAF 不解析 trailer，后端框架可能读取；条件是应用显式读取 trailer。
5. **keep-alive 分摊**：把慢速分摊到同一连接上的多个请求，每个请求都不超单请求时限；差异是总连接时长仍可能触发连接级限额。
6. **gzip 压缩后慢速**：先把 body 压缩再分块，WAF 若不解压则连内容都看不到；条件与 `knowledge/web-waf-content-encoding-bypass.md` 的压缩面叠加。
7. **HTTP/2 DATA 帧慢速**：没有 chunked 语法，但可控制 DATA 帧大小与发送间隔；差异是流级窗口与 `SETTINGS_MAX_CONCURRENT_STREAMS` 会影响可行性。
8. **分段 Content-Length 慢速**：声明较大 `Content-Length` 但慢慢发，等价于慢速 body；差异是部分 WAF 对 CL 请求会预分配缓冲，行为与 chunked 不同。
9. **multipart 慢速**：在 multipart 的 boundary 之间拉长时间，利用解析器逐段处理；条件是上传接口按流解析。
10. **0 chunk 后追加垃圾**：正常结束标记后继续发送字节，部分实现忽略、部分实现当作下一请求；差异是可能触发请求走私而非单纯慢速，需与走私面分开评估。

## 工具与脚本模板

| 工具/模板 | 用途 | 关键参数或注意点 |
| --- | --- | --- |
| `curl` | 快速构造 chunked 请求 | `--http1.1 -H "Transfer-Encoding: chunked" --data-binary @-` |
| `nc`/`ncat` | 手工逐行发送 chunk | `nc -C target 80`，注意 CRLF |
| Python `socket` | 精确控制 chunk 大小与间隔 | `sendall` 每次一个 chunk，`time.sleep` 控节律 |
| `tcpdump` | 抓取原始 chunk 行 | `-s 0 -A 'tcp port 80'` |
| `tshark` | 导出 chunk 时间与大小 | `-T fields -e frame.time_epoch -e http.chunk_size` |
| `mitmproxy` | 观察代理是否重写 chunked | 看 `Transfer-Encoding` 与 raw 流 |
| Burp Suite | Repeater 手工改 chunk 行 | 关闭 `Content-Length` 自动修正 |
| Turbo Intruder | 批量测不同 chunk 节律 | 脚本控制 `engine.sendRequest` 间隔 |
| `ss` | 看长连接与 worker 占用 | `ss -tnp state established` |
| `strace` | 看后端 `read()` 间隔 | `strace -f -tt -e trace=read -p <pid>` |
| `wrk`/`hey` | 对照正常并发基线 | 只用于基线，不用于慢速 |
| ModSecurity 审计日志 | 确认 body 是否被截断 | 查 `request_body` 与 `inspection` 字段 |

下面是一个只读分析脚本：读取 `tshark` 导出的「时间戳, chunk 大小」CSV，输出间隔分布与可疑节律，不发送任何请求。

```python
#!/usr/bin/env python3
# chunk_timing_report.py —— 只读分析 tshark 导出的 chunk 时间序列
# 用法: tshark -r slow.pcap -T fields -e frame.time_epoch -e http.chunk_size -E separator=, > chunks.csv
#       python3 chunk_timing_report.py chunks.csv
import csv
import statistics
import sys


def main(path: str) -> None:
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for ts, size in csv.reader(fh):
            try:
                rows.append((float(ts), int(size, 16) if size.lower().startswith("0x") else int(size)))
            except ValueError:
                continue
    if len(rows) < 3:
        print("样本不足，至少需要 3 个 chunk")
        return
    gaps = [round(b[0] - a[0], 3) for a, b in zip(rows, rows[1:])]
    sizes = [r[1] for r in rows]
    print(f"chunk 数: {len(rows)}")
    print(f"大小: min={min(sizes)} max={max(sizes)} 中位数={statistics.median(sizes)}")
    print(f"间隔: min={min(gaps)}s max={max(gaps)}s 中位数={statistics.median(gaps)}s")
    small = sum(1 for s in sizes if s <= 16)
    slow = sum(1 for g in gaps if g >= 1.0)
    print(f"<=16 字节 chunk 占比: {small / len(sizes):.1%}")
    print(f">=1s 间隔占比: {slow / len(gaps):.1%}")
    if small / len(sizes) > 0.8 and slow / len(gaps) > 0.5:
        print("判定: 高度可疑的慢速分块节律")
    else:
        print("判定: 未见典型慢速分块特征")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python3 chunk_timing_report.py chunks.csv")
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 用 `curl` 测慢速 | curl 会把小 chunk 合并成一次写，测不出逐 chunk 节律 | 用 Python `socket` 或 `nc` 手工控制每次 `sendall` |
| 把 `client_body_timeout` 当总时长 | 请求总时长 5 分钟但每 30 秒发一次，仍不超时 | 它计的是相邻两次读之间的空闲时间，需同时看总时长限制 |
| 以为 WAF 完全不检 body | 实际上只检前 8KB/128KB，后段才透传 | 用递增 body 定位截断点，再决定把语义放前段还是后段 |
| 在 HTTP/2 上找 chunked | H2 没有 chunk 语法，构造失败 | 改用 DATA 帧节律，或降级到 H1 明文段测试 |
| 忽略代理重写 chunk-ext | 抓包发现扩展字段消失 | 先抓前置层与源站两侧的包，确认哪一跳剥离 |
| 忽略后端缓冲 | 慢速测通了但后端没有流式行为 | 查 `proxy_request_buffering`、FPM `fastcgi_request_buffering`、Servlet 容器配置 |
| 只看单请求 | keep-alive 下计时被连接复用干扰 | 每次测试新建连接，并记录 `Connection: close` |
| 把网络 RTT 当 WAF 延迟 | 远程测试时间差被 RTT 放大 | 在目标同网段抓包，或用 `time_starttransfer` 对照 |

验证顺序建议：先抓包确认线格式，再对齐三层日志确认超时层，最后用本地流式服务复现「先执行后检查」。三项都对得上，才把结论写成「慢速分块绕过」；只对上一项时，应标注为「疑似」并给出未验证项。

## 进阶方向

1. **HTTP/2 流级节律**：研究 DATA 帧大小、`SETTINGS_MAX_FRAME_SIZE` 与服务器流控窗口的交互，慢速不依赖 chunked 语法。
2. **WAF 检查窗口测绘**：用二分法定位 body 检查的字节上限与时间上限，形成厂商/版本指纹，而不是盲目拉长请求。
3. **流式框架差异**：PHP-FPM、Node、Go、WebFlux 的 body 读取时机不同，按栈建立「首副作用时间」基线。
4. **与压缩/编码组合**：gzip、br、zstd 与 chunked 叠加时，WAF 的解压顺序决定检查窗口是否还存在。
5. **可观测性反制**：从 eBPF、Service Mesh 指标与访问日志三侧重建请求时间线，评估慢速流量在真实 SOC 中的可见度。
6. **协议一致性测试**：用差分 fuzzing 比较 nginx/Apache/HAProxy/Envoy 对非法 chunk-size 与扩展字段的处理，找新的解析器错位。

## 参考来源

- [RFC 9112 HTTP/1.1，§7.1 Chunked Transfer Coding](https://www.rfc-editor.org/rfc/rfc9112.html)（访问于 2026-12-14）
- [RFC 9110 HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
- [nginx `ngx_http_core_module`，`client_body_timeout` 与 `client_header_timeout`](https://nginx.org/en/docs/http/ngx_http_core_module.html)（访问于 2026-12-14）
- [Apache HTTP Server 2.4 `mod_reqtimeout`](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html)（访问于 2026-12-14）
- [OWASP Web Application Firewall 社区页](https://owasp.org/www-community/Web_Application_Firewall)（访问于 2026-12-14）
- [ModSecurity Reference Manual](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual)（访问于 2026-12-14）
- [PortSwigger Research HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)（访问于 2026-12-14）
- [MDN Transfer-Encoding](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Transfer-Encoding)（访问于 2026-12-14）
