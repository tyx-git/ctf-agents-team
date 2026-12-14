---
title: "CTF Web - Expect: 100-continue 检查时序"
categories: ["web"]
topics: ["Expect 100-continue", "WAF 检查时序", "两阶段投递", "interim 响应", "请求体绕过"]
signals: ["请求头出现 Expect: 100-continue", "响应中出现 HTTP/1.1 100 Continue 但源站未记录该状态", "WAF 日志 body 为空而应用收到完整参数", "同一请求的 header 与 body 分两个 TCP 段到达", "curl -v 显示等待 100 后才发送 body", "返回 417 Expectation Failed 后客户端重发", "代理返回的 100 响应带 Server 头而源站没有", "访问日志 request_time 明显大于上游 response_time"]
load_when: "遇到 Expect 100-continue、两阶段请求体投递、WAF 只检头部或 interim 响应时序问题时读取"
---

# CTF Web - Expect: 100-continue 检查时序
> **适用版本**：HTTP/1.1（RFC 9110 §10.1.1）；nginx 1.20+、Apache httpd 2.4.x、HAProxy 2.x、Envoy 1.2x；各 WAF 的 interim 响应与 body 检查时序以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：Expect 的规范语义、谁发送 100 Continue、WAF 检查发生在哪个时刻、两阶段投递与时序验证。
> **参考**：RFC 9110 §10.1.1、RFC 7231 §5.1.1（已废弃）、MDN Expect、nginx `proxy_request_buffering`、Apache `mod_proxy`（详见文末）。
> **边界**：与 `knowledge/web-waf-bypass-parser-discrepancy.md` 的分工：该文讲静态解析差异（头名、重复头、折行），本文只讲「检查发生在哪个时刻」的时序面与分阶段投递，不重复解析矩阵。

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

时序问题的证据往往只在「谁先说话」里。先确认 100 Continue 由谁发出、body 何时到达、WAF 在哪个阶段记录。

- `curl -v` 输出里出现 `HTTP/1.1 100 Continue`，且该行在请求 body 发送之前 → 客户端确实在等待 interim 响应。
- 100 响应的 `Server` 头与最终响应不同（如 `cloudflare` 对 `nginx`）→ 100 由前置层代发，源站可能从未看到 Expect。
- WAF 审计日志中 `request_body` 长度为 0，但应用日志显示 `POST` 参数完整 → body 检查阶段被绕过或未执行。
- 同一连接的 pcap 中，请求头与请求体之间间隔数百毫秒且方向交替 → 两阶段投递，不是普通大文件上传。
- 访问日志 `$request_time` 远大于 `$upstream_response_time`，且 body 很小 → 时间花在等待 100 或等待客户端发 body。
- 返回 `417 Expectation Failed` 后客户端又发一次不带 Expect 的请求 → 客户端回退逻辑，可能被 WAF 只记录一次。
- WAF 规则命中集中在 `REQUEST_HEADERS` 阶段，`REQUEST_BODY` 阶段无记录 → 规则引擎按阶段执行，body 阶段未触发。
- 响应里先出现 `100 Continue` 再出现 `403`，且 403 的响应体是 WAF 拦截页 → WAF 在 100 之后才做 body 检查，时序窗口存在。
- HTTP/2 连接出现 `:status 100` 的 HEADERS 帧，但应用只记录了最终状态 → H2 的 interim 响应被中间层吞掉。
- 同一请求在 `Expect: 100-continue` 下放行、去掉该头后被拦 → 该头改变了检查路径，是最直接的判据。
- 100 响应出现在 WAF 访问日志之外、但源站连接已建立 → interim 响应未被记录的残留证据/检测点。

## 核心知识点

### Expect 的规范语义与三种角色

RFC 9110 §10.1.1 定义的 `Expect: 100-continue` 是一个协商：客户端先发头，声明「我准备发 body，你确认了再发」。链路上至少有三类角色，各自都可能代答。

- 客户端：发送头后等待 100；收到 100 立即发 body；收到最终状态则不发 body；等待超时后可自行发送 body（curl 默认约 1 秒，`--expect100-timeout` 可调）。
- 前置代理/WAF：可以自己回 100，也可以把 Expect 转发给源站；自己回 100 时通常意味着「我已经准备好接收 body」，但不等于「我已经检查完 body」。
- 源站：可以回 100、直接回最终状态（如 401/403/413），或忽略 Expect 直接读 body；不同框架/容器行为不同。
- 关键点：100 是 interim 响应，不属于最终响应；访问日志通常只记最终状态，导致「100 发生过」这件事在日志里消失。
- 另一个关键点：`Expect` 是端到端头还是逐跳头，规范没有把它定义为逐跳；代理是否转发、是否代答，实践差异很大。

### WAF 在哪个时刻检查

WAF 的检查不是单一动作，而是按阶段执行：请求行/头、请求体、响应头/体。`Expect` 让「头」与「体」之间出现一个可观测的时间缝。

- 只检头阶段：WAF 在收到完整头后立即按头规则判定，若通过就回 100 并进入 body 转发；body 规则可能仍会执行，也可能因为流式转发而不等待完整 body。
- 缓冲后检：WAF 收全 body 再检查，此时 100 只是流控信号，慢速或分阶段投递不会跳过检查；这种实现是安全的。
- 先回 100 后检查：WAF 为了降低延迟先回 100，再边收边检；若检查超时或连接被标记为已放行，body 可能透传。
- 检查结果缓存：部分产品按「连接/请求已通过头检查」缓存决策，后续 body 阶段不再重复执行全部规则；这是时序绕过的主要来源。
- 规则阶段差异：ModSecurity 的 phase 1（请求头）与 phase 2（请求体）分开配置，若只部署了 phase 1 的规则集，Expect 与否都不影响 body 检查——需先确认规则部署完整。

### 两阶段投递与分界点

两阶段投递的本质是把「WAF 看到的请求」和「后端看到的请求」拆成两个时间点，中间的分界点通常是 100 响应或 TCP 半关闭。

- 分界点一：客户端收到 100 后立即发 body；WAF 若在收到 body 前已放行，body 检查窗口取决于其流式规则。
- 分界点二：客户端不等待 100，直接发 body；此时 100 与 body 可能交错到达，代理的解析器要处理「已发 100 又收到 body」的状态。
- 分界点三：`Content-Length: 0` 但 100 之后仍发字节；前端按 CL 认为请求结束，后端可能把多余字节当 body 或下一请求，这属于走私面，需与 `knowledge/web-http2-desync.md` 区分。
- 分界点四：`Expect` 与 `Transfer-Encoding: chunked` 同时出现；代理可能先回 100 再逐 chunk 转发，检查窗口被拉长。
- 观测方法：在客户端与 WAF、WAF 与源站两侧同时抓包，比较 body 首字节的时间差；只在一侧抓包无法判断是谁延迟。

### 中间件对 Expect 的处理差异

不同中间件对 Expect 的支持程度决定了这条路径是否可用，不能只看 RFC。

- nginx：`proxy_request_buffering on`（默认）会先把客户端 body 缓冲完再发上游；此时上游基本看不到 Expect，100 多由 nginx 侧处理。
- Apache httpd：`mod_proxy_http` 对 Expect 的处理与版本相关，部分版本会转发、部分会本地响应；需以实际版本验证。
- HAProxy：默认可能直接转发 Expect 或在超时后转发 body；`timeout client`/`timeout server` 会影响两阶段时序。
- Envoy：HTTP/1.1 与 H2 的 Expect 处理不同，H2 下 `:status 100` 由连接管理器生成，WAF 过滤器是否看到取决于过滤器链顺序。
- 应用容器：Tomcat/Jetty 对 `Expect: 100-continue` 有显式支持，可能在 Servlet 读取 body 前就回 100；PHP-FPM 通常由前置层处理，PHP 代码看不到 100。
- 判据：看 100 响应的 `Server`/`Via`/`CF-Ray` 等头，结合 pcap 判断是前置层还是源站代答。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| Expect 100-continue 两阶段投递 | HTTP/1.1（RFC 2616 起） | WAF 先回头后检体或按阶段缓存决策 | 条件可用：主流云 WAF 已补 body 阶段检查，需按产品实测 |
| 仅头检查绕过 | 早期 WAF 架构 | 规则集只覆盖请求头阶段 | 已大幅失效：现代 WAF 默认同时部署 body 规则 |
| Expect + chunked 组合 | HTTP/1.1 | 代理逐 chunk 转发且不缓冲 | 条件可用：受 `proxy_request_buffering` 等配置影响 |
| `Content-Length: 0` 后追加字节 | HTTP/1.1 | 前后端对消息边界理解不一致 | 已失效为主：现代服务器拒绝多余字节，残留于老旧组合 |
| HTTP/2 interim 响应 | RFC 7540/9113 | H2 端到端且中间层不吞 1xx | 条件可用：取决于网关对 1xx 的转发策略 |
| 103 Early Hints 混淆 | RFC 8297 | 中间层把 103 当最终响应处理 | 条件可用：多见于 CDN 与源站组合 |
| `417` 回退重发 | HTTP/1.1 | 客户端自动重试且 WAF 只记录首次 | 条件可用：取决于客户端实现与日志采样 |

### 残留证据/检测点

- 抓包：请求头结束到 body 首字节的间隔、100 响应的来源 IP/端口；这是最直接的残留证据/检测点。
- WAF 日志：`request_body` 长度、`phase` 字段、`interim_response` 标记；重点看「头阶段有记录、体阶段为空」。
- 访问日志：nginx `$request_time`、`$upstream_response_time`、`$request_length`；Apache `%D` 与 `%I`。
- 应用日志：`$_SERVER['HTTP_EXPECT']`、Servlet `getHeader("Expect")`、body 读取开始时间；可确认应用是否看到 Expect。
- 连接状态：`ss -tnp` 看长时间处于 `ESTAB` 且发送队列为空的连接；可能是客户端在等 100。
- 代理侧：CDN/WAF 的 `X-Forwarded-For` 与 `Via` 链，判断 100 是边缘节点代答还是回源。

## 攻击链与解题流程

### Step 1 建立 Expect 基线

**目的**：确认客户端与目标之间确实存在 100 Continue 交互，并记录正常路径的状态码、耗时与响应头。

**命令**：

```bash
# 生成 2KB 无害 body，强制带 Expect，观察 100 与最终响应
head -c 2048 /dev/zero | tr '\0' 'A' > /tmp/body.bin
curl -v --http1.1 -H 'Expect: 100-continue' \
     -H 'Content-Type: application/octet-stream' \
     --data-binary @/tmp/body.bin http://target/upload -o /tmp/upload.out 2>/tmp/curl.verbose
grep -E '^(<|>) |100 Continue|Expect' /tmp/curl.verbose
```

**失败分支**：若没有任何 100 输出，说明前置层直接读 body 或吞掉了 interim；改用 Python 原始 socket 只发头，观察是否收到 100。若直接返回 417，说明服务端不支持 Expect，转 Step 2 测代理行为。

### Step 2 判定 100 的发送方

**目的**：区分 100 是 WAF/代理代答还是源站发出；只有代答场景才可能存在「WAF 未检查 body 就放行」。

**命令**：

```python
# expect_probe.py：只发头，读第一段响应，打印状态行与 Server 头
import socket

host, port = "target", 80
req = (b"POST /upload HTTP/1.1\r\nHost: target\r\n"
       b"Content-Length: 16\r\nExpect: 100-continue\r\n"
       b"Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
s = socket.create_connection((host, port), timeout=10)
s.sendall(req)
data = s.recv(4096)
print(data.decode("latin-1"))
```

```bash
# 同时抓包，确认 100 的源端口与最终响应是否同一连接
tcpdump -i any -s 0 -A 'tcp port 80 and (tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x48545450)' | head -80
```

**失败分支**：若第一段响应就是 403/200 而没有 100，说明该链路不产生 interim，Expect 路径不可用。若 100 与最终响应来自不同源端口，说明中间有显式代理，需分别对代理和源站测试。

### Step 3 验证 WAF 是否只检头

**目的**：确认 WAF 在头阶段放行后，body 阶段是否重新执行规则；用一个明显会被 body 规则命中的标记做对照。

**命令**：

```bash
# 分别发送「带 Expect」与「不带 Expect」的同一 body，比较状态码
printf 'marker=BLOCKME' > /tmp/probe.txt
for mode in with without; do
  if [ "$mode" = with ]; then H=(-H 'Expect: 100-continue'); else H=(); fi
  code=$(curl -sS -o /dev/null -w '%{http_code}' --http1.1 "${H[@]}" \
         --data-binary @/tmp/probe.txt http://target/echo)
  echo "$mode -> $code"
done
```

**失败分支**：若两者都 403，说明 body 规则完整执行，Expect 不改变检查结果；若两者都 200，说明标记未被规则覆盖，需换一个已知会触发的标记或参数名。只有「带 Expect 200、不带 403」才继续 Step 4。

### Step 4 两阶段投递并验证后端收包

**目的**：在 100 之后才发送真正的 body，确认后端收到完整内容而 WAF 日志中没有对应 body。

**命令**：

```python
# two_phase.py：头先发，读到 100 后延迟 1 秒再发 body
import socket
import time

host, port = "target", 80
body = b"marker=BLOCKME"
headers = (b"POST /echo HTTP/1.1\r\nHost: target\r\n"
           b"Content-Length: %d\r\nExpect: 100-continue\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\r\n" % len(body))
s = socket.create_connection((host, port), timeout=10)
s.sendall(headers)
first = s.recv(4096)
print("interim:", first.decode("latin-1").split("\r\n")[0])
time.sleep(1.0)
s.sendall(body)
print("final:", s.recv(65535).decode("latin-1").split("\r\n")[0])
```

**失败分支**：若发送 body 后连接被重置，说明代理在 100 后仍执行了 body 检查并阻断；此时把 body 拆成两段，先发无害前缀再发标记，观察是否在第二段被拦。若后端回显为空，检查 `Content-Length` 是否与实际字节数一致。

### Step 5 对齐日志与时间线

**目的**：确认「WAF 无 body 记录、后端有完整参数」这一矛盾可复现，并把 100 的时间点固定下来。

**命令**：

```bash
# 以 trace id 关联三层记录
TRACE="exp-$(date +%s)"
curl -sS -H "X-Request-Id: $TRACE" -H 'Expect: 100-continue' \
     --data-binary @/tmp/probe.txt http://target/echo -o /tmp/echo.out -w '%{http_code} %{time_total}\n'
grep "$TRACE" /var/log/nginx/access.log
grep "$TRACE" /var/log/waf/audit.log | grep -Ei 'body|phase|interim'
grep "$TRACE" /var/log/app/request.log
```

**失败分支**：若日志没有 trace id，用源 IP + 时间窗 + URL 关联；若 WAF 日志完全没有该请求，说明请求未经过 WAF（拓扑问题），应转到「WAF 日志盲区」方向而不是时序绕过。

## 常见变体与绕过

1. **GET 带 body + Expect**：GET 请求也允许 body，部分 WAF 只对 POST 做 body 检查；条件是后端框架读取 GET body。
2. **`Content-Length: 0` 后追加字节**：头声明零长度，100 后继续发送数据；差异是可能被当作下一请求，属于走私面，需单独评估。
3. **Expect + chunked**：头带 Expect、body 用 chunked 分块，代理逐块转发，检查窗口被拉长；条件是代理不强制缓冲。
4. **多个 Expect 值**：`Expect: 100-continue, foo` 或重复 Expect 头，部分解析器只认第一个 token，部分直接 417。
5. **方案名大小写变体**：`100-Continue`、`100-CONTINUE`，严格实现按大小写不敏感处理，正则实现可能失配。
6. **代理剥离 Expect**：前置层删掉 Expect 后直接转发 body，源站看不到协商；差异是客户端等待行为与源站收包时间错位。
7. **HTTP/2 interim 响应**：H2 下 100 以 HEADERS 帧返回，部分网关只转发最终响应，客户端等待逻辑失效。
8. **103 Early Hints 混淆**：先发 103 再发 100，中间层若把 103 当最终响应会提前结束请求状态机。
9. **417 后回退重发**：服务端拒绝 Expect 后客户端自动重发不带 Expect 的请求，WAF 可能只记录首次或被重发绕过。
10. **双 100 响应**：代理与源站各回一个 100，客户端可能提前发送 body，造成两端 body 起点错位。
11. **Expect + 认证重定向**：先回 100 再回 302 到登录页，客户端跟随重定向时 body 被丢弃或重发，产生状态不一致。

## 工具与脚本模板

| 工具/模板 | 用途 | 关键参数或注意点 |
| --- | --- | --- |
| `curl` | 构造 Expect 请求 | `-H 'Expect: 100-continue'`、`-v`、`--expect100-timeout 2` |
| Python `socket` | 精确控制两阶段 | 先 `sendall(headers)`，`recv` 到 100 后再发 body |
| `nc`/`ncat` | 手工逐行发送 | 适合观察 interim 原始字节 |
| `tcpdump` | 抓 100 与 body 时序 | `-A -s 0 'tcp port 80'` |
| `tshark` | 过滤 100 响应 | `-Y 'http.response.code == 100'` |
| `mitmproxy` | 观察代理是否代答 | 看 flow 的 interim 响应与 upstream 连接 |
| Burp Suite | 手工改 Expect/CL | Repeater 中关闭自动补 CL |
| `nghttp` | HTTP/2 interim 验证 | `-v` 看 `:status 100` HEADERS 帧 |
| `openssl s_client` | TLS 下逐段观察 | `-alpn h2` 或 `http/1.1` |
| WAF 审计日志 | 确认 body 阶段 | 查 `phase`、`request_body`、`interim` |
| `ss` | 看等待中的连接 | `ss -tnp state established` |

下面是一个只读脚本：解析 `curl -v` 日志，统计 100 Continue 出现次数、发送方线索与请求体发送的相对顺序，不发起任何网络请求。

```python
#!/usr/bin/env python3
# expect_log_report.py —— 只读分析 curl -v 输出中的 100-continue 时序
# 用法: curl -v ... 2> curl.verbose; python3 expect_log_report.py curl.verbose
import re
import sys

HEADER_SENT = re.compile(r"^> (POST|GET|PUT|PATCH) ")
CONTINUE = re.compile(r"^< HTTP/[\d.]+ 100", re.IGNORECASE)
FINAL = re.compile(r"^< HTTP/[\d.]+ (\d{3})")
SERVER = re.compile(r"^< (Server|Via|CF-Ray):", re.IGNORECASE)


def main(path: str) -> None:
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if HEADER_SENT.match(line):
                events.append((lineno, "request-line", line))
            elif CONTINUE.match(line):
                events.append((lineno, "100-continue", line))
            elif FINAL.match(line):
                events.append((lineno, "final-status", line))
            elif SERVER.match(line):
                events.append((lineno, "server-header", line))
    if not any(e[1] == "100-continue" for e in events):
        print("未观察到 100 Continue：可能被代理吞掉或服务端不支持")
        return
    first_100 = next(e[0] for e in events if e[1] == "100-continue")
    final = next((e for e in events if e[1] == "final-status"), None)
    print(f"100 Continue 首次出现于第 {first_100} 行")
    print(f"最终状态: {final[2] if final else '未记录'}")
    for lineno, kind, text in events:
        if kind in ("100-continue", "server-header"):
            print(f"  {lineno:4d} {kind:14s} {text}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python3 expect_log_report.py curl.verbose")
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 以为 curl 不会自动加 Expect | 大于 1KB 的 body 自动带 `Expect: 100-continue` | 用 `-H 'Expect:'` 显式移除，或 `--expect100-timeout` 控制 |
| 把 100 当最终响应 | 日志只记 100，误判请求成功 | 继续读到最终状态行，100 只是 interim |
| 只在客户端抓包 | 看到 100 但不知道谁发的 | 在 WAF 与源站两侧同时抓包，比对 `Server`/`Via` |
| 忽略代理缓冲 | nginx `proxy_request_buffering on` 时上游看不到 Expect | 先确认缓冲配置，再判断时序是否成立 |
| 用 HTTP/2 复现 H1 行为 | H2 没有 1.1 的 Expect 语义细节 | 用 `nghttp` 单独验证 `:status 100` |
| 把 417 当失败 | 客户端可能自动回退重发 | 看后续请求，区分「拒绝」与「重试成功」 |
| 忽略 `Content-Length` 一致性 | body 字节数与声明不符导致截断 | 发送前核对 `len(body)`，用十六进制工具确认 |
| 把走私当成本文问题 | CL/TE 冲突导致下一请求被污染 | 先按请求走私排查，再回到时序面 |

验证顺序：先确认 100 是否存在且由谁发出，再确认 WAF body 阶段日志是否为空，最后确认后端收到的字节数。三项一致才判定为「时序绕过」；只有 100 存在但 body 日志完整时，只能说明服务端支持 Expect，不能说明绕过成立。

## 进阶方向

1. **interim 响应状态机**：研究 100/103 与最终响应的组合，以及网关在 1xx 后重置请求状态的行为。
2. **HTTP/2 与 HTTP/3**：H2 的 HEADERS 帧、H3 的 QPACK 对 Expect 语义的影响，寻找新的时序缝隙。
3. **WAF 阶段模型**：按 ModSecurity/云 WAF 的阶段划分绘制检查点，定位「头已过、体未检」的稳定窗口。
4. **代理缓冲策略**：对比 nginx、Envoy、HAProxy 的请求缓冲与 100 代答，建立「上游是否看到 Expect」的判定表。
5. **客户端行为差异**：curl、浏览器、Java HttpClient、Go net/http 对 417 与超时的回退逻辑不同，影响攻击可复现性。
6. **可观测性**：用 eBPF 或 Service Mesh 指标重建「头到达—100 发出—body 首字节」三段时序。

## 参考来源

- [RFC 9110 HTTP Semantics，§10.1.1 Expect](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
- [RFC 7231 HTTP/1.1 Semantics and Content，§5.1.1（已废弃）](https://www.rfc-editor.org/rfc/rfc7231.html)（访问于 2026-12-14）
- [MDN Expect 请求头](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Expect)（访问于 2026-12-14）
- [nginx `ngx_http_proxy_module`，`proxy_request_buffering`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)（访问于 2026-12-14）
- [Apache HTTP Server 2.4 `mod_proxy`](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html)（访问于 2026-12-14）
- [HAProxy Configuration Manual](https://docs.haproxy.org/2.8/configuration.html)（访问于 2026-12-14）
- [curl manpage，`--expect100-timeout`](https://curl.se/docs/manpage.html)（访问于 2026-12-14）
- [OWASP Web Application Firewall 社区页](https://owasp.org/www-community/Web_Application_Firewall)（访问于 2026-12-14）
