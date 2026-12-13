---
title: "CTF Web - h2c 升级走私：HTTP/1.1 Upgrade 与反向代理的协议错位"
categories: ["web"]
topics:
  - "h2c Upgrade 与 Connection: Upgrade 在反向代理链路的处理差异"
  - "Upgrade 头被剥离或透传造成的请求边界错位"
  - "走私槽复用到内网端口的探测与利用"
  - "HTTP2-Settings 载荷与 RFC 7540 §3.2 的升级语义"
signals:
  - "响应出现 101 Switching Protocols 或回显 Upgrade: h2c"
  - "前置为 nginx/HAProxy/Envoy，后端是 Go/Node/ASP.NET Core 服务"
  - "同一 TCP 连接第二次请求返回了非预期后端的内容"
  - "后端监听明文 HTTP/2（h2c）而非 TLS"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - h2c 升级走私：HTTP/1.1 Upgrade 与反向代理的协议错位

> **适用版本**：nginx 1.10–1.27、HAProxy 2.0–3.0、Envoy 1.20–1.31、Go net/http 1.18–1.23、Tomcat 9/10、ASP.NET Core 6–9
> **最后更新**：2026-12-10
> **覆盖**：h2c 升级报文形态、反代默认行为矩阵、走私成立条件、探测手法、内网端口复用、日志判据与修复
> **参考**：RFC 7540 §3.2、RFC 9113、RFC 7541、nginx proxy_http_version 文档、Envoy upgrade_configs 文档、h2cSmuggler 研究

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

判读句（按优先级排列，前两条决定有没有必要继续）：

- 见到 101 先在响应头里找 `Upgrade: h2c`，只有请求侧与响应侧的协议串都完整，才算真正完成了升级握手。
- 若 `Connection` 被透传而 `Upgrade` 被剥离，后端仍按 HTTP/1.1 处理，连接边界不变，但会出现「前端一条、后端两条」的日志错位。
- 同一 socket 上第二次请求拿到不同后端或不同虚拟主机的内容，是最强的走私证据，比任何时间差都可靠。
- 反代与后端同机部署、后端监听 8080/9000/50051 这类明文端口时，走私槽的直接收益最高。
- 响应 200 却因为 `HTTP2-Settings` 非法触发 400，说明该头已穿透前置到达后端，可以直接进入帧伪造阶段。

| 观察项 | 取值 | 下一步 |
| --- | --- | --- |
| 响应码 | 101 / 200 / 400 | 101 进入复用验证，400 进入帧构造，200 转查头剥离 |
| `Upgrade` 回显 | 有 / 无 | 有则后端支持，无则前置或后端至少一端剥离 |
| 连接复用 | 可复用 / 强制关闭 | 只有可复用才存在走私槽 |

逐信号判读：

- 看到 `101 Switching Protocols` 说明后端支持 h2c 且前置未阻断，下一步查 101 之后连接是否被放回 upstream 连接池。
- 前置是 nginx/HAProxy/Envoy 而后端是 Go/Node/ASP.NET Core，说明链路两端对 Upgrade 的默认态度不同，下一步抓包比对逐跳的头差异。
- 同一 TCP 连接第二次响应内容异常，下一步用原始 socket 复现，排除 curl 自动改写 `Connection` 的干扰。
- 后端监听明文 h2c 而非 TLS，说明它天然接受 `PRI * HTTP/2.0` 前导，下一步尝试直接投递 HTTP/2 帧。

## 核心知识点

### 1. h2c 升级的报文形态

h2c 指明文 TCP 上的 HTTP/2，客户端可借 HTTP/1.1 的 Upgrade 机制切换协议。一次标准升级请求由四类要素构成，缺一不可。

- 请求行固定为 `GET / HTTP/1.1`，方法只能是 GET；升级成功后该请求被映射为流 1，语义原样保留。
- `Connection: Upgrade, HTTP2-Settings` 列出本次连接级选项，两个 token 都要出现，漏写 `HTTP2-Settings` 属于协议错误。
- `Upgrade: h2c` 声明目标协议，token 大小写不敏感，但多数反代按字节透传，不会帮你规范化。
- `HTTP2-Settings: <base64url>` 是 SETTINGS 帧载荷的 base64url 编码（无 `=` 填充），内含 `INITIAL_WINDOW_SIZE`、`MAX_FRAME_SIZE`、`MAX_CONCURRENT_STREAMS` 等参数。
- 后端同意升级时回 `101 Switching Protocols`，同时带 `Connection: Upgrade` 与 `Upgrade: h2c`；此后该连接上的字节全部按 HTTP/2 帧解析。
- 101 之前服务端不得发送任何 HTTP/2 帧，101 头与第一帧之间的边界由实现自行决定，这段边界正是走私的缝隙。
- 后端不支持 h2c 时通常忽略 Upgrade 并照常回 200，连接维持 HTTP/1.1，此时不存在协议切换。
- 若后端收到 `HTTP2-Settings` 但无法解码，按 RFC 7540 §3.2.1 应回 400 并关闭连接，这个 400 本身就是穿透证据。

| 字段 | 作用 | 走私相关点 |
| --- | --- | --- |
| `Connection` | 列出连接级头名 | 反代按此决定是否透传其余头 |
| `Upgrade` | 声明目标协议 | 被剥离则整条链路退化为 1.1 |
| `HTTP2-Settings` | 携带初始 SETTINGS | 载荷可夹带任意填充字节 |
| 101 响应 | 确认协议切换 | 切换点即字节解释边界 |

### 2. 各反代默认行为矩阵

同一份升级请求穿过不同前置，结局可能完全相反。下表是默认态，实际部署常被单条指令改写。

| 前置 | 默认行为 | 结果 |
| --- | --- | --- |
| nginx | 默认 `proxy_http_version 1.0`，不转发 `Upgrade`/`Connection` | 升级被静默降级 |
| nginx（显式） | `proxy_http_version 1.1` 且 `proxy_set_header Upgrade $http_upgrade` | 头透传，h2c 直达后端 |
| HAProxy | 需 `server ... proto h2` 或显式 `upgrade` 关键字 | 未声明时丢弃 Upgrade |
| Envoy | 需在 `upgrade_configs` 中声明 `h2c` | 未声明时 101 被改写为 200 |
| Tomcat | 明文需 `upgradeProtocol` 配 `Http2Protocol` | 未配则不响应 101 |
| Go net/http | 需 `golang.org/x/net/http2` 的 h2c handler | 原生 `http.Server` 忽略 Upgrade |

- nginx 只设 `proxy_http_version 1.1` 不够，`Connection` 头仍需 `proxy_set_header Connection $connection_upgrade`，其中 `$connection_upgrade` 由 `map` 依据 `$http_upgrade` 计算。
- nginx 的 `proxy_set_header Upgrade ""` 是显式清空，配合 `Connection ""` 可彻底切断升级，这是最常见的加固写法。
- HAProxy 的 `http-reuse` 只影响连接复用策略，不改变 Upgrade 语义；`proto h2` 才决定后端按 h2 解析。
- Envoy 的 `upgrade_configs` 支持 `websocket` 与 `h2c` 两种类型，未列出的升级类型会被剥离且不报错。
- Tomcat 的 `Http2Protocol` 默认 `upgradeProtocol` 为空，只有在 `server.xml` 里显式配置后才处理 h2c。
- Go 的 `http2.Server.ServeConn` 与 `h2c.NewHandler` 是两套入口，前者要求调用方先完成握手，后者才会自己解析 Upgrade。

### 3. 走私成立条件

h2c 走私是「前端按 HTTP/1.1 记账、后端按 HTTP/2 解帧」造成的解释器错位，必须同时满足三个条件。

- 条件一：前置把 `Connection: Upgrade` 与 `Upgrade: h2c` 原样透传，自身不做协议切换，只做字节转发。
- 条件二：后端接受升级并回 101，此后同一 TCP 连接上的所有字节都交给 HTTP/2 状态机。
- 条件三：连接被复用。前置每次新建连接、或后端 101 后立即关闭时，走私槽不存在。

错位如何变成隐藏请求：

- 升级请求理论上无 body，但攻击者可带 `Content-Length: N`；前端按 CL 读满 N 字节并转发，后端在 101 后把它当作 HTTP/2 帧解析。
- 帧头固定 9 字节（24 位长度 + 8 位类型 + 8 位标志 + 31 位流号），攻击者用它构造 `HEADERS` 帧，即可在流 3 上发起一条前置不可见的请求。
- 前端记账时只看到一条 `GET /`，长度受 CL 约束；后端看到的是「GET / 升级 + 流 3 的 HEADERS」，隐藏请求不进入前置的 access log 与 WAF 规则。
- 若前置会补齐或截断 body（例如把 CL 改写为实际读取长度），错位量随之偏移，需靠响应时间与日志条数反推真实偏移。
- 分块编码是另一种错位源：前端解码 `Transfer-Encoding: chunked` 后按 CL 重写，后端 101 后收到的字节流长度与前端记账值不一致。
- 后端若在 101 后要求客户端先发连接前导 `PRI * HTTP/2.0`，攻击者可用同一段字节同时满足前导与帧头，进一步压缩可见字节。
- 时间窗口：前置的连接复用超时（nginx 默认 `keepalive_timeout 75s`）决定走私槽的存活期，超时后连接被回收，隐藏请求随之失效。
- 字节预算：CL 给多少字节，后端就多出多少可解析空间；9 字节帧头加一小段 HPACK 头块即可构成完整请求，通常 64–256 字节已经足够。
- 失败模式：后端在 101 后立刻读连接前导且校验严格时，非前导字节会被判 `PROTOCOL_ERROR` 并直接 RST，此时走私槽不可用。
- 判定成立的最小证据：同一连接第二次请求的响应里出现内网路径特征，而前置日志只有一条记录。

### 4. 探测手法

探测的目标是回答三个问题：Upgrade 是否被透传、101 是否真实返回、连接是否被复用。三者都成立才值得继续。

- 基础探针：`curl -sv --http1.1 -H 'Connection: Upgrade, HTTP2-Settings' -H 'Upgrade: h2c' -H 'HTTP2-Settings: AAMAAABkAAQAAP__' TARGET/ -o /dev/null`，看响应是否含 `101` 与 `Upgrade: h2c`。
- curl 的 `--http2` 在明文目标上会走 Upgrade 路径，`--http2-prior-knowledge` 则直接发前导帧，两者对比可区分「前置阻断」与「后端不支持」。
- curl 会自动添加或改写 `Connection`、强制 `Connection: close` 的场景也不少，关键结论必须用原始 socket 复验。
- 连接复用探针：在同一个 socket 上先发升级请求，再发一条普通 `GET /admin`，若第二条的响应来自后端而前置日志无记录，走私成立。
- 时间差探针：101 会立即返回，而前置吞掉 Upgrade 时通常要等后端读完整个 CL 才响应，毫秒级差异在批量请求下可观测。
- 降级判断：`Upgrade` 被前端剥离时，响应头里不会出现 `Upgrade`，但常残留 `Connection: keep-alive`，同时 `Server`/`Via` 只显示前置。
- 强信号：非法的 `HTTP2-Settings` 触发 `400 Bad Request`，说明头已到达后端且被真正解析，可直接进入帧构造。
- 虚拟主机穿越探针：在帧的 `:authority` 伪头里写入 `127.0.0.1:8080`，观察是否命中只监听本地的服务。
- 逐跳比对：同时在入口与 upstream 抓包，比对 `Upgrade`、`Connection`、`HTTP2-Settings` 三个头是否原样出现。
- 方法探针：用 `OPTIONS * HTTP/1.1` 携带升级头，部分反代对非 GET 方法走不同解析分支，能暴露 Upgrade 白名单。
- 超长探针：把 `HTTP2-Settings` 拉到 8 KB 以上，观察返回 400 还是 431，可反推前置的最大头长度限制。
- 半关闭探针：发完升级请求后 `shutdown(SHUT_WR)`，若后端仍回 101，说明它没有在等 body，走私槽更可能成立。
- 版本指纹：101 响应里的 `Server` 与 SETTINGS 帧的 `MAX_CONCURRENT_STREAMS` 默认值能反推实现（Go 默认 250，Envoy 默认 100）。
- 并发对照：同一请求并行发 20 条，走私场景下应出现少量响应归属错乱，单发反而可能完全正常。

### 5. 利用路线

走私槽的价值在于「一条前置认可的请求，换来一条前置看不见的请求」。优先级从低风险高收益开始。

- 绕过前置鉴权直连内部管理端口：前置只对 443/80 做认证，走私出来的流可以指定 `:authority` 指向 8080 上的管理面。
- 访问只绑定回环的诊断端点：`/server-status`、`/actuator/env`、`/debug/pprof`、`/metrics`，这些路径在前置上通常直接 403。
- 命中内部 gRPC：gRPC 原生跑在 h2c 上，走私槽恰好能构造合规的 `HEADERS` + `DATA` 帧，把一条 HTTP 请求变成 gRPC 调用。
- 作为 SSRF 的替代通道：出网被封但内网可达时，走私槽不经过前置的出站策略，可直接打内网段。
- 结合伪头注入做虚拟主机穿越：`HPACK` 允许在帧内编码任意 `:authority` 与 `:path`，前置的 host 白名单在帧层失效。
- 若后端是 Envoy 且启用了 `upgrade_configs`，101 之后的连接可能被复用给其他 route，形成跨路由的请求注入。
- 利用时要维持 HPACK 动态表一致：前序流的头字段会改变后续索引，手工构造时优先用字面量编码，避免索引错位导致 400。
- 端口试探：走私槽只对已建立连接有效，用 `:authority` 逐个指向常见明文端口，能通即说明该端口在本机监听。
- 内部域名：帧内 `:authority` 可用内部域名，后端解析器与前置可能不同，能命中前置解析不到的记录。
- 缓存投毒：若前置按 `Host` 缓存而帧内改 `:authority`，可把内网响应写进公共缓存。
- 路径穿越：命中内部静态服务时，`:path` 可用 `..%2f` 绕过路径规范化，读取部署目录外的文件。
- 信任绕过：内部服务若只信任来自前置的连接（例如检查源地址为 127.0.0.1），走私槽天然满足该条件。
- 横向扩展：拿到内部端口后重复 Step 2，从该端口再发起一次升级，形成链式跳转。

### 6. 判据与修复

判断一个目标是否真的可走私，看的是「字节边界」而非「响应码」。修复同理，要在边界上动手。

- 加固第一式：在 nginx 上 `proxy_set_header Upgrade ""` 与 `proxy_set_header Connection ""`，显式清空两个头，让后端永远收不到升级请求。
- 关闭后端 h2c：Go 不挂 `h2c.NewHandler`、Tomcat 删除 `upgradeProtocol`、ASP.NET Core 不启用 `Http2` 明文监听。
- Envoy 侧从 `upgrade_configs` 移除 `h2c`，只保留 `websocket`；HAProxy 侧避免 `proto h2` 与 1.1 混跑。
- 限制单连接请求数：nginx 旧版的 `http2_max_requests`、新版的 `keepalive_requests`，能压缩走私槽的可用窗口，但不等于修复。
- 连接复用边界校验：升级后的连接不得放回 upstream 连接池，前端应在 101 之后强制标记该连接为不可复用。
- 日志判据：同一连接在前端只有一条 access log，而 upstream 日志出现两条；`$connection_requests` 异常增长；本不该出现 101 的路径出现 101。
- WAF 规则：`Upgrade: h2c` 且 `Content-Length > 0` 直接拒绝；`HTTP2-Settings` 出现但 `Connection` 未列该 token 也拒绝。
- 版本判据：nginx 1.25 之后对 `Upgrade` 的处理更严格，但仍需显式配置，不能依赖默认值。
- 检测落地：在 access log 里追加 `$upstream_http_upgrade` 与 `$connection_requests`，出现 101 即告警。
- 灰度验证：修复后重跑 Step 3，确认同一 socket 的第二条请求被重置而不是被继续转发。
- 回归边界：修复要覆盖 `Connection` 的逗号分隔写法与大小写变体，否则等于没修。

## 攻击链与解题流程

以下五步按「先确认链路、再构造字节、最后固化证据」推进，每步都给出失败后的替代路径。

| 阶段 | 产出 | 判定依据 |
| --- | --- | --- |
| Step 1–2 | 字节级真实响应 | 是否出现 101 |
| Step 3 | 连接复用证据 | 第二条请求归属哪一端 |
| Step 4–5 | 内网可达结论 | 响应体里的服务特征 |

### Step 1：确认前置与后端协议栈

**目的**：判断 Upgrade 是否可能被透传，以及后端是否具备 h2c 能力。
**命令**：`curl -sv --http1.1 -H 'Connection: Upgrade, HTTP2-Settings' -H 'Upgrade: h2c' -H 'HTTP2-Settings: AAMAAABkAAQAAP__' TARGET/ -o /dev/null`
**失败分支**：返回 200 且无 `Upgrade` 头时，改试 `Upgrade: H2C`、`Connection: keep-alive, Upgrade` 等变体，并换 `--http2-prior-knowledge` 直接探后端。

### Step 2：构造原始升级报文

**目的**：绕开 curl 对 `Connection` 的自动改写，拿到真实字节级响应。
**命令**：用 Python 原始 socket 发送 `GET / HTTP/1.1` + 四个升级头，读 4096 字节并只打印头部。
**失败分支**：若连接被立即 RST，说明前置拒绝未知方法或头，改用 `HEAD` 或带 `Host` 的绝对 URI 形式；若超时则前置在等满 CL。

### Step 3：验证连接复用与走私槽

**目的**：确认 101 之后同一 socket 能承载第二条请求。
**命令**：同连接先发升级请求，再发 `GET /admin`，比较两次响应的 `Server`、`Date`、`Content-Length`。
**失败分支**：第二次无响应时，补发连接前导 `PRI * HTTP/2.0` 与空 SETTINGS 帧；仍无响应则后端 101 后主动断连，走私不成立。

### Step 4：把隐藏请求指向内网资产

**目的**：验证走私槽能否访问前置不可达的端口与路径。
**命令**：在帧内 `:authority` 写 `127.0.0.1:8080`、`:path` 写 `/server-status`，观察返回体是否含 `Apache Server Status` 之类特征。
**失败分支**：返回 404 时逐个试 `/actuator/env`、`/debug/pprof`、`/metrics`；全部 404 说明后端不是管理面，转 Step 5 固化探测结论。

### Step 5：固化为脚本并采集判据

**目的**：把一次性手工请求变成可复跑脚本，同时记录可用于写报告的判据。
**命令**：脚本内固定帧布局，循环 3 次同一连接请求，落盘原始响应与时间戳。
**失败分支**：结果不稳定时降低并发、关闭 Nagle（`TCP_NODELAY`），并核对 HPACK 动态表是否被前序请求污染。

## 常见变体与绕过

- **大小写与空格混淆**：`Upgrade: H2C`、`Connection: upgrade , HTTP2-Settings` 触发不同解析路径；判据是 101 与 400 的分布变化。
- **重复头夹带**：同时发两条 `Upgrade`，一条 `h2c` 一条 `websocket`，取前端白名单命中的那条；判据是前置放行而后端仍升级。
- **连接令牌混排**：`Connection: keep-alive, Upgrade` 让部分反代只识别 keep-alive；判据是响应仍带 `Connection: keep-alive` 却出现 101。
- **非法 SETTINGS 探针**：故意用超长或非法 base64 触发 400，用于确认头已穿透；判据是 400 由后端而非前置返回。
- **CL.TE 与 h2c 叠加**：先用 CL.TE 制造错位再触发升级，放大隐藏字节；判据是两次错位后响应体出现拼接痕迹。
- **WebSocket 头伪装**：同一路径同时接受 `Upgrade: websocket`，用 ws 升级绕过 h2c 白名单；判据是 101 后返回二进制帧。
- **前置声明后端不支持**：Envoy 声明了 `upgrade_configs` 但后端是纯 1.1，101 后静默断连；判据是升级后立刻 FIN。
- **HTTP/3 Alt-Svc 干扰**：响应带 `Alt-Svc: h3` 时客户端可能改走 UDP，掩盖 TCP 侧走私；判据是强制 `--http1.1` 后现象复现。

## 工具与脚本模板

- `curl --http1.1 -H 'Upgrade: h2c'`：最简升级探针，务必加 `-v` 看完整响应头。
- `curl --http2-prior-knowledge`：跳过 Upgrade 直接发前导帧，用于区分前置阻断与后端不支持。
- `h2cSmuggler`：现成的 h2c 走私探测器，支持指定目标路径与内部 host。
- `nghttp`：命令行 HTTP/2 客户端，可手工指定 `:authority` 与 `:path`，验证帧层可达性。
- `h2spec`：协议一致性测试，用来确认后端 h2c 实现是否严格，宽松实现更容易被构造帧打穿。
- `websocat`：对照 WebSocket 升级行为，判断前置是否只放行 ws 而拦 h2c。
- `tcpdump -i any -A -s0 port 80`：抓原始字节，确认前置实际转发了哪些头。
- `nmap -sV -p 8080,9000,50051`：发现同机明文端口，为走私槽挑选目标。
- `docker`：本地搭 nginx + Go h2c 复现环境，验证配置差异。
- `Burp Repeater`：开启 HTTP/2 支持后逐字节改包，适合观察 101 边界。
- `mitmproxy`：脚本化改写 `Upgrade` 头，批量测试不同前置组合。
- `socat - TCP:TARGET:80`：交互式发原始字节，适合手工微调 `Content-Length` 与帧头。

```python
import socket, base64
settings = base64.urlsafe_b64encode(b"\x00\x03\x00\x00\x00\x64").rstrip(b"=")
req = (b"GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade, HTTP2-Settings\r\n"
       b"Upgrade: h2c\r\nHTTP2-Settings: " + settings + b"\r\n\r\n")
s = socket.create_connection(("127.0.0.1", 80), 5)
s.sendall(req)
print(s.recv(4096).split(b"\r\n\r\n")[0].decode("latin-1"))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 101 返回后无任何数据 | 后端在等 HTTP/2 连接前导 | 补发 `PRI * HTTP/2.0` 前导与空 SETTINGS 帧 |
| curl 复现不出 101 | curl 自动改写 `Connection` 头 | 改用原始 socket 发送字节 |
| 本地成功线上失败 | 线上前置剥离了 `Upgrade` | 逐跳比对 `Via` 与 `Server` |
| 400 Invalid HTTP2-Settings | 头已透传但载荷非法 | 换成合法 SETTINGS 的 base64url 编码 |
| 连接被立刻关闭 | upstream 禁用了 keep-alive | 先验证 `Connection: keep-alive` 是否生效 |
| 日志只有一条记录 | 隐藏请求未进前置 access log | 以 upstream 日志与 `$connection_requests` 为准 |

- 验证：用 `tcpdump` 同时抓前后端两侧，确认前置转发的字节数与后端解析的字节数是否一致。
- 验证：同一 socket 连发三次请求，观察第 2、3 次响应的 `Date` 是否连续，判断连接是否真的复用。
- 验证：把 `HTTP2-Settings` 换成非法值，若返回 400 则证明头穿透，若返回 200 则前置已剥离。
- 验证：在帧内写入不存在的 `:authority`，若返回 421 或 502 说明帧被真正解析，而非被当垃圾丢弃。
- 验证：对比 `--http2-prior-knowledge` 与 Upgrade 两条路径的响应，二者都通说明后端 h2c 完整可用。

## 进阶方向

- HPACK 动态表在跨流复用时的索引污染如何被利用，能否构造出跨请求的头字段注入。
- 流号耗尽与 `GOAWAY` 边界：前端连接池在什么条件下会把升级后的连接重新分配。
- Envoy 的 `upgrade_configs` 与 `http2_protocol_options` 组合是否存在降级路径，尤其是 `allow_connect` 打开时。
- gRPC-Web 转换层与 h2c 的叠加：能否用一条 HTTP/1.1 请求触发后端 gRPC 调用并回读响应。
- 检测侧：基于连接指纹（帧大小分布、SETTINGS 参数）识别走私流量，而非依赖头名匹配。
- HTTP/3 与 `Alt-Svc` 的协议错位是否形成新的走私面，特别是 UDP 与 TCP 双栈场景。
- 主流反代后续版本对 101 的处理变更，是否存在「升级即断连」的默认加固。
- 反代连接池的实现差异（nginx upstream keepalive、Envoy 的 per-host connection pool）如何影响走私槽命中率。

## 参考来源

- RFC 7540 §3.2：HTTP/2 的 h2c 升级机制与 `HTTP2-Settings` 语义
- RFC 9113：HTTP/2 现行规范，取代 7540 的升级章节
- RFC 7541：HPACK 头压缩，伪头与动态表索引规则
- nginx 官方文档：`proxy_http_version`、`proxy_set_header` 与 Upgrade 透传
- Envoy 官方文档：`upgrade_configs` 与 h2c 升级配置
- h2cSmuggler 研究：h2c 升级走私的公开利用手法与检测思路
