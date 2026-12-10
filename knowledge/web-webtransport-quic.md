---
title: "CTF Web - WebTransport 与 QUIC 服务攻击面"
categories: ["web"]
topics:
  - "WebTransport over HTTP/3"
  - "QUIC 握手与 0-RTT"
  - "datagram 与 stream"
  - "会话恢复攻击"
  - "HTTP/3 部署指纹"
  - "连接池与会话固定"
signals:
  - "目标只开放 UDP 且服务是 HTTP/3 或 WebTransport"
  - "页面 JS 中出现 WebTransport、quic、datagram 字样"
  - "Alt-Svc 头宣告 h3 端点"
  - "要求绕过基于 TCP 特征的 WAF/频率限制"
  - "题目后端出现 aioquic、quic-go、nghttp3 等实现"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - WebTransport 与 QUIC 服务攻击面

> **适用版本**：HTTP/3 (RFC 9114)、QUIC (RFC 9000)、WebTransport W3C 草案；各实现（aioquic/quic-go/nginx) 行为差异需实测
> **最后更新**：2026-12-09
> **覆盖**：QUIC 握手与 0-RTT、WebTransport 会话建立、datagram/stream 混用、Alt-Svc 与部署指纹、会话恢复与重放、CTF 攻击面
> **参考**：RFC 9000/9114/9001、W3C WebTransport 草案、AIOHTTP/aioquic 文档

**与既有文章的分工**：`web-request-smuggling-classic.md` 走 HTTP/1.1 与 h2c 走私；本文专攻 HTTP/3/QUIC/WebTransport 这一新协议层的攻击面。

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

**信号一：全端口 TCP 扫不出东西，但目标说明里提到 UDP、h3 或"新协议"。**
先做 UDP 探测而不是继续扫 TCP。`nmap -sU -p 443,8443,4433 <host>` 配合 `nc -u` 手发垃圾字节，看是否有 ICMP port unreachable（无回应通常意味着端口开放且被监听）。
UDP 扫描慢且不可靠，务必加 `--max-retries 1 --host-timeout 60s` 限时；判定"开放"依赖应用层回应而非 ICMP，最稳的是直接发一个 QUIC Initial 看是否回 Version Negotiation 或 Retry。

**信号二：响应头里出现 `Alt-Svc: h3=":443"` 或 `Alt-Used: h3`。**
这说明服务端已经部署 h3，且很可能同一业务在 TCP 与 UDP 上共享路由。把同一路径用 `curl --http3-only` 重打一遍，比较状态码与响应体差异——差异处就是 h3 分支的独立逻辑。

**信号三：前端 JS 里出现 `new WebTransport(`、`datagram`、`serverCertificateHashes`。**
基本可确定攻击面在应用层会话建立，而不是纯协议层。优先在浏览器 DevTools 的 Network → 协议列看到 `h3`，再看 CONNECT 请求的 `:protocol` 值。

**信号四：题目明确要求"绕过 WAF"、"绕过按 IP 的限流"、"高频请求"。**
这是连接迁移与 datagram 的典型用武之地：传统 WAF 只看 TCP 流，QUIC 的 UDP 语义和 CID 迁移都能绕开"同连接同 IP"的假设。

**信号五：源码或依赖清单里出现 `aioquic`、`quic-go`、`nghttp3`、`quiche`、`lsquic`。**
实现决定了可利用细节（是否接受 0-RTT、是否校验 Origin、tp 指纹），先定版本再定打法。

Triage 决策（按序命中即停）：

1. 有 `Alt-Svc` 或明确 h3 说明 → 直接进 Step 1 验证 UDP 可达，不要浪费时间在 TCP 侧。
2. JS 里有 WebTransport → 进 Step 3，重点看会话建立时的鉴权与 Origin。
3. 题目强调重放/重复领取/计数 → 进 Step 5 的 0-RTT 面。
4. 题目强调高频、封 IP、限流 → 进 Step 5 的连接迁移面。
5. 以上都不成立，只剩"识别实现/版本" → 进 Step 2 做指纹比对即可收工。

**动手前的环境准备**：

- 客户端：`curl` 需带 h3 支持（`curl -V | grep HTTP3`），否则用 `ngtcp2-client` 或 `quiche-client` 兜底。
- Python：`pip install aioquic` 即可拿到完整 QUIC/WebTransport 客户端与服务端示例，改两行就能发包。
- 抓包：`tcpdump` + Wireshark（QUIC 解析开版本列表与 tp），或直接设 `QLOGDIR` 导出 qlog。
- 浏览器：Chrome 对 `serverCertificateHashes` 支持较好，Firefox 行为不同，跨站实验优先用 Chrome。
- 时间盒：协议层排查给 15 分钟，没通就先回应用层看业务逻辑，CTF 多数分数不在握手细节上。

**一条判据**：能用 TCP 拿到的响应，通常没必要走 h3；h3 的价值只在于"TCP 侧被拦"或"该分支独有逻辑"这两种情况。

## 核心知识点

### 1. QUIC 握手：TLS 1.3 内嵌与 Initial 包

TLS 1.3 被塞进 QUIC 的 CRYPTO 帧，没有 TCP 之上的 TLS record 层，攻击者面对的是 QUIC 自己的包结构：Long Header 下的 Initial / 0-RTT / Handshake / Retry。

- **Initial 包天然可解**：初始密钥由客户端首个包的 DCID 经 HKDF-Extract 派生，salt 是版本常量，抓首个 Initial 即可还原 ClientHello（SNI、ALPN、版本列表）。
- **Retry 会换密钥**：服务端用 Retry 校验源地址时会下发新 SCID，客户端必须用它重算 Initial 密钥；抓包脚本要跟进这次切换，否则后续包全解不开。
- **Connection ID 是路由不是身份**：源地址变了只要 CID 不变连接就能续，这正是"迁移绕过 IP 封禁"的根。
- **HTTP/3 只是 ALPN 上的应用层**：ALPN 为 `h3`，头部用 QPACK 压缩，基于文本的 h2 走私思路不能直接照搬。

```python
import hmac, hashlib

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()

# RFC 9001: initial_secret = HKDF-Extract(initial_salt, client_dst_connection_id)
# 再 Expand-Label 出 client_initial_secret -> key / iv / hp，即可解 Initial
# 抓到首个 ClientHello 后，SNI 与版本列表就是指纹的第一手材料
```

失败分支：握手长期停在 Initial 没有 Handshake，多半是 UDP 被中间设备丢弃或限速；换源地址、换端口重试，或退回 TCP 的 h2 路径确认业务本身可用。

### 2. 0-RTT 与会话恢复的重放面

0-RTT 允许客户端在首个 flight 就携带应用数据（early data），省一个 RTT，代价是这段数据**可被原样重放**。

- **重放面**：录下 0-RTT flight 重发，服务端若没有 anti-replay（单次票据、时间窗、seen-token 缓存）就会重复执行，等于免费重放一次请求。
- **依赖实现**：aioquic 对 early data 较宽松；quic-go 会按票据有效期与 anti-replay 策略拒收；nginx 需显式 `ssl_early_data on` 才接受。所以"能不能重放"必须实测，不能看 RFC 想当然。
- **票据即凭证**：NewSessionTicket 携带 PSK，票据泄露等价于会话恢复权；CTF 常把票据塞进 cookie 或 localStorage 让选手去偷。
- **与幂等性无关**：POST 的 0-RTT 重放照样执行，业务侧去重若只认 request-id，改一个字节就绕过。

```python
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
cfg.session_ticket = open("ticket.bin", "rb").read()  # 复用上次的 NewSessionTicket
# connect(..., session_ticket=...) 后首包即带 early data
# 服务端是否接受决定这次重放成不成
```

失败分支：服务端回 425 Too Early 或直接丢弃 early data 时，退回 1-RTT 正常握手，把"重放"下沉到应用层——重复提交、重复领取往往同样有效。

### 3. WebTransport 会话建立

WebTransport 是 HTTP/3 上的双向多路复用通道，浏览器侧 `new WebTransport(url)` 底层是一条扩展 CONNECT，`:protocol` 需为 `webtransport`（h3 草案里用 `sec-webtransport-http3-draft`）。

- **建立条件**：服务端必须回 2xx 且 `:protocol` 匹配，否则 `wt.ready` reject；自签证书要靠 `serverCertificateHashes` 放行，这给了"固定指纹"型题目入口。
- **Origin 是应用层责任**：协议不强制校验 Origin，服务端忘了比对，任何站点都能跨站建会话——WebTransport CSRF 的核心。
- **会话与流**：一条会话可开多条 bidi/uni stream，也可发 datagram；会话关闭后流全废，但服务端状态未必清理（可重连续用旧 session id）。
- **鉴权位置**：token 常放 URL query（进日志）或首个 stream（可被并发流抢跑），两者都能做出越权。

```js
const wt = new WebTransport("https://target/wt", {
  serverCertificateHashes: [{ algorithm: "sha-256", value: hashBuf }],
});
await wt.ready;                          // 服务端回 2xx 且 :protocol 匹配才算成功
const s = await wt.createBidirectionalStream();
// 并发开流时服务端若不按到达顺序读 token，就能抢跑越权
```

失败分支：`wt.ready` 一直 reject 时先用 `curl --http3-only` 手动发 CONNECT 看状态码与 `:protocol` 回显，区分是 TLS 证书问题还是服务端拒绝会话。

### 4. datagram 与 stream 的差异与混用

- **datagram 不可靠且无流控**：只受拥塞控制，丢包不重传，长度上限由 `max_datagram_frame_size` 协商；它绕开了所有"基于 TCP 有序字节流"的假设，WAF 的分片重组、按连接计费的限流都会失效。
- **stream 有流控但可并发**：`initial_max_streams_bidi` 决定并发上限；一次开满、每条流只塞半个请求，可让按"连接数"计数的限流失效。
- **混用的陷阱**：同一逻辑请求一半走 stream、一半走 datagram，服务端重组代码常有长度/顺序假设漏洞，出越界或类型混淆。
- **洪泛触发逻辑 bug**：海量小 datagram 让每个包都触发一次回调，回调里的未加锁计数器或 DB 写入会打出竞态。

**实操取舍**：拿不准服务端怎么处理 datagram 时，先发一条长度恰好等于协商上限的包，再发一条超限包。响应分别是"正常处理"与"连接被 close（`PROTOCOL_VIOLATION`）"，这一对观察就能反推出它是走 datagram 分支还是回落成流。

```python
# 假设已持有 aioquic 的 QuicConnection 对象 conn
for _ in range(4096):
    conn.send_datagram(b"\x00" * 1200)      # 不可靠，无流控，只受拥塞控制
for _ in range(1000):
    sid = conn.get_next_available_stream_id()
    conn.send_stream_data(sid, b"A" * 16, end_stream=False)  # 打满并发流上限
```

失败分支：服务端未协商 datagram（tp 里没有 `max_datagram_frame_size`）时 `send_datagram` 直接抛错，此时改走多流并发，用流数量而非包数量施压。

### 5. Alt-Svc 与 HTTP/3 部署指纹

- **发现**：`Alt-Svc: h3=":443"; ma=86400` 宣告同源 h3 端点，`Alt-Used` 回显实际走哪条；没有 Alt-Svc 也可能直接支持 h3，需主动探测。
- **探测**：`curl --http3-only` 成功且 `%{http_version}` 为 3 即确认；失败要区分 UDP 被封还是 ALPN 不匹配。
- **指纹维度**：支持版本列表、Initial 包长与填充、`transport parameters` 的顺序与取值、CC 算法、Retry 策略、错误码文案。
- **实现差异**：quic-go 的 Initial 常填至 1200 字节且 tp 顺序稳定；nginx 依赖 quiche/OpenSSL 组合，tp 更保守；aioquic 常显式带 `max_datagram_frame_size`，且 tp 里能看到 asyncio 风格的默认值。

**为什么指纹在 CTF 里有用**：题目常把"识别出后端实现并说出理由"本身当成一问，或者把漏洞绑定在某个实现的特有行为上（例如只有 aioquic 才接受某种畸形 datagram）。先归类实现，再去翻对应 issue，命中率远高于盲打。

```bash
ngtcp2-client --version ; quiche-client --help    # 确认本地工具链版本
curl --http3-only -sS -o /dev/null -w '%{http_version}\n' https://target/
# 抓到首个 Initial 后比对版本列表与 transport parameters 顺序即可归类实现
```

失败分支：curl 未编译 h3 支持时会静默回落到 h2 或报 "HTTP/3 not supported"，别把它误判成"服务端不支持 h3"；换 ngtcp2 或 quiche 客户端复核。

### 6. 攻击面汇总

- **0-RTT 重放改状态**：重放带副作用的 early data，绕过只增不减的计数或重复领奖。
- **Origin/协议校验缺失**：跨站建 WebTransport 会话，或未严格校验 `:protocol` 导致普通 h3 请求被当会话处理。
- **连接迁移绕过封禁**：同一 CID 换源 IP 继续跑，绕过按 IP 的封禁与频率限制，也能打穿"同连接"的速率假设。
- **放大反射**：伪造源地址触发大响应（证书链 + tp 体积），纯 UDP 无需握手即可反射。
- **资源耗尽**：开满并发流叠加 datagram 洪泛，单进程 asyncio 服务最易被打挂。

```bash
h3spec --host target --port 443      # HTTP/3 一致性/健壮性探测，看服务端异常响应
# 迁移验证：保持 CID 不变，从另一源 IP 续发同一连接的包，观察是否被接受
# 反射验证：伪造源地址发 ClientHello，比较请求与响应体积得到放大倍数
```

失败分支：迁移后连接被立刻关闭，说明服务端绑定了四元组或做了地址校验（RFC 9000 允许），此时改用"多连接轮换 IP"而非迁移。

## 攻击链与解题流程

下面五步是一条从"确认端点"到"拿到结果"的主干路径，实际比赛里多数题目在第 3 或第 5 步就能见分晓。每步都按"目的 → 命令 → 失败分支"组织，失败时不要硬钻，直接按分支里给的方向切换。

### Step 1：确认 h3 端点存活

**目的**：把"有 UDP 服务"从猜测变成事实，拿到可用端点与端口。

**命令**：`nmap -sU -p 443,8443,4433 target` → `curl --http3-only -k -sS -o /dev/null -w '%{http_version}\n' https://target/` → 失败则 `nc -u target 443` 手发垃圾字节看回应。

**判据**：`http_version` 输出 `3` 且 TLS 校验通过，即端点可用；输出 `2` 说明客户端回落，不能作为"支持 h3"的证据。

**失败分支**：UDP 全无回应但 TCP 正常，说明 h3 只在特定 Host/SNI 上启用，把 SNI 换成题目域名再试；仍不行则本题不走协议层。

### Step 2：解密 Initial 做实现指纹

**目的**：确定后端是实现细节（aioquic / quic-go / nginx），为后续选打法。

**命令**：`tcpdump -i any -w h3.pcap udp port 443` 抓包，Wireshark 协议偏好设 QUIC 查看版本列表与 transport parameters；无 GUI 时用脚本按 DCID 派生密钥解 Initial，导出 tp 字段比对。

**对比表**：把下列字段抄成一行做"指纹向量"，与已知实现对齐即可归类。

- 版本列表：`0x00000001`（v1）与 `0x6b3343cf`（v2）的组合暴露实现年代。
- tp 顺序与取值：`initial_max_streams_bidi`、`max_idle_timeout`、`max_udp_payload_size` 的默认值差异明显。
- Initial 包长：是否填至 1200 字节、PADDING 放置位置。
- Retry 策略：是否发 Retry、Retry 里 token 长度。

**失败分支**：包全是 Short Header（1-RTT）解不开，说明工具在握手后才开始抓；重启客户端并确保从首个 Initial 开始录。

### Step 3：建立 WebTransport 会话并测 Origin

**目的**：确认会话能否建立，以及服务端是否校验 Origin/鉴权。

**命令**：浏览器控制台 `new WebTransport("https://target/wt")`；再用另一 origin 的页面发同样请求，或把 `Origin` 头改成 `null`、改成 `https://evil.example`，看 `wt.ready` 是否仍 resolve。

**判定顺序**：先看会话是否建立（2xx + `:protocol`），再看是否鉴权（无 token 能否读写），最后看是否校验 Origin（跨站能否建）。三者任一缺失就是可利用点，按"建立 → 鉴权 → Origin"的代价从小到大优先试。

**失败分支**：一直 reject 时用 `curl --http3-only -X CONNECT` 手发，检查 `:protocol` 是否被回 2xx；若服务端要求 token，先走正常流程拿 token 再重放。

### Step 4：在会话内构造 datagram/多流请求

**目的**：利用协议语义绕过基于 TCP 的校验与限流。

**命令**：aioquic 客户端里循环 `send_datagram`，并发 `createBidirectionalStream` 至 `initial_max_streams_bidi` 上限；把同一业务请求拆到多条流上发送，观察服务端重组结果。

**施压策略**：小包高频用于打竞态，大包低配用于打解析；两条路线不要混在同一个测试里，否则失败时无法归因。记录服务端返回的错误码（`H3_REQUEST_REJECTED`、`H3_INTERNAL_ERROR`），它往往直接指向崩溃点。

**失败分支**：服务端对 datagram 有长度校验（如固定 64 字节）时按协商值裁剪；并发流被立即 reset 说明触发了 `max_streams` 限制，改为串行多连接。

### Step 5：0-RTT 重放或连接迁移取结果

**目的**：拿到 flag 或绕过封禁。

**命令**：保存 NewSessionTicket 后重放 early data flight（`cfg.session_ticket` 复用）；或保持 CID 从另一源 IP 续发请求。重放注意观察是否出现"第二次副作用"。

**失败分支**：服务端 anti-replay 生效（回 425 或直接丢弃）时，改测应用层重放；迁移被拒时改多连接轮换出口 IP。

**成功标志**：重放后返回体与首次不同（计数 +1、flag 出现、状态变为已领取），或迁移后仍能读到只对"原连接"开放的数据。若两次响应完全一致，说明服务端做了幂等去重，此时应转向"换票据再重放"而非继续重发同一 flight。

## 常见变体与绕过

- **只封 TCP 不封 UDP**：WAF 部署在 TCP 前置，h3 流量直连后端。把攻击请求整体搬到 h3 就能绕过全部规则。
- **Origin 校验写成 `startsWith`**：`https://target.com.evil.com` 能过前缀判断，注意构造同前缀域名。
- **session id 可预测**：服务端用自增整数或时间戳做会话标识时，直接猜 id 接管他人会话。
- **datagram 当 stream 用**：服务端把 datagram 拼成流却未校验序号，插入乱序包可造成内容错位或截断。
- **QUIC 版本降级**：服务端支持 draft 版本时，用旧版本触发不同的 tp 校验路径，绕过新版本上的修复。
- **票据不绑定客户端**：NewSessionTicket 未与 IP/UA 绑定，跨机器复用票据即可冒充他人恢复会话。

变体的组合顺序也有讲究：先试"零成本"的（改 Origin 头、换 SNI、换端口），再试"要抓包/要写脚本"的（重放、迁移、洪泛）。原因是前者失败不影响后续判断，后者一旦把服务端打挂，整题就再没有观测窗口了——CTF 里因为过早洪泛把容器打崩而丢分的案例很多。

另一个容易被忽略的变体是**协议混用**：服务端同时监听 TCP 与 UDP，但两条路径的鉴权中间件不同。常见形态是 TCP 侧挂了完整 WAF，UDP 侧只做 TLS 就直通业务。把任意越权请求整体搬到 h3 上重放，往往不需要任何协议知识就能拿到结果——这也是"先确认 h3 端点存活"被排在第一步的原因。

## 工具与脚本模板

- `curl --http3-only -k -v URL`：最快验证 h3 与查看响应头，编译需 ngtcp2 支持。
- aioquic：`examples/http3_client.py`、`examples/webtransport_client.py` 是最省事的脚本底座，改 `session_ticket` 即可做重放。
- ngtcp2 / quiche：`ngtcp2-client`、`quiche-client` 用于交叉验证指纹与发包构造，适合 curl 不支持时兜底。
- h3spec：HTTP/3 一致性与健壮性探测，能快速看出实现是否对畸形帧有异常反应。
- Wireshark + qlog：把 `QLOGDIR` 打开导出 qlog，按事件时间线还原握手与流控细节。
- 抓包侧：`tcpdump -i any -w h3.pcap udp port 443` 起步，务必从首个 Initial 开始录。

用 aioquic 起一个最小 WebTransport 服务端来做本地对打，是最省时间的自测方式：把题目给的容器换成自己写的 handler，先确认利用链在本地成立，再去打线上。这样能排除"证书不受信""端口没通""Origin 判断写错"等环境噪音，把注意力留给真正的逻辑漏洞。

发包脚本建议统一入口：读一个 `config.json`（目标、SNI、端口、是否带票据、并发度），用 CLI 切换模式，而不是每次改代码。比赛里通常要反复调参数几十次，一个参数化入口能省下大量时间。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 默认 h3 在 443 | 扫 443 无果就放弃 | 先读 Alt-Svc 的端口，再试 8443/4433/自定义端口 |
| 看到加密就收手 | Initial 内容不可读 | Initial 密钥由 DCID 派生，抓首包即可解 |
| 只扫 TCP | 报告"无服务" | 补 `nmap -sU`，UDP 无回应也可能是开放 |
| 用默认 curl 测 h3 | 实际走了 h2 | 必须 `--http3-only`，并核对 `http_version` 输出 |
| 重放一次失败就下结论 | "不可重放" | 换票据、改时间窗、确认 anti-replay 粒度后再判 |
| 假设协议会校验 Origin | 跨站请求直接成功 | 协议不校验，安全性全靠服务端代码 |

## 进阶方向

- 读 RFC 9001 的密钥派生细节，自己实现 Initial 解密，摆脱对 Wireshark 的依赖。
- 研究各实现的 transport parameters 默认值表，做成指纹库，实现"看一眼 tp 就知道后端"。
- 分析 QPACK 动态表的跨请求状态污染，探索头部注入类问题在 h3 上的新形态。
- 关注 WebTransport 的 `serverCertificateHashes` 校验实现，指纹固定场景下常有证书校验绕过。
- 用 qlog 做时序分析，定位服务端在流控与 datagram 处理上的竞态窗口。

## 参考来源

1. RFC 9000: QUIC: A UDP-Based Multiplexed and Secure Transport — https://www.rfc-editor.org/rfc/rfc9000 （访问于 2026-12-09）
2. RFC 9114: HTTP/3 — https://www.rfc-editor.org/rfc/rfc9114 （访问于 2026-12-09）
3. RFC 9001: Using TLS to Secure QUIC — https://www.rfc-editor.org/rfc/rfc9001 （访问于 2026-12-09）
4. W3C WebTransport Editor's Draft — https://w3c.github.io/webtransport/ （访问于 2026-12-09）
5. aioquic: QUIC and WebTransport implementation in Python — https://github.com/aiortc/aioquic （访问于 2026-12-09）
6. nginx ngx_http_v3_module — https://nginx.org/en/docs/http/ngx_http_v3_module.html （访问于 2026-12-09）
