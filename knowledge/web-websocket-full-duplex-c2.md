---
title: CTF Web - WebSocket 全双工信道
categories: ["web"]
topics: ["WebSocket C2", "全双工信道", "帧内加密", "心跳伪装", "WAF 可见性"]
signals: ["多个连接复用同一 Sec-WebSocket-Key", "Sec-WebSocket-Protocol 是站点未注册的子协议", "连接时长呈双峰：小于 2 秒与大于 30 分钟", "帧 opcode 以 binary 为主且 payload 长度固定分桶", "permessage-deflate 协商出 client_max_window_bits=15 且缺少 no_context_takeover", "ping/pong 周期与业务心跳同频但 payload 恒为空", "WAF 日志只有 Upgrade 握手记录，升级后无帧级日志", "同一 cookie 的普通 HTTP 请求数骤降而并发连接数恒定"]
load_when: "当需要在 Web 入口建立低延迟双向通道，或需要判断某段 Upgrade 流量是否为 WebSocket 全双工 C2 时加载。"
---

# CTF Web - WebSocket 全双工信道

> **适用版本**：RFC 6455（2011）基线；permessage-deflate 见 RFC 7692（2015）；HTTP/2 WebSocket 见 RFC 8441（2018）；具体网关支持度以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：Upgrade 握手伪装、帧内加密与分片、心跳同频、代理/WAF 的帧级可见性边界与连接侧检测。
> **参考**：RFC 6455、RFC 7692、RFC 8441、MDN WebSockets API、OWASP WebSocket Security Cheat Sheet。
> **边界**：与 `knowledge/web-websocket.md` 的分工：该文讲握手鉴权、CSWSH 与升级走私（攻击面），本文讲「升级后建立长连接 C2 信道」的形态、心跳伪装与检测点。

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

1. **Sec-WebSocket-Key 复用**：RFC 6455 要求客户端随机选择 16 字节并 Base64，正常浏览器每个连接都不同。多个连接出现同一 Key，说明客户端是脚本或连接池复用了握手参数，服务端不会校验，但流量侧是强信号。
2. **子协议未注册**：`Sec-WebSocket-Protocol` 声明的值在服务端 `ServerEndpointConfig`、Spring `WebSocketHandler` 或 Nginx 配置里找不到对应注册，却仍返回 101。说明服务端对子协议不做白名单，或客户端在探测。
3. **连接时长双峰**：正常业务 WebSocket 多为「页面打开期间保持、关闭页面即断开」（分钟级），C2 信道常出现「秒级探测连接 + 数小时常驻连接」的双峰分布。按 session 画连接时长直方图即可区分。
4. **opcode 分布异常**：正常业务以 text（0x1）为主，C2 常以 binary（0x2）为主，且 payload 长度集中在 64/256/1024 等分桶边界，说明做了固定块封装。
5. **压缩参数异常**：`permessage-deflate` 协商出 `client_max_window_bits=15`、`server_max_window_bits=15`，同时缺少 `server_no_context_takeover`，会让压缩上下文跨消息保留，既是带宽优化也是指纹。
6. **心跳同频**：ping（0x9）/pong（0xA）间隔与站点业务心跳完全一致（例如都是 25s），但 payload 恒为空。正常库的心跳往往带时间戳或递增序号。
7. **WAF 只见握手**：访问日志有 `101 Switching Protocols`，之后同一连接的帧内容在 WAF/网关日志里完全缺失。多数云 WAF 只解析握手，升级后的字节流直接透传。
8. **HTTP 请求数骤降**：同一 cookie 升级前每分钟数十个 XHR，升级后普通 HTTP 请求数降到接近零，但 TCP 连接数保持恒定。说明业务交互被搬进了帧里。
9. **响应头特征**：`Upgrade: websocket`、`Connection: Upgrade`、`Server` 头与站点其他响应不一致（例如业务是 Nginx 而升级响应来自 Java 容器），指向独立部署的端点。
10. **掩码方向错误**：客户端到服务端的帧未掩码，或服务端到客户端的帧被掩码。RFC 6455 明确要求前者必须掩码、后者必须不掩码，违反者多为自研客户端或中间人重放工具。

## 核心知识点

### 握手层：可伪造的请求配件

WebSocket 握手是一个「带 Upgrade 的 HTTP/1.1 请求」，可伪造的配件包括：

- **路径**：`/ws`、`/socket.io/`、`/api/v2/stream` 等真实业务路径，越像业务越好。
- **Origin**：浏览器会带，脚本可任意设置。服务端若只校验 Origin 前缀，可用同域子域或 `null` 绕过。
- **Cookie**：复用被盗会话最可信；自建账号会留下「新账号立即建长连接」的异常。
- **Sec-WebSocket-Protocol**：可声明业务已有的子协议（如 `graphql-ws`、`stomp`、`mqtt`），让握手看起来像正常业务。
- **Sec-WebSocket-Extensions**：声明 `permessage-deflate` 可让帧内容被压缩，进一步降低字节熵的可读性。
- **User-Agent / Accept-Language**：与站点真实用户分布对齐，别用 `python-requests` 默认值。

握手阶段是 WAF 唯一能完整看到的阶段，所以「握手像业务、帧内随便」是这条通道的基本分工。代价是握手参数一旦被规则命中，整条连接被拒绝，需要准备多套握手模板轮换。

### 帧层：opcode、掩码与分片

RFC 6455 的帧头是 2–14 字节：

| 字段 | 长度 | 语义 |
| --- | --- | --- |
| FIN | 1 bit | 是否为消息最后一帧 |
| RSV1–3 | 3 bit | 扩展位，permessage-deflate 用 RSV1 |
| opcode | 4 bit | 0x0 续帧、0x1 text、0x2 binary、0x8 close、0x9 ping、0xA pong |
| MASK | 1 bit | 客户端到服务端必须为 1 |
| payload len | 7/7+16/7+64 bit | 126 表示后跟 2 字节，127 表示后跟 8 字节 |
| masking key | 0 或 4 字节 | MASK=1 时存在 |

C2 信道常把控制帧和数据帧混在一起：用 ping/pong 维持连接，用 binary 承载密文，用 close 帧传递「任务结束」语义。分片（FIN=0 + continuation）可以把一条大消息拆成多个小帧，规避「单帧大小」阈值；代价是重组逻辑复杂，且分片模式本身是统计特征。

### 加密分层：帧内信封与密钥协商

TLS 已经保护了传输层，但 C2 仍在帧内再加一层，原因有三：

1. **WAF/代理终止 TLS**：企业网关常做 TLS 卸载，帧内容在网关侧是明文；帧内加密让网关看到的是随机字节。
2. **密钥轮换**：每连接或每会话派生新密钥，旧流量无法解密。
3. **完整性**：AEAD 同时提供机密性与完整性，防止中间人篡改指令。

常见信封：`nonce(12B) + ciphertext + tag(16B)`，AAD 绑定连接 ID 或消息序号。密钥协商可以走握手阶段的 `Sec-WebSocket-Protocol` 携带公钥、走首个应用帧、或走带外预共享。握手阶段携带公钥最方便，但会在 WAF 日志里留下高熵子协议字符串。

### 心跳与业务节律同频

WebSocket 保活有三层：

- **TCP keepalive**：内核级，默认 2 小时，对应用不可见。
- **协议 ping/pong**：RFC 6455 控制帧，任何一端可发，另一端必须回 pong。
- **应用层心跳**：业务自己定义的 JSON 消息（`{"type":"ping"}`）。

C2 信道应把协议 ping/pong 与业务心跳对齐：如果站点业务心跳是 25s，协议 ping 也用 25s；如果业务心跳带 `seq`，pong 的 payload 也带递增序号。反过来，如果站点根本没有 WebSocket 业务，突然出现规整的 25s ping，就是明显异常。

### 中间设备对帧的可见性

| 设备/层 | 握手可见 | 帧内容可见 | 说明 |
| --- | --- | --- | --- |
| 传统反向代理（Nginx） | 是 | 仅字节流转发 | 需 `proxy_read_timeout` 足够长，默认 60s 会断 |
| 云 WAF（多数） | 是 | 通常否 | 只做握手校验与 IP/频率控制 |
| 支持 WS 检查的 WAF | 是 | 条件可见 | 需显式开启，且有帧大小/并发上限 |
| TLS 卸载网关 | 是 | 是（明文帧） | 帧内加密在这里发挥作用 |
| HTTP/2 代理（RFC 8441） | 是（CONNECT） | 视实现 | `:protocol websocket`，部分代理不支持 |
| 端点 EDR | 否 | 进程内可见 | 只能靠主机侧内存/网络钩子 |

这张表决定了对策：如果目标只部署传统 WAF，握手伪装足够；如果有 TLS 卸载 + 支持 WS 检查的 WAF，必须帧内加密并把帧大小控制在检查阈值以下；如果有 EDR，网络层伪装意义有限。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| RFC 6455 基础 WebSocket | 2011 | 服务端支持 Upgrade | 可用 |
| permessage-deflate（RFC 7692） | 2015 | 双方协商扩展 | 条件可用，部分 WAF 可解压检查 |
| HTTP/2 WebSocket（RFC 8441） | 2018 | 代理支持 `:protocol websocket` | 条件可用，Nginx/Envoy 支持度不一 |
| 子协议伪装（graphql-ws/stomp） | 通用 | 服务端不校验子协议白名单 | 可用 |
| 帧内 AES-GCM | 通用 | 双方预共享或握手协商密钥 | 可用 |
| 云 WAF 帧级检查 | 2023 后逐步上线 | 需显式开启并有大小上限 | 条件可用，以版本窗口为准 |
| 浏览器侧 WebSocket 直连 | 通用 | 目标 CSP `connect-src` 允许 | 条件可用，CSP 严格时失效 |
| 明文 WebSocket（ws://） | 通用 | 无 TLS 要求 | 已基本失效，现代浏览器混合内容拦截 |

## 攻击链与解题流程

### Step 1：探测 Upgrade 全链路支持

**目的**：确认从客户端到源站的每一跳都支持 Upgrade，并记录超时、缓冲、代理行为。

**命令**：

```bash
# 发一个最简握手，观察 101 与响应头
curl -i -N --http1.1 https://target.example/ws \
  -H 'Connection: Upgrade' \
  -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' \
  -H 'Sec-WebSocket-Key: <16字节随机值的Base64>' \
  --max-time 10
```

```bash
# 对比不同路径的握手结果，找未注册但放行的端点
for p in /ws /socket.io/ /api/stream /graphql; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --http1.1 "https://target.example$p" \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: <key>')
  echo "$p -> $code"
done
```

**失败分支**：全部返回 400/426 → 检查是否缺少 `Sec-WebSocket-Version: 13`；返回 403 → Origin 或 cookie 校验，换同域 Origin 与真实会话；返回 200 而非 101 → 中间代理吞掉了 Upgrade，尝试直连源站 IP 或换端口。

### Step 2：握手伪装与子协议选择

**目的**：让握手请求与站点真实业务不可区分，同时协商出可用的扩展参数。

**命令**：

```python
# 仅演示握手参数组织；端点、cookie 均为占位符
import base64, os
from websockets.sync.client import connect

headers = {
    "Origin": "https://target.example",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "Cookie": "session=<placeholder>",
}
ws = connect(
    "wss://target.example/ws",
    additional_headers=headers,
    subprotocols=["graphql-ws"],
    compression="deflate",
    open_timeout=10,
)
print("subprotocol:", ws.subprotocol)
```

**失败分支**：服务端拒绝子协议 → 去掉 `subprotocols` 或换成站点真实使用的值；`compression="deflate"` 导致握手失败 → 改 `compression=None`，或检查服务端是否只接受 `server_max_window_bits<=12`。

**残留证据/检测点**：握手的 `Sec-WebSocket-Key` 在多连接间重复；`Sec-WebSocket-Protocol` 的值在服务端注册表中不存在；握手请求的 `User-Agent` 与同一 cookie 的历史 UA 不一致。

### Step 3：帧内加密封装

**目的**：让帧内容对 TLS 卸载网关呈现为随机字节，同时保留可重组的分片能力。

**命令**：

```python
# 帧内信封：4 字节消息序号 + 12 字节 nonce + 密文 + 16 字节 tag
import os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def frame(seq: int, key: bytes, plain: bytes) -> bytes:
    nonce = os.urandom(12)
    aad = struct.pack(">I", seq)
    return aad + nonce + AESGCM(key).encrypt(nonce, plain, aad)

def unframe(blob: bytes, key: bytes) -> bytes:
    seq = struct.unpack(">I", blob[:4])[0]
    return AESGCM(key).decrypt(blob[4:16], blob[16:], struct.pack(">I", seq))
```

```python
# 分片发送：每片不超过 1024 字节，FIN 由库处理
def send_chunked(ws, blob: bytes, size: int = 1024):
    for off in range(0, len(blob), size):
        ws.send(blob[off:off + size])
```

**失败分支**：WAF 对 binary 帧直接阻断 → 改用 text 帧 + Base64URL，牺牲熵换兼容；单帧超过检查阈值 → 降低 `size` 到 256–512 字节；服务端对帧序有严格校验 → 把序号放进应用层消息头而非帧头。

**残留证据/检测点**：帧 payload 长度集中在固定分桶（256/512/1024）；binary 帧占比超过 95% 而站点业务以 text 为主；帧内前 4 字节呈严格递增。

### Step 4：心跳、重连与并发控制

**目的**：维持长连接、避免被空闲超时切断，同时控制并发数不触发连接数告警。

**命令**：

```python
# 仅演示心跳与重连节律，不含实际指令
import asyncio, random

async def heartbeat(ws, period=25.0):
    seq = 0
    while True:
        await asyncio.sleep(period + random.uniform(-1.5, 1.5))
        seq += 1
        await ws.ping(str(seq).encode())  # 带递增序号，贴近业务心跳
```

**失败分支**：连接被中间设备 60s 断开 → 把心跳降到 20–25s，并确认 Nginx `proxy_read_timeout`；心跳被 WAF 识别为机器流量 → 引入业务消息穿插（每 3–5 次心跳发一条业务型 JSON）；并发被限 → 单账号单连接 + 多账号分散。

**残留证据/检测点**：ping 间隔方差接近零；pong 的 payload 恒为空或恒为同一字符串；连接建立时间集中在整点/半点。

### Step 5：覆盖验证与连接侧取证

**目的**：确认 WAF/代理是否能看到帧内容，并核对连接生命周期留下的日志。

**命令**：

```bash
# 查看连接状态与持续时间（Linux）
ss -tnp state established '( dport = :443 )' | head -20
```

```bash
# 从 pcap 统计 WebSocket 帧的 opcode 分布与长度（tshark 4.x）
tshark -r ws.pcap -Y 'websocket' -T fields \
  -e frame.time_epoch -e tcp.stream -e websocket.opcode -e websocket.payload_length \
  | awk -F'\t' '{c[$3]++; s[$3]+=$4} END {for (k in c) print k, c[k], s[k]/c[k]}'
```

**失败分支**：tshark 解析不出帧 → 确认端口不是 80/443 时加 `-d tcp.port==8443,http`；只有握手没有帧 → 抓包点位于 TLS 卸载前，改在网关内侧抓；帧统计正常但业务无感 → 说明通道被下游代理缓冲，检查 `proxy_buffering` 与 `X-Accel-Buffering`。

**残留证据/检测点**：`101` 响应之后的同一 TCP 流在访问日志中无任何 HTTP 记录；连接时长与页面会话时长不匹配；同一 `Sec-WebSocket-Key` 出现在多个源 IP。

## 常见变体与绕过

1. **permessage-deflate 压缩帧**：协商 RFC 7692 扩展，帧内容先压缩再加密（或先加密再压缩，顺序取决于实现）。优点是字节数更少、熵看起来更像压缩数据；缺点是压缩上下文参数本身是指纹。
2. **HTTP/2 WebSocket（RFC 8441）**：用 `CONNECT` + `:protocol websocket` 建立，流量混在 HTTP/2 多路复用里，传统按 Upgrade 匹配的规则看不到。需要代理支持，Nginx 需 1.25+ 的 `http2` 配置，具体以版本窗口为准。
3. **子协议伪装**：声明 `graphql-ws`、`stomp`、`mqtt`、`wamp` 等真实生态子协议，让握手看起来像正常业务组件；服务端若不校验子协议，直接放行。
4. **text 帧 + Base64URL**：放弃 binary 帧，改用 text 帧承载 Base64URL 密文。牺牲熵（Base64 只有 64 个字符）换取对「binary 帧阻断」规则的兼容。
5. **分片混淆**：把一条消息拆成大量小帧，每帧 payload 随机长度（64–512），规避固定分桶特征；代价是帧头开销上升、重组逻辑复杂。
6. **ping/pong 携带数据**：把指令编码进 ping/pong 的 payload（RFC 允许 125 字节以内），数据帧只做保活。检测方若只统计 data 帧会漏掉。
7. **多连接复用**：同一页面开 2–4 条连接，分别承载控制、数据、心跳，单连接流量降低；缺点是并发连接数本身是检测点。
8. **短连接轮换**：不维持长连接，每次任务建连、传完即关，连接时长落在正常页面会话区间；代价是握手开销与「频繁重连」特征。
9. **WebSocket over 非标端口**：把端点放到 8443/9443 等非 443 端口，绕过只监控 443 的规则；缺点是防火墙对非标端口的出站限制更严。
10. **SSE/长轮询回退**：当 Upgrade 被全链路阻断时，退化为服务端推送（见相邻卡片 `knowledge/web-sse-longpoll-beacon.md`），牺牲双向性换可用性。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| websocat | 命令行 WebSocket 客户端 | `websocat -H='Origin: ...' wss://host/ws` |
| wscat | Node 版交互客户端 | `wscat -c wss://host/ws -H 'Cookie: ...'` |
| Burp Suite | 握手改包与帧重放 | 需开启 WebSocket 历史记录 |
| mitmproxy | 帧级拦截与改写 | `mitmproxy --mode regular`，支持 ws 流 |
| tcpdump | 原始抓包 | `-s 0 -w ws.pcap tcp port 443` |
| tshark | 帧解析与统计 | `-Y 'websocket' -T fields -e websocket.opcode` |
| ss | 连接状态与时长 | `ss -tnp state established` |
| Nginx | 反向代理与超时配置 | `proxy_read_timeout 3600s; proxy_buffering off;` |
| Cloudflare Analytics | 连接数与流量图 | 按 path/status 过滤 101 |
| Python websockets | 客户端/服务端原型 | `connect(..., compression="deflate")` |
| ZAP | 被动扫描 WebSocket | 需启用 WebSocket 插件 |
| Wireshark | 图形化帧分析 | 过滤器 `websocket` |

只读检测脚本（输入为连接元数据 JSONL，输出时长分布与 opcode 统计）：

```python
#!/usr/bin/env python3
# 只读分析：统计 WebSocket 连接时长、opcode 分布、Key 复用
import json, statistics, sys
from collections import Counter, defaultdict
from pathlib import Path

def main(path):
    durations, opcodes, keys = [], Counter(), Counter()
    per_session = defaultdict(list)
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        dur = float(r.get("duration_s", 0))
        durations.append(dur)
        opcodes[r.get("opcode", "?")] += 1
        keys[r.get("ws_key", "")] += 1
        per_session[r.get("session", "")].append(dur)

    if durations:
        print(f"connections={len(durations)} median={statistics.median(durations):.1f}s "
              f"p95={sorted(durations)[int(len(durations) * 0.95)]:.1f}s")
    print("opcodes:", opcodes.most_common())
    reused = {k: v for k, v in keys.items() if k and v > 1}
    print("reused_keys:", len(reused), "max_reuse:", max(reused.values(), default=0))
    for sid, ds in per_session.items():
        if len(ds) >= 3 and max(ds) > 1800:
            print(f"long-lived session {sid}: n={len(ds)} max={max(ds):.0f}s")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "ws_meta.jsonl")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 修正 |
| --- | --- | --- | --- |
| 客户端帧未掩码 | 服务端直接关闭（1002） | 抓包看 MASK 位 | 使用标准库，自研客户端按 RFC 6455 掩码 |
| 复用 Sec-WebSocket-Key | 多连接 Key 相同 | 统计握手日志中的 Key 去重 | 每连接随机 16 字节 |
| 忽略代理读超时 | 60s 后连接被断 | 看 Nginx `proxy_read_timeout` 与连接时长 | 心跳 < 超时，或调大超时 |
| 心跳过于规整 | 间隔方差接近零 | 计算 ping 间隔标准差 | 加 ±10% 抖动，混入业务消息 |
| 子协议不被支持 | 握手返回 400 或空子协议 | 对比服务端注册表 | 改用站点真实子协议 |
| 帧大小固定分桶 | payload 长度直方图呈尖峰 | 统计长度分布 | 随机化分片大小 |
| 忽略压缩上下文 | 内存增长、CPU 偏高 | 观察进程 RSS 与压缩参数 | 设置 `server_no_context_takeover` |
| 明文 ws:// | 浏览器混合内容拦截 | DevTools Console 报错 | 统一走 wss:// |

## 进阶方向

1. **HTTP/2 多路复用叠加**：把 WebSocket 帧拆到多个 HTTP/2 stream，单连接内多路并发，绕过按连接数的限制；需要代理支持 RFC 8441，兼容性是主要成本。
2. **帧内流量塑形**：按业务消息大小分布采样填充，让帧长度直方图与真实业务重合，对抗基于长度的指纹。
3. **密钥协商前移**：把 X25519 公钥放进握手子协议或首个 pong，避免首个数据帧暴露高熵；代价是握手阶段字符串异常。
4. **与 SSE/长轮询的自动降级**：探测 Upgrade 失败后自动切换推送信道，保持任务连续性；工程复杂度高，但实战中网络中间件差异极大。
5. **主机侧证据对抗**：网络层伪装对 EDR 无效，进阶需要研究进程内存中的明文窗口与帧缓冲区生命周期，参考内存扫描对抗相关卡片。

## 参考来源

- [RFC 6455: The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455.html)（访问于 2026-12-14）
- [RFC 7692: Compression Extensions for WebSocket](https://www.rfc-editor.org/rfc/rfc7692.html)（访问于 2026-12-14）
- [RFC 8441: Bootstrapping WebSockets with HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html)（访问于 2026-12-14）
- [RFC 9113: HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)（访问于 2026-12-14）
- [MDN: The WebSocket API](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API)（访问于 2026-12-14）
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)（访问于 2026-12-14）
- [Cloudflare Workers: WebSockets](https://developers.cloudflare.com/workers/runtime-apis/websockets/)（访问于 2026-12-14）
- [Nginx: ngx_http_proxy_module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)（访问于 2026-12-14）
