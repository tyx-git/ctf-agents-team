---
title: "CTF Reverse - P2P C2 无中心节点"
categories: ["reverse"]
topics:
  - "P2P 节点发现与种子"
  - "Kademlia DHT 与 KRPC"
  - "指令传播、签名与去重"
  - "NAT 穿透与可达性"
  - "连接图检测与抗打击性"
signals:
  - "样本配置含多个硬编码 IP:端口，或 router.bittorrent.com 一类 bootstrap 域名"
  - "主机出现 UDP 6881 或任意高位 UDP 端口的持续双向流量"
  - "抓包可见 bencode 消息串，如 d1:ad2:id20:、find_node、get_peers、announce_peer"
  - "无对应业务 DNS 请求，却持续与大量随机 IPv4 建立短连接，连接图呈网状"
  - "进程同时监听 UDP 端口并向外 fan-out，且不属于浏览器、游戏或更新服务"
  - "防火墙日志中同一主机对上百个目的地址的高频 UDP 会话"
  - "指令延迟随在线节点数增长，且不存在固定服务器域名"
load_when: "当样本或流量出现硬编码种子节点、bencode/KRPC 串、UDP 6881 或网状连接图，或需要判断无中心节点信道在当前出口策略与 NAT 环境下是否可行、会留下哪些可枚举痕迹时加载本文。"
---

# CTF Reverse - P2P C2 无中心节点

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100) / Ubuntu 24.04 (kernel 6.8) / macOS 15；DHT 协议以 BEP 5 为准，NAT 穿透以 RFC 5389 STUN 为准
> **最后更新**：2026-12-14
> **覆盖**：覆盖 BitTorrent DHT 寄生、自建 Kademlia、区块链与 Nostr 一类无中心取址面的节点发现、传播去重、NAT 穿透与检测；不覆盖 Tor 隐藏服务的完整搭建，也不给可对外运行的僵尸网络代码
> **参考**：BEP 5 DHT Protocol、RFC 5389 STUN、libtorrent 文档、MITRE ATT&CK T1071
> **边界**：与 `knowledge/misc-malware-analysis.md` 分工——该文负责样本通用分析与检测基线，本文只讲无中心信道的发现机制、传播语义与版本窗口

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

P2P 信道最容易误判：它既可能是正常 BT 下载、游戏联机，也可能是自建叠加网。判断顺序是「先看发现方式（种子/DHT/账本），再看传播语义（消息 ID/TTL/签名），最后看连接图形态」。

1. **看到** 配置里有 2 个以上 `IP:port` 常量，或 `router.bittorrent.com:6881`、`dht.transmissionbt.com:6881` 一类域名 → **意味着** 硬编码 bootstrap 节点，属于 DHT 类发现 → **下一步** `strings -a sample.bin | grep -E '([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{2,5}|\.bittorrent\.com|transmissionbt'`。
2. **看到** 主机对 UDP 6881 或随机高位端口持续收发 → **意味着** 可能是 DHT KRPC 而非普通 DNS → **下一步** `tcpdump -ni any 'udp and (port 6881 or portrange 1024-65535)' -c 200 -w p2p.pcap`，再用 `tshark` 看载荷是否以 `d1:` 开头。
3. **看到** 载荷出现 `d1:ad2:id20:`、`1:q4:ping`、`9:find_node`、`9:get_peers`、`13:announce_peer` → **意味着** 标准 BitTorrent DHT 消息 → **下一步** `tshark -r p2p.pcap -Y 'data.data contains "get_peers"' -T fields -e ip.dst -e udp.dstport | sort | uniq -c | sort -rn`。
4. **看到** 进程同时 `bind` 一个 UDP 端口并向外发起大量连接 → **意味着** 它在做节点服务而不只是客户端 → **下一步** Sysmon EventID 3 按 `SourcePort` 聚合，确认监听端口与目的端口是否相同。
5. **看到** 目标主机与上百个互不相关的公网地址有短 UDP 会话，且无对应业务 → **意味着** DHT 路由表维护流量（ping/find_node）→ **下一步** 统计单主机 distinct 目的 IP 数与 5 分钟窗口内的会话数，形成连接图。
6. **看到** 无 DNS 查询但出现稳定外联 → **意味着** 种子是硬编码 IP，或用了 DoH/DoT 绕过本地解析 → **下一步** 在 DNS 出口与防火墙两侧同时取证，确认是否存在旁路解析。
7. **看到** 样本里含 32 字节十六进制串并反复出现 → **意味着** 可能是 infohash、公钥或节点 ID，属于取址/校验材料 → **下一步** 提取所有 64 位 hex，按出现位置与调用点区分用途，不要直接当 C2 地址。
8. **看到** 指令在多个主机上近乎同时生效、延迟随节点数增加 → **意味着** gossip 传播而非常规轮询 → **下一步** 对比不同主机的首次执行时间差，估算传播跳数与 TTL。

## 核心知识点

无中心 C2 的取舍很直接：没有可查封的单点，但也没有稳定低延迟，且发现过程本身会在流量里留下可枚举的结构。理解它要同时看「怎么找到彼此」和「找到之后怎么不重复、不伪造」。

### 节点发现：种子列表、DHT 与账本

发现面决定抗打击性与暴露面：

- **硬编码种子**：编译进样本的若干 `IP:port` 或域名。最可靠、最容易被静态提取；种子全灭则新样本失联。
- **DNS 种子**：域名 TXT/A 记录轮换，样本启动时解析。比硬编码灵活，但 DNS 查询本身是高价值信号。
- **公网 DHT 寄生**：借 BitTorrent 主网，用 infohash 作为「频道名」。零基础设施成本，但 infohash 可被 DHT 爬虫枚举，任何人都能读到发布内容。
- **区块链账本**：把取址信息写进交易（如 `OP_RETURN` 载荷），按地址或合约事件读取。不可删改、公开可查，代价是手续费、确认延迟与永久留痕。

Kademlia 的基本量：160 位节点 ID、按异或距离分桶的路由表、`k` 桶容量，以及 BEP 5 的四个 KRPC 方法 `ping`、`find_node`、`get_peers`、`announce_peer`。`get_peers` 返回 `values`（peer 列表）或 `nodes`（更近的节点），`announce_peer` 需要先拿到 `token`。

### 指令传播：gossip、TTL 与去重

无中心环境下没有「服务器确认」，只能靠消息自身保证一致性：

```text
msg = {id: sha256(payload)[:16], seq: n, ttl: 3, ts: epoch_ms,
       payload: ciphertext, sig: ed25519_sign(priv, id || seq || ts)}
收到 msg:
   if msg.id in seen_set: drop
   if msg.ts 超出 ±300s 窗口: drop
   if not verify(pub, msg): drop
   seen_set.add(msg.id); handle(msg.payload)
   if msg.ttl > 1: 向 k 个邻居转发(ttl-1)
```

三个关键点：

- **消息 ID 必须由内容派生**（哈希），不能用发送方自增序号，否则多源重复无法识别。
- **seen-set 要持久化**，只放内存会在重启后重放旧指令；TTL 与时间窗共同限制放大。
- **签名覆盖 `id || seq || ts`**，否则攻击者可改 `ttl` 或重放旧 payload 造成指令风暴。

冲突解决通常用 `seq` 大者胜 + 时间窗，二者缺一都会在分区恢复时产生「旧指令覆盖新指令」。

### NAT 穿透与可达性判定

P2P 能否成立，取决于两端能否互相发包：

- **UDP 打洞**：双方先向公网 STUN 取映射地址，再互发 UDP，靠同一五元组的出站状态打开入站。对称 NAT 下映射端口随目的变化，打洞成功率骤降。
- **端口预测**：部分 NAT 分配端口有规律，可预测后盲发；现代 NAT 随机化后基本不可行，属「未验证」的旧技巧。
- **中继回退**：打洞失败时经第三方节点转发（TURN 或自建 relay），代价是带宽与延迟，且中继本身成为可查封点。
- **TCP 同时打开 / UPnP / NAT-PMP**：前者依赖罕见实现，后者要求路由器开启且样本有权限；企业网通常全禁。
- **IPv6**：没有 NAT 但有状态防火墙，默认仍拒绝入站；「有 IPv6 就能直连」是常见误判。

判定顺序是：先看能否出站 UDP，再看 STUN 映射是否随目的变化，最后才谈打洞。跳过前两步直接实现协议，通常表现为「日志里全是发送、没有一次接收」。

### 自定义叠加网 vs 寄生公网 DHT

| 维度 | 寄生公网 DHT | 自建 Kademlia | 区块链账本 |
| --- | --- | --- | --- |
| 启动成本 | 极低，只需一个 infohash | 需维护种子节点 | 需钱包、手续费、节点 |
| 抗查封 | 主网难以整体关停 | 种子是单点 | 账本难以删改 |
| 暴露面 | infohash 可被爬虫枚举 | 种子 IP 可被提取 | 交易永久公开 |
| 延迟 | 取决于 peer 分布 | 可控 | 分钟级确认 |
| 适合 | 低价值、短周期 | 内部演练、可控实验 | 极低频取址 |

选型不是「越去中心越好」：CTF 与授权评估里，寄生 DHT 的复现成本最低；真实对抗中，种子存活与出口策略才是决定因素，拓扑本身不解决可达性。

### 检测面：连接图、端口与 KRPC 字段

无中心不等于无特征，反而因为要维护路由表而更吵：

- **连接图**：单主机在短窗口内与大量互不相关的公网 IP 建立 UDP 会话，度数远高于业务基线；入站与出站端口相同是强信号。
- **协议字段**：bencode 的 `d1:a`、`2:id20:`、`1:q`、`1:y` 结构在明文 UDP 里可直接匹配；加密叠加网则要看包长分布与固定节奏。
- **端口**：6881 是默认但可改；改端口后仍会被 DPI 按载荷特征识别，端口混淆的收益有限。
- **DNS**：bootstrap 域名查询、TXT 轮换、短 TTL 都可在 DNS 日志里定位；DoH 会把这条证据挪到 HTTPS 流里。
- **账本**：链上读取会产生对节点 RPC 端点的固定访问，可作为侧信道证据。

### 时效性：当前版本窗口与失效分层

- **版本窗口**：BEP 5 的 KRPC 语义自 2005 年以来稳定，2024–2026 没有破坏性变更；libtorrent 2.x 仍是主流实现；内核侧 5.15/6.6/6.8 对 UDP 与 conntrack 的行为差异主要影响高并发会话，不影响协议本身。
- **原语仍成立**：只要允许出站 UDP，寄生 DHT 与自建 Kademlia 都能发现节点并传播小体量指令。
- **条件可用**：企业防火墙普遍默认拒绝出站 UDP（仅放行 DNS/NTP），此时必须回退到 TCP 443 承载或改走中继；对称 NAT 下需中继；公网 DHT 的 infohash 可被第三方枚举，机密性不能依赖「没人知道频道名」。
- **已失效的做法**：把「UDP 6881 默认放行」当前提；用未签名、无消息 ID 的广播协议（会被重放与投毒放大）；用单个 STUN 服务器判断 NAT 类型（结论不可靠）。
- **近 24 个月变化（2024–2026）**：企业出口对 UDP 的默认收紧、云厂商对异常 UDP 流的速率限制、以及区块链浏览器与归档服务让链上取址更易被追溯；反之，IPv6 普及让「无 NAT」场景变多，但状态防火墙仍拦入站。

## 攻击链与解题流程

以下流程用于 CTF 复现或授权评估中的可行性验证，节点与 infohash 使用本地构造值。

### Step 1 判定 UDP 出站与 NAT 类型

**目的**：确认 P2P 是否具备网络前提，避免写完协议才发现一个包都出不去。

**命令**：

```bash
nmap -sU -p 6881 --max-retries 1 router.bittorrent.com
stunclient stun.l.google.com 19302          # 观察 Mapped address 与 NAT 类型
tcpdump -ni any 'udp and port 6881' -c 20
```

**失败分支**：`nmap` 显示 `filtered` 说明 UDP 被出口策略丢弃；STUN 返回 `Blocked` 或超时说明没有可用 UDP 出站；映射端口随目的变化说明是对称 NAT，直接打洞不可行，改走中继或 TCP 443 回退。

### Step 2 接入或自建叠加网并固定种子

**目的**：获得稳定可复现的节点集合，而不是每次启动随机碰运气。

**命令**：

```python
BOOTSTRAP = [("router.bittorrent.com", 6881), ("dht.transmissionbt.com", 6881)]
for host, port in BOOTSTRAP:
    send_krpc(host, port, {"q": "find_node", "a": {"id": stable_id, "target": stable_id}})
# 记录返回的 nodes 串，解析为 (id, ip, port) 列表并落盘，作为下次启动的已知邻居
```

**失败分支**：全部种子无响应时先确认 UDP 可达，再检查节点 ID 是否为 20 字节（长度错会被静默丢弃）；种子域名解析失败时改用硬编码备用，但要把备用也当 IoC 记录。

### Step 3 发布指令记录并同步

**目的**：让指令可被新加入的节点在一次查询内取到，而不是依赖在线时长。

**命令**：

```text
infohash = sha1("channel-name")[:20]          # 仅演示；生产应使用不可预测的盐
token    = get_peers(infohash) 返回的 token
announce_peer(infohash, port=监听端口, token=token,
              implied_port=1, seed=0)          # 把自己登记为该 infohash 的 peer
# 读取侧：get_peers(infohash) → values 为空时递归 find_node 直到拿到节点
```

**失败分支**：`announce_peer` 返回 `error 203` 说明 token 过期，需要重新 `get_peers`；`values` 长期为空说明 infohash 没有其他 peer，检查是否有节点真正 announce 成功。

### Step 4 校验、去重与执行窗口

**目的**：保证同一指令只执行一次，且旧指令不会覆盖新状态。

**命令**：

```python
seen = load_seen()                       # 磁盘上的有界 LRU，按 msg.id
for msg in fetch_messages():
    if msg.id in seen or not verify(msg): continue
    if abs(now_ms() - msg.ts) > 300_000: continue
    execute(msg.payload); seen.add(msg.id)
save_seen(seen)
```

**失败分支**：出现重复执行时检查 `seen` 是否落盘、`id` 是否由内容派生；出现旧指令覆盖时检查 `seq` 比较与时间窗；验签失败集中出现时确认公钥分发渠道是否被替换。

### Step 5 观测连接图与善后

**目的**：确认传播范围可解释，并在结束后收敛残留。

**命令**：

```bash
tshark -r p2p.pcap -T fields -e ip.src -e ip.dst -e udp.dstport | sort -u | wc -l
# 停止监听端口、清空 seen 与种子缓存；节点侧留档连接图与 infohash 作为证据
```

**失败分支**：连接数远超预期时检查是否被 DHT 爬虫扫描（入站 `find_node` 增多），必要时换端口或下线节点；无法解释的入站流量说明种子被第三方复用，按已暴露处理。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 寄生 BitTorrent DHT | 可出站 UDP | 零基础设施，用 infohash 当频道 | infohash 可被爬虫枚举，DHT 串特征明确 |
| 自建 Kademlia 叠加网 | 有可长期在线的种子 | 拓扑与延迟可控 | 种子 IP 是单点，易被提取与封禁 |
| 硬编码种子 + DNS TXT 轮换 | 域名可控 | 种子可更新，样本无需重编译 | DNS 查询与短 TTL 是显眼信号 |
| 区块链 `OP_RETURN` 取址 | 有链上预算 | 不可删改、公开可查 | 手续费、确认延迟、交易永久留痕 |
| 智能合约事件 | 目标链支持事件日志 | 可按主题过滤，容量更大 | 读取需 RPC 端点，访问模式固定 |
| Nostr relay 广播 | 需要现成 relay 生态 | 事件签名与去重内置，接入快 | relay 可封禁，事件公开可抓 |
| IPFS pubsub / provider record | 已有 IPFS 节点 | 内容寻址，天然去重 | DHT 查询与 provider 公告可见 |
| LAN 内 mDNS / WS-Discovery | 已横向进入内网 | 无需公网，发现快 | 组播流量在交换机侧很显眼 |
| 混合：P2P 发现 + CDN 取件 | 发现可用但大文件受限 | 发现去中心、传输借高信誉 | 两段链路都可被关联，切换点留痕 |

逃逸思路通常只有两类：把发现面藏进已有协议（DNS、HTTPS、链上），或把传输回退到 443。前者改变的是证据位置，不是证据有无。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 / 用法 |
| --- | --- | --- |
| `transmission-create` | 生成带 infohash 的种子，构造测试频道 | `-o test.torrent -t udp://tracker:6969/announce file` |
| `transmission-show` | 读 infohash 与 piece 信息 | `transmission-show test.torrent` |
| `aria2c` | 验证 DHT 下载路径 | `--enable-dht=true --dht-listen-port=6881 --bt-metadata-only` |
| `libtorrent`（Python） | 精确控制 announce/get_peers | `session.add_dht_router()`、`alert_mask` |
| `btdht`（Python） | 轻量 DHT 节点，便于观察 KRPC | `DHT(port)`、`get_peers` 回调 |
| `nmap` | 判定 UDP 可达性 | `-sU -p 6881 --max-retries 1` |
| `stunclient` | NAT 类型与映射端口 | `stunclient <server> 19302` |
| `tcpdump` | 抓 UDP 流量 | `-ni any 'udp and port 6881' -w p2p.pcap` |
| `tshark` | 统计目的地址与载荷特征 | `-Y 'data contains "get_peers"' -T fields -e ip.dst` |
| `Zeek` | 生成 `conn.log`/`dns.log` 供连接图分析 | `zeek -r p2p.pcap` |
| `socat` | 手工发 KRPC 报文做最小复现 | `socat - UDP:host:6881` |
| `ipfs` / `nostril` | 验证两种替代发现面 | `ipfs dht findprovs <cid>`、`nostril --sec ...` |

下面的脚本只做 DHT 可达性体检：向 bootstrap 节点发一条标准 `ping`，判断是否有合法 KRPC 响应，不发布任何数据。

```python
#!/usr/bin/env python3
# 用途：DHT bootstrap 节点可达性体检（发标准 ping，读响应头，不 announce）
import os
import socket
import sys
import time


def krpc_ping(host: str, port: int, timeout: float = 3.0):
    # 标准 KRPC ping 查询：d1:ad2:id20:<20B>e1:q4:ping1:t2:<tid>1:y1:qe
    tid = os.urandom(2)
    node_id = os.urandom(20)          # 体检可随机；真实节点应持久化稳定 ID
    query = b"d1:ad2:id20:" + node_id + b"e1:q4:ping1:t2:" + tid + b"1:y1:qe"

    family, socktype, proto, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, socktype, proto) as s:
        s.settimeout(timeout)
        started = time.monotonic()
        s.sendto(query, addr)
        try:
            data, peer = s.recvfrom(2048)
        except socket.timeout:
            return None, 0.0, "timeout"
    elapsed = (time.monotonic() - started) * 1000
    # 合法响应应含 y=1:r 与 r.id；只做形态判断，不解析完整 bencode
    ok = data.startswith(b"d1:r") and b"2:id20:" in data and b"1:y1:r" in data
    return peer, elapsed, "ok" if ok else f"unexpected:{data[:24]!r}"


if __name__ == "__main__":
    targets = [(sys.argv[1], int(sys.argv[2]))] if len(sys.argv) > 2 else [
        ("router.bittorrent.com", 6881),
        ("dht.transmissionbt.com", 6881),
    ]
    for host, port in targets:
        try:
            peer, ms, status = krpc_ping(host, port)
            print(f"{host}:{port} -> {peer} {ms:.1f}ms {status}")
        except Exception as exc:
            print(f"{host}:{port} -> FAIL {type(exc).__name__}: {exc}")
```

判读：`ok` 说明 UDP 出站与 KRPC 都对得上；`timeout` 多半是出口封 UDP；`unexpected` 若回的是 ICMP 派生错误或 HTML，说明该地址被中间设备接管或域名已失效。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 种子节点全部超时 | 出口默认拒绝 UDP，或只放行 DNS | `nmap -sU` 看 `filtered`；同时抓包确认是否发出、是否有 ICMP 不可达 |
| 能发不能收，日志里只有 send | NAT 未打洞或防火墙拦入站 | 检查 STUN 映射端口是否随目的变化；临时在中继侧验证双向 |
| 节点 ID 每次重启都变，拓扑不收敛 | 随机 ID 未持久化 | 比对两次启动的 20 字节 ID，确认写盘位置 |
| 同一指令被执行两次 | `seen-set` 未落盘，或消息 ID 非内容派生 | 在日志打 `msg.id` 与 `seq`，重启后重放同一报文复现 |
| 旧指令覆盖新指令 | 只比 `seq` 忽略时间窗，或分区恢复后重放 | 注入旧 `seq` 报文，观察状态是否回退 |
| 打洞判定为可行但实际不通 | 只用单个 STUN 服务器，或忽略对称 NAT | 用两到三个 STUN 对比映射端口；失败后验证中继回退 |
| 改端口后仍被识别 | DPI 按 bencode 载荷而非端口匹配 | 抓包看载荷是否仍为明文 KRPC；加密后再测 |
| 链上指令读不到 | 交易未确认、节点未同步或 `OP_RETURN` 被丢弃 | 查 `confirmations` 与节点 `getrawtransaction` 结果 |

## 进阶方向

1. **DHT 投毒与 eclipse 对传播的影响**：节点被孤立后指令是否仍能到达，需要搭建小规模叠加网实测，标「未验证」。
2. **IPv6-only 出口下的 P2P 可达性**：没有 NAT 但有状态防火墙，入站是否真的更容易，取决于策略默认值，需按环境复测。
3. **QUIC 承载 KRPC**：把发现面放到 443/UDP 以穿过策略，但与现有 DHT 实现不兼容，需自建生态，成本未验证。
4. **连接图基线与正常 P2P 业务的区分**：BT 客户端与自建叠加网的度数分布是否可分，需要真实网络数据训练，当前只能给启发式阈值。
5. **账本读取的侧信道**：固定 RPC 端点访问能否被关联到具体样本，取决于节点日志保留策略，未验证。

## 参考来源

- [BEP 5: DHT Protocol](https://www.bittorrent.org/beps/bep_0005.html) （访问于 2026-12-14）
- [libtorrent 官方文档](https://www.libtorrent.org/) （访问于 2026-12-14）
- [RFC 5389: Session Traversal Utilities for NAT (STUN)](https://www.rfc-editor.org/rfc/rfc5389.html) （访问于 2026-12-14）
- [Zeek 文档](https://docs.zeek.org/en/master/) （访问于 2026-12-14）
- [libtorrent GitHub 仓库](https://github.com/arvidn/libtorrent) （访问于 2026-12-14）
- [Nostr 协议仓库](https://github.com/nostr-protocol/nostr) （访问于 2026-12-14）
- [IPFS 文档](https://docs.ipfs.tech/) （访问于 2026-12-14）
- [MITRE ATT&CK T1071: Application Layer Protocol](https://attack.mitre.org/techniques/T1071/) （访问于 2026-12-14）
