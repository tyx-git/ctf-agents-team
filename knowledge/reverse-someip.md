---
title: "CTF Reverse - SOME/IP 与车载以太网协议"
categories: ["reverse"]
topics:
  - "SOME/IP 16 字节头部与字段语义"
  - "SOME/IP-SD 服务发现报文结构"
  - "载荷序列化与对齐规则"
  - "TP 分段、E2E 保护与安全传输"
  - "抓包解析、重放与模糊测试面"
signals:
  - "UDP 载荷以 16 字节头开始且 length 字段与包长自洽"
  - "端口 30490 上出现组播 224.244.224.245 的报文"
  - "报文字节 12-13 为 01 01（protocol version/interface version）"
  - "message type 落在 00/01/02/80/81 之一"
  - "return code 非 00 且响应与请求共用 message id"
  - "Wireshark 显示 SOME/IP 或 SOME/IP-SD 协议名"
  - "vsomeip 配置中出现 services/unicast/routing 字段"
load_when: "题目给出车载以太网抓包、SOME/IP 服务模拟器或 vsomeip 配置，需要判断头部解析、服务发现与请求重放时加载本文"
---

# CTF Reverse - SOME/IP 与车载以太网协议

> **适用版本**：SOME/IP 协议规范（AUTOSAR PRS SOME/IP，1.0 起头部稳定）；SOME/IP-SD 随 AUTOSAR 4.x 演进，Entry/Option 布局在 4.1 后基本固定；vsomeip 3.x 为常见开源实现，Wireshark 3.x 起内置 someip 解析器
> **最后更新**：2026-12-13
> **覆盖**：头部字段、序列化规则、SD 发现流程、TP 分段与 E2E、抓包重放与模糊测试面
> **参考**：AUTOSAR SOME/IP 规范、vsomeip 文档、Wireshark someip dissector、Scapy contrib、COVESA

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

- UDP 载荷的前 4 字节是 Service ID 与 Method ID，第 5–8 字节是大端长度且等于「包长 − 8」：这是 SOME/IP 头部自洽性判据。
- 第 13、14 字节为 `01 01`：协议版本固定 0x01、接口版本常为 0x01，两个 01 连排是快速指纹。
- 第 15 字节落在 0x00/0x01/0x02/0x80/0x81：分别对应请求、单向请求、通知、响应、错误响应。
- 第 16 字节是 return code，0x00 为成功，0x02 未知服务、0x03 未知方法、0x09 报文格式错。
- 端口 30490 且目的地址是组播（vsomeip 默认 224.244.224.245）：SOME/IP-SD 服务发现，载荷里能看到 OfferService/FindService 条目。
- 同一 message id 成对出现且方向相反：请求/响应配对，Client ID 与 Session ID 应原样回填。
- 载荷长度超过 1400 字节且头部后多出 4 字节、其中高 28 位是递增偏移：SOME/IP-TP 分段。
- Wireshark 直接把该流标记为 SOME/IP 或 SOME/IP-SD：说明端口/启发式已识别，可直接看字段树。
- 响应里 `return code` 非 0 但仍有载荷：部分实现把错误详情放在 payload，别只看返回码。
- 配置文件出现 `"unicast"`、`"services"`、`"service"`、`"instance"`、`"reliable"`：vsomeip JSON 配置，可直接得到 service/method/端口映射。
- 抓包里 SD 的 OfferService TTL 为 3 秒且周期重发：服务在线心跳，重放请求前要先确认服务仍在。
- 同一 5 元组上出现 TCP 握手后又出现 SOME/IP 头：SOME/IP over TCP，长度字段语义不变但需处理粘包。

看到上述信号后的决策：

- 头部长度字段与包长不匹配：先怀疑抓包截断或 TCP 粘包，按长度字段重新切分，不要按包边界解析。
- 看到 SD 报文：先解析 OfferService 拿到「服务/实例/版本/端点」，再用该端点发单播请求。
- method id 为 0x8000 以上：这是事件/字段通知，客户端需先 SubscribeEventgroup 才会收到。
- 响应 return code 0x03（未知方法）：方法号可能被实现重映射，扫 0x0001–0x00FF 找有效方法。
- 载荷看着像乱码：先判断是 packed 还是有对齐填充，再按 IDL 类型逐字段解。
- 长度 > 1400 且带 TP 头：先重组再解析，单段解析只会得到半截字符串。
- 有 E2E 头（前 8/12 字节像 CRC+计数器）：先确认 profile，否则解出的业务字段整体偏移。
- 出现 TLS/DTLS 记录层：协议已加密，转去做密钥/证书侧信道或找实现里的调试开关。

按序补测清单（命中即止）：

1. `tshark -r x.pcap -Y "someip"` 过滤，确认 Wireshark 是否已识别。
2. 取第一条报文，用 `struct` 解 16 字节头，核对 length 与包长。
3. 按 (service, method, client) 分组，画出请求/响应配对表。
4. 找 30490 端口的 SD 报文，解析 OfferService 得到端点与版本。
5. 用 Python `socket.sendto` 原样重放请求，比对响应字节。
6. 若响应为空，改 message type 为 0x01（单向）或补 Client/Session ID。
7. 若长度异常，检查是否 TP 分段或 TCP 粘包。

## 核心知识点

### 16 字节头部与字段语义

- Message ID = Service ID(2) + Method ID(2)，大端；service 标识服务，method 标识服务内方法/事件。
- Method ID 约定：0x0000–0x7FFF 为方法，0x8000–0xFFFE 为事件，0xFFFF 保留；事件只能通过订阅接收。
- Length 字段(4) 覆盖「Request ID 到载荷末尾」的字节数，即总长减 8；不含 Message ID 与 Length 自身。
- Request ID = Client ID(2) + Session ID(2)；Session ID 由客户端递增，响应必须回填同一值，部分实现严格校验。
- Protocol Version(1) 固定 0x01；Interface Version(1) 由服务定义，版本不匹配回 return code 0x08。
- Message Type(1)：0x00 REQUEST、0x01 REQUEST_NO_RETURN、0x02 NOTIFICATION、0x80 RESPONSE、0x81 ERROR。
- Return Code(1)：0x00 OK、0x01 NOT_OK、0x02 UNKNOWN_SERVICE、0x03 UNKNOWN_METHOD、0x04 NOT_READY、0x05 NOT_REACHABLE、0x06 TIMEOUT、0x07 WRONG_PROTOCOL_VERSION、0x08 WRONG_INTERFACE_VERSION、0x09 MALFORMED_MESSAGE、0x0A WRONG_MESSAGE_TYPE。
- 头部固定 16 字节，TP 分段时在头部后追加 4 字节 TP 头（28 位偏移 + 3 位保留 + 1 位 more segments），业务载荷再往后。
- UDP 单包上限受 MTU 限制，超过约 1400 字节必须走 TP 或 TCP；TCP 上没有 TP 头，靠长度字段切包。
- 所有整数字段大端；字符串与数组的编码取决于 IDL 与实现配置，是解析时最大的不确定项。

| 偏移 | 字段 | 长度 | 取值要点 |
| --- | --- | --- | --- |
| 0 | Service ID | 2 | 服务标识，SD 中与 Instance ID 组合 |
| 2 | Method ID | 2 | ≥0x8000 为事件 |
| 4 | Length | 4 | 总长减 8 |
| 8 | Client ID | 2 | 响应原样回填 |
| 10 | Session ID | 2 | 客户端递增，响应回填 |
| 12 | Protocol Version | 1 | 0x01 |
| 13 | Interface Version | 1 | 服务定义 |
| 14 | Message Type | 1 | 00/01/02/80/81 |
| 15 | Return Code | 1 | 0x00 成功 |

```python
# 依赖：仅标准库。解析/构造 SOME/IP 头
import struct

HDR = struct.Struct(">HHIHHBBBB")

def parse(pkt):
    sid, mid, length, cid, sess, pv, iv, mt, rc = HDR.unpack_from(pkt)
    return dict(service=sid, method=mid, length=length, client=cid, session=sess,
                proto=pv, iface=iv, mtype=mt, ret=rc,
                payload=pkt[16:8 + length])

def build(service, method, client, session, payload, mtype=0x00, iface=0x01):
    length = 8 + len(payload)
    return HDR.pack(service, method, length, client, session, 1, iface, mtype, 0) + payload
```

### SOME/IP-SD 服务发现

- SD 走 UDP 组播，默认端口 30490；vsomeip 默认组播地址 224.244.224.245，实现可配。
- SD 载荷结构：Flags(1) + Reserved(3) + Entries Length(4) + Entries + Options Length(4) + Options。
- Flags 的 bit7 是 Reboot flag、bit6 是 Unicast flag；Unicast 置位表示支持单播回复。
- Entry 固定 16 字节：Type(1) + IndexFirstOptionRun(1) + IndexSecondOptionRun(1) + NumOptions1(1) + NumOptions2(1) + Service ID(2) + Instance ID(2) + Major Version(1) + TTL(3) + Minor Version(4)。
- Entry 类型核心四种：0x00 FindService、0x01 OfferService、0x06 SubscribeEventgroup、0x07 SubscribeEventgroupAck；停止服务用 TTL=0 的 OfferService 表示。
- Option 结构：Length(2) + Type(1) + Reserved(1) + 数据；常用 Type 为 0x01 Configuration、0x02 LoadBalancing、0x04 IPv4Endpoint、0x05 IPv6Endpoint、0x06 IPv4Multicast、0x07 IPv6Multicast、0x09 IPv4SDEndpoint。
- IPv4Endpoint Option 载荷：IPv4 地址(4) + Reserved(1) + L4 协议(1，0x06=TCP、0x11=UDP) + 端口(2)。
- SD 时序参数：初始等待 10–100ms，重复阶段基数 10ms、最多 3 次，主阶段 Cyclic Offer 约 1000ms，TTL 常见 3s。
- 订阅事件组后才能收到 NOTIFICATION；订阅请求里要带 Eventgroup ID 与 TTL，Ack 的 TTL 决定订阅寿命。
- 单播请求可以不依赖 SD：只要知道 service/method/端口，直接发 UDP 即可，CTF 里常见。

```python
# 依赖：仅标准库。拆 SD 的 OfferService 条目
import struct

def parse_sd(p):
    flags = p[0]
    entries_len = struct.unpack_from(">I", p, 4)[0]
    off, out = 8, []
    while off < 8 + entries_len:
        t, i1, i2, n1, n2 = struct.unpack_from(">BBBBB", p, off)
        sid, iid = struct.unpack_from(">HH", p, off + 5)
        major = p[off + 9]
        ttl = int.from_bytes(p[off + 10:off + 13], "big")
        minor = struct.unpack_from(">I", p, off + 13)[0]
        out.append((t, sid, iid, major, minor, ttl))
        off += 16
    return flags, out

# type 0x01 即 OfferService，ttl>0 表示在线
```

### 载荷序列化与对齐

- SOME/IP 默认按 packed 序列化，字段间不插入对齐填充；这与 DDS/CDR 的 4 字节对齐完全不同，混用会整体错位。
- 基本类型大端：uint8/16/32/64、sint、float、double 直接按网络序写入。
- 定长字符串按 UTF-8 或 UTF-16 写入，UTF-16 带 BOM；变长字符串前面加长度字段，长度是否含结尾 0 取决于实现。
- 数组前面通常有长度字段（元素个数），元素按顺序 packed；结构体按字段声明顺序展开，无 tag。
- 可选的「长度字段宽度」配置（8/16/32 位）会让同一 IDL 在不同实现下产生不同字节流，必须靠抓包对齐。
- 枚举与布尔占 1 字节；布尔非 0 即真，但序列化时实现可能只发 0x00/0x01。
- 联合体（union）先写类型选择字段再写值，选择字段宽度由 IDL 决定。
- E2E 保护会插入额外头部：Profile 1/2 常见 1–2 字节 CRC 加计数器，Profile 4 是 4 字节 CRC，Profile 5/7/11 宽度不同；带 E2E 时业务字段整体后移。
- 同一 method 的请求与响应载荷布局由 IDL 定义，但响应可能追加 `return code` 之外的状态字段，需以实测为准。
- 字段（field）的 getter/setter/notifier 共用同一 method id 段，靠 message type 区分。

### TP 分段、TCP 与 E2E

- 载荷超过 UDP 可用 MTU 时启用 SOME/IP-TP：头部不变，紧跟 4 字节 TP 头。
- TP 头：高 28 位是相对业务载荷的字节偏移，最低位是 more segments（1 表示还有后续），中间 3 位保留。
- 重组按 (service, method, client, session) 分桶，按偏移排序拼接，缺段即失败；不要按到达顺序直接拼。
- TCP 承载不使用 TP 头，靠 Length 字段切包；一个 TCP 段可能含多个 SOME/IP 消息（粘包），也可能一个消息跨多段。
- TCP 建连后第一条业务报文前可能有实现私有的握手/魔数，先看前 16 字节是否满足长度自洽再判定。
- E2E Profile 1：CRC-8 + 4 位计数器；Profile 2：CRC-8 + 计数器 + 数据 ID；Profile 4：CRC-32；Profile 5：CRC-16。校验覆盖范围由配置决定，常见从 Data ID 之后开始。
- E2E 失败时接收端通常直接丢弃，表现为「请求发出但无响应」，抓包上看不到任何错误码。
- 安全传输（SecOC/SOME/IP over TLS）在传输层加密，Wireshark 只能看到 TLS 记录；CTF 里若给密钥则可解密，否则转去分析实现。
- 部分实现把 service 端口固定在 30500–30510 区间，扫描时优先这几个端口。

### 实现差异：vsomeip 与 AUTOSAR 栈

- vsomeip 的 JSON 配置分三层：`applications`（应用名与 id）、`services`（service/instance/method/eventgroup）、`routing`（路由管理器）、`unicast`（本机地址）。
- 配置里 `"reliable": true` 表示该服务走 TCP，`"reliable": false` 或省略走 UDP；端口在 `services` 的 `"port"` 指定。
- vsomeip 启动依赖环境变量 `VSOMEIP_CONFIGURATION` 与 `VSOMEIP_APPLICATION_NAME`，本地通信默认走 Unix domain socket，跨机才走网络。
- 本地路由时抓不到 UDP 包是正常的，要先确认是否 `local` 模式，再决定要不要改配置强制走网络。
- 服务发现可关闭（`"sd"` 段），关闭后必须静态配置端点，抓包里就没有 30490 的 SD 流量。
- AUTOSAR 商业栈（Vector/ETAS）对 Session ID 与 Client ID 校验更严，重放时要原样保留。
- 某些实现把 method id 在内部重映射（IDL 编译产物里方法序号与线上号不同），以抓包为准而非以头文件为准。
- 事件组订阅用 `SubscribeEventgroup`，Ack 里带 TTL；不订阅直接等 NOTIFICATION 会一直静默。

## 攻击链与解题流程

五步串行：传输判定错，头部解析就无从谈起；头部字段错，重放必被拒。

### Step 1 确认传输与端口

**目的**：区分 UDP/TCP、单播/组播，拿到 service 端口与 SD 端口。

**命令**：

```bash
tshark -r someip.pcap -q -z conv,udp
tshark -r someip.pcap -Y "udp.port==30490" -T fields -e ip.dst -e udp.payload | head
tshark -r someip.pcap -Y "someip" -c 5 -V
```

**失败分支**：Wireshark 未识别时用 `-d udp.port==30500,someip` 强制解码；完全没有 30490 流量说明 SD 被关闭，改从配置或字符串里找端口；TCP 流量先用 `tcp.stream eq N` 跟流再切包。

### Step 2 解头部与载荷布局

**目的**：确定 service/method/message type/return code 与载荷字段边界。

**命令**：

```bash
python3 -c "import struct;d=open('pkt.bin','rb').read(16);print(struct.unpack('>HHIHHBBBB',d))"
# 输出 (service, method, length, client, session, proto, iface, mtype, ret)
```

**失败分支**：length 与包长不符时先判断截断/粘包；payload 解析成乱码时改试「长度前缀 + UTF-8」「UTF-16 带 BOM」「4 字节对齐」三种布局；仍不对就从字符串边界反推字段宽度。

### Step 3 重放请求

**目的**：用抓到的请求模板发一条可控请求，验证服务仍在并观察响应。

**命令**：

```bash
python3 - <<'PY'
import socket
pkt = bytes.fromhex("1234 0001 0000000c 0001 0001 01 01 00 00 48656c6c6f".replace(" ", ""))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(pkt, ("192.168.1.10", 30500))
print(s.recvfrom(4096)[0].hex())
PY
```

**失败分支**：无响应时依次改 Client ID、Session ID、Interface Version；仍无响应则确认服务是否在线（看 SD TTL），或改发 0x01（单向）判断是否只是不回包；最后用 tcpdump 确认包确实到达目标。

### Step 4 处理服务发现与订阅

**目的**：在只有 SD 流量的场景下发现服务端点，或订阅事件拿到通知。

**命令**：

```bash
tshark -r sd.pcap -Y "udp.port==30490" -T fields -e udp.payload | head
# 用「核心知识点」的 parse_sd() 解 OfferService，拿端点端口后再订阅
```

**失败分支**：Offer 的端点不可达时用抓包里请求的实际目的地址；订阅无 Ack 时检查 Eventgroup ID 与 TTL，或改单播订阅；服务用 TCP 时把 socket 换成 TCP 并按长度切包。

### Step 5 取 flag 或做模糊测试

**目的**：从响应/通知中提取答案，或在方法号空间里找隐藏方法。

**命令**：

```bash
# 把「工具与脚本模板」里的 call() 存成 someip_client.py 后逐方法号探测
python3 - <<'PY'
import someip_client as sc
for m in range(0x0001, 0x0100):
    try:
        r = sc.call("192.168.1.10", 30500, 0x1234, m)
    except OSError:
        continue
    if r["ret"] == 0 or r["payload"]:
        print(hex(m), r["ret"], r["payload"][:32].hex())
PY
```

**失败分支**：全是 0x03（未知方法）时说明方法号不在该段，改扫 0x8000 以上事件号并先订阅；有响应但长度固定为 0 时检查是否需要先调初始化方法；返回 0x09 时对照 IDL 修正载荷长度与字段类型。

## 常见变体与绕过

- **SOME/IP over TCP**：长度字段切包、无 TP 头；判据是 TCP 流里出现 16 字节头且长度自洽。
- **TP 分段**：头部后多 4 字节偏移字段；判据是偏移递增且 more segments 位在最后一段清零。
- **SD 关闭**：无 30490 流量，端点写死在配置；判据是只有业务端口通信。
- **事件订阅制**：不订阅收不到数据；判据是请求 method≥0x8000 无响应，发订阅后开始有 NOTIFICATION。
- **E2E 保护**：业务字段前多 CRC/计数器；判据是前 2–8 字节随包变化且不符合任何 IDL 字段。
- **SecOC/TLS**：载荷不可读；判据是 TLS 记录层或高频 MAC 字段，长度恒定。
- **IPv6 承载**：SD 与业务都走 v6；判据是抓包里出现 `ff02::` 组播与 ICMPv6。
- **接口版本不匹配**：回 0x08；判据是改 Interface Version 后成功，说明服务端按版本分流。
- **方法号重映射**：IDL 序号与线上号不同；判据是扫号时某号返回 0x00 但语义与预期不符。
- **单向请求**：message type 0x01 不回包；判据是发 0x00 有响应、发 0x01 静默。

## 工具与脚本模板

- `tshark -Y "someip"`：过滤并 `-V` 展开字段树，确认 Wireshark 识别结果。
- `tshark -z conv,udp`：统计 UDP 会话，快速定位业务端口。
- `tcpdump -i eth0 -w x.pcap udp port 30490`：现场抓 SD 流量。
- `Wireshark someip` 解析器：支持 heuristic，可在首包上强制解码。
- `Scapy` 的 `scapy.contrib.someip`：内置 SOMEIP/SOMEIP_SD 层，适合快速构包。
- `vsomeip`：开源实现，带 `vsomeipd` 路由与示例应用，可做本地复现。
- `vsomeip` 的 `hello_world` 示例：最小的 service/client 对，用于对照抓包。
- `struct`：手写头部解析/构造，CTF 里最稳，不依赖第三方。
- `socket.sendto`：UDP 重放，配合 `settimeout` 做响应探测。
- `python-can` + 网关脚本：CAN 与 SOME/IP 网关场景下做协议转换。
- `Ghidra`：逆实现里的序列化函数，确认长度字段与对齐规则。
- `binwalk`/`strings`：从固件或二进制里找 service id、method 名、端口常量。
- `nmap -sU -p 30490,30500-30510`：确认端口开放与响应特征。

```python
# 依赖：仅标准库。最小 SOME/IP UDP 客户端 + 响应解析
import socket, struct

HDR = struct.Struct(">HHIHHBBBB")

def call(host, port, service, method, payload=b"", client=0x0001, session=0x0001):
    length = 8 + len(payload)
    pkt = HDR.pack(service, method, length, client, session, 1, 1, 0x00, 0) + payload
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    s.sendto(pkt, (host, port))
    data = s.recvfrom(65535)[0]
    sid, mid, ln, cid, sess, pv, iv, mt, rc = HDR.unpack_from(data)
    return dict(service=sid, method=mid, length=ln, client=cid, session=sess,
                mtype=mt, ret=rc, payload=data[16:8 + ln])

if __name__ == "__main__":
    print(call("192.168.1.10", 30500, 0x1234, 0x0001, b"hello"))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 长度字段与包长差 8 | 误以为 Length 含头部 | Length 从 Request ID 起算，总长减 8 |
| 响应读到半截字符串 | 长度前缀语义或编码判断错 | 试长度是否含结尾 0，试 UTF-8/UTF-16 |
| 事件一直收不到 | 未订阅事件组 | 先发 SubscribeEventgroup 并确认 Ack |
| 重放请求无响应 | Client/Session ID 被严格校验 | 原样回填抓包里的两个 ID |
| TP 重组后仍乱码 | 按到达顺序拼接 | 按 28 位偏移排序，检查 more segments |
| E2E 场景解析整体偏移 | 未识别 CRC/计数器头 | 先按 profile 跳过 E2E 头再解业务字段 |
| 本地复现抓不到包 | vsomeip 走 Unix socket | 改配置强制网络，或直接在目标机抓 |
| 服务端口扫不到 | SD 关闭且端口非默认 | 从配置/字符串取端口，扫 30500–30510 |

- 验证：解析出的每条报文 `length + 8 == len(pkt)`（UDP）或与 TCP 切包一致，才算头部正确。
- 验证：重放请求的响应 message type 为 0x80 且 request id 与请求一致，才算服务可达。
- 验证：SD 的 OfferService 端点能实际发包并收到响应，才算发现结果有效。
- 验证：重组后的 TP 载荷长度等于首段声明总长，才算分段还原正确。
- 验证：解出的字符串与 IDL 字段边界一致且无多余字节，才算序列化规则判断正确。

## 进阶方向

- 复现完整 SD 状态机（Initial Wait → Repetition → Main），观察 TTL 与重发节奏对抓包的影响。
- 实现 TP 重组器并处理乱序、重复段与缺失段，验证不同实现的 more segments 行为。
- 逆 E2E Profile 4 的 CRC-32 参数（多项式、初值、异或值），用抓包做已知明文校验。
- 对 method 号空间做差分模糊测试，用响应时间与 return code 聚类找隐藏方法。
- 分析 SOME/IP 与 CAN 网关的映射表，把 CAN 信号与 service/method 关联。
- 研究 SecOC 的 freshness value 与 MAC 截断长度，评估重放窗口。
- 用 vsomeip 搭最小服务端，对照商业栈抓包差异（Session 校验、TCP 握手魔数）。

## 参考来源

- COVESA vsomeip：https://github.com/COVESA/vsomeip （访问于 2026-12-13）
- vsomeip wiki（配置与示例）：https://github.com/COVESA/vsomeip/wiki （访问于 2026-12-13）
- Scapy（含 SOME/IP contrib 层）：https://github.com/secdev/scapy （访问于 2026-12-13）
- Scapy 文档：https://scapy.readthedocs.io/ （访问于 2026-12-13）
- Wireshark someip 显示过滤器：https://www.wireshark.org/docs/dfref/s/someip.html （访问于 2026-12-13）
- Wireshark 显示过滤器总索引：https://www.wireshark.org/docs/dfref/ （访问于 2026-12-13）
- AUTOSAR 标准下载页（SOME/IP PRS）：https://www.autosar.org/standards/ （访问于 2026-12-13）
- COVESA 车辆信号规范（VSS）：https://github.com/COVESA/vehicle_signal_specification （访问于 2026-12-13）
