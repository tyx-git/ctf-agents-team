---
title: "CTF Reverse - DDS 发布订阅协议分析"
categories: ["reverse"]
topics:
  - "RTPS 报文头与子消息结构"
  - "DDS 端口映射与域/参与者寻址"
  - "SPDP/SEDP 发现流程与 PID 参数表"
  - "CDR 序列化对齐与 XCDR2 差异"
  - "QoS、可靠传输与安全插件"
signals:
  - "UDP 载荷以 52 54 50 53（RTPS）开头"
  - "端口落在 7400 + 250*domain 起的四段区间"
  - "组播目的地址为 239.255.0.1 且端口 7400"
  - "载荷中出现 00 00 01 00 00 00 00 00 的 PID 序列"
  - "Wireshark 将该流标记为 RTPS 且可见 DATA/HEARTBEAT 子消息"
  - "ROS 2 环境变量 ROS_DOMAIN_ID 或 rmw_implementation 出现在题目里"
  - "二进制字符串含 dds、rtps、fastrtps、cyclonedds 等字样"
load_when: "题目给出 RTPS 抓包、ROS 2 节点或 DDS 服务端二进制，需要判断发现流程、CDR 载荷解析与订阅重放时加载本文"
---

# CTF Reverse - DDS 发布订阅协议分析

> **适用版本**：OMG DDS 1.4 与 DDSI-RTPS 2.3/2.4/2.5；DDS-Security 1.1；Fast DDS 2.x、Cyclone DDS 0.10+、OpenDDS 3.x 为常见实现；ROS 2 Foxy–Jazzy 默认使用 DDS/RTPS 作为中间件
> **最后更新**：2026-12-13
> **覆盖**：RTPS 头与子消息、端口公式、SPDP/SEDP 与 PID、CDR 对齐、QoS 与安全、抓包重放
> **参考**：OMG DDS、DDSI-RTPS、DDS-Security 规范、Fast DDS 文档、Cyclone DDS、Wireshark rtps dissector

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

- UDP 载荷前 4 字节是 ASCII `RTPS`：RTPS 报文头，DDS 线上协议的唯一硬指纹。
- 第 4–5 字节是协议版本（常见 02 03、02 04、02 05），第 6–7 字节是厂商 ID，后 12 字节是 GUID prefix。
- 目的端口落在 7400 + 250×domain 的四个偏移（+0、+1、+10、+11）：DDS 端口映射，domain 由端口反推。
- 目的地址 239.255.0.1 且端口 7400：SPDP 参与者的默认发现组播，载荷是 PID 参数列表。
- Wireshark 标出 RTPS 并展开 DATA/HEARTBEAT/ACKNACK：dissector 已识别，可直接读子消息字段。
- 载荷里连续出现 `00 00 01 00`（PID_SENTINEL）：参数列表结束标记，说明前面是 SPDP/SEDP 的 PID 序列。
- 同一组播流里 DATA 的 writerSN 递增且伴随 HEARTBEAT：RELIABLE QoS，丢包可用 ACKNACK 补。
- 抓包里出现大量 20 字节头 + 4 字节子消息头的短包且含 `00 00 00 00` GUID：内置发现端点（builtin endpoints）通信。
- 题目环境出现 `ROS_DOMAIN_ID`、`RMW_IMPLEMENTATION`、`ros2 topic list`：ROS 2 场景，flag 常在某个 topic 的消息体里。
- 二进制或配置里出现 `fastrtps`、`cyclonedds`、`opendds`、`rti` 字样：可直接锁定实现与默认配置路径。
- 载荷字节流出现 4 字节对齐的零填充且字符串长度含结尾 0：CDR 序列化特征，与 SOME/IP 的 packed 布局相反。
- 端口 > 65535 或按公式算出越界：domain ID 过大（>232）触发端口溢出，实现间行为不一致。

看到上述信号后的决策：

- 先按端口反推 domain 与 participant，再决定抓哪个组播组，别盲扫。
- 看到 SPDP：先解 PID_TOPIC_NAME/PID_TYPE_NAME 拿到话题与类型，再找该话题的 DATA。
- 看到 DATA 但读不出内容：先看 flags 的 E 位判断端序，再按 CDR 对齐规则解。
- DATA 的 readerId/writerId 全为 0：内置端点流量，跳过，去找用户端点。
- 看到 HEARTBEAT 与 ACKNACK 往返：RELIABLE，注意 sequence number 缺失要等重传。
- 看到 TRANSIENT_LOCAL：晚加入也能收到历史样本，直接起订阅者即可回放。
- 看到加密后的 RTPS（子消息类型未知且长度规整）：DDS-Security，转去分析证书/权限文件或实现开关。
- 只在 ROS 2 环境里：优先 `ros2 topic list/echo`，比手写 RTPS 快得多。

按序补测清单（命中即止）：

1. `tshark -r x.pcap -Y "rtps"` 确认识别，未识别时用 `-d udp.port==7400,rtps` 强制。
2. 按端口反推 domain/participant，列出所有 (src, dst) 组播对。
3. 找第一条 `RTPS` 包，解 20 字节头与首个 INFO_TS/INFO_DST 子消息。
4. 找 SPDP 的 DATA，解 ParameterList，提取 topic/type/端点。
5. 找同话题的 DATA，按 CDR 解出字符串或结构体。
6. 需要实时拿数据时，用 Cyclone/FastDDS 起订阅者，或用 Python 加入组播组。
7. 若全加密，检查是否有权限文件或硬编码密钥。

## 核心知识点

### RTPS 报文头与子消息

- 头固定 20 字节：`RTPS`(4) + 协议版本(2) + 厂商 ID(2) + GUID prefix(12)，后续全部是子消息。
- 协议版本常见 2.3（DDS 1.4 时代）、2.4、2.5；实现会按版本裁剪可用子消息。
- 厂商 ID 常见：RTI 0x0101、ADLINK 0x0102、eProsima 0x010F、Eclipse 0x0110；以 RTPS 规范注册表为准。
- 子消息头 4 字节：submessageId(1) + flags(1) + octetsToNextHeader(2，小端)，`octetsToNextHeader=0` 表示延伸到报文尾。
- flags 的 bit0 是端序 E（1=小端），bit1 是 Q（含 inline QoS）；端序只影响子消息体，不影响 4 字节头。
- 关键子消息 ID：ACKNACK 0x06、HEARTBEAT 0x07、GAP 0x08、INFO_TS 0x09、INFO_SRC 0x0c、INFO_DST 0x0e、INFO_REPLY 0x0f、NACK_FRAG 0x12、HEARTBEAT_FRAG 0x13、DATA 0x15、DATA_FRAG 0x16。
- INFO_TS 载荷为秒(4)+ fraction(4)，自 Unix epoch 起算；flags 的 bit1 置位表示 invalidate，无时间戳载荷。
- DATA 子消息体：extraFlags(2) + octetsToInlineQoS(2) + readerId(4) + writerId(4) + writerSN(8)，之后是 inline QoS 与序列化载荷。
- HEARTBEAT 体：readerId(4) + writerId(4) + firstSN(8) + lastSN(8) + count(4)，用于声明可重传范围。
- ACKNACK 体：readerId + writerId + readerSNState（base(8) + numBits(4) + bitmap）+ count(4)，位图标记缺失样本。
- 一个 UDP 报文可含多个子消息，必须按 octetsToNextHeader 逐个走，不能只解第一个。

```python
# 依赖：仅标准库。遍历 RTPS 子消息
import struct

def submsgs(pkt):
    assert pkt[:4] == b"RTPS", "not rtps"
    off = 20
    while off + 4 <= len(pkt):
        sid, flags, nxt = struct.unpack_from("<BBH", pkt, off)
        end = len(pkt) if nxt == 0 else off + 4 + nxt
        body = pkt[off + 4:end]
        yield sid, flags, body
        if end <= off:
            break
        off = end

for sid, flags, body in submsgs(open("pkt.bin", "rb").read()):
    print(hex(sid), "le" if flags & 1 else "be", len(body))
```

### 端口映射与寻址

- 端口公式常量：PB=7400（基址）、DG=250（域间隔）、PG=2（参与者间隔）、D0=0、D1=10、D2=1、D3=11。
- 组播元流量端口 = PB + DG×domain + D0；组播用户流量 = PB + DG×domain + D2。
- 单播元流量端口 = PB + DG×domain + D1 + PG×participantId；单播用户流量 = PB + DG×domain + D3 + PG×participantId。
- domain 0 的 SPDP 在 7400，SEDP 等内置流量在 7410+2×pid，用户数据在 7411+2×pid。
- participant ID 由实现分配，0 常被保留给路由/发现；端口冲突时实现会递增。
- domain ID 超过 232 时端口计算溢出 65535，不同实现处理不同（回绕或拒绝），跨实现互通会失败。
- GUID = prefix(12) + entityId(4)；内置实体 ID 有固定值，例如 SPDP writer 0x000100c2、SPDP reader 0x000100c7。
- SEDP 内置端点：publications writer 0x000003c2、publications reader 0x000003c7、subscriptions writer 0x000004c2、subscriptions reader 0x000004c7。
- 看到固定 entityId 就能判断是发现流量而非业务数据，这是分流的第一步。

| 流量类型 | 端口公式（domain=d, participant=p） | 典型 entityId |
| --- | --- | --- |
| 组播元流量（SPDP） | 7400 + 250d | 0x000100c2 |
| 单播元流量（SEDP） | 7410 + 250d + 2p | 0x000003c2 / 0x000004c2 |
| 组播用户流量 | 7401 + 250d | 业务 writer |
| 单播用户流量 | 7411 + 250d + 2p | 业务 writer |

### SPDP/SEDP 发现与 PID 参数

- SPDP 是参与者发现：新参与者向 239.255.0.1:7400 发 DATA，携带自身 GUID、端点、协议版本。
- SEDP 是端点发现：参与者之间单播交换 publications/subscriptions 的 DATA，携带 topic name 与 type name。
- 参数列表由 PID 串组成：PID(2，小端) + length(2) + value（按 4 字节对齐填充），以 PID_SENTINEL 0x0001、长度 0 结束。
- 常用 PID：PID_TOPIC_NAME 0x0005、PID_TYPE_NAME 0x0007、PID_PROTOCOL_VERSION 0x0015、PID_VENDORID 0x0016、PID_DEFAULT_MULTICAST_LOCATOR 0x0020、PID_DEFAULT_UNICAST_LOCATOR 0x0031、PID_METATRAFFIC_UNICAST_LOCATOR 0x0032、PID_PARTICIPANT_GUID 0x0050、PID_SENTINEL 0x0001。
- 字符串参数是「长度(4，含结尾 0) + 字节 + 0x00」，长度含结尾 0 是最容易算错的一处。
- Locator 参数是 24 字节：kind(4) + port(4) + 地址 16 字节；IPv4 用最后 4 字节，前面补零。
- 发现流量本身不加密时，topic 名与 type 名是明文，直接 strings 也能捞到。
- 关闭发现（静态端点配置）时没有 SPDP/SEDP，只能从配置或二进制里取端点信息。
- 可靠 QoS 下发现流量也走 HEARTBEAT/ACKNACK，抓包会看到成对的确认往返。

```python
# 依赖：仅标准库。解析 SPDP/SEDP 的 ParameterList
import struct

def params(payload):
    off, out = 0, {}
    while off + 4 <= len(payload):
        pid, ln = struct.unpack_from("<HH", payload, off)
        if pid == 0x0001:
            break
        val = payload[off + 4:off + 4 + ln]
        out.setdefault(pid, []).append(val)
        off += 4 + ((ln + 3) & ~3)
    return out

def as_str(v):
    n = struct.unpack_from("<I", v, 0)[0]
    return v[4:4 + n - 1].decode("utf-8", "replace") if n else ""
```

### CDR 序列化与对齐

- CDR 按 4 字节对齐：uint32/float/string 长度等类型起点必须落在 4 的倍数偏移上，不足补零。
- uint8/bool 占 1 字节但不改变对齐基准；int64/double 在 XCDR1 里按 8 字节对齐（部分实现按 4）。
- 字符串编码：uint32 长度（含结尾 0）+ UTF-8 字节 + 0x00；读的时候要减 1。
- 序列：uint32 元素个数 + 连续元素；元素自身仍按各自对齐规则补齐。
- 结构体按成员声明顺序展开，无字段名；联合体先写 discriminator 再写分支值。
- 端序由 DATA 子消息 flags 的 E 位决定，同一参与者内一般一致，跨实现可能不同。
- XCDR2（DDS-XTypes）引入 DELIMITED/PLAIN 两种布局与可选成员位图，长度前缀语义不同，按 XCDR1 解会整体错位。
- 大端实现的典型特征是字符串长度字段出现 `00 00 00 0A` 形态，小端则是 `0A 00 00 00`。
- 对齐错误最常见的表现是「字符串读出来前面多一个字符」或「长度字段读成巨大值」，先用 hexdump 对齐看。

```python
# 依赖：仅标准库。最小 CDR 读取器（4 字节对齐）
import struct

class CDR:
    def __init__(self, buf, little=True):
        self.b, self.o, self.e = buf, 0, "<" if little else ">"

    def align(self, n=4):
        self.o += (-self.o) % n

    def u32(self):
        self.align(4); v = struct.unpack_from(self.e + "I", self.b, self.o)[0]; self.o += 4
        return v

    def string(self):
        n = self.u32()
        self.align(1); s = self.b[self.o:self.o + n - 1]; self.o += n
        return s.decode("utf-8", "replace")

c = CDR(bytes.fromhex("05000000 68656c6c6f00"))
print(c.string())   # hello
```

### QoS、可靠性与安全

- RELIABILITY：BEST_EFFORT 只发一次，RELIABLE 用 HEARTBEAT/ACKNACK 补包，丢包不影响最终一致性。
- DURABILITY：VOLATILE 不补历史，TRANSIENT_LOCAL 给晚加入者补缓存样本，TRANSIENT/PERSISTENT 依赖外部存储。
- HISTORY：KEEP_LAST(depth) 只保留最近 N 条，KEEP_ALL 全留；抓包时看到的样本数受此限制。
- DEADLINE 与 LIVELINESS 决定「多久没数据算失联」，超时会触发回调而不是报错。
- OWNERSHIP 与 OWNERSHIP_STRENGTH 决定多写者冲突时谁生效，CTF 里可能被用来隐藏真值。
- 安全插件三层：Authentication（证书握手）、AccessControl（权限文档）、Cryptographic（AES-GCM 加密与 HMAC）。
- 加密后子消息类型不在公开表里，长度规整且无明文 topic；Wireshark 只能显示 `RTPS` 与未知子消息。
- 权限文档（permissions XML）与证书常随程序分发，是绕过加密的常见入口。
- ROS 2 默认 domain 0、默认 BEST_EFFORT 与 VOLATILE，话题名以 `/` 开头，类型名形如 `std_msgs/msg/String`。

## 攻击链与解题流程

五步依次收敛：先定位域与端口，再解发现拿到话题，最后才谈载荷与重放。

### Step 1 定位域、端口与参与者

**目的**：把抓包按 domain/participant 分组，锁定业务流所在端口。

**命令**：

```bash
tshark -r dds.pcap -Y "rtps" -T fields -e ip.src -e ip.dst -e udp.srcport -e udp.dstport | sort -u
tshark -r dds.pcap -q -z conv,udp
```

**失败分支**：Wireshark 未识别时加 `-d udp.port==7400,rtps`；端口不在 7400 段说明用了非默认 domain 或自定义端口，用载荷 `RTPS` 魔数反查；组播抓不到时确认抓包网卡是否加入该组。

### Step 2 解析发现流量

**目的**：从 SPDP/SEDP 提取 topic、type 与端点，建立「话题到端口」的映射。

**命令**：

```bash
tshark -r dds.pcap -Y "rtps" -V | grep -A 4 -i "parameter" | head -40
# 再用「核心知识点」的 params() 解出 topic/type 与 locator
```

**失败分支**：没有发现流量时先看是否静态配置（无 SPDP），改从二进制/配置里找 topic 与端口；参数列表解出乱码时检查端序与 length 是否含结尾 0；只有 SEDP 没有 SPDP 时说明抓包起点晚于发现阶段，直接用已知端点。

### Step 3 提取 DATA 载荷

**目的**：把业务 DATA 的序列化字节解成可读字段。

**命令**：

```bash
tshark -r dds.pcap -Y "rtps.sm.id == 0x15" -T fields -e rtps.data.serializedPayload
python3 cdr_dump.py payload.bin --little   # 用「核心知识点」的 CDR 类改名包装
```

**失败分支**：字符串长度为 0 或巨大时改试大端；出现 delimited 头（XCDR2）时按 XCDR2 解；payload 前有 inline QoS 时先读 octetsToInlineQoS 跳过；仍不可读则用已知明文（topic 名）做偏移对齐校准。

### Step 4 重建订阅或直接重放

**目的**：在实时环境中拿到后续样本，或把抓到的请求重放进题目服务。

**命令**：

```bash
# 方案 A：ROS 2 环境
ros2 topic list && ros2 topic echo /flag_topic
# 方案 B：Python 加入组播并只收不发
python3 rtps_listen.py --group 239.255.0.1 --port 7400
```

**失败分支**：订阅收不到数据时确认 QoS 是否匹配（BEST_EFFORT 订阅者收不到 RELIABLE 之外的补包）；需要发送时用 Cyclone/FastDDS 建 writer，注意 topic 名与 type 名必须完全一致；安全域下先加载证书与权限文件。

### Step 5 求解与验证

**目的**：把载荷字段还原成 flag，并用第二条独立证据交叉验证。

**命令**：

```bash
python3 solve.py --pcap dds.pcap --topic /flag
# 交叉验证：tshark 提取的十六进制与脚本输出逐字节比对
```

**失败分支**：解出的字符串缺字符时检查结尾 0 与对齐填充；字段顺序错时对照 IDL 而不是猜；同一话题多条样本不一致时按 writerSN 排序取最新。

## 常见变体与绕过

- **XCDR2**：delimited/plain 布局与成员位图；判据是载荷前 4 字节像总长且紧随 DHEADER。
- **RELIABLE 补包**：HEARTBEAT 后跟 ACKNACK；判据是同一 writerSN 被重发多次。
- **TRANSIENT_LOCAL**：晚加入仍有历史样本；判据是新参与者刚加入就收到旧 SN 的 DATA。
- **静态端点**：无 SPDP/SEDP；判据是只有用户端口流量且无 239.255.0.1。
- **DDS-Security**：子消息被加密；判据是 RTPS 头正常但后续字节无已知子消息 ID。
- **共享内存传输**：同机通信不走 UDP；判据是抓包为空但进程间确有数据，需查实现的 SHM 配置。
- **IPv6**：locator kind 为 IPv6；判据是 24 字节 locator 里地址非零段更长。
- **domain 溢出**：domain>232 端口回绕；判据是按公式算出的端口与实际不符。
- **ROS 2 封装**：话题名带 namespace、类型带 `msg`；判据是 topic 形如 `/ns/topic`。
- **多写者 OWNERSHIP**：同 topic 两个 writer 交替；判据是 writerId 不同但 topic 相同。

## 工具与脚本模板

- `tshark -Y "rtps"`：过滤 RTPS，`-V` 展开子消息树。
- `tshark -T fields -e rtps.data.serializedPayload`：直接导出 DATA 载荷十六进制。
- `Wireshark rtps dissector`：识别内置端点与 PID，适合人工核对。
- `tcpdump -i eth0 -w dds.pcap udp portrange 7400-7600`：现场抓包。
- `Cyclone DDS`：轻量实现，带 `ddsperf` 类示例，可做发布/订阅复现。
- `Fast DDS`：文档完善，XML 配置可直接指定 domain 与 QoS。
- `OpenDDS`：老牌实现，`DCPSInfoRepo` 模式与 RTPS 模式行为不同。
- `ros2 topic list/echo/hz`：ROS 2 环境最快路径，直接看消息体。
- `ros2 bag record`：录话题再离线分析，避免实时抓包丢样本。
- `cyclonedds` Python 绑定：脚本化订阅，适合批量取样本。
- `struct` + 自写 CDR：不依赖实现，CTF 最稳。
- `strings -n 6`：从二进制/抓包里捞 topic 名与类型名。
- `Ghidra`：逆实现里的序列化与 QoS 判定逻辑。
- `ip maddr show`：确认网卡是否加入 DDS 组播组。

```python
# 依赖：仅标准库。加入 DDS 发现组播并 dump RTPS 头
import socket, struct

MCAST, PORT = "239.255.0.1", 7400
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", PORT))
mreq = struct.pack("4s4s", socket.inet_aton(MCAST), socket.inet_aton("0.0.0.0"))
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

while True:
    data, addr = s.recvfrom(65535)
    if data[:4] != b"RTPS":
        continue
    ver, vendor = data[4:6], data[6:8]
    print(addr, "ver", ver.hex(), "vendor", vendor.hex(), "len", len(data))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 端口算出越界 | domain ID 过大导致回绕 | 按实际端口反推 domain，别信配置 |
| 字符串多一个字符 | CDR 长度含结尾 0 | 读长度后减 1 再解码 |
| 字段整体错位 | 未按 4 字节对齐 | 每读一个字段前先对齐 |
| DATA 解成乱码 | 端序判断错 | 看 flags 的 E 位，大端重解 |
| 订阅收不到样本 | QoS 不匹配或未加入组播 | 对齐 RELIABILITY，检查 `IP_ADD_MEMBERSHIP` |
| 只看第一个子消息 | 一个报文含多个子消息 | 按 octetsToNextHeader 循环 |
| 把内置流量当业务 | entityId 固定且 SN 连续 | 按 entityId 过滤，跳过 0x0001xxxx |
| 安全域无明文 | DDS-Security 加密 | 找证书/权限文件或实现开关 |

- 验证：每条报文按子消息循环走完后偏移恰好等于报文长度，才算解析完整。
- 验证：端口公式反推的 domain 与 SPDP 里的 PID_PROTOCOL_VERSION/参数一致，才算域定位正确。
- 验证：解出的 topic 名与 type 名能在 SEDP 参数里成对出现，才算发现结果可信。
- 验证：CDR 解出的字符串可打印且长度字段与剩余字节吻合，才算序列化正确。
- 验证：实时订阅到的样本与抓包中同 writerSN 的载荷逐字节一致，才算重放闭环。

## 进阶方向

- 实现 XCDR2 的 DHEADER 与成员位图解析，覆盖 Fast DDS 默认的 XTypes 流量。
- 逆 DDS-Security 的握手：从证书与 permissions XML 推到可用的加密端点。
- 复现 SHM/零拷贝传输，解释「抓不到包但有数据」的现象。
- 对 ACKNACK 位图做丢包注入实验，验证 RELIABLE 的重传边界。
- 分析 ROS 2 的 rmw 适配层，找出 topic remap 与类型哈希在报文里的痕迹。
- 用 Ghidra 定位厂商私有子消息 ID（不在标准表里），补全实现差异。
- 构建最小 DDS 服务端/客户端对，做跨实现互通矩阵（Fast DDS、Cyclone、OpenDDS）。

## 参考来源

- OMG DDS 规范：https://www.omg.org/spec/DDS/ （访问于 2026-12-13）
- OMG DDSI-RTPS 规范：https://www.omg.org/spec/DDSI-RTPS/ （访问于 2026-12-13）
- OMG DDS-Security 规范：https://www.omg.org/spec/DDS-SECURITY/ （访问于 2026-12-13）
- eProsima Fast DDS：https://github.com/eProsima/Fast-DDS （访问于 2026-12-13）
- Fast DDS 文档：https://fast-dds.docs.eprosima.com/ （访问于 2026-12-13）
- Eclipse Cyclone DDS：https://github.com/eclipse-cyclonedds/cyclonedds （访问于 2026-12-13）
- Wireshark rtps 显示过滤器：https://www.wireshark.org/docs/dfref/r/rtps.html （访问于 2026-12-13）
- Scapy（可选的 RTPS contrib）：https://github.com/secdev/scapy （访问于 2026-12-13）
