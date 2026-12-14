---
title: "CTF Forensics - TCP 分段/重叠/分片规避"
categories: ["forensics"]
topics:
  - "OS、NIDS 与端点三套重组策略的差异矩阵"
  - "TCP 重叠的三种几何与 insertion/evasion 语义"
  - "TTL 与路径差异制造单向可见性"
  - "IP 分片重叠、微小分片与重组超时"
  - "序号图、SACK 与端点日志的三角校验"
signals:
  - "同一方向两个段的序号区间重叠，且重叠部分载荷字节不同"
  - "tcp.analysis.retransmission 与 out_of_order 在同一流上大量并存"
  - "重叠段的 TTL 比同流其它段小 1–2，且端点从未确认该段"
  - "IPv4 分片重叠区间内数据不同，首片 MF=1 但总长异常短"
  - "端点 bytes_received 大于 pcap 重组出的应用层字节数"
  - "同一请求在 IDS 日志里是正常路径，在应用日志里是穿越路径"
  - "流中出现大量 1 字节载荷的小段，且序号连续无空洞"
  - "分片在 ipfrag_time 内未集齐，端点却完整收到了数据报"
load_when: "pcap 中同一 TCP 流序号重叠、载荷矛盾或分片异常，需要判断是链路故障、NIDS 误报还是刻意规避重组时加载本文"
---

# CTF Forensics - TCP 分段/重叠/分片规避

> **适用版本**：Linux 4.4–6.12、Windows 10/11、FreeBSD 12–14 的 TCP/IP 栈；Snort 2.9/3.x、Suricata 6/7、Zeek 5–7 的重组实现；Wireshark/tshark 3.6–4.x。
> **最后更新**：2026-12-14
> **覆盖**：重组策略差异、TCP 重叠的三种几何、TTL 单向可见、IP 分片重叠与超时、序号图与端点日志的交叉验证。
> **参考**：2025–2026 年的重叠重组实测论文、Suricata 缺陷跟踪、RFC 1858/8200/6946、Wireshark 重组文档，链接见文末。
> **边界**：本文只写「重组差异如何被用来制造证据缺口、如何反推」；完整流导出后的 TLS 解密与证书分析见 `knowledge/forensics-tls-decrypt`，SMB/Kerberos 层的事务与认证字段见 `knowledge/forensics-smb-kerberos`。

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

| 观察到的现象 | 说明 | 下一步 |
|---|---|---|
| 两段序号区间相交且重叠区字节不同 | 已构成重叠，是否生效取决于端点策略 | 用序号图定位，再取端点侧字节数校验 |
| 重叠段的 TTL 明显更小 | 该段可能在到达 IDS 前就 TTL 耗尽，形成单向可见 | 对比同流其它段 TTL，画 TTL 序列 |
| 端点确认了 IDS 侧从未见过的字节 | 端点重组结果与捕获不同，说明抓包点不在端点上 | 以端点日志为准，重新界定证据 |
| `pcap` 重组出的 HTTP 请求路径与访问日志不一致 | 典型 insertion/evasion：两侧看到的不是同一串字节 | 逐段还原，找分叉点 |
| 出现大量 1 字节载荷的小段 | 微小分片/微小段，用于撑爆队列或绕过按长度匹配的规则 | 统计载荷长度分布，看是否与正常 MTU 分割不符 |
| IPv4 分片重叠且 `ip.id` 相同但数据不同 | 经典分片重叠规避 | 按 `ip.id` 聚合，逐片看 `frag_offset` 与 `MF` |
| 端点侧 `nstat` 的 `IpReasmFails` 为 0 但 pcap 里分片不齐 | 捕获点丢片，不是端点没收到 | 与接口计数器和 SPAN 丢弃对账 |
| 同一会话在 Zeek 的 `conn.log` 里 bytes 与 pcap 差一截 | 重组/裁剪口径不同，或存在被忽略的重叠段 | 用 `conn.log` 的 `orig_bytes`/`resp_bytes` 做基线 |

这类题的结论强度取决于**能否拿到端点侧数字**：只有 pcap 时最多说「存在重叠」，有端点日志才能说「端点采纳了哪一份」。

## 核心知识点

### 重组策略矩阵：同一串字节，四个不同的世界

TCP 与 IP 都允许重叠，规范没有规定重叠部分该保留谁，于是实现分成了两派：

| 实现 | 重叠处理倾向 | 备注 |
|---|---|---|
| Linux（TCP） | 已到达的数据优先，重叠的新数据通常被丢弃 | 例外在「部分重叠且向右扩展」与 SACK 重传路径 |
| Windows 10/11（TCP） | 同样偏向先到数据 | 与旧版差异主要在边界情形 |
| FreeBSD/macOS（TCP） | 偏向先到数据 | 三者在主流路径上趋同 |
| Snort `stream5`/`stream_tcp` | **可选择目标 OS 的 policy** | `first`/`last`/`linux`/`windows`/`bsd` 等，配错即失配 |
| Suricata `stream` | 自行实现，长期以「与主流 OS 对齐」为目标 | 2026 年仍有边界缺陷（见 issue 9099） |
| Zeek | 以连接为单位做内容重组，冲突时按到达顺序 | 分析侧通常比检测侧更保守 |

对攻击方，这套差异给出两个方向的利用：

- **Insertion**：构造一段「端点会丢弃、IDS 会采纳」的数据。IDS 看到的是无害版本，端点执行的是另一份；
- **Evasion**：反过来，构造「IDS 丢弃、端点采纳」的数据，让恶意串在 IDS 眼里根本不存在。

判定的关键不是「有没有重叠」，而是**重叠部分两侧是否给出不同字节**。完全相同的重传是正常网络行为，字节不同才是信号。

IPv6 侧规则被规范钉死：RFC 8200 要求重叠分片**整包丢弃**，所以 IPv6 下分片重叠这条利用路径基本失效；IPv4 没有等价强制，才是主战场。

### TCP 重叠的三种几何：前向覆盖、后向覆盖、空洞填充

把段按 `[seq, seq+len)` 画在数轴上，重叠只有三种形态：

1. **前向覆盖**：新段起点落在已有数据内部、终点更远。已有部分被保留还是被替换，取决于策略；这是最常见的构造方式。
2. **后向覆盖**：新段起点早于已有数据、终点落在其内部。等价于「重传一个更短的段，内容不同」。
3. **空洞填充**：先制造序号空洞，再用一个跨空洞的段填上，使不同接收方对「是否连续」的判断不同。

三种形态在 Wireshark 里的表现一致但成因不同：都会被标成 out-of-order 或 retransmission，肉眼看不出差别。**必须按 `tcp.seq_raw` 排序后自己算区间交集**，不能只信专家信息。

一个反直觉的点：真正的重传会带相同的 `tcp.options.timestamp.tsval`（或至少单调），而刻意伪造的重叠段常用新的 TSval、甚至不带时间戳选项。TSval 的跳变是区分「网络重传」与「人为构造」的强判据。

### TTL 与路径差异：让同一份流量只在一边可见

TTL 是制造单向可见性最便宜的工具：

- 攻击者发送 TTL 刚好够到端点的段，路径上的 IDS/镜像点因为多一跳而收不到；
- 或者反过来，让某段在到达镜像点前过期，端点却因路由更短而收到；
- 配合非对称路由，可以让「IDS 看到的流」与「端点的流」在序号空间上完全错位。

检测侧的对应判据是 **TTL 序列**：正常流的 TTL 在同一路径上稳定（同一跳数），出现 TTL 突然减 1–2 且该段未被端点确认，就是强信号。把 TTL 与 `tcp.analysis` 标记叠加看，比单看任何一个都可靠。

同样的思路也适用于 IP 选项、TCP 选项顺序、以及 middlebox 对非法选项的丢弃行为——任何「中间设备与端点处理不同」的地方都能被用来制造分歧。

### IP 分片：重组超时、队列上限与微小分片

IPv4 分片的重组是**有时间窗**的：

- Linux 的 `net.ipv4.ipfrag_time` 默认 30 秒，超时后整组丢弃；
- `ipfrag_high_thresh` 默认约 4 MB、`ipfrag_low_thresh` 约 3 MB，队列满时最老的组被清；
- `ipfrag_max_dist` 默认 64，限制同一 `ip.id` 的乱序距离。

这三条给出两个可用手法：**慢速分片**（把分片间隔拉到接近超时，让 IDS 的重组窗口先失效）和**队列挤压**（用大量不完整分片挤掉目标组）。2018 年 FragmentSmack 之后内核调整了记账方式，纯粹靠分片数量打 DoS 的门槛提高了，但**重组窗口本身仍然存在**。

微小分片（1 字节载荷）另有用处：它能让按「包长/载荷特征」匹配的规则失效，同时把重组成本推高。检测侧看两点：分片数量与数据报大小的比例是否异常，以及 `ip.id` 是否被复用于大量不同数据报。

IPv6 侧还有 atomic fragments（RFC 6946）：单个不分片的数据报也带 Fragment 头，某些实现会走分片重组路径，历史上被用来绕过只检查 Fragment 头的过滤规则。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| Linux 分片 sysctl（`ipfrag_time` 30s、`high_thresh` 4MB） | 超时与队列上限决定慢速分片能否生效 | 默认值多年未变；容器与 netns 内可被单独修改 |
| RFC 8200 要求 IPv6 重叠分片整包丢弃 | IPv6 下重叠手法基本失效 | 仍有效，实现一致性较好 |
| Linux 4.9+（FragmentSmack 之后）的队列记账 | 纯数量型分片 DoS 变难，窗口仍在 | 现代内核默认 |
| Snort 2 `stream5 policy`（first/last/linux/windows/bsd…） | 策略与目标 OS 不符即产生系统性偏差 | Snort 3 改为 `stream_tcp` 配置，仍保留 OS 建模 |
| Suricata 6/7 的 stream 引擎 | 重叠边界仍有缺陷（issue 9099，2026 年） | 需按版本公告确认，不能假设「一定对」 |
| Wireshark 4.x `tcp.reassemble_out_of_order` 偏好 | 关闭时可看到原始段顺序，是分析重叠的首选 | 默认与版本相关，分析前先确认 |
| GRO/TSO 卸载 | 捕获点上的段边界与线路不同，制造假重叠/假重传 | 普遍开启，主机内抓包必须考虑 |
| QUIC/HTTP3 | TCP 层手法不适用，改为包号与帧级重叠 | 部署上升，需要另一套方法 |
| TLS 1.3 之后的记录层 | 应用层内容全加密，但重叠仍可影响握手与记录边界 | 仍是有效攻击面 |

结论：**重叠在 IPv4/TCP 上仍可用，但依赖目标实现与捕获点**；把它当成「通用绕过」写进结论一定会翻车。

### 检测侧：序号图、SACK 与端点日志的三角校验

三层证据缺一不可：

1. **序号图**：以相对序号为纵轴、时间为横轴，把每段画成线段。重叠表现为线段相交；真正的重传是几乎重合的短线，人为构造常表现为「同起点、不同终点」或「同终点、不同起点」。
2. **SACK 与 TSval**：`tcp.options.sack_le`/`sack_re` 说明端点实际收到了哪些区间；被 SACK 的区间如果与「重叠段」矛盾，说明端点采纳了另一份数据。TSval 的单调性可区分重传与伪造。
3. **端点侧计数**：`ss -ti` 的 `bytes_received`、`nstat` 的 `TcpExtTCPOFOQueue`/`TcpInSegs`、应用日志的请求行。三者的口径不同，但**端点收到的字节数是唯一的 ground truth**。

只要这三层能对齐，就能给出「谁采纳了哪份字节」的确定结论；对齐不了（例如只有 SPAN 抓包），结论必须降级为「存在重叠，端点采纳情况未知」。

## 攻击链与解题流程

### Step 1 抽出单条流，建序号基线

**目的**：把「流」从噪声里分离出来，先确定 ISN 与相对序号，后面所有判据都基于它。
**命令**：

```bash
tshark -r cap.pcap -Y "tcp.stream==3" -T fields \
  -e frame.number -e frame.time_relative -e ip.src -e tcp.srcport \
  -e tcp.seq_raw -e tcp.len -e tcp.flags -e ip.ttl > s3.tsv
tshark -r cap.pcap -q -z follow,tcp,raw,3 | head -20
```

**失败分支**：`tcp.stream` 编号在 pcapng 多接口合并后会变 → 改用五元组过滤（`-Y "ip.addr==... && tcp.port==..."`）；`follow,tcp,raw` 输出为空 → 流不完整或全被截断，改看 `tcp.len` 是否大量为 0。

### Step 2 找重叠并判定字节是否一致

**目的**：区分「正常重传」与「重叠且内容不同」，后者才是规避信号。
**命令**：

```bash
python3 tcp_overlap.py cap.pcap --port 80 > overlap.txt
head -30 overlap.txt
# 只看被 Wireshark 标为 out-of-order 的帧
tshark -r cap.pcap -Y "tcp.analysis.out_of_order" -T fields -e frame.number -e tcp.seq_raw -e tcp.len | head
```

**失败分支**：脚本报「非以太网链路类型」 → 抓包是 `-i any` 的 Linux cooked capture（linktype 113）或 loopback，需要按链路类型调整头长，而不是当成解析失败；重叠数为 0 但应用层内容异常 → 可能是 IP 分片层重叠，转 Step 3。

### Step 3 分片层检查：重叠、微小分片与超时

**目的**：确认是否存在 IPv4 分片重叠，以及分片是否因超时/队列被丢弃。
**命令**：

```bash
tshark -r cap.pcap -Y "ip.flags.mf==1 || ip.frag_offset>0" \
  -T fields -e frame.number -e ip.id -e ip.frag_offset -e ip.len -e ip.ttl | head -40
tshark -r cap.pcap -Y "ip.frag_offset>0 && ip.len<80" -T fields -e frame.number | wc -l
```

**失败分支**：分片在 pcap 里不齐但端点正常通信 → 捕获点丢了片，先与接口计数器对账；`ip.id` 复用严重 → 可能是 NAT 或负载均衡后的重写，不能按 `ip.id` 聚合，改用「源/目的 + 时间窗」。

### Step 4 端点侧补位：把「端点看到了什么」钉死

**目的**：拿到唯一可信的 ground truth，判断端点采纳了哪一份字节。
**命令**：

```bash
ss -tin state established '( sport = :80 or dport = :80 )' | head -20
nstat -az | grep -E "TcpInSegs|TcpExtTCPOFOQueue|IpReasmFails|IpReasmOKs"
# 应用侧：请求行与 body 长度
grep -c '^' /var/log/nginx/access.log; tail -5 /var/log/nginx/access.log
```

**失败分支**：连接已关闭，`ss` 取不到 → 改用 `nstat` 的累计计数与日志；应用日志被轮转 → 从 `access.log.1`/压缩包补齐时间窗，仍缺则在结论里标注「端点侧不可得」。

### Step 5 结论：故障、误报还是刻意规避

**目的**：把技术现象映射到定性结论，并写明证据强度。
**命令**：

```bash
awk -F'\t' '{print $3,$5,$6,$8}' s3.tsv | sort -k3,3n | uniq -c | sort -rn | head
python3 tcp_overlap.py cap.pcap --port 80 --only-conflict | wc -l
```

**失败分支**：重叠存在但字节完全一致 → 是重传，不是规避，结论必须写成「链路重传」；重叠存在且字节不同，但端点日志缺失 → 只能写「疑似 insertion/evasion，端点采纳未知」，不能直接定性为攻击。

## 常见变体与绕过

1. **单字节重叠**：只改重叠区 1 个字节，绕过按串匹配的规则，肉眼几乎看不出。
2. **前向覆盖构造双语义**：同一序号区间在两侧解析成不同 URL（`/a/../admin` 与 `/a/`）。
3. **后向覆盖截断**：用更短的段覆盖长段，让 IDS 认为请求已结束，端点继续拼接。
4. **TTL 定向丢弃**：让重叠段只到达端点或只到达 IDS，形成单向可见。
5. **慢速分片**：分片间隔贴近 `ipfrag_time`，让 IDS 先超时丢弃，端点后到齐。
6. **微小分片洪泛**：1 字节载荷撑高重组成本，同时规避长度匹配。
7. **IPv6 atomic fragment**：单包也带 Fragment 头，触发只检查该头的过滤逻辑。
8. **TCP 选项差异**：构造非法/超长选项，让 middlebox 丢弃而端点接受。
9. **序号回绕处做重叠**：在 2^32 回绕点附近构造，很多脚本与工具在此处算错。
10. **QUIC 帧级重叠**：TCP 层手法不适用，改为在 QUIC 包号与 STREAM 帧偏移上做文章（实现差异大，未验证细节）。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读安全 |
|---|---|---|
| `tshark -z follow,tcp,raw` | 导出单流原始字节 | 是 |
| `tshark -Y "tcp.analysis.out_of_order"` | 筛乱序/重叠候选 | 是 |
| `tshark -T fields -e tcp.seq_raw` | 建序号基线 | 是 |
| `tcpdump -s 0 -w` | 全量抓包（避免截断干扰） | 是 |
| `scapy` | 构造/解析重叠段做复现 | 是（只发不收时例外） |
| `suricata -r` | 用不同策略回放同一 pcap | 是 |
| `zeek -r` | 生成 conn/tcp 级日志 | 是 |
| `snort -r` | 验证 policy 差异 | 是 |
| `ss -ti` | 端点连接状态与字节数 | 是 |
| `nstat -az` | 内核重传/乱序/分片计数 | 是 |
| `ethtool -K` | 关闭卸载以复现真实段边界 | 否（改配置） |
| `tcpreplay` | 按原时序重放 | 否（发包） |
| `nfdump` | flow 侧字节数基线 | 是 |

**只读脚本：`tcp_overlap.py`（按方向检测序号重叠且载荷冲突）**

```python
#!/usr/bin/env python3
# 只读检测：解析经典 pcap（以太网 + IPv4 + 非分片 TCP），报告重叠且字节不同的段对
# 用法: python3 tcp_overlap.py cap.pcap --port 80 [--only-conflict]
import argparse, struct

def parse(path):
    d = open(path, "rb").read()                      # 只读
    for e in ("<", ">"):
        if struct.unpack(e + "I", d[:4])[0] == 0xA1B2C3D4:
            endian = e; break
    else:
        raise SystemExit("非经典 pcap")
    link = struct.unpack(endian + "I", d[20:24])[0]
    if link != 1:
        raise SystemExit(f"linktype={link}，本脚本只处理以太网(1)")
    off = 24
    while off + 16 <= len(d):
        _, _, incl, _ = struct.unpack(endian + "4I", d[off:off + 16]); off += 16
        yield d[off:off + incl]; off += incl

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--only-conflict", action="store_true")
    a = ap.parse_args()

    flows, conflicts = {}, 0
    for pkt in parse(a.pcap):
        if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
            continue
        ip = pkt[14:]; ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6 or int.from_bytes(ip[6:8], "big") & 0x3FFF:
            continue                                  # 跳过非 TCP 与分片
        tcp = ip[ihl:]; doff = (tcp[12] >> 4) * 4
        seq = int.from_bytes(tcp[4:8], "big")
        payload = tcp[doff:]
        if not payload:
            continue
        key = (ip[12:16], tcp[0:2], ip[16:20], tcp[2:4])  # 单向：src/port/dst/port
        if a.port and a.port not in (int.from_bytes(tcp[0:2], "big"), int.from_bytes(tcp[2:4], "big")):
            continue
        segs = flows.setdefault(key, [])
        for s0, data in segs:
            lo, hi = max(seq, s0), min(seq + len(payload), s0 + len(data))
            if lo < hi:
                mine = payload[lo - seq:hi - seq]
                other = data[lo - s0:hi - s0]
                if mine != other:
                    conflicts += 1
                    print(f"CONFLICT seq={seq} len={len(payload)} vs seq={s0} len={len(data)} "
                          f"overlap={hi - lo} at={lo}")
                elif not a.only_conflict:
                    print(f"dup seq={seq} len={len(payload)} overlaps {s0}+{len(data)} (same bytes)")
        segs.append((seq, payload))
    print(f"# flows={len(flows)} conflicts={conflicts}")

if __name__ == "__main__":
    main()
```

脚本只读、只做区间比较；`& 0x3FFF` 同时排除 MF 与分片偏移非零的包，避免把分片误当完整段。序号回绕（2^32 附近）未做归一化，属已知限制。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把重传当重叠规避 | `tcp.analysis.retransmission` 很多 | 逐字节比对重叠区，一致即重传 |
| 只信 Wireshark 的专家信息 | 专家提示不区分「同字节」与「不同字节」 | 自算区间交集，或看 expert 详情里的具体描述 |
| 忽略链路类型 | 脚本在 `-i any` 的包上全错位 | 先读全局头 linktype，Linux cooked 是 113 |
| 用 pcap 重组结果代表端点 | 两者可能采纳不同字节 | 用 `ss`/`nstat`/应用日志给端点字节数 |
| 忘记序号回绕 | 在 2^32 附近算出巨大重叠 | 用相对序号（减 ISN）后比较 |
| 把 GRO 合并段当异常大包 | 单段 64 KB，远超 MTU | `ethtool -K` 关卸载后复现，或看捕获点 |
| 分片不齐就判「端点没收到」 | 可能只是捕获点丢片 | 与 `IpReasmOKs`/`IpReasmFails` 对账 |

## 进阶方向

1. **策略矩阵自动标定**：用一组构造样本对目标 OS 与 IDS 做黑盒探测，自动推断其重叠策略（论文已给出方法，工程化未验证）。
2. **TSval 指纹**：用时间戳选项的单调性与粒度区分真实主机、中间盒与伪造流量。
3. **Suricata issue 9099 的影响面**：非相邻前驱检查缺失会导致哪些规则漏检，需要按版本实测。
4. **QUIC 层的等价手法**：包号重叠与 STREAM 帧偏移的处理差异，是否可复现 insertion/evasion。
5. **端点侧 eBPF 采集**：在 `tcp_receive_reset`/`tcp_retransmit_skb` 挂钩子，拿到内核视角的段序，作为 ground truth（需 BTF 与内核版本匹配）。

## 参考来源

- [Overlapping IPv4, IPv6, and TCP data: exploring multiple overlaps with Pyrolyse（arXiv 2508.00735）](https://arxiv.org/abs/2508.00735) （访问于 2026-12-14）
- [Overlapping data in network protocols: bridging OS and NIDS reassembly gap（arXiv 2504.21618）](https://arxiv.org/abs/2504.21618) （访问于 2026-12-14）
- [Suricata #9099：TCP 重组重叠检查漏掉非相邻前驱](https://redmine.openinfosecfoundation.org/issues/9099) （访问于 2026-12-14）
- [RFC 8200：IPv6 规范（重叠分片须整包丢弃）](https://www.rfc-editor.org/rfc/rfc8200.html) （访问于 2026-12-14）
- [RFC 1858：TCP/IP 分片与重叠的安全考量](https://www.rfc-editor.org/rfc/rfc1858.html) （访问于 2026-12-14）
- [RFC 6946：IPv6 atomic fragments](https://www.rfc-editor.org/rfc/rfc6946.html) （访问于 2026-12-14）
- [Wireshark 用户手册：TCP 重组设置](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html) （访问于 2026-12-14）
- [tcp(7) 手册页：Linux TCP 行为与选项](https://man7.org/linux/man-pages/man7/tcp.7.html) （访问于 2026-12-14）
- [Snort 3 文档（stream_tcp 与目标 OS 策略）](https://docs.snort.org/) （访问于 2026-12-14）
