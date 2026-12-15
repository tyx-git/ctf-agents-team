---
title: CTF Misc - 游戏协议逆向
categories:
  - misc
topics:
  - game protocol
  - packet capture
  - opcode
  - websocket
  - bot automation
  - anti-cheat
  - replay
signals:
  - game protocol
  - packet
  - opcode
  - websocket
  - pcap
  - bot
  - replay
  - anti-cheat
load_when: 题目给游戏客户端/抓包/服务端，需要还原协议、伪造包、自动化操作或绕过反作弊/时间校验。
---

# CTF Misc - 游戏协议逆向

> **适用版本**: Wireshark 4.2–4.4、Scapy 2.5–2.6、mitmproxy 10–11、Python 3.12、Frida 16–17、protobuf 3.x/4.x
> **最后更新**: 2026-12-14
> **覆盖**: 抓包与传输层判定、序列化格式识别（protobuf varint/flatbuffers/msgpack/自定义 XOR）、帧结构与 opcode 状态机、WebSocket 帧与 mask、Unity/Unreal 网络层、重放与时间戳校验绕过、bot 的 ack 窗口与心跳、EAC/BattlEye 内核通信面
> **参考**: Wireshark 文档、Scapy、mitmproxy、Source 多人网络、Gaffer 网络编程、RFC 6455

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 题目给 `game.pcap`/`capture.pcapng`，或一个能连的在线小游戏服务端。
- 客户端是 Unity（`GameAssembly.dll` + `global-metadata.dat`）或 Unreal（`*-Win64-Shipping.exe`）。
- 流量里出现固定魔数，或 4 字节长度前缀紧接小整数。
- 题目要求「自动玩到 X 分」「不修改客户端通关」「伪造他人分数」。

### 5 分钟检查清单

```bash
tshark -r game.pcap -q -z io,phs          # 协议分层：TCP/UDP/WS 占比
tshark -r game.pcap -q -z conv,tcp        # 会话表：谁连谁、多少包
tshark -r game.pcap -q -z follow,tcp,raw,0 | head -40   # 首包十六进制
strings -n 6 client.bin | grep -iE 'opcode|packet|proto|version' | head
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 固定 4B 长度前缀 + 小整数 | 自定义二进制帧头 | 按长度切帧，列 opcode |
| 每包首字节都在 `0x80`–`0xFF` 之间 | 可能是 varint 或 protobuf tag | 试 `protoc --decode_raw` |
| 高频 20–66 包/秒小包 | 移动/输入同步 | 看时间间隔是否固定 tick |
| HTTP `Upgrade: websocket` | WS 帧 | DevTools 或 mitmproxy 看 Messages |
| 有 `zlib` 头 `0x78 0x9C` | 压缩后再解析 | 先 `zlib.decompress` |
| 每包长度相同、字节分布均匀 | 流密码/CTR 加密 | 找 nonce 与密钥来源 |
| 客户端带 `GameAssembly.dll` | Unity IL2CPP | dump metadata 恢复符号 |
| 有 `EACLauncher`/`BEClient` | 内核反作弊 | 只做协议层，别碰客户端 hook |

## 核心知识点

### 1. 传输层与抓包：先定「帧从哪开始」

| 传输 | 典型游戏类型 | 帧边界来源 | 抓包要点 |
| --- | --- | --- | --- |
| TCP | MMO、回合制、登录 | 长度前缀或分隔符 | `follow,tcp,raw` 拼流后切帧 |
| UDP | FPS、实时动作 | 每包即一帧（或自定义头） | 注意乱序与丢包，别按到达序解析 |
| WebSocket | 网页游戏、H5 | WS 帧头（FIN/opcode/len） | mitmproxy 直接看 Messages |
| HTTP 轮询 | 轻量网页游戏 | 请求边界 | 看 URL 参数与 body 的签名 |
| QUIC/HTTP3 | 新式网页游戏 | QUIC stream | Wireshark 需解密密钥，先导出 SSLKEYLOGFILE |
| 自定义 over TLS | 移动端游戏 | 解密后同 TCP | 装 CA + 绕 pinning |

**为什么这么排**：按「帧边界是否天然存在」排。TCP 是字节流，边界必须由协议自己声明，所以排第一且最需要「先拼流再切」；UDP 每个数据报天然一帧，看似简单但会乱序，反而要在解析时记录序号；WS 与 HTTP 的边界由 RFC 定义好了，工具直接给出，所以排后面。最后一行的 TLS/QUIC 是「看不见帧」的情况：帧格式没变，只是要先解密，因此在取证顺序上永远是最后一步——先确认能不能解密，不能就先做流量统计（`io,phs`）而不是硬解。

### 2. 序列化格式识别：五种常见承载

| 格式 | 识别特征 | 解析方式 | 无 schema 时 |
| --- | --- | --- | --- |
| protobuf | 首字节是 `(field<<3)\|wire`，常见 `0x08`、`0x0A`、`0x12` | `protoc --decode_raw` | 按 tag 手拆，字段号即语义线索 |
| flatbuffers | 前 4B 是 root table offset，尾部有 vtable | `flatc --json --raw-binary` | 手工读 vtable（偏移取负） |
| msgpack | `0x80`–`0x8F` 是 fixmap，`0x90`–`0x9F` 是 fixarray | `msgpack.unpackb` | 直接 dump 成 JSON |
| JSON/文本 | `{`/`[` 开头 | 直接 `json.loads` | — |
| 自定义 XOR | 高熵但字节频率不均，相邻包 XOR 后出现 ASCII | 已知明文推密钥 | 找 `0x00` 对齐或重复密钥 |

**为什么这么排**：按「无 schema 时的可解析性」排。protobuf 即使没有 `.proto` 也能用 `--decode_raw` 读出 tag 与值，是最容易「盲解」的；flatbuffers 有显式 vtable，理论可解但手工读偏移极累，所以排第二且优先找 `.bfbs` schema；msgpack 与 JSON 是自描述，几乎零成本，排后面；自定义 XOR 排最后，因为它的密钥只能靠已知明文或对齐来猜，属于「没有更多信息就做不下去」的一类。识别顺序对应做题顺序：先看首字节判断是不是 protobuf（`0x0A` 的概率极高），不是再试 msgpack，都不行才怀疑 XOR。

### 3. 帧结构与 opcode 状态机

常见布局：

```text
[2B len][1B opcode][2B seq][payload][4B crc32]
```

| opcode 组 | 典型语义 | 服务端是否权威 | 改动风险 |
| --- | --- | --- | --- |
| 0x01–0x0F | 握手、登录、版本校验 | 是 | 改版本号易被拒 |
| 0x10–0x1F | 移动、朝向、输入 | 是（位置由服务端算） | 改坐标触发速度检测 |
| 0x20–0x2F | 动作、攻击、使用物品 | 大部分是 | 改冷却触发校验 |
| 0x30–0x3F | 聊天、社交 | 否 | 改文本基本安全 |
| 0x40–0x4F | 状态同步、广播 | 服务端下发 | 只能读 |
| 0x50+ | 心跳、ack、错误码 | — | 缺失会断线 |

**为什么这么排**：按「服务端权威程度」排。低 opcode 是连接建立阶段，字段少但校验严（版本号、token、时间戳一个不对就断）；移动类的数值虽然由客户端上报，但服务端会用「速度上限 + 距离上限」二次校验，所以排第二且是「能不能改」的分水岭；动作类多数由服务端判定冷却与资源，改了往往只是无效而非报错；聊天类几乎不校验，是验证「帧能构造成功」的最安全试验场；心跳与 ack 排最后但最重要——所有 bot 断线都先怀疑它。

状态机的判据：把每类 opcode 在 pcap 里的出现顺序画成序列，正常会话应是「握手 → 登录 → 心跳/同步交替」。若某个 opcode 只在特定 opcode 之后出现，说明存在前置依赖（例如必须先 `0x11` 才能 `0x12`），自造包时顺序错了会被静默丢弃。

### 4. WebSocket 帧：opcode 与 mask 的硬规则

| 字段 | 长度 | 取值 | 违规后果 |
| --- | --- | --- | --- |
| FIN | 1 bit | 1=最后一帧 | 分片未收齐则丢弃 |
| RSV1–3 | 3 bit | 通常 0 | 非协商扩展置位则断连（1002） |
| opcode | 4 bit | 0x0 继续、0x1 text、0x2 binary、0x8 close、0x9 ping、0xA pong | 未知 opcode → 1002 |
| MASK | 1 bit | 客户端→服务端必须 1，服务端→客户端必须 0 | 缺失 → 1002；多余 → 1002 |
| Payload len | 7/7+16/7+64 | <126 / 126 / 127 三档 | 长度不自洽 → 1002 |
| Masking key | 0 或 4B | 存在时 payload 逐字节 XOR | 用错 key 解出乱码 |

**为什么这么排**：按「协议栈自下而上」排。FIN 与 RSV 决定「这帧是不是完整的消息」，读错会把分片当独立消息；opcode 决定消息语义，是自造包时唯一必填的语义字段；MASK 是 WebSocket 与裸 TCP 最大的差别——浏览器强制客户端加 mask，服务端强制不加，自己写 socket 伪造包时最容易漏的就是这一位；长度三档与 masking key 是最底层的字节布局，排最后是因为它们只影响「怎么切」，不影响「做什么」。做题顺序反过来：先用 DevTools 看 opcode 与 payload，再回到底层确认 mask 与长度编码，最后才手写帧。

ping/pong 是保活：服务端发 `0x9` 必须回 `0xA`，不回会在超时后断连；close 帧的 payload 前 2 字节是状态码（`1000` 正常、`1002` 协议错、`1008` 策略拒绝、`4000+` 私有）。

### 5. Unity 与 Unreal 的网络层落点

| 引擎 | 网络实现 | 客户端落点 | 逆向入口 |
| --- | --- | --- | --- |
| Unity（Mirror） | `NetworkClient` + `NetworkReader/Writer` | `GameAssembly.dll` 的 `Mirror.NetworkReader` | 找 `ReadInt32`/`ReadString` 调用链 |
| Unity（Photon） | Photon Realtime/Quantum | `Photon3Unity3D.dll` 或 IL2CPP 内 | 抓 `OperationCode` 与 `Parameters` 字典 |
| Unity（自研） | 自定义 TCP/UDP | `GameAssembly.dll` + `global-metadata.dat` | dump metadata 后 `il2cpp` 符号恢复 |
| Unreal | `UNetDriver` + `PacketHandler` | `*-Win64-Shipping.exe` 的 `PacketHandler` 组件 | 定位 `FPacketHandlerComponent` 链 |
| Unreal（自定义） | `UIpNetDriver` 子类 | 同上 | 找 `Serialize`/`InternalProcessPacket` |
| 网页/Electron | WebSocket + JS | `app.asar` 或 bundle.js | 直接读源码 |

**为什么这么排**：按「符号可得性」从易到难排。Mirror 是开源框架，IL2CPP 里保留了大量方法名，`ReadInt32`/`ReadString` 这些调用几乎能直接定位帧格式；Photon 有公开协议文档，`OperationCode` 是 1 字节而 `Parameters` 是 key-value，照着文档解即可；自研 Unity 要 dump `global-metadata.dat` 才能拿到方法名，成本上一个台阶；Unreal 的 `PacketHandler` 是链式的（压缩 → 加密 → 校验 → 游戏逻辑），必须先定位链头才知道字节在哪一层被变换，所以排在后；网页游戏排最后是因为根本没有二进制，读源码最快。做题时的判据：先看客户端是不是 Unity（有无 `GameAssembly.dll`），再看有没有 `Photon3Unity3D.dll`，两者都没有才去挖 Unreal 的 handler 链。

### 6. 重放与时间戳校验绕过

| 校验类型 | 服务端判据 | 绕过思路 | 失败表现 |
| --- | --- | --- | --- |
| 单调 seq | 包序号必须递增 | 按捕获顺序原样重放 | `out of order` 断连 |
| nonce 一次性 | 服务端缓存已用 nonce | 抓新包而非旧包；或在窗口过期后重放 | `duplicate nonce` |
| 时间戳窗口 | `\|now - ts\| < W`（常见 ±30s 到 ±5min） | 与服务端对时后重算 ts | `stale packet` |
| HMAC 签名 | `HMAC(key, payload\|ts\|nonce)` | 需要客户端密钥；= 逆向客户端 | `invalid signature` |
| 服务端 tick | 输入按 tick 索引 | 只在该 tick 窗口内提交 | 输入被丢弃 |
| 累计校验 | 校验和覆盖历史 | 重放整段而非单包 | 校验失败踢出 |

**为什么这么排**：按「绕过成本从低到高」排。seq 与 nonce 都只要求「不重复」，原样重放一段合法流量就能过；时间戳窗口要求在窗口内，只要本机时间与服务端偏差可控（NTP 对齐）就能过；HMAC 排第四是因为它没有漏洞可绕，只能把密钥从客户端逆出来，本质是「逆向题」而非「重放题」；tick 与累计校验排最后，是因为它们把「单包合法性」升级成「序列一致性」，此时正确做法是重放整段而不是伪造单包。做题时的判据：先看被拒时的错误码文本（`stale`/`duplicate`/`invalid signature` 三种对应完全不同的路线），再决定是重放、对时还是逆客户端。

### 7. Bot 的 ack 窗口、心跳与限速

| 参数 | 典型量级 | 观察方式 | 调错后果 |
| --- | --- | --- | --- |
| 心跳间隔 | 3–30s | 空闲时抓包看周期 | 超时断线 |
| ack 窗口 | 4–64 个包 | 看 seq 与 ack 的差值峰值 | 大量重传，延迟飙升 |
| 输入 tick | 20–66 Hz（16–50ms） | 连续包的时间差 | 输入被丢或判定为加速 |
| 移动速度上限 | 服务端常量 | 小步试探直到被拒 | 瞬移检测踢出 |
| 频率限制 | 次/秒 | 逐步提速找阈值 | 限流或封禁 |
| 重连退避 | 指数 | 断线后看客户端重试间隔 | 被判定为攻击 |

**为什么这么排**：按「缺失即失败」的紧迫度排。心跳与 ack 是「不发就断」，所以排最前；输入 tick 与速度上限是「发了也可能被拒」，属于效果层面；频率限制与重连退避是「过量才出事」，属于稳定性层面。第三列的「观察方式」都只依赖 pcap，不需要改动服务端：心跳周期看空闲段，ack 窗口看 `seq` 与 `ack` 字段的最大差值，tick 看相邻包时间差的中位数。第四列是调参时的症状对照——把 tick 改成两倍频往往不会更快，而是让服务端的输入缓冲堆积，表现为「延迟高但对局有效」。

### 8. 反作弊的内核通信面（只做观察）

| 组件 | 通信方式 | 可见痕迹 | 对协议层的影响 |
| --- | --- | --- | --- |
| EAC（Easy Anti-Cheat） | 内核驱动 + 用户态服务 | 设备对象、`EasyAntiCheat.sys` | 可能拦截注入与调试，不影响抓包 |
| BattlEye | 内核模块 + 心跳到服务端 | `BEClient_x64.dll`、`BEService` | 客户端被检测会断线 |
| Vanguard | ring0 常驻驱动 | `vgk.sys`、开机自启 | 虚拟机内常无法运行 |
| 自研反作弊 | 客户端完整性哈希 | 启动时校验文件列表 | 改客户端即失败 |
| 服务端行为分析 | 统计输入分布 | 无本地痕迹 | 只能靠「像人」规避 |

**为什么这么排**：按「离协议层的距离」排。前三行都在客户端本地，作用对象是「进程与内存」，因此只要不 hook、不注入，纯协议层发包完全不受影响；自研完整性校验排第四，是因为它会读文件哈希，改了客户端就过不去，但同样不动网络字节；服务端行为分析排最后，是因为它只能靠统计特征识别，对 CTF 场景影响最小。这一节的作用是划边界：CTF 题的服务端是出题人写的，不挂真实反作弊；遇到真实客户端时，正确做法是复制它的协议行为而不是绕过它的驱动。

### 9. 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议层（RFC 6455、protobuf wire format、TCP/UDP 语义）｜L2 实现层（Wireshark/Scapy/mitmproxy/Frida 对同一帧的解析差异）｜L3 环境层（Android 证书信任、反作弊内核模块、Python 运行时）｜L4 题型层（只给 pcap 的题还剩多少）。
- **L1｜WebSocket 帧（RFC 6455）**：仍然成立。FIN/opcode/mask/length 与「客户端必须 mask」自 2011 年未变，Wireshark 4.4 与 mitmproxy 11 的帧视图一致。
- **L1｜protobuf wire format**：仍然成立。字段号 + wire type 的变长编码在 3.x/4.x 与 `protoc --decode_raw` 上一致，无 schema 也能按 tag 拆。
- **L2｜自定义帧头（长度/opcode/seq/CRC）**：条件可用。没有标准，逐题还原仍是唯一办法；CRC 可能是 CRC32C 或取反，先用两帧已知数据对齐再批量解。
- **L2｜mitmproxy 与 Android 证书链**：窗口收窄。Android 7（API 24）起应用默认不信任用户 CA，14/15 未放宽，抓 HTTPS 仍要改 `network_security_config` 或装系统证书。
- **L2｜Frida hook Unity IL2CPP**：条件可用。IL2CPP 常加密 `global-metadata.dat`，需先 dump 恢复符号；Frida 17（2025）移除了 `Module.findExportByName` 一类旧 API，脚本要按 changelog 改。
- **L3｜内核态反作弊**：条件可用。EAC/BattlEye/Vanguard 在 2023 年后普遍进 ring0 并拦用户态 hook；CTF 自研服务端不受影响。
- **L3｜Python socket/asyncio**：仍然成立。接口未变；3.12 起无运行循环时 `asyncio.get_event_loop()` 告警，改用 `asyncio.run`。
- **L3｜Scapy**：仍然成立。2.5→2.6 的 `Raw`/`bind_layers` 用法未变，pcapng 已是默认格式，`rdpcap` 直接读。
- **L4｜题型重心**：仍然成立。2023 年后更多直接给客户端源码或服务端二进制，「逆协议」退化成「读代码找校验点」；只给 pcap 的题通常配可交互服务端，考的是重放与降频。
- **验证**：`tshark -r game.pcap -q -z follow,tcp,raw,0` 导出首包确认帧头，`python3 -c "import scapy;print(scapy.__version__)"` 与 `mitmproxy --version` 核对工具链，再按 Step 2 切前 20 帧，长度字段与实际边界全对齐才算还原成功。

## 攻击链与解题流程

### Step 1：判定传输层与帧边界来源

**前置条件**：拿到 `game.pcap`/`capture.pcapng`，或有一个可连的服务端地址。

**命令**：

```bash
tshark -r game.pcap -q -z io,phs
tshark -r game.pcap -q -z conv,tcp | head -20
tshark -r game.pcap -Y 'http.response.code==101' -T fields -e ip.dst -e tcp.dstport | head
tshark -r game.pcap -q -z follow,tcp,raw,0 | head -30
```

**预期输出**：`io,phs` 显示 `tcp` 或 `udp` 主导及包数；`conv,tcp` 列出服务端 IP:端口与会话包数；若有 `101 Switching Protocols` 则说明是 WebSocket；`follow,tcp,raw` 给出首 30 行十六进制，能看到固定魔数或长度前缀。成功判据：能指出「帧从哪个字节开始、长度字段在哪」。

**失败分支**：
- `io,phs` 里出现大量 `tls` 且无明文 → 需先拿 `SSLKEYLOGFILE` 或做 TLS 解密，否则退到长度分布统计（`io,stat`）。
- 只有 UDP 且包序混乱 → 先按 `ip.id` 或自定义 seq 排序再解析，不要按捕获顺序。
- `follow,tcp` 为空但 conv 有包 → 选错流编号，用 `-z conv,tcp` 列出的端口重试。

### Step 2：切帧并建立 opcode 表

**前置条件**：Step 1 已确认长度前缀位置；需要把字节流切成独立帧。

**命令**：

```bash
tshark -r game.pcap -q -z follow,tcp,raw,0 | sed 's/^[ \t]*[0-9a-f]*[ \t]*//' | tr -d ' \n' | xxd -r -p > stream.bin
python3 - <<'PY'
import struct
data = open('stream.bin','rb').read()
i = 0
while i + 2 <= len(data):
    ln = struct.unpack('>H', data[i:i+2])[0]
    if ln == 0 or i + 2 + ln > len(data):
        print('bad frame at', i, 'len', ln); break
    frame = data[i+2:i+2+ln]
    print(f'{i:6d} op={frame[0]:#04x} seq={struct.unpack(">H", frame[1:3])[0]:5d} payload={frame[3:19].hex()}')
    i += 2 + ln
PY
```

**预期输出**：连续切出数百帧且无 `bad frame`；`op=` 值集中在少数几个（如 `0x01`、`0x11`、`0x50`），`seq` 单调递增。成功判据：帧数与 pcap 中「该会话的 PSH 包数」量级一致，无越界。

**失败分支**：
- 第一刀就 `bad frame` → 长度字段可能是含头长度或 4 字节，改成 `'>I'` 或 `ln - 4` 重试。
- 切到一半错位 → 存在压缩或加密，先看 payload 首字节是不是 `0x78`（zlib）再决定解压层。
- opcode 值分布均匀且无重复 → 已经切在加密数据上，回头做 XOR/密钥分析。

### Step 3：识别序列化格式并映射字段

**前置条件**：Step 2 已得到独立帧；需要知道 payload 里各字段的含义。

**命令**：

```bash
python3 -c "import sys;d=open('one.bin','rb').read();print(d[:64].hex())"
protoc --decode_raw < one.bin | head -30
python3 -c "import msgpack;print(msgpack.unpackb(open('one.bin','rb').read(), raw=False))"
```

**预期输出**：`protoc --decode_raw` 输出 `1: 1234` / `2 { 1: "login" }` 一类的 tag 结构；msgpack 成功解成 Python dict；两者都报错说明是自定义二进制。成功判据：能把「改坐标」这类操作与某个 tag 或字节偏移对应起来。

**失败分支**：
- `protoc` 报 `Failed to parse input` 且首字节不在 `0x08/0x0A/0x12` → 不是 protobuf，试 msgpack 或 flatbuffers。
- msgpack 报 `ExtraData` → 前面有自定义头，先剥 4–8 字节再解。
- 两个都失败且字节分布均匀 → 试 XOR：用两帧已知 payload XOR，出现大量 `0x00` 说明同密钥。

### Step 4：还原加密/校验并用已知明文验证

**前置条件**：Step 3 确认存在变换层（压缩、XOR、HMAC、CRC）。

**命令**：

```python
import zlib, struct
raw = open('one.bin','rb').read()
try:
    print(zlib.decompress(raw))
except zlib.error as e:
    print('not zlib:', e)
print('crc32', hex(zlib.crc32(raw[:-4]) & 0xffffffff), 'tail', raw[-4:].hex())
```

**预期输出**：解压成功并露出可读 JSON/二进制；CRC 复算值与包尾 4 字节一致（`0x00000000` 差异说明算法或范围不对）。成功判据：至少一帧能被独立复算并通过服务端校验。

**失败分支**：
- `zlib.error: incorrect header` → 可能是 raw deflate（`-15`）或 gzip（`0x1f8b`），换 `zlib.decompressobj(-15)` 或 `gzip`。
- CRC 对不上 → 覆盖范围错（可能不含长度字段）或算法是 CRC32C，用 `crcmod` 的 `Crc32c` 重试。
- 校验是 HMAC 且无密钥 → 该路径只能靠逆向客户端，转 Step 5 的「改客户端」而非「伪造包」。

### Step 5：构造/重放并自动化

**前置条件**：Step 4 能独立生成一帧合法数据；目标是自动化或伪造。

**命令**：

```python
import socket, struct, time
def frame(op, seq, payload):
    body = bytes([op]) + struct.pack('>H', seq & 0xffff) + payload
    return struct.pack('>H', len(body)) + body

s = socket.create_connection(('127.0.0.1', 7777), timeout=5)
s.sendall(frame(0x01, 1, b'{"user":"a","ver":3}'))
print(s.recv(4096).hex())
for seq in range(2, 40):
    s.sendall(frame(0x11, seq, struct.pack('>hh', 100 + seq, 200)))
    time.sleep(0.05)          # 20Hz，匹配服务端 tick
    if seq % 20 == 0:
        s.sendall(frame(0x50, seq, b''))   # 心跳
```

**预期输出**：登录返回会话 id；移动包被接受且服务端下发状态同步（`0x40` 组）；长时间运行无 `out of order` 断连。成功判据：在不修改客户端的前提下，服务端状态按预期变化。

**失败分支**：
- 登录即断 → 版本号/token 不对，回 pcap 对比首包每个字节。
- 移动被拒 → 速度超上限，把步长改小或降低频率。
- 跑几十秒后断 → 缺心跳或 ack，按第 7 节的量级补 `0x50`。
- 被 `invalid signature` 拒 → 存在 HMAC，转「逆向客户端取密钥」而非继续试。

## 常见变体与绕过

- **Protobuf 无 schema**：`protoc --decode_raw` 先看 tag，再靠字段长度与取值域反推语义。
- **flatbuffers**：优先找 `.bfbs`，没 schema 时手工读 vtable（偏移为负）。
- **msgpack 嵌套**：`0x80`–`0x8F` 是 fixmap，先解外层再解内层。
- **压缩包**：`0x78 0x9C` 是 zlib，`0x1f 0x8b` 是 gzip，`-15` 是 raw deflate。
- **多路复用**：帧头带 channel id 时，要按 channel 分别维护 seq 状态机。
- **加密升级**：握手阶段明文、登录后换钥，抓包要覆盖握手全过程。
- **反作弊**：校验客户端文件哈希时，改内存不落盘；只做协议层则不受影响。
- **服务器权威**：只能改输入不能改结果，此时目标改成「用合法输入达成状态」。
- **WebSocket 分片**：大包被拆成 `0x0` 继续帧，必须先按 FIN 拼完整再解析。
- **UDP 乱序**：按自定义 seq 排序后再做差分，否则字段映射全错。

## 工具与脚本模板

- `tshark` — 命令行抓包与流导出（`-z follow`、`-z io,phs`）
- `Wireshark` — 图形化分析、Follow Stream、Export Objects
- `Scapy` — 自定义层与包重组
- `mitmproxy` — HTTP/WS 拦截与改包
- `protoc` — `--decode_raw` 无 schema 解码
- `msgpack`（Python）— msgpack 解析
- `flatc` — flatbuffers 反序列化
- `websockets`（Python）— WS 客户端
- `Frida` — Unity IL2CPP 符号恢复与 hook
- `Il2CppDumper` — dump `global-metadata.dat`
- `binwalk` — 识别包内嵌压缩/固件
- `crcmod` — CRC32C 等变体校验

```python
# 只读脚本：统计 pcap 里每类 opcode 的帧数、间隔与 seq 连续性
import struct
import sys
from collections import Counter, defaultdict

def frames(path):
    data = open(path, 'rb').read()
    i = 0
    while i + 2 <= len(data):
        ln = struct.unpack('>H', data[i:i+2])[0]
        if ln < 3 or i + 2 + ln > len(data):
            return
        body = data[i+2:i+2+ln]
        yield body[0], struct.unpack('>H', body[1:3])[0], i
        i += 2 + ln

count = Counter()
seqs = defaultdict(list)
for op, seq, off in frames(sys.argv[1]):
    count[op] += 1
    seqs[op].append(seq)

for op, n in count.most_common():
    s = seqs[op]
    gaps = sum(1 for a, b in zip(s, s[1:]) if b != a + 1)
    print(f'op={op:#04x} count={n:5d} gaps={gaps:3d} first={s[0]} last={s[-1]}')
```

脚本只读文件、不连服务端，输出每类 opcode 的帧数与 seq 断点数：`gaps` 非零的 opcode 说明该组有自己的 seq 空间或中间有丢包，是判定「哪一组需要单独维护状态机」的最快依据。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 切帧错位 | 首刀就越界 | 试「长度含头」与「长度不含头」两种 |
| 把分片当独立消息 | 解析出半截 JSON | 按 WS FIN 位拼完整帧 |
| 漏 mask 位 | 服务端 1002 断连 | 客户端→服务端帧必须带 4B masking key |
| 按到达序解析 UDP | 字段映射全错 | 先按自定义 seq 排序 |
| 包被拒但无错误码 | 缺 seq 或签名 | 与 pcap 首包逐字节对比 |
| 乱码 | 压缩/加密未剥 | 先看 `0x78`/`0x1f8b` 头 |
| 重放无效 | nonce/时间戳 | 抓新包或与服务端对时 |
| 频繁断线 | 缺心跳/ack | 按 3–30s 补 `0x50` 组 |
| 坐标被拒 | 服务端速度上限 | 缩小步长、降频 |
| CRC 对不上 | 范围或算法错 | 排除长度字段，或试 CRC32C |

验证：服务端接受且状态变化符合预期；重放同一段能在新会话复现；长时间运行无断连。

## 进阶方向

- 协议 fuzz（用 Scapy 变异帧并观察服务端错误码分布）。
- 状态同步与插值逆向（服务端下发 vs 客户端预测的差分）。
- 反作弊对抗的合规边界（只做协议层，不碰驱动）。
- 帧加密侧信道（长度与时间泄漏语义）。
- 大规模 bot 调度（连接池、tick 对齐、重连退避）。

## 参考来源

- [RFC 6455 - The WebSocket Protocol](https://datatracker.ietf.org/doc/html/rfc6455) — 访问于 2026-12-14
- [Protocol Buffers - Encoding](https://protobuf.dev/programming-guides/encoding/) — 访问于 2026-12-14
- [Wireshark 文档](https://www.wireshark.org/docs/) — 访问于 2026-12-14
- [Scapy 文档](https://scapy.readthedocs.io/) — 访问于 2026-12-14
- [mitmproxy 文档](https://docs.mitmproxy.org/stable/) — 访问于 2026-12-14
- [Source Multiplayer Networking](https://developer.valvesoftware.com/wiki/Source_Multiplayer_Networking) — 访问于 2026-12-14
- [Gaffer On Games - Networked Physics](https://gafferongames.com/post/networked_physics_2004/) — 访问于 2026-12-14
- [Mirror Networking 文档](https://mirror-networking.gitbook.io/docs) — 访问于 2026-12-14
