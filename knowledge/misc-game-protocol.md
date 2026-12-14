---
title: CTF Misc - 游戏协议逆向
categories: ["misc"]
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

> **适用版本**: Wireshark 4.2，Scapy 2.5，mitmproxy 10，Python 3.12，Frida 16
> **最后更新**: 2026-11-28
> **覆盖**: 抓包与协议还原、opcode/长度/校验、加密与压缩、WebSocket、重放/伪造、bot 自动化、时间作弊
> **参考**: Wireshark 文档, Scapy, mitmproxy, Source 网络, Gaffer 网络

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [协议分层与抓包](#协议分层与抓包)
  - [帧结构还原](#帧结构还原)
  - [opcode 与状态机](#opcode-与状态机)
  - [加密与校验](#加密与校验)
  - [WebSocket 与 HTTP 游戏](#websocket-与-http-游戏)
  - [重放与伪造](#重放与伪造)
  - [Bot 自动化](#bot-自动化)
  - [时间与反作弊](#时间与反作弊)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

游戏协议题通常给 pcap、客户端、服务端或“在线小游戏”。核心是“**还原帧格式**”：长度、opcode、序列号、校验、加密。

五分钟内做完：

1. 看传输层：TCP/UDP/WebSocket。
2. 找帧边界：长度字段/分隔符/固定头。
3. 列 opcode 与字段（登录、移动、聊天、动作）。
4. 看是否有加密/XOR/压缩。
5. 看客户端源码/日志/字符串。
6. 找服务端校验点（位置、速度、时间）。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 固定 4B 长度前缀 | 帧头 | 按长度切分 |
| 小整数递增 | opcode/seq | 映射功能 |
| 高频小包 | 移动/心跳 | 看频率 |
| WebSocket 文本 | JSON 协议 | 抓帧 |
| 校验和 | CRC/adler | 复算 |
| 客户端有 js | 逻辑可读 | 直接改 |

## 核心知识点

### 协议分层与抓包

- 传输：TCP（可靠、流）、UDP（无连接、常带 seq）；
- 应用：自定义二进制/JSON/Protobuf；
- 抓包：tcpdump/Wireshark/`mitmproxy`（HTTP/WS）。

Wireshark 技巧：`Follow TCP Stream`、`Export Objects`、`tshark -z follow`。

### 帧结构还原

常见布局：

```
[2B len][1B opcode][2B seq][payload][4B crc]
```

步骤：

1. 找固定头/魔数；
2. 找长度字段（与实际切分对照）；
3. 找自增/随机字段（seq）；
4. 剩余按功能分组。

用 `scapy` 自定义层或 Python 手工切。

### opcode 与状态机

- 登录/握手：版本、token；
- 移动：x/y/方向/时间；
- 动作：攻击/使用物品；
- 聊天：文本；
- 心跳：保活。

画状态机：哪些包必须在哪些之后；服务端校验顺序。

### 加密与校验

常见：

- XOR 单字节/滚动密钥；
- RC4/AES（密钥在客户端）；
- zlib/gzip 压缩；
- CRC32/adler32；
- HMAC（密钥硬编码）。

还原：从客户端二进制/js 找密钥与算法；用已知明文验证。

### WebSocket 与 HTTP 游戏

- WS 帧：`FIN/opcode/mask/len`；
- 文本帧常 JSON；
- 用浏览器 DevTools → WS → Messages 直接看；
- mitmproxy 可改包。

HTTP 轮询游戏：看请求参数/签名。

### 重放与伪造

- 重放登录/动作包；
- 改坐标/分数/时间；
- 伪造他人 id；
- 重放顺序错 → 被拒。

注意 nonce/timestamp/HMAC 防重放。

### Bot 自动化

- 协议级：直接 socket 发包（最快）；
- UI 级：pyautogui/ADB；
- 内存级：Frida hook。

CTF 里常要求“自动玩到高分/通关”，协议级最稳。

### 时间与反作弊

- 客户端时间可改 → 服务端应校验；
- 速度/瞬移检测；
- 频率限制；
- 签名/完整性校验（文件哈希）。

绕过：找未校验字段；重放合法包；降频。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议层（WebSocket、Protobuf、自定义二进制帧有没有稳定规范）｜L2 实现层（Wireshark、Scapy、mitmproxy 对同一帧的解析差异）｜L3 工具/环境层（Android 证书信任、反作弊内核模块、Python 运行时）｜L4 题型层（只给 pcap 的题还剩多少、是否改成直接给源码）；自定义协议没有 L1，层数越高越靠「逐题还原」。
- **L1｜WebSocket 帧（RFC 6455）**：仍然成立。`FIN`、opcode、mask、length 的帧结构与「客户端必须 mask」的规则自 2011 年未变，浏览器 DevTools 与 mitmproxy 10（2023）看到的帧布局一致；只要题面是 WS，本文「先切帧再解 JSON」的顺序永远成立。
- **L1｜Protobuf wire format**：仍然成立。字段号加 wire type 的变长编码在 protobuf 3.x、4.x 与 `protoc --decode_raw` 上一致，没有 schema 也能按 tag 拆；不要假设字段顺序，一律按 tag 号读，遇到 `0x00` 结尾的 packed 数组要单独处理。
- **L2｜自定义帧头（长度、opcode、seq、CRC）**：条件可用。这类布局没有标准，逐题还原仍是唯一办法；CRC32 用 `zlib.crc32` 复算即可，但有些实现用的是 CRC32C 或对结果取反，先拿两帧已知数据对齐再批量解。
- **L2｜mitmproxy 与 Android 证书链**：窗口收窄。Android 7（API 24）起应用默认不信任用户 CA，Android 14（API 34，2023-10）与 15（API 35，2024-10）没有放宽，抓 HTTPS 仍要改 `network_security_config` 或把证书装进系统分区。
- **L2｜Frida hook Unity IL2CPP 客户端**：条件可用。IL2CPP 游戏普遍对 `global-metadata.dat` 加密，`Module.findExportByName` 找不到符号，要先 dump metadata 恢复符号表；本文按 Frida 16 写的脚本在 Frida 17（2025）上要按 changelog 改 attach 写法。
- **L3｜内核态反作弊**：条件可用。EAC、BattlEye、Vanguard 在 2023 年后普遍进 ring0 并拦用户态 hook，真实客户端上 Frida 会被检测并断线；CTF 给的是自研服务端，按协议层发包最稳，别把真实反作弊的结论套到题目上。
- **L3｜Python 的 socket 与 asyncio**：仍然成立。`socket`、`asyncio.open_connection` 接口未变，协议级 bot 可以直接照本文写；注意 Python 3.12 起无运行循环时 `asyncio.get_event_loop()` 会告警，改成 `asyncio.run` 更省事。
- **L3｜Scapy**：仍然成立。2.5（2022）到 2.6 系列的 `Raw`、`bind_layers` 用法未变，自定义层仍是重组 UDP 游戏包最快的方式；pcapng 早已是默认格式，`rdpcap` 直接读，不用先转 pcap。
- **L4｜题型重心**：仍然成立。2023 年后游戏题更多直接给客户端源码或服务端二进制，「逆协议」退化成「读代码加找校验点」；只给 pcap 的题仍在，但通常配一个可交互服务端，考的是重放与降频而不是纯解帧。
- **验证**：先 `tshark -r game.pcap -q -z follow,tcp,raw,0` 导出首包十六进制确认帧头，再跑 `python3 -c "import scapy;print(scapy.__version__)"` 与 `mitmproxy --version` 核对工具链；最后按本文 Step 2 切出前 20 帧，长度字段与实际边界全部对齐才算还原成功。

## 攻击链与解题流程

### Step 1：抓包

复现操作，保存 pcap/WS 帧。

### Step 2：切帧

按长度/分隔符；确认边界。

### Step 3：映射字段

对照操作与包变化（差分）。

### Step 4：还原算法

加密/校验/压缩；用已知明文验证。

### Step 5：构造包

改关键字段；重放/伪造。

### Step 6：自动化

脚本循环；处理心跳/重连。

## 常见变体与绕过

- **Protobuf**：`protoc --decode_raw`。
- **压缩包**：先解压再解析。
- **多路复用**：channel id。
- **加密升级**：握手换钥。
- **反作弊**：校验客户端文件。
- **服务器权威**：只能改输入，不能改结果。

## 工具与脚本模板

```bash
# 1. 抓包/看流
tshark -r game.pcap -q -z follow,tcp,raw,0
```

```python
# 2. 切帧（长度前缀）
import struct
data = open('stream.bin','rb').read()
i = 0
while i + 2 <= len(data):
    ln = struct.unpack('>H', data[i:i+2])[0]
    frame = data[i+2:i+2+ln]
    print(i, frame[:32].hex())
    i += 2 + ln
```

```python
# 3. Scapy 自定义层
from scapy.all import *
class Game(Packet):
    fields_desc = [ShortField("len", None), ByteField("op", 0),
                   ShortField("seq", 0), StrLenField("payload", b"", length_from=lambda p: p.len)]
```

```python
# 4. WebSocket 客户端
import asyncio, websockets, json
async def main():
    async with websockets.connect("ws://host/ws") as ws:
        await ws.send(json.dumps({"op":"login","user":"a"}))
        print(await ws.recv())
asyncio.run(main())
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 切帧错位 | 长度含/不含头 | 试两种 |
| 包被拒 | 缺 seq/签名 | 补字段 |
| 乱码 | 压缩/加密 | 先解压/解密 |
| 重放无效 | nonce/时间 | 同步/改时间 |
| 频繁断线 | 心跳缺失 | 加心跳 |
| 坐标无效 | 服务端校验 | 小步移动 |

验证：服务端接受；状态变化符合预期；日志无异常。

## 进阶方向

- 协议 fuzz。
- 状态同步/插值逆向。
- 反作弊对抗（合规）。
- 帧加密侧信道。
- 大规模 bot 调度。

## 参考来源

- [ctf-wiki Misc](https://ctf-wiki.org/misc/introduction/) — 访问于 2026-11-28
- [Wireshark 文档](https://www.wireshark.org/docs/) — 访问于 2026-11-28
- [Scapy 文档](https://scapy.readthedocs.io/) — 访问于 2026-11-28
- [mitmproxy](https://mitmproxy.org/) — 访问于 2026-11-28
- [Source 多人网络](https://developer.valvesoftware.com/wiki/Source_Multiplayer_Networking) — 访问于 2026-11-28
- [Gaffer 网络编程](https://gafferongames.com/post/networked_physics_2004/) — 访问于 2026-11-28
- [TCP/IP Guide](https://www.tcpipguide.com/) — 访问于 2026-11-28
- [websockets](https://websockets.readthedocs.io/) — 访问于 2026-11-28
