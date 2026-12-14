---
title: CTF Misc - 工控协议（Modbus/DNP3/S7comm）与 PLC/HMI
categories: ["misc"]
topics:
  - Modbus TCP 与 RTU 帧
  - 功能码与异常码
  - DNP3 三层封装
  - S7comm over ISO-on-TCP
  - 寄存器内容还原
signals:
  - modbus
  - mbap
  - dnp3
  - s7comm
  - plc
  - hmi
load_when: 题目出现 502/102/20000 端口、Modbus/DNP3/S7 抓包或 PLC 寄存器点位，需要读写工控数据区取 flag。
---

# CTF Misc - 工控协议（Modbus/DNP3/S7comm）与 PLC/HMI

> **适用版本**: pymodbus 3.6+/3.9，scapy 2.5+/2.6，python-snap7 1.3，nmap 7.94，Wireshark 4.2+，Modbus 规范 V1.1b3
> **最后更新**: 2026-12-03
> **覆盖**: Modbus TCP/RTU 帧与功能码、DNP3 三层、S7comm+COTP 读 DB、寄存器解码、脚本与靶场
> **参考**: Modbus 规范 V1.1b3、DNP3 Primer、pymodbus 文档、python-snap7、nmap NSE

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Modbus 数据模型与地址换算](#modbus-数据模型与地址换算)
  - [Modbus TCP MBAP 与 RTU 帧](#modbus-tcp-mbap-与-rtu-帧)
  - [功能码与异常码判定表](#功能码与异常码判定表)
  - [DNP3 三层封装](#dnp3-三层封装)
  - [S7comm over ISO-on-TCP](#s7comm-over-iso-on-tcp)
  - [寄存器内容还原](#寄存器内容还原)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

工控题的入口是两问：**哪家的哪层协议**、**flag 在哪个数据区**；猜错要白读几千个寄存器。

第一信号：

- 端口命中 502（Modbus）、102（S7/ISO-on-TCP）、20000（DNP3）、44818（EtherNet/IP）、2404（IEC-104）。
- 抓包协议列显示 `Modbus/TCP`、`DNP3`、`S7COMM`、`COTP`，或十六进制出现 `00 00 00 00 00 06 01 03`。
- 题干出现 holding register、coil、DB1、MW10、点位、HMI、组态、梯形图。
- 附件是 `.pcap` 且海量定长短报文成对出现（请求/响应节律明显）。
- Web 面板写着"设备状态/阀门/温度"，背后 `/api/read?addr=` 之类接口。

五分钟检查清单：

```bash
nmap -Pn -p 502,102,20000,44818,47808,2404 --open -sV --script modbus-discover,s7-info TARGET
timeout 5 nc -v TARGET 502 </dev/null          # 无响应可能是 unit id 不对
tshark -r cap.pcap -Y 'modbus||s7comm||dnp3' -T fields -e ip.src -e ip.dst -e _ws.col.Protocol | sort | uniq -c | sort -rn | head
strings -a blob.bin | grep -aiE 'modbus|plc|s7|dnp3|hmi|register|coil'
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 502 开放但 `modbus-discover` 超时 | unit id 不是 1/255，或只认 RTU 桥 | 遍历 unit id，或走串口/网关 |
| 响应 `01 83 02` | 用 FC03 读了输入寄存器 | 改用 FC04 |
| 102 上 COTP 建立后回 `0x32 0x03` | 已是 Ack_Data | 构造 Read Var |
| 请求里 unit id 恒为 0 | 网关/串口服务器 | 保持 0，别改成 1 |
| 一次读 200 个就断 | 超过 125 上限 | 分批 100–125 |

## 核心知识点

### Modbus 数据模型与地址换算

四个数据区**互不重叠**：

| 区 | 读写 | 位宽 | 协议地址 | 手册编号 | 功能码 |
|---|---|---|---|---|---|
| Coils 线圈 | R/W | 1 bit | 0x0000– | 00001–09999 | 01 / 05 / 0F |
| Discrete Inputs | R | 1 bit | 0x0000– | 10001–19999 | 02 |
| Input Registers | R | 16 bit | 0x0000– | 30001–39999 | 04 |
| Holding Registers | R/W | 16 bit | 0x0000– | 40001–49999 | 03 / 06 / 10 / 17 |

协议里**没有** 40001 这种编号：`手册号 - 40001 = 协议地址`（40101 → 100），先分清手册号与协议地址再写脚本。

上限（规范硬限制）：FC03/04 单次 125 寄存器；FC01/02 2000 线圈；FC0F 1968 线圈；FC10 123 寄存器。

### Modbus TCP MBAP 与 RTU 帧

Modbus TCP 的 ADU = **MBAP(7 字节) + PDU**：

```
[Transaction ID 2B][Protocol ID 2B=0000][Length 2B][Unit ID 1B][Function 1B][Data nB]
                                    └ Length = Unit ID + PDU 的字节数
```

- Transaction ID 由客户端决定、服务端原样回填，用它配对请求与响应最稳；Protocol ID 恒为 0。
- Length 不含前 6 字节、含 Unit ID，FC03 读 1 个时是 `0x0006`；Unit ID 在串口桥接常为 0/0xFF，直连 PLC 常为 1。

RTU 的 ADU = `[Slave 1B][PDU][CRC16 2B]`，CRC16 init `0xFFFF`、反射多项式 `0xA001`（0x8005 位反转），**低字节先发**；靠 3.5 字符静默分帧，串口网关转 TCP 常把多帧粘进一个段，解析按长度而非按段。ASCII 变体：`:` + Slave(hex) + PDU + LRC(2 hex) + CRLF，LRC 为逐字节求和取补码。

### 功能码与异常码判定表

| FC | 名称 | 请求数据 | 响应数据 | CTF 用途 |
|---|---|---|---|---|
| 01/02 | Read Coils / Discrete Inputs | 起址(2) 数量(2) | 字节数(1) 位图 | 读开关/触发位 |
| 03 | Read Holding Registers | 起址(2) 数量(2) | 字节数(1) 寄存器(n×2) | **flag 主战场** |
| 04 | Read Input Registers | 同 03 | 同 03 | 只读测量值 |
| 05 | Write Single Coil | 地址(2) `FF00`/`0000` | 回显 | 置位触发 |
| 06 | Write Single Register | 地址(2) 值(2) | 回显 | 写单点 |
| 0F | Write Multiple Coils | 起址 数量 字节数 位图 | 起址 数量 | 批量置位 |
| 10 | Write Multiple Registers | 起址 数量 字节数 值 | 起址 数量 | 批量写入 |
| 2B | Encapsulated Interface | MEI=0x0E 读设备标识 | 厂商/型号/版本 | 指纹识别 |
| 17 | Read/Write Multiple | 读起址 读数量 写起址 写数量 值 | 字节数 值 | 一条报文读写 |

异常响应固定 `FC | 0x80` + 1 字节码：01 非法功能、02 非法数据地址、03 非法数据值、04 从站故障、05 已确认、06 从站忙、0A 网关路径不可用、0B 网关目标无响应。看到 `03 80 02` 就是地址越界，别怀疑网络。

`0x2B 0x0E 0x01 0x00` 读基本设备标识，返回 VendorName/ProductCode/Revision，是区分真 PLC 与仿真器/蜜罐的最快手段。

### DNP3 三层封装

```
链路层: 05 64 | LEN(1) | CTRL(1) | DEST(2 LE) | SRC(2 LE) | CRC(2)
        头 8 字节 CRC 单独算；LEN 之后每 16 字节数据块各跟 2 字节 CRC
传输层: 1 字节  FIR|FIN|SEQ(6bit)
应用层: AC(1) | FC(1) | 对象头...
```

- CTRL 位：DIR(0x80)、PRM(0x40)、FCB(0x20)、FCV(0x10)，低 4 位功能码（0 确认、1 读、2 写、3 选择、4 操作、9 响应）。
- CRC 用 CRC-16/DNP：反射多项式 `0xA6BC`（原 0x3D65）、init 0x0000、xorout 0xFFFF。
- 对象头 = Group(1) + Variation(1) + Qualifier(1) + 范围/数量。常用组：1 二进制输入、10 二进制输出、20 计数器、30 模拟输入、50 时间、60 事件类（60V2/V3/V4 = Class 0/1/2）、0 设备属性。
- Qualifier 常见 0x00（1 字节起止）、0x01（2 字节起止）、0x06（全对象）、0x28（1 字节数量 + 2 字节索引）。
- 快速拿静态快照：应用层 `FC=1` + Group 60 Variation 2 + Qualifier 0x06（读 Class 0）。

### S7comm over ISO-on-TCP

端口 102，四层叠加：TPKT → COTP → S7 header → 参数/数据。

```
TPKT:  03 00 | LEN(2, 含 TPKT 自身)
COTP:  LEN(1) | PDU type 0xF0(CR) / 0x0F(DT) | 可选参数
S7:    32 | ROSCTR(1) | REDUNDANCY(2) | PDU ref(2) | PARAM len(2) | DATA len(2) | ...
```

- ROSCTR：0x01 Job、0x02 Ack、0x03 Ack_Data（响应带数据）、0x07 Userdata（S7plus 走 TLS）。
- Plan：Setup Communication 参数 `F0 00 00 01 00 01 03 C0`（PDU 480）；Read Var 参数 `04` + 项数 + 每项 `12 0A 10`（Var 指定/字节/位）+ 长度(2) + DB 号(2) + 区域(1) + 3 字节位地址。
- 区域码：0x81 输入 PE、0x82 输出 PA、0x83 位存储 MK、0x84 DB、0x85 DI、0x87 V 区。传输尺寸：0x01 BIT、0x02 BYTE、0x04 WORD、0x06 DWORD、0x08 REAL。
- 地址是位地址：读 `DB1.DBX0.0` 起 4 字节 → 地址 0、长度 4；读 `M10.3` → 地址 83（10×8+3）。
- 排障看 error class/code：`0x81/0x04` 多为对象不存在，`0x85/0x??` 与 PDU 尺寸或权限有关（**需实测**）。

### 寄存器内容还原

- **字符串**：每寄存器 2 字节，多为高字节在前，也有字内大端、字间小端的混合。
- **32 位整数/浮点**：跨两个寄存器，byteorder × wordorder 四种组合都要试。
- **位序**：FC01/02 位图第一字节 bit0 对应起始地址，bit7 对应 +7，跨字节继续。
- **比例**：温度常见 `值/10`、压力 `值/100`，先看量程再判。复用流程：先按 ASCII 打印，出不了可读串就用 `<H`/`>H`/`<I`/`>I`/`<f`/`>f` 各打一遍，取量级合理且变化平滑的那一种。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/报文层（Modbus 应用层 V1.1b3、IEEE 1815 的 DNP3 对象模型、S7comm 的 ROSCTR 与区域码）｜L2 实现/库层（pymodbus 3.x 的参数命名、scapy 的 modbus contrib、python-snap7）｜L3 工具/环境层（nmap NSE、Wireshark 4.x 的 dissector、串口网关与 RTU 桥接）｜L4 题型/出题层（只给 pcap 复现 vs 起 OpenPLC/Conpot 靶场直连）；L1 十年不动，L2/L3 一次版本升级就能让老脚本整体报废。
- **L1｜Modbus 应用层规范 V1.1b3**：仍然成立。MBAP 7 字节头、Protocol ID 恒 0、FC03/04 单次 125 寄存器与 FC01/02 2000 线圈的硬上限自 V1.1b3 起未改，2026 年仍是从抓包里切帧的唯一依据；设备改走 Modbus/TCP Security（802 端口加 TLS）时外层变了，PDU 与功能码照旧。
- **L1｜DNP3 的对象头与 CRC-16/DNP**：条件可用。Group/Variation/Qualifier 与"每 16 字节数据块各跟 2 字节 CRC"的链路层布局稳定，但启用 Secure Authentication v5 后抓包里会混入 Group 120 的认证对象，"读 Class 0 直接拿快照"的套路被打断，遇到 120 组要先看清 challenge 再解。
- **L2｜pymodbus 的 `slave=` 改名 `device_id=`**：窗口收窄。3.6 与 3.9 之间的版本把关键字参数改名，老 writeup 里 `read_holding_registers(..., slave=1)` 在新版直接抛 `unexpected keyword argument`；现场先 `inspect.signature()` 确认参数名，再决定照抄哪一年的脚本，别靠改数字硬试。
- **L2｜scapy 的 modbus contrib**：仍然成立。`ModbusADURequest` 与 `ModbusPDU03ReadHoldingRegistersRequest` 这组类名在 scapy 2.5/2.6 间未变，仍是"端口或 unit id 不配合时手搓报文"的最短路径；S7 方向的构造支持远不如 Modbus 完整，常需自己拼 TPKT/COTP 两层。
- **L3｜nmap 的 `modbus-discover` 与 `s7-info`**：条件可用。nmap 7.94 起的官方脚本库仍带这两个 NSE，但 `s7-info` 对加固设备与非西门子实现基本只回一个 CPU 型号，扫描行为还会被 IDS 记一笔；题面只给 pcap 时改用 `tshark -Y 'modbus || s7comm'` 统计 unit id 与地址范围更快。
- **L3｜Wireshark 4.x 的工控 dissector**：仍然成立。Modbus/TCP、DNP3、S7COMM 三个 dissector 在 4.2+ 仍能自动切帧，`-T fields -e modbus.unit_id -e modbus.func_code` 的字段名稳定；但 RTU over TCP 的粘包会被降级成 data，必须按 MBAP 的 Length 手工切。
- **L3｜串口网关与 RTU 桥接**：条件可用。真实器材把 RTU 帧塞进 TCP 很常见，`ModbusSerialClient` 指向 socket 的写法在 3.x 各小版本行为不一致（以发布说明为准）；稳的做法是 scapy 手拼 `[Slave][PDU][CRC16]` 直接发，CRC 用 init 0xFFFF、反射多项式 0xA001、低字节先发。
- **L4｜题型从"扫端口"迁到"解 pcap"**：仍然成立。2023 年后多数题只给一份抓包加一句"flag 在某寄存器"，不需要真连设备，重点落在《寄存器内容还原》一节的四种字节序组合；真给仿真器的题反而更简单，先发 `0x2B 0x0E` 读设备标识确认是仿真器再动手。
- **验证**：`tshark -r cap.pcap -Y 'modbus' -T fields -e modbus.unit_id -e modbus.func_code | sort -u` 应能列出参与会话的 unit id 与功能码；再 `python -c "import pymodbus, inspect; print(pymodbus.__version__); print(inspect.signature(pymodbus.client.ModbusTcpClient.read_holding_registers))"` 确认参数名是 `slave` 还是 `device_id`；两条都过才说明按本文 Step 2 写的脚本在这台机器上能跑。

## 攻击链与解题流程

主线：定协议 → 校准 unit id 与地址偏移 → 全量 dump → 解码；写入与 S7 是分支路径。

### Step 1 定协议与端口

```bash
nmap -Pn -p 502,102,20000,44818 -sV --script modbus-discover,s7-info TARGET
```

前提：能直连目标；只给 pcap 就跳过，用 `tshark -Y 'modbus'` 读 unit id 与地址范围。

### Step 2 校准 unit id 与地址偏移

```python
from pymodbus.client import ModbusTcpClient
for uid in (1, 0, 255, 2, 17):
    c = ModbusTcpClient("TARGET", port=502, timeout=2)
    if not c.connect(): continue
    r = c.read_holding_registers(address=0, count=1, slave=uid)   # 3.7+ 改 device_id=
    print(uid, "ok" if not r.isError() else f"exc {r.exception_code}"); c.close()
```

前提：端口活着。失败分支：全异常码 02 说明地址段不存在（有设备从 1 或 1000 起）；全超时说明 unit id 不在候选里，改 0 或嗅探真实流量。

### Step 3 全量 dump

```python
c = ModbusTcpClient("TARGET", port=502, timeout=1); c.connect()
for fn in (c.read_holding_registers, c.read_input_registers):
    regs = {}
    for base in range(0, 2048, 100):        # 超上限就降到 10
        r = fn(address=base, count=100, slave=1)
        if not r.isError():
            regs.update({base + i: v for i, v in enumerate(r.registers)})
    print(fn.__name__, len(regs))
```

失败分支：设备不接受大步长就降到 10；中途断连按块重试并记录失败块，别整体重来。

### Step 4 解码找 flag

```python
def to_ascii(regs):
    return b"".join(regs[a].to_bytes(2, "big") for a in sorted(regs))
print(re.findall(rb"[ -~]{4,}", to_ascii(regs)))
```

命中 `flag{`/`CTF{` 即收工。失败分支：字符串跨两个数据区时把 hr 与 ir 都打印后人工拼；也可能是"每字符一个 ASCII 码当浮点存"，按 `<f` 解出再转 int。

### Step 5 写入路径

有的题 flag 要"触发"才出现：写线圈启动产线、写寄存器设目标值。

```python
c.write_coil(address=0, value=True, slave=1)                # FC05
c.write_register(address=100, value=1234, slave=1)          # FC06
c.write_registers(address=200, value=[1, 2, 3], slave=1)    # FC10
```

前提：确认点位可写（读得到不代表可写）。失败分支：异常码 02/04 说明只读或越界，改试相邻寄存器，或用 FC17 一次读写。

### Step 6 S7 路径

```python
import snap7
cli = snap7.client.Client(); cli.connect("TARGET", 0, 1)   # rack/slot
print(cli.get_cpu_info()); print(cli.db_read(1, 0, 64))
```

前提：102 可达且 COTP 握手成功。失败分支：`Connection refused` 多为 rack/slot 错，遍历 `(0,0)(0,1)(0,2)(0,3)`；`CPU : Item not available` 说明 DB 号错，先读 `get_cpu_info()`。

拿到 flag 后回读确认可重现；靠写入触发的题记录「初始值 → 写入值 → 变化」三元组。

## 常见变体与绕过

- **RTU over TCP**：串口服务器把 RTU 帧塞进 TCP，没有 MBAP，前两字节是 slave+FC；用 `FramerRTU` 或 `ModbusSerialClient` 指向 socket（**需实测**）。
- **端口漂移**：502 不在就试 5020/1502/8502；DNP3 试 20000/20001。
- **地址从 1 起**：老设备有 off-by-one，Step 2 里把 0 和 1 各读一次对比。
- **HMI 前置**：先破 Web 登录（admin/admin、admin/123456），再从"点位调试"页读值。
- **PLC 程序上传**：能读梯形图就能看到常量里的 flag；S7 走 Upload，Modbus 侧只能靠寄存器。
- **蜜罐**：Conpot 之类仿真器回固定 Device ID，厂商名明显是假的就换思路；只给抓包则 flag 一般在某响应 PDU 的数据区。

## 工具与脚本模板

```bash
# 1) 起 Modbus TCP 靶场（pymodbus 3.x，hr[0..1] 埋 "fl"/"ag"）
python3 -c "
from pymodbus.server import StartTcpServer
from pymodbus.datastore import ModbusSequentialDataBlock as DB, ModbusSlaveContext as SC, ModbusServerContext as Ctx
StartTcpServer(context=Ctx(SC(hr=DB(0, [0x666c,0x6167]+[0]*998)), single=True), address=('0.0.0.0', 502))"
```

```python
# 2) scapy 手搓 Modbus TCP（端口/unit id 不配合时最灵活）
from scapy.all import IP, TCP, sr1
from scapy.contrib.modbus import ModbusADURequest, ModbusPDU03ReadHoldingRegistersRequest
pkt = IP(dst="TARGET")/TCP(dport=502, flags="PA")/ModbusADURequest(transId=1)/ModbusPDU03ReadHoldingRegistersRequest(startAddr=0, quantity=10)
sr1(pkt, timeout=3).show()

# 3) 两个寄存器拼 32 位/浮点：四种字节序组合都试
import struct
for b in (struct.pack(">HH", hi, lo), struct.pack("<HH", hi, lo)):
    print(struct.unpack(">I", b)[0], struct.unpack(">f", b)[0])
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `03 80 02` | 地址越界 | 换数据区或改起址 |
| 读到全 0 | unit id 错或该段未映射 | 换 unit id，稀疏扫点位 |
| 数据像乱码 | 字序/字节序错 | 四种组合都试 |
| 125 个就报错 | 设备实际更小 | 降到 100 或 64 |
| pymodbus 3.7+ 报 `unexpected keyword 'slave'` | 参数改名 | 改 `device_id=`，或 `inspect.signature` 确认 |
| S7 连上但读不到 | rack/slot 错 | 遍历 0/0、0/1、0/2 |
| DNP3 CRC 全错 | 用了 Modbus 的 CRC | 换 CRC-16/DNP（0xA6BC 反射） |

如何确认假设：FC2B 读出真实厂商型号 = 真是 Modbus 设备；回读值等于写入值 = 写入生效；同址两次读值稳定 = 不是随机仿真；DNP3 每块 CRC 通过 = 帧切分正确。

## 进阶方向

- IEC 60870-5-104（2404）与 EtherNet/IP（44818）的 CIP 封装。
- OPC UA 证书策略与 `opcua-asyncio` 客户端；S7plus（ROSCTR 0x07）的 TLS 会话。
- DNP3 Secure Authentication v5 的 challenge/response；从组态工程（`.ap16`、`.mcgs`）恢复点位表。

## 参考来源

- [Modbus Application Protocol Specification V1.1b3](https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf) — 访问于 2026-12-03
- [PyModbus 基础概念（数据模型/功能码/帧格式/异常码）](https://www.pymodbus.com/docs/basic-concepts) — 访问于 2026-12-03
- [PyModbus Framer（RTU/ASCII/TCP 分帧实现）](https://pymodbus.readthedocs.io/en/latest/source/library/framer.html) — 访问于 2026-12-03
- [A DNP3 Protocol Primer（DNP Users Group）](https://www.dnp.org/Portals/0/AboutUs/DNP3%20Primer%20Rev%20A.pdf) — 访问于 2026-12-03
- [Inside S7comm: From ISO-on-TCP to PLC Memory](https://www.rugerotesla.tech/article/inside-s7comm) — 访问于 2026-12-03
- [python-snap7（S7 客户端库）](https://github.com/gijzelaerr/python-snap7) — 访问于 2026-12-03
- [nmap NSE: modbus-discover](https://nmap.org/nsedoc/scripts/modbus-discover.html) — 访问于 2026-12-03
- [nmap NSE: s7-info](https://nmap.org/nsedoc/scripts/s7-info.html) — 访问于 2026-12-03
