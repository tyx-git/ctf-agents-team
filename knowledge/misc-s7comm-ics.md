---
title: "CTF Misc - 工业协议 S7comm/Modbus 分析"
categories: ["misc"]
topics:
  - "S7comm 的 TPKT/COTP 四层封装与 PDU 头字段"
  - "S7 功能码、变量规格与 DB 区寻址"
  - "Modbus/TCP 的 MBAP 头、功能码与异常响应"
  - "PCAP 中请求响应配对与寄存器取数还原"
  - "PLC 攻击面（未授权写、启停）与 snap7 仿真"
signals:
  - "PCAP 出现 TCP 102 且载荷以 TPKT 头 03 00 00 xx 开头"
  - "S7 载荷偏移 7 字节处为协议标识 0x32，ROSCTR 为 01/03/07"
  - "COTP 连接请求含 TSAP 参数 c1 02 / c2 02，PDU 类型 0xe0"
  - "TCP 502 且 MBAP 头为 事务号 + 0000 + 长度 + 单元号，后接 03/10 功能码"
  - "Wireshark 协议列显示 S7COMM 或 MODBUS，可过滤 s7comm / modbus"
  - "出现 P_PROGRAM 或 _INSE 一类 PI 服务报文字符串"
  - "题目给出 DB 编号与偏移（如 DB1.DBD0），要求还原写入值"
  - "Modbus 响应功能码高位为 1（如 0x83），携带异常码 02/03"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - 工业协议 S7comm/Modbus 分析

> **适用版本**：S7comm（S7-300/400/1200/1500 的 ISO-on-TCP 实现，功能码集合以 S7-300/400 最全）、Modbus Application Protocol V1.1b3、Modbus/TCP（MBAP）；Wireshark 4.x 拆包字段名，python-snap7 1.x/2.x 接口有差异
> **最后更新**：2026-12-13
> **覆盖**：TPKT/COTP 封装、S7 PDU 与功能码、变量寻址、Modbus 帧与异常码、请求响应配对、snap7 仿真与脚本复现
> **参考**：RFC 1006、Modbus 规范、python-snap7、Wireshark S7comm 解析、nmap s7-info/modbus-discover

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

### 形态判据：看到 X 说明 Y

- **看到 TCP 102 端口且应用层以 `03 00 00 xx` 开头**：这是 TPKT（RFC 1006）头——版本 3、保留 0、两字节大端总长；S7comm 只跑在 102/TCP 上。
- **看到 TPKT 之后紧跟 `11 e0 ...`**：COTP 连接请求（CR），`0x11` 是长度、`0xe0` 是 PDU 类型；连接建立后数据帧是 `02 f0 80`（DT）。
- **看到 S7 协议标识 `0x32` 出现在 COTP 头之后的第一个字节**：确认是 S7comm，不是 Modbus，也不是 ENIP。
- **看到 `0x32` 后第二字节是 `01`/`03`/`07`**：分别是 Job（请求）、Ack-Data（带数据的响应）、Userdata（SZL 读取等）；`02` 是纯 Ack，少见。
- **看到 TCP 502 且前 7 字节是 `事务号(2) + 0000(2) + 长度(2) + 单元号(1)`**：Modbus/TCP 的 MBAP 头，协议标识恒为 0 是它与其它协议最强的区分点。
- **看到 MBAP 之后的功能码是 `03`/`04`/`10`/`0F`**：读保持寄存器/读输入寄存器/写多寄存器/写多线圈，CTF 里绝大多数取数题都落在这四个上。
- **看到响应功能码 = 请求功能码 | 0x80**（如 `83`、`90`）：Modbus 异常响应，后随 1 字节异常码（02 非法地址、03 非法数据值）。
- **看到规则中出现 `_INSE`、`_DELE`、`P_PROGRAM` 字符串**：S7 的 PI Service 块操作，涉及口令设置与 PLC 启停，属于高危写操作。
- **题目给出 `DB1.DBX0.0`、`DB1.DBW2`、`DB1.DBD4` 这类地址**：S7 变量寻址，`X`=位、`B`=字节、`W`=字、`D`=双字，偏移换算方式各不相同。
- **PCAP 里大量重复的 `0x04`（Read Var）请求**：典型 PLC 轮询采集流量，flag 往往藏在某次写操作打破规律的位置。

### 决策表：看到 X → 下一步

- 只有 pcap 无题面 → 先 `tshark -q -z io,phs` 看协议分层，确定是 S7 还是 Modbus，再决定解析路径。
- 端口是 102 但载荷不像 S7 → 可能是裸 COTP 或 S7 之上的其它协议（如 HMI 私有协议），先确认 `0x32` 是否存在。
- 端口是 502 但 MBAP 协议号不为 0 → 不是标准 Modbus/TCP（可能是封装隧道），按原始字节处理。
- 能解出读请求但解不出写 → 写请求的功能码是 `0x05`（S7）或 `0x10`（Modbus），且数据段有额外的返回码/字节计数头。
- 数据是 4 字节且看起来像浮点 → S7 的 REAL 是大端 IEEE754，Modbus 寄存器是 16 位大端，需按 `>f` / `>H` 分别解。
- 出现异常响应 → 说明地址越界或功能不支持，扫描阶段常用它做"存在性探测"，也是题目埋点。
- 需要主动复现 → 用 snap7/pymodbus 连仿真 PLC，先读后写，比对 pcap 字节。

### 补测清单（按序执行，命中即止）

1. `tshark -r x.pcap -q -z io,phs`：确认协议分层里有 `s7comm` 或 `modbus`。
2. `tshark -r x.pcap -Y 'tcp.port==102' -T fields -e tcp.payload | head -3`：看 TPKT 头与 COTP 类型。
3. `tshark -r x.pcap -Y 's7comm' -T fields -e frame.number -e ip.src -e s7comm.param.func`：抽功能码序列。
4. `tshark -r x.pcap -Y 'modbus' -T fields -e frame.number -e ip.src -e modbus.func_code`：抽 Modbus 功能码。
5. `xxd -r -p` 把某条 `tcp.payload` 还原成二进制，手工对齐字节偏移。
6. `strings x.pcap | grep -iE 'DB[0-9]|FLAG|CTF'`：先做一次粗暴字符串捞取，很多题就此直接出答案。

## 核心知识点

### S7comm 的四层封装

- 第 1 层是以太网/IP/TCP，S7 固定用 **102/TCP**；这不是 S7 私有端口，而是 ISO-on-TCP 的注册端口。
- 第 2 层 TPKT（RFC 1006）：`version(1)=0x03`、`reserved(1)=0x00`、`length(2, 大端)`，长度含 TPKT 头自身 4 字节。
- 第 3 层 COTP（ISO 8073）：连接请求 CR `0xE0`、连接确认 CC `0xD0`、数据传输 DT `0xF0`；DT 帧头固定 `02 f0 80`（长度 2、PDU 类型、TPDU-NR/EOT）。
- COTP CR 的参数区常见 `c1 02 01 00`（源 TSAP）与 `c2 02 01 02`（目的 TSAP）、`c0 01 0a`（TPDU 大小 1024）；TSAP 低字节与 rack/slot 相关，不同固件编码不同，别硬解，用 snap7 的 `connect(ip, rack, slot)` 语义理解即可。
- 第 4 层才是 S7 PDU，`0x32` 开头；前 7 字节（TPKT+COTP）在 Wireshark 里被完全剥离，你看到的 `s7comm` 起始就是 `32`。
- 一个 TCP 段里可能只有一个 TPKT 帧，S7 不做多帧粘包，但 TCP 层仍可能把两个 TPKT 拼在一起，解析要按 `length` 循环切。
- 端口 102 常被防火墙放行（因为要过 HMI 通信），这也是工控渗透里 S7 最常被直接访问的原因。

```text
03 00 00 1f   TPKT：版本3 保留0 长度31
02 f0 80      COTP：DT，EOT=1
32 01 00 00 00 01 00 0e 00 00    S7 头：协议32 任务01 冗余0000 引用0001 参数长14 数据长0
04 01         param：Read Var，1 个 item
12 0a 10 02 00 04 00 01 84 00 00 00   item：变量规格 + BYTE + 4 字节 + DB1 + 偏移0
```

### S7 PDU 头与 ROSCTR

- S7 头（Job/Ack 共 10 字节）：`protocol id(1)=0x32`、`ROSCTR(1)`、`redundancy id(2)`、`PDU ref(2)`、`param length(2)`、`data length(2)`。
- Ack-Data（`0x03`）在数据长度之后多 2 字节：`error class(1)`、`error code(1)`；Job 与 Ack 没有这两位。
- `ROSCTR`：`0x01` Job、`0x02` Ack、`0x03` Ack-Data、`0x07` Userdata；Userdata 用于 SZL 读取、诊断、时钟等非数据区操作。
- `PDU ref` 是 2 字节序号，**响应必须带相同的 ref**——这是请求响应配对最可靠的键，比时间窗口更准。
- `param length` 与 `data length` 是后续切片依据；两个长度加起来必须等于 TPKT 长度减 7（TPKT 4 + COTP 3）。
- 错误分两层：头部 `error class/code`（如 `81 04` 表示资源问题）与数据项返回码（`0xFF` 成功）；只看一个会误判。
- 常见 error class：`0x81` 应用关系、`0x82` 对象定义、`0x83` 无资源、`0x84` 服务处理、`0x85` 服务支持、`0x87` 访问；`0x85 0x01` 常见于功能不支持。

### 功能码与读写变量

- 参数段首字节即功能码：`0x04` Read Var、`0x05` Write Var、`0x1A` 请求下载、`0x1B` 下载块、`0x1C` 下载结束、`0x1D` 开始上传、`0x1E` 上传、`0x1F` 上传结束。
- 读写都紧跟 `item count(1)`，然后是对齐的变量规格 `12 0A 10`：`0x12` 变量规格、`0x0A` 后续长度、`0x10` 语法 ID（S7ANY）。
- 变量规格后半段：`transport size(1)`、`length(2)`、`DB number(2)`、`area(1)`、`address(3, 以位为单位)`。
- 区域码：`0x81` 输入 PE、`0x82` 输出 PA、`0x83` 位存储区 MK、`0x84` 数据块 DB、`0x86` 局部数据 L、`0x1C` 计数器、`0x1D` 定时器。
- 传输尺寸（数据类型）：`0x01` BIT、`0x02` BYTE、`0x04` WORD、`0x05` INT、`0x06` DWORD、`0x07` DINT、`0x08` REAL、`0x09` DATE、`0x0C` S5TIME。
- 地址以**位**为单位：`DB1.DBX0.0` → 0；`DB1.DBW2` → 16；`DB1.DBD4` → 32。换算写错是本题型最高频错误。
- 读请求的 `length` 是**元素个数**，响应里的 length 是**字节数**（BIT 类型还会出现 `length=位数`），两侧不能直接对等比较。
- 写请求的 data 段首个字节是保留位（请求中为 `0x00`），响应中首字节 `0xFF` 表示成功，`0x05` 地址越界、`0x0A` 对象不存在。
- PI Service 走功能码 `0x28`/`0x29`：`0x28` 用于 `_INSE`（插入块 / 设置 PLC 口令）、`_DELE`（删除块），`0x29` 用于 `P_PROGRAM`（启停 CPU）。

| 功能码 | 名称 | 参数段特征 | CTF 用途 |
| --- | --- | --- | --- |
| `0x04` | Read Var | `04 01` + 变量规格 | 取 DB/区数据，背景流量里最常见 |
| `0x05` | Write Var | `05 01` + 变量规格 + data | 改 PLC 数据，flag 多数在这 |
| `0x1A`–`0x1C` | 下载块 | 块号 3 字节 + 块体 | 覆盖控制逻辑，需构造块格式 |
| `0x1D`–`0x1F` | 上传块 | 块号 3 字节 | 取回 MC7 代码做逆向 |
| `0x28` | PI Service | `_INSE` / `_DELE` 字符串 | 写口令、删块 |
| `0x29` | PI Service | `P_PROGRAM` | 启停 CPU |
| `0x07`（ROSCTR） | Userdata | `00 01 12` 开头 | SZL 读型号/序列号/诊断 |

### PLC 启停与保护机制

- `P_PROGRAM`（`0x29`）后跟 7 字节，广为流传的 STOP 帧尾是 `00 00 00 00 00 00 FD`（Stuxnet 使用形态），`... FA` 对应热启动；不同 CPU 固件对末字节解释不同，以 pcap 中实际往返与响应码为准。
- 停机请求成功时 `error class/code` 通常为 `00 00`，但连接会在 CPU 切换到 STOP 后断开，表现为"请求无响应 + TCP RST"。
- S7-300/400 的读保护分三级：无保护、读保护（写需口令）、完全保护；口令通过 `_INSE` 的 8 字节字段下发，本质是把口令写到 CPU 的密码区。
- S7-1200/1500 默认开启"允许 PUT/GET 通信"之外还要求"访问级别"，未授权读常直接返回 `0x85 0x01`。
- 攻击面清单：未授权读写 DB（最常见，CTF 主要考点）、未授权启停、块下载覆盖逻辑、口令暴力、诊断信息泄露（SZL 读型号/序列号）。
- Modbus 侧完全没有认证与授权概念，单元号（Unit ID）只是路由标识，能连上就能写——这是两个协议安全模型的核心差异。
- 合法写操作与攻击写操作在 pcap 上不可区分，判据只能是"是否来自 HMI 的 IP/连接"以及"是否写了不该写的 DB/寄存器"。

| 目标 | 协议 | 关键字段 | 判据 |
| --- | --- | --- | --- |
| 读 DB 数据 | S7 `0x04` | area=`0x84`, DB 号, 位地址 | 响应 data 段 `ff` 后跟字节 |
| 写 DB 数据 | S7 `0x05` | 同上 + data 段长度 | 响应 `ff` 为成功 |
| 读保持寄存器 | Modbus `0x03` | 起始地址, 数量 | 响应字节计数 = 2×数量 |
| 写多寄存器 | Modbus `0x10` | 起始地址, 数量, 字节数 | 响应回显地址与数量 |
| 停 CPU | S7 `0x29` | 尾字节 `FD` | 响应 `00 00` 后连接断 |

### Modbus 帧结构与功能码

- Modbus/TCP 的 MBAP 头 7 字节：`transaction id(2)`、`protocol id(2)=0x0000`、`length(2)`（含单元号）、`unit id(1)`。
- `length` 计的是"单元号 + PDU"的字节数，不含前 6 字节；解析时按它切片，不要按 TCP 段长度。
- 功能码：`0x01` 读线圈、`0x02` 读离散输入、`0x03` 读保持寄存器、`0x04` 读输入寄存器、`0x05` 写单线圈、`0x06` 写单寄存器、`0x0F` 写多线圈、`0x10` 写多寄存器、`0x17` 读写多寄存器、`0x2B` 封装接口（设备标识）。
- 读请求 PDU：`func(1) + start(2) + quantity(2)`；读响应 PDU：`func(1) + byte count(1) + data(n)`，`byte count = 2 × quantity`（寄存器）或 `ceil(quantity/8)`（线圈）。
- 写单线圈 `0x05` 的值是 `0xFF00`（ON）/`0x0000`（OFF），不是 1/0——写成 `0x0001` 会被判非法数据值。
- 写多寄存器 `0x10` 的 PDU：`func + start(2) + quantity(2) + byte count(1) + data(2n)`；响应用 `start + quantity` 回显。
- 异常响应：`func | 0x80` + 异常码；`0x01` 非法功能、`0x02` 非法数据地址、`0x03` 非法数据值、`0x04` 从站故障、`0x06` 从站忙、`0x0A` 网关路径不可用、`0x0B` 网关目标无响应。
- RTU 变体：`从站地址(1) + PDU + CRC16(2)`，CRC 多项式 `0xA001`、初值 `0xFFFF`、低字节在前；串口参数常见 9600/19200 8N1 或 8E1。
- 寄存器是 16 位大端；32 位量（浮点/长整）需要两个寄存器拼，且存在"高字在前"与"低字在前"两种实现，必须试两种。
- 单元号在 TCP 网关上用于路由到串行从站，`0` 或 `0xFF` 常表示"直连设备"，伪造单元号可绕过简单过滤。

### 请求响应配对与取数

- S7 用 `PDU ref` 配对，Modbus 用 `transaction id` 配对；两者都比"按时间排序"可靠，尤其在并发轮询场景。
- S7 响应 `ROSCTR=0x03` 且 `error class/code` 为 `00 00` 才算成功；失败响应的 data 段为空，长度字段为 0。
- Modbus 读响应里的 `byte count` 必须与请求 `quantity` 自洽，否则说明抓包不完整或存在中间篡改。
- 取数顺序：先按配对键聚合成 `(请求, 响应)` 对，再按变量地址/寄存器地址排序，最后按时间还原写入序列。
- 32 位量拼接：`(r0 << 16) | r1` 为大端序（高字在前），`(r1 << 16) | r0` 为小端字序；浮点先拼成 4 字节再 `struct.unpack('>f')`。
- S7 的 BIT 类型读出的是 1 字节，最低位有效；`DBX0.3` 要取 `data[0] & 0x08`。
- 若 pcap 只有单向流量（常见于镜像口丢包），用请求里的地址与长度"预判"响应长度，再按 TCP 流做半解析。
- 写入值常被拆成多帧（一次写 10 个寄存器），还原时按 `start` 递增拼接，不能只看单帧。

```python
import struct      # 纯标准库，解析 Modbus/TCP 的请求与响应
def parse(payload: bytes):
    trans, proto, length, unit = struct.unpack(">HHHB", payload[:7])
    func = payload[7]
    if func in (0x03, 0x04):                        # 读寄存器
        addr, qty = struct.unpack(">HH", payload[8:12])
        return ("read", trans, unit, addr, qty)
    if func == 0x10:                                # 写多寄存器
        addr, qty, n = struct.unpack(">HHB", payload[8:13])
        regs = struct.unpack(f">{qty}H", payload[13:13 + qty * 2])
        return ("write", trans, unit, addr, qty, regs)
    if func & 0x80:
        return ("exception", trans, unit, func, payload[8])
    return ("other", trans, unit, func)
```

### 仿真环境与主动复现

- `snap7` 是 S7 协议的开源实现，含 `client`（连真实 PLC）、`server`（仿真 PLC）、`util`（类型转换）三个模块。
- `client.connect(ip, rack, slot)` 建立 COTP 连接；典型 S7-300 是 `rack=0, slot=2`，S7-1200/1500 是 `rack=0, slot=1`，连不上先怀疑这两个值。
- `client.db_read(db, start, size)` 读 DB 字节，`client.db_write(db, start, bytearray)` 写；`client.get_cpu_state()` 返回 `S7CpuStatusRun`/`S7CpuStatusStop`。
- `client.plc_stop()` / `plc_hot_start()` / `plc_cold_start()` 直接对应 `P_PROGRAM` 报文，是验证停机链最省事的入口。
- `snap7.server.Server` 可在本机起伪 PLC，注册区域（`register_area`）后即可被 client 读写，用于生成"干净 pcap"做对照。
- `pymodbus` 提供 `ModbusTcpClient`/`ModbusTcpServer`，`read_holding_registers(addr, count, slave=1)` 是最常用调用。
- 抓包对照法：先用仿真环境生成已知读写流量，再把目标 pcap 的字节序列与之对齐，能快速定位自定义封装。
- 仿真环境里 `db_write` 写入的是原始字节，浮点/整型要用 `snap7.util.set_real/set_int` 转，直接塞 `float` 会报类型错。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议/规范层（RFC 1006 的 TPKT/COTP、S7 PDU 头、Modbus 应用协议 V1.1b3）｜L2 库/实现层（python-snap7 1.x 与 2.x、pymodbus 3.x 的参数改名）｜L3 工具/环境层（Wireshark 字段名、S7-1200/1500 的访问保护、102 端口的可达性）｜L4 题型层（还原被写入的 DB/寄存器，还是逆向块上传的 MC7）。L1 冻结最久，L2 每两年一次破坏性改名，是最容易让脚本跑不起来的一层。
- **L1｜TPKT/COTP（RFC 1006）**：仍然成立。ISO-on-TCP 的四字节头 `03 00` 加大端长度、COTP 的 DT 帧 `02 f0 80` 自 1987 年未变，TPKT 长度含自身 4 字节；正文 §Step 2 的剥离偏移表可以一直用作手工切包的基准。
- **L1｜S7 PDU 与 ROSCTR**：条件可用。S7-300/400 的 `0x32` 头、`01/03/07` 三种 ROSCTR 与 `param len + data len` 切片稳定；但 S7-1200/1500 会走 S7comm-plus，协议标识变成 `0x72` 且带签名与加密，正文的 `0x32` 偏移对它不成立，拿到 1200/1500 的真实流量要先看第一个字节。
- **L1｜Modbus 应用协议 V1.1b3**：仍然成立。2012 年之后规范没再改，MBAP 的协议标识恒 0、功能码 03/04/10/0F 与异常响应 `func | 0x80` 全部没动；Modbus Security（TLS、802 端口）是补充规范，CTF 里极少出现，不影响正文的取数流程。
- **L2｜python-snap7 的 1.x 与 2.x**：窗口收窄。1.x 是 C 扩展，2.0（2024）改为纯 ctypes 并重命名了类型与异常模块，老脚本里的 `snap7.snap7types` 导入会直接 ImportError；`db_read`、`db_write`、`plc_stop` 的语义没变，按 release notes 改导入即可。
- **L2｜pymodbus 3.x 的关键字**：窗口收窄。3.0（2023）起客户端从 `pymodbus.client.sync` 移到 `pymodbus.client`，随后 `slave=` 逐步被 `device_id=` 取代并在 3.9 之后移除；正文 Step 5 那行命令要按装的版本改关键字，具体以 PyPI 发布说明为准，别照抄博客。
- **L3｜Wireshark 4.x 的字段名**：条件可用。`s7comm.param.func`、`s7comm.param.item.db` 这类字段在 4.2/4.4 有增删，`-T fields` 取回空列不代表没有流量；取不到就退回 `-e tcp.payload`，用正文 Step 2 的偏移表手工切，比换 Wireshark 版本更快。
- **L3｜S7-1200/1500 的访问保护**：窗口收窄。较新固件默认不勾"允许 PUT/GET 通信"，未授权读常直接返回 `0x85 0x01`；CTF 靶机多是 snap7 仿真，没有这层保护，所以在仿真上验证帧构造、再套真实设备更省时间。
- **L3｜102/tcp 的可达性**：仍然成立。102 是 IANA 注册的 ISO-TSAP，工控网为了 HMI 通信常整段放行，这也是 S7 成为最易直连协议的原因；端口换成 10502 时判据仍是 `io,phs` 能否识别出 s7comm，而 Modbus 侧完全没有认证，连上即可写。
- **L4｜题型**：仍然成立。pcap 取证型（还原被写入的 DB 或寄存器）仍是主流，2023 年后新增"给块上传（0x1E）返回的 MC7 码做逆向"，考的是 S7 块格式而不是协议字段；两类题的入口判断都在正文 §形态判据 那段。
- **验证**：`tshark -r x.pcap -q -z io,phs | grep -E 's7comm|modbus'` 先确认协议栈，再任取一帧验 `param len + data len + 7 == TPKT length`、Modbus 验 `byte count == 2*quantity`；两条等式成立才说明切分与正文偏移表一致，否则先回去核 COTP 头长度。

## 攻击链与解题流程

### Step 1 · 判定协议栈与端口归属

**目的**：在 30 秒内确定是 S7、Modbus 还是"伪工控"（自定义 TCP 套壳），决定后续按哪套结构解析。
**命令**：`tshark -r x.pcap -q -z io,phs; tshark -r x.pcap -Y 'tcp.port==102 || tcp.port==502' -T fields -e tcp.srcport -e tcp.payload | head -5`
**失败分支**：若 `io,phs` 里没有 `s7comm`/`modbus` 但端口是 102/502，说明是自定义载荷 → 直接 `xxd` 看前 16 字节，按 TPKT/MBAP 特征手工比对；若连 TCP 层都没有，改查 UDP 502（Modbus/UDP 存在但少见）。

### Step 2 · 剥掉 TPKT/COTP 定位 S7 PDU

**目的**：把原始字节切成"帧头 + 参数 + 数据"，后续所有字段解析都基于这个偏移表。
**命令**：`tshark -r x.pcap -Y 's7comm' -T fields -e frame.number -e s7comm.header.rosctr -e s7comm.param.func -e s7comm.param.len -e s7comm.data.len`
**失败分支**：若 `s7comm.*` 字段全空但 102 端口有流量，说明 Wireshark 没识别出 S7（可能缺 COTP 握手或端口非标准）→ 手动按 `length` 字段切 TPKT，再按 `param len + data len` 切 PDU。

### Step 3 · 解析功能码与变量规格，定位目标 DB

**目的**：找出"谁读了哪个 DB、谁写了哪个 DB"，把攻击行为从背景轮询里分离出来。
**命令**：`tshark -r x.pcap -Y 's7comm.param.func == 0x05' -T fields -e frame.number -e ip.src -e s7comm.param.item.db -e s7comm.param.item.address`
**失败分支**：若 `s7comm.param.item.*` 字段名不存在（版本差异），退回 `-T fields -e tcp.payload` 拿原始十六进制，用 Step 2 的偏移表手工取第 18–29 字节。

### Step 4 · 配对请求与响应，还原数据内容

**目的**：把字节流还原成"地址 → 值"的映射，并按时序排出写入序列。
**命令**：`python pair.py x.pcap > pairs.tsv; sort -k4,4 pairs.tsv`
**失败分支**：若配对失败（响应缺失或 ref 重复），改用 Modbus 的 `transaction id` 或 S7 的 `PDU ref` + 源端口二元组做键；仍失败则说明抓包不完整，只能按请求里的长度"预判"响应并标注为推测。

### Step 5 · 复现写入或直接取 flag

**目的**：拿到最终答案——多数题是"还原被写入的寄存器/DB 值"，少数要求实际连上靶机 PLC 写入。
**命令**：`python -c "from pymodbus.client import ModbusTcpClient as C;c=C('10.0.0.5',port=502);print(c.read_holding_registers(0,10,slave=1).registers)"`
**失败分支**：若靶机不可达，转纯离线：把 Step 4 的 pairs 按地址排序，用 `struct.unpack('>f')` 与 `>H` 双路解码，flag 通常以 ASCII 或浮点位模式出现；若都不像，检查是否漏了 `0x2B` 设备标识响应里的字符串。

## 常见变体与绕过

- **非标准端口**：S7 跑在 10502 而非 102；判据是 `io,phs` 里仍能识别 s7comm，但端口过滤会漏。
- **TPKT 分片**：一个 S7 PDU 被 TCP 拆成两段；判据是单段 payload 的 TPKT length 大于实际段长。
- **COTP 无握手**：部分设备跳过 CR/CC 直接 DT；判据是首帧就是 `02 f0 80` 而非 `11 e0`。
- **Userdata 代替读变量**：用 SZL 读（`0x07`）间接取型号/序列号，不走 `0x04`；判据是 `ROSCTR=0x07` 且 param 首字节 `00 01 12`。
- **Modbus 单元号隧道**：网关把单元号映射到不同串口从站，同一 IP 下多个"设备"；判据是 `unit id` 变化而 IP 不变。
- **写单线圈 0xFF00 伪装**：把写线圈值写成 `0x0001` 触发异常，用异常码做侧信道探测；判据是响应 `0x85`/`0x81` 交替出现。
- **寄存器字节序翻转**：32 位量按低字在前拼装；判据是两种拼法只有一种能得到可读 ASCII。
- **S7 时间戳/计数器编码**：把 flag 编进 `DATE_AND_TIME`（8 字节 BCD）或 `S5TIME`；判据是字节呈 BCD 特征（高半字节 ≤9）。
- **异常响应当数据**：把信息藏在异常码序列里；判据是正常读全成功但异常码按序拼出 ASCII。
- **加密/压缩载荷**：S7 的块下载（`0x1B`）载荷可能是编译后的 MC7 代码；判据是 data 段高熵且无 ASCII 结构，需要转去逆向而非协议解析。

## 工具与脚本模板

- `tshark -r x.pcap -Y 's7comm' -V`：逐帧完整解码，字段名不确定时的兜底手段。
- `tshark -r x.pcap -Y 'modbus' -T fields -e frame.number -e ip.src -e modbus.func_code`：抽 Modbus 功能码序列。
- `nmap -p102 --script s7-info <ip>`：读 SZL 拿模块型号、固件版本、序列号，识别设备指纹。
- `nmap -p502 --script modbus-discover <ip>`：枚举从站 ID 与设备标识，写操作前的侦察步骤。
- `python-snap7`：`client.db_read/db_write/plc_stop`，既能打真实 PLC 也能连仿真。
- `snap7.server.Server`：本地伪 PLC，配合 `register_area` 生成已知流量做对照。
- `pymodbus`：`ModbusTcpClient.read_holding_registers` / `write_registers`，语法比手搓 socket 稳。
- `mbtget`：命令行 Modbus 读写工具，`mbtget -r 10 -a 0 -n 5 <ip>` 一行取寄存器。
- `plcscan`（moki/plcscan）：批量扫 102/502 并识别设备类型，适合大网段。
- `s7scan`（klsecservices/s7scan）：S7 资产发现与模块信息提取。
- `isf`（w3h/isf）：工控漏洞利用框架，内置 S7 读写/停机模块与 Modbus 模块。
- `Redpoint`（digitalbond/Redpoint）：NSE 脚本集，覆盖 S7/Modbus 的读写与信息收集。
- `scapy.contrib.modbus`：`ModbusADU`/`ModbusPDU03ReadHoldingRegistersRequest` 可构造与解析帧，字段名随版本变动，用前先 `ls()` 确认。

```python
import struct      # 构造一条 S7 读 DB1.DBD0 的完整帧，依赖仅标准库
def s7_read_db(db: int, bit_addr: int, nbytes: int, pdu_ref: int = 1) -> bytes:
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">H", nbytes) \
         + struct.pack(">H", db) + b"\x84" + (bit_addr).to_bytes(3, "big")
    param = bytes([0x04, 0x01]) + item
    s7 = bytes([0x32, 0x01]) + b"\x00\x00" + struct.pack(">H", pdu_ref) \
       + struct.pack(">H", len(param)) + b"\x00\x00" + param
    cotp = b"\x02\xf0\x80"
    tpkt = b"\x03\x00" + struct.pack(">H", 4 + len(cotp) + len(s7))
    return tpkt + cotp + s7

frame = s7_read_db(db=1, bit_addr=0, nbytes=4)
print(frame.hex(" "))      # 03 00 00 1f 02 f0 80 32 01 ...
```

该帧与经典工具产生的报文逐字节一致，可直接 `socket.send` 到 102 端口；把功能码 `0x04` 换成 `0x05` 并在 `data` 段追加 `00 02 <len> <值>` 即构造写请求。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 端口过滤抓到一堆但解析全空 | 用了非标准端口，Wireshark 未启用启发式解析 | `Analyze > Decode As` 手动指定 S7comm/Modbus |
| S7 地址读到的值与预期不符 | 变量地址以位为单位，`DBW2` 写成 2 | 字节偏移 ×8 后再填 `address` 字段 |
| 32 位浮点解出 NaN | 字序取反或当成整数拼 | 两种字序都试，`>f` 与 `>H` 双路解码 |
| Modbus 写线圈无效 | 值写成 `0x0001` | 必须用 `0xFF00` 表示 ON |
| 响应配对错位 | 按时间排序而非按事务号/PDU ref | 用 `transaction id` / `pdu ref` 做键 |
| 启停报文发出去没反应 | rack/slot 写错或 CPU 处于保护级 | 先 `get_cpu_state()`，再试 slot=1/2 两种 |
| 单帧数据看不出规律 | 写入被拆多帧 | 按 `start` 递增把连续帧拼接后再解码 |
| 异常码被当数据 | 响应功能码高位为 1 未识别 | 先判 `func & 0x80` 再解析 |

- 验证：用 Step 2 的偏移表切出的每帧，`param len + data len + 7` 必须等于 TPKT `length`，否则切分错误。
- 验证：S7 写请求必须能配到 `error class/code = 00 00` 的响应，否则该写入未被 PLC 接受。
- 验证：Modbus 读响应的 `byte count` 必须等于 `2 × quantity`（寄存器）或 `ceil(quantity/8)`（线圈），否则抓包不完整。
- 验证：还原出的寄存器序列按地址排序后应连续递增，出现空洞说明漏帧而非题设陷阱。
- 验证：用 snap7 仿真环境重放构造帧，能读到相同数据，才算帧构造正确。

## 进阶方向

- 实现一个只依赖标准库的 S7 解析器，覆盖 `0x04`/`0x05`/`0x1A`–`0x1F`/`0x28`/`0x29`，并用真实厂商 pcap 做回归。
- 研究不同 CPU 固件对 `P_PROGRAM` 末字节的处理差异，构造矩阵实验（S7-300/400/1200/1500）验证哪几种固件会真正停机。
- 对 `_INSE` 口令报文的 8 字节字段做逆向，确认是明文口令还是某种变换，并在仿真环境验证。
- 分析 Modbus over TLS（端口 802）与 Modbus/RTU over TCP 的封装差异，写出通用识别器。
- 统计同一网段内 S7 轮询周期的分布，用周期性做异常检测，找出"打破节奏的那一次写"。
- 把协议解析结果接进 Zeek/Suricata，写一条能告警"未授权 DB 写"的规则，验证误报率。
- 研究 S7 块上传（`0x1E`）返回的 MC7 代码结构，尝试从块内容里恢复梯形图逻辑或常量表。

## 参考来源

- RFC 1006（ISO-on-TCP，TPKT/COTP 封装）：https://tools.ietf.org/html/rfc1006 （访问于 2026-12-13）
- Modbus 官方规范与下载页：https://modbus.org/specs.php （访问于 2026-12-13）
- python-snap7 客户端/服务端：https://github.com/gijzelaerr/python-snap7 （访问于 2026-12-13）
- Snap7 项目主页（C++ 库与文档）：https://snap7.sourceforge.net/ （访问于 2026-12-13）
- nmap s7-info 脚本说明：https://nmap.org/nsedoc/scripts/s7-info.html （访问于 2026-12-13）
- nmap modbus-discover 脚本说明：https://nmap.org/nsedoc/scripts/modbus-discover.html （访问于 2026-12-13）
- Wireshark S7comm 协议解析页：https://wiki.wireshark.org/S7comm （访问于 2026-12-13）
- s7scan（S7 资产扫描）：https://github.com/klsecservices/s7scan （访问于 2026-12-13）
- Redpoint（Digital Bond 工控 NSE 脚本集）：https://github.com/digitalbond/Redpoint （访问于 2026-12-13）
