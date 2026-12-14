---
title: CTF Misc - 汽车 CAN 总线、UDS 诊断与 ECU 交互
categories: ["misc"]
topics:
  - CAN 帧与仲裁
  - SocketCAN 与 can-utils
  - ISO-TP 分片
  - UDS 服务与 NRC
  - OBD-II PID
  - 重放与模糊测试
signals:
  - can
  - can0
  - candump
  - obd
  - uds
  - isotp
  - ecu
load_when: 题目给出 candump/asc/blf 日志、CAN 接口或车载诊断交互，需要重放、解包 ISO-TP、走 UDS/OBD 读数据取 flag。
---

# CTF Misc - 汽车 CAN 总线、UDS 诊断与 ECU 交互

> **适用版本**: Linux 6.x SocketCAN，can-utils 2023.03+，python-can 4.3+，can-isotp 2.0，udsoncan 1.2，ICSim 2020
> **最后更新**: 2026-12-03
> **覆盖**: CAN/CAN FD 帧与仲裁、vcan 与 can-utils、ISO-TP 分片重组、UDS 服务与 NRC、OBD-II PID 换算、重放与 fuzz、ICSim 靶场
> **参考**: Linux SocketCAN 文档、can-utils 仓库、python-can 文档、udsoncan 文档、SAE J1979 PID 表

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [CAN 帧结构与仲裁](#can-帧结构与仲裁)
  - [SocketCAN 与 can-utils](#socketcan-与-can-utils)
  - [ISO-TP 分片与重组](#iso-tp-分片与重组)
  - [UDS 服务与 NRC](#uds-服务与-nrc)
  - [OBD-II PID 与 DTC](#obd-ii-pid-与-dtc)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

CAN 题分两类：**离线日志**（给 candump/asc/blf，纯解析）与**在线交互**（给 vcan/can0 或硬件，要发帧）。先分清这两类，否则会在没有硬件的情况下白折腾接口。

第一信号：

- 文件里有 `can0 123 [8] 11 22 ...` 或 `(1607800000.123456) can0 123#1122334455667788` 这类行。
- 出现 `vcan0`、`candump-*.log`、`.asc`、`.blf`、`.trc`，或题干写 CAN/CAN FD/OBD/UDS/ECU/仪表/车门/里程。
- 抓包 ID 集中在 0x0C0–0x7FF，DLC 常见 8，同一 ID 严格周期出现（10/20/100 ms）。
- 出现 `7DF`、`7E0`–`7E7`、`7E8`–`7EF` 这些诊断 ID。
- 数据里有 `02 01 0C`（OBD 转速）、`03 22 F1 90`（UDS 读 VIN）、`02 27 01`（请求种子）。

五分钟检查清单（可直接复制）：

```bash
head -3 can.log; grep -cE '^ *can[0-9]' can.log        # candump 老式格式
grep -cE '^\([0-9]+\.[0-9]+\)' can.log                 # candump -l 格式
awk '{print $3}' can.log | sort | uniq -c | sort -rn | head -20
grep -aiE '7df|7e0|7e8' can.log | head
ip -details link show | grep -A2 -i can
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| ID 少于 10 个且严格周期 | 真实车况片段，flag 在周期帧数据里 | 按 ID 分列打印 |
| 出现 7DF/7E0 且长度 8 | 诊断会话 | ISO-TP 解包后再按 UDS 解析 |
| 大量随机 ID + 随机数据 | fuzz 记录或攻击痕迹 | 找 fuzz 前后的差异帧 |
| 只有单向请求 | 缺响应，需自己模拟 ECU | 用 cansend 造响应 |
| DLC 全 8 但语义对不上 | 有 ISO-TP 或 J1939 封装 | 看首字节高 4 位 |

## 核心知识点

### CAN 帧结构与仲裁

标准帧（CAN 2.0A，11 位 ID）：

```
SOF | ID(11) | RTR | IDE | r0 | DLC(4) | Data(0-8) | CRC(15) | ACK | EOF(7)
```

- 仲裁靠**显性位 0 压过隐性位 1**，ID 越小优先级越高；泛洪 0x000 能压掉一切正常通信。
- RTR=1 是远程帧，IDE=1 表示 29 位扩展帧（CAN 2.0B）。
- DLC 0–8 是有效长度；CAN FD 把 DLC 9–15 映射到 12/16/20/24/32/48/64 字节。
- CAN FD 多出 FDF（帧格式）、BRS（仲裁段慢、数据段快）、ESI（错误状态指示）。
- 无源地址语义——ID 就是话题名，所有节点都收。
- 常见"车况语义"（各厂商不同，只能当假设）：0x0C0–0x0FF 动力高频量、0x1A0–0x2FF 状态、0x3xx–0x5xx 车身、0x7xx 附近诊断。

### SocketCAN 与 can-utils

Linux 把 CAN 当网络设备，一切走 `ip` 与 socket：

```bash
sudo ip link add dev vcan0 type vcan            # 虚拟总线
sudo ip link set up vcan0
sudo slcand -o -s8 -t hw -S 3000000 /dev/ttyUSB0 can0    # SLCAN/canable 类硬件
sudo ip link set can0 up type can bitrate 500000
ip -details -statistics link show can0          # 看 bitrate/错误计数/bus-off
```

bitrate 必须与总线一致（500k/250k/125k），错了会疯狂报错直到 bus-off；`restart-ms 100` 可自动恢复。

| 命令 | 作用 | 典型用法 |
|---|---|---|
| `candump` | 收/打印 | `candump -l can0`、`candump can0,123:7FF`（ID+掩码） |
| `cansend` | 发单帧 | `cansend can0 123#1122334455667788` |
| `cangen` | 造流/模糊 | `cangen can0 -g 10 -I 123 -L 8`、`-e` 扩展帧 |
| `canplayer` | 回放日志 | `canplayer vcan0=can0 -I can.log` |
| `cansniffer` | 只看变化字节 | `cansniffer -c can0` |
| `canbusload` | 总线负载 | `canbusload can0@500000` |
| `isotpsend/recv` | ISO-TP 收发 | `isotpsend -s 7E0 -d 7E8 can0` |

发送格式速查：`<iface> <id>#<hexdata>`；RTR 用 `123#R8`；CAN FD 用 `##` 且首字节是 flags（`can0 123##1AABBCC`，flags=1 表示 BRS）。

### ISO-TP 分片与重组

首字节高 4 位是 PCI 类型：

| PCI | 含义 | 首字节 | 后续 |
|---|---|---|---|
| 0 | 单帧 SF | `0L`（L=1–7） | 数据紧接 |
| 1 | 首帧 FF | `1H LL` | 12 位总长 = (H<<8)\|LL，随后 6 字节数据 |
| 2 | 连续帧 CF | `2S`（序号 1–15 循环） | 7 字节数据 |
| 3 | 流控 FC | `3F BS ST` | F=0 继续/1 等待/2 溢出；BS 块大小；ST 最小间隔 |

请求 VIN（UDS `22 F1 90`）是单帧 `7E0#0322F19000000000`（03 = 长度 3）。17 字节 VIN 的响应：

```
7E8#10 14 62 F1 90 57 50 30     ← FF，总长 0x014=20，含 62 F1 90 + 17 字节 VIN
7E0#30 00 00 00 00 00 00 00     ← 接收方回 FC：继续、块无限、间隔 0
7E8#21 5A 5A 5A 5A 5A 5A 5A     ← CF 序号 1，之后 22… 继续
```

坑：SF 的 03 是 **PCI 长度**而非 `22` 的长度；FF 的 12 位长度包含 SID/DID；序号到 15 回绕成 `20`，丢一帧就整体错位，必须按序号校验。

### UDS 服务与 NRC

请求 = `SID + 子功能/参数`；正响应 SID |= 0x40；负响应固定 `7F SID NRC`。

| SID | 服务 | 请求示例 | 正响应 |
|---|---|---|---|
| 0x10 | DiagnosticSessionControl | `10 03`（扩展会话） | `50 03 ...` |
| 0x11 | ECUReset | `11 01` | `51 01` |
| 0x14 | ClearDiagnosticInformation | `14 FF FF FF` | `54` |
| 0x19 | ReadDTCInformation | `19 02 FF` | `59 02 ...` |
| 0x22 | ReadDataByIdentifier | `22 F1 90` | `62 F1 90 <VIN>` |
| 0x23 | ReadMemoryByAddress | `23 14 <addr4> <len>` | `63 <data>` |
| 0x27 | SecurityAccess | `27 01` → 种子；`27 02 <key>` | `67 01 <seed>` / `67 02` |
| 0x2E | WriteDataByIdentifier | `2E F1 90 <data>` | `6E F1 90` |
| 0x31 | RoutineControl | `31 01 FF 00` | `71 01 FF 00 ...` |
| 0x34 | RequestDownload | `34 00 44 <addr> <size>` | `74 20 <maxBlock>` |
| 0x36 | TransferData | `36 01 <data>` | `76 01 ...` |
| 0x3E | TesterPresent | `3E 00` | `7E 00` |

关键 NRC：`0x11` 服务不支持、`0x12` 子功能不支持、`0x13` 长度/格式错、`0x22` 条件不满足（**多数要先 `10 03`**）、`0x31` 参数越界、`0x33` 安全访问被拒、`0x35` key 无效、`0x36` 尝试超限、`0x37` 延时未到、`0x78` 响应挂起（要等，别当失败重发）。

`0x27` 是 CTF 最爱：种子 4/8 字节，key 由厂商私有算法（异或/查表/CRC）算出；给固件就逆向算法，给固定种子就直接硬编码 key 重放。

### OBD-II PID 与 DTC

诊断 ID：功能请求 `0x7DF`（广播），物理请求 `0x7E0`–`0x7E7`，响应 `0x7E8`–`0x7EF`（= 请求 ID + 8）。请求格式 `02 01 <PID>`，响应 `04 41 <PID> <A> <B>`（`41` = 0x01|0x40）。

| PID | 含义 | 公式 |
|---|---|---|
| 00 | 支持的 PID 位图（0x01–0x20） | 4 字节，bit 对应 PID |
| 05 | 冷却液温度 | `A - 40` °C |
| 0C | 发动机转速 | `(A*256 + B) / 4` rpm |
| 0D | 车速 | `A` km/h |
| 42 | 模块电压 | `(A*256 + B) / 1000` V |
| 20/40/60 | 下一段 PID 位图 | 依次扩展查询 |

模式 0x09 PID 0x02 返回 VIN（多帧，需 ISO-TP 或按序号拼），0x03 读已存 DTC，0x04 清码，0x0A 读永久 DTC。

DTC 解码：两字节，高 2 位定系统（00=P 动力、01=C 底盘、10=B 车身、11=U 网络），接着 2 位定首位数字，余 12 位是后三位十六进制，例如 `01 33` → `P0133`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（CAN 2.0B、ISO 15765-2 ISO-TP、ISO 14229-1 UDS 这些标准是否仍现行）｜L2 实现/库层（Linux SocketCAN 驱动栈、can-utils、python-can、can-isotp、udsoncan 的版本行为）｜L3 工具/环境层（vcan 内核模块、容器权限、硬件适配器、日志格式）｜L4 题型/出题层（离线 candump 解析还是在线 ECU 交互）；四层里 L1 最稳，L3 最容易被一次内核或发行版升级整体带走。
- **L1｜CAN 2.0B 帧格式与仲裁**：仍然成立。11/29 位 ID、显性位压隐性位的非破坏性仲裁自 1991 年规范起没变，按 ID 分列打印周期帧仍是今天最快的入口；要小心总线本身升级了——ISO 11898-1 的 CAN FD 把 DLC 9–15 映射到 12/16/20/24/32/48/64 字节并新增 FDF/BRS/ESI 位，沿用 8 字节表去切 CAN FD 帧会把数据段截断，判据是首字节 DLC 是否大于 8。
- **L1｜ISO-TP 分片与重组**：仍然成立。PCI 高 4 位的 SF/FF/CF/FC 语义与 FF 的 12 位总长没有变化，`7E8#10 14 ...` 这类首帧在 2023 年后的题里照样是主入口；真正会翻车的是 CAN FD 下的转义长度（FF_DL 置 0 后用 4 字节长度）和序号回绕，脚本必须逐帧校验 CF 序号，丢一帧就整体错位。
- **L2｜python-can 4.3+ 与 can-isotp 2.0**：条件可用。`can.Bus(interface='socketcan', channel='can0')` 与 `isotp.socket` 的入口稳定，can-isotp 2.0（2023 年仍在 PyPI 提供）能直接吃内核 CAN_ISOTP 链路；坑在硬件后端，python-can 4.x 移除了老的 ctypes socketcan 后端，脚本里写死旧 interface 名换机器就报 `CanInterfaceNotImplementedError`，先用 `can.detect_available_configs()` 探测。
- **L2｜udsoncan 1.2**：条件可用。它把 0x10/0x22/0x27/0x31 封成 `change_session()`/`read_data_by_identifier()`，省掉手拼 SID；但它严格按 ISO 14229-1 校验响应，一次 `7F 27 35`（invalidKey）就抛 `NegativeResponseException`，CTF 里必须 try/except 后继续请求下一轮种子，否则脚本第一步就退出；底层 ISO-TP 还得自己接 python-can。
- **L3｜SocketCAN 与 vcan**：条件可用。Linux 6.x 仍是 `ip link add dev vcan0 type vcan`，但 vcan 是内核模块，容器里默认不加载且 `modprobe` 需要 privileged，比赛只给容器时就只能做离线解析；判据是 `ip -details link show vcan0` 能看到类型 vcan 且 state UP，`cansend` 后同接口 `candump` 能回环收到。
- **L3｜can-utils 的日志格式**：窗口收窄。`.blf` 是 Vector 私有二进制格式，can-utils 完全不认，只能靠 python-can 的 `BLFReader` 或 Vector 工具；2023 年后大量题目改给纯文本 candump（`can0 123 [8] ...` 或带时间戳的 `(1700000000.123456) can0 123#...`）以免选手装驱动，拿到 `.asc` 先 `asc2log` 转成 candump 再统一处理。
- **L4｜UDS SecurityAccess 0x27**：仅历史题。量产件的固定 seed-key 算法基本被淘汰，UN R155（2021-01 生效，2024-07 起全部新车型强制）要求安全启动与诊断认证，现行实现多用基于 TLS 的 DoIP 或签名挑战，真车上 `27 01/27 02` 常直接回 NRC 0x11/0x35；CTF 里它仍是主流，所以"能逆出 key 算法"只证明题目成立，不代表现实可行。
- **L4｜OBD-II PID 换算**：仍然成立。SAE J1979 的公式二十年未改（0x0C 转速 =（256A+B）/4、0x0D 车速 = A），`02 01 0C` 在 2023 年后的题里仍是第一信号；变的是车型，PHEV/纯电没有转速与油量，遇到"读不到 0x0C"先怀疑是电车题，改查 0x5B 电池数据或自定义 DID。
- **L3｜ICSim 靶场**：仅历史题。ICSim 2020 年后基本停更，靠 vcan0 与 can-utils 在 Ubuntu 22.04 上还能按 README 跑起来，换到 Debian 12/Ubuntu 24.04 要自己补 SDL2 并改编译参数；比赛直接给镜像就用，别现场编译，判据是 `./icsim vcan0` 起得来且 `candump vcan0` 能看到周期帧。
- **验证**：`ip link add dev vcan0 type vcan; ip link set up vcan0; candump vcan0 & cansend vcan0 123#1122334455667788` 能回环收到即证明 SocketCAN 链路通；再 `python -c "import can,isotp,udsoncan;print(can.__version__)"` 确认三个库都在且版本对得上，最后拿题给日志跑一遍 ISO-TP 拆包，首帧声明的 12 位总长与拼出的字节数一致才算解通。

## 攻击链与解题流程

### Step 1 归一化日志

```bash
sed -E 's/^\(([0-9.]+)\) *([a-z0-9]+) *([0-9A-Fa-f]+)#(.*)$/\1 \2 \3 \4/' can.log > can.txt
```

前提：日志是文本。失败分支：`.blf`/`.trc` 是二进制，先用 python-can 的 `BLFReader`/`LogReader` 读出再转文本（**需实测**版本 API）。

### Step 2 按 ID 分组看数据

```bash
awk '{id=$3; d=$4; gsub(/ /,"",d); a[id]=a[id]","d} END{for(k in a) print k, a[k]}' can.txt | sort
```

前提：Step 1 已归一化。失败分支：数据夹着 ISO-TP 分片，先按 Step 4 重组再分组。

### Step 3 找周期帧与计数器

```bash
for id in $(awk '{print $3}' can.txt | sort -u | head -5); do
  echo "== $id"; awk -v I="$id" '$3==I{print $1}' can.txt | awk 'NR>1{printf "%.3f\n",$1-p} {p=$1}' | sort -n | uniq -c | head -3
done
```

周期稳定 = 状态帧；逐帧递增的字节 = 计数器；末字节 = 校验和（常见 XOR/SUM8）。写入类题目要"预测下一帧计数器 + 校验"，见 Step 6。

### Step 4 ISO-TP 重组

```python
def reassemble(frames):
    out, buf, need, seq = [], bytearray(), 0, 1
    for cid, d in frames:                      # frames: [(id, bytes)] 按时间排序
        pci = d[0] >> 4
        if pci == 0:
            out.append(d[1:1 + (d[0] & 0x0F)])
        elif pci == 1:
            need, buf = ((d[0] & 0x0F) << 8) | d[1], bytearray(d[2:])
        elif pci == 2:
            if (d[0] & 0x0F) != (seq & 0x0F): continue   # 丢帧/乱序，弃用本轮
            buf += d[1:]; seq += 1
            if len(buf) >= need:
                out.append(bytes(buf[:need])); buf, need, seq = bytearray(), 0, 1
    return out
```

前提：帧已按时间排好且只含一对 request/response ID。失败分支：多会话交叉时先按源 ID 分桶再各自重组。

### Step 5 走 UDS / OBD

```bash
cansend can0 7DF#02010C0000000000      # OBD 读转速；0D 读车速同理
cansend can0 7E0#0210030000000000      # 进扩展会话
cansend can0 7E0#0227010000000000      # 请求种子
cansend can0 7E0#042702AABBCCDD0000    # 发 key
cansend can0 7E0#0322F19000000000      # 读 VIN
```

前提：ECU 在线且未锁定。失败分支：`7F 22 31` 说明 DID/地址不支持；`7F 27 35` 说明 key 错，回去逆向或暴力试 `27 02`；`7F 27 36` 说明已锁，需等延时或 `11 01` 复位。

### Step 6 模拟 ECU 绕过校验

有的题要求"让仪表显示 flag"或"通过网关校验"，网关会校验计数器与校验和，必须按它的算法伪造下一帧。

```bash
# 计数器 + XOR 校验：改 counter/payload 后直接跑
python3 -c "b=bytes([0x2A,0,0,0x0B,0xB8,0,0,0]); from functools import reduce; print((b+bytes([reduce(lambda x,y:x^y,b)])).hex())"
```

前提：已从历史帧推出计数器步长与校验算法（两帧就能验证：算出的校验必须等于历史帧末字节）。失败分支：更复杂的 CRC8 SAE J1850 / SUM16 时，拿 3–5 帧穷举匹配。

## 常见变体与绕过

- **CAN FD**：DLC > 8，`##` 语法，解析要按 DLC 映射表算真实长度。
- **J1939**：29 位 ID 拆成 PGN/PF/PS/SA，多包传输用 TP.CM/TP.DT；KWP2000/K-Line 走串口而非 CAN，SID 与 UDS 相近。
- **网关隔离**：诊断口与动力 CAN 之间隔网关，只能看到白名单 ID；**SecOC** 用 CMAC + 新鲜度值认证，重放无效，必须拿密钥。
- **只给 `.dbc` / 无硬件**：信号按 `start_bit/length/byte_order` 切片（Motorola 大端位序易反）；`vcan0` + ICSim 可复现仪表题（具体 ID 以 ICSim README 为准，**需实测**）。

## 工具与脚本模板

```bash
# ICSim 靶场（无硬件）
sudo apt install -y libsdl2-dev libsdl2-image-dev can-utils
git clone https://github.com/zombieCraig/ICSim && cd ICSim && make && ./setup_vcan.sh
./icsim vcan0 & ./controls vcan0 & candump -l vcan0
```

```python
# python-can：收、发、过滤
import can
bus = can.Bus(interface="socketcan", channel="vcan0")
bus.set_filters([{"can_id": 0x244, "can_mask": 0x7FF, "extended": False}])
bus.send(can.Message(arbitration_id=0x244, data=[0, 0, 0x0B, 0xB8, 0, 0, 0, 0], is_extended_id=False))
for msg in bus:
    print(f"{msg.timestamp:.6f} {msg.arbitration_id:03X} {msg.data.hex()}")

# udsoncan 在线诊断（can-isotp 之上）
import isotp
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.client import Client
import udsoncan.configs as cfg
bus = can.Bus(interface="socketcan", channel="can0")
tp = isotp.socket(); tp.bind("can0", isotp.Address(isotp.AddressingMode.Normal_11bits, rxid=0x7E8, txid=0x7E0))
with Client(PythonIsoTpConnection(tp), config=dict(cfg.default_client_config)) as cli:
    cli.change_session(3)                       # 0x10 03
    print(cli.read_data_by_identifier(0xF190))  # VIN
```

重度回放与灌包：`canplayer -I can.log vcan0=can0` 原样回放；`cangen can0 -I 7DF -L 8 -g 5` 定向灌包；`canbusload can0@500000` 看负载（`cangen -g 0 -e` 满速随机扩展帧，易 bus-off）。

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `RTNETLINK answers: Operation not permitted` | 没 root / 无 CAP_NET_ADMIN | `sudo`，或容器加 `--cap-add=NET_ADMIN` |
| 接口起来就 bus-off | bitrate 与总线不一致 | 对齐 500k/250k/125k，加 `restart-ms` |
| `cansend` 成功但抓不到 | 接口 listen-only 或仅回环 | `ip link set can0 type can listen-only off` |
| ISO-TP 重组缺字节 | 丢 CF 或序号跳变 | 按序号校验，丢帧弃用整条 |
| UDS 一直 `7F .. 22` | 没进扩展会话 | 先 `10 03` 再发目标服务 |

如何确认假设：`/sys/class/net/can0/statistics` 的 rx/tx 增长 = 帧真的进出；重放后 `cansniffer` 看到字节变化 = 写入生效；用两帧能复现末字节 = 校验算法猜对。

## 进阶方向

- SecOC/CMAC 与新鲜度值（Fv）同步；DoIP（以太网诊断，13400）与 UDS over TCP。
- J1939 多包与 Address Claim；从 `.dbc`/ODX 自动生成解析器，用 ID 频率与 payload 熵做异常检测。
- 硬件层：MCP2515/CANable 的 slcan 时序、终端电阻与总线长度。

## 参考来源

- [SocketCAN - Controller Area Network（Linux 内核文档）](https://docs.kernel.org/networking/can.html) — 访问于 2026-12-03
- [linux-can/can-utils（candump/cansend/cangen/canplayer 源码与用法）](https://github.com/linux-can/can-utils) — 访问于 2026-12-03
- [python-can 文档](https://python-can.readthedocs.io/en/stable/) — 访问于 2026-12-03
- [python-udsoncan 示例（UDS over python-can / ISO-TP）](https://udsoncan.readthedocs.io/en/latest/udsoncan/examples.html) — 访问于 2026-12-03
- [ISO 15765-2（ISO-TP 分帧）](https://en.wikipedia.org/wiki/ISO_15765-2) — 访问于 2026-12-03
- [OBD-II PIDs（SAE J1979 PID 与换算表）](https://en.wikipedia.org/wiki/OBD-II_PIDs) — 访问于 2026-12-03
- [ICSim - Instrument Cluster Simulator](https://github.com/zombieCraig/ICSim) — 访问于 2026-12-03
