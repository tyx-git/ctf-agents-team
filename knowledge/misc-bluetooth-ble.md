---
title: CTF Misc - BLE 低功耗蓝牙：广播、GATT 与配对
categories: ["misc"]
topics:
  - BLE 广播信道与空口包
  - AD 结构与厂商数据
  - GATT 服务与 ATT 操作码
  - SMP 配对与密钥
signals:
  - ble
  - bluetooth
  - gatt
  - advertisement
  - ubertooth
  - nrf
  - hci
load_when: 题目给出 BLE 抓包（pcap/btsnoop）、蓝牙 MAC/UUID 线索或需要连设备读写特征值取 flag。
---

# CTF Misc - BLE 低功耗蓝牙：广播、GATT 与配对

> **适用版本**: Bluetooth Core 5.4/6.0，BlueZ 5.6x，Wireshark 4.2+，Ubertooth 2023-11-R1，bleak 0.21+，nrfutil 7.x
> **最后更新**: 2026-12-03
> **覆盖**: 广播信道 37/38/39 与空口包结构、AD 结构与厂商数据、GATT/ATT 操作码、SMP 配对与 LTK、Ubertooth/nRF Sniffer 抓包、bleak/bluetoothctl 交互
> **参考**: Wikipedia BLE、Ubertooth 文档、Wireshark btatt 字段参考、BlueZ 文档、nRF Sniffer 指南、bleak API

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [广播信道与空口包结构](#广播信道与空口包结构)
  - [广播数据与 AD 结构](#广播数据与-ad-结构)
  - [GATT 服务与 ATT 操作码](#gatt-服务与-att-操作码)
  - [SMP 配对与密钥](#smp-配对与密钥)
  - [抓包与解码链路](#抓包与解码链路)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

BLE 题的入口是分清**三份数据面**：广播包（无需连接）、GATT 特征值（要连接读写）、SMP 配对流量（要密钥）。flag 可能藏在广播的厂商数据里（最常见），也可能要连上写一个控制点才吐出来。

第一信号：

- 附件是 `.pcap`/`.pcapng` 且链路类型为 `DLT_BLUETOOTH_LE_LL`(251) 或 `DLT_BLUETOOTH_LE_LL_WITH_PHDR`(256)，或给 `.btsnoop`（HCI 层）。
- Wireshark 里出现 `btle`/`btatt`/`btsmp` 协议列，或出现 `0x8E89BED6` 访问地址。
- 题干给蓝牙 MAC（`AA:BB:CC:DD:EE:FF`）、UUID（`0000fff1-0000-1000-8000-00805f9b34fb`）、特征值名。
- 附件里有 `hci_snoop.log`、`btsnoop_hci.log`（Android 开发者选项导出）。
- 出现 "Nordic"/"nRF"/"smart lock"/"badge"/"beacon"、iBeacon（`4C 00 02 15`）或 Eddystone。
- 题目要求"取某个传感器读数"或"给设备发指令"。

五分钟检查清单（可直接复制）：

```bash
capinfos -t cap.pcap | head                 # 看链路类型，251/256 才是 BLE LL
tshark -r cap.pcap -Y 'btle' -c 5
tshark -r cap.pcap -Y 'btle.advertising_header.pdu_type==0x00' -T fields -e btle.advertising_address | sort -u
tshark -r cap.pcap -Y 'btatt' -T fields -e btatt.opcode | sort | uniq -c
grep -c 'AT+C' btsnoop_hci.log 2>/dev/null   # HCI 文本日志才有
hciconfig -a; bluetoothctl list; bluetoothctl show
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 只有 ADV_IND 没有连接 | flag 在广播 AD 里 | 解 AD structure，看 0xFF 厂商数据 |
| 有 CONNECT_IND 与 btatt 流量 | 走 GATT | 枚举 handle，找 0x2A00/自定义 UUID |
| 出现 btsmp 且配对失败 | 配对被降级或 TK 可解 | 看 AuthReq、IO cap、Just Works |
| 抓到大量空包/CRC 错 | 抓包丢包或加密后无法解 | 用 follow 模式锁定连接，或取 LTK |
| 广播里只有 Flags+名字 | 信息面太小 | 换扫描模式，看 SCAN_RSP |
| 出现 0x8E89BED6 之外的 AA | 已建立连接的数据信道包 | 需要 access address 才能解 |

## 核心知识点

### 广播信道与空口包结构

BLE 把 2.4 GHz 切成 40 个信道，**37/38/39 是广播信道**（2402/2426/2480 MHz），0–36 是数据信道。

```
Preamble(1) | Access Address(4) | Header(2) | Payload(6-37) | CRC(3)
```

- 广播包 Access Address 恒为 `0x8E89BED6`（线上小端字节序为 `D6 BE 89 8E`），它是识别广播包的最快标志。
- Header 2 字节：低 4 bit PDU type，接著 1 bit RFU、1 bit ChSel、1 bit TxAdd、1 bit RxAdd，高 6 bit 是 payload 长度。**长度字段只有 6 bit（最大 37）**，这是扩展广播要另开通道的原因。
- PDU type：0x00 ADV_IND、0x01 ADV_DIRECT_IND、0x02 ADV_NONCONN_IND、0x03 SCAN_REQ、0x04 SCAN_RSP、0x05 CONNECT_IND、0x06 ADV_SCAN_IND、0x07 ADV_EXT_IND。
- 广播 PDU 的 payload 前 6 字节是 Advertiser 地址（TxAdd=1 为随机地址，否则公共地址），之后才是 AD 数据。
- CRC 是 24 位 LFSR，初值由信道决定；抓包里 CRC 错通常是漏包或多设备叠加，不影响解析但有噪声。
- 连接建立后改用数据信道，Access Address 由 CONNECT_IND 指定，后续包结构相同但 payload 是 L2CAP 分片。

### 广播数据与 AD 结构

AD 数据是一串 `[长度 1B][类型 1B][数据 长度-1 B]`，（长度含类型字节）：

| 类型 | 名称 | 内容 |
|---|---|---|
| 0x01 | Flags | bit1 LE 通用可发现、bit2 仅 LE、bit4 BR/EDR 不支持 |
| 0x08 / 0x09 | Shortened / Complete Local Name | UTF-8 设备名 |
| 0x0A | Tx Power Level | 有符号 dBm |
| 0x16 | Service Data 16-bit | 前 2 字节 UUID（小端）+ 数据 |
| 0xFF | Manufacturer Specific | 前 2 字节 Company ID（小端）+ 私有数据 |
| 0x02/0x03 | 16-bit Service UUID 完整/不完整列表 | 小端 UUID |

iBeacon 就是 0xFF + `4C 00`（Apple）+ `02 15` + 16 字节 UUID + major(2) + minor(2) + txpower(1)，共 25 字节；Eddystone 用 0x16 + `AA FE`。CTF 常把 flag 直接塞进厂商数据或 Service Data。

扩展广播用 ADV_EXT_IND + AUX_ADV_IND，AD 数据在辅助包上；此时 Wireshark 可能只显示 `btle` 部分，需要按 `btle.advertising_header.pdu_type == 0x07` 过滤再跟 AuxPtr。

### GATT 服务与 ATT 操作码

GATT 是"服务 → 特征值 → 描述符"的三层结构，每个属性有 16 位 handle。

常用 16 位 UUID：

| UUID | 服务/特征 | 说明 |
|---|---|---|
| 0x1800 | GAP | 内含 0x2A00 Device Name、0x2A01 Appearance |
| 0x180A | Device Information | 0x2A29 厂商、0x2A24 型号、0x2A25 序列号、0x2A26 固件、0x2A28 软件 |
| 0x180F | Battery | 0x2A19 电量百分比 |
| 0x180D | Heart Rate | 0x2A37 测量值（Notifiy） |
| 0x2902 | CCCD | 客户端特征配置，写 0x0001 开通知 |

ATT 操作码（请求/响应成对，响应 opcode = 请求 +1）：

| Opcode | 名称 | 说明 |
|---|---|---|
| 0x01 | Error Response | 带 handle + 错误码（0x05 权限不足、0x0A 未找到） |
| 0x02/0x03 | MTU Exchange | 默认 MTU 23，有效载荷 20 字节 |
| 0x04/0x05 | Find Information | 列 handle 与 UUID |
| 0x08/0x09 | Read By Type | 按 UUID 批量读 |
| 0x0A/0x0B | Read Request/Response | 单 handle 读 |
| 0x0C/0x0D | Read Blob | 长数据续读（偏移） |
| 0x10/0x11 | Read By Group Type | 枚举 primary service |
| 0x12/0x13 | Write Request/Response | 需应答 |
| 0x16/0x18 | Prepare Write / Execute Write | 长写 |
| 0x1B | Notification | 服务端推送（无应答） |
| 0x1D/0x1E | Indication/Confirm | 有应答推送 |
| 0x52 | Write Command | 无应答写（控制点常用） |

读 flag 的典型顺序：`0x10` 枚举服务 → `0x08` 按 UUID 找特征值 → `0x0A` 读句柄 → 不够长用 `0x0C` 带偏移续读。

### SMP 配对与密钥

配对分两代：

- **Legacy Pairing（LE 4.0/4.1）**：TK（Just Works = 0、Passkey 6 位、OOB）+ rand 做 AES 得 STK，用 STK 分发 LTK/EDIV/Random。Just Works 时 TK=0，抓包可直接复算 STK，这是最经典的 BLE CTF 考点。
- **LE Secure Connections（4.2+）**：ECDH P-256 交换 Public Key，Confirm/Random 校验后由 DHKey 派生出 LTK，抓包**无法**从流量算出 LTK。

SMP opcode：0x01/0x02 Pairing Request/Response、0x03/0x04 Pairing Confirm/Random、0x05 Pairing Failed、0x0B Security Request、0x0C Public Key、0x0D DHKey Check。AuthReq 字节的位含义：bit0 Bonding、bit2 MITM、bit3 SC（Secure Connections）、bit4 Keypress、bit5 CT2。

判定捷径：Pairing Request 的 AuthReq bit3=0 且 IO Capability 是 NoInputNoOutput → Just Works → 拿得到密钥；bit3=1 → 走 ECDH，别浪费时间算，去看应用层是否另有明文通道。

### 抓包与解码链路

| 层 | 抓法 | 结果 |
|---|---|---|
| 空口 LL | Ubertooth、nRF Sniffer、Sniffle | pcap，DLT 251/256，能看广播与连接 |
| HCI | Android `btsnoop_hci.log`、`btmon` | btsnoop，已解 L2CAP/ATT，但没有空口重传 |
| 应用层 | `gatttool --listen`、bleak 回调 | 直接拿值，最省事 |

Ubertooth 输出是 FIFO 管道，需要 Wireshark 侧做 DLT 映射：

```bash
mkfifo /tmp/pipe
ubertooth-btle -f -c /tmp/pipe &        # -f 跟随连接，-t <AA> 指定目标
wireshark -k -i /tmp/pipe
```

Wireshark 里要把 DLT 147 手动映射到 `btle`（Preferences → Protocols → DLT_USER），否则全是 `User encapsulation`。nRF Sniffer 直接产出可读 pcap，配 `nrfutil ble-sniffer sniff` 使用更省心。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Core 规范的广播 PDU、AD 类型表、ATT 操作码、SMP 配对流程）｜L2 实现/库层（BlueZ、bleak、Wireshark 的 btle/btatt 解析器、nRF Sniffer 固件）｜L3 工具/环境层（抓包硬件、Android/iOS 权限模型、容器里的 HCI 与 D-Bus）｜L4 题型/出题层（空口 pcap、btsnoop 日志、还是连设备读写特征值）。
- **L1｜广播信道与空口包结构**：仍然成立。37/38/39 三个广播信道、广播包 Access Address 恒为 0x8E89BED6、Header 低 4 位 PDU type 这些结构在 Core 6.0（2024-08-27 发布）里没有变化；判据仍是 `tshark -Y btle` 能解出 `btle.advertising_address`，解不出就说明链路类型不是 251/256。
- **L1｜扩展广播 ADV_EXT_IND**：窗口收窄。Core 5.0 引入、现已成为 2023 年后设备的默认路径，31 字节的 legacy 广播装不下厂商数据时就走 AUX_ADV_IND，AD 数据落在辅助包上；只按 legacy PDU 写的解析脚本会漏掉整段 AD，必须先按 `pdu_type==0x07` 收集 AuxPtr 再跟辅助包。
- **L1｜AD 结构与厂商数据**：仍然成立。`[长度][类型][数据]` 的 TLV 结构、0xFF 厂商数据前两字节小端 Company ID、iBeacon 的 `4C 00 02 15` 前缀都没变，flag 塞在 0xFF 或 0x16 仍是最高频出法；变的是长度——扩展广播下单条 AD 可达两百多字节，2023 年后带厂商数据的设备基本都走扩展广播，老脚本按 31 字节截断会切掉后半段 flag。
- **L2｜BlueZ 与 gatttool**：窗口收窄。BlueZ 5.6x 的 D-Bus API 仍是 Linux 上的正路，但 gatttool 早已从 BlueZ 主仓库移除，Ubuntu 22.04 之后的发行版不再保证能装到；交互改走 `bluetoothctl` 的 `menu gatt` 或 bleak 的 D-Bus 后端，脚本题里 `subprocess` 调 gatttool 在 2024 年后的镜像上大概率失败。
- **L2｜bleak 0.21+ 的跨平台行为**：条件可用。`BleakScanner.discover()` 与 `write_gatt_char()` 的异步接口稳定，是读写特征值的首选；在 Python 3.12（2023-10）下接口没有变化，坑在 Linux 上它依赖 BlueZ 的 D-Bus 权限（用户在 bluetooth 组或被 polkit 放行），容器里没有 D-Bus 时直接抛 `BleakError`，此时只能退回离线 pcap 解析。
- **L2｜Wireshark 的 btatt 解析**：仍然成立。ATT 操作码（0x0A 读、0x12 写、0x1B 通知、0x52 写命令）与 handle 映射是协议常量，Wireshark 4.2（2023）及后续版本的 `btatt.opcode` 过滤照样好用；注意解密需要 LTK，抓包里没有配对流量时 btatt 只能显示密文长度，别把"读不到值"当成题坏了。
- **L3｜抓包硬件的可用性**：窗口收窄。Ubertooth One 的固件与上位机基本停在 2020 年前后，只能跟 BLE 4.x 的 legacy 广播与部分连接，遇到 CSA#2 跳频或扩展广播就丢包；nRF Sniffer（nRF52 DK 加 Wireshark 插件）能跟连接并用 LTK 解密，是 2023 年后在线题的主力，但需要专用开发板。
- **L3｜Android 权限模型**：条件可用。Android 12（API 31）起扫描要 `BLUETOOTH_SCAN` 运行时权限，Android 13（API 33）又把 `neverForLocation` 与 `BLUETOOTH_ADVERTISE` 拆开，Android 14（API 34，2023-10）还要求前台服务显式声明 connectedDevice 类型；写 App 连设备的题在真机上不申请权限会静默扫不到，判据是 `adb shell dumpsys package` 看权限组，或直接抓 `hci_snoop.log` 离线分析。
- **L4｜SMP 配对与降级**：条件可用。LE Legacy 配对（TK 常为 0）在 2023 年后的新设备上基本被 LE Secure Connections 取代，Just Works 仍大量存在但没有 MITM 保护，解不出 LTK 时先看 AuthReq 与 IO Capability 组合；CTF 里"配对失败但能降级"的题仍按本文流程走，真实设备大多直接拒绝降级。
- **L4｜题型迁移**：窗口收窄。空口 pcap 题需要硬件或预录，2023 年后更多题改成给 Android 的 `btsnoop_hci.log`（HCI 层，含 ATT 明文或加密标记），解析入口从 btle 变成 bthci/btatt；先 `file` 判是 pcap 还是 btsnoop，再决定用哪套过滤条件。
- **验证**：`capinfos -t cap.pcap` 看链路类型是不是 251/256，再 `tshark -r cap.pcap -Y btatt -c 5 -T fields -e btatt.opcode` 能打印出操作码就说明有 ATT 流量；在线环境下 `bluetoothctl show` 能列出控制器且 `bluetoothctl scan on` 有输出，才说明 BlueZ 与权限都通。

## 攻击链与解题流程

### Step 1 定性抓包层级

```bash
capinfos cap.pcap | grep -i 'link type'
tshark -r cap.pcap -Y 'btle' -c 3 -V | head -40
```

前提：pcap 可读。失败分支：链路类型是 1（Ethernet）说明包被二次封装，用 `-Y 'btl2cap || btatt'` 试探；完全无 btle 说明只有 HCI 层，改搜 `btsnoop`。

### Step 2 挖广播数据

```bash
tshark -r cap.pcap -Y 'btle.advertising_header.pdu_type==0x00 || btle.advertising_header.pdu_type==0x04' \
  -T fields -e btle.advertising_address -e btle.advertising_data | head -20
```

`btle.advertising_data` 是 hex 串，前两字节常是长度+类型。找不到 flag 时用 Step 3 的脚本把 AD 拆开逐条打印，注意 0xFF 的 Company ID 是**小端**，容易把 `4C 00` 看成 0x004C 之外的东西。

### Step 3 解析 AD 与厂商数据

```python
def parse_ad(b: bytes):
    i, out = 0, []
    while i < len(b):
        ln = b[i]
        if ln == 0: break
        typ = b[i + 1]
        out.append((hex(typ), b[i + 2:i + 1 + ln]))
        i += 1 + ln
    return out
```

前提：拿到原始 AD 字节（tshark 的 `-e btle.advertising_data` 或 pcap 载荷）。失败分支：数据被拆成多个 AD 条目时，先拼再解；含非 ASCII 时按 latin-1 打印再看。

### Step 4 连设备枚举 GATT

```bash
bluetoothctl
> scan on
> connect AA:BB:CC:DD:EE:FF
> menu gatt
> list-attributes
> select-attribute 0000fff1-0000-1000-8000-00805f9b34fb
> read
> notify on
```

前提：本机有可用 HCI 适配器。失败分支：`Failed to connect: org.bluez.Error.Failed` 多为配对/白名单，先 `pair` 或 `trust`；`notify on` 无数据时写 CCCD`0x2902` 为 `01 00`。

### Step 5 脚本化读写（bleak）

```python
import asyncio
from bleak import BleakClient
ADDR, CHR = "AA:BB:CC:DD:EE:FF", "0000fff1-0000-1000-8000-00805f9b34fb"

async def main():
    async with BleakClient(ADDR) as c:
        print(await c.read_gatt_char(CHR))
        await c.write_gatt_char(CHR, bytes.fromhex("01"), response=True)
        await c.start_notify(CHR, lambda _, d: print("notify", d.hex()))
        await asyncio.sleep(3)
asyncio.run(main())
```

前提：桌面 Linux/macOS 或 Windows 10+ 的 BLE 栈可用。失败分支：`BleakDeviceNotFoundError` 说明没扫描或地址是随机地址（每次变），先 `BleakScanner.discover()` 取当前地址。

### Step 6 配对流量降级分析

抓包里若出现 btsmp 且配对成功，先看 AuthReq 与 IO Capability 判断是否 Just Works；是的话按 Legacy Pairing 重算 STK 解后续加密流量（**需实测**：不同栈的 SKDm/SKDs 顺序差异大，先验证一个已知明文包）。失败分支：SC 配对或 MITM=passkey 时无解，转去找设备端固件或日志里的 LTK。

## 常见变体与绕过

- **随机地址轮换**：Resolvable Private Address 需要 IRK 才能反解，题里给 IRK 就能定位设备。
- **加密广播（ADV_EXT 加密）**：5.4 的 Broadcast Isochronous 数据加密，需要 Broadcast Code。
- **HCI btsnoop**：没有空口 CRC，但已解出 ATT，直接看 handle 与值更快。
- **长读**：值超过 MTU-3 字节时自动走 Read Blob，Wireshark 会标记 `btatt.fragment`，别只取第一段。
- **句柄猜解 / iOS 缓存**：无 UUID 线索时按句柄相邻枚举（`0x0A` 逐个 handle 读），错误码 0x05 也是信息；iOS 会缓存 GATT，改固件后换台设备再测。

## 工具与脚本模板

```bash
# 广播扫描与解析（BlueZ 自带）
bluetoothctl --timeout 10 scan on
btmon -w btmon.log &            # HCI 层抓包，可直接用 Wireshark 打开
```

```python
# tshark 导出 AD 并自动找 flag
import subprocess, re
out = subprocess.run(["tshark", "-r", "cap.pcap", "-Y", "btle",
                      "-T", "fields", "-e", "btle.advertising_data"],
                     capture_output=True, text=True).stdout
for line in out.splitlines():
    raw = bytes.fromhex(line.replace(":", "")) if line else b""
    m = re.findall(rb"[ -~]{4,}", raw)
    if m: print(m)
```

```bash
# nRF Sniffer（需 nrfutil 与 J-Link/开发板）
nrfutil ble-sniffer sniff --port /dev/ttyACM0 -o capture.pcap
# Ubertooth 跟连接
ubertooth-btle -t <AccessAddress> -f -c /tmp/pipe
```

```bash
# Wireshark 常用过滤器
btle.advertising_header.pdu_type == 0x05          # 只看连接请求
btatt.opcode in {0x0b 0x12 0x1b}                  # 读响应/写请求/通知
btsmp.opcode == 0x03                              # 配对 confirm
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| pcap 全是 User encapsulation | DLT 未映射到 btle | 手工把 147 映射到 `btle` |
| 广播里找不到 AD | 只抓到 SCAN_REQ/RSP | 放宽过滤到 0x00/0x04/0x07 |
| 名称乱码 | UTF-8 截断或长度含类型 | 按 `ln-1` 截数据再解 |
| notify 收不到 / 读值不足 20B | CCCD 没写，或默认 MTU 23 | 写 0x2902=`01 00`；`0x02` 换 MTU 或 Read Blob |
| 连接后立刻断开 | 随机地址变化或配对要求 | 重新扫描取新地址，先 pair |
| 加密流量解不出 | SC 配对或密钥未知 | 找 LTK，或降级看明文广播 |

如何确认假设：broadcast AD 里 0x2A00 名称与扫描到的名称一致 = 设备没换；写 CCCD 后能收到 0x1B 通知 = 订阅成功。

## 进阶方向

- LE Audio / Isochronous 通道与 Broadcast Code。
- 蓝牙 Mesh 的 network key 与 provisioning。
- HCI 层深度：`btmon` 抓 mgmt 事件、复现连接参数攻击。
- 用 Sniffle（TI CC1352）做低成本全信道抓包。

## 参考来源

- [Bluetooth Low Energy（Wikipedia）](https://en.wikipedia.org/wiki/Bluetooth_Low_Energy) — 访问于 2026-12-03
- [Capturing BLE Wireshark with Ubertooth](https://ubertooth.readthedocs.io/en/latest/capturing%5FBLE%5FWireshark.html) — 访问于 2026-12-03
- [Wireshark Display Filter Reference: Bluetooth Attribute Protocol](https://www.wireshark.org/docs/dfref/b/btatt.html) — 访问于 2026-12-03
- [greatscottgadgets/ubertooth](https://github.com/greatscottgadgets/ubertooth) — 访问于 2026-12-03
- [nrfutil ble-sniffer 指南](https://docs.nordicsemi.com/bundle/nrfutil/page/nrfutil-ble-sniffer/guides/sniff.html) — 访问于 2026-12-03
- [bleak BleakClient API](https://bleak.readthedocs.io/en/latest/api/client.html) — 访问于 2026-12-03
