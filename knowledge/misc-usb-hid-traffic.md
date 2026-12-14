---
title: CTF Misc - USB HID 流量深度解析
categories: ["misc"]
topics:
  - USB 事务层与 URB 生命周期
  - 描述符树与 HID 接口识别
  - 键盘 boot protocol 八字节报文与 usage ID 全表
  - 鼠标位移报文还原坐标轨迹
  - usbmon 与 USBPcap 抓包格式差异
  - Bulk-Only Transport 与 U 盘文件恢复
signals:
  - pcap 中出现 usb.src、usb.device_address、usb.endpoint_address 字段
  - tshark -G fields 能列出 usbhid.data 或 usb.capdata 字段
  - 链路类型为 LINKTYPE_USB_LINUX(189)、USB_LINUX_MMAPPED(220) 或 USBPcap(249)
  - 中断传输载荷恒为 8 字节且首字节落在 0x00–0x02 或 0xE0 附近
load_when: 附件是 pcap/pcapng 且含 USB 流量、需要把键盘击键或鼠标轨迹还原成明文，或要从 USB 存储流量里捞文件时加载本文
---

# CTF Misc - USB HID 流量深度解析

> **适用版本**：Wireshark 3.6–4.4（字段名以 `tshark -G fields` 实测为准）、USBPcap 1.5.x、Linux 内核 5.10–6.12 的 usbmon、pyshark 0.6、dpkt 1.9.8
> **最后更新**：2026-12-08
> **覆盖**：USB 事务与 URB、描述符树、HID 键盘/鼠标/手柄报文、usbmon 与 USBPcap 差异、BOT 存储流量恢复
> **参考**：USB 2.0 规范第 8/9 章、HID 1.11 规范与 HUT 1.12、Wireshark USB 抓包 wiki、Linux `Documentation/usb/usbmon.txt`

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

USB 题和普通网络流量题的第一区别：**它没有 IP、没有端口、没有 TCP 流**。可用的定位维度只有三个——设备地址（`usb.device_address`）、端点（`usb.endpoint_address`）、传输类型（`usb.transfer_type`）。定位不到设备，后面所有解码都是空转。

与 `forensics-network.md` 的分工：那一篇把 pcap 当通用取证入口（协议识别、HTTP/DNS 提取、隐写与文件雕刻），USB 只占一小节且只提到"键盘报文可解"；本文是 USB 协议层专文，负责事务语义、描述符树、HID 报告布局与非 HID 的存储恢复。两边都要用时，先用那篇的通用流程确认容器与时间线，再回来做协议级解码。

```bash
capinfos hid.pcapng                       # 看 Encapsulation / Number of packets
tshark -r hid.pcapng -q -z io,phs         # 协议分层统计，出现 USB / USBHID 即命中
tshark -r hid.pcapng -T fields -e usb.device_address -e usb.endpoint_address | sort -u
```

| 现象 | 推断 | 首试动作 |
| --- | --- | --- |
| `io,phs` 里 USB 占比 100% | 纯 USB 抓包，链路类型是 usbmon 或 USBPcap | `capinfos` 看 Encapsulation，决定是否要跳伪头 |
| 只有 `usb.device_address==1` 且端点 `0x80/0x00` | 只有控制传输，枚举过程被完整录下 | 直接读描述符树，flag 常在 iSerialNumber 字符串里 |
| 中断端点载荷恒 8 字节、首字节 0x00–0x02 | 键盘 boot protocol 报告 | 进键盘还原流程 |
| 中断端点载荷 4 字节、第 2/3 字节小幅抖动 | 鼠标 boot protocol 报告 | 进鼠标轨迹还原 |
| 出现 `usb.transfer_type==0x03` 且长度 31/13 交替 | Bulk-Only Transport 的 CBW/CSW | 走存储恢复流程 |
| `usb.capdata` 为空但 `usbhid.data` 有值 | Wireshark 3.x 之后的字段拆分 | 换字段名重取 |
| 载荷前多出 1 字节且值稳定 | 设备使用 Report ID | 解码前先剥掉该前缀 |

## 核心知识点

### 事务层：SETUP / IN / OUT 与 URB 生命周期

一次控制传输分三段：**SETUP stage（8 字节，永远 host→device，永远打到 endpoint 0）**、**DATA stage（方向由请求决定）**、**STATUS stage（零长度包，方向与 data 相反）**。SETUP 包固定 8 字节：

| 偏移 | 字段 | 含义 |
| --- | --- | --- |
| 0 | `bmRequestType` | bit7 方向（0=host→dev）、bit6–5 类型（0 标准/1 class/2 vendor）、bit4–0 接收者（0 设备/1 接口/2 端点） |
| 1 | `bRequest` | `0x06` GET_DESCRIPTOR、`0x05` SET_ADDRESS、`0x09` SET_CONFIGURATION、`0x00` GET_STATUS |
| 2–3 | `wValue` | 小端；GET_DESCRIPTOR 时高字节是描述符类型、低字节是索引 |
| 4–5 | `wIndex` | 小端；接口号或语言 ID（`0x0409` = en-US） |
| 6–7 | `wLength` | 小端；期望字节数，超长设备会截断 |

Wireshark 把主机侧提交叫 URB submit（`usb.urb_type==0x53`，字符 `S`），设备返回叫 URB complete（`0x43`，字符 `C`）。**同一次传输在列表里出现两行**：submit 行的 data 只在 OUT 方向有内容，complete 行只在 IN 方向有内容。按 `usb.capdata` 全量 dump 会得到成对重复，必须先按 `usb.urb_type=="C"` 过滤，否则键盘会"每个键按两次"。

usbmon 文本每行七列，例如 `ffff8800d3a1c000 3491283456 C Ci:2:003:1 0 8 = 0200000000000000`：URB tag、时间戳（**微秒**）、事件（`S`/`C`/`E`）、管道（`Ci` 控制入、`Ii` 中断入、`Bi` 批量入）、长度、状态（0 成功、`-32` EPIPE、`-71` EPROTO、`-84` EOVERFLOW）、数据标记（`<` 无数据、`=` 后跟 hex）。管道 `Ci:2:003:1` 是 类型:总线:设备地址:端点号，`S`/`C` 共用同一 tag，配对靠 tag 而非行号。

### 描述符树：从设备到端点

```
Device (bLength=18, bDescriptorType=0x01)
  └─ Configuration (9 字节, type=0x02, wTotalLength 覆盖后续全部)
       ├─ Interface (9 字节, type=0x04)
       │    ├─ HID descriptor (9 字节, type=0x21, bcdHID, bNumDescriptors)
       │    │    └─ Report descriptor (type=0x22, 变长)
       │    └─ Endpoint (7 字节, type=0x05)
       └─ Interface #2 …
```

判定 HID 只有一条硬条件：**`bInterfaceClass == 0x03`**（`usb.bInterfaceClass`）。两个子字段很有用：`bInterfaceSubClass==0x01` 表示支持 boot protocol；`bInterfaceProtocol` 为 `0x01` 是键盘、`0x02` 是鼠标。只有支持 boot protocol 的设备才发固定 8 字节键盘报告；`bInterfaceSubClass==0` 的自定义 HID 走 report protocol，长度与位域必须从 report descriptor 里算。

端点地址 bit7 是方向（`0x81` = IN endpoint 1，`0x01` = OUT endpoint 1），低 4 位是端点号。`bmAttributes` 低 2 位是传输类型（`0x03` interrupt、`0x02` bulk、`0x01` isochronous）；低速设备中断端点 `wMaxPacketSize` 上限 8 字节，全速 64 字节。三个高价值字符串索引 `iManufacturer`/`iProduct`/`iSerialNumber` 要用 GET_DESCRIPTOR（type=`0x03`）取值，Wireshark 通常已解成 `usb.iProduct` 等字段。

### 键盘：boot protocol 八字节与 usage ID 全表

| 字节 | 名称 | 含义 |
| --- | --- | --- |
| 0 | `modifier` | bit0 LCtrl、bit1 LShift、bit2 LAlt、bit3 LGUI、bit4 RCtrl、bit5 RShift、bit6 RAlt、bit7 RGUI |
| 1 | `reserved` | 保留，应为 0（个别设备拿它藏数据） |
| 2–7 | `key1`–`key6` | 当前按下的 usage ID；`0x00` 表示空位 |

两条必记语义：**松开是"全零报告"**而不是释放码，要还原击键必须比较前后两份报告取差集；**`key1` 是最新按下的键**，新键插到最前、旧键向后移，所以判定"新出现"必须扫全部 6 个槽位。usage ID 取自 HID Usage Tables 1.12 第 10 章 Keyboard/Keypad page `0x07`：

| usage | 无 Shift | 按住 Shift | 备注 |
| --- | --- | --- | --- |
| 0x04–0x09 | a b c d e f | A B C D E F | usage = 0x04 + (ord(c) − ord('a')) |
| 0x0A–0x0F | g h i j k l | G H I J K L | 同上 |
| 0x10–0x15 | m n o p q r | M N O P Q R | 同上 |
| 0x16–0x1B | s t u v w x | S T U V W X | 同上 |
| 0x1C–0x1D | y z | Y Z | 字母区止于 0x1D |
| 0x1E–0x22 | 1 2 3 4 5 | ! @ # $ % | 0x1E 是 '1'，不是 '0' |
| 0x23–0x27 | 6 7 8 9 0 | ^ & * ( ) | 数字区在 0x27 收尾 |
| 0x28 | Enter | Enter | 换行，不是 `\r\n` |
| 0x29 | Escape | Escape | 常被误当结束符 |
| 0x2A | Backspace | Backspace | 还原时从缓冲区删一个字符 |
| 0x2B | Tab | Tab | |
| 0x2C | Space | Space | flag 里高频 |
| 0x2D / 0x2E | `-` / `=` | `_` / `+` | |
| 0x2F / 0x30 | `[` / `]` | `{` / `}` | CTF 花括号就靠这两个 |
| 0x31 | `\` | `\|` | |
| 0x33 / 0x34 | `;` / `'` | `:` / `"` | 0x32 不存在（非 US 布局定位键） |
| 0x35 | `` ` `` | `~` | |
| 0x36 / 0x37 / 0x38 | `,` / `.` / `/` | `<` / `>` / `?` | |
| 0x39 | CapsLock | CapsLock | 锁定翻转，不是一次性修饰 |
| 0xE0–0xE3 | LCtrl LShift LAlt LGUI | 同左 | 与 byte0 位图是同一套键 |
| 0xE4–0xE7 | RCtrl RShift RAlt RGUI | 同左 | 修饰键不进 key1–key6 |

三个细节：**CapsLock 是翻转**，字符大小写 = `shift XOR capslock`（仅对字母有效）；**修饰键不进 key1–key6**，只在 byte0，但个别设备会塞 0xE1 进 key 槽，两种都要兼容；非 US 布局（`bCountryCode` 非 0）会让 0x2D–0x38 符号位整体偏移，解不出 `{}` 时先怀疑布局。

### 鼠标：四字节报文与相对位移累加

| 字节 | 字段 | 含义 |
| --- | --- | --- |
| 0 | `buttons` | bit0 左键、bit1 右键、bit2 中键，高 5 位保留 |
| 1 | `dx` | 有符号 8 位，向右为正 |
| 2 | `dy` | 有符号 8 位，**向上为正**（HID 的 y 轴朝上，与屏幕相反） |
| 3 | `wheel` | 有符号 8 位，向前滚为正 |

还原三步：`struct.unpack('bb')` 解成有符号、累加、**画图时对 y 取负**。不取负会得到上下镜像的图形，这是鼠标题最常见的"看起来像但认不出"。按键位的用途是区分落笔与空驶：只在 `buttons & 1` 时连线，图形立刻干净。罗技/雷蛇常发 8–12 字节报告（前 2 字节 buttons+保留，接着小端 int16 的 `dx`/`dy`），用 `tshark -T fields -e usbhid.data | awk '{print length($0)}' | sort | uniq -c` 直接看长度分布来判别。

### 游戏手柄与自定义 HID：必须读 report descriptor

手柄几乎不用 boot protocol，布局要从 report descriptor 解析。descriptor 是 `bTag|bType|bSize` 编码的 item 流，常见 tag：`Usage Page (0x05)`、`Logical Min/Max (0x15/0x25)`、`Report Size (0x75)`、`Report Count (0x95)`、`Input (0x81)`、`Collection (0xA0)`。实用近似是**每个 Input item 按 `Report Size × Report Count` 占一段位域，按出现顺序切分**（宽度都是 8 的倍数时直接按字节切）。Xbox 360 有线手柄是 vendor 类（`bInterfaceClass=0xFF`）走 XInput，8 字节；通用 HID 手柄 6–8 字节，前 2–4 字节是 8 位或 10 位轴。

### Bulk-Only Transport：31 字节 CBW 与 13 字节 CSW

U 盘（`bInterfaceClass=0x08`, SubClass=0x06, Protocol=0x50）走 BOT，抓包里非常整齐：

| 结构 | 偏移 | 字段 | 值 / 含义 |
| --- | --- | --- | --- |
| CBW(31B) | 0 | `dSignature` | `0x43425355` = ASCII `USBC` |
| CBW | 4 | `dTag` | 随机标签，与 CSW 回显配对 |
| CBW | 8 | `dDataTransferLength` | 本次期望传输字节数 |
| CBW | 12 | `bmCBFlags` | bit7 方向：1 = device→host（读），0 = host→device |
| CBW | 13 | `bCBWCBLength` | 有效 CB 长度 1–16 |
| CBW | 15 | `CBWCB` | 16 字节 SCSI 命令块，`[0]` 是操作码 |
| CSW(13B) | 0 | `dSignature` | `0x53425355` = ASCII `USBS` |
| CSW | 8 / 12 | `dDataResidue` / `bStatus` | 剩余字节数；0 通过、1 失败、2 phase error |

恢复文件三步：按 `dTag` 把 CBW、数据段、CSW 配组；读 `CBWCB[0]` 判 `0x28` READ(10)、`0x2A` WRITE(10)、`0x12` INQUIRY、`0x25` READ CAPACITY；把 `0x28` 的数据段按 LBA 拼接成镜像，再 `mount -o loop,ro` 或 `tsk_recover`。文件名不在 CBW 里（FAT/NTFS 目录项在数据段内部），必须先拼镜像。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/协议层（USB 事务三段式、描述符树、HID boot protocol 的 8 字节键盘报告与 4 字节鼠标报告是否仍成立）｜L2 实现/解析层（Wireshark 的 `usbhid.data`/`usb.capdata` 字段、tshark 过滤器、dpkt/pyshark 的链路类型支持）｜L3 工具/环境层（Linux 内核 usbmon、USBPcap 版本、容器里的 debugfs 与权限、USB3 的 64 字节包头）｜L4 题型/出题层（CTF 以键盘还原为绝对主力，真实取证转向 BLE HID 与复合设备）；L1 由 USB-IF 规范锁定，L3 决定你抓不抓得到。
- **L1｜boot protocol 的 8 字节键盘报告**：仍然成立。byte0 修饰位图（bit1 左 Shift、bit5 右 Shift）、byte1 保留、byte2–7 六个 usage 槽、松开是「全零报告」而不是释放码、新键插到 key1、修饰键不进 key1–key6，这些语义由 HID 1.11（1999）固定，2023 年后没有任何设备厂商改动它；判据仍是中断端点载荷恒 8 字节且首字节落在 0x00–0x02 或 0xE0 段。
- **L1｜usage ID 表与 CapsLock 翻转**：仍然成立。字母区 0x04–0x1D、数字区 0x1E–0x27（`0x1E` 是 `1`）、`0x2F`/`0x30` 分别是 `[`/`]`、Shift 后变 `{`/`}`，这套 HUT 1.12 第 10 章的映射没变；CapsLock（0x39）是翻转不是按住，字符大小写 = `shift XOR caps` 且只对字母有效，本文的 `char_of` 逻辑照抄即可，CTF 的花括号就靠 0x2F/0x30。
- **L2｜`usbhid.data` 与 `usb.capdata` 并存**：条件可用。Wireshark 4.6.x（2026）里两个字段都还在，`usbhid.data` 自 2.0.0 起存在、`usbhid.data.array` 与 `.usage` 是 3.6.0 之后新增的解析结果，`usb.capdata` 仍表示「未被协议解析的剩余捕获数据」；所以本文「两个字段都不认时用 `tshark -G fields` 现场查」这条不是兜底而是必需，脚本里写死一个字段名换个镜像就全空。
- **L2｜submit/complete 双份与去重**：仍然成立。同一次传输在列表里出现两行（`usb.urb_type==0x53` 的 submit 与 `0x43` 的 complete），只有 complete 行在 IN 方向带载荷，不过滤就会「每个键按两次」；这条在 Wireshark 4.x 的 USB 解析器里没有改动，本文 Step 3 的 `usb.urb_type==0x43` 仍是标准写法，用 `usb.endpoint_address.direction==1` 单独过滤不够。
- **L2｜dpkt 与 pyshark 的维护状态**：窗口收窄。dpkt 1.9.8（2022）之后基本停更，`LINKTYPE_USB_LINUX` 系列能读但 USB3 的 mmapped 包头（64 字节）支持有限；pyshark 0.6 依赖外部 tshark 且长期低维护。2023 年后的稳妥选择仍是「tshark 提字段 + Python 处理」，纯 Python 解 pcapng 的 USB 块极易在 option padding 上错位。
- **L3｜Linux usbmon 的挂载与权限**：条件可用。内核 6.12（2024-11 LTS）里 usbmon 仍是 `modprobe usbmon` 后读 `/sys/kernel/debug/usb/usbmon/`，需要 root 且 debugfs 已挂载；容器里默认既没有 debugfs 也没有 USB 设备节点，必须 `--privileged` 加 `-v /sys/kernel/debug:/sys/kernel/debug`，否则你连一个包都抓不到，本文的抓包路线在容器里先解决这一层再谈解码。
- **L3｜USBPcap 与 Npcap 的共存**：条件可用。Windows 侧 USBPcap 1.5.x 更新缓慢（以发布页为准），安装时勾选设备过滤后才能在 Wireshark 里看到 USB 接口；它与 Npcap 的抓包驱动存在安装顺序冲突，常见症状是装完 USBPcap 后网卡抓包失效。题目给的是别人抓好的 pcap 时不必碰这层，但自己复现 PoC 要先解决。
- **L3｜USB3 的包头长度差异**：窗口收窄。`LINKTYPE_USB_LINUX_MMAPPED`（220）在 USB2 下包头 48 字节、USB3 SuperSpeed 下是 64 字节，手写解析器硬编码 48 会整体错位；正确做法是先读包头里的 `header_len` 字段。2023 年后 USB3 抓包变多，这条从「冷知识」变成了必查项，也是本文 easy-to-miss 表里「USBPcap 手动解析错位」的同类问题。
- **L4｜题型从「键盘」扩展到复合与无线**：仍然成立但重心变化。CTF 仍以单一键盘还原为主，但 2023 年后开始出现 NKRO 位图键盘（16–32 字节）、Report ID 前缀、键盘+多媒体键的复合设备双端点；真实取证则转向 BLE HID（走 btsnoop 的 ATT Report characteristic，UUID `0x2A4D`）与 USB 存储的 BOT 恢复，本文的 CBW 31 字节/CSW 13 字节判据在这条线上仍是入口。
- **验证**：先 `capinfos -t x.pcapng` 看 Encapsulation 是否为 usbmon/USBPcap，再 `tshark -G fields | grep -c usbhid` 应大于零；随后 `tshark -r x.pcapng -Y "usb.transfer_type==1 && usb.urb_type==0x43" -T fields -e usbhid.data | awk '{print length($0)}' | sort | uniq -c` 若长度集中在 16 个十六进制字符（8 字节），且还原出的字符数约等于帧数的三分之一到一半，才说明去重与端点方向都对了。

## 攻击链与解题流程

### Step 1：确认容器与链路类型

> **目的**：区分 usbmon（Linux，可能是 220 的 mmapped 头）、USBPcap（Windows，有可变长伪头）与原生 pcapng 的 USB 块，决定是否要跳字节。
> **命令**：`capinfos -t x.pcapng`；`tshark -r x.pcapng -c 1 -V | head -40` 看 Interface 段的 Encapsulation。
> **失败分支**：报 "Unsupported file format" 时先 `xxd -l 16 x.pcapng`，确认是 `0A0D0D0A`（pcapng）还是 `D4C3B2A1`（pcap，走 LINKTYPE 分支）；若首行是 16 位 hex tag，那是 usbmon 文本日志，tshark 读不了。

### Step 2：锁定设备与端点，画出端点画像

> **目的**：把"一堆 USB 包"缩成"某设备某端点的一条载荷序列"。
> **命令**：`tshark -r x.pcapng -T fields -e usb.device_address -e usb.endpoint_address -e usb.transfer_type | sort | uniq -c | sort -rn`。
> **失败分支**：若出现大量 `SET_ADDRESS` 或 `device_address==0`，说明完整枚举被抓下、地址中途变化——必须按时间轴分段再归并，否则同一键盘会被拆成两个设备。

### Step 3：提取载荷并按方向去重

> **目的**：得到干净的 hex 序列，不带 submit/complete 重复。
> **命令**：`tshark -r x.pcapng -Y 'usb.transfer_type==1 && usb.endpoint_address.direction==1' -T fields -e frame.number -e usbhid.data`。
> **失败分支**：全空说明该端点方向是 OUT（主机下行帧，自定义协议常见），把 `direction` 换成 0；两个字段名都不认时用 `tshark -G fields` 现场查真实字段名。

### Step 4：按设备类型解码

> **目的**：键盘出字符、鼠标出轨迹、手柄出摇杆曲线。
> **命令**：见「工具与脚本模板」的 `hid_kbd.py` 与 `hid_mouse.py`。
> **失败分支**：字符长度合理但内容乱 → 先查 CapsLock/Shift 组合再查 `bCountryCode`；完全无字符 → 可能有 Report ID 前缀，剥首字节重试；轨迹一团乱线 → 忘了 `dy` 取负或没过滤抬起段。

### Step 5：处理分片与非常规报告长度

> **目的**：interrupt 端点单包 64 字节上限，多包传输会被拆成 `usb.data_fragment`，只取 `usbhid.data` 只能拿到首片。
> **命令**：`tshark -r x.pcapng -T fields -e usb.urb_id -e usb.data_fragment -e usbhid.data`，按 `usb.urb_id` 归并。
> **失败分支**：老版本没有 `usb.urb_id` 时退化成按 `frame.number` 相邻 + 同 `usb.transfer_type` 配对；仍不齐就只取首片，靠"前几字节足够判键值"硬解。

### Step 6：非 HID 时转存储恢复

> **目的**：批量传输里的 CBW/CSW 说明是 U 盘，目标是还原文件系统。
> **命令**：按 `dTag` 分组、拼 `0x28` READ(10) 的数据段，`mount -o loop,ro image.dd /mnt/u`。
> **失败分支**：镜像 `file` 报 `data` 且找不到分区 → 检查是否漏了分区表起始偏移，或 `dDataTransferLength` 与实际长度不符（短路包），以实际抓到长度为准重拼。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| Report ID 前缀 | 载荷多出 1 字节且值恒定 | 解码前剥首字节，键盘取后 8 字节 | descriptor 里 `Report ID` item 0x85 |
| NKRO 位图键盘 | 载荷 16–32 字节，非 8 字节 | 每 bit 对应一个 usage | 全键无冲，需先读 descriptor |
| 16 位坐标鼠标 | 单包 8/12 字节 | `dx`/`dy` 用小端 int16 解 | 罗技 G 系列、游戏鼠标 |
| 复合设备双端点 | 同一 `device_address` 出现两种长度 | 按 `usb.endpoint_address` 拆分各自解 | 键盘+多媒体键 |
| 多媒体键报告 | 出现 `usage page 0x0C`（Consumer） | 那些字节不是字符，直接丢弃 | 音量/播放键 |
| USBPcap 伪头偏移 | 手写解析器数据错位 27 字节 | 读首 2 字节 `headerLen` 从该偏移取 payload | Wireshark 自动剥，手写必须跳 |
| submit/complete 双份 | 每个键出现两次 | 只取一个 `usb.urb_type` | `S`=0x53、`C`=0x43 |
| 鼠标空驶连线 | 图形出现跨屏长直线 | 只在 `buttons & 1` 时连线 | 等价"落笔"语义 |
| CapsLock 翻转 | 大小写整体反向且 Shift 无效 | 维护状态机 `upper = shift ^ caps` | 0x39 是翻转不是按住 |
| Backspace 未处理 | flag 尾部多出垃圾字符 | 遇 0x2A 从缓冲区 pop 一个字符 | 也适用于 Ctrl 组合键 |
| 存储流量丢包 | CBW 有、数据段不全 | 按 LBA 空隙填 0 后再 `tsk_recover` | 元数据可能仍完整 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| Wireshark | 3.6–4.4 | 图形化看描述符树与 URB 配对，`Statistics → Protocol Hierarchy` 定位 |
| tshark | 同上 | 命令行提字段，批量导出 hex 是主力 |
| USBPcap | 1.5.x | Windows 抓 USB，安装时勾选设备过滤 |
| usbmon | 内核内置 | Linux 抓包，`modprobe usbmon` 后读 `/sys/kernel/debug/usb/usbmon/` |
| pyshark | 0.6 | 依赖 tshark 在 PATH，适合边抓边解析，比裸 subprocess 更易读字段 |
| dpkt | 1.9.8 | 纯 Python 读 pcap，支持 `LINKTYPE_USB_LINUX` 系列，无需外部依赖 |
| capinfos / editcap | 随 Wireshark | 看封装类型、切片、按时间裁剪 |

选型原则：**能用 tshark 提字段就不要自己解 pcapng**——pcapng 的 USB 块（Enhanced Packet Block + usbmon 选项）手写解析极易在 option padding 上错位；只有附件是 usbmon 文本日志时才手写。

### 键盘还原：tshark 提字段 + 状态机

```python
import subprocess, sys

HID = {0x28: "\n", 0x29: "<ESC>", 0x2B: "\t", 0x2C: " ", 0x2D: "-", 0x2E: "=",
       0x2F: "[", 0x30: "]", 0x31: "\\", 0x33: ";", 0x34: "'", 0x35: "`",
       0x36: ",", 0x37: ".", 0x38: "/"}
SHIFT = {0x2D: "_", 0x2E: "+", 0x2F: "{", 0x30: "}", 0x31: "|", 0x33: ":",
         0x34: '"', 0x35: "~", 0x36: "<", 0x37: ">", 0x38: "?"}
SHIFT_DIGIT = ")!@#$%^&*("
MODS = {0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7}

def char_of(code, shift, caps):
    if 0x04 <= code <= 0x1D:
        c = chr(ord('a') + code - 0x04)
        return c.upper() if (shift ^ caps) else c
    if 0x1E <= code <= 0x27:
        return SHIFT_DIGIT[code - 0x1E] if shift else chr(ord('1') + code - 0x1E)
    if code in SHIFT and shift:
        return SHIFT[code]
    return HID.get(code, "")

def extract(pcap, fld="usbhid.data"):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y",
         "usb.transfer_type==1 && usb.endpoint_address.direction==1 && usb.urb_type==0x43",
         "-T", "fields", "-e", fld], capture_output=True, text=True).stdout
    return [bytes.fromhex(l.strip().replace(":", "")) for l in out.splitlines() if l.strip()]

def decode(reports):
    buf, prev, caps = [], set(), False
    for rep in reports:
        if len(rep) < 8:
            continue
        if rep[0] and len(rep) > 8:          # Report ID 前缀
            rep = rep[1:]
        mod, keys = rep[0], [k for k in rep[2:8] if k]
        shift = bool(mod & 0x22)             # bit1 或 bit5
        if 0x39 in keys and 0x39 not in prev:
            caps = not caps
        for k in keys:
            if k in prev or k in MODS:
                continue
            if k == 0x39:
                continue
            if k == 0x2A:
                if buf:
                    buf.pop()
                continue
            s = char_of(k, shift, caps)
            if s:
                buf.append(s)
        prev = set(keys)
    return "".join(buf)

if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(name, "->", repr(decode(extract(name))))
```

`usb.urb_type==0x43` 是 complete 事件，等价于只取设备→主机方向的数据。老版本没有 `usbhid.data` 时把 `fld` 换成 `usb.capdata`。

### 鼠标轨迹还原与落笔过滤

```python
import struct, subprocess
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def reports(pcap):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y",
         "usb.transfer_type==1 && usb.endpoint_address.direction==1 && usb.urb_type==0x43",
         "-T", "fields", "-e", "usbhid.data"], capture_output=True, text=True).stdout
    return [bytes.fromhex(l.strip().replace(":", "")) for l in out.splitlines() if l.strip()]

def track(pcap, out="mouse.png"):
    x = y = 0
    path = []
    for r in reports(pcap):
        if len(r) < 4:
            continue
        btn, dx, dy = r[0], *struct.unpack("bb", r[1:3])
        nx, ny = x + dx, y - dy           # HID 的 y 朝上，屏幕朝下
        if (btn & 1) and (dx or dy or not path):
            path.append((nx, ny))
        x, y = nx, ny
    xs, ys = [p[0] for p in path], [p[1] for p in path]
    fig, ax = plt.subplots(figsize=(8, 8), dpi=140)
    ax.plot(xs, ys, color="black", lw=0.8)
    ax.set_aspect("equal")
    ax.axis("off")
    fig.savefig(out, bbox_inches="tight", pad_inches=0)
    print(f"samples={len(path)} range=({min(xs)},{max(xs)})x({min(ys)},{max(ys)})")

if __name__ == "__main__":
    track("hid.pcapng")
```

若点挤成一团，把 `lw` 降到 0.3 并按 min/max 设 `xlim/ylim`；若图形镜像，先检查是不是写成了 `y + dy`。

### usbmon 文本日志解析（无 Wireshark 环境）

```python
import re, sys

LINE = re.compile(r"^([0-9a-f]+)\s+(\d+)\s+([SCE])\s+(\w\w):(\d+):(\d+):(\d+)"
                  r"\s+(\d+)\s+(-?\d+)\s*([<=]?)\s*([0-9a-f]*)")

def parse(path):
    rows = []
    for ln in open(path, "r", errors="ignore"):
        m = LINE.match(ln)
        if m:
            tag, ts, ev, typ, _, dev, ep, _, _, _, data = m.groups()
            rows.append((tag, int(ts), ev, typ, int(dev), int(ep), bytes.fromhex(data)))
    return rows

if __name__ == "__main__":
    rows = parse(sys.argv[1])
    hid = [r for r in rows if r[2] == "C" and r[3][1].lower() == "i"]
    print("total", len(rows), "hid-complete", len(hid))
    for r in hid[:5]:
        print(r[1], r[4], r[5], r[6].hex())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `usb.capdata` 当字符串 | 得到一串 `02 00 04 …` 而非文本 | 先 `xxd` 看是不是 8 字节二进制报告 |
| 新旧字段名混用 | `tshark` 输出全空 | `tshark -G fields` 里搜 `usbhid` 与 `capdata` |
| submit/complete 重复 | 每个字符出现两次 | 加 `usb.urb_type==0x43` 过滤后重数 |
| `dy` 未取负 | 图形上下颠倒 | 同时渲染 `y+dy` 与 `y-dy` 对比 |
| 只看 `key[0]` | 同时按键丢字符 | 扫 `rep[2:8]` 六槽取差集 |
| 忘与上一帧比较 | 长按同一键输出一长串 | 与上一份报告做集合差 |
| Report ID 未剥 | 键值整体偏移一位，全是无效 usage | 打印首字节，稳定非 0 且不在 0xE0 段即为 ID |
| Backspace 未处理 | flag 后面多出噪声字符 | 统计 0x2A 次数，人工核对末几位 |
| 设备地址中途变化 | 同一键盘被拆成两段 | 对齐 `SET_ADDRESS` 前后按时间轴分段 |
| 端点方向搞反 | 完全取不到载荷 | `direction` 在 0/1 各试一次 |
| 把控制传输当 HID | 端点 0x80 上出现 18 字节"报告" | 那是 Device Descriptor，看 `bDescriptorType` |
| CBW 长度不符 | 拼出的镜像无法 mount | 以实际抓到字节数为准，不看 `dDataTransferLength` |
| usbmon 时间戳当毫秒 | 时间线错乱 1000 倍 | 规范是微秒，除以 1e6 得秒 |
| USBPcap 手动解析错位 | 首字节像长度但后续全乱 | 读前 2 字节 `headerLen`，确认 27 或 28 |

验证顺序：先确认"端点 + 长度分布"自洽（键盘恒 8、鼠标恒 4），再确认"每帧只有一个方向"，最后才看解出的文本。任何一步数量级不对（8 字节报告解出 200 字符但只有 40 帧），都是重复计数而不是题目在骗人。

## 进阶方向

- **自定义 HID 协议逆向**：`bInterfaceClass=0xFF` 的 vendor 设备常省略 report descriptor，需从 OUT/IN 成对帧的差分推字段语义（固定位 = 状态，抖动位 = 坐标或计数器）。
- **抓包与内存镜像交叉**：把 pcap 里的 `iSerialNumber` 与 `forensics-windows.md` 中的 `USBSTOR\Enum` 注册表项对齐，可拼出"这台机器插过哪些盘"的证据链。
- **HID over Bluetooth**：BLE HID 走 ATT 的 Report characteristic（UUID `0x2A4D`），报文同一套 boot 布局，但抓包是 btsnoop，需走 `misc-bluetooth-ble.md` 的 ATT 路径。
- **USB 3.x 与 SuperSpeed**：`LINKTYPE_USB_LINUX_MMAPPED` 在 USB3 下包头 64 字节（USB2 是 48 字节），手写解析器必须先读 `header_len` 而非硬编码。
- **时序隐写**：按键间隔与鼠标采样间隔可编码信息（莫尔斯类），字符解码失败时把 `frame.time_delta` 序列当第二通道看。

## 参考来源

1. [USB 2.0 Specification](https://www.usb.org/document-library/usb-20-specification) — 访问于 2026-12-08
2. [HID Device Class Definition 1.11](https://www.usb.org/document-library/device-class-definition-hid-111) — 访问于 2026-12-08
3. [HID Usage Tables 1.12](https://www.usb.org/document-library/hid-usage-tables-112) — 访问于 2026-12-08
4. [Wireshark Wiki: USB capture setup](https://wiki.wireshark.org/USB) — 访问于 2026-12-08
5. [Wireshark Display Filter Reference: USB HID](https://www.wireshark.org/docs/dfref/u/usbhid.html) — 访问于 2026-12-08
6. [USBPcap — USB packet capture for Windows](https://desowin.org/usbpcap/) — 访问于 2026-12-08
7. [Linux kernel documentation: usbmon](https://www.kernel.org/doc/Documentation/usb/usbmon.txt) — 访问于 2026-12-08
8. [dpkt — Python packet creation/parsing library](https://github.com/kbandla/dpkt) — 访问于 2026-12-08
