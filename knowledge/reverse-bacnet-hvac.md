---
title: "CTF Reverse - BACnet 楼宇自控：APDU/NPDU 封装、对象属性与固件协议逆向"
categories: ["reverse"]
topics:
  - "BACnet/IP 的 BVLC/NPDU/APDU 三层封装"
  - "对象/属性/服务编码与常见服务号"
  - "固件里的协议表与写优先级（priority array）"
  - "用 BACnet 读写点表定位校验与开关"
signals:
  - "UDP 47808 出现 0x81 0x0a 开头的包（BVLC + NPDU version 1 与 0x04 控制位）"
  - "字节流里出现 0x0c 0x02 3c 00 00 00（ReadProperty 的 service choice 0x0c）"
  - "固件字符串含 BACnet、对象名 AV/BV/AI/BI、或 vendor id 与 device instance 的配置项"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - BACnet 楼宇自控：APDU/NPDU 封装、对象属性与固件协议逆向

> **适用版本**：ASHRAE 135-2012/2016/2020 与 Annex J（BACnet/IP）；bacnet-stack 1.2.x 及厂商自研栈；Wireshark 3.6+ 的 bacnet 解析器
> **最后更新**：2026-12-10
> **覆盖**：BVLC/NPDU/APDU 三层封装、服务号与字段编码、对象与属性标识、priority array 写入语义、固件里的协议表逆向、读写点表定位校验
> **参考**：ASHRAE 135 BACnet 标准、BACnet 协议实现指南、bacnet-stack 源码、Wireshark BACnet dissector 文档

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

**判读一：UDP 47808 上 0x81 开头的报文就是 BACnet/IP**
看到首字节 `0x81`、第二字节 `0x0a`（或 `0x0b`、`0x04`），说明这是 BVLC 封装，下一步先读长度字段切出 NPDU，再看 APDU 首字节判类型。

**判读二：NPDU 的 `01 04` 是请求不是路由**
看到 `01 04` 说明版本 1 加 data-expecting-reply 置位的 Confirmed-Request，下一步查第 4 字节的服务号；跨网标志其实是 control 的 `0x20` 位。

**判读三：固件里出现 BACnet、bvll、Device_Objects**
看到这类字符串说明固件自带完整协议栈，flag 多半挂在某个对象的属性上，下一步定位对象实例表与 object_functions 分发表。

**判读四：报文里的 0x0c 只是服务号，不是对象**
看到 `0c` 紧跟 4 字节，说明处在 ReadProperty 的参数区或 context tag 0，下一步按所处位置区分服务号与 object identifier。

**判读五：只有 pcap 没有固件**
看到成对的 Confirmed-Request 与 ComplexACK，说明点表已被摸过一遍，下一步按 invokeID 对齐请求与回复，直接复用对象号与属性号。

Triage 决策（按序命中即停）：

1. 有 pcap → Wireshark 过滤 `bacnet`，看 I-Am 与 ReadProperty 是否已成对出现，出现就复用对象号。
2. 有固件 → `strings -n 5 | grep -i bacnet`，再 `binwalk -e` 解文件系统，找点表与配置文件。
3. 两者都有 → 用 pcap 校正固件里的结构体偏移，别只信静态分析。
4. 都没有 → 先 Who-Is 扫全网，拿 device instance 再逐台读 Object_List。
5. 首字节不是 `0x81` → 可能是 MS/TP（`55 ff` 帧头）或 Modbus，换协议方向。

## 核心知识点

### 1. 三层封装：BVLC → NPDU → APDU

BACnet/IP 的每个 UDP 报文都是 BVLC、NPDU、APDU 三段顺序相接，没有分隔符也没有填充，按字节游标逐层剥即可。

BVLC 固定 4 字节：首字节 `0x81` 是 BVLL type，第二字节是 function，后两字节为大端长度且包含这 4 字节自身。

最短合法报文是 8 字节的 Who-Is（`81 0a 00 08 01 00 10 08`），长度字段写 8 而不是 4，这是第一个常踩的坑。

NPDU 至少 2 字节：version 恒为 `0x01`；control 必须按位读——`0x80` 网络层消息、`0x20` 带 DNET/DLEN/DADR、`0x08` 带 SNET/SLEN/SADR、`0x04` 期待回复、低两位 `0x03` 是网络优先级。

APDU 首字节高 4 位是 PDU type（`0x00` Confirmed、`0x10` Unconfirmed、`0x20` SimpleACK、`0x30` ComplexACK、`0x40` SegmentACK、`0x50` Error、`0x60` Reject、`0x70` Abort）；低 4 位是控制位，`0x08` 是 segmented、`0x04` 是 more follows、`0x02` 是接受分段回复，漏看 `0x08` 会把分片首片当成完整值。

```text
81 0a 00 11  01 04  00 05 01 0c  0c 00 00 00 05  19 55
   BVLC(17)   NPDU   inv=1 max=480 RP  obj: AI-5   prop 85
```

BVLC function 常遇五种：

- `0x0a` Original-Unicast-NPDU：点对点单播，绝大多数读写都是它。
- `0x0b` Original-Broadcast-NPDU：本地广播，Who-Is 走这条。
- `0x04` Forwarded-NPDU：BBMD 转发或 foreign device 注册后使用，尾部多一段原始源地址。
- `0x00` BVLC-Result：链路层应答，出错时才有内容。
- `0x05` Register-Foreign-Device：跨网设备注册自己的地址。

### 2. APDU 字段与服务号

Confirmed-Request 头部是四字节固定顺序：type+flags、max-apdu、invokeID、service choice。

max-apdu 是编码值不是字节数：0→50、1→128、2→206、3→480、4→1024、5→1476，判断能否一次读完整个列表要先换算。

invokeID 用来配对请求与回复，复用会被对端当成重复报文丢弃；自己造包从 0 递增最稳。

service choice 分两套命名空间，Confirmed 与 Unconfirmed 里同一个数值含义不同，判包前先看 PDU type。

ReadProperty 的参数紧跟服务号：context tag 0 的对象标识（`0c` 加 4 字节）、context tag 1 的属性号（`19` 加 1 字节），可选 context tag 2 是数组下标（`29` 加 1 字节）；ComplexACK 则是 type+flags、invokeID、service choice 之后才跟「对象标识 + 属性号 + 值」，别把服务号和对象号混为一谈。

Unconfirmed 是另一套：`0x00` I-Am、`0x08` Who-Is、`0x07` Who-Has、`0x01` I-Have，Who-Is 不带 invokeID 也不需要回复。

Confirmed 侧常用服务号：

- `0x0c` ReadProperty：读单个属性，最小可用单元。
- `0x0e` ReadPropertyMultiple：一次读整个对象的属性表，扫点表首选。
- `0x0f` WriteProperty：写单属性；`0x10` 是批量版 WritePropertyMultiple。
- `0x06`、`0x07` AtomicReadFile、AtomicWriteFile：按 file object 读写文件内容。
- `0x14` ReinitializeDevice：冷复位与热复位，让设备重载配置。
- `0x11` DeviceCommunicationControl：临时停止响应，制造「写不进去」的假象。

### 3. 对象与属性

object identifier 是 32 位整数：高 10 位是 object type、低 22 位是 instance，即 `(type << 22) | instance`；AV-1 = `0x00800001`、AI-5 = `0x00000005`、device 260001 = `0x0203F7A1`，读报文先右移 22 位判类型再取低 22 位判实例。

property identifier 在报文里是 1 字节无符号（`19 55` 就是 Present_Value 85），超过 255 的厂商扩展属性按 2 字节处理。

属性值用 application tag 编码：首字节高 4 位是 tag 号、bit3 是 class（0 应用、1 上下文）、低 3 位是长度或「长度另给」。

常见 tag 字节：`0x44` 是 4 字节 Real、`0x21` 是 1 字节无符号、`0x91` 是 1 字节枚举、`0x11` 是布尔、`0x00` 是 Null、`0x75` 是变长 CharacterString（低 3 位的 5 表示长度走扩展字节）。

遇到 `0x4c` 按位拆：高 4 位 4 是 tag 号、bit3 置位是上下文标签、低 3 位 4 是 4 字节负载，拆完再判断承载的是对象标识还是 32 位整数。

属性号速查：

- Object_Identifier = 75：对象自身标识，用来校验 instance。
- Object_List = 76：设备点表入口，返回一串 object identifier。
- Object_Name = 77：明文名字，`AV-1`、`Room_Temp` 一类，扫点表先读它。
- Present_Value = 85：当前值，开关与阈值都在这。
- Priority_Array = 87：16 个槽位的优先级数组，判断能否写成功靠它。
- Relinquish_Default = 104：放弃所有优先级后的回落值。
- Description = 28：注释性文本，题目常把提示写在这。

### 4. 服务语义

ReadProperty 一次只读一个属性，扫点表要么循环要么改用 ReadPropertyMultiple；WriteProperty 的参数顺序是属性号、可选数组下标、property value（`3e` 与 `3f` 这对开闭 tag 包住）、可选 priority（`49` 加 1 字节）。

priority 是 1 到 16：1 最高、16 最低；写 8 意味着 1 至 7 任一层都能盖过它，写 1 最稳但常被设备自身逻辑清掉。

放弃某层是往它写 Null（application tag 0，字节 `0x00`），不是写 0；写 0 是一个有效的关值，会让开关真的关掉。

ReadPropertyMultiple 外形：`0e` 开、每个对象一段「对象标识 + `1e` 属性列表 `1f`」、`0f` 收，属性列表可带 array index 或 All、Required 标志。

判定 All 与 Required 的办法：属性号位置出现的是 Null 型标签而不是 1 字节无符号，说明这个 reference 用的是标志而非具体属性。

ReinitializeDevice 的参数是一个枚举状态，报文里 `14 09 00` 是冷复位、`14 09 01` 是热复位。

ReinitializeDevice 的状态枚举：

- 0 coldstart：清运行时状态，配置全量重载。
- 1 warmstart：只重载配置，改完文件用这个。
- 2、3 startbackup 与 endbackup：备份流程，题目少见。
- 4、5 startrestore 与 endrestore：恢复流程，可能覆盖配置。
- 6 abortrestore：中止恢复。
- AtomicWriteFile 的 access method：0 流式、1 分记录，位置与长度按有符号 32 位读。
- SimpleACK 很小：写成功返回 `20 <invokeID> <service>`，容易被误判成「没反应」。

### 5. 固件侧：表驱动编码与对象表

bacnet-stack 把编解码拆成三层：apdu.c 管 PDU 头与分片、bacdcode.c 管 tag 原语、bacint.c 管大小端整数；tag 编码是表驱动的，先写 tag 号与长度再补大端值，反汇编里「写一个 tag 字节、紧跟一个右移 16 位的 store」基本就是定长整数编码。

每个服务与属性在栈里是 const 表：object_functions 数组按下标对应 object type，回调里再按 property id 分发。

逆固件先找这张表再追函数：每行都是「类型 + 读写/命名回调」，比顺着调用图找快一个数量级。

对象实例表通常是 `Device_Objects[]` 一类静态数组，元素含 type、instance、名字指针；名字是明文，`strings` 直接出点表雏形。

长度字段常双份：解码侧 `dlen` 记已解析字节数，编码侧 `len` 记待写长度；改结构体时两个都要看，只看一个会算错偏移。

max_apdu 决定单帧上限（常见 480 与 1476），超出走分段；固件里 max_apdu 与 BVLC 长度对不上时，多半是自研栈填错。

固件解包与定位：

- squashfs：魔数 `hsqs`，`unsquashfs -d out img` 直接解。
- cramfs：`cramfsck -x out -d img`，老设备常见。
- JFFS2 与 UBIFS：先用 `binwalk` 判类型，再用对应解包工具。
- 配置区：`/etc/bacnet.conf`、`device.xml`、`points.csv` 常直接给点表、vendor id、初始值。
- 常量特征：`0xBAD0`（47808）与 hop count 255 的立即数能定位收发函数。
- 自研栈差异：错误码表与 tag 编码最先改，先看它的错误码枚举再判断是否权限问题。

### 6. 攻击与判题

判题先分三条目标：读明文（名字或值里就有 flag）、改行为（写 Present_Value 开门）、越权文件（AtomicWriteFile 覆盖配置）；Who-Is 广播一轮能拿到全部在线设备，I-Am 带 device instance、vendor id、max apdu，题目常把 flag 编进 instance。

拿到设备先读 Device 对象的 Object_List（76），把返回的每个 object identifier 展开就是完整点表。

点表里 instance 连续、名字含 flag、test、debug、unlock、backdoor 的 BV 与 AV 优先读：BV 只有 0 与 1，AV 按 tag 判类型。

读失败要分三种：对象不存在、属性不存在、写保护，对应不同 Error code，别一律当成权限问题。

写之前先读 Priority_Array（87）：1 至 7 全 Null 说明没有上层命令，写 8 立刻生效；被占就写更小数值或先 relinquish。

warmstart 用于让设备重载配置；coldstart 会清运行时状态，可能把刚写的点复位，题目里慎用。

判题经验：

- 写完必回读：Present_Value 与 Priority_Array 都读一遍，只看 SimpleACK 会漏掉「被更高优先级覆盖」。
- 有 pcap 就按 invokeID 对齐请求与回复，能直接读出题目的操作序列。
- 能读不能写：先怀疑 priority 被占或对象只读。
- 连 Error 都不回：查 invokeID 复用与 47808 是否被挡。
- 复现脚本按 Who-Is、Object_List、候选点、写优先级、回读、取结果的顺序串起来。
- 题面给的设备型号与固件版本常与 vendor id 对应，可用来确认打的是不是同一个栈。

## 攻击链与解题流程

### Step 1：定位协议面

**目的**：确认目标是不是 BACnet/IP，以及手上有 pcap 还是固件。
**命令**：`nmap -sU -p 47808 --script bacnet-info 192.168.1.0/24`
**失败分支**：47808 不通但固件里有 BACnet 字符串 → 走固件路线（Step 2）；首字节不是 `0x81` → 可能是 MS/TP 或 Modbus，换方向。

### Step 2：列设备

**目的**：拿到 device instance 与 vendor id，确定要打哪台。
**命令**：`bacwi`（广播 `81 0a 00 08 01 00 10 08` 到 255.255.255.255:47808）
**失败分支**：收不到 I-Am → 检查广播地址与多网卡绑定；仍无 → 按 instance 递增逐个单播试。

### Step 3：拉点表

**目的**：把 Object_List 与候选属性读出来，找开关与明文。
**命令**：`bacrp <dev> 8 76`（读 Device 对象的 Object_List），再对每个对象 `bacrp <inst> <type> 77` 读名字。
**失败分支**：返回未知属性 → 换 `bacrpm` 一次拉全；对象多导致分段时要按 SegmentACK 重组。

### Step 4：读写点定位校验

**目的**：确认哪个点控制校验，或直接给出 flag。
**命令**：`bacwp <dev> <type> <inst> 85 8 1`（写 1 到 Present_Value 的优先级 8）
**失败分支**：写成功但不生效 → 读 `87` 看 1 至 7 是否被占；返回写保护 → 改走 AtomicWriteFile 或换对象。

### Step 5：固化与复现

**目的**：让改动生效并把整条链复现出来。
**命令**：`tshark -r cap.pcap -Y "bacnet" -T fields -e frame.time_relative -e ip.src -e bacnet.service_choice -e bacnet.invoke_id`
**失败分支**：过滤为空 → 换 `-Y "udp.port==47808"`；字段名报错 → `tshark -G fields | grep -i bacnet` 查实际名字。

## 常见变体与绕过

- **MS/TP 串口段**：485 总线上的帧以 `55 ff` 开头，与 BACnet/IP 只差链路层；判据是串口日志或固件里的 mstp 收发函数。
- **BBMD 与 foreign device**：设备在另一网段，靠 BDT 与 FD 表转发；判据是 BVLC function 为 `0x04` 且带原始源地址。
- **厂商私有属性**：厂商自定义 property id 不在标准表里；判据是读标准属性正常、读某 id 返回厂商 error code。
- **只读对象加文件通道**：对象被标成只读，但 File 对象可写；判据是 WriteProperty 返回写保护而 AtomicWriteFile 返回 SimpleACK。
- **固件里点表被压缩**：点表以压缩 blob 存放，`strings` 无名字；判据是数据段熵高且存在 zlib 或 lz4 头部。
- **口令保护**：ReinitializeDevice 与写操作要求 password；判据是 Error 带 password 相关码，口令常在固件明文里。
- **分段回复**：对象多导致 ComplexACK 分段；判据是首字节 `0x38` 与 SegmentACK 往返。

## 工具与脚本模板

四空格缩进清单，按「先发现、再读、再写、最后验证」的顺序排：

    - `bacwi`：发 Who-Is 广播，参数指定网段与目标地址，用于一次列出全部设备。
    - `bacrp`：ReadProperty，参数是设备实例、对象 type、对象实例、属性号，读单点最快。
    - `bacwp`：WriteProperty，末两个参数是优先级与值，写开关用 `... 85 8 1`。
    - `bacrpm`：ReadPropertyMultiple，一次拉整个对象属性表，扫点表首选。
    - `nmap -sU -p 47808 --script bacnet-info <网段>`：一次列出设备名、vendor id、对象数量与固件版本。
    - Wireshark 与 tshark 的 bacnet 解析器：`-Y bacnet` 直接出服务名与 invokeID，没有现场流量就先解析 pcap。
    - 自写 Python 组包：拼 BVLC 长度、NPDU 头、APDU 头三段，改服务号不必装工具链。
    - `binwalk -e firmware.bin` 加 `unsquashfs -d out img`：定位并解开文件系统分区。
    - `strings -n 5` 配 `grep -i bacnet`：先在固件里找对象名、配置键与协议栈痕迹，成本最低。
    - `objdump -d` 或 Ghidra 搜 `bacnet_`、`apdu_`、`npdu_` 前缀符号：有符号时直接定位服务分发表。
    - `tshark -G fields | grep bacnet`：确认当前版本的字段名，避免脚本字段写错。

先发 Who-Is、再按 I-Am 逐台读 Object_List 的最小脚本：

```python
import socket
pkt = b"\x81\x0a\x00\x08\x01\x00\x10\x08"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.sendto(pkt, ("255.255.255.255", 47808))
s.settimeout(2)
while True:
    data, addr = s.recvfrom(1500)
    print(addr[0], data.hex())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `81 0a` 开头但长度字段对不上 | BVLC 长度包含自身 4 字节，与抓包给的长度混淆 | 用长度字段做切片边界，不要拿 payload 长度减偏移 |
| 读到的值全是乱码 | 把 4 字节 Real 当成整型或字符串 | 按 tag 首字节判类型，Real 用 `struct.unpack(">f")` |
| 写成功但设备行为没变 | 该层 priority 被更高优先级占用 | 读 Priority_Array（87），改更小数值或先 relinquish |
| 回复对不上请求 | invokeID 复用或没有按 invokeID 配对 | 每个请求单独分配 invokeID，按 invokeID 加服务号配对 |
| 分段回复被当成完整值 | ComplexACK 首字节 `0x38` 的 segmented 位没检查 | 判断 `& 0x08`，收到 SegmentACK 后再收下一片 |
| 固件里搜不到对象名 | 点表被压缩或编码成二进制 blob | 先 `binwalk -e` 解文件系统，再按 instance 递增特征定位 |

- 验证：Who-Is 必须收到至少一条 I-Am，且 device instance 与固件配置一致。
- 验证：读 Object_List 后对象数要与 Priority_Array 的 16 个槽位对得上。
- 验证：写 1 到 BV 的 Present_Value 后立刻回读，值应为 1 且对应槽位不再是 Null。
- 验证：AtomicWriteFile 之后用 AtomicReadFile 回读确认内容变化，再 warmstart。
- 验证：把整条链写成脚本跑第二遍，结论可复现才算完成。

## 进阶方向

- 逆 BBMD 的 BDT 与 FD 表布局与注册流程，看能否从别的网段注入转发报文。
- 把 object_functions 表与标准属性表做差集，自动挖出厂商私有属性与隐藏点。
- 对固件里的点表 blob 写解析器，自动还原 type、instance、名字与默认值，替代手工 strings。
- 研究 priority array 的实现细节（查表还是链表），找越权写 1 层或绕过优先级判断的路径。
- 用模糊测试打 APDU 解析（截断的 tag、超长列表、非法 type），固件栈的越界与整数溢出多在这层。
- 分析 DeviceCommunicationControl 与 ReinitializeDevice 的认证逻辑，看 password 是否可绕过。
- 做 BACnet 与 Modbus、OPC UA 的网关映射分析，找跨协议越权的点表映射缺陷。

## 参考来源

1. ASHRAE 135 BACnet 标准（Annex J 定义 BACnet/IP 的 BVLL 与 BVLC）
2. BACnet 协议实现一致性声明与工程指南（对象、属性与服务的语义）
3. bacnet-stack 开源协议栈源码（apdu、npdu、bacdcode 的编解码实现）
4. Wireshark BACnet dissector 文档（字段命名的权威对照）
5. BACnet 测试与互操作规范（含错误码与优先级行为的约定）
6. 楼宇自控系统集成实践手册（点表设计与网关映射）
