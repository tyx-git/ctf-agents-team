---
title: "CTF Reverse - 汽车 ECU 固件：CAN、UDS 与刷写包"
categories: ["reverse"]
topics:
  - "ECU 固件"
  - "CAN 报文"
  - "UDS 诊断"
  - "刷写与校验"
signals:
  - "固件 strings 出现 `UDS`、`ISO 14229`、`AUTOSAR`、`Dcm_`、`ProgrammingSession`"
  - "镜像头部有 `BOOT`/`APP` 分区标记，或 `0x5A 0xA5`、AURIX `0xB359` 一类魔数"
  - "CAN 抓包里 `0x7E0` 请求与 `0x7E8` 响应成对出现，DLC 8 且首字节是 ISO-TP PCI"
  - "`strings` 出现 `SecurityAccess`、`seed`、`key`，或反汇编里有 `0x27` 服务分发表"
  - "固件尾部或刷写包尾有 4 字节 CRC32 与一段高熵签名块，且头部长度字段小于文件实际大小"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 汽车 ECU 固件：CAN、UDS 与刷写包

> **适用版本**：ISO 14229-1:2020、ISO 15765-2:2016、CAN 2.0B 与 CAN FD（ISO 11898-1:2015）、AUTOSAR Classic 4.x、can-utils 2023.x、python-can 4.x、udsoncan 1.x
> **最后更新**：2026-12-10
> **覆盖**：从固件字符串与分区头识别车规 ECU，还原 UDS 会话与 SecurityAccess，拆解 hex/s19 刷写包，定位 bootloader 的 CRC 与签名校验点
> **参考**：ISO 14229-1、ISO 15765-2、AUTOSAR Classic 平台文档、can-utils、python-can/udsoncan、SRecord

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

**信号一：固件里躺着完整诊断栈**
`strings -n 6` 命中 `UDS`、`ISO 14229`、`AUTOSAR`、`Dcm_`、`Dem_`、`NvM_`、`Fls_`、`ProgrammingSession` 这类符号，基本可以直接判定为带 UDS 诊断栈的车规 ECU 镜像——AUTOSAR Classic 把诊断通信（Dcm）、事件（Dem）、非易失存储（NvM）、Flash 驱动（Fls）拆成固定模块，符号往往没被剥离。此时别从复位向量一路硬逆，先按符号找 Dcm 的 SID 分发表、`0x27` 的 key 函数和 `0x34/0x36` 的下载入口。

**信号二：镜像头部有分区标记**
头部出现 `BOOT`/`APP` 字样、`0x5A 0xA5` 一类魔数，或 AURIX 的 BMHD（`STAD`、`BMI`、`BMHDID=0xB359`，后四字是前四字的按位取反），说明是 boot + app 双区镜像。先按头部长度字段切区，再定每区基址：Cortex-M 的 app 首字是初始 SP（必须落在 RAM 区间）、第二字是 Reset_Handler；TriCore 首字常是一条跳转指令。

**信号三：CAN 日志里 0x7E0 与 0x7E8 成对**
`candump` 行里 `7E0` 只有请求、`7E8` 只有响应，DLC 为 8 且首字节高 4 位是 `0/1/2/3`（ISO-TP 的 SF/FF/CF/FC），就是一条标准 UDS 会话。把两个 ID 各自按时间重组成 APDU、再按 SID 分桶，就能画出“进会话→解锁→擦除→下载→校验→复位”的完整时序。

**信号四：包尾带 CRC 与签名块**
文件是 `.hex`/`.s19` 文本或裸 `.bin`，尾部多出一段定长高熵数据加 4 字节 CRC，且头部长度字段小于文件实际大小，说明是“负载 + 摘要 + 签名”的刷写包。先量出各段偏移（魔数、版本、部件号、长度、负载、CRC、签名），再判断校验覆盖范围——CTF 的绕过点几乎总落在覆盖范围之外的那几个字节。

五分钟 triage（只读动作，先看清再动手）：

    file ecu.bin; binwalk ecu.bin | head -20
    strings -n 6 -t x ecu.bin | grep -iE 'uds|14229|autosar|dcm_|fls_|boot|seed|programming' | head -40
    xxd -l 0x120 ecu.bin
    head -2 flash.hex; tail -3 flash.hex
    grep -oE '7E[0-9A-F]' can.log | sort | uniq -c | sort -rn | head

## 核心知识点

### 1. 车载总线：CAN 2.0A/B、寻址与 CAN FD

CAN 是广播总线，ID 既是仲裁优先级也是“话题名”，节点之间没有源地址语义。标准帧（2.0A）用 11 位 ID，扩展帧（2.0B）是 11 位基址加 18 位扩展共 29 位；仲裁靠显性 0 压过隐性 1，ID 数值越小越先发。

```
SOF | ID(11) | RTR | IDE | r0 | DLC(4) | Data(0-8) | CRC(15) | ACK | EOF(7)
扩展帧：ID-A(11) | SRR | IDE=1 | ID-B(18) | RTR | r1 | r0 | DLC(4) | Data | ...
```

- 诊断寻址：`0x7DF` 是功能广播（所有 ECU 都应答），`0x7E0`–`0x7E7` 是 1–8 号 ECU 的物理请求，响应固定为请求 ID + 8（`0x7E8`–`0x7EF`）；29 位版本是 `0x18DB33F1` 与 `0x18DA<DA>F1`。
- 位填充：连续 5 个相同电平后插入 1 位反相电平，覆盖 SOF 到 CRC 场；手工解析原始波形前必须先剥掉。
- CAN FD：数据段 64 字节，DLC 9–15 映射为 12/16/20/24/32/48/64，新增 FDF/BRS/ESI 三个位，CRC 改为 17/21 位并取消 RTR；不支持 FD 的抓包工具会直接丢帧。
- 逆向意义：FD 下单帧 ISO-TP 最多可带 62 字节（SF 用转义序列），整条 UDS 响应能塞进一帧；经典 CAN 只有 7 字节，必然多帧。

### 2. UDS 服务：会话、安全访问与下载

请求是 `SID + 参数`，正响应 SID |= 0x40，负响应固定 `7F <SID> <NRC>`；所有服务都受会话状态与安全等级约束，顺序错了只会拿到 NRC。

| SID | 服务 | 要点 |
|---|---|---|
| `0x10` | DiagnosticSessionControl | 01 默认 / 02 编程 / 03 扩展；P2 50 ms、P2* 5000 ms |
| `0x22` | ReadDataByIdentifier | DID 两字节，F190=VIN、F195=软件版本 |
| `0x23` | ReadMemoryByAddress | ALFID 高半字节=长度字节数、低半字节=地址字节数 |
| `0x27` | SecurityAccess | 奇数子功能取种子，偶数发 key；种子全 0 表示已解锁 |
| `0x2E` | WriteDataByIdentifier | DID + 数据，常被用来改配置关掉某项校验 |
| `0x31` | RoutineControl | 01 启动 / 02 停止 / 03 查结果；FF00 擦除、FF01 校验常见 |
| `0x34` | RequestDownload | 先声明地址与长度，正响应给单块上限 |
| `0x36` | TransferData | BSC 从 01 递增、FF 后回 00，错序给 NRC 73 |
| `0x37` | RequestTransferExit | 结束后才轮到校验例程 |
| `0x85` | ControlDTCSetting | 01 开 / 02 关，刷写前静默动作 |

- `7F .. 78` 是挂起不是失败，要等最终响应；`35` key 错、`36` 尝试次数超限、`37` 延时未到、`33` 拒绝访问、`24` 顺序错、`22` 条件不满足。
- `0x10 02` 才能发 `0x34`，`0x10 03` 只够做大部分读写；会话与安全等级是两道独立闸门，别只过一道。

### 3. ECU 固件结构：boot/app 双区与重定位

车规 ECU 通常把 Flash 切成 bootloader 与 application：OTA 只擦 app，boot 常驻并负责擦写、校验与跳转，有的方案再留一份 boot 备份或标定区。判据是擦写驱动与 `10 02`、`31 01 FF 00` 的处理只出现在 boot 里，app 中几乎看不到 flash 控制器寄存器访问。

```
0x0800_0000  ┌───────────────┐
             │  Bootloader   │  擦写驱动 / UDS 服务 / 签名校验 / 跳转
0x0800_8000  ├───────────────┤
             │  App Header   │  magic, len, ver, entry, crc32, sig
0x0800_8100  ├───────────────┤
             │  App Image    │  向量表 + 业务代码 + 标定参数
             └───────────────┘
```

- Cortex-M 的 app 链接到偏移地址后必须重定位向量表（写 `SCB->VTOR`），否则中断会跳回 boot 的向量；app 首字与第二字能反推基址。
- TriCore（AURIX）的中断向量基址由 `BIV` 决定，启动地址来自 BMHD 的 `STAD`；BMHD 8 个字是 `STAD/BMI/BMHDID(0xB359)/CRC` 加各自的按位取反，改启动地址要连反码和 CRC 一起改。
- RH850 复位向量固定在 `0x00000000`，向量表可由基址寄存器重定位（型号差异大，按手册核对）。
- NOR Flash 只能 1→0，写前必须擦；擦除粒度常见几 KB 到几十 KB、编程页 256 B 左右，所以 `0x34` 的长度往往按扇区对齐。
- AUTOSAR 的调用链是 Dcm（解析 UDS）→ 应用 callback → Fls（擦写）→ 控制器；签名与解密走 Csm，标定与 DTC 走 NvM/Fee。

### 4. 刷写包：hex/s19/bin 与签名链

刷写包本质是“若干段（地址, 数据）+ 元数据 + 校验”。Intel HEX 每条记录是 `:LLAAAATT<data>CC`：TT 取 00 数据 / 01 结束 / 02 扩展段地址 / 04 扩展线性地址 / 05 启动地址，CC 是记录内所有字节和的二补数；S-record 是 `S1/S2/S3`（地址 2/3/4 字节）+ 数据 + 反码校验，`S7/S8/S9` 收尾给入口地址。厂商一般再套一层头：magic(4) / 格式版本(2) / 部件号(ASCII 16) / 负载长度(4) / 加载地址(4) / CRC32(4) / 签名长度(2) / 签名(N)。

```
10 02 / 85 02 / 28 03 01   进编程会话、关 DTC、关通信
27 01 / 27 02              取种子 / 发 key
31 01 FF 00                擦除目标扇区
34 00 44 ...               声明地址与长度
36 01 .. 36 N              逐块传输，BSC 递增
37                         退出传输
31 01 FF 01                校验（CRC / 签名）
11 01                      复位生效
```

- `0x34` 的 dataFormatIdentifier 高半字节是压缩、低半字节是加密（0x00 即不压不加密）；正响应的 maxBlockLength 是**含 SID 与 BSC** 的整条请求上限，按它切块。
- `0x37` 只是结束传输，真正的校验在随后的 `0x31` 例程里，失败常见 `7F 31 72`（generalProgrammingFailure）。
- 签名多为 RSA-2048/3072 PKCS#1 v1.5 或 ECDSA P-256 配 SHA-256，覆盖“头 + 负载”的拼接；判据是改负载仍过签名说明只覆盖负载，改一个字节就整体拒绝说明 CRC 与签名串联。

### 5. 逆向手段：can-utils、python-can 与反编译器

- can-utils：`candump` 抓、`cansend` 构造单帧、`canplayer` 回放、`cansniffer` 只看变化字节、`isotpsend/isotprecv` 直接收发 ISO-TP；没硬件时用 `vcan` 建虚拟总线，行为等价。
- python-can + can-isotp + udsoncan：把会话、解锁、下载封成脚本，能批量枚举 DID 与 `0x23` 地址；udsoncan 的方法名随版本有出入，以 `dir(cli)` 为准。
- SavvyCAN：载入 blf/asc，按 ID 过滤、画时序、找周期帧与计数器，适合先把日志看懂再写解析器。
- Ghidra：Import 时选 Raw Binary，Language 选 TriCore（TC1.6/1.8）或 ARM Cortex-M，Base Address 填 `STAD` 或向量表地址；从 SID 常量表交叉引用能快速落到 Dcm 分发表。
- IDA Pro：`procs` 目录下带 tricore 模块；对 bootloader 先找 `0x27`/`0x34` 的 switch 表，再顺 callback 找 key 算法与长度校验。
- 包处理：`srec_cat` 转 hex/s19/bin 并拼段，`reveng` 用多条样本反推 CRC 参数，`crcmod` 在脚本里复现同一条 CRC。
- 符号优先：`strings -t x` 拿到 `Dcm_`/`Fls_` 符号的地址后，在反汇编里对这些地址做交叉引用，比顺着调用图盲找快一个量级。

### 6. 常见题型

- seed/key 还原：给固件与一段 (seed, key) 记录，在 Dcm callback 附近找常量表或移位异或，用记录逐条回验。
- UDS 越界读：`0x23` 的地址/长度不校验，或 `0x31` 例程参数被当指针，直接读任意 flash 拿 flag。
- 签名校验绕过：长度字段不含签名、CRC 只覆盖负载、版本号不校验可回滚、校验放在跳转前（改跳转即可）。
- 刷写包重打包：改完负载要同步长度、CRC 与签名覆盖区，常见坑是忘了头部还有一个总长字段。
- CAN 报文分片：flag 藏在周期帧的保留字节、计数器高位或多帧拼接里，需按 ID 排序后去掉填充再拼。
- 会话状态机绕过：直接发 `0x36` 会吃 `7F 36 24`，伪造 BSC 顺序会吃 `73`，这两类报错本身就是路线提示。

## 攻击链与解题流程

### Step 1：切分区、定基址
**目的**：确认是 boot/app 双区还是单镜像，拿到每个区的加载地址与入口。
**命令**：`xxd -l 0x120 ecu.bin` 看魔数与向量表，`strings -t x ecu.bin | grep -iE 'boot|app|ver'` 找分区串，`srec_info flash.hex` 看地址区间。
**失败分支**：全熵镜像先找解压/解密 stub 或 OTA 包头；魔数不认识时用“首字落 RAM、次字指 Flash”的向量表特征反推基址。

### Step 2：还原 UDS 会话
**目的**：从日志重建 request/response APDU，弄清解锁前后各做了哪些服务。
**命令**：`candump` 日志按 ID 分桶后做 ISO-TP 重组，打印每条 APDU 的 SID；在线环境用 `udsoncan` 按同一顺序复放。
**失败分支**：只有单向流量时用 `canplayer` 回放到 vcan 并自己扮 ECU；ID 不是 `0x7E0/0x7E8` 就去找 29 位 `0x18DAxxxx` 或 DoIP 的 13400 端口。

### Step 3：还原 SecurityAccess
**目的**：拿到 seed→key 的算法，或直接复用记录里的 (seed, key) 对硬编码。
**命令**：Ghidra 搜 `0x27` 分发表与 `67 01` 响应模板，围绕 callback 找异或常量、256 字节表、CRC 或移位链，再用记录批量验证。
**失败分支**：算法走 HSM 且密钥不可导出时放弃硬算，改走重放、固件 patch 或未做校验的 DID。

### Step 4：重打包刷写件
**目的**：拆出负载、修正 CRC/长度/签名，产出 boot 能接受的包。
**命令**：`srec_cat` 转 bin → 改字节 → `crcmod` 重算 → 回填长度；签名不过时先确认覆盖范围而不是换算法。
**失败分支**：RSA/ECDSA 私钥拿不到就改 boot 的校验分支（要求能烧 boot），或找签名未覆盖的字段做文章。

### Step 5：验证结论
**目的**：证明 patch 后的镜像在逻辑上自洽且能过校验。
**命令**：反汇编里确认分支已改、CRC 自洽；有 vcan 就 `canplayer` 回放对比响应差异，有仿真就单步到校验返回处看返回值。
**失败分支**：既无硬件也无仿真时，至少给出校验函数“输入→输出”的静态推导，别只写“应该能过”。

## 常见变体与绕过

- **只给 bootloader**：app 缺失时 flag 常在 boot 的校验例程或调试串里，按 SID 表逆比按业务逻辑逆更快。
- **AUTOSAR 表驱动**：Dcm 用配置表把 SID 映射到函数指针，先找表再找实现，别在 main 里绕。
- **CAN FD 刷写**：单帧可到 64 字节，ISO-TP 的 SF 用转义序列扩到 62 字节，解析要按 DLC 映射算真实长度。
- **DoIP**：UDS over TCP，默认 13400，诊断消息 payload type 为 `0x8001`，前面还有 8 字节协议头。
- **签名只覆盖负载**：改头部版本号/部件号不破坏签名，这是最常见的回滚与降级入口。
- **CRC 多项式未知**：`reveng -w 32 -s` 喂 3–5 条样本反推 poly/init/refin/xorout。
- **SecOC**：AUTOSAR 的 MAC 加新鲜度值，重放旧帧无效，必须拿密钥或关掉校验。
- **计数器加校验和**：周期帧伪造要同时预测 counter 与末字节校验，两帧就能验证假设。

## 工具与脚本模板

虚拟总线加 can-utils（没有硬件也能把一整条 UDS 流程跑通）：

    sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
    candump -l vcan0 &                         # 落盘成 candump-<时间戳>.log
    candump -ta can0 > can.log                 # 带绝对时间戳、按行落文本
    isotpdump -s 7E0 -d 7E8 can0               # 直接看 ISO-TP 重组后的 APDU
    cansend vcan0 7E0#0210030000000000         # 10 03 进扩展会话
    cansend vcan0 7E0#0227010000000000         # 27 01 取种子
    cansend vcan0 7E0#042702DEADBEEF00         # 27 02 发 key
    cansend vcan0 7E0#0322F19000000000         # 22 F1 90 读 VIN
    canplayer -I candump-2026.log vcan0=vcan0  # 原样回放整段会话

python-can + udsoncan 骨架（把会话、解锁、下载脚本化）：

    import can, isotp
    from udsoncan.connections import PythonIsoTpConnection
    from udsoncan.client import Client
    import udsoncan.configs as cfg

    tp = isotp.socket()
    tp.bind("vcan0", isotp.Address(isotp.AddressingMode.Normal_11bits, rxid=0x7E8, txid=0x7E0))
    with Client(PythonIsoTpConnection(tp), config=dict(cfg.default_client_config)) as cli:
        cli.change_session(0x02)                            # 10 02
        seed = cli.request_seed(0x01).service_data.seed     # 27 01
        cli.send_key(0x01, my_key(seed))                    # 27 02
        cli.request_download(memory_location=0x08008000, memory_size=len(img))

udsoncan 的方法名随版本略有出入，以 `dir(cli)` 为准；离线时把日志灌进 vcan0 再跑同一套脚本。

SavvyCAN：Load Files 读 blf/asc，Filter 按 ID 过滤，Graph 看周期与计数器；无硬件时先用 canplayer 灌 vcan0，再用 SocketCAN 实时观察。

Ghidra / IDA：Raw Binary 导入，Language 选 TriCore（TC1.6/1.8）或 Cortex-M，Base 填 `STAD` 或向量表地址；IDA 用 `procs` 下的 tricore 模块，先从 SID 常量表交叉引用落到分发表。

包工具（下面两个块可直接依次执行）：

    srec_cat flash.s19 -o flash.bin -binary      # s19/hex → bin
    srec_cat flash.hex -o out.s19 -Motorola      # 互转
    srec_info flash.hex                          # 地址范围、记录数
    reveng -w 32 -s 11111111 22222222 33333333   # 每条样本末尾自带 CRC

    import crcmod
    crc32 = crcmod.mkCrcFun(0x104C11DB7, initCrc=0xFFFFFFFF, rev=True, xorOut=0xFFFFFFFF)
    print(hex(crc32(open("app.bin", "rb").read())))

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 反汇编出来全是垃圾指令 | 基址或端序猜错 | 先用向量表双字（SP 落 RAM、入口落 Flash）验证基址，再重建工程 |
| Ghidra 在 TriCore 上从第 0 字节就错位 | 首字是跳转或 BMHD，不是函数入口 | 从 `STAD` 指向的地址建函数，头部单独按数据结构解析 |
| 发 `0x34` 回 `7F 34 22` | 没进编程会话或没解锁 | 先 `10 02` 再过 `0x27`，确认 `0x10` 正响应里给出的 P2 时间 |
| `0x36` 回 `7F 36 73` | BSC 与期望值不符 | 从 01 起严格递增、0xFF 后回 00，重传也要沿用原序号 |
| 改完 CRC 仍被拒绝 | 签名覆盖了头部或长度字段 | 用公钥验证范围反推覆盖区间，只改区间外的字节 |
| CRC32 总差一个固定值 | 初值、反射或末尾异或不同 | 用 `reveng` 反推，或用 `crcmod` 枚举 init/refin/xorout |

验证假设的两条硬标准：改一处字节后 CRC 必须自洽，且反汇编里对应分支的条件码确实翻转；只凭“跑起来没报错”不算验证。

## 进阶方向

- SecOC 与 ISO/SAE 21434 的密钥生命周期，以及 AUTOSAR Csm 的验签流程。
- ISO 14229-1:2020 新增的 `0x29` Authentication，正在逐步替代 `0x27`。
- OTA 差分升级（bsdiff 类算法）与 A/B 分区的回滚保护。
- AURIX HSM、S32K HSE 的安全启动链与调试口锁定。
- 从 ODX/PDX 诊断描述生成服务表，批量枚举 DID 与例程参数。
- DoIP/SOME/IP 车载以太网，以及用 unicorn 模拟 bootloader 跑校验例程。

## 参考来源

- [Unified Diagnostic Services（ISO 14229 服务与 NRC 概览）](https://en.wikipedia.org/wiki/Unified_Diagnostic_Services) — 访问于 2026-12-10
- [ISO 15765-2（ISO-TP 分帧与流控）](https://en.wikipedia.org/wiki/ISO_15765-2) — 访问于 2026-12-10
- [linux-can/can-utils（candump/cansend/canplayer 源码与用法）](https://github.com/linux-can/can-utils) — 访问于 2026-12-10
- [python-can 文档](https://python-can.readthedocs.io/en/stable/) — 访问于 2026-12-10
- [python-udsoncan 文档与示例](https://udsoncan.readthedocs.io/en/latest/) — 访问于 2026-12-10
- [SRecord 工具集（srec_cat/srec_info）](http://srecord.sourceforge.net/) — 访问于 2026-12-10
