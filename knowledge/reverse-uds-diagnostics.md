---
title: "CTF Reverse - 汽车 UDS 诊断协议逆向"
categories: ["reverse"]
topics:
  - "ISO-TP（ISO 15765-2）分帧与 CAN/CAN FD 传输"
  - "UDS 服务集、会话切换与负响应码语义"
  - "0x27 安全访问的种子密钥算法定位"
  - "0x22/0x2E/0x31 读写与例程调用"
  - "0x34/0x36/0x37 刷写流程与 DoIP 承载"
signals:
  - "CAN 报文 ID 成对出现 0x7E0/0x7E8 或 0x18DAF1xx"
  - "数据首字节为 0x02/0x10/0x21/0x30 等 ISO-TP PCI 高半字节"
  - "出现 7F 22 31、7F 27 35、7F 27 36 等负响应序列"
  - "抓包中出现 22 F1 90（读 VIN）或 27 01/27 02 交替"
  - "candump 日志行形如 (1699999999.123456) can0 7E0#0322F190"
  - "固件字符串含 SecurityAccess、seed、KeyGen 或 NRC 表"
  - "网络流量出现 TCP/UDP 13400 且载荷带 02 FD 80 01"
load_when: "题目给出 CAN 抓包、ECU 固件或诊断仪日志，需要判断 UDS 服务、ISO-TP 重组与 0x27 种子密钥算法时加载本文"
---

# CTF Reverse - 汽车 UDS 诊断协议逆向

> **适用版本**：ISO 14229-1（UDS，2013/2020 版服务集）、ISO 15765-2（ISO-TP，经典 CAN 与 CAN FD）、ISO 13400（DoIP）；常见实现为 Vector/ETAS 协议栈与开源 udsoncan，CAN FD 下的 SF 扩展编码自 2016 版起
> **最后更新**：2026-12-13
> **覆盖**：ISO-TP 四种帧型、UDS 服务与 NRC、会话与安全访问、DID/例程读写、刷写序列与 DoIP 承载
> **参考**：ISO 14229-1、ISO 15765-2、ISO 13400-2、python-can、udsoncan、can-utils、caring caribou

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

- 抓包里出现成对的 0x7E0（请求）与 0x7E8（响应）：标准 11 位物理寻址的诊断通道，Tester 发 0x7E0，ECU 回 0x7E8。
- 出现 0x18DAF1xx / 0x18DAxxF1 一类的 29 位 ID：29 位寻址，格式为 `18 DA <目标> <源>` 或反序，需先确认实现方向。
- 报文首字节高半字节为 0 且低半字节 1–7：ISO-TP 单帧（SF），低半字节就是 UDS 载荷长度。
- 首字节为 0x1X：ISO-TP 首帧（FF），`((b0 & 0x0F) << 8) | b1` 是总长度，后 6 字节是前段数据。
- 首字节为 0x2X：连续帧（CF），低半字节是序号，从 1 开始、0xF 之后回 0，序号跳变即丢帧。
- 首字节为 0x3X：流控帧（FC），低半字节 0 继续发、1 等待、2 缓冲溢出。
- 响应数据以 `7F <SID> <NRC>` 开头：这是负响应，NRC 0x33 是安全访问被拒、0x35 是密钥错、0x36 是尝试次数超限、0x78 是响应挂起。
- 出现 `27 01` 后回 `67 01 <seed>`，再发 `27 02 <key>`：安全访问握手，key 是本题要还原的核心。
- 出现 `22 F1 90` 回 `62 F1 90` 加 17 字节 ASCII：读 VIN，说明 0x22 可用且 DID 为两字节大端。
- 出现 `10 03` 回 `50 03 00 32 01 F4`：进入扩展会话，响应附带 P2=50ms、P2\*=5000ms。
- 固件里能看到 `0x27`、`0x22`、`0x2E` 的分发表：UDS 服务处理函数表，表项顺序通常与 SID 对应。
- pcap 的 TCP 13400 端口出现 `02 FD 00 04`（版本+反码+RoutingActivation）：DoIP 封装，UDS 在 payload 里。
- candump 日志的时间戳间隔固定 2 秒且载荷 `3E 80`：TesterPresent 保活，说明会话需要维持。

看到上述信号后的决策：

- 看到 0x7E0/0x7E8 对：先按 ISO-TP 重组完整 UDS 消息，再谈服务语义，不要逐帧读。
- 看到 `7F xx 78`：不是失败，继续等最多 P2\*（5000ms），期间不要重发。
- 看到 `27 01`：立刻记录 seed/key 对，至少三组，再判断算法是线性、查表还是密码学。
- 看到 `10 03` 后才能发 `2E`/`31`：默认会话下这两类服务通常回 NRC 0x7F。
- 看到刷写 ID（0x34/0x36/0x37）：先确认是否要进编程会话并做安全访问，缺一步就 NRC 0x33。
- 看到 29 位 ID：先确认地址方向与目标地址，否则请求永远无响应。
- 看到 DoIP：先解 8 字节头拿 payload type 与长度，再按源/目标地址拆 UDS。

按序补测清单（命中即止）：

1. `candump -L can0` 或 `tshark -r x.pcap -Y "can"` 导出全部帧，标注 ID 与时间。
2. 按 ISO-TP 重组，检查是否存在 FF/CF 丢帧（序号不连续）。
3. 用 `0x10 03` 切扩展会话，观察响应中的 P2/P2\* 与是否被拒。
4. 在会话内遍历 DID：`22 F1 90`、`22 F1 87`、`22 F1 8C`，再扫 0xF180–0xF19F。
5. 若遇 0x27，发 `27 01` 取 seed，记录返回长度与是否首字节为 0（0 表示已解锁）。
6. 若给固件，搜 `0x27` 处理函数的 switch 表与紧随其后的异或/AES 常量。
7. 若给 DoIP，先用 `02 FD 00 04` 做 RoutingActivation，再发诊断报文。

## 核心知识点

### ISO-TP 分帧与重组

- 经典 CAN 单帧最多 7 字节 UDS 数据（PCI 占 1 字节）；CAN FD 单帧用转义格式：首字节 0x00，第二字节才是长度，可到 62 字节。
- 首帧格式：`1L LL`，12 位长度字段最大 4095；超过 4095 字节的传输在 ISO 15765-2:2016 里用 FF_DL 的转义值 0x1000 加 4 字节扩展长度。
- 连续帧：`2N`，N 为 1–15 循环序号；发送方在收到 FC 前不得发 CF，接收方按序号检测丢帧并中止。
- 流控帧：`3F BS ST`，F=0 继续（CTS）、1 等待（WAIT）、2 溢出（OVFLW）；BS=0 表示不再发 FC，STmin 0x00–0x7F 为毫秒、0xF1–0xF9 为 100–900 微秒。
- 填充字节常见 0xCC、0xAA、0x00，取决于 ECU 配置；重组时要按长度字段截断，不能把填充当数据。
- 功能寻址 0x7DF 会广播给所有 ECU，响应仍走各自物理 ID；刷写与安全访问必须用物理寻址，否则多 ECU 同时回 seed 会互相踩。
- 经典 CAN 的 SF 长度字段不能为 0；CAN FD 的 SF 用 0x00 转义后长度字节可为 0（空载荷）。
- 一次诊断请求的总时长受 P2（默认 50ms）与 P2\*（默认 5000ms）约束，超过 P2 未回必须由 ECU 发 NRC 0x78 续命。
- 重组实现要处理「FF 与 CF 之间插入其它 ID 的帧」：按 CAN ID 分桶，不能全局按时间线性拼接。

```python
# 依赖：仅标准库。把 candump 行重组成 UDS 消息
import re, sys

BUF, OUT = {}, []
for line in open(sys.argv[1], encoding="utf-8", errors="ignore"):
    m = re.search(r"can\d\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]+)", line)
    if not m:
        continue
    cid, data = m.group(1).upper(), bytes.fromhex(m.group(2))
    pci = data[0] >> 4
    if pci == 0:
        n = data[0] & 0xF or data[1]
        OUT.append((cid, data[1:1 + n] if data[0] else data[2:2 + data[1]]))
    elif pci == 1:
        total = ((data[0] & 0xF) << 8) | data[1]
        BUF[cid] = [total, bytearray(data[2:8])]
    elif pci == 2 and cid in BUF:
        BUF[cid][1] += data[1:8]
        if len(BUF[cid][1]) >= BUF[cid][0]:
            OUT.append((cid, bytes(BUF[cid][1][:BUF[cid][0]])))
            del BUF[cid]
for cid, msg in OUT:
    print(cid, msg.hex(" ").upper())
```

### UDS 服务集与负响应

- 会话控制 0x10：子功能 01 默认、02 编程、03 扩展、04 安全系统；正响应 `50 <sub> <P2 hi> <P2 lo> <P2* hi> <P2* lo>`，P2 单位 ms、P2\* 单位 10ms。
- 安全访问 0x27：奇数子功能请求 seed（01/03/05…），偶数子功能送 key（02/04/06…），层级必须严格配对。
- 读数据 0x22：两字节 DID 大端，正响应 `62 <DID> <data>`；DID 0xF190 是 VIN，0xF187 是零件号，0xF18C 是 ECU 序列号。
- 写数据 0x2E：`2E <DID> <data>`，正响应 `6E <DID>`；扩展会话下才可用，写入前常要求安全访问已解锁。
- 例程控制 0x31：`31 <01 启动|02 停止|03 请求结果> <RID hi> <RID lo> <可选参数>`，正响应 `71 <sub> <RID> <status> <结果>`。
- 读内存 0x23：`23 <ALFID> <address> <size>`，ALFID 高半字节是 size 字节数、低半字节是 address 字节数，可直接 dump flag 所在 RAM。
- 刷写三件套 0x34/0x36/0x37：`34 <dataFormat> <ALFID> <addr> <size>` 请求下载，响应给 maxNumberOfBlockLength；`36 <BSC> <data>` 传块；`37` 结束。
- 0x36 的块序号 BSC 从 1 开始，到 0xFF 后回 0x00；序号错 ECU 回 NRC 0x24（requestSequenceError）。
- 其它常用：0x11 ECUReset（01 硬复位、02 点火复位、03 软复位）、0x14 清 DTC（3 字节组号，0xFFFFFF 全清）、0x19 读 DTC、0x28 通信控制、0x3E TesterPresent、0x85 DTC 设置开关。
- NRC 表要背：0x10 通用拒绝、0x11 服务不支持、0x12 子功能不支持、0x13 长度错、0x22 条件不满足、0x24 序号错、0x31 参数越界、0x33 安全拒绝、0x35 密钥无效、0x36 次数超限、0x37 延时未到、0x78 响应挂起。
- 抑制正响应位：子功能字节最高位 0x80（suppressPosRspMsgIndicationBit），`3E 80` 表示保活且不要回正响应，抓包里看不到 7E 是正常的。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只读诊断 | 抓到 `22 F1 90` 且响应完整 | 直接按 DID 表提取字符串，注意去填充 |
| 需要写 | 题目要求改标定值 | 先 `10 03` 再 `27` 解锁，最后 `2E` |
| 需要执行 | 出现 `31 01` 例程 | 记录 RID 与参数，判断是否为自检/擦除 |
| 固件题 | 有 `.bin`/`.hex` 且含 `27` 分发表 | 先定位 key 算法，再写 tester 复现 |

### 0x27 种子密钥算法定位

- 先确认层级：`27 01` 返回 seed 长度常见 4/8/16 字节；seed 全 0 表示已解锁或该层级无需 key。
- 线性算法最常见：`key = seed ^ C`、`key = (seed * A + B) mod 2^32`、按字节查表、半字节交换、位反转。
- 判定线性：取三组 (s1,k1)、(s2,k2)、(s3,k3)，检验 `k1^k2^k3 == f(s1^s2^s3)`；成立则算法是 GF(2) 仿射，可用高斯消元直接解。
- 密码学实现：AES-128-ECB 加密 seed、CMAC(seed)、或 HMAC-SHA256 截断；固件里会同时出现 S-box 常量与密钥表。
- 固件定位手法：从 UDS 分发表找 0x27 处理函数，再跟到 `seed = rand()` 与 `key = compute(seed)` 两处；`compute` 的入参就是 seed。
- 另一个入口是刷写工具（Tester）二进制：搜 `27 02` 报文模板与紧邻的 key 计算函数，往往比 ECU 固件更好逆。
- 尝试次数与延时：NRC 0x36 后必须等 delayTimer（常见 10s）或断电，暴力枚举会把自己锁死。
- 某些实现用「固定 key」：seed 随机但 key 是常量，抓一组就能过；先试 `key = 0x00000000` 与全 F。
- 若 seed 每次相同，说明 ECU 未正确实现随机源，直接复用一个 key 即可多次解锁。

```python
# 依赖：仅标准库。先用三组实测 seed/key 验证常见线性形式
pairs = [(0x12345678, 0x9ABCDEF0), (0x0BADF00D, 0x13579BDF), (0xDEADBEEF, 0x0BADCAFE)]
MASK = 0xFFFFFFFF
forms = {
    "key = seed": lambda s: s & MASK,
    "key = seed ^ 0x5A5A5A5A": lambda s: (s ^ 0x5A5A5A5A) & MASK,
    "key = ~seed": lambda s: (~s) & MASK,
    "key = seed * 0x41C64E6D + 0x3039": lambda s: (s * 0x41C64E6D + 0x3039) & MASK,
    "key = rol(seed,3) ^ 0xDEADBEEF": lambda s: (((s << 3) | (s >> 29)) & MASK) ^ 0xDEADBEEF,
}
for name, f in forms.items():
    if all(f(s) == k for s, k in pairs):
        print("HIT", name)
# 仿射判定：f(s1)^f(s2)^f(s3) == f(s1^s2^s3) 时，算法是 GF(2) 仿射，可直接解线性方程组
```

### DID、例程与刷写序列

- DID 空间有标准段与厂商段：0xF180–0xF19F 是识别信息，0xF1A0 起是厂商自定义，扫描时按 2 字节步进太慢，优先试常见值。
- 读 VIN 的响应固定 17 字节 ASCII，末尾可能补 0x00；题目常把 flag 塞进自定义 DID 而不是 VIN。
- 0x31 的 RID 常与 0x34 刷写配套：先 `31 01 FF00` 擦除，再 `34`/`36`/`37`，最后 `31 01 FF01` 校验。
- 0x34 的 ALFID 编码：高半字节 = memorySize 字节数，低半字节 = memoryAddress 字节数；例如 `44` 表示地址 4 字节、大小 4 字节。
- 0x34 正响应 `74 <lengthFormatIdentifier> <maxNumberOfBlockLength>`，后者含 0x36 报文头，实际每块数据要减去 2 字节。
- 编程会话（0x10 02）会停掉正常通信，刷写前要 `28 03 03` 关闭收发、`85 02` 关 DTC 记录，否则刷写中途被打断。
- 刷写完成后 `11 01` 复位，ECU 从新镜像启动；CTF 里这一步可能触发校验失败变砖，先在模拟器上验证。
- DoIP 承载时，UDS 前有 8 字节头：版本 0x02、反码 0xFD、payload type 2 字节、payload length 4 字节；诊断报文 type 是 0x8001。

### 固件侧的密钥算法还原

- 先找 UDS 分发：`switch (sid)` 或函数指针表，0x27 项指向 `SecurityAccess_Handle`；表地址常以 `.rodata` 中的函数指针数组出现。
- 处理函数内部：先比较子功能奇偶，再调 `GetSeed()` / `VerifyKey()`；`VerifyKey` 里就是算法本体。
- 观测量：seed 的生成用 `rand()`/`HAL_GetTick()`/ADC 噪声；key 的校验常是 `memcmp(computed, received, 4)`，断点打在这里能直接 dump 期望值。
- 常数特征：32 位魔数（如 0x41C64E6D、0x5A5A5A5A）、256 字节 S-box、16 字节 AES 密钥，都是算法指纹。
- 如果固件被裁剪到只剩 bootloader，算法可能在 bootloader 里；按中断向量表基址与链接脚本确认映射，别按应用区偏移找。
- 反编译时注意大小端与对齐：Cortex-M 是小端，但 CAN 载荷按字节序发送，key 的字节序常与内存顺序相反。
- 校验失败分支通常只置 NRC 0x35，不打日志；用 `0x27 02` 反复试并观察响应时间差，可判断是否走了 AES 路径。
- 函数被内联优化掉时，按 `VerifyKey` 里 `memcmp` 的第二个参数回溯期望值缓冲区；该缓冲区长度等于 seed 长度，是定位算法输出的锚点。

## 攻击链与解题流程

五步按依赖串行：没有正确重组就没有会话，没有会话就拿不到 seed，没有 key 就写不进数据。

### Step 1 判定传输层与寻址

**目的**：确认是经典 CAN 还是 CAN FD、11 位还是 29 位、请求/响应 ID 各是什么。

**命令**：

```bash
candump -L can0 > dump.log
tshark -r uds.pcap -Y "can" -T fields -e can.id -e can.data
python3 reassemble.py dump.log | head -50   # 用「核心知识点」里的 ISO-TP 重组脚本
```

**失败分支**：看不到任何帧时先确认比特率与接口（`ip link set can0 up type can bitrate 500000`）；29 位 ID 无响应时改发 `18DA<目标><源>` 并核对方向；CAN FD 帧被 `candump` 截断时加 `-d` 或换 `candump -L` 全量模式。

### Step 2 建立会话并保活

**目的**：进入能执行 0x22/0x2E/0x31 的扩展会话，并维持 S3 定时器。

**命令**：

```bash
cansend can0 7E0#0210030000000000
cansend can0 7E0#023E800000000000
```

**失败分支**：回 NRC 0x7F 0x10 0x22 说明当前条件不满足（可能点火状态或车速），先发 `10 01` 回默认再重试；完全没有响应时检查是否被 `28 03` 关过通信，用 `10 01` 复位通道或直接断电重启 ECU。

### Step 3 枚举 DID 与例程

**目的**：找出承载 flag 或关键标定的 DID，确认 0x31 可用例程。

**命令**：

```bash
for did in F190 F187 F18C F1A0 F1A1; do
  cansend can0 7E0#0322${did}00000000
done
cansniffer -c can0        # 观察 7E8 上的响应字节，Ctrl-C 退出
```

**失败分支**：全回 NRC 0x31 时说明 DID 不存在，改用 0x23 读内存或从固件里找 DID 表；回 0x33 说明该 DID 需要安全访问，先走 Step 4 再回来。

### Step 4 还原 0x27 种子密钥

**目的**：拿到算法或固定 key，使 ECU 进入解锁状态。

**命令**：

```bash
cansend can0 7E0#0227010000000000     # 取 seed
cansend can0 7E0#062702A1B2C3D40000   # 送 key（长度按 seed 调整）
```

**失败分支**：NRC 0x35 说明 key 错，回去检查字节序与常数；NRC 0x36 说明次数超限，等待 delayTimer 或断电；seed 长度与预期不符时按实际长度重排 ISO-TP 帧（可能需要 FF/CF）。

### Step 5 取数据或写入

**目的**：用已解锁的会话读取隐藏 DID、dump 内存，或写入标定值触发 flag 输出。

**命令**：

```bash
cansend can0 7E0#0322F1A000000000
cansend can0 7E0#1023000000000000      # 0x23 读内存，按 ALFID 补齐
cansend can0 7E0#0A2EF1A0<data...>     # 0x2E 写入
```

**失败分支**：0x23 回 NRC 0x13 时长度或 ALFID 算错，按「地址字节数/大小字节数」重算；写入回 0x22 时先确认会话仍有效（补发 `3E 80`）；刷写失败时检查 BSC 连续性与 maxNumberOfBlockLength 是否含头部。

## 常见变体与绕过

- **29 位寻址**：ID 形如 `18 DA F1 10`，请求/响应靠目标地址区分；判据是 11 位通道完全无响应而 29 位有回。
- **CAN FD 单帧**：首字节 0x00 加长度字节，可一次发 62 字节；判据是 SF 首字节为 0 且第二字节为长度。
- **DoIP 承载**：TCP/UDP 13400，8 字节头后才是 UDS；判据是载荷以 `02 FD` 开头且长度字段与后续吻合。
- **KWP2000 混入**：老车用 ISO 14230，服务号接近但格式不同（如 0x21 读数据）；判据是 0x22 不被支持而 0x21 有响应。
- **固定 key**：seed 随机但 key 恒定；判据是两组不同 seed 用同一 key 都能过。
- **查表算法**：key 由 256 字节表按 seed 字节索引异或；判据是固件 `.rodata` 有连续 256 字节且被 `LDRB` 索引。
- **AES/CMAC**：seed 经分组密码处理；判据是固件含 S-box 与 16 字节密钥，且响应时间明显长于纯运算。
- **滚动计数**：每次 seed 递增或带计数器；判据是 seed 序列单调且重放旧 key 失败。
- **抑制正响应**：请求子功能带 0x80，抓包看不到正响应；判据是请求 `3E 80` 后无 `7E` 但会话保持。
- **会话超时陷阱**：S3 到期回默认会话，后续服务全 NRC；判据是间隔 >5s 后首个请求失败。

## 工具与脚本模板

- `candump -L can0`：记录带时间戳的 CAN 帧，`-L` 输出可回放格式。
- `cansend can0 <id>#<hex>`：手工发单帧，用于探测服务与会话。
- `cansniffer -c can0`：按变化高亮，快速看出 seed 与计数器的跳动。
- `cangen can0 -g 10 -I 7E0`：生成流量做压力/模糊测试。
- `python-can`：`bus = can.Bus(interface="socketcan", channel="can0")`，跨平台抽象。
- `python-can-isotp`：`isotp.socket` 自动处理 FF/CF/FC，省去手写重组。
- `udsoncan`：完整 UDS 客户端，`client.change_session(3)`、`client.security_access(1)` 一行完成握手。
- `caring caribou`：内置 `scan` 与 `xcp` 模块，适合无文档时枚举诊断服务。
- `SavvyCAN`：图形化抓包与 DBC 解析，适合快速定位 ID 与信号。
- `Kayak`：Java 写的 CAN 工具，支持 UDS 扫描与回放。
- `tshark`：`-Y "uds"` 过滤，`-e uds.sid -e uds.nrc` 直接取字段。
- `Ghidra`/`IDA`：固件里定位 0x27 分发表与算法常量，配合 Cortex-M 处理器模块。
- `binwalk`：从固件镜像切出 bootloader 与应用区，确认算法所在分区。
- `z3`：对线性 seed/key 关系做约束求解，快速验证假设。

```python
# 依赖：python-can、can-isotp、udsoncan。最小 UDS 客户端
import can, isotp
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.client import Client
from udsoncan.configs import default_client_config

bus = can.Bus(interface="socketcan", channel="can0")
addr = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=0x7E0, rxid=0x7E8)
stack = isotp.CanStack(bus=bus, address=addr, params={"blocksize": 8, "stmin": 0})
conn = PythonIsoTpConnection(stack)

with Client(conn, config=dict(default_client_config)) as c:
    c.change_session(3)                       # 10 03 扩展会话
    seed = c.security_access(1).service_data  # 27 01
    print("seed", seed.hex())
    # key = compute(seed)                     # 用逆出来的算法替换
    # c.security_access(2, key)               # 27 02
    print(c.read_data_by_identifier(0xF190))  # 22 F1 90
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 长请求无响应 | 只发了 SF，数据超过 7 字节 | 改 FF + CF，并等 ECU 的 FC |
| 连续帧被丢弃 | 未等 FC 就连发，或序号跳变 | 严格按 FC 的 BS/STmin 节奏发送 |
| 会话突然失效 | 超过 S3（5s）未发 TesterPresent | 每 2s 发 `3E 80` 保活 |
| 把 0x78 当失败 | 0x78 是响应挂起而非拒绝 | 继续等待至 P2\*，不要重发请求 |
| DID 读不到 | DID 字节序或数值不存在 | 按大端两字节核对，扫相邻 DID |
| 刷写块被拒 | BSC 不连续或块长超限 | BSC 从 1 递增，块长减 2 字节头 |
| 解锁后仍 0x33 | 会话被复位或层级不匹配 | 在扩展/编程会话内重做 0x27，层级配对 |
| 29 位无响应 | 地址方向或目标地址错 | 试 `18DA<目标><源>` 与反序两种 |

- 验证：重组后的 UDS 消息长度与 FF 声明一致且无缺号，才算传输层正确。
- 验证：`10 03` 的响应里 P2/P2\* 与 ECU 手册一致，才算进入目标会话。
- 验证：同一 seed 用还原出的算法算出的 key 能被 ECU 接受（回 `67 02`），才算算法正确。
- 验证：`22 F1 90` 返回 17 字节且可读 ASCII，才算 0x22 通道可用。
- 验证：擦除/写入后读回校验和一致，才算刷写流程闭环。

## 进阶方向

- 用符号执行（angr/Unicorn）跑 bootloader 的 `VerifyKey`，自动求解 key 而不是手工猜形式。
- 解析 CAN FD 的 FF_DL 扩展长度（>4095 字节），覆盖整包刷写场景。
- 对 DoIP 做完整状态机复现：RoutingActivation → DiagnosticMessage → DiagnosticAck。
- 研究 `0x2F` InputOutputControl 与 `0x31` 组合触发的隐藏产线模式。
- 用 `caring caribou` 的 fuzz 模块扫描未文档化 SID，记录响应时间差判断分支存在性。
- 从固件 OTA 包还原签名链（secure boot），验证刷写镜像的合法性与回滚保护。
- 用 DBC 反推信号布局，把 CAN 原始帧还原成语义值，寻找非 UDS 通道里的 flag。

## 参考来源

- can-utils（candump/cansend/cangen）：https://github.com/linux-can/can-utils （访问于 2026-12-13）
- python-can：https://github.com/hardbyte/python-can （访问于 2026-12-13）
- python-can-isotp：https://github.com/pylessard/python-can-isotp （访问于 2026-12-13）
- udsoncan：https://github.com/pylessard/python-udsoncan （访问于 2026-12-13）
- caring caribou：https://github.com/CaringCaribou/caringcaribou （访问于 2026-12-13）
- SavvyCAN：https://github.com/collin80/SavvyCAN （访问于 2026-12-13）
- Kayak：https://github.com/dschanoeh/Kayak （访问于 2026-12-13）
- Wireshark 显示过滤器参考（CAN/UDS 字段）：https://www.wireshark.org/docs/dfref/ （访问于 2026-12-13）
