---
title: "CTF Forensics - 包时间戳、TSval 与序号伪造"
categories: ["forensics"]
topics:
  - "pcap/pcapng 时间戳字段与解释歧义"
  - "TSval/tsecr 单调性与 PAWS 约束"
  - "序号、窗口与重传的一致性矛盾"
  - "多采集点对时与单向时延判定"
  - "伪造痕迹的验证与反推顺序"
signals:
  - "pcapng 的 if_tsresol 为非常规值，或同一文件内多个 IDB 分辨率不同"
  - "ISB 的 isb_starttime/isb_endtime 与 EPB 首末包时间对不上"
  - "同一 TCP 流内 tcp.options.timestamp.tsval 出现回退，且无对应重传"
  - "tcp.options.timestamp.tsecr 不回声对端最新 tsval"
  - "tcp.window_size 与 SYN 中 wscale 移位后换算结果矛盾"
  - "两份抓包计算的单向时延出现负值或随时间线性漂移"
  - "frame.time_epoch 严格单调但 tcp.time_delta 分布出现零值簇"
load_when: "题目给出多份抓包要求判断哪份被改过、或时间线与主机日志对不上时，用于定位是时间戳、序号还是采集点时钟被动手脚"
---

# CTF Forensics - 包时间戳、TSval 与序号伪造

> **适用版本**：pcap（libpcap 1.0+）与 pcapng（1.0 规范）；tcpdump 4.99+ / Wireshark 4.x；TSval 行为以 Linux 5.x/6.x 与 Windows 10/11 默认栈为参照，具体版本差异以各自内核与栈文档为准。
> **最后更新**：2026-12-14
> **覆盖**：攻击方如何改包时间戳、TSval、序号与窗口，制造「时间线错位」或「会话不可信」的缺口；取证方如何用一致性约束把改动反推出来。
> **参考**：RFC 7323、libpcap 文件格式手册、Wireshark 显示过滤参考；逐条见文末「参考来源」。
> **边界**：与 `forensics-network` 分工——本文只处理「时间与序号这类可被伪造的元数据」，通用流量分析流程在 `forensics-network`；与 `misc-log2timeline` 分工——跨日志归一化在那边，本文只负责抓包内部自洽性。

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

时间戳伪造的破绽几乎都来自「处」：文件结构、传输层状态机、多采集点之间。先按下面这张表定位层级，再做算术。

| 判据 | 说明 |
| --- | --- |
| `capinfos` 报出的首末包时间与题面时间窗差整秒/整分 | 整秒偏移通常来自 `if_tsoffset` 或 `editcap -t`，不是自然时钟漂移 |
| pcapng 里 IDB 的 `if_tsresol` 不是 `0x06`（10⁻⁶）或 `0x09`（10⁻⁹） | 分辨率被改过，同一数值会被解释成不同量级 |
| 同一文件存在多个 IDB 且 `if_tsresol` 不同 | 多份抓包被 `mergecap` 拼接，来源不一致 |
| ISB 的 `isb_starttime`/`isb_endtime` 与 EPB 首末包相差明显 | 只改了 EPB，忘了改统计块——最常见的低水平伪造 |
| `tsval` 在一条流内回退且没有重传/乱序标记 | 真实栈受 PAWS 约束，不会无理由回退 |
| `tsecr` 不回声对端最近的 `tsval` | 连接在真实网络中无法建立，说明时间线是拼的 |
| `tcp.window_size` 与 SYN 协商的 `wscale` 对不上 | 窗口被手改成「看起来合理」的值，但忘了换算基准 |
| 两份抓包算出的单向时延为负 | 采集点时钟未同步或其中一份被平移 |

## 核心知识点

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/生效窗口 | 影响 | 2026 年现状 |
| --- | --- | --- | --- |
| pcap 记录头 32 位秒 + 32 位微秒 | libpcap 早期至今 | 秒字段在 2106 年溢出；分辨率固定 1 µs | 仍是默认格式，跨 2106 的题不存在，但截断问题仍在 |
| pcapng `if_tsresol` / `if_tsoffset` | pcapng 1.0（2009 起） | 分辨率与整秒偏移都可按接口配置 | 仍在用；是「合法地」平移时间线的首选旋钮 |
| `SO_TIMESTAMPNS` / 纳秒精度 | Linux 2.6+；libpcap 1.5+ 支持 `PCAP_TSTAMP_PRECISION_NANO` | 用户态拿到纳秒，但默认仍截断到微秒 | 现代发行版可用，`tcpdump -j ns` 才真正写纳秒 |
| 网卡硬件时间戳 | 需 `SO_TIMESTAMPING` 与驱动支持 | 可把误差压到百纳秒级 | 服务器/测试仪常见，普通 PC 抓包仍走软件时间 |
| `tcpdump -j ts/ad/ns` | libpcap 1.5+ | 选择时间戳来源，ad 表示适配器/硬件 | 参数在 4.99 后稳定，具体支持取决于网卡 |
| Wireshark「Time Shift」 | 4.x | 可视化平移后可直接导出，等于改了文件 | 依旧可用，是 CTF 里最常见的伪造入口 |
| 每连接随机 TSval 偏移 | 2017 年前后内核引入（版本以内核 changelog 为准） | 破坏「用 TSval 折算开机时长」的指纹 | 主流内核默认启用，旧抓包才可做开机时长推断 |
| PAWS 与 TSval 单调 | RFC 7323（2007 起取代 RFC 1323） | 回退的时间戳会被对端丢弃 | 协议层未变；但传感器实现可能不严格执行，见下文 Suricata 案例 |

结论：**时间戳的伪造门槛很低，检测的门槛在于「跨结构一致性」**。单看一个字段永远不够，要同时看文件结构、传输层状态和多点对时。

### 时间戳的四层来源与误差量级

一条流水线，四层都可能被动手：

| 层 | 来源 | 典型误差 | 能否在网络包外伪造 |
| --- | --- | --- | --- |
| 硬件/PHY | 网卡 PTP/硬件时间戳 | 百纳秒级 | 不能，只能改之后存下来的值 |
| 内核 | `SO_TIMESTAMP`/`SO_TIMESTAMPNS`，收包中断时刻 | 微秒到毫秒（取决于中断合并） | 不能改历史，但可改系统时钟 |
| 用户态 | libpcap 读取时若未开内核时间戳，用 `gettimeofday` | 毫秒到数十毫秒 | 能，`libfaketime`、`LD_PRELOAD`、系统时钟都可 |
| 文件 | pcap record header / pcapng EPB | 由前一层决定 | 能，任意改写 |

判据：

- 若同一主机的两份抓包在「用户态层」抓取，包间隔会出现与中断合并相关的抖动（`igb`/`ixgbe` 的 adaptive coalescing 可到数百微秒）；如果某份抓包的间隔异常平滑，反而提示它被重建过。
- `tcpdump -j ad` 写出的时间戳来自适配器；与 `-j ts` 同场对比，若差值恒定，说明网卡与主机有时钟偏置（正常），若差值为负，则其中一份被改。
- 系统时钟被改会体现在**跨文件**：同一主机不同时间抓的两份 pcap，其相对主机日志的偏移会跳变；单文件内看不出来。

### pcap/pcapng 字段级篡改面

pcap 的结构极简：24 字节全局头 + 每条记录 16 字节头（`ts_sec`、`ts_usec`、`incl_len`、`orig_len`）。因此改时间戳只需覆盖 8 字节，且不会有任何校验失败。

pcapng 复杂得多，也因此留下更多矛盾：

- **IDB 的 `if_tsresol`**：默认 10⁻⁶；改成 10⁻⁹ 后同样的整数会被解释为纳秒，时间整体「缩小 1000 倍」。用 `tshark -r x.pcapng` 看不出错，但换算成 epoch 会明显偏移。
- **IDB 的 `if_tsoffset`**：以秒为单位的整数偏移，专门用于把某接口时间对齐到别的时间基。它是最「合法」的平移方式，肉眼极难发现，必须解析选项。
- **ISB 的 `isb_starttime`/`isb_endtime`**：接口统计块的起止时间。只改 EPB、不改 ISB，就会出现「EPB 首包晚于 ISB 结束」这种不可能状态。
- **EPB 选项 `epb_dropcount`**：丢包计数。伪造者常把它清零以掩盖丢包，但配套的 `isb_ifdrop` 若不为零就自相矛盾。
- **`mergecap` 拼接**：每个输入文件生成一个 IDB，`if_name` 与 `if_tsresol` 可能不同；若时间基不同，合并后时间线会出现台阶。

因此第一优先级的检查不是看包，而是**解析文件结构**：`capinfos -t -u -a -e -c` 给出起止与包数，`tshark --read-file` 配合 `-o` 看接口选项；必要时用脚本直接读块。

### TSval/tsecr 单调性、PAWS 与随机偏移

TCP 时间戳选项承载两个 32 位字段：`TSval`（发送方时钟）与 `TSecr`（回声对端最近一次 `TSval`）。RFC 7323 的 PAWS 用它拒绝「过旧」的段：

- 接收方维护 `TS.Recent`；只有当 `SEG.TSval >= TS.Recent` 且序号不超前时才更新。回退的 `TSval` 会被丢弃。
- 32 位计数器按实现频率递增（Linux 常见 1 kHz 节拍），约 49.7 天回绕一次；回绕处理是实现的义务，不是协议允许回退。
- **回声规则**：`TSecr` 必须等于对端最近发出的 `TSval`。这条约束是伪造者最容易漏的：改了 `TSval` 序列却没同步改回程包的 `TSecr`，抓包看起来「能读」，但这样的连接在真实栈上根本建立不起来。

两个现代变量：

- **每连接随机偏移**：近年内核为每条连接加随机偏移，`TSval` 不再等于开机毫秒数。因此「用 `TSval` 差值除以频率推算开机时长」只在旧内核或特定实现上成立，写结论必须限定版本。
- **传感器与端点的判定差异**：Suricata 在 2026 年的 issue #8991 记录了「传感器接受违反 PAWS 的段、而 Linux 端点丢弃」的情形，攻击者可借此让传感器与端点看到不同的字节流。取证含义很直接：**抓包点看到的流不等于端点处理的流**，不能只凭一份 pcap 下结论。

### 序号、窗口与重传的矛盾点

序号是 32 位、按字节推进；窗口是 16 位字段再乘 `wscale`。三个地方最容易露馅：

- **相对序号**：Wireshark 默认把序号显示成相对值（`tcp.relative_sequence_numbers` 为真），真实 ISN 被隐藏。伪造者若按「看起来顺眼」的相对值重写，打开绝对值就会看到 ISN 不是随机数（真实栈的 ISN 近似随机，且有按时间的增量）。
- **窗口缩放**：`wscale` 只在 SYN/SYN-ACK 中协商，最大值 14。改了 `tcp.window_size_value` 却忘了改 `wscale`，换算后的接收窗口会出现「大于带宽时延积一个数量级」或「小于 MSS」这类不可能值。
- **重传语义**：真实重传的 `frame.time_delta` 通常落在 RTO 量级（初始 RTO 约 1 秒，指数退避），且伴随重复 ACK。伪造时间戳后若出现「重传间隔 3 ms」或「重传但序号完全前进」，就是拼接痕迹。
- **SACK 与乱序**：`tcp.options.sack` 的块范围必须落在已接收区间内；手工构造的包经常给 SACK 块指向「还没收到」的序号。

### 多采集点对时与单向时延判据

单份抓包可以自洽地伪造，多份放在一起就很难：

- 设 A 点收包时间 `t1`、B 点收包时间 `t2`，单向时延 `d = (t2 - t1) - offset`。对所有包，`d >= 0` 必须成立（因果性）；出现负值，要么 `offset` 估错，要么其中一份时间被改。
- 用最小二乘拟合 `(t2 - t1)` 对 `t1` 的斜率，可估两点时钟相对漂移（ppm 级）。斜率异常大或分段跳变，说明中途换过时钟或改过文件。
- 参考包选择：ARP/ICMP echo 这类往返对称的包可用来估 `offset` 的一半；`tcpdump` 在两端同时开、NTP 同步到同一源，是标准做法。
- **负时延的两种解释**：时钟未同步（常见，尤其虚拟机）或时间戳被平移（题目故意）。区分方法：看负值是否集中在某个时间点之后——偏移是阶跃的，同步误差是连续的。

## 攻击链与解题流程

### Step 1 固定基准：文件元数据与时间基

**目的**：先确认文件的「物理属性」，避免把格式差异当成伪造。

**命令**：

```bash
capinfos -t -u -a -e -c -M case.pcapng
tshark -r case.pcapng -q -z io,stat,0
xxd -l 32 case.pcapng     # 前 4 字节 0a0d0d0a 为 pcapng 块类型，其后 4 字节为块总长
```

**失败分支**：`capinfos` 报「file format not supported」但文件头是 `0x0a0d0d0a`——文件被截断或块长度字段被改，改用 `pcapfix` 或在脚本里按块长度逐段解析；若文件头是 `0xa1b2c3d4` 而扩展名是 pcapng，按 pcap 读。

### Step 2 拆 pcapng 结构：分辨率与偏移

**目的**：找出 `if_tsresol`/`if_tsoffset` 这类「合法但致命」的平移旋钮。

**命令**：

```bash
tshark -r case.pcapng -q -z endpoints,ip | head -5
python3 - <<'PY'
import struct
d = open('case.pcapng','rb').read(); off = 0
while off + 12 <= len(d):
    t, blen = struct.unpack_from('<II', d, off)
    if blen < 12 or off + blen > len(d):
        print('块长度异常 @', off); break
    body = d[off + 8: off + blen - 4]
    if t == 1:                                   # IDB：分辨率与整秒偏移
        p = 8
        while p + 4 <= len(body):
            code, olen = struct.unpack_from('<HH', body, p)
            if code == 0: break
            v = body[p + 4: p + 4 + olen]
            if code == 9:
                print('if_tsresol', v[0], '->', '10^-%d' % v[0] if v[0] < 128 else '2^-%d' % (v[0] & 0x7f))
            if code == 14:
                print('if_tsoffset', struct.unpack('<q', v.ljust(8, b'\0'))[0], '秒')
            p += 4 + ((olen + 3) // 4) * 4
    if t == 5:                                   # ISB：接口统计块起止
        print('ISB 高/低', struct.unpack_from('<II', body, 4))
    off += blen
PY
```

**失败分支**：脚本报块长度异常——文件被手工截断，改按已知块类型顺序容错跳过；若 `if_tsresol` 缺失，按默认 10⁻⁶ 解释，并在结论里注明「分辨率取默认值」。

### Step 3 逐流校验 TSval 单调与 TSecr 回声

**目的**：用状态机约束判断时间线能否真实存在。

**命令**：

```bash
tshark -r case.pcap -Y "tcp" -T fields -e tcp.stream -e frame.number \
  -e frame.time_epoch -e tcp.options.timestamp.tsval -e tcp.options.timestamp.tsecr \
  -E separator=',' > /tmp/ts.csv
awk -F, 'NF>=5 && $4!="" {if ($4+0 < prev[$1]) print "回退", $0; prev[$1]=$4+0}' /tmp/ts.csv | head
```

**失败分支**：字段为空——该流未协商时间戳（`tcp.options.timestamp` 不存在），改用序号/窗口做一致性检查；若只有单向包（抓包点在一侧），无法校验 `tsecr`，只能校验 `tsval` 单调，结论降级。

### Step 4 序号、窗口与重传一致性

**目的**：找出「重写时间戳时顺带破坏」的传输层语义。

**命令**：

```bash
tshark -r case.pcap -o tcp.relative_sequence_numbers:FALSE -Y "tcp.analysis.flags" \
  -T fields -e frame.number -e tcp.stream -e tcp.seq -e tcp.ack -e _ws.expert.message | head -30
tshark -r case.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e tcp.stream -e tcp.seq -e tcp.options.wscale.shift -e tcp.window_size_value
```

**失败分支**：没有任何 `tcp.analysis.flags`——可能是显示过滤没开分析（部分导出格式不带），先用 `-2` 两遍解析再重跑；若 `wscale` 字段为空，说明未协商缩放，窗口按 16 位原值判断。

### Step 5 多采集点交叉：单向时延与漂移

**目的**：用两份抓包互相作证，负时延或阶跃偏移直接指向伪造。

**命令**：

```bash
# 两端各抓一段，按同一 5 元组提取 (包号, 时间, 序号)
tshark -r a.pcap -Y "tcp.port==8080" -T fields -e tcp.seq_raw -e frame.time_epoch > /tmp/a.txt
tshark -r b.pcap -Y "tcp.port==8080" -T fields -e tcp.seq_raw -e frame.time_epoch > /tmp/b.txt
python3 - <<'PY'
import statistics
a = {int(s): float(t) for s, t in (l.split() for l in open('/tmp/a.txt') if l.strip())}
b = {int(s): float(t) for s, t in (l.split() for l in open('/tmp/b.txt') if l.strip())}
c = sorted(set(a) & set(b))
base = min(b[s] - a[s] for s in c)          # 最小差值视为时钟偏移
ds = [(b[s] - a[s]) - base for s in c]
print('样本', len(ds), '时延中位(ms)', round(statistics.median(ds)*1e3, 3),
      '负值', sum(d < -1e-4 for d in ds), '最大', round(max(ds)*1e3, 3))
PY
```

**失败分支**：两端序号空间不同（中间有 NAT/代理重写序号）——改用应用层请求 ID 或 `http.request.uri` 对齐；若两份抓包无重叠时间窗，改用 flow 记录与主机日志做三角对齐。

## 常见变体与绕过

### 变体 1 直接改 pcap 记录头

- 原语：覆盖 `ts_sec`/`ts_usec`，其余不动。
- 前置：文件是 pcap，无校验。
- 矛盾点：包顺序与时间戳倒挂、`ISB` 缺失（pcap 没有）、重传间隔不再符合 RTO。
- 检测补洞：算 `frame.time_epoch` 的单调性；对同一流看重传时间差。

### 变体 2 只改 `if_tsresol`

- 原语：把 10⁻⁶ 改成 10⁻⁹，整份文件时间被压缩 1000 倍。
- 前置：文件是 pcapng，解析器按选项解释。
- 矛盾点：包间隔小到不可能（纳秒级 RTT），但字节数与窗口没变。
- 检测补洞：解析 IDB 选项；用 `capinfos` 的时长与包数算平均间隔。

### 变体 3 用 `if_tsoffset` 做整秒平移

- 原语：给接口加固定秒偏移，看起来像另一时区或另一天。
- 前置：pcapng，且工具支持该选项。
- 矛盾点：偏移是整数秒，导致所有包的小数部分与主机日志完全一致而整秒不同——过于整齐。
- 检测补洞：把抓包与主机日志按小数部分对齐，若小数部分吻合而整秒差固定值，即偏移。

### 变体 4 用 Wireshark Time Shift 后导出

- 原语：GUI 平移后「另存为」，得到一份自洽但错位的抓包。
- 前置：有 GUI 与写权限。
- 矛盾点：`ISB`/`epb_dropcount` 未同步；若原文件有多个接口，偏移量一致但基准不同。
- 检测补洞：比对 ISB 起止与 EPB 首末；检查是否有接口未平移。

### 变体 5 `mergecap` 拼接两份抓包

- 原语：把两个时间段的流量拼成「连续」的一段。
- 前置：两份抓包五元组可衔接。
- 矛盾点：两个 IDB 的 `if_tsresol`/`if_name` 不同；拼接处序号跳变且无重传；TSval 出现阶跃。
- 检测补洞：按 IDB 分组统计；在拼接点查 `tsval` 差值与 `tcp.time_delta`。

### 变体 6 改 TSval 不改 TSecr

- 原语：让「活动时间」看起来落在另一时刻。
- 前置：只关注单向流，忽略回程。
- 矛盾点：回程 `tsecr` 仍指旧值，PAWS 下连接不可能成立。
- 检测补洞：逐流建立 `tsval -> tsecr` 映射，检查每个回程是否回声最近值。

### 变体 7 改窗口与 wscale 制造「高吞吐」假象

- 原语：把窗口调大，配合时间戳压缩，伪造大流量。
- 前置：只改单向包。
- 矛盾点：窗口大于链路 BDP；`tcp.analysis.zero_window` 与后续探测缺失。
- 检测补洞：用 RTT 与窗口反算 BDP，与链路速率对比。

### 变体 8 伪造 ISN 但保留相对序号观感

- 原语：把 ISN 改成递增的小数字，让相对序号看起来自然。
- 前置：Wireshark 默认显示相对序号，容易漏。
- 矛盾点：关闭相对序号后 ISN 明显非随机；同一主机多条连接的 ISN 呈线性。
- 检测补洞：`-o tcp.relative_sequence_numbers:FALSE`，统计同源 ISN 分布。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `capinfos` | 文件级统计 | `-a/-e` 给出首末时间，`-u` 给时长，先看是否整数秒偏移 |
| `editcap` | 平移/切片/格式转换 | `-t` 平移秒数，`-F pcapng` 转换格式 |
| `mergecap` | 多文件合并 | 注意 IDB 与时间基，合并后必须复查 `if_tsresol` |
| `tshark` | 字段抽取 | `-o tcp.relative_sequence_numbers:FALSE` 看真实序号 |
| `tcpdump` | 现场抓包 | `-j ns` 纳秒精度，`-tttt` 人类可读时间 |
| Wireshark | 逐包对照 | Edit → Time Shift 可平移，也能用来还原被平移的文件 |
| `pcapfix` | 修复损坏文件 | 只修结构不改时间，可用于确认「是损坏还是伪造」 |
| `chrony`/`ntpq` | 时钟同步核查 | 两端偏移量与漂移率，是负时延的第一解释 |
| `ptp4l` | 硬件时钟同步 | 高精度场景下的基准，普通 CTF 用不到 |
| `nfdump` | flow 侧时间对照 | `flowStartMilliseconds` 粒度粗，只能做量级对齐 |

只读脚本：解析 pcap 记录头，报告单调性、重复时间戳与平均间隔；遇到 pcapng 会提示改用结构化解析。

```python
#!/usr/bin/env python3
# 只读：检查 pcap 记录头的时间戳单调性，不修改任何文件
import struct
import sys

MAGIC = {
    b"\xa1\xb2\xc3\xd4": (">", 1e6),   # 大端文件、微秒
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),   # 小端文件、微秒
    b"\xa1\xb2\x3c\x4d": (">", 1e9),   # 大端文件、纳秒
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),   # 小端文件、纳秒
}

def main(path: str) -> None:
    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            print("检测到 pcapng：请用 capinfos/tshark 检查 if_tsresol 与 ISB")
            return
        magic = head[:4]
        if magic not in MAGIC:
            print("非 pcap/pcapng 文件，前 4 字节:", magic.hex())
            return
        endian, unit = MAGIC[magic]
        ts, lens, back, dup = [], [], 0, 0
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
            t = sec + frac / unit
            if ts and t < ts[-1]:
                back += 1
            if ts and t == ts[-1]:
                dup += 1
            ts.append(t)
            lens.append(incl)
            f.seek(incl, 1)                     # 跳过包体，只读文件
    if not ts:
        print("空文件或无记录")
        return
    span = ts[-1] - ts[0]
    step = span / max(1, len(ts) - 1)
    print("包数", len(ts), "时长 %.6f s" % span, "平均间隔 %.6f s" % step)
    print("时间回退次数", back, " 重复时间戳", dup)
    print("首包", ts[0], "末包", ts[-1], " 单位", unit)
    if back:
        print("提示：回退 >0 且无重传解释时，优先怀疑记录头被改写")
    if step < 1e-6:
        print("提示：平均间隔过小，检查 if_tsresol 是否被改成 10^-9")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python3 ts_check.py case.pcap", file=sys.stderr)
        raise SystemExit(2)
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 Wireshark 相对序号当真实序号 | ISN 看起来是 0、1、2 | 关闭 `tcp.relative_sequence_numbers` 后重看 `tcp.seq_raw` |
| 忘了 pcapng 有 `if_tsoffset` | 时间整体差整数秒，怎么算都对不上 | 解析 IDB 选项；对齐小数部分 |
| 用 `tcp.time_delta` 判断重传间隔 | 时间戳已被重写，间隔全错 | 同时看 `tcp.analysis.rto` 与重复 ACK |
| 把虚拟机时间跳变当伪造 | 一段「时间倒流」 | 查宿主日志、`dmesg`、快照时间 |
| 只校验 `tsval` 单调就下结论 | 漏掉 `tsecr` 不回显 | 建立 `tsval -> tsecr` 映射逐包核对 |
| 用 flow 的 `flowStartMilliseconds` 当毫秒精度证据 | 路由器时间戳粒度粗（秒级） | 用 `flowStartSysUpTime` 交叉，或回到 pcap |

## 进阶方向

1. 用两端抓包做时钟漂移拟合（ppm 级），把「偏移」与「漂移」分离，可区分「改文件」与「时钟不准」——未验证在长窗口（>1 小时）外的稳定性。
2. 从 TSval 增量反推实现类型与内核版本（频率、随机偏移是否存在），作为客户端指纹——需大样本基线。
3. 结合 Suricata #8991 这类「传感器与端点判定不一致」的案例，建立「抓包点可信度」评估：哪些结论只能由端点侧给出。
4. 用 pcapng 的 `epb_hash`/`epb_verdict` 选项做来源追溯，判断文件是否经过某些清洗工具——未验证各工具是否保留这些选项。

## 参考来源

- [RFC 7323: TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323.html) （访问于 2026-12-14）
- [pcap-savefile(5): libpcap 保存文件格式](https://www.tcpdump.org/manpages/pcap-savefile.5.html) （访问于 2026-12-14）
- [pcap(3pcap): libpcap 时间戳精度接口](https://www.tcpdump.org/manpages/pcap.3pcap.html) （访问于 2026-12-14）
- [tcpdump(8) 手册](https://www.tcpdump.org/manpages/tcpdump.8.html) （访问于 2026-12-14）
- [CloudShark: The TCP Timestamp Option](https://cloudshark.io/articles/tcp-timestamp-option) （访问于 2026-12-14）
- [Suricata issue #8991: invalid TCP timestamp handling 导致检测绕过](https://redmine.openinfosecfoundation.org/issues/8991) （访问于 2026-12-14）
- [RFC 5905: Network Time Protocol Version 4](https://www.rfc-editor.org/rfc/rfc5905.html) （访问于 2026-12-14）
- [Wireshark Display Filter Reference](https://www.wireshark.org/docs/dfref/) （访问于 2026-12-14）
