---
title: "CTF Misc - AIS 船舶报文解析"
categories: ["misc"]
topics:
  - "NMEA 0183 的 AIVDM/AIVDO 封装与校验"
  - "6 位 ASCII 载荷解码与比特切分"
  - "消息类型 1/5/18/24 的位域布局"
  - "多分片重组与经纬度缩放"
  - "MMSI 语义与轨迹异常判定"
  - "gpsdecode/pyais 工具链与自写解码脚本"
signals:
  - "出现以 !AIVDM 或 !AIVDO 开头的 NMEA 语句"
  - "第五字段由 0-9 :;<=>?@A-W 与反引号到 w 的字符组成，末尾带 *XX 校验"
  - "TCP 10110 端口或 UDP 2000-4000 段的持续文本流"
  - "pcap 中出现 161.975 MHz / 162.025 MHz 或 9600 baud 的 VHF 元信息"
  - "csv/json 记录含 mmsi、lat、lon、sog、cog 字段但数值明显越界"
  - "同一文件里报文第二字段（分片总数）出现大于 1 的值"
load_when: "输入出现 AIVDM/AIVDO 语句、需要还原船舶轨迹或从船名等自由文本字段取隐藏数据时加载"
---

# CTF Misc - AIS 船舶报文解析

> **适用版本**：ITU-R M.1371-5（AIS 空口规范）、NMEA 0183 v4.11 承载格式、gpsd 3.22+ 的 gpsdecode、pyais 2.x、libais 0.16+
> **最后更新**：2026-12-13
> **覆盖**：NMEA 封装与校验、6 位 ASCII 装甲、位置类与静态类报文的位域表、分片重组、轨迹异常与隐藏文本提取
> **参考**：ITU-R M.1371、NMEA 0183、gpsd AIVDM 解码指南、pyais、libais、AIS-catcher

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

AIS 题的第一分水岭不在解码，而在判断"拿到的是空口报文还是网关转发文本"。前者需要重放与帧同步，后者一条 `sed` 就能切开。以下判据按命中顺序排列，命中第三条以后基本可以确定走纯文本解析路线。

- 看到 `!AIVDM` 开头 → 这是他船转发报文；看到 `!AIVDO` → 本船自身报文，两者字段布局完全一致，不要因为字母不同就换解析器。
- 看到 `!BSVDM`、`!ABVDM`、`!SAVDM` 等 talker 变体 → 岸台/中继/简化的转发格式，载荷规则不变，只是同一报文可能被多个接收站重复上报。
- 看到第五字段是一串 `0-9:;<=>?@A-W` 加反引号到 `w` 的字符 → 确认是 6 位 ASCII 装甲载荷，每字符承载 6 bit，首 6 bit 即消息类型。
- 看到载荷长度接近 28 字符 → 168 bit，类型 1/2/3/18；接近 71 字符 → 424 bit，类型 5；正好 27 字符 → 160 bit，类型 24A。
- 看到第二字段（分片总数）为 2 且第三字段为 1 或 2 → 类型 5 静态报文被拆分，必须按序拼接后整体解码，单解一片会全字段错位。
- 看到末尾 `*XX` → NMEA 校验，值是 `!` 与 `*` 之间所有字符的异或；校验不过说明抓包截断、行尾被编辑器改写或人为篡改。
- 看到 TCP 10110 → NMEA 0183 over TCP 的标准端口，通常是 AIS 网关；看到 pcap 里没有明文 NMEA 只有 UDP 采样 → 才是真正的 VHF 链路层数据。
- 看到 `sog` 字段解出 1023 或大于 1022 → 1023 是"速度不可用"保留值，按 0.1 节缩放后显示 102.3，别当超速船。
- 看到 `lon` 解出 181 或 `lat` 解出 91 → 保留值 0x6791AC0 / 0x3412140 的十进制后果，表示位置不可用，不能拿去画图。
- 看到时间戳字段为 60/61/62/63 → 分别表示手工输入、推算定位、定位失效、不可用，不能当 UTC 秒参与对时。

命中的判据对应下一步动作：

- 只给一条孤立语句 → 先验校验和再算比特长度，两步都过才写位域解析，避免在错误数据上建模。
- 比特长度对得上但字段越界 → 怀疑切分起点错位，从 bit 0 重新切出 6 bit 消息类型，确认是否为 1/2/3/18。
- 多条语句但序号字段乱序 → 按（分片总数、分片号）分组，再用第四字段序号归并，不能按文件行号两两配对。
- 全解完仍无 flag → 转查自由文本字段：船名（20 字符）、目的港（20 字符）、呼号（7 字符）、厂商 ID（3 字符），这些字段允许任意大写字母与 `@` 填充。
- 坐标能解但轨迹成瞬移直线 → 先确认除数是 600000 而不是 10000，再确认纬度 27 bit、经度 28 bit 没有互换。
- 数据来自 pcap 且无明文 → 先判断是网关流还是原始采样，前者直接 follow TCP stream，后者需要 AIS-catcher 之类的解调器。

按序补测，命中即止：

1. `file` 加 `head -c 300`，确认纯文本、gzip、还是二进制 `.ais` 封装。
2. `awk -F, 'NF>6{print length($6)}'` 统计载荷长度分布，锁定主消息类型。
3. `gpsdecode -j < x.nmea | head -1` 看现成工具能否直接出结构体，能出就省掉手写位域。
4. 对解不出的单条语句单独重算校验和，排除截断后再怀疑编码。
5. 按 MMSI 分组统计条数与首末时间，判断是单船轨迹还是多船拼接/伪造。
6. 对类型 5/24 的文本字段做 `strings` 式扫描，flag 常直接躺在 destination 里。

## 核心知识点

### NMEA 0183 封装与校验

- 单句结构固定为 `!AIVDM,<总片数>,<片号>,<序号>,<信道>,<载荷>,<填充位>*<校验>`，逗号分隔共 7 个字段。
- 总片数取值 1-9，片号 1 起始；序号字段 0-9，单片报文该字段为空字符串。
- 信道字段为 `A`/`B`（VHF 双信道 161.975/162.025 MHz），部分网关写 `1`/`2`。
- 填充位 0-5，表示载荷末尾有几个 bit 属于填充而非数据，只在最后一片上有效。
- 校验和是 `!` 之后、`*` 之前所有字符的异或，输出两位大写十六进制；不含 `!` 与 `*`。
- 校验示例：`!AIVDM,1,1,,A,15NPOOPP00o?b=bE`1WtB?w042MB,0*6B` 中异或范围为 `AIVDM,1,1,,A,15NPO...42MB,0`。
- 语句以 CRLF 结尾；Windows 编辑器把 CRLF 改成 LF 不影响校验，但把 `*` 后追加空格会。
- 一个 UDP/TCP 包里可能塞多条语句，按 `!` 切分而不是按行切分更稳。

```python
def nmea_checksum(sentence: str) -> str:
    body = sentence[1:sentence.index('*')]
    x = 0
    for ch in body:
        x ^= ord(ch)
    return f"{x:02X}"

def verify(line: str) -> bool:
    line = line.strip()
    return bool(line) and line[-2:] == nmea_checksum(line)
```

### 6 位 ASCII 与比特切分

- 每个字符映射为 0-63：先取 `ord(ch) - 48`，若结果大于 40 再减 8，得到 6 bit 值。
- 该映射把 ASCII 48-87（`0`-`W`）与 88-119（`` ` ``-`w`）两个区间拼成连续的 64 值，跳过 88-95 与 `X`-`_` 的空洞。
- 值域 0-63 对应字符表 `@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_ !"#$%&'()*+,-./0123456789:;<=>?`，其中 0 是 `@`，32 是空格。
- 拼接顺序是高位在前：每个字符的 6 bit 按 MSB 优先串接成一个大位串，再按字段表切片。
- 首 6 bit 是消息类型（0-63），类型号决定后续字段表，切错类型会把整条报文解成垃圾。
- 类型 1/2/3 与 18 都是 168 bit；类型 5 是 424 bit；类型 4 与 24B 是 168 bit；24A 是 160 bit；21 是 272-360 bit。
- 填充位只在末尾生效，处理方式是先整串解码再把末尾 N 个 bit 截掉，不要从头部跳过。

```python
def to_bits(payload: str) -> str:
    out = []
    for ch in payload:
        v = ord(ch) - 48
        if v > 40:
            v -= 8
        out.append(f"{v:06b}")
    return "".join(out)

SIXBIT = "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_ !\"#$%&'()*+,-./0123456789:;<=>?"

def text(bits: str, start: int, width: int) -> str:
    chars = (bits[i:i + 6] for i in range(start, start + width, 6))
    return "".join(SIXBIT[int(c, 2)] for c in chars).strip().strip('@')
```

### 位置类报文（1/2/3/18）的位域

- 类型 1/2/3 是 Class A 位置报告，168 bit，字段定义见下表；类型 18 是 Class B 精简版，偏移与类型 1 完全不同，不能套用。
- 经度 28 bit 有符号、单位 1/10000 分；纬度 27 bit 有符号、同单位。换算成度要除以 600000。
- 二补码有符号：最高位为 1 时减 `1 << width`，Python 里也可以直接 `if v >= 1 << (w-1): v -= 1 << w`。
- 对地航向 COG 12 bit、单位 0.1 度；船首向 9 bit、单位 1 度，511 表示不可用，两者不是同一个量。
- 航行状态 4 bit：0 在航、1 锚泊、3 操纵受限、5 系泊、8 失控、15 未定义。
- 转向率 ROT 是 8 bit 特殊编码，-128 表示不可用，其余值需要按 `(v/4.733)^2` 转成度/分。
- 类型 18 与类型 1 的关键差异：没有航行状态与 ROT，多了 8 bit 保留位和 20 bit 无线状态字段。

| 字段 | 起始 bit | 宽度 | 说明 |
| --- | --- | --- | --- |
| msgtype | 0 | 6 | 1/2/3 |
| repeat | 6 | 2 | 转发次数 |
| mmsi | 8 | 30 | 9 位十进制 |
| navstatus | 38 | 4 | 0=在航 … 15=未定义 |
| rot | 42 | 8 | -128=不可用 |
| sog | 50 | 10 | 0.1 节，1023=不可用 |
| accuracy | 60 | 1 | 0=低精度 |
| lon | 61 | 28 | 1/10000 分，有符号 |
| lat | 89 | 27 | 1/10000 分，有符号 |
| cog | 116 | 12 | 0.1 度，3600=不可用 |
| heading | 128 | 9 | 度，511=不可用 |
| second | 137 | 6 | UTC 秒，60-63 特殊 |
| maneuver | 143 | 2 | 机动指示 |
| spare | 145 | 3 | 保留 |
| raim | 148 | 1 | RAIM 标志 |
| radio | 149 | 19 | 无线状态 |

### 静态与航次报文（5/24）的文本字段

- 类型 5 共 424 bit，被拆成 2 片；含 IMO 号、呼号、船名、船型、尺寸、ETA、吃水、目的港。
- 船名占 112-231 共 120 bit（20 字符），不足 20 字符用 `@` 填充，解码后要同时去掉尾部 `@` 与空格。
- 目的港 302-421 同样是 120 bit 自由文本，是 CTF 里最常被塞 flag 的位置。
- 呼号 42 bit（7 字符），厂商 ID 18 bit（3 字符），字段短、校验弱，适合塞短字符串。
- ETA 由 月4 + 日5 + 时5 + 分6 拼接，月份 0 表示不可用，不要解析成 1 月。
- 吃水 8 bit、单位 0.1 米，0 表示不可用。
- 类型 24 分 A/B 两部分：24A 只有船名（160 bit），24B 有船型、厂商、型号、序列号、呼号、尺寸（168 bit），两部分的 partno 字段必须为 0/1。
- 类型 4 是岸台报告，含完整 UTC 年月日时分秒，是全场唯一能给出绝对日期的消息类型，做时间线时优先用它对齐。

### 多分片重组与时间线重建

- 判定同一组的分片依据是（talker 前缀、序号字段、总片数）；序号字段为空时说明是单片，直接解。
- 拼接顺序是片号升序；同序号出现重复片时保留校验通过的那条，抓包重传很常见。
- 拼接完成后再按最后一片的填充位截断尾部，顺序不能反。
- 同一 MMSI 可能在两片之间插进别的船，必须先分组再拼接，不能顺序读文件直接拼。
- 时间线重建要有绝对时间源：优先消息类型 4 的 UTC 字段，其次 pcap 的时间戳，最后才是语句里的 second 字段（只有秒，没有日期）。
- 跨天判断：当 second 从 59 跳到 0 且报文序号连续，说明跨了一分钟而不是回到过去。
- 轨迹去重：同一 MMSI 在 1 秒内出现两条坐标差超过 1 海里的记录，先怀疑是两台接收站重复上报，不要直接判伪造。

```python
from collections import defaultdict

def group(lines):
    buckets = defaultdict(list)
    for ln in lines:
        f = ln.strip().split(',')
        if len(f) < 7:
            continue
        total, idx, seq = int(f[1]), int(f[2]), f[3]
        key = (f[0], seq) if seq else (f[0], idx, total)
        buckets[key].append((idx, f[5], int(f[6].split('*')[0] or 0)))
    return buckets
```

### MMSI 语义与轨迹异常

- MMSI 是 9 位十进制：前 3 位 MID 标识国家/区域，后 6 位为序列号。
- 以 0 开头的 9 位是群呼（`0MIDxxxxx`）；`111MIDxxx` 是 SAR 航空器；`99MIDxxxx` 是助航标志；`00MIDxxxx` 是岸台。
- 首 3 位落在 200-799 之外的值基本可以判定为伪造或解析错位。
- CTF 判异常的四类硬指标：速度超过 102.2 节、两次定位之间推算速度超过 60 节、同一 MMSI 同时出现在相距 100 海里以上的两点、AIS 在关键时段整段静默。
- 关闭 AIS 的"暗船"表现为轨迹在时间轴上出现长空洞，但前后坐标仍满足航速约束；瞬移则相反，坐标跳而时间连续。
- 船名与呼号重复出现在不同 MMSI 上，是克隆/欺骗的强信号。
- 类型 5 的 IMO 号为 30 bit，校验位规则是前 6 位加权求和取模 10，不合规说明是编造数据。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/协议层（ITU-R M.1371 的位域、NMEA 0183 的封装与 6 位装甲是否仍成立）｜L2 实现/库层（pyais、libais、gpsd 的 gpsdecode、AIS-catcher 的版本行为）｜L3 工具/环境层（Python 编译环境、网关输出格式、SDR 前端）｜L4 题型/出题层（单句解码还是多船轨迹判定）。
- **L1｜ITU-R M.1371 的位域布局**：仍然成立。类型 1、2、3 与 18 的 168 bit、类型 5 的 424 bit、类型 24A 的 160 bit、经度 28 bit 与纬度 27 bit 的 1/10000 分单位，都由 M.1371-5 固化；AIS 空口十多年没有破坏性改动，正文的位偏移表可以照抄，换成 VDES 才是另一套。
- **L1｜NMEA 0183 的 AIVDM 封装与异或校验**：仍然成立。七个逗号字段、分片总数 1 到 9、填充位 0 到 5、`*XX` 为 `!` 与 `*` 之间字符异或，这些都是 NMEA 0183 原文，v4.11 之后无破坏性改动；校验不过先怀疑行尾被编辑器改写或抓包截断，而不是编码本身。
- **L1｜6 位 ASCII 装甲映射**：仍然成立。先 `ord(ch)-48`、结果大于 40 再减 8、值域 0 到 63 对应 `@ABCDEFGHIJ...` 那张表，是纯规范性质；只要载荷字符落在两个保留区间内，手写 to_bits 与现成库结果必然一致，可作为交叉验证的基准。
- **L2｜pyais 2.x**：仍然成立。2.x 的 `decode` 与 `NMEAMessage` 已覆盖类型 1、5、18、24，是目前最省事的路径；但 2.0 之后默认不再是"尽量解出"的宽容模式，乱序分片要先按序号归并再整体解码，否则字段会整体错位。
- **L2｜libais 0.16**：窗口收窄。libais 多年未发新版本、且只提供源码分发，在 Python 3.12 及以后编译常失败；能跑就别动它，跑不通就转 pyais，或用 gpsdecode 出 JSON 再处理，不要为它单独降解释器版本。
- **L2｜gpsd 3.22 及以后的 gpsdecode**：条件可用。`gpsdecode -j` 仍能把 NMEA 直接吐成结构化 JSON，省掉手写位域；但发行版包不一定编译进 AIS 支持，先用 `gpsdecode -h` 确认有 AIVDM 相关选项，否则会误判成"数据有问题"。
- **L3｜AIS-catcher 与原始采样**：窗口收窄。pcap 里没有明文 NMEA 时仍要靠解调器，AIS-catcher 的 RTL-SDR 与 TCP 输入都能用；但 2024 年后其默认输出偏向 JSON 行，老脚本按纯文本 NMEA 逐行解析会失败，先看输出格式再写解析。
- **L3｜多分片重组**：仍然成立。类型 5 被拆成两片时，必须按（分片总数、分片号）分组、再按第四字段序号归并，单解一片会全字段错位；网关重复上报时还要按序号去重，这条与库版本无关，是协议层面的硬要求。
- **L4｜题型重心**：窗口收窄。2023 年后 AIS 题从"解一条语句"转向"多船轨迹加伪造判定"，MMSI 语义、`sog` 1023 与经纬度 181/91 保留值、时间戳 60 到 63 的识别，比位域表更常考；直接给 CSV 而非报文的变体也明显变多。
- **验证**：`python -c "import pyais;print(pyais.__version__)"` 与 `gpsdecode -h` 先确认两条链路可用，再手算一条短报文的异或校验与工具输出比对，最后用 `awk -F, 'NF>6{print length($6)}'` 看载荷长度分布，确认主类型判断没有错位。

## 攻击链与解题流程

### Step 1 归一化输入

**目的**：把任意封装（日志、pcap、csv、二进制）压成"一行一条 NMEA 语句"的干净流，并丢掉解析不了的行。
**命令**：
```bash
grep -aoE '!(AI|BS|AB|SA)VD[MO],[^*]+\*[0-9A-Fa-f]{2}' ais.log > clean.nmea
wc -l clean.nmea; head -2 clean.nmea
```
**失败分支**：一条都没命中说明载荷不在文本层，改用 `strings -n 18` 粗提，或对二进制走 `AIS-catcher -r raw.ais -o nmea` 回放；若仍为空，回到 pcap 用 `tshark -r x.pcap -T fields -e data.data` 看是否为自定义封装。

### Step 2 校验与分片重组

**目的**：剔除截断/篡改语句，把类型 5 这类双片报文拼回完整位串。
**命令**：
```bash
python3 - <<'PY'
import re
ok = [l.strip() for l in open('clean.nmea') if l.strip()]
def cs(s):
    b = s[1:s.index('*')]; x = 0
    for c in b: x ^= ord(c)
    return f"{x:02X}"
good = [l for l in ok if cs(l) == l[-2:].upper()]
print(f"total={len(ok)} good={len(good)}")
PY
```
**失败分支**：校验通过率极低且文件里全是单句，检查是否整行被 `\r` 之外的分隔符污染（例如 csv 引号包裹），先 `tr -d '"'`；若通过率正常但仍有大片报错，说明存在非 AIS 的 `$GPGGA` 等 GPS 语句，用正则收紧到 `VD[MO]`。

### Step 3 位域解析与类型分派

**目的**：按消息类型选取字段表，解出 MMSI、坐标、速度、船名等结构化字段。
**命令**：
```bash
python3 - <<'PY'
import sys; sys.path.insert(0, '.')
from ais import to_bits
p = "15NPOOPP00o?b=bE`1WtB?w042MB"
b = to_bits(p)
print("type", int(b[0:6], 2), "mmsi", int(b[8:38], 2), "sog", int(b[50:60], 2) / 10.0)
PY
```
**失败分支**：解出的 MMSI 不满 9 位或类型号大于 27，先打印 bit 串长度核对是否 168；长度对但字段错，检查是否误把填充位算在头部，或载荷里混入了 `!` 之后的前导空格。

### Step 4 文本字段与隐藏数据挖掘

**目的**：从船名、目的港、呼号、厂商 ID 这些弱校验自由文本里找出被塞入的 flag 或提示。
**命令**：
```bash
python3 - <<'PY'
from collections import Counter
import re
txt = open('clean.nmea').read()
# 只看类型 5/24 的长片段，人工确认后用脚本的 text() 解
cands = re.findall(r'[A-Z0-9@ ]{8,}', txt)
for c in Counter(cands).most_common(20):
    print(c)
PY
```
**失败分支**：文本字段全是 `@@@@` 说明该片不是首片或解码起点错位；若字段正常但没有可读串，改用位平面分析——把 120 bit 按 6 bit 重新分组，检查是否有字段被整体移位 2-4 bit。

### Step 5 轨迹重建与时间线结论

**目的**：把散点变成带绝对时间的航迹，用异常点（瞬移、静默、克隆）支撑最终结论。
**命令**：
```bash
python3 - <<'PY'
rows = []
for ln in open('clean.nmea'):
    b = to_bits(ln.split(',')[5])
    if int(b[0:6], 2) not in (1, 2, 3): continue
    lon = int(b[61:89], 2); lat = int(b[89:116], 2)
    if lon >> 27: lon -= 1 << 28
    if lat >> 26: lat -= 1 << 27
    rows.append((int(b[8:38], 2), lat/600000.0, lon/600000.0, int(b[50:60], 2)/10.0))
print(len(rows), rows[:3])
PY
```
**失败分支**：坐标落在南极或 0,0 附近，说明保留值没剔除，先过滤 `lon==181 or lat==91`；若坐标正常但轨迹乱序，用 pcap 时间戳重排而不是文件顺序。

## 常见变体与绕过

- **AIVDO 自船报文**：机制是把本船数据也走同一套封装；判据是 talker 为 `AIVDO` 而字段布局与 `AIVDM` 逐字节一致。
- **岸台/中继前缀**：`!BSVDM`、`!ABVDM` 等改的是 talker，载荷不变；判据是拆分后第 5 字段仍是合法 6 位 ASCII 字符集。
- **二进制 `.ais` 封装**：AIS-catcher 等工具保存的原始帧；判据是 `file` 报 data、`grep AIVDM` 无命中而 `strings` 有。
- **超长载荷**：私有厂商把 424 bit 之外追加自定义位；判据是长度大于 424 且前 424 bit 解出的字段全部自洽。
- **9 位 ASCII 变体**：个别军标/实验链路用 9 bit 字符；判据是按 6 bit 解出的类型号始终大于 27 或 MMSI 不满 9 位。
- **CSV/JSON 二次包装**：字段被提前解好但单位不同；判据是 `lat` 量级在 ±90 而非 ±54000000。
- **时间戳被改写**：为构造时间线故意改 second 字段；判据是同一 MMSI 相邻报文时间回退但序号递增。
- **坐标精度替换**：把 1/10000 分改成 1/10000 度；判据是解出的点在海上但离岸数千公里、且整批偏移量恒定。
- **克隆 MMSI**：两条轨迹共享同一 MMSI 但船名不同；判据是类型 5 的 shipname 字段冲突。
- **填充位欺骗**：把填充位写成 5 掩盖末尾数据；判据是去掉填充后末尾字段仍是合法字符。
- **flag 塞进 IMO/呼号**：字母数字混合且不符合校验位规则；判据是 IMO 校验失败但字符串可读。

## 工具与脚本模板

- `gpsdecode -j < x.nmea`：gpsd 自带，直接把 AIS 语句转 JSON，`-u` 输出未缩放的原始整数，便于核对位域。
- `pyais`：`from pyais import decode; decode(*lines).asdict()`，支持多片一次传入，字段名与 ITU 文档对齐。
- `libais`：C++/Python 双实现，`ais.decode(payload, fill_bits)` 返回字典，对类型 5 的文本字段处理最稳。
- `AIS-catcher`：`AIS-catcher -r raw.ais -o nmea` 做二进制回放，`-G` 起 UDP 网关模拟器。
- `aisdeco2`：命令行解码器，适合批量把 `.nmea` 转 csv。
- `tshark -r x.pcap -Y "tcp.port==10110" -T fields -e tcp.payload`：从 pcap 直接取网关流。
- `awk -F, 'NF>=7{print $2,$3,$4}'`：快速统计分片结构，找双片报文。
- `sort | uniq -c`：对 MMSI 计数，识别只有一两条报文的孤立目标。
- `sqlite3 ais.db`：把解出的字段入库，用 SQL 做轨迹窗口函数与异常筛选。
- `folium` / `QGIS`：把经纬度画到地图上，瞬移与静默一眼可见。
- `binwalk -e`：遇到固件或容器格式时先看有没有内嵌 `.nmea` 段。
- `xxd | grep -i 1b4c`：在二进制里找非文本封装痕迹的通用手法。

最小可用解码脚本（仅依赖标准库，直接吃 `clean.nmea`）：

```python
import sys
from collections import defaultdict

SIXBIT = "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_ !\"#$%&'()*+,-./0123456789:;<=>?"

def to_bits(p):
    return "".join(f"{(lambda v: v - 8 if v > 40 else v)(ord(c) - 48):06b}" for c in p)

def s(b, st, w):
    v = int(b[st:st + w], 2)
    return v - (1 << w) if v >> (w - 1) else v

def text(b, st, w):
    return "".join(SIXBIT[int(b[i:i+6], 2)] for i in range(st, st + w, 6)).strip().strip('@')

def attach(lines):
    out = defaultdict(str)
    for ln in lines:
        f = ln.strip().split(',')
        if len(f) < 7: continue
        key = (f[0], f[3]) if f[3] else (f[0], f[2])
        out[key] += f[5]
    return list(out.values())

for payload in attach(open(sys.argv[1])):
    b = to_bits(payload)
    t = int(b[0:6], 2)
    if t in (1, 2, 3):
        print(t, int(b[8:38], 2), s(b, 89, 27) / 600000.0, s(b, 61, 28) / 600000.0, int(b[50:60], 2) / 10.0)
    elif t == 5:
        print(t, int(b[8:38], 2), text(b, 112, 120), text(b, 302, 120))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解出的 MMSI 是 7 位以内的数 | 起点按 0 而不是按 6 bit 消息类型后切分，或把填充位算进头部 | 打印 bit 串长度，先断言 168/424/160 再切字段 |
| 坐标落在南极 / 赤道零点 | 把保留值 181/91 当真实坐标，或除数是 10000 | 先过滤 `lon==181`、`lat==91`，换算统一除 600000 |
| 船名全是 `@@@@` | 解的不是首片，或 `strip('@')` 先于去空格执行 | 按片号升序拼接后再解，`strip()` 与 `strip('@')` 分两步 |
| 速度恒为 102.3 | 1023 是"不可用"保留值 | 判断 `raw == 1023` 直接置 None，不参与统计 |
| 校验全失败但肉眼可见是合法语句 | 行尾被追加空格/CR，或用了 CSV 引号包裹 | `strip()` 后重算，必要时 `tr -d '"\r'` |
| 双片报文解出乱码 | 两片之间插入了别船报文，按行号配对 | 以（talker, 序号）分组，禁止顺序两两配对 |
| 时间线跨天全错 | 只用了 6 bit 秒字段，缺日期 | 用类型 4 的完整 UTC 或 pcap 时间戳做锚点 |
| 同一船出现两条轨迹 | 多接收站重复上报，或被克隆 | 按 MMSI 分组后再按 1 秒窗口去重，看 shipname 是否冲突 |

验证：

- 验证：随机抽 5 条语句，`gpsdecode -j` 与自写脚本的 mmsi/lat/lon 完全一致，才算位域表正确。
- 验证：把一条类型 1 报文的比特长度断言为 168 且填充位为 0，输出无异常，才算切分起点正确。
- 验证：双片类型 5 重组后 shipname 是纯大写字母加 `@`，且末尾 `@` 数量与填充位一致，才算重组正确。
- 验证：轨迹上任意相邻两点的推算速度 ≤ 60 节，若超限必须能给出"这是伪造"的证据，才算时间线可信。
- 验证：全流程对同一份输入跑两遍输出逐字节一致，才算没有依赖字典序或随机哈希。

## 进阶方向

- 卫星 AIS（S-AIS）报文带 long-range 变体与 168 bit 之外的封装，值得单独做一次字段比对实验。
- VHF 空口原始采样需要用 GMSK 解调 + HDLC 去帧，可用 GNU Radio 流图复现，验证与网关文本的比特级一致性。
- 类型 21（助航标志）的名字字段长度可变，是研究变长报文边界处理的天然样本。
- 用类型 5 的 ETA 与吃水做一致性检验，可以量化"伪造船"的检测率，值得写个小评测。
- S-57/S-101 海图数据与 AIS 轨迹叠加，可验证"船是否真的在航道内"，比单纯看速度更可靠。
- NMEA 0183 的 `$GPGGA` 混流场景下，AIS 与 GPS 的时间基准差异（UTC vs 本地）值得做一次对时误差实验。

## 参考来源

- [AIVDM/AIVDO protocol decoding（gpsd 官方解码指南，Eric S. Raymond）](https://gpsd.gitlab.io/gpsd/AIVDM.html) — 位域表与保留值的权威来源（访问于 2026-12-13）
- [ITU-R M.1371 建议书：海上移动业务 AIS 技术特性](https://www.itu.int/rec/R-REC-M.1371/en) — 消息类型与字段定义的规范文本（访问于 2026-12-13）
- [gpsd 项目主页（含 gpsdecode 文档）](https://gpsd.gitlab.io/gpsd/) — 工具参数与 JSON 输出字段（访问于 2026-12-13）
- [pyais：Python AIS 报文解码库](https://github.com/M0r13n/pyais) — 多片解码与字段命名对照（访问于 2026-12-13）
- [libais：AIS 解码参考实现](https://github.com/schwehr/libais) — 类型 5/24 文本字段处理（访问于 2026-12-13）
- [AIS-catcher：AIS 接收与回放工具](https://github.com/jvde-github/AIS-catcher) — 二进制 `.ais` 与 NMEA 互转（访问于 2026-12-13）
- [NMEA 0183 标准（NMEA 协会）](https://www.nmea.org/) — 语句结构与校验规则（访问于 2026-12-13）
- [Automatic identification system（Wikipedia）](https://en.wikipedia.org/wiki/Automatic_identification_system) — MMSI 编号语义与信道划分（访问于 2026-12-13）
