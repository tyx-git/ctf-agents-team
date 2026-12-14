---
title: CTF Misc - Windows EVTX 取证：文件头、chunk、记录头与 BinXML
categories: ["misc"]
topics:
  - EVTX 文件头 4096 字节布局
  - chunk 对齐与校验和范围
  - 事件记录头 magic 0x2a2a
  - FILETIME 与 Unix 时间换算
  - BinXML 模板与替换数组
  - 1102 日志清除判据
signals:
  - evtx
  - elffile
  - elfchnk
  - filetime
  - binxml
  - "1102"
  - wevtutil
load_when: 附件是 .evtx 或疑似 Windows 事件日志二进制，需要用偏移硬解记录头、还原时间线或判断日志是否被清除时加载本篇。
---

# CTF Misc - Windows EVTX 取证：文件头、chunk、记录头与 BinXML

> **适用版本** EVTX major 3 / minor 1（Windows Vista 起至今）；Python 3.12（本机 3.12.6 实测）
> **最后更新** 2026-12-04
> **覆盖** 文件头字段偏移、chunk 结构、记录头与 FILETIME、BinXML 模板/替换数组、1102 判据与工具链
> **参考** 见文末「参考来源」，全部为微软文档与开源仓库地址

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

**第一信号**：文件头第 0–7 字节是 `ElfFile\0`；大小是 `4096 + n*65536`（1 个头 + n 个 chunk）；`strings -el` 能抽出 UTF-16LE 的 `EventID`、`Security`、`Microsoft-Windows-Security-Auditing`。

5 分钟检查命令（bash）：

```bash
xxd -l 96 chall.evtx                     # ElfFile\0 + header_size 0x1000
python3 -c "import struct,zlib;d=open('chall.evtx','rb').read();print(d[:8],len(d),(len(d)-0x1000)//0x10000,hex(struct.unpack_from('<I',d,0x20)[0]),struct.unpack_from('<I',d,0x7c)[0]==zlib.crc32(d[:0x78]))"
strings -el chall.evtx | grep -icE '1102|4624|4688'
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 前 8 字节不是 `ElfFile\0` | 被截断/加密/换了扩展名 | `xxd` 看是否 `regf`、`MZ`、zip 头 |
| 大小不是 `0x1000 + n*0x10000` | 尾部 chunk 被截断，常见于拷贝中断 | 只解完整 chunk：`(len-0x1000)//0x10000` |
| header crc 不匹配 | 头被改过（伪造 chunk 数/记录 id） | 以实际数据为准，忽略头部声明 |
| chunk 全 0 但记录 id 连续 | 记录被清零，属「清除日志」痕迹 | 查 1102、看 chunk flags、比对首末 id |
| `strings -el` 出现 1102 | Security 日志被清除过 | 定位该记录时间，看前后缺口 |

## 核心知识点

### 1. 文件头：4096 字节，有效字段都在前 0x80

| 偏移 | 长度 | 字段 | 取值 |
| --- | --- | --- | --- |
| 0x00 | 8 | magic | `45 6c 66 46 69 6c 65 00` = `ElfFile\0` |
| 0x08 / 0x10 | 8 / 8 | first / last_chunk_number | 0 / chunk 数 -1 |
| 0x18 | 8 | next_record_id | 下一条记录 id，可判是否被清空 |
| 0x20 | 4 | header_size | 0x1000 |
| 0x24 | 2 / 2 | minor_version / major_version | 1 / 3 |
| 0x28 | 2 / 2 | header_block_size / chunk_count | 0x1000 / chunk 数 |
| 0x78 / 0x7c | 4 / 4 | flags（bit0 dirty、bit1 full）/ checksum | `crc32(bytes[0:0x78])` |

`0x80`–`0xFFF` 为保留区。头部 checksum 只覆盖前 0x78 字节，所以改 flags 或 chunk 数后必须重算，否则出现「crc 不匹配」这一强提示。

### 2. chunk：0x1000 对齐，头 512 字节

第 n 个 chunk 起始于 `0x1000 + n*0x10000`，长度固定 0x10000。

| 偏移 | 长度 | 字段 |
| --- | --- | --- |
| 0x00 | 8 | `ElfChnk\0` |
| 0x08 / 0x10 | 8 / 8 | first / last_event_record_number |
| 0x18 / 0x20 | 8 / 8 | first / last_event_record_id |
| 0x28 | 4 | header_size（0x80） |
| 0x2c / 0x30 | 4 / 4 | last_event_record_data_offset / free_space_offset（下一条写入位置） |
| 0x34 | 4 | event_records_checksum |
| 0x78 / 0x7c | 4 / 4 | flags（0x1 dirty）/ checksum |
| 0x80 | 256 | 字符串表：64 × uint32 偏移 |
| 0x180 | 128 | 模板表：32 × uint32 偏移 |
| 0x200 | 变长 | 事件记录区 |

chunk checksum = `crc32(bytes[0:0x78] + bytes[0x80:0x200])`，**跳过**自己的 0x7c 字段。`free_space_offset - 0x200` 就是已用记录字节数，是判断「chunk 被清空」的直接证据。

### 3. 事件记录头：24 字节 + 尾部 size 副本

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 4 | magic | `2a 2a 00 00`，即 `0x00002a2a` |
| 0x04 | 4 | size | 整条记录长度，8 字节对齐 |
| 0x08 | 8 | record_id | 全局递增，从 1 开始 |
| 0x10 | 8 | written_time | FILETIME（UTC） |
| 0x18 | size-28 | BinXML | 事件体 |
| size-4 | 4 | size 副本 | 反向校验，与 0x04 不一致即损坏 |

一条 192 字节的记录（本机合成样本）：`2a2a0000 c0000000 01000000...`，size=0xc0，id=1，ft=`0x01DD9C6E2E1E0000`=134408448000000000 → 2026-12-04T08:00:00Z。

### 4. FILETIME 换算：只差一个常数

FILETIME = 自 1601-01-01T00:00:00Z 起的 100ns 计数。两个换算方向：

- `unix_seconds = ft // 10**7 - 11644473600`（11644473600 是 1601→1970 的秒数）
- `dt = datetime(1601,1,1,tz=utc) + timedelta(microseconds=ft//10)`

校验点：`134408448000000000` → `2026-12-04T08:00:00Z`；`134408502150000000` → `2026-12-04T09:30:15Z`。Windows 时间戳普遍超过 2^32，任何 32 位截断都会得到 1970 年附近的错值。

### 5. BinXML：模板 + 替换数组

事件体不是明文 XML，而是带替换槽的模板实例：`0x0c`（TemplateInstance）后接模板定义（16 字节 GUID + 数据长度），随后是**替换数组**：4 字节 count，然后每个值 4 字节 size + 1 字节 type。`size` 包含结尾的 UTF-16 NUL，因此字符串长度 = `size-1` 个字符；`size=0` 表示 null。

常用 token：`0x0f` 片段头、`0x01`/`0x41` 开元素、`0x02` 关开始标签、`0x03` 空元素、`0x04` 关元素、`0x05` 值文本、`0x06` 属性、`0x0d` 普通替换、`0x0e` 可选替换、`0x00` 结束。
常用 type：`0x01` UTF-16 串、`0x07` int32、`0x0b` real32、`0x0e` binary、`0x11` FILETIME、`0x13` SID、`0x15` hexint64。
同一模板在文件内被复用，因此「只改替换数组」就能伪造事件内容而不动结构——这是 EVTX 伪造的常见手法。

### 6. 1102 与「日志被清除」判据

`1102`（Security 通道，来源 `Microsoft-Windows-Eventlog`）意为「审核日志已被清除」，字段含 `SubjectUserName`、`SubjectDomainName`。System 通道对应事件是 `104`。清除动作由 `wevtutil cl Security` 或 `Clear-EventLog` 触发，会立即写入一条 1102 并重置记录编号。

判定组合（满足两条以上基本可确认）：

- 存在 1102/104 记录，且其后 `record_id` 从 1 重新开始。
- 清除前后的 1102 之间有 `4624`/`4634` 缺失（正常登录活动消失）。
- `next_record_id` 与现存最大 `record_id` 不符（差值 > 现存条数）。
- chunk 内 `free_space_offset` 回到 0x200（记录区被清空）而 `last_event_record_id` 仍是大数。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 格式层（EVTX 容器与 BinXML 的字节布局是否还这样规定）｜L2 实现层（python-evtx、libevtx、EvtxECmd 对新样本的解析行为）｜L3 工具/环境层（Windows 版本、PowerShell 7、binutils 的默认值）｜L4 题型层（硬解偏移题还剩多少、是否被「时间线还原」取代）；格式层从 Vista 至今没动，失效压力全在工具层。
- **L1｜EVTX 容器格式（major 3、minor 1）**：仍然成立。Windows 11 24H2（2024-10）与 Windows Server 2025 仍是 4096 字节文件头加 65536 字节 chunk 的布局，`ElfFile\0`、`ElfChnk\0`、记录头 `2a2a0000` 与 24 字节头结构未变，本文的偏移表可以直接用。
- **L1｜FILETIME 换算**：仍然成立。1601 纪元与 100ns 计数是 Win32 常量，`ft // 10**7 - 11644473600` 在 Python 3.12、3.13 上结果一致；超过 2^32 的时间戳必须按 64 位读，任何 32 位截断都会落到 1970 年附近的错值。
- **L1｜1102 事件语义**：条件可用。`wevtutil cl Security` 仍会写 1102 并重置记录编号，但现代默认策略是「写满覆盖最旧」而不是清空，chunk 被整体清零的样本更多来自出题人手工构造；判据要把 `next_record_id` 与现存最大 id 一起看，单看一条 1102 不足以定案。
- **L2｜BinXML 模板与替换数组**：仍然成立。`0x0c` 模板实例、4 字节 size 加 1 字节 type 的替换槽结构在 Windows 10、11 全系一致，只改替换数组就能伪造事件内容，这也是 EVTX 伪造题的主要入口；同一模板在文件内复用，改一处会影响多条记录。
- **L2｜`python-evtx`**：条件可用。它的 `evtx_dump.py` 仍能把记录转成 XML，但对损坏 chunk 的容错差，遇到截断文件要退回本文的偏移硬解；库本身更新缓慢，Python 3.13 环境里建议锁版本或直接抄它的 BinXML 解析逻辑。
- **L3｜PowerShell 7 的 `Clear-EventLog`**：已失效。PowerShell 7.4 LTS（2023-11）与 7.5（2025-01）只保留 `Get-WinEvent`，`Clear-EventLog` 仅存在于 Windows PowerShell 5.1；要复现清除行为得用 `wevtutil cl`，脚本里按旧 cmdlet 写的会直接 CommandNotFound。
- **L3｜`strings -el` 与 binutils**：仍然成立。GNU binutils 2.4x 的 `strings -el` 仍按 UTF-16LE 抽串，是五分钟内判断 1102、4624 是否存在的最快手段；注意 musl 或 BSD 工具链的 `strings` 没有 `-e` 选项，跨平台脚本要退回 Python 手工解码。
- **L3｜日志轮转与 EDR 采集**：窗口收窄。`AutoBackup` 产生的 `Archive-Security-*.evtx` 仍会保留旧 chunk，但 2023 年后的云托管与 EDR 会先一步把原文件搬走、压缩或转成 JSON，取证前先确认手里是原始 `.evtx` 而不是导出件。
- **L4｜题型重心**：仍然成立。2023 年后 EVTX 题更多是「给一批日志还原时间线、判断是否被清除」，纯手撕 chunk 的题变少；先上 EvtxECmd 一类工具出 CSV，再对异常记录按本文偏移复核，是最省时的路线。
- **验证**：跑 `python3 -c "import struct;d=open('chall.evtx','rb').read();print(d[:8],len(d),(len(d)-0x1000)//0x10000,hex(struct.unpack_from('<I',d,0x7c)[0]))"`，magic、长度整除、头校验和三条都应命中；再用 `python3 -c "import evtx;print(evtx.__file__)"` 确认解析库可用，两条都过才动手解记录。

## 攻击链与解题流程

### Step 1：验证容器完整性

```bash
python3 -c "import struct,zlib;d=open('chall.evtx','rb').read();print('magic',d[:8],'len',len(d),'crc',hex(struct.unpack_from('<I',d,0x7c)[0]),hex(zlib.crc32(d[:0x78])))"
```

**前提**：文件完整下载，未被二次压缩。
**失败分支**：magic 不是 `ElfFile\0` → 试 `regf`（注册表 hive）、`MSCF`(CAB)、`PK\x03\x04`(zip)；crc 不等但结构可解 → 按实际数据继续，最后记录「头部被篡改」。

### Step 2：按 chunk 抽记录

```bash
python3 -c "
import struct; d=open('chall.evtx','rb').read(); n=(len(d)-0x1000)//0x10000
print(*[(i,d[0x1000+i*0x10000:0x1008],struct.unpack_from('<I',d,0x1030+i*0x10000)[0]) for i in range(n)],sep='\n')"
```

**前提**：文件长度是 `0x1000+n*0x10000`；末 chunk 可能不满但仍是 0x10000。
**失败分支**：某 chunk magic 乱码 → 该 chunk 损坏，跳过并检查 `flags`；记录区第一条不是 `2a2a` → 起点不是 0x200，按 `free_space_offset` 反向扫描 `2a2a 0000`。

### Step 3：解记录头并转 UTC

```bash
python3 -c "
import struct; from datetime import datetime,timedelta,timezone
E=datetime(1601,1,1,tzinfo=timezone.utc); d=open('chall.evtx','rb').read()[0x1000:]; off=0x200
while d[off:off+4]==b'\x2a\x2a\x00\x00':
    _,size,rid,ft=struct.unpack_from('<IIQQ',d,off)
    print(rid,size,(E+timedelta(microseconds=ft//10)).strftime('%Y-%m-%dT%H:%M:%SZ')); off+=size"
```

**前提**：记录区连续、无中间空洞。
**失败分支**：输出条数为 0 → 起点不是 0x200，改用 Step 2 的 `free_space_offset` 反推；时间全部相同 → 该文件由脚本批量伪造（合成样本常把 written_time 写成常量）。

### Step 4：定位关键事件

```bash
strings -el chall.evtx | grep -cE '1102'; strings -el chall.evtx | grep -E '4624|4688' | head -3
```

**前提**：记录内字符串以 UTF-16LE 明文存放（BinXML 的替换值）。
**失败分支**：`strings` 抽不到 → 内容被压缩或纯二进制类型（SID、hexint64），改用 `python-evtx` 的 `evtx_dump.py` 转 XML 后 grep。

### Step 5：交叉验证清除行为

```bash
python3 -c "import struct;d=open('chall.evtx','rb').read();c=d[0x1000:];print('next',struct.unpack_from('<Q',d,0x18)[0],'first',struct.unpack_from('<Q',c,0x18)[0],'last',struct.unpack_from('<Q',c,0x20)[0],'free',hex(struct.unpack_from('<I',c,0x30)[0]))"
```

**前提**：至少一个 chunk 完整。
**失败分支**：`first_id=1` 且 `free_off=0x200` → 记录全被清空，只能从 1102 之前残留的 chunk 或 `$MFT` 未分配簇恢复。

## 常见变体与绕过

| 变体 | 特征 | 处理 |
| --- | --- | --- |
| chunk 被清零 | 记录区全 0，头保留 | 用 `next_record_id` 与现存最大 id 的差值证明被清 |
| 头部伪造 | chunk_count/next_id 与真实数据不符 | 以扫描到的实际 chunk 与记录为准 |
| 单条记录损坏 | size 与尾部副本不一致 | 按尾部副本或 `2a2a` 重新同步 |
| dirty flag = 1 | 文件未正常关闭，可能含半写记录 | 逐条校验 size 后再解码 |
| 轮转副本 | `Security.evtx.old`、`Archive-Security-*.evtx` | 全部纳入时间线，注意 id 会重叠 |

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| python3 | 3.12.6（本机实测） | 系统自带，`python3 --version` |
| wevtutil | Windows 10/11 内置 1.0（**本机未实测**，非 Windows 目标） | `wevtutil /?`，无需安装 |
| python-evtx | 0.7.4（**本机未实测**，无网） | `pip install "python-evtx==0.7.4"` |
| EvtxECmd | 2024.3（**本机未实测**） | `dotnet tool install --global EvtxECmd` |
| Chainsaw | 2.9.1（**本机未实测**） | `cargo install chainsaw` 或用 GitHub Release 二进制 |

Windows 侧常用命令（bash 记录形式，实际在 cmd/PowerShell 执行）：

```bash
wevtutil qe Security /f:text /q:"*[System[(EventID=1102)]]" /c:5   # 最近 5 条清除记录
wevtutil gli Security                                               # 记录数、最旧/最新时间
wevtutil epl Security backup.evtx                                   # 导出快照
EvtxECmd.exe -f Security.evtx --csv . --csvf sec.csv                # 转 CSV
python3 evtx_dump.py Security.evtx > sec.xml                        # python-evtx 转 XML
```

### 最小可复现示例

```python
#!/usr/bin/env python3
# demo.py —— 合成 EVTX（文件头 + chunk + 2 条记录）再解析回来：magic/offset/FILETIME→UTC
import struct
import zlib
from datetime import datetime, timedelta, timezone

FT = datetime(1601, 1, 1, tzinfo=timezone.utc)          # FILETIME 原点
HDR, CHUNK = 0x1000, 0x10000


def to_ft(dt):
    return int((dt - FT).total_seconds() * 10_000_000)


def from_ft(ft):
    return FT + timedelta(microseconds=ft // 10)


def record(rid, dt, event_id):
    body = f"<Event><System><EventID>{event_id}</EventID><Channel>Security</Channel></System></Event>".encode("utf-16-le")
    size = 24 + len(body) + 4
    size += (-size) % 8                                 # 记录 8 字节对齐
    r = bytearray(size)
    struct.pack_into("<IIQQ", r, 0, 0x00002A2A, size, rid, to_ft(dt))
    r[24:24 + len(body)] = body
    struct.pack_into("<I", r, size - 4, size)           # 尾部重复 size，反向校验用
    return bytes(r)


def evtx(recs):
    h = bytearray(HDR)
    h[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQ", h, 0x08, 0, 0, len(recs) + 1)      # 首/末 chunk 号、下一条记录 id
    struct.pack_into("<IHH", h, 0x20, HDR, 1, 3)                # header_size、minor 1、major 3
    struct.pack_into("<HH", h, 0x28, HDR, 1)                    # block size、chunk 数
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[0:0x78])))
    c = bytearray(CHUNK)
    c[0:8] = b"ElfChnk\x00"
    struct.pack_into("<QQQQ", c, 0x08, 1, len(recs), 1, len(recs))
    struct.pack_into("<I", c, 0x28, 0x80)                       # chunk 头 128 字节
    off = 0x200                                                 # 0x80..0x1FF 是串表与模板表
    for r in recs:
        c[off:off + len(r)] = r
        off += len(r)
    struct.pack_into("<III", c, 0x2C, off - len(recs[-1]), off, zlib.crc32(b"".join(recs)))
    struct.pack_into("<I", c, 0x7C, zlib.crc32(bytes(c[0:0x78]) + bytes(c[0x80:0x200])))
    return bytes(h) + bytes(c)


data = evtx([record(1, datetime(2026, 12, 4, 8, 0, 0, tzinfo=timezone.utc), 4624),
             record(2, datetime(2026, 12, 4, 9, 30, 15, tzinfo=timezone.utc), 1102)])
open("synthetic.evtx", "wb").write(data)
ch = data[HDR:]
print("文件大小", len(data), "首 8 字节", data[0:8], "hdr=0x%x next_id=%d major=%d minor=%d" %
      (struct.unpack_from("<I", data, 0x20)[0], struct.unpack_from("<Q", data, 0x18)[0],
       struct.unpack_from("<H", data, 0x26)[0], struct.unpack_from("<H", data, 0x24)[0]))
print("header crc 0x%08x == 计算值 0x%08x" % (struct.unpack_from("<I", data, 0x7C)[0], zlib.crc32(data[0:0x78])))
print("chunk magic", ch[0:8], "record id 范围",
      struct.unpack_from("<Q", ch, 0x18)[0], "-", struct.unpack_from("<Q", ch, 0x20)[0])
off, n, eids = 0x200, 0, []
while ch[off:off + 4] == b"\x2a\x2a\x00\x00":
    magic, size, rid, ft = struct.unpack_from("<IIQQ", ch, off)
    tail = struct.unpack_from("<I", ch, off + size - 4)[0]
    eid = int(ch[off + 24:off + size - 4].decode("utf-16-le").split("<EventID>")[1].split("<")[0])
    eids.append(eid)
    print(f"rec#{n} magic=0x{magic:04x} size={size} tail={tail} id={rid} ft={ft} "
          f"-> {from_ft(ft).strftime('%Y-%m-%dT%H:%M:%SZ')} event_id={eid}")
    off += size
    n += 1
print("records", n, "free_off=0x%x" % struct.unpack_from("<I", ch, 0x30)[0],
      "| 1102 判据:", "命中 1102 -> 日志曾被清除" if 1102 in eids else "无 1102")

# 期望输出:（本机 python3 3.12.6 实跑，逐字复制）
# 文件大小 69632 首 8 字节 b'ElfFile\x00' hdr=0x1000 next_id=3 major=3 minor=1
# header crc 0x867aeb26 == 计算值 0x867aeb26
# chunk magic b'ElfChnk\x00' record id 范围 1 - 2
# rec#0 magic=0x2a2a size=192 tail=192 id=1 ft=134408448000000000 -> 2026-12-04T08:00:00Z event_id=4624
# rec#1 magic=0x2a2a size=192 tail=192 id=2 ft=134408502150000000 -> 2026-12-04T09:30:15Z event_id=1102
# records 2 free_off=0x380 | 1102 判据: 命中 1102 -> 日志曾被清除
```

合成样本用 UTF-16LE 明文 XML 代替真实 BinXML（真实文件需按 §核心 5 解模板与替换数组），但**头结构与偏移完全一致**，解析代码可直接套用到真实 `.evtx`。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 记录循环一条都读不到 | 记录起点不是 0x200（漏了串表/模板表） | 打印 `free_space_offset`，应在 0x200..0x10000 |
| size 越界 | 用大端解或少减 4 字节尾部副本 | size 字段小端；末条记录 size 必须等于 `free_off - off` |
| 时间差 8 小时 | 把 FILETIME 当本地时间 | 换算后直接按 UTC 输出，显示时再转时区 |
| chunk checksum 恒不匹配 | 用了整块 crc32 | 应为 `crc32(0:0x78 + 0x80:0x200)`，跳过 0x7c |
| 把 1102 当成「日志已满」 | 事件 id 记错 | 1102 是清除；1100 是服务关闭；104 是 System 通道清除 |

## 进阶方向

- 真实 BinXML 解析：按 0x0c 模板实例取 GUID/长度，再按替换数组的 size/type 还原每个字段，可完全脱离 python-evtx。
- chunk 级恢复：被清零的 chunk 用 `last_event_record_id` 与残留片段重组，或从 `$MFT` 未分配簇按 `2a2a` 特征 carve。
- 时间线重建与伪造检测：把 EVTX 与 `$UsnJrnl`、Prefetch、Amcache 合并（见 §misc-log2timeline），并比对 `written_time` 单调性、记录 id 与 chunk 边界一致性。

## 参考来源

- [MS-EVEN6: EventLog Remoting Protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/) 访问于 2026-12-04
- [python-evtx 源码（EVTX 结构参考实现）](https://github.com/williballenthin/python-evtx) 访问于 2026-12-04
- [libevtx 文档（chunk/记录布局）](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20Event%20Log%20(EVTX)%20format.asciidoc) 访问于 2026-12-04
- [wevtutil 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) 访问于 2026-12-04
- [EvtxECmd（Eric Zimmerman 工具）](https://github.com/EricZimmerman/Evtx) 访问于 2026-12-04
- [Chainsaw：EVTX 快速取证](https://github.com/WithSecureLabs/chainsaw) 访问于 2026-12-04
- [FILETIME 结构（微软文档）](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-filetime) 访问于 2026-12-04
- [Event 1102: The audit log was cleared](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102) 访问于 2026-12-04
