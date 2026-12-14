---
title: "CTF Forensics - EVTX 二进制修补与事件注入"
categories: ["forensics"]
topics:
  - "BinXML 模板实例、替换数组与 chunk 内模板/字符串表"
  - "records CRC 与 chunk 头 CRC 的两层自洽及其破绽"
  - "注入事件的 provider/字段/时间戳矛盾清单"
  - "记录 ID、时间戳与文件头计数器的三角校验"
  - "修补工具留下的系统性指纹"
signals:
  - "chunk 头 records CRC 正确但记录区存在 8 字节未对齐空洞"
  - "同一 chunk 内两条记录引用同一模板偏移却替换数组长度不同"
  - "EventRecordID 增大而 TimeCreated 反而提前的记录"
  - "Security.evtx 中出现 Channel 为 Sysmon/Operational 的记录"
  - "Provider Name 与 Provider Guid 不匹配、或 Guid 为全零"
  - "4624 的 Keywords/Level/Opcode 与同版本真实样本不同构"
  - "文件头 next_record_id 与 chunk 内最大 ID 恰好相等但 $UsnJrnl 显示改写"
  - "同一 build 的两个 .evtx 模板偏移分布系统性错位"
load_when: "目标出现上述信号、需要判断该缺口如何制造或如何反推时加载本文"
---

# CTF Forensics - EVTX 二进制修补与事件注入

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2 / Server 2025 的 EVTX（BinXML 1.1 起模板化结构稳定），解析器以 libevtx 1.8+ 与 python-evtx 为准。
> **最后更新**：2026-12-14
> **覆盖**：BinXML 模板/字符串表的可校验点、两层 CRC 的伪造与破绽、注入事件的字段矛盾、ID 与时间戳的三角校验、修补工具的系统性指纹。
> **参考**：libevtx 格式文档、python-evtx 与 EvtxECmd 实现、Microsoft 事件架构文档（见文末参考来源）。
> **边界**：本文只写“改得动什么、改完哪里自相矛盾”；整通道删除与 1102/104 的语义在 `knowledge/forensics-evtx-record-deletion`，通用 EVTX 解析与时间线重建在 `knowledge/misc-evtx-forensics`，多源时间线归一在 `knowledge/misc-log2timeline`。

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

EVTX 的字节级篡改分两类：**删/改已有记录** 与 **注入新记录**。前者必须处理偏移与 CRC，后者必须处理模板与语义。两类都会在“结构自洽”与“语义自洽”之间留下至少一处不一致——因为改的人只关心其中一层。

| 现象 | 说明 | 优先核对 |
| --- | --- | --- |
| records CRC 正确，但记录区有 8 字节对齐的空洞 | 只改了内容没收缩偏移 | chunk 头 0x2C 与 0x30 的差 |
| 两条记录引用同一模板偏移，替换数组元素数却不同 | 模板被复用错，或模板表被重排 | 模板定义的 token 数与记录的替换项数 |
| `EventRecordID` 增大而 `TimeCreated` 提前 | 注入时按“现在”取时间，插到了旧 ID 之后 | 该 chunk 内时间序列与相邻 chunk 的衔接 |
| Security 文件里出现 `Channel=Microsoft-Windows-Sysmon/Operational` | 复制记录时没改 `Channel`/`System` 字段 | `System/Channel` 与文件名、与 `Provider` 组合 |
| `Provider Name` 与 `Provider Guid` 不匹配，或 Guid 全零 | 手填字段时只填了名字 | 同 build 真实样本的 name↔guid 对照表 |
| 4624 的 `Keywords`/`Level`/`Opcode` 与同版本真实样本不同构 | 伪造者用模板默认值填充 | 与同通道同 EventID 的合法样本做字段分布对比 |
| `next_record_id` 恰好等于库内最大 ID+1，但 `$UsnJrnl` 显示文件被改写 | 过度自洽反而暴露：真实机器很少“正好对齐” | USN 时间与文件内最后一条事件时间的先后 |
| 同一 build 的两台机器模板偏移分布系统性错位 | 文件被工具整体重写，模板表重新排列 | 模板偏移直方图与基准机对比 |

补充的弱判据：`free_space_offset` 与文件物理大小的换算不整（正常应为 64 KB 的整数倍加 4 KB 头）；同一 provider 在相邻 chunk 的模板偏移完全一致而跨文件不一致（正常应当一致，因为模板按 chunk 建立、按需追加）。

## 核心知识点

### BinXML 不是黑盒：模板、替换数组与两张表

一条 EVTX 记录 = 记录头 + BinXML 流。BinXML 的第一层是“模板定义”（`<?xml?>` 之外的二进制结构定义，含元素名、属性名、类型），第二层是“模板实例”（引用模板偏移 + 替换数组，数组里放具体值）。同一个 chunk 内，同一模板只定义一次，后续记录只写偏移。

- **模板表**：chunk 头尾部有 32 项 4 字节槽位，存模板定义相对 **chunk 起点** 的偏移，0 表示空槽。
- **字符串表**：64 项 4 字节槽位，存常用字符串（provider 名、通道名、计算机名）的偏移，用于压缩重复文本。
- **记录区**：从 chunk 内 0x200 开始，顺序追加，每条 8 字节对齐；记录之间没有分隔符，靠长度字段前进。

因此“注入一条记录”实际要做四件事：找到/伪造一个模板定义、写替换数组、把新记录追加到 0x2C 指向的位置、更新 0x2C/0x30/0x34 与头 CRC。任何一件偷懒都会留下结构性证据。

### 两层 CRC 与“修好”的三种破绽

EVTX 有两层校验：chunk 头 0x7C 的 CRC32 覆盖头前 120 字节；chunk 头 0x34 的 CRC32 覆盖 records 区（0x200 到 0x2C 指向的偏移）。文件头 0x7C 也有一个 CRC32，覆盖文件头前 120 字节。

重算这两层是**几分钟就能写出来的代码**，所以“CRC 对”不能证明未被修改，只能证明改的人不是脚本小子。真正难圆的是三件事：

1. **偏移链**：改记录长度后，后续记录要整体平移，`0x2C`、`0x30`、所有被引用的模板/字符串偏移都要跟着变；只改一条记录长度而不平移，会读出乱码或越界。
2. **计数链**：`first_event_record_number`/`last_event_record_number` 是 chunk 内的序号（从 1 开始），`first_event_record_id`/`last_event_record_id` 是全局 ID；注入后要同时维护四个值，且与文件头 `next_record_id` 对齐。
3. **语义链**：字段组合必须符合 provider 的 manifest。`Level`、`Task`、`Opcode`、`Keywords` 不是自由文本，取错组合的真实事件几乎不存在。

### 注入事件的字段矛盾清单

按“从外到内”的顺序检查，越靠外越容易发现：

| 层级 | 字段 | 常见破绽 |
| --- | --- | --- |
| 文件 | `Channel` 与文件名 | 在 `Security.evtx` 里写 `System` 通道的事件 |
| 系统 | `Provider Name` / `Guid` | 名字对、Guid 空；或 Guid 属于另一个 provider |
| 系统 | `EventID` / `Version` / `Qualifiers` | 版本号与 EventID 不匹配（同名事件在新旧版本间 version 不同） |
| 系统 | `Level` / `Task` / `Opcode` / `Keywords` | 用 0 填充；审计类事件的 `Keywords` 应为审计成功/失败位 |
| 系统 | `TimeCreated` / `EventRecordID` | 时间与 ID 的单调关系被破坏 |
| 系统 | `Computer` | FQDN 与 NetBIOS 风格混用；域机器缺域名后缀 |
| 执行 | `Execution ProcessID` / `ThreadID` | 指向的进程在该时刻不存在（可与 Sysmon 1/4688 对照） |
| 安全 | `Security UserID` | SID 与 `SubjectUserName` 不匹配；或 SYSTEM 事件带了普通用户 SID |
| 事件数据 | `SubjectLogonId` 等 | 与同时段 4624 分配的登录 ID 对不上 |

一个实用技巧：**用同版本机器的真实样本建字段分布**。对同一 `EventID`，统计 `Level/Task/Opcode/Keywords` 的取值组合，真实世界通常只有 1–3 种；伪造记录往往落在分布之外。

### 记录 ID、时间戳与文件头计数器的三角校验

三者本应互相约束，但约束是**统计性**的，不是严格的：

- `EventRecordID` 由文件头 `next_record_id` 单调分配，删除会造成断号，注入会造成“ID 与时间不匹配”。
- `TimeCreated` 在 chunk 内**通常**递增，但系统时钟调整、事件缓冲刷盘会造成少量乱序；因此“完全单调”本身可疑，“大量乱序”也异常。
- 每个 chunk 的 `first/last_event_record_id` 必须落在文件头 `first_chunk/last_chunk` 覆盖的区间内，且相邻 chunk 的 ID 区间**不能重叠**（重叠说明记录被搬运或复制）。

三角校验的具体做法：把全库记录按 ID 排序，检查 `TimeCreated` 的逆序对数量与幅度。真实日志的逆序对通常是个位数且幅度在秒级；注入记录造成的逆序往往是“分钟级、成簇出现”。

### 修补工具的自洽性破绽

工具化改写会留下**系统性**而非随机性的痕迹，这比单条记录的矛盾更有价值：

1. **模板表重排**：重写工具倾向按 provider 名排序或按首次出现顺序重建模板表，导致模板偏移分布与同 build 基准机整体错位。
2. **padding 归零**：真实记录之间的对齐填充常含上一代数据的残字节，工具重写后变成整齐的 `00`。
3. **`flags` 被清**：工具保存时通常写“干净”标志，而真实运行中的文件在被复制时往往带脏位（取决于采集方式）。
4. **`next_record_id` 取巧**：工具常把它设为“最大 ID+1”，而真实机器上它可能因清除、wrap、通道重建而与最大 ID 有偏差。
5. **时间戳精度**：工具生成的时间戳常是整秒或整毫秒，真实事件带 100 ns 级尾数。
6. **字符串表冗余**：工具重写后可能出现无引用的字符串表项，或同一字符串重复入表。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| EVTX BinXML 1.1（Vista 起） | 模板化结构稳定，工具生态成熟 | 仍有效，未出现结构级变更 |
| 4 KB 头 + 64 KB chunk 固定布局 | 偏移可预测，重写成本低 | 未变 |
| `wevtutil im/epl` 导入导出 | 提供“合法”注入路径，但会重排 ID | 未变，仍是低痕迹注入的首选 |
| python-evtx 1.x / libevtx 1.8+ | 解析侧容忍部分损坏，改写侧能力有限 | 改写仍需自研或专用工具 |
| Win10 起的事件字段扩展（`EventData` 命名空间） | 新旧模板混用，伪造更易露馅 | 需按 build 建字段基线 |
| 2024–2026 检测侧重心转向“跨源一致性” | 单文件自洽不再有说服力 | 单纯改 CRC 的手法价值持续下降 |
| Win11 24H2 / Server 2025 | 未见公开的 EVTX 结构变更 | 按 22H2 同构处理，异常以实测为准 |

## 攻击链与解题流程

### Step 1 固定原始基线：哈希、副本与统计指纹

**目的**：任何改写都要先有一份“未改”的参照。基线不只是哈希，还包括记录数、ID 区间、模板偏移分布。

**命令**：

```powershell
Get-FileHash C:\Windows\System32\winevt\Logs\Security.evtx -Algorithm SHA256
wevtutil epl Security C:\case\Security-orig.evtx
python evtx_stats.py C:\case\Security-orig.evtx > C:\case\baseline.txt
Get-WinEvent -LogName Security -MaxEvents 1 | Format-List *
```

**失败分支**：`epl` 失败说明服务异常或通道被禁用，改从卷影副本取；`Get-WinEvent` 返回空但文件有几十 MB，说明通道注册被改，需先核对注册表里的 `Channel` 配置再谈改写。

### Step 2 解析可改点：模板、字符串与记录边界

**目的**：确定目标记录属于哪个模板、替换数组有几项、改长度会不会触发整体平移。

**命令**：

```powershell
python -m Evtx.Evtx C:\case\Security-orig.evtx > C:\case\dump.txt
python evtx_dump.py C:\case\Security-orig.evtx --record 12345 --raw > rec.bin
xxd -g1 -l 256 rec.bin
```

**失败分支**：解析器报 `Invalid template instance`，说明原文件已损坏或模板偏移越界（可能已被前一手改过）；此时不要基于它做增量修改，改为从相邻 chunk 或 collector 副本重建基线。

### Step 3 构造目标记录并做字段一致性检查

**目的**：在落盘前把语义层圆上，避免“结构对、语义错”。

**命令**：

```powershell
# 用同 build 的真实样本做字段分布对照
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 200 |
  Group-Object Level,Task,Opcode,Keywords | Sort-Object Count -Descending
# 确认 provider name↔guid 对应
wevtutil gp Microsoft-Windows-Security-Auditing | Select-String "GUID"
```

**失败分支**：目标 EventID 在本机样本量为 0（例如该审计子类未开启），无法建分布，只能退化为“manifest 合法性”检查；此时伪造的字段组合即便合法，也会因“本机从未出现过该 EventID”而显得突兀。

### Step 4 重算 CRC 与计数器并落盘

**目的**：把结构层圆上：两层 CRC、四个 chunk 计数、文件头 `next_record_id`、`last_chunk`。

**命令**：

```powershell
python evtx_patch.py --in C:\case\Security-orig.evtx --out C:\case\Security-new.evtx `
  --op inject --after-id 12345 --record rec.bin
python evtx_verify.py C:\case\Security-new.evtx
wevtutil qe C:\case\Security-new.evtx /f:xml /c:5
```

**失败分支**：`wevtutil qe` 报“文件损坏”而自研校验通过，说明 BinXML 层不合法（模板 token 数、替换数组类型、命名空间）；Event Viewer 打不开是强信号——它对 BinXML 的校验比多数第三方库严格。

### Step 5 交叉验证与破绽自查

**目的**：站在取证方角度，用独立数据源反打自己的改写。

**命令**：

```powershell
# 与 USN、与 collector 副本、与 Sysmon 做三方对照
fsutil usn readjournal C: csv | Select-String "Security.evtx"
wevtutil qe ForwardedEvents /q:"*[System[EventRecordID>12340]]" /f:xml | Select-Object -First 5
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 20
```

**失败分支**：三方都对不上时，问题通常不在记录本身而在“时间窗”：注入记录的时间落在没有其他活动的深夜，会异常显眼；此时要么放弃该时间点，要么连同时段的其他通道一起伪造（成本急剧上升，且更容易在跨源一致性上翻车）。

## 常见变体与绕过

1. **删除 + 注入置换**：先删 1102 再插一条假 4624。破绽在 1102 删除后 `next_record_id` 不归 1，与“清除”语义矛盾。
2. **原地改字段（等长替换）**：只改 IP、用户名等等长字符串，不动长度与偏移，只重算 CRC。破绽在语义：新值与同时段其他事件、与 DNS/网络日志不一致。
3. **新增模板注入**：为伪造事件单独建模板，塞进空闲槽位。破绽在模板表：32 槽位若被占满，或新模板偏移与已有记录冲突，解析时出现“同偏移不同定义”。
4. **跨 chunk 搬运记录**：把一条记录从 A chunk 移到 B chunk。破绽在四个计数器：B 的 `first/last_event_record_number` 与 ID 区间不匹配，A 出现空洞。
5. **整体时间平移**：把所有 `TimeCreated` 统一加偏移，制造“事件发生在别的时间”。破绽在跨源：文件系统时间、网络日志、下游 collector 的时间不跟着动。
6. **伪造 1102 掩盖真删除**：插一条 1102 解释“日志为什么变短”。破绽在 1102 的 `SubjectLogonId`/`SubjectUserName` 与同时段 4624、`ProcessId`/`ProcessName` 的组合。
7. **`wevtutil im` 合法导入**：用外部 `.evtx` 覆盖通道。没有 1102，但导入后记录 ID 会重排，`next_record_id` 与本机历史断层。
8. **只改 `Computer` 伪造来源主机**：把一台机器的日志伪造成另一台。破绽在 `Computer` 风格（FQDN/NetBIOS）、机器 SID、以及与该主机网络日志的对应关系。
9. **批量高频注入淹没真实记录**：用大量低价值事件把目标记录挤出 chunk（配合 wrap）。破绽在事件频率分布：短时间内同类事件密度远超基线。
10. **用旧版工具重写**：老工具生成的 padding、时间精度、模板排序与新版本 Windows 不一致，形成“版本指纹错配”。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `python-evtx` | 解析记录与 BinXML，验证模板实例 | 是 |
| `libevtx`（`evtxinfo`/`evtxexport`） | 结构化导出，容忍部分损坏 | 是 |
| `EvtxECmd` | 批量 CSV 化，便于做字段分布统计 | 是 |
| `omerbenamram/evtx` | Rust 解析器，适合做高性能批量校验 | 是 |
| `wevtutil qe/epl/im` | 查询、导出、导入（导入即合法注入路径） | `qe`/`epl` 只读 |
| `Event Viewer` | 用微软自己的 BinXML 校验器做交叉验证 | 是 |
| `plaso` / `log2timeline` | 把改写后的记录并入全盘时间线看破绽 | 是 |
| `xxd` / HxD | 字节级比对与偏移核对 | 是 |
| `zlib.crc32`（Python 标准库） | 重算两层 CRC | 是 |
| `Get-FileHash` | 基线哈希 | 是 |
| `fsutil usn readjournal` | 证明文件被改写的时间点 | 是 |
| `EVTX-ATTACK-SAMPLES` 样本库 | 提供真实字段组合做对照 | 是 |

内置脚本（只读）：对比“原始”与“修补后”两份 EVTX，定位差异落在头部、chunk 头还是记录区，并给出两份文件的 CRC/计数状态，用于判断改写是工具化的还是手工的。

```python
#!/usr/bin/env python3
# evtx_diff.py —— 只读对比两份 EVTX，定位差异区域并报告 CRC/计数状态
# 用法: python evtx_diff.py orig.evtx patched.evtx
import struct
import sys
import zlib

CHUNK = 0x10000
HEADER = 0x1000


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def state(path):
    d = open(path, "rb").read()
    if d[:8] != b"ElfFile\x00":
        sys.exit(f"{path}: not an EVTX file")
    info = {
        "size": len(d),
        "chunks": (u64(d, 0x08), u64(d, 0x10)),
        "next_id": u64(d, 0x18),
        "flags": u32(d, 0x78),
        "hdr_crc_ok": (zlib.crc32(d[0:120]) & 0xFFFFFFFF) == u32(d, 0x7C),
        "chunk_crc": [],
    }
    lo, hi = info["chunks"]
    for ci in range(lo, hi + 1):
        base = HEADER + ci * CHUNK
        if d[base:base + 8] != b"ElfChnk\x00":
            info["chunk_crc"].append((ci, "bad magic"))
            continue
        last = u32(d, base + 0x2C)
        ok_h = (zlib.crc32(d[base:base + 120]) & 0xFFFFFFFF) == u32(d, base + 0x7C)
        ok_r = (zlib.crc32(d[base + 0x200:base + last]) & 0xFFFFFFFF) == u32(d, base + 0x34)
        info["chunk_crc"].append((ci, f"hdr={ok_h} rec={ok_r} end={last:#x} free={u32(d, base+0x30):#x}"))
    return d, info


def main(a, b):
    da, ia = state(a)
    db, ib = state(b)
    for k in ("size", "chunks", "next_id", "flags", "hdr_crc_ok"):
        print(f"{k:10s} A={ia[k]!s:<24} B={ib[k]!s}")
    for (ca, sa), (cb, sb) in zip(ia["chunk_crc"], ib["chunk_crc"]):
        if sa != sb:
            print(f"chunk {ca}: A[{sa}] B[{sb}]")
    # 差异聚簇：连续差异段长度 <= 16 字节通常是“改字段”，成百上千字节是“重写”
    n = min(len(da), len(db))
    diffs = [i for i in range(n) if da[i] != db[i]]
    if not diffs:
        print("no byte difference in common prefix")
        return
    clusters, start, prev = [], diffs[0], diffs[0]
    for i in diffs[1:]:
        if i - prev > 16:
            clusters.append((start, prev))
            start = i
        prev = i
    clusters.append((start, prev))
    print(f"diff bytes={len(diffs)} clusters={len(clusters)}")
    for s, e in clusters[:15]:
        region = "file-header" if s < HEADER else f"chunk {(s - HEADER)//CHUNK} +{(s - HEADER)%CHUNK:#x}"
        print(f"  [{s:#x}..{e:#x}] len={e-s+1} {region}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 认为 CRC 通过 = 未被改 | 工具重算两层 CRC 只需几行代码 | 用 ID/时间戳/模板偏移分布做结构校验 |
| 用 Event Viewer 能打开就排除篡改 | 只能证明 BinXML 合法，不证明语义真实 | 对比同 EventID 的字段分布 |
| 忽略 `next_record_id` | 注入后不更新文件头是最常见破绽 | 与库内最大 ID、chunk 计数三方对照 |
| 认为 ID 必须连续 | 清除、wrap、通道重建都会断号 | 看 `first_chunk/last_chunk` 与时间关系 |
| 把时区差异当篡改 | EVTX 存 UTC FILETIME，显示层才本地化 | 统一转 UTC 后再比 |
| 忽略模板表引用 | 同偏移不同定义，解析出乱码 | 解析时校验模板 token 数与替换数组长度 |
| 忘记 `free_space_offset` | 0x2C 与 0x30 之间出现空洞 | 空洞长度应与对齐填充一致 |
| 只比单文件不看同 build 基准 | 模板偏移系统性错位被漏掉 | 建“同 build 同通道”的偏移直方图 |

## 进阶方向

- **模板偏移直方图建模**：对同一 build、同一通道的真实文件统计模板偏移分布，改写文件会整体偏离（未验证在大样本下的稳定性）。
- **字段分布异常检测**：对每个 `EventID` 建 `Level/Task/Opcode/Keywords` 组合的先验，落在先验外的记录直接降权。
- **跨源一致性图**：把 EVTX 与 Sysmon、网络日志、文件系统时间建成约束图，单点伪造会引起多点不一致。
- **BinXML 规范化重写**：真正的“无缝”注入需要复用原模板、保持 padding 残字节、匹配时间戳精度——这是工具化与手工的分界线。
- **wrap 后的旧 chunk 恢复**：被复用的 chunk 在写满前仍保留上一代记录，可与当前文件做“两代对比”。
- **导入路径的合法性问题**：`wevtutil im` 生成的记录在 `EventRecordID` 重排、`Computer` 保留上有固定模式，可作为指纹库的一类（未验证跨版本一致性）。

## 参考来源

- [libevtx：Windows XML Event Log (EVTX) 格式文档](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc) （访问于 2026-12-14）
- [python-evtx：EVTX 解析实现（BinXML/模板）](https://github.com/williballenthin/python-evtx) （访问于 2026-12-14）
- [omerbenamram/evtx：Rust 实现的高性能 EVTX 解析器](https://github.com/omerbenamram/evtx) （访问于 2026-12-14）
- [EvtxECmd（Eric Zimmerman）：EVTX 批量解析](https://github.com/EricZimmerman/Evtx) （访问于 2026-12-14）
- [Microsoft Learn：wevtutil 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) （访问于 2026-12-14）
- [Microsoft Learn：Windows Event Log（WES API）](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log) （访问于 2026-12-14）
- [plaso：时间线工具文档](https://plaso.readthedocs.io/en/latest/) （访问于 2026-12-14）
- [MITRE ATT&CK T1070.004：File Deletion](https://attack.mitre.org/techniques/T1070/004/) （访问于 2026-12-14）
- [EVTX-ATTACK-SAMPLES：真实攻击样本库](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) （访问于 2026-12-14）
