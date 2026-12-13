---
title: "CTF Forensics - Windows USN Journal 变更日志"
categories: ["forensics"]
topics:
  - "$Extend\\$UsnJrnl 的 $J/$Max 双流与稀疏布局"
  - "USN_RECORD_V2/V3/V4 头部逐字段偏移"
  - "Reason/SourceInfo 位掩码与事件组合语义"
  - "FileReferenceNumber 到 $MFT 记录与路径还原"
  - "日志截断/重建判据与解析脚本"
signals:
  - "分区中出现 $Extend 目录与其下的 $UsnJrnl 系统文件"
  - "fsutil usn queryjournal 输出 Usn Journal ID / First Usn / Lowest Valid Usn"
  - "二进制中出现 60 字节定长记录头与 0x0002 版本号"
  - "出现稀疏流 $UsnJrnl:$J，逻辑大小远大于物理占用"
  - "题面要求还原文件被删除前的最后路径或改名历史"
  - "需要把一串 8 字节 FileReferenceNumber 还原成文件名"
load_when: "拿到 NTFS 镜像或 $J 流，需要还原文件创建/删除/改名时间线时加载本文"
---

# CTF Forensics - Windows USN Journal 变更日志

> **适用版本**：NTFS 3.1（Windows 2000 起提供 USN Journal）；V2 记录自 Vista 起为默认，V3 自 Win8/2012 起出现，V4 用于 ReFS 范围跟踪
> **最后更新**：2026-12-13
> **覆盖**：`$Extend\$UsnJrnl` 布局、V2/V3/V4 头部偏移、Reason 位掩码、FRN 还原路径、截断与重建判据、被丢弃记录的雕刻
> **参考**：MS-FSCC、Microsoft winioctl USN_RECORD 文档、libyal libfsntfs、Eric Zimmerman MFTECmd、dfir_ntfs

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

**判读清单（看到 X 说明 Y）**

- 看到根目录下有 `$Extend` 且其子项含 `$UsnJrnl` → 该卷启用了变更日志；`$UsnJrnl` 有两个命名流，`$J` 是日志主体，`$Max` 是 32 字节配置块。
- 看到 `$UsnJrnl:$J` 逻辑大小是几 GB 而实际占用只有几 MB → 正常现象，它是稀疏文件，逻辑偏移就等于 USN 值，头部大片 0 不是损坏。
- 看到记录开头 `02 00 00 00 02 00 00 00`（RecordLength 后接 MajorVersion=2、MinorVersion=0）→ 典型的 USN_RECORD_V2，60 字节定长头。
- 看到 MajorVersion=3 → USN_RECORD_V3，FRN 变成 16 字节，头部 76 字节，继续按 60 字节解析会整体错位。
- 看到 MajorVersion=4 且头部远大于 76 字节 → ReFS 的范围跟踪记录（USN_RECORD_V4），多数解析器不认，需要单独处理。
- 看到 `Reason` 同时含 `0x100` 与 `0x80000000` → 创建后关闭，这是"文件被创建"最常见的一对；单看 `0x80000000` 只是关闭，不能证明创建。
- 看到相邻两条记录 `0x1000` 后跟 `0x2000` 且 FRN 相同 → 一次改名，前一条是旧名、后一条是新名，路径要以第二条为准。
- 看到 `Reason` 只有 `0x200` 没有 `0x80000000` → 删除标记已写入但句柄尚未关闭（或系统崩溃），文件可能还在。
- 看到 `SourceInfo` 非 0（如 `0x1`）→ 该变更由数据管理/复制类操作触发（碎片整理、备份代理），属于噪声，做时间线时应先标记。
- 看到 `Usn` 值在文件中不是单调递增 → 记录顺序被破坏或拼接了不同时期的碎片，必须按 `Usn` 排序而不是按文件偏移。
- 看到 `First Usn` 远大于 0 而 `Lowest Valid Usn` 也大于 0 → 日志已经绕过一圈，最早那段记录被丢弃，别声称"从系统安装起完整"。
- 看到 `Usn Journal ID` 与已知基线不同 → 日志被 `deletejournal` 后重建，USN 从 0 重新计数，这是强反取证信号。

**决策（看到 X → 下一步）**

- 只有 `$J` 流文件、没有完整镜像 → 直接上 `MFTECmd -f $J` 或 `dfir_ntfs`，但要先确认流是从偏移 0 完整导出，否则 USN 与偏移的对应关系会错。
- 有完整镜像 → 先 `fls -r` 定位 `$Extend`，用 `istat` 看 `$UsnJrnl` 的多个 `$DATA` 属性，确认 `$J` 的 inode-attr 组合再 `icat`。
- 需要"某文件被删除前的路径" → 找该文件最后一次 `0x200` 记录取 `FileName` + `ParentFileReferenceNumber`，再用父 FRN 去 `$MFT` 反查目录名。
- 需要"改名历史" → 把同一 FRN 的所有 `0x1000`/`0x2000` 记录按 `Usn` 排序，路径链就出来了；注意 FRN 复用会串到别的文件。
- 需要"某时间段发生了什么" → 用 `TimeStamp` 切窗口，但先用 `Usn` 与 `FirstUsn` 判断这段时间的记录是否还在日志里。
- 记录里 FRN 解析出的 `$MFT` 记录序列号对不上 → 该记录已被复用，路径不可靠，只能输出"曾用名 + 时间"。
- 日志为空或只有几条 → 先查 `$Max` 的 `MaximumSize`/`LowestValidUsn`，判断是"日志被关"还是"卷是新建的"。
- 解析器在文件中间崩掉 → 说明遇到空洞或损坏记录，改为"扫描式"解析（按 8 字节对齐逐点试读记录头）而不是顺序遍历。

**补测顺序（命中即止）**

1. `fsutil usn queryjournal C:` 取 `Usn Journal ID`、`First Usn`、`Next Usn`、`Lowest Valid Usn` 四个值留档。
2. `fls -r -o <偏移> image.dd | grep -i usn` 确认 `$UsnJrnl` 存在及其 inode。
3. `istat -o <偏移> image.dd <inode>` 看 `$J` 的 `$DATA` 属性 id 与逻辑大小。
4. 导出 `$J`，`xxd -l 64` 看头几个字节是否已是记录（还是稀疏空洞）。
5. 扫最小合法 `Usn`，确认它与逻辑偏移一致（验证"偏移==USN"这一前提）。
6. 统计 `Reason` 分布，确认是否存在 `0x80000000` 占绝对多数（说明大量纯关闭记录，别当事件数）。

## 核心知识点

### $Extend\$UsnJrnl 的组成与稀疏语义

- `$UsnJrnl` 是 `$Extend` 目录下的系统文件，MFT 记录号不固定，必须通过 `$Extend` 的目录索引解析，不能硬编码。
- 它有两个命名流：`$J` 存变更记录，`$Max` 是 32 字节配置块（含 `MaximumSize`、`AllocationDelta`、`UsnJournalID`、`LowestValidUsn`，字段顺序随版本有差异，解析前用 `fsutil usn queryjournal` 校准）。
- 日志默认上限常见为 32 MB（`0x2000000`），分配增量 8 MB（`0x800000`），两者都可用 `fsutil usn createjournal m=<max> a=<delta> C:` 调整。
- `$J` 是稀疏文件：记录的 `Usn` 值就等于它在流中的逻辑偏移，因此"从 `FirstUsn` 处开始读"是正确姿势，而不是从文件头顺序读。
- 稀疏空洞处读出来是全 0，遍历时若 `RecordLength == 0` 就按 8 字节步进跳过，不能直接判定文件结束。
- 日志随卷创建而创建；卷被格式化或日志被删除重建后，`UsnJournalID` 变化且 `Usn` 从 0 重新递增。
- 日志的物理簇与逻辑 USN 空间可以差三个数量级（例如 4 GB 逻辑、8 MB 物理），任何"按文件大小判断日志完整性"的做法都是错的。
- `$Max` 中的 `LowestValidUsn` 与查询输出的 `Lowest Valid Usn` 同源，它才是"现在还能引用到的最老 USN"，`First Usn` 是流里第一条记录的 USN。

### USN_RECORD 头部逐字段

- V2 头部 60 字节，字段与偏移见下表；文件名紧随头部，`FileNameOffset` 目前恒为 60，但应按字段读而不是写死。
- 记录按 8 字节对齐，`RecordLength` 是含头含名的总长度，下一条记录偏移 = 当前偏移 + `RecordLength`。
- V3 头部 76 字节：FRN 与父 FRN 各 16 字节，其余字段顺序不变，`FileNameOffset` 通常为 76。
- V4（ReFS 范围跟踪）头部 128 字节，含两个 16 字节 FRN 与一个 `RangeLength` 后跟范围数组，普通 NTFS 卷上不会出现。
- `TimeStamp` 是 FILETIME（100 ns since 1601，UTC），不是 Unix 秒；转 Python 用 `datetime(1601,1,1) + timedelta(microseconds=v/10)`。
- `FileAttributes` 与 `$MFT` 里的属性位一致：`0x10` 目录、`0x20` 归档、`0x2` 隐藏、`0x400` 重解析点；目录条目多半只有头部没有数据记录。
- `SecurityId` 指向 `$Secure` 的安全描述符，可用于判断文件是否被改过 ACL（配合 `0x800` `SECURITY_CHANGE`）。
- `SourceInfo` 位：`0x1` DATA_MANAGEMENT、`0x2` AUXILIARY_DATA、`0x4` REPLICATION_MANAGEMENT、`0x8` CLIENT_REPLICATION_MANAGEMENT，非 0 时优先怀疑是工具而非人。

| 字段 | V2 偏移 | 长度 | 说明 |
| --- | --- | --- | --- |
| `RecordLength` | 0x00 | 4 | 记录总长，8 字节对齐 |
| `MajorVersion` | 0x04 | 2 | 2/3/4 |
| `MinorVersion` | 0x06 | 2 | 通常 0 |
| `FileReferenceNumber` | 0x08 | 8（V3 为 16） | 低 48 位记录号 + 高 16 位序列号 |
| `ParentFileReferenceNumber` | 0x10 | 8（V3 为 16） | 父目录 FRN |
| `Usn` | 0x18 | 8 | 同时是流内逻辑偏移 |
| `TimeStamp` | 0x20 | 8 | FILETIME，UTC |
| `Reason` | 0x28 | 4 | 位掩码 |
| `SourceInfo` | 0x2C | 4 | 来源位掩码 |
| `SecurityId` | 0x30 | 4 | `$Secure` 索引 |
| `FileAttributes` | 0x34 | 4 | 属性位 |
| `FileNameLength` | 0x38 | 2 | 字节数 |
| `FileNameOffset` | 0x3A | 2 | 通常 0x3C |
| `FileName` | 0x3C | 变长 | UTF-16LE，不含结尾 0 |

### Reason 位掩码与事件组合

- 基础位：`0x1` DATA_OVERWRITE、`0x2` DATA_EXTEND、`0x4` DATA_TRUNCATION、`0x10` NAMED_DATA_OVERWRITE、`0x20` NAMED_DATA_EXTEND、`0x40` NAMED_DATA_TRUNCATION。
- 文件级位：`0x100` FILE_CREATE、`0x200` FILE_DELETE、`0x400` EA_CHANGE、`0x800` SECURITY_CHANGE、`0x1000` RENAME_OLD_NAME、`0x2000` RENAME_NEW_NAME。
- 元数据位：`0x4000` INDEXABLE_CHANGE、`0x8000` BASIC_INFO_CHANGE、`0x10000` HARD_LINK_CHANGE、`0x20000` COMPRESSION_CHANGE、`0x40000` ENCRYPTION_CHANGE。
- 其余位：`0x80000` OBJECT_ID_CHANGE、`0x100000` REPARSE_POINT_CHANGE、`0x200000` STREAM_CHANGE、`0x400000` TRANSACTED_CHANGE、`0x800000` INTEGRITY_CHANGE。
- `0x80000000` CLOSE 是最常见的位，几乎所有操作都以它收尾；统计时先把它剥掉再看真实动作。
- 一次逻辑操作会产生多条记录：写文件通常出现 `0x2`/`0x1` + `0x80000000`，复制大文件会出现多段 `0x2`，因此"记录条数"远大于"事件数"。
- 重命名一定是成对的 `0x1000`（旧名）与 `0x2000`（新名），两条 `Usn` 相邻且 FRN 相同；若只看到一条，说明另一半已被日志丢弃。
- 纯 `0x80000000` 记录表示"打开后关闭但无写入"，大量出现在杀软扫描、备份遍历场景，做时间线时可按 SourceInfo 与频率过滤。
- 删除通常是 `0x200` 与 `0x80000000` 同时置位；随后系统还会在该 FRN 上写 `0x8000`（BASIC_INFO_CHANGE）之类的清理记录，注意别把清理当成"复活"。
- 目录自身的变更也会记录（`FileAttributes` 含 `0x10`），创建目录是 `0x100`，目录删除是 `0x200`，可据此还原目录树变化。

### FRN 到 $MFT 记录与路径还原

- FRN 64 位：`record = frn & 0xFFFFFFFFFFFF`（48 位记录号）、`sequence = frn >> 48`（16 位序列号）。
- 打开 `$MFT` 第 `record` 条记录，比对 `$MFT` 记录头里的序列号；不一致说明记录已被复用，USN 里的名字属于"上一任"文件。
- 路径还原靠 `ParentFileReferenceNumber` 逐级向上：父目录记录 → 其父 FRN → 直到根（FRN 为 5，序列号 5）。
- 递归还原时同样要校验每一级的序列号，否则会拼出一条"看起来合理但实际错位"的路径。
- 若父目录记录已被复用或清空，退化为"用同一时间窗内相邻记录的 `FileName` + 已知目录名"推断，并在报告里标注推断级别。
- `$MFT` 已删除记录的文件名常被清零，而 USN 的删除记录仍保留最后已知名字，这正是 USN 相对 `$MFT` 的核心价值。
- `0x1000`/`0x2000` 成对出现时，旧名的 `ParentFileReferenceNumber` 是原目录，新名的父 FRN 是目标目录，跨目录移动可据此判断。
- 硬链接（`0x10000` HARD_LINK_CHANGE）会让同一 FRN 对应多个父目录，路径不唯一，必须输出全部候选。

### 稀疏、截断与 USN 单调性

- 日志写满后最老记录被丢弃，`First Usn` 前移，但 `Usn` 整体仍单调递增；新记录的 USN 永远大于此前所有记录。
- `Lowest Valid Usn` 是"仍可被引用"的下界，通常小于等于 `First Usn`；两者差距大说明中间有大段被系统清理的引用。
- 判断日志被重建：`Usn Journal ID` 改变、当前最小 `Usn` 远小于历史值、`$Max` 中 `LowestValidUsn` 归 0。
- 判断日志被关闭：`fsutil usn queryjournal` 报"没有 USN 日志"，但 `$UsnJrnl` 文件仍在（残留的旧流），此时 `$J` 内容仍可解析。
- 判断日志被截断：`$J` 的分配大小骤降、最后一条记录 `RecordLength` 指向文件尾之外、页对齐边界处校验不上。
- `fsutil usn readjournal C: csv` 输出的是文本视图，缺 FRN 与 `SecurityId`，只适合快速看，不适合做证据。
- 时间窗估算：用最后一条记录的 `TimeStamp` 减第一条，得到"日志覆盖的真实时长"；活跃系统上 32 MB 的日志常常只覆盖几小时到几天。
- 卷上大量小文件写入（如编译、解压）会把日志迅速冲掉，这是 CTF 中"日志太短"的最常见原因。

### 采集、解析与被丢弃记录的雕刻

- 在线采集：`fsutil usn readjournal C: csv > j.csv`，需管理员权限，且只能看到当前仍在日志中的部分。
- 离线采集：`icat -f ntfs image.dd <inode>-128-<attr_id> > usn.bin`（`attr_id` 用 `istat` 查，`$J` 通常是第 4 个 `$DATA`）；Sleuth Kit 4+ 也可直接 `icat image '$Extend/$UsnJrnl:$J'`。
- `ntfs-3g` 挂载时加 `streams_interface=windows`，即可 `cat '/mnt/$Extend/$UsnJrnl:$J' > usn.bin`，注意加 `ro` 并避免触发日志写入。
- 解析库：`MFTECmd -f $J --csv out`、`dfir_ntfs` 的 `USNJournal`、`RustyUsn`、`usn-journal-parser`，四者对 V2/V3 的支持程度不同。
- 被丢弃的老记录仍可能留在已释放簇里：按 8 字节对齐扫描，用 `RecordLength` 在 60–65536 之间、`MajorVersion` 为 2/3、`FileNameLength` 为偶数且小于 `RecordLength-60` 做过滤。
- 雕刻出的记录没有可靠上下文，`Usn` 可能与现存日志重叠，必须按 `(Usn, FileName, TimeStamp)` 去重后再合并。
- `$MFT` 中 `$UsnJrnl` 的 `$DATA` runlist 若曾扩展，旧簇里是更早的日志片段，用 `icat` 逐簇 dump 后可做同样的对齐扫描。
- VSS 快照中的 `$J` 往往比当前更大，勒索/清理场景优先去快照里找。

```python
# 顺序解析 $J（V2/V3 通用），用法: python usn.py usn.bin
import struct, sys, datetime as dt
d = open(sys.argv[1], "rb").read()
off = 0
while off + 8 <= len(d):
    length, major, minor = struct.unpack_from("<IHH", d, off)
    if length == 0:
        off += 8                       # 稀疏空洞或损坏，按 8 字节步进
        continue
    if length > 0x10000 or off + length > len(d):
        break
    frn_size = 16 if major == 3 else 8
    ts = struct.unpack_from("<Q", d, off + (0x30 if major == 3 else 0x20))[0]
    reason = struct.unpack_from("<I", d, off + (0x38 if major == 3 else 0x28))[0]
    name = d[off + 0x4C if major == 3 else off + 0x3C: off + length].decode("utf-16-le", "ignore")
    print(dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=ts / 10), hex(reason), name)
    off += length
```

## 攻击链与解题流程

### Step 1 定位并导出 $J 流

**目的**：把 `$UsnJrnl:$J` 完整导出为独立文件，且保证是从逻辑偏移 0 开始（否则 USN 与偏移对应关系失效）。

**命令**：

```bash
fls -r -o 2048 image.dd | grep -i -E "usn|extend"
istat -o 2048 image.dd 42                        # 找到 $UsnJrnl 的 inode，列出 $DATA 属性 id
icat -f ntfs -o 2048 image.dd 42-128-4 > usn.bin
xxd -l 64 usn.bin
```

**失败分支**：`icat` 报找不到属性时，改用 `ntfs-3g -o ro,streams_interface=windows` 挂载后 `cat '/mnt/$Extend/$UsnJrnl:$J'`；若挂载被拒绝，用 `tsk_recover` 导出整个 `$Extend` 目录后逐文件尝试。

### Step 2 校验流与定界

**目的**：确认流里有记录、确定第一条合法 `Usn`，并排除"全零稀疏头"造成的误判。

**命令**：

```bash
python3 - <<'PY'
d = open("usn.bin","rb").read()
for off in range(0, min(len(d), 1<<20), 8):
    l, maj, _ = __import__("struct").unpack_from("<IHH", d, off)
    if 60 <= l <= 0x10000 and maj in (2, 3):
        print("first record at", off, "len", l, "ver", maj); break
PY
```

**失败分支**：整段扫不到合法头，说明导出的不是 `$J`（可能拿到了 `$Max` 或别的流）——回到 `istat` 确认属性 id 与流名，`$J` 的分配大小通常远大于 `$Max` 的 32 字节。

### Step 3 解析成结构化 CSV

**目的**：把二进制转成 `(Usn, TimeStamp, FRN, ParentFRN, Reason, Name)` 六列，供后续关联与排序。

**命令**：

```bash
MFTECmd.exe -f usn.bin --csv C:\out --csvf usn.csv
python usn.py usn.bin > usn_raw.txt
```

**失败分支**：`MFTECmd` 在 V3 记录上崩掉时，先用 `python usn.py` 按 `MajorVersion` 分支解析，再把两组结果按 `Usn` 合并；若记录中间有损坏，改为扫描式解析并保留"断点"标记。

### Step 4 关联 $MFT 还原路径

**目的**：把 `FRN`/`ParentFRN` 变成可读路径，得到"谁在什么目录下被删除/改名"。

**命令**：

```bash
MFTECmd.exe -f '$MFT' --csv C:\out --csvf mft.csv
python3 - <<'PY'
import csv
m = {r["EntryNumber"]: r for r in csv.DictReader(open("mft.csv", encoding="utf-8-sig"))}
print(m.get("12345", {}).get("ParentPath"), m.get("12345", {}).get("FileName"))
PY
```

**失败分支**：父目录记录已被复用导致路径断裂时，改用"同父 FRN 的其它子项 + 时间邻近"做聚类推断，并显式标注推断；只在报告里写"该 FRN 在此时段内的最后已知名字"，不编造完整路径。

### Step 5 时间线合并与结论

**目的**：把 USN 事件与 Prefetch/Amcache/4688/SRUM 交叉，产出可信时间线并评级证据强度。

**命令**：

```bash
python3 - <<'PY'
import csv, collections
rows = list(csv.DictReader(open("usn.csv", encoding="utf-8-sig")))
rows.sort(key=lambda r: int(r["UpdateSequenceNumber"] or 0))
for r in rows[:40]:
    print(r["UpdateTimestamp"], r["UpdateReasons"], r["Name"])
PY
```

**失败分支**：USN 时间与其它痕迹整体错开时，先确认 `TimeStamp` 是否被当成别的时间源（如 `$STANDARD_INFORMATION` 的 mtime）；无法对齐就以 USN 自身顺序为准，只输出相对时序。

## 常见变体与绕过

- **deletejournal 重建**：`fsutil usn deletejournal /d C:` 后系统重建日志；判据是 `Usn Journal ID` 变化且最小 `Usn` 从 0 起算。
- **只关不删**：用策略或 `fsutil` 关闭日志，`$UsnJrnl` 文件残留；判据是 `queryjournal` 报无日志但 `$J` 仍可解析出旧记录。
- **卷格式化**：新卷同名同盘符但日志全新；判据是 `$MFT` 创建时间、卷序列号与旧记录不符。
- **日志被截短**：把 `$J` 截断到前 N MB；判据是末条记录 `RecordLength` 越过文件尾、`Usn` 出现不连续。
- **V3 记录混入**：Win8+ 上部分记录为 V3，按 60 字节解析会偏移；判据是 `MajorVersion` 不等于 2 而后续字段明显错位。
- **ReFS V4 记录**：迁移到 ReFS 的卷产生 128 字节头记录；判据是 `MajorVersion=4` 且头部长度远大于 76。
- **同名不同文件**：FRN 被复用，日志里同名文件出现两次；判据是同 `record` 号但序列号不同。
- **时间伪造**：系统时钟被回拨，USN 时间随之失真，但 `Usn` 仍单调；判据是 USN 顺序与时间戳顺序矛盾。
- **空洞伪造**：攻击者用 0 填充中段制造"日志被截断"假象；判据是空洞后第一条记录 `Usn` 仍大于空洞前最后一条，且 `FileName` 可解析。
- **备份代理噪声**：`SourceInfo=0x1` 的大量记录淹没真实操作；判据是同一目录在极短时间内被全量 `0x80000000` 刷一遍。

## 工具与脚本模板

**命令行与一次性工具**

- `fsutil usn queryjournal C:`：取 Journal ID / First Usn / Next Usn / Lowest Valid Usn / Maximum Size 五个基准值。
- `fsutil usn readjournal C: csv > j.csv`：在线快速导出（无 FRN，仅做概览）。
- `fsutil usn readdata <file>`：看单个文件当前的 USN 与 Reason 累积值，用于确认"最后一次变更"。
- `fsutil usn createjournal m=0x8000000 a=0x100000 C:`：调整日志上限与增量，用于构造实验环境。
- `fsutil usn deletejournal /d C:`：删除日志（重建用），仅用于实验或对比判据。
- `fls -r -o <偏移> image.dd`：定位 `$Extend` 与 `$UsnJrnl`，确认系统文件存在。
- `istat -o <偏移> image.dd <inode>`：列出全部 `$DATA` 属性及 id，导出 `$J` 前必做。
- `icat -f ntfs -o <偏移> image.dd <inode>-128-<id>`：按属性导出命名流。
- `MFTECmd.exe -f '$J' --csv out --csvf usn.csv`：解析 USN 并输出 CSV，支持 V2/V3。
- `MFTECmd.exe -f '$MFT' --csv out --csvf mft.csv`：导出 `$MFT` 用于 FRN 反查。
- `dfir_ntfs`（Python）：`from dfir_ntfs import USNJournal`，适合写自定义关联逻辑。
- `RustyUsn`：Rust 实现的快速解析器，适合超大 `$J`。
- `usn-journal-parser`（PoorBillionaire）：早期 Python 脚本，可读性高、易改。

**最小脚本（Reason 解码 + 按 FRN 归组）**

```python
#!/usr/bin/env python3
# 依赖: 无（纯标准库），输入为 MFTECmd 导出的 usn.csv
import csv, collections, sys

REASON = {0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION",
          0x100: "FILE_CREATE", 0x200: "FILE_DELETE", 0x800: "SECURITY_CHANGE",
          0x1000: "RENAME_OLD", 0x2000: "RENAME_NEW", 0x8000: "BASIC_INFO",
          0x10000: "HARD_LINK", 0x80000000: "CLOSE"}

def decode(v):
    v = int(v or 0)
    return "|".join(n for b, n in REASON.items() if v & b) or hex(v)

by_frn = collections.defaultdict(list)
for r in csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")):
    frn = r.get("FileReferenceNumber") or r.get("FileId") or "?"
    by_frn[frn].append((int(r.get("UpdateSequenceNumber") or 0),
                        r.get("UpdateTimestamp"), decode(r.get("UpdateReasons")), r.get("Name")))
for frn, evs in by_frn.items():
    if any("FILE_DELETE" in e[2] for e in evs):
        for e in sorted(evs)[-6:]:
            print(frn, *e)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 从文件头读全是 0 | `$J` 是稀疏文件，前段是空洞 | 从最小合法 `Usn` 处开始，遇 `RecordLength=0` 按 8 字节步进 |
| 名字全是乱码 | 按 UTF-8/ASCII 解码 | 按 `FileNameLength` 取字节后 `decode("utf-16-le")`，末尾可能含 `\x00` |
| 记录长度看似随机 | 把 V3 当 V2 解析 | 先读 `MajorVersion` 分支，再算头部长度 |
| `Usn` 不单调 | 混入了雕刻碎片或不同快照 | 按 `Usn` 排序并去重，标注来源 |
| 路径拼错层级 | 未校验父目录序列号 | 每级都比对 `$MFT` 记录序列号，不一致就停止上溯 |
| 时间全部偏移 8 小时 | FILETIME 被误当本地时间二次转换 | 只做一次 UTC→本地转换，或在报告里统一用 UTC |
| 记录条数远多于事件数 | 一次操作产生多条记录（含 CLOSE） | 先剥 `CLOSE` 位，再按 `(FRN, 秒级时间)` 合并同类 |
| 导出文件比预期小很多 | 只导了 `$Max` 或第一个 `$DATA` 属性 | `istat` 确认属性 id，比对逻辑大小 |

- 验证：导出流的逻辑大小与 `istat` 显示的 `$J` 大小一致，且首条记录 `Usn` 等于其偏移，才算"偏移==USN"前提成立。
- 验证：解析出的记录总数与"文件大小 / 平均记录长度"在同一量级（不要求精确），才算遍历没有中途丢记录。
- 验证：随机抽 3 条记录，用 `$MFT` 反查得到的名字与 USN 里的 `FileName` 一致（未复用的 FRN），才算 FRN 解析方向正确。
- 验证：某次改名在日志中确实成对出现 `RENAME_OLD`/`RENAME_NEW`，且两条 `Usn` 相邻，才算改名还原可信。
- 验证：把 `First Usn` 与 `Next Usn` 的差值与日志最大尺寸对照，能解释"覆盖了多久"，才算时间窗判断有据。

## 进阶方向

- 用 `Usn` 与簇分配的对应关系，验证"雕刻出的碎片属于哪个时间段"，为日志被截断的场景提供归属证据。
- 对比 `$LogFile`（NTFS 事务日志）与 `$UsnJrnl` 对同一删除操作的记录差异，建立"双日志互证"流程。
- 在 V3 记录占多数的 Win11 镜像上统计 V2/V3 混合比例，量化旧解析器的错位概率。
- 研究 `$Max` 的 `LowestValidUsn` 在日志重建后的取值规律，构造"是否被 deletejournal"的自动化判据。
- 把 USN 与 `$MFT` 的 `$STANDARD_INFORMATION` 时间做差，检测 timestomp：内容变更时间早于 SI 修改时间即为可疑。
- 针对勒索场景统计 `0x1000`/`0x2000`（批量改名）与 `0x200`（删除）的密度曲线，做加密开始的定位实验。
- 在 ReFS 卷上采集 V4 记录，研究范围跟踪记录与 NTFS V2 的语义映射关系。

## 参考来源

- Microsoft Learn，fsutil usn 命令参考：queryjournal/readjournal/createjournal/deletejournal 参数（https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn）（访问于 2026-12-13）
- Microsoft Learn，USN_RECORD_V2 结构定义（winioctl）（https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2）（访问于 2026-12-13）
- Microsoft Learn，USN_RECORD_V3 结构定义（winioctl）（https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v3）（访问于 2026-12-13）
- MS-FSCC，NTFS 相关规范中的 Update Sequence Number (USN) Change Journal 章节（访问于 2026-12-13）
- libyal/libfsntfs：NTFS 与 `$UsnJrnl` 结构文档及解析工具（https://github.com/libyal/libfsntfs）（访问于 2026-12-13）
- msuhanov/dfir_ntfs：Python 实现的 NTFS/USN 解析库（https://github.com/msuhanov/dfir_ntfs）（访问于 2026-12-13）
- Eric Zimmerman，MFTECmd：`$MFT`/`$J`/`$Boot` 解析与 CSV 导出（https://github.com/EricZimmerman/MFTECmd）（访问于 2026-12-13）
- PoorBillionaire/usn-journal-parser：USN 日志解析脚本（https://github.com/PoorBillionaire/usn-journal-parser）（访问于 2026-12-13）
- forensicmatt/RustyUsn：高性能 USN 解析器（https://github.com/forensicmatt/RustyUsn）（访问于 2026-12-13）
