---
title: CTF Forensics - USN Journal 删除与截断
categories: ["forensics"]
topics:
  - 反取证
  - USN 变更日志
  - NTFS 元数据
  - 证据缺口
  - 日志截断
signals:
  - $UsnJrnl 文件记录存在但 $J 流逻辑大小为 0
  - fsutil usn queryjournal 报 FirstUsn < LowestValidUsn
  - $MFT 每条记录的 $STANDARD_INFORMATION 尾部 Usn 字段全为 0
  - $UsnJrnl:$Max 仍保留参数而 $J 已空
  - USN 时间线中 NextUsn 远大于最后一条记录的 Usn
  - 已删除文件在 $MFT 可恢复但 USN 里没有 FILE_DELETE
  - 事件日志出现两次开机记录而 USN 覆盖窗口被跳过
load_when: 题目给出 NTFS 卷镜像并要求判断变更日志是否被删除、截断或重新启用，或需要解释"为什么某个文件的删除记录查不到"时加载
---

# CTF Forensics - USN Journal 删除与截断

> 适用版本：Windows 7 – Windows 11 24H2 · NTFS 3.1 · fsutil 与 Windows Server 2025 命令行文档一致
> 最后更新：2026-12-14
> 覆盖：`fsutil usn deletejournal` 的真实语义、`$J`/`$Max` 的残留形态、句柄未释放与耗时窗口、MFT 侧 `$SI.Usn` 断口、三方对账
> 参考：fsutil usn 命令文档、`USN_JOURNAL_DATA_V0` 结构文档、NTFS 解析器文档，见文末 7 条链接
> **边界**：USN 记录字段逐条解读与 `$J` 提取流程归 `knowledge/forensics-windows-usn.md`，`$MFT` 记录结构与属性解析归 `knowledge/forensics-ntfs-mft.md`；本篇只写「怎么删、删到什么程度、留下什么对不上」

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

USN 变更日志（`$UsnJrnl`）是 NTFS 上**唯一按"变更"而非"结果"记录的元数据**。它是反取证的首选目标：删掉它，文件被删、被改名、被覆写的过程就只剩结果没有过程。识别的难点在于"日志被删"与"日志从未启用"看起来都是空的，必须用文件记录的存在性把两者分开。

| 你看到的痕迹 | 说明的事实 | 下一步验证 |
| --- | --- | --- |
| `$MFT` 里有 `$UsnJrnl` 记录但 `:$J` 逻辑大小为 0 | 日志启用过、后来被删除或截断 | `istat` 看 `$DATA` 的分配大小是否也为 0 |
| `$UsnJrnl:$Max` 非空而 `:$J` 为空 | 删除只清了 `$J`，参数流被保留 | 从 `$Max` 反推删除前日志的上限参数 |
| `fsutil usn queryjournal` 输出 `FirstUsn < LowestValidUsn` | 日志在"上次写入之后"被重新盖章，该窗口内的改动可能未被记录 | 记录两个值，窗口下界取 `LowestValidUsn` |
| 每条 MFT 记录的 `$SI` 尾部 8 字节 Usn 全为 0 | 很可能执行过 `deletejournal` 的 MFT 全遍历 | 只读脚本批量统计 `$SI` 长度 0x48 的记录中该字段为 0 的比例 |
| 解析出的最后一条 USN 记录远小于 `NextUsn` | 尾部记录被裁剪或被清零，存在缺口 | 用 `MaximumSize`/`AllocationDelta` 判断是自然 trim 还是人为清空 |
| `$J` 里大段连续零字节但文件 size 不变 | 稀疏流被原地写零，`$MFT` 元数据完好 | `fsutil sparse queryflag` 看是否标记为稀疏，再估算零区占比 |
| 已删除的文件在 `$MFT` 可恢复，USN 里没有 `FILE_DELETE` | 删除动作发生在日志不可用期间 | 用 `$SI` 的 M 时间给出删除时刻的**区间**而非点 |
| 两次开机事件之间没有任何 USN 记录 | 禁用过程跨了重启（官方说该过程可延续到重启之后） | 对齐 `Kernel-Boot` 与 6005/6009 的时间 |

判断顺序固定：先确认日志"曾存在"，再看"残留覆盖到哪一刻"，最后看"缺口落在哪个窗口"。反过来的顺序会把自然 trim 当成人为删除，这是这类题最常见的失分点。

## 核心知识点

### 原语与前置条件：两条命令、两种返回语义

清理 USN 日志的官方原语只有一条命令的两个开关：

```text
fsutil usn deletejournal {/d | /n} <volumepath>
```

- `/d`：禁用活动的 USN 变更日志，并在"正在禁用"的过程中就返回 I/O 控制，命令很快结束。
- `/n`：禁用日志，并**等到完全禁用之后**才返回。

两者的差别直接决定反取证者的选择与检测者的机会：`/d` 让清理者以为收工了，实际后台还在遍历；`/n` 会长时间占住命令行，留下一条"存在了很久的 `fsutil.exe` 进程"——这正是内存镜像里最好找的东西。

创建与扩容也在同一条命令上：

```text
fsutil usn createjournal m=<maxsize> a=<allocationdelta> <volumepath>
```

官方明确：若卷上已存在日志，`createjournal` **只更新** maxsize 与 allocationdelta，不需要先禁用；也就是说**缩容是一条"看起来完全正常"的反取证路径**，它不删除日志文件、不改变 `UsnJournalID`，只让后续写入被裁掉。日志可以在线增长超过 maxsize，并在下一次 NTFS checkpoint 被截断到 maxsize 以下；当 size 超过 maxsize 与 allocationdelta 之和时 NTFS 会裁剪；checkpoint 时系统还会向 NTFS log file 写恢复记录（这一点把本卡与 `$LogFile` 那篇直接连起来）。

**前置条件**：需要管理员权限。**最关键的隐性前置条件**是"没有别的进程在读日志"——EDR、备份、索引服务都可能持有 `$UsnJrnl:$J` 的句柄。

### 删除的真实代价：MFT 全遍历与"既非活动也非禁用"的中间态

官方对删除/禁用过程的描述是本题材最硬的一条事实：**该操作非常耗时**，因为系统必须遍历 MFT 的全部记录，把每条记录里的 last USN 属性置 0；过程可能持续数分钟，且**可能延续到重启之后**；在这段时间里日志既不是 active 也不是 disabled，**所有日志操作都会返回错误**。

这段话给出三个可用的推理支点：

1. "遍历全部 MFT 记录"意味着**每一条记录的 `$STANDARD_INFORMATION` 尾部 Usn 字段都会被改写**。这个改写本身会更新记录的 MFT 修改时间吗？USN 字段位于 `$SI` 属性尾部（`$SI` v3 长度 0x48，字段偏移 `0x40`，8 字节），改写它相当于改属性内容，`$SI` 的 M 时间与记录头的 LSN 都会随之变化——于是整卷的 `$MFT` 呈现出"同一时间窗内大面积 M 时间变化"的指纹。这是比"日志空了"强得多的证据。
2. "既非 active 也非 disabled"的中间态意味着**任何一个第三方程序在这段时间读日志都会失败**。所以取证时间线上会出现"日志读取错误"与"日志被禁用"两个不同性质的区间，混为一谈就会把时间线拉偏。
3. "可延续到重启之后"意味着**缺口可以跨一次开机**，而开机事件是独立于 USN 的另一条时间轴，正好用来对齐。

**句柄未释放导致删除失败**：只要还有进程持有 `$J` 的读句柄，删除就无法完成；`/n` 会一直等，`/d` 会先返回、之后在后台反复失败。具体返回的 Win32 错误码随持有者的访问掩码而变（未验证逐场景取值），但现场特征很稳定：`fsutil usn queryjournal` 里日志仍是 active，而 `deletejournal` 退出码非 0、事件日志里没有对应的配置变更。

### `$J` 归零与 `$Max` 残留：两种"空"的区别

`$UsnJrnl` 位于卷根目录，是一个带两条备用数据流的系统文件：

- `:$J`：真正的日志流，稀疏，按 `USN_RECORD` 顺序追加。
- `:$Max`：很小的参数/上限流，删除日志时通常不被清理。

于是"空"至少有三种形态，含义完全不同：

| 形态 | `$UsnJrnl` 记录 | `:$J` size | 含义 |
| --- | --- | --- | --- |
| 从未启用 | 不存在 | — | 卷上没有人开过日志 |
| 被删除 | 存在 | 0 | 启用过，后被 `deletejournal` 清空 |
| 被原地写零 | 存在 | 非 0 | 有管理员级 raw 写能力，元数据刻意保留 |

`$Max` 的价值在于：它保留了删除前的上限参数，能反推"这条日志曾经至少涨到过多大"。具体字段布局随实现而变（未验证跨版本一致性），所以答题时用"参数级证据"表述即可——"删除前 `MaximumSize` 为 X、`AllocationDelta` 为 Y"，不要声称能精确还原最后一字节。

另外两条更细的判据来自 `USN_JOURNAL_DATA_V0` 的字段顺序：`UsnJournalID` / `FirstUsn` / `NextUsn` / `LowestValidUsn` / `MaxUsn` / `MaximumSize` / `AllocationDelta`。官方对其中两个值给了明确语义：

- `UsnJournalID` 在日志创建时分配，**且可以在日志存在期间被重新盖章（re-stamped）**，NTFS 用它做完整性检查。
- 当 `FirstUsn < LowestValidUsn` 时，说明"自上次写入 USN 以来日志被重新盖章"，因此**该窗口内卷上文件与目录的改动可能没有被记录**。

这就是官方文档亲口承认的证据缺口判据，答题时可以直接引。"重新盖章"在实务里对应"删除后重建"：新的 `UsnJournalID`、从新起点开始的 `NextUsn`——编号断口正是日志被重建的直接证据。

### MFT 侧的断口：`$STANDARD_INFORMATION` 尾部的 Usn 字段

`$MFT` 的每条文件记录里，`$STANDARD_INFORMATION` 属性（v3，长度 0x48）末尾 8 字节是 Usn 字段：

| 偏移（属性内） | 字段 | 说明 |
| --- | --- | --- |
| `0x00` | CreationTime | 创建时间 |
| `0x08` | ModificationTime | 内容修改时间 |
| `0x10` | MftModificationTime | 记录被修改的时间 |
| `0x18` | AccessTime | 访问时间（默认关闭更新） |
| `0x20` | FileAttributes | 属性位 |
| `0x30` | OwnerId | v3 起 |
| `0x34` | SecurityId | v3 起 |
| `0x38` | QuotaCharged | 8 字节 |
| `0x40` | Usn | 该记录最后一次变更对应的 USN |

这条断口的用法：**统计 `$SI` 长度 0x48 的记录中 `0x40` 处为 0 的比例**。正常卷上只有少数记录为 0；如果绝大多数都为 0，同时 `$UsnJrnl:$J` 为空，那就是 `deletejournal` 完成遍历的结果，而不是"从没写过 USN"。反过来，如果 `$J` 非空而 `$SI.Usn` 全为 0，说明遍历完成之后日志又被重新启用过——两种解释要靠 `UsnJournalID` 与 `$J` 里第一条记录的时间来定。

**文件系统元数据断口**的另一种表现：已删除文件的记录还在（`$MFT` 里 `$FILE_NAME` 的父目录引用仍可解析），但 USN 里没有对应的 `FILE_DELETE`。这不是"删除没发生"，而是"删除发生在日志不可用期间"。答题时要写成"删除动作落在日志缺口窗口内，具体时刻介于 A 与 B 之间"，而不是给出一个精确时间。

### 反推删除时刻：三条独立时间轴

| 时间轴 | 证据来源 | 能给出的粒度 |
| --- | --- | --- |
| USN | `$J` 里最后一条记录的 `TimeStamp`（UTC FILETIME） | 到秒，且给出"最后一次被记录"的边界 |
| MFT | 全卷 `$SI` 的 M 时间在同一窗口内大面积变化 | 到秒，标出遍历发生的区间 |
| 开机 | `Kernel-Boot`、6005/6009、`$LogFile` 的 LSN 递增 | 到秒，标出跨越重启的分界 |

三条轴独立采集、单独归一化为 UTC，再求交集。交集为空说明至少一条轴被动过手脚，这本身就是结论。实务中最常见的组合是：USN 最后记录停在 T1，MFT 大面积 M 时间落在 T1 之后，但开机事件显示 T1 与"遍历完成"之间隔着一次重启——于是删除动作被定位为"T1 之后、重启之前发起，跨重启完成"。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `deletejournal /d` 立即返回、`/n` 等待完成 | 选 `/d` 会留下"命令早退但日志仍在变"的错位 | 现役，Win11 24H2 文档一致 |
| 删除需遍历全部 MFT 记录并把 last USN 置 0 | 产生全卷 `$SI` 同窗口 M 时间变化，无法隐藏 | 现役 |
| 该过程可能延续到重启之后，期间日志操作全部返错 | 缺口可跨开机，时间线必须对齐开机事件 | 现役 |
| `createjournal` 对已有日志只改上限、可在线缩容 | 缩容式截断不产生删除记录 | 现役 |
| 日志超过 maxsize 后在下一次 checkpoint 被截断 | 自然 trim 与人为删除容易混淆 | 现役 |
| `USN_JOURNAL_DATA_V0` 的 re-stamp 语义与 `FirstUsn < LowestValidUsn` 判据 | 官方承认的"改动可能未被记录"窗口 | 现役 |
| 默认 `MaximumSize`/`AllocationDelta`（历史上 32 MB / 8 MB 一档） | 影响"自然 trim 何时发生"的判断 | 随卷大小与版本而变，未逐版本验证 |

时效性结论：命令语法十年未变，变的是默认上限与 `$Max` 的具体布局。答题时凡是引用"默认 32 MB"，都要加一句"以 `queryjournal` 实测值为准"。

## 攻击链与解题流程

### Step 1 — 判定日志"是否曾存在"

**目的**：把"从未启用"和"被删除"分开，避免后面的所有推理建立在错误前提上。

**命令**：

```bash
fsutil usn queryjournal C:
fsutil usn enumdata 0 0x1000 C:
istat -o 2048 disk.dd 42       # 42 = $UsnJrnl 的 MFT 记录号，需先用 fls 确认
fls -o 2048 -r -m / disk.dd | grep -i usnjrnl
```

**失败分支**：`istat` 报"不是有效的 inode 号" → 记录号猜错了，先用 `fls -o 2048 -r` 全量列出并从输出里找 `$UsnJrnl` 的实际记录号；镜像未按分区偏移读取时先用 `mmls disk.dd` 取起始扇区。若 `$UsnJrnl` 记录根本不存在，结论是"该卷从未启用 USN 日志"，后续全部跳过。

### Step 2 — 解析残留的 `$J`，取时间线与编号区间

**目的**：拿到"最后一个被记录的时刻"与"编号连续性"，这是缺口的两个坐标。

**命令**：

```bash
MFTECmd.exe -f '$J' --csv . --csvf usn.csv
python parse_usn.py '$UsnJrnl_$J' | tail -20
python parse_usn.py '$UsnJrnl_$J' --stats
```

**失败分支**：解析在第一条记录就中断（`RecordLength` 非法） → 前若干页是被写零或只剩 `USN_RECORD_V1`，改用 `--skip-zero` 逐 8 字节对齐搜索；仍失败说明 `$J` 是稀疏空洞拼接，需要先按 `$MFT` 的 `$DATA` 分配区间重建"哪些簇真的有内容"，再只解析这些簇。

### Step 3 — 用 `UsnJournalID` 与 `FirstUsn/LowestValidUsn` 判断重新盖章

**目的**：区分"自然 trim"与"删除后重建"，这一步决定缺口是"尾部被裁"还是"整段被换"。

**命令**：

```bash
fsutil usn queryjournal C:
fsutil usn readdata C: | head -40
```

**失败分支**：`queryjournal` 返回错误但 `readjournal` 能读 → 日志处于"既非活动也非禁用"的中间态，说明删除过程被中断（大概率是 `/d` 后在遍历完成前关机）。此时把结论写成"删除未完成"，并用 `$J` 里最后一条记录与全卷 `$SI` M 时间的差来界定停在哪一步。

### Step 4 — 用 `$SI.Usn` 与 MFT 时间戳补洞

**目的**：在 USN 缺失的窗口内，从 MFT 侧恢复"哪些记录被动过"。

**命令**：

```bash
python scan_mft_usn.py mft.csv
MFTECmd.exe -f '$MFT' --csv . --csvf mft.csv
```

**失败分支**：`$SI` 长度不是 0x48（老卷可能是 0x30 的 v1）→ 尾部没有 Usn 字段，改用记录头 LSN 与 `$FN` 时间；两种都不可用时只能依赖 USN 与事件日志，把结论降级为"无法从 MFT 侧补洞"。

### Step 5 — 合成偏序结论并标注缺口

**目的**：输出"日志在什么区间不可用、其间发生了哪些变更、删除动作的偏序"，这是这类题的标准答案形态。

**命令**：

```bash
python merge_timeline.py usn.csv mft.csv boot_events.csv --window 60
```

**失败分支**：三方时间轴交集为空 → 至少一条轴被伪造或时区错位。先统一到 UTC 再重算；若仍为空，逐条检查 `$SI` 的 M 时间是否被批量改写成同一秒（批量改写本身就是"遍历 MFT"的指纹）。

## 常见变体与绕过

1. **只缩容不删除**：`createjournal m=0x100000 a=0x100000` 把上限压小，日志在下一次 checkpoint 被截断，`$UsnJrnl` 记录与 `UsnJournalID` 都不变——最干净的"合法运维"式截断。
2. **删除后立刻重建**：`UsnJournalID` 变化、`NextUsn` 从低位重新开始，编号断口无法掩盖。
3. **`/d` 后关机**：遍历 MFT 中断，日志处于中间态，部分记录的 `$SI.Usn` 已清零而部分未清——这种"半清"状态比全清更可疑。
4. **`/n` 卡住制造长窗口**：命令行进程长时间存活，内存镜像里能抓到 `fsutil.exe` 的 `CommandLine`，且退出时间与日志状态切换时间吻合。
5. **句柄未释放导致删除失败后改用缩容**：`/d` 退出码非 0，日志仍 active，但 `MaximumSize` 已被改小——失败与成功的组合本身就是行为链。
6. **原地写零**：对 `$J` 所在簇直接写零，`$MFT` 里 size 与分配都正常，只有内容全是零；`fsutil sparse queryflag` 与零区占比能识别。
7. **`chkdsk /f` 修卷**：可能重置日志状态并留下 Application 日志中的 Chkdsk/Wininit 事件，反成时间锚点。
8. **VSS 快照留旧 `$J`**：主卷清空但快照里的 `$UsnJrnl` 完整，用 `vshadow` 类工具挂载快照即可取回。
9. **重建卷/格式化**：`$MFT` 记录号从 0 重新开始，`$UsnJrnl` 记录如不存在则可断言"从未启用"，缺口以"卷重生"形式呈现。
10. **只读挂载取证**：挂载成只读后跑工具不产生 USN 记录（读操作本就不写 USN），检测侧不要指望从 USN 里看到分析行为。

## 工具与脚本模板

| 工具 | 典型命令 | 读什么 |
| --- | --- | --- |
| `fsutil usn` | `fsutil usn queryjournal C:` | `UsnJournalID`/`FirstUsn`/`NextUsn`/上限参数 |
| `fsutil usn readdata` | `fsutil usn readdata C:` | 原始日志数据块 |
| `fsutil sparse` | `fsutil sparse queryflag '$J'` | `$J` 是否被标记为稀疏 |
| MFTECmd | `MFTECmd.exe -f '$J' --csv .` | USN 记录批量转 CSV |
| MFTECmd | `MFTECmd.exe -f '$MFT' --csv .` | `$SI` 全字段（含尾部 Usn） |
| Sleuth Kit | `fls -o 2048 -r -m / disk.dd` | 定位 `$UsnJrnl` 记录号 |
| Sleuth Kit | `istat -o 2048 disk.dd 42` | `$DATA` 分配与逻辑大小 |
| Sleuth Kit | `icat -o 2048 disk.dd 42-128-3` | 导出 `$J` 流 |
| dfir_ntfs | `dfir_ntfs.py -f disk.dd --mft` | 逐记录解析 `$SI`/`$FN` |
| Volatility 3 | `vol -f mem.raw windows.cmdline` | 找 `fsutil.exe` 的命令行 |
| Volatility 3 | `vol -f mem.raw windows.pslist` | 长驻 `fsutil.exe` 与退出时间 |
| log2timeline | `log2timeline.py --parsers mft,usnjrnl out.plaso disk.dd` | 归一化到超级时间线 |

只读脚本：遍历 `$J`，统计时间线首尾、编号区间与零区占比。

```python
#!/usr/bin/env python3
# 只读：顺序解析 $UsnJrnl:$J 里的 USN_RECORD_V2，输出首尾、编号断口与零区占比
# 用法: python parse_usn.py J_stream.bin [--stats]
import datetime
import struct
import sys

EPOCH = datetime.datetime(1601, 1, 1)


def records(buf, skip_zero=True):
    """按 RecordLength 步进；遇到全零页时按 8 字节对齐跳过。"""
    i, n = 0, len(buf)
    while i + 0x3C <= n:
        (rec_len,) = struct.unpack_from("<I", buf, i)
        if rec_len == 0:
            if not skip_zero:
                return
            i += 8
            continue
        if rec_len < 0x3C or i + rec_len > n:
            return
        major, minor = struct.unpack_from("<HH", buf, i + 0x04)
        frn, pfrn = struct.unpack_from("<QQ", buf, i + 0x08)
        usn, = struct.unpack_from("<q", buf, i + 0x18)
        ts, = struct.unpack_from("<q", buf, i + 0x20)
        reason, = struct.unpack_from("<I", buf, i + 0x28)
        nlen, noff = struct.unpack_from("<HH", buf, i + 0x38)
        name = buf[i + noff:i + noff + nlen].decode("utf-16-le", "replace")
        yield {
            "off": i, "ver": f"{major}.{minor}", "frn": frn, "pfrn": pfrn,
            "usn": usn, "ts": EPOCH + datetime.timedelta(microseconds=ts // 10),
            "reason": reason, "name": name,
        }
        i += rec_len


def main():
    with open(sys.argv[1], "rb") as f:
        buf = f.read()
    zeros = buf.count(0)
    recs = list(records(buf))
    if not recs:
        print(f"未解析出任何记录；零字节占比 {zeros/len(buf):.2%}")
        return
    first, last = recs[0], recs[-1]
    print(f"记录数 {len(recs)}  零字节占比 {zeros/len(buf):.2%}")
    print(f"首条: usn={first['usn']} @ {first['ts']} {first['name']!r}")
    print(f"末条: usn={last['usn']} @ {last['ts']} {last['name']!r}")
    gaps, prev = 0, recs[0]["usn"]
    for r in recs[1:]:
        if r["usn"] - prev > 0x100000:
            gaps += 1
        prev = r["usn"]
    print(f"疑似编号断口 {gaps} 处（阈值 0x100000）")


if __name__ == "__main__":
    main()
```

脚本输出里最重要的不是"记录数"，而是**首条与末条的 `usn` 与时间**：两者之差给出了缺口的上界，零区占比给出了"是裁剪还是写零"的初步判断。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"日志为空"直接判为删除 | 其实从未启用 | 查 `$MFT` 里 `$UsnJrnl` 记录是否存在 |
| 认为 `deletejournal` 会立即完成 | `/d` 秒回 | 看 `$SI` 的 M 时间是否仍在变化、日志是否处于中间态 |
| 把自然 trim 当成人为清空 | 尾部记录缺失 | 用 `MaximumSize + AllocationDelta` 算理论保留窗口 |
| 忽略 `UsnJournalID` 变化 | 时间线"接不上" | `queryjournal` 取当前 ID，与残留记录所属 ID 对照 |
| 用 `$MFT` 记录号直接当文件名 | 记录号复用 | 同时比对 `$FILE_NAME` 的序列号（SequenceNumber） |
| 把 USN 时间当本地时间 | 整体偏移 | `TimeStamp` 是 UTC FILETIME，先换算再对齐事件 |
| 忘了快照里的旧 `$J` | 主卷"干净" | 列 VSS 快照，挂载后单独取 `$UsnJrnl` |
| 断言删除的精确时刻 | 缺口窗口说不清 | 只给区间与偏序，明确标注"落在缺口内" |

## 进阶方向

1. **`$SI.Usn` 为 0 的比例统计**：对全卷做直方图，正常卷与"被 `deletejournal` 遍历过"的卷分布差异明显，可做成判据（未验证在混合负载卷上的误报率）。
2. **`$Max` 字段逆向**：确认不同 Windows 版本下 `$Max` 的字段布局与长度，从而可靠地反推删除前的上限参数（未验证）。
3. **checkpoint 与 `$LogFile` 的联动**：日志裁断发生在 checkpoint，而 checkpoint 会向 NTFS log file 写恢复记录，两处证据可以互证（详见 `$LogFile` 篇）。
4. **跨重启的中间态刻画**：`/d` 后在遍历中途断电留下的"半清"卷，其 `$SI.Usn` 分布呈现明显的顺序性（按记录号递增），可用来估计遍历进度。
5. **自动化断口检测**：把 USN、MFT、开机事件三轴归一化后做滑窗一致性检验，自动输出"不可用窗口"，替代人工比对。

## 参考来源

- [fsutil usn — Windows Server 命令行文档](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn) （访问于 2026-12-14）
- [USN_JOURNAL_DATA_V0 structure](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_journal_data_v0) （访问于 2026-12-14）
- [New Technologies File System (NTFS) — libyal/libfsntfs](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc) （访问于 2026-12-14）
- [msuhanov/dfir_ntfs — NTFS/FAT parser for DFIR](https://github.com/msuhanov/dfir_ntfs) （访问于 2026-12-14）
- [jschicht/LogFileParser — parser for $LogFile on NTFS](https://github.com/jschicht/LogFileParser) （访问于 2026-12-14）
- [chkdsk — Windows Server 命令行文档](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk) （访问于 2026-12-14）
- [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
