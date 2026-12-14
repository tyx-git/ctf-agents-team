---
title: CTF Forensics - $LogFile 回绕与伪造
categories: ["forensics"]
topics:
  - NTFS $LogFile 布局
  - LSN 与事务回绕
  - chkdsk /l 缩容
  - 事务伪造与校验破绽
  - ext4 jbd2 对照
signals:
  - "$LogFile 的 $DATA 实际簇数远小于同版本同容量卷的基线"
  - "RSTR 页头 ChkdskLsn 非零且超前于日志内保留事务的 LSN 区间"
  - "client 数组缺少 NTFS 项，或出现未知的 4 字符 client 名"
  - "页首 LSN 的偏移分量回跳而序列号未同步递增"
  - "$MFT 记录头 LSN 早于日志中删除该文件的那条事务"
  - "USN 有 FILE_CREATE 记录但 $LogFile 里找不到对应事务"
  - "Chkdsk 事件 26212/26213/26214 与 $LogFile 的 $SI 修改时间对不上"
load_when: 当题目给出 NTFS 卷镜像或 $LogFile 抽取件，需要判断日志是否被缩容、自然回绕或离线伪造，或需要解释"为什么某个删除动作在日志里查不到"时阅读。
---

# CTF Forensics - $LogFile 回绕与伪造

> **适用版本**：NTFS 的 $LogFile 自 NT 4.0 SP4 引入，覆盖 Windows 10/11 与 Server 2016–2025；ext4 对照部分覆盖 5.x 至 7.x 主线内核（本文写作时上游文档为 7.4.0-rc6）。
> **最后更新**：2026-12-14
> **覆盖**：RSTR 重启页与日志页布局、LSN 回绕判定、`chkdsk /l` 缩容原语、整文件替换与事务伪造的校验破绽、ext4 jbd2 的同构问题与差异。
> **参考**：见文末「参考来源」，核心为 chkdsk 与 fsutil 官方文档、LogFileParser、libfsntfs 格式文档、内核 ext4 journal 文档。
> **边界**：`$MFT` 记录头与 `$SI`/`$FN` 属性解析见 `forensics-ntfs-mft`；ext4 journal 的块级恢复与 `debugfs` 实操见 `forensics-ext4-journal`；USN 侧的删除与截断见 `forensics-usn-journal-deletion`。本卡只回答一个问题：日志本身被回绕、缩容或伪造之后，卷上还剩哪些无法自洽的矛盾。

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

反取证视角的核心不是"日志里有什么"，而是"日志的边界被人动过"。以下十条按出现频率排序，看到左列即可右转对应章节。

| 看到的现象 | 说明什么 | 先查哪里 |
| --- | --- | --- |
| `$LogFile` 的 `$DATA` 只有 1–16 MB，而同版本同容量卷普遍是几十 MB | 被 `chkdsk /l:<size>` 缩容，或整文件被替换 | `$MFT` 中 2 号记录的 `$DATA` 分配簇数 |
| RSTR 页头 `ChkdskLsn` 非零且远大于日志内任何事务的 LSN | 卷跑过 chkdsk，日志被"合法重置" | Application 日志中 Chkdsk/Wininit 事件 |
| client 数组里没有 `NTFS`，或出现 4 字符的陌生 client 名 | 文件来自另一台机器/另一版本 | RSTR 的 `ClientArrayOffset/Length` |
| 页首 LSN 的偏移分量出现从大到小的跳变，序列号却没同步 +1 | 页被拼接或截断，不是自然回绕 | LSN 全序列排序后的断点位置 |
| 某 `$MFT` 记录头的 LSN 早于日志中"删除该文件"的事务 | 记录头被回填，或日志事务是伪造的 | 记录头 LSN 与事务 LSN 的偏序关系 |
| `$J` 里有 `FILE_CREATE` 却找不到任何对应事务 | 日志被回绕覆盖，或与 USN 一起被清 | 两个日志的时间/序号交集 |
| Chkdsk 事件 26212/26213/26214 的时间与 `$LogFile` 的 `$SI` 修改时间矛盾 | 文件被外部写回，事件只是掩护 | 事件 XML 与 `$SI` 四时间戳 |
| `$LogFile` 的四个 `$SI` 时间戳完全相同且等于卷创建时间 | 从模板卷整体拷贝 | `$SI`/`$FN` 交叉，对比卷序列号 |
| 最后一条 checkpoint 记录指向的 LSN 超出文件长度 | 尾部被截断，checkpoint 是伪造的 | checkpoint 与 `FileSize` 字段 |
| ext4 卷上 `s_start` 非零但找不到任何 commit block 收尾 | journal 被整段清零 | `s_sequence` 与 descriptor 链 |

## 核心知识点

### 时效性：当前版本窗口与失效分层

先明确哪些手法今天还有效、哪些只是历史。反取证卡片最容易写错的地方就是把已经失效的机制当成现役。

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `chkdsk /l:<size>`（NTFS 专用） | 直接改写 `$LogFile` 大小；缩容即丢弃尾部旧事务 | 仍有效，Win11/Server 2025 保留该开关 |
| `$LogFile` 默认大小随卷容量与簇大小浮动 | 不存在"固定默认值"，判"被改小"必须用同现场基线 | 需现场基线，不能凭印象 |
| 日志 client 数组含 `NTFS` 与 `SMBS` 两类 client | 老解析器只认单 client，会错判文件损坏 | 2012 年后格式；2026 仍是两个 client |
| 页级 USA（update sequence array）保护 | 手工拼页最先卡死在这里，校验不过的页视同撕裂 | 自 NTFS 1.2 起，未失效 |
| NTFS 在 checkpoint 时写入恢复记录 | "旧事务消失"本身合法，是攻击者最好的外衣 | 语义未变 |
| ext4 `metadata_csum`（e2fsprogs 1.43+ 默认） | 伪造 jbd2 事务必须重算 CRC32C，成本陡增 | 2026 主流发行版默认开启 |
| `EXT4_IOC_CHECKPOINT` 的 `ZEROOUT` 标志 | 一条 ioctl 即可把 journal 块清零（官方注明可用于删除类 SLO） | 需按所用内核文档核实版本窗口（未验证具体引入版本） |

失效层：早期"直接改 `$LogFile` 头部让 chkdsk 跳过重放"的思路，在现版本上会被 USA 与 checkpoint 一致性检查拦下；能过检查的只剩"让变化看起来从未发生"，而这必须同时处理 USN 与 MFT，代价随卷规模线性上升。

### $LogFile 的物理布局：重启页、页与记录

文件由重启页（restart page）和若干定长日志页组成。重启页给出全局参数，偏移按 32 位对齐，实测以 0x30 为界：

| 偏移 | 类型 | 字段 | 用途 |
| --- | --- | --- | --- |
| 0x00 | char[4] | magic | 固定 `RSTR`，文件被清零后这里最先消失 |
| 0x04 | u16 | UsaOffset | USA 数组相对文件头的偏移 |
| 0x06 | u16 | UsaCount | USA 项数，通常等于扇区数 + 1 |
| 0x08 | u64 | ChkdskLsn | chkdsk 最近一次重置日志时的 LSN |
| 0x10 | u32 | SystemPageSize | 系统页大小，一般为 0x1000 |
| 0x14 | u32 | LogPageSize | 单个日志页大小 |
| 0x18 | u16 | RestartAreaOffset | 重启区偏移 |
| 0x1A | u16 | RestartAreaLength | 重启区长度 |
| 0x1C | u16 | ClientArrayOffset | client 数组偏移 |
| 0x1E | u16 | ClientArrayLength | client 数组长度 |
| 0x20 | u64 | FileSize | 日志逻辑长度 |
| 0x28 | u32 | LastLsnDataLength | 最后一条记录的数据长度 |
| 0x2C | u16 | RecordLength | 重启区内记录的固定长度 |
| 0x2E | u16 | LogPageDataOffset | 页内数据区起始偏移 |

每个日志页固定 `LogPageSize` 长，页头承载本页 LSN、上一页末 LSN、标志与页序（后续字段顺序以实现为准，解析时先用魔数试读再定型）。页尾 2 字节存放该页的 update sequence number，USA 数组的第 0 项与之相同，其余项分别覆盖每个扇区末尾的 2 字节——这是 NTFS 防止"写一半掉电"的机制，也是伪造者的第一道墙：手工构造的页若 USA 对不上，NTFS 与本机解析器都会把它当作撕裂页丢弃。

最关键的一点，也是本卡的立足点：**事务记录里没有时间戳**。日志只记 LSN、前后链、client 索引和 redo/undo 数据，所有"什么时候发生的"都要回到 `$MFT` 的 `$SI` 与 `$FN` 去取。于是伪造者必须同时改两处，而这两处的自洽条件方向相反，矛盾就出在这里。

### LSN 的构成与回绕判定

LSN 是 8 字节值，可拆成"序列号"与"文件内偏移"两个分量：正常追加时偏移单调增，环形缓冲写满后偏移回到起点、序列号递增。两分量的具体位宽与是否需要左移对齐，各家实现描述不一（未验证），但判定不依赖位宽——

1. 取所有页首 LSN，按文件偏移排序；
2. 若偏移分量出现"从大跳到小"而序列号没有对应递增，即为拼接或截断；
3. 若偏移分量回到起点且序列号连续递增，是自然回绕，合法；
4. 再检查回绕点之前是否存在 checkpoint 记录：checkpoint 之前的修改已落盘、日志不再需要，因此被覆盖属于设计行为。

第 4 条是攻防的分水岭。攻击者希望你把"目标时间段的事务消失"解释成回绕，而回绕要成立，就必须有 checkpoint 覆盖那个时间段；伪造 checkpoint 又会带来指向越界、链断、与 `$MFT` 记录头 LSN 不符等新矛盾。检测侧的任务就是把"回绕"这个借口证伪。

### 攻击者的三条路径：缩容、逼迫回绕、离线替换

**缩容**是成本最低的一条。`chkdsk /l:<size>` 是官方开关，语义就是"把 $LogFile 改成这个大小"，缩小后尾部旧事务直接不存在。前置条件是拿到卷的独占或离线访问权；代价是 Application 日志里会留下 Chkdsk 与 Wininit 事件，并且 `$LogFile` 的 `$SI` 修改时间会跳到操作时刻。适用于"删掉半小时前的痕迹，但不在乎有人知道卷被维护过"。

**逼迫回绕**不碰任何工具，纯用合法元数据操作把环形缓冲滚过目标窗口：批量创建删除、重命名、改 ACL、写 alternate data stream。前置条件是攻击者已在系统上有执行权限且时间充裕。代价极其显眼——`$MFT` 记录号暴涨、`$J` 里出现海量无意义记录、目录项反复重排，检测侧一眼就能看出"这台机器在被清理前后做过异常密集的元数据操作"。

**离线替换**最彻底也最脆：从同版本、同容量、同簇大小的机器上取一份 `$LogFile` 覆盖。`FileSize`、client 数组、`ChkdskLsn`、序列号起点都与本地卷不符；更致命的是 `$LogFile` 自己的 `$SI` 记录着它"被创建/修改"的时刻，与卷上其他文件的时间线无法对齐。

还有一条变体路径常被忽略：只改 `ChkdskLsn`，把"恢复点"往前推，让分析器认为回绕点之前的日志已被 chkdsk 清理。这不需要动页内容，绕过 USA，但会让 `ChkdskLsn` 大于日志内实际保留的最大事务 LSN——一个纯粹的逻辑矛盾，靠对账就能抓出来。

### 伪造事务的校验破绽

真正困难的是"伪造一条看起来正常的删除/创建事务"。逐条列破绽，这也是检测侧的检查清单：

- **USA 不匹配**：页作废，解析器直接跳过或报撕裂。伪造者必须为每组 512 字节重算扇区尾的 USN 并回填数组，任何一处漏算都留痕。
- **记录头 LSN 一致性**：一条事务真正重放过，它修改的 `$MFT` 记录头 LSN 必然等于或晚于该事务的 LSN。伪造事务而不同步改全卷记录头，偏序关系立刻崩——这是最难补的一环，因为记录头分散在整卷。
- **事务链完整性**：每条记录带前一 LSN，链断即缺口。补链需要伪造整段前驱，工程量随回溯深度指数上升。
- **checkpoint 越界**：checkpoint 指向的 LSN 必须落在 `FileSize` 之内且不大于最后一条事务。
- **client 索引指向空槽**：伪造者常忽略 client 数组，写出指向不存在 client 的记录。
- **时间自洽**：要让某文件"看起来从未被创建"，`$SI` 的四个时间戳、`$FN` 的副本、`$J` 的创建记录必须同步消失，而 `$LogFile` 自身的 `$SI` 修改时间又无法解释为何日志被重写。
- **与 USN 的矛盾**：`$J` 是"卷上发生过什么"的独立副本，除非连 USN 一起删（见 `forensics-usn-journal-deletion`），否则两份记录必有一份对不上。

结论：单点伪造可行，闭环伪造不可行。反取证在 CTF 里通常只做到"制造足够大的缺口让直接查询失败"，而解题的突破口正是缺口边缘那几条没被处理干净的事务。

### ext4 jbd2：同构问题的另一套校验

把视野挪到 ext4，问题结构完全一样，只是校验手段换了。jbd2 的每个块以 12 字节公共头开始：`h_magic`（0x00，固定 0xC03B3998）、`h_blocktype`（0x04，1=descriptor、2=commit、3=superblock v1、4=superblock v2、5=revoke）、`h_sequence`（0x08，事务号）。**所有 jbd2 字段按大端存放，与 ext4 本体相反**，这是手工解析时最常见的翻车点。

事务由 descriptor 块加若干数据块组成，以 commit 块收尾。官方语义写得很直白：没有 commit 记录，或校验和对不上，重放时整个事务被丢弃——于是"删掉 commit 块"反而成了最像崩溃现场的伪造方式。commit 块 32 字节，`h_checksum_type` 在 0x0C、`h_checksum` 在 0x10、`h_commit_sec`（be64，Unix 秒）在 0x30、`h_commit_nsec` 在 0x38。**ext4 的 commit 自带时间戳，NTFS 的 $LogFile 没有**，这是两套日志在反取证成本上的实质差异：ext4 伪造者可以自填时间，但要与 inode 时间、`h_sequence` 单调性一致；NTFS 伪造者连自填的机会都没有，只能去改 `$SI`。

journal 超级块 1024 字节，关键字段：`s_blocksize` 0x0C、`s_maxlen` 0x10、`s_first` 0x14、`s_sequence` 0x18、`s_start` 0x1C、`s_checksum_type` 0x50、`s_checksum` 0xFC。文档特别纠正了一个常见误判：**`s_start` 为零并不代表 journal 干净**。journal inode 通常是 8 号，其前 68 字节被复制进 ext4 超级块，可用于交叉验证文件是否被换成另一个卷的 journal。

校验能力由特性位决定：兼容位 `JBD2_FEATURE_COMPAT_CHECKSUM`(0x1)，不兼容位 `REVOKE`(0x1)、`64BIT`(0x2)、`ASYNC_COMMIT`(0x4)、`CSUM_V2`(0x8)、`CSUM_V3`(0x10)、`FAST_COMMIT`(0x20)；校验算法 1=CRC32、2=MD5、3=SHA1、4=CRC32C。开了 `CSUM_V2/V3` 之后，descriptor 块尾与 commit 块尾都有校验和，覆盖 journal UUID + 块内容，伪造者必须先拿到 UUID 再重算——与 NTFS 的 USA 是同一类"让你算得出来但算不对"的设计。

Linux 侧还有一个与 `chkdsk /l` 对位的原语：`EXT4_IOC_CHECKPOINT`，带 `DISCARD` 或 `ZEROOUT` 标志可以在 checkpoint 之后把 journal 块丢弃或清零，官方文档明说它可用于"快照前"与"满足内容删除 SLO"。换句话说，Linux 上"合法地把日志抹掉"只需要一次 ioctl，且不产生 Windows 侧那样显眼的 chkdsk 事件——检测侧只能从 `s_sequence`、commit 链断裂和文件系统元数据的时间线里找补。

## 攻击链与解题流程

### Step 1：定位 $LogFile 并建立大小基线

**目的**：判断"缩容"这条最便宜的路径是否被动用过，先拿到文件大小与时间戳两个硬指标。

**命令**：

```powershell
# 元文件需管理员权限；先看大小与 $SI 时间
cmd /c dir /a:h C:\$LogFile
Get-Item -LiteralPath 'C:\$LogFile' -Force | Select-Object Length, CreationTime, LastWriteTime

# 查询当前日志大小（省略 size 即只显示），注意需卷锁定
chkdsk C: /l
```

```bash
# 镜像场景：直接从镜像里取 2 号 MFT 记录的 $DATA 大小做对照
fsstat -o 2048 image.dd | grep -i logfile
```

**失败分支**：`Get-Item` 报拒绝访问或返回 0 字节，说明卷在使用中或权限不足，改走镜像/`\\.\C:` raw 读；`chkdsk /l` 报 "volume is in use by another process"，对系统卷需重启生效，对数据卷先卸载或用离线镜像，不要为了跑命令去强行 dismount 生产卷。

### Step 2：解析 RSTR 重启页与 client 数组

**目的**：确认文件是不是"这个卷的这份日志"。`magic`、`ChkdskLsn`、client 列表三者一起看，替换文件几乎无处可藏。

**命令**：

```powershell
# LogFileParser 是社区常用的独立解析器，输出 CSV 便于对账（参数以仓库 README 为准）
LogFileParser.exe -f 'C:\$LogFile' --csv logfile.csv
```

```bash
# 没有现成工具时先手工读 0x30 字节头（见核心知识点的偏移表）
xxd -g 1 -l 64 "$LogFile"
```

判读顺序：`RSTR` 是否在原位 → `FileSize` 与实际文件长度是否一致 → `client` 数组里能否找到 `NTFS` → `ChkdskLsn` 是否大于日志内最大事务 LSN。

**失败分支**：头 4 字节不是 `RSTR`，说明文件被清零或压根取错了对象（`$LogFile` 有时是稀疏/压缩属性，抽取时会得到全零），先用 `$MFT` 2 号记录的 `$DATA` runlist 确认数据位置再重新抽取；若 `LogFileParser` 直接崩溃，多半是 client 数组长度字段被改坏，退回手工解析。

### Step 3：建立 LSN 时间线并定位回绕点

**目的**：把"旧事务消失"从"可疑"降为"可判定"。回绕合法与否，取决于序列号是否连续、是否有 checkpoint 覆盖。

**命令**：

```bash
# 导出全部事务的 LSN 与前一 LSN，按文件偏移排序后看断点
python logfile_triage.py logfile.bin
```

判据三条：序列号连续递增且偏移回跳 = 自然回绕；偏移回跳但序列号未增 = 拼接；序列号跳号且无 checkpoint = 截断。把回绕点记成一个时间窗，后面所有"缺失"都要落在这个窗里才解释得通。

**失败分支**：页内 LSN 解析出全零或明显乱序，先怀疑字段假设错（页头首 8 字节未必是 LSN，换个偏移试读），再怀疑 USA 未通过导致整页被跳过——两者现象相似但结论相反，务必先跑 USA 校验再下"被篡改"的结论。

### Step 4：与 USN、$MFT 三方对账

**目的**：日志的缺口必须能与另外两份独立记录对上，单看一份日志无法自证清白。

**命令**：

```powershell
# USN 侧：导出全部记录（删除日志会导致此步失败，见 USN 卡片）
fsutil usn readjournal C: csv > usn.csv

# MFT 侧：导出记录及记录头 LSN、$SI 四时间戳
MFTECmd.exe -f 'C:\$MFT' --csv mft_out --csvf mft.csv
```

对账三问：USN 里的创建/删除事件在日志里有没有对应事务；`$MFT` 记录头 LSN 是否落在日志保留区间内；三份记录的时间窗重叠部分是否自洽。任一问答"否"，缺口就定位到了具体文件与具体时刻。

**失败分支**：`fsutil usn readjournal` 报日志不存在，说明 USN 已被删除或卷刚被 chkdsk 重置，此时 `$J` 为空本身就是重要证据（转 `forensics-usn-journal-deletion` 的判别流程）；`MFTECmd` 解析 `$MFT` 报太多坏记录，先确认镜像是否在活动卷上抓取（撕裂帧），换 VSS 快照或离线镜像重取。

### Step 5：验证伪造——USA、LSN 偏序与时间自洽

**目的**：把"缺口"与"伪造"区分开。缺口可能只是回绕，伪造一定会在某处不自洽。

**命令**：

```bash
# 校验每一页的 USA，并检查 checkpoint 指向是否越界
python logfile_triage.py logfile.bin --check-usa --check-checkpoint

# ext4 对照：确认校验算法与特性位，再决定能不能重算
dumpe2fs -h /dev/sdb1 | grep -E 'features|journal'
```

三条硬判据：页尾 USN 与 USA[0] 必须相等，其余项必须覆盖各扇区末 2 字节；checkpoint 的 LSN 不得超出 `FileSize` 与最大事务 LSN；同一条删除事务涉及的 `$MFT` 记录头 LSN 必须 ≥ 该事务 LSN。三条里任一条破，基本可以判定是人为构造。

**失败分支**：三条全部通过但结论仍可疑，说明伪造做到了闭环，此时放弃单点取证，转向"行为侧"——chkdsk 事件、`$LogFile` 的 `$SI` 时间、卷上其他文件的元数据密度分布，用这些旁证构造时间线矛盾。

## 常见变体与绕过

1. **单纯缩容**：`chkdsk /l:1m` 把日志压到 1 MB，旧事务全丢。破绽是 Chkdsk 事件与 `$SI` 修改时间，以及对同一卷历史镜像的对比。
2. **逼迫自然回绕**：脚本化创建删除十万个空文件，把环形缓冲滚过目标窗口。破绽是 `$MFT` 记录号暴涨与 `$J` 里成片的无意义记录。
3. **整文件替换**：从同版本机器移植 `$LogFile`。破绽是 client 数组、`FileSize`、`ChkdskLsn` 与本地卷不符，以及文件自身的 `$SI` 时间。
4. **只改 ChkdskLsn**：把恢复点前移，不动页内容。破绽是 `ChkdskLsn` 大于日志内实际最大事务 LSN。
5. **USN 与日志双清**：先删 USN 再逼回绕，两份副本同时消失。破绽是两条操作在事件日志上留有先后顺序，且 `$J` 与 `$Max` 的存在性组合会露馅。
6. **制造合法崩溃**：断电或蓝屏让回绕看起来是事故。破绽是事件 41/6008 与崩溃前元数据活动的密度是否匹配。
7. **VSS 快照**：攻击者删掉卷上版本，却忘了快照里还有旧的 `$LogFile`。检测侧应主动挂载快照做时间序列对比。
8. **伪造 checkpoint**：插入一条"此前都已落盘"的 checkpoint，让分析器接受缺口。破绽是 checkpoint 指向越界、事务链在 checkpoint 处断裂、记录头 LSN 与 checkpoint 不一致。
9. **ext4 删 commit 块**：伪装成崩溃未提交，重放时事务被丢弃。破绽是 descriptor 存在却无对应 commit，且块尾校验和无法解释。
10. **ext4 整段清零**：用 `EXT4_IOC_CHECKPOINT` 的 `ZEROOUT` 抹掉 journal。破绽是 `s_sequence` 与 `s_start` 对不上、commit 链整体缺失、superblock 里的 journal inode 副本被改过。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `LogFileParser` | 解析 `$LogFile`，导出事务/重启页/checkpoint 为 CSV | 社区工具，参数以仓库 README 为准 |
| `dfir_ntfs` | Python 的 NTFS/FAT 解析库，可编程序化遍历 `$LogFile` | 适合写对账脚本 |
| `libfsntfs`（格式文档） | NTFS 结构权威描述，`$LogFile` 与 `$MFT` 字段对照 | 只读文档，不含解析器 |
| `MFTECmd` | 导出 `$MFT` 记录及记录头 LSN、`$SI` 时间戳 | 对账的另一半 |
| `fsutil usn` | 读/建/删 USN journal，判断缺口是否被主动制造 | 见 USN 卡片 |
| `chkdsk /l` | 查询或改写 `$LogFile` 大小——攻击与核验两用 | 改写需卷锁定 |
| `dumpe2fs -h` | 查看 ext4 特性位与 journal 参数 | 决定能否重算校验 |
| `debugfs -R "dump <8>"` | 从 ext4 卷导出 8 号 inode 的 journal 内容 | 只读操作 |
| `xxd` / `hexdump` | 手工核对 RSTR 头与 USA | 最朴素的验证手段 |
| `Volatility 3` | 从内存镜像恢复 NTFS 缓存与日志页 | 需对应符号表 |
| `Autopsy` / `X-Ways` | 图形界面对账时间线 | 适合出报告 |

**只读分诊脚本**（可直接复制运行，只读不写盘）

```python
#!/usr/bin/env python3
"""$LogFile 只读分诊：解析 RSTR 头、校验页级 USA、检查 LSN 单调性。
不做任何写入；行内注释为判据说明。"""
import struct
import sys
from pathlib import Path

# RSTR 头布局：偏移、struct 格式、字段名（见核心知识点偏移表）
RSTR = [
    (0x00, "<4s", "magic"), (0x04, "<H", "usa_offset"),
    (0x06, "<H", "usa_count"), (0x08, "<Q", "chkdsk_lsn"),
    (0x10, "<I", "system_page"), (0x14, "<I", "log_page"),
    (0x18, "<H", "restart_off"), (0x1A, "<H", "restart_len"),
    (0x1C, "<H", "client_off"), (0x1E, "<H", "client_len"),
    (0x20, "<Q", "file_size"), (0x28, "<I", "last_lsn_len"),
    (0x2C, "<H", "record_len"), (0x2E, "<H", "page_data_off"),
]


def parse_header(buf):
    """取 RSTR 头；magic 不在原位时返回 None，说明文件被清零或取错对象。"""
    hdr = {}
    for off, fmt, name in RSTR:
        (hdr[name],) = struct.unpack_from(fmt, buf, off)
    if hdr["magic"] != b"RSTR":
        return None
    return hdr


def check_usa(page):
    """校验一页的 update sequence array：页尾 USN 与 USA[0] 相等，
    其余项分别覆盖每个 512 字节扇区的末 2 字节。"""
    if len(page) < 512:
        return False
    usn = page[-2:]                       # 页尾两字节是校验哨兵
    count = len(page) // 512
    usa = [page[-2 * (i + 1):-2 * i] for i in range(count)]
    if usa[0] != usn:
        return False
    for i in range(1, count):
        if page[i * 512 - 2:i * 512] != usa[i]:
            return False
    return True


def scan(buf, page_size):
    """按页读首 8 字节当 LSN，报告 USA 失败页与 LSN 非单调点。
    首 8 字节是否就是 LSN 取决于版本，异常时应打印原始值供人工判读。"""
    bad, prev = [], None
    for idx in range(0, len(buf) - page_size + 1, page_size):
        page = buf[idx:idx + page_size]
        if not check_usa(page):
            bad.append(idx // page_size)
        (lsn,) = struct.unpack_from("<Q", page, 0)
        if prev is not None and lsn and prev and lsn < prev:
            print(f"[!] 页 {idx // page_size} LSN 回跳：0x{prev:016x} -> 0x{lsn:016x}")
        prev = lsn or prev
    if bad:
        print(f"[!] USA 校验失败页：{bad[:20]}（共 {len(bad)} 页）")


def main(path):
    buf = Path(path).read_bytes()
    hdr = parse_header(buf)
    if hdr is None:
        print("[-] 未找到 RSTR 头：文件被清零，或抽取的 $DATA 不对")
        return 1
    for name in ("usa_count", "system_page", "log_page", "file_size", "chkdsk_lsn"):
        print(f"{name:12} = 0x{hdr[name]:x}")
    if hdr["log_page"] == 0:
        print("[-] LogPageSize 为 0，头被改坏")
        return 1
    scan(buf, hdr["log_page"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "$LogFile"))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把日志回绕当异常 | 一看到事务缺口就判"被删" | 检查回绕点前是否有 checkpoint；有则回绕合法 |
| 拿 `chkdsk /l` 的显示值当默认基线 | 误判为缩容 | 用同版本、同容量、同簇大小的卷做基线对比 |
| 不跑 USA 直接信任页内容 | 解析出乱码事务与荒谬 LSN | 先校验扇区尾哨兵，失败页整体跳过 |
| 用记录头 LSN 推断文件创建顺序 | 顺序与 `$SI` 矛盾 | LSN 只反映最近一次元数据变更，创建时间看 `$SI`/`$FN` |
| 认为 `$LogFile` 自带时间戳 | 找不到"事务发生时间" | 事务无时间字段，时间只能从 `$MFT` 的 `$SI` 反推 |
| 把 ext4 `s_start == 0` 当 journal 干净 | 漏掉未重放事务 | 官方文档明确否认该假设，改看 `s_sequence` 与 commit 链 |
| 在活动卷上直接 raw 读 | 读到撕裂页、LSN 乱序 | 先取镜像或挂 VSS 快照，再解析 |

## 进阶方向

- **从内存镜像恢复日志页**：NTFS 会把最近写过的元数据缓存在池里，`Volatility 3` 的 NTFS 相关插件可按物理地址扫描 `RSTR` 与页头特征（具体插件名与可用性未验证）。
- **事务 redo 数据反推被删内容**：小文件的 `$DATA` 常整块进入日志事务，理论上可从 redo 数据还原删除前内容；工程量大但结论强，值得在时间充裕的比赛里尝试。
- **checkpoint 周期与系统负载的基线建模**：不同工作负载下 checkpoint 间隔有统计规律，偏离基线的"回绕"更可疑（未验证可复现性）。
- **LSN 偏序的形式化检测**：把 `$MFT` 记录头 LSN 与日志事务建成有向图，环与逆序边即伪造证据，适合写成自动化流水线。
- **ext4 fast commit 的 TLV 伪造面**：`EXT4_FC_TAG_*` 采用 tag-length-value 编码，尾部有 CRC，理论上存在截断或重排的空间（未验证）。

## 参考来源

- [chkdsk](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk) （访问于 2026-12-14）
- [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn) （访问于 2026-12-14）
- [USN_JOURNAL_DATA_V0 structure](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_journal_data_v0) （访问于 2026-12-14）
- [jschicht/LogFileParser](https://github.com/jschicht/LogFileParser) （访问于 2026-12-14）
- [libfsntfs: New Technologies File System (NTFS)](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc) （访问于 2026-12-14）
- [msuhanov/dfir_ntfs](https://github.com/msuhanov/dfir_ntfs) （访问于 2026-12-14）
- [3.6. Journal (jbd2) — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/filesystems/ext4/journal.html) （访问于 2026-12-14）
- [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
