---
title: "CTF Forensics - MFT SI/FN 双时间戳定向篡改"
categories: ["forensics"]
topics:
  - "$STANDARD_INFORMATION 与 $FILE_NAME 时间戳的字段偏移"
  - "只改 SI 留下的 FN/I30 矛盾"
  - "raw $MFT 写入的前置条件与 USA fixup"
  - "$LogFile 与 $UsnJrnl 给出的时间窗"
  - "时间戳矛盾判据与误报边界"
signals:
  - "同一记录内 SI 创建时间与 FN 创建时间不相等"
  - "Sysmon EID 2 命中目标文件（进程修改了文件创建时间）"
  - "$UsnJrnl 出现 USN_REASON_BASIC_INFO_CHANGE 但无 DATA_OVERWRITE"
  - "SI 四个时间全为零或 1601-01-01 00:00:00"
  - "文件创建时间早于父目录创建时间"
  - "$I30 索引项内嵌的 FILE_NAME 时间与 0x30 属性不一致"
  - "VSS 旧快照中的 SI 与现卷不同且快照更晚"
  - "LNK/Prefetch/SRUM 中的首次出现时间晚于文件 SI 创建时间"
load_when: "目标出现 SI 与 FN 时间不一致、创建早于修改或 Sysmon EID 2 等信号，需要判断时间戳是否被定向篡改、如何复现原语、以及从其它工件反推真实区间时加载本文"
---

# CTF Forensics - MFT SI/FN 双时间戳定向篡改

> 适用版本：Windows 7 SP1 至 Windows 11 24H2 / Server 2025 的 NTFS 卷；以离线镜像分析为主，在线仅做只读校验与查询
> 最后更新：2026-12-14
> 覆盖：SI 与 FN 两类时间戳的存储面、SetFileTime 的能力边界、raw $MFT/$I30 写入原语、$LogFile 与 $UsnJrnl 的时间窗、判据与误报
> 参考：见文末「参考来源」；核心依据为 Microsoft FILETIME/SetFileTime 文档、MS-FSA 附录 A、libfsntfs 格式说明与 MFTECmd 实现
> **边界**：`forensics-ntfs-mft.md` 讲 MFT 记录结构、属性解析与文件雕复；`forensics-windows-lnk.md` 讲 LNK/JumpList 字段与打开痕迹。本文不重复记录格式入门，只谈「把时间改掉」这一动作在各存储面留下什么、取证方如何把它反推成一个区间。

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

时间戳篡改的题干通常只有一句话：「这个文件到底是什么时候出现的」。判读的关键不是找一个"可疑时间"，而是把**四个互相独立的存储面**摆在一起看谁先崩：SI、FN、$I30 索引项、以及卷级日志（$LogFile/$UsnJrnl）。任何一次合法写入都会让某一面变化，而定向篡改只能覆盖其中一面或两面。

| 观察到的现象 | 说明什么 | 下一步 |
| --- | --- | --- |
| SI 创建时间 ≠ FN 创建时间（同一记录内 0x10 与 0x30） | 正常创建时 NTFS 在同一次操作里把两者写成同一个值；不等即至少一面被直接写过 | 读该记录全部属性，确认是否只改了一处 |
| SI 创建时间 > SI 修改时间 | 「回到过去」式篡改，或从归档解包时保留了源 mtime | 查 USN 是否在同一秒有 BASIC_INFO_CHANGE |
| 四个时间全为零或 1601-01-01 | 工具写入时传了 0，或粗暴截断；Windows 自身写入不会产生这种值 | 直接列为 timestomp 候选 |
| 文件创建时间早于父目录创建时间 | 物理上不可能：目录必须先存在才能放文件 | 取父目录 MFT 记录做下限 |
| Sysmon EID 2 命中目标文件 | 有进程调用了改创建时间的 API，事件里带前后值 | 用 `PreviousCreationUtcTime` 与 `CreationUtcTime` 对比 |
| $J 中只有 BASIC_INFO_CHANGE（0x8000）而没有 DATA_OVERWRITE/DATA_EXTEND | 内容没动、元数据被改，最典型的 timestomp 指纹 | 记下 USN 的时刻作为"变更发生时间" |
| $I30 索引项里的时间与 0x30 属性不一致 | 有人改了 MFT 记录却没同步目录索引（或工具只改索引副本） | 用 INDXParse/`fls` 对照 |
| 该记录的 LSN 与前后记录断层 | 记录被单独一次写入刷新，且写入时刻晚于其 SI 声称的时刻 | 从 $LogFile 取同 LSN 的 redo 页 |
| VSS 旧快照中的 SI 与现卷不同，且快照时间更晚 | 时间只能被往回改，快照是天然的"改前基线" | 挂载快照导 $MFT 做记录级 diff |
| LNK/Prefetch/SRUM 中该文件首次出现时间晚于 SI 创建时间 | SI 不可信，其它工件给出下限 | 用多个工件取最大下限 |
| 同目录一批文件的时间戳完全相同且精确到秒 | 批量脚本/工具产物，正常文件写入时间不会整齐 | 统计同批文件的纳秒位分布 |

判读顺序建议固定下来：先看 SI 与 FN 是否自洽，再看父目录给出的下限，再看日志给出的变更时刻，最后才用其它工件（LNK、Prefetch、Amcache）交叉。顺序反了容易被"看起来很合理"的时间骗过去。

## 核心知识点

### 四类时间戳的存储面与字段偏移

同一条文件记录在 NTFS 上有三份时间戳副本，加上卷级日志里的历史页，一共四个可读面。它们的更新路径完全不同，这是所有检测的立足点。

- `$MFT` 每条记录 1024 字节，0 号记录即 `$MFT` 自身；簇 4 KiB 时一簇放 4 条记录。记录签名 `FILE`（0x454C4946）位于 0x00，更新序列数组（USA）偏移在 0x04、计数在 0x06，首属性偏移在 0x14，记录号在 0x2C。
- 属性头固定字段：类型 0x00（0x10 = $STANDARD_INFORMATION、0x30 = $FILE_NAME、0x90 = $INDEX_ROOT、0xA0 = $INDEX_ALLOCATION、0xB0 = $BITMAP、0x20 = $ATTRIBUTE_LIST）、长度 0x04、常驻标志 0x08、属性名长度 0x09、属性 ID 0x0E；常驻属性的值长度在 0x10、值偏移在 0x14。
- SI 值内偏移：创建 0x00、修改 0x08、MFT 变更 0x10、访问 0x18，各 8 字节 FILETIME（自 1601-01-01 UTC 起的 100 ns 数）；0x20 起是 DOS 属性，0x24 起是版本号与类 ID，Vista 之后 0x30 起追加 owner/security/quota 字段。
- FN 值内偏移：父引用 0x00、创建 0x08、修改 0x10、MFT 变更 0x18、访问 0x20、分配大小 0x28、实大小 0x30、标志 0x38、重解析 0x3C、名长 0x40、命名空间 0x41、文件名 0x42 起为 UTF-16。
- `$I30` 索引项：0x00 文件引用、0x08 项长、0x0A 键长、0x0C 标志、0x10 起为 FN 值副本，因此三份时间在项内偏移是 0x18/0x20/0x28/0x30。索引根在父目录记录的 0x90 属性里，超过一个块后溢出到 0xA0 的 INDX 块。
- 三面的更新责任不同：SI 由 `SetFileTime`/`NtSetInformationFile(FileBasicInformation)` 改；FN 只在改名、建硬链接、生成 DOS 短名时被 NTFS 重写；I30 在目录索引插入/重排时从 FN 复制。只动其中一面，另外两面就会"记住"旧值。
- 精度问题：FILETIME 名义 100 ns，但系统时钟中断粒度通常是 15.625 ms，正常写入的值不会是漂亮的整微秒；反过来，工具若用 `DateTime` 取整到秒写入，纳秒位会呈现一批 `0000000` 的规律。

### SetFileTime 能改什么、改不到什么

这是攻击成本的起点，也是判据的起点。

- Win32 `SetFileTime(h, lpCreation, lpAccess, lpLastWrite)` 要求句柄带 `FILE_WRITE_ATTRIBUTES`；对带只读属性的文件直接打开会失败，需要先清 `FILE_ATTRIBUTE_READONLY`（`attrib -r`），这一步本身就是可观测的前置动作。
- `NtSetInformationFile(FileBasicInformation)` 是同一能力的底层入口，参数是四个 `LARGE_INTEGER`。EDR 的常见落点就是这两个函数，用户态钩子或内核回调都能看到调用者与被改文件。
- 改不到的部分：FN 的四个时间；`$I30` 里已存在的 FN 副本；`$LogFile` 里已经落盘的历史页；以及 USN 记录自身的时间字段（它记的是"变更发生那一刻"，永远是现在）。
- 因此最低成本方案是"只改 SI"，这直接导致 FN 与 I30 保留旧值。反过来，取证时发现 FN 时间"更新"而 SI 更旧，往往是改名操作留下的正常形态，需要区分。
- 合法产生 SI 早于 FN 的路径：跨卷复制、备份还原、压缩包解包（新文件先落盘取当前时间，再由复制器把 SI 改回源时间）、`robocopy /COPY:DAT`、以及事务提交后的重排。所以单看 SI/FN 差值不足以定罪，必须叠加 USN 或父目录下限。

### 原始卷写入：USA fixup 与前置条件

当攻击者要连 FN 甚至 I30 一起改，就必须绕过文件系统 API，直接写卷。

- 前置条件：管理员或 SYSTEM；目标卷可加锁（`FSCTL_LOCK_VOLUME`）或已经卸载。卷上有页面文件、注册表 hive、正在写入的日志时加锁失败，这是最常见的失败分支。
- 读取记录：从 0 号记录的 0x80（$DATA）属性解析 runlist 得到 `$MFT` 的物理布局，再按"记录号 × 1024"定位；只读场景也可用 `FSCTL_GET_NTFS_FILE_RECORD` 直接取单条记录。
- 写入前必须处理 USA：记录尾部存放更新序列号数组，其中保存了每个 512 字节扇区末两字节的原始值；写回时先按数组还原，修改内容后再重新填。不做这一步，NTFS 会把记录判为校验失败，`chkdsk` 也会报错。
- 改完要同步 LSN 与日志：记录的 0x08 处 LSN 若不更新，`$LogFile` 里找不到对应事务，时间线会出现"记录被改过但没有任何一次写"的缺口；反过来，若伪造了一条日志，LSN 连续性又可能与 `$LogFile` 的序号布局对不上。
- 属性溢出：当记录内有 `$ATTRIBUTE_LIST`（0x20）时，SI/FN 可能被拆到扩展记录。只改基础记录，扩展记录里仍留着旧的 FN 副本，用 `istat` 能直接看到两条属性。

### SI/FN/$I30 的一致性判据与误报边界

- 强判据三条：SI 创建时间 ≠ FN 创建时间；文件 SI 创建时间早于父目录 SI 创建时间；SI 出现全零或 1601。这三条几乎不会在正常使用中出现。
- 弱判据（必须叠加）：FN 的 MFT 变更时间很新而 SI 全旧（近期改过名）；I30 与 FN 不等；atime 晚于 mtime 但卷上没有任何读取痕迹。
- 典型误报：从备份还原的目录整棵树 SI 保留、FN 全新建；用 `touch -r` 复制参考时间的运维脚本；容器/虚拟机镜像里被 tar 解包出的文件；以及 Windows 10 1803 之后 atime 基本不再更新导致的"atime 恒旧"。
- 判读产物应该是区间而不是单点：给出"不早于其它工件的最大下限、不晚于日志中最近一次 BASIC_INFO_CHANGE"的窗口，并说明窗口依据。CTF 里题干问"文件何时被创建"，正确答法往往是"SI 声称 X，但 USN 在 Y 有一条元数据变更，因此真实创建时间落在 [Y, …] 且 SI 已被改为 X"。

### $LogFile 与 $UsnJrnl 的时间窗

- `$Extend\$LogFile` 默认 64 MiB，结构是文件头两个 restart area（各 4 KiB）加若干日志记录页；每条记录含 LSN、client、redo/undo 两段，MFT 页更新以物理页镜像形式存放，能直接读出被改记录的旧字节。
- 窗口是"写入量"而不是"时间"：环形覆盖意味着只要磁盘写入够多，几小时前的记录也会被冲掉。攻击方的对应原语是"以量稀释"——批量改几千个文件的时间戳，把目标记录挤出窗口；防守方则必须在采集后第一时间导出 `$LogFile`。
- `$UsnJrnl:$J` 记录 V2 布局：记录长 0x00、主版本 0x04、次版本 0x06、文件引用 0x08、父引用 0x10、USN 0x18、时间戳 0x20、原因 0x28、源信息 0x2C、安全 ID 0x30、属性 0x34、名长 0x38、名偏移 0x3A。改时间戳对应原因位 `USN_REASON_BASIC_INFO_CHANGE`（0x00008000）。
- `$J` 自身可被 `fsutil usn deletejournal /d C:` 删除并重建，重建后 Journal ID 变化、USN 序号归零；`fsutil usn queryjournal` 的输出是这一步的直接证据。`$Max` 流单独保存最大尺寸与分配增量。
- 交叉判读：USN 记录的时间是变更时刻，SI 是被写入的目标值。二者不一致本身不构成矛盾——矛盾在于"SI 声称的时间早于 USN 记录的变更时刻"，这说明 SI 在那次变更里被回写成了更早的值。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Win7 SP1 | SetFileTime 只改 SI，FN 矛盾固定存在；$LogFile 64 MiB | 手法仍成立，但现场已少见；`$MFT` 布局与新版一致 |
| Win8 / 8.1 | 引入 Amcache 作为旁证；`NtfsDisableLastAccessUpdate` 默认仍为禁用 | 旧镜像里 atime 判据比新系统更可信，但不能反推 |
| Win10 1803+ | `NtfsDisableLastAccessUpdate` 改为"系统托管"语义，新增 `NtfsLastAccessUpdatePolicyVolumeSizeThreshold` | atime 判据基本失效；必须以 `fsutil behavior query disablelastaccess` 实测为准 |
| Win10 1903–22H2 | VSS 与 USN 默认开启；`$J` 默认上限 32 MiB | 缺口更容易被快照与日志补上，单纯改 SI 的存活率下降 |
| Win11 21H2–24H2 | MFT 记录长度、0x10/0x30 属性结构、USA 机制未变 | raw 写仍受卷锁约束；MFTECmd/dfir_ntfs 均可解析，结论不变 |
| Win11 Dev Drive / ReFS 卷 | 无 `$MFT`，时间戳语义与 NTFS 不同 | 本文命令不适用，需改用 ReFS 元数据解析（细节未验证） |
| Sysmon 15.x（2025–2026 仍在维护） | EID 2 需在配置中启用 `FileCreateTime` 规则，事件含前后创建时间 | 默认配置已含该规则；EID 2 是最直接的在线证据 |
| 云与 EDR 遥测 | MDE 等对 SetFileTime 有行为检测 | 只影响在线主机；离线镜像分析结论不受影响 |

## 攻击链与解题流程

### Step 1 — 只读固化并导出三个流

**目的**：在副本上拿到 `$MFT`、`$LogFile`、`$UsnJrnl:$J`，保证后续所有推断可复现。

**命令**：

```bash
# 全盘镜像（坏道容忍），随后只在镜像上操作
dd if=/dev/sdb of=/cases/disk.img bs=4M conv=noerror,sync status=progress
# ntfs-3g 只读挂载，用 windows 流接口按流名导出
mkdir -p /mnt/ntfs
ntfs-3g -o ro,streams_interface=windows /cases/disk.img /mnt/ntfs
cp -a "/mnt/ntfs/\$MFT" /cases/mft.bin
cp -a "/mnt/ntfs/\$Extend/\$LogFile" /cases/logfile.bin
cp -a "/mnt/ntfs/\$Extend/\$UsnJrnl:\$J" /cases/usnjrnl_J.bin
```

**失败分支**：卷未干净卸载时 `$LogFile` 处于脏状态、`$J` 尾部可能有半条记录 → 先 `ntfsfix -n`（只检查）确认，再按"丢弃最后一条不完整记录"处理；`cp` 报短读 → 镜像被截断，改用 `ddrescue -r 3` 重采；`$Extend\$UsnJrnl` 不存在 → USN 已被删除，直接跳到 Step 3 的 `$LogFile` 分支。

### Step 2 — 建立 SI / FN / I30 三面矩阵

**目的**：把每条记录的三份时间并列，标出不一致项与不可能项。

**命令**：

```powershell
# Windows 侧：MFTECmd 解析 $MFT，输出 CSV
MFTECmd.exe -f "C:\cases\mft.bin" --csv C:\out --csvf mft.csv
```

```bash
# Linux 侧：TSK 同时打印两类时间（istat 会分 Standard Information / File Name 两段）
fls -f ntfs -r -p /cases/disk.img > /cases/fls.txt
istat -f ntfs /cases/disk.img 12345
```

**失败分支**：MFTECmd 报不支持的记录 → 换 `dfir_ntfs` 的 `parse_mft.py`（Python 库，逐记录输出）；`istat` 只接受 inode → 先用 `fls -i` 拿 inode 再查；记录 USA 校验失败 → 说明被粗暴改过，按扇区还原原始两字节后再解析，这本身就是篡改证据。

### Step 3 — 用 $J 与 $LogFile 圈定变更窗口

**目的**：把"时间戳被写过"落在一个时间区间内，而不是一个猜测点。

**命令**：

```powershell
MFTECmd.exe -f "C:\cases\usnjrnl_J.bin" --csv C:\out --csvf usn.csv
fsutil usn queryjournal C:          # 在线核对 Journal ID、最大尺寸、LowestValidUsn
```

```bash
# 粗筛 $LogFile 中的 MFT 页镜像与文件名，再用脚本按 LSN 排序
strings -e l /cases/logfile.bin | grep -i -E '\.(exe|dll|docx|zip)$' | head -50
```

**失败分支**：`$J` 被 `deletejournal` 后为空 → 只能靠 `$LogFile` 与 VSS，结论要标注"缺 USN"；`$LogFile` 已回绕、目标 LSN 不在窗口 → 从 VSS 快照导旧 `$MFT` 做记录级 diff；`$LogFile` 结构被破坏（restart area 校验不过）→ 只做"存在/不存在"的弱结论，不要给具体时间。

### Step 4 — 外部工件对时

**目的**：给出 SI 不可能早于的下限，以及不可能晚于的上限。

**命令**：

```powershell
# Sysmon EID 2：进程修改文件创建时间，事件里带前后值
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=2} |
  Where-Object { $_.Message -match 'case\d+\.docx' } |
  Select-Object TimeCreated, Message
# Prefetch 给出首次/最近运行时间，可作进程活动下限
Get-ChildItem C:\Windows\Prefetch\*.pf |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 10 Name, LastWriteTime
```

**失败分支**：Sysmon 未部署 → 用 Security 4663（需先配 SACL，默认没有）或 EDR 遥测；Prefetch 被清空 → 转 `forensics-prefetch-removal.md` 的补位证据；LNK 只覆盖被双击过的文件 → 用 Amcache/SRUM 补执行证据。

### Step 5 — 形成区间结论并补检测

**目的**：输出可复核的时间线，并把判据落成规则。

**命令**：

```bash
# 多源合并成统一时间线（MFT、USN、LNK、Prefetch 一起进）
log2timeline.py --parsers "mft,usnjrnl,lnk,prefetch" --storage-file /cases/case.plaso /cases/disk.img
psort.py -z UTC -o l2tcsv -w /cases/timeline.csv /cases/case.plaso "date > '2026-01-01'"
```

**失败分支**：Plaso 对 MAM 压缩的 pf 解析失败 → 先用 PECmd 导出 CSV 再并入；时区混用导致跨天误判 → 全部强制 UTC 后排序；结论仍只有单点时间 → 退回 Step 3 重算窗口，不要用"最可能"措辞。

## 常见变体与绕过

1. **全零时间**：把四个时间写成 0，资源管理器显示 1601-01-01。对粗糙的"时间是否合理"脚本有效，但对任何 triage 表都是自曝。
2. **复制参考文件时间**：从同目录的系统文件取时间再写回，让目标"混在正常文件里"。破绽仍在 FN 与 I30，且父目录创建时间会给出下限。
3. **成组篡改**：同目录几十个文件统一改成同一时刻，互相自洽但与 USN 批量记录、父目录时间矛盾；批量指纹比单点更显眼。
4. **未来时间**：只为把文件排到时间线末尾。系统日志在"未来"没有任何事件，与主机活动窗口直接冲突。
5. **raw 改 FN 与 I30**：连索引一起改，只剩 `$LogFile` 的 LSN 连续性与 USA 重算痕迹。需要处理属性列表、卷锁与日志伪造，失败率高。
6. **TxF 事务提交**：把时间变更包进事务，回滚时看似从未发生；`$LogFile` 中仍留事务记录（Win11 24H2 下的具体形态未验证）。
7. **VSS 回滚覆盖**：把快照里的旧 `$MFT` 页写回现卷，时间、LSN、序列号全部"回到过去"。破绽是记录序列号与 USN 断层、以及快照之间的差异本身。
8. **改名洗时间**：先改名触发 FN 更新，再把 SI 改到改名之前的时刻。结果是 FN 的 MFT 变更时间晚于 SI 修改时间，逻辑倒置。
9. **跨卷搬运**：经 exFAT/FAT32（2 秒粒度）中转再搬回 NTFS，亚秒位被截断。一批文件的时间全部 `…00` 结尾，精度分布异常。
10. **只改 atime**：制造"最后读取"假象。Win10 1803 之后 atime 基本不更新，正常文件不会有新鲜 atime，反而暴露。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| MFTECmd | 解析 `$MFT`、`$J`、`$Boot`、`$SDS` 并导出 CSV | 支持直接喂原始流文件，不需要挂载 |
| dfir_ntfs | 纯 Python 的 NTFS 解析库，逐记录读属性 | 适合在 Linux/容器里跑，便于二次开发 |
| istat / fls / icat（TSK） | 单记录属性打印、目录枚举、流导出 | `istat` 会分开打印 SI 与 FN 两组时间 |
| ntfsinfo / ntfscat（ntfs-3g） | 卷信息、按流名导出 | 挂载时用 `streams_interface=windows` 才能读 `:$J` |
| analyzeMFT | MFT 转 CSV 的老牌脚本 | 对 1024 字节记录足够，不处理属性列表 |
| fsutil | `usn queryjournal` / `usn readjournal` / `behavior query disablelastaccess` | 在线核对 Journal ID 与 atime 策略的唯一可靠手段 |
| Volatility3 `windows.mftscan` | 从内存镜像扫 MFT 记录 | 镜像与磁盘不一致时，用内存版记录号对齐 |
| Registry Explorer | 读 Amcache/SYSTEM 并自动回放事务日志 | 对时前先确认 hive 是否 dirty |
| Plaso / log2timeline + psort | 多源时间线合并 | 必须统一 UTC，否则跨天结论会错 |
| libvshadow（vshadowinfo/vshadowmount） | 挂载 VSS 快照取旧 `$MFT` | 快照是"改前值"的最强基线 |
| SetMace / Meterpreter `timestomp` | 攻击侧复现（仅实验环境） | 前者走 raw 写、后者走 API，留下的痕迹不同 |
| INDXParse | 解析 `$I30` 的 INDX 块与 slack | 能从索引里捞出被覆盖前的 FN 副本 |

```powershell
# Invoke-MftAnomalyScan.ps1 —— 只读脚本：在 MFTECmd 导出的 $MFT CSV 上找时间戳矛盾
# 用法：pwsh -File .\Invoke-MftAnomalyScan.ps1 -Csv .\mft.csv -Limit 50
param(
    [Parameter(Mandatory)][string]$Csv,
    [int]$Limit = 50
)
$rows = Import-Csv -LiteralPath $Csv          # 只读，不写任何文件
$cols = $rows[0].PSObject.Properties.Name
function Pick([string[]]$names, [string]$pattern) {
    $names | Where-Object { $_ -match $pattern } | Select-Object -First 1
}
$siCreate = Pick $cols '^(Si|Std|Standard).*Creation'
$siWrite  = Pick $cols '^(Si|Std|Standard).*(Modification|Write)'
$fnCreate = Pick $cols '^(Fn|FileName|FN).*Creation'
if (-not $siCreate -or -not $fnCreate) {
    Write-Error "列名未匹配到 SI/FN 创建时间，请先确认 MFTECmd 版本与导出列名"; exit 2
}
$bad = foreach ($r in $rows) {
    if ($r.InUse -eq 'False') { continue }
    $a = $r.$siCreate; $b = $r.$fnCreate
    if ([string]::IsNullOrWhiteSpace($a) -or [string]::IsNullOrWhiteSpace($b)) { continue }
    try {
        $ta = [datetime]::Parse($a, [Globalization.CultureInfo]::InvariantCulture)
        $tb = [datetime]::Parse($b, [Globalization.CultureInfo]::InvariantCulture)
    } catch { continue }
    $delta = [math]::Abs(($ta - $tb).TotalSeconds)
    # 正常文件两值应完全相等；1 秒容差用于吸收导出精度，超过即列为候选
    if ($delta -gt 1) {
        [pscustomobject]@{
            Path        = $r.ParentPath + $r.FileName
            Entry       = $r.EntryNumber
            SiCreateUtc = $ta.ToUniversalTime()
            FnCreateUtc = $tb.ToUniversalTime()
            DeltaSec    = [int]$delta
            SiWriteUtc  = $r.$siWrite
        }
    }
}
$bad | Sort-Object DeltaSec -Descending | Select-Object -First $Limit | Format-Table -AutoSize
"候选记录数: $($bad.Count)（仅列 SI/FN 创建时间不一致者，需叠加 USN 与父目录下限再定性）"
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 SI ≠ FN 直接判为篡改 | 备份还原、解包、跨卷复制的大批文件同样命中 | 叠加 USN 的 BASIC_INFO_CHANGE 与父目录创建时间下限 |
| 以为 `$MFTMirr` 能恢复任意记录 | 它只镜像 0–3 号记录，第 5 条之后无副本 | `icat` 读 `$MFTMirr` 的大小与记录数 |
| 用 atime 判断最后访问 | Win10 1803 后 atime 基本不更新，值恒旧 | `fsutil behavior query disablelastaccess` 确认策略 |
| 改字节不重算 USA | 记录校验失败，解析器显示损坏，`chkdsk` 报错 | 改后重算更新序列，再用 `istat` 复核 |
| 认为改了 FN 就"完美" | I30 索引项与 FN 不一致，`dir` 与 MFT 结果不同 | `fls -r` 与 `istat` 对照，或 INDXParse 解索引块 |
| 时间直接按本地时区比较 | 相差 8 小时导致"跨天"误判 | 全部转 UTC；FILETIME 本身即 UTC |
| 把 USN 记录时间当作文件时间 | USN 是变更时刻，不是被写入的目标值 | 分列 USN 0x20 字段与 SI 值，分别解释 |
| `$LogFile` 回绕后仍宣称有完整历史 | 只保留约 64 MiB 写入量，几小时即可冲掉 | 看 `$LogFile` 实际大小与 LSN 跨度，结论标注"窗口内" |

## 进阶方向

1. **redo 页还原**：按 LSN 排序 `$LogFile` 中的 MFT 物理页镜像，重建单条记录的修改历史，直接读出被覆盖前的 SI 值（Win11 24H2 页格式下的可行性未验证）。
2. **TxF 与 `$TxfLog`**：事务日志可能保留 SI 的旧值；`$Txf` 目录在 Win10 之后的实际写入行为未验证，值得单独建模。
3. **ReFS / Dev Drive**：Win11 22H2 起 Dev Drive 使用 ReFS，无 `$MFT`、时间戳语义不同，现有工具链全部失效（取证可行性未验证）。
4. **快照基线库**：对同一卷多个 VSS 快照的 `$MFT` 做记录级 diff，自动生成"时间倒退"告警，比单镜像判读稳。
5. **I30 slack 挖掘**：被改名/删除的旧 FN 副本常留在 INDX 块的空闲区，等于给时间戳提供第二个历史源，可批量提取成"候选旧名/旧时间"表。
6. **与 EDR 调用栈对齐**：离线镜像里若同时有内存镜像，可用 `windows.mftscan` 对齐记录号，再把 SetFileTime 的调用者进程与磁盘记录关联。

## 参考来源

- [SetFileTime function (fileapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime) （访问于 2026-12-14）
- [File Times (Windows Sysinfo)](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times) （访问于 2026-12-14）
- [fsutil behavior](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior) （访问于 2026-12-14）
- [[MS-FSA] Appendix A: Product Behavior（LastAccessTime 相关行为）](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/4e3695bd-7574-4f24-a223-b4679c065b63) （访问于 2026-12-14）
- [The "Last Access" updates are almost back（dfir.ru）](https://dfir.ru/2018/12/08/the-last-access-updates-are-almost-back/) （访问于 2026-12-14）
- [EricZimmerman/MFTECmd](https://github.com/EricZimmerman/MFTECmd) （访问于 2026-12-14）
- [msuhanov/dfir_ntfs](https://github.com/msuhanov/dfir_ntfs) （访问于 2026-12-14）
- [libyal/libfsntfs（NTFS 格式文档）](https://github.com/libyal/libfsntfs) （访问于 2026-12-14）
- [jschicht/SetMace（raw $MFT 时间戳工具，仅供复现）](https://github.com/jschicht/SetMace) （访问于 2026-12-14）
