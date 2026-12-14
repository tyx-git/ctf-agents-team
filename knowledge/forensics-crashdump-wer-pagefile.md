---
title: CTF Forensics - 崩溃转储、WER 与 pagefile 清理
categories: ["forensics"]
topics:
  - 反取证
  - 崩溃转储
  - Windows 错误报告
  - pagefile 残留
  - 证据覆盖
signals:
  - 事件 1001（Microsoft-Windows-WER-SystemErrorReporting）指明 C:\Windows\MEMORY.DMP 而文件不存在
  - System 日志 volmgr 事件 161 报告转储创建失败
  - "%LOCALAPPDATA%\\CrashDumps 下同一进程连续多个 .dmp"
  - WER ReportArchive 里残留 Report.wer 文本而对应 .dmp 已删
  - HKLM 或 HKCU 的 Windows Error Reporting\Disabled 值非零
  - CrashControl\CrashDumpEnabled 为 0 但 System 日志仍有 BugCheck 记录
  - $MFT 里 MEMORY.DMP 与 Minidump 目录记录被删、$UsnJrnl 有对应 FILE_DELETE
  - pagefile.sys 的 $SI 修改时间早于最后一次关机而 PagingFiles 键已为空
load_when: 题目给出 Windows 磁盘镜像，要求解释崩溃后缺失的转储、WER 报告被清、pagefile 被缩容或清零，并需要从事件与文件系统元数据反推删除顺序时加载
---

# CTF Forensics - 崩溃转储、WER 与 pagefile 清理

> 适用版本：Windows 10 1607 – Windows 11 24H2 · Windows Server 2016 – 2025 · Volatility 3 2.x（配套解析）
> 最后更新：2026-12-14
> 覆盖：转储类型的取证价值、WER 的开关与覆盖上限、pagefile 的四类残留面、清理动作与事件日志的矛盾、删除顺序反推
> 参考：WER 设置与转储类型官方文档、NTFS 元数据文档，见文末 8 条链接
> **边界**：休眠文件与内存镜像的解析归 `knowledge/forensics-windows-hiberfil.md` 与 `knowledge/forensics-windows-memory.md`；本篇只写「崩溃产物为什么会存在、被谁抹掉、抹掉后还剩什么」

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

崩溃转储的价值在于它是**唯一能把用户态内存带出崩溃现场**的产物，因此它天然是反取证的第一目标。识别的核心不是找 dump，而是先确认"这台机器应该有几个 dump、各自在哪、现在还剩几个"。

| 你看到的痕迹 | 说明的事实 | 下一步验证 |
| --- | --- | --- |
| System 日志 1001 来自 `Microsoft-Windows-WER-SystemErrorReporting`，正文含 `A dump was saved in:` 路径 | 崩溃发生过，且当时写盘成功 | 按给出的路径查文件是否存在，再查 `$MFT` 有无同名记录 |
| System 日志 `volmgr` 事件 161 | 转储创建失败（空间不足或转储被关） | 读 `CrashControl` 的 `CrashDumpEnabled` 与 pagefile 大小 |
| `C:\Windows\Minidump\miniMMDDYY-NN.dmp` 存在而 `MEMORY.DMP` 不存在 | 只是少了完整转储，小型转储按日期独立命名、可多份留存 | 数文件名里的日期，重建崩溃次数 |
| `%LOCALAPPDATA%\CrashDumps\<进程>.exe.<PID>.dmp` 数量正好等于 10 或 11 | 命中了 `LocalDumps\DumpCount` 默认上限 10，旧文件被顶掉 | 看目录里最早一份的时间，判断"被顶掉的窗口" |
| `%ProgramData%\Microsoft\Windows\WER\ReportArchive` 一堆子目录 | WER 报告目录，`.dmp` 可能被单独删掉而 `Report.wer` 还在 | `strings` 或直接读 `Report.wer`，能拿到进程路径与模块偏移 |
| `Windows Error Reporting\Disabled = 1` 或 `DontShowUI = 1` | WER 被关，后续崩溃不再产生报告 | 与"事件 1000 是否还照常出现"对照，判断关闭时间 |
| `CrashDumpEnabled = 0` | 显式关闭内核转储 | 若仍有 1001 且带路径，说明关闭发生在崩溃之后 |
| `C:\pagefile.sys` 的 `$SI` M 时间很新而机器很久未关机 | pagefile 被在线改过大小或被清零 | 读 `PagingFiles` 键与 `Win32_PageFileUsage`，比对容量 |

真正要判的是三件事：崩溃有没有发生过（事件为准）、崩溃时有没有产出（pagefile 与 1001 为准）、产物被谁在什么时候抹掉（USN 与 `$SI` 为准）。三者顺序不能乱，乱了就会把"平台自然覆盖"误判成"人为清理"。

## 核心知识点

### 原语与前置条件：崩溃是把内存写到磁盘的唯一合法途径

攻击者视角看，反取证的第一步不是"删 dump"，而是**先制造一次崩溃或避免崩溃**，从而控制"有没有产物"。可用的原语只有三种：

1. **让它崩**（异常触发，产出转储与事件）；攻击者可控的是崩溃进程与崩溃时刻。
2. **让它不崩**（捕获异常、正常退出），此时根本没有 1001 事件，也就没有 dump —— 这是最干净的一种"预防式反取证"，代价是不产生任何可解释的崩溃记录。
3. **崩了但产物无效**：崩溃前把转储关掉（`CrashDumpEnabled=0`），或用极小 pagefile 让 `volmgr` 161 失败。

三种原语的共同前置条件：需要管理员权限才能改 `CrashControl` 与 WER 的 `HKLM` 分支。普通用户只能改 `HKCU` 下的 WER 值，而 `LocalDumps` 根本不支持 `HKCU`——这条不对称本身就是识别点：只关了用户侧配置的机器，崩溃仍然会产出进程转储。

### 转储类型与"第二次崩溃即覆盖"的单文件陷阱

官方把内核模式转储分为 Complete、Kernel、Small（64 KB）、Automatic 与 Active Memory Dump 五类，取证视角只关心三件事：**含不含用户态内存、写到哪里、会不会被第二份顶掉**。

- **Complete**：含全部物理内存，包括用户态；文件最大，默认仍叫 `Memory.dmp`。
- **Kernel**：只含内核与 HAL 以及驱动占用，通常约为物理内存的 1/3，**不含任何用户态内存**，默认写入 `%SystemRoot%\Memory.dmp`；关键是"若发生第二次崩溃，前一份会被覆盖"。
- **Small**：恰好 64 KB，只需要 boot 卷上 64 KB 的 pagefile 空间，内容为 bugcheck 码与参数、崩溃处理器的 PRCB、崩溃进程的 EPROCESS、崩溃线程的 ETHREAD、该线程的内核栈（超过 16 KB 只留最上面 16 KB）、已加载驱动与模块列表、调试器数据块，以及寄存器指向的数据页；**不含可执行映像**。它落在 `%SystemRoot%\Minidump`，文件名带日期（`miniMMDDYY-NN.dmp`），第二份会保留而不是覆盖。

这条不对称是本题材最实用的判据：**`MEMORY.DMP` 天然只有一份，`Minidump` 天然有多份**。所以"完整转储不见了、小型转储还在"是最常见的现场，而出题人往往把关键信息放在被删的那一份里——此时要靠 `Minidump` 的日期序列、WER 的 `Report.wer` 与事件 1001 三者拼回时间线。

Automatic 与 Kernel 内容相同，区别在于 Windows 可更灵活地决定 pagefile 大小以保证崩溃时能落盘；Active Memory Dump 是更小的裁剪版本。选择题里出现"内容相同但 pagefile 策略不同"，指的就是 Automatic 对 Kernel。

### WER 的开关、上限与覆盖策略

WER 的配置分布在两个 hive，用户侧与机器侧权能不同，这决定了清理者能关掉什么：

- 位置：`HKCU\Software\Microsoft\Windows\Windows Error Reporting` 与 `HKLM\Software\Microsoft\Windows\Windows Error Reporting`。
- 总开关：`Disabled`（1 关闭）、`DontShowUI`、`LoggingDisabled`。
- 队列与归档：`DisableArchive`、`DisableQueue`；`MaxArchiveCount` 取值 1–5000，默认 **1000**；`MaxQueueCount` 取值 1–500，默认 **50**；`ConfigureArchive`（1 仅参数、2 全部数据）。
- 进程转储：`LocalDumps\DumpFolder`（默认 `%LOCALAPPDATA%\CrashDumps`）、`DumpCount`（默认 **10**，超出替换最旧的）、`DumpType`（0 自定义 / 1 minidump 默认 / 2 full）、`CustomDumpFlags`（默认含 `MiniDumpWithDataSegs`、`MiniDumpWithUnloadedModules`、`MiniDumpWithProcessThreadData`）。**`LocalDumps` 在 `HKCU` 下不生效。**
- 活动内核报告：自 Windows 10 1703 / Server 2019 起，`LiveKernelReports` 相关值位于 `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl`（更早版本在 WER 键下）；`LiveKernelReportsPath` 默认 `%systemroot%\LiveKernelReports`，值必须是 NT 路径形式（如 `??\C:\LiveDumpsFolder`）；`FullLiveReportsMax` 默认 1，Windows 10 1803 起可设为 0 禁用完整活动报告；`ComponentThrottleThreshold` 默认 168 小时、`SystemThrottleThreshold` 默认 120 小时、`LastFullLiveReport` 是 REG_QWORD 的 SystemTime。

这里的反取证原语很"合法"：**不删文件，只让上限替你删**。连续把同一进程崩 11 次，第 11 份就把第一份顶出 `DumpCount=10` 的窗口；连续制造上千条崩溃报告就能把关键的那一份挤出 `MaxArchiveCount=1000`。清理者不需要管理员权限（只要该进程在用户会话内可崩），而且目录结构完全正常、时间戳完全一致——留下的唯一矛盾是**崩溃次数的统计异常**。

### pagefile 的四类真实残留面

`pagefile.sys` 不是"无用的交换文件"，它是崩溃与休眠链路上的中转站，因此至少有四层内容：

1. **换出的私有页**：工作集被 trim 的进程私有内存，凭据、密钥明文、解密后的文档内容常在这里。
2. **崩溃转储的暂存区**：崩溃时系统先把转储数据写进 boot 卷的 pagefile，重启后再由会话管理器搬到 `%SystemRoot%\Memory.dmp`；Small dump 甚至明确要求 boot 卷上 64 KB 的 pagefile 空间。因此**`MEMORY.DMP` 被删除后，pagefile 顶部的转储块可能仍然存在**。
3. **页表与非分页池残留**：关机/重启不会清零，除非显式配置。
4. **被清零的区间**：如果 `ClearPageFileAtShutdown=1` 生效，pagefile 会被整块写入零，残留层消失——但这一步只在真正完整的关机流程里执行。

已知的清理原语与它们各自的"尾巴"：

- `Memory Management\ClearPageFileAtShutdown = 1`：仅在完整关机时清理；客户端默认开启**快速启动**，其关机是内核会话休眠而非完整关机，清理路径不完整（逐版本行为需实测）。
- 缩小或删除 pagefile：必须改 `PagingFiles`（REG_MULTI_SZ，形如 `C:\pagefile.sys 0 0`）并重启；重启本身会留下 `Kernel-General` 12/13、`Kernel-Boot` 与事件 6005/6009，反而把清理时刻钉死。
- 把 pagefile 迁到另一块盘：旧盘上的 `pagefile.sys` 记录与已分配簇仍在，`$MFT` 里能看出"曾经存在过的系统文件"。

检测侧补洞：在 pagefile 原始字节里搜 ASCII 的 `PAGE`（32 位）或 `PAGEDU64`（64 位）签名，能定位残留的转储块；再用 `bulk_extractor` 拉进程名、URL、凭据特征，与 `Report.wer` 里的模块偏移对齐。**pagefile 大小变更通常不产生内容级 USN 记录**（系统文件由内存管理器直接写，未验证逐版本行为），所以别指望 USN 告诉你"pagefile 被改小了"，只能靠 `$SI` 的 M 时间与重启事件。

### 清理窗口的三种反推方式

时间线是本题材的得分点，三条反推路径互相校验：

1. **事件 → 产物**：1001 给出崩溃时刻 T0 与"本该存在的路径"；`$MFT` 若无该记录而 `$UsnJrnl` 有 `FILE_DELETE`，删除时刻 T1 即清理窗口上界。
2. **元数据 → 时刻**：`MEMORY.DMP` 的 `$SI` C 时间是崩溃写盘时刻，M 时间是最后一次改写；被删除后再重建同名文件会让记录号变化，`$FN` 的 C 时间与 `$SI` 不一致即为"曾经有过另一个同名文件"。
3. **覆盖 → 次数**：`Minidump` 目录的文件名日期序列、`CrashDumps` 的文件数量、WER `ReportArchive` 的子目录计数，三者都能折算成崩溃次数；次数与事件日志中 1000/1001 的条数不一致，就说明有报告被删。

三种方式都失败时（USN 被清、事件日志被截断），只能把结论限定在"存在缺口"，不要编造删除时刻。题目里"要求给出删除顺序"时，允许的答案通常是偏序（先删 dump、后改配置、再关机），而不是绝对时刻。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `CrashDumpEnabled`（0 无 / 1 完整 / 2 内核 / 3 小型 / 7 自动） | 决定崩溃是否产出与产出类型；置 0 后 `volmgr` 161 成为主要证据 | 现役，Win11 24H2 仍用同一取值 |
| Kernel/Complete 转储单文件、第二次崩溃覆盖 | 攻击者可"制造第二次崩溃"合法覆盖关键 dump | 官方文档明确，现役 |
| Small 转储固定 64 KB、按日期多份留存 | 删完整转储后仍可能留下关键线索 | 现役 |
| `LocalDumps` 仅 HKLM 生效 | 只改用户侧配置挡不住进程转储 | 现役，逐版本未验证 |
| `MaxArchiveCount` 默认 1000、`MaxQueueCount` 默认 50 | 可用"量"顶掉关键报告，目录结构不留异常 | 现役 |
| LiveKernelReports 迁至 `CrashControl`（Win10 1703 / Server 2019） | 旧题目教的位置在新机器上找不到值 | 现役；`FullLiveReportsMax=0` 仅 1803+ 有效 |
| 快速启动（客户端默认开） | 关机不清 pagefile、不完整卸载，影响"清零"假设 | 现役，默认开启 |

时效性结论：变的是"值放在哪个键"（LiveKernelReports 搬过家）与"默认上限是多少"；不变的是"事件先于产物"的因果与"单文件 vs 多文件"的覆盖规则——这两条从 Windows Server 2003 起就没变。

## 攻击链与解题流程

### Step 1 — 先枚举证据面，再谈缺失

**目的**：把所有可能的崩溃产物位置与配置读一遍，得到"现状清单"。没有清单就判断不了缺失。

**命令**：

```powershell
python collect_crash_artifacts.py C:\
reg query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl"
reg query "HKLM\Software\Microsoft\Windows\Windows Error Reporting" /s
reg query "HKLM\Software\Microsoft\Windows\Windows Error Reporting\LocalDumps"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v PagingFiles
```

**失败分支**：`reg query` 报"系统找不到指定的注册表项" → 该项从未被配置过，取默认值（`DumpCount=10`、`MaxArchiveCount=1000`）。镜像里 hive 未挂载时改用离线解析：`reg load HKLM\OFF C:\Windows\System32\config\SOFTWARE`，或用 `windows.registry.printkey` 从内存镜像里取同一键。

### Step 2 — 用事件日志确定"应当有产物"的时刻与路径

**目的**：拿到 T0（崩溃）与官方写的目标路径，这是后面所有比对的基准。

**命令**：

```powershell
wevtutil qe System /q:"*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and (EventID=1001)]]" /f:text /c:20
wevtutil qe System /q:"*[System[Provider[@Name='volmgr'] and (EventID=161)]]" /f:text /c:20
wevtutil qe Application /q:"*[System[Provider[@Name='Application Error' or @Name='Windows Error Reporting']]]" /f:text /c:50
```

**失败分支**：`wevtutil` 报文件损坏 → 用 `EvtxECmd.exe -f System.evtx --csv .` 直接解析；仍失败说明日志被截断，改从 `$MFT` 找 `System.evtx` 的历史大小（`$DATA` 已分配簇远小于当前 size 即为截断），并把结论降级为"日志被截断，T0 不可考"。

### Step 3 — 无 dump 时用 WER 报告文本兜底

**目的**：`Report.wer` 是纯文本，即使 `.dmp` 被删，也能还原崩溃进程路径、模块与偏移、报告 ID。

**命令**：

```powershell
Get-ChildItem "$env:ProgramData\Microsoft\Windows\WER" -Recurse -Filter Report.wer |
  ForEach-Object { "=== $($_.FullName)"; Get-Content $_.FullName -TotalCount 40 }
```

**失败分支**：目录为空但事件 1001 存在 → 说明 `DisableArchive` 或 `MaxArchiveCount` 生效过，或报告被定向清理；此时转向 `%LOCALAPPDATA%\CrashDumps` 与 `Minidump` 目录的文件名序列，用文件名里的日期重建崩溃次数。

### Step 4 — pagefile 侧取残留，验证"清零"是否发生

**目的**：判断 `ClearPageFileAtShutdown` 是否真的执行过，并从 pagefile 里找残留的转储块。

**命令**：

```bash
grep -abo -m 20 'PAGEDU64' pagefile.sys
grep -abo -m 20 'PAGE' pagefile.sys
bulk_extractor -o out -x acct pagefile.sys
```

**失败分支**：全文件都是零字节 → 确认清零发生过；此时用 pagefile 的 `$SI` M 时间与 `Kernel-General` 13（系统关闭）时间比对，若两者相差不到数秒，说明清理是关机流程自己做的，不是人为擦除。若 pagefile 大小与 `PagingFiles` 不符，说明改容量后未重启，配置改动时间可从注册表 hive 的 `$SI` 反推。

### Step 5 — 反推删除顺序并输出偏序结论

**目的**：把"删 dump → 改配置 → 关机"这条顺序用三份独立证据钉住，给出可辩护的偏序。

**命令**：

```bash
fls -o 2048 -r -m / disk.dd | grep -Ei 'memory\.dmp|minidump|crashdumps|report\.wer'
MFTECmd.exe -f '$MFT' --csv . --csvf mft.csv
python parse_usn.py '$UsnJrnl_$J' | grep -Ei 'memory\.dmp|minidump|crashdumps'
```

**失败分支**：`$MFT` 里根本没有 `MEMORY.DMP` 记录 → 可能是被 `sdelete` 一类工具覆写后删除，或该卷从未产出过完整转储。用 `Minidump` 目录的 `$SI` C 时间与 1001 的 T0 比较：差值为正且很小，证明崩溃确实写过盘，缺口成立。

## 常见变体与绕过

1. **制造第二次崩溃覆盖 `MEMORY.DMP`**：不改配置、不删文件，目录与权限都正常，只有 1001 事件变成两条。
2. **把 `DumpCount` 顶满**：同一进程崩 11 次，最旧一份被合法顶掉，`CrashDumps` 里只留 10 个"合理"的文件。
3. **用 `MaxArchiveCount` 做噪音淹没**：批量触发崩溃把关键报告挤到 1000 之外，归档目录结构毫无异常。
4. **`CrashDumpEnabled=0` + 崩溃**：只有 1001 与 `volmgr` 161，没有任何 dump 文件；"有事件无产物"是最干净的缺口形态。
5. **只关用户侧 WER**：`HKCU` 置 `Disabled=1`，看起来收工了，但 `LocalDumps` 在 HKLM，进程转储照旧产出——清理者对配置的误解自己变成了证据。
6. **迁移 pagefile 到另一块盘**：旧盘 `pagefile.sys` 的 MFT 记录与簇分配仍在，新盘上多出一个 `pagefile.sys`，两个记录时间对不上。
7. **只清 `%LOCALAPPDATA%\CrashDumps`，忘了 `%ProgramData%`**：`ReportArchive` 归档里有完整报告与部分 `.dmp` 副本。
8. **删 LiveKernelReports 而忘 `LastFullLiveReport`**：目录空了但 `CrashControl` 里还留着 REG_QWORD 时间戳，值本身就是证据。
9. **用磁盘清理工具删 dump**：`cleanmgr` 的日志与用户配置痕迹会出现在 `$UsnJrnl` 与 UserAssist 里，比手删更容易被抓。
10. **关机时清 pagefile 但用快速启动**：以为已清零，实际只是休眠，pagefile 内容完整保留。

## 工具与脚本模板

| 工具 | 典型命令 | 读什么 |
| --- | --- | --- |
| `wevtutil` | `wevtutil qe System /q:...` | 1001/161 原始事件文本 |
| `Get-WinEvent` | `Get-WinEvent -FilterHashtable @{LogName='System';Id=1001}` | 结构化崩溃记录 |
| EvtxECmd | `EvtxECmd.exe -f System.evtx --csv .` | 损坏日志的批量解析 |
| MFTECmd | `MFTECmd.exe -f '$MFT' --csv .` | `$MFT` 里 dump 记录与时间戳 |
| RBCmd | `RBCmd.exe -d '$Recycle.Bin' --csv .` | 回收站里的 dump 残片 |
| bulk_extractor | `bulk_extractor -o out pagefile.sys` | pagefile 里的凭据与 URL |
| strings | `strings -el pagefile.sys \| grep -i crash` | 快速验证是否为零 |
| Volatility 3 | `vol -f mem.raw windows.filescan` | 内存中残留的 dump 文件对象 |
| Volatility 3 | `vol -f mem.raw windows.dumpfiles --virtaddr 0x...` | 从内存里把 dump 文件本体捞出来 |
| chkdsk | `chkdsk C: /l` | 查看 `$LogFile` 大小（与删除顺序交叉） |
| KAPE | `kape.exe --tsource C: --tdest out --tflux --target RegistryHives` | 现场固定，保持只读 |
| Chainsaw | `chainsaw hunt evtx/ -s sigma/ --csv` | 崩溃相关 Sigma 命中 |

只读脚本：清点崩溃产物面，输出"应有 / 实际"对照，不写磁盘。

```python
#!/usr/bin/env python3
# 只读：枚举 Windows 崩溃产物位置，打印存在性、大小与四个时间戳
# 用法: python collect_crash_artifacts.py C:
import datetime
import os
import sys

RELATIVE = [
    (r"Windows\MEMORY.DMP", "内核/完整转储（单文件，第二次崩溃即覆盖）"),
    (r"Windows\Minidump", "小型转储目录（64 KB，按日期多份）"),
    (r"Windows\LiveKernelReports", "活动内核报告目录"),
    (r"ProgramData\Microsoft\Windows\WER\ReportArchive", "WER 归档"),
    (r"ProgramData\Microsoft\Windows\WER\ReportQueue", "WER 队列"),
    (r"pagefile.sys", "pagefile（转储暂存区）"),
    (r"hiberfil.sys", "休眠文件（快速启动会保留会话内存）"),
]


def show(path, desc):
    if not os.path.exists(path):
        print(f"[缺失] {path}\t{desc}")
        return
    st = os.stat(path)
    fmt = "%Y-%m-%d %H:%M:%S"
    mtime = datetime.datetime.fromtimestamp(st.st_mtime).strftime(fmt)
    ctime = datetime.datetime.fromtimestamp(st.st_ctime).strftime(fmt)
    kind = "目录" if os.path.isdir(path) else f"{st.st_size} 字节"
    print(f"[存在] {path}\t{desc}\t{kind}\tM={mtime}\tC={ctime}")
    if os.path.isdir(path):
        names = sorted(os.listdir(path))
        print(f"        条目 {len(names)} 个，前 8 个: {names[:8]}")


if __name__ == "__main__":
    root = sys.argv[1]
    for rel, desc in RELATIVE:
        show(os.path.join(root, rel), desc)
    local = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps")
    show(local, "LocalDumps 进程转储（DumpCount 默认 10）")
```

输出要当"假设清单"用：`[缺失]` 只说明现在没有，不说明从未有过。是否曾存在，必须由 1001/161 事件与 `$MFT` 的删除记录来回答。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"目录里只有 10 个 dmp"当成丢失 | 数量恰好等于 `DumpCount` 默认值 | 读 `LocalDumps\DumpCount`，再数文件名里的 PID 与时间是否连续 |
| 认为删了 `MEMORY.DMP` 就没有转储 | 忽略 `Minidump` 与 pagefile 暂存块 | 查 `Minidump` 的日期序列 + `grep PAGEDU64 pagefile.sys` |
| 把 WER 的 `Disabled` 当总开关 | 改成 1 后进程转储照旧产生 | `LocalDumps` 只在 HKLM 生效，逐项查两个 hive |
| 拿事件 1000 当崩溃证明 | 1000 是应用错误，不代表内核转储 | 用 1001（`WER-SystemErrorReporting`）与 `volmgr` 161 交叉 |
| 时间戳直接用本地时区 | 时间线整体偏移 | `$SI`/USN 是 UTC，事件 XML 的 `SystemTime` 也是 UTC |
| 把清零后的 pagefile 当"从未写过" | 全零文件 | 比对 `$SI` M 时间与关机事件，确认清理动作 |
| 混淆 Kernel 与 Complete 转储的覆盖面 | 在 Kernel 转储里找用户态字符串 | Kernel 转储不含用户态内存，改找 Small dump 或 pagefile |

## 进阶方向

1. **从 pagefile 残块重组转储头**：崩溃暂存块与最终 `MEMORY.DMP` 头结构一致，若只残留头部，仍能读出 bugcheck 码、版本与处理器数（未验证不同版本的头部长度差异）。
2. **`LastFullLiveReport` 反推活动报告策略**：REG_QWORD 的 SystemTime 与 `ComponentThrottleThreshold` 结合，可推算出"下一次允许产出完整活动报告"的时刻，从而判断是否有报告被节流掉。
3. **WER `Report.wer` 的模块偏移复原**：`Sig[n]` 里有模块名与偏移，配合对应二进制可定位崩溃点，即使没有 dump 也能回答"崩在哪个函数"。
4. **快速启动与休眠会话的取证价值**：快速启动的关机把内核会话写入 `hiberfil.sys`，其中的会话 0 内存与 pagefile 状态是"关机瞬间"的快照（细节归休眠文件篇，未验证跨版本一致性）。
5. **自动化"应有 vs 实有"对账**：把 1001/161/1000 事件、`$MFT`、USN 三路输入归一化成事件集合，输出缺口清单与偏序，可直接作为答题模板。

## 参考来源

- [Windows Error Reporting settings](https://learn.microsoft.com/en-us/windows/win32/wer/wer-settings) （访问于 2026-12-14）
- [Varieties of Kernel-Mode Dump Files](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/varieties-of-kernel-mode-dump-files) （访问于 2026-12-14）
- [Kernel Memory Dump](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-memory-dump) （访问于 2026-12-14）
- [Small Memory Dump](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/small-memory-dump) （访问于 2026-12-14）
- [Enabling a Kernel-Mode Dump File](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/enabling-a-kernel-mode-dump-file) （访问于 2026-12-14）
- [New Technologies File System (NTFS) — libyal/libfsntfs](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc) （访问于 2026-12-14）
- [msuhanov/dfir_ntfs — NTFS/FAT parser for DFIR](https://github.com/msuhanov/dfir_ntfs) （访问于 2026-12-14）
- [microsoft/avml — memory acquisition](https://github.com/microsoft/avml) （访问于 2026-12-14）
