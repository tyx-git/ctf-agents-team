---
title: "CTF Forensics - EVTX 单条删除与通道清除"
categories: ["forensics"]
topics:
  - "EVTX 文件头 / chunk 头 / 记录三级结构与可删除粒度"
  - "wevtutil cl 与 1102、104 的成对关系及路径差异"
  - "记录 ID 断号、next_record_id 与 chunk 计数器的三角校验"
  - "WEF 订阅副本、AutoBackup 归档与 VSS 中的第二份日志"
  - "删除后的字节级残留与缺口证明方法"
signals:
  - "Security 通道 1102 与 System 通道 104 同分钟成对出现"
  - "Security 首条 EventRecordID 为 1 但通道创建时间早于该记录"
  - "文件头 next_record_id 远大于库内最大 EventRecordID"
  - "chunk 头 event_records_checksum 与 records 区 CRC32 不符"
  - ".evtx 的 $SI 修改时间晚于文件内最后一条 TimeCreated"
  - "wevtutil gl 显示 enabled: false 而日志中没有 104/1102"
  - "collector 的 ForwardedEvents 有记录而源端同 ID 记录缺失"
  - "$UsnJrnl 中 .evtx 出现 DataTruncation 且无对应 Close"
load_when: "目标出现上述信号、需要判断该缺口如何制造或如何反推时加载本文"
---

# CTF Forensics - EVTX 单条删除与通道清除

> **适用版本**：Windows 7 SP1 / Server 2008 R2 至 Windows 11 24H2 / Server 2025 的 EVTX（4 KB 文件头 + 64 KB chunk 的布局自 Vista 起未变）。
> **最后更新**：2026-12-14
> **覆盖**：`wevtutil cl` 与 `Clear-EventLog` 的语义、单条记录删除的四个断口、chunk 级截断、通道禁用、WEF/归档/VSS 副本的反查与缺口证明。
> **参考**：libevtx 格式文档、Microsoft `wevtutil` 与 1102 事件文档（见文末参考来源）。
> **边界**：本文只写“删得掉什么、删完留下什么、怎么反推”；通用 EVTX 解析与时间线重建在 `knowledge/misc-evtx-forensics`，Windows 采集顺序在 `knowledge/forensics-windows`，二进制修补与事件注入在 `knowledge/forensics-evtx-binary-patch`。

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

EVTX 的删除有四种粒度：整通道、chunk、单条记录、以及“不删而是让它不再产生”（禁用通道/改审计策略）。判据要把**事件层的声明**与**结构层的计数**分开看：1102 只是“有人走了合法清除 API”的声明，删掉它并不改变文件头里的计数。

| 现象 | 说明 | 优先核对 |
| --- | --- | --- |
| Security 出现 1102，且 System 同分钟出现 104 | 走的是 EventLog 服务清除路径，两条事件互为锚点 | 1102 的 `SubjectUserName`/`SubjectLogonId` 与同时段 4624 |
| 1102 缺失，Security 首条记录 ID 为 1，文件创建时间等于本次启动 | 停服务后删除/重建文件，不是 clear | System 6005/6006 是否成对 |
| 记录 ID 中间断号，但所在 chunk 头 `last_event_record_id` 连续 | 单条记录被摘走 | chunk 头 0x2C/0x30 的空洞长度 |
| 文件头 `next_record_id` 与库内最大 `EventRecordID` 的差值 > 0 | 这些 ID 确实写入过（ID 由文件头单调分配） | 差值是否等于断号条数 |
| `wevtutil qe /f:xml` 报错而 python-evtx 能读出 | BinXML 或校验和被改过 | 转 `forensics-evtx-binary-patch` |
| chunk 头 `event_records_checksum` 与 records 区 CRC32 不符 | 记录区被字节级编辑 | 是否同时改了 0x2C/0x30 |
| `.evtx` 的 `$SI` 最后写时间晚于库内最后一条 `TimeCreated`，且服务未重启 | 离线写文件，服务没参与 | `$UsnJrnl` 的 `DataOverwrite`/`DataTruncation` |
| `wevtutil gl` 的 `enabled: false` 但没有 104/1102 | 走注册表禁用通道，这条路径本身不产生事件 | `HKLM\...\WINEVT\Channels\<通道>` 的基线 diff |
| collector 的 `ForwardedEvents` 有该记录，源端同 ID 缺失 | 源端删除，副本仍在 | 副本的 `Computer`、原始 `TimeCreated` |
| chunk 序号回绕、最早记录时间跳变、`maxSize` 被调小 | 改配置触发循环覆盖（wrap），旧 chunk 被复用 | `Retention` 与 `maxSize` 的历史值 |

补充两条弱判据，用于交叉：同一登录会话在 4624 之后没有 4634/4672 任何一条（语义配对断裂）；Security 通道 `RecordCount` 与文件物理大小换算出的记录量明显不符（下方脚本可算）。

## 核心知识点

### 文件—chunk—记录：三级可删除粒度与硬边界

EVTX 是“固定 4 KB 文件头 + 若干固定 64 KB chunk”，chunk 内前 0x200 字节是头，其后才是记录区。三条硬边界决定了什么能删、删完哪里会露：

| 层级 | 固定大小 | 关键头字段（偏移） | 删除边界 |
| --- | --- | --- | --- |
| 文件头 `ElfFile` | 0x1000 | 0x08 `first_chunk`、0x10 `last_chunk`、0x18 `next_record_id`、0x78 `flags`、0x7C CRC32（前 120 字节） | 只能改计数器；改了必与物理 chunk 数矛盾 |
| Chunk 头 `ElfChnk` | 0x200 | 0x08/0x10 首末记录序号、0x18/0x20 首末记录 ID、0x28 头长、0x2C 末记录结束偏移、0x30 空闲区偏移、0x34 records CRC32、0x7C 头 CRC32 | 单条删除只动 0x2C/0x30/0x34，但头 CRC 也得重算 |
| 记录 | 8 字节对齐，不跨 chunk | 0x00 魔数 `0x2A2A`、0x04 长度、0x08 `EventRecordID`、0x10 FILETIME | 删掉的字节留在 chunk 空洞里，直到被新记录覆盖 |

`flags` 的 bit0 是“脏”（未正常关闭），bit1 是“满”。一个未重启就被改过的文件，若 `flags` 干净、CRC 全对，却和 `$UsnJrnl` 里的写入记录对不上，这本身就是矛盾点——**自洽是一种可制造的状态，不是可信度证明**。

### 记录级删除留下的四个断口

只删一条记录（保留其余）是性价比最高的手法，因为它不触发 1102/104。代价是四处必须同时圆上：

1. **ID 断号**：`EventRecordID` 由文件头 `next_record_id` 单调分配，删中间一条就出现 N→N+2。除非把后面所有记录重编号（成本极高，且会改 `last_event_record_id`）。
2. **偏移空洞**：chunk 头 0x2C 指向“最后一条记录的结束偏移”。若删的是中间记录，两种做法都留痕——收缩 0x2C 会把后面的记录一起丢弃（多删），不收缩则 0x2C 与 0x30 之间的数据区出现不被引用的空段，长度恰好等于被删记录。
3. **校验和**：0x34 是 records 区的 CRC32，0x7C 是 chunk 头前 120 字节的 CRC32。改任何一个字节都要重算两层，成熟工具会做，所以“CRC 对”只能排除业余改法。
4. **残留字节**：记录在 chunk 内是顺序追加的，删除不会清零。未被新记录覆盖的旧字节仍可被字符串扫描捞出——这正是 CTF 里“文件里搜到了被删记录的用户名”的来源。

```text
0x00  u32  magic        0x00002A2A
0x04  u32  size         整条长度（含头，8 字节对齐）
0x08  u64  record_id    EventRecordID
0x10  u64  timestamp    FILETIME（UTC，无时区）
0x18  ...  BinXML       模板实例 + 替换数组
```

### 通道清除的两条路径：服务 API 与离线文件

两条路径的“签名”完全不同，这是分流的第一个岔口。

**路径 A：服务 API。** `wevtutil cl <通道>`、`Clear-EventLog`（仅 Windows PowerShell）、`[System.Diagnostics.EventLog]::Clear()` 最终都走 EventLog 服务的清除 RPC。服务把通道文件重写为空、`next_record_id` 归 1，然后写两条事件：Security 的 **1102**、System 的 **104**。因为 1102 是清除完成后写入的，它往往是清除后 Security 的第一条记录——这个位置关系本身就是证据。

**路径 B：离线文件。** 服务对 `.evtx` 持有句柄，运行中直接覆盖会拿到共享冲突（`ERROR_SHARING_VIOLATION`，错误码 32）。于是必须先 `Stop-Service eventlog -Force`，替换文件，再启动。副作用是：EventLog 服务正常停止会写 System **6006**、启动会写 **6005**；如果只剩 6005 而 6006 缺失，说明服务不是“干净停止”的，或者 System 通道同时被处理过。

还有一条更隐蔽的路径 C：停服务后**删除**文件再启动。服务发现文件缺失会新建空文件，此时既没有 1102 也没有 104，只有 6005 和“文件创建时间 = 本次启动时间”。这条路最容易骗过“只查 1102”的检查，但骗不过文件系统元数据。

### 备份通道、订阅副本与“删不掉的那份”

单机删除只是把**本地这一份**拿掉。以下位置通常还有第二份，且不在同一台机器的可控范围内：

| 副本 | 产生条件 | 取证价值 |
| --- | --- | --- |
| `Archive-<通道>-<时间戳>.evtx` | 通道开启 `AutoBackupLogFiles` 或执行过 `wevtutil archive-log` | 滚动前的完整历史，常被攻击者忽略 |
| collector 的 `ForwardedEvents.evtx` | 配置了 WEF（源发起或收集器发起） | 副本保留源端 `Computer` 与原始 `TimeCreated`，可逐条比对 |
| VSS 快照内的 `.evtx` | 有卷影副本且未被删除 | 删除前状态，`vssadmin list shadows` 可枚举 |
| EDR/云侧日志 | 代理持续外发 | 本地清空不影响已外发部分 |

关键判据：**源端 `next_record_id` 与 collector 副本的最大 ID 对齐**。若 collector 有 ID 5000 而源端最大只有 4200、`next_record_id` 却是 5001，说明源端删掉了 4201–5000 这一段——`next_record_id` 是攻击者最容易忘记改的字段。

### 缺口证明：如何证明“这条记录本来存在”

“删干净了”不是结论。缺口证明靠的是**独立于被删内容本身的计数器与旁路副本**：

| 证据 | 能证明什么 | 局限 |
| --- | --- | --- |
| 文件头 `next_record_id` | 该通道曾分配到该 ID，差值即被删条数 | 清除/重建后归 1，需与 chunk 计数交叉 |
| chunk 头首末记录 ID | 现存每个 chunk 的边界 | 只覆盖还在文件里的 chunk |
| collector 副本 | 源端曾有该记录及其原始时间 | collector 未被同时清 |
| `$UsnJrnl` / `$LogFile` | 文件被重写、截断的时间窗 | 循环覆盖，窗口有限 |
| 语义配对（4624↔4634/4672、4688↔Sysmon 1） | 单条删除破坏配对 | 需要业务基线 |
| Sysmon / 内核 ETW 通道 | 独立于 EVTX 的进程与网络视图 | 也会被单独针对（见 `forensics-etw-userpatch`） |

缺口的“形状”还能反推手法：只缺 Security 一个通道 → 单通道编辑；多个通道在同一分钟一起静默 → 服务层或 logger 层动作（那就不是本文范围，转 ETW 两篇）；只有高价值 ID 缺失而低价值 ID 连续 → 定向单条删除。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Vista/2008 引入 1102 与 104 | 清除动作开始留事件 | 仍有效，Win11 24H2 行为未变 |
| 4 KB 文件头 + 64 KB chunk 布局 | 删除粒度被固定，无法“压缩” | 未变，仍是当前格式 |
| `wevtutil cl` | 需管理员；走服务，必然留 1102/104 | 未变 |
| `Clear-EventLog` | 仅 Windows PowerShell 提供 | PowerShell 7 下不可用，攻击者改用 `wevtutil` 或 .NET |
| Win10 起大量通道默认关闭 | 删“本来就没开”的通道没有收益 | 默认关闭通道改注册表不产生事件，只能靠基线 diff |
| 2024–2026 EDR 云端副本普及 | 本地删除不再等于证据消失 | 单机清除的战术收益持续下降 |
| Win11 24H2 / Server 2025 | 未见公开的 EVTX 结构变更 | 按 22H2 同构处理，异常以实测为准 |

## 攻击链与解题流程

### Step 1 固定采集面：哪些通道存在、谁还留了一份

**目的**：在动手前把“应该有什么”列清楚。删除的收益取决于副本数量，而不是删得多干净。

**命令**：

```powershell
wevtutil el                                   # 枚举全部通道
wevtutil gl Security                          # enabled / maxSize / retention / logFileName
Get-WinEvent -ListLog Security | Format-List *
wecutil es                                    # 源端已配置的订阅名
vssadmin list shadows                         # 是否存在可回溯快照
Get-ChildItem C:\Windows\System32\winevt\Logs\Archive-*.evtx -ErrorAction SilentlyContinue
```

**失败分支**：`wevtutil gl` 提示通道不存在，说明通道被注销（少见）或名称拼错，改用 `Get-WinEvent -ListLog *` 全量枚举；`wecutil es` 报错说明 WEF 未配置，副本线索断，只能走 Step 5 的语义配对。快照存在时优先假设“删了也能被还原”，需要连同快照一起处理。

### Step 2 判定删除粒度：整通道、chunk 还是单条

**目的**：决定动文件头、动 chunk 头还是动记录区。粒度越小痕迹越隐蔽，但需要圆的字段越多。

**命令**：

```powershell
# 先导出稳定副本，避免读到服务正在写的中间态
wevtutil epl Security C:\case\Security-copy.evtx
python evtx_gap.py C:\case\Security-copy.evtx
wevtutil qe Security /f:xml /c:1 /rd:false     # 看首条（清除后通常是 1102）
```

**失败分支**：`epl` 报错说明通道被禁用或服务异常，改从卷影副本/镜像里取 `.evtx`；脚本报 `not an EVTX file` 说明文件头魔数已被破坏（更可能是加密或截断，转二进制修补篇）。

### Step 3 执行删除并控制副作用

**目的**：选路径。路径 A 留 1102/104，路径 B 留 6005/缺 6006，路径 C 留文件创建时间。

**命令**：

```powershell
# 路径 A：服务 API（会写 Security 1102 + System 104）
wevtutil cl Security

# 路径 B：停服务后替换（无 1102，但会在 System 留 6005、可能缺 6006）
Stop-Service eventlog -Force
Copy-Item .\donor-Security.evtx C:\Windows\System32\winevt\Logs\Security.evtx -Force
Start-Service eventlog

# 路径 C：停服务后删除（服务启动时重建空文件）
Stop-Service eventlog -Force
Remove-Item C:\Windows\System32\winevt\Logs\Security.evtx -Force
Start-Service eventlog
```

**失败分支**：路径 B/C 报共享冲突，说明仍有消费者持有句柄（EDR、`EventLog` 依赖服务、`Get-WinEvent` 正在读），改离线挂载或 WinRE 环境；路径 A 若清除成功但 1102 没写进去（通道损坏/已满），事实是“清除了却没有声明”，反而更像离线替换，需要额外解释来源。

### Step 4 处理二级痕迹：USN、时间戳、归档与快照

**目的**：EVTX 自身的字段可以伪造，文件系统元数据不行。这一步决定缺口能不能被 `$UsnJrnl` 直接戳穿。

**命令**：

```powershell
fsutil usn readjournal C: csv | Select-String "winevt\\Logs\\Security.evtx"
Get-Item C:\Windows\System32\winevt\Logs\Security.evtx |
  Select-Object CreationTime,LastWriteTime,Length
vssadmin list shadows /for=C:
Get-ChildItem C:\Windows\System32\winevt\Logs\ -Filter *.evtx |
  Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name,LastWriteTime,Length
```

**失败分支**：`fsutil usn readjournal` 提示日志已删除或无记录（对应 `fsutil usn deletejournal`，见 `knowledge/forensics-usn-journal-deletion`），改用 `$MFT` 的 `$SI` 与 `$FN` 时间差、`$LogFile` 重放日志；快照存在时必须先删快照，否则前功尽弃。

### Step 5 自检：用检测侧视角复核缺口是否自洽

**目的**：站在取证方角度找自己的破绽。核心问题是“别的通道在同一时间窗里是不是也静默了”。

**命令**：

```powershell
Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | ForEach-Object {
  $log = $_
  $last = Get-WinEvent -LogName $log.LogName -MaxEvents 1 -ErrorAction SilentlyContinue
  [pscustomobject]@{
    Log     = $log.LogName
    Enabled = $log.IsEnabled
    Records = $log.RecordCount
    Last    = $last.TimeCreated
  }
} | Sort-Object Last | Format-Table -AutoSize
```

**失败分支**：只有 Security 一条通道的 `Last` 明显落后于其他通道 → 单通道编辑，破绽集中在 ID 断号；多条通道的 `Last` 落在同一分钟 → 不是删文件，而是 logger/服务层失能，应转 `forensics-etwti-registration-dkom`。若所有通道时间都新鲜但 1102 存在，则是“合法清除”，检测方只能靠语义与副本，删不掉声明。

## 常见变体与绕过

1. **整通道 `wevtutil cl` + 立刻归档空文件**：1102/104 反而成了精确的时间锚点。绕过思路是先停服务再清（去掉 1102），但会引入 6005/缺 6006。
2. **单条记录 patch 删除**：只改记录区不收缩 0x2C，空洞长度等于被删记录长度；收缩 0x2C 则连带丢掉后续记录，`last_event_record_id` 与 `next_record_id` 的差值会变得不合理。
3. **chunk 级截断**：把文件截到前 N 个 chunk。文件头 `last_chunk`、`chunk_count` 与物理大小三者必有一处对不上，且最后一个 chunk 的 records CRC 仍指向已不存在的区域。
4. **用另一台机器的同名 `.evtx` 覆盖**：`Computer` 字段、机器 SID、`Provider` 组合与主机名不符；最致命的是 `next_record_id` 与本机历史不连续。
5. **注册表禁用通道**（`Enabled=0`）：这条路径本身不产生事件，所以“没有 1102”并不等于“没被改过”；只能靠 `wevtutil gl` 与基线 diff、或 `Microsoft-Windows-Eventlog` 的配置变更事件。
6. **调小 `maxSize` 触发 wrap**：旧 chunk 被新记录覆盖，最早记录时间突然前移、chunk 序号回绕；记录 ID 仍然连续，所以断号检查失效，要看“时间与 ID 的单调关系”。
7. **只删 Security 保留 System/Application**：同一登录在 4624 与 4672 之间缺一条、或 4688 与 Sysmon 1 数量比例突变，跨通道一致性被破坏。
8. **停 WinRM / 改防火墙阻断 WEF**：collector 侧会出现源端失联告警，源端 1102 之前还多出 6005；阻断动作本身在防火墙日志与 4688/Sysmon 1 里留痕。
9. **删除 VSS 快照**：`vssadmin delete shadows /all` 在命令行审计（4688、Sysmon 1）与 VSS 提供程序事件里留痕，且删除失败时会保留部分快照。
10. **改审计策略让后续不再产生事件**：`auditpol /clear` 之类操作会触发 **4719**（系统审计策略已更改），比删日志更容易被发现。
11. **`wevtutil im` 导入外部 `.evtx` 覆盖通道**：导入不走清除 API，没有 1102，但记录 ID 与本机 `next_record_id` 断层，且导入后的记录 `Computer` 与时间分布明显异常。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `wevtutil el/gl/qe/epl/cl/im` | 枚举、查配置、查询、导出、清除、导入 | 除 `cl`/`im` 外只读 |
| `Get-WinEvent -ListLog` | 取通道配置与 `RecordCount` | 是 |
| `Event Viewer`（eventvwr.msc） | 直观验证通道能否打开 | 是 |
| `python-evtx` | 纯 Python 解析记录与 BinXML | 是 |
| `libevtx`（`evtxinfo`/`evtxexport`） | 结构化导出，容忍部分损坏 | 是 |
| `EvtxECmd` | 批量转 CSV，做时间线 | 是 |
| `plaso` / `log2timeline` | 把 EVTX 并入全盘时间线 | 是 |
| `fsutil usn readjournal` | 取 `.evtx` 的 USN 变更记录 | 是 |
| `vssadmin list shadows` | 枚举卷影副本 | 是 |
| `wecutil es/gs/gr` | 检查 WEF 订阅与副本配置 | 是 |
| `xxd` / HxD | chunk 头字段与残留字节的字节级核对 | 是 |
| `Volatility3` | 内存中 EventLog 服务与缓存记录 | 是 |

内置脚本（只读）：解析文件头与每个 chunk 头，输出 ID 断号、CRC 失配与空洞长度。

```python
#!/usr/bin/env python3
# evtx_gap.py —— 只读解析 EVTX 文件头/chunk 头，统计记录 ID 断号与 CRC 失配
# 用法: python evtx_gap.py Security.evtx
import struct
import sys
import zlib

CHUNK = 0x10000        # 每个 chunk 固定 64 KB
HEADER = 0x1000        # 文件头固定 4 KB
CHUNK_REC_OFF = 0x200  # chunk 内记录区起始


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def main(path):
    data = open(path, "rb").read()
    if data[:8] != b"ElfFile\x00":
        sys.exit("not an EVTX file")
    first_chunk, last_chunk = u64(data, 0x08), u64(data, 0x10)
    next_id = u64(data, 0x18)
    flags = u32(data, 0x78)
    print(f"header: chunks {first_chunk}..{last_chunk} next_record_id={next_id} flags=0x{flags:x}")

    ids, problems = [], []
    for ci in range(first_chunk, last_chunk + 1):
        base = HEADER + ci * CHUNK
        if data[base:base + 8] != b"ElfChnk\x00":
            problems.append((ci, "bad chunk magic"))
            continue
        last_data = u32(data, base + 0x2C)   # 最后一条记录的结束偏移
        free_off = u32(data, base + 0x30)    # 空闲区起始
        rec_crc = u32(data, base + 0x34)
        hdr_crc = u32(data, base + 0x7C)
        got_hdr = zlib.crc32(data[base:base + 120]) & 0xFFFFFFFF
        got_rec = zlib.crc32(data[base + CHUNK_REC_OFF:base + last_data]) & 0xFFFFFFFF
        if got_hdr != hdr_crc:
            problems.append((ci, f"chunk header CRC {got_hdr:08x}!={hdr_crc:08x}"))
        if got_rec != rec_crc:
            problems.append((ci, f"records CRC {got_rec:08x}!={rec_crc:08x}"))
        if last_data > free_off:
            problems.append((ci, f"hole {last_data:#x} > free {free_off:#x}"))
        off = base + CHUNK_REC_OFF
        while off + 0x18 <= base + last_data:
            if u32(data, off) != 0x2A2A:     # 记录魔数
                problems.append((ci, f"bad record magic @{off - base:#x}"))
                break
            size = u32(data, off + 0x04)
            ids.append(u64(data, off + 0x08))
            if size == 0:
                break
            off += (size + 7) & ~7

    print(f"records={len(ids)} max_id={max(ids) if ids else 0} missing={next_id - 1 - (max(ids) if ids else 0)}")
    gaps = [(a, b) for a, b in zip(sorted(ids), sorted(ids)[1:]) if b - a > 1]
    for a, b in gaps[:20]:
        print(f"  GAP {a} -> {b} ({b - a - 1} missing)")
    for ci, msg in problems[:20]:
        print(f"  chunk {ci}: {msg}")


if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `next_record_id` 当记录总数 | 清除后它归 1，被误读成“只有 1 条” | 与“现存记录数 + 断号数”对照 |
| 只查 1102 就下结论 | 1102 自己也能被删；离线替换根本无 1102 | 同时看 System 104 与 6005/6006 配对 |
| 认为 CRC 正确就代表没改过 | 成熟工具会重算两层 CRC | 靠 ID 断号、空洞长度、语义配对 |
| 认为 ID 断号必然是删除 | 清除、wrap、通道重建都会断号 | 看 `first_chunk`/`last_chunk` 与 `last_event_record_id` |
| 忽略 chunk 空洞里的残留字节 | 被删记录的用户名/命令仍可被搜到 | 对 0x2C–0x30 之间做字符串与结构扫描 |
| 用 `/f:text` 判断文件是否损坏 | 文本渲染会掩盖 BinXML 错误 | 用 `/f:xml` 或 `epl` 导出后再解析 |
| 直接读运行中的 `.evtx` | 读到服务写入的中间态，误判为损坏 | 先 `wevtutil epl` 或从镜像/快照取 |
| 只处理源端不看 collector | 副本仍在，删除无效 | `wecutil gr` 查订阅，比对 `ForwardedEvents` |

## 进阶方向

- **wrap 后的历史 chunk 恢复**：被复用的 chunk 只有在写满后才覆盖旧数据，文件尾部的空闲区与簇间隙里常能捞出上一代记录（可用 `forensics-file-carving` 的簇级思路）。
- **`$LogFile` 与 `$MFT` 的时间三角**：`.evtx` 被整文件替换时，`$SI` 与 `$FN` 的修改时间会不同步，`$LogFile` 里还留着旧文件记录的页。
- **EventLog 服务内存残留**：服务进程内存在未落盘的记录缓冲，内存镜像中可能恢复出比磁盘更新的记录（未验证，取决于 flush 时机）。
- **跨主机同期对照**：同一 OU 内多台机器在同一时间段集体缺失同类事件，比单机分析更能说明“配置层失能”而非“人为删除”。
- **云侧时序对齐**：本地删除与 EDR 外发之间存在分钟级时间差，用外发时间戳反推删除操作的时间窗（未验证具体产品字段）。
- **1102 的伪造与反伪造**：伪造 1102 会与 `SubjectLogonId`、同时段 4624、`ProcessId`/`ProcessName` 冲突，可作为独立判据（详见二进制修补篇）。

## 参考来源

- [libevtx：Windows XML Event Log (EVTX) 格式文档](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc) （访问于 2026-12-14）
- [Microsoft Learn：wevtutil 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) （访问于 2026-12-14）
- [Microsoft Learn：审计事件 1102（安全日志已清除）](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102) （访问于 2026-12-14）
- [Microsoft Learn：使用 Windows 事件转发辅助入侵检测](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection) （访问于 2026-12-14）
- [MITRE ATT&CK T1070：Indicator Removal](https://attack.mitre.org/techniques/T1070/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.002：Disable Windows Event Logging](https://attack.mitre.org/techniques/T1562/002/) （访问于 2026-12-14）
- [python-evtx：纯 Python 的 EVTX 解析器](https://github.com/williballenthin/python-evtx) （访问于 2026-12-14）
- [EvtxECmd（Eric Zimmerman）：EVTX 批量解析与 CSV 导出](https://github.com/EricZimmerman/Evtx) （访问于 2026-12-14）
- [Microsoft Sysinternals：Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
