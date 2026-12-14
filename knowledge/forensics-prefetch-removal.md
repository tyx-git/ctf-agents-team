---
title: "CTF Forensics - Prefetch 删除与禁用"
categories: ["forensics"]
topics:
  - ".pf 头部字段、SCCA 签名与 Win10 的 MAM 压缩体"
  - "SysMain、EnablePrefetcher 与首次运行 10 秒窗口"
  - "删文件 / 关开关 / 停服务三种粒度的落盘差异"
  - "缺口补位：BAM、UserAssist、Amcache、SRUM"
signals:
  - "C:\\Windows\\Prefetch 为空或只剩 ReadyBoot 子目录"
  - "SysMain 服务 Start 值为 4 且无对应的变更记录"
  - "PrefetchParameters 下 EnablePrefetcher 为 0"
  - "$UsnJrnl 中存在多个 *.pf 的 FILE_DELETE 记录"
  - "Amcache/SRUM 显示某程序运行过但无对应 .pf"
  - "ReadyBoot 轨迹仍在而对应程序的 .pf 已消失"
  - "System 日志 7036/7040 显示 SysMain 停止或启动类型变更"
  - ".pf 文件名里的哈希与头部哈希字段不一致"
load_when: "目标出现 Prefetch 目录空白、SysMain 被禁用、pf 缺失或哈希不符等信号，需要判断执行痕迹是被删除还是被禁用、以及从哪些旁证工件补回执行时间线时加载本文"
---

# CTF Forensics - Prefetch 删除与禁用

> 适用版本：Windows 7 SP1 至 Windows 11 24H2 / Server 2025；`.pf` 格式版本随构建变化（v23/v26/v30），Win10 起正文为 MAM 压缩
> 最后更新：2026-12-14
> 覆盖：Prefetch 的生成条件、头部字段与压缩体、三种清理粒度的落盘差异、旁证工件的强弱与补位流程
> 参考：见文末「参考来源」；字段细节以 libyal/libscca 文档与 PECmd 实现为准
> **边界**：`forensics-windows-prefetch.md` 讲 Prefetch 作为执行证据的常规解析与字段含义；`forensics-windows-amcache.md` 讲 Amcache 的键结构与 SHA-1 归因。本文只讨论「让 .pf 不再产生或消失」这一动作的效果与反推。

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

Prefetch 是"程序跑过"的最直接证据之一，但它同时是最容易被整目录搬走的证据：一个 `del /q` 就能清空，且不需要管理员权限之外的任何技巧。因此判读的重点不是"有没有 .pf"，而是**空白是否与其它工件自洽**：系统启动轨迹、服务状态、安装记录、网络与 SRUM 都会在 .pf 消失后继续存在。

| 观察到的现象 | 说明什么 | 下一步 |
| --- | --- | --- |
| `C:\Windows\Prefetch` 为空，但 `ReadyBoot` 子目录仍在 | 选择性删除：只清了 `*.pf`，没动启动轨迹 | 解析 ReadyBoot 轨迹与 `$UsnJrnl` 的删除记录 |
| 目录里只剩少量系统程序（`SVCHOST.EXE-*.pf` 等） | 白名单式保留，或删除时按时间/名字过滤 | 统计缺失项与 Amcache 里的执行记录做差集 |
| `EnablePrefetcher` 为 0 | 预取被关，重启后不再生成新 .pf | 查该值的最后写入时间与是否伴随重启 |
| SysMain 的 `Start` 为 4（禁用）或服务已停止 | 生成机制被停，已有 .pf 不会被自动删 | 查 System 日志 7036/7040 与 `sc qc` 的变更时刻 |
| `$UsnJrnl` 有 `*.PF` 的 FILE_DELETE（0x200） | 删除动作发生在这个 USN 序号附近，时间可读 | 用 USN 时间给删除窗口定界 |
| Amcache 有某 exe 的 SHA-1 与路径，但没有同名 .pf | 该程序执行过，.pf 被删或被杀软阻止生成 | 用 Amcache 键的最后写入时间补执行下限 |
| SRUM `AppResourceUsage` 有该程序条目但无 .pf | 同上，且 SRUM 保留 30 天以上，窗口更长 | 用 SRUM 的 TimeStamp 补时间线 |
| `.pf` 文件名哈希与头部 0x4C 字段不一致 | 文件被改名或从别处复制，属伪造痕迹 | 用 `pf_head.py` 逐文件核对 |
| 卷信息里的设备路径/序列号与主机不符 | .pf 来自另一台机器（复制伪造） | 对比 `vol` 序列号与卷创建时间 |
| 系统刚装完就有大量 .pf 且时间早于安装时间 | 时间戳被整体回拨，或镜像被"预置"过 | 对照 `$MFT` 的 SI/FN 与安装事件 |

判读顺序：先确认生成机制是否还开着（服务 + 注册表），再看现有 .pf 的内容是否可信（哈希、卷信息），最后用 USN 与旁证工件把"缺失"变成一个有时间边界的缺口。反过来做（先假设被删）容易把"服务器本来就不生成"误判成清理。

## 核心知识点

### .pf 格式：头部字段、SCCA 与 MAM 压缩体

- 位置固定为系统卷的 `C:\Windows\Prefetch\`，文件名形如 `NOTEPAD.EXE-189578DA.pf`：可执行文件名大写、截到 29 字符，短横线后是 8 位十六进制的 prefetch 哈希（由可执行文件完整路径算出，因此同名程序放在不同目录会生成不同 .pf）。
- 头部（v30，Windows 10 起）共 84 字节：0x00 版本号（4 字节）、0x04 签名 `SCCA`（0x53434341）、0x0C 文件总长、0x10 起 60 字节 UTF-16 可执行文件名、0x4C 哈希（4 字节）、0x54 起为文件信息段。旧版本（v23/v26）头部更短，字段顺序不同，不能按同一偏移硬读。
- 文件信息段依次是：metrics 偏移与数量、trace chains 偏移与数量、字符串表偏移与数量、卷信息偏移/数量/长度，随后是最后运行时间数组与运行计数。运行时间数组在 Win8 之后可存 8 个 FILETIME，Win7 只存 1 个，这也是"能证明跑过几次"的字段来源。
- Win10 起正文被 MAM（XPRESS-Huffman）压缩，压缩体以 `MAM\x04` 开头。这意味着 `strings`、`grep`、按明文扫描的脚本在 Win10/11 的 .pf 上基本失效——必须用能解压的解析器（libscca、PECmd）才能看到程序引用过的路径。
- 卷信息块含设备路径（`\DEVICE\HARDDISKVOLUME2` 之类）、卷创建时间、卷序列号。这三项是判定"这份 .pf 是否本机产生"的关键：把别的机器的 .pf 拷进来，卷序列号通常对不上。
- trace chains 是程序启动前 10 秒内访问过的文件/目录列表，字符串表是这些路径的去重池。它们比"运行过"更强：能说明程序读了哪些配置、加载了哪些 DLL。

### 生成条件：SysMain、EnablePrefetcher 与 10 秒窗口

- 生成由 SysMain 服务驱动。该服务在 Win10 1709 之前叫 Superfetch，1709 起改名 SysMain，服务键 `HKLM\SYSTEM\CurrentControlSet\Services\SysMain`，默认为自动启动。
- 开关在 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`：`EnablePrefetcher` 取值 0 = 关闭、1 = 只做应用启动预取、2 = 只做启动预取、3 = 两者都做（工作站默认）。`EnableSuperfetch` 是相关但语义不同的旧值。
- 触发窗口是进程启动后的最初约 10 秒：系统记录该进程加载的页、DLL 与访问的文件，压缩写入 .pf；同名路径再次启动会更新运行计数与运行时间数组。
- 关闭后不会立即生效：开关在启动时被读取，通常需要重启（或重启服务）才停止生成；反过来，改回 3 之后也要等下一次启动才会重新产生 .pf。这个"延迟生效"是判读缺口边界时最容易算错的地方。
- 关于 SSD：社区在 Win10/11 NVMe 机器上仍能观察到 .pf 生成，但启动预取的策略与机械盘不同；"SSD 上完全没有 Prefetch"是与实测不符的简化说法。服务器 SKU 上 SysMain 常默认不启用，因此服务器镜像里 Prefetch 稀少不能直接判为清理。
- Prefetch 目录只在系统卷，但覆盖所有卷上的可执行文件；卷信息块会列出程序运行时涉及的卷，可用于判断程序是否从外接盘运行。

### 三种清理粒度：删文件 / 关开关 / 停服务

- **删文件**：`del /q C:\Windows\Prefetch\*.pf` 最直接。落盘后果是：每条 .pf 的 MFT 记录被释放（记录里的簇 run 仍在，直到被覆盖）、`$UsnJrnl` 留下 FILE_DELETE、目录 `$I30` 留下索引项空洞与 slack、`ReadyBoot` 子目录不受影响。文件越小越可能常驻在 MFT 里，删除后残留字节也更完整。
- **关开关**：只写一个注册表值，不删任何文件。已有 .pf 保留且可读，缺口从"下一次启动"开始。优点是动作最小、几乎没有文件系统痕迹；缺点是注册表值本身的最后写入时间、以及 `PrefetchParameters` 键的 LastWrite 会成为时间锚点。
- **停服务**：`sc stop SysMain` 立即停止生成，`sc config SysMain start= disabled` 让它不再随系统启动。System 日志会留下 7036（服务状态变化）与 7040（启动类型变更），这是三种粒度里**唯一会在事件日志里主动留痕**的一种。
- **离线删除**（WinPE/另一系统挂载）：绕过运行中服务的锁，不会产生 7036/7040，且删除动作是否写 USN 取决于工具实现（部分第三方驱动不更新 USN），因此留下的缺口最"干净"。破绽转移到 `$MFT` 记录与镜像层面的时间线。
- **覆盖写**：删除后再用 `cipher /w:C:` 或第三方擦除工具覆盖空闲簇，可以把 .pf 的簇残留抹掉，但 MFT 记录、USN 记录、索引空洞仍在。想连这些一起清，必须动 `$MFT` 与 `$J`，成本陡增。

### 缺口补位：BAM、UserAssist、Amcache、SRUM 的强弱

- **BAM/DAM**：`HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` 下每个值名是可执行文件路径，值是最后执行时间的 FILETIME；DAM 对应服务。Win10 1709 起存在，按用户、按路径记录，粒度粗但极难伪造（要改 SYSTEM hive）。
- **UserAssist**：`NTUSER.DAT\...\Explorer\UserAssist\{GUID}\Count`，值名是 ROT13 编码的路径，数据里有运行次数与最后运行时间。只覆盖经 Explorer 启动的程序，命令行与脚本类覆盖差。
- **Amcache**：记录"见过"的程序路径、SHA-1、文件大小与首次写入时间（键的 LastWrite）。它是"存在过"的证据，不严格等于"执行过"，但配合 .pf 缺失时非常有用。
- **SRUM**：`SRUDB.dat` 的 `AppResourceUsage` 按应用聚合前台/后台 CPU 周期与字节数，`TimeStamp` 为小时级；保留期通常 30 天以上。它需要 DPS 服务在跑，因此"SRUM 有记录而 .pf 没有"是强组合。
- **Shimcache（AppCompatCache）**：记录路径与最后修改时间，Win8 之后部分版本带"已执行"标志位；它随关机/重启刷新，覆盖窗口与实现版本强相关。
- **事件与遥测**：Security 4688（需开启审核）、Sysmon EID 1（进程创建）、EDR 的进程树。它们与 .pf 相互独立，是"删 Prefetch 也删不掉"的那一层。
- 强弱排序（针对"某程序在某时刻运行过"）：Sysmon/4688 ≈ BAM > Prefetch > SRUM > UserAssist > Amcache > Shimcache。缺口分析时应取"最强且仍然存在"的那个作为下限。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Win7 SP1 | .pf 版本 23，只存 1 个最后运行时间；ReadyBoot 轨迹在 `Prefetch\ReadyBoot` | 旧镜像里可用 `strings` 直接读路径；判据与新版不同 |
| Win8 / 8.1 | 版本 26，运行时间数组扩到 8 个；启动预取机制换代 | 运行次数判据变可靠，ReadyBoot 逐步退场 |
| Win10 1709 | Superfetch 更名 SysMain；BAM 开始普遍可用 | 服务名与键路径按新版写，旧文档里的 Superfetch 名字会误导 |
| Win10 1809+ | 版本 30，正文 MAM 压缩（`MAM\x04`） | 明文扫描失效，必须用 libscca/PECmd 解压 |
| Win11 21H2–24H2 | 仍为 v30/v31，SysMain 默认运行，.pf 持续生成 | 未见到公开的生成机制变更；以 PECmd 实际输出为准 |
| Windows Server 2016+ | SysMain 常默认不启用，Prefetch 稀少 | 服务器镜像的空白目录不能直接判为清理 |
| SSD / NVMe 主机 | 仍生成 .pf，但启动预取策略不同 | "SSD 无 Prefetch"是误传，按实测判断 |
| 启用 RAM 盘/精简系统 | 部分精简镜像删除了 Prefetch 目录或服务 | 需先确认系统完整性，再谈"被清理" |

## 攻击链与解题流程

### Step 1 — 盘点目录、策略与服务状态

**目的**：先分清"没生成"和"生成了又被删"，这两条路的结论完全不同。

**命令**：

```powershell
# 目录现状（含隐藏/系统文件）与 ReadyBoot 子目录
Get-ChildItem C:\Windows\Prefetch -Force |
  Select-Object Name, Length, CreationTime, LastWriteTime |
  Sort-Object LastWriteTime -Descending | Select-Object -First 20
Get-ChildItem C:\Windows\Prefetch\ReadyBoot -Force -ErrorAction SilentlyContinue
# 生成开关与服务状态
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
sc.exe qc SysMain
sc.exe query SysMain
```

**失败分支**：`Prefetch` 目录本身不存在（不是空）→ 多半是精简镜像或组策略重定向，先查系统完整性；`reg query` 被拒 → 用离线 hive 或 `reg save` 后本地解析；`sc qc` 显示 `START_TYPE: 4 DISABLED` 但没有 7040 → 可能是离线改注册表，转 Step 3 从 `$UsnJrnl` 找 SYSTEM hive 的写入记录。

### Step 2 — 解析现存 .pf，确认样本可信

**目的**：确认留下的 .pf 是真本机产生的，还是被复制进来充数的。

**命令**：

```powershell
PECmd.exe -d C:\Windows\Prefetch --csv C:\out --csvf prefetch.csv
PECmd.exe -f "C:\Windows\Prefetch\EVIL.EXE-1A2B3C4D.pf" --md C:\out      # 单文件含内嵌细节
```

```bash
# 无 Windows 环境时用 libscca 的 sccainfo（能解 MAM）
sccainfo /cases/Prefetch/EVIL.EXE-1A2B3C4D.pf
```

**失败分支**：PECmd 报 "not a valid prefetch file" → 可能只截了头部或被改名，用 `pf_head.py` 读 84 字节头确认版本与签名；`sccainfo` 输出乱码 → 该构建的压缩算法未覆盖（极少见），退回 PECmd；卷信息段缺失 → 文件被截断，只能给出"曾存在"的弱结论。

### Step 3 — 从 USN 找删除记录并定界

**目的**：把"删过 .pf"落在一个序号区间与时间点上。

**命令**：

```powershell
MFTECmd.exe -f "C:\cases\usnjrnl_J.bin" --csv C:\out --csvf usn.csv
Import-Csv C:\out\usn.csv |
  Where-Object { $_.Name -like '*.pf' -and $_.Reason -match 'FileDelete' } |
  Sort-Object UpdateTimestamp |
  Select-Object UpdateTimestamp, Name, Usn, Reason
# 在线快速核对
fsutil usn readjournal C: csv | Select-String -Pattern '\.pf'
```

**失败分支**：`$J` 已被 `deletejournal` 清空 → 转 `$MFT` 的空闲记录（被删 .pf 的记录仍在，直到复用）与 VSS 旧快照；USN 里 `.pf` 记录很多（系统自身反复更新）→ 按 USN 序号聚簇，找"集中连续删除"的区间，而不是逐条看；删除发生在离线环境 → USN 可能没有记录，改用目录 `$I30` 索引项空洞定位。

### Step 4 — 用旁证工件补执行时间线

**目的**：.pf 缺失时，给出"某程序在某时刻运行过"的最强替代证据。

**命令**：

```powershell
# BAM：按 SID 列出最后执行时间
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings" |
  ForEach-Object { Get-ItemProperty $_.PSPath } |
  Select-Object PSPath, * -ErrorAction SilentlyContinue
# Amcache 与 SRUM 走专用解析器，避免手读二进制
AmcacheParser.exe -f C:\cases\Amcache.hve --csv C:\out
SRUM_DUMP.exe -i C:\cases\SRUDB.dat -o C:\out\srum.csv
```

**失败分支**：BAM 键不存在（旧版本或已被清）→ 用 UserAssist + Amcache；SRUM 提示数据库被占用 → 先 `net stop DPS` 在副本上操作，或直接用 VSS 快照里的 `SRUDB.dat`；Amcache 被删 → 见 `forensics-registry-artifact-wipe.md` 的 hive 恢复流程。

### Step 5 — 结论与检测补位

**目的**：给出缺口的时间边界，并补上能发现"整目录消失"的检测项。

**命令**：

```powershell
# System 日志里的服务状态变化，给"停服务"路线定界
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7036,7040} |
  Where-Object { $_.Message -match 'SysMain' } |
  Select-Object TimeCreated, Id, Message
# Sysmon 文件删除（EID 23/26，含 Archived 标记）作为兜底
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=23,26} -MaxEvents 200 |
  Where-Object { $_.Message -match '\\Prefetch\\.*\.pf' } |
  Select-Object TimeCreated, Message
```

**失败分支**：Sysmon 未部署或未启用 FileDelete → 只能靠 USN；7036/7040 被清 → 用 `sc qc` 的当前状态 + `$MFT` 里 `SYSTEM` hive 的写入时间推断；结论只剩"目录为空"→ 明确标注"无法区分未生成与被删除"，不要硬下结论。

## 常见变体与绕过

1. **只删最近 N 天**：按 `LastWriteTime` 过滤删除，看起来像"自然老化"。破绽是删除集中在同一秒、且缺失项与 Amcache 执行记录对不上。
2. **全目录清空但保留 ReadyBoot**：`del *.pf` 不影响子目录，.pf 全无而启动轨迹仍在，这个组合本身就说明是定向删除。
3. **只改注册表开关**：`EnablePrefetcher=0` + 重启，不删任何文件。已有 .pf 仍是完整证据，缺口从重启时刻开始。
4. **停用并禁用 SysMain**：会留下 7036/7040；若同时清 System 日志，则缺失本身成为信号（见 EVTX 相关卡片）。
5. **组策略/精简镜像**：用 GPO 或离线挂载删除服务，使机器"天生没有 Prefetch"。破绽是系统文件完整性与安装时间线。
6. **离线删除**：在 WinPE 或另一系统里删，绕过服务锁与在线事件；是否留 USN 取决于工具，`$MFT` 记录与索引空洞仍在。
7. **覆盖写**：删除后 `cipher /w:C:` 覆盖空闲簇，抹掉簇内残留；MFT 记录与 USN 记录不受影响。
8. **复制伪造**：把另一台机器的 .pf 拷进目录，制造"某程序运行过"的假象。破绽是卷序列号、设备路径、以及文件名哈希与头部哈希不一致。
9. **改内容伪造**：直接改运行计数与最后运行时间。破绽是修改后文件大小/压缩流与原始不符，且 `$MFT` 的修改时间晚于声称的运行时间。
10. **删错对象**：同名程序在不同路径有两个哈希，只删了一个。破绽是残留的那个 .pf 指向的路径与"已删除"的说明矛盾。
11. **用快照回滚**：把 VSS 里的旧 Prefetch 目录恢复回来，覆盖"删除"的事实。破绽是目录与文件的创建时间整体早于系统当前状态，与 USN 断层。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| PECmd | 解析 .pf，导出 CSV/JSON，支持 MAM | `-d` 整目录、`-f` 单文件、`--md` 输出内嵌细节 |
| libscca（`sccainfo`） | 跨平台解析 .pf | Linux 取证主机上的首选，能解压 MAM |
| `pf_head.py`（本文脚本） | 只读打印头部与哈希自洽性 | 不做解压，用于快速筛伪造/改名 |
| WinPrefetchView | GUI 快速看运行时间 | 适合现场初筛，不适合批量 |
| MFTECmd | 解析 `$J`/`$MFT` 找 .pf 的创建与删除 | `$J` 里按名过滤 `*.pf` |
| `fsutil usn readjournal` | 在线读 USN | `csv` 输出便于 `Select-String` |
| AmcacheParser | Amcache 归因 | 给出 SHA-1 与首次写入时间 |
| AppCompatCacheParser | Shimcache 补位 | 注意"已执行"标志位的版本差异 |
| SRUM_DUMP | SRUM 应用资源记录 | 需先停 DPS 或从快照取库 |
| Registry Explorer | BAM/UserAssist 直读 | 支持 hive 事务日志回放 |
| `sc.exe` / `Get-WinEvent` | 服务状态与 7036/7040 | 三种清理粒度里唯一主动留痕的路线 |
| `cipher /w` / `sdelete` | 攻击侧覆盖写（复现用） | 只抹空闲簇，不动 MFT/USN |

```python
#!/usr/bin/env python3
# pf_head.py —— 只读脚本：打印 .pf 头部字段，并核对文件名哈希与头部哈希是否一致
# 用法：python pf_head.py C:\Windows\Prefetch\*.pf   或在 Linux 上 python3 pf_head.py /cases/Prefetch/*.pf
import sys, struct, datetime, os

def filetime(v: int) -> str:
    if not v:
        return "-"
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)).strftime("%Y-%m-%d %H:%M:%S")

def main(paths):
    for p in paths:
        with open(p, "rb") as f:          # 只读打开，不写回
            head = f.read(0x54)
        if len(head) < 0x54:
            print(f"{os.path.basename(p)}\t头不足 84 字节，文件可能被截断")
            continue
        ver = struct.unpack_from("<I", head, 0x00)[0]
        sig = head[0x04:0x08]
        total = struct.unpack_from("<I", head, 0x0C)[0]
        exe = head[0x10:0x10 + 60].decode("utf-16-le", "ignore").split("\x00")[0]
        hsh = struct.unpack_from("<I", head, 0x4C)[0]
        # 文件名里的 8 位十六进制应与头部哈希一致；不一致说明被改名或跨机复制
        stem = os.path.basename(p).rsplit(".", 1)[0]
        name_hash = stem.rsplit("-", 1)[-1].upper()
        ok = name_hash == f"{hsh:08X}"
        with open(p, "rb") as f:
            f.seek(0x54)
            body = f.read(4)
        mam = body == b"MAM\x04"
        print(f"{os.path.basename(p)}\tver={ver}\tsig={sig.decode('latin-1')}\t"
              f"size={total}\texe={exe}\thash={hsh:08X}\tname_hash_ok={ok}\tMAM={mam}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"目录为空"直接判为被删 | 服务器/精简镜像本来就不生成 | 先看 SysMain 状态与 `EnablePrefetcher`，再谈删除 |
| 用 `strings` 在 Win10 的 .pf 上找路径 | 几乎什么都搜不到，误以为文件损坏 | 检查 0x54 处是否为 `MAM\x04`，改用 libscca/PECmd |
| 认为关掉开关立即生效 | 改完注册表后目录里又出现新 .pf | 开关在启动时读取，需重启/重启服务 |
| 忽略 SysMain 是"改名后的 Superfetch" | 按旧文档找 Superfetch 服务失败 | 服务名用 `SysMain`，旧镜像才可能叫 Superfetch |
| 把 .pf 文件名当成完整路径哈希 | 同名程序不同目录会生成两个 .pf，以为被伪造 | 用 PECmd 输出里的完整路径字段核对 |
| 认为 8 个运行时间一定全满 | 新程序或更新频繁的程序只有少数有效项 | 看运行计数与数组中非零项数量 |
| 认为删 Prefetch 就"没有执行证据" | BAM/4688/Sysmon/SRUM 仍在 | 逐项检查旁证工件，缺一不成立 |
| 在 SSD 机器上以"没有 .pf"为结论 | NVMe 上仍会生成，缺证据需解释 | 查同期其它程序的 .pf 是否存在 |

## 进阶方向

1. **MAM 压缩流的结构化解析**：直接按 XPRESS-Huffman 解出正文，做更细的 trace chains 分析（哪些 DLL 被加载、访问顺序），比现成工具的字段更全（部分构建的流偏移未验证）。
2. **ReadyBoot 轨迹与启动时间线**：`Prefetch\ReadyBoot` 的 `.fx` 轨迹能补"启动阶段加载了哪些文件"，与 .pf 缺失形成互补（Win8 之后机制换代，需按版本区分）。
3. **卷序列号指纹库**：收集各主机 .pf 的卷序列号与设备路径，建立"文件归属"映射，用于识别跨机复制与镜像拼装。
4. **BAM 与 SRUM 的时间对齐**：BAM 给精确到秒的最后执行时间，SRUM 给小时级资源窗口，两者对齐可发现"执行时间被改过"的程序。
5. **精简镜像与 GPO 造成的系统性缺失**：把"天生没有 Prefetch"的镜像特征（服务缺失、目录被排除、注册表默认值）整理成基线，避免误判。

## 参考来源

- [libyal/libscca（Windows Prefetch 格式文档与 sccainfo）](https://github.com/libyal/libscca) （访问于 2026-12-14）
- [EricZimmerman/PECmd](https://github.com/EricZimmerman/PECmd) （访问于 2026-12-14）
- [Prefetch Forensics Cheat Sheet（windowsforensics.app）](https://windowsforensics.app/en/artifacts/prefetch) （访问于 2026-12-14）
- [Windows Prefetch Forensics Guide（nhimg.org）](https://nhimg.org/windows-prefetch-forensics-guide) （访问于 2026-12-14）
- [SuperFetch, SysMain, and the Win10/11 Prefetch confusion](https://prefetchparser.com/en/blog/superfetch-sysmain-prefetch-confusion) （访问于 2026-12-14）
- [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn) （访问于 2026-12-14）
- [EricZimmerman/AmcacheParser](https://github.com/EricZimmerman/AmcacheParser) （访问于 2026-12-14）
- [MarkBaggett/srum-dump](https://github.com/MarkBaggett/srum-dump) （访问于 2026-12-14）
