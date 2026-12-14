---
title: "CTF Forensics - 反取证工具链痕迹"
categories: ["forensics"]
topics:
  - "擦除原语与介质层效果"
  - "执行痕迹矩阵与保留期"
  - "驱动、服务与安装记录"
  - "MFT/USN/$LogFile 三角残留"
  - "工具指纹与版本归因"
signals:
  - "Amcache 的 Root\\InventoryApplicationFile 出现 sdelete64.exe，LinkDate 却晚于文件 mtime"
  - "Prefetch 目录没有 SDELETE64.EXE-*.pf，但 Amcache 与 SRUM 都记录了执行"
  - "USN $J 中同一目录数百条 DATA_OVERWRITE 集中在数分钟内，文件大小先增后减"
  - "$MFT 中文件名仍可读，但父目录的 $I30 已无对应索引项"
  - "System32\\drivers 下存在签名不符的 .sys，服务 ImagePath 指向已删除文件"
  - "setupapi.dev.log 有驱动安装记录，DriverStore 中却没有对应包"
  - "System 7045 出现 EraserSvc 安装事件，时间早于文件 mtime 归零"
  - "fsutil usn queryjournal 显示 Journal ID 变化，而 $UsnJrnl 长度未归零"
load_when: "题目出现被擦除的文件、残留的工具目录或驱动，需要判断用过哪个反取证工具、何时执行、以及擦除是否真的生效时加载"
---

# CTF Forensics - 反取证工具链痕迹

> **适用版本**：Windows 10/11 22H2–25H2 与 Server 2016–2025；Sysinternals SDelete 2.x、Sysmon 15.x、`cipher`/`format /p`/`fsutil usn` 的当前行为以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：擦除工具的落盘原语、五类执行痕迹的强弱与保留期、驱动与安装登记簿、文件系统三源（$MFT/$I30/$LogFile）的互相约束，以及从残留反推工具与版本。
> **参考**：文末 9 条一手来源（Microsoft Learn、libyal 规范、MITRE、开源工具仓库），访问于 2026-12-14。
> **边界**：本文只写「工具执行过、擦除生效与否」的取证判定；具体文件雕复与碎片重组见 `misc-sleuthkit.md`，反取证方法论与工具分类见 `misc-anti-forensics-techniques.md`。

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

反取证工具的第一现场往往不是「被删的文件」，而是「工具自己留下的痕迹」。擦除者能删掉目标文件，却很难同时删掉自己被执行过的证据——因为记录执行的位置分散在五六个互不相关的子系统里。

| 现象 | 指向 | 首查 |
| --- | --- | --- |
| 文件内容全 0 但大小不变 | 覆写而非删除 | USN 的 `DATA_OVERWRITE`、`$MFT` 的 `$DATA` 大小 |
| 文件名消失但 `$MFT` 记录仍在 | 目录项删除、记录未复用 | `$MFT` in-use 位（偏移 0x16）、`$I30` |
| 空闲空间出现规律性 0x00/0xFF/随机段 | `cipher /w` 或 `sdelete -z` | 空闲簇直方图、三遍边界 |
| 大量文件被改成随机名后消失 | SDelete 的改名-覆写-截断链 | USN 的 `RENAME_OLD_NAME`+`RENAME_NEW_NAME` |
| Prefetch 缺失但 Amcache 有 | Prefetch 被单独清理 | 目录 mtime、`EnablePrefetcher` |
| 服务 ImagePath 指向不存在的文件 | 工具卸载后残留服务项 | `SYSTEM\...\Services\<name>`、7045 |
| `setupapi.dev.log` 有安装、DriverStore 无包 | 驱动被手工清理 | `%windir%\INF\setupapi.dev.log`、`DriverStore\FileRepository` |
| 同一分钟内出现大量短命临时文件 | 擦除工具的中间文件 | USN 的 `FILE_CREATE`→`FILE_DELETE` 配对 |
| 卷上出现「未分配但可读」的旧目录项 | 只删了索引未清 slack | `$I30` 的 index slack、`fls -d` |

判据的共同点：**擦除是对「内容」的操作，而痕迹是「元数据」和「旁路日志」**。因此只要目标文件曾存在于 NTFS 上，就至少有三处独立记录（MFT、USN、父目录索引），擦除工具通常只处理其中一处或两处。

## 核心知识点

### 擦除原语与它在介质上留下的形状

按作用对象分三类，落盘形状完全不同：

- **覆写文件内容**：`sdelete -p 3 file`、`shred -n 3 -z file`、`bleachbit --shred`。SDelete 的顺序是「改名为随机名 → 用 0x00/0xFF/随机模式覆写 → 截断 → 删除」，所以 USN 里能看到一次 rename 加多次 `DATA_OVERWRITE`，最后是 `FILE_DELETE`；
- **覆写空闲空间**：`cipher /w:C:\dir` 连续写 0x00、0xFF、随机三遍；`sdelete -z C:` 写零。特征是空闲簇出现大段同质数据，且「三遍」的边界在原始镜像上可辨；
- **整卷擦除**：`format X: /p:3`、厂商 secure erase。前者是软件多遍写零，后者走 ATA Sanitize，落盘效果取决于主控。

介质层是关键变量。机械盘上覆写基本等于销毁；SSD 上由于 FTL 重映射、wear leveling 与 OP 区，**逻辑地址被覆写不等于物理块被覆写**，旧数据可能仍留在已回收但未擦除的 NAND 页里。TRIM 只是把 LBA 标记为无效，主控在 GC 时才真正擦除。因此「文件被 sdelete 过」与「数据不可恢复」之间没有等号，这正是 CTF 里常见的反转点：题目给一个「已擦除」的镜像，实际答案在 OP 区或未被 GC 的块里。

### 执行痕迹矩阵：谁记录了什么、保留多久

| 证据源 | 记录内容 | 典型保留 | 抗清除性 |
| --- | --- | --- | --- |
| Amcache（`AppCompat\Programs\Amcache.hve`） | 路径、文件名、发布者、版本、`LinkDate`、大小、SHA1 | 长期，直到 hive 被清 | 高：删条目会在 hive 里留下空 cell |
| Prefetch（`%windir%\Prefetch`） | 可执行名、卷序列号、加载的 DLL、最近 8 次运行时间 | 最多约 1024 条 | 中：可直接删目录 |
| SRUM（`System32\sru\SRUDB.dat`） | 按小时聚合的应用资源、网络用量 | 约 30–60 天 | 高：ESE 页级可恢复 |
| Shimcache（`AppCompatCache`） | 文件「存在过」，不保证执行 | 长期 | 高：随 hive 走 |
| UserAssist（`NTUSER.DAT`） | GUI 程序运行次数与最后时间（ROT13 路径） | 长期 | 中高 |
| BAM/DAM（`Services\bam\State\UserSettings\<SID>`） | 后台活动最后执行时间 | 较短 | 中 |
| 4688 / Sysmon 1 | 命令行、父进程、哈希（若配置） | 取决于日志滚动 | 低：一条 `cl` 就没 |
| Sysmon 15+ EID 27/28/29 | 可执行文件落地、**擦除行为**、执行 | 取决于配置 | 低但极敏感 |

这张表的用法是「交叉」：单源缺失是可疑，多源同时缺失是**被清理**，多源互相矛盾是**伪造**。例如 Amcache 有 `sdelete64.exe` 而 Prefetch 没有，最可能的解释不是「没运行」，而是「Prefetch 被单独清过」——因为 Amcache 的写入不依赖 Prefetch 开关。

Sysmon 15 新增的 EID 28（FileBlockShredding）值得单独记：它在文件被擦除类操作处理时触发，是少数**直接针对反取证行为**的遥测，而不是间接推断。

### 驱动、服务与安装的登记簿

反取证工具分「绿色版」和「安装版」，痕迹差异很大：

- **安装版**：`%windir%\INF\setupapi.dev.log` 记录安装时间、设备实例、驱动包名；`DriverStore\FileRepository` 留有驱动副本；服务创建会在 System 日志留 7045（含 ImagePath 与服务名）；卸载会写 `PendingFileRenameOperations` 与 `Uninstall` 键。即使程序目录被删，这些登记簿通常还在。
- **绿色版**：没有安装记录，只剩执行痕迹、目录 mtime、以及下载来源。浏览器下载会在文件上留 `Zone.Identifier` 备用数据流（`ZoneId=3` 表示来自 Internet），这是「这个工具是从网上下载后直接跑的」的强证据。
- **驱动型工具**（如需要内核权限的擦除/隐藏工具）：`.sys` 的签名状态、`CodeIntegrity` 事件（3004 签名不符、3033 被阻止）、以及服务注册表项里指向已删除文件的 `ImagePath`。驱动被删而服务项未删，是典型的清理不彻底。

一个容易忽略的点：`setupapi.dev.log` 是**追加写**的文本日志，删除其中一段会留下行号与时间戳跳变；而它有固定的段落头（`>>>  [Device Install ...]`），可以用段落计数做完整性校验。

### 文件系统三角：$MFT、$I30 与 $LogFile 的互相约束

NTFS 上「文件存在」由三处共同表达，任何一处不同步都是痕迹：

- **`$MFT` 记录**（默认 1024 字节）：偏移 0x16 的 flags（0x01 在用、0x02 目录），0x10 的 `$STANDARD_INFORMATION` 与 0x30 的 `$FILE_NAME` 各带四个时间戳。删除只清 in-use 位，记录内容留在原地直到被复用；
- **父目录 `$I30` 索引**：文件名到 MFT 引用的映射。删除文件会移除索引项，但索引块的 slack 里可能残留旧项；
- **`$LogFile`**：NTFS 事务日志，记录 MFT 页的 redo/undo。删除操作会先写日志再改 MFT，因此日志里可能保留「删除前」的记录镜像，直到对应 LSN 被覆盖。

三角的价值在于**顺序与完整性**：如果 `$MFT` 记录已被复用（新文件占用同一记录号），但 `$I30` 里还有旧名字，说明索引与 MFT 的更新不同步；如果 `$LogFile` 里最后一次关于该记录的 LSN 早于 USN 的删除记录，说明 USN 被单独改过。这三者由内核在同一事务路径上更新，人为只改其一会破坏一致性。

### 工具指纹：从残留反推工具与版本

不同工具的「行为签名」不同，可以据此归因：

| 指纹 | 可能工具 | 判据 |
| --- | --- | --- |
| 改名成随机串后覆写、再截断删除 | SDelete | USN 的 rename+overwrite+truncate 三连 |
| 空闲空间出现 0x00→0xFF→随机三段 | `cipher /w` | 空闲簇直方图的三段边界 |
| 服务名 `EraserSvc`、计划任务、`%ProgramData%\Eraser` | Eraser | 7045 + 目录残留 |
| 便携目录 + `bleachbit.ini` + 操作日志 | BleachBit | 配置目录与日志文件 |
| `HKCU\Software\Piriform\CCleaner` | CCleaner | 注册表键 + `CCleaner.dat` |
| 文件被截断为 0 字节但保留名字 | `Clear-Content`/`Set-Content` | `$DATA` 大小归零、USN 仅 `DATA_TRUNCATION` |
| 整卷空闲区一次性归零 | `format /p:1` 或 `sdelete -z` | 空闲簇全 0 且边界整齐 |

版本归因要看 `LinkDate`（PE 头里的链接时间）与文件版本资源。注意 `LinkDate` 可被改，且与文件 mtime 不一致本身就是异常：正常安装的二进制，`LinkDate` 应早于或等于 mtime。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| SDelete 2.x | 覆写文件与空闲空间；官方承认对 SSD 效果有限 | 仍在维护；`-z` 仍是压缩 VHD 前的标准动作 |
| `cipher /w` | 三遍写空闲空间 | Win11 24H2/25H2 仍在，需管理员 |
| `format /p:N` | 整卷多遍写零 | 仍在；SSD 上会被 TRIM/FTL 削弱 |
| Prefetch | 客户端默认开启，Server 默认关闭 | Win11 仍为 `.pf`，版本号随代际变化，解析前先读头 |
| Amcache | 记录应用清单与 SHA1 | Win11 仍为 `InventoryApplicationFile`，24H2 未见结构变更（未验证） |
| Sysmon 15+ EID 27/28/29 | 直接覆盖「可执行落地/擦除/执行」 | 2026 年仍是反擦除检测的主要遥测 |
| WMIC 默认移除（24H2 起） | 依赖 `wmic` 的清理脚本失效 | 已退化为 CIM/PowerShell 调用 |
| `fsutil usn deletejournal /d` | 删除 USN，重建后 ID 归零 | 仍有效；`$Max` 与文件长度常留旧值（视版本） |
| macOS `srm` | APFS 时代随系统移除 | 新版本无此命令，老教程直接失效 |

## 攻击链与解题流程

### Step 1 建立「工具是否执行过」的证据矩阵

**目的**：先把五类执行痕迹列成矩阵，避免只看一个源就下结论。

**命令**：

```powershell
Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" | Select Name,LastWriteTime,Length
reg load HKLM\AM "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
reg query "HKLM\AM\Root\InventoryApplicationFile" /s /f "sdelete" 
Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} | Select TimeCreated,Message
```

**失败分支**：`reg load` 报占用说明 hive 正在使用，改在离线镜像上挂载或用 `AmcacheParser` 直接解析；Prefetch 目录为空时先查 `EnablePrefetcher`，值为 0 说明「从未产生」而非「被删」；7045 只在服务创建时写，绿色版工具不会触发。

### Step 2 判定擦除动作的落盘形状

**目的**：区分「覆写内容」「删除目录项」「只截断」三种操作，它们指向不同工具。

**命令**：

```bash
fsutil usn readjournal C: csv > usn.csv
python3 usn_burst.py usn.csv          # 只读统计：按分钟聚合 reason，找改名/覆写/删除三连
fls -r -p /mnt/ntfs | grep -iE 'sdelete|cipher|eraser|bleachbit'
icat /mnt/ntfs 12345-128-1 | xxd | head -40   # 看第一个块是否全 0
```

**失败分支**：USN 已被删除时改用 `$LogFile` 的 redo 记录与 `$MFT` 的 `$DATA` 大小变化推断；`icat` 输出全 0 不等于「被覆写」，也可能是稀疏文件或从未写入，需结合 `$MFT` 的 `AllocatedSize`/`RealSize` 判断。

### Step 3 驱动与安装记录对账

**目的**：确认工具是安装版还是绿色版，以及是否有驱动被加载过。

**命令**：

```powershell
Select-String -Path "$env:SystemRoot\INF\setupapi.dev.log" -Pattern 'Device Install|Driver Package' |
  Select-Object -Last 40
Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository" | Measure-Object
Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -and -not (Test-Path ($_.PathName -replace '\\\?\?\\','')) }
```

**失败分支**：`setupapi.dev.log` 被清空或轮转时，用 `%windir%\Logs\CBS` 与 `WindowsUpdate.log` 补位；`PathName` 含 `\??\` 前缀，`Test-Path` 前必须剥离，否则全部误报为「文件不存在」；驱动签名要查 `Get-AuthenticodeSignature`，不能只看文件名。

### Step 4 文件系统三角验证

**目的**：用 `$MFT`、`$I30`、`$LogFile` 的互相约束判断「删除是否彻底、是否被伪造」。

**命令**：

```bash
ntfsinfo -m /mnt/ntfs
istat /mnt/ntfs 12345-128-1
fls -d -r /mnt/ntfs | head -50
python3 - <<'PY'
# 只读：比对 MFT 记录与索引项（示例：打印未分配记录的文件名）
import struct
rec = open('/mnt/ntfs/$MFT','rb').read(1024)
flags = struct.unpack_from('<H', rec, 0x16)[0]
print('in_use=', bool(flags & 1), 'is_dir=', bool(flags & 2))
PY
```

**失败分支**：`$MFT` 被 `$MFTMirr` 覆盖或损坏时，用 `$LogFile` 重建最近事务；`fls -d` 看不到已复用记录，需同时看 `$I30` slack；记录号解析要注意 `SequenceNumber`，同名不同序号是两个不同文件。

### Step 5 归因：工具、版本与时间窗

**目的**：把「发生过擦除」收敛为「谁、在什么时间、用什么工具」。

**命令**：

```powershell
(Get-Item C:\Tools\sdelete64.exe).VersionInfo | Format-List FileVersion,ProductVersion
Get-FileHash C:\Tools\sdelete64.exe -Algorithm SHA1
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} |
  Where-Object { $_.Message -match 'sdelete|cipher /w|bleachbit' } |
  Select TimeCreated,@{n='cmd';e={($_.Message -split "`n")[2]}}
```

**失败分支**：二进制已被删除时版本无从取，只能靠 USN 里的路径与 Amcache 的 SHA1 反查公开样本；Sysmon 未部署时改用 4688（需开启命令行审核），二者都没有就只能给时间窗而不能给工具名——这时要在结论里明确标注证据强度。

## 常见变体与绕过

1. **只删不擦**：删文件后不做覆写，`$MFT` 记录与 `$I30` slack 都还在。反转点是「删除时间」而非「内容」。
2. **擦除后重建同名文件**：让路径看起来正常，但 MFT 记录号与 `$FILE_NAME` 时间暴露了重建。
3. **只清 Prefetch**：Amcache/SRUM/Shimcache 仍有执行记录，形成「三缺一」。
4. **用 PowerShell 截断**：`Clear-Content` 只把 `$DATA` 归零，不改文件名，USN 只有 `DATA_TRUNCATION`，看起来像应用日志轮转。
5. **用合法备份/还原工具覆写**：`diskshadow` 或镜像恢复把整卷重写，所有痕迹一起没，只剩服务与任务计划残留。
6. **便携版 + 内存执行**：工具不落盘，只有 Prefetch（若从网络路径执行则可能没有）与网络日志。
7. **驱动隐藏而非删除**：文件还在，通过过滤驱动让 `dir` 看不到。用原始镜像或内核视图比对。
8. **时间戳归一化**：把所有文件 mtime 改成同一时刻，但 `$FILE_NAME` 的 ctime 不受用户态 API 控制，差值是破绽。
9. **多工具混用**：先用 `cipher /w` 清空闲区，再用 SDelete 处理个别文件，最后删 Prefetch。三段痕迹的时间顺序本身就是画像。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `sdelete` | 覆写文件/空闲空间 | `-p` 遍数、`-z` 清零空闲区 |
| `cipher /w` | 三遍写空闲空间 | 需管理员，输出三段同质数据 |
| `format /p` | 整卷多遍写零 | 与 TRIM 的交互要看主控 |
| `fsutil usn` | 读/查/删 USN | `readjournal`、`queryjournal` |
| `AmcacheParser` | 解析 Amcache | 输出 CSV，含 SHA1 与 LinkDate |
| `PECmd` | 解析 Prefetch | 取运行次数与最近 8 次时间 |
| `MFTECmd` | 解析 `$MFT`/`$J` | 输出 SI/FN 双时间 |
| `SrumECmd` | 解析 SRUM | 按小时聚合，补执行时间 |
| `fls`/`istat` (TSK) | 目录项与 MFT 记录 | `-d` 只看已删除 |
| `icat` | 按记录号取内容 | 判断是否真的全 0 |
| `Sysmon` | EID 1/11/23/27/28/29 | 28 直接对应擦除行为 |
| `regipy`/`hivex` | 离线读 hive | 用于 Amcache/Shimcache |

只读脚本（解析 `fsutil usn readjournal csv` 的输出，找擦除行为的三连与爆发分钟）：

```python
#!/usr/bin/env python3
# 只读：统计 USN 按分钟的 reason 分布，标记改名/覆写/删除三连与工具名
import csv, sys, collections, datetime

TOOLS = ("sdelete", "cipher", "bleachbit", "eraser", "shred", "wipe", "vssadmin")

def norm(row, key, idx):
    return row.get(key) or (list(row.values())[idx] if len(row) > idx else "")

def main(path):
    per_min = collections.Counter()
    hits, triples = [], collections.defaultdict(list)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        for row in csv.DictReader(f):
            name = norm(row, "FileName", 1)
            reason = norm(row, "Reason", 3)
            ts = norm(row, "TimeStamp", 4)
            if not ts:
                continue
            minute = ts[:16]                       # 粗到分钟，避免时区解析
            per_min[minute] += 1
            low = name.lower()
            if any(t in low for t in TOOLS):
                hits.append((ts, name, reason))
            if "RENAME" in reason or "DATA_OVERWRITE" in reason:
                triples[low].append((ts, reason))
    print("== 每分钟事件数 Top10 ==")
    for m, c in per_min.most_common(10):
        print(f"{m}  {c}")
    print("\n== 工具名命中 ==")
    for ts, name, reason in hits[:40]:
        print(f"{ts}  {name}  {reason}")
    print("\n== 改名+覆写+删除 三连候选 ==")
    for name, evs in triples.items():
        kinds = {r.split("|")[0] for _, r in evs}
        if len(evs) >= 3 and kinds & {"RENAME_NEW_NAME", "DATA_OVERWRITE"}:
            print(f"{name}: {len(evs)} 条, 起 {evs[0][0]}, 止 {evs[-1][0]}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python3 usn_burst.py usn.csv   (# 只读，不修改任何文件)")
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把「内容全 0」当成「被覆写」 | 稀疏文件或新建文件也是 0 | 看 `$MFT` 的 `AllocatedSize` 与 USN 的 `DATA_*` |
| 把 Prefetch 缺失当成「没运行」 | 可能只是被单独清理 | 与 Amcache/SRUM/Shimcache 交叉 |
| 忽略 `LinkDate` 可改 | 版本归因错到别的构建 | 与文件版本资源、SHA1 一起看 |
| 用 `Test-Path` 判驱动是否存在 | `\??\` 前缀导致全部为假 | 先剥离前缀再判断 |
| 认为 USN 删除后无迹可寻 | `$Max`、文件长度、Journal ID 都变过 | `fsutil usn queryjournal` 对比 |
| 把 `$I30` slack 当有效文件 | 索引项已失效 | 用 `istat` 验证 MFT 引用是否 in-use |
| 跨卷比较 USN 时间 | 不同卷的 USN 时钟独立 | 只做同卷排序，跨卷用绝对时间 |
| 只跑一个解析器 | 工具 bug 被当成文件损坏 | 两个工具交叉，比对记录数 |

## 进阶方向

1. **NAND 层残留**：TRIM 之后、GC 之前的页是否还能通过厂商工具或芯片级读取取回（未验证：依赖主控与固件）。
2. **Amcache cell 级恢复**：被删除的 Amcache 条目在 hive 的未分配 cell 中能否重建，以及 `$LogFile` 能否补上事务（未验证）。
3. **Sysmon EID 28 的覆盖边界**：哪些擦除路径（原生 API、驱动、虚拟机内）不触发该事件，需要用实验标定。
4. **擦除工具的行为指纹库**：把 USN 的 reason 序列当作特征做工具分类，比文件名匹配稳健。
5. **虚拟化层旁路**：在 VM 内擦除，宿主机快照仍保留擦除前状态，取证应优先取宿主层。
6. **时间戳归一化的量化检测**：用 `$FILE_NAME` 与 `$STANDARD_INFORMATION` 的时间差分布找异常簇。

## 参考来源

- [Microsoft Learn: SDelete](https://learn.microsoft.com/en-us/sysinternals/downloads/sdelete) （访问于 2026-12-14）
- [Microsoft Learn: cipher](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cipher) （访问于 2026-12-14）
- [Microsoft Learn: fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn) （访问于 2026-12-14）
- [Microsoft Learn: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [libyal: NTFS 文档（$MFT/$I30/$LogFile 结构）](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc) （访问于 2026-12-14）
- [MITRE ATT&CK T1070.004: File Deletion](https://attack.mitre.org/techniques/T1070/004/) （访问于 2026-12-14）
- [EricZimmerman/AmcacheParser](https://github.com/EricZimmerman/AmcacheParser) （访问于 2026-12-14）
- [BleachBit](https://github.com/bleachbit/bleachbit) （访问于 2026-12-14）
- [The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/) （访问于 2026-12-14）
