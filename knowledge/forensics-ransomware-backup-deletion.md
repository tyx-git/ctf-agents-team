---
title: "CTF Forensics - 勒索软件影子副本、备份与日志清除链"
categories: ["forensics"]
topics:
  - "VSS 影子副本与差异区删除"
  - "备份 catalog 与远程备份清除"
  - "事件日志清除的四种形态"
  - "删除顺序反推与偏序约束"
  - "多源同时缺失的缺口建模"
signals:
  - "vssadmin delete shadows /all /quiet 后 Win32_ShadowCopy 为空但卷上仍有差异区文件"
  - "System 日志 7036 显示 VSS 服务停止，但 Application 日志没有对应的 8193/8224"
  - "wbadmin delete catalog -quiet 后 WindowsServerBackup 目录 mtime 更新而备份事件缺失"
  - "Security 1102 的 EventRecordID 不是清除后新日志的第 1 条"
  - "Sysmon EID 1 出现 bcdedit /set {default} recoveryenabled no 的命令行"
  - "USN $J 中 vssadmin.exe/wbadmin.exe 的 CLOSE 记录早于大批文件的 RENAME_NEW_NAME"
  - "System Volume Information 的 ctime 晚于用户文档批量加密时间"
  - "同一分钟内出现数百条 USN DATA_OVERWRITE 且 $MFT 记录被复用"
load_when: "题目给出勒索后的磁盘镜像或仅剩的事件日志，需要判断备份与日志是被删除还是从未产生、并反推清除顺序时加载"
---

# CTF Forensics - 勒索软件影子副本、备份与日志清除链

> **适用版本**：Windows 10/11 22H2–25H2、Server 2016–2025 的 VSS/Windows Backup/EventLog 组件；`vssadmin`、`wbadmin`、`wevtutil`、`fsutil usn` 的当前行为以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：影子副本（store/diff area/catalog）、备份 catalog 与远程副本、事件日志清除的四种形态，以及由 USN/MFT/EVTX 三类证据反推删除顺序的方法。
> **参考**：文末 9 条来源（MITRE ATT&CK、Microsoft Learn、厂商威胁报告、开源检测规则），访问于 2026-12-14。
> **边界**：本文只写「删除动作的落盘效果与残留、以及如何反推顺序」；影子副本的创建/挂载与文件恢复流程见 `forensics-windows-vss.md`，日志条目的字节结构与单条恢复见 `forensics-windows.md`。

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

勒索后的镜像里，「备份没了」几乎必然，但「怎么没的」决定了题目的走向。先看缺失的三类成因：从未产生、被删除、被伪造。三者的残留完全不同，判错方向会白跑几个小时。

| 现象 | 更可能的成因 | 首查位置 |
| --- | --- | --- |
| `vssadmin list shadows` 为空且 `list shadowstorage` 也报错 | VSS 服务被停或卷未启用 | System 7036、注册表 `Services\VSS\Start` |
| 影卷列表为空但 `System Volume Information` 仍有大文件 | 只删了 catalog，diff area 未回收 | 目录项 ctime、卷上可用空间突增 |
| `wbadmin get versions` 报「找不到备份」且 Catalog 目录为空 | catalog 被删或备份从未创建 | `WindowsServerBackup` 目录、Backup 通道事件 |
| 1102 存在但 EventRecordID 大于 1，且前面还有更晚时间的事件 | 日志是拼接/注入的 | 记录 ID 与 `TimeCreated` 的单调性 |
| Security.evtx 文件大小远小于配置上限且 mtime 很新 | 被 clear 过（clear 会重写文件头） | 文件头 `NumberOfChunks`、chunk 内空闲区 |
| USN 中 `vssadmin.exe` 有记录但没有对应的 Prefetch | 工具被重命名或从内存执行 | Prefetch/Amcache/SRUM 三源比对 |
| 大量 `RENAME_NEW_NAME` 集中且扩展名统一变化 | 加密阶段（批量改名） | USN 时间分布、`$MFT` 父目录 |
| `$Recycle.Bin` 的 SID 子目录 ctime 晚于文档加密时间 | 事后清理回收站 | 目录 mtime/ctime 与 USN |
| 卷上出现「已删除但未被覆盖」的 $MFT 记录 | 删除而非擦除 | `$MFT` 的 in-use 位与 `$LogFile` |

Triage 的下一步不是直接找加密样本，而是**先建立「正常基线」**：同版本同策略的机器上，VSS 默认开启、System 日志默认 20MB 左右、Security 日志默认按策略滚动。只有知道「本该有什么」，缺失才有意义。

## 核心知识点

### VSS 的三层结构与删除的真实落盘效果

卷影副本不是「一个文件」，而是三层：**store**（每个卷的影卷集合，位于 `System Volume Information` 下以 `{GUID}` 命名的无扩展名差异区文件）、**catalog**（记录影卷 ID、创建时间、原卷信息的元数据，由 VSS 服务维护）、**暴露层**（`Win32_ShadowCopy` WMI 实例与 `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` 设备名）。

删除原语有四类，落盘效果不同：

- `vssadmin delete shadows /all /quiet`：删除全部影卷并释放差异区。删 diff area 是**按块回收**，文件多时可能持续数十秒到数分钟，期间 USN 会记录该目录下的删除；
- `vssadmin resize shadowstorage /for=C: /on=C: /maxsize=UNBOUNDED`：不是删除，但会把旧影卷挤掉（写时复制空间不足时 VSS 自动删除最旧影卷），这是「看起来没删但没了」的常见成因；
- `diskshadow delete shadows all`：脚本化等价物，行为一致但调用链不同（`diskshadow.exe` 的 Prefetch/命令行是独立指纹）；
- PowerShell/CIM：`Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`，绕过基于 `vssadmin.exe` 文件名的检测规则。

删除后的残留很稳定：`Win32_ShadowCopy` 实例消失、`vssadmin list shadows` 返回空、Application 日志可能出现 VSS 的 8193（意外错误）或 8224（空闲超时关闭），System 日志出现 7036 的服务状态切换。关键判据是**卷可用空间的突增时刻**与 USN 中差异区文件删除记录的时间是否一致——不一致说明删除被中断或只删了 catalog。

### 备份 catalog、备份集与远程副本

`wbadmin delete catalog -quiet` 删的是本机备份 catalog（`%windir%\System32\config\WindowsServerBackup` 下的元数据），不删备份数据本身；`wbadmin delete systemstatebackup` 才删备份集。两者都不触碰远程副本，这给取证留了活口：

- 本机侧：catalog 目录的 mtime/ctime、`Microsoft-Windows-Backup` 通道里的备份创建/完成/删除事件、`Get-WBSummary` 的失败原因；
- 域内/远程侧：SMB 共享的 `Access` 审计（5140/5145）、NAS 快照、云备份的审计日志；
- 组策略下发的备份配置（`wbadmin` 计划任务）在 `Task Scheduler` 的 `Microsoft\Windows\Backup` 路径下有任务定义残留，即便任务被删，任务缓存与 4698/4699 事件仍在。

一个常被忽略的事实：**删除 catalog 本身会留下事件**。Windows Backup 服务在删除前后会写通道事件，而 `wbadmin.exe` 的执行会被 Prefetch、Amcache、SRUM 三源分别记录。三源齐全而事件通道空白，恰恰证明通道被清过。

### 事件日志清除的四种形态与各自的残留

「日志没了」有四种做法，残留差别很大：

| 形态 | 命令 | 落盘效果 | 必然残留 |
| --- | --- | --- | --- |
| 清空通道 | `wevtutil cl Security` / `Clear-EventLog` | 保留文件，重写头与空 chunk | 1102（Security）、104（System）；1102 应是新日志第 1 条 |
| 删除文件 | 停 EventLog 服务后删 `.evtx` | 文件消失，服务重启后重建 | 6005/6006、USN 删除记录、服务停止的 7036 |
| 禁用通道 | `wevtutil sl Security /e:false` | 文件保留，不再写入 | 注册表 `Services\EventLog\Security\Enabled=0`、4719 审计策略变更 |
| 缩小上限 | `wevtutil sl System /ms:1024` | 旧记录被环形覆盖 | 文件大小突变、`MaxSize` 注册表值、最早记录时间跳变 |

清空通道是最常见也最容易露馅的：Windows 在清空**之后**才写入 1102，所以这条记录的 `EventRecordID` 必然是重置后的低值（通常是 1）。如果题目里的 1102 是第 37 条，且第 1–36 条的时间戳晚于 1102，那这批记录就是注入的。同理，System 的 104 也应是清除后新文件的首条。

禁用通道比清空更隐蔽，但它不改文件，只是不再追加：文件 mtime 停在禁用时刻，之后系统照常运行却没有任何新记录，这种「文件静止」本身就是判据。注册表里的 `Enabled` 值与文件 mtime 可以互相印证。

### 删除顺序反推：偏序、锚点与吞吐判据

反推的核心不是「谁先谁后」的猜测，而是建立**偏序关系**：某些动作必然在被删对象之后留下痕迹。

- 强约束一：清空日志产生的新记录，其 `EventRecordID` 从 1 开始。任何 ID 更小但时间更晚的记录都违反因果；
- 强约束二：USN 的 `USN` 字段单调递增（同一 journal 实例内）。`fsutil usn deletejournal` 会换 journal ID 并从零开始，所以「序号回退」等于「journal 被重建」；
- 强约束三：`$MFT` 记录被复用时，新文件的 `$STANDARD_INFORMATION` 创建时间必然晚于旧记录的删除时间，而 `$FILE_NAME` 的时间由父目录索引更新，两者会给出不同的下界；
- 吞吐判据：单机在一秒内完成数百次 rename 不现实（受目录锁与磁盘限制），若 USN 显示某秒内 800 次 `RENAME_NEW_NAME`，要么是并发多进程，要么时间戳被改。

把这些约束画成有向图，正常情况应得到一个拓扑序；一旦成环，就说明至少一条证据是伪造的。典型环：System.evtx 里的 104 显示 10:00 清空，但 USN 显示 `System.evtx` 在 10:05 被删除，而 104 记录又存在于该文件中——文件在 10:05 之后才被删，10:00 的清空记录却还在，只能解释为「文件被替换成了清除前的旧副本」。

### 缺口建模：把「同时消失」变成可判定的命题

「备份、影卷、日志同时没了」不是结论，而是待解释的现象。把每个证据源拆成三个问题：本该有吗（配置基线）、有删除痕迹吗（主动删除）、时间线自洽吗（伪造）。

| 证据源 | 正常基线 | 主动删除的痕迹 | 伪造的痕迹 |
| --- | --- | --- | --- |
| VSS 影卷 | 系统保护开启则每日 1 个 | diff area 删除、8193/8224 | 影卷存在但创建时间晚于被保护数据 |
| 备份 catalog | 有计划任务则有 | catalog 目录 mtime、Backup 事件 | 目录存在但内容为空且 mtime 早于安装时间 |
| Security 日志 | 按策略滚动，含 4624/4688 | 1102、文件大小骤降 | 1102 非首条、ID 断号 |
| USN journal | 持续增长 | `deletejournal` 后 ID 归零 | 序号回退但 `$Max` 未变 |
| Prefetch | 常用程序都有 | 目录被清空、`.pf` 批量删除 | 有 Amcache 无 Prefetch（或反之） |

判定的表述要可反驳：「在 10:00–10:06 区间内，Security 通道存在 1102 且其后无任何 4624，而同机 USN 显示该时段有交互式登录，故判定日志被清空而非无人登录。」这比「日志被删了」有用得多。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `vssadmin delete shadows`（2008 起） | 需要管理员，删除全部影卷 | 仍有效；Win11 24H2/25H2 与 Server 2025 未移除 |
| `wmic shadowcopy delete` | 老一代绕过文件名检测的方式 | WMIC 在 Win11 24H2 起默认不安装，实际已退化为 CIM/PowerShell 调用 |
| `diskshadow` 脚本 | 可批量、可静默 | 仍在，是当前更常见的脚本化路径 |
| `wevtutil cl` / `Clear-EventLog` | 清空通道，必留 1102/104 | 仍有效；「清日志必留痕」这一约束没有变 |
| `fsutil usn deletejournal /d` | 删除 USN，重建后 ID 归零 | 仍有效；但 `$Max` 与 `$UsnJrnl` 文件大小会暴露曾被重置 |
| 云备份不可变存储（S3 Object Lock、Azure immutable blob） | 保留期内无法删除 | 已成主流，勒索链在云侧会失败，缺口反而出现在本地 |
| EDR 对 `vssadmin` 的阻断 | 直接命令行被拦 | 有效，攻击者转向 CIM、BYOVD 或先停 EDR 服务 |
| Volume Shadow Copy 服务默认启动类型 | 手动触发，非长期运行 | 未变；服务不在运行是正常态，不能据此判「被停」 |

## 攻击链与解题流程

### Step 1 固化镜像与卷级事实

**目的**：先拿到「卷有多大、用了多少、什么时候变的」这三个不依赖文件系统解析的事实。

**命令**：

```powershell
Get-Volume | Select-Object DriveLetter,FileSystemType,Size,SizeRemaining
vssadmin list shadows
vssadmin list shadowstorage
Get-WinEvent -ListLog Security,System,Application | Select-Object LogName,MaximumSizeInBytes,FileSize,IsEnabled,LastWriteTime
```

**失败分支**：`list shadows` 报 `0x80042302` 多半是 VSS 服务未运行而非影卷被删，先 `Get-Service VSS`；`list shadowstorage` 需要卷存在且可访问，离线镜像上要挂载后再查；`Get-WinEvent` 在离线 hive 上不可用，改用 `EvtxECmd` 或 `python-evtx` 直接读文件。

### Step 2 定位删除痕迹的时间锚

**目的**：把「删除动作」钉到具体秒，后续所有顺序推断都以此为锚。

**命令**：

```powershell
fsutil usn readjournal C: csv > usn.csv
Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} | Select TimeCreated,RecordId
Get-WinEvent -FilterHashtable @{LogName='System';Id=104,7036,7045} | Select TimeCreated,RecordId,Message
Get-ChildItem 'C:\System Volume Information' -Force | Select Name,Length,CreationTime,LastWriteTime
```

**失败分支**：`readjournal` 需要管理员且 journal 未被删除；若返回 `ERROR_JOURNAL_DELETE_IN_PROGRESS` 说明删除未完成，这本身就是证据。若 USN 已被删除，改从 `$MFT` 的 `$STANDARD_INFORMATION` 与 `$LogFile` 的 redo 记录取时间下界。

### Step 3 校验日志文件的自洽性

**目的**：区分「日志被清空」与「日志被替换成旧副本/注入记录」。

**命令**：

```bash
python3 -c "
import Evtx.Evtx as evtx
with evtx.Evtx('Security.evtx') as log:
    rs=[r for r in log.records()]
    print('records',len(rs))
    for r in rs[:5]+rs[-5:]:
        print(r.record_num(), r.timestamp().isoformat())
"
evtx_dump.py Security.evtx | head -c 2000
```

**失败分支**：解析器报 chunk CRC 失配，先判断是「文件被截断」还是「记录被改」——截断通常伴随最后 chunk 的 `free_space_offset` 越界，改记录则是 CRC 与内容不符。若工具因版本问题读不了新格式，换 `EvtxECmd` 交叉验证，不要只信一个解析器。

### Step 4 建立跨源时间线并求偏序

**目的**：把 USN、EVTX、MFT、文件系统时间放进同一条轴，找出违反因果的边。

**命令**：

```bash
log2timeline.py --storage-file case.plaso /mnt/image
psort.py -o l2tcsv -w timeline.csv case.plaso "date >= '2026-01-01'"
python3 order_check.py timeline.csv   # 自建只读检查：ID 单调、时间倒挂、吞吐异常
```

**失败分支**：时区不统一会让整条时间线偏移 8 小时，先用 4624 的登录时间与文件访问时间对锚；若镜像来自不同机器，不要跨机比较绝对时间，改用「相对开机时刻」的偏移量。

### Step 5 形成删除顺序结论

**目的**：输出一个可辩护的动作序列，并标明每个结论的证据强度。

**命令**：

```bash
python3 - <<'PY'
# 只读：把关键锚点排序，打印候选顺序与冲突
anchors = [("1102", "2026-01-02T10:00:03"), ("diffarea_del", "2026-01-02T10:00:41"),
           ("catalog_del", "2026-01-02T10:01:12"), ("first_rename", "2026-01-02T10:02:00")]
for name, ts in sorted(anchors, key=lambda x: x[1]):
    print(f"{ts}  {name}")
PY
```

**失败分支**：若两个锚点落在同一秒，不要用先后关系下结论，改用「同一秒内的操作数是否超过设备吞吐」；若关键锚点缺失，明确写出「该步无法定时，仅有上界/下界」，不要用推测填补。

## 常见变体与绕过

1. **只删 catalog 不删数据**：`wbadmin delete catalog` 后备份集仍在磁盘上，`wbadmin get versions` 却能列出。反转点在于 catalog 目录为空但卷上有大块 `WindowsImageBackup`。
2. **resize 挤掉旧影卷**：把 `maxsize` 调小，VSS 自动删最旧影卷，日志里没有任何「delete」字样，只有 8193 或空间告警。
3. **停服务再删 evtx**：停 EventLog 服务后删文件，重启后文件重建为空。破绽是 6005/6006 与 USN 删除记录，且新文件首条记录不是 1102。
4. **禁用通道代替清空**：`/e:false` 不改文件，mtime 静止。破绽是注册表 `Enabled=0` 与「之后系统仍在运行」的矛盾。
5. **缩小日志上限**：`/ms:1024` 让旧记录环形覆盖，看起来像正常滚动。破绽是 `MaximumSizeInBytes` 被改与最早记录时间跳变。
6. **USN 重建**：`deletejournal` 后 journal ID 变化、序号归零，但 `$UsnJrnl` 文件大小与 `$Max` 仍是旧值。
7. **时间戳整体平移**：把所有文件时间改到同一时刻，掩盖加密顺序。破绽是 `$FILE_NAME` 与 `$STANDARD_INFORMATION` 的差值、以及 USN 序号与时间的单调性冲突。
8. **只清 Security 不清 System**：1102 有、104 无，说明攻击者只关心审计日志；反过来 104 有 1102 无，说明清的是 System。
9. **用合法运维工具删除**：`diskshadow`、备份软件自带清理、组策略刷新，命令行看起来「合规」。此时只能靠时间线与变更单对账。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `vssadmin` | 列/删影卷、查存储 | `list shadows`、`delete shadows /all /quiet` |
| `diskshadow` | 脚本化影卷操作 | `delete shadows all`，独立指纹 |
| `wbadmin` | 备份 catalog/备份集 | `get versions`、`delete catalog -quiet` |
| `wevtutil` | 清空/禁用/改上限 | `cl`、`sl /e:false`、`sl /ms:` |
| `fsutil usn` | 读/删/查 USN | `readjournal`、`queryjournal`、`deletejournal` |
| `EvtxECmd` | 批量导出 EVTX | 输出 CSV 便于排序 |
| `python-evtx` | 脚本化读 EVTX | 逐记录取 `record_num`/`timestamp` |
| `log2timeline`/`psort` | 跨源时间线 | 统一时区后再排序 |
| `MFTECmd` | 解析 `$MFT`/`$J` | 输出 SI/FN 双时间 |
| `Velociraptor` | 在线采集与狩猎 | 只读 artifacts |
| `Get-WinEvent` | 快速过滤 | `FilterHashtable` 比 XPath 快 |
| `fsstat`/`fls` (TSK) | 文件系统层核对 | 确认删除而非覆盖 |

只读排查脚本（对挂载后的卷或镜像根目录执行，不写任何文件）：

```python
#!/usr/bin/env python3
# 只读：检查勒索链四类残留是否存在，并打印时间锚
import os, sys, datetime

ROOTS = {
    "vss_store":  r"System Volume Information",
    "backup_cat": r"Windows\System32\config\WindowsServerBackup",
    "evtx":       r"Windows\System32\winevt\Logs",
    "prefetch":   r"Windows\Prefetch",
}

def ts(p):
    try:
        s = os.stat(p)
        return datetime.datetime.utcfromtimestamp(s.st_mtime).isoformat()
    except OSError:
        return "-"

def scan(base):
    for tag, rel in ROOTS.items():
        p = os.path.join(base, rel)
        if not os.path.isdir(p):
            print(f"[缺失] {tag:11s} {rel}")
            continue
        items = list(os.scandir(p))
        size = sum(e.stat().st_size for e in items if e.is_file())
        print(f"[存在] {tag:11s} 条目={len(items):4d} 字节={size:12d} mtime={ts(p)}")
        if tag == "evtx":
            for e in items:
                if e.name.lower() in ("security.evtx", "system.evtx"):
                    print(f"         {e.name:14s} size={e.stat().st_size:10d} mtime={ts(e.path)}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python3 vss_gap_probe.py <挂载根目录>")
    scan(sys.argv[1])          # 全程只读
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把「影卷为空」等同于「被删」 | 系统保护本来就没开 | 查 `SystemRestore` 策略与卷的 `ProtectionStatus` |
| 把 8193 当成删除证据 | 8193 是通用意外错误 | 结合 diff area 是否消失与时间点 |
| 认为清空日志会删掉 1102 | 1102 恰恰是清空后写入的 | 看 1102 的 `EventRecordID` 是否为 1 |
| 用文件 mtime 判断禁用通道 | 禁用后 mtime 静止是正常表现 | 查注册表 `Enabled` 与后续系统运行事件 |
| 忽略 journal ID | 序号回退被当成时间线伪造 | `fsutil usn queryjournal` 看 Journal ID |
| 跨机比较绝对时间 | 时钟漂移导致顺序错乱 | 改用相对开机时刻的偏移 |
| 只解析一个 EVTX 工具 | 工具 bug 被当成文件损坏 | 两个解析器交叉，比对记录数 |
| 把 `$Recycle.Bin` 时间当删除时间 | 回收站目录时间只反映条目变化 | 结合 USN 删除记录与 `$I` 文件 |

## 进阶方向

1. **差异区块级恢复**：影卷删除后 diff area 的块可能仍可读，用 `ntfsundelete` 与原始扫描能否拼回删除前的卷状态（未验证：取决于删除后写入量）。
2. **VSS 与 ReFS 的差异**：ReFS 上块克隆与完整性流会改变「删除」的语义，传统判据是否仍成立（未验证）。
3. **日志清空的物理残留**：clear 之后旧 chunk 是否仍留在文件尾部未清零区域，能否用 `strings`/carving 捞回片段。
4. **备份服务器侧证据**：`wbadmin` 之外的 Veeam/Commvault 审计库，如何用同一套偏序方法反推。
5. **时间戳批量平移的检测**：用 USN 序号与时间的回归残差找出被整体改写的区间。
6. **自动化出题**：用脚本生成「删除顺序不同、残留相同」的镜像，训练单点判据而非模式匹配。

## 参考来源

- [MITRE ATT&CK T1490: Inhibit System Recovery](https://attack.mitre.org/techniques/T1490) （访问于 2026-12-14）
- [MITRE ATT&CK T1070.001: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/) （访问于 2026-12-14）
- [Microsoft Learn: vssadmin delete shadows](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows) （访问于 2026-12-14）
- [Microsoft Learn: wbadmin delete catalog](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-delete-catalog) （访问于 2026-12-14）
- [Microsoft Learn: wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) （访问于 2026-12-14）
- [Fortinet: Stomping Shadow Copies - A Second Look Into Deletion Methods](https://www.fortinet.com/blog/threat-research/stomping-shadow-copies-a-second-look-into-deletion-methods) （访问于 2026-12-14）
- [VMware Security Blog: Illuminating Volume Shadow Deletion](https://blogs.vmware.com/security/2022/09/threat-report-illuminating-volume-shadow-deletion.html) （访问于 2026-12-14）
- [Elastic Security: Volume Shadow Copy Deleted or Resized via VssAdmin](https://www.elastic.co/guide/en/security/current/volume-shadow-copy-deleted-or-resized-via-vssadmin.html) （访问于 2026-12-14）
- [Azure Sentinel: ShadowCopyDeletion 分析规则](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Defender%20XDR/Analytic%20Rules/Ransomware/ShadowCopyDeletion.yaml) （访问于 2026-12-14）
