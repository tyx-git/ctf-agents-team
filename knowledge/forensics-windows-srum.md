---
title: "CTF Forensics - Windows SRUM（ESE 数据库）使用痕迹"
categories: ["forensics"]
topics:
  - "SRUDB.dat 文件布局与 SRUM\\Extensions 注册表映射"
  - "ESE 页头/页标签/记录结构中的可用偏移"
  - "SruDbIdMapTable 与 AppId/SID 反查"
  - "网络用量、应用资源、Timeline 三表字段语义"
  - "OLE Date/FILETIME 时间戳与清理后的页级恢复"
signals:
  - "镜像中出现 C:\\Windows\\System32\\sru\\SRUDB.dat 或 SRU.log"
  - "文件首 4 字节为 EF CD AB 89（ESE magic 0x89ABCDEF）"
  - "出现 SruDbIdMapTable / SruDbCheckpointTable 等表名"
  - "出现 {973F5D5C-1D90-4944-BE8E-24B94231A174} 等 GUID 形式的表名"
  - "注册表 HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SRUM\\Extensions 下有 GUID 子键"
  - "需要确认某程序在某个整点小时内是否联网及收发字节数"
load_when: "镜像内出现 SRUDB.dat 或 ESE 库、需要还原程序联网/资源占用时间线时加载本文"
---

# CTF Forensics - Windows SRUM（ESE 数据库）使用痕迹

> **适用版本**：Windows 8/8.1/10/11 与 Server 2012–2025（SRUM 自 Win8 引入，Win7 无 SRUDB.dat）；ESE 页大小随版本为 4 KB 或 32 KB
> **最后更新**：2026-12-13
> **覆盖**：文件与注册表布局、ESE 页/记录结构、IdMapTable 反查、网络/资源/Timeline 三表字段、时间戳与保留期、被清空后的页级恢复
> **参考**：libyal libesedb、Microsoft esentutl、Eric Zimmerman SrumECmd、woanware srum-dump、Fox-IT dissect.esedb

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

- 看到 `SRUDB.dat` 首 4 字节 `EF CD AB 89` → 这是 ESE/JET Blue 数据库，不是 SQLite；`sqlite3`、`file`、`mimetype` 都会无输出或误判，必须换 ESE 解析器。
- 看到每页开头 4 字节校验和、紧接着 8 字节时间值、再 4 字节页号 → 标准 ESE 页结构，可据页号低 3 位判断根页/叶子页，进而知道该页存的是索引节点还是记录。
- 看到 `sru` 目录里只有 `SRUDB.dat` 而没有 `SRU.log` → 数据库非干净关闭或日志被删；未提交事务丢失，但页里的"未提交数据"仍在，只是不能靠重放恢复。
- 看到 `SruDbIdMapTable` 的 `IdBlob` 是 `\Device\HarddiskVolume2\Windows\System32\svchost.exe` → 这是应用路径型 AppId，盘符需从 `\Device\HarddiskVolumeN` 反查卷序列号或挂载点。
- 看到网络表 `TimeStamp` 是 8 字节双精度、数值量级 `4.3e4` → OLE Automation Date（1899-12-30 起算、单位天、UTC），按 Unix 时间或 FILETIME 解释都会得到 1970/1601 附近的荒谬值。
- 看到应用资源表 `TimeStamp` 数值量级 `1.3e5` → 也是 OLE Date，但对应 2255 年之后的换算结果说明你取错了列（可能是 `AutoIncId` 或 `L2ProfileId`）。
- 看到 `AutoIncId` 出现跳号而 `TimeStamp` 仍连续 → 有记录被删（或个别小时写入失败），`AutoIncId` 才是真实插入序，不能拿行号当顺序。
- 看到 `BytesSent`/`BytesRecvd` 均为 0 而 `ConnectedTime` 大于 0 → 只建立了连接没有传输，属于"联网了但没流量"，别写成数据外传。
- 看到 `SruDbCheckpointTable` 的分辨率与主库最大 `TimeStamp` 差很多 → 数据库被回滚或从快照恢复过，时间线尾部不可信。
- 看到 `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT` 这种带 `LT` 后缀的表 → 该 provider 的长周期表（能耗长时估算），与同 GUID 主表字段不同，不能同列合并。
- 看到 `SRUM\Extensions` 下 GUID 子键的 `DllPath` 指向 `networkexplorer.dll` → 该 GUID 就是网络用量 provider，可据此给数据库里未知 GUID 表定名。
- 看到 SRUM 目录里的文件 mtime 明显晚于库内最新记录的 `TimeStamp` → 库在更新但记录被策略抑制，或写入被限制（企业策略/低磁盘配额）。

**决策（看到 X → 下一步）**

- 只有 `SRUDB.dat`、没有原始磁盘 → 直接上 `SrumECmd`/`srum-dump` 出 CSV，先导 `SruDbIdMapTable` 再定表，不要手工猜列序。
- 有原始镜像 → 先用 `fls`/`icat` 把 `sru` 目录整目录取出，并对该目录所在簇区做雕刻，找旧版本库。
- 需要回答"某程序是否运行过" → 先看 Timeline 表 `{5C8CF1C7-...}` 的 `StartTime`/`EndTime`，再看应用表的 `FaceTime`，两者都没有才降级为"仅出现"。
- 需要回答"外传了多少数据" → 用网络表按 `(AppId, TimeStamp)` 求和 `BytesSent`，并按小时排序；同一小时多条记录来自不同接口，必须合并。
- 需要把 `InterfaceLuid` 对应到网卡 → `Get-NetAdapter -IncludeHidden` 取 `InterfaceLuid`，离线时用 `NetworkProfile/Operational` 日志或 `Tcpip\Parameters\Interfaces` 下的 IP 与 DNS 反推。
- 表结构不认识（新版本 Windows）→ 用 `esedbexport -m tables` 列表名、`esedbexport -t` 导列名，按列名匹配语义，绝不硬编码 GUID。
- 时间对不上（整小时偏移或差 8 小时）→ 先确认工具是否把 OLE Date 当 UTC、再决定是否本地化，SRUM 存的是 UTC 且被截断到小时开头。
- 库有 `SRU.log` 且工具报"数据库需要恢复" → 复制整目录到工作区后跑 `esentutl /r`，绝不在原件上重放。

**补测顺序（命中即止）**

1. `xxd -l 16 SRUDB.dat` 确认 `EF CD AB 89`；不符就转去找 `SRU.log`、VSS 快照或 `$MFT` 中的旧簇。
2. `esedbexport -m tables SRUDB.dat` 拿到全部表名，确认有哪些 GUID 表与 `LT` 表。
3. 导出 `SruDbIdMapTable`，统计 `IdType` 取值分布，把 3（路径）与 0（SID）先拉出来建映射字典。
4. 按目标时间窗导出网络表与应用表，排序后看 `AutoIncId` 是否连续。
5. 用 `esedbinfo` 打印页大小与页数，判断是否存在明显未使用空间（可能藏旧页）。
6. 与 `Security-4688`、`Sysmon-1`、`5156/5157`、`NetworkProfile` 四路日志对时。

## 核心知识点

### 文件与注册表布局

- 默认路径 `C:\Windows\System32\sru\`，核心是 `SRUDB.dat`（主库）、`SRU.log`（事务日志，单个约 5 MB）、以及部分版本存在的 `SRUDB.jfm`（flush map）。
- 目录 ACL 默认只有 SYSTEM/Administrators 可读，`copy` 常因共享锁失败；活取证用 `esentutl /y SRUDB.dat /d copy.dat /o` 复制在用库。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions` 下每个 GUID 子键含 `DllPath`（provider DLL）与 `AppId` 字符串，用于把数据库中的 GUID 表映射到 provider。
- 该键只登记"当前安装"的 provider；provider 卸载后对应表仍留在库里 → 表名在注册表中查不到是正常现象，不要据此判断文件被伪造。
- SRUM 由计划任务 `\Microsoft\Windows\AppID\Sru` 每小时驱动；检查 `C:\Windows\System32\Tasks\Microsoft\Windows\AppID\Sru` 与 TaskScheduler 事件 106/140/141 可发现"任务被禁用/删除"这类反取证动作。
- 默认开启，企业可用策略关闭；关闭后旧记录仍在库中，只是不再增长，`AutoIncId` 停在被关闭前的最后一个值。
- 库大小常见 30–80 MB，活跃机器可达数百 MB；同一目录在 VSS 中可能有多个历史版本，清理场景优先取快照。
- `SRUDB.dat` 与 `SRU.log` 的 mtime、`DbtimeDirtied` 最大值三者可以互相校验"最后一次写入时刻"。

### ESE 页与记录结构

- 页大小不是固定 4096：`esedbinfo` 会打印 `Database page size`，Win10/11 上常见 32768；脚本里写死 4096 是最常见的错解来源。
- 4 KB 页的页头 40 字节：`Checksum`@0x00(4)、`DbtimeDirtied`@0x04(8)、`Pgno`@0x0C(4)、`ObjidFDP`@0x10(4)、`AvailableDataSize`@0x14(2)、`AvailableUncommittedDataSize`@0x16(2)、`FirstAvailableDataOffset`@0x18(2)、`AvailablePageTag`@0x1A(2)、页标志@0x1C(4)、扩展校验和@0x20(8)。
- `Pgno` 低 3 位是页类型标志：0x1 根页、0x2 叶子页、0x4 叶父页；真实页号 = `pgno & 0xFFFFFFF8`。
- 8/16/32 KB 页的页头是 80 字节、校验和改为 ECC 形式，字段长度与偏移都与 4 KB 版不同；跨页大小套用同一套偏移必然错位。
- 页标签（page tag）32 位：低 3 位 flags（0x1 fNDVersion、0x2 fNDDeleted、0x4 fNDCompressed），bit3–15 为记录长度（13 位），bit16–31 为数据偏移；靠标签表可在不解压的情况下枚举一页内全部记录，包括被标记删除的。
- 记录头前 4 字节编码"最后一个定长列号/最后一个变长列号"与 `fHasExtendedInfo` 标志，其后才是定长列区与变长列偏移数组；因此不能"从记录开头按列序读"，务必交给库解析。
- 大字段（long value）通过 LID 指向 LV 树，可跨页；`SruDbIdMapTable.IdBlob` 通常较短，内联在记录里。
- 页头 `DbtimeDirtied` 是 ESE 内部逻辑时间而非墙钟时间，但同库内单调，可用于判断两条记录谁先落页。
- 重建或修复会重写页：`esentutl /p` 属于破坏性操作，只能在副本上做，原件先做哈希留存。

```python
# 仅适用 4 KB 页（Win7/2008R2 及部分旧库）：页头 40 字节；32 KB 页请直接用 libesedb
import struct
PS = 4096
db = open("SRUDB.dat", "rb").read()
for i in range(len(db) // PS):
    p = db[i * PS:(i + 1) * PS]
    dbtime = struct.unpack_from("<Q", p, 0x04)[0]
    pgno = struct.unpack_from("<I", p, 0x0C)[0]
    uncommitted = struct.unpack_from("<H", p, 0x16)[0]
    ntags = struct.unpack_from("<H", p, 0x1A)[0]
    kind = "ROOT" if pgno & 0x1 else ("LEAF" if pgno & 0x2 else "INT")
    print(f"pg={i} real={pgno & 0xFFFFFFF8} {kind} dbtime={dbtime} tags={ntags} uncommitted={uncommitted}")
```

### 表清单与 SruDbIdMapTable 反查

- `SruDbIdMapTable` 三列：`IdIndex`（4 字节整数，主键）、`IdType`（4 字节）、`IdBlob`（变长二进制，UTF-16LE 字符串）。
- `IdType=3` 是应用标识：可能是 PE 全路径 `\Device\HarddiskVolumeN\...\x.exe`，也可能是打包应用标识 `Microsoft.WindowsCalculator_8wekyb3d8bbwe!App`。
- `IdType=0` 是用户 SID 字符串；`IdBlob` 全为 `S-1-5-...` 时基本可断言。
- 其余 `IdType` 取值随版本变化，判定方法是看该类型下 `IdBlob` 的形态：全 `\Device\` 是路径、全 `S-1-5-` 是 SID、纯数字串是配置/接口标识，再结合表内引用推断。
- `IdIndex` 单调递增且不复用；较小 ID 通常对应机器早期就出现的应用，重装后新 ID 必然更大，可作为粗粒度相对时序。
- 大坑：`IdMapTable` 会保留"已卸载程序"的条目，而对应用量记录早被覆盖 → 这类 ID 只能证明"曾出现过"，不能给出时间。
- 表名本身是 GUID 字符串存储在库内，`esedbexport -m tables` 直接可读，不必猜。
- 交叉校验：同一 `AppId` 应同时出现在网络表、应用表、Timeline 表中；只在某一张表出现说明该 provider 曾单独启用/禁用。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 网络收发量 | 表 `{973F5D5C-1D90-4944-BE8E-24B94231A174}`，列含 `BytesSent`/`BytesRecvd` | 按 `(AppId, TimeStamp)` 聚合，按小时排序 |
| 接口连接状态 | 表 `{DD6636C4-8929-4683-974E-22C046A43763}`，列含 `ConnectedTime`/`ConnectStartTime` | 与 `NetworkProfile/Operational` 对齐 LUID |
| 应用资源占用 | 表 `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}`，列含 `CycleTime`/`FaceTime`/`ForegroundBytesRead` | 判断是否前台活跃 |
| 应用运行窗口 | 表 `{5C8CF1C7-7257-4F13-B223-970EF5939312}`，列含 `StartTime`/`EndTime` | 直接产出程序起止时间线 |
| 能耗估算 | `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}` 及 `...}LT` | 只用于交叉"长时间运行" |
| 未知 GUID 表 | 列名与注册表 `Extensions` 的 `DllPath` 对不上 | 按列名语义归类，写入报告时注明未知 |

### 网络用量表字段与 LUID 映射

- 列：`AutoIncId`、`TimeStamp`、`AppId`、`UserId`、`InterfaceLuid`、`L2ProfileId`、`L2ProfileFlags`、`BytesSent`、`BytesRecvd`。
- `TimeStamp` 为 OLE Automation Date：`datetime(1899,12,30) + timedelta(days=v)`，双精度、单位天、UTC、被截断到小时。
- `BytesSent`/`BytesRecvd` 是"该小时内该应用在该接口上的增量"，不是累计值；跨小时必须自己累加。
- 同一应用同一小时若走过 Wi-Fi 与以太网，会出现两条记录，接口不同而 `AppId`/`TimeStamp` 相同，求和时按 `(AppId, TimeStamp)` 聚合。
- `InterfaceLuid` 是 64 位 NET_LUID：`IfType = luid & 0xFFFF`、`NetLuidIndex = (luid >> 24) & 0xFFFFFF`；常见 `IfType` 6=以太网、71=802.11、131=隧道、243=WWAN。
- 在线映射：`Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,InterfaceLuid`；离线映射：`Tcpip\Parameters\Interfaces\{GUID}` 与 `NetworkProfile/Operational` 事件里的 LUID 字段。
- `L2ProfileId`/`L2ProfileFlags` 指向网络配置文件（公用/专用），不同版本语义有变，只能作辅助而非结论。
- 判据：`BytesSent` 远大于 `BytesRecvd` 且应用不是更新器/备份工具 → 上传特征；先排除 `svchost`、`TiWorker`、`wuauclt` 这类系统进程再下结论。
- 与 5156/5157 的关系是"聚合 vs 逐连接"：不要试图逐条对应，只能在小时级别比较方向与量级。

### 应用资源表与 Application Timeline

- 应用资源表列：`AutoIncId`、`TimeStamp`、`AppId`、`UserId`、`ForegroundCycleTime`/`BackgroundCycleTime`、`FaceTime`、`ForegroundBytesRead`/`ForegroundBytesWritten`、`ForegroundNumReadOperations`/`ForegroundNumWriteOperations`、`ForegroundNumberOfFlushes` 及对应的 Background 系列。
- `CycleTime` 是 CPU 周期数（来自线程周期计数），不是毫秒；换算需要主频，通常只作相对大小比较。
- `FaceTime` 是前台累计时间，单位在不同 provider 版本/工具输出间存在 100 ns 与毫秒两种说法，最稳的做法是用一条已知运行时长反推单位再批量换算。
- `ForegroundBytesRead` 高通常是加载大文件/映射大量 DLL，不代表网络流量：网络字节只在网络表里。
- Timeline 表 `{5C8CF1C7-7257-4F13-B223-970EF5939312}` 给出 `AppId`、`UserId`、`StartTime`、`EndTime`（FILETIME，100 ns since 1601），新版本另有 `DurationMS`。
- Timeline 记录的是"应用切换"级的运行窗口，不是进程创建事件；同一应用一天内多次启动会有多段窗口，需要按间隔合并。
- UWP/打包应用的 `AppId` 是"包族名!应用名"，与磁盘上的 exe 路径不同名，需要 `AppxManifest` 或 `Get-AppxPackage` 才能还原真实可执行文件。
- 程序被卸载后 Timeline 记录仍可能保留（记录按小时写入且不回删），这是"已删除程序确实运行过"的有力证据。
- 应用表与 Timeline 互相印证：Timeline 有窗口但应用表 `CycleTime` 为 0 → 启动了但几乎没干活（可能秒退）。

```python
import csv, collections, datetime as dt

def ole(v):  # SRUM 网络/资源表：OLE Automation Date，单位天，UTC
    return dt.datetime(1899, 12, 30) + dt.timedelta(days=float(v))

sent = collections.Counter()
for r in csv.DictReader(open("SRUM_NETWORK.csv", encoding="utf-8-sig")):
    if not r.get("TimeStamp"):
        continue
    hour = ole(r["TimeStamp"]).strftime("%Y-%m-%d %H:00")
    sent[(hour, r.get("AppId"))] += int(r.get("BytesSent") or 0)
for (hour, app), b in sent.most_common(15):
    print(f"{hour}  {b:>12,}  {app}")
```

### 时间戳语义、保留期与清理后的恢复

- 同一库里混着三种时间：OLE Date（网络/应用表）、FILETIME（Timeline 表）、ESE 内部 Dbtime（页头），不要互相当成同一种。
- 保留期没有硬性天数：官方口径是"按需收集、滚动覆盖"，桌面机实测常见 30–60 天，活跃度越高越短；应先用库内最早 `TimeStamp` 反推实际窗口。
- 库被重建的判据：`AutoIncId` 从 1 重新开始、`IdMapTable` 里查不到任何旧应用、`SruDbCheckpointTable` 只剩一条新记录。
- 恢复路线一：从 VSS 取旧库，`vssadmin list shadows` 找到快照后 `mklink /d` 挂载，直接复制整目录。
- 恢复路线二：`SRU.log` 重放（`esentutl /r`），可回到最后一次检查点之前的已提交状态；先把整个 `sru` 目录复制出来，重放会改写文件。
- 恢复路线三：按页大小对齐扫描磁盘未分配簇，用 `DbtimeDirtied` 落在合理区间且单调、页号连续做过滤，假阳性可压到很低。
- 恢复路线四：`$MFT` 中 `SRUDB.dat` 的 `$DATA` runlist 若曾扩展，旧簇里是更早版本的库，用 `icat` 按簇 dump。
- 恢复路线五：`pagefile.sys`/`hiberfil.sys` 里可能残留 ESE 页，用 `bulk_extractor` 或 `strings -el` 搜 `SruDbIdMapTable`、`\Device\HarddiskVolume`。
- 反取证判据：只删 `SRU.log` 会让库停在"脏关闭"状态；只删 `SRUDB.dat` 会留下日志与 VSS 副本，两种都会暴露动作。
- 若 `sru` 目录被整体删除，`$UsnJrnl:$J` 里仍会有该目录的 `FILE_DELETE` 记录与最后路径，可与雕刻结果对齐。

## 攻击链与解题流程

### Step 1 提取 SRU 目录

**目的**：把 `SRUDB.dat`、`SRU.log` 及其它同目录文件完整取到工作区，保留原始哈希。

**命令**：

```bash
fls -r -o 2048 image.dd | grep -i -E "sru|SRUDB"        # 定位分区内的 sru 目录
icat -f ntfs -o 2048 image.dd 12345-128-1 > SRUDB.dat     # 按 MFT 记录取 $DATA（用 istat 确认 inode）
sha256sum SRUDB.dat SRU.log > hashes.txt
```

**失败分支**：目录已被清空时不要停在"无证据"——用 `$MFT` 找 `sru` 目录记录与已删除的 `SRUDB.dat` 子记录，配合 `$UsnJrnl` 的 `FILE_DELETE` 记录定位最后所在簇，再对该簇区做按页扫描。

### Step 2 确认页大小与表清单

**目的**：确定 ESE 页大小，列出全部表名，避免用错偏移或漏掉 GUID 表。

**命令**：

```bash
esedbinfo SRUDB.dat
esedbexport -m tables SRUDB.dat > tables.txt
grep -E '^\s*\{' tables.txt
```

**失败分支**：`esedbinfo` 报 checksum 错误说明库为脏关闭或被截断——复制后先 `esentutl /p` 修复副本；若修复后仍失败，退化为按页扫 `SruDbIdMapTable` 字样的原始字节，用页标签手工枚举记录。

### Step 3 反查 IdIndex 到应用与用户

**目的**：把 `AppId`/`UserId` 数字还原成可读的应用路径与 SID，否则后续所有表都无法解释。

**命令**：

```bash
esedbexport -t out SRUDB.dat
grep -a "SruDbIdMapTable" -A2 out/*.export
head -50 out/SruDbIdMapTable.export
```

**失败分支**：`IdBlob` 是 `\Device\HarddiskVolumeN\...` 且无法映射盘符时，从 `$MFT` 的 `$Volume` 记录取卷序列号，或用镜像分区表顺序（Volume1 通常是第一分区）建立映射，并在报告里写明"按分区序推断"。

### Step 4 生成小时级时间线

**目的**：把网络表、应用表、Timeline 表合并成 `(时间, 应用, 指标)` 三元组，供人工判读。

**命令**：

```bash
SrumECmd.exe -f SRUDB.dat --csv C:\out
SrumECmd.exe -d C:\sru --csv C:\out          # 目录模式，附带 SRU.log 一并处理
python agg.py C:\out\SRUM_NETWORK.csv
```

**失败分支**：CSV 里 `TimeStamp` 全为空说明导出时列名对不上（版本差异），改按 `IdIndex`/`AutoIncId` 定位列号，或用 `esedbexport` 的原始列序手工映射后再聚合。

### Step 5 交叉验证并定结论

**目的**：把 SRUM 的"用量"结论与其它痕迹对齐，避免把资源计数误读成执行证据。

**命令**：

```bash
wevtutil qe Security /q:"*[System[(EventID=4688)]]" /f:text /c:20
wevtutil qe Microsoft-Windows-NetworkProfile/Operational /f:text
EvtxECmd.exe -f Security.evtx --csv C:\out
```

**失败分支**：只有 SRUM、没有 4688/Sysmon/Prefetch 时，结论必须降级为"该时间段该应用有资源与网络计数"，并在报告里标注证据强度与可能的时间窗误差（±1 小时）。

## 常见变体与绕过

- **库重建**：攻击者删除 `sru` 目录让 SRUM 重新建库；判据是 `AutoIncId` 从 1 开始、`SruDbCheckpointTable` 仅一条新行，且目录创建时间晚于系统安装时间。
- **只删日志**：保留 `SRUDB.dat` 只删 `SRU.log`；判据是库内存在 `AvailableUncommittedDataSize > 0` 的页、`esentutl /r` 无法完成。
- **禁用计划任务**：`\Microsoft\Windows\AppID\Sru` 被禁用后记录停止；判据是库最新 `TimeStamp` 与文件 mtime 之间出现整段时间空白。
- **策略关闭 SRUM**：注册表 `SRUM\Extensions` 键被清空或 provider DLL 被改名；判据是库存在但所有 GUID 表都不再增长。
- **截断主库**：把 `SRUDB.dat` 截短到前若干 MB；判据是末页校验失败、页号不连续、`SruDbCheckpointTable` 缺失。
- **第三方清理工具**（CCleaner 类）：会重建库并写入合法的空头；判据是库结构完整但 `IdMapTable` 只有极少条目且 `TimeStamp` 全为最近一小时。
- **利用 VSS 回滚**：攻击者自己恢复旧副本覆盖；判据是库 mtime 早于 `SRU.log`、`DbtimeDirtied` 与文件 mtime 矛盾。
- **UWP 标识混淆**：`AppId` 是包族名而非 exe 路径，容易被误判成"未知应用"；判据是字符串含 `!App`/`_8wekyb3d8bbwe` 等包族特征。
- **单接口重定向**：流量经 VPN/隧道（`IfType=131`）时应用表仍记原应用，判据是同一小时同一应用出现多个 LUID 且其中一个 IfType 为隧道。
- **时区伪装**：整机时区被改不影响 SRUM 的 UTC 存储，但会影响工具输出；判据是同一条记录用两种工具解析得到固定整数小时差。

## 工具与脚本模板

**命令行与一次性工具**

- `esedbinfo SRUDB.dat`：打印页大小、页数、状态，决定后续偏移，必做第一步。
- `esedbexport -m tables SRUDB.dat`：只列表名，最快确认有无 GUID 表与 `LT` 表。
- `esedbexport -t out SRUDB.dat`：导出全部表为 `.export` 文件，配合 `grep -a` 快速定位。
- `SrumECmd.exe -f SRUDB.dat --csv C:\out`：单文件出三张表 CSV，Zimmerman 工具链默认按已知 GUID 定名。
- `SrumECmd.exe -d C:\sru --csv C:\out`：目录模式，自动带上 `SRU.log` 做恢复。
- `srum_dump.exe -i SRUDB.dat -o out.xlsx`：直接出 Excel，适合快速看网络用量排名（参数以发布页为准）。
- `esentutl /y SRUDB.dat /d copy.dat /o`：复制正在使用的库，活取证必用。
- `esentutl /r`：重放日志回到检查点；只能在副本上执行。
- `esentutl /p`：修复损坏库，破坏性操作，先哈希留证。
- `vssadmin list shadows` + `mklink /d`：从快照取历史版本库。
- `bulk_extractor -o out pagefile.sys`：从页交换文件捞 ESE 页残留。
- `Get-NetAdapter -IncludeHidden`：把 `InterfaceLuid` 映射到真实网卡。
- `wevtutil qe Microsoft-Windows-NetworkProfile/Operational /f:text`：离线/在线取网络配置变更，用于 LUID 反查。

**最小脚本（解析 IdMapTable + 网络表按小时聚合）**

```python
#!/usr/bin/env python3
# 依赖: pip install dissect.esedb
# 用法: python srum.py SRUDB.dat
import sys, datetime as dt
from dissect.esedb import EseDB

def ole(v):
    return (dt.datetime(1899, 12, 30) + dt.timedelta(days=float(v))).isoformat(" ")

db = EseDB(open(sys.argv[1], "rb"))
names = {}
for r in db.table("SruDbIdMapTable").records():
    blob = bytes(r.get("IdBlob") or b"").decode("utf-16-le", "replace").rstrip("\x00")
    names[int(r.get("IdIndex") or 0)] = (int(r.get("IdType") or 0), blob)

for t in db.tables():
    if not t.name.startswith("{"):
        continue
    for rec in t.records():
        ts = rec.get("TimeStamp")
        app = int(rec.get("AppId") or 0)
        print(ole(ts) if ts else "-", t.name[:38], names.get(app))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `sqlite3 SRUDB.dat` 报 "file is not a database" | 把 ESE 当 SQLite | 换 `esedbexport`/`dissect.esedb`；先看 `EF CD AB 89` |
| 所有时间都是 1970 或 1601 | 用错纪元（Unix/FILETIME） | 网络/应用表用 OLE Date，Timeline 用 FILETIME，先看数值量级 |
| 时间整体差 8 小时 | 把 UTC 当本地时间二次转换 | 先确认工具是否已本地化，只转换一次 |
| 解析出乱码路径 | `IdBlob` 未按 UTF-16LE 解码 | 显式 `decode("utf-16-le")` 并 `rstrip("\x00")` |
| 只解析出前几十条记录 | 值/字段被 big data 拆分未重组 | 按 big data 段链重组（`db` 段），或直接用库解析器 |
| `esedbexport` 报 checksum 错误 | 库脏关闭/被截断 | 副本上 `esentutl /p`；失败则按页扫描 |
| 表名为空或乱码 | 表名是 UTF-16 存储，按 ASCII 读了 | 用库的 table 列表接口，不要正则扫字节 |
| `InterfaceLuid` 对不上网卡 | LUID 是 64 位组合值，直接当整数比 | 同时比 `IfType` 与 `NetLuidIndex` 两段 |

- 验证：用 `esedbinfo` 打印的页大小与手工计算的 `文件大小 / 页大小 == 页数` 一致，才算页大小判断正确。
- 验证：`SruDbIdMapTable` 的 `IdIndex` 覆盖所有表里出现的 `AppId`/`UserId`，无悬空引用，才算映射完整。
- 验证：把聚合后的总 `BytesSent` 与该小时 `NetworkProfile` 事件或抓包对照，量级在同一数量级（非精确相等），才算聚合口径正确。
- 验证：时间线中最早记录落在库文件创建时间之后、最新记录早于当前取证时刻，才算时间戳语义没搞反。
- 验证：交叉检验中至少两路独立痕迹（如 Timeline 窗口 + 4688 进程创建）落在同一分钟级邻域，才能写"该程序在此时间运行"。

## 进阶方向

- 同一台机器的多个 SRUM 快照做差分：对比两版 `SruDbIdMapTable` 的 ID 集合，能定位"新增但无用量"的应用（安装后未运行）。
- 用 `DbtimeDirtied` 与页号连续性重建"写入顺序"，验证某条记录是否在库重建后被伪造插入。
- 把网络表的 `BytesSent` 与 PCAP 的 `tcp.len` 做小时级对齐实验，量化 SRUM 的漏计比例与接口切换损失。
- 研究 `SRUM\Extensions` 的 provider DLL 加载顺序，判断某个 GUID 表是否由第三方软件注入（少见但可验证）。
- 对 `pagefile.sys` 做定向 carving，统计 ESE 页在交换文件中的存活率，评估"只删库不删页文件"的恢复成功率。
- 在 Windows Server 上验证 SRUM 的默认保留窗口与 Prefetch 关闭后的互补关系，形成服务器场景的证据优先级表。
- 对比不同版本的 `TimeStamp` 截断行为（是否严格小时对齐、跨时区边界如何处理），用于攻击者伪造小时桶的检测。

## 参考来源

- libyal/libesedb：ESE 数据库文件格式文档与 `esedbinfo`/`esedbexport` 工具（https://github.com/libyal/libesedb）（访问于 2026-12-13）
- Eric Zimmerman，SrumECmd：SRUM 三表导出与 CSV 输出（https://github.com/EricZimmerman/Srum）（访问于 2026-12-13）
- Fox-IT dissect.esedb：ESE 库的 Python 解析库，支持表/记录级访问（https://github.com/fox-it/dissect.esedb）（访问于 2026-12-13）
- Microsoft Learn，esentutl 命令行参考：`/y` 复制在用库、`/r` 重放日志、`/p` 修复（https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/esentutl）（访问于 2026-12-13）
- libyal，Extensible Storage Engine (ESE) Database File Format 规范：页头、页标签、记录头字段定义（文档位于 libesedb 仓库 documentation 目录）（访问于 2026-12-13）
- woanware，srum-dump：SRUM 直出 Excel 的解析器（名称，发布页参数以实际版本为准）（访问于 2026-12-13）
- Microsoft Learn，System Resource Usage Monitor（SRUM）概述与数据收集策略说明（访问于 2026-12-13）
- SANS Digital Forensics and Incident Response Blog，SRUM 作为用户行为证据的系列分析（访问于 2026-12-13）
- Eric Zimmerman，KapeFiles：`sru` 目录的采集目标定义，可作为现场取证的路径清单（https://github.com/EricZimmerman/KapeFiles）（访问于 2026-12-13）
