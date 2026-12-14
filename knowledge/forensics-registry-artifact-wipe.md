---
title: "CTF Forensics - Amcache/Shimcache/SRUM 定向清理"
categories: ["forensics"]
topics:
  - "Amcache.hve 的 regf 结构、InventoryApplicationFile 与旧版 Root\\File 布局"
  - "Shimcache 在 SYSTEM hive 中的位置与跨版本条目差异"
  - "SRUDB.dat 的 ESE 页结构、删除粒度与页内残留"
  - "hive 脏标记、序号回退与 LOG1/LOG2 事务日志回放"
  - "三件套缺失后的补位路径与检测面"
signals:
  - "Amcache.hve 不存在但 .LOG1/.LOG2 还在"
  - "hive 基块主序号与次序号不相等（脏标记）"
  - "SYSTEM 里 AppCompatCache 值缺失或长度为 0"
  - "SRUDB.dat 为 0 字节或只剩 SRU.log"
  - "AppCompat 目录与 sru 目录的修改时间晚于系统正常运行期"
  - "同机有进程创建日志却三处工件同时空白"
  - "hive 最后写入时间早于其内部键的最后写入时间"
  - "SRUDB.dat 的 USN 出现 DATA_OVERWRITE 而无对应服务停止"
load_when: "发现 Amcache/Shimcache/SRUM 三件套存在缺失、被截断、hive 脏标记或数据被压实，需要判断是定向清理还是版本差异、并从未分配 cell、ESE 页空闲空间与事务日志中恢复记录时加载本文"
---

# CTF Forensics - Amcache/Shimcache/SRUM 定向清理

> 适用版本：Windows 7 SP1 至 Windows 11 24H2 / Server 2022；Amcache 与 SRUM 的路径、键名在 Win8 与 Win10 之间发生过变化
> 最后更新：2026-12-14
> 覆盖：三件套的落盘结构、删除/截断/压实三类清理的残留形态、hive 事务日志回放与缺口定界
> 参考：见文末「参考来源」；regf 与 ESE 的字段偏移以 libyal 文档与实际 hive 为准
> **边界**：`forensics-windows-amcache.md` 讲 Amcache 作为「程序存在证据」的常规读取与字段含义；`forensics-windows-shimcache.md` 讲 Shimcache 的版本差异与执行标志位。本文只讨论「让这三处工件消失或失真」这一动作的技术路径、残留与反推。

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

Amcache、Shimcache、SRUM 是"程序存在/执行过"的三类独立证据，分布在三个不同的存储引擎上（regf hive、regf hive、ESE 数据库）。定向清理的价值在于它们**互不覆盖**：删了 Amcache，Shimcache 往往还在；删了 SRUM，事件日志还在。反取证者要么三处一起动（痕迹大），要么只动最显眼的一处（缺口可被旁证填上）。判读时先分清"这处工件为什么空"，再谈"谁删的"。

| 观察到的现象 | 说明什么 | 下一步 |
| --- | --- | --- |
| `Amcache.hve` 不存在，`Amcache.hve.LOG1/.LOG2` 仍在 | 只删了主文件，日志没清；日志里可能残留未提交的键 | 用 yarp 对日志做恢复尝试 |
| hive 基块主序号 ≠ 次序号 | hive 处于脏状态（未正常卸载或有未回放事务） | 先回放 LOG1/LOG2，再解析 |
| `Amcache.hve` 存在但只有 base block（4 KiB） | 被截断，全部键丢失 | 看 `$MFT` 记录的原始大小与簇 run |
| `AppCompatCache\AppCompatCache` 值为空或键不存在 | Shimcache 被清或被策略关闭 | 查键的 LastWrite 与 SYSTEM hive 的写入痕迹 |
| Shimcache 条目数远少于同期的 Amcache 记录 | 两者覆盖窗口不同，或被定向裁剪 | 对比两边的路径集合，找被裁剪的那批 |
| `SRUDB.dat` 为 0 字节 / 只剩 `SRU.log` | 主库被删除或替换，日志与检查点可能残留 | 用 esentutl /p 修副本、从页空闲空间捞记录 |
| `sru` 目录的修改时间晚于最后一次正常关机 | 有人在该时刻动过 SRU 文件 | 用 `$UsnJrnl` 定界写入窗口 |
| 同机有 4688/Sysmon 进程创建记录，但三件套同时空白 | 多工件同时缺失，属高置信度的清理 | 进入缺口分析，明确"缺失区间" |
| Amcache 键的 LastWrite 早于 hive 文件时间 | 用工具有意重置或覆盖过 hive | 比对 regf 序号与文件时间的一致性 |
| SRUM 里只剩极少条目而系统长期运行 | 记录被压实（defrag）而非删除 | 检查数据库页数与 `esentutl /d` 的使用痕迹 |

判读顺序：先验 hive 完整性（序号、日志、长度），再解析内容，最后用 USN 与旁证定界。跳过完整性校验直接读，最容易把"脏 hive 丢了未提交事务"误判成"被删了记录"。

## 核心知识点

### Amcache.hve：regf 基块与两种键布局

- 路径 `C:\Windows\AppCompat\Programs\Amcache.hve`，同目录的 `.LOG1/.LOG2` 是 regf 事务日志；hive 被系统持续写入，因此经常处于"脏"状态，需要日志回放才能读到最新内容。
- regf 基块固定 4096 字节：0x00 签名 `regf`、0x04 主序号、0x08 次序号、0x0C 最后写入 FILETIME、0x24 根 cell 偏移、0x28 hive bins 数据总长。主序号与次序号不等即为脏标记——没有单独的"脏位"，判断全靠这两个数。
- 数据区按 4 KiB 对齐的 hbin 组织：0x00 签名 `hbin`、0x04 本 bin 相对偏移、0x08 长度；bin 内每个 cell 以 4 字节有符号长度开头，负值表示已用、正值表示空闲。**空闲 cell 的内容不会被清零**，这是恢复被删子键与值的核心依据。
- 现代布局（Win8 起）：`Root\InventoryApplicationFile\<8 位十六进制>`，每个子键对应一个文件，值包含 `LowerCaseLongPath`（完整路径）、`FileId`（SHA-1，带前导 4 位小写前缀）、`LinkDate`、`Size`、`Version` 等。子键名是路径的散列，不能直接反推路径。
- 旧版布局：`Root\File\<VolumeID>\<FileID>`，值名是数字编号——15 为完整路径（UTF-16）、17 为最后修改时间、100 为 SHA-1。两套布局的键路径与值语义完全不同，解析前必须先确认版本。
- 键的 LastWrite 是"这条记录何时被写入"，不等于程序执行时间；它反映的是系统扫描到该文件的时间，因此只能用于给出时间下限。
- 定向删除的常见做法是删 `InventoryApplicationFile` 下与目标程序对应的子键。删键只把 cell 标为空闲，键名与值数据仍留在同一个 bin 里，用 `yarp`/`libregf` 的空闲 cell 扫描或直接对 hive 做块级搜索常能捞出路径字符串。

### Shimcache：SYSTEM hive 里的 AppCompatCache

- 位置：`HKLM\SYSTEM\ControlSet00x\Control\Session Manager\AppCompatCache`，值名 `AppCompatCache`（REG_BINARY）。它随 SYSTEM hive 落盘，因此清理者必须动 SYSTEM hive——风险与成本远高于删 Amcache 文件。
- 条目容量上限约 1024 条，超出后旧条目被挤出。**条目被挤出与条目被删除在字节层面无法区分**，这是判读时的天然歧义，也是反取证者最喜欢的掩护。
- Win7 与 Win8/10 的条目布局不同：Win7 有 32 位与 64 位两套结构，Win8/10 统一为"2 字节路径长度 + UTF-16 路径 + 8 字节最后修改时间 + 4 字节数据长度 + 4 字节标志"。跨版本套用偏移必错。
- 标志位 0x02 被广泛解读为"已执行"，但这一解读在不同来源中只对部分版本成立；Win7 的字段语义更接近"插入/执行"混合。**任何执行结论都必须以解析器输出的列为准**，不要手算。
- Shimcache 只在关机/重启或特定刷新点写回 hive，因此"最近几分钟跑过"的程序可能压根不在里面——缺失不代表没跑。
- 键的 LastWrite 与值长度是两个独立的锚点：值被清空时长度归零但键 LastWrite 更新；整个键被删则两者都消失。

### SRUDB.dat：ESE 数据库的删除粒度

- 路径 `C:\Windows\System32\sru\SRUDB.dat`，同目录有 `SRU.log` 与检查点文件（视构建）。由 DPS（Diagnostic Policy Service）持有，运行中直接复制常失败，需停服务或从 VSS 快照取。
- 底层是 ESE（Extensible Storage Engine）数据库，页大小按版本为 8 KiB 或 32 KiB，表包括 `SruDbIdMapTable`（ID 到路径/应用的映射）、`AppResourceUsage`（应用 CPU 周期与字节数）、`NetworkUsage`、`EnergyUsage`。
- 记录的时间戳是小时级 `TimeStamp`，保留期约 30 天。它反映的是"该小时内该应用有资源消耗"，比 Amcache 的"见过"强，但弱于 BAM 的"最后执行秒级时间"。
- 删除记录在 ESE 层面只是把页内槽位标记为空闲（或改变 B 树页的键范围），数据仍留在页内，直到该页被重用或数据库被压实。**压实（defrag）才会真正清除残留**——这使 `esentutl /d` 从运维工具变成反取证工具。
- `esentutl /p` 只修复一致性（脏关闭后的日志回放），它不恢复被压实的数据；把 `/p` 当"万能恢复"是常见误解。
- 攻击面因此分为三档：删文件（残留最多）、删记录（页内残留，需压实）、压实（只剩日志与文件系统痕迹）。

### hive 脏标记、日志回放与序号回退

- regf 的主/次序号在每次写入事务后递增。正常卸载后两者相等；崩溃或强制断电后不等，此时最新内容在 `.LOG1/.LOG2` 里，直接读主文件会得到旧视图。
- 回放工具（yarp、Registry Explorer 的 "Recover deleted"）会按序应用日志，输出一个干净的 hive 副本。回放后应该核对：键数量、目标键的 LastWrite、以及日志里是否包含"被删键"的创建/写入记录。
- 用旧备份覆盖 hive 是一种隐蔽的清理：键内容回到旧状态，但序号会**倒退**。序号小于同机其它 hive 的序号、或与文件时间不匹配，就是回退痕迹。
- 删除 hive 后再让系统重建（例如删 Amcache 后重启），会得到一个小而新的 hive：序号从低值开始、键数量少、文件创建时间晚于系统安装时间。这个组合本身就是"被重建"的指纹。
- 文件系统层仍会留痕：hive 的写入会产生 `$UsnJrnl` 的 DATA_OVERWRITE/DATA_EXTEND，删除会产生 FILE_DELETE。即使 hive 内容被清，USN 仍能把动作定在某个时间窗内。
- 注册表写入的实时检测依赖 SACL 下的 4657 或 Sysmon 的注册表事件；但 Amcache/SRUM 的系统内部写入往往缺少进程归因（Image 为空或为系统进程），检测价值有限。真正稳的是文件层与 USN。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Windows 7 SP1 | Amcache 为旧版 `Root\File` 布局；Shimcache 有 32/64 位两套结构；无 SRUM | 旧镜像按旧偏移读，新版工具需显式指定版本 |
| Windows 8 / 8.1 | Amcache 改为 `InventoryApplicationFile`；SRUM 引入 | 三件套并存的起点，判据开始成套使用 |
| Windows 10 1607+ | Amcache 增加 `FileId`（SHA-1）等值；SRUM 表结构稳定 | SHA-1 归因成为主流，路径与哈希可交叉验证 |
| Windows 10 1809+ | `.pf`/Amcache 写入频率与系统活动强相关；日志回放更常被需要 | 未回放的脏 hive 很常见，必须先回放再结论 |
| Windows 11 21H2–24H2 | 路径与键名延续 Win10；SRUM 保留期仍约 30 天 | 未见到公开的结构性变更；以实际解析结果为准 |
| Windows Server 2016+ | SRUM 在部分 SKU 上不启用；Amcache 仍存在 | 服务器镜像的三件套空白不能直接判为清理 |
| ESE 页大小差异 | 8 KiB 与 32 KiB 影响页内残留的搜索边界 | 按实际页大小扫描，不要硬编码 |
| 精简/定制镜像 | 可能预删 Application Experience 计划任务或 Prefetch 目录 | 先确认镜像完整性，再谈定向清理 |

## 攻击链与解题流程

### Step 1 — 校验 hive 完整性并回放日志

**目的**：先分清"内容旧"与"内容被删"，避免把未回放的事务当成删除。

**命令**：

```powershell
# 基块前 64 字节：签名、主/次序号、最后写入时间
Format-Hex -Path C:\Windows\AppCompat\Programs\Amcache.hve -Count 64
Get-ChildItem C:\Windows\AppCompat\Programs\ -Force | Select-Object Name, Length, LastWriteTime
# 日志存在时先回放，输出干净副本（不写回原文件）
yarp.exe -d C:\Windows\AppCompat\Programs -o C:\out\amcache_clean.hve
```

```python
# 只读核对序号：主序号与次序号不等即脏（详见本文脚本）
# hive_head.py C:\Windows\AppCompat\Programs\Amcache.hve
```

**失败分支**：日志缺失且序号不等 → 只能读旧视图，结论标注"可能遗漏最近事务"；`yarp` 报日志与 hive 不匹配 → 日志被替换过，转用块级搜索；hive 只有 4 KiB → 被截断，转 Step 2 的簇级恢复并查 `$MFT` 原始大小。

### Step 2 — 解析 Amcache 并扫描空闲 cell

**目的**：拿到"存在过的程序"清单，同时从空闲 cell 里捞被删的子键名与路径。

**命令**：

```powershell
AmcacheParser.exe -f C:\out\amcache_clean.hve --csv C:\out --csvf amcache.csv
# 空闲 cell 扫描：对 hive 原始字节做 ASCII/UTF-16 路径搜索
Select-String -Path C:\Windows\AppCompat\Programs\Amcache.hve -Pattern '\.exe' -Encoding unicode -AllMatches
```

```bash
# Linux 取证主机：libregf 的 regfexport / 空闲 cell 遍历
regfexport /cases/Amcache.hve /out/
regfinfo -v /cases/Amcache.hve | head -40
```

**失败分支**：AmcacheParser 输出为空但 hive 很大 → 键布局与工具预期不符，改用 `regipy` 按 `Root\InventoryApplicationFile` 显式遍历；路径搜不到 → 内容已被压实或 hive 被重建，转 Step 5 用旁证补位；扫描命中大量残留但无法确定归属 → 以"存在过"而非"执行过"下结论。

### Step 3 — 解析 Shimcache 并做跨版本核对

**目的**：用第二处工件交叉验证 Amcache 的缺口是否真实存在。

**命令**：

```powershell
# 从 SYSTEM hive 提取 AppCompatCache 值，再交给解析器
reg save HKLM\SYSTEM C:\out\SYSTEM.hve /y
AppCompatCacheParser.exe -f C:\out\SYSTEM.hve --csv C:\out --csvf shimcache.csv
```

```bash
python3 - <<'PY'
from Registry import Registry
r = Registry.Registry("/cases/SYSTEM.hve")
k = r.open("ControlSet001\\Control\\Session Manager\\AppCompatCache")
v = k.value("AppCompatCache").value()
print(k.timestamp(), len(v), v[:16].hex())
PY
```

**失败分支**：键不存在 → 可能是 ControlSet 编号不同（002/003）或已被删，遍历三个 ControlSet 再下结论；值长度 0 → 被清空，记录键 LastWrite；解析出的条目时间全为 0 → 该版本布局不匹配，先用 `/V` 指定版本；SYSTEM hive 本身被删（系统仍能启动说明有备份）→ 转 `C:\Windows\System32\config\RegBack` 与 VSS。

### Step 4 — 提取 SRUM 并从页空闲空间恢复记录

**目的**：拿到第三处工件的资源使用记录，并在主库被删/被压实时从日志与页空隙捞残留。

**命令**：

```powershell
net stop DPS
Copy-Item C:\Windows\System32\sru\SRUDB.dat C:\out\SRUDB_copy.dat
net start DPS
esentutl /p C:\out\SRUDB_copy.dat /o          # 只修一致性，不恢复已压实数据
SRUM_DUMP.exe -i C:\out\SRUDB_copy.dat -o C:\out\srum.csv
```

```bash
# Linux：libesedb 导出表，再按页偏移搜索残留字符串
esedbexport -t /out/srum /cases/SRUDB.dat
strings -el /cases/SRUDB.dat | sort -u | head -50
```

**失败分支**：`net stop DPS` 被拒（权限/依赖服务）→ 用 VSS 快照里的文件，或 `vssadmin list shadows` 找旧版本；`esentutl /p` 报不可修复 → 主库被截断，只能从 `SRU.log` 与页残留做尽力恢复；`SRUM_DUMP` 输出空表 → 数据库被替换成空壳，转 Step 5。

### Step 5 — 缺口定界、旁证补位与结论

**目的**：把"缺失"变成有时间边界、有旁证支撑的结论，而不是一句"被删了"。

**命令**：

```powershell
# 文件层：三件套相关文件的创建/删除/写入记录
MFTECmd.exe -f "C:\cases\usnjrnl_J.bin" --csv C:\out --csvf usn.csv
Import-Csv C:\out\usn.csv |
  Where-Object { $_.Name -match 'Amcache|SRUDB|SYSTEM|SOFTWARE' } |
  Sort-Object UpdateTimestamp | Select-Object UpdateTimestamp, Name, Reason, Usn
# 旁证：BAM 的秒级最后执行时间
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\*" -ErrorAction SilentlyContinue
```

**失败分支**：USN 已被清空 → 用 `$MFT` 空闲记录与 VSS 快照；旁证也缺 → 只能给"三处同时缺失"的统计结论，并标注无法定位到具体动作；hive 序号回退但 USN 无记录 → 说明是离线挂载改写，需在镜像层找挂载痕迹（`$LogFile` 的挂载记录）。

## 常见变体与绕过

1. **整体删除 Amcache.hve 与日志**：最彻底也最显眼，目录里只剩空的 `Programs` 文件夹；系统重启后会重建一个很小的新 hive，序号从低位开始。
2. **只删目标程序对应的 InventoryApplicationFile 子键**：hive 大小几乎不变，键的父键 LastWrite 更新；空闲 cell 里仍能捞到路径与 SHA-1。
3. **清空 AppCompatCache 值为 0 字节**：键还在、长度归零，是"清内容"而不是"删结构"；键 LastWrite 成为动作时间锚点。
4. **删除 SRUDB.dat 但保留 SRU.log 与检查点**：日志里可能还有未提交的页，`esentutl /p` 在副本上有时能恢复出部分记录。
5. **用 `esentutl /d` 压实**：把页内空闲槽位真正清掉，残留最少；代价是数据库页数骤降、文件时间更新，且压实动作本身需要停 DPS。
6. **用旧备份整体覆盖 hive**：内容回到旧状态、序号倒退；与同机其它 hive 的序号区间对比即可发现。
7. **把 hive 截断到 4 KiB**：只剩 base block，所有键消失；`$MFT` 记录里的原始文件大小与簇 run 会暴露截断前的体量。
8. **只清某个用户维度的 SRUM 记录**：删 `AppResourceUsage` 中对应 `UserId` 的行，其他用户数据完好；按用户做差集即可看出被定向清除的那一支。
9. **停用 Application Experience 计划任务**：让 Amcache 不再更新，旧记录保留；破绽是该任务的状态变更与 `Microsoft\Windows\Application Experience` 任务的 LastRun 时间。
10. **只删特定 SHA-1 的条目**：按哈希过滤删除，保留同目录其它程序；对比同目录其它程序的记录密度即可发现"整批消失"。
11. **`reg save` + 离线 `reg load` 重写**：时间戳被重置、bin 布局改变，但序号往往与新写入量不匹配；用 `hive_head.py` 核对序号与键数量的比例。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| AmcacheParser | 解析 Amcache.hve，导出 CSV/JSON | 支持新旧两种布局，`-f` 单文件 |
| AppCompatCacheParser | 解析 SYSTEM hive 里的 Shimcache | 自动识别 Win7/8/10 布局，输出"已执行"列 |
| yarp | 回放 regf 事务日志，恢复脏 hive | `-d` 目录、`-o` 输出，不写回原文件 |
| Registry Explorer | GUI 浏览 hive，含删除项恢复 | 内置事务日志回放与空闲 cell 视图 |
| python-registry | 脚本化读 hive | `Registry.Registry(path)`，只读 |
| regipy | 新版 Python hive 库 | 适合按插件批量提取键值 |
| libregf（`regfinfo`/`regfexport`） | 跨平台 hive 解析 | Linux 取证主机首选 |
| RegRipper | 插件式 hive 取证 | 有 Amcache/Shimcache 专用插件 |
| srum-dump | 导出 SRUDB 表 | 需先在副本上修一致性 |
| libesedb（`esedbexport`） | 跨平台 ESE 解析 | 可导出全部表，便于手查页残留 |
| esentutl | ESE 修复与压实 | `/p` 修一致性，`/d` 压实（会清残留） |
| MFTECmd + `fsutil usn` | 文件层定界 | 找 hive 的写入/删除 USN 记录 |

```python
#!/usr/bin/env python3
# hive_head.py —— 只读脚本：打印 regf 基块关键字段，统计 hbin 与空闲 cell 规模
# 用法：python3 hive_head.py /cases/Amcache.hve [更多 hive]
import sys, struct, datetime

def ft(v: int) -> str:
    if not v:
        return "-"
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)).strftime("%Y-%m-%d %H:%M:%S")

def scan(path: str) -> None:
    with open(path, "rb") as f:                 # 只读，不修改原始 hive
        base = f.read(4096)
        if len(base) < 4096 or base[0:4] != b"regf":
            print(f"{path}\t不是 regf hive 或不足 4096 字节")
            return
        seq1, seq2 = struct.unpack_from("<II", base, 0x04)
        last = struct.unpack_from("<Q", base, 0x0C)[0]
        root = struct.unpack_from("<I", base, 0x24)[0]
        bins = struct.unpack_from("<I", base, 0x28)[0]
        # 遍历 hbin，统计 cell 数与空闲 cell 字节（空闲 cell 不清零，是恢复的主要来源）
        off, used, free, free_bytes = 4096, 0, 0, 0
        f.seek(0, 2)
        end = f.tell()
        while off + 32 <= end:
            f.seek(off)
            hb = f.read(32)
            if hb[0:4] != b"hbin":
                break
            blen = struct.unpack_from("<I", hb, 0x08)[0]
            if blen < 4096:
                break
            pos = off + 32
            while pos < off + blen:
                f.seek(pos)
                raw = f.read(4)
                if len(raw) < 4:
                    break
                clen = struct.unpack("<i", raw)[0]
                if clen == 0:
                    break
                if clen < 0:
                    used += 1
                else:
                    free += 1
                    free_bytes += clen
                pos += abs(clen)
            off += blen
        dirty = "是" if seq1 != seq2 else "否"
        print(f"{path}\n  序号={seq1}/{seq2} 脏={dirty} 最后写入={ft(last)} 根cell=0x{root:X} "
              f"bins={bins} hbin总字节≈{off-4096}\n  已用cell={used} 空闲cell={free} 空闲字节={free_bytes}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for p in sys.argv[1:]:
        scan(p)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把序号不等当成文件损坏 | 解析器报错或输出明显偏旧 | 先 `yarp` 回放日志，再解析回放后的副本 |
| 把 hive 的 0x0C 时间当成"最后修改" | 与键的 LastWrite 矛盾，结论时序错乱 | 两者分别记录，以键 LastWrite 判内容时间 |
| 认为删 SRUDB.dat 就彻底没记录 | 页残留、SRU.log、检查点里仍有内容 | 在副本上 `esentutl /p` + 页内字符串搜索 |
| 把 `esentutl /p` 当恢复工具 | 修完仍然缺记录，误判"本来就没有" | `/p` 只修一致性；恢复要找旧副本或页残留 |
| Win7 与 Win8+ 混用 Shimcache 布局 | 路径解析出乱码或条目数暴涨 | 用 AppCompatCacheParser 自动识别，别手算偏移 |
| 认为 Amcache 等于"执行过" | 与进程日志对不上 | Amcache 只证明"见过"，执行要 BAM/4688/Sysmon |
| 忽略 ControlSet 编号 | 在 ControlSet001 找不到键就下"被删"结论 | 遍历 001/002/003 与 `CurrentControlSet` 映射 |
| 回放日志后忘记核对键数量 | 恢复出的 hive 缺一大块却没发现 | 对比原始 hive 与回放副本的键数与字节数 |

## 进阶方向

1. **ESE 页级恢复**：按页头（页号、对象 ID、最后修改 LSN）遍历，从未分配页与页内空闲槽位重组 `AppResourceUsage` 行，比重跑解析器更彻底（页结构随版本变化，需按实际库校准）。
2. **regf 空闲 cell 的语义恢复**：利用 cell 残留的 `nk`/`vk` 签名与长度字段，重建被删子键的层级关系，而不是只做字符串匹配。
3. **事务日志的差分分析**：把 LOG1/LOG2 视为写入流水，按 LSN 还原"某键在何时被写入/删除"，可与 USN 时间线交叉验证。
4. **多机 hive 的序号分布基线**：收集同镜像同批次主机的 hive 序号区间，序号显著偏低即为回退或重建的强信号。
5. **SRUM 与网络日志的对齐**：把 `NetworkUsage` 与防火墙/代理日志按小时对齐，可发现"应用记录被清但网络侧仍留痕"的缺口。

## 参考来源

- [libyal/libregf（Windows NT Registry File 格式文档）](https://github.com/libyal/libregf) （访问于 2026-12-14）
- [libyal/libesedb（ESE 数据库格式文档）](https://github.com/libyal/libesedb) （访问于 2026-12-14）
- [EricZimmerman/AmcacheParser](https://github.com/EricZimmerman/AmcacheParser) （访问于 2026-12-14）
- [EricZimmerman/AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser) （访问于 2026-12-14）
- [msuhanov/yarp（ Yet Another Registry Parser，含事务日志回放）](https://github.com/msuhanov/yarp) （访问于 2026-12-14）
- [MarkBaggett/srum-dump](https://github.com/MarkBaggett/srum-dump) （访问于 2026-12-14）
- [esentutl 命令行参考（Microsoft Learn）](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/esentutl) （访问于 2026-12-14）
- [regipy（Python 注册表解析库）](https://github.com/mkorman90/regipy) （访问于 2026-12-14）
- [RegRipper（插件式注册表取证）](https://github.com/keydet89/RegRipper3.0) （访问于 2026-12-14）
