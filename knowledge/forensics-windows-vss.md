---
title: "CTF Forensics - Windows 卷影副本（VSS）历史文件提取"
categories: ["forensics"]
topics:
  - "VSS 在线枚举：vssadmin/wmic/diskshadow/PowerShell 的输出差异"
  - "System Volume Information 中 catalog 与差异区（diff area）的落盘结构"
  - "libvshadow 离线识别、快照挂载与历史版本文件提取"
  - "快照删除后的簇级残余与雕复"
  - "与 $Recycle.Bin、$UsnJrnl 的恢复优先顺序"
  - "勒索场景下快照被破坏的判据与时间线定位"
signals:
  - "System Volume Information 下存在 {3808876b-c176-4e48-b7ae-04046e6cc752}"
  - "vssadmin list shadows 输出 HarddiskVolumeShadowCopy1 之类的设备路径"
  - "镜像字符串含 GLOBALROOT\\Device\\HarddiskVolumeShadowCopy"
  - "System Volume Information 内有多个无扩展名的 {GUID} 文件"
  - "System 日志出现来源 Volsnap 的事件 25"
  - "4688/Sysmon 事件命令行含 vssadmin delete shadows /all /quiet"
  - "案发时间点之后目录里出现体积异常大的未知文件"
load_when: "镜像出现卷影副本目录、需要恢复历史版本文件，或需要判断快照是否被勒索删除时加载本文"
---

# CTF Forensics - Windows 卷影副本（VSS）历史文件提取

> **适用版本**：Windows Vista/7/8/10/11 与 Server 2008–2025；XP/2003 的旧差异区命名在变体节单独标注
> **最后更新**：2026-12-13
> **覆盖**：VSS 落盘结构、在线/离线枚举、快照挂载取历史文件、删除残余雕复、与回收站/USN 的取证顺序、勒索破坏判据
> **参考**：Microsoft Learn vssadmin/diskshadow/VSS 文档、libyal libvshadow、SleuthKit、Volsnap 事件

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

### 看到这些就知道是 VSS

- 卷根存在 `System Volume Information` 且 `dir /a` 能列出 `{3808876b-c176-4e48-b7ae-04046e6cc752}`：这是 Vista 之后固定的差异区文件名，说明该卷至少启用过一次系统保护或 Windows Server Backup。
- 同目录还有若干无扩展名、名字是 `{GUID}` 的文件，体积从几 KB 到几百 KB：这是 VSS catalog，保存每个 store 的标识、创建时间、属性与差异区映射，catalog 在而差异区为 0 字节表示快照被删只剩元数据。
- `vssadmin list shadows /for=C:` 输出 `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3`：编号就是离线挂载与 `mklink` 访问使用的设备序号，编号不连续，删除后会留空洞。
- 输出中 `Attributes` 含 `Differential`：写时复制型快照，只有被改写的块进差异区，所以差异区大小反映"变更量"而不是卷容量，变更量小不代表快照无价值。
- 输出中 `Provider` 为 `Microsoft Software Shadow Copy provider 1.0`：纯软件实现，差异区在文件系统内，可以被另一台机器离线解析；硬件 provider 的差异区可能落在阵列或存储设备侧。
- `vssadmin list shadows` 返回 "No items found"，但 `System Volume Information` 里仍有 `{3808876b-...}` 大文件：快照在系统层已被删，差异区块却未被覆盖，这是 CTF 里最常见的"数据还在但不给你枚举"场景。
- 差异区文件大小几乎总是 16384 的整数倍（16 KiB 区块），且逻辑大小远大于实际占用（稀疏文件）：`fsutil file queryextents` 能看出真实落盘区段。
- `System Volume Information` 目录无法直接进入（SYSTEM 属性 + ACL 只给 SYSTEM/Administrators）：说明是正常系统卷，不是打包时手工造出来的假目录。
- System 日志出现来源 `Volsnap`、事件 25：快照因存储空间不足被自动删除，意味着"最后的快照"晚于该时间点才可能恢复。
- 用户目录下出现 `~$xxx.docx` 且原文件已加密：先查快照，Office 的临时文件通常也在快照里，两条路互不冲突。
- 差异区文件 `dir` 显示的逻辑大小往往等于整个卷：这是稀疏文件的逻辑长度，不代表真实占用，实际占用要看 `fsutil file queryextents` 或 `$MFT` 的已分配簇数。
- 卷上有 `{GUID}` catalog、`vssadmin list shadows` 却为空、且 `VSS` 服务启动类型被改成 `Disabled`：快照在服务层被关掉，差异区内容通常完好，离线解析成功率反而最高。
- 同一台机器上只有一个卷有 VSS、其余卷干净：典型系统保护只对系统卷生效的默认配置，说明没有人为开启过全盘保护。

### 看到 X 就做 Y

- 看到 `{3808876b-...}` 大文件 → 不要先跑 `vssadmin`（离线镜像里跑不了），直接用 `vshadowmount` 或 `vshadowinfo` 打开整卷镜像。
- 看到 catalog 存在但差异区为 0 → 转去 `$MFT` 找差异区文件的 MFT 记录与 `$DATA` 运行长度，按 16 KiB 对齐去未分配簇里雕复。
- 看到 `HarddiskVolumeShadowCopy3` → 记录编号与创建时间的对应关系，后面 `mklink` 或 `vshadowmount` 输出顺序可能不一致，一切以创建时间为准。
- 看到 `a` 卷有快照、`b` 卷没有 → 优先解析有快照的卷，同时检查 `b` 卷的 `$Recycle.Bin` 与 `$UsnJrnl`，不要在两处重复投入。
- 看到 Volsnap 事件 25 且时间点在案发前 → 说明攻击者清空前系统已自动丢过快照，别把"少一个快照"误判成删除证据。
- 看到 4688 或 Sysmon 1 里的 `vssadmin delete shadows` → 立即去查该进程的 Prefetch、Amcache 与 `$UsnJrnl` 中目录项删除记录，构造删除时间线。
- 看到卷已 BitLocker 加密 → 先解决解锁（内存镜像/VSS 之外找 VMK），不要浪费时间在密文上做字符串搜索。
- 看到差异区逻辑大小等于卷大小但实际占用很小 → 这是稀疏文件的正常表现，直接挂载，不必先做磁盘空间换算。
- 看到 `System Volume Information` 里有 `{GUID}` 但普通 `dir` 列不出内容 → ACL 拒绝枚举，改用 `fls`/`ntfsls` 以原始方式读，或从镜像里 `icat` 导出。

### 按序补测清单（命中即止）

1. `mmls`/`fsstat` 确认分区偏移与文件系统，确认镜像是否含多个分区（VSS 只在 NTFS 数据卷上）。
2. 直接对整卷跑 `vshadowinfo -o <offset> image.dd`，看能否枚举 store；能枚举就跳到第 4 步。
3. 若不能枚举，用 `fls` 列出 `System Volume Information`，把 catalog 与差异区文件用 `icat` 全部导出，交给 `pyvshadow` 单独打开。
4. 对能枚举的 store 跑 `vshadowmount`，逐个 `fls -r` 全盘列表并 `grep` 目标文件名/扩展名。
5. 目标文件定位后，比较快照内 `$STANDARD_INFORMATION` 时间与快照创建时间，确认是"快照前的状态"而非后续写入。
6. 仍失败时，按 16 KiB 步长扫描未分配簇，找 `FILE0` 记录头、`PK\x03\x04`、`%PDF-` 等签名做内容级雕复。

## 核心知识点

### VSS 在卷上的落盘位置

- 所有 VSS 元数据都在卷根的 `System Volume Information`，该目录带 SYSTEM 属性，普通枚举被 ACL 拒绝，取证镜像里必须用 `fls`/`icat` 或 `ntfs-3g` 绕过。
- 差异区文件名在 Vista 之后固定为 `{3808876b-c176-4e48-b7ae-04046e6cc752}`，一个卷只有一个差异区文件（多个快照共享同一个差异区）。
- catalog 文件名为 `{GUID}`（无扩展名），GUID 是卷的 VSS 标识；部分系统会同时存在 `{GUID}{GUID}` 形式的旧命名残留，属于升级遗留。
- 差异区是按 16 KiB 块分配的稀疏文件：未被改写的块在差异区里没有物理分配，读取时由 VSS 驱动回源到原卷，因此文件逻辑大小 ≈ 快照覆盖的卷大小，实际占用 ≈ 变更量。
- 差异区前部保存块位图与区段信息（记录哪些块已拷贝、对应哪个快照），`vshadowmount` 依赖这张位图把"未修改块"映射回原卷，位图损坏会导致挂载后大量块读出错。
- 卷的 VSS 状态还记录在 `HKLM\SYSTEM\CurrentControlSet\Services\VSS`（服务配置）与 `HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore`（writer 行为），镜像里可用 `regripper` 读取，判断 VSS 是否被人为停用。
- 差异区文件本身是普通 NTFS 文件，有完整的 `$STANDARD_INFORMATION`/`$FILE_NAME` 双时间戳与 `$UsnJrnl` 记录，快照的创建/删除都会在 USN 里留下 `DATA_EXTEND`/`FILE_DELETE`。
- `$Bitmap` 中差异区的簇位会随快照删除而释放，但释放不等于清零——这是雕复的物理基础。
- 差异区一旦写满，VSS 按"最旧优先"删除快照并复用块，所以老快照的残余会被新快照覆盖，恢复窗口由"变更速率"决定。

### catalog 与差异区的内部语义

- catalog 头部是格式版本号，之后按 store 顺序存放记录；每条记录含 16 字节 store 标识 GUID、32 位属性标志、64 位卷大小、64 位创建时间（FILETIME）与差异区映射。
- 属性标志里 `Differential`（0x00000004 位段常见）表示写时复制，`Persistent` 表示重启后仍保留，`Client accessible` 表示可通过 GLOBALROOT 路径访问，`No writers` 表示创建时没有 VSS writer 参与。
- store 编号（`HarddiskVolumeShadowCopyN`）与创建时间不保证单调：删除后编号空洞被复用，必须按 catalog 的创建时间排序，不能按 N 大小排序。
- 创建时间是 64 位 FILETIME（1601-01-01 起 100ns），与 NTFS 时间戳同一纪元，可直接与 `$MFT` 时间对比，不需要时区换算。
- 差异区内的块以 16 KiB 为单位，块内容就是被改写前的原始数据（整块拷贝），不是增量补丁；因此从差异区可以直接读到完整的旧文件内容，只要该文件的所有块都被拷贝过。
- 未被拷贝的块读出来是"当前卷内容"，这也是挂载快照后看不到旧版本的原因之一——文件没被改写过就不需要进差异区，快照里看到的就是当前内容（内容相同，无信息损失）。
- 差异区块与卷块不是一一映射：VSS 按"卷内块序号"索引，块序号 = 卷内偏移 / 16384，因此挂载后偏移计算是线性的。
- catalog 能记录已删除的 store 直到被复用，部分版本的 catalog 里残留记录可用于证明"曾经存在过快照"。

### 差异区与其它变更日志的分工

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 文件被改写但内容还想看旧版 | 差异区存在且该文件块已拷贝 | 挂快照 `icat` 取旧内容 |
| 只想证明"某时刻发生过改名/删除" | `$UsnJrnl:$J` 有对应 USN 记录 | 解析 USN，拿文件名与时间，不指望内容 |
| 需要证明差异区文件被删 | `$MFT` 记录 in-use 位清零 + USN `FILE_DELETE` | 按记录号去未分配簇雕复 |
| 需要判断快照被自动丢弃 | Volsnap 事件 25 或差异区大小触顶 | 与变更速率对照，排除人为删除 |
| 需要恢复被 Shift+Delete 的文件 | 回收站无 `$I`，只有快照或雕复 | 先快照后雕复 |
| 需要恢复被移入回收站的文件 | `$Recycle.Bin\<SID>\$I` 存在且 `$R` 未删 | 直接读 `$R`，快照只作时间线旁证 |
| 需要证明攻击者清空快照 | 4688/Sysmon 命令行 + catalog 记录消失 | 用进程创建时间对齐最后一次快照时间 |

### 在线枚举与离线挂载

```powershell
# 1) 最常用的官方入口，需要管理员
vssadmin list shadows /for=C:
vssadmin list shadowstorage /for=C:
# 2) diskshadow 可以脚本化并把快照暴露成盘符
#    expose.txt: set context persistent nowriters / list shadows all / expose %VSS_SHADOW_1% X:
diskshadow /s expose.txt
# 3) WMI/CIM 给出结构化字段，便于时间排序
Get-CimInstance Win32_ShadowCopy | Select-Object ID,InstallDate,VolumeName,DeviceObject,Differential
Get-CimInstance Win32_ShadowStorage | Select-Object Volume,DiffVolume,UsedSpace,AllocatedSpace,MaxSpace
# 4) 复制被占用的文件：备份模式或 VSS 直读
robocopy "X:\Users\alice\Desktop" "D:\out" secret.docx /B /COPY:DAT /R:0
esentutl /y "X:\Windows\NTDS\ntds.dit" /vss /d "D:\out\"
```

- `vssadmin` 输出是人类可读文本，时间按本地时区渲染，机器解析容易出错；`wmic`/CIM 的 `InstallDate` 是 `YYYYMMDDHHMMSS.ffffff±zzz` 形式，适合直接入库。
- `wmic shadowcopy get ID,InstallDate,VolumeName` 在 Windows 11 24H2 起默认不再预装（按需功能），现场脚本要准备 `Get-CimInstance` 兜底。
- `diskshadow` 的 `expose` 是拿到盘符的最干净方式，避免 `mklink` 需要 `SeBackupPrivilege` 的麻烦；脚本里必须先 `set context persistent nowriters` 再 `expose`。
- `Win32_ShadowStorage` 的 `MaxSpace` 为 0 或 `UNBOUNDED` 表示不设上限，此时差异区会一直增长到卷满，取证上要警惕"快照把盘写满"导致系统异常。
- `robocopy /B` 走 `SeBackupPrivilege`，能复制 ACL 拒绝的文件，但需要管理员；`esentutl /vss` 专门处理被 ESE 独占的文件（`ntds.dit`、`SRUDB.dat`、`WebCacheV01.dat`）。

离线识别一律走 libvshadow + TSK，命令按顺序执行：

```bash
# 1) 找分区偏移
mmls disk.dd
# 2) 直接枚举整卷里的 store（libvshadow 支持带偏移打开）
vshadowinfo -o 2048 disk.dd
# 3) 挂出每个 store 为独立原始卷
mkdir -p /mnt/vss && vshadowmount -o 2048 disk.dd /mnt/vss
ls /mnt/vss                      # vss1 vss2 ...
# 4) 只读挂 NTFS，或直接用 TSK 在 store 上操作
ntfs-3g -o ro,loop /mnt/vss/vss1 /mnt/snap1
fls -r -o 0 /mnt/vss/vss1 | grep -i 'flag\|secret\|wallet'
# 5) 按 inode 取历史文件
icat -o 0 /mnt/vss/vss1 12345-128-1 > /out/secret.docx
```

- `vshadowinfo` 对整卷镜像和对已挂载设备都能用（`/dev/sdb1` 或 `disk.dd`），输出里 `Number of stores` 是权威计数，`vssadmin` 的列表在离线镜像上根本跑不了。
- `vshadowmount` 默认按 store 顺序生成 `vss1..vssN`，顺序与 `HarddiskVolumeShadowCopyN` 不一定一致，务必用 `vshadowinfo` 的创建时间对齐。
- Windows 上挂载快照用 `mklink /d C:\snap \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\`，PowerShell 里 `Get-ChildItem` 对 `\\?\GLOBALROOT` 支持不稳定，优先用 `cmd /c dir`。
- 从快照里复制文件时不要用普通 `Copy-Item` 覆盖目标同名文件，先复制到新路径再比对哈希。
- 差异区与 catalog 也可以单独导出：`icat -o <offset> disk.dd <inode>` 拿到 `{3808876b-...}` 与 `{GUID}`，再用 `pyvshadow` 打开，适合只恢复了部分文件的场景。
- `ntfs-3g` 挂载时加 `-o ro,norecover`，避免驱动回放 `$LogFile` 改变镜像内容。

### 取历史版本与时间线对齐

- 快照内文件的 `$STANDARD_INFORMATION` 时间戳是"该块被拷贝时"的状态，等于快照创建之前的最后状态；`$FILE_NAME` 时间戳来自目录项，两者差异可用来识别时间戳伪造。
- 判断某文件是否在快照中"真的旧"：比较快照创建时间与该文件 `$STANDARD_INFORMATION` 的修改时间，修改时间晚于创建时间说明该块在快照后被拷贝过（内容仍可能是旧块，需按块位图核对）。
- 勒索场景常用"先加密再删除快照"，此时快照内的原文件是明文，直接 `icat` 即可；如果快照晚于加密，快照里也是密文，要往前找更早的 store。
- 恢复顺序建议：快照 → 回收站 `$R` → USN 路径重建 + MFT 记录雕复 → 未分配簇内容雕复；越靠前证据强度越高、代价越低。
- 回收站 `$I` 文件头是 24 字节（首 8 字节版本号 1/2、次 8 字节原文件大小、再次 8 字节删除时间 FILETIME），其后是 UTF-16LE 原始路径，可直接与快照里的同名文件对齐。
- 时间线工具把快照的创建时间作为"伪事件"插入，不要把它当成文件访问时间；`log2timeline`/`plaso` 解析 VSS 时用 `vshadow` 插件单独出一条流。

### 差异区空间回收与残留窗口

- 差异区按 16 KiB 块分配与回收：删除快照时只有"仅被该快照引用"的块被标记空闲，被多个快照共享的块继续保留，所以删一个快照未必立刻释放全部空间。
- 回收触发器有三类：显式删除快照、差异区达到 `MaxSpace` 上限、卷空间不足时 VSS 主动收缩；三者的可观测结果都是差异区文件变小 + catalog 条目减少。
- 块释放后 `$Bitmap` 位清零，但 `$MFT` 中差异区文件的 `$DATA` 运行长度可能仍记录旧区间，直到文件被截断或压缩，这给"按 MFT 运行长度反推旧块位置"留下窗口。
- `$UsnJrnl:$J` 中差异区文件的记录序列（`DATA_EXTEND` → `DATA_TRUNCATE` → `FILE_DELETE`）是重建"快照生命周期"最可靠的时间证据链，粒度比事件日志细。
- 被 TRIM 的块内容会归零，但 `$LogFile` 里的旧元数据事务不会立即失效，元数据级证据（旧运行长度、旧文件大小）仍可读。
- 雕复优先级：先扫"最后一次 `DATA_TRUNCATE` 之前"的物理区段——用 USN 拿截断时间，用 `$MFT` 旧运行长度圈范围，最后按 16 KiB 对齐找签名，命中率远高于全盘盲扫。
- 攻击者用第三方脚本（VBS 调 `Win32_ShadowCopy.Delete()` 或 PowerShell 的 `Get-WmiObject` 链）删快照时，4688 里的父进程常是 `cscript.exe`/`powershell.exe`，判据要看命令行而非 exe 名。
- 差异区文件的 `$STANDARD_INFORMATION` 修改时间在每次快照创建时都会刷新，可作为"最后一次快照时间"的下界，即使 catalog 已被清空。
- 恢复窗口经验值：机械盘且变更速率低可保留数天到数周；SSD 且 TRIM 开启可能只有分钟级，报告必须写明介质与 TRIM 状态这两个前提。

```python
# 依赖：libvshadow 的 python 绑定（pyvshadow）。
# 用途：catalog 丢失但差异区文件仍在时，直接从差异区尝试枚举 store。
import pyvshadow

vol = pyvshadow.volume()
vol.open("diff_area.bin")            # 也可直接传整卷镜像，库会自行定位 store
print("number_of_stores:", vol.number_of_stores)
for i in range(vol.number_of_stores):
    store = vol.get_store(i)
    print(i, store.get_identifier(), store.get_creation_time())
# 注：不同发行版的 pyvshadow 方法名略有差异（open/volume/open_file），
# 导入或调用失败时用 vshadowinfo 兜底，不要凭猜的 API 反复试。
```

### 快照删除残余与勒索判据

- `vssadmin delete shadows /for=C: /all /quiet` 删除后 catalog 记录消失、差异区块被释放，但块内容留在磁盘直到被覆盖；释放后 `$Bitmap` 位清零，可用 `blkls` 导出未分配空间再按 16 KiB 对齐扫描。
- 雕复差异区块的锚点：块内常见 `FILE0`（MFT 记录）、`PK\x03\x04`（docx/xlsx）、`%PDF-`、`\xff\xd8\xff\xe0`（JPEG）、UTF-16LE 的中文文件名；命中后按块边界向外扩，重建整文件。
- 若 catalog 还在而 store 标记为删除，`pyvshadow` 仍可能打开并读出部分块；先尝试库解析，再退回裸块雕复，能省大量时间。
- 勒索破坏判据三条同时成立即可下结论：catalog 中最后一次快照时间早于加密开始时间；存在删除快照的进程创建记录（4688/Sysmon 1/PowerShell 4104）；差异区 MFT 记录的修改时间与加密时间同窗口。
- 反取证还会用 `wbadmin delete catalog -quiet` 删备份目录、`bcdedit /set {default} recoveryenabled No` 关恢复环境，这三条命令经常连着出现，可作为同一行动簇的证据。
- 若差异区文件被 `cipher /w` 或 SSD TRIM 处理过，块内容会被清零，此时只剩时间线证据，不要承诺能恢复内容。

## 攻击链与解题流程

### Step 1 确认镜像结构与卷布局

**目的**：确定 VSS 所在分区偏移、文件系统类型，排除"镜像根本不是 NTFS 卷"这种方向性错误。
**命令**：`mmls disk.dd && fsstat -o 2048 disk.dd | head -40`
**失败分支**：`mmls` 报无分区表时按整盘裸卷处理（`-o 0`）；`fsstat` 显示 BitLocker/未知类型时先做解密或转 Step 5 的裸块扫描。

### Step 2 枚举 store 并锁定目标时间点

**目的**：拿到每个快照的创建时间与编号，选出"早于案发时间且最接近"的一个。
**命令**：`vshadowinfo -o 2048 disk.dd | tee vssinfo.txt`
**失败分支**：`vshadowinfo` 报 "unsupported volume shadow snapshot store" 说明差异区被截断或 catalog 损坏，改为 `fls -o 2048 -r disk.dd 'System Volume Information'` 手工导出 catalog，再用 `pyvshadow` 逐文件打开。

### Step 3 挂载并定位历史文件

**目的**：把快照变成可遍历的文件系统，找到目标文件的旧版本 inode。
**命令**：`vshadowmount -o 2048 disk.dd /mnt/vss && fls -r /mnt/vss/vss1 | grep -iE 'flag|secret|wallet|\.docx?$'`
**失败分支**：挂载后 `fls` 大量报错说明位图损坏，改用 `icat` 直接在差异区文件上按块偏移读取；文件系统报 `$MFT` 损坏时先对快照做 `ntfsfix -n` 只读检查。

### Step 4 提取内容并与主卷时间线交叉

**目的**：拿到明文内容，同时用 `$UsnJrnl`/`$MFT` 证明该版本的时间归属。
**命令**：`icat -o 0 /mnt/vss/vss1 <inode> > out.bin && sha256sum out.bin`，再用 `MFTECmd` 或 `analyzeMFT` 导出主卷 `$MFT` 中同名文件的记录做对比。
**失败分支**：`icat` 输出大小与目录项不一致说明存在稀疏/压缩属性，改用 `ntfs-3g` 挂载后 `cp --sparse=never`；哈希与预期不符时检查是否取到了错误 store。

### Step 5 快照不可用时的残余恢复

**目的**：在 catalog/差异区被破坏时仍尽力恢复内容与证据。
**命令**：`blkls -o 2048 disk.dd > unalloc.bin` 后 `python carve_vss_blocks.py unalloc.bin`（按 16384 对齐扫描签名），并对 `$MFT` 中被删除的 `{3808876b-...}` 记录做 `icat` 尝试。
**失败分支**：未分配区被大量覆盖时放弃内容恢复，转为只做时间线证明（catalog 残留、USN 删除记录、Volsnap 事件），并在报告中明确"内容不可恢复"的边界。

## 常见变体与绕过

- **XP/2003 旧命名**：Vista 之前的差异区文件是 `{GUID}` 形式且没有固定的 `{3808876b-...}`；判据是 `System Volume Information` 里只有 GUID 文件、`vshadowinfo` 报版本 1 且字段更少。
- **Transportable 快照**：跨机导入的 shadow copy 带 `Transportable` 属性，差异区可能不在本卷；判据是 catalog 有记录但本卷差异区为 0 字节，需要在源卷或导入包中找 `.vhd`/差异文件。
- **硬件 VSS provider**：差异区由阵列维护，卷上只有占位；判据是 `vssadmin list providers` 出现非 Microsoft 提供者，文件系统层看不到大差异区。
- **快照被删但 catalog 残留**：`vshadowinfo` 能列出 store 但 `vshadowmount` 挂载为空；判据是 catalog 记录的时间存在、差异区 MFT 记录已释放。
- **差异区循环覆盖**：老块被新快照复用，旧文件出现"半新半旧"；判据是同一文件不同块的时间戳跨度异常、内容内部不自洽。
- **虚拟机快照混淆**：`.vmdk`/`.vhdx` 的 snapshot 链与 NTFS VSS 是两层不同机制；判据是镜像里同时有 `*-000001.vmdk` 与 `System Volume Information`，必须先合并磁盘链再解析 VSS。
- **BitLocker 加密卷**：卷级加密后差异区也是密文；判据是卷头有 `-FVE-FS-` 签名，需先 `dislocker` 解锁，密钥可能来自内存镜像。
- **ReFS 卷**：ReFS 的 VSS 实现与 NTFS 不同，部分版本不生成传统差异区；判据是 `fsstat` 报 ReFS 且 `System Volume Information` 里没有 16 KiB 对齐的大文件。
- **策略禁用 VSS**：组策略关闭系统保护后服务仍可能在跑；判据是 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore\DisableSR=1` 且无 catalog 更新。
- **只给了单文件而非整卷**：没有差异区就无法挂载，只能对单文件做时间戳与内容分析；判据是文件不带 NTFS 元数据、无 MFT 记录号。
- **共享块未释放**：删快照后差异区大小不降；判据是 `vssadmin list shadowstorage` 的 Used 远大于剩余 catalog 条目所需空间，且 `$Bitmap` 释放簇数少于预期。
- **第三方脚本删除**：走 COM/WMI 而非 `vssadmin`；判据是 4688 命令行里出现 `Win32_ShadowCopy`、`.Delete()` 或 `Invoke-CimMethod`，父进程为 `cscript.exe`/`powershell.exe`。

## 工具与脚本模板

- `mmls disk.dd`：列出分区表与偏移，VSS 操作的所有 `-o` 都来自这里。
- `fsstat -o <off> disk.dd`：确认 NTFS 版本、簇大小、`$MFT` 位置，簇大小决定雕复对齐。
- `vshadowinfo -o <off> disk.dd`：离线枚举 store，输出创建时间、属性、卷大小。
- `vshadowmount -o <off> disk.dd /mnt/vss`：把每个 store 挂成原始卷文件，后续交给 TSK/ntfs-3g。
- `fls -r -o 0 /mnt/vss/vss1`：递归列目录，`-r` 必须加，否则只看根。
- `icat -o 0 /mnt/vss/vss1 <inode>`：按 inode 导出文件，适合脚本批量。
- `ntfs-3g -o ro,norecover,loop /mnt/vss/vss1 /mnt/snap1`：只读挂载，`norecover` 防止回放日志改镜像。
- `vssadmin list shadows /for=C:`：在线枚举，输出含 `GLOBALROOT` 设备号。
- `diskshadow /s expose.txt`：脚本化暴露盘符，适合批量取证。
- `Get-CimInstance Win32_ShadowCopy`：结构化字段，便于按时间排序。
- `esentutl /y <db> /vss /d <out>`：用 VSS 复制被 ESE 独占的数据库。
- `blkls -o <off> disk.dd > unalloc.bin`：导出未分配空间用于雕复。
- `fsutil file queryextents "C:\System Volume Information\{3808876b-...}"`：在线看差异区真实落盘区段。
- `ntfsls -f <off> disk.dd 'System Volume Information'`：不挂载也能列出 ACL 保护目录，失败时加 `-F` 忽略大小写。
- `ntfscat -f <off> disk.dd '<inode>' > out.bin`：按 inode 直接导出 catalog 或差异区，适合脚本批处理。
- `reglookup -p 'ControlSet001/Services/VSS' SYSTEM`：离线读注册表，确认 VSS 服务与策略是否被人为改过。
- `hivexsh SYSTEM`：交互式逛 hive，配合 `ls`/`cat` 快速定位 `SystemRestore` 相关键。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。用途：在原始卷/未分配空间里定位 VSS 差异区文件的 MFT 记录候选，
# 输出候选偏移，供 icat 或 dd 进一步提取。
import re, sys

NAME = "{3808876b-c176-4e48-b7ae-04046e6cc752}"
NEEDLE = NAME.encode("utf-16-le")          # MFT 的 $FILE_NAME 属性用 UTF-16LE 存名
FILE0 = b"FILE"                            # MFT 记录签名 FILE0/FILE*
BLOCK = 16 * 1024

def scan(path, chunk=8 * 1024 * 1024):
    hits = []
    with open(path, "rb") as fh:
        base, carry = 0, b""
        while True:
            buf = fh.read(chunk)
            if not buf:
                break
            data = carry + buf
            for m in re.finditer(re.escape(NEEDLE), data):
                pos = base + m.start() - len(carry)
                # 回退到最近的 1024 对齐处找 FILE0，定位 MFT 记录起点
                rec = (pos // 1024) * 1024
                fh.seek(max(rec - 1024, 0))
                head = fh.read(1024)
                ok = head[:4] == FILE0
                hits.append((pos, rec, ok, (pos // BLOCK) * BLOCK))
            carry = data[-len(NEEDLE):]
            base += len(buf)
    return hits

if __name__ == "__main__":
    for pos, rec, ok, blk in scan(sys.argv[1]):
        print(f"name@{pos:#x} mft_candidate={rec:#x} sig_ok={ok} block16k={blk:#x}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `vshadowinfo` 说没有 store，但目录里明明有大文件 | 差异区被截断或 catalog 版本不认识 | 先 `fls` 导出文件，再用 `pyvshadow` 直接打开差异区 |
| 挂载成功但目录树是空的 | 挂到错误 store，或位图损坏导致块全读成当前卷 | 用创建时间对齐 store，逐块校验 `$MFT` 是否可读 |
| `icat` 出来的文件哈希与已知明文不符 | 取到的是快照后拷贝的块 | 按块位图判断该文件块是否在快照前已拷贝 |
| 快照里看到的是密文 | 快照晚于加密 | 往前找更早 store，或转回收站/雕复 |
| `vssadmin` 时间与 `wmic` 时间差 8 小时 | 前者本地时区渲染，后者带偏移 | 一律按 FILETIME 存 UTC，展示时再转换 |
| 差异区大小远小于卷大小 | 写时复制，只有变更块进差异区 | 不要据此判断快照不完整 |
| `mklink` 建好目录但访问被拒 | 需要 `SeBackupPrivilege` | 用 `diskshadow expose` 拿盘符，或提升权限 |
| 快照删除后雕复命中率极低 | SSD TRIM 或 `cipher /w` 清零 | 提前声明内容不可恢复，只做时间线 |
| 差异区 `dir` 显示等于卷大小 | 稀疏文件的逻辑长度 | 用 `fsutil file queryextents` 看真实占用 |
| 挂载后文件名全是乱码 | 用了错误 code page 或位图损坏 | 换 `ntfs-3g` 挂载并用 `ls -b` 看原始字节 |

- 验证：`vshadowinfo` 输出的 store 数必须与 `System Volume Information` 中差异区块位图能覆盖的 store 数一致，才算枚举完整。
- 验证：`icat` 导出文件的 SHA-256 与预期明文一致，且该文件的 `$STANDARD_INFORMATION` 修改时间早于快照创建时间，才算取到了"真旧版"。
- 验证：`$UsnJrnl` 里存在对应 `{3808876b-...}` 的 `FILE_DELETE` 记录，且时间与 Volsnap 事件或 4688 记录吻合，才算证明快照被删。
- 验证：雕复出的块必须能拼成完整文件（头部签名 + 长度字段自洽 + 哈希可校验），才算有效恢复，单块命中不算。
- 验证：时间线中快照创建时间与文件修改时间的先后关系必须与 catalog 排序一致，出现矛盾说明用了错误的 store 编号。
- 验证：`vshadowmount` 挂出的每个 store 都必须能在 `$MFT` 里找到对应的大小与修改时间，否则说明差异区与 catalog 不配套。
- 验证：雕复出的差异区块若声称属于某快照，块内偏移换算回卷偏移后必须落在该快照的位图范围内，越界即假阳性。

## 进阶方向

- 手写 catalog 解析器：按 libvshadow 的格式文档逐字段读 GUID/FILETIME/属性位，与 `vshadowinfo` 输出做逐字节比对，验证自己对版本差异的理解。
- 差异区位图的独立重建：只拿到差异区文件、丢失 catalog 时，尝试从前 16 KiB 的位图区反推 store 边界，这是"catalog 被删但差异区还在"场景的唯一出路。
- 与 `$LogFile` 联动：VSS 创建/删除差异区会产生元数据事务，解析 `$LogFile` 的 redo/undo 记录可以还原 catalog 的旧状态。
- 量化恢复窗口：用 `$UsnJrnl` 的变更速率估算差异区写满时间，与 Volsnap 事件 25 对照，给出"某快照还能活多久"的可验证模型。
- 跨卷 VSS：Server 的 transportable shadow 会把多个卷的快照打包，研究导入包的 `.vhd` 与 catalog 的映射关系。
- 自动化流水线：把 `vshadowmount` + `fls` + 关键字 grep 封成一条命令，对 CTF 里 3–5 个 store 的全盘扫描控制在分钟级。
- 快照伪造检测：对比 catalog 里的创建时间与差异区文件 `$STANDARD_INFORMATION` 的写入时间，后者早于前者说明快照被人工拼装过。
- `$LogFile` 回放：catalog 被删后仍可从日志事务里恢复上一版目录项与文件大小，为雕复圈出精确范围。
- ACL 变更对齐：快照会带出旧 ACL，可用它判断"权限被改过"发生在上一个恢复点之前还是之后。

## 参考来源

- Microsoft Learn：vssadmin 命令参考 https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin （访问于 2026-12-13）
- Microsoft Learn：diskshadow 命令参考 https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskshadow （访问于 2026-12-13）
- Microsoft Learn：Volume Shadow Copy Service 门户 https://learn.microsoft.com/en-us/windows/win32/vss/volume-shadow-copy-service-portal （访问于 2026-12-13）
- libyal/libvshadow 项目与 wiki 中的 VSS 格式说明 https://github.com/libyal/libvshadow （访问于 2026-12-13）
- SleuthKit fls 手册 https://www.sleuthkit.org/sleuthkit/man/fls.html （访问于 2026-12-13）
- SleuthKit icat 手册 https://www.sleuthkit.org/sleuthkit/man/icat.html （访问于 2026-12-13）
- plaso/log2timeline 项目（时间线整合）https://github.com/log2timeline/plaso （访问于 2026-12-13）
