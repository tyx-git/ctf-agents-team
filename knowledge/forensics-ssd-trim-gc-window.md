---
title: "CTF Forensics - SSD TRIM、GC 与 secure erase 的恢复窗口"
categories: ["forensics"]
topics:
  - "TRIM/discard 的语义边界：LBA 映射失效与 NAND 擦除分离"
  - "Windows 与 Linux 上 TRIM 生效状态的取证采集点"
  - "读回值与 $Bitmap、文件系统的三类矛盾"
  - "主控 GC、写放大与 OP 区对物理恢复窗口的影响"
  - "SATA security erase、NVMe format 与 sanitize 的厂商差异"
signals:
  - "`fsutil behavior query DisableDeleteNotify` 返回 0，且卷为 NTFS"
  - "`lsblk -D` 显示非零 DISC-GRAN 与非零 DISC-MAX"
  - "`$Bitmap` 标记空闲的簇在镜像中整段为 0x00，跨越 GB 级连续区间"
  - "已删文件的 data run 指向的簇读回全 0x00 或全 0xFF"
  - "SMART 的 Total_LBAs_Written 远高于文件系统侧统计的写入量"
  - "镜像长度小于 `blockdev --getsz` 报告的扇区数"
  - "`Optimize-Volume -Analyze` 输出 ReTrim 可用，但卷已启用了删除通知"
  - "qcow2 转 raw 后出现大段零洞，虚拟磁盘未实际扩容"
load_when: "在 SSD 或虚拟磁盘镜像上做删除恢复、雕复整盘零命中、或需要判断 TRIM 是否已把证据擦掉并估算窗口时加载"
---

# CTF Forensics - SSD TRIM、GC 与 secure erase 的恢复窗口

> **适用版本**：Windows 7 至 Windows 11 24H2/25H2（NTFS 与 ReFS）、Linux 内核 4.x 至 6.x 的 fstrim/blkdiscard、NVMe 1.3 至 2.0 规范、ATA-8 至 ACS-4
> **最后更新**：2026-12-14
> **覆盖**：TRIM 语义与两个恢复窗口、TRIM 状态的采集点、读回值矛盾的判读、GC 与 OP 的窗口估算、三类 secure erase 的实现差异
> **参考**：Microsoft 的 Optimize-Volume 与 fsutil behavior 文档、util-linux 的 fstrim/blkdiscard/blockdev 手册、NVMe 规范、NIST SP 800-88 Rev.2
> **边界**：只写"删除后哪些层还能恢复、窗口何时关闭"，雕复的基本流程见 `forensics-file-carving`，分区与卷组的物理布局见 `misc-disk-forensics`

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

SSD 上的"删了就没"是被夸大的说法。先分清是"LBA 读不回来"还是"NAND 上还在"，两者的结论差一个数量级。

| 看到 | 说明 |
| --- | --- |
| `fsutil behavior query DisableDeleteNotify` 返回 0 | 删除通知（TRIM）已启用，删除会向设备下发 unmap |
| 返回 1 且卷是 NTFS | TRIM 被关掉，删除后簇内容原样保留，恢复窗口不因 TRIM 关闭 |
| ReFS v2 卷且未改过注册表 | 该文件系统默认禁用 delete notification，删除的数据仍留在盘上 |
| `lsblk -D` 的 DISC-GRAN 为 0 | 设备不支持或未暴露 discard，TRIM 无从下发 |
| `DISC-MAX` 只有几 MB 甚至更小 | 单次 discard 有上限，大范围删除会被拆成多次 |
| `$Bitmap` 空闲但簇读回全 0x00 且连续跨越 GB | 已被 TRIM 生效并回收，LBA 层基本无望 |
| `$Bitmap` 空闲但簇里仍是完整文件内容 | TRIM 未下发或未生效，直接走常规雕复 |
| 簇读回全 0xFF | 部分厂商对已擦除块返回 0xFF，与 0x00 同等含义 |
| SMART 的写入量远高于文件系统统计 | 存在写放大，GC 已在高频工作，物理窗口更窄 |
| 镜像长度小于设备声明的容量 | 采集时截断或虚拟盘未扩容，尾部证据缺失 |

关键一步是别把"读回零"直接解释成"数据被安全擦除"。零值可能来自 TRIM 后的映射失效、来自显式写零、也可能来自稀疏文件未初始化的尾部。三者在 `$Bitmap` 与 `$MFT` 里的旁证完全不同。

## 核心知识点

### 两个窗口必须分开：LBA 映射失效与 NAND 擦除

这是整篇的核心区分，混在一起就会得出错误结论：

| 窗口 | 关闭条件 | 关闭后还能拿到什么 | 取证手段 |
| --- | --- | --- | --- |
| LBA 窗口 | 主控收到并处理 discard/deallocate，映射项被置无效 | 按 LBA 读只能得到 0x00 或未定义值 | 读镜像、`dd`、文件系统层 |
| 物理窗口 | GC 把仍含有效页的块搬空，随后块擦除 | 物理页内容消失 | 芯片级读取、厂商工具、原始 NAND 转储 |
| 中间态 | 映射已无效，但块尚未被 GC 擦除 | 物理页仍有数据，但 FTL 不再把该 LBA 指过去 | 需要重建 FTL 或直接扫物理页（重） |

因此"TRIM 后能否恢复"取决于问的是哪一层：LBA 层几乎立刻关闭，物理层要等 GC 轮到这个块才关闭，而中间态往往持续数小时到数周（取决于写入量）。CTF 若给的是逻辑镜像，讨论物理层没有意义；若给的是芯片转储，LBA 层早就没用了。

厂商对"已 deallocate 的 LBA"读回值没有统一规定，0x00、0xFF、上一次写入的内容都合法。这正是第 10 行判据要靠旁证而非读回值本身的原因。

### TRIM 状态的采集点：五个地方都要看

TRIM 是"配置 + 能力 + 定时任务"三者叠加的结果，只看一处会误判：

| 采集点 | 命令 | 读什么 |
| --- | --- | --- |
| Windows 卷级开关 | `fsutil behavior query DisableDeleteNotify` | 0=启用，1=禁用；NTFS 默认启用 |
| 文件系统挂载选项 | `mount \| grep discard`、`/etc/fstab` | `discard` 表示连续 TRIM，缺省则靠定时批处理 |
| 定时任务 | `systemctl list-timers fstrim.timer` | 批处理 TRIM 的最近与下次执行时间 |
| 设备能力 | `lsblk -D`、`blockdev --getdiscardzeroes` | DISC-GRAN/DISC-MAX 是否非零，是否支持零值化 discard |
| Windows 优化调度 | `Optimize-Volume -Analyze`、`Get-Volume` | ReTrim 是否可用，上次优化时间 |

两侧输出只要出现 `NTFS DisableDeleteNotify = 0` 与 `DISC-MAX` 非零，就说明链路已开启；`DISC-ZERO` 为 0 表示设备不保证"discard 后读回零"，此时读回旧数据是合法行为，不能据此判断 TRIM 未生效。

Windows 上的批处理路径是"优化驱动器"计划任务，`defrag.exe /L` 会触发 retrim；Linux 上是 `fstrim.timer`（通常每周）。批处理意味着从"删除"到"TRIM 真正下发"之间存在一段延迟窗口，这段时间里簇内容通常完好——这是 CTF 最常被利用的窗口。

ReFS 的差异必须单独记住：ReFS v1 默认启用删除通知，ReFS v2 默认禁用。同样是"现代文件系统"，v2 卷上删掉的文件反而更容易恢复。

### 读回值、$Bitmap 与文件系统的三类矛盾

| 矛盾形态 | 含义 | 处置 |
| --- | --- | --- |
| `$Bitmap` 空闲、簇内容完整 | TRIM 没下发，或设备忽略 discard | 常规雕复，恢复率接近机械盘 |
| `$Bitmap` 空闲、簇全零但 `$MFT` 有已删记录 | TRIM 已生效，元数据还在 | 只能做元数据级结论（文件名、大小、时间） |
| `$Bitmap` 已分配、簇内容全零 | 稀疏文件或未初始化尾部，不是 TRIM | 读 `$MFT` 的 initialized size，尾部即前身数据 |
| 卷内零区与 `$MFT` 时间线对不上 | 零值是写入时产生的，不是删除时 | 把零区边界与 USN 的写入事件对齐 |
| 镜像里 `$MFT` 正常但所有数据簇都零 | 逻辑镜像被"零填充"过 | 采集流程有问题，重做镜像而非继续分析 |

第三行是纯软件层的陷阱，与 SSD 无关。第四行则提示：零区的"形状"能反推是谁清的——TRIM 清理以 LBA 范围为单位，边界通常落在分区或大块对齐处；显式写零的边界往往贴着文件大小。

### 主控 GC、写放大与 OP 区：物理窗口怎么估

GC 的工作方式是：把若干块里的有效页读出、写进新块，然后擦除旧块。只有"块内已无有效页"时擦除才会发生，所以 deallocate 之后物理数据能活多久，取决于该块里其它页何时失效、以及主控何时需要空闲块。

可用的粗略估算（只用于排序，不要当精确值）：

```text
剩余可写入量 ≈ (OP 容量 + 当前空闲块容量) × 每块擦写寿命余量
窗口时长 ≈ 剩余可写入量 ÷ (主机写入速率 × 写放大系数 WAF)
```

其中 OP 通常为原始容量与用户容量的差额（消费级常见 7% 左右，企业级更高），WAF 在顺序写下接近 1、随机小写下可到 2 至 4 以上。SMART 能给出实测输入：`nvme smart-log` 的 `data_units_written` 与 `percentage_used`，SATA 侧看 `Total_LBAs_Written`（ID 241）与 `Media_Wearout`。

量级演示（只为说明各参数如何影响结论，不是精确预测）：

```text
空闲块容量 ≈ OP 35 GB + 未分配 15 GB = 50 GB
主机写入速率 = 20 MB/s，WAF = 2.5（随机小写）
等效消耗速率 = 20 × 2.5 = 50 MB/s
窗口 ≈ 50 × 1024 / 50 ≈ 1024 秒 ≈ 17 分钟
```

把写入速率换成 5 MB/s、WAF 换成 1.2，窗口立刻变成 2 小时以上。这正是 CTF 里"删完立刻断电"与"删完继续跑负载"两类镜像的差别来源。

这个估算的用途不是算准小时数，而是判断"CTF 给的时间线是否自洽"：若镜像显示删后主机又写了数十 GB，而设备 OP 只有几 GB，那么"物理层仍可恢复"的设定就不成立，题面要么给了额外证据，要么结论本来就在元数据层。

### secure erase 的三种实现与厂商差异

| 路径 | 命令/命令字 | 实际动作 | 可恢复性 |
| --- | --- | --- | --- |
| ATA SECURITY ERASE UNIT | `hdparm --security-erase` | 主控按固件策略擦除全部用户区 | 通常不可恢复；增强版还会擦除缓存与前次残留 |
| ATA ENHANCED ERASE | `hdparm --security-erase-enhanced` | 在普通擦除基础上覆盖更彻底的区域 | 更难恢复，但耗时与失败率更高 |
| ATA SANITIZE | `hdparm` 的 sanitize 系列选项 | 块擦除/覆盖/加密擦除三种动作 | 取决于所选动作 |
| NVMe Format NVM | `nvme format` 的 SES 字段 | `001b` 用户数据擦除、`010b` 加密擦除 | 用户数据擦除后物理页被重建；加密擦除取决于密钥是否销毁 |
| NVMe Sanitize | `nvme sanitize` | Block Erase / Overwrite / Crypto Erase | Crypto Erase 最快，密钥销毁即不可解 |
| 自加密盘（SED/OPAL） | 厂商工具或 `sedutil` | 销毁媒体密钥（MEK） | 等于加密擦除；密钥一旦丢失，任何物理读取都是密文 |

先探能力再决定路径（下面第三条是破坏性命令，分析机上只能对副本执行）：

```bash
hdparm -I /dev/sda | grep -i -E "erase|sanitize|frozen"
nvme id-ctrl /dev/nvme0n1 | grep -i -E "sanitize|format"
nvme format /dev/nvme0n1 --ses=1     # SES=1 即用户数据擦除，破坏性
```

`hdparm -I` 里若出现 `Security: frozen`，说明 BIOS/驱动已锁住安全命令，必须热插拔或换接口才能解锁；这一步是"为什么命令执行失败"的常见答案。

两个容易踩的点：

1. **"secure erase 成功"不等于"所有副本消失"**。主控缓存（DRAM/SLC 缓存区）、坏块重映射表、以及被固件标记为坏块的区域，可能不在擦除范围内。企业盘与部分消费盘的固件保留区就是这类黑区。
2. **NVMe 的 crypto erase 只销毁密钥，不擦数据**。若密钥被平台密钥管理器备份、或从断电前的内存里拿到，数据仍可解——这正是取证方要抢在销毁前做内存镜像的原因。

NIST SP 800-88 的处置分级在这里有用：Clear（覆盖）对 SSD 被认为不足，因为地址重映射让主机无法确认覆盖到了所有物理块；Purge 才要求 secure erase/sanitize 或加密擦除。Rev.1 已于 2025-09-26 被 Rev.2 取代，引用时注意版本。

### 检测侧补洞：TRIM 之后还剩什么

TRIM 只影响数据簇，元数据与旁证都还在：

1. `$MFT` 的 `$FILE_NAME` 与时间戳：TRIM 不碰 MFT，文件名、大小、四个时间戳原样保留，直到 MFT 记录被重用。
2. `$UsnJrnl:$J`：删除事件的序列号与时间，能给出"何时删"。
3. 卷事件与计划任务：Windows 的优化记录、`fstrim.timer` 的执行日志，能给出"何时 TRIM"。
4. SMART：写入量、通电次数、`percentage_used`，能给出设备侧的"删后活动量"。
5. 应用层副本：缩略图缓存、Jump List、回收站 `$I/$R`、pagefile。
6. 其它介质：备份、快照、云同步副本——TRIM 管不到它们。

所以 SSD 题目的正解经常不是"恢复文件"，而是"用元数据与设备计数证明文件存在过、何时被删、以及删除后设备又被写了多少"。这条结论同样需要多源交叉，不能只靠一个 SMART 计数器。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| NTFS 删除通知（Windows 7 起默认启用） | 删除即向设备下发 unmap，LBA 窗口立刻关闭 | 仍默认启用；`DisableDeleteNotify=1` 才会关闭 |
| ReFS v1 启用 / ReFS v2 禁用删除通知 | v2 卷删除后数据留在盘上 | 仍按此默认值，可用注册表覆盖，改后在下一次 unmap 生效 |
| `discard` 挂载选项与 `fstrim.timer` | 连续 TRIM 与批处理 TRIM 的窗口差别很大 | systemd 默认提供 weekly 定时器，发行版是否启用不一 |
| `Optimize-Volume -ReTrim` / `defrag /L` | Windows 侧批处理 retrim | 仍随系统提供，`-Analyze` 可只读判断 ReTrim 能力 |
| ATA SECURITY ERASE / SANITIZE | 老设备仍有，且实现差异大 | 仍可用；USB 桥接常吞掉这些命令 |
| NVMe Format（SES）与 Sanitize | 现代 NVMe 的标准擦除路径 | NVMe 1.3 起稳定，2.0 增补管理接口 |
| SED/OPAL 加密擦除 | 销毁 MEK，速度与容量无关 | 仍依赖厂商工具与 `sedutil`，解锁状态影响可执行性 |
| NIST SP 800-88 Rev.1 | 旧版处置分级 | 2025-09-26 撤下，由 Rev.2 取代，引用旧版会显得材料过时 |
| 3D TLC/QLC 的高 WAF | 随机写放大更高，GC 更频繁 | 物理窗口进一步缩短，估算时不要把 WAF 取 1 |

一句话结论：2026 年还把"SSD 删除等于安全擦除"当成前提的题面，与"SSD 删除后必然可恢复"一样不准确；真正的判据是 TRIM 配置、`$Bitmap` 与读回值的三角关系。

## 攻击链与解题流程

### Step 1 采集卷与设备能力

**目的**：先确认设备是否支持 discard、卷在哪个物理盘上、TRIM 是否被暴露，避免把"设备不支持"当"数据已擦除"。

**命令**：

```powershell
Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, Size
Get-Volume | Where-Object DriveLetter | Select-Object DriveLetter, FileSystemType, Size
Get-PhysicalDisk | Get-Disk | Get-Partition | Get-Volume
```

```bash
lsblk -D -o NAME,DISC-ALN,DISC-GRAN,DISC-MAX,DISC-ZERO
blockdev --getdiscardzeroes /dev/nvme0n1
```

**失败分支**：

- `MediaType` 显示 Unspecified：虚拟盘或 RAID 卷常见，转 Step 2 从挂载选项与定时器判断。
- `DISC-GRAN` 为 0：设备不支持 discard，删除后的簇内容应完好，直接走雕复。
- 拿不到物理盘映射：用 `Get-Partition` 的 DiskNumber 与 `Get-Disk` 的 SerialNumber 人工对齐。

### Step 2 确认 TRIM 是否真的生效

**目的**：区分"配置启用"与"已经执行"，前者只是可能性，后者才关闭窗口。

**命令**：

```powershell
fsutil behavior query DisableDeleteNotify
Get-ScheduledTask -TaskName ScheduledDefrag | Get-ScheduledTaskInfo
Optimize-Volume -DriveLetter C -Analyze -Verbose
```

```bash
findmnt -no SOURCE,OPTIONS /
systemctl list-timers fstrim.timer --all
journalctl -u fstrim --since "-30 days" --no-pager
```

**失败分支**：

- 无 `journalctl` 记录：发行版未启用 timer，改查 `cron.d` 或 `anacron` 里的 fstrim 条目。
- `DisableDeleteNotify` 报错：该卷不是 NTFS/ReFS，改用挂载选项判断。
- 卷刚创建、从未删除：没有可比较的历史，结论只能是"窗口尚未被触发"。

### Step 3 比对 `$Bitmap` 与簇内容

**目的**：把"文件系统认为空闲"与"设备实际返回值"对上，确定窗口关闭到哪一层。

**命令**：

```bash
fls -o 2048 -r -d image.dd > deleted.txt
icat -o 2048 image.dd <inode> | head -c 4096 | xxd | head
blkls -o 2048 image.dd > free.bin
python zero_map.py image.dd
```

对照 `$MFT` 的 runlist 读原始簇：

```bash
dd if=image.dd bs=4096 skip=<lcn> count=<len> | xxd | head
```

**失败分支**：

- 读回全零但 `$MFT` 有内容：TRIM 已生效，停在元数据层，别继续做雕复。
- 读回全零且 `$MFT` 记录已被重用：连元数据都没了，转 Step 5 结论层。
- 样本太大导致 `dd` 极慢：用 `ddrescue` 或只按 runlist 抽样前几个簇。

### Step 4 估算物理窗口（仅当问题涉及芯片级或物理转储）

**目的**：判断"物理层仍可恢复"的设定是否自洽，避免在时间线上自相矛盾。

**命令**：

```bash
nvme smart-log /dev/nvme0n1
smartctl -A /dev/sda
```

```powershell
Get-PhysicalDisk | Get-StorageReliabilityCounter |
  Select-Object Wear, ReadErrorsTotal, WriteErrorsTotal, Temperature
```

**失败分支**：

- `data_units_written` 单位误读：它是 1000 × 512 字节为单位，不是字节。
- 虚拟盘没有 SMART：用镜像文件的 mtime 与虚拟化平台日志替代。
- 写入量巨大但 OP 极小：物理窗口结论应判"已关闭"，不要为了凑题而假设可恢复。

### Step 5 分层写结论

**目的**：把"能恢复到哪一层"写成可辩护的分层结论，而不是一句"被 TRIM 了"。

**命令**：

```bash
fsstat -o 2048 image.dd | head -20
fls -o 2048 -r image.dd | wc -l
```

结论矩阵模板：

```text
层级       | 证据                                  | 结论
元数据层   | $MFT 记录、$FILE_NAME、USN 删除事件   | 文件名/大小/时间可证
LBA 数据层 | $Bitmap 空闲且簇内容完整              | 可雕复，恢复率按碎片估
物理层     | 无芯片转储，仅有逻辑镜像              | 不适用，不要下结论
```

**失败分支**：

- 只有逻辑镜像却想谈物理层：明确写出"未采集芯片转储"，把结论限制在 LBA 层。
- 元数据与 SMART 时间线冲突：优先信元数据（可被日志交叉验证），SMART 只作旁证。
- 采集时用了写保护器但读回仍变化：检查写保护器是否真的生效，否则整份镜像的可采性都要降级。

## 常见变体与绕过

1. **批处理 TRIM 的延迟窗口**：`fstrim.timer` 每周跑一次，删除到真正下发之间内容完好，取证方常能在这段窗口里拿到完整文件。
2. **连续 TRIM**：`discard` 挂载选项让每次删除立刻下发，窗口几乎为零；同一台机器换个挂载参数，结论就反过来。
3. **ReFS v2 默认禁用删除通知**：卷上删除的文件内容留在盘上，是最容易误判为"已被擦除"的一类。
4. **只 TRIM 部分范围**：分区外、未挂载区域、以及文件系统未覆盖的 LBA 不会被 unmap，这些位置的旧数据反而更完整。
5. **虚拟化层的 discard 传递**：qcow2 的 `discard=unmap` 只让镜像文件出现空洞，宿主机未必回收，副本可能仍完整。
6. **快照与克隆**：thin provision 卷上的 TRIM 不穿透到快照层，快照里保留着删除前的完整卷。
7. **USB 桥接吞命令**：SATA 转 USB 的桥接芯片常不转发 discard 与 security 命令，设备看起来"不支持 TRIM"。
8. **写放大提前 GC**：随机小写让 WAF 升高，GC 更早轮到大块，物理窗口被压缩到小时级。
9. **加密擦除依赖密钥销毁**：NVMe crypto erase 与 OPAL 都只是丢密钥，密钥被备份或仍在内核内存里时数据可解。
10. **TRIM 后立即断电**：映射已失效但 GC 未运行，物理页内容被"冻结"，重上电后仍可能被厂商工具读出（未验证）。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `fsutil behavior` | 查/改删除通知 | `query DisableDeleteNotify`，0=启用 |
| `Optimize-Volume` | Windows 侧 retrim 与只读分析 | `-Analyze` 只读，`-ReTrim` 才下发 |
| `Get-PhysicalDisk` | 介质类型与可靠性计数 | `MediaType` 判 SSD/HDD，`Get-StorageReliabilityCounter` 取磨损 |
| `lsblk -D` | 设备 discard 能力 | 看 DISC-GRAN/DISC-MAX 是否非零 |
| `blockdev` | 扇区数与 discard 零值支持 | `--getsz`、`--getdiscardzeroes` |
| `fstrim` | 手动批处理 TRIM | `-av` 全卷；注意它会真实关闭窗口 |
| `blkdiscard` | 整设备 discard | 破坏性操作，分析机上只在副本上跑 |
| `hdparm` | ATA security 与 identify | `--security-erase`、`-I` 看特性位 |
| `smartctl` | SATA SMART | `-A` 看 241 Total_LBAs_Written |
| `nvme` | NVMe 管理 | `smart-log`、`id-ctrl`、`format`、`sanitize` |
| `qemu-img` | 虚拟盘转换与探测 | `info` 看 discard 支持，转 raw 时注意空洞 |
| `ddrescue` | 大批量镜像 | 断点续采，比 `dd` 更适合坏盘 |

只读采集脚本（汇总 TRIM 链路的配置与执行证据，不含任何写操作）：

```powershell
<# 只读：汇总 TRIM/discard 链路证据，不调用 defrag/fstrim 等写操作 #>
$report = [ordered]@{}
$report['DisableDeleteNotify'] = (fsutil behavior query DisableDeleteNotify) -join '; '

$report['PhysicalDisks'] = Get-PhysicalDisk |
    Select-Object DeviceId, FriendlyName, MediaType, BusType,
                  @{n = 'SizeGB'; e = { [math]::Round($_.Size / 1GB, 1) } }

$report['Volumes'] = Get-Volume | Where-Object DriveLetter |
    Select-Object DriveLetter, FileSystemType,
                  @{n = 'SizeGB'; e = { [math]::Round($_.Size / 1GB, 1) } }

Get-Volume | Where-Object DriveLetter | ForEach-Object {
    $letter = $_.DriveLetter
    $out = Optimize-Volume -DriveLetter $letter -Analyze -Verbose 4>&1  # -Analyze 只读，仅报告卷是否支持 ReTrim
    '{0}: {1}' -f $letter, ($out -join ' | ')
}

$report.GetEnumerator() | ForEach-Object { '{0} => {1}' -f $_.Key, $_.Value }
```

脚本输出三块：卷级开关、设备能力、优化分析结果。三者一致才能说"TRIM 已启用并已执行"；任何一块缺失都只能写"未验证"。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把读回零当成安全擦除 | 簇全零，结论写"已彻底销毁" | 看 `$Bitmap` 与 `$MFT`：TRIM 只影响数据簇 |
| 混淆 LBA 窗口与物理窗口 | 拿逻辑镜像谈 NAND 残留 | 明确采集物是什么；没有芯片转储就不谈物理层 |
| 认为 `DisableDeleteNotify=0` 就一定已 TRIM | 配置启用但 timer 未跑 | 查 `fstrim` 日志或 Windows 优化历史 |
| 忽略虚拟盘的 discard 传递 | 镜像有空洞，宿主仍有副本 | 查 `qemu-img info` 与宿主存储层 |
| 把 `data_units_written` 当字节 | 写入量估算差 1000 倍 | 该字段以 1000 × 512 字节为单位 |
| 在分析机上跑 `fstrim`/`blkdiscard` | 证据被自己擦掉 | 只在副本上、且只在确认后可写时执行 |
| 用 `discard` 挂载参数挂镜像 | 挂载即触发 TRIM | 一律 `-o ro,noload` 或直接离线解析 |
| 把 WAF 取 1 估算窗口 | 窗口被高估数倍 | 随机写场景取 2 至 4，并用 SMART 实际写入量校正 |

## 进阶方向

- FTL 重建与芯片级读取：把原始 NAND 转储按厂商映射表还原成 LBA 视图，是"物理窗口"唯一的技术出口（未验证具体主控型号的可行性）。
- NVMe 的 `data_units_written` 与 `percentage_used` 联合建模，把窗口估算从定性推到半定量（未验证误差范围）。
- 虚拟化平台侧的证据：VMware/Hyper-V 的快照链与被丢弃块在宿主机文件系统上的残留。
- SED/OPAL 的密钥生命周期：MEK 的备份点、以及内核内存中的解锁状态（未验证）。
- 云盘与分布式存储的"删除"语义：副本数与纠删码让"擦除"在物理上更难闭环。

## 参考来源

- [Optimize-Volume | Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/storage/optimize-volume) （访问于 2026-12-14）
- [fsutil behavior | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior) （访问于 2026-12-14）
- [fstrim(8) - Linux manual page](https://man7.org/linux/man-pages/man8/fstrim.8.html) （访问于 2026-12-14）
- [blkdiscard(8) - Linux manual page](https://man7.org/linux/man-pages/man8/blkdiscard.8.html) （访问于 2026-12-14）
- [blockdev(8) - Linux manual page](https://man7.org/linux/man-pages/man8/blockdev.8.html) （访问于 2026-12-14）
- [NVM Express Specifications](https://nvmexpress.org/specifications/) （访问于 2026-12-14）
- [SP 800-88 Rev.2 Guidelines for Media Sanitization | NIST](https://csrc.nist.gov/pubs/sp/800/88/r2/final) （访问于 2026-12-14）
- [smartmontools](https://www.smartmontools.org/) （访问于 2026-12-14）
- [hdparm project page](https://sourceforge.net/projects/hdparm/) （访问于 2026-12-14）
