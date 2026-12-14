---
title: "CTF Forensics - Android 文件擦除、TRIM 与 f2fs GC"
categories: ["forensics"]
topics:
  - "f2fs 段、SIT/NAT 与 checkpoint 的落盘布局"
  - "TRIM/discard 三条下传路径与不可逆点"
  - "GC 受害者选择与写时移动留下的恢复窗口"
  - "MediaStore 回收站与 FBE 密钥销毁造成的缺口"
  - "从位图、checkpoint 与 logcat 反推擦除动作"
signals:
  - "superblock magic 0xF2F52010 正常，但目标 inode 所在段 SIT 的 valid_map 位全为 0"
  - "ckpt_flags 两侧副本都带 CP_UMOUNT_FLAG，却仍有 orphan inode 残留"
  - "同一 2 MB 段内出现 4 KB 对齐的连续 0x00 片，前后夹着旧媒体文件明文"
  - "external.db 中 is_trashed=1 且 date_expires 早于镜像采集时间，但 DCIM 下无对应文件"
  - "logcat -b events 出现 vold 的 fstrim 完成事件或 storaged 的 discard 统计"
  - "两次 checkpoint 的 checkpoint_ver 间隔极短，期间 valid_block_count 骤降"
  - "应用 cache 目录条目数骤减而目录 mtime 停留在一次会话内"
  - "文件仍可见但 open() 返回 EIO，dumpsys mount 显示 /data 的 CE 密钥不可用"
load_when: "Android f2fs 镜像出现大块清零、删除文件无法恢复或元数据互相矛盾，需要判断擦除由 TRIM、GC、回收站过期还是密钥销毁触发时加载本文"
---

# CTF Forensics - Android 文件擦除、TRIM 与 f2fs GC

> **适用版本**：Android 8.0（API 26）至 Android 16 预览版区间；f2fs 侧覆盖 Linux 4.4–6.12 内核里的 f2fs，zoned UFS 只在支持 F2FS_ZONED 的机型成立。
> **最后更新**：2026-12-14
> **覆盖**：f2fs 的 superblock/CP/SIT/NAT 结构、TRIM 的三条下传路径、GC 的受害者选择与写时移动窗口、MediaStore 回收站与 FBE 密钥销毁、从位图与日志反推擦除动作。
> **参考**：Linux 内核 f2fs 文档、FAST '15 与 ATC '24 论文、iTRIM（IEEE 2021）、AOSP f2fs-tools 与 Android 存储文档，链接见文末。
> **边界**：本文只写「擦除动作如何发生、留下什么缺口、如何反推」；单条 SQLite 记录的页级恢复见 `knowledge/mobile-android-sqlite-forensics`，系统日志段与 bugreport 缺失判读见 `knowledge/forensics-android-bugreport`。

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

| 观察到的现象 | 说明 | 下一步 |
|---|---|---|
| 镜像能过 `fsck.f2fs`，但目标 jpg 打不开，inode 号仍能查 | inode 元数据未回收，数据块已被 discard 或 GC 释放 | 转 Step 3 做段级清零图，区分整段 trim 与局部覆盖 |
| 目标段 SIT 的 `valid_map` 位全 0，`valid_block_count` 与逐段求和差出数 MB | 两次 CP 之间发生过删除 + trim，账目落在 CP 之间的窗口 | 比对 CP1/CP2 的 `checkpoint_ver` 与 `valid_block_count` |
| 4 KB 对齐的连续 `0x00`，边界正好落在 2 MB 段起点 | 典型 TRIM：整段被器件标记为空，读回全 0 | 查 `ckpt_flags` 是否带 `CP_TRIMMED_FLAG` |
| 段内旧文件明文还在，但该段 `valid` 计数已归零 | GC 已腾空该段、尚未被新数据覆盖，属于可恢复窗口 | 直接 carve，按媒体文件头尾搜索 |
| `external.db` 的 `is_trashed=1`、`date_expires` 已过，`_data` 指向的路径不存在 | 走的是 MediaStore 回收站过期清理，不是应用自删 | 查 `generation_modified` 与 MediaProvider 的删除记录 |
| `logcat -b events` 有 vold 的 `fstrim` 完成事件，时间晚于删除 | 定期 fstrim 在删除后扫过空闲块 | 用该事件时间给恢复窗口封顶 |
| 文件仍在但 `open()` 返回 `EIO`，`/data` 解密失败 | FBE 的 CE 密钥丢失，属密钥销毁而非文件擦除 | 停止按内容恢复，转向元数据与云备份 |
| `cache/` 条目数比 `files/` 少一个数量级，mtime 集中在一次会话内 | 应用层「清缓存」整目录删除，非文件级擦除 | 查 `installd` 与包名对应的 cache 路径 |
| superblock 的 `block_count` 与主区段数对不上，或镜像末尾被截 | 镜像裁剪（短读）或分区表被改，属采集侧缺口 | 与 `lsblk`/`smem` 记录对账，见变体 9 |
| `fsck` 日志出现 `Orphan` 与 `recover fsync data` 字样 | 未干净卸载，roll-forward 恢复被触发，可能复活被删文件 | 先只读解析 CP，再决定是否在副本上跑 fsck |

判据的用法是**成对**的：单看「文件没了」没有意义，必须再给出一个「元数据说它还该在」或「计数说它已被回收」的对立证据，缺口才成立。

## 核心知识点

### f2fs 的固定布局：superblock、CP 双副本与 SIT/NAT

f2fs 的取证价值在于**结构位置由 superblock 自我描述**，而不是像 ext4 那样由固定偏移推出全部。superblock 在分区起始的 0x400（1024 字节）处，首字段 `magic = 0xF2F52010`；紧随其后的 `block_count`、`seg0_blkaddr`、`cp_blkaddr`、`sit_blkaddr`、`nat_blkaddr`、`ssa_blkaddr`、`main_blkaddr` 决定了其余所有区域的起点。任何脚本都不该硬编码 CP 位置，先读 superblock 再算。

| 结构 | 位置来源 | 取证含义 |
|---|---|---|
| superblock | 固定 0x400 | 校验镜像是否被裁剪、块大小与段大小 |
| CP1 / CP2 副本 | `cp_blkaddr` 起两块 | 双副本可对比，取 `checkpoint_ver` 较大且校验通过的 |
| SIT | `sit_blkaddr` | 每段一个 entry，`valid_map` 位图 = 该段哪 512 块仍被引用 |
| SIT journal | SIT 区内 | 本 CP 周期内的段变更，含由有效变空的段 |
| NAT | `nat_blkaddr` | inode 号 → node block 映射；断链后仍可查 |
| SSA | `ssa_blkaddr` | 段摘要，记录块类型，用于判定孤儿块归属 |
| main area | `main_blkaddr` | 六类段（hot/warm/cold × node/data），GC 与恢复的主战场 |

默认参数是 4 KB 块、512 块/段、即 2 MB/段，`segs_per_sec` 默认 1。`struct f2fs_checkpoint` 里必须记住的字段是：`checkpoint_ver`（单调递增）、`valid_block_count`、`free_segment_count`、`cur_node_segno[3]` 与 `cur_data_segno[3]`（热/温/冷三条活跃段）、`ckpt_flags`、`sit_ver_bitmap_bytesize`/`nat_ver_bitmap_bytesize`、`checksum_offset`、`elapsed_time`。

`ckpt_flags` 里与反取证直接相关的是：`CP_UMOUNT_FLAG`（干净卸载，不需要 roll-forward）、`CP_ORPHAN_PRESENT_FLAG`（有未处理孤儿）、`CP_COMPACT_SUM_FLAG`（SSA 已压缩）、`CP_CRC_RECOVERY_FLAG`（校验和覆盖恢复）、`CP_TRIMMED_FLAG`（上一周期已把空闲段 trim 掉）。**看到 `CP_TRIMMED_FLAG` 且目标段 `valid_map` 全 0，基本可以把「器件级已擦」写进结论**。

未干净卸载时的 roll-forward 恢复是另一个反常识点：`f2fs_recover_fsync_data()` 会沿着 NAT journal 与 `fsync_mark` 遍历，把被 fsync 过的 dnode/data 重放到目标 dnode 块。也就是说「删完立刻断电」并不等于删干净——只要删除前的 fsync 记录还在，重放可能把内容写到新位置，反而扩大了残留面。

### TRIM 的三条下传路径与不可逆点

Android 上让块消失的路径有三条，取证结论完全不同：

1. **挂载选项 `discard`**：删除/截断时把范围挂进 discard 队列，在 checkpoint 阶段批量下发 `blkdev_issue_discard`。窗口 = 一次 CP 周期。
2. **FITRIM ioctl（`fstrim(8)`）**：扫描整卷空闲块一次性下发，Android 由 vold/storaged 在空闲维护窗口触发，调度随版本与厂商 fstab 变化。窗口 = 一次维护周期。
3. **`BLKSECDISCARD`（ioctl 0x127D）**：器件级 secure erase，是否支持取决于 UFS/eMMC 固件；`BLKZEROOUT`（0x127F）只是把 LBA 写 0，语义上不是擦除，两者在取证上必须分开写。

关键认知：TRIM 是「告诉器件这些 LBA 无效」，**器件回读全 0 还是旧数据由 FTL 决定**。所以「读回 0」只能证明文件系统层不再引用该范围，不能证明物理介质已不可恢复；反过来，读回旧数据也不能证明没发过 trim，可能只是 FTL 还没回收。

### GC 的受害者选择与「写时移动」留下的窗口

GC 不是随机擦段。f2fs 把段分成 hot/warm/cold 的 node 与 data 共六类，GC 只在同类段内挑受害者，代价函数以有效块数为主要项——有效块越少的段越先被回收。选中后，GC 把有效块搬到新的活跃段，源段整体进入 free 列表。

这里有一个常被忽略的顺序：

- GC 执行后，源段的**旧内容仍在介质上**，因为 f2fs 只是不再引用它；
- 只有当该段被再次分配写入，或在下一次 checkpoint 被 discard，旧内容才真正失去意义；
- 因此「删除 + 触发 GC」不必然抹除，而「删除 + 大量写入填满 free 段」才是高效的覆盖。

反取证一侧据此有明确的工程做法：删除后写满自由空间（或反复创建大文件），让 GC 把残留搬到新区并覆盖旧段；`gc_urgent` 在低空间/高温场景会提前触发前台 GC，等于加速这个过程。取证一侧则要看 `/sys/kernel/debug/f2fs/status`（需 root）里的 GC 段区间与 `gc_thread` 状态，作为「GC 在此期间运行」的旁证。

### 应用层擦除：MediaStore 回收站、SQLite 与缓存清理

Android 11（API 30）之后，应用删除媒体文件默认不是立即 unlink：

- `MediaStore.createTrashRequest()` 把条目移入回收站，写 `is_trashed=1` 与 `date_expires`（默认保留期以 MediaProvider 常量为准，通常 30 天）；
- 到期后由 MediaProvider 在维护窗口物理删除，这一步才真正触发文件系统的删除与后续 trim；
- `MediaStore.createDeleteRequest()` 则跳过回收站，但仍需系统 UI 的用户确认，会在 MediaProvider 留下请求记录。

对数据库侧的擦除：`PRAGMA secure_delete=ON` 会在删除时覆写被删页；`VACUUM` 重写整库、丢弃 freelist；`PRAGMA wal_checkpoint(TRUNCATE)` 把 `-wal` 截断清零。Android 系统 SQLite 是否默认开启 `secure_delete` 取决于编译选项，**未验证**时必须实测（对同一库做删除再抓页对比）。

应用缓存的清理走 `installd` 的 `clearAppCache`：保留目录本体、重写目录 mtime、删除子项。这本身就是一个可观测的「清理动作」时间戳——目录 mtime 远新于其父目录，且子项数骤减。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 挂载 `discard`（Linux 4.x 起随 checkpoint 批量下发） | 删除后块在一个 CP 周期内被 trim，恢复窗口收窄到秒级 | 仍常见于 AOSP 参考 fstab，但大量厂商改用 `nodiscard` + 定期 fstrim |
| FITRIM / `fstrim`（Android 10 起由 vold 定期调度） | 整卷空闲块一次性 trim，碎片化残留被抹掉 | 仍有效；频率与触发条件随厂商，必须以设备实测为准 |
| `BLKSECDISCARD`（0x127D） | 支持 secure erase 的器件上不可恢复 | 仅部分 UFS/eMMC 固件支持，跨平台行为差异大，需单机验证 |
| 后台/urgent GC | 搬走有效块并让源段可被覆盖，旧版本内容在搬走瞬间仍残留 | 仍是 f2fs 恢复的主要窗口，也是攻击方最常利用的「空窗」 |
| F2FS_ZONED + zoned UFS（Android 13 起部分旗舰） | GC 必须 zone 对齐，TRIM 退化为 zone reset，恢复粒度变粗 | 旗舰机型逐步铺开，中低端仍是常规块设备，二者手法不可混用 |
| MediaStore 回收站（API 30+） | 删除变成两阶段，`date_expires` 决定物理删除时间 | 默认行为，2026 年未见回退 |
| FBE + 元数据加密（Android 10 起默认） | 密钥销毁后整卷不可读，绕过一切文件级擦除 | 默认开启；`/data` 的 metadata key 丢失时连目录结构都读不出 |
| f2fs-tools 1.14 / 1.15 / 1.16 | `dump.f2fs`/`fsck.f2fs` 输出的段与位图字段随版本变化 | 必须用与镜像同代的工具，否则字段错位会得出错误的段结论 |

表里最容易被写错的是最后一行：CTF 里常见的失败不是「不会解析」，而是**用新工具读旧镜像**，把 `CP_TRIMMED_FLAG` 解释成了另一个位上。

### 检测侧：从位图、checkpoint 与日志重建擦除动作

擦除动作在四个层面留痕，缺一层就下不了结论：

1. **器件/段层**：SIT 的 `valid_map`、SSA 摘要、段内清零片的位置与对齐。
2. **文件系统层**：inode 是否回收、NAT 里 inode 号是否还被引用、目录项是否还在（目录项残留比 inode 更耐删）。
3. **应用层**：MediaProvider 的 `is_trashed`/`date_expires`/`generation_modified`、SQLite 的 freelist 与 `-wal`、应用 `cache` 目录 mtime。
4. **系统日志层**：`logcat -b events` 的 vold fstrim、`storaged` 的 UID IO 统计、`dumpsys mount` 的加密状态、`bugreport` 里的 `DF` dumpstate 段。

判「谁擦的」看顺序：应用自删会在 MediaProvider 留 `generation_modified` 变更；系统 fstrim 不留 per-file 记录；工厂重置会同时清掉 `packages.xml` 与 `/data/misc/vold` 的密钥目录。判「擦干净没」不能只看一次读回，要在同段内多点采样——FTL 的映射粒度从 4 KB 到数 MB 不等，一处读回 0 不代表整段为空。

## 攻击链与解题流程

### Step 1 固定镜像、建只读副本、记录工具版本

**目的**：把「采集」与「分析」分开，避免任何写操作污染证据；同时记下工具版本，后面解释字段时要用。
**命令**：

```bash
sha256sum data.img | tee data.img.sha256
cp data.img work.img
chmod 0444 work.img
mkfs.f2fs -V 2>&1 | head -3        # 记录本机 f2fs-tools 版本
python3 -c "import struct;f=open('work.img','rb');f.seek(0x400);print(hex(struct.unpack('<I',f.read(4))[0]))"
```

**失败分支**：magic 不是 `0xF2F52010` 说明不是 f2fs（可能是 ext4 或整卷加密的 dm 层），先 `file`/`blkid` 判类型再换方法；镜像长度不是 4096 的整数倍，先按最小公倍数补齐到副本尾部并在报告里标注，别直接改原镜像。

### Step 2 解析 superblock 与双 CP，判断是否干净卸载

**目的**：确认 `checkpoint_ver` 较大且校验通过的那份 CP，读出 `valid_block_count` 与 `ckpt_flags`，决定后续是否需要考虑 roll-forward。
**命令**：

```bash
# 只读打印两份 CP 的关键字段（按 superblock 给出的 cp_blkaddr 偏移读取）
python3 f2fs_ckpt.py work.img
# 需要更细的结构时用同代工具，参数以 -h 为准
dump.f2fs -h 2>&1 | head -20
```

**失败分支**：两份 CP 都校验失败 → 说明镜像在 CP 写入中途被截断，改用 SIT journal 反推最后一致的段状态；`CP_ORPHAN_PRESENT_FLAG` 置位但 orphan 链表为空 → 工具版本不匹配导致的位解释错误，换回同代 `f2fs-tools` 重读。

### Step 3 段级清零图，圈出候选段

**目的**：把「哪里被整段清空」画出来，把搜索范围从整卷缩到几个 2 MB 段。
**命令**：

```bash
python3 f2fs_segmap.py work.img --seg-mb 2 --max-seg 2048 > segmap.txt
grep -n "zero=100%" segmap.txt | head -20
awk '$3 ~ /zero=1[0-9][0-9]/ {print}' segmap.txt | head    # 全零段
```

**失败分支**：全卷大量段都是 100% 零 → 可能整卷被 `BLKSECDISCARD` 或采集时读了空洞（稀疏镜像），先 `du --apparent-size` 与 `ls -l` 对比实际占用；段内清零片边界不对齐 2 MB 而是对齐 4 KB → 不是整段 trim，改为逐块看 SSA。

### Step 4 在候选段内 carve 并按容器结构校验

**目的**：从被腾空但未覆盖的段里恢复媒体文件，并用容器结构（JPEG 的 `FFD9`、MP4 的 `moov`、HEIC 的 `ftyp`）验证完整性，而不是只凭文件头。
**命令**：

```bash
python3 - <<'PY'
data=open("work.img","rb").read()
i=0; hits=0
while True:
    i=data.find(b"\xff\xd8\xff", i)
    if i<0: break
    j=data.find(b"\xff\xd9", i)
    print(i, j, j-i if j>0 else -1)
    hits+=1; i+=3
    if hits>50: break
PY
```

**失败分支**：找回的文件全都尾部截断 → 说明源段只被部分覆盖，改用「按段拼接」：同一 inode 的旧数据可能分布在多个历史段，需要先解析 SSA 判定块类型；carve 出大量误报 → 加尺寸下限与 EXIF/`ftyp` 二次校验再入库。

### Step 5 三方对账并写清结论边界

**目的**：把文件系统层、应用层、日志层的三条时间线对齐，说明缺口由哪一层造成、能推到什么程度。
**命令**：

```bash
sqlite3 external.db "select _id,_data,is_trashed,date_expires,date_modified,generation_modified from files where _data like '%DCIM%' order by date_modified desc limit 20;"
adb logcat -b events -d | grep -Ei "fstrim|discard|vold" | head -30
```

**失败分支**：`external.db` 不存在或为空 → 可能 `/data/media` 未挂载或镜像只采了 `/data` 的 user 分区，改用 `find` 在镜像内定位 `external.db` 的 inode；日志层无任何 fstrim 记录 → 不能据此断言「没发生 trim」，只能写「维护窗口内未观测到」，并在结论里降级为「文件系统层证据」。

## 常见变体与绕过

1. **只 delete 不 trim**：应用 unlink 后不触发 discard，块内容长期保留；判据是 SIT `valid_map` 已清零但段内仍是明文。
2. **整卷 FITRIM**：删除后立刻 `fstrim -a`，整卷空闲块一次扫过；判据是 `CP_TRIMMED_FLAG` 与段级全零同时出现。
3. **BLKSECDISCARD 定向擦**：对含敏感文件的 LBA 区间做 secure erase；判据是该区间读回全 0 而相邻段完好，且无 SIT 记录（绕过文件系统）。
4. **GC 加速覆盖**：删除后写满自由空间逼 GC 搬迁+覆盖；判据是 `free_segment_count` 骤降后回升、`gc_urgent` 频繁。
5. **工厂重置/恢复出厂**：`/data` 重新格式化 + 密钥重生成；判据是 `packages.xml` 与 `/data/misc/vold` 同时缺失，superblock 的 `mkfs_time` 很新。
6. **MediaStore 回收站过期**：不主动删，等 30 天自动过期；判据是 `date_expires` 与采集时间的差值，且 `is_trashed=1` 保留到过期前。
7. **SQLite 安全删除**：`secure_delete` + `VACUUM` 覆写页；判据是库内 freelist 为空、旧字符串在整库 `strings` 中不出现。
8. **云同步侧删除**：本机删、云端跟着删，本地无残留；判据是 `sync` 相关的 `_modified` 字段与账号数据库，必须转向云侧审计。
9. **zoned UFS 的 zone reset**：TRIM 退化为整 zone 复位，恢复粒度为 zone 而非 4 KB；判据是清零边界对齐 zone 容量而不是 2 MB 段。
10. **镜像裁剪伪装成擦除**：只采集到分区前若干 GB，尾部全是零；判据是 superblock 的 `block_count` 远大于镜像长度。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读安全 |
|---|---|---|
| `dump.f2fs` | 按 inode 号转储 inode 与块地址 | 是（不加修复参数） |
| `fsck.f2fs -d 1` | 打印段/位图状态，诊断用 | 否，必须在副本上跑 |
| `sload.f2fs -f img /mnt/ro` | 以 FUSE 只读挂载镜像 | 是 |
| `f2fs_io` | 查询/下发 discard、GC 等 ioctl | 否（会改状态） |
| `fstrim -v /data` | 触发整卷 FITRIM | 否，破坏性 |
| `blkdiscard -s /dev/block/...` | 区间 secure discard | 否，破坏性 |
| `simg2img` | 稀疏镜像转原始镜像 | 是 |
| `binwalk` / `strings` | 段内 carve 与明文检索 | 是 |
| `sqlite3` | 查 `external.db`/`internal.db` | 是（只跑 select） |
| `adb logcat -b events -d` | 取 vold/storaged 事件 | 是 |
| `adb bugreport` | 取 `DF` 与存储状态段 | 是 |
| `tsk_recover` | 按 inode 恢复（ext4 场景对照） | 是（输出到新目录） |
| `xxd` | 定点看 4 KB 块内容 | 是 |

**只读脚本：`f2fs_segmap.py`（段级清零/熵图，不写任何文件）**

```python
#!/usr/bin/env python3
# 只读扫描：确认 superblock magic，再按段统计全零比例与首 64 KB 熵
# 用法: python3 f2fs_segmap.py work.img --seg-mb 2 --max-seg 2048
import argparse, math, struct

def entropy(buf: bytes) -> float:
    cnt = [0] * 256
    for b in buf:
        cnt[b] += 1
    n = len(buf)
    e = 0.0
    for c in cnt:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--seg-mb", type=int, default=2)     # 默认 f2fs 段 2 MB
    ap.add_argument("--max-seg", type=int, default=2048)
    args = ap.parse_args()

    with open(args.image, "rb") as f:                     # 只读打开，绝不 seek 写
        f.seek(0x400)
        magic, = struct.unpack("<I", f.read(4))
        tag = "f2fs" if magic == 0xF2F52010 else "unknown"
        print(f"# superblock magic=0x{magic:08X} ({tag})")
        seg = args.seg_mb * 1024 * 1024
        for i in range(args.max_seg):
            f.seek(i * seg)
            buf = f.read(seg)
            if len(buf) < seg:
                print(f"# 段 {i} 起镜像不足 {args.seg_mb} MB，停止")
                break
            zero = buf.count(0) * 100 // len(buf)
            ent = entropy(buf[:65536])
            print(f"seg {i:5d} off=0x{i * seg:09X} zero={zero:3d}% entropy={ent:.2f} head={buf[:8].hex()}")

if __name__ == "__main__":
    main()
```

脚本只做 `open(..., "rb")`、`seek`、`read`，不产生任何写入；段大小用参数覆盖，以免在 `log_blocks_per_seg` 非默认的镜像上误判。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 硬编码 CP 偏移 | 在非默认 `segs_per_sec`/块大小的镜像上读到的 `checkpoint_ver` 明显不合理 | 先从 superblock 取 `cp_blkaddr`，再与 `dump.f2fs` 输出交叉 |
| 把 `CP_CRC_RECOVERY_FLAG` 当成 `CP_TRIMMED_FLAG` | 误判「已被 trim」，结论全错 | 逐个 flag 位验证，或直接比对两份 CP 的 flag 差异 |
| 用新工具读旧镜像 | `valid_map` 解析出越界位序号 | 换与镜像同代的 `f2fs-tools` 重跑，结果一致才采信 |
| 把「读回 0」当成物理擦除 | 结论写成「不可恢复」，实际 FTL 未回收 | 在同段内不同偏移多点采样，并检查是否有 SIT 记录 |
| 在原始镜像上跑 `fsck` | 镜像被修复改写，哈希对不上 | 所有修复类命令只在副本上跑，且先存哈希 |
| 忽略 roll-forward 恢复 | 删完断电后被判「干净」，实际重放复活了内容 | 看 `CP_UMOUNT_FLAG` 是否缺失、`recover fsync data` 是否出现 |
| 只看文件在不在 | 漏掉「inode 已回收但目录项仍在」的残留 | 分别查 NAT、inode bitmap、目录项三处 |

## 进阶方向

1. **SIT journal 的逐条回放**：把 CP 周期内的段变更还原成「谁在什么时候腾空了哪段」，比只看最终 `valid_map` 信息量大得多（部分实现细节未验证）。
2. **FTL 映射粒度建模**：用同型号器件的 TRIM 实验结果反推映射粒度，把「读回 0」的结论量化成概率而非二值。
3. **FBE 密钥销毁的检测面**：`/data/misc/vold/user_keys` 与 KeyMint 的 key 生命周期，能否从 bugreport 反推销毁时刻（未验证）。
4. **zoned UFS 的 GC 轨迹**：zone 级 GC 与常规 GC 的受害者选择差异，会影响残留段的分布规律。
5. **跨层时间线自动对齐**：把 CP 的 `elapsed_time`、SIT journal、logcat 事件投到同一时间轴，自动标注缺口区间。

## 参考来源

- [Linux 内核文档：F2FS 文件系统](https://docs.kernel.org/filesystems/f2fs.html) （访问于 2026-12-14）
- [F2FS: A New File System for Flash Storage（FAST '15 论文 PDF）](https://web.stanford.edu/class/cs240/readings/f2fs.pdf) （访问于 2026-12-14）
- [iTRIM: I/O-Aware TRIM for Improving User Experience on Mobile Devices（IEEE 2021）](https://ieeexplore.ieee.org/document/9209165) （访问于 2026-12-14）
- [USENIX ATC '24 论文：zone/段级崩溃恢复与 checkpoint 一致性（PDF）](https://www.usenix.org/system/files/atc24-hwang.pdf) （访问于 2026-12-14）
- [F2FS 概览（双 checkpoint、roll-forward 恢复、TRIM/FITRIM）](https://en.wikipedia.org/wiki/F2FS) （访问于 2026-12-14）
- [Android 开发者文档：应用专属存储与缓存目录](https://developer.android.com/training/data-storage/app-specific) （访问于 2026-12-14）
- [MediaStore.MediaColumns（IS_TRASHED / DATE_EXPIRES / DATE_TAKEN / GENERATION_MODIFIED）](https://developer.android.com/reference/android/provider/MediaStore.MediaColumns) （访问于 2026-12-14）
- [Android 文件级加密（FBE）](https://source.android.com/docs/security/features/encryption/file-based) （访问于 2026-12-14）
- [AOSP 镜像：f2fs-tools（fsck/dump/sload 源码）](https://android.googlesource.com/platform/external/f2fs-tools/) （访问于 2026-12-14）
