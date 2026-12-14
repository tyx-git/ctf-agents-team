---
title: "CTF Misc - Sleuth Kit 与磁盘镜像分析"
categories: ["misc"]
topics:
  - "mmls 分区表解析与扇区偏移换算"
  - "fls/istat/icat 三件套定位与提取"
  - "NTFS 的 MFT、ADS 与 $UsnJrnl"
  - "ext4 inode、extent 与 journal 残留"
  - "删除恢复、slack 与未分配空间雕刻"
  - "mactime 时间线与 bodyfile 规范"
signals:
  - "file 输出为 DOS/MBR boot sector 或 GPT 分区表，附带说明含 4 个分区项"
  - "mmls 输出 Slot/Start/End/Length/Description 五列，Start 以扇区为单位"
  - "fls 行首出现 r/r * 128-128-1: 形式，星号标记已删除条目"
  - "fsstat 报 NTFS 并打印 MFT LCN、每簇字节数、卷序列号"
  - "istat 输出 $STANDARD_INFORMATION / $FILE_NAME / $DATA 属性行与四个时间戳"
  - "fls 结果里出现 file.txt:secret:$DATA 形式的备用数据流名"
  - "附件扩展名 .E01/.dd/.img/.vmdk，file 报 Expert Witness Compression Format"
  - "mmls 列表出现 000: ----- 或 002: ----- 这类未分配间隙"
load_when: "拿到磁盘/分区镜像、需要定位分区偏移、恢复删除文件、提取 ADS 或重建文件系统时间线时加载本文"
---

# CTF Misc - Sleuth Kit 与磁盘镜像分析

> **适用版本**：sleuthkit 4.11–4.12（`fls`/`istat` 输出列在 4.x 内稳定）；NTFS 3.1（Windows 10/11）；ext4 含 64bit 与 metadata_csum 特性；Autopsy 4.x
> **最后更新**：2026-12-13
> **覆盖**：分区偏移换算、三件套提取、NTFS 专有结构、ext4 inode/journal、删除与 slack 恢复、mactime 时间线
> **参考**：Sleuth Kit man pages、sleuthkit GitHub、Autopsy 文档、ext4 Disk Layout、Microsoft Change Journal 文档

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

看到以下信号即可判定镜像层级与下一步入口：

- 看到 `file disk.dd` 返回 `DOS/MBR boot sector`，说明这是整盘镜像，必须先用 `mmls` 读出分区表，直接 `fls` 只会得到乱码目录。
- 看到 `file` 返回 `Linux rev 1.0 ext4 filesystem data` 或 `NTFS`，说明这是分区级镜像（从某个分区 dd 出来），`mmls` 会报找不到分区表，此时 offset 固定为 0。
- 看到 `mmls` 里 `Start` 是四位到七位整数（如 2048、63、105906176），说明单位是扇区而不是字节，`-o` 参数也必须用扇区数。
- 看到 `mmls` 出现 `05: ----- 0 0 0 Extended`，说明存在扩展分区，逻辑分区会在后面的槽位以 `Meta` 或同序号继续列出，别把 `05` 当成数据分区。
- 看到 `fsstat -o 2048` 报 `Invalid argument` 或吐出二进制乱码，说明 offset 算错（赢了倍数或把字节当扇区），用 `fsstat -o 0` 与 `-o 2048` 对拍即可确认。
- 看到 `fls` 行首是 `r/r * 1234-128-1:`，其中 `*` 表示该条目已删除、元数据仍可读，这是恢复文件的主入口。
- 看到 `istat` 里同一个 inode 下出现两个以上 `$DATA` 属性，说明存在 ADS（备用数据流），flag 常藏在非默认流里。
- 看到 `fsstat` 打印 NTFS 的 `MFT LCN` 与 `Bytes Per Cluster`，说明可手算 `MFT 物理偏移 = 分区偏移 + MFT_LCN × 簇大小`，用于绕过 TSK 直接读 MFT。
- 看到 `icat` 输出长度为 0 或全 `00`，说明该簇已被重新分配，只能转去 `blkls` 里雕刻，不要继续在 inode 上打转。
- 看到 `mmls` 尾部有大段 `Unallocated`，说明存在未分配空间，`blkls -A` 与 `scalpel` 有活可干。

看到信号后的处置决策：

- 拿到 `.E01` 先 `ewfinfo` 看段数、采集哈希与压缩方式，再决定是否 `ewfexport -t raw` 转出，避免每步都解压。
- `mmls` 有多个候选分区 → 优先选 `NTFS`/`Linux` 描述且 `Length` 最大的那个，其余当干扰分区快速扫一遍 `fls` 即可。
- `fls -r` 报 `Cannot determine file system type` → 加 `-f ntfs` 或 `-f ext4` 显式指定，仍失败说明 offset 错。
- 只问"删了什么" → 直接 `fls -o off -r -p -d`，不要先做全盘时间线（`tsk_gettimes` 在大镜像上要跑几十分钟）。
- 命中 ADS → 用 `fls` 打印的 `inode-128-attrid` 三元组做 `icat`，不要用文件名。
- 时间线里出现 1970-01-01 → 是 crtime=0 的占位符，不是文件真的创建于 1970。
- 镜像有坏道导致 `fls` 中途退出 → 先 `ddrescue` 或 `dd conv=noerror,sync` 复制一份再做分析，别在原镜像上反复读。

按序补测清单（命中即止）：

1. `file img` + `mmls img` 确认镜像层级与分区偏移。
2. `fsstat -o <off> img` 确认文件系统类型、簇大小、inode 数量。
3. `fls -o <off> -r -p img | grep -i -E 'flag|secret|key'` 快速点名。
4. `fls -o <off> -r -p -d img` 只看删除条目。
5. `istat -o <off> img <inode>` 看属性与时间戳，确认是否值得 `icat`。
6. `blkls -o <off> -A img > unalloc.bin` 后 `binwalk`/`scalpel` 兜底。

## 核心知识点

### 分区、扇区与偏移换算

- `mmls` 输出五列：Slot（槽位号）、Start（起始 LBA，扇区）、End、Length（扇区数）、Description（`NTFS`/`Linux`/`FAT32`/`Extended`/`-----`）。
- 单位固定为扇区，传统 512 字节；`-b` 可显式指定扇区大小，GPT 恒按 512 逻辑扇区描述。
- 字节偏移 = `Start × 512`；`fls -o` 只接受扇区数，`mount -o offset=` 只接受字节数，这里最容易错一次。
- MBR 布局：0x00 引导代码 446 字节，0x1BE 起 4 个 16 字节分区项，每项 `起始 LBA` 在 +8（4 字节小端）、`扇区数` 在 +12，0x1FE 为 `55 AA`。
- GPT 布局：LBA1 为 `EFI PART` 头，分区项数组通常 128 项 × 128 字节，主表在盘首、备份表在盘尾；`mmls` 读主表，主表损坏时用 `gdisk` 从备份恢复。
- 扩展分区（`05`/`0F`）：`mmls` 把逻辑分区列为独立槽位，起始 LBA 仍需用它自己的 Start，不是链式累加。
- 镜像容器：E01 用 `-i ewf`（编译了 libewf 时可自动识别），VMDK 用 `-i vmdk`，`-i list` 列出全部支持格式；直接 `dd` 一个 E01 只会得到 `EVF` 头。
- 只读挂载做交叉验证：`mount -o ro,loop,offset=$((2048*512)) disk.dd /mnt`，挂载后再 `ls -laR` 与 `fls` 结果对拍。

```bash
mmls disk.dd
fsstat -o 2048 disk.dd | head -40
mount -o ro,loop,offset=$((2048*512)) disk.dd /mnt/img
```

### fls / istat / icat 三件套

- `fls` 常用组合：`-o` 偏移、`-r` 递归、`-p` 全路径、`-l` 长格式、`-m /` 输出 bodyfile、`-d` 仅删除、`-u` 仅未删除、`-z` 时区、`-f` 指定文件系统。
- 输出行格式为 `类型/元数据类型 [*] 元数据地址: 名称`；`*` 紧跟元数据类型表示删除，`+` 表示该条目还有 ADS 或子流。
- 类型首字母：`d` 目录、`r` 普通文件、`l` 符号链接、`v` 虚拟文件（如 `$MFT`）、`-` 未知。
- 元数据地址是三段式 `inode-attrtype-attrid`，如 `128-128-5`；`attrtype 128` 是 `$DATA`，`attrid` 区分同名多流，ADS 提取必须用完整三元组。
- `istat` 输出：inode 号、模式、uid/gid、大小、链接数、四个时间戳（m/a/c/cr）、直接块与间接块列表；NTFS 下改为属性列表（`$STANDARD_INFORMATION`/`$FILE_NAME`/`$DATA`/`$ATTRIBUTE_LIST`）。
- `icat` 按元数据地址吐内容到 stdout；`-r` 启用恢复模式（依赖文件系统残留信息拼簇链），`-s` 追加 slack 区内容。
- `ifind -d <inode>` 反查"哪个路径用了这个 inode"，`ffind -n <name>` 按名找 inode，两者常在"文件名被删但 MFT 还在"时互补。
- `dls`/`dcat`/`dstat` 是 `fls`/`icat`/`istat` 的旧别名，老 writeup 里会出现，参数语义一致。

```bash
fls -o 2048 -r -p disk.dd | head -30
fls -o 2048 -r -p -d disk.dd | grep -i flag
istat -o 2048 disk.dd 128-128-1
icat -o 2048 disk.dd 128-128-5 > ads_secret.bin
```

### NTFS：MFT、ADS 与 $UsnJrnl

- MFT 记录固定 1024 字节，签名 `FILE`（被删除时为 `FILE` 但 flags 的 in-use 位清零），记录 0 是 `$MFT`，1 是 `$MFTMirr`，2 是 `$LogFile`，3 是 `$Volume`，4 是 `$AttrDef`，5 是根目录，6 是 `$Bitmap`，7 是 `$Boot`，8 是 `$BadClus`，9 是 `$Secure`，10 是 `$UpCase`，11 是 `$Extend`。
- 常用属性类型：`0x10` `$STANDARD_INFORMATION`、`0x30` `$FILE_NAME`、`0x80` `$DATA`、`0x90` `$INDEX_ROOT`、`0xA0` `$INDEX_ALLOCATION`、`0xB0` `$BITMAP`、`0xC0` `$REPARSE_POINT`、`0x100` `$LOGGED_UTILITY_STREAM`。
- 两套时间：`$STANDARD_INFORMATION` 的四个时间随写操作更新，`$FILE_NAME` 的四个时间在重命名/移动时不更新，取证时间线以 SI 为准、FN 作"原始创建"佐证。
- ADS：同一记录下多个 `$DATA` 属性，流名即属性名；`fls` 显示 `file.txt:secret:$DATA`，`icat` 需带三元组，直接 `icat ... <inode>` 只出默认流。
- `$UsnJrnl` 位于 `$Extend` 下，含 `$J`（变更记录）与 `$Max`（元数据）；`$J` 常达数百 MB，本质是"文件名 + 变更原因 + 时间"的流水，是找回已删文件名的最后手段。
- USN 记录字段顺序：`RecordLength`、`MajorVersion`、`MinorVersion`、`FileReferenceNumber`、`ParentFileReferenceNumber`、`Usn`、`TimeStamp`、`Reason`、`SourceInfo`、`SecurityId`、`FileAttributes`、`FileNameLength`、`FileNameOffset`、文件名。
- `Reason` 常见位：`0x1` DATA_OVERWRITE、`0x2` DATA_EXTEND、`0x4` DATA_TRUNCATION、`0x100` FILE_CREATE、`0x200` FILE_DELETE、`0x1000` RENAME_OLD_NAME、`0x2000` RENAME_NEW_NAME、`0x80000000` CLOSE。
- 删除语义：记录 in-use 位清零 + `$Bitmap` 释放簇；簇未被覆盖前 `icat -r` 有机会拼回，`tsk_recover -e` 可批量尝试。
- `$LogFile` 是事务日志（按 LSN 组织），`$Secure` 存 ACL 与 `$SII`/`$SDS` 索引；CTF 里更常用的是 `$UsnJrnl`，因为它直接带文件名。

```bash
fls -o 2048 -r -p disk.dd | grep -E ':\$DATA|:\$' | head -20
icat -o 2048 disk.dd 5-144-4 > usnjrnl_J.bin
python3 -c "d=open('usnjrnl_J.bin','rb').read(); print(d[:32].hex())"
```

### ext4：inode、extent 与 journal

- 超级块在分区偏移 1024 处，magic `0xEF53`（文件里读到的是 `53 EF`）；`fsstat` 会打印 block size、inode size、inode 总数与首个 inode。
- inode 2 固定为根目录；inode size 常见 256（旧盘 128），block size 常见 4096；`istat` 的块列表按 block 号给出。
- ext4 默认用 extent 树替代间接块：extent header magic `0xF30A`，最多 4 层，叶子节点描述"逻辑块起始 + 长度 + 物理块"。
- 删除语义：inode 的 `dtime` 被置为删除时间、`i_links_count` 归零、块位图释放；数据块内容通常不清零，但会很快被复用，删除后越早镜像越好。
- `metadata_csum` 与 `64bit` 特性会让老版本 TSK 读错结构，`fls` 报 `ext2fs` 相关错误时先看 `fsstat` 的 feature flags，升级 TSK 再试。
- journal 在 inode 8，jbd2 格式；TSK 的 `jls`/`jcat` 主要面向 ext3 风格 journal，ext4 上常失败，替代是 `debugfs -R "logdump -i <inode>"`、`extundelete`、`ext4magic`。
- 时间戳精度：ext4 在 `i_*time_extra` 里存纳秒，但 `istat` 只显示秒级，排序同秒事件时不要凭它下结论。
- `ils -o off -e -m img` 列出所有 inode（`-e` 含未分配），是找"inode 还在、目录项没了"的入口。
- `fls -d` 对 ext4 常常只给空结果，因为目录项已被清零；此时走 `ils` + `icat` 直接按 inode 捞。

```bash
fsstat -o 2048 disk.dd | grep -Ei 'block size|inode size|features|volume name'
ils -o 2048 -e -m disk.dd > inodes.body
icat -o 2048 disk.dd 12 > uid12.bin; file uid12.bin
```

### 删除恢复、slack 与未分配空间

- slack 空间 = 文件最后一块中超出文件长度的字节，旧文件内容常残留在里面；`icat -s` 一次取出"文件 + slack"。
- `blkls -A` 导出未分配块，`-a` 导出已分配块，`-s` 只导 slack；输出是裸块序列，需按 block size 对齐解析。
- NTFS 的恢复上限高于 FAT：MFT 记录即使删除也保留文件名与部分 `$DATA` 运行列表；FAT 只保留目录项里的首簇，链一断就只能恢复首簇。
- 批量恢复：`tsk_recover -o off -e img outdir`（`-e` 含未分配，`-a` 仅已分配）；先小范围试，确认目录结构再全量。
- 雕刻（carving）不依赖文件系统：`scalpel`/`foremost` 按文件头尾特征切，`binwalk -e` 能拆嵌套容器；对 JPEG/PNG/PDF/ZIP 有效，对加密或压缩流无效。
- 判据优先级：`fls -d` 有记录 → 直接 `icat -r`；只有 inode → `ils` + `icat`；两者皆无 → `blkls` + carve。
- 恢复出来的文件必须校验 magic 与内部长度字段，截断的 PDF 尾部缺失很常见，可用 `qpdf --check` 或 `pdf-parser` 判断完整性。

```bash
blkls -o 2048 -A disk.dd > unalloc.bin
binwalk -e --run-as=root unalloc.bin
scalpel -c scalpel.conf -o carved/ unalloc.bin
```

### 时间线与 bodyfile 规范

- bodyfile v3 每行 11 段：`MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`，时间全部是 Unix epoch 秒。
- `crtime=0` 表示文件系统不提供创建时间（ext3/ext4 常见），`mactime` 会显示 1970，不能当真实时间。
- 生成方式：`fls -o off -m / -r img > body` 或一步到位 `tsk_gettimes img > body`；`-m` 的挂载点前缀决定时间线里的路径前缀。
- `mactime -b body -d -z UTC > timeline.csv`：`-d` 输出 CSV，`-z` 指定展示时区，`-y` 用 ISO8601 日期格式。
- 区间过滤：`mactime -b body 2026-12-01..2026-12-13`，只保留该窗口的事件，适合回答"某时刻发生了什么"。
- 四个时间的语义：mtime 改内容、atime 读、ctime 改元数据（权限/属主/重命名）、crtime 创建；Linux 的 ctime 不是创建时间，这点与 Windows 相反。
- 交叉对时：把 bodyfile 时间与 `$UsnJrnl` 的 `TimeStamp`、Windows 事件日志的 `TimeCreated` 对齐，三者一致才算证据链闭合。
- 大镜像技巧：先 `fls -r -p -m /` 出 bodyfile（一次遍历），再对 bodyfile 做多次 `mactime` 过滤，避免重复扫盘。

```bash
fls -o 2048 -r -m / disk.dd > body.txt
mactime -b body.txt -d -z UTC 2026-12-01..2026-12-13 > window.csv
tsk_gettimes disk.dd | mactime -b - -d | sort -t, -k1,1 | head
```

### E01/VMDK 与 Autopsy 的使用边界

- E01（Expert Witness Format）分卷为 `.E01`/`.E02`…，`ewfinfo` 可看采集者、采集时间、设备信息、MD5/SHA1 与压缩方式。
- TSK 通过 libewf 直接读 E01：`mmls -i ewf image.E01`；需要 raw 时 `ewfexport -t raw -f image.raw image.E01`。
- VMDK 用 `-i vmdk`；稀疏格式与快照链需要先合并（`qemu-img convert -O raw`），否则读到的是父盘快照视图。
- 完整性：分析前后各算一次 `sha256sum`，全程 `mount -o ro`，绝不写回镜像；这是报告里必须体现的步骤。
- Autopsy 是 TSK 的 GUI 前端，底层调用同一批工具，附加 ingest modules（哈希库、关键字索引、EXIF、浏览器历史、邮件解析）。
- Autopsy 的边界：批量脚本化差、对 ADS 的完整导出与 `$UsnJrnl` 深解析不如命令行灵活、案例库（SQLite）体积大且迁移麻烦。
- 实用分工：Autopsy 做初筛与出报告截图，TSK 命令行做精确提取与可复现的脚本化流程。
- `hfind` 可用官方哈希库（NSRL）快速排除系统文件，把注意力集中到用户数据上。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 磁盘格式层（MBR 与 GPT 的分区项布局、NTFS 3.1 的 MFT 与属性编号、ext4 的 extent 与删除语义）｜L2 工具实现层（sleuthkit 4.x 的 `-o` 语义与输出列、`icat` 的三元组寻址）｜L3 环境层（libewf 与 libvmdk 的编译选项、文件系统 feature flags、容器格式）｜L4 题型层（给整盘镜像定位植入 vs 给分区镜像恢复删除文件）；磁盘格式十年不动，最容易失效的是"老版 TSK 读不了新 ext4 特性"。
- **L1｜MBR 与 GPT 的分区项布局**：仍然成立。MBR 的 4 个 16 字节分区项（起始 LBA 在 +8、扇区数在 +12、结尾 `55 AA`）与 GPT 的 LBA1 `EFI PART` 头加 128 项数组都没变，`mmls` 的 Start 仍是扇区数；`-o` 只吃扇区、`mount -o offset=` 只吃字节这条换算错误到 2026 年仍是头号翻车点。
- **L1｜NTFS 的 MFT 记录与 ADS**：仍然成立。1024 字节 MFT 记录、`FILE` 签名、`$STANDARD_INFORMATION`（0x10）与 `$FILE_NAME`（0x30）与 `$DATA`（0x80）的属性编号在 NTFS 3.1 上稳定；ADS 必须用 `inode-128-attrid` 三元组喂给 `icat`，只给 inode 只会拿到默认流，这个坑与版本无关。
- **L1｜ext4 的 extent 与删除语义**：条件可用。extent header 魔数 `0xF30A`、`dtime` 置位加 `i_links_count` 归零的删除语义稳定，但 `metadata_csum` 与 `64bit` 特性会让老解析器直接读错结构；`fls` 报 ext2fs 相关错误时先看 `fsstat` 的 feature flags，再决定升级 TSK 还是换工具。
- **L2｜sleuthkit 4.11–4.12 的输出列**：仍然成立。`fls` 的"类型/元数据类型 [*] 元数据地址: 名称"格式与 `istat` 的四个时间戳在 4.x 内稳定，bodyfile v3 的 11 段字段顺序也没动；`dls`/`dcat`/`dstat` 这些旧别名仍可用，读老 writeup 时不必改写命令行。
- **L2｜`jls`/`jcat` 在 ext4 上的边界**：已失效（作为主路径）。TSK 的 journal 工具主要面向 ext3 风格 journal，ext4 上常直接失败；替代路径是 `debugfs -R "logdump"`、`extundelete`、`ext4magic`，把 `jls` 当"试一下"而不是步骤。
- **L3｜libewf 与 libvmdk 的编译选项**：条件可用。`mmls -i ewf`、`-i vmdk` 能不能用取决于打包时的 libewf/libvmdk，很多比赛镜像里的 TSK 是精简编译的，`-i list` 会少几项；遇到就先 `ewfexport -t raw` 转成裸盘，别去改 TSK 的编译参数。
- **L3｜`debugfs lsdel` 的可信度**：已失效（作为默认恢复路径）。extents 加 delayed allocation 的 ext4 上 `lsdel` 基本给空结果，这条从 ext3 时代传下来的步骤只是"尝试"；主路径应是 `grep -abo` 整盘 carving、`ils -e` 按 inode 枚举，以及备份与快照。
- **L3｜E01 与 VMDK 容器的处理顺序**：仍然成立。`.E01` 先 `ewfinfo` 看段数与采集哈希，需要 raw 时 `ewfexport -t raw`；VMDK 若有 backing file 要先 `qemu-img convert -O raw` 合并，否则 `-i vmdk` 读到的是快照视图；全程只读加分析前后各算一次 sha256，是报告里必须体现的一步。
- **L4｜题型从"恢复删除文件"迁到"定位植入与时间线"**：仍然成立。2023 年后多数题给一份整盘镜像加一个"异常持久化在哪"的问题，答案落在 `$UsnJrnl` 的 `FILE_CREATE` 记录或 bodyfile 时间线与登录日志的差集上；纯 `fls -d` 找 flag 的题仍在，但基本是三分钟题。
- **验证**：`fsstat -o <off> img | head -20` 必须打出卷标、块大小与 inode 数，`fls -o <off> img` 的路径以 `/` 开头，才算 offset 正确；再 `icat -o <off> img <inode> | file -` 的 magic 与扩展名一致、长度等于 `istat` 的 size，才算提取成功；两条都过才写报告。

## 攻击链与解题流程

### Step 1

**目的**：确定镜像层级（整盘/分区）、定位目标分区偏移与文件系统类型。
**命令**：`file disk.dd && mmls disk.dd && fsstat -o <start> disk.dd | head -30`
**失败分支**：`mmls` 报找不到分区表时按分区级镜像处理，`-o 0` 直接 `fsstat`；`fsstat` 乱码说明 offset 用了字节数，改回扇区数重算；E01/VMDK 先加 `-i ewf`/`-i vmdk`。

### Step 2

**目的**：建立完整文件清单与 bodyfile，为后续过滤和时间线准备唯一一次全盘遍历。
**命令**：`fls -o <off> -r -p -m / disk.dd > body.txt`，同时 `grep -i -E 'flag|secret|key|pass'` 快速点名。
**失败分支**：`fls` 中途因坏道退出时先 `ddrescue` 复制镜像；报未知文件系统时加 `-f ntfs`/`-f ext4`；目录树深到爆栈则去掉 `-r` 改为按目录逐层展开。

### Step 3

**目的**：聚焦删除条目、ADS 与 inode 残留，把"文件名还在但内容疑似消失"的目标挖出来。
**命令**：`fls -o <off> -r -p -d disk.dd` → `istat -o <off> disk.dd <addr>` → `icat -o <off> -r disk.dd <addr> > out.bin`；ADS 用三元组 `icat -o <off> disk.dd 128-128-5`。
**失败分支**：`fls -d` 空结果时改用 `ils -e` 直接按 inode 枚举；`icat` 输出全零说明簇已复用，转 Step 4 的未分配雕刻；ADS 提取为空说明三元组取错，用 `istat` 打印真实 `attrid`。

### Step 4

**目的**：在未分配空间、slack 与文件系统日志里找被删除/覆盖的内容。
**命令**：`blkls -o <off> -A disk.dd > unalloc.bin` → `binwalk -e unalloc.bin` / `scalpel`；ext 系再试 `jls`/`jcat` 或 `debugfs -R "logdump"`；NTFS 解析 `$UsnJrnl` 的 `$J` 流拿删除文件名。
**失败分支**：`blkls` 输出过大时按块区间分段处理（`blkls -o off -A img | dd bs=64M skip=N count=1`）；`jls` 在 ext4 上失败属常见，改 `extundelete --restore-all`；`$UsnJrnl` 流被清空时退回 `$MFT` 未使用记录里的 `$FILE_NAME`。

### Step 5

**目的**：用时间线把"谁在什么时候创建/修改/删除了什么"串成可报告的证据链。
**命令**：`mactime -b body.txt -d -z UTC > timeline.csv`，按关键字与时间窗过滤；再与 `$UsnJrnl`、事件日志、内存镜像的进程启动时间交叉验证。
**失败分支**：时间线里大量 1970 说明 crtime 不可用，改用 mtime/ctime 排序；时区导致整体偏移时统一用 `-z UTC` 重生成；时间戳被篡改时以 `$UsnJrnl` 与 `$LogFile` 的 LSN 顺序为准，不采信文件时间。

## 常见变体与绕过

- **MBR 分区表被清零**：引导代码与分区项被覆盖，`mmls` 只剩 `000: -----`；判据是 `mmls` 输出仅一行未分配，需用 `sigfind -t ntfs` 或搜索 `55 AA` 手工反推起始 LBA。
- **GPT 主表损坏**：`mmls` 报 `Invalid sector address` 或直接退出；判据是 LBA1 不是 `EFI PART`，用备份表（盘尾 LBA-1）配合 `gdisk` 重建。
- **扩展分区嵌套**：逻辑分区挂在 `05` 槽位下，直接 `fsstat -o 0` 会读成扩展分区；判据是 `fsstat` 报 `Invalid`，改用逻辑分区自己的 Start。
- **分区级镜像当整盘用**：从某分区 dd 出来的镜像没有 MBR；判据是 `mmls` 找不到分区表而 `file` 直接报 `NTFS`/`ext4`，用 `-o 0`。
- **VSS 卷影副本**：旧版本文件存在于快照里，当前卷看不到；判据是 `vshadowinfo` 列出多个 Store，`vshadowmount` 挂载后按 `HarddiskVolumeShadowCopyN` 路径取。
- **NTFS 压缩/EFS 加密**：`$DATA` 带压缩标志或 EFS 属性，`icat` 出来是压缩流或密文；判据是 `istat` 属性 flags 含 `compressed`/`encrypted`，压缩流用 `ntfs-3g` 挂载后读。
- **BitLocker/VeraCrypt 全盘加密**：`mmls` 只看到一个 `Unknown` 分区；判据是分区起始有 `-FVE-FS-` 或 VeraCrypt 头，必须先找恢复密钥（内存镜像、`$UsnJrnl`、打印文件）。
- **ext4 64bit + metadata_csum**：老版 TSK 结构解析错位，`fls` 报 `ext2fs_open` 失败；判据是 `fsstat` 能读 superblock 但 `fls` 失败，升级 sleuthkit 到 4.11+。
- **镜像被截断**：`fls` 到某 inode 后报 `read error`；判据是镜像大小不是扇区整数倍或小于 `mmls` 声明的 Length，先用 `ddrescue` 补齐。
- **多段 dd/split 镜像**：分卷未合并，`mmls` 只看到第一卷；判据是存在 `.001`/`.002` 且首卷末尾无 `55 AA`，`cat part.* > disk.dd` 合并。
- **APFS/HFS+ 镜像**：TSK 对 APFS 支持有限，`fsstat` 可能识别但 `fls` 异常；判据是 `file` 报 `Apple APFS`，改用 `apfs-fuse` 或 macOS 原生工具。
- **稀疏 VMDK**：`-i vmdk` 读到的是未合并快照；判据是 `qemu-img info` 显示有 backing file，先 `qemu-img convert` 合并成 raw。

## 工具与脚本模板

- `mmls img`：列出分区表，`-t dos|gpt|mac` 指定表类型，`-b` 改扇区大小，输出 Start 为扇区。
- `fsstat -o <off> img`：文件系统元信息（块大小、inode 数、MFT LCN、feature flags），是判断"能否继续"的第一站。
- `fls -o <off> -r -p [-d|-u] [-l] [-m /] img`：目录枚举与 bodyfile 生成，`-d` 只看删除、`-u` 只看未删。
- `istat -o <off> img <addr>`：单条目元数据，看时间戳、块列表、NTFS 属性。
- `icat -o <off> [-r] [-s] img <addr>`：按元数据地址取内容，`-r` 恢复、`-s` 带 slack，ADS 用 `inode-128-attrid`。
- `blkls -o <off> [-A|-a|-s] img`：导出未分配/已分配/slack 块，配合 carve 工具。
- `ils -o <off> -e -m img`：枚举 inode（含未分配），目录项被清后的唯一入口。
- `ifind -o <off> -d <inode>` / `ffind -o <off> -n <name>`：inode 与文件名互查。
- `tsk_recover -o <off> [-e|-a] img outdir`：批量恢复，`-e` 含未分配。
- `tsk_gettimes img`：一步生成完整 bodyfile，省掉 `fls -m` 的路径前缀处理。
- `mactime -b body [-d] [-z UTC] [区间]`：时间线渲染，`-d` CSV、`-z` 时区、`-y` ISO 日期。
- `sigfind -t ntfs|-l img`：按签名定位分区起始，分区表损坏时的救命工具。
- `ewfinfo image.E01` / `ewfexport -t raw image.E01`：E01 元数据与格式转换。
- `jls`/`jcat`（ext3 风格 journal）、`debugfs -R "logdump"`（ext4 替代路线）。
- `vshadowinfo`/`vshadowmount`（Windows 侧 VSS）、`qemu-img convert -O raw`（VMDK 合并）。

```python
#!/usr/bin/env python3
# 依赖：sleuthkit 命令行（mmls/fls/icat）；pip 无额外依赖
import re, subprocess, sys, pathlib

img = sys.argv[1]
out = pathlib.Path("carved")
out.mkdir(exist_ok=True)

def sh(*args):
    return subprocess.run(args, capture_output=True, text=True).stdout

off, desc = None, ""
for line in sh("mmls", img).splitlines():
    m = re.match(r"\s*\d+:\s+(\d+)\s+\d+\s+\d+\s+(.+)$", line)
    if m and re.search(r"NTFS|Linux|ext", m.group(2)):
        off, desc = m.group(1), m.group(2).strip()
        break
if off is None:
    sys.exit("未识别到 NTFS/ext 分区，请先手工看 mmls 输出")

print("[*] offset=%s sector (%d bytes) type=%s" % (off, int(off) * 512, desc))
rows = sh("fls", "-o", off, "-r", "-p", "-d", img)
pat = re.compile(r"^[rdlv-]/[rdlv-] \* (\S+):\s+(.+)$")
for line in rows.splitlines():
    m = pat.match(line.strip())
    if not m:
        continue
    addr, name = m.group(1), m.group(2).strip()
    data = subprocess.run(["icat", "-o", off, "-r", img, addr],
                          capture_output=True).stdout
    if b"flag" in data.lower() or b"CTF{" in data:
        (out / (name.strip("/").replace("/", "_") or addr)).write_bytes(data)
        print("[+] %s (%s) -> %d bytes" % (name, addr, len(data)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `fsstat -o 2048` 报 `Invalid argument` 或吐出乱码 | 把 `mmls` 的扇区号当字节偏移，或漏乘 512 | `-o` 只填扇区数；`mount offset=` 才乘 512 |
| `fls` 输出全是二进制噪声 | 忘记加 `-o`，直接读了 MBR 引导区 | 先用 `mmls` 拿 Start，再 `fls -o <start>` |
| 把带 `*` 的条目当正常文件 | 忽略删除标记，`icat` 后拿到空或错内容 | 先 `fls -d` 确认删除态，再用 `icat -r` |
| ADS 提取结果只有默认流 | `icat` 只给了 inode，没带 `-128-attrid` 三元组 | 从 `fls` 输出复制完整元数据地址 |
| 时间线里出现大量 1970-01-01 | `crtime=0`，文件系统不提供创建时间 | 用 mtime/ctime 排序，报告中注明 crtime 不可用 |
| 时间线整体偏移数小时 | bodyfile 是 epoch 秒，`mactime` 按本地时区渲染 | 统一加 `-z UTC` 生成，展示层再换算 |
| `tsk_recover` 没恢复出被删条目 | 没加 `-e`，或目标簇已被覆盖 | 加 `-e` 覆盖未分配区，并回到 `fls -d` 精确定位 inode |
| 直接 `dd` E01 得到 `EVF` 开头 | E01 是分段压缩容器，不是裸盘 | `ewfexport -t raw` 转出，或全程 `-i ewf` |

验证：`fsstat -o <off>` 能打印出卷标、块大小与 inode 数量，且 `fls -o <off>` 的路径以 `/` 开头，才算 offset 正确。
验证：`icat` 提取的文件 `file` 识别出的 magic 与扩展名一致，且长度与 `istat` 的 size 字段相符，才算恢复成功。
验证：`mactime` 时间线中目标事件的 mtime 晚于 crtime、且与 `$UsnJrnl` 记录时间差在秒级，才算时间戳未被篡改。
验证：`blkls` 雕刻出的文件能被对应阅读器完整打开（`pdfinfo`/`identify` 不报错），才算 carve 有效而非碎片。

## 进阶方向

- 手写 `$UsnJrnl` 解析器：按 `RecordLength` 步进解析 `$J`，统计 `FILE_DELETE` 与 `RENAME_NEW_NAME` 的配对率，验证方式是与 `fls -d` 的结果做集合比对。
- MFT 直接读取：按 `MFT LCN × 簇大小 + 分区偏移` 定位记录 0，解析运行列表（runlist）取出全表，验证方式是与 `fls` 的 inode 数一致。
- ext4 journal 重放：用 `debugfs logdump` 提取事务，重建被删除目录项，验证方式是与删除前备份的 `fls` 清单对齐。
- bodyfile 规范化：把 TSK bodyfile 转成 DFXML 或 Timesketch 可导入格式，验证方式是往返转换后时间与路径零丢失。
- 时间篡改检测：对比 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 的时间差，统计异常样本，验证方式是构造一个用 `SetFileTime` 改过时间的文件并稳定检出。
- 分区表重建：对清零 MBR 的镜像用 `sigfind` + 手工 LBA 反推重建，验证方式是重建后 `mmls` 与原始分区表逐字段一致。
- 加密容器识别：对未知分区做熵分析（`binwalk -E`）区分压缩/加密/正常文件系统，验证方式是对已知 BitLocker 卷与 NTFS 卷的熵曲线做对比。

## 参考来源

- Sleuth Kit 工具手册索引：https://www.sleuthkit.org/sleuthkit/man/ （访问于 2026-12-13）
- mmls 手册：https://www.sleuthkit.org/sleuthkit/man/mmls.html （访问于 2026-12-13）
- fls 手册：https://www.sleuthkit.org/sleuthkit/man/fls.html （访问于 2026-12-13）
- icat 手册：https://www.sleuthkit.org/sleuthkit/man/icat.html （访问于 2026-12-13）
- sleuthkit 源码仓库：https://github.com/sleuthkit/sleuthkit （访问于 2026-12-13）
- Autopsy 官方站点：https://www.autopsy.com/ （访问于 2026-12-13）
- ext4 Disk Layout：https://ext4.wiki.kernel.org/index.php/Ext4_Disk_Layout （访问于 2026-12-13）
- Microsoft Change Journal Records：https://learn.microsoft.com/en-us/windows/win32/fileio/change-journal-records （访问于 2026-12-13）
- DFXML 规范（bodyfile 转换目标）：https://github.com/dfxml-working-group/dfxml_schema （访问于 2026-12-13）
