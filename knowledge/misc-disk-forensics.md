---
title: CTF Misc - 磁盘与文件系统取证
categories: ["misc"]
topics:
  - disk image
  - partition table
  - NTFS
  - MFT
  - ext4
  - deleted file recovery
  - file carving
  - RAID reassembly
  - filesystem timeline
  - Sleuth Kit
  - AES crypt container
signals:
  - dd
  - E01
  - NTFS
  - MFT
  - ext4
  - RAID
  - carving
  - deleted files
  - Sleuth Kit
  - fls
  - mmls
  - photorec
  - $UsnJrnl
  - ADS
  - timeline
load_when: 拿到 .dd/.E01/.vmdk/.qcow2 镜像或分区/文件系统片段，需要挂载、恢复删除文件、重建时间线或重拼 RAID 时。
---

# CTF Misc - 磁盘与文件系统取证

> **适用版本**: Sleuth Kit 4.12+、libewf/ewftools、qemu-img/qemu-nbd、photorec 7.2、ext4/NTFS 现行版本
> **最后更新**: 2026-11-29
> **覆盖**: 镜像识别与挂载、MBR/GPT、NTFS（MFT/USN/ADS）、ext4（inode/journal）、删除恢复与 carving、RAID 重拼、时间线、关键词搜索
> **参考**: Sleuth Kit 手册、libewf、ext4 内核文档、DFIR-Notes、bulk_extractor

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [镜像格式与挂载](#镜像格式与挂载)
  - [分区表与偏移](#分区表与偏移)
  - [NTFS 关键结构](#ntfs-关键结构)
  - [ext4 关键结构](#ext4-关键结构)
  - [删除恢复与 carving](#删除恢复与-carving)
  - [RAID 重组](#raid-重组)
  - [嵌套镜像与加密容器](#嵌套镜像与加密容器)
  - [文件系统时间线](#文件系统时间线)
  - [关键词与内容搜索](#关键词与内容搜索)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

拿到镜像先回答：**什么格式 → 有没有分区表 → 分区从哪个扇区开始 → 文件系统是什么**。

| 观察 | 第一判断 | 第一动作 |
|---|---|---|
| `file` 报 `DOS/MBR boot sector` | 裸盘镜像 | `mmls` 看分区表 |
| 文件头 `EVF\x09\x0d\x0a\xff\x00` | E01（EWF） | `ewfmount` 挂成单文件 |
| 头部含 `KDMV`/`# Disk DescriptorFile` | VMDK | `qemu-nbd -r` 挂载 |
| 头部 `QFI\xfb` | QCOW2 | `qemu-img info` 后 `qemu-nbd` |
| 文件系统签名在偏移 1024 处 `0xEF53` | ext2/3/4 | `fsstat -o <偏移>` |
| 偏移 3 处 `-FVE-FS-` | BitLocker | 先找恢复密钥，别硬挂 |

```bash
file disk.img
qemu-img info disk.img                    # qcow2/vmdk/vhd 一把梭
mmls disk.img                             # 分区表（无分区表会报错，直接 fsstat）
fsstat -o 2048 disk.img | head -40         # 分区偏移按扇区给
```

**五分钟内必须回答**：`mmls` 输出里各分区的起始扇区？`fsstat` 认不认得出文件系统？镜像有没有被截断（`qemu-img info` 的 virtual size 与实际大小）？是否只给了单个分区而非整盘（`fls` 直接能跑就说明是分区镜像）？

**只读原则**：所有操作都加 `-r`（qemu-nbd）或 `--ro`（guestmount）或用 `losetup -r`。写一次就可能毁掉待恢复的元数据。

---

## 核心知识点

### 镜像格式与挂载

| 格式 | 识别 | 挂载方式 |
|---|---|---|
| raw/dd | 无头，直接是扇区数据 | `losetup -r -P -f disk.img` |
| E01/Ex01 | `EVF` 魔数，含分段与压缩 | `ewfmount disk.E01 /mnt/ewf` → `/mnt/ewf/ewf1` |
| VMDK | 描述符 + `KDMV` 稀疏扩展 | `qemu-nbd -r -c /dev/nbd0 disk.vmdk` |
| VHD/VHDX | `conectix` 尾部副本 | `qemu-nbd -r -c /dev/nbd0 disk.vhd` |
| QCOW2 | `QFI\xfb` | `qemu-nbd -r -c /dev/nbd0 disk.qcow2` |

```bash
# E01（libewf）
mkdir -p /mnt/ewf && ewfmount image.E01 /mnt/ewf
mmls /mnt/ewf/ewf1

# 通用块设备（qcow2/vmdk/vhd）
modprobe nbd max_part=16
qemu-nbd -r -c /dev/nbd0 image.qcow2
mmls /dev/nbd0

# raw 镜像
losetup -r -P -f disk.img          # -P 自动扫描分区
lsblk | grep loop
```

`guestmount` 一条命令穿透所有层（`libguestfs` 会自己起一个 QEMU）：

```bash
guestmount -a disk.qcow2 -i --ro /mnt/guest
guestmount -a disk.E01 -i --ro /mnt/guest      # 新版支持 E01
```

`-i` 表示自动找根分区。失败时用 `guestfish --ro -a disk.img -m /dev/sda1` 手动指定。

### 分区表与偏移

**MBR**：偏移 446 起 4 个 16 字节表项，每项 `状态(1) CHS起(3) 类型(1) CHS止(3) LBA起(4) 扇区数(4)`，偏移 510 是 `55 AA`。只有 4 个主分区，扩展分区里再套 EBR 链。

**GPT**：LBA1 是主头（`EFI PART`），含 `MyLBA`、`AlternateLBA`、`PartitionEntryLBA`、`NumberOfPartitionEntries`、`CRC32`；分区表项 128 字节/个，通常 128 个；备份头在最后一个 LBA。头部 CRC 不对说明被改过——CTF 常见「删掉分区表项但数据还在」，用备份 GPT 恢复：

```bash
gdisk -l disk.img              # 报告 primary/backup 不一致
gdisk disk.img                 # 交互：r → b（备份转主）→ w
```

`mmls` 的偏移单位是**扇区**（512 字节），而 `fls/icat/fsstat` 的 `-o` 也用扇区。混淆单位是最常见的翻车点：一个从 2048 扇区开始的分区，字节偏移是 1048576。

**隐藏分区**：分区表里没登记但文件系统签名还在（`grep -abo` 搜签名或 `testdisk` 的快速扫描）。也可以用 `binwalk -e` 直接按文件系统签名切出来。

### NTFS 关键结构

NTFS 的一切都在 `$MFT` 里。每条记录默认 1024 字节，头部有 `FILE` 魔数、`Update Sequence Array`（fixup：把每 512 字节末尾的 USA 标记还原成真实值，**不做 fixup 读出来就是错的**）。

关键属性类型：

| 类型 | 含义 | 取证价值 |
|---|---|---|
| 0x10 `$STANDARD_INFORMATION` | 4 个时间戳 + 标志位 | 用户态可改（可伪造） |
| 0x30 `$FILE_NAME` | 文件名 + 父目录 + 另一组时间戳 | 改名时才更新，比 0x10 可信 |
| 0x80 `$DATA` | 文件内容（可 resident 常驻 MFT） | 小文件内容直接在 MFT 里 |
| 0x90 `$INDEX_ROOT` / 0xA0 `$INDEX_ALLOCATION` | 目录索引 | 恢复已删目录项 |
| 0xB0 `$BITMAP` | 簇分配位图 | 判断删除后是否被覆盖 |

常用操作：

```bash
# 直接提取 MFT 与 USN 日志（$Extend 下）
icat -o 2048 disk.img 0 > MFT.raw            # inode 0 就是 $MFT
fls -o 2048 -r disk.img | grep -i usn        # 找 \$Extend\$UsnJrnl:$J
icat -o 2048 disk.img <inode> > usn.bin      # 注意是 ADS，需 -f ntfs 支持

# 列举（含已删除，名字前带 *）
fls -o 2048 -r -p disk.img | grep '^\*'
icat -o 2048 disk.img 12345 > recovered.bin
```

**ADS（备用数据流）**：`file.txt:hidden.exe` 这种形式。`fls` 会把每个流单列一行（带 `:stream` 后缀），`icat` 加 `-f ntfs` 取指定流：

```bash
fls -o 2048 -r disk.img | grep ':' | head
icat -o 2048 -f ntfs disk.img 12345-hidden.exe > out.bin
```

**`$UsnJrnl`**：位于 `\$Extend\$UsnJrnl`，两个流——`$Max`（配置）和 `$J`（变更记录）。每条记录 8 字节对齐，含 `USN`、`时间戳(FILETIME)`、`原因位掩码`（`FILE_CREATE`、`DATA_EXTEND`、`FILE_DELETE`、`RENAME_NEW_NAME`…）、文件名。它记录的是「发生过什么」，即使 MFT 记录已被复用也能看到删除与改名轨迹。

**`$LogFile`**：事务日志（redo/undo），比 USN 更细，能还原「改之前」的元数据。`LogFileParser`（Eric Zimmerman）或 `ntfs-log-tracker` 可解析。

**时间戳**：NTFS 用 100ns 粒度、1601 纪元。`fls -m` 输出的 bodyfile 会被截到秒，需要亚秒精度时直接用 `istat`/`MFTECmd` 读原始 FILETIME。

### ext4 关键结构

ext4 = 块组（block group）× 若干，每组有超级块备份、组描述符、位图、inode 表、数据块。

- **超级块**在偏移 1024，魔数 `0xEF53`（偏移 0x38）；`s_inodes_count`、`s_blocks_count_lo`、`s_log_block_size`（块大小 = 1024 << 该值）、`s_inode_size`（偏移 0x58，通常 256）、`s_feature_incompat` 里有 `extent`、`64bit`、`flex_bg` 等。
- **inode** 128 或 256 字节，含 `i_mode`、`i_size`、`i_links_count`、4 个时间戳、`i_block[15]`。ext4 默认用 extent 树（`i_block[0..3]` 是 extent header + 索引）。

```bash
fsstat -o 2048 disk.img | head -30          # 块大小、inode 数、特性
fls -o 2048 -r -p disk.img | grep '^\*'
istat -o 2048 disk.img 12345                # inode 详情（含 dtime）
icat -o 2048 disk.img 12345 > f.bin

# 直接操作（只读挂载）
debugfs -R "stat <12345>" disk.img
debugfs -R "logdump -i <12345>" disk.img    # journal 里该 inode 的历史
```

**journal（JBD2）**：`debugfs` 的 `logdump` 能列出所有已提交事务；`ext4magic`/`extundelete` 会扫 journal 找旧版本数据块，比盲扫 freelist 成功率更高——但两者对新版 ext4（带 `metadata_csum`）支持有限，失败就退回 carving。

### 删除恢复与 carving

两条路线：

1. **元数据恢复**（快、准）：`fls` 找已删 inode → `icat` 导出。只要数据块没被复用，内容完整。
2. **签名 carving**（慢、糙）：不依赖文件系统，按文件头尾扫原始扇区。`photorec`、`scalpel`、`foremost`、`binwalk -e`。

```bash
# 按文件系统恢复（含删除）
tsk_recover -o 2048 -e disk.img ./out        # -e 表示含已删除
# 全盘 carving（按已知类型）
photorec /d ./carved disk.img
# 自定义签名
scalpel -c scalpel.conf -o ./out disk.img
```

常见签名速查：

| 类型 | 头 | 尾 |
|---|---|---|
| JPEG | `FF D8 FF` | `FF D9` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `IEND` + CRC |
| ZIP | `50 4B 03 04` | 中央目录 `50 4B 05 06` |
| RAR5 | `52 61 72 21 1A 07 01 00` | 无固定尾 |
| 7z | `37 7A BC AF 27 1C` | 无固定尾 |
| PDF | `%PDF-` | `%%EOF` |

**未被分配但有内容**的两种空间：slack（文件末尾到簇边界）与 unallocated（未分配簇）。`blkls` 导出未分配空间再 carving 比全盘扫快得多：

```bash
blkls -o 2048 disk.img > unalloc.bin
photorec /d ./out unalloc.bin
```

### RAID 重组

CTF 常给 N 个分片镜像，问是哪一级、顺序、chunk 大小、缺哪块。

| 级别 | 数据分布 | 缺盘 |
|---|---|---|
| RAID0 | 顺序条带 | 缺一块全废 |
| RAID1 | 完全镜像 | 任一块可用 |
| RAID5 | 条带 + 单校验（左/右对称） | 可重建 |
| RAID6 | 双校验 | 可缺两块 |

流程：

1. 每个分片 `file`/`fsstat`，看是否含文件系统签名——RAID0 的某一块可能恰好从分区起点开始，从而泄露 `stripe size`。
2. 用 `mdadm --create --assume-clean` 直接拼，不初始化：

```bash
mdadm --create /dev/md0 --level=5 --chunk=64 --raid-devices=3 \
      --assume-clean /dev/loop0 /dev/loop1 /dev/loop2
mmls /dev/md0
```

3. 参数未知时枚举：顺序（n! 种，n ≤ 4 时暴力可行）、chunk（4/16/64/128/256 KB）、左右对称（`left-symmetric`/`right-symmetric`/`left-asymmetric`），每种拼完跑 `fsstat`，能认出文件系统的就是对的。
4. 也可以不建阵列，直接用 `dd` + `skip/seek` 手工交织（模板 B）。

### 嵌套镜像与加密容器

- 镜像里套镜像（VMDK 里是 E01、E01 里是 zip）很常见：`binwalk` 列偏移 → `dd` 切出来 → 回到 Triage。
- 加密容器识别：

| 容器 | 特征 |
|---|---|
| LUKS1/2 | 偏移 0 是 `4C 55 4B 53 BA BE` |
| BitLocker | 偏移 3 是 `-FVE-FS-` |
| VeraCrypt/TrueCrypt | 头部加密，无明文魔数；判据是大小 512 对齐且首 512 字节高熵 |
| 7z/zip 加密 | 有明文头，`7z l -slt` 显示 `Encrypted = +` |

LUKS 拿到口令后：`cryptsetup luksOpen disk.img c1`，再 `mount /dev/mapper/c1 /mnt`。CTF 里口令常在题面、注释、另一个分片里；真爆破用 `hashcat -m 14600`（LUKS1）或 `-m 34100`（LUKS2，未验证模式号）配合 `luks2hashcat` 提哈希。VeraCrypt 用 `hashcat -m 13711/13712/13713/13721…`（PIM/算法不同模式号不同，**未验证**），先 `veracrypt --text --mount` 试常见口令更划算。

### 文件系统时间线

```bash
fls -o 2048 -r -m / -p disk.img > body.txt      # bodyfile 格式
mactime -b body.txt -d -z UTC > timeline.csv     # -d 输出 CSV，-z 指定时区
```

bodyfile 五列：`MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`（中间用 `|` 分隔，`size` 之后是四个 Unix 秒）。`mactime` 的 `-z` 决定输出的时区，**分析机时区默认会污染结果**，一律显式 `-z UTC`。

CTF 里时间线题的常见形态：给「下载→解压→编辑→删除」的顺序问哪个文件最后被动过。注意 NTFS 的 `$STANDARD_INFORMATION` 时间戳可被改（`SetMace` 之类工具），而 `$FILE_NAME` 时间戳与 USN 记录能交叉验证——**三个来源一致的时间才可信**。

### 关键词与内容搜索

```bash
grep -a -o -E 'flag\{[^}]{1,80}\}' disk.img | head      # 最快的一招
strings -a -n 6 disk.img | grep -i 'flag\|password'
bulk_extractor -o out disk.img                          # 邮件/URL/信用卡/JPEG 分区提取
bulk_extractor -e email -o out disk.img
```

`grep -a` 在大镜像上慢，先 `blkls` 或按分区切；也可以 `grep -abo` 只输出字节偏移，再用 `dd skip=<off> count=1 bs=1` 取证。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（MBR/GPT、NTFS、ext4 的磁盘布局是否仍成立）｜L2 实现/库层（Sleuth Kit、libewf、qemu-nbd、photorec 的具体版本行为）｜L3 工具/环境层（内核模块、/dev/fuse、loop 设备、线上靶场的权限限制）｜L4 题型/出题层（「给 raw dd 找删除文件」是否已被 VHDX/qcow2 加加密容器的流水线取代）；越靠 L3 越容易被一次容器策略整体带走。
- **L1｜MBR/GPT 与备份头**：仍然成立。446 起的 4 个 16 字节表项、510 处的 55 AA、GPT 主头在 LBA1 且备份在最后一个 LBA，这套布局没有改；`gdisk` 用 r 再 b 把备份表转正仍是 2023 年后「分区表被删」题的第一解法，判据是 mmls 什么都不认、但 fsstat 在某个扇区偏移上能认出文件系统。
- **L1｜ext4 磁盘格式与 orphan_file**：仍然成立但多了一段。0xEF53 魔数、128/256 字节 inode、extent 树都没动，内核 6.x 不改磁盘格式；不过 mke2fs 1.47.0（2023-02）起默认开启 orphan_file，fsstat 输出会多出一段、按固定偏移读 superblock 之后区域的脚本会错位。
- **L1｜NTFS 的 MFT 与 $UsnJrnl**：仍然成立。1024 字节记录、常驻/非常驻 $DATA、ADS 与 $UsnJrnl 的语义自 3.1 未变；但 Windows 11 24H2（2024）在消费级机器上默认开设备加密，镜像里 BitLocker 的 -FVE-FS- 头出现频率明显上升，先找恢复密钥再谈 MFT。
- **L2｜Sleuth Kit 4.12**：条件可用。fls/icat/fsstat/tsk_recover 的接口在 4.x 内保持稳定，4.12 仍不解析 APFS，遇到 APFS 镜像要走 libfsapfs 或 apfs-fuse；同样也不解析 BitLocker 与 LUKS 头，加密容器必须先解开才能交给 TSK。
- **L2｜libewf 与 ewfmount**：条件可用。E01 的 EVF 头与分段压缩没变，但 ewfmount 依赖 FUSE，容器靶场里经常因为没有 /dev/fuse 直接失败；退路是 `ewfexport -t raw` 先转 raw 再用 TSK 的 -o 偏移链，2023 年后在 CTF 环境里这比现场修 FUSE 快得多。
- **L2｜qemu-nbd 挂 VMDK/QCOW2/VHDX**：仍然成立。`modprobe nbd max_part=16` 加 `qemu-nbd -r -c` 在 6.x 内核上照样好用；但 qemu 7.x（2023）之后对链式快照与 backing file 校验更严，给的是差分 VHDX 时要先 `qemu-img info --backing-chain` 把父盘补齐，否则读到的是全零。
- **L2｜photorec 7.2**：条件可用。按签名扫、对碎片化文件无效这条性质不变；7.2 之后对 exFAT 与 APFS 的覆盖仍有限，「删除恢复」应优先走元数据路径（fls、ntfsundelete），photorec 只当元数据被清空后的兜底，2024 年的题里直接 photorec 往往只捞到缩略图。
- **L3｜LUKS2 成为默认**：窗口收窄。cryptsetup 2.1（2019）起 luksFormat 默认 LUKS2 加 Argon2id，2023 年后题目给的加密容器基本都是 LUKS2；老脚本按 LUKS1 的 592 字节头偏移读 key slot 会直接错，hashcat 也要按 LUKS2 模式跑，Argon2id 的内存参数直接决定爆破是否可行。
- **L3｜容器与 CI 里的内核能力**：窗口收窄。CTF 线上环境通常不允许 insmod、没有 /dev/nbd0、loop 设备也可能被禁用，整套「挂载后取证」的流程会整体失效；纯用户态路径（TSK 直接读镜像加 `fls -r -o`、`icat` 导出）是唯一稳定方案，2024 年后的题解脚本默认应走这条。
- **L4｜题型重心**：仍然成立。从「给 raw dd 找删除文件」扩到「给 VHDX/qcow2 + LUKS + 嵌套 ext4」，2023 年后的磁盘题更像一条容器流水线，先判格式再判分区再判文件系统的顺序比任何单个工具都重要，本文的只读原则也从未过时。
- **验证**：`qemu-img info img.qcow2` 与 `mmls img` 两条先定型，再 `fsstat -o <起始扇区> img` 确认文件系统，最后 `fls -r -o <偏移> img` 能列出含 deleted 标记的条目；三步里任何一步报「不是文件系统」，就先回去核对扇区与字节偏移的换算。

## 攻击链与解题流程

**Step 1：识别格式。** `file` + `qemu-img info` + 头部 16 字节 hexdump。分段镜像先 `cat` 合并。

**Step 2：找到分区与文件系统。** `mmls` → `fsstat -o <扇区>`。认不出就 `testdisk` 分析或按签名 `binwalk` 切。

**Step 3：只读挂载或直接走 TSK。** 能挂就挂（`guestmount -i --ro`），挂不上就用 `fls -o`/`icat -o`，全部只读。

**Step 4：先做「廉价扫描」。** `grep -a flag`、`strings`、`fls -r | grep '^\*'`（删除文件）、`fls | grep ':'`（ADS）。CTF 大半题目止步于此。

**Step 5：恢复删除与 carving。** `tsk_recover -e` 优先；失败的用 `blkls` + `photorec`；再失败按签名手写 carving（模板 B）。

**Step 6：拼时间线并交叉验证。** bodyfile + mactime，与 USN/日志对账；结论要能解释「为什么这个文件的时间戳与索引不一致」。

---

## 常见变体与绕过

| 变体 | 现象 | 对策 |
|---|---|---|
| 分区表被清 | `mmls` 报错但数据在 | 按签名 `binwalk` 切，或 `testdisk` 重建 |
| 镜像被截断 | `fls` 读到一半失败 | 用 `-o` 分段处理，缺失部分标"不可得" |
| 文件系统加密 | 全盘高熵 | 先找密钥/恢复密钥，别浪费在 carving |
| 加密 zip 在镜像里 | 有明文头 | 先 `binwalk` 切出 zip，再 `john`/`hashcat` |

---

## 工具与脚本模板

**模板 A：一条龙只读流水线**

```bash
#!/usr/bin/env bash
set -euo pipefail
IMG="$1"; OUT="${2:-./out}"; mkdir -p "$OUT"

file "$IMG"
if [[ "$IMG" == *.E01 || "$IMG" == *.e01 ]]; then
  mkdir -p "$OUT/ewf"; ewfmount "$IMG" "$OUT/ewf"; IMG="$OUT/ewf/ewf1"
fi

mmls "$IMG" | tee "$OUT/mmls.txt"
# 取第一个非元数据分区的起始扇区
OFF=$(awk '/^[0-9]+:/ && $2 ~ /^[0-9]+$/ {print $3; exit}' "$OUT/mmls.txt")
OFF=${OFF:-0}

fsstat -o "$OFF" "$IMG" | tee "$OUT/fsstat.txt"
fls -o "$OFF" -r -p "$IMG" > "$OUT/fls.txt"
fls -o "$OFF" -r -m / -p "$IMG" > "$OUT/body.txt"
mactime -b "$OUT/body.txt" -d -z UTC > "$OUT/timeline.csv"

grep '^\*' "$OUT/fls.txt" | head -50 > "$OUT/deleted.txt"
tsk_recover -o "$OFF" -e "$IMG" "$OUT/recovered" || true
blkls -o "$OFF" "$IMG" > "$OUT/unalloc.bin"
grep -a -o -E 'flag\{[^}]{1,80}\}' "$IMG" | sort -u | head
```

**模板 B：手工 stripe 交织（未知 RAID0 chunk）**

```python
import sys
CHUNK = 64 * 1024              # 枚举：4096/16384/65536/131072/262144
parts = [open(p, "rb") for p in sys.argv[2:]]
out = open(sys.argv[1], "wb")
while True:
    got = 0
    for f in parts:
        buf = f.read(CHUNK)
        if buf:
            out.write(buf); got += len(buf)
    if got == 0:
        break
out.close()
print("done", CHUNK)
```

**模板 C：按签名 carving + 偏移回切**

```python
import re, sys, pathlib
SIGS = {b"\x89PNG\r\n\x1a\n": (b"IEND\xaeB`\x82", "png"),
        b"\xff\xd8\xff": (b"\xff\xd9", "jpg"),
        b"PK\x03\x04": (b"PK\x05\x06", "zip"),
        b"%PDF-": (b"%%EOF", "pdf")}
blob = pathlib.Path(sys.argv[1]).read_bytes()
for head, (tail, ext) in SIGS.items():
    for m in re.finditer(re.escape(head), blob):
        s = m.start(); e = blob.find(tail, s)
        if e < 0: continue
        e += len(tail)
        p = pathlib.Path(f"carve_{s:x}.{ext}"); p.write_bytes(blob[s:e])
        print(p, s, e - s)
```

---

## 易错点与验证

- **扇区 vs 字节**：`mmls`/`-o` 用扇区（512），`dd`/`grep` 用字节，换算错就"看起来没有文件系统"。
- **忘记 fixup**：手写 NTFS 解析不处理 USA，每条记录后 2 字节是垃圾，`$DATA` 长度字段全错。
- **写挂载**：`mount` 不加 `ro` 会让内核回放 journal 并改写镜像，删掉原本可恢复的痕迹。
- **时区**：`mactime` 不给 `-z` 会用本机时区，时间线整体平移。
- **carving 只认头不认尾**：ZIP/PNG 用尾部定位，PDF 的 `%%EOF` 可能有多个，取最靠后的。

---

## 进阶方向

- 卷影副本（VSS）与 `$Recycle.Bin`：`vshadowinfo`/`vshadowmount` 把快照挂出来，能拿到「删除前」的完整版本。
- Windows 上的 `$LogFile` 解析（transactions → redo/undo 回放），复现「元数据被改但数据未变」的时刻。
- 与 [forensics-windows.md](forensics-windows.md) 联动：注册表与事件日志的时间线合并。
- 与 [misc-corrupted-formats.md](misc-corrupted-formats.md) 联动：镜像内文件系统的损坏修复。

---

## 参考来源

- [Sleuth Kit: fls(1) 手册](https://www.sleuthkit.org/sleuthkit/man/fls.html) — 访问于 2026-11-29
- [Sleuth Kit: mactime(1) 手册](https://www.sleuthkit.org/sleuthkit/man/mactime.html) — 访问于 2026-11-29
- [libewf（EWF/E01 读写库）](https://github.com/libyal/libewf) — 访问于 2026-11-29
- [PhotoRec 官方文档](https://www.cgsecurity.org/wiki/PhotoRec) — 访问于 2026-11-29
- [Linux 内核文档：ext4](https://www.kernel.org/doc/html/latest/filesystems/ext4/) — 访问于 2026-11-29
- [bulk_extractor](https://github.com/simsong/bulk_extractor) — 访问于 2026-11-29
- [DFIR-Notes: MFT, NTFS, $LogFile, $UsnJrnl](https://mahmoud-shaker.gitbook.io/dfir-notes/master-file-table-mft-ntfs-usdlogfile-and-usdusnjrnl-forensics) — 访问于 2026-11-29