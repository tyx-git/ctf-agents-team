---
title: "CTF Reverse - eMMC/NAND 镜像：从裸 dump 还原文件系统"
categories: ["reverse"]
topics:
  - "eMMC 分区（boot1/boot2/RPMB/user）与 EXT_CSD 字段"
  - "NAND 的 OOB/spare 区、ECC 与坏块标记"
  - "UBI/UBIFS、YAFFS2、F2FS 的识别与挂载"
  - "GPT/MBR 与 Android 的 super 动态分区"
  - "镜像拼接、稀疏镜像（sparse image）还原"
signals:
  - "dump 大小不是 2 的幂或含大量 0xFF 空洞"
  - "偏移 0x400 出现 EFI PART 或分区表签名"
  - "文件开头是 0x3AFF26ED 的 Android sparse 魔数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - eMMC/NAND 镜像：从裸 dump 还原文件系统

> **适用版本**：eMMC 4.5–5.1（JEDEC JESD84-B50/B51）、ONFI 2.x–4.x 的 2 KiB/4 KiB 页 NAND、Android 9–15 的 GPT + super 动态分区、f2fs-tools 1.14+、mtd-utils 2.x、Android sparse 格式 1.0
> **最后更新**：2026-12-10
> **覆盖**：从一段裸 dump 判定介质形态，到还原 boot/RPMB/user、NAND 页流去 OOB、UBI/YAFFS2/F2FS/ext4/EROFS 解包、GPT 与 super 动态分区切分、稀疏镜像与拼接镜像复原
> **参考**：JEDEC JESD84 系列、ONFI 规范、AOSP liblp 与 libsparse、linux-mtd 文档、The Sleuth Kit 手册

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

**信号一：头 4 字节决定入口。** 0x1FE 的 `55 AA` 是 MBR，0x200 的 `EFI PART` 是 GPT，0 处的 `3A FF 26 ED` 是 Android sparse，PEB 起始的 `UBI#` 是 UBI 的 EC 头，`hsqs`/`sqsh` 是 squashfs；四种起点对应四条完全不同的还原路线，先 `xxd -l 0x400` 再谈解包。

**信号二：长度与 2 的幂。** 整盘 eMMC dump 的长度应等于 `SEC_COUNT×512`，而不是"看起来像 8G"——标称 4 GB 的芯片常见 `0xE9000000`（3.64 GiB）这种非 2 的幂；只要不是 512 的整数倍，就说明镜像被截断或前面加了厂商头；长度是 2112、4224 的整数倍（2 KiB 数据 + 64 B OOB），则 dump 里混进了 spare 区。

**信号三：`EFI PART` 的偏移是扇形算术题。** 512 B 扇区时 GPT 头在 LBA1＝0x200；在 0x400 命中，说明镜像前面压了 0x200 字节厂商头（Firehose/MTK 头）或读取端按 1024 B 扇区解释 LBA1，把命中位置减 0x200 后用 `mmls` 复验，能列出分区就只是偏移问题。

**信号四：0xFF 空洞不等于空。** 擦除态是 0xFF，但连续空洞的周期会暴露来源：以 128 KiB（PEB）为周期是硬件擦除，以 4 KiB 为周期的 0xFF 更像 sparse 的 FILL chunk，而 0x00 空洞多半是取证工具把未分配块填零了。

**信号五：binwalk 刷出几十条同一签名，通常说明层次没拆对。** 满屏 `JFFS2`、每 0x200 一个 `UBI#`，真相往往是 NAND 页流没去 OOB；此时先做 de-interleave 或换 `ubireader_display_info`，比继续加 `-e` 有效。

**信号六：没有任何魔数却能 `mount` 失败。** 0 处既非 MBR 也非稀疏包、`file` 只报 "data"、`strings` 却能看到 `ext4`、`f2fs` 之类字样，说明头部被截断；从 0x400 开始找 `EFI PART` 或从 0x438 找 `53 EF`，按最近的签名重新对齐。

```
file dump.bin; stat -c %s dump.bin; xxd -l 0x40 dump.bin
grep -abo 'EFI PART' dump.bin | head -3
python3 - <<'P'
d = open('dump.bin', 'rb').read()
for sig in (b'\x3a\xff\x26\xed', b'UBI#', b'\x10\x20\xf5\xf2'):
    hits, i = [], d.find(sig)
    while i >= 0 and len(hits) < 3: hits.append(hex(i)); i = d.find(sig, i + 1)
    print(sig, hits)
P
```

## 核心知识点

### 1. eMMC 的三层地址空间：user / boot / RPMB / GPP 与 EXT_CSD

eMMC 是"NAND die + 控制器"的封装：主机只看得到逻辑块地址（LBA），坏块管理、ECC、磨损均衡全在控制器里，所以 eMMC 的 dump 本身就是逻辑镜像，页里不会再夹 OOB。这一条决定了判读方向——带 OOB 的一定是裸 NAND（`/dev/mtdN`）而不是 eMMC（`/dev/mmcblk0`）。

硬件分区各有独立的 LBA 空间：Boot1、Boot2（每块通常 1–4 MiB，放 XBL/aboot/U-Boot SPL）、RPMB（0.5–4 MiB）、最多 4 个 GPP，以及最后的 User Data Area。`dd if=/dev/mmcblk0` 只拿到 user 区；boot 分区在 `/dev/mmcblk0boot0`，默认被 `force_ro` 置为只读，`echo 0 > /sys/block/mmcblk0boot0/force_ro` 之后才读得动。

分区的访问由 EXT_CSD 的 `PARTITION_CONFIG`（字节 0xB3）控制：bit0–2 是 `PARTITION_ACCESS`，决定后续 CMD17/18/24/25 落在哪个分区；bit3–5 是 `BOOT_PARTITION_ENABLE`；bit6 是 `BOOT_ACK`。厂商工具切分区就是改这个字节，dump 里若发现它被改成访问 boot1，说明镜像来自一次"只读 boot 分区"的操作。

容量字段决定镜像应有的长度：`SEC_COUNT`（0xD4，u32，单位 512 B）给出 user 区字节数，`BOOT_SIZE_MULT`（0xE2）×128 KiB 是每个 boot 分区大小，`RPMB_SIZE_MULT`（0xA8）×128 KiB 是 RPMB 大小，`GP_SIZE_MULT_1..4`（0x8F–0x9A，各 3 字节）×128 KiB 是 GPP 大小。四个数加起来对不上 dump 长度，就说明被截断或被拼接。

```
0x08F  GP_SIZE_MULT_1..4     4 × 3 B，GPP 大小 = 值 × 128 KiB
0x0A8  RPMB_SIZE_MULT        1 B，RPMB 大小 = 值 × 128 KiB
0x0B3  PARTITION_CONFIG      bit0-2 访问分区，bit3-5 启动分区，bit6 BOOT_ACK
0x0C0  EXT_CSD_REV           规范版本；0x0C4 CSD_STRUCTURE 结构版本
0x0D4  SEC_COUNT             u32，user 区字节数 = 值 × 512
0x0E2  BOOT_SIZE_MULT        1 B，boot1/boot2 各 = 值 × 128 KiB
```

RPMB 是唯一读不出来的区域：每个数据帧 512 B（256 B 数据 + 256 B 的 nonce/写计数/地址/结果），必须先写认证 key 再带 MAC 读；拿不到 key 时 RPMB 里只有 0，这属于正常现象，不是 dump 损坏。对 reverse 题来说 boot1 才是高价值目标——bootloader 的校验逻辑、解锁命令、公钥都在里面，而 user 区往往只是 Android 的常规分区表。

### 2. NAND 的 OOB/spare、ECC 与坏块标记

裸 NAND 的每个页由数据区和 spare 区（OOB）组成，常见组合是 512+16、2 KiB+64、4 KiB+128、4 KiB+224。芯片级 dump 会把 OOB 一起读出来，于是总长度是"页数 ×（数据+OOB）"，2 KiB 页就是 2112 的整数倍；而 `nanddump` 默认输出的是去掉 OOB、已做 ECC 纠正的数据页，长度是 2048 的整数倍。先用长度除以页大小看余数，就能判断手里是哪种 dump。

OOB 的第一项是坏块标记（BBM）：大页 NAND 在 OOB 偏移 0，512 B 小页在偏移 5（内核里 `NAND_LARGE_BADBLOCK_POS` 与 `NAND_SMALL_BADBLOCK_POS` 就是这个值）。擦除态是 0xFF，厂商烧坏块时写 0x00 或任意非 0xFF 值；一个块只要首页的标记非 0xFF 就整块跳过，所以坏块的判定永远看块内第一页，而不是逐页看。

第二项是 ECC 校验，长度由步长和纠错位数决定：按 512 B 一步、BCH-8 是 13 B/步，BCH-16 是 26 B/步；按 1 KiB 一步时域扩张到 m=14，BCH-24 变成 42 B/步。2 KiB 页 + 64 B OOB 的典型排布因此是 2 B 坏块标记 + 52 B 的 BCH-8（4 步 ×13 B）+ 10 B 余量；换成 4 KiB 页 + 224 B OOB，则常是 BCH-24 的 4×42 B 再加上若干保留字节。

OOB 的剩余字节并非无用：YAFFS2 的 tags、部分 JFFS2 配置的 cleanmarker、厂商的固件版本戳都可能写在这里。128 KiB 的 PEB 配 2 KiB 页是 64 页，每页 64 B OOB，整块就是 4 KiB 冗余，占 2112 步长的约 3%——这个比例可以用来快速估算"去 OOB 后应该剩多少字节"。

坏块被跳过会破坏偏移的连续性：物理块号与逻辑块号不再一一对应，UBI 和 F2FS 自己能处理，纯 `dd` 拼接则会把后面所有分区整体前移。症状是 GPT 头在预期偏移处找不到、`UBI#` 间隔忽大忽小（0x20000 与 0x40000 交替），此时必须回到 dump 本身按块重排，而不是继续调 `mount` 的 offset。

```
2 KiB 页 + 64 B OOB（BCH-8）：
  0x00  2 B   坏块标记（大页偏移 0；512 B 小页在偏移 5）
  0x02  52 B  BCH-8 校验 = 4 步 × 13 B，每步覆盖 512 B 数据
  0x36  10 B  文件系统/厂商私有（YAFFS2 tags、cleanmarker）
整盘步长 2048+64 = 2112；4 KiB 页常见 4096+128 与 4096+224
```

ECC 失败在镜像里的表现很有辨识度：字符串被单个 bit 翻转切碎、同一 PEB 反复报 `bad EC header`、JFFS2 节点 CRC 对不上。若知道某段明文（内核的 `\x1f\x8b` 头、`ANDROID!` 引导头），可以用 `nandflipbits` 枚举单 bit 位置反推，多数读扰动能这样救回来；实在纠不动就退回原始页重新 ECC，而不是在解出的文件系统上硬改。

### 3. UBI/UBIFS、YAFFS2、F2FS 的识别与挂载

UBI 把裸 flash 的物理擦除块重映射成逻辑擦除块：每个 PEB 起始 64 B 是 EC 头（magic `UBI#`＝0x55424923），`vid_hdr_offset`（通常 64）处是 VID 头（magic `UBI!`＝0x55424921），`data_offset`（2 KiB 页时 128）之后才是数据。PEB 常见 128 KiB＝0x20000，LEB = PEB − 2 页 = 0x1F000；`ubireader_display_info` 一次就能打出卷表、LEB 大小与 `image_seq`。

UBI 的前两个 LEB 是 layout volume，存着卷表（每个卷的名字、`vol_id`、保留 PEB 数）；VID 头里的 `lnum` 是逻辑块号，`sqnum` 是写入序号，坏块屏蔽靠的就是把坏 PEB 从映射里剔掉。手写解析器如果只按等距扫 `UBI#`，遇到坏块或多份副本就会把同一逻辑块认成两个，最终文件系统树缺文件。

UBIFS 是 UBI 卷里的文件系统，不直接躺在 flash 上：卷数据从 LEB0 偏移 0 开始，首个节点是 superblock，magic 0x06101831（小端字节 `31 18 10 06`），紧随其后的是 master 节点 0x06101832。所以只看到 `UBI#` 不等于能挂载，必须先 `ubiattach` 出 ubi0 设备再 `mount -t ubifs ubi0:rootfs`，没有内核模块时用 `ubireader_extract_files` 直接出树。

YAFFS2 是这里最容易误判的格式：镜像偏移 0 没有任何魔数，第一页就是文件数据或对象头。它的元数据（序列号、objectId、chunkId、byteCount）存在 OOB 的 16 B tags 里，或者以 "inband tags" 形式占了页首 16 B；判断依据是"每页固定 tag + 数据"的规律性，以及对象头里 type（1 文件、2 符号链接、3 目录、4 硬链接、5 特殊）与 256 B 文件名的组合。

F2FS 给 Android 的 `/data` 用：superblock 从 0x400 起，magic 0xF2F52010 就在 0x400（小端字节 `10 20 F5 F2`，结构 3 KiB，第二份副本在 0x1400），块大小固定 4 KiB。布局依次是 superblock、checkpoint、SIT、NAT、SSA、main area，`main_blkaddr` 写在 superblock 里；`fsck.f2fs -f` 只读校验，`dump.f2fs` 导目录树，`-i <ino>` 可单取一个 inode。

其余几个魔数要背：ext4 的 `0xEF53` 在 superblock 偏移 0x438（superblock 本身从 0x400 起）；EROFS 的 0xE0F5E1E2 在 0x400（字节 `E2 E1 F5 E0`）；squashfs 是 `hsqs`（小端）或 `sqsh`（大端）。三者在 Android 的 `/system`、`/vendor` 上交替出现，先认魔数再选工具，比盲试 `mount` 快得多。

挂载矩阵要背下来：UBI 走 ubireader 或 mtdram；UBIFS 走 `ubiattach` + `mount -t ubifs`；YAFFS2 走 `unyaffs`（带 spare 的先 `unspare2`）；F2FS 走 `dump.f2fs` 或 `mount -t f2fs`；ext4 走 `mount -o loop,offset=` 或 `fls`/`icat`；EROFS 走 `fsck.erofs --extract`。搞错层级的典型表现是"魔数明明对，`mount` 却报 wrong fs type"，此时换层级而不是换参数。

### 4. GPT/MBR 与 Android 的 super 动态分区

MBR 在 LBA0：0x1BE 起 4 个 16 B 表项（状态、CHS、类型、起始 LBA u32、扇区数 u32），0x1FE 是 `55 AA`。类型 0xEE 是保护性 MBR，出现它就说明真正的分区表在 GPT，别拿 MBR 表项去算偏移（它只有一项覆盖整盘）。

GPT 头在 LBA1：0x00 是 `EFI PART`，0x08 修订号 0x00010000，0x0C 头长度 92，0x10 头 CRC32，0x18 当前 LBA，0x20 备份 LBA，0x28/0x30 首个/末个可用 LBA，0x38 磁盘 GUID，0x48 分区表项数组的 LBA（通常 2），0x50 表项数（128），0x54 单项大小（128），0x58 数组 CRC32。

表项布局固定 128 B：前 16 B 类型 GUID、接着 16 B 唯一 GUID、首末 LBA（各 u64）、8 B 属性、72 B 的 UTF-16LE 分区名。Android 的 `super`、`vbmeta`、`dtbo` 名字就是在这里读出来的；属性位 0 表示"系统必需"，位 2 表示"传统 BIOS 可启动"，前者能帮你区分哪些分区删了会开不了机。备份 GPT 在末 LBA，其前 32 个扇区是备份表项数组，主头 CRC 坏了可以用它反推。

0x400 命中 `EFI PART` 的三种解释：镜像前面压了 0x200 字节厂商头；读取端按 1024 B 扇区解释 LBA1；或者这是某个分区镜像内部又套了一层 GPT。判定动作统一——`xxd -s 0x1fe -l 2` 看有没有 `55 AA`，再 `xxd -s 0x400 -l 8` 对齐 `EFI PART`，减 0x200 后交给 `mmls`，能列出合理分区就是纯偏移。

Android 10 以后 `/system`、`/vendor`、`/product`、`/odm` 不再是独立分区，而是塞进一个 GPT 分区 `super` 里的逻辑分区。super 前 4 KiB 保留，0x1000 是 geometry（magic 0x616C4467，0x2000 有备份），之后是 3 个 64 KiB 的元数据槽（头 magic 0x414C5030，从 0x3000 起），元数据用 extent 描述每个逻辑分区的起止；`lpdump` 读元数据，`lpunpack --partition system super.img out` 按名拆包。

A/B 机型的 `super` 里同名分区成对出现（`system_a`/`system_b`），`lpunpack` 默认全拆，按槽取用即可。另外 `/boot` 尾部的 AVB footer 以 `AVBf` 结尾，`vbmeta` 里的 hash 描述符覆盖 boot/system 的 hashtree——改过镜像再回灌会校验失败，这本身就是"镜像是否被篡改"的证据。

```
0x000 "EFI PART"      0x008 rev 0x00010000    0x00C header size 92
0x010 header CRC32    0x018 current LBA       0x020 backup LBA
0x028 first usable    0x030 last usable       0x038 disk GUID
0x048 entry array LBA 0x050 entry count 128   0x054 entry size 128
0x058 entry array CRC32
```

### 5. 镜像拼接与稀疏镜像还原

Android sparse 的头部 28 B：0x00 magic 0xED26FF3A（小端字节 `3A FF 26 ED`），0x04/0x06 主次版本 1/0，0x08 文件头长 28，0x0A chunk 头长 12，0x0C 块大小（通常 4096），0x10 总块数，0x14 chunk 总数，0x18 原始镜像 CRC32。只要头 4 字节是 `3A FF 26 ED`，后面所有"分区偏移"都无从谈起，必须先 `simg2img in.img out.raw` 展开。

每个 chunk 头 12 B：type（u16）、保留（u16）、`chunk_sz`（按块计）、`total_sz`（含 12 B 头的字节数）。type 0xCAC1 是原样数据，0xCAC2 是 FILL（4 B 模式重复填满），0xCAC3 是 DONT_CARE（展开成 0，不落数据），0xCAC4 是 CRC32 校验块。FILL 解释了镜像里周期性的 0xFF 段，DONT_CARE 解释了 0x00 段——两者都不是"数据丢失"，只是压缩表示。

换算关系要对得上：RAW chunk 的 `total_sz` 必须等于 12 + `chunk_sz`×`blk_sz`，FILL 只跟 4 B 模式走、`total_sz` 恒为 16。用这两个等式能校验一个 sparse 是否被截断——如果某个 chunk 的 `total_sz` 与块数不匹配，后面的所有数据都会错位。

官方工厂包的 `super.img_sparsechunk.0..N` 是同一个 sparse 文件按大小切的片，chunk 头可能被切在文件边界上，单独 `simg2img` 每一片必然报 `Invalid sparse file format`。正确顺序是按编号 `cat` 成完整 sparse，再转 raw；反过来 `img2simg` 可以把改过的 raw 压回去。

拼接是另一类坑：把 boot1、user 两个 dump 直接 `cat` 起来，user 区的 LBA0 就落在文件中间，`mmls` 只认第一个卷，后面全部"未分配"。做法是 `grep -abo 'EFI PART'` 找出所有候选卷起点，各自减 0x200 后单独切；若只是尾部缺一段，`truncate -s $((SEC_COUNT*512))` 补齐，再用 `dd conv=notrunc seek=<LBA×512> iflag=skip_bytes` 把分区放回正确 LBA。

还有一种长得像 sparse 但不是的：OTA 的 `payload.bin` 用 protobuf 描述分块，头里既没有 `3A FF 26 ED` 也没有 `EFI PART`，需要 `payload_dumper` 按 manifest 解；把它当 sparse 硬转会得到一堆错误偏移，识别方法是看头部是否有可读的 protobuf 字段串。

```
0x00 u32 magic 0xED26FF3A   0x04 u16 major 1    0x06 u16 minor 0
0x08 u16 file_hdr_sz 28     0x0A u16 chunk_hdr_sz 12
0x0C u32 blk_sz（通常 4096）0x10 u32 total_blks  0x14 u32 total_chunks
0x18 u32 image_checksum
chunk: u16 type | u16 rsvd | u32 chunk_sz(块) | u32 total_sz(字节)
```

### 6. 从分区到文件树：挂载、提取与完整性校验

有 root 时最省事的是按偏移直接挂：`mount -o ro,loop,offset=$((start*512)) disk.img /mnt`，`start` 取 GPT 表项里的首 LBA；没 root 或内核不认该文件系统时退到 The Sleuth Kit：`fls -o <start> -r -p disk.img` 递归列目录，`icat -o <start> disk.img <inode>` 按 inode 取文件，全程只读。

各文件系统的专用出口要记牢：ext4 用 `debugfs -R 'ls -l /'` 或 `fls`，整树导出用 `debugfs -R 'rdump / out'`；F2FS 用 `dump.f2fs`；EROFS 用 `fsck.erofs --extract=out img`；UBIFS 用 `ubireader_extract_files`；squashfs 用 `unsquashfs`；super 里的逻辑分区先用 `lpunpack` 拆成独立镜像再逐个体检。顺序错了就会得到"解出来全是乱码"的结果。

完整性对账至少三组数：文件长度与 `SEC_COUNT×512`；分区长度与 GPT 表项的 `last_lba - first_lba + 1`；文件系统声明的块数（ext4 的 `dumpe2fs -h`、F2FS 的 `block_count`）×块大小与分区字节数。三组都对得上，才能说"这是一份完整 dump"，否则先别急着分析内容。

被删数据在 CTF 里经常是答案：ext4 看 journal 与未分配 inode，F2FS 看 checkpoint 与 NAT 里残留的 inode，YAFFS2 的对象头有"已删除"标记且旧 chunk 不会立刻覆盖；但 eMMC 有 FTL，逻辑删除后物理页何时回收由控制器决定，dump 里能不能捞到全看运气。

反取证手段也要能识别：TRIM/DISCARD 会把块清零，FBE 让文件名与内容都不可读（没有 key 只剩目录骨架），dm-verity 在分区尾部放 hash 树，AVB 在 vbmeta 里存根哈希。看到 `/data` 挂得上但目录名是乱码、或 `system` 里文件都在但哈希全不对，先怀疑这四类，而不是怀疑工具。

时间线是收尾的加分项：`fls -m /` 带 mtime 列全盘、按时间排序后，厂商构建的整树时间戳往往一致，被注入的文件是少数派；再配合 `find -newer` 与 `debugfs` 的 `stat` 看 inode 变更时间，能把"哪个文件被动过"缩到个位数。

```
GPT/MBR  →  dd 切分区 / mmls + fls -o
raw NAND →  去 OOB → 有 UBI# 走 ubireader，否则 unyaffs
sparse   →  simg2img 展开后重新判头
super    →  lpdump 看布局 → lpunpack 拆逻辑分区
```

## 攻击链与解题流程

解题顺序永远是"先定介质，再定分区，最后才碰文件系统"：跳过任何一层，后面的偏移都会错，而且错得很像"文件系统损坏"。下面五步按这个顺序推进，每一步的失败分支都指回上一层的判据。

### Step 1：量形状与量级

**目的**：在解任何东西之前，先确定手里是"整盘镜像、分区镜像、带 OOB 的页流、还是 sparse 包"，并量出扇区大小与真实起点。
**命令**：`stat -c %s dump.bin`、`xxd -l 0x400 dump.bin`、`grep -abo 'EFI PART' dump.bin | head`、`file dump.bin`；长度除以 512/2048/2112/4096，看余数落在哪一档。
**失败分支**：长度是 2112 的倍数却找不到 GPT，说明这是裸 NAND 而不是 eMMC，跳到 Step 3；头 4 字节是 `3A FF 26 ED`，先 `simg2img` 再回 Step 1；`EFI PART` 只在 0x400 出现，按 0x200 整体前移后重试。

### Step 2：用分区表切出每个卷

**目的**：把整盘切成 boot、super、userdata、vbmeta 等独立镜像，后续每一步只面对一个文件系统。
**命令**：`mmls -t gpt disk.img`（或 `-t dos`）、`fdisk -l disk.img`、`partx -s disk.img`；切分用 `dd if=disk.img of=part.img bs=512 skip=<start> count=<n>`。
**失败分支**：`mmls` 报 "Cannot determine partition type"，回到 Step 1 核偏移；表项 CRC 不过但首末 LBA 合理，先按表项硬切、最后再修 CRC（备份头在末 LBA，可反向恢复）。

### Step 3：去掉 OOB 与坏块影响

**目的**：把 2112 步长的页流还原成 2048 步长的数据流，并标记坏块，避免后续所有偏移整体错位。
**命令**：按 `(2048,64)` 步长写 Python 逐页读前 2048 B；`nanddump -o -f raw.bin /dev/mtd0` 保留 OOB、`nanddump -f data.bin` 取纠正后的数据页；坏块用 OOB 偏移 0（大页）或 5（小页）判 `!= 0xFF`。
**失败分支**：去 OOB 后仍解不开，检查页大小是否 4 KiB+128/224；`UBI#` 间隔不齐说明坏块被跳过，改用 `ubireader`（它按 PEB 扫描，不依赖等距）。

### Step 4：按文件系统解包

**目的**：把每个卷变成可读文件树，拿到配置、脚本、二进制与密钥。
**命令**：`ubireader_extract_files -o out img`、`simg2img super.img super.raw`、`lpunpack --partition system super.raw out`、`unsquashfs -d out img`、`dump.f2fs img`、`fls -o <LBA> -r -p disk.img`。
**失败分支**：`Unsupported compression` 换 `sasquatch`；UBIFS 报 CRC 错先用 `ubireader` 跳过坏 PEB；F2FS 目录乱码怀疑 FBE；ext4 挂不上改 `debugfs` 直接读。

### Step 5：交叉校验与取证收尾

**目的**：证明解出的树完整、未被篡改，并从残留数据里找题目要的答案。
**命令**：`sha256sum` 每个分区、`dumpe2fs -h` 与分区长度对账、`fls -d` 列已删除项、`strings -n 8` 扫 `etc/` 与 `bin/`、按 mtime 排序挑异常文件。
**失败分支**：文件数远小于 inode 数，说明解包中途静默跳过，加 `-v` 重跑；`/data` 能挂但内容不可读，转 FBE 密钥或 metadata 加密方向；整盘只有 0x00/0xFF，回到 Step 3 确认是否读到了错误的块。

## 常见变体与绕过

- **镜像前面多 0x200/0x1000 字节厂商头**：`EFI PART` 出现在 0x400 或 0x1200，头部是 Firehose/MTK 的自定义结构 → 用签名定位真实起点后整体前移，别去猜头长度。
- **eMMC boot 分区单独成文件**：`boot1.img` 只有 1–4 MiB，没有 GPT、没有文件系统，是 XBL/aboot/U-Boot SPL → 按 ARM 向量表或 `$` 头识别，直接进反汇编而不是解包。
- **OOB 交错 dump**：长度是 2112/4224 倍数，每 64 B 一段校验 → 先 de-interleave，再判断 UBI/YAFFS2；顺序颠倒会把 `UBI#` 切碎。
- **坏块导致 PEB 不等距**：`UBI#` 间隔在 0x20000 与 0x40000 之间跳 → 用 `ubireader` 按块扫描，或先重建坏块表再线性化。
- **sparse 分卷**：`*.img_sparsechunk.N` 单独解必失败 → 按编号 `cat` 成完整 sparse 再 `simg2img`。
- **super 动态分区 + A/B**：GPT 里只有一个 `super`，逻辑分区在元数据里 → `lpdump` 看 extent，`lpunpack` 按 `_a`/`_b` 拆，注意两槽大小不同。
- **只有 userdata 没有 system**：`/system` 被裁掉或从未 dump → 用签名 carve（`binwalk`、`photorec`），或从 OTA 包里补。
- **扇区按 512 还是 4096 解释**：GPT 偏移差 8 倍，`mmls` 直接报错 → 用 `EFI PART` 命中位置反推，`0x200` 对应 512 B，`0x1000` 对应 4096 B。

## 工具与脚本模板

    - `mmc-utils`：`mmc extcsd read` 读 512 B EXT_CSD，`mmc rpmb read-block` 读 RPMB 帧
    - `dd` / `dcfldd`：`skip=`/`seek=` 按扇区切分区，`status=progress` 加 `sha256sum` 对账
    - `edl.py` / `qdl`：Qualcomm 9008 EDL 走 Firehose，按分区名读写 userdata/boot
    - `mtkclient`：MTK BROM/Preloader 协议，`r` 读分区、`e` 擦除，绕开 Android 权限
    - `rkdeveloptool`：Rockchip maskrom 模式 `rl` 按 LBA 读、`wl` 写，适合平板与电视盒
    - `nanddump` / `nandwrite`：`-o` 保留 OOB，默认输出去 ECC 的数据页
    - `ubireader_display_info` / `ubireader_extract_images`：看卷表、按卷拆镜像
    - `ubireader_extract_files`：直接从 UBI 出文件树，不需要 mtdram/nandsim
    - `simg2img` / `img2simg`：Android sparse 与 raw 互转，转完再 `binwalk`
    - `lpdump` / `lpunpack`：读 super 元数据、按逻辑分区名拆包
    - `mmls` / `fls` / `icat`：不挂载按分区表与 inode 列文件、取文件
    - `dump.f2fs` / `fsck.erofs`：F2FS 导目录树、EROFS 只读校验与解包

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mount -o loop` 报 wrong fs type | 分区起点没换算成字节，或镜像带 OOB | 用 `mmls` 取 start LBA，`offset=$((start*512))`；带 OOB 先 de-interleave |
| `EFI PART` 在 0x400 而不是 0x200 | 前面有 0x200 字节厂商头，或按 1024 B 扇区解释 | `xxd -s 0x400 -l 8` 对齐后整体减 0x200，再用 `mmls` 复验 |
| UBI 报 `bad EC header` 或 `UBI#` 间隔不齐 | 坏块被跳过，或混入了 OOB | 按 2112 步长重排；用 `ubireader` 按 PEB 扫描而不是等距搜索 |
| `simg2img` 报 `Invalid sparse file format` | sparse 分卷被单独转换，chunk 头被文件边界切断 | 按编号 `cat` 成完整 sparse 再转，顺序不能乱 |
| F2FS 挂上但目录名全是乱码 | FBE/metadata 加密，或第一份 superblock 损坏 | 试 0x1400 的第二份 superblock；用 `dump.f2fs` 看原始目录项 |
| 解出文件数远少于 inode 数 | 解包中途静默跳过，或只解了第一个卷 | 加 `-v` 重跑；UBI 要逐卷解，super 要逐逻辑分区解 |

验证要点：

- 文件长度必须等于 `SEC_COUNT×512`（整盘）或 GPT 表项的扇区数 ×512（分区），差 1 B 都不算完整。
- GPT 头 CRC32（0x10）与表项 CRC32（0x58）都要能重算通过，备份头在末 LBA，可用来修复主头。
- 文件系统声明的块数 × 块大小要与分区字节数一致，`dumpe2fs -h`、`fsck.f2fs`、`dump.f2fs` 都能给出这个数。
- 每个分区落一份 SHA-256，后续任何 patch、重打包都能量化 diff，避免"改完自己都不知道改了哪"。
- 挂载一律 `-o ro`，写挂载会触发日志回放，第一次分析就把原始镜像改坏。

## 进阶方向

- 从 `PARTITION_CONFIG` 与 `GP_SIZE_MULT` 反推设备真实布局，和厂商 provision 配置对照，找出被隐藏的 GPP 分区。
- 用 `nandsim`/`mtdram` 在用户态重建 MTD，把 UBI 挂成块设备，绕开内核模块缺失的环境限制。
- 逆向 FTL：eMMC 控制器维护 LBA→物理页映射，dump 里看不到映射表，但可用写入模式与保留块反推。
- 收集不同厂商的 OOB 布局（三星、Kioxia、Micron 的 BBM 位置与 ECC 步长差异），做成自动识别表。
- 手工构造 super 元数据并用 `lpmake` 重打包，研究"改完分区仍能启动"的边界条件。
- dm-verity 的 hash 树与 AVB 描述符：从 vbmeta 反推被覆盖的分区范围，判断哪些改动会触发校验失败。
- F2FS 的 checkpoint 与 NAT 残留可还原被删文件，配合 fsck 的孤儿 inode 列表做时间线。
- 超大 dump 的流式处理：`mmap` + 分块哈希 + 按签名索引，避免把 64 GiB 整个读进内存。

## 参考来源

- JEDEC JESD84-B51《Embedded MultiMediaCard (eMMC) Electrical Standard》的 EXT_CSD 字段表
- ONFI 4.2 规范（页/块组织、spare 区定义与 ECC 要求）
- AOSP `system/core/fs_mgr/liblp` 与 `system/core/libsparse`（super 元数据、sparse 格式实现）
- linux-mtd 文档与 mtd-utils 手册（`nanddump`、`ubiformat`、`ubiattach`、`ubinfo`）
- f2fs-tools 源码与内核 `Documentation/filesystems/f2fs.rst`
- The Sleuth Kit 文档（`mmls`/`fls`/`icat` 的偏移与扇区语义）