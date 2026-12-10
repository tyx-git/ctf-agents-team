---
title: "CTF Reverse - 嵌入式文件系统：UBIFS、JFFS2 与 squashfs 解包"
categories: ["reverse"]
topics: ["固件文件系统层次", "UBI 卷表与 UBIFS 节点", "JFFS2 节点结构与 jefferson", "squashfs 压缩器与块表", "解包链与分析入口"]
signals: ["binwalk 只报 UBI# 或 JFFS2 而没有文件列表", "hexdump 看到 UBI#、hsqs、sqsh 或 0x1985 魔数", "0x800 偏移处出现 73 71 73 68", "固件里大量 -108、-9 之类压缩参数残留", "ubiformat 与 mtdram 才认得的 UBI 卷表"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 嵌入式文件系统：UBIFS、JFFS2 与 squashfs 解包
> **适用版本**：Linux 4.x–6.x 的 UBI/UBIFS 与 JFFS2、squashfs 4.0（含厂商魔改的 LZMA 变体）、cramfs（内核自带只读格式）、romfs；mtd-utils 2.x、binwalk 2.3.x、ubi_reader 1.x、sasquatch、jefferson、firmware-mod-kit 的当前发布版
> **最后更新**：2026-12-10
> **覆盖**：从裸 flash dump 到可读文件树的完整链路——魔数识别、UBI 卷表与 LEB 映射、JFFS2 节点遍历、squashfs/cramfs/romfs 结构、解包后的分析入口
> **参考**：linux-mtd 的 UBI/UBIFS/JFFS2 文档、mtd-utils 手册页、squashfs 源码与工具文档、OpenWrt 固件格式笔记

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

**信号一：binwalk 只报 `UBI#` 或 `JFFS2`，却给不出任何文件列表。** 这是最典型的入口：UBI 只是卷管理层，真正的文件系统是卷里的 UBIFS；JFFS2 则是直接跑在 MTD 上的日志型文件系统，binwalk 会把每个节点都当成一次命中，吐出几十上百行 `JFFS2` 却没有一个文件名。看到这种输出就别再加 `-e` 硬解，换专用工具才走得通。

**信号二：魔数与字节序。** `hexdump -C fw.bin | head` 里，`55 42 49 23`（`UBI#`）是每个物理擦除块的 EC 头，`55 42 49 21`（`UBI!`）是紧随其后的 VID 头；`68 73 71 73`（`hsqs`）是小端 squashfs 的 superblock，反过来 `73 71 73 68`（`sqsh`）是大端；JFFS2 节点魔数是数值 `0x1985`，小端固件里字节序为 `85 19`，大端为 `19 85`；cramfs 是 `45 3D CD 28`（`0x28CD3D45` 的小端），romfs 开头是 `-rom1fs-`。

**信号三：`0x800` 处的 `73 71 73 68`。** squashfs 自身不要求对齐，但路由器固件里它常被烧在页对齐的偏移上（`0x800`、`0x10000`、`0x200000`），前面可能是 bootloader 或内核分区。这种规律性本身就是分区边界的证据：按该偏移减掉前面的头部，剩下的才是干净可解的镜像。

**信号四：压缩参数残留与卷表。** 固件字符串里成片的 `-108`、`-9`、`-5`、`lzma`、`xz`、`gzip` 多半是打包脚本留下的压缩级别参数，可用来反推压缩器；而 UBI 的卷表只有 `ubiformat`、`ubiattach`、`mtdram`/`nandsim` 这套 MTD 工具认得，`mount -o loop` 一律失败——这一点决定的是解包路线，不是挂载参数。

| 魔数（按字节序看） | 对应层 | 第一手工具 |
| --- | --- | --- |
| `55 42 49 23`（`UBI#`） | UBI 物理擦除块 EC 头 | `ubireader_display_info` |
| `55 42 49 21`（`UBI!`） | UBI VID 头（卷/逻辑块映射） | `ubireader_extract_images` |
| `68 73 71 73`（`hsqs`） | squashfs 小端 superblock | `unsquashfs` |
| `73 71 73 68`（`sqsh`） | squashfs 大端（3.x 老镜像） | `sasquatch`，先核版本 |
| `85 19` / `19 85` | JFFS2 节点头（`0x1985`） | `jefferson` |
| `45 3D CD 28` | cramfs superblock | `cramfsck` |
| `2D 72 6F 6D 31 66 73 2D` | romfs（`-rom1fs-`） | 按头偏移手工切 |

五分钟定性（先看偏移，再决定读哪一节）：

    file fw.bin; xxd -l 256 fw.bin
    binwalk fw.bin | head -40
    grep -abo 'UBI#' fw.bin | head; grep -abo 'hsqs' fw.bin | head
    strings -n 8 fw.bin | grep -iE 'ubi|jffs2|squashfs|rootfs|nvram' | head -20

## 核心知识点

### 1. UBI 与 UBIFS：三层结构与两种头

UBI 是夹在 MTD 和文件系统之间的卷管理层：它把裸 flash 的物理擦除块（PEB，NAND 常见 128 KiB）重映射成逻辑擦除块（LEB，通常比 PEB 少两个页，128 KiB 块配 2 KiB 页时 LEB = `0x1F000`），负责坏块屏蔽与磨损均衡，并在 layout volume 里维护卷表。UBIFS 不是直接放在 flash 上的——它是 UBI 卷里的一个文件系统镜像，所以必须先 `ubi_attach` 出 UBI 设备、再按卷挂载，才见得到目录。

每个 PEB 开头 64 字节是 EC 头（magic `UBI#`），记录 version、擦写计数 `ec`、`vid_hdr_offset` 与 `data_offset`；`vid_hdr_offset` 处是 VID 头（magic `UBI!`），记录 `vol_id`、`lnum`（逻辑块号）、`data_size`、`data_crc`、`sqnum`。两个头都以 CRC32 收尾，覆盖除 CRC 自身外的全部字段——工具报 `bad magic` 时先确认自己是从 0 起读，而不是从第一个 `UBI#` 起读。

判据三条：`UBI#` 以固定间隔（等于 PEB 大小）重复出现；`vid_hdr_offset` 通常就是 64；UBIFS 卷的数据在 LEB 0 偏移 0 处是 superblock 节点，magic 为 `31 18 10 06`（`0x06101831`）。只见 `UBI#` 不见 `UBI!`，多半是 `data_offset` 被厂商改过或镜像按块截断过。

```
0x000  UBI#  EC 头 64B：magic/version/ec/vid_hdr_offset/data_offset/hdr_crc
0x040  UBI!  VID 头：vol_id/lnum/data_size/used_ebs/data_crc/sqnum/hdr_crc
0x080  data_offset → LEB 数据（UBIFS 节点流，首节点 magic 31 18 10 06）
PEB＝物理擦除块（如 128 KiB），LEB＝PEB−2×页（128K 块 + 2K 页 → 0x1F000）
```

### 2. JFFS2：节点流、dirent 与压缩类型

JFFS2 没有盘级元数据区，整个文件系统就是一串节点。每个节点以 12 字节头开始：`magic`(u16)、`nodetype`(u16)、`totlen`(u32)、`hdr_crc`(u32)。magic 数值是 `0x1985`，小端固件里字节为 `85 19`；它还带一位 `0x2000` 的 accurate 标志，节点正常提交时置位，所以实际会看到 `0x1985` 与 `0x3985` 两种。`hdr_crc` 只覆盖前 8 字节，校验不过说明节点已擦除或损坏。

节点类型决定怎么读：`0xE001` dirent、`0xE002` inode、`0x2003` cleanmarker、`0x2004` padding、`0x2006` summary，`0xE008`/`0xE009` 是 xattr 与其引用。这里没有独立的 inode 表与目录表：目录树靠 dirent 里的 `pino`/`ino`/`version`/`nsize`/`type` 加紧随其后的文件名字节拼出；文件内容散布在同一 inode 不同 `version` 的 inode 节点里，按 `offset`+`isize` 排序复原。

inode 节点字段顺序是 `ino, version, mode, uid, gid, isize, atime, mtime, ctime, offset, csize, dsize, compr, usercompr, flags`，之后是 `csize` 字节压缩数据和两个 CRC。压缩类型字段 `compr`：0=none、1=zero（整段填零、不占数据）、2=rtime、4=copy、6=zlib、7=lzo，带厂商 LZMA 补丁的内核还会出现 8。遇到不认识的取值先看 `csize == dsize` 是否成立——成立往往就是未压缩。

`jefferson` 的遍历规则值得记住：从偏移 0 起按 `totlen` 步进，magic 对不上或 `totlen < 12` 时按 4 字节重扫；擦除态是 `0xFF`，cleanmarker 的 `totlen` 也可能被写成 0，这两种情况都必须靠重扫纠正，否则解出的树会莫名缺文件。

### 3. squashfs：96 字节 superblock 与压缩器 ID

squashfs 4.0 的 superblock 固定 96 字节，字段排布几乎决定了所有排障动作：`0x00` magic、`0x04` inodes、`0x08` mkfs_time、`0x0C` block_size、`0x10` fragments、`0x14` compression(u16)、`0x16` block_log、`0x18` flags、`0x1A` no_ids、`0x1C` s_major、`0x1E` s_minor、`0x20` root_inode(u64)、`0x28` bytes_used、`0x30` id_table、`0x38` xattr_id_table、`0x40` inode_table、`0x48` directory_table、`0x50` fragment_table、`0x58` lookup_table。

压缩器 ID 是解包能否成功的分水岭：1=gzip、2=lzma、3=lzo、4=xz、5=lz4、6=zstd。`unsquashfs` 对 4/5/6 的支持取决于编译时链接的库，报 `Unsupported compression` 就直接回读 `0x14` 核对；反过来 ID=2 是厂商魔改 LZMA 的典型标记，官方工具读不了，得换 `sasquatch`。

块与表：文件数据和 metadata 都按 `block_size` 压缩（metadata 固定 8 KiB 一块），所有索引表堆在镜像尾部、由上面五个 u64 指向，每张表本身也是一串压缩的 8 KiB 块，表项是指向绝对偏移的 u64。`-lls` 时若报 `read_xattr_id_table failed`，先看 `0x38` 是否为全 `0xFF`——没有 xattr 时该字段就是 `0xFFFFFFFFFFFFFFFF`。

判据：`bytes_used` 小于文件实际长度，说明尾部还跟着别的分区或填充；magic 不在 0 而在页对齐偏移，说明前面有分区头；`s_major` 不是 4 就是 3.x 老镜像，那套 superblock 布局与 4.0 完全不同，别拿本文偏移硬套。

```
struct squashfs_super_block {            /* 96 B，小端 */
    u32 magic; /* 0x00 "hsqs"=0x73717368 */ u32 inodes; /* 0x04 */
    u32 mkfs_time;  /* 0x08 */  u32 block_size; /* 0x0C */  u32 fragments; /* 0x10 */
    u16 compression;/* 0x14  1=gzip 2=lzma 3=lzo 4=xz 5=lz4 6=zstd */
    u16 block_log;  /* 0x16 */  u16 flags;      /* 0x18 */
    u16 no_ids;     /* 0x1A */  u16 s_major;    /* 0x1C */
    u16 s_minor;    /* 0x1E */  u64 root_inode; /* 0x20 */
    u64 bytes_used; /* 0x28 */  u64 id_table;   /* 0x30 */
    u64 xattr_id;   /* 0x38 */  u64 inode_tab;  /* 0x40 */
    u64 dir_tab;    /* 0x48 */  u64 frag_tab;   /* 0x50 */
    u64 lookup_tab; /* 0x58 */
};
```

### 4. cramfs 与 romfs：无管理层的只读格式

cramfs 是"零管理"的只读格式：无 journal、无写支持。superblock 在 `0x00`，magic `0x28CD3D45`（小端字节 `45 3D CD 28`）；`0x04` 是全镜像字节数、`0x08` 是 flags（含签名标志）、`0x10` 起 16 字节签名（仅签名镜像）、`0x28` 是 16 字节卷名、`0x38` 是根 inode 的 12 字节位域。它没有独立文件名表：目录项就是 `(offset << 6) | namelen` 的 u32 紧跟名字，`offset` 指向 inode 所在处。

cramfs 的文件数据按 4 KiB 分块单独 zlib 压缩，块边界由 inode `offset` 处的指针数组给出，指针低 2 位是标志（未压缩块与直接指针），所以手写解析器必须按标志分支，不能一律 inflate。`cramfsck -x out img` 一步解完，`cramfsck -l img` 只列清单，后者更适合排障时快速确认镜像本身是否完整。

romfs 是更简单的对照物：头 8 字节 `-rom1fs-`，紧跟 `full_size`(u32 BE)、`checksum`(u32 BE) 与 16 字节对齐的卷名；之后每个文件是一个 `next_filehdr` 链式结构（偏移、类型、大小、校验、名字），数据按 16 字节对齐存放，完全不压缩。正因为它不压缩，才能拿 `dd` 顺着 `next_filehdr` 手工切文件——这也是区分"romfs 被误当成裸数据"的方法。

判据：cramfs 的全镜像大小写在 `0x04`，与文件长度不符就是被截断或前后拼了别的分区；romfs 的 `full_size` 同理，且它的头里没有压缩字段，`strings` 直接就能读出文件名。

### 5. 解包链：binwalk 之后必须换专用工具

标准顺序是 `binwalk -eM` 递归解 → 得到 `_fw.bin.extracted/` 目录树 → 再按魔数换专用工具。binwalk 擅长识别签名与切偏移，但对 UBI 卷和 JFFS2 节点只做到"标出来"，不会替你还原文件树；指望它一路解到底，最后只会拿到一堆按偏移命名的碎片。

UBI 路线：`ubireader_extract_images` 先把每个卷拆成独立镜像（`kernel`、`rootfs`、`rootfs_data` 各一份），`ubireader_extract_files` 再解析 UBIFS 卷出文件树；没有内核模块的环境下这是唯一轻量路线。有 mtdram 时则 `modprobe mtdram total_size=... erase_size=128`、`dd` 到 `/dev/mtdblock0`、`ubiformat`、`ubiattach -m 0`、`mount -t ubifs ubi0:rootfs`。

squashfs 路线：先 `unsquashfs -s` 读 superblock，再 `unsquashfs -d out -q` 解包；压缩器不认识时用 `xxd -l 16` 嗅探 LZMA 参数头 `5D 00 00 80 00`（`0x5D` 后跟 4 字节字典大小），命中就换 `sasquatch`。老镜像 xattr 表损坏时加 `-no-xattrs` 先把文件拿出来，再回头补元数据。

JFFS2 / cramfs / romfs 路线：`jefferson -d out fw.jffs2`（大端加 `-l big`），失败退回 `jffs2dump -e out -b`；cramfs 用 `cramfsck -x out`；romfs 按头偏移手工切。三者都属于"小工具一次到位"，不值得为它们各写一套解析器。

### 6. 解包之后：六个必看入口

先看 `/etc/init.d/rcS`：启动顺序、被注释掉的 `telnetd`/`dropbear`、以及 `mount -t jffs2 /dev/mtdblock3 /overlay` 之类的挂载点，直接说明哪些分区运行时可写。再顺着 rcS 里启动的服务名去 `bin/`、`sbin/` 找对应二进制。

Web 侧看 `httpd`/`uhttpd`/`lighttpd` 的启动参数与 doc root，`strings -n 8` 里搜 `system(`、`popen(`、`/cgi-bin/`、`Authorization`；CGI 目录下的脚本往往就是命令注入题的落点。`/etc/shadow` 与 `/etc/passwd` 一并解出，路由器常见 `admin:admin`、`root:root`，或 `$1$` 的 MD5 crypt 可直接爆破。

凭据类证据集中在三处：`/etc/nvram.conf` 与 `default.cfg`、`MIB` 字符串里的默认 SSID/口令；`www/` 里硬编码的 API key；`etc/` 下的私钥文件（`BEGIN RSA PRIVATE KEY`、`BEGIN OPENSSH PRIVATE KEY`）。取证题若问"固件哪里被篡改"，比对 rcS 的校验步骤与 `upgrade` 脚本的签名校验点，比逐个 diff 二进制快得多。

收尾把文件树按 mtime 排序：厂商构建时整棵树时间戳往往一致，被改过的文件是少数派，一眼就能挑出来；再配合 `find -newer` 定位升级包解压残留。

## 攻击链与解题流程

### Step 1：定分区与文件系统

**目的**：动手解包前把固件切成 bootloader、内核、rootfs、附加数据几段，并给每段标上文件系统类型，避免对着拼接镜像硬解。
**命令**：`binwalk fw.bin`、`xxd -l 256 fw.bin`、`grep -abo 'UBI#' fw.bin`、`grep -abo 'hsqs' fw.bin`；把命中偏移排序，相邻偏移之差就是各分区长度。
**失败分支**：binwalk 只报 `JFFS2`/`UBI#` 而无文件名，说明踩在裸闪存层，直接上 ubi_reader 或 jefferson；偏移为 0 且头部熵很高，考虑整镜像加密或未解压，先找密钥或解压头。

### Step 2：拆 UBI 卷

**目的**：把 UBI 容器还原成卷级镜像，拿到 `rootfs`（squashfs 或 UBIFS）与 `rootfs_data`（JFFS2 或 UBIFS）。
**命令**：`ubireader_display_info fw.bin` 看卷表与 LEB 大小，`ubireader_extract_images -o ubi fw.bin` 拆卷，`ubireader_extract_files -o root fw.bin` 直接出树。
**失败分支**：报 `bad EC header`/`bad VID header`，先核是否从 `UBI#` 起读、`vid_hdr_offset` 是否被改；卷名为空或 CRC 不过，改走 `ubiformat` + `mtdram` 的内核路线再试挂。

### Step 3：解文件系统

**目的**：把 squashfs / UBIFS / JFFS2 / cramfs 镜像变成可读文件树。
**命令**：`unsquashfs -s` 确认压缩器后 `unsquashfs -d out -q`；UBIFS 交给 `ubireader_extract_files`；JFFS2 用 `jefferson -d out`；cramfs 用 `cramfsck -x out`。
**失败分支**：`Unsupported compression` 换 `sasquatch`；`read_xattr_id_table failed` 加 `-no-xattrs`；JFFS2 解出 0 个文件说明字节序判反（大端加 `-l big`）或 magic 的 accurate 位没处理。

### Step 4：验证完整性

**目的**：确认解出的树是完整的，而不是只解了第一个卷或被截断的前半段。
**命令**：`find out -type f | wc -l` 与 superblock 的 `inodes` 对比；`du -sh out` 与 `bytes_used` 比数量级；`unsquashfs -lls` 的清单总大小也要对得上。
**失败分支**：文件数远小于 `inodes`，说明中途出错被静默跳过，加 `-v` 重解；目录全空但镜像非空，多半是 `root_inode`/表偏移读错（3.x 老格式套了 4.0 偏移）；内容全是 `0xFF` 说明读到的是擦除块。

### Step 5：分析入口与服务

**目的**：把文件树变成题目的答案线索——服务、凭据、硬编码密钥、被篡改的脚本。
**命令**：读 `/etc/init.d/rcS`，`strings -n 8` 扫 `bin/` 与 `www/`，`grep -rniE 'passwd|secret|key|token'` 扫 `etc/`，`ls -lt` 按时间挑异常文件。
**失败分支**：`/etc/shadow` 为空或被裁掉，去 `default.cfg`/`nvram` 默认值里找；业务逻辑在闭源二进制里，转 Ghidra 或 MIPS 反汇编；整树加密则回 Step 2 找解密密钥。

## 常见变体与绕过

- **厂商魔改 squashfs**：压缩器 ID 写成 2（LZMA）或直接自定义，官方 `unsquashfs` 报 `Unsupported compression`；用 `sasquatch`，它内置了常见变体的解压表。
- **多卷 UBI**：`rootfs` 之外还有 `rootfs_data`、`kernel`、`art`（无线校准区）；只解第一个卷会缺配置，先用 `ubinfo -a`/`ubireader_display_info` 列全卷。
- **NAND 坏块**：厂商 dump 时跳过坏块导致 PEB 间隔不齐，`UBI#` 不再等距；`ubireader` 能容忍，手写解析必须按 `image_seq` 与 `sqnum` 重排。
- **大端固件**：MIPS BE/ARM BE 平台的 squashfs 是 `sqsh`、JFFS2 是 `19 85`；工具多默认小端，先把字节序判对再谈解包。
- **A/B 双分区**：同一镜像里两份 rootfs，偏移相邻、大小接近；两份都解再 diff，被替换的那份往往含后门。
- **加密/签名固件**：binwalk 只出高熵块，头部有 RSA/ECDSA 签名或 AES 头；先找 bootloader 里的公钥与解密例程，再决定 patch 校验还是直接找 key。
- **JFFS2 混 cleanmarker 与 padding**：死按 `totlen` 步进会错位，必须实现"magic 不符就 4 字节重扫"，否则解出的树缺一半文件。
- **squashfs 尾部追加**：厂商在 `bytes_used` 之后塞校验块或第二份镜像；`unsquashfs` 只读到 `bytes_used`，尾部要用 `binwalk`/`xxd` 单独看。

## 工具与脚本模板

镜像拆分与定位：

    binwalk -eM --run-as=root fw.bin        # 递归解包；root 用于还原设备节点
    binwalk --dd='.*' fw.bin                # 不认识的段也按偏移切出来
    grep -abo 'UBI#' fw.bin | head          # 每个 PEB 的 EC 头偏移
    xxd -s 0x40 -l 64 fw.bin                # VID 头里的 vol_id/lnum

UBI 拆卷与挂载：

    ubireader_display_info fw.bin           # 卷表、LEB 大小、镜像序列号
    ubireader_extract_images -o ubi fw.bin  # 每个卷一个独立镜像
    ubireader_extract_files  -o root fw.bin # 直接出文件树
    ubiformat /dev/mtd0 && ubiattach -m 0   # 有 mtdram/nandsim 时的内核路线
    mount -t ubifs ubi0:rootfs /mnt/rootfs
    ubinfo -a                               # 挂载后核对卷名与 LEB 数

squashfs / JFFS2 / cramfs / romfs：

    unsquashfs -s fw.sqsh                   # 先读 superblock 的压缩器 ID
    unsquashfs -lls -d sq_out fw.sqsh       # -lls 带尺寸，先摸清体积
    sasquatch -d sq_out fw.sqsh             # 魔改 LZMA 的 squashfs
    jefferson -d jffs_out fw.jffs2          # 大端固件加 -l big
    jffs2dump -e jffs_out -b fw.jffs2       # jefferson 失败时退回 mtd-utils
    cramfsck -x cram_out fw.cramfs          # cramfs 一步解包

整套流水线与字符串筛：

    ./extract-firmware.sh fw.bin            # firmware-mod-kit：串 binwalk + unsquashfs_all
    strings -n 8 rootfs/bin/httpd | grep -iE 'cgi|passwd|nvram|/tmp/'
    strings -n 8 rootfs/etc/shadow | head

按魔数扫偏移（比反复 binwalk 快）：

    import re
    d = open("fw.bin", "rb").read()
    sigs = {b"\x55\x42\x49\x23": "UBI#", b"\x68\x73\x71\x73": "squashfs-le",
            b"\x73\x71\x73\x68": "squashfs-be", b"\x85\x19": "jffs2-le",
            b"\x19\x85": "jffs2-be", b"\x45\x3d\xcd\x28": "cramfs",
            b"\x2d\x72\x6f\x6d\x31\x66\x73\x2d": "romfs"}
    for s, n in sigs.items():
        print(n, [hex(m.start()) for m in re.finditer(re.escape(s), d)][:8])

JFFS2 节点遍历（magic 不符按 4 字节重扫）：

    d = open("fw.jffs2", "rb").read(); i = 0
    while i + 12 <= len(d):
        m = int.from_bytes(d[i:i+2], "little")
        t = int.from_bytes(d[i+2:i+4], "little")
        n = int.from_bytes(d[i+4:i+8], "little")
        if (m & 0xDFFF) != 0x1985 or n < 12:
            i += 4; continue
        print(hex(i), hex(t), n); i += n

squashfs superblock 速读：

    import struct
    d = open("fw.sqsh", "rb").read(96)
    print(struct.unpack("<IIIII", d[:20]))          # magic/inodes/mtime/bsz/frags
    print(struct.unpack("<HHHHHH", d[0x14:0x20]))   # comp/blog/flags/ids/major/minor

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mount -o loop fw.bin` 直接失败 | UBI/UBIFS 不是块设备镜像，`mount` 不认卷层 | 先 `ubireader_extract_files`，或 `mtdram` + `ubiformat` + `ubiattach` 再挂 |
| binwalk 输出几十上百行 `JFFS2` 却无文件 | 命中的是节点不是文件系统边界 | 用 `jefferson`/`jffs2dump` 按 `totlen` 遍历，别再用 binwalk 递归 |
| `unsquashfs` 报 `Unsupported compression` | 压缩器 ID 为 4/5/6 或厂商魔改的 2 | 先 `unsquashfs -s` 读 `0x14`，再换 `sasquatch` 或更新工具 |
| `ubiattach` 报 `bad VID header` | `vid_hdr_offset` 被改，或从错误偏移开始读 | `hexdump -s 0x40` 确认 `UBI!`，用 `ubireader_display_info` 反推偏移 |
| 解出的目录全空但镜像非空 | 套用了 4.0 偏移去读 3.x 镜像，或 `root_inode` 读错 | 查 `s_major`（`0x1C`），3.x 换老版 `unsquashfs` |
| cramfs 解出文件名全是乱码 | 目录项的偏移与名字长度位域读错，或镜像被截断 | 直接用 `cramfsck -x`，并核对 `0x04` 的全镜像大小 |

## 进阶方向

- 用 `ubireader` 的 Python API 直接遍历 PEB→LEB 映射，跳过 `ubiformat`，在纯用户态重建可挂载视图。
- 为厂商魔改 squashfs 写压缩器自动嗅探：从 superblock 的 `block_size`/`block_log` 与首块熵值反推算法，再喂给 `sasquatch` 的解压表。
- 把 JFFS2 节点流还原成带版本号的时间线：同一 inode 的多个 `version` 能看出文件被覆盖、删除、注入的先后顺序，是取证题的关键证据。
- 研究 UBI 的 `image_seq` 与 `sqnum` 在增量升级中的作用，可从"两份固件 diff"里定位被篡改的 LEB 而不必全量比对。
- 关注 OpenWrt 的 `sysupgrade` 校验链（镜像头的 magic 与 CRC、`metadata` 段），很多题目的"签名绕过"实际上是校验脚本被改。
- 固件模拟用 firmadyne/FirmAE 起 MIPS/ARM 用户态服务，配合解包出的 `/etc` 复现漏洞——比纯静态逆向更快拿到 PoC。

## 参考来源

- linux-mtd 项目的 UBI 与 UBIFS 设计文档（`ubi-media.h`、`ubifs-media.h` 的字段注释是偏移的权威来源）
- mtd-utils 手册页：`ubiformat`、`ubiattach`、`ubimkvol`、`ubinfo`、`jffs2dump`
- squashfs 官方源码与 `unsquashfs` 文档（superblock 结构与压缩器 ID 定义）
- David Woodhouse 的 JFFS2 设计论文与内核 `include/uapi/linux/jffs2.h`
- `ubi_reader` 与 `jefferson` 项目源码（纯 Python 的 UBI/JFFS2 解析实现，适合对照字段）
- binwalk 官方文档与 firmware-mod-kit 脚本集（`extract-firmware.sh` 的调用顺序）
