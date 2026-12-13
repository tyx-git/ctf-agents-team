---
title: "CTF Forensics - Btrfs CoW、子卷与快照取证"
categories: ["forensics"]
topics:
  - "Btrfs 超级块三副本与 sys_chunk_array 自举映射"
  - "chunk 树逻辑地址到物理地址的换算"
  - "extent 引用计数与已删子卷数据可达性"
  - "子卷/快照枚举与 root tree 血统分析"
  - "send stream 结构与 restore/check 只读边界"
signals:
  - "镜像偏移 0x10000 或 0x4000000 处出现魔数 _BHRfS_M（5F 42 48 52 66 53 5F 4D）"
  - "blkid/file 输出含 BTRFS 或 TYPE=btrfs"
  - "题目附件开头为 btrfs-stream 且后面跟着 TLV 命令块"
  - "出现 btrfs subvolume、snapshot、send、subvol id 等关键字"
  - "镜像只有一个分区，但 superblock 里 num_devices 大于 1"
  - "btrfs check 报 checksum verify failed on ... wanted ... found ..."
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - Btrfs CoW、子卷与快照取证

> **适用版本**：内核 3.0–6.x 的 Btrfs 磁盘格式（格式版本 1）；btrfs-progs 4.x–6.x 命令与字段差异
> **最后更新**：2026-12-13
> **覆盖**：超级块与三副本定位、chunk 树映射、extent 引用计数、子卷/快照枚举、send stream 解析、restore/check/scrub 边界
> **参考**：kernel.org Btrfs 文档、btrfs-progs 手册页与源码、Linux fs/btrfs/ctree.h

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

- 看到 `file`/`blkid` 报 `BTRFS`，且偏移 `0x10000`、`0x4000000`、`0x4000000000` 处出现同一 `fsid`，说明拿到的是完整设备镜像，三份超级块可交叉修复。
- 看到字节序列 `5F 42 48 52 66 53 5F 4D`（`_BHRfS_M`，位于超级块 `0x40`），说明已命中超级块；它前面的 32 字节是 crc32c 而非签名，不要把这里当成分区起点去算偏移。
- 看到 `dump-super` 里 `nodesize == sectorsize == 4096`，说明是 5.x 之后的默认小节点布局，手工扫描步长必须按 `nodesize` 走，按 16K 步进会整片错过。
- 看到 `incompat_flags` 带 `0x200`（`NO_HOLES`），说明空洞不再生成 `EXTENT_DATA`，恢复时必须按逻辑地址差补零，否则文件内容会整体错位。
- 看到 `incompat_flags` 带 `0x100`（`SKINNY_METADATA`），说明元数据引用记在 `METADATA_ITEM(169)` 而不是 `EXTENT_ITEM(168)`，只认后者的脚本会漏掉全部元数据块。
- 看到 `csum_type` 为 `1/2/3`，说明校验和是 xxhash64/sha256/blake2b，csum 长度变成 8/32/32 字节，节点自校验不能再用 4 字节 crc32c 比对。
- 看到题目只给一个 `stream.bin` 且开头为 `btrfs-stream`，说明考的是 send stream 解析，不需要重建文件系统，直接按 TLV 命令顺序还原操作序列即可。
- 看到 `btrfs subvolume list` 中某子卷 `gen` 远大于其父快照、`otime` 明显偏新，说明该子卷被改写过，flag 大概率在最新那棵 fs tree 而非快照里。
- 看到 `bad magic` 或超级块全零，但文件尾部仍有大段高熵数据，说明超级块被抹过；先在整盘按 `_BHRfS_M` 与 `fsid` 扫副本，再按 `nodesize` 扫叶子。
- 看到 `checksum verify failed on logical <addr>`，说明该块落盘后被动过，正是 carve 出旧版本内容的入口，比全盘 diff 高效得多。

决策与下一步：

- 命中 `_BHRfS_M` 且 `dump-super -f` 正常 → 优先只读挂载或 `btrfs restore`，不要先做全盘 carve。
- `subvolume list` 出现 `@`/`@home` 命名 → 这是 openSUSE/Ubuntu 的默认布局，根不是 5 号而是某个 subvol id，用 `-a` 看 `path` 再决定目标树。
- `subvolume list` 的 id 出现缺号 → 有子卷被删，改用 `btrfs-find-root -a` 找残留根，再用 `restore -t <bytenr>`。
- `EXTENT_DATA` 的 `disk_bytenr == 0` → 内联 extent，数据就在 item 尾部，别再按物理偏移读盘。
- `compression` 非零（1=zlib、2=lz4、3=zstd）→ 先按 `ram_bytes` 解压，再按 `num_bytes` 截断，顺序反了只会得到半截明文。
- csum 树可读（对象 7）→ 先按 csum 校验数据块定位被改扇区，能省掉大量盲目 carve。

按序补测清单（命中即止）：

1. `btrfs inspect-internal dump-super -f <img>`：确认 generation、nodesize、label、incompat。
2. `btrfs inspect-internal dump-tree -t 1 <img>`：列出 root tree 全部 `ROOT_ITEM`，拿到每个子卷的 `bytenr`。
3. `btrfs-find-root -a <img>`：不依赖 root tree，直接扫出所有可解析树根及其 gen。
4. `btrfs restore -vi <img> /tmp/out`：整棵恢复，先看有没有直接可见的 flag。
5. 失败则扫叶子：按 nodesize 步进、fsid + crc32c 过滤、按 `owner` 分组聚簇。
6. 仍失败按 subvol id 逐个 `-t` 尝试，从最高 `generation` 往低试。

## 核心知识点

### 超级块布局与三副本

- 超级块固定 4096 字节，位于每设备 `0x10000`（64KiB）、`0x4000000`（64MiB）、`0x4000000000`（256GiB）；设备不够大时不写该副本。
- 头部顺序：`0x00` 32 字节 csum、`0x20` 16 字节 fsid、`0x30` 8 字节 bytenr（本副本自身物理地址）、`0x38` flags、`0x40` 8 字节 magic。
- `0x48` generation、`0x50` root（fs tree 根逻辑地址）、`0x58` chunk_root、`0x60` log_root；`log_root` 非零说明有未回放 log tree，里面是最近一次未提交的写入。
- `0x70 total_bytes`、`0x78 bytes_used`、`0x88 num_devices`、`0x90 sectorsize`、`0x94 nodesize`。
- `0xa0 sys_chunk_array_size` 是 2048 字节 `sys_chunk_array` 的有效长度；该数组位于超级块后半部，不要按 `0xa4` 硬读，起点以 `dump-super -f` 打印的字段偏移为准——它是**唯一**能在 chunk 树读出来之前把逻辑地址翻成物理地址的数据，丢了就必须走 `rescue chunk-recover` 或手工猜布局。
- `0xc0 incompat_flags` 决定解析分支：`0x40 EXTENDED_IREF`、`0x80 RAID56`、`0x100 SKINNY_METADATA`、`0x200 NO_HOLES`、`0x400 METADATA_UUID`、`0x800 RAID1C34`、`0x2000 EXTENT_TREE_V2`。
- `0xc8 csum_type`、`0xca root_level`、`0xcb chunk_root_level`、`0xcc log_root_level`：level 告诉你根节点是叶子（0）还是内部节点，决定递归深度。
- `dev_item`（`0xcd` 起 98 字节）含 devid/total_bytes/bytes_used/uuid/fsid；单盘镜像 `num_devices=1`，RAID 场景这里是重组入口。
- 副本选优：generation 最大且 csum 通过的那份为准；两份冲突时比较 `bytes_used`，异常小的那份通常是旧副本。

```python
import struct
img = open("disk.img", "rb").read()
sb = img[0x10000:0x10000 + 4096]                  # 也可试 0x4000000 / 0x4000000000
assert sb[0x40:0x48] == b"_BHRfS_M", "not a btrfs superblock"
fsid = sb[0x20:0x30]
bytenr, = struct.unpack_from("<Q", sb, 0x30)
gen, root, chunk_root, log_root = struct.unpack_from("<QQQQ", sb, 0x48)
sector, nodesize = struct.unpack_from("<II", sb, 0x90)
incompat, = struct.unpack_from("<Q", sb, 0xc0)
csum_type, root_level, chunk_level = struct.unpack_from("<HBB", sb, 0xc8)
print(fsid.hex(), hex(bytenr), gen, hex(root), hex(chunk_root), hex(log_root))
print(sector, nodesize, hex(incompat), csum_type, root_level, chunk_level)
```

### chunk 树与逻辑→物理映射

- chunk 树对象号 3，键为 `(256, 228, logical)`；`btrfs_chunk` 头 48 字节：length、owner、stripe_len、type、io_align、io_width、sector_size、num_stripes、sub_stripes。
- type 位掩码：`1 DATA`、`2 SYSTEM`、`4 METADATA`、`8 RAID0`、`16 RAID1`、`32 DUP`、`64 RAID10`、`128 RAID5`、`256 RAID6`、`512 RAID1C3`、`1024 RAID1C4`。
- 单盘默认 metadata 用 `DUP`（4|32=36），data 用 `SINGLE`（1）；所以元数据常有两份物理副本，carve 时两条路径都要验。
- 每个 stripe 32 字节：`{devid u64, offset u64, dev_uuid[16]}`；`devid` 回 dev tree（对象 4）查设备总大小与起始偏移。
- 连续单副本映射：`phys = stripe.offset + (logical - chunk.logical)`；RAID0/RAID10 必须再按 `stripe_len` 与 `num_stripes` 分配条带。
- RAID1/DUP 下同一逻辑地址有多份物理副本，内容不一致说明其中一份被覆盖，取 csum 通过且内容完整的那份。
- `sys_chunk_array` 通常只覆盖 system/metadata 的自举段；读 fs tree 前必须先用它读到 chunk 树叶子，再递归。
- 6.x 出现 `RAID_STRIPE_TREE`（incompat `0x20000`）后布局有变动，遇到未知高位直接交给 `dump-tree -t 3`，不要自写解析。
- 逻辑地址是文件系统全局地址，与 inode 号、subvol id 完全无关，混用会读到别的树。
- `btrfs-map-logical -l <logical> <dev>` 直接打印物理偏移，是核对自写映射的最快手段。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只有一份超级块可读 | 另两处 magic 不匹配或 csum 失败 | `btrfs rescue super-recover -v`，再用 `-s` 指定副本 |
| sys_chunk_array 全零 | `0xa0` 处 size=0 | `btrfs rescue chunk-recover`，或按 extent 树反推 chunk |
| 数据块 csum 全部对不上 | 每块 wanted/found 都不同 | 说明镜像被逐块改写，转 carve 旧版本 |
| 逻辑地址落在 chunk 空洞 | 找不到 `logical <= addr < logical+length` | 该段是未分配区，读出来必然是旧数据，值得 dump |
| 多设备镜像缺盘 | `num_devices` > 实际给的文件数 | 先按 devid 拼，再考虑降级读 RAID1 单副本 |

### 节点、叶子与 csum 自校验

- 节点头 101 字节（`0x65`）：`csum[32]`、`fsid[16]`、`bytenr[8]`、`flags[8]`、`chunk_tree_uuid[16]`、`generation[8]`、`owner[8]`、`nritems[4]`、`level[1]`。
- 叶子 item 头 25 字节：key（objectid 8 + type 1 + offset 8）+ `offset u32` + `size u32`；item 数据区从节点头之后开始，`offset` 相对该区起点。
- 内部节点 item 也是 25 字节，但值是 `blockptr{u64 bytenr, u64 generation}`；`level > 0` 时按 nritems 递归下钻。
- `flags` 最低位 `WRITTEN=1`、`RELOC=2`；`owner` 是所属树对象号（1=root、2=extent、3=chunk、5=fs、7=csum）。
- 元数据块没有 magic，唯一可靠判据是 csum：`crc32c(blk[0x20:nodesize]) == le32(blk[0:4])`；三个条件（csum、fsid、bytenr 自指）同时成立才能收。
- `generation` 单调递增；同一 `owner` 下按 gen 排序就是该树的历史版本序列，从大到小即"由新到旧"。
- `nritems` 上限约 `(nodesize-101)/25`，超出说明这不是节点头，应立即丢弃，否则会在随机数据上死循环。
- 数据块（level 不存在）只能靠 chunk 映射 + csum 树验证，不要试图用节点头规则去认。

```python
HDR, ITEM = 0x65, 25
def leaf_items(blk):
    nritems, = struct.unpack_from("<I", blk, 0x60)
    if blk[0x64] != 0 or nritems > (len(blk) - HDR) // ITEM:
        return []
    out = []
    for i in range(nritems):
        base = HDR + i * ITEM
        objid, typ, off = struct.unpack_from("<QBQ", blk, base)
        ioff, isize = struct.unpack_from("<II", blk, base + 17)
        out.append((objid, typ, off, blk[HDR + ioff:HDR + ioff + isize]))
    return out
# 常见 key type：1 INODE_ITEM、12 INODE_REF、84 DIR_ITEM、96 DIR_INDEX、
# 108 EXTENT_DATA、132 ROOT_ITEM、144 ROOT_BACKREF、156 ROOT_REF、
# 168 EXTENT_ITEM、169 METADATA_ITEM、178 EXTENT_DATA_REF、228 CHUNK_ITEM
```

### extent 引用计数与删除后的可达性

- `EXTENT_ITEM(168)` 键 offset 是长度（数据）或 level（元数据）；值 24 字节 `refs u64 + generation u64 + flags u64`，元数据后跟 18 字节 `tree_block_info`（key 17 + level 1）。
- `METADATA_ITEM(169)` 键 offset 即 level，值只有 24 字节；这是 `SKINNY_METADATA` 的省空间形式，两种都要支持。
- `EXTENT_DATA_REF(178)` 为内联引用，值 `root u64 + objectid u64 + offset u64 + count u32`；引用多到装不下才溢出成 `SHARED_DATA_REF(184)`。
- 删除子卷的链式后果：root tree 的 `ROOT_ITEM` 被删 → 该树所有块的 refs 减 1 → 归零块进 free space；**物理内容不动**，直到被新写覆盖。
- 因此"删了还能不能救"取决于两点：是否有快照/其他子卷共享同一 extent（`refs > 1` 则必然存活），以及删除后写入量是否覆盖到目标块。
- `subvolume delete` 之后通常还能靠 `btrfs-find-root` + `restore -t` 找回；`btrfs subvolume delete -R` 递归删除或后续大量写入后只剩 carve。
- 文件内容定位链：`INODE_ITEM(1)` 拿 size/nbytes → 逐条 `EXTENT_DATA(108)` 拿 `disk_bytenr/disk_num_bytes/offset/num_bytes` → chunk 映射 → 解压。
- `EXTENT_DATA` 的 `type`：0 内联（数据在 item 尾部）、1 普通、2 prealloc（内容为未初始化零，不要当明文）。
- 引用计数与 quota 是两套账：`QGROUP` 的 referenced 不等于 extent refs，混用会误判"还有人引用"。

### 子卷、快照与 root tree 血统

- root tree（对象 1）里每个子卷一条 `ROOT_ITEM(132)`，键 objectid 即 subvol id，offset 固定为 `-1`（`0xffffffffffffffff`）。
- `ROOT_ITEM` 关键字段：`root_dirid`、`bytenr`（树根物理/逻辑地址）、`generation`、`last_snapshot`、`flags`、`refs`、`drop_progress`、`drop_level`。
- 快照是另一个 `ROOT_ITEM`，`flags` 带 `RDONLY=1`；刚建立时 `bytenr` 与源子卷相同，源继续写触发 CoW 后两边 bytenr 分叉。
- `ROOT_REF(156)`/`ROOT_BACKREF(144)` 记录父子目录与名字，`subvolume list` 的 path 就由这些 ref 拼出，删了子卷但 ref 残留时仍能看到路径。
- 默认子卷由 `incompat_flags` 的 `DEFAULT_SUBVOL(0x2)` 结合 root tree 里的 `DIR_ITEM` 决定；`FS_TREE_OBJECTID=5` 只是初始根。
- `btrfs subvolume list -a -p -c -u -q -R -t`：全部、父 id、otime、uuid、qgroup、received uuid、表格式。
- `btrfs subvolume show <path>` 打印 Generation、Parent、Snapshot(s)、Flags，是判断"快照血统"最快的命令。
- UUID tree（对象 9）以子卷 uuid 为键、subvol id 为值；root tree 被破坏时可用它反查 id。
- 被删子卷的 `ROOT_ITEM` 若所在叶子未被覆盖，`dump-tree -t 1` 仍能看到；看不到就按 `owner=1` 扫旧叶子，按 generation 排序还原时间线。

### send stream 结构

- 流头 17 字节：13 字节 magic `btrfs-stream`（含结尾 NUL）+ `version u32`；不以此开头的都不是 send 流。
- 之后是命令记录：`len u32 + cmd u16 + crc32 u32`，`len` 覆盖 cmd 与其后数据，crc 具体覆盖区间随版本略有差异，以 `receive --dump` 为准。
- 每条命令负载是 TLV：`type u16 + len u16 + data`；类型包括 UUID、CTRANSID、INO、SIZE、DATA、DATA_OFFSET、RNAME 等，编号随 btrfs-progs 版本增补。
- 常见命令：`SUBVOL`、`SNAPSHOT`、`MKFILE`、`MKDIR`、`SYMLINK`、`RENAME`、`LINK`、`UNLINK`、`RMDIR`、`WRITE`、`CLONE`、`TRUNCATE`、`CHMOD`、`CHOWN`、`UTIMES`、`END`。
- `WRITE` 携带 `DATA` 属性即文件明文，大文件被切成多条；`CLONE` 表示从源偏移复制，网络里没有该段数据，必须配合 `UPDATE_EXTENT` 才能拼完整。
- `btrfs receive --dump < stream.bin` 只做文本解析不落盘，输出 `subvol`/`mkfile`/`write`/`rename`/`end` 序列，是 CTF 首选。
- `btrfs receive /tmp/out < stream.bin` 才真正重建目录树；重建后按 mtime 排序即可定位被改动的文件。
- 若前面出现 `snapshot` 命令指向父快照，说明这是增量流，父快照数据不在流里，必须找题目另给的 base 镜像，否则缺文件。
- 流内时间戳来自 `UTIMES` 命令而非文件系统当前时钟，所以重建后时间线可直接当证据用。

### restore / check / scrub 的边界

- `btrfs restore` 只走**当前** fs tree，不恢复已删除文件；参数：`-t` 指定树根、`-s` 取快照、`-u` 解压、`-i` 忽略错误、`-v` 详细、`-D` 干跑、`-o` 覆盖。
- `restore` 只写目标目录、不碰源设备，但要求设备未挂载（或仅只读挂载），否则一致性无保证。
- `btrfs check` 默认只读；加 `--check-data-csum` 才校验数据块；`--repair` 会写盘，取证场景一律禁用。
- `btrfs rescue super-recover` 从三副本挑可用超级块；`chunk-recover` 重建 chunk 树，慢但能救被抹的 `sys_chunk_array`。
- `btrfs rescue zero-log` 清 log tree，会丢掉最近未提交写入——恰好是取证最想要的部分，除非只为挂载否则别用。
- `scrub` 会按 csum 用副本重写坏块，**取证镜像严禁 scrub**；只读挂载 + `--check-data-csum` 才是安全校验路径。
- `mount -o ro,norecovery` 阻止内核回放 log tree；`rescue=all` 让内核忽略多数一致性错误，能救读到一半的镜像。
- `btrfs-image -c9 -t4` 生成只含元数据的压缩镜像（丢数据块），适合只考结构的题；`-c0` 关闭压缩。

## 攻击链与解题流程

### Step 1 确认文件系统边界与超级块

**目的**：拿到可信的 `nodesize`/`generation`/`fsid`，确定后续所有偏移的单位。

**命令**：`btrfs inspect-internal dump-super -f disk.img`，同时 `grep -aboP '_BHRfS_M' disk.img` 找全部副本偏移。

**失败分支**：magic 缺失时按 `blk` 分区表找可能的 btrfs 分区起点（分区起始 + `0x10000`），仍失败则说明超级块被抹，直接进 Step 5 的块扫描。

### Step 2 用 sys_chunk_array 读到 chunk 树

**目的**：把 `chunk_root` 逻辑地址换算成物理地址，读出完整 chunk 映射。

**命令**：`btrfs inspect-internal dump-tree -t 3 disk.img`；自写解析时先按 `0xa0` 大小解出 sys_chunk_array 再递归。

**失败分支**：`chunk_root` 读不出（映射缺失）时试 `btrfs rescue chunk-recover -v disk.img`；再不行就按 extent 树里的 `BLOCK_GROUP_ITEM(192)` 反推 chunk 长度。

### Step 3 枚举子卷、快照与目标树根

**目的**：确定 flag 所在 fs tree 的 `bytenr`，区分"当前状态"和"快照状态"。

**命令**：`btrfs inspect-internal dump-tree -t 1 disk.img | grep -A6 ROOT_ITEM`，配合 `btrfs subvolume list -a -p -c -u`。

**失败分支**：root tree 里目标 id 缺失 → `btrfs-find-root -a disk.img` 扫残留根，按 owner 与 generation 挑最像的，再用 `restore -t <bytenr>` 验证是否含目标文件名。

### Step 4 按 EXTENT_DATA 取回文件内容

**目的**：把 inode 的逻辑区间落到物理块，处理内联、压缩、prealloc、空洞四种情况。

**命令**：`btrfs restore -vi -t <bytenr> disk.img /tmp/out`；失败时用 `btrfs-map-logical -l <logical> disk.img` 逐段核对物理偏移再手工读。

**失败分支**：数据块 csum 不过 → 说明被覆盖，改从 DUP/RAID1 第二副本读；两副本都坏则按 chunk 空洞找旧数据，或转 Step 5 carve。

### Step 5 交叉校验与时间线回填

**目的**：确认恢复出的内容是"删除前版本"而不是残留碎片，并给出可信时间线。

**命令**：`btrfs check --check-data-csum --readonly disk.img`，再对每个候选文件比对 `INODE_ITEM` 的 mtime/otime 与 `ROOT_ITEM.generation`。

**失败分支**：csum 全过但内容明显是零/旧数据 → 说明落在 prealloc 或已释放块，改用 `btrfs-find-root` 的另一代根重做 Step 3–4。

## 常见变体与绕过

- **超级块被抹**：三副本 magic 全坏但数据区完好；判据是 `dump-super` 报 bad magic 而镜像中部仍有 `_BHRfS_M` 片段或高熵块；动作是扫副本或从 chunk-recover 重建。
- **只有 send stream**：没有块设备可读；判据是文件头 13 字节为 `btrfs-stream`；动作是 `receive --dump` 逐条还原，再按 WRITE 的 DATA 拼接。
- **增量 send 流缺 base**：流里第一条是 `snapshot` 指向不存在的父；判据是重建后大量文件缺失且命令序列从 snapshot 开始；动作是寻找同题 base 镜像或接受部分恢复。
- **删子卷 + 大量写入**：`find-root` 仍能扫到根但 `restore` 报错；判据是 `restore -t` 输出 `cannot open root` 或读到一半 EIO；动作是逐块按 owner 过滤后手工重拼 fs tree。
- **metadata DUP 两份不一致**：一份被覆盖；判据是同一逻辑地址两份物理内容 csum 只有一份通过；动作是取通过的那份，并记录另一份的差异作为"被改过"的证据。
- **小节点 4K + 大 extent**：节点只有 4K，单叶子装不下大目录；判据是 `nritems` 很小而 level 很深；动作是递归实现要写对，别假设一层叶子能列全目录。
- **压缩 + 内联**：`EXTENT_DATA.type=0` 且 `compression` 非零；判据是 item 载荷前几字节不是明文而是 zlib/zstd 头；动作是先按 `ram_bytes` 解压再截断。
- **RAID1C3/C4 多副本**：`num_stripes` 为 3 或 4；判据是 chunk type 含 `0x200`/`0x400`；动作是逐个 stripe 试读，忽略缺失设备。
- **被伪装成 ext4 的镜像**：分区表写 ext4 但偏移 `0x10000` 有 btrfs 超级块；判据是 `file` 与 magic 冲突；动作是以 magic 为准，绕过分区表直接按偏移读。

## 工具与脚本模板

- `btrfs inspect-internal dump-super -f <img>`：打印超级块全部字段与三副本 generation，判断哪份最新。
- `btrfs inspect-internal dump-tree -t <1|2|3|5> <img>`：直接 dump root/extent/chunk/fs 树，`-e` 显示扩展 csum。
- `btrfs-find-root -a <img>`：全盘扫树根，输出 `Well block <bytenr>(gen: N, level: L)`，恢复已删子卷的关键。
- `btrfs restore -vi -t <bytenr> <img> <out>`：按指定树根恢复，`-s` 含快照、`-u` 解压、`-D` 干跑只列文件。
- `btrfs subvolume list -a -p -c -u -q -R -t <mnt>`：一次性拿到 id/父/otime/uuid/qgroup。
- `btrfs subvolume show <path>`：看单个子卷的 Generation、Parent、Snapshots、Flags。
- `btrfs check --check-data-csum --readonly <img>`：只读校验数据 csum，定位被改块。
- `btrfs rescue super-recover -v <img>` / `chunk-recover -v <img>`：救超级块与 chunk 树。
- `btrfs-map-logical -l <logical> <img>`：打印逻辑地址对应的物理偏移与设备。
- `btrfs receive --dump < stream.bin>`：文本化 send stream，不落地即可读文件内容。
- `btrfs-image -c9 -t4 <img> out.img`：只含元数据的压缩镜像，便于小存储比对。
- `losetup -r -f --show <img>` + `mount -o ro,norecovery`：只读挂载，不触发 log 回放。
- `grep -aboP '_BHRfS_M' <img>`：按字节偏移列出全部超级块副本位置。
- `xxd -s <off> -l 512 <img>`：核对节点头/叶子 item 的原始字节。

最小扫描脚本（依赖 `pip install crc32c`，仅适用于 crc32c 且 nodesize=16K 的镜像，其他情况改步长与 csum 长度）：

```python
import sys, struct, crc32c
NODESIZE = 0x4000
img = open(sys.argv[1], "rb").read()
seen = {}
for off in range(0, len(img) - NODESIZE, 0x1000):
    blk = img[off:off + NODESIZE]
    if crc32c.crc32c(blk[0x20:]) != struct.unpack_from("<I", blk, 0)[0]:
        continue
    bytenr, = struct.unpack_from("<Q", blk, 0x30)
    gen, owner = struct.unpack_from("<QQ", blk, 0x50)
    if bytenr != off:            # 自指校验，过滤误命中
        continue
    seen.setdefault((owner, gen), []).append((off, blk[0x64]))
for (owner, gen), v in sorted(seen.items(), key=lambda kv: -kv[0][1]):
    print(owner, gen, len(v), [hex(o) for o, _ in v][:4])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `dump-super` 正常但 `dump-tree` 立刻报 IO 错 | `sys_chunk_array` 被裁掉或镜像缺尾 | 用 `rescue chunk-recover` 重建，或按 `BLOCK_GROUP_ITEM` 反推 |
| 恢复出的文件长度对但内容全零 | 命中 prealloc extent（type=2） | 跳到下一个 `EXTENT_DATA`，不要把零当明文 |
| 文本文件出现规律性重复 | 把 `disk_num_bytes` 当明文长度，未按 `num_bytes` 截断 | 先用 `ram_bytes` 解压再取 `num_bytes` |
| `subvolume list` 里有 id 但没有路径 | `ROOT_REF` 的父目录已被删 | 用 `uuid tree` 或 `ROOT_BACKREF` 反查，仍不行就按 id 直接 `-t` |
| csum 全部校验失败 | `csum_type` 不是 crc32c，长度用错 | 先读 `0xc8` 再选算法，sha256/blake2b 是 32 字节 |
| `restore` 报 `cannot open root` | bytenr 对但 level/代次不匹配 | 用 `btrfs-find-root` 给出的完整 `(bytenr, gen)`，并确认 generation 与根一致 |
| 扫描出大量"节点"但内容乱码 | 只验了 csum 没验 bytenr 自指与 fsid | 三条件同时校验，再看 `nritems` 是否超上限 |
| 挂载后看到的是最新状态，flag 已被删 | 内核自动回放了 log tree | 改用 `ro,norecovery`，或直接离线解析 log_root |

验证：

- 验证：`dump-super` 三副本的 fsid 一致且至少一份 csum 通过，才算定位到可信超级块。
- 验证：`restore` 出的文件再用 `INODE_ITEM.nbytes` 与 `EXTENT_DATA` 长度之和比对，一致才算拼接正确。
- 验证：`--check-data-csum` 对目标文件涉及的每个 extent 都返回通过，才算内容未经改动。
- 验证：`btrfs-find-root` 给出的 bytenr 能被 `dump-tree` 成功展开出 `INODE_ITEM`，才算根有效。
- 验证：恢复文件的 mtime 落在 `ROOT_ITEM` 的 generation 时间窗内，才算时间线自洽。

## 进阶方向

- 研究 `EXTENT_TREE_V2`（incompat `0x2000`）下 extent 树分层后的记录格式变化，写一个同时支持 v1/v2 的引用统计器并用自建镜像验证。
- 复原 `btrfs subvolume delete -R` 后 free space 被部分复用的场景：构造"写入 30% 后删除子卷"的镜像，测量 `find-root` 存活率与写入量的关系。
- 实现 send stream 的完整 TLV 解码器，覆盖 `CLONE` + `UPDATE_EXTENT` 的稀疏拼接，用 `btrfs send` 生成的流做回归。
- 针对 `NO_HOLES` 与 ZONED 模式的空洞语义差异做实验：同一文件在两种 incompat 下删除后残留块数量对比。
- 用 `btrfs-map-logical` 反向验证自写 chunk 映射在 RAID10 条带下的正确性，覆盖 `stripe_len=64K` 与 `16K` 两种。
- 分析 log tree 的写入顺序：用 `norecovery` 挂载后手工解析 log_root，验证"最后一次未提交写入"是否真的包含被删文件名。

## 参考来源

- Linux 内核文档 Btrfs：https://www.kernel.org/doc/html/latest/filesystems/btrfs.html（访问于 2026-12-13）
- Btrfs 官方文档站：https://btrfs.readthedocs.io/（访问于 2026-12-13）
- btrfs-progs 仓库（含 `dump-super`/`dump-tree`/`restore` 实现）：https://github.com/kdave/btrfs-progs（访问于 2026-12-13）
- 内核 `fs/btrfs/ctree.h`（超级块、节点头、item 与 key 定义）：https://github.com/torvalds/linux/blob/master/fs/btrfs/ctree.h（访问于 2026-12-13）
- `btrfs-restore(8)` 手册：https://man7.org/linux/man-pages/man8/btrfs-restore.8.html（访问于 2026-12-13）
- `btrfs-inspect-internal(8)` 手册：https://man7.org/linux/man-pages/man8/btrfs-inspect-internal.8.html（访问于 2026-12-13）
- Btrfs wiki：On-disk Format 与 Send stream 章节（btrfs.wiki.kernel.org，现存档）（访问于 2026-12-13）
