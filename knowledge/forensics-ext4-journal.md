---
title: "CTF Forensics - ext4 journal 与 inode 级删除恢复"
categories: ["forensics"]
topics:
  - "ext4 超级块/块组描述符/inode 字段偏移"
  - "extent 树与 i_block 内联项解码"
  - "jbd2 journal 块类型与事务回放"
  - "删除语义、inode 清零范围与 orphan 残留"
  - "debugfs/TSK/ext4magic 恢复路径与覆盖判定"
signals:
  - "偏移 1024 处出现 53 EF（superblock magic 0xEF53）"
  - "dumpe2fs 输出含 Filesystem features: has_journal extents 64bit metadata_csum"
  - "Journal inode 为 8，且镜像中可见 jbd2 magic C0 3B 39 98"
  - "题目给 Linux 磁盘镜像并要求恢复已删除文件/回答删除时间"
  - "tsk fls 输出中文件名前带 * 号（已删除 inode）"
  - "inode 的 i_dtime（0x14）非 0 而 i_links_count 为 0"
  - "i_block 首两字节为 0A F3（extent header magic 0xF30A）"
load_when: "需要从 ext4 镜像恢复被删文件、判断删除时刻、或解释 journal 中可见/不可见内容时加载"
---

# CTF Forensics - ext4 journal 与 inode 级删除恢复

> **适用版本**：Linux 2.6.30+（ext4 默认启用 delalloc）至 6.x；ext4 关闭 journal 则退化为 ext2 语义；metadata_csum 自 e2fsprogs 1.43 起默认开启
> **最后更新**：2026-12-13
> **覆盖**：超级块与块组几何、inode/extent 解码、jbd2 事务与描述符块、删除清零与 orphan、ext4magic/TSK 恢复判据
> **参考**：kernel Documentation/filesystems/ext4、jbd2.h、e2fsprogs、ext4magic、Sleuth Kit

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

- 看到镜像偏移 1024 处两字节 `53 EF`，说明是 ext2/3/4 家族；仅凭这个 magic 不能区分版本，必须看 feature 位。
- 看到超级块 0x60 的 `s_feature_incompat` 含 `0x40`（EXTENTS），说明是 ext4（或 ext3 挂 extents 的实验配置，实机几乎不存在）。
- 看到 `s_inode_size`（0x58）为 256，说明 ext4 典型布局；为 128 且无 extents，则删除行为更接近 ext3，旧 inode 残留更多。
- 看到 `dumpe2fs -h` 输出 `Filesystem features: has_journal ext_attr resize_inode dir_index filetype extent 64bit flex_bg sparse_super large_file huge_file dir_nlink extra_isize metadata_csum`，说明 journal 与校验和都在，恢复必须处理 inode 校验。
- 看到 `s_feature_incompat` 含 `0x4`（RECOVER），说明文件系统未干净卸载、journal 有待回放的完整事务，这是恢复成功率最高的时刻。
- 看到 `blkid` 输出 `TYPE="ext4"` 且镜像只有几十 MB，说明块大小多为 1024，块组描述符从块 2 开始，几何计算别按 4096 算。
- 看到 `debugfs` 提示 `Filesystem features:` 里没有 `has_journal`，说明退化为 ext2，只能靠 inode 残片与 `blkls` 雕复。
- 看到 `fls -rd` 输出形如 `r/r * 12: file.txt`，星号表示该 inode 已被释放，路径由父目录项推断，需验证父目录项是否也已被清。
- 看到 `i_dtime` 非 0，说明该 inode 在某时刻被释放过；即使 inode 大部分字段已清零，这个 4 字节也常保留并给出秒级删除时间。
- 看到 `i_links_count == 0` 但 `i_blocks` 非 0，说明 inode 已 unlink 但块尚未回收（orphan 或延迟释放窗口），此时 `icat` 仍能取到完整数据。
- 看到 i_block 首两字节 `0A F3`，说明是 extent 树而非 15 个直接块指针，块寻址必须走 extent 解析，直接读 i_block[0] 会得到垃圾。
- 看到 `i_flags` 含 `0x800`（ENCRYPT_FL），说明目录内容被 fscrypt 加密，没有密钥时只能拿到密文与元数据。
- 看到 `i_flags` 含 `0x10000000`（INLINE_DATA），说明小文件内容直接存在 inode 的 i_block 区域，按 extent 找块会得到"零字节"的假错误。

- 看到 ext4 且有 journal → 下一步立刻 `dd` 出 journal inode 的块范围单独保存，别在整盘上反复扫描。
- 看到 `s_start != 0`（journal 头）→ 下一步先判断是否要回放：取证场景应**禁止**回放，改用只读副本复制 journal 后再分析。
- 看到挂载报 `EXT4-fs error ... checksum invalid` → 下一步用 `debugfs -c`（catastrophic 只读模式）绕过 journal 与校验读取。
- 看到目标文件 inode 已清零 → 下一步转 journal 描述符块找该 inode 表块的旧副本，而不是死磕 inode 本身。
- 看到数据块被重新分配（块位图对应位为 1 且属其他文件）→ 下一步判定"数据已覆盖"，改用雕复找残留片段。
- 看到题目问"删除时间"→ 下一步取 `i_dtime` + `i_ctime` + journal 提交块时间三重比对，单靠 `i_dtime` 只能给下界。
- 看到文件是 4 KB 以下的小文件 → 下一步优先考虑 inline data 或 extent 尾部碎片，别直接 photorec。

**按序补测清单（命中即止）**

1. `file image.dd` + `xxd -s 1024 -l 64 image.dd` 确认 magic 与 `s_log_block_size`，先算出块大小。
2. `dumpe2fs -h image.dd` 或 `fsstat -f ext4 image.dd`，拿 features、inode size、journal inode、块组数。
3. `fls -f ext4 -rp image.dd | grep -E '^\S+ \*'` 列出全部已删除 inode，确定目标候选。
4. 对候选执行 `istat -f ext4 image.dd <inode>`，看 `dtime`、`links`、extent 列表是否还在。
5. 若 inode 不可用，`debugfs -R "logdump -a"` 导出 journal，按 inode 表块号反查旧副本。
6. 若都没有，`blkls` 取未分配块 + `photorec`/`grep` 雕复，最后用哈希与题给清单比对。

## 核心知识点

### 超级块与块组几何

| 偏移 | 字段 | 长度 | 用途 |
| --- | --- | --- | --- |
| 0x00 | s_inodes_count | 4 | inode 总数，用于合法性校验 |
| 0x04 | s_blocks_count_lo | 4 | 块总数低 32 位 |
| 0x14 | s_first_data_block | 4 | 1K 块时为 1，否则为 0 |
| 0x18 | s_log_block_size | 4 | 块大小 = `1024 << 值`（0→1K，2→4K） |
| 0x20 | s_blocks_per_group | 4 | 块组大小，备份超级块定位依赖它 |
| 0x28 | s_inodes_per_group | 4 | inode 号 → 组号/组内索引 |
| 0x38 | s_magic | 2 | `0xEF53` |
| 0x58 | s_inode_size | 2 | 128/256/512，inode 表步长 |
| 0x5C | s_feature_compat | 4 | 含 `0x4` 表示 has_journal |
| 0x60 | s_feature_incompat | 4 | `0x40` extents、`0x80` 64bit、`0x4` RECOVER |
| 0x68 | s_uuid | 16 | 校验和计算种子、关联同卷各副本 |
| 0xE0 | s_journal_inum | 4 | journal inode 号，通常为 8 |
| 0xFE | s_desc_size | 2 | 块组描述符大小，64bit 时为 64 |

- 块组号 = `(ino - 1) / s_inodes_per_group`，组内索引 = `(ino - 1) % s_inodes_per_group`，inode 表地址 = `bg_inode_table * block_size + 索引 * s_inode_size`。
- 块组描述符表位置：块大小为 1024 时从块 2 开始，否则从块 1 开始；64bit 特性下每个描述符 64 字节，否则 32 字节。
- 描述符关键字段：`0x00` 块位图块号、`0x04` inode 位图块号、`0x08` inode 表块号（低 32 位）、`0x1C` `bg_itable_unused_lo`（尾部未用 inode 数，可用于缩小扫描范围）。
- `bg_flags` 的 `0x1` 为 INODE_UNINIT、`0x2` 为 BLOCK_UNINIT，表示位图未初始化（全 0），此时不能靠位图判断"块空闲"。
- 稀疏备份超级块位于 1、3、5、7、9、25、27… 号块组（3 和 5 的幂），主超级块损坏时用 `e2fsck -b <块号>` 恢复。
- `dumpe2fs -h` 会直接打印 `Block size`、`Inode size`、`Journal inode`、`Journal size`，是几何计算前必跑的一条命令。
- flex_bg（`0x200`）会把多个组的位图/inode 表集中存放，导致 inode 表不在本组块范围内——按"组起始 + 偏移"硬算会错。
- bigalloc（`0x200` ro_compat）以簇为分配单位，位图一位代表一个簇（默认 16 块），块计数换算必须乘簇因子。

```bash
# 先用只读方式取出几何信息，再单独备份 journal
dumpe2fs -h /evidence/disk.img | egrep -i 'Block size|Inode size|Journal (inode|size)|features|Block count|Inode count'
debugfs -R 'stat <8>' /evidence/disk.img      # journal inode 的块列表
dd if=/evidence/disk.img of=/evidence/journal.bin bs=4096 skip=$((0)) count=0 status=none
```

- 上一条 `dd` 只是占位示意：真实用法是先用 `debugfs -R 'dump <8> journal.bin'` 把 journal inode 内容整体导出，再对副本分析。
- 超级块末尾 `0x3FC` 有 `s_checksum`，metadata_csum 下手工改超级块必须重算 CRC32C，否则 `e2fsck` 直接报错。

### inode 布局与 extent 树

| 偏移 | 字段 | 长度 | 取证含义 |
| --- | --- | --- | --- |
| 0x00 | i_mode | 2 | 文件类型 + 权限（0x8000 普通、0x4000 目录、0xA000 链接） |
| 0x04 | i_size_lo | 4 | 文件大小低 32 位 |
| 0x08 | i_atime | 4 | 访问时间（秒，`relatime` 下更新不频繁） |
| 0x0C | i_ctime | 4 | inode 状态变更时间（改权限/改名会更新） |
| 0x10 | i_mtime | 4 | 内容修改时间 |
| 0x14 | i_dtime | 4 | **删除时间**，删除后仍常保留 |
| 0x1A | i_links_count | 2 | 硬链接数，0 表示已释放 |
| 0x1C | i_blocks_lo | 4 | 占用 512 字节扇区数，可用于判断是否仍有数据 |
| 0x20 | i_flags | 4 | `0x80000` EXTENTS、`0x800` ENCRYPT、`0x10000000` INLINE_DATA |
| 0x28 | i_block[15] | 60 | extent 树根或直接块指针 |
| 0x64 | i_generation | 4 | 与 inode 号一起参与校验和 |
| 0x6C | i_size_high | 4 | 大小高 32 位 |
| 0x7C | l_i_checksum_lo | 2 | inode 校验和低位 |
| 0x80 | i_extra_isize | 2 | 额外字段长度，决定 `i_crtime` 是否有效 |
| 0x90 | i_crtime | 4 | 创建时间（ext4 新增，ext2/3 无） |

- extent 头：`eh_magic(0xF30A) + eh_entries + eh_max + eh_depth + eh_generation`，共 12 字节，其后是项数组。
- extent 项 12 字节：`ee_block(u32 逻辑块号) + ee_len(u16) + ee_start_hi(u16) + ee_start_lo(u32)`；`ee_len` 最高位为 1 表示 unwritten（预分配但无数据）。
- `eh_depth == 0` 时项是数据 extent；`depth > 0` 时项是索引节点（`ei_block + ei_leaf_lo/hi`），需递归到叶。
- 单个 inode 内最多放 4 个 extent 项（12 + 4×12 = 60 字节）；超过则树深度增加，索引块存放在普通数据块中。
- `ee_len` 最大 32768 块（含）；`ee_len == 0` 或 `32768` 是异常值，说明 inode 被部分覆盖。
- `i_flags & 0x80000` 为 0 时 i_block 是 15 个 32 位直接/间接块指针（ext2/3 语义），此时 extent 解析器会直接报 magic 错。
- 目录的 `i_size` 是目录项区大小，目录项格式为 `inode(4) + rec_len(2) + name_len(1) + file_type(1) + name`，删除只把 `inode` 置 0、合并 `rec_len`。
- 删除目录项后，旧名字字节仍留在目录块内，`fls` 正是靠扫描 `inode != 0` 的项判断"存活"，靠父目录 shell 找已删名字。
- `i_extra_isize >= 28` 时 `i_crtime`(0x90) 与纳秒扩展字段有效；否则创建时间不存在，别把 0 当 1970 年。

```python
# 从镜像直读 inode 并解析 extent（仅标准库，验证几何计算是否正确）
import struct, sys
img, ino = sys.argv[1], int(sys.argv[2])
f = open(img, 'rb'); sb = f.read(0x400)[0x400:] if False else None
f.seek(1024); s = f.read(0x400)
bs = 1024 << struct.unpack_from('<I', s, 0x18)[0]
ipg = struct.unpack_from('<I', s, 0x28)[0]
isz = struct.unpack_from('<H', s, 0x58)[0]
grp, idx = (ino - 1) // ipg, (ino - 1) % ipg
gdt = 2 if bs == 1024 else 1
f.seek(gdt * bs + grp * 32 + 0x08); tbl = struct.unpack('<I', f.read(4))[0]
f.seek(tbl * bs + idx * isz); i = f.read(isz)
mode, size, dtime, links = struct.unpack_from('<H', i, 0)[0], struct.unpack_from('<I', i, 4)[0], struct.unpack_from('<I', i, 0x14)[0], struct.unpack_from('<H', i, 0x1a)[0]
print('mode=%o size=%d dtime=%d links=%d extents=%s' % (mode, size, dtime, links, i[0x28:0x2a].hex()))
for k in range(struct.unpack_from('<H', i, 0x2a)[0]):
    o = 0x2c + k * 12
    blk, ln, hi, lo = struct.unpack_from('<IHHI', i, o)
    print('  LBA %d..%d -> pblock %d' % (blk, blk + (ln & 0x7fff) - 1, (hi << 32) | lo))
```

- 脚本只处理 depth=0 的 inode 内 extent；一旦 `eh_depth > 0`，必须按 `ei_leaf` 读索引块再迭代，做题时先确认深度再决定是否值得手工写。
- 校验和字段（`l_i_checksum_lo`）只在 metadata_csum 下有效，手工修 inode 必须重算，否则 `e2fsck -fn` 会把它当损坏并丢弃该 inode。

### jbd2 journal 块布局

| 块类型 | `h_blocktype` | 作用 |
| --- | --- | --- |
| 描述符块 | 1 | 列出本事务要写的目标块号 + 紧随其后的数据块 |
| 提交块 | 2 | 事务提交标记，含时间戳与校验和 |
| 超级块 V1 | 3 | 旧格式（无 64bit/校验和） |
| 超级块 V2 | 4 | 现行格式，含 feature 与 s_start |
| 撤销块 | 5 | 声明某些块在旧事务中被释放，禁止再回放 |

- 所有块共 12 字节头：`h_magic(0xC03B3998) + h_blocktype + h_sequence`；`h_sequence` 单调递增，是事务排序的唯一可靠依据。
- journal 超级块在 journal 的第 0 块：`0x0C s_blocksize`、`0x10 s_maxlen`（总块数）、`0x14 s_first`（第一条日志块）、`0x18 s_sequence`（下个事务号）、`0x1C s_start`（首个待回放块，0 表示干净）。
- `s_start != 0` 即"有待回放事务"，对应文件系统超级块的 RECOVER 标志；取证时**不要**用 `mount` 默认行为回放，先拷贝 journal。
- 描述符块的 tag 顺序：`t_blocknr(u32)` + 校验(u16) + `t_flags(u16)`，64bit 特性下追加 `t_blocknr_high(u32)`；标志位 `0x1` ESCAPE（首 4 字节被替换为 magic）、`0x2` SAME_UUID、`0x4` DELETED、`0x8` LAST_TAG。
- 紧随描述符块之后的 N 个数据块，按 tag 顺序一一对应目标块号——这正是"删除前 inode 表块"能被恢复的根本原因。
- 撤销块记录：16 字节头（含 `r_count`）+ 每条 8 字节（64bit 为 16 字节）的 `块号 + 标志`，回放时撤销优先于写入。
- 提交块含 `h_commit_sec`/`h_commit_nsec`（V2 起），可给出该事务的绝对时间——这是 journal 里唯一的高精度时间源。
- 只有带有效提交块的事务才允许回放；无提交块的事务是"未完成写"，回放会毁数据（这也是必须拷贝后再分析的原因）。
- 特征位：`s_feature_incompat` 的 `0x2` 为 64BIT、`0x8` 为 CSUM_V2、`0x10` 为 CSUM_V3、`0x4` 为 FAST_COMMIT；带 CSUM 时每个 tag 与数据块都有 CRC32C，手工拼 journal 必须重算。
- journal 是环形缓冲：写满后从 `s_first` 重新覆盖，恢复窗口 ≈ journal 大小 ÷ 元数据写入速率，实测多为数分钟到数小时。
- `data=ordered`（默认）只记元数据，**数据块不入 journal**；`data=journal` 时数据块也入 journal，可直接从 journal 恢复完整文件内容。

### 删除语义、清零范围与 orphan

- `unlink` 把 `i_links_count` 减 1，归 0 后置 `i_dtime`，把 inode 加入 orphan 链（`s_last_orphan`），由后台 `ext4_orphan_cleanup` 或 `ext4_evict_inode` 回收。
- 只要有进程仍持有 fd，inode 就留在 orphan 链上、数据块不释放，此时 `debugfs`/`icat` 仍能读到完整内容——崩溃镜像里这是最高价值的窗口。
- 真正释放时：inode 位图清位、块位图清位、extent 释放，并把 inode 表槽位的大部分字段清零（继承 ext3 的 memset 语义）。
- 清零是"大部分字段"而非"整槽"：`i_dtime`、`i_mode` 常残留，块指针通常被清空；具体范围随内核版本不同（4.19 与 5.x 系列曾多次调整清理顺序）。
- 因此"读已删 inode 拿回块列表"只在少数版本/时机成立，**默认路线是 journal 里该 inode 表块的旧镜像**。
- 目录删除同理：目录项被合并（`rec_len` 增大、`inode=0`），旧名字字节留在目录块里，可被字符串扫描命中。
- 已释放 inode 号会被下一个新建文件复用，`i_generation` 递增；恢复时必须核对 `i_generation` 与目录项记录是否匹配，否则会拼错文件。
- 硬链接文件的"删除"只减少链接计数，数据仍在另一路径下，先 `ffind` 找全部路径再谈恢复。
- `EXT4_STATE_DA_ALLOC_CLOSE` 与 mballoc 预分配会让 `i_blocks` 在写回前为 0，此时"i_blocks=0 但 i_size>0"是延迟分配的正常态，不是删除痕迹。
- truncate 到 0 与 unlink 都会清 extent，但 truncate 会先更新 `i_size`/`i_mtime`，两者在 journal 中的痕迹不同：unlink 伴随位图清位，truncate 伴随 inode 更新。
- 恢复判定三问：inode 是否还能给出块号？块是否仍未被分配？块内容是否仍是原文件（用已知明文/文件头判断）？

### 恢复工具链与判据

| 工具 | 能力 | 关键限制 |
| --- | --- | --- |
| `debugfs` | 读 inode、dump 内容、logdump 导 journal | 默认按当前元数据，已删 inode 读不到块 |
| `ext4magic` | 解析 journal 里 inode 表旧副本并重建文件 | 依赖 journal 未被覆盖，且 delalloc 下可能无线索 |
| `extundelete` | 用 journal + 块位图恢复指定 inode/文件 | ext4 extents 支持有限，新内核镜像常失败 |
| `tsk`（fls/istat/icat） | 递归列已删项、按 inode 取内容 | 只按现存元数据，不解析 journal |
| `blkls` + `photorec` | 未分配块雕复 | 无文件名，碎片化文件会截断 |
| `e2fsck -fn` | 只读一致性检查，暴露校验错 | 会尝试修复的选项绝不能加 `-y` |

- `debugfs -R "logdump -a" /dev/sdb` 会把所有事务按描述符块逐条打印，输出里能看到被写块号与随后的原内容 hexdump。
- 通过 logdump 找"块号 = 目标 inode 表块"的事务，取该事务数据块里的 inode 表副本，再按组内索引切出目标 inode——这是手工恢复的核心手法。
- `ext4magic` 的 `-f <inode>` 指定目标 inode，`-M` 恢复整目录树，`-L` 只列表；它对 journal 的依赖远高于对当前 inode 表。
- `extundelete --restore-inode <ino>` 需要 inode 位图显示该 inode 已释放且未被复用，否则会拒绝。
- `fls -rd` 的已删项路径是"父目录项 + inode 反查"拼出来的，父目录若也删了，路径可能拼到错误的父级，务必用 `istat` 校验父目录 inode。
- 雕复的判据是内容层面（magic、哈希、结构自洽），不是"看起来像"，必须与题面给的文件大小/哈希对得上。
- `metadata_csum` 环境下，任何手工改元数据的恢复都要重算 CRC32C，否则 `mount` 直接拒绝并可能触发 `e2fsck` 丢 inode。

## 攻击链与解题流程

### Step 1 确认文件系统与几何

**目的**：算出块大小、inode 表位置，避免所有后续偏移全错。
**命令**：`file disk.img; xxd -s 1024 -l 0x60 disk.img; dumpe2fs -h disk.img 2>/dev/null | head -40`
**失败分支**：`dumpe2fs` 报 bad magic → 用 `mmls` 找分区起点，按 `-o <起始扇区>` 偏移重试；镜像有 LVM/RAID → 先用 `losetup -P` 或 `kpartx` 装配出逻辑卷再分析。

### Step 2 建立已删除 inode 清单

**目的**：定位候选文件，拿到 inode 号与时间。
**命令**：`fls -f ext4 -rp disk.img | awk '$2=="*" || /\* [0-9]+:/' | tee deleted.txt`
**失败分支**：fls 输出为空但题面说文件被删 → 说明目录项也被清，改跑 `ils -e` 列所有 inode，按 `dtime` 与 `mode` 过滤；仍空则转 Step 4 的 journal 路线。

### Step 3 用现存 inode 直接取内容

**目的**：在 inode 未被清零/覆盖时直接恢复，成本最低。
**命令**：`istat -f ext4 disk.img <ino>; icat -f ext4 disk.img <ino> > out.bin; sha256sum out.bin`
**失败分支**：`istat` 显示 `i_blocks=0` 或 extent 为空 → 转向 Step 4；`icat` 输出全 0 → 块已被重新分配，转 Step 5 雕复。

### Step 4 从 journal 取 inode 表旧镜像

**目的**：绕过"inode 已清零"，用事务里的旧元数据重建块列表。
**命令**：`debugfs -R "dump <8> journal.bin" disk.img; debugfs -R "logdump -a" disk.img > journal.txt; grep -n "inode table" journal.txt`
**失败分支**：journal 中无该 inode 表块（写满了被覆盖）→ 用 `ext4magic -f <ino> -L` 让工具自己扫；仍无 → journal 无 `data=journal` 时数据本就不可得，直接转雕复并说明依据。

### Step 5 雕复与覆盖判定

**目的**：在元数据不可用的情况下按内容恢复，并给出"是否被覆盖"的结论。
**命令**：`blkls disk.img > unalloc.bin; binwalk unalloc.bin; photorec /d out /cmd disk.img search`（或用 `grep -abo` 找文件头）
**失败分支**：雕复出多个候选 → 用题给大小/哈希/时间窗口筛；碎片化严重 → 按块号升序拼接，用外部引用（PDF xref、JPEG 尾标记）验证完整性。

## 常见变体与绕过

- **data=journal 型**：journal 记录数据块；判据是描述符块后数据的 inode 表块号之外还能看到文件内容块，直接恢复完整文件而非碎片。
- **delalloc 未写回型**：写入后立刻崩溃，块从未分配；判据是 `i_size > 0` 而 extent 为空且块位图对应位为 0，内容根本不存在。
- **inline data 型**：小文件内容在 inode 内；判据是 `i_flags & 0x10000000`，`i_blocks` 很小而 `i_size` 正常。
- **fscrypt 型**：目录加密；判据是父目录 `i_flags & 0x800` 且文件名为 16 字节以上二进制串，无密钥只能给元数据。
- **bigalloc 型**：位图按簇；判据是 `s_clusters_per_group` 远小于 `s_blocks_per_group`，按块号读位图会错位 16 倍。
- **换 inode 复用型**：删除后新文件占用同号；判据是 `i_generation` 与目录项记录不一致，或 `i_dtime < i_crtime`。
- **硬链接型**：unlink 只减计数；判据是 `i_links_count > 0` 而某路径消失，`ffind` 仍能找到其它路径。
- **journal 被清型**：`tune2fs -O ^has_journal` 或重建 journal；判据是 `s_journal_inum` 为 0 或 journal 超级块 `s_maxlen` 异常小。
- **超级块损坏型**：主超级块被覆盖；判据是偏移 1024 处 magic 不是 `53 EF`，用备份超级块 `e2fsck -b 32768` 修复后重来。
- **镜像尾部截断型**：`dd` 只取了前若干 MB；判据是 `s_blocks_count * block_size` 大于镜像实际大小，恢复只能覆盖前半部分。

## 工具与脚本模板

- `dumpe2fs -h <img>`：打印超级块摘要（块大小、inode 大小、features、journal inode/size），所有几何计算的起点。
- `dumpe2fs <img> | grep -i 'Group'`：逐组打印块位图/inode 位图/inode 表块号，用于手工定位。
- `debugfs -R 'stat <ino>' <img>`：读单个 inode 的全部字段，含 extent 列表与 dtime。
- `debugfs -R 'cat <ino>' <img>`：输出 inode 内容（存活文件），重定向到文件即为恢复结果。
- `debugfs -R 'logdump -a' <img>`：导出全部 journal 事务，是手工恢复 inode 表的主命令。
- `debugfs -c -R 'ls -l /' <img>`：catastrophic 只读模式，跳过 journal 与部分校验，镜像脏时首选。
- `debugfs -R 'dump <8> journal.bin' <img>`：把 journal inode 内容整体导出，便于离线搜索。
- `fls -f ext4 -rp <img>`：递归列文件，`*` 前缀即已删除，`-d` 只看目录。
- `istat -f ext4 <img> <ino>`：按 inode 打印属性与块列表（extents），验证 fls 的推断。
- `icat -f ext4 <img> <ino> > out.bin`：按 inode 取内容，已删但仍可读时最有效。
- `ils -f ext4 -e <img>`：列出所有 inode 含未分配，带 dtime，适合批量筛删除时间窗口。
- `ext4magic <img> -f <ino> -L` / `-M -d <outdir>`：按 inode 列/恢复，走 journal 旧元数据。
- `extundelete <img> --restore-inode <ino> --output-dir out`：轻量恢复；对纯 extents 镜像常失败，作备选。
- `blkls <img> > unalloc.bin`：导出未分配块（默认即未分配），`-a` 则取已分配。
- `mke2fs -n <img>`：只读模拟，打印备份超级块块号列表，配合 `e2fsck -b` 修复。
- `e2fsck -fn <img>`：只读校验，暴露 checksum/inode 位图不一致，不写盘（切勿加 `-y`）。

```bash
#!/bin/sh
# 最小恢复流水线：先列已删，再按 inode 取，最后用 journal 兜底
# 依赖：e2fsprogs（debugfs/dumpe2fs/e2fsck）、sleuthkit（fls/istat/icat）、ext4magic（可选）
IMG="$1"; OUT="${2:-./recover}"; mkdir -p "$OUT"
dumpe2fs -h "$IMG" 2>/dev/null | grep -Ei 'Block size|Inode size|Journal inode' | tee "$OUT/geom.txt"
fls -f ext4 -rp "$IMG" 2>/dev/null | grep -E '\* [0-9]+' | tee "$OUT/deleted.txt"
for ino in $(awk -F: '{print $1}' "$OUT/deleted.txt" | grep -oE '[0-9]+$' | sort -u); do
  istat -f ext4 "$IMG" "$ino" >/dev/null 2>&1 || continue
  icat -f ext4 "$IMG" "$ino" > "$OUT/ino_$ino.bin" 2>/dev/null
  [ -s "$OUT/ino_$ino.bin" ] || rm -f "$OUT/ino_$ino.bin"
done
debugfs -c -R 'logdump -a' "$IMG" > "$OUT/journal.txt" 2>/dev/null
wc -c "$OUT"/ino_*.bin 2>/dev/null; grep -c 'Block' "$OUT/journal.txt"
```

- 依赖说明：`fls` 的删除标记与 `icat` 的可用性强相关；`icat` 输出空文件必须删掉，否则后续容易把 0 字节当"恢复成功"。
- `logdump` 输出很大，落盘后再 `grep`，别在终端里翻。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 按 inode 算出的位置全是垃圾 | 块大小按 4 KB 硬编码，实际是 1 KB | 用 `1024 << s_log_block_size` 计算，并核对 `s_first_data_block` |
| inode 表偏移差了一个组 | 忽略 flex_bg 或 64 字节描述符 | 用 `dumpe2fs` 的 "Group N" 行给的 inode 表块号，别自己推 |
| icat 输出全 0 | 块已被回收/清零 | 转 journal 旧镜像或雕复，别反复重试 |
| ext4magic 报 "no journal" | 镜像内 journal 被裁剪或 `has_journal` 被清 | 检查 `s_journal_inum` 与 journal 超级块 magic |
| fls 找不到已删文件 | 目录项被彻底清空 | 用 `ils -e` 按 inode 枚举，或从 journal 找目录块旧镜像 |
| 恢复的文件长度正确但内容错位 | extent 的 `ee_len` 未处理 unwritten 位 | 屏蔽最高位，`unwritten` 的 extent 内容为 0 属正常 |
| mount 报 checksum 错 | 手工改元数据未重算 CRC32C | 用 `debugfs` 写入（它负责校验和），或只读分析不做修复 |
| `i_dtime` 比 `i_mtime` 早 | 时间被工具改写或跨时区渲染 | 统一 UTC；若 dtime < mtime 则判定元数据被篡改 |

- 验证：`dumpe2fs -h` 的 `Block count × Block size` 与镜像文件大小一致（允许尾部余量），才算几何无误。
- 验证：`istat` 给的 extent 块号全部小于 `s_blocks_count` 且不为 0，才算块列表可用。
- 验证：`icat` 输出长度等于 `i_size`，且文件头 magic 与扩展名一致，才算内容恢复成功。
- 验证：恢复出的文件 sha256 与题给哈希一致（若有），才可写进结论；不一致只能报"部分恢复"。
- 验证：判定"被覆盖"必须有块位图对应位为 1 且该块属于另一 inode 的证据，仅凭"内容乱了"不算。
- 验证：`e2fsck -fn` 不报 inode 位图/块位图不一致，才算元数据自洽，此时恢复结果才可采信。

## 进阶方向

- 写一个 jbd2 描述符块解析器，把每个事务的"目标块号 → 旧镜像"建索引，与 `fls` 的已删 inode 联表，量化"journal 能救回多少已删文件"。
- 对比 ext4 4.19 / 5.10 / 6.1 三个内核版本的 `ext4_free_inode` 清零范围，用同一操作序列造镜像，测量残留字节差异，给出"版本 → 残留字段"映射表。
- 研究 `data=journal` 与 `data=ordered` 下恢复率的差异，构造"写文件→删除→断电"三阶段实验，验证 delalloc 的丢失窗口。
- 对 metadata_csum 的 inode 校验和做逆向（crc32c 种子含 fs UUID 与 inode 号），实现"改 inode 后自动重算"，从而修复雕复出的 inode。
- 探索 extent 树的索引块残片：即使 inode 被清零，索引块可能仍在未分配区，据此重建大于 4 段的文件布局，解决碎片化拼接。
- 研究 fscrypt 目录下"无密钥可得的元数据上限"：能否仅凭目录块密文长度与 inode 时间回答"存在过几个文件"。
- 对 bigalloc 与大页（64 KB block）镜像做几何校验器，验证本文偏移表在非 4 KB 块下是否仍成立。
- 把 journal 事务的提交时间与 `$MFT` 类时间线对齐，构建"删除发生在哪个事务、哪个秒"的精确时间线。

## 参考来源

- Linux Kernel, [ext4 磁盘布局文档（Documentation/filesystems/ext4）](https://www.kernel.org/doc/html/latest/filesystems/ext4/index.html)（访问于 2026-12-13）
- Linux Kernel, [jbd2.h：journal 超级块/描述符/撤销块结构定义](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/jbd2.h)（访问于 2026-12-13）
- ext4 Wiki, [Ext4 Disk Layout](https://ext4.wiki.kernel.org/index.php/Ext4_Disk_Layout)（访问于 2026-12-13）
- e2fsprogs, [项目主页（debugfs/dumpe2fs/e2fsck）](https://e2fsprogs.sourceforge.net/)（访问于 2026-12-13）
- man7.org, [debugfs(8) 手册](https://man7.org/linux/man-pages/man8/debugfs.8.html)（访问于 2026-12-13）
- man7.org, [dumpe2fs(8) 手册](https://man7.org/linux/man-pages/man8/dumpe2fs.8.html)（访问于 2026-12-13）
- ext4magic, [项目文档（journal 恢复原理与参数）](https://ext4magic.sourceforge.net/ext4magic_en.html)（访问于 2026-12-13）
- Sleuth Kit, [工具集文档（fls/istat/icat/blkls/jls）](https://www.sleuthkit.org/sleuthkit/)（访问于 2026-12-13）
- CGSecurity, [PhotoRec 文件雕复文档](https://www.cgsecurity.org/wiki/PhotoRec)（访问于 2026-12-13）
