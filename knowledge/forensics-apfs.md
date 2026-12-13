---
title: "CTF Forensics - APFS 容器、快照与加密卷取证"
categories: ["forensics"]
topics:
  - "NXSB 容器超级块与 checkpoint 恢复"
  - "对象头、oid/xid 与 Fletcher-64 校验"
  - "omap 与 B 树节点定位 inode/目录项"
  - "APFS 快照元数据与历史状态回溯"
  - "FileVault 卷头、keybag 与 HFS+ 对照"
signals:
  - "块 0 偏移 0x20 处出现魔数 NXSB（4E 58 53 42）"
  - "卷超级块出现 APSB 且后跟 apfs_role 字段"
  - "apfs-fuse / fsapfsinfo 能列出卷但没有明文文件"
  - "镜像来自 macOS 磁盘，含 EFI 分区与未识别的主分区"
  - "题目出现 keybag、FileVault、crypto user 等关键字"
  - "时间戳为纳秒级且年份集中在 2017 之后"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - APFS 容器、快照与加密卷取证

> **适用版本**：APFS 1.0（macOS 10.13）到当前格式（含 10.15 的卷角色细化、11 的 sealed volume、Apple Silicon 的 16KiB 块）
> **最后更新**：2026-12-13
> **覆盖**：容器/卷超级块与 checkpoint、对象映射树、B 树节点布局、inode 与时间戳、快照回溯、FileVault 与 HFS+ 对照
> **参考**：Apple File System Reference、apfs-fuse、libfsapfs、apfsprogs、The Sleuth Kit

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

- 看到块 0 的 `0x20` 处是 `4E 58 53 42`（`NXSB`），说明这是 APFS **容器**超级块，不是文件系统卷；同一镜像里可能有多卷，别只找一个。
- 看到 `0x24` 处 `nx_block_size` 为 4096，说明后续所有对象号都要乘 4096 换算字节偏移；Apple Silicon 机型也可能给 16384，必须以字段为准。
- 看到卷对象（`APSB`）里 `role` 为 `0x1/0x2/0x40`，说明分别是系统卷/用户数据卷/数据卷，`/Users` 与用户文件通常在 role=0x40 的卷上。
- 看到 `nx_block_count` 与镜像大小不匹配（远大于），说明镜像是稀疏或被截断，末尾对象读不到，先按实际文件大小截断解析。
- 看到 `apfs-fuse` 挂载成功但目录为空、`fsapfsinfo` 却列出大量 inode，说明目录 B 树 key 带哈希（大小写不敏感卷），按名字线性查找会全 miss。
- 看到 inode 时间戳是 19 位十进制纳秒数（如 `1700000000123456789`），说明是 APFS 的 `apfs_timespec`（秒 + 纳秒分离），不是 Unix 秒，除以 1e9 才是秒。
- 看到 `apfs_num_snapshots > 0` 或快照名列表，说明存在卷内快照，删除的文件可能仍在快照的 `sblock_oid` 里，优先于 carve。
- 看到 `nx_keylocker` 的 prange 非零或 `apfs_meta_crypto` 有内容，说明容器/卷加密（FileVault），没有口令时只能读明文元数据。
- 看到镜像外层是 `.dmg` 且 `7z l` 显示 `Apple File System` 或 `GPT`，说明要先剥 DMG 容器（`dmg2img` 或 `7z x`）再按块偏移找 `NXSB`。
- 看到 `H+`/`HX` 魔数（HFS+）却按 APFS 解析，说明是 10.13 之前的旧镜像或混合分区，换 HFS+ 路径重来。

决策与下一步：

- 命中 `NXSB` → 先读 `nx_block_size`、`nx_block_count`、`nx_fs_oid[]`，再逐个卷读 `APSB`，不要直接挂载。
- 有多卷 → 按 `role` 排序，优先 role=0x40（数据卷），`/Users`、`/private` 都在这；系统卷多为只读快照。
- 有 `apfs_num_snapshots` → 用 `fsapfsinfo` 或自写解析取 `j_snap_metadata`，拿 `sblock_oid` 回读历史卷超级块。
- 目录为空但 inode 存在 → 走 omap→fstree 的 B 树，按 `j_drec_hashed_key` 解析，或用 `fsapfsinfo` 导出目录条目。
- `apfs_meta_crypto` 非零 → `fsapfsinfo` 会报 encrypted，改走 keybag 路径；无口令则只做元数据取证。
- 解析到一半对象校验失败 → 换 checkpoint（`nx_xp_desc_base` 指向的旧 NXSB 副本），或换更高/更低的 xid。

按序补测清单（命中即止）：

1. `xxd -s 0 -l 512 disk.img`：确认 `NXSB` 与 `nx_block_size`。
2. `python -c` 读 `nx_fs_oid[]`（`0xb8` 起 100 个 u64），拿到每个卷的块号。
3. 读卷块 `0x20` 处确认 `APSB`，取 `role`、`omap_oid`、`root_tree_oid`。
4. `fsapfsinfo disk.img`：工具会列出卷、快照、是否加密，先拿到全局视图。
5. `apfs-fuse -o vol=N disk.img /mnt`：只读挂载目标卷，先看能否直接取文件。
6. 失败则 `fsapfsmount` 或 TSK `fls -f apfs`，再失败才自写 B 树遍历。

## 核心知识点

### 容器超级块与 checkpoint

- 对象头固定 32 字节：`o_cksum u64`、`o_oid u64`、`o_xid u64`、`o_type u32`、`o_subtype u32`；`o_type` 高位是标志，低位是类型。
- `NXSB` 字段：`0x20` magic、`0x24 nx_block_size`、`0x28 nx_block_count u64`、`0x30 nx_features`、`0x38 nx_readonly_compatible_features`、`0x40 nx_incompatible_features`、`0x48 nx_uuid`。
- `0x58 nx_next_oid`、`0x60 nx_next_xid`、`0x68 nx_xp_desc_blocks`、`0x6c nx_xp_data_blocks`、`0x70 nx_xp_desc_base`、`0x78 nx_xp_data_base`。
- `0x98 nx_spaceman_oid`、`0xa0 nx_omap_oid`、`0xa8 nx_reaper_oid`、`0xb4 nx_max_file_systems`、`0xb8 nx_fs_oid[100]`：卷列表就在最后这个数组里，0 表示空槽。
- 容器把"一致状态"记在 checkpoint：`nx_xp_desc_*` 描述符区保存每次提交的 NXSB 副本，按 xid 递增排列。
- 恢复规则：取 xid 最大且 `o_cksum` 通过、且 `nx_block_count` 与镜像一致的那份 NXSB；不一致说明该 checkpoint 引用了尚未落盘的空间管理结构。
- `nx_incompatible_features` 决定解析分支：`0x10` 表示 sealed volume（Big Sur+），此时系统卷有哈希树，内容不可随便改但可读。
- `nx_fusion_uuid` 非零表示 Fusion Drive（SSD+HDD 逻辑合并），两块盘要一起给，否则对象号换算会错位。
- APFS 的 checkpoint 是"容器级"一致点，卷快照是"卷级"一致点；两者层级不同，别拿卷快照的 xid 去索引容器的描述符区。

```python
import struct
img = open("disk.img", "rb").read()
nx = img[0:4096]
assert nx[0x20:0x24] == b"NXSB"
bs, nblk = struct.unpack_from("<IQ", nx, 0x24)
omap_oid, = struct.unpack_from("<Q", nx, 0xa0)
fs_oids = struct.unpack_from("<100Q", nx, 0xb8)
print("block_size", bs, "blocks", nblk, "omap", omap_oid)
for i, oid in enumerate(fs_oids):
    if oid:
        vol = img[oid * bs: oid * bs + 0x30]
        print(i, oid, vol[0x20:0x24])
```

### 对象头、oid/xid 与 Fletcher-64

- `o_oid` 在物理对象上等于"自身块号"（`oid == 块号`），虚拟对象则由 omap 映射；混淆两者会读到错误块。
- `o_xid` 是写这个对象的最后一次事务 id，同一逻辑对象会有多个 xid 版本，取"小于等于目标快照 xid 的最大值"。
- `o_type` 低位类型：`1 NXSB`、`2 BTREE`、`3 BTREE_NODE`、`5 SPACEMAN`、`0xb OMAP`、`0xc CHECKPOINT_MAP`、`0xd FS`、`0xe FSTREE`、`0xf BLOCKREFTREE`、`0x10 SNAPMETATREE`、`0x11 NX_REAPER`、`0x13 OMAP_SNAPSHOT`。
- `o_type` 高位标志：`0x80000000` 临时对象、`0x40000000` 物理对象、`0x20000000` 无对象头、`0x10000000` 加密、`0x08000000` 非持久；解析前先 `& 0x0fffffff`。
- APFS 校验是 Fletcher-64：把 `o_cksum` 字段当作 0，对整块按 32 位字累加，得到两个 32 位和拼成 64 位；校验不过的块直接丢弃。
- 因为校验覆盖整块，任何字节改动都会暴露；这使"按块扫描 + cksum 过滤"比按魔数扫描可靠得多。
- 临时对象（`0x80000000`）只存在于 checkpoint 之间，镜像里通常不落盘，扫不到不是错误。
- 加密对象（`0x10000000`）的 payload 是密文，但对象头与类型仍公开，可用于统计和定位，不能读内容。

### omap 与 B 树节点

- `omap_phys` 含 `om_tree_oid`（B 树根）、`om_snapshot_tree_oid`、`om_most_recent_snap`；键是 `{oid, xid}`（16 字节），值是 `{flags u32, size u32, paddr u64}`（16 字节）。
- B 树节点头：对象头 32 字节 + `btn_flags u16`（`0x20`）+ `btn_level u16`（`0x22`）+ `btn_nkeys u32`（`0x24`）+ `btn_table_space`（`0x28`）+ `btn_free_space`（`0x2c`）+ 两个 free list（`0x30`/`0x34`），数据区从 `0x38` 开始。
- `btn_flags`：`0x1 ROOT`、`0x2 LEAF`、`0x4 FIXED_KV_SIZE`、`0x8 HASHED`、`0x10 NOHEADER`；`0x2` 才含真实记录，其余是索引。
- 目录项 key 是 `j_drec_hashed_key`：`u32 name_len_and_hash`（低 10 位长度、高 22 位哈希）+ 名字字节；大小写不敏感卷的哈希由规范化名字算出，必须照工具实现，不能自己拼。
- 非固定长度节点的 TOC 是 `kvloc` 数组（每个 4 字节：key 偏移、value 偏移），**偏移相对 TOC 结尾**；固定长度节点只有 `kvoff`（key/value 长度）。
- 索引节点里的 value 是 `{oid, xid}` 形式的下级节点指针，`btn_level` 逐层递减到 0 即叶子。
- omap 查找是"虚拟 oid + 目标 xid"的二维搜索：先找 oid，再在同 oid 的多条记录里取 xid 不超过目标值的最大者。
- `apfs_num_snapshots` 与 `snap_meta_tree_oid` 在卷超级块里；快照树用 `j_snap_metadata_key`（xid）→ `j_snap_metadata_val`。
- 目录 inode 的 `parent_id` 与 drec 的 `file_id` 互为反向指针，两条路都能走；drec 缺失时用 `parent_id` 反查父目录。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 卷能读但目录项名字乱码 | 把 `name_len_and_hash` 当纯长度 | 取低 10 位为长度，名字从第 4 字节开始 |
| omap 查不到目标 oid | 用当前 xid 查了历史对象 | 改为 `<= 快照 xid` 的最大记录 |
| B 树越读越乱 | `btn_level` 没有递减，进了环 | 记录已访问块号，深度超过 8 就放弃 |
| 记录值像指针但解不出 | 固定/非固定 KV 判错 | 看 `btn_flags & 0x4`，两套 TOC 布局不同 |
| 快照树里 sblock_oid 指向空块 | 该 checkpoint 已被回收 | 换下一个快照，或用容器 checkpoint 回退 |

### inode、扩展字段与时间戳

- `j_inode_key` 是 `{obj_id, type=3}`；`j_inode_val` 依次是 `parent_id`、`private_id`、四个 `apfs_timespec`、`owner`、`group`、`mode`、`flags`、`xfields`。
- `apfs_timespec` = `i64 tv_sec + i32 tv_nsec`，语义是"自 1970-01-01 UTC 起的秒 + 纳秒"，与 HFS+ 的 1904 纪元差 2082844800 秒。
- 四个时间是 create/mod/change/access；`create_time` 是 birth time，`change_time` 在元数据变更时更新，与 mtime 分离是 APFS 相对 HFS+ 的重要差异。
- 文件大小不在 inode 固定区：`INO_EXT_TYPE_DSTREAM` 扩展字段给出 `size`、`alloced_size`、`default_crypto_id`、读写字节数。
- 扩展字段区格式：`xf_num_exts u16`、`xf_used_data u16`，然后是 `x_field[]`（`type u8`、`flags u8`、`size u16`），数据紧随其后。
- 常见扩展类型：`1 SNAP_XID`、`3 DOCUMENT_ID`、`4 NAME`、`8 DSTREAM`、`0x10 DIR_STATS_KEY`、`0x11 DIR_STATS_VAL`；未认识的类型按 `size` 跳过，别按固定偏移硬读。
- `mode` 是 POSIX 权限位，`flags` 含 `UF_COMPRESSED`（decmpfs 压缩）、`UF_HIDDEN`、`UF_DATAVAULT`；遇到压缩文件要按 decmpfs 资源叉解。
- 硬链接通过 `private_id` 与 sibling link 记录实现，`parent_id` 可能指向"父目录 id"而非路径，路径要自己拼。
- 目录项的 `date_added` 是独立时间戳，与 inode mtime 不同，做时间线别漏。

### 快照与历史状态回溯

- 卷超级块有 `apfs_num_snapshots`、`apfs_snap_meta_tree_oid`；快照树键是快照 xid，值是 `j_snap_metadata_val`。
- `j_snap_metadata_val` 含 `extentref_tree_oid`、`sblock_oid`、`create_time`、`change_time`、`inum`、`extentref_tree_type`、`flags`、`name_len`、`name[]`。
- `sblock_oid` 是该快照时刻的**卷超级块物理块号**：读它得到当时的 `omap_oid` 与 `root_tree_oid`，再按当时 xid 查 omap，就回到历史状态。
- 这条链是 APFS 取证的核心：`快照元数据 → APSB 副本 → omap(xid) → fstree(xid) → inode/文件块`，全程只读、不需要"删除恢复"。
- 快照删除后，`j_snap_metadata` 记录消失，但 `sblock_oid` 指向的块可能仍未被覆盖；按块扫 `APSB` 魔数并取 `o_xid` 更小者，可重建"野生快照"。
- `apfs_snap_meta_tree_oid` 本身也是一个 B 树，可能有多级，按 `btn_level` 递归即可。
- 快照是卷级的，容器 checkpoint 不因卷快照而保留；恢复历史时优先卷快照，其次容器 checkpoint。
- Time Machine 本地快照（`com.apple.TimeMachine.*`）在 APFS 上就是普通卷快照，命名带日期，是 CTF 常见入口。

```bash
# 只读列举卷与快照（libfsapfs 工具集）
fsapfsinfo disk.img                 # 卷、角色、是否加密、快照列表
fsapfsmount disk.img /mnt/apfs      # 只读挂载（部分版本需 -X 指定选项）
# apfs-fuse 只读挂载，按卷下标选择
apfs-fuse -o vol=1,allow_other disk.img /mnt/apfs
# TSK 路径（版本相关，4.7+ 才带 apfs）
fls -f apfs -o 0 -r disk.img | head
```

### FileVault、keybag 与加密卷

- 卷超级块里 `apfs_meta_crypto`（`apsb_meta_crypto`）非零表示该卷加密；容器级 keybag 在 `nx_keylocker` 指向的 prange。
- 加密粒度是"每文件一个内容密钥"：inode 的 `default_crypto_id` 指向 crypto state 里的条目，文件数据用 AES-XTS（数据）/AES-CBC（部分元数据）。
- 卷密钥（VK）被 class key 包装后存进 keybag；用户口令经 PBKDF2-SHA256 派生出 KEK，KEK 解开对应 class key，再解 VK。
- 关键取证点：**卷密钥与文件内容密钥都在 keybag 里，keybag 在容器内、不在卷内**；只给单个分区镜像时可能拿不到 keybag。
- `nx_keylocker` 为 0 但有 `apfs_meta_crypto`，常见于 T2/Apple Silicon：密钥由 SEP 保管，离线镜像基本无法解密，只能读明文元数据。
- 无口令时仍可读：卷名、卷角色、inode 号、文件大小、创建/修改时间、目录结构（部分）、扩展属性名；这些足以做题里的"时间线/存在性"问题。
- `fsapfsinfo` 对加密卷会明确报 encrypted 并给出 keybag 是否存在；`apfs-fuse` 则直接挂载失败或显示空目录。
- 有口令时优先在 macOS 上 `diskutil apfs unlockVolume`，Linux 侧工具对 FileVault 支持有限，别把时间浪费在逆向 keybag 上。

### 与 HFS+ 的元数据对照

- HFS+ 卷头在偏移 1024（`0x400`），magic `H+`（`0x482B`）或 `HX`（`0x4858`，大小写敏感）；APFS 容器超级块在块 0，两者定位方式完全不同。
- HFS+ 用 CNID 标识文件/目录，目录结构在 catalog B 树（`kHFSPlusCatalogFile`/`Folder`）；APFS 用 oid + drec，目录项与 inode 分离。
- HFS+ 时间戳是"1904-01-01 起的秒"（无纳秒），APFS 是"1970 起的秒 + 纳秒"；换算：`apfs_sec = hfs_sec - 2082844800`。
- HFS+ 有 extents overflow 文件处理碎片，APFS 用 `FILE_EXTENT` 记录 + 加密/压缩扩展字段，碎片表达方式不同。
- HFS+ 的 journal 是独立文件（`journaled` 标志），APFS 没有等价日志文件，一致性靠 checkpoint + 对象校验。
- 旧镜像可能是"HFS+ 在 APFS 容器外"或"APFS 容器内含 HFS+ 分区"，先看分区表再决定解析器。
- HFS+ 的 `UF_COMPRESSED` 与 APFS 同名标志语义相似，但 decmpfs 的资源叉布局不同，复用脚本会踩坑。
- 时间线合并时按"APFS 纳秒 / HFS+ 秒"统一到 UTC，再比对，否则同一文件在两种卷上会差 68 年。

## 攻击链与解题流程

### Step 1 剥离容器并确认块大小

**目的**：拿到块设备语义的镜像与正确的块大小，后续所有偏移都依赖它。

**命令**：`file disk.img`、`xxd -s 0 -l 64 disk.img`；DMG 先 `dmg2img disk.dmg disk.img` 或 `7z x disk.dmg`。

**失败分支**：`NXSB` 不在块 0 而在某分区起始时，按 GPT 分区表（`0x200` 起的分区项）找到 APFS 分区 GUID `7C3457EF-0000-11AA-AA11-00306543ECAC`，再从该分区起始读。

### Step 2 枚举卷、角色与快照

**目的**：确定目标卷（通常是 role=0x40 的数据卷）与是否存在快照。

**命令**：读 `nx_fs_oid[]` 逐个解析 `APSB`；同时 `fsapfsinfo disk.img` 交叉验证卷列表与 `encrypted` 标志。

**失败分支**：`nx_fs_oid[]` 全零或卷块校验失败 → 换 checkpoint：按 `nx_xp_desc_base` 读描述符区，取 xid 次大的 NXSB 重做，直到卷列表非空。

### Step 3 用 omap 定位 fstree 并遍历目录

**目的**：把卷的 `root_tree_oid` 解析成目录树，拿到目标路径的 inode 号。

**命令**：自写解析器按 `{oid,xid}` 查 omap，再按 `btn_level` 递归 fstree；或直接 `apfs-fuse -o vol=N` 挂载后 `ls -laR`。

**失败分支**：目录为空、inode 有值 → 检查 `btn_flags & 0x8`（HASHED），改用哈希 key 查找；仍失败则 `fsapfsmount` 或 TSK `fls` 换实现验证。

### Step 4 读取文件数据与扩展字段

**目的**：按 `FILE_EXTENT` 取数据块，处理压缩、加密、稀疏三种情况。

**命令**：按 inode 号读 `j_inode_val` 的 `DSTREAM` 拿大小，再遍历 `FILE_EXTENT` 记录拼块；`icat -f apfs` 可直接导出单文件。

**失败分支**：数据块 `o_type` 带 `0x10000000` → 加密，转 Step 5；`UF_COMPRESSED` → 按 decmpfs 解资源叉；读到空洞 → 按逻辑偏移补零。

### Step 5 快照回溯或加密取证收尾

**目的**：当前状态没有目标文件时回到历史状态，或在加密卷上只做元数据结论。

**命令**：取 `j_snap_metadata_val.sblock_oid` 读历史 `APSB`，按其 `omap_oid` + 快照 xid 重做 Step 3–4；加密卷则 `fsapfsinfo` 导出元数据表。

**失败分支**：快照树为空且 `sblock_oid` 已被覆盖 → 扫全盘 `APSB` 魔数按 xid 排序，找不早于删除时刻的最近副本；再无则放弃内容、只交时间线。

## 常见变体与绕过

- **多卷容器**：一卷系统一卷数据；判据是 `nx_fs_oid[]` 有多个非零项；动作是按 role 分卷解析，别把系统卷当唯一入口。
- **大小写不敏感 + 哈希目录**：目录项 key 非明文；判据是 `nx_incompatible_features` 含 `0x1` 且 `btn_flags` 含 `0x8`；动作是用 `fsapfsinfo` 或实现规范化哈希。
- **sealed volume**：系统卷带哈希树；判据是 `nx_incompatible_features & 0x10`；动作是只读解析，任何"改卷头"思路都会失败。
- **Fusion Drive**：两块盘逻辑合并；判据是 `nx_fusion_uuid` 非零；动作是两块盘一起挂/一起解析，缺一块会读到错块。
- **快照被删但块在**：`apfs_num_snapshots=0` 但 `APSB` 有旧 xid；判据是全盘扫到多个 APSB 且 xid 不同；动作是按 xid 重建野生快照。
- **压缩文件**：`UF_COMPRESSED` 且数据块很小；判据是 inode flags 含 `0x20`；动作是按 decmpfs 头（`cmpf`）解 zlib/lzvn。
- **加密卷 + 有口令**：`apfs_meta_crypto` 非零且能拿到 keybag；判据是 `nx_keylocker` 非零且 keybag 含 user 记录；动作是走 macOS `diskutil`，别硬啃。
- **T2/Apple Silicon 硬件加密**：keybag 在但密钥由 SEP 保管；判据是 `nx_keylocker` 为 0 或 keybag 只有 class key 无 user key；动作是承认不可解，只做元数据。
- **DMG 未剥离**：直接按块读会看到 `koly` 尾巴或压缩流；判据是文件结尾 512 字节有 `koly`；动作是 `dmg2img` 先展开。

## 工具与脚本模板

- `xxd -s 0 -l 512 <img>`：确认 `NXSB`、块大小、卷槽位。
- `dmg2img <dmg> <img>` / `7z x <dmg>`：剥离 DMG 压缩容器。
- `fsapfsinfo <img>`：libfsapfs 的卷/快照/加密信息总览，最先跑。
- `fsapfsmount <img> <mnt>`：libfsapfs 只读挂载，兼容性通常好于 apfs-fuse。
- `apfs-fuse -o vol=N,allow_other <img> <mnt>`：按卷下标只读挂载，适合批量 `ls`/`grep`。
- `apfsutil <img>`：apfsprogs 的卷/快照列表（`apfsck` 同仓库，用于结构校验）。
- `fls -f apfs -o <off> <img>` / `icat -f apfs <inode>`：TSK 路径，适合脚本化批量导出。
- `plutil -p <file.plist>`：把 macOS 属性列表转成可读文本，卷属性、快照名与 FileVault 标记常落在 plist 里。
- `grep -aboP 'NXSB' <img>` / `grep -aboP 'APSB' <img>`：全盘定位容器与卷超级块副本。
- `dd if=<img> bs=4096 skip=<n> count=1 | xxd`：按块号取任意对象，验证对象头。
- `fsstat -f apfs <img>`：TSK 的卷级统计，快速看块大小/根目录。

最小 APFS 对象扫描脚本（Fletcher-64 校验 + 类型统计，无第三方依赖）：

```python
import sys, struct
BS = 4096
img = open(sys.argv[1], "rb").read()

def fletcher64(buf):
    s1 = s2 = 0
    for i in range(0, len(buf) - 3, 4):
        s1 = (s1 + struct.unpack_from("<I", buf, i)[0]) % 0xFFFFFFFF
        s2 = (s2 + s1) % 0xFFFFFFFF
    return (s2 << 32) | s1

kinds = {}
for off in range(0, len(img) - BS, BS):
    blk = bytearray(img[off:off + BS])
    cksum, oid, xid, typ = struct.unpack_from("<QQQI", blk, 0)
    blk[0:8] = b"\x00" * 8
    if fletcher64(blk) != cksum:
        continue
    kind = typ & 0x0FFFFFFF
    kinds.setdefault(kind, []).append((off, xid, oid))
for kind, v in sorted(kinds.items(), key=lambda kv: -len(kv[1]))[:8]:
    print(hex(kind), len(v), "example", hex(v[0][0]), "xid", v[0][1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `apfs-fuse` 挂载成功但目录空 | 卷选错（挂到系统卷）或 key 哈希目录未解 | 换 `vol=N`，或用 `fsapfsinfo` 列目录 |
| 所有对象校验都失败 | 块大小不是 4096 | 先读 `nx_block_size`，Apple Silicon 常见 16384 |
| 读到的 inode 时间戳是 1970 年附近 | 把纳秒当秒 | 除以 1e9，注意 `tv_nsec` 单独字段 |
| 目录项名字长度离谱 | 未取低 10 位、把哈希当长度 | `name_len = word & 0x3FF` |
| 快照里读到的还是当前内容 | 用了当前 `omap_oid` 而非快照 APSB 的 | 必须用 `sblock_oid` 读出的 APSB |
| 加密卷报 `no keybag` | 镜像只含分区不含容器头 | 找完整磁盘镜像，keybag 在容器 `nx_keylocker` |
| 扫描出的"对象"极多但无意义 | Fletcher-64 在随机数据上有 2^-32 误命中 | 叠块号自指（`oid == 块号`）与类型白名单 |
| 解出的文件是乱码 | 命中压缩/加密文件，未看 inode flags | 先查 `UF_COMPRESSED` 与 `default_crypto_id` |

验证：

- 验证：`nx_block_size` 乘 `nx_block_count` 与镜像容量一致，才算块大小读对。
- 验证：`NXSB` 的 `o_xid` 等于该 checkpoint 内 `nx_xp_desc_index` 指向的记录 xid，才算拿到最新一致状态。
- 验证：快照 APSB 的 `o_xid` 等于 `j_snap_metadata_val` 键的 xid，才算快照链正确。
- 验证：目标 inode 的所有 `FILE_EXTENT` 长度之和等于 `DSTREAM.size`，才算文件拼接完整。
- 验证：导出文件哈希与卷内 `BLOCKREFTREE` 记录不冲突，且 cksum 全过，才算内容未被篡改。

## 进阶方向

- 实现完整的 `j_drec_hashed_key` 规范化哈希（大小写折叠 + Unicode 归一化），验证与 `fsapfsinfo` 的目录输出逐条一致。
- 研究 APFS 压缩（decmpfs）在 APFS 上的三种格式（zlib/lzvn/raw），写一个按扩展字段自动选择的解压器。
- 复现"快照删除后 `sblock_oid` 块被复用"的时间窗：构造写入压力，测量野生快照存活率与写入量的关系。
- 分析 FileVault keybag 的 class key 结构，验证在已知口令下能否纯 Python 完成 VK 解包（对照 macOS `diskutil` 结果）。
- 对比 HFS+ 与 APFS 在同一逻辑磁盘上的时间线合并误差，量化 1904/1970 纪元与纳秒字段带来的偏差。
- 研究 Fusion Drive 的 `nx_fusion_wbc` 写回缓存对象，确认两块盘分离时哪些对象号会错位。

## 参考来源

- Apple File System Reference（Apple 官方 PDF，定义 NXSB/APSB、对象、B 树、快照与加密结构）（访问于 2026-12-13）
- apfs-fuse（只读 FUSE 驱动，含快照与卷选择实现）：https://github.com/sgan81/apfs-fuse（访问于 2026-12-13）
- libfsapfs（`fsapfsinfo`/`fsapfsmount` 所在项目）：https://github.com/libyal/libfsapfs（访问于 2026-12-13）
- apfsprogs（`apfsutil`/`apfsck`，Linux 侧 APFS 工具）：https://github.com/linux-apfs/apfsprogs（访问于 2026-12-13）
- Linux APFS 读写内核模块（结构定义可交叉核对）：https://github.com/linux-apfs/linux-apfs-rw（访问于 2026-12-13）
- The Sleuth Kit（`fls`/`icat`/`fsstat` 的 APFS 支持）：https://github.com/sleuthkit/sleuthkit（访问于 2026-12-13）
- Apple 开发者文档 "About Apple File System"（卷角色与加密概述）（访问于 2026-12-13）
