---
title: "CTF Forensics - ZFS uberblock、ZIL 与数据集取证"
categories: ["forensics"]
topics:
  - "vdev label 布局与 uberblock 环形轮转"
  - "blkptr、DVA 与 ZFS 校验和体系"
  - "MOS/dnode/objset 的对象集遍历"
  - "ZIL intent log 回放与未提交写入恢复"
  - "快照、clone 与加密数据集的取证边界"
signals:
  - "偏移 0x20000 处出现 uberblock 魔数 0x00bab10c（小端字节 0C B1 BA 00 00 00 00 00）"
  - "镜像开头 8KiB 之后是 nvlist，含 name/top_guid/ashift 等键"
  - "zdb -l 能打印出 label 0..3 与 txg 递增的 uberblock 列表"
  - "zpool import 报 pool is unavailable 或 one or more devices is currently unavailable"
  - "zfs get encryption 返回 aes-256-gcm 且 keylocation 为 prompt"
  - "题目给出 4MiB 左右的小分区镜像，内部只有 label 与 ZIL 块"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - ZFS uberblock、ZIL 与数据集取证

> **适用版本**：ZFS on-disk format v1–v5（Solaris 10 到 OpenZFS 2.3）；feature flags 体系下的 dnode/blkptr 布局
> **最后更新**：2026-12-13
> **覆盖**：label 与 uberblock 轮转、DVA/blkptr 定位、MOS 对象集遍历、ZIL 解析、快照与加密数据集、导入失败后的手工扫描
> **参考**：OpenZFS 文档与源码、`zdb`/`zpool-import` 手册、ZFS On-Disk Specification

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

- 看到偏移 `0x20000`、`0x60000`、`0x80000` 附近或设备末尾 128KiB 区内反复出现 `0x00bab10c`，说明命中 vdev label 的 uberblock 数组，而不是文件头签名。
- 看到 label 内 112KiB 开始处是一段 XDR 编码的 nvlist 且能直接读出 ASCII 的 `name`、`top_guid`、`ashift`，说明池名与 vdev 拓扑都在明文里，无需导入即可拿到。
- 看到 `zdb -l /dev/loop0` 打出 `LABEL 0`…`LABEL 3` 且各含 `txg` 列表，说明设备是完好的 ZFS vdev，可直接离线读，不必 `zpool import`。
- 看到 `zpool import` 报 `pool is unavailable` 但同时 `zpool import -D` 能列出池名，说明池被 `zpool destroy` 过，属"已销毁但块仍在"，走 `-D` + `-T` 老 txg 路线。
- 看到 `zpool import` 报 `one or more devices is currently unavailable` 且 `zpool status` 显示缺 SLOG，说明缺少独立 log 设备；加 `-m` 忽略缺失 log 设备即可导入。
- 看到 `zfs get encryption` 为 `aes-256-gcm`、`keylocation=prompt`、`keyformat=passphrase`，说明数据集被原生加密，文件内容与 dnode bonus 都不可读，只剩 MOS 明文元数据。
- 看到题目只给一个约 4MiB 的小分区且 `blkid` 认不出，但 `zdb -l` 成功，说明给的是 SLOG（独立 ZIL）设备，考的是 intent log 里未提交的记录。
- 看到 `zpool import` 报 `invalid vdev configuration` 而 `zdb -l` 每份 label 都正常，说明是 raidz/mirror 成员被打散重排，需要按 nvlist 里的 `guid`/`path` 重建拓扑。
- 看到 `zdb -e -p tank` 成功但 `zfs list` 为空，说明 MOS 可读而某个数据集的 objset 损坏，改用 `zdb -d` 直接按 dataset id 读对象。
- 看到校验和报 `fletcher4` 与 `sha256` 混用，说明池在不同时期被 `zfs set checksum` 改过，按 blkptr 内嵌算法逐块判断，不能全局套一种。

决策与下一步：

- 有完整 vdev 且 label 可读 → 先 `zdb -l` 拿 txg，再 `zdb -e -p <pool> <vdev>` 只读打开，绝不先 `zpool import`（导入会触发 ZIL 回放并改写池）。
- 只有 SLOG 镜像 → 直接按 ZIL 块结构解析，不要试图导入（孤立 log 设备无法单独导入）。
- 池被销毁 → `zpool import -D` 列表，再 `zpool import -D -T <txg> -N -o readonly=on` 回到删除前的 txg。
- 缺盘或成员错序 → 按 label 的 `guid` 配对，`zdb -C` 看 vdev 树后再决定 `-m`/`-f`。
- 加密且无口令 → 放弃解数据，转攻 MOS 明文：数据集名、创建时间、used、snap 名、属性变更历史（`zpool history`）。
- 镜像被截断 → 先找末尾的两份 label（偏移约 `size-0x80000`、`size-0x40000`），它们往往保存着比开头更新的 txg。

按序补测清单（命中即止）：

1. `zdb -l <img>`：确认 label 数量、pool name、ashift、各 label 的最大 txg。
2. `zdb -u <img>`（或 `zdb -uu`）：列出全部 uberblock，拿最高 txg 的 `rootbp`。
3. `zdb -e -p <pool> <img>`：不导入直接读 MOS，确认能否列出数据集。
4. `zdb -C -e -p <pool> <img>`：打印 vdev 配置树，确认成员数与类型。
5. `zpool import -d <dir> -n -v`：干跑导入，读它给出的失败原因（缺盘/版本/宿主）。
6. `zpool import -D`：列出可恢复的已销毁池，再用 `-T` 指定 txg。

## 核心知识点

### vdev label 与 uberblock 轮转

- 每个 vdev 有 4 份 label，各 256KiB：前 8KiB 空白、8KiB boot header、112KiB nvlist、128KiB uberblock 数组（128 个 1024 字节槽位）。
- 位置：`0`、`0x40000`（256KiB）、`0x80000`（512KiB），以及设备末尾两份（OpenZFS 还会在末端预留约 3.5MiB 给 boot/EFI，实际偏移以 `zdb -l` 打印为准）。
- uberblock 1024 字节：`0x00` magic `0x00bab10c`、`0x08` version、`0x10` txg、`0x18` guid_sum、`0x20` timestamp、`0x28` rootbp（128 字节 blkptr）。
- 每个 txg 提交写一个槽位，槽位 = `txg % 128`，形成环形覆盖；因此池里最多保留最近 128 个 txg 的完整 MOS 根，天然就是"历史快照"。
- 选根规则：magic 正确、`guid_sum` 与当前 vdev 集合一致、txg 最大者优先；txg 最大但 guid_sum 不匹配说明该槽属于另一套设备拓扑。
- label 里的 nvlist 含 `name`、`pool_guid`、`top_guid`、`guid`、`ashift`、`vdev_children`、`path`，是重建拓扑的唯一明文来源。
- `ashift` 决定最小分配单元 `2^ashift`（常见 9=512B、12=4KiB、13=8KiB），手工按扇区对齐扫块时必须先用它。
- 末尾 label 常比开头 label 新（末尾先写），镜像被截断时别只读开头 1MiB 就下结论。

```bash
# 只读查看 label 与 uberblock，不触发导入
zdb -l /dev/loop0                 # 4 份 label 的 nvlist 摘要
zdb -uu -e -p tank /dev/loop0     # 全部 uberblock（含 txg/timestamp/rootbp）
# 十六进制定位魔数
grep -aboP '\x0c\xb1\xba\x00\x00\x00\x00\x00' disk.img | head
```

### blkptr、DVA 与校验和

- blkptr 固定 128 字节：3 个 DVA（各 16 字节）+ `blk_prop` 8 + 保留 16 + `blk_phys_birth` 8 + `blk_birth` 8 + `blk_fill` 8 + `blk_cksum` 32。
- DVA 内编码 vdev id、字节偏移与 asize；`-R` 读裸块时给的是**字节偏移**，不要把 DVA 里的压缩偏移直接当字节用。
- `blk_prop` 内含 `lsize`（逻辑大小）、`psize`（物理大小）、压缩算法、校验算法、类型（data/dnode/indirect）与 level，是判断"这块该不该解压"的唯一依据。
- 压缩：`lzjb`、`gzip-1..9`、`zle`、`lz4`、`zstd`；`psize == lsize` 且 `blk_prop` 压缩位为 0 才可原样取。
- 校验：`fletcher2`、`fletcher4`、`sha256`、`sha512`、`skein`、`edonr`；fletcher 系列用 4 个 u64 word，其余取摘要前 32 字节比较。
- 加密数据集的块仍是普通 blkptr，但 payload 用 AES-256-GCM/CCM，`blk_cksum` 与 MAC 分离，没有 key 无法验证内容，只能验结构。
- `zdb -R tank 0x1a000:0x4000` 按字节偏移直读 vdev；加 `:r` 递归展开间接块，是手工重建对象树的主力。
- `blk_birth` 是块诞生 txg，与 uberblock txg 比较可判断"这个块在目标 txg 时是否已存在"，做时间线回溯必用。
- 同一个逻辑块可能有三份 DVA（副本/raidz），`zdb -R` 默认取第一份，坏的换 `:2`/`:3` 试。

### MOS 与 dnode/objset 对象集

- 最高 txg uberblock 的 `rootbp` 指向 MOS 的 `objset_phys_t`，里面最重要的是 `os_meta_dnode`（object 0 的 dnode）。
- dnode 每个 512 字节：`dn_type`、`dn_indblkshift`、`dn_nlevels`、`dn_nblkptr`、`dn_bonustype`、`dn_checksum`、`dn_compress`、`dn_flags`、`dn_datablkszsec`、`dn_bonuslen`、`dn_maxblkid`、`dn_used`，后面 3 个 128 字节 blkptr 再跟 bonus 区。
- `dn_bonuslen` 非零时对象元数据就存在 dnode 尾部的 bonus 里（ZAP、目录项、属性都靠它），这是"不用读数据块也能拿元数据"的关键。
- 对象号是稀疏数组下标，`dn_nlevels > 0` 表示先读间接块再落数据块；`dn_datablkszsec` 给出逻辑块大小（单位 512 字节）。
- MOS 的对象目录是一个 ZAP（`DMU_OT_OBJECT_DIRECTORY`），键是数据集名、值是数据集的 objset 对象号；dataset 的 objset 对象里又有自己的 `os_meta_dnode` 与 `os_zil_header`。
- 数据集对象（DSL）记录在 `dsl_dataset_phys` 里：`ds_bp`（objset blkptr）、`ds_prev_snap_obj`、`ds_prev_snap_txg`、`ds_snapnames_zapobj`、`ds_creation_txg`、`ds_deadlist_obj`、`ds_used_bytes`。
- `ds_prev_snap_txg` 指向该数据集最近一次快照的 txg，是找"上一版本"的捷径；`ds_snapnames_zapobj` 是快照名到 ds 对象的映射。
- `zpool history -i` 把每条管理命令连同 txg 存在 MOS 里，能还原 `zfs destroy` 的确切时刻与对象名。
- `zdb -dddd pool/fs <obj>` 会按 dnode→间接块→数据块逐层展开，是替代挂载的证据级读取方式。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 数据集名在 MOS 里有、内容读不出 | `zdb -dddd` 报 blkptr 校验失败 | 取其它 DVA 副本，或回退到 `ds_prev_snap_txg` |
| 目录项是 ZAP 但 key 读成乱码 | 把 ZAP 叶子当成普通数据块解 | 按 `zap_leaf_phys_t` 的 `l_hash`/`l_entries` 解析，或直接交给 zdb |
| 文件大小对但内容缺尾部 | `dn_maxblkid` 之后还有 hole | 按 blkptr 逐个读，遇到 `blk_birth=0` 视为 hole 补零 |
| 快照名存在但对象号无效 | 快照已被 destroy，ds 对象被回收 | 用 `zdb -u` 找更老 txg 的 uberblock，从当时 MOS 读 |
| dnode 读出但 bonus 为零 | `dn_bonuslen=0`，元数据在数据块里 | 按 `dn_nblkptr` 读数据块再解析 ZAP |

### ZIL 与 intent log 回放

- 每个数据集的 objset 里有 `os_zil_header`：`zh_log`（ZIL 链头 blkptr）、`zh_claim_txg`、`zh_replay_seq`、`zh_claim_lr_seq`、`zh_flags`。
- `zh_log` 的 `blk_birth < 最高 txg` 说明这些记录还没落进主池，是"最后一次写但未提交"的数据，取证价值最高。
- 每个 ZIL 块开头是 `zil_chain_t`：8 字节保留 + 128 字节 `zc_next_blk`（下一块 blkptr）+ `zc_nused` + `zc_sync`，之后才是变长 itx 记录。
- itx 记录以 `lr_size` 开头，跟 `lr_type`/`lr_seq`/`lr_txg` 等；类型覆盖写、截断、创建、删除、重命名、设置属性，具体枚举以 zfs 源码 `zil.h` 为准。
- `lr_seq` 单调递增，回放按 seq 从小到大应用；中间缺号说明该段被覆盖或从未落盘，应停在该 seq 之前。
- **readonly 导入不回放 ZIL**：`zpool import -o readonly=on` 与 `zdb -e` 都保持 ZIL 原样，这正是取证要的；正常导入会把 ZIL 写进主池并清空。
- 独立 SLOG 设备（`zpool add log`）只存 ZIL 块，丢失它不影响池一致性，但会丢掉最近写入——题目给孤立的 4MiB 小镜像多半就是它。
- 回放语义是"重放到最后一次同步点"，所以 ZIL 里的内容可能包含已被后续事务覆盖的旧值，需与主池 blk_birth 交叉判断。
- `zilstat`（dtrace/bpftrace 脚本）只用于活系统观察，离线镜像不要指望它。

### 快照、clone 与 holds

- 快照本质是一个只读的 `dsl_dataset_phys`，`ds_bp` 指向快照时刻的 objset，`ds_prev_snap_txg` 串成链，`ds_snapnames_zapobj` 存名字。
- `zfs list -t snapshot -o name,used,refer,creation` 拿到 used/refer：`refer` 小于父级说明大部分块被共享，恰是 CoW 的痕迹。
- `zfs diff <snap> <fs>` 输出 `+/-/M/R`，直接给出两代之间增删改的文件，是 CTF 里定位"被删文件"的最快命令。
- clone 的 `origin` 属性指向源快照，块共享同一条引用链；`zfs promote` 会把共享关系反转，`zfs get origin` 会变空。
- hold 会阻止 `destroy`，`zfs holds <snap>` 能看到 tag；被 hold 的快照在题目里常被当作"唯一可靠副本"。
- `zfs send -p` 保存属性、`-R` 递归、`-I` 增量区间、`-w` 原始（加密）流；拿到 send 流可直接 `zfs receive` 或按流格式手工解析。
- 被 `zfs destroy` 的数据集进入异步销毁队列（`ds_deadlist_obj`），在真正 free 之前块仍可读，这是"删了还能救"的窗口。
- 删除快照只减少引用，不立即抹数据；只有块被新写覆盖或 `zpool trim` 后才会真正消失（SSD + TRIM 场景要特别小心）。

### 加密数据集

- `zfs get encryption,encryptionroot,keyformat,keylocation,pbkdf2iters` 是第一步；`aes-256-gcm`/`aes-256-ccm` 是 OpenZFS 原生加密，`keyformat=passphrase` 时密钥由 PBKDF2 派生。
- 默认 `pbkdf2iters=350000`，盐与迭代数存在 MOS 的加密属性里；口令不可得时只能做字典攻击（`zfs load-key` 反复尝试，代价高）。
- 未加载密钥时数据集处于 "encryptionroot" 之下的 unavailable 状态，`zfs list` 显示 `-`，但**数据集名、创建时间、used、属性历史仍在明文 MOS**。
- 加密块在磁盘上仍是合法 blkptr，但 payload 为密文，`blk_cksum` 校验照样能过（校验的是密文），所以"csum 通过"不能证明内容可读。
- 子数据集默认继承 `encryptionroot`；`zfs get -r encryption` 找到根，才能定位 key 的归属。
- raw send 流（`zfs send -w`）保持加密，接收端必须持同一 key；若题目给 raw 流 + 无 key，考的是流结构而非解密。
- 取证禁止 `zfs load-key` 以外的任何写操作；`zpool import -o readonly=on` 下 `zfs mount` 会失败，需先 `zfs load-key` 再只读挂载。

### 池导入失败后的手工扫描

- `zpool import` 失败原因分四类：缺 vdev（`-m`/`-f`）、txg 不一致（`-F`/`-X` 回退）、宿主冲突（`-f` 强制）、label 损坏（`zdb -l` 逐份验证）。
- `zpool import -T <txg>` 直接把池导到指定 txg，配合 `zdb -u` 列出的 txg 可精确回到"删除前一刻"，比 `-F` 盲目回退安全。
- `-F` 只回退到最近一致点，`-X` 是极端回退（可能丢数据），两者都会写盘，取证前先对镜像做只读副本。
- label 全坏时按 `0x00bab10c` 扫 uberblock，再按 `guid_sum` 聚类；一个池的 uberblock 共享同一 `guid_sum`。
- 池名与拓扑在 nvlist 里，即使 uberblock 全坏也能从 label 读出来，用于 `zpool import -d` 的重建。
- 手工扫描顺序：label → uberblock → `rootbp` → MOS `os_meta_dnode` → 对象目录 ZAP → 数据集 `ds_bp` → 目录 ZAP → 文件 blkptr。
- 没有任何一份 label 时，只能靠"dnode 密文/明文边界"与 ZAP 的 `zap_magic`（`0x2f52ab2ab`）猜块类型，命中率低，最后才走这条路。

## 攻击链与解题流程

### Step 1 定位 label 与选最高 txg 的 uberblock

**目的**：拿到池名、ashift、vdev 拓扑与最新一致的 MOS 根。

**命令**：`zdb -l disk.img`，再 `zdb -uu -e -p <pool> disk.img | tail -40` 看 txg 序列。

**失败分支**：`zdb -l` 报 label 无效时按 `0x00bab10c` 字节扫全盘，命中偏移减 `0x20000` 得 label 起点，再用 python 解析 nvlist 取 `name`/`ashift`。

### Step 2 只读打开 MOS 并枚举数据集

**目的**：不做导入、不触发 ZIL 回放，直接列出数据集与它们的 `ds_bp`。

**命令**：`zdb -e -p <pool> disk.img` 先看能否打开，再 `zdb -d -e -p <pool> disk.img` 列数据集与对象数。

**失败分支**：MOS 打不开说明 `rootbp` 的 DVA 落在坏块，改用 `zdb -R` 按 DVA 偏移直读，配合 `zdb -l` 给出的 `ashift` 对齐；仍不行则换次高 txg 的 uberblock。

### Step 3 从目标数据集读目录树与文件

**目的**：把对象号变成路径与内容，处理 ZAP 目录、hole、压缩。

**命令**：`zdb -dddd -e -p <pool> <pool>/<fs> <objnum>`，逐层看 dnode、间接块与数据块；内容用 `zdb -R <pool> <offset>:<size>` 取。

**失败分支**：目录 ZAP 解不出时按 `zap_leaf_phys_t` 手工解析 `l_entries`；文件内容截断时按 `dn_maxblkid` 判断是否还有间接层，补读最后一层。

### Step 4 用快照/老 txg/ZIL 找回被删数据

**目的**：在主池当前状态里找不到时，从历史状态或未提交写入里恢复。

**命令**：`zfs diff`、`zdb -dddd ... @snap`、`zpool import -D -T <txg> -N -o readonly=on`、以及手工解析 `os_zil_header.zh_log` 链。

**失败分支**：快照已 destroy 且老 txg 的 MOS 也被覆盖 → 只剩 ZIL 与 free 区块；按 `blk_birth` 小于目标 txg 且未被引用的块做 carve，再用 `zdb -R` 逐块验结构。

### Step 5 校验与时间线定案

**目的**：证明恢复内容是删除前版本，而非随机残留。

**命令**：`zdb -c -e -p <pool> disk.img` 全池校验，再对候选文件比对 `blk_birth`、`ds_creation_txg`、mtime（ZFS 时间戳是 Unix 秒 + 纳秒）。

**失败分支**：校验通过但内容是旧版本 → 说明读到了共享块，回到 Step 3 用 `ds_prev_snap_txg` 明确目标代次；校验失败则换 DVA 副本重来。

## 常见变体与绕过

- **已销毁池**：`zpool import` 不可见但块仍在；判据是 `zpool import -D` 能列出池名；动作是 `-D -T <txg>` 回退导入或纯离线 `zdb -e -p` 读。
- **缺 SLOG**：`zpool status` 显示 log 设备 UNAVAIL；判据是 `zpool import` 报缺设备且 `-m` 后成功；动作是加 `-m`，同时接受最近写入丢失。
- **只有 ZIL 镜像**：无 MOS 可读；判据是 `zdb -l` 有 label 但 `zdb -e` 打不开 MOS；动作是直接按 `zil_chain_t` + itx 解析记录。
- **uberblock 全被旧 txg 覆盖**：最高 txg 的 rootbp 指向已释放块；判据是 `zdb -u` 高 txg 全失败而低 txg 可读；动作是逐个 txg 试到能读出 MOS 为止。
- **raidz 成员顺序被打乱**：单盘看像损坏；判据是每份 label 的 `guid` 与 `path` 不一致；动作是按 `vdev_children` 与 `guid` 重排后再 `-d` 导入。
- **数据集名含 `@`**：这是快照而非数据集；判据是 `zdb -d` 里名字带 `@` 且 used 很小；动作是读它的 `ds_bp` 而非试图挂载。
- **加密 + raw send**：流里全是密文；判据是 `zfs send -w` 输出无 `BEGIN` 明文属性段；动作是转攻流结构与元数据，放弃解密。
- **`zfs receive` 后的部分状态**：接收中断留下 `receive_resume_token`；判据是 `zfs get receive_resume_token` 非空；动作是取该 token 续传或按已收对象补全。
- **块大小被改成 512B**：`ashift=9`；判据是 `zdb -l` 的 ashift 为 9；动作是所有手工偏移按 512 对齐，别按 4K 猜。

## 工具与脚本模板

- `zdb -l <vdev>`：打印 4 份 label 的 nvlist、uberblock 与 txg，离线取证第一命令。
- `zdb -uu -e -p <pool> <vdev>`：列出全部 uberblock（含 timestamp），选根依据。
- `zdb -e -p <pool> <vdev>`：不导入直接打开池，保持磁盘原样。
- `zdb -d [-e -p <pool>]`：列出数据集、对象数与 used。
- `zdb -dddd <pool>/<fs> <obj>`：逐层展开 dnode/间接块/数据块。
- `zdb -R <pool> <vdev>:<offset>:<size>[:r]`：按字节偏移直读裸块，`:r` 递归。
- `zdb -C -e -p <pool> <vdev>`：打印 vdev 配置树，重建拓扑用。
- `zdb -c [-cc] -e -p <pool> <vdev>`：校验元数据（`-cc` 含数据）校验和。
- `zdb -h <pool>`：打印池历史（命令 + txg），可定位 destroy 时刻。
- `zpool import -d <dir> -n -v`：干跑导入并输出失败原因。
- `zpool import -D` / `-T <txg>` / `-N` / `-o readonly=on`：已销毁池、指定 txg、不挂载、只读。
- `zpool import -m`：忽略缺失的 log 设备。
- `zfs diff <snap> <fs>` / `zfs list -t snapshot -o name,used,refer`：两代差异与共享量。
- `grep -aboP '\x0c\xb1\xba\x00\x00\x00\x00\x00' <img>`：全盘找 uberblock 魔数。

最小 uberblock 扫描脚本（无第三方依赖，按 magic + guid_sum 聚类）：

```python
import sys, struct
MAGIC = 0x00bab10c
img = open(sys.argv[1], "rb").read()
hits = []
for off in range(0, len(img) - 1024, 512):
    if struct.unpack_from("<Q", img, off)[0] != MAGIC:
        continue
    ver, txg, guid_sum, ts = struct.unpack_from("<QQQQ", img, off + 8)
    root = img[off + 0x28: off + 0x28 + 128]
    hits.append((txg, guid_sum, off, ts, root[:16].hex()))
hits.sort(reverse=True)
for txg, guid_sum, off, ts, root in hits[:10]:
    print(f"txg={txg} guid_sum={guid_sum:#x} off={off:#x} ts={ts} rootbp={root}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `zdb -e` 报 `can't open pool` 但 label 正常 | 用了最高 txg 但该 uberblock 的 rootbp 已坏 | 逐个 txg 往低试，直到 MOS 能读 |
| `zpool import` 后镜像内容变了 | 导入触发了 ZIL 回放与 uberblock 重写 | 只用 `zdb -e` 或 `-o readonly=on`，先做只读副本 |
| 读出文件全是 0 | hole 被当成数据块，或 `blk_birth=0` | 按 blkptr 逐块判断，hole 按长度补零 |
| 内容长度对但尾部乱码 | 未按 `blk_prop` 的 `psize/lsize` 解压 | 先读 blk_prop 再决定 lz4/zstd/gzip 解压 |
| `zdb -R` 报 `invalid DVA` | 把 DVA 的压缩偏移当字节偏移 | 用 `zdb -R` 的第二种语法（vdev:offset:size），让 zdb 自己算 |
| 快照里看到的还是最新内容 | 读的是当前 `ds_bp` 不是快照的 `ds_bp` | 明确对象号来自 `ds_snapnames_zapobj` 映射 |
| 校验通过但明文是垃圾 | 数据集加密，csum 只校验密文 | 先 `zfs get encryption`，别把密文当明文 |
| 手工扫到的 uberblock 无法用 | `guid_sum` 与当前设备拓扑不匹配 | 按 guid_sum 分组，只取与本 vdev 集合一致的那组 |

验证：

- 验证：同一池所有可用 uberblock 的 `guid_sum` 一致，且 txg 单调，才算找到了正确的 uberblock 组。
- 验证：`zdb -dddd` 展开出的 dnode `dn_type` 与目标（目录/文件）类型一致，才算对象号正确。
- 验证：恢复文件的 blkptr `blk_birth` 小于被删时刻的 txg，才算"删除前版本"。
- 验证：`zdb -c` 对目标块返回 checksum OK，才算内容未被破坏。
- 验证：ZIL 记录的 `lr_seq` 连续且 `zh_claim_txg` 等于当前 txg，才算这批记录未被回放。

## 进阶方向

- 写一个 `zap_leaf_phys_t` 解析器，覆盖 `l_hash` 链与 `zap_leaf_chunk` 三种类型（array/entry/free），用自建小池验证 `zdb -dddd` 输出一致性。
- 实验"`zfs destroy` 到块真正释放"的时间窗：构造写入压力，测量 `ds_deadlist_obj` 清空速度与可恢复率的关系。
- 对比 `-F` 与 `-T <txg>` 的可恢复范围：在人工删除数据集后分别回退，统计两者能读到的对象差异。
- 解析 raw send 流（`zfs send -w`）的 nvlist 头与 record 类型，验证无 key 时能提取哪些元数据（名字、大小、txg）。
- 针对 `ashift=9` 与 `ashift=12` 的同内容镜像，测量 `zdb -R` 偏移换算错误导致的块错位规律。
- 研究 raidz1/2/3 的校验块布局，写一个缺盘情况下的单块重建脚本并用 `zdb -c` 验证。

## 参考来源

- OpenZFS 文档首页（含 on-disk format 与调优章节）：https://openzfs.github.io/openzfs-docs/（访问于 2026-12-13）
- OpenZFS 手册 `zdb(8)`：https://openzfs.github.io/openzfs-docs/man/master/8/zdb.8.html（访问于 2026-12-13）
- OpenZFS 手册 `zpool-import(8)`：https://openzfs.github.io/openzfs-docs/man/master/8/zpool-import.8.html（访问于 2026-12-13）
- OpenZFS 源码仓库（`zil.h`、`dnode.h`、`spa.h`、`zdb.c`）：https://github.com/openzfs/zfs（访问于 2026-12-13）
- ZFS On-Disk Specification（Sun Microsystems, 2006，uberblock/blkptr/dnode 章节）（访问于 2026-12-13）
- OpenZFS 文档 "Encryption" 与 "zfs-send" 章节（原生加密与 raw send）（访问于 2026-12-13）
- illumos ZFS 源码与手册（与 OpenZFS 共享 on-disk 布局，可交叉核对）（访问于 2026-12-13）
