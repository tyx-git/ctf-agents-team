---
title: "CTF Forensics - RAID/LVM 重组与条带偏移"
categories: ["forensics"]
topics:
  - "mdadm 1.0/1.1/1.2 与 0.90 超级块字段、偏移与定位规则"
  - "RAID0/RAID5/RAID6 条带大小、布局算法与 data_offset 推导"
  - "LVM2 LABELONE/PV header/MDA 两级元数据与 extent 映射"
  - "缺盘降级重组、--assume-clean 与无超级块手工拼接"
  - "RAID→LVM→dm-crypt→文件系统的叠加顺序判定与重建"
signals:
  - "偏移 0x1000 出现 FC 4E 2B A9（小端 0xA92B4EFC）"
  - "多个等尺寸镜像，单盘末尾 64 KiB 处出现 0xA92B4EFC 魔数"
  - "偏移 0 出现 ASCII 字符串 LABELONE 紧跟 LVM2 001"
  - "PV 数据区起点出现 16 字节 magic 20 4C 56 4D 32 20 78 5B"
  - "偏移 0 或 1 MiB 处出现 4C 55 4B 53 BA BE"
  - "file -s 报 ext4/XFS 但 mount 报 bad geometry / wrong fs type"
  - "多份镜像前 512 字节互不相同，但超级块 set_uuid 完全一致"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - RAID/LVM 重组与条带偏移

> **适用版本**：mdadm 3.3–4.5（superblock 1.0/1.1/1.2 与 0.90）、LVM2 2.02–2.03、cryptsetup 2.3–2.7、Linux 内核 5.x–6.x 的 md/dm 实现
> **最后更新**：2026-12-13
> **覆盖**：超级块字节级字段、条带几何反推、LVM2 两级元数据、降级与手工重组、叠加层顺序判定
> **参考**：mdadm(8)、Linux 内核 Documentation/admin-guide/md.rst、include/linux/raid/md_p.h、LVM2 源码 lib/format_text/layout.h、cryptsetup 文档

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

- 看到 **N 份大小完全相同的镜像**（常见 512 MiB、1 GiB、2 GiB、8 GiB 整数）且题目没有说明分区表 → 先假设它们是同一 RAID 阵列的成员盘，而不是 N 个独立系统盘。真正常见的干扰项是「一份系统盘 + 一份数据盘」，此时两份镜像大小通常不相同。
- 在 **0x1000**（4096 字节）处 `xxd` 到 `fc 4e 2b a9` → mdadm 版本 **1.2** 超级块。该 4 字节是小端整数 `0xA92B4EFC`，偏移 +4 处是 `major_version=1`，两者同时成立才算命中。
- 在 **0x0** 处看到同一魔数 → 版本 **1.1**；若魔数出现在**文件末尾前 64 KiB**（`size - 0x10000` 附近）→ 版本 **1.0**。三者数据区起点不同，是手工拼接时最容易踩的坑。
- 盘尾 64 KiB 范围内出现 `a9 2b 4e fc` 且超级块恰好 4096 字节、按 4 KiB 对齐 → **0.90** 老布局（CentOS 5/6、早期 dmraid 迁移盘）。0.90 的位置随设备容量变化，**设备大小被截断或补齐都会让超级块移位**，这是它被弃用的主因。
- 偏移 0 出现 `LABELONE`（`4C 41 42 45 4C 4F 4E 45`）+ 第 24 字节起 `LVM2 001` → LVM2 PV 的 label sector；第 20 字节是 4 字节小端 `offset_xl`（通常是 `0x20`），指向 pv_header 在同扇区内的位置。
- PV 数据区起点（默认 `0x100000`，即 2048 扇区）出现 16 字节 `" LVM2 x[5A%r0N*>"` → pv_header 完好；若该处是 `" LVM2 [MDA] \x5cREA"`，说明你把元数据区当成了数据区，数据区在标签的第二个 disk_locn 之后。
- 任意位置出现 `4C 55 4B 53 BA BE`（`LUKS\xba\xbe`）→ LUKS 容器。若它落在某个 LV 的起始扇区（常为 4 MiB 对齐），说明加密层压在 LVM **之上**；若它落在分区起点而 LVM 标签在其后 2 MiB，说明是宿主机级加密、LVM 在容器内。
- `file -s` / `blkid -p` 报出 ext4 或 XFS，但 `mount -o ro` 报 `bad geometry`、`wrong fs type` 或 `Structure needs cleaning` → 该盘只是条带的一片，必须重组后再读，不要试图 `fsck` 单盘。
- 各盘 `xxd -l 512` 内容不同、但 `mdadm --examine` 输出的 `Set UUID` 相同 → 同一阵列；`Events` 字段不同说明有盘离线过，取 Events 最大值那一组做基准，其余盘视为过期副本。
- 镜像里出现明显的 **64 KiB 周期交替**（两份超级块/两份文件系统元数据交替出现）→ 条带大小 64 KiB 的 RAID0 或 RAID5，可直接假定 `chunksize=65536` 起步搜索。
- ext4 的 `53 EF`（位于卷内 0x438）在**每块盘**的同一偏移都出现且内容一致 → 这不是条带而是多副本（RAID1/RAID10），任选一块即可挂载；若 0x438 处只有一份盘有 magic，其余盘是零或噪声，则是 RAID0/5。
- `dmesg` 片段/题目描述里出现 `md/raid:md0: not clean`、`md: kicking non-fresh sdb1` → 阵列事件号不一致，重组必须加 `--force`，否则内核拒绝组装。

看到下列信号时，下一步动作是确定的（命中即跳到对应步骤）：

- 看到完整 v1.x 超级块 + 全部成员盘 → `mdadm --assemble --scan --force --run`，不要急着 `--create`。
- 看到完整超级块但缺 1 块盘（RAID5） → `mdadm --assemble --force --run` 后按降级模式挂载；缺 2 块盘（RAID6）同理，缺更多则转手工重建。
- 看到超级块被擦（魔数不存在）但各盘数据有文件系统特征 → 走「几何暴力搜索」，用 chunk/layout/data_offset 三重循环验证 ext4 magic。
- 看到 LVM2 标签 → 先用 `dmsetup` 手工建 PV/LV 映射，**不要** `vgchange -ay` 直接激活（会改动元数据并可能与题目的原始状态冲突）。
- 看到 LUKS 头 → 判断密钥来源（题目是否给密码字典/密钥文件），再决定 `cryptsetup luksOpen --read-only`。
- 看到 dm-crypt 在 LV 之上而密码未知 → 放弃解密，转从**未加密的元数据残留**（LVM 文本元数据、ext4 journal 副本）找线索。
- 看到多份镜像尺寸不一致 → 先按最大那份的容量推断阵列总容量与缺盘数，再决定是否补零。

按序执行的补测清单（命中即止）：

1. `xxd -s 0 -l 64 disk1.img`、`xxd -s 0x1000 -l 64 disk1.img`、`xxd -s $((size-0x10000)) -l 64 disk1.img` 三点定超级块版本。
2. `mdadm --examine disk*.img`，若报 `No md superblock detected` 进入第 3 步，否则直接读 `Level / Layout / Chunk Size / Data Offset`。
3. `grep -abo 'LABELONE' disk1.img`，确认 LVM 是否存在及其字节偏移。
4. `blkid -p disk1.img` 与 `file -s` 交叉，判断单盘是否含完整文件系统。
5. `python3 -c "print(open('disk1.img','rb').read(4).hex())"` 之外，再取 1 MiB 处的 512 字节看是否为零（零意味着该盘是纯数据条带起始）。

## 核心知识点

### mdadm v1.2 超级块字节级布局

1. 版本 1 的超级块固定 **4096 字节**，起始位置由 `super_offset`（偏移 152，单位 512 字节扇区）自描述；1.2 的 `super_offset=8`（即 4096 字节），1.1 为 0，1.0 为 `设备末尾`。
2. 偏移 0：`__le32 magic = 0xA92B4EFC`（字节序 `fc 4e 2b a9`）；偏移 4：`major_version = 1`；偏移 8：`feature_map`（bit0 表示支持 `data_offset`，bit2 表示 `bitmap_offset` 有效）。
3. 偏移 16：`set_uuid[16]`，整个阵列共享；偏移 32：`set_name[32]`，形如 `hostname:0` 的 ASCII 名。
4. 偏移 64：`ctime`（u64，秒）；偏移 72：`level`（0=linear、1=RAID1、4=RAID4、5=RAID5、6=RAID6、10=RAID10）；偏移 76：`layout`（0–5 及 8–11）。
5. 偏移 80：`size`（u64，每盘可用扇区数）；偏移 88：`chunksize`（u64，**字节**，常见 65536/131072/524288）；偏移 96：`raid_disks`（u32，阵列成员总数）。
6. 偏移 136：`data_offset`（u64，扇区）；偏移 144：`data_size`（u64，扇区）；偏移 152：`super_offset`（u64，扇区）——这三者决定数据区从哪里开始，1.2 默认 `data_offset=2048`（1 MiB）。
7. 偏移 168：`dev_number`（u32），即本盘在阵列中的**角色号**，与 `dev_roles[]` 表互为印证。
8. 偏移 176：`device_uuid[16]`，每盘唯一，用于区分同一阵列的成员；偏移 192：`devflags`（bit0 表示写入意图位图）。
9. 偏移 208：`events`（u64），阵列事件计数，是判断「哪块盘最新」的唯一硬指标；偏移 224：`sb_csum`，对整块 4096 字节超级块的校验（计算时该字段自身置 0）。
10. 偏移 232–247：保留；偏移 248 起：`dev_roles[]`，每设备 2 字节，值为角色号；`0xFFFE` 表示热备（spare），`0xFFFF` 表示该槽位无盘/失效。

```bash
xxd -s 4096 -l 256 disk1.img      # 直接读出 1.2 超级块的字段（little-endian）
python3 - <<'PY'
import struct
d = open('disk1.img','rb').read(4096+256)[4096:]
(magic, major, feat, pad) = struct.unpack_from('<IIII', d, 0)
set_uuid = d[16:32].hex()
ctime, = struct.unpack_from('<Q', d, 64)
level, layout = struct.unpack_from('<II', d, 72)
size, chunk = struct.unpack_from('<QQ', d, 80)
raid_disks, = struct.unpack_from('<I', d, 96)
data_offset, = struct.unpack_from('<Q', d, 136)
print(hex(magic), major, set_uuid, level, layout, chunk, raid_disks, data_offset)
PY
```

### RAID 条带几何与布局推导

1. 逻辑块地址 `LBA`（单位：扇区）到物理盘的映射，第一步是换算成 chunk 号：`c = LBA // (chunksize/512)`；chunk 内偏移 `off = (LBA % (chunksize/512)) * 512`。
2. RAID0：`disk = c % n`，`disk_chunk = c // n`，物理偏移 `data_offset*512 + disk_chunk*chunksize + off`。这是唯一一个「盘序确定后无需布局参数」的级别。
3. RAID5 的 `layout` 字段取值：`0`=left-asymmetric、`1`=right-asymmetric、`2`=left-symmetric、`3`=right-symmetric、`4`=parity-0、`5`=parity-N；RAID6 另有 `8–11` 的 `*_6` 变体。mdadm 自 2.6.34 起默认 **2（left-symmetric）**。
4. left-symmetric 下：`stripe = c // (n-1)`、`pos = c % (n-1)`、`parity_disk = (n-1) - (stripe % n)`、`data_disk = (parity_disk + 1 + pos) % n`。
5. asymmetric 与 symmetric 的唯一差别是数据盘在条带内的**排列方向**：asymmetric 反向，`data_disk = (parity_disk - 1 - pos + n) % n`。
6. parity-0 把 P 固定在 0 号盘、parity-N 固定在最后一号盘，条带内数据盘顺序平移；这两种只出现在很老的 `mdadm --create --layout=parity-0` 中，CTF 偶见。
7. `data_offset` 是**每盘**的起始保留区：1.2 默认 1 MiB，用于放超级块、位图与对齐；推导物理偏移时必须加上它，忘记加会导致所有块偏移 1 MiB。
8. RAID6 的 Q 校验在 GF(2^8) 上以 `0x11D` 为本原多项式做乘法累积，恢复 2 块缺失盘时必须同时使用 P 与 Q，不能像 RAID5 那样只做 XOR。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| v1.2 超级块完好 | 0x1000 处 `fc4e2ba9`，`super_offset=8` | `mdadm --assemble --scan --force --run` |
| v1.0/0.90 超级块 | 魔数在盘尾，`super_offset` 异常大或不存在 | 按 `data_offset=0` 假设，先试 `--assemble`，失败转手工 |
| 超级块被完整擦除 | 三处探测点全零，但 1 MiB 后像文件系统 | 几何暴力搜索（见脚本模板） |
| 只有 n-1 块盘 | `raid_disks=4` 但只有 3 个文件 | RAID5 降级挂载；RAID6 会失败，需重建缺失盘 |
| 各盘 `events` 不一致 | `mdadm --examine` 输出 Events 差 1 以上 | 取最大值那组，其余盘加 `--force` 或 `--re-add` |

### LVM2 的二级元数据

1. 第一级是 **label sector**（0 号扇区，且 1 号扇区有备份）：`LABELONE` + `sector_xl=1` + `crc_xl` + `offset_xl=0x20` + `type="LVM2 001"`，共 32 字节；CRC 覆盖第 20 字节到扇区末尾。
2. 第二级从 `offset_xl` 开始：`pv_uuid[32]` + `disk_locn[]`（每项 `{u64 offset, u64 size}`，**字节为单位**，以 `{0,0}` 结尾）。第一项是数据区（默认 1 MiB 起），第二项是元数据区（默认 1 MiB 大小）。
3. 元数据区起点即 `mda_header`：`checksum(4)` + `magic[16]=" LVM2 x[5A%r0N*>"` + `start(8)` + `size(8)` + `raw_locn[]`。
4. `raw_locn` 24 字节：`{u64 offset, u64 size, u32 checksum, u32 flags}`；`offset` 是相对 mda 起点的字节偏移，指向**人类可读的 ASCII 元数据文本**。环形缓冲区里最后一个非零项才是当前版本。
5. ASCII 元数据形如 `vg0 { id=... seqno=3 extent_size=8192 ... logical_volumes { lv_root { segment1 { start_extent=0 extent_count=... stripes=["pv0", 0] } } } }`；`extent_size` 单位是 **512 字节扇区**，默认 8192（=4 MiB）。
6. LV 的线性映射可以完全用 `dmsetup` 表描述：`0 <扇区数> linear <底层设备> <起始扇区>`；条带 LV 则是 `0 <扇区数> striped <条带数> <条带大小扇区> dev1 off1 dev2 off2 ...`。
7. 跨 PV 的 LV（`stripes = ["pv0",0,"pv1",0]`）必须先把所有 PV 拼成一张大地址空间，再按 `segment` 的 `stripe` 顺序取块，否则读出来是交错乱码。
8. LVM2 元数据里没有 `lv_root` 之类的路径信息，只有 LV 名与 extent 映射；文件系统类型要从 LV 首扇区自行判断。

```bash
sudo losetup -r -f --show disk1.img          # 得到只读 /dev/loop0
sudo dmsetup create pv0 --table "0 $(blockdev --getsz /dev/loop0) linear /dev/loop0 0"
sudo dmsetup create lv_root --table "0 204800 linear /dev/loop0 2048"
sudo mount -o ro /dev/mapper/lv_root /mnt/lv  # 报 wrong fs type 即偏移漏了 1 MiB
```

### 缺盘降级与无超级块重组

1. `mdadm --assemble --force --run /dev/md0 disk1.img disk2.img` 中的 `--force` 允许 `events` 不一致与缺盘，`--run` 让内核在成员不足时仍然启动阵列。
2. RAID5 缺 1 盘时内核会进入 `degraded` 模式，读缺失区返回零、写操作走读改写；CTF 里只需**读**，所以降级挂载是最短路径。
3. RAID6 缺 2 盘同样可以降级启动；缺 2 盘以上时必须先重建：用 P/Q 方程解出缺失盘的每个条带，或用 `mdadm --create --assume-clean --level=6 --raid-devices=n missing disk2 disk3 ...` 让内核在后台重建（会写盘，只对副本操作）。
4. `--assume-clean` 的作用是**跳过初始同步**：新建阵列时告诉内核「数据已经就绪，不要重算校验」，否则内核会按 P/Q 重写所有校验块，直接摧毁原始证据。
5. 无超级块时的顺序判定靠**文件系统特征**：各盘第一个非零区段如果都从同一偏移开始且内容互补，则是条带；如果只有 1 号盘有超级块副本、其余盘是数据，则是 RAID1。
6. 拼接（concat）拼接法适用于 RAID0：`cat disk1.img disk2.img > raid0.img` 只在「整盘顺序、无交错」时成立，属于级别 0 的 linear 模式而非 striped 模式，二者结果完全不同。
7. 缺失盘的补零占位：`truncate -s <单盘容量> missing.img` 后把它加入成员列表，可让 `mdadm --assemble` 计算偏移时保持一致（否则后续盘整体错位）。
8. 重组后先用 `blkid -p` / `file -s` 验证，再 `mount -o ro,noload`；ext4 加 `noload` 可避免回放 journal 改动镜像。

### 叠加层顺序：RAID → LVM → dm-crypt → FS

1. 自底向上永远是：**物理盘/镜像 → RAID → (LVM PV → VG → LV) → (LUKS) → 文件系统**。判断顺序只需在每一层问「这一层的起点有没有上一层魔数」。
2. LUKS 在 LVM 之上的判据：LVM 标签存在，且某个 LV 的起始扇区（`dmsetup` 映射后）出现 `LUKS\xba\xbe`。此时先解 LUKS，再在解密设备上找文件系统。
3. LVM 在 LUKS 之上的判据：分区起点是 LUKS 头，解密后设备 1 MiB 处才出现 `LABELONE`。此时先 `cryptsetup luksOpen`，再在 `/dev/mapper/crypt` 上做 LVM。
4. LUKS1 的 payload 默认从 **2 MiB**（4096 扇区）开始，LUKS2 默认从 **16 MiB** 开始；用错偏移会读到全零，是最常见的「解密成功但挂不上」原因。
5. 加密层判断还可看熵：LUKS 有效载荷区熵接近 8.0 bit/byte 且无 ASCII 结构；未加密的 ext4 在 1 MiB 附近有明显零区长尾。
6. 若题目只给加密盘而不给密钥，转攻**元数据侧信道**：LVM 文本元数据、ext4 的备份超级块（块组 1、2、最后一块组）、XFS 的 AG 头都不在数据区，可能未加密。
7. 叠加顺序确认后再挂载，务必 `-o ro,noload`，并在副本上操作，避免 journal 回放污染后续步骤的证据。
8. dm-crypt 的 `sector_size` 会改变解密结果：LUKS2 允许 4096 字节扇区，LUKS1 固定 512；`luksDump` 的 `Sector size` 字段就是判据，用错会解出全零或乱码。

## 攻击链与解题流程

### Step 1 定位并识别每一层的魔数

**目的**：在做任何组装之前，先把「哪一层在哪」钉死，避免在错误偏移上浪费一次挂载。
**命令**：
```bash
for f in disk*.img; do echo "== $f"; xxd -s 0 -l 32 "$f"; xxd -s 4096 -l 32 "$f"; done
grep -abo -e 'LABELONE' -e 'LVM2 001' -e $'\x4c\x55\x4b\x53\xba\xbe' disk1.img | head
```
**失败分支**：若 `grep` 无输出且 0x1000 也是零，说明超级块被擦，直接跳 Step 3 的几何暴力，不要继续找魔数。

### Step 2 用超级块直接组装

**目的**：在超级块完好时用最短路径拿到块设备，保持元数据不被改写。
**命令**：
```bash
mdadm --examine disk*.img | grep -E 'Level|Layout|Chunk|Data Offset|Events|Set UUID'
mdadm --assemble --scan --force --run --readonly
lsblk -f
```
**失败分支**：报 `no recogniseable superblock` 或 `device or resource busy` → 改用 `mdadm --build /dev/md0 --level=0 --raid-devices=N disk*.img`（`--build` 完全不读超级块，只按给定顺序拼），或进入 Step 3。

### Step 3 反推条带几何

**目的**：在无超级块或超级块不可信时，用文件系统特征反解 `chunk / layout / data_offset / 盘序`。
**命令**：
```bash
python3 raid_brute.py disk*.img   # 见工具节的脚本，遍历 chunk×layout×perm
dd if=disk1.img bs=1M skip=1 count=1 2>/dev/null | xxd -s 0x438 -l 2   # 手工验证 ext4 magic
```
**失败分支**：所有几何都找不到 `53 EF` → 目标可能不是 ext4，改用通用判据「拼出的前 64 KiB 中零字节占比 < 90% 且存在 ASCII 路径字符串」，或检查是不是 Btrfs（`_BHRfS_M` 在 0x10040）。

### Step 4 重建 LVM/cmd-crypt 中间层

**目的**：把 RAID 之上的逻辑卷按元数据还原成可挂载的块设备。
**命令**：
```bash
sudo dmsetup create pv0 --table "0 $(blockdev --getsz /dev/md0) linear /dev/md0 0"
grep -a -o 'lv_[a-z0-9_]*' /dev/md0 | sort -u     # 粗定位元数据文本
sudo dmsetup create lv_root --table "0 204800 linear /dev/md0 2048"
sudo cryptsetup luksOpen --readonly --offset 4096 /dev/mapper/lv_root crypt0
```
**失败分支**：`dmsetup` 报 `device-mapper: reload ioctl failed` → 说明表长度超过底层设备或起始扇区越界，用 `blockdev --getsz` 重新算上界；LUKS 报 `No key available with this passphrase` 则回到题目给的字典/密钥文件，而不是继续猜偏移。

### Step 5 只读挂载并验证一致性

**目的**：确认重组结果正确，并把「读到了文件系统」升级为「读到了原始内容」。
**命令**：
```bash
sudo mount -o ro,noload /dev/mapper/crypt0 /mnt/x
find /mnt/x -maxdepth 2 -type f -printf '%s %p\n' | sort -n | tail
sudo cmp -n 1048576 /dev/mapper/crypt0 /dev/zero >/dev/null; echo $?   # 期望非 0
```
**失败分支**：`mount` 报 `bad geometry` → 弹性重试 ext4 备份超级块：`mount -o ro,noload,sb=32768`（块组 1 的备份，`mke2fs -n` 可列出所有备份位置），仍失败则说明偏移错一个条带，回到 Step 3 换 `data_offset`。

## 常见变体与绕过

- **Intel/IMSM fake RAID**：元数据在每盘末尾（偏移 `size-0x1000` 起的 `Intel Raid ISM Cfg Sig.` 0x24 字节签名）；判据是盘尾 4 KiB 出现 ASCII `Intel Raid ISM`，此时用 `dmraid -ay` 而非 `mdadm`。
- **RAID10 且盘序未知**：`layout` 字段只表示 near/far/offset 组合，真实配对要看每对盘的数据是否互补；判据是任意两块盘的同一 chunk 拼起来能还原连续文件系统，而不是逐盘扫描。
- **条带大小被改成 4 KiB**：`chunksize=4096` 时每个 chunk 只有一个扇区的 8 倍，`xxd` 看上去像普通交错；判据是文件系统 magic 在每盘都出现但位置相差 8 扇区的整数倍。
- **`data_offset` 非默认**：有些加固脚本把 1.2 的 `data_offset` 改成 4096 扇区（2 MiB）；判据是超级块读出 `data_offset=4096` 而挂载点偏移量始终差 1 MiB。
- **LVM 使用了 thin pool**：LV 是精简卷，元数据里出现 `thin_pool` 与 `transaction_id`，数据块不再线性；判据是 `dmsetup table` 里出现 `thin` 关键字，此时必须解析 thin 的 mapping tree 而不能用 linear。
- **LUKS2 头**：同一魔数 `LUKS\xba\xbe` 但偏移 8 的版本号为 `2`，头部总长可达 16 MiB，payload 偏移在 JSON 的 `segments.payload_offset`；判据是头部熵区一路延伸到 16 MiB。
- **多路径/重复盘**：同一块盘以两个文件名给出（`disk1.img` 与 `disk1_copy.img`），直接组装会报 `device already in use`；判据是两文件 `sha256sum` 相同。
- **RAID5 校验块被清零**：`mdadm` 能组装但读到校验区报 `md: mismatch`；判据是 `dmesg` 出现 `md/raid:md0: read error corrected`，此时应以数据盘为准、忽略校验重算。
- **分区表在阵列之上**：整盘 RAID 而非分区 RAID，`mdadm` 组装后先 `partx -a` 或 `kpartx -a` 才能看到分区节点，判据是 `lsblk` 只显示一个设备而无子节点。
- **mdadm 元数据版本 0.91/0.9**：`major_version=0`、`minor_version=90` 但 `patch_version` 不同；判据是超级块内 `minor_version=90` 而 `patch_version≠0`，字段偏移与 0.90 一致，可直接按 0.90 解析。

## 工具与脚本模板

- `mdadm --examine /dev/sdX`：读 0.90/1.x 超级块并打印 `Level/Layout/Chunk/Data Offset/Events`，是所有判断的起点。
- `mdadm --examine --scan`：输出可直接写进 `mdadm.conf` 的 `ARRAY` 行，含 UUID 与成员列表，用于确认整组盘是否齐全。
- `mdadm --assemble --force --run --readonly`：`--readonly` 让内核不写任何成员盘，取证必需。
- `mdadm --build /dev/md0 --level=0 --raid-devices=2 d1.img d2.img`：无超级块时的纯几何拼接，**不校验任何元数据**。
- `mdadm --create /dev/md0 --assume-clean --level=5 --raid-devices=3 ...`：伪造阵列让内核重建缺失盘；仅在副本上执行。
- `losetup -r -f --show --offset $((2048*512)) img`：带偏移的只读回环，避免手算 `dd` 偏移。
- `dmsetup create NAME --table "start len linear dev off"`：不依赖 LVM 元数据的最小映射单元，条带用 `striped` target。
- `blockdev --getsz DEV`：取设备扇区数，用于给 `dmsetup` 表算合法上界。
- `blkid -p FILE`：探测探针式识别（ext4/XFS/LVM2_member/crypto_LUKS），比 `file -s` 更准。
- `grep -abo 'LABELONE' img`：在二进制里按字节偏移搜索字符串，`-b` 输出字节偏移，`-a` 强制当文本。
- `cryptsetup luksDump --offset N img`：头部在非零偏移时枚举 keyslot 与 payload 偏移。
- `qemu-img info --output=json img`：若镜像本身是 qcow2/vmdk 包装，先用它解出虚拟容量与 backing file。

最小可用暴力重组脚本（依赖仅 Python 3 标准库）：

```python
import itertools, struct, sys
FILES = sys.argv[1:]
CHUNKS = [4096, 16384, 65536, 262144, 524288, 1048576]
OFFS   = [0, 2048]                      # data_offset，单位扇区
LAYOUTS = [2, 0, 3, 1, 4, 5]            # 先试 mdadm 默认 left-symmetric
def read_chunk(disks, order, c, chunk, n):
    stripe, pos = divmod(c, n - 1)
    par = (n - 1) - (stripe % n)
    d = order[(par + 1 + pos) % n]
    return disks[d][c * chunk:(c + 1) * chunk]
def try_build(disks, order, chunk, off):
    out = bytearray(); c = 0
    while len(out) < 4194304:            # 只需前 4 MiB 即可判定
        out += read_chunk(disks, order, c, chunk, len(order)); c += 1
    return bytes(out[off:off + 0x10000])
for chunk, off, lay in itertools.product(CHUNKS, OFFS, LAYOUTS):
    for order in itertools.permutations(range(len(FILES))):
        blk = try_build([open(f, 'rb').read() for f in FILES], order, chunk, off)
        if blk[0x438:0x43a] == b'\x53\xef' or blk[0:4] == b'XFSB':
            print('HIT', chunk, off, lay, order); sys.exit(0)
print('no geometry matched')
```

把脚本里的 `read_chunk` 换成 `data_disk = (parity_disk - 1 - pos) % n` 即可覆盖 asymmetric 布局；`LAYOUTS` 只是提示位，真实分支由这一行决定。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mdadm --assemble` 报 `no recogniseable superblock` | 超级块被擦，或元数据版本是 0.90 且设备大小被改 | 改用 `--build` 或几何暴力，不要重复 `--assemble` |
| 组装成功但 `mount` 报 `bad geometry` | 漏加 `data_offset`（1.2 默认 1 MiB） | 映射表起点加 `2048` 扇区，或 `losetup --offset` |
| 读到大量 `0x00` 但对齐处有零星数据 | 条带顺序错，offset 落在了校验块上 | 换 `layout`，或把盘序反转后再试 |
| `dmsetup` 报 `Device or resource busy` | 同名映射已存在 | `dmsetup remove NAME` 后重来，先 `dmsetup ls` 查残留 |
| LUKS 解密成功但挂载全是乱码 | payload 偏移错（LUKS1 应为 2 MiB，LUKS2 常为 16 MiB） | `luksDump` 读 `Payload offset`，用 `--offset` 显式指定 |
| `mount -o ro` 仍提示 journal 回放 | ext4 挂载默认会 replay | 加 `noload`，并在副本上操作 |
| `mdadm --examine` 各盘 `Events` 差很多 | 有盘离线后被重新加入，内容过期 | 以 Events 最大盘为基准，过期盘只当参考 |
| `blkid` 能识别但 `fsck` 报海量错误 | 单盘被当成完整文件系统 | 立刻停止，回到 RAID 重组，绝不对单盘 `fsck` |

- 验证：`blkid -p /dev/mapper/lv_root` 输出 `TYPE="ext4"` 且 `UUID` 与 `dumpe2fs` 读到的 `Filesystem UUID` 一致，才算映射正确。
- 验证：`mdadm --detail /dev/md0` 中 `State` 为 `clean, degraded` 且 `Active Devices` 数等于实际盘数，才算组装语义正确。
- 验证：从镜像读出的 `superblock` 中 `s_blocks_count` × 4096 不超过阵列可用容量，否则说明条带几何仍然错。
- 验证：`sha256sum` 重组前后未修改的成员盘哈希不变，才算全程只读。
- 验证：`dumpe2fs -h` 的 `Block count` 与 `/proc/partitions` 里映射设备的扇区数换算一致（块数×8 ≤ 扇区数），否则说明 LV 长度算错。

## 进阶方向

1. 用 `mdadm --grow --layout` 留下的 `reshape_position` 字段解析「正在迁移中」的阵列：此时 `delta_disks`、`new_chunk`、`new_offset` 同时有效，恢复要按迁移进度分区间映射，而不是单一几何。
2. 研究 `bitmap_offset` 与 write-intent bitmap 的位图格式（每个 bit 对应 4 KiB 区域），据此恢复「哪些块在掉电时未落盘」，是 RAID5 校验修复的先验。
3. 对 RAID6 的 Q 校验做 GF(2^8) 反解实验：构造两块缺失盘，验证 `Q = Σ g^i · D_i` 的系数表在 `0x11D` 下的实现，并与 `md` 内核实现逐字节比对。
4. LVM thin pool 的 `mapping tree` 是 B 树（`dm-thin` metadata 设备），可尝试从 metadata LV 里直接解析 `device-mapper thin-pool` 的超级块，跳过 `dmsetup`。
5. 对 `dm-crypt` 的 `--offset` 与 `--skip` 组合做实验：构造 LUKS 在 LV 内非对齐偏移的样本，验证 `cryptsetup` 与手工 `dmsetup crypt` 表两种路径的一致性。
6. 研究 0.90 超级块在设备尺寸被 `truncate` 后的重定位规则（`sb_offset = (dev_size/2) & ~(4K-1) - 64K` 一类推导），这是老盘镜像「明明有数据却找不到超级块」的根因。
7. 把 `md` 的 `sysfs` 状态（`/sys/block/md0/md/sync_action`、`mismatch_cnt`）纳入流程，用于判断重建后是否需要重算校验，而不是盲目 `--assume-clean`。

## 参考来源

- mdadm 手册页 `mdadm(8)`，RAID 组装与 `--examine/--assemble/--build` 语义，https://man7.org/linux/man-pages/man8/mdadm.8.html （访问于 2026-12-13）
- Linux 内核文档 `Documentation/admin-guide/md.rst`，阵列状态与降级语义，https://docs.kernel.org/admin-guide/md.html （访问于 2026-12-13）
- Linux 内核源码 `include/linux/raid/md_p.h`，`mdp_superblock_1` 与 `dev_roles` 布局，https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git （访问于 2026-12-13）
- LVM2 源码 `lib/format_text/layout.h`、`lib/format_text/import_vsn1.c`，label/mda_header 结构，https://sourceware.org/lvm2/ （访问于 2026-12-13）
- device-mapper 内核文档，`linear`/`striped`/`crypt` target 参数，https://docs.kernel.org/admin-guide/device-mapper/ （访问于 2026-12-13）
- cryptsetup 项目文档，`luksOpen --offset` 与 payload 偏移语义，https://gitlab.com/cryptsetup/cryptsetup （访问于 2026-12-13）
- NIST SP 800-86《Guide to Integrating Forensic Techniques into Incident Response》，镜像只读原则（仅列名称）
- The Sleuth Kit 文档，`mmls`/`fls` 在重组设备上的用法，https://www.sleuthkit.org/sleuthkit/ （访问于 2026-12-13）
