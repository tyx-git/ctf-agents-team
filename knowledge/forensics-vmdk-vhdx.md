---
title: "CTF Forensics - VMDK/VHDX 虚拟磁盘解析"
categories: ["forensics"]
topics:
  - "VMDK 描述符、extent 拓扑与 createType 语义"
  - "SparseExtentHeader 字段偏移、flags 位与 grain 目录/表"
  - "快照链、差分盘 parentCID 与合并顺序"
  - "streamOptimized 压缩 grain 与 marker 结构"
  - "VHDX 双头/区域表/BAT 与日志重放"
signals:
  - "文件首行是 # Disk DescriptorFile"
  - "偏移 0 出现 4B 44 4D 56（KDMV 魔数）"
  - "描述符里出现 createType=\"monolithicSparse\" 或 twoGbMaxExtentSparse"
  - "文件名形如 -flat.vmdk / -s001.vmdk / -000001.vmdk"
  - "偏移 0 出现 76 68 64 78 66 69 6c 65（vhdxfile）"
  - "偏移 0x10000 出现 68 65 61 64（head）"
  - "偏移 0x30000 出现 72 65 67 69（regi）"
  - "qemu-img info 报 backing file 或 invalid header"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - VMDK/VHDX 虚拟磁盘解析

> **适用版本**：VMware VMDK（Workstation/Fusion 4–17、ESXi 5.5–8.0）、VMDK 格式 3（KDMV）与 5（稀疏/streamOptimized）、VHDX（Windows 8/Server 2012 及之后）、VHD（Virtual PC/Server 2008 R2 兼容）
> **最后更新**：2026-12-13
> **覆盖**：VMDK 描述符与 extent、sparse 头与 grain 映射、快照链合并、streamOptimized 压缩块、VHDX 头/区域表/BAT/日志
> **参考**：VMware Virtual Disk Format 技术说明、[MS-VHDX] 规范、QEMU `qemu-img` 文档、libvmdk/libvhdi 项目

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

- 目录里有一个几十到几百字节的**纯文本文件**，首行 `# Disk DescriptorFile` → 这是 VMDK 描述符（descriptor），它本身不含数据，只是指向 extent 文件的清单；真正的数据在同目录的 `-flat.vmdk` 或 `-s001.vmdk` 里。
- 与之配对的 `-flat.vmdk` 大小是 512 的整数倍且 `file` 报 `data` → 这是 `monolithicFlat`/`twoGbMaxExtentFlat` 的**原始数据 extent**，可以按 raw 直接挂载/解析，不需要解稀疏结构。
- 大文件偏移 0 处出现 `4B 44 4D 56`（ASCII `KDMV`，小端魔数 `0x564D444B`）→ VMDK 稀疏 extent（VMDK3/VMDK5），必须解析 `SparseExtentHeader` 才能读出数据。
- 描述符里 `createType="monolithicSparse"` → 单文件稀疏盘；`"twoGbMaxExtentSparse"` → 按 2 GiB 切分的多个稀疏 extent（`-s001.vmdk`、`-s002.vmdk`…），**每个 extent 都是独立的稀疏容器**，各自有 header 与 GD/GT。
- 描述符里 `createType="streamOptimized"` → OVA/OVF 导出的压缩流式镜像，grain 用 deflate 压缩且带 12 字节 marker；这种盘**不能直接随机读**，必须先顺序解压转换。
- 文件名形如 `disk-000001.vmdk` 且描述符里 `parentCID` 不是 `ffffffff` → 快照差分盘，数据只包含「相对父盘变化的部分」，单独打开会得到大量未分配 grain（读为零），必须沿 `parentFileNameHint` 回溯到基盘。
- 偏移 0 出现 `76 68 64 78 66 69 6c 65`（ASCII `vhdxfile`）→ VHDX（Hyper-V 第二代虚拟硬盘），后面 512 字节是 UTF-16LE 的创建者信息。
- 偏移 `0x10000` 出现 `68 65 61 64`（`head`）→ VHDX 头部副本 1；`0x20000` 处还有副本 2。两副本 `SequenceNumber` 不同时，**取较大者**，这是断电后恢复的第一判据。
- 偏移 `0x30000` 出现 `72 65 67 69`（`regi`）→ VHDX 区域表，它告诉你 BAT 与 Metadata 区在文件里的偏移；BAT 区域的 GUID 固定为 `2DC27766-F623-4200-9D64-115E9BFD4A08`。
- 文件末尾 512 字节出现 `63 6f 6e 65 63 74 69 78`（`conectix`）→ 这是**旧版 VHD**（不是 VHDX），动态盘的 BAT 在偏移 1536（`0x600`），首扇区还有一份 footer 副本。
- `qemu-img info disk.vmdk` 输出里有 `backing file:` → 差分链；有 `compressed: true` → streamOptimized；这两个标记直接决定后续流程。
- `qemu-img info` 报 `Could not open 'x.vmdk': Invalid argument` 或 `invalid header` → 稀疏头损坏或被截断，先做只读头解析，不要急着 `qemu-img convert`（它会写盘并可能覆盖原文件）。

看到下列信号 → 下一步动作：

- 看到纯文本描述符 + `-flat.vmdk` → 直接把 `-flat.vmdk` 当 raw 处理，跳过一切稀疏解析。
- 看到 `KDMV` 且 `flags` 的 bit16 为 1 → 压缩 grain，必须走解压路径（streamOptimized 或启用了压缩的 sparse）。
- 看到 `gdOffset == 0` 但 `rgdOffset != 0` → 主 GD 被抹掉，用冗余 GD 恢复映射。
- 看到 `uncleanShutdown == 1` → 元数据可能不一致，先算一次 GD/GT 与实际 chunk 的交叉校验，再决定是否信任。
- 看到 VHDX 两个头 `SequenceNumber` 不同 → 用较大的头，并把较小那份视为旧副本；随后检查 `LogGuid` 是否非零以决定是否要重放日志。
- 看到 VHDX `LogGuid != 0` → 存在未提交日志，`qemu-img` 可能拒绝写打开；先只读解析，或用 Hyper-V `Mount-VHD -ReadOnly` 触发重放（在副本上）。
- 看到 `-000001.vmdk` 链 → 先用 `qemu-img info --backing-chain` 打印整条链，再决定合并顺序（从最底层向上）。

按序执行的补测清单（命中即止）：

1. `file disk.vmdk`：纯文本 → 读描述符；`data` 且首 4 字节 `KDMV` → 稀疏；首 8 字节 `vhdxfile` → VHDX。
2. `xxd -l 512 disk.vmdk`：看到 `# Disk DescriptorFile` 说明这是描述符文件，`xxd -l 512 disk-flat.vmdk` 才是数据。
3. `xxd -s 0 -l 512 disk-sparse.vmdk | head -40`：读 `SparseExtentHeader` 的 magic/flags/capacity/grainSize/gdOffset。
4. `qemu-img info --output=json disk.vmdk`：一次拿到 virtual size、backing file、cluster size、format 子类型。
5. `qemu-img map --output=json disk.vmdk`：拿到「哪些区间是已分配、哪些是零」，这是判断稀疏盘是否被裁剪的直接证据。

## 核心知识点

### VMDK 描述符与 extent 拓扑

1. 描述符是纯 ASCII 文本，首行固定 `# Disk DescriptorFile`，随后是 `version=1`、`encoding="UTF-8"`、`CID=`、`parentCID=`、`createType=`、`parentFileNameHint=`。
2. `CID` 是 8 位十六进制的内容 ID，每次打开写入都会递增；`parentCID=ffffffff` 表示无父盘，是基盘；否则它必须等于父盘当时的 `CID`，这条链是快照一致性的核心。
3. extent 行格式：`RW <扇区数> <类型> "<文件名>"`；类型有 `FLAT`、`SPARSE`、`ZERO`、`VMFSSPARSE`、`VMFS`、`VMFSRDM`、`VMFSRAW`，`RW`/`RDONLY`/`NOACCESS` 表示访问模式。
4. 多个 extent 按描述符中的**出现顺序**首尾相接组成虚拟磁盘；每个 extent 的容量以扇区计，累加应等于虚拟容量（最后一块可略小）。
5. `ddb.*` 段是 VMware 的磁盘数据库（`ddb.adapterType`、`ddb.geometry.*`、`ddb.toolsVersion`），对取证的价值是「创建它的 VMware 版本」与「虚拟硬件版本」。
6. `createType` 决定 extent 的物理布局：`monolithicSparse`（单文件稀疏）、`twoGbMaxExtentSparse`（2 GiB 分片稀疏）、`monolithicFlat`（单文件 raw+描述符）、`twoGbMaxExtentFlat`（2 GiB 分片 raw）、`streamOptimized`（压缩流）、`vmfs`/`vmfsSparse`（ESXi 厚/薄盘）、`seSparse`（Space Efficient）。
7. `ZERO` 类型的 extent 不占文件空间，读出来全零；它常用于 `vmfs` 盘的空洞区，遇到时不要去找对应文件。
8. 描述符里的 `parentFileNameHint` 是相对路径，可能是绝对路径或相对当前目录；实际查找要按「先相对、再同名同目录、最后全盘搜索 CID」的顺序。

```bash
cat disk.vmdk                              # 描述符本体，看 extent 行与 createType
qemu-img info --output=json disk.vmdk
qemu-img info --backing-chain disk.vmdk
```

### SparseExtentHeader 字段与 flags

1. 稀疏 extent 的前 **512 字节**是 `SparseExtentHeader`，所有多字节字段为小端；magic 为 `0x564D444B`（文件里写作 `4B 44 4D 56`）。
2. 偏移 4：`version`（1 表示 VMDK3 老格式，3 表示 VMDK5，`flags` 的语义随版本变化）；偏移 8：`flags`。
3. 偏移 12：`capacity`（u64，虚拟容量，**扇区数**）；偏移 20：`grainSize`（u64，每 grain 的扇区数，默认 **128**，即 64 KiB）。
4. 偏移 28：`descriptorOffset`（u64，扇区）；偏移 36：`descriptorSize`（u64，扇区）。`monolithicSparse` 的描述符就嵌在文件里，通常在偏移 1 扇区处，长度 1 扇区。
5. 偏移 44：`numGTEsPerGT`（u32，每个 grain 表的表项数，**固定 512**）；偏移 48：`rgdOffset`（u64，冗余 GD 的扇区偏移）；偏移 56：`gdOffset`（u64，主 GD 的扇区偏移）。
6. 偏移 64：`overHead`（u64，扇区，表示头部+GD+GT 占用的前置区大小）；偏移 72：`uncleanShutdown`（u8，1 表示非正常关闭）。
7. 偏移 73–76：四个换行检测字符；偏移 77：`compressAlgorithm`（u16，0=none，1=deflate）；偏移 79 起为 433 字节填充。
8. `flags` 位语义：bit0=`0x1` 换行检测有效；bit1=`0x2` 使用冗余 GD/GT；bit4=`0x10`（部分实现用作「GTE 为 1 表示零 grain」）；bit16=`0x10000` **grain 被压缩**；bit17=`0x20000` 使用 grain marker（streamOptimized）。
9. 判断「是不是压缩盘」只看 `flags & 0x10000`，不要看文件扩展名；反之 `createType` 只是描述符里的字符串，可被伪造。
10. 判断「是否 streamOptimized」看 `flags & 0x20000` 与 `overHead` 是否明显大于 GD/GT 所需的空间。

| 偏移 | 字段 | 宽度 | 说明 |
| --- | --- | --- | --- |
| 0 | magicNumber | 4 | 0x564D444B |
| 4 | version | 4 | 1=VMDK3，3=VMDK5 |
| 8 | flags | 4 | bit16 压缩、bit17 marker |
| 12 | capacity | 8 | 虚拟容量（扇区） |
| 20 | grainSize | 8 | 默认 128 扇区 |
| 28 | descriptorOffset | 8 | 扇区 |
| 36 | descriptorSize | 8 | 扇区 |
| 44 | numGTEsPerGT | 4 | 固定 512 |
| 48 | rgdOffset | 8 | 冗余 GD（扇区） |
| 56 | gdOffset | 8 | 主 GD（扇区） |
| 64 | overHead | 8 | 前置区大小（扇区） |
| 72 | uncleanShutdown | 1 | 0/1 |

### grain 目录与 grain 表

1. 虚拟盘被切成 `grainSize`（默认 64 KiB）的 grain，编号 `g = LBA // 128`；每个 grain 在文件中的位置由 GTE（grain table entry）给出。
2. GD（grain directory）是 u32 数组，每项指向一个 GT 的**扇区偏移**；GT 是 512 个 GTE 的数组，每个 GTE 4 字节。
3. 一个 GT 覆盖 `512 × 128 = 65536` 个扇区 = 32 MiB；一个 GD 项对应 32 MiB 的虚拟空间，因此 GD 大小 = `ceil(capacity/65536) × 4` 字节。
4. GTE 的值是 grain 数据所在的**扇区偏移**；`0` 表示未分配（读为零），`1` 表示「零 grain」（读为零，但与 0 的语义不同：它占位且可能被显式写零）。
5. 定位公式：`g = LBA // grainSize`；`gt = GD[g // 512]`；`gte = GT[g % 512]`；若 `gte > 1`，数据在 `gte × 512 + (LBA % grainSize) × 512`。
6. `rgdOffset` 处的冗余 GD 与主 GD 内容应完全一致（除自身指针差异）；常见损坏是主 GD 被覆盖而 RGD 完好，此时把 `gdOffset` 改成 `rgdOffset` 即可临时恢复访问。
7. GT 本身也可能被截断或写坏：校验方法是「GT 中任一非零 GTE 必须小于文件扇区数，且指向的位置解出来不像另一个 GT」，越界即坏。
8. `overHead` 是 GD/GT 区的大小上界，可用它反推 GT 数量：`(overHead - 1) / (1 + 512/128)` 这类粗略关系只适用于紧凑布局，不要当公式硬套。

```python
import struct
h = open('disk-sparse.vmdk', 'rb').read(512)
magic, ver, flags, cap, gs = struct.unpack_from('<IIIQQ', h, 0)
doff, dsz, ngte, rgd, gd, ovh = struct.unpack_from('<QQIQQQ', h, 28)
print(hex(magic), 'ver', ver, 'flags', hex(flags), 'cap_sectors', cap)
print('grain', gs, 'GD@', gd, 'RGD@', rgd, 'ngte', ngte, 'overhead', ovh)
print('compressed' if flags & 0x10000 else 'raw', 'marker' if flags & 0x20000 else '')
```

### 差分盘、快照链与合并

1. 快照链是「基盘 + 若干 delta」的链式结构，每个 delta 的 `parentCID` 等于父盘当前 `CID`；链上任一环的 CID 被改动，后面的盘都无法正确打开。
2. delta 盘同样有完整的 `SparseExtentHeader` 与 GD/GT，只是「未分配 grain」在语义上表示「去父盘读」，而不是「读零」。
3. 读取顺序：先在当前 delta 的 GTE 里找，`0` 则向上找父盘，直到基盘；任何一层命中即返回。实现时必须按「最上层优先」而不是「最底层优先」。
4. `qemu-img info --backing-chain` 会打印整条链与大致的分配情况；`qemu-img commit` 把当前层合并进父层，`qemu-img convert` 生成扁平副本（推荐在副本上做）。
5. 合并顺序必须是**从最上层往上逐层 commit**，或直接 `convert` 出扁平盘；反向合并会丢失较新的数据。
6. 链断裂（父盘缺失）时，`qemu-img` 会报 `Could not open backing file`；此时可用 `qemu-img convert -B` 的替代方案：把缺失父盘用一个同容量的零填充 sparse 文件顶替，读出 delta 中真正存在的数据。
7. `qemu-img map --output=json` 的输出里 `"zero": true` 与 `"data": true` 的分布就是「哪些区间在 delta 里、哪些来自父盘」的直接证据。
8. ESXi 的 `vmfsSparse`/`seSparse` 是另一种 delta 格式（`-delta.vmdk` 与 `-sesparse.vmdk`），前者是 VMFS 专用稀疏，后者使用 4 KiB 块与位图，`qemu-img` 对 `seSparse` 支持有限。

### streamOptimized 的压缩与 grain marker

1. `streamOptimized` 用于 OVF/OVA，`flags` 同时置 `0x10000` 与 `0x20000`；整个文件是「头部 + 顺序排列的压缩 grain + footer」，不支持随机访问。
2. 每个压缩 grain 的结构：12 字节 marker `{u64 lba（扇区）, u32 size（扇区）}` + zlib/deflate 流 + 4 字节 footer（与 `size` 相同）。marker 的 `lba` 是**虚拟地址**而不是文件偏移。
3. 头部之后、第一个数据 grain 之前的那个 marker 的 `size` 为 0 且 `lba` 为 0，它是元数据 grain，里面是压缩后的 GD/GT；不解开它就无法建立映射。
4. 解压必须用 `zlib.decompressobj(-15)` 或 `zlib.decompress` 按 marker 给的边界切；直接对整个文件 `zlib.decompress` 会在第一个 grain 的 footer 处失败。
5. deflate 流可能跨越多个 4 KiB 边界，读取时按 marker 长度切片，不要按块大小切片。
6. 转换路径：`qemu-img convert -f vmdk -O raw` 会自动处理压缩；如果 `qemu-img` 版本太老报 `unsupported`, 用 `vmdk2raw` 或 libvmdk 的 `vmdkexport`。
7. 压缩 grain 的 `lba` 不连续是正常现象（稀疏），拼接时按 `lba` 落位，不要把解压出的数据顺序追加。
8. 校验压缩流是否完整：最后一个 grain 之后应紧跟 footer（`SparseExtentFooter`，magic 与头相同但字段多为 0），缺失说明文件被截断。

### VHDX 文件布局：标识、双头与区域表

1. 偏移 0 起 8 字节 `vhdxfile`；偏移 8 起 512 字节为 UTF-16LE 创建者字符串（如 `qemu` 或 `Microsoft Virtual PC`），可用于判断生成工具。
2. 头部 1 在 `0x10000`（64 KiB），头部 2 在 `0x20000`（128 KiB），各占 64 KiB 但实际只用前 4 KiB。
3. 头部结构：`signature "head"`(4) + `checksum`(4) + `SequenceNumber`(8) + `FileWriteGuid`(16) + `DataWriteGuid`(16) + `LogGuid`(16) + `LogVersion`(2) + `Version`(2) + `LogLength`(4) + `LogOffset`(8)，共 80 字节。
4. `checksum` 是 CRC-32C（Castagnoli，多项式反射值 `0x82F63B78`），计算范围是「字节 0–3 + 字节 8–79」，即跳过 checksum 自身的 4 字节。
5. 区域表 1 在 `0x30000`（192 KiB），表 2 在 `0x40000`（256 KiB）：`signature "regi"`(4) + `checksum`(4) + `EntryCount`(4) + `Reserved`(4) + 每项 32 字节。
6. 每个区域表项：`Guid`(16) + `FileOffset`(8，字节) + `Length`(4，字节) + `Required`(4，0/1)；`Required=1` 的项缺失则文件不可用。
7. 两个固定 GUID：BAT 区 `2DC27766-F623-4200-9D64-115E9BFD4A08`，Metadata 区 `8B7CA206-4790-4B9A-B8FE-575F050F886E`；其余 GUID 由实现自定义。
8. 区块大小固定 **1 MiB**（`PAYLOAD_BLOCK_SIZE = 2^20`），因此 `BAT` 表项数 = `ceil(VirtualDiskSize / 1MiB)`。

```python
import struct, uuid
f = open('disk.vhdx', 'rb')
f.seek(0x30000); rt = f.read(64)
assert rt[:4] == b'regi', rt[:4]
cnt, = struct.unpack_from('<I', rt, 8)
for i in range(cnt):
    g, off, ln, req = struct.unpack_from('<16sQII', rt, 16 + i * 32)
    print(uuid.UUID(bytes_le=g), off, ln, req)
```

### VHDX BAT、块状态与日志重放

1. BAT 项 8 字节：低 3 位是状态，bit20 起是「文件偏移的 MB 数」，即 `file_offset = (entry >> 20) * 1MiB`；`entry >> 20` 为 0 时该块无文件位置。
2. 状态值：`0` 未分配（NOT_PRESENT，读零）、`1` 未定义（UNDEFINED，读零但禁止依赖内容）、`2` 零块（ZERO）、`3` 未映射（UNMAPPED，读零）、`6` 完整存在（FULLY_PRESENT）、`7` 部分存在（PARTIALLY_PRESENT，只有部分扇区有效）。
3. `PARTIALLY_PRESENT` 的块必须结合 Metadata 区的 `Sector Bitmap` 才能知道哪些 512 字节扇区有效，位图大小为 `1 MiB / 512 / 8 = 256` 字节/块。
4. 日志区：`signature "loge"`(4) + `checksum`(4) + `EntryLength`(4) + `Tail`(4) + `SequenceNumber`(8) + `DescriptorCount`(4) + `Reserved`(4) + `LogGuid`(16) + `FlushedFileOffset`(8) + `LastFileOffset`(8)，之后是 32 字节描述符数组。
5. 每个日志描述符指向一个 4 KiB 页（含 `"loge"` 签名），重放的语义是把页内数据写回 `FileOffset`；`LogGuid` 全零表示无未提交日志。
6. `SequenceNumber` 与 `LogVersion` 用于确定「两个头里哪个更新、日志属于哪一代」；头部与日志的序号必须成对解读，单看头部会误判。
7. 头损坏的修复顺序：先读副本 2 → 若副本 2 也坏，用副本 1 的字段重建并**重算 CRC-32C** → 再校验区域表两份是否一致 → 最后才尝试用 Metadata 区的 `Disk Identifier` 重建 BAT。
8. BAT 全毁时的下限恢复：按 1 MiB 粒度在文件中扫描「连续 1 MiB 且首尾不含 `head`/`regi`/`loge` 签名的区块」，配合已知文件系统 magic 段落位置反推哪些块属于有效数据。

## 攻击链与解题流程

### Step 1 判定容器族与 extent 拓扑

**目的**：区分「描述符 + 独立数据文件」与「单文件稀疏/压缩」两种拓扑，这决定了是否需要读描述符。
**命令**：
```bash
file disk.vmdk disk-flat.vmdk disk-000001.vmdk 2>/dev/null
head -c 512 disk.vmdk | xxd | head -5
xxd -l 16 disk-sparse.vmdk
```
**失败分支**：若 `head` 显示二进制而非 `# Disk DescriptorFile`，但 `xxd` 前 4 字节又不是 `KDMV`，说明文件被加了别的封装（zip/7z）或已损坏；先 `binwalk` 找内层签名，不要继续按 VMDK 解析。

### Step 2 读稀疏头并算映射

**目的**：拿到 `capacity / grainSize / gdOffset / numGTEsPerGT / flags`，建立 LBA→文件偏移的函数。
**命令**：
```bash
python3 vmdk_map.py disk-sparse.vmdk    # 打印 header 字段与 GD 前若干项
qemu-img info disk-sparse.vmdk | grep -E 'virtual size|cluster_size'
```
**失败分支**：`gdOffset` 越界或为 0 → 改用 `rgdOffset`；两者都为 0 → 说明 GD 被抹，改为「从 `overHead` 之后顺序扫描 GT 候选」（每 512 个 4 字节里非零且都小于文件扇区数的数组就是候选 GT）。

### Step 3 处理压缩/差分分支

**目的**：把「需要顺序解压」或「需要父盘」的盘转为可直接随机读的等价物。
**命令**：
```bash
qemu-img convert -f vmdk -O raw disk.vmdk disk.raw
qemu-img info --backing-chain disk-000001.vmdk
```
**失败分支**：`qemu-img` 报 `backing file not found` → 用同容量 sparse 零盘顶替父盘后 `convert -B`；报 `unsupported` 于 streamOptimized → 换 libvmdk 的 `vmdkexport`，或自行按 marker 解压。

### Step 4 VHDX 路径：选头、校验、定位 BAT

**目的**：在双头中选出权威副本，验证 CRC，再通过区域表找到 BAT 并读出块状态。
**命令**：
```bash
xxd -s 0x10000 -l 96 disk.vhdx
xxd -s 0x30000 -l 128 disk.vhdx
python3 vhdx_bat.py disk.vhdx | head
```
**失败分支**：CRC 不匹配且两副本都坏 → 放弃头部校验，直接按 `1 MiB` 粒度扫描数据区，用文件系统 magic（NTFS `EB 52 90`、ext4 `53 EF`）定位有效块起点；`LogGuid` 非零且拒绝打开 → 在副本上用 `Mount-VHD -ReadOnly` 或跳过日志、按 BAT 直接读。

### Step 5 导出 raw 并验证几何

**目的**：得到干净的 raw 供分区/文件系统分析，并确认转换没有丢块。
**命令**：
```bash
qemu-img convert -f vhdx -O raw disk.vhdx disk.raw
qemu-img info disk.vhdx --output=json | grep virtual-size
ls -l disk.raw
mmls disk.raw
```
**失败分支**：raw 长度与 `virtual-size` 不符 → 检查是否漏了 `-S`（sparse）参数导致空洞未写出；分区表读不出但 raw 长度正确 → 检查是否整盘是 GPT 而 `mmls` 需要 `-t gpt`，或镜像只含单个文件系统（直接 `fsstat` 而非 `mmls`）。

## 常见变体与绕过

- **twoGbMaxExtentSparse 分片**：每片是独立稀疏容器，`capacity` 只表示该片；判据是描述符里有多个 `RW ... SPARSE "disk-s00N.vmdk"` 行，且各片 header 的 `capacity` 之和等于总容量。
- **seSparse（ESXi 5.5+）**：4 KiB 块 + 位图 + 独立 journal；判据是文件名 `-sesparse.vmdk` 且首 4 字节不是 `KDMV`。
- **vmfsSparse delta**：`-delta.vmdk`，头部仍是 `KDMV` 但 `grainSize` 常为 1 扇区级别；判据是 `grainSize` 远小于 128 且 `parentCID` 非 `ffffffff`。
- **GTE=1 零 grain**：语义是「显式零块」而非未分配；判据是 GTE 值为 1，读出必须返回零而不是去文件偏移 512 处读。
- **头部被清零但 GT 完好**：`magic` 与 `capacity` 全零；判据是文件中有大段连续的 4 字节小整数且都小于文件扇区数，可用「GT 候选扫描」+ 反推 capacity 恢复。
- **VHDX 头部 CRC 错误但字段正确**：断电导致写半；判据是两副本字段一致而 CRC 都不对，此时重算 CRC 写回副本即可（在副本上操作）。
- **VHDX BAT 指向同一块两次**：快照合并失败的典型症状；判据是 `qemu-img check` 报 `duplicate cluster`，读出的两份数据会互相覆盖。
- **VHD（旧格式）伪装**：末尾 `conectix`、偏移 512 `cxsparse`；判据是文件最后 512 字节以 `conectix` 结尾，BAT 项 `0xFFFFFFFF` 表示未分配、`0xFFFFFFFE` 表示零块。
- **qemu-img 只读打开仍写盘**：部分版本会重写日志；判据是原文件 mtime 变化，对策是先 `cp --reflink=auto` 或 `chmod 444` 再分析。
- **OVF 中的 manifest 哈希**：`.mf` 文件给出 VMDK 的 SHA1，可用于验证导出是否被篡改；判据是 OVF 目录里同时存在 `.ovf`/`.mf`/`.vmdk`。

## 工具与脚本模板

- `qemu-img info --output=json disk.vmdk`：拿 `virtual-size`、`cluster-size`、`backing-filename`、`compressed`，是所有分支判断的入口。
- `qemu-img info --backing-chain disk-000001.vmdk`：打印整条快照链及每层分配量，确认链是否完整。
- `qemu-img convert -f vmdk -O raw disk.vmdk disk.raw`：最稳的通用转换；加 `-S 4k` 可让空洞按 4 KiB 稀疏写出。
- `qemu-img map --output=json disk.vmdk`：输出 `data/zero` 区间，用于判断稀疏盘被裁剪的范围。
- `qemu-img check disk.vhdx`：检查 BAT 重复、元数据一致性；只读，适合先跑一次。
- `qemu-nbd --read-only -c /dev/nbd0 disk.vmdk`：把镜像挂成块设备，配合 `mmls`/`fls` 直接分析，不做全量转换。
- `vmdkinfo disk.vmdk`（libvmdk）：打印 extent 与 grain 信息，可交叉验证自写解析器。
- `vmdkmount disk.vmdk /mnt/vmdk`（libvmdk）：FUSE 只读挂载单个 extent，适合快速看内容。
- `vhdiinfo disk.vhd` / `libvhdi` 工具：处理旧版 VHD，`vhdimount` 可只读挂载。
- `guestfish --ro -a disk.vmdk -i`：libguestfs 直接以只读方式挂载虚拟盘，自动处理多数格式。
- `xxd -s 0x10000 -l 96 disk.vhdx`：人工核对 VHDX 头部字段与 CRC 位置。
- `truncate -s <capacity> parent-zero.vmdk`：造零填充父盘顶替缺失的 backing file。

最小可用 VMDK 读取脚本（Python 3 标准库，约 35 行）：

```python
import struct, sys
class Sparse:
    def __init__(self, path):
        self.f = open(path, 'rb'); h = self.f.read(512)
        (self.magic, self.ver, self.flags, self.cap, self.gs) = struct.unpack_from('<IIIQQ', h, 0)
        (self.doff, self.dsz, self.ngte) = struct.unpack_from('<QQI', h, 28)
        (self.rgd, self.gd, self.ovh) = struct.unpack_from('<QQQ', h, 48)
        assert self.magic == 0x564D444B
        self.f.seek(self.gd * 512)
        n = (self.cap // self.gs + self.ngte - 1) // self.ngte
        self.dir = struct.unpack('<%dI' % n, self.f.read(4 * n))
    def read(self, lba, nsec):
        out = bytearray()
        while nsec > 0:
            g = lba // self.gs
            gt_off = self.dir[g // self.ngte]
            if gt_off == 0:                      # GD 项为空 → 整段未分配
                out += b'\x00' * (self.gs * 512); lba += self.gs; nsec -= self.gs; continue
            self.f.seek(gt_off * 512 + (g % self.ngte) * 4)
            gte, = struct.unpack('<I', self.f.read(4))
            take = min(nsec, self.gs - (lba % self.gs))
            if gte <= 1:
                out += b'\x00' * (take * 512)
            else:
                self.f.seek(gte * 512 + (lba % self.gs) * 512)
                out += self.f.read(take * 512)
            lba += take; nsec -= take
        return bytes(out)
if __name__ == '__main__':
    s = Sparse(sys.argv[1]); print(s.magic == 0x564D444B, s.cap, s.gs, s.gd, s.rgd)
    print(s.read(0, 8).hex())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 把描述符当数据读，全是 ASCII | VMDK 是「描述符 + extent」两文件结构 | 按描述符里的文件名找真正的 extent |
| 读出大量零但 `qemu-img` 能挂 | GTE=0 未分配，或读的是 delta 盘的上层 | 逐层向上找父盘，或 `convert` 合成扁平盘 |
| `qemu-img convert` 报 `invalid header` | 稀疏头被截断（文件小于 512 字节）或 magic 被改 | 用 `xxd` 确认前 4 字节，必要时按 GT 扫描重建 |
| 解出的磁盘「目录都在但文件打不开」 | GTE 偏移漏乘 512（把扇区当字节） | 所有 `gte * 512` 再校验解出的块是否像文件系统元数据 |
| VHDX 打开即报日志未提交 | `LogGuid` 非零 | 在副本上用 Hyper-V 只读挂载触发重放，或忽略日志按 BAT 直读 |
| 两个 VHDX 头都能解析但数据怪 | 用了旧头（`SequenceNumber` 小） | 始终取 `SequenceNumber` 大者，并核对 `LogGuid` 归属 |
| `PARTIALLY_PRESENT` 块读出半截数据 | 未用 Sector Bitmap 过滤无效扇区 | 从 Metadata 区取位图，按位决定每个 512 字节是否有效 |
| `qemu-img map` 显示大量 `zero` | 稀疏盘被 `vmkfstools -K` 或 clone 裁剪 | 零区就是真实零，不要再去父盘找 |

- 验证：任取一个已分配 grain，读出的块首字节要么是文件系统元数据特征（`EB 52 90`/`53 EF`/`XFSB`），要么与其在文件中的上下文一致，才算 LBA 映射正确。
- 验证：`qemu-img convert` 出的 raw 长度严格等于 `capacity × 512`（VMDK）或 `virtual-size`（VHDX），才算没有截断。
- 验证：`gdOffset` 与 `rgdOffset` 两处 GD 内容逐字节相同（除自身指针），才算元数据未被单边破坏。
- 验证：VHDX 两个头各自算 CRC-32C 均通过，且 `SequenceNumber` 结论与区域表内容自洽，才算头部可用。
- 验证：用 `qemu-img check` 无 `duplicate cluster`、无 `leaked cluster` 报警，才算 BAT 结构完好。
- 验证：`qemu-img info` 的 `virtual-size` 与描述符中各 extent 容量之和一致（允许最后一片略小），才算拓扑解析正确。

## 进阶方向

1. 构造「GD 全零、GT 完好」的样本，验证「从 `overHead` 之后扫描 GT 候选」的恢复算法在多大比例的文件上能还原完整映射，这是 CTF 里被删头 VMDK 的主要考法。
2. 研究 `seSparse` 的位图与 journal 结构，尝试在 `qemu-img` 不支持的情况下自写只读解析器，判据是能解出与 ESXi 侧一致的 md5。
3. 对 VHDX 日志做形式化重放：从 `loge` 页里提取 (FileOffset, Length, Data) 三元组，验证「重放后 CRC 与 BAT 一致」，可绕开 Hyper-V 依赖。
4. 研究差分盘链的「孤儿层」恢复：父盘缺失时用零盘顶替会丢失父层数据，可尝试用 CID 冲突检测与时间线推断真实父盘候选。
5. 对比 VMDK 与 VHDX 在 4Kn（4096 字节扇区）下的行为差异，验证「LBA 换算是否仍按 512」这一常见假设在两种格式里是否成立。
6. 分析 `vmkfstools -K`（thin 化）对 GTE 的重写规律，建立「哪些零 grain 是原生零、哪些是被裁剪」的判别方法。
7. 把 `qemu-img map` 的区间与上层文件系统的分配位图对齐，量化「虚拟盘空洞」与「文件系统空洞」两个概念的重合度，用于判断是否发生过快照合并异常。

## 参考来源

- VMware《Virtual Disk Format 5.0》技术说明（SparseExtentHeader 与 grain 布局）（仅列名称）
- QEMU 文档 `qemu-img` 手册（info/convert/map/check 参数语义），https://www.qemu.org/docs/master/tools/qemu-img.html （访问于 2026-12-13）
- `[MS-VHDX]` Virtual Hard Disk v2 (VHDX) 格式规范，Microsoft Open Specifications（仅列名称）
- Microsoft VHD 格式规范（`conectix` footer 与 `cxsparse` 头）（仅列名称）
- libvmdk 项目（VMware VMDK 只读解析与 `vmdkinfo`/`vmdkmount`），https://github.com/libyal/libvmdk （访问于 2026-12-13）
- libvhdi 项目（VHD/VHDX 只读解析），https://github.com/libyal/libvhdi （访问于 2026-12-13）
- libguestfs 文档（`guestfish --ro -a` 只读挂载虚拟盘），https://libguestfs.org/ （访问于 2026-12-13）
- RFC 3720 之外的 CRC-32C 参考实现（Castagnoli 多项式 `0x1EDC6F41`，反射值 `0x82F63B78`），Linux 内核 `lib/crc32.c`（仅列名称）
