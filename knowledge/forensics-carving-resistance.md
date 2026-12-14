---
title: "CTF Forensics - 文件雕复对抗"
categories: ["forensics"]
topics:
  - "碎片化与覆盖写如何击穿线性签名扫描"
  - "加密容器、嵌套压缩与整盘加密的判据"
  - "签名扫描失效后的替代证据链"
  - "雕复假阳性的三道校验"
  - "元数据残留与覆盖强度的关系"
signals:
  - "`$MFT` 中存在已删记录的 data run，但 foremost/scalpel 对整盘零命中"
  - "文件非驻留 `$DATA` 的 initialized size 小于 real size（非压缩、非稀疏）"
  - "卷熵地图在 7.9 以上且高度均匀，全盘无已知 magic"
  - "偏移 0 出现 `LUKS\\xba\\xbe`，或卷头第 3 字节起为 `-FVE-FS-`"
  - "zip local file header 大量存在但 central directory 缺失"
  - "`$Bitmap` 标记空闲的簇在镜像中全为 0x00，且呈大段连续"
  - "`$UsnJrnl:$J` 中同一文件名反复 FILE_CREATE 与 FILE_DELETE"
  - "恢复出的 JPEG 在 EXIF APP1 段内又出现 FFD8 与 FFD9"
load_when: "雕复工具整盘零命中、或恢复结果大量损坏与重复，需要判断是碎片化、覆盖写还是加密压缩导致，并给出可辩护的失败结论时加载"
---

# CTF Forensics - 文件雕复对抗

> **适用版本**：NTFS（Vista 起默认 4 KiB 簇）、ext4、APFS 的镜像级分析；签名库以 foremost 1.5.7、scalpel 5.0、PhotoRec 7.2、sleuthkit 4.12 为准
> **最后更新**：2026-12-14
> **覆盖**：雕复失效的四类原因、覆盖强度的判据、加密与嵌套压缩的识别、假阳性排除与恢复率统计
> **参考**：sleuthkit 的 fls/istat/tsk_recover 手册、bulk_extractor 与 binwalk 仓库、SetFileValidData 与 fsutil 的官方文档
> **边界**：只写"如何判断雕复已不可能、以及为什么"，正常雕复流程与签名库配置见 `forensics-file-carving`，镜像内部结构的逐层解析见 `misc-sleuthkit`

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

先分清"没找到"的三种原因：不存在、被覆盖、扫描方式不对。三者的证据完全不同，混在一起会得出错误结论。

| 看到 | 说明 |
| --- | --- |
| `$MFT` 有已删记录与 data run，但 foremost/scalpel 整盘零命中 | 内容仍在簇上，但文件被切碎或签名场景不成立，扫描方式错了 |
| 同一目录下多个已删文件都零命中 | 大概率是被整段覆盖或簇已被重新分配 |
| 非驻留 `$DATA` 的 initialized size < real size，且非压缩非稀疏 | 尾部是未初始化簇，里面是**前身数据**，可直接读 |
| 卷熵地图稳定在 7.95 以上、无任何已知 magic | 全盘或容器级加密，签名雕复从原理上失效 |
| 偏移 0 有 `LUKS\xba\xbe`，或卷头第 3 字节起为 `-FVE-FS-` | 加密容器仍在，还有解密路线；不意味着"没东西" |
| 高熵区之间夹着零区，分布呈锯齿 | 局部覆盖，说明攻击者只覆盖了目标文件的簇 |
| zip 的 local file header 大量存在但 central directory 缺失 | 文件或镜像被截断，只能按 local header 顺序扫 |
| 恢复结果里同一 magic 在极短偏移内重复出现 | 内嵌资源（EXIF 缩略图、docx 内嵌图）造成的假阳性 |
| `$Bitmap` 中标记空闲的簇在镜像里是连续的 0x00 | 被显式写零，不是自然删除；删除本身不会清零 |
| `$MFT` 记录存在、文件名与时间齐全，但簇已被新文件占用 | 元数据比内容活得久，攻击者只清了内容没清元数据 |

判断顺序反过来最有价值：先问"元数据还在不在"，再问"内容还在不在"。CTF 里大量题目只清了内容，`$MFT` 的文件名、大小、时间戳原封不动，题目问的"删除时间"就在那里。

## 核心知识点

### 雕复的判定链条：magic 只是第一环

任何一次可信的雕复都要过四关，攻击者只要打断其中一环，结论就得降级：

| 环节 | 依据 | 被打断后的替代路线 |
| --- | --- | --- |
| 1. 签名 | 文件头 magic（`\xff\xd8\xff`、`PK\x03\x04`、`%PDF-` 等） | 文件系统旁证：`$MFT` 的 data run、目录索引残留 |
| 2. 结构自洽 | 内部长度字段、页数、CRC、结束标记 | 熵与语义分析：找文本、路径、密钥材料 |
| 3. 文件系统旁证 | `$Bitmap` 的分配状态、`$MFT` 记录、`$FILE_NAME` 属性 | 时间线：USN、$LogFile、事件日志 |
| 4. 时间线 | 创建/修改/删除时间、USN 序列 | 外部旁证：备份、快照、pagefile |

只过第 1 关的"恢复"在 CTF 里几乎一定是假阳性。真正难伪造的是第 3、4 关，因为攻击者要让 `$MFT` 记录被重用，必须写满小文件把 MFT 本身撑回去——这一步的写入痕迹比删文件大得多。

### 碎片化：为什么线性签名扫描必然漏

NTFS 以簇（默认 4 KiB）为单位分配，一个文件被写成 3 个不连续的 run 时，磁盘上依次是"头 + 中段 + 尾"，但物理地址不连续。签名雕复假设文件连续，于是：

- 头部命中后按长度字段向后读，读到的是别的文件 → 输出截断或损坏。
- 尾部找不到结束标记 → 被判为无效。
- 只有**完全连续**的文件能被完整恢复。

判据在 `$MFT` 里：`istat` 输出的 runlist 若有多段，文件必然碎片化。碎片化程度还与写入方式有关——Weka 之外的普通 NTFS 在剩余空间充足时倾向连续分配，但"删一堆文件再写一个新文件"会让新文件填进旧文件的空洞，产生大量小 run。CTF 镜像若被刻意做过"删文件 + 复制大文件"，碎片率会异常高。

正确做法是**按 runlist 重建**而不是按签名扫描：用 `istat` 拿到每段的起始簇与长度，再从镜像里按 VCN 顺序抄出，拼成一个连续文件。这一步在 `$MFT` 记录已被重用时会失败——那时 data run 已经没了，只能退回块级拼接，成功率大幅下降。

### 覆盖强度的三档：释放、写零、写随机

删除文件只做第一件事：把 `$MFT` 记录的 in-use 标志清零、把簇在 `$Bitmap` 里标空闲。**簇内字节一个都没动。** 因此"删除"本身不构成反取证，真正的反取证是后续的三档覆盖：

| 强度 | 手段 | 残留特征 | 雕复结果 |
| --- | --- | --- | --- |
| 弱：只释放 | 普通删除 | 簇内容原样，`$Bitmap` 空闲 | 可直接 `blkls` + 雕复，几乎无损 |
| 中：写零 | `cipher /w`、`fsutil file setzerodata`、大文件写 0 | 大段连续 0x00，熵趋 0 | 签名全灭，但"有连续零区"本身就是覆盖证据 |
| 强：写随机/加密 | 整盘加密、随机数据覆盖 | 高熵、无结构，熵 ≈8 | 内容不可恢复，只剩元数据 |
| 伪强：只改元数据 | 把文件改成稀疏或压缩 | 读回全零，但簇已释放 | 看似擦除，实际旧块仍在空闲簇里 |

第四行是最容易骗过人的一档：`fsutil sparse setflag` 之后读文件确实是零，但被释放的旧簇可能根本没被写，只是稀疏化把它从文件视图里摘掉了。验证方法是直接读原簇号，而不是读文件。

反过来，`fsutil file setzerodata` 对**非稀疏、非压缩**文件会真正写零到盘上；对稀疏/压缩文件只更新元数据，物理字节不变。同一句命令，效果完全取决于文件属性——这是审题时最容易忽略的分叉。

### 加密容器与嵌套压缩：签名失效但仍可定位

三类结构要分开处理，症状都是"熵很高、没 magic"，但路线完全不同：

| 结构 | 可定位特征 | 可解条件 |
| --- | --- | --- |
| 整盘加密（BitLocker/BitLocker To Go、LUKS 全盘、VeraCrypt 系统盘） | 无容器头，分区表正常但卷内熵均匀；BitLocker 卷头第 3 字节起为 `-FVE-FS-` | 恢复密码、TPM+恢复密钥、内存中的 FVEK/VMK |
| 文件型容器（LUKS1/2、VeraCrypt 普通卷） | LUKS 的 `LUKS\xba\xbe` 与版本号；VeraCrypt 头是 64 字节盐 + 随机区，**无签名** | 口令、密钥文件、隐藏卷偏移 |
| 嵌套压缩（zip 套 7z、docx 套 zip） | 外层 magic 正常，内层在同偏移区间内二次出现 | 逐层剥离，或已知口令 |

判型只需要三条只读命令：

```bash
xxd -l 512 -s 0 disk.img          # 看 LUKS 头与随机盐
cryptsetup luksDump container.img # 输出 Version/Cipher name/Cipher mode
dislocker-metadata -V bitlocker.img
```

`luksDump` 输出里的 `Version: 2`、`Cipher name: aes`、`Cipher mode: xts-plain64` 是 LUKS2 默认组合；BitLocker 则看 `-FVE-FS-` 之后的元数据页是否可读——加密范围通常从卷头之后开始，因此卷头本身永远留明文。

VeraCrypt 的容器头按设计不带签名，唯一的判据是"512 字节高熵区 + 之后仍高熵"，这需要和随机数据覆盖区分。区分方法看熵的**空间连续性**：容器是"从头到尾均匀高熵、长度与文件大小对齐"，而随机覆盖通常与文件边界无关、形状贴合空闲簇。

整盘加密的镜像里，`$MFT` 也一并加密，所以连文件名都拿不到——这时能用的只剩分区表、引导扇区、以及加密前的残余（旧分区表、备份 GPT）。CTF 若出现"什么都没了"的镜像，先看备份 GPT 与 `$LogFile` 是否落在加密范围之外。

### 假阳性的三道校验

签名命中的数量在 CTF 里几乎没有意义，能站住的恢复必须过三道校验：

1. **长度自洽**：文件头声明的尺寸与实际数据量一致。JPEG 需要找到 EOI（`FFD9`），PNG 需要 IEND 的 CRC，ZIP 需要中央目录的条目数。
2. **结构校验**：CRC32（PNG chunk、ZIP 中央目录）、页对齐（SQLite 的 page size 必须 512 至 65536 且为 2 的幂）、帧结构（pcap 的包头长度递增）。
3. **内嵌排除**：JPEG 的 EXIF APP1 段里常带缩略图，本身就是一段完整 JPEG；docx/xlsx 是 zip，内部 `word/media/` 下还有 jpg。判据是偏移包含关系——被包含的那个不是独立文件。

| 格式 | 结束判据 | 结构校验点 |
| --- | --- | --- |
| JPEG | `FFD9`（EOI） | APP1 段长度、缩略图偏移排除 |
| PNG | `IEND` chunk | 每个 chunk 的 CRC32 与长度字段 |
| ZIP | EOCD 记录 | 中央目录条目数与 local header 数量一致 |
| PDF | `%%EOF` | xref 表存在、对象编号连续 |
| SQLite | 无结束标记 | page size 为 2 的幂，页数 × 页大小 = 文件长度 |
| pcap | 最后一条包记录长度对齐 | 包头时间戳单调、`incl_len` 不大于 `orig_len` |

一个可用的经验法则：同一个 magic 在 64 KiB 窗口内出现两次以上，先怀疑嵌套而不是怀疑两个文件。真正相邻的独立文件极少同类型紧挨着。

### 元数据比内容更难清干净

攻击者常见误区是"内容擦掉就安全了"。实际上删除后的残留按存活时间从长到短排：

1. `$MFT` 的 `$FILE_NAME` 属性：文件名、父目录、四个时间戳，即使 data run 全释放也还在，直到 MFT 记录被重用。
2. `$UsnJrnl:$J`：create/delete/rename 序列，保留期取决于卷大小与写入量，默认上限 32 MiB。
3. 目录索引（`$I30`）：已删文件名的索引项，B-tree 节点里的残留。
4. `$LogFile`：事务记录，能还原"何时把哪个簇标为空闲"。
5. 应用层缓存：缩略图缓存（thumbcache）、跳转列表（含最近文件路径）、搜索索引、回收站 `$I/$R`。
6. pagefile / hiberfil：文件内容曾进过内存就会留下碎片。

| 残留 | 存活期 | 常规清除方式 | 清除动作的额外痕迹 |
| --- | --- | --- | --- |
| `$MFT` 的 `$FILE_NAME` | 直到 MFT 记录被重用 | 写入足量小文件占满 MFT | MFT 增长、USN 与 `$LogFile` 激增 |
| `$UsnJrnl:$J` | 由卷大小与写入量决定，默认上限 32 MiB | 等它滚动或 `deletejournal` | 序列号重置本身可被比对 |
| `$I30` 目录索引 | 直到目录被重建 | 目录内反复增删同名文件 | 目录时间戳与索引项数量变化 |
| `$LogFile` | 循环覆盖，通常数 MB | 大量写入把它滚掉 | 滚掉的写入本身就是证据 |
| thumbcache / Jump List | 应用清理或用户配置重置 | 删缓存文件 | 应用日志与文件访问时间 |

要让 1 消失，必须让 MFT 记录被重用——批量写入小文件占满 MFT 是唯一常规手段，而这会留下海量 USN 与 `$LogFile` 活动。所以"文件名被清掉"和"清文件名的动作被记录"往往同时成立，检测侧永远有落脚点。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| NTFS 默认簇 4 KiB（Vista 起；大卷可 64 KiB） | 决定碎片粒度与雕复窗口 | 仍有效；`format /a:` 改簇大小时碎片特征随之变 |
| `fsutil file setzerodata`（Windows 7 起） | 显式写零，非稀疏文件真写盘 | 仍随系统提供；对稀疏/压缩文件只改元数据 |
| `SetFileValidData`（Vista 起） | 预分配不初始化，把簇内旧数据暴露为文件内容 | 仍在，官方文档 2026 年仍可访问；是攻击者的**风险**而非工具 |
| `cipher /w:C`（XP 起） | 空闲空间三轮覆写（0x00/0xFF/随机） | 仍可用，代价是重写入量与耗时，SSD 上还会触发大量 TRIM |
| BitLocker XTS-AES（Vista 起，默认 XTS-AES 128） | 全盘加密后无签名可扫 | 仍有效；密钥托管与 TPM 版本决定可解性 |
| LUKS1/LUKS2 | 有 `LUKS\xba\xbe` 头，可 `luksDump` | LUKS2 为当前默认，头部结构见 cryptsetup 文档 |
| VeraCrypt 容器 | 头无签名，靠熵与长度判断 | 仍在维护；隐藏卷需要单独偏移 |
| SSD 上的 TRIM（Windows 7 起，NTFS 默认启用） | 删除即触发主控擦除，雕复窗口趋零 | 细节见 `forensics-ssd-trim-gc-window` |
| APFS/ZFS 的写时复制 | 旧块保留在快照或空闲池，删除不等于消失 | 未验证具体版本的池回收时机 |

结论：2026 年还在"删除后雕复"这条路上做无脑全盘签名扫描，在 SSD 镜像上基本注定零命中；而在机械盘镜像上，真正的瓶颈是碎片与覆盖，不是签名库。

## 攻击链与解题流程

### Step 1 建立"应该有什么"的基线

**目的**：先算清已删文件的数量与大小，得到雕复目标清单，再用它衡量恢复率。

**命令**：

```bash
fls -o 2048 -r -d image.dd > deleted.txt
grep -c "entry deleted" deleted.txt
tsk_recover -o 2048 -e image.dd out/
```

有 MFT 解析工具时更准：

```text
MFTECmd.exe -f "$MFT" --csv out --de 1
```

**失败分支**：

- 只有逻辑镜像、没有 `$MFT`：退化为纯签名雕复，结论里必须写明"无法估计恢复率"。
- `fls` 列出大量已删记录但 `-d` 输出为空：过滤器写错，改用 `-r` 全量再筛 `<entry deleted>`。
- `tsk_recover` 只导出未分配：需要同时导已删记录时加 `-e`，否则会漏掉仍标记为分配的记录。

### Step 2 判断覆盖强度：熵、零区与 `$Bitmap` 三方对照

**目的**：确定"没找到"是因为被覆盖，还是因为扫描方式不对。

**命令**：

```bash
blkls -o 2048 image.dd > free.bin
python carving_map.py image.dd
fsstat -o 2048 image.dd | head -30
```

**失败分支**：

- 高熵区其实是压缩文件（zip/7z/视频）：看是否有缩放过的容器头，或块内是否出现重复 16 字节。
- 零区出现在已分配簇上：不是覆盖，是稀疏文件或未初始化尾部，转 Step 4。
- `$Bitmap` 与镜像内容对不上（空闲簇里有完整文件）：典型的"元数据被改、内容没动"，这是最好的情况。

### Step 3 按 runlist 重建碎片文件

**目的**：绕开"文件必须连续"的假设，用文件系统元数据把碎片拼回去。

**命令**：

```bash
istat -o 2048 image.dd 12345
icat -o 2048 image.dd 12345 > recovered.bin
```

runlist 里有多段时，用 `dd` 逐段抄出再 `cat` 拼接：

```bash
dd if=image.dd bs=4096 skip=<lcn> count=<len> >> recovered.bin
```

**失败分支**：

- MFT 记录已被重用：data run 丢失，只能退回块级雕复，成功率骤降。
- 记录的 `$DATA` 属性已变成驻留：文件小于 700 字节时内容直接在 MFT 里，别去簇里找。
- `icat` 报属性错误：可能命中了 `$FILE_NAME` 属性，改用 `istat` 确认属性号后按 runlist 手工拼。

### Step 4 处理加密与嵌套压缩

**目的**：先判断结构类型，再决定是解密、解压，还是只保留元数据结论。

**命令**：

```bash
binwalk -e image.dd
7z l suspect.zip
cryptsetup luksDump /dev/loop0
file -s container.img
```

**失败分支**：

- VeraCrypt 头无签名、`file` 只报 data：按 512 字节对齐找高熵段起点，再试 `--hash` 与 `--cipher` 组合。
- 整盘加密且无密钥：只剩分区表与备份 GPT，结论应停在"加密范围与启用时间"。
- 密钥在内存里：先做内存镜像取 FVEK/VMK，再解密；顺序反了会因为重启丢掉密钥。

### Step 5 假阳性排除与恢复率统计

**目的**：把"恢复了多少"变成可复核的数字，并剔除嵌套与重复。

**命令**：

```bash
python verify_magic.py out/ > verified.txt
awk -F. '{print $NF}' verified.txt | sort | uniq -c | sort -rn
```

对照 Step 1 的基线算恢复率：`恢复率 = 通过三道校验的文件数 / $MFT 中已删记录数`，按扩展名分组后，恢复率异常低的类型就是被针对性覆盖的目标。

**失败分支**：

- 校验通过但内容无意义（头部完整、后半是别的文件）：标为"部分恢复"，不计入完整恢复。
- 恢复数量远大于基线：多半是同一文件被重复命中，按文件大小与哈希去重。
- 全部文件都是 0 字节或截断：先怀疑 `dd` 的 `bs`/`skip` 单位错（`bs=4096` 时 `skip` 是块数，不是字节数）。

## 常见变体与绕过

1. **先覆写再删**：删之前文件仍占着簇，此时覆写只会命中别的空闲簇；正确顺序是先删再覆写，题面里顺序写反的往往是出题人的疏漏。
2. **只清目录项**：直接改 `$MFT` 的 in-use 标志或父目录的 `$I30` 索引，簇仍标记为已分配——`fls` 看不到，但内容完整可读。
3. **稀疏化伪装**：`fsutil sparse setflag` 后读回全零，实际旧簇被释放但没写，去原簇号读还能拿到数据。
4. **NTFS 压缩**：LZNT1 压缩后的内容不可线性雕复，必须先按压缩单元解压；压缩属性在 `$DATA` 头部的标志位里。
5. **EFS 加密**：文件头带 EFS 属性，内容加密；没有用户证书或恢复代理就只剩文件名与大小。
6. **容器套娃**：zip → 7z → VeraCrypt，逐层剥离，每剥一层重算一次熵，熵不降就是遇到加密层。
7. **整盘加密后再落文件**：镜像里除分区表与引导扇区外无一处明文，`$MFT` 也在密文里。
8. **写零 vs 写随机**：零覆盖留下可识别的连续零区（等于自证覆盖），随机覆盖更隐蔽但熵极高，反而更容易被熵地图标出来。
9. **迁移到 pagefile**：把内容写进页面文件再删原文件，pagefile 不随卷清理，反而成了更稳的副本。
10. **`SetFileValidData` 预分配**：只写前段、尾部留旧数据，超大文件的尾部就是前身文件的内容——反取证失败型，也是最容易被忽略的一类。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `fls` | 按目录枚举含已删项 | `-d` 只列已删，`-r` 递归，需 `-o` 分区偏移 |
| `istat` | 读 MFT 记录与 runlist | 拿 inode 号，看 `$DATA` 属性与属性偏移 |
| `icat` | 按记录导出内容 | 能在碎片上自动按 runlist 拼接 |
| `tsk_recover` | 批量导出 | 默认只导未分配，`-e` 导全部 |
| `blkls` | 导出空闲空间 | 与雕复工具的输入配合，减少噪声 |
| `foremost` | 签名雕复 | 配置文件在 `/etc/foremost.conf`，默认不含冷门类型 |
| `scalpel` | 签名雕复 | 基于头尾正则，比 foremost 灵活，需手写配置 |
| `photorec` | 交互式雕复 | 支持 480 余种类型，带文件系统级重建 |
| `bulk_extractor` | 特征提取 | 不做文件重建，只抓邮箱/URL/压缩包特征 |
| `binwalk` | 嵌套结构识别与剥离 | `-e` 自动提取，注意别在只读挂载上跑 |
| `cryptsetup` / `dislocker` | 加密容器处理 | `luksDump` 只读；`dislocker` 处理 BitLocker |
| `7z` | 压缩容器内容列举 | `l` 只列不解，适合先看结构 |

只读地图脚本（零字节比例 + 熵，定位"被覆盖"与"被加密"两种形态）：

```python
#!/usr/bin/env python3
"""只读：输出镜像的零区与高熵区地图，用于判断雕复是否还有空间。"""
import math
import sys
from collections import Counter


def entropy(buf):
    if not buf:
        return 0.0
    counter = Counter(buf)
    n = len(buf)
    return -sum(v / n * math.log2(v / n) for v in counter.values())


def main(path, win=1024 * 1024):
    with open(path, "rb") as f:
        off = 0
        print("offset         zero%   entropy  判断")
        while True:
            block = f.read(win)
            if not block:
                break
            zero = block.count(0) / len(block)
            # 采样前 64 KiB 控制开销，避免整盘算熵
            ent = entropy(block[:65536])
            if zero > 0.9:
                tag = "连续零区：显式写零或未初始化"
            elif ent > 7.2:
                tag = "高熵：加密/压缩，签名雕复大概率失效"
            else:
                tag = "普通数据"
            if zero > 0.9 or ent > 7.2:
                print("0x%010x  %5.1f%%  %5.2f  %s"
                      % (off, zero * 100, ent, tag))
            off += len(block)


if __name__ == "__main__":
    main(sys.argv[1])
```

脚本只读、不落盘，输出可以直接喂给时间线或与 `$Bitmap` 对照。若整盘都是"高熵"行，说明遇到加密或随机覆盖，应停止雕复，转元数据与密钥路线。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"零命中"当"文件不存在" | 工具跑完目录为空 | 先看 `$MFT` 有无已删记录，再判断是覆盖还是扫描范围问题 |
| 认为删除会清零簇 | 空闲簇里直接读回明文 | `blkls` + `strings`，或读 `$MFT` 记录的原始簇号 |
| 忽略碎片导致误判损坏 | 恢复出的文件头对、后半乱 | `istat` 看 runlist 段数，按段拼接重试 |
| 把稀疏/压缩文件当普通文件 | `setzerodata` 后仍能读回数据 | 查 `$DATA` 的 sparse/compressed 标志与 initialized size |
| 把 EXIF 缩略图当独立文件 | 一个小范围内多个 JPEG | 检查偏移包含关系与 APP1 段长度 |
| 在已挂载卷上做雕复 | 结果不稳定、镜像随时间变化 | 只对物理镜像或 `dd` 副本操作，挂载用只读 |
| 忘记 `dd` 的 bs 单位 | 拼接结果全错位 | 统一用 `bs=512` 或 `bs=4096`，`skip` 用块数换算 |
| 把高熵一律判为加密 | 视频、已压缩包也被点名 | 看是否有容器头、是否有缩放比例，再结合扩展名 |

## 进阶方向

- APFS 与 ZFS 的空闲池回收时机：写时复制下"删除"与"物理消失"之间隔着事务组与清理线程（未验证具体版本行为）。
- NTFS 的 `$LogFile` 重放：或可还原簇被标空闲的精确顺序，从而给出覆盖起点（未验证）。
- SSD 上"部分 TRIM"：只擦除部分 LBA 时，雕复窗口按块而非按文件计算（见 `forensics-ssd-trim-gc-window`）。
- 内存与磁盘联合：pagefile 与 hiberfil 中的文件碎片常比磁盘本身更完整。
- 云盘与对象存储的版本残留：删除后的历史版本在服务端保留策略里，取证面完全在镜像之外。

## 参考来源

- [fls - list file and directory names in a disk image | sleuthkit](https://www.sleuthkit.org/sleuthkit/man/fls.html) （访问于 2026-12-14）
- [istat - display details of an inode | sleuthkit](https://www.sleuthkit.org/sleuthkit/man/istat.html) （访问于 2026-12-14）
- [tsk_recover - recover files from a disk image | sleuthkit](https://www.sleuthkit.org/sleuthkit/man/tsk_recover.html) （访问于 2026-12-14）
- [SetFileValidData function | Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfilevaliddata) （访问于 2026-12-14）
- [fsutil file | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-file) （访问于 2026-12-14）
- [bulk_extractor | GitHub](https://github.com/simsong/bulk_extractor) （访问于 2026-12-14）
- [binwalk | GitHub](https://github.com/ReFirmLabs/binwalk) （访问于 2026-12-14）
- [PhotoRec - CGSecurity](https://www.cgsecurity.org/wiki/PhotoRec) （访问于 2026-12-14）
- [foremost - file carving tool](https://foremost.sourceforge.net/) （访问于 2026-12-14）
