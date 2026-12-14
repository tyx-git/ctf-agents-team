---
title: "CTF Forensics - Process Ghosting 与 Herpaderping 的删除文件证据"
categories: ["forensics"]
topics:
  - "delete-pending 的时序与状态机"
  - "Herpaderping 的磁盘与内存内容分离"
  - "$MFT 与 $UsnJrnl 的删除记录反推"
  - "节对象与 FILE_OBJECT 的引用残留"
  - "Volatility processghosting 插件判读"
signals:
  - "$J 中同一名字出现 FILE_CREATE→DATA_EXTEND→FILE_DELETE，且此后无 FILE_CREATE 重建"
  - "windows.processghosting 输出中 DeletePending=1 或 FileObject=0"
  - "VAD 里 SEC_IMAGE 的文件路径在磁盘镜像上不存在"
  - "磁盘文件存在，但映像节内容与磁盘文件同名节不一致（Herpaderping）"
  - "$MFT 记录 in-use 位为 0，$FILE_NAME 仍挂在原父目录下"
  - "文件 $DATA 最后写入时间晚于进程 CreateTime"
  - "Sysmon EID 11 与 EID 23 相距不足一秒，中间没有 EID 1"
  - "进程主映像位于 %TEMP%，而该目录在采集时已为空"
load_when: "内存里进程有完整映像但磁盘上找不到源文件、或磁盘文件与内存节内容不一致，需要据 $MFT/$UsnJrnl 反推删除与覆盖时序时加载"
---

# CTF Forensics - Process Ghosting 与 Herpaderping 的删除文件证据

> **适用版本**：Windows 10 1607（引入 `FILE_DISPOSITION_POSIX_SEMANTICS`）– Windows 11 25H2；NTFS（ReFS 上 `$UsnJrnl` 语义不同，本文不覆盖）
> **最后更新**：2026-12-14
> **覆盖**：删除挂起（delete-pending）如何被利用成映像来源、删除后内存里还剩哪些引用、$MFT 与 $UsnJrnl 能还原到什么粒度、Herpaderping 的「两份内容」如何对账
> **参考**：文末 8 条，含 Elastic 原始分析、Herpaderping 仓库与 Microsoft 变更日志文档
> **边界**：`knowledge/forensics-windows-usn` 讲 `$J` 的解析与稀疏文件恢复，`knowledge/forensics-ntfs-mft` 讲 MFT 记录结构与属性解析；本文只写「删除动作本身如何被当作免扫描的装载通道」及其残留矛盾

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

Ghosting 类题目的题面通常只有一句「进程正常，但找不到对应文件」，或者给一份内存镜像让你解释某个 `%TEMP%` 路径为什么不存在。判据要围绕「文件生命周期」而不是「可执行页」展开，因为 payload 的页可能完全合法、甚至带签名。

| # | 判据 | 说明 | 首选手法 |
|---|---|---|---|
| 1 | 主映像路径在磁盘镜像上不存在 | 映像来自已删除文件，但节对象仍活着；这是 Ghosting 最直接的特征 | `windows.vadinfo` + 磁盘路径比对 |
| 2 | 同一路径在 `$J` 里有 create→delete 的完整生命周期 | 删除被记录过，说明不是「从未存在」的伪造路径 | `MFTECmd -f '$J'` |
| 3 | `$MFT` 该记录 in-use 位为 0 | 文件确实被释放；但仍可从记录体恢复文件名、父目录、大小与时间戳 | `MFTECmd -f '$MFT'` |
| 4 | 进程 `CreateTime` 晚于文件 `$DATA` 最后写入时间 | 先写盘、再删、再从节启动，顺序必然如此；反序即伪造 | 时间线对齐 |
| 5 | `windows.processghosting` 报 `DeletePending`/`FileObject=0` | 插件直接按 `_SECTION`→`_FILE_OBJECT` 状态判定 | `windows.processghosting` |
| 6 | 磁盘文件存在但节内容与之不符 | Herpaderping 的典型形态：文件被改成良性内容，节里仍是载荷 | 逐节哈希 + 大小比对 |
| 7 | 文件 `$DATA` 的 `AllocatedSize` 远小于节映射跨度 | 文件被截断重写，但节已按旧尺寸建立 | `$MFT` 属性解析 |
| 8 | Sysmon EID 11/23 成对出现且无 EID 1 | 文件被创建又被删除，随后从内存启动，创建事件可能缺失 | 事件日志 |
| 9 | `$J` 的 `USN` 出现回退或跳号 | 日志被截断/重建过，删除记录可能不完整 | `$UsnJrnl:$Max` 与 `$J` 头 |

Triage 顺序建议：先做 1（内存路径存在性）→ 3+2（磁盘侧有没有记录）→ 4（时序是否自洽）→ 6（内容是否对得上）。只做 1 会把 Herpaderping 漏掉（文件明明存在），只做 6 会把加密载荷当成良性（密文与明文当然不同）。

## 核心知识点

### delete-pending 的四个状态与两个删除类

Windows 的删除不是一个动作，而是一个状态机。`NtSetInformationFile` 有两套删除信息类：

- `FileDispositionInformation`（信息类 13）：老接口，只带一个 `DeleteFile` 布尔。语义是「最后一个句柄关闭时删除」，名字从目录里移除的时刻被推迟。
- `FileDispositionInformationEx`（信息类 64）：Win10 1607 起，带 flags：
  - `FILE_DISPOSITION_FLAG_DELETE`（0x1）——真正请求删除；
  - `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS`（0x2）——立即从命名空间移除，即便还有其他句柄打开；
  - `FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK`（0x4）——有映像节引用时仍强行删除（不设则可能返回 `STATUS_CANNOT_DELETE`）；
  - `FILE_DISPOSITION_FLAG_ON_CLOSE`（0x8）——关闭时删；
  - `FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`（0x10）——忽略只读属性。

Ghosting 的整个技巧就建立在状态机的空档上：先 `FILE_CREATE` 建一个空文件 → 立刻置 delete-pending（此时文件还没有任何字节）→ 用仍然打开的句柄 `NtWriteFile` 写入载荷 → `NtCreateSection(SEC_IMAGE)` 从这个句柄建映像节 → 关闭句柄。关闭的瞬间名字从目录消失、`$MFT` 记录释放，但**节对象持有对 `_FILE_OBJECT` 的引用**，页仍然可读，于是 `NtCreateProcessEx` 能照常启动。

关键点：`POSIX_SEMANTICS` 让名字立刻消失（扫描器连路径都看不到），而不设它则要等最后一个句柄关闭。两种写法留下的 `$J` 时序不同，前者 `FILE_DELETE` 与 `CLOSE` 的顺序会反过来，后者 `FILE_DELETE` 落在最后。

### 为什么内存里还有：节对象拉住的引用

`_FILE_OBJECT` 的生命周期由引用计数决定，不是由目录项决定。链路上有三重引用：

1. **句柄引用**：`NtCreateFile` 返回的句柄，`CloseHandle` 后释放。
2. **节引用**：`NtCreateSection` 成功后，`_SECTION` → `_CONTROL_AREA.FilePointer` 指向该 `_FILE_OBJECT`，引用一直保持到节被删除、且所有映射该节的 VAD 都消失。
3. **页引用**：映像页被 fault 进来后挂在 `_SEGMENT` 的原型 PTE 上，即便文件对象引用清零，已驻留的页在节销毁前仍可读。

这解释了取证时看到的三件怪事：`vadinfo` 里 `File` 字段有值、但路径已经打不开；`handles` 里没有文件句柄、却有 Section 句柄；`dumpfiles` 能导出内容、但 `dumpfiles` 的「文件大小」来自 `_FILE_OBJECT` 的 `AllocationSize`，与实际可读页数可能对不上。

`windows.processghosting` 的判据正是 `_SECTION`/`_FILE_OBJECT` 上的两个标志：`DeletePending`（删除挂起）与 `FilePointer == 0`（文件对象已被回收但节还在）。任一命中即说明映像是「孤儿节」。

### Herpaderping 的两个内容版本

Herpaderping（2020，jxy-s）把「时间差」用在文件内容上：

1. 建文件，写入载荷（此时磁盘上是载荷）。
2. `NtCreateSection(SEC_IMAGE)` 建映像节，触发内存管理器解析 PE 并把页读进缓存。
3. **在创建进程之前**，用另一个句柄把文件内容覆盖成良性数据（或截断成 0 字节）。
4. 关闭句柄，`NtCreateProcessEx` 传节句柄启动。

结果是同一个文件有两个「版本」：磁盘上是良性内容（AV 扫描、哈希、签名都通过），节里是载荷（进程实际执行）。判据因此是**内容对账**而不是存在性：

- 磁盘文件的 PE 头与节表要和内存节一致，但 `.text`/`.data` 大面积不同；
- `$MFT` 的 `$DATA` 属性 `RealSize` 可能已被截断，而节的映射跨度仍是旧尺寸（`SizeOfImage` 大于文件长度）；
- `$J` 里在 `FILE_CREATE` 之后应出现 `DATA_OVERWRITE`/`DATA_TRUNCATION` 记录，其时间戳早于进程 `CreateTime`；
- 文件的 `$STANDARD_INFORMATION.LastWriteTime` 会晚于「正常安装」的时间，但与进程启动时间只差毫秒级。

注意 Herpaderping 的覆盖发生在节创建之后，所以**页缓存里可能已经缓存了载荷页**。如果覆盖发生在页尚未全部 fault 的区段，那些区段会被重新从文件读，进程就可能崩——这也是为什么实际利用常配合「让节先完全读入」的触发动作。

### $MFT 与 $J 的记录粒度

两份证据的粒度完全不同，必须分开描述：

- **`$MFT`**：以记录为单位，一条记录 1KB，头 0x00–0x2F 含 `flags`（0x1 in-use、0x2 directory）、`UsedSize`、`BaseRecord`；`$STANDARD_INFORMATION`（0x10）与 `$FILE_NAME`（0x30）各带四组时间戳。文件被删除后 `flags` 的 in-use 位清零，但属性体通常**不被清零**，文件名、父目录引用、`$DATA` 的 `AllocatedSize`/`RealSize` 都还在——直到记录被复用。
- **`$UsnJrnl:$J`**：以变更记录为单位，每条含 `USN`（单调递增）、`Timestamp`（UTC）、`Reason` 位掩码、`FileName`、`FileReferenceNumber`、`ParentFileReferenceNumber`、`SourceInfo`。常用位：`DATA_OVERWRITE 0x1`、`DATA_EXTEND 0x2`、`DATA_TRUNCATION 0x4`、`FILE_CREATE 0x100`、`FILE_DELETE 0x200`、`RENAME_NEW_NAME 0x2000`、`CLOSE 0x80000000`。

Ghosting 的典型序列是 `FILE_CREATE` →（若干 `DATA_EXTEND`）→ `FILE_DELETE`，随后**没有**同名 `FILE_CREATE`。若序列里出现 `FILE_DELETE` 之后又有 `DATA_EXTEND`，那说明删除挂起期间仍在写（Ghosting 正是如此）；若 `$J` 里连 `FILE_CREATE` 都没有，要么日志已回绕，要么文件来自事务路径（转 `knowledge/forensics-ntfs-mft` 的 `$LogFile` 章节）。

`$J` 是稀疏文件，逻辑大小可达数十 GB 而实际占用很小，头部有 `$UsnJrnl` 的 `Max` 与 `JournalID`；比较 `Max` 与最大 USN 可判断是否被 `fsutil usn deletejournal` 重置过。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| `FILE_DISPOSITION_POSIX_SEMANTICS`（Win10 1607） | 名字可在句柄未关时立即消失 | 仍是 Ghosting 的首选写法 |
| `FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK`（1809 前后） | 有节引用时能否删除的分水岭 | 未设置时删除可能失败，留下「半删除」状态 |
| Ghosting 原语（2021，Elastic） | 删除挂起 + 节 + `NtCreateProcessEx` | 内核未封堵；检测靠 ETW-TI 与孤儿节扫描 |
| Herpaderping（2020，jxy-s） | 磁盘良性 / 内存载荷 | 未封堵；检测靠内容对账 |
| Volatility 3 `windows.processghosting`（2.8.0） | 直接列 `DeletePending`/`FileObject=0` | 2.28.x 仍提供；对 Herpaderping 不敏感 |
| Sysmon EID 11/23（文件创建/删除） | 行为时刻证据 | 需未致盲的 ETW；删除常在毫秒内完成，易被日志采样漏掉 |
| Windows 11 24H2/25H2 的 Defender 云延迟判定 | 对「先删后跑」有行为模型 | 不构成内核封堵，离线下完全失效 |

一句话：**原语没过时，只是「删得干净」不再等于「看不见」**——节对象会替攻击者保留证据，这是它无法回避的代价。

## 攻击链与解题流程

### Step 1 在内存里找「无源之映像」

**目的**：从进程主映像出发，判定它的文件背衬是否还活着。先看 `_SECTION` 是否存在、`_FILE_OBJECT` 是否为空、`DeletePending` 是否置位，再看路径本身。

**命令**：

```bash
python3 vol.py -f mem.raw windows.processghosting
python3 vol.py -f mem.raw windows.vadinfo --pid 2140 | head -40
python3 vol.py -f mem.raw windows.dumpfiles --pid 2140 --dump-dir out/files
```

**失败分支**：插件报 `Unable to find _SECTION` → 该版本符号里 `_EPROCESS.SectionObject` 布局不同，改用 `handles --pid` 找 Section 对象再手工解 `_CONTROL_AREA`；`dumpfiles` 导出 0 字节 → 文件对象已被回收，转 `windows.memmap` 按 VAD 导页。

### Step 2 在磁盘上还原删除记录

**目的**：确认「这个路径曾经存在过」，并取出删除前后的时间戳。`$MFT` 给记录级证据，`$J` 给变更序列。

**命令**：

```bash
# $MFT：找目标文件名的记录（含已删除）
dotnet MFTECmd.dll -f '/mnt/disk/$MFT' --csv out/mft --body out/mft_body

# $J：按文件名过滤，输出变更序列
dotnet MFTECmd.dll -f '/mnt/disk/$Extend/$UsnJrnl:$J' --csv out/usn

# 只想现场快速看一眼日志状态
fsutil usn queryjournal C:
```

**失败分支**：`$J` 解析报 `Invalid signature` → 文件被截断或 `$Max` 被重置，先按 `$UsnJrnl` 的 `$Max` 流取原始范围再解析；`$MFT` 里记录已被复用 → 退到 `$LogFile` 的 redo/undo 记录，或从 `$MFTMirr` 与卷影副本里找旧版本。

### Step 3 把三方时间线对齐

**目的**：Ghosting 的时序是刚性的：写入 → 删除挂起 → 建节 → 关句柄 → 进程启动。任何一步倒置都说明证据被改过。

**命令**：

```bash
# 1) 从内存取进程创建时间（UTC）
python3 vol.py -f mem.raw -r json windows.pslist > out/pslist.json
python3 - <<'PY'
import json
for t in json.load(open("out/pslist.json")):
    for r in t.get("rows", []):
        d = dict(zip([c.lower() for c in t["columns"]], r))
        if int(d.get("pid", 0)) in (2140,):
            print(d.get("pid"), d.get("imagefilename"), d.get("createtime"))
PY

# 2) 从 $J 取该名字的全部记录，按 USN 升序
python3 scripts/usn_lifecycle.py out/usn/*.csv ghost.exe
```

**失败分支**：`createtime` 显示 `N/A` → 进程已退出，用 `psscan` 的池对象时间；`$J` 记录的时间戳精度只到秒（部分实现到 100ns 但常被取整），无法与毫秒级节创建对齐时，用 `$LogFile` 的 LSN 顺序替代。

### Step 4 内容对账：文件 vs 节

**目的**：区分「文件被删」与「文件被换」。前者磁盘上没有文件，后者磁盘上有但内容不同；两者的处置与结论完全不同。

**命令**：

```bash
python3 - <<'PY'
import hashlib, pefile
disk = pefile.PE("/mnt/disk/tmp/ghost.exe", fast_load=True)
mem  = pefile.PE("out/files/ghost.exe.img", fast_load=True)
print("disk SizeOfImage", hex(disk.OPTIONAL_HEADER.SizeOfImage))
print("mem  SizeOfImage", hex(mem.OPTIONAL_HEADER.SizeOfImage))
for a, b in zip(disk.sections, mem.sections):
    ha = hashlib.sha256(a.get_data()).hexdigest()[:16]
    hb = hashlib.sha256(b.get_data()).hexdigest()[:16]
    print(a.Name.rstrip(b"\x00").decode(errors="replace"), ha, hb, "SAME" if ha == hb else "DIFF")
PY
```

**失败分支**：`pefile` 解析失败（PE 头被抹）→ 只比 `SizeOfImage` 与节表原始字节；节数据读不全 → `dumpfiles` 按 `AllocationSize` 截断，改用 `memmap` 导整段后按节表切。

### Step 5 定性与标注缺口

**目的**：把结论写成「哪条证据在、哪条缺、缺的原因是什么」。CTF 评分常看这一步：只说「文件被删了」拿不到分，要说清「删除发生在节创建之后、进程启动之前，因此 `$J` 的 `FILE_DELETE` 与 `CLOSE` 顺序倒置」。

**命令**：

```bash
# 把三方时间线合成 CSV，便于人工核读
python3 scripts/timeline_merge.py --mft out/mft/*.csv --usn out/usn/*.csv \
  --pslist out/pslist.json --out out/timeline.csv
column -s, -t out/timeline.csv | sort -k2 | head -30
```

**失败分支**：时钟不同源（磁盘写入时间来自被挂载的镜像，事件日志来自宿主）→ 先做时钟偏移校正再合并，方法见 `knowledge/forensics-clock-skew-timeline-forgery`；事件日志缺失时，报告里必须显式写「行为证据不可得，结论仅由文件系统结构支撑」。

## 常见变体与绕过

1. **经典 Ghosting**：空文件 → delete-pending → 写载荷 → 建节 → 关句柄。`$J` 序列为 create→extend→delete，删除出现在最后。
2. **POSIX 删除变体**：置 `POSIX_SEMANTICS` 后名字立刻消失，`$J` 的 `FILE_DELETE` 早于 `CLOSE`，扫描器在整个写入期间都看不到路径。
3. **Herpaderping**：节建好后覆盖文件，磁盘良性、内存载荷，文件甚至还能通过签名校验。
4. **Herpaderping 的截断写法**：覆盖时把文件截断为 0 字节，`$MFT` 的 `RealSize` 归零而节仍按旧尺寸映射，长度矛盾极强。
5. **Ghosting + 合法签名外壳**：用一个带签名的合法 exe 做外壳，节里替换为载荷，签名校验发生在磁盘文件上因而通过。
6. **事务删除（TxF）**：在事务里建文件、建节、回滚，磁盘上连删除记录都不留，属于 Doppelgänging 家族，判据转向 `$Extend\$Txf` 与 `$LogFile`。
7. **重命名绕过**：建文件后 `FILE_RENAME_INFORMATION` 改成系统文件名再删，`$J` 里能看到 `RENAME_NEW_NAME` 与两次不同 FileName 的记录。
8. **硬链接掩护**：为同一 `$MFT` 记录建多个名字，删除其中一个名字但另一名字仍 in-use，于是「文件不存在」的结论只在特定路径下成立。
9. **删除后立刻重建同名文件**：攻击者用良性文件占位，`$MFT` 记录被复用时旧记录体被覆盖，证据窗口极短；判据是 `$J` 的 USN 连续性与记录号复用。
10. **内存侧的反制**：启动后立刻 `NtUnmapViewOfSection` 掉主映像，让 `vadinfo` 也看不到节，只留线程栈上的返回地址——此时只能靠线程起始地址与页表残留判定。

## 工具与脚本模板

| 工具/命令 | 用途 | 局限 |
|---|---|---|
| `windows.processghosting` | 列 `DeletePending`/`FileObject=0` 的映像 | 只对孤儿节有效 |
| `windows.vadinfo` | 主映像节的文件背衬与保护位 | 路径可能已被打不开 |
| `windows.dumpfiles` | 按文件对象导出内容 | 依赖 `AllocationSize`，可能截断 |
| `windows.memmap` | 按 VAD 导整段内存 | 不带节边界 |
| `windows.handles` | 找残留 Section/File 句柄 | 句柄常已关闭 |
| `windows.mftscan` | 在内存里扫 `$MFT` 记录 | 只覆盖已缓存部分 |
| `MFTECmd` | 解析 `$MFT`/`$J`/`$LogFile` 为 CSV | .NET 运行时依赖 |
| `analyzeMFT.py` | 轻量 MFT 解析 | 对 `$J` 无支持 |
| `UsnJrnl2Csv` | `$J` 专用解析 | 大文件耗内存 |
| `fsutil usn queryjournal` | 现场看日志状态与 `$Max` | 只读当前卷 |
| `fls` / `istat`（sleuthkit） | 独立验证 MFT 记录与簇链 | 需原始镜像 |
| `plaso` / `log2timeline` | 多源时间线合并 | 需写 plaso 存储 |
| `Velociraptor` | 在线采集 MFT/USN 工件 | 需 agent 部署 |
| `Sysmon` EID 11/23/25 | 行为时刻证据 | 可被致盲或采样丢失 |

下面的脚本只读 `$J` 导出的 CSV，重建某个文件名的生命周期，并标出「删除发生在写入之后多少毫秒」——这是 Ghosting 与普通删除最直接的分界。

```python
#!/usr/bin/env python3
"""usn_lifecycle.py — 只读解析 $J 导出 CSV，重建单个文件名的生命周期。

准备：
  dotnet MFTECmd.dll -f '/mnt/disk/$Extend/$UsnJrnl:$J' --csv out/usn

用法：
  python3 usn_lifecycle.py out/usn/*.csv ghost.exe

脚本只读取 CSV 并打印，不写任何文件。列名按 MFTECmd 的常见输出做了容错。
"""
import csv
import glob
import sys
from datetime import datetime

# Reason 位掩码（USN_RECORD 定义）
REASON = {
    0x00000001: "DATA_OVERWRITE",
    0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION",
    0x00000100: "FILE_CREATE",
    0x00000200: "FILE_DELETE",
    0x00001000: "RENAME_OLD_NAME",
    0x00002000: "RENAME_NEW_NAME",
    0x80000000: "CLOSE",
}


def pick(row, *names):
    """按候选列名取值，兼容不同版本的 CSV 表头。"""
    for n in names:
        for k in row:
            if k and k.strip().lower() == n.lower():
                return row[k]
    return ""


def parse_ts(text):
    """尝试几种常见时间格式，失败返回 None。"""
    text = (text or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    pattern, target = sys.argv[1], sys.argv[2].lower()

    events = []
    for path in glob.glob(pattern):
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            for row in csv.DictReader(fh):
                name = pick(row, "Name", "FileName").strip().lower()
                if name != target:
                    continue
                ts = parse_ts(pick(row, "Timestamp", "UpdateTimestamp", "Time"))
                if ts is None:
                    continue
                try:
                    reason = int(pick(row, "Reason", "UpdateReasons") or "0", 0)
                except ValueError:
                    reason = 0
                events.append((ts, int(pick(row, "USN", "UpdateSequenceNumber") or "0"), reason,
                               pick(row, "UpdateSource", "SourceInfo")))

    if not events:
        print(f"[*] 未找到 {target} 的记录：可能日志已回绕，或文件从未落盘")
        return 0

    events.sort()
    print(f"{'时间(UTC)':<26} {'USN':>12}  {'原因':<28} 源")
    for ts, usn, reason, src in events:
        flags = ",".join(v for k, v in REASON.items() if reason & k) or hex(reason)
        print(f"{ts.isoformat():<26} {usn:>12}  {flags:<28} {src}")

    creates = [e for e in events if e[2] & 0x100]
    deletes = [e for e in events if e[2] & 0x200]
    if creates and deletes:
        delta = (deletes[0][0] - creates[0][0]).total_seconds()
        print(f"\n[+] 首次创建到首次删除：{delta:.3f}s")
        if delta < 1.0:
            print("[!] 亚秒级删除：高度符合 Ghosting/Herpaderping 的装载-删除窗口")
        if deletes[0][0] < events[-1][0]:
            print("[!] 删除之后仍有写入：delete-pending 期间仍在写文件")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把「磁盘没有文件」直接当成 Ghosting | 也可能是路径伪造或从未落盘 | 必须有 `$J` 的 create 记录；没有则查事务路径 |
| 认为 `$MFT` 记录释放等于证据消失 | 记录体通常保留到复用 | 直接读记录属性体，比对 `$FILE_NAME` 与父目录引用 |
| 用文件哈希说明「内容没被改」 | Herpaderping 的磁盘文件本来就是良性的 | 必须与内存节逐节比对 |
| 忽略 `$J` 回绕 | 序列缺少 `FILE_CREATE`，误判为伪造 | 比较 `$Max` 与最大 USN，检查 `JournalID` |
| 把 `CLOSE` 当成删除时刻 | `CLOSE` 只是句柄关闭 | 看 `FILE_DELETE` 位与 USN 顺序 |
| 时间戳直接混用本地时区 | 差 8 小时导致时序颠倒 | 全部转 UTC，`$J` 与事件日志分别标注来源时区 |
| 只查一个路径 | 硬链接/改名后另一名字仍 in-use | 用 `$MFT` 记录号反查所有 `$FILE_NAME` 属性 |
| 把 `dumpfiles` 导出的 0 字节当「文件为空」 | 文件对象已回收，读不到尺寸 | 改用 `memmap` 按 VAD 取页 |

## 进阶方向

1. 从 `$LogFile` 的 redo/undo 记录里恢复「节创建之后、删除之前」的 `$MFT` 旧值，补 `$J` 回绕造成的缺口。
2. 用原型 PTE 判断哪些映像页在删除前已驻留、哪些是删除后才 fault 的，从而确定覆盖写是否影响执行内容（未验证在 24H2 上的稳定性）。
3. 把 ETW-TI 的 `NtCreateSection`/`NtCreateProcessEx` 事件与 `$J` 对齐，得到亚毫秒级的装载时刻。
4. 研究 ReFS 上 `$UsnJrnl` 语义差异对同一套判据的破坏程度（未验证）。
5. 对 `%TEMP%` 之外的装载目录（如 `C:\ProgramData`、用户 `Downloads`）建立「路径寿命」基线，量化异常。

## 参考来源

- [Process Ghosting: a new executable image tampering attack — Elastic Security Labs](https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack) （访问于 2026-12-14）
- [herpaderping — jxy-s（原始实现与说明）](https://github.com/jxy-s/herpaderping) （访问于 2026-12-14）
- [Change journals — Microsoft Learn（USN 记录与 `$UsnJrnl` 语义）](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals) （访问于 2026-12-14）
- [Volatility 3 `windows.processghosting` 模块文档](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.processghosting.html) （访问于 2026-12-14）
- [Volatility 3 v2.8.0 Release（processghosting 首次引入）](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.8.0) （访问于 2026-12-14）
- [MFTECmd — Eric Zimmerman（`$MFT`/`$J` 解析）](https://github.com/EricZimmerman/MFTECmd) （访问于 2026-12-14）
- [UsnJrnl2Csv — jschicht（`$J` 专用导出）](https://github.com/jschicht/UsnJrnl2Csv) （访问于 2026-12-14）
- [Sysmon — Microsoft Sysinternals（EID 11/23/25 字段）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
