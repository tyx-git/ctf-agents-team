---
title: "CTF Forensics - Windows Amcache.hve 程序执行与文件溯源"
categories: ["forensics"]
topics:
  - "Amcache.hve 位置、regf 结构与 Win7/8/10/11 键路径演变"
  - "Root\\File 时代的 FileID 与 $MFT 记录号换算"
  - "InventoryApplicationFile 的 SHA1、路径、大小与版本字段"
  - "键 LastWriteTime、InstallDate、LinkDate 的时间语义分层"
  - "与 Shimcache/Prefetch 的证据强度排序及已删除程序残留"
signals:
  - "存在 C:\\Windows\\AppCompat\\Programs\\Amcache.hve（常见 10MB–100MB）"
  - "hive 中出现 Root\\InventoryApplicationFile 键（Win10 1607+）"
  - "键名为 40 位十六进制 SHA1 字符串"
  - "存在 Root\\File\\Volume{GUID}\\<16 位 FileID> 结构（Win8/8.1）"
  - "存在 C:\\Windows\\AppCompat\\Programs\\RecentFileCache.bcf（Win7 替代）"
  - "AmcacheParser 输出中 LowerCaseLongPath 指向已不存在的路径"
  - "同一 SHA1 在多条不同路径下重复出现"
  - "hive 同目录存在 .LOG1/.LOG2 事务日志未回放"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - Windows Amcache.hve 程序执行与文件溯源

> **适用版本**：Win7（RecentFileCache.bcf）、Win8/8.1（Root\\File\\Volume{GUID}）、Win10 1507–1607（过渡）、Win10 1703+ 与 Win11（Root\\InventoryApplicationFile）
> **最后更新**：2026-12-13
> **覆盖**：Amcache 的 regf 结构与键路径演变、FileID→$MFT 记录换算、SHA1/路径/大小字段、时间语义分层、与 Shimcache/Prefetch 的强度排序、删除残留与交叉定位
> **参考**：AmcacheParser、regipy、python-registry、YARP、Windows Internals、Yogesh Khatri 的 Amcache 研究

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

- **看到 `C:\\Windows\\AppCompat\\Programs\\Amcache.hve`**：说明该系统是 Win8 及以上，Amcache 存在；Win7 只有同目录的 `RecentFileCache.bcf`。
- **看到 hive 里出现 `Root\\InventoryApplicationFile`**：说明是 Win10 1607 之后的布局，键名直接就是 SHA1，一条键对应一个二进制文件。
- **看到 `Root\\File\\Volume{GUID}\\<16hex>`**：说明是 Win8/8.1 布局，`<16hex>` 是 NTFS 文件引用（记录号 + 序列号）的十六进制，可直接反查 `$MFT`。
- **看到 `Root\\Programs` 下有 `Name/Version/Publisher` 值**：说明是老布局里的"已安装程序清单"，粒度是程序而不是文件，别拿它当执行证据。
- **看到键名是 40 位十六进制且全小写**：Win10 的 SHA1 键；若大小写混用，说明被工具重写或导出时被规范化过。
- **看到 `LowerCaseLongPath` 指向 `\\Users\\Public\\` 或 `%TEMP%`**：说明有程序从可写目录运行，取证优先级应拉满。
- **看到同一 SHA1 出现在多条路径**：说明同一二进制被复制/改名到多处，这是"载荷扩散"的直接证据，可按路径排序还原投放顺序。
- **看到 hive 同目录有 `Amcache.hve.LOG1/.LOG2`**：说明有未落盘的事务，直接解析 hive 会缺最后若干条，需要先回放日志（YARP 或 `regipy` 的 recover 模式）。
- **看到 `RecentFileCache.bcf` 且没有 Amcache.hve**：确认是 Win7；bcf 只有路径没有哈希与时间，证据强度远低于 Amcache。
- **看到 `Root\\InventoryApplicationShortcut`**：说明有 LNK 到程序的映射，可与 `Recent\\*.lnk`、JumpList 对齐，回答"用户点开了哪个程序"。

判读到这一步后按表选择动作：

| 观察 | 下一步动作 |
| --- | --- |
| 是 Win10 新布局 | 直接遍历 `Root\\InventoryApplicationFile`，用 SHA1 键去重 |
| 是 Win8 老布局 | 先取 FileId，再按"低 48 位记录号"去 `$MFT` 定位 |
| 只有 bcf | 用 `strings -el` 或解析器提路径，再靠 `$MFT`/`$UsnJrnl` 补时间 |
| 要判断"是否执行过" | 转 Prefetch/SRUM；Amcache 只能证"存在" |
| 要判断"何时出现" | 读键 LastWriteTime，并标注是"登记时刻"不是"执行时刻" |
| 文件已被删除 | 用路径 + FileSize 在 `$MFT` 找 flags=0 的记录，或用 FileId 直接命中 |
| hive 巨大解析慢 | 用 AmcacheParser 批量导出 CSV，再用 pandas 过滤，不要 regedit 打开 |

按序补测清单（命中即止）：

1. `ls -l Amcache.hve*` 确认是否存在 `.LOG1/.LOG2`，决定是否要先回放。
2. `python3 -c "print(open('Amcache.hve','rb').read(4))"` 确认 `regf` 魔数（应为 `b'regf'`）。
3. 用 AmcacheParser 或 regipy 列出 `Root` 下的子键，确定是 `File` 还是 `InventoryApplicationFile`。
4. 导出全部条目的 SHA1/路径/大小/时间到 CSV。
5. 用 FileId 或路径去 `$MFT`、`$UsnJrnl` 交叉，确认文件是否仍在、何时删除。
6. 若题目问"执行"，再取 Prefetch、SRUM、BAM 三条证据补齐。

## 核心知识点

### 位置、regf 结构与版本分层

- 主文件 `C:\\Windows\\AppCompat\\Programs\\Amcache.hve`，是标准注册表 hive（前 4 字节 `regf`），不能直接 `regedit` 加载（被系统占用），必须复制出来离线解析。
- 同目录还有 `RecentFileCache.bcf`（Win7 专用，二进制路径列表，偏移 0 的 4 字节小端为 `0x0000FACE`，其后为长度前缀的 UTF-16 路径），以及 `Amcache.hve.LOG1/.LOG2` 事务日志。
- Win8 起 Amcache 由 AppCompat/Program Inventory 引擎写入，**它是"程序清单"而不是"执行记录"**，没有直接的执行时间字段。
- Win8/8.1 布局：`Root\\File\\Volume{GUID}\\<FileID>`，另有 `Root\\Programs\\<...>`、`Root\\DeviceContainers`、`Root\\DriverPackages` 等。
- Win10 1507–1607 仍以 `Root\\File` 为主，同时开始出现 `Root\\InventoryApplicationFile`。
- Win10 1703+ 与 Win11：主布局切到 `Root\\InventoryApplicationFile\\<SHA1>`，配套 `Root\\InventoryApplication`、`Root\\InventoryApplicationShortcut`、`Root\\InventoryDriverBinary`、`Root\\InventoryDeviceContainer`。
- 键的数量级：`InventoryApplicationFile` 常几千到几万条；用 `regipy` 全量遍历约数十秒，用 regedit 会卡死。
- hive 的"文件时间"（`$MFT` 里的 SI/FN）只反映最后一次写入，不能当"系统首次运行时间"。
- 每个键的 LastWriteTime 是 AppCompat 写入/更新时间，粒度为 100ns 但实际精度受注册表事务影响，通常到秒级可信。

### Root\\File 时代：FileID 与 $MFT 记录号换算

- Win8/8.1 的键名是 16 位十六进制字符串，本质是 NTFS 的 8 字节文件引用：**低 48 位 = MFT 记录号，高 16 位 = 序列号（sequence number）**。
- 换算后可直接 `istat -f ntfs -o <off> image.dd <record>` 命中记录；序列号必须与记录头 0x10 的 sequence number 一致，否则说明记录已被复用（同号不同文件）。
- `Volume{GUID}` 是卷的全局唯一标识，与盘符无关；用 `mountvol` 或 `Get-Volume` 可把 GUID 映射回卷，也可靠卷序列号与 `$Boot` 0x48 比对。
- 老布局的值名是十六进制编号（`0000`–`0012`、`10000`），含义需按表翻译；不同来源对少数编号解释有出入，以 AmcacheParser 的输出列名为准。
- 值名 `10000`（十进制写作 65536）是 SHA1，最常见也最有用；缺 SHA1 的条目意味着哈希未计算成功（常见于大文件或权限不足）。
- 路径值给的是完整路径，可能带 `\\??\\` 前缀或 8.3 短名，匹配前要归一化（去前缀、统一小写）。
- 该布局下没有"程序名/发布者"的结构化字段，需要从 PE 版本资源里补，所以取证价值集中在 FileID、路径、大小、SHA1 四件套。
- 键的 LastWriteTime 与值里的"文件修改时间"（若有）语义不同：前者是登记时间，后者来自 PE/文件系统。

| 值名 | 含义 | 备注 |
| --- | --- | --- |
| `0000` | Product Name | 来自 PE 版本资源 |
| `0001` | Company Name | 发布者 |
| `0002` | File Version | 版本号字符串 |
| `0003` | Language | 语言 ID |
| `0006` | File Size | 字节数，可与 `$MFT` 比对 |
| `000f` | Full Path | 完整路径，需归一化 |
| `0011` | File Modified Time | FILETIME，文件系统修改时间 |
| `10000` | SHA1 | 40 位十六进制，溯源核心 |

```python
# Amcache FileID → $MFT 记录号/序列号；再拼 istat 命令
def split_fileid(fileid_hex):
    v = int(fileid_hex, 16)
    return v & 0xFFFFFFFFFFFF, (v >> 48) & 0xFFFF
rec, seq = split_fileid('0003000000001a2f')
print(f'istat -f ntfs -o 2048 image.dd {rec}   # 期望 sequence={seq}')
```

### Root\\InventoryApplicationFile：SHA1 为主键

- 键名就是 40 位小写十六进制 SHA1，比较时统一 `lower()`；同一文件改路径/改名后 SHA1 不变，所以**按 SHA1 聚合比按路径聚合稳**。
- 常见值：`LowerCaseLongPath`（全小写完整路径）、`Name`（文件名）、`FileSize`、`Version`、`BinFileVersion`、`ProductName`、`ProductVersion`、`Publisher`、`LinkDate`、`ProgramId`、`FileId`。
- `FileId` 值是 16 位十六进制文件引用，可与 `$MFT` 对齐；但注意它是"登记时的引用"，记录被复用后会指向别的文件，必须校验序列号。
- `ProgramId` 指向 `Root\\InventoryApplication\\<ProgramId>`，那里有程序级的 `Name`/`Version`/`Publisher`/`RootDirPath` 与 `InstallDate`。
- `Root\\InventoryApplicationShortcut` 的键名是 LNK 文件名，值指向 ProgramId，用于回答"哪个快捷方式启动了这个程序"。
- `Root\\InventoryDriverBinary` 记 `.sys` 驱动的 SHA1 与路径，是查内核级持久化的好地方（少见但极有价值）。
- Win10 的值里 `LinkDate` 来自 PE 头 `TimeDateStamp`，是**编译/链接时间**，攻击者可任意改写，绝不能当"文件创建时间"。
- 条目在文件被删除后不会立即消失，通常保留到下一次 AppCompat 扫描或 hive 被清理，这就是"已删除程序残留"的来源。
- 新版 Windows 可能对 `LowerCaseLongPath` 之外的字段做裁剪（部分构建只保留必要值），脚本要对缺字段做容错。

```python
# 遍历 InventoryApplicationFile（regipy）；deps: pip install regipy
from regipy.registry import RegistryHive
h = RegistryHive('Amcache.hve')
key = h.get_key(r'\Root\InventoryApplicationFile')
for sub in key.iter_subkeys():
    try:
        vals = {v.name: v.value for v in sub.iter_values()}
    except Exception:
        continue
    print(sub.name.lower(), vals.get('LowerCaseLongPath'), vals.get('FileSize'))
```

### 时间语义分层：LastWriteTime / InstallDate / LinkDate

- 第一层：hive 文件的 `$MFT` 四时间 → 只说明 Amcache 最后一次被写入，常与系统更新/安装同步。
- 第二层：单键 LastWriteTime → 该条目被创建或更新（重扫）的时刻，**可以回答"这个程序何时第一次被登记"的上界，但不是执行时刻**。
- 第三层：`InstallDate`（若存在，多为 `YYYYMMDD` 字符串）→ 来自安装程序/卸载信息，粒度到天，且可被伪造或为空。
- 第四层：`LinkDate` → PE 头的编译时间，与文件系统无关，样本常被改成合法厂商时间。
- 第五层：值里的 "File Modified Time"（老布局 `0011`）→ 文件系统 mtime，可被 `SetFileTime` 改，需要 `$MFT` 佐证。
- 部分构建在 `InventoryApplication` 下会出现 `FirstRun`/`LastRun` 之类的值，**即便存在也只能当弱证据**，因为写入时机由 AppCompat 决定，且不同版本行为不一致。
- 判定"首次出现"的稳妥做法：取"键 LastWriteTime"与"`$MFT` 创建时间"的较小者作为上界，再用 Prefetch/SRUM 收紧。
- 反向验证：若键 LastWriteTime 早于系统安装时间（`$MFT` 记录 5 的创建时间），说明时间被改或 hive 是从别处拷来的。

| 时间字段 | 来源 | 语义 | 可信度 |
| --- | --- | --- | --- |
| hive $MFT 四时间 | 文件系统 | Amcache 最后写入 | 高 |
| 键 LastWriteTime | 注册表 | 条目登记/更新 | 高（非执行） |
| InstallDate | 安装器 | 安装日期（天） | 中 |
| LinkDate | PE 头 | 编译时间（可伪造） | 低 |
| File Modified Time | 文件系统快照 | 文件 mtime | 中 |
| FirstRun/LastRun（若有） | AppCompat | 弱执行线索 | 低 |

### 与 Shimcache、Prefetch 的证据强度排序

- **Prefetch**：有执行时间与次数，强度最高；但受"最多 128/1024 个"与清理影响。
- **SRUM**：有应用运行区间与网络用量，强度次高，且保留期较长（默认 30–60 天）。
- **Amcache**：有 SHA1、路径、大小、版本，强度中等——能证"文件曾存在于该路径并被 AppCompat 登记"。
- **Shimcache（AppCompatCache）**：Win8+ 只有路径与 LastModified，**没有执行标志**，强度最低；Win7 才有 `ExecutionFlag`。
- **BAM/DAM**：`SYSTEM\\...\\Services\\bam\\State\\UserSettings\\<SID>` 下有后台活动时间，强度中等。
- **UserAssist**：GUI 程序的启动计数（ROT13 编码键名），强度中等，只覆盖资源管理器启动路径。
- 组合原则：**Amcache 给"是什么"，Prefetch/SRUM 给"何时运行"，$MFT/$UsnJrnl 给"是否还在"**，三者不能互相替代。
- 常见错误是把 Shimcache 的"存在"说成"执行"，这在 Win8+ 上是明确的分析错误，写报告时要避免。
- 强度排序在题目里的用法：先找 Prefetch，找不到再看 SRUM，都没有才用 Amcache + Shimcache 给"可能执行"的弱结论。

### 已删除程序残留与 $MFT 交叉定位

- Amcache 条目不会随文件删除而删除，这是"程序曾在此路径"的直接证据。
- 定位法一（路径）：把 `LowerCaseLongPath` 转成 NTFS 路径，在 `fls -r` 输出里 grep；命中 flags=0 的记录即"已删除"。
- 定位法二（FileId）：把 `FileId` 拆成记录号，`istat` 直接命中；校验记录头 0x10 的序列号是否等于 `FileId` 高 16 位。
- 定位法三（大小）：`FileSize` 与 `$MFT` 的 `$DATA` real size 比对，能区分"同路径不同版本"。
- 删除时间取证：`$UsnJrnl:$J` 的 `FILE_DELETE(0x200)` 给出时间窗，配合 `$MFT` 记录 flags=0 即完整链条。
- 若记录已被复用（序列号不符），Amcache 的 SHA1 仍是"文件内容"的唯一锚点，可去样本库/威胁情报反查。
- hive 本身被删时，先找 VSS 快照里的 `Amcache.hve`；再不行就用 `$UsnJrnl` 里 `Amcache.hve` 的写入事件推断存在窗口。
- 清理工具（如 CCleaner）删除 Amcache 后，目录 `AppCompat\\Programs` 的 `$I30` 索引可能仍残留 `Amcache.hve` 的名字与时间。

## 攻击链与解题流程

### Step 1：提取并确认 hive 可解析

**目的**：拿到可解析的副本，并确认是否需要回放事务日志。
**命令**：
```bash
cp /mnt/ntfs/Windows/AppCompat/Programs/Amcache.hve* .
xxd -l 4 Amcache.hve          # 期望 72 65 67 66 = "regf"
ls -l Amcache.hve.LOG1 Amcache.hve.LOG2 2>/dev/null
```
**失败分支**：`xxd` 不是 `regf` 说明文件被截断或加密（BitLocker/EFS），先解密；只有 `.LOG` 没有主文件时用 YARP 从日志重建；hive 校验和失败（regf 头 0x1FC 的 checksum 不符）时用 `regipy` 的 recovery 模式忽略校验继续解析。

### Step 2：判定布局版本

**目的**：决定走 `Root\\File` 还是 `Root\\InventoryApplicationFile` 分支。
**命令**：
```bash
python3 - <<'EOF'
from regipy.registry import RegistryHive
h = RegistryHive('Amcache.hve')
print([k.name for k in h.get_key('\\Root').iter_subkeys()])
EOF
```
**失败分支**：`Root` 下同时存在两套结构（1507–1607 过渡期），两套都要导，按 SHA1 与路径去重合并；若 `Root` 下只有 `Programs`，说明是老 Win8 布局或 hive 被裁剪，改用 `Root\\Programs` + `RecentFileCache.bcf` 组合。

### Step 3：批量导出条目

**目的**：把 hive 转成可排序的 CSV，供后续交叉与统计。
**命令**：
```bash
AmcacheParser.exe -f Amcache.hve --csv out --csvf amcache.csv
# 或 Linux：python3 -c "import regipy" 自行遍历
```
**失败分支**：AmcacheParser 报版本不支持（Win11 新构建），改用 regipy 手写遍历；条目数为 0 说明键路径变了，用 `strings -el Amcache.hve | grep -i inventory` 找新键名。

### Step 4：与 $MFT/$UsnJrnl 交叉

**目的**：确认条目对应的文件是否仍存在、何时被删除、是否被替换。
**命令**：
```bash
fls -f ntfs -o 2048 -r -p image.dd | grep -i 'payload.exe'
istat -f ntfs -o 2048 image.dd <record>
python3 parse_usn.py Usn.bin | grep -i 'payload.exe'
```
**失败分支**：路径 grep 不到且 FileId 序列号不匹配，说明记录已被复用，转用 SHA1 做内容层结论；`$UsnJrnl` 为空则用 `$LogFile` 或 VSS 里旧 hive 补删除时间。

### Step 5：给出强度分级的结论

**目的**：把"存在/登记/执行/删除"四件事分开陈述，避免把 Amcache 当执行证据。
**命令**：
```bash
# 汇总三源：Amcache(存在) + Prefetch(执行) + UsnJrnl(删除)
paste -d, amcache.csv pf.csv usn.csv | sort -t, -k3
```
**失败分支**：只有 Amcache 没有任何执行证据时，结论必须写成"该二进制曾在 <路径> 被 AppCompat 登记，最后登记时间 X；执行证据缺失"，并列出已排查的证据源（Prefetch/SRUM/BAM），不能直接写"运行过"。

## 常见变体与绕过

- **Win7 无 Amcache**：只有 `RecentFileCache.bcf`；判据是 `AppCompat\\Programs` 目录里没有 `Amcache.hve`，bcf 头部为 `CE FA 00 00`。
- **事务日志未回放**：最新条目缺失；判据是存在 `.LOG1/.LOG2` 且键数量明显少于预期。
- **SHA1 全零或缺失**：大文件/权限不足导致哈希未算；判据是键名下没有 `10000` 值或值为 40 个 0。
- **同一 SHA1 多路径**：文件被复制/改名；判据是同键下不同 `LowerCaseLongPath`，按时间排序可得投放顺序。
- **FileId 指向被复用的记录**：序列号不符；判据是 `istat` 的 sequence 与 FileId 高 16 位不等，此时路径结论全部作废。
- **8.3 短名干扰**：路径里出现 `PROGRA~1`；判据是与长路径同时存在且指向同一 FileId，归一化后再统计。
- **hive 被裁剪/被清**：只剩少量系统条目；判据是条目数远小于同版本系统的常见量级（几千），且缺少用户目录路径。
- **Win11 24H2 键改名**：出现 `InventoryApplicationFile` 之外的键；判据是 `Root` 子键列表与已知四套都不同，需 `strings` 找新名。
- **内存马/无文件执行**：Amcache 完全没有条目；判据是 Prefetch 与 SRUM 有活动而 Amcache 无 SHA1 记录，说明载荷从未落盘。
- **hive 被放进 VSS 旧版本**：当前 hive 干净但快照里有旧条目；判据是快照 hive 的键 LastWriteTime 早于当前 hive 且条目更多。

## 工具与脚本模板

- `AmcacheParser.exe -f Amcache.hve --csv out --csvf amcache.csv`：官方首选，自动识别 Win8/Win10 布局并统一列名。
- `AmcacheParser.exe -f Amcache.hve --csv out -i`：包含已删除/无效条目，找残留时必开。
- `regipy`：纯 Python 读 hive，支持 recovery 模式跳过校验，适合 Linux 环境与批量脚本。
- `python-registry`：老牌库，`RegistryHive.recover` 可在 hive 损坏时重建。
- `yarp -f Amcache.hve`：先回放 `.LOG1/.LOG2` 事务，再导出，解决"条目缺失"。
- `Registry Explorer`：GUI 浏览，能直接显示键 LastWriteTime 与值的原始类型。
- `RECmd.exe -f Amcache.hve --bn BatchExamples\\Amcache.reb`：按批处理文件批量导出指定键。
- `strings -el Amcache.hve | grep -i 'Users\\\\'`：无解析器时的兜底路径提取。
- `fls -f ntfs -o <off> -r -p image.dd | grep -i appcompat`：从镜像里确认 Amcache 与 bcf 的存在/删除状态。
- `istat -f ntfs -o <off> image.dd <record>`：按 FileId 命中记录，校验序列号与大小。
- `fsutil usn readjournal C: csv`：活体导出 USN，补 `Amcache.hve` 与目标文件的写入/删除时间。
- `vssadmin list shadows` + `mklink /d`：从卷影副本取历史 Amcache.hve。

最小可复用脚本（依赖 `regipy`，兼容两种布局）：

```python
#!/usr/bin/env python3
"""统一导出 Amcache 条目：sha1, path, size, key_lastwrite, layout。
   deps: pip install regipy"""
import sys, datetime
from regipy.registry import RegistryHive

def ts(k):
    t = getattr(k.header, 'last_modified', None)
    return t.isoformat() if isinstance(t, datetime.datetime) else str(t)

h = RegistryHive(sys.argv[1])
root = h.get_key(r'\Root')
names = {k.name.lower() for k in root.iter_subkeys()}
if 'inventoryapplicationfile' in names:
    for sub in h.get_key(r'\Root\InventoryApplicationFile').iter_subkeys():
        v = {x.name: x.value for x in sub.iter_values()}
        print(sub.name.lower(), v.get('LowerCaseLongPath'), v.get('FileSize'), ts(sub), 'win10', sep='\t')
elif 'file' in names:
    for vol in h.get_key(r'\Root\File').iter_subkeys():
        for sub in vol.iter_subkeys():
            v = {x.name: x.value for x in sub.iter_values()}
            print(str(v.get('10000', '')), v.get('000f'), v.get('0006'), ts(sub), 'win8', sep='\t')
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析出 0 条目 | 键路径按 Win10 写死，实际是 Win8 布局 | 先列 `Root` 子键再选分支 |
| 键 LastWriteTime 被当执行时间 | Amcache 是登记清单，不是执行日志 | 改用 Prefetch/SRUM 证执行 |
| FileId 命中错误文件 | 记录被复用，序列号不匹配 | 校验 `istat` 的 sequence 与 FileId 高 16 位 |
| SHA1 全 0 | 哈希未计算成功 | 用 `$MFT` 大小 + 路径做弱匹配，标注不确定 |
| 路径匹配不上 | 8.3 短名、`\\??\\` 前缀、大小写 | 归一化后比较，或直接按 FileId 走 |
| hive 打不开 | 被系统占用 / 校验失败 / 有日志未回放 | 复制出来、recovery 模式、先回放 LOG |
| 条目比预期少很多 | hive 被清理或从别处拷贝 | 查 VSS 与 `$UsnJrnl` 的写入事件 |
| LinkDate 与文件时间矛盾 | LinkDate 是 PE 编译时间 | 只作旁证，不作时间线依据 |

验证：`xxd -l 4` 必须为 `regf`，且 `Root` 子键列表能枚举，才算 hive 可解析。
验证：每条 `FileId` 换算出的记录，`istat` 的 sequence 必须等于 `FileId` 高 16 位，才算定位正确。
验证：`FileSize` 必须与 `$MFT` 中 `$DATA` 的 real size 相等，才算"同一版本"。
验证：`LowerCaseLongPath` 归一化后必须能在 `fls -r -p` 输出里找到（不论删除与否），否则路径值被改过。
验证：给出"执行"结论前，必须有 Prefetch 或 SRUM 或 Sysmon 1 中的至少一条，否则只能写"存在"。
验证：hive 的键 LastWriteTime 必须晚于系统安装时间，否则 hive 是从外部拷入或时间被伪造。

## 进阶方向

- **跨版本键名映射表**：把 Win8 的 `0000`–`10000` 与 Win10 的具名值做一一映射并用真实样本验证，可自动化兼容层。
- **Amcache 与 AppCompat 引擎行为**：研究 `pcasvc`/`aeinv` 的扫描触发条件（登录、更新、手动安装），解释"为什么某程序没被登记"。
- **FileId 复用概率建模**：在同一卷上制造大量创建/删除，统计记录号复用与序列号回绕，给出"FileId 指向错误文件"的置信度。
- **SHA1 碰撞与伪造**：研究是否能用已知明文构造 Amcache 条目以栽赃某哈希，边界在 hive 校验与事务日志。
- **hive 残留与 slack 空间**：regf 的 hbin 中未分配单元可能保留被删条目的字符串，用 `yarp`/`regslack` 类工具捞旧路径。
- **与 Shimcache 的结构对齐**：Win10 的 AppCompatCache 版本 30/34 与 Amcache 的条目如何互相补全，做一份字段对照。
- **无文件攻击的替代锚点**：Amcache 为空时，如何用 SRUM 的 AppID + ETW 的 ImageLoad 事件定位内存载荷。

## 参考来源

- Eric Zimmerman：AmcacheParser 使用说明与输出字段定义 https://ericzimmerman.github.io/ （访问于 2026-12-13）
- Yogesh Khatri：Amcache.hve 结构与值名映射研究（Win8/8.1 布局的原始逆向）https://github.com/libyal/ （访问于 2026-12-13）
- regipy 项目：纯 Python 注册表 hive 解析与 recovery 模式 https://github.com/mkorman90/regipy （访问于 2026-12-13）
- python-registry 项目：`RegistryHive.recover` 与 hive 结构文档 https://github.com/williballenthin/python-registry （访问于 2026-12-13）
- YARP 项目：注册表事务日志（.LOG1/.LOG2）回放 https://github.com/msuhanov/yarp （访问于 2026-12-13）
- Microsoft Learn：Application Compatibility / Program Inventory 相关组件说明（访问于 2026-12-13）
- Russinovich 等《Windows Internals, 7th Edition》Part 2：注册表 hive 结构与事务日志（访问于 2026-12-13）
- Sleuth Kit：`fls`/`istat`/`icat` 文档，用于 FileId 与路径交叉 https://github.com/sleuthkit/sleuthkit （访问于 2026-12-13）
