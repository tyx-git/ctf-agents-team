---
title: "CTF Forensics - UsrClass.dat 与 Shellbags 目录访问痕迹"
categories: ["forensics"]
topics:
  - "UsrClass.dat 在 HKCU/HKCR 中的映射与 hive 文件位置"
  - "BagMRU/Bags 键结构与 MRUListEx 排序"
  - "Shell Item 编码与卷序列号/目录名还原"
  - "事务日志（LOG1/LOG2）回放与 hive 残片恢复"
  - "Shellbag 时间语义与 Missed 目录推断"
signals:
  - "镜像中存在 C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat"
  - "注册表键路径含 Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
  - "键值中出现 MRUListEx 且数据以 FF FF FF FF 结尾"
  - "二进制值内可见 1F 50 E0 4F D0 20 EA 3A（我的电脑 Shell Item 根）"
  - "Bags\\<N>\\Shell 下出现 ViewView2、ColumnList、Mode 值名"
  - "题目要求回答\"用户是否浏览过某个已删除目录/是否插入过某 U 盘\""
  - "ShellBags Explorer 载入 UsrClass.dat 后列表为空但文件大小正常"
load_when: "需要从注册表证明目录/驱动器/网络位置被浏览过，或 UsrClass.dat 解析异常、需恢复被删 Shellbag 键时加载"
---

# CTF Forensics - UsrClass.dat 与 Shellbags 目录访问痕迹

> **适用版本**：Windows XP – Windows 11 24H2；XP 的 BagMRU 在 NTUSER.DAT 的 `ShellNoRoam`，Vista 起主位置迁到 UsrClass.dat 的 `Local Settings`，Win10 1809 后 UsrClass.dat 仍为独立 hive
> **最后更新**：2026-12-13
> **覆盖**：hive 映射关系、BagMRU 二进制结构、Shell Item 类型解码、被删键残留恢复、与 LNK/NTUSER 的分工
> **参考**：libyal Windows Registry File Format、Eric Zimmerman ShellBags Explorer、RegRipper、yarp/rla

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

- 看到路径 `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`，说明拿到的是 per-user per-class hive，挂载点是 `HKCU\Software\Classes`，Shellbag 主键就在其中。
- 看到同名文件旁有 `UsrClass.dat.LOG1`/`.LOG2`，说明 hive 未干净卸载，必须回放事务日志才能得到一致视图，否则会读到半写状态。
- 看到 `regfi`/`hivex` 报 "hive is dirty"，说明 `hive_bin` 头部基块 flags 的 bit0 为 1，同样需要日志回放。
- 看到键路径 `Local Settings\Software\Microsoft\Windows\Shell\BagMRU`，说明这是 Vista+ 的 Shellbag 主位置；XP 上则为 `Software\Microsoft\Windows\CurrentVersion\Explorer\ShellNoRoam\BagMRU`。
- 看到 `BagMRU` 子键名为纯数字 `0`、`1`、`2`…，说明是 MRU 槽位而非用户命名键，子键嵌套层级即目录层级。
- 看到值名 `MRUListEx` 且类型为 REG_BINARY，说明这是 32 位小端数组，第一个 DWORD 是最近访问项，末尾必有 `FF FF FF FF`。
- 看到值 `NodeSlot`（REG_DWORD），说明该目录的视图设置存放在 `Bags\<NodeSlot>`，这是 BagMRU 与 Bags 的连接键。
- 看到 `Bags\<N>\Shell\{GUID}\...` 下的 `ViewView2`/`Mode`/`ColumnList`，说明存在视图配置，可反推文件列表显示方式与列宽（进一步可推"看过哪些列"）。
- 看到二进制值恰好以 `1F 50 E0 4F` 开头，说明是"我的电脑"根 Shell Item，其后应为卷项（`0x2F`）或目录项（`0x31`）。
- 看到 `0x2F` 卷项里 4 字节序列号与镜像内 `USBSTOR\Disk\...` 的序列号可对上，说明该驱动器被浏览过，这是"U 盘接入"的强证据。
- 看到 UsrClass.dat 体积只有 64 KB 而题面说用户长期使用，说明 hive 被重置/替换过，Shellbag 证据可能被清空。
- 看到 `Shell\BagMRU` 在 NTUSER.DAT 里也有同名键，说明 Vista+ 仍会写少量条目（如桌面），解析时两处都要看，不能只取一处。
- 看到键的 LastWriteTime 为 1601-01-01 或全 0，说明该 hive 由非 Windows 工具构造或键被手工重建，时间不可用。

- 看到 Shellbag 列表为空但 hive 大小正常 → 下一步查 `Local Settings` 键是否被整体删除，用 `binwalk`/`yarp -l` 找未分配 cell 里的旧 `nk` 记录。
- 看到某目录条目有名字但无时间 → 下一步不要找时间，直接按 MRU 顺序推断"最后访问"，MRU 序本身就是相对时间。
- 看到 `Bags` 键存在但 BagMRU 无对应 `NodeSlot` → 下一步判断是"视图设置残留"（目录已删除），可作为目录曾经存在的旁证。
- 看到卷项只有盘符无卷标 → 下一步用 4 字节序列号去 `MountedDevices`（`\DosDevices\E:`）比对，确定物理设备。
- 看到大量 `0x31` 目录项而无文件项 → 下一步确认是否只记录了"文件夹浏览视图"（默认行为），不是证据缺失。
- 看到同一 GUID 路径出现在多个 `Bags\<N>` → 下一步按最大 N 或最晚 LastWrite 判断最终视图，其余为历史配置。
- 看到 UsrClass.dat 被 BitLocker 卷加密且题给恢复密钥 → 下一步先用 `dislocker` 解出卷再取 hive，别在密文上做字符串搜索。

**按序补测清单（命中即止）**

1. `file UsrClass.dat` 确认 `regf` 魔数（`72 65 67 66`），排除被改名/加密的文件。
2. `yarp -l UsrClass.dat` 列出所有键，先确认 `BagMRU` 是否存在、有多少层。
3. `reg load` 或 `hivexsh` 挂载后直接 `reg query ... /s`，拿到可读的键值全貌。
4. 用 ShellBags Explorer 打开，导出 CSV，检查 "Last Write Time" 列是否为空。
5. 若无 Shellbag，转 `Bags` 键与 `Shell\KnownFolders`，或转 NTUSER.DAT 的 `Shell\BagMRU`。
6. 若 hive 被清空，转 `$MFT` 里 UsrClass.dat 的历史 `$DATA` 大小与 `$UsnJrnl` 变更记录，判断清空时间点。

## 核心知识点

### hive 映射：UsrClass.dat 在注册表树中的位置

| 挂载点 | 背后文件 | 说明 |
| --- | --- | --- |
| `HKCU` | `C:\Users\<u>\NTUSER.DAT` | 用户配置主干，Shellbag 少量条目在此 |
| `HKCU\Software\Classes` | `C:\Users\<u>\AppData\Local\Microsoft\Windows\UsrClass.dat` | per-user per-class，Shellbag 主位置 |
| `HKCR` | `HKCU\Software\Classes` + `HKLM\SOFTWARE\Classes` | 合并视图，取证时须拆开看来源 |
| `HKLM\SOFTWARE` | `C:\Windows\System32\config\SOFTWARE` | 系统级，含 `MountedDevices` |
| `HKU\<SID>` | 对应 `NTUSER.DAT` | 离线加载用户 hive 的标准挂载点 |

- UsrClass.dat 在 Win7 位于 `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`，Win10/11 路径相同，大小通常 1–20 MB。
- Win10 起同一目录下可能有 `UsrClass.dat.LOG1`、`.LOG2`（各 512 KB 或更大），以及 `UsrClass.dat{<GUID>}.TM.blf`/`.TMContainer*`（TxR 日志）。
- `HKCU\Software\Classes\Local Settings` 是 UsrClass.dat 内的键，**不是**文件系统路径 `Local Settings`，初学者常把它当目录去找。
- `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` 与 `Local Settings\Software\Microsoft\Windows\Shell\Bags` 是 Vista+ Shellbag 两兄弟。
- XP 的对应位置：`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell\BagMRU` 与 `ShellNoRame`（拼写为 `ShellNoRoam`）。
- `HKCU\Software\Microsoft\Windows\Shell\BagMRU`（NTUSER.DAT）在 Vista+ 仍有条目，通常是"桌面"与"库"视图，别漏。
- 离线查看顺序建议：先 `UsrClass.dat`（信息最多）→ 再 `NTUSER.DAT`（补充）→ 最后 `HKLM\SOFTWARE`（设备映射）。
- `reg load` 需要目标文件不被占用；对镜像文件直接 `reg load HKU\TMP <path>` 即可，用完 `reg unload`。

### BagMRU 键结构与 MRUListEx

- 键层级即浏览路径：根 `BagMRU` 下的 `0`/`1`/… 对应"某个起始位置"，再下一层对应其子目录。
- 每个带子键的 `BagMRU` 键通常有 `MRUListEx`（REG_BINARY）和若干 `NodeSlot`（REG_DWORD，可缺）。
- `MRUListEx` 结构：连续的 `DWORD` 小端，每个值指向同名子键（如值 `2` 指子键 `2`），以 `0xFFFFFFFF` 结束；**先出现者最新**。
- 值名 `0`、`1`… 本身是 slot 号，与 `Bags\<N>` 的 N 不必相同；`NodeSlot` 才是连接键。
- 若 `MRUListEx` 缺失，退化规则：子键数字越小越可能早期创建，但**不可**当时间序，只是槽位分配顺序。
- `MRUListEx` 可被工具改写以伪造访问顺序，但改写者常忘记同步删除多余项，出现"值指向不存在子键"即是痕迹。
- 目录项的二进制值名通常就是 `0`、`1`…；其数据是**单条 Shell Item**（不含外层 IDList 长度前缀）。
- 深层嵌套可能达 10 层以上，解析需递归并限制深度，防止恶意 hive 造成栈溢出。
- `BagMRU` 的 `NodeSlot` 只在用户调整过视图或系统首次记录视图时写入，缺失不代表从未浏览。
- 键的 `LastWriteTime` 在 Vista+ 存在，但 Shell 的更新策略是"视图变化时写"，因此它≈首次浏览时间而非最后浏览时间。
- 同一目录被再次浏览时，Shell 只更新其父键的 `MRUListEx` 顺序，子键时间不变——这是推断"最后访问"的关键机制。
- 因此做题结论应写"按 MRU 序推定最后浏览"，而不是"该键时间即最后访问时间"。

### Shell Item 编码：从字节到目录名

| Item 类型 | 结构要点 | 可提取信息 |
| --- | --- | --- |
| `0x1F` 根 | 16 字节 GUID | 起始位置类型（我的电脑/文档/回收站/网络） |
| `0x2F`/`0x20` 卷 | 卷标（ASCII/UTF-16）+ 4 字节序列号 | 盘符/卷标/设备序列号 |
| `0x31`/`0x32` 文件/目录 | 大小、DOS 时间、属性、短名、扩展块 | 目录名、长名、创建/访问时间 |
| `0x40`–`0x4C` 网络 | 服务器名、共享名、UNC 片段 | 访问过的共享路径 |
| `0x1F`+`0x50` 类 | 与根 GUID 组合 | 特殊命名空间（控制面板等） |

- 每个 Shell Item 首 2 字节为长度（含自身），长度 0 表示列表结束；解析时 `p += size`，`size < 3` 立即中止。
- `0x31` 项偏移 0x0E 起为 8.3 短名（ANSI、NUL 结尾），0x2E 起为扩展块；扩展块版本 3/7/8/9，版本 9 带 UTF-16 长名。
- 长名之前有 4 字节长度（字符数）前缀，这是与 LNK 里 StringData 用 u16 计数不同的地方，读错会得到半个字符串。
- DOS 时间解码：`date = v >> 16`、`time = v & 0xFFFF`，年 = `1980 + (date>>9)`，秒精度 2 秒。
- 卷项的 4 字节序列号与 `vol` 输出、`MountedDevices` 二进制值同源，是跨 hive 关联设备的唯一稳定键。
- 我的电脑 GUID `20D04FE0-3AEA-1069-A2D8-08002B30309D`；回收站 `645FF040-5081-101B-9F08-00AA002F954E`；网络 `F02C1A0D-BE21-4350-88B0-7367FC96EF3C`。
- 目录名可能以 `>` 开头（如 `>Users`）表示该目录在"未展开"视图中出现，是 Shell 的显示修饰，应从名字中去掉。
- 名字含 `?` 或替换字符说明该 Shell Item 来自不同代码页，需按 `0x31` 的属性位与版本判断编码。

```python
# 单条 Shell Item 快速解码：类型/名字/卷序列号（仅标准库）
import struct, sys
b = bytes.fromhex(sys.argv[1])
i, out = 0, []
while i + 3 <= len(b):
    size = struct.unpack_from('<H', b, i)[0]
    if size == 0 or size < 3: break
    t = b[i+2]
    if t == 0x1F:
        out.append(('root', b[i+4:i+20].hex()))
    elif t == 0x31:
        name = b[i+14:i+size].split(b'\x00')[0].decode('latin-1', 'ignore')
        out.append(('file', name))
    elif t in (0x2F, 0x20):
        out.append(('vol', b[i+3:].split(b'\x00')[0].decode('latin-1', 'ignore')))
    else:
        out.append((hex(t), size))
    i += size
print(out)
```

- 批量解析时不要假设所有项都是 `0x31`：`0x1F` 根项长度固定 0x14 左右，卷项长度可变，混排是常态。

### Bags 键与视图设置

- `Bags\<N>` 下通常有 `Shell\{GUID}\...`（GUID 为视图类型，如 `{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}` 表示通用文件夹视图）。
- `ViewView2` 是二进制 BLOB，含列排序、列宽、分组；`Mode` 是图标大小模式（DWORD）；`ColumnList` 记录启用列。
- `Bags\<N>\Shell\{GUID}\...` 中的 `ItemPos<W>x<H>(<分辨率>)` 值记录窗口位置，可用于判断多显示器与屏幕分辨率。
- `Bags` 与 `BagMRU` 通过 `NodeSlot` 关联；同一目录换分辨率后会产生多个 `NodeSlot`，属正常。
- `Bags` 键可能保留已删除目录的视图设置而无对应 `BagMRU` 项，这是"目录曾存在"的弱证据，需与 `$MFT` 组合。
- 视图设置中含列名列表（如 `Name`、`Size`、`Date modified`），说明用户至少展开过该文件夹的详细信息视图。
- 清理工具（CCleaner 早期版本、手工脚本）常只删 `BagMRU` 不删 `Bags`，导致"有 Bags 无 BagMRU"的失衡，是反清理痕迹的判据。
- `Bags` 数量远大于 `BagMRU` 项数时，提示 hive 被选择性删除过，值得做残片恢复。

### 事务日志回放与残片恢复

- `regf` 基块（前 4096 字节）中 `flags` 偏移 0x1C 的 bit0 为 1 表示 dirty；`sequence1`(0x04) 与 `sequence2`(0x08) 不等也说明未干净关闭。
- LOG1/LOG2 是环形日志，每条记录含 `HvLE` 签名、序列号、脏页位图与页数据；回放取序列号较大者作为新状态。
- 成熟做法：`yarp -l` 列键、`rla`（Registry Log Analyzer）自动合并 LOG 到主 hive，再解析；手工回放需按 `HvLE` 头逐条比对序列。
- 若 hive 被"清空"（例如 `reg delete` 整个 `BagMRU`），删除只释放 cell 并清零父键的 subkey list，**旧 `nk` 记录的键名与部分数据仍留在未分配区**。
- 恢复路径一：在 hive 文件中按 `nk` 签名（`6E 6B`）扫描未分配 cell，读 `nk` 头的 key name 长度与偏移取名字。
- 恢复路径二：对 BitLocker/未坏 hive，用 `$MFT` 的 `$DATA` 历史大小与 `$UsnJrnl` 的 `DATA_EXTEND/TRUNCATE` 判断清空发生时间，再取较旧快照（VSS）。
- 恢复路径三：`System Restore`/`VSS` 中的历史 UsrClass.dat 副本直接替换解析，往往比残片拼装更省时。
- 解析残片时注意 `cell` 大小字段（4 字节，最高位为 "allocated" 标志），负值表示已分配，正值表示空闲——这正是判断"这个键已被删"的依据。
- hive 内 `hbin` 以 4096 字节为单元，跨 hbin 的 cell 不允许，扫描时不能跨越 `hbin` 边界。

### 时间语义与推断边界

| 证据 | 能证明 | 不能证明 |
| --- | --- | --- |
| BagMRU 子键存在 | 该目录在资源管理器中被展开过 | 何时展开（除非有 LastWrite） |
| 父键 MRUListEx 顺序 | 同级目录的**相对**访问次序（最近者最前） | 绝对时间 |
| BagMRU 子键 LastWriteTime | 首次记录视图的时间（近似） | 最后访问时间 |
| Bags 的 ItemPos 分辨率 | 当时的显示器配置 | 对话/操作内容 |
| 卷项 4 字节序列号 | 该卷被浏览过 | 该卷被挂载的时长 |

- Vista+ 起 `LastWriteTime` 存在，但 Shell 只在视图变化时写，所以它**总是不晚于**真实最后访问时间。
- Win7/8/10 的 `BagMRU` 键在普通浏览（双击进入）后不一定更新时间，只有改变排序/视图才更新。
- 因此"最后访问"只能由 MRUListEx 相对序 + 上层目录时间 + 其他 artifact（LNK、JumpList、`Recent`）共同约束。
- UsrClass.dat 自身的 `$MFT` 修改时间反映"hive 最后一次被写入"，可作为整机的下界/上界参考。
- 若题面要求精确到分钟，必须回到 `$UsnJrnl` 与 `$LogFile`，Shellbag 只能给顺序。

## 攻击链与解题流程

### Step 1 判定 hive 类型与完整性

**目的**：确认是 UsrClass.dat 而非 NTUSER.DAT/其他 hive，并判断是否需要日志回放。
**命令**：`file UsrClass.dat; xxd -l 64 UsrClass.dat; python3 -c "import struct;d=open('UsrClass.dat','rb').read(4096);print(hex(struct.unpack_from('<I',d,0x1c)[0]), struct.unpack_from('<II',d,4))"`
**失败分支**：`regf` 魔数缺失 → 用 `binwalk`/`grep -abo 'regf'` 在镜像里搜 hive 起始偏移（可能被截断或加了容器头）；`flags` 为 dirty 而 LOG 缺失 → 只能读到部分一致状态，须在结论中标注。

### Step 2 定位 Shellbag 主键

**目的**：找到 `BagMRU` 与 `Bags`，确认层级规模。
**命令**：`yarp -l UsrClass.dat | grep -i -E 'BagMRU|Bags'`；或 `hivexsh UsrClass.dat` 后 `ls /Local Settings/Software/Microsoft/Windows/Shell`
**失败分支**：`Local Settings` 下无 `Shell` → 转 NTUSER.DAT 的 `Software\Microsoft\Windows\Shell`；两处皆空 → 判定被清理，进入 Step 5 的残片恢复。

### Step 3 递归导出目录树与顺序

**目的**：输出"层级 + MRU 顺序 + 每层目录名"，形成可读的浏览路径。
**命令**：`ShellBagsExplorer.exe` 打开后导出 CSV；或 `regipy-dump -o out UsrClass.dat` 后用 `jq` 遍历；或用给定 Python 逐项解码 Shell Item。
**失败分支**：名字乱码 → 改按扩展块版本 9 的 UTF-16 长名读取；仍乱码 → 该值可能是 `0x1F` 根项，只能给 GUID 语义；解析器崩溃 → 用 `-c` 截断到前 8 层重跑。

### Step 4 设备与路径归属

**目的**：把卷项序列号、网络 UNC、目录名落到具体设备/位置。
**命令**：`reg query HKLM\SYSTEM\MountedDevices /v \DosDevices\E:`（离线用 `regipy` 读 SYSTEM hive）；`grep -a -i 'USBSTOR' SYSTEM_dump.txt`
**失败分支**：序列号不在 `MountedDevices` → 比对卷标与 `DriveType`；仍无 → 用 `0x31` 目录名直接回答"浏览过某目录"，放弃设备归属，结论降级并写明。

### Step 5 交叉验证与时间线落地

**目的**：用 LNK/JumpList/Recent 与 MRU 序互证，给出可辩护的时间线。
**命令**：`fls -f ntfs -rp image.dd | grep -Ei '\.lnk$|AutomaticDestinations'`；`LECmd -d .lnk_dir --csv out --csvf lnk.csv`
**失败分支**：无 LNK → 转 `$UsnJrnl` 的 `FILE_CREATE` 与 `Recent` 目录；无 USN → 仅交付相对序结论，注明证据等级与不可证部分。

## 常见变体与绕过

- **整键删除型**：`reg delete ...\BagMRU /f` 只清父键 subkey list，`nk` 记录仍在空闲 cell；判据是 hive 里 `nk` 数量 > 可达键数（`yarp -l` 计数明显偏小）。
- **仅删 Bags 型**：保留 BagMRU 但视图设置丢失；判据是 `NodeSlot` 指向的 `Bags\<N>` 不存在。
- **仅删 BagMRU 型**：`Bags\<N>` 仍含目录视图；判据是有 `Bags` 无对应父项，反证目录存在过。
- **替换 hive 型**：用空白 UsrClass.dat 覆盖，文件大小骤减；判据是 `$MFT` 的 `$DATA` 逻辑大小与当前大小差异 + `$UsnJrnl` 有 `DATA_TRUNCATION`。
- **MRU 重排型**：改写 `MRUListEx` 伪造"最近访问"；判据是数组中存在指向不存在子键的值，或项数多于子键数。
- **时间清零型**：把所有键 LastWrite 置 0；判据是同级 `Bags` 键仍有正常时间，只有 `BagMRU` 全 0。
- **XP 路径型**：只在 `ShellNoRoam` 下有条目；判据是 UsrClass.dat 里 `Local Settings` 键存在但为空，而 NTUSER.DAT 的 `ShellNoRoam\BagMRU` 非空。
- **双 hive 分歧型**：NTUSER 与 UsrClass 对同一目录给出不同名字；判据是两处 `0x31` 长名不同（一方为旧名），说明目录被重命名过。
- **网络位置型**：只有 `0x40`–`0x4C` 项无本地卷项；判据是首项 GUID 为网络命名空间，此时结论应写"访问过共享"而非"插入过设备"。
- **第三方文件管理器型**：Total Commander 等不走 Shellbag；判据是 Shellbag 无记录但 `Recent`/`$UsnJrnl` 显示目录被访问，说明浏览行为发生在非资源管理器程序。

## 工具与脚本模板

- `yarp -l <hive>`：只读列出全部键路径，速度最快，适合先摸清结构。
- `yarp -d <hive> <key>`：递归 dump 指定键的值与时间，输出 CSV 友好。
- `rla -d <hive> -l <LOG1> -l <LOG2> -o out.hive`：回放事务日志得到一致 hive，`-d` 为 dirty hive 场景。
- `ShellBagsExplorer.exe`：图形化，自动解析 UsrClass/NTUSER，导出含 "Last Write Time"、"Created" 的 CSV。
- `reg load HKU\USBK <path>` / `reg unload HKU\USBK`：Windows 上离线挂载，配合 `reg query ... /s` 与 `reg export`。
- `hivexsh <hive>` + `ls`/`cat`：Linux 下读 hive，`hivexregedit --export` 可导出为 .reg 文本。
- `regipy-dump -o out <hive>`：Python 递归导出 JSON，适合后续脚本处理。
- `grep -abo 'regf' image.dd`：在整盘镜像里定位被改名的 hive 起始偏移。
- `xxd -s <off> -l 4096`：手工核对 `regf` 基块 flags/sequence 与 `hbin` 边界。
- `fls -f ntfs -rp image.dd | grep -i usrclass`：确认镜像里 UsrClass.dat 的 inode 与历史版本位置。
- `RegRipper -r <hive> -p shellbags`：一键跑内置 shellbags 插件，输出简表，适合快速验证。
- `binwalk <hive>`：查 hive 尾部是否有被追加/压缩的数据。

```python
# 最小可用：从 hive 导出的 JSON 里重建 BagMRU 树 + MRU 顺序
# 依赖：regipy（pip install regipy），或把 yarp 导出的 CSV 转成同结构
import json, sys, struct
tree = json.load(open(sys.argv[1]))
def walk(node, depth=0):
    for name, sub in node.get('subkeys', {}).items():
        if depth == 0 or sub.get('is_bagmru'):
            print('  ' * depth + f'[{name}]')
        mru = sub.get('values', {}).get('MRUListEx')
        if mru:
            raw = bytes.fromhex(mru['data']) if isinstance(mru['data'], str) else bytes(mru['data'])
            order = [struct.unpack_from('<I', raw, i)[0] for i in range(0, len(raw) - 3, 4)]
            print('  ' * (depth + 1) + 'MRU: ' + ', '.join(str(o) for o in order if o != 0xFFFFFFFF))
        walk(sub, depth + 1)
walk(tree)
```

- 依赖说明：`regipy` 或 `yarp --csv` 负责把 hive 转结构化数据；`struct` 只用于 `MRUListEx` 的 DWORD 解包。若数据是 base64（部分导出器），先 `base64.b64decode` 再解包。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `reg load` 报"文件正在使用" | hive 在运行系统上被占用 | 改为对镜像副本操作，或先 `reg unload` 同名挂载点 |
| 解析出的目录名带 `>` 前缀 | Shell 的显示修饰（未展开项） | 输出时去掉前缀再比对 |
| 长名缺失只有 8.3 短名 | 只读了 `0x31` 主名字段，未读扩展块 | 读扩展块版本 9 的 UTF-16 长名 |
| 所有键时间都是 1601 年 | hive 被工具重建或时间被清零 | 改用 MRU 序与外部 artifact 交叉 |
| `Bags\1` 反复出现在不同目录 | `NodeSlot` 复用同一槽位 | 以 BagMRU 层级为准，`Bags` 只作视图属性 |
| ShellBags Explorer 空白 | 打开的是 NTUSER.DAT 而非 UsrClass.dat | 两个都加载，分别确认 |
| hive 大小正常但键很少 | 键被删，空闲 cell 未回收 | 扫未分配 cell 的 `nk` 残片，或取 VSS 旧副本 |
| 卷序列号与 U 盘不符 | 卷被重新格式化，序列号变化 | 用卷标 + `USBSTOR` 的 `ParentIdPrefix` 反查设备 |

- 验证：`BagMRU` 递归出的路径能按层序拼成 `我的电脑\E:\<dir>\<sub>`，且每层名字非空，才算还原成功。
- 验证：`MRUListEx` 最后一个 DWORD 必须是 `0xFFFFFFFF`，否则说明值被截断或篡改。
- 验证：`NodeSlot` 指向的 `Bags\<N>` 存在，才算视图设置可用；不存在只能证明目录名。
- 验证：卷项 4 字节序列号在 `MountedDevices` 中能定位到盘符，才算设备归属成立。
- 验证：hive `regf` 的 `sequence1 == sequence2` 且 flags bit0 为 0，才算干净状态；否则必须回放日志。
- 验证：结论中的"最后访问"能被至少一个独立 artifact（LNK 时间、`Recent` 项、USN `FILE_CREATE`）支持，才算时间结论成立。

## 进阶方向

- 对 `BagMRU` 的 `0x31` 扩展块版本 9 做逆向，确认其中"NTFS 文件引用号"与 `$MFT` 记录号的换算关系，可把目录名直接映射到 inode，绕过路径重建。
- 研究 `Bags` 的 `ViewView2` BLOB 布局，提取列宽与排序键，验证"用户是否按修改时间排序"这类行为推断。
- 构造对比实验：同一目录用资源管理器、Total Commander、PowerShell `Get-ChildItem` 三种方式访问，观察 UsrClass.dat 的键增量，界定 Shellbag 的可见性边界。
- 量化 `MRUListEx` 的重写触发条件（重命名、删除子目录、视图切换），给出"顺序可信度"的经验规则。
- 研究 TxR（`UsrClass.dat{<GUID>}.TMContainer*`）日志与 LOG1/LOG2 的先后关系，尝试恢复比 LOG 更早的键状态。
- 把 UsrClass.dat 的 `$MFT` 时间线与 `$UsnJrnl` 结合，定位"清理工具运行时刻"，再反推被删条目数量。
- 对已被覆盖的 hive 做 carve：按 `hbin`(4 KB) 与 `nk`/`vk`/`sk` 签名做页级重组，评估碎片化 hive 的可恢复率。

## 参考来源

- libyal, [Windows Registry File Format Specification（regf/hbin/cell 结构）](https://github.com/libyal/libregf)（访问于 2026-12-13）
- Eric Zimmerman, [ShellBags Explorer：Shellbag 图形化解析](https://github.com/EricZimmerman/ShellBagsExplorer)（访问于 2026-12-13）
- Eric Zimmerman, [yarp：只读 hive 解析/导出工具](https://github.com/EricZimmerman/yarp)（访问于 2026-12-13）
- Eric Zimmerman, [rla：注册表事务日志回放](https://github.com/EricZimmerman/RLA)（访问于 2026-12-13）
- keydet89, [RegRipper 3.0：插件式 hive 解析](https://github.com/keydet89/RegRipper3.0)（访问于 2026-12-13）
- libguestfs, [hivex 手册（hivexsh/hivexregedit）](https://libguestfs.org/hivex.3.html)（访问于 2026-12-13）
- Microsoft, [reg load 命令文档](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-load)（访问于 2026-12-13）
- Harlan Carvey, *Windows Registry Forensics*（Book，第 2 版，Shellbag 章节）（访问于 2026-12-13）
