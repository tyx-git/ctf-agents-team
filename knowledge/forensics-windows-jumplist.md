---
title: "CTF Forensics - Windows Jump List 与 AutomaticDestinations"
categories: ["forensics"]
topics:
  - "AutomaticDestinations/CustomDestinations 的路径、命名与 AppID"
  - "OLE 复合文档（CFB）头部与目录项偏移"
  - "DestList 流的版本、MRU 顺序、访问计数与 pin 状态"
  - "条目流内嵌 LNK 与 Shell Item 的目标路径还原"
  - "被删除条目的残留与 LNK 签名雕复"
  - "与 Recent LNK、Shellbags 的时间线对齐"
signals:
  - "用户目录存在 Recent\\AutomaticDestinations\\*.automaticDestinations-ms"
  - "文件名是 16 位十六进制串加 .automaticDestinations-ms 后缀"
  - "文件头为 D0 CF 11 E0 A1 B1 1A E1（OLE 复合文档）"
  - "文件内出现 DestList 流名与 4C 00 00 00 01 14 02 00 的 LNK 头"
  - "Recent\\CustomDestinations 下存在 .customDestinations-ms 文件"
  - "UsrClass.dat 的 BagMRU 与 Recent LNK 时间线对不上"
  - "用户注册表存在 NoRecentDocsHistory 或 ClearRecentDocsOnExit=1"
load_when: "需要判断某文件/文件夹在何时被哪个程序打开过，或需要从跳转列表里恢复被清理的访问记录时加载本文"
---

# CTF Forensics - Windows Jump List 与 AutomaticDestinations

> **适用版本**：Windows 7 至 Windows 11 24H2（AutomaticDestinations 自 Win7 引入；DestList 版本 1/2/3 对应 Win7/Win8–8.1/Win10+）
> **最后更新**：2026-12-13
> **覆盖**：CFB 容器结构、AppID 命名、DestList 字段语义、内嵌 LNK 解析、删除残留雕复、与 LNK/Shellbags 对齐
> **参考**：MS-CFB、MS-SHLLINK、JLECmd、olefile、libfwsi、Microsoft Learn Taskbar Extensions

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

### 看到这些特征说明什么

- `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` 下有一批 `*.automaticDestinations-ms`：这是"自动目标"跳转列表，由应用通过 `ICustomDestinationList::AppendCategory` 之外的自动机制写入，是用户打开过文件的最直接证据。
- 文件名是 16 个十六进制字符 + `.automaticDestinations-ms`：前 16 位是该应用的 AppID（不是哈希可逆的路径），必须查映射表或从任务栏固定快捷方式反查。
- 文件头 `D0 CF 11 E0 A1 B1 1A E1`：标准 OLE 复合文档（CFB），可以用 `olefile`/`7z l` 直接列流，不需要专用解析器就能看到结构。
- 流列表里第一个流名是 `DestList`：跳转列表的 MRU 元数据；其余流名为十进制数字（`1`、`2`、`3`…），每个流里是一个序列化的 Shell Link。
- 文件里出现字节 `4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46`：这是 LNK 头（`0x4C` 长度 + CLSID `00021401-0000-0000-C000-000000000046`），说明该流是快捷方式。
- `%APPDATA%\Microsoft\Windows\Recent\CustomDestinations\` 下的 `*.customDestinations-ms`：应用自定义分类，结构更简单、没有 DestList、没有时间戳，只能证明"曾经出现过"，不能证明"何时"。
- DestList 里条目数少于实际存在的数字流：有条目被移除但流未回收，这是恢复被清理访问记录的关键线索。
- `Recent\*.lnk` 与 `AutomaticDestinations` 同时存在且目标相同：LNK 记录"打开过"，跳转列表额外给出"打开次数与 pin 状态"，两者时间接近可互相印证。
- 用户配置里 `NoRecentDocsHistory=1` 或 `ClearRecentDocsOnExit=1`：跳转列表被策略限制或在注销时清空，文件可能只剩少数条目甚至为空壳。
- 同一 AppID 的文件在多个用户目录出现：说明是多用户共用机器，需按 SID 分开时间线，不要合并统计。
- 文件只有几 KB 且流表里只剩一个 `DestList`：容器还在、条目被清空，这是"清空未删除"的典型状态，路径字符串往往仍能从 DestList 末尾读出。
- `DestList` 存在而数字流全无：条目被删、容器残留，访问历史只能靠 DestList 里的 UTF-16 路径恢复，不要因为解析不出 LNK 就判为无数据。

### 看到 X 就做 Y

- 看到 `AutomaticDestinations` 目录 → 先 `olefile` 列流，读 `DestList` 头部拿条目数与版本，再决定用 JLECmd 批量还是手写解析。
- 看到 `DestList` 版本为 1 → 按 Win7 布局解析（条目字段更短），不要套用 Win10 的字段宽度。
- 看到数字流序号有空洞（`1`、`3`、`5`）→ 说明有条目被删，转去雕复：在文件尾部与未分配区搜 LNK 头签名。
- 看到 AppID 但不认识 → 去任务栏固定快捷方式 `%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\*.lnk` 里读 `System.AppUserModel.ID` 属性反查。
- 看到只有 CustomDestinations → 放弃时间语义，只用它证明"某路径曾出现在该应用的列表里"。
- 看到 `Recent` 目录被清空但 `AutomaticDestinations` 还在 → 说明清理工具只删了 LNK，跳转列表仍可恢复访问历史。
- 看到时间线与 Shellbags 冲突 → 以 DestList 的 `LastModified` 为主（它是访问时间），Shellbags 记录的是"浏览过该目录"，两者语义不同，不要互相覆盖。
- 看到 `DestList` 里路径存在而数字流缺失 → 直接以 DestList 为准，路径与时间都在，只是拿不到 LNK 属性。
- 看到 AppID 为 `9d1f905ce5044aee` 且条目全是文件夹路径 → 优先怀疑 Explorer，再到映射表确认。

### 按序补测清单（命中即止）

1. 确认用户 SID 与 profile 路径，遍历 `Recent`、`AutomaticDestinations`、`CustomDestinations` 三个目录。
2. 对每个 `.automaticDestinations-ms` 跑 `olefile` 或 `7z l`，记录流名、流大小、`DestList` 是否存在。
3. 读 `DestList` 的版本、条目数、pin 数，按版本选择解析模板。
4. 用 JLECmd 批量导出 CSV，拿到 AppID、目标路径、访问时间、访问计数四列。
5. 对序号空洞的文件做签名雕复，找回被删条目的 LNK 头与目标路径字符串。
6. 把结果与 `Recent\*.lnk`、`UsrClass.dat` 的 BagMRU 时间做对齐，处理冲突。

## 核心知识点

### OLE 复合文档容器结构

- 跳转列表文件是 CFB（Compound File Binary）容器，头部固定 512 字节（v3）或 4096 字节扇区（v4），后续所有结构按扇区号寻址，不是按字节偏移。
- 关键头部字段：`0x00` 8 字节签名、`0x1A` 主版本（3 或 4）、`0x1E` 扇区位移（9 表示 512 字节、12 表示 4096 字节）、`0x20` 迷你扇区位移（通常 6，即 64 字节）。
- `0x2C` 是 FAT 扇区数、`0x30` 是首个目录扇区号、`0x3C` 是首个迷你 FAT 扇区号、`0x44` 是首个 DIFAT 扇区号；解析器必须按 DIFAT → FAT → 目录链逐层展开。
- `0x38` 是迷你流阈值，通常 0x1000（4096）：小于该值的流存放在"根目录项的迷你流"里，用迷你 FAT 链寻址；跳转列表的条目流大多落在这个区间。
- 目录项固定 128 字节：`0x00` 起 64 字节 UTF-16LE 名字、`0x40` 名字字节长度、`0x42` 对象类型（1=存储、2=流、5=根）、`0x44/0x48/0x4C` 左/右/子节点 ID、`0x74` 起始扇区、`0x78` 流大小。
- 目录项 `0x64` 与 `0x6C` 是创建时间与修改时间（FILETIME），可用于判断文件最后一次被写入的时间，但 Windows 常常不更新，只能作辅助。
- 迷你流是"根目录项 `0x74` 指向的常规流"，小流在其中的偏移由迷你 FAT 链给出，雕复小流时必须同时恢复迷你 FAT 才能拼出完整内容。
- CFB 的扇区可以乱序存放，删除流只改 FAT 链与目录项，不清零数据；这是"删了还能雕"的物理基础。
- `7z l file.automaticDestinations-ms` 能列出流名与大小，`olefile` 能进一步读取流内容，两者结合可以在没有 JLECmd 的环境里完成初筛。
- 大文件（> 数十 MB）说明条目极多或反复写入未压缩，通常意味着活跃用户，取证价值高。

### 文件名、AppID 与位置

- 自动目标目录：`%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\`，即 `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\`。
- 自定义目标目录：`%APPDATA%\Microsoft\Windows\Recent\CustomDestinations\`，扩展名 `.customDestinations-ms`。
- 自动目标文件名 = 16 位小写十六进制 AppID + `.automaticDestinations-ms`；AppID 由应用注册，稳定但不透明，不能从文件内容反推。
- AppID 与应用的可执行文件不是一一对应：同一 exe 的不同版本可能用不同 AppID，同一 AppID 也可能被多个宿主复用（例如 Explorer 在不同版本用不同 AppID）。
- 反查路径一：任务栏固定快捷方式 `...\Quick Launch\User Pinned\TaskBar\*.lnk` 的属性存储里有 `System.AppUserModel.ID`，其值通常等于 AppID。
- 反查路径二：开始菜单快捷方式与 `HKCR\Applications\<exe>` 下的注册信息不直接给 AppID，最可靠的是 JLECmd 随包的映射表（源码内的 AppID 资源）。
- 常见值：Windows 7 的 Explorer 为 `1b4dd67f29cb1962`，Windows 10/11 的 Explorer 常见 `9d1f905ce5044aee`；其余应用以映射表为准，不要凭记忆硬编码。
- 用户配置文件若为漫游配置，这些文件实际存放在服务器共享上，本地镜像里可能只有缓存副本或完全缺失。
- `Recent` 目录本身还存放 `*.lnk`，与 `AutomaticDestinations` 分工不同：LNK 是"每次访问写一个文件"，跳转列表是"每个应用一个容器维护 MRU"。
- 映射表是经验数据而非规范：JLECmd 的 AppID 资源、社区整理的 `AppIDs.txt`、本机任务栏固定项三路互证，陌生值不要猜。
- UWP 应用的 AppID 与包族名（Package Family Name）相关，遇到查不到的 16 位值先怀疑 UWP，而不是先怀疑解析错。
- 映射表版本会滞后于新应用发布，报告里写"按 2026 年映射表，AppID X 对应 Y"，保留不确定性。

### DestList 的语义与版本

- `DestList` 是文件里的一个流，保存 MRU 列表：条目顺序即最近访问顺序，第一条为最近一次访问的目标。
- 头部前三个 32 位字段依次是：格式版本、条目总数、其中被 pin 的条目数；版本 1 对应 Windows 7，版本 2 对应 Windows 8/8.1，版本 3 对应 Windows 10 及之后。
- 版本决定条目字段宽度：v1 条目前缀较短，v2/v3 在前面多了 8 字节的未知/校验字段，直接按 v3 解析 v1 会整体错位，路径字符串变成乱码。
- 每个条目包含：8 字节校验/未知、16 字节 VolumeId（卷 GUID）、16 字节 ObjectId（NTFS 文件引用：8 字节 MFT 记录号 + 8 字节序列号）、8 字节 LastModified（FILETIME）、4 字节 AccessCount、4 字节 pin 状态/未知、4 字节未知，其后是 UTF-16LE 目标路径。
- 条目前缀常见为 0x38 字节，但不同版本有插入/删除字段，实用做法是"从条目起点向后扫描 UTF-16LE 可打印串并校验路径分隔符"，用路径反推前缀长度，再回读时间与计数。
- `AccessCount` 只在通过跳转列表打开时递增，通过其它入口（命令行、文件关联双击）打开不一定计数，因此"计数为 1"不能证明只访问过一次。
- pin 状态位：被固定到跳转列表的条目会排到最前并保持，即使很久未访问；判断"最近活动"时要排除 pin 项，否则时间线会被一条常驻项带偏。
- `LastModified` 是最近一次访问时间（UTC FILETIME），不是目标文件的修改时间；目标文件自身的时间在条目流内的 LNK/属性存储里，两套时间要分开写。
- 条目总数与实际数字流数量不一致时，以流为准判断"现存条目"，以头部计数判断"是否发生过删除"。
- 版本 3 在 Windows 10 1809 之后对路径的写入方式有细微变化（长路径与 UNC 前缀），解析时保留原始字节，不要过早规范化。

### 条目字段逐项对照

| 相对偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 8 | 校验/未知 | v1 为校验值，v2+ 含义不同 |
| 0x08 | 16 | VolumeId | 卷 GUID，对应 `\\?\Volume{...}\` |
| 0x18 | 16 | ObjectId | NTFS 文件引用（8 字节 MFT 号 + 8 字节序列号） |
| 0x28 | 8 | LastModified | FILETIME，最近一次通过该应用访问 |
| 0x30 | 4 | AccessCount | 通过跳转列表打开的累计次数 |
| 0x34 | 4 | pin/未知 | 固定状态或保留位 |
| 0x38 | 变长 | 目标路径 | UTF-16LE，以 0x0000 结束 |

- 上表对应常见的 v2/v3 布局；v1 的前缀少 8 字节，套用前必须先用路径字符串反推真实起点。
- 用 `ObjectId` 的 MFT 号可以直接回查 `$MFT`：即使文件被改名或移动，记录号仍指向同一 inode，这是跳转列表强于纯字符串的地方。
- `VolumeId` 与 `mountvol` 输出一一对应，跨盘场景可判断目标在哪个卷；全零说明目标是 UNC 路径或卷已被移除。
- 条目长度随路径变化，遍历必须"先读长度再跳"，按固定步长走必然错位。
- 路径可能被截断到 260 字符（MAX_PATH），长路径场景要结合条目内 LNK 的 `CommonPathSuffix` 补全。
- v1 没有独立 pin 字段，只能从条目是否长期占据头部推断。
- 校验字段不参与解析，但重算不匹配说明条目被人工改过，可作为"伪造访问记录"的判据。
- 同一路径出现两个不同 `ObjectId`：说明文件被删除后重建（MFT 号变了），这是很强的"重建/替换"证据。
- 路径中的环境变量不会被展开，解析后要按用户 SID 与已知 profile 路径替换，否则时间线里会出现无法定位的 `%USERPROFILE%`。

### 条目流里的 LNK 与 Shell Item

```bash
# 1) 列流：不需要 Windows 环境
python3 -c "import olefile;print(olefile.OleFileIO('a.automaticDestinations-ms').listdir())"
7z l a.automaticDestinations-ms
# 2) 从原始文件里定位所有 LNK 头（被删条目也能命中）
python3 - <<'PY'
import re
d=open('a.automaticDestinations-ms','rb').read()
sig=bytes.fromhex('4C0000000114020000000000C000000000000046')
for m in re.finditer(re.escape(sig),d):
    print(hex(m.start()))
PY
# 3) 抓条目里的 UTF-16LE 路径
strings -el a.automaticDestinations-ms | grep -iE '\\\\|\.docx?$|\.pdf$'
```

- 每个数字流的开头不是标准 LNK 的 `0x4C`，而是一段跳转列表条目头，真正的 LNK 从流内某个偏移开始；用签名搜索定位比按固定偏移读更稳。
- LNK 头之后是 `LinkFlags`（4 字节），位标志决定是否存在 `LinkTargetIDList`、`LinkInfo`、`StringData`、`ExtraData`；`HasLinkInfo` 位是拿目标路径的关键。
- `LinkInfo` 里含 `VolumeID`（卷序列号 + 驱动器类型）、`LocalBasePath` 与 `CommonPathSuffix`，拼起来就是完整路径；驱动器盘符可能已变化，卷序列号更可靠。
- `LinkTargetIDList` 是 Shell Item 列表，描述"通过哪个命名空间到达目标"，即使目标已删除也能还原目录层级，这是跳转列表比普通字符串更强的部分。
- `ExtraData` 里的 `TrackerDataBlock` 记录机器 NetBIOS 名、MAC 地址与 Droid 卷标识，可用于把文件归属到具体主机。
- `ExtraData` 里的 `PropertyStoreDataBlock` 常带 `System.AppUserModel.ID`、`System.ItemPathDisplay`、目标文件的大小与时间，这些属性在跳转列表里尤其完整。
- 目标路径可能是 UNC（`\\server\share\...`），此时 `VolumeID` 为空而 `CommonPathSuffix` 有值，别把空卷当成解析失败。
- 条目流尾部可能有 4 字节对齐填充，按 LNK 结构解析到 `ExtraData` 结束即可，剩余字节直接忽略。
- 同一个目标可能同时出现在 DestList 与某个数字流里，用路径匹配建立"MRU 序号 ↔ 流名"的对应关系。

### CustomDestinations 与自动列表的差异

- 自定义目标文件没有 `DestList`，因此没有 MRU 顺序、没有访问计数、没有 pin 状态，时间语义几乎为零。
- 结构上以 4 字节条目数开头，随后是一串 Shell Item（每项以 2 字节长度前缀开头），本质是"一组指向目标的 IDList"。
- 它由应用调用 `ICustomDestinationList::AddUserTasks`/自定义分类时写入，常见于 Office、远程桌面、部分下载工具。
- 由于没有时间戳，只能与文件系统时间（`$STANDARD_INFORMATION` 的修改时间）结合，粗粒度定位"某天之后出现过"。
- 与自动目标同名同 AppID 的情况很少见，两者是不同 API 的产物，不要混在一个时间线里排序。
- 自定义目标的 Shell Item 同样可被 `libfwsi` 解析，路径还原方法与自动目标里的 IDList 相同。
- 清理工具通常只清 `AutomaticDestinations`，`CustomDestinations` 常被漏掉，这是"恢复访问痕迹"时容易忽略的角落。

### 删除、清理与残留判据

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 用户在应用里"从列表移除" | DestList 条目数减少，数字流序号出现空洞 | 在文件内搜 LNK 签名，按流大小拼回 |
| 清理工具删除整个文件 | 目录里无文件，但 `$MFT` 有已释放记录 | 按记录号雕复 CFB 头与目录项 |
| 策略禁止记录 | `NoRecentDocsHistory=1`，文件为空或不存在 | 转 `Recent\*.lnk` 与 Shellbags |
| 注销时清空 | `ClearRecentDocsOnExit=1`，文件被重写为空壳 | 查 `$UsnJrnl` 的 `DATA_TRUNCATE` 记录 |
| 应用升级换 AppID | 同一应用出现两个 AppID 文件 | 两个文件都解析，按时间合并 |
| 文件被覆盖写入 | 文件大小骤减、CFB 头仍在但流表空 | 直接雕复，别信目录项 |

- CFB 删除流只释放 FAT 链，数据留在扇区里；小于 4096 字节的流落在迷你流中，删掉后可能被后续小流复用，恢复窗口很短。
- 文件级删除后，`$UsnJrnl` 会留下 `FILE_DELETE` 与旧文件名，`$MFT` 记录被标记为未使用但 `$FILE_NAME` 属性通常还在，可据此还原完整路径。
- 跳转列表文件不大（通常几十 KB 到几 MB），在未分配空间里按 CFB 头签名 `D0 CF 11 E0 A1 B1 1A E1` 扫描的命中率很高。
- 恢复顺序：现存文件 → 文件内残留流 → 未分配区 CFB 雕复 → `$UsnJrnl` 路径重建；越往后证据强度越低。
- 时间线对齐时，DestList 的访问时间是"用户通过该应用打开"的时刻，`Recent\*.lnk` 的创建时间是"文件被打开"的时刻，Shellbags 是"目录被浏览"的时刻，三者语义不同，冲突时应并列展示而非取其一。

## 攻击链与解题流程

### Step 1 定位用户与三个痕迹目录

**目的**：确认要分析哪个 profile，避免在多用户镜像里漏掉目标用户。
**命令**：`fls -r -o <off> disk.dd | grep -iE 'AutomaticDestinations|CustomDestinations|\\\\Recent\\\\'`
**失败分支**：`Recent` 目录为空但存在 `UsrClass.dat` 时，转 Step 4 的 Shellbags 路线；目录被重定向到网络位置时，去 `NTUSER.DAT` 的 `Shell Folders` 键读实际路径。

### Step 2 列流并读 DestList 头部

**目的**：拿到版本、条目数、pin 数，判断文件是否完整、是否发生过删除。
**命令**：`python3 -c "import olefile;o=olefile.OleFileIO(f);print(o.listdir());print(o.openstream('DestList').read(16).hex())"`
**失败分支**：`olefile` 报 "not an OLE2 file" 说明文件损坏或被加密，改用 `7z l` 试探，仍失败则在原始字节里搜 CFB 头并手工重建目录项。

### Step 3 解析条目拿到路径与时间

**目的**：产出"目标路径 + 最近访问时间 + 访问次数"三列，这是本题的核心证据。
**命令**：`JLECmd.exe -f a.automaticDestinations-ms --csv out --dt --nl`，或用 `pylnk3` 对每个数字流单独解析。
**失败分支**：JLECmd 报 DestList 版本不支持时，手工按 Step 2 的版本选模板；路径全乱码时说明前缀长度猜错，改用 UTF-16LE 扫描定位路径起点再回读。

### Step 4 雕复被删条目

**目的**：恢复"从列表移除"或"文件被删"后丢失的访问记录。
**命令**：`python3 carve_lnk.py a.automaticDestinations-ms`（搜 `4C 00 00 00 01 14 02 00`），再对未分配区按 CFB 头扫描。
**失败分支**：雕复出的 LNK 缺 `LinkInfo` 时只用 `LinkTargetIDList` 还原目录层级；连 IDList 都不完整时，退化为 UTF-16 字符串证据。

### Step 5 与 LNK、Shellbags 对齐时间线

**目的**：把"应用打开过"与"目录被浏览过"分开，形成可辩护的时间顺序。
**命令**：`JLECmd -d <Recent> --csv recent --dt`、`ShellBagsExplorer`/`SBECmd -d <UsrClass.dat> --csv sb`，再用 `plaso` 合并。
**失败分支**：时间冲突时以 DestList 为准并注明差异；Shellbags 无时间戳时只用于路径证明，不参与排序。

## 常见变体与绕过

- **DestList 版本 1（Win7）**：条目前缀更短、无 v2 的额外字段；判据是头部版本号 1 且按 v3 解析出的路径为乱码。
- **DestList 版本 2（Win8/8.1）**：字段宽度接近 v3 但路径处理不同；判据是版本号 2 且长路径截断位置异常。
- **只有 CustomDestinations**：应用只用自定义分类；判据是目录里只有 `.customDestinations-ms`，无自动目标文件。
- **UWP 应用 AppID**：与包族名关联的哈希；判据是 16 位值在传统映射表里查不到且条目路径指向 `\WindowsApps\` 或应用数据目录。
- **Explorer 升级换 AppID**：同一机器出现两个 Explorer AppID；判据是两个文件都含大量文件夹路径且时间跨度覆盖系统升级点。
- **漫游/重定向 profile**：痕迹在服务器侧；判据是本地 `Recent` 几乎是空目录但 `NTUSER.DAT` 里 `Shell Folders` 指向 UNC。
- **清理工具只清 LNK**：`Recent\*.lnk` 被删而 `AutomaticDestinations` 完好；判据是 LNK 数量与 DestList 条目数严重不匹配。
- **文件被重写为空壳**：CFB 头还在但流表为空；判据是文件大小骤降且 `$UsnJrnl` 有 `DATA_TRUNCATE`。
- **跳转列表被策略关闭**：`NoRecentDocsHistory=1`；判据是文件长期不更新，条目时间为陈旧的同一天。
- **同名文件多用户**：同一 AppID 在多个 SID 下都有；判据是路径前缀不同，必须按 SID 分组统计。
- **容器被清空但保留**：`DestList` 只剩 12 字节头、数字流全删；判据是文件大小 KB 级且头部条目数为 0。
- **路径被截断到 260 字符**：长路径只剩前半段；判据是末尾无扩展名，而条目内 LNK 的 `CommonPathSuffix` 仍完整。

## 工具与脚本模板

- `olefile`（Python 库）：列流、读流、解析目录项，最小依赖的解析入口。
- `7z l file.automaticDestinations-ms`：不装解析库时快速看流名与大小。
- `JLECmd.exe -f <file> --csv out --dt`：单文件解析，输出 AppID、路径、访问时间、计数。
- `JLECmd.exe -d <dir> --csv out --dt --nl`：批量解析整个 `AutomaticDestinations` 目录。
- `pylnk3`：把条目流里的 LNK 片段当标准快捷方式解析，拿 `LinkInfo` 与 `ExtraData`。
- `libfwsi`/`fwsiinfo`：解析 Shell Item 列表，还原目录层级。
- `strings -el <file>`：抓 UTF-16LE 路径，快速确认哪个应用在列。
- `ShellBagsExplorer`/`SBECmd`：解析 `UsrClass.dat` 的 BagMRU，补"浏览过"的语义。
- `plaso`/`log2timeline` 的 `winjumplist` 解析器：把跳转列表并入统一时间线。
- `MFTECmd`：解析 `$MFT` 与 `$UsnJrnl`，为雕复提供记录号与删除时间。
- `photorec`/`scalpel`：按 CFB 头签名做通用雕复，适合文件已被删除的场景。
- `fsutil file queryextents`：在线看文件实际占用区段，判断是否被稀疏/重写。
- `PECmd.exe -d <Prefetch目录> --csv`：交叉验证 AppID 对应进程确实执行过，补足"打开过文件"到"运行过程序"的一环。
- `RECmd.exe -d <hive> --csv`：批量读 `NTUSER.DAT` 的 `Shell Folders`、`Advanced\Start_TrackDocs` 与策略键。
- `xxd -l 16 file`：两秒确认 CFB 签名，避免对损坏文件跑完整解析。
- `MFTECmd -f '$MFT' --csv`：导出跳转列表文件自身的 MFT 记录，确认最后写入时间与记录号。

```python
#!/usr/bin/env python3
# 依赖：olefile（pip install olefile）。列出流、读 DestList 头部、定位条目内的 LNK 头。
import struct, sys, re
import olefile

LNK_SIG = bytes.fromhex("4C0000000114020000000000C000000000000046")

def guess_destlist_version(raw):
    if len(raw) < 12:
        return None
    ver, total, pinned = struct.unpack_from("<3I", raw, 0)
    return ver, total, pinned

def main(path):
    ole = olefile.OleFileIO(path)
    streams = ["/".join(s) for s in ole.listdir()]
    print(f"[*] {path}")
    print(f"[*] streams: {streams}")
    if ole.exists("DestList"):
        raw = ole.openstream("DestList").read()
        print(f"[*] DestList size={len(raw)}")
        ver, total, pinned = guess_destlist_version(raw)
        print(f"[*] version={ver} entries={total} pinned={pinned}")
        # 粗定位：从 0x20 起扫 UTF-16LE 可打印串，作为路径候选
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw[0x20:]):
            txt = m.group().decode("utf-16-le", "ignore")
            if "\\" in txt or ":" in txt:
                print(f"    path_candidate@{m.start()+0x20:#x}: {txt}")
    # 不论流是否还存在，都在原始字节里找 LNK 头（被删条目仍可能命中）
    blob = open(path, "rb").read()
    for m in re.finditer(re.escape(LNK_SIG), blob):
        print(f"[*] lnk_header@{m.start():#x}")
    ole.close()

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析出的路径是乱码 | DestList 版本前缀长度猜错 | 用 UTF-16LE 扫描反推前缀，再回读字段 |
| 条目数比数字流多 | 有删除但流未回收 | 搜 LNK 签名雕复，不要只信目录项 |
| 访问时间比 LNK 晚很多 | 一个是应用打开，一个是资源管理器打开 | 两者并列展示，不互相修正 |
| `7z l` 列不出流 | 文件不是 CFB 或已被加密 | 先看 8 字节签名，再考虑雕复 |
| AppID 查不到 | 映射表过旧或 UWP 应用 | 用任务栏固定项属性反查，或标注未知 |
| 目标路径缺盘符 | 只解析了 `LinkInfo` 的一部分 | 组合 `VolumeID` + `LocalBasePath` + `CommonPathSuffix` |
| CustomDestinations 没有时间 | 结构本身不含时间戳 | 只用文件系统时间做粗定位 |
| 时间线整体偏移数小时 | 把 FILETIME 当本地时间 | 统一按 UTC 存，展示时转换 |
| 文件名 AppID 与任务栏固定项不一致 | 应用升级或存在多个 AppID | 两处都记录并标注映射依据 |
| 条目流里解析出多个 LNK 头 | 属性存储内部也含 LNK 结构 | 以流起始后的第一个 LNK 头为准 |

- 验证：`olefile.listdir()` 必须能列出 `DestList` 与至少一个数字流，且流大小之和接近文件大小，才算容器结构完好。
- 验证：DestList 头部 `entries` 数与实际数字流数的差值，必须能与"雕复出的孤儿 LNK 数"对上，才算删除判据成立。
- 验证：解析出的目标路径必须能通过"父目录在 Shell Item 列表中存在"的交叉检查，孤立字符串不算有效路径。
- 验证：`LastModified` 必须晚于目标文件的创建时间、早于取证时间，出现时间倒流说明字段读错。
- 验证：同一目标在 `Recent\*.lnk` 与 DestList 中都出现时，两条记录的时间差应在可解释范围内（例如数秒到数分钟），否则说明其中一个被篡改或解析错位。
- 验证：条目内 LNK 的 `LinkInfo` 卷序列号必须与 `VolumeId` 指向的卷一致，不一致说明条目被跨机拷贝或拼装。
- 验证：`AccessCount` 单调不减，若同一 `ObjectId` 在后一次解析中变小，说明文件被回滚或伪造。

## 进阶方向

- 写一个版本自适应的 DestList 解析器：用"路径字符串偏移反推前缀长度"替代按版本硬编码，解决 v1/v2/v3 混用问题。
- 研究迷你流的雕复：小于 4096 字节的条目流在迷你 FAT 里链式存放，删除后被复用的概率高，需要量化"多久之后不可恢复"。
- 把 DestList 的 ObjectId（NTFS 文件引用）与 `$MFT` 记录号直接关联，实现"跳转列表条目 → 具体 MFT 记录 → 文件内容"的一条链。
- UWP 应用 AppID 的生成规律：从包族名到 16 位 AppID 是否存在可复现的推导，能大幅减少映射表依赖。
- 与 `ActivitiesCache.db`（Timeline）的联合分析：两者都记录用户活动，但一个按应用、一个按时间窗，合并后能补足跳转列表被清理的缺口。
- 量化清理工具的覆盖范围：对常见"隐私清理"工具做实验，统计它们是否处理 `CustomDestinations`、是否触发 `DATA_TRUNCATE`，形成可引用的对抗表。
- DestList 校验算法复现：若能算出与文件一致的校验值，就能判断条目是否被人工伪造（CTF 出现过伪造访问记录的题）。
- 迷你流复用实验：构造小于 4096 字节的条目流并删除，测后续写入多久覆盖，给出"删除后再写多少条即不可恢复"的阈值。
- 与 `ActivitiesCache.db` 的活动 ID 对齐：两套记录都含目标路径，交叉后能补出跳转列表被清理的时间窗。

## 参考来源

- MS-CFB：Compound File Binary File Format https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/ （访问于 2026-12-13）
- MS-SHLLINK：Shell Link (.LNK) Binary File Format https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/ （访问于 2026-12-13）
- Microsoft Learn：Taskbar Extensions / Jump Lists https://learn.microsoft.com/en-us/windows/win32/shell/taskbar-extensions （访问于 2026-12-13）
- EricZimmerman/JLECmd 项目（含 AppID 映射表）https://github.com/EricZimmerman/JLECmd （访问于 2026-12-13）
- olefile 项目 https://github.com/decalage2/olefile （访问于 2026-12-13）
- pylnk3 项目 https://github.com/strayge/pylnk3 （访问于 2026-12-13）
- libyal/libfwsi（Shell Item 解析）https://github.com/libyal/libfwsi （访问于 2026-12-13）
- plaso 项目（`winjumplist` 解析器）https://github.com/log2timeline/plaso （访问于 2026-12-13）
