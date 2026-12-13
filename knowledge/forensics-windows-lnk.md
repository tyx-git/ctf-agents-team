---
title: "CTF Forensics - Windows LNK 快捷方式结构与时间戳伪造判据"
categories: ["forensics"]
topics:
  - "ShellLinkHeader 0x4C 定长头与 LinkFlags 位掩码"
  - "LinkInfo/VolumeID/CommonPathSuffix 的目标路径还原"
  - "LinkTargetIDList 与 Shell Item 类型编码"
  - "ExtraData 签名块（Tracker/Darwin/Environment/PropertyStore）"
  - "LNK 三时间戳与 MFT/USN 交叉证伪"
signals:
  - "文件前 4 字节 4C 00 00 00，0x04 起为 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46"
  - "十六进制出现 1F 50 E0 4F D0 20 EA 3A 69 10 A2 D8 08 00 2B 30 30 9D（我的电脑 GUID）"
  - "字符串区出现 powershell -enc / cmd.exe /c start / wmic process call create"
  - "文件位于 C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
  - "lnkinfo 输出 MachineID 与题面给出的主机名不一致"
  - "文件大小 300–1200 字节且无图标资源，扩展名为 .lnk"
  - "header 三个 FILETIME 完全相等，但与该文件自身 $SI 创建时间矛盾"
  - "ExtraData 中出现 0xA0000003（TrackerDataBlock）与 0xA0000006（Darwin）签名"
load_when: "题目给出 .lnk 文件、启动项/USB 痕迹，或需要用快捷方式还原目标路径、判断时间戳是否被伪造时加载"
---

# CTF Forensics - Windows LNK 快捷方式结构与时间戳伪造判据

> **适用版本**：Windows XP SP3 – Windows 11 24H2；76 字节头自 Windows 2000 未变，Win7 起 TrackerDataBlock 普及，Win10 起 `0xA000000C`(VistaAndAboveIDList) 与 PropertyStore 块常见
> **最后更新**：2026-12-13
> **覆盖**：定长头字段偏移、LinkFlags 语义、路径三级还原、ExtraData 全块表、时间戳证伪链、恶意 LNK 载荷提取
> **参考**：MS-SHLLINK、MS-SHLLINK Shell Item 扩展、liblnk/libfwsi、LECmd、pylnk3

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

- 看到前 4 字节 `4C 00 00 00` 且 0x04 起 16 字节为 `01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46`，说明这是 MS-SHLLINK 标准 ShellLink（CLSID `00021401-0000-0000-C000-000000000046`），可直接按本文偏移解析。
- 看到 `4C 00 00 00` 但 0x04 的 CLSID 不是上述值，说明是 `.url`（Internet Shortcut，文本 `[InternetShortcut]`）或第三方格式，别浪费时间套 LNK 结构。
- 看到文件头偏移 0x14 的 LinkFlags 第 0 位（`HasLinkTargetIDList`）为 1，说明头后紧跟 `IDListSize(u16)` + ItemID 列表，跳过它才能到 LinkInfo。
- 看到 LinkFlags 第 1 位（`HasLinkInfo`）为 1 且 LinkInfoHeaderSize≥0x24，说明存在 Unicode 版 `LocalBasePathOffsetUnicode`/`CommonPathSuffixOffsetUnicode`，纯 ANSI 解析会截断中文/长路径。
- 看到 LinkFlags 全部为 0x02（仅 HasLinkInfo），说明这是 Windows 自动生成的最小 LNK，没有描述、相对路径、参数，通常来自"发送到"-类动作而非手工构造。
- 看到 ExtraData 区出现 `03 00 00 A0`（小端 0xA0000003），说明存在 TrackerDataBlock，其中含创建该链接的 NetBIOS 机器名与 droid 卷/文件 ID，是跨机器传播的关键证据。
- 看到 `0xA0000006`（DarwinDataBlock），说明该链接指向 MSI 安装产物，块内 16 字节 Darwin data 可反查产品/组件 GUID。
- 看到字符串区（UTF-16LE）出现 `\\` 与卷标组合，说明目标是 UNC 共享路径，LinkInfo 中应当有 `CommonNetworkRelativeLink` 段，路径需拼接 `NetName + CommonPathSuffix`。
- 看到 LNK 自身位于 `Startup`、`Start Menu`、`Recent`、`Quick Launch` 四个目录之一，说明它的存在本身即"被执行/被访问意图"的证据，不需要证明用户双击。
- 看到 header 三个时间戳全为 0，说明目标位于可移动介质或网络卷（FAT/UNC 无完整时间），不是伪造痕迹，别误判。
- 看到 header 三时间戳互不相同（创建<修改<访问），说明由 Win7 之前的系统写入或经工具改写；Win7+ 正常生成的 LNK 三者通常全部等于目标的最后写入时间。
- 看到 header 的 WriteTime 晚于该 LNK 文件自身 `$SI` 创建时间，说明时间被后置篡改（先创建文件，再把 header 时间改成未来），这是最强的伪造判据。
- 看到文件尾部有 `00 00 00 00` 结束标记之前的块长度与实际不符（块 size 字段 > 剩余字节），说明文件被截断或手工拼接，后续字段解析必须加边界检查。

- 看到 LinkFlags 有 `HasLinkInfo` 但 LinkInfo 解析出空 LocalBasePath → 下一步读 `CommonPathSuffix` 与 IDList 的末项拼路径，而不是直接报"无目标"。
- 看到 header 的 FileSize 与目标文件实际大小不符 → 下一步用 `$MFT` 找该路径在题给时间点的大小，判断 LNK 是"指向已被替换的文件"还是"手工构造"。
- 看到 TrackerDataBlock 的 MachineID 与题面主机名不同 → 下一步把 MachineID 当"来源机"，在镜像里搜该名字（`$MFT`、`UsnJrnl`、注册表 `ComputerName`），确认是否 U 盘携带。
- 看到 arguments 字段非空且含 `-enc`/`-e`/Base64 串 → 下一步先 Base64 解码再判断编码层数（UTF-16LE 常见），不要先怀疑加密。
- 看到 IDList 里出现 `2F`（卷项）且带 4 字节卷序列号 → 下一步用该序列号去 `MountedDevices`、`USBSTOR` 交叉定位物理设备。
- 看到 LNK 大小 >2 KB 且含 `0xA0000009`（PropertyStore）→ 下一步用 LECmd 的 `-x` 导出 XML 看属性键，可能有网络主机名、MAC、卷 GUID。
- 看到题目给了多个 LNK → 下一步按 header WriteTime 排序成时间线，再用 IDList 根 GUID 判断是"我的电脑"还是"网络位置"，两类路径语义完全不同。

**按序补测清单（命中即止）**

1. `file` + `xxd -l 128` 确认 magic 与 CLSID，排除 `.url`/`.ico` 伪装。
2. `lnkinfo`/`LECmd` 一把梭跑完，先拿到 Human Readable 的路径、参数、机器名。
3. 若路径为空，改用 IDList 逐项解析（`lnkinfo -v` 会打印每个 Shell Item 的 type 与名字）。
4. 若时间戳可疑，取包含该 LNK 的目录 `$MFT` 记录，比较 `$SI`/`$FN` 两套时间。
5. 若参数可疑，复制字符串区到 `strings -el` 输出里找完整命令行（参数可能被拆在多个块）。
6. 若涉及"是否插入过 U 盘"，转向 UsrClass.dat 的 Shellbag 卷项与 `USBSTOR`，LNK 只作辅助。

## 核心知识点

### ShellLinkHeader：0x4C 字节定长头

| 偏移 | 字段 | 长度 | 取证含义 |
| --- | --- | --- | --- |
| 0x00 | HeaderSize | 4 | 恒为 `4C 00 00 00`，唯一的"这是 LNK"硬判据 |
| 0x04 | LinkCLSID | 16 | `00021401-0000-0000-C000-000000000046` |
| 0x14 | LinkFlags | 4 | 决定后续可选段是否存在与顺序 |
| 0x18 | FileAttributes | 4 | 目标文件属性位（0x10 目录、0x20 归档、0x01 只读） |
| 0x1C | CreationTime | 8 | FILETIME，目标创建时间 |
| 0x24 | AccessTime | 8 | FILETIME，目标访问时间 |
| 0x2C | WriteTime | 8 | FILETIME，目标修改时间，最常被伪造 |
| 0x34 | FileSize | 4 | 目标文件大小，>4 GB 时为 0（须看 IDList/实际文件） |
| 0x38 | IconIndex | 4 | 图标索引 |
| 0x3C | ShowCommand | 4 | 1 普通窗口、3 最大化、7 最小化 |
| 0x40 | HotKey | 2 | 低字节为虚拟键码 |
| 0x42 | Reserved | 10 | 必须全 0，非 0 说明手工构造 |
| 0x4C | 起始 | - | 之后进入可选段序列 |
| - | - | - | - |

- FILETIME 为 100ns 自 1601-01-01 UTC 的计数，转 Unix 秒：`(ft - 116444736000000000) / 10000000`。
- `FileSize` 只有 32 位，Windows 对 ≥4 GiB 目标写 0，此时"大小异常"不是判据，须看 IDList 的 File Entry 项。
- `Reserved` 10 字节是 MS-SHLLINK 明确要求全 0 的唯一字段，脚本化生成器最常在这里露馅。
- 头部三时间在 Win7+ 的典型表现：三者相等且等于目标文件的 `$SI` 修改时间；不要拿"三者相等"当伪造判据。
- WinXP 时代创建的 LNK 常见 CreationTime 早于 WriteTime，符合当时 Shell 的取值习惯。
- trait：`FileAttributes & 0x10` 为真表示目标是目录，此时 LinkInfo 里通常没有 FileSize，别拿 0 当"空文件"。
- ShowCommand 常被忽略：值为 7（最小化）多见于"开机自启隐藏窗口"的恶意 LNK。
- 头之后若 HasLinkTargetIDList=1，顺序固定为 `IDList → LinkInfo → StringData → ExtraData`，任何越序都是解析错位的第一嫌疑。

### LinkFlags 位掩码与可选段顺序

| 位 | 名称 | 存在时的段 |
| --- | --- | --- |
| 0 | HasLinkTargetIDList | 2 字节 IDListSize + ItemID 列表 + 2 字节终止符 |
| 1 | HasLinkInfo | LinkInfo 结构（含 VolumeID 与路径后缀） |
| 2 | HasName | DESCRIPTION StringData |
| 3 | HasRelativePath | RELATIVE_PATH StringData |
| 4 | HasWorkingDir | WORKING_DIR StringData |
| 5 | HasArguments | COMMAND_LINE_ARGUMENTS StringData |
| 6 | HasIconLocation | ICON_LOCATION StringData |
| 7 | IsUnicode | StringData 以 UTF-16LE 计数字符，否则 ANSI |
| 8 | ForceNoLinkInfo | 解析时忽略 LinkInfo（由 Shell 搜索策略决定） |
| 9 | HasExpString | 环境变量数据块（0xA0000001） |
| 12 | HasDarwinID | Darwin 数据块（0xA0000006） |
| 13 | RunAsUser | 以另一用户身份运行 |
| 15 | HasExpIcon | 图标环境变量块（0xA0000007） |
| 17 | RunWithShimLayer | 兼容性层，ShimDataBlock（0xA0000008） |
| 19 | EnableTargetMetadata | 目标元数据块（0xA0000009 PropertyStore） |
| 20 | DisableLinkPathTracking | 禁止链路跟踪，常见于手工构造 |
| 23 | AllowLinkToLink | 允许链接指向链接 |
| 25 | PreferEnvironmentPath | 优先环境变量路径 |
| 26 | KeepLocalIDListForUNCTarget | UNC 目标同时保留本地 IDList |

- 位 2–6 的 StringData 共享同一种编码：`CountCharacters(u16)` + 字符，UTF-16 时 u16 是**字符数**不是字节数，读成字节会整体偏移一半。
- 位 7（IsUnicode）在 Win2000+ 恒为 1；为 0 的 LNK 高度可疑（多为 9x 时代工具或脚本生成）。
- 位 20/23/26 这类"跟踪控制位"在正常系统生成的 LNK 里很少同时出现多个，出现组合即提示构造工具。
- 一段可直接跑的头部解析（依赖仅标准库）：

```python
import struct, datetime
d = open('suspect.lnk','rb').read()
hdrsize, = struct.unpack_from('<I', d, 0)
clsid = d[4:20]
flags, = struct.unpack_from('<I', d, 0x14)
attr, = struct.unpack_from('<I', d, 0x18)
def ft(v):
    return datetime.datetime(1601,1,1) + datetime.timedelta(microseconds=v//10) if v else None
ct, at, wt = (struct.unpack_from('<Q', d, o)[0] for o in (0x1c,0x24,0x2c))
print(hex(hdrsize), clsid.hex(), hex(flags), hex(attr), ft(ct), ft(at), ft(wt))
print([n for b,n in enumerate(['IDList','LinkInfo','Name','RelPath','WorkDir','Args','IconLoc','Unicode']) if flags>>b & 1])
```

- 位 0 为 0 时，0x4C 直接就是 LinkInfo（若有），很多脚本无条件跳过 `IDListSize` 导致后续全错。
- 位 1 与位 8 可同时为 1：`ForceNoLinkInfo` 表示"有 LinkInfo 但不要用它解析路径"，取证时应两份都取，比对差异。

### LinkInfo / VolumeID / CommonPathSuffix 路径还原

- LinkInfo 首 4 字节 `LinkInfoSize`，接着 `LinkInfoHeaderSize`（0x1C 或 0x24）、`LinkInfoFlags`、四个 Offset 字段。
- `LinkInfoFlags` 位 0（VolumeIDAndLocalBasePath）存在时，`VolumeIDOffset` 与 `LocalBasePathOffset` 有效。
- `LinkInfoFlags` 位 1（CommonNetworkRelativeLinkAndPathSuffix）存在时，`CommonNetworkRelativeLinkOffset` 与 `CommonPathSuffixOffset` 有效。
- 本地路径 = `LocalBasePath` + `CommonPathSuffix`；网络路径 = `NetName` + `CommonPathSuffix`。
- VolumeID 最小 0x11 字节：`VolumeIDSize(4)`、`DriveType(4)`、`DriveSerialNumber(4)`、`VolumeLabelOffset(4)`；`VolumeLabelOffset == 0x14` 时后面还有 `VolumeLabelOffsetUnicode`。
- `DriveType`：2 可移动、3 固定、4 网络、5 光驱、6 RamDisk；值 3 却出现在"U 盘取证"题里即为矛盾点。
- `DriveSerialNumber` 是小端 4 字节，与 `vol` 命令、`MountedDevices` 二进制值里的序列号同源，是最可靠的卷关联键。
- 卷标在 `VolumeLabelOffset` 处为 ANSI NUL 结尾字符串；中文卷标只能从 Unicode 偏移取。
- `CommonPathSuffix` 同样是 ANSI；Unicode 版本在 `CommonPathSuffixOffsetUnicode`，两处内容可能不一致（构造工具常只改一处）。
- 若 `LocalBasePath` 为空而 `CommonPathSuffix` 非空，说明该 LNK 由"相同卷内相对位置"生成，路径须靠 IDList 还原。
- 还原出的路径末尾可能出现 `\` 重复或 `..\`，说明目标已删除、Shell 用相对路径兜底。
- 比较 LinkInfo 路径与 IDList 路径是发现"路径被改写"的核心手法：二者不一致即是编辑痕迹。

### LinkTargetIDList 与 Shell Item 类型

- IDList 结构：`IDListSize(u16)` + 若干 ItemID + `TerminalID(0x0000)`；每个 ItemID 自身前 2 字节是长度（含长度字段），为 0 表示结束。
- 常见类型字节（ItemID 第 3 字节，即偏移 +2）：`0x1F` 根文件夹、`0x2F`/`0x20` 卷、`0x31`/`0x32` 文件或目录项、`0x40`/`0x41`/`0x42`/`0x43` 网络位置、`0x4C` 网络共享、`0x1F` 后的 GUID 决定根类型。
- 根 GUID：`20D04FE0-3AEA-1069-A2D8-08002B30309D` 我的电脑、`450D8FBA-AD25-11D0-98A8-0800361B1103` 我的文档、`645FF040-5081-101B-9F08-00AA002F954E` 回收站、`FDD39AD0-238F-46AF-ADB4-6C85480369C7` 文档库、`374DE290-123F-4565-9164-39C4925E467B` 下载。
- `0x31` 文件项布局：`大小(u16)`、`type=0x31`、`1 字节未知`、`FileSize(u32)`、`DOS 修改时间(u32)`、`属性(u16)`、偏移 0x0E 起为 8.3 短名（ANSI、NUL 结尾），0x2E 起为扩展块。
- 扩展块版本 3/7/8/9：版本 ≥7 带创建时间与访问时间（FAT 编码），版本 9 额外带 4 字节长度前缀的 UTF-16 长名与 NTFS 文件引用号。
- FAT 时间编码：`日期 = (v>>16)&0xFFFF`、`时间 = v&0xFFFF`；秒只有 2 秒精度，`(t&0x1F)*2`，与 FILETIME 对不齐是正常的。
- `0x2F` 卷项内含卷标（ASCII 或 UTF-16）与 4 字节卷序列号，Shellbag 与 LNK 的卷序列号可交叉验证同一设备。
- `0x4C` 网络共享项含 UNC 服务器名与共享名，是"访问过哪个共享"的直接证据。
- 手工构造的 LNK 常在 IDList 里留下 `0x00` 填充或长度与内容不符，逐项长度求和必须等于 `IDListSize`，不等即伪造/损坏。
- 目录项（0x31 且属性含 0x10）的扩展块会带"已知文件夹"标识，可用于判断目标是否为系统目录。

### ExtraData 签名块

| 签名（小端字节） | 名称 | 关键内容 |
| --- | --- | --- |
| `01 00 00 A0` | EnvironmentVariableDataBlock | 环境变量展开前后的目标路径（各 260 字节） |
| `02 00 00 A0` | ConsoleDataBlock | 控制台字体/缓冲区，证明目标为控制台程序 |
| `03 00 00 A0` | TrackerDataBlock | MachineID(16 字节 NetBIOS 名) + droid 卷/文件 ID |
| `04 00 00 A0` | ConsoleFEDataBlock | 代码页 |
| `05 00 00 A0` | SpecialFolderDataBlock | 特殊文件夹 ID + 偏移 |
| `06 00 00 A0` | DarwinDataBlock | 16 字节 Darwin data + Unicode 名，指向 MSI 组件 |
| `07 00 00 A0` | IconEnvironmentDataBlock | 图标路径的环境变量版本 |
| `08 00 00 A0` | ShimDataBlock | 兼容性层名称（如 `WIN95`、`WINXPSP3`） |
| `09 00 00 A0` | PropertyStoreDataBlock | 序列化属性存储，含 System.ItemPathDisplay 等键 |
| `0B 00 00 A0` | KnownFolderDataBlock | 已知文件夹 GUID + 偏移 |
| `0C 00 00 A0` | VistaAndAboveIDListDataBlock | 仅 Vista+ 使用的完整 IDList 副本 |
| `00 00 00 00` | TerminalBlock | 结束标记，其后不应再有内容 |

- 每个块结构固定为 `BlockSize(u32)` + `Signature(u32)`，`BlockSize` 含自身 8 字节；遇到 `BlockSize < 8` 立即停止，防死循环。
- TrackerDataBlock 的 `Length` 字段（偏移 +8）恒为 0x60（96），`Version` 恒为 0；`MachineID` 为 16 字节，不足补 `\x00`。
- droid 三对 ID：`DroidVolumeID`/`DroidFileID`、`DroidBirthVolumeID`/`DroidBirthFileID`，是 64 位对象 ID，可跨重命名跟踪同一文件。
- PropertyStore 块常被忽略却信息最多：网络目标场景下可带主机名、共享名，部分工具把其中的网络属性展示为 MAC 地址，须按属性键判断，不能当定论。
- `0xA0000001` 环境变量块在同一 LNK 里可出现两次（ANSI + Unicode），伪造者常只改其一。
- `0xA000000C` 块是 Vista+ 的 IDList 副本，若与位 0 的主 IDList 不同，说明文件被跨版本工具改写过。
- 块顺序不固定，但 `TerminalBlock` 必须最后；遍历到文件尾仍有剩余字节（且不是全 0 填充）说明附加了隐藏数据，值得 `binwalk`。
- 部分恶意样本把 shellcode/PE 追加在 TerminalBlock 之后，LNK 本身仍能正常打开，这是"附加载荷型 LNK"的判据。

### 字符串区与载荷字段

- StringData 顺序固定：DESCRIPTION → RELATIVE_PATH → WORKING_DIR → COMMAND_LINE_ARGUMENTS → ICON_LOCATION，缺位由 LinkFlags 决定，不能跳读。
- `COMMAND_LINE_ARGUMENTS` 是武器化 LNK 的核心：常见 `powershell.exe -nop -w hidden -enc <base64>`，Base64 解出后多为 UTF-16LE 明文。
- 仅取参数不含目标程序会误判，完整命令行 = `LinkInfo 路径` 或 `RELATIVE_PATH` + `WORKING_DIR` + 参数。
- 相对路径以 `..\..\` 开头是正常现象（相对 LNK 所在目录），不等于路径遍历攻击。
- `ICON_LOCATION` 指向不存在的文件是常见伪装特征（想显示成 PDF/文档图标）。
- 描述字段偶尔藏 flag：字符串区是 UTF-16LE，`strings -el` 最省事，别用默认 `strings`。
- 参数中的 Base64 可能再套一层十六进制或 `-bxor`，看 `powershell` 的参数决定解码顺序。
- `cmd.exe /c start "" "\\share\a.pdf" && ...` 这种拼接说明 LNK 被用作横向移动的"诱饵 + 执行"载体。

```bash
# 提取字符串区并把 Base64 参数解码
strings -el suspect.lnk | sed -n '1,40p'
python3 - <<'PY'
import re, base64
s = open('suspect.lnk','rb').read().decode('utf-16-le', 'ignore')
blob = re.findall(r'[A-Za-z0-9+/=]{60,}', s)
for b in blob:
    try: print(base64.b64decode(b + '='*(-len(b)%4)).decode('utf-16-le','ignore'))
    except Exception: pass
PY
```

### 时间戳伪造判据

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 正常生成 | 三时间相等且 = 目标 `$SI` 修改时间 | 直接采信，作为访问时间线 |
| 头时间全 0 | 目标在 FAT/UNC/可移动介质 | 改看 LNK 自身 `$MFT` 与目录时间 |
| 时间晚于 LNK 文件创建时间 | 逻辑不可能（文件先存在后才写入时间） | 判定篡改，取 `$FN` 与 `$UsnJrnl` 反推真实时间 |
| 三时间互异且跨度大 | 9x/XP 生成或多工具改写 | 比对 IDList 中 FAT 时间，二者应互相接近 |
| 时间戳精确到整秒/整分 | 脚本 `os.utime` 或模板复制 | 结合 Reserved 非 0、块长度异常判定构造 |
| 时间晚于题给调查截止时间 | 机器时钟回拨或伪造 | 用 `$UsnJrnl` 的 USN 单调序与日志服务时间校正 |

- 最强证伪链：`LNK header.WriteTime` > `LNK 文件 $SI.CreationTime` 且 > `目录 $SI.ModificationTime`，三者同时被突破需要改多处元数据，现实中少见。
- 次强链：`$FN`（文件名字段）时间由内核在创建时写死，用户态工具改 `$SI` 不会同步 `$FN`，两者不一致即伪造。
- 若卷启用了 USN Journal，`$UsnJrnl` 中该文件的 `FILE_CREATE` 记录时间戳可作为独立第三方证据。
- 复制粘贴 LNK（如从 U 盘拷到桌面）会保留 header 内容但重置 `$SI`，此时"三时间很旧、文件很新"是正常传播痕迹，不是伪造。
- Windows 对 LNK 的 header 时间刷新策略：目标文件被修改且链接被再次解析时才更新，因此"时间偏旧"本身不构成异常。
- 用 `LECmd -q` 输出 CSV 时同时导出 `Source created/modified` 与 `Target created/modified`，两列对比是做题最快的伪判定。

## 攻击链与解题流程

### Step 1 确认容器格式与基本字段

**目的**：排除 `.url`/`.ico`/自定义格式，拿到 flags、目标属性、三时间，建立解析基线。
**命令**：`xxd -l 96 suspect.lnk; lnkinfo suspect.lnk | sed -n '1,60p'; exiftool -a -G1 suspect.lnk`
**失败分支**：若 `HeaderSize != 0x4C`，改用 `file` + `binwalk` 判定是否为 RAR/ZIP 内嵌或 PE 头伪装；若是 `.url` 文本，直接 `cat` 读 `URL=`。

### Step 2 还原目标路径（三级取一）

**目的**：得到可核对的绝对路径，作为后续 MFT/USN 检索键。
**命令**：`lnkinfo -v suspect.lnk | grep -Ei 'LocalBasePath|CommonPathSuffix|NetName|RelativePath|WorkingDir'`；空则 `python3 -c "import pylnk3,sys;print(pylnk3.parse('suspect.lnk').path)"`
**失败分支**：LinkInfo 全空 → 解析 IDList（`lnkinfo -v` 的 `Item IDs` 段）按类型拼路径；仍空 → 用 `0xA000000C` 副本 IDList；再空则从 `$MFT` 搜该 LNK 同目录下最近创建的目标文件反推。

### Step 3 提取命令与载荷

**目的**：拿到完整命令行，确认是否武器化（`-enc`、隐藏窗口、远程 URL）。
**命令**：`strings -el suspect.lnk | grep -Ei 'powershell|cmd|mshta|rundll32|http'`；对上一步 Base64 用给定脚本解码。
**失败分支**：字符串被拆断 → 按 StringData 的 `CountCharacters` 精确切片重拼；出现 `0xA0000009` 块 → 用 `LECmd -x` 导 XML 读属性；仍无 → 检查 TerminalBlock 之后的追加数据（`binwalk suspect.lnk`）。

### Step 4 时间线交叉验证

**目的**：判断 header 时间可信度，把 LNK 放进"创建/放置/执行"三段时间线。
**命令**：`icat -f ntfs image.dd <mft_no> > lnk.mft; istat -f ntfs image.dd <mft_no>`；`fls -f ntfs -rp image.dd | grep -i '\.lnk$'`
**失败分支**：镜像无 `$MFT` 可读（分区表损坏）→ 用 `mmls` 找分区起点手工偏移；若只有 LNK 单文件，用 `$FN` 不可得，退化为"header 时间 vs 题面事件时间"的区间判断，并在结论中标注证据等级。

### Step 5 落点与归属

**目的**：回答"谁放的、放哪、指向什么"，形成可交付结论。
**命令**：`grep -a -i '<MachineID>' /cases/*/MFT_dump.txt`；`python3 -m regipy.dump -o out UsrClass.dat` 后查 Shellbag 卷序列号
**失败分支**：MachineID 查不到 → 转查 `USBSTOR`/`MountedDevices` 的卷序列号；卷序列号也对不上 → 结论降级为"目标路径 + 时间"，不再断言来源机器。

## 常见变体与绕过

- **附加载荷型**：TerminalBlock 之后追加 PE/shellcode，LNK 仍可正常打开；判据是文件尾存在 `MZ` 且 `BlockSize` 求和小于文件实际长度。
- **Unicode/ANSI 双写不一致**：同一路径两处编码不同；判据是 `LocalBasePath` 与 `LocalBasePathOffsetUnicode` 解出的字符串长度或内容不同。
- **伪装图标型**：`ICON_LOCATION` 指向 `%SystemRoot%\system32\shell32.dll` 且 `ShowCommand=7`；判据是图标索引落在 PDF/Word 图标区间而目标为 `cmd.exe`。
- **零时间戳型**：header 三时间全 0；判据是与同目录其它 LNK 对比，仅此文件为 0（同卷其它文件正常）说明手工清零。
- **Reserved 非零型**：0x42–0x4B 非全 0；判据是 `xxd -s 0x40 -l 16` 出现非零且 LinkFlags 组合异常。
- **IDList 长度不闭合**：各项长度之和 ≠ `IDListSize`；判据是解析器报 "invalid item size" 或末项越过边界。
- **双 IDList 分歧**：`0xA000000C` 与主 IDList 指向不同目录；判据是两者末项名字不同，常见于"改指向"的钓鱼样本。
- **ForceNoLinkInfo 型**：LinkFlags 位 8 置位，LinkInfo 存在但被忽略；判据是 `lnkinfo` 显示的路径与手工读 LinkInfo 的路径不一致。
- **网络目标 + 本地 IDList**：位 26 置位，同时存在 UNC 与本地缓存路径；判据是 `NetName` 非空且 `LocalBasePath` 非空，说明该文件曾被缓存打开。
- **同名多份型**：Recent 目录下多个 LNK 指向同一路径不同参数；判据是 `WriteTime` 相同而 `COMMAND_LINE_ARGUMENTS` 不同，通常是批量投递。

## 工具与脚本模板

- `lnkinfo -v <file>`：liblnk 自带，逐字段打印 header、LinkInfo、每个 ItemID 类型与名字，`-v` 才有 IDList 细节。
- `LECmd.exe -f <file> --csv out --csvf lnk.csv`：Eric Zimmerman 工具，输出含 MachineID、Darwin、PropertyStore 的宽表，`-q` 静默。
- `LECmd.exe -d <dir> --csv out --csvf all.csv`：递归目录，适合一次性处理整台机器所有 LNK。
- `pylnk3 parse <file>`：纯 Python，可脚本化批量取 `path`、`arguments`、`work_dir`。
- `LnkParse3 -f <file>`：另一套 Python 实现，对畸形样本容错更好，适合交叉验证。
- `exiftool -a -G1 <file>`：快速看 `Create Date`/`Modify Date` 与部分 ExtraData 摘要。
- `xxd -s 0x4c -l 64 <file>`：肉眼确认 IDListSize 与第一个 ItemID 类型字节。
- `strings -el <file>`：UTF-16LE 字符串，是取命令行最快的一招（务必带 `-el`）。
- `binwalk -e <file>`：查 TerminalBlock 后的追加载荷与内嵌压缩流。
- `fls -f ntfs -rp image.dd | grep -i lnk`：在镜像里定位全部 LNK 及其 inode 号（`$MFT` 记录号）。
- `istat -f ntfs image.dd <inode>`：读该 LNK 的 `$SI`/`$FN` 两套时间与 resident 数据。
- `icat -f ntfs image.dd <inode> > out.lnk`：从镜像提取单个 LNK，绕开被删除但仍可读的路径。

```python
# 最小可用：批量扫目录下所有 LNK，输出 目标路径/参数/MachineID/三时间
# 依赖：pip install pylnk3（仅标准库 + pylnk3）
import glob, struct, datetime, pylnk3
def ft(v):
    return (datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=v//10)).isoformat() if v else ''
for p in glob.glob('**/*.lnk', recursive=True):
    d = open(p,'rb').read()
    if d[:4] != b'L\x00\x00\x00':
        continue
    ct, at, wt = (struct.unpack_from('<Q', d, o)[0] for o in (0x1c,0x24,0x2c))
    try:
        lnk = pylnk3.parse(p)
        path, args, wd = lnk.path, getattr(lnk,'arguments',''), getattr(lnk,'work_dir','')
    except Exception:
        path = args = wd = ''
    print(p, '|', path, '|', args, '|', wd, '|', ft(ct), ft(wt))
```

- 依赖说明：`pylnk3` 负责路径与参数，标准库 `struct` 负责头部时间，两者互补；畸形样本 `pylnk3` 抛异常时仍能输出时间字段。
- 批量跑完务必按 `wt` 排序再看，否则时间线会被目录遍历顺序打乱。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析出的路径只有盘符 `C:\` | 只读了 `LocalBasePath`，漏拼 `CommonPathSuffix` | 两段拼接后再判断，必要时取 Unicode 偏移 |
| 参数全是乱码 | 按 ANSI 读 UTF-16 字段 | 先看 LinkFlags 位 7，再决定按 `utf-16-le` 解码 |
| 三时间看起来"同年同月同日"但差 8 小时 | FILETIME 是 UTC，工具按本地时区渲染 | 统一转 UTC 再比对，题目要求本地时间时再偏移 |
| `IDListSize` 与实际长度不符 | 文件被截断或 IDList 含 `0x00` 填充 | 逐项求长度并加总，不一致即停止深解析 |
| MachineID 为空串 | 该 LNK 由非 Windows 工具生成或块被清零 | 转看 PropertyStore 块与 `$MFT` 归属 |
| 卷序列号对不上任何设备 | 序列号被格式化/克隆改动 | 用卷标 + `DriveType` + Shellbag 组合定位 |
| `lnkinfo` 与 `LECmd` 结果不同 | 两者对 `ForceNoLinkInfo`/畸形块处理策略不同 | 以“能自洽解释全部字节”的那份为准，并记录差异 |
| 时间晚于调查截止时间 | 系统时钟回拨或时间被后置写入 | 用 USN 单调序与日志服务时间校正，不要直接采信 |

- 验证：`header.WriteTime` 与该 LNK 文件自身 `$MFT $SI` 创建时间比较，若前者更晚，才算证明伪造。
- 验证：LinkInfo 路径与 IDList 末项名字完全一致，才算路径还原成功；不一致时必须给出两种解释之一。
- 验证：`BlockSize` 逐个累加恰好落在 TerminalBlock 之后，才算 ExtraData 解析完整。
- 验证：Base64 解码结果能重新编码回原串，才排除"多解"误读。
- 验证：MachineID 能在镜像其它位置（注册表 `ComputerName`、`$UsnJrnl`）复现，才算归属成立。
- 验证：时间线中每个 LNK 的 `$SI` 创建时间不早于其所在目录的 `$SI` 修改时间，否则说明目录时间被动过。

## 进阶方向

- 用 Windows 自身 `IShellLink` COM 重新生成 LNK（`WScript.Shell.CreateShortcut`），对比字节级差异，建立"系统生成 vs 脚本生成"的指纹库，可从 Reserved、块顺序、卷标编码三处区分。
- 研究 `0xA0000009` PropertyStore 的序列化格式（Serialized Property Store），把属性键与 `System.ItemPathDisplay`、`System.DateModified` 对齐，验证它是否独立于 header 时间。
- 对 `$UsnJrnl` 与 LNK 做联合时间线：USN 记录没有时间戳，需用 `$MFT` 序号与 `$LogFile` 事务序推算，检验"LNK 被复制而非生成"的假设。
- 收集 Windows 7/10/11 三版本对同一目标生成的 LNK，测量 header 三时间与 `FileSize` 的取值规律，做版本判别器。
- 探索 LNK 作为横向移动载体的检测：`ShowCommand=7` + `-w hidden` + `\\share\` 目标三特征共现率，构造事件日志（4688）关联。
- 畸形 LNK 的解析器差异（liblnk/pylnk3/LnkParse3/Windows Shell）可作为"反取证"研究方向：找出让 Shell 正常打开但解析库报错的构造。
- 研究 `0x4C` 网络共享项与 SMB 会话的对应关系，把 LNK 证据接到网络流量侧（见 SMB/Kerberos 流量取证）。

## 参考来源

- Microsoft, MS-SHLLINK: Shell Link (.LNK) Binary File Format（访问于 2026-12-13）
- Microsoft, [Shell Link Extensions / Shell Item 规范入口](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/)（访问于 2026-12-13）
- libyal, [liblnk：Windows 快捷方式文件格式库与文档](https://github.com/libyal/liblnk)（访问于 2026-12-13）
- libyal, [libfwsi：Windows Shell Item 格式库](https://github.com/libyal/libfwsi)（访问于 2026-12-13）
- Eric Zimmerman, [LECmd：LNK 取证解析器](https://github.com/EricZimmerman/LECmd)（访问于 2026-12-13）
- strozfriedberg, [pylnk3：Python LNK 解析库](https://github.com/strozfriedberg/pylnk3)（访问于 2026-12-13）
- Matmaus, [LnkParse3：容错型 Python LNK 解析器](https://github.com/Matmaus/LnkParse3)（访问于 2026-12-13）
- Sleuth Kit, [istat / icat / fls 手册（NTFS $MFT 读取）](https://www.sleuthkit.org/sleuthkit/)（访问于 2026-12-13）
