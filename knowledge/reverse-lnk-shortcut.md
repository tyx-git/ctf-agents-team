---
title: "CTF Reverse - LNK 快捷方式与 Shell 链接解析"
categories: ["reverse"]
topics:
  - "Shell Link Binary 头与 LinkFlags"
  - "IDList 与 ShellItem 结构"
  - "ExtraData 块与参数伪装"
  - "恶意 LNK 的载荷链"
signals:
  - "样本是 4C 00 00 00（LNK 头）开头的 .lnk 文件"
  - "目标路径指向 powershell/mshta/rundll32 且参数含编码串"
  - "存在异常大的 ExtraData 或图标覆盖"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - LNK 快捷方式与 Shell 链接解析

> **适用版本**：Windows 7 / 8.1 / 10 / 11 的 Shell Link（MS-SHLLINK 1.0），载荷宿主常见 PowerShell 5.1 与 7.x
> **最后更新**：2026-12-10
> **覆盖**：ShellLinkHeader 字段、LinkFlags 位语义、IDList 与 ShellItem、字符串区顺序、ExtraData 块、载荷链还原、LECmd 取证、时间戳反取证
> **参考**：MS-SHLLINK 规范、liblnk/lnkinfo、LECmd、LnkParse3、pylnk3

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

LNK 题的第一判断是「**头是否自洽**」。`HeaderSize`、`LinkCLSID`、`LinkFlags` 三个值只要有一个对不上，后面所有偏移都不可信；先把 76 字节头拉出来验一遍，比直接截图问队友有效得多。

第二判断是「**载荷落在哪一段**」。参数区、字符串区、ExtraData、overlay 四个位置各有特征：参数区看 `LinkFlags 0x20`，字符串区看 `CountCharacters` 之后是否是可读文本，ExtraData 看块签名，overlay 看终止块之后是否还有字节。先定位段，再谈解码。

第三判断是「**是否被刻意抹掉**」。`ForceNoLinkInfo 0x100`、三个全 0 的 `FILETIME`、`FileSize=0` 而路径非空，这三类都说明生成工具不是资源管理器；字段齐全且时间连续的样本，更像正常安装包产出的快捷方式。

- 头自洽 + 参数区含 `-enc`：直接走 PowerShell 解码，不必先做全文件 hexdump。
- 头自洽 + 无参数但 `HasExpString 0x200` 置位：先解 `EnvironmentVariableDataBlock`，它常是第二载荷。
- 头自洽 + 字符串区之后全是高熵字节：走 ExtraData 逐块遍历 + overlay dump。
- 头不自洽：先怀疑 `.url`、`.library-ms`、`.appref-ms` 或被外壳加密，再谈 LNK 解析。

信号与下一步：

- 看到 `4C 00 00 00` 开头的 `.lnk`：说明是标准 Shell Link Binary，下一步跑 `LECmd -f` 建立字段全貌，再用自写游标解析器复核每段 offset。
- 看到目标指向 `powershell`/`mshta`/`rundll32` 且参数含 base64：说明是"快捷方式即载荷"，下一步按 UTF-16LE 解 `-enc`，并检查解出内容是否还有压缩层。
- 看到 `Arguments` 前有上百个空格：说明是属性窗口宽度溢出隐藏，下一步 trim 前导空白后取真实命令。
- 看到 `IconLocation` 指向 `%APPDATA%`/`%TEMP%` 等可写目录：说明图标可能被换成载荷，下一步 dump 该文件查 `MZ` 头与资源节。
- 看到三个 `FILETIME` 全 0 或年份超过 2100：说明时间戳被伪造，下一步与 `0x32` 扩展块里的时间字段比对。
- 看到 ExtraData 终止块之后仍有非零字节：说明存在 overlay，下一步从终止偏移 dump 并做签名扫描。
- 看到 `LinkFlags` 只有 `0x02` 而没有 `0x01`：说明生成器跳过了 IDList，下一步直接把 `LinkInfo.LocalBasePath` 当目标路径，别在 0x4C 处找 `ItemSize`。

Triage 顺序（先便宜后昂贵）：

1. 读 76 字节头，校验 `HeaderSize`、`LinkCLSID`、`LinkFlags` 三个字段。
2. 跑 `LECmd` 出摘要，记录 `TargetPath`、`Arguments`、`WorkingDir`、`IconLocation`。
3. 自写游标解析器逐段复核，打印每段的 `offset/length`，与工具输出对齐。
4. 只对可疑段做 dump 与熵分析，不要全文件乱切。

## 核心知识点

### 1. 头结构：76 字节 ShellLinkHeader

- `ShellLinkHeader` 固定 76（0x4C）字节，偏移 0x00 的 `HeaderSize` 必须为 `4C 00 00 00`，这是容器判型的第一条判据。
- 0x04 起 16 字节 `LinkCLSID`，逻辑值 `00021401-0000-0000-C000-000000000046`，按 GUID 的小端混排落盘为 `01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46`。
- 0x14 是 4 字节 `LinkFlags`，它决定后面每一段是否存在以及读取顺序；不解这一位，就只能按固定偏移硬猜。
- 0x18 `FileAttributes`（4 字节），常见 `0x20` 归档、`0x10` 目录；它描述的是**目标文件**，不是 LNK 自身。
- 0x1C / 0x24 / 0x2C 依次是创建、访问、写入三个 `FILETIME`（自 1601-01-01 UTC 起的 100ns 计数），实测正常样本三者都接近当前时间。
- 0x34 `FileSize`（4 字节）是目标文件大小，0x38 `IconIndex`（有符号）、0x3C `ShowCommand`、0x40 `HotKey`（2 字节）。
- 0x42–0x4B 是 10 字节保留区，实测恒为 0；0x4C 才是 `LinkTargetIDList` 或 `LinkInfo` 的起点。
- 低 16 位标志最常用：`HasLinkTargetIDList 0x01`、`HasLinkInfo 0x02`、`HasName 0x04`、`HasRelativePath 0x08`、`HasWorkingDir 0x10`、`HasArguments 0x20`、`HasIconLocation 0x40`、`IsUnicode 0x80`。
- 次低字节：`ForceNoLinkInfo 0x100`、`HasExpString 0x200`、`RunInSeparateProcess 0x400`、`HasDarwinID 0x1000`、`RunAsUser 0x2000`、`HasExpIcon 0x4000`、`NoPidlAlias 0x8000`。
- 高位多为反取证开关：`DisableLinkPathTracking 0x100000`、`DisableKnownFolderTracking 0x200000`、`PreferEnvironmentPath 0x2000000`。
- 实测一个资源管理器生成的样本 `LinkFlags=0x0020009B`，即 IDList、LinkInfo、RelativePath、WorkingDir、IsUnicode、DisableKnownFolderTracking 六位同时置位，后续区段顺序由此唯一确定。
- `IsUnicode 0x80` 只影响字符串区的字符宽度；`0x200000` 这类行为位不改变结构长度，但会改变资源管理器运行时的展开方式。
- `ShowCommand` 取 1 普通窗口、3 最大化、7 最小化；`RunInSeparateProcess` 加 `ShowCommand=7` 是"静默启动"的典型组合。
- 解析时先打印 `HeaderSize`、`LinkFlags`、`FileSize` 与三个 `FILETIME` 共 6 个值，30 秒内就能判断样本是否值得深挖。

### 2. IDList 与 ShellItem：目标路径的第一份证据

- `HasLinkTargetIDList 0x01` 置位时，0x4C 处是 2 字节 `IDListSize`（后续 ItemID 序列的总字节数），随后是一串 `ItemID`，以 2 字节终端项 `00 00` 结束。
- 每个 `ItemID` = 2 字节 `ItemSize`（**包含自身这 2 字节**）+ 变长数据；`ItemSize` 小于 2、为奇数、或越过 `IDListSize` 都是畸形样本特征。
- 数据区第 1 字节是 ItemType：`0x1F` 根目录（内置 GUID `20D04FE0-3AEA-1069-A2D8-08002B30309D`）、`0x2F` 卷、`0x31` 文件/目录项、`0x32` 带扩展块的文件项、`0x35`/`0x36` 网络位置、`0x41`–`0x4F` 控制面板。
- `0x1F` 项只有 20 字节，扣掉 4 字节头正好放 16 字节 GUID，里面没有路径信息，别指望从它读目标。
- `0x2F` 项存卷信息：类型字节之后紧接 ASCII 形式的盘符（如 `C:\`），部分样本后面还跟卷标，目标盘符被改过时靠它还原原始卷。
- `0x31`/`0x32` 项在**相对 ItemID 起始**的固定偏移上：0x04 是 4 字节 `FileSize`、0x08 是 4 字节未知值（随文件变化）、0x0C 是 2 字节 `FileAttributes`（0x10 目录、0x20 归档，实测与真实文件属性逐字节一致），0x0E 起是 NUL 结尾的 ANSI 短名。
- `0x32` 比 `0x31` 多一个尾部扩展块：`BlockSize` + 版本 `09 00` + 签名 `04 00 EF BE`（合起来是 `0xBEEF0004`），其后是时间字段、长文件名与 UNC 路径。
- 实测一个 Recent 目录样本的项序列是 `0x1F(20) → 0x2F(25) → 0x31 → 0x31 → 0x31 → 0x32`，最后一项的 `FileSize` 与头部 0x34 完全相等，可当作自校验点。
- 路径重建：把各 `0x31`/`0x32` 项的名字按顺序拼接，冠以 `0x1F`/`0x2F` 里的盘符，得到 `C:\...` 形式；与 `LinkInfo.LocalBasePath` 不一致时以 IDList 为准。
- 遍历只按 `ItemSize` 累加前进，直到终端项，不要按项类型猜长度；这是自写解析器唯一可靠的前进规则。
- `IDListSize` 已包含 2 字节终端项，实测 `0x4C + 2 + IDListSize` 正好落在 `LinkInfo` 起点，可当作长度自检。
- `ItemType` 并非只有常见的六种，`0x71`/`0x74` 等少见项同样遵循 `ItemSize` 前缀，遇到未知类型按长度跳过即可。

```text
+0x00: 78 00              ItemSize = 0x0078
+0x02: 31                 ItemType = 0x31（文件/目录项）
+0x04: 00 00 00 00        FileSize（目录为 0）
+0x0c: 11 00              FileAttributes（目录 0x10 | 只读 0x01）
+0x0e: 55 73 65 72 73 00  ANSI 短名 "Users" + NUL
```

### 3. 字符串区：五段 StringData 的顺序由 LinkFlags 决定

- 只有 `HasLinkInfo 0x02` 置位才有 `LinkInfo` 段；读完 LinkInfo 才轮到字符串区，顺序固定为 `NameString` → `RelativePath` → `WorkingDir` → `CommandLineArguments` → `IconLocation`。
- 每一项都是 2 字节 `CountCharacters` + 定长字符数据，`IsUnicode=1` 时每字符 2 字节，**没有结尾 NUL**。
- `CountCharacters=0` 是合法的空串，仍占 2 字节；把它当成"该段不存在"会让后面所有字段错位。
- `CommandLineArguments` 是最常被塞载荷的字段：`-enc` 的 Base64、`-w hidden`、`/c start /min`、`mshta javascript:` 都出现在这里。
- 见到 1000 字符以上的参数先怀疑"窗口宽度溢出"：真实命令前塞 200 多个空格，属性对话框只显示前面一段。
- `WorkingDir` 常被设成 `%TEMP%`、`C:\Windows\System32` 或 `C:\Users\Public`，为后续落地文件提供可写目录。
- `IconLocation` 常指向 `%SystemRoot%\System32\shell32.dll` 或 `imageres.dll` 并给一个正常 `IconIndex`，肉眼与普通快捷方式无异。
- `NameString` 是资源管理器显示名，伪装样本常写 `发票.pdf`、`订单详情`、`Chrome`。
- `RelativePath` 是相对工作目录的路径，常出现连续 `..\`；它与 IDList 冲突时以 IDList 为准。
- `ForceNoLinkInfo 0x100` 置位说明作者刻意不写 LinkInfo，此时目标只能从 IDList 与 `RelativePath` 拼出。
- 解完字符串区必须把游标精确停到 `ExtraData` 起点，任何 ±1 都会让后续块签名变成随机值。
- ANSI 模式（`IsUnicode=0`）下中文样本按代码页 936、日文按 932 解，否则整段乱码。

### 4. ExtraData：块序列、签名与隐写点

- 字符串区之后是 `ExtraData`，每块 = 4 字节 `BlockSize`（含自身 8 字节头）+ 4 字节 `BlockSignature`；按 `BlockSize` 前进即可遍历。
- 终止条件是 `BlockSize < 4`，实际文件里就是 4 字节 `00 00 00 00`；**签名 `0x00000000` 处结束**，之后的字节不属于任何块。
- `0xA0000001` EnvironmentVariableDataBlock（0x314 字节）：260 字节 ANSI + 520 字节 Unicode 的目标路径，`HasExpString 0x200` 置位时才出现。
- `0xA0000002` ConsoleDataBlock（0xCC4 字节）：控制台字号、颜色、缓冲区尺寸，能反推作者机器环境。
- `0xA0000003` TrackerDataBlock（0x60 字节）：16 字节 NetBIOS 机器名与 Droid 卷/文件 GUID，是溯源到具体机器的核心证据。
- `0xA0000005` SpecialFolderDataBlock（0x10 字节）、`0xA0000007` IconEnvironmentDataBlock、`0xA0000009` PropertyStoreDataBlock、`0xA000000C` VistaAndAboveIDListDataBlock 是最常见的"附加信息"块，块体都很短，容易被当成填充忽略。
- `0xA0000009` 是序列化的属性存储，内部是带类型标签的键值序列，恶意样本会把回连地址、配置键塞进去躲字符串检索，解析难度最高。
- `BlockSize` 为负（≥ 0x80000000）、不是 4 的倍数、或指向 `ExtraData` 之外，都是畸形或隐写信号。
- 结束块之后的追加数据就是 overlay：CTF 里常见直接追加 zip、PE 或加密 blob，从终止偏移 dump 即可。
- 实测样本里 `0xA0000003` 块长 0x60、`0xA0000009` 块长 0x45，块长与规范不符时优先怀疑被篡改。
- `HasExpIcon 0x4000` 置位时会带 `IconEnvironmentDataBlock`，图标可指向外部 DLL 资源，形成图标侧二次加载。
- 遍历时打印 `offset / BlockSize / BlockSignature / 剩余字节数`，断裂点会立刻暴露。

```text
+0x00: 60 00 00 00   BlockSize = 0x00000060（含 8 字节头）
+0x04: 03 00 00 a0   BlockSignature = 0xA0000003（Tracker）
+0x08: 60 00 00 00   块内长度字段
+0x0c: ...           16 字节 NetBIOS 机器名（NUL 补齐）
+0x1c: ...           Droid 卷 ID / 文件 ID（各 16 字节）
+0x3c: ...           Birth Droid 卷 ID / 文件 ID
```

### 5. 载荷链：从快捷方式到执行

- 典型组合：`TargetPath=C:\Windows\System32\cmd.exe` 加 `Arguments=/c powershell -w hidden -enc <base64>`。
- 第二常见：`mshta.exe` 配 `javascript:` 或远程 HTA 地址；`rundll32.exe` 常见配 `comsvcs.dll, MiniDump` 抓凭据。
- `IconLocation` 指向正常图标（如 `imageres.dll,-63` 的文档图标），`NameString` 写成 `发票.pdf`，用户双击即执行。
- `WorkingDir` 设为 `%TEMP%` 或 `C:\Users\Public`，给后续落地文件一个无需提权即可写的目录。
- `-enc` 后面是 UTF-16LE 字节的 Base64，`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($s))` 即可还原明文。
- 常见二次阶段：解出 `IEX (New-Object Net.WebClient).DownloadString('<url>')`，再拉远程脚本，此时必须联网才能拿到最终载荷。
- `HasExpString` 的 EnvironmentVariableDataBlock 里放 `%APPDATA%\...`，配合 `PreferEnvironmentPath 0x2000000` 让解析器优先走环境变量展开。
- `RunAsUser 0x2000` 会弹 UAC 提示；攻击者宁可不置位，改用 `cmd /c` 的低权限路径。
- `ShowCommand=7` 加 `RunInSeparateProcess 0x400` 是"最小化且独立进程"，接近静默启动。
- 长参数掩盖：参数前塞 200 多个空格，属性窗口宽度只显示前面一段，用户看不到真实命令。
- 图标覆盖：`IconLocation` 指向 `%SystemRoot%\System32\` 之外的用户目录，图标文件本身可能是 DLL 侧载载体。
- 还原顺序：先取 `TargetPath`（IDList 或 LinkInfo），再拼 `Arguments`，最后解 `-enc`，三段齐全才算完整载荷链。
- 若只有 `Arguments` 没有 `TargetPath`，多半依赖系统文件关联，需查 `LinkInfo` 的 `LocalBasePath` 与 `CommonPathSuffix`。

### 6. 解析与取证：按位走而不是按偏移切

- 正确姿势：校验 `HeaderSize` → 逐位读 `LinkFlags` → IDList（若有）→ LinkInfo（若有）→ 字符串区按序 → ExtraData 逐块 → 剩余即 overlay。
- `LECmd -f sample.lnk` 一次给出目标、参数、工作目录、图标、Tracker 机器名与时间戳，适合先跑一遍建立全局印象。
- `lnkinfo sample.lnk` 是 liblnk 自带实现，结构树最忠实；遇到 LECmd 解析异常时用它交叉验证。
- 自写解析器不要用 `struct.unpack_from` 写死偏移，改成"读一个字段、游标前进"的模型，出错时打印游标位置。
- `ForceNoLinkInfo 0x100` 置位说明写作者刻意不写 LinkInfo，此时目标只能从 IDList 与 `RelativePath` 反推。
- IDList 缺失（`HasLinkTargetIDList=0`）时，路径可能只在 `LinkInfo` 的 `LocalBasePath` 与 `CommonPathSuffix` 里。
- `LinkInfo` 头三字段是 4 字节 `LinkInfoSize`、4 字节 `LinkInfoHeaderSize`（0x1C 或 0x24）、4 字节 `LinkInfoFlags`（`VolumeIDAndLocalBasePath 0x1`、`CommonNetworkRelativeLinkAndPathSuffix 0x2`）。
- 时间戳反取证：三个 `FILETIME` 全 0、创建时间晚于写入时间、年份超过当前年，都是伪造痕迹。
- TrackerDataBlock 的 NetBIOS 名与 Droid GUID 能定位生成机器，是取证题最常考的字段。
- `FileSize=0` 而路径非空，说明生成工具没填或刻意抹掉，可作为"非资源管理器生成"的判据。
- `IconIndex` 为负表示按资源 ID 取图标，不是按序号，解释图标异常时要区分。
- 用 `strings -el` 交叉核对：`-enc` 的 Base64 在 UTF-16 视角下会呈现为字符间夹 `\0` 的形态。
- 样本被截断（`IDListSize` 超过剩余字节）时按"能读到哪算哪"降级解析，并把截断点写进报告。

## 攻击链与解题流程

下面五步是通用路线，每步都给出验证锚点，解析失败时按"失败分支"逐层退。

### Step 1：确认容器与头部字段

**目的**：确认它是标准 Shell Link 而非撞头的其他格式，并读出 `LinkFlags` 决定后续切片顺序。
**命令**：`xxd -l 0x4C sample.lnk`，核对 `HeaderSize=0x4C`、`LinkCLSID`、`LinkFlags`、`FileSize` 四个字段。
**失败分支**：`HeaderSize` 不是 `4C 00 00 00` 就换 010 Editor 的 LNK 模板或 `lnkinfo`；若前 4 字节完全不同，样本可能是 `.url`、`.library-ms` 或被加了外壳。

### Step 2：重建目标路径

**目的**：从 IDList 与 LinkInfo 还原 `TargetPath`，确认被调用的是哪个系统程序。
**命令**：`LECmd -f sample.lnk` 出摘要，再用自写脚本逐项打印 `ItemSize / ItemType / 短名`，与 `LocalBasePath` 对比。
**失败分支**：IDList 缺失时改读 `LinkInfo` 的 `LocalBasePath`；`ForceNoLinkInfo` 置位则退到 `RelativePath` 与 `NameString` 拼路径。

### Step 3：抽取参数并解码

**目的**：还原 `CommandLineArguments`，把 `-enc` 的 Base64 解成可读脚本，判断是否还有下一层。
**命令**：`python -c "import base64;print(base64.b64decode(S).decode('utf-16-le'))"`，`S` 为参数里 `-enc` 之后的串。
**失败分支**：base64 非法时先 trim 空白并补 `=`；解出的是 `H4sI` 开头则转 GZip/Deflate；解出仍是 Base64 则递归解并设深度上限。

### Step 4：审计 ExtraData 与 overlay

**目的**：找出被藏起来的第二载荷、机器信息与追加数据。
**命令**：`python parse_extra.py sample.lnk` 逐块打印 `BlockSize/BlockSignature`，再从终止块偏移 `dd` 出 overlay。
**失败分支**：块签名无法识别时按 `BlockSize` 强行跳过并标注"未知块"；`BlockSize` 越界说明文件被截断，改用宽松模式继续读。

### Step 5：还原完整载荷链并验证

**目的**：把路径、参数、工作目录、图标串成一条可复现的执行链，并给出静态判据。
**命令**：拼出等价命令行写进报告，在隔离虚拟机里用 `procmon` 观察实际落点与子进程。
**失败分支**：无样本执行环境时改纯静态验证：比对 `Arguments` 里的域名与 ExtraData 字符串是否一致，缺失说明还有一段藏在 overlay。

## 常见变体与绕过

- **纯参数型**：`cmd.exe /c` 后直接跟完整命令，不依赖外部文件；判据是 `Arguments` 里出现闭合的命令链。
- **远程拉取型**：`mshta <url>` 或 `-enc` 里藏 `DownloadString`；判据是参数含域名且目标机无本地载荷。
- **DLL 侧载型**：`rundll32` 指向用户目录 DLL；判据是 `TargetPath` 的 DLL 不在 `System32`，且 `IconLocation` 与之同目录。
- **环境变量型**：靠 `PreferEnvironmentPath` 加 `HasExpString` 展开 `%APPDATA%`；判据是 `EnvironmentVariableDataBlock` 非空。
- **图标覆盖型**：`IconLocation` 指向伪造图标并置 `HasExpIcon`；判据是图标路径在用户可写目录且图标文件本身是 PE。
- **Overlay 追加型**：终止块后追加 zip/PE/加密 blob；判据是尾部字节熵接近 8 且终止偏移之后仍有非零数据。
- **双扩展名伪装**：`NameString` 写 `发票.pdf` 而实际执行 `cmd`；判据是显示名与实际目标扩展名不一致。
- **时间戳伪造型**：三个 `FILETIME` 全 0 或互相矛盾；判据是头部时间与 IDList 扩展块里的时间字段差出数月。

## 工具与脚本模板

按"识别 → 解析 → 取证"三组使用，每条都能单独跑通。

- 识别与摘要：
    - `LECmd -f sample.lnk`：一次输出目标、参数、工作目录、图标、Tracker 机器名与时间戳，首选入口。
    - `lnkinfo sample.lnk`：liblnk 实现，结构树最忠实，用来交叉验证 LECmd 的偏移。
    - `xxd -l 0x4C sample.lnk`：只看头 76 字节，确认 `HeaderSize`、`LinkFlags`、`FileSize`。
    - `file sample.lnk && wc -c sample.lnk`：先看大小，明显超出几 KB 就该怀疑 ExtraData 或 overlay。
- 解析与脚本：
    - `python -c "from LnkParse3 import lnk_parser; ..."`：LnkParse3 快速拿 JSON，适合批量扫目录。
    - `pylnk3 sample.lnk`：另一套 Python 实现，两者结果不一致时逐字段对照。
    - `binwalk -e sample.lnk`：对 overlay 段做签名扫描，能直接拆出追加的 zip/PE。
    - `strings -el sample.lnk`：抽 UTF-16LE 字符串，`-enc` 的 Base64 会以夹 NUL 形态出现。
- 取证与溯源：
    - `Get-Content -Encoding Byte`：Windows 上取原始字节，避免文本模式破坏结构。
    - `python parse_extra.py sample.lnk`：逐块 dump ExtraData，打印块长、签名与内容摘要。

```python
import struct
d = open("sample.lnk", "rb").read()
o = 0
def u32():
    global o
    v = struct.unpack_from("<I", d, o)[0]; o += 4; return v
hdr = u32(); clsid = d[o:o+16]; o += 16
flags = u32(); o += 4 + 24 + 4 + 4 + 4 + 2 + 10
print(hex(hdr), hex(flags), hex(o))   # o 应落在 0x4C，即 IDList / LinkInfo 起点
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 按 0x4C 读 IDList 却读出随机长度 | 头部字段算错 4 字节 | 确认 0x48–0x4B 保留区后再取 `IDListSize` |
| 字符串解出整段乱码 | 用了 UTF-16 去解 `IsUnicode=0` 的样本 | 先看 `IsUnicode` 位，ANSI 按代码页 936/932 解 |
| ExtraData 块签名全是随机值 | 字符串区少算或多算了 1 字节 | 用游标模型重算，打印每段结束 offset |
| `-enc` 解出空串或乱码 | base64 被截断、缺 `=`、或按 UTF-8 解 | trim、补 `=`、强制 UTF-16LE |
| 目标路径取到 `C:\` 就没了 | 只解析了 `0x2F` 卷项 | 继续遍历到 `0x31`/`0x32` 项再拼路径 |
| 时间线全部为 0 却当成正常样本 | 生成工具没填 `FILETIME` | 改看 IDList 扩展块里的时间字段 |

- 验证：`HeaderSize` 必须等于 0x4C，`LinkCLSID` 必须等于 `01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46`。
- 验证：`0x32` 项的 `FileSize` 与头部 0x34 的 `FileSize` 应一致，不一致说明解析错位或样本被改。
- 验证：ExtraData 遍历完的游标应等于文件长度，或恰好停在 overlay 起点，超出即为解析错误。
- 验证：解出的 `-enc` 明文里若出现 `IEX`、`DownloadString`、`FromBase64String`，说明还有下一层，别急着收工。
- 验证：`ItemSize` 累加和必须精确等于 `IDListSize`，差一个字节就说明项类型读错。

## 进阶方向

- **畸形 LNK 的容错解析**：`ItemSize` 断裂、`BlockSize` 环绕、`CountCharacters` 超界三类畸形组合下，解析器如何降级而不崩。
- **LNK 生成器指纹**：不同工具（资源管理器、安装包、脚本生成器）写出的字段组合与时间戳习惯差异，能否作为归因依据。
- **图标与 DLL 侧载的联动**：`IconLocation` 指向的 DLL 如何被 `rundll32`/`regsvr32` 二次利用，判据是导出表还是资源节。
- **IDList 与 NTFS 的对应关系**：`0x31` 项里的未知 4 字节是否与 MFT 记录号或 USN 相关，能否反查到原始卷。
- **LNK 与 Jump List 的差异**：`automaticDestinations` 里的复合文档格式与单个 LNK 的字段复用关系。
- **跨版本行为差异**：Windows 11 对 `PreferEnvironmentPath` 与 `DisableKnownFolderTracking` 的处理是否与 Windows 7 一致。
- **检测面**：以 `LinkFlags` 位组合加 `Arguments` 关键词做规则，与只看字符串的检测在误报率上的差异。
- **解析器差分测试**：让 liblnk 与 LnkParse3 对同一批样本各出一份字段表再逐字段对比，不一致的地方往往就是隐藏数据或畸形块所在。

## 参考来源

1. MS-SHLLINK：Shell Link（.LNK）二进制文件格式开放规范
2. liblnk 与 lnkinfo 的格式文档（libyal 项目）
3. LECmd（LNK Explorer）与 Eric Zimmerman 工具集的输出字段说明
4. LnkParse3 与 pylnk3：两个独立的 Python 解析实现
5. MITRE ATT&CK：T1204.002、T1547.009、T1218 三个技术条目
6. Windows SDK 中 IShellLink 与 IPersistFile 接口说明（解析字段与运行时展开语义的官方定义）
