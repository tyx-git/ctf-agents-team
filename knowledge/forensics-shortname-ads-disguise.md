---
title: "CTF Forensics - 短名、ADS 与目录索引伪装"
categories: ["forensics"]
topics:
  - "NTFS 三个名字面：0x30 属性、$I30 索引项、Win32 视图"
  - "ADS 的磁盘形态与复制、执行边界"
  - "8.3 短名生成规则与冲突利用"
  - "INDX 块 slack 与被覆盖前的旧名"
signals:
  - "dir /r 出现除 $DATA 之外的流名"
  - "$MFT 同一记录出现两个 0x30 属性且命名空间不同"
  - "fsutil 8dot3name query 显示已禁用但目录中仍有 ~1 短名"
  - "dir 枚举结果与 fls 直读 $MFT 结果不一致"
  - "USN 记录出现 USN_REASON_STREAM_CHANGE 或流名 FILE_CREATE"
  - "下载文件缺少 Zone.Identifier 流（MOTW 被剥离）"
  - "INDX 块空闲区出现当前目录已不存在的文件名"
  - "同名文件的 Length 很小但分配簇数异常偏大"
load_when: "目标出现多余数据流、8.3 短名、目录枚举与 MFT 不一致或 MOTW 缺失等信号，需要判断文件名/流是否被伪装、旧名能否从索引与日志里捞回时加载本文"
---

# CTF Forensics - 短名、ADS 与目录索引伪装

> 适用版本：Windows 7 SP1 至 Windows 11 24H2 / Server 2025 的 NTFS 卷；`dir /r`、`fsutil 8dot3name`、`Get-Item -Stream` 的可用性随构建略有差异
> 最后更新：2026-12-14
> 覆盖：$FILE_NAME 属性、$I30 索引项与 Win32 枚举视图的三面差异；ADS 的存储与复制/执行边界；8.3 短名生成与冲突；INDX slack 恢复
> 参考：见文末「参考来源」；格式细节以 libfsntfs 文档与 INDXParse/MFTECmd 实现为准
> **边界**：`forensics-ntfs-mft.md` 讲 MFT 记录与属性链的整体解析；`forensics-windows-jumplist.md` 讲 JumpList 的打开痕迹。本文只讨论「名字与流」这一层如何被伪装、以及从索引与日志里如何反推。

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

文件名在 NTFS 上不是一份数据：文件记录里有 `$FILE_NAME` 属性，父目录的 `$I30` 索引里有一份副本，Win32 的目录枚举只信索引。三者只要有一面被单独改写，就会出现"看到的名字"和"记录里的名字"不是同一件事。ADS 则是同一记录上的额外 `$DATA` 属性，`dir` 默认只报未命名流的大小。

| 观察到的现象 | 说明什么 | 下一步 |
| --- | --- | --- |
| `dir /r` 出现 `file.txt:payload:$DATA` 之类流名 | 该文件挂了命名数据流，内容不在默认流里 | 用 `Get-Item -Stream *` 列全，导出内容 |
| 目录上出现 `:$I30:$INDEX_ALLOCATION` | 正常形态：目录索引存放在 0xA0 属性里，`dir /r` 会把它当流显示 | 不要误判为恶意流，转去看索引内容 |
| `$MFT` 同一记录有两个 0x30 属性 | 长名 + DOS 短名（命名空间 2），或硬链接 | 看命名空间字段与父引用，区分"正常短名"与"伪造名" |
| `fsutil 8dot3name query` 显示卷已禁用，目录里仍有 `~1` | 短名是禁用前遗留，或是 raw 写入硬塞的 | 取该 0x30 的创建时间与卷策略变更时间对比 |
| `dir` 列出的名字与 `fls` 直读 `$MFT` 的不一致 | `$I30` 索引项与 0x30 属性不同步，典型"只改一处" | 用 INDXParse 导出索引项做逐名对照 |
| USN 出现 `USN_REASON_STREAM_CHANGE`（0x00080000） | 有命名流被建立或删除 | 结合同 USN 区间内的 FILE_CREATE/DELETE 还原时间 |
| 下载来的可执行文件没有 `Zone.Identifier` | MOTW 被剥离，文件"看起来"是本地产生的 | 对比浏览器下载记录与 `$MFT` 创建时间 |
| 文件 `Length` 很小但占用簇数明显偏大 | 默认流之外的命名流占了簇 | `Get-Item -Stream *`、`fsutil file queryallocatedranges` |
| INDX 空闲区出现当前目录已不存在的名字 | 索引项被删除但字节未被清零，旧名可恢复 | 导出 INDX 块，按项长遍历 slack |
| 同一 inode 在 `fls` 里有多个父目录 | 硬链接，`dir` 通常只在其中一个父目录显示 | 逐父目录查索引项，注意"看不见的那份" |
| 文件名带尾随点或空格（`payload.exe.`） | Win32 会规范化，磁盘上却保留原名，日志与磁盘对不上 | 用 `\\?\` 前缀读取原始名，再与日志里的写法对照 |
| 目录里两个名字只差大小写或 Unicode 归一化形式 | 索引键按 `$UpCase` 比较，可能互相覆盖 | 取 `$UpCase` 表复算键值，看索引项原始字节 |

判读时的固定顺序：先确认"流"（是否只有默认流），再确认"名字"（0x30 有几份、命名空间是什么），最后确认"索引"（`$I30` 是否与 0x30 同步）。跳过任一层都会把正常的 `:$I30:$INDEX_ALLOCATION` 当成恶意 ADS。

## 核心知识点

### 三个名字面：0x30 属性、$I30 索引项、Win32 视图

- 每个名字对应文件记录里一个 `$FILE_NAME`（类型 0x30）属性。属性头里 0x09 是属性名长度、0x0A 是属性名偏移（对 0x30 通常为 0），值内 0x40 是文件名长度、0x41 是命名空间、0x42 起是 UTF-16 名。
- 命名空间取值：0 = POSIX、1 = Win32、2 = DOS、3 = Win32 与 DOS 合一。普通文件若长名本身合法 8.3，只有一个命名空间 3 的属性；否则会有两个 0x30（一个 ns=1 的长名、一个 ns=2 的短名）。
- 父目录的 `$I30` 索引根在 0x90 属性里（INDEX_ROOT），条目超过一个块后放进 0xA0 的 INDX 块，0xB0 的 BITMAP 标记哪些块在用。每个索引项在 0x10 偏移处内嵌一份完整的 FN 值，包括四个时间戳。
- 索引项以名字为键、按卷的 `$UpCase` 表做大小写无关排序；因此"改一个字母的大小写"在索引层是同一个键，`dir` 不会出现两条。
- Win32 的 `FindFirstFile`/`dir` 走的是索引枚举，不是逐条读 MFT。所以只要索引没更新，`dir` 会忠实显示旧名——这既是攻击面的来源，也是取证方最容易踩的坑：**用 `dir` 验证 `$MFT` 的改动，等于用被改的那一面去证明另一面**。
- 硬链接：同一记录可以有多个 0x30（不同父引用），每个父目录各有一条索引项。`dir` 只显示当前目录的那条，另外的父目录里"看起来"是另一个文件，但共享同一份数据和同一组 SI 时间。

### ADS 的磁盘形态与可执行性边界

- 命名流就是同一记录上多出来的 `$DATA`（0x80）属性：属性头 0x09 存流名长度、0x0A 存流名偏移，名字是 UTF-16。未命名流是主数据，`dir` 显示的大小只统计它。
- 小流（约 700 字节以内，取决于记录剩余空间）以常驻形式塞在 MFT 记录里，`$MFT` 中直接可见；大流走非常驻，需要 data run 才能读出。两种形态都能被 `Get-Item -Stream *` 与 `streams.exe` 看到。
- 流的完整写法是 `文件名:流名:$DATA`。未命名流也可以显式写成 `文件名::$DATA`，这个写法在不同 API 里的规范化结果不一致，长期被用来做路径过滤绕过（按字符串匹配路径的检测会把它当成另一个对象）。
- 执行边界：Win7 之后把 `CreateProcess` 直接指向流路径基本会失败，实战更常见的是先把流复制成普通文件再执行。常见复制手法包括 `esentutl /y`、`expand`、以及把流重定向到新文件；这些动作会留下新的文件创建记录，反而增加证据。
- 因为"藏执行"成本高，ADS 在攻防里更多用于**藏数据**：配置、密钥、二次载荷、以及把大文件塞进一个"看起来很小"的宿主文件。CTF 里则常用于"文件大小对不上"的提示。
- `Zone.Identifier` 是一个特殊的命名流，内容形如 `[ZoneTransfer]` 段加 `ZoneId=3`，由浏览器/解压器在下载后写入。它缺失或内容被改写，是"文件来源被伪装"的直接信号。

### 8.3 短名生成规则与冲突可利用性

- 卷级开关是 `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\NtfsDisable8dot3NameCreation`，取值 0 = 全卷启用、1 = 全卷禁用、2 = 按卷（默认）、3 = 除系统卷外禁用。在线核对用 `fsutil 8dot3name query C:`。
- 生成规则：取长名、转大写、去掉空格与非法字符、扩展名截到 3 字符、主名截到 6 字符后加 `~N`；`N` 从 1 开始，遇到同目录已有短名就递增。冲突过多时的退化形式依赖实现，社区观察到会改用带哈希的尾码（具体阈值未验证）。
- 短名在文件创建时写入，之后即使卷关闭了 8.3 也不会被自动删除；要清除必须 `fsutil 8dot3name strip`，而 strip 会重写目录索引，本身留下时间戳变化。
- 可利用性有三类：其一，短名与长名指向不同对象（历史冲突），按长名匹配的白名单被 `PROGRA~1` 形式绕过；其二，攻击者显式创建一个"看起来像系统组件"的短名，让 `dir /x` 的输出误导人；其三，`~1` 形式在部分日志里被截断或转义失败，导致检测规则漏匹配。
- 取证判据：短名的 0x30 属性有自己的创建时间，正常应与长名同时写入；若短名创建时间明显晚于长名，说明它是后来补的（可能由 raw 写或改名触发）。另外短名的命名空间必须是 2 或 3，出现 ns=1 却形如 8.3 的名字，属于 raw 写入痕迹。

### 索引块 slack 与被覆盖前的旧名

- INDX 块固定 4096 字节（索引块大小由 0x90 属性里的 BytesPerIndexBuffer 决定，默认 4 KiB）。块头是 `INDX` 签名、USA 偏移/计数、LSN、VCN，随后是 INDEX_HEADER（项偏移、项总长、分配长度、标志），再往后才是索引项。
- 删除索引项时 NTFS 只把空间标记为空闲、调整头部计数，**不会清零字节**。因此在最后一项之后的 slack、以及被复用项的前身区域，能读到旧名字、旧父引用、旧时间戳。
- 索引项的 0x0C 标志位里 0x02 表示"最后一项"；遍历时以项长 0x08 推进，遇到标志位即停，剩余字节就是 slack。
- 索引项被复用时旧名会被覆盖，但覆盖通常只写新项长度范围内的字节，超出的尾部仍留旧内容——这是"半覆盖"残留，粒度取决于新旧名字长度差。
- 反取证的含义：要真正抹掉一个名字，必须让包含它的 INDX 块被重写（例如在同目录反复创建删除文件、或对目录做压缩/整理）；只删文件不动目录，旧名会长期留在 slack 里。

### Zone.Identifier 与来源伪装

- `Zone.Identifier` 是挂在文件上的命名流，内容是一个 INI 段：`[ZoneTransfer]` 下 `ZoneId`（0 = 本地、1 = 内网、2 = 可信、3 = 互联网、4 = 受限）、`ReferrerUrl`、`HostUrl`。`ZoneId=3` 表示"来自互联网"，SmartScreen 与 Office 受保护视图据此生效。
- 写入方不止浏览器：邮件客户端保存附件、解压器（含 ZIP 内 MOTW 传播）、部分安装器都会写。因此"没有这个流"不等于"不是下载的"，但"有下载记录却缺流"基本可以判定剥离。
- 磁盘上它就是一个普通的命名流（0x80 属性），没有特殊标记，`dir /r` 显示为 `file.exe:Zone.Identifier:$DATA`，与普通 ADS 无法从结构上区分。
- 判据：文件 SI 创建时间、`Zone.Identifier` 流的写入时间、浏览器下载记录三者应落在同一分钟级窗口；流存在但 `HostUrl` 指向已不存在的域名，或 `ZoneId` 与来源类型不符，都指向伪造。
- 反取证成本极低：`Remove-Item -Stream` 由文件属主即可执行，不需要管理员。因此检测只能依赖"缺失 + 交叉记录"，而不是流内容本身。
- Win11 上 MOTW 还会随 ISO/IMG 挂载卷的复制动作传播（依实现，未逐构建验证），做镜像题时要先确认样本是否来自挂载卷。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Win7 SP1 | 所有卷默认生成 8.3 短名；MOTW 主要由 IE 与 ZIP 解压产生 | 短名在旧镜像里几乎必然存在，不能作为异常判据 |
| Win8 / Server 2012 | 非系统卷默认关闭 8.3；`NtfsDisable8dot3NameCreation` 默认 2 | 新卷上出现短名需解释来源；系统卷仍保留 `PROGRA~1` |
| Win10 1607+ | 浏览器与 Shell 对下载文件统一写 `Zone.Identifier` | MOTW 缺失成为可用的"来源伪装"信号 |
| Win10 1803+ | atime 基本不再更新；`NtfsLastAccessUpdatePolicyVolumeSizeThreshold` 参与判定 | 用流的访问时间判断"是否被读过"不可靠 |
| Win11 21H2–24H2 | 0x30/0x90/0xA0 结构与 8.3 规则未变；`dir /r` 仍显示 `:$I30:$INDEX_ALLOCATION` | 判据与工具全部适用；系统卷仍保留短名 |
| Win11 22H2+ | SmartScreen 对 MOTW 判定更严，剥离 MOTW 的动机增强 | 相关行为差异未逐构建验证，按实测为准 |
| ReFS 卷 | 无 8.3 短名；命名流支持情况与 NTFS 不同 | 本文命令不适用，需先确认文件系统类型（细节未验证） |
| 云同步占位文件 | OneDrive 等使用重解析点，本地大小为 0 但云端有内容 | `dir` 的大小会误导，先看 `FILE_ATTRIBUTE_REPARSE_POINT` |

## 攻击链与解题流程

### Step 1 — 枚举流、短名与重解析点

**目的**：先确定"有没有第二份数据、有没有第二个名字"，再谈伪装。

**命令**：

```powershell
# 流枚举：dir /r 看流名，Get-Item 拿长度
cmd /c dir /r /a "C:\cases\sample"
Get-ChildItem -LiteralPath "C:\cases\sample" -Stream * |
  Select-Object FileName, Stream, Length
# 短名枚举：dir /x 显示 8.3 名，重解析点单独标记
cmd /c dir /x /a "C:\cases\sample"
Get-ChildItem -LiteralPath "C:\cases\sample" -Force |
  Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }
```

**失败分支**：`dir /r` 在无管理员的普通用户下对流名可见但在网络路径上不可见 → 改在本地卷或镜像副本上做；`Get-Item -Stream *` 报"不支持"的平台（非 NTFS）→ 先确认文件系统；短名列表为空但卷策略是启用 → 说明该目录下名字本身都合法 8.3，不是异常。

### Step 2 — 从 $MFT 取真名与属性链

**目的**：绕过 Win32 索引视图，直接看记录里到底有几个 0x30、几个 0x80。

**命令**：

```powershell
MFTECmd.exe -f "C:\cases\mft.bin" --csv C:\out --csvf mft.csv
```

```bash
# TSK：istat 会逐条列出属性，命名流以 "Name: xxx" 形式出现
istat -f ntfs /cases/disk.img 128
fls -f ntfs -r -p /cases/disk.img | grep -i "sample"
```

**失败分支**：记录含 `$ATTRIBUTE_LIST`（0x20）导致属性分散到扩展记录 → `istat` 只列基础记录时会漏流，需按属性列表逐条跟到扩展记录；MFTECmd 的 CSV 只保留主名 → 需要原始属性级输出时改用 `dfir_ntfs` 库；镜像未对齐（4Kn 扇区）→ 记录大小仍是 1024，但要按物理扇区重算偏移。

### Step 3 — 索引与记录对账

**目的**：找出"记录改了、索引没改"或"索引里还有、记录里已无"的项。

**命令**：

```bash
# 用 INDXParse 导出目录索引项（含 slack 中的旧项）
python INDXParse.py -f /cases/disk.img -o /cases/idx_128.csv 128
```

```powershell
# 对照：目录枚举名 vs 记录名
cmd /c dir /b "C:\cases\sample" | Sort-Object > C:\out\dir_names.txt
Import-Csv C:\out\mft.csv |
  Where-Object { $_.ParentPath -like '*\sample\' } |
  Select-Object FileName, EntryNumber, SequenceNumber
```

**失败分支**：INDXParse 对 Win11 的 USA 处理报错 → 先按扇区还原更新序列再解析；目录索引全部在 0x90（未溢出）时没有 INDX 块可导 → 直接读 INDEX_ROOT 的条目区；名字含非 BMP 字符导致 CSV 编码错乱 → 统一 UTF-8 并保留原始字节列。

### Step 4 — 追 USN 与日志，落时间窗

**目的**：把"流出现/名字变化"绑定到具体时刻。

**命令**：

```powershell
MFTECmd.exe -f "C:\cases\usnjrnl_J.bin" --csv C:\out --csvf usn.csv
# 只看 sample 目录相关记录，按原因位过滤
Import-Csv C:\out\usn.csv |
  Where-Object { $_.Name -like '*sample*' } |
  Select-Object UpdateTimestamp, Reason, Name, ParentPath
```

**失败分支**：USN 中流变更的原因位在不同构建上未必产生（`STREAM_CHANGE` 文档存在但实际写入依实现）→ 用 `$LogFile` 的 MFT 页镜像补，或直接看索引项时间；`$J` 被删 → 转 VSS 旧快照里的目录索引做前后对比。

### Step 5 — 结论与检测补位

**目的**：给出"哪个名字/流是伪装的、原始名字是什么"，并补上可落地的检测点。

**命令**：

```powershell
# Sysmon：流创建事件（EID 15，是否启用与版本/配置相关）与文件创建
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=15} -MaxEvents 50 |
  Select-Object TimeCreated, Message
# 兜底：直接看目录索引的文件名列表与 MFT 名的差集
Compare-Object (Get-Content C:\out\dir_names.txt) `
  (Import-Csv C:\out\mft.csv | Where-Object { $_.ParentPath -like '*\sample\' } | ForEach-Object { $_.FileName })
```

**失败分支**：Sysmon EID 15 在目标版本上未启用或已不再产生 → 退回 USN + INDX slack；差集结果里出现大量系统生成文件（`desktop.ini` 等）→ 先按属性过滤再比对；结论要求"原始名字"但 slack 已被覆盖 → 只能给出"曾存在一个长度相近的名字"，不要编造。

## 常见变体与绕过

1. **纯藏数据**：只加一个命名流放配置或密钥，不执行。破绽是 `dir /r` 与簇占用，`$MFT` 里多一个 0x80。
2. **ADS 落地执行**：把 PE 写进流，再用 `esentutl /y` 或重定向复制成普通文件执行。破绽是复制出来的新文件与它的创建记录。
3. **双 0x30 隐藏旧名**：raw 写记录，把旧名改成命名空间 0 的 POSIX 名，Win32 枚举看不到。破绽是 `fls`/`istat` 能列出该属性，且索引里没有对应项。
4. **伪造 DOS 短名**：给文件塞一个指向"另一个文件名语义"的短名，让按短名匹配的白名单放行。破绽是短名创建时间晚于长名。
5. **只改记录不改索引**：`dir` 仍显示旧名，`$MFT` 已是新名。这种"矛盾"本身就是结论，不需要再猜哪边是真的。
6. **INDX slack 藏数据**：把内容写进索引块最后一项之后的空闲区，不影响目录枚举。破绽是块内出现非索引项结构的高熵字节。
7. **剥离 MOTW**：删除 `Zone.Identifier` 流，让下载样本"看起来本地生成"。破绽是浏览器下载记录与文件创建时间的对应关系。
8. **伪造 MOTW**：把 `ZoneId` 改成 3 或 4，让溯源指向"来自互联网"而非内部投放。破绽是流内容的格式细节与写入时间。
9. **硬链接隐藏**：同一记录挂到两个父目录，`dir` 只显示一个。破绽是文件引用计数与 `fls` 的多父目录输出。
10. **`::$DATA` 路径变体**：用 `file.txt::$DATA` 形式让按字符串匹配的过滤器认不出目标。破绽是 API 规范化日志与最终落盘对象一致。
11. **短名路径混淆**：用 `PROGRA~1` 之类中间段让 EDR 的路径规则匹配失败。破绽是进程命令行里的波浪号与真实路径的映射关系。
12. **尾随点/空格伪装**：文件名写成 `payload.exe.` 或 `payload .exe`，Win32 规范化后仍指向真实文件，但日志里保留带点写法，造成"日志里查不到这个文件"的错觉。破绽是 `$MFT` 存的是带点原名。
13. **索引项整块复制**：把 A 目录的 INDX 块写到 B 目录，让 B "看起来"有并不存在的文件（raw 写）。破绽是索引项里的父引用仍指向 A 的记录号。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `dir /r`、`dir /x` | 快速看流名与 8.3 短名 | 目录上出现 `:$I30:$INDEX_ALLOCATION` 属正常 |
| `Get-Item -Stream *` | 列全部流与长度 | 比 `dir /r` 更适合脚本化 |
| Sysinternals `streams.exe -s` | 递归扫流 | `-s` 递归、`-d` 删除（分析时不要加 `-d`） |
| `fsutil 8dot3name query/set/strip/scan` | 卷级短名策略与清理 | `strip` 会重写索引，破坏现场 |
| MFTECmd | 解析 `$MFT`/`$J` 导出 CSV | 主名与属性级信息需配合其它工具 |
| INDXParse | 解析 `$I30` 索引项与 slack | 能直接捞出被删项的旧名 |
| `fls`/`istat`/`icat`（TSK） | 目录枚举、属性打印、流导出 | `istat` 会列出命名流 |
| `dfir_ntfs` | Python 逐属性解析 | 处理属性列表比 TSK 更灵活 |
| `ntfsls`/`ntfscat`（ntfs-3g） | 挂载外快速列目录/取流 | 读 `:$J` 需 `streams_interface=windows` |
| Volatility3 `windows.mftscan` | 内存镜像里的记录扫描 | 可与磁盘版对照找"只在内存出现"的文件 |
| Registry Explorer | 查 MUICache/UserAssist 补执行痕迹 | 名字被藏时用执行痕迹反推 |
| `Get-ChildItem -Attributes ReparsePoint` | 识别云占位/重解析 | 避免把 0 字节占位当空文件 |

```powershell
# Find-StreamAndShortName.ps1 —— 只读脚本：列出目录树里的命名流与短名异常
# 用法：pwsh -File .\Find-StreamAndShortName.ps1 -Root C:\cases\sample
param([Parameter(Mandatory)][string]$Root)
$fso = New-Object -ComObject Scripting.FileSystemObject   # 只读调用，不修改任何对象
$rows = foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue) {
    $streams = @()
    try { $streams = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop |
        Where-Object { $_.Stream -ne ':$DATA' } | ForEach-Object { $_.Stream }) } catch { }
    $short = ''
    try { $short = $fso.GetFile($f.FullName).ShortName } catch { }
    # 短名缺失说明该卷/目录未生成 8.3；有短名但与长名首段不相似，值得看
    $suspiciousShort = $false
    if ($short) {
        $longBase = [IO.Path]::GetFileNameWithoutExtension($f.Name).ToUpper()
        $shortBase = [IO.Path]::GetFileNameWithoutExtension($short).ToUpper()
        $prefix = ($shortBase -split '~')[0]
        $suspiciousShort = -not $longBase.StartsWith($prefix)
    }
    if ($streams.Count -gt 0 -or $suspiciousShort) {
        [pscustomobject]@{
            Path        = $f.FullName
            Length      = $f.Length
            Streams     = ($streams -join ';')
            ShortName   = $short
            ShortAnomaly= $suspiciousShort
        }
    }
}
$rows | Format-Table -AutoSize -Wrap
"命名流或短名异常条目: $($rows.Count)（Length 只统计默认流，簇占用需另查）"
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `:$I30:$INDEX_ALLOCATION` 当恶意流 | 每个目录都会出现，是索引存放位置 | 看该流是否可读、是否对应 0xA0 属性 |
| 用 `dir` 的结果验证 `$MFT` 的改动 | 两者本就可能不同步，等于循环论证 | 用 `fls`/`istat` 直读记录，再单独看索引 |
| 认为删了文件短名就消失 | 短名随记录与索引项保留，直到 strip | `fsutil 8dot3name scan` 查残留 |
| 把 `Get-Item` 的 Length 当文件真实大小 | 只统计未命名流，ADS 不计入 | `Get-Item -Stream *` 求和，或看簇占用 |
| 认为 ADS 可以直接执行 | Win7 后多数启动路径拒绝流路径 | 实测 `CreateProcess`，观察错误码与落盘副本 |
| 认为 MOTW 只由浏览器写入 | 解压器、Office、脚本都会写或传播 | 看流内容的 `ZoneTransfer` 段与写入时间 |
| 在挂载的线上卷上跑 strip/删除 | 破坏现场，且会写入新的 USN 记录 | 一切修改只在副本上做，原卷只读 |
| 忽略 4Kn 扇区与簇大小 | 记录偏移算错，读出乱码 | 先 `fsutil fsinfo ntfsinfo` 确认扇区/簇大小 |
| 把 INDX slack 里的旧名当成当前文件 | 目录里并不存在该名字，误报为"隐藏文件" | 按索引项 0x0C 标志位截断，只统计有效项 |

## 进阶方向

1. **索引项与记录的多版本对齐**：结合 VSS 快照里的 `$I30` 与当前卷索引，重建"名字变化史"（改名、复用、覆盖各阶段的残留）。
2. **短名冲突建模**：在实验卷上批量制造 8.3 冲突，测出不同构建的退化命名规则，形成"短名指纹"识别表（部分阈值未验证）。
3. **`::$DATA` 规范化的版本差异**：逐 API（`CreateFile`、`DeleteFile`、Shell）测 `file.txt::$DATA`、尾随点/空格的规范化结果，得到可用于绕过的路径形式清单。
4. **ADS 与云同步**：OneDrive/SharePoint 同步客户端对命名流的处理不一致，可能造成"本地有流、云端无流"的证据缺口（未验证）。
5. **ReFS 与 Dev Drive**：ReFS 无 8.3 短名，命名流语义不同，需要一套独立的判据（取证可行性未验证）。
6. **索引块与磨损均衡**：SSD 上 INDX 块的旧版本可能残留在未 TRIM 的 LBA，配合芯片级读取可恢复更早的名字（与 TRIM 窗口强相关）。

## 参考来源

- [fsutil 8dot3name](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-8dot3name) （访问于 2026-12-14）
- [Naming Files, Paths, and Namespaces](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file) （访问于 2026-12-14）
- [FSCTL_READ_USN_JOURNAL（USN 原因位定义）](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_read_usn_journal) （访问于 2026-12-14）
- [Sysinternals Streams](https://learn.microsoft.com/en-us/sysinternals/downloads/streams) （访问于 2026-12-14）
- [williballenthin/INDXParse](https://github.com/williballenthin/INDXParse) （访问于 2026-12-14）
- [EricZimmerman/MFTECmd](https://github.com/EricZimmerman/MFTECmd) （访问于 2026-12-14）
- [libyal/libfsntfs（$FILE_NAME 与索引结构）](https://github.com/libyal/libfsntfs) （访问于 2026-12-14）
- [sleuthkit/sleuthkit（fls/istat 实现）](https://github.com/sleuthkit/sleuthkit) （访问于 2026-12-14）
