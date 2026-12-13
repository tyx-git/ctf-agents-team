---
title: "CTF Reverse - CHM 帮助文件投递"
categories: ["reverse"]
topics:
  - "CHM/ITSF 容器的目录块与压缩存储结构"
  - "hh.exe 的解析路径与 ms-its/mk:@MSITStore 协议"
  - "hhctrl.ocx Shortcut 对象与 MSHTML 内容执行面"
  - "MOTW 与附件管理器对 CHM 的拦截点"
  - "hh.exe 进程树与镜像加载的检测规则"
  - "下载阻断增强后的残余场景验证"
signals:
  - "文件头偏移 0 处为 ITSF（49 54 53 46），版本字段为 2 或 3"
  - "解包后出现 ::DataSpace/Storage/MSCompressed/Content 存储"
  - "hh.exe 命令行带 .chm 路径且父进程是 explorer.exe"
  - "hh.exe 拉起 cmd.exe、powershell.exe、mshta.exe 或 rundll32.exe"
  - "命令行或网页文本中出现 ms-its:、mk:@MSITStore:、its: 前缀"
  - "文件存在 Zone.Identifier 且 ZoneId=3，来源为邮件或浏览器"
  - "hh.exe 会话中出现 hhctrl.ocx 镜像加载"
  - "打开时弹出「打开文件 - 安全警告」且发布者显示为未知"
load_when: "遇到 .chm 附件或 hh.exe 相关进程活动时加载本文，用于解析 ITSF 结构、判断当前 Windows 的打开与拦截行为，并设计可验证的检测规则。"
---

# CTF Reverse - CHM 帮助文件投递

> **适用版本**：Windows 11 24H2 (26100) / Windows 10 22H2 (19045)；hh.exe 与 hhctrl.ocx 取系统自带版本（10.0.26100 系列）；ITSF 容器格式自 1997 年未变，跨版本一致
> **最后更新**：2026-12-14
> **覆盖**：CHM 的 ITSF 结构与目录块、hh.exe 的打开路径与内容执行面、MOTW/附件管理器的拦截点、进程树与镜像加载检测；不覆盖 HTML Help 工程（.hhp/.hhc）的编写、CHM 内嵌字体/图片的取证细节、以及 Office 文档类投递的通用手法
> **参考**：MITRE ATT&CK T1218.001（Compiled HTML File）、Microsoft Learn 的 HtmlHelp API 参考、libmspack/chmlib 的实现说明、Sysinternals 文档
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 分工：该文讲 Windows 侧容器投递的通用面（MOTW、附件管理器、压缩包与镜像挂载的共性判定），本文只讲 CHM 独有的 ITSF 结构、hh.exe 执行链与 Shortcut/MSHTML 两条内容执行面；容器通用结论一句带过并指向该文件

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

九条信号按「能不能打开 → 里面是什么 → 打开始发生了什么」排列。前三条纯静态，后六条要动进程。

1. **`ITSF` 魔数**
   - 看到：`Format-Hex .\x.chm -Count 1` 首四字节是 `49 54 53 46`，即 ASCII `ITSF`。
   - 意味着：确认是编译后的 HTML Help，不是 `.hlp`（老 WinHelp，魔数不同）也不是 zip。
   - 下一步：读 0x04 的版本字段，2 或 3 都是正常产物；版本离谱说明被改过或根本不是 CHM。

2. **`::DataSpace` 存储路径**
   - 看到：`7z l x.chm` 输出里有 `::DataSpace/NameList`、`::DataSpace/Storage/MSCompressed/Content`。
   - 意味着：这是标准 CHM 的双层结构——外层 ITSF 目录，内层 LZX 压缩的 HTML 存储。
   - 下一步：`7z x x.chm -oout` 拆出内容树，先看有没有 `.html`、`.js`、`.hta`、`.lnk`。

3. **`#SYSTEM` / `#STRINGS` / `#WINDOWS`**
   - 看到：解包后有 `/#SYSTEM`、`/#STRINGS`、`/#URLSTR`、`/#WINDOWS` 这类以 `#` 开头的条目。
   - 意味着：`#SYSTEM` 记录默认首页、标题、窗口定义；`#URLSTR`/`#URLTBL` 记录外链映射，是判断「打开即跳转」的关键。
   - 下一步：`strings -e l` 与 `strings` 双跑，看 `#URLSTR` 里是否有 `http`、`file:`、`ms-its:`。

4. **`hh.exe` 的父进程是 explorer.exe**
   - 看到：Sysmon EID 1，`Image` 以 `\hh.exe` 结尾，`ParentImage` 是 `explorer.exe`，`CommandLine` 带 `.chm`。
   - 意味着：用户双击打开了 CHM，走的是 Shell 关联而不是脚本调用；这一步之前的投递链要看文件从哪来。
   - 下一步：回溯该文件的 EID 11 创建事件与 `Zone.Identifier` 写入时间。

5. **`hh.exe` 出现子进程**
   - 看到：`hh.exe` 拉起 `cmd.exe`、`powershell.exe`、`mshta.exe`、`rundll32.exe`、`wscript.exe` 之一。
   - 意味着：内容执行面已被触发（Shortcut 对象或脚本宿主），这是 CHM 从「文档」变「执行器」的分界。
   - 下一步：立刻按 `ProcessGuid` 抓全链，重点看子进程命令行里的 URL 与落地路径。

6. **`hhctrl.ocx` 被加载**
   - 看到：Sysmon EID 7，`Image` 为 `hh.exe`，`ImageLoaded` 以 `\hhctrl.ocx` 结尾。
   - 意味着：HTML Help 控件已实例化，后面的脚本/Shortcut 才有宿主；没有这条，说明 CHM 还没真正渲染。
   - 下一步：确认 `hhctrl.ocx` 的签名与版本，非系统目录路径的 `hhctrl.ocx` 是侧加载信号。

7. **命令行里有 `ms-its:` 或 `mk:@MSITStore:`**
   - 看到：`CommandLine`、浏览器地址栏或文档正文出现 `ms-its:C:\...\x.chm::/a.html` 或 `mk:@MSITStore:...`。
   - 意味着：有人在用 ITS 协议从 CHM 内部取页面，这条路径可绕过「直接双击 CHM」的可见性，也能指向远程 UNC。
   - 下一步：`reg query HKCR\ms-its` 与 `HKCR\its` 确认协议处理器仍注册；再确认目标路径是本机还是 UNC。

8. **`Zone.Identifier` 与安全警告**
   - 看到：`Get-Item -Stream Zone.Identifier x.chm` 有 `ZoneId=3`，双击时弹「打开文件 - 安全警告」，发布者「未知」。
   - 意味着：附件管理器已给文件打上 Internet 区标记，这是当前 Windows 上 CHM 唯一的默认拦截点。
   - 下一步：记录弹窗上「始终询问」复选框状态——它对应 `Zone.Identifier` 里的 `ZoneId` 与 Shell 的 `AttachmentServices` 缓存，决定后续是否还提示。

9. **打开后无进程但文件被改写**
   - 看到：`hh.exe` 一闪而过，`%TEMP%` 下出现新文件，或 CHM 自身时间戳变化。
   - 意味着：`-decompile` 类行为或内容里的写文件逻辑已执行；也可能是杀软先隔离再放回造成的假象。
   - 下一步：Procmon 过滤 `Process Name is hh.exe`，看 `CreateFile` 的 `Desired Access` 与路径，别只看有没有子进程。

## 核心知识点

### 容器结构：ITSF 头、PMGL/PMGI 目录块与 MSCompressed 存储

CHM 是两层结构。外层是 ITSF（Info-Tech Storage Format）：偏移 0 处 `ITSF` 魔数，0x04 是版本（2 或 3），0x08 是头部长度（常见 0x60），0x10 是最后写入的 FILETIME，0x14 是 LCID。头之后是目录块，用 `PMGL`（叶块，直接列条目）和 `PMGI`（索引块，指向叶块）两种签名标记；条目名是长度前缀的字节串，因此**可以用签名扫描做粗粒度结构体检，但不等于完整目录解析**——要精确列表还是得走 libmspack/chmlib。

内层是命名存储：`::DataSpace/NameList` 记录有哪些 DataSpace，标准 CHM 只有一个 `Uncompressed` 与一个 `MSCompressed`。`::DataSpace/Storage/MSCompressed/Content` 是 LZX 压缩的内容流，`.../Transform/{...}/InstanceData/ResetTable` 是 LZX 的复位表，解压器靠它做随机访问。所以「7z 能解 CHM」不是 7z 懂 HTML Help，而是它实现了 ITSF + LZX。

内容树里的关键条目：

- `/#SYSTEM`：默认首页（`Default Topic`）、标题、窗口定义、`#IVB` 偏移。
- `/#STRINGS`：窗口名、首页路径等字符串表。
- `/#URLSTR` + `/#URLTBL`：外链映射表，判断「打开即外连」的第一现场。
- `/#WINDOWS`：窗口尺寸/导航面板定义，可被用来做「看起来正常」的伪装。

### hh.exe 的打开路径与协议处理器

`hh.exe` 是 System32 下的微软签名二进制，作为 HTML Help 启动器存在。三条常见调用形态：

1. 双击 `.chm` → Shell 按 `HKCR\.chm` 关联到 `hh.exe`，命令行形如 `hh.exe "C:\path\x.chm"`。
2. `hh.exe -decompile <dir> <chm>` → 把 CHM 解到目录，是分析侧最常用的官方解包参数，也是攻击侧可用作「签名二进制写文件」的原语。
3. 协议/单子（moniker）调用 → `ms-its:<path>::<internal>` 或 `mk:@MSITStore:<path>::<internal>`，由 `itss.dll` 处理，取 CHM 内部页面渲染。这条路径的价值在于：入口可以是一个链接而不是文件本体，目标可以是 UNC 路径。

`hh.exe` 的退出码不可靠：内容渲染失败、脚本被策略拦、页面 404 都可能返回 0。判断是否真正渲染，看 `hhctrl.ocx` 有没有被加载，而不是看退出码。

### 内容执行面之一：MSHTML 脚本宿主

HTML Help 用 MSHTML 渲染内容，脚本（JScript/VBScript）在 `hh.exe` 进程内经脚本引擎求值。历史上 CHM 内容按「本地计算机」区域处理，脚本权限比 Internet 区宽，这是 CHM 能当执行器用的根本原因。

现代 Windows 的约束来自三处：区域映射（`Urlmon` 的 zone 判定）、`hhctrl.ocx` 的 ActiveX 实例化策略、以及脚本引擎自身的对象模型裁剪。表现为「某些 `CreateObject` 调用失败、某些对象能建」。因此分析结论必须写成「在 X 版本上，Y 对象可建/不可建」，而不是「CHM 能执行脚本」。

判定方法很直接：在隔离机跑一次，Procmon 抓 `hh.exe` 的 `Process Create` 与 `Load Image`，再对照内容里的 `<script>` 与 `object` 标签，就能把「哪一行触发了哪个动作」对上。

### 内容执行面之二：hhctrl Shortcut 对象

`hhctrl.ocx` 除了提供 `HtmlHelp` API 的宿主，还注册了一个 Shortcut 控件。它的语义与 `.lnk` 接近：由内容里的 `object` 标签实例化，属性给定目标命令，控件被「实现」时按命令执行。相比脚本宿主，它不依赖脚本引擎，因此脚本被限制时它可能是残余面。

判定要点：

- 内容里出现 `classid` 指向 `hhctrl.ocx` 注册的 Shortcut 控件（具体 CLSID 以本机 `HKCR\CLSID` 枚举为准，不要照抄别处的 GUID）。
- 属性里出现 `Command`、`Item`、`Window` 三件套。
- 打开后 `hh.exe` 直接产生子进程而没有 `Load Image` 出脚本引擎 DLL。

微软对这条面做过多次收敛，且与 MOTW 联动：带 Internet 区标记的 CHM 在实例化时更容易被拦或弹窗。**具体到某构建号是否仍可执行必须实测**，本文不给「通用可用」结论。

### 时效性：当前版本窗口与失效分层

- **格式层**：ITSF v2/v3、PMGL/PMGI、LZX 压缩、`::DataSpace` 命名，1997 年至今未变。Win10/Win11 都能正常解析，缩略图与索引器也照旧。这一层不会失效。
- **执行器层**：`hh.exe` 仍在 `System32`，仍是微软签名，仍接受 `-decompile`。没有任何版本移除它——这是 CHM 至今仍被使用的结构性原因。
- **内容执行层（条件可用）**：脚本宿主与 Shortcut 对象没有「一刀切关闭」，而是逐版本打补丁 + 与区域判定联动。当前状态应记为**条件可用**：同一份 CHM 在不同构建号上可能一个动作成功、另一个被拦。
- **投递层（已显著收紧）**：浏览器下载对 `.chm` 的提示与拦截在 2023–2025 逐步加强；邮件网关普遍做附件类型过滤与压缩包拆包；企业侧把 `hh.exe` 子进程纳入 LOLBin 检测。**失效主要发生在投递层，不是格式层**。
- **失效原因归类**：①区域判定收紧（MOTW 传播更完整）；②`hhctrl.ocx` 的 ActiveX 实例化策略变化；③终端检测把 `hh.exe → 子进程` 当成高置信规则；④网关层直接拦扩展名。定位「为什么这台机器不跑」时，按这四层顺序排查，别一上来就怀疑样本被改。

### 检测面：进程树、镜像加载与文件创建

三组事件就够：

- **进程树**：`explorer.exe → hh.exe → (cmd|powershell|mshta|rundll32|wscript).exe`。中间这条边正常办公几乎不出现，出现即高危。注意 `hh.exe` 也会正常拉起 `hh.exe` 自身（多窗口）与 `hhctrl.ocx` 宿主，别把这些当子进程链。
- **镜像加载**：EID 7 中 `Image=hh.exe` 且 `ImageLoaded` 以 `hhctrl.ocx`、`itss.dll`、`mshtml.dll`、`jscript9.dll` 结尾。`jscript9.dll` 被加载基本等于脚本已求值。
- **文件与网络**：EID 11 在 `%TEMP%`、`Downloads` 生成 `.chm`；EID 22 出现 `hh.exe` 发起的 DNS 查询；EID 3 出现 `hh.exe` 的连接。CHM 自身不联网，联网一定来自内容或子进程。

## 攻击链与解题流程

### Step 1 确认容器与来源

**目的**：先分清「文件是不是真 CHM」「从哪来」，避免把 `.hlp`、改扩展名的 zip 或下载损坏的半成品当成样本。

**命令**：

```powershell
Format-Hex .\mail_attachment.chm -Count 1 | Out-String
Get-Item -Stream Zone.Identifier .\mail_attachment.chm -ErrorAction SilentlyContinue
Get-AuthenticodeSignature .\mail_attachment.chm | Format-List Status
Get-FileHash .\mail_attachment.chm -Algorithm SHA256
```

**失败分支**：没有 `ITSF` 头但扩展名是 `.chm` → 改看真实类型（`TrID`/`file`），可能是 `.hlp`、zip 或纯 HTML；有 `ITSF` 但 `7z` 报错 → 目录块被破坏，退到 hex 层按 `PMGL` 签名找条目；无 `Zone.Identifier` 但明显来自邮件 → 说明经过了压缩包/镜像容器中转，MOTW 在容器层被截断，这正是要记录的关键差异。

### Step 2 解包与结构枚举

**目的**：拿到内容树，确认首页、脚本、外链与嵌入对象，形成「打开后应该发生什么」的预期。

**命令**：

```powershell
# 方式一：7z（跨平台，推荐）
7z l .\mail_attachment.chm
7z x .\mail_attachment.chm -o.\chm_out -y
# 方式二：官方 hh.exe 解包
hh.exe -decompile .\chm_out2 .\mail_attachment.chm
# 内容侧速查
Get-ChildItem .\chm_out -Recurse -File | Group-Object Extension | Sort-Object Count -Descending
Select-String -Path .\chm_out\*.htm* -Pattern "script|object|classid|Command" -List
```

**失败分支**：`hh.exe -decompile` 无输出且目录为空 → 参数顺序反了（目标目录在前、CHM 在后），或 CHM 缺少 `#STRINGS`；7z 能列不能解 → LZX 复位表异常，换 `chmextract`（libmspack）；解出的 HTML 全是乱码 → 内容为 UTF-16/GBK，用 `strings -e l` 与 `iconv` 分别试。

### Step 3 定位执行面

**目的**：在执行前把「哪条路会跑起来」写清楚——脚本宿主、Shortcut 对象、外链跳转、还是诱导用户点内嵌文件。

**命令**：

```powershell
# 脚本与对象
Select-String -Path .\chm_out\*.htm*,.\chm_out\*.js -Pattern "<script|CreateObject|ActiveXObject|classid|Shortcut" |
  Select-Object Path,LineNumber,Line
# 外链映射
strings -e l .\chm_out\#URLSTR 2>$null
strings .\chm_out\#URLSTR 2>$null | Select-String "http|file:|ms-its|\\"
# 内嵌可执行/快捷方式
Get-ChildItem .\chm_out -Recurse -Include *.exe,*.dll,*.lnk,*.url,*.hta
```

**失败分支**：`#URLSTR` 解不出可读字符串 → 它是二进制表，需按 `#URLTBL` 偏移解析，改用 `#SYSTEM` 的 `Default Topic` 直接打开首页观察；内容里没有明显脚本和对象 → 执行面可能在跳转后的远程页面，把 `#URLSTR` 里的 URL 当第一优先级；只有 `.lnk`/`.url` → 这是诱导型，不是自动执行型，复现时必须模拟用户双击。

### Step 4 复现打开行为

**目的**：在隔离机上把「打开 → 渲染 → 执行」跑通，并记录每一层拦截状态（MOTW 提示、脚本被拦、ActiveX 被拦）。

**命令**：

```powershell
# 隔离机：先保留 MOTW 复现一次，再解除复现一次，对比差异
Start-Process hh.exe -ArgumentList '.\mail_attachment.chm'
Unblock-File .\mail_attachment.chm        # 等价于去掉 Zone.Identifier
# 同步抓行为
procmon /Quiet /Minimized /BackingFile C:\tmp\chm.pml
# 结束后用 Procmon 过滤：Process Name is hh.exe
#   Operation: Process Create / Load Image / Create File / RegOpenKey
```

**失败分支**：双击完全无反应 → 检查 `HKCR\.chm` 关联是否被安全软件改写；有窗口但内容空白 → 首页路径大小写不匹配（CHM 内部路径大小写敏感），改从 `#SYSTEM` 取实际首页名；脚本被拦 → 记录被拦对象名（`WScript.Shell`、`Shell.Application` 等），这是版本矩阵的关键字段；解除 MOTW 后才执行 → 说明拦截点在附件管理器，不在内容层，结论要写「投递层受限，执行层未失效」。

### Step 5 遥测固化与版本矩阵

**目的**：把结论固化成可复用规则，并明确「哪个版本、哪一层生效」，避免写成通用可用。

**命令**：

```powershell
# 进程树规则（伪查询，落到 SIEM 时按字段名调整）
#   Image endswith '\hh.exe' AND ParentImage endswith '\explorer.exe'
#   AND CommandLine contains '.chm'
# Sysmon 侧核对
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 500 |
  Where-Object { $_.Message -match "hh\.exe" } | Select-Object TimeCreated,Id
# 协议处理器是否注册（决定 ms-its 链是否可用）
reg query HKCR\ms-its /ve
reg query HKCR\its /ve
```

**失败分支**：`reg query` 报「系统找不到指定的注册表项」→ 该构建号未注册 `ms-its`，`mk:@MSITStore:` 仍是后备写法，两条要分别测；Sysmon 无历史数据 → 现场只有 Procmon/EDR 可用，改用 EDR 的进程树视图；版本矩阵出现矛盾（同版本两机不同）→ 差异在 Office/IE 组件版本或安全软件，把这两项也纳入矩阵。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价/检测面 |
|---|---|---|---|
| Shortcut 对象直执行 | 内容层未被策略拦 | 不经脚本引擎，直接走控件 | `hh.exe` 子进程边极显眼 |
| MSHTML 脚本执行 | 脚本引擎未被裁剪 | 可做条件判断与延时 | 加载 `jscript9.dll` 即暴露 |
| 内嵌 `.lnk` / `.url` 诱导 | 需要用户交互 | 自动执行变手动点击 | 依赖社工，成功率不稳 |
| `mk:@MSITStore:` 外链 | 入口是链接而非文件 | 可用 UNC 指向远程 CHM | 网络访问与 SMB 遥测 |
| 改扩展名/双扩展名 | 网关只按扩展名拦 | `.chm` 伪装成 `.pdf`/`.doc` | 打开时类型不符易被发现 |
| 容器中转（ISO/VHD/zip） | 目标会挂载或解压 | MOTW 在容器层被截断 | 挂载行为本身是检测点 |
| `hh.exe -decompile` 写文件 | 已有命令执行或不需执行 | 借用签名二进制落盘 | 目录产物固定，易溯源 |
| 依赖 IE 引擎的 ActiveX | 目标保留旧组件 | 老组件在新系统上仍注册 | 组件版本差异导致不稳定 |
| CHM 内嵌字体/图片夹带 | 只求出网或载荷分发 | 静态扫描不解析媒体 | 需解析二进制才可见 |

`mk:@MSITStore:` 这条变体值得单独记：它把「文件」变成「URL」，于是入口可以是邮件正文里的链接、可以是 `.url` 文件、也可以是另一个文档里的超链接。判定时看的是 URL 前缀而不是文件扩展名，很多基于扩展名的规则会整条漏掉。

## 工具与脚本模板

1. **7-Zip**：`7z l` / `7z x` 直接读写 CHM，跨平台且不需要 Windows；`7z l -slt` 能给出每个条目的压缩方式与大小，用来判断是否 LZX。
2. **hh.exe**：系统自带，`-decompile <dir> <chm>` 是官方解包；分析时优先用它验证「系统自己怎么解」，与 7z 结果对比可发现畸形结构。
3. **libmspack（chmextract）**：`chmextract x.chm`，对损坏/非标准 CHM 的容错比 7z 好，也是很多工具链的底层实现。
4. **chmlib**：C 库，提供 `chm_open`/`chm_enumerate`，写自定义解析器时比从零实现 ITSF 快得多。
5. **strings / binwalk**：`strings -e l` 抓 UTF-16 字符串，`binwalk` 找内嵌的 PE/zip；对未压缩存储的 CHM 特别有效。
6. **YARA**：按 `ITSF` 魔数、`::DataSpace`、`MSCompressed`、`classid` 组合写规则；注意 CHM 条目名大小写混用，规则里要用 `nocase`。
7. **Process Monitor**：过滤 `Process Name is hh.exe`，看 `Process Create`、`Load Image`、`Create File`、`RegOpenKey`，是复现阶段唯一能给出完整时序的工具。
8. **Process Explorer**：看 `hh.exe` 的加载模块列表，确认 `hhctrl.ocx`、`itss.dll`、`mshtml.dll`、`jscript9.dll` 是否在场，比 Sysmon 更直观。
9. **Sysmon**：EID 1/7/11/22 四件套；`ImageLoad` 要显式开规则，否则 EID 7 不出现。
10. **Sigcheck**：`sigcheck -a -h x.chm`，对 CHM 本身验签（多数样本无签名），同时看文件版本信息是否被伪造。
11. **CyberChef**：手工处理 LZX 之外的编码层（UTF-16、GBK、base64），配方可保存复用，避免每次写临时脚本。
12. **Volatility 3**：内存镜像里回溯 `hh.exe` 的命令行与父进程，适用于「文件已被删、只剩内存」的场景。

最小体检脚本：只读解析 ITSF 头并做结构统计，不渲染、不调用 hh.exe。

```python
#!/usr/bin/env python3
# chm_triage.py —— CHM(ITSF) 容器体检：纯字节解析，不渲染内容
import struct, sys, os, re, datetime

def parse(path):
    d = open(path, "rb").read()
    info = {"file": os.path.basename(path), "size": len(d)}
    if d[:4] != b"ITSF":
        info["error"] = "not ITSF (no 0x49545346 magic)"
        return info
    ver, hlen = struct.unpack_from("<II", d, 4)     # 0x04 版本 / 0x08 头长
    info["version"], info["header_len"] = ver, hlen
    ft = struct.unpack_from("<Q", d, 0x10)[0]       # 0x10 FILETIME
    if ft:
        # Windows FILETIME 起点 1601-01-01，转 UTC 便于比对时间线
        info["mtime"] = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
    info["lcid"] = hex(struct.unpack_from("<I", d, 0x14)[0])   # 0x14 语言 ID
    # 目录块签名：PMGL 叶块 / PMGI 索引块，计数即可判断结构是否完整
    info["pmgl"] = d.count(b"PMGL")
    info["pmgi"] = d.count(b"PMGI")
    info["lzx"] = d.count(b"MSCompressed")          # 压缩存储标记
    # 条目名启发式：可打印 ASCII 串里以 :: / # / 开头的短串
    names = re.findall(rb"[ -~]{4,96}", d)
    keep = []
    for n in names:
        s = n.decode("ascii", "replace")
        if s.startswith(("::", "#")) and s not in keep:
            keep.append(s)
    info["entries"] = keep[:24]
    return info

for p in sys.argv[1:]:
    i = parse(p)
    if "error" in i:
        print(f"{i['file']}: {i['error']}")
        continue
    print(f"{i['file']}  size={i['size']}  ITSFv{i['version']}  hdr={i['header_len']}")
    print(f"  mtime={i.get('mtime', '?')}  lcid={i['lcid']}  "
          f"PMGL={i['pmgl']}  PMGI={i['pmgi']}  LZX={i['lzx']}")
    for e in i["entries"]:
        print("  entry:", e)
```

判读：`ITSFv3` 是主流；`PMGL` 为 0 说明目录块缺失，文件基本是残件；`LZX=0` 说明内容未用 `MSCompressed` 存储（可能是 Uncompressed 或非标准产物）；条目名里出现 `::DataSpace/Storage/MSCompressed/Content` 才算结构完整。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
|---|---|---|
| `7z l` 能列出条目，`7z x` 报错 | 目录块完好但 LZX 复位表损坏 | 换 `chmextract` 试；`7z l -slt` 看 method 字段是否 LZX |
| `hh.exe -decompile` 无产物 | 参数顺序反了（先目录后文件） | 按 `hh.exe -decompile <dir> <chm>` 重跑，确认目录事先存在 |
| 解包出来全是乱码 | 内容为 UTF-16LE 或 GBK | `strings -e l` 与 `iconv -f gbk` 分别试 |
| 双击无反应但 `hh.exe` 有进程 | 首页路径大小写不匹配 | 从 `#SYSTEM` 的 Default Topic 取准确大小写再试 |
| 有窗口、内容空白 | 内容依赖 IE 组件，组件缺或被杀软拦 | Process Explorer 看 `mshtml.dll` 是否加载 |
| 脚本不执行、无报错 | 脚本引擎被策略裁剪 | 逐对象测 `CreateObject`，记录哪个被拦，形成版本矩阵 |
| 开发机可执行、目标机静默 | MOTW 状态或安全软件差异 | 两机都跑 `Get-Item -Stream Zone.Identifier` 对比 |
| 明明删了文件，`hh.exe` 仍能打开 | Shell 有 CHM 缓存或文件被占用 | `handle.exe` 查占用；重启 explorer 后再验 |

## 进阶方向

- **构建号级的执行面矩阵**：同一份 CHM 在 19045 与 26100 上，脚本对象与 Shortcut 对象的可用性差异没有公开的完整对照表。需要自建探针按构建号跑，**未验证**。
- **`ms-its:` 在 UNC 路径下的远程加载行为**：SMB 重定向与 WebDAV 的差异会改变入口形态（文件 vs 链接），并且直接影响 MOTW 是否传播，需实测。
- **`hhctrl.ocx` 侧加载**：非 System32 路径的 `hhctrl.ocx` 是否会被 `hh.exe` 优先加载，取决于 DLL 搜索顺序与 KnownDLLs 配置，**未验证**，值得作为检测点继续追。
- **容器中转下的 MOTW 截断**：ISO/VHD/zip 中转后，CHM 落到磁盘时是否带 `Zone.Identifier`，与解压工具实现强相关，不同工具结论不同，需要按工具建表。

## 参考来源

- [MITRE ATT&CK T1218.001 System Binary Proxy Execution: Compiled HTML File](https://attack.mitre.org/techniques/T1218/001/) （访问于 2026-12-14）
- [HtmlHelpA function (htmlhelp.h)](https://learn.microsoft.com/en-us/windows/win32/api/htmlhelp/nf-htmlhelp-htmlhelpa) （访问于 2026-12-14）
- [libmspack 官方仓库](https://github.com/libyal/libmspack) （访问于 2026-12-14）
- [7-Zip 官网](https://www.7-zip.org/) （访问于 2026-12-14）
- [Process Monitor (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/process-monitor) （访问于 2026-12-14）
- [Sysmon (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Sigcheck (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck) （访问于 2026-12-14）
- [YARA 官方仓库](https://github.com/VirusTotal/yara) （访问于 2026-12-14）
- [Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) （访问于 2026-12-14）
