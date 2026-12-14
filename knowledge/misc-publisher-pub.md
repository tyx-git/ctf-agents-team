---
title: "CTF Misc - Publisher .pub 文档投递"
categories: ["misc"]
topics: [".pub 载体", "MSPUB.EXE", "CFB 复合文档", "Publisher VBA", "邮件合并数据源"]
signals: ["文件头为 D0CF11E0A1B11AE1 但扩展名是 .pub", "OLE 目录里出现 Contents 与 VBA 存储", "进程树出现 MSPUB.EXE 派生的 cmd.exe", "SummaryInformation 的 AppName 为 Microsoft Publisher", "ObjectPool 下存在嵌入对象", "Contents 流内出现 UNC 数据源字符串", "注册表 Publisher\\Security\\VBAWarnings 被改为 1", "机器上根本没有 MSPUB.EXE，双击时弹出打开方式"]
load_when: "题目给出一份扩展名是 .pub 或来历不明的复合文档、邮件附件样本或主机进程时间线，需要判断 Publisher 载体是否成立、宏与嵌入对象在哪、以及 2026-10 退役后这类投递链还剩什么时加载本文。"
---

# CTF Misc - Publisher .pub 文档投递

> **适用版本**：Publisher 2010–2021 与 Microsoft 365 Publisher（支持于 2026-10-01 终止，随后随 2611 版从 Microsoft 365 Apps 移除）；Windows 10 1903–11 25H2 上的 MSPUB.EXE 宿主行为
> **最后更新**：2026-12-14
> **覆盖**：.pub 的 CFB 容器结构、VBA 存储位置与提取路径、三类触发面（宏 / 嵌入对象 / 外部数据源）、MOTW 与宏阻断的实际闸门、以及退役窗口后的投递可行性判断。
> **参考**：Microsoft 官方 Publisher 退役公告与 Office 宏阻断策略文档、oletools 与 DidierStevensSuite 的开源实现、libyal 的 CFB 格式实现。
> **边界**：与 `knowledge/reverse-document-ooxml.md` 的分工是——它讲 OOXML（zip + 关系 + 部件）的解析与宏工程，本文讲 .pub 这种「CFB 非 OPC」载体为什么能整片躲开 OOXML 扫描器；与 `knowledge/misc-windows-motw.md` 的分工是——它讲 MOTW 的判定与容器传播，本文只讲 MOTW 在 Publisher 这条链上实际起不起作用。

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

.pub 的题面价值在于「一个所有队伍第一反应都会当成 OOXML 去解的文件」。先按下面九条确认它到底是 Publisher、还是伪装成 Publisher 的别的东西，再决定走结构解析还是走行为分析。

- 魔数：文件头 `D0 CF 11 E0 A1 B1 1A E1`，`file` 报 `Composite Document File V2 Document`，而不是 `Zip archive`。这是「CFB 而非 OPC」的第一判据。
- 扩展名与内部一致：`.pub` 且 `\x05SummaryInformation` 里 `AppName` 字段为 `Microsoft Publisher`；只改扩展名的 Word/Excel 文件在这一步就会露馅（AppName 是 `Microsoft Office Word` 或 `Microsoft Excel`）。
- 流清单：CFB 目录里出现 `Contents`（Publisher 的主内容流）、`Escher`（绘图数据）、`ObjectPool`（嵌入对象）、`VBA`（宏工程）四类名字的组合，基本可以定为 Publisher 文档。
- 宏存储：`VBA/Project`、`VBA/dir`、`VBA/_VBA_PROJECT` 与模块流齐全，说明文档带 VBA 工程；只有 `VBA` 目录名而没有子流，说明被剥离或截断。
- 进程：`MSPUB.EXE` 出现在进程树里，且命令行带文档路径；它派生的 `cmd.exe`/`powershell.exe`/`wscript.exe` 是宏或对象激活的强证据。
- 注册表：`HKCU\Software\Microsoft\Office\16.0\Publisher\Security\VBAWarnings` 存在且值为 `1`（启用所有宏），说明宿主侧闸门被人为放开；`16.0` 段随 Office 版本变化。
- 网络：`Contents` 流里出现 `\\host\share\` 形态的字符串，且时间线里伴随 SMB 连接（445）或 `System error 53/67`，说明命中了外部数据源路径。
- 事件：应用程序日志里 source 为 `Microsoft Office 16 Alerts` 的条目，通常对应宏被拦、ActiveX 被拦或受保护视图拒绝，是「打开但没执行」的判据。
- 缺失宿主：机器上没有 `MSPUB.EXE`，双击 `.pub` 弹出「选择打开方式」，或 `ShellExecute` 返回 `SE_ERR_NOASSOC (1155)`。2026 年之后这条信号会越来越常见。

## 核心知识点

### .pub 的容器结构：CFB 而非 OPC

OOXML（docx/xlsx/pptx）是 zip 包 + 关系部件，任何按 zip 写的扫描器都能进。.pub 走的是另一条路：它是 OLE2 复合文档（CFB），由 512 字节扇区、FAT 链、目录项与迷你流组成。两者在文件层面的差异决定了检测面的差异。

关键结构对照：

| 层 | OOXML | .pub（CFB） |
| --- | --- | --- |
| 外层 | zip（`PK\x03\x04`） | CFB 头（`D0 CF 11 E0 A1 B1 1A E1`） |
| 内容定位 | `[Content_Types].xml` + `_rels` | 目录项 + FAT 链 |
| 主内容 | `word/document.xml` 等 | `Contents` 流 |
| 宏 | `vbaProject.bin` 部件 | `VBA` 存储（MS-OVBA 结构） |
| 嵌入对象 | `embeddings/` 部件 | `ObjectPool` 下的子存储 |
| 元数据 | `docProps/*.xml` | `\x05SummaryInformation` 流 |

这张表的实用含义：`python-docx`、`openpyxl`、`unzip -l`、以及大量「解压看 XML」的脚本对 .pub **完全无效**，会直接报「不是 zip 文件」。CTF 里看到有人对 .pub 跑 `unzip`，就可以判定方向错了。

`Contents` 流是 Publisher 自有格式（不是 XML，也不是 RTF），内部按出版物的页面/对象组织，压缩方式与版本相关。想从中拿文本只能靠字符串提取或专用解析器；想拿宏则不必碰 `Contents`，直接看 `VBA` 存储。

`Escher` 流是绘图对象的数据（OfficeArt 记录），与 Word/Excel 里的同名流同源。它会出现在 .pub 里并不奇怪——Publisher 的图形层与 Office 共用这套结构。这也给了一个交叉判据：`Escher` 存在 + `Contents` 存在 + 无 `WordDocument` 流 = Publisher 而不是 Word。

### VBA 在 .pub 里的位置与提取面

Publisher 的 VBA 工程与 Word/Excel 一样遵循 MS-OVBA：`VBA` 存储下有 `dir`（压缩的工程目录流）、`_VBA_PROJECT`（版本与工程信息）、以及每个模块一条流（流名即模块名，如 `ThisDocument`、`Module1`）。源码在模块流里以压缩形式保存，`dir` 流里的 `PROJECTMODULES` 记录给出模块名与流名的映射。

提取路径从易到难：

1. `olevba` / `oledump.py`：对 CFB 通用，先 `-l` 列流，再按索引抽 `VBA/dir` 与模块流；遇到不认识的扩展名时用 `--decode` 或直接指定流索引。
2. `olefile` + 手写 MS-OVBA 解压：读 `dir` 流解析模块表，再按 `0x01` 压缩容器头逐模块解压。适合写进解题脚本。
3. 纯字符串兜底：`strings -el` 抓 UTF-16LE 的 `Auto_Open`、`Shell`、`CreateObject`、`URLDownloadToFile` 等标识，用于快速判断「有没有宏、宏想干什么」。

要注意的两点：其一，`VBA` 存储存在不等于宏会跑，宏是否执行取决于宿主的安全设置（下一节）；其二，模块流名与源码里的 `Attribute VB_Name` 可能不一致，解析时要按 `dir` 的映射走，不要按流名硬编码。

### 触发面：宏、嵌入对象、外部数据源

.pub 的「打开即触发」并不只有宏一条路。三类触发面按可靠性排序：

| 触发面 | 机制 | 是否需要用户交互 | 残留 |
| --- | --- | --- | --- |
| VBA 宏 | `ThisDocument` 级事件或显式宏，由宿主在打开/关闭时调用 | 取决于 Trust Center 设置 | `MSPUB.EXE` 子进程、AMSI 扫描记录 |
| 嵌入 OLE 对象 | `ObjectPool` 里的对象由对应服务器激活 | 通常需要双击/激活 | 子进程为对象服务器（如 `packager.exe`、`explorer.exe`） |
| 外部数据源 | 邮件合并/数据绑定指向 UNC 或 OLEDB | 打开并确认「链接数据源」 | 445 出站、`net use` 错误码、DNS 查询 |

宏这条线的细节：Publisher 的宏安全默认值**因版本而异**，历史上它对宏的提示弱于 Word/Excel，很长一段时间里 `.pub` 打开不会弹出和 `.doc` 同级的宏警告。这一点在 2016 之后逐步对齐到统一 Trust Center，但具体默认值必须读注册表实测，不能按「Office 都一样」推断。判据是 `VBAWarnings`：`1` 启用所有、`2` 禁用并通知、`3` 仅签名、`4` 禁用不通知。

嵌入对象这条线：`ObjectPool` 下的子存储带自己的 CLSID（在 `\x05CompObj` 里），激活时由 COM 拉起对应服务器。它不像宏那样在打开瞬间执行，但只要题面给出「双击图片后出网」的时间线，就应该去 `ObjectPool` 里找对象而不是找宏。

外部数据源这条线最容易被忽略，也最像真实投递：Publisher 的邮件合并可以链接 Excel/CSV/Access/ODBC 数据源，路径写成 `\\attacker\share\data.xlsx` 时，打开文档并确认链接就会发起 SMB 认证——不需要宏、不需要执行任何代码，只泄漏 NetNTLM。这条路径与 `knowledge/web-kerberos-ntlm-web.md` 的中继面直接衔接。

### MOTW、受保护视图与「打开即触发」的边界

MOTW（Zone.Identifier）决定文件是否被视为「来自 Internet」。2022-11 起 Windows 11 22H2 对 ISO/IMG/VHD 也会打 MOTW，所以「装进容器就洗掉标记」的旧结论早已失效。但对 .pub 来说，MOTW 的作用要分开看：

- Word/Excel/PowerPoint 有受保护视图（Protected View），MOTW 会先把文档放进只读沙箱，用户点「启用编辑」才进正常模式。Publisher 没有同等的受保护视图流程，MOTW 更多影响的是「宏是否被 Internet 宏策略拦下」。
- 2022 年起 Office 推行「阻止来自 Internet 的宏」策略，宏的来源判定依赖 MOTW。也就是说，MOTW 在 Publisher 上的实际效果是「宏被静默拦掉」而不是「文档进沙箱」。
- 因此「.pub 打开即触发」的正确表述是：**打开动作本身会拉起 MSPUB.EXE 并解析文档，但宏是否执行取决于 Internet 宏策略与 Trust Center**。解析层的攻击面（畸形 `Contents`、嵌入对象）与执行层的攻击面（宏）要分开评估。

题面识别：如果样本带 Zone.Identifier 且应用程序日志出现宏被拦的记录，那么「宏没跑」是策略结果，不是样本坏了。此时应转去查 `ObjectPool` 与外部数据源，而不是反复改宏。

### 退役窗口：2026-10-01 之后 .pub 的处置面

Microsoft 已公告 Publisher 支持于 2026-10-01 终止，并通过 2611 版更新把它从 Microsoft 365 Apps 中移除（Current Channel 在 2026 年 11 月中旬起陆续收到，Monthly Enterprise 稍晚）。这条时间线对攻防两侧的含义完全不同：

- 攻击侧：`MSPUB.EXE` 的在场率会快速下降。目标机没有 Publisher 时，`.pub` 双击只会弹「选择打开方式」，投递链在第一步就断。想让 `.pub` 继续可用，只能依赖目标预装 Publisher 2021/2019 等永久版本，或诱导用户安装——后者会留下明显的安装痕迹。
- 防守侧：不能再用「机器上有 Publisher 就说明是办公用途」这种弱推断；反过来，退役后仍在解析 `.pub` 的老版本 Publisher 不再获得安全更新，解析层漏洞的窗口被拉长。检测应当转向「谁在打开 .pub」而不是「Publisher 是否存在」。
- 取证侧：退役后 `.pub` 变成「低频格式」，一旦出现就是高价值线索。文件关联缺失本身也是证据：`assoc .pub` 为空、`ftype` 无对应项，说明这台机器从未装过或已卸载 Publisher。

判断口径：2026 年之后的题，如果环境里 Publisher 还装着，通常意味着题目刻意保留了这个载体；如果没装，那么 .pub 只可能作为「静态分析对象」出现，不要浪费时间在动态触发上。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 判据与说明 | 年份 / 版本锚点 |
| --- | --- | --- | --- |
| 仍然成立 | .pub = CFB，`Contents` 为自有格式 | 与 OOXML 扫描器完全不兼容，OI 工具链可解 | 2010–2021 格式稳定 |
| 仍然成立 | `VBA` 存储按 MS-OVBA 组织，可提取 | `olevba`/`oledump` 对 CFB 通用 | 2010 之后各版本 |
| 条件可用 | 宏在打开时执行 | 取决于 `VBAWarnings` 与 Internet 宏策略 | 2016 之后默认收紧 |
| 条件可用 | 外部数据源触发 SMB 认证 | 需用户确认链接数据源 | 2013 之后长期可复现 |
| 窗口收窄 | Publisher 作为投递载体 | 退役导致宿主缺失率上升 | 2026-10-01 支持终止，2611 版移除 |
| 窗口收窄 | 嵌入对象激活 | 依赖对象服务器与用户双击 | 2018 后 Office 收紧对象激活 |
| 已失效 | 「装进 ISO/VHD 就没 MOTW」 | 22H2 起容器也会被打标记 | 2022-11 起 |
| 仅历史题 | .pub 内嵌 Flash/ActiveX | Flash 已于 2020 年底停止支持 | 2021 年前样本 |

结论：2026 年的题里，.pub 更可能以「静态分析 + 结构辨析」的形式出现；把「打开即 RCE」当默认预期会踩空。

## 攻击链与解题流程

### Step 1：确认是 Publisher 还是伪装

**目的**：先把「CFB 但不是 Publisher」的可能性排掉，避免对着一个改名的 .doc 做 Publisher 分析。

**命令**：

```bash
file sample.pub
xxd -l 16 sample.pub
python -c "import olefile,sys; o=olefile.OleFileIO('sample.pub'); print('\n'.join('/'.join(e) for e in o.listdir()))"
```

**失败分支**：`file` 报 `Zip archive data` → 是 OOXML 改扩展名，转 `knowledge/reverse-document-ooxml.md` 的路径；报 `data` 或 `ASCII text` → 文件被截断或根本不是文档，先做 carving；`olefile` 抛 `NotOleFileError` → 头部损坏或被加密，检查前 8 字节是否仍是 CFB 魔数。

### Step 2：列流并定位 `Contents` / `VBA` / `ObjectPool`

**目的**：拿到结构清单，判断「有宏」「有嵌入对象」「只有内容」三种形态。

**命令**：

```bash
python oledump.py -l sample.pub
python -c "
import olefile
o = olefile.OleFileIO('sample.pub')
for e in o.listdir(streams=True, storages=True):
    print('/'.join(e), o.get_size('/'.join(e)) if o.exists('/'.join(e)) else '')
"
```

**失败分支**：`oledump.py -l` 报 `not a valid OLE file` 但 `file` 认得出 CFB → 头部扇区偏移被改（常见于拼接样本），用 `--offset` 找真实起点；列表里只有 `Contents` 没有 `VBA` → 无宏，转 Step 4 的嵌入对象与数据源；出现 `VBA` 但没有子流 → 工程被剥离，`strings` 里仍可能残留模块名。

### Step 3：提取 VBA 并确认模块映射

**目的**：拿到源码或至少拿到模块清单，为「宏做什么」定性。

**命令**：

```bash
python olevba.py --show-pcode sample.pub
python oledump.py -s 7 -v sample.pub
strings -el sample.pub | grep -Ei 'auto_open|shell|createobject|urldownloadtofile|wscript'
```

**失败分支**：`olevba` 输出 `No VBA macros found` → 宏不在 `VBA` 存储（可能被移到 `Contents` 或根本是旧式嵌入），转 Step 4；解压时报长度不匹配 → `dir` 流的模块表与模块流不同步（被手工改过），改按 `0x01` 容器头逐个尝试解压；`strings` 命中的关键词全是误报 → 用 `-el` 输出的偏移回到十六进制视图确认是否在 `VBA` 流区间内。

### Step 4：找嵌入对象与外部数据源

**目的**：在「宏被拦」的前提下，判断还有没有别的触发面。

**命令**：

```bash
python oledump.py -s 5 -d sample.pub | head -n 40
strings -el sample.pub | grep -E '^\\\\[A-Za-z0-9._-]+\\'
python -c "
import olefile
o = olefile.OleFileIO('sample.pub')
print([e for e in o.listdir() if e[0].startswith('ObjectPool')])
print(o.get_metadata().description if o.get_metadata() else '')
"
```

**失败分支**：`ObjectPool` 为空 → 无嵌入对象；`strings` 抓到 UNC 但文档里没有对应数据源字段 → 可能是缓存的历史路径，需在动态阶段确认是否真的发起连接；`\x05CompObj` 解出的 CLSID 在本机没有对应服务器 → 激活会失败并返回 `0x800401F3`（`CO_E_CLASSSTRING`），此时该触发面不成立。

### Step 5：动态验证与投递链结论

**目的**：确认「文档被打开后究竟发生了什么」，把静态结论落到行为证据上。

**命令**：

```powershell
# 隔离机：先开审计与监控，再打开样本
Start-Process -FilePath "sample.pub" -Wait
Get-WinEvent -LogName Application -MaxEvents 100 |
  Where-Object { $_.ProviderName -match 'Office' } |
  Select-Object TimeCreated, ProviderName, Id, Message
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'MSPUB' } |
  Select-Object TimeCreated, Message
```

**失败分支**：`Start-Process` 报「找不到应用程序」或 `ShellExecute` 返回 `SE_ERR_NOASSOC (1155)` → 宿主缺失（退役后常见），动态线终止，结论写「投递链不成立」；有 `MSPUB.EXE` 但没有子进程，且 Application 日志出现 Office 告警 → 宏被 Internet 宏策略拦，转 Step 4 的结论；出现 SMB 连接但无子进程 → 命中外部数据源，按凭据泄漏线分析。

## 常见变体与绕过

### 变体 1：纯宏版 .pub

`VBA` 存储完整，`Contents` 里是正常版面。机制差异是唯一触发面是宏；检测差异是子进程由 VBE7 运行时拉起，AMSI 会记录到 Publisher 宿主。

### 变体 2：嵌入 OLE 包

`ObjectPool` 里有 `Package` 对象，`\x05CompObj` 指向 `packager.dll`。机制差异是执行发生在对象激活而不是文档打开；检测差异是时间线上「打开后延迟数秒到数分钟才出子进程」。

### 变体 3：邮件合并 UNC 数据源

`Contents` 里有 `\\host\share\` 路径，无宏。机制差异是零执行、纯认证泄漏；检测差异是 445 出站 + DNS 查询 + `net use` 侧错误码，没有子进程。

### 变体 4：改扩展名伪装

`.pub` 改成 `.doc` 或 `.pdf` 骗过按扩展名分流的扫描器。机制差异是外壳不变、关联变了；检测差异是 `file` 输出的 CFB 类型与扩展名不一致，`AppName` 仍是 Publisher。

### 变体 5：CFB 拼接 / 双格式文件

CFB 头后接 zip 内容，或反之。机制差异是不同解析器看到不同视图；检测差异是 `file` 报第一种类型，`oledump` 与 `unzip` 各自能进步，需要按偏移分段分析。

### 变体 6：Publisher 2003 老格式

更早的 CFB 结构与流名略有差异。机制差异是 `Contents` 版本号不同；检测差异是 `olevba` 的模块映射可能失败，需回退到字符串与手工解压。

### 变体 7：带数字签名的 .pub

签名只保证「文件未被篡改」，不阻止宏。机制差异是签名让 SmartScreen/信誉更宽松；检测差异是签名时间与 `TimeDateStamp` 可能矛盾，签名主体与文档内容无关。

### 变体 8：退役后的无宿主变体

目标机没有 MSPUB.EXE。机制差异是投递链断在文件关联；检测差异是 `assoc .pub` 为空、`ShellExecute` 返回 1155，题目此时只可能考静态分析。

### 变体 9：与 .mht/.url 组合

`.pub` 只作为诱饵，真正的触发在外部链接。机制差异是触发点移出文档；检测差异是文档内只有 URL/UNC 字符串，出网行为由浏览器或 WebClient 产生。

### 变体 10：内容隐写

`Contents` 流尾部追加数据、或 `Escher` 流里藏载荷。机制差异是不依赖任何执行；检测差异是流长度与版面不符、熵异常，`olefile` 的 `get_size` 与目录项声明不一致。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `file` / `xxd` | 判魔数与真实类型 | `file` 对 CFB 报 Composite Document |
| `olefile`（Python） | 列流、取元数据、读流内容 | 只读，适合写进解题脚本 |
| `oledump.py` | 列流、按索引导出、VBA 解压 | `-l` 列表、`-s` 选流、`-v` 解压 |
| `olevba` | 提取 VBA 源码与可疑关键字 | `--show-pcode` 看 p-code |
| `7z l` | 以归档方式列 CFB 流 | 只列不解，适合快速看结构 |
| `ExifTool` | 读 `SummaryInformation` 元数据 | 能直接给 AppName/Author |
| `strings -el` | 抓 UTF-16LE 字符串 | UNC、模块名、宏关键字 |
| `libolecf`（libyal） | CFB 解析与导出 | 跨平台，适合批量 |
| Process Monitor | 抓 MSPUB 的文件/注册表/网络 | 过滤 `Process Name is MSPUB.EXE` |
| Sysmon | 进程创建与网络连接 | EventID 1 与 3 |
| YARA | 按 CFB + Publisher 特征打标 | 规则里用 `uint32be(0) == 0xD0CF11E0` |
| `Volatility3` | 镜像里找 `.pub` 与进程痕迹 | `windows.filescan` + `windows.cmdline` |

只读解析脚本（Python，只输出证据，不解压执行任何内容）：

```python
# pub-triage.py - 只读盘点 .pub 结构
import hashlib
import sys

import olefile


def main(path: str) -> int:
    with open(path, "rb") as fh:
        head = fh.read(8)
    print(f"magic={head.hex()} cfb={head == bytes.fromhex('d0cf11e0a1b11ae1')}")
    with open(path, "rb") as fh:
        print("sha256=" + hashlib.sha256(fh.read()).hexdigest())

    with olefile.OleFileIO(path) as ole:
        streams = ole.listdir(streams=True, storages=False)
        for entry in ole.listdir(streams=True, storages=True):
            name = "/".join(entry)
            size = ole.get_size(name) if ole.exists(name) and ole.get_type(name) == olefile.STGTY_STREAM else ""
            print(f"entry={name!r} size={size}")

        names = {"/".join(s) for s in streams}
        print("has_contents=" + str("Contents" in names))
        print("has_vba_dir=" + str(any(n.endswith("/dir") or n == "VBA/dir" for n in names)))
        print("has_objectpool=" + str(any(n.startswith("ObjectPool") for n in names)))

        if ole.exists("\x05SummaryInformation"):
            meta = ole.get_metadata()
            print(f"appname={meta.appname!r} author={meta.author!r} last_saved={meta.last_saved_time}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "sample.pub"))
```

脚本只做四件事：验魔数、算哈希、列条目、读元数据。它不调用任何 Office 组件，也不对 `Contents` 做解压，因此可以在分析机上安全批量跑。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `unzip -l sample.pub` 报「不是 zip 文件」就判定样本损坏 | .pub 是 CFB，不是 OOXML | `file` 看是否为 Composite Document；`xxd -l 8` 对魔数 |
| `olevba` 无输出就断言「没有宏」 | 宏可能在 `Contents` 或对象里，或 `VBA` 存储被剥离 | `oledump.py -l` 看是否有 `VBA` 目录；`strings -el` 找模块名 |
| 打开样本后没有子进程，判定「样本是干净的」 | 宏被 Internet 宏策略拦，或宏只在关闭时触发 | Application 日志找 `Microsoft Office 16 Alerts`；读 `VBAWarnings` 实际值 |
| 双击 .pub 没反应，误以为文件损坏 | 目标机没有 MSPUB.EXE（退役后常见） | `assoc .pub`、`ftype`、`Get-Command mspub.exe`；`ShellExecute` 返回 1155 |
| 看到 `ObjectPool` 就认为会执行 | 嵌入对象需要激活，且 CLSID 服务器可能不存在 | `\x05CompObj` 解 CLSID；缺失服务器时报 `0x800401F3` |
| `strings` 抓到 UNC 就当凭据泄漏证据 | 那是缓存的历史路径，未必触发连接 | 动态阶段抓 445 出站；`net use` 报 53/67 表示路径不可达 |
| 用 `olefile` 读 `Contents` 得到乱码就放弃 | `Contents` 是 Publisher 私有格式，非文本 | 改用字符串与结构偏移分析；宏走 `VBA` 流，不必解 `Contents` |
| 认为给 .pub 打 MOTW 就能阻止执行 | Publisher 无 Protected View，且解析仍会发生 | 对比有/无 MOTW 两次打开的子进程与事件 |

## 进阶方向

1. 对 `Contents` 流做多版本差分，找出页面对象表的固定偏移，写一个只读的版面/对象枚举器，替代「只能 strings」的现状。
2. 复现「邮件合并指向 UNC」的完整链路：从 `Contents` 里的路径字符串，到 445 出站，到 `net use` 错误码，形成一条可写进报告的证据链。
3. 研究 Office 的 Internet 宏策略在 Publisher 上的落地细节：MOTW 与 `VBAWarnings` 谁优先、被拦时落哪个事件。
4. 用 YARA 写「CFB + AppName=Microsoft Publisher + 含 VBA 存储」的复合规则，评估在大量良性 .pub 样本上的误报率。
5. 观察 2611 版移除 Publisher 后，`.pub` 文件关联、图标、`ftype` 项的清理情况，作为「退役取证」的基线。
6. 把 .pub 与 .mht/.url 的组合链做时间线对齐，区分「文档内触发」与「外部链接触发」在日志上的不同指纹。

## 参考来源

- [Microsoft Publisher will no longer be supported after October 2026](https://support.microsoft.com/en-us/publisher/microsoft-publisher-will-no-longer-be-supported-after-october-2026)（访问于 2026-12-14）
- [Macros from the internet are blocked by default in Office](https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked)（访问于 2026-12-14）
- [oletools（olevba / oledump 同源工具链）](https://github.com/decalage2/oletools)（访问于 2026-12-14）
- [DidierStevensSuite（oledump.py 所在仓库）](https://github.com/DidierStevens/DidierStevensSuite)（访问于 2026-12-14）
- [libolecf（CFB/OLE2 解析库）](https://github.com/libyal/libolecf)（访问于 2026-12-14）
- [7-Zip](https://www.7-zip.org/)（访问于 2026-12-14）
- [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)（访问于 2026-12-14）
- [YARA](https://github.com/VirusTotal/yara)（访问于 2026-12-14）
