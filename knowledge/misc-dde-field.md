---
title: "CTF Misc - Office DDE 字段执行"
categories: ["misc"]
topics: ["DDE/DDEAUTO 字段", "域更新与链接提示", "WINWORD 子进程", "受保护视图", "Excel DDE 公式"]
signals: ["document.xml 里出现 DDEAUTO 或 DDE 指令串", "OLE 文档的 WordDocument 流含 0x13 域起始符", "WINWORD.EXE 拉起 cmd.exe/powershell.exe/mshta.exe", "打开时弹出「此文档包含可能引用其他文件的链接」", "样本带 Zone.Identifier 且进入受保护视图", "登记表存在 DontUpdateLinks 或 UpdateAutomaticLinksAtOpen", "Excel 单元格公式以 =cmd| 或 = 应用名| 开头", "Defender ASR 1121/1122 命中 Office 子进程规则"]
load_when: "拿到无宏却仍要执行命令的 Word/Excel 样本、看到 DDEAUTO 字段或 =cmd| 公式、或需要判断域更新提示在当前 Office 版本上是否还会出现时加载本文。"
---

# CTF Misc - Office DDE 字段执行

> **适用版本**：Word 2016 – LTSC 2024 / Microsoft 365（16.0）；Excel 2016 – LTSC 2024 / Microsoft 365；Windows 10 20H2 – Windows 11 25H2
> **最后更新**：2026-12-14
> **覆盖**：`DDE`/`DDEAUTO` 字段的参数位与更新时机、链接提示与受保护视图闸门、Word 与 Excel 两条路径的差异、二进制/OOXML 中的字段表示与检测面
> **参考**：Microsoft 安全公告 4053440 与 DDE 安全配置文档、SensePost 2017 年的原始分析、Defender ASR 规则参考、MITRE ATT&CK T1559.002
> **边界**：`knowledge/reverse-document-ooxml.md` 讲 OOXML 包结构与部件关系，本文只讲字段（field）这条无宏执行路径；RTF 的 `\objupdate` 走对象自动更新，是与字段不同的一套机制，本文只在变体里对照，不展开。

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

- `.docx` 解包后 `word/document.xml` 里出现 `<w:instrText>DDEAUTO ...</w:instrText>` 或 `<w:fldSimple w:instr="DDEAUTO ...">`：字段型执行，和宏无关。
- 旧版 `.doc` 的 `WordDocument` 流里出现 `0x13`（域起始）、`0x14`（域分隔）、`0x15`（域结束）三连，中间夹着 `DDE`/`DDEAUTO` 明文（UTF-16LE）。
- RTF 里 `{\field{\*\fldinst DDEAUTO ...}}`：同样的字段，只是换了序列化方式。
- Excel：单元格公式以 `=cmd|`、`= <应用名>|` 开头，或公式里出现 `|'` 与 `!A1` 的组合，是 DDE 公式的典型形状。
- 进程：`WINWORD.EXE` 直接拉起 `cmd.exe`（常见 `/k`、`/c`）或 `powershell.exe`，父 PID 指向 WINWORD，命令行里没有 `-Embedding`。
- 对话框：打开文档时出现「此文档包含可能引用其他文件的链接。是否要用链接文件中的数据更新此文档？」——这是 DDE 被拦在用户确认处的标志。
- 视图：标题栏显示「受保护的视图」，同时没有任何子进程，说明字段根本没被更新。
- 注册表：`HKCU\Software\Microsoft\Office\16.0\Word\Options\DontUpdateLinks` 为 1，或策略 `HKCU\Software\Policies\Microsoft\Office\16.0\Word\options\UpdateAutomaticLinksAtOpen` 为禁用。
- 事件：4688/Sysmon 1 的 `ParentImage` 是 `WINWORD.EXE`；Defender ASR 命中记 1121（拦截）或 1122（审计）。
- 网络：字段里的命令若拉二阶段，出网进程是 `cmd.exe`/`powershell.exe` 而不是 `WINWORD.EXE`，这与会走 Word 自身出网的模板注入不同。

先按「有没有宏」和「字段在哪」分桶：

| 样本形态 | 宏 | 字段位置 | 典型闸门 |
| --- | --- | --- | --- |
| Word `.docx/.doc` | 无 | `document.xml` 或 `WordDocument` 流 | 链接更新提示 + 受保护视图 |
| Word `.docm` | 有 | 同上，可与宏并存 | 宏策略先拦，字段后拦 |
| Excel `.xlsx/.xls` | 无 | 单元格公式 / 定义名称 | Trust Center 的 DDE 服务器启动开关 |
| RTF `.rtf` | 无 | `\fldinst`（或 `\objupdate`，属另一条） | 打开时字段更新提示 |

## 核心知识点

### 字段语法：DDE 与 DDEAUTO 的参数位

- Word 域代码形如 `{ DDE <应用> "<主题>" "<条目>" }`，三个参数位：应用（要对话的 DDE 服务器，可以是可执行文件路径）、主题（会话主题）、条目（要取的数据项）。
- `DDEAUTO` 是 `DDE` 的自动更新版本：区别只在更新时机——`DDEAUTO` 在文档打开/打印等自动更新点触发，`DDE` 要用户手动更新域（全选后 F9）或勾选更新。
- 参数里的引号是分隔符而不是内容：主题与条目各自可以被引号包住，含空格时必须包；多余的参数位会被忽略，这是「塞参数」的空间。
- 无宏执行的关键在于「应用」可以是 `cmd.exe` 这类可执行文件：Word 向它发起 DDE 会话，实测中主题串会作为参数传给被拉起的进程，于是 `{ DDEAUTO <可执行文件> "<参数>" "" }` 就等价于一次进程创建。
- 域可以嵌套：外层 `IF`/`INCLUDETEXT` 包住内层 `DDEAUTO`，或者用 `SET` 先定义再引用，静态匹配只看第一层会漏。
- 域的显示状态有两种：显示结果（默认）与显示代码（Alt+F9 切换）；样本常把域结果设成空或一段正常文字，打开时看起来像普通段落。
- 域代码可以放在页眉、页脚、脚注、文本框里，`document.xml` 的不同部件都要扫，只看正文 `body` 会漏。
- `DDEAUTO` 不是「自动执行」的同义词：它只是「自动更新」，更新能否发生取决于提示与设置，这两层要分开判断。

### 触发条件：域更新、链接提示与受保护视图

- 自动更新点有四类：文档打开、打印（含打印预览）、邮件合并、以及用户手动全选更新域；`DDEAUTO` 在前三类里都会尝试。
- 打开时的闸门是链接提示：「此文档包含可能引用其他文件的链接」→「是」才更新，「否」则字段保持旧值、不执行。这条提示自 2017 年末的 Word 更新起成为默认行为。
- 第二道闸门是受保护视图：文件带 `ZoneId=3` 时以只读打开、字段不更新；用户点「启用编辑」后才进入第一道闸门。
- 第三道闸门是设置：Word 选项 → 高级 → 常规 → 「打开时更新自动链接」被取消勾选，等价于注册表 `HKCU\Software\Microsoft\Office\16.0\Word\Options\DontUpdateLinks=1`，此时连提示都不弹，直接不更新。
- 策略镜像：`HKCU\Software\Policies\Microsoft\Office\16.0\Word\options` 下的 `UpdateAutomaticLinksAtOpen`/`DontUpdateLinks` 由组策略写入，优先级高于用户设置；具体 0/1 语义以 Microsoft 安全公告 4053440 与对应 GP 条目为准。
- 打印路径常被忽略：即使打开时点了「否」，用户打印时若勾选「打印前更新域」，`DDEAUTO` 仍会跑；这条路径的检测点是打印后台进程与 `WINWORD.EXE` 的子进程时间关系。
- 宏策略（`VBAWarnings`、`blockmacroexecutionfrominternet`）对字段**完全无效**：它们只控制 VBA 工程加载，字段走的是另一条解析路径。这是「无宏免杀」的核心逻辑。
- 真正能拦字段的是「受保护视图」「链接更新提示」「DontUpdateLinks」三者之一，以及 ASR 的「阻止 Office 应用创建子进程」规则。

### 时效性：当前版本窗口与失效分层

| 状态 | 判定 | 年份/版本锚点 |
| --- | --- | --- |
| 仍然成立 | Word 2016–LTSC 2024/365 仍完整支持 `DDE`/`DDEAUTO` 域，合法场景（链接 Excel 数据）未被移除 | 2024-10 LTSC 2024 |
| 仍然成立 | 宏策略拦不住字段，`VBAWarnings=4` 的机器上字段仍会按提示更新 | 2017 至今 |
| 条件可用 | 打开即更新需要用户在链接提示上点「是」，且未处于受保护视图 | 2017 年末起默认提示 |
| 条件可用 | Excel 的 `=cmd|...` 公式需要 Trust Center 里「启用动态数据交换服务器启动」被勾选，默认关闭 | 2018 后默认关闭 |
| 窗口收窄 | ASR「阻止 Office 应用创建子进程」在多数托管终端上开启，`WINWORD→cmd` 直接被拦并记 1121 | 2020 后普及 |
| 窗口收窄 | 邮件网关与 EDR 已把 `DDEAUTO` 当作高危字符串，纯文本匹配即可命中，绕过需要拆字段 | 2023 后 |
| 已失效 | 2017 年原始分析里「打开即静默执行、无任何提示」的形态，在现代默认配置下不再成立 | 2017-11 公告 4053440 |
| 仅历史题 | Office 2010/2013 时代默认不弹链接提示、且宏与字段都不设防的环境 | 2016 前 |

- 版本陷阱：Office 2016/2019/2021/2024/365 的注册表前缀都是 `16.0`，字段行为差异只能靠补丁级别区分，不能靠主版本号。
- 今天还能不能落地，取决于三件事：样本是否带 MOTW（决定是否受保护视图）、`DontUpdateLinks` 是否为 1、ASR 子进程规则是否开启。
- 2024–2026 的实战重心从「Word 字段」转向「Excel 公式 + 外部工作簿」，因为 Excel 的 DDE 开关是用户级、默认关闭但可被社工诱导打开。

### Word 与 Excel 两条 DDE 路径的差异

- Word 侧是「字段」：域代码在文档正文/页眉里，更新时机由 `DDEAUTO` 与链接提示控制，执行体是字段参数里的可执行文件。
- Excel 侧是「公式」：单元格写 `=<应用>|<主题>!<条目>`，例如 `=cmd|' /C <命令>'!A0`；Excel 在计算该单元格时向 DDE 服务器发起会话。
- Excel 的闸门是 Trust Center → 外部内容 → 「启用动态数据交换服务器启动」（默认未勾选）；未勾选时公式返回错误值或弹安全提示，不执行。
- Excel 还有「外部链接」与「定义名称」两个藏点：公式可以放在定义名称里被别的单元格引用，静态扫单元格文本会漏。
- Excel 的触发时机是「计算」，所以打开、重算（F9）、切换工作表都可能触发；受保护视图下同样不计算。
- Word 的字段可以完全无宏，Excel 的公式也可以完全无宏，两者都不受 `VBAWarnings` 约束，但都受「受保护视图 + 用户确认 + 信任中心开关」约束。
- 检测差异：Word 看 `WINWORD.EXE` 的子进程；Excel 看 `EXCEL.EXE` 的子进程，且父进程命令行里常带 `/automation` 或工作簿路径。
- 兼容差异：Excel 365 对 `=cmd|` 的拦截比 Word 字段更早（Trust Center 直接挡），所以现代样本更偏向 Word 字段或 Excel 的「外部工作簿链接」。

### 二进制与 OOXML 里的字段表示

- OOXML 复杂域用 `<w:r><w:fldChar w:fldCharType="begin"/></w:r>` + `<w:instrText>DDEAUTO ...</w:instrText>` + `separate` + 结果 + `end` 五段表示；简单域直接用 `<w:fldSimple w:instr="...">` 包住结果。
- 两种写法可以混用，且 `w:instr` 属性里的引号会被转义成 `&quot;`，正则匹配时要先反转义。
- 旧版 `.doc` 用 `0x13`/`0x14`/`0x15` 三个控制字符标记域的起、分隔、止；域代码以 UTF-16LE 明文存在 `WordDocument` 流里，`strings -el` 就能看到。
- RTF 用 `{\field{\*\fldinst <指令>}{\fldrslt <结果>}}`；`\fldinst` 后的内容就是域代码，`\*` 表示后续控制字是「指令」而非格式。
- 字段还可以藏在 `w:txbxContent`（文本框）、`w:hdr`/`w:ftr`（页眉页脚）、`w:footnote`（脚注）里，解包后要遍历 `word/*.xml` 而不是只读 `document.xml`。
- `.docm` 里字段与 VBA 并存时，宏先加载、字段后更新；宏被策略拦下不影响字段，两者是独立的两条路。
- 文档保护（`w:documentProtection`）只限制编辑，不阻止打开时的字段更新；「只读推荐」同理。
- 数字签名只保证内容未被篡改，不改变字段是否更新；签名文档照样弹链接提示。

### 进程与网络残留：WINWORD→cmd 的父子链

- 最直接的证据是 `WINWORD.EXE` 的子进程：`cmd.exe`、`powershell.exe`、`mshta.exe`、`rundll32.exe`、`wscript.exe`，且命令行里能看到字段参数传过去的串。
- 时间关系比进程名更有说服力：子进程创建时间与文档打开时间相差不到数秒，且父进程 PID 对应刚启动的 WINWORD 实例。
- 4688 需要开「审核进程创建」并启用命令行包含；`Creator Process Name` 字段直接给出父进程名，省去按 PID 关联。
- Sysmon 1 的 `ParentImage`、`ParentCommandLine`（只有文档路径）、`IntegrityLevel`（继承自 Word，通常是 Medium）三个字段组合即可定性。
- 网络侧：Word 自身出网说明走的是模板/远程内容；`cmd.exe`/`powershell.exe` 出网说明字段已经执行到第二阶段，两者的 `Image` 不同。
- 文件侧：字段执行的命令常先落一个文件到 `%TEMP%`，Sysmon 11 的 `Image` 是 `cmd.exe` 或 `powershell.exe`，不是 `WINWORD.EXE`。
- 内存侧：`WINWORD.EXE` 会加载 `cmd.exe` 不需要的模块；如果只做进程名白名单，`cmd.exe` 由 Office 拉起这一条父子关系才是判据。
- 反查：如果只看到 `cmd.exe` 而没有父进程信息，用 4688 的 `ProcessId`/`Creator Process Id` 反查，或用 Sysmon 1 的 `ProcessGuid` 串起整条链。

## 攻击链与解题流程

### Step 1：解包并定位字段

**目的**：在不解包执行的前提下，把文档里所有域代码列出来。

**命令**：

```powershell
python .\tools\find_fields.py .\sample.docx
# 旧格式
python .\tools\find_fields.py .\sample.doc
# 快速粗看
Select-String -Path .\sample.docx -Pattern 'DDEAUTO' -Encoding Byte -ErrorAction SilentlyContinue
```

**失败分支**：脚本报 `BadZipFile` → 不是 OPC（可能是 `.doc` 或 RTF），按文件头分流；`0x13` 找不到但文档明显有域 → 域在页眉/文本框部件里，遍历 `word/*.xml` 全量再扫；`strings` 只看到 `DDE` 看不到 `DDEAUTO` → 可能是手动更新的 `DDE` 域，触发条件不同。

### Step 2：判定域类型与参数位

**目的**：区分 `DDE` 与 `DDEAUTO`，并读出应用/主题/条目三个参数，判断会不会真的拉起进程。

**命令**：

```powershell
python .\tools\find_fields.py .\sample.docx --verbose
```

**失败分支**：解析出的指令里参数被引号包成一体（`"cmd.exe /c ..."` 整体一个参数）→ 参数位错位，实际可能不执行 → 用 Word 打开后按 Alt+F9 看域代码原文；指令里出现 `MERGEFORMAT` 等开关 → 那是格式开关不是参数，去掉后再解析。

### Step 3：读信任边界

**目的**：确认这台机器上「提示 / 受保护视图 / 不更新」三种结局会落到哪一种。

**命令**：

```powershell
Get-Item .\sample.docx -Stream Zone.Identifier -ErrorAction SilentlyContinue
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Options" /v DontUpdateLinks
reg query "HKCU\Software\Policies\Microsoft\Office\16.0\Word\options" /v UpdateAutomaticLinksAtOpen
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids -ErrorAction SilentlyContinue
```

**失败分支**：`reg query` 返回「系统找不到指定的注册表项或值。」→ 未显式设置，走默认（提示 + 自动更新）；`Get-MpPreference` 报「无法识别」→ 非 Defender 或旧版本，改查第三方 EDR 策略；`Get-Item -Stream` 报「找不到流」→ 无 MOTW，受保护视图不会触发，只剩提示与 DontUpdateLinks 两道闸。

### Step 4：受控打开并观察提示与子进程

**目的**：只观察对话框、进程与模块，确认闸门位置，不引入真实载荷。

**命令**：

```powershell
$w = Start-Process winword.exe -ArgumentList "$PWD\sample.docx" -PassThru
Start-Sleep -Seconds 6
Get-CimInstance Win32_Process -Filter "ParentProcessId=$($w.Id)" |
  Select-Object Name, ProcessId, CommandLine
Get-Process WINWORD | Select-Object Id, MainWindowTitle
```

**失败分支**：`Start-Process` 报 `0x80070002` → `winword.exe` 不在 PATH，用 `App Paths` 全路径；无子进程但弹出链接提示 → 提示未被点「是」，属预期，记录对话框标题即可；`0x80070005` → 受保护视图只读，先 `Unblock-File` 或复制到非 MOTW 路径再试。

### Step 5：清理与复盘

**目的**：清样本，并把「提示是否出现、是否点是、子进程何时起」串成时间线。

**命令**：

```powershell
Remove-Item .\sample.docx -Force
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 100 |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'WINWORD' } |
  Select-Object TimeCreated, @{n='Msg';e={$_.Message.Substring(0,200)}}
```

**失败分支**：`Get-WinEvent` 报「没有与指定选择条件匹配的事件」→ Sysmon 未装或通道停用 → `Get-Service sysmon64`；`Remove-Item` 报 `0xC0000043`（共享冲突）→ Word 仍持有句柄，先 `Stop-Process -Name WINWORD`；事件里只有 `WINWORD.EXE` 自身没有子进程 → 字段没被更新，回 Step 3 核对三道闸。

## 常见变体与绕过

### 变体 1：DDEAUTO 换 DDE

机制差异：`DDE` 只在手动更新域时触发，打开时安静，适合「先交付、后诱导用户全选按 F9」。检测差异：打开阶段无任何事件，检测点前移到用户操作之后的进程创建。

### 变体 2：域放页眉/文本框

机制差异：把 `DDEAUTO` 塞进 `w:hdr`、`w:txbxContent`、`w:footnote`，正文看起来干净。检测差异：只扫 `word/document.xml` 的脚本会漏，需遍历全部 `word/*.xml`。

### 变体 3：w:fldSimple 简写

机制差异：用 `<w:fldSimple w:instr="DDEAUTO ...">` 一行表示，没有 `fldChar` 三段结构。检测差异：只匹配 `instrText` 的规则漏报；同时匹配 `w:instr` 属性。

### 变体 4：旧版 .doc 的 0x13 域

机制差异：`.doc` 用 `0x13/0x14/0x15` 控制字符标记域，代码是 UTF-16LE 明文。检测差异：需要按二进制解析 `WordDocument` 流；`strings -el` 能粗看，但域边界要自己按控制字符切。

### 变体 5：Excel `=cmd|` 公式

机制差异：`=<应用>|<主题>!<条目>` 触发 DDE 会话，`cmd|' /C ...'!A0` 是经典形状。检测差异：看 `EXCEL.EXE` 的子进程与 Trust Center 的 DDE 开关，公式本身在 `xl/worksheets/sheet1.xml`。

### 变体 6：Excel 定义名称藏公式

机制差异：公式写在定义名称（`xl/workbook.xml` 的 `definedName`）里，由单元格引用触发，单元格文本看起来只是 `=MyName`。检测差异：扫 `definedName` 的 `value`，不能只看单元格。

### 变体 7：外部工作簿链接

机制差异：用「编辑链接」把外部工作簿指到远程共享，更新链接时拉起认证或触发远程内容。检测差异：`xl/externalLinks/` 目录与 `.rels` 的 `Target`，网络侧是 `EXCEL.EXE` 出网。

### 变体 8：嵌套 IF 包 DDEAUTO

机制差异：`{ IF ... "{ DDEAUTO ... }" "" }`，外层条件为真才展开内层，静态串被拆开。检测差异：正则要允许跨域嵌套，或直接把所有 `DDE` 子串都当命中。

### 变体 9：RTF 的 \fldinst

机制差异：RTF 序列化同一字段，`{\field{\*\fldinst DDEAUTO ...}}`，Word 打开 RTF 时按同样规则更新。检测差异：RTF 是文本但控制字密集，需先解 `\*` 指令再匹配；与 `\objupdate` 是两套机制。

### 变体 10：打印路径触发

机制差异：打开时用户点「否」，但打印时勾选「打印前更新域」，`DDEAUTO` 在打印阶段跑。检测差异：子进程创建时间与打印任务时间对齐，`spoolsv.exe` 与 `WINWORD.EXE` 的事件相邻。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `python zipfile` | 解 OPC 看 `word/*.xml` | 遍历全部部件，不只 `document.xml` |
| `lxml`/`ElementTree` | 解析 XML 取 `w:instr` | 注意命名空间与 `&quot;` 反转义 |
| `olefile` | 读 `.doc` 的 `WordDocument` 流 | 按 `0x13/0x14/0x15` 切域 |
| `strings -el` | 粗看 UTF-16LE 明文 | 快速定性，不做精确解析 |
| `oledump.py` | 列 CFB 流 | 配合 `-s` 抽 `WordDocument` |
| Word 自身 | `Alt+F9` 看域代码 | 最权威的解析结果 |
| `Sysmon` | 进程/文件/网络 | 重点 1、11 |
| `Procmon` | 文件与注册表时序 | 过滤 `Process Name is WINWORD.EXE` |
| `Get-CimInstance` | 列子进程 | 只读，查 `ParentProcessId` |
| `reg query` | 读 `DontUpdateLinks` | 用户键与策略键都读 |
| `Get-MpPreference` | 查 ASR 规则 ID | 与 1121/1122 事件对账 |
| `YARA` | 匹配 `DDEAUTO` 与 `=cmd|` | 覆盖 OOXML、`.doc`、RTF 三种编码 |

只读脚本：抽取 Word 文档里的域代码，标注类型与参数，不执行任何内容。

```python
# 用法: python find_fields.py sample.docx [--verbose]
import sys, re, zipfile, html

path = sys.argv[1]
verbose = "--verbose" in sys.argv
pat = re.compile(r"(DDEAUTO|DDE)\b[^<\"']*", re.I)

if zipfile.is_zipfile(path):
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not (name.startswith("word/") and name.endswith(".xml")):
                continue
            xml = z.read(name).decode("utf-8", "replace")
            for m in re.finditer(r'w:instr(?:Text)?[^>]*>(.*?)<|w:instr="([^"]*)"', xml, re.S):
                text = html.unescape((m.group(1) or m.group(2) or "").strip())
                if pat.search(text):
                    print(f"[{name}] {text}")
                    if verbose:
                        print("    tokens:", pat.findall(text), "len:", len(text))
else:
    import olefile
    ole = olefile.OleFileIO(path)
    raw = ole.openstream("WordDocument").read()
    for chunk in raw.split(b"\x13")[1:]:
        head = chunk.split(b"\x14")[0]
        text = head.decode("utf-16-le", "ignore").strip("\x00\r\n ")
        if pat.search(text):
            print(f"[WordDocument] {text}")
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 打开后弹链接提示，点「否」就没有子进程 | 这是预期行为，提示就是闸门 | 记录对话框文本，别判定为「样本失效」 |
| 完全没弹提示，也没执行 | `DontUpdateLinks=1` 或策略禁用更新 | `reg query` 用户键与策略键 |
| 只读打开、无提示 | 带 MOTW，进了受保护视图 | `Get-Item -Stream Zone.Identifier` |
| 域代码明明存在，脚本却扫不到 | 域在页眉/文本框/脚注部件，或用了 `w:fldSimple` | 遍历 `word/*.xml`，同时匹配 `w:instr` |
| `.doc` 里 `strings` 找不到 `DDEAUTO` | 代码是 UTF-16LE 且被 `0x13` 分隔 | 用 `strings -el` 或按控制字符切 |
| Excel 公式在，但单元格不执行 | Trust Center 的 DDE 服务器启动未勾选 | 看 Excel 选项 → 信任中心 → 外部内容 |
| 子进程父是 `explorer.exe` 而不是 `WINWORD` | 命令走了 `ShellExecute` 或协议处理器 | 4688 的 `Creator Process Name` |
| ASR 事件 1121 出现但用户说没看到拦截 | 规则处于审计模式时记 1122，拦截才记 1121 | `Get-MpPreference` 的规则动作 |

## 进阶方向

- 对比 `DDE` 与 `DDEAUTO` 在打开、打印、邮件合并三个更新点的实际行为，做一张「触发点 × 闸门」矩阵。
- 研究 `DontUpdateLinks` 与 `UpdateAutomaticLinksAtOpen` 的优先级，找出组策略与用户设置冲突时的最终生效值。
- 把只读脚本扩成批量扫描器：支持 `.docx/.doc/.rtf/.xlsm` 四种容器，统一输出「域类型 + 参数 + 所在部件」。
- 在开启 ASR 子进程规则的机器上复现，确认拦截发生在 `CreateProcess` 前还是之后，以及进程树是否仍留痕。
- 研究 Excel 定义名称与外部链接两个藏点，量化「只扫单元格」的漏报率。
- 观察打印路径触发时的完整事件序列（`spoolsv.exe` 与 `WINWORD.EXE` 的相邻关系），补充检测规则。
- 阅读 Microsoft 安全公告 4053440 的 feature control 列表，理解每个键控制的到底是哪一层。

## 参考来源

- [Microsoft Security Advisory 4053440 — Securely opening documents that have DDE fields](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2017/4053440)（访问于 2026-12-14）
- [Securely opening documents that have Dynamic Data Exchange fields（配置与键值说明）](https://learn.microsoft.com/en-us/troubleshoot/microsoft-365-apps/settings/how-to-securely-open-office-documents-that-have-dde-fields)（访问于 2026-12-14）
- [SensePost — Macro-less Code Exec in MSWord（2017 原始分析）](https://sensepost.com/blog/2017/macro-less-code-exec-in-msword/)（访问于 2026-12-14）
- [Update automatic links at Open — 注册表与策略条目](https://gpsearch.extrememanual.net/en/reg/hkcu/software/policies/microsoft/office/16.0/word/options/@L_UpdateautomaticlinksatOpen)（访问于 2026-12-14）
- [Block macros from running in Office files that come from the Internet](https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked)（访问于 2026-12-14）
- [MITRE ATT&CK T1559.002 — Inter-Process Communication: Dynamic Data Exchange](https://attack.mitre.org/techniques/T1559/002/)（访问于 2026-12-14）
- [Microsoft Defender — Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)（访问于 2026-12-14）
- [MITRE ATT&CK T1204.002 — User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/)（访问于 2026-12-14）
