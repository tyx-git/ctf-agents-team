---
title: "CTF Misc - Visio .vsd 文档投递"
categories: ["misc"]
topics: ["Visio 宏文档", "OLE 复合文件", "Document_DocumentOpened", "宏安全策略", "VISIO.EXE 子进程"]
signals: ["附件或样本为 .vsd/.vss/.vst 等 Visio 旧格式", "文件头是 D0CF11E0A1B11AE1 的 CFB 容器", "CFB 内存在 VBA 存储与 _VBA_PROJECT 流", "oleid 报告 VBA Macros 为 Yes", "VISIO.EXE 拉起 cmd.exe/powershell.exe/wscript.exe", "样本带 Zone.Identifier 且 ZoneId=3", "Visio 宏设置为 1 或 2（启用/带通知启用）", "打开后 %TEMP% 出现新写入的可执行文件"]
load_when: "遇到 Visio 文档附件、VISIO.EXE 出现异常子进程、或需要判断 .vsd 宏在 Office 2016–2024/365 上是否还能落地时加载本文。"
---

# CTF Misc - Visio .vsd 文档投递

> **适用版本**：Visio 2010 – Visio LTSC 2024 / Microsoft 365 应用版（主版本号统一 16.0）；Windows 10 20H2 – Windows 11 25H2
> **最后更新**：2026-12-14
> **覆盖**：`.vsd/.vss/.vst` 的 CFB+VBA 容器布局、`Document_DocumentOpened` 入口、MOTW 与宏策略闸门、VISIO.EXE 侧检测面
> **参考**：Microsoft Learn 的 VBA 宏安全设置与「阻止 Internet 宏」文档、DISA STIG 的 Visio 条目、oletools/libolecf 开源实现
> **边界**：`knowledge/reverse-vba-macro.md` 讲 VBA 工程结构与宏脱壳的通用方法，本文只补 Visio 这一宿主的容器差异与触发条件；`knowledge/misc-windows-motw.md` 讲 MOTW 的产生与解除，本文只用它判定是否进受保护视图。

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

- 文件头 `D0 CF 11 E0 A1 B1 1A E1`：OLE 复合文件（CFB），`.vsd/.vss/.vst` 走这条；`.vsdx/.vsdm` 是 `50 4B 03 04` 的 OPC zip，两者解析路径完全不同。
- 扩展名与真实格式错配：把 `.doc` 改名成 `.vsd` 时，CFB 目录里出现的是 `WordDocument` 流而不是 `VisioDocument` 流，Visio 会报「文件已损坏」。
- CFB 目录同时出现 `VisioDocument` 流与 `VBA` 存储：`VBA` 下应有 `dir`、`_VBA_PROJECT`、`PROJECT`、`PROJECTwm` 与模块同名流；缺 `dir` 基本可判工程被裁剪。
- `oleid` 输出 `VBA Macros: Yes`、`Encrypted: No`，且 `VisioDocument` 流存在，是「可执行宏文档」的最小判据。
- 进程树：`VISIO.EXE` 的子进程出现 `cmd.exe`、`powershell.exe`、`wscript.exe`、`mshta.exe`，且父 PID 指向 VISIO。
- 模块加载：`VBE7.DLL`（VBA 7.1 运行时）被加载进 `VISIO.EXE`，说明 VBA 引擎初始化过；只在打开纯图形文档时不出现。
- 文件系统：`%TEMP%` 出现与样本同名不同扩展的残留、或 Sysmon 11 记录到 `VISIO.EXE` 在临时目录新建可执行文件。
- 备用数据流：`Get-Item -Stream Zone.Identifier` 输出 `ZoneId=3` 与 `HostUrl=`，同时窗口标题却是「受保护的视图」，说明还没点「启用编辑」。
- 注册表：`HKCU\Software\Microsoft\Office\16.0\Visio\Security\VBAWarnings` 为 1/2；策略键 `HKCU\Software\Policies\Microsoft\Office\16.0\Visio\security\blockmacroexecutionfrominternet` 为 0/缺失，才可能出宏。
- 事件：4688（需开命令行审计）或 Sysmon 1 的 `ParentImage` 为 `VISIO.EXE`；Defender 的 ASR 命中记录在 `Microsoft-Windows-Windows Defender/Operational` 的 1121/1122。

三种打开结果对应三组判据，先把结果定下来再看样本：

| 打开结果 | 判据组合 | 结论 |
| --- | --- | --- |
| 静默打开、宏执行 | 无 `Zone.Identifier` + `VBAWarnings` 为 1 + 不在策略禁用范围 | 默认配置下罕见，多为受信任位置或已解除锁定 |
| 弹黄条、点「启用内容」后执行 | `VBAWarnings` 为 2，或 3 且签名受信 | Visio 2016 后的典型默认路径 |
| 只读「受保护的视图」 | `ZoneId=3` 且未点「启用编辑」 | 宏根本没加载，别在此阶段下「宏失效」结论 |

## 核心知识点

### 容器结构：.vsd 是 CFB，不是 OPC

- `.vsd` 是 OLE2 复合文件：512 字节文件头（`sector shift` 9 表示 512 字节扇区，12 表示 4096 字节），之后是 FAT/DIFAT 扇区表与目录项（directory entry，128 字节一条），流按扇区链串起来。
- 目录里的关键项：根项 `Root Entry`（含 `\x05SummaryInformation` 等属性集），`VisioDocument` 流（二进制绘图主体），以及可选的 `VBA` 存储。
- VBA 存储在 CFB 内是**子存储**而不是流：`VBA/dir` 是压缩后的工程目录（模块名、源码偏移、引用），`VBA/_VBA_PROJECT` 保存工程级编译状态与版本字段，`VBA/PROJECT` 是文本工程文件，`VBA/PROJECTwm` 是窗体的中间态。
- 每个模块（`ThisDocument`、`Module1`…）各占一条流，内容是压缩的 p-code/源码；`dir` 流里的偏移表指向它们，所以「删掉 `dir` 但保留模块流」会让解析器看不到宏。
- 流名大小写不敏感，但 `VisioDocument` 这条是硬编码查找；把绘图主体改名会导致 Visio 打不开，而 VBA 解析器仍能看到 `VBA`。
- `.vsdx/.vsdm` 是 OPC：`[Content_Types].xml`、`_rels/.rels`、`visio/document.xml`、`visio/pages/page1.xml`、`visio/masters/`；宏文档额外有 `visio/vbaProject.bin` 与对应的 `Override` 声明。
- 两种容器可在同一台机器并存：Visio 2013+ 默认另存 `.vsdx`，但「Visio 2003–2010 绘图」仍在另存下拉项里（是否保留以本机 Visio 版本的下拉项为准）。
- 判容器只看前 8 字节即可，但要看宏必须按容器分别处理：CFB 用 `olefile`，OPC 用 `zipfile` + `[Content_Types].xml`。

### 宏入口：ThisDocument 与 Document_DocumentOpened

- Visio 的事件过程名与 Word 不同：Word 用 `Document_Open`，Visio 的 `ThisDocument` 里是 `Document_DocumentOpened`（打开完成后触发），另有 `Document_BeforeDocumentClose`、`Document_DocumentSaved`。照抄 Word 的过程名在 Visio 里只是一个普通 Sub，不会自动执行——这是最常见的「宏写了但不触发」原因（过程名以 Visio VBA 参考的 Document 事件列表为准）。
- 触发时机决定监控窗口：`Document_DocumentOpened` 在绘图加载完成后立刻跑，用户看到画布的同时子进程已经起来；`Document_BeforeDocumentClose` 把执行推迟到关闭，能避开「打开即观察进程」的短窗口监控。
- 过程体里落地执行的三类原语：VBA `Shell`（直接创建子进程，父进程是 `VISIO.EXE`）、`CreateObject("WScript.Shell").Run`（COM 在 VISIO.EXE 进程内激活，父进程同样是 VISIO.EXE）、`CreateObject("Shell.Application").ShellExecute`（走 shell，父进程可能变成 `explorer.exe`）。
- 参数拼接是最容易留下静态特征的位置：宏源码里的 `cmd.exe`、`powershell`、`http://`、Base64 长串会被 `olevba` 的启发式直接标红；拆串、`Chr()` 拼接、从文档属性/形状文本里读参数都能降低单条规则的命中，但拆串后 `Chr(99)&Chr(109)&Chr(100)` 这种模式本身也是特征。
- Visio 的宿主对象比 Word 多一层：形状（Shape）有 `Shape.Cells`、超链接（`Shape.Hyperlink`）、`Document.Pages`，恶意样本常把第二段参数藏在形状文本或自定义属性（`User.*` 单元格）里，宏只负责读取并执行。
- 宏之外的第二条路是嵌入 OLE 对象：`.vsd` 可内嵌 Package/OLE 对象，图标可伪装成 PDF；打开文档后双击对象由 OLE 服务器拉起外部程序，父进程取决于激活方式（进程内激活仍是 `VISIO.EXE`）。
- `VBE7.DLL` 是 VBA 7.1 运行时，Office 2016 之后没换过大版本；Visio 2024/365 仍是 16.0 + VBE7，所以「旧宏不兼容新版本」这个假设在 2026 年不成立。

### 时效性：当前版本窗口与失效分层

| 状态 | 判定 | 年份/版本锚点 |
| --- | --- | --- |
| 仍然成立 | `.vsd` 二进制格式在 Visio 2016/2019/2021/LTSC 2024/365 上都能打开，VBA 7.1 运行时未移除，事件模型未变 | 2024-10 Office LTSC 2024 发布后仍为 16.0 |
| 仍然成立 | CFB 解析链（`olefile`/`oledump`/`olevba`）对 `.vsd` 完全适用，检测侧不需要新版工具 | 2023–2026 工具链 |
| 条件可用 | 宏要跑必须过两道闸：MOTW/受保护视图点「启用编辑」，以及信任中心弹黄条点「启用内容」 | 2016 起默认「带通知禁用」 |
| 窗口收窄 | 「阻止来自 Internet 的宏」策略：2022-04 曾按通道默认开启，2022-07 回滚；2024 起回到「以策略/通道为准」，需现场读键值 | 2022-04 / 2022-07 两次变更 |
| 窗口收窄 | 邮件网关与 EDR 对 `.vsd` 附件的静态检查已覆盖 CFB+VBA 双特征，纯改扩展名不再降低检测面 | 2023 后主流网关 |
| 已失效 | 「双击即执行、无任何提示」在默认配置下不再成立（2016 早期 + 宏全开 + 无 MOTW 的组合） | 2017 之后逐步收紧 |
| 已失效 | 用 `.vsdx` 扩展名承载 VBA 的老做法：OPC 不声明 `vbaProject` 就不加载，扩展名本身不决定宏 | 2013 引入 OPC 后 |
| 仅历史题 | 依赖「启用所有宏」作为全局默认的 Office 2010 场景，以及把 `AutoOpen` 当 Visio 入口的写法 | 2013 前 |

- 判断某台机器今天还能不能落地，只读三处：`VBAWarnings` 的值、`blockmacroexecutionfrominternet` 的值、样本是否带 `ZoneId=3`；三者组合决定「静默/黄条/受保护视图」三种结果。
- 版本号陷阱：Visio 2024 与 365 的注册表前缀都是 `16.0`，不能靠 `16.0` 区分年份，只能看 `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration` 的 `VersionToReport`。

### 信任边界：MOTW、受保护视图与宏策略

- MOTW 落在 NTFS 备用数据流 `Zone.Identifier` 里：`[ZoneTransfer]` 段下 `ZoneId=3`（Internet）、`HostUrl=`（来源 URL）、`ReferrerUrl=`；解压工具、浏览器、邮件客户端都可能写。
- 有 `ZoneId=3` 时 Office 走受保护视图：只读、宏不加载、不更新外部链接；此时看进程树看不到 `VISIO.EXE` 子进程，容易误判成「宏失效」。
- 点「启用编辑」后才进入宏判定，判定结果由 `VBAWarnings` 决定：1=启用所有宏，2=带通知禁用（默认），3=除签名外禁用，4=全部禁用。
- 用户设置键在 `HKCU\Software\Microsoft\Office\16.0\Visio\Security`，策略镜像在 `HKCU\Software\Policies\Microsoft\Office\16.0\Visio\security`（值名小写 `vbawarnings`）；策略优先于用户设置。
- 受信任位置是第三条豁免：`HKCU\Software\Microsoft\Office\16.0\Visio\Security\Trusted Locations` 下的路径（含网络路径，若勾选「允许网络位置」）打开不弹黄条，宏直接按 `VBAWarnings` 走。
- 文件属性里的「解除锁定」勾选框等价于删掉 `Zone.Identifier`；`Unblock-File` 做同一件事，所以「用户手动解除」在日志里表现为 ADS 消失而非事件。
- 签名宏只在 `VBAWarnings=3` 时才有意义；证书链与时间戳要单独核对，签名有效不等于发布者可信。

### 与 .vsdx/.vsdm 的差异

- `.vsdx` 是纯 OPC，不含 VBA 部件；即使手工塞进 `visio/vbaProject.bin`，只要 `[Content_Types].xml` 没有为它声明 `application/vnd.ms-office.vbaProject`，Office 不会加载宏——这是「有 bin 无宏」的常见误判来源。
- `.vsdm` 才是宏使能容器：`[Content_Types].xml` 必须有 `vbaProject` 的 Override，`visio/_rels/document.xml.rels` 里要有指向它的关系。
- 检测工具不同：CFB 用 `oleid/oledump/olevba`，OPC 用 `7z l`/`zipfile` 看部件清单，再看 `vbaProject.bin` 的 `dir` 流是否完整。
- 网关差异：OPC 是 zip，很多网关会先解压再扫，`.vsdm` 里的 `vbaProject.bin` 会被当独立文件扫；CFB 是单体，网关往往只能靠 `oleid` 类规则或整文件哈希。
- 体积与熵：`.vsd` 主体是压缩过的绘图流，加宏后体积增长集中在小流上；`.vsdm` 的 zip 压缩率更高，宏部件单独可见。
- 兼容性：Visio 2010 打不开 `.vsdm`，Visio 2013+ 都能开 `.vsd`；跨版本投放时 `.vsd` 的覆盖面更宽，但静态检测面也更大。

### 检测面：进程树、流名与事件

- Sysmon 1：`ParentImage` 以 `\VISIO.EXE` 结尾且 `Image` 是 `cmd.exe/powershell.exe/wscript.exe/mshta.exe/rundll32.exe`，是最直接的信号；`ParentCommandLine` 只有文档路径，说明父进程没带脚本参数。
- Sysmon 7：`VBE7.DLL` 出现在 `VISIO.EXE` 的 `ImageLoad` 里，等价于「VBA 引擎被初始化」，比进程树早一步。
- Sysmon 11/15：11 抓 `VISIO.EXE` 在 `%TEMP%`、`%APPDATA%` 写文件；15 抓 `Zone.Identifier` 的写入与内容哈希（`Contents` 字段是 MOTW 全文）。
- 4688：需要 `ProcessCreationIncludeCmdLine_Enabled=1` 才有命令行；`Creator Process Name` 字段是 2016 后新增，直接给出父进程名。
- Defender ASR：`Block Office applications from creating child processes`（规则 GUID `D4F940AB-401B-4EFC-AADC-AD5F3C50688A`）命中记 1121（拦截）/1122（审计）；Visio 是否在规则的覆盖清单里以 Microsoft 的 ASR 支持矩阵为准，实验时先用审计模式验证。
- 文件侧：`oleid`/YARA 规则匹配 `VBA` 存储与 `_VBA_PROJECT` 的特征，能在不打开文档的情况下给出结论；`olevba --decode` 直接输出反混淆后的源码。
- 网络侧：宏落地后通常接 HTTP(S) 拉二阶段，Sysmon 3/22 里 `Image=VISIO.EXE` 的出网请求是强信号；`WINWORD.EXE` 出网不等于 Visio 出网，按 `Image` 分桶。
- 注册表侧：一次性读取 `VBAWarnings` 与 `blockmacroexecutionfrominternet` 即可复现「为什么这台机器不弹宏」，比在样本上反复试快。

## 攻击链与解题流程

### Step 1：确认容器与真实格式

**目的**：先分清 CFB（`.vsd`）与 OPC（`.vsdx/.vsdm`），避免把宏文档当纯图打开或反之。

**命令**：

```powershell
Format-Hex -Path .\sample.vsd -Count 16
oleid .\sample.vsd
# 若 oleid 不存在：python -m oletools.oleid .\sample.vsd
```

**失败分支**：`Not a valid OLE2 file` → 文件其实是 OPC 或已损坏 → 改用 `7z l .\sample.vsd` 看 zip 部件；`Format-Hex` 返回 `0xC0000022`（拒绝访问）→ 文件被占用或 ACL 限制 → 复制到可写目录再读。

### Step 2：定位 VBA 存储与入口过程

**目的**：确认宏是否真实存在、挂在哪个事件上，以及 `dir` 流是否完整。

**命令**：

```powershell
python .\tools\oledump.py .\sample.vsd -i
python .\tools\oledump.py .\sample.vsd -s VBA -v
python .\tools\olevba.py --decode .\sample.vsd
```

参数以各工具的 `--help` 为准；`-s` 后接流序号而不是名称时，序号来自上一条 `-i` 的输出。

**失败分支**：`oledump` 输出里没有 `VBA` 目录 → 宏不存在或容器是 OPC → 回到 Step 1；`dir` 流解压报 `decompression error` → 工程被裁剪，只能靠 `PROJECT` 流与模块名做静态判断；`olevba` 报 `OLE file does not contain VBA macros` 但 `oleid` 说 `Yes` → 两者版本不一致，以 `oleid` 的流级结果为准。

### Step 3：判定信任边界（MOTW 与宏策略）

**目的**：解释「为什么同样的样本在这台机器上静默、在那台机器上弹黄条」。

**命令**：

```powershell
Get-Item -Path .\sample.vsd -Stream Zone.Identifier -ErrorAction SilentlyContinue
Get-Content -Path .\sample.vsd -Stream Zone.Identifier -ErrorAction SilentlyContinue
reg query "HKCU\Software\Microsoft\Office\16.0\Visio\Security" /v VBAWarnings
reg query "HKCU\Software\Policies\Microsoft\Office\16.0\Visio\security" /v blockmacroexecutionfrominternet
```

**失败分支**：`reg query` 打印「系统找不到指定的注册表项或值。」→ 未显式设置，Visio 用默认（带通知禁用，等价于 2）；`Get-Item -Stream` 报「找不到流」→ 无 MOTW，受保护视图不会触发，只剩 `VBAWarnings` 一道闸；`Get-Content -Stream` 返回空但 `Get-Item` 能列出流 → 流存在但内容被清理过，按「有 MOTW 但无内容」记录。

### Step 4：受控验证触发链

**目的**：只观察进程、模块与文件写入，不落地真实载荷。

**命令**：

```powershell
$visio = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\visio.exe").'(default)'
$p = Start-Process -FilePath $visio -ArgumentList "$PWD\sample.vsd" -PassThru
Start-Sleep -Seconds 5
Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" |
  Select-Object Name, ProcessId, CommandLine
```

**失败分支**：`Start-Process` 报 `0x80070002`（系统找不到指定的文件）→ C2R 安装路径不同，用 `App Paths` 或 `Get-Command visio.exe` 定位；`Get-CimInstance` 无子进程而 Visio 窗口正常 → 宏被拦（黄条未点）或事件名写成 `Document_Open` → 回 Step 2 核对过程名；`0x80070005`（拒绝访问）→ 受保护视图只读打开，需先 `Unblock-File` 或复制到受信任位置。

### Step 5：清理与复盘

**目的**：把样本与残留清掉，并从事件日志里取回父子链证据。

**命令**：

```powershell
Remove-Item .\sample.vsd -Force
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 80 |
  Where-Object { $_.Id -in 1,7,11,15 } |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Substring(0,120)}}
```

**失败分支**：`Get-WinEvent` 报「没有与指定选择条件匹配的事件」→ Sysmon 未安装或通道被停用 → `Get-Service sysmon64` 与 `wevtutil gl Microsoft-Windows-Sysmon/Operational` 确认；`Remove-Item` 报 `0xC0000043`（共享冲突）→ Visio 仍持有句柄，先结束进程再删；事件有 1 无 11 → 文件写入发生在别的卷或被排除路径，检查 Sysmon 配置里的 `exclude`。

## 常见变体与绕过

### 变体 1：`.vss` 模具库

机制差异：把宏挂在模具（stencil）里，打开模具库时同样触发 `Document_DocumentOpened`，但用户预期是「只读的图形库」，警惕性更低。检测差异：模具常从网络共享或 Office 模板目录加载，`ParentImage` 仍是 `VISIO.EXE`，但文件路径落在 `%APPDATA%\Microsoft\Visio` 下，需要按路径分桶。

### 变体 2：`.vst` 模板

机制差异：双击模板生成新绘图，宏随模板实例化执行，原始模板文件不被修改。检测差异：文件写入出现在用户文档目录，进程树里多一个「新建文档」的窗口标题，单看进程名无差别。

### 变体 3：`.vsdm` 宏使能 OPC

机制差异：宏放进 `visio/vbaProject.bin`，由 `[Content_Types].xml` 显式声明，Visio 2013+ 才支持。检测差异：zip 结构让网关可以逐部件扫描，`vbaProject.bin` 的哈希与 `dir` 流特征比 CFB 更容易命中。

### 变体 4：`.vsdx` 夹带 `vbaProject.bin`

机制差异：塞入 bin 但不声明 content type，Office 不加载宏，属于「看起来有宏实际不执行」。检测差异：静态工具会报 `VBA Macros: Yes` 造成误报，必须回到 `[Content_Types].xml` 与关系文件确认。

### 变体 5：嵌入 OLE 对象

机制差异：把执行体做成 Package 对象（图标伪装成 PDF/图片），用户双击对象时由 OLE 服务器拉起外部程序。检测差异：进程树里出现 `explorer.exe` 或原应用作为父进程，`VISIO.EXE` 只负责加载容器；文件侧能看到 `\x01Ole` 流与 `Package` 对象。

### 变体 6：受信任位置投放

机制差异：先把样本落到 `Trusted Locations` 覆盖的路径（或勾选了「允许网络位置」的共享），打开时不弹黄条。检测差异：无黄条不代表无宏，`VBAWarnings` 与文件路径同时看；网络路径还会带出 SMB 认证事件。

### 变体 7：签名宏

机制差异：用受信任发布者证书签 VBA 工程，`VBAWarnings=3` 时只有签名宏能跑。检测差异：签名主体、证书有效期、时间戳与文件哈希四者对账；签名有效但发布者陌生仍是可疑。

### 变体 8：拆两段执行

机制差异：`Document_DocumentOpened` 只做落盘与自检，真正的执行放到 `Document_BeforeDocumentClose` 或下一次打开，缩小「打开即出进程」的关联窗口。检测差异：单次会话内看不到父子链，需要跨会话关联同一文件的多次打开与后续进程创建。

### 变体 9：参数藏在形状与自定义属性里

机制差异：宏源码只留读取逻辑，命令串放在形状文本、`User.*` 单元格或文档属性的 `Comments` 字段。检测差异：`olevba` 的源码特征扫不到，得解析 `visio/document.xml` 或 `VisioDocument` 流里的字符串；字符串熵与 URL 正则更有效。

### 变体 10：换宿主扩展名

机制差异：`.vsd` 改名 `.vsdx` 或反过来，靠关联程序决定谁打开。检测差异：文件头与扩展名不一致本身就是信号；`assoc`/`ftype` 决定实际宿主，判宿主比判扩展名可靠。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `file` / `Format-Hex` | 判容器类型 | 看前 8 字节，CFB 与 zip 一眼可分 |
| `oleid`（oletools） | 宏/加密/外部关系概览 | 输出 `VBA Macros`、`Encrypted` 两行即可定性 |
| `oledump.py` | 列 CFB 流、抽 VBA | `-i` 列目录，`-s` 选流，参数以 `--help` 为准 |
| `olevba` | 反混淆宏源码 | `--decode` 解出字符串，启发式会标红可疑调用 |
| `olefile`（Python 库） | 只读遍历 CFB | 不需要 Office，适合批量 triage |
| `7z l` | 列 OPC 部件 | `.vsdm` 看 `[Content_Types].xml` 与 `vbaProject.bin` |
| `msoffcrypto-tool` | 识别加密容器 | 只判「是否加密」，不解密 |
| `Sysmon` | 进程/模块/文件/ADS 事件 | 重点看 1、7、11、15 |
| `Procmon` | 文件与注册表时序 | 过滤 `Process Name is VISIO.EXE` |
| `Get-Item -Stream` | 读 MOTW | 与 `Unblock-File` 配对验证 |
| `reg query` | 读宏策略 | 用户键与策略键都要读 |
| `YARA` | 批量匹配 VBA 流名 | 规则匹配 `_VBA_PROJECT` 等字符串 |

只读脚本：列出 CFB 目录并标记是否存在 VBA 存储，不执行、不解密。

```python
# 用法: python list_cfb.py sample.vsd
import sys, olefile

ole = olefile.OleFileIO(sys.argv[1])
for entry in ole.listdir(streams=True, storages=True):
    path = "/".join(entry)
    kind = ole.get_type(path)
    size = ole.get_size(path) if kind == olefile.STGTY_STREAM else "-"
    print(f"{path:42s} type={kind} size={size}")
print("vba_storage:", any(entry and entry[0].upper() == "VBA" for entry in ole.listdir()))
print("visio_stream:", ole.exists("VisioDocument"))
```

第二个只读模板：一次性取回「这台机器能不能静默跑宏」的三项证据，不改任何配置。

```powershell
$doc = ".\sample.vsd"
$zone = Get-Item $doc -Stream Zone.Identifier -ErrorAction SilentlyContinue
$user = (Get-ItemProperty "HKCU:\Software\Microsoft\Office\16.0\Visio\Security" -Name VBAWarnings -ErrorAction SilentlyContinue).VBAWarnings
$pol  = (Get-ItemProperty "HKCU:\Software\Policies\Microsoft\Office\16.0\Visio\security" -Name blockmacroexecutionfrominternet -ErrorAction SilentlyContinue).blockmacroexecutionfrominternet
[pscustomobject]@{ HasMotw = [bool]$zone; VBAWarnings = $user; BlockInternetMacro = $pol }
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 双击后直接只读打开，没有任何宏提示 | 文件带 MOTW，进了受保护视图 | `Get-Item -Stream Zone.Identifier` 看 `ZoneId` |
| 黄条写「宏已被禁用」，但注册表查不到 `VBAWarnings` | 未显式设置时为默认值 2（带通知禁用） | `reg query` 返回「找不到」即默认 |
| `olevba` 只输出 `PROJECT`，没有模块源码 | `dir` 流与模块流不一致（被裁剪或改名） | `oledump -i` 比对流列表与 `dir` 里的模块名 |
| `.vsdm` 里能看到 `vbaProject.bin`，却报无宏 | `[Content_Types].xml` 未声明 `vbaProject` | `7z l` + 解压读 `[Content_Types].xml` |
| 进程树里子进程的父是 `explorer.exe` 而不是 VISIO | 走了 `ShellExecute`/协议处理器 | 4688 的 `Creator Process Name` 与命令行 |
| 4688 有事件但没有命令行 | 未启用命令行审计 | `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit` |
| Sysmon 15 没有记录 | 通道未开 `FileCreateStreamHash` 或路径被排除 | `sysmon64 -c` 查看当前配置 |
| `.vsd` 打开报「文件已损坏」，但 `oleid` 正常 | CFB 版本/扇区大小不被当前 Visio 接受 | `olefile` 读文件头 `sector shift` 字段 |
| 同一文件在两台机器上结果不同 | 一台有 MOTW、另一台没有，或 `VBAWarnings` 不同 | 两台都跑上面的只读三证据脚本对比 |

## 进阶方向

- 对比 Visio 2016 与 LTSC 2024 的 `VBE7.DLL` 版本号与 `_VBA_PROJECT` 流里的版本字段，确认「换版本是否需要重编译工程」。
- 用 4688 + Sysmon 1 做父子链对账，量化 ASR 规则在 Visio 上的实际覆盖与漏报。
- 构造 `.vsdm` 里「有 bin 不声明」的样本，验证静态工具的误报边界。
- 在受信任位置与签名两条豁免路径上各做一组实验，记录黄条出现/消失的差异。
- 把只读 CFB 脚本扩成目录级批量 triage，输出「有 VBA、有 VisioDocument、有 MOTW」三列矩阵。
- 阅读 libolecf 与 [MS-OVBA] 的 `dir` 压缩说明，理解为什么裁剪 `dir` 能同时骗过静态工具与 Office。
- 观察 `Document_BeforeDocumentClose` 路径下的跨会话行为：同一文件第二次打开才出子进程时，单会话关联规则会漏。

## 参考来源

- [Plan security settings for VBA macros in Office 2016](https://learn.microsoft.com/en-us/deployoffice/office2016/security/plan-security-settings-vba-macros)（访问于 2026-12-14）
- [Block macros from running in Office files that come from the Internet](https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked)（访问于 2026-12-14）
- [STIG: Microsoft Visio 2016 — Warning Bar settings for VBA macros](https://www.stigviewer.com/stigs/microsoft_visio_2016/2016-11-02/finding/V-70827)（访问于 2026-12-14）
- [STIG: Microsoft Office 365 ProPlus — VBA macros not digitally signed must be blocked](https://stigviewer.com/stigs/microsoft_office_365_proplus/2025-03-05/finding/V-223393)（访问于 2026-12-14）
- [oletools — olevba / oleid / oledump 实现](https://github.com/decalage2/oletools)（访问于 2026-12-14）
- [libolecf — OLE 复合文件格式说明](https://github.com/libyal/libolecf)（访问于 2026-12-14）
- [MITRE ATT&CK T1204.002 — User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/)（访问于 2026-12-14）
