---
title: "CTF Misc - RTF objupdate 自动加载"
categories: ["misc"]
topics: ["RTF \\objupdate 控制字", "OLE2Link 转换链", "objclass 伪装", "受保护视图", "WINWORD 子进程链", "FileBlock 策略"]
signals: ["样本以 {\\rtf1\\ansi 开头却使用 .doc 扩展名", "\\objupdate 与 \\objemb 同现于同一个 object 组", "\\objclass 声明 Package、OLE2Link 或 Equation.3", "\\objdata 后跟超长连续十六进制串", "objdata 解出流以 D0CF11E0A1B11AE1 开头", "WINWORD.EXE 直接派生 cmd.exe 或 mshta.exe", "WINWORD.EXE 主动外联 445 或 80/443", "受保护视图标题与 ZoneId=3 同时存在却仍发生激活"]
load_when: "拿到 .rtf 或伪装成 .doc 的样本，需要判定是否由 OLE 对象自动激活、并要复现 WINWORD 到子进程与出网的证据链时加载本文。"
---

# CTF Misc - RTF objupdate 自动加载

> **适用版本**：Windows 10 1809–11 25H2；Word 2016 / 2019 / 2021 / 2024 与 Microsoft 365 Apps 桌面版（共用 16.0 注册表根）
> **最后更新**：2026-12-14
> **覆盖**：RTF `\object` 组的控制字语义、`\objdata` 的 OLE1 呈现与 OLE2Link 转换、Word 打开文档时的四道闸门、落地复现与主机侧证据链。
> **参考**：Microsoft 支持文档与 MSRC 漏洞通告、RTF 规范镜像、oletools 开源实现、Sysinternals 文档。
> **边界**：与 `knowledge/reverse-document-ooxml.md` 的分工：它讲 OOXML 包内 `oleObject`/`externalLink` 关系的静态逆向与解包路径；本文讲 RTF 单文件里 `\objupdate` 驱动的 OLE 激活时序、版本闸门与子进程证据，不复述 zip 与关系表解析。MOTW 标记本身见 `knowledge/misc-windows-motw.md`。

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

先分两条线取证：**文件内证据**回答「这份 RTF 有没有 OLE 激活意图」，**主机内证据**回答「激活到底发生没有」。两条线必须分别落地，只看到其中一条就下结论是最常见的误判来源。

1. 首行是 `{\rtf1\ansi\ansicpg1252\deff0` 一类内容，扩展名却是 `.doc`、`.docx` 甚至 `.pdf`。Word 按内容嗅探而非扩展名，`file` 或 `xxd -l 16` 一次就能定型。
2. 可见正文只有几百字节，后面跟着几十万字符的连续十六进制段，位于 `\objdata` 或 `\*\objdata` 之后。比值超过 1:100 基本可以直接当对象容器处理。
3. 同一个 `{\object ...}` 组里 `\objemb`（嵌入对象）与 `\objupdate`（显示前刷新）同现。`\objupdate` 是关键控制字，它让 Word 走 `IOleObject::Update` 而不是直接画 `\result` 里缓存的位图。
4. `{\*\objclass X}` 的 X 落在高风险集合里：`Package`、`OLE2Link`、`Equation.3`、`Excel.Sheet.12`、`Word.Document.8`、`Forms.HTML`。`\*` 前缀表示可忽略目的地，但 OLE 宿主不会忽略它。
5. `\objw0\objh0`（对象宽高为 0）或 `\objscale` 极端值。对象被做成不可见，视觉上只剩伪装正文，截图看不出来。
6. `\objdata` 的十六进制解出后以 `D0CF11E0A1B11AE1` 开头 = 标准 OLE 复合文档（OLE2 容器）；以 `01 05 00 00 02` 一类 OLE1 头开头 = 被包装成 OLE 1.0 呈现，走的是转换路径而不是直接读取。
7. 主机侧：Sysmon 1 里 `WINWORD.EXE`（`ParentImage` 为 `explorer.exe` 或 `outlook.exe`）派生 `cmd.exe`、`powershell.exe`、`mshta.exe`，`CommandLine` 引用 `%TEMP%` 或 `%APPDATA%` 下的短名文件。
8. 主机侧：Sysmon 3 中 `WINWORD.EXE` 主动连 445 / 80 / 443，而同一时间段用户没有在浏览器里做任何操作。445 出网基本等价于凭据外带尝试，80/443 更像远程模板或落地第二阶段。
9. 文件系统：`%TEMP%` 下出现新落的 `.hta`、`.cmd`、`.dll`，Sysmon 11 的 `Image` 字段指向 `WINWORD.EXE`。这条比父进程链更硬，因为它不受 PPID 伪造影响。
10. Office 侧：窗口标题带「受保护的视图 / Protected View」，但上述子进程仍然出现。说明用户点过「启用编辑」，闸门是被人为打开的，此时再谈「样本免杀」已经没意义，报告里要写清这一步。

三条线的判定顺序建议是：先看第 6 条定容器类型，再看第 3、4 条定激活意图，最后用第 7–9 条确认是否真的跑起来。只有第 2 条（大段 hex）而没有第 3 条时，更可能是嵌图或嵌入 OLE 普通对象，不要强行往利用链上靠。

## 核心知识点

### RTF 分组语法与 `\objupdate` 的真实语义

RTF 是 `{` `}` 包裹的分组树，控制字形如 `\word` 加可选数字参数，`\*` 前缀标记「可忽略目的地」——不支持该目的地的阅读器应当整组跳过。对象组是这套语法里唯一能承载二进制载荷的分支：

- `\object` 开启对象组，`\objemb` 表示嵌入、`\objlink` 表示链接、`\objautlink` 表示自动链接。
- `\objclass` 声明对象类名或 CLSID，Word 用它决定要 `CoCreateInstance` 哪个服务端。
- `\objname` 是显示名，`\objw`/`\objh` 是显示尺寸，`\result` 是缓存渲染结果。
- `\objdata` 后面是十六进制文本，解码后是 OLE 流。
- `\objupdate` 是**无参数控制字**，语义为「显示前更新对象」，必须放在 `\object` 组内。

`\objupdate` 为什么是免杀叙事里的关键词：没有它时，Word 可以只画 `\result` 缓存、完全不碰对象；有它时，Word 必须调用 `IOleObject::Update`（嵌入对象）或让链接源刷新（链接对象），这一步会把 `\objdata` 里的类名/moniker 变成真实 COM 激活。也就是说，**「文件长什么样」和「运行时干什么」被这个控制字解耦了**，静态截图与缓存缩略图都不可信。

一个容易忽略的细节：`\objupdate` 只影响激活时机，不改变受保护视图的判定。文档一旦被判为「来自 Internet」，Word 根本不解析对象组，控制字写了也白写。

### OLE1 呈现与 OLE2Link 转换链

`\objdata` 存的不是 OLE2 复合文档，而是 **OLE 1.0 表示**（OLE1 presentation）。Word 侧的真实路径是：

1. 把 hex 解成内存流；
2. 调 `OleConvertOLESTREAMToIStorage` 转成 OLE2 `IStorage`；
3. 在转换出的 `IStorage` 上 `OleLoad` 得到 `IOleObject`；
4. 触发 `DoVerb(OLEIVERB_SHOW)`，由 COM 拉起服务端。

「OLE2Link」是把方向反过来用：把一个本应是 OLE2 的对象反向包成 OLE1，让转换过程在内存里还原 `CLSID` 与 moniker。2017 年那一批样本正是靠这层包装让「磁盘上的字节」与「运行的对象」完全不同，静态特征全部落在转换前的 OLE1 层，而真正的目标是转换后才知道的。

链接对象（`\objlink`）更直接：OLE1 表示里只带 moniker（`FileMoniker`、`URLMoniker`、`StdHlink` 一类），激活时才由 `ole32` 去解析目标。这意味着**样本自身可以不含任何 URL 明文**，目标在 moniker 的内部结构里，或者由 `\objdata` 之外的字段提供。取证时要对解码后的流做 UTF-16 扫描，不要只对 RTF 原文 `grep http`。

现代约束：`Package` 对象（`\objclass Package`）本质是「把一段命令行存成包」，激活时由 shell 按扩展名分派，落地就是 `cmd.exe`。它不需要内存破坏、不需要宏，纯 COM 语义，因此在宏被大规模默认拦截之后仍是稳定的原语。代价是它对父进程链的暴露极其明显——`WINWORD → cmd` 这条边几乎是所有 EDR 的固定规则。

### Word 打开文档的四道闸门

同一个 RTF 在不同机器上表现完全不同，差异来自四个独立开关，排查时必须逐个确认而不是笼统说「被拦了」：

1. **MOTW / 受保护视图**：文件带 `Zone.Identifier`（`ZoneId=3` 来自 Internet，`4` 来自受限站点）时，Word 进入受保护视图，OLE 不激活、域不更新、宏不执行。用户点「启用编辑」才离开。
2. **文件阻止策略**：`FileBlock` 键可按格式整体禁止打开。RTF 对应值名 `RtfFiles`，`2` = 不打开、`0` = 允许；`OpenInProtectedView` 决定是否强制进受保护视图。
3. **受保护视图中的 OLE 阻止**：Trust Center 里对受保护视图单独禁止 OLE/ActiveX，默认开启，这一层即使前两道放开也仍然拦住对象激活。
4. **用户动作**：以上都通过后，仍需一次显式交互（启用编辑 / 启用内容 / 双击对象）。`\objupdate` 只能省掉「双击对象」这一步，省不掉前三道。

闸门的顺序很重要：策略层（2、3）优先于用户层（4）。所以「用户点了启用编辑还是没跑」通常不是样本坏了，而是第 3 道仍在生效；反过来「用户什么都没点就跑起来了」说明文件没有 MOTW，投递环节已经把标记剥掉。

### 注册表与策略锚点

以下键路径可直接 `reg query` 核对，注意 Office 2016 之后所有桌面版本共用 `16.0` 根，不能用版本号区分产品年份：

- `HKCU\Software\Microsoft\Office\16.0\Word\Security\FileBlock`：值 `RtfFiles`、`OpenInProtectedView`、`AllowNetworkLocations`（均为 DWORD）。
- `HKCU\Software\Microsoft\Office\16.0\Word\Security\ProtectedView`：值 `DisableInternetFilesInPV`、`DisableAttachmentsInPV`、`DisableUnsafeLocationsInPV`。
- `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration`：值 `VersionToReport`、`Platform`，用于判定实际补丁级别与 32/64 位。
- 产品年份与实际 build 要看 `WINWORD.EXE` 的文件版本，注册表里的 `16.0` 无法区分 2016 与 2024。

组策略侧的等价入口在「用户配置 → 管理模板 → Microsoft Word → Word 选项 → 安全 → 信任中心 → 文件阻止」，以及「受保护视图」子项。企业基线里 `RtfFiles=2` 并不罕见，遇到「本机怎么都不触发」时先查这一条，比怀疑样本快得多。

### 时效性：当前版本窗口与失效分层

| 状态 | 事实与版本锚点 | 判据 |
| --- | --- | --- |
| 仍然成立 | 桌面 Word（2016/2019/2021/2024 与 365 当前通道）仍解析 `\object` 组的 `\objclass`/`\objdata`/`\objupdate`，`Package` 对象激活仍表现为宿主内进程派生，与 VBA 无关 | 在 16.0 环境用无害 `Package` 对象（如指向 `calc.exe` 的本地包）验证即可复现 |
| 仍然成立 | RTF/OLE 解析链到 2025 年仍是活跃攻击面：2025-01 披露并修补的 CVE-2025-21298 是 Windows OLE 组件 RCE（CVSS 9.8），邮件预览/打开路径即可触发 | MSRC 与 NVD 的 CVE-2025-21298 条目、2025-01 补丁说明 |
| 条件可用 | 必须「无 MOTW」或「用户启用编辑」；带 MOTW 一律进受保护视图，对象不激活 | 看 `Zone.Identifier` 与窗口标题 |
| 条件可用 | 目标未配置 `FileBlock\RtfFiles=2`；该值在企业与政府基线中常被设为 2 | `reg query` 一次即知 |
| 窗口收窄 | 2023-07 的 CVE-2023-36884（Office/Windows HTML RCE）被在野用于 RTF 投递，2023-08 修补后原始链失效；2024 年起 EDR 对 `WINWORD→cmd/mshta` 边的覆盖率很高，单纯依赖此边的样本存活率显著下降 | NVD 的 CVE-2023-36884 条目与 2023-08 补丁节奏 |
| 已失效 | 2017 年 OLE2Link 原始 RTF（CVE-2017-0199）：补丁加静态签名，现代网关基本必拦，只适合当历史题分析结构 | 该 CVE 的补丁说明与任意主流引擎的家族命名 |
| 仅历史题 | 2017 公式编辑器（CVE-2017-11882）内存破坏链与 `\objupdate` 无直接关系，但常与 RTF 对象同批出现，容易把两条线混成一条 | 反编译 `EQNEDT32.EXE` 的溢出点与对象类名不同 |

判「今天还能不能用」的落点是第 3、4 两行：闸门是策略与标记，不是 Word 的解析能力。只要投递环节能去掉 MOTW 且目标没配 FileBlock，原语本身在 2024–2026 仍然成立。

### 证据链：从 WINWORD 到子进程与出网

一条完整的证据链要能回答「谁打开、谁激活、谁执行、谁出网」四个问题，缺一环就只是猜测：

- **打开**：Sysmon 1 的 `Image` 是 `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`（C2R 路径），`ParentImage` 是 `explorer.exe`、`outlook.exe` 或下载器；`IntegrityLevel` 为 Medium 而非 System。
- **激活**：Sysmon 7 里 `WINWORD.EXE` 加载 `ole32.dll`、`oleaut32.dll` 属正常基线，不能单独作为判据；真正有区分度的是随后出现的服务端进程，而不是 DLL 集合。
- **执行**：Sysmon 1 的 `ParentImage` 精确等于上面那条 `WINWORD.EXE` 路径，且 `CommandLine` 中出现 `%TEMP%`、`%APPDATA%`、`mshta`、`-enc` 一类片段。
- **出网**：Sysmon 3 的目标端口与 Sysmon 22 的 DNS 查询要按 `Image` 字段对齐到 `WINWORD.EXE`。若连接由 `svchost.exe` 发起（WebDAV 走 WebClient 服务），要按时间窗归并而不是按进程名硬匹配。
- **落地**：Sysmon 11 的 `TargetFilename` 与上一条 `CommandLine` 里的路径呼应，形成闭环。

事件日志侧的辅助证据是 4688（`ParentProcessName` 需要开启审核策略才有值）与 CodeIntegrity 的 3077（若有 WDAC/AppLocker 拦截落地文件）。Office 自身告警会写进 Application 日志，源名随版本与语言变化，用 `Get-WinEvent -ListLog *Office*` 先探通道名再查，不要硬编码。

## 攻击链与解题流程

### Step 1：定型文件真实格式与容器类型

**目的**：排除扩展名误导，确认是 RTF 而不是 OOXML 或纯文本，为后续解析选对工具。

**命令**：

```powershell
# 只看前 64 字节，避免把大文件整个读进内存
Format-Hex -Path .\sample.doc -Count 64
# 交叉验证：file 在 Linux/WSL 侧更可靠
wsl file sample.doc
```

**失败分支**：`Format-Hex` 报 `Cannot find path` → 文件名含全角字符或路径过长，先 `Get-ChildItem -LiteralPath` 定位；首字节不是 `7B 5C 72 74 66`（`{\rtf`）而是 `50 4B 03 04`（zip）→ 这是 OOXML，转 `knowledge/reverse-document-ooxml.md` 的路径，不要继续按 RTF 解析。

### Step 2：抽取 `\objdata` 并还原 OLE 结构

**目的**：把十六进制段还原成可被 OLE 工具读取的二进制，确定是 OLE2 容器还是 OLE1 呈现。

**命令**：

```powershell
python -m pip install -U oletools
rtfobj sample.doc              # 只报告，不执行
rtfobj -s all sample.doc       # 把对象落到 object_*.bin，供 olefile 进一步看
```

**失败分支**：`ModuleNotFoundError: No module named 'oletools'` → 装到当前解释器，注意 `py -3` 与 `python` 可能不是同一个；输出 `No OLE object found` → 对象不在标准 `\object` 组，可能在 `\shppict` 或裸 `\*\objdata` 里，改用 `strings -n 200` 定位连续 hex 再手工切；`-s all` 落出的文件以 `D0CF11E0` 开头才能直接 `olefile` 打开，以 `01 05` 开头说明是 OLE1，需要先做 OLE1→OLE2 转换。

### Step 3：判定对象类与远程依赖

**目的**：回答「激活后会拉起谁」和「目标地址在哪」，避免把 `Package` 与链接对象混为一谈。

**命令**：

```powershell
# 类名与开关分布
Select-String -Path .\sample.doc -Pattern '\\obj(class|update|link|emb)' -AllMatches |
  ForEach-Object { $_.Matches.Value } | Group-Object | Select-Object Count, Name
# 解码后的流里找 UTF-16 字符串（moniker/URL 多见于此）
strings -el -n 8 object_0001.bin | Select-String -Pattern 'https?://|\\\\|\.hta|\.dll'
```

**失败分支**：`strings` 找不到任何 URL → 目标可能在 `FileMoniker` 的 ANSI 段或被拆成多段拼接，改用 `strings -a -n 6` 并同时看 `olefile` 的流清单；`Select-String` 报 `Cannot find path` → PowerShell 的 `-Path` 不支持通配到二进制里的转义，改用 `[IO.File]::ReadAllBytes` 后按字节搜，注意 RTF 里控制字是单反斜杠，正则要写 `\\obj`。

### Step 4：隔离机复现并采集宿主证据

**目的**：确认激活是否真的发生，并留下可复核的进程/文件/网络三类证据。

**命令**：

```powershell
# 复现前先确认 Sysmon 在跑，通道名是固定的
Get-Service Sysmon64 -ErrorAction SilentlyContinue | Select-Object Status, StartType
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 |
  Select-Object TimeCreated, Id
# 复现后按父进程过滤
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'WINWORD.EXE' } |
  Select-Object TimeCreated, Message
```

**失败分支**：`Get-WinEvent : No events were found that match the specified selection criteria` → 服务未装或通道被清空，退回 4688（需先开「审核进程创建」）或 Procmon；复现时子进程完全不出现 → 先查 `Get-Content .\sample.doc -Stream Zone.Identifier`，有 `ZoneId=3` 就说明卡在第一道闸门，报告里要写明这一步而不是继续调样本。

### Step 5：核对闸门状态并给出可用性结论

**目的**：把「本机能不能跑」变成可复述的策略结论，而不是「好像被拦了」。

**命令**：

```powershell
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Security\FileBlock" 2>$null
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Security\ProtectedView" 2>$null
(Get-Item "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE").VersionInfo.FileVersion
```

**失败分支**：`reg query` 返回退出码 1 并打印「错误: 系统找不到指定的注册表项或值。」→ 键不存在等于未配置（默认允许打开 RTF、默认启用受保护视图），不要写成「策略已禁用」；`Get-Item` 报路径不存在 → Office 不在默认 C2R 路径（MSI 安装或 32 位在 `Program Files (x86)`），用 `Get-ChildItem -Recurse -Filter WINWORD.EXE` 定位后再读版本。

## 常见变体与绕过

### 变体 1：`Package` 对象承载短命令

机制差异：`\objclass Package` 把命令行当「包」存起来，激活时由 shell 按扩展名分派，不经过宏引擎。检测差异：不看文件内容也能抓——`WINWORD → cmd` 的父子边是固定规则，重点转向命令行参数与落地路径。

### 变体 2：`\objlink` 链接对象指向远程

机制差异：对象组只带 moniker，激活时才解析目标，样本本体可以不含 URL 明文。检测差异：静态扫描容易漏，必须对解码流做 UTF-16 扫描；运行时看 `WINWORD.EXE` 的首次出网时机是否早于用户交互。

### 变体 3：OLE2Link 反向包装（历史）

机制差异：把 OLE2 对象包成 OLE1 呈现，靠转换过程还原 CLSID 与 moniker，磁盘字节与运行对象不一致。检测差异：2017 年靠静态签名存活，今天主要死在转换前的结构特征与补丁后的 moniker 解析限制上，属于「结构值得读、链不必复现」。

### 变体 4：公式编辑器对象（历史）

机制差异：`\objclass Equation.3` 走 `EQNEDT32.EXE` 的栈溢出，与 `\objupdate` 无因果关系，只是共用对象组外壳。检测差异：进程链是 `WINWORD → EQNEDT32.EXE`，与 `Package` 完全不同；把它当 `\objupdate` 的例子讲会把两条历史线混成一条。

### 变体 5：跨应用 `\objclass`

机制差异：把类换成 `Excel.Sheet.12`、`Word.Document.8`、`Forms.HTML`，激活时拉起另一个 Office 宿主，链更长但每一步都是合法组件。检测差异：父进程不再是 `WINWORD` 而是 `EXCEL`，且会出现 `EXCEL.EXE` 打开 `%TEMP%` 下新文件，规则要按「Office 家族内部互相拉起 + 立即出网」写。

### 变体 6：RTF 内容 + `.doc` 扩展名

机制差异：Word 按内容嗅探，扩展名只影响图标与默认关联。检测差异：网关的扩展名白名单会放过，必须做 magic 嗅探；本地取证看 `Zone.Identifier` 是否随重命名一起被保留。

### 变体 7：`\objdata` 分片

机制差异：把 hex 拆进多个 `{\object}` 组或 `\*\objdata`，单段都不到签名阈值。检测差异：单段提取会失败或得到半截流，必须按顺序拼接后再判首字节；`rtfobj` 会报多对象，别只取第一个。

### 变体 8：对象内再嵌 RTF

机制差异：`\objdata` 解出的流本身又是一份 RTF（`\objclass Word.Document.8`），形成递归解析。检测差异：只解一层会看到「合法文档」，需要递归到稳定层；递归深度本身就是可疑特征。

### 变体 9：只有 `\objupdate` 没有 `\objdata`

机制差异：对象组靠链接刷新，数据在打开时才拉取，文件本体极小。检测差异：文件大小与「含对象」的直觉相反，静态工具会报「无对象」；判据变成出网时序与目标域名，而不是对象字节。

### 变体 10：改用 OOXML 的 `oleObject` + `externalLink`

机制差异：迁移到 docx 后由关系表指向外部目标，激活逻辑相同但容器不同。检测差异：解包看 `word/embeddings/` 与 `word/_rels/document.xml.rels` 的 `TargetMode="External"`；具体路径见 `knowledge/reverse-document-ooxml.md`。

## 工具与脚本模板

| 工具 | 用途 | 读写性质 |
| --- | --- | --- |
| `rtfobj`（oletools） | 枚举并导出 RTF 内的 OLE 对象，报告类名与偏移 | 只读，可 `-s` 落对象 |
| `oleid` | 文件级风险指标（OLE、宏、外部关系） | 只读 |
| `olevba` | 若对象内含 VBA，做源码与 IOC 提取 | 只读 |
| `olefile`（Python） | 直接遍历 OLE 流，看 `\x01Ole`、`ObjInfo` 等 | 只读 |
| `strings -el` | 解码流里的 UTF-16 命令行与 URL | 只读 |
| `Format-Hex` / `xxd` | 首字节定型，判断 OLE2 还是 OLE1 | 只读 |
| Sysmon + `Get-WinEvent` | 进程、网络、文件、DNS 四类事件 | 只读 |
| Procmon | 过滤 `WINWORD.EXE` 的注册表/文件/网络操作，补 Sysmon 盲区 | 只读（会写 pml） |
| Wireshark / `tshark` | SMB 与 HTTP 的请求头、NTLM 协商 | 只读 |
| `pe-sieve` / `hollows_hunter` | 确认宿主进程内是否被注入额外模块 | 只读扫描 |
| YARA | 用控制字与结构特征做批量筛查 | 只读 |
| `reg query` | 核对 FileBlock 与 ProtectedView 实际值 | 只读 |

下面这个脚本只解析、不执行、不落盘对象，输出可直接贴进报告的 JSON 证据：

```python
#!/usr/bin/env python3
"""rtf_triage.py —— 只读解析 RTF 的 object 组，统计控制字与 objdata 特征。"""
import json
import pathlib
import re
import sys

OBJCLASS = re.compile(r"\\objclass\s+([^}{\s\\]+)")
OBJDATA = re.compile(r"\\\*?\\objdata\s+([0-9a-fA-F\s]{16,})")


def scan(path: str) -> dict:
    raw = pathlib.Path(path).read_bytes()
    text = raw.decode("latin-1")
    blocks = [re.sub(r"\s", "", b) for b in OBJDATA.findall(text)]
    return {
        "file": str(path),
        "size": len(raw),
        "is_rtf": raw[:5] == b"{\\rtf",
        "counts": {w: text.count("\\" + w) for w in ("objupdate", "objemb", "objlink", "objdata")},
        "objclass": sorted(set(OBJCLASS.findall(text))),
        "objdata_blocks": len(blocks),
        "objdata_hex_chars": [len(b) for b in blocks],
        "first_bytes": [bytes.fromhex(b[:16]).hex().upper() for b in blocks],
        "has_inline_url": bool(re.search(r"https?://", text, re.I)),
    }


if __name__ == "__main__":
    print(json.dumps(scan(sys.argv[1]), ensure_ascii=False, indent=2))
```

判读要点：`is_rtf` 为假说明文件根本不该走本文；`first_bytes` 出现 `D0CF11E0A1B11AE1` 是 OLE2 容器，出现 `01050000` 是 OLE1 呈现；`objdata_blocks > 1` 要警惕分片；`has_inline_url` 为假不代表没有远程目标（moniker 里才是常态）。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `rtfobj` 报无 OLE 对象，但文件明显很大 | 对象不在标准 `\object` 组，或 hex 被拆成多段 | `strings -n 200` 找连续 hex；按 `\objdata` 手工切分后拼 |
| 解出的对象不是 PE，误判为「不是载荷」 | 本来就是 OLE1 呈现或 OLE2 容器，不是可执行文件 | 看首 8 字节：`D0CF11E0` 走 olefile，`0105` 走 OLE1 转换 |
| 复现时没有任何子进程 | 文档带 MOTW，卡在受保护视图 | `Get-Content .\x.doc -Stream Zone.Identifier`，看 `ZoneId` |
| 子进程出现但完全没有网络 | moniker 指向本地路径，或命令被引号截断 | Procmon 过滤 `WINWORD.EXE` 的 TCP 事件，与命令行逐字比对 |
| Sysmon 有 1 没有 3 | 出网由 `svchost.exe`（WebClient）代发 | 按时间窗归并 Sysmon 22 的 DNS 查询，别按进程名硬匹配 |
| Application 日志里找不到 Office 告警 | 通道/源名随版本与语言变化 | `Get-WinEvent -ListLog *Office*` 先探名字 |
| 用 16.0 判断出错误的 Word 年份 | 2016–2024 与 365 共用 16.0 注册表根 | 读 `WINWORD.EXE` 的 `VersionInfo.FileVersion` |
| 同机两次结果不一致 | FileBlock 或 ProtectedView 键在两次之间被改 | 复现前后各 `reg query` 一次并留档 |

## 进阶方向

1. 读 oletools 的 `rtfobj` 源码，跟踪它如何从 hex 还原 OLE1 流，再对照 `OleConvertOLESTREAMToIStorage` 的参数，弄清「哪一步之后才出现 CLSID」。
2. 在同一台机器上对比 Word 2016 与 2024 LTSC 打开同一份带 MOTW 的 RTF，记录受保护视图判定与对象激活的差异，形成版本矩阵。
3. 研究 `FileBlock` 的 `RtfFiles` 与 `OpenInProtectedView` 组合语义：只设前者为 0、后者为 1 时，对象是否仍被第三道闸门拦住。
4. 用 `\objlink` 指向本地 WebDAV 服务，观察 NTLM 协商与 `WebClient` 服务启动的先后，把「按时间窗归并」写成可复用脚本。
5. 采集 OLE 激活的 ETW 调用栈（provider 名称以目标系统实测为准），与 Sysmon 的进程事件做时间对齐，验证「对象激活早于子进程」这一时序。
6. 把本文的证据链改写成 Sigma 规则，覆盖 `WINWORD → cmd/mshta` 与 `WINWORD` 445 出网两条，对照 `knowledge/misc-sigma.md` 的字段映射。

## 参考来源

- [NVD - CVE-2025-21298 Windows OLE Remote Code Execution](https://nvd.nist.gov/vuln/detail/CVE-2025-21298)（访问于 2026-12-14）
- [MSRC Security Update Guide - CVE-2025-21298](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21298)（访问于 2026-12-14）
- [NVD - CVE-2017-0199 OLE2Link](https://nvd.nist.gov/vuln/detail/CVE-2017-0199)（访问于 2026-12-14）
- [NVD - CVE-2023-36884 Office and Windows HTML RCE](https://nvd.nist.gov/vuln/detail/CVE-2023-36884)（访问于 2026-12-14）
- [decalage2/oletools - rtfobj、oleid、olevba 源码](https://github.com/decalage2/oletools)（访问于 2026-12-14）
- [RTF 1.5 Specification（Biblioscape 镜像）](https://www.biblioscape.com/rtf15_spec.htm)（访问于 2026-12-14）
- [IOleObject::DoVerb - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/oleidl/nf-oleidl-ioleobject-doverb)（访问于 2026-12-14）
- [Sysmon - Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
- [MITRE ATT&CK T1204.002 - Malicious File](https://attack.mitre.org/techniques/T1204/002/)（访问于 2026-12-14）
