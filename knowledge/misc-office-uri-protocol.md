---
title: "CTF Misc - Office URI 协议拉起远程文档"
categories: ["misc"]
topics: ["ms-word:ofe|u| 协议串", "HKCR 协议处理器", "OfficeClickToRun 与 MSIX 形态", "AppX 激活日志", "浏览器到 Office 的跳转链", "WebDAV 取文档"]
signals: ["命令行出现 ms-word:ofe|u| 前缀", "HKCR\\ms-word 下存在 URL Protocol 值", "WINWORD.EXE 的父进程是 explorer.exe 而非浏览器", "浏览器先弹外部协议确认对话框", "Word 启动后立即向 WebDAV 主机取文件", "AppXDeploymentServer 日志出现 Office 激活记录", "进程树里没有下载器却出现临时 docx", "同一 URI 在无用户手势时被浏览器静默丢弃"]
load_when: "遇到钓鱼页、快捷方式或文档超链接要用 ms-word: 一类协议直接拉起 Office 并加载远程文档，或需要判断本机协议处理器是否被改写时加载本文。"
---

# CTF Misc - Office URI 协议拉起远程文档

> **适用版本**：Windows 10 1809–11 25H2；Office 2016 / 2019 / 2021 / 2024 与 Microsoft 365 Apps（Click-to-Run 与 MSIX 两种形态行为不同）
> **最后更新**：2026-12-14
> **覆盖**：`ms-word:`/`ms-excel:` 等协议串语法、HKCR 注册形态与激活路径、浏览器侧用户手势闸门、远程文档获取与残留证据、以及同类 `ms-*:` 协议的历史失效情况。
> **参考**：Microsoft Office URI Schemes 文档与 SharePoint 集成文档、NVD 漏洞条目、Windows Shell 与 MSIX 官方文档、Sysinternals。
> **边界**：首篇——仓库此前没有以「协议激活」为主线的专文。与 `knowledge/misc-windows-motw.md` 的分工：它讲 MOTW 标记与受保护视图的通用机制，本文讲 `ms-*:` 协议如何把「下载」这一步从浏览器搬到 Office，以及由此产生的命令行与激活日志证据。文档内域与 OLE 激活分别见 `knowledge/misc-includepicture-field.md`、`knowledge/misc-rtf-objupdate.md`。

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

协议激活的核心特征是**命令行即证据**：不需要看文档内容，光看进程创建事件的命令行就能定性。反过来说，如果只盯着文件系统，几乎什么都看不到。

1. Sysmon 1 或 4688 里出现 `"WINWORD.EXE" /n "ms-word:ofe|u|https://..."` 这种命令行，协议串原样作为参数被传入。
2. `WINWORD.EXE` 的 `ParentImage` 是 `explorer.exe`（协议由 shell 激活），而不是 `chrome.exe`/`msedge.exe`。这一点和直觉相反，也是很多规则写错的地方。
3. `HKCR\ms-word` 下存在名为 `URL Protocol` 的空值，`shell\open\command` 指向 `WINWORD.EXE` 或 `OfficeClickToRun.exe`。没有 `URL Protocol` 值就不算协议处理器。
4. 浏览器侧先出现「此网站正在尝试打开 Microsoft Word」一类外部协议确认框。这是唯一的人工闸门，日志里不会留痕，只能靠截图或用户陈述。
5. Word 启动后几秒内向某个 WebDAV/HTTP 主机发起连接，而用户没有在 Word 里做任何打开操作。Sysmon 3 的 `Image` 是 `WINWORD.EXE`。
6. `Get-AppxPackage` 能查到 Office 包，且 `Microsoft-Windows-AppXDeploymentServer/Operational` 出现与激活时间吻合的记录；C2R 形态则完全没有这条日志。
7. 进程树里没有任何下载器（浏览器、`curl`、`bitsadmin`），但 `%TEMP%` 或 Office 缓存目录出现了新的 `.docx`/`.dotm`。
8. 同一 URI 在没有用户手势的页面里被浏览器静默丢弃，控制台出现被拦截的提示。这时「样本不工作」是浏览器策略生效，不是 Office 的问题。
9. 域或 IP 是刚注册的短域名，URL 路径带 `?v=`/随机串，用于规避缓存与按 URL 的封禁。
10. 触发源是 `.url`、`.website`、`.lnk` 或文档内超链接，而不是用户手动输入。文件类型本身可以作为「这是一次点击投递」的旁证。

分流建议：先看第 1、2 条确认是否协议激活，再看第 3 条确认处理器是否被改写（被改写说明本机有持久化动作），最后用第 5、7 条确认远程文档是否真的被取回。

## 核心知识点

### 协议串的语法与命令族

Office URI 的格式是固定的四段式：

```
<scheme-name>:<command-name>|<command-argument-descriptor>|<command-argument>
```

- `scheme-name`：`ms-word`、`ms-excel`、`ms-powerpoint`、`ms-visio`、`ms-access`、`ms-project`、`ms-publisher`、`ms-spd`。每个 scheme 由对应应用在安装时注册。
- `command-name`：`ofe` 表示以可编辑方式打开，`ofv` 表示以只读方式打开。文档只承诺这两个命令，其它值会被应用拒绝。
- `command-argument-descriptor`：目前只有 `u`（URL）。
- `command-argument`：目标 URL。官方文档只承诺 `http`/`https`；`file:///` 与 UNC 形态在实测中依版本而异，报告里应写「以实测为准」。

命令名写错时 Word 会直接弹错误对话框，提示大意是「Office 无法识别给它的命令」，这本身就是一个可用于确认「协议链已打通、只是参数不对」的信号：能看到这条错误，说明激活已经到达 Word，而不是卡在浏览器。

### HKCR 注册形态与激活路径

协议处理器是注册表驱动的，两条形态要分开看：

- **Click-to-Run（C2R）**：`HKCR\ms-word\shell\open\command` 的默认值直接指向 `...\root\Office16\WINWORD.EXE` 并带 `/n "%1"`。激活由 `shell32` 完成，进程中能看到 `/n` 与协议串。
- **MSIX / AppX 形态**：激活走 AppX 激活基础设施，`ms-officecmd:` 一类入口参与其中，`HKCR` 里可能没有传统 command 行。此时证据转移到 `AppXDeploymentServer/Operational` 与应用激活日志。

激活路径的完整链条是：浏览器或快捷方式调用 `ShellExecute` → `shell32` 查 `HKCR\<scheme>` → 校验 `URL Protocol` 值存在 → 启动 command → 应用解析参数 → 取远程文档 → 打开。**每一步都可以被单独打断**，排查时按这个顺序定位，比笼统说「协议被禁了」有效。

一个容易踩的细节：`HKCR` 是 `HKLM\Software\Classes` 与 `HKCU\Software\Classes` 的合并视图，用户级注册会覆盖机器级。检查「处理器是否被改写」必须两边都看，只看 `HKLM` 会漏掉用户级劫持。

### 浏览器到 Office 的跳转链与用户手势

现代浏览器把外部协议启动当作敏感操作，链路上有三个约束：

1. **必须由用户手势触发**。页面加载时自动 `location.href = "ms-word:..."` 通常被直接丢弃，控制台只留一条被拦截的记录；点击按钮后才允许。
2. **必须经过确认对话框**。Chrome/Edge 会弹「打开 Microsoft Word?」，用户点「打开」才算授权。部分企业策略（如 Chrome 的 `AutoLaunchProtocolsFromOrigins`）可对指定源自动放行，这属于「配置降低摩擦」，不是浏览器缺陷。
3. **iframe 内触发更严格**。跨源 iframe 里发起协议跳转通常需要额外的用户激活，否则静默失败。

这条链的设计意图是防「点开网页就被拉起本机程序」，因此攻击面并不在协议串本身，而在**社工话术让用户点那一下**。取证时如果只看到浏览器历史里有钓鱼页、没有任何 Office 进程，就不能下「协议链可用」的结论。

### 为什么它绕开了「下载 → 标记」这一步

常规投递是「浏览器下载文件 → 写 `Zone.Identifier` → Office 打开时进受保护视图」。协议链把顺序改成「浏览器只传递一个 URL → Office 自己去取文件」，浏览器完全没有接触文件字节，也就不存在由浏览器写标记的动作。

这带来两个直接后果：

- 文件不会出现在「下载」目录，用户与终端审计都少了一个明显落点；文件一般落在 Office 的缓存/临时目录。
- 是否进受保护视图，改由 Office 自己按 URL 来源判定，而不是继承浏览器的判定结果。不同版本对此处理不一致，所以「协议链一定绕过受保护视图」是过度断言，正确写法是「标记的写入点从浏览器移到了 Office，结果以版本实测为准」。

真正稳定的收益是**投递摩擦更低**：用户不需要在下载对话框里点「保留」，也不需要找文件，点一下就直接看到文档内容。

### 时效性：当前版本窗口与失效分层

| 状态 | 事实与版本锚点 | 判据 |
| --- | --- | --- |
| 仍然成立 | Windows 10/11 上安装 Office 2016–2024 或 365 后，`ms-word`/`ms-excel`/`ms-powerpoint` 等 scheme 均被注册，`ofe`/`ofv` 语义未变 | `reg query HKCR\ms-word /s` 可见 `URL Protocol` 与 command |
| 仍然成立 | 2024–2026 年浏览器仍以「外部协议确认对话框 + 用户手势」为主要闸门，企业可用策略对指定源自动放行 | 浏览器策略项与实测行为 |
| 条件可用 | 需要本机已安装对应 Office 应用且未被策略删除协议键；未安装时点击无任何反应，容易误判为「被拦」 | 先 `Get-StartApps` 或注册表确认应用存在 |
| 条件可用 | 目标 URL 需可被 Office 取回（WebDAV/HTTP 可达），且目标文档本身还要过受保护视图与文件阻止策略 | 取回失败时 Word 报「无法下载」类错误 |
| 窗口收窄 | 2022-06 起 `ms-msdt:` 链（CVE-2022-30190，Follina）被修补并逐步默认禁用，同类「协议直接触发高危组件」的路径被系统性收紧 | NVD 的 CVE-2022-30190 与 2022-06 补丁说明 |
| 窗口收窄 | 2023 年后主流浏览器加强了无手势/iframe 场景的拦截，纯自动跳转的存活率显著下降，社工页普遍改成「点按钮」 | 浏览器控制台的拦截记录 |
| 已失效 | 依赖 `ms-msdt:` 直接执行诊断包的历史链，在打过 2022-06 补丁的系统上不再成立 | 该 CVE 的补丁与后续默认禁用说明 |
| 仅历史题 | 早期 Office 预览版本中 `ms-officecmd:` 的参数形态与现版差异较大，只适合当版本考古 | 不同 build 的激活日志对比 |

### 证据链：命令行、激活日志与取文件时序

协议激活的证据有三个层次，缺一层结论就要降级：

- **命令行层**（最强）：Sysmon 1 的 `CommandLine` 里含 `ms-word:ofe|u|`，`Image` 是 `WINWORD.EXE`，`ParentImage` 是 `explorer.exe`。`/n` 参数表示新建窗口，是 C2R 形态的固定写法。
- **激活层**：MSIX 形态查 `Microsoft-Windows-AppXDeploymentServer/Operational`；C2R 形态没有这条日志，改用 `WINWORD.EXE` 的启动时间与用户点击时间的差值（通常小于 2 秒）。
- **取文件层**：Sysmon 3/22 显示 Word 在启动后立即连接目标主机；若是 WebDAV，连接由 `svchost.exe`（WebClient）代发，此时要按时间窗归并而不是按进程名匹配。

把三层叠起来才能回答「谁点的、谁拉起的、拉了哪个文件」。只有命令行层时，无法排除「用户自己在运行框里粘贴了 URI」；只有网络层时，无法区分是协议链还是域代码回连。

## 攻击链与解题流程

### Step 1：枚举本机协议处理器

**目的**：确认 scheme 存在、command 行指向哪个可执行文件，以及是否被用户级注册覆盖。

**命令**：

```powershell
reg query "HKCR\ms-word" /s
reg query "HKCU\Software\Classes\ms-word" /s 2>$null
# 只看 command 行，便于比对
(Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\ms-word\shell\open\command" -ErrorAction SilentlyContinue).'(default)'
```

**失败分支**：`reg query` 退出码 1 并打印「错误: 系统找不到指定的注册表项或值。」→ 该 scheme 未注册（Office 未安装或被策略删除），不要继续测激活；`HKCU` 分支报同样的错是正常的（没有用户级覆盖）；command 行指向非 Office 路径 → 处理器已被改写，这本身就是高价值发现，先取证再谈利用。

### Step 2：判定 Office 形态（C2R 还是 MSIX）

**目的**：决定后续看哪套日志、命令行里该期待什么参数。

**命令**：

```powershell
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration" -ErrorAction SilentlyContinue |
  Select-Object ProductReleaseIds, VersionToReport, Platform
Get-AppxPackage -Name "*Office*" | Select-Object Name, Version, InstallLocation
```

**失败分支**：`ClickToRun` 键不存在且 `Get-AppxPackage` 也无结果 → Office 未安装或为 MSI 安装，回到 Step 1 的 command 行判断真实路径；`Get-AppxPackage` 报「无法识别 cmdlet」→ 在 PowerShell 7 的兼容层里可能缺少 `Appx` 模块，改用 Windows PowerShell 5.1 执行。

### Step 3：用本地无害文档验证激活链

**目的**：在不访问外网的前提下确认「协议 → 应用 → 打开」这条链是通的。

**命令**：

```powershell
# 先造一个本地空文档，绝不使用远程 URL
$p = Join-Path $env:TEMP 'benign.docx'
Set-Content -LiteralPath $p -Value '' -Encoding Byte -TotalCount 0
Start-Process "ms-word:ofe|u|file:///$($p -replace '\\','/')"
# 观察是否有新的 WINWORD 进程与其命令行
Get-CimInstance Win32_Process -Filter "Name='WINWORD.EXE'" | Select-Object ProcessId, CommandLine
```

**失败分支**：抛错「此操作无法执行，因为 Office 无法识别给它的命令」→ 命令名或描述符写错，确认是 `ofe|u|` 而不是 `ofe:u:`；无任何反应且无新进程 → 协议键存在但应用未关联，回到 Step 1；Word 打开了但报「文件已损坏」→ 空文件不是合法 docx，换一个真实的最小 docx，这不影响链路判定。

### Step 4：复现并采集三层证据

**目的**：把「点了一下」变成可复核的时间线。

**命令**：

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 300 |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'ms-word:' } |
  Select-Object TimeCreated, Message
Get-WinEvent -LogName 'Microsoft-Windows-AppXDeploymentServer/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id
```

**失败分支**：`Get-WinEvent : The specified channel could not be found` → 该系统没有 AppX 部署日志（C2R 形态常见），改看 Sysmon 与 4688；查到命令行但没有网络事件 → 目标文档已在本地缓存，或 URL 不可达，先 `Test-NetConnection` 目标端口再判断。

### Step 5：核对闸门并给出可用性结论

**目的**：区分「链通但被挡」与「链不通」，避免把浏览器策略写成 Office 问题。

**命令**：

```powershell
# 浏览器企业策略是否对某些源自动放行协议
reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /s 2>$null | Select-String -Pattern 'Protocol'
reg query "HKLM\SOFTWARE\Policies\Microsoft\Edge" /s 2>$null | Select-String -Pattern 'Protocol'
# 检查 ms-msdt 一类历史协议是否仍存在
reg query "HKCR\ms-msdt" 2>$null
```

**失败分支**：`reg query` 退出码 1 → 没有对应策略，取浏览器默认（需手势 + 确认框）；`ms-msdt` 键仍存在但在打过 2022-06 补丁的系统上激活无效，说明「键存在」不等于「可用」，判据要落到版本而不是注册表存在性。

## 常见变体与绕过

### 变体 1：`ofv` 只读打开

机制差异：把命令换成 `ofv`，应用以只读方式加载，不弹「启用编辑」，用户感知更弱。检测差异：命令行里是 `ofv` 而不是 `ofe`，规则要同时覆盖两个命令名。

### 变体 2：换成其它 Office scheme

机制差异：`ms-excel:`、`ms-powerpoint:`、`ms-visio:`、`ms-access:`、`ms-publisher:` 各自拉起对应宿主，命中面取决于目标装了哪些组件。检测差异：父进程仍是 `explorer.exe`，但子进程从 `WINWORD.EXE` 变成 `EXCEL.EXE` 等，规则要按「Office 家族全集」写。

### 变体 3：`ms-officecmd:` 走 AppX 激活

机制差异：MSIX 形态下由 Office 的激活入口接参数，`HKCR` 里可能没有传统 command 行。检测差异：证据从命令行转到 AppX 激活日志；没有部署日志的系统会「什么都看不到」，此时只能靠进程树与网络补。

### 变体 4：`ms-msdt:` 历史链

机制差异：协议直接触发诊断工具（Follina，CVE-2022-30190），不需要 Office 文档参与。检测差异：进程链是 `msdt.exe` 而非 Office；2022-06 补丁后失效，作为对照组写进报告比当作可用路径更有价值。

### 变体 5：WebDAV 路径取文档

机制差异：目标用 `https://host/share/doc.docx` 但实际由 WebDAV 提供，取回过程带 NTLM 认证。检测差异：连接由 `svchost.exe` 代发，出现 `DavWWWRoot`；4624 类型 3 可对齐到当前用户。

### 变体 6：`file:///` 指向 UNC

机制差异：把参数写成 `file:///\\host\share\doc.docx`，让 Office 走 SMB 而不是 HTTP。检测差异：445 出网 + NTLM 协商，Word 进程是发起点；这条同时具备「认证外带」价值。

### 变体 7：文档内超链接自引用

机制差异：在已打开的文档里放一个 `ms-word:ofe|u|...` 超链接，点一次触发新的激活，形成「文档 → 文档」的链式跳转。检测差异：父进程变成 `WINWORD.EXE`（而不是 `explorer.exe`），链路比浏览器触发更隐蔽。

### 变体 8：`.url`/`.website` 文件承载协议串

机制差异：短文件里写 `URL=ms-word:ofe|u|...`，双击由 shell 解析并激活，不经过浏览器。检测差异：没有浏览器参与，进程树直接是 `explorer.exe → WINWORD.EXE`；文件本身只有几十字节，容易在邮件网关被当作无害配置。

### 变体 9：快捷方式参数拼接

机制差异：`.lnk` 的目标是 `explorer.exe` 或直接写协议串，双击即激活。检测差异：`explorer.exe` 作为父进程且命令行含 `.lnk` 路径；LNK 的 `TargetIDList` 里能看到原始串。

### 变体 10：打开远程模板（`.dotm`）

机制差异：协议指向的不是文档而是模板，加载后进入「加载项/宏」路径。检测差异：Word 会创建模板副本并可能提示启用宏；`%APPDATA%\Microsoft\Templates` 出现新文件是强信号。

## 工具与脚本模板

| 工具 | 用途 | 读写性质 |
| --- | --- | --- |
| `reg query HKCR\<scheme> /s` | 枚举协议处理器与 command 行 | 只读 |
| `Get-ItemProperty Registry::` | 在 PowerShell 里读默认值与 `URL Protocol` | 只读 |
| `assoc` / `ftype` | 交叉核对扩展名关联（`.url` 等） | 只读 |
| `Get-AppxPackage` | 判定 Office 是否为 MSIX 形态 | 只读 |
| `Get-CimInstance Win32_Process` | 取完整命令行（任务管理器会截断） | 只读 |
| Sysmon + `Get-WinEvent` | 进程创建与网络事件 | 只读 |
| `wevtutil qe` | 查询 AppX 与 Sysmon 通道，适合脚本化 | 只读 |
| Procmon | 过滤 `WINWORD.EXE` 的注册表与网络操作 | 只读（写 pml） |
| `tshark` / Wireshark | WebDAV 取文件的请求与认证细节 | 只读 |
| `Test-NetConnection` | 目标端口可达性，先排除网络问题 | 只读 |
| Chrome/Edge 策略注册表 | 判断是否对某些源自动放行协议 | 只读 |
| `Start-Process` | 用无害本地文档验证链路 | 会拉起应用 |

只读脚本：枚举所有 `ms-*` 协议处理器并输出 command 行，不改任何键：

```powershell
# enum-office-uri.ps1 —— 只读枚举 ms-* 协议处理器
$out = foreach ($name in (Get-ChildItem 'Registry::HKEY_CLASSES_ROOT' |
        Where-Object { $_.PSChildName -like 'ms-*' })) {
    $key = "Registry::HKEY_CLASSES_ROOT\$($name.PSChildName)"
    $cmdPath = "$key\shell\open\command"
    [pscustomobject]@{
        Scheme       = $name.PSChildName
        IsProtocol   = (Get-ItemProperty -Path $key -Name 'URL Protocol' -ErrorAction SilentlyContinue) -ne $null
        Command      = (Get-ItemProperty -Path $cmdPath -ErrorAction SilentlyContinue).'(default)'
        UserOverride = Test-Path "HKCU:\Software\Classes\$($name.PSChildName)"
    }
}
$out | Sort-Object Scheme | Format-Table -AutoSize
$out | ConvertTo-Json -Depth 3 | Set-Content .\office-uri-handlers.json -Encoding UTF8
```

判读：`IsProtocol` 为假说明该键只是普通类注册，不能当协议用；`UserOverride` 为真表示存在用户级覆盖，必须优先看 `HKCU`；`Command` 指向非 `Office` 路径时按「处理器劫持」处理。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 点击后完全没反应 | 浏览器要求用户手势，自动跳转被丢弃 | 看浏览器控制台拦截记录；改成按钮点击重测 |
| 弹「Office 无法识别给它的命令」 | 命令名/描述符拼错（如用 `:` 代替 `\|`） | 对照 `ofe\|u\|` 三段式逐字符核对 |
| 命令行里父进程是浏览器 | 浏览器直接拉起应用而非经 shell | 检查是否为 MSIX 形态；C2R 下父进程应为 `explorer.exe` |
| `HKCR\ms-word` 存在但点击无效 | 应用未安装或 command 指向不存在的路径 | `Test-Path` 命令行的可执行文件 |
| 链接打开的是旧版 Office | 同机存在多版本，`HKCR` 指向最后注册的那个 | 读 command 行路径与 `ClickToRun\Configuration` 的实际版本 |
| 网络侧看不到取文件 | 文档已在 Office 缓存，或 URL 指向本机已缓存位置 | 清 Office 缓存后重测；看 `%TEMP%` 的时间戳 |
| 协议被策略删除后仍能触发 | `HKCU\Software\Classes` 有用户级残留 | 两边都 `reg query`，不要只看 `HKLM` |
| 把 `ms-msdt` 键存在当作可利用 | 键存在与功能可用是两件事，补丁后激活即失败 | 在目标 build 上实测，或以补丁说明为准 |

## 进阶方向

1. 在 C2R 与 MSIX 两种 Office 形态上分别触发同一 URI，比较命令行参数与日志落点，形成双形态对照表。
2. 用本地 WebDAV 服务观察协议链取文件时的认证流程，确认 `svchost.exe` 代发的边界在哪里。
3. 研究 `.url`/`.lnk` 承载协议串与浏览器触发的差异，重点看父进程与用户手势这两个维度的变化。
4. 把「协议激活 → 远程模板 → 加载项」这条链拆开，逐步确认哪一步会触发宏提示、哪一步不会。
5. 采集 Chrome `AutoLaunchProtocolsFromOrigins` 生效前后的行为差异，量化「少一次点击」对成功率的影响。
6. 把枚举脚本的输出做成基线快照，对比安装/卸载 Office、安装第三方阅读器前后的协议处理器变化，用于发现劫持。

## 参考来源

- [Office URI Schemes - Microsoft Learn](https://learn.microsoft.com/en-us/office/client-developer/office-uri-schemes)（访问于 2026-12-14）
- [Open Office files from your app - Microsoft Learn](https://learn.microsoft.com/en-us/sharepoint/dev/embedded/build/open-office-files)（访问于 2026-12-14）
- [Integrate with Office from Android applications - Microsoft Learn](https://learn.microsoft.com/en-us/office/client-developer/integration/integrate-with-office-from-android-applications)（访问于 2026-12-14）
- [NVD - CVE-2022-30190 Follina](https://nvd.nist.gov/vuln/detail/CVE-2022-30190)（访问于 2026-12-14）
- [ShellExecuteW function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shellexecutew)（访问于 2026-12-14）
- [What is MSIX? - Microsoft Learn](https://learn.microsoft.com/en-us/windows/msix/overview)（访问于 2026-12-14）
- [MITRE ATT&CK T1566.002 - Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)（访问于 2026-12-14）
- [Sysmon - Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
