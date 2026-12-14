---
title: "CTF Misc - MHTML 远程内容投递"
categories: ["misc"]
topics: ["MHTML/MHT 容器", "Content-Location 基址", "mhtml: 协议处理器", "远程 HTML 拉取", "受保护视图"]
signals: ["附件是 .mht/.mhtml 或邮件正文为 multipart/related", "部件头部出现指向外部主机的 Content-Location", "mhtml: 开头的 URL 且带 !x-usc: 段", "WINWORD.EXE 出网拉取 text/html", "mshtml.dll 被加载进 Office 进程", "打开后出现 WINWORD/iexplore/msedge 子进程", "样本带 ZoneId=3 却未进受保护视图", "同一样本在不同机器上呈现不同渲染结果"]
load_when: "拿到 .mht/.mhtml 样本、看到 mhtml: 开头的外部关系或快捷方式 URL、需要判断远程 HTML 在当前 Office/Edge 上还能否被拉取渲染时加载本文。"
---

# CTF Misc - MHTML 远程内容投递

> **适用版本**：Windows 10 20H2 – Windows 11 25H2；Word 2016 – LTSC 2024 / Microsoft 365；Edge（IE 模式）；IE11 桌面应用已于 2022-06-15 停止支持
> **最后更新**：2026-12-14
> **覆盖**：MHTML 的 MIME 结构与 `Content-Location` 基址语义、`mhtml:` 与 `!x-usc:` 的 URL 语法、三种落地位置、Word/mshtml/Edge 三套渲染栈的差异与检测面
> **参考**：RFC 2557/2046、Microsoft 安全公告与 IE 生命周期文档、Check Point 对 CVE-2024-38112 的分析、Suricata 文件提取文档
> **边界**：本文是 `mhtml:` 解析链的首篇，只讲容器基址与远程拉取；`.url` 侧的 INI 结构与 UNC 触发见 `knowledge/misc-url-file-unc.md`，MOTW 的产生与解除见 `knowledge/misc-windows-motw.md`。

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

- 顶层头是 `Content-Type: multipart/related; boundary="..."`，且带 `type="text/html"` 参数：标准 MHTML 聚合文档，Outlook 另存、IE「另存为单一文件」、Word「单个文件网页」都产这种结构。
- 第一个部件常带 `Content-Location: file:///C:/.../xxx.htm`，后面每个部件各有一条 `Content-Location`；`Content-Location` 是**该部件的基址**，不是注释。
- 关键信号：某个部件的 `Content-Location` 是 `http://` 或 `https://` 且主机不属于内容提供方，部件内的相对引用（`<img src>`、`<script src>`、`<link href>`、`<iframe src>`）就会解析到那台外部主机。
- `mhtml:` 开头的字符串，尤其是 `mhtml:http://host/a.mht!x-usc:http://host/b.htm` 这种带 `!` 与 `!x-usc:` 的形式，说明有人在用单目的 URL 语法指定容器与基址。
- 宿主进程侧：`WINWORD.EXE` 打开 `.mht` 后出现出网请求（Sysmon 3/22），且 `Image` 是 `WINWORD.EXE` 而不是浏览器。
- 模块侧：`mshtml.dll`、`ieframe.dll` 被加载进 Office 进程，说明走的是浏览器渲染框架，而不是 Word 自己的排版引擎。
- 子进程侧：`WINWORD.EXE` 拉起 `iexplore.exe`、`msedge.exe`、`rundll32.exe`；`iexplore.exe` 在 Win11 22H2+ 上本应不存在，出现即异常。
- 文件侧：`.mht` 落到 `%TEMP%` 或 `%INETCACHE%`（`%LOCALAPPDATA%\Microsoft\Windows\INetCache`），随后被 `WINWORD.EXE` 读取。
- MOTW 侧：`ZoneId=3` 存在但窗口标题没有「受保护的视图」，说明受保护视图被策略关闭或被「启用编辑」绕过。
- 事件侧：4688 的 `Creator Process Name` 为 `WINWORD.EXE`，命令行里出现 `.mht` 路径或 `mhtml:` 前缀；邮件网关侧则是 `multipart/related` 附件加外部 `Content-Location`。

先按「谁会打开它」分桶，再谈能不能执行：

| 打开方式 | 渲染栈 | 可执行的东西 |
| --- | --- | --- |
| Word 双击 `.mht` | Word 导入器（脚本丢弃）+ 外部目标交给 URL moniker | 只有被交给 mshtml 的那部分才有脚本机会 |
| 浏览器/Edge 双击 `.mht` | Chromium MHTML 解析器 | 脚本被 CSP 与解析器限制，ActiveX 不可用 |
| `mhtml:` 由 `.url`/外部关系触发 | 协议处理器指定的宿主（多为 IE/mshtml） | 历史链上可到脚本与 ActiveX；2024-07 后收窄 |

## 核心知识点

### MIME 容器：boundary、Content-Location 与解析基址

- MHTML 是 RFC 2557 定义的「HTML 文档聚合」：一个 `multipart/related` 容器，用 `boundary` 分隔若干 MIME 部件，每个部件是一段完整资源（HTML、图片、CSS、脚本）。
- 三个必备头：`MIME-Version: 1.0`、`Content-Type: multipart/related; boundary="..."`、以及每个部件的 `Content-Type` 与 `Content-Location`。Outlook 另存的文件还会带 `X-MimeOLE: Produced By Microsoft MimeOLE`。
- `Content-Location` 的语义是「本部件对应的 URI」，RFC 2557 规定部件内的相对引用以它为基址解析；没有 `Content-Location` 时，基址退化为容器自身的位置。
- 因此把某部件的 `Content-Location` 写成外部 URL，等价于给这个部件换了一个「根」：部件里写 `<img src="pic.png">`，实际请求的是 `http://<外部主机>/pic.png`。
- `Content-Base` 是更早的 RFC 2110 写法，作用与 `Content-Location` 重叠；RFC 2557 倾向用 `Content-Location`，但老解析器两都认，样本里两种都见得到。
- 编码不影响语义：`Content-Transfer-Encoding: quoted-printable` 或 `base64` 只改变字节表示，解析后基址规则不变；base64 能规避明文关键字匹配。
- 部件顺序有讲究：`type="text/html"` 参数指向「主部件」的类型，主部件通常排第一；部分解析器只渲染第一个 `text/html` 部件，把恶意内容放后面的部件会被忽略。
- 嵌套结构合法：`multipart/related` 里可以再嵌 `multipart/alternative`，把 HTML 与纯文本并列；只解析顶层的工具会漏掉内层部件。

### mhtml: 单目的 URL 语法与 !x-usc:

- `mhtml:` 是 Windows 上注册的单目的（moniker）URL 方案，形如 `mhtml:<容器URL>`，作用是让解析器把目标当成 MHTML 聚合文档打开，而不是当成普通 HTML。
- 完整语法允许用 `!` 指定容器内的某个部件：`mhtml:<容器URL>!<部件URL>`；`!` 前的部分定位容器，后的部分定位部件。
- `!x-usc:` 是出现在 `!` 之后的作用域前缀，用于声明后续 URL 按「外部 URL 的安全上下文（URL Security Context）」解析。它在 2021 年的 Office 样本里被用来把基址钉到外网主机，避免被当成内网/本地内容而放宽区域判定。
- 语法效果与实测强相关：同一串在不同宿主（Word、IE、Edge IE 模式）里解析出的基址可能不同，判断「到底会请求哪个 URL」必须以抓包为准，不能只看字符串。
- 该方案依赖注册表处理器：处理器缺失时 `ShellExecute` 直接失败，返回 `0x80070002`（找不到文件）或让调用方落到「用什么程序打开」对话框。
- `mhtml:` 本身不执行代码，它只负责「把远程 HTML 拉进渲染器」；执行发生在渲染器里（mshtml 的脚本引擎、ActiveX 实例化），这条边界是理解所有变体的关键。
- 2021 年后的修补集中在渲染器与关系解析上：外部 OLE 关系指向 `mhtml:` 的路径被收窄，但 `mhtml:` 作为 URL 方案本身没有消失。

### 三种落地位置：独立 .mht、OOXML 外部关系、快捷方式 URL

- 位置一：独立 `.mht/.mhtml` 文件作为附件。用户双击后由关联程序（Word 或浏览器）打开，容器内外部 `Content-Location` 触发远程请求。这是最直白、也最容易被网关按扩展名拦的路径。
- 位置二：OOXML 文档里的外部关系。`word/_rels/document.xml.rels` 里 `TargetMode="External"` 的关系把 `Target` 指向 `mhtml:` URL，Word 打开文档时按关系去取内容并交给 mshtml 渲染。CVE-2021-40444 走的就是这条，2021-09 已修补，今天只能作为原理题。
- 位置三：快捷方式类文件的 `URL=` 值。`.url` 的 `URL=mhtml:http://...` 会让 shell 用 `mhtml:` 处理器打开，而不是交给默认浏览器；CVE-2024-38112 正是用这个手法把已被停用的 IE 重新拉起来，2024-07 修补后该路径收窄。
- 三种位置的共同点：**都由「非浏览器进程」发起远程 HTML 拉取**，所以检测要看 `WINWORD.EXE`/`explorer.exe`/`rundll32.exe` 的出网，而不是只看浏览器。
- 差异在信任判定：独立文件靠 MOTW 决定是否进受保护视图；OOXML 关系靠文档自身的 MOTW 与「外部内容」策略；快捷方式靠 `.url` 文件自身的 MOTW 与 shell 的区域判定。
- 差异在静态可见性：独立 `.mht` 的 `Content-Location` 明文可读；OOXML 关系要解 zip 看 `.rels`；`.url` 只有一行 `URL=`，藏的字符最少但最容易被 YARA 用 `mhtml:` 前缀命中。

### 时效性：当前版本窗口与失效分层

| 状态 | 判定 | 年份/版本锚点 |
| --- | --- | --- |
| 仍然成立 | RFC 2557 的 `Content-Location` 基址语义没变，任何按规范实现的解析器都会按它解析相对引用 | 1999 定稿，2026 仍有效 |
| 仍然成立 | Word 2016–LTSC 2024/365 仍把 `.mht` 当「单个文件网页」打开，仍会把外部目标交给 URL moniker | 2024-10 LTSC 2024 |
| 条件可用 | `mhtml:` 处理器在 Win11 22H2+ 上是否存在取决于机器：IE11 桌面应用 2022-06-15 停止支持后，部分镜像不再注册该处理器 | 2022-06-15 IE11 EOL |
| 条件可用 | 外部 OLE 关系指向 `mhtml:` 的路径在 2021-09 修补后收窄，未打补丁的旧镜像仍可复现 | 2021-09 CVE-2021-40444 修补 |
| 窗口收窄 | `.url` 经 `mhtml:` 拉起 IE 的路径在 2024-07 修补后收窄（CVE-2024-38112） | 2024-07 |
| 窗口收窄 | 邮件网关普遍对 `multipart/related` 附件做外部 URL 提取，纯靠扩展名伪装的收益下降 | 2023 后主流网关 |
| 已失效 | 依靠 IE 默认渲染 + 无 MOTW 的「打开即执行 ActiveX」组合，在打过 2021-09 补丁的机器上不再成立 | 2021-09 之后 |
| 仅历史题 | IE11 作为默认浏览器的整条链（含 `mhtml:` 直接由 IE 打开、`!x-usc:` 区域判定绕过） | 2022-06 之前 |

- 判断某台机器今天还能不能走通，读三件事：`HKCR\mhtml\shell\open\command` 是否存在、`.mht` 的关联程序是谁、样本是否带 `ZoneId=3`。
- 版本陷阱：Office 2016/2019/2021/2024/365 的注册表前缀都是 `16.0`，Word 侧行为差异只能靠 `VersionToReport` 与补丁级别区分。
- 2025–2026 的主战场从「独立 .mht」转向「把 `mhtml:` 当 URL 塞进别的载体」，载体本身（`.url`、`.lnk`、OOXML 关系）才是检测重点。

### 渲染栈差异：Word 导入器、mshtml 与 Edge

- Word 自己的 HTML 导入器负责把 HTML 转成 Word 排版对象：它**不执行脚本**，遇到 `<script>` 只当未知标签丢弃；这条路上远程请求可能只表现为拉图片。
- 但 Word 处理外部目标时会走 URL moniker 与 mshtml：取回的 HTML 由 mshtml 在「浏览器框架」里渲染，脚本与 ActiveX 在这一层才有执行机会。CVE-2021-40444 的公开分析就是这么描述执行点的。
- Edge（Chromium）也能打开 MHTML，但它的解析器对 `Content-Location` 的处理与 IE 不同，且默认禁用 ActiveX；同一份样本在 Edge 里通常只剩「远程图片请求」。
- IE 模式（Edge 的 IE11 兼容标签页）仍保留 mshtml 行为，但需要站点被显式配置进 IE 模式列表，攻击者无法从文件侧强制进入。
- 三套栈的日志面不同：Word 栈看 `WINWORD.EXE` 的模块加载与出网；mshtml 独立进程看 `iexplore.exe`；Edge 栈看 `msedge.exe` 的子进程与网络。
- 同一个 `mhtml:` 串在三套栈里可能解析出不同基址，所以「样本里写的 URL」不等于「实际请求的 URL」，必须以抓包或 Sysmon 22 的 DNS 查询为准。
- 判定顺序建议：先定宿主（谁打开了文件），再定栈（Word 导入器 / mshtml / Edge），最后才谈能不能执行。

### 检测面：远程 Content-Location 与 mshtml 装载

- 静态侧：解 MIME，列出所有 `Content-Location`/`Content-Base`，凡 scheme 为 `http(s)` 且主机不在白名单，即为「会出网的部件」；再对部件正文做相对引用提取，得到完整请求 URL 列表。
- 静态侧：`mhtml:` 前缀 + `!x-usc:` 是强特征，YARA 一条 `mhtml:` 加一条 `!x-usc:` 就能覆盖大部分公开样本的写法。
- 进程侧：Sysmon 1 里 `WINWORD.EXE` 作为 `ParentImage`、子进程为 `iexplore.exe`/`rundll32.exe`/`mshta.exe`；或 `explorer.exe` 拉起 `iexplore.exe`（`.url` 路径）。
- 模块侧：Sysmon 7 里 `mshtml.dll`、`ieframe.dll` 出现在 `WINWORD.EXE` 的 `ImageLoad` 中，比进程创建更早暴露渲染栈切换。
- 网络侧：Sysmon 3 的 `DestinationPort` 80/443 且 `Image=WINWORD.EXE`；Sysmon 22 的 DNS 查询里出现外部域名，`Image` 同上。
- 文件侧：Sysmon 11 记录 `%LOCALAPPDATA%\Microsoft\Windows\INetCache` 下新写入的 `.htm`/`.js`/`.cab`，是远程内容被缓存的直接证据。
- 邮件侧：网关提取 `multipart/related` 的所有部件，按 `Content-Location` 主机做信誉判定；只扫附件文件名会漏掉「正文即容器」的形态。
- 流量侧：Suricata/Zeek 的 `fileext:"mht"` 与 `mime_type` 字段能提取 MHTML 并留存，便于事后比对 `Content-Location` 与真实请求。

## 攻击链与解题流程

### Step 1：解析容器与部件清单

**目的**：先拿到「有几个部件、各自什么类型、各自基址是什么」，不做任何渲染。

**命令**：

```powershell
python .\tools\mht_parts.py .\sample.mht
# 或者手工看头部
Get-Content .\sample.mht -TotalCount 40
```

**失败分支**：解析器抛 `StartBoundaryNotFoundDefect` → 头部 `boundary=` 的值与正文分隔线不一致（常见于被二次编辑过的样本）→ 用 `email.message_from_binary_file(..., policy=policy.default)` 读 `msg.defects` 定位；报 `multipart boundary not found` 但文件看起来正常 → 文件被 CRLF/LF 混写破坏，先规范化换行再解析。

### Step 2：提取基址并判定外部性

**目的**：把「部件基址 + 相对引用」拼成真实请求列表，判断会不会出网。

**命令**：

```powershell
python .\tools\mht_parts.py .\sample.mht --resolve
```

**失败分支**：部件没有 `Content-Location` → 基址退化为容器自身路径，相对引用只在本地解析，不出网 → 需要绝对 URL 才会触发；解析出的主机是内网段（`10.`/`172.16.`/`192.168.`）→ 走的是内网拉取或 UNC，改用内网视角验证，别按公网样本处理。

### Step 3：确认宿主与协议处理器

**目的**：确定双击后到底由谁打开，以及 `mhtml:` 处理器在不在。

**命令**：

```powershell
cmd /c assoc .mht
cmd /c assoc .mhtml
reg query "HKCR\mhtml\shell\open\command"
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\winword.exe"
```

**失败分支**：`assoc` 返回「没有为扩展名 .mht 找到文件关联」→ 该机器没有 Office 也没有浏览器注册，样本打不开 → 换一台装了 Word 的机器或直接静态分析；`reg query` 返回「系统找不到指定的注册表项或值。」→ `mhtml:` 处理器不存在，任何依赖它的链都断了 → 改走位置一/位置二的宿主直接打开。

### Step 4：受控打开并抓出网与模块

**目的**：只观察请求与模块加载，确认渲染栈，不引入真实载荷。

**命令**：

```powershell
$w = Start-Process winword.exe -ArgumentList "$PWD\sample.mht" -PassThru
Start-Sleep -Seconds 8
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 120 |
  Where-Object { $_.Id -in 3,7,11,22 -and $_.Message -match 'WINWORD' } |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Substring(0,140)}}
```

**失败分支**：`Start-Process` 报 `0x80070002` → `winword.exe` 不在 PATH（C2R 安装），改用 `App Paths` 里的全路径；Sysmon 有 1 无 3/22 → 出网被代理或防火墙拦掉，`Test-NetConnection <host> -Port 443` 验证连通性；只有 11 没有 3 → 远程内容已从缓存读取，先清 `INetCache` 再重试。

### Step 5：清理与复盘

**目的**：删样本与缓存，取回「请求了谁、加载了什么」的证据链。

**命令**：

```powershell
Remove-Item .\sample.mht -Force
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Windows\INetCache" -Recurse -Include *.htm,*.js -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 10 FullName, Length, LastWriteTime
```

**失败分支**：`Remove-Item` 报 `0xC0000043`（共享冲突）→ Word 仍持有句柄，先 `Stop-Process -Name WINWORD` 再删；`INetCache` 为空 → 内容进了 `%TEMP%` 或 Edge 的缓存目录，按 `Get-ChildItem $env:TEMP -Filter *.htm` 再找一轮。

## 常见变体与绕过

### 变体 1：单文件 .mht + 远程图片

机制差异：只把 `<img src>` 指到外部，容器本身干净，作用是「打开即信标」。检测差异：只有出网没有执行，重点在 DNS/HTTP 日志与 `INetCache` 写入，进程树无异常。

### 变体 2：OOXML 外部 OLE 关系

机制差异：`document.xml.rels` 里 `TargetMode="External"` 指向 `mhtml:`，由 Word 取回并交给 mshtml 渲染。检测差异：解 zip 看 `.rels` 的 `Target` 前缀；2021-09 后修补，现代样本里更多是历史题或未打补丁环境。

### 变体 3：`.url` 的 `URL=mhtml:`

机制差异：快捷方式的 `URL=` 直接写 `mhtml:`，shell 用协议处理器打开而不是默认浏览器，等于绕开浏览器选择。检测差异：`.url` 文件极小，YARA 打 `mhtml:` 前缀；进程侧是 `explorer.exe → iexplore.exe`。

### 变体 4：`.mhtml` 与 `.mht` 双扩展名

机制差异：两个扩展名的关联程序可能不同（一个指向 Word、一个指向浏览器），攻击者按目标机器选扩展名。检测差异：同一容器在两台机器上渲染栈不同，结论不能跨机复用。

### 变体 5：用 Content-Base 代替 Content-Location

机制差异：老式 RFC 2110 写法，把基址放在 `Content-Base`，`Content-Location` 只写相对路径。检测差异：只提取 `Content-Location` 的脚本会漏掉基址，需要两个头都读。

### 变体 6：嵌套 multipart/alternative

机制差异：外层 `multipart/related` 里再套 `multipart/alternative`，HTML 放在内层，纯文本放外层，规避只解析顶层的工具。检测差异：递归遍历所有 `walk()` 出来的部件，别只看第一层。

### 变体 7：base64 传输编码

机制差异：部件用 `base64` 编码，`Content-Location` 与脚本内容都不以明文出现，绕过按行匹配的规则。检测差异：解码后再做 URL 与关键字匹配；`Content-Transfer-Encoding` 本身就是一个可筛选字段。

### 变体 8：引用本地路径 `file://`

机制差异：把 `Content-Location` 指到 `file:///C:/...` 或 UNC，用于读取本地文件或触发 SMB 认证，而不是拉远程 HTML。检测差异：出网变成 445/139 或本地文件读取，进程树仍是 Word，但网络目标不是 80/443。

### 变体 9：`!x-usc:` 指向内网

机制差异：把作用域基址钉到内网主机，利用「内网区域」更宽松的判定，绕开对外部区域的限制。检测差异：请求目标是内网段，需要内网侧 DNS/HTTP 日志才能看到，公网出口侧无记录。

### 变体 10：HTML smuggling 对照

机制差异：不使用 MHTML 容器，直接把 base64/Blob 拼成文件在浏览器里下载，全程没有远程 `Content-Location`。检测差异：出网请求发生在浏览器进程，文件落盘由浏览器发起，与本文的「非浏览器进程拉远程 HTML」正好相反，别把两类混为一谈。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| Python `email`（标准库） | 解析 MIME、遍历部件 | `policy.default` 能暴露 `defects` |
| `munpack`（metamail） | 拆 MHTML 部件 | 老工具，参数简单，适合批量 |
| `ripmime` | 从邮件/MHTML 提附件 | 对畸形 boundary 容错较好 |
| `7z` | 快速看容器内是否有可解压段 | 对 OPC 与 zip 附件有效，MHTML 需配合 |
| `Suricata` | 提取 `mht` 文件与 MIME | `fileext`/`file.magic` 规则 |
| `Zeek` | `files.log`/`mime_types` 对账 | 看 `mime_type` 与 `filename` |
| `Sysmon` | 进程/模块/网络/文件 | 重点 1、3、7、11、22 |
| `Procmon` | 文件与注册表时序 | 过滤 `Process Name is WINWORD.EXE` |
| `mitmproxy` / `Fiddler` | 抓真实请求 | 验证 `!x-usc:` 的实际解析结果 |
| `reg query` / `assoc` | 确认处理器与关联 | `HKCR\mhtml\shell\open\command` |
| `strings` | 快速提取 URL | `strings -el` 兼顾 UTF-16 |
| `YARA` | 规则匹配 `mhtml:`/`!x-usc:` | 与文件哈希互补 |

只读脚本：解析 MHTML，输出每个部件的类型与基址，并可把相对引用解析成绝对 URL。

```python
# 用法: python mht_parts.py sample.mht [--resolve]
import sys, re, email, email.policy
from urllib.parse import urljoin

path = sys.argv[1]
resolve = "--resolve" in sys.argv
with open(path, "rb") as fh:
    msg = email.message_from_binary_file(fh, policy=email.policy.default)
print("defects:", [type(d).__name__ for d in msg.defects])
for i, part in enumerate(msg.walk()):
    if part.is_multipart():
        continue
    base = part.get("Content-Location") or part.get("Content-Base") or ""
    print(f"[{i}] {part.get_content_type():24s} base={base!r}")
    if resolve and base.startswith(("http://", "https://")):
        for ref in re.findall(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', part.get_content()):
            if not ref.startswith(("http://", "https://", "#", "data:")):
                print("    ->", urljoin(base, ref))
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 解析出 0 个部件 | boundary 值与正文分隔线不一致 | 读 `msg.defects`，看 `StartBoundaryNotFoundDefect` |
| 部件有外部基址，但打开后没有任何请求 | 宿主是 Word 导入器且引用的是脚本，脚本被丢弃；或出网被拦 | 对比 Sysmon 3/22 与 `Test-NetConnection` |
| `mhtml:` 打不开，弹「选择打开方式」 | 处理器未注册（IE11 停用后的镜像） | `reg query "HKCR\mhtml\shell\open\command"` |
| 同一文件在 A 机出网、B 机不出网 | 关联程序不同（Word vs Edge），渲染栈不同 | 两台都跑 `assoc .mht` |
| `!x-usc:` 后面的 URL 与抓到的不一致 | 单目的语法在不同栈里解析不同 | 以抓包/Sysmon 22 的实际主机为准 |
| 只提取 `Content-Location` 却漏了基址 | 样本用的是 `Content-Base` | 两个头都读，按优先级回退 |
| 样本被判定为「无宏无脚本」 | 恶意内容在嵌套 `multipart/alternative` 内层 | 用 `walk()` 递归遍历全部部件 |
| 受保护视图没出现 | 无 MOTW（压缩包解出、内网共享复制） | `Get-Item -Stream Zone.Identifier` |
| 部件正文里找不到 URL，但确实出了网 | 引用写在 CSS `url()`、`@import` 或 JS 字符串里，不在 `src`/`href` | 用正则覆盖 `url(` 与转义后的 `http%3a` 形式 |

## 进阶方向

- 用同一份容器分别喂给 Word、IE 模式、Edge，记录三套栈对 `Content-Location` 与 `!x-usc:` 的解析差异，做成对照表。
- 把只读脚本扩成「递归解析 + 外部主机聚合 + 相对引用还原」，输出可直接喂给封禁清单的域名列表。
- 研究 `Content-Base` 与 `Content-Location` 同时存在时的优先级，找出解析器实现差异导致的绕过面。
- 在打了 2021-09 补丁与未打补丁的镜像上各复现一次外部 OLE 关系路径，确认补丁的收窄点到底在哪一层。
- 观察 `.url` 经 `mhtml:` 拉起 IE 的完整进程链，并与直接双击 `.mht` 的链路对比，找出可复用的检测字段。
- 把 CSS `url()`、`@import`、`%3a` 编码三种隐蔽引用补进解析脚本，量化「只扫 src/href」的漏报率。
- 阅读 RFC 2557 第 5、8 节关于基址解析的原文，理解为什么「容器 URL」与「部件 URL」必须分开看。

## 参考来源

- [RFC 2557 — MIME Encapsulation of Aggregate Documents, such as HTML (MHTML)](https://www.rfc-editor.org/rfc/rfc2557)（访问于 2026-12-14）
- [RFC 2046 — Multipart Media Type](https://www.rfc-editor.org/rfc/rfc2046)（访问于 2026-12-14）
- [Microsoft MSRC — CVE-2021-40444](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-40444)（访问于 2026-12-14）
- [Unpacking CVE-2021-40444: A Deep Technical Analysis of an Office RCE Exploit](https://billdemirkapi.me/unpacking-cve-2021-40444-microsoft-office-rce)（访问于 2026-12-14）
- [Check Point Research — Resurrecting Internet Explorer: CVE-2024-38112](https://research.checkpoint.com/2024/resurrecting-internet-explorer-threat-actors-using-zero-day-tricks-in-internet-shortcut-file-to-lure-victims-cve-2024-38112)（访问于 2026-12-14）
- [Internet Explorer 11 desktop application ended support on June 15, 2022](https://learn.microsoft.com/en-us/lifecycle/announcements/internet-explorer-11-end-of-support)（访问于 2026-12-14）
- [Suricata — File Extraction](https://docs.suricata.io/en/latest/file-extraction/file-extraction.html)（访问于 2026-12-14）
- [MITRE ATT&CK T1204.002 — User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/)（访问于 2026-12-14）
