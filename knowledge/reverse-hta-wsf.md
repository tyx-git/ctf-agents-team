---
title: "CTF Reverse - HTA/WSF/JScript 脚本载荷分析"
categories: ["reverse"]
topics:
  - "HTA 容器与 mshta 执行链"
  - "WSF 作业文件与多引擎脚本"
  - "JScript/VBScript 混淆与解码"
  - "WMI/COM 落地原语"
signals:
  - "样本为 .hta 文本（含 <hta:application>）或 .wsf（含 <job>/<script>）"
  - "调用 mshta、wscript、cscript、rundll32 且参数可疑"
  - "脚本里出现 ActiveXObject、WScript.Shell、exec 拼接"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - HTA/WSF/JScript 脚本载荷分析

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2，Windows Script Host 5.8，mshta.exe 随系统版本
> **最后更新**：2026-12-13
> **覆盖**：HTA 容器与 mshta 执行链、WSF 作业文件与多引擎脚本、JScript/VBScript 混淆与解码、WMI/COM 落地原语、持久化与 AMSI 规避、静态还原分析流程
> **参考**：MSDN HTA:APPLICATION 元素参考、Windows Script Host 用户指南、Microsoft AMSI 设计文档、LOLBAS 项目、MITRE ATT&CK Scripting 技术条目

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

反编译界面上看不到一条汇编，但字符串里全是 `eval`、`ActiveXObject`、`CreateObject` — 这类目标按「脚本载荷」路线走，不要直接扔进 IDA。
先回答三个问题：谁是宿主（`mshta` / `wscript` / `cscript` / `rundll32`）、载荷是容器还是裸脚本、第一层编码用的是什么原语。
HTA 与 WSF 都是纯文本加 HTML/XML 语法，格式化后人工可读，绝大多数"加壳"只是字符串拼接和 `eval` 套娃，不是真加密。
只要抓到 `WScript.Shell`、`Shell.Application`、`Win32_Process` 三个名字之一，就可以断定样本具备落地与执行能力，必须继续找第二段载荷。
命令行里的 `//E:`、`/e:`、`-enc`、`-w hidden` 决定引擎与窗口可见性，先抄全命令行再动手，别只抄 exe 名。

- 看到 `.hta` 开头是 `<!DOCTYPE html>` 或 `<html>` 且含 `<hta:application`，说明是 HTA 容器而非网页钓鱼页，下一步查 `applicationname` 与 `windowstate` 是否被用来藏窗口。
- 看到 `.wsf` 且根元素是 `<job>`，说明是多语言作业文件，下一步数 `<script>` 块的 `language` 与 `src`，把外链脚本一起收全。
- 看到 `mshta` 后面跟 `vbscript:` 或 `javascript:` 内联串，说明载荷完全在命令行里，下一步把整条命令行做百分号解码再解一层。
- 看到 `rundll32` 带 `.dll,导出名` 或 `.dll,#序号`，说明走的是无宿主 DLL 路线，下一步确认位数与导出签名是否匹配。
- 看到 `-EncodedCommand` 或超长 Base64，说明外层已经是 PowerShell 而不是 JScript，下一步按 UTF-16LE 解 Base64。
- 看到 `On Error Resume Next` 包住整段代码，说明样本故意静默失败，分析时要先去掉它，否则所有网络与写盘错误都看不见。

## 核心知识点

### 1. HTA 容器与 mshta 执行链

`mshta.exe` 是 Windows 自带的 HTML 应用宿主，位于 `%SystemRoot%\System32`，只要文件按 HTML 语法解析且落在本地受信区，就以当前用户身份执行 — 没有宏告警、没有"启用内容"横幅。
最小可用 HTA 只需要一个 `<script>` 块，容器本身不构成任何保护，判读时不要被 `<!DOCTYPE html>` 误导成静态页面。

```html
<html><head><hta:application applicationname="sys" windowstate="minimize"
  showintaskbar="no" sysmenu="no"/></head>
<script language="VBScript">
  CreateObject("WScript.Shell").Run "calc.exe", 0, False
  window.resizeTo 0,0
</script></html>
```

`<hta:application>` 的每个属性都是一条行为线索，逐个对照比整体扫一眼可靠：
- `applicationname`：窗口标题，伪装系统组件时常用 `Microsoft Windows`、`System Update`。
- `windowstate`：`minimize` 直接最小化，配合 `showintaskbar="no"` 让进程在任务栏里彻底消失。
- `sysmenu` / `caption`：关掉系统菜单与标题栏，用户无法拖动或关闭窗口，只能杀进程。
- `contextmenu` / `selection` / `scroll`：置 `no` 用来禁用右键与选中，防止用户翻出源码。
- `singleinstance`：保证只弹一个实例，分析时看到重复进程说明外层还有循环拉起。

`VBScript` 与 `JScript` 都能用，`language` 属性大小写不敏感，同一个 HTA 里可以混排两种引擎，混排时共享 `window` 与全局对象。
`window.resizeTo(w,h)` / `window.moveTo(x,y)` 是典型反沙箱与反观察动作：把窗口缩成 0×0 或挪到屏幕外，看到这两个调用基本可以确认是恶意样本而非演示页。
本地受信区里 `ActiveXObject("WScript.Shell")` 直接可用；被标记了 Mark-of-the-Web 时，现代 Windows 会按区域限制 ActiveX，于是样本常先 `window.close()` 再重新拉起 `mshta`。

### 2. WSF 作业文件与多引擎脚本

WSF 是 Windows Script Host 的 XML 作业文件，扩展名 `.wsf`，宿主固定是 `wscript.exe` 或 `cscript.exe`；一个文件里可以混排 VBScript、JScript、PerlScript，由 `language` 属性分派引擎。

```xml
<job id="main">
  <script language="VBScript" src="a.vbs"/>
  <script language="JScript"><![CDATA[
    var sh = new ActiveXObject("WScript.Shell");
    sh.Run("calc.exe", 0, false);
  ]]></script>
  <object id="ws" progid="WScript.Shell"/>
</job>
```

- `<job id="...">`：作业单元，一个文件可以有多个，`wscript //Job:名字` 选择执行哪一个 — 这是样本最常用的入口混淆点。
- `<script language="VBScript|JScript|Perl" src="...">`：`src` 引外部脚本，相对路径以 wsf 所在目录为基准；`language` 缺省时按 `src` 的扩展名猜。
- `<resource id="...">`：把文件或字符串嵌进作业，脚本侧用 `job.getResource("id")` 取，等价于内嵌第二段载荷。
- `<object id="x" progid="...">`：在作业初始化阶段注册 COM 对象，脚本里直接用 `x`，省掉 `CreateObject` 这串显眼特征。
- `<runtime>`：非标准元素，出现时按引擎调试/版本声明处理，不要当成执行点；真正的调试与错误开关写在 `<?job error="true" debug="true"?>` 处理指令里。

`wscript` 是 GUI 宿主，`MsgBox` 弹框、`WScript.Echo` 也弹框；`cscript` 是控制台宿主，`WScript.Echo` 直接写 stdout — 同一份样本在两个宿主下表现完全不同，分析一律优先 `cscript`。
两者都支持 `//E:` 强制引擎、`//B` 批处理无提示、`//T:秒` 超时、`//Job:` 选作业、`//NoLogo` 去横幅；`//E:jscript` 能让 `.txt` 也被当 JScript 执行，这是绕过扩展名白名单的常用手段。
`//T:秒` 是分析时的保命参数：样本里常有 `do ... loop` 的死循环反调试，不设超时会卡死整个宿主机。

### 3. JScript/VBScript 混淆与解码

脚本载荷里的"加密"绝大多数是字符串拼接与反射调用，真正需要密码学的极少；先假定它是可读的，再看它为什么看起来不可读。
识别顺序：先看有没有大段十六进制或 Base64 常量，再看有没有 `chr` / `fromCharCode` 循环，最后看有没有把函数名塞进数组再做下标取值。
- `String.fromCharCode(104,101,...)`：JScript 的字符还原，常配合 `split` / `join` 拆碎，`grep -o "fromCharCode([0-9,]*)"` 能一次抓全。
- `unescape("%u0065%u0076...")` 与 `decodeURIComponent`：百分号编码还原，注意 `%u` 是 JScript 私有方言，Python 的 `unquote` 不认，要自己处理 `%uXXXX`。
- `eval`：JScript 里在当前作用域求值，能看见外层局部变量，所以直接替换成 `WScript.Echo` 通常成立。
- `new Function("...")`：在全局作用域编译，拿不到闭包变量；样本用它说明刻意隔离了载荷，替换法会丢上下文。
- 数组索引法：`a["\x65\x76\x61\x6c"] (payload)` 把函数名藏进字符串，静态搜 `eval` 会漏；先搜 `\x` 转义与 `[` 后紧跟字符串的模式。
- `ActiveXObject("Scripting.Dictionary")`：用字典当字符串表，`d.Add(1,"cr")` 再 `d(1)+d(2)` 拼命令，还原时要按 key 顺序重建。
- `chr` / `Asc` / `Mid`：VBS 侧等价物，常在 `For i = 1 To Len(s)` 循环里逐字符还原，循环上界就是明文长度。
- Base64 + XOR：Base64 多走 `MSXML2.DOMDocument` 的 `bin.base64` 节点或 `ADODB.Stream`，XOR 密钥多为单字节且硬编码在循环里，直接枚举 256 个值试解。
- VBScript 的 `Execute` / `ExecuteGlobal`：前者在当前过程作用域，后者写进全局命名空间 — 与 JScript 的 `eval` / `new Function` 是同一组区分，替换失败时优先换 `ExecuteGlobal` 重试。
- 套娃的层数用计数器数：每还原一层就把中间结果落到文件，不要只打印到屏幕，否则外层输出会被内层的海量字符冲掉。
- `\uXXXX` 字符串转义：JScript 字面量里直接写 `"\u0065\u0076\u0061\u006c"`，比 `fromCharCode` 更难被眼扫到，按 UTF-16 码位还原即可。
- `setTimeout("code", 0)` / `setInterval("code", 0)`：首个参数是字符串时引擎会隐式 `eval`，只搜 `eval` 关键字会整段漏掉。
- 字符串强拆：`"ev"+"al"`、`"WSc"+"ript.Shell"` 把特征词劈开，先把相邻字面量合并再搜，正则要允许中间夹 `+` 与空白。
- 空白与注释填充：超长空格、`/*...*/` 夹在关键字中间专为破坏正则特征，去空白与去注释后再搜一遍。

### 4. WMI/COM 落地原语

脚本本身只是外壳，判断危害等级要看它调了哪些落地原语；同样是 `eval` 套娃，调 `MsgBox` 和调 `Win32_Process` 是两回事。
按「执行 → 下载 → 写盘 → 拉起」四类对照，每个原语只需记住参数含义，不必背完整签名。
- `WScript.Shell.Run(cmd, 0, false)`：第二个参数 `0` 隐藏窗口，第三个 `false` 表示不等待返回；`1` 是正常窗口，样本几乎都用 `0`。
- `WScript.Shell.Exec(cmd)`：返回进程对象，能读 `StdOut`，样本用它做"执行并取回显"，分析时注意它会同步阻塞。
- `Shell.Application.ShellExecute(file, args, dir, "open", 0)`：走 Shell 的关联程序启动，能绕开对 `CreateProcess` 的直接监控。
- WMI `Win32_Process.Create(cmd, null, null, pid)`：子进程父级是 `WmiPrvSE.exe` 而不是脚本宿主，进程树上看不出因果；配合 `Win32_ProcessStartup` 的 `ShowWindow=0` 隐藏窗口。
- `MSXML2.XMLHTTP` / `ServerXMLHTTP`：`open("GET", url, false)` 加 `send()` 同步下载，`responseBody` 取字节；`ServerXMLHTTP` 不读 WinINet 代理配置，常用来绕过代理日志。
- `ADODB.Stream`：`Type=1` 二进制、`Open`、`Write`、`SaveToFile path, 2` 覆盖写，是脚本侧最干净的写盘方式。
- `Scripting.FileSystemObject`：`CreateTextFile` / `OpenTextFile` 写文本载荷，或 `CopyFile` 把自身复制进启动目录。
- LOLBin 组合：`certutil -urlcache -split -f <src> <dst>` 与 `bitsadmin /transfer j /download <src> <dst>` 负责取文件，`rundll32 <dll>,<导出>` 负责执行，三段拼起来就是完整的无文件链。
- `rundll32` 细节：`.dll,导出名` 或 `.dll,#序号`，位数必须与宿主一致（32 位 `rundll32` 只能加载 32 位 DLL），导出签名需匹配 `void CALLBACK f(HWND, HINSTANCE, LPSTR, int)`。
- `WScript.Shell.Environment("Process")`：读 `COMPUTERNAME` / `USERNAME` / `PROCESSOR_ARCHITECTURE` 做环境判断，看到它基本可以确定后面有分支。
- `WScript.Shell.ExpandEnvironmentStrings("%APPDATA%\x")`：把 `%TEMP%`、`%APPDATA%` 展开成真实路径，静态分析要按同样规则展开才能对上落盘位置。
- `powershell -nop -w hidden -enc <base64>`：把主载荷交给 PowerShell，`-enc` 是 UTF-16LE 的 Base64，先解出来再判它到底拉了什么。
- `certutil -decode in.b64 out.exe`：下载与解码分两步做，`-urlcache` 取回、`-decode` 还原，两步都出现在同一条命令行里就是一条完整链。
- 顺序判读：先 `CreateObject` 还是先下载，决定样本是"自带载荷"还是"远程拉取"，前者可离线复现，后者必须抓到地址。

### 5. 持久化与 AMSI 规避

落地之后样本一定想办法活过重启，持久化点位固定就那么几个，按点位找比按代码找快得多。
先用 `Process Monitor` 过滤 `RegSetValue` 与 `SetValueKey`，再从命中的键反查脚本里的对应字符串，比通读全文快一个数量级。
- 注册表 Run 键：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，值名伪装成 `WindowsUpdate`、`SecurityHealth`，数据是 `mshta <本地 hta 路径>` 或 `wscript //B <wsf 路径>`。
- 计划任务：`schtasks /create /sc onlogon /tn "SysHelper" /tr "mshta ..." /f`，`onlogon` 与 `onidle` 比 `minute` 更难被规则命中。
- 启动目录：`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\` 下放 `.lnk` 或同名 `.vbs`，`.vbs` 由 `wscript` 关联执行，不需要额外参数。
- `mshta` 内联协议：`mshta vbscript:Close(Execute("CreateObject(""WScript.Shell"").Run ""calc"",0,False"))`，载荷全在命令行，磁盘上没有第二段文件。
- `mshta javascript:` 同理，`javascript:` 后可以直接 `new ActiveXObject(...)`，注意命令行里的双引号需要成对转义，抄命令行时容易漏。
- AMSI 触发点：`mshta` 会把每个 `<script>` 块的内容提交给 AMSI 扫描，`wscript` / `cscript` 同样；这意味着纯静态改字符串可能已足够，样本往往不需要真加密。
- 参数滥用：`//E:jscript` 与 `/e:javascript` 在不同宿主上都被解析为引擎选择，大小写与斜杠数量（`//` 与 `/`）的变体常用来躲命令行特征。
- 无文件落地：`rundll32 javascript:"\..\mshtml,RunHTMLApplication "` 借 `mshtml` 的 `RunHTMLApplication` 导出直接跑内联 HTML，效果等同 `mshta` 但命令行特征完全不同。
- `sc create` / `sc config`：把 `binPath` 指向 `cmd /c mshta ...`，服务自启动权限更高，也更难被普通结束进程干掉。
- `RunOnce` 与 `HKCU\Environment\UserInitMprLogonScript`：前者执行一次即自删，后者在登录脚本阶段执行，只查常规 Run 键会漏。
- WMI 永久事件订阅：`__EventFilter` 加 `__FilterToConsumerBinding` 让载荷在指定事件触发时执行，注册表里查不到常规自启动项。
- 自愈：样本常把"重启自身"写进 `Run` 分支，杀掉进程后由计划任务重新拉起，分析时先断自启动再杀进程。
- 判读优先级：注册表键优先于计划任务，计划任务优先于启动目录，因为前两者不需要文件系统写入，留下的时间戳更少。

### 6. 分析流程

原则：默认样本会跑、会联网、会写盘，所以先静态后动态；动态一定在断网快照里做，做完立即回滚。
静态阶段的目标不是"读懂全部逻辑"，而是拿到足够多的字符串与命令行，让动态阶段有的放矢。
1. 定性：`file` 看是不是 ASCII/XML，`strings -n 6` 抽可读串，`strings -el` 抽 UTF-16LE，VBS 的常量常是宽字符。
2. 格式化：HTA 当 HTML 处理（`tidy` 或编辑器格式化），WSF 当 XML 处理（`xmllint --format`），压成一行的样本展开后才看得见结构。
3. 解一层：把 `eval(` 换成 `WScript.Echo(`，VBS 侧把 `Execute(` 换成 `WScript.Echo(`，用 `cscript //nologo //E:jscript` 跑并把输出重定向到文件。
4. 追对象：把每个 `CreateObject` / `ActiveXObject` 的参数列成表，对照第 4 节的原语分类，标出"执行 / 下载 / 写盘"三类。
5. 追命令行：从 `Run` / `Exec` / `ShellExecute` / `Win32_Process.Create` 的首个参数里抽出完整命令行，做完变量替换再解一层编码。
6. 整理 IOC：下载地址、落盘路径、注册表键、计划任务名、互斥体名各记一行，重跑一次比对是否稳定，不稳定说明有环境分支。
7. 沙箱：断网、打快照、`Process Monitor` 只留 `Process` / `File` / `Registry` 三类事件，跑 30 秒后回滚。
8. 交叉验证：把静态抽出的命令行、落盘路径、注册表键与动态事件逐条比对，对不上的项就是还没解开的层。
9. 归档：还原脚本、每层明文、IOC 表、动态 CSV 分目录存放，后续写分析报告时不必重跑。
- 时间预算：定性 5 分钟、解一层 10 分钟、追原语 15 分钟；超过 30 分钟还卡在同一层，说明方向错了，换工具而不是硬啃。
- 判读口径：能用一个 `grep` 证明的结论不要靠猜，脚本载荷的可读性远高于二进制，猜错的成本却一样高。
- 断网判定：先确认本地回环仍可用再跑样本，避免把"网络本来就不通"误判成"样本不联网"。

## 攻击链与解题流程

### Step 1：定性容器与宿主

先确认手里的东西到底是 HTA、WSF 还是被改名成 `.txt` 的裸脚本，这一步错了后面全白做。

**目的**：判断样本由哪个宿主执行、是容器还是裸脚本，决定后面用哪条解码链。
**命令**：`file sample.bin; strings -n 6 sample.bin | head -40; grep -ciE "hta:application|<job[ >]" sample.bin`
**失败分支**：`file` 报 `data` 或全是不可读字节，说明外层有压缩、异或或根本不是脚本，转 PE/Office 路线，不要继续在文本上耗时间。

### Step 2：格式化与第一层解码

压成一行的样本必须先展开，否则连 `<script>` 边界都看不清。

**目的**：把容器结构还原成可逐行阅读的形态，并解掉第一层百分号编码或 `fromCharCode`。
**命令**：`xmllint --format sample.wsf > fmt.xml`；HTA 用 `tidy -xml -q sample.hta`；编码层用 `grep -o "fromCharCode([0-9,]*)"` 抓参数后脚本还原。
**失败分支**：格式化后标签闭合错乱，说明样本故意漏写闭合标签或用了非标准命名空间，改按纯文本缩进手工分段，不要相信格式化工具的输出。

### Step 3：还原 eval 套娃

把 `eval` 换成打印，是整条链上收益最高的一步。

**目的**：拿到第一层明文，并判断还剩几层 `eval` / `Execute`。
**命令**：`sed 's/eval(/WScript.Echo(/g' in.js > out.js; cscript //nologo //E:jscript //T:10 out.js > layer1.txt`
**失败分支**：报"缺少对象"或"未结束的字符串常量"，说明载荷依赖外层局部变量或被 `split` 打断，改用 `new Function` 包裹或先补全被拆散的字符串常量再打印。

### Step 4：追落地原语与网络请求

到这一层要回答"它到底做了什么"，而不是"它长什么样"。

**目的**：列出执行、下载、写盘、持久化四类动作，并把 URL 与落盘路径配对。
**命令**：`grep -oiE "(Run|Exec|ShellExecute|Create)\([^)]{0,200}" layer1.txt`；`grep -oiE "[A-Za-z0-9._-]+\.[a-z]{2,6}/[^\"' ]*" layer1.txt`
**失败分支**：命令行全是变量拼接、搜不到字面量，说明有字典表或数组索引混淆，回到第 3 节按 key 顺序重建字符串表后再 grep。

### Step 5：整理 IOC 并在快照里复现

静态结论必须被动态行为佐证，否则很容易漏掉第二段载荷。

**目的**：产出可复核的 IOC 清单，并确认样本在断网快照中的真实行为与静态分析一致。
**命令**：断网快照 + `Process Monitor` 过滤 `mshta.exe` 与 `wscript.exe`，只留 `Process` / `File` / `Registry` 事件，跑 30 秒后导出 CSV。
**失败分支**：动态阶段没有任何网络或写盘行为，说明样本有环境判断（语言、域名、互斥体），回头找 `GetObject("winmgmts:")` 之类的探测调用并把条件改写成真值再跑。

## 常见变体与绕过

- **双层 HTA**：外层 HTA 只写文件并 `Run` 内层，判据是 `Run` 的参数里出现 `.hta` 或 `mshta` 自身。
- **WSF 多 job 入口混淆**：一个文件里塞三个 `<job>`，正常入口什么都不干，判据是 `//Job:` 出现次数与 `<job id=` 数量对不上。
- **扩展名伪装**：`.txt` / `.log` / `.dat` 加 `//E:jscript` 强制引擎，判据是命令行有 `//E:` 但文件名不是脚本后缀。
- **内联协议无文件**：`mshta javascript:` 或 `rundll32 javascript:` 把载荷全塞命令行，判据是进程命令行长度超过 500 字符且含 `ActiveXObject`。
- **字典表拼接**：所有命令片段进 `Scripting.Dictionary`，运行时按 key 拼，判据是 `grep "CreateObject(.\{0,20\}Scripting.Dictionary"` 命中且正文无完整命令。
- **AMSI 补丁前置**：先 `VirtualProtect` + 覆写 `AmsiScanBuffer` 再解载荷，判据是脚本里出现 `kernel32` 与 `0x80070057`。
- **证书/LOLBin 中转**：脚本只负责写一个 `.bat` 或 `.ps1`，真正下载交给 `certutil`，判据是 `Run` 的参数里出现 `certutil` 或 `bitsadmin`。
- **伪装成安装包**：`applicationname` 写成 `Adobe Setup`、`Java Update`，判据是标题与样本实际行为不符。

## 工具与脚本模板

    - `file` / `strings -n 6` / `strings -el`：定性容器与抽可读字符，`-el` 专抽 UTF-16LE 的 VBS 常量。
    - `xmllint --format` / `tidy -xml`：格式化 WSF 与 HTA，让 `<job>` / `<script>` 嵌套关系可见。
    - `sed 's/eval(/WScript.Echo(/g'`：批量替换求值点为打印点，替换前先备份原文件。
    - `cscript //nologo //E:jscript //T:10 out.js`：控制台宿主强制引擎执行，`//T` 防死循环。
    - `wscript //B //Job:main sample.wsf`：批处理模式指定作业，`//B` 抑制所有弹框。
    - `grep -oiE "(Run|Exec|ShellExecute)\([^)]{0,200}"`：抓落地原语的首个参数，即完整命令行。
    - `grep -oE "\\\\x[0-9a-fA-F]{2}" | sort -u`：收集十六进制转义集合，快速判断是否做了函数名混淆。
    - `Process Monitor`：过滤目标宿主进程，只看 `Process` / `File` / `Registry` 三类事件。
    - `API Monitor`：挂在 `IDispatch::Invoke` 上看 COM 调用的方法名与参数，比读脚本快。
    - `CyberChef`：Base64、XOR、ROT 混用时搭可视化流水线，每步可回退。
    - `oletools`：外层是 Office 文档时先抽宏里落地的命令行，再回到本条链。

```powershell
# 逐层还原：把 eval 换成打印，跑一层、存一层、再看还剩几层
$src = Get-Content .\in.js -Raw
$n = 0
while ($src -match '\beval\s*\(') {
    $n++
    $src -replace '\beval\s*\(', 'WScript.Echo(' | Set-Content ".\layer$n.js" -Encoding ASCII
    & cscript //nologo //E:jscript //T:10 ".\layer$n.js" > ".\layer$n.txt"
    $src = Get-Content ".\layer$n.txt" -Raw
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 双击 `mshta` 后窗口一闪就没了 | `windowstate` 为 `minimize` 且 `showintaskbar="no"`，脚本已执行完 | 复制样本再跑，用 `Process Monitor` 抓子进程与写盘 |
| 把 `eval` 换成 `WScript.Echo` 后报"缺少对象" | 原 `eval` 在当前作用域，替换后作用域链断裂 | VBS 换 `ExecuteGlobal`，JScript 用 `Function` 包裹后再打印 |
| `cscript` 输出为空但 `wscript` 会弹框 | 样本用 `MsgBox` / `alert` 输出，控制台没有 stdout | 批量把 `MsgBox` 换成 `WScript.Echo`，或统一走 `//E:jscript` |
| WSF 里 `<script src="x.vbs">` 报找不到文件 | `src` 相对路径以 wsf 所在目录为基准，不是当前工作目录 | 按 wsf 绝对路径重拼 `src` 后再解 |
| `certutil` 下载得到 0 字节 | 目标只允许 TLS 且代理拦截，或安全软件拦了 `-urlcache` | 换 `bitsadmin /transfer`，或在断网快照里改指本地回环服务 |
| 动态阶段看不到任何网络行为 | `On Error Resume Next` 吞掉了异常，或样本有环境探测 | 去掉错误抑制，并把探测条件改写成真值后重跑 |

- 验证：还原后的脚本必须在断网快照里跑，确认只产生预期的子进程与文件，没有额外的计划任务或服务。
- 验证：静态抓到的命令行与 `Process Monitor` 里的 `Process Create` 参数逐字比对，允许变量替换差异但不允许缺项。
- 验证：注册表 `RegSetValue` 事件里的键路径要与静态分析得到的 Run 键完全一致，差一个层级就是漏了变体。
- 验证：把所有下载地址与落盘路径做成对照表，确认每个地址都有对应落盘，每个落盘都有来源。
- 验证：重跑两次，若 IOC 集合不稳定，说明样本有随机分支或时间判断，需要改条件再测。

## 进阶方向

- AMSI 在 `mshta` 里的扫描时机：脚本块是在 `IAmsiStream` 的哪一步被取走，返回值如何影响后续执行。
- Mark-of-the-Web 与区域判定：同一份 HTA 在本地与下载后行为不同，`Zone.Identifier` 具体改了哪个安全策略。
- JScript 引擎的 `GetObject("clsid:...")` 直接取 COM 对象，如何绕过 `ActiveXObject` 字符串特征。
- WSF 多作业与 `//Job:` 选择对分析的影响，样本怎样用空作业占位来干扰入口判断。
- `rundll32` 对 `javascript:` / `vbscript:` 协议串的解析细节，包括引号转义与导出名省略规则。
- 现代 EDR 对 `mshta` 子进程树的检出规则，以及样本转向 `csc` 编译中间载荷的变体。
- 用 AST 或符号执行自动还原多层 `eval` 套娃，难点在于字符串表的顺序重建。

## 参考来源

- MSDN HTML Applications 参考（`HTA:APPLICATION` 元素与属性表）
- Windows Script Host 用户指南（WSF 架构、`//` 命令行开关）
- Microsoft Antimalware Scan Interface 设计文档
- LOLBAS 项目（Living Off The Land Binaries, Scripts and Libraries）
- MITRE ATT&CK 的 Scripting 与 Signed Binary Proxy Execution 技术条目
- SANS 关于 HTA 与 WSF 首段载荷的分析文章
