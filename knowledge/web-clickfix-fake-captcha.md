---
title: CTF Web - ClickFix 假 CAPTCHA
categories: ["web"]
topics: ["ClickFix", "假 CAPTCHA", "剪贴板注入", "mshta", "无文件投递", "终端取证"]
signals: ["页面只呈现一个「验证你是人类」按钮且没有表单字段", "点击后页面提示按 Win+R 并粘贴", "浏览器网络面板没有可执行文件下载", "剪贴板内容在点击后被改写为命令文本", "Event ID 4688 出现 explorer.exe 启动 mshta.exe 或 powershell.exe", "注册表 RunMRU 项出现命令首词", "PowerShell 4104 出现 FromBase64String 或 IEX", "邮件网关日志显示链接域名信誉良好但页面为纯 HTML"]
load_when: "分析假 CAPTCHA、假验证页、剪贴板诱导执行类投递链，或需要在终端侧定位 RunMRU、4104、4688 残留时加载"
---

# CTF Web - ClickFix 假 CAPTCHA

> **适用版本**：Windows 10/11（21H2–25H2）与 Chrome/Edge 120+；ClickFix 话术自 2024 年起规模化，2025–2026 出现 macOS Terminal 与 Linux shell 变体。
> **最后更新**：2026-12-14
> **覆盖**：假 CAPTCHA/假验证页的页面结构、剪贴板写入原语、Win+R 粘贴执行链、mshta/PowerShell 载荷面、邮件与 URL 信誉绕过、终端侧残留取证与检测规则。
> **参考**：Microsoft Threat Intelligence 2025-08 与 2026-12 的 ClickFix 分析、MITRE ATT&CK T1204.004/T1218.005、Microsoft Learn 脚本块日志与 ASR 规则文档。
> **边界**：与 `knowledge/misc-windows-signed-binary-proxy.md` 的分工：该文讲签名程序代理执行，本文讲「社会工程让用户自己执行」的 ClickFix 投递链与终端侧残留。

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

ClickFix 的本质不是漏洞，而是「页面写剪贴板 + 话术驱动用户执行」。Triage 时先分清楚三件事：页面有没有能力写剪贴板、用户有没有真的粘贴执行、终端上留下了哪一层证据。

1. **页面形态**：只有一个「I'm not a robot」按钮、没有输入框、没有表单 action → 指向假 CAPTCHA，真实验证码组件通常有 iframe 与第三方脚本。
2. **交互话术**：点击后出现「按 Win+R，粘贴，回车」或「打开终端，粘贴命令」→ 指向 ClickFix 标准话术，而不是普通钓鱼的密码表单。
3. **网络行为**：页面加载后没有 exe/msi/zip 下载请求，DevTools 里只有 HTML/JS/图片 → 指向无文件首段投递，载荷可能在命令执行后才拉取。
4. **剪贴板状态**：点击按钮后剪贴板由空变为一段以 `powershell`、`mshta`、`curl` 开头的文本 → 指向 `navigator.clipboard.writeText()` 或 `document.execCommand('copy')`。
5. **进程树**：4688/Sysmon EventID 1 中 `mshta.exe`、`powershell.exe`、`conhost.exe` 的父进程是 `explorer.exe` → 指向用户通过 Win+R 手动启动，而非 Office/浏览器子进程。
6. **注册表**：`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` 出现命令首词与 `MRUList` 顺序变化 → 指向 Win+R 执行过该命令。
7. **PowerShell 日志**：4104 出现 `FromBase64String`、`IEX`、`DownloadString`、`-EncodedCommand` 解码后的脚本 → 指向命令内嵌载荷，需结合 4688 的命令行核对。
8. **浏览器历史**：有落地页访问记录但下载历史为空 → 指向无文件链；若为无痕窗口则连访问记录也没有，需要靠终端侧证据补位。
9. **邮件侧**：正文只有一句话加链接、附件为空、链接域名是 Google Sites/Notion/ compromised 小站 → 指向信誉白名单滥用，网关往往只做 URL 信誉查询。
10. **DNS/代理**：首次访问只有落地页域名，执行后才出现第二个陌生域名或 DoH 查询 → 指向分阶段拉取，首段故意不接触载荷域。
11. **终端防护事件**：Defender 1116/1117 或 ASR 事件里出现「Blocked obfuscated script」→ 说明命令已进入 PowerShell 解析阶段，只是被拦截，不能当作未执行。
12. **用户口述**：用户说「网页让我复制一段代码验证」→ 直接按 ClickFix 处理，先隔离主机再谈钓鱼归因。
13. **页面源码特征**：HTML 中出现 `navigator.clipboard`、隐藏 textarea、`onclick` 直接拼命令字符串 → 指向手工投放的 ClickFix 模板。
14. **时间线矛盾**：用户声称「只是点了验证」，但 4688 在同一分钟内出现 `mshta.exe` → 指向点击与粘贴执行连续发生，话术成功率极高。

## 核心知识点

### 投递链解剖：从假验证框到 Win+R

典型链路是「诱饵页 → 假验证组件 → JS 写剪贴板 → 话术 → Win+R → mshta/PowerShell → 二阶段下载」。首段页面通常只有几十 KB 的 HTML，命令文本以字符串常量或拼接形式藏在 JS 里，页面不发起任何可疑下载，因此邮件网关、URL 信誉、沙箱的「下载判定」都看不到载荷。

关键点是执行动作由用户完成：浏览器只负责写剪贴板，`explorer.exe` 负责启动，命令解释器负责拉取。攻击者把「执行」这一步外包给了受害者，绕过了浏览器沙箱与下载扫描。

从检测视角看，这条链被切成三个可独立观测的段落：浏览器段（页面源码、剪贴板内容）、桌面段（RunMRU、进程树）、网络段（二阶段域名）。任何一段单独存在都不足以定性，但三段在同一时间窗内闭合，基本可以还原为 ClickFix。

### 剪贴板原语与浏览器权限模型

- `navigator.clipboard.writeText(text)` 需要 secure context（HTTPS 或 localhost）、文档处于焦点、且通常需要一次 transient user activation；Chromium 在用户手势后对 `clipboard-write` 默认放行，不弹权限框。
- 老页面常用隐藏 `<textarea>` + `document.execCommand('copy')` 兜底，兼容性好但已标记 deprecated，仍可在多数 Chromium 内核使用。
- `ClipboardItem` 可写入 `text/html`，粘进 Win+R 时通常只取纯文本，因此攻击者更偏好 `text/plain`。
- 读取剪贴板受 `clipboard-read` 权限限制，但写入几乎无感，这是 ClickFix 的核心不对称。
- 企业侧可用 Chrome/Edge 策略 `ClipboardAllowedForUrls`、`ClipboardBlockedForUrls` 限制写入来源；默认策略下普通站点可写。
- 剪贴板本身不落盘，属于易失证据；能证明「页面写了什么」的往往是页面 JS 源码、浏览器 DevTools 录制或 EDR 的浏览器扩展遥测。

### 执行面：mshta、PowerShell 与 LOLBAS 组合

- `mshta.exe` 是微软签名的 HTA 宿主，可执行本地或远程 HTA/VBScript/JScript；远程 URL 会受 Internet 区域与 SmartScreen 影响，但在「用户主动粘贴」场景下常被放行。
- `powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <base64>` 是常见组合；`-enc` 只做 UTF-16LE Base64 编码，不是加密，4104 开启后可还原。
- `conhost.exe` 与 `WindowsTerminal.exe` 是新版 Windows 的控制台宿主，短命进程本身不是恶意，但父进程与命令行是判据。
- LOLBAS 备选包括 `rundll32.exe`、`regsvr32.exe`、`bitsadmin.exe`、`certutil.exe`；ClickFix 话术通常直接给 `mshta` 或 `powershell`，因为用户不需要理解参数。
- Defender ASR 的「Block execution of potentially obfuscated scripts」与「Block untrusted and unsigned processes that run from USB」会影响部分链路，但默认未全开。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 假 CAPTCHA + `clipboard.writeText` | 2024 年起规模化 | HTTPS 页面、用户点击手势 | 可用，仍是主流首段 |
| Win+R 粘贴 `mshta` 远程 HTA | 2024–2025 | mshta 未被 AppLocker/WDAC 禁用 | 条件可用，受 SmartScreen 与 ASR 影响 |
| PowerShell `-EncodedCommand` | 长期存在 | 脚本块日志未强制、AMSI 未拦 | 条件可用，4104 可还原 |
| macOS Terminal 粘贴 `curl \| bash` | 2025 起 | 用户手动粘贴、终端无审计 | 可用，企业环境少见 |
| Linux `bash` 粘贴链 | 2025–2026 | 用户有 shell、无命令审计 | 条件可用，云主机场景上升 |
| 远程 HTA 双击直接执行 | 2017 年前常见 | 无 MotW、无 SmartScreen | 已失效，Windows 附件管理器与 SmartScreen 拦截 |
| 内联 `mshta vbscript:Execute(...)` | 2019 年前常见 | 无行为检测 | 已失效，Defender 行为签名覆盖 |

### 残留证据与检测点：终端遥测的五条线

1. **进程线**：4688/Sysmon 1 的 `Image`、`ParentImage`、`CommandLine`；重点看 `explorer.exe → mshta.exe` 与 `explorer.exe → powershell.exe`。
2. **脚本线**：PowerShell 4104 的 `ScriptBlockText`，以及 4103 的模块日志；`-EncodedCommand` 需解码后匹配。
3. **注册表线**：`RunMRU` 的 `a`/`b`/`MRUList` 值、`UserAssist` 的 GUID 计数、`MuiCache` 的 `mshta.exe` 路径。
4. **文件线**：`C:\Windows\Prefetch\MSHTA.EXE-*.pf`、`POWERSHELL.EXE-*.pf`、`%TEMP%` 下的随机名脚本、`Downloads` 中无文件的矛盾。
5. **网络线**：Sysmon 3/22 的首次外联域名、DNS 客户端日志、代理日志中的 `User-Agent`（mshta 的 UA 常为 `Microsoft NTLM` 或空）。

### 为什么邮件网关与 URL 信誉会放行

网关通常做三件事：附件沙箱、URL 信誉、正文关键字。ClickFix 三样都不触发：无附件、链接域名可能是新注册但信誉尚未拉黑的小站或被入侵的合法站、正文只有「请完成验证」。若页面还做了 UA/geo cloaking，沙箱拿到的是一张无害空白页，真实用户拿到的才是假 CAPTCHA。二维码变体更进一步，URL 根本不在文本里。

## 攻击链与解题流程

### Step 1 页面采集与话术判定

**目的**：把落地页完整抓下来，确认是否存在剪贴板写入与 Win+R 话术，而不是只凭截图猜测。

```powershell
# 只读抓取页面，保存 DOM 与响应头（替换为自有靶场地址）
$u = "https://lure.example.test/verify"
Invoke-WebRequest -Uri $u -UserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" -OutFile .\lure.html
Select-String -Path .\lure.html -Pattern "clipboard|execCommand|Win\+R|mshta|powershell|terminal" -AllMatches
```

**失败分支**：返回 403、空白页或跳转到无关站点，说明页面做了 geo/UA cloaking。改用目标地区出口 IP 与真实浏览器 UA 重试，并在 DevTools 的 Network 面板对照 `document.referrer` 与 cookie；不要直接用 curl 的默认 UA 下结论。

### Step 2 复现剪贴板写入

**目的**：确认点击动作确实把命令写进剪贴板，并记录写入的完整文本，为后续终端侧比对提供基准。

```javascript
// 在自有靶场页面的 Console 执行，仅验证剪贴板原语，不涉及恶意载荷
const btn = document.querySelector('button');
btn.addEventListener('click', async () => {
  await navigator.clipboard.writeText('calc.exe');
  console.log('clipboard written');
});
```

**失败分支**：`navigator.clipboard` 为 `undefined`，通常是页面跑在 HTTP 或非焦点 iframe；改用 `document.execCommand('copy')` 的 textarea 兜底，或在 Playwright 中授予 `clipboard-write` 权限后重试。

```python
# 用 Playwright 在隔离浏览器中读取点击后的剪贴板文本（只读验证）
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(
        user_data_dir="./profile", permissions=["clipboard-read", "clipboard-write"]
    )
    page = ctx.new_page()
    page.goto("https://lure.example.test/verify")
    page.click("button")
    print(page.evaluate("navigator.clipboard.readText()"))
    ctx.close()
```

### Step 3 在隔离虚拟机复现 Win+R 执行链

**目的**：验证「粘贴到 Win+R」这一动作在目标版本上的进程树与日志形态，建立检测基线。

```powershell
# 仅启动无害程序，观察 explorer.exe 子进程与 RunMRU 变化
Start-Process mshta.exe -ArgumentList "about:blank"
Start-Sleep -Seconds 2
Get-CimInstance Win32_Process -Filter "Name='mshta.exe'" | Select-Object ProcessId,ParentProcessId,CommandLine
```

**失败分支**：mshta 被 AppLocker/WDAC 拦截或直接退出，说明目标环境启用了应用控制；改用 `powershell.exe -NoProfile -Command "Start-Process calc.exe"` 验证父进程链，并记录拦截事件 ID。

### Step 4 采集脚本与进程遥测

**目的**：确认 4104/4688 是否开启、字段是否足以还原命令行，判断取证可行性。

```powershell
# 读取最近的脚本块日志与进程创建事件（只读）
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 20 |
  Where-Object Id -eq 4104 |
  Select-Object TimeCreated, @{n='Script';e={$_.Properties[2].Value.Substring(0,[Math]::Min(160,$_.Properties[2].Value.Length))}}
```

**失败分支**：日志为空不等于没执行，可能只是 Script Block Logging 未启用；转查 Sysmon 1、Security 4688（需审核策略）、EDR 进程树，三者交叉。

### Step 5 残留证据与清理验证

**目的**：把 RunMRU、Prefetch、UserAssist 与网络记录串成时间线，确认用户是否真的粘贴执行过。

```powershell
# 只读检查 Win+R 历史与 Prefetch 文件
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
Get-ChildItem C:\Windows\Prefetch -Filter "MSHTA.EXE-*.pf" -ErrorAction SilentlyContinue |
  Select-Object Name, CreationTime, LastWriteTime
Get-ChildItem C:\Windows\Prefetch -Filter "POWERSHELL.EXE-*.pf" -ErrorAction SilentlyContinue |
  Select-Object Name, CreationTime, LastWriteTime
```

**失败分支**：RunMRU 被清空或 Prefetch 被禁用，改用 UserAssist（需解析 ROT13 值名）、SRUM 网络用量、Amcache 与 EDR 的进程历史；单点缺失不能证明未执行。

## 常见变体与绕过

1. **假 Cloudflare 验证页**：整页仿 Cloudflare Turnstile，点击后显示「Verifying…」再切到 Win+R 话术；差异是页面带 Cloudflare 品牌资源但域名不是 `challenges.cloudflare.com`。
2. **假 reCAPTCHA 九宫格**：先让用户点图片，再以「验证失败，请手动完成」为由给出复制命令；利用用户已投入的沉没成本。
3. **假 PDF 预览**：「Document preview requires verification」遮罩层覆盖半透明 PDF 缩略图，按钮写剪贴板；落地页常托管在合法文档服务。
4. **假会议邀请**：仿 Teams/Zoom 的「Join meeting」页，点击后提示安装插件，实际复制 PowerShell；邮件正文带日历附件增强可信度。
5. **假驱动/浏览器更新**：仿显卡驱动、Chrome 更新页，话术是「复制此命令到运行框完成安装」；与假更新站的区别是它不提供下载包。
6. **macOS Terminal 变体**：把「Win+R」换成「打开终端，粘贴并回车」，命令以 `curl` 拉脚本；终端无 4104 等价物，主要靠 shell history 与 EDR。
7. **Linux shell 变体**：面向云主机运维，话术伪装成「修复 SSH 配置」；`~/.bash_history` 可能被清理，需看 auditd `execve`。
8. **二维码 + ClickFix**：邮件只放二维码，扫码后手机端显示假验证页；手机无法按 Win+R，于是引导「在电脑上打开此链接」完成跨设备跳转。
9. **剪贴板劫持变体**：不要求执行，只把用户复制的钱包地址替换成攻击者地址；检测点是剪贴板内容与页面脚本的 `writeText` 调用。
10. **假错误页「复制错误详情」**：利用「报告问题」按钮，把调试命令包装成错误信息；用户以为在帮网站排障。
11. **评论区/论坛注入**：在合法论坛发「复制这段代码修复报错」的回复，链接指向假验证页或直接给命令；绕过邮件网关，靠社区信任。

## 工具与脚本模板

| 工具 | 用途 | 读写属性 | 关键参数 |
| --- | --- | --- | --- |
| Chrome DevTools | 观察剪贴板写入、网络请求与 DOM | 只读 | Console、Network、Application |
| Playwright | 自动化复现点击与剪贴板权限 | 可写（测试环境） | `permissions: ['clipboard-write']` |
| mitmproxy | 拦截落地页资源与重定向 | 只读（抓包） | `mitmproxy -p 8080` |
| urlscan.io | 页面快照、DOM 与第三方资源 | 只读 | 提交 URL 后看 DOM/Requests |
| VirusTotal | URL/域名/样本信誉 | 只读 | URL、Relations |
| Sysmon | 进程、网络、注册表、文件事件 | 只读 | 配置 EventID 1/3/11/13 |
| Get-WinEvent | 查询 4688/4104/1116 | 只读 | `-FilterHashtable` |
| wevtutil | 导出 evtx 供离线分析 | 只读 | `epl`、`qe` |
| Registry Explorer | 解析 RunMRU/UserAssist | 只读 | 加载 NTUSER.DAT |
| Volatility3 | 内存中的进程与剪贴板残留 | 只读 | `windows.pslist`、`windows.cmdline` |
| KAPE + EvtxECmd | 批量采集与 evtx 解析 | 只读（采集） | Target 配置 |
| CyberChef | Base64/UTF-16LE 解码 | 只读 | `From Base64` + `Decode text` |

下面脚本只读取本地导出的取证文件，不联网、不执行任何命令，用于给 ClickFix 事件做初筛打分：

```python
#!/usr/bin/env python3
# clickfix_triage.py —— 只读分析本地导出的 ClickFix 相关取证文件
import json
import re
import sys
from pathlib import Path

SUSPECT = re.compile(
    r"(mshta|powershell|pwsh|curl|wget|FromBase64String|IEX|DownloadString|"
    r"EncodedCommand|Win\+R|clipboard|execCommand)", re.I
)

def scan_text(name: str, text: str) -> list[str]:
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        if SUSPECT.search(line):
            hits.append(f"{name}:{i}: {line.strip()[:200]}")
    return hits

def scan_runmru(path: Path) -> list[str]:
    # 解析 reg query 或 .reg 导出中的 RunMRU 值，只列值名与首 80 字符
    hits = []
    if not path.exists():
        return [f"{path.name}: 未找到"]
    for line in path.read_text(errors="ignore").splitlines():
        if re.search(r"RunMRU|MRUList", line, re.I):
            hits.append(f"{path.name}: {line.strip()[:120]}")
    return hits

def scan_events(path: Path) -> list[str]:
    # 支持 [{"EventID": 1, "CommandLine": "..."}] 形式的 JSON 导出
    if not path.exists():
        return [f"{path.name}: 未找到"]
    try:
        events = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return [f"{path.name}: JSON 解析失败"]
    hits = []
    for ev in events if isinstance(events, list) else []:
        blob = json.dumps(ev, ensure_ascii=False)
        if SUSPECT.search(blob):
            hits.append(f"{path.name}: EventID={ev.get('EventID')} {blob[:180]}")
    return hits

def main(root: str) -> int:
    base = Path(root)
    results: list[str] = []
    results += scan_runmru(base / "runmru.txt")
    results += scan_events(base / "events.json")
    for name in ("page.html", "clipboard.txt", "powershell.log"):
        p = base / name
        if p.exists():
            results += scan_text(name, p.read_text(errors="ignore"))
    print(f"[+] 命中 {len(results)} 条可疑线索")
    for line in results:
        print("  " + line)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
```

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 以为写剪贴板需要浏览器扩展 | 标准 Clipboard API 在 HTTPS + 用户手势下即可写入 | 打开任意 HTTPS 页面，Console 执行 `navigator.clipboard.writeText('x')` 后粘贴 |
| 只查下载文件判断是否投递 | 首段链路无文件，载荷在执行后才拉取 | 看 DevTools Network 是否有 exe/msi；对照 Prefetch 与 %TEMP% |
| 把 4104 为空当成未执行 | Script Block Logging 默认可能未开启 | `Get-WinEvent` 查日志是否启用；用 4688/Sysmon 1 补证 |
| 把 RunMRU 当完整命令行 | RunMRU 只保存首词与有限长度文本，可能被转义 | 与 4688 `CommandLine`、Prefetch 时间戳交叉比对 |
| 忽略 `explorer.exe` 父进程 | Win+R 启动是 ClickFix 的关键行为特征 | Sysmon 1 过滤 `ParentImage` 以 `explorer.exe` 结尾 |
| 认为 HTTPS 页面就可信 | 攻击者可用 DV 证书与合法托管 | 看证书签发者、域名年龄、页面资源域名 |
| 认为无痕模式不留痕 | 浏览器侧无记录，但终端执行痕迹仍在 | 查 Prefetch、UserAssist、EDR 进程树 |
| 清理 RunMRU 后以为无证据 | Prefetch/SRUM/Amcache/EDR 仍可能保留 | 多源比对时间线，不要依赖单一注册表项 |
| 以为 mshta 一定弹窗 | `about:blank` 或静默 HTA 可无可见窗口 | 看进程存活时间与命令行，而非只看屏幕 |

## 进阶方向

- 把 RunMRU、4688、4104、Sysmon 1 写成 Sigma 关联规则，按「explorer → 脚本宿主 → 外联」三段匹配，降低单事件误报。
- 研究 Chrome/Edge 企业策略与扩展 API 对剪贴板写入的可观测性，建立浏览器侧遥测。
- 对比 Windows 10/11 各版本 mshta 与 Windows Terminal 的行为差异，维护版本矩阵。
- 建立 macOS/Linux 终端变体的取证清单：shell history、auditd、EDR 的 `execve` 与父进程。
- 跟踪 LLM 生成的话术变体，评估静态关键字检测的失效率。
- 在钓鱼演练中统计「点击率 → 复制率 → 粘贴率 → 执行率」漏斗，用行为数据校准防护优先级。

## 参考来源

1. [Microsoft Security Blog, "Think before you Click(Fix) Analyzing the ClickFix social engineering technique", 2025-08-21，](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique)（访问于 2026-12-14）
2. [Microsoft Security Blog, "ClickFix campaign targets crypto users with AI coding agent", 2026-12-08，](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent)（访问于 2026-12-14）
3. [Cynet, "ClickFix Fake CAPTCHA Usage Surges in Recent Campaigns"，](https://cynet.com/blog/clickfix-fake-captcha-usage-surges-in-recent-campaigns)（访问于 2026-12-14）
4. [Bitdefender, "ClickFix A KISS from Cybercriminals"，](https://bitdefender.com/en-us/blog/businessinsights/how-clickfix-cyberattack-technique-works)（访问于 2026-12-14）
5. [MITRE ATT&CK, "T1204.004 User Execution Malicious Copy and Paste"，](https://attack.mitre.org/techniques/T1204/004/)（访问于 2026-12-14）
6. [MITRE ATT&CK, "T1218.005 System Binary Proxy Execution Mshta"，](https://attack.mitre.org/techniques/T1218/005/)（访问于 2026-12-14）
7. [Microsoft Learn, "about_Logging_Windows"，](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)（访问于 2026-12-14）
8. [Microsoft Learn, "Attack surface reduction rules reference"，](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)（访问于 2026-12-14）
