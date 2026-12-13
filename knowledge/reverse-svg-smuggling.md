---
title: "CTF Reverse - SVG Smuggling 载荷投递"
categories: ["reverse"]
topics:
  - "SVG 文档脚本执行上下文"
  - "foreignObject 与 data URI 构造"
  - "Blob 分片还原与下载落盘"
  - "邮件网关 MIME 检查盲区"
  - "浏览器策略与 MOTW 检测面"
signals:
  - "附件或下载链接返回 Content-Type: image/svg+xml，正文是 XML 文本"
  - "SVG 中出现 script 标签、onload= 或 javascript: 属性"
  - "SVG 中出现 foreignObject 与 XHTML 命名空间声明"
  - "出现 xlink:href 指向 data: 或以 a download 组合触发保存"
  - "脚本从 desc/metadata 节点读出长 base64 串并拼接成 Blob"
  - "浏览器落盘无签名的 exe/lnk/iso，下载来源显示 blob: 或 file://"
  - "同一封邮件里 exe 附件被拦而 svg 附件放行"
  - "落盘文件带 Zone.Identifier，ZoneId=3"
load_when: "邮件或 Web 投递出现 image/svg+xml 附件、SVG 内嵌 script/foreignObject/data: 构造，需要判断能否在浏览器落地、为何被拦、检测面落在哪一层时加载本文"
---

# CTF Reverse - SVG Smuggling 载荷投递

> **适用版本**：Windows 11 24H2 (10.0.26100)、Ubuntu 24.04、macOS 15；Chromium 内核浏览器 2024–2026 稳定版、Firefox 128 ESR；Exchange Online / Defender for Office 365 2025 年策略基线
> **最后更新**：2026-12-14
> **覆盖**：SVG 作为投递容器的脚本执行条件、载体构造形态、分片还原、网关与终端可见面、失效分层；不覆盖 SVG 渲染器内存破坏类漏洞（滤镜/字体/图像解码）与 PDF/HTML 容器的通用投递编排
> **参考**：W3C SVG 2 规范、MDN SVG 元素与 Web API 参考、MITRE ATT&CK T1027/T1204.002、RFC 2397（data URI）
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 的分工是——该文覆盖 ISO/IMG/VHD/LNK/CHM 等容器的总体投递编排与优先级，本文只讲 SVG 这一条 XML 载体；HTML Smuggling 的 Blob 落地链在 `knowledge/reverse-html-smuggling.md`，本文只补 SVG 特有的命名空间、执行上下文与图片白名单盲区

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

拿到「图片附件」或一条图片 URL 时，先确认它到底是位图还是可编程文档。下面每条按「看到 → 意味着 → 下一步」组织，命令以 Linux 取证机为主，Windows 侧用等效 cmdlet。

- **看到** `Content-Type: image/svg+xml`，而文件前 200 字节是 `<?xml` 或 `<svg`。
  **意味着** 这不是位图，而是一份可携带脚本与外部引用的 XML 文档；网关若按 `image/*` 放行，等于放行了一个可执行文档。
  **下一步** `file --mime-type ./a.svg && head -c 200 ./a.svg | xxd | head`。

- **看到** 文件里出现 `<script`、`onload=`、`onbegin=`、`javascript:`。
  **意味着** 作者计划在 SVG 的文档上下文执行 ECMAScript；这只有在「顶层打开」或「被 object/iframe 嵌入」时才生效。
  **下一步** `grep -nE '<script|\son[a-z]+\s*=|javascript:' ./a.svg`。

- **看到** `<foreignObject>` 包着带 XHTML 命名空间的节点。
  **意味着** 在 SVG 里开了一个 HTML 子上下文，可放表单、iframe、`<a download>`；这是绕过「只查 SVG 元素白名单」的常见手法。
  **下一步** `xmlstarlet sel -N s=http://www.w3.org/2000/svg -t -v '//s:foreignObject' ./a.svg`。

- **看到** `href="data:..."` 或 `xlink:href="data:..."` 且属性值超过 1 KB。
  **意味着** 载荷内嵌、无外连，静态 IOC 只剩 content-type 与 base64 长度分布，流量侧看不到回连。
  **下一步** 提取 `;base64,` 之后的部分，`base64 -d` 后统计大小与文件头（`MZ`/`PK`/`%PDF`）。

- **看到** `<a download="invoice.pdf">` 这类「属性即保存」的写法。
  **意味着** 不需要 JS 就能触发存盘，属于无脚本版 SVG Smuggling；某些只查 `<script>` 的规则会漏。
  **下一步** 检查 `download` 属性与 `href` 是否成对，并记录文件名与实际内容类型是否一致。

- **看到** 同一封邮件里 `.exe` 附件被拦、`.svg` 附件放行。
  **意味着** 网关对可执行扩展名走黑名单、对图片走类型白名单，两条判定粒度不同。
  **下一步** 用 `python -m email` 解析 MIME 树，逐段比对 `Content-Type` 与扫描结论。

- **看到** 浏览器落盘文件带 `Zone.Identifier` 且 `ZoneId=3`。
  **意味着** MOTW 已写入，SmartScreen 与 Attachment Manager 会接手；纯内存执行不落盘则没有这个标记。
  **下一步** `Get-Content -Path .\x.exe -Stream Zone.Identifier`。

- **看到** 地址栏是 `file:///.../a.svg` 或 `blob:https://host/...`。
  **意味着** 前者是本地文档（不受站点 CSP 约束），后者是页面内生成；两者对 `data:` 顶层导航的限制不同。
  **下一步** 在 DevTools Console 查 `Not allowed to navigate top frame to data URL` 一类报错。

- **看到** SVG 打开后页面空白，但 Network 面板有请求或出现下载项。
  **意味着** 脚本已执行、渲染被刻意留空，是典型的「静默落地」样本。
  **下一步** Network 过滤 `blob:`/`data:`，看 `Initiator` 是否为该 SVG 文档。

- **看到** 邮件正文里直接内联 SVG（多数客户端会剥掉或只显示源码）。
  **意味着** 正文内联不是可靠通道，真正的载体是附件或托管页面。
  **下一步** 回到附件与链接两条路径分别验证渲染行为。

## 核心知识点

### 三种执行上下文：顶层文档、object/iframe、img

SVG 能不能「打」，取决于它被谁加载：

| 加载方式 | 脚本是否执行 | 外部资源是否加载 | 说明 |
| --- | --- | --- | --- |
| 地址栏直接导航到 .svg | 是 | 是 | 独立文档，同源按 URL 计算 |
| `<object>` / `<embed>` / `<iframe>` | 是（未加 sandbox） | 是 | 子文档独立执行，受父页 CSP 约束 |
| `<img src>` / CSS `background-image` | 否 | 否 | 只做静态图像解码，脚本与交互被禁用 |

第一分叉就在这里：附件被浏览器「下载后双击打开」是第一种上下文；网页里 `<img>` 引用的 SVG 永远只是图片。CTF 题里若给你一段「上传头像」逻辑并只校验 `image/svg+xml`，考点几乎总是「上传后如何让受害者以文档方式打开它」。

`<iframe sandbox>` 不带 `allow-scripts` 时脚本被禁；带 `allow-scripts` 但不带 `allow-same-origin` 时脚本在唯一不透明源中运行，拿不到父页数据但仍能发起下载。

### 载体构造：foreignObject、data URI 与分片

`foreignObject` 需要显式声明 XHTML 命名空间，内部节点按 HTML 解析：

```xml
<svg xmlns="http://www.w3.org/2000/svg" width="800" height="600">
  <foreignObject width="800" height="600">
    <div xmlns="http://www.w3.org/1999/xhtml">
      <a id="go" download="report.pdf">点击查看报告</a>
    </div>
  </foreignObject>
</svg>
```

分片的核心目的是让「单节点内容」看起来都像短文本。常见做法是把 base64 切成若干段，分别塞进 `<desc>`、`<metadata>`、`<title>`，运行时用 `textContent` 取回拼接。静态扫描若只对单个节点做长度阈值，就看不出总长度：

```python
# 从 SVG 取回分片并校验（只还原，不执行）
import base64, xml.etree.ElementTree as ET
root = ET.parse("a.svg").getroot()
frags = [n.text.strip() for n in root.iter() if n.tag.endswith("desc") and n.text]
raw = base64.b64decode("".join(frags))
print(len(raw), raw[:4].hex())          # 期望看到 4d5a90 或 504b0304
```

注意 `xlink:href` 与 SVG 2 的 `href` 是两套写法，Chromium 两者都认；只查 `xlink:` 的规则会漏掉新式 `href="data:"`。

### Blob 与 URL.createObjectURL 的落地链

内存拼接再落盘的链路是：`Blob` → `URL.createObjectURL` → 生成 `<a download>` → `click()` 触发保存。要点：

- blob URL 同源于创建它的文档；`file://` 文档创建 blob 后在部分 Chromium 版本上受额外限制（未验证所有版本行为）。
- blob 不进入历史记录、不产生网络请求，静态流量设备看不到下载内容，只能看到浏览器的本地文件写。
- `a.click()` 若无用户手势（user activation），可能被下载拦截器吞掉；实际样本通常保留一次真实点击（「查看发票」按钮）。
- `navigator.msSaveBlob` 随 IE11 于 2022-06-15 退出支持而失效，现在写它只是给规则送特征。
- 保存出来的文件由浏览器打 MOTW：`Zone.Identifier` 写入 `ZoneId=3` 与 `ReferrerUrl`，这是终端侧最稳的取证点。

### 网关与终端两侧的可见面

投递链上至少四层，每层的判据不同：

- **邮件网关**：看 MIME 类型、扩展名、压缩包递归深度，多数产品把 `image/svg+xml` 归到图片白名单，最多查一下 `Content-Disposition` 是否为 attachment。
- **Web 代理/SSL 解密**：按 content-type 判「是否可执行下载」，SVG 不在可执行列表里，通常直接放过。
- **浏览器**：下载来源、用户手势、SmartScreen 应用信誉、企业策略里的文件类型策略。
- **终端**：落盘事件（Sysmon 11/15）、MOTW、随后子进程的父子关系（浏览器 → 落盘 exe）。

一个常被忽略的点：如果 SVG 里最终下载的是 `.iso`/`.vhd`，Windows 10/11 会把挂载后的内容视为本地文件、不继承 MOTW，这一步是「洗标记」的经典手法，和容器投递是同一套思路。

### 时效性：当前版本窗口与失效分层

**依赖项**：Chromium 对顶层 `data:` 导航的禁令（Chrome 60 起）、SVG `<a download>` 的支持度、邮件网关对 XML 附件的解析深度。

**当前状态（2026-12）**：条件可用，且三个方向要分开说。

- 可用：顶层打开 `.svg`、把 SVG 放进托管页面用 `<object>`/`<iframe>` 嵌入、`<a download>` 无脚本落地。
- 条件可用：`<img>` 引用（不执行）、邮件正文内联（多数客户端剥离）、云邮箱附件（依租户策略可能转隔离）。
- 已失效：顶层 `data:text/html` 或 `data:image/svg+xml` 导航、`msSaveBlob`、IE 时代 ActiveX 落盘。

**失效原因分层**：

1. 浏览器层——顶层 `data:` 导航被禁、混合内容拦截、下载来源检查变严；`file://` 文档发起下载在部分版本受限。
2. 邮件层——`image/svg+xml` 在 Exchange Online / Defender for Office 365 上常被「安全附件」做 detonation 或直接剥离，租户策略差异很大。
3. 终端层——MOTW + SmartScreen + ASR 规则「阻止来自 Office/浏览器的可执行内容」会在落盘后可执行文件被创建时再次拦。
4. 策略层——企业 Edge/Chrome 的「文件类型策略」可把 `.svg` 强制下载而非渲染，直接打断执行上下文。

**2024–2026 变化**：SVG 作为附件在多家网关从「放行」转为「按脚本内容判定」，只看 MIME 的时代基本结束；浏览器对 blob 下载的源检查收紧；同时 Office/浏览器引入的「打开前警告」把决定权交回给用户点击，社工成分比技术成分更重要。

### 检测面：静态结构与行为

- 静态：`<script`、`on*=`、`javascript:`、`data:`、`foreignObject`、`download=`、`xlink:href` 指向 http(s)/UNC。
- 结构：XML 深度、`<desc>` 中异常长的文本、单文件内 base64 段的数量与总长。
- 行为：浏览器进程写出可执行文件、下载来源为 `blob:`、`Zone.Identifier` 写入、浏览器到落盘 exe 的子进程链。

静态规则建议写成「组合条件」而不是单关键字：单独一个 `<script` 在正常 SVG 里也常见（动画库、图表），但「`<script` + `Blob` + `download` + base64 解码」同时出现，误报会低一个量级。

## 攻击链与解题流程

**Step 1 · 确认容器类型与执行上下文**

**目的**：判断手里这份「图片」是位图还是可编程文档，以及它会以哪种上下文被打开。

**命令**：

```bash
file --mime-type a.svg
head -c 4 a.svg | xxd
grep -c '<svg' a.svg
```

**失败分支**：若 `file` 报 `data` 或解压失败，说明它是 SVGZ（gzip）；先 `gunzip -c a.svgz > a.svg` 再判。若开头是 `PK`，那是 Office/压缩包容器，回到容器投递的思路，不要继续在 SVG 上耗。

**Step 2 · 提取并还原内嵌载荷**

**目的**：把分散在节点里的 base64/十六进制片段拼回原始字节，确认载荷真实类型。

**命令**：

```bash
xmlstarlet sel -t -v '//*[local-name()="desc"]' a.svg | tr -d '\n' | base64 -d > carved.bin
file carved.bin && ssdeep carved.bin
```

**失败分支**：解出来不是 `MZ`/`PK`/`%PDF` 时，检查是否有二次编码（十六进制、URL 编码、异或）。若 desc 节点为空，改抓 `metadata`、`title`、`text` 与属性值（`data-*`）。

**Step 3 · 在隔离环境复现执行路径**

**目的**：确认脚本到底在哪个上下文执行、能否完成落盘，而不是只看静态构造。

**命令**：

```bash
mkdir -p /tmp/svgsite && cp a.svg /tmp/svgsite/ && (cd /tmp/svgsite && python3 -m http.server 8080)
# 浏览器打开 http://127.0.0.1:8080/a.svg，DevTools 勾选 Preserve log
```

**失败分支**：页面空白且 Console 报 CSP 违规时，说明宿主页限了 `script-src`；改用「附件双击打开」这条路径验证。若下载被拦，检查是否有用户手势、是否被企业文件类型策略强制下载。

**Step 4 · 判定投递路径与拦截点**

**目的**：区分「网关没看见」「网关看见但放行」「终端拦了」三种情况，这决定后续要换载体还是换写法。

**命令**：

```bash
# 邮件样本：看 MIME 结构与分段结论
python3 - <<'PY'
import email, sys
m = email.message_from_binary_file(open("mail.eml","rb"))
for p in m.walk():
    print(p.get_content_type(), p.get_filename(), len(p.get_payload(decode=True) or b""))
PY
```

**失败分支**：若 exe 段被剥离只剩 svg 段，说明网关按扩展名剥离而非整封隔离；此时应验证 svg 段是否被改写（补 `Content-Disposition`、改 MIME）。若整封被隔离，换通道（托管页面链接）。

**Step 5 · 终端可见面复核**

**目的**：确认落盘后留下了哪些证据，供蓝队侧写检测规则，也供红队评估是否需要换载体。

**命令**：

```powershell
Get-Item .\report.pdf -Stream Zone.Identifier | Get-Content
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 50 |
  Where-Object { $_.Id -in 1,11,15 } | Select-Object TimeCreated,Id,Message
```

**失败分支**：Sysmon 未部署时改用 `Microsoft-Windows-Security-Auditing` 的 4663/4688 与浏览器自身的下载历史；若两者都没有，只能靠文件系统时间线与 MOTW 内容反推。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `<a download>` 无脚本版 | 只要求「点一下就存盘」 | 不触发 JS 引擎，纯属性驱动 | 文件名与内容不符时用户会察觉；`download=` 是强特征 |
| `foreignObject` + iframe | 需要表单/二次跳转 | 在 SVG 内开 HTML 子上下文 | XHTML 命名空间声明显眼，规则易写 |
| base64 分片塞 `<desc>` | 网关按节点长度做阈值 | 单节点都很短，总长藏在数量里 | 需要运行时拼接，节点数量异常本身是特征 |
| 单段 data URI 直链 | 载荷 < 数十 KB | 无脚本、无拼接 | data URI 长度与 `;base64,` 是强特征 |
| 外部 `xlink:href` 拉取 | 需要远程更新载荷 | 产生出站请求，可换载荷 | 流量侧可见，域名/证书暴露 |
| SVG 套 HTML 再套 Blob | 复用 HTML Smuggling 链 | 两跳，规避只查 SVG 的规则 | 页面结构复杂，易在第二步被拦 |
| SVGZ（gzip 压缩） | 网关不解压 XML | 静态扫描需先 gunzip | `Content-Encoding: gzip` 或 `.svgz` 后缀显眼 |
| 双扩展名 `report.pdf.svg` | 用户端隐藏扩展名 | 图标与文件名误导 | 资源管理器显示真实类型后失效 |
| 作为 CSS 背景 / `<image>` 引用 | 只想外连不想执行 | 不执行脚本、不加载外部资源 | 只能做「探测是否被访问」，不能落盘 |
| 上传后由服务端转 PNG | 目标站点有图片转码 | 转码会丢弃脚本，攻击面消失 | 这条路直接失败，改找「原图直出」端点 |

选型时先问三个问题：目标是否允许以文档方式打开 SVG、网关是否解 XML、终端是否强制 MOTW。三者答案决定用无脚本版还是 Blob 版。

## 工具与脚本模板

- **file / xxd**：`file --mime-type` 判真实类型，`xxd -l 64` 看魔数；对 `.svgz` 先 `gunzip -c` 再判。
- **xmllint**：`xmllint --noout --format a.svg` 校验 XML 合法性并格式化，便于肉眼找脚本节点；`--xpath` 可直接取节点。
- **xmlstarlet**：`sel -t -v '//*[local-name()="desc"]'` 按本地名取节点，绕过命名空间前缀差异。
- **grep -P**：`grep -nP '<script|\son[a-z]+\s*=|javascript:'`，比固定串匹配稳。
- **base64 / xxd -r -p**：data URI 与 hex 片段的还原；配合 `file` 确认还原结果。
- **binwalk**：`binwalk -e a.svg` 找内嵌的 PE/ZIP 边界，适合处理「一段 XML 里塞了多个对象」的样本。
- **CyberChef**：`From Base64` + `Detect File Type` + `Strings` 组合，适合手工快速还原分片。
- **Chrome/Edge DevTools**：Sources 面板禁用 JS 先看静态结构，Network 勾 `Preserve log` 看 `blob:` 下载的 Initiator。
- **Burp Suite / mitmproxy**：改 `Content-Type` 与 `Content-Disposition`，验证网关与浏览器各自按哪个字段决策。
- **YARA**：写结构规则（见下），比 AV 的字节特征更能抓住「分片 + Blob」组合。
- **ClamAV**：`clamscan -r --detect-pua=yes ./samples`，看通用引擎对 SVG 脚本的覆盖度。
- **Defender 命令行**：`MpCmdRun.exe -Scan -ScanType 3 -File .\a.svg`，验证终端引擎是否解 XML。
- **Sysmon**：EventID 11（FileCreate）、15（FileCreateStreamHash，含 MOTW）、1（ProcessCreate），是复盘落地链的三件套。
- **Procmon**：过滤 `Process Name is chrome.exe` + `Path contains Zone.Identifier`，看浏览器写 ADS 的时序。

下面是一个只做体检的解析脚本，用于在拿到样本后快速给出「高危构造清单 + 分片总长」，不执行任何载荷：

```python
#!/usr/bin/env python3
"""svg_triage.py —— SVG 投递样本静态体检（只读取与解码，不执行）"""
import base64
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# 高危构造：单看每一项都可能误报，组合出现才值得追
PATTERNS = {
    "script_tag":   re.compile(rb"<\s*script\b", re.I),
    "event_attr":   re.compile(rb"\son[a-z]{3,}\s*=", re.I),
    "js_uri":       re.compile(rb"javascript\s*:", re.I),
    "data_uri":     re.compile(rb'(?:xlink:)?href\s*=\s*["\']data:', re.I),
    "foreign_obj":  re.compile(rb"<\s*foreignObject\b", re.I),
    "download_attr": re.compile(rb"\sdownload\s*=", re.I),
    "blob_api":     re.compile(rb"createObjectURL|new\s+Blob", re.I),
}

def triage(path: Path) -> None:
    raw = path.read_bytes()
    print(f"[*] {path}  size={len(raw)}")
    hits = [name for name, pat in PATTERNS.items() if pat.search(raw)]
    print(f"[*] hits = {hits or 'none'}")

    # XML 解析失败时只做字节级结论，不影响上面的命中判断
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        print(f"[!] XML 解析失败：{exc}（可能是 SVGZ 或已被截断）")
        return

    # 汇总所有可能与「分片」有关的文本节点
    frags = []
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] in {"desc", "title", "metadata", "text"} and node.text:
            text = node.text.strip()
            if len(text) > 64:
                frags.append((node.tag.rsplit("}", 1)[-1], len(text), text))
    print(f"[*] 长文本节点 {len(frags)} 个，总字符 {sum(n for _, n, _ in frags)}")

    # 尝试把长文本当 base64 解一次，给出还原后的文件头
    for tag, size, text in frags:
        try:
            decoded = base64.b64decode("".join(text.split()), validate=True)
        except Exception:
            continue
        print(f"    - {tag} {size}B -> base64 {len(decoded)}B, head={decoded[:4].hex()}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python3 svg_triage.py <file.svg>")
    triage(Path(sys.argv[1]))
```

配套的 YARA 规则只需三条组合，命中率比单键字高得多：

```yara
rule SVG_Smuggling_Combo
{
    meta:
        author = "ctf-agents-team"
        note = "结构组合规则，单一命中项不足以定性"
    strings:
        $svg   = "<svg" ascii nocase
        $blob  = "createObjectURL" ascii
        $dl    = "download=" ascii
        $b64   = "base64" ascii
    condition:
        $svg and 3 of ($blob, $dl, $b64) and filesize < 2MB
}
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 本地打开 SVG 脚本执行，放到网页 `<img>` 里就没反应 | `<img>` 上下文禁脚本，只做图像解码 | DevTools Console 看有无任何 JS 执行记录；改 `<object>` 复测 |
| 页面上点了没下载 | 缺少用户手势，`a.click()` 被拦截器吞掉 | 把 `click()` 绑到真实按钮上再测；对比手动点击 |
| `data:` 直链导航报错 | Chrome 60 起禁止顶层导航到 `data:` | Console 查具体报错文案，改走 blob 或 https 托管 |
| 邮件里的 SVG 在 Outlook 里显示成源码 | 客户端不渲染内联 SVG，只显示文本 | 换附件路径；比对不同客户端（Outlook/Thunderbird/Web）表现 |
| 网关上明明看到 `image/svg+xml` 却仍放行 | 产品把 SVG 归入图片白名单，未解 XML | 用 mitmproxy 记录实际请求；查产品文档的「可执行文档」分类 |
| 分片解出来字节数不对 | 拼接时混入了换行/缩进，或误取 `title` 与 `desc` 两处 | 逐节点打印长度与首尾字符，确认只取目标节点 |
| 落盘 exe 没有 MOTW | 经由 ISO/VHD 挂载或服务端直写 | `Get-Content -Stream Zone.Identifier` 为空即证实 |
| 规则在样本上不命中 | 只查 `xlink:href` 而样本用 SVG 2 的 `href` | 把两种写法都加入规则，或直接按 `href="data:` 匹配 |

验证纪律：任何一条「可以落地」的结论，都必须同时给出「在哪个浏览器版本、哪个上下文、有没有用户手势」三个限定，缺一个就可能把条件可用写成了通用可用。

## 进阶方向

- **转码链的边界**：服务端用 ImageMagick/Sharp 把 SVG 转 PNG 时，脚本会被丢弃，但外部实体与本地文件读取（XXE 类）是否仍可达，取决于解析器配置；需要针对具体库实测（未验证）。
- **SVGZ 与多层压缩**：网关解压深度通常有限，多层 gzip 叠加后静态引擎直接放弃；这条路的检测点应放在「文件名后缀与实际 content-encoding 不一致」。
- **与 PDF 的容器混用**：PDF 里的注释/附件可再引 SVG，形成「文档里套文档」；这条链在不同阅读器上的行为差异大，缺少公开的系统性测试（未验证）。
- **浏览器文件类型策略的灰度**：企业策略把 `.svg` 强制下载后，原本的「文档上下文」被切断，但下载到本地再双击又回到上下文；这条在 MDM 环境里的实际配置分布尚缺数据。
- **检测侧的结构化特征**：把「分片数量 × 总长度 × 节点类型」做成评分，比单条 YARA 更稳；需要一批真实良性 SVG（图表库导出）做基线。

## 参考来源

- [MDN · SVG `<script>` 元素](https://developer.mozilla.org/en-US/docs/Web/SVG/Element/script) （访问于 2026-12-14）
- [MDN · SVG `<foreignObject>` 元素](https://developer.mozilla.org/en-US/docs/Web/SVG/Element/foreignObject) （访问于 2026-12-14）
- [MDN · URL.createObjectURL()](https://developer.mozilla.org/en-US/docs/Web/API/URL/createObjectURL_static) （访问于 2026-12-14）
- [W3C · Scalable Vector Graphics (SVG) 2](https://www.w3.org/TR/SVG2/) （访问于 2026-12-14）
- [RFC 2397 · The "data" URL scheme](https://www.rfc-editor.org/rfc/rfc2397) （访问于 2026-12-14）
- [MITRE ATT&CK · T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [MITRE ATT&CK · T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) （访问于 2026-12-14）
- [Microsoft Learn · Attachment Manager](https://learn.microsoft.com/en-us/windows/win32/secauthn/attachment-manager) （访问于 2026-12-14）
- [Microsoft Learn · Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
