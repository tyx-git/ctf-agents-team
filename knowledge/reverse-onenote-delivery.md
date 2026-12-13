---
title: "CTF Reverse - OneNote 内嵌载荷投递"
categories: ["reverse"]
topics:
  - ".one 文件格式与对象存储"
  - "FileDataStoreObject 嵌入载荷"
  - "2023-04 默认阻止策略"
  - "旧文件与旧客户端的残余面"
  - "打开链取证与事件检测"
signals:
  - "附件为 .one/.onepkg/.onetoc2，文件名带发票、会议纪要、简历等诱导词"
  - "文件头 16 字节是 GUID 而非 PK 或 D0CF11E0"
  - "strings 中出现 MZ 头附近的 cmd.exe/powershell.exe 或嵌入对象路径"
  - "文件体积与页面数明显不匹配，正文只有一张附件图标"
  - "双击后 OneNote 提示文件包含不安全内容或无法打开嵌入文件"
  - "进程树 ONENOTE.EXE → cmd.exe/wscript.exe/mshta.exe"
  - ".one 带 Zone.Identifier 且 ZoneId=3，OneNote 进入受保护视图"
  - "OneNote 临时目录在打开瞬间出现可疑可执行文件"
load_when: "收到 .one/.onepkg 附件、需要判断 OneNote 内嵌对象能否落地执行、为何被默认阻止、残余面与取证点在哪一层时加载本文"
---

# CTF Reverse - OneNote 内嵌载荷投递

> **适用版本**：Windows 11 24H2 (10.0.26100)；Microsoft 365 Apps Current Channel 2304+（2023-04 起默认阻止）；OneNote for Windows 10（2025-10-14 结束支持）；macOS OneNote 16.x
> **最后更新**：2026-12-14
> **覆盖**：.one/.onepkg 的容器结构、嵌入对象的定位与提取、2023-04 之后默认阻止的范围与残余面、打开链的进程与事件痕迹；不覆盖 OneNote 解析器的内存破坏漏洞，也不覆盖 Office 宏（OneNote 不支持 VBA）
> **参考**：MS-ONESTORE OneNote Revision Store File Format、Microsoft 365 消息中心关于 OneNote 阻止嵌入文件的公告、MITRE ATT&CK T1204.002、YARA 文档
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 的分工是——该文讲 ISO/IMG/VHD/LNK 一类容器的编排与优先级，本文只讲 OneNote 这一条「文档即投放器」的路径；Office 文档宏与 OLE 嵌入的通用分析不在本文范围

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

OneNote 样本的第一判据永远是「它是不是 .one」。下面的条目按「看到 → 意味着 → 下一步」写，命令在 Linux 取证机上执行，Windows 侧给等效写法。

- **看到** 附件是 `.one`、`.onepkg`、`.onetoc2`，文件名带「发票」「会议纪要」「简历」「扫描件」。
  **意味着** 这是笔记容器而不是普通文档，OneNote 不执行宏，所以载荷只能是「嵌入文件」或「嵌入链接」。
  **下一步** `file invoice.one` 与 `xxd -l 32 invoice.one` 同时跑，先看魔数。

- **看到** 文件头是 `E4 52 5C 7B 8C D8 A7 4D ...` 的 16 字节 GUID。
  **意味着** 这是 .one section 文件的标准魔数（小端 GUID），不是 ZIP、不是 OLE 复合文档。
  **下一步** 记录版本字段，用 `strings -el` 抓 UTF-16LE 文本。

- **看到** 头部是 `PK\x03\x04` 或 `D0 CF 11 E0`。
  **意味着** 这不是原生 .one，要么是 `.onepkg` 打包件，要么是伪装成 .one 的 Office 文档。
  **下一步** `7z l` 列内容；若是 OLE，转去 oletools 路线，不要继续按 MS-ONESTORE 解析。

- **看到** `strings -el` 输出里出现 `MZ`、`cmd.exe`、`powershell`、`wscript` 或一段可疑的临时文件名。
  **意味着** 嵌入对象里很可能带可执行内容，且打开链会调用脚本宿主。
  **下一步** `grep -aob 'MZ' invoice.one | head` 定位偏移，再用 `dd` 切出候选段。

- **看到** 文件小于 200 KB，但页面内容只有一张「附件」图标。
  **意味着** 页面文本极少、体积集中在一个嵌入对象上，是「文档即投放器」的典型形态。
  **下一步** 统计可打印字符占比：正常笔记文本占比高，投放器样本近乎随机分布。

- **看到** 双击后弹「此文件包含可能不安全的内容」或「无法打开此文件」。
  **意味着** 命中 2023-04 起的默认阻止策略，或者文件被 MOTW 标记后进入受保护视图。
  **下一步** 记录提示原文与 OneNote 版本（文件 → 账户 → 关于），两者决定是否还有残余路径。

- **看到** 进程树 `ONENOTE.EXE → cmd.exe / wscript.exe / mshta.exe`。
  **意味着** 阻止策略在这台机器上未生效（旧版本、旧通道或策略被改），嵌入对象已被取出并执行。
  **下一步** 立刻抓 `%TEMP%` 下新出现的文件与 `Zone.Identifier`。

- **看到** `.one` 带 `Zone.Identifier` 且 `ZoneId=3`。
  **意味着** 文件来自互联网，受保护视图与 Attachment Manager 会参与决策；从 U 盘或内网共享拿到的样本通常没有这个标记。
  **下一步** `Get-Content .\a.one -Stream Zone.Identifier`，记录 `HostUrl`/`ReferrerUrl`。

- **看到** OneNote 打开瞬间 `%TEMP%` 出现新的 `.exe`/`.dll`/`.bat`。
  **意味着** 嵌入对象被释放到磁盘再执行，这是 OneNote 投递的核心时序特征。
  **下一步** 用 Procmon 过滤 `ONENOTE.EXE` 的 `CreateFile` 与 `Process Create`，抓完整路径。

- **看到** 附件是压缩包，里面才是 `.one`。
  **意味着** 目标是绕开只对单层附件做类型检查的网关；解压后 MOTW 是否继承取决于解压工具。
  **下一步** 解压后立刻检查 `Zone.Identifier`，并比对压缩包与解出文件的哈希。

## 核心知识点

### .one 的文件布局与可解析单元

MS-ONESTORE 把 section 文件组织成「文件头 + 对象空间 + 修订存储」三层：

- **文件头**：16 字节 GUID 魔数、文件格式版本、文件类型标识。版本字段决定后面按哪套解析规则走，遇到未知版本应先停下。
- **对象空间**：由一个个对象组成，每个对象有自己的头部（对象 ID、长度），嵌入文件、页面内容、样式都以对象形式存放。
- **修订存储**：记录对象的历史版本，同一逻辑对象可能有多个修订；解析器通常取最新修订，取证时反而要全取。

对投递分析来说，只需要关心两类对象：**页面内容对象**（决定用户看到什么）与 **FileDataStoreObject**（真正装文件的那个）。前者是诱饵，后者是载荷；两者的偏移在文件里通常不相邻，靠对象 ID 关联。

```bash
# 先确认魔数与版本，再决定用哪套解析器
xxd -l 64 a.one
python3 - <<'PY'
import struct
raw = open("a.one","rb").read(64)
print("magic:", raw[:16].hex())
print("u32@16:", struct.unpack_from("<I", raw, 16)[0])
PY
```

### FileDataStoreObject：嵌入对象怎么装文件

FileDataStoreObject 的结构可以概括为「固定 GUID 头 + 长度字段 + 原始字节」：

1. 头部先是一段固定 GUID，用来标识「这是一个文件数据存储对象」，解析器据此把它与页面对象区分开。
2. 头后跟长度（以及少量保留字段），长度给出后面文件字节的边界。
3. 之后就是被嵌入文件的**完整原始字节**，不压缩、不加密——这是取证上最有利的一点：直接在文件里就能搜到 `MZ`、`PK`、`%PDF`。

因此「.one 里有没有 exe」这个问题，用 `grep -aob 'MZ'` 就能给出第一版答案；但要注意 `MZ` 两个字节在随机数据里出现概率不低（约 1/65536），必须结合 PE 头字段（`e_lfanew` 指向 `PE\0\0`）二次确认：

```python
# 在原始字节里找「像 PE」的位置：MZ 之后 e_lfanew 处必须是 PE\0\0
import struct
raw = open("a.one", "rb").read()
for off in range(len(raw) - 0x40):
    if raw[off:off+2] != b"MZ":
        continue
    lfanew = struct.unpack_from("<I", raw, off + 0x3C)[0]
    if raw[off + lfanew:off + lfanew + 4] == b"PE\0\0":
        print(hex(off), "PE, lfanew =", hex(lfanew))
```

### 2023-04 起的默认阻止：范围与实现

微软在 2023 年 4 月起（Microsoft 365 Apps Current Channel 2304 起陆续生效）改变了 OneNote 对嵌入文件的处理：**嵌入的危险扩展名不再默认打开，而是弹出提示并阻止**。这条策略的要点：

- 判定依据是**扩展名清单**，不是内容扫描。清单与 Office 的「阻止文件类型」策略同源，覆盖上百种可执行/脚本扩展名。
- 决策点在**打开嵌入对象的那一刻**，不在打开 .one 的那一刻。也就是说文件本身仍能被打开、页面仍能显示附件图标，只有双击图标时被拦。
- 提示文案随语言版本不同，但形态一致：一个说明「文件类型被阻止」的对话框，没有「仍要打开」的常规入口（是否存在管理员放行入口依版本与策略，未验证）。
- 策略作用于桌面版 OneNote（Microsoft 365）；通道与版本落后时行为不同，这是残余面的来源。

对红队工程的含义很直接：**OneNote 作为「双击即执行」的载体，主流环境下已经死了**；剩下的价值是「文件本身能过网关 + 用户会点开看内容」这两点，用于投递非可执行扩展名的中间件（如带宏的文档、凭据收集用的链接文件），或者用于尚未更新的目标。

### 残余面：旧文件、旧客户端与打包件

阻止策略生效后，实际还能走通的路径集中在四类：

1. **旧通道/旧版本**：Semi-Annual 通道与长期未更新的 Office 会比 Current Channel 晚数月生效；OneNote 2016 是否受同一策略覆盖依版本而定（未验证具体版本）。
2. **已存在的文件**：策略不回溯扫描已落盘的 .one；本地已有的投放器文件在更新后仍可能可读，但双击时同样会受策略约束。
3. **打包形态**：`.onepkg` 是打包的笔记本，展开后仍是 section 与嵌入对象；网关对 `.onepkg` 的解析深度普遍浅于 `.one`。
4. **非「危险扩展名」的中间件**：清单之外的类型（如某些文档格式、`.url`/`.website`、脚本宿主可解释但不在清单内的后缀）仍能打开，链路变成「两跳」。

OneNote for Windows 10 已于 2025-10-14 结束支持，它的行为与桌面版不一致（是否收到同一条阻止策略未验证），在仍有存量的环境里是一条需要单独测的路径。

### 时效性：当前版本窗口与失效分层

**依赖项**：Office 版本与更新通道（决定阻止策略是否生效）、MOTW 与受保护视图、ASR 规则、OneNote 对嵌入对象的释放路径。

**当前状态（2026-12）**：

- **默认阻止（主线）**：Current Channel 2304 之后，嵌入可执行扩展名双击即被拦，用户无常规放行入口。作为「直接落地 exe」的载体，**已失效**。
- **条件可用**：旧通道/旧版本、`.onepkg` 打包、清单外的中间件类型、已有本地文件在策略未覆盖的客户端上打开。
- **仅检测面残留**：即使用户打不开，OneNote 仍会**读出并释放**嵌入对象到临时目录供预览/杀软扫描，这条释放行为本身是可观测的。

**失效原因分层**：

1. **产品层**：2023-04 的默认阻止策略（按扩展名清单），这是根因，其余都是绕过它的边缘。
2. **终端层**：MOTW + 受保护视图 + ASR「阻止 Office 创建可执行内容」在释放/执行两步各自设卡。
3. **网关层**：多数邮件网关现在对 `.one` 做容器解析，能列出内部对象名，纯靠改后缀已不够。
4. **运维层**：企业把 `.one` 加入附件白名单的反面——直接整体拦截，残余面归零。

**2024–2026 变化**：OneNote for Windows 10 于 2025-10-14 结束支持，旧客户端存量随时间下降；云邮箱对 `.one` 的解析能力普遍增强；阻止策略从「弹警告」收敛为「直接阻止」，社工话术的空间被压缩。

### 取证与检测：文件、进程、事件三面

- **文件面**：`.one` 本身、`%TEMP%`/`%LOCALAPPDATA%\Temp` 下的释放物、`Zone.Identifier`、OneNote 缓存目录（`%LOCALAPPDATA%\Microsoft\OneNote\`）。
- **进程面**：`ONENOTE.EXE` 的子进程（`cmd.exe`、`mshta.exe`、`wscript.exe`、`rundll32.exe`），以及子进程的命令行里出现的临时路径。
- **事件面**：Sysmon EventID 1（进程创建）、11（文件创建）、15（含 MOTW 的流哈希）；Windows 侧 `Microsoft-Windows-Security-Auditing` 的 4688 可作为无 Sysmon 时的替代。
- **对象面**：不用打开 OneNote，直接用解析器把 FileDataStoreObject 抽出来算哈希，与已知家族比对——这条对「文件还在但机器已重装」的场景最有价值。

## 攻击链与解题流程

**Step 1 · 确认容器类型与 OneNote 版本窗口**

**目的**：区分原生 .one、.onepkg 与伪装文件，并确定目标环境的策略窗口（决定后面还值不值得继续）。

**命令**：

```bash
file invoice.one
xxd -l 32 invoice.one
strings -el invoice.one | head -n 40
```

**失败分支**：魔数不是 GUID 时，若为 `PK` 转 `7z l`，若为 OLE 转 oletools。若容器正确但 `strings -el` 几乎无输出，说明文本被压缩或样本是截断的，改按对象长度字段逐段切。

**Step 2 · 定位嵌入对象边界**

**目的**：把 FileDataStoreObject 在文件里的起止偏移找出来，为提取做准备。

**命令**：

```bash
# 先按 MZ/PE 结构找出候选载荷，再回头确认它是否落在对象长度范围内
python3 - <<'PY'
import struct
raw = open("invoice.one","rb").read()
for off in range(len(raw)-0x40):
    if raw[off:off+2]==b"MZ":
        lf=struct.unpack_from("<I",raw,off+0x3C)[0]
        if 0 < lf < 0x400 and raw[off+lf:off+lf+4]==b"PE\0\0":
            print("candidate PE at", hex(off))
PY
```

**失败分支**：找不到 PE 但 `strings` 里有脚本关键字时，载荷可能是文本脚本（`.bat`/`.ps1`/`.js`），改搜 `@echo off`、`powershell -`、`WScript.` 等特征；若都没有，检查是否只是 `.url`/`.website` 这类纯文本中间件。

**Step 3 · 提取并校验嵌入文件**

**目的**：拿到独立文件，确认类型、哈希与是否能被静态引擎识别。

**命令**：

```bash
dd if=invoice.one of=carved.bin bs=1 skip=$((0x1234)) count=$((0x4000))
file carved.bin
sha256sum carved.bin
ssdeep carved.bin
```

**失败分支**：`file` 报 `data` 时，多半是长度字段读错（把头部长度算进了文件长度）；用 PE 的 `SizeOfImage` 或 ZIP 的 EOCD 反推真实长度再切。

**Step 4 · 在隔离环境复现打开链**

**目的**：确认目标版本上「双击嵌入图标」这一步是执行、是提示、还是直接阻止。

**命令**：

```powershell
# 隔离机，先记录版本
(Get-Item "$env:ProgramFiles\Microsoft Office\root\Office16\ONENOTE.EXE").VersionInfo.FileVersion
Start-Process .\invoice.one
# 同时在另一窗口盯着临时目录
while ($true) { Get-ChildItem $env:TEMP -Recurse -Include *.exe,*.dll,*.bat -ErrorAction SilentlyContinue |
  Select-Object FullName,Length,CreationTime; Start-Sleep 2 }
```

**失败分支**：只弹阻止提示时，记录提示文案与版本，判定是产品策略还是 MOTW 受保护视图；若进程树里根本没有子进程，说明阻止发生在执行前，链路到此为止。

**Step 5 · 取证与检测复核**

**目的**：把「文件—进程—事件」三条线对齐，产出可复用的检测规则与 IOC。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object { $_.Id -in 1,11,15 -and $_.Message -match 'ONENOTE|Temp' } |
  Select-Object TimeCreated,Id,Message | Format-List
Get-Item .\invoice.one -Stream Zone.Identifier | Get-Content
```

**失败分支**：无 Sysmon 时退回 4688（需开启命令行审计）与 OneNote 自身日志；两者都缺时只能靠 `%TEMP%` 的文件时间线与 MOTW 内容做推断，结论要标注置信度。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 嵌入 exe | 目标版本旧或策略未覆盖 | 最直接的一跳 | 清单首位，阻止最严；释放物即特征 |
| 嵌入 lnk | 需要指向 UNC/本地路径 | 由 shell 解析，可带参数与图标 | `.lnk` 也在清单内；指向远程会触发认证事件 |
| 嵌入 chm/hta | 需要脚本宿主 | `hh.exe`/`mshta.exe` 承担执行 | 进程树极显眼，ASR 常直接拦 |
| 嵌入 bat/cmd/ps1 | 需要一条命令行 | 纯文本，静态引擎易读 | 明文脚本，规则覆盖好 |
| `.onepkg` 打包 | 网关只解 `.one` | 多一层容器，内部仍是 section | 解包后行为一致；包体积偏大 |
| 压缩包套 `.one` | 网关只看单层 | 绕开单层类型检查 | 解压后 MOTW 继承依工具而定 |
| 双扩展名 + 换图标 | 用户端隐藏扩展名 | `invoice.pdf.one` 一类 | 显示真实类型即破 |
| 嵌入 `.url`/`.website` | 目标只拦可执行类型 | 两跳：OneNote → 浏览器 → 下载 | 需要一次浏览器交互，链路更长 |
| 嵌入带宏文档 | 清单外类型仍可开 | 执行发生在 Office 而非 OneNote | 再吃一层宏策略与 Protected View |

有一条要明确写进结论：**在 OneNote 里嵌 VBA 宏不可行**，OneNote 没有宏引擎；凡是声称「.one 带宏」的样本，实际都是嵌入了一个带宏的 Office 文档或脚本文件，分析时别在 .one 里找宏流。

## 工具与脚本模板

- **file**：`file -k invoice.one` 看魔数与可能的多重类型；对 GUID 头文件常报 `data`，属正常。
- **xxd**：`xxd -l 64` 看头部，`xxd -s 0x1234 -l 256` 看对象边界处的字节分布。
- **strings**：`strings -el`（UTF-16LE）抓笔记文本，`strings -a -n 6` 抓 ASCII 路径与命令行。
- **binwalk**：`binwalk -e invoice.one` 自动切内嵌的 PE/ZIP/PDF，适合快速出一版候选文件。
- **7-Zip**：`7z l invoice.onepkg` 列打包内容；对 `.onepkg` 比手工解析省时间。
- **010 Editor**：配合 MS-ONESTORE 模板逐对象浏览，适合需要精确偏移的场景。
- **YARA**：写「GUID 头 + 邻近 MZ」的结构规则，比 AV 的字节特征稳（脚本见下）。
- **Procmon**：过滤 `Process Name is ONENOTE.EXE`，看 `CreateFile`/`Process Create` 的完整路径与时序。
- **Sysmon**：EventID 1/11/15 三件套；15 能直接拿到 MOTW 内容，省去读 ADS。
- **MpCmdRun**：`MpCmdRun.exe -Scan -ScanType 3 -File .\carved.bin` 复核终端引擎是否识别。
- **Get-FileHash / sha256sum**：对 `.one` 与抽出对象分别取哈希，便于家族比对。
- **Volatility 3**：内存镜像里用 `windows.filescan`/`windows.memmap` 找已释放的临时对象，适合「文件已被删」的现场。
- **Timeline Explorer**：把 Sysmon/4688 的 CSV 拉成时间线，检查「OneNote 启动 → 临时文件 → 子进程」的先后。

下面这个脚本只做结构体检与候选提取，不执行任何载荷：

```python
#!/usr/bin/env python3
"""one_triage.py —— .one 内嵌对象体检（只解析与切片，不执行）"""
import struct
import sys
from pathlib import Path

ONE_MAGIC = bytes.fromhex("e4525c7b8cd8a74db12bf9c9b1345a8e")  # section 文件头（小端 GUID）
HINTS = [b"MZ", b"PK\x03\x04", b"%PDF", b"@echo off", b"WScript.", b"powershell -"]


def find_pe(raw: bytes):
    """返回所有真正像 PE 的偏移：MZ 之后 e_lfanew 处必须是 PE\\0\\0"""
    hits = []
    for off in range(len(raw) - 0x40):
        if raw[off:off + 2] != b"MZ":
            continue
        lfanew = struct.unpack_from("<I", raw, off + 0x3C)[0]
        if 0 < lfanew < 0x1000 and raw[off + lfanew:off + lfanew + 4] == b"PE\0\0":
            hits.append(off)
    return hits


def triage(path: Path) -> None:
    raw = path.read_bytes()
    print(f"[*] 文件 {path}，大小 {len(raw)}")
    print(f"[*] 头部魔数匹配: {raw[:16] == ONE_MAGIC}")

    for hint in HINTS:
        first = raw.find(hint)
        if first >= 0:
            count = raw.count(hint)
            print(f"    命中 {hint!r:<12} 首次偏移 0x{first:x}，共 {count} 处")

    for off in find_pe(raw):
        # 只读 e_lfanew 与紧接着的机器类型，不解析导入表
        lfanew = struct.unpack_from("<I", raw, off + 0x3C)[0]
        machine = struct.unpack_from("<H", raw, off + lfanew + 4)[0]
        print(f"[!] 候选 PE @0x{off:x}  machine=0x{machine:04x}  "
              f"lfanew=0x{lfanew:x}  （仅体检，不执行）")

    # 若文件尾附近仍有高比例非可打印字节，说明可能有未识别的压缩段
    tail = raw[-4096:]
    printable = sum(1 for b in tail if 32 <= b < 127 or b in (9, 10, 13))
    print(f"[*] 尾部 4KB 可打印占比 {printable / max(len(tail), 1):.2%}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python3 one_triage.py <file.one>")
    triage(Path(sys.argv[1]))
```

配套 YARA 用「文件头 + 邻近 PE」组合，避免把任何带 GUID 的二进制都算进来：

```yara
rule OneNote_Embedded_PE
{
    meta:
        note = "GUID 头 + 邻近 PE 头，体检用，需人工确认"
    strings:
        $magic = { E4 52 5C 7B 8C D8 A7 4D }
        $mz    = { 4D 5A }
        $pe    = { 50 45 00 00 }
    condition:
        $magic at 0 and $mz and $pe in (0..filesize)
}
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `file` 把 .one 判成 `data` 就以为样本坏了 | GUID 头不在 file 的魔数库里，属正常 | 用 `xxd -l 16` 比对 GUID，能对上就是有效 .one |
| 在 .one 里找不到宏流 | OneNote 没有 VBA 引擎，宏只可能在嵌入的 Office 文档里 | 先把嵌入对象抽出来，再对该对象跑 oletools |
| 抽出的 exe 跑起来提示损坏 | 切片起点错了，把对象头的长度字段当成了文件开头 | 从 `PE\0\0` 往回减 `e_lfanew` 得到真实起点 |
| 提示「不安全的文件」但换台机器就能开 | 阻止策略按版本/通道生效，目标机版本落后 | 记录 `ONENOTE.EXE` 文件版本与更新通道，逐台比对 |
| 双击图标没反应也没提示 | 受保护视图在拦截，或文件被 AV 静默隔离 | 查 Defender 隔离记录与 OneNote 受保护视图设置 |
| `%TEMP%` 里找不到释放物 | 对象只在预览时内存展开，未落盘 | 改为「另存为」触发一次显式导出，再观察落盘 |
| MOTW 消失了 | 经压缩包解压或 ISO 挂载导致 zone 重置 | `Get-Content -Stream Zone.Identifier` 为空即证实 |
| YARA 规则误报一片 | 只用了 `MZ` 两字节作为条件 | 加 `PE\0\0` 与 `e_lfanew` 合理性判断，如上脚本 |

验证纪律：判断「能不能落地」时，必须把「目标版本」「是否带 MOTW」「嵌入类型是否在阻止清单内」三个条件一起写出来，只写其中一个结论基本会翻车。

## 进阶方向

- **释放时序的精确测量**：OneNote 在预览、另存、双击三种操作下对嵌入对象的处理路径不同，哪一步会落盘、落在哪个目录，缺少公开的分版本数据（未验证）。
- **`.onepkg` 的打包实现**：打包件的内部布局与 section 的差异在不同版本上是否一致，需要对比多个版本文档实测。
- **阻止清单的边界**：清单是扩展名驱动，那么「清单外的可解释类型」到底还剩多少（`.url`、`.website`、某些文档格式），需要对着清单逐项验证。
- **旧客户端存量**：OneNote for Windows 10 结束后，仍在运行的环境是否收到同一策略，缺少厂商明确说明（未验证）。
- **检测侧的「对象哈希」路线**：绕过 UI 直接解析 FileDataStoreObject 取哈希，能在不打开 OneNote 的前提下做家族聚类；需要一批真实样本建立基线。

## 参考来源

- [Microsoft Open Specifications · Office File Formats](https://learn.microsoft.com/en-us/openspecs/office_file_formats/) （访问于 2026-12-14）
- [Microsoft Learn · Attachment Manager](https://learn.microsoft.com/en-us/windows/win32/secauthn/attachment-manager) （访问于 2026-12-14）
- [Microsoft Learn · Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Microsoft Learn · Application Control](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/) （访问于 2026-12-14）
- [MITRE ATT&CK · T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) （访问于 2026-12-14）
- [MITRE ATT&CK · T1566 Phishing](https://attack.mitre.org/techniques/T1566/) （访问于 2026-12-14）
- [YARA 官方文档](https://yara.readthedocs.io/en/stable/) （访问于 2026-12-14）
- [7-Zip 官网](https://www.7-zip.org/) （访问于 2026-12-14）
- [Volatility 3 文档](https://volatility3.readthedocs.io/en/latest/) （访问于 2026-12-14）
