---
title: "CTF Reverse - library-ms 与 website 投递"
categories: ["reverse"]
topics:
  - ".library-ms 的 XML 结构与库语义"
  - ".website 的 INI 结构与关联行为"
  - "Explorer 解析链与远程访问"
  - "与 LNK/URL 的差异与选型"
  - "检测面与默认打开行为"
signals:
  - "附件为 .library-ms、.searchConnector-ms 或 .website"
  - ".library-ms 是 XML 且含 searchConnectorDescription 指向远程路径"
  - ".website 是纯文本且含 [InternetShortcut] 与 URL="
  - "双击后资源管理器把远程位置加入「库」并直接打开窗口"
  - "explorer.exe 发起 445/443 连接或触发 WebDAV 认证提示"
  - "打开 .website 后默认浏览器跳到陌生域名或本地 file:// 路径"
  - "文件图标被伪装成文件夹、PDF 或盘符"
  - "打开时出现「此位置可能不安全」类安全警告"
load_when: "收到 .library-ms/.website 附件、Explorer 打开后出现远程库或跳转浏览器，需要判断能否二次落地与如何检测时加载本文"
---

# CTF Reverse - library-ms 与 website 投递

> **适用版本**：Windows 11 24H2 (10.0.26100)、Windows 10 22H2 (19045)；Explorer 库功能与 WebClient（WebDAV）服务；.website 关联由默认浏览器接管
> **最后更新**：2026-12-14
> **覆盖**：`.library-ms`/`.searchConnector-ms` 的 XML 结构与库语义、`.website` 的 INI 结构、Explorer 的解析与网络访问链、与 LNK/URL 的差异、检测点；不覆盖库索引数据库（Windows.edb）被篡改的路径
> **参考**：Microsoft Learn Windows Shell 与 Windows Search 文档、RFC 4918（WebDAV）、MITRE ATT&CK T1187/T1021.002/T1204.002
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 的分工是——该文覆盖 ISO/IMG/VHD/LNK/CHM 等容器的总体编排，本文只讲「库定义 / 网站快捷方式」这两类文本容器；`search-ms:` 协议与 `.search-ms` 查询结构在 `knowledge/reverse-search-ms-delivery.md`，本文只在对照时一句话带过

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

`.library-ms`/`.website` 的共同点是「纯文本、无执行引擎、靠 Explorer 或浏览器解释」。下面按「看到 → 意味着 → 下一步」展开。

- **看到** 附件是 `.library-ms` 或 `.searchConnector-ms`，`file` 报 XML。
  **意味着** 这是一份库/搜索连接器定义，Explorer 打开时按里面的 `url` 建立远程位置，可能触发 SMB/WebDAV 认证。
  **下一步** `xmllint --format` 打印全文，重点看 `url` 节点与命名空间。

- **看到** XML 根元素是 `libraryDescription`，含 `searchConnectorDescriptionList`。
  **意味着** 它是「库定义」：双击会把远程位置加进用户的库列表并打开窗口，而不是直接执行任何程序。
  **下一步** 记录 `<name>`（显示名）与 `<iconReference>`（图标伪装点）。

- **看到** 附件扩展名是 `.website`，内容是三五行 INI 文本。
  **意味着** 它不是可执行文件，只是「网站快捷方式」；双击交给默认浏览器，落点由 `URL=` 决定。
  **下一步** `cat` 出来逐行看，注意是否有 `IconFile=` 伪装与 `file://` 本地跳转。

- **看到** `.website` 的 `[InternetShortcut]` 段里 `URL=` 指向 `https://` 陌生域名。
  **意味着** 第二跳在浏览器里，可能是一次钓鱼页或直接的文件下载；`search-ms` 与 `.library-ms` 都不是这个形态。
  **下一步** 用 `curl -I` 取响应头看 `Content-Type`/`Content-Disposition`，别在浏览器里直接点。

- **看到** 双击后资源管理器侧栏多了一个库，窗口里是远程目录。
  **意味着** 解析链已走到「建立远程视图」，下一步取决于用户是否双击其中的文件。
  **下一步** 盯 `explorer.exe` 的网络连接（Sysmon 3）与 `WebClient` 服务状态。

- **看到** 路径里出现 `\\host@SSL\DavWWWRoot`。
  **意味着** 走 WebDAV over 443，通常是为了绕开被封的 445；需要目标启用 WebClient。
  **下一步** `Get-Service WebClient` 与 `net use \\host@SSL\DavWWWRoot` 复现连通性。

- **看到** 打开时弹「此位置可能不安全」或「打开文件 - 安全警告」。
  **意味着** MOTW/zone 判定已生效，文件来自 Internet 区；本地共享或 U 盘拷来的通常不弹。
  **下一步** 读 `Zone.Identifier` 的 `ZoneId` 与 `HostUrl`，确认来源。

- **看到** 文件图标是文件夹或 PDF，属性里的类型却是「库」或「网站快捷方式」。
  **意味着** 图标伪装，真实类型由扩展名决定；这是纯社工点，改「显示文件扩展名」即破。
  **下一步** `Get-Item | Select-Object Extension,Length` 与资源管理器的「类型」列对照。

- **看到** 压缩包里同时有 `.library-ms` 和几个看似文档的文件。
  **意味着** 典型两跳编排：库负责把用户带到远程目录，目录里的文件负责第二跳。
  **下一步** 先把整包解出并保持目录结构，再按文件名与大小排除诱饵。

## 核心知识点

### .library-ms 的结构与库语义

`.library-ms` 是「库」的序列化定义，本质是一段带命名空间的 XML。结构上分四层：

1. **根元素** `libraryDescription`，声明库的 schema 命名空间与版本。
2. **元信息**：`name`（显示名）、`version`、`isLibraryPinned`（是否固定到导航窗格）、`iconReference`（图标，伪装用）。
3. **连接器列表** `searchConnectorDescriptionList`，一个库里可以有多个 `searchConnectorDescription`。
4. **每个连接器** 内的 `url` 指向真实位置（本地路径、UNC 或 WebDAV），`isSearchOnlyItem` 决定「只搜索」还是「也列出文件」。

最小形态：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<libraryDescription xmlns="http://schemas.microsoft.com/windows/2009/library">
  <name>@shell32.dll,-34575</name>
  <version>6</version>
  <isLibraryPinned>true</isLibraryPinned>
  <iconReference>imageres.dll,-1003</iconReference>
  <searchConnectorDescriptionList>
    <searchConnectorDescription>
      <url>\\fileserver\share\docs</url>
      <isSearchOnlyItem>false</isSearchOnlyItem>
    </searchConnectorDescription>
  </searchConnectorDescriptionList>
</libraryDescription>
```

关键语义：**库本身不执行代码**。它的价值是把「用户点开一个看起来像文件夹的东西」和「访问攻击者控制的远程位置」这两件事绑定起来。`isSearchOnlyItem=false` 时窗口会直接列目录，用户看到的是文件列表而不是搜索结果。

### .website：INI 格式的网站快捷方式

`.website` 比 `.library-ms` 更简单：一个 INI 文本，通常只有一段。

```ini
[InternetShortcut]
URL=https://example.invalid/portal
IconFile=%SystemRoot%\system32\shell32.dll
IconIndex=13
```

要点：

- 扩展名决定「用默认浏览器打开」，内容只是给 shell 读取的键值对；没有脚本引擎，也没有参数拼接。
- `URL=` 可以是 `https://`、`http://`，也可以是 `file://`；后者会让浏览器去读本地文件，是「零网络」变体的常见写法。
- `IconFile`/`IconIndex` 只影响显示，不改变行为，但足以把图标伪装成 PDF 或文件夹。
- 与 `.url` 的结构几乎相同（都用 `[InternetShortcut]`），差别在关联与显示名；`.url` 被检测得更多，`.website` 相对冷门。
- 不会自动下载：用户必须在浏览器里再点一次，或者 URL 本身指向一个直接返回文件的端点。

### Explorer 解析链：从双击到网络访问

两类文件的解析链不同，但终点都是「再要一次用户交互」：

- `.library-ms`：文件关联 → shell 读取 XML → 校验 schema → 把 `url` 加进库 → 打开 Explorer 窗口 → 对 `url` 发起网络访问（SMB 445 / WebDAV 443）→ 列目录 → 等用户双击。
- `.website`：文件关联 → shell 读 INI → 取 `URL=` → 交给默认浏览器 → 浏览器按 URL 决定（渲染页面 / 下载文件 / 打开本地文件）。

两个共同的可观测点：**`explorer.exe` 主动外连**，以及**子进程的父进程是 explorer/浏览器**。正常办公场景里 Explorer 不该在打开一个「文件夹」时向外网 445/443 发起连接，这条规则误报率很低。

### 与 LNK/URL 的差异与选型

| 维度 | `.lnk` | `.url` | `.library-ms` | `.website` |
| --- | --- | --- | --- | --- |
| 格式 | 二进制 Shell Link | INI | XML | INI |
| 能否直接执行 | 能（带参数/工作目录） | 否（只导航） | 否（建视图） | 否（导航） |
| 网络访问 | 目标是 UNC 时会 | 是 | 是（列目录） | 是（浏览器） |
| MOTW 告警 | 有 | 有 | 视版本 | 视版本 |
| 检测成熟度 | 高（规则多） | 中 | 低（冷门） | 低（冷门） |
| 适合的环节 | 首跳执行 | 首跳导航 | 把用户带到远程目录 | 把用户带到浏览器 |

选型逻辑很清楚：要「直接执行」只有 LNK 或可执行文件；要「把人带到某个地方再决定」，才轮到 `.library-ms`/`.website`。它们不是执行原语，而是**导航原语**，价值在于绕过「只看可执行扩展名」的网关，以及把判定权交给用户的一次点击。

### 时效性：当前版本窗口与失效分层

**依赖项**：Explorer 的库功能是否启用、`.website` 的默认关联是否被改、WebClient 服务状态、出口策略、MOTW/zone 判定。

**当前状态（2026-12）**：**条件可用，且以「导航/认证」为主，不以「执行」为主**。

- 可用：`.library-ms` 指向远程并让 Explorer 列目录；`.website` 指向 https 落地页或直接下载端点。
- 条件可用：WebDAV 路径（需 WebClient）、免认证的 SMB 共享、目标浏览器未拦截该域名。
- 已失效：把 `.library-ms` 当「打开即执行」——它只建视图；把 `.website` 当「自动下载」——仍要一次浏览器交互。

**失效原因分层**：

1. **shell 层**：Windows 对来自 Internet 区的库/快捷方式类文件增加安全警告；部分补丁级别下会先提示再决定是否加载远程位置（具体文案与版本相关，需逐版本验证）。
2. **关联层**：`.website` 的默认程序可被组策略改掉；企业镜像里常见「强制用记事本打开」的加固。
3. **网络层**：445 出站普遍封禁，WebDAV 的 `PROPFIND` 常被代理拦；WebClient 在基线里常被禁用。
4. **运维层**：库功能本身在企业镜像里可能被隐藏（导航窗格不显示），但不影响文件被解析。

**2024–2026 变化**：利用 `.library-ms` 做 NTLM 强制的公开讨论增多，厂商开始对「打开即外连」的库文件加提示；同时 SMB 出站封禁成为默认基线，WebDAV over 443 的相对占比上升；`.website` 这类冷门关联因规则覆盖少，仍有一定空间，但成功率高度依赖目标浏览器策略。

### 检测面与取证点

- **文件**：扩展名与真实类型不一致（`.library-ms` 里塞 exe、`.website` 改名成 `.pdf`）、`Zone.Identifier`、文件创建事件。
- **进程**：`explorer.exe` 创建子进程（尤其命令行带 UNC 路径）、浏览器进程的下载行为。
- **网络**：Explorer 的 445/80/443 外连；WebDAV 的 `PROPFIND`/`OPTIONS`；接收端的 NTLM 协商与 4624/4776。
- **服务**：`WebClient` 从「已停止」变为「正在运行」（System 日志 7036），是 WebDAV 路径的旁证。
- **注册表/配置**：库列表（`%APPDATA%\Microsoft\Windows\Libraries`）新增条目，说明库文件确实被应用过。

## 攻击链与解题流程

**Step 1 · 判型：XML 还是 INI**

**目的**：先确定解析器，两条链路的取证点完全不同。

**命令**：

```bash
file portal.website library.library-ms
head -n 5 portal.website
xmllint --format library.library-ms | head -n 30
```

**失败分支**：`xmllint` 报错但 `file` 说是 XML，多半是编码问题（UTF-16/BOM）；转码后再解析。若两者都不是，说明扩展名是伪装，回到容器识别流程。

**Step 2 · 提取落点：url 与 URL**

**目的**：拿到真正的远程地址，判断是 SMB、WebDAV 还是浏览器跳转。

**命令**：

```bash
xmllint --format library.library-ms | grep -E '<url>|<name>'
grep -Ei '^\[|^URL=|^IconFile=' portal.website
```

**失败分支**：`<url>` 为空或只有本地路径时，检查是否有多个 `searchConnectorDescription`，逐个看；若 URL 被拆成实体编码（`&#92;`），先解码再判。

**Step 3 · 复现视图与连通性**

**目的**：确认双击后到底发生什么：加入库、打开窗口、还是直接跳浏览器。

**命令**：

```powershell
Start-Process .\library.library-ms
Start-Sleep -Seconds 3
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Libraries" | Select-Object Name,CreationTime
Get-WinEvent -LogName System -MaxEvents 20 | Where-Object { $_.Id -eq 7036 -and $_.Message -match 'WebClient' }
```

**失败分支**：库列表没有新增条目时，说明 XML 校验没过（命名空间或版本字段错）；用一个最小合法样例对照，逐步加字段定位。

**Step 4 · 验证第二跳**

**目的**：确认远程目录里的文件在双击后是「告警后打开」还是「直接执行」，以及 `.website` 的浏览器落点。

**命令**：

```powershell
# .library-ms 路径：先确认目录能否列出
net use \\host\share /user:guest ""
Get-ChildItem \\host\share | Select-Object Name,Length
# .website 路径：只看响应头，不渲染
curl.exe -I --max-time 10 "https://example.invalid/portal"
```

**失败分支**：目录能列但双击报错，多半是 zone/Attachment Manager 拦截；`.website` 返回 302 到未知域名时，跟一跳确认最终落点，不要在多跳里丢证据。

**Step 5 · 检测面复核**

**目的**：把文件、进程、网络、服务四条线对齐，产出可复用规则。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
  Where-Object { $_.Id -in 1,3,11,15 } |
  Where-Object { $_.Message -match 'explorer.exe|libraries|DavWWWRoot' } |
  Select-Object TimeCreated,Id,Message | Format-List
```

**失败分支**：无 Sysmon 时退回 4688 与 System 日志 7036；只有单侧证据时，把结论标为「推断」并给出缺口。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `.library-ms` 指向 SMB | 目标可出站 445 | 列目录即触发认证 | 445 封禁即死；NTLM 泄露暴露源 IP |
| `.library-ms` 指向 WebDAV | 445 被封 | 走 443，路径带 `@SSL\DavWWWRoot` | 需 WebClient；`PROPFIND` 强特征 |
| `.searchConnector-ms` 单投 | 只想加一个搜索连接 | 比库更轻，不落库列表 | 关联更冷门，用户可能不认识 |
| `.website` 指向 https 页面 | 后续是钓鱼/下载 | 交给浏览器，Explorer 不碰网络 | 浏览器信誉拦截是主要失败点 |
| `.website` 指向 `file://` | 目标完全断网 | 零网络流量，纯本地跳转 | 只能到达本地已有文件，价值有限 |
| 图标伪装成文件夹 | 诱导双击 | `iconReference`/`IconFile` 指向系统图标 | 打开「显示扩展名」即破 |
| 压缩包 + 双扩展名 | 网关只看单层 | 解压后才暴露真实类型 | 解压工具的 zone 继承不稳定 |
| 与 `.search-ms` 组合 | 首跳被拦 | 第二跳换查询链路 | 链路变长，失败点更多 |
| 用 `.url` 替代 `.website` | 需要更高兼容性 | 结构几乎相同，关联更常见 | `.url` 规则覆盖更成熟，更易被拦 |

选型先问两件事：目标是**要执行**还是**要导航**；网络是**能出站 445**还是**只有 443**。答案决定用库还是网站快捷方式，以及指向 SMB 还是 WebDAV。

## 工具与脚本模板

- **file**：`file -k portal.website` 判真实类型；XML/INI 都会被正确识别为文本。
- **xmllint**：`xmllint --format --noout library.library-ms`，校验命名空间与结构。
- **xmlstarlet**：`sel -t -v '//*[local-name()="url"]'`，按本地名取 `url`，不受前缀影响。
- **cat / iconv**：`.website` 直接看；UTF-16 编码的先 `iconv -f UTF-16 -t UTF-8`。
- **PowerShell Start-Process**：`Start-Process .\library.library-ms`，最快复现，但要在隔离机里跑。
- **net use**：`net use \\host\share` 与 `\\host@SSL\DavWWWRoot`，先验证可达性再谈解析。
- **curl**：`curl -I` 只看响应头，避免浏览器渲染；对 `.website` 的落点尤其重要。
- **Get-Service WebClient**：判断 WebDAV 路径是否可行；`Start-Service WebClient` 可临时拉起做复现。
- **Sysmon**：EventID 3（explorer 外连）、1（子进程）、11（库文件落盘）、15（MOTW）。
- **Get-WinEvent**：System 日志 7036 抓 WebClient 启停；Security 4688 抓子进程命令行。
- **Procmon**：过滤 `explorer.exe` + `Path contains Libraries`，看库文件被读取的时序。
- **YARA**：对 `.library-ms` 写 `libraryDescription` + 远程 `url` 的组合规则，比关键字稳。

下面这个脚本只做体检：解析两类文件、打印落点、给出网络类型与风险标记。

```python
#!/usr/bin/env python3
"""libms_triage.py —— .library-ms / .website 体检（只解析，不打开）"""
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

UNC_RE = re.compile(r"^\\\\[^\\]+\\")
WEBDAV_RE = re.compile(r"^\\\\[^\\]+@(SSL|80)\\DavWWWRoot", re.I)


def classify(target: str) -> str:
    if WEBDAV_RE.match(target):
        return "WebDAV(443/80)，需 WebClient 服务"
    if UNC_RE.match(target):
        return "SMB(445)，可能触发 NTLM 认证"
    if target.startswith("file:") or re.match(r"^[A-Za-z]:\\", target):
        return "本地路径，无网络落点"
    if target.startswith(("http://", "https://")):
        return "浏览器跳转，需再看响应头"
    return "未知形态，需人工确认"


def triage_library(path: Path) -> None:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        print(f"[!] XML 解析失败：{exc}（可能编码不是 UTF-8）")
        return
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "name" and node.text:
            print(f"    name = {node.text.strip()}")
        if tag == "iconReference" and node.text:
            print(f"    icon = {node.text.strip()}")
        if tag == "url" and node.text:
            target = node.text.strip()
            print(f"[!] url  = {target}")
            print(f"[!] 类型 = {classify(target)}")


def triage_website(path: Path) -> None:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.lower() in {"url", "iconfile", "iconindex"}:
            print(f"    {key:9} = {value.strip()}")
            if key.lower() == "url":
                print(f"[!] 落点 = {classify(value.strip())}")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("用法: python3 libms_triage.py <file.library-ms|file.website>")
    path = Path(sys.argv[1])
    print(f"[*] {path.name}，{path.stat().st_size} 字节")
    print("[*] 结论：该文件本身不执行代码，只会建立视图或跳转浏览器")
    if path.suffix.lower() in {".library-ms", ".searchconnector-ms"}:
        triage_library(path)
    else:
        triage_website(path)


if __name__ == "__main__":
    main()
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 双击后什么都没发生 | XML 命名空间或版本字段不合法，shell 静默丢弃 | 用最小合法样例逐步加字段；`xmllint` 先过一遍 |
| 库窗口打开但目录为空 | `url` 指向的共享需要认证，shell 没带凭据 | 先 `net use` 手工挂载并输入凭据，再重开 |
| `.website` 用记事本打开了 | 目标镜像改了 `.website` 关联 | `assoc .website` 与 `ftype` 查看当前关联 |
| 认为 `.library-ms` 能执行程序 | 它只建库/视图，执行发生在用户双击远程文件之后 | 复现时盯 explorer 的子进程，没有就是没落地 |
| 445 不通就判样本无效 | 可能是 WebDAV 路径，端口在 443 | 看 `url` 是否带 `@SSL\DavWWWRoot`；`Get-Service WebClient` |
| 图标看着像 PDF 但打不开 | 图标只是 `iconReference`，真实类型由扩展名决定 | 开「显示文件扩展名」；`Get-Item | Select Extension` |
| 规则误报正常库文件 | 企业本来就会部署指向文件服务器的 `.library-ms` | 把「远程域不属于企业命名空间」作为附加条件 |
| 从压缩包解出后告警消失 | zone 未继承，MOTW 丢失 | `Get-Content -Stream Zone.Identifier` 为空即证实 |

验证纪律：把「文件本身能否执行」和「打开后能否到达远程」分开写结论。这两件事在 `.library-ms`/`.website` 上是分离的，混着写会把导航原语误当成执行原语。

## 进阶方向

- **库功能的版本差异**：Windows 11 默认隐藏「库」导航项但文件仍可解析，具体哪些构建上会弹窗、哪些静默，缺少公开对照（未验证）。
- **`.website` 的关联加固**：企业镜像常用组策略改默认程序，改掉后攻击面直接归零；这类配置的实际分布没有数据。
- **XML 校验的宽松度**：shell 对未知命名空间、缺字段、多余字段的容忍度，决定能否用「最小可用库文件」减小体积与特征。
- **与 `.search-ms` 的先后顺序**：哪一类在目标环境更不容易被拦，需要同一环境下对比测试（本文与 `knowledge/reverse-search-ms-delivery.md` 各覆盖一半）。

## 参考来源

- [Microsoft Learn · Windows Shell 文档](https://learn.microsoft.com/en-us/windows/win32/shell/) （访问于 2026-12-14）
- [Microsoft Learn · Windows Search 文档](https://learn.microsoft.com/en-us/windows/win32/search/) （访问于 2026-12-14）
- [RFC 4918 · HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV)](https://www.rfc-editor.org/rfc/rfc4918) （访问于 2026-12-14）
- [MITRE ATT&CK · T1187 Forced Authentication](https://attack.mitre.org/techniques/T1187/) （访问于 2026-12-14）
- [MITRE ATT&CK · T1021.002 SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) （访问于 2026-12-14）
- [MITRE ATT&CK · T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) （访问于 2026-12-14）
- [Microsoft Learn · Attachment Manager](https://learn.microsoft.com/en-us/windows/win32/secauthn/attachment-manager) （访问于 2026-12-14）
- [Microsoft Learn · Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [libxml2 / xmllint 文档](https://xmlsoft.org/) （访问于 2026-12-14）
