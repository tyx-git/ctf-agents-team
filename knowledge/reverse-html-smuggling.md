---
title: "CTF Reverse - HTML Smuggling 浏览器侧落地"
categories: ["reverse"]
topics:
  - "Blob 与 createObjectURL 下载原语"
  - "base64 分片与字节流还原"
  - "MOTW 与 SmartScreen 拦截点"
  - "邮件网关与代理的内容检查边界"
  - "页面 JS 特征与下载链检测"
signals:
  - "HTML 中出现 new Blob、URL.createObjectURL、a.download 三件套"
  - "页面里有大段 base64 字符串与 atob 解码循环"
  - "下载由浏览器进程发起，文件名与页面主题不符，且响应无 Content-Disposition"
  - "邮件网关判定附件为纯 HTML，落地却是可执行文件或归档"
  - "下载文件带 Zone.Identifier 且 ZoneId=3，HostUrl 指向陌生站点"
  - "页面托管在免费空间或被入侵站点，JS 高度混淆并含自动点击"
  - "同一页面在沙箱中产生多个下载，或触发浏览器自动下载拦截"
load_when: "当邮件或网页只交付 HTML、却出现浏览器侧生成文件的行为，或需要判断 HTML Smuggling 在当前浏览器与网关策略下是否仍能落地、会留下哪些 MOTW 与下载链证据时加载本文。"
---

# CTF Reverse - HTML Smuggling 浏览器侧落地

> **适用版本**：Chrome/Edge 2025 稳定版、Firefox 2025 稳定版；Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100)，MOTW 与 SmartScreen 行为按构建复测
> **最后更新**：2026-12-14
> **覆盖**：覆盖 Blob/objectURL 下载原语、base64 分片还原、MOTW 与 SmartScreen 的实际拦截点、网关可见性；不覆盖浏览器 0day、扩展滥用与完整投递运营
> **参考**：MDN Web API 文档、MITRE ATT&CK T1027.006、Microsoft Edge SmartScreen 文档、Sysmon 文档
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 分工——该文负责 Windows 容器与投递载体的通用分析，本文只讲浏览器侧「HTML 生成文件」这一原语与其检测面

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

HTML Smuggling 的特征不在网络层「下载了什么」，而在「谁生成了文件」：浏览器进程自己把内存里的字节写成磁盘文件，网关只看到一份 HTML。判断时先找 JS 三件套，再核对下载进程与 MOTW。

1. **看到** 页面源码含 `new Blob(`、`URL.createObjectURL(`、`.download =` → **意味着** 浏览器侧构造文件，典型 smuggling → **下一步** `grep -nE 'new Blob|createObjectURL|\.download *=|msSaveBlob' page.html`，把赋值处与文件名一起看。
2. **看到** 单个 HTML 里超过几十 KB 的 base64 常量 → **意味着** 载荷被编码进页面文本，绕过按文件类型的内容检查 → **下一步** 提取最长 base64 段，`base64 -d` 后 `file` 判类型，只做识别不执行。
3. **看到** `atob(` 出现在循环里，且对结果做 `charCodeAt`/`Uint8Array` 转换 → **意味着** 正在把文本还原为二进制 → **下一步** 在 DevTools 里对 `atob` 下断点，直接看还原后的前 16 字节与长度。
4. **看到** 下载文件的创建进程是 `chrome.exe`/`msedge.exe`/`firefox.exe` → **意味着** 文件由浏览器写入，不是邮件客户端或脚本落盘 → **下一步** Sysmon EventID 11 按 `Image` 与 `TargetFilename` 过滤，确认父进程链。
5. **看到** 文件带 `Zone.Identifier` 且 `ZoneId=3`、`HostUrl` 是陌生域名 → **意味着** 走了浏览器下载路径并打上 MOTW → **下一步** `Get-Content -Path .\x.bin -Stream Zone.Identifier` 读 ADS 原文。
6. **看到** 邮件网关记录「附件为 text/html」但终端出现新 exe/zip → **意味着** 网关只检查了 HTML 文本，没有渲染 JS → **下一步** 对齐邮件投递时间与浏览器下载时间，确认因果链。
7. **看到** 页面在免费托管、被入侵 CMS 或短链跳转后到达 → **意味着** 投递链刻意拉长以规避域名信誉 → **下一步** 取 `HostUrl` 与重定向链，记录每一跳的首次出现时间。
8. **看到** 浏览器提示「此文件不常下载」但用户仍保留 → **意味着** SmartScreen 已拦但被人工绕过 → **下一步** 查 Edge/Chrome 下载记录与 `SmartScreenEnabled` 策略值，确认是提示还是阻断。
9. **看到** 同一页面触发多次下载或被浏览器拦截自动下载 → **意味着** 分片投递或多文件落地 → **下一步** 统计下载条目数，检查是否要求用户手势才继续。

## 核心知识点

HTML Smuggling 不利用漏洞，它利用的是「浏览器有权限把任意字节写成用户文件」这一合法能力，以及网关「只看传输内容、不执行页面」的盲区。理解它要抓住三件事：字节怎么进内存、文件怎么落盘、落盘后系统怎么标记。

### 下载原语：Blob、objectURL 与 download 属性

最小链条只有三步：

```javascript
const blob = new Blob([bytes], { type: "application/octet-stream" });
const url  = URL.createObjectURL(blob);      // blob:https://origin/<uuid>
const a    = Object.assign(document.createElement("a"), { href: url, download: "report.pdf" });
a.click();                                    // 触发下载
URL.revokeObjectURL(url);                     // 释放，避免页面存活期间泄漏
```

关键语义与坑：

- `Blob` 接受 `BufferSource` 或字符串数组；给字符串会按 UTF-8 编码，二进制必须用 `Uint8Array`，否则高位字节被改写。
- `download` 属性只在同源、`blob:`、`data:` 下生效；跨源 URL 会被忽略并退化为导航，这是「代码没错但只是打开了文件」的常见原因。
- `objectURL` 的生命周期绑定文档，页面刷新即失效；不 `revoke` 会在页面存活期间占内存。
- 现代浏览器对「无用户手势的连续下载」有限制：首个文件可能放行，后续需要权限或用户确认；把多个文件塞进一个归档比多次下载稳。
- MIME 类型决定浏览器是「渲染」还是「下载」：`text/html` 会被当页面打开，`application/octet-stream` 才稳定触发保存。

### 编码与分片：base64 到字节流

载荷进 HTML 的方式决定体积与可检测性：

```javascript
// 分片拼接后再解码，避免单个超大字符串触发解析器/扫描器阈值
const parts = [B64_1, B64_2, B64_3];
const bin = atob(parts.join(""));
const bytes = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
```

要点：

- `atob` 返回的是「每字符一字节」的二进制字符串，不是 UTF-8 文本；要还原文本必须再走 `TextDecoder`，否则中文与高位字节全乱。
- 大文件不要一次 `atob` 整个串：字符串常驻内存会触发浏览器内存压力，分片解码后写入 `Blob` 的分片数组更稳。
- base64 体积约为原始字节的 4/3，10 MB 载荷会让 HTML 达到 13 MB 以上，邮件网关与代理更容易按体积告警。
- 也可以把分片放在多个 `<script type="text/plain">` 或注释里，再由 JS 读取 `textContent`；这改变的是静态特征，不改变落地路径。
- 另一种路径是运行时 `fetch` 远程分片再拼 `Blob`，此时页面本身很小，但会产生额外的分片请求，网络侧可见。

### MOTW 与 SmartScreen：浏览器写的标记

浏览器下载文件时会写 `Zone.Identifier` 备用数据流（ADS），这是后续所有拦截的输入：

```text
[ZoneTransfer]
ZoneId=3
HostUrl=https://example.invalid/report.html
ReferrerUrl=https://example.invalid/
```

- `ZoneId=3` 表示 Internet 区域；资源管理器打开带 MOTW 的文件会弹安全警告，Office 会进受保护视图。
- SmartScreen 依据文件哈希/签名/下载量给信誉，未知文件弹「Windows 已保护你的电脑」；Edge 另有「此文件不常下载」提示。
- MOTW 会随部分归档解压传播（取决于 Windows 构建与解压工具），这也是「压缩包里的样本仍被拦」的原因。
- 由 `curl`、脚本或邮件客户端直接落盘的文件**没有** MOTW，SmartScreen 不会按下载路径拦截——这是判断「文件到底怎么来的」的关键差异。
- 企业可用策略关闭或强制 SmartScreen；`SmartScreenEnabled` 的值决定是提示、阻断还是仅记录。

### 网关与代理为什么看不见

投递链上每一层看到的对象不同：

- **邮件网关**：看到 `text/html` 附件或链接，多数产品只做文本特征、URL 信誉与沙箱渲染；不渲染就看不到 JS 生成的字节。
- **HTTP 代理**：看到 HTML 响应体，若不做 TLS 解密连内容都看不到；即使看到，也要执行 JS 才能拿到最终文件。
- **终端 AV**：文件落盘时才扫描，此时已是真实字节，检测率取决于文件本身而非投递方式。
- **浏览器沙箱**：页面在渲染进程里跑，下载经浏览器进程写盘；沙箱不阻止「用户主动下载」这一合法动作。
- 因此有效防线通常是「渲染沙箱 + 下载内容扫描 + 应用控制」，而不是单看附件类型。

### 检测面：JS 特征、下载进程与来源链

- **静态**：`new Blob`、`createObjectURL`、`download=`、`atob`、大段 base64、`msSaveBlob`、`application/octet-stream` 组合出现。
- **动态**：浏览器进程创建可执行/归档文件；下载目录出现与页面主题不符的文件名；短时间内多次下载。
- **主机**：Sysmon EventID 11（FileCreate）与 15（FileCreateStreamHash，能抓到 `Zone.Identifier` 内容）；浏览器下载历史数据库。
- **网络**：页面来自低信誉域名、免费托管或被入侵站点；若走分片 `fetch`，会有同源或跨源的多个小请求。
- **关联**：`HostUrl` 把「文件」与「下载它的页面」绑定，是溯源投递链最直接的一条字段。

### 时效性：当前版本窗口与失效分层

- **版本窗口**：Blob/objectURL/download 三件套在 Chrome、Edge、Firefox 2025 稳定版均可用；`data:` 顶层导航自 Chrome 60 起被禁止，`data:` 触发的下载也被限制，因此现代样本基本改用 `Blob`。
- **原语仍成立**：浏览器仍允许页面在用户手势或单文件场景下把内存字节保存为文件，这条能力没有消失。
- **条件可用**：需要页面被渲染（不是被网关直接丢弃）；需要下载未被策略禁止（企业可禁下载、禁特定扩展名）；需要文件本身能过终端 AV 与 SmartScreen 信誉。
- **已失效或大幅收窄**：直接把 `data:` URI 当下载入口；无用户手势连续下载多个文件；用 `text/html` 伪装可执行文件（会被渲染而非保存）。
- **近 24 个月变化（2024–2026）**：Chrome/Edge 对自动下载与「不常下载文件」的提示更积极；Windows 11 24H2 对归档解压与 MOTW 传播的行为有调整，压缩包内文件的拦截率上升；企业侧「浏览器下载 + 应用控制」联动更常见。
- **结论**：投递原语仍可用，但「一次点击直接落地可执行文件」的成功率取决于 SmartScreen 信誉与终端策略，CTF 中应把它当「投递链的一环」而不是免杀手段。

## 攻击链与解题流程

以下流程用无害测试串验证浏览器行为，目的是复现原语与观测点，不涉及真实载荷。

### Step 1 生成测试字节并编码

**目的**：得到一份可校验的字节序列，确认编码/解码无损。

**命令**：

```bash
head -c 4096 /dev/urandom > test.bin
base64 -w0 test.bin > test.b64
sha256sum test.bin
wc -c test.bin test.b64        # 预期 b64 约为原始 4/3
```

**失败分支**：`base64 -w0` 不可用（macOS）时改用 `base64 -i test.bin -o test.b64`；哈希在解码后不一致，先检查是否混入换行或 URL 编码。

### Step 2 构造最小 HTML 验证下载

**目的**：确认 `Blob + objectURL + download` 在当前浏览器真的落盘，而不是打开预览。

**命令**：

```html
<!doctype html><meta charset="utf-8"><title>probe</title>
<script>
const b64 = "AAAA...";                       // 第 1 步产出的 base64
const bin = atob(b64);
const bytes = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
const url = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
const a = document.createElement("a");
a.href = url; a.download = "probe.bin"; a.click();
setTimeout(() => URL.revokeObjectURL(url), 5000);
</script>
```

**失败分支**：页面直接显示二进制说明 MIME 被当成文本，改 `application/octet-stream`；没有任何反应时在 DevTools Console 看是否被下载策略拦截；下载文件名变成 `download` 说明 `download` 属性被跨源忽略。

### Step 3 在隔离浏览器验证落盘与类型

**目的**：确认文件字节与源一致，排除浏览器改写。

**命令**：

```bash
ls -l ~/Downloads/probe.bin
sha256sum ~/Downloads/probe.bin test.bin   # 两者应一致
file ~/Downloads/probe.bin
```

**失败分支**：大小对但哈希不同，检查 JS 是否用了字符串拼接（UTF-8 改写高位）；文件被自动改名，检查浏览器是否对 `.bin` 有扩展名策略；下载被拦截时换 Firefox 对照，判断是浏览器策略还是系统策略。

### Step 4 检查 MOTW 与 SmartScreen 行为

**目的**：确认下载路径打上了区域标记，以及拦截发生在哪一层。

**命令**：

```powershell
Get-Content -Path .\probe.bin -Stream Zone.Identifier -ErrorAction SilentlyContinue
Get-Item .\probe.bin | Select-Object Name, Length, LastWriteTime
# 若存在 ADS，应看到 [ZoneTransfer] / ZoneId=3 / HostUrl=...
```

**失败分支**：没有 `Zone.Identifier` 说明文件不是经浏览器下载（或被策略剥离），此时 SmartScreen 不会按下载信誉拦截；有 MOTW 但双击无提示，说明 SmartScreen 被策略关闭或文件已建立信誉。

### Step 5 清理与检测验证

**目的**：确认观测点能抓到这类行为，并清理测试产物。

**命令**：

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 200 |
  Where-Object { $_.Id -in 11,15 -and $_.Message -match 'probe\.bin' } |
  Select-Object TimeCreated, Id, Message
Remove-Item .\probe.bin -Force
```

**失败分支**：Sysmon 无记录说明未安装或未配 EID 11/15；只有 EID 11 没有 15，说明 `Zone.Identifier` 未写入（不是浏览器下载）；日志被清空则改用浏览器下载历史与代理日志交叉验证。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `Blob` + `a.download` | 现代浏览器 | 最主流，字节完全在内存 | JS 三件套特征明确，静态可查 |
| `msSaveBlob` | 旧 IE/EdgeHTML | 老接口，兼容遗留环境 | 现代浏览器不支持，出现即高可疑 |
| `data:` URI 下载 | 极旧浏览器 | 无需 Blob，直接拼 URL | Chrome 60 起限制，基本失效 |
| base64 多分片 | 大载荷/规避阈值 | 单段体积小，拼接后解码 | 总体积仍大，`atob` 循环特征明显 |
| 远程分片 `fetch` + `Blob` | 页面需保持小体积 | 页面本身干净，分片另取 | 额外网络请求，分片源可被封 |
| Service Worker 缓存后下载 | 需要离线/二次触发 | 文件经 SW 构造，来源链更长 | SW 注册本身是高可疑行为 |
| SVG/HTML polyglot | 图片附件通道 | 渲染即执行，兼作图片 | SVG 内联脚本常被网关单独检查 |
| 密码保护 ZIP 内嵌 HTML | 网关不解压/不渲染 | 双层容器，绕过内容检查 | 密码需另发，用户操作步骤多 |
| ISO/IMG 容器内 HTML | 镜像挂载后本地打开 | 绕过 MOTW 传播的旧路径 | Win11 对挂载镜像策略收紧 |
| WASM 解码器 | 需要藏解码逻辑 | 解码不在 JS 层，静态难读 | WASM 模块本身是强特征 |

选择变体时先问三个问题：页面会不会被网关渲染？下载会不会被浏览器策略拦？落盘后终端 AV 与 SmartScreen 是否放行？三者任一为否，换变体只是在换检测面。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 / 用法 |
| --- | --- | --- |
| Chrome DevTools | 断点看 `atob` 输出与 `Blob` 大小 | Sources 面板、`URL.createObjectURL` 断点 |
| Edge DevTools | 对照 SmartScreen 提示与下载记录 | `edge://downloads`、`edge://policy` |
| Firefox | 交叉验证下载策略差异 | `about:downloads`、`about:config` 下载项 |
| Burp Suite | 改响应体、观察网关是否渲染 | Proxy → Repeater，关掉浏览器缓存 |
| mitmproxy | 脚本化重写 HTML 并记录请求 | `mitmdump -s rewrite.py` |
| CyberChef | 快速做 base64/hex 往返与熵分析 | `From Base64`、`Entropy` 操作 |
| Python | 生成测试页、批量算哈希 | `base64`、`hashlib`、`pathlib` |
| 7-Zip | 验证归档内 MOTW 传播 | `7z l`、`7z x` 后查 ADS |
| Sysmon | 抓文件创建与 ADS 写入 | EID 11 `FileCreate`、EID 15 `FileCreateStreamHash` |
| Process Monitor | 看浏览器写盘调用栈 | Filter `Path contains probe.bin` |
| `Get-Item -Stream` | 读 `Zone.Identifier` 原文 | `Get-Content .\x -Stream Zone.Identifier` |
| YARA | 静态匹配页面特征 | 规则命中 `createObjectURL` 与 `download=` |
| urlscan.io | 看页面实际请求与截图 | 提交 URL 后查 `dom`/`requests` |

下面的脚本生成一份无害的 HTML 测试页，并在 Windows 上检查下载文件的 MOTW；只用于验证浏览器行为。

```python
#!/usr/bin/env python3
# 用途：生成 HTML Smuggling 行为测试页（载荷为随机字节），并检查落盘文件的 MOTW
import base64
import hashlib
import os
import sys
from pathlib import Path

TEMPLATE = """<!doctype html><meta charset="utf-8"><title>probe</title>
<script>
const b64 = "{b64}";
const bin = atob(b64), bytes = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
const url = URL.createObjectURL(new Blob([bytes], {{type: "application/octet-stream"}}));
const a = document.createElement("a");
a.href = url; a.download = "{name}"; a.click();
setTimeout(() => URL.revokeObjectURL(url), 5000);
</script>
"""


def build(out_html: Path, size: int = 4096) -> bytes:
    payload = os.urandom(size)                      # 随机字节，便于比对哈希
    out_html.write_text(TEMPLATE.format(
        b64=base64.b64encode(payload).decode(), name="probe.bin"), encoding="utf-8")
    return payload


def check_motw(path: Path) -> None:
    """Windows 专用：读 Zone.Identifier，确认是否带 ZoneId=3"""
    ads = path.with_name(path.name + ":Zone.Identifier")
    if not sys.platform.startswith("win"):
        print("skip: MOTW 仅在 Windows 上有意义")
        return
    try:
        text = ads.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"no MOTW: {exc}")
        return
    print(text)
    print("zone3" if "ZoneId=3" in text else "zone!=3")


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "probe.html")
    payload = build(out)
    print(f"html={out} bytes={out.stat().st_size} sha256={hashlib.sha256(payload).hexdigest()}")
    if len(sys.argv) > 2:
        check_motw(Path(sys.argv[2]))
```

判读：生成的 HTML 体积约为载荷的 4/3；在浏览器打开后应得到与 `sha256` 一致的 `probe.bin`；若 `check_motw` 报 `no MOTW`，说明文件不是浏览器下载路径写入，后续 SmartScreen 结论不成立。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 点击后只是打开文件，没有下载 | `download` 属性被跨源忽略，或 MIME 可渲染 | 看 `a.href` 是否同源/`blob:`；把 MIME 改为 `application/octet-stream` |
| 解码后哈希不一致 | 用字符串构造 `Blob`，UTF-8 改写高位字节 | 改用 `Uint8Array` 逐字节赋值，重新比对 sha256 |
| 大文件页面卡死 | 一次性 `atob` 整个字符串，内存峰值过高 | 分片解码，观察 DevTools Memory 曲线 |
| 浏览器拦截第二次下载 | 无用户手势的连续下载策略 | 合并为单文件/归档；或在 DevTools Console 看拦截原因 |
| 文件被当网页打开 | `type` 写成 `text/html` 或缺失 | 检查 `Blob` 的 `type` 与响应 MIME，统一为二进制类型 |
| 落盘文件没有 MOTW | 不是浏览器下载（脚本/邮件客户端直接写盘） | `Get-Content -Stream Zone.Identifier`；核对创建进程 |
| 网关直接剥离 HTML 附件 | 策略禁止 `.html` 附件 | 改链接投递；确认网关是否只放行白名单扩展名 |
| 静态扫描完全没告警 | 只查文件类型/字符串，未渲染 JS | 用无头浏览器沙箱跑页面，抓下载行为与内存字节 |

## 进阶方向

1. **无头沙箱的触发条件**：不同网关对「需要渲染多久、是否允许下载」的策略差异很大，实际检出率需按产品实测，标「未验证」。
2. **MOTW 在归档解压中的传播边界**：Windows 11 24H2 对 7z/rar 的处理与第三方解压工具不同，需逐构建复测。
3. **Service Worker 构造文件的溯源**：注册与缓存过程会留下独立证据，能否稳定关联到首次访问仍需验证。
4. **浏览器下载策略的企业基线**：组策略禁用下载、按扩展名拦截、SmartScreen 强制模式三者组合后的实际拦截率，缺少公开数据。
5. **WASM 解码器的静态识别**：用 WASM 替代 JS 解码会把特征移到二进制段，YARA 规则需重新设计，效果未验证。

## 参考来源

- [MDN - Blob](https://developer.mozilla.org/en-US/docs/Web/API/Blob) （访问于 2026-12-14）
- [MDN - URL.createObjectURL](https://developer.mozilla.org/en-US/docs/Web/API/URL/createObjectURL_static) （访问于 2026-12-14）
- [MDN - HTMLAnchorElement.download](https://developer.mozilla.org/en-US/docs/Web/API/HTMLAnchorElement/download) （访问于 2026-12-14）
- [MDN - atob](https://developer.mozilla.org/en-US/docs/Web/API/atob) （访问于 2026-12-14）
- [MITRE ATT&CK T1027.006: HTML Smuggling](https://attack.mitre.org/techniques/T1027/006/) （访问于 2026-12-14）
- [Microsoft Edge SmartScreen 文档](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-security-smartscreen) （访问于 2026-12-14）
- [Sysmon 官方文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
