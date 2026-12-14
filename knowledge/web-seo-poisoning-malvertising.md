---
title: CTF Web - SEO 投毒与恶意广告
categories: ["web"]
topics: ["SEO 投毒", "恶意广告", "cloaking", "仿冒下载站", "MSI 投递", "域名画像"]
signals: ["搜索结果首页出现与关键词高度匹配的新注册域名", "广告位域名与品牌官网不一致但标题含品牌名", "同一 URL 对搜索引擎爬虫与普通浏览器返回不同内容", "落地页经多个短链或联盟跳转后才到下载页", "下载的 MSI/EXE 无有效 Authenticode 签名或签名主体与厂商不符", "安装包释放到 %TEMP% 后由 msiexec 启动子进程", "WHOIS 显示域名注册不足 90 天且开启隐私保护", "证书为 DV 且缺少 CAA/EV 等品牌侧配置"]
load_when: "分析 SEO 投毒、搜索广告钓鱼、仿冒下载站与恶意安装包投递，或需要对域名年龄、证书、签名和落地页 cloaking 做取证时加载"
---

# CTF Web - SEO 投毒与恶意广告

> **适用版本**：Google/Bing 搜索与广告生态（2024–2026）、Chrome/Edge 的 SmartScreen 与下载信誉、Windows 10/11 的 MSI/EXE 安装链。
> **最后更新**：2026-12-14
> **覆盖**：SEO 投毒的关键词与排名机制、malvertising 投放链、cloaking 判定、仿冒下载站页面结构、MSI/EXE 落地与签名对账、域名画像与终端取证。
> **参考**：MITRE ATT&CK T1608.006/T1189/T1583.001、Microsoft Sysinternals sigcheck 文档、Google Ads Transparency Center、urlscan 与 VirusTotal 公开资料。
> **边界**：与 `knowledge/web-fake-update-sites.md` 的分工：该文讲假更新站本身，本文讲「如何把流量骗到落地点」的搜索/广告投放链与域名画像。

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

SEO 投毒与恶意广告的共同点是「流量入口看起来完全合法」：搜索结果页、广告位、品牌词都是用户信任的界面。Triage 要把「排名/广告 → 落地页 → 下载件 → 安装行为」四段拆开，每段单独取证。

1. **排名异常**：品牌词或高频软件词的首页出现陌生域名，标题堆砌关键词但站点没有品牌备案信息 → 指向 SEO 投毒。
2. **广告标识**：结果上方有「赞助/Ad」标记，点击后跳到与显示域名不同的站点 → 指向 malvertising 的展示域与落地域分离。
3. **域名年龄**：WHOIS `Creation Date` 在 90 天内、注册商廉价、隐私保护全开 → 指向一次性投放基础设施；老域名被购买同样可疑。
4. **证书画像**：DV 证书、Let's Encrypt/ZeroSSL 签发、SAN 只含单个仿冒域、证书有效期 90 天 → 指向批量建站，不能单独定性。
5. **Cloaking**：同一 URL 用 Googlebot UA 返回正常文章，用桌面 Chrome UA 返回下载页；或对非目标国家返回 404 → 指向服务端按 UA/geo 分流。
6. **跳转链**：落地页 302 到短链、再 302 到对象存储、最后到 MSI 下载 → 指向多层规避，URL 信誉只看第一跳。
7. **页面结构**：仿冒下载站有「Download for Windows」大按钮、版本号、假的用户评论与病毒扫描徽章，但没有官方版权/备案信息 → 指向仿冒软件站。
8. **下载件**：`Get-AuthenticodeSignature` 返回 `NotSigned`，或签名主体是陌生公司、证书已吊销 → 指向未签名/盗签安装包。
9. **安装行为**：`msiexec.exe /i` 从 `%TEMP%` 或 `%APPDATA%` 加载 MSI，安装后启动 `powershell.exe`/`rundll32.exe` 子进程 → 指向安装包内嵌恶意动作。
10. **搜索广告账户**：广告主显示名与品牌一致但点击后进入仿冒域，或广告来自被盗的合法代理商账户 → 指向账户接管型投放。
11. **AI 搜索摘要**：对话式搜索引用陌生站点作为「官方下载」来源 → 指向 2025–2026 的 LLM 检索投毒，需核对引用源。
12. **终端侧**：浏览器下载记录含 `Zone.Identifier` 标记 `ZoneId=3`，文件哈希每次下载不同 → 指向服务端按请求生成变体。

## 核心知识点

### 搜索排名与广告位为什么可信

搜索引擎的排序信号包括域名权重、外链、内容相关性、点击行为和页面体验；广告位则经过平台审核与账户信誉。攻击者要做的不是「黑掉搜索」，而是让一个看起来正常的站点在短时间内获得足够相关性：买过期老域名、批量外链、关键词堆砌、把内容伪装成教程/对比页。

用户看到的是「搜索第一页」和「赞助」标签，这两层信任被转移到落地页；真正的恶意行为发生在下载按钮之后，搜索平台很难对每个安装包做动态沙箱。

### Cloaking：给爬虫和沙箱看另一张脸

Cloaking 是 SEO 投毒的核心规避手段，常见判据组合：

- `User-Agent` 含 `Googlebot`/`Bingbot` → 返回正常文章；桌面浏览器 → 返回仿冒下载页。
- 请求来自云厂商/安全公司 ASN → 返回 404 或空白页；住宅 IP → 正常投放。
- `Referer` 为空或来自搜索引擎 → 展示落地页；直接访问 → 跳转官网。
- `Accept-Language` 非目标语言 → 返回通用内容，降低被异地研究者发现的概率。
- 首次访问设置 cookie，二次访问才展示下载按钮，绕过单次抓取的沙箱。

检测 cloaking 必须用多组 UA/IP/语言做对照，单次截图没有意义。

### 落地件：MSI/EXE 与签名对账

- **Authenticode**：`Get-AuthenticodeSignature` 看 `Status`、`SignerCertificate.Subject`、`TimeStamperCertificate`；`NotSigned`、`HashMismatch`、`UnknownError` 都是红旗。
- **签名主体**：合法厂商签名应与企业名一致；盗签常见「签名有效但主体是某小型软件公司」，需与官网核对。
- **证书吊销**：`sigcheck -a -h` 或 `osslsigncode verify` 可查吊销链；吊销后签名仍显示有效但验证失败。
- **MSI 内部**：用 `msiexec /a` 管理安装解包，或用 `7z l` 查看 `CustomAction`、`Binary` 表；恶意动作常藏在自定义动作与内嵌 DLL。
- **释放路径**：`%TEMP%`、`%APPDATA%`、`C:\ProgramData` 下的随机目录是常见二阶段落点。
- **哈希漂移**：同一 URL 多次下载得到不同 SHA256，说明服务端按请求生成载荷，静态哈希 IOC 会失效。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 搜索引擎 SEO 投毒 | 长期存在 | 关键词可被索引、站点可排名 | 可用，2026 年仍活跃 |
| 搜索广告 malvertising | 长期存在 | 广告账户过审或被盗 | 条件可用，平台审核与账户校验加强 |
| UA/geo/referer cloaking | 长期存在 | 攻击者可控服务端 | 可用，仍是主要规避手段 |
| 仿冒下载站 + MSI 落地 | 2023–2026 | 用户主动下载并安装 | 可用，MSI 仍绕过部分应用白名单 |
| 盗用/购买代码签名证书 | 长期存在 | 证书未吊销、主体未被标记 | 条件可用，吊销与信誉拦截生效 |
| 无签名 EXE 直接运行 | 长期存在 | 用户点「仍要运行」 | 已失效为主，SmartScreen 默认拦截 |
| 被盗广告代理商账户投放 | 2024 起增多 | 账户有历史信誉 | 条件可用，需看广告主验证状态 |
| AI 搜索/LLM 引用投毒 | 2025–2026 | 内容被检索并摘要 | 条件可用，以版本窗口为准 |

### 域名画像：年龄、证书、权重与历史

单看域名年龄会误判：新注册域名既可能是钓鱼，也可能是正常新站；老域名既可能是品牌站，也可能是被收购的过期站。有效画像是多维组合：

- WHOIS：注册时间、注册商、隐私保护、姓名服务器是否与站群共用。
- DNS：A/AAAA 记录是否落在廉价 VPS/云函数，MX 是否缺失，TTL 是否异常短。
- 证书：CT 日志中的签发频率、SAN 数量、是否与品牌词高度相似。
- 历史：Wayback Machine 快照是否从正常博客突然变成下载站。
- 权重：新域名却有大量外链，或外链来自垃圾站群，指向人为刷权重。

### 残留证据/检测点：从点击到安装的七段

1. 浏览器历史中的搜索结果 URL（含 `q=` 参数）与广告点击 ID（`gclid`/`msclkid`）。
2. 落地页 302 链与 `Referer`，代理日志可按时间窗还原。
3. 下载目录中的文件与 `Zone.Identifier` ADS（`ZoneId=3` 表示来自 Internet）。
4. 文件 SHA256 与 Authenticode 状态、签名主体、时间戳。
5. `%TEMP%`/`%APPDATA%` 下安装释放目录的创建时间与文件名。
6. 4688/Sysmon 1 中 `msiexec.exe` 的父进程与命令行参数。
7. DNS 缓存、Sysmon 22 或防火墙日志中的二阶段域名。

## 攻击链与解题流程

### Step 1 关键词地形与结果采集

**目的**：确认目标关键词的搜索结果与广告位是否存在仿冒域名，建立「官方域 vs 可疑域」清单。

```powershell
# 只读抓取搜索结果页，提取结果链接与标题（仅用于自有研究环境）
$q = [uri]::EscapeDataString("example software download")
(Invoke-WebRequest "https://www.bing.com/search?q=$q" -UserAgent "Mozilla/5.0").Links |
  Where-Object href -match "^https?://" |
  Select-Object -First 30 href, innerText
```

**失败分支**：搜索页返回验证码或空结果，改用官方搜索 API、Google Ads Transparency Center 或手工检索；不要用高频脚本请求，避免 IP 被临时封禁。

### Step 2 复现 cloaking 分流

**目的**：验证同一 URL 对不同 UA/来源返回不同内容，确定服务端分流逻辑。

```nginx
# 自有靶场的 cloaking 复现：按 UA 返回不同根目录
map $http_user_agent $site_root {
    default                 /var/www/lure;
    "~*Googlebot|Bingbot"   /var/www/decoy;
    "~*curl|python"         /var/www/empty;
}
server {
    listen 80;
    server_name lab.example.test;
    root $site_root;
}
```

**失败分支**：两种 UA 返回内容一致，说明 cloaking 依赖 IP/geo/Referer 而非 UA；继续叠加 `X-Forwarded-For`、`Accept-Language`、`Referer` 三个变量做矩阵测试。

### Step 3 广告位与跳转链观察

**目的**：把广告展示域、点击跳转域、最终落地域分开记录，识别「展示域可信、落地域可疑」的分离。

```bash
# 只读跟随广告落地链，记录每一跳
curl -sIL --max-redirs 8 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" \
  "https://ad.example.test/click?gclid=TEST" | grep -Ei "^(HTTP/|location:|content-type:)"
```

**失败分支**：链路在某一跳返回 403 或空白，通常是目标地区/设备过滤；改用移动 UA、目标语言与住宅出口重试，并在 urlscan 里对比快照。

### Step 4 安装包签名与内容对账

**目的**：判断下载件是否签名、签名主体是否与厂商一致、证书是否吊销，以及安装包内是否含可疑自定义动作。

```powershell
# 只读检查签名、哈希与 Zone.Identifier
$f = "$env:USERPROFILE\Downloads\setup.msi"
Get-AuthenticodeSignature $f | Format-List Status, StatusMessage, SignerCertificate
Get-FileHash $f -Algorithm SHA256
Get-Item $f -Stream Zone.Identifier -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Stream
```

```powershell
# 用 sigcheck 查看签名链与吊销状态（Sysinternals，只读）
sigcheck.exe -a -h -nobanner "$env:USERPROFILE\Downloads\setup.msi"
```

**失败分支**：`Get-AuthenticodeSignature` 报 `HashMismatch`，说明文件在签名后被修改；优先按恶意处理，并保留原始文件与下载 URL，不要重新下载覆盖证据。

### Step 5 终端安装行为与时间线

**目的**：把下载、安装、子进程、外联串成时间线，确认安装包是否执行了额外动作。

```powershell
# 只读查询最近的 msiexec 进程与网络事件
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-24)} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'msiexec|powershell|rundll32' } |
  Select-Object TimeCreated, @{n='Cmd';e={($_.Message -split "`n")[0]}}
```

**失败分支**：4688 未开启，改用 Sysmon 1/11、EDR 进程树与 `%TEMP%` 文件时间；若安装包已清理，查 Prefetch 与 Amcache 的 `msiexec` 记录。

## 常见变体与绕过

1. **黑帽 SEO 站群**：批量注册域名、互相外链、堆关键词；差异是站点内容多为采集/拼接，检测点是外链网络与 WHOIS 批量注册。
2. **搜索广告 malvertising**：买品牌词广告，展示域与落地域分离；差异是结果带「赞助」标记，检测点是广告主验证状态与落地域不一致。
3. **仿冒官网 typosquatting**：域名与品牌差一个字符或用连字符；差异是页面高度仿制官网，检测点是域名编辑距离与证书 SAN。
4. **假破解/激活工具**：以「免费激活」为诱饵，安装包捆绑下载器；差异是页面强调「无需购买」，检测点是 MSI 内的下载器与计划任务。
5. **假驱动/BIOS 更新**：仿主板/显卡厂商支持页，提供「自动检测工具」；差异是页面要求先装检测器，检测点是驱动签名与厂商名不符。
6. **假包管理器源**：仿 Chocolatey/Homebrew 的安装命令或镜像站，替换脚本；差异是命令行从非官方域拉脚本。
7. **GitHub/开源仓库投毒**：README 里的「快速安装」指向仿冒 release；差异是 release 资产签名缺失，检测点是仓库 star 数与下载域不一致。
8. **视频教程描述投毒**：教程视频下方放「下载地址」，链接到仿冒站；差异是视频本身正常，检测点是描述链接与官网不一致。
9. **浏览器扩展商店 SEO**：同名扩展抢占搜索结果，请求过量权限；差异是扩展 ID 与官方不一致，检测点是权限清单与更新域名。
10. **AI 搜索/LLM 引用投毒**：用结构化内容让 LLM 把仿冒站总结为「官方下载」；差异是引用源陌生，检测点是引用 URL 的域名年龄与页面结构。
11. **论坛/问答寄生 SEO**：在 Stack Overflow/Reddit/知乎回答里放「修复工具」链接；差异是回答者新账号、链接短链化。
12. **广告 + 二维码**：广告创意只放二维码，扫码进入移动端仿冒站，绕开桌面端落地页检测。

## 工具与脚本模板

| 工具 | 用途 | 读写属性 | 关键参数 |
| --- | --- | --- | --- |
| 搜索引擎高级语法 | 定位仿冒域与索引异常 | 只读 | `site:`、`intitle:`、`inurl:` |
| Google Ads Transparency Center | 查广告主与创意历史 | 只读 | 广告主名/域名 |
| urlscan.io | 多 UA 页面快照与跳转链 | 只读 | 提交 URL 看 Requests |
| VirusTotal | 域名/文件信誉 | 只读 | URL、Relations |
| ANY.RUN | 安装包动态行为 | 只读（沙箱） | 交互式分析 |
| sigcheck | 签名链、吊销、熵 | 只读 | `-a -h -nobanner` |
| Get-AuthenticodeSignature | 本机签名校验 | 只读 | `Status`、`SignerCertificate` |
| osslsigncode | 跨平台签名验证 | 只读 | `verify -in` |
| whois/dig | 注册信息与 DNS 画像 | 只读 | `Creation Date`、A/MX |
| crt.sh | 证书透明日志 | 只读 | `?q=%.example.test` |
| Wappalyzer | 站点技术栈与建站模板 | 只读 | 浏览器扩展 |
| Procmon/Sysmon | 安装过程文件与进程 | 只读（采集） | Process Monitor 过滤器 |

下面脚本只读取本地保存的两个 HTML 快照，比较不同 UA 下的内容差异，不发起网络请求：

```python
#!/usr/bin/env python3
# landing_diff.py —— 只读比较两份落地页快照，识别 cloaking 与仿冒结构
import hashlib
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

class Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.iframes, self.metas, self.text = [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])
        if tag == "meta":
            self.metas.append(a)

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())

def summarize(path: Path) -> dict:
    raw = path.read_text(errors="ignore")
    p = Collector()
    p.feed(raw)
    text = " ".join(p.text)
    return {
        "sha256": hashlib.sha256(raw.encode()).hexdigest()[:16],
        "bytes": len(raw),
        "text_chars": len(text),
        "scripts": sorted(set(p.scripts))[:10],
        "iframes": sorted(set(p.iframes))[:10],
        "meta_refresh": [m.get("content") for m in p.metas if m.get("http-equiv", "").lower() == "refresh"],
        "download_words": len(re.findall(r"download|install|setup|free", text, re.I)),
    }

def main(a: str, b: str) -> int:
    left, right = summarize(Path(a)), summarize(Path(b))
    keys = ["sha256", "bytes", "text_chars", "download_words"]
    print(f"{'字段':<14}{'快照A':<18}{'快照B':<18}")
    for k in keys:
        print(f"{k:<14}{str(left[k]):<18}{str(right[k]):<18}")
    for k in ("scripts", "iframes", "meta_refresh"):
        print(f"\n[{k}] A={left[k]}\n[{k}] B={right[k]}")
    print("\n[判定] 字节/文本/关键词差异显著时，优先怀疑 cloaking 或仿冒落地页")
    return 0

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("用法: python landing_diff.py a.html b.html")
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
```

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 新注册域名一律判恶意 | 正常新站也常见 | 结合内容、外链、证书与下载行为综合判断 |
| DV 证书一定是钓鱼 | 大量正常站点用 DV | 看域名与品牌的关系、页面内容与下载件 |
| 有有效签名就安全 | 盗签、吊销、签名后篡改都存在 | `sigcheck -a -h` 看主体与吊销，核对哈希 |
| 搜索排名第一就可信 | SEO 投毒正是刷排名 | 对比官网域名、备案、WHOIS 与证书 |
| 广告过审就安全 | 账户被盗/代理投放可绕过审核 | 查广告主验证状态与落地域 |
| 只看落地页不看下载件 | 恶意行为在安装包内 | 下载后做签名、哈希、沙箱分析 |
| 只记录文件哈希 | 服务端可按请求生成变体 | 多次下载比较哈希与文件大小 |
| SmartScreen 没拦就安全 | 信誉可被刷、用户可点「仍要运行」 | 查 `Zone.Identifier` 与签名状态 |
| 单次抓取就判断 cloaking | 分流依赖 UA/IP/geo/cookie | 多组 UA、地区、语言做矩阵对比 |

## 进阶方向

- 建立品牌词监控：对核心关键词的搜索结果与广告位做每日快照，自动发现新域名。
- 研究广告账户接管检测：从 `gclid` 到落地域的映射与广告主验证状态。
- 分析 MSI CustomAction 与内嵌 DLL 的静态特征，补充签名对账流程。
- 跟踪 AI 搜索引用投毒，评估 LLM 摘要对仿冒站的放大效应。
- 构建域名画像评分模型：年龄、证书、DNS、Wayback、外链网络多特征融合。
- 对比各浏览器 SmartScreen/下载信誉的拦截差异，维护版本矩阵。

## 参考来源

1. [MITRE ATT&CK, "T1608.006 Resource Development SEO Poisoning"，](https://attack.mitre.org/techniques/T1608/006/)（访问于 2026-12-14）
2. [MITRE ATT&CK, "T1189 Drive-by Compromise"，](https://attack.mitre.org/techniques/T1189/)（访问于 2026-12-14）
3. [MITRE ATT&CK, "T1583.001 Acquire Infrastructure Domains"，](https://attack.mitre.org/techniques/T1583/001/)（访问于 2026-12-14）
4. [Microsoft Learn, "Sigcheck Sysinternals"，](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck)（访问于 2026-12-14）
5. [Google Ads Transparency Center，](https://adstransparency.google.com/)（访问于 2026-12-14）
6. [VirusTotal，](https://www.virustotal.com/)（访问于 2026-12-14）
7. [urlscan.io，](https://urlscan.io/)（访问于 2026-12-14）
8. [Microsoft Learn, "Microsoft Defender SmartScreen"，](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/)（访问于 2026-12-14）
