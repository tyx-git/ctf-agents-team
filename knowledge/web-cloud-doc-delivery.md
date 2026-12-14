---
title: CTF Web - 云文档/网盘投递
categories: ["web"]
topics: ["云文档", "网盘投递", "链接信誉滥用", "Google Docs", "Notion", "S3 预签名"]
signals: ["邮件链接域名是 docs.google.com 或 drive.google.com 等云服务", "分享链接可匿名访问且没有设置过期时间", "文档创建者与邮件发件人不一致", "文档内只有「查看文档」按钮或短链", "文档访问日志出现异常国家或多次下载", "下载响应头 Content-Disposition 为 attachment 且文件名伪装", "对象存储 URL 带 X-Amz-Signature 或 Expires 参数", "文档评论或编辑记录含外部账号"]
load_when: "分析云文档/网盘链接投递、分享权限滥用、对象存储预签名 URL，或需要从 Workspace/Purview 审计日志还原访问链时加载"
---

# CTF Web - 云文档/网盘投递

> **适用版本**：Google Workspace、Microsoft 365/SharePoint、Notion、腾讯文档、飞书、Dropbox/Box 与 S3/OSS/COS 对象存储（2023–2026 的分享与审计能力）。
> **最后更新**：2026-12-14
> **覆盖**：云文档/网盘作为信誉跳板的投递链、分享权限模型、跳转页/附件/HTML smuggling 承载、文档归属与访问审计、终端下载取证。
> **参考**：Google Workspace 审计工具文档、Microsoft Purview 审计文档、AWS S3 预签名 URL 文档、MITRE ATT&CK T1566.002/T1608.001、Notion 公开页文档。
> **边界**：与 `knowledge/web-legit-hosting-abuse.md` 的分工：该文讲 C2 承载，本文讲「投递阶段用云文档/网盘做跳板」的链接信誉滥用与文档侧审计。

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

云文档投递的判据不是「链接像不像官方」，而是「这个云链接为什么会被创建、被谁访问、访问后去了哪里」。Triage 要把邮件、文档元数据、访问日志、下载响应四块拼起来。

1. **链接域名**：`docs.google.com`、`drive.google.com`、`notion.so`、`sharepoint.com`、`1drv.ms`、`docs.qq.com` → 指向高信誉平台，网关通常直接放行。
2. **分享范围**：链接无需登录即可打开，或显示「Anyone with the link can view」→ 指向匿名分享滥用。
3. **文档归属**：文档 `Owner` 是陌生个人账号、创建时间在邮件发送前几分钟 → 指向一次性投放账号。
4. **文档内容**：只有一张「点击查看文档」的图片或按钮，正文是「Your document is ready」→ 指向跳转页而非真实文档。
5. **跳转行为**：文档内按钮指向短链、对象存储或仿冒登录页 → 指向云文档只作为第一跳。
6. **邮件头**：`From` 显示名与文档 Owner 不一致，`Reply-To` 指向免费邮箱 → 指向伪造投递。
7. **访问日志**：同一文档在短时间内被多个国家/IP 访问，或同一用户重复下载 → 指向链接被转发/扫描器与真人混合访问。
8. **下载响应**：`Content-Disposition: attachment; filename="invoice.pdf.exe"` 或 MIME 与扩展名不符 → 指向伪装附件。
9. **对象存储**：URL 带 `X-Amz-Signature`、`X-Goog-Signature`、`Expires`，且桶名随机 → 指向预签名 URL 临时托管。
10. **终端侧**：下载目录出现 `Zone.Identifier`，文件来自 `*.googleusercontent.com` 或 `*.sharepoint.com` → 指向云域名落地。
11. **评论/通知**：收到「XX 在文档中提到了你」的邮件，链接指向外部共享文档 → 指向评论通知钓鱼。
12. **二维码**：邮件正文只有二维码，扫码后打开云文档 → 指向二维码 + 云文档组合投递。

## 核心知识点

### 信誉跳板：为什么云文档链接几乎不被拦

邮件网关对云平台域名通常有白名单或高信誉评分：`google.com`、`microsoft.com`、`notion.so` 的域名年龄、证书、历史信誉都极好。攻击者不需要攻破平台，只需注册一个免费账号，创建一个公开文档，把恶意链接放在文档里。网关看到的只是「一封包含 Google Docs 链接的邮件」，点开后才是攻击者的内容。

这类投递的防御难点在于「两段式信任」：第一段是云平台域名，第二段是文档内嵌链接。只检查第一段会漏，检查第二段又需要渲染文档，成本和误报都高。

### 分享模型与权限面

- **Google Drive**：`Anyone with the link`、`Anyone in the organization`、`Restricted`；公开链接可设查看/评论/编辑，支持到期时间（部分版本）。
- **SharePoint/OneDrive**：`Anyone`、`People in organization`、`Specific people`；匿名链接可设密码与到期。
- **Notion**：页面可发布到 web，搜索引擎可索引；公开页没有登录门槛。
- **腾讯文档/飞书**：外部分享可设「任何人可查看/编辑」，部分企业租户默认关闭。
- **对象存储**：预签名 URL 在有效期内等同授权，签名参数泄露即可被任何人下载。

攻击者偏好「匿名可读 + 无到期 + 允许下载」的组合，因为这既方便受害者打开，也方便二次转发。

### 承载形态：跳转页、附件与 HTML smuggling

- **跳转页**：文档里放一个按钮/图片，链接到短链或仿冒页；文档本身没有恶意代码。
- **附件**：云盘分享一个 `.zip`/`.iso`/`.lnk`/`.url`，下载后执行；平台可能对可执行文件弹警告。
- **HTML smuggling**：把 payload 编码进 HTML/JS，浏览器下载时在本地还原成文件，绕过云盘的文件类型扫描。
- **快捷方式**：`.url`/`.lnk` 指向 UNC 路径或远程脚本，点击即触发。
- **嵌入对象**：文档嵌入 iframe/第三方图片，渲染时请求攻击者域，泄露 IP/UA。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| Google Docs/Drive 匿名分享 | 长期存在 | 分享设置为 Anyone with link | 可用，平台警告增强 |
| Notion 公开页 | 长期存在 | 页面发布到 web | 可用 |
| 腾讯文档/飞书外链 | 长期存在 | 租户允许外部分享 | 可用 |
| OneDrive/SharePoint 匿名链接 | 长期存在 | Anyone link 未被租户禁用 | 条件可用，受租户策略限制 |
| S3/OSS/COS 预签名 URL | 长期存在 | 签名未过期、桶可公网访问 | 可用 |
| HTML smuggling 经云盘 | 2023–2026 | 浏览器执行 JS 还原文件 | 条件可用，浏览器扫描增强 |
| Google Drive 直接下载 EXE | 长期存在 | 文件类型可执行 | 已失效为主，平台警告/阻断 |
| 云文档评论 @ 通知 | 2024–2026 | 文档可评论、邮件通知开启 | 可用 |

### 文档侧审计：谁创建、谁访问、谁下载

- **Google Workspace**：Admin console 的 Audit and investigation 可查 Drive 的 `view`、`download`、`change_user_access` 等事件，字段含 actor、IP、timestamp、document ID。
- **Microsoft Purview**：`SharePointFileOperation`、`FileDownloaded`、`FileAccessed`、`AnonymousLinkCreated` 等记录，可用 `Search-UnifiedAuditLog` 查询。
- **Notion**：企业版有审计日志与页面访问统计；免费版几乎无审计。
- **对象存储**：访问日志（S3 Server Access Logging/OSS 日志）记录 requester、IP、object key、status。
- **关键字段**：文档 ID、Owner、共享范围、访问者、IP、UA、Referer、下载次数。

### 残留证据/检测点：链接、文档与邮件三侧

1. 邮件里的原始链接与 `Message-ID`、`Received` 链。
2. 云文档的 document ID、Owner、创建时间、共享设置变更记录。
3. 文档访问日志中的 actor/IP/UA/事件类型（view/download）。
4. 下载响应的 `Content-Type`、`Content-Disposition`、文件名。
5. 终端 `Zone.Identifier` ADS 与下载目录时间。
6. 对象存储的 `X-Amz-Signature`/`Expires` 参数与桶名。
7. 文档内嵌链接的跳转链与最终落地域。

## 攻击链与解题流程

### Step 1 选择平台与检查分享面

**目的**：确认目标平台是否允许匿名分享、链接是否带审计能力，为复现与检测建立基线。

```bash
# 只读检查分享链接的响应头与跳转（使用自有测试文档）
curl -sIL --max-redirs 5 "https://docs.google.com/document/d/TEST_ID/view" | grep -Ei "^(HTTP/|location:|content-type:|x-goog-)"
```

**失败分支**：链接返回登录页，说明分享范围是 Restricted；改用「Anyone with the link」重新生成，或换用允许匿名分享的平台复现。

### Step 2 制作跳转页文档（自有环境）

**目的**：复现「文档本身无害、按钮指向恶意页」的两段式结构，理解检测为何要渲染文档。

```html
<!-- 自有靶场的跳转页示例：文档正文只放一个按钮，目标用占位符 -->
<!doctype html>
<html lang="zh">
<head><meta charset="utf-8"><title>Document ready</title></head>
<body>
  <p>Your document has been shared with you.</p>
  <a href="https://landing.example.test/view"><button>View document</button></a>
</body>
</html>
```

**失败分支**：平台过滤 `<script>` 或外链按钮，改用纯图片 + 超链接，或把跳转放在文档的「评论」里；检测时不能只看正文文本。

### Step 3 配置分享与下载响应

**目的**：观察匿名分享、到期时间与 `Content-Disposition` 对下载行为的影响。

```bash
# 只读检查下载响应头：是否强制附件、文件名与 MIME 是否一致
curl -sIL "https://drive.google.com/uc?export=download&id=TEST_ID" | grep -Ei "^(HTTP/|content-type:|content-disposition:|content-length:)"
```

**失败分支**：大文件返回确认页而非直接下载，说明触发了 Google 的病毒扫描确认；改用小文件或对象存储预签名 URL 复现下载链。

### Step 4 投递链与访问观测

**目的**：把邮件发送、链接点击、文档访问、下载动作串成时间线，确认哪一段产生了可审计证据。

```bash
# 只读跟随邮件中的短链，记录每一跳（自有测试域）
curl -sIL --max-redirs 10 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" \
  "https://short.example.test/d/abc" | grep -Ei "^(HTTP/|location:)"
```

**失败分支**：短链对沙箱 IP 返回 404，说明做了 cloaking；换住宅出口与真实浏览器 UA 重试，并在 urlscan 保留快照。

### Step 5 审计日志查询与取证

**目的**：从 Workspace/Purview/对象存储日志还原「谁创建、谁访问、谁下载」，形成可复现的证据链。

```powershell
# Microsoft 365 统一审计日志（只读）：查 SharePoint/OneDrive 的文件访问与匿名链接事件
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `
  -RecordType SharePointFileOperation -ResultSize 100 |
  Select-Object CreationDate, UserIds, Operations, ObjectId, ClientIP, UserAgent
```

```python
# 只读解析导出的访问日志 CSV，标记外部 IP 与重复下载
import csv
from collections import Counter
from ipaddress import ip_address

rows = list(csv.DictReader(open("access_log.csv", encoding="utf-8")))
downloads = Counter(r["actor"] for r in rows if r["event"].lower() == "download")
for r in rows:
    ip = ip_address(r["ip"])
    if not ip.is_private:
        print(r["timestamp"], r["actor"], r["event"], r["ip"], "downloads=", downloads[r["actor"]])
```

**失败分支**：租户未开启审计或日志保留期已过，改用邮件网关日志、文档链接的访问统计与终端下载记录；缺失审计本身应作为风险项记录。

取证时把三侧对齐才完整：**文档侧**（谁创建、分享范围、版本历史）、**访问侧**（谁在何时从哪个 IP/UA 打开）、**下载侧**（是否下载、下载后是否有二次传播）。平台往往只保留其中一到两侧，缺失的一侧要用邮件网关的点击日志或终端 EDR 的下载记录补。

三侧都有时，先对齐时间基准：平台时间通常是 UTC，邮件网关可能带本地偏移，终端的下载时间取决于系统时钟。三个时区混在一起算，很容易把"同一分钟"看成"差八小时"。

## 常见变体与绕过

1. **Google Docs 假登录页**：文档里放「请登录查看」按钮，跳到仿冒 Google 登录页；差异是文档真实存在，检测点是按钮目标域。
2. **Google Drive 附件**：分享 `.zip`/`.iso`/`.lnk`，诱导下载；差异是平台可能弹扫描警告，检测点是文件类型与 `Content-Disposition`。
3. **Notion 公开页**：页面发布到 web，内容伪装成项目文档；差异是页面可被搜索引擎索引，检测点是页面 owner 与发布时间。
4. **腾讯文档/飞书外链**：利用国内办公平台的高信誉；差异是链接形态为 `docs.qq.com`/`feishu.cn`，检测点是外部分享设置。
5. **Dropbox/Box 共享**：老牌网盘域名信誉高；差异是下载页有品牌模板，检测点是文件 owner 与共享范围。
6. **OneDrive/SharePoint 匿名链接**：`1drv.ms` 短链跳转；差异是租户策略可能禁用匿名链接，检测点是 `AnonymousLinkCreated` 事件。
7. **S3/OSS/COS 预签名**：URL 自带签名与过期时间，绕过平台登录；差异是桶名随机、对象 key 为哈希，检测点是签名参数与访问日志。
8. **云笔记评论 @ 通知**：攻击者在公开笔记里 @ 受害者，平台自动发通知邮件；差异是邮件来自平台官方域，检测点是笔记内容与外部链接。
9. **云日历邀请**：日历事件描述里放钓鱼链接，邀请来自陌生账号；差异是邮件是日历通知，检测点是事件创建者。
10. **HTML smuggling**：云盘分享一个 HTML，浏览器打开后 JS 在本地还原 payload；差异是下载文件不是云盘直接提供，检测点是浏览器下载行为。
11. **二维码 + 云文档**：邮件只放二维码，扫码打开云文档；差异是 URL 不在文本里，检测点是二维码解码。
12. **短链 + 云文档**：短链先跳到云文档，再跳到落地页；差异是多层跳转，检测点是每一跳的域名与状态码。

变体的分水岭是"payload 在哪一侧还原"：链接只做跳转时，浏览器看到的是平台域名，检测要靠按钮目标与跳转链；payload 在浏览器本地还原（HTML smuggling）时，网络侧只能看到一次文件下载，检测要落到下载行为与内存。选哪种取决于目标环境是否记录文件下载。

## 工具与脚本模板

| 工具 | 用途 | 读写属性 | 关键参数 |
| --- | --- | --- | --- |
| Google Workspace 审计工具 | Drive 访问/下载/权限变更 | 只读 | Audit and investigation |
| Microsoft Purview | SharePoint/OneDrive 审计 | 只读 | `Search-UnifiedAuditLog` |
| `Get-MgAuditLogDirectoryAudit` | Entra 侧授权与登录事件 | 只读 | `-Filter` |
| AWS `s3api head-object` | 预签名对象元数据 | 只读 | `--bucket`、`--key` |
| `ossutil stat` | OSS 对象属性与 ACL | 只读 | `stat oss://bucket/key` |
| `rclone lsjson` | 网盘目录枚举 | 只读 | `--max-depth 1` |
| urlscan.io | 云链接跳转快照 | 只读 | 提交 URL |
| VirusTotal | 域名/文件信誉 | 只读 | URL、SHA256 |
| mitmproxy | 观察下载与跳转 | 只读（抓包） | `mitmproxy -p 8080` |
| `curl -I` | 响应头与 `Content-Disposition` | 只读 | `-sIL` |
| exiftool | PDF/Office 元数据 | 只读 | `-a -G1` |
| oleid/pdfid | 文档宏与可疑对象 | 只读 | `oleid file.doc`、`pdfid.py file.pdf` |
| `gcloud storage objects describe` | GCS 对象 ACL 与保留策略 | 只读 | `--format=json` |
| `feishu`/`tencent-docs` API | 外部分享与访问统计 | 只读 | 平台开放接口 |

下面脚本只读取本地导出的访问日志 CSV，不联网、不修改任何文件：

```python
#!/usr/bin/env python3
# cloud_doc_audit.py —— 只读分析云文档访问日志，标记异常访问与下载
import csv
import sys
from collections import Counter, defaultdict
from ipaddress import ip_address

def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))

def main(path: str) -> int:
    rows = load(path)
    by_actor = defaultdict(list)
    downloads = Counter()
    for r in rows:
        actor = r.get("actor", "?")
        by_actor[actor].append(r)
        if r.get("event", "").lower() in ("download", "filedownloaded"):
            downloads[actor] += 1
    print(f"[+] 记录 {len(rows)} 条，涉及 {len(by_actor)} 个访问者")
    for actor, items in by_actor.items():
        ips = {i.get("ip", "") for i in items}
        external = 0
        for ip in ips:
            try:
                if not ip_address(ip).is_private:
                    external += 1
            except ValueError:
                external += 1
        print(f"  {actor}: 事件={len(items)} 外部IP={external} 下载={downloads[actor]}")
        if downloads[actor] >= 3 and external >= 1:
            print("    [!] 外部 IP 多次下载，建议核对分享范围与文档归属")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "access_log.csv"))
```

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 看到 Google/微软域名就放行 | 云平台可承载任意用户内容 | 打开文档看内嵌链接与下载行为 |
| 只看邮件正文不点链接 | 恶意内容在第二跳文档里 | 渲染文档并提取所有外链 |
| 认为匿名链接一定有审计 | 免费版/个人账号日志很少 | 查平台审计能力与租户版本 |
| 忽略文档 Owner | Owner 是匿名个人账号是强信号 | 对比 Owner、发件人、创建时间 |
| 把 `Content-Disposition` 当普通头 | 伪装扩展名靠它落地 | 检查文件名与 MIME 是否一致 |
| 只看 URL 域名不看签名参数 | 预签名 URL 可临时授权 | 检查 `X-Amz-Signature`、`Expires` |
| 认为删除文档就无证据 | 邮件、缓存、终端下载仍在 | 保全邮件原文与下载文件 |
| 忽略评论/日历通知 | 平台官方域发信，绕过信誉 | 审查通知内容与事件创建者 |
| 只看编辑器里的文本 | 按钮/嵌入块的真实目标在渲染后才生成 | 用浏览器渲染后抓 `href` |
| 混淆平台 Owner 与分享者 | Owner 拥有者与建议者常不同 | 分别记录两者账号与创建时间 |
| 用 UTC 与本地时间直接相减 | 八小时差被当成异常 | 先统一到 UTC 再比 |
| 假设审计保留期等于套餐期限 | 免费/个人账号可能只有 30 天 | 查租户审计保留策略 |

## 进阶方向

- 建立云文档链接的渲染沙箱：抓取文档 DOM、外链、iframe 与下载按钮目标。
- 研究 Workspace/Purview 审计字段的关联模型，把「文档创建 → 分享 → 访问 → 下载」串成图。
- 分析预签名 URL 的签名参数与桶命名规律，建立对象存储滥用检测。
- 跟踪 HTML smuggling 在云盘场景的变体，评估浏览器下载扫描的覆盖。
- 评估 CASB/租户限制（Tenant Restrictions）对跨租户云文档链接的阻断效果。
- 把评论/日历/问卷等「平台通知型」投递纳入统一钓鱼检测框架。

## 参考来源

1. [Google Workspace Admin Help, "Audit and investigation tool"，](https://support.google.com/a/answer/4579579)（访问于 2026-12-14）
2. [Google Drive Help, "Share files from Google Drive"，](https://support.google.com/drive/answer/2494822)（访问于 2026-12-14）
3. [Microsoft Learn, "Audit solutions overview"，](https://learn.microsoft.com/en-us/purview/audit-solutions-overview)（访问于 2026-12-14）
4. [AWS Documentation, "Using presigned URLs"，](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)（访问于 2026-12-14）
5. [MITRE ATT&CK, "T1566.002 Phishing Spearphishing Link"，](https://attack.mitre.org/techniques/T1566/002/)（访问于 2026-12-14）
6. [MITRE ATT&CK, "T1608.001 Stage Capabilities Upload Malware"，](https://attack.mitre.org/techniques/T1608/001/)（访问于 2026-12-14）
7. [Notion Help, "Public pages and web publishing"，](https://www.notion.com/help/public-pages-and-web-publishing)（访问于 2026-12-14）
8. [Google Safe Browsing, "Safe Browsing APIs (v4)"，](https://developers.google.com/safe-browsing/v4)（访问于 2026-12-14）
