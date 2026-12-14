---
title: CTF Web - 二维码钓鱼（Quishing）
categories: ["web"]
topics: ["Quishing", "二维码", "邮件安全", "URL 重写绕过", "OCR", "移动端钓鱼"]
signals: ["邮件正文只有图片且没有可点击的文本链接", "图片 OCR 提取不到文字但二维码解码得到 URL", "附件为 PDF/PNG/JPG 且主体内容是二维码", "邮件网关 URL 重写日志为空但用户报告扫码", "二维码 payload 为短链或带跳转参数", "扫码后登录日志的 UserAgent 从桌面变为手机", "发件域与品牌不符且 SPF/DKIM 对齐失败", "二维码图片 SHA256 与已知活动样本一致"]
load_when: "分析二维码钓鱼邮件、图片型钓鱼附件、URL 重写绕过，或需要对邮件图片做 OCR/二维码解码与移动端取证时加载"
---

# CTF Web - 二维码钓鱼（Quishing）

> **适用版本**：2023–2026 年的邮件网关与移动端浏览器；iOS 17+/Android 14+ 相机扫码、Outlook/Gmail 移动客户端；适用于带 OCR 或不带 OCR 的企业邮件安全栈。
> **最后更新**：2026-12-14
> **覆盖**：二维码承载钓鱼 URL 的投递链、邮件侧 URL 重写盲区、二维码编码与载荷语法、OCR/解码取证、扫码端 UA 与登录证据、嵌套与分片变体。
> **参考**：Unit 42 2025-04 QR 钓鱼研究、IC3 2026-01 安全公告、MITRE ATT&CK T1566.002、ISO/IEC 18004、OpenCV 与 zbar 文档。
> **边界**：与 `knowledge/misc-barcode-qr-deep.md` 的分工：该文讲二维码编码/修复与解码原理，本文讲「用二维码承载钓鱼 URL」的投递链、邮件侧盲区与扫码侧证据。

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

Quishing 的判据是「邮件里没有可被 URL 扫描器读到的链接」。Triage 时要同时看邮件结构、图片内容、解码结果和扫码后的移动端会话，缺一段都可能把恶意邮件当成正常营销图。

1. **正文结构**：邮件只有一张图片、没有 `href`、没有纯文本 URL → 指向图片承载，URL 重写无对象可改写。
2. **图片位置**：图片是附件而非正文内嵌，或 PDF 只有一页且大部分面积被二维码占据 → 指向规避正文 OCR。
3. **OCR 结果**：图片里没有任何可读文字，或只有「Scan to view document」之类引导语 → 指向二维码是唯一载荷。
4. **解码结果**：二维码 payload 是 `https://` 短链、`http://` 明文、`WIFI:`、`mailto:` 或 `SMSTO:` → 分别指向网页钓鱼、降级攻击、无线配置滥用或短信钓鱼。
5. **跳转链**：短链 302 到云文档、再 302 到登录页 → 指向多层跳转规避信誉。
6. **发件人**：显示名是品牌名但 SMTP `From` 域是新注册域，`Authentication-Results` 中 SPF/DKIM/DMARC 至少一项 fail → 指向伪造发件人。
7. **网关日志**：`URL Rewrite`/`Safe Links` 事件为空，但同一封邮件被用户举报 → 指向二维码盲区。
8. **扫码端**：登录日志 `UserAgent` 从桌面 Chrome 变为 iPhone/Android，`IPAddress` 为移动运营商 → 指向用户已扫码进入钓鱼页。
9. **图片指纹**：同一二维码图片在多封邮件中复用，SHA256 相同 → 指向批量投放，可作为 IOC。
10. **二维码结构**：二维码含 logo、反色、低对比或分片 → 指向对抗解码管线，需要图像预处理。
11. **邮件主题**：主题是「DocuSign」「发票」「MFA 重置」「工资单」等高频业务词 → 指向社会工程话术。
12. **时间模式**：大量邮件在午休/下班前发送，利用用户用手机快速处理 → 指向规模化活动。
13. **退信与重投**：同一 `Message-ID` 前缀在短时间内多次投递不同图片 → 指向批量换图规避哈希封禁。
14. **移动端专属跳转**：桌面访问显示「请用手机扫描」，手机访问才出现登录页 → 指向设备分流。

## 核心知识点

### 邮件侧盲区：为什么 URL 重写抓不到二维码

企业邮件网关的 URL 防护通常做三件事：正则提取正文文本 URL、对附件做沙箱、对域名做信誉查询。二维码是图片像素，不在文本里；如果网关没有 OCR/二维码解码模块，整条 URL 就完全不可见。即使网关支持解码，攻击者仍可用嵌套、分片、反色、低对比等方式让解码器失败。

这也是 Quishing 的核心价值：不是二维码本身多安全，而是它把「URL 检测」变成了「图像检测」，而多数网关的图像分析能力远弱于文本分析。

### 二维码编码层：版本、纠错与载荷语法

- **版本**：QR Code 版本 1–40，尺寸从 21×21 到 177×177 模块；版本越高容量越大，也越容易被摄像头识别。
- **纠错等级**：L/M/Q/H 四级，H 级可恢复约 30% 码字，常用于加 logo 或抗污损；对抗检测时 H 级也让局部遮挡不影响解码。
- **载荷语法**：`https://`、`http://`、`WIFI:T:WPA;S:<ssid>;P:<password>;;`、`mailto:`、`tel:`、`SMSTO:`、`vCard`、`EMVCo` 等；扫码 App 会按前缀选择动作。
- **静区**：二维码四周需留白，截图裁剪过度会导致解码失败；攻击者常把静区做成白色背景，视觉上不易发现。
- **结构化追加**：多张二维码可组成一个长 payload，单张解码只能得到片段，需要按序号合并。
- **嵌套**：二维码 A 解码后得到图片 URL，图片 B 里还有二维码；网关只解一层就会漏掉最终 URL。

### 扫码端链路：相机、应用内浏览器与 UA

手机相机识别二维码后，通常弹出「打开链接」确认；用户点击后进入系统浏览器或应用内浏览器（Instagram/微信/Outlook）。应用内浏览器可能不显示完整地址栏，也不共享桌面端的 cookie 与安全策略。

扫码端的关键证据是 UA 与网络：移动运营商 IP、`iPhone`/`Android` UA、应用内浏览器的 `; wv` 标记。若企业只监控桌面代理，移动流量可能完全绕过。

另一个常被忽略的点是「扫码确认页」：iOS 相机与部分 Android 相机会先展示 URL 预览，用户仍可能点击。攻击者因此偏好短链或品牌相似域，让预览看起来可信。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 图片型二维码邮件 | 2023 起规模化 | 网关无 OCR/解码 | 可用，仍是主流 |
| PDF 内嵌二维码 | 2024–2026 | 网关只扫附件文本层 | 可用 |
| 嵌套/分片二维码 | 2024–2026 | 需多阶段解码管线 | 条件可用，检测在追赶 |
| 短链 + 云文档跳转 | 长期存在 | 短链域名未被拉黑 | 可用 |
| Wi-Fi 配置二维码 | 长期存在 | 用户主动加入网络 | 条件可用，企业场景需警惕 |
| 纯文本 URL 钓鱼 | 长期存在 | URL 重写与信誉拦截 | 已失效为主，被网关覆盖 |
| 二维码 + AiTM 登录页 | 2024–2026 | 移动端完成 MFA | 可用，会话侧证据关键 |
| 反色/低对比二维码 | 2025 起增多 | 解码器未做图像增强 | 条件可用 |

### 检测面：OCR、解码与图像取证

- **OCR**：Tesseract 提取图片文字，判断是否有引导语与品牌名；OCR 不出 URL 是正常现象，不代表图片无害。
- **解码**：zbar/OpenCV 对原图、灰度、二值化、反色、放大后的图各解一次，记录所有 payload。
- **PDF**：`pdfimages -list` 看内嵌图片数量与尺寸，`pdfimages -all` 导出后逐张解码。
- **图像取证**：EXIF、PNG 文本块、图片哈希、ELA 误差分析；攻击者常复用同一张二维码图。
- **邮件头**：`Authentication-Results`、`Received` 链、`Message-ID`、`Return-Path`；与显示名对照。
- **网关日志**：URL Rewrite 事件、附件沙箱结果、用户举报事件；空白即盲区证据。

检测时建议把「解码成功」与「判定恶意」分开：解码成功只证明图片里有 URL，是否恶意要看域名画像、跳转链与登录页行为。很多正常营销邮件也用二维码，单凭「有二维码」会把 HR 海报误报成钓鱼。

### 残留证据/检测点：邮件、图片与移动端

1. 邮件 `.eml` 中的 `Content-Type: image/png` 部分与 `Content-Disposition` 文件名。
2. 二维码图片的 SHA256、尺寸、EXIF/PNG 文本块。
3. 解码得到的 payload、短链、最终落地域。
4. 邮件头 `Authentication-Results` 的 SPF/DKIM/DMARC 结果。
5. 网关的 URL Rewrite/Safe Links 事件是否为空。
6. 移动端登录日志的 `UserAgent`、`IPAddress`、`AuthenticationRequirement`。
7. 用户扫码时间与邮件送达时间的间隔（常见 1–10 分钟）。

## 攻击链与解题流程

### Step 1 邮件样本结构解析

**目的**：确认邮件是否只有图片、附件类型与编码方式，定位二维码所在 MIME 部分。

```python
# 只读解析 .eml，列出各部分 Content-Type 与文件名
import email
from email import policy
from pathlib import Path

msg = email.message_from_bytes(Path("sample.eml").read_bytes(), policy=policy.default)
for i, part in enumerate(msg.walk()):
    print(i, part.get_content_type(), part.get_filename(), len(part.get_payload(decode=True) or b""))
```

**失败分支**：邮件是 `.msg` 或经过网关重写，MIME 结构不完整；改用 Outlook 导出、`extract_msg` 库或直接分析网关的原始邮件存档。

### Step 2 抽取图片与 PDF 内嵌对象

**目的**：把所有可能承载二维码的图像对象导出，避免只分析正文第一张图。

```bash
# 只读导出 PDF 内嵌图片并列出属性
pdfimages -list sample.pdf
mkdir -p extracted && pdfimages -all sample.pdf extracted/img
file extracted/img-*
```

**失败分支**：`pdfimages` 提示加密或损坏，改用 `qpdf --decrypt` 生成副本后再导出；若图片是矢量绘制，需先渲染整页再解码。

### Step 3 多策略二维码解码

**目的**：对原图、灰度、二值化、反色、放大图分别解码，覆盖对抗性二维码。

```bash
# zbar 直接解码；失败时用 ImageMagick 预处理后再试
zbarimg --quiet --raw sample.png
convert sample.png -colorspace Gray -resize 300% -threshold 50% prepared.png
zbarimg --quiet --raw prepared.png
convert sample.png -negate inverted.png && zbarimg --quiet --raw inverted.png
```

**失败分支**：三种预处理都失败，可能是分片/嵌套二维码；用 OpenCV 检测二维码位置并裁剪，再对每个码分别解码，或检查是否为 Aztec/Data Matrix 等其他码制。

### Step 4 还原跳转链与落地页

**目的**：把解码得到的 URL 追到最终落地页，记录每一跳的域名与状态码，判断是否进入 AiTM/假登录页。

```bash
# 只读跟随重定向，打印状态码与 Location
curl -sIL --max-redirs 10 -A "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)" \
  "https://short.example.test/q/abc" | grep -Ei "^(HTTP/|location:)"
```

**失败分支**：短链对桌面 UA 返回 404、对移动 UA 返回 302，说明做了设备分流；必须用移动 UA 重试，并在 urlscan 中保留两套快照。

### Step 5 移动端会话与邮件头取证

**目的**：确认扫码后的登录行为与发件基础设施，形成「邮件 → 图片 → URL → 会话」的完整证据链。

```powershell
# 只读查询邮件头与投递记录（Exchange Online）
Get-MessageTrace -StartDate (Get-Date).AddDays(-2) -EndDate (Get-Date) |
  Where-Object { $_.Subject -match "invoice|DocuSign|MFA|payroll" } |
  Select-Object Received, SenderAddress, RecipientAddress, Subject, Status
```

```kusto
// 只读查询邮件事件与登录事件（Defender XDR / Sentinel）
EmailEvents
| where Subject has_any ("invoice", "DocuSign", "MFA", "payroll")
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, NetworkMessageId
| join kind=leftouter (
    SigninLogs
    | where UserAgent has_any ("iPhone", "Android", "wv")
    | project SigninTime = TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName
) on $left.RecipientEmailAddress == $right.UserPrincipalName
| order by Timestamp desc
```

**失败分支**：租户没有邮件事件表，改用邮件网关导出 CSV 与 IdP 登录日志手工关联；若用户使用个人手机，企业日志可能只有登录侧记录。

## 常见变体与绕过

1. **图片附件二维码**：二维码作为 PNG/JPG 附件，正文只有一句「请扫码查看」；差异是附件可被沙箱扫描，检测点是图片解码。
2. **正文内嵌 base64 图片**：图片直接嵌入 HTML，无附件；差异是邮件体积大、`cid:` 引用，检测点是 MIME 内联部分。
3. **PDF 附件二维码**：二维码放在 PDF 首页，正文/文本层干净；差异是附件沙箱只读文本，检测点是 `pdfimages`。
4. **嵌套二维码**：二维码 A 指向图片 B，B 中才是最终二维码；差异是单层解码只得到图片 URL，检测点是要递归解码。
5. **分片二维码**：多张二维码各承载 payload 片段，需按顺序拼接；差异是单张解码结果不完整，检测点是结构化追加标记。
6. **二维码 + 短链**：payload 是短链，跳转 2–3 次到落地页；差异是解码结果不含品牌域，检测点是跳转链。
7. **邮件签名/logo 二维码**：把二维码藏在公司 logo 或签名栏，正文看起来是正常商务邮件；差异是二维码位置固定、尺寸小。
8. **实体二维码**：贴在停车场、餐厅桌角、会议室，扫码进入钓鱼页；差异是投递不在邮件里，检测点是物理位置与 URL。
9. **Wi-Fi 配置二维码**：`WIFI:` payload 让手机自动加入攻击者热点，后续流量被劫持；差异是扫码后没有浏览器跳转。
10. **vCard/名片二维码**：payload 是联系人卡片，内含恶意 URL 字段；差异是扫码后先存联系人。
11. **反色/低对比/模糊**：对抗 OCR 与解码器，人眼仍可识别；差异是预处理后才可解。
12. **二维码 + AiTM/设备码**：扫码进入反代登录页或设备码流程，MFA 被中继；差异是移动端 UA 与桌面端登录日志不一致。

## 工具与脚本模板

| 工具 | 用途 | 读写属性 | 关键参数 |
| --- | --- | --- | --- |
| zbarimg | 命令行二维码解码 | 只读 | `--quiet --raw` |
| pyzbar | Python 解码库 | 只读 | `decode(Image.open(...))` |
| OpenCV QRCodeDetector | 检测+解码+预处理 | 只读 | `detectAndDecodeMulti` |
| segno/qrcode | 生成测试二维码 | 可写（测试） | `segno.make(...)` |
| Tesseract | 图片 OCR | 只读 | `-l chi_sim+eng` |
| pdfimages | 导出 PDF 内嵌图片 | 只读 | `-list`、`-all` |
| exiftool | EXIF/PNG 文本块 | 只读 | `-a -G1` |
| binwalk | 附件内嵌文件识别 | 只读 | `binwalk -e` |
| strings | 提取可疑 URL/脚本 | 只读 | `strings -n 8` |
| urlscan.io | 移动/桌面 UA 快照 | 只读 | 提交 URL |
| VirusTotal | 图片哈希/URL 信誉 | 只读 | SHA256、URL |
| Defender XDR | EmailEvents/SigninLogs 关联 | 只读 | KQL |

下面脚本只读取本地图片目录，输出二维码 payload 与去毒化 URL，不发起网络请求：

```python
#!/usr/bin/env python3
# qr_extract.py —— 只读扫描本地图片目录，解码二维码并提取域名
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import cv2
except ImportError:
    print("需要 opencv-python：pip install opencv-python")
    raise SystemExit(2)

EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff"}

def defang(url: str) -> str:
    return url.replace("http", "hxxp").replace(".", "[.]")

def decode_image(path: Path) -> list[str]:
    img = cv2.imread(str(path))
    if img is None:
        return []
    detector = cv2.QRCodeDetector()
    ok, texts, _, _ = detector.detectAndDecodeMulti(img)
    if not ok or texts is None:
        return []
    return [t for t in texts if t]

def main(root: str) -> int:
    base = Path(root)
    files = [p for p in base.rglob("*") if p.suffix.lower() in EXTS]
    print(f"[+] 扫描 {len(files)} 张图片")
    for p in files:
        for payload in decode_image(p):
            host = urlparse(payload).hostname or "(非 URL)"
            print(f"{p.name}\t{defang(payload)}\t域名={host}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
```

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 只看邮件正文文本 | URL 在图片里，文本为空不代表安全 | 导出所有图片做 OCR 与二维码解码 |
| 只解一次二维码 | 嵌套/分片需要多阶段解码 | 对解码结果中的图片 URL 再次下载解码 |
| 只用 zbar 原图解码 | 反色/低对比/模糊会失败 | 灰度、二值化、反色、放大各试一次 |
| 认为二维码一定是 URL | 可能是 WIFI/vCard/mailto/SMSTO | 检查 payload 前缀并分别处置 |
| 用桌面 UA 跟链 | 攻击者按设备分流 | 用 iPhone/Android UA 重试 |
| 忽略 PDF 文本层干净 | 二维码在图片层 | `pdfimages -list` 看内嵌图片 |
| 认为网关没告警就安全 | 多数网关不做二维码解码 | 查 URL Rewrite 事件是否为空 |
| 只看发件显示名 | 显示名可伪造，域才是判据 | 核对 `Authentication-Results` 与 Return-Path |
| 忽略扫码后的移动端会话 | 桌面日志看不到手机流量 | 关联 IdP 登录日志的移动 UA 与 IP |
| 把二维码图片当普通附件 | 未做图像预处理直接判无害 | 用多种预处理组合解码并递归跟踪 |
| 只依赖图片哈希封禁 | 攻击者可换图/加噪保持同 URL | 以解码后的 URL 与域名为主 IOC |

## 进阶方向

- 构建邮件图片预处理管线：灰度、二值化、反色、超分、透视校正后再解码。
- 研究嵌套/分片二维码的自动化递归解码与 payload 拼接。
- 把二维码解码结果接入 URL 信誉与沙箱，形成「图片 → URL」的自动告警。
- 分析移动端应用内浏览器的 UA 特征与登录日志关联，补桌面代理盲区。
- 跟踪 Wi-Fi/vCard 等非 URL payload 的滥用场景，扩展检测规则。
- 评估 LLM/多模态模型在二维码钓鱼识别中的召回与误报。

## 参考来源

1. [Unit 42, "Evolution of Sophisticated Phishing Tactics The QR Code Phenomenon", 2025-04-01，](https://unit42.paloaltonetworks.com/qr-code-phishing)（访问于 2026-12-14）
2. [IC3, "Quishing (QR Code Phishing)" 安全公告 2026-01-06，](https://ic3.gov/CSA/2026/260108.pdf)（访问于 2026-12-14）
3. [Decryption Digest, "Nested QR Code Phishing Fix the Email Gateway Detection Gap", 2026-09-02，](https://decryptiondigest.com/blog/nested-qr-codes-quishing-email-gateway-bypass)（访问于 2026-12-14）
4. [Spambrella, "QR Code Phishing (Quishing) How It Bypasses Your Email Filters", 2026-04-10，](https://spambrella.com/email-security-blog/qr-code-phishing-quishing-how-it-bypasses-your-email-filters)（访问于 2026-12-14）
5. [MITRE ATT&CK, "T1566.002 Phishing Spearphishing Link"，](https://attack.mitre.org/techniques/T1566/002/)（访问于 2026-12-14）
6. [ISO/IEC 18004 2015, "QR Code bar code symbology specification"，](https://www.iso.org/standard/62021.html)（访问于 2026-12-14）
7. [OpenCV, "cv QRCodeDetector Class Reference"，](https://docs.opencv.org/4.x/de/dc3/classcv_1_1QRCodeDetector.html)（访问于 2026-12-14）
8. [zbar 条码扫描库，](https://github.com/mchehab/zbar)（访问于 2026-12-14）
