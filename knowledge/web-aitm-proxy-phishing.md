---
title: CTF Web - AiTM 反向代理钓鱼
categories: ["web"]
topics: ["AiTM", "反向代理", "会话令牌窃取", "MFA 中继", "Evilginx", "Tycoon2FA"]
signals: ["登录页域名与 IdP 官方域不一致但页面资源引用官方域", "证书为 DV 且 SAN 只包含新注册域名", "登录表单 action 指向第三方域或相对路径经反代回源", "同一会话 cookie 在短时间内在两个 ASN 复用", "登录成功后出现 ESTSAUTH 或 ESTSAUTHPERSISTENT 但设备指纹变化", "邮件链接经 302 跳转到登录页且跳转参数被编码", "TLS 指纹与浏览器声明 UA 不匹配", "登录页加载官方域之外的 XHR 或 WebSocket 回传端点"]
load_when: "分析反向代理型钓鱼、MFA 中继、会话 cookie 窃取与复用，或需要在 Entra/Okta/Google 登录日志中定位 AiTM 证据时加载"
---

# CTF Web - AiTM 反向代理钓鱼

> **适用版本**：Evilginx 3.x（2023 起）与 Tycoon2FA 类 PhaaS（2023-08 出现，2026-03-04 联合取缔）；适用于 Microsoft Entra ID、Okta、Google Workspace 等主流 IdP 的网页登录流。
> **最后更新**：2026-12-14
> **覆盖**：反向代理型 AiTM 的协议栈、phishlet 页面改写、会话 cookie 与 refresh token 中继、MFA 失效条件、证书与域名画像、会话侧检测与取证。
> **参考**：Cloudflare/Europol/Microsoft 2026-03 Tycoon 2FA 取缔通报、MITRE ATT&CK T1557/T1539、RFC 9700、Microsoft Entra 条件访问与认证强度文档。
> **边界**：与 `knowledge/web-oauth-device-flow.md` 的分工：该文讲设备码流程的协议攻击面，本文讲反向代理型 AiTM 如何中继真实页面与 MFA、以及会话侧证据。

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

AiTM 的核心判据是「页面是真的、域名是假的、会话被搬走了」。Triage 时不要只看页面像不像，而要把证书、资源引用、登录日志、cookie 复用四条线并起来看。

1. **域名层**：登录页主机名不是 `login.microsoftonline.com`、`login.okta.com`、`accounts.google.com` 等官方域 → 指向仿冒；若页面资源仍引用官方域，指向反向代理而非纯克隆。
2. **证书层**：`openssl s_client` 显示签发者为 Let's Encrypt/ZeroSSL 等 DV CA、证书年龄不足 30 天、SAN 只有攻击者域名 → 指向临时钓鱼基础设施。
3. **页面层**：HTML 与官方登录页几乎一致，但表单 `action` 是相对路径且提交后 URL 仍停留在攻击者域 → 指向反向代理透传，凭据在代理层被记录。
4. **资源层**：CSS/JS/图片全部经攻击者域代理，或页面注入额外 `fetch`/`WebSocket` 回传 → 指向 phishlet 改写与凭据外传。
5. **跳转层**：邮件链接先到短链/云文档，再 302 到登录页，中间参数是 Base64 或加密串 → 指向规避 URL 扫描的多跳投递。
6. **会话层**：同一 `ESTSAUTH`/`ESTSAUTHPERSISTENT` cookie 在 10 分钟内出现在两个不同 ASN 或国家 → 指向 token 被搬运到攻击者浏览器。
7. **设备层**：登录日志 `DeviceDetail` 的浏览器/OS 与用户常用设备不符，`UserAgent` 突变但 `CorrelationId` 连续 → 指向中继会话复用。
8. **MFA 层**：用户完成 MFA 后没有新的 MFA 提示，但攻击者侧已获得会话 → 指向实时中继，MFA 没有失效而是被「借道」。
9. **条件访问层**：`ConditionalAccessStatus` 显示成功但 `AuthenticationRequirement` 为 `multiFactorAuthentication`，随后出现异常 token 刷新 → 指向策略被合法会话绕过。
10. **代理层**：出口日志出现 `CONNECT` 到登录域、JA3/JA4 与声明浏览器不一致 → 指向攻击者反代节点或住宅代理。
11. **邮件层**：发件域为新注册域、SPF/DKIM 对齐失败，但正文只含一个高信誉云链接 → 指向链接信誉滥用。
12. **用户层**：用户说「登录后什么也没发生」，但邮箱出现新规则、MFA 方法被添加 → 指向会话已被接管，需立即吊销 token 而非只改密码。

Triage 的推荐顺序是「先看 IdP 日志确认有没有第二个 IP 使用同一会话，再看页面与证书解释入口，最后看邮箱审计确认影响面」。只做页面分析容易把高仿克隆页误判为 AiTM，只看日志又无法解释攻击者如何拿到凭据。

## 核心知识点

### 反向代理型 AiTM 的协议栈

传统钓鱼是「克隆页面 + 偷密码」，AiTM 是「把真实页面搬到攻击者域名下 + 实时转发」。用户浏览器与攻击者反代建立 TLS，反代再与真实 IdP 建立 TLS，双方看到的都是有效证书。代理层因此能同时拿到明文凭据、MFA 交互结果和 `Set-Cookie`。

关键差异在于：页面不是静态复制，而是每次请求都回源拉取，所以 MFA 挑战、验证码、甚至部分 JS 挑战都能实时透传；代价是延迟、资源改写复杂度和被域名/证书检测的风险。

反向代理还必须处理一个现实问题：IdP 的登录流大量依赖 `Origin`、`Referer`、`Sec-Fetch-Site` 与 CSP。代理改写不完整时，浏览器会拒绝提交表单或拒绝加载脚本，这也是野外 kit 经常出现「页面能看不能登录」的原因。

### phishlet 与页面改写面

phishlet（Evilginx 术语）描述「哪些域要代理、哪些路径要截获、哪些 cookie 要抓、哪些 JS 要注入」。典型改写包括：

- 把官方登录页的绝对 URL 改写成攻击者域，保证资源经代理加载。
- 注入一小段 JS，在表单提交前把用户名/密码写到本地存储或直接 POST 到收集端。
- 捕获 `Set-Cookie` 中的会话 cookie，尤其是持久化 cookie。
- 处理 POST 回调：把 IdP 的响应转发给用户，同时复制一份到攻击者会话。
- 对静态资源做缓存，降低回源延迟并减少异常请求。

phishlet 的质量决定「像不像」：资源全代理会暴露单一攻击者域，部分代理又会因跨域/CSP 报错露馅。

### 会话令牌：为什么 MFA 在实时中继下失效

MFA 验证的是「谁在登录」，不是「登录后谁在用会话」。AiTM 在用户完成 MFA 的同一浏览器会话里截获 cookie，攻击者把 cookie 导入自己的浏览器即可复用，不需要再次通过 MFA。

常见令牌：

- Microsoft：`ESTSAUTH`（会话）、`ESTSAUTHPERSISTENT`（持久会话）、`ESTSAUTHLIGHT`；OAuth 侧还有 `refresh_token`。
- Google：`SID`、`HSID`、`SSID`、`APISID`、`SAPISID` 等。
- Okta：`sid` 会话 cookie。
- 联邦场景：`estsauth` 与 PRT（Primary Refresh Token）相关令牌，设备注册状态会影响可用性。

防护上，FIDO2/passkey 能阻止「把凭据交给假站点」，但无法阻止「真站点会话被搬走」；Token Protection、CAE、绑定设备的条件访问才是会话层缓解。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| Evilginx 3.x 反向代理 | 2023 起 | 攻击者可控域名、有效 TLS、可回源 | 可用，自建成本低 |
| Tycoon2FA 类 PhaaS | 2023-08 起 | 订阅制、Telegram 运营、模板化 phishlet | 已失效（2026-03-04 联合取缔，残余运营者四散） |
| 自研 Go/Python 反代 | 2024–2026 | 需自行处理改写、cookie 与 MFA 流 | 可用，2026 年出现回潮 |
| 短信/OTP MFA | 长期 | 用户可读验证码 | 已失效（对实时中继无效） |
| FIDO2/Passkey | 2019 起 | 源站启用、用户注册 | 条件可用（可挡假站点，挡不住会话搬运） |
| Entra Token Protection | 2024 起 | Entra ID P1/P2、支持的客户端 | 条件可用（限制 token 跨设备重放） |
| 持续访问评估 CAE | 2021 起 | 租户启用、客户端支持 | 条件可用（可近实时吊销） |
| IP 绑定会话 | 少见 | 租户显式策略 | 已失效（默认不绑定，多数环境未启用） |

### 检测面：证书、域名与资源引用

- **证书透明日志**：用 crt.sh 按域名查签发记录，DV 证书 + 新注册域 + 与品牌名高度相似是关键组合。
- **证书链**：`openssl s_client -showcerts` 看 issuer、有效期、SAN；反代节点常用 Let's Encrypt 自动签发。
- **页面资源图**：官方登录页的资源域通常固定；若所有资源都指向攻击者域，说明是全代理；若一部分指向官方域，说明是混合改写。
- **表单 action**：相对路径 + 提交后仍停在攻击者域，是反代最直接的特征。
- **响应头**：`Server`、`X-Powered-By`、`Set-Cookie` 的 Domain/Path 可能与官方不一致；反代常透传官方头但漏掉 HSTS。
- **TLS 指纹**：JA3/JA4 与 UA 不匹配，或同一 IP 上出现大量不同域名的登录页证书。

### 残留证据/检测点：会话日志里的六个字段

1. `SignInLogs.IPAddress` 与 `Location`：同一用户在短时间内的两个 ASN。
2. `SignInLogs.UserAgent`：与用户历史 UA 的编辑距离突变。
3. `SignInLogs.CorrelationId`：同一认证流中出现两次不同 IP 的成功记录。
4. `SignInLogs.AuthenticationRequirement`：MFA 已完成但后续请求来自新设备。
5. `AuditLogs` 的 `Update user`/`Add member to role`：会话被接管后的持久化动作。
6. 邮箱 `MailItemsAccessed`/`New-InboxRule`：攻击者读信、建规则、发内网钓鱼的行为链。

## 攻击链与解题流程

### Step 1 目标 IdP 与登录流侦察

**目的**：确认目标租户的登录端点、认证方式与是否启用条件访问，为后续复现与检测建立基线。

```bash
# 只读拉取公开的 OpenID 配置与登录页响应头
curl -s https://login.microsoftonline.com/common/.well-known/openid-configuration | jq '{issuer,authorization_endpoint,token_endpoint}'
curl -sI https://login.microsoftonline.com/common/oauth2/v2.0/authorize | sed -n '1,20p'
dig +short login.microsoftonline.com
```

**失败分支**：租户使用自定义域名或联邦 IdP，`common` 端点会跳转到 `login.<tenant>`；改用租户域名重新拉取，并从 DNS CNAME 判断是否走 AD FS/Okta。

### Step 2 域名与证书准备（自有靶场）

**目的**：复现「有效 TLS + 新注册域」这一检测组合，理解证书画像为何不足以单独判定恶意。

```bash
# 在自有测试域上申请 DV 证书并检查证书链（不要对真实品牌域操作）
certbot certonly --standalone -d login-lab.example.test
openssl s_client -connect login-lab.example.test:443 -servername login-lab.example.test -showcerts </dev/null 2>/dev/null | openssl x509 -noout -issuer -subject -dates -ext subjectAltName
```

**失败分支**：证书签发失败或浏览器仍报错，检查 DNS 解析、80/443 端口与 CAA 记录；若使用自签证书，浏览器会直接拦截，说明证书信任链是 AiTM 的第一道门槛。

### Step 3 反向代理与页面改写（隔离环境）

**目的**：理解反代如何透传登录页并捕获 cookie，重点观察 `Host`、`X-Forwarded-*` 与 `Set-Cookie` 的改写点。

```nginx
# 仅用于自有靶场的反向代理示例，upstream 指向实验 IdP
server {
    listen 443 ssl;
    server_name login-lab.example.test;
    location / {
        proxy_pass https://idp-lab.example.test;
        proxy_set_header Host idp-lab.example.test;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_ssl_server_name on;
        proxy_cookie_domain idp-lab.example.test login-lab.example.test;
    }
}
```

**失败分支**：登录页样式错乱或 JS 报跨域错误，说明资源 URL 未完全改写；检查 HTML 中的绝对 URL、CSP 头与 `Set-Cookie` 的 Domain 属性，逐项替换后再测。

### Step 4 投递链与跳转观测

**目的**：复现邮件/二维码到登录页的多跳链路，确认每一跳的域名、状态码与重定向参数。

```bash
# 只读跟随重定向，打印每一跳的 URL 与状态码
curl -sIL --max-redirs 10 "https://short.example.test/r/abc123" | grep -E "^(HTTP/|location:)"
```

**失败分支**：短链返回 403 或跳到空白页，通常是 geo/UA cloaking；换目标地区出口 IP、真实浏览器 UA 与 `Referer` 重试，并在 urlscan 中对比不同 UA 的页面快照。

### Step 5 会话复用验证与取证

**目的**：在实验租户中验证「cookie 导入即可复用」的机制，并练习从登录日志还原攻击者会话。

```powershell
# 只读查询实验租户最近的成功登录（需 Microsoft Graph PowerShell 只读权限）
Get-MgAuditLogSignIn -Top 20 |
  Select-Object CreatedDateTime, UserPrincipalName, IPAddress, UserAgent,
                AuthenticationRequirement, ConditionalAccessStatus, CorrelationId
```

```kusto
// Defender XDR / Sentinel 中关联同 CorrelationId 的双 IP 登录
SigninLogs
| where TimeGenerated > ago(7d)
| summarize IPs = make_set(IPAddress), UAs = make_set(UserAgent) by CorrelationId, UserPrincipalName
| where array_length(IPs) > 1
| order by TimeGenerated desc
```

**失败分支**：日志中没有 `CorrelationId` 或字段被裁剪，改用 `AuthenticationDetails` 与 `DeviceDetail` 组合；若租户未导出日志，转查 IdP 的原始访问日志与代理日志。

## 常见变体与绕过

1. **经典克隆页**：静态复制登录页，只偷用户名密码；差异是没有实时回源，MFA 后无法拿到会话，检测点是页面资源指向 CDN 而非官方域。
2. **Evilginx 类反向代理**：实时透传页面与 MFA，核心差异是 `Set-Cookie` 被代理捕获；检测点是域名与证书，不是页面相似度。
3. **Tycoon2FA 类 PhaaS**：订阅式套件，提供模板、托管与 Telegram 机器人；2026-03 取缔后残余运营者转向自建，检测点增加「同一套模板的多个域名」。
4. **浏览器中浏览器（BitB）**：用 HTML/CSS 画一个假浏览器窗口，地址栏显示官方域名；差异是窗口无法拖出浏览器、TLS 信息不可查。
5. **OAuth 同意钓鱼**：不偷密码，诱导用户给恶意应用授权；差异是登录日志出现 `Consent to application`，检测点是应用权限与发布者。
6. **设备码钓鱼**：诱导用户在真实设备登录页输入攻击者提供的代码；差异是登录来自用户真实 IP，检测点是设备码颁发与兑换的时间差。
7. **移动 WebView 内嵌**：把登录页嵌进 App 的 WebView，绕过移动浏览器地址栏；差异是 UA 含 `; wv` 或 App 标识。
8. **会话 cookie 导入**：拿到 cookie 后用插件导入浏览器，不经过登录页；差异是登录日志只有 token 刷新，没有新的交互式登录。
9. **住宅代理/IP 轮换**：攻击者用住宅代理复用会话，降低不可能旅行告警；检测点是 ASN 类型与设备指纹不一致。
10. **Cloaking + CAPTCHA 过滤**：对沙箱 IP 返回正常页面，对目标地区返回钓鱼页；检测点是对比多地区快照。
11. **反向代理 + 二维码**：邮件只放二维码，手机扫码进入反代登录页，绕开桌面邮件网关的 URL 重写。
12. **内部账号钓鱼**：先用被盗账号向内网发「共享文档」链接，链接指向反代登录页，利用内部信任。

## 工具与脚本模板

| 工具 | 用途 | 读写属性 | 关键参数 |
| --- | --- | --- | --- |
| Evilginx 3.x | 反代钓鱼研究（仅靶场） | 可写 | phishlet、`-p` 端口 |
| Nginx | 复现反代与 cookie 改写 | 可写（配置） | `proxy_pass`、`proxy_cookie_domain` |
| mitmproxy | 观察登录流与 cookie | 只读（抓包） | `mitmproxy -p 8080` |
| Certbot | 申请 DV 证书复现画像 | 只写测试域 | `certonly --standalone` |
| crt.sh | 证书透明日志查询 | 只读 | `?q=%.example.test` |
| urlscan.io | 多 UA/地区页面快照 | 只读 | 提交 URL 看 DOM |
| VirusTotal | 域名/URL 信誉 | 只读 | Relations、Comments |
| Entra 登录日志 | 会话与条件访问审计 | 只读 | `SignInLogs`、`AuditLogs` |
| Microsoft Graph PowerShell | 拉取登录日志 | 只读 | `Get-MgAuditLogSignIn` |
| KQL / Sentinel | 关联双 IP、双 UA | 只读 | `summarize make_set` |
| Playwright | 复现登录流与 cookie | 可写（测试） | `context.cookies()` |
| Burp Suite | 拦截与重放登录请求 | 只读（代理） | Proxy、Repeater |

下面脚本只解析本地保存的 HAR 文件，列出设置 cookie 的域、表单 action 与第三方资源，不发起任何网络请求：

```python
#!/usr/bin/env python3
# aitm_har_audit.py —— 只读分析 HAR，定位反代型钓鱼的页面特征
import json
import sys
from collections import defaultdict
from urllib.parse import urlparse

def load_har(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def main(path: str) -> int:
    har = load_har(path)
    entries = har.get("log", {}).get("entries", [])
    cookie_hosts = defaultdict(set)
    form_actions = set()
    hosts = set()
    for e in entries:
        req = e.get("request", {})
        url = req.get("url", "")
        host = urlparse(url).hostname or ""
        hosts.add(host)
        for h in e.get("response", {}).get("headers", []):
            if h.get("name", "").lower() == "set-cookie":
                cookie_hosts[host].add(h.get("value", "").split(";")[0][:80])
        post = req.get("postData", {})
        if post:
            for p in post.get("params", []):
                if p.get("name") in ("action", "redirect_uri", "returnUrl"):
                    form_actions.add(p.get("value", ""))
    print("[+] 请求涉及的域：")
    for h in sorted(hosts):
        print("   ", h)
    print("[+] 设置 cookie 的域：")
    for h, vals in sorted(cookie_hosts.items()):
        print(f"    {h}: {len(vals)} 个 cookie")
    print("[+] 表单/跳转参数：")
    for a in sorted(form_actions):
        print("   ", a[:160])
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "trace.har"))
```

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 以为启用 MFA 就不会被钓鱼 | AiTM 中继的是已完成 MFA 的会话 | 查登录日志是否只有一次 MFA、后续 token 刷新来自新 IP |
| 只看域名黑名单 | 攻击者用新注册域、合法托管与云前端 | 结合证书年龄、资源引用、页面行为综合判定 |
| 忽略 `ESTSAUTHPERSISTENT` | 持久 cookie 可在浏览器重启后继续复用 | 检查 cookie 的过期时间与设备指纹 |
| 认为 HTTPS 就安全 | DV 证书几秒即可签发 | `openssl s_client` 看 issuer 与 SAN |
| 假设 cookie 绑定 IP | 多数 IdP 默认不绑定会话与 IP | 在实验租户中用不同出口 IP 复用 cookie 验证 |
| 只改密码不吊销 token | refresh token 仍可续期 | 同时执行 `Revoke-MgUserSignInSession` 并检查 refresh token |
| 忽略条件访问的排除项 | 排除组、旧协议、第三方客户端常被绕过 | 导出条件访问策略，逐条核对适用范围 |
| 只看用户端浏览器历史 | 攻击者在另一台设备复用会话，用户端可能无异常 | 以 IdP 登录日志与邮箱审计为主证据 |

## 进阶方向

- 研究 Entra Token Protection 与设备绑定策略对 cookie 重放的限制边界，建立版本矩阵。
- 用 CAE 与风险检测做近实时吊销，评估「检测到即断会话」的延迟。
- 构建 phishlet 检测器：比较页面资源图与官方登录页的差异，识别全代理与混合改写。
- 分析住宅代理与 ASN 画像，建立「同一会话跨 ASN」的评分模型。
- 跟踪 PhaaS 生态在 2026-03 取缔后的迁移，关注自建 Go/Python 反代的指纹。
- 把 OAuth 同意钓鱼与设备码钓鱼纳入同一套「非密码凭据」检测框架。

## 参考来源

1. [Cloudflare, "Tycoon 2FA Takedown", 2026-03-04，](https://cloudflare.com/threat-intelligence/research/report/tycoon-2fa-takedown)（访问于 2026-12-14）
2. [Europol, "Global phishing-as-a-service platform taken down in coordinated public-private action", 2026-03-04，](https://europol.europa.eu/media-press/newsroom/news/global-phishing-service-platform-taken-down-in-coordinated-public-private-action)（访问于 2026-12-14）
3. [Microsoft On the Issues, "Defending the gates How a global coalition disrupted Tycoon 2FA", 2026-03-04，](https://blogs.microsoft.com/on-the-issues/2026/03/04/how-a-global-coalition-disrupted-tycoon)（访问于 2026-12-14）
4. [IETF RFC 9700, "Best Current Practice for OAuth 2.0 Security"，](https://datatracker.ietf.org/doc/html/rfc9700)（访问于 2026-12-14）
5. [MITRE ATT&CK, "T1557 Adversary-in-the-Middle"，](https://attack.mitre.org/techniques/T1557/)（访问于 2026-12-14）
6. [MITRE ATT&CK, "T1539 Steal Web Session Cookie"，](https://attack.mitre.org/techniques/T1539/)（访问于 2026-12-14）
7. [Microsoft Learn, "Conditional Access Session controls"，](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session)（访问于 2026-12-14）
8. [Microsoft Learn, "Authentication strengths"，](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)（访问于 2026-12-14）
