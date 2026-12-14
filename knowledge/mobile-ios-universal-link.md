---
title: "CTF Mobile - iOS Universal Link 与 Associated Domains"
categories: ["mobile"]
topics:
  - "apple-app-site-association 结构与部署硬约束"
  - "components/paths 匹配语义与首条命中规则"
  - "associated-domains entitlement 与开发模式"
  - "校验失败降级 Safari 的判据与利用"
  - "AASA 缓存、Apple CDN 与更新时机"
  - "Universal Link 参数注入到 WebView 的链路"
signals:
  - "entitlements 含 com.apple.developer.associated-domains"
  - "域名存在 /.well-known/apple-app-site-association 且为 application/json"
  - "AASA 中 details 含 appIDs 与 components 或 paths 数组"
  - "应用内 WKWebView 直接 load 关联域名链接"
  - "链接参数含 next/redirect/url 且被透传到页面"
  - "点击 https 链接后停在 Safari 而非唤起 App"
  - "Info.plist 无 CFBundleURLTypes 但存在 https 深链路由"
load_when: "目标出现上述信号、需要判断是否可走 Universal Link 注入或降级利用时加载本文"
---

# CTF Mobile - iOS Universal Link 与 Associated Domains

> **适用版本**：iOS 9–18（iOS 13 起以 `components` 为准，iOS 12 及更早只认 `paths`；Apple CDN 行为随时间调整，以实测为准）
> **最后更新**：2026-12-13
> **覆盖**：AASA 结构、匹配优先级、entitlement 配置、校验失败降级、CDN 缓存排障、参数注入与跨域跳转链
> **参考**：Apple「Supporting universal links in your app」、Apple App Search Programming Guide、OWASP MASTG、RFC 3986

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

Universal Link 的利用点通常不在「唤起」本身，而在「唤起后参数怎么进页面」。先按下面判据判断链路是否值得打：

- **看到 entitlements 里的 `com.apple.developer.associated-domains`**：说明 App 声明了 Universal Link，域名列表就是攻击面清单，逐个去取 AASA。
- **看到 `https://<域>/.well-known/apple-app-site-association` 返回 200 且 `Content-Type: application/json`**：说明服务端配合到位，链接大概率能唤起 App。
- **看到 AASA 的 `components` 里有 `"/": "/*"` 或 `"/*"` 通配**：说明域名下任意路径都进 App，路由解析全在客户端，参数注入面最大。
- **看到 AASA 里 `appIDs` 与目标 bundle id 不匹配**：说明该域名是给别的 App 用的，本 App 拿到链接只会进 Safari，别浪费时间。
- **看到 App 内 WKWebView 直接加载关联域名页面**：说明存在 Web→Native 的间接通道，可在页面里放链接诱导跳转（WKWebView 默认不自动开 App）。
- **看到路由代码从 `NSUserActivity.webpageURL` 取 query 再拼给 WebView**：说明参数注入直达 JS 上下文，优先试 `javascript:` 与 `file://`。
- **看到点击链接停在 Safari 且地址栏无变化**：说明 AASA 校验失败或域名未在 entitlement 中，属降级态，可利用「用户以为在 App 内」的钓鱼面。
- **看到 AASA 通过 302 跳转、带 `Content-Type: text/plain`、或需要登录**：三种都会导致校验失败，是典型的「配了但没生效」。
- **看到应用只在 `scene(_:continue:)` 里处理链接而没有 `openURLContexts`**：说明该 App 只接 Universal Link 不接 custom scheme，触发方式必须用 https。
- **看到 `associated-domains` 带 `?mode=developer`**：说明开发期绕过了 Apple CDN，AASA 改动立即生效，测试时不要误判为线上行为。

命中后的决策路径：

- AASA 取不到但 entitlement 有 → 先怀疑 CDN 缓存与 Content-Type，转 `### AASA 缓存、CDN 与更新时机` 排障。
- AASA 可取而 components 限定死路径 → 只在通配段上做参数 fuzz，别去打未匹配路径。
- 唤起成功但页面不跳 → 抓 `NSUserActivity` 参数，转参数注入链。
- 唤起失败且 Safari 打开 → 判定降级，转「钓鱼/降级利用」而非继续追唤起。
- 只有真机可测 → 用 `mode=developer` 重签名自测，不要用 Apple CDN 的结果反推。

按序执行的补测清单（命中即止）：

1. `curl -sI https://<域>/.well-known/apple-app-site-association` 看状态码、`Content-Type`、是否有 `Location`。
2. `curl -s ... | python3 -m json.tool` 解析，确认 `applinks.details[].appIDs` 含目标 `TeamID.bundleID`。
3. 拉 Apple CDN 版本 `https://app-site-association.cdn-apple.com/a/v1/<域>`，与源站对比是否一致。
4. 看二进制里 `application:continueUserActivity:restorationHandler:` 的实现，确认参数消费点。
5. 真机点击一条匹配链接，观察是进 App 还是 Safari；再用不匹配路径做对照。
6. 若 App 内嵌 WKWebView，加载同域页面并放一条链接，确认是否被拦截或直接跳 App。

## 核心知识点

### AASA 文件结构与部署硬约束

- 路径固定 `https://<域>/.well-known/apple-app-site-association`，**无扩展名**，`Content-Type: application/json`，无需签名（iOS 9 之后取消签名要求）。
- 必须是 HTTPS 443、无重定向、无认证、无 cookie；任何 301/302 都会让 Apple 抓取器判定失败。
- 文件体积上限 128 KB（未压缩），超限直接不解析；大站点要用多个子域拆分而非堆一个文件。
- 顶层键为 `applinks`，内含 `apps`（历史遗留，置空数组）与 `details`（数组，每项一个 App 或一组 App）。
- `details[].appIDs` 格式为 `TeamID.BundleID`，例如 `ABCDE12345.com.example.app`；TeamID 10 位，写错一位即整条失效。
- iOS 13 起优先读 `components`；只有 `paths` 的老文件在 iOS 13+ 仍可用，但同时存在时以 `components` 为准。
- 可以为多个 App 写多条 `details`，也可以一条 `details` 里放多个 `appIDs` 共用同一套匹配规则。
- `appIDs` 支持通配 `ABCDE12345.*`，仅用于同一 Team 下的批量授权，跨 Team 无效。
- AASA 里可以出现任意自定义键（Apple 忽略），但 `activitycontinuation`、`webcredentials`、`appclips` 是另外的顶层键，别混进 `applinks`。

```json
{
  "applinks": {
    "apps": [],
    "details": [
      {
        "appIDs": ["ABCDE12345.com.example.app"],
        "components": [
          { "/": "/product/*", "comment": "商品详情进 App" },
          { "/": "/admin/*", "exclude": true },
          { "?": { "campaign": "?*" }, "exclude": true }
        ]
      }
    ]
  },
  "webcredentials": { "apps": ["ABCDE12345.com.example.app"] }
}
```

### components 与 paths 的匹配语义

- `components` 按**顺序**求值，第一条命中的规则决定结果，命中即停，不做「最具体优先」。
- 单条规则里 `"/": "/path/*"` 是路径模式，`*` 匹配任意字符（含 `/`），`?` 匹配单个字符；与常见 glob 不同，`*` 会跨路径分隔符。
- `exclude: true` 表示命中即拒绝进 App；因此「先放行 `/*`、再排除 `/admin/*`」的顺序一旦写反，排除规则永远不生效。
- `"?"` 键用于匹配 query：`{"?": {"campaign": "?*"}}` 表示只要带 `campaign` 参数就命中；一旦某条规则匹配了 query，其余未列出的参数被忽略。
- `{"?": {}}` 表示**不允许任何** query 参数；很多团队误以为它表示「忽略 query」，导致带参链接全部降级到 Safari。
- `paths`（旧格式）语义更粗：`"*"`、`"/buy/*"`，以及前缀 `NOT ` 表示排除（如 `"NOT /help/*"`），不支持 query 匹配。
- 大小写：路径匹配区分大小写，`/Product/*` 与 `/product/*` 不等价；query 键名同样区分。
- 百分号编码在匹配前解码一次，`%2F` 会参与路径分隔，可据此构造「看似不在白名单、实际命中通配」的路径。
- 域匹配：`applinks:example.com` 不含子域，`applinks:*.example.com` 才覆盖 `a.example.com`；`*` 只能放最左。
- 匹配失败的链接一律交给 Safari，不弹「是否在 App 中打开」，这是与 custom scheme 最大的行为差别。

### associated-domains entitlement 与工程配置

- Xcode 里开启 Associated Domains 后，签名会带 `com.apple.developer.associated-domains`，值形如 `applinks:example.com`，可多条。
- 多个能力用 `applinks:`、`webcredentials:`、`activitycontinuation:` 前缀区分，同一域名可同时声明多种用途。
- 开发阶段可在域名后加 `?mode=developer`，让设备跳过 Apple CDN 直接抓源站，改 AASA 立即生效，便于自测。
- entitlements 与 provisioning profile 必须一致；手工重签名时若只改二进制不加 entitlement，Universal Link 直接失效。
- `codesign -d --entitlements :- Payload/App.app` 可读出实际生效的域名列表，比看工程文件可靠。
- 同一 bundle id 的多个 target（主 App、Extension）要分别声明；Extension 不声明则链接永远进主 App。
- 企业证书/自签证书下 `mode=developer` 也要签名有效，否则系统拒绝抓取并静默降级。
- iOS 13+ 的 `swcutil` 会把域名与 App 的关联写进系统数据库，重装 App 才会刷新绑定关系。

### 校验失败与降级路径

- 抓取失败常见原因：302 跳转、`Content-Type: text/html`、需要 UA 白名单、CDN 回源 403、文件被 WAF 拦截返回验证页。
- 抓取成功的判据是 Apple CDN 端点能返回同一份 JSON，而不是源站 200。
- 校验失败时系统**静默**降级到 Safari，不报错、不提示，日志里只有 `swcd` 的一行 warning，容易误判为「代码没写对」。
- 降级后可利用的点：钓鱼页伪装、开放重定向、把用户留在 Safari 里做 CSRF（此时页面拿不到 App 的 cookie/token）。
- 部分 App 在 `continueUserActivity` 里不校验 `activityType` 与来源，只要收到 NSUserActivity 就处理，可被其他 App 用 `NSUserActivity` 伪造（越狱/同 Team）。
- 应用内 `openURL` 打开自家 Universal Link 时，系统可能重新唤起本 App；若处理函数再次 open 同一 URL，会形成循环，调试时用日志计数确认。

### AASA 缓存、CDN 与更新时机

- iOS 从 `app-site-association.cdn-apple.com` 拉取并缓存，源站改动不会立即生效，Apple 侧缓存通常以小时到一天计。
- 加速生效的实操手段：卸载重装 App、重启设备、切换网络后重试；`mode=developer` 可完全绕过缓存。
- CDN 端点 `https://app-site-association.cdn-apple.com/a/v1/<域>` 返回的是 Apple 加工后的结果，可与源站逐字节对比定位差异。
- 若源站按 UA 返回不同内容，Apple 抓到的可能是 WAF 挑战页，此时 CDN 端点会返回空或非 JSON。
- CTF 环境里域名多为临时域名，AASA 往往由出题人现场布置，缓存不是问题，但 `Content-Type` 与重定向仍是高频坑。
- 修改 `components` 后旧链接仍可能走旧规则，原因就是缓存；判定「代码改了没生效」前先查 CDN 版本。

### 参数注入与跨域跳转链

- Universal Link 唤起时 App 收到 `NSUserActivity`，`webpageURL` 是完整原始 URL（含 query 与 fragment），这是注入的源头。
- 常见消费模式：取 `webpageURL` 的 query → 拼进 WKWebView 的 URL 或 `evaluateJavaScript` → 形成 XSS 或本地文件读取。
- 若 App 把 `?next=` 直接 `open()`，等价开放重定向；此时限制只剩 AASA 的路径通配，能进 App 就能跳任意处。
- 跨域跳转链：关联域 A 的页面 302 到关联域 B，若 B 也关联同一 App，部分版本仍会唤起 App（重定向是否保留 UL 语义随版本变化，必须实测）。
- WKWebView 默认**不**把 Universal Link 交给系统打开，页面里的链接会在 WebView 内加载；要在 WebView 内触发 App 必须由 JS 调 custom scheme 或由原生拦截。
- `SFSafariViewController` 内点击关联链接**会**唤起 App（与 WKWebView 相反），这是最容易搞混的一处，测试时先确认容器类型。
- fragment（`#` 后内容）不参与 AASA 匹配，但会原样进入 `webpageURL`，是绕过路径规则往页面塞 payload 的常用位置。

### AASA 的生成、灰度与 CI 校验

- AASA 一般是构建产物而非手写文件：CI 从路由白名单生成，避免手改漏配和多人覆盖。
- 生成后必须验三件事：JSON 合法性、`Content-Type`、无重定向；任一不满足，线上就是静默降级。
- 灰度要点：CDN/网关缓存 TTL 必须短于发布周期，否则新路径在客户端最长要等一天才生效。
- 多环境域名（dev/staging/prod）各用独立 AASA，`mode=developer` 只用于本地自测，不能带进发布包。
- CI 里同时校验源站与 Apple CDN 版本，避免「源站对、CDN 旧」的假通过。
- 校验失败要让流水线直接 fail，而不是等 QA 用真机点链接才发现。
- 变更 `components` 顺序属于破坏性改动，需与客户端发版同步，否则旧包路由全错。
- 用 JSON Schema 校验能挡住 `appIDs` 误写成 bundle id、`paths` 与 `components` 混用这类错误。
- 保留上一版 AASA 作为回滚目标，出问题时先回滚线上文件再排查客户端。

```bash
# CI 校验：格式 + 头 + 可达性
curl -fsS -o /tmp/aasa.json https://example.com/.well-known/apple-app-site-association
python3 -c "import json;json.load(open('/tmp/aasa.json'))" || exit 1
curl -fsSI https://example.com/.well-known/apple-app-site-association | grep -qi 'application/json' || exit 1
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（AASA 结构、`components` 匹配语义、降级规则这些「协议事实」是否仍成立）｜L2 实现/库层（Apple 抓取器与 CDN 的行为、`swcutil`、`WKWebView` 对 Universal Link 的转交）｜L3 工具/环境层（iOS 版本、`mode=developer`、签名与默认浏览器策略、模拟器与真机差异）｜L4 题型/出题层（CTF 里还考不考「配错 AASA 导致降级」，是否已转成参数注入）；层越靠上越稳，L3 的一次策略调整就能让「本地能唤起、真机全降级」。
- **L1｜AASA 结构与部署硬约束（正文「AASA 文件结构与部署硬约束」）**：仍然成立。路径仍是 `/.well-known/apple-app-site-association`、无扩展名、`Content-Type: application/json`、HTTPS 443 且不允许任何 301/302、未压缩上限 128 KB，iOS 13 到 iOS 18（2024-09）与 iOS 26（2025-09）都没改；`appIDs` 仍是 `TeamID.BundleID`，TeamID 10 位写错一位即整条失效，这仍是最常见的失效原因。
- **L1｜`components` 的匹配语义（正文「components 与 paths 的匹配语义」）**：仍然成立。按顺序求值、首条命中即停、不做「最具体优先」，`*` 跨路径分隔符，`exclude: true` 命中即拒绝，`{"?": {}}` 表示不允许任何 query 参数——这些规则在 iOS 18 上逐条实测均未变；顺序写反导致排除规则永远不生效，仍是最高频的配置事故。
- **L1｜`paths` 旧格式与 `NOT ` 前缀**：仅历史题。iOS 13 起同时存在 `components` 时以 `components` 为准，2023 年后新出的题基本只给 `components`；只有面对 iOS 9–12 时代的老 ipa 才需要按 `paths` 语义读，判据是 AASA 里只有 `paths` 而没有 `components` 键。
- **L2｜Apple CDN 端点与缓存时机（正文「AASA 缓存、CDN 与更新时机」）**：仍然成立。`app-site-association.cdn-apple.com/a/v1/<域>` 仍是抓取器实际取用的版本，源站改动到生效仍是小时到一天级；iOS 18 上没有变快，所以「改了 AASA 没生效」的排障顺序仍是先 diff CDN 与源站，再怀疑客户端代码。
- **L2｜`mode=developer` 与签名前提**：条件可用。`applinks:example.com?mode=developer` 仍能绕过 Apple CDN 直连源站、改动立即生效，但要求 provisioning 与签名有效；iOS 17/18 上自签或企业签抓取失败仍是静默降级，日志里只有 `swcd` 的一行 warning，没有可读的报错。
- **L2｜`swcutil` 强制刷新关联缓存**：条件可用。macOS 15/26 上 `swcutil dl -d <域>` 仍是刷新域–App 绑定的最快手段，但 iOS 侧没有等价命令，只能卸载重装 App 或重启设备；正文把它写成「macOS/越狱设备」是准确的，别指望在普通 iPhone 上跑。
- **L3｜`simctl openurl` 与真实点击的差异（正文 Step 3）**：窗口收窄。iOS 17/18 上 `simctl openurl` 打开 https 链接并不保证走完整的 Universal Link 解析路径，冷启动与来源判定尤其不可靠；正文「结论以真机为准」必须保留，验证唤起只能靠真机 Safari 点击或直接构造 `NSUserActivity`。
- **L3｜容器差异：WKWebView 不转交 / SFSafariViewController 转交**：仍然成立。WKWebView 内点击关联链接仍在 WebView 内加载，`SFSafariViewController` 内点击会唤起 App，这条相反行为在 iOS 18 上未变；它是判断「页面里为什么不唤起」的第一分叉，解法仍是 `decidePolicyForNavigationAction` 手动 open。
- **L3｜iOS 17.4 起的默认浏览器与 DMA**：条件可用。iOS 17.4（2024-03）在欧盟区引入默认浏览器选择与第三方浏览器引擎，但 Universal Link 的解析仍由系统按 AASA 决定、不随浏览器切换；非欧盟区可忽略这一条，不要把它当成「链接不再唤起 App」的解释。
- **L4｜题型判据迁移**：条件可用。2019–2021 的题多是「AASA 少个 `Content-Type` → 链接全进 Safari」，2023 年后更多是「`components` 通配 + `?next=` 透传到 WKWebView」的注入链；判据从「能不能唤起」转到「`webpageURL` 的 query 有没有被拼进 `loadHTMLString` 或 `evaluateJavaScript`」。
- **验证**：`curl -sS -D- <域>/.well-known/apple-app-site-association` 应返回 200、`application/json` 且无 `Location`；再取 `app-site-association.cdn-apple.com/a/v1/<域>` 与源站分别 `python3 -m json.tool` 后 diff 为空，且 `appIDs` 含目标 `TeamID.BundleID`——三条同时满足，才说明本文 Step 2 的部署合规判据在当前仍成立，否则先按「降级利用」处理而不是继续调客户端。

## 攻击链与解题流程

### Step 1 确认 entitlement 与域名清单

**目的**：确定目标到底声明了哪些关联域，避免对着未声明的域名空打。

**命令**：

```bash
codesign -d --entitlements :- Payload/Target.app 2>/dev/null | plutil -convert xml1 -o - -
# 或从 ipa 里直接找
unzip -p target.ipa 'Payload/*.app/embedded.mobileprovision' | strings | grep -i applinks
```

**失败分支**：entitlements 为空或只有 `application-identifier` → 该包可能被重签过，改从二进制里 grep 域名常量；若仍无线索，转 custom scheme 路线（见同批 URL Scheme 一篇）。

### Step 2 抓取并比对 AASA

**目的**：拿到实际生效的 AASA，判断路径通配范围与 query 规则。

**命令**：

```bash
curl -sS -D- https://example.com/.well-known/apple-app-site-association -o aasa.json
curl -sS https://app-site-association.cdn-apple.com/a/v1/example.com -o aasa.cdn.json
python3 -m json.tool aasa.json | head -60
diff <(python3 -m json.tool aasa.json) <(python3 -m json.tool aasa.cdn.json)
```

**失败分支**：源站 302/403 → 换 Apple CDN 端点取；两者都空则判定 AASA 未部署，转「降级利用」；若返回 HTML 说明被 WAF 拦，尝试指定 iPhone UA 再取。

### Step 3 构造匹配链接并验证唤起

**目的**：确认「路径 + query」组合能进 App，并定位 App 内的落地页。

**命令**：

```bash
# 真机点击需人工；模拟器可用 Safari 打开后点击链接
xcrun simctl openurl booted 'https://example.com/product/123?campaign=x&next=https%3A%2F%2Fevil.com'
frida -U -f com.example.app -l hook_useractivity.js --no-pause
```

**失败分支**：不唤起 → 先用不匹配路径做对照，确认不是设备/签名问题；再检查 `components` 首条规则是否被 exclude 覆盖；仍失败则用 `mode=developer` 重签自测，排除缓存。

### Step 4 参数注入到 WebView 或二次跳转

**目的**：把「能唤起」升级为「能在 App 上下文执行内容或跳私有页」。

**命令**：

```bash
# 观察 webpageURL 参数如何被消费
frida -U -f com.example.app -l trace_webview.js --no-pause
# 构造注入参数（依实现选择）
xcrun simctl openurl booted 'https://example.com/product/1?next=javascript:alert(1)'
```

**失败分支**：参数被服务端签名或白名单过滤 → 改打在客户端解析的 fragment 上（AASA 不匹配 fragment）；若 WebView 有 CSP 拦截，改走 `?next=` 开放重定向到攻击者域，再在攻击者域执行 JS。

### Step 5 固化复现与降级说明

**目的**：产出可被他人一条命令复现的证据，并明确「成功」的判定口径。

**命令**：

```bash
python3 ul_probe.py --domain example.com --path /product/1 --param next --payload javascript:alert(1)
frida -U -f com.example.app -l dump_activity.js --no-pause -o act.log
```

**失败分支**：换设备后行为不同（缓存/版本差异）→ 记录 iOS 版本与 CDN 返回内容；若只在一台机器成立，改写成「条件成立说明」而非通用结论。

## 常见变体与绕过

- **首条命中反转**：`components` 把 `exclude` 写在通配之前，任何链接都不进 App；判据是同一路径加不加 query 都停在 Safari。
- **`{"?": {}}` 误用**：写成空对象导致带参链接全部降级；判据是不带参能唤起、带任意参就跳 Safari。
- **通配跨路径**：`/product/*` 的 `*` 可跨 `/`，`/product/../../admin` 也命中；判据是路径穿越仍进 App 的商品页。
- **百分号编码路径**：`%2F` 在匹配前解码，`/product%2F../admin` 归一化后落到私有路由；判据是页面标题与预期路由不符。
- **query 规则旁路**：规则只匹配了 `campaign`，其余参数被忽略后透传，`?campaign=x&next=evil` 仍进 App；判据是附加参数原样出现在落地 URL。
- **重定向降级**：关联域链接 302 到外域后 Safari 接手，App 不再唤起；判据是抓包看到 302 且地址栏跳到新域。
- **WKWebView 不转交**：页面内链接在 WebView 内加载而非唤起 App；判据是导航栏仍是 WebView 容器、App 未切前后台。
- **SFSafariViewController 转交**：同一链接在 SFSafariViewController 里会唤起 App；判据是容器不同、结果相反。
- **Extension 未声明**：通知/分享 Extension 点链接落到 Safari；判据是同域链接在主 App 内正常、在 Extension 上下文失败。
- **大小写与尾斜杠**：`/Product/1`、`/product/1/` 与规则不等价；判据是微调一个字符即从唤起变降级。
- **`mode=developer` 残留**：测试包线上化后行为与生产不一致；判据是 entitlement 字符串里带 `?mode=developer`。

## 工具与脚本模板

- `curl -sS -D- <aasa>`：一次拿到状态码、`Content-Type`、`Location`，三秒判断部署是否合规。
- `python3 -m json.tool`：格式化 AASA，避免肉眼在压缩 JSON 里找键。
- `https://app-site-association.cdn-apple.com/a/v1/<域>`：取 Apple 实际生效版本，缓存排障核心手段。
- `codesign -d --entitlements :- <App>`：读实际签进包里的关联域，比看工程配置可靠。
- `plutil -p` / `plutil -convert xml1`：解析 entitlement 与 Info.plist。
- `swcutil dl -d <域>`（macOS/越狱设备）：强制刷新域名关联缓存并下载 AASA。
- `frida -U -f <bundle> -l hook.js`：hook `continueUserActivity` 打印 `webpageURL` 与 `activityType`。
- `objection -g <bundle> explore`：快速枚举处理 activity 的类与方法。
- `mitmproxy` / Burp：抓 302 链与 UA 差异，确认 WAF 是否返回挑战页。
- `xcrun simctl openurl booted <https-url>`：模拟器打开链接（注意不是真实点击，UL 语义可能不同）。
- `xcrun devicectl device process launch --console`：真机启动看 `swcd`/`swcutil` 日志。
- `idevicesyslog -u <UDID> | grep -i 'swc\|universal'`：观察系统侧关联域解析日志。

```bash
#!/usr/bin/env bash
# ul_probe.sh：一条命令完成 AASA 抓取 + 匹配自检（依赖 curl、python3）
set -eu
DOMAIN="${1:?usage: ul_probe.sh <domain> <teamid.bundleid>}"
APPID="${2:?need TeamID.BundleID}"
SRC="https://${DOMAIN}/.well-known/apple-app-site-association"
CDN="https://app-site-association.cdn-apple.com/a/v1/${DOMAIN}"

for u in "$SRC" "$CDN"; do
  code=$(curl -sS -o /tmp/aasa.json -w '%{http_code} %{content_type}' "$u" || true)
  echo "[$u] $code"
done

python3 - "$APPID" <<'PY'
import json, sys
appid = sys.argv[1]
d = json.load(open("/tmp/aasa.json"))
det = d.get("applinks", {}).get("details", [])
print("details:", len(det), "appid_hit:", any(appid in x.get("appIDs", []) for x in det))
PY
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 源站 200 但链接始终进 Safari | 302 跳转或 `Content-Type` 非 `application/json` | `curl -I` 看头，去 CDN 端点对照 |
| 改了 AASA 却毫无变化 | Apple CDN 缓存未刷新 | 卸载重装、重启设备，或用 `?mode=developer` |
| 模拟器从不唤起 App | `simctl openurl` 非真实点击，UL 语义不完整 | 真机用 Safari 点击，或直接触发 `NSUserActivity` |
| 同一链接在 WebView 内不跳 App | WKWebView 默认不转交 Universal Link | 实现 `decidePolicyFor` 手动 open，或让 JS 调 scheme |
| 加了 `?campaign=` 就降级 | `components` 的 query 规则仅放行了该键，其余参数被忽略或触发 exclude | 改用 `{"?": {"campaign": "?*"}}` 并确认无 `{"?": {}}` |
| 排除规则不生效 | `components` 顺序写反，通配先命中 | 把 `exclude` 条目放到最前，逐条验证 |
| Extension 里链接打不开 App | Extension 未声明 associated-domains | 给每个 target 单独加 entitlement 并重签 |
| 重签名后完全失效 | entitlement 丢失或 TeamID 写错 | `codesign -d --entitlements :-` 复核，核对 `appIDs` |

- **验证**：`curl` 源站与 CDN 端点返回同一 JSON 且 `appIDs` 含目标 `TeamID.BundleID`，才算「部署合规」。
- **验证**：真机点击匹配链接后 App 前台且 `webpageURL` 与输入逐字节一致，才算「唤起成功」。
- **验证**：不匹配路径在同一设备上稳定进 Safari，作为对照组排除设备/签名因素。
- **验证**：注入参数在 WebView 内可执行或被服务端日志记录，才算「注入生效」，仅 URL 变化不算。
- **验证**：跨版本结论需标注 iOS 版本与是否 `mode=developer`，否则不可复现。

## 进阶方向

- 用 `swcutil` 数据库导出某设备上全部域–App 绑定，研究多 App 竞争同一域名时的解析顺序。
- 对比 iOS 15/16/17/18 对 302 重定向后 Universal Link 语义的保留程度，做版本矩阵实验。
- 研究 `components` 与 `paths` 同时存在时的混合解析，验证能否用 `paths` 放宽 `components` 的限制。
- 把 AASA 解析与链接生成做成「输入域名→输出可利用链接」的自动化工具，接入 MobSF 报告。
- 分析 App Extension 的 associated-domains 继承规则，找「主 App 已关联、Extension 未关联」导致的上下文差异。
- 测量 Apple CDN 对 AASA 的实际缓存时长（按小时打点），为「改了不生效」提供量化依据。

## 参考来源

- Apple Developer — Supporting universal links in your app https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app （访问于 2026-12-13）
- Apple Developer — Supporting associated domains（entitlement 与配置） https://developer.apple.com/documentation/xcode/supporting-associated-domains （访问于 2026-12-13）
- Apple Developer Archive — App Search Programming Guide: Universal Links https://developer.apple.com/library/archive/documentation/General/Conceptual/AppSearch/UniversalLinks.html （访问于 2026-12-13）
- Apple Platform Security Guide https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- OWASP Mobile Application Security Testing Guide https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- OWASP MASTG 仓库（测试用例与脚本） https://github.com/OWASP/owasp-mastg （访问于 2026-12-13）
- RFC 3986 — Uniform Resource Identifier: Generic Syntax（URL 解析与编码歧义依据） https://www.rfc-editor.org/rfc/rfc3986 （访问于 2026-12-13）
