---
title: "CTF Mobile - iOS URL Scheme 注册与劫持"
categories: ["mobile"]
topics:
  - "CFBundleURLTypes 声明解析与 scheme 注册表提取"
  - "open(_:) 与 UIScene 冷启动入口的差异定位"
  - "openURL 参数未校验导致的越权与本地文件读取"
  - "scheme 冲突抢占与 OAuth 回调劫持链"
  - "Universal Link 兜底、降级与 iOS 18 行为实测"
signals:
  - "Info.plist 存在 CFBundleURLTypes，CFBundleURLSchemes 含自定义 scheme"
  - "二进制字符串出现 application(_:open:options:) 或 scene(_:openURLContexts:)"
  - "URL 形如 myapp://login?token= 或 myapp://pay?amount="
  - "OAuth 授权回调 redirect_uri 使用自定义 scheme"
  - "canOpenURL 调用点缺少 LSApplicationQueriesSchemes 白名单"
  - "WebView 中出现 window.location.href 拼接 scheme 字符串"
  - "启动日志打印 handleURL 或 openURLContexts 的完整入参"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Mobile - iOS URL Scheme 注册与劫持

> **适用版本**：iOS 9–18（iOS 13 起 UIScene 生命周期，iOS 17/18 的具体约束以真机实测为准）；动态验证常用越狱 iOS 12–16
> **最后更新**：2026-12-13
> **覆盖**：scheme 静态提取、openURL 入口定位、参数注入与越权、scheme 冲突抢占、OAuth 回调劫持、Universal Link 兜底与复现脚本
> **参考**：Apple Information Property List Key Reference、Apple Platform Security、OWASP MASTG、Frida/objection 文档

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

拿到 ipa 或已安装的 bundle 后，先判断「这个 scheme 是不是真攻击面」，再决定要不要上动态工具。以下判据按出现频率排序：

- **看到 `CFBundleURLTypes` 且 `CFBundleURLSchemes` 有自定义串**：说明系统允许任意 App、Safari、其他 WebView 唤起它，攻击面成立。
- **看到 `application(_:open:options:)`、`application(_:handleOpenURL:)` 或 `scene(_:openURLContexts:)` 实现**：说明入口后面有业务逻辑，重点从「能不能唤起」转到「参数怎么被消费」。
- **看到 URL 参数名含 `url`/`target`/`redirect`/`path`/`file`/`code`/`token`**：说明大概率有二次跳转或文件读取，优先 fuzz 这几个 key，而不是乱扫。
- **看到 OAuth 常量（client_id、redirect_uri）与自定义 scheme 同现**：说明回调可被抢占，接着查 PKCE 与 `state` 是否每次都变。
- **看到 `canOpenURL:` 却没有 `LSApplicationQueriesSchemes`**：iOS 9+ 下该调用恒返回 false（且首次会打 XPC 日志），要么是死代码，要么作者没测真机。
- **看到 WebView 里拼 `location.href = 'myapp://'`**：说明存在 Web→Native 触发链，在拿不到 adb/simctl 的场景下这是最稳的触发手段。
- **看到 `os_log` 或 `NSLog` 打印完整 URL**：参数会进系统日志，`log collect` 或 `idevicesyslog` 可取，适合无越狱取证。
- **看到 `CFBundleURLName` 是反向域名但 scheme 是 `fb…`/`wx…`/短随机串**：属于第三方 SDK 注册，参数校验通常比业务代码弱，优先打。
- **看到 `LSApplicationQueriesSchemes` 里有几十条第三方 scheme**：应用在做 App 存在性探测，这份列表同时是「本机能被谁唤起」的横向清单。
- **看到 handler 内 `UIApplication.shared.open(url)` 且 url 直接来自入参**：等价 Android 的 Intent 重定向，可从无特权入口跳到私有组件或外域。

判据命中后的决策路径：

- 只有声明、handler 为空或只做埋点 → 别 fuzz，直接转 OAuth 回调劫持链，用同 scheme 空壳 App 验证抢占。
- handler 存在且参数进 `URLComponents` → 进 Step 3，重点试双编码、`@`、`..`、大小写。
- handler 内出现二次 `open(url)` → 进 Step 4，构造 scheme 链跳到私有组件页。
- 回调为 `myapp://callback` 且流程无 PKCE → 先做抢占 PoC，再考虑收 code 换 token。
- 目标只能真机部署 → 走重签名 + `xcrun devicectl device process launch`，不要指望 `simctl` 覆盖全部冷启动路径。
- 只需要 flag 不需要 shell → 优先「参数进 WebView 读本地文件」路线，产出最直接。

按序执行的补测清单（命中即止）：

1. `plutil -p Info.plist` 拉全量 `CFBundleURLTypes`；plist 是二进制时先 `plutil -convert xml1`。
2. `strings -a <AppBinary> | grep -E '://'` 找未在 plist 声明的隐藏 scheme（SDK 动态注册很常见）。
3. 模拟器 `xcrun simctl openurl booted '<scheme>://probe'`，确认唤起成功并观察首屏变化。
4. 每个 scheme 追加三组参数：`?url=https://example.com`、`?path=/etc/passwd`、`?token=x`，对比响应与页面。
5. Frida hook handler 打印入参，确认是本地解析还是回传给服务端二次解析。
6. 涉及登录时完整抓一次 OAuth 流程，记录 `state` 是否每次随机会话变化、`code` 是否一次性。

## 核心知识点

### CFBundleURLTypes 声明与 scheme 提取

- plist 中键路径固定为 `CFBundleURLTypes` → 数组元素 → `CFBundleURLSchemes`（数组，可多个）与 `CFBundleURLName`（反向域名，仅用于标识）。
- 打包后 `Info.plist` 是二进制 plist，文件头 `bplist00`；`file Info.plist` 可直接看出，`plutil -convert xml1` 转换后才能 grep。
- scheme 语法遵循 RFC 3986：`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`，不允许下划线；带下划线的串一定是 SDK 私有格式而非真 scheme。
- scheme 比较大小写不敏感，但 `URLComponents.scheme` 返回时会保留原始大小写，做白名单时用 `lowercased()` 比较才不会漏。
- `CFBundleURLTypes` 缺失不代表没有入口：`openURL` handler 仍会被调用（系统不校验声明），声明只影响「别的 App 能否用 `canOpenURL` 探到你」。
- 未越狱设备上 plist 在 `Payload/<App>.app/Info.plist`；已安装设备在 `/var/containers/Bundle/Application/<UUID>/<App>.app/`，需 `frida-ps -Uai` 先拿 bundle id 定位。
- `codesign -d --entitlements :-` 能顺带看到 `application-identifier` 与 `com.apple.developer.associated-domains`，后者是 Universal Link 兜底的判据。
- 常见大厂 scheme 命名规律：`品牌缩写 + 用途`，如登录、支付、分享各一条，分别对应不同 handler，要逐条打而不是只打第一条。

```bash
unzip -o target.ipa -d ipa_out
PLIST=ipa_out/Payload/Target.app/Info.plist
plutil -convert xml1 "$PLIST" -o /tmp/info.xml
/usr/libexec/PlistBuddy -c "Print :CFBundleURLTypes" "$PLIST"
plutil -p "$PLIST" | grep -A3 CFBundleURLSchemes
strings -a "ipa_out/Payload/Target.app/Target" | grep -Eo '[a-zA-Z][a-zA-Z0-9+.-]*://' | sort -u
```

### open(_:) 与 UIScene 冷启动入口

- iOS 9+ 首选 `application(_:open:options:)`，`options[.sourceApplication]` 能拿到来源 bundle id，很多 App 只靠它做来源校验，可被伪造（模拟器/越狱）。
- iOS 13 起若 App 使用 UIScene，`application(_:open:options:)` **不再被调用**，改走 `scene(_:openURLContexts:)`；只 hook 前者会得到「脚本没触发」的假象。
- 冷启动（进程未运行）时 URL 通过 `scene(_:willConnectTo:options:)` 的 `connectionOptions.urlContexts` 传入，热启动才走 `openURLContexts`，两条路径要分别 hook。
- SwiftUI 生命周期用 `.onOpenURL { url in }`，对应底层仍是 UIScene，hook 点选 `UIApplication` 私有方法 `_applicationOpenURL:...` 更稳。
- `UIApplication.open(_:options:completionHandler:)` 是 iOS 10 起的现行 API，旧 `openURL:` 已废弃但仍大量存在；两者都受 `LSApplicationQueriesSchemes` 限制的只有 `canOpenURL:`。
- handler 返回值 Bool 只表示「我处理了」，与是否完成业务无关；调试时不要以返回值为准判断链路是否走通。
- 同一 URL 连续触发两次时，部分 App 会对相同 URL 去重（`scene` 层按 session 去重），fuzz 时给每次请求加随机 query 才能保证都进 handler。

```swift
// 典型脆弱实现：入参直接二次 open，未校验 scheme/host
func scene(_ scene: UIScene, openURLContexts ctx: Set<UIOpenURLContext>) {
    guard let url = ctx.first?.url,
          let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return }
    let next = comps.queryItems?.first(where: { $0.name == "url" })?.value ?? ""
    if let target = URL(string: next) {   // 缺白名单，等价开放重定向
        UIApplication.shared.open(target)
    }
}
```

### 参数注入面与解析歧义

| 参数形态 | 危险点 | 典型利用效果 |
| --- | --- | --- |
| `?url=` / `?target=` | 直接透传给 `open()` | 跳出沙箱到任意 scheme/https 域 |
| `?path=` / `?file=` | 拼进 `Bundle.main.path` 或 `FileManager` | 读 bundle 内配置、跳 `../` 读容器文件 |
| `?token=` / `?code=` | 无来源校验 | 用他人 token 直接进登录态页面 |
| `?scheme=` | 参与 `canOpenURL` 判断后跳转 | 绕过 scheme 白名单（先探测再跳） |
| `?title=` / `?msg=` | 进导航栏或弹窗 | 钓鱼文案、UI 欺骗 |
| 裸 fragment `#` | 被 WebView 当本地锚点解析 | 触发 `file://` 相对路径加载 |

- `URLComponents.queryItems` 只解码一次：服务端若再 `removingPercentEncoding` 一次，`%252e%252e%252f` 会在第二次变成 `../`。
- `+` 在 query 中是否转空格取决于解析器，`URLComponents` 不转、`URLQueryAllowed` 编码时保留，双方假设不一致即可构造绕过。
- `URL(string:)` 对 `myapp://trusted.com@evil.com/p` 解析出 host=`evil.com`、user=`trusted.com`，只做 `hasPrefix("trusted.com")` 的校验必被绕过。
- `hasPrefix(@"myapp://safe")` 拦不住 `myapp://safe.evil.com`，也拦不住 `myapp://safe%2eevil.com`（未解码时前缀仍匹配）。
- 路径拼接若用 `NSString.appendingPathComponent` 传入 `../../`，会规整化；用字符串 `+` 拼接则不会，二者行为差异是常见漏点。
- 参数进入 `WKWebView.load(URLRequest)` 时，`file://` 与 `javascript:` 是否被拦取决于 `WKWebViewConfiguration` 与 iOS 版本，需逐版本验证。

### scheme 冲突与抢占

- iOS 对同 scheme 多 App 注册**不承诺优先级**，实际表现受安装顺序、系统版本影响，常见为「最后安装者或被系统选中的那个」直接接管，无选择弹窗。
- `canOpenURL:` 在 iOS 9+ 必须在 `LSApplicationQueriesSchemes` 中声明目标 scheme，否则恒 false；列表上限 50 条，超出部分被忽略。
- 抢占验证的最小代价：写一个只声明同 scheme、handler 内把入参写日志的空壳 App，与目标 App 同机安装后触发回调。
- 恶意 App 抢占成功的判据不是「目标没被唤起」，而是「目标收到的 code 从未被消费」+「攻击 App 日志里出现完整 URL」。
- 越狱设备可直接用 `cycript`/Frida 在 SpringBoard 侧观察 scheme 解析，省去写空壳 App；非越狱只能靠两 App 对照实验。
- scheme 冲突也会误伤正常功能：调试时若目标行为与预期不符，先确认机器上是否装了同 scheme 的测试包。

### OAuth 回调劫持链

- 典型缺陷：`redirect_uri=myapp://callback`，服务端只校验前缀 `myapp://`，未做完整串匹配，也未绑定 client 与 包名。
- 缺 PKCE 时，抢到 `code` 即可在攻击端换 token；有 PKCE 但 `code_verifier` 由客户端固定生成时仍可复现（verifier 可预测）。
- `state` 若为静态常量或空，CSRF 与回调劫持可以叠加；`state` 若存在但服务端不校验，等价不存在。
- 攻击 App 不需要真实功能，只需要 `CFBundleURLTypes` + 一个把 query 打印/上报的 controller 即可形成完整 PoC。
- 判定链是否闭合，看三件事：code 是否一次性、换 token 是否校验 `redirect_uri`、token 是否绑定设备指纹。
- 银行/支付类 App 常额外做「来源 App 白名单」或 URL 签名（HMAC + 时间戳），此时需要从二进制里找密钥或直接打签名校验缺失的分支。

### Universal Link 兜底与降级

- 当 App 未安装或 AASA 校验失败，`https://` 链接回落 Safari；这正是 custom scheme 与 Universal Link 的差别：后者必须有服务端文件。
- `openURL` 打开自家 Universal Link 时，系统可能重新唤起本 App（自跳自），构成「scheme 失败→https→回本 App」的死循环，调试时注意 URL 去重。
- 判断目标是否启用 Universal Link：看 entitlements 的 `associated-domains`，再看 `https://<domain>/.well-known/apple-app-site-association` 是否 200 且 Content-Type 为 `application/json`。
- iOS 18 上 Safari 手动输入地址栏不触发 Universal Link，只有点击链接才触发；用 `simctl openurl` 模拟的点击与真实点击在部分版本行为不同，结论以真机为准。

### SDK 动态 scheme 与路由表

- 大型 App 常只声明一个 scheme，靠 host 区分业务：`myapp://user/...`、`myapp://pay/...`，host 就是路由键，fuzz 要按 host 分组而不是只打根路径。
- 路由表多由 `URLRouter.register(_:handler:)` 之类在启动时注册，静态看不到全集；先 `class-dump` 列类名，再用 `strings` 找 handler 名，能还原大部分。
- 第三方 SDK 会自带 scheme（分享、支付、地图）并在 `application:openURL:` 里按 `sourceApplication` 分支，只测主 App 会漏掉 SDK 的弱校验入口。
- `CFBundleURLSchemes` 只影响别人用 `canOpenURL` 能否探到你，**不影响** handler 被调用；删掉声明后任意 App 仍可唤起，因此「plist 里没有」不等于不可利用。
- 路由匹配常见实现是 `hasPrefix` 加 `components(separatedBy:)`，对 `;`、`%00`、重复 `//` 的处理各不相同，是绕过路径白名单的高频入口。
- 参数既可能在 query 也可能在 path（`myapp://pay/100/CNY`），只改 query 会得到「参数被忽略」的假结论。
- `myapp:foo` 与 `myapp://foo` 在 `URLComponents` 里解析不同（前者 host 为 nil、path 为 `foo`），是绕 host 白名单的经典手法。
- 判定路由真被分发：同一 scheme 换 host 触发不同页面，且日志出现 router 名，才算路由表确认。

```bash
# 从二进制里拼出路由与 handler 名
strings -a Payload/Target.app/Target | grep -Ei 'router|route|handler|scheme' | sort -u | head -40
class-dump --arch arm64 Payload/Target.app/Target | grep -E 'Router|Route' | head -20
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（scheme 文法、`CFBundleURLTypes` 声明语义、UIScene 生命周期这些「系统契约」是否仍成立）｜L2 实现/库层（`URLComponents` 解析歧义、Security/UIKit 的 handler 行为、Frida 与 objection 的版本行为）｜L3 工具/环境层（iOS 版本、`LSApplicationQueriesSchemes` 上限、模拟器与真机冷启动差异、签名）｜L4 题型/出题层（CTF 里还考不考裸参数 fuzz，是否已变成链式题）；层越靠上越稳，L3 的模拟器差异最容易让人把「脚本没跑通」误判成「没有漏洞」。
- **L1｜scheme 文法与 `CFBundleURLTypes` 声明（正文「CFBundleURLTypes 声明与 scheme 提取」）**：仍然成立。RFC 3986 的 scheme 文法（`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`，不允许下划线）与 plist 键路径 `CFBundleURLTypes → CFBundleURLSchemes` 在 iOS 18（2024-09）与 iOS 26（2025-09）上未变；「plist 里没声明，`openURL` handler 仍会被调用」这条行为也仍成立，是正文「删掉声明后仍能唤起」验证的前提。
- **L1｜`LSApplicationQueriesSchemes` 与 `canOpenURL`**：仍然成立。iOS 9 起的白名单限制到 iOS 18 仍是硬约束，未声明恒返回 false，列表上限仍是 50 条、超出部分被忽略；正文「看到 `canOpenURL` 却没白名单就是死代码」的判据可以直接照用，`plutil -p` 一条命令即可证伪。
- **L1｜UIScene 双入口与冷启动路径（正文「open(_:) 与 UIScene 冷启动入口」）**：仍然成立。iOS 13 起使用 UIScene 的 App 不再走 `application(_:open:options:)`，热启动走 `scene(_:openURLContexts:)`、冷启动走 `scene(_:willConnectTo:options:)` 的 `connectionOptions.urlContexts`；iOS 18 上 SwiftUI 的 `.onOpenURL` 底层仍是这套，只 hook 旧 delegate 会得到「脚本没触发」的假象。
- **L1｜`URLComponents` 的解析歧义**：仍然成立。`myapp://trusted.com@evil.com/p` 仍解析出 host=`evil.com`、user=`trusted.com`，`URLComponents` 仍只解码一次，`myapp:foo` 与 `myapp://foo` 的 host/path 差异也仍在；这意味着 `hasPrefix("myapp://trusted.com")` 类白名单在 iOS 18 上依旧可绕，正文那套 userinfo/双编码手法不用改。
- **L2｜Frida 17 对 hook 脚本的影响（正文 `hook_openurl.js` 类脚本）**：已失效（旧脚本）。Frida 17.0.0（2025-05-17）起 ObjC bridge 不再随 runtime 打包，需显式引入 `frida-objc-bridge` 并用 frida-compile 打包，静态 `Module.findExportByName` 也被移除；用 `ObjC.classes.UIApplication` 写的老脚本在新版直接报错，改 `Module.getGlobalExportByName` 或 `Process.getModuleByName` 后才跑得起来。
- **L2｜OAuth 回调劫持与 PKCE**：窗口收窄。`redirect_uri` 只校验前缀、无 PKCE 仍是可打的经典缺陷，但 OAuth 2.1 草案要求公共客户端强制 PKCE，2023 年后新写的移动端授权码流程大多带 `code_verifier`；判据仍是抓一次完整流程看 `state` 是否随机会话变化、`code` 是否一次性，缺一才值得做抢占 PoC。
- **L3｜`simctl openurl` 与真机冷启动差异（正文 Step 2）**：条件可用。模拟器能触发大部分热启动路径，但冷启动、`sourceApplication` 校验与部分 App 的模拟器检测只有真机才准；iOS 17/18 建议改用 `xcrun devicectl device process launch --console` 配合真机日志，模拟器结论必须在报告里标注「未在真机验证」。
- **L3｜scheme 冲突抢占**：仍然成立。iOS 对同 scheme 多 App 仍不承诺优先级、也不弹选择框，实际接管方受安装顺序与系统版本影响；判据仍是「目标没收到 code」与「空壳 App 日志出现完整 URL」两条同时成立，这一点与 iOS 版本无关，iOS 18 上同样成立。
- **L3｜第三方 SDK 的运行时 scheme 注册**：仍然成立。分享/支付 SDK 常自带 scheme 并在 `openURL` 里按 `sourceApplication` 分支，`strings` 捞到的比 plist 多；iOS 18 上未声明的 scheme 仍能唤起，所以「Info.plist 里没有」不等于不可利用，正文「以 `strings` 结果为准」的结论未变。
- **L4｜题型判据迁移**：条件可用。2023 年后纯「fuzz 参数拿 flag」的题变少，更常见的是「scheme → WebView → 本地文件读」或「scheme 抢占 → OAuth code 换 token」的链式题；判据是先确认 handler 后面有没有 WebView、网络请求或二次 `open()` 消费，没有再回头做参数级 fuzz。
- **验证**：`plutil -p Payload/*.app/Info.plist | grep -A4 CFBundleURLSchemes` 与 `strings -a Payload/*.app/<binary> | grep -Eo '[a-zA-Z][a-zA-Z0-9+.-]*://' | sort -u` 取并集后，用 `xcrun simctl openurl booted '<scheme>://probe'` 逐条触发，`idevicesyslog -u <UDID> | grep -i openurl` 里能看到完整入参且与输入逐字节一致，才算本文 Step 2 的「触发→观察」基线在当前环境成立。

## 攻击链与解题流程

### Step 1 静态提取入口与参数名

**目的**：把「有哪些 scheme、handler 在哪、消费哪些参数」一次性列全，避免边打边猜。

**命令**：

```bash
unzip -o target.ipa -d out && plutil -p out/Payload/*.app/Info.plist | grep -A5 URLSchemes
strings -a out/Payload/*.app/* | grep -Ei 'openurl|openURLContexts|handleURL|redirect_uri|client_id'
```

**失败分支**：plist 加密或壳把 handler 藏在动态库 → 改看 `Frameworks/` 下的 dylib，用 `nm -u` 找 `UIApplicationOpenURL` 相关符号；仍无线索则转 Step 2 用运行时枚举。

### Step 2 最小触发与原生日志确认

**目的**：证明 scheme 真能唤起目标并进入期望页面，建立「触发→观察」的基线。

**命令**：

```bash
xcrun simctl openurl booted 'myapp://login?token=probe'
frida -U -f com.example.app -l hook_openurl.js --no-pause
idevicesyslog -u <UDID> | grep -i 'openurl\|myapp'
```

**失败分支**：模拟器不回调（部分 App 检测模拟器直接 return）→ 换真机 `xcrun devicectl device process launch --console --device <UDID> com.example.app`；仍不回调则确认是否 UIScene 路径，补 hook `scene:openURLContexts:`。

### Step 3 参数级 fuzz 与越权验证

**目的**：定位哪个参数被无校验消费，并把它变成可复现的越权或文件读取。

**命令**：

```bash
for p in url path file token code redirect target; do
  xcrun simctl openurl booted "myapp://route?$p=https%3A%2F%2Fexample.com"
done
```

**失败分支**：全部参数被忽略 → 说明路由按 path 而非 query 分发，改打 `myapp://../private/...` 与 `myapp://route/../../`；若 path 也被规范化，转 Step 4 找二次跳转。

### Step 4 构造重定向/抢占链

**目的**：把单点参数问题升级成「跳到私有组件」或「窃取 OAuth code」的完整链。

**命令**：

```bash
# 二次跳转：让目标 App 自己去开私有 scheme
xcrun simctl openurl booted 'myapp://open?url=privateapp%3A%2F%2Fadmin'
# 抢占：安装同 scheme 空壳后重放回调
xcrun simctl openurl booted 'myapp://callback?code=ATTACKER_CODE&state=1'
```

**失败分支**：二次跳转被 host 白名单挡住 → 试 `myapp://open?url=https://trusted.com%40evil.com`，利用 userinfo 解析差异；仍失败则改走 Universal Link 下发（`https://trusted.com/redirect?to=`）。

### Step 5 固化证据与判定成功

**目的**：把链固化成可重放脚本与截图，避免「当时能通、复现不了」。

**命令**：

```bash
frida -U -f com.example.app -l dump_openurl.js --no-pause -o openurl.log
python3 replay.py --scheme myapp --host callback --params code=FLAG_TEST
```

**失败分支**：重放不稳定（App 有一次性 URL 去重）→ 每次加随机 `&r=<rand>`；若服务端侧 code 一次性导致二次复现失败，改为录制首次全流程 + 本地方案说明。

## 常见变体与绕过

- **大小写变体**：scheme 比较大小写不敏感但业务白名单常写成小写；判据是 `MyApp://` 与 `myapp://` 一个被拦一个放行。
- **userinfo 混淆**：`myapp://trusted.com@evil.com/p` 让前缀校验通过而 host 变成 `evil.com`；判据是两次请求落到不同 host。
- **双编码路径**：`%252e%252e%252f` 在二次解码后变成 `../`；判据是文件读取成功而单编码版本 404。
- **尾部斜杠与空 host**：`myapp:///admin` 与 `myapp://admin` 在 `URLComponents` 里 host 分别为 nil 与 `admin`；判据是其中一种绕过路由表。
- **scheme 链**：A 的 `?url=` 指向 B 的 scheme，B 再回跳 A 的私有页；判据是日志里出现两跳且第二跳 URL 由第一跳拼接而成。
- **NSUserActivity 旁路**：Universal Link 与 Handoff 走 `continue userActivity`，与 openURL 是两条 handler；判据是 scheme 无响应但 https 链接能进。
- **WebView 触发**：`window.location='myapp://...'` 在无 scheme 跳转弹窗的旧版本可直接唤起；判据是页面不刷新但 App 切前台。
- **推送携带 URL**：通知 payload 的 `url` 字段被直接 `open()`；判据是点通知与点链接进入同一页面且参数可控。
- **剪贴板触发**：启动时读 `UIPasteboard.general.string` 并当 URL 处理；判据是复制恶意串后冷启动即跳转。
- **未声明 scheme 也可唤起**：系统不校验声明，`openURL` 仍进 handler；判据是 plist 删掉 scheme 后 handler 仍被调用（重打包验证）。

## 工具与脚本模板

- `unzip -o x.ipa -d out`：解开 ipa，得到 `Payload/<App>.app/`，后续所有静态分析的根。
- `plutil -p` / `plutil -convert xml1`：读二进制 plist，转 XML 后才能 grep 与 diff。
- `/usr/libexec/PlistBuddy -c "Print :CFBundleURLTypes"`：按路径取数组，适合脚本化批量提取。
- `strings -a <binary> | grep -E '://'`：捞未声明的隐藏 scheme 与拼接模板。
- `class-dump --arch arm64 <binary>`：导出 ObjC 头，找 `handleOpenURL:` 等入口方法名。
- `otool -l <binary> | grep -A3 LC_LOAD_DYLIB`：确认是否加载了处理 URL 的 SDK 动态库。
- `jtool2 -d __TEXT.__cstring <binary>`：只 dump 字符串段，比全量 strings 噪声小。
- `xcrun simctl openurl booted '<url>'`：模拟器触发 scheme，最快的一手验证。
- `xcrun devicectl device process launch --console --device <UDID> <bundleid>`：真机带控制台启动，能看 `os_log`。
- `idevicesyslog -u <UDID>`：真机系统日志，捕捉 handler 打印的完整 URL。
- `frida -U -f <bundleid> -l hook.js --no-pause`：启动即注入，适合冷启动路径。
- `objection -g <bundleid> explore`：交互式看类与方法，快速确认 `openURL` 实现类。

```python
# replay.py：批量重放 scheme 并记录是否唤起（依赖：pip install frida-tools 可选，纯 subprocess 亦可）
import subprocess, random, sys

def fire(url: str) -> int:
    # 用 simctl 触发；真机换成 devicectl
    p = subprocess.run(["xcrun", "simctl", "openurl", "booted", url],
                       capture_output=True, text=True)
    return p.returncode

if __name__ == "__main__":
    base = "myapp://callback"
    for key in ("url", "path", "token", "code", "redirect"):
        u = f"{base}?{key}=https%3A%2F%2Fexample.com&r={random.randint(0, 99999)}"
        print(u, fire(u))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `simctl openurl` 无任何反应 | App 检测模拟器或 UIScene 未接住 | 换真机；或 hook `scene:openURLContexts:` 并打印 |
| Frida 脚本挂在 `application:openURL:` 上不触发 | iOS 13+ 走 UIScene，旧 delegate 不再调用 | 改 hook `_applicationOpenURL:` 私有方法或 scene 方法 |
| `canOpenURL` 恒 false | 目标 scheme 未写进 `LSApplicationQueriesSchemes`，或超过 50 条上限 | 补 plist 后重签名安装，或直接在越狱机上看系统日志 |
| 参数改了但页面不变 | App 按 path 路由，query 只做埋点 | 改打 path 段与 fragment，用 `myapp://a/../../b` 试探 |
| 二次 open 被拦 | 业务做了 `hasPrefix` 白名单但解析用 `host` | 用 `trusted.com@evil.com` 或 `trusted.com.evil.com` 试前缀绕过 |
| OAuth code 拿到却换不到 token | 服务端校验 redirect_uri 全串或绑 PKCE | 检查 `code_verifier` 是否固定，改打 PKCE 缺失的其他端点 |
| 重放第二次失效 | 一次性 code / URL 去重 | 加随机 query；用首次录制的完整流程做证据 |
| plist 里找不到 scheme 但能唤起 | scheme 由 SDK 运行时注册或硬编码在 handler | 以 `strings` 结果为准，plist 只作参考 |

- **验证**：只在 Info.plist 删掉 scheme 后 handler 仍被调用，才算证明「声明不是准入条件」；否则结论降级为「该 App 自校验」。
- **验证**：Frida 日志里出现 `openURLContexts` 的完整入参，且参数值与攻击者输入逐字节一致，才算证明链路打通。
- **验证**：抢占测试中目标 App 的 code 未被消费，且空壳 App 记录到同一次 code，才算 OAuth 劫持成立。
- **验证**：文件读取类利用必须拿到可校验内容（如 `Info.plist` 的 `CFBundleIdentifier`），仅「页面变白」不算。
- **验证**：跨版本结论至少覆盖一个真机 iOS 版本，模拟器结论需标注「未在真机验证」。

## 进阶方向

- 用 `dyld` 共享缓存符号表定位未导出的 URL 路由函数，验证「无 handler 实现却能用」的 SDK 隐藏入口。
- 对 `openURL` 链路做自动化差分：同一输入在 iOS 15/16/17/18 四版本上的 host 解析与白名单行为差异。
- 研究 `UIScene` 多窗口下 `openURLContexts` 的 session 归属，验证「跳到后台窗口」类越权是否可复现。
- 把 scheme 枚举与参数 fuzz 做成 IPA 入库即跑的流水线（MobSF 插件化），输出可复现的 PoC 清单。
- 分析 `application-identifier` 与 `associated-domains` 的 entitlement 组合，找「声明了 Universal Link 但 AASA 不校验」的降级路径。
- 在越狱机上 hook SpringBoard 的 scheme 解析，测量同 scheme 多 App 的真实抢占概率与影响因素。

## 参考来源

- Apple Developer — Information Property List Key Reference：Core Foundation Keys（`CFBundleURLTypes` 定义） https://developer.apple.com/library/archive/documentation/General/Reference/InfoPlistKeyReference/Articles/CoreFoundationKeys.html （访问于 2026-12-13）
- Apple Developer — Supporting associated domains（Universal Link 与 associated-domains entitlement） https://developer.apple.com/documentation/xcode/supporting-associated-domains （访问于 2026-12-13）
- Apple Platform Security Guide https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- OWASP Mobile Application Security Testing Guide（MASTG） https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- Frida 官方文档（Interceptor 与 ObjC hook） https://frida.re/docs/home/ （访问于 2026-12-13）
- objection 项目仓库（无源码 App 的运行时探索） https://github.com/sensepost/objection （访问于 2026-12-13）
- libimobiledevice（`idevicesyslog`、`ideviceinstaller` 等真机工具） https://github.com/libimobiledevice/libimobiledevice （访问于 2026-12-13）
