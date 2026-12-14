---
title: "CTF Mobile - iOS WKWebView 与 JS Bridge"
categories: ["mobile"]
topics:
  - "WKScriptMessageHandler 注入面与校验缺失"
  - "evaluateJavaScript 拼接与 WKContentWorld 隔离"
  - "WKURLSchemeHandler 与 file:// 本地加载"
  - "Window.open 继承配置与 Universal XSS"
  - "Cookie 同步与 WebContent 进程沙盒"
signals:
  - "二进制含 addScriptMessageHandler:name: 或字符串 webkit.messageHandlers"
  - "前端资源出现 window.webkit.messageHandlers.<name>.postMessage"
  - "类实现 WKScriptMessageHandler 或 WKURLSchemeHandler 协议"
  - "加载地址为 file:// 或 http://localhost:<port>"
  - "代码含 loadHTMLString:baseURL: 或 allowingReadAccessToURL"
  - "Info.plist 含 NSAppTransportSecurity 例外或 WKAppBoundDomains"
  - "远程页面无证书绑定，bridge 未校验 frameInfo.request.URL"
load_when: "目标 iOS 应用内嵌 WebView 或混合开发，需要分析 JS Bridge、本地文件加载、scheme handler 或 cookie 同步时加载本文"
---

# CTF Mobile - iOS WKWebView 与 JS Bridge

> **适用版本**：iOS 12–18 的 WKWebView；`isInspectable` 自 iOS 16.4 起可用；`callAsyncJavaScript` 与 `WKContentWorld` 自 iOS 14 起可用
> **最后更新**：2026-12-13
> **覆盖**：bridge 注册与消息校验、JS 注入与内容世界、本地文件加载边界、scheme handler 穿越、cookie 同步、调试手段
> **参考**：Apple WebKit 文档、WKWebView/WKScriptMessageHandler/WKURLSchemeHandler 文档、WebKit 博客、ios-webkit-debug-proxy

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

iOS 的混合应用有两层信任边界：WebContent 进程（渲染）与 App 进程（原生）。`WKWebView` 把两者隔开，但 bridge 由开发者手工搭，**任何一处漏校验就等于把原生能力暴露给页面**——包括页面里的第三方 iframe。CTF 里 WebView 题九成是「消息进来了但没验来源」或「本地文件被读穿」。

看到下列特征时的判读：

1. 二进制字符串含 `addScriptMessageHandler:name:` → 存在 JS→原生桥，名字就在 `name:` 参数或 `window.webkit.messageHandlers.<name>` 里。
2. 类声明实现 `WKScriptMessageHandler` → 该类的 `userContentController:didReceiveScriptMessage:` 就是攻击入口，重点看里面校验了什么。
3. 前端资源出现 `postMessage(` 且带 `webkit.messageHandlers` → 页面主动调原生，消息体结构可从 JS 直接还原。
4. 代码含 `callAsyncJavaScript:arguments:` → iOS 14+ 的正确写法，注入面小；含 `evaluateJavaScript:` 且参数是拼接字符串 → 注入面大。
5. 加载 `file://` 或 `loadHTMLString:baseURL:` → 本地页面被当作可信来源，若能写入本地 HTML 就等于拿到 bridge 调用权。
6. 存在 `WKURLSchemeHandler` 实现 → 自定义 scheme 的响应由原生代码提供，路径处理不当可穿越读文件。
7. `Info.plist` 有 `NSAppTransportSecurity` 例外或 `WKAppBoundDomains` → 说明有 http 页面或域名白名单，注意白名单外是否仍能加载。
8. `window.open` / `target="_blank"` 相关代码 → 新窗口若复用同一 `WKWebViewConfiguration`，会继承全部 bridge。
9. 页面由远程加载且无证书绑定 → 中间人可直接改页面并调用 bridge，题目常给一个可代理的环境。
10. `WKWebView` 实例未设 `isInspectable = true` 且是 Release 包 → Safari 无法直接调试，只能 Frida hook。
11. 页面 URL 是 `http://localhost:<port>` → 起的是 App 内置 HTTP 服务，端口与路由通常硬编码，可直接扫。
12. `WKAppBoundDomains` 非空且只列了自家域名 → 白名单外的页面不会被注入脚本，但导航本身仍可能被放行。

看到 X 之后的第一步动作：

- 有 bridge → 先用 `class-dump` + `strings` 找出 handler 名与消息字段，再决定伪造页面还是直接注入。
- 只校验 `message.name` → 直接构造同 name 的消息，从任意 iframe 发送，验证是否被接受。
- 有 `file://` → 找可写的本地路径（缓存、下载目录），写入 HTML 后让 WebView 加载。
- 有 scheme handler → 构造 `../../` 路径请求，看响应是否返回目录外文件。
- 有 `window.open` → 检查 `createWebViewWithConfiguration:` 是否复用配置，复用即可从弹窗继承 bridge。
- 无法调试 → Frida hook `didReceiveScriptMessage:` 打印 body，绕过 `isInspectable` 限制。

按序执行的补测清单（命中即止）：

1. `strings -a App | grep -iE "messageHandlers|postMessage|addScriptMessage"` 找桥名。
2. `class-dump -H App | grep -A5 WKScriptMessageHandler` 找实现类。
3. 解包资源 `grep -rn "webkit.messageHandlers" Payload/` 找前端调用点。
4. `plutil -p Info.plist | grep -iE "TransportSecurity|AppBound"` 看网络策略。
5. 运行时 `frida -U -f <bid> -l bridge.js` 打印所有收到的 script message。
6. Safari 开发菜单或 `ios_webkit_debug_proxy -c <udid>:9222` 看页面 DOM 与 console。

## 核心知识点

### 1. WKWebView 架构与进程边界

- `WKWebView` 自 iOS 8 起替代 `UIWebView`；渲染在独立的 WebContent 进程（`com.apple.WebKit.WebContent`），网络在 Network 进程（`com.apple.WebKit.Networking`）。
- 两个进程都受沙盒约束，不能直接读 App 容器；原生与页面之间只能通过 bridge、URL scheme、cookie 或导航回调通信。
- `WKProcessPool` 曾用于共享进程与 cookie，iOS 15 起标记废弃；现代做法是共享 `WKWebsiteDataStore`。
- `WKWebsiteDataStore.default()` 持久化，`.nonPersistent()` 用于无痕；两者 cookie 与 localStorage 不互通。
- 页面里的 `file://` 被视为不透明来源（opaque origin），跨文件读取受 `allowingReadAccessToURL:` 限制。
- `WKWebView` 的 JS 引擎是 JavaScriptCore，但运行在 WebContent 进程，原生侧无法直接拿到 `JSContext`（除非用私有 API）。
- `WKContentWorld`（iOS 14+）把注入脚本隔离到命名世界，`.page` 世界才能与页面脚本互相看见。
- WebContent 进程按站点隔离，同一 App 的不同域名可能落在不同进程，hook 时要按 pid 区分。
- 导航回调都在主线程，hook 里做重活会卡 UI，必要时把数据 `send` 回 host 处理。

| API | 作用 | 常见风险 |
| --- | --- | --- |
| `addScriptMessageHandler:name:` | 注册 JS→原生通道 | 不校验来源即 Universal XSS |
| `evaluateJavaScript:` | 原生→JS 执行 | 字符串拼接导致 JS 注入 |
| `callAsyncJavaScript:arguments:` | 带参数执行（iOS 14+） | 参数被当作值传递，风险低 |
| `loadFileURL:allowingReadAccessToURL:` | 加载本地文件 | 授权目录过宽导致读穿 |
| `setURLSchemeHandler:forURLScheme:` | 自定义 scheme | 路径未规范化导致穿越 |
| `WKUserScript` | 注入脚本 | 注入到所有 frame 扩大攻击面 |

### 2. JS Bridge 的消息路径

- 页面侧调用：`window.webkit.messageHandlers.<name>.postMessage(obj)`；`<name>` 必须与原生注册名逐字一致。
- 原生侧实现 `- userContentController:didReceiveScriptMessage:`，`message.name` 是通道名，`message.body` 是 JS 值转换后的对象。
- `body` 只支持 JSON 兼容类型：`NSString`、`NSNumber`、`NSArray`、`NSDictionary`、`NSNull`（以及 `NSDate`）；传入函数或 DOM 对象会抛异常。
- `message.frameInfo` 给出 `request.URL`、`isMainFrame`、`securityOrigin`，这是判断「谁在调用」的唯一可靠依据。
- 大对象会被序列化传递，没有公开的大小上限，但超大 body 会引发内存压力甚至进程被杀。
- `WKScriptMessageHandler` 被 `WKUserContentController` 强引用，直接在 `viewDidLoad` 里 `add(self, name:)` 会形成循环引用，页面不释放。
- 同一 name 重复 `add` 会注册多个 handler，消息被投递多次；`removeScriptMessageHandlerForName:` 只移除对应 name。
- iOS 14+ 可用 `WKScriptMessageHandlerWithReply` 让页面 `postMessage` 返回 Promise，原生回调里可以返回值。
- `message.body` 是 `id`，从 JS 传来的对象已转成 Foundation 类型，用 `isKindOfClass:` 判断比 `respondsToSelector:` 可靠。
- 注册名建议只含 ASCII 字母数字；含 `-`、`.` 时前端属性访问要改写，逆向时最容易看漏。
- 校验必须同时看 `name`、`frameInfo.request.URL`（或 `securityOrigin`）与 `body` 类型，缺任一条都可被远程页面利用。

```objc
// 正确的 handler 校验骨架：通道名、来源、类型三件套
- (void)userContentController:(WKUserContentController *)ucc
      didReceiveScriptMessage:(WKScriptMessage *)msg {
  if (![msg.name isEqualToString:@"bridge"]) return;
  if (![msg.frameInfo.request.URL.host hasSuffix:@"example.com"]) return;
  if (![msg.body isKindOfClass:[NSDictionary class]]) return;
  [self handleBridgePayload:msg.body];
}
```

### 3. JS 注入与内容世界

- `evaluateJavaScript:` 执行在页面主世界，返回类型必须是 JSON 可序列化；拼接用户输入等于把注入点交给页面。
- `callAsyncJavaScript:arguments:inFrame:inContentWorld:` 把参数以对象传递，不再拼字符串，是 iOS 14+ 推荐写法。
- `WKUserScript` 的 `injectionTime`：`.atDocumentStart` 在 DOM 构建前执行，`.atDocumentEnd` 在之后；注册时 `forMainFrameOnly` 决定是否注入 iframe。
- `WKContentWorld.page` 与页面共享全局对象；`.defaultClient` 隔离；自定义世界用 `+worldWithName:`，不同世界之间看不到彼此的变量。
- 私有 API `_evaluateJavaScript:inFrame:inContentWorld:` 与公开 API 行为接近，逆向时注意区分。
- `javaScriptEnabled` 默认 true；iOS 14+ 用 `WKWebpagePreferences.allowsContentJavaScript` 按导航控制。
- 注入脚本若在 `atDocumentStart` 就改写 `window.webkit.messageHandlers`，后续页面脚本的调用会被劫持。
- 页面可通过 `window.webkit.messageHandlers` 枚举已注册通道名（属性可枚举），暴露面本身就是信息泄露。
- `WKUserScript` 的 `source` 在注册时固定，运行时改不了；要替换只能 `removeAllUserScripts` 后重注册。
- `evaluateJavaScript` 的回调在主线程且只返回 `id`，脚本返回 `undefined` 时得到 nil，不要当错误处理。

### 4. 本地文件与自定义 scheme

- `loadFileURL:url allowingReadAccessToURL:dir`：`dir` 是允许读取的目录，页面只能读该目录内的文件；传 `url.deletingLastPathComponent` 常导致越界。
- `loadHTMLString:baseURL:` 的 `baseURL` 决定相对路径与同源判断；传 `file://` 目录会授予该目录读权限，传 `nil` 则是 `about:blank` 来源。
- `WKURLSchemeHandler` 只能注册自定义 scheme；`http`、`https`、`file`、`about`、`data` 等内建 scheme 注册会抛 `NSInvalidArgumentException`。
- handler 的 `webView:startURLSchemeTask:` 里，`task.request.URL.path` 已经过百分号解码，拼接前必须 `standardizedFileURL` 并校验前缀。
- 自定义 scheme 页面与 `http(s)` 页面是不同来源，但同一 scheme 内是 same-origin；handler 若同时服务多个虚拟主机，要按 host 隔离。
- 响应的 `Content-Type` 由 handler 决定，把 `text/html` 返回给「应为二进制」的请求会制造 XSS。
- `fetch()` 可以请求自定义 scheme，返回内容进入页面后仍受同源策略约束，但 handler 本身可被任意路径探测。
- `file://` 页面内 `fetch('file:///...')` 在 WKWebView 中默认被拒，但 `<img src>`、`<script src>` 仍可加载授权目录内的资源。
- `WKURLSchemeTask` 必须在主线程按 `didReceiveResponse` → `didReceiveData` → `didFinish` 的顺序回调，顺序错会抛异常。
- handler 里同步读大文件会阻塞加载线程，大文件要分块 `didReceiveData`，否则页面长时间白屏。

```javascript
// 页面侧：枚举可用 bridge 并试探消息结构（在 Safari Inspector 或注入脚本里跑）
(function () {
  var h = window.webkit && window.webkit.messageHandlers;
  if (!h) return "no bridge";
  var names = Object.keys(h);
  var out = {handlers: names, results: {}};
  names.forEach(function (n) {
    try { h[n].postMessage({probe: 1, from: location.href}); out.results[n] = "sent"; }
    catch (e) { out.results[n] = String(e); }
  });
  return JSON.stringify(out);
})();
```

### 5. 导航、弹窗与来源校验

- `WKNavigationDelegate` 的 `decidePolicyForNavigationAction:decisionHandler:` 是拦截恶意跳转的唯一入口，必须白名单 scheme（`http`、`https`、自家 scheme）。
- 未校验时 `itms-services://`（安装描述文件）、`tel:`、`sms:`、自定义 scheme 都能触发原生行为，形成「页面→系统」的越权。
- `WKUIDelegate` 的 `createWebViewWithConfiguration:forNavigationAction:windowFeatures:` 若返回新 `WKWebView` 并复用同一 `configuration`，新窗口继承 `userContentController`，bridge 直接可用。
- 不实现该 delegate 时，`target="_blank"` 默认不打开，攻击面小；实现了却复用配置，攻击面翻倍。
- `WKAppBoundDomains`（iOS 14+）限制可注入脚本的域名集合，但只对声明了该键的 App 生效，且不阻止页面导航。
- `decidePolicyForNavigationResponse:` 可拦响应，但已在 WebContent 进程解析前，不能替代 CSP。
- 页面内的 `iframe` 与主框架共享同一 `WKWebView`，bridge 对 iframe 同样可见——这是 Universal XSS 的根因。
- `WKNavigationAction.targetFrame` 为 nil 表示新窗口打开，这类请求最容易绕过 `isMainFrame` 校验，必须单独处理。

### 6. Cookie、存储与调试

- `WKHTTPCookieStore`（iOS 11+）是 WKWebView 的 cookie 入口：`getAllCookies:`、`setCookie:completionHandler:`、`deleteCookie:completionHandler:`。
- `document.cookie` 只能看到非 HttpOnly 的项；原生侧可以设置 HttpOnly 并在请求里自动携带，两边视角不同。
- WKWebView 的 cookie 存储与 `NSHTTPCookieStorage` 默认不互通，登录态需要显式同步，否则会出现「原生已登录、WebView 仍未登录」。
- `WKWebsiteDataStore` 的 `httpCookieStore` 与 `dataRecords` 是两个维度：清 cookie 不等于清 localStorage/IndexedDB。
- localStorage/IndexedDB 存在 WebContent 的数据目录，按 `WKWebsiteDataStore` 隔离；`.nonPersistent()` 关闭后即丢。
- `isInspectable`（iOS 16.4+）必须显式设为 true，Safari 才能连；Debug 签名（`get-task-allow`）的包默认允许。
- 无法用 Safari 时，`ios_webkit_debug_proxy` 把 WebKit Remote Inspector 协议转成 Chrome DevTools 协议，可在桌面浏览器里调。
- WebContent 进程崩溃后页面会白屏，`webViewWebContentProcessDidTerminate:` 是唯一可靠的重载时机。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（JS bridge 的信任边界、`WKContentWorld` 隔离、同源与 opaque origin 这些「模型事实」是否仍成立）｜L2 实现/库层（WebKit 的 `WKScriptMessageHandler`/`WKURLSchemeHandler` 行为、`isInspectable`、Frida 与 class-dump 的版本行为）｜L3 工具/环境层（iOS 版本、Release 包是否可调试、进程隔离与沙盒、ATS 与 `WKAppBoundDomains` 默认值）｜L4 题型/出题层（CTF 里还考不考「静态找 bridge 名」，是否已转成远程页面注入）；层越靠上越稳，L3 的 `isInspectable` 一项就能让整条动态路线作废。
- **L1｜bridge 的信任边界（正文「2. JS Bridge 的消息路径」）**：仍然成立。`addScriptMessageHandler` 注册的通道对同一 `WKWebView` 内所有 frame 可见，`frameInfo.request.URL` 与 `securityOrigin` 仍是判断「谁在调用」的唯一可靠依据；只校验 `message.name` 等于 Universal XSS，这条在 iOS 14 到 iOS 18（2024-09）、iOS 26（2025-09）都没有变化。
- **L1｜`evaluateJavaScript` 拼接 vs `callAsyncJavaScript`**：仍然成立。iOS 14 起的 `callAsyncJavaScript:arguments:inContentWorld:` 以对象传参、不拼字符串，仍是官方推荐写法；`evaluateJavaScript:` 仍执行在页面主世界、返回值仍须 JSON 可序列化，用户输入进字符串依旧是 JS 注入。
- **L1｜`WKContentWorld` 的世界隔离**：仍然成立。`.page` 与页面脚本共享全局对象、`.defaultClient` 隔离、`+worldWithName:` 之间互不可见，这套语义从 iOS 14 到 iOS 18 未改；判据是页面脚本能否读到注入世界定义的全局变量，能读到就说明注入世界选错了。
- **L2｜`isInspectable` 与调试（正文「6. Cookie、存储与调试」）**：仍然成立。iOS 16.4（2023-03）起必须显式 `isInspectable = true` 才能用 Safari Web Inspector 连接，Release 包默认关闭；Debug 签名（`get-task-allow`）默认放行，所以正文「Release 包只能 Frida hook」的判断在 iOS 18 上依然成立。
- **L2｜`WKURLSchemeHandler` 的 scheme 限制与路径穿越**：仍然成立。`http`/`https`/`file`/`about`/`data` 注册仍抛 `NSInvalidArgumentException`，`task.request.URL.path` 仍已做百分号解码，必须先 `standardizedFileURL` 再校验前缀；不校验就能用 `../../` 读到容器外文件，这条在 iOS 18 上没有修补，是本文最稳的利用点。
- **L2｜`loadFileURL:allowingReadAccessToURL:` 与 `loadHTMLString:baseURL:`**：仍然成立。iOS 18（2024-09）上授权目录仍是 `file://` 的读取边界，传容器根即越界；`file://` 仍被当作 opaque origin，页面内 `fetch('file:///...')` 仍被拒，但 `<img>`/`<script>` 仍能加载授权目录内资源——这条差异决定了「读文件」要用哪种标签。
- **L2｜Frida 17 对 bridge 枚举脚本的影响（正文工具节 Frida Python 脚本）**：已失效（旧脚本）。Frida 17.0.0（2025-05-17）把 ObjC/Swift/Java bridge 从 GumJS runtime 拆出，`ObjC.enumerateLoadedClasses` 需先 `import ObjC from 'frida-objc-bridge'` 再用 frida-compile 打包；直接 `-l script.js` 加载会得到 `ObjC is not defined`，而不是 hook 失败。
- **L3｜`WKProcessPool` 废弃与 `WKWebsiteDataStore`**：窗口收窄。`WKProcessPool` 自 iOS 15 标废弃，iOS 17/18 SDK 上仍能用但不再推荐；共享登录态应改共享 `WKWebsiteDataStore`，且 `httpCookieStore` 与 `dataRecords` 是两个维度——只清 cookie 不清 localStorage 的现象在 iOS 18 上依旧。
- **L3｜`WKAppBoundDomains`**：条件可用。iOS 14+ 的域名白名单只限制脚本注入的域名集合，不阻止页面导航；只在 Info.plist 声明了该键时生效，未声明时可完全忽略，别把它当成「跨域 iframe 被拦」或「bridge 不可用」的原因。
- **L4｜题型判据迁移**：条件可用。2023 年后 WebView 题更常考「远程页面 + 中间人改响应调 bridge」或「本地 HTML 读容器文件」，只靠静态 `strings` 找 handler 名已不够；判据是先确认加载源（远程 / `file://` / `localhost`）再决定注入方式，加载源判错会让整套 payload 无效。
- **验证**：`frida-trace -U -f <bundle> -m '-[* userContentController:didReceiveScriptMessage:]'` 能抓到至少一条完整 body，同时在页面里执行枚举脚本拿到 `window.webkit.messageHandlers` 的 name 集合，且该集合与 `strings -a <binary> | grep -i messageHandlers` 的结果有交集——两者对上，才说明本文「静态找桥名 + 动态验 body」的主路径在当前 iOS 与 Frida 版本上仍成立。

## 攻击链与解题流程

五步有依赖：不知道谁在加载页面，就无法判断注入点；不抓消息，就不知道 body 的字段名。

### Step 1

**目的**：确定 WebView 类型、加载来源（远程 / 本地 / 自定义 scheme）与是否可调试。
**命令**：`strings -a App | grep -iE "WKWebView|loadRequest|loadFileURL|messageHandlers"`；`plutil -p Info.plist | grep -iE "AppBound|TransportSecurity"`。
**失败分支**：字符串被加密 → 先砸壳；只有 `UIWebView` 符号 → 老代码，改用 `UIWebViewDelegate` 的 `shouldStartLoadWithRequest:` 分析；无法静态判断 → 运行时打印 `webView.URL`。

### Step 2

**目的**：定位 bridge 注册点、handler 名与消息字段，形成可构造的消息模板。
**命令**：`class-dump -H App -o hdr/ && grep -rn "WKScriptMessageHandler" hdr/`；`grep -rn "messageHandlers" Payload/App.app/`。
**失败分支**：`class-dump` 无输出 → Swift 目标，用 `nm | swift-demangle` 或 Frida `ObjC.classes` 枚举；前端资源是加密的 → 运行时 hook `evaluateJavaScript` 抓实际执行的 JS。

### Step 3

**目的**：在真实运行时抓到一条完整的 script message，确认 body 结构与校验逻辑。
**命令**：`frida -U -f <bid> -l bridge.js`（脚本见工具节），或 `frida-trace -U -m "-[* userContentController:didReceiveScriptMessage:]"`。
**失败分支**：hook 不到 → 类名未知，用 `ObjC.enumerateLoadedClasses` 找实现该 selector 的类；没有任何消息 → 说明桥未被触发，需先让页面执行到调用点（登录、点击、扫码）。

### Step 4

**目的**：构造可执行的注入，让页面在受控来源下调用 bridge 或读取本地文件。
**命令**：本地写入 `evil.html` 后用 `loadFileURL` 触发；远程场景用 mitmproxy 改响应注入 `<script>`；有 scheme handler 时用 `curl` 风格请求测 `../../`。
**失败分支**：页面加了 CSP → 找允许的内联点或 `<base>` 注入；`file://` 被拒 → 用 `loadHTMLString:baseURL:` 的 `baseURL` 授权目录；消息被校验拒绝 → 从 `frameInfo` 差异入手伪造来源。

### Step 5

**目的**：拿到题目要求的数据（token、flag、私有文件），并证明来源校验确实缺失。
**命令**：注入脚本 `postMessage({cmd:"read", path:"/var/mobile/.../flag"})`，原生侧 hook 记录返回值；或用 `evaluateJavaScript` 读 `document.body.innerText`。
**失败分支**：返回值拿不到 → 桥是单向的，改从原生侧 hook handler 的返回值；数据在原生内存 → 用 Frida 在 handler 内部打印参数与结果。

## 常见变体与绕过

- **只校验 name**：任何页面都能用同名通道；判据是远程页面 `postMessage` 后原生正常处理。
- **主框架校验、iframe 不校验**：`frameInfo.isMainFrame` 未判；判据是在跨域 iframe 里调用同样成功。
- **`evaluateJavaScript` 拼接注入**：用户输入进 JS 字符串；判据是输入 `';alert(1)//` 后被当作代码执行。
- **scheme handler 穿越**：`path` 未 `standardizedFileURL`；判据是请求 `/../../etc/passwd` 返回文件内容。
- **`file://` 授权过宽**：`allowingReadAccessToURL` 传了容器根；判据是可读 `../` 下的数据库。
- **`window.open` 继承 bridge**：新 WebView 复用 configuration；判据是弹窗页面里 `window.webkit.messageHandlers` 非空。
- **cookie 不同步**：原生登录态未同步到 `WKHTTPCookieStore`；判据是原生已登录而 WebView 请求 401。
- **`isInspectable` 关闭**：Release 包不可调试；判据是 Safari 开发菜单里看不到页面，只能 hook。
- **`WKContentWorld` 隔离绕过**：注入脚本在 `.page` 世界；判据是页面能读到注入脚本定义的全局变量。
- **自定义 scheme 返回 HTML**：handler 把用户内容当 `text/html`；判据是响应触发脚本执行。
- **`shouldOverrideUrlLoading` 缺失**：任意 scheme 都能触发原生；判据是页面里 `location='itms-services://...'` 直接弹安装。
- **注入脚本在主框架外失效**：`forMainFrameOnly:true`；判据是 iframe 里读不到注入的全局变量。

## 工具与脚本模板

- `strings -a App | grep messageHandlers`：最快找到桥名。
- `class-dump -H App -o hdr/`：导头文件，找 `WKScriptMessageHandler` 实现类。
- `nm -nm App | swift-demangle | grep -i webview`：Swift 目标的符号定位。
- `plutil -p Info.plist`：看 ATS、`WKAppBoundDomains`、URL scheme 声明。
- `frida -U -f <bid> -l bridge.js`：运行时抓消息，绕开 `isInspectable`。
- `frida-trace -U -m "-[* userContentController:didReceiveScriptMessage:]"`：按 selector 自动生成 handler。
- `objection -g <bid> explore`：`ios hooking list classes`、`ios ui dump` 辅助定位。
- Safari Web Inspector：`isInspectable=true` 时直接看 DOM、Network、Console。
- `ios_webkit_debug_proxy -c <udid>:9222`：把 Remote Inspector 转成 DevTools 协议。
- `mitmproxy -p 8080`：改响应注入脚本，验证远程页面场景。
- `curl -x http://127.0.0.1:8080`：配合代理检查 scheme handler 是否走网络。
- `otool -L App`：确认是否链接 WebKit.framework。
- `ldid -S ent.plist App`：越狱环境补 `get-task-allow` 便于调试。

```python
# Frida：抓所有 WKScriptMessageHandler 的消息体；依赖 frida-python 与可 attach 设备
import frida, sys

JS = r"""
if (ObjC.available) {
  var found = 0;
  ObjC.enumerateLoadedClasses({
    onMatch: function (name) {
      var cls = ObjC.classes[name];
      if (!cls) return;
      var m = cls["- userContentController:didReceiveScriptMessage:"];
      if (!m) return;
      found++;
      Interceptor.attach(m.implementation, {
        onEnter: function (args) {
          var msg = new ObjC.Object(args[3]);          // 第 3 个参数是 WKScriptMessage
          var name = msg.name().toString();
          var body = msg.body();
          var url = msg.frameInfo().request().URL().absoluteString().toString();
          send({name: name, body: body ? body.toString() : null, url: url});
        }
      });
    },
    onComplete: function () { send({done: true, handlers: found}); }
  });
}
"""

def on_msg(m, d):
    print("[msg]" if m.get("type") == "send" else "[err]", m.get("payload", m))

dev = frida.get_usb_device(timeout=5)
s = dev.attach("com.example.app")
sc = s.create_script(JS)
sc.on("message", on_msg)
sc.load()
sys.stdin.read()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 明明有 bridge 却 hook 不到 | 类名混淆或 Swift 实现 | 枚举实现 selector 的类，按地址 hook |
| 注入脚本不执行 | `WKUserScript` 只注入了主框架或时机不对 | 改 `forMainFrameOnly:false` 与 `.atDocumentStart` |
| `postMessage` 抛异常 | body 含函数/DOM 对象等非 JSON 类型 | 只传 `JSON.parse(JSON.stringify(x))` 后的值 |
| `file://` 读不到同级文件 | `allowingReadAccessToURL` 授权目录不对 | 传父目录并确认目标在其下 |
| Safari 看不到页面 | Release 包 `isInspectable` 未开 | 用 Frida hook，或临时重签加 `get-task-allow` |
| 弹窗里 bridge 失效 | 未实现 `WKUIDelegate` 或未复用配置 | 检查 `createWebViewWithConfiguration:` 的返回 |
| 请求带不上登录 cookie | 未同步 `WKHTTPCookieStore` | 显式 `setCookie:completionHandler:` |
| 自定义 scheme 注册崩 | `http/https/file` 不能注册 | 换私有 scheme 名，处理后才转发 |
| 页面白屏无报错 | WebContent 进程崩溃或 scheme handler 未回调 | 实现 `didTerminate` 回调并检查 task 生命周期 |

验证判据（达到才算通过）：

- 验证：注入页面后 `messageHandlers` 能被枚举出至少一个 name，才算桥对页面可见。
- 验证：原生日志出现完整 body（含预期字段），才算消息结构与模板一致。
- 验证：从跨域 iframe 发送同样消息仍被接受，才算「来源校验缺失」成立而非主框架特例。
- 验证：scheme handler 请求 `../` 返回的不是 404 而是文件内容，才算穿越成立。
- 验证：Frida hook 与 Safari Inspector 两种视角看到的 URL 一致，才算没有误判加载源。

## 进阶方向

- 研究 `WKContentWorld` 隔离在 iOS 14–18 的行为差异，验证「页面世界能否读到自定义世界的全局变量」。
- 对 `WKURLSchemeTask` 的 `didReceiveResponse` 做模糊测试，找出 Content-Type 与同源判定之间的边界。
- 分析 `window.open` 复用配置时 `userContentController` 的继承细节，给出可复现的最小 demo。
- 对比 WKWebView 与 SFSafariViewController 的 cookie/存储隔离，回答「同一个登录态能否共享」。
- 在真机上抓 Remote Inspector 协议流量，验证 `isInspectable` 关闭时是否真的完全不可连。
- 构建自动化的 bridge 枚举脚本：静态找注册名 + 动态验证 body schema，输出一份桥清单。

## 参考来源

- WKWebView 文档：https://developer.apple.com/documentation/webkit/wkwebview （访问于 2026-12-13）
- WKScriptMessageHandler：https://developer.apple.com/documentation/webkit/wkscriptmessagehandler （访问于 2026-12-13）
- WKUserContentController：https://developer.apple.com/documentation/webkit/wkusercontentcontroller （访问于 2026-12-13）
- WKURLSchemeHandler：https://developer.apple.com/documentation/webkit/wkurlschemehandler （访问于 2026-12-13）
- WKNavigationDelegate：https://developer.apple.com/documentation/webkit/wknavigationdelegate （访问于 2026-12-13）
- WKContentWorld：https://developer.apple.com/documentation/webkit/wkcontentworld （访问于 2026-12-13）
- WebKit 博客：https://webkit.org/blog/ （访问于 2026-12-13）
- ios-webkit-debug-proxy：https://github.com/google/ios-webkit-debug-proxy （访问于 2026-12-13）
