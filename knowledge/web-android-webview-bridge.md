---
title: "CTF Web - Android WebView 与 JS Bridge 攻击面"
categories: ["web"]
topics:
  - "addJavascriptInterface 与反射桥"
  - "WebViewClient/ChromeClient 回调劫持"
  - "URL 校验与 intent scheme"
  - "本地资源与 file 域"
signals:
  - "App 内嵌 WebView 且页面可加载外部 URL"
  - "反编译见 addJavascriptInterface、shouldOverrideUrlLoading"
  - "存在 intent://、file:///android_asset 等 scheme 处理"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Android WebView 与 JS Bridge 攻击面

> **适用版本**：Android 4.2（API 17）至 Android 14（API 34），webview 120 以下与 120 以上的行为差异单独标注
> **最后更新**：2026-12-10
> **覆盖**：JS 桥与注解白名单、WebViewClient 与 WebChromeClient 回调劫持、intent scheme 与 URL 前缀绕过、file 域与本地资源读取、混合内容与远程调试、jadx 与 frida 动态测试流程、WebViewAssetLoader 的正确写法
> **参考**：Android WebView 安全开发文档、OWASP MASTG WebView 测试章节、Intent URI_INTENT_SCHEME 规范、jadx 与 frida 工具文档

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

- 交付物是 APK 而不是站点时，攻击者位置是"页面里能跑的 JS"，所有利用都围绕把 JS 注入到 WebView 上下文这一件事。
- `minSdkVersion` 决定整套结论：API 16 及以下反射桥通吃，API 17 起必须带注解，API 21 起 file 域默认收紧，先看清单再谈利用。
- 题目里出现 deeplink、H5 活动页、内嵌浏览器，先假定 WebView 存在并作为入口，再去找 URL 的来源是否可控。
- 桥、回调、scheme 三者互相兜底：桥不可达就找 `onJsPrompt` 通道，回调不劫持就找 scheme 分发，scheme 也不通就看 file 域。
- CTF 里这类题通常把 flag 放在 App 私有目录或 localStorage，先想清楚终点是"读文件"还是"打内网"，再决定桥与 file 域谁优先。
- 设备侧证据（hook 日志、logcat）比静态阅读更可靠，先上 frida 跑通一次，再回头解释校验缺陷。

- 看到 App 内嵌 WebView 且页面可加载外部 URL，说明可控内容能进入 WebView 上下文，任意第三方页面都可能当载荷宿主，下一步查白名单落在 `shouldOverrideUrlLoading` 还是服务端。
- 反编译见 `addJavascriptInterface`、`shouldOverrideUrlLoading`，说明桥或导航被定制过，定制点就是缺陷点，下一步用 `jadx` 跟到桥对象类的方法列表与注解分布。
- 存在 `intent://`、`file:///android_asset` 等 scheme 处理，说明作者自己写了分发逻辑，分发分支最容易漏校验，下一步抓 `parseUri` 之后有没有清 component 与 package。
- 看到 `loadUrl` 的实参来自 Intent extra 或 deeplink query，说明 URL 完全可控，下一步直接构造 `javascript:` 与 `file://` 两种前缀试探。
- 看到 `@JavascriptInterface` 只标在少数方法上，说明其余方法在 API 17+ 不可达，但 `getClass()` 链仍可能把它们拉回来，下一步确认清单里的 `targetSdkVersion`。
- 看到 `setAllowUniversalAccessFromFileURLs(true)` 或 `setAllowFileAccessFromFileURLs(true)`，说明 file 页面已能跨域读文件，下一步确认 `file:///android_asset` 有没有可注入点。
- 看到 `onReceivedSslError` 里调用 `handler.proceed()`，说明证书校验形同虚设，下一步挂代理抓包找下发页面的可控字段。
- 看到 `setWebContentsDebuggingEnabled(true)` 在 release 分支也执行，说明可直连 `chrome://inspect` 执行 JS，下一步直接读存储与调试桥。
- 看到自定义 scheme（如 `myapp://`）且 host 参与路由，说明 deeplink 是入口，下一步测 host 伪装与路径穿越。

## 核心知识点

### 1. JS 桥：注解白名单、反射链与 WebMessageListener

- `webView.addJavascriptInterface(obj, "name")` 把 `obj` 的 public 方法挂到 `window.name`，页面里 `window.name.method()` 直接调 Java。
- API 17 起只有带 `@JavascriptInterface` 注解的方法被暴露，缺注解即不可达，这是本题面最常见的"假门槛"。
- API 16 及以下没有注解限制，任意 public 方法都能被页面枚举与调用。
- 反射链仍然有效：`obj.getClass()` 拿到 Class，再 `getMethod("getRuntime", null)`、`getMethod("exec", String.class)` 逐层取到 Runtime。
- 即便在 17+，只要某个注解方法把 `this.getClass()`、`Class` 或 `Method` 交回页面，白名单就被重新打开，这是注解机制的真实破口。
- 桥对象方法必须是 public；私有方法在旧版本可用 `setAccessible(true)` 越权，现代版本会抛异常。
- 典型终点：`Runtime.exec`、`ProcessBuilder`、`openFileOutput` 落盘、`ClassLoader.loadClass` 动态加载、`getExternalFilesDir` 读写。
- 桥名可被枚举：字符串短、语义通用（`app`、`android`、`bridge`）最容易被页面侧爆破。
- `WebViewCompat.addWebMessageListener(webView, name, allowedOriginRules, listener)` 是替代方案，白名单从"方法"变成"origin"。
- `allowedOriginRules` 里写 `*` 等于全放行；写具体 origin 时注意末尾斜杠、大小写与子域匹配规则。
- 桥对象被静态持有并被多个 WebView 复用时，一个页面的 XSS 能迁移到另一个页面。
- 方法签名里出现 String 参数且最终进 `Runtime.exec`，等价于直接给了 shell，这是最快的判据。
- `@JavascriptInterface` 只对直接暴露的方法生效，继承自父类的公开方法同样要注解，别忘了看父类。

```javascript
// 页面侧反射链：API 17+ 仅在桥方法回传 Class 时可用
var c = window.bridge.getClass();
var rt = c.forName("java.lang.Runtime").getMethod("getRuntime", null);
var p = rt.invoke(null, null);
p.exec(["sh", "-c", "id"]);
```

### 2. 回调劫持：WebViewClient 与 WebChromeClient

- `shouldOverrideUrlLoading(view, url)` 返回 true 表示 App 接管导航、WebView 不加载；很多实现为做统计或跳外部浏览器，对 `http`/`https` 也返回 true。
- 接管后若不校验 host，页面内 `location.href` 指向任意域名都会被 App 截走，后续若用 `ACTION_VIEW` 打开，等于任意页面跳转。
- 另一个方向：返回 false 交给 WebView，但 `onPageStarted` 里按 URL 注入 `evaluateJavascript`，注入内容被 URL 参数污染。
- `onReceivedSslError(view, handler, error)` 里调用 `handler.proceed()` 是"信任所有证书"，抓包代理即可改响应。
- 不 proceed 的默认行为是 `handler.cancel()`，页面直接白屏——CTF 里白屏往往说明证书校验生效，而不是漏洞不存在。
- `onJsAlert`、`onJsConfirm` 一律 `result.confirm()`，任何"确认后才执行"的门槛都自动通过。
- `onJsPrompt` 常被实现成 JS 到 Java 的通道：`result.confirm(str)` 把字符串回传 JS，这条通道通常没有注解与 origin 校验。
- `onCreateWindow(view, isDialog, isUserGesture, resultMsg)` 必须自己 `new WebView` 并 transport 给 `resultMsg.obj`，常见实现直接 `new WebView(context)` 且不复用原 settings。
- 新窗口若未校验 `request.getUrl()` 的 host，安全策略整体被降级到系统默认值。
- `setSupportMultipleWindows(true)` 是触发 `onCreateWindow` 的前提，看到它就要同时找 host 白名单。
- `onDownloadStart` 里把 url 直接交给 DownloadManager，是文件落地类题目的常见入口。
- `shouldInterceptRequest` 若用 URL 拼本地路径读文件，会退化成路径穿越。
- `shouldOverrideUrlLoading` 有两个重载：`(WebView, String)` 与 `(WebView, WebResourceRequest)`，只覆写旧版本时在 API 24+ 可能根本不触发。
- 返回 true 却不 `loadUrl`，页面停在原处但 URL 已经变，这种静默拦截在日志里只留下一条跳转请求。
- `onPageFinished` 在单页应用里只触发一次，注入点选错就只在首个路由生效。
- `doUpdateVisitedHistory` 泄露浏览历史，可用于探测用户访问过的内网地址。
- `onFormResubmission` 一律 `dontResend()` 会造成重复提交，属于功能缺陷而不是漏洞。
- `onLoadResource` 打印每条资源 URL，是最快的路由测绘点。
- 判据：反编译搜 `shouldOverrideUrlLoading` 返回 true 的分支，看有没有 `Uri.parse(url).getHost()` 比对。

### 3. URL 与 scheme：intent 解析、前缀绕过与转义差异

- `intent://host/path#Intent;scheme=xx;package=com.victim;S.browser_fallback_url=...;end` 由 `Intent.parseUri(url, Intent.URI_INTENT_SCHEME)` 还原成 Intent。
- 还原出的 Intent 默认允许携带 component 与 package，页面因此能指定任意组件，包括未导出的 Activity。
- 收紧四件套：`setComponent(null)`、`setPackage(null)`、`addCategory(CATEGORY_BROWSABLE)`、过滤 extra 中的 REFERRER 等字段，漏一条就可能被绕。
- 老版本还有 `parseUri` 后未清 selector 的情况，selector 同样能固定目标组件。
- `S.browser_fallback_url` 在 scheme 无人处理时被直接 `loadUrl`，构成二次导航，可借此绕过前缀校验。
- 前缀绕过清单：`startsWith("http")` 匹配 `httpfoo://`；大小写 `HTTP`；`%0d`、`%0a`、`%00` 截断；`//` 协议相对；`user@host` 让校验看前段、实际连后段。
- 还有 `http:x//evil`、制表符与首尾空格、Unicode 同形字符（全角斜杠）等解析差异。
- 判定必须落在解析后的对象上：`getScheme()` 才是真实协议，`getHost()` 才是真实域名，字符串前缀一律不可信。
- `shouldOverrideUrlLoading` 收到的 url 可能已被 WebView 规范化，构造载荷要用真实设备验证是否被改写。
- `javascript:` 二次执行：`loadUrl("javascript:...")` 与 `evaluateJavascript` 拼接都可能命中，返回值无人接收，副作用才是结果。
- `file://` 页面在 WebView 中默认是 opaque origin；`content://` 走 ContentResolver，权限由 provider 的 exported 与 grantUriPermissions 决定。
- `data:` 与 `blob:` 的 origin 为 null，能绕过 host 白名单，但拿不到本地文件，需要与 file 或 provider 组合。
- deeplink 的 host/path 若参与路由判断，注意 `trusted.com.evil.com` 与 `evil.com#trusted.com` 两种伪装。
- `S.browser_fallback_url` 指向 `market://` 时浏览器会尝试拉起应用市场，CTF 环境通常直接失败，要改回可控地址。
- `Uri.parse` 与 `Intent.parseUri` 对 `#` 与 `;` 的切分不同，构造时以实际解析结果为准，不要凭肉眼判断。
- 自定义 scheme 的 host 常用来决定打开哪个页面，把 host 换成 `..` 或 `@` 可能命中另一条分支。
- `getStringExtra` 之后紧跟 `loadUrl` 就是二次注入点，判据是两者出现在同一个方法体内。
- 判据：搜 `parseUri`、`URI_INTENT_SCHEME`、`getHost`、`startsWith("http")` 四处，看谁在校验、谁在放行。

### 4. 本地资源：file 域、assets 与默认值变迁

- `loadUrl("file:///android_asset/x.html")` 加载 assets 页面，页面 origin 是 `file://`。
- `setAllowFileAccessFromFileURLs(true)` 允许 file 页面用 XHR 或 fetch 读其他 file URL，等同源放开。
- `setAllowUniversalAccessFromFileURLs(true)` 允许 file 页面跨域请求任意 scheme 与主机，可直接读 `/data/data/<pkg>/` 下 app 可读的文件。
- 默认值随 API 变化：两者在 API 15 及以下默认 true，API 16 起 universal 默认 false，API 30 起 `setAllowFileAccess` 默认 false。
- `setAllowContentAccess` 默认 true，关闭后 `content://` 不可加载，它与 file 访问是两条独立开关。
- `setAllowFileAccess(false)` 不阻断 assets：assets 经 AssetManager 提供，仍需 file 系开关才能被脚本读取。
- 可读目标：shared_prefs、databases 明文库、cache 临时文件、外置存储上的导出文件，以及权限为 644 的私有文件。
- root 设备上可扩展到 `/data/data` 全量，非 root 只能读 app 自身 uid 可读的文件，这决定题目是否给 root。
- 正确做法是 `WebViewAssetLoader`：把 assets 映射到 `appassets.androidplatform.net` 这类虚拟域名，页面得到真实 https origin。
- 有了真实 origin，同源策略与 CORS 按标准工作，也不需要开 file 系开关。
- 自定义 `shouldInterceptRequest` 也能托管 assets，但必须校验路径前缀，否则就是穿越。
- file 页面要读 `content://` 还需 provider 授权，通常配合 grantUriPermissions 或 exported。
- `setAllowFileAccessFromFileURLs` 在 API 30+ 标记废弃但仍生效，实际取值最终看 targetSdk。
- assets 与其他 APK 内资源同 uid 可读，用 `file:///android_asset/../` 越出 assets 目录还需要额外路径穿越。
- WebView 的数据目录 `app_webview/` 存着 cookie 与 localStorage，取证类题目常从这里取。
- `content://` provider 若 `exported=true` 且无权限保护，页面可直接 `fetch` 到数据。
- `setAllowContentAccess(false)` 只关加载不关 XHR，别把它当成完整防护。
- 判据：搜 `setAllowUniversalAccessFromFileURLs` 与 `setAllowFileAccessFromFileURLs` 的 true 赋值，再看有没有 `file://` 加载点。

### 5. 混合内容、同源伪造与远程调试

- `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)` 允许 https 页面加载 http 子资源，若 http 子资源可控，等于在 https 页面里注入脚本。
- 另两档：`NEVER_ALLOW` 全拦，`COMPATIBILITY_MODE` 只拦可执行类型，图片与样式仍放行。
- `setJavaScriptEnabled(true)` 是 JS 执行前提，`addJavascriptInterface` 是 JS 触达 Java 的通道，两者同开就是最高危组合。
- `WebView.setWebContentsDebuggingEnabled(true)` 打开后，adb 与 `chrome://inspect` 可远程调试，直接在页面上下文执行任意 JS。
- 调试开启时还能读 `document.cookie`、`localStorage`、IndexedDB，绕过大部分前端加密。
- `loadDataWithBaseURL(baseUrl, data, mimeType, encoding, historyUrl)` 的 baseUrl 决定页面 origin，伪造为可信域即可拿到该域 cookie 与同源请求能力。
- `loadData` 不带 baseUrl，origin 为 null，同源限制更严，但 `data:` 与 `javascript:` 仍可执行。
- `settings.setDomStorageEnabled(true)` 决定 localStorage 可用，题目常把 flag 放在 localStorage 或 IndexedDB。
- `CookieManager.setAcceptThirdPartyCookies` 与 `setCookie` 决定 cookie 作用域，CSRF 类利用前先确认。
- `setGeolocationEnabled`、`setSavePassword` 属于历史风险面，现代题目基本不复现，但出现即说明代码年龄偏老。
- `evaluateJavascript` 的回调运行在主线程，读文件后回传要走 `runOnUiThread` 或 ValueCallback。
- 混合内容被拦时控制台只留一条警告，不看 logcat 容易误判成脚本本身写错。
- `setBlockNetworkImage`、`setBlockNetworkLoads` 影响外链与网络加载，题目里常被用来做离线模式。
- `setSupportZoom`、`setBuiltInZoomControls` 与漏洞无关，别把它们当信号。
- 调试端口按 pid 命名，进程重启后端口会变，重连前先用 `adb shell ps` 找新 pid。
- 调试开启后可用 `adb forward tcp:9222 localabstract:webview_devtools_remote_<pid>` 直连 DevTools 协议。
- `loadDataWithBaseURL` 的 `historyUrl` 只影响历史栈，不影响 origin，两者别搞混。
- `CookieManager.flush()` 未调用时 cookie 只在内存，重启进程即丢，取证时要注意。
- 判据：搜 `setMixedContentMode`、`setWebContentsDebuggingEnabled`、`loadDataWithBaseURL`，三处常一起暴露调试与同源缺陷。

### 6. 测试流程：jadx 静态定位与 frida 动态确认

- 反编译：`jadx -d out app.apk`，先读清单里的 `minSdkVersion`、`targetSdkVersion` 与全部 intent-filter。
- 定位面：全仓搜 `WebView`、`loadUrl`、`shouldOverrideUrlLoading`、`addJavascriptInterface`、`setJavaScriptEnabled` 五个关键词。
- 判定可达性：看每个 WebView 实例的 URL 来源是常量、Intent extra、deeplink query 还是远端下发的配置。
- 最小载荷：先 `javascript:document.title=1` 验证 JS 执行，再 `typeof window.<桥名>` 验证桥可达。
- 桥不可达时换 `data:` 或 `loadDataWithBaseURL` 路径，或找 `onJsPrompt` 通道。
- frida hook：`Java.perform` 里 hook `WebView.loadUrl` 的 `overload('java.lang.String')`，打印实参与调用栈。
- 同时 hook `shouldOverrideUrlLoading` 的入参与返回值，确认前缀校验作用在哪个字符串上。
- 动态触发：`adb shell am start -a android.intent.action.VIEW -d "<deeplink>" <pkg>`，把可控 URL 送进 WebView。
- 无 adb 时用 frida 直接调 Activity 的 `startActivity`，效果等价。
- 回连：`evaluateJavascript` 读出内容后 `fetch` 到自建服务；无网络时写 logcat 或用 Toast 做带外确认。
- 读文件从 `file:///data/data/<pkg>/shared_prefs/` 逐个试，前提是 universal 开关已开。
- 清单里 `android:usesCleartextTraffic` 决定 http 页面能否加载，为 false 时混合内容测试会直接失败。
- `android:exported` 决定 deeplink 能否被外部拉起，只有 true 的组件才是可打入口。
- 搜反编译目录时同时看资源文件，URL 常常藏在字符串资源里而不是代码里。
- 用 `strings` 扫 APK 里的域名与 scheme，比逐类阅读快得多。
- hook `loadUrl` 时同时 hook `evaluateJavascript`，两条路径都可能注入。
- `onCreateWindow` 里返回 true 却不 transport，表现为新窗口永不打开，属于功能缺失而非漏洞。
- 用 `logcat -s chromium` 看 WebView 自身报错，能区分"被拦截"与"解析失败"。
- 判据：hook 日志里 `loadUrl` 的实参与实际导航不一致，说明存在多条分支，需要逐条覆盖。

## 攻击链与解题流程

### Step 1：静态定位 WebView 与桥
**目的**：在反编译产物里确认 WebView 实例、桥名、注解分布与 URL 来源。
**命令**：`jadx -d out app.apk && grep -rn "addJavascriptInterface\|shouldOverrideUrlLoading\|setJavaScriptEnabled" out/`
**失败分支**：找不到 `addJavascriptInterface` 时转去搜 `WebMessageListener`、`onJsPrompt`、`shouldInterceptRequest`；完全无 WebView 则本题不属于该面。

### Step 2：判定版本约束与可达路径
**目的**：用清单版本决定桥是否需要注解、file 域是否默认放开。
**命令**：`grep -n "minSdkVersion\|targetSdkVersion" out/AndroidManifest.xml`
**失败分支**：清单被混淆或缺失时，改用 `apktool d` 解出原始清单；仍不可读则直接上机用 frida 读 `Build.VERSION.SDK_INT`。

### Step 3：构造注入点
**目的**：把可控 JS 送进 WebView 上下文，验证执行与桥可达。
**命令**：`adb shell am start -a android.intent.action.VIEW -d "javascript:document.title=1" <pkg>`
**失败分支**：`javascript:` 被过滤时改用 `data:text/html,<script>...</script>`、`loadDataWithBaseURL` 路径或 `onJsPrompt` 通道。

### Step 4：劫持回调与绕过校验
**目的**：确认前缀校验与 host 校验的真实比较对象，用解析差异绕过。
**命令**：`frida -U -f <pkg> -l hook.js --no-pause`，hook 里打印 `loadUrl` 实参与 `shouldOverrideUrlLoading` 返回值。
**失败分支**：hook 不到说明方法被内联或用了 `WebViewClientCompat`，改 hook `WebViewClient` 基类方法或直接 hook `Uri.parse`。

### Step 5：落地读取与带外确认
**目的**：把本地文件或 flag 读出来并带回。
**命令**：`adb shell run-as <pkg> cat /data/data/<pkg>/shared_prefs/config.xml`
**失败分支**：非 debuggable 包 `run-as` 失败时，改走 WebView 内 `fetch("file:///data/data/...")`，或用 `intent://` 拉起未导出组件。

## 常见变体与绕过

- **注解绕过**：桥方法回传 `Object`/`Class` 让页面重新拿到反射入口，判据是方法返回类型不是基本类型。
- **桥名爆破**：页面侧遍历 `window` 上短名属性，判据是反编译里桥名短于 6 个字符。
- **协议相对绕过**：`//evil` 通过只看前缀的校验，判据是校验函数里没有 `getHost()`。
- **编码截断绕过**：`%00`、`%0d`、`%0a` 让校验字符串与真实解析结果不一致，判据是校验前后各做了一次 `Uri.parse`。
- **fallback 二次导航**：`S.browser_fallback_url` 被直接 `loadUrl`，判据是 scheme 分支里出现第二次 `loadUrl`。
- **assets 同源提权**：加载 `file:///android_asset/` 且开了 universal 开关，判据是两个 file 系 setter 出现 true。
- **调试口再开**：`setWebContentsDebuggingEnabled(true)` 让 `chrome://inspect` 直连，判据是该方法在 release 分支也可能执行。
- **新窗口降级**：`onCreateWindow` 里 `new WebView` 未复用 settings，判据是新实例上没有原 WebView 的安全配置。

## 工具与脚本模板

    - jadx：反编译 APK 并把清单与 Java 还原成可读源码，常用 `-d out` 指定输出目录
    - apktool：解出未压缩的 AndroidManifest 与资源，配合 `d` 子命令
    - adb：`am start` 触发 deeplink，`run-as` 读私有目录，`logcat` 做带外回显
    - frida：动态 hook `loadUrl`、`shouldOverrideUrlLoading`、`Uri.parse` 三处观察真实参数
    - objection：无脚本时快速 `android hooking watch class_method android.webkit.WebView.loadUrl`
    - grep：在反编译目录里做多关键词并查，一次锁定 WebView 相关类
    - chrome 远程调试：`chrome://inspect` 在调试开关打开时直接接管 WebView 页面
    - mitmproxy：配合 `handler.proceed()` 类实现做流量改写，验证混合内容与证书信任
    - 自定义 HTML 载荷：`data:text/html,` 前缀内联脚本，避免依赖外部托管
    - apkanalyzer：读 DEX 里的类与方法引用，比全量反编译更快
    - dumpsys package：确认目标组件 `exported` 与权限，判断 intent 能否直达
    - strings：扫 APK 内的域名、scheme 与 URL 常量，快速整理 deeplink 清单

```javascript
Java.perform(function () {
    var WV = Java.use("android.webkit.WebView");
    WV.loadUrl.overload("java.lang.String").implementation = function (u) {
        console.log("[loadUrl] " + u);
        return this.loadUrl(u);
    };
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `javascript:` 在地址栏输入无效 | WebView 对用户输入与程序调用走不同路径 | 改用 `loadUrl` 或 deeplink 触发，别在浏览器栏测 |
| 桥对象存在但方法全不可调 | API 17+ 缺 `@JavascriptInterface` 注解 | 找注解方法里回传 `getClass()` 的入口重新打开反射 |
| 页面白屏且无报错 | `onReceivedSslError` 未 proceed，证书校验生效 | 不要判为无漏洞，换信任的证书或改走 http 混合内容 |
| `file://` 读不到私有目录 | universal 开关未开或 API 30+ 默认收紧 | 先确认两个 file 系 setter 的实际值，再看 uid 可读性 |
| `run-as` 报包不可调试 | release 包未开 debuggable | 改走 WebView 内读取或 frida 注入目标进程 |
| intent 拉起目标组件失败 | 目标未导出或被 system 拦截 | 先用 `dumpsys package` 确认 exported 与权限 |

- 验证：直接用 `adb shell am start` 触发一次，确认 deeplink 真进了目标 Activity 而不是被系统解析器吞掉。
- 验证：hook 到 `loadUrl` 的实参必须与题目给定的 payload 逐字节一致，出现规范化就说明还有一层改写。
- 验证：桥可达性用 `typeof window.<桥名> === "object"` 判定，不要只看页面是否报错。
- 验证：本地文件读取要在目标进程 uid 下确认一次可读，避免把 root 环境的成功当成通用结论。
- 验证：最终 flag 需在真实设备或模拟器上重放一遍完整链路，单步成功不算闭环。

## 进阶方向

- 追问 `addWebMessageListener` 的 `allowedOriginRules` 在多级子域与末尾斜杠下的匹配语义，找出可以声明成合法 origin 却加载攻击者页面的写法。
- 研究 `WebViewAssetLoader` 的 `PathHandler` 自定义实现，看路径规范化在什么情况下能被 `..%2f` 绕过。
- 深挖 `onCreateWindow` 派生窗口的 settings 继承关系，确认哪些开关不会被子窗口继承。
- 分析 `shouldInterceptRequest` 与 Service Worker 缓存叠加时的请求归属，判断脚本能否绕过拦截层。
- 对比不同 webview 大版本对 `intent://` 的处理差异，尤其是 selector 与 extra 的清理时机。
- 研究 deeplink 路由框架（如自研 Router）的 host/path 匹配规则，找出正则回溯或前缀匹配的绕过。
- 关注 `javascript:` 在 `evaluateJavascript` 与 `loadUrl` 两条路径上的返回值与异常差异，用于盲测判定执行是否发生。
- 梳理目标 App 的 deeplink 全量清单与对应路由，找出只在特定 host 下才触发 WebView 加载的分支。

## 参考来源

- Android Developers：WebView 安全开发与 WebViewAssetLoader 指南
- OWASP MASTG：Android WebView 测试章节与 Platform Interaction 用例
- Android Intent 规范：URI_INTENT_SCHEME 与 CATEGORY_BROWSABLE 语义
- jadx 与 frida 官方文档：反编译选项与 Java hook 用法
- Chromium 远程调试协议文档：WebView 调试开关与 inspect 会话
- Chromium WebView 文档：addWebMessageListener 与 origin 白名单语义
