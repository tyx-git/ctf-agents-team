---
title: "CTF Reverse - Cordova/Capacitor：混合应用桥与 JS 层还原"
categories: ["reverse"]
topics:
  - "www 资源包与 cordova.js 桥接层"
  - "Capacitor 的 plugin 注册与 native 调用"
  - "WebView 配置与本地文件加载"
  - "混合应用的校验逻辑定位"
signals:
  - "assets/www/ 目录含 index.html 与 cordova.js"
  - "存在 config.xml 或 capacitor.config.json"
  - "APK/IPA 内出现 Capacitor 或 cordova plugin 字符串"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Cordova/Capacitor：混合应用桥与 JS 层还原

> **适用版本**：Apache Cordova 6.x–12.x（cordova-android 6–13）、Capacitor 2.x–6.x（capacitor-android 2–6）、iOS WKWebView 与 Android WebView API 21+
> **最后更新**：2026-12-10
> **覆盖**：Cordova 的 www 资源布局与 config.xml、cordova.exec 五参数桥、NativeToJsMessageQueue 回传、Capacitor 的 JSON 消息桥与插件注册、WebView 文件访问开关、JS 校验逻辑定位、改包重签收尾
> **参考**：Apache Cordova Plugin Development Guide、Capacitor Plugin Authoring Guide、Android WebSettings 参考、Apple WKWebViewConfiguration 文档、OWASP Mobile Security Testing Guide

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

判读句：先不要在 `classes.dex` 上耗时间，混合应用的第一现场永远是 web 资源目录；桥代码只是通道，校验逻辑在两端之一。
判读句：出现 `cordova.js` 说明桥是"字符串 service/action + callbackId"模型，出现 `native-bridge.js` 则大概率是 Capacitor 的"JSON + Promise"模型。
判读句：web 资源被压缩成单文件或直接消失，说明加了资源加固，静态路线要换成运行时 dump。
判读句：`config.xml` 的 `<content src>` 指向远端时，本地包只是外壳，把 src 改回本地往往就绕过了更新逻辑。
判读句：JS 里只见到 UI 与请求封装时，真正的比较大概率在 native 插件，直接去 `@PluginMethod`/`execute()` 落点。
看到 `assets/www/` 下同时有 `index.html`、`cordova.js`、`cordova_plugins.js`，说明是 Cordova 老结构，下一步查 `res/xml/config.xml` 的 `<content src>` 与 `<feature>` 列表。
看到 `assets/public/` 或 `.app` 包根有 `public/` 与 `capacitor.config.json`，说明是 Capacitor，下一步读 `appId`、`server.url`、`server.androidScheme` 三个键。
看到 `com.getcapacitor.Bridge`、`CAPBridge`、`MessageHandler`、`JSInjector` 等符号，说明桥完整保留，下一步按 Capacitor 的 `postMessage` 链路下断点。
看到 `.js` 尾部有 `sourceMappingURL`，说明拿了构建产物，下一步直接抽 `sourcesContent` 还原原始源码，不必读混淆逻辑。
看到 `www/plugins/` 或 `plugin-*` 目录被单独替换，说明出题人把校验放进了插件而不是主包，下一步按 feature 名顺藤摸瓜。
看到重签后包仍能装但一启动就退出，说明有完整性或签名校验，下一步 hook 取签名与摘要的比较函数。
看到页面能起但插件调用全部无响应，说明桥注入或 `deviceready` 时机有问题，下一步先修页面报错再看桥。
看到 `capacitor.config.json` 的 `server.url` 指向内网地址，说明这是调试构建，下一步直接改成本地资源重新打包。
看到 `shared_prefs` 里出现 base64 长串而 JS 侧只有解密函数，说明密钥与密文分离，下一步按第 5 节的落点三分法逐项排除。

## 核心知识点

### 1. 目录结构：assets/www 与 public/

- Cordova Android 的 web 根固定是 `assets/www/`，`index.html` 必须存在；`cordova.js` 是构建期生成物，`cordova_plugins.js` 记录插件 id 到 clobbers 全局名的映射。
- `config.xml` 的位置随版本变化：cordova-android 3.x 之后放在 `res/xml/config.xml`，更早的包会出现在 `assets/www/config.xml`，两个位置都要看。
- `<content src="index.html"/>` 决定首屏入口；该值被改成远端地址时，本地资源只是降级页。
- `<access origin="*"/>` 属于 whitelist 插件的放行规则，`<allow-navigation href>` 管 WebView 顶层跳转白名单，`<allow-intent href="tel:*">` 管交给系统的外部 scheme。
- Capacitor Android 的 web 资源在 `assets/public/`，配置在 `assets/capacitor.config.json`，`appId`、`server.url`、`server.androidScheme`、`plugins` 全部以 JSON 明文出现。
- Capacitor iOS 的 `public/` 与 `capacitor.config.json` 位于 `.app` 包根，`Info.plist` 里的 `CFBundleIdentifier` 应与 `appId` 一致，不一致说明包被二次改过。
- Capacitor 还会带一份 `native-bridge.js`（旧版本叫 `capacitor.js`），由 `JSInjector` 在页面加载完成时注入，它是 JS 侧唯一可信的桥定义。
- native 库侧的类名就是最好的指纹：Android 是 `com.getcapacitor.Bridge`、`BridgeActivity`、`MessageHandler`、`PluginManager`、`JSInjector`；iOS 是 `CAPBridge`、`CAPBridgeViewController`、`CAPPlugin`。
- 判读口诀：有 `cordova_plugins.js` 且无 `capacitor.config.json` 判 Cordova；有 `capacitor.config.json` 或 `native-bridge.js` 判 Capacitor。
- 两者可以共存（Capacitor 的 Cordova 兼容层），此时以 `native-bridge.js` 中是否定义 `Capacitor.Plugins` 且覆盖目标插件名为准。
- 大体积包常见第二份 web 目录（`assets/www_old`、`public.bak`、`www/dist`），与主目录做 diff，差异处往往正是出题人改的校验点。
- iOS 包解压后是 `Payload/<Name>.app`，web 资源可能在包根、`Resources/`、或某个 `*.bundle` 内，`find` 一次比逐个猜快。
- `cordova.js` 首行注释带 cordova 版本号，`cordova_plugins.js` 的 `metadata` 带每个插件的版本，两者合计可定位上游代码版本。
- `www/plugins/` 是各插件的 JS 部分，出题人常把校验塞进 `www/plugins/<plugin>/www/*.js` 而不是 `app.js`。
- APK 的 `resources.arsc` 字符串池里同样能搜到 plugin feature 名，assets 被加固时可拿来当旁证。
- `res/xml/config.xml` 打包后是二进制 XML，直接改文本无效，必须走 apktool 回编或改 smali 里读取的值。
- `public/index.html` 常带 `<base href="./">`，它决定相对资源与前端路由的解析根，替换页面时要一并检查。
- `index.html` 里那行 `<script src="cordova.js">` 是同步加载的桥入口，删掉它桥立即失效，可作为"校验是否真走桥"的最小实验。

### 2. Cordova 桥：exec 到 callbackFromNative

- JS 入口签名是 `cordova.exec(success, fail, service, action, args)`，`exec.js` 里生成 `callbackId = service + cordova.callbackId++`，并把两个回调存进 `cordova.callbacks[callbackId]`。
- Android 优先走 `@JavascriptInterface` 暴露的同步 `exec`（`SystemExposedJsApi` → `CordovaBridge.jsExec`），老包或降级路径改用 `prompt()` 通道，配合 `gap_poll` 轮询取回包。
- `CordovaBridge.jsExec` 依次解析 service、action、callbackId、rawArgs，再交给 `PluginManager.exec` 按 feature 名反射出插件并调用 `execute()`。
- 回传路径是 `PluginResult` → `NativeToJsMessageQueue`（字段名 `jsMessageQueue`），按 `MODE_LOAD_URL`、`MODE_HIDDEN_IFRAME`、`MODE_JAVASCRIPT` 三种模式吐出脚本。
- 最终在 JS 侧执行的永远是 `cordova.callbackFromNative(callbackId, isSuccess, status, args, keepCallback)`，这是读结果最稳的断点。
- 因此下断点顺序是：JS 断 `callbackFromNative` 看入参与状态码，native 断 `CordovaBridge.jsExec` 与 `NativeToJsMessageQueue.popAndEncode` 看原始参数与编码前结果。
- iOS 侧由 `CDVCommandQueue` 的 `executePending` 取出 `CDVInvokedUrlCommand`，`CDVCommandDelegateImpl` 分发给插件，`sendPluginResult:callbackId:` 写回同一套 `callbackFromNative`。
- iOS 也有两条触发通道：`gap://ready` 隐藏 iframe 触发队列刷新，或在 `webView:shouldStartLoadWithRequest` 里拦截自定义 scheme。
- `cordova_plugins.js` 的 `module.exports.metadata` 给出版本号，`clobbers` 给全局命名（如 `navigator.camera`），可据此把混淆代码里的调用点映射回插件。
- `exec` 的 `service` 字符串就是 `config.xml` 里的 `<feature name>`，两边对照即可判定校验落在哪个插件。
- 若 args 里出现明文密钥，加密在 native；若 JS 先算哈希再把摘要传进去，重点就在 `exec.js` 之前的业务代码。
- `cordova.exec` 对 args 只做一层 `JSON.stringify`，对象里的函数会静默丢失，看到参数变成 null 先怀疑这一点。
- `callbackFromNative` 的第五个参数 `keepCallback` 决定回调是否保留，一次性校验传 false，持续监听传 true。
- `PluginResult.Status` 的 `OK`/`ERROR`/`NO_RESULT` 会原样成为 `isSuccess` 与 `status`，断点里靠它区分成功与异常分支。
- 回包脚本本质是拼好的 JS 字符串，`popAndEncode` 里能直接看到 `cordova.callbackFromNative(...)` 的最终形态。
- 回调注册表 `cordova.callbacks` 在回包后被删除，重复触发同一 callbackId 会静默走到 undefined 分支。
- `MODE_JAVASCRIPT` 依赖 `evaluateJavascript`，Android 4.4 以下才回落到 iframe 模式，模拟器版本会改变断点位置。
- iOS 侧参数序列化走 `NSJSONSerialization` 兼容层，数字精度与 null 的处理与 Android 有细微差异。

### 3. Capacitor 桥：Plugins 到 postMessage

- 调用形式是 `Capacitor.Plugins.<Name>.<method>(opts)`，底层统一经 `Capacitor.toNative(pluginId, methodName, options)` 收敛。
- Android 侧把消息序列化成 `{type:"message", callbackId, pluginId, methodName, options}` 后调用 `androidBridge.postMessage(json)`，`androidBridge` 是 `MessageHandler` 上 `@JavascriptInterface` 注入的实例。
- `MessageHandler.postMessage` 解析 JSON，经 `Bridge`/`PluginManager` 找到 `PluginHandle`，包装成 `PluginCall` 再派发到带 `@PluginMethod` 的方法。
- iOS 侧走 `window.webkit.messageHandlers.bridge.postMessage(...)`，由 `WKUserContentController.add(self, name: "bridge")` 注册的 `WKScriptMessageHandler` 接收。
- 回包路径是 native 的 `Bridge.eval`/`callBridge` 执行 `window.Capacitor.fromNative(...)`，再由 `nativePromise.resolve`/`reject` 兑现 JS 的 Promise。
- 注入点是 `JSInjector.getScriptString()` 读取 `native-bridge.js`，在 `onPageFinished` 用 `evaluateJavascript` 注入；抓不到桥时先在这里确认注入是否发生。
- 插件注册在 `MainActivity extends BridgeActivity` 的 `onCreate`，Capacitor 3+ 由生成的 `registerPlugins()` 批量注册，也可显式 `registerPlugin(XxxPlugin.class)`。
- 插件类上有 `@CapacitorPlugin(name = "Xxx")`，方法上有 `@PluginMethod`，这两个注解是定位 native 校验的最快索引。
- `PluginCall.getObject`/`getString` 是取参入口，`call.resolve`/`call.reject` 是出口，hook 这两个方法即可拿到全部业务输入输出。
- 未注入时 `Capacitor.Plugins.X` 为 undefined，页面会抛 TypeError；把该现象当成"注入失败"而不是"插件不存在"能省很多时间。
- 两代桥的差异速记：Cordova 是"字符串 service/action + 递增 callbackId + 回调数组"，Capacitor 是"单条 JSON + Promise"，后者在日志里可直接读出插件名与方法名。
- `capacitor.config.json` 的 `android.minWebViewVersion` 决定是否启用新版 WebView 特性，低版本设备会走降级路径。
- `PluginHandle` 负责插件实例化与生命周期，`load()` 只执行一次，`PluginCall` 才是一次调用的载体。
- 事件通道是 `notifyListeners` → `Capacitor.triggerEvent`，`addListener` 注册的回调同样经 `postMessage` 进 native。
- `Capacitor.Plugins.X` 不是静态对象，而是 `createPluginMethod` 生成的代理函数，属性被删改不会立刻报错。
- 若页面里还存在 `Capacitor.Plugins.Cordova` 这个键，说明启用了 Cordova 兼容层，老式 `cordova.exec` 调用也会被转成 JSON 消息。
- 自定义 scheme 由 `server.androidScheme` 与 `ios.scheme` 分别控制，两者不一致时同一份 web 代码在两个平台的行为会不同。
- `call.save()` 与 `keepAlive` 会把 `PluginCall` 缓存进 bridge，长任务场景下能拿到尚未 resolve 的原始参数。
- 注入失败时页面通常先抛 `TypeError: Cannot read properties of undefined`，可据此反推注入时机早于 DOMContentLoaded。

### 4. WebView 配置：文件访问与导航限制

- Android 的 `WebSettings.setAllowFileAccess(true)` 才允许读 `file://`；`setAllowFileAccessFromFileURLs` 与 `setAllowUniversalAccessFromFileURLs` 在 API 16+ 默认 false。
- 只有放开 `setAllowUniversalAccessFromFileURLs(true)`，`file://` 页面才能向任意源发 XHR/fetch，这是老式壳子跨域拿数据的唯一开关。
- `setJavaScriptEnabled(true)` 是桥成立的前提，`setDomStorageEnabled(true)` 决定 `localStorage` 是否可用，flag 经常就存在这里。
- `setMixedContentMode`、`setMediaPlaybackRequiresUserGesture(false)` 常见于音视频类壳，不影响逻辑但会干扰自动化点击。
- Cordova 的 `SystemWebViewEngine` 会按 `config.xml` 的 `<preference>` 覆盖上述值，改配置比改 smali 更省事，也不破坏签名之外的校验。
- iOS 的 `WKWebViewConfiguration` 关注 `allowsInlineMediaPlayback`、`mediaTypesRequiringUserActionForPlayback`、`limitsNavigationsToAppBoundDomains`。
- `limitsNavigationsToAppBoundDomains` 为 true 时只允许导航到 `WKAppBoundDomains` 里登记的域，动态改 URL 会直接白屏且控制台报错。
- `allowFileAccessFromFileURLs`/`allowUniversalAccessFromFileURLs` 在 iOS 上是 WKWebView 的私有 preference，只能通过 `setValue:forKey:` 注入。
- Capacitor 用 `WebViewAssetHandler` 拦截请求把 `public/` 映射到 `localhost` 源，所以默认 origin 不是 `file://` 而是 https 方案的 localhost。
- iOS 侧由 `WebViewAssetHandler` 配合 `WKURLSchemeHandler` 处理自定义 `capacitor://` scheme，路径穿越问题就出在这一层。
- `config.xml` 里 `<preference name="Hostname" value="localhost">` 与 `<preference name="Scheme">` 共同决定真实 origin，运行时打印 `location.origin` 一次即可确认。
- 排查顺序固定：先 dump `location.origin` 与 `navigator.userAgent`（WebView 含 `; wv`），再决定用 `file://` 还是本地 http 服务复现页面。
- `WebView.setWebContentsDebuggingEnabled(true)` 未开启时 inspect 页看不到目标，先查 `Application` 或 Bridge 初始化处。
- Cordova 默认以 `file://` 加载，配了 `Hostname`/`Scheme` 之后才变成 https 方案的 localhost，两种 origin 的同源策略完全不同。
- `shouldInterceptRequest` 是资源请求的总闸，Capacitor 的 `WebViewAssetHandler` 与加固壳的资源解密都挂在这里。
- `onReceivedSslError` 里调用 `handler.proceed()` 等于关掉证书校验，抓包时若毫无证书错误先怀疑这段。
- `CookieManager` 的设置决定 WebView 与 native 请求是否共享会话，登录态类题目常卡在这一点。
- userAgent 里追加过 `; wv` 是 WebView 的可靠标志，服务端风控与判题脚本都可能依赖它。

### 5. 校验逻辑定位：JS 还原与密钥落点

- 先在 web 根全量 grep `flag`、`key`、`license`、`valid`、`expire`、`decrypt`、`check`，命中率最高的是 `app.js`、`index-*.js`、`chunk-*.js`。
- 压缩产物先 `js-beautify` 或 prettier，Chrome DevTools 的 Pretty print 也能用；有 `//# sourceMappingURL=` 时直接读 `*.js.map` 的 `sourcesContent`。
- Webpack 产物认 `__webpack_require__` 与模块 id 表，Vite 产物认 `assets/*-hash.js` 与动态 import 映射，Rollup 产物常见单文件加 `System.register`。
- `javascript-obfuscator` 的特征是字符串数组 `_0x...` 加轮转函数，先跑 `webcrack` 批量还原，再手工补 `atob`、`fromCharCode`、RC4 这类小函数。
- 运行时校验一般挂在 `deviceready`、`DOMContentLoaded`、路由守卫或按钮回调上，动态断点比静态通读快一个量级。
- JS 只做 UI 时真正比较在 native：搜 `getSharedPreferences`、`SharedPreferences.getString`、`SecItemCopyMatching`、`Keychain`。
- 密钥落点三分法：Android `shared_prefs/*.xml` 多为明文可直接读，`EncryptedSharedPreferences` 需 hook 解密函数，硬编码则回 dex 找字符串。
- iOS `Keychain` 条目不在 app 沙盒目录里，需越狱环境或 frida dump，`kSecAttrService`/`kSecAttrAccount` 是最好的过滤条件。
- WebView 自身存储也别放过：`app_webview/Local Storage/leveldb`、`IndexedDB`、`databases/*.db`，对目录跑一次 `strings` 常能捞到 flag 片段。
- 保险做法是 hook 桥的两端：Android 断 `MessageHandler.postMessage` 与 `Bridge.callPlugin`，iOS 断 `CAPBridge` 的消息回调，输入输出一次性看全。
- `atob`、`CryptoJS`、`JSEncrypt` 是三个高频库，看到 `CryptoJS.AES.decrypt` 就先在同一文件里找 key 常量。
- 字符串比较常写成 `input === KEY` 或逐字符 `charCodeAt` 循环，后者直接把数组 dump 出来即可。
- 动态往 bundle 头部注入 `console.log` 比反复断点更快拿到中间变量，尤其是被 try/catch 吞掉的异常。
- `Function.prototype.toString` 与 `debugger` 自检是混淆器的常见插入项，读到这类代码先判断它是否真影响逻辑。
- 时间类校验（`Date.now()`、`expire`）通常可直接伪造，把返回值改成常量即可，不必逆整套算法。
- `sessionStorage` 常被当作一次性开关，校验通过后写标记，改标记比逆算法省事得多。
- 若出现 `WebAssembly.instantiate`，先用 `wasm2wat` 转出可读文本，再决定是否继续在 wasm 层逆向。
- 逐层收敛的顺序是：先确认谁在比较，再确认比较什么，最后才去逆值是怎么算出来的。

### 6. 收尾：改包、重签与跨域

- 改完 `www`/`public` 必须重打包：`apktool b` 出未签名包，`zipalign -p 4` 对齐，`apksigner sign` 用 debug keystore 签名即可安装。
- 只改资源不动 `classes.dex` 时清单校验和不必一致，但 v1/v2/v3 签名都要重做，漏签 v2 会报 `INSTALL_FAILED_INVALID_APK`。
- 顺序不能颠倒：先 zipalign 再 apksigner，反过来会破坏对齐信息导致 `apksigner verify` 失败。
- iOS 改包后 `codesign -f -s -` 重签，未越狱设备还要走自签工具链；模拟器可直接跑未签名 bundle，验证逻辑时优先用模拟器。
- `file://` 页面请求远端服务属于跨源，Android 需 `setAllowUniversalAccessFromFileURLs(true)`；Capacitor 默认 localhost 源，改远端会撞 `server.url` 白名单。
- `config.xml` 的 `<allow-intent>` 决定 `window.open("tel:...")` 是否交给系统，滥用可做任意 scheme 拉起（含 `intent://` 形式）。
- 验证闭环：`adb install -r` 后看 `logcat` 里 `chromium`、`Capacitor`、`CordovaWebView` 三类日志行，异常基本都能定位到具体阶段。
- iOS 侧在 Console.app 里按 `WebKit` 子系统过滤，JS 报错与资源 404 会把 URL 与状态码直接打出来。
- 目标是拿 flag 而非跑通时，优先全量导出资源做静态分析，运行时只用于确认分支走向与密钥来源。
- 回编前删掉旧 `META-INF` 下的签名文件，否则 apktool 会把它们当普通资源打进新包。
- `apktool.yml` 的 `doNotCompress` 决定 `assets` 是否被压缩，改完 web 资源后要确认目标文件仍按原方式读取。
- 替换 web 资源不必重编 `resources.arsc`，只要文件名与路径不变，回编会原样保留索引。
- `adb shell run-as <pkg> cat shared_prefs/*.xml` 在 debuggable 包上可直接读配置，比重打包快得多。
- 反复调试前先 `pm clear` 清数据，避免旧的 localStorage 与首启标记掩盖新逻辑。
- 启动验证用 `am start -n <pkg>/.MainActivity`，比手点图标稳定，也便于脚本化。
- iOS 侧确认 `Info.plist` 的 `CFBundleExecutable` 与真实二进制一致，改包时最容易漏掉这一项。
- 崩溃与报错优先看 `AndroidRuntime` 与 `chromium` 两个 tag，前者定位 native 异常，后者定位 JS 与资源错误。
- 最后把改动点记进 wp：改了哪个文件、哪一行、为什么这样改，比留下一个能跑的包更有价值。

## 攻击链与解题流程

整条链路可以压成一句话：资源里找入口，桥上找数据流，native 里找密钥，最后改包复现。
不要一开始就全量反编译，先 `unzip -l` 定范围，再决定要不要动 smali，能省掉大部分无用功。

### Step 1：判型与解包

**目的**：确认是 Cordova 还是 Capacitor，拿到完整 web 根与配置文件。
**命令**：`apktool d -f target.apk -o out` 后 `unzip -l target.apk | grep -E "www/|public/|capacitor|cordova"`
**失败分支**：`assets` 为空或只有单个加密 blob 说明加了资源加固，改走 frida dump 内存中的 `AssetManager` 读取结果；iOS 包先 `unzip` 出 `Payload/<Name>.app` 再找 web 根。

### Step 2：定位桥与调用点

**目的**：确认桥类型与版本，找到业务代码调用插件的具体位置。
**命令**：`grep -rn "cordova.exec\|Capacitor.Plugins\|registerPlugin\|@PluginMethod" out/assets out/smali 2>/dev/null | head -50`
**失败分支**：桥被混淆或动态注入时，hook `WebView.evaluateJavascript` 与 `Bridge.eval` 打出入参；插件名缺失则回到 `cordova_plugins.js` 或 `registerPlugins()` 反查。

### Step 3：还原 JS 逻辑

**目的**：把压缩/混淆的校验逻辑还原成可读代码，定位比较点。
**命令**：`npx js-beautify -f app.js -o app.pretty.js`，有 map 时用 DevTools 的 Sources 面板直接读原始文件
**失败分支**：无 sourcemap 且控制流平坦化时用 `npx webcrack app.js -o out_dir`；仍不可读则转为运行时断点，放弃静态通读。

### Step 4：动态验证与取数

**目的**：在不改包的前提下观察校验输入输出，确认 flag 的生成路径。
**命令**：`frida -U -f com.target.app -l hook.js --no-pause`，在 hook 里打印桥两端消息
**失败分支**：遇到反调试或 `debugger` 死循环先 spawn gating 延后 attach；多进程应用要 `frida -U -f pkg -l hook.js` 后枚举子进程分别注入。

### Step 5：改包与重签

**目的**：patch 校验分支或替换资源后跑通流程，拿到最终 flag。
**命令**：`apktool b out -o patched.apk && zipalign -p 4 patched.apk aligned.apk && apksigner sign --ks debug.keystore aligned.apk`
**失败分支**：装不上先 `apksigner verify -v` 看签名方案；有完整性校验时 hook `getPackageInfo`/`signatures` 或直接改 smali 里的比较分支。

## 常见变体与绕过

- **远程 content src 热更**：`config.xml` 把入口指到远端，本地只是壳；判据是断网启动后落到降级页，改回本地 `index.html` 即绕过。
- **Capacitor server.url 指向 dev server**：配置里写了开发机地址，真机直接白屏；判据是 `capacitor.config.json` 的 `server.url` 非空，改成空值或本地资源即可。
- **双 WebView / 原生 HTTP 插件**：请求走 `CapacitorHttp` 或 okhttp，不经过页面；判据是 DevTools Network 干净但业务有数据，改抓 native 层请求。
- **wasm 校验**：`assets/www` 里带 `*.wasm`，逻辑在 `WebAssembly.instantiate` 之后；判据是 JS 里只有胶水代码，需另开 wasm 反编译路线。
- **native 出密文、JS 解密**：比较在 JS、密钥在 native；判据是 `callbackFromNative`/`fromNative` 收到长 base64，断桥取明文最快。
- **控制流平坦化混淆**：`javascript-obfuscator` 的 switch 派发器；判据是函数体首行出现大 switch 加 state 变量，先跑去平坦化工具再读。
- **签名/哈希完整性校验**：启动时比对 `signatures` 或 assets 摘要；判据是重签后闪退且日志有校验异常，hook 返回原值或改分支。
- **反调试检测**：`debugger` 死循环、`setInterval` 检测时间差；判据是断点后卡死，改为静态 patch 或先禁用定时器再下断。

## 工具与脚本模板

- `apktool`：`d -f`/`b` 解与回编 APK，保留 `res/xml/config.xml` 与 `assets` 原始结构。
- `jadx`：反编译 `BridgeActivity`、插件类与 `MainActivity`，`--show-bad-code` 提高还原率。
- `unzip`/`7z`：先只列 `assets/` 与 `Payload/`，比全量反编译快得多。
- `frida`：hook 桥两端，Android 断 `MessageHandler.postMessage`，iOS 断 `CAPBridge` 消息回调。
- `objection`：`android hooking watch class_method` 快速看插件方法入参与返回值。
- `js-beautify`/`prettier`：压缩 JS 格式化，先恢复缩进再读控制流。
- `webcrack`：`javascript-obfuscator` 与 webpack 产物的批量还原，支持解包与去混淆。
- `apksigner`/`zipalign`：重签与对齐，顺序必须是先 align 后 sign。
- `codesign`/`ldid`：iOS 改包重签，模拟器场景可跳过。
- `adb logcat`：按 `chromium`、`Capacitor`、`CordovaWebView` 过滤 WebView 报错。
- DevTools 远程调试：inspect 页 attach WebView，直接下断点看 `Capacitor.Plugins` 与 `cordova.exec`。

```javascript
// hook 桥两端：Android Capacitor 与 Cordova 回包
Java.perform(function () {
  var MH = Java.use("com.getcapacitor.MessageHandler");
  MH.postMessage.overload("java.lang.String").implementation = function (m) {
    console.log("[->native] " + m); return this.postMessage(m);
  };
  var CB = Java.use("org.apache.cordova.CordovaBridge");
  CB.jsExec.implementation = function (s, a, id, args) {
    console.log("[cordova] " + s + "." + a + " args=" + args);
    return this.jsExec(s, a, id, args);
  };
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解包后 assets 为空或只有单个 blob | 资源加固把 web 目录加密 | frida dump 运行时 `AssetManager` 读取结果 |
| 改了 `index.html` 仍加载旧页面 | Capacitor 走 `server.url` 远端或 asset handler 缓存 | 清应用数据并检查 `capacitor.config.json` |
| `Capacitor.Plugins` 为 undefined | `native-bridge.js` 注入失败或页面 JS 先报错 | 看 logcat 注入日志，先修页面错误 |
| `cordova.exec` 无回调 | `deviceready` 未触发或 callbackId 被业务覆盖 | 断 `callbackFromNative` 确认是否回包 |
| 重签后安装失败 | 只签了 v1 或先 sign 后 align | 先 `zipalign -p 4` 再 `apksigner sign` |
| `file://` 页面请求远端失败 | 未开 universal access 或 origin 不符 | 改 WebSettings 或换 localhost 源加载 |

- 验证：`assets/www/cordova.js` 与 `cordova_plugins.js` 同时存在才判 Cordova，只有后者说明是残缺包。
- 验证：运行时打印 `location.origin` 与 `navigator.userAgent`，origin 必须与 `config.xml` 的 Scheme/Hostname 推导值一致。
- 验证：hook 后触发一次业务按钮，桥两端应各出现一对消息，缺一说明断点位置或注入时机不对。
- 验证：重签包 `adb install -r` 成功且 logcat 无 `SecurityException` 才算收尾完成。
- 验证：patch 前后对比校验函数的返回值与分支走向，避免只改 UI 文案造成"看起来通过"。

## 进阶方向

- Cordova 的 `<feature name>` 与 `cordova_plugins.js` 的 `metadata` 冲突时，运行时以哪一方为准，是否会静默降级。
- Capacitor `PluginCall` 的 `keepAlive` 语义与长任务回调，是否可用于绕过一次性校验。
- `WebViewAssetHandler` 的路径归一化实现，`../` 与编码变体在哪些版本可越出 `public/` 根目录。
- iOS `WKAppBoundDomains` 的判定时机与 `limitsNavigationsToAppBoundDomains` 的组合边界。
- 混淆器字符串数组轮转能否用符号执行或约束求解自动还原，成本与人工通读的拐点在哪。
- 无 sourcemap 的 wasm 校验函数，如何从 `WebAssembly.instantiate` 的 import/export 表反推算法。
- 完整性校验的常见落点（签名摘要、Play Integrity、App Attest）与各方案的绕过代价排序。
- 混合应用与纯 native 应用的攻击面差异：桥是否构成额外的类型混淆或注入面。

## 参考来源

- Apache Cordova 官方文档：Plugin Development Guide 与 config.xml 元素参考
- Capacitor 官方文档：Creating Plugins、Configuration、Web View 三章
- Android 开发者参考：WebSettings、WebView、JavascriptInterface 注解说明
- Apple 开发者文档：WKWebViewConfiguration、WKScriptMessageHandler、WKURLSchemeHandler
- OWASP Mobile Security Testing Guide：Android WebView 与 iOS WebView 测试项
- Frida 官方文档：JavaScript API、Java 与 Objective-C hook 接口
