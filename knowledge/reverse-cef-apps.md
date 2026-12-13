---
title: "CTF Reverse - CEF 应用：资源包、原生桥与 JS 校验还原"
categories: ["reverse"]
topics:
  - "CEF 的 .pak 资源包与 devtools_resources"
  - "CefSharp/CEF Python 的原生绑定"
  - "V8 上下文与 JS 侧校验逻辑"
  - "进程模型与调试端口"
signals:
  - "目录含 libcef.dll、chrome_elf.dll 或 cefclient 资源"
  - "存在 app.asar 之外的 resources/*.pak 与 locales/*.pak"
  - "启动参数含 --remote-debugging-port 或 --type="
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - CEF 应用：资源包、原生桥与 JS 校验还原

> **适用版本**：CEF 3.3440（Chromium 66）之后的分支、CefSharp 73 及以上、cefpython3 66.0/66.1、Electron 同源的 pak v5；具体字段以当前 `base/data_pack` 与 `tools/grit` 的实现为准。
> **最后更新**：2026-12-10
> **覆盖**：发行目录的文件分工、`.pak` 头部与资源表解析、CefSharp 与 cefpython3 的原生桥、bundle 与 sourcemap 还原、`--type=`/`--remote-debugging-port` 的调试面、改包重打包与哈希校验绕过。
> **参考**：Chromium 的 `base/data_pack` 源码与 `tools/grit` 打包工具文档、CEF 官方 wiki 的 General Usage 与 JavaScript Integration、CefSharp 的 JavascriptObjectRepository 与 BindObjectAsync 文档、cefpython3 的 API Reference、Chrome DevTools Protocol 的 Runtime 与 Debugger 域参考。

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

先判三件事：谁在渲染（`libcef`/`libcef.so`/`Chromium Embedded Framework.framework`）、页面 JS 从哪来（pak 内的 `file://` 资源、磁盘目录，还是远程 URL）、校验在哪一层（JS、.NET 托管代码、Python 回调，还是 C++ 扩展）。这三件事定完，工具链就定了：pak 解包 + 托管/Python 反编译 + CDP 注入，顺序别反过来。CEF 与 Electron 长得像但抓点不同——出现 `app.asar` 与 `node.exe` 就按 Electron 走，别在这里找 `libcef`。

**信号：目录里同时有 `resources.pak`、`icudtl.dat`、`snapshot_blob.bin`，并且 `resources.pak` 首字节是 `0x05`**
**判读**：看到这三件套说明是 CEF/Electron 系，下一步查 `libcef*` 的版本资源与 `locales/`，先确定是裸 CEF、CefSharp 还是 cefpython3 宿主。

**信号：只有 `cef.pak`、`cef_100_percent.pak`、`cef_extensions.pak` 而没有 `resources.pak`**
**判读**：看到旧命名说明构建在 CEF 75 之前，下一步按 8 字节头（无 encoding 字段）解析，不要把新布局硬套上去。

**信号：`index.html` 里出现 `CefSharp.BindObjectAsync` 或 `window.cefQuery`**
**判读**：看到桥名说明校验可能在宿主侧，下一步 `strings` 搜 `JavascriptObjectRepository`（.NET）或 grep 所有 `OnQuery` 定义（Python），确定反编译目标。

**信号：启动参数含 `--type=renderer` 且另一个进程带 `--remote-debugging-port=9222`**
**判读**：看到这组分叉说明多进程模型完整、调试面已开，下一步打 `/json/list` 拿 ws 地址，把断点下到对应 target 而不是 browser 进程。

**信号：`locales/*.pak` 只有 1 字节，或 `resources.pak` 里解不出任何 HTML**
**判读**：看到空包说明发行版裁过资源或业务代码走远程加载，下一步查 `--remote-debugging-port` 后的真实 URL，别在本地包里继续找。

**信号：改一个字节后程序启动即退出，改回去就正常**
**判读**：看到这种"脆弱"行为说明有完整性和哈希校验，下一步用 `Get-FileHash` 算原包摘要，回宿主二进制里搜这串常量。

```text
发行目录三件套：resources.pak(0x05) + icudtl.dat + snapshot_blob.bin
旧命名：cef.pak / cef_100_percent.pak / cef_200_percent.pak（CEF < 75）
旧代际：natives_blob.bin 与 snapshot_blob.bin 并存（Chromium < 66）
调试面：--remote-debugging-port=9222 -> /json/list -> ws -> CDP
桥指纹：CefSharp.BindObjectAsync / window.cefQuery / v8/ 扩展
```

## 核心知识点

### 1. 目录结构：pak、ICU 数据与 V8 快照的分工

一套 CEF 发行目录里和逆向相关的只有六类文件：`libcef.dll`/`libcef.so`/`Chromium Embedded Framework.framework`（引擎本体）、`resources.pak` 与 `chrome_100_percent.pak`/`chrome_200_percent.pak`（UI 与内置页面）、`locales/*.pak`（本地化串）、`icudtl.dat`（ICU 数据）、`snapshot_blob.bin`（V8 启动快照）、`v8_context_snapshot.bin`（Blink 上下文快照）。
`resources.pak` 是主包：应用自带的 `index.html`、`bundle.js`、图标、字符串都在里面，CEF 通过 `CefSettings.resources_dir` 与 `locales_dir` 定位；找不到时窗口能开但页面白屏，这是"引擎在、资源不在"的典型。
`chrome_100_percent.pak`/`chrome_200_percent.pak` 是 1x/2x 图集，通常不含业务代码；如果题目里它很大而主包很小，说明业务 JS 被塞进了图集包，按 pak 条目逐个看类型。
`locales/*.pak` 每语言一个，装 `IDS_*` 字符串，CEF 只加载 `--lang` 指定的几个；实测有些发行版把它们裁成 1 字节的空包，这不是损坏，跳过即可。
`icudtl.dat` 是 ICU 数据（十几 MB），负责 `Intl`、大小写与日期格式；缺失时不崩，而是 `Intl` 抛错、`toLocaleString` 退化，依赖格式化的校验会静默走错分支。
`snapshot_blob.bin` 是 V8 启动快照（builtins 加初始堆），头部带版本哈希与版本串；`natives_blob.bin` 是它的历史同伴，V8 6.6 之前 builtins 的 JS 源码单独放这里，之后被编译进二进制而消失。
判代际：两个 blob 并存是 Chromium 66 之前，只剩 `snapshot_blob.bin` 是 66 之后；`snapshot_blob.bin` 与 `libcef` 必须同源构建，跨版本替换会因版本哈希不匹配直接崩。
打包命名也随版本变：CEF 75 之前是 `cef.pak`/`cef_100_percent.pak`/`cef_200_percent.pak`/`cef_extensions.pak`，之后统一成 `resources.pak` 加 `chrome_*_percent.pak`；按文件名判断版本区间比读 DLL 版本资源快。
`devtools_resources.pak` 独立存在时（CEF 的 `Resources/` 目录）才有完整 DevTools 前端；Electron 把前端塞进 `resources.pak`，根目录看不到这个文件并不等于 devtools 不可用。
Windows 侧 `chrome_elf.dll` 是 Chromium 的早期加载框架桩，CEF 分支不一定带；见到它说明发行版启用了原生沙箱路径，`--no-sandbox` 才有意义。
`swiftshader/`、`libEGL.dll`、`libGLESv2.dll`、`vk_swiftshader.dll` 是软件渲染后端，无 GPU 的机器靠它出画面；删掉只黑屏，不影响 JS 逻辑与校验。
宿主程序决定业务逻辑在哪一层：`cefclient.exe` 是 C++ demo，`CefSharp` 的 `.exe` 配 `CefSharp.Core.dll` 是 .NET 侧，`cefpython3` 的 `main.py` 与包目录是 Python 侧。
打包形态不固定：CEF 发行版把 `resources.pak` 平铺在 exe 旁，CefSharp 可以用 `CefSettings.ResourcesDirPath` 指到任意子目录，题目也常把包改名成 `data.bin`；按文件内容特征搜，别按路径猜。
`Resources/` 与 `locales/` 的位置由宿主代码写死：`CefSettings` 的 `resources_dir_path`/`locales_dir_path` 为空时按 exe 同级找，题目常把它们塞进子目录，先看启动代码再做 `find`。
macOS 上引擎在 `Chromium Embedded Framework.framework` 内部，pak 在其 `Resources/` 下，`Info.plist` 的 `CFBundleVersion` 能直接读出 Chromium 内核版本。
`icudtl.dat` 头 4 字节是 `CmnD` 魔数，紧跟 ICU 的版权声明；它和 `snapshot_blob.bin` 里的 V8 版本串一起，可在没有 DLL 版本资源时确认内核代际。
同一目录出现多套 `resources.pak`（如 `resources/` 与 `Resources/` 各一份）时，以配置或命令行实际指向的那份为准，改错副本等于白改。
`cef.pak` 与 `resources.pak` 并存说明是混合打包，两份都要解：老包里是 `IDS_` 文案与图标，新包里才是页面。
`chrome_200_percent.pak` 存在只说明启用了 HiDPI 图集，只解 100% 包会缺图标但不会缺 JS，定位业务代码时可以先跳过它。

### 2. pak 解析：头部、资源表与 id 语义

`.pak` 是 Chromium 的 DataPack：一个扁平头，一张按资源 id 升序排列的偏移表，然后是连续的资源数据；没有压缩层、没有文件名，只有数字 id。
实测一个 Chromium 130 时代的 `resources.pak`，前 12 字节是 `05 00 00 00 | 01 00 00 00 | 59 0c ...`：`uint32 version = 5`、`uint32 encoding = 1`（文本资源按 UTF-8 存，0 表示二进制）、`uint16 resource_count`（该包是 3161）。
表从偏移 12 开始，每项 6 字节：`uint16 id` 加 `uint32 offset`（从文件头算起的绝对数据偏移），id 严格递增、offset 单调不减；同一 offset 出现两次是长度 0 的资源，不是解析错。
最稳的判据是自洽：表尾 `12 + 6 * count` 必须小于或等于表里最小的 offset；把 count 当 `uint32` 读会得到一亿多的数，表尾立刻越界，这是最常见的解析事故。
`version 4` 的老包没有 encoding 字段，头部 8 字节、表从 8 开始；首字节见到 `0x04` 就按老布局读，不要写死 12 字节头。
工程上直接用 Grit 的 `pak_util.py`：`extract` 按 id 把资源落成文件，`create` 按 `--resource-id` 重新打包；Grit 的 `.grit` 文件是资源清单，`<include name="IDR_..." file="..." type="BINDATA"/>` 这一层决定 id 是 100 起的连续整数还是 `IDS_` 字符串表。
字符串资源在老包里的编码与文本段不同：`cef.pak` 时代的文案多为 UTF-16LE，直接 `strings` 看不见，要 `-el` 或按宽字符解码。
解出的资源没有扩展名，按魔数分类：`<!DOCTYPE`/`<html` 是页面，`function`/`var`/`(()=>` 是 JS，`\x1f\x8b` 是 gzip，Brotli 段则以长度前缀开头，需要按 encoding 字段判断。

```text
offset  0        4        8        10       12
        [ver u32][enc u32][cnt u16][rsv u16][table ...][data ...]
ver   = 5                      enc = 0(BINARY) / 1(UTF8) / 新版本另有 Brotli
table = cnt 项，每项 6 字节：uint16 id + uint32 offset（绝对偏移）
自检  = 12 + 6 * cnt <= min(offset)，且 id 严格递增
```

改包的下限要求：新增资源要同时改 count、重排表、把后续偏移整体平移；只改内容不改表，页面会读到半截数据并白屏。
解析脚本的输出要保留完整映射 `id -> (offset, size)`，size 用后一项 offset 减前一项，最后一项用文件长度减它，否则最后一条资源永远切不出来。
id 不是数组下标：`count` 为 3161 的包里 id 可以从 102 跳到 14502，中间空号是上游没编进去的资源，别用 `id - 100` 当索引。
打包器不对 offset 做对齐：实测相邻条目偏移 83390、83402、83417，差值是 12 与 15，按 4 字节对齐切数据会多切或少切。

### 3. 原生桥：CefSharp 与 cefpython3

CEF 的页面默认没有任何原生能力，`require`、`fs`、`process` 都不存在；业务要与宿主通信，只能走三条桥：`CefV8Handler` 注册的扩展函数、`CefMessageRouter` 的 `cefQuery`、宿主语言绑定层再包一层的对象绑定。
CefSharp 的现代写法是 `browser.JavascriptObjectRepository.Register("bound", obj, isAsync: true)`，页面侧 `await CefSharp.BindObjectAsync("bound")` 之后 `bound.method(...)` 才可见；`BindObjectAsync` 返回 Promise，绑定发生在导航完成之后。
老 API `RegisterJsObject` 是同步绑定，CefSharp 63 之后标记过时、73 之后基本见不到；在 JS 里看到 `RegisterJsObject` 直接把版本钉在 73 之前，反编译目标就是老版 `CefSharp.Core.dll`。
`JavascriptObjectRepository` 还有 `ResolveObject` 事件与 `RegisterAsync`：前者按名字动态造对象（对象不是注册死的，断点要下在事件回调里），后者把绑定推迟到渲染进程就绪。
CefSharp 注入的 binder 脚本把 .NET 方法变成返回 Promise 的代理，属性走 `Object.defineProperty` 的存取器；方法抛异常不炸页面，而是 Promise reject，`catch` 里能拿到 .NET 的异常消息，这是最好的探针。
CefSharp 的 `CefSharpSettings` 有与绑定相关的兼容开关（如 `LegacyJavascriptBindingEnabled`），它决定走新绑定还是老路径；反编译前先核对 `CefSharp.Core.dll` 版本与配置。
`CefSharp.PostMessage` 是另一条反向通道：页面 `CefSharp.PostMessage(obj)`，宿主 `JavascriptMessageReceived` 事件里 `e.Message` 就是那个对象，比对象绑定更容易被 hook。
CEF 原生层的消息路由是 `CefMessageRouterBrowserSide`：页面调 `window.cefQuery({request, onSuccess, onFailure, persistent})`，宿主实现 `OnQuery(request_id, request, persistent, callback)`，回 `callback.Success(response)` 或 `callback.Failure(code, msg)`。
`persistent: true` 的 query 不自动释放，要 `cefQueryCancel` 收尾；用 persistent query 做长连接的题目，`onSuccess` 会被反复调用，hook 点应放在 `OnQuery` 而不是 `onSuccess`。
cefpython3 是 CEF 的 Python 绑定：入口是 `cefpython3.Initialize(...)` 加 `cefpython3.CreateBrowserSync(...)`，Python 跑在 browser 进程，渲染仍是 `libcef` 的子进程。
cefpython3 的业务代码有两种形态：源码 `main.py` 直接读；PyInstaller 单文件则靠 `cefpython3.subprocess` 重新拉起自己，`sys.path` 指向 `_MEIxxxx` 临时解包目录，要先用 `pyinstxtractor` 拆包再反编译 pyc。
回调名是 Python 侧名字，宿主脚本常写成 `def OnQuery(self, browser, request_id, ...)`；找校验逻辑时先 grep 所有 `OnQuery`/`OnLoadEnd`/`OnConsoleMessage` 定义，再看哪个函数里出现 base64 或异或。
`sys.path` 陷阱：打包后 `cefpython3` 包与 `libcef.so`/`libcef.dll` 同在 `_MEI` 目录，`ctypes.CDLL` 按 `sys.path` 找库，把目录拷走再跑会 import 失败——不是程序坏了，是路径丢了。
C++ 宿主走的是 `CefRegisterExtension("v8/xxx", js_code, handler)`：扩展脚本在每次新文档时注入，`handler->Execute(name, args)` 收到调用；这类 JS 不在 pak 里，只在 `libcef` 的字符串常量里，`strings` 搜扩展名是最快入口。
绑定失败最常见的原因是 `isAsync` 没开或绑定发生在导航之前：页面侧 `BindObjectAsync` 会 reject 并带上对象名，这条消息在控制台日志里能直接读到。
C++ 侧 `CefV8Handler::Execute` 的返回值决定 JS 看到什么，`return true` 表示已处理；在它上面断能同时看到函数名、参数与返回。
`OnQuery` 在 CEF 的 UI 线程回调，宿主常把耗时逻辑丢进 `threading.Thread`；断点要下在业务线程，否则只看到分发那一层。
三条桥的定位顺序：先 `strings` 搜 `BindObjectAsync`/`cefQuery`/`v8/` 判断用哪条，再看宿主语言决定反编译工具，最后才追业务分支；顺序反了会在原生层白耗预算。
如果 JS 里既没有 `BindObjectAsync` 也没有 `cefQuery`，校验大概率纯前端：这时任务是还原算法而不是逆桥，别在原生层继续挖。

### 4. JS 层：bundle、sourcemap 与动态校验

CEF 页面通常由 `index.html` 加一到多个 `bundle.js` 组成，产物来自 webpack/Vite（老项目还有 gulp）；保留的 `__webpack_require__`、模块 id 映射与 `webpackChunk*` 数组就是模块边界。
webpack 的 runtime 段负责模块注册与懒加载：`__webpack_require__.e` 按 chunk id 拉 `<script>`，路径由 `publicPath` 决定；校验逻辑常被拆进懒加载 chunk，只在特定交互后才取，静态读主包必然漏。
sourcemap 是最大的礼包：`bundle.js` 末尾有 `//# sourceMappingURL=` 注释，构建时 `devtool` 若为 `source-map`/`inline-source-map`，`.map` 的 `sourcesContent` 直接给出 TypeScript/Vue 源码。
在 pak 里找 `.map` 时注意：解出的文件没有名字，搜 `{"version":3,"sources"` 或 `"mappings":` 就能定位，有 `sourcesContent` 就不必再逆混淆。
没有 sourcemap 时按特征还原：`_0x[0-9a-f]{4,}` 是 javascript-obfuscator 的字符串数组，`while (!![])` 是控制流平坦化，`Split`/`Rotate` 是 RC4，`.slice(0, 16)` 后接 `decrypt` 基本是 AES-CBC。
V8 快照与页面 JS 是两码事：`snapshot_blob.bin` 里只有 V8 内置对象与初始化脚本，应用的 `bundle.js` 永远在 pak 或磁盘上，改快照里的 builtins 影响不了业务校验。
`v8_context_snapshot.bin` 是 Blink 的上下文快照（`window` 初始属性与内建 DOM 包装），Electron 有、部分 CEF 发行版没有；它必须与 `libcef` 同源，混用直接崩。
动态校验有三种典型：`eval(atob(...))`（外层是 base64 源码）、`new Function("return " + s)()`（参数化小表达式）、`setTimeout("code", 0)`（字符串当代码）；三种都得先把字符串解出来再读，在 AST 里找逻辑是徒劳。
反调试：`debugger` 循环、`Function.prototype.toString` 自校验、覆盖 `console.log`、用 `performance.now` 测单步耗时；CEF 里还常见把 `cefQuery` 的失败回调当成"检测到调试"。
`eval` 的参数在 V8 里是普通字符串，CDP 的 `Debugger.setBreakpointByUrl` 断不到它；要断就断 `eval` 本身，或在 `Page.addScriptToEvaluateOnNewDocument` 里把 `eval`/`Function` 包一层打印参数。
WASM 校验：`bundle.js` 里 `WebAssembly.instantiate` 的 base64 参数解出来以 `\0asm` 开头，用 `wasm2wat` 转 WAT 再读；CEF 的 V8 完整支持 wasm，别指望它跑不起来。
打包器指纹：webpack 4 是 `__webpack_require__.p`，webpack 5 是 `__webpack_require__.u`/`__webpack_require__.miniCssF`，Vite 是 `__vite__mapDeps`；指纹决定 chunk 命名规则，也就决定去哪找懒加载的校验块。
`mode: 'production'` 的 webpack 把 `process.env.NODE_ENV` 内联成字符串常量，用这个常量确认是不是生产包；生产包里 `assert` 与调试输出大多已被剥掉。
框架指纹：Vue 生产构建保留 `__VUE_DEVTOOLS_GLOBAL_HOOK__` 检测，React 生产构建保留 `react-dom.production.min.js` 的 `__SECRET_INTERNALS`；指纹能反推框架与版本，进而找回对应 sourcemap。
`index.html` 只有一行超长内联脚本时，先按 `</script>` 切开，再看 `document.write`/`innerHTML` 是否在运行时拼出第二段代码。
字符串数组型混淆在入口先跑解码器：形如 `function(_0x...)` 且带一个大整数数组的就是它，把解码器单独跑一遍即可还原全部字符串。
CEF 的 `file://` 页面受同源策略约束，`fetch` 本地文件会失败；校验若在读本地数据却执行成功，说明走的是原生桥而非 `fetch`，这本身就是判断校验层的线索。
sourcemap 指向的原始文件可能是 TypeScript 或单文件组件，`sourcesContent` 里就是最终答案；先确认 `mappings` 非空，再决定要不要手工解 VLQ。
读 JS 的顺序：先用字符串常量（错误提示、正则、`flag{` 前缀）反查引用点，再看调用链入口（事件绑定、`DOMContentLoaded`），最后才回头看混淆层；反过来读会被字符串数组淹没。

### 5. 进程模型与调试端口

Chromium 的多进程模型在 CEF 里原样保留：一个 browser 进程（宿主 exe）加若干子进程，靠 `--type=` 区分，`--type=renderer` 跑页面 JS，`--type=gpu-process` 跑合成，`--type=utility` 跑网络与音频服务，Linux 上还有 `--type=zygote`。
判据是命令行：`Get-CimInstance Win32_Process` 或 `/proc/<pid>/cmdline` 里带 `--type=renderer` 的那条才是 JS 所在，直接 attach browser 进程只能看到 C++ 栈。
renderer 的 `--renderer-client-id` 与 browser 侧 `CefBrowserHost` 一一对应，多标签时靠它选进程；`--enable-logging --v=1` 会把每个子进程的启动参数写进日志。
`--single-process` 把 renderer 并进 browser：调试最省事（一个进程、一套断点），但 Chromium 明说不稳定；题目带这个参数通常是作者放水。
`--no-sandbox` 关渲染器沙箱、`--disable-gpu` 关合成，这两个在赛题里出现频率极高；关沙箱后 renderer 能读任意路径，`file://` 之外也放行。
`--remote-debugging-port=9222` 打开 DevTools 的 HTTP 端点：`/json/version` 给 `Browser` 与 `webSocketDebuggerUrl`，`/json/list` 列出每个 target 的 `id`/`url`/`webSocketDebuggerUrl`，拿到 ws 地址就能发 CDP。
CDP 的最小闭环：`Runtime.enable`，然后 `Runtime.evaluate({expression, returnByValue: true, awaitPromise: true})`；结果在 `result.result.value`，异常在 `exceptionDetails`，两边都要判。
`--remote-debugging-pipe` 走 fd 3/4 的管道而不是端口，端口扫描扫不到；只开了 pipe 的题目要么改启动参数，要么 hook `libcef` 里 `DevToolsHttpHandler` 的初始化点。
`--inspect` 是 Node/V8 inspector 的参数，CEF 不认；在 CEF 目录里看到它说明混进了 Node（Electron 的 nodeIntegration 或独立 node 进程），两套调试器不要混用。
`--js-flags="--allow-natives-syntax"` 让页面能写 `%DebugPrint(obj)`、`%GetOptimizationStatus(f)`，这是不挂调试器就读 V8 内部结构的唯一轻量办法。
反调试的另一面：题目会 patch 掉端口处理，或启动后主动关监听；判据是 `/json/version` 连不上但命令行确实带了这个参数，此时查 `libcef` 里 `DevToolsHttpHandler` 的字符串与调用点。
端口有 host 限制：默认只监听 `127.0.0.1`，容器里要 `--remote-debugging-address=0.0.0.0` 才能从宿主连，先看 `netstat` 再看参数。
renderer 崩溃时 browser 会打印退出码与 crashpad 路径，`chrome_debug.log` 或 `--enable-logging=stderr` 的输出里有 JS 异常与 OOM，比盲猜快。
`--disable-features=` 能关掉特定 Blink 特性，遇到"该有的 API 却没有"先看这里，校验常靠降级分支绕开某个 API。
renderer 的 PID 会随跨站导航变化，attach 到旧 PID 再刷新就断不到；用 `--renderer-client-id` 或 CDP target 定位，别用 PID。
CEF 里 `chrome://` 内部页大多不可用，`devtools://` 前端可用；DevTools 空白通常是缺 `devtools_resources` 或 pak 被裁，不是端口问题。
`--user-data-dir` 决定 profile 目录，`Local Storage` 与缓存常被校验当作持久状态；换目录等于清空状态，复现时别随手改。
`Page.navigate` 与真实导航同路径，回放比手点可控；但 `Page.reload` 会重跑 `addScriptToEvaluateOnNewDocument`，hook 重复注入要加幂等标记。
多 target 场景：`Target.getTargets` 能列出 iframe 与 worker，worker 的校验在独立上下文，`Runtime.evaluate` 必须带 `contextId`，否则默认上下文里看不到。

### 6. 收尾：CDP 读内存、hook 桥、重打包过校验

收尾阶段的目标不是"读懂算法"而是"拿到判定结果"，三条路按成本排序：CDP 直接读变量、hook 桥的入参出参、改包让校验短路。
`Runtime.evaluate` 只能读全局；闭包里的变量要 `Debugger.enable` 加 `Debugger.setBreakpointByUrl`（按脚本 URL 与行号）或 `Debugger.pause`，命中后 `Debugger.evaluateOnCallFrame({callFrameId, expression})` 在同一作用域求值。
断点行号来自 `Debugger.scriptParsed` 的 `scriptId`，配合 `Debugger.getScriptSource` 拿源码；经 sourcemap 映射过的行号要按 `sourceMapURL` 换算，否则断点永不命中。
hook `CefSharp.PostMessage`：在 `Page.addScriptToEvaluateOnNewDocument` 里先存原函数再转发，页面每次调用都会同时进你的日志与宿主。
hook `cefQuery` 同理：包装 `window.cefQuery` 打印 `request`，并在 `onSuccess` 外包一层打印 `response`，宿主返回的明文答案经常就在这里。
对象绑定的方法可以直接当 oracle：`await CefSharp.BindObjectAsync('bound')` 之后在 `Runtime.evaluate` 里反复调 `bound.check(...)`，逐字节二分。
改 pak 后重打包的硬约束：表按 id 升序、offset 单调不减、`12 + 6 * count` 不越过最小 offset；`pak_util.py create` 会替你维护这些不变量。
资源长度变化会让后面所有 offset 平移，手工在 hex 里插字节极易错位；先全量解析成 `(id, bytes)` 再重写，比就地改安全一个量级。
哈希校验有两层：原生层（宿主启动时算 `resources.pak` 的 SHA-256 与内置常量比）与 JS 层（`crypto.subtle.digest` 算某个资源再比对）；前者要 patch 比较分支，后者改 JS 常量即可。
patch 原生比较的定位法：`Get-FileHash` 算出原包摘要，在 `libcef`/宿主 exe 里分别按十六进制字节串和十六进制文本搜这串值，命中处就是常量；把比较改成恒等跳转，或把常量换成新摘要。
如果校验是 `HMAC(key, resource)` 且 key 在原生层，改包必失败；这时改 pak 里的 JS 校验函数反而更省，别假设"重打包后就自洽"。
`CefMessageRouter` 的 request 里常带签名，改包后签名过期同样会被拒；判据是返回值里出现与哈希无关的错误码，回头查 `OnQuery` 的校验顺序。
最后一步永远是回放：干净环境启动改过的包，用 `--remote-debugging-port` 抓 `Runtime.evaluate` 的返回值，与第一步记录的原始行为逐项对齐。
`awaitPromise` 对 `BindObjectAsync` 这类返回 Promise 的桥是必需的，不开只能拿到一个空对象。
取闭包变量还有捷径：`Debugger.setBreakpointOnFunctionCall` 挂在目标函数上，命中后在调用帧里读参数与局部变量，不用猜行号。
改 JS 有两种落地：改 pak 内资源（要重打包）或运行时 `Runtime.evaluate` 覆盖函数（不落盘，只对当前会话有效）；先用后者验证思路，再决定动不动包。
验证结果要用干净进程：同一进程里上一次注入的 hook 还在，很容易把"已经改过"当成"原始行为"。
留证据：原始与改后 pak 的 SHA-256、patch 的偏移与原始字节、CDP 命令与返回都写进报告，缺一项复现时就得重来。

## 攻击链与解题流程

### Step 1：定家族与版本

**目的**：把裸 CEF、CefSharp、cefpython3、Electron 四选一钉死，避免后面拿错工具链。
**命令**：`Get-ChildItem -Recurse -Include *.pak,*.dat,*.bin | Select Name,Length`；`(Get-Item .\libcef.dll).VersionInfo.ProductVersion`；Linux 侧 `strings -a libcef.so | grep -m3 -E "^CEF [0-9]"`。
**失败分支**：目录里没有 `libcef*` 却出现 `app.asar` 或 `node.exe`，说明是 Electron，转回 Electron 的抓点；连 `*.pak` 都没有则可能是"CEF 内核 + 远程页面"，直接跳到 Step 3 抓真实 URL。

### Step 2：解 pak 并建立 id 映射

**目的**：把页面、JS、字符串从二进制包还原成文件，拿到 `id -> 内容` 的基线供后续 patch。
**命令**：`python pak_util.py extract resources.pak out\`；自写解析时先打印 `count` 与 `12 + 6 * count`，再逐条切 `(id, offset)` 并按 next offset 求长度。
**失败分支**：条目数与 count 对不上或内容全是乱码，先查 count 是否被当 `uint32` 读；仍乱码说明 encoding 非 0/1，按 Brotli/gzip 解一层再切。

### Step 3：找校验入口

**目的**：定位"输入到判定"的那条链，明确校验发生在 JS、托管代码、Python 回调还是原生扩展。
**命令**：`grep -ria -E "flag|check|verify|atob|wasm" out\`；.NET 侧用 ILSpy 打开 `CefSharp.Core.dll` 搜 `Register|BindObject`；Python 侧 `grep -rn "OnQuery\|BindObject" .`。
**失败分支**：全无命中说明校验在懒加载 chunk 或远程页面；改用 CDP 的 `Debugger.setBreakpointByUrl` 按 `index.html` 挂断点，同时 `Network.enable` 抓真实请求。

### Step 4：挂调试面并注入 hook

**目的**：让运行时把中间值交出来，而不是靠静态推断猜算法。
**命令**：给启动参数加 `--remote-debugging-port=9222`，`curl 127.0.0.1:9222/json/list` 取 ws；发 `Page.addScriptToEvaluateOnNewDocument` 注入 hook，再 `Runtime.evaluate` 读全局。
**失败分支**：端口连不上而命令行有该参数，说明被 patch 或只开了 pipe；改试 `--remote-debugging-pipe`，或加 `--single-process --no-sandbox` 后用调试器直接 attach browser 进程。

### Step 5：改包重打包并过校验

**目的**：让短路后的页面通过完整性校验，同时保持包结构自洽可加载。
**命令**：`python pak_util.py create --resource-id 12345 --output resources.pak ...`；改完 `Get-FileHash` 对比原包，再按 Step 4 的流程回放。
**失败分支**：启动白屏说明表坏了（count/offset/升序三选一）；启动正常但校验仍失败，说明有哈希或 HMAC 校验，回到 Step 4 在比较点下断，patch 分支或换 key。

## 常见变体与绕过

- **CefSharp 把校验写在托管 DLL 里**：页面只把输入丢给 `bound.check()`，算法在 C# 中 → 判据是 `bundle.js` 里出现 `BindObjectAsync` 而 JS 里只有几行转发。
- **cefpython3 打成 PyInstaller 单文件**：`OnQuery` 实现在 `_MEIxxxx\main.pyc` 里 → 判据是进程树里出现第二次"自己拉起自己"的启动与 `_MEI` 临时目录。
- **业务页面远程加载**：`LoadUrl` 指向内网或远程 `index.html`，本地 pak 只有壳 → 判据是 `/json/list` 里的 url 不是 `file://`。
- **V8 扩展注入**：`CefRegisterExtension` 把校验函数塞进每个新文档 → 判据是 `index.html` 调用了 pak 里搜不到定义的函数名。
- **WASM 校验**：核心算法编译成 `.wasm` 再 base64 内联 → 判据是字符串里出现 `\0asm` 魔数或 `WebAssembly.instantiate`。
- **自校验 pak 摘要**：启动时算 `resources.pak` 的摘要与内置常量比 → 判据是改一个字节就启动失败、改回去就恢复正常。
- **单进程加关沙箱的送分配置**：`--single-process --no-sandbox` 明摆着让人调 → 判据是命令行同时出现这两个参数，直接 attach 即可。
- **DevTools 被禁用**：端口参数被吞或监听后立刻关闭 → 判据是 `/json/version` 超时且 `netstat` 看不到监听。

## 工具与脚本模板

- **包与运行时**
    - `pak_util.py`（Grit 自带）：`extract` 按 id 落盘、`create --resource-id` 重打包，维护 count 与 offset 表，改资源必用。
    - `xxd`（Linux）或 `Format-Hex`（Windows）：只看首 16 字节判 v4/v5 与 encoding，配合 `12 + 6 * count` 做自洽校验。
    - `strings -el`：老 `cef.pak` 的 UTF-16LE 文案要用它才捞得到，配 `-a` 扫全文件、`-n 6` 压噪声。
    - `brotli`：解 encoding 非 UTF8 的资源段，`-d -o` 指定输出，先看魔数确认是不是压缩段。
    - `websocat` 或 `curl`：手打 CDP 的 HTTP 端点与 ws 通道，`/json/list` 起步，不依赖任何框架。
    - `chrome-remote-interface` 或 `pychrome`：脚本化 CDP，批量 `evaluate` 做 oracle 二分最省事。
- **反编译与注入**
    - `ILSpy` 或 `dnSpy`：CefSharp 的托管侧反编译与就地改 IL，`JavascriptObjectRepository` 的注册点一眼可见。
    - `pyinstxtractor` 加 `uncompyle6`：拆 cefpython3 的单文件包并反编译 pyc，`_MEI` 目录里的 `main.pyc` 是入口。
    - `Frida`：hook CEF 原生层的 `CefV8Handler::Execute` 与 `DevToolsHttpHandler`，JS 侧改不动时用它。
    - `wasm2wat`（wabt）：内联 wasm 转 WAT 读算法，配合 `instantiate` 的入参定位校验入口。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解出的条目数远大于 count 且内容乱码 | 把 `count` 当 `uint32` 读，表尾越界 | 按 `uint16` 读，用 `12 + 6 * count` 与最小 offset 互验 |
| 改完资源启动白屏 | 只改数据没重排 count 与 offset | 用打包器全量重写，或脚本重算整表后再落盘 |
| 带 `--remote-debugging-port` 但 `/json/list` 连不上 | 参数被 patch 或监听后立刻关闭 | 改试 `--remote-debugging-pipe`，或 attach 后断 `DevToolsHttpHandler` |
| `Runtime.evaluate` 取不到闭包里的值 | 默认只在全局上下文求值 | `Debugger.pause` 命中后改用 `evaluateOnCallFrame` |
| 替换 `snapshot_blob.bin` 后启动即崩 | V8 版本哈希与 `libcef` 不匹配 | 只用原发行版同版本 blob，不要跨构建替换 |
| 重打包后校验仍然失败 | 原生层对整包做 hash 或 HMAC | 搜摘要常量 patch 比较分支，或改 pak 内的 JS 校验 |

- 验证：解包后同时满足 `条目数 == count` 与 `12 + 6 * count <= min(offset)`，两条都成立才算读对了头。
- 验证：把解出的 `index.html` 用浏览器直接打开，控制台无 `Uncaught` 才说明依赖齐（缺 chunk 会立刻报错）。
- 验证：`Runtime.evaluate` 的返回值与静态读到的常量一致，证明挂的是同一个 target 而不是同名的另一个页面。
- 验证：改包前后的 `Get-FileHash`、patch 偏移与 CDP 返回逐项留档，回放时能逐条比对，只改不验等于没做。
- 验证：`/json/list` 的 `webSocketDebuggerUrl` 端口与 `netstat` 的监听端口一致，排除连到残留进程。

## 进阶方向

- 逆 CefSharp 注入的 binder 脚本：看 `JavascriptObjectRepository` 怎样把 .NET 方法映射成 Promise，以及 reject 里异常结构如何暴露内部类型名。
- 读 `snapshot_blob.bin` 与 `v8_context_snapshot.bin` 的分工：前者是 V8 builtins，后者是 Blink 上下文，弄清为何混用必崩。
- 解 Brotli 资源段：Chromium 在 `DataPack` 内部解压，外部工具要自己拼长度前缀，这是最容易漏的一层。
- 追 `CefMessageRouter` 的 `query_id` 生命周期：persistent query 在导航后是否残留、能否被别的 target 复用。
- 看 Chromium 的 Mojo IPC 与 `--type=utility` 服务：把校验放进 utility 进程的题目，断点位置与 renderer 完全不同。
- 用 `--js-flags` 的 V8 内部探针（`%DebugPrint`、`%GetOptimizationStatus`）在无调试器时读对象布局与优化状态。
- 走一遍 `DevToolsHttpHandler` 的初始化与关闭路径：理解"看起来开了端口其实没开"的题目是怎样做出来的。
- 用 `Debugger.setBreakpointOnFunctionCall` 替代行号断点，解决 sourcemap 与运行时代码不一致导致的断点漂移。

## 参考来源

- Chromium 的 `base/data_pack` 源码与 `tools/grit` 打包工具文档：pak 头、表项与 encoding 字段的第一手定义。
- CEF 官方 wiki 的 General Usage 与 JavaScript Integration 章节：`CefV8Handler`、`CefRegisterExtension`、`CefMessageRouter` 的用法与线程约束。
- CefSharp 官方文档的 JavascriptObjectRepository 与 BindObjectAsync 章节：对象绑定、异步注册与 PostMessage 的语义。
- cefpython3 的 API Reference 与示例：`Initialize`、`CreateBrowserSync`、`OnQuery` 与 `cefpython3.subprocess` 的打包行为。
- Chrome DevTools Protocol 的 Runtime 与 Debugger 域参考：`evaluate`、`setBreakpointByUrl`、`evaluateOnCallFrame` 的确切参数与返回结构。
- V8 的 startup snapshot 设计与 `mksnapshot` 文档：`snapshot_blob.bin` 的版本哈希从哪来、为何不能跨构建替换。
