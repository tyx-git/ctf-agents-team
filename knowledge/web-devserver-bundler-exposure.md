---
title: "CTF Web - 开发服务器与打包器暴露：HMR、sourcemap 与路径穿越"
categories: ["web"]
topics:
  - "webpack-dev-server / Vite / Next dev 的对外暴露特征"
  - "HMR 通道、__webpack_hmr 与 /ws 的任意文件读取"
  - "sourcemap 泄漏源码与 webpack 运行时容器"
  - "路径穿越、静态目录与 historyApiFallback 的绕过"
signals:
  - "响应里有 webpack-dev-server 的 /sockjs-node 或 Vite 的 @vite/client，端口常见 3000/5173/8080"
  - "页面 head 里出现 <script type=\"module\" src=\"/@vite/client\">，或 bundle 末尾带 //# sourceMappingURL=main.js.map"
  - "访问 /bundle.js.map 返回的 JSON 里有 sources 与 sourcesContent、且 version 为 3"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 开发服务器与打包器暴露：HMR、sourcemap 与路径穿越

> **适用版本**：webpack-dev-server 3.11–4.x、webpack-dev-middleware 5.x、Vite 2.9–5.x、Next.js 11–14、react-scripts 4–5、Rollup 2–4
> **最后更新**：2026-12-10
> **覆盖**：dev server 指纹、HMR 与 SockJS 握手、`/@fs/` 与 `/__open-in-editor` 任意文件读取、sourcemap 源码还原、webpack 运行时与模块联邦、historyApiFallback 与 Host 头校验
> **参考**：Source Map Revision 3 提案、webpack-dev-server 官方文档、Vite 官方文档、WebSocket 协议 RFC 6455、Next.js 官方文档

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

先给判读句：

- 目录里出现 `bundle.js`、`main.js`、`index.html` 同一时间戳，且 `/static/js/` 下没有内容哈希，基本是 dev 模式产物。
- 任意不存在的路径都返回 200 且是同一份 HTML，说明 `historyApiFallback` 打开，路由被前端接管。
- 响应头同时有 `Cache-Control: no-cache`、`X-Powered-By: Express`、无 `Content-Encoding`，指向 webpack-dev-middleware 在内存里现编现发。
- CSS 不出现在独立文件而是由 JS 内联注入（`style-loader` 行为），说明没走生产压缩链路。

逐条信号判读：

- 看到 `/sockjs-node/info` 返回 `{"websocket":true,"cookie_needed":false,"origins":["*:*"]}`，说明 webpack-dev-server 4 及更早的默认 HMR 客户端在跑，下一步取 `/webpack-dev-server` 与根 bundle 的 map。
- 看到 `<script type="module" src="/@vite/client">`，说明是 Vite dev，下一步直接试 `/@fs/`、`/@vite/env` 与 `/__open-in-editor?file=`。
- 看到 `__NEXT_DATA__` 与 `/_next/webpack-hmr`，说明 Next dev，下一步看错误浮层回显与 `/_next/static/` 下的 map。
- 看到 bundle 末尾 `//# sourceMappingURL=main.js.map`，说明 map 未剥除，下一步连 `.map` 并检查 `sourcesContent` 是否为空。
- 看到 WebSocket 握手 101 后立刻断开，说明反代没透传 `Upgrade`，下一步改 `Host`、带 `Sec-WebSocket-Version: 13` 重试。

## 核心知识点

### 1. 指纹：三个家族、六个端点

- `webpack-dev-server` 三处可打：`/sockjs-node/info` 返回 JSON 能力描述（`websocket`、`cookie_needed`、`origins`），`/sockjs-node/iframe.html` 返回 SockJS 外壳，`/webpack-dev-server` 返回注入的客户端脚本。
- 2.x/3.x 几乎总带 `X-Powered-By: Express`，且产物在内存里，所以响应无 `Content-Length`、多为 `Transfer-Encoding: chunked`。
- 4.x 默认把 SockJS 换成原生 WebSocket，端点是 `/ws`，握手不带 `Sec-WebSocket-Protocol`，可直接用 `websocat` 打通验证。
- Vite 的进入点是 HTML 里的 `<script type="module" src="/@vite/client">`；`/@vite/env`、`/@react-refresh`、`/@vite/ping` 这些虚拟模块可单独请求验证。
- Vite 对未命中的路径常返回含 `@vite/client` 字样的纯文本提示，这个回显本身就是指纹。
- Next dev 看三样：HTML 里的 `__NEXT_DATA__`（`{"props":…,"page":"/…"}`）、`/_next/webpack-hmr` 的 WebSocket、错误时弹出的浮层（渲染完整调用栈与源码行列号）。
- CRA（react-scripts 4/5）最直白：`/static/js/bundle.js`、`/static/js/vendors~main.chunk.js`，`bundle.js` 尾部带 `//# sourceMappingURL=bundle.js.map`。
- vue-cli 走 `/app.js` 与 `/__webpack_hmr`，Nuxt 走 `/_nuxt/` 前缀，两者都可能残留 `webpack-dev-server` 的 `client/index.js`。
- 端口不是判据：3000 可能是 Next 或 CRA，5173 是 Vite 默认，8080 常被反代到 80，必须靠端点确认。
- 识别顺序：先看 head 的 script 标签，再看 404 行为，最后打 HMR 端点，任一命中即可锁定 dev server。
- 生产与 dev 的差别要记牢：dev 不压缩、文件名带 `[name].js` 无哈希、模块按需直出；生产是哈希单文件 + 压缩 + 无 map。
- 打包器类型可用 map 的 `sources` 前缀反推：`webpack:///./src/` 是 webpack，`/src/App.vue` 这种绝对路径是 Vite。
- dev server 通常只监听 `localhost`，由反代把 `/` 转过去；首页正常而端点 404 时要试带前缀的路径（如 `/app/@vite/client`）。
- 响应头缺 `Content-Security-Policy` 是 dev 的常态，这正是后面 HMR 注入能成功的前提。
- 抓到指纹后先取完整 HTML 与一个 bundle，判断打包器类型，再决定读 map 还是打 `/@fs/`。
- `ETag: W/"…"` 这种弱校验来自内存文件系统，配合 `Accept-Ranges: bytes` 可进一步确认是 dev server。
- 老版本（webpack-dev-server 2.x）还有 `/webpack-dev-server.js`，4.x 已移除，命中即说明版本很旧。
- 混淆项：静态托管的 `python -m http.server` 也会把目录文件全给出来，但它没有 HMR 端点，也没有虚拟模块。
- 最后一条经验：dev 的 `index.html` 往往是模板直出，注释里常留着构建命令与代理地址。

### 2. HMR 与任意文件读取

- webpack-dev-middleware 先做 `publicPath` 前缀校验：请求路径必须落在 `publicPath` 下，否则 404，这是很多“穿越失败”的根因。
- `writeToDisk: false` 时产物只在内存（memory-fs），磁盘上找不到 chunk，只能走 HTTP 端点；`true` 时磁盘有副本，可结合静态目录读取。
- 穿越点在于 `publicPath` 拼接后的规范化：`/webpack-dev-server/../../etc/passwd` 在旧版本里先拼后 normalize，`--path-as-is` 关掉 curl 的自动折叠才发得出去。
- Vite 的 `/@fs/` 后接绝对路径（含 Windows 盘符，如 `/@fs/C:/app/.env`），受 `server.fs.allow` 白名单限制，默认是项目 root 与 workspace root。
- `server.fs.strict: false`（2.x）或 `allow: ['/']` 一开就是任意读；`/@fs/` 对目录返回列表，对文件返回原文。
- `/__open-in-editor?file=` 调 launch-editor，参数走 `file` 查询串；目标机有 `EDITOR`/`code`/`vim` 时会真的拉起编辑器。
- 单次拉起看似无害，但配合编辑器的 workspace、`tasks.json`、`modeline`，或在无头机上触发 `git` 钩子，就能升级为代码执行。
- SockJS 的 `t=` 只是 cache busting 时间戳，格式 `/sockjs-node/{server}/{session}/{transport}?t=…`；`xhr_streaming` 会被反代缓冲，需要 `X-Accel-Buffering: no`。
- `server_id` 与 `session_id` 是随机串，`/sockjs-node/{server}/{session}/websocket` 才有效，但 `info` 端点不需要它们。
- SockJS 还有 `jsonp` 传输，在没有任何 CORS 头的场景下能跨域读回内容，是被忽略的读取通道。
- HMR 协议本体是 SSE 或 WebSocket 上的 JSON（`{"type":"hash"}`、`{"type":"ok"}`、`{"type":"error"}`），`/__webpack_hmr` 走 SSE。
- 客户端注入面：若服务端把 HMR 消息或编译错误回显进页面，管理员浏览时就形成 stored XSS，`error` 帧里的 `moduleName` 常未转义。
- Vite 的 `/@fs/` 不解析符号链接的真实路径，`allow` 校验通过后仍可能被软链带到白名单外。
- `server.fs.deny` 的默认黑名单含 `.env`、`.git`、`*.pem`，但只做简单后缀匹配，`.env.local`、`env` 之类的变体常漏。
- `/__open-in-editor` 支持相对路径，基准是服务端 `process.cwd()`，可用它反推工作目录。
- 报错串本身也是泄露：`{"error":"..."}` 里往往带被拼接后的绝对路径。
- 任何文件读取都要先确认是“读到了内容”还是“被 fallback 回了 index.html”，两者长度和首行完全不同。
- `headers` 配置可注入任意响应头，某些项目借此塞 `Access-Control-Allow-Origin: *`，等于放开跨域读。
- SockJS 的 `iframe.html` 会写 `document.domain`，若目标域与攻击者域共享父域，可绕过同源读。

### 3. sourcemap：从 `.map` 还原源码

- `.map` 是 JSON，关键字段：`version`（必须为 3）、`file`、`sourceRoot`、`sources`、`sourcesContent`、`names`、`mappings`。
- `sourcesContent` 与 `sources` 一一对应，是原始文件全文；有它就完全不需要解码 `mappings`。
- `sourceRoot` 可能是相对路径或前缀，拼上 `sources` 得到原始目录树，能反推项目结构与构建上下文。
- `mappings` 是分号分段的 VLQ base64：段对应生成行，段内逗号分列，每列是相对编码（生成列、源索引、源行、源列）。
- 只有在 `sourcesContent` 为空或缺失时才需要解码：用 source-map 库的 `SourceMapConsumer.eachMapping` 逐个还原原文位置。
- VLQ 的字符表是 base64 变体，每 6 bit 一组，最高位表示 continuation，解出后按相对值累加得到绝对坐标。
- 手写解码顺序：先按 `;` 切生成行，再按 `,` 切段，每段解出 4 个字段（或 5 个，带名字索引）。
- 指向方式有三种：`//# sourceMappingURL=main.js.map` 注释、`X-SourceMap` 响应头、以及 `SourceMap` 头；三者都值得试。
- 内联形式是 `data:application/json;base64,…`，注释里直接带全文，抓到一个文件即得源码。
- Vite dev 下 `?import` 的响应自带内联 sourcemap，即使不请求 `.map` 也能还原单个模块。
- 还原后优先级：`process.env` 与 `import.meta.env` 的用法、注释里的测试账号与内网地址、被注释掉的调试路由。
- CSS 的 `.css.map` 常被漏删，里面有设计稿路径、变量名与被注释掉的样式规则。
- Next 的生产构建默认不出 map，dev 一定出；Vite 的 `build.sourcemap` 默认 false，但 dev 本身就是逐模块可读。
- 一个 bundle 可能只对应部分 chunk，`.map` 的 `sources` 数量能反推项目规模；小项目往往一次全泄。
- 若 `.map` 404，试 `.js.map`、去查询串、加 `.map?`、以及 `[name].[contenthash].js.map` 形式。
- `file` 字段给出对应产物名，能确认 map 与哪个 chunk 配对，避免拿错。
- 大批量还原时注意 `SourceMapConsumer` 需要显式释放，否则内存会顶不住。

### 4. 打包器内部结构

- webpack 运行时把模块表塞进 `__webpack_modules__`（对象）或数组，`__webpack_require__(id)` 按 id 取模块，`__webpack_require__.p` 是 publicPath。
- 老版本用 `webpackJsonp` 数组 push 新 chunk，新版本用 `(self.webpackChunk<name>=self.webpackChunk<name>||[]).push(…)`，chunk 落地时执行。
- `__webpack_require__.d` 定义导出 getter，`.r` 标记 ESM，`.n` 处理 default 互操作，`.o` 是 hasOwnProperty 简写。
- 模块 id 在 dev 下是路径字符串（如 `./src/index.ts`），生产是数字，这是区分 dev/prod 的一条硬判据。
- `__webpack_require__.p` 一旦可写（原型污染或客户端可控配置），就能把后续 chunk 的加载域换到攻击者机器。
- `webpackChunk` 数组元素带 `[chunkIds, modules, runtime]`，可在控制台直接 push 一个伪造模块并执行。
- Vite 走 ESM 直出：每个 import 是一个独立请求，带 `?import` 走转换管线，`?raw` 返回原文，`?url` 只返回 URL，`?worker` 返回 worker 构造器。
- `/@id/` 前缀是 Vite 的虚拟模块占位，`/@vite/client`、`/@react-refresh` 都由它注册，直接请求可读到未压缩源码。
- `import.meta.hot` 提供 `accept`、`dispose`、`invalidate`、`on`、`send`，`send` 能向服务端推自定义事件。
- `import.meta.env` 由 Vite 注入 `MODE`、`BASE_URL`、`DEV`，这些值能暴露部署环境。
- `import.meta.glob` 的展开结果列出目录下全部匹配文件，源码里出现它说明有隐式全量清单。
- Rollup 侧看 `output.format`：`es` 无运行时包装，`cjs` 有 `exports`/`require` 垫片，据此判断产物形态。
- 模块联邦：宿主配置 `remotes` 指向 `remoteEntry.js`，运行时注入 `__federation_*` 全局与共享作用域，远程入口被替换即可劫持整个应用。
- 共享作用域按 `eager`/`singleton` 与版本区间决定加载谁，覆盖后即可替换依赖实现。
- 识别打包器：看是否有 `__webpack_require__`（webpack）、是否纯 `import`/`export` 无运行时（Vite/Rollup）、是否有 `__NEXT_DATA__`（Next）。
- 还原模块边界时先按 `__webpack_require__.d`/`.r`/`.n` 切分，再对照 map 的 `sources` 定位。
- 反编译入口：找 `__webpack_require__` 被调用处，从入口 id 沿依赖走，不要从头顺序读。
- 生产构建的 chunk 名带 contenthash，dev 是 `webpackChunk<projectName>`，看名字就能判断形态。

### 5. 路径、路由与 Host 校验

- `historyApiFallback` 把所有非静态请求回 `index.html`，常见实现是 connect-history-api-fallback，只对 `Accept: text/html` 生效。
- 因此判断“文件是否真的读到”要看 `Content-Type`：`text/html` 多半是回退页，`text/plain`/`application/json` 才是真内容。
- 编码穿越：`..%2f`、`%2e%2e%2f`、`..%5c`（Windows）、二次编码 `%252e%252e%252f`，取决于中间件解码次数。
- 解码顺序决定成败：先在路由层解码再拼路径的实现中招，先拼再解码的实现不中招。
- `path.posix.normalize` 只处理 `/`，Windows 反斜杠路径可能绕过校验后再被文件系统当成分隔符。
- `compress` 与 `Range` 组合时，部分实现会把整个文件解压后再切片，造成边界外读取或长度放大。
- `host`/`allowedHosts` 是另一条线：`host: 0.0.0.0` 加 `allowedHosts: 'all'`（或 webpack-dev-server 3 的 `disableHostCheck: true`）等于关掉 Host 校验。
- `allowedHosts` 为空数组时只允许 `localhost`，写成 `'all'` 或 `['*']` 才是全放开，判据是自定义 Host 头返 200。
- Host 校验缺失时用 DNS rebinding：攻击者域名先解析到公网，再改成 `127.0.0.1`，浏览器同源策略失效，内网 dev server 被当本地服务访问。
- Vite 5.4.12 之后对 `server.allowedHosts` 的默认行为收紧过，但锁定旧版本的项目仍可打。
- 静态目录别名（`publicDir`、`static`、`contentBase`）会额外挂载一个根，`.env`、`.git`、备份文件常落在这些根下。
- `rewrites` 里被排除的前缀（如 `/api`）会打到真实后端，是探测内网服务的天然入口。
- `Accept: */*` 不触发回退，只有显式 `text/html` 才回退，所以 curl 默认拿到的可能直接是 404。
- 请求方法也参与判断：`OPTIONS` 与 `HEAD` 在部分中间件里走不同分支，可用来探测端点存在性。
- 反代改写过前缀（`/_next`、`/@vite`）时，探测要把前缀补回去，否则一律 404。

### 6. 从读取到接管

- 第一批目标文件：`.env`、`.env.local`、`vite.config.ts`、`webpack.config.js`、`next.config.js`、`package.json`。
- `.env` 里通常是数据库串、JWT 签名密钥、对象存储 AK/SK；拿到 JWT 密钥可直接伪造管理员 token。
- `package.json` 的 `publishConfig`、`repository`、`.npmrc` 的 `//registry/:_authToken=` 直接对应私有包投毒入口。
- `~/.ssh/id_rsa` 与 `~/.aws/credentials` 只有 `/@fs/` 放开或穿越成功时才可达，优先级高于项目内文件。
- `~/.ssh/known_hosts` 与 `config` 能直接给出内网主机名与跳板，比盲目扫段更准。
- `/__open-in-editor` 是唯一“读文件之外的写/执行面”：拉起编辑器后由编辑器插件、workspace 配置、`tasks.json` 落地。
- `vite.config.ts` 的 `define` 常量会被内联进 bundle，源码拿不到时也能从 bundle 里搜出这些值。
- `server.proxy` 配置泄露后端真实地址与鉴权头，是最直接的 SSRF 入口。
- HMR 注入打管理员：在可控 chunk 或 `error` 帧里塞脚本，等管理员打开 dev 页面即执行，dev 下通常无 CSP。
- `error` 帧之所以好用，是因为客户端把它直接写进浮层 DOM，`moduleName` 与 `message` 常未转义。
- sourcemap 里的注释常留测试账号、内部域名、`Bearer` 样例，这些是横向的第一手材料。
- 拿到后端地址后转 SSRF 或内网扫描，dev server 所在机器一般与生产同网段。
- 最后一步通常是 `/flag`、环境变量或数据库，`/@fs/` 直读与环境变量泄露两条路都要试。

## 攻击链与解题流程

### Step 1：确认 dev server 与构建形态

**目的**：区分 dev server、静态托管与生产构建，避免在压缩产物上白耗时间。
**命令**：`curl -sI T:5173/ ; curl -s T:5173/@vite/client | head -c 200`
**失败分支**：404 或纯静态 HTML → 扫 3000/5173/5174/8080，并试 `/static/js/bundle.js`（CRA）与 `/_next/static/`（Next）。

### Step 2：取 sourcemap 还原源码

**目的**：从 `.map` 的 `sourcesContent` 拿到原始 TS/JSX、注释与目录树。
**命令**：`curl -s T:3000/static/js/bundle.js.map -o b.map; jq -r '.sourcesContent[]?' b.map | head -100`
**失败分支**：`sourcesContent` 为空 → 用 `mappings` 做 VLQ 解码；`.map` 404 → 试 `X-SourceMap` 头与 `?import` 逐模块取。

### Step 3：任意文件读取

**目的**：确认 `/@fs/` 或穿越能否越出项目 root。
**命令**：`curl -s --path-as-is 'T:5173/@fs/etc/passwd'; curl -s --path-as-is 'T:3000/webpack-dev-server/../../../etc/passwd'`
**失败分支**：403 且提示 `fs.allow` → 先读 root 内高价值文件（`.env`、`vite.config.ts`、`.npmrc`）。

### Step 4：提取配置与凭据

**目的**：从源码与配置里拿后端地址、签名密钥、私有 registry token。
**命令**：`curl -s 'T:5173/@fs/app/.env'; curl -s 'T:5173/@fs/app/package.json' | jq '.dependencies,.publishConfig'`
**失败分支**：路径猜错 → 用 map 的 `sources` 拼真实目录，再用 `/__open-in-editor` 的报错差异探测文件存在性。

### Step 5：升级到执行或横向

**目的**：把读文件升级为命令执行，或借 HMR 打管理员浏览器。
**命令**：`curl -s 'T:5173/__open-in-editor?file=/app/node_modules/.bin/eslint'`
**失败分支**：无编辑器可用 → 转 HMR `error` 帧注入，或用已拿到的内网地址做 SSRF 探测。

## 常见变体与绕过

- **SockJS 降级**：WebSocket 被反代拦截时自动退到 `xhr_streaming`/`xhr_polling`，判据是 `/sockjs-node/info` 里 `websocket` 为 false 但 `origins` 仍为 `*:*`。
- **publicPath 放行穿越**：`publicPath` 配成 `/` 或空串时路径校验形同虚设，判据是任意 `/..%2f` 请求不返回 404。
- **`/@fs/` 白名单残留**：`allow` 写了 `/Users/xxx` 而项目在 `/app`，判据是 `/@fs/Users/xxx` 返 200。
- **`?raw` 直读**：Vite 的 `?raw` 对 root 内文件返回原文，判据是请求一个已知的 `vite.config.ts?raw`。
- **Next 错误浮层回显**：编译失败时浮层把源码片段与绝对路径渲染进 DOM，判据是响应里出现 `__next-error` 与文件绝对路径。
- **模块联邦远程劫持**：`remotes` 的 `remoteEntry.js` 走外部域，判据是 HTML 里出现 `__federation_` 与外部 URL。
- **DNS rebinding 打 `allowedHosts`**：判据是带自定义 `Host` 头请求返回 200 而非 403。
- **map 只泄部分 chunk**：判据是 `sources` 数量远小于页面加载的模块数，需按 `?import` 逐个补取。

## 工具与脚本模板

    - `curl -s T:5173/@vite/client | head`：确认 Vite dev 存活，返回 `createHotContext` 即命中。
    - `curl -s T:3000/sockjs-node/info`：看 `{"websocket":true,"cookie_needed":false,"origins":["*:*"]}`。
    - `curl -s T:3000/bundle.js.map -o b.map && jq -r '.sourcesContent[]' b.map`：直接导出全部源码。
    - `curl -s --path-as-is 'T:5173/@fs/etc/passwd'`：验证 `/@fs/` 是否放开到系统根。
    - `curl -s 'T:5173/__open-in-editor?file=/app/.env'`：看是否返回 launch-editor 的确认页。
    - `nuclei -t exposures/configs -u T`：跑 dev server 指纹与 sourcemap 模板，`-tags devserver` 收窄。
    - `ffuf -u T/FUZZ -w devserver.txt -mc 200,301,403`：字典放 `/sockjs-node/info`、`/@vite/client`、`/webpack-dev-server`、`/_next/webpack-hmr`。
    - `curl -H 'Host: evil.example' -sI T:5173/`：验证 `allowedHosts` 是否放行任意 Host。
    - `sourcemapper -url T/static/js/bundle.js.map -output src/`：把 map 落成目录树再 grep。
    - `unwebpack-sourcemap -i b.map -o out/`：还原 webpack 打包前的模块边界。
    - `jq -r '.sources[]' b.map | grep -iE 'env|config|secret|api'`：先筛高价值文件再还原。
    - `python -m http.server 8000`：本地起“攻击者域”，验证 `publicPath` 替换与 CORS。

最小还原脚本（`sourcesContent` 直接落盘）：

```bash
set -euo pipefail
curl -s T:3000/static/js/bundle.js.map -o b.map
jq -r '.sourcesContent | to_entries[] | "\(.key)\t\(.value|@base64)"' b.map \
  > list.tsv
mkdir -p out
while IFS=$'\t' read -r i b64; do
  echo "$b64" | base64 -d > "out/m$i.js"
done < list.tsv
grep -rniE 'secret|token|passwd' out | head
wc -l out/*.js
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `.map` 返回 200 但内容是 HTML | historyApiFallback 把 404 回 index.html | 加 `Accept: application/json` 并检查 `Content-Type` |
| `/@fs/etc/passwd` 返回 403 | `server.fs.allow` 只放行项目 root | 先读 root 内文件，再试 `..` 相对路径与 `?raw` |
| `sourcesContent` 全是 null | 构建开了 `devtool: source-map` 但关了 sources | 只能解 `mappings` 的 VLQ，或用 `?import` 逐模块取 |
| HMR WebSocket 101 后立即断 | 反代没透传 `Upgrade`/`Connection` | 补 `Sec-WebSocket-Version: 13`，或改走 SSE 的 `/__webpack_hmr` |
| 磁盘上找不到 chunk 文件 | `writeToDisk: false`，产物只在内存 | 不要找磁盘副本，直接打 HTTP 端点 |
| `/__open-in-editor` 返回 200 但无动作 | 服务端没有 `EDITOR` 环境变量 | 用响应差异做存在性判断，不要死磕执行 |

- 验证：`.map` 的 `version` 必须等于 3 且 `sources` 非空，否则是伪造或回退页。
- 验证：`/@fs/` 读到的内容与目标机原文件比对首行与长度，避免被 fallback 骗。
- 验证：`sockjs-node/info` 的 `origins` 为 `*:*` 才可跨域利用，否则只能同源。
- 验证：任何“任意文件读取”结论都要用两个不同目录的文件交叉确认。
- 验证：HMR 注入前先在浏览器确认 `import.meta.hot` 存在，否则 payload 不执行。

## 进阶方向

- 反代场景下 HMR 的 Host 重写规则如何判断：比对 `Host`、`X-Forwarded-Host`、`Origin` 三者的回显差异。
- `memory-fs` 与 `writeToDisk` 的产物差异能否用来区分“编译过但没落盘”的瞬时文件。
- webpack 5 的模块联邦共享作用域能否被投毒：`__federation_shared__` 的覆盖顺序与加载时序是怎样的。
- Vite 的 `server.fs.deny` 默认黑名单在各版本的具体实现，大小写、尾随点、`..` 组合能否绕过。
- Next 错误浮层的序列化边界：哪些字段进了 DOM、哪些走了 RSC 的流式协议，注入点在哪一层。
- 编辑器拉起后的落地面：`workspace` 配置、`tasks.json`、`git` 钩子，哪一条能在无交互前提下触发。
- sourcemap 的 VLQ 解码器在超长 `mappings` 下的性能与内存，能否作为拒绝服务面。
- dev server 的 CORS 默认值（`cors: true`）与 `credentials` 组合，能否直接读跨域响应。

## 参考来源

- Source Map Revision 3 提案
- webpack-dev-server 官方文档
- webpack 官方文档（Module Federation 与 devtool）
- Vite 官方文档（Server Options 与 Static Asset Handling）
- Next.js 官方文档（开发服务器与 HMR）
- WebSocket 协议 RFC 6455
