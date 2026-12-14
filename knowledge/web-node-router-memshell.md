---
title: CTF Web - Node 中间件/路由表内存马
categories: ["web"]
topics:
  - Express 路由栈 Layer 注入
  - Koa 中间件数组与 compose 链
  - Fastify hook 的注册时机
  - Node 进程侧路由取证
signals:
  - app._router.stack 长度与应用启动日志中的路由数不一致
  - Layer.handle 为匿名函数或 bound 函数，且 layer.route 为空
  - 某路径在路由清单中不存在但返回 200
  - 请求经过鉴权中间件却未触发鉴权日志
  - --inspect 的 Runtime.getProperties 显示 stack 尾部/头部多出对象
  - 堆快照中 Layer 实例数量大于路由注册数
  - 进程 RSS 随请求缓慢上升且路由对象常驻
  - 访问日志中出现只有攻击者会用的固定探测路径
load_when: 当目标为 Express/Koa/Fastify 的 Node 应用且已取得进程内 JS 执行，需要判断能否把自身挂进路由/中间件链并隐藏在路由表中时加载。
---

# CTF Web - Node 中间件/路由表内存马
> **适用版本**：Express 4.x/5.x、Koa 2.x、Fastify 3.x–5.x；Node.js 18/20/22；以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：Express `app._router.stack` 的 Layer 注入、Koa `app.middleware` 数组操作、Fastify hook 的时机限制，以及路由表/堆/日志三侧的残留证据。
> **参考**：Express 中间件与 API 文档、Koa 与 koa-compose、Fastify Hooks、Node `http`/`inspector`（详见文末）。
> **边界**：与 `knowledge/web-node-python-rce.md` 的分工：该文讲原型链污染到 RCE 的入口，本文讲拿到执行后如何把自身挂进路由/中间件链并隐藏于路由表。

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

- 看到 `app._router.stack.length` 比启动日志里注册的路由/中间件数量多 → 指向运行期 push/unshift，属于最直接的结构性残留证据/检测点。
- 看到 `layer.route` 为空、`layer.handle.name` 为空字符串或 `bound `，且 `layer.path` 为 `/` → 指向手工构造的中间件 Layer，而不是 `app.use` 注册的具名处理函数。
- 看到某路径（如 `/__probe`）不在 `express-list-endpoints` 输出里，但 `curl` 返回 200 且带自定义头 → 指向隐藏路由，需对比启动时快照。
- 看到鉴权中间件的日志对某路径缺失，但业务逻辑正常执行 → 指向注入层位于鉴权层之前（`unshift`），而不是 `app.use` 的尾部追加。
- 看到 `--inspect` 附加后 `Runtime.getProperties` 返回的 `stack` 数组中出现 `handle` 为闭包且 `keys` 含 `fast_storage` 等内部字段 → 指向 Layer 实例被人工构造。
- 看到堆快照里 `Layer` 对象数量明显多于路由表长度 → 指向存在游离 Layer 或已删除但被闭包持有的引用。
- 看到进程 RSS 随请求数缓慢上升且 `global.gc()` 后不回落 → 指向路由闭包持有请求上下文或大对象。
- 看到访问日志出现固定探测路径、固定 `X-Probe` 头、固定间隔请求 → 指向驻留后的自检行为，可与业务流量基线对比。
- 看到 `app.middleware` 数组长度大于 `app.use` 调用次数 → 指向 Koa 侧直接 push，需核对源码中的 `use` 调用点。
- 看到 Fastify 启动日志之后出现 `FST_ERR_INSTANCE_ALREADY_STARTED` → 指向有人尝试在 ready 后 `addHook`，说明注入手法与框架版本不匹配。

## 核心知识点

### Express 的 dispatch 模型与 Layer

Express 的 `app` 本质是一个函数，内部持有 `_router`（Express 5 暴露为 `app.router`），`_router.stack` 是一个 `Layer` 数组。每个 Layer 保存 `path`、`regexp`、`handle`、`route` 等字段，`router.handle` 在每次请求时按数组顺序遍历，命中 `regexp` 就调用 `layer.handle_request(req, res, next)`。

关键点是遍历发生在**每次请求**，数组是活的：运行期 `push` 或 `unshift` 一个 Layer，下一个请求就会走到它。`app.use()` 只是 `router.use()` 的语法糖，永远追加到数组尾部；因此靠 `app.use` 注入的中间件排在鉴权之后，鉴权先执行、请求先被拦。要绕开既有鉴权，必须 `unshift` 到数组头部，或插到目标鉴权 Layer 之前。

Layer 的构造签名是版本敏感点：Express 4 用 `new Layer(path, options, fn)`，options 形如 `{ sensitive, strict, end }`；Express 5 的 `router` 包 2.x 仍保持三元参数，但内部字段与 `handle_request` 名称有调整。写注入代码前应先 `require('express/package.json').version` 确认。

### Koa 的中间件数组与 compose 时机

Koa 的 `app.middleware` 是普通数组，`app.use(fn)` 就是 `this.middleware.push(fn)`。请求处理链由 `koa-compose` 在 `app.callback()` 时生成：`compose(middleware)` 返回的函数内部按索引读取 `middleware[i]`，捕获的是**数组引用**而不是快照，所以对同一数组 `push`/`unshift` 在运行期通常能生效。

但有两个坑：若代码把 `app.middleware` 整体重新赋值（`app.middleware = [...]`），compose 仍持有旧数组，新数组不会生效；若在 `app.callback()` 之前就有并发请求，插入顺序会与启动注册竞争。Koa 的洋葱模型意味着 `unshift` 的中间件最先执行，可以在鉴权中间件之前改写 `ctx.path`、`ctx.request.header`，也可以在 `await next()` 之后篡改响应体。

### Fastify 的 hook 时机与固化

Fastify 的 `addHook('onRequest', fn)` 只能在实例 `ready()` 之前调用；`ready()` 之后调用会抛 `FST_ERR_INSTANCE_ALREADY_STARTED`。原因是 Fastify 在启动阶段把 hook 编译进每个路由的上下文（`context.onRequest` 等数组），请求期只执行编译后的数组，不再读全局注册表。

因此 Fastify 上的运行期驻留通常不是「加 hook」，而是替换 `http.Server.prototype.emit`、改写 `fastify.routing` 的 `lookup` 结果，或直接定位某个路由上下文并 `unshift` 到其 `onRequest`。这些做法依赖内部字段名，跨大版本会变，必须以目标版本的实际对象结构为准。

### 鉴权可见性与路由表隐藏

路由表查杀通常枚举三类东西：`app._router.stack` 的 `path`、`layer.route.path`、以及 `express-list-endpoints` 这类库的输出。手工构造的中间件 Layer 没有 `route` 字段，`path` 可以写成 `/` 且 `end:false`，在按路由清单比对的工具里不可见；处理函数用匿名函数或 `bind` 包装，`name` 为空或 `bound `，也不会出现在具名中间件列表里。

更进一步可以把处理函数挂在 `http.Server` 的 `request` 监听器数组里，完全不经过 Express：`server.listeners('request')` 返回的数组可以 `unshift` 一个函数，命中条件时直接 `res.end()`。这条路对路由表查杀完全免疫，但会改变 `listenerCount('request')`，且 `server.listeners` 能被 inspector 直接枚举，这两个字段构成互相印证的残留证据/检测点。

### 进程侧残留与内存证据

内存马的宿命是「进程重启即消失」，所以取证的重点是进程存活时间与内存结构。`ps -o lstart,etime` 能确认 node 进程是否跨越了部署/重启；`process.uptime()` 可从应用内部读取；`--inspect` 的 `Runtime.getProperties` 能拿到 `app._router.stack` 的实时内容；堆快照能统计 `Layer`、`Router`、`Route` 的实例数并与启动基线比对。

另一个容易忽略的点是 `require.cache`：如果注入代码动态 `require` 了 `express/lib/router/layer`，该模块会出现在 `require.cache` 里，且 `module.parent` 指向注入点。启动时未加载过该模块的应用，这一条就是强证据，也是进程侧最稳定的残留证据/检测点。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| Express 4 `_router.stack` 注入 | Express 4.x | 进程内 JS 执行，数组可写 | 可用（条件可用） |
| Express 5 `app.router` 注入 | Express 5.x | Layer 签名随 router 2.x | 可用（条件可用） |
| Koa `app.middleware` 数组操作 | Koa 2.x | compose 持同一数组引用 | 可用（条件可用） |
| Fastify `addHook` 运行期注册 | Fastify 3–5 | 仅 `ready()` 前 | 已失效（运行期抛错） |
| 直接改 `http.Server` listeners | Node 全版本 | 可访问 server 实例 | 可用（条件可用） |
| NestJS（Express adapter） | Nest 9–11 | 能取到 `httpAdapter.getInstance()` | 条件可用 |

## 攻击链与解题流程

### Step 1 指纹与框架判定

**目的**：确认 Express/Koa/Fastify/Nest 与版本，决定注入点落在路由数组、中间件数组还是 hook 上下文。

**命令**：

```bash
# 响应头与 404 文案是最快的框架指纹
curl -sS -D - http://target/ -o /dev/null | grep -iE 'x-powered-by|server'
curl -sS http://target/__not_exist__ | head -n 10
# 若已能读文件/执行命令，直接看依赖版本
grep -E '"(express|koa|fastify|@nestjs/core)"' /app/package.json 2>/dev/null
```

**失败分支**：若 `X-Powered-By` 被关闭，用 404 页面格式（Express 的 `Cannot GET /x`、Koa 的 `Not Found`）与错误栈字段判断；若应用跑在 serverless 容器里，先确认进程是否常驻，常驻才有内存马价值。

### Step 2 枚举现有路由与中间件

**目的**：建立「启动时路由表」基线，后续任何新增项都能被差值定位。

**命令**：

```js
// route_audit.js：只读打印 Express 路由栈，不修改、不注册
const app = require(process.argv[2] || './app');
const stack = (app._router || app.router).stack;
stack.forEach((layer, i) => {
  console.log(i, JSON.stringify({
    name: layer.name,
    path: layer.path,
    route: layer.route && layer.route.path,
    methods: layer.route && Object.keys(layer.route.methods),
    arity: layer.handle && layer.handle.length,
  }));
});
```

**失败分支**：若 `app._router` 为 undefined，Express 5 用 `app.router`；若应用入口直接 `listen` 且不导出 app，改用 `--inspect` 在运行进程里读 `process.mainModule.exports` 或从 `http.Server` 的 `_events.request` 反查。

### Step 3 构造并插入 Layer

**目的**：在鉴权 Layer 之前插入一个只做标记的自定义 Layer，验证「请求先于鉴权到达」。

**命令**：

```js
// inject-probe.js：最小化验证，只回显固定头，不含执行逻辑
const Layer = require('express/lib/router/layer');
const app = require('./app');

const probe = function (req, res, next) {
  if (req.headers['x-route-probe'] === '1') {
    res.setHeader('X-Route-Probe', '1');
    return res.end('probe-ok');
  }
  return next();
};

const layer = new Layer('/', { sensitive: false, strict: false, end: false }, probe);
layer.route = undefined;
app._router.stack.unshift(layer); // 必须 unshift，app.use 会追加到鉴权之后
```

```bash
# 带标记头应命中注入层；不带标记头应走正常业务
curl -sS -i -H 'X-Route-Probe: 1' http://target/ | sed -n '1,8p'
curl -sS -o /dev/null -w '%{http_code}\n' http://target/
```

**失败分支**：若 `Layer is not a constructor`，说明 Express 5 的 `router` 包导出形态不同，改从 `app._router.stack[0].constructor` 取构造器；若请求挂起，检查 `end` 是否为 `false` 以及是否漏了 `next()`。

### Step 4 Koa/Fastify 的等价注入

**目的**：在非 Express 框架上找到同等的「请求链最前」插入点，并验证顺序。

**命令**：

```js
// koa-probe.js：只读验证 compose 是否读取同一数组引用
const Koa = require('koa');
const app = new Koa();
app.use(async (ctx, next) => { ctx.set('X-Base', '1'); await next(); });
app.middleware.unshift(async (ctx, next) => {
  if (ctx.get('X-Route-Probe') === '1') { ctx.status = 204; ctx.set('X-Route-Probe', '1'); return; }
  await next();
});
```

```bash
# Fastify：ready 后 addHook 会抛错，先用只读方式确认错误码
node -e "const f=require('fastify')();f.ready().then(()=>{try{f.addHook('onRequest',()=>{})}catch(e){console.log(e.code)}})"
```

**失败分支**：Koa 若 `unshift` 后顺序仍不对，检查是否有 `app.middleware = app.middleware.slice()` 之类的重赋值；Fastify 若报 `FST_ERR_INSTANCE_ALREADY_STARTED`，放弃 hook 路线，改查路由上下文的 `onRequest` 数组或 `http.Server` 监听器。

### Step 5 验证、清点与残留核对

**目的**：确认注入层跨请求存活，并核对路由表长度、堆对象数、`require.cache` 三处证据。

**命令**：

```bash
# 连续两次请求确认驻留；再对比路由表长度与启动基线
curl -sS -o /dev/null -w '%{http_code} ' -H 'X-Route-Probe: 1' http://target/; echo
curl -sS -o /dev/null -w '%{http_code}\n' http://target/
node -e "const a=require('./app');console.log('stack=',a._router.stack.length)"
```

```python
# 只读：解析 heap snapshot 中 Layer/Router 实例计数，需先 node --heapsnapshot-signal 生成
import json, sys
snap = json.load(open(sys.argv[1]))
meta = snap['snapshot']['meta']
node_fields = meta['node_fields']
i_type = node_fields.index('type')
i_name = node_fields.index('name')
types, names = meta['node_types'][i_type], meta['strings']
counts = {}
nodes = snap['nodes']
step = len(node_fields)
for off in range(0, len(nodes), step):
    t = types[nodes[off + i_type]]
    n = names[nodes[off + i_name]]
    if t == 'object' and n in ('Layer', 'Router', 'Route'):
        counts[n] = counts.get(n, 0) + 1
print(counts)
```

**失败分支**：若堆快照解析报字段错位，先确认 `node_fields` 顺序（不同 V8 版本会调整）；若 `require.cache` 里没有 `express/lib/router/layer`，可能注入代码复用了已有引用，不能据此否定。

## 常见变体与绕过

1. **Express 5 变体**：`app.router` 为 getter，底层仍是 `_router`；`Layer` 来自 `router` 包，构造参数与 Express 4 相同但内部字段名变化，代码要按 `require('router/package.json').version` 分支。
2. **挂载子路由变体**：`app.use('/api', subApp)` 会把子 app 作为 Layer 塞进主栈，注入点可以选主栈头部（全局生效）或子栈头部（只影响 `/api`），后者更隐蔽。
3. **Koa 变体**：直接 `app.middleware.unshift`，或在 `app.context` 上挂 getter 改写 `ctx.path`；前者改执行顺序，后者改解析结果，组合使用可以让鉴权看到的路由与实际执行的路由不同。
4. **Fastify 变体**：放弃 `addHook`，改为在 `ready()` 前通过插件注入；若已运行，只能改 `http.Server` 监听器或路由上下文的 `onRequest`，后者依赖内部字段，跨版本易碎。
5. **NestJS 变体**：`app.getHttpAdapter().getInstance()` 拿到 Express 实例后按 Express 路线注入；Nest 的全局守卫在路由 handler 之前执行，注入层要放在守卫之前才能绕过。
6. **裸 `http.Server` 变体**：`server.listeners('request').unshift(fn)`，完全绕开框架路由；检测点是 `listenerCount('request')` 大于 1，以及监听器函数名异常。
7. **`server.on('upgrade')` 变体**：WebSocket 升级请求走 `upgrade` 事件而不是 `request`，在 upgrade 监听器里插入可以在不经过任何 HTTP 中间件的情况下接管连接。
8. **PM2/cluster 变体**：多 worker 下每个进程都要注入，或改 `NODE_OPTIONS=--require` 在启动时统一加载；后者落盘，属于「启动项持久化」而不是纯内存。
9. **路由前缀伪装变体**：把注入 Layer 的 `path` 设成业务已有前缀（如 `/static`），`regexp` 却匹配宽泛路径，路由清单里看起来像静态资源中间件。
10. **函数名伪装变体**：用 `Object.defineProperty(handler, 'name', { value: 'bound dispatch' })` 让 `layer.name` 与 Express 原生 Layer 一致，降低按名称排序的异常检测命中率。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| `node --inspect` | 附加进程、枚举路由栈 | `--inspect=0.0.0.0:9229`，DevTools 连 `Runtime.getProperties` |
| `express-list-endpoints` | 路由清单基线 | 只读，输出 method+path，和启动日志比对 |
| `curl` | 验证注入层与隐蔽路径 | `-H 'X-Route-Probe: 1'`、`-i` 看响应头 |
| `0x` | CPU profile 看热路径 | 注入层若占用高会在火焰图暴露 |
| `clinic` | 事件循环/内存诊断 | `clinic doctor -- node app.js` |
| `heapdump`/`v8.writeHeapSnapshot` | 生成堆快照 | 统计 Layer/Router 实例数 |
| `pm2` | 进程列表与重启计数 | `pm2 list`、`pm2 describe` |
| `ss`/`lsof` | 端口与连接归属 | 确认 node 进程监听与异常连接 |
| `semgrep` | 扫 `app.use`/`router.stack` 操作 | 自定义规则匹配 `stack.unshift` |
| `ndb` | DevTools 增强调试 | 断点看 `layer.handle` 闭包 |
| `why-is-node-running` | 排查句柄泄漏 | 注入层持有定时器/句柄时有用 |
| `process.getActiveResourcesInfo()` | 活动资源枚举 | Node 17+，看异常 timer/socket |

只读脚本：加载应用入口后打印路由表与监听器数量，不修改任何对象。

```javascript
#!/usr/bin/env node
// route_audit.js：只读盘点 Express 路由栈与 http.Server 监听器，不做注入
const path = require('path');

function main() {
  const target = path.resolve(process.argv[2] || './app.js');
  const app = require(target);
  const router = app._router || app.router;
  if (!router || !Array.isArray(router.stack)) {
    console.log('[!] 未找到 router.stack，可能不是 Express 应用');
    return;
  }
  console.log('[router] layers =', router.stack.length);
  router.stack.forEach((layer, i) => {
    const route = layer.route ? layer.route.path : '-';
    const methods = layer.route ? Object.keys(layer.route.methods).join(',') : '-';
    console.log(`  ${i}\tpath=${layer.path}\troute=${route}\tmethods=${methods}\tname=${layer.name}`);
  });
  const server = app._server || app.server;
  if (server && typeof server.listenerCount === 'function') {
    console.log('[server] request listeners =', server.listenerCount('request'));
    server.listeners('request').forEach((fn, i) => {
      console.log(`  ${i}\tname=${fn.name || '<anonymous>'}\tarity=${fn.length}`);
    });
  }
}

main();
```

## 易错点与验证

| 误区 | 实际行为 | 验证方法 |
| --- | --- | --- |
| `app.use()` 会插到最前 | 永远追加到栈尾，鉴权先执行 | 注入后不带标记请求鉴权日志仍先出现 |
| Express 4/5 的 Layer 构造一致 | 内部字段与导出路径随 router 版本变化 | `require('router/package.json').version` 对照 |
| 处理函数可用箭头函数 | 箭头函数无 `this`，拿不到 `req` 之外的上下文 | 报 `this is undefined` 即此因 |
| 漏写 `next()` 只影响该请求 | 请求会挂起直到超时，连接堆积 | `curl -m 3` 观察超时而非 404 |
| Koa 重赋值 `app.middleware` 也生效 | compose 持有旧数组引用 | 改后请求仍走旧链即确认 |
| Fastify ready 后还能 `addHook` | 抛 `FST_ERR_INSTANCE_ALREADY_STARTED` | 捕获错误码即可确认 |
| 路由表长度不变就没注入 | `http.Server` 监听器注入不改路由表 | 查 `listenerCount('request')` |
| 堆里 Layer 多就是内存马 | 可能是框架热重载/测试残留 | 与启动基线、进程 uptime 联合判断 |

## 进阶方向

- **Express 5/router 2.x 内部结构**：`Layer` 的 `matchers`、`handle_request` 改名与 `route` 字段变化，直接决定注入代码的兼容写法，值得按版本建表。
- **NestJS 管道与守卫顺序**：全局守卫、拦截器、管道的执行顺序与注入层位置的关系，是「绕过鉴权」和「只隐藏路由」两种目标的分水岭。
- **堆取证自动化**：从 heap snapshot 里提取 `Layer` 的 retainer 路径，定位「谁持有了这个匿名函数」，比人工搜字符串更接近证据链。
- **`diagnostic_channel` 与 async_hooks**：用 `async_hooks` 跟踪注入层的异步调用链，可判断它是否在处理请求之外还被定时器触发。
- **启动项持久化对比**：`--require`、`NODE_OPTIONS`、PM2 ecosystem 配置三种落盘方式在持久性与可发现性上的取舍，补足纯内存马「重启即失效」的短板。

## 参考来源

- [Express - Using Middleware](https://expressjs.com/en/guide/using-middleware.html)（访问于 2026-12-14）
- [Express 4.x API](https://expressjs.com/en/4x/api.html)（访问于 2026-12-14）
- [Koa Official Site](https://koajs.com/)（访问于 2026-12-14）
- [koa-compose Repository](https://github.com/koajs/compose)（访问于 2026-12-14）
- [Fastify - Hooks Reference](https://fastify.dev/docs/latest/Reference/Hooks/)（访问于 2026-12-14）
- [Node.js HTTP API](https://nodejs.org/api/http.html)（访问于 2026-12-14）
- [Node.js Inspector API](https://nodejs.org/api/inspector.html)（访问于 2026-12-14）
- [Express Router Layer Source](https://github.com/expressjs/express/blob/master/lib/router/layer.js)（访问于 2026-12-14）
