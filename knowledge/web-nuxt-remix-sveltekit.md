---
title: CTF Web - Nuxt 3 / Remix / SvelteKit 服务端数据流
categories: ["web"]
topics:
  - Nuxt3 SSR 取数与 SSRF
  - nitro routeRules 缓存
  - __NUXT__ 载荷与 runtimeConfig
  - Remix loader/action 数据请求
  - SvelteKit __data.json
  - SSR 缓存投毒
signals:
  - __NUXT__
  - /_nuxt/
  - useAsyncData
  - "_data=routes"
  - __data.json
  - csrf.checkOrigin
load_when: 目标是 Nuxt 3 / Remix / SvelteKit 的 SSR 应用，需要判断 loader 鉴权、内部取数 SSRF、`__NUXT__`/`__data.json` 数据泄露或缓存投毒时。
---

# CTF Web - Nuxt 3 / Remix / SvelteKit 服务端数据流

> **适用版本**: Nuxt 3.0–3.x（nitro 2.x）、Remix 2.x（含 single fetch）、SvelteKit 2.x 与 3.x
> **最后更新**: 2026-12-06
> **覆盖**: SSR 取数 SSRF、`server/api`、`routeRules` 缓存、`__NUXT__` 载荷、loader/action 数据请求、`__data.json`、CSRF 开关、缓存投毒
> **边界**: Next.js 的 `__NEXT_DATA__`/CVE-2025-29927 见 `knowledge/web-nextjs.md`，本文不重复
> **参考**: 三框架官方文档与 kit 仓库 PR/CHANGELOG 共 9 条，见文末

---

## 识别与 Triage

三者的共性：**数据在服务端取好、序列化进 HTML，客户端导航时改为向同一个站点要一份 JSON**。攻击面就落在"这份 JSON 端点有没有鉴权"和"SSR 取数能不能被操纵"。

1. Nuxt 3：`<script>window.__NUXT__={...}</script>`、`/_nuxt/<hash>.js`、`/_nuxt/builds/meta/<buildId>.json`、`/_ipx/`（图片）、`/api/*`（`server/api`）。
2. Remix：`__remixContext`（`window.__remixContext`）、`/build/*`、`/_root.data`、路由数据请求带 `?_data=routes/...`（v1）或 `.data` 后缀（single fetch）。
3. SvelteKit：`/_app/immutable/*`、`data-sveltekit-*` 属性、`__data.json` 数据端点、`/_app/version.json`。
4. 判断 SSR：`curl` 直接拿 HTML 看数据是否已在 DOM 里；关掉 JS 仍能看到内容即 SSR。

| 现象 | 推断 | 下一步 |
|------|------|--------|
| `window.__NUXT__` 里有 `config.public` | Nuxt3 | 找 `runtimeConfig` 泄露与 `useState` 反射 |
| `?_data=routes/` 或 `*.data` 返回 JSON | Remix | loader 鉴权是否只在父路由 |
| `/x/__data.json` 返回 devalue 数组 | SvelteKit | 试未鉴权路由的 data 端点 |
| 首页带用户数据 + `Cache-Control: public` | 共享缓存 | 试缓存投毒/越权读取 |

---

## 核心知识点

### Nuxt 3：SSR 取数与内部请求

- `useAsyncData(key, handler)` + `$fetch`（ofetch）在服务端执行时走 **内部 fetch**，不经过公网反代，但仍会跑 nitro 的 route middleware。
- 默认**不转发浏览器 Cookie**：要带身份必须 `useRequestFetch()`（或手动 `useRequestHeaders(['cookie'])`）。一旦业务用了 `useRequestFetch()`，任何用户可控 URL 都会带着受害者 Cookie 打内网 → **带身份的 SSRF**。
- 判定条件：`server/api/*.ts` 或页面里出现 `$fetch(req.query.url)`、`useAsyncData(() => $fetch(url))`、`proxyRequest`；外部 URL 可变即为 SSRF。
- `useFetch` = `useAsyncData` + `$fetch`，`$fetch` 的 `baseURL` 来自 `runtimeConfig.public.apiBase`，可被 `NUXT_PUBLIC_*` 环境变量影响。

### Nuxt 3：server/api 与 nitro

- `server/api/hello.ts` → `/api/hello`；`server/routes/` 是无前缀原始路由；`server/middleware/*.ts` 全局生效（`defineEventHandler` 返回值即终止）。
- 鉴权常见错法：只在 `server/middleware/auth.ts` 里排除 `/api/public/**`，而新增的 `/api/admin/**` 被写进排除列表；或 middleware 只校验 `event.node.req.headers.cookie` 是否存在，不校验签名。
- `readBody(event)`/`getQuery(event)`/`getRouterParam(event,'id')` 全取自用户；`defineEventHandler(async (event) => { const { id } = await readBody(event); ... })` 直接拼 SQL/命令行是常见落点。
- `routeRules`：`'/blog/**': { swr: 60 }`（stale-while-revalidate）、`'/api/**': { cors: true }`、`'/admin/**': { ssr: false }`、`cache: { maxAge: 60 }` 配合 `defineCachedEventHandler`。`swr` 会把**第一个用户**的渲染结果缓存给所有人 → 缓存投毒/越权读取。

### Nuxt 3：载荷与配置泄露

- `__NUXT__` 内含 `data`（`useAsyncData` 结果）、`state`（`useState`）、`config.public`（`runtimeConfig.public`）；devalue 序列化会转义 `</script`，所以直接闭合标签做 XSS 通常无效。
- 真 XSS 点在**渲染侧**：`v-html`、`useHead({ innerHTML })`、`<NuxtLink :to>` 接 `javascript:`、或把 `payload.data` 拼进内联事件属性。
- `runtimeConfig.public` 会进 HTML，**非 public 的不会**；`privateRuntimeConfig` 泄露通常是 `/api/config` 这类自建接口或 debug 端点。
- `/_nuxt/builds/meta/<buildId>.json`、`/_nuxt/builds/latest.json` 给构建信息与时间戳，可用于确认部署版本；`vite.build.sourcemap` 开启时 `/_nuxt/*.js.map` 直接给源码。

### Remix：loader / action 与数据请求

- `export async function loader({ request, params, context })` 返回 `json()`/`defer()`；`action` 处理 POST/PUT/DELETE；`useLoaderData()` 拿数据。
- 文档请求与数据请求走**同一套 loader**，但**父路由 loader 在客户端导航到子路由时不会重跑** —— 把鉴权写在父 layout 的 loader 里，子路由的 `?_data=routes/child` 请求就能直接拿到数据。这是"单跳 loader 鉴权缺失"。
- 数据请求形态：v1 是 `GET /path?_data=routes/path`（`useFetcher` 也用这个）；single fetch（`future.v3_singleFetch`）改为 `/path.data` 后缀，返回 `turbo-stream` 编码。**只看 `Accept: text/html` 做鉴权的中间件会被 `.data` 请求绕过**。
- `useFetcher` 的提交同样带 `?_data=routes/<id>`，`action` 里若只靠 `request.headers.get('referer')` 判来源，可直接伪造。

### Remix：meta 与 headers

- `export const meta = () => [{ title }, { property: 'og:image', content }]`：React 渲染时会转义属性值，所以 `content` 里塞 `"><script>` 通常打不通；可控点是**属性语义**——`http-equiv: 'refresh'` + `content: '0;url=...'` 完成跳转、`og:image`/`link rel=preload` 指向内网做探测。
- `export const headers = () => ({ 'Cache-Control': 'no-store' })`：**不导出**时文档响应缺少私有缓存指令与 `Vary: Cookie`，CDN 可能把 A 用户的页面（含其 CSRF token 与个人数据）发给 B 用户。
- Remix 默认对文档请求不做 CSRF 校验，`action` 只接受非 GET；若表单不带 `_csrf` 且业务未校验 `Origin`/`Sec-Fetch-Site`，就是标准 CSRF。
- `.data` 请求的响应也可能被缓存，判断点同样是 `Cache-Control` 与 `Vary`。

### SvelteKit：load 与 __data.json

- `+page.server.js` 的 `load({ request, params, url, cookies, locals, fetch })` 只在服务端跑；`+page.js` 的 `load` 两端都跑（客户端也会执行，别放密钥）。`+layout.server.js` 的 `load` 会对子路由的 data 请求一起执行。
- 数据端点：客户端导航请求 `<route>/__data.json`（可选 `?x-sveltekit-invalidated=...`），返回 devalue 序列化数组；**未鉴权路由的 `__data.json` 与页面同等暴露**。
- `+server.js` 的 `export async function POST({ request })` 里 `await request.formData()`；`getClientAddress()`、`request.headers` 全可控。
- `+page.server.js` 里的 `actions` 用 `?/actionName` 提交，`fail()` 回传数据；未校验 `url.origin` 时同样可 CSRF。

### SvelteKit：CSRF 开关

- `csrf.checkOrigin` 默认 `true`：对 `application/x-www-form-urlencoded`、`multipart/form-data`、`text/plain` 三种表单内容类型的非 GET 请求校验 `Origin`，不匹配返回 403 "Cross-site POST form submissions are forbidden"。
- 关闭方式（现状）：`csrf.checkOrigin` 已被废弃，改用 `csrf.trustedOrigins: ['*']`（PR sveltejs/kit#14281）；**`trustedOrigins: ['*']` 不等于完全关闭**——缺失 `Origin` 头的请求仍会被拦（issue #15992），所以判 CSRF 要实测。
- 若应用自己 `POST` JSON 到 `+server.js`，`checkOrigin` 不覆盖 JSON 请求，仅靠 Cookie `SameSite` 兜底。

### 三者共有的 SSR 缓存投毒

- 触发条件：响应 `Cache-Control: public`（或 `s-maxage`）+ 无 `Vary: Cookie`/`Vary: Authorization` + 页面内容含用户数据或本站 URL（`Host`/`X-Forwarded-Host` 参与渲染）。
- 投毒路径：`swr`/`cache`（Nuxt）、CDN 缓存 HTML（Remix 无 `headers` 导出）、反向代理缓存（SvelteKit 未设 `Cache-Control`）。
- 验证：两个不同会话请求同一 URL，看第二个是否拿到第一个的数据；或带 `X-Forwarded-Host: evil` 看 HTML 里的绝对 URL 是否被改写。

---

## 攻击链与解题流程

### Step 1: 判定框架与渲染模式

**目的**: 确认是三者中的哪一个、SSR 还是纯 SPA。

**命令**:

```bash
curl -s 'http://T/' | grep -oE '__NUXT__|__remixContext|data-sveltekit|_app/immutable' | sort -u
curl -s 'http://T/' | grep -oE '/_nuxt/|/build/|/_app/' | sort -u
curl -s -o /dev/null -w '%{http_code}\n' 'http://T/api/'
```

**失败分支**:
- 只有 `__NEXT_DATA__` → Next.js，换 `knowledge/web-nextjs.md`。
- 什么都没有但页面有内容 → 纯 SPA/静态站，数据面在 `/api`，转 Step 2 找接口。
- 三个标记都出现 → 多应用混部（如 Remix 挂 SvelteKit 子站），按路径分段处理。

### Step 2: 找数据端点与鉴权边界

**目的**: 确认哪些 JSON 端点无需登录即可拿数据。

**命令**:

```bash
curl -s -o /dev/null -w 'nuxt:%{http_code}\n' 'http://T/api/admin/users'
curl -s 'http://T/dashboard.data' -H 'Accept: text/html' | head -c 200
curl -s 'http://T/dashboard/__data.json' | head -c 200
```

**失败分支**:
- 全部 302 到登录 → 鉴权在服务端生效，转 Step 4 找 SSR 取数 SSRF。
- `?` 请求 200 但 `.data` 302 → 鉴权只看文档请求，正好是被绕过的点。
- 端点列表未知 → 从 `/_nuxt/builds/latest.json`、`/build/manifest-*.js`、`/_app/immutable/chunks/*.js` 里 grep 路由。

### Step 3: 拿 `__NUXT__`/`__data.json` 里的敏感数据

**目的**: 从序列化载荷里直接读用户数据、`runtimeConfig.public`、内部地址。

**命令**:

```bash
curl -s 'http://T/' | grep -oE 'window.__NUXT__=\{[^<]{0,400}'
curl -s 'http://T/dashboard/__data.json' | python -c 'import sys;print(sys.stdin.read()[:600])'
curl -s 'http://T/_nuxt/builds/latest.json'
```

**失败分支**:
- `__NUXT__` 为空对象 → 首屏数据走客户端取数，转 Step 2 直接打接口。
- `__data.json` 404 → SvelteKit 版本较老或该路由是纯客户端，改看 `/_app/version.json`。
- 数据被 devalue 压平成一维数组 → 用脚本 `devalue.unflatten` 还原，别手解。

### Step 4: SSR 取数 SSRF

**目的**: 借服务端取数打内网、云元数据、内部管理端口。

**命令**:

```bash
curl -s 'http://T/api/proxy?url=http://169.254.169.254/latest/meta-data/'
curl -s 'http://T/api/preview?path=http://127.0.0.1:8080/actuator/env'
curl -s -o /dev/null -w '%{time_total}\n' 'http://T/api/proxy?url=http://127.0.0.1:9/'
```

**失败分支**:
- 返回 400 且提示"URL 不允许" → 有白名单，试 `@`、`%2f`、`//host`、302 跳转绕过。
- 只有内网域名可解析但端口全关 → 用耗时差异做端口扫描（对比 0.01s 与 3s）。
- 无回显 → 让目标把结果写进日志/缓存，再从 `/_nuxt` 或 debug 端点读。

### Step 5: 缓存投毒与越权读取

**目的**: 用共享缓存把他人页面/数据读回来。

**命令**:

```bash
curl -s -D- 'http://T/blog/post?id=1' -o /dev/null | grep -iE 'cache-control|vary|age'
curl -s 'http://T/blog/post?id=1' -H 'X-Forwarded-Host: evil.tld' | grep -oE 'https?://[a-z0-9.]+' | head
```

**失败分支**:
- `Cache-Control: private` 或 `Vary: Cookie` → 无投毒空间，转 Step 6。
- 只有 `Age` 没有 `Cache-Control` → 反代自带缓存，试 `?x=<随机>` 破不掉时用 `Host` 头注入。

### Step 6: XSS 与 CSRF 落地

**目的**: 在渲染侧或表单侧拿到执行/越权。

**命令**:

```bash
curl -s 'http://T/search?q=<img src=x onerror=alert(1)>' | grep -o 'onerror[^"]*' | head -3
curl -s -X POST 'http://T/settings' -H 'Origin: http://evil.tld' \
     -d 'email=a@b.c' -o /dev/null -w 'csrf:%{http_code}\n'
```

**失败分支**:
- 输出被转义 → 找 `v-html`/`innerHTML`/`{@html}`/`dangerouslySetInnerHTML` 的具体位置再投。
- CSRF 返回 403 → `checkOrigin`/`trustedOrigins` 生效，改打 JSON 端点（不受 `checkOrigin` 覆盖）。
- 无 Cookie 也能过 → 鉴权靠 header token，转去偷 token。

---

## 常见变体与绕过

| 变体 | 触发条件 | 要点 |
|------|----------|------|
| Nuxt 内部 fetch SSRF | `$fetch(userUrl)` 在服务端 | 用 `useRequestFetch()` 时带受害者 Cookie |
| Nuxt route middleware 漏配 | 排除列表写宽 | `/api/public/**` 排除误伤 `/api/admin/**` |
| Nuxt `swr` 投毒 | `routeRules` 开 `swr` | 第一个用户的渲染被全站复用 |
| Nuxt 载荷 XSS | `v-html`/`useHead({innerHTML})` | `__NUXT__` 里 devalue 本身转义 `</script` |
| Nuxt 源码泄露 | `vite.build.sourcemap` 开 | `/_nuxt/*.js.map` |
| Remix 父 loader 鉴权 | 客户端导航不重跑父 loader | 直接请求 `child.data` 或 `?_data=routes/child` |
| Remix `.data` 绕过 | 中间件只认 `Accept: text/html` | single fetch 用 `.data` 后缀 |
| Remix 缓存泄露 | 未导出 `headers` | 无 `Vary: Cookie`，CDN 串页 |
| Remix meta 注入 | `http-equiv:refresh`/`og:image` 可控 | 属性语义注入，不是标签闭合 |
| SvelteKit `__data.json` | 路由未鉴权 | 与页面同等暴露 devalue 数据 |
| SvelteKit CSRF 关闭 | `csrf.checkOrigin=false` 或 `trustedOrigins:['*']` | 仅覆盖三种表单内容类型 |

---

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
|------|------|------|
| Python | 3.10+ | 解 `__NUXT__`/`__data.json` 的 devalue 载荷 |
| requests | 2.31+ | 多会话对比缓存投毒 |
| curl | 8.x | 手工验证 |
| Node.js | 20+ | 本地跑 `devalue.unflatten` 兜底 |

### 框架指纹与数据端点探测

```python
#!/usr/bin/env python3
# ssr_probe.py —— 判定 Nuxt3 / Remix / SvelteKit 并试数据端点
import re, sys, requests

BASE = sys.argv[1].rstrip('/')
S = requests.Session()
S.headers['User-Agent'] = 'Mozilla/5.0'
T = 8

def get(path, **kw):
    try:
        return S.get(f'{BASE}{path}', timeout=T, allow_redirects=False, **kw)
    except Exception:
        return None

html = (get('/') or requests.Response()).text or ''
sig = {
    'nuxt3': '__NUXT__' in html,
    'remix': '__remixContext' in html,
    'sveltekit': 'data-sveltekit' in html or '/_app/immutable' in html,
}
print('signals', {k: v for k, v in sig.items() if v})

for path in ['/api/', '/_nuxt/builds/latest.json', '/_app/version.json',
             '/build/manifest.js', '/dashboard.data', '/dashboard/__data.json']:
    r = get(path)
    if r is not None:
        print(f'{path:32} {r.status_code} {len(r.content)}B {r.headers.get("content-type","")}')

m = re.search(r'window\.__NUXT__=(\{.{0,200})', html, re.S)
if m:
    print('nuxt_payload_head', m.group(1))
```

---

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
|--------|------|----------|
| 以为 Nuxt `$fetch` 自动带 Cookie | 内部请求 401 | 只有 `useRequestFetch()` 才转发，看源码确认 |
| 用 `</script>` 打 `__NUXT__` | 无反应 | devalue 转义了，改打 `v-html` 渲染点 |
| 把 `runtimeConfig` 全当泄露 | 只看到 `config.public` | private 配置不进 HTML，找自建 config 接口 |
| Remix 只测文档请求 | `.data`/`?_data=` 没试 | 两种后缀都要发，且换 `Accept` |
| 认为父 loader 保护子路由 | 子路由直接出数据 | 客户端导航不重跑父 loader，直接请求子 data |
| SvelteKit `__data.json` 404 就放弃 | 以为不存在 | 版本差异，试 `?x-sveltekit-invalidated=001` |
| 把 `trustedOrigins:['*']` 当完全关闭 | 缺 Origin 的请求仍 403 | issue #15992：缺失 Origin 时仍会拦 |
| CSRF 只试表单类型 | JSON 请求成功 | `checkOrigin` 只覆盖三种表单 content-type |
| 缓存投毒不换会话 | 看到的还是自己的数据 | 两个 Cookie jar 交叉请求 |

---

## 进阶方向

1. **Nuxt ISR/swr 组合**：`routeRules` 与 `defineCachedEventHandler` 叠加时，缓存键是否含用户维度决定越权面。
2. **Remix single fetch 深挖**：`turbo-stream` 编码的 `.data` 响应里含全部 loader 结果，父 loader 的敏感字段会一起下发。
3. **SvelteKit hooks**：`handle({ event, resolve })` 里写鉴权时，`event.route.id` 为 `null` 的静态资源请求会被一并拦或一并放行，注意例外表。
4. **云元数据**：SSRF 优先打 `169.254.169.254`（AWS/GCP/Azure 路径不同）与 K8s `ServiceAccount` 目录。
5. **构建产物情报**：`/_nuxt/builds/latest.json`、`/build/manifest-*.js`、`/_app/immutable/chunks/*.js` 里 grep 路由与内部 API 地址。

---

## 参考来源

- Nuxt `useAsyncData` 文档（SSR 取数与 `useRequestFetch`）: https://nuxt.com/docs/api/composables/use-async-data （访问于 2026-12-06）
- Nuxt `server/` 目录与 `defineEventHandler`: https://nuxt.com/docs/guide/directory-structure/server （访问于 2026-12-06）
- Nitro `routeRules`（`swr`/`cache`/`cors`）: https://nitro.build/config#routerules （访问于 2026-12-06）
- Remix `loader` 文档: https://remix.run/docs/en/main/route/loader （访问于 2026-12-06）
- Remix Single Fetch 指南（`.data` 后缀）: https://remix.run/docs/en/main/guides/single-fetch （访问于 2026-12-06）
- SvelteKit `load` 文档（`+page.server.js`/`+layout.server.js`）: https://svelte.dev/docs/kit/load （访问于 2026-12-06）
- SvelteKit Form actions 与 CSRF: https://svelte.dev/docs/kit/form-actions （访问于 2026-12-06）
- sveltejs/kit PR #14281（废弃 `csrf.checkOrigin`）: https://github.com/sveltejs/kit/pull/14281 （访问于 2026-12-06）
- sveltejs/kit issue #15992（缺失 Origin 的请求无法关闭校验）: https://github.com/sveltejs/kit/issues/15992 （访问于 2026-12-06）
