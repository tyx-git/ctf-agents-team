---
title: "CTF Web - Vercel/Netlify 部署面与函数"
categories: ["web"]
topics:
  - "Vercel Serverless Functions 与 vercel.json 路由"
  - "Netlify _redirects 与 200 状态代理"
  - "预览部署、Deployment Protection 与 secrets 边界"
  - "构建期依赖脚本注入与构建日志泄露"
  - "悬空 CNAME 与子域接管"
  - "函数运行时边界（体积/超时/出网）"
signals:
  - "响应头 server: Vercel 或 x-vercel-id / x-vercel-cache: HIT"
  - "响应头 server: Netlify 或 x-nf-request-id"
  - "路径 /.netlify/functions/ 返回 JSON 或 502"
  - "部署域名形如 deploy-preview-12--site.netlify.app"
  - "响应头 x-matched-path 暴露内部真实路由"
  - "站点 CNAME 指向 cname.vercel-dns.com 或 site.netlify.app"
  - "构建日志页面出现 NPM_TOKEN / DATABASE_URL 等变量名"
  - "静态资源路径带 /static/version<timestamp>/ 或 /_next/static/"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Vercel/Netlify 部署面与函数

> **适用版本**：vercel.json 现行配置（2024 后 `builds`/`routes` 逐步弃用）、Netlify `_redirects` 与 `netlify.toml` 现行语法、Node.js 18/20/22 函数运行时
> **最后更新**：2026-12-13
> **覆盖**：平台指纹、rewrite 与 200 代理、预览部署与 secrets 泄露、构建期注入、悬空域名接管、函数运行时边界
> **参考**：Vercel Project Configuration 文档、Netlify Redirects & Rewrites 文档、Netlify Functions 文档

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

- 看到 `server: Vercel` 且 `x-vercel-id: iad1::xxxxx-xxxxx` → 前端在 Vercel 边缘网络，动态响应只可能来自 `api/` 下的 Function、Next.js `app/api` 路由或 Edge Middleware。
- 看到 `x-vercel-cache: HIT` / `MISS` / `STALE` → 该路径走 Edge Cache；HIT 说明攻击面在缓存键构造（Cookie、`Vary`、`x-vercel-*`），而不到达源函数。
- 看到响应带 `x-matched-path: /api/xxx` 但请求 URI 是 `/foo` → `vercel.json` 里存在 rewrite，这个头把内部路由名直接交给你，比目录爆破有效。
- 看到 `server: Netlify` 与 `x-nf-request-id` → 目标在 Netlify；函数调用路径固定为 `/.netlify/functions/<name>`，改源目录也不改这个对外路径。
- 看到 `x-nf-render-mode: ssr` 或 `cache-control: public, max-age=0, must-revalidate` → Netlify 的 SSR/Next 运行时，页面可能被 CDN 缓存而 Cookie 不进缓存键，存在串号与越权读。
- 部署域名形如 `deploy-preview-7--acme.netlify.app`、`acme-git-feat-x-team.vercel.app` → PR 预览部署，保护开关是可选项，CTF 里通常关掉，优先从这里进。
- 访问任意不存在路径返回 `200` 且 body 是 SPA 的 `index.html` → `_redirects` 或 `vercel.json` 的 fallback 规则生效，状态码不能再用来判断"路径存在"。
- 响应体是平台的 404 页（Vercel: `DEPLOYMENT_NOT_FOUND`；Netlify: `Not Found - Request ID`）而 DNS 仍指向平台 → 悬空记录，可抢注同名项目完成接管。
- 看到 `__NEXT_DATA__`、`/_next/static/chunks/` → Next.js；`next.config.js` 的 `rewrites` 与 `vercel.json` 同时生效，判定最终路由以 `x-matched-path` 为准。
- 看到可直接访问的部署详情页（`vercel.com/<team>/<proj>/deployments/<id>` 或 `app.netlify.com/sites/<s>/deploys/<id>`）→ 构建日志里的环境变量与命令输出已泄露，直接翻 log。
- 看到函数对 POST 返回 `405 Method Not Allowed` 且带 JSON body → 文件存在但方法不对，是函数枚举的强信号（静态站不会给 JSON 405）。
- 看到 `x-vercel-execution-region: iad1` / `hnd1` → 函数执行区，出网源 IP 属于该区的云厂商段，做 IP 白名单绕过时有用。

- 看到 `Set-Cookie: _vercel_jwt=...` → 该域启用了 Deployment Protection 的 JWT 通行证；JWT 的 payload 是 base64，解出来看 `aud`、`sub`、`exp` 即可判断保护类型。
- 看到函数响应既无 `x-vercel-cache` 也无 `age`，且 `cache-control: private, no-store` → 请求直达源函数，缓存层没参与，缓存投毒类思路不适用。
- 看到页面引用 `app.netlify.com`、`/.netlify/identity/`、`/.netlify/functions/` 任一 → 站点确认在 Netlify，且可能开了 Identity，JWT 鉴权面要单独测。

**看到 X → 下一步做什么**

- 有 URL 提交/预览入口 → 先判 Deployment Protection：未登录请求若 302 到 `vercel.com/sso-api` 并种下 `_vercel_sso_nonce` 说明开了 SSO；直接 200 说明完全公开，可以放心扫。
- rewrite 的 `destination` 是外部绝对 URL → 当开放代理测：把参数换成 `http://127.0.0.1:8080/`、`http://169.254.169.254/latest/meta-data/`，看函数是否用无校验的 `fetch` 转发。
- 拿到 `vercel.json` / `netlify.toml` / `_redirects` 原文 → 逐条枚举 `source`，那就是完整的内部路由清单，比 ffuf 快一个数量级。
- `package.json` 里有 `postinstall` / `prebuild` / `prepare` → 构建期任意命令执行；拿到仓库写权限或能改依赖版本即等于 CI 内 RCE。
- 看到 Netlify Identity 端点（`/.netlify/identity/token`、`/.netlify/identity/user`）→ 抓一个 JWT 解 `aud`/`exp`/`sub`，试改 `sub` 与 `app_metadata.roles` 看服务端是否只做签名校验。
- 根路径 404 但 `/.netlify/functions/` 有响应 → 放弃目录爆破，改枚举函数名（`<form>` action、`fetch('/.netlify/functions/` 的前端 chunk 里能直接抓）。
- 看到 `CNAME` 指向平台且已失效 → 立刻在平台创建同名 project/site 并绑定该域，这是最短的拿 shell 前缀/证书路线。

- 看到 `_vercel_jwt` → 先确认保护覆盖范围：分别请求 `/`、`/api/*`、`/static/*`；若只有 HTML 被拦，说明保护按路由配置，函数路径可能就是旁路。

**补测清单（按序执行，命中即止）**

1. `curl -sSI https://TARGET/` 记录 `server`、`x-vercel-*`、`x-nf-*`、`set-cookie` 全部头。
2. `curl -sS https://TARGET/vercel.json`、`/netlify.toml`、`/_redirects`、`/_headers`，以及 `/.netlify/functions/` 目录本身。
3. 请求一个随机路径，看是否 200 返回首页、是否带 `x-matched-path`，判断 rewrite 形态。
4. `dig +short CNAME TARGET` 与平台的 CNAME（`cname.vercel-dns.com`、`<site>.netlify.app`）比对，确认是否悬空。
5. `curl -sS -X POST https://TARGET/ -d '{}'`，用 405/415/500 的 JSON 差异确认函数存在。
6. 从 GitHub PR 页、`*.netlify.app` 证书 SAN、仓库 README 里收集预览域，逐个复测第 1 步。

## 核心知识点

### 请求生命周期与平台指纹

- Vercel 边缘先接 Anycast 请求，命中缓存打 `x-vercel-cache: HIT`，未命中转给 Function 并注入 `x-vercel-id`、`x-vercel-execution-region`、`x-vercel-ip-country`。
- 函数入口是仓库根 `api/*.js|ts`，默认导出 `handler(req, res)`；`vercel.json` 的 `functions` 段可覆盖 `memory`（128–3009 MB）与 `maxDuration`。
- 默认超时：Hobby 10 s、Pro 60 s（可上调至 300 s）；超时响应是 `504 FUNCTION_INVOCATION_TIMEOUT`，这个字符串能反推套餐。
- 请求体上限 4.5 MB，超限 `413 PAYLOAD_TOO_LARGE`；响应体同样 4.5 MB 上限（流式响应除外）。
- 环境变量分 Production / Preview / Development 三套；函数内可读 `VERCEL_ENV`（`production`/`preview`/`development`）、`VERCEL_URL`、`VERCEL_GIT_COMMIT_REF`。
- `vercel.json` 支持 `rewrites`（URL 不变、内部转发）、`redirects`（3xx 改地址）、`headers`、`cleanUrls`、`trailingSlash`；`routes` 是旧语法，与 `rewrites` 不可混用。
- `rewrites.destination` 允许写外部绝对 URL（如 `https://api.internal/`），等价于平台替你发一次服务端请求，这是最常见的 SSRF 桥。
- Next.js 项目里 `next.config.js` 的 `rewrites` 先生效，之后才轮到 `vercel.json`；`x-matched-path` 反映最终命中。
- 直接访问 `*.vercel.app` 时客户端可自带 `x-forwarded-for`，平台不会覆盖；只有经边缘转发才有可信的 `x-vercel-ip-*`。
- Edge Runtime（`export const config = { runtime: 'edge' }`）无 Node API，只有 Web 标准对象；Node 函数里 `child_process` 可用但文件系统除 `/tmp` 外只读。

```bash
curl -sSI https://target.vercel.app/anything | grep -Ei \
  '^(server|x-vercel|x-matched-path|x-forwarded|set-cookie|cache-control)'
curl -sS -X POST https://target.vercel.app/api/echo -H 'content-type: application/json' -d '{"a":1}'
dig +short CNAME target.example.com
```

### Netlify 的 _redirects 与 200 代理

- `_redirects` 每行语法：`from  to  [status][!][params]`，例如 `/api/*  https://backend.internal/:splat  200`。
- 状态 `200` 是 rewrite：浏览器地址栏不变，Netlify 服务端取目标并原样回传；`301/302/307` 是让浏览器自己跳。
- `to` 可以是外部绝对 URL，`200` 时代理在服务端发生，响应头里能拿到对方的 `content-type`，但 `set-cookie` 通常被过滤。
- 规则从上到下匹配，首条命中即止，所以 `/*  /index.html  200` 放最后会吃掉所有未定义路径，也让 404 探测失效。
- `_redirects` 与 `netlify.toml` 的 `[[redirects]]` 合并加载；两处都写时以实际响应行为为准，排查时两处都要看。
- 函数调用路径固定 `/.netlify/functions/<name>`；`[functions] directory` 只改源码目录，不改这个 URL。
- `_headers` 与 `[[headers]]` 控制响应头，CSP、`X-Frame-Options` 常在这里配；漏配就是 XSS 的入口。
- 构建期变量：`CONTEXT`（`production`/`deploy-preview`/`branch-deploy`）、`URL`、`DEPLOY_URL`、`DEPLOY_PRIME_URL`、`BRANCH`、`HEAD`。
- 同步函数 10 s 超时、后台函数 15 min；请求体上限 6 MB；函数冷启动后实例复用，模块级变量会跨请求存活。
- Netlify 的 404 页带 `Not Found - Request ID: xxxxx`，Vercel 的带 `DEPLOYMENT_NOT_FOUND`，这两个字符串是平台判定最快的证据。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 规则代理外部域 | 200 rewrite 指向 `https://...` | 换目标为内网地址，测服务端取回 |
| SPA 兜底 | 任意路径 200 且 body 是 index.html | 放弃状态码，改看 `x-matched-path`/响应长度 |
| 函数存在 | `POST /.netlify/functions/x` 返回 JSON 405 | 枚举函数名并读前端 chunk 里的调用点 |
| 保护开启 | 预览域 302 到平台 SSO | 转生产域或找带 `_vercel_sso_nonce` 的公开域 |
| 悬空域名 | 200 且 body 是平台 404 页 | 抢注同名 project 绑定该域 |

```toml
# netlify.toml 片段：200 rewrite 到外部，等价开放代理
[[redirects]]
  from = "/proxy/*"
  to = "https://backend.internal/:splat"
  status = 200
  force = true
```

### 环境变量、构建期与 secrets 边界

- 构建日志是最大泄露面：`npm install --verbose`、`env`、`set -x`、`echo $TOKEN` 都会原样写进可分享的 deploy log。
- Vercel 的 Preview 环境默认继承 Production 的键值，除非显式覆盖；因此预览域泄露 = 生产 secrets 泄露。
- Netlify 的普通变量会进日志，`netlify env:set KEY --secret` 标记的才会脱敏；很多项目没标。
- 构建期注入点：`package.json` 的 `preinstall`/`install`/`postinstall`/`prebuild`/`build`、`[build] command`、`netlify-plugin-*`、`.npmrc` 的 registry 覆盖。
- 依赖投毒：npm 默认执行包内 `postinstall`；把私有依赖名注册到公共 registry 即可在 CI 里执行代码。
- 拿到 `VERCEL_TOKEN` / `NETLIFY_AUTH_TOKEN` 后可直接 `vercel deploy --token` 覆盖站点、`netlify deploy --prod` 替换函数，等于控制面沦陷。
- 常见回显端点：`/api/debug`、`/api/env`、`/healthz`、`/__nextjs_original-stack-frame`，先枚举再谈利用。
- 函数里的 `process.env` 不包含平台注入的运行期密钥之外的仓库变量；但 `VERCEL_GIT_*`、`NEXT_PUBLIC_*` 一律可见（后者本就打包进前端）。
- 构建缓存（Vercel 的 `--force` 之外、Netlify 的 `cache: node_modules`）会把上一次的产物带进下一次构建，可造成"旧凭据仍生效"。

```bash
# 构建日志里高频泄露的变量名，抓 log 时直接 grep
grep -Eo '(NPM_TOKEN|NETLIFY_AUTH_TOKEN|VERCEL_TOKEN|DATABASE_URL|AWS_[A-Z_]+|STRIPE_[A-Z_]+)=' deploy.log
```

- `.env`、`.env.local`、`.env.production` 被提交进仓库时，`vercel env pull` / `netlify env:import` 会把值带进构建，仓库历史里能直接翻到。
- 构建日志按平台策略保留一段时间，删除项目不会立刻清掉历史部署页，旧日志仍是有效泄露源。
- 环境变量的键名通常不脱敏：拿到日志先 grep 键名，再在同一份构建输出里找 `echo`/`printenv` 打印的值。

### 预览部署与 Deployment Protection

- Vercel 预览域：`<project>-<hash>-<team>.vercel.app`（不可预测 hash）与 `<project>-git-<branch>-<team>.vercel.app`（分支名可猜）。
- Netlify 预览域：`deploy-preview-<pr>--<site>.netlify.app`、`<branch>--<site>.netlify.app`，PR 号是自增整数，可爆破。
- 保护三档：Vercel Authentication（团队 SSO）、Password Protection、Trusted IPs；Netlify 的密码保护属于付费能力，免费站默认全公开。
- fork PR 触发的构建通常不注入 secrets（平台侧限制），但 `workflow_run`、issue comment 触发的部署可能带 secrets，判据是看部署是否由内部成员操作。
- 枚举来源：GitHub PR 的 checks 里 `deployment_status` 的 `target_url`、PR 评论里 bot 贴的预览链接、证书透明度日志里的 `*.netlify.app` SAN。
- 预览域与生产域共享自定义父域时，`Domain=.example.com` 的 Cookie 会一起发送；纯 `*.vercel.app` 之间互不共享（公共后缀）。
- 保护开启时 `401`/`302` 到 SSO；关闭时直接 `200`，用 `curl -o /dev/null -w '%{http_code}'` 一次就能分类。
- 预览域常跳过 WAF 与鉴权中间件（团队为方便评审），是打内部接口的首选。

### 域名与 DNS 接管

- 判据：`dig +short CNAME sub.example.com` 指向 `cname.vercel-dns.com` 或 `<site>.netlify.app`，访问返回平台 404 页而不是站点。
- Vercel 绑定域需要 `_vercel` TXT 或 CNAME 校验；Netlify 需要 `NETLIFY` 记录与 `_netlify` TXT（或 CNAME 到 `<site>.netlify.app`）。
- 接管路径：在平台创建同名 project/site → 添加该域名 → 平台校验通过即接管，DNS 记录本来就在，无需域控。
- 接管后可用面：为父域签发证书（若域控可加 TXT）、设置 `Domain=.example.com` 的 Cookie 打父域、满足 CSP `'self'` 与 `frame-ancestors` 的白名单。
- CTF 里常见"项目已删、DNS 未删"，服务端还会保留 `*.vercel.app` 的旧部署，先查 Wayback 拿到旧部署 hash 再试直接访问。
- 检测盲区：部分平台 404 页由边缘返回，`CNAME` 解析正常但站点已解绑，只看 DNS 会误判为"正常解析"。

### 函数运行时边界

- 出网：Vercel/Netlify 函数默认允许访问任意公网，无需配置出口白名单；云元数据 `169.254.169.254` 在平台函数里通常不可达（非 EC2），但同 VPC/同 compose 的内网服务可达。
- 无状态：`/tmp` 可写（Vercel 512 MB），实例复用不保证，不能把状态存内存做鉴权。
- 冷启动 300–800 ms，并发上限 Hobby 约 10、Pro 约 1000；并发打满时排队，利用这一点可做时序侧信道。
- 日志：`console.log` 进平台日志并有速率截断，大量输出会丢；不要指望把 flag 打日志再翻页。
- Node 函数里 `child_process` 可用，文件系统除 `/tmp` 外只读；若目标代码对用户输入拼 `exec`，直接 RCE。
- Edge Runtime 无 `require`、无 `fs`、无 `eval`，WebAssembly 受限；SSTI 类漏洞在 Edge 上通常打不动。
- 函数与站点同源时，函数内 `fetch('/api/x')` 会重新进一次函数，形成自调用，可用于放大请求数。

- 边缘层对请求头总量与 URL 长度有上限，超限直接返回 `431`/`414`；模糊测试前先测边界，避免把"被截断"误判成"被过滤"。
- 流式响应（`res.write`）可绕过 4.5 MB 响应体上限，但 `maxDuration` 仍然生效，长流会在超时点被切断。
- 函数内 `fetch` 走运行时 DNS，`*.internal`、`*.svc.cluster.local` 这类名字在平台侧解析失败，只有同 VPC 自建函数才通。
- 并发实例之间不共享内存，用内存做 nonce 或锁会被并发击穿；需要原子性时只能依赖外部存储。
- 冷启动让首个请求慢 300–800 ms，做时间盲注时要把这段抖动算进基线，否则基线会被自己拉歪。

## 攻击链与解题流程

### Step 1

**目的**：确认平台与保护状态，决定是从生产域还是从预览域进。

**命令**：`curl -sS -D- -o /dev/null https://target/ ; dig +short CNAME target ; curl -sS -o /dev/null -w '%{http_code}\n' https://deploy-preview-1--site.netlify.app/`

**失败分支**：若头部无平台特征，退回看 `/.netlify/functions/`、`/api/` 与静态资源路径；若预览域 403/302，改从 GitHub PR 的 `target_url` 取新预览域，或直接用生产域的 `x-matched-path` 找内部路由。

### Step 2

**目的**：拿到部署配置与真实路由表，建立内部端点清单。

**命令**：`for p in vercel.json netlify.toml _redirects _headers package.json composer.json; do curl -sS -o "$p" -w "$p %{http_code}\n" "https://target/$p"; done`

**失败分支**：配置 404 时，从 `/_next/static/chunks/*.js`、`/static/js/*.js` 里 grep `/.netlify/functions/`、`/api/`、`rewrites` 关键字；再用 `x-matched-path` 对随机路径做差分推断内部前缀。

### Step 3

**目的**：定位可控的代理点（200 rewrite 或 rewrite 到外部域）并验证服务端请求能力。

**命令**：`curl -sS 'https://target/proxy?u=http://127.0.0.1:8080/' -H 'x-forwarded-for: 127.0.0.1'`，配合自建 `nc -lvnp 8080` 看是否回连。

**失败分支**：若无回连，改测 `https://target/api/fetch?url=`、`/image?src=`、`/preview?url=` 这类命名；再看响应时间差（内网开放端口 vs 关闭端口）做盲 SSRF 判定。

### Step 4

**目的**：从 SSRF/代理升级到 secrets 或代码执行——读环境变量接口、读构建日志、或触发构建期脚本。

**命令**：`curl -sS https://target/api/env ; curl -sS 'https://target/proxy?u=file:///tmp/..%2f..%2fproc/self/environ'`；能改仓库时提交 `postinstall` 脚本。

**失败分支**：`/api/env` 不存在时，翻构建日志（部署详情页）grep token；SSRF 只能读内网时，转打内网控制面（Redis、Docker socket、K8s API）而不是继续找文件读。

### Step 5

**目的**：用泄露的凭据接管站点或读 flag，并验证可复现。

**命令**：`VERCEL_TOKEN=xxx vercel ls ; VERCEL_TOKEN=xxx vercel deploy --prod`；或 `NETLIFY_AUTH_TOKEN=xxx netlify env:list --site <id>`。

**失败分支**：token 只读/过期时，退回改站点内容（部署一个新版本覆盖首页）或直接用 SSRF 读同网段的 flag 服务；两条都不通时，回到 Step 2 找未列入清单的函数名。

## 常见变体与绕过

- **200 rewrite 代理**：规则把外部 URL 的 200 状态内容原样回传；判据是响应 `content-type` 与站点其余页面不一致、且响应体带对端 `server` 头。
- **开放重定向**：`redirects` 允许目标取自查询参数（`/go?to=:to`）；判据是 302 的 `location` 随参数变化，可配合 OAuth 回调白名单绕过。
- **SPA 兜底掩盖**：`/* /index.html 200` 让所有路径 200；判据是任意随机路径 body 字节数与首页一致，此时 200 不代表资源存在。
- **悬空 CNAME 接管**：域名仍指向平台但项目删除；判据是 `dig` 正常、HTTP 返回平台 `DEPLOYMENT_NOT_FOUND`/`Not Found - Request ID`。
- **预览部署 secrets 泄露**：PR 预览域公开且继承生产变量；判据是预览域可直接 200 且 `/api/env` 回显非空 `VERCEL_ENV=preview`。
- **构建脚本投毒**：`postinstall` 在 CI 执行；判据是构建日志出现非预期 `curl`/`node -e` 输出，或构建时长异常增长。
- **依赖混淆**：把内部包名注册到公共 registry；判据是 `package.json` 里出现无 scope 的私有包名，且构建日志显示从 registry.npmjs.org 拉取。
- **头伪造绕过 IP 白名单**：函数信任 `x-forwarded-for` / `x-real-ip`；判据是带 `X-Forwarded-For: 127.0.0.1` 后 403 变 200。
- **缓存键投毒**：响应随 `x-vercel-*` 或 Cookie 变化但不在缓存键内；判据是 A 用户请求后 B 用户拿到 A 的内容（`x-vercel-cache: HIT` 且 body 含他人数据）。
- **Edge Middleware 归一化差异**：中间件用 `pathname` 判权、函数用原始 URI 取参；判据是 `/admin/../api/x`、`/%2e%2e/` 一类路径在两层得到不同结论。

- **前端 chunk 泄露端点**：`api` 调用路径被打包进 JS；判据是 `grep -oE '/api/[a-z0-9/_-]+' *.js | sort -u` 能直接列出端点，比字典爆破准。
- **旧部署别名仍在线**：`<project>-<hash>-<team>.vercel.app` 没跟着生产更新；判据是同一路径在两个域返回不同版本的 HTML 或 JS 文件名。
- **`_headers` 只覆盖 HTML**：静态资源与函数的响应头策略不一致；判据是 `curl -I /api/x` 没有 `content-security-policy` 而 `/` 有。

## 工具与脚本模板

- `curl -sSI URL`：只取响应头，`server`/`x-vercel-*`/`x-nf-*`/`set-cookie` 是平台判定的第一手证据。
- `dig +short CNAME 域名`、`dig +short TXT _vercel.域名`：域名接管前的必查项，TXT 存在说明仍绑定原项目。
- `vercel ls` / `vercel inspect <url>`：需 `VERCEL_TOKEN`，`inspect` 打印部署的构建日志与环境变量键名（值脱敏）。
- `vercel env ls` / `netlify env:list`：拿到 token 后直接列变量名，确认哪些是 secret。
- `netlify sites:list` / `netlify deploy --prod`：枚举站点与覆盖部署，接管闭环的最后一步。
- `httpx -tech-detect -title -status-code -u list.txt`：批量识别 Vercel/Netlify 站点与技术栈。
- `nuclei -t http/technologies/vercel-detect.yaml`：平台指纹与技术栈识别，避免手写正则。
- `ffuf -u https://target/.netlify/functions/FUZZ -w names.txt -mc all -fs 0`：函数名枚举，命中判定看状态码与长度双重差异。
- `gh pr view <n> --json statusCheckRollup`：从 PR 的 `target_url` 直接取预览域，比爆破准。
- `jq`：解析 `curl -s .../json` 类响应与 GitHub API 返回，构造后续请求。
- `curl --resolve host:443:IP`：绕过 DNS 直连指定边缘 IP，对比不同 PoP 的响应差异。
- `gau target.com` / Wayback：捞历史部署域与旧版 `vercel.json`，常能捡到已下线的代理规则。

```python
# 预览域枚举 + 保护状态判定（依赖：requests）
import requests
SITE = "acme.netlify.app"
for n in range(1, 60):
    url = f"https://deploy-preview-{n}--{SITE}/"
    try:
        r = requests.get(url, timeout=6, allow_redirects=False)
    except requests.RequestException:
        continue
    if r.status_code in (200, 401, 403, 302):
        print(n, r.status_code, r.headers.get("server"),
              r.headers.get("x-nf-request-id"), len(r.content))
```

- `vercel inspect <deployment-url> --logs`：打印构建与函数日志，需 `VERCEL_TOKEN`，比翻网页快得多。
- `netlify api listSiteDeploys --data '{"site_id":"<id>"}'`：直调 Netlify API 拿部署列表与日志链接，可脚本化枚举预览域。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 任意路径都 200，误判为"目录存在" | SPA fallback 规则兜底 | 改看响应长度/`x-matched-path`/`content-type` 三维判定 |
| 请求函数返回 404 就放弃 | 函数名与文件路径不同，且可能挂在 rewrite 后面 | 从前端 chunk、表单 action、`x-matched-path` 里取真实调用路径 |
| `curl` 拿到 302 就以为要登录 | Deployment Protection 的 SSO 跳转与普通登录页同形 | 看 `location` 是否含 `vercel.com/sso-api`、Cookie 是否种 `_vercel_sso_nonce` |
| SSRF 打 `169.254.169.254` 无回显 | 平台函数不在 EC2 元数据网络里，链路直接不通 | 换成同网段内网 IP/端口，或用响应时间差做盲测 |
| 构建日志里搜不到变量 | 变量被标记为 secret，平台脱敏 | 改搜变量名（键存在）与命令输出，键名本身通常不脱敏 |
| 预览域爆破全 404 | 站点已迁移到新域名，旧 `<site>.netlify.app` 解绑 | 从 GitHub PR/证书 SAN 取新域，或转打生产域 |
| rewrite 代理返回 502 | 目标不可达或平台禁止代理到内网保留段 | 换 `127.0.0.1` 的端口扫，或用 DNS 解析到内网的域名绕保留段判断 |

- 验证：只有响应头里同时出现平台标识与 `x-matched-path`/`x-nf-request-id`，才认定"平台路由已确认"，否则按普通反向代理处理。
- 验证：`dig` 的 CNAME 与 HTTP 404 页平台文案两件事同时成立，才认定"悬空可接管"，避免把正常解绑误判为可抢注。
- 验证：SSRF 必须有一次自建 listener 的回连记录（源 IP、时间戳），仅凭"响应变慢"不算打通。
- 验证：泄露的 token 要用 `vercel whoami` / `netlify status` 实际调用一次成功接口，才算凭据有效。
- 验证：构建期注入要看到 `postinstall` 产生的可观测副作用（回连或文件落地），而不是构建成功即认为执行。

## 进阶方向

- 复现"预览域继承生产变量"的最小实验：同一仓库建两个 environment，在 Preview 里不覆盖键值，确认函数读到的是生产值。
- 量化 Edge Cache 的缓存键：对同一 URL 分别改 `Accept-Encoding`、`Cookie`、`x-vercel-*`，记录 `x-vercel-cache` 与 `age`，画出真实键集合。
- 测 rewrite 对内网保留段的过滤边界：分别用 `127.0.0.1`、`10.0.0.1`、`[::1]`、解析到内网的公网域名，记录哪些被平台层拒绝。
- 研究 Netlify 200 代理的响应头过滤规则：`set-cookie`、`location`、`content-encoding` 是否透传，决定能否拿它做凭据注入。
- 对比 Vercel Edge Middleware 与 Node 函数对同一畸形路径（`..%2f`、`%2e%2e%2f`、多重斜杠）的归一化差异，找鉴权旁路。
- 构建期供应链：在隔离环境复现依赖混淆（私有包名 + 公共 registry），观察构建日志与产物差异。
- 域名接管的证书链：接管后申请 Let's Encrypt 证书，验证父域 Cookie 注入与 CSP `'self'` 绕过的实际可行性。

- 测多层 rewrite 下 `x-matched-path` 的取值，确认内层 rewrite 是否会覆盖外层的鉴权中间件，形成"鉴权看 A、取数看 B"的旁路。
- 比较预览域与自定义域的 Cookie 作用域，构造"预览域种 Cookie、父域接收"的实验，量化 Cookie 注入的实际影响面。

## 参考来源

- Vercel Project Configuration（`vercel.json` 全量字段）：https://vercel.com/docs/project-configuration （访问于 2026-12-13）
- Vercel Functions 运行时与限制：https://vercel.com/docs/functions （访问于 2026-12-13）
- Vercel 环境变量与 Preview 继承规则：https://vercel.com/docs/environment-variables （访问于 2026-12-13）
- Vercel Deployment Protection：https://vercel.com/docs/security/deployment-protection （访问于 2026-12-13）
- Netlify Redirects 与 200 rewrite/代理：https://docs.netlify.com/routing/redirects/rewrites-proxies/ （访问于 2026-12-13）
- Netlify 构建环境变量：https://docs.netlify.com/configure-builds/environment-variables/ （访问于 2026-12-13）
- Netlify Functions 概览与超时限制：https://docs.netlify.com/functions/overview/ （访问于 2026-12-13）
- Netlify 响应头配置：https://docs.netlify.com/routing/headers/ （访问于 2026-12-13）
