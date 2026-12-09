---
title: CTF Web - Serverless 与边缘函数攻击面
categories: ["web"]
topics:
  - Cloudflare Workers
  - AWS Lambda
  - 边缘函数
  - 云元数据 SSRF
signals:
  - 响应头含 cf-ray / x-amz-cf-id / x-vercel-id
  - 域名指向 workers.dev / vercel.app / netlify.app
  - 路由被 _redirects 或 vercel.json 重写
  - 应用无传统服务器指纹（无 Server 头或非常见值）
load_when: 目标疑似部署在边缘函数平台、需要判断执行模型与信任边界时加载本文
---

# CTF Web - Serverless 与边缘函数攻击面

> **适用版本**：Cloudflare Workers（workerd）、AWS Lambda（含 Function URL）、Vercel Edge、Deno Deploy / Netlify Functions
> **最后更新**：2026-12-08
> **覆盖**：执行模型差异、SSRF 与元数据、env 泄露、路由重写、缓存投毒、信任头伪造
> **参考**：见文末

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

边缘函数与传统服务器的关键差异不在语言，而在**执行模型**：没有常驻进程，请求落到某个 V8 isolate（Workers / Deno Deploy / Vercel Edge）或某个可复用的容器沙箱（Lambda / Netlify Functions）。因此传统思路里的"找守护进程、找本地文件、找内网服务"大多失效，取而代之的是三类新面：**isolate 跨请求状态**、**绑定对象（binding）与 env**、**平台注入的信任头与缓存层**。判断准确平台是全部后续步骤的前提，因为 SSRF 能不能打元数据、缓存能不能被投毒，完全由平台拓扑决定。

| 响应特征 | 推断 |
| --- | --- |
| `cf-ray: <hex>-<colo>` + `server: cloudflare` | Cloudflare 前置，源站可能藏在后面，也可能就是 Workers |
| 仅有 `cf-ray`，无 `server`、无源站指纹，错误页出现 1101 / 1016 | 大概率是 Cloudflare Workers 本体 |
| `x-amz-cf-id` / `x-amz-cf-pop` | Amazon CloudFront，可能是 Lambda@Edge 或 S3 源 |
| `x-amzn-requestid` + `x-amzn-trace-id` | 直接命中 API Gateway / Lambda Function URL |
| `x-vercel-id` / `x-vercel-cache` / `server: vercel` | Vercel（含 Edge Function / Serverless Function） |
| `x-nf-request-id` / `server: Netlify` | Netlify，函数底层通常是 AWS Lambda |
| 无 `Server` 头或 `Server: deno` + `x-deno-*` | Deno Deploy（Deploy 的响应头随项目配置变化，需结合 CNAME） |
| 域名 CNAME 到 `*.workers.dev` / `*.vercel.app` / `*.netlify.app` | 平台默认域，几乎可直接确认执行模型 |

补充判据：`/_redirects`、`/vercel.json`、`/netlify.toml`、`/.well-known/` 下的平台文件若能读到，等于自曝；`OPTIONS *` 返回的 `Allow` 里出现平台特有的 `access-control-allow-origin: *` 与异常 `vary` 也值得记录。

Triage 的推荐顺序（每步只为缩小下一步的搜索空间）：

1. **先看头**：`cf-ray` / `x-vercel-id` / `x-amzn-requestid` / `x-nf-request-id` 四选一，基本锁定平台。
2. **再看 DNS**：`dig +short` 与 `dig CNAME` 一起跑；CNAME 到平台默认域是最强证据，被 flattening 吃掉时看 `NS` 与证书 SAN。
3. **再看路由行为**：请求一个不存在的深层路径，观察 404 页面是谁吐的——平台默认 404 还是应用 404，能区分"边缘函数在跑"与"边缘只是代理"。
4. **再看错误页**：故意触发 5xx（超长 URL、非法头），Workers 会吐 1101/1016/1020，Vercel 吐 `FUNCTION_INVOCATION_FAILED`，Lambda 吐 `Internal Server Error` 加 `x-amzn-errortype`。
5. **最后看构建产物**：`/_next/static/`、`/assets/` 里的 chunk 命名与 sourcemap 注释能反推框架与部署方式（`output: 'export'` 还是 serverless）。

一个容易忽略的点：同一域名可能同时存在**静态资源走 CDN、API 走函数**的混合拓扑。不要因为首页拿到 `server: nginx` 就断定没有边缘函数，去敲 `/api/*`、`/_next/data/*`、`/api/og` 这类路径再判一次。

## 核心知识点

### Cloudflare Workers 执行模型

- 运行在 **V8 isolate**（workerd），不是 Node、不是容器，所以 `fs` / `net` / `child_process` 默认不存在，需要 `nodejs_compat` 兼容标志才有一部分 shim。
- 能力通过 **bindings** 注入：`env.KV`、`env.R2`、`env.DB`（D1）、`env.QUEUE`、Durable Object namespace。bindings 不是网络可达的服务，而是平台 RPC。
- `wrangler.toml` 的 `[vars]` 是**明文**、随代码分发；`wrangler secret put` 写入的 secret 才是加密的，只在运行时通过 `env` 暴露。CTF 里常见把两者混用。
- `ctx.waitUntil(promise)` 让响应返回后继续执行（日志、写 KV），但**不会**延长 isolate 生命周期太久。
- **模块级变量跨请求复用**：同一个 isolate 会处理多个请求，顶层 `let cache = {}` / `const map = new Map()` 在请求间保留。这是状态泄漏、原型污染、越权缓存的最主要来源。
- 错误页有稳定签名：1101 是 Worker 抛异常，1016 是源站 DNS 失败，1020 是防火墙拦截；拿到 1101 说明代码在跑且未捕获异常，是判断"是不是 Workers"的强证据。

一个最小 Worker 的形态决定了攻击面长什么样：

```js
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/proxy") {
      // 危险点：直接把用户参数交给 fetch
      const target = url.searchParams.get("u");
      return fetch(target);
    }
    // 危险点：模块级缓存跨请求复用
    ctx.waitUntil(logSomething(env, request));
    return new Response(JSON.stringify({ ok: true }));
  },
};
```

判断"是不是 isolate"的实战信号：

- `fetch` 的行为差异：Workers 的 `fetch` 默认跟随重定向（可配 `redirect: "manual"`），且**不支持** `file://`、`gopher://`、`dict://`，打 SSRF 时不要浪费时间在这些 scheme 上。
- `Date` / 随机数在 isolate 内是共享的，没有独立进程时钟；`performance.now()` 分辨率被故意降低（Spectre 缓解），做时间盲注时精度很差。
- CPU 时间有硬限制（免费档 10ms、付费档可调），死循环会被 1102 掐断；有时"超时"本身就是判断平台的信号。
- 没有 `process`，除非开了 `nodejs_compat`；即便开了，`process.env` 也只有你显式声明的 `vars` / secrets，不会带宿主机环境。

### Deno Deploy 与 Netlify Functions

- Deno Deploy 跑在 V8 isolate 上，API 面更接近浏览器（`fetch`、`caches`、`Deno.env.get`），有 `Deno.kv` 与 `Deno.cron`。默认域 `*.deno.dev`，响应头常见 `server: deno`，但这个头可被项目覆盖，不能单靠它。
- Netlify Functions 底层是 AWS Lambda，所以**能**看到 Lambda 的环境变量与 `/tmp` 语义；`netlify.toml` 的 `[functions]` 段与 `_redirects` 一起决定路由。Netlify Edge Functions 则跑在 Deno 上，两者信任边界完全不同——同一个站点可能两种都有，要看具体路径的响应头。
- 这三家（Workers / Deno Deploy / Vercel Edge）共同点：**无 VPC**，SSRF 打不到云元数据；不同点在 env 读取方式与缓存 API 名字。

### AWS Lambda 与 Function URL

- Handler 签名是 `handler(event, context)`；`event` 是 API Gateway / Function URL 的代理事件（含 `headers`、`requestContext`、`body`、`isBase64Encoded`），`context` 含 `functionName`、`awsRequestId`、`getRemainingTimeInMillis()`。
- **Function URL** 有两种认证：`AuthType: NONE`（公网匿名可调，最常被打）与 `AuthType: AWS_IAM`（SigV4 签名，缺签名返回 403 而不是 401）。
- 控制面 API：`/2015-03-31/functions/<name>/invocations`，拿到 `lambda:InvokeFunction` 权限即可直接调，绕过 Function URL 的路由与鉴权。
- **Lambda@Edge** 绑定四种事件：`viewer-request`、`origin-request`、`viewer-response`、`origin-response`；只有 `viewer-*` 能看到客户端原始头，`origin-*` 看到的是 CloudFront 改写后的。
- 保留环境变量不能自定义：`AWS_LAMBDA_FUNCTION_NAME`、`AWS_LAMBDA_FUNCTION_VERSION`、`AWS_REGION`、`AWS_LAMBDA_LOG_GROUP_NAME`、`AWS_LAMBDA_LOG_STREAM_NAME`。运行时还会注入临时凭据 `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`——`env` 一旦被模板渲染或 `/proc/self/environ` 读到就是直接接管。
- `/tmp` 上限 512MB，**同一个 execution environment 内跨调用保留**；冷启动换环境则清空。CTF 常考"上一次请求写文件、下一次请求读出来"。

代理事件的结构值得背下来，因为几乎所有 Lambda 题的入口都在这里：

```json
{
  "version": "2.0",
  "routeKey": "$default",
  "rawPath": "/admin",
  "rawQueryString": "debug=1",
  "headers": { "x-forwarded-for": "1.2.3.4", "host": "abc.lambda-url.us-east-1.on.aws" },
  "requestContext": {
    "http": { "method": "GET", "sourceIp": "1.2.3.4", "userAgent": "curl/8.4.0" },
    "authorizer": { "iam": { "userId": "...", "callerId": "..." } }
  },
  "isBase64Encoded": false
}
```

要点：

- `rawPath` 与 `requestContext.http.path` 可能不一致（有 stage / basePath 时），鉴权若用前者、路由若用后者，就是经典的路径混淆。
- Function URL 的 `AuthType: AWS_IAM` 下，认证失败返回 **403**，`x-amzn-errortype` 会写明 `AccessDeniedException`；很多人误以为路径不存在。
- `requestContext.authorizer.iam.callerId` 是调用方 ARN，若应用把它当身份用，而 Function URL 是 `NONE`，这个字段可以被伪造或为空。
- 事件里 `headers` 的键一律小写；应用若按大小写敏感去取 `Authorization`，会取不到而走"未登录"分支——这本身可能就是绕过点。

### 云元数据与出口限制

- AWS IMDS：`http://169.254.169.254/latest/meta-data/`。IMDSv1 直接 GET；IMDSv2 必须 **PUT 拿 token 再 GET**：
  - `PUT /latest/api/token`，头 `X-aws-ec2-metadata-token-ttl-seconds: 21600`
  - `GET /latest/meta-data/iam/security-credentials/<role>`，头 `X-aws-ec2-metadata-token: <token>`
- GCP：`http://metadata.google.internal/computeMetadata/v1/`，必须带 `Metadata-Flavor: Google`。
- Azure：`http://169.254.169.254/metadata/instance?api-version=2021-02-01`，必须带 `Metadata: true`。
- 阿里云：`http://100.100.100.200/latest/meta-data/`，无强制自定义头，最容易被打。
- **关键判断**：边缘函数（Workers / Vercel Edge / Deno Deploy）跑在平台共享网络里，通常**出不去也进不了 VPC**，打 `169.254.169.254` 只会拿到平台自己的东西或超时；只有部署在 VPC 内、绑定 ENI 的 Lambda / EC2 / ECS 才可能真正读到实例角色凭据。看到 SSRF 先问"这个函数有没有 VPC 配置"，再决定值不值得花时间。

### 路由重写与信任头

- Netlify：`_redirects` 支持 `*` splat 与 `:param` 占位，`/api/* /.netlify/functions/:splat 200` 是标准写法；`_headers` 控制响应头。splat 拼接不当可造成路径穿越或把内部路径暴露成公开路径。
- Vercel：`vercel.json` 的 `rewrites` / `redirects` / `headers`（旧字段 `routes` 已弱化）。rewrite 是**内部代理**，浏览器 URL 不变，源站看到的是目标路径；这就是"看起来是静态站、实际打到函数"的原因。
- Next.js：`next.config.js` 的 `rewrites()` 与 `basePath`，`basePath` 不改变 API 路由的内部匹配，容易出现"外部前缀被剥掉"的鉴权绕过。
- 信任头：源站应当只信平台注入的头。`CF-Connecting-IP` 由 Cloudflare 覆盖写入；`True-Client-IP` 仅 Enterprise；`X-Forwarded-For` 是链，最左值客户端可伪造，最右值才由最近一跳写入。`X-Forwarded-Host` 若被应用用来拼绝对 URL，就是 host 头注入 → 密码重置链接劫持 / 缓存投毒。

## 攻击链与解题流程

### Step 1：识别平台与执行模型

> **目的**：确定是 isolate 还是容器、有没有 VPC
> **命令**：`curl -sI https://target` 看 `cf-ray` / `x-vercel-id` / `x-amzn-requestid`；`dig target +short` 看 CNAME 指向
> **失败分支**：若头被源站覆盖，用错误页模板特征（Workers 的 1101 / 1016 错误码页）判断；仍不明就看静态资源域名与 CSP 里的第三方域

### Step 2：找 SSRF 入口

> **目的**：定位任何"用户可控 URL"进入 `fetch()` / `axios()` / 图片代理 / webhook 的位置
> **命令**：在泄露的 bundle / sourcemap 里 `grep -R "fetch("`；对每个参数试 `http://example.com` 与 `file:///etc/passwd`
> **失败分支**：Workers 的 `fetch` 不支持 `file://` / `gopher://`，只支持 http(s) 与部分 scheme，遇阻就转 `http://169.254.169.254` 探测

### Step 3：判断能否出网 / 进内网

> **目的**：区分"只允许平台白名单出口"与"可打内网"
> **命令**：让 SSRF 访问 `http://169.254.169.254/latest/meta-data/`、`http://100.100.100.200/latest/meta-data/`、`http://metadata.google.internal/`，比较响应时间与错误文案
> **失败分支**：全超时说明出口被限或不在 VPC；此时改打平台内部服务（如 `http://localhost:8787` 的 workerd inspector）

### Step 4：读 env / 读绑定

> **目的**：把执行环境里的凭据与 binding 名称拿到手
> **命令**：找模板注入、`JSON.stringify(env)` 回显、`process.env` 泄漏、错误堆栈；Workers 里试 `env` 被 `Object.keys` 枚举
> **失败分支**：拿不到 `env` 就转向 binding 侧信道——KV key 枚举、R2 桶列举、D1 的 `sqlite_master`

### Step 5：利用缓存与路由

> **目的**：把一次性读变成可重复读，或跨用户命中他人响应
> **命令**：`curl -s -H "X-Forwarded-Host: evil" https://target/` 后立刻不带头发一次，看是否命中同一缓存对象；检查 `cf-cache-status` / `x-vercel-cache` 的 `HIT`
> **失败分支**：`Vary` 覆盖了你注入的头则不可投毒，转 `caches.default.put` 的显式写入点或 `stale-while-revalidate` 窗口

### Step 6：提权 / 横向

> **目的**：从函数身份扩到云账号
> **命令**：拿到临时凭据后 `aws sts get-caller-identity`，再 `aws s3 ls` / `aws lambda list-functions` 验证权限边界
> **失败分支**：只有 `lambda:InvokeFunction` 时直接调高权限函数，别在低权限身份上死磕

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| `fetch(userInput)` 直连 SSRF | 代码把参数原样传给 `fetch` | 打元数据、打内网、打 `localhost` 管理口 | Workers 只支持 http(s)，但足够打 IMDS |
| `caches.default` 跨用户投毒 | 缓存键只含 URL，响应却依赖头 / Cookie | 首次请求塞入恶意响应，后续用户命中 | 缓存按 colo 分布，需多打几次 |
| isolate 复用导致原型污染 | 模块级对象被用户 JSON 合并 | `Object.assign(shared, body)` 污染后续请求 | 同一 isolate 才生效，需保持连接 |
| `env` 被模板渲染 | 错误页 / 调试页直接输出 `env` | 读 `SECRET`、`KV`、`DB` 连接串 | CTF 最常见的一击必杀 |
| `_redirects` splat 路径穿越 | `/:splat` 直接拼到内部路径 | `..%2f` 或双斜杠跳出前缀 | Netlify 会规范化，需试编码变体 |
| `X-Forwarded-Host` 影响绝对 URL | 应用用 Host 拼重置链接 / 回调 | 投毒密码重置、OAuth redirect_uri | 配合缓存可放大 |
| Function URL `AuthType: NONE` 直调 | 函数配置为匿名 | 绕过前端路由直接打后端逻辑 | 常见于"内部"管理接口 |
| `/tmp` 跨调用残留 | 同一 execution environment 复用 | 上一次写、下一次读，跨用户串数据 | 冷启动即失效，需控温 |
| Lambda@Edge viewer 头伪造 | 源站只信 CloudFront 注入头 | 直接打源站并自造 `CloudFront-Viewer-*` | 需先找到源站真实地址 |
| Durable Object 单例串号 | 用可预测 name 取 stub | 猜测他人 DO 的 name 读其状态 | name 常来自用户 ID |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| `curl` | 8.x | 看响应头、发自定义 `X-Forwarded-*`、构造 IMDSv2 PUT/GET |
| `dig` | BIND 9.x | 查 CNAME 链，识别 `workers.dev` / `vercel.app` |
| `wrangler` | 3.x | 本地复现 Workers、`wrangler dev` 起 workerd、看 binding 名 |
| `awscli` | 2.x | `sts get-caller-identity`、`lambda invoke`、`s3 ls` 验证凭据权限 |
| `nuclei` | 3.x | 跑 `cloud/` 与 `ssrf` 模板做批量指纹与元数据探测 |
| `jq` | 1.7 | 解析 IMDS 返回的 JSON 凭据、切 `AccessKeyId` |
| `httpx` | 1.x | 批量拉头，按 `cf-ray` / `x-vercel-id` 分类目标 |

### 脚本 1：平台指纹判定（按响应头与错误页打分）

```python
import re
import requests

RULES = [
    ("cloudflare-workers", lambda h, b: "cf-ray" in h and "server" not in h, 3),
    ("cloudflare", lambda h, b: "cf-ray" in h, 2),
    ("cloudfront-lambda-edge", lambda h, b: "x-amz-cf-id" in h, 3),
    ("lambda-url", lambda h, b: "x-amzn-requestid" in h, 2),
    ("vercel", lambda h, b: "x-vercel-id" in h or h.get("server") == "vercel", 3),
    ("netlify", lambda h, b: "x-nf-request-id" in h, 3),
    ("deno-deploy", lambda h, b: h.get("server") == "deno", 2),
    ("workers-error-page", lambda h, b: bool(re.search(r"Error 1101|Error 1016", b or "")), 3),
]

def fingerprint(url: str) -> list[tuple[str, int]]:
    try:
        r = requests.get(url, timeout=8, allow_redirects=True)
    except requests.RequestException as exc:
        return [("unreachable", 0)]
    headers = {k.lower(): v for k, v in r.headers.items()}
    body = r.text[:4000]
    hits = [(name, score) for name, test, score in RULES if test(headers, body)]
    hits.sort(key=lambda item: item[1], reverse=True)
    return hits or [("unknown", 0)]

if __name__ == "__main__":
    import sys
    for name, score in fingerprint(sys.argv[1]):
        print(f"{score:>2}  {name}")
```

### 脚本 2：IMDSv2 取角色凭据（先 PUT 拿 token 再 GET）

```bash
BASE=http://169.254.169.254

TOKEN=$(curl -s -X PUT "$BASE/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")

ROLE=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
  "$BASE/latest/meta-data/iam/security-credentials/")

curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
  "$BASE/latest/meta-data/iam/security-credentials/$ROLE" | jq .

# 拿到 AccessKeyId / SecretAccessKey / Token 后：
# AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=... \
#   aws sts get-caller-identity
```

> 若目标是 GCP，把 `PUT` 换成 `curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`；Azure 换成 `curl -H "Metadata: true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"`。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `cf-ray` 当成源站特征 | 以为源站是 Cloudflare，实际只是 CDN 前置 | `dig` 看 CNAME，再对比 `server` 与错误页模板 |
| `workers.dev` 的 CNAME 被 flattening 隐藏 | `dig` 只见 A 记录，看不到平台域 | 查 `NS` / `SOA`，或看 TLS 证书 SAN |
| isolate 复用 ≠ 一定有状态泄漏 | 打了两次没串数据就下结论 | 保持长连接连打同 colo，观察模块级变量是否累积 |
| Function URL 的 IAM 认证返回 403 | 误判为"路径不存在" | 缺 `Authorization` 时 403 且带 `x-amzn-errortype`，补 SigV4 后应 200 |
| `/tmp` 残留需同一 execution environment | 换请求就读不到 | 用同一连接、短时间连打，或看 `AWS_LAMBDA_LOG_STREAM_NAME` 是否相同 |
| Workers 的 `fetch` 不支持 `file://` | 试 `file:///etc/passwd` 直接抛错 | 改用 `http://` 探测，或找 `env.ASSETS` 绑定读静态资源 |
| 缓存投毒按 colo 生效 | 打一次没命中就放弃 | 循环 10 次以上，观察 `cf-cache-status` 由 `MISS` 转 `HIT` |
| `X-Forwarded-For` 取错端 | 取最左值，始终是攻击者自己 | 取最右一跳，或改看 `CF-Connecting-IP` |
| 认为边缘函数能打元数据 | 一直超时 | 先确认是否有 VPC 绑定；边缘平台默认无 VPC 出口 |
| Netlify `_redirects` 顺序敏感 | 规则不生效 | 首条匹配即停，把具体规则放通配之前 |

## 进阶方向

- **workerd 本地复现**：用 `wrangler dev` 起同版本 runtime，把目标 bundle 塞进去调试，观察 binding 与 isolate 行为，比黑盒猜快得多。
- **缓存键构造**：系统研究 `Vary`、`Cache-Control`、`CDN-Cache-Control` 的组合，找"响应随头变化但键不含头"的缝隙。
- **CloudFront 源站发现**：`x-amz-cf-id` 只说明经过 CloudFront，源站常靠历史 DNS、证书透明日志、错误页差异挖出来。
- **IAM 权限枚举**：拿到临时凭据后用 `enumerate-iam` 类思路逐 API 试探，重点看 `lambda:InvokeFunction`、`iam:PassRole`、`s3:GetObject`。
- **边缘侧信道**：`ctx.waitUntil` 与 timing 差异可做盲 SSRF 的布尔/时间外带，尤其在没有回显的模板注入里。

## 参考来源

1. [Cloudflare Workers documentation](https://developers.cloudflare.com/workers/) — 访问于 2026-12-08
2. [Cloudflare Workers Runtime APIs - Bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/) — 访问于 2026-12-08
3. [AWS Lambda function URLs](https://docs.aws.amazon.com/lambda/latest/dg/lambda-urls.html) — 访问于 2026-12-08
4. [Amazon EC2 instance metadata service (IMDS)](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html) — 访问于 2026-12-08
5. [Use IMDSv2 - instance metadata v2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html) — 访问于 2026-12-08
6. [Vercel Rewrites](https://vercel.com/docs/rewrites) — 访问于 2026-12-08
7. [Deno Deploy documentation](https://docs.deno.com/deploy/) — 访问于 2026-12-08
8. [MDN - Cache-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control) — 访问于 2026-12-08
