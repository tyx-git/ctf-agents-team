---
title: "CTF Web - Traefik 路由与中间件漏洞"
categories: ["web"]
topics:
  - "路由规则语法与优先级判定"
  - "中间件链与执行顺序"
  - "API/Dashboard 暴露与凭据提取"
  - "ForwardAuth 与路径规范化绕过"
  - "ACME 证书材料与默认证书"
  - "v2 与 v3 的配置差异"
signals:
  - "404 响应体是纯文本 404 page not found 且无 Server 头"
  - "/api/version 返回含 Version 与 Codename 的 JSON"
  - "/dashboard/ 返回 Traefik 控制台 HTML"
  - "/.well-known/acme-challenge/ 路径被单独路由"
  - "TLS 证书 subject 为 CN = TRAEFIK DEFAULT CERT"
  - "响应头出现 X-Forwarded-Proto / X-Forwarded-Uri"
  - "/api/rawdata 返回含 routers/services/middlewares 的 JSON"
  - "访问根路径 302 到 /dashboard/"
load_when: "目标出现上述信号、需要枚举 Traefik 路由或绕过其鉴权中间件时加载本文"
---

# CTF Web - Traefik 路由与中间件漏洞

> **适用版本**：Traefik v2.0–v2.11、v3.0–v3.x；`api.insecure` 暴露的 dashboard 端口为 8080；中间件名在 v2→v3 有重命名
> **最后更新**：2026-12-13
> **覆盖**：路由规则与优先级、中间件链顺序、API/rawdata 情报提取、ForwardAuth 绕过、路径规范化测试法、ACME 与默认证书
> **参考**：traefik.io 官方文档（routers、middlewares、API、ACME）、traefik/traefik 仓库与安全公告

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

Traefik 在 CTF 里几乎是「Go 系反代的默认答案」：没有 `Server` 头、404 是纯文本、配置全在标签或 CRD 里。真正的攻击面不在它本身的 CVE，而在**路由与中间件怎么配的**。

**判据（看到 X 说明 Y）**

1. 未知路径返回 `404 page not found`（纯文本、无 HTML 包裹）→ Go `http.NotFound` 的默认输出，Traefik、Caddy、多数 Go 反代都会有，需要下一步区分。
2. 同时没有 `Server` 头、且响应头很「干净」（只有 `Date`/`Content-Length`/`Content-Type`）→ 更像 Traefik 而非 Caddy（Caddy 会带 `Server: Caddy`）。
3. `/api/version` 返回 `{"Version":"2.10.4","Codename":"saint_michel"}` 这类 JSON → API 开启，直接拿到精确版本。
4. `/dashboard/` 返回带 Traefik 前端资源的 HTML → dashboard 开启，通常意味着 `api.dashboard: true`。
5. 根路径 302 到 `/dashboard/` → 默认路由被配成跳转，说明这是专门暴露出来的管理入口。
6. `/.well-known/acme-challenge/<token>` 被路由且返回 404/200 而非通用 404 → 该入口启用了 ACME HTTP-01，说明有 TLS 与证书管理。
7. TLS 握手证书 `subject=CN = TRAEFIK DEFAULT CERT` → 没有配置真实证书，用的是 Traefik 内置默认自签证书，可作为强指纹。
8. `/api/rawdata` 返回 `{"routers": {...}, "middlewares": {...}, "services": {...}}` → 整个动态配置全泄露，等价于拿到内部服务清单。
9. 响应里出现 `X-Forwarded-Proto`、`X-Forwarded-Uri`、`X-Forwarded-Host` 且值是客户端可控的 → 可能是 ForwardAuth 或 Headers 中间件，注意 `trustForwardHeader`。
10. Host 头改成不存在的域名仍返回应用页面 → 路由规则里有兜底 `PathPrefix(/)` 或 `HostRegexp`，可直接拿来打内网服务。
11. 请求带 `?X-Forwarded-For=` 且访问控制按 IP 放行 → `ipStrategy.depth` 配置不当，IP 白名单可伪造。
12. `/api/http/middlewares` 里出现 `basicAuth.users` 数组 → htpasswd 哈希泄露，可离线爆破。

**决策（看到 X → 下一步做什么）**

- `/api/version` 可达 → 先记版本，再去 `/api/rawdata` 拉全量路由，不要盲扫路径。
- dashboard 200 但 `/api/rawdata` 401 → 是 API 与 dashboard 分离鉴权，改从 dashboard 的静态资源与 XHR 里找已缓存的配置。
- 拿到 rawdata → 找出 `middlewares` 为空的 router，那些就是无鉴权入口。
- 有 `forwardAuth` → 先测 `trustForwardHeader` 与路径变体，两条都比爆破快。
- 有 `IPAllowList` → 测 `X-Forwarded-For` 与 `depth`，再看是否能用 `X-Real-IP`。
- 只有默认证书 → 说明没配 ACME 或 ACME 失败，可以尝试从 `acme.json` 泄露点找材料。
- 路由按 Host 匹配且存在通配 → 改 Host 打内部服务，或利用 `HostRegexp` 的正则回溯。
- 所有入口都要鉴权 → 检查是否有 `StripPrefix` 在鉴权之前，顺序错误就是绕过点。

**补测清单（按序执行，命中即止）**

1. `curl -sI http://t/`，看是否有 `Server`、`X-Forwarded-*`、`Location`。
2. `curl -s http://t/api/version`，确认 API 开启与版本。
3. `curl -s http://t:8080/dashboard/ -o /dev/null -w '%{http_code}'`，测默认 traefik 入口。
4. `curl -s http://t/api/rawdata -o raw.json`，能拿到就离线分析。
5. `openssl s_client -connect t:443 -servername t </dev/null | openssl x509 -noout -subject`，看是否默认证书。
6. 用 4 组路径变体（`/admin/../api`、`//admin`、`/admin%2fapi`、`/admin;.css`）测同一受保护资源。
7. 改 Host 为一个不存在的域名，看是否仍返回应用（兜底路由）。

## 核心知识点

### 路由规则：匹配器与优先级

- 规则语法是 `Host(...)`、`Path(...)`、`PathPrefix(...)`、`Method(...)`、`Headers(...)`、`Query(...)`、`ClientIP(...)`，用 `&&`/`||` 组合。
- `Path` 是**精确**匹配，`PathPrefix` 是前缀匹配；拼错成 `Path(/api)` 会让 `/api/x` 落到别的 router。
- `HostRegexp` 在 v2 用 Go 正则，v3 改为 `HostRegexp(`^.+\\.example\\.com$`)` 这种写法，跨版本复制会静默失效。
- 优先级默认等于**规则字符串长度**，越长越优先；多路由重叠时，短规则可能把请求抢走或永远不命中。
- 显式 `priority` 会覆盖默认值；配置里写了 `priority=1` 的路由在重叠时总是最后被选中。
- 路由必须挂 `entryPoints`（v2 可省略，视为全部入口；v3 对未声明入口的路由更严格），这决定了它监听 80 还是 443。
- `Host` 匹配是大小写不敏感、忽略默认端口的；`Host: ADMIN.example.com` 与 `admin.example.com` 等价，但 `Host: admin.example.com.`（尾点）在部分版本不等价。
- TLS 路由要求 `tls` 段存在，否则 443 上会直接回默认证书而不是路由到后端。

| 匹配器 | 语义 | 常见误配 |
| --- | --- | --- |
| `Host` | 精确主机名 | 漏配 `www.` 变体，形成兜底缺口 |
| `Path` | 完整路径相等 | 误当前缀用，子路径落到别处 |
| `PathPrefix` | 前缀匹配 | 与鉴权中间件顺序错位，形成绕过 |
| `HostRegexp` | 正则匹配 | v2/v3 语法不兼容，升级后失效 |
| `Method` | HTTP 方法 | 只挡 `GET`，`HEAD`/`POST` 仍可达 |
| `Headers` | 请求头键值 | 可被同名外部头污染 |
| `Query` | 查询参数 | 大小写/编码差异导致匹配漏 |
| `ClientIP` | 来源 IP | 依赖 `X-Forwarded-For`，可伪造 |

```bash
# 从 rawdata 里列出「规则 + 中间件」，重点找 middlewares 为空的入口
curl -s http://t:8080/api/rawdata -o raw.json
jq -r '.routers[] | [.name, .rule, (.middlewares // [] | join(","))] | @tsv' raw.json
```

### 中间件链与执行顺序

- 中间件按 `routers[].middlewares` 数组的**声明顺序**执行，鉴权类应放在最前，`StripPrefix`/`ReplacePath` 应放在其后。
- 常见错误：`stripPrefix` 在 `forwardAuth` 之前 → 鉴权服务看到的是被剥掉前缀的路径，只要它对「剥后路径」放行就会被绕过。
- `Chain` 中间件用于复用一组中间件，链内顺序同样重要，链外再包一层会再改变顺序。
- `Headers` 可以增删请求/响应头；`customRequestHeaders` 能覆盖 `X-Forwarded-For`，有时反而帮倒忙（把真实来源冲掉）。
- `IPAllowList`（v3，v2 叫 `IPWhiteList`）依赖 `ipStrategy.depth`，depth 越深越容易被伪造的 `X-Forwarded-For` 打穿。
- `RateLimit` 的 `sourceCriterion.requestHeaderName` 若取自可控头（如 `X-Api-Key`），换头即换桶，限流形同虚设。
- `RedirectRegex`/`RedirectScheme` 用 `Host` 拼接跳转地址，Host 可控时就是开放重定向。
- `Errors` 中间件把 5xx 转发到另一个服务，若该服务可读本地文件或返回内部信息，是额外泄露面。
- 中间件配置错误不会让请求失败，只会静默不生效——这是「鉴权突然消失」类题目的常见根因。

### API 与 Dashboard：信息最全的入口

- `api.dashboard: true` 开启 `/dashboard/`，`api.insecure: true` 把它挂到 `:8080` 的 `traefik` 入口，无需任何鉴权。
- `api: {}` 只开 API 不开 dashboard 时，`/api/*` 仍可用，`/dashboard/` 会 404。
- `/api/rawdata` 是 v2 的全量视图（routers/services/middlewares/tcp/udp），`/api/http/routers` 等是细分视图。
- `/api/version` 返回编译版本、`Codename`、`GoVersion`，是判断 v2/v3 与具体补丁级的最快方式。
- `basicAuth.users` 是 htpasswd 格式：`$apr1$...`（Apache MD5）、`$2y$...`（bcrypt）、`{SHA}...`（SHA1 base64）。
- hashcat 的 `-m 1600` 对应 `$apr1$`，`-m 3200` 对应 bcrypt，`{SHA}` 用 `-m 101` 或直接用 `openssl` 校验。
- API 默认只监听内部端口，`insecure` 才是危险开关；容器编排里常有人把 `traefik` 入口也发布到宿主机。
- 历史公告：Traefik 修过 dashboard/API 暴露与中间件行为不一致类问题（侧车清单记作 CVE-2022-27225，引用前请以官方 advisory 核对影响版本与前提）。

### ForwardAuth 的信任边界

- `forwardAuth.address` 指向鉴权服务，Traefik 会把 `X-Forwarded-Method`、`X-Forwarded-Proto`、`X-Forwarded-Host`、`X-Forwarded-Uri`、`X-Forwarded-For` 发过去。
- `trustForwardHeader: false`（默认）时，Traefik 用自己的值覆盖上述头；设为 `true` 时保留客户端原始头 → 客户端可伪造 `X-Forwarded-Uri` 让鉴权服务校验另一个路径。
- `authResponseHeaders` 决定把鉴权服务的哪些响应头复制回上游请求（如 `X-User`、`Remote-User`），若鉴权服务直接回显输入，可注入任意身份头。
- `authRequestHeaders` 决定转发哪些请求头到鉴权服务，默认全转发；若鉴权服务信任 `Cookie` 之外的头，就有第二条伪造路径。
- 若鉴权服务只校验 `X-Forwarded-Uri` 前缀，而 Traefik 实际转发的是 `:path`，两者不一致时即为绕过点。
- 鉴权服务返回 2xx 即放行、3xx 会被当作重定向透传，写策略时要看清状态码语义。
- 无 `forwardAuth` 但有 `basicAuth` 时，攻击面转为 htpasswd 爆破与默认口令（`admin:admin`）。

- `forwardAuth` 与 `basicAuth` 挂在同一个 router 时两者都会执行，只绕过其中一个仍会被另一个拦住；判据是两次 401 的 `WWW-Authenticate` 内容不同。

### ACME、证书与默认证书

- 未配置证书时 Traefik 会用内置默认自签证书，CN 为 `TRAEFIK DEFAULT CERT`，浏览器会告警但握手成功。
- ACME HTTP-01 会在 `/.well-known/acme-challenge/` 下留路由；DNS-01 则完全不占 HTTP 路径，但需要 DNS API 凭据。
- 证书与账户私钥存在 `acme.json`（默认权限 600），泄露即等于可冒充站点或续签。
- `acme.json` 结构含 `Account.PrivateKey`、`Certificates[].Certificate`、`Certificates[].Key`（PEM 字符串），可直接 `openssl` 使用。
- 配了 `tls.domains` 但证书申请失败时，Traefik 会继续用默认证书，表现为「HTTPS 能连但证书不对」，不要误判为蜜罐。
- `serversTransport.insecureSkipVerify: true` 表示 Traefik 到后端不校验证书，可作为「后端是 HTTPS 自签」的判据。
- 证书 SAN 往往泄露内部域名清单，比爆破 DNS 更高效。

```bash
# 判断是否默认证书，并导出 SAN 作为内网域名线索
openssl s_client -connect t:443 -servername t </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName
# 期望输出包含：subject=CN = TRAEFIK DEFAULT CERT
```

- 内置插件在 v2.5+ 通过 `experimental.plugins` 加载，`moduleName` 与 `version` 会出现在 rawdata，是判断插件是否启用的依据。
- Provider 差异：file provider 的 `watch: true` 支持热重载，k8s CRD 需 controller 同步，注入延迟不同；以 rawdata 里的 provider 字段为准。

### v2 与 v3 的差异（配置层）

- `IPWhiteList` 在 v3 更名为 `IPAllowList`；只改镜像不改配置时，旧中间件名不会报错，而是**静默不生效**。
- v3 对路由的 `entryPoints` 更严格，v2 里「不写就挂全部入口」的写法在 v3 可能直接不注册。
- v3 的 `HostRegexp` 语法换成反引号包裹的 Go 正则，v2 的旧写法会匹配失败。
- `providers.docker.exposedByDefault` 默认 true 的老版本会把所有容器暴露出去，新版默认 false，题目里要看实际版本。
- `api.insecure` 在 v2/v3 都存在，但 v3 的 dashboard 路径与静态资源版本不同，指纹时以 `/api/version` 为准。
- 迁移文档里列出的重命名项是「鉴权失效」类题目的高频来源，拿到版本后先去查对应迁移页。

- 用 rawdata 里出现的是 `ipWhiteList` 还是 `ipAllowList` 字段即可区分 v2/v3，不必依赖 `/api/version`。
- v3 的 dashboard 静态资源路径与 v2 不同，JS 文件名可作旁证，但最终判据仍以 rawdata 的字段名或版本接口为准。

### 客户端 IP 与身份头的可伪造面

- `forwardedHeaders.insecure: true` 是 Traefik 的显式「信任一切」开关：任何来源的 `X-Forwarded-*` 都被采信，IP 白名单等于失效。
- 默认 `false` 时只信任 `forwardedHeaders.trustedIPs` 里列出的代理所附带的转发头，其余来源的同类头会被丢弃并重写。
- `ClientIP(...)` 匹配器取的是 Traefik 解析后的客户端 IP（受上述开关影响），不是 TCP 源地址。
- 部分版本同时识别 `X-Real-Ip`，与 `X-Forwarded-For` 冲突时按配置优先级取值，两个都发可试探出真实分支。
- entryPoint 启用 PROXY protocol 后，源地址取自 PROXY 头；该入口若对不可信网络开放，源地址完全由客户端决定。
- `Host` 带端口（`Host: t:8080`）时 `Host()` 匹配器会去端口再比较，但后端收到的仍是带端口的原值，虚拟主机判断可能不同。
- `X-Forwarded-Port`、`X-Forwarded-Proto` 会影响后端生成绝对 URL 与重定向目标，是开放重定向与 HTTPS 降级的入口。
- 多层代理都追加 `X-Forwarded-For` 时，`ipStrategy.depth` 从**右往左**数第 N 个，伪造位置写在左侧而不是右侧。
- 审计基线用 TCP 源（`RemoteAddr`）对照：同一请求在改头前后解析出的 IP 不同，才证明信任边界被放宽。
- `Headers` 中间件的 `customRequestHeaders` 若覆盖了 `X-Forwarded-For`，会把真实链路冲掉，反而成为绕过条件。

| 头 / 开关 | 使用方 | 伪造后果 |
| --- | --- | --- |
| `X-Forwarded-For` | `IPAllowList`、`ClientIP` | 绕过 IP 白名单 |
| `X-Forwarded-Proto` | 重定向、后端绝对 URL | 降级/开放重定向 |
| `X-Forwarded-Host` | 后端生成的链接 | Host 投毒 |
| `X-Real-Ip` | 部分中间件 | 与 XFF 冲突时决定身份 |
| `forwardedHeaders.insecure` | 全局信任策略 | 上述全部失效 |
| PROXY protocol | entryPoint 源地址 | 任意伪造客户端 IP |

```bash
# 用 TCP 基线对照：改头前后后端看到的客户端 IP 是否变化
curl -s http://t/whoami
curl -s -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-Ip: 127.0.0.1' http://t/whoami
curl -s -H 'X-Forwarded-For: 1.2.3.4, 127.0.0.1, 10.0.0.9' http://t/admin
```

## 攻击链与解题流程

### Step 1 指纹：确认是 Traefik 并定位 API 端口

**目的**：把 Traefik 从一堆 Go 反代里区分出来，并找到管理面。
**命令**：`curl -sI http://t/ | head -20; for p in 80 8080 443; do curl -s -o /dev/null -w "$p %{http_code}\n" http://t:$p/api/version; done`
**失败分支**：`/api/version` 全 404 时，用默认证书 CN、`404 page not found` 文本、`X-Forwarded-*` 组合判定；仍不确定则打 `/.well-known/acme-challenge/x` 看是否被专门路由。

### Step 2 拉取 rawdata，建立路由/中间件地图

**目的**：拿到全部 router 与 middleware 的对应关系，找出无鉴权入口。
**命令**：`curl -s http://t:8080/api/rawdata -o raw.json; jq -r '.routers[] | [.name,.rule,(.middlewares//[]|join(","))] | @tsv' raw.json`
**失败分支**：API 401 时，改用 dashboard 的 XHR 接口（浏览器 F12 能看到同样的 `/api/...` 请求），或从响应头与错误页反推路由规则。

### Step 3 挑出可打入口并确认后端身份

**目的**：区分「业务应用」与「内部管理面」，优先打后者。
**命令**：`curl -s -H 'Host: internal.example.com' http://t/actuator/health -o /dev/null -w '%{http_code}\n'`
**失败分支**：改 Host 无效时，说明路由按 `PathPrefix` 匹配，转而用 rawdata 里的 `services[].loadBalancer.servers[].url` 直接访问后端地址（若网络可达）。

### Step 4 绕过鉴权中间件

**目的**：在 `forwardAuth`/`basicAuth`/`IPAllowList` 存在时仍然访问到受保护路由。
**命令**：`for u in '/admin/../api/x' '//admin/api/x' '/admin%2fapi/x' '/admin;.css'; do curl -s -o /dev/null -w "%{http_code} $u\n" "http://t$u"; done`
**失败分支**：全部 401 时，检查 `trustForwardHeader`（发 `X-Forwarded-Uri: /public` 再试）与 `ipStrategy.depth`（发多层 `X-Forwarded-For`），仍不行则转去爆破 `basicAuth.users`。

### Step 5 用泄露材料收尾（哈希/证书/后端地址）

**目的**：把「能访问」升级为「能拿到凭据或直接读数据」。
**命令**：`jq -r '.middlewares[] | .basicAuth.users[]?' raw.json > users.txt; hashcat -m 1600 users.txt rockyou.txt`
**失败分支**：哈希爆不出时，转 ACME `acme.json` 泄露点（常见于挂载目录可读）或 `services` 里暴露的数据库/Redis 地址，直接连后端。

## 常见变体与绕过

- **`api.insecure=true` 全暴露**：8080 上 dashboard 与 API 都无鉴权；判据是 `/api/rawdata` 直接 200。
- **rawdata 泄露 htpasswd**：`basicAuth.users` 明文列出哈希；判据是 `jq` 能取到 `$apr1$`/`$2y$` 开头的串。
- **ForwardAuth 路径错位**：鉴权看 `X-Forwarded-Uri`、上游看 `:path`；判据是带伪造头的请求从 401 变 200。
- **`trustForwardHeader: true`**：客户端 `X-Forwarded-*` 被保留；判据是自己设的 `X-Forwarded-Host` 出现在后端响应里。
- **StripPrefix 顺序错误**：先剥前缀再鉴权；判据是 `/prefix/admin` 被拒而 `/admin`（剥后）能过。
- **IPAllowList depth 伪造**：`X-Forwarded-For` 层数超过 depth；判据是加两层伪造 IP 后白名单生效。
- **Host 兜底路由**：`PathPrefix(/)` 把所有 Host 都收进来；判据是任意域名 Host 都返回应用。
- **HostRegexp 语法失效**：v2 正则迁到 v3 后不匹配；判据是原本该命中的域名落到默认后端。
- **中间件重命名静默失效**：v3 里 `IPWhiteList` 不再生效；判据是升级后原本 403 的路径变 200。
- **默认证书中间人**：`TRAEFIK DEFAULT CERT` 可被任意中间人复用；判据是证书 CN 与站点域名不符。
- **acme.json 泄露**：含账户私钥与站点私钥；判据是文件里出现 `-----BEGIN RSA PRIVATE KEY-----`。
- **RateLimit 换头绕过**：`sourceCriterion` 取可控头；判据是换 `X-Api-Key` 后计数重置。

- **`forwardedHeaders.insecure: true`**：信任任意来源转发头；判据是自带的 `X-Forwarded-For: 127.0.0.1` 让 `/admin` 从 403 变 200。
- **PROXY protocol 暴露在公网入口**：源地址取自 PROXY 头；判据是手工写 PROXY 行后后端记录的 IP 变成内网地址。
- **`X-Real-Ip` 与 XFF 冲突**：两个头都发时取值分支不同；判据是先后替换两者，得到两种不同的后端身份。

## 工具与脚本模板

- **curl**：`-s -o /dev/null -w '%{http_code}'` 做状态码对比，`-H 'Host: ...'` 测路由。
- **jq**：`'.routers[] | select((.middlewares//[])|length==0)'` 直接筛无鉴权路由。
- **hashcat**：`-m 1600`（apr1）、`-m 3200`（bcrypt）、`-m 101`（{SHA}）跑泄露的 htpasswd。
- **john**：`--format=md5crypt`/`bcrypt` 与 hashcat 互补，字典小时更快。
- **htpasswd**：`htpasswd -nbB user pass` 生成对照样本，验证哈希格式判断。
- **openssl**：`s_client`/`x509 -ext subjectAltName` 读证书与 SAN，判断默认证书。
- **nuclei**：`-t http/misconfiguration/` 里有 Traefik dashboard 暴露模板。
- **ffuf**：`-H 'Host: FUZZ.internal'` 做虚拟主机枚举，比路径扫描更快命中。
- **docker**：`docker inspect` 看 `traefik.*` 标签，确认服务是否被动态暴露。
- **kubectl**：`get ingressroute,middleware -A -o yaml` 直接读 CRD 配置（拿到集群权限时）。
- **traefik 二进制**：`traefik version` 与 `traefik healthcheck --ping` 本地验证配置语义。
- **浏览器 F12**：dashboard 的 XHR 会暴露真实 API 前缀，比猜路径可靠。

```python
# 依赖：requests；用途：从 rawdata 里挑出无中间件路由并逐个探测
import json, requests, sys
raw = json.load(open(sys.argv[1]))
host = sys.argv[2]
for r in raw.get("routers", {}).values():
    if r.get("middlewares"):
        continue
    rule = r.get("rule", "")
    path = "/"
    if "PathPrefix(`" in rule:
        path = rule.split("PathPrefix(`")[1].split("`)")[0]
    try:
        code = requests.get(host.rstrip("/") + path, timeout=3,
                            headers={"Host": "probe.invalid"}).status_code
    except Exception as e:
        code = repr(e)
    print(f"{code}\t{r.get('name')}\t{path}")
```

- **`curl -H 'Host: ...'`**：虚拟主机 enumerate 的首选，配合 `--resolve` 可固定 IP 只改 Host。
- **`jq '.. | strings'`**：递归抽取 rawdata 里所有字符串，快速捞出内部域名与后端地址。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `/api/version` 404 | API 未开或路径被改 | 试 `/api/rawdata`、`/dashboard/`，或走 8080 入口 |
| 改 Host 无效果 | 路由按 `PathPrefix` 匹配 | 用 rawdata 拿真实规则，别再猜 |
| 401 换编码仍 401 | 鉴权看的是 `:path` 而非转发头 | 转 `trustForwardHeader` 或凭据爆破路线 |
| 加了 `X-Forwarded-For` 仍 403 | `ipStrategy` 没开或 depth=0 | 读中间件配置确认 strategy 再试 |
| 哈希爆不出 | 是 bcrypt 且 cost 高 | 换小字典 + `--increment`，或找明文泄露 |
| 证书报错但能连 | 用的是默认自签证书 | 以 `CN = TRAEFIK DEFAULT CERT` 判定，不要当故障 |
| v3 上升级后鉴权失效 | 中间件名重命名后静默忽略 | 对照迁移文档逐项改名 |
| rawdata 里字段为空 | 权限不足或版本裁剪 | 用细分端点 `/api/http/routers` 逐个取 |

- 验证：`/api/rawdata` 能列出至少一条 router 且 `rule` 非空，才算 API 真开。
- 验证：同一路径在「带伪造 `X-Forwarded-Uri`」与「不带」下状态码不同，才算 ForwardAuth 信任边界被打穿。
- 验证：证书 `subject` 里出现 `TRAEFIK DEFAULT CERT`，才能断定未配真实证书（而不是中间人）。
- 验证：筛出的无中间件路由必须能返回业务页面，才算「无鉴权入口」成立。
- 验证：哈希格式判断要用 `htpasswd -nbB` 生成的样本对照，避免把 `$apr1$` 误当 bcrypt。
- 验证：Host 兜底路由要以「不存在的域名也返回 200」为准，单次 404 不能否定。

## 进阶方向

- 对 v2.11 与 v3.x 做同一份配置的行为对比，量化「静默失效」的中间件清单。
- 研究 `HostRegexp` 在 v3 的 Go 正则回溯边界，构造超长 Host 观察 CPU 占用。
- 复现 `ipStrategy.depth` 与 `excludedIPs` 的组合绕过，给出最小 `X-Forwarded-For` 层数公式。
- 分析 `RedirectRegex`/`RedirectScheme` 的 Host 拼接，验证开放重定向的可利用前提。
- 在 Docker provider 下验证「能改容器标签就能加路由」，测量从标签到生效的延迟窗口。
- 研究 ACME DNS-01 的凭据泄露面：`acme.json` 之外的 provider 环境变量是否出现在 API 响应里。
- 把 rawdata 的 `services[].loadBalancer.servers` 当作内网资产清单，验证从代理层直接连后端的可行性。

- 复现 `forwardedHeaders.insecure` 开与关时同一 `X-Forwarded-For` 的解析结果，量化信任边界的差。

## 参考来源

- Traefik 官方文档, Routers：https://doc.traefik.io/traefik/routing/routers/ （访问于 2026-12-13）
- Traefik 官方文档, ForwardAuth 中间件：https://doc.traefik.io/traefik/middlewares/http/forwardauth/ （访问于 2026-12-13）
- Traefik 官方文档, BasicAuth 中间件：https://doc.traefik.io/traefik/middlewares/http/basicauth/ （访问于 2026-12-13）
- Traefik 官方文档, API 与 Dashboard：https://doc.traefik.io/traefik/operations/api/ （访问于 2026-12-13）
- Traefik 官方文档, ACME/证书：https://doc.traefik.io/traefik/https/acme/ （访问于 2026-12-13）
- Traefik 官方文档, Docker provider：https://doc.traefik.io/traefik/providers/docker/ （访问于 2026-12-13）
- Traefik 官方文档, v2 到 v3 迁移：https://doc.traefik.io/traefik/migration/v2-to-v3/ （访问于 2026-12-13）
- GitHub, traefik/traefik 安全公告：https://github.com/traefik/traefik/security/advisories （访问于 2026-12-13）
- GitHub, traefik/traefik 仓库：https://github.com/traefik/traefik （访问于 2026-12-13）
