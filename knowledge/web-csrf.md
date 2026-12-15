---
title: CTF Web - CSRF：SameSite、Token 与 Origin 校验的失效面
categories:
  - web
topics:
  - CSRF
  - SameSite
  - 双提交 token
  - Origin 校验
  - 登录 CSRF
  - JSON CSRF
signals:
  - CSRF
  - SameSite
  - 跨站请求
  - token
  - Origin
load_when: 题目存在状态变更接口（改密码/转账/绑定邮箱），且需要判断跨站请求能否携带凭据。
---

# CTF Web - CSRF：SameSite、Token 与 Origin 校验的失效面

> **适用版本**: Chrome 130+/Firefox 131+/Safari 18+ 的 SameSite 行为、Spring Security 6.x、Django 5.x、Laravel 11
> **最后更新**: 2026-12-14
> **覆盖**: SameSite 三态与 Lax+POST 窗口、同步/双提交/加密 token 的失效条件、Origin 与 Referer 校验绕过、GET/JSON/表单编码差异、登录 CSRF 与账号接管
> **参考**: OWASP CSRF Prevention Cheat Sheet、Chrome SameSite 文档、PortSwigger CSRF 实验室
> **边界**: 本文只写「跨站发起状态变更」；CORS 反射与 credentials 组合见 `knowledge/web-cors-misconfig.md`，跨站读侧信道见 `knowledge/web-xs-leak.md`，同源 XSS 见 `knowledge/web-client-side-xss.md`。

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 存在「点一下就生效」的接口：改密码、改邮箱、绑定 OAuth、转账、删除资源，且参数全是可预测的（用户 ID、金额、状态）。
- 会话凭据放在 Cookie 里（`JSESSIONID`、`PHPSESSID`、`laravel_session`、`connect.sid`），且没有 `SameSite=Strict` 或有效的 CSRF token。
- 响应里没有 `Origin`/`Referer` 校验的痕迹：把 `Origin` 改成别的域再发一次，行为不变。
- 题目给了一个「受害者会访问的页面」或 bot：`/report`、`/visit?url=`、admin bot 每 30 秒点一次。

### 5 分钟检查清单

```bash
# 1. 看 Cookie 属性
curl -sk -D- https://target/login -o /dev/null | grep -i set-cookie

# 2. 看接口是否要求 token
curl -sk -X POST https://target/api/change-email -d 'email=a@b.c' -b 'session=...' -D-

# 3. 试伪造 Origin
curl -sk -X POST https://target/api/change-email -d 'email=a@b.c' -b 'session=...' \
  -H 'Origin: https://evil.test' -D-

# 4. 试无 Origin/Referer
curl -sk -X POST https://target/api/change-email -d 'email=a@b.c' -b 'session=...' \
  -H 'Origin:' -H 'Referer:' -D-
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| Cookie 无 `SameSite`，浏览器默认 Lax | POST 跨站被拦，GET 顶层导航放行 |
| `SameSite=None` 且无 `Secure` | 现代浏览器直接丢弃该 Cookie，反而更难利用 |
| 接口返回 `403 invalid csrf token` | 有同步令牌，需找泄露点或换成 GET |
| 改 `Origin` 无效但删 `Origin` 有效 | 校验逻辑是「有就查，没有就放」 |
| 接口接受 `text/plain` | 可绕过预检，JSON CSRF 可用 |
| 表单参数名与后端不一致仍成功 | 后端做了宽松绑定，参数污染可利用 |

## 核心知识点

### 1. SameSite 三态与 Lax+POST 窗口

`SameSite` 决定跨站请求是否携带 Cookie，但它不是布尔开关，而是「三态 + 一个历史窗口」：

| 取值 | 跨站 GET 顶层导航 | 跨站 POST/iframe/XHR | 备注 |
| --- | --- | --- | --- |
| `Strict` | 不携带 | 不携带 | 最安全，但从外部链接进来会丢登录态 |
| `Lax`（默认） | 携带 | 不携带 | Chrome 80+ 起未声明即按 Lax 处理 |
| `None` | 携带 | 携带 | 必须同时 `Secure`，否则被拒 |
| 未声明 | 按 Lax | 不携带 | 但存在 Lax+POST 的 2 分钟豁免 |
| `Lax+POST` 豁免 | — | 新建 Cookie 后 2 分钟内允许顶层 POST | Chrome 的兼容措施，2020 年起存在 |

「Lax+POST」是 CTF 里最常被忽略的一条：如果服务器**刚刚**通过 `Set-Cookie` 下发了会话（用户刚登录），那么在接下来的 2 分钟内，顶层 POST 导航仍会带上这个 Cookie。利用形态是「先在攻击页触发一次登录/拿 Cookie 的动作，再在 2 分钟内提交跨站表单」。判定方法：用两个浏览器上下文，A 登录后立刻在 B 里提交表单，观察请求是否带 `Cookie`；超过 2 分钟再试一次做对照。

`SameSite=None` 的坑在另一个方向：它要求 `Secure`，而 `Secure` 只在 HTTPS 下生效。CTF 里如果目标跑在 HTTP（或自签 HTTPS 被浏览器拒），`SameSite=None` 的 Cookie 会被直接丢弃，看起来像「CSRF 不成立」，实际是环境问题。做题时先确认浏览器实际存了哪些 Cookie（DevTools → Application → Cookies），不要用 curl 的结果推断浏览器行为。

还有一个容易混淆的点：`SameSite` 只约束**跨站**请求。`a.example.com` 与 `b.example.com` 之间是跨**源**但同**站**（eTLD+1 相同），SameSite 不拦，而 CORS 会拦读取。于是「子域接管 + 同站 CSRF」是常见组合：攻击者控制一个子域，就能以同站身份向主站发请求，SameSite 形同虚设。

### 2. Token 防护的三种形态与失效条件

CSRF token 不是一种东西，而是三种设计，失效条件完全不同：

| 形态 | 机制 | 典型实现 | 失效条件 |
| --- | --- | --- | --- |
| 同步令牌（Synchronizer） | 服务端会话里存一份，表单里放一份，比对相等 | Spring Security `CsrfToken`、Django `{% csrf_token %}` | token 泄露（XSS/日志/Referer）、会话固定、token 不轮换 |
| 双提交（Double Submit） | Cookie 与请求参数各放一份，服务端只比对两者 | Angular `XSRF-TOKEN`、Laravel `X-XSRF-TOKEN` | 子域可写 Cookie、Cookie 注入、`__Host-` 前缀缺失 |
| 加密/签名令牌 | 令牌自带 HMAC 或加密载荷，无状态校验 | 自定义 `token=base64(payload).sig` | 密钥泄露、算法混淆、过期校验缺失 |

双提交的失效面最值得记：它假设「攻击者不能给目标域写 Cookie」。一旦存在**子域接管**或 **Cookie 注入**（`document.cookie` 可写、响应头注入、`Set-Cookie` 分裂），攻击者就能把自己的 token 同时写进 Cookie 和表单，双提交立刻失效。防御方用 `__Host-` 前缀（要求 `Secure`、`Path=/`、无 `Domain`）来堵这条路；没加前缀的实现，只要有一个子域可控就能打。

同步令牌的失效面在「泄露」而不是「伪造」：token 出现在 URL（`?csrf=`）、出现在 `Referer` 里被外带、出现在错误页的堆栈、或者被缓存在 CDN。CTF 里常见的是「token 不随登录轮换」——攻击者先用自己的账号拿一个 token，再让受害者用同一个 token（因为服务端只校验格式不校验归属），配合会话固定完成 CSRF。

加密令牌的坑在实现细节：签名比较是否恒定时间（`==` vs `hmac.compare_digest`）、是否校验过期、是否绑定用户。只校验「签名有效」而不绑定用户，等于把 token 变成全局通行证。

### 3. Origin 与 Referer 校验的绕过面

用 `Origin` 做 CSRF 防护比 token 简单，但实现里有一堆「有就查、没有就放」的写法。判定顺序应该是：先发一个**完全不带** `Origin`/`Referer` 的请求，再发一个**带错误** `Origin` 的请求，对比两次的行为。

| 实现写法 | 无 Origin 时 | 错 Origin 时 | 绕过方式 |
| --- | --- | --- | --- |
| `if origin and origin not in allow: reject` | 放行 | 拒绝 | 用 `<form>` 提交（部分浏览器不发 Origin）或 `Referer-Policy: no-referrer` |
| `if referer and not referer.startswith(host)` | 放行 | 拒绝 | 同上，或让 Referer 为空 |
| 只校验 `Origin` 后缀 | 放行 | `https://evil-target.com` 通过 | 注册 `target.com.evil.com` 一类域 |
| 校验 `Origin` 是否包含目标串 | 放行 | `https://evil.com/?target.com` 通过 | 查询串注入 |
| 同时校验 `Origin` 与 `Referer` | 放行 | 拒绝 | 找不发这两个头的信道（老浏览器、某些表单编码） |

关键事实：**顶层表单 POST 在现代浏览器里会带 `Origin`**（Chrome/Firefox/Safari 都带），所以「无 Origin」这条路只在少数场景成立：`Referrer-Policy: no-referrer` 只影响 Referer，不影响 Origin；而 `<a>` 导航、`window.location` 是 GET，不带 Origin。真正能构造「无 Origin 的跨站 POST」的信道很少，常见的是 **307/308 重定向保留方法**：攻击页先发一个同源 POST 到自己的跳转端点，再 307 到目标——重定向后的请求 Origin 仍是攻击者域，不是空。

因此 Origin 校验的绕过更多是**解析差异**而非缺失：`Origin: null`（沙箱 iframe、`data:` URL、跨源重定向）是否被当成合法值；`Origin` 带多个值（`https://a https://b`）时取第一个还是整串比较；大小写与端口（`https://target.com:443` vs `https://target.com`）。`null` 是最常见的漏网：很多实现把 `null` 当成「没有 Origin」直接放行，而沙箱 iframe 恰好能发出 `Origin: null` 的请求。

### 4. GET/JSON/表单编码与预检门槛

CSRF 能不能打，取决于「请求是否触发 CORS 预检」。简单请求（simple request）不预检，直接发出并携带 Cookie；非简单请求先预检，而预检不带 Cookie，服务端若没正确放行就失败。

| 请求形态 | 是否预检 | 能否跨站携带 Cookie | CSRF 可行性 |
| --- | --- | --- | --- |
| `<form method=POST enctype=application/x-www-form-urlencoded>` | 否 | 是 | 高（经典 CSRF） |
| `<form enctype=text/plain>` | 否 | 是 | 高（可伪造近似 JSON 的 body） |
| `fetch` + `application/json` | 是 | 预检不带 Cookie，需服务端放行 | 中（服务端 CORS 配置错误时可打） |
| `fetch` + `text/plain` body | 否 | 是 | 高（后端若按 JSON 解析则失败，按字符串解析则可用） |
| `<img>`/`<script>`/`<link>` | 否 | 是 | 只适合 GET |
| `multipart/form-data` | 否 | 是 | 高（可传文件、可塞额外字段） |

`text/plain` 的 JSON CSRF 值得单独记：`enctype="text/plain"` 的表单会把 `{"email":"a@b.c"}` 变成 `{"email":"a@b.c"}=`（末尾多个 `=`），后端如果把 body 直接丢给宽松 JSON 解析器（`JSON.parse` 会失败，但很多框架的 `parse_json` 会截断到最后一个 `}`），就能解析成功。判定方法是手工发 `Content-Type: text/plain` + JSON body，看后端是否接受。

GET 型 CSRF 常被低估：只要接口用 GET 做状态变更（`/api/delete?id=1`），`<img src>` 就能打，且不受 SameSite Lax 限制（顶层 GET 导航携带 Cookie，`<img>` 是子资源请求——注意：子资源请求在 Lax 下**不**携带 Cookie，所以 `<img>` 实际打不了 Lax Cookie；能打的是 `Strict` 之外的顶层导航，例如 `window.location` 或 `<a>` 自动点击）。这个区别决定了 PoC 的写法：Lax 下要「顶层导航」，不能靠 `<img>`。

### 5. 登录 CSRF 与账号接管链

登录 CSRF（login CSRF）不改变受害者已有账号，而是把受害者**登进攻击者的账号**，后续受害者的操作（保存的地址、上传的文件、绑定的支付方式）都会落到攻击者账号里，攻击者再登录收割。

| 场景 | 攻击步骤 | 收益 |
| --- | --- | --- |
| 电商保存地址 | 受害者被登入攻击者账号 → 保存收货地址 | 攻击者拿到受害者填的地址/电话 |
| 云盘上传 | 受害者被登入攻击者账号 → 上传私密文件 | 文件进攻击者空间 |
| OAuth 绑定 | 受害者被登入攻击者账号 → 绑定自己的第三方账号 | 攻击者获得第三方授权 |
| 双因子绑定 | 受害者被登入攻击者账号 → 绑定攻击者的 TOTP | 后续接管 |

登录接口通常**没有 CSRF token**（因为用户还没登录，没有会话），这正是缺口。防御方靠「登录前先设一个匿名会话并校验 Origin」，或者要求登录表单带一次性 nonce。CTF 里如果看到 `/login` 接受跨站 POST 且不校验 Origin，优先考虑登录 CSRF，而不是去啃有 token 的业务接口。

账号接管的完整链通常是「登录 CSRF + 会话固定」：攻击者先拿一个自己的会话 ID，通过 URL 参数或 Cookie 注入把它塞给受害者，受害者登录后该会话变成受害者的；攻击者用同一个 ID 直接登录。现代框架大多在登录时重新生成会话 ID（`session_regenerate_id`、Spring 的 `changeSessionId`），所以这条链只在老代码上成立——判定方法是登录前后对比 `Set-Cookie` 的值是否变化。

登录 CSRF 还有一个变体是 **OAuth 授权 CSRF**：授权端点的 `state` 参数缺失或不校验时，攻击者可以构造一个「把攻击者的第三方账号绑定到受害者本地账号」的授权链接，让受害者点开完成绑定。之后攻击者用第三方账号登录即可进入受害者本地账号。判定方法很简单：抓一次正常的 OAuth 回调，看 `state` 是否存在、是否与会话绑定、是否一次性；三者缺一即可尝试。防御侧的正确做法是 `state` 存在服务端会话里并且用完即删，而不是放进 URL 里来回传递。

### 6. 与 CORS、XS-Leak 的边界

CSRF 是「写」，CORS 是「读」，XS-Leak 是「推断」。三者常被混为一谈，实际分工是：

| 能力 | 依赖 | 典型问题 | 失败时的替代 |
| --- | --- | --- | --- |
| CSRF（写） | Cookie 自动携带 + 无 token/Origin 校验 | 改邮箱、转账 | 若被 SameSite 拦，改打同站子域或 GET 导航 |
| CORS（读） | 响应带 `Access-Control-Allow-Origin` + credentials | 拉取用户信息 | 若只回显固定域，改打 XS-Leak |
| XS-Leak（推断） | 跨站可观测的副作用（加载、报错、计时、缓存） | 逐字符读 token | 若无可观测差异，回到 CSRF 盲打 |

做题时的决策树：先问「我需要读还是写」。读 → 看 CORS；写 → 看 CSRF；只能观测副作用 → XS-Leak。三者可以串联：用 XS-Leak 逐字符读出 CSRF token，再用 CSRF 改邮箱，最后用 CORS 读回新邮箱确认。

再给一组可操作的判据，避免把三者混着试：

| 我看到的信号 | 说明什么 | 该转向哪 |
| --- | --- | --- |
| 响应带 `Access-Control-Allow-Origin: https://target.com` 且 `-Credentials: true` | 目标允许同源带凭据读，但反射了固定域 | CORS：找能控制该域的入口（子域、`Origin: null`） |
| 接口要求 `X-CSRF-Token`，但表单页会把它写进隐藏域 | 同步令牌存在 | CSRF：找 token 泄露点（分享链接、缓存、XSS） |
| 没有任何跨站可读的响应，但加载慢/快有明显差异 | 只能观测副作用 | XS-Leak：用 `onload`/计时/缓存探测 |
| `Set-Cookie` 带 `__Host-` 前缀且 `SameSite=Strict` | CSRF 门槛很高 | 转登录 CSRF 或子域接管 |
| `fetch` 到目标被预检拦住 | 需要非简单请求 | 改 `<form>`/`text/plain` 或找 CORS 放行 |

边界要写清楚的原因是可检索性：本文不展开 CORS 的 `Access-Control-Allow-Credentials` 组合（见 `knowledge/web-cors-misconfig.md`），也不展开 `onload`/`onerror`/frame counting 的具体构造（见 `knowledge/web-xs-leak.md`）。反过来，那两篇也不重复 SameSite 三态与 token 形态——这正是拆分后每篇只回答一个问题的意义。

## 攻击链与解题流程

### Step 1：确认会话与 SameSite 实际行为

**前置条件**：拿到一个可登录的账号；能在浏览器里观察 Cookie；目标有状态变更接口。

**命令**：

```bash
curl -sk -c jar.txt -D- https://target/login -d 'user=a&pass=b' -o /dev/null
grep -i samesite jar.txt || echo "no SameSite attr"
```

**预期输出**：`jar.txt` 里出现会话 Cookie；若属性列显示 `SameSite=Strict/Lax/None` 或为空。空属性按浏览器默认（Lax）处理，且要注意 Lax+POST 的 2 分钟窗口。

**失败分支**：

- 现象：登录返回 302 但 jar 里没有 Cookie → 原因：Cookie 是 `HttpOnly` 之外的 `Secure` 且走 HTTP → 下一步：改用 HTTPS 或看 `Set-Cookie` 原文。
- 现象：Cookie 有 `SameSite=None` 但没 `Secure` → 原因：浏览器会丢弃 → 下一步：确认测试浏览器版本，必要时换 Chrome 观察是否真的存了。

### Step 2：找无防护的状态变更接口

**前置条件**：已登录；知道业务接口路径（可从 JS 包、表单 action、`/api/` 枚举得到）。

**命令**：

```bash
# 去掉 token 参数再发一次，看是否仍成功
curl -sk -b jar.txt -X POST https://target/api/change-email \
  -d 'email=attacker@evil.test' -D- -o /dev/null
```

**预期输出**：`200`/`302` 且再次查询资料时邮箱已变，说明接口没有 token 校验；若返回 `403`，看响应体是「缺 token」还是「Origin 不匹配」，两者对应不同绕过。

**失败分支**：

- 现象：`403 CSRF token missing` → 原因：同步令牌 → 下一步：找 token 泄露点（页面源码、`?csrf=`、`/api/me`）。
- 现象：`403 origin mismatch` → 原因：Origin 校验 → 下一步：试无 Origin、`Origin: null`、后缀匹配（Step 3）。

### Step 3：测试 Origin/Referer 校验的空洞

**前置条件**：接口要求 Origin/Referer；知道允许的域。

**命令**：

```bash
for o in "" "null" 'https://target.com.evil.test' 'https://evil.test/?target.com'; do
  printf 'Origin=[%s] -> ' "$o"
  curl -sk -b jar.txt -X POST https://target/api/change-email \
    -d 'email=x@y.z' -H "Origin: $o" -o /dev/null -w '%{http_code}\n'
done
```

**预期输出**：某个变体返回 `200`/`302` 而不是 `403`，说明该校验可绕过。空 Origin 与 `null` 是两个不同分支，必须分别测。

**失败分支**：

- 现象：全部 `403` → 原因：严格白名单 → 下一步：放弃 Origin 面，回到 token 泄露。
- 现象：空 Origin 也 403 → 原因：后端把缺失当拒绝 → 下一步：改用 `<form>` 真实浏览器验证（curl 不发 Origin 不代表浏览器不发）。

### Step 4：构造跨站 PoC 并验证 SameSite 门槛

**前置条件**：确定接口无防护或可绕过；有受害者 bot 或能模拟受害者浏览。

**命令**：

```html
<!-- 顶层导航型（Lax 可用）：自动点击一个指向 POST 的隐藏表单 -->
<form id="f" action="https://target/api/change-email" method="POST">
  <input name="email" value="attacker@evil.test">
</form>
<script>document.getElementById('f').submit()</script>
```

**预期输出**：bot 访问页面后，目标账号邮箱变成 `attacker@evil.test`；服务端日志里该请求的 `Origin` 是攻击页域（或为空）。若 bot 报「请求被拦截」，多半是 SameSite=Lax 拦了 POST。

**失败分支**：

- 现象：请求根本没到 → 原因：`Strict` 或 `Lax` 拦了跨站 POST → 下一步：改 GET 型接口，或用同站子域托管 PoC（同站不拦）。
- 现象：请求到了但 403 → 原因：token/Origin 校验在服务端 → 下一步：把 Step 3 的绕过套进真实浏览器。

### Step 5：串联泄露与提权

**前置条件**：CSRF 已能改状态；目标是拿 flag 或接管。

**命令**：

```bash
# 改完后用攻击者视角读回，确认生效
curl -sk -b jar.txt https://target/api/me | jq '.email, .role'
```

**预期输出**：邮箱/角色已按 PoC 修改；若能改 `role` 或绑定管理员邮箱，则进一步触发重置流程拿 flag。

**失败分支**：

- 现象：改了但读回没变 → 原因：接口是异步任务或需要二次确认 → 下一步：找确认接口，或直接看数据库/管理端。
- 现象：只能改自己的资料 → 原因：接口绑定了当前会话用户 → 下一步：找 IDOR 参数（`user_id`）配合 CSRF。

## 常见变体与绕过

- **`Origin: null`**：沙箱 iframe、`data:` URL、跨源 307 重定向都会产生 `null`。
- **后缀匹配**：`target.com.evil.test` 通过 `endswith("target.com")` 校验。
- **`Referer` 为空**：`Referrer-Policy: no-referrer` 让 Referer 缺失，实现若「无则放行」即绕过。
- **GET 型 CSRF**：顶层导航（`window.location`）在 Lax 下携带 Cookie。
- **`text/plain` JSON**：绕过预检，靠宽松 JSON 解析落地。
- **`multipart/form-data`**：可同时塞文件与字段，绕过只校验字段的过滤器。
- **同站子域**：`a.target.com` 上的 XSS/接管页发起的请求不受 SameSite 限制。
- **Cookie 注入 + 双提交**：子域可写父域 Cookie 时，双提交 token 可伪造。
- **Lax+POST 2 分钟窗口**：刚下发的 Cookie 允许跨站顶层 POST。
- **登录 CSRF**：把受害者登进攻击者账号，收割其后续输入。
- **会话固定**：配合登录 CSRF，攻击者预置会话 ID。
- **307 保留方法**：用攻击者域的重定向把 POST 转发到目标，Origin 仍是攻击者。

## 工具与脚本模板

- **Burp Suite**：CSRF PoC generator（右键 → Engagement tools）。
- **OWASP ZAP**：主动扫描里的 CSRF 规则。
- **xsrfprobe**：批量检测 CSRF token 与 SameSite 配置。
- **curl**：手工比对带/不带 Origin 的响应。
- **Playwright**：模拟受害者浏览器，验证 SameSite 真实行为。
- **Chrome DevTools**：Application → Cookies 看实际存储与属性。
- **`flask-unsign`**：若会话是 Flask 签名 Cookie，可爆破 `SECRET_KEY` 后伪造。
- **`jwt_tool`**：会话是 JWT 时检查 `alg` 与过期。
- **`arjun`**：发现隐藏参数（可能绕过 token 校验的分支）。
- **`ffuf`**：枚举无鉴权的状态变更接口。
- **自写 Python**：见下，批量对比 Origin 变体。

```python
#!/usr/bin/env python3
"""只读探测：对比不同 Origin 下接口的响应码（不修改业务数据）。"""
import sys, urllib.request

def probe(url: str, cookie: str, origins: list[str]) -> None:
    for o in origins:
        req = urllib.request.Request(url, method="POST", data=b"email=probe%40example.invalid")
        req.add_header("Cookie", cookie)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        if o is not None:
            req.add_header("Origin", o)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                code = r.status
        except Exception as e:  # noqa: BLE001
            code = getattr(e, "code", "ERR")
        print(f"Origin={o!r:40s} -> {code}")

if __name__ == "__main__":
    url, cookie = sys.argv[1], sys.argv[2]
    probe(url, cookie, [None, "null", "https://evil.test", "https://target.com.evil.test"])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 用 curl 判断浏览器行为 | curl 不带 Origin/SameSite 语义，结论相反 | 用真实浏览器或 Playwright 复现 |
| 忽略 `Lax+POST` 2 分钟窗口 | 刚登录时能打，过一会儿不能 | 在窗口内测，记录时间 |
| 把 `SameSite=None` 当可用 | 浏览器丢弃未加 `Secure` 的 Cookie | 看 DevTools 实际存储 |
| 只测 POST | 漏掉 GET 型接口 | 对每个状态变更接口都试 GET |
| 把回显当成功 | 页面回显邮箱但库里没变 | 用读接口二次确认 |
| 忘记 CSRF 需要受害者 | 自己打自己永远成功 | 用 bot 或第二个浏览器上下文 |
| 忽视 `__Host-` 前缀 | 以为双提交一定可绕 | 看 Cookie 名与属性 |
| token 不轮换 | 复用自己的 token 通过 | 登录前后对比 token |
| 只测 Origin 不测 Referer | 实现可能只查 Referer | 两者分别置空/伪造 |

## 进阶方向

- 与 XS-Leak 组合逐字符读 token（`knowledge/web-xs-leak.md`）。
- CORS 反射 + credentials 的读侧利用（`knowledge/web-cors-misconfig.md`）。
- 同站子域接管后的「无 SameSite 限制」攻击面。
- OAuth `state` 参数缺失导致的 CSRF 型账号绑定。
- WebSocket 握手的 `Origin` 校验缺失（跨站 WS 劫持）。

## 参考来源

- [OWASP - Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) — 访问于 2026-12-14
- [Chrome - SameSite cookies explained](https://web.dev/articles/samesite-cookies-explained) — 访问于 2026-12-14
- [PortSwigger - CSRF labs](https://portswigger.net/web-security/csrf) — 访问于 2026-12-14
- [MDN - SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite) — 访问于 2026-12-14
- [RFC 6265bis - Cookies: HTTP State Management Mechanism](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/) — 访问于 2026-12-14
- [Chrome - Lax+POST mitigation](https://chromestatus.com/feature/5088147346030592) — 访问于 2026-12-14
- [OWASP WSTG - Testing for CSRF](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery) — 访问于 2026-12-14
- [Spring Security - CSRF](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html) — 访问于 2026-12-14
