---
title: CTF Web - 缓存投毒：未键化输入、键归一化与缓存欺骗
categories:
  - web
topics:
  - 缓存投毒
  - Web Cache Poisoning
  - 未键化 header
  - 缓存键归一化
  - 缓存欺骗
  - CDN
signals:
  - 响应头出现 X-Cache HIT 或 MISS
  - 响应头出现 CF-Cache-Status 或 Age
  - 静态资源响应带 Age 头
  - 同一 URL 第二次请求变快
  - 页面反射请求头内容
load_when: 题目出现 CDN 缓存（X-Cache/Age/CF-Cache-Status）、页面反射 Host 或 X-Forwarded 头、或需要让「别人也收到被污染的响应」时，用本卡确认缓存键、找未键化输入并投毒。
---

# CTF Web - 缓存投毒：未键化输入、键归一化与缓存欺骗

> **适用版本**: HTTP 缓存语义 RFC 9111；Varnish 6/7、Fastly VCL、CloudFront、Cloudflare、Akamai、Nginx `proxy_cache`、Squid 5+
> **最后更新**: 2026-12-14
> **覆盖**: 缓存键构成、未键化 header 家族、键归一化陷阱、命中判定与探测、投毒到 XSS/重定向/DoS、缓存欺骗、各 CDN 实现差异
> **参考**: PortSwigger 缓存投毒与缓存欺骗研究、James Kettle 2018/2020 两篇、RFC 9111、各 CDN 文档
> **边界**: 单包竞态与 last-byte sync 见 `knowledge/web-single-packet-race.md`；Host 头注入与虚拟主机混淆见 `knowledge/web-host-header-injection.md`；HTTP/2 帧层与请求走私见 `knowledge/web-http2-stream-layer.md`。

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

- 响应里有 `X-Cache: HIT`、`CF-Cache-Status: HIT`、`X-Served-By`、`Age: 123` 这类缓存痕迹。
- 同一 URL 连续请求，第二次明显更快、且 `Age` 递增。
- 静态资源（`.css`/`.js`/`.png`）响应带 `Cache-Control: public` 与 `Age`。
- 页面把 `Host`、`X-Forwarded-Host`、`X-Forwarded-Scheme` 反射进 HTML 或 `Location`。
- 有「分享链接」「缓存加速」「CDN 回源」类业务描述。

### 5 分钟检查清单

```bash
# 1. 看缓存痕迹
curl -sI https://t/ | grep -Ei 'x-cache|cache-status|age|x-served-by|via'

# 2. 连打两次比 Age
curl -sI https://t/style.css | grep -i age
curl -sI https://t/style.css | grep -i age

# 3. 反射探测：带唯一 marker 的头
curl -sI -H 'X-Forwarded-Host: marker123.example' https://t/ | grep -i marker123
```

判读：`Age` 第二次更大 = 命中；marker 出现在响应里 = 该头被反射，若它不进缓存键就可能投毒。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `X-Cache: HIT` 且 `Age` 大 | 有共享缓存，投毒收益高 |
| 只有 `Age` 无 `X-Cache` | CDN 隐藏了缓存头，换探测方式 |
| 反射头但每次响应不同 | 头进键或响应不可缓存 |
| 静态资源可缓存、HTML 不可缓存 | 从静态资源路径入手 |
| 带 `Set-Cookie` 的响应仍被缓存 | 缓存配置错误，可打 |

## 核心知识点

### 1. 缓存键：进键的与不进键的

缓存键决定「什么算同一个资源」。典型共享缓存用 `scheme + host + path + query`（有时含 `Host` 的规范化形式）作为键，**请求头默认不进键**。这意味着两个请求只要 URL 相同、头部不同，命中同一条缓存；如果响应内容受某个头部影响，攻击者就能用自己的头部「毒化」这条缓存，让后续所有不带该头部的用户收到同一份被污染的响应。

哪些进键、哪些不进，取决于实现：

| 实现 | 默认键 | 常见可配项 |
| --- | --- | --- |
| Varnish | `req.url` + `Host` | `vcl_hash` 里可加任意 header |
| Nginx `proxy_cache_key` | `$scheme$proxy_host$request_uri` | 可加 `$cookie_*`、`$arg_*` |
| CloudFront | path + query（可配白名单） | 缓存策略里的 header/cookie/query 白名单 |
| Cloudflare | 规范化 URL（可忽略部分 query） | Cache Rules；`Vary` 支持有限 |
| Fastly | URL + 配置的 header | VCL 里 `set bereq.http.*` 不影响键，除非显式 |
| Akamai | 可配 CP code 与 cache key | 属性管理器 |

**为什么这么排**：第一列按「配置自由度」从高到低排——Varnish 是软件缓存、VCL 全可控；Nginx 次之（一个指令就能改键）；三大 CDN 都是「白名单式」，默认最小键、要显式加字段。第二列给的是「怎么改键」的入口，做题时先认实现、再找它的白名单在哪。第三列的差异直接决定攻击面：白名单越窄，未键化 header 越多，投毒越容易。

CTF 里识别实现的顺序：看响应头（`X-Varnish`、`X-Cache`、`CF-Cache-Status`、`X-Served-By`、`X-Akamai-*`）→ 看错误页（Varnish 的 `Error 503 Backend fetch failed`、CloudFront 的 `ERROR: The request could not be satisfied`）→ 看缓存行为（`?a=1&a=2` 是否同键）。识别出实现后，去查它默认键包含什么，剩下的都是候选未键化输入。

还要区分「共享缓存」与「私有缓存」：`Cache-Control: private`、`Set-Cookie` 存在时，浏览器缓存与 CDN 行为不同。投毒打的是共享缓存，因为只有共享缓存才会把一个人的响应给别人。

### 2. 未键化 header 家族

未键化的请求头是投毒的原料。它们分三类：**转发类**（`X-Forwarded-Host`、`X-Forwarded-Scheme`、`X-Forwarded-Proto`、`X-Forwarded-Server`、`Forwarded`）、**框架覆盖类**（`X-Original-URL`、`X-Rewrite-URL`、`X-HTTP-Method-Override`）、**宿主别名类**（`X-Host`、`X-Forwarded-Port`、`X-Forwarded-Prefix`）。

| 头 | 常见用途 | 投毒效果 |
| --- | --- | --- |
| `X-Forwarded-Host` | 生成绝对 URL、重定向 | 缓存里写入攻击者域名 |
| `X-Forwarded-Scheme` | 判断 http/https，强制跳转 | 触发 301 到攻击者站点 |
| `X-Forwarded-Proto` | 同上，部分框架优先 | 同上 |
| `X-Original-URL` | 覆盖路由路径（IIS/部分框架） | 缓存命中受限资源 |
| `X-Rewrite-URL` | 同上 | 同上 |
| `X-HTTP-Method-Override` | 方法覆盖 | 让 GET 走写路径 |
| `Host` | 虚拟主机选择 | 通常进键，但可能被忽略 |
| `Forwarded` | 标准化的转发头 | 视解析器而定 |

**为什么这么排**：前两行是「URL 组成」类，影响最大——它们直接改 `Location` 或 HTML 里的绝对地址，一次投毒能带走所有访问者；中间两行改「路由」，效果是把缓存里的响应换成另一个内部资源；最后几行改「方法/主机」，更依赖具体框架。做题时按这个顺序试，先打收益最大的。

探测方法：给每个候选头塞唯一 marker（域名或路径），看响应体/`Location` 里是否出现；再发一次不带该头的请求，若仍出现 marker，说明已命中被污染的缓存。关键判据是「不带头的请求也收到污染内容」。

注意 `X-Forwarded-Host` 在多级代理下会被追加成逗号列表，服务端取「第一个」还是「最后一个」决定 payload 写法：取第一个就把攻击者域名放最前，取最后一个就放最后。

### 3. 缓存键归一化：大小写、端口、末尾点

缓存键不是「原始 URL 字符串」，而是归一化后的形式。归一化规则不一致，就会出现「两个请求在应用层是不同资源、在缓存层是同一个」，或者反过来。

常见归一化点：

- **大小写**：`Host` 大小写不敏感，但部分缓存按原样存储键；`/Path` 与 `/path` 在多数服务器上是同一资源，但缓存可能分键。
- **端口**：`example.com:80` 与 `example.com` 通常归一；`:443` 与无端口同理。写 payload 时利用「缓存归一、应用不归一」的差。
- **末尾点**：`example.com.` 在 DNS 上等价，应用可能拒绝，缓存可能归一。
- **路径规范化**：`/a/../b`、`//b`、`/b/.`、`%2e%2e`、`/%2f` 在不同层被解码/折叠的时机不同。
- **查询参数**：参数顺序、重复参数（`a=1&a=2`）、空值（`a=`）、`;` 分隔、`%00` 截断。
- **片段与编码**：`#` 不会到服务端；`%23` 会；`+` 与 `%20` 的差别。

利用方式：找一个「缓存视为同键、后端视为不同」的维度。例如缓存把 `/x.css` 与 `/x.css?` 视作同键（忽略空 query），后端却按 query 分支；或缓存按 `Host` 归一，后端按 `Host` 路由——后者就是 Host 头投毒的温床。

CTF 里常见的是「静态资源后缀绕过」：缓存对 `.css`/`.js` 结尾的 URL 强制缓存，后端路由按路径前缀匹配。请求 `/account/profile.css` 时，后端可能返回账户页（因为路由用了前缀匹配），缓存却因 `.css` 后缀把它当静态资源缓存——这就是缓存欺骗（cache deception）的机制，见第 6 节。

归一化探测的实操：对同一逻辑资源构造 6 种变体（大小写、尾点、双斜杠、`%2f`、空 query、分号），逐个请求看 `X-Cache` 是否 HIT。HIT 的变体说明「归一化接受了它」，可以拿来做键冲突。

### 4. 命中判定与探测方法

判定「是否命中缓存」有四种手段，按可靠性排序：

1. **缓存头**：`X-Cache: HIT`、`CF-Cache-Status: HIT`、`Age` 递增、`X-Cache-Hits`。最直接，但可能被剥掉。
2. **响应时间**：HIT 通常 < 10ms，MISS 有回源延迟。不稳定，只作辅助。
3. **内容差异**：`Age` 与 `Date` 的差、`X-Served-By` 变化。
4. **副作用**：带一次性 nonce 的响应被复用（例如 CSRF token 相同）。

探测缓存键的经典手法是「cache buster」：加一个随机 query（`?cb=1234`）确保 MISS，然后在这条 URL 上投毒；投毒后去掉 buster 再请求，若收到污染内容，说明非 buster 版本命中了同一条缓存（或反过来，buster 版本未被缓存、原版本被污染）。

另一个手法是「参数顺序/重复」探测：`?a=1&b=2` 与 `?b=2&a=1` 是否同键，能反推缓存是否规范化 query 顺序。

Burp 的 Param Miner 会批量塞头/参数并标记「响应变了」的输入，是找未键化输入最快的工具；但它只报「输入影响响应」，是否进键还要自己用 buster 验证。

`Age` 头是判断「何时过期」的关键：`Age: 5` 说明这条缓存已存在 5 秒，`max-age=60` 则 55 秒后过期。投毒要在窗口内完成，且过期后缓存会重新拉取干净内容。

命中判定的常见盲区：CDN 可能只在「第一次回源」时带 `X-Cache: MISS`，后续命中直接返回 `HIT` 而不刷新 `Age`；也可能把缓存头剥掉只留 `Age`。这时用「同一 URL 两次请求的 `Content-Length`/`ETag` 是否一致」辅助判断——HIT 的响应通常与上次逐字节相同（含 `Date` 不变）。

如果目标是自建 Varnish，`varnishlog -g request -q 'ReqURL ~ "x"'` 能直接看到 `Hit`/`Miss` 与 `VCL_call HASH`，比看头更可靠；Nginx 则在 `access.log` 里用 `$upstream_cache_status` 字段记录 `HIT/MISS/BYPASS`。

### 5. 投毒到 XSS、重定向与 DoS

单有「反射」不等于可利用，投毒的价值在于「把影响扩散给别人」。三条典型升级路径：

- **XSS**：页面把 `X-Forwarded-Host` 拼进 `<script src>` 或 `<base href>`；投毒后所有访问者加载攻击者脚本。CTF 里常配「bot 访问首页」的设定。
- **重定向**：`X-Forwarded-Scheme: http` 让应用 301 到 http，若缓存把 301 也缓存，后续用户全被跳到 http（可配合中间人）或跳到 `X-Forwarded-Host` 指定的域。
- **DoS**：把 404/500 页面缓存到高流量 URL 上（cache poisoning DoS），让正常用户拿到错误页；或用超大 `Cache-Control: max-age` 的响应占满缓存。

升级的前提是「响应可缓存」：`Cache-Control: public` 且无 `Set-Cookie`，或缓存配置忽略了这些。若响应带 `Set-Cookie`，多数 CDN 不缓存；但配置错误时仍会缓存，这时投毒更值钱。

CTF 判分通常看「bot 是否拿到被污染的页面」，所以投毒后要用干净会话（无自定义头、无 cookie）验证，模拟真实用户。

三条升级路径的可利用性判据不同，要分开验：

- **XSS 型**要求「反射点未转义」且「反射点在可执行上下文」（`<script src>`、`<base href>`、内联 JS 字符串）。若反射点落在 HTML 属性里且被 `htmlspecialchars` 处理过，则不可用，除非能找到 `javascript:` 伪协议拼接。
- **重定向型**要求「应用信任该头做拼 URL」且「3xx 响应被缓存」。很多 CDN 默认不缓存 301/302，这时要先确认缓存规则，或改用「302 + 静态资源路径」的组合骗过缓存。
- **DoS 型**只需「错误响应可缓存」，通常最容易成立但收益最低（CTF 里一般不给分）。它常被当成「投毒确实生效」的旁证：先验证 404 能被缓存到首页，再换 payload 做 XSS。

还有一个常被忽略的放大器：**同一缓存键下的多路径**。若 `/`、`/index.html`、`/index` 在缓存层归一为同一条，攻击者只要污染其中任意一个，三个入口全部受影响；反之若额层不归一，就要分别投毒，工作量乘以入口数。做题时先用三种路径各请求一次，比 `Age` 是否一致来确认归一关系。

### 6. Vary 缺失与缓存欺骗

`Vary` 告诉缓存「这个响应随哪些请求头变化」。若应用按 `Accept-Language` 返回不同语言却不发 `Vary: Accept-Language`，缓存就会把一种语言的响应发给所有人——这是「Vary 缺失」型投毒，不需要未键化 header，只需要一个影响响应的头。

`Vary: *` 表示不可缓存；`Vary: Cookie` 会让缓存按 cookie 分键（多数 CDN 直接不缓存）。

缓存欺骗（web cache deception）是另一条路：让缓存把「私有页面」当成「静态资源」缓存。手法是路径混淆——`/account/profile.css`、`/account/profile;.css`、`/account/profile%00.css`、`/account/profile/..%2fprofile.css`。后端路由把 `/account/profile` 匹配到用户页且忽略后缀，缓存却按 `.css` 后缀缓存它；攻击者随后请求同一 URL 即可读到受害者的账户页（若受害者先访问过）。

判据：先确认「后端返回的是私有内容」（含用户名/邮箱），再确认「缓存把它当静态资源」（响应头 `Content-Type: text/css` 但 body 是 HTML，或 `X-Cache: HIT` 且无 `Cache-Control: private`）。

防御侧对应的是「缓存规则按扩展名」与「路由忽略后缀」这对组合，任一修复即可阻断。

Vary 缺失型投毒的判据链更短：响应内容随某头变化（用两个不同的头值各请求一次，body 不同）→ 响应头没有 `Vary` 包含该字段 → 该响应可缓存（`Cache-Control: public` 或 CDN 默认缓存该路径）→ 用「受害者的头值」先请求一次让缓存记住，再以「无该头」请求读回。CTF 中常见的是 `Accept-Language`（语言首页）与 `User-Agent`（移动版/桌面版）两类。

缓存欺骗与投毒的区别要分清：投毒是「让所有人拿到攻击者的响应」，欺骗是「让攻击者拿到受害者的响应」。前者改写共享缓存，后者依赖受害者先访问、攻击者后读取；判分模型不同，验证方式也不同（投毒用干净会话读，欺骗用受害者 cookie 写后自己读）。

欺骗成功还需要「路径能通过缓存规则、又能命中私有路由」这一对条件。若目标的缓存规则是「所有 `.css` 都缓存 1 小时」，而路由是「前缀匹配、忽略后缀」，条件就成立；若路由严格匹配（`/account/profile` 精确相等），后缀变体只会 404，此时要换「路径参数」（`/account/profile;.css`）或「编码后斜杠」（`/account/profile%2f..%2fprofile.css`）看解析器差异。

### 7. 缓存实现差异与防御核对

不同缓存的默认行为差异很大，投毒前先认实现：

| 实现 | 默认键 | 特殊行为 |
| --- | --- | --- |
| Varnish | `req.url` + `Host` | `hit-for-pass`、`beresp.ttl` 可被 VCL 改 |
| Nginx | `$scheme$proxy_host$request_uri` | 默认忽略 `Set-Cookie` 的存在，需 `proxy_ignore_headers` |
| CloudFront | path + query 白名单 | 未在白名单的 header 不转发给源站 |
| Cloudflare | 规范化 URL | 部分静态后缀忽略 query；`Vary` 支持有限 |
| Fastly | URL + 显式 header | VCL 里可 `hash` 任意字段 |
| Akamai | CP code + 可配键 | 有「cache key 查询参数」白名单 |
| Squid | `storeurl` | 老式 `refresh_pattern` 决定 TTL |

**为什么这么排**：按「默认键的宽度」从窄到宽排。CloudFront/Cloudflare 的白名单最窄（不转发未列 header），Akamai 次之，Varnish/Fastly 全可控，Nginx/Squid 是自建缓存、默认键只看 URL。窄键 → 未键化输入多 → 投毒面大；宽键 → 要绕过键本身（归一化差异）。

防御核对清单：`Cache-Control: private/no-store` 是否覆盖所有用户相关响应、`Vary` 是否覆盖所有影响响应的头、缓存键是否包含所有影响响应的输入、静态后缀规则是否可能命中动态路由、CDN 是否剥掉攻击者可控的转发头。CTF 里遇到「已经修好一半」的题，就找漏掉的那一条。

核对顺序建议从「键」到「头」再到「后缀」：先确认缓存键是否包含所有影响响应的输入（不是就赢了一半），再确认 `Vary` 与转发头是否被剥，最后看静态后缀规则。三者任意一条漏掉都足以打通，且从外到内排查成本递增——先做最便宜的键检查。

还有一个容易误判的点：`Cache-Control: no-cache` 不等于「不缓存」，它表示「可以存但每次要回源验证」；真正禁止存储的是 `no-store`。看到 `no-cache` 不要立刻放弃，它仍可能被中间层当作可缓存对象，尤其是配置粗糙的自建缓存。

`private` 的语义是「只允许浏览器等私有缓存存储」，共享缓存必须跳过。若共享缓存仍返回 `HIT`，说明它忽略了这个头——这是典型的配置缺陷，可直接作为投毒前提。

最后是验收：干净会话取到污染内容后，还要确认「清理缓存后是否恢复」。有些题故意让污染持续到 TTL 结束，验收时记录 `Age` 与剩余 TTL，能证明污染窗口覆盖了 bot 访问时刻。

## 攻击链与解题流程

### Step 1：确认缓存层与键

**前置条件**：目标可访问；能发自定义头。

**命令**：

```bash
curl -sI https://t/ | grep -Ei 'x-cache|cache-status|age|via|x-served-by'
curl -sI 'https://t/index.html?cb=1' | grep -i age
curl -sI 'https://t/index.html?cb=2' | grep -i age
```

**预期输出**：出现 `X-Cache: HIT/MISS`、`CF-Cache-Status`、`Age` 递增，说明有共享缓存。

**失败分支**：

- 无任何缓存头 → 可能无缓存或头被剥，用响应时间差与内容差异辅助判断。
- `Age` 不递增 → 不可缓存（`no-store`/`private`），换静态资源。

### Step 2：找未键化输入

**前置条件**：已确认缓存存在。

**命令**：

```bash
# 给候选头塞 marker，看是否反射
for h in X-Forwarded-Host X-Forwarded-Scheme X-Forwarded-Proto X-Host X-Original-URL; do
  printf '%s: ' "$h"
  curl -s -H "$h: marker999.example" https://t/ | grep -c marker999
done
```

**预期输出**：某几个头的 marker 计数 > 0，说明被反射进 HTML/`Location`；计数为 0 的继续用 Param Miner 扫。

**失败分支**：

- 全部为 0 → 用 Param Miner 批量扫参数与头，或改看 `Vary` 缺失。
- 反射但每次响应不同 → 该头进了键，或响应不可缓存。

### Step 3：在 buster URL 上投毒

**前置条件**：已找到反射头；目标响应可缓存。

**命令**：

```bash
# 用唯一 buster 确保 MISS，再投毒
curl -s -H 'X-Forwarded-Host: evil.example' 'https://t/?cb=abc123' -o /dev/null
# 去掉 buster，看是否命中被污染的缓存
curl -s https://t/ | grep -o 'evil.example' | head -1
```

**预期输出**：第二次请求（无自定义头）里出现 `evil.example`，说明污染进了共享缓存。

**失败分支**：

- 第二次没有 marker → buster 版本与原版本不是同键，换参数顺序/重复参数再试。
- 第二次有 marker 但很快消失 → TTL 太短，缩短两步间隔或找长 TTL 资源。
- 第二次返回 403/404 → 可能是 WAF 拦了带攻击者域名的响应，换成路径型 payload 再试。

### Step 4：用干净会话验证影响

**前置条件**：已投毒成功。

**命令**：

```bash
# 模拟真实用户：无自定义头、无 cookie
curl -s https://t/ | grep -E 'evil\.example|profile' | head
```

**预期输出**：干净请求也拿到污染内容（脚本地址、跳转域名、私有数据），说明影响扩散。

**失败分支**：

- 干净请求正常 → 只影响带头的请求，投毒无效，换未键化维度。
- 命中但内容被转义 → 换注入点（`Location` 比 HTML 更稳）。
- 干净请求拿到的是「另一份污染」→ 说明键里含 cookie/UA，需先确认键构成。

### Step 5：升级为 XSS/重定向/欺骗

**前置条件**：已确认污染可扩散。

**命令**：

```bash
# 重定向型：看 Location 是否带攻击者域
curl -sI -H 'X-Forwarded-Scheme: http' 'https://t/?cb=zz' | grep -i location
# 欺骗型：静态后缀 + 私有路径
curl -s -b 'session=VICTIM' https://t/account/profile.css | head -5
```

**预期输出**：`Location` 指向攻击者域，或 `.css` 路径返回账户页 HTML，且 `X-Cache: HIT`。

**失败分支**：

- 无 `Location` → 应用不信任该头，换 `X-Forwarded-Host`。
- 返回 404 → 后缀不被路由匹配，换 `;.css`/`%00.css` 变体。

## 常见变体与绕过

- **X-Forwarded-Host 键化投毒**：反射进绝对 URL。
- **X-Forwarded-Scheme 重定向**：强制 301 到 http/攻击者域。
- **Fat GET**：GET 带 body，缓存按 URL 键、后端读 body。
- **参数伪装（parameter cloaking）**：`;` 或 `%26` 让缓存与后端解析出不同参数集。
- **重复参数**：`a=1&a=2`，缓存取最后一个、后端取第一个。
- **空 query**：`/x?` 与 `/x` 是否同键。
- **缓存欺骗**：`/private/profile.css` 后缀混淆。
- **Vary 缺失**：按 `Accept-Language`/`User-Agent` 变化却不发 `Vary`。
- **DoS 投毒**：把 404/500 缓存到首页。
- **多级缓存**：CDN + 源站 Nginx 双层，投毒要两层都命中。
- **Host 头投毒**：`Host: evil.example` 进键但应用信任它。
- **方法覆盖**：`X-HTTP-Method-Override: POST` 让 GET 走写路径。

## 工具与脚本模板

- **Burp Param Miner**：批量找未键化输入。
- **Burp Repeater**：手工投毒与对比。
- **Turbo Intruder**：批量 buster 与时间差统计。
- **`curl -H`/`--resolve`**：自定义头与 Host 覆盖。
- **`ffuf`**：路径变体与后缀混淆枚举。
- **`nuclei`**：缓存投毒模板（谨慎，可能污染目标）。
- **`varnishlog`**：本地 Varnish 观察 `hit/miss` 与 `vcl_hash`。
- **`nginx -T`**：核对 `proxy_cache_key`。
- **`cdn-cgi/trace`**：Cloudflare 边缘节点信息。
- **`mitmproxy`**：观察 CDN 实际缓存头。
- **`dig`**：确认 CDN 回源域。
- **自写 Python**：见下，缓存键探测骨架。

```python
#!/usr/bin/env python3
"""只读探测：同一路径不同变体是否命中同一缓存（看 Age/X-Cache）。"""
import sys
import urllib.request

BASE = sys.argv[1].rstrip("/")
VARIANTS = ["", "/", "?", "?a=1", "?a=1&a=2", "?A=1", ";x=1", "%2f"]

def probe(path: str) -> str:
    req = urllib.request.Request(BASE + path, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            age = resp.headers.get("Age", "-")
            cache = resp.headers.get("X-Cache", resp.headers.get("CF-Cache-Status", "-"))
            return f"{path!r:16} age={age:>4} cache={cache}"
    except Exception as exc:  # noqa: BLE001
        return f"{path!r:16} error={exc}"

for variant in VARIANTS:
    print(probe(variant))
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把反射当投毒 | 只有自己的请求被污染 | 用干净会话复验 |
| 忽略 buster | 每次都是 MISS | 先 buster 再投毒 |
| TTL 太短 | 污染几秒后消失 | 找长 TTL 资源 |
| 头进键 | 换头就 MISS | 找未键化头 |
| 响应带 Set-Cookie | 缓存不生效 | 换无 cookie 的端点 |
| 只测 CDN 一层 | 源站缓存仍脏 | 双层都验 |
| 用 GET body 被剥 | 后端读不到 | 确认 CDN 是否转发 body |
| 误判 404 | 以为投毒失败 | 看 `X-Cache` 而非 body |
| 忽略 `Vary` | 语言/UA 投毒误判 | 先看响应头 |

## 进阶方向

- 缓存键注入（把攻击者可控值塞进键）。
- 多级缓存与 `hit-for-pass` 的交互。
- HTTP/2 与缓存键归一化的差异。
- 缓存欺骗的路径混淆自动化。
- 用 `Age` 与 `Date` 反推 CDN 内部时钟。

## 参考来源

- [PortSwigger: Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning) — 访问于 2026-12-14
- [PortSwigger: Web cache deception](https://portswigger.net/web-security/web-cache-deception) — 访问于 2026-12-14
- [James Kettle: Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning) — 访问于 2026-12-14
- [James Kettle: Web Cache Entanglement](https://portswigger.net/research/web-cache-entanglement) — 访问于 2026-12-14
- [RFC 9111 HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111) — 访问于 2026-12-14
- [Varnish: vcl_hash](https://varnish-cache.org/docs/trunk/users-guide/vcl-hashing.html) — 访问于 2026-12-14
- [Cloudflare: Cache Rules](https://developers.cloudflare.com/cache/how-to/cache-rules/) — 访问于 2026-12-14
- [Fastly: Caching](https://www.fastly.com/documentation/guides/full-site-delivery/caching/) — 访问于 2026-12-14
