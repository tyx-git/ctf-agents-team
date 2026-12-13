---
title: "CTF Web - CAS 与 SSO 单点登录：票据伪造、断言注入与代理信任"
categories: ["web"]
topics:
  - "CAS 协议流程与 ticket 生命周期（TGT/ST/PGT/PT）"
  - "SAML/OIDC 断言解析缺陷与签名校验绕过"
  - "castgc/TGC cookie 与 ticket 参数的可控注入面"
  - "IdP 代理信任、服务列表与 URL 重定向链"
signals:
  - "登录跳转出现 /cas/login?service= 或 /sso/saml/SSO，302 的 Location 里带 service 参数"
  - "响应里有执行时间 2026 与 castgc=TGT- 前缀的 cookie，或 SAMLResponse 为 base64 且以 PHNhbWw 开头"
  - "回调地址校验只比对前缀，把 service 改成 https://evil@target/ 仍被接受"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - CAS 与 SSO 单点登录：票据伪造、断言注入与代理信任

> **适用版本**：Apereo CAS 5.x–7.x、SAML 2.0 Web Browser SSO（POST/Redirect 绑定）、OIDC Core 1.0；实际行为取决于 SP 使用的解析库与 service registry 配置，以目标环境实测为准。
> **最后更新**：2026-12-10
> **覆盖**：CAS 票据生命周期、REST 票据端点、SAML 断言与签名覆盖范围、OIDC/JWT 校验缺口、service 与 RelayState 重定向链、PGT 代理信任、属性提权与横向。
> **参考**：Apereo CAS Protocol 3.0、OASIS SAML 2.0 Core、OpenID Connect Core 1.0、W3C XMLDSig、NIST SP 800-63C。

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

先做三次判读，再决定打哪条链。①跳转落在 /cas/login?service= 上是 CAS 协议栈，身份本体在服务端票据存储里，cookie 里的 TGT 只是句柄。②请求体出现 SAMLResponse 是 SAML Web Browser SSO，焦点立刻从"口令"转到"签名覆盖了哪个节点、业务读取哪个节点"。③带 redirect_uri 与 state 的回调是 OAuth2/OIDC 授权码模式，重点是回调白名单与 id_token 的 claims 校验。

两条经验比协议细节更值钱：CAS 1.0/2.0 协议本身不含签名，谁能控制 service 指向的 CAS 端，谁就能给任意用户发断言；SSO 的信任是"下游无条件相信上游"，打穿点通常在最弱的一个 SP，而不是最硬的 IdP。

| 入口形态 | 协议 | 首个检查点 |
| --- | --- | --- |
| /cas/login?service= | CAS 2.0/3.0 | castgc、ST 一次性、serviceValidate |
| /sso/saml/SSO + SAMLResponse | SAML Web SSO | 签名覆盖节点、Recipient、Audience |
| /oauth2/authorize?redirect_uri= | OAuth2/OIDC | redirect_uri 校验、state、code 复用 |
| /realms/{r}/protocol/openid-connect/auth | Keycloak OIDC | discovery、jwks、kid 来源 |

- 看到 302 的 Location 带 ?service= 或 ?ticket=ST-，说明票据流刚开始，下一步用 curl -i 关掉自动跟随，逐跳记录 Location 与 Set-Cookie。
- 看到 castgc=TGT- 且带 Path=/cas/，说明已持有 TGT，下一步测 /cas/v1/tickets 是否可匿名调用、该 TGT 能否换任意 service 的 ST。
- 看到 SAMLResponse 以 PHNhbWw 开头，说明 base64 解出来是 <samlp: 开头的 XML，下一步数 Assertion 个数并比对 ds:Reference@URI 指向。
- 看到 id_token 是三段点分 base64url、以 eyJ 开头，说明是 JWT，下一步解 header 看 alg/kid/jku，解 payload 看 aud/iss/nonce。
- 看到 /cas/proxyCallback 或参数里出现 pgtIou，说明代理模式开启，下一步测 pgtUrl 是否受 service registry 约束、PGT 能否被投毒。
- 看到 service 只比对前缀，说明白名单可绕，下一步依次试 @、子域后缀、//、..%2f、双重编码五种写法。

```bash
# 关掉自动跟随，逐跳看 302 与 Set-Cookie
curl -i -s -D - -o /dev/null 'T:8080/cas/login?service=T:3000/'
# 拿到 ticket 后单独验一次，看返回的是成功节点还是失败码
curl -s 'T:8080/cas/serviceValidate?service=T:3000/&ticket=ST-xxx' | xmllint --format -
```

一条基线不要省：先用合法账号完整走一遍，保存每一跳的原始请求与响应。后面所有"绕过了"的判断都要拿这条基线做对照，否则很容易把"旧 session 还在"误判成"攻击成功"。

## 核心知识点

### 1. CAS 票据全生命周期：TGT → ST → PGT/PT

- 入口是 /cas/login?service=，认证通过后服务端生成 TGT（TGT- 前缀 + 随机串），以 castgc cookie 下发，默认 Path=/cas/。
- TGT 有效期是小时级，ST 有效期是秒级且一次性；同一个 ST 提交两次，第二次只会得到 INVALID_TICKET，这是验证"票据是否真的一次性"的最快实验。
- 登录成功后 302 到 service?ticket=ST-...，业务后端再调 /cas/serviceValidate?service=&ticket= 校验；成功时返回 <cas:authenticationSuccess>，身份在 <cas:user>。
- 失败节点是 <cas:authenticationFailure code="...">，code 取值 INVALID_TICKET / INVALID_SERVICE / INVALID_REQUEST 能反推服务端先校验哪一项。
- renew=true 强制重新认证；gateway=true 在未登录时静默把用户送回 service 而不签发票据，这两个参数是绕登录页、制造"已登录"假象的常用杠杆。
- 代理模式：serviceValidate 额外带 pgtUrl= 时，响应里出现 proxyGrantingTicket（PGT-）与 proxyGrantingTicketIou（PGTIOU-），同时回调 pgtUrl 把 PGT 交给 service。
- service 用 /cas/proxy?pgt=PGT-&targetService= 换 PT-；/cas/proxyValidate 同时接受 ST 与 PT，并会沿代理链校验发起方。
- REST 面：POST /cas/v1/tickets（username/password）返回 201 且 Location 头就是 TGT；POST /cas/v1/tickets/{TGT}（service=）返回 ST；DELETE 同路径销毁 TGT。
- 票据前缀本身就是指纹：TGT-、ST-、PT-、PGT-、PGTIOU-，从响应、日志、Referer 里都能直接抽出来做资产测绘。
- castgc 通常是 HttpOnly，但 Secure 与 SameSite 经常缺失；配合任意子域的 XSS 即可跨站取走 TGT。
- /cas/logout?service= 会销毁 TGT 并 302 回 service，service 不校验时就是开放重定向。
- 部分实现同时暴露 /cas/serviceValidate?format=JSON 与 /cas/p3/serviceValidate，JSON 化后的字段名与解析顺序差异会带出新的注入面。
- 票据与 session 是两层：业务侧 session 可能缓存了首次登录的身份，换票据不会改变已有会话，必须清 cookie 重来。
- 多数实现不把用户名写进 TGT 值，别指望从 cookie 里直接读出身份；只能换 ST 后看 <cas:user> 才知道这张 TGT 属于谁。
- TGT 过期与销毁是两条路径：DELETE /cas/v1/tickets/{TGT} 主动销毁，logout 走单点登出；测试时先确认哪条真的让旧票据失效。
- pgtUrl 在规范里要求使用受信传输层，但 CTF 实现常退化成"任意地址都回调"，这一条退化就是 PGT 泄漏的入口。

### 2. 断言与响应解析：命名空间、XML 实体与属性信任边界

- <cas:serviceResponse> 的命名空间前缀取决于实现：cas:、cas2: 或默认命名空间；客户端若按字符串 contains("authenticationSuccess") 判断，换前缀或插同名节点即可误导。
- 更常见的是"取第一个匹配节点"：文档里放两个 authenticationSuccess，校验看第一个、业务读最后一个，两者身份不同，这就是最小的断言注入。
- user 字段的去向决定危害：被拼进 X-Remote-User、X-Forwarded-User、uid 等请求头时是头注入；被拼进 SQL/LDAP 过滤器时是注入；被写进日志时是日志伪造。
- 若 user 允许换行，可尝试在用户名里塞 CRLF 制造额外请求头，观察后端是否把后续行当成新头解析。
- 属性释放往往比 user 更值钱：memberOf、isAdmin、role、groups 常被直接喂给授权判断，IdP 释放的普通属性可能在某个 SP 上就是管理员标记。
- 属性名大小写与命名空间：isAdmin 与 isadmin、cas:isAdmin 与无前缀 isAdmin 在宽松解析下等价、在严格解析下不等价，这条差异就是绕过判据。
- XML 实体面：若 ticket 或 service 参数被拼进服务端生成的 XML/HTML 再解析，可试 XXE（外部实体读文件）与 billion laughs（实体指数展开打满内存）。
- 反向利用：多数客户端只解析文本、不禁止 DTD；提交 <!DOCTYPE> 后观察是 500、超时还是回显，能区分三种解析器行为。
- 空白与文本节点：<cas:user>admin</cas:user> 与带换行缩进的写法，在 trim 与不 trim 的实现里得到不同身份，注册 " admin" 这类账号即可验证。
- CDATA 与转义：<![CDATA[admin]]> 与 admin 在字符串比较下可能不同，在 DOM 文本值下相同，这类差异决定伪造值是否要二次编码。
- 断言重放：同一份 serviceResponse 重复 POST 给业务，若仍能建立会话，说明业务完全信任客户端提交的断言，不需要任何伪造技巧。
- 假 CAS 端是最短路径：CAS 2.0 无签名，只要能让 SP 把校验地址指向你控制的端点，返回任意 user 就能登录。
- 签名缺失时先别急着构造 XSW：删掉整段 Signature 重放一次，能省掉后面几小时的无用功。
- 解析错误信息本身是情报：报 "Invalid XML" 说明进了解析器，报 401 说明压根没到解析层，两种结论对应完全不同的下一步。

### 3. SAML：编码结构、签名覆盖范围与条件校验

- SAMLResponse 的编码分绑定：POST 绑定是 base64(XML)；Redirect 绑定是 base64(raw deflate(XML)) 再 URL 编码，解码要先 unquote、再 base64 -d、再按 zlib wbits=-15 解压。
- 解码后先 xmllint --format 看结构，第一件事是数 Assertion 个数与 ds:Reference@URI 指向的 ID，判断"签的是 Response 还是 Assertion"。
- 只签 Response 不签 Assertion 时断言可整体替换；只签 Assertion 不签 Response 时 StatusCode、InResponseTo、Destination 可改。
- StatusCode 必须是 urn:oasis:names:tc:SAML:2.0:status:Success；只看 Assertion 不看 Status 的实现可以拿失败响应当登录票据。
- SubjectConfirmationData 的 Recipient、NotOnOrAfter、InResponseTo 三个字段必须校验；缺 Recipient 能把给 A 的断言打给 B，缺 NotOnOrAfter 能无限重放。
- Conditions/AudienceRestriction 不校验时，同一 IdP 下任意 SP 的断言可以跨站复用，这是多 SP 场景最省力的一枪。
- XML Signature Wrapping：保留原签名断言当诱饵，另插一份伪造断言，利用"验签按 URI 找节点、业务按位置取节点"的错位。
- 注释与 ID 截断：在 ID 属性或文本节点里插 <!-- -->，制造"剥离注释后拼接"与"按原文比较"的分歧。
- 证书来源是高频缺口：SP 若从文档里的 KeyInfo 取证书而不比对预置指纹，用自签证书重签即可通过。
- 算法降级：把 rsa-sha256 改成 rsa-sha1 甚至 hmac-sha1，用公开证书当 HMAC 密钥，能否成功取决于库是否允许算法协商。
- 签名规范化差异（c14n）：命名空间声明位置、属性顺序、注释保留策略都可能造成"验签通过但内容不同"。
- 典型判据：删掉整段 Signature 后重放仍能登录时，问题根本不是 XSW，而是完全没验签，直接改 NameID 即可。
- 属性语句与身份分离：NameID 是身份，AttributeStatement 是授权；很多 SP 只校验 NameID 的签名覆盖，属性块却从另一条解析路径读取。
- 时间窗口：NotBefore 与 NotOnOrAfter 都该校验，只校验其一时可以把窗口向前后任意拉伸，配合重放构造长期票据。
- 元数据面：SP 拉取 IdP 元数据的地址若可控，就是 SSRF；元数据签名不校验时可直接替换 IdP 的证书与端点。

### 4. OIDC/JWT：算法、密钥来源与 claims 校验

- id_token 是三段点分 base64url，header 以 eyJ 开头；alg、kid、jku、x5u、typ 全部由持有者可控。
- alg:none：header 改成 {"alg":"none"}、签名段留空，库若允许 none 且不强制算法白名单即可伪造任意 claims。
- HS256/RS256 混淆：服务端拿公钥当 HMAC 密钥去验 HS256，此时用公开或推导出的公钥签名即可通过。
- kid 注入：kid 被拼进文件路径时可用 ../../ 读任意文件当密钥；被拼进 SQL 时可 UNION 出自己控制的密钥。
- jku/x5u 指向自建 JWKS：服务端只要会去拉取，就等于把验签公钥交给攻击者；同时它还是一个现成的 SSRF 面。
- jwk 内嵌：header 里直接带 jwk 字段，部分库会优先用它而不是服务端配置的密钥。
- aud 不校验：给 A 应用签的 token 能登 B 应用；iss 不校验：任意自建 IdP 的 token 都被接受。
- nonce 不校验时重放与 mix-up 成立；state 缺失时授权码注入与 login CSRF 成立。
- exp/iat/nbf 不校验时过期 token 永久有效；at_hash/c_hash 不校验时 token 与授权码可被替换。
- redirect_uri 是 OAuth 的信任锚：即使精确匹配，也可能被同域开放重定向端点绕过，最终把 code 送到攻击者手里。
- PKCE 缺失时拦截到的 code 可被直接换 token；code 未标记已用时还能二次兑换。
- 判据：改一位 payload 后仍返回 200 与业务数据，说明签名或 claims 至少有一项没校验；先用最小改动定位是哪一项。
- 授权码与 id_token 的绑定：code 换 token 时不校验 redirect_uri 是否与授权时一致，就能把 code 换个回调地址再兑换。
- JWKS 缓存与轮换：kid 不在缓存里时的回源行为、未知 kid 是否回退到第一把钥匙，都是可测的实现差异。
- 登出与刷新：refresh_token 不绑定 client 或不做轮换时，一次泄漏可长期续命，比伪造 id_token 更稳。

### 5. 重定向与代理信任：service / RelayState / redirect_uri 的四种绕过

- 前缀匹配：白名单写 T:3000，则 T:3000.evil.example 通过；把可控域名拼在合法前缀后面是最常见的一枪。
- userinfo 绕过：T:8443@evil.example 这类写法在"取 @ 前主机"与"按整串比较"的实现间产生分歧，浏览器实际访问 @ 之后的主机。
- 子域与后缀：只比对后缀时用 evil-target.example；只比对主域时先用子域接管（过期 CNAME、可注册的二级域）再打。
- 路径穿越：/cas/../evil、/%2e%2e/、..%2f 在代理与后端规范化时机不一致时会落到别的路径，再叠加双重编码。
- 协议相对与反斜杠：//evil.example、\\evil.example 在浏览器里都按跨站处理，但很多白名单只解析 scheme。
- 大小写、端口、末尾点：TARGET.example、T:80、target.example. 在部分解析器里与白名单不等价，逐个作为变体试。
- RelayState 在 SAML 里原样回传，SP 若拿它做跳转目标就是开放重定向；塞 javascript: 或 data: 时还要看是否落在 href 或 location 赋值里。
- 代理回调：CAS 用 pgtUrl 回调 service 交付 PGT，若 pgtUrl 不受 registry 约束，把 pgtUrl 指向自己即可拿到该 service 的 PGT。
- 反向投毒：service 侧的 /cas/proxyCallback 若不校验来源，攻击者可伪造 pgtIou/pgtId 对，污染服务的 PGT 存储。
- X-Forwarded-Host 被信任时可污染回调与密码重置链接；X-Forwarded-For 被信任时可绕过 proxyCallback 的 IP 白名单。
- cookie 域覆盖：低权限子域可写 Domain=.target.example 的 castgc，影响高权限子域的 SSO 判定（cookie tossing）。
- 判据：改 service 后 302 的 Location 是否真的落在外部主机，而不是被二次跳转回登录页。
- 白名单是"服务列表"还是"字符串表"：前者有注册与属性策略，后者只是比对；从 /cas/services 或配置泄漏能直接分清。
- 同域开放重定向是放大器：只要有一个 /jump?url= 端点，就能用它把精确匹配的 redirect_uri 变成任意跳转。

### 6. 提权与横向：从"能登一个应用"到"代表任意用户"

- 先找 IdP 的管理面：/cas/status、/cas/actuator、/cas/v1/tickets、/cas/services；未授权可读时能直接枚举 service 与属性释放策略。
- service registry 里的 allowedAttributes 决定每个 SP 能拿到哪些属性；找到释放 isAdmin/memberOf 的 SP，比在登录页硬打省力得多。
- REST 票据端点是提权捷径：拿到任意账号口令（或默认口令）即可换 TGT，再换任意 service 的 ST，全程不需要浏览器。
- 拿 TGT 等于拿身份：多数实现只校验 TGT 是否有效，不校验"这张 TGT 是不是为该 service 签发的"。
- PGT 比 TGT 更危险：它代表"某个 service 可以代理用户"，可向任意 targetService 申请 PT，横向面覆盖整个信任域。
- 单点登出是反向杠杆：/cas/logout?service= 的 service 反射可做钓鱼落地页，也可构造链式注销打 DoS。
- 属性提升：普通 SP 释放的属性若被管理 SP 信任（同一套 SSO 中间件），改属性即等于改角色。
- 会话固定：登录前后 session id 不变时，可先给受害者一个已知 session，再诱导其 SSO 登录，完成接管。
- 信任链推演：列出所有 SP，标出"哪个 SP 会把断言里的 user 直接当管理员"，从最弱的 SP 反打 IdP。
- 内网直连：网关信任 X-Forwarded-* 时，绕过 SSO 网关直接访问后端端口，往往连票据都不需要。
- 判据：能否用换来的票据在一个"从未登录过"的 SP 上建立会话，能则说明信任是全网级的，而不是单点绕过。
- 审计痕迹也在响应里：Set-Cookie 的 Domain/Path、登录审计接口、/api/me 的 subject，都是确认身份是否真的换掉的证据。

## 攻击链与解题流程

### Step 1：协议指纹与入口归一

**目的**：判定 CAS/SAML/OIDC 哪一条栈，锁定登录入口、service 参数与回调地址，避免在错误的协议上浪费时间。
**命令**：`curl -i -s -D - -o /dev/null 'T:8080/cas/login?service=T:3000/'`
**失败分支**：404 或空白页时依次试 /cas/、/sso/、/auth/、/realms/、/saml/、/oauth2/；被 WAF 拦则换 UA、直连源站 IP 或走 127.0.0.1 主机头。

### Step 2：完整票据链与 cookie 观测

**目的**：把 TGT→ST→业务校验的每一跳原始请求留在手里，确认 castgc 的作用域与登录后的会话建立方式。
**命令**：`curl -i -s -c cj.txt -b cj.txt -D - -o /dev/null 'T:8080/cas/login?service=T:3000/'`
**失败分支**：需要验证码时转向 /cas/v1/tickets 的 REST 登录或默认口令；-L 吃掉中间跳就去掉 -L，逐跳用 -D - 记录 Location。

### Step 3：定位校验面

**目的**：确认谁在验票据或验签，找出"不校验"或"校验可绕"的那一层。
**命令**：`curl -s 'T:8080/cas/serviceValidate?service=T:3000/&ticket=ST-xxx' | xmllint --format -`
**失败分支**：返回 XML 但业务不读时转 SAML/OIDC 分支；返回 401 多半是 ST 已用过或 service 与申请时不逐字一致，重新申请后再验。

### Step 4：伪造与注入

**目的**：用假 CAS 端、伪造断言或算法混淆拿到目标身份，而不是只拿到"登录成功"。
**命令**：`python3 -c "import base64;print(base64.b64encode(open('resp.xml','rb').read()).decode())"`
**失败分支**：验签失败时先确认签名覆盖节点再转 XSW；完全无签名就直接改 user 字段；证书被盲信则用自签证书重签。

### Step 5：提权与横向

**目的**：从"能登一个应用"推进到"能代表任意用户"，验证影响面而不是停在单点登录成功。
**命令**：`curl -s -X POST 'T:8080/cas/v1/tickets' -d 'username=admin&password=xxx' -D -`
**失败分支**：REST 关闭时走 proxy/PGT 或 cookie 域投毒；属性不足时查 service registry 的 allowedAttributes 与 /cas/services 泄漏。

## 常见变体与绕过

- **假 IdP 直连**：让 SP 信任你控制的 CAS/SAML 端点，返回任意身份；判据是响应里的 <cas:user> 或 NameID 完全由你决定仍能换到业务 session。
- **断言未签名或仅外层签名**：删除 ds:Signature 或保留 Response 级签名只换 Assertion；判据是改 NameID 后 302 直接落在业务页。
- **XSW 位置错位**：多插一份 Assertion 让验签与业务读到不同节点；判据是文档里出现两个 ID 不同的 Assertion 且仍能登录。
- **算法混淆**：把 RS256 改 HS256 并用公钥当 HMAC 密钥，或直接 alg:none；判据是 header 改动后接口仍返回 200。
- **kid/jku 注入**：kid 拼进路径或 SQL，jku 指向自建 JWKS；判据是请求触发了对外连接，或换了密钥后签名被接受。
- **service 白名单绕过**：@、子域后缀、//、..%2f、双重编码五种写法；判据是 302 的 Location 落在非白名单主机。
- **RelayState 二次跳转**：SAML 回传的 RelayState 被 SP 当成跳转目标；判据是改 RelayState 后落地页变化且不回到登录页。
- **代理回调投毒**：向 /cas/proxyCallback 伪造 pgtIou/pgtId 对，或把 pgtUrl 指向自己；判据是后续 /cas/proxy 能换到别的 service 的 PT。

## 工具与脚本模板

- curl：逐跳观察 302 与 Set-Cookie，-D - 打印响应头，-o /dev/null 丢掉正文。
    - `curl -i -s -D - -o /dev/null -c cj.txt -b cj.txt 'T:8080/cas/login?service=T:3000/'`
- curl + REST：直接拿 TGT 或换 ST，注意 201 与 Location 头。
    - `curl -s -X POST 'T:8080/cas/v1/tickets' -d 'username=u&password=p' -D -`
- jwt_tool：改 alg/kid/claims 并重签，-T 交互改、-X a 试 none、-X s 试密钥混淆。
    - `python3 jwt_tool.py 'eyJ...' -T`
- 假 CAS 端：用静态目录返回 <cas:authenticationSuccess>，再把 SP 的校验地址指过来。
    - `php -S 127.0.0.1:9000 -t fake_cas`
- xmllint：格式化 SAML 响应并做 XPath 定位，--c14n 用于比对规范化差异。
    - `xmllint --format resp.xml | head -n 80`
- 解码链：SAML 的 base64 与 raw deflate 分两步，别把 Redirect 绑定当 POST 绑定。
    - `base64 -d resp.b64 | python3 -c 'import sys,zlib;print(zlib.decompress(sys.stdin.buffer.read(),-15).decode())'`
- openssl：看签名算法与证书指纹，确认 SP 是否可能盲信 KeyInfo 里的证书。
    - `openssl x509 -in cert.pem -noout -fingerprint -sha256`
- 浏览器 DevTools：在 302 链上打断点，Application 面板核对 castgc 的 Domain/Path/SameSite。
    - `Network → Preserve log → 逐跳看 Set-Cookie`
- Burp/代理改包：逐字改 service、RelayState、SAMLResponse 后重放，Content-Length 让工具自动重算。
    - `Repeater 里改完先看 302 的 Location，再看 Set-Cookie`
- xmlsec / SAML Raider：重签与验签对照，确认"验签通过"发生在哪个节点上。
    - `xmlsec1 --verify --pubkey-cert-pem cert.pem resp.xml`
- 差异比对：两份规范化结果 diff，找注释、命名空间、属性顺序造成的错位。
    - `diff <(xmllint --c14n a.xml) <(xmllint --c14n b.xml)`

伪造响应的最小骨架（命名空间按抓包替换，不要照抄）：

```python
ns = "urn:cas"  # 换成目标实际使用的命名空间 URI
xml = f'''<cas:serviceResponse xmlns:cas="{ns}">
  <cas:authenticationSuccess>
    <cas:user>admin</cas:user>
    <cas:attributes><cas:isAdmin>true</cas:isAdmin></cas:attributes>
  </cas:authenticationSuccess>
</cas:serviceResponse>'''
open("resp.xml", "w").write(xml)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反复出现 INVALID_TICKET | ST 一次性且已过期，或 service 与申请时不逐字一致 | 每次重放前重新申请 ST，service 字节级保持一致 |
| 解 SAMLResponse 得到乱码 | 把 Redirect 绑定的 deflate 当成纯 base64 | 先 URL 解码，再 base64 -d，再 zlib wbits=-15 |
| 改完断言仍登录为原用户 | 业务读的是 session 而不是断言，或旧 cookie 未清 | 清 cookie jar 后重放，比对 /api/me 的 subject |
| 自签证书重签后验签失败 | SP 预置了 IdP 证书指纹，没有走 KeyInfo | 找泄漏的私钥或测试证书，否则转 XSW 与未验签分支 |
| alg:none 返回 401 | 库强制要求签名或固定了算法白名单 | 转 HS256+公钥混淆、kid 注入或 jku 指向 |
| service 改了仍被拒 | 白名单精确匹配且走了 service registry | 转同域开放重定向端点、RelayState 或子域接管 |

- 验证：把同一个 ST 原样重放两次，第二次必须失败，否则目标把票据当成了可重放 token。
- 验证：把 serviceValidate 的返回值与业务页面显示的身份逐字比对，确认业务到底信哪个字段。
- 验证：清空 cookie 后重放伪造请求，排除旧 session 掩盖真实效果。
- 验证：对比 Set-Cookie 的 Domain/Path/SameSite，确认新会话确实覆盖了旧会话。
- 验证：换一个从未登录过的 SP 再试同一张票据，区分"单点绕过"与"全网信任"。

## 进阶方向

- 多 SP 场景下做信任链推演：找出哪个 SP 会把断言里的 user 直接当管理员，从它反打 IdP 是否可行。
- CAS 5/6/7 的端点差异：/cas/actuator、/cas/v1/tickets、/cas/services 在不同版本的默认鉴权不同，值得做版本矩阵。
- SAML 元数据拉取作为 SSRF 面，以及 SP 不校验元数据签名时替换 IdP 证书与端点的完整链路。
- OIDC discovery 文档被缓存投毒后，jwks_uri 与 authorization_endpoint 指向攻击者的利用条件。
- NameID Format 与 Pairwise 标识差异导致的跨 SP 关联，以及账号绑定（link account）流程的接管。
- 单点登出链式注销与 service 反射组合出的钓鱼页与 DoS，评估真实业务影响。
- 把 IdP 管理面（status、actuator、services）纳入常规枚举，找未授权配置读取与属性释放策略。

## 参考来源

1. Apereo CAS Protocol 3.0 Specification
2. OASIS SAML 2.0 Core、Bindings 与 Profiles
3. OpenID Connect Core 1.0 与 OAuth 2.0 授权框架
4. W3C XML Signature Syntax and Processing 1.1
5. NIST SP 800-63C 联邦身份断言与推荐实践
6. OWASP SAML Security Cheat Sheet 与 Authentication Cheat Sheet
