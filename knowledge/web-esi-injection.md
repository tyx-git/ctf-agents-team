---
title: "CTF Web - ESI 与边缘侧包含注入"
categories: ["web"]
topics:
  - "ESI/SSI 标签语法与处理链"
  - "缓存键与边缘侧变量污染"
  - "反向代理与源站解析差异"
  - "注入到内网请求的 SSRF 化"
signals:
  - "响应里出现 <esi:include>、<!--esi、<!--#include 等标签残留"
  - "前置有 Varnish/Fastly/Akamai/Cloudflare/Squid 之类缓存层"
  - "同一 URL 带不同 Host/X-Forwarded-* 返回不同缓存内容"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - ESI 与边缘侧包含注入

> **适用版本**：Varnish Cache 6.x/7.x、Fastly VCL 服务、Akamai EdgeSide Includes 行为、nginx `ngx_http_ssi_module`、Apache `mod_include`、Squid 5/6（需 `--enable-esi` 编译）
> **最后更新**：2026-12-10
> **覆盖**：ESI/SSI 标签语法与处理链、注入点判定、缓存键与缓存投毒、边缘与源站解析差异、SSRF 化与内网探测、检测与利用顺序、常见变体与绕过
> **参考**：Varnish Cache 文档、Fastly Edge Side Includes 文档、Akamai ESI 行为说明、Apache `mod_include` 文档、nginx `ngx_http_ssi_module` 文档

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

先分清"标签残留"和"标签被执行"：残留说明注入成功但解析没开，缺块说明解析开了且已经执行过，这两条路的打法完全不同。

- 缓存层判读：响应头出现 `Via`、`X-Cache`、`X-Cache-Hits`、`Age`、`Surrogate-Control`、`X-Served-By`、`X-Varnish` 或 `Server: Varnish`，基本可以确定前面有共享缓存层；一个都没有就别往 ESI 想。
- 组件判读：`Server` 里的 varnish / akamai / fastly / squid / ATS 决定标签方言；同一份 `<esi:include>` 在不同边缘的容错度差异很大。
- 缓存键判读：同一路径只改 `Host`、`X-Forwarded-Host`、`X-Forwarded-Proto`、`Accept-Encoding` 就返回不同内容，说明这些头进了键或进了渲染上下文。
- 时序判读：第一次请求是源站内容、第二次返回上一次的内容，且 `Age` 在涨，就是命中缓存；`Age` 恒为 0 说明该路径被排除在缓存外。
- 解析判读：注入一个必然 404 的子资源路径，页面出现空洞、长度变短或边缘日志多出一条子请求，说明标签被解析；标签原样可见说明未解析。
- 看到 `<esi:include>`、`<!--esi`、`<!--#include` 等标签残留，说明上游把用户输入当模板片段渲染了，下一步查该反射点能否进入被缓存的页面（评论、昵称、文件名、错误页）。
- 看到 Varnish/Fastly/Akamai/Cloudflare/Squid 之类缓存层特征，说明存在边缘解析面，下一步查该边缘是否开启 ESI（注入不存在的子资源看是否产生 404 子请求或页面空洞）。
- 看到同一 URL 带不同 `Host`/`X-Forwarded-*` 返回不同缓存内容，说明缓存键被请求头污染，下一步查能否把攻击者内容写进受害者会命中的那个桶。

第一分钟动作，按顺序做完再决定路线：

- 存一份完整响应头，标出所有缓存相关字段的原始值。
- 连发两次同一请求，记录 `Age` 与 `X-Cache` 的变化。
- 在最有希望的反射点注入探测标签，比较响应长度与状态码。
- 换 `Host` 与 `X-Forwarded-Host` 各发一次，看内容是否变化。

## 核心知识点

### 1. 标签与处理链

ESI 由边缘解析，SSI 由源站 Web 服务器解析，CTF 里常被混称，但触发条件与可利用面完全不同。

- ESI 核心指令：`<esi:include src="..." />` 引入片段、`<esi:vars>` 输出边缘变量如 `$(HTTP_HOST)`、`<esi:choose>/<esi:when>/<esi:otherwise>` 做条件分支、`<esi:remove>` 给不支持 ESI 的客户端降级。
- SSI 核心指令：`<!--#include virtual="/frag" -->` 按 URI 走内部子请求、`<!--#include file="x" -->` 按文件系统路径读、`<!--#exec cmd="id" -->` 执行命令、`<!--#echo var="..." -->` 回显变量。
- Varnish 的开关是 `vcl_backend_response` 里的 `set beresp.do_esi = true;`，只对 `Content-Type: text/html` 与 `application/xhtml+xml` 生效；未开启时标签原样透传给客户端。
- Fastly 的 ESI 同样限定 HTML 类 MIME，且要求响应可缓存；`Surrogate-Control: max-age=60` 决定边缘 TTL，`Edge-Control: no-store` 让边缘不落缓存。
- nginx 的 `ngx_http_ssi_module` 默认 `ssi off;`，开启后由 `ssi_types` 决定哪些 MIME 参与解析，`ssi_silent_errors` 影响错误是否可见。
- Apache 的 `mod_include` 需要 `Options +Includes`，`IncludesNOEXEC` 与 `XBitHack` 共同决定 `#exec` 是否可用，误配的老环境是 RCE 温床。
- Squid 的 ESI 需要 `--enable-esi` 编译且默认关闭；Apache Traffic Server 走独立 ESI 插件，行为又与前三者不同。
- 处理链顺序是固定的：源站响应 → 边缘检查 MIME 与缓存策略 → 解析标签 → 递归拉取子资源 → 拼接 → 返回客户端；标签在边缘的语义是"指令"而非文本。
- 由此推出核心结论：用户输入原样进入 HTML 响应，在无缓存层时只是 XSS 面；在有 ESI 的边缘上就升级为服务端模板注入面，执行者是边缘而不是浏览器。
- 与 XSS 的关键区别：标签不回显到客户端（被执行后消失）、不受 CSP 约束、请求源 IP 是边缘出口，因此日志里看到的是边缘在访问内网。
- 递归深度、总超时、子请求数都有护栏（Varnish 侧有 `esi_max_depth` 一类参数），嵌套过深会被截断或整页降级，利用时优先单层。
- 边缘变量命名空间是方言：`$(HTTP_HOST)`、`$(HTTP_COOKIE)`、`$(GEOIP_COUNTRY_CODE)` 这类只在部分实现里存在，写 payload 前先确认支持集。
- 转义只在解析前有效：`&lt;esi:include` 不会被解析，但应用若做 HTML 实体解码、Markdown 渲染或 `innerHTML` 拼接，标签会"复活"成可执行形态。
- MIME 是硬门槛：`text/plain` 与 `application/json` 里的标签不解析，利用时要先把响应类型扭成 HTML（改扩展名、加 `?format=html`、带 `Accept: text/html`）。
- 缓存与解析相互独立：未命中缓存时边缘仍在回源响应上做 ESI 解析，所以反射型注入也能当场触发 SSRF，只是不持久。
- 判方言的实用手段：同一位置交替投 `<esi:include>` 与 `<!--#include` 各一次，哪种被"吃掉"就说明这一层支持哪套语法。
- `virtual` 与 `file` 的错误行为也不同：`virtual` 失败常返回子请求的状态码与错误页片段，`file` 失败多静默留空，判读时据此反推用的是哪种。

### 2. 注入点

从"用户可控"到"边缘执行"要三个条件同时成立：内容进 HTML、该响应被边缘解析、请求真的经过边缘。

- 评论、留言、昵称、个人简介：最经典的持久化注入点，写进去后被渲染进文章页，边缘解析时执行。
- 文件名与目录名：上传后列表页把文件名原样输出，把 `<esi:include src="//内网地址/x" />` 当文件名就能进页面。
- 响应头回显：`X-Forwarded-Host`、`X-Original-URL`、`X-Rewrite-URL`、`Referer` 被拼进错误页或跳转页，头值往往不做 HTML 转义。
- JSON 字段被渲染进模板：接口返回带标签的昵称，服务端模板或前端模板直接插入 HTML，边缘看到的仍是标签。
- 错误页与调试页：404 页面把请求路径原样回显，把标签塞进路径，边缘在生成 404 时就解析了它。
- 搜索关键词回显：结果页把 `q` 参数写进标题与空结果提示，且该页被缓存，是最省事的持久化入口。
- 持久化条件：响应带 `Cache-Control: public` 或 `s-maxage`、无 `Set-Cookie`、`Vary` 不含 Cookie，否则内容只在当前请求内生效。
- 反射型同样可用：让管理员或 bot 带着 payload 请求一次，边缘当场解析该响应，SSRF 在那一刻发生，不需要落缓存。
- 二次编码：`%3Cesi%3Ainclude` 先过 WAF，应用 URL 解码后写入页面，边缘看到的是解码后的标签。
- 大小写与空白容错：标签名大小写、属性单双引号、自闭合斜杠、标签内换行，各家解析器宽容度不同，WAF 常只匹配一种写法。
- 注释伪装：`<!--esi <esi:include src="..." /> -->` 在部分实现里注释块内的标签仍被处理，是被文档明确支持过的写法。
- 分片注入：标签被拆到多个字段（昵称前半段、签名后半段），应用拼接后才是完整标签，可绕过按字段匹配的检测。
- 长度限制规避：字段限长时用 `<esi:include src=//短域名/>` 或相对路径缩短 payload，必要时两级包含。
- 注入面排序：持久型（评论、昵称）优先打缓存投毒，反射型（错误页、搜索、跳转）优先打 SSRF。
- 同一字段在不同页面的渲染位置不同：列表页、详情页、邮件模板、导出文件里只有经过边缘的那一份会执行标签，别在直连源站上白试。
- 派生页也是通路：图片 EXIF、压缩包内文件名、附件预览页会把原始名称回显，同样是可控注入位。

### 3. 缓存键与污染

污染的本质是让攻击者可控的输入进入缓存键，或进入被该键索引的响应体，两者只要有一个失控就能投毒。

- 默认缓存键通常是 `Host + 路径 + 查询串`，`Vary` 决定还要不要按请求头分桶，`Vary` 写错等于没隔离。
- 缺 `Vary: Cookie` 或 `Vary: Authorization`：登录态页面被缓存，下一个匿名用户直接命中别人的内容，属于跨用户串页。
- 写了 `Vary` 但边缘不按它分桶（实现差异或配置忽略）：你以为隔离了，实际所有请求共享一个桶。
- `X-Forwarded-Host` 进键不进内容：可以用不同头值预热多个桶，再诱导受害者落到被投毒的那个桶里。
- 更常见的是反向错配：头进内容不进键，攻击者投毒一次，之后所有命中该键的用户都拿到被污染的响应。
- `Cache-Control: public, max-age=300` 让带用户数据的页面被缓存；边缘通常忽略 `Set-Cookie`，但仍把它写进返回给客户端的响应。
- `Vary: *` 表示不可缓存，很多边缘直接不缓存，投毒面反而消失；判读时要先确认路径确实可缓存。
- 键归一化差异：`/a`、`/a/`、`/a?`、`//a`、`/%61`、`/a/../b` 在边缘与源站可能归一成同键或不同键，不一致处即投毒入口。
- `Host` 与 SNI 不一致：边缘按 `Host` 分桶、源站按 SNI 选虚拟主机，两者分流后请求会落到非预期后端。
- 缓存预热三步：先发正常请求把"干净页"写进桶，再发带 payload 的请求改键，最后诱导受害者命中被污染的桶。
- `Age` 与 `X-Cache: HIT/MISS` 是判定命中与否的直接证据，投毒成功的标志是受害者请求返回 `X-Cache: HIT` 且内容是攻击者的。
- 常见"实现了但没进键"的头：`X-Forwarded-Proto`、`X-Forwarded-Port`、`X-Original-URL`、`X-Rewrite-URL`、`X-HTTP-Method-Override`、`X-Host`。
- 缓存层级叠加：边缘、中间反代、源站缓存三层各自的键定义不同，命中与失效顺序会制造时间窗。
- 投毒前先算 TTL：`Surrogate-Control` 与 `Cache-Control` 谁优先由实现决定，TTL 太短则 payload 撑不到受害者访问。
- 查询串顺序也是个维度：有的边缘把参数顺序当键的一部分，有的会规范化排序，前者能制造同一内容的多个桶，后者反之。
- 投毒失败的两个高频原因：payload 让响应带上 `Set-Cookie` 而边缘拒绝缓存，或路径扩展名被 MIME 规则排除在缓存外。

### 4. 边缘与源站差异

两层解析器对同一份请求的理解不一致，是绕过鉴权、绕过 WAF、把标签送到解析点的前置条件。

- 路径归一化：边缘按前缀放行（`/api/` 白名单），源站做 `..` 归一化（`/api/../admin` 变 `/admin`），于是请求过边缘、打源站。
- 编码差异：`%2e%2e%2f`、`..%2f`、`..;/`、`..%00/` 在不同层被解码一次或两次，`/a/..;/admin` 在 Tomcat 与 nginx 上语义不同。
- `Host` 与 SNI 分流：边缘按 `Host` 选后端，源站按 SNI 或 `Host` 选虚拟主机，不一致时可能命中默认站点或内网虚拟主机。
- `X-Forwarded-For` 被无条件信任：应用拿它做 IP 白名单，伪造 `X-Forwarded-For: 127.0.0.1` 即绕过；多级代理下取第一个还是最后一个由 real_ip 配置决定。
- `Transfer-Encoding` 与 `Content-Length` 冲突：边缘按长度截断、源站按分块解析，形成 CL.TE 或 TE.CL 走私，可把第二个请求偷渡进后端连接。
- `X-Forwarded-Proto: https` 欺骗应用的 `Secure` 判定与重定向逻辑，配合 Host 头把用户导向攻击者控制的绝对地址。
- 重复头：两行 `Cookie` 有的层合并、有的层取第一个，鉴权判断与实际会话可能不是同一份数据。
- 方法差异：边缘只放行 GET/POST，源站支持 `PUT`、`DELETE`、`X-HTTP-Method-Override`，用覆盖头绕过方法白名单。
- 大小写与结尾斜杠：`/Admin` 与 `/admin` 在 Windows 后端不区分、在 Linux 边缘区分，常用于绕过路由级鉴权。
- 端口与协议降级：`X-Forwarded-Port: 443` 让应用误以为走 HTTPS 而发放 `Secure` cookie，实际链路是明文。
- 请求体大小与超时：边缘限制 1MB、源站不限，超限请求在边缘被拒却在直连时可解析，用于绕 WAF。
- 这些差异本身不是 ESI，但决定"注入的标签能否到达边缘解析点"以及"子请求能否打到想打的内网服务"。
- 空白与制表符：路径尾部带 `%09`、`%20` 或原始制表符时，有的层裁掉、有的层保留，用来让边缘与源站看到不同路径。
- 头名大小写与下划线：`X_Forwarded_Host` 会被部分 CGI/框架转成 `X-Forwarded-Host`，绕过只拦连字符写法的 WAF 规则。
- `X-Original-URL` 被后端框架优先解析的配置里，可直接改写路由到未授权端点，边缘看到的仍是原始路径。
- 路由大小写：边缘按小写白名单放行，而源站路由大小写不敏感，`/API/admin` 就同时满足"过边缘"和"命中后端"。

### 5. SSRF 化

ESI/SSI 最直接的价值是让边缘替攻击者发起内网请求，并把回包拼进攻击者可见的页面。

- 基本载荷：`<esi:include src="//127.0.0.1:8080/admin" />`，边缘解析时向该地址发子请求，响应体拼进当前页面。
- 协议相对 `//` 的妙用：不带 scheme 时由边缘按自身配置补全（多为明文），且很多 WAF 只拦完整地址。
- 相对路径 `<esi:include src="/WEB-INF/web.xml" />` 由边缘按当前站点解析，等于用边缘身份读源站内部资源。
- SSI 版本：`<!--#include virtual="/actuator/env" -->`、`<!--#include virtual="/WEB-INF/web.xml" -->`、`<!--#include file="/etc/passwd" -->`；`virtual` 走内部 URI 不受根目录限制，`file` 受 document root 约束。
- 内网探测目标：云元数据地址、`127.0.0.1:6379`（Redis）、`127.0.0.1:9200`（Elasticsearch）、`127.0.0.1:2375`（Docker API）、`127.0.0.1:11211`（Memcached）、`127.0.0.1:8500`（Consul）。
- 端口扫描语义：端口开放且返回 HTML 时页面出现内容；关闭时边缘报 503 或留空块，可按响应差异做布尔盲扫。
- 回显受限时做带外确认：`src` 指向自己控制的域名，从 DNS 解析记录与边缘出口 IP 确认请求确由边缘发起。
- 盲 SSRF 升级：让内网服务产生副作用（Redis 写计划任务、ES 写索引、Docker 建容器），不依赖回包也能拿权限。
- `<esi:vars>` 读边缘变量：`$(HTTP_HOST)`、`$(HTTP_COOKIE)`、`$(GEOIP_COUNTRY_CODE)` 可泄露内部拓扑、真实 Host 与客户端信息。
- SSI 的 `#exec` 若开放就是直接 RCE：`<!--#exec cmd="id" -->`，判据是页面出现命令输出而非报错文本。
- 协议限制：边缘一般只允许明文与 TLS 子请求，`file://`、`gopher://` 多被禁，但 SSI 的 `file=` 是另一条文件读取口子。
- 子请求通常不带用户 Cookie（除非显式配置透传），但会带上边缘的出口身份，打到只信任内网来源的服务时等于白名单绕过。
- 回包被 HTML 包裹：读到的内容会混在页面里，用固定前后缀定位片段，避免被模板噪音干扰判读。
- `esi:include` 不能自定义请求头：子请求的 `Host` 由 `src` 决定，用相对路径时沿用外层 Host，遇到按虚拟主机路由的服务要先确认默认站点落到哪。
- 读大文件或二进制会破坏页面结构，优先读文本型配置（`web.xml`、`application.yml`、`/env`），必要时用可分段接口代替。

### 6. 检测与利用顺序

顺序错了会白打：先证缓存、再证解析、最后才选打内网还是打投毒。

- 第一步证缓存：连发两次同一请求，看 `Age` 是否递增、`X-Cache` 是否从 `MISS` 变 `HIT`、`Via` 是否出现；无共享缓存则 ESI 面基本不存在。
- 第二步证解析：在可注入点写 `<esi:include src="/__probe404" />`，观察页面是否出现空洞、边缘日志是否多出一条 404 子请求。
- 判读要点：标签原样可见 = 未解析（查 `do_esi`、MIME、缓存开关）；标签消失但页面缺块 = 已解析，可以往下走。
- 第三步定注入面：持久型（评论、昵称）优先打缓存投毒，反射型（错误页、搜索、跳转）优先打 SSRF。
- 第四步选目标：要 flag 通常打内网服务与元数据接口；要 shell 则找 `#exec` 或边缘侧的模板执行面。
- 第五步控制缓存时长：`Surrogate-Control: max-age`、`Edge-Control: no-store`、`Cache-Control: s-maxage` 决定 payload 能活多久。
- 逐个试标签白名单：`<esi:include>`、`<esi:vars>`、`<esi:choose>`、`<!--#include`、`<!--#exec`、`<!--esi`，不同边缘支持集不同。
- 观察响应差异比读文档可靠：命中与未命中、不同 Host、不同 `Accept` 三种组合下的响应，能反推解析条件。
- 时间盲：子请求指向不可路由地址，响应显著变慢说明边缘在等超时，证明 SSRF 已发出。
- 若 `Age` 恒为 0 且始终 `MISS`，说明该路径被排除在缓存外（有 `Set-Cookie`、`private`、`Vary: *`），改用反射型思路。
- 若标签被转义成 `&lt;esi:include`，去找能二次解码的渲染点（Markdown、富文本、前端 `innerHTML` 拼接）。
- 若边缘直接 400/403 拦标签，试注释包裹、属性换行、大小写混淆，或把 payload 挪到响应头类字段。
- 收尾清理：`PURGE`/`BAN` 若开放就主动清，否则等 TTL；留下脏缓存会干扰后续验证与队友复现。
- 区分解析层级：把子请求指向一个只有边缘会访问的路径（健康检查、内部探针），看该路径的日志出现在哪一层，就能确定是边缘还是源站在解析。
- 证据要三份：未命中、命中、投毒后各存一份完整响应头与长度，wp 里这三份能自证整条链路。
- 失败也留痕：记下试过的方言与被拦方式（400、403、原样透传），避免队友重复劳动，也便于复盘 WAF 规则。

## 攻击链与解题流程

### Step 1：确认缓存层与边缘组件

**目的**：判断目标前面是否存在可解析 ESI/SSI 的边缘，避免在纯源站上对着空气试标签。
**命令**：`curl -sS -D - -o /dev/null "$U/" | grep -Ei 'via|x-cache|age|server|surrogate|edge-control'`
**失败分支**：没有任何缓存头说明没有共享缓存，改查源站 SSI（`Server: nginx` 且页面出现 `<!--#`），或直接放弃 ESI 路线。

### Step 2：定位可控注入点

**目的**：找到能把用户输入原样写进 HTML 的字段，且该页面会经过边缘。
**命令**：`curl -sS "$U/post/1" -d 'nick=<esi:include src=/p1 />&body=x' | grep -n 'esi:include'`
**失败分支**：标签被转义成 `&lt;` 就换 Markdown/富文本渲染点；完全不回显就换错误页路径或响应头字段。

### Step 3：验证边缘是否执行标签

**目的**：区分"标签只是文本"与"标签被边缘当成指令执行"。
**命令**：`curl -sS "$U/post/1" | grep -c '__probe404'; curl -sS -o /dev/null -w '%{http_code}\n' "$U/__probe404"`
**失败分支**：标签原样出现说明未解析，去改 `Accept`、扩展名、`?format=html`；页面缺块但无子请求，说明子请求打到了别处。

### Step 4：打内网或打缓存

**目的**：把边缘变成 SSRF 跳板，或把 payload 写进受害者会命中的缓存桶。
**命令**：`curl -sS "$U/post/1" -d 'nick=<esi:include src=//127.0.0.1:8080/actuator/env />' | head -40`
**失败分支**：回包为空或 503 说明端口不通/边缘禁子请求，换端口与相对路径；要走投毒则改为"预热 → 投毒 → 验证 HIT"三步。

### Step 5：取证据并控制缓存

**目的**：确认 payload 存活时间、清理现场、固化一条可复现的最小请求。
**命令**：`curl -sS -D - -o /dev/null "$U/post/1" | grep -Ei 'age|x-cache|surrogate'; curl -sS -X PURGE "$U/post/1"`
**失败分支**：`PURGE` 返回 405 就等 TTL 过期或改用 `BAN`；`Age` 一直为 0 说明该路径未被缓存，写 wp 时按反射型描述链路。

## 常见变体与绕过

- **注释包裹**：`<!--esi <esi:include src="..." /> -->` 在部分 CDN 里注释块内标签仍被处理，判据是注释出现在响应里但页面缺块。
- **响应头注入**：把标签塞进 `X-Forwarded-Host`，被拼进缓存页的绝对链接或跳转地址，判据是改头后页面出现空洞或跳转异常。
- **文件名注入**：上传名为 `<esi:include src=//169.254.169.254/latest/meta-data/ />` 的文件，列表页渲染文件名时触发，判据是列表页变慢或出现元数据文本。
- **`virtual` 与 `file` 分化**：`virtual` 走内部 URI 可读 `WEB-INF`、`actuator`、`server-status`；`file` 受 document root 限制，判据是能否读到根目录外路径。
- **`#exec` 复活**：老 Apache 误配 `Options +Includes` 且未加 `IncludesNOEXEC`，`<!--#exec cmd=id -->` 直接回显命令输出。
- **编码绕过**：`%3Cesi%3Ainclude`、宽字节、大小写混合 `ESI:INCLUDE`，判据是同一 payload 换编码后从 400 变成 200。
- **键归一化投毒**：`/x/..%2fadmin` 与 `/admin` 归一成同键，把 payload 投到管理页的桶上等管理员命中。
- **`Vary` 欺骗**：首次请求带一个不常见的 `Vary` 头建新桶，后续同桶请求全部命中被污染内容。

## 工具与脚本模板

维护一套固定动作比背语法有用：每个工具只记"看什么字段"，判据写进 wp 才有复现价值。

    - `curl`：`-D -` 打响应头、`-o /dev/null` 丢 body、`-H` 注射 `X-Forwarded-*`，用于缓存层与回显点探测。
    - `varnishlog`：`-g request -i ReqURL,BereqURL,ObjHeader` 看 ESI 子请求是否真的发出，是最硬的解析证据。
    - `varnishadm`：`param.show esi` 看护栏参数、`vcl.list` 看当前 VCL，确认是否 `set beresp.do_esi`。
    - `nginx`：`ssi on; ssi_types text/html;` 本地复现源站 SSI，`error_log` 里能看到 subrequest 记录。
    - `Burp Repeater` / `Caido`：固定路径分别改 `Host`、`X-Forwarded-Host`、`Accept` 三件套，对比 `Age` 与 `X-Cache`。
    - `ffuf`：`-H "X-Forwarded-Host: FUZZ"` 扫哪些值会进入响应体，`-mc all` 配合 `-fs` 按长度过滤。
    - `nuclei`：用 ESI 注入类模板做初筛，命中后必须手工验证，模板误报率高。
    - `requests` + `Session`：脚本化"预热 → 投毒 → 验证"三步，保持连接复用才能稳定命中同一桶。
    - `dig` / DNSLog 平台：构造指向内网的 `src` 域名做带外确认，看解析是否来自边缘出口。
    - `tcpdump`：在内网侧抓包，确认子请求源地址是边缘出口而不是攻击者本机。
    - `redis-cli` / `docker`：盲 SSRF 升级时验证副作用是否真的落地。
    - `curl -X PURGE`：验证清理能力，顺便确认边缘是否暴露了清理接口。

```python
def probe(s, u, payload):
    r = s.get(u, timeout=8)
    print("benign", r.status_code, len(r.text), r.headers.get("x-cache"), r.headers.get("age"))
    r2 = s.post(u, data={"nick": payload}, timeout=8)
    r3 = s.get(u, timeout=8)
    print("poison", r2.status_code, len(r3.text), r3.headers.get("x-cache"))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 注入后既无空洞也无报错 | 边缘未开 `do_esi`，或响应 MIME 不是 HTML | 改 `Accept`、换 `.html` 扩展名、加 `?format=html` 再试 |
| 标签原样出现在响应里 | 该响应来自未解析的那一层（源站直出或边缘只转发） | 先看 `Via`/`Age`，换一条确实命中缓存的路径复现 |
| 同一 payload 时灵时不灵 | 命中与未命中走不同分支，或 `Vary` 把请求分了桶 | 固定 `Cookie`/`Accept`，先 `PURGE` 再复现，逐次记录 `Age` |
| 子请求 200 但页面没内容 | 内网服务返回空体或非 HTML，被边缘按 MIME 丢弃 | 改打返回文本/JSON 的接口，或换能回显的片段路径 |
| `PURGE` 返回 405 | 边缘未开放清理方法或需要鉴权 | 等 TTL 自然过期，或改用 `BAN` 与带 `no-cache` 的请求 |
| `#exec` 始终无输出 | Apache 有 `IncludesNOEXEC`，或 SSI 根本未开启 | 转读文件（`include virtual`）或放弃 RCE 路线 |

- 验证：同一 URL 连发两次，`Age` 递增且 `X-Cache` 由 `MISS` 变 `HIT`，才算确认存在共享缓存层。
- 验证：注入 `<esi:include src="/__probe404" />` 后边缘日志出现该路径的 404，才算确认解析真的发生。
- 验证：把 `src` 指向自己控制的域名，DNS 记录里出现边缘出口 IP，才算确认 SSRF 由边缘发起。
- 验证：投毒后换一个干净客户端请求同一 URL 仍返回被污染内容且 `X-Cache: HIT`，才算真正的缓存投毒。
- 验证：清理后再请求返回正常内容，说明 TTL 与清理手段确实生效，链路可复现。

## 进阶方向

- 边缘变量全集与语义：不同 CDN 的 `$(...)` 支持集差异大，哪些能读到内部 Host、客户端证书、地理与网络信息。
- ESI 与请求走私组合：用 `Transfer-Encoding` 差异把子请求偷渡到下一跳，研究能否让 `src` 落到任意后端路径。
- 缓存键归一化逆向：边缘对 `%2e`、`;`、`//`、大小写的归一规则，能否构造"边缘看是 A、源站看是 B"的键。
- SSI `#exec` 的现代边界：CGI/FCGI 环境下的命令执行条件，`IncludesNOEXEC` 的实际生效范围与绕过可能。
- 边缘 WAF 对标签的匹配策略：正则只覆盖 `<esi:include` 字面量时，注释、属性换行、实体编码能走多远。
- 投毒持久化上限：`Surrogate-Control` 与 `Edge-Control` 可设的最大值，能否把 payload 活到比赛结束。
- 多级缓存叠加：边缘、中间反代、源站缓存三层归一化差异叠加后的投毒面与时间窗。
- 与模板注入串联：边缘只做包含，源站模板才是 RCE 面，两者如何拼成一条从注入到命令执行的链。

## 参考来源

- Varnish Cache 官方文档：ESI 与 `do_esi`、`vcl_backend_response` 章节
- Fastly 官方文档：Edge Side Includes 与 VCL 缓存控制、Surrogate-Control 语义
- Akamai 官方文档：EdgeSide Includes 行为配置与 MIME 限制
- Apache HTTP Server 文档：`mod_include` 与 SSI 指令、`IncludesNOEXEC` 说明
- nginx 官方文档：`ngx_http_ssi_module` 指令集
- IETF RFC 9111：HTTP 缓存与 `Vary`、`Cache-Control` 语义
