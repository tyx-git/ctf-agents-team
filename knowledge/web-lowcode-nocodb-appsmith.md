---
title: "CTF Web - 低代码平台：NocoDB 与 Appsmith 的数据源与脚本面"
categories: ["web"]
topics:
  - "低代码平台的连接器与数据源代理"
  - "查询编辑器里的表达式注入"
  - "平台内置脚本/JS 沙箱的逃逸"
  - "公开分享与应用权限模型缺陷"
signals:
  - "页面含 NocoDB 或 Appsmith 品牌、/dashboard 或 /applications 路径"
  - "存在 /api/v1/db/meta/projects 或 /api/v1/users 可读"
  - "应用分享链接形如 /app/<id>/<slug>-<rand>"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 低代码平台：NocoDB 与 Appsmith 的数据源与脚本面

> **适用版本**：NocoDB 0.2xx–0.26x、Appsmith 1.9–1.6x 社区版与自托管版；两者以 Docker 单容器或 docker-compose 部署时最常见
> **最后更新**：2026-12-10
> **覆盖**：NocoDB 元数据与数据面 API、双凭据模型、外部数据源连接串与连接测试 SSRF、Appsmith 应用/页面/动作/数据源 REST 面、`{{ }}` 表达式与 JSObject 沙箱、公开分享与匿名角色权限模型
> **参考**：NocoDB 官方 API 参考、Appsmith 官方文档、Appsmith 自托管安全说明、OWASP SSRF 防护备忘、OWASP 表达式注入备忘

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

- 低代码平台的攻击面不在页面渲染，而在"页面背后那条查询定义"：`{{ }}` 表达式、SQL 片段、REST 数据源三者决定你能走多远。
- 先分家族再谈漏洞：NocoDB 是"base/table 数据面 API"，Appsmith 是"application/page/action 元数据 API"，两家的端点前缀恰好都以 `/api/v1` 开头。
- 有 `/dashboard/#/nc/` 多为 NocoDB，有 `/applications` 且首屏加载一堆 `main-*.js` 多为 Appsmith，两者同时出现说明是集成部署，凭据可能互通。
- `/api/v1/...` 直接返回 200 且响应体是可读 JSON，说明鉴权中间件对匿名放行，这是最值得先做的判断。

```bash
T=target:8080
curl -sk "$T/api/v1/health" -D-                 # 两家健康检查都在这条前缀下
curl -sk "$T/api/v1/users/me" -D-               # 401 说明鉴权存在，200 说明匿名可过
curl -sk "$T/dashboard" -o /dev/null -w '%{http_code}\n'
curl -sk "$T/api/v1/db/meta/projects" | head -c 400
curl -sk "$T/api/v1/applications"     | head -c 400
```

- 看到页面含 NocoDB 或 Appsmith 品牌、URL 落在 `/dashboard` 或 `/applications`，说明是平台本体而非被托管的业务系统，下一步查 `/api/v1/db/meta/projects` 与 `/api/v1/applications` 的匿名可读性。
- 看到 `/api/v1/db/meta/projects` 或 `/api/v1/users` 返回 200 且是 JSON 数组，说明鉴权中间件没拦住这个前缀，下一步逐个加 id 试详情与写入接口。
- 看到分享链接形如 `/app/<id>/<slug>-<rand>`，说明存在匿名访问通道，下一步从分享页取 `Set-Cookie` 与内联 JSON 里的 token，再重放到写接口。

先做四件事：

- 拿版本：前端 bundle 名、`/api/v1/health` 响应、`Server` 头三处对齐，确认是否属于已知存在行为差异的版本区间。
- 拿凭据：优先从前端内联 JSON 与分享页取，而不是爆破；`xc-auth` 与 `xc-shared-base-id` 两种都要单独试一遍。
- 拿 ID 空间：base 的 `prefix`、应用的 `applicationId`、action 的自增 id，三者决定后续所有路径怎么拼。
- 拿网络位置：用连接测试判断目标能否出网、能否到 DB 网段，这决定走 SSRF 还是走直连。

- 不要在未确认凭据级别前就上表达式载荷，服务端求值可能把目标打挂，CTF 里也会直接丢分。
- 不要把掩码密码当作不可读，测试接口往往能反证；也不要只看 UI 灰按钮就认定 `viewMode` 已生效。

## 核心知识点

### 1. NocoDB 的元数据面、数据面与双凭据

- 元数据面入口是 `/api/v1/db/meta/projects`，返回全部 base 的 `id`/`title`/`prefix`，是后续所有路径的根。
- 未登录时它常返回空数组而不是 401，说明鉴权前置在中间件，路由本身并不做属主判断。
- 数据面是 `/api/v1/db/data/noco/<project>/<table>`，`<project>` 要用 base 的 `prefix` 而非 `id`，写错返回 404 而不是 403。
- 平台自身的元数据也在这套 API 下，`nc_` 前缀的表可被顺手读出，包括连接配置与账号表。
- `xc-auth` 是用户级 JWT，载荷含 `id`/`email`/`roles`，签名密钥在平台配置里，默认有效期很长。
- `xc-shared-base-id` 是 base 级分享凭据，无需登录，只对单个 base 的只读数据面生效。
- 双凭据的授权差就是漏洞面：分享凭据下元数据面被拒、数据面放行；用户 JWT 下两面都放行。
- 用户 JWT 的校验常只比对 `roles` 而不再核对 `base_id`，于是同一个 token 可以横向读其他 base。
- 前端 `/dashboard/#/nc/<base>/<table>` 是 hash 路由，不进服务端，天然不参与鉴权，只有它触发的 XHR 才有意义。
- 把 hash 里的 `<base>` 改掉后页面仍会渲染，是否出数据完全取决于那一次 XHR，这是手工越权的最小验证。
- 高频权限差之一：列表接口按 `base_id` 过滤，单条 `/api/v1/db/data/noco/<p>/<t>/<rowId>` 只校验表可读，改 rowId 即可遍历。
- 高频权限差之二：`/api/v1/db/meta/projects/<id>/tables`、`/api/v1/db/meta/tables/<id>` 在部分版本对匿名会话放行，直接给出列名与类型。
- 判断凭据级别最快的动作是请求 `/api/v1/users/me`，`roles` 含 `owner` 即最高权；401 就退回分享凭据继续。
- 分享凭据要放在 `xc-shared-base-id` 头里而不是 cookie，混放会导致后端取不到并静默降级成匿名。
- 分享链接里的凭据值常出现在页面内联 JSON 中，`view-source` 或翻前端 bundle 直接 grep 即可，不必爆破。
- 记录时同时保留 `prefix` 与 `base_id`：数据面用前者、元数据面用后者，混淆是两个方向的经典卡点。

### 2. 外部数据源：连接串的存储与读取面

- NocoDB 把外部 DB 的连接参数持久化在自身元数据库里：默认是 SQLite 文件，切到 Postgres 后落在 `nc_` 前缀的表。
- 对外读面是 `/api/v1/db/meta/connections`（列表）与 `/api/v1/db/meta/connections/<id>`（详情），后者返回 `connection.params`。
- 密码字段是否回显取决于版本与角色：老版本原样返回明文，新版本给掩码但在"测试连接"时仍由服务端解密使用。
- 判断"密码是否真回显"的方法是比对详情接口与一次成功的连接测试，能连通即证明服务端持有明文。
- 连接测试接口 `/api/v1/db/meta/connections/test` 接收 `host`/`port`/`database`/`username`，由服务端亲自发起 TCP，这是纯 SSRF。
- SSRF 的直接判据是错误文本：连不通回 `connection refused`，端口开但协议不匹配回驱动层握手错误，两者可区分端口状态。
- 用它做内网端口探测：`3306`/`5432`/`6379`/`9200`/`22` 逐个改 `port` 看错误分支，不需要任何回显通道。
- 更狠的一步是把 `host` 指向自己控制的假 MySQL，服务端连接时会先发握手包，里面有它的主机名与能力位。
- 在 `mysql_native_password` 流程里客户端不会主动发密码，但部分驱动在 `LOAD DATA LOCAL INFILE` 时会读取本地文件并发给服务端。
- 也就是说把连接指向恶意 MySQL 并诱导一次导入，即可让服务端读出本地任意文件，包括它自己的配置文件。
- 配置里通常有 JWT 签名密钥、元数据库 DSN、对象存储 key，拿到密钥就能自签任意用户。
- 若目标是 Postgres，SSRF 侧可用来确认 `pg_hba` 放行网段，也可借服务端侧命令执行能力（需超级用户）进一步落地。
- 连接串本身也可能被注入：`database` 字段拼进 DSN 时若未转义，可用 `?`/`&` 追加驱动参数改变行为。
- 判断 DSN 拼接是否可控：把 `database` 填成带 `&` 的值，若错误信息里出现被解析后的完整 DSN 即确认。
- 内网横向时优先打平台自身监听的管理端口，这类端口往往不校验来源，只校验一个可伪造的 cookie。
- 记一句：连接测试是"有回显的盲打"，错误文本比数据回显好用得多。

### 3. Appsmith 的 REST 面：应用、页面、动作、数据源

- 应用面入口 `/api/v1/applications` 返回列表，字段含 `id`、`name`、`isPublic`、`applicationMode`、`defaultPageId`。
- 页面面 `/api/v1/pages?applicationId=<id>` 给出页面树，`/api/v1/pages/<pageId>` 单页详情含布局与组件 DSL。
- 动作面 `/api/v1/actions?applicationId=<id>` 是重点，一个 action 就是一条查询或一次 API 调用的完整定义。
- action 里能看到 SQL 原文、REST 的 `url`/`method`/`headers`/`body`，以及绑定的 `{{ }}` 表达式原文。
- 数据源面 `/api/v1/datasources` 列出数据源，`datasourceConfiguration` 里的 `authentication` 是否回显密码取决于调用者角色。
- 实测判据：同一 cookie 下把 `?applicationId=` 换成别人的应用，若仍 200 且返回 action 列表，即存在水平越权。
- `isPublic=true` 的应用走匿名通道，接口仍要求一个 `anonymous` 身份的 cookie，但该 cookie 可由公开分享链接自取。
- `applicationMode` 区分 `view` 与 `edit`，后者才允许写 action；查看态常来自客户端声明而非服务端判定。
- 组件的 `bindingPaths` 记录了每个属性绑定的表达式，是找 `{{ }}` 注入点的最短路径。
- `/api/v1/actions/execute` 是真正跑查询的端点，请求体里的 `param` 会被代入 SQL 模板，这是 SQL 注入检查点。
- 参数化是否生效的判据：`param` 传 `1'` 时若回显语法错误即字符串拼接，若返回空集则是真参数化。
- 数据源测试接口 `/api/v1/datasources/test` 与 NocoDB 的连接测试等价，同样由服务端发起外部连接。
- 导出接口 `/api/v1/applications/export/<id>` 会打包整个应用（含 action 与应用内嵌配置），越权拿到即等于拿到全部查询。
- `/api/v1/users`、`/api/v1/groups` 在部分部署里对匿名放行，能直接枚举租户内的所有账号。
- 构建指纹可看 `/api/v1/health` 与前端 `main-<hash>.js` 里的版本串，用来匹配已知行为差异而不是碰运气。
- 401 与 403 要分开看：401 是缺 cookie，403 是 cookie 有效但角色不够，只有后者值得继续换 id 试。
- 一条工程经验：Appsmith 的 action id 是自增一类的小整数，比应用 id 更好猜，优先从它打。

### 4. 表达式与脚本：`{{ }}` 求值上下文与 JSObject 沙箱

- `{{ }}` 是 Appsmith 的求值语法，出现在组件属性、action 参数、以及数据源的 body 与 headers 里。
- 关键认知：求值不是只有浏览器做，服务端在拼接 action 参数与执行 API 请求时会再求值一次。
- 区分两端的判据：故意写一个会抛错的表达式，回显里出现 `node_modules` 或 `at async` 栈帧即服务端求值。
- 服务端求值意味着 `{{ }}` 里的 JS 在 Node 运行时里跑，攻击面从 XSS 直接升级成任意代码执行。
- 上下文里的全局对象包括平台的 `appsmith` 命名空间、`store`，以及注入的 `fetch` 包装。
- `fetch` 走平台代理并自动带上数据源配置里的认证头，因此它同时是 SSRF 与凭据重放工具。
- `require` 是否可用取决于版本：部分构建只在 JSObject 的求值路径上保留，普通模板里被删掉。
- 一旦 `require` 可用，`require('child_process').execSync('id')` 就是直接 RCE，不必再绕。
- 若 `require` 不可用，退走 `new Function` 或 `eval` 构造：`{{ (function(){}).constructor('return process')() }}`。
- 原型链爬取是通用手法：从任意对象取 `constructor.constructor` 得到 `Function`，再拿到全局 `process`。
- 拿到 `process` 后 `process.mainModule.require('child_process')` 能补回 `require`，这条链在多版本上稳定。
- JSObject 里的方法是异步的，返回值要 `return` 才会被当作 action 结果，不回显不等于没执行。
- 无回显时用带外：`fetch` 一个自己控制的地址，或写文件到平台可访问的静态目录再取回。
- 沙箱是否基于裸 `vm` 的判据：`this.constructor.constructor('return this')()` 能否突破到 `global`，能则是裸 `vm`。
- 平台为了让用户"写任意 JS 处理数据"通常不做白名单，这也是这类逃逸长期存在的原因。
- 表达式注入可与 SQL 注入组合：先用 `{{ }}` 改写 action 的 SQL 字符串，再触发执行，绕过参数化。
- 记住副作用：服务端求值在每次 action 执行时都会跑，别写会反复触发外连的载荷。

### 5. 权限模型：匿名角色、只读承诺与分享 token

- 匿名角色叫 `anonymous`，是 Appsmith 公开应用与 NocoDB 分享链接背后的同一个抽象。
- `viewMode`（NocoDB 叫 `view`）承诺只读，但"只读"是否生效要看写接口，而不是看 UI。
- 验证只读的最小动作：对 `/api/v1/actions/execute` 发 POST，若 200 且真的执行，则只读只停留在界面层。
- 更硬的验证：直接 PUT 一个 action 定义，若 200 则匿名可改查询，等于拿到了任意 SQL 写入点。
- 分享 token 形如 `/app/<id>/<slug>-<rand>`，`slug` 来自应用名可预测，`rand` 才是随机部分。
- `rand` 一般是 8–12 位 base62；短于 8 位时在线枚举可行，判据是无 WAF 且响应时间稳定。
- 枚举时看"存在/不存在"的差异：200 与 404 的差别、或错误页模板差异，比状态码更可靠的是响应体长度。
- NocoDB 的分享凭据是 UUID 形态，熵足够，不要爆破；它更常从前端内联 JSON 或 Referer 泄露。
- 真正的权限模型缺陷往往在"跨租户"而不是"跨角色"：换 `applicationId`/`base_id` 比提权容易得多。
- 检查点清单：列表接口是否按 owner 过滤、详情接口是否校验属主、写接口是否只校验登录。
- 只校验登录的典型表现：任何有效 cookie 都能读任意 id，且返回体里带 `ownerEmail` 之类暴露归属的字段。
- 公开应用常把 `defaultPageId` 泄漏在分享页里，顺着它能取到页面 DSL，再从 DSL 取 action id。
- 角色继承上，`owner` 能读所有数据源凭据，`developer` 能改 action 但不能读凭据，`viewer` 只能执行。
- 越权读凭据的判据：以 `developer` 身份 GET `/api/v1/datasources/<id>`，若 `authentication` 非掩码即缺陷。
- 多租户部署时 `workspaceId` 常被当作查询参数而非服务端会话属性，直接改即可跨租户。
- 权限模型的最终落点是一句话：能不能用最低权限的凭据，读到只有最高权限才能读的对象。

### 6. 收尾：三条主干路径的选择与落地

- 收尾有三条主干路径，按成本从低到高排：元数据读凭据直连 DB、数据源代理打内网、脚本求值拿 RCE。
- 路径 A：从 `/api/v1/db/meta/connections` 或 `/api/v1/datasources` 拿到外部 DB 连接串，直连后读业务库。
- 直连前先确认网络可达：CTF 里目标容器常与 DB 同网段，从跳板或目标自身的 SSRF 都能到达。
- 直连的价值在于跳过平台所有行级过滤，`SELECT` 全表比在 API 上遍历 rowId 快一个数量级。
- 路径 A 的变体：元数据库本身可读时，直接读 `nc_` 表拿密码散列与 JWT 密钥，再自签 token。
- 路径 B：把 REST 数据源或 webhook 的地址改到内网，`fetch` 会自动带认证头，等于带凭据的 SSRF。
- webhook 型数据源的判据是请求体里能自定义 `url` 与 `headers`，且服务端不回显但会真实发出。
- 内网目标优先级：平台自身管理端口 > 云元数据端点 > 内网 admin > 数据库。
- 路径 C：`{{ }}` 服务端求值拿 RCE，读平台进程的环境变量与工作目录下的配置文件。
- RCE 后第一件事是 `env` 里找 DB DSN、签名密钥、对象存储 key，低代码平台的配置几乎全在环境变量里。
- 第二件事是找元数据库文件（SQLite 默认在数据目录下），用命令行客户端读 `nc_` 表或平台配置表。
- 三条路径可组合：先用 B 探内网、再用 A 直连、最后用 C 拿更高权限做横向。
- flag 一般在业务表，字段名随意；先用 `information_schema` 或 `PRAGMA table_info` 列全表再取数。
- 别忽略对象存储：平台的附件常落在 S3 兼容存储上，key 也在配置里，附件里可能就有 flag。
- 落地后最小化副作用：只读不写，避免触发审计与自动快照，也别把目标元数据库搞坏。
- 判断"是否已经打穿"的标准：能用平台不知道的凭据、从平台不提供的入口读到数据，才算真正绕过。

## 攻击链与解题流程

### Step 1：指纹与版本定位

**目的**：确认是 NocoDB 还是 Appsmith、大致版本区间、部署形态（单容器或多副本），据此决定后续打击面。
**命令**：`curl -sk "$T/api/v1/health" -D-` 与 `curl -sk "$T/api/v1/users/me" -D-`，再翻前端 `main-*.js` 里的版本串；NocoDB 另用 `/dashboard` 与 `/api/v1/db/meta/projects` 双探。
**失败分支**：健康检查 404 时改用 `/api/v1/consolidated-api/view` 或只看 `Server` 头；全 404 说明挂在反代子路径下，先从根路径的 302 `Location` 拿真实前缀。
判读：两家共用一个前缀是常态，别凭路径下结论，要靠响应体字段名（`prefix` 属 NocoDB，`defaultPageId` 属 Appsmith）。

### Step 2：匿名面与元数据枚举

**目的**：在没有任何凭据的前提下摸清哪些 `/api/v1` 端点对匿名放行，并拿到 base 与应用的清单。
**命令**：对 `/api/v1/db/meta/projects`、`/api/v1/applications`、`/api/v1/users`、`/api/v1/pages` 逐个 GET，记录 200/401/403 三态与响应体长度。
**失败分支**：全 401 时去分享页取 cookie：访问 `/app/<id>/<slug>-<rand>` 后从 `Set-Cookie` 或内联 JSON 拿匿名 token，再带上重放。
判读：401 是缺凭据、403 是角色不够，只有 200 才值得继续枚举 id；返回 `[]` 往往意味着业务层过滤而非无漏洞。

### Step 3：凭据面

**目的**：拿到能直连数据库或能自签 token 的材料，把"平台内越权"升级成"绕过平台"。
**命令**：`curl -sk "$T/api/v1/db/meta/connections" -H "xc-auth: $JWT"` 与 `curl -sk "$T/api/v1/datasources" -H "Cookie: $C"`，逐字段比对 `authentication` 是否被掩码。
**失败分支**：被掩码时改走连接测试接口，把 `host` 指向自己控制的假 MySQL/Postgres，从握手与错误文本里取信息。
判读：能拿到明文密码就走路径 A；只拿到 host/port 就走路径 B 的 SSRF；两者都没有就去翻前端 bundle。

### Step 4：打穿

**目的**：用 SSRF 或表达式求值进入内网或宿主，拿到平台元数据库与运行时配置。
**命令**：把 `{{ (function(){}).constructor('return process')().mainModule.require('child_process').execSync('id') }}` 写进 action 参数后触发 `/api/v1/actions/execute`。
**失败分支**：表达式被转义或 `require` 缺失时，改用 `fetch` 带外验证求值确实发生在服务端；仍不行就退回纯 SSRF 打内网。
判读：有回显优先回显，无回显用带外 DNS/HTTP 确认，别用会阻塞的载荷把执行线程占死。

### Step 5：落地与最小化

**目的**：从业务库或元数据库读出目标数据，同时保证不破坏环境、不触发不可逆副作用。
**命令**：`sqlite3 <data-dir>/noco.db ".tables"` 后按表取数；直连外部 DB 时先 `show databases;` 定位再 `select * from <表> limit 5;`。
**失败分支**：SQLite 被锁时以只读模式打开副本；直连被拒时回到平台的 `/api/v1/db/data/noco/<p>/<t>` 逐表拉取。
判读：只读优先，写操作只在万不得已时做且先备份元数据库文件；读到的归属字段顺手记下，方便判断是否真的跨租户。

## 常见变体与绕过

- **分享凭据泄露在 bundle**：`xc-shared-base-id` 被内联进前端 JS，直接 grep 即可，不需要爆破；判据是分享页源码里出现 32 位以上的十六进制串。
- **rowId 遍历**：列表接口有行级过滤而单条接口没有，改 `<rowId>` 即可读到别人行；判据是同表两条 rowId 返回不同 owner。
- **连接测试 SSRF**：数据源"测试连接"由服务端发起 TCP，可探内网端口与协议；判据是错误文本随 `port` 变化而变化。
- **恶意 MySQL 反读文件**：把连接指向自建 MySQL 诱导 `LOAD DATA LOCAL INFILE`，让服务端把本地文件发过来；判据是抓到非预期的客户端文件包。
- **表达式服务端求值**：`{{ }}` 在 Node 侧二次求值，配合 `constructor.constructor` 拿 `process`；判据是报错栈出现 `node_modules` 路径。
- **公开应用匿名写**：`viewMode` 只在 UI 生效，匿名仍能 POST `/api/v1/actions/execute`；判据是匿名 cookie 下写接口返回 200。
- **JWT 密钥自签**：从环境变量或元数据库拿到签名密钥后自签 `owner` token；判据是自签 token 能通过 `/api/v1/users/me`。
- **webhook 带凭据 SSRF**：REST 数据源的 `fetch` 自动附加认证头，等于带凭据打内网；判据是内网响应里出现只有平台才可能加的 header。

## 工具与脚本模板

    - curl：`-sk` 忽略证书、`-D-` 打印响应头、`-H "xc-auth: ..."` 复放凭据，是这类目标的主力工具。
    - ffuf / feroxbuster：对 `/api/v1/` 做路径枚举，`-mc all` 保留 401/403 以便区分"不存在"与"存在但无权"。
    - jq：解析 `projects` 与 `actions` 响应，`jq '.[].prefix'`、`jq '.. | .authentication?'` 快速捞出敏感字段。
    - sqlmap：拿到连接串直连 DB 时用 `--dbms`、`--sql-file`，不依赖注入点也能当 SQL 客户端用。
    - sqlite3：读目标元数据库，`.tables`/`.schema`/`.dump` 三连先看结构再取数。
    - tcpdump：搭恶意 MySQL 时抓握手包，确认客户端能力位与是否真的发起了本地文件读取。
    - Burp Suite：`Repeater` 复放跨 id 请求，`Intruder` 跑 rowId 与分享 token 枚举，注意限速。
    - Playwright：自动化取分享页里的内联 JSON 与 `Set-Cookie`，比手工翻源码稳定得多。
    - jwt_tool：拿到密钥后自签与改 `roles`，用篡改模式验证服务端是否真的校验签名。
    - nmap：SSRF 确认存活后用 `-Pn -p` 扫内网段，与连接测试的错误文本交叉验证。
    - 自写脚本：把"连接测试"包装成端口扫描器，每个 port 一次请求，按错误分支分类。

```python
import requests, sys
T, J = sys.argv[1], sys.argv[2]           # T 形如 host:port，不带协议
H = {"xc-auth": J}
for p in (22, 3306, 5432, 6379, 9200):
    r = requests.post(f"{T}/api/v1/db/meta/connections/test",
                      json={"host": "127.0.0.1", "port": p}, headers=H, timeout=8)
    print(p, r.status_code, r.text[:120])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 元数据接口 200 但返回 `[]` | 凭据有效但无 base 属主，中间件放行、业务层过滤 | 换 `xc-shared-base-id` 或换 cookie，别急着判无漏洞 |
| 数据面 404 而不是 403 | `<project>` 用了 base 的 `id` 而非 `prefix` | 从 `/api/v1/db/meta/projects` 取 `prefix` 再拼路径 |
| 连接测试一直 `connection refused` | 目标容器网络隔离，服务端出网被限 | 改指同网段地址，或退回平台自有数据面 |
| 表达式不报错也不执行 | 只在客户端求值，服务端未参与 | 把表达式移到 action 参数或数据源 body 里再试 |
| 看到掩码密码就认为不可读 | 详情接口掩码但测试接口解密使用 | 用测试接口的成功/失败反证服务端持有明文 |
| 分享 token 爆破无效 | `rand` 熵足够（UUID 或 12 位 base62） | 转向前端 bundle、Referer、日志泄露面 |

- 验证：跨 id 读取时同时记录响应体长度与 `ownerEmail` 字段，只有两者都变才说明真的读到了别人数据。
- 验证：SSRF 的端口状态用至少两种载荷交叉确认（连接测试 + webhook `fetch`），避免单一错误文本误导。
- 验证：表达式求值位置用带外请求确认，看自己控制的地址是否收到来自目标的请求，而不是只看页面变化。
- 验证：`viewMode` 的只读承诺要直接对写接口发 POST/PUT，UI 上按钮变灰不构成证据。
- 验证：直连 DB 前先 `SELECT 1`、再 `SELECT COUNT(*)`、最后才全表读，避免一上来把连接池打满。

## 进阶方向

- 深挖 NocoDB 的 `nc_` 元数据表结构，能否不经过 API 直接还原所有 base 的列定义与视图条件。
- 深挖 Appsmith 的 JSObject 求值器实现，确认其 `vm` 上下文是否把 `process` 当成可注入全局。
- 研究数据源代理的设计取舍：为什么 `fetch` 必须带认证头，以及能否用它做凭据重放打第三方 SaaS。
- 研究多租户隔离实现，`workspaceId` 是会话属性还是查询参数，决定跨租户是改参数还是换 token。
- 跟进平台的审计日志能力，哪些操作会被记录，据此判断可利用窗口与痕迹面。
- 研究对象存储凭据的权限边界，附件桶常是独立 IAM，能横向到别的服务甚至别的租户。
- 对比社区版与企业版的鉴权中间件差异，企业版的 SSO 往往补上了社区版缺失的属主校验。
- 研究连接池与连接复用，能否用一次合法连接串污染后续其他租户的查询上下文。

## 参考来源

- NocoDB 官方 API 参考（元数据面与数据面端点定义）
- NocoDB 自托管部署与外部数据源文档
- Appsmith 官方文档（应用、页面、动作、数据源 REST 接口）
- Appsmith 自托管安全与权限模型说明
- OWASP SSRF 防护备忘
- OWASP 模板注入与表达式注入备忘
