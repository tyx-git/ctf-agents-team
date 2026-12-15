---
title: "CTF Web - REST API 攻击面与授权绕过"
categories:
  - web
topics:
  - "OpenAPI/Swagger 面发现"
  - "BOLA 与 BFLA 差分测试"
  - "批量赋值与绑定器差异"
  - "代理头与路径规范化绕过"
  - "授权矩阵对账"
signals:
  - "swagger-ui"
  - "/v2/api-docs"
  - "openapi.json"
  - "X-HTTP-Method-Override"
  - "X-Forwarded-For"
  - "tenant_id"
  - "403 与 200 差分"
load_when: "题目出现 /api/ 前缀的 REST 接口、swagger/openapi 文档、多身份越权、PATCH 后角色变化或 401/403 行为不一致时加载。"
---
# CTF Web - REST API 攻击面与授权绕过

> **适用版本**：Swagger 2.0 与 OpenAPI 3.0/3.1；springdoc-openapi 2.x、springfox 3.0；Spring Boot 2.x/3.x 与 Spring Framework 5.3/6.x；Rails 6–8、Laravel 9–11、Django REST Framework 3.14+、FastAPI 0.100+、ASP.NET Core 6+
> **最后更新**：2026-12-14
> **覆盖**：REST 面发现（文档端点、影子 API、方法覆盖）、BOLA/BFLA 判定与双身份差分、批量赋值与 Content-Type 绑定器差异、代理头/路径规范化/版本降级/Authorization 解析差异、身份×客体×操作授权矩阵与离线对账
> **参考**：OWASP API Security Top 10 2023、OWASP WSTG 4.2、PortSwigger Web Security Academy、OpenAPI Specification、各框架官方文档与 release notes
> **边界**：`knowledge/web-idor-mass-assignment.md`（IDOR 与批量赋值的逐字段利用）、`knowledge/web-auth-jwt.md`（JWT/OAuth/SAML 的令牌层伪造）、`knowledge/web-api-graphql.md`（GraphQL 内省、字段恢复与批量）

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

REST 题只有三条判定线：**面**（有哪些路由、方法、字段）→ **界**（认证发生在哪一层）→ **权**（同一客体换身份，结果差在哪）。三条线的顺序不能颠倒：面不全就找不到可打的端点，界不清就无法解释 403 与 404 的跳变，权不做差分就只是盲目枚举。

首个带认证的请求就是全部差分的原料。先把它完整存下来，记录 header 全集（`Authorization`、`Cookie`、`X-*`）、body 编码（JSON 还是 form）、URL 的确切写法（尾斜杠、大小写、版本前缀），后面每一次"绕过"都只是改动其中一个变量。

| 首包现象 | 优先怀疑 | 一分钟验证 |
| --- | --- | --- |
| `/openapi.json`、`/v2/api-docs`、`/v3/api-docs` 返回 200 且是 JSON | 文档端点未关，整张路由表白送 | `jq -r '.paths\|keys[]'` 取全量路径 |
| 同一 URL 换 `Content-Type` 后 400 变 200 | 同一路由挂了两套绑定器 | JSON 与 form 各打一次，比较响应体字段 |
| `PATCH /api/me` 的响应多出请求里没发的字段 | 批量赋值或服务端默认值注入 | GET 基线 diff 字段集合 |
| `403` 但响应体里有业务字段 | 不止功能级拒绝，还有属性级泄漏 | 比较 body 长度与字段 hash |
| 同类路径上 `401` 与 `403` 混用 | 认证层有两套实现（网关 + 服务） | 去掉 token 再打一遍，看谁先拒绝 |
| `POST /api/users/1` 返回 405，加 `_method=DELETE` 变 200 | 方法覆盖生效且授权按原始方法判定 | 换 `X-HTTP-Method-Override` 复测 |
| `/api/v1/x` 200 而 `/api/v2/x` 403 | 版本降级，旧版路由没跟上新策略 | 遍历 v0/v1/v2 与无版本前缀 |
| `X-Forwarded-For: 127.0.0.1` 后 403 变 200 | 应用直连公网且信任该头 | 换 `X-Real-IP`、`Forwarded` 复测 |

Triage 的五步固定动作：

1. **存基线**：三个身份（匿名、A、B）各取一次 `/api/me`，落盘。没有 `/api/me` 就找任意一个返回自身信息的只读接口，它同时给出身份 id、租户 id、角色字段的准确拼写。
2. **找面**：先打文档端点，再从首页 JS bundle、`robots.txt`、`sitemap.xml`、sourcemap 里补路由。文档 404 不代表没文档，只是路径被改过（`springdoc.swagger-ui.path`、`docs_url` 都可配置）。
3. **定界**：同一受保护路径分别以"无 token / 低权 token / 高权 token"打，看 401、403、200 的分界；401 在前说明认证层在网关，403 在前说明业务层还有一道授权。
4. **定位体参数**：把 URL 路径段、query key、body key 列成表，逐个替换取值，看响应内容是否变化——变化即"该参数决定客体"。
5. **做差分**：只读方法优先（GET/HEAD/OPTIONS），写方法最后做，且只对自己的资源做。

```bash
#0) 三身份基线：后续所有比较都以此为锚
for u in anon a b; do
  [ "$u" = anon ] && J=() || J=(-b "$u.jar")
  curl -s "${J[@]}" -o "me.$u.json" -w "$u %{http_code} %{size_download}\n" https://t/api/me
done

#1) 文档面：返回 HTML 的是 SPA 回退，不要当路由表用
for p in /openapi.json /openapi.yaml /v3/api-docs /v2/api-docs /swagger-resources \
         /swagger-ui/index.html /swagger-ui.html /api-docs /docs; do
  curl -s -o /dev/null -w "%{http_code} %{content_type} $p\n" "https://t$p"
done

#2) 方法面：405 + Allow 是"路由存在"最强的信号，比 404 可信
curl -s -i -X OPTIONS https://t/api/users/1 | grep -i '^allow'
```

判读要点：`401` 表示"没证明你是谁"，`403` 表示"证明了你，但这事你不能干"，`404` 表示"这个客体或这条路由对你不存在"——但在隐藏式 404 的实现里，`404` 反而是"存在且被归属过滤"的证据。判断方式只有一个：用高权身份打同一个 id，若高权 200 而你 404，则路由与客体都存在，你的 404 是授权分支。若高权也 404，才是真的不存在。

---

## 核心知识点

### 1. REST 面发现：文档端点、影子 API 与方法覆盖

REST 的面不是"猜"出来的，是"读"出来的。Spring 生态、Node 生态、.NET 生态各有一套默认文档路径，且它们几乎从不主动关闭。

| 端点 | 生态 | 判读与派生价值 |
| --- | --- | --- |
| `/v2/api-docs` | springfox（Swagger 2.0） | 返回 `swagger: "2.0"` 的 JSON；`?group=xxx` 取分组 |
| `/swagger-resources` | springfox | 返回分组清单，`location` 字段常暴露多个 docs 地址 |
| `/swagger-ui.html` | springfox | 302 到 `/swagger-ui/index.html`；静态资源可读即文档可读 |
| `/v3/api-docs` | springdoc（OpenAPI 3） | 默认 JSON；`/v3/api-docs.yaml` 是 YAML 版 |
| `/v3/api-docs/swagger-config` | springdoc | 内含 `urls` 数组，多分组时后面还有别的文档地址 |
| `/swagger-ui/index.html` | springdoc / swagger-ui | 页面本身会去拉配置里的 `url`，从 HTML 里能读到真实文档路径 |
| `/openapi.json`、`/openapi.yaml` | FastAPI、通用 | FastAPI 默认路径；`docs_url=None` 时才关 |
| `/api-docs`、`/docs`、`/redoc` | NestJS、其他 | NestJS 常用 `/api` 前缀 + `SwaggerModule.setup` |
| `/swagger/v1/swagger.json` | ASP.NET Core（Swashbuckle） | 文档名可改，先试 `v1` 再试 `default` |
| `/api/openapi.json`、`/.well-known/openapi.json` | 网关、规范派 | 少数网关会在子路径挂文档 |

拿到文档后按四层抽取：路径、方法、字段、安全声明。四条 `jq` 覆盖八成场景：

```bash
#路由 × 方法：这行输出就是攻击面清单
jq -r '.paths|to_entries[]|.key as $p|.value|keys[]
       |select(.=="get" or .=="post" or .=="put" or .=="patch" or .=="delete")
       |"\(.|ascii_upcase) \($p)"' openapi.json | sort -u

#字段面：components.schemas 的 properties 就是批量赋值的候选字典
jq -r '.components.schemas|to_entries[]|"\(.key): \(.value.properties|keys|join(","))"' openapi.json

#头参数：租户、版本、内部标记类 header 全在这里
jq -r '[.paths[]|.[]|.parameters[]?|select(.in=="header")|.name]|unique[]' openapi.json

#安全声明：哪些路由显式声明了 security，哪些继承了全局
jq -r '.paths|to_entries[]|.key as $p|.value|to_entries[]
       |select(.key|test("get|post|put|patch|delete"))
       |"\(.key|ascii_upcase) \($p) \(.value.security//"inherit"|tostring)"' openapi.json
```

文档里最容易被忽略的是 `servers`/`basePath` 与 `operationId`。`basePath` 一旦是 `/api/v2`，说明路由表是相对该前缀挂载的，而老版本的 `/api/v1` 可能仍然存活；`operationId` 常直接等于后端方法名，泄漏内部命名（`internalAdminResetPassword` 这种名字本身就是线索）。

文档缺失时的影子 API 探测靠三条路子。其一是**版本回退**：`/api/v4` → `/api/v3` → `/api/v2` → `/api/v1` → `/api/v0` → 无版本前缀，逐级降，旧版本常常没有接上新加的作用域校验。其二是**内部前缀**：`/internal/`、`/admin/`、`/manage/`、`/actuator/`、`/debug/`、`/test/`、`/beta/`、`/legacy/`、`/private/`、`/rpc/`、`/_internal`，逐个打并记录状态码；`401`/`403` 说明路由存在，`404` 才是不存在，`405` 说明路由存在但方法不对。其三是**前端产物**：`grep -oE '"/[a-zA-Z0-9_/-]{3,}"' app.js | sort -u` 取出所有字面量路径，sourcemap 里的 `sourcesContent` 还能拿到原始请求代码与未发布的接口注释。

框架的报错页也是面：Django `DEBUG=True` 的 404 页会列出全部 URL pattern；Rails 的路由错误会给出 `Possible routes`；Spring 的 `Whitelabel Error Page` 不含路由，但 `spring.mvc.throw-exception-if-no-handler-found=true` 时的日志会带 `No handler found for GET /x`。

方法覆盖的四种载体，各有前置条件：

| 载体 | 生效条件 | 生态 |
| --- | --- | --- |
| `X-HTTP-Method-Override: DELETE` | 中间件显式启用，且只对 POST 生效 | Rails `Rack::MethodOverride`（默认在中间件栈）、部分网关 |
| `X-Method-Override`、`X-HTTP-Method` | 同上前提 | 自研网关、旧版 ASP.NET Web API |
| `_method=DELETE`（form body） | `Content-Type: application/x-www-form-urlencoded` | Rails、Laravel `@method`、Spring `HiddenHttpMethodFilter`（`spring.mvc.hiddenmethod.filter.enabled=true`，Boot 2.2 起默认 false） |
| `_method` 放在 query string | 实现读 `request.args` 时才生效 | 视具体实现，值得一试 |

授权含义在于**两个层读的不是同一个字段**。授权中间件通常按 `request.getMethod()` 匹配规则，而路由分发在方法覆盖之后才拿到真实方法；只要两处判断的位置不同，就出现"`POST /admin/users/1` 命中只读规则被放行、实际执行了 DELETE"。测试方法是同一组覆盖头配三种载体（header、form、query）各打一次，看 `405` 是否变成 `200` 或 `403`——从 `405` 直接跳到 `200` 说明覆盖生效且授权没跟上，从 `405` 到 `403` 说明覆盖生效且授权看的是覆盖后的方法（此时要换别的绕过面）。

`OPTIONS` 与 `TRACE` 在面发现里价值很高：`Allow: GET,HEAD,POST,DELETE` 直接把方法集合写出来，不需要逐个撞；`TRACE` 若被允许，回显里能看到代理追加的头，顺手确认前置代理类型。

### 2. BOLA / BFLA：判定本质与差分测试

先把术语钉死，不然后面的判读会混。OWASP API Security Top 10 2023 里，**API1 BOLA**（Broken Object Level Authorization）是"能碰到不属于自己的客体"，**API3 BOPLA**（Broken Object Property Level Authorization）是"客体是自己的，但读到了或改到了不该碰的字段"，**API5 BFLA**（Broken Function Level Authorization）是"碰到了不该碰的功能（动作）"，**API9** 则是"影子 API / 版本管理失控"，它本身不是漏洞，但是前三个的放大器。

判定本质是三要素的笛卡尔积：主体 `S`（token/session/API key 解析出的身份）、客体 `O`（由请求参数决定的资源）、动作 `A`（method 与路由的组合）。正确实现必须满足 `allowed(S, O, A)`；缺陷不是"参数可控"，而是这个谓词返回了不该返回的 `true`。缺陷形态只有四种：

1. 完全没有绑定校验：`SELECT * FROM doc WHERE id = ?`，参数来自 URL。
2. 校验了错误的对象关系：查了 `doc.tenant == user.tenant`，没查 `doc.owner == user.id`。
3. 校验可被请求参数影响：`owner_id` 从 body 或 header 读，而不是从会话读；请求里带什么就信什么。
4. 校验在错误的层：网关只验签名不验 scope；内部服务无条件信任 `X-Internal: true`；批量接口只校验第一个元素。

差分测试的做法是把三个维度做成一张格子，逐格填结果，然后读"格子与格子之间的差"。最小可用矩阵是 4 身份 × 3 客体：

| 身份 \ 客体 | 自己的 A | 他人的 B | 不存在的 999999 |
| --- | --- | --- | --- |
| 匿名 | 401 | 401 | 401 |
| A | 200（基线） | **待判** | 404 |
| B | 200（基线） | **待判** | 404 |
| admin | 200 | 200（预期允许） | 404 |

"待判"格的结果决定结论，判读规则必须固定，否则会把正常行为当越权：

| 结果 | 解读 | 下一步 |
| --- | --- | --- |
| 200 且 body 与 B 自己取到的完全一致 | BOLA 成立（读） | 用 PATCH 复测写面 |
| 200 但 body 为空对象或只有自己数据 | 客体未被参数接受 | 换参数名（`doc_id`、`uid`、`account`） |
| 403 | 有校验，但可能只在单对象路径上 | 打 list/export/batch 接口 |
| 404 而 admin 打同一 id 是 200 | 隐藏式 404：存在但被归属过滤 | 改测集合接口，看能否从列表里捞 id |
| 500 | 类型或序列化分支异常 | 换数组/对象结构再打，常是结构越界的入口 |
| 200 且匿名也 200 | 数据本来公开 | 不是越权，换客体 |

"确实读到了别人数据"需要三重交叉验证，缺一不可：其一，用客体所有者的 token 打同一请求，两份 body 一致；其二，换第三个客体的 id，内容随之变化（证明客体确实由该参数决定）；其三，匿名打同一请求得到 401/403（证明是授权缺失而非公开）。只做第一条会误判"共享资源"，只做第二条会误判"缓存回显"。

BFLA 的判定路径不同：它看的是"动作"，不看具体对象。低权身份遍历功能面清单——`/admin/*`、`/internal/*`、`*/export`、`*/import`、`*/approve`、`*/audit`、`*/impersonate`、`*/sudo`、`*/reset-password`，以及 GraphQL 的高权 mutation。最容易漏配的是**方法级**与**尾斜杠级**：`GET /admin/users` 上挂了 `@PreAuthorize`，而 `DELETE /admin/users/{id}` 忘了挂；`/admin/**` 配了拦截，`/admin`（无尾斜杠）没配。检测方法是把同一前缀用 6 个方法 × 2 种尾斜杠各打一次，记录 403 的分布，403 的**缺口**就是漏配点。

集合接口的 BOLA 比单对象更常见也更隐蔽。`GET /api/orders?limit=100` 若没按 `owner_id` 过滤，返回数组里就会出现别人的订单；判据不是状态码，而是响应里 `owner_id`/`user_id` 字段的取值集合是否只有自己一个值。配合分页参数（`page=-1`、`limit=10000`、`offset=-1`）可以一次拉全量。这种缺陷在单对象请求上反而看不到——服务端在 `find(id)` 后做了归属判断，但列表查询忘了加 `WHERE owner_id = ?`。

最后区分一句：IDOR 是 BOLA 在"标识符可枚举"时的表现形式，BOLA 的外延更大，包含"父资源/子资源关系不一致"和"批量端点只校验第一个"。具体到逐个 id 的枚举技巧与字段字典，走 [web-idor-mass-assignment.md](knowledge/web-idor-mass-assignment.md)，本文只负责判定与对账。

### 3. 批量赋值：字段白名单、Content-Type 切换与结构越界

批量赋值的本质是"绑定器把请求体当成了模型"。危险程度取决于三件事：有没有白名单、白名单在哪个绑定器上、绑定器的解析结果与鉴权层看到的是否一致。

| 栈 | 危险写法 | 成立条件 |
| --- | --- | --- |
| Spring MVC | `@ModelAttribute User u` | form 编码下绑定所有可写属性，无白名单即全绑 |
| Spring MVC | `@RequestBody User u` + Jackson | JSON 绑定所有有 setter/字段的属性；`FAIL_ON_UNKNOWN_PROPERTIES=false` 时未知字段静默丢弃 |
| Spring Data REST | 直接暴露 `RepositoryRestResource` | `PATCH` 即 merge，等于天然的批量赋值 |
| Rails | `params.permit!` 或 `require(:user)` 漏 key | strong params 未覆盖字段 |
| Laravel | `$guarded = []` 或 `$fillable` 缺字段 | Eloquent 批量赋值 |
| Django REST | `fields = "__all__"` 或 `exclude` 漏项 | serializer 层 |
| Node/Express | `Object.assign(user, req.body)`、`Model.update(req.body)` | 无 schema 校验 |
| Prisma/TypeORM | `data: req.body` | 无 DTO 转换 |
| Go | `json.Unmarshal(body, &user)` 直接进 model | 无独立入参结构体 |
| PHP | `$user->fill($_POST)` | 无 `fillable` |

字段字典要按"权限相关"排序，别按字母序乱撞。必测的 20 个：`role`、`roles`、`is_admin`、`isAdmin`、`admin`、`role_id`、`permissions`、`scopes`、`authorities`、`verified`、`email_verified`、`active`、`status`、`balance`、`credits`、`points`、`owner_id`、`user_id`、`tenant_id`、`org_id`。再加上时间戳类（`created_at`、`deleted_at`）与关联类（`group_ids`、`team_id`），基本覆盖常见实现。

三类失效模式，逐个对应不同的测试动作：

- **白名单缺失**：超集 body 一次全塞，看哪些落库。GET 基线 → PATCH 超集 → GET 回读 → diff 字段集合，落库的新增字段就是可写面。
- **黑名单遗漏**：实现者只禁了 `role`，没禁 `roles`/`is_admin`/`role_id`。别名是重点，同义字段往往只在一个入口被过滤。
- **嵌套与关联写入**：`{"profile":{"role":"admin"}}`、`{"roles":[{"id":1}]}`、`{"user":{"role":"admin"}}`。有的框架会把外层 `user` 当字段名丢弃，有的会自动解包，同一个后端对两种结构的处理常常不同。

Content-Type 切换是这类题最有效的单点技巧，因为**同一路由可能挂两套绑定器**：

| Content-Type | 典型绑定器 | 观察到的行为差异 |
| --- | --- | --- |
| `application/json` | Jackson / DRF JSONParser | 走 DTO 或实体，未知字段可能被静默丢弃 |
| `application/x-www-form-urlencoded` | `@ModelAttribute` / `WebDataBinder` | 绑定所有可写属性，白名单常常只配在这条路上 |
| `multipart/form-data` | 各框架的 multipart 解析 | part 的 `name` 即字段名，部分实现把文件元数据也当字段 |
| `text/plain` + `_method` | 视实现 | 绕过只检查 JSON 请求体的 WAF |
| 缺失 Content-Type | Spring 对 `@RequestBody` 返回 415 | 415 不是终点，是"换编码再来"的提示 |

结构越界有五种常用形态：

- **重复键**：`{"role":"user","role":"admin"}`。多数解析器取最后一个，但若网关与业务各解析一次（网关取第一个做鉴权、业务取最后一个落库），绕过就成立。检测：发重复键，GET 回读落库值。
- **数组下标**：`roles[0]=admin`、`roles[999]=admin`（PHP 的 `parse_str` 会补齐中间空位，内存放大）、`items[0][owner_id]=2`。
- **标量换数组**：`"role":["admin"]`。强类型语言可能抛 500，动态语言可能落库成数组，后续 `in?` 判断命中。
- **原型污染**：`{"__proto__":{"isAdmin":true}}`、`{"constructor":{"prototype":{"isAdmin":true}}}`。判据不是"返回 200"，而是随后的 `/api/me` 是否多出 `isAdmin`。
- **JSON Patch 直通**：`[{"op":"add","path":"/role","value":"admin"}]`，服务端若直接把 patch 应用到实体，等于绕过了所有 DTO。

验证必须在自己的资源上闭环：先确认字段能落库（自己改自己成功），再谈越权。反过来先打别人的 id，很容易在字段还没打通时就得到一个 403，误判为"没有批量赋值"。

### 4. 认证绕过：代理头、路径规范化与版本降级

这一节处理的全是"证已经有效、权没跟上"的差异。令牌本身的伪造（算法混淆、`kid` 注入、弱密钥）走 [web-auth-jwt.md](knowledge/web-auth-jwt.md)，这里只处理层与层之间看到的世界不一样。

**代理与转发头**。应用若信任这些头，就等于把"我是谁"的决定权交给了客户端：

| 头 | 典型用途 | 关键细节 |
| --- | --- | --- |
| `X-Forwarded-For` | 取客户端 IP 做白名单/限流 | 多值取最左还是最右，各实现不同；`1.2.3.4, 127.0.0.1` 两种取法结论相反 |
| `X-Real-IP`、`X-Client-IP`、`X-Originating-IP` | 同上 | 逐个试，别只试 XFF |
| `X-Remote-Addr`、`CF-Connecting-IP`、`True-Client-IP` | CDN 回源 | CDN 场景下由边缘写死，应用侧仍可能信任 |
| `Forwarded: for=127.0.0.1;proto=https` | RFC 7239 标准形式 | 老框架不解析，新框架优先于 XFF |
| `X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-Port` | 生成绝对 URL | 密码重置链接投毒，配合 Host 校验缺失 |
| `X-Forwarded-Prefix`、`X-Script-Name` | 子路径挂载 | 改变路由前缀匹配 |
| `X-Original-URL`、`X-Rewrite-URL` | 代理改写目标 | 前端 403、后端 200 的经典错位 |
| `X-Internal`、`X-Service`、`X-Admin` | 内部服务互信 | 自研网关照单，值常是 `true`/`1`/服务名 |

IP 白名单的常用取值：`127.0.0.1`、`::1`、`0.0.0.0`、`10.` 段、`172.16`–`172.31`、`192.168.`、`localhost`。同一含义三种写法都要试：单值、逗号多值、`for=` 语法。成功判据是**响应体变化**而不是状态码——有的实现在白名单命中后返回 200 但内容为空，光看状态码会漏。

**路径规范化差异**。这是"授权规则写在一个字符串上，路由匹配写在另一个字符串上"的必然结果：

| 变体 | 期望解析 | 常见错位 |
| --- | --- | --- |
| `/admin` 与 `/admin/` | Spring 6.0 起 `useTrailingSlashMatch` 默认 false，两者不再等价；5.x 等价 | 授权规则写 `/admin`，路由命中 `/admin/` |
| `/ADMIN`、`/Admin` | Linux + Tomcat 默认大小写敏感 | 授权正则用了 `(?i)`，路由敏感 |
| `//admin`、`/./admin`、`/admin/../admin` | 规范化后都是 `/admin` | 授权按原始串匹配，路由层先规范化 |
| `/%61dmin`、`/%2e/admin`、`/admin%2f` | 一次解码后命中 `/admin` | 存在二次解码（`%252e`）时差异更大 |
| `/admin;jsessionid=x`、`/admin;.css` | 分号内容被剥离（Spring `UrlPathHelper` 默认剥离） | 授权匹配到带分号的串失败，路由剥离后命中 |
| `/admin%00.json`、`/admin?x=1` | 截断或忽略 | `startsWith("/admin")` 反而更宽，别想当然 |
| `/api/users/1` 与 `/api/users/1.json` | Rails 格式后缀走不同分支 | 两个分支的鉴权配置不同 |
| `/api/users/1/` 与 `/api/users/1` | 尾斜杠路由 | 集合接口与单体接口的鉴权常不一致 |

测试方法固定：选一条"应当被拒"的路径，逐个变体打，记录 403/200 的分布；再把同一变体打到"应当允许"的路径上，看是否出现 404。两边结合才能定位是哪一层在规范化——只在拒的那侧看到 200 是绕过，只在许的那侧看到 404 是路由层不认识这个写法，两种情况的技术含义完全不同。

**`Authorization` 解析差异**。HTTP 头名大小写不敏感，但代码里未必：

- схема 大小写：`bearer`、`BEARER`、`Bearer`。自研网关常写 `startswith("Bearer ")`，小写直接失效。
- 空白：`Bearer  <token>`（双空格）、`Bearer\t<token>`、`Bearer <token> `（尾空格被算进 token，JWT 校验失败但有的库会 trim）。
- 空值：`Authorization: Bearer` 有的实现当匿名、有的当无效、有的抛 500 泄漏栈。
- 重复头：两个 `Authorization`，代理取第一个、框架取最后一个（或反之），两层看到不同身份。
- Cookie 与 Header 并存：`Cookie: session=低权` + `Authorization: 高权`，网关读 header、业务读 cookie（或反之），交叉提权。
- 头名拼写：`Authorization :`（冒号前有空格）、少字母的 `Authorizaton`——严格实现忽略未知头，宽松实现按前缀匹配。
- Basic 面：`Authorization: Basic YWRtaW46`（`admin:` 空密码）；用户名里含 `:` 时的切分差异。
- 自定义头与 query：`X-Api-Key`、`X-Auth-Token`、`?access_token=`、`?token=`，以及 `Proxy-Authorization` 被代理消费。

**版本降级与内容协商**。`/api/v2/users/1` 拒绝、`/api/v1/users/1` 放行，是最省力的一条路：旧版本往往没接上新加的 scope 校验。要试的形态包括无版本前缀（`/api/users/1` 可能指向最旧也可能指向最新）、`Accept: application/vnd.company.v1+json`、`?version=1`、`?api-version=1.0`（ASP.NET 的 query 名就是 `api-version`），以及大小写变体 `/API/v1`。另一个高频点：策略只配在网关的 `location /api/v2` 上，直连后端端口（`8080`/`8443`/`5000`）时整层消失。

### 5. 限速与配额绕过：分页、批量与多租户头

限流绕过的本质是**限流键与授权键错位**：限流按 IP 计数、授权按用户判定，那么换 IP 头就同时换了桶；限流按租户计数，那么轮换 `X-Tenant-Id` 就重置了配额。先确定键，再谈绕过。

| 限流键 | 绕过手段 | 判据 |
| --- | --- | --- |
| IP | `X-Forwarded-For` 轮换、IPv6 地址池、`X-Real-IP` | 换头后首次 429 的序号变大 |
| 用户/token | 多账号、刷新 token 换 `jti`、换 API key 前缀 | 同 IP 下换账号阈值重置 |
| 路由 | 大小写、尾斜杠、`;` 参数、`%2f` 分裂桶 | 某变体从不出现 429 |
| 租户 | 轮换 `X-Tenant-Id`、`X-Org-Id`、`X-Account-Id` | 换租户头后计数归零 |
| 请求 | 批量端点、`ids=1,2,...`、GraphQL alias | 单请求内 N 个对象只算 1 次 |

分页面是"用一次请求拿全量"的入口：`limit=1000`、`limit=-1`（很多实现把 -1 当"不分页"）、`limit=0`、`offset=-1`、`page=0`，以及不共享分页限流的导出接口（`/export?format=csv`、`/download`）。批量面是"用一次请求打 N 个对象"：`POST /api/batch`（body 里是子请求数组，服务端往往只对第一个做鉴权）、`ids=1,2,3`、`fields=` 展开。这两者都让"按请求计数"的限流形同虚设。

429 的边界也要读：`Retry-After` 给出窗口长度；有时 429 只出现在前端 nginx，直连后端端口完全没有；有时 429 之后计数不重置而是累加，说明是固定窗口而非滑动窗口。这三种现象分别对应"绕过哪一层"的三种答案。

GraphQL 的 batching 与 alias 是同一机制的另一种载体，计数方式与 REST 批量端点不同，细节见 [web-api-graphql.md](knowledge/web-api-graphql.md)，这里只记一句：**单请求内的对象数不等于请求数**。

### 6. 授权矩阵：身份 × 客体 × 操作的三维对账

枚举不等于对账。要把"我看到的行为"变成"我证明了越权"，必须有一张**期望矩阵**作为对照；没有期望，就没有越权，只有一堆状态码。

三个维度先定义清楚：

- 主体 `S`：`anon`、`userA`、`userB`、`userC`（同租户第三人）、`admin`、`service`（内部令牌）。
- 客体 `O`：`ownA`、`ownB`、`shared`（公开或共享）、`999999`（不存在）、`deleted`（软删除）、`other_tenant`（跨租户同 id）。
- 操作 `A`：`read_one`、`list`、`create`、`update`、`delete`、`export`、`share`、`approve`。

期望矩阵有三个可靠来源：OpenAPI 的 `security` 声明（哪条路由声明了哪种 scheme）、路由命名约定（`/admin/` 前缀即高权）、前端渲染逻辑（菜单不渲染即期望 deny）。三者冲突时以前端为准——前端隐藏而接口可调，就是最典型的 BFLA。

三维表在 markdown 里不好读，用两种二维投影，两种都要出：

投影一，固定客体看动作（回答"这个身份能对这个对象做什么"）：行是身份，列是操作，格子填允许/拒绝。它直接暴露 BFLA——同一行里 `read` 允许而 `delete` 也允许，就是方法级漏配。

投影二，固定操作看客体（回答"这个身份能碰谁的对象"）：行是身份，列是客体。它直接暴露 BOLA：

| 身份 \ 客体 | ownA | ownB | shared | 999999 | other_tenant |
| --- | --- | --- | --- | --- | --- |
| anon | 401 | 401 | 200 | 401 | 401 |
| userA | 200 | **200** | 200 | 404 | **200** |
| userB | **200** | 200 | 200 | 404 | 403 |
| admin | 200 | 200 | 200 | 404 | 200 |

图例：`401` 认证缺失、`403` 授权拒绝、`404` 不存在或隐藏、`200` 成功。加粗的两格就是 BOLA 与跨租户越权：`userA` 打 `ownB` 得到 200，且 body 与 `userB` 自己取到的一致；`userA` 打 `other_tenant` 也得到 200，说明租户隔离根本没做。

对账算法四步，全部可离线完成：

1. **采集**：每条探测落成一行 `{actor, object, action, status, len, body_sha}`。
2. **归一化**：把状态码映射成 `allow`/`deny`/`absent`/`nomethod`/`unknown` 五态。`404` 归 `absent`，`500` 归 `unknown`，都不能当拒绝。
3. **差分**：与 `policy.json` 逐键比较，只输出"策略 deny 而实测 allow"与"策略 allow 而实测 deny"两类。
4. **排序**：写操作优先于读、跨租户优先于同租户、批量优先于单体、返回非空 body 优先于空 body。

判读时有四条硬规则，用来压掉误报：`404` 不是拒绝；`500` 不是拒绝；`200` + 空 body 可能是空结果而非越权；**比较 `owner_id` 字段而不是状态码**。把这三条写进脚本，比人眼可靠。

### 7. 时效性：当前版本窗口与失效分层

REST 授权这个面的"技术"变化很慢，但"框架默认值"变化很快——同一段绕过在两年前的题里成立，在新版本里可能连 405 都拿不到。

| 档位 | 技术点 | 年份/版本锚点 | 现状与替代 |
| --- | --- | --- | --- |
| 仍然成立 | BOLA/BFLA 双身份差分 | OWASP API Security Top 10 2023 起 API1/API5 的定位未变，2024–2026 各赛事仍以此为主 | 无版本条件，继续用身份×客体矩阵 |
| 仍然成立 | Rails `_method` 与 `X-HTTP-Method-Override` | `Rack::MethodOverride` 长期位于默认中间件栈，2023–2026 未见移除 | 仅对 POST 生效，且 body 需 form 编码 |
| 仍然成立 | springdoc 文档端点 | springdoc-openapi 2.x（2023 起主流）默认 `/v3/api-docs` 与 `/swagger-ui/index.html` | 关闭需同时设 `springdoc.api-docs.enabled=false` 与 `springdoc.swagger-ui.enabled=false` |
| 条件可用 | Spring 表单 `_method` 覆盖 | Spring Boot ≥2.2（2019-10）起 `spring.mvc.hiddenmethod.filter.enabled` 默认 false | 老题（Boot 2.1 及以前）默认可用；2.2+ 需显式开启，此时先看 `Allow` 头判断 |
| 条件可用 | 尾斜杠等价 `/admin` == `/admin/` | Spring Framework 6.0（2022-11）起 `useTrailingSlashMatch` 默认 false | 5.x 及以前成立；6.x 要换 `;`、编码、双斜杠变体 |
| 窗口收窄 | 用 `X-Forwarded-For` 打 IP 白名单 | 2023 后主流网关（nginx `real_ip`、K8s Ingress、CDN）默认覆写该头 | 只在应用直连公网或内层服务无条件信任上游头时成立 |
| 窗口收窄 | `X-Original-URL`、`X-Rewrite-URL` | 取决于前置代理是否消费并剥离，Tomcat 与 Spring Security 各自处理不同 | 先用响应头 `Server` 与错误页确认代理类型，再决定是否投入 |
| 已失效 | springfox `/v2/api-docs` 作为主流 | springfox 3.0.0（2020-07）后基本停更；Spring Boot 2.6+ 改用 `PathPatternParser` 后其路径匹配报错，文档直接不可用 | 新题更可能是 springdoc；两条都扫，但别指望 `/v2/api-docs` 一定有 |
| 已失效 | 大小写不敏感路由 | Linux + Tomcat 默认大小写敏感，只有 IIS/Windows 容器才不敏感 | 只在 Windows 题里作为候选 |
| 仅历史题 | `..;/` 分号路径穿越 | 属 Tomcat 8/9 的 URL 规范化历史问题，后续版本已修补 | 新版本上成功率低，仍可作为一次性尝试 |

读这张表的方法是"先定版本再定手法"：从响应头（`Server`、`X-Powered-By`）、错误页、cookie 名（`JSESSIONID` 对 `PHPSESSID` 对 `connect.sid`）定出栈，再回到对应档位。定不出精确小版本时，按"以官方 release notes 为准"处理，不猜。

---

## 攻击链与解题流程

### Step 1：建面——文档、前端、状态码聚类

**目的**：在动手打之前拿到尽可能完整的路由×方法清单，避免只用首页上那几个链接。

**命令**：
```bash
#文档端点扫一轮，只保留 JSON
for p in /openapi.json /v3/api-docs /v2/api-docs /swagger-resources \
         /swagger/v1/swagger.json /api-docs; do
  ct=$(curl -s -o /tmp/d.json -w '%{content_type}' "https://t$p")
  case "$ct" in *json*) echo "[doc] $p"; jq -r '.paths|keys[]' /tmp/d.json;; esac
done

#前端补面：字面量路径 + sourcemap
curl -s https://t/static/app.js | grep -oE '"/[a-zA-Z0-9_/-]{3,}"' | sort -u | head -50
curl -s -o /dev/null -w '%{http_code}\n' https://t/static/app.js.map
```

**失败分支**：文档 200 但返回 HTML（SPA 回退）→ 看 `content_type`，别把首页当文档；文档全部 404 → 走 JS bundle 与 `OPTIONS`；JS 被混淆且无 sourcemap → 用状态码聚类（对 `/api/*` 的常见词逐个打，`401/403/405` 即存在），此法慢但可靠。

### Step 2：建身份基线——三套会话与 `/me`

**目的**：拿到三个可复现的身份，并确定身份字段的准确拼写（`uid`/`userId`/`sub`/`tenant`）。

**命令**：
```bash
curl -s -c a.jar -X POST https://t/api/login -H 'Content-Type: application/json' \
     -d '{"username":"a","password":"a"}' -o /dev/null
curl -s -c b.jar -X POST https://t/api/login -H 'Content-Type: application/json' \
     -d '{"username":"b","password":"b"}' -o /dev/null
for u in a b; do curl -s -b $u.jar https://t/api/me | tee me.$u.json | jq -c .; done
```

**失败分支**：注册需要邀请码 → 找 demo 账号、源码里的种子数据、`/api/users` 的公开列表；登录有验证码 → 见限流文档的 OTP 分支；只有一套账号 → 用"改自己的 id 为他人 id"的路径参数做单账号差分，或找 `X-User-Id` 类可覆盖头。

### Step 3：客体参数定位与只读差分（BOLA）

**目的**：找出"改这个参数就改客体"的点，并判定服务端是否做了归属校验。

**命令**：
```bash
#同一路径，三个身份，只读
for u in anon a b; do
  [ "$u" = anon ] && J=() || J=(-b $u.jar)
  curl -s "${J[@]}" -o /tmp/r.$u -w "$u %{http_code} %{size_download}\n" https://t/api/docs/1
done
sha256sum /tmp/r.a /tmp/r.b | cut -c1-16   # 两份相同 → A 读到了 B 的数据
```
```bash
#换 id 看内容是否随之变化（证明客体由参数决定）
for i in 1 2 3 999999; do
  curl -s -b a.jar -o /tmp/x -w "$i %{http_code} %{size_download} " https://t/api/docs/$i
  jq -r '.owner_id // .user_id // "?"' /tmp/x
done
```

**失败分支**：三个身份都返回同一份内容 → 客体不由该参数决定，去找 body 里的 `docId`、cookie 里的 `tenant`；全部 403 → 试 `X-Original-URL`、大小写、尾斜杠；`200` 但 body 恒为空 → 服务端对象不存在时也返回 200，先用一个确定存在的 id 建立"非空基线"，再比长度。

### Step 4：功能面与方法面（BFLA + 方法覆盖）

**目的**：找出"低权能调高权动作"的缺口，以及方法覆盖导致的授权错配。

**命令**：
```bash
#同一前缀，6 个方法，记录 403 的缺口
for m in GET POST PUT PATCH DELETE OPTIONS; do
  for p in /admin/users /admin/users/1; do
    printf '%-7s %-18s ' "$m" "$p"
    curl -s -b a.jar -o /dev/null -w '%{http_code}\n' -X $m "https://t$p"
  done
done

#方法覆盖：405 → 200 即覆盖生效且授权未跟上
curl -s -b a.jar -o /dev/null -w '%{http_code}\n' -X POST \
     -H 'X-HTTP-Method-Override: DELETE' https://t/api/users/1
curl -s -b a.jar -o /dev/null -w '%{http_code}\n' -X POST \
     -H 'Content-Type: application/x-www-form-urlencoded' --data '_method=DELETE' https://t/api/users/1
```

**失败分支**：全 403 且 `Allow` 里没有目标方法 → 路由层面就没有这个动作，换动词（`/archive`、`/deactivate` 这类软删除路径）；`X-HTTP-Method-Override` 无效 → 换 `_method` 的 form 载体与 query 载体，或确认 Servlet 是否启用了 `HiddenHttpMethodFilter`（Boot 2.2+ 默认关）；405 一直不变 → 覆盖根本没生效，回到 BFLA 的路径漏配（尾斜杠、`;`、大小写）。

### Step 5：批量赋值与字段越界

**目的**：确认更新接口的字段白名单是否完整，以及两套绑定器（JSON/form）的白名单是否一致。

**命令**：
```bash
#基线 → 超集 PATCH → 回读 diff
curl -s -b a.jar https://t/api/me > before.json
jq -c '. + {role:"admin", roles:["admin"], is_admin:true, verified:true,
            tenant_id:2, owner_id:2, "profile":{"role":"admin"}}' before.json > inject.json
curl -s -b a.jar -X PATCH -H 'Content-Type: application/json' \
     --data @inject.json -o /dev/null -w 'json %{http_code}\n' https://t/api/me
curl -s -b a.jar -X PATCH -H 'Content-Type: application/x-www-form-urlencoded' \
     --data 'role=admin&roles[]=admin&is_admin=true&profile[role]=admin' \
     -o /dev/null -w 'form %{http_code}\n' https://t/api/me
curl -s -b a.jar https://t/api/me > after.json; diff <(jq -S . before.json) <(jq -S . after.json)
```

**失败分支**：PATCH 全部 405 → 只有 PUT 或 POST；未知字段被拒（400 带字段名）→ 说明有严格 DTO，转去测嵌套与数组形态；写入成功但回读没变 → 字段是只读派生属性（无 setter）或服务端按 token 覆盖了值；回读变成 `role: ["admin"]` 字符串 → 换数组/对象形态再打，看比较逻辑在哪一侧。

### Step 6：认证层绕过（代理头 / 路径 / 版本 / Authorization）

**目的**：在授权判定之外，找"根本没被判定"的入口。

**命令**：
```bash
#代理头：三种写法 × 三个头名
for h in X-Forwarded-For X-Real-IP Forwarded; do
  for v in 127.0.0.1 '1.2.3.4, 127.0.0.1' 'for=127.0.0.1'; do
    printf '%-18s %-24s ' "$h" "$v"
    curl -s -o /dev/null -w '%{http_code}\n' -H "$h: $v" https://t/admin
  done
done

#路径规范化：同一"应拒"路径的 8 个变体
for p in /admin /admin/ //admin /./admin /%61dmin /admin%2f /admin;/admin /ADMIN; do
  printf '%-16s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' "https://t$p"
done

#版本降级与双凭据
for p in /api/v2/users/1 /api/v1/users/1 /api/users/1; do
  printf '%-20s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' -b a.jar "https://t$p"
done
curl -s -H "Authorization: Bearer $HIGH" -H "Cookie: session=$LOW" https://t/api/me | jq .
```

**失败分支**：代理头全无效 → 应用直连，没有信任链，转去路径与版本；路径变体全是 404 → 说明该层没做规范化，换 `%2e`、双写斜杠；版本接口全 404 → 旧版已删，试 `Accept` 内容协商与 `?api-version=`；双凭据返回 401 → 该实现只认一种来源，改测重复头（两个 `Authorization`）。

### Step 7：收口——矩阵对账与最小复现

**目的**：把零散命中整理成可复现、可交付的结论，避免"好像能打"。

**命令**：
```bash
#把 Step 3–6 的探测按行落盘，交给离线脚本对账
wc -l probes.jsonl
python authz_matrix.py probes.jsonl policy.json; echo "exit=$?"
#最小复现只保留一条 curl，且不带任何依赖
```

**失败分支**：脚本报"异常 0 条"但你确信打穿了 → 多半是 `policy.json` 里没有该键（默认 deny 已生效）或状态码被误判为 `absent`；对不上时先手工核 `404` 那条——把"高权也 404"的情况从 `absent` 改成"真不存在"，再跑一次。

---

## 常见变体与绕过

### 变体 1：内容协商切版本
`Accept: application/vnd.company.v1+json` 与 `Accept: application/json;version=1` 会走到不同的序列化器，而鉴权往往只挂在默认那条上。测试时把 `Accept` 与 URL 版本同时降级，两个独立变量各自单独变一次，才能定位是谁放行。

### 变体 2：格式后缀绕过
`/api/users/1.json`、`/api/users/1.xml`、`/api/users/1?format=json`。Rails 与服务端渲染栈常见，后缀决定 controller 分支，两个分支的 before_action 常常不同步。

### 变体 3：`me` 字面量与 `{id}` 的解析顺序
`/api/users/me` 与 `/api/users/{id}` 同时注册时，路由优先级决定 `me` 是被当字面量还是被当 id。反过来利用：有的实现把 `me` 当字符串 id 去查库，返回 500 并带出 SQL；有的先匹配 `{id}`，于是 `/api/users/me` 变成"id 为 me"的查询，走到无归属校验的分支。

### 变体 4：只读方法放行、写方法伪装
网关策略常写成"`GET`/`HEAD` 放行，其余鉴权"，而路由层支持方法覆盖。`POST /admin/delete/1` 带上 `X-HTTP-Method-Override: DELETE`，网关按 POST 判、路由按 DELETE 执行。这是方法覆盖最值钱的用法。

### 变体 5：双凭据层间错位
`Cookie` 给业务、`Authorization` 给网关，两层各读一个。低权 cookie 配高权 header 时，网关认为你是 admin、业务认为你是普通用户（或反之，业务按 header 里的 `sub` 查权限）。判据是 `/api/me` 返回的身份与权限，两者不一致即成立。

### 变体 6：分号与编码的授权缺口
`/admin;/`、`/admin%2f`、`/admin/..;/admin`、`/%2e/admin`。Spring 的 `UrlPathHelper` 默认剥离分号内容，而鉴权匹配器可能拿原始 `requestURI` 做前缀判断，于是"鉴权看到的串"与"路由看到的串"不同。逐个变体打，记录 403/200 分布。

### 变体 7：批量端点只校验第一个
`POST /api/batch` 的 body 是子请求数组，实现常在入口做一次 `authorize(req)`，然后循环执行每个子请求。把第一个子请求设为自己有权访问的资源，后面跟越权的，即可整体放行。同理适用于 `ids=1,2,3` 的批量读。

### 变体 8：软删除与状态过滤
`/api/users/1?include_deleted=true`、`?status=deleted`、`?with_trashed=1`。软删除的对象常被排除在"归属校验"的查询条件之外（`WHERE deleted_at IS NULL`），带上参数后查到了但校验分支没覆盖。

### 变体 9：嵌套资源的父级不校验
`/orgs/2/projects/1` 只校验 `project.owner`，不校验 `project.org` 是否属于自己，或反过来只校验 org 不校验 project。测试时把父级 id 换成他人的、子级 id 保持自己的，两个方向各打一次。

### 变体 10：GraphQL 的 `node(id:)` 与 `me` 混用
REST 与 GraphQL 共存时，REST 侧做了归属过滤而 GraphQL 的 `node(id:)` 直取任意类型。用 `me` 查询拿到自己的 global id，解码出 `Type:pk` 后改 pk 即可枚举。细节见 GraphQL 篇。

### 变体 11：错误信息做对象枚举
`No such object`（不存在）与 `Forbidden`（存在但无权）语义不同，直接给出存在性 oracle。若两者文案一致，用响应长度或 `Retry-After` 之类的侧信道代替。

### 变体 12：`OPTIONS` 与 CORS 预检的信息面
`OPTIONS` 返回的 `Allow` 给出方法集合；`Access-Control-Allow-Origin` 反射 `Origin` 且带 `Allow-Credentials: true` 时，跨域可直接读响应（配合已登录浏览器）。即便拿不到凭据，预检响应也会暴露服务端认哪些头——包括上面那些 `X-Forwarded-*`。

### 变体 13：前后端解析分歧（走私式）
`Transfer-Encoding: chunked` 与 `Content-Length` 同时出现、多个 `Content-Length`、`Host` 与绝对 URI 不一致，会让网关与后端解析出不同的请求。它本身是请求走私，但在授权语境下的价值是"网关看到的路径是 A、后端执行的是 B"。属于边界外的话题，这里只作为最后手段记录。

---

## 工具与脚本模板

### 采集与文档解析工具

| 工具 | 用途 | 一句话用法 |
| --- | --- | --- |
| `curl` | 单请求差分，所有判断的基准 | `-w '%{http_code} %{size_download}'` 双指标比状态码更稳 |
| `httpx`（ProjectDiscovery） | 批量探活与指纹 | `httpx -l hosts -path /openapi.json -mc 200` |
| `ffuf` | 路径/方法/字段模糊测试 | `-w wordlist -mc all -fs 0` 按长度过滤 |
| `kiterunner` | 从字典里撞 API 路由 | 自带 swagger 风格词表，比纯路径字典命中率高 |
| `arjun` | 参数发现（query/body/header） | `-m GET,POST -t u` 找出隐藏的 `tenant_id` 类参数 |
| `jq` | 文档抽取与响应归一化 | 本文所有 `jq` 表达式可直接复用 |
| `swagger-cli` / `openapi-diff` | 文档校验与版本比对 | 两个版本的 spec 做 diff，新增路由即新面 |
| `nuclei` | 模板化检测 | `-t http/exposures/apis/` 覆盖常见文档端点 |
| `mitmproxy` / `Burp` | 抓包、改包、批量重放 | Autorize 插件可自动做双身份差分 |
| `Postman`/`Newman` | 集合化回归 | 把授权矩阵固化成 collection，改一版跑一次 |
| `jwt_tool` | 令牌侧检查（配合认证篇） | `-M at` 跑已知攻击面 |
| `graphql-cop` | GraphQL 侧检查 | 内省、批量、深度各一条 |

### 模板 1：离线授权矩阵对账（只读、不联网）

脚本只读本地两个文件，不发任何请求，可安全用于赛题复盘与 CI 回归。

```python
#!/usr/bin/env python3
"""authz_matrix.py：离线授权矩阵对账（不联网，只读本地文件）。

输入：
  probes.jsonl  每行 {"actor","object","action","status","len","body_sha"}
  policy.json   {"actor/object/action": "allow"|"deny"}
用法：
  python authz_matrix.py probes.jsonl policy.json
退出码：0 无异常；1 存在与策略不符的探测；2 参数错误。
"""
import json
import sys
from collections import defaultdict

ALLOW = {200, 201, 202, 204}
DENY = {401, 403}


def verdict(status):
    if status in ALLOW:
        return "allow"
    if status in DENY:
        return "deny"
    if status == 404:
        return "absent"      # 不存在或隐藏式 404，不能当拒绝
    if status in (405, 501):
        return "nomethod"
    return "unknown"         # 5xx/3xx，需人工判读


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    probes = []
    with open(sys.argv[1], encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                probes.append(json.loads(line))
            except json.JSONDecodeError:
                print("[skip] 第 %d 行不是合法 JSON" % lineno)
    with open(sys.argv[2], encoding="utf-8") as fh:
        policy = json.load(fh)

    grid = defaultdict(dict)
    findings = []
    for p in probes:
        key = "%s/%s/%s" % (p["actor"], p["object"], p["action"])
        v = verdict(int(p["status"]))
        grid[p["action"]].setdefault(p["actor"], {})[p["object"]] = v
        want = policy.get(key, "deny")
        if v == "allow" and want == "deny":
            findings.append((key, p["status"], p.get("len"), p.get("body_sha")))
        elif v == "deny" and want == "allow":
            findings.append((key + " (over-denied)", p["status"], p.get("len"), p.get("body_sha")))

    for action in sorted(grid):
        objs = sorted({o for row in grid[action].values() for o in row})
        print("\n== action=%s ==" % action)
        print("actor".ljust(10) + "".join(o.center(14) for o in objs))
        for actor in sorted(grid[action]):
            cells = [grid[action][actor].get(o, "-").center(14) for o in objs]
            print(actor.ljust(10) + "".join(cells))

    print("\nprobes=%d policy=%d findings=%d" % (len(probes), len(policy), len(findings)))
    for key, status, length, sha in findings:
        print("  [!] %s status=%s len=%s sha=%s" % (key, status, length, sha))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
```

配套的 `probes.jsonl` 采集函数（人工执行，只发 GET/HEAD，需 bash 4.4+）：

```bash
hit() {  # hit <actor> <jar 或空> <object> <action> <path>
  local actor=$1 jar=$2 obj=$3 act=$4 path=$5 args=() code
  [ -n "$jar" ] && args=(-b "$jar")
  code=$(curl -s -o /tmp/b "${args[@]}" -w '%{http_code}' "https://t$path")
  printf '{"actor":"%s","object":"%s","action":"%s","status":%s,"len":%s,"body_sha":"%s"}\n' \
    "$actor" "$obj" "$act" "$code" "$(wc -c </tmp/b)" \
    "$(sha256sum /tmp/b | cut -c1-12)" >> probes.jsonl
}
hit anon ""  userB read   /api/users/2
hit a    a.jar userB read /api/users/2
hit b    b.jar userB read /api/users/2
```

### 模板 2：离线 OpenAPI 面提取（只读、不联网）

```python
#!/usr/bin/env python3
"""openapi_surface.py：解析本地 OpenAPI/Swagger 文件，导出路由面与字段面。

用法：python openapi_surface.py openapi.json
只读本地文件，不发请求。
"""
import json
import sys

METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)

    base = doc.get("basePath") or ""
    for srv in doc.get("servers") or []:
        print("[server] %s" % srv.get("url"))

    rows = []
    for path, item in (doc.get("paths") or {}).items():
        for method, op in item.items():
            if method.lower() not in METHODS or not isinstance(op, dict):
                continue
            sec = op.get("security", doc.get("security"))
            if sec == []:
                auth = "public"
            elif sec is None:
                auth = "inherit"
            else:
                auth = ",".join(k for req in sec for k in req)
            rows.append((method.upper(), base + path, auth, op.get("operationId", "")))
    for row in sorted(rows, key=lambda r: (r[1], r[0])):
        print("{:<7}{:<50}{:<22}{}".format(*row))

    schemas = (doc.get("components") or {}).get("schemas") or doc.get("definitions") or {}
    for name, sch in sorted(schemas.items()):
        props = sorted((sch.get("properties") or {}).keys())
        if props:
            print("[schema] %s: %s" % (name, ", ".join(props)))
    print("\nroutes=%d schemas=%d" % (len(rows), len(schemas)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

### 模板 3：差分扫描模板（人工执行，只读）

```bash
#三个身份 × N 个客体的状态码 + 长度矩阵；长度聚类比状态码更能揭示存在性
for id in 1 2 3 4 999999; do
  for u in anon a b; do
    [ "$u" = anon ] && J=() || J=(-b $u.jar)
    printf 'doc=%-7s %-5s ' "$id" "$u"
    curl -s "${J[@]}" -o /dev/null -w '%{http_code} %{size_download}\n' "https://t/api/docs/$id"
  done
done | sort -k3
```

### 模板 4：字段字典轰炸（只动自己的资源）

```bash
#一次 PATCH 塞全部候选字段，回读后按字段名 grep 出落库项
DICT='{"role":"admin","roles":["admin"],"is_admin":true,"admin":true,"role_id":1,
"permissions":["*"],"scopes":["admin"],"verified":true,"active":true,"status":"active",
"balance":99999,"owner_id":2,"tenant_id":2,"profile":{"role":"admin"}}'
curl -s -b a.jar -X PATCH -H 'Content-Type: application/json' -d "$DICT" https://t/api/me \
  | jq -r 'to_entries[]|select(.value|tostring|test("admin|true|99999|\\[\\*\\]"))|"\(.key)=\(.value)"'
```

---

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 403 与 404 在变体之间跳变 | 授权层与路由层用了不同的路径规范化 | 同一变体分别打"应拒"和"应许"两条路径，看 404 出现在哪一层 |
| 全 200 但 body 都是 `{}` | 客体不存在时后端返回空对象而非 404 | 先打一个确定存在的 id 建立非空基线，再比长度 |
| `_method=DELETE` 不生效 | Content-Type 不是 form，或 Servlet 未启用 `HiddenHttpMethodFilter`（Boot 2.2+ 默认关） | 显式加 form 头；看 `Allow` 与错误页 |
| PATCH 注入的角色没落库 | DTO 白名单、`@JsonIgnore`、只读属性（无 setter） | GET 回读；换 form 编码与嵌套键各试一次 |
| 加了 `X-Forwarded-For` 仍 403 | 网关覆写该头、白名单看 TCP 源地址、或取最右值 | 试双值 `1.2.3.4, 127.0.0.1` 与 `X-Real-IP`、`Forwarded` |
| 越权读到的 `owner_id` 还是自己 | 服务端用 token 覆盖了 body 里的 owner，或响应是缓存 | 换 id 看内容是否变；检查 `ETag`/`X-Cache`/`Age` |
| 文档里没有的路径返回 401 而非 404 | 路由存在但不在文档生成范围内（影子 API） | 401/403 即"存在"；用 `OPTIONS` 取 `Allow` |
| 换 IP 头后限流阈值不变 | 限流键是 user/tenant 而非 IP | 换账号复测；读 `X-RateLimit-*` 响应头 |
| 版本降级后仍 403 | 旧版路由已下线，或鉴权在网关按前缀统一处理 | 直连后端端口；试 `Accept` 版本协商 |
| 重复 JSON 键没触发覆盖 | 解析器取第一个键，或框架先鉴权再解析 | 两个顺序各发一次，GET 回读落库值 |
| 收到 500 就放弃 | 500 可能是绑定器类型错误（数组/对象混淆） | debug 开时看栈；试 `"role":["admin"]` 与对象形态 |
| 拿 admin 的 id 直接打不成立 | 管理端与用户端用不同 ID 空间或不同库 | 先找 list 接口确认 id 语义再枚举 |

---

## 进阶方向

- **多步流程的中间态越权**：下单→支付→发货、注册→邀请→提权这类状态机，漏洞常发生在"中间态可被他人推进"或"校验与写入之间有时间窗"（TOCTOU）。把每个状态的 `(actor, object, required_role)` 也画成矩阵，比单点探测更有效。
- **作用域映射表**：OAuth scope 与路由之间是稀疏映射，容易出现"route 需要 `admin:write` 但 scope 是 `user` 也能过"的粒度错配。把 OpenAPI 的 security 与 scope 定义做笛卡尔积，能机械地找出缺口。
- **属性级授权（BOPLA）的自动化**：基于 schema 的字段级 diff——同一对象用不同身份请求，比对返回字段集合与字段值，而不是比状态码。
- **影子 API 的持续发现**：从镜像与源码里提取路由注解（`@GetMapping`、`app.get(`、`[HttpGet]`），与运行期文档做差集，差集就是影子面。
- **矩阵进 CI**：`probes.jsonl` + `policy.json` 作为回归资产，任何新增路由若不在 `policy.json` 里就默认 deny，从而把越权当成构建失败。
- **协议层降级**：HTTP/2 → HTTP/1.1 的请求头处理差异、`Transfer-Encoding` 与 `Content-Length` 并存导致的解析分歧，属于"网关看到 A、后端执行 B"的根因，是授权绕过的最后一块拼图。

---

## 参考来源

- OWASP API Security Top 10 2023 — API1:2023 Broken Object Level Authorization：https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/ （访问于 2026-12-14）
- OWASP API Security Top 10 2023 — API5:2023 Broken Function Level Authorization：https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/ （访问于 2026-12-14）
- OWASP Web Security Testing Guide — Testing for Bypassing Authorization Schema：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema （访问于 2026-12-14）
- PortSwigger Web Security Academy — API testing：https://portswigger.net/web-security/api-testing （访问于 2026-12-14）
- PortSwigger Web Security Academy — Access control：https://portswigger.net/web-security/access-control （访问于 2026-12-14）
- OWASP Cheat Sheet Series — Mass Assignment：https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html （访问于 2026-12-14）
- OpenAPI Specification 3.1.0：https://spec.openapis.org/oas/v3.1.0.html （访问于 2026-12-14）
- springdoc-openapi 项目文档与源码：https://github.com/springdoc/springdoc-openapi （访问于 2026-12-14）
- springfox 项目仓库（已停更）：https://github.com/springfox/springfox （访问于 2026-12-14）
- Spring Boot 2.2 Release Notes（`hiddenmethod.filter` 默认值变更）：https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-2.2-Release-Notes （访问于 2026-12-14）
- RFC 7239 — Forwarded HTTP Extension：https://www.rfc-editor.org/rfc/rfc7239 （访问于 2026-12-14）
- MDN — X-Forwarded-For：https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For （访问于 2026-12-14）
