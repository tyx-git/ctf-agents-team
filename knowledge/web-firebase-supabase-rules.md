---
title: "CTF Web - Firebase 与 Supabase：安全规则与匿名凭据滥用"
categories: ["web"]
topics:
  - "Firebase 配置泄露与匿名认证"
  - "Firestore/Storage 安全规则语义"
  - "Supabase RLS 与 service_role 密钥"
  - "实时数据库与 Edge Function 面"
signals:
  - "前端 JS 含 apiKey、authDomain、projectId、databaseURL"
  - "存在 supabase.co 域名与 anon key（JWT alg HS256）"
  - "访问 /rest/v1/ 或 /storage/v1/ 返回 PostgREST 错误体"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Firebase 与 Supabase：安全规则与匿名凭据滥用

> **适用版本**：Firebase JS SDK 8.x–11.x、Security Rules v1/v2、Supabase CLI 1.x–2.x、PostgREST 9–12、GoTrue 2.x、Realtime 2.x
> **最后更新**：2026-12-10
> **覆盖**：配置与凭据发现、匿名认证换 idToken、Firestore 规则粒度、Storage 与 RTDB 直读、Supabase RLS 与视图旁路、Edge Function 与 Realtime 事件面
> **参考**：Firebase Security Rules 语言参考、Identity Toolkit REST API、Cloud Firestore REST API、Supabase RLS 与 PostgREST 文档、Phoenix Channels 协议说明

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

BaaS 类靶场的判读分三步：先看凭据是不是设计成公开的，再看身份能不能自助获得，最后才看规则层有没有留缝。

- 单个前端 bundle 里同时出现 `apiKey`、`authDomain`、`projectId`，说明这是纯客户端直连，后端没有自建 API 层，所有授权判断都在规则里。
- 出现 `supabase.co` 且随包分发 `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9` 开头的一段串，说明 anon key 是公开设计，能不能越权只取决于 RLS。
- 任意路径返回 `{"code":"PGRST...","message":...}` 或 `{"hint":...,"details":...}`，说明 PostgREST 直接暴露在网关后，可以按表名逐个探。
- 规则层通常"要么全拦要么全放"：只要有一条 `allow read: if request.auth != null`，配合匿名登录就等于整集合可拖。
- 拿到 `service_role` key 或 Supabase 的 JWT secret，RLS 讨论立即作废，等同于数据库超级用户。

- 看到 `firebaseConfig` 里的 `apiKey`：说明这是 Web API Key 而非秘密，下一步查 `/__/firebase/init.json` 是否原样回吐配置，再拿它打 Identity Toolkit 的 `accounts:signUp`。
- 看到 `databaseURL`：说明项目开了 Realtime Database，下一步直接在 URL 后拼 `.json` 无鉴权请求一次，看回数据还是 `Permission denied`。
- 看到 `storageBucket`：说明存在 `firebasestorage.googleapis.com/v0/b/<bucket>/o` 与 GCS 原生路径（`gs:` 协议加 `<bucket>/<path>`）两条读路径，后者完全绕开 Firebase 规则。
- 看到 Supabase anon key：先 base64url 解 payload 看 `role`，再带 `apikey` 头请求 `/rest/v1/<table>?select=*`。
- 看到 `/functions/v1/<name>`：说明有 Edge Function，`verify_jwt` 可能被关，用不带 `Authorization` 的请求验证。
- 看到 WebSocket 指向 `/realtime/v1/websocket`：说明存在广播/订阅通道，下一步查 `realtime.messages` 是否配了 RLS。
- 看到 `*.js.map` 可访问：`sourcesContent` 里常残留 `supabaseClient.ts` 与 `.env` 片段，优先于盲猜表名。

## 核心知识点

### 1. 配置发现：三份清单与一个保留路径

- Firebase 的 `firebaseConfig` 常见键为 `apiKey`、`authDomain`、`projectId`、`storageBucket`、`messagingSenderId`，外加可选的 `databaseURL`、`appId`、`measurementId`；除 `databaseURL` 提供额外攻击面外都不构成秘密。
- `apiKey` 只是项目标识与配额键，不用于鉴权；它的价值在于能自助调用 Identity Toolkit 与部分 Google API。
- 托管在 Firebase Hosting 的站点会把同一份配置额外暴露在 `/__/firebase/init.json`（还有 `init.js`），未登录即可 GET；多环境项目里它常回吐默认项目而非当前站点所属项目。
- 非 Hosting 部署（如自建 Nginx 托管 SPA）上该路径通常 404，属于正常现象，不要据此否定 Firebase 结论。
- `authDomain` 形如 `<pid>.firebaseapp.com` 时，该域往往也挂着同一套 Hosting 内容，可作为 `init.json` 的备用入口。
- 用 `projectId` 反查同族域名：`<pid>.web.app`、`<pid>.firebaseapp.com`、旧式 `<pid>.firebaseio.com` 与新式 `<pid>-default-rtdb.<region>.firebasedatabase.app` 都值得试。
- Storage 桶名一般是 `<projectId>.appspot.com` 或直接 `<projectId>`，两种都要试，用元数据端点区分是否存在。
- Supabase 侧只需要两样：Project URL（`<ref>.supabase.co`）与 anon key；anon key 是 HS256 JWT，payload 形如 `{"iss":"supabase","ref":"<ref>","role":"anon","iat":...,"exp":...}`。
- 解 anon key 不要用在线站点：取第 2 段做 base64url 解码即可，`role` 与 `ref` 是全部判据，`exp` 用于判断是否长期有效。
- `role` 一旦是 `service_role`，说明密钥被误发到客户端，后续可打 `/auth/v1/admin/users` 与绕过全部 RLS。
- 其他泄露点：source map 的 `sourcesContent`、`NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` 前缀的环境变量、CI 产物里的 `.env`、被误提交的 `supabase/.temp/`。
- `apiKey` 可能被 App Check 或 HTTP referrer 限制：若 `accounts:signUp` 回 `403` 且 body 提到 referer/appcheck，说明 Key 有效但被绑定了来源。
- 判据顺序：先确认凭据可用（能换到 Token 或能读出一行数据），再谈规则；凭据不可用时所有规则推演都是空转。
- `/__/firebase/init.json` 里的 `projectId` 若与页面 `firebaseConfig` 不一致，说明存在两套项目，两套都要打。
- `messagingSenderId` 是 FCM 发送方编号，攻击价值低，但能与 `appId` 里的项目号交叉验证 `projectId` 是否被伪造。
- 配置常内联在 `window.__ENV__` 或 `<script id="__NEXT_DATA__">` 的 JSON 里，先看 HTML 源再翻 bundle，能省掉解包。
- `<pid>.firebaseapp.com` 下的 `/.well-known/assetlinks.json` 会给出 Android 包名与签名指纹，可用于确认同源应用。
- Supabase 也可能用自定义域，此时以 anon key 的 `ref` 为准，而不是域名里的子域。
- 若 `createClient(url, key)` 的 key 是空串或 `undefined`，所有请求会退化成匿名角色而非报错，容易误判为"无凭据"。
- 判据：直接 `GET <project>/rest/v1/`，回 schema JSON 说明 anon key 有效且网络可达，比猜表名更快。

### 2. Firebase 认证：匿名登录换 idToken

- 匿名登录的本质是调 Identity Toolkit 的 `accounts:signUp`：body 只带 `{"returnSecureToken": true}`，不带 email/password 时服务端创建匿名用户并直接签发 Token。
- 请求形态：`POST identitytoolkit.googleapis.com/v1/accounts:signUp?key=<apiKey>`，`Content-Type: application/json`。
- 成功响应含 `idToken`（JWT，有效期 1 小时）、`refreshToken`（长期，可反复换新 idToken）、`localId`（即 uid）、`expiresIn: "3600"`。
- 续期走 `POST securetoken.googleapis.com/v1/token?key=<apiKey>`，body 为表单编码的 `grant_type=refresh_token&refresh_token=<rt>`，注意不是 JSON。
- `OPERATION_NOT_ALLOWED` / `auth/operation-not-allowed`：匿名 provider 在控制台被关闭，此路不通，转 `accounts:signInWithPassword` 弱口令或直接找规则层的公开读。
- `API key not valid. Please pass a valid API key.`：apiKey 是假的或属于已删除项目，常见于靶场造的假配置，不必再试。
- `auth/admin-restricted-operation`：开了 email enumeration protection，`signUp` 被限制但仍可走匿名；不要把这条错误当成"匿名被关"。
- `EMAIL_NOT_FOUND` / `EMAIL_EXISTS`：枚举保护关闭时可用 `accounts:signInWithPassword` 与 `accounts:sendOobCode` 枚举账号；`sendOobCode` 若把 `oobCode` 回显到响应，等于任意账号密码重置。
- `TOO_MANY_ATTEMPTS_TRY_LATER` 是配额限流，降并发而不是换 IP 硬刷。
- 拿到的 `idToken` 在 Firestore 与 Storage 上以 `Authorization: Bearer <idToken>` 使用；RTDB 用查询参数 `?auth=<idToken>`。
- idToken 的 payload 里 `aud` 应等于 `projectId`、`iss` 为 `securetoken.google.com/<pid>`、`user_id` 为 uid，`firebase.sign_in_provider` 为 `anonymous`。
- 匿名用户的 `sign_in_provider` 是规则里唯一可靠的区分手段：只判 `request.auth != null` 的规则对匿名身份完全敞开。
- `accounts:signInWithCustomToken` 需要后端用服务账号私钥签发的 custom token，客户端拿不到，遇到就跳过。
- 匿名账号可以后续 `accounts:update` 绑定邮箱密码转正，这条在"需要 verified 邮箱才能读"的规则里是绕过点。
- `accounts:signUp` 与 `accounts:signInWithPassword` 共用同一个 key，匿名通道被关不代表密码通道也关。
- 响应里的 `expiresIn` 是字符串 `"3600"` 而非数字，脚本里别直接拿它做整数比较。
- `refreshToken` 比 `idToken` 敏感得多：前者能持续续期直到用户被删，后者一小时后自然失效。
- 用 `Authorization: Bearer` 时不要再叠多余的自定义头，部分网关按 `Origin` 判定，脚本直连要显式设置。
- 匿名用户被 `accounts:delete` 删除后 idToken 立即失效，表现为规则层突然全 401，不要误判成规则被改。

### 3. Firestore 规则：路径粒度与 data 语义

- 骨架固定为 `rules_version = '2';` 加 `service cloud.firestore { match /databases/{database}/documents { ... } }`，版本号写在文件顶部而不是 match 内。
- v2 的关键差别是 `match` 不再隐式递归：`match /users/{uid}` 只覆盖该文档本身，`/users/{uid}/posts/{pid}` 必须另写 `match /users/{uid}/{document=**}` 或单独一条 match。
- 陷阱一：`allow read: if request.auth != null` 同时覆盖 `get` 与 `list`，任何能匿名登录的客户端都能 `GET /v1/projects/<pid>/databases/(default)/documents/users` 把整个集合拉走。
- 陷阱二：`match /users/{uid}` 里的 `{uid}` 只是路径变量，与 `request.auth.uid` 无任何自动绑定；漏写 `if uid == request.auth.uid` 就是标准 IDOR。
- 陷阱三：`resource.data` 指已存在的文档（读、删、更新前），`request.resource.data` 指提交的新文档；`allow update: if request.resource.data.role == 'user'` 只约束 `role` 一列，其余字段任改。
- 陷阱四：`allow update: if resource.data.owner == request.auth.uid` 在文档不存在时 `resource` 为 null，比较抛错，规则求值失败按拒绝处理，表现为"新建文档总是 403"。
- 列表查询有"可证明"约束：规则无法逐条验证结果时整个 `list` 被拒并返回 `permission-denied`，而同一路径的单条 `get` 却成功——这是判断"规则写了但查询过不去"的典型现象。
- `allow read` 可拆成 `get` / `list`；`allow write` 等价于 `create` + `update` + `delete`，拆开后能精确到"只允许建不允许改"。
- 规则里可用的运算符有限：`in`、`hasAll`、`hasOnly`、`diff().affectedKeys()`、`request.time`、`request.auth.token.email_verified`。
- `get()` / `exists()` 能查别的文档，但每次规则求值最多 10 次且计费，超限直接失败。
- REST 读返回 `documents[].fields`，值是 `stringValue` / `integerValue` / `mapValue` / `timestampValue` / `arrayValue` 的类型包裹，`jq` 里要剥两层。
- 集合组查询需要 `match /{path=**}/posts/{pid}` 形式的规则，否则 `collectionGroup` 查询一律 `permission-denied`。
- 默认拒绝：文件里没有 match 到的路径全部 403，所以"路径存在但 404/403"往往说明规则没写到，而不是数据不存在。
- `match /{document=**}` 写在外层是最常见的"看起来收紧了其实全放"写法，它对任意深度路径都成立。
- 取字段要用 `resource.data.get('owner', '')` 而不是 `resource.data.owner`，后者在字段缺失时抛错导致整条规则失败。
- `allow list: if request.query.limit <= 10` 依赖客户端真的发 `limit`，不发时值为 null，比较抛错同样按拒绝处理。
- 时间窗规则 `request.time < resource.data.expireAt` 要求该字段是 `timestamp` 类型，写成字符串会得到恒假。
- 规则源文件若被误打包进静态目录（形如 `firestore.rules`），等价于把全部规则交给了攻击者。
- `permission-denied` 与 `unauthenticated` 要分开：前者是规则拒绝，后者是 Token 缺失或过期。

### 4. Storage 与 Realtime Database：两条旁路

- Storage 公开读：`GET firebasestorage.googleapis.com/v0/b/<bucket>/o/<urlencoded-path>?alt=media`，规则写着 `allow read: if true` 时无需任何 Token。
- 去掉 `alt=media` 的同一路径返回对象元数据 JSON，其中 `downloadTokens` 是一个 capability token，拼接成 `&token=<uuid>` 后即使规则收紧也仍然可读，直到该 token 轮换。
- GCS 原生路径（`gs:` 协议加 `<bucket>/<path>`）走的是 GCS API 而非 Firebase Storage API，完全不受 Firebase 规则约束；桶若授予了 `allUsers` 的 `roles/storage.objectViewer`，`storage.googleapis.com/storage/v1/b/<bucket>/o?prefix=` 可枚举全部对象名。
- 前端硬编码的下载链接里常带 `?alt=media&token=`，这是最省事的入口，优先从 bundle 与 source map 里 grep。
- Storage 规则 v2 的递归写法是 `match /b/{bucket}/o { match /{allPaths=**} { ... } }`；漏掉 `{allPaths=**}` 就只覆盖根级对象，子目录全裸。
- 上传面：`allow write: if request.auth != null` 且不校验 `contentType` 时，可传 `text/html` 文件并由 `?alt=media` 原样回吐，形成存储型 XSS；很多靶场的 flag 就放在"上传后由管理员访问"的路径上。
- RTDB 读：`GET <databaseURL>/<path>.json`，无鉴权时按该节点的 `".read"` 求值；带 `?auth=<idToken>` 则按登录身份求值。
- 根路径 `.json` 一把梭：规则为 `{"rules":{".read":true}}` 时直接回全库；回 `{"error":"Permission denied"}` 说明根被拒，必须逐个子键下钻。
- `?shallow=true` 只回子键名，是在"不能读全量"时做结构探测的核心技巧；`?print=pretty` 仅影响可读性。
- RTDB 规则里 `$uid`、`$key` 是通配变量，正确写法是 `".write": "$uid === auth.uid"`；`auth != null` 同样对匿名身份成立，是常见误配。
- RTDB 规则不是过滤器：能读某节点就拿到其全部后代，无法用查询条件裁剪，所以"只给读 summary 节点"这种设计必须靠路径分层实现。
- `orderByChild` 查询缺 `.indexOn` 时返回带 `Index not defined` 的错误，错误体里回显被查询的键名，算轻度信息泄露。
- RTDB 的 `{"error":"Permission denied"}` 是 401 语义，`{"error":"Invalid token"}` 才是 Token 问题，两者要分开判断。
- Storage 元数据端点支持 `?prefix=` 与 `?delimiter=/` 列举，等价于目录遍历，前提是规则允许 `list`。
- `allPaths=**` 也覆盖不存在的路径，规则写错时上传到任意路径都会成功，包括覆盖他人已有对象。
- RTDB 老项目仍接受 `?access_token=` 作为 `?auth=` 的替代参数，新项目只认后者。
- RTDB 的 `PUT` 是覆盖、`PATCH` 是合并，只改一个字段时用 `PATCH` 可绕过针对整对象的 `.validate`。
- `".validate"` 只参与写入校验，不参与读判；有 `.read` 的节点即使 `.validate` 很严也能整棵读出。
- `?shallow=true` 可与 `?limitToFirst=` 组合，在深层树下只取前 N 个键名，避免一次性拉爆。

### 5. Supabase：RLS、视图与 service_role

- 请求三件套：`apikey: <anon>` 头、`Authorization: Bearer <anon>` 头、`GET <project>/rest/v1/<table>?select=*`；只带 `apikey` 通常也够，PostgREST 会把 anon 当作请求角色。
- RLS 关闭时 anon 即全表读写，`select=*` 直接出数据，这是最省事的拿分路径，先试它再谈别的。
- RLS 开启但无 policy 时 `select` 返回 `200` 加 `[]`（不是 401）；`insert` 返回 `42501` 或空体。`[]` 不等于没数据，不要过早放弃。
- 过滤语法：`?select=id,name`、`?id=eq.1`、`?name=like.*a*`、`?order=id.desc&limit=100&offset=100`、`?and=(a.eq.1,b.gt.2)`、`?or=(...)`、`?not.is.null`。
- 外键内嵌：`?select=*,profiles(*)` 顺着 FK 把关联表带出来——常是"只保护了主表"的突破口。
- `Accept-Profile: public` / `Content-Profile` 切 schema；`/rest/v1/` 根在 `Accept: application/openapi+json` 下回吐全库 schema（表、列、外键、RPC 参数），是最快的资产测绘入口。
- 视图陷阱：PostgreSQL 15 之前视图默认 `security_invoker=false`，以 owner 权限执行，视图上的 SELECT 绕过基表 RLS；15 及以上需显式设 `security_invoker=true` 才受约束。
- `POST /rest/v1/rpc/<fn>` 调 `SECURITY DEFINER` 函数同样绕过 RLS，参数名从 OpenAPI 里取，返回值结构也可预判。
- `service_role` key 的 payload 是 `"role":"service_role"`，绕过全部 RLS 并能调 admin 接口（如 `/auth/v1/admin/users`）；它只应存在于 Edge Function 的环境变量里。
- JWT secret 泄露等于自签：HS256 用 `SUPABASE_JWT_SECRET` 签 `{"role":"service_role","iss":"supabase","exp":...}` 即可提权，无需盗 key。
- Storage 面：`GET /storage/v1/object/public/<bucket>/<path>` 是公开桶读取；`/storage/v1/object/authenticated/` 要 JWT；`POST /storage/v1/object/list/<bucket>` 带 `prefix` 列目录，受 `storage.objects` 上的 RLS 策略管辖。
- 匿名登录：GoTrue 的 `/auth/v1/signup` 在项目开启 Allow anonymous sign-ins 时可用，返回带 `is_anonymous: true` 的 user 与 access_token，可直接当 `role: authenticated` 用。
- RLS 策略里的 `auth.uid()` 来自 JWT 的 `sub`，`auth.jwt()` 来自完整 payload；策略写成 `auth.uid() = user_id` 才算正确绑定，写成 `auth.role() = 'authenticated'` 等于全放。
- `Prefer: count=exact` 配合 `Range: 0-0` 能在不拉数据的情况下从 `Content-Range` 读到总行数，用于判断"空表"还是"被过滤空"。
- `apikey` 与 `Authorization` 可以是两个不同的值：anon 作 `apikey`、登录用户的 access_token 作 `Authorization`，这是标准用法。
- 只发 `apikey` 时 `auth.uid()` 为 null；要让它有值必须带用户级 Bearer，这是很多"策略明明写了却不生效"的原因。
- 表级 `GRANT` 与 RLS 是两层：`anon` 角色若没有表级 `SELECT`，RLS 全开也只会回 `42501` 而不是 `[]`。
- 列级权限受限时 `?select=*` 报 `42501` 并提示缺哪一列，这条错误本身就是列名泄露。
- 启用了 `pg_graphql` 的项目还有 `/graphql/v1` 入口，内省查询给出的 schema 通常比 REST 更完整。
- 写入回 `201` 但 `Prefer: return=representation` 没回数据，说明有 `insert` 策略而无 `select` 策略，写进去也读不出。

### 6. Edge Function 与 Realtime：事件面

- Edge Function 入口是 `POST /functions/v1/<name>`，`verify_jwt` 默认 true；部署时加 `--no-verify-jwt` 就变成匿名可调。
- 判据：不带 `Authorization` 直接打，回 `401` 加 `{"code":401,"message":"Missing authorization header"}` 是开着；回业务 JSON 就是关着。
- 函数内部常用 `SUPABASE_SERVICE_ROLE_KEY` 建客户端，若函数本体不校验调用者，anon 就借它完成越权查询——等于把 service_role 外借给了匿名用户。
- 失败回显也很关键：函数把 `error.message` 原样返回时，能读到表名、列名与 SQL 片段，可直接当 schema 用。
- 常见函数名：`get-flag`、`admin`、`proxy`、`send-email`、`create-checkout`，从 OpenAPI 或 bundle 里的 `functions.invoke` 调用点取。
- CORS 配置为 `Access-Control-Allow-Origin: *` 时可用浏览器控制台直接调，省去手搓请求。
- Realtime 走 Phoenix 协议，端点为 `<ref>.supabase.co/realtime/v1/websocket`，query 必须带 `apikey=<anon>` 与 `vsn=1.0.0`。
- 订阅流程：发 `phx_join`，topic 为 `realtime:public:<table>`，payload 里 `config.postgres_changes` 指定 `{event:"*",schema:"public",table:"<t>"}`，回 `phx_reply` 后服务端推送 `postgres_changes` 事件。
- `postgres_changes` 受 RLS 约束（订阅者需有该表的 select policy），但 `broadcast` 与 `presence` 默认不受管——只要知道 channel 名就能收发。
- 限制 broadcast/presence 需要给 `realtime.messages` 建 RLS 策略；默认缺省即公开，这是配置里最容易漏的一环。
- 订阅时不带过滤条件会持续收到全表变更，是"变更日志里的敏感字段"泄露源。
- Presence 状态里常带 `user_id`、`email`、光标位置，能反推在线用户名单与权限差异。
- channel 名可从 bundle 的 `supabase.channel(` 调用点与 `/realtime/v1/api/broadcast` 的请求体里找到。
- 关掉 `verify_jwt` 的函数仍要带 `apikey` 头，否则网关层直接 401，这是"看着能匿名其实被拦"的常见误判。
- `phx_join` 需要 `access_token` 时放在 payload 里而不是 query，放错位置只会收到 `phx_reply` 的 error。
- `postgres_changes` 的 `filter` 支持 `eq` / `neq` / `in`，不带 filter 的全表订阅更容易触发 RLS 拒绝。
- 广播通道被当"已鉴权"处理是典型双通道不一致：REST 上校验了，broadcast 里却把敏感字段原样发出去。
- `/realtime/v1/api/broadcast` 这个 REST 端点带 `apikey` 就能发消息，不必先连 WebSocket。
- 断线重连后必须重放 `phx_join`，否则收不到后续变更，脚本里要实现心跳与重连再谈数据完整性。

## 攻击链与解题流程

### Step 1：指纹与凭据收集

**目的**：确认目标是 Firebase 还是 Supabase，把前端可见的配置与密钥全部落袋。
**命令**：`curl -sS target.tld/ -D /tmp/h | grep -oE '(apiKey|projectId|supabaseUrl|anonKey|storageBucket)[^,}]{0,120}'`
**失败分支**：静态包里没有配置时，转 `/__/firebase/init.json`、`*.js.map` 的 `sourcesContent`、`/static/js/` 目录列举、`.env` 小字典；仍无则回到端口与路径爆破，不要硬猜项目名。

### Step 2：自助获取身份

**目的**：拿到一个能被规则接受的 `idToken`，或确认 RLS 已关闭可直接匿名读。
**命令**：`curl -sS -X POST 'identitytoolkit.googleapis.com/v1/accounts:signUp?key=<apiKey>' -H 'Content-Type: application/json' -d '{"returnSecureToken":true}'`
**失败分支**：`OPERATION_NOT_ALLOWED` 说明匿名被关，改试 `accounts:signInWithPassword` 弱口令、RTDB 的公开 `.read`、或 Supabase 的 `/auth/v1/signup` 匿名通道；`API key not valid` 说明凭据是假的，回到 Step 1 换来源。

### Step 3：规则与 RLS 边界测绘

**目的**：找出"认证即可读"的集合/表，以及视图、RPC 这类绕过点。
**命令**：`curl -sS "<project>/rest/v1/" -H "apikey: <anon>" -H "Accept: application/openapi+json" | jq '.definitions | keys'`
**失败分支**：Firestore 侧若 list 全 `permission-denied`，改试子集合路径、集合组、以及已知 docId 的逐条 `get`；Supabase 侧若回 `[]`，换 `Accept-Profile`、试视图与 `/rpc/`、用 `count=exact` 区分空表与被过滤。

### Step 4：存储与实时面下钻

**目的**：从对象存储、RTDB、Realtime 里取规则层之外的数据。
**命令**：`curl -sS 'firebasestorage.googleapis.com/v0/b/<bucket>/o' | jq -r '.items[] | [.name, (.metadata.downloadTokens // "")] | @tsv'`
**失败分支**：Storage 403 时改走 GCS 的 `storage/v1/b/<bucket>/o?prefix=` 与前端硬编码的 `?token=` 链接；RTDB 根被拒就用 `?shallow=true` 逐层拿键名；WebSocket 握手失败时核对 `vsn` 参数位置与 `apikey` 是否走 query。

### Step 5：定位并校验 flag

**目的**：在已拿到的数据集里锁定 flag 记录，并确认不是缓存或示例数据。
**命令**：`curl -sS "<project>/rest/v1/<table>?select=*" -H "apikey: <anon>" | jq -r '.. | strings | select(test("flag\\{|CTF\\{"))'`
**失败分支**：表里没有就查 `/storage/v1/object/list/<bucket>` 的对象名、Edge Function 的返回体、Realtime 的历史变更；仍未命中则回看规则文件、`init.json`、函数源码里对 flag 字段名的命名线索。

## 常见变体与绕过

- **匿名 provider 关闭**：`accounts:signUp` 回 `OPERATION_NOT_ALLOWED`，改走 `signInWithPassword` 撞弱口令，或直接吃 RTDB 根节点的公开 `.read`。
- **规则只保护文档不保护子集合**：v2 下 `match /users/{uid}` 不含 `/users/{uid}/private/<doc>`，直接打子集合路径即可落地。
- **视图绕过 RLS**：以 `security_invoker=false` 的视图为入口 `select=*`，拿到的是以 owner 权限执行的基表全量。
- **RPC SECURITY DEFINER**：`/rest/v1/rpc/<fn>` 参数从 OpenAPI 对齐后直接调，函数体内若无权检查就是全量返回。
- **downloadTokens 复用**：规则收紧后旧的 `?token=` 链接仍然有效，从 bundle、日志、客服邮件模板里捞。
- **桶级 IAM 公开**：Firebase 规则写死拒绝，但 GCS 端授予了 `allUsers`，从 `storage.googleapis.com` 盘外读取。
- **Realtime broadcast 裸奔**：`phx_join` 到猜到的 channel 名即可收发，与 RLS 完全无关。
- **service_role 上客户端**：anon key 的 `role` 直接写成 `service_role`，或函数把 `SUPABASE_SERVICE_ROLE_KEY` 塞进响应体。

## 工具与脚本模板

- curl：抓 bundle 与 REST 端点，`-sS -D-` 保留响应头用于判断网关与 CORS，`-o` 落盘避免重复请求。
- jq：剥 Firestore 的 `fields` 类型包裹用 `.. | .stringValue? // empty`，扫 flag 用 `.. | strings`。
- websocat：驱动 Realtime，`-H 'apikey: <anon>' --text` 后逐帧发 `phx_join` 的 JSON，注意 `vsn` 放 query。
- python3 + requests：批量表名/集合名探针，`ThreadPoolExecutor` 控并发在 8 以内，遇 401/403 记录后跳过。
- firebase-tools：`firebase apps:list`、`firebase firestore:databases:list` 需登录态，只在拿到服务账号后用于确认项目归属。
- supabase CLI：`supabase projects list`、`supabase functions list` 判断可见面，匿名态基本不可用，别浪费时间。
- jwt 解码一行：`python3 -c "import base64,json,sys;t=sys.argv[1].split('.')[1];print(json.loads(base64.urlsafe_b64decode(t+'='*(-len(t)%4))))" <jwt>`。
- ffuf：对 `/.env`、`/*.js.map`、`/__/firebase/init.json`、`/rest/v1/` 做小字典，`-mc all -fs` 过滤软 404。
- gitleaks / trufflehog：在暴露的仓库与 source map 里扫 `SUPABASE_SERVICE_ROLE_KEY`、`private_key`、`serviceAccount`。
- PostgREST 计数探针：`curl -s "<project>/rest/v1/<t>?select=*" -H "Range: 0-0" -H "Prefer: count=exact" -D-`，只读 `Content-Range` 不拉数据。

```python
import base64, json, sys
def payload(jwt):
    seg = jwt.split(".")[1]
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg))
for tok in sys.argv[1:]:
    p = payload(tok)
    print(p.get("role"), p.get("ref"), p.get("exp"))
    if p.get("role") == "service_role":
        print("[!] service_role leaked -> RLS bypass")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `accounts:signUp` 回 400 且 message 为 API key not valid | apiKey 属于别的项目或已被删除 | 从 `init.json` 重新取，不要复用缓存里的旧配置 |
| 单条 doc `get` 成功但集合 `list` 全 403 | 规则的 list 无法证明查询结果合法 | 改成能命中规则约束的 where 条件，或退化为已知 docId 逐条 get |
| Supabase 表返回 `[]` 但页面上有数据 | RLS 开着且无 select policy，或数据在别的 schema | 换 `Accept-Profile`、试视图与 `/rpc/`、用 `count=exact` 判空 |
| RTDB 根路径 Permission denied | 根 `.read` 为 false，子节点单独放开 | 用 `?shallow=true` 逐层拿键名再下钻具体子节点 |
| Storage `?alt=media` 回 403 | 规则为 `allow read: if request.auth != null` | 带上匿名 idToken，或改用旧的 `?token=` 下载链接 |
| 视图或 RPC 能读但直接查基表 403 | 视图以 owner 权限执行，函数是 SECURITY DEFINER | 永远优先试视图与 `/rpc/` 端点，再回到基表 |

- 验证：anon key 的 `role` 必须用 base64url 解 payload 确认，不要靠前缀或项目习惯猜。
- 验证：Firestore 文档要区分 `readTime` 与 `updateTime`，确认拿到的是实时数据而非客户端缓存回放。
- 验证：`[]` 与无权限要分开，用 `Prefer: count=exact` 看 `Content-Range` 是否为 `0-0/0`，再决定是否放弃。
- 验证：Storage 的 `?token=` 结果与当前规则状态脱钩，不能用它证明规则已放开。
- 验证：Realtime 收到的 `postgres_changes` 要核对 schema/table 字段，避免订阅到公共示例 channel 以为是目标数据。

## 进阶方向

- 规则文件的等价语义：`request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])` 能否被构造出未列入的字段绕过。
- 集合组查询与 `collectionGroup` 索引的交互：哪些查询形态会让 list 规则变得"可证明"，从而突破文档级粒度。
- PostgreSQL 15 的 `security_invoker` 迁移后，历史应用是否仍依赖 owner 权限视图；如何用 `pg_class.reloptions` 判断视图属性。
- Realtime 的 `realtime.messages` 策略写法与 broadcast 授权模型，以及 `postgres_changes` 与 RLS 求值的先后顺序。
- Supabase 的 JWT secret 轮换对旧 anon key 的影响，以及 GoTrue 的 JWT expiry 与 refresh token 轮换策略。
- Firebase App Check 开启后匿名登录的可行性，以及 reCAPTCHA token 重放窗口有多长。
- 多云同构测绘：Firebase Extensions 与 Supabase Edge Function 在默认鉴权上的差异，如何用同一套探针覆盖两者。

## 参考来源

- Firebase Security Rules 语言参考与版本化说明
- Identity Toolkit REST API 文档与错误码表
- Cloud Firestore REST API 与查询语义文档
- Supabase 平台文档（行级安全、PostgREST、Storage、Realtime）
- PostgREST 官方文档（过滤语法、OpenAPI 输出、schema 切换）
- Phoenix Channels 协议与消息格式说明
