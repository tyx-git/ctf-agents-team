---
title: "CTF Web - GraphQL 攻击面：内省、字段恢复与批量"
categories: ["web"]
topics:
  - "内省关闭后的字段恢复"
  - "别名批量与复杂度阈值"
  - "APQ 持久化查询绕过"
  - "graphql-ws 订阅与通道复用"
  - "指令与片段走私"
signals:
  - "/graphql"
  - "__schema"
  - "__typename"
  - "Cannot query field"
  - "PersistedQueryNotFound"
  - "connection_init"
  - "graphql-transport-ws"
  - "Did you mean"
load_when: "目标是单端点 JSON API，响应里出现 data 与 errors 两个顶层键，或题面提到 GraphQL、内省被关闭、需要按字段恢复 schema、用别名或批量放大请求次数、构造 APQ 持久化查询、连接 WebSocket 订阅时载入。"
---
# CTF Web - GraphQL 攻击面：内省、字段恢复与批量

> **适用版本**：graphql-js 16.x、Apollo Server 3/4、graphql-java 19–22 与 Spring GraphQL 1.0–1.4、graphql-ws 5.x 及已弃用的 subscriptions-transport-ws 0.11、Hasura/Graphene 一类默认部署
> **最后更新**：2026-12-14
> **覆盖**：GraphQL 单端点识别与引擎指纹、内省关闭后的字段/参数/枚举恢复、别名与数组批量放大及复杂度阈值定位、`@include`/`@skip` 与片段走私、APQ 持久化查询、graphql-ws 订阅鉴权与通道复用
> **参考**：GraphQL October 2021 规范、graphql-js 校验规则源码、Apollo Server 文档、graphql-ws PROTOCOL.md、clairvoyance 与 InQL/graphw00f/graphql-cop
> **边界**：Spring 栈的内省开关、字段级鉴权与 `@BatchMapping` 细节见 `knowledge/web-springboot-graphql.md`；WAF 对 GraphQL 文本层的覆盖度见 `knowledge/web-waf-bypass-graphql.md`；SkyWalking 的 GraphQL 端点见 `knowledge/web-apache-skywalking-graphql.md`；按请求数/按字段的限速器差异见 `knowledge/web-api-rate-limit-bypass.md`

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

GraphQL 的唯一判据是**响应结构**，不是路径。同一个 `/graphql` 可能被反代挂在 `/api`、`/query`、`/v1/graphql`，也可能和 REST 共用前缀。先打一个最小查询，看回来的 JSON 有没有 `data`/`errors` 这对键；只要 `errors[].message` 是 GraphQL 措辞（`Cannot query field`、`Syntax Error`、`must have a selection of subfields`），端点就成立，哪怕 HTTP 状态是 400 或 500。

四条传输通道要分别试，它们经常只有一条被鉴权或 WAF 覆盖：

| 通道 | 形态 | 判据 |
| --- | --- | --- |
| POST JSON | `Content-Type: application/json`，body `{"query":"..."}` | 最常见，也是唯一默认支持 mutation 的通道 |
| GET query | `?query=...&variables=...&operationName=...` | 返回同样结构即开；规范只允许 query，但很多引擎不拦 mutation |
| raw GraphQL | `Content-Type: application/graphql`，body 直接是查询文本 | 少数引擎（express-graphql 系）接受，WAF 常漏 |
| WebSocket | `Upgrade: websocket` + 子协议 `graphql-transport-ws` 或 `graphql-ws` | 握手 101 只说明通道在，鉴权要另测 |

五分钟清单（`T` 换目标，`J` 换 JSON 序列化）：

```bash
  # 1. 路径与通道
for p in /graphql /api/graphql /v1/graphql /query /graphql/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://T$p" \
    -H 'Content-Type: application/json' -d '{"query":"{__typename}"}')
  echo "$code $p"
done
  # 2. 最小查询：区分「端点不存在」与「查询写错」
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{__typename}"}'; echo
  # 3. 内省三态：全开 / 部分（__type 可用）/ 全关
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{queryType{name} types{name kind}}}"}' | head -c 800; echo
  # 4. 建议 oracle 是否还活着（内省关了也可能活着）
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{usr}"}'; echo
  # 5. GET 通道
curl -s -G http://T/graphql --data-urlencode 'query={__typename}'; echo
  # 6. 引擎指纹
python3 graphw00f.py -d -f -t http://T
```

`{__typename}` 的返回值本身就是情报：根类型叫 `Query` 是 graphql-js/Apollo 命名习惯，叫 `query_root` 多为 Hasura，`RootQueryType` 是 Graphene/GraphQL-core。根类型名直接决定后面猜字段的词形（`user` vs `users` vs `userById`）。

判定表（现象 → 推断 → 下一步）：

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `{"data":{"__typename":"Query"}}` | 端点存活、内省状态未知 | 试 `__schema`，再试 `usr` 看建议 |
| `Cannot query field "usr" on type "Query". Did you mean "user"` | 建议 oracle 活着，内省关也能恢复 | 词表 + 建议扩展，见「字段恢复」 |
| `Cannot query field "usr" on type "Query".`（无建议） | 建议被屏蔽或校验被跳过 | 改测「类型揭示」与「参数揭示」两条 oracle |
| `"errors":[{"message":"GraphQL introspection is not allowed"}]` | 内省被规则显式禁掉 | 走字段恢复；先试 `_service{sdl}`（Federation） |
| 200 且 `data` 为空对象 `{}` | 校验被跳过或字段全被裁掉 | 换 `{__typename}` 确认通道；怀疑 `assumeValid` |
| 单请求多个 alias 全部返回 | 存在批量放大面 | 测 alias 计数与 body 上限 |
| `_service` 字段存在 | Apollo Federation 子图 | `{_service{sdl}}` 直接拿 SDL |
| WS 握手 101 | 订阅通道开放 | 发 `connection_init` 看是否要 token |

Triage 阶段要落一个基线：对每次探测记录 `(status, body 字节数, 端到端耗时, errors[].message)` 四元组。GraphQL 把业务错误放在 200 响应体里，只看状态码会把「成功」和「部分失败」混成一类；后面判断 alias 是否真的执行、限速是否按字段计，都要靠这个基线做差分。

## 核心知识点

### 执行模型：四个阶段与四类可观测差异

GraphQL 请求的生命周期固定为 parse → validate → execute → 序列化响应，每一步的失败形态不同，而**失败形态就是探测 oracle**。判断一个 payload 打到哪一层，是后面所有绕过的前提。

| 阶段 | 触发条件 | 典型错误文本（graphql-js） |
| --- | --- | --- |
| parse | 语法不合法 | `Syntax Error: Expected Name, found "}".` |
| validate | 字段/参数/类型/指令不合法 | `Cannot query field "x" on type "Query". Did you mean "y"?` |
| validate | 必填参数缺失 | `Field "user" argument "id" of type "ID!" is required but not provided.` |
| validate | 变量类型不匹配 | `Variable "$id" of type "String!" used in position expecting type "Int!".` |
| execute | resolver 抛错 | `Cannot return null for non-nullable field User.email.`，带 `path` |
| execute | 异常被兜底 | `"Internal server error"`，`path` 仍在，无堆栈 |

三条推论直接影响打法：

1. **validate 是静态的**：它看文档 AST，不看变量取值，也不看 `@skip(if: true)` 的分支。被跳过的字段照样参与校验，所以「用 `@skip` 藏一个不存在的字段」在服务端一定失败（除非校验被整体关掉）。
2. **execute 是部分成功的**：一个字段抛错不影响兄弟字段，响应里 `data` 与 `errors` 同时存在。只解析 `errors` 会漏掉已经越权拿到的数据；只解析 `data` 会把 `null` 当成「不存在」。正确做法是按 `errors[].path` 与 `data` 的键做对账。
3. **响应键决定执行次数**：执行器按响应键（alias，缺省时用字段名）收集字段。同键同参数的多个选择会被合并成一次执行；同键不同参数会触发 `Fields "u" conflict because they have differing arguments. Use different aliases on the fields to fetch both if this was intentional.` 这就是**必须用 alias 才能重复执行同一字段**的原因，也是「字段重复」类 DoS 在部分引擎上有效、在 graphql-js 上无效的原因。

一个文档可以写多个 operation，只有 `operationName` 选中的那个执行，但**所有** operation 都参与 validate。这给了一个免费的探测面：把可疑字段放进一个永远不会被选中的 `query Probe { ... }`，用报错确认字段是否存在，而完全不触发 resolver 的副作用。

指令位置也是校验的一部分。`@include`/`@skip` 只允许出现在 `FIELD`、`FRAGMENT_SPREAD`、`INLINE_FRAGMENT` 上，放到 operation 上会得到 `Directive "@include" may not be used on QUERY.`；同一条指令在同一位置出现两次会得到 `The directive "@include" can only be used once at this location.`。后一条是判断「服务端到底有没有跑校验」最快的探针。

### 内省关闭后的字段恢复

内省关闭只是移除了 `__schema` 与 `__type` 两个入口，**没有移除字段建议，也没有移除 `__typename`**。可用的 oracle 按可靠性排序如下，实战里要按顺序全试，任何一条活着就能把 schema 拼回来。

| oracle | 探针 | 肯定响应 | 否定响应 |
| --- | --- | --- | --- |
| 字段建议 | `{usr}` | `Did you mean "user"` | 无建议的 `Cannot query field` |
| 类型揭示 | `{user}`（存在但缺子选择） | `Field "user" of type "User" must have a selection of subfields.` | `Cannot query field` |
| 参数揭示 | `{user{name}}`（漏必填参数） | `Field "user" argument "id" of type "ID!" is required but not provided.` | 直接返回数据 |
| 参数名揭示 | `{user(uid:1){name}}` | `Unknown argument "uid" on field "Query.user". Did you mean "id"?` | 执行成功 |
| 枚举揭示 | 传非法枚举值 | `Value "adm" does not exist in "Role" enum. Did you mean "ADMIN"?` | 执行成功 |
| 类型名揭示 | `{__type(name:"User"){name}}` | 返回类型 | 内省规则拦截 |
| 联合/接口揭示 | 错误的 inline fragment | `Fragment cannot be spread here as objects of type "A" can never be of type "B".` | 执行成功 |

**建议 oracle 的数学边界**（graphql-js 16.x `suggestionList`）：阈值是 `floor(len(input) * 0.4) + 1`，距离用 Damerau–Levenshtein，大小写差异计 1 次编辑，结果按距离升序、同距离按自然序排列，最多列 5 个。三条实用结论：

- 猜的词长度越短，阈值越小，越难命中。猜 4 字母字段时阈值只有 2，基本只能靠同长或差一两个字符的词。
- 大小写不同必然命中（距离 1），所以 `PassWord`、`PASSWORD` 都会把 `password` 带出来，命名风格可以靠这个确认。
- 建议是「距离最近者优先」，所以拿建议列表的顺序可以判断候选词与真名的接近程度：连续几轮把建议词替换进探针，距离会单调收敛，这就是所谓「错误提示二分」——不是对字符二分，而是对候选集做 BFS 收敛。

**分词与收敛流程**（不依赖 clairvoyance 的手工版）：

1. 定义 `exists(name)`：发 `{name}`，把响应分成四类——有建议错误（不存在，但把建议词入队）、`must have a selection of subfields`（存在且是对象，同时拿到类型名 T）、有 `data` 或 `Cannot return null`（存在且是叶子）、`Unknown argument`（存在）。
2. 用正则从错误里抽词：`Did you mean (.+?)\?`，再按 `", "`、`", or "`、`" or "` 切分，去掉引号。这一步就是「分词」的全部——错误串本身是受控词表。
3. 候选队列 = 词表 ∪ 已发现的建议词。每确认一个对象类型 T，就对 T 的字段重复第 1 步；每确认一个字段，就对它的参数重复「参数揭示」；对枚举类型用「枚举揭示」跑同一份词表。
4. 收敛条件：队列空、或连续 N 次探针都返回同样的脱敏错误（说明 oracle 死了，换 oracle）。
5. 产物写成 introspection JSON，直接喂 `graphql-voyager` 或 InQL，后续可以像正常 schema 一样生成查询。

**clairvoyance** 把这套流程工程化了，命令形如：

```bash
clairvoyance http://T/graphql -o schema.json -w graphql-wordlist.txt \
  -H "Authorization: Bearer $TOKEN" -d 'query { user(id: 1) { FUZZ } }' -p slow
```

几个必须知道的实现细节，踩错会白跑几小时：

- `-H` 的值在源码里按 `": "`（冒号+空格）切分，写成 `-H "Authorization:Bearer x"` 会把整串当成 header 名，请求直接不被认。
- 默认文档是 `query { FUZZ }`，只探根 Query 的字段。要探嵌套类型必须用 `-d` 把 `FUZZ` 放进子选择，或者靠它自己的迭代：每轮结束后它会找出「还没有字段的类型」，把类型转成从根出发的路径继续探，轮数大致等于类型图深度。
- `-p slow` 等价于并发 1、重试 50、指数退避因子 2（第 n 次重试前等 `0.5 * 2^n` 秒）。遇到 429 或 WAF 拦截用它；`-p fast` 是默认，并发高，容易把目标打挂或把自己封掉。
- `-wv` 会按 GraphQL Name 正则 `[_A-Za-z][_0-9A-Za-z]*` 过滤词表，脏词表先过一遍能省掉大量必然失败的请求。
- `-c` 是并发数，`-x` 走代理，`-k` 关 SSL 校验，`-i` 可以喂一份已有 schema 做增量补全。

**失效判定规则**（决定要不要继续投入）：

- 错误被统一脱敏成固定串（`Internal server error`、`Cannot query field` 且无建议），且「类型揭示」也返回同一串 → 建议/类型两条 oracle 全死，词表法无意义，转去翻前端 bundle。
- 服务端用 `assumeValid: true`（express-graphql、graphql-http 都有这个开关）→ 校验整体跳过，未知字段在 execute 阶段被静默忽略并返回 `null`，建议消失。此时 oracle 变成「非空 = 存在」：对一个确信存在的父对象，把候选字段塞进去，返回非 `null` 即命中。这条比建议 oracle 慢，但不依赖错误文本。
- 建议被插件屏蔽（GraphQL Armor 一类的 suggestions 屏蔽、或框架的 `hideSchemaDetails` 选项）→ 错误文本仍是 `Cannot query field`，但建议列表为空。判据是对比屏蔽前后同一请求的建议数量，不是看错误文本。
- 速率：每个候选一次请求，1 万词表就是 1 万请求。先单独测 429 阈值（连续发 20 次看第几次开始 429），再决定并发。

还有一个常被忽略的后门：**Apollo Federation 子图会暴露 `_service { sdl }`**，返回完整 SDL 文本，完全不经过内省规则。Triage 时应该把它排在 `__schema` 之后、clairvoyance 之前试。

### 别名批量、数组 batching 与复杂度阈值

alias 是 GraphQL 自带的「一个请求内多次执行」原语：`{a0:user(id:1){name} a1:user(id:2){name}}` 里 `a0`/`a1` 是响应键，服务端为每个键独立调用一次 resolver，而 HTTP 层只看到 1 个请求。所有「按请求数计费」的限速器在它面前失效。

**100 alias 的实测计数口径**——必须同时测三件事，只看任何一件都会误判：

| 口径 | 怎么测 | 读法 |
| --- | --- | --- |
| 服务端请求计数 | 对比请求前后的 `X-RateLimit-Remaining`、`RateLimit-Remaining`、`Retry-After`；无头则看应用日志或审计接口 | 减 1 = 按请求计；减 100 = 按字段计 |
| 实际执行次数 | 数响应 `data` 的顶层键数、`errors[].path` 条数；对同一 id 反复查，看是否有缓存/去重 | 键数 100 且值都非空 = 100 次真实执行；键数 1 = 被合并 |
| 时间斜率 | 测 N=1/10/100/200 的端到端耗时，算 T(N)/T(1) | 接近 N = 串行执行；接近 1–3 = DataLoader 批处理或被合并 |

具体基线（字段 `user(id:N){name}`，单 alias 约 22–26 字节）：

- 1 alias：body 约 40 字节，`data` 1 个键。
- 100 alias：body 约 2.4 KB，`data` 100 个键，耗时约为单次的 30–100 倍（取决于是否批处理）。
- 1000 alias：body 约 24 KB，仍在多数栈的默认 body 上限内；此时才会开始撞到 alias 计数类限制。

**上限由谁决定**：GraphQL 引擎本身（graphql-js 16、Apollo Server 3/4）没有内建 alias 数量上限，真正的墙依次是 —— 反向代理的 body 上限（Nginx 默认 `client_max_body_size 1m`）、应用的 JSON 解析上限（Express 的 `express.json()`/body-parser 默认 `limit: '100kb'`，Apollo Server 的 express 集成沿用同一默认）、以及应用自建的 instrumentation。所以「100 alias 能不能过」的答案通常是能，真正的断点在 3000–4500 个 alias（100 KB ÷ 单 alias 字节数）；超过后表现为 413，或 GraphQL 层之前的空 400。

**数组 batching** 是另一条路：body 直接是 `[{"query":"..."},{"query":"..."}]`。Apollo Server 3 默认接受；Apollo Server 4 改成显式 `allowBatchedHttpRequests: true` 才开，未开时常见错误是 `Batch requests are not allowed` 或 400。测法：发 2 个元素 → 10 个 → 50 个，找第一个失败点，那个点就是 `maxBatchSize` 或 body 上限。数组里每个元素是独立的一次 operation，但只算 1 个 HTTP 请求；和 alias 叠加就是乘法关系。

**复杂度/深度阈值**通常挂在三处，绕过方式取决于挂在哪：

| 挂载点 | 常见实现 | 能绕的条件 |
| --- | --- | --- |
| 网关/前置 | Apollo Router 的 `limits`（`max_depth`/`max_height`/`max_aliases`/`max_root_fields`，字段名随版本） | 只限深度不限宽度 → 100 个平铺 alias，深度仍是 2 |
| validate 阶段 | `graphql-depth-limit`、`graphql-query-complexity`、GraphQL Armor 插件族；Java 侧 `MaxQueryDepthInstrumentation`、`MaxQueryComplexityInstrumentation` | 只数 alias 语法（`:` 出现次数）→ 用同一个 fragment 重复 spread 100 次，零 alias 语法、字段节点仍 100 份 |
| resolver/DB | 分页参数上限、查询超时 | 静态分析不感知列表嵌套乘法：`users(first:100){posts(first:100){id}}` 静态只有 2 个字段，运行时是 1 万行 |

四个可直接复用的绕过条件：

1. **fragment 重复展开**：`query { ...F ...F ...F }` 配 `fragment F on Query { user(id:1){name} }`。字段节点数随 spread 次数线性增长，而 alias 计数器（按 `alias:` 正则或按响应键去重）看到的仍是 0 或 1。
2. **深度限制 + 宽度放大**：`max_depth` 只约束嵌套层数，`{a0:... a1:... a399:...}` 全部深度 2。
3. **命名去重型复杂度**：复杂度按「不同字段名」计数时，同名字段换参数（`user(id:1)`…`user(id:100)`）只算 1 个字段名。
4. **静态乘子型复杂度**：分析器把 `first` 当常量乘子时，用 `first: 1` 加不同游标分页，每次复杂度都很低，总行数靠请求数堆出来。

定位「先撞哪堵墙」的方法：固定深度为 2，把 N 从 10 递增到失败，记下 N\* 和错误文本；然后保持 N\* 不变，分别改深度、改 fragment 展开、改成数组 batching，哪一项能把请求重新打通，就说明被绕的是哪一类计数器。错误文本本身也是线索：`Query is too complex` 是复杂度、`Query depth ... exceeds` 是深度、`Too many aliases` 是别名、413 是 body。

### 指令与片段：`@include`/`@skip` 与走私形态

内建指令只有四个：`@include(if: Boolean!)`、`@skip(if: Boolean!)`（可执行文档），`@deprecated`、`@specifiedBy`（schema 定义）。前两个的变量必须声明为 `Boolean!`，传 `Int!` 会得到 `Variable "$c" of type "Int!" used in position expecting type "Boolean!".`

关于它们的三条硬事实：

1. **不能走私不存在的字段**。validate 是静态的，`@skip(if: true)` 包着的 `{secret}` 照样校验，照样报 `Cannot query field "secret"`。想靠指令把字段藏过服务端校验是行不通的。
2. **可以走私「执行」**。`mutation($c: Boolean!) { a: deleteUser(id: 1) @include(if: $c) { ok } }` 在 `$c=false` 时整个 mutation 空转且不报错——前提是 operation 里还有至少一个字段被执行，否则 `data` 是 `{}`。这在「必须先提交一个合法 mutation 才算一次操作」的题型里可用来做条件触发。
3. **重复指令是最快的「校验是否开启」探针**。规范要求同一位置的非 repeatable 指令只能出现一次，graphql-js 报 `The directive "@include" can only be used once at this location.`；如果服务端接受 `@include(if:true) @include(if:true)`，甚至接受完全不存在的 `@aa`（正常应报 `Unknown directive "@aa".`），说明 validate 被跳过（`assumeValid`）或引擎不合规。graphql-cop 的 Directives Overloading 检查用的就是这套判据。

片段（fragment）侧的规则与错误文本，逐条都可能成为判据：

| 规则 | 触发 | 错误文本 |
| --- | --- | --- |
| 重名 | 两个同名 fragment | `There can be only one fragment named "f".` |
| 孤儿 | 定义后无人 spread | `Fragment "f" is never used.` |
| 环 | fragment 直接/间接 spread 自己 | `Cannot spread fragment "f" within itself.` |
| 类型条件 | spread 到不可能的类型 | `Fragment cannot be spread here as objects of type "A" can never be of type "B".` |
| 变量作用域 | fragment 用了 operation 未声明的变量 | `Variable "$id" is not defined by operation "Q".` |
| 未知 fragment | spread 一个没定义的名字 | `Unknown fragment "f".` |

「片段走私」在实战中有三种真实形态，都不是玄学：

1. **WAF 花括号配平失败**。把操作体写成 `query { ...F }`，把 `fragment F on Query { secret }` 放在操作**之后**。只截取第一对 `{...}` 做检查的规则看不到 `secret`；而 GraphQL 的执行器对定义顺序不敏感，照样执行。这是文本层走私，对服务端无效。
2. **类型条件等价改写**。`... on Query { secret }`、`... { secret }`、`...F` 三种写法语义相同、文本不同，纯字符串黑名单必漏其中一两种。
3. **重复展开放大**。一个 fragment 被 spread N 次，字段节点 N 份、alias 计数 0，专门打「按 alias 计数」的复杂度限制（见上一节）。

`@defer`/`@stream` 是实验性指令，会把响应变成 `multipart/mixed; boundary=...` 的多段流。它的攻击价值在于：只记录第一段响应体的大小/内容的上限与审计会失真，且部分网关不支持 multipart 会直接把后半段丢掉。支持度随引擎与版本变化（graphql-js 17、Apollo Server 4、graphql-yoga 都有开关），要用先发一个 `@defer` 探针看响应头。

### APQ 持久化查询：握手、注册与哈希

Automatic Persisted Queries 的协议只有两步：

1. 客户端只发哈希：`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"<hex>"}}}`。
2. 服务端未命中时返回 `{"errors":[{"message":"PersistedQueryNotFound","extensions":{"code":"PERSISTED_QUERY_NOT_FOUND"}}]}`，HTTP 仍是 200；客户端自动重发「完整 query + 同一 hash」，服务端校验后把 hash → query 存进缓存，之后只发 hash 即可。

四种服务端状态要分清，判据是错误码而不是文案（文案随版本改）：

| 状态 | 探针响应 | 可利用性 |
| --- | --- | --- |
| 未开启 APQ | `PersistedQueryNotSupported`（code `PERSISTED_QUERY_NOT_SUPPORTED`）或直接要求 query 字段 | 无 |
| 开启且自动注册 | 第一次 `PERSISTED_QUERY_NOT_FOUND`，带 query 重发后成功 | **可以注册任意查询**，见下 |
| 开启但只认 allowlist | 永远 `PERSISTED_QUERY_NOT_FOUND`，带 query 也不入库 | 只能爆破候选哈希 |
| 开启但不校验 hash | 任意 `query+hash` 组合都能成功，且之后用该 hash 取回的是你塞进去的 query | 缓存投毒/绕过 allowlist |

**自动注册的利用链**：服务端在收到 `query + sha256Hash` 时会算 `sha256(query)` 比对，一致就入库。这意味着你可以把任意一条自己构造的查询登记进去，然后只用 32 字节的 hash 发请求。收益有三个：

- 绕过只检查 body 文本的 WAF/审计——hash 里没有任何字段名。
- 走 GET 通道：`GET /graphql?extensions={"persistedQuery":{"version":1,"sha256Hash":"..."}}`，没有 body，且 GET 可能被 CDN 缓存（缓存键不含用户身份时会串响应，属于额外风险面）。
- 把请求压到极短，方便塞进 URL 长度受限的位置。

**哈希计算口径**：sha256 作用在查询文本的 UTF-8 字节上，不做空格/换行归一。

```bash
  # 文本必须与客户端实际发出的完全一致（含换行与缩进）
printf '%s' "$QUERY" | sha256sum
python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())' < q.graphql
```

Apollo Client 侧的历史差异会造成哈希对不上：早期版本对 `print(document)` 的结果取哈希；较新版本先用 `@apollo/persisted-query-lists` 的 `sortTopLevelDefinitions` 排序再 print。所以**不要自己重新格式化查询**——从抓到的原始请求体里取那段文本，或从前端 bundle 里原样抠出。

**「是否校验 hash」的判定**：发 `query=A` + `hash=sha256(B)`。若返回 `PERSISTED_QUERY_NOT_FOUND` 或 hash 不匹配类错误，说明服务端校验；若直接执行成功，再用 `hash=sha256(B)` 只发 hash，能取回 A 就证明它把 B 的哈希映射到了 A 的查询上——这种实现可以被用来把高权限查询「改名」成低权限调用点。

注意 APQ 不是鉴权。它改变的是**通道形态**（短请求、GET、可缓存），不改变 resolver 里的权限判断；把它当授权绕过会白忙。

### GraphQL over WebSocket：`connection_init` 与时序

两代协议的名与子协议名是**互换**的，这是最高频的误判来源：

| 维度 | subscriptions-transport-ws（旧） | graphql-ws（新） |
| --- | --- | --- |
| 子协议 | `graphql-ws` | `graphql-transport-ws` |
| 初始化 | `connection_init` → `connection_ack` / `connection_error` | `connection_init` → `connection_ack` |
| 开操作 | `start` | `subscribe` |
| 数据帧 | `data` | `next` |
| 结束 | `complete` / `stop` | `complete`（双向） |
| 心跳 | `ka` | `ping` / `pong` |

用错子协议时服务端可能直接 400 或断开，你会误判「没有 WS 通道」。判定顺序：先用 `graphql-transport-ws` 握手，101 后发 `{"type":"connection_init"}`，收到 `{"type":"connection_ack"}` 即为新协议；若 101 但帧被忽略/连接被关，换 `graphql-ws` 再来一遍。

新协议的关键状态机（来自 PROTOCOL.md，close code 可直接当判据）：

- 未在超时内发 `connection_init` → `4408: Connection initialisation timeout`。
- 重复发 `connection_init` → `4429: Too many initialisation requests`。
- 认证失败 → 建议 `4403: Forbidden`。
- 在 `connection_ack` 之前发 `subscribe` → `4401: Unauthorized`。
- 复用活跃的 operation id → `4409: Subscriber for <id> already exists`（会**关掉整条连接**）。
- 未知帧类型 → `4400`。

**四个时序攻击面**：

1. **先 `start`/`subscribe`，后 `connection_init`**。规范要求 4401；老实现（尤其 subscriptions-transport-ws 生态的自研 server）没有严格状态机，会直接执行。判定：连上就发 `subscribe`，收到 `next`/`data` 即绕过。
2. **`connection_init` 之后再发第二个 `connection_init`**。新协议会 4429 关连接；老实现可能把它当成「重新认证」并重置上下文，把已认证连接降级成匿名——之后的操作在匿名上下文里执行。判定：init(带 token) → ack → init(空 payload) → subscribe，看数据是否仍在。
3. **`start` 后立刻 `stop`/`complete`**。若服务端已把首条结果入队，`data` 仍会发出；对 mutation 型操作意味着「取消不掉已产生的副作用」。判定：发 subscribe 后 0 ms 发 complete，统计收到几条 `data`。
4. **id 复用**。新协议对活跃 id 直接 4409 关连接，可以打断同一连接上其他订阅（多标签页共享连接时是真实影响）；已完成的 id 允许复用。

**鉴权面**：浏览器 WebSocket API 不能自定义 `Authorization` 头，所以实际鉴权只有两条路——握手时随 Cookie 带上，或 `connection_init.payload` 里放 token。判定 `connection_init` 是否强制：发空 payload `{"type":"connection_init"}`，收 `connection_ack` = 不强制；收 `4403`/`connection_error` = 强制。再对比「握手带 Cookie 但不发 token」是否 ack，就能区分「只认 Cookie」与「只认 payload」。

**通道复用**是最值钱的一条：多数实现允许在 WS 上跑 query 和 mutation，而不只是 subscription。若 HTTP 路径挂了 WAF/鉴权中间件，而 WS handler 是独立注册的（Spring 的 `spring.graphql.websocket.path`、Apollo 的 `graphql-ws` 集成都是分开挂的），WS 就是绕过层。判定：通过 WS 发一条 HTTP 通道会被拦的 mutation（改密、下单、读他人数据），比较两条通道的结果。另外 WS 不受 CORS 约束，是否校验 `Origin` 完全由应用决定；带 `Origin: http://evil` 握手仍 101 且能取到数据，就等于可被浏览器页面利用的跨站 WS 劫持。

### 时效性：当前版本窗口与失效分层

| 档位 | 结论 | 锚点（版本/年份） |
| --- | --- | --- |
| 仍然成立 | graphql-js 的字段建议（`Did you mean`）默认开启，内省关闭后照样泄露字段名 | graphql-js 16.0–16.11，2021→2026 |
| 仍然成立 | `__typename` 是元字段，不受内省开关影响 | 规范 June 2018 / October 2021 |
| 仍然成立 | graphql-js 与 Apollo Server 侧没有内建 alias 数量上限，墙在 HTTP body 与自建 instrumentation | Apollo Server 3/4，2021–2026 |
| 仍然成立 | APQ 的两步握手与 `PERSISTED_QUERY_NOT_FOUND` 语义未变 | Apollo Server 3 文档（2021 起） |
| 条件可用 | 内省默认开启，但 Apollo Server 在 `NODE_ENV=production` 下会自动关闭；Spring 需显式改 `spring.graphql.schema.introspection.enabled` | Apollo Server 3/4；Spring Boot 2.7–3.5 |
| 条件可用 | 数组 batching：Apollo Server 3 默认接受，4.x 需 `allowBatchedHttpRequests: true` | AS3 2021 / AS4 2023 |
| 条件可用 | WS 上跑 query/mutation：取决于 handler 是否限制 operation 类型 | graphql-ws 5.x，2022–2026 |
| 窗口收窄 | 生产默认关内省 + suggestions 屏蔽插件成为模板化配置，clairvoyance 命中率明显下降 | 2023–2026 的 GraphQL Armor 类实践 |
| 窗口收窄 | subscriptions-transport-ws 已弃用，新部署以 `graphql-transport-ws` 为主，按旧子协议探测会误判 | 2021 弃用 → 2026 |
| 已失效 | 「内省全开 + 无深度/别名限制」的默认部署形态，只在老版本或练习环境还会遇到 | 2018–2020 常见 |
| 仅历史题 | 一次 `__schema` 拉全并直接读 flag 字段的题面，现多为「内省关 + 业务逻辑漏洞」 | 2020 之前 |

## 攻击链与解题流程

### Step 1：端点、引擎与通道指纹

**目的**：在写第一个 payload 之前确定端点路径、可用通道（POST/GET/WS）、引擎家族，以及内省是否开启。引擎家族决定错误文本的措辞和默认限制，判断错会白跑。

**命令**：

```bash
python3 graphw00f.py -d -f -t http://T
python3 graphql-cop.py -t http://T/graphql -H '{"Authorization":"Bearer '"$T"'"}' -o json
  # 内省三态
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name}}}"}' | head -c 400
  # Federation 后门
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{_service{sdl}}"}' | head -c 400
```

**失败分支**：全部路径 404 或返回 HTML 登录页 → 试 `/api`、`/v2/graphql`、`/graphql/`（尾斜杠）、大小写变体，以及被反向代理改写的 `/api/v1/query`；GET 返回 405 而 POST 正常 → 说明只开了 POST，WS 与 GET 后续单独测。graphw00f 识别不出引擎 → 看错误文本措辞（graphql-java 是 `Validation error of type FieldUndefined: Field 'x' in type 'Query' is undefined`，与 graphql-js 的 `Cannot query field` 完全不同），据此手工归类。

### Step 2：schema 落地或判定「内省已关」

**目的**：拿到完整 schema，或明确判定内省被关并记录关闭形态（`__schema` 报错 / `__type` 报错 / 只回内置类型），因为不同形态对应不同的恢复路径。

**命令**：

```bash
  # 标准内省（含字段、参数、枚举、接口、联合）
Q='{"query":"query I{__schema{queryType{name} mutationType{name} subscriptionType{name} types{name kind fields{name args{name type{kind name ofType{name kind ofType{name kind}}}} enumValues{name} interfaces{name} possibleTypes{name}}}}"}'
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' -d "$Q" -o schema.json
jq -r '.data.__schema.types[]?.name' schema.json | head -50
```

**失败分支**：`errors[].message` 含 `introspection` 字样 → 内省被规则禁；`data.__schema` 存在但 `types` 只剩 `__Schema`/`__Type` 等内置类型 → 被裁剪，等同关闭；返回 400 且 body 是 WAF 页面 → 换 GET 通道或用 `application/graphql` 原始体。此时不要停在这一步，直接进 Step 3；若 `_service{sdl}` 有返回，SDL 就是完整 schema，跳到 Step 4。

### Step 3：字段、参数与枚举恢复

**目的**：在没有内省的情况下把「根查询字段 → 类型 → 子字段 → 参数 → 枚举」四层结构拼出来，并产出可被 voyager/InQL 消费的 JSON。

**命令**：

```bash
probe() { curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  -d "{\"query\":\"$1\"}" | jq -r '.errors[0].message // "OK(no-error)"'; }
probe '{usr}'                 # 期望：Did you mean "user"
probe '{user}'                # 期望：must have a selection of subfields → 类型名
probe '{user{name}}'          # 期望：argument "id" ... is required but not provided
probe '{user(id:1){name}}'    # 期望：数据或权限错误
clairvoyance http://T/graphql -o schema.json -w graphql-wordlist.txt -p slow \
  -d 'query { user(id: 1) { FUZZ } }'
```

**失败分支**：`probe '{usr}'` 返回无建议的 `Cannot query field` → 建议 oracle 死，改用「类型揭示」链（对每个候选直接 `{cand}`，看是否返回 `must have a selection of subfields`）；连类型揭示也被脱敏 → 判定 `assumeValid`，改用「非空即存在」探针。clairvoyance 跑 10 分钟仍只恢复出根 Query 的几个字段 → 说明 `-d` 没把 `FUZZ` 放进子选择，或者目标限速把请求全 429 了（用 `-p slow` 重跑并看日志里的错误率）。

### Step 4：定位敏感字段与 mutation

**目的**：从 schema（或恢复出的部分 schema）里筛出「能读他人数据」「能写状态」「名字带 admin/flag/export/debug」的字段，然后按字段粒度做身份差分，确认哪些字段缺鉴权。

**命令**：

```bash
jq -r '.data.__schema.types[] | select(.name|test("Mutation|Query")) | .fields[] | "\(.name)\t\(.args|map(.name)|join(","))"' schema.json
  # 三种身份跑同一条查询，逐字段比对 data
for tok in "" "$USER_TOKEN" "$ADMIN_TOKEN"; do
  curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
    -H "Authorization: Bearer $tok" \
    -d '{"query":"{me{id role email} user(id:1){id email role}}"}' | jq -c '.data'
done
```

**失败分支**：三个身份返回完全一致 → 要么 resolver 直接返回固定数据，要么鉴权在更外层（网关按路径放行）；改用「同身份换 id」验证对象级（`user(id:2)`、`user(id:3)`），若 id=1 能读、id=2 报 `Not authorized` 则是对象级校验存在。`data` 为 `null` 且 `errors[].path` 指向根字段 → 根字段鉴权失败，改打**嵌套**路径（父对象可读、子字段未鉴权），这类缺口只看根字段永远发现不了。

### Step 5：批量放大与阈值定位

**目的**：把一个「能读一条」的缺口变成「一次请求读 N 条」，并确定 N 的上限由谁决定（body、alias 计数、复杂度、限速）。

**命令**：

```bash
python3 alias_batch.py --alias user --arg id --start 1 --count 100 --select 'id,email' > batch.graphql
wc -c batch.graphql
curl -s -X POST http://T/graphql -H 'Content-Type: application/json' \
  --data-binary "$(jq -Rn --rawfile q batch.graphql '{query:$q}')" \
  -D headers.txt -o out.json -w 'time=%{time_total}\n'
jq -r '.data|keys|length' out.json; grep -i 'ratelimit\|retry-after' headers.txt
```

**失败分支**：413 或空 400 → body 超限，把 count 减半重试，并改用更短的子选择（`{id}` 而非 `{id,email,name}`）；`data` 顶层键数远小于 count → 被合键或部分失败，检查 `errors[].path` 看是哪个 alias 挂了；每 N 个 alias 就出现一次 429 → 限速按字段计，改成「少量 alias × 多请求 × 慢速」，或换 token 分流；出现 `Too many aliases` / `Query is too complex` → 改用 fragment 重复展开（零 alias 语法）再试一次。

### Step 6：WS 与 APQ 通道复用

**目的**：在 HTTP 通道被 WAF 或鉴权挡住时，用 WebSocket 或 APQ 换一条通道把同样的操作送进去。

**命令**：

```python
import asyncio, json, websockets

async def main():
    async with websockets.connect("ws://T/graphql", subprotocols=["graphql-transport-ws"]) as ws:
        await ws.send(json.dumps({"type": "connection_init", "payload": {"token": "..."}}))
        print(await ws.recv())
        await ws.send(json.dumps({"id": "1", "type": "subscribe",
                                  "payload": {"query": "mutation { updateRole(role: \"admin\") { ok } }"}}))
        for _ in range(3):
            print(await asyncio.wait_for(ws.recv(), timeout=5))

asyncio.run(main())
```

**失败分支**：握手 400/断开 → 子协议名错，换 `graphql-ws` 重试；101 但无 `connection_ack` → 服务器等 payload 里的字段名不同（`authToken`/`Authorization`），抓前端代码确认键名；`subscribe` 返回 `4401`/`4403` → 必须带 token，回到 `connection_init.payload` 补；返回 `Unsupported operation` → 该实现只允许 subscription，改打 APQ（`{"query":...,"extensions":{"persistedQuery":{"version":1,"sha256Hash":"<hex>"}}}`）走 GET。

## 常见变体与绕过

### 变体 1：内省关但建议 oracle 活着

最常见的情形。`__schema` 被规则拦，`{usr}` 仍返回 `Did you mean "user"`。直接用 clairvoyance 或手工 BFS 全量恢复，恢复成本约等于「词表大小 × 一次请求」。

### 变体 2：错误全脱敏，只留执行差异

所有 validate 错误被统一成 `Internal server error`，连建议都没有。此时唯一可用的是「非空即存在」：对确信存在的父类型，候选字段返回非 `null` 即命中；配合前端 bundle 里抠出的词表，命中率取决于词表质量而不是技术。

### 变体 3：`assumeValid` 服务端

校验整体跳过。特征是：未知字段不报错、重复指令被接受、语法错误之外的错误全部消失。此时字典法失效（没有建议），但字段探测变成「有值 = 存在」，且**重复指令**探针本身就是最稳的判定手段。

### 变体 4：建议被插件屏蔽

错误文本仍是 `Cannot query field`，但没有建议列表。与变体 3 的区别是：变体 4 的校验仍在（重复指令会被拒），变体 3 的校验整体没了。用重复指令探针区分，再决定走词表还是走执行差异。

### 变体 5：数组 batching 被禁，别名仍可用

`allowBatchedHttpRequests: false` 时数组体直接 400，但 alias 不受影响。反过来也成立：某些网关拦 alias 数量，却放过数组批量。两条路都要试，别因为一条失败就放弃放大。

### 变体 6：alias 计数，但 fragment 不受限

复杂度插件只数 alias 声明（正则或响应键），fragment 重复 spread 会产生 N 份字段节点却零 alias。用一个 fragment、N 个 spread 的文档替换 alias 文档即可。

### 变体 7：只限深度不限宽度

`max_depth: 10` 但 `max_root_fields` 未设。全部根字段平铺，深度固定 2，字段数任意。用别名把根的字段数拉到 body 上限。

### 变体 8：GET + APQ 绕过 body 检查

WAF 只查 POST body，或只对 body 做关键字匹配。把查询登记进 APQ 后用 `GET /graphql?extensions={"persistedQuery":{"version":1,"sha256Hash":"..."}}` 发，body 为空、URL 里没有字段名。

### 变体 9：WS 上跑 mutation

HTTP 路径被 WAF/鉴权覆盖，而 WS handler 独立注册。判定：同一条 mutation 在 HTTP 被 403、在 WS 返回数据。注意 WS 上 `operationName` 与变量同样要带上。

### 变体 10：子协议错配

服务端只认 `graphql-ws`（旧）或只认 `graphql-transport-ws`（新）。用错时可能 400、可能 101 后静默。两个都试，且消息类型要配套（`start`/`data` 对 `subscribe`/`next`）。

### 变体 11：Federation 的 `_service`

子图暴露 `_service { sdl }`，直接返回 SDL，不经过内省规则；`_entities(representations: [...])` 还能按引用批量拉实体，是天然的批量读取原语，也会把 `_Any` 标量暴露成任意 JSON 入口。

### 变体 12：`@defer` 分片响应

响应变成 multipart，前半段是主数据、后半段是延迟字段。日志与大小限制常只看第一段，延迟字段里的敏感数据可能不进审计；部分网关不支持 multipart 会直接截断。

## 工具与脚本模板

1. **graphw00f**：GraphQL 引擎指纹，`-d` 自动找端点、`-f` 指纹，识别 30+ 实现（Graphene、Apollo、graphql-java、Hasura、Hot Chocolate 等），并输出对应威胁矩阵链接。判引擎是为了知道默认限制。
2. **graphql-cop**：12 项检查一次跑完（内省、字段建议、alias overloading、1000 重复字段、GET 查询、urlencoded POST、mutation over GET、指令重复、tracing、GraphiQL、环形查询），输出可复现的 curl。适合做基线。
3. **clairvoyance**：内省关闭时的 schema 恢复，`-d` 控制探针文档、`-p slow` 控速、输出 introspection JSON。
4. **InQL**（Burp 插件，6.2 系列）：Scanner 自动生成 query/mutation/subscription；Batch Queries 支持 alias 与数组两种批量并带 Intruder 式攻击模式；Engine Fingerprinting；Attack Vector Scanner 直接测内省、建议、批量上限、深度/复杂度上限、GET 与表单 POST；还能从 Burp 历史流量重建 schema。
5. **graphql-voyager**：把 introspection JSON 画成关系图，找「从根到敏感字段」的最短路径。
6. **graphql-wordlist**（Escape 维护）：字段/参数/枚举的专用词表，比通用英文词表命中率高一个量级。
7. **graphql-path-enum**：基于 schema 枚举从根类型到目标类型的路径，用来找「父对象可读、子字段可读」的越权路径。
8. **GraphQLmap**：交互式 GraphQL 客户端，内置内省、批量、注入类 payload，适合手工试错。
9. **Altair / GraphiQL / Burp 的 GraphQL 消息编辑器**：带 schema 自动补全，适合在已拿到 schema 后快速拼查询。
10. **websocat**：命令行 WS 客户端，`--protocol graphql-transport-ws` 手工收发帧，验证 `connection_init` 与 `subscribe` 时序最快。
11. **curl + jq**：所有结论的最终复现手段，注意用 `--data-binary` 而不是 `-d`（后者会吃掉换行，影响 APQ 哈希与多行查询）。
12. **Python `websockets` + `requests`**：把「先 HTTP 拿 token、再 WS 复用、最后 APQ 短请求」串成一条脚本，适合批量验证。
13. **`graphql-depth-limit` / `graphql-query-complexity`（防守方视角）**：读它们的实现来推断目标可能用的阈值算法，比盲猜阈值快。

下面是只读脚本：不联网、不写目标主机，只做本地工件生成与差分。`--alias` 生成 N 个别名的批量查询并报告字节数（用于估算 body 上限能装多少），`--apq` 按目标文本原样算 sha256 并输出可复制的 APQ 信封，`--diff` 对比两次内省结果的字段差异（找上线后新增的敏感字段）。

```python
#!/usr/bin/env python3
"""离线 GraphQL 工件生成器：只读本地文件，不发起任何网络请求。

    python alias_batch.py --alias user --arg id --count 100 --select "id,email"
    python alias_batch.py --apq query.graphql
    python alias_batch.py --diff schema_old.json schema_new.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def build_aliases(field: str, arg: str, start: int, count: int, select: str) -> str:
    """生成 count 个别名，返回完整 query 文本。"""
    body = [f"  a{i}: {field}({arg}: {start + i}) {{ {select} }}" for i in range(count)]
    return "query Batch {\n" + "\n".join(body) + "\n}\n"


def apq_envelope(query_text: str) -> tuple[str, str]:
    """按原始字节算 sha256，并给出 APQ 信封（query + extensions 同发，用于注册）。"""
    digest = hashlib.sha256(query_text.encode("utf-8")).hexdigest()
    envelope = {
        "query": query_text,
        "extensions": {"persistedQuery": {"version": 1, "sha256Hash": digest}},
    }
    return digest, json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def fields_by_type(schema: dict) -> dict[str, list[str]]:
    root = schema.get("data", schema)
    out: dict[str, list[str]] = {}
    for item in root.get("__schema", {}).get("types", []) or []:
        name = item.get("name") or ""
        if name.startswith("__") or not item.get("fields"):
            continue
        out[name] = sorted(f["name"] for f in item["fields"] if f.get("name"))
    return out


def diff_schema(old: dict, new: dict) -> list[str]:
    a, b = fields_by_type(old), fields_by_type(new)
    lines: list[str] = []
    for type_name in sorted(set(a) | set(b)):
        added = sorted(set(b.get(type_name, [])) - set(a.get(type_name, [])))
        removed = sorted(set(a.get(type_name, [])) - set(b.get(type_name, [])))
        if added:
            lines.append(f"+ {type_name}: {', '.join(added)}")
        if removed:
            lines.append(f"- {type_name}: {', '.join(removed)}")
    return lines


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="离线生成别名批量查询 / APQ 信封 / schema 差分")
    p.add_argument("--alias", metavar="FIELD", help="要批量化的字段名")
    p.add_argument("--arg", default="id", help="随别名递增的参数名，默认 id")
    p.add_argument("--start", type=int, default=1, help="起始参数值")
    p.add_argument("--count", type=int, default=100, help="别名数量")
    p.add_argument("--select", default="name", help="子选择集，逗号分隔")
    p.add_argument("--apq", metavar="QUERY_FILE", help="读取查询文件并输出 sha256 与 APQ 信封")
    p.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="两个内省 JSON 的字段差分")
    args = p.parse_args(argv)

    if args.alias:
        doc = build_aliases(args.alias, args.arg, args.start, args.count, args.select)
        print(doc, end="")
        print(f"alias={args.count} bytes={len(doc.encode('utf-8'))}", file=sys.stderr)
    if args.apq:
        text = Path(args.apq).read_text(encoding="utf-8")
        digest, envelope = apq_envelope(text)
        print(f"sha256={digest}")
        print(envelope)
    if args.diff:
        old = json.loads(Path(args.diff[0]).read_text(encoding="utf-8"))
        new = json.loads(Path(args.diff[1]).read_text(encoding="utf-8"))
        for line in diff_schema(old, new) or ["(无字段差异)"]:
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 内省返回 200 但 `types` 只有 `__Schema` 等内置类型 | 规则把非内置类型过滤掉了，等同关闭 | 数 `types[].name` 里以 `__` 开头的占比；100% 即为裁剪 |
| `Cannot query field` 但结尾没有 `Did you mean` | 建议被插件屏蔽，或 `assumeValid` 跳过校验 | 发重复指令 `@include(if:true) @include(if:true)`：报错 = 校验在（屏蔽）、执行 = 校验没了 |
| alias 发了 100 个但 `data` 只有 1 个键 | 响应键被合并（同键同参数），或服务端去重 | 用不同参数 + 不同 alias 名重发，看键数是否变成 100 |
| 请求 413 | body 超过反代/框架上限，未到 GraphQL 层 | 逐步缩小 count 到不报 413，记录字节数即实际上限 |
| 429 但只发了几次请求 | 限速按字段或按复杂度计，不是按请求 | 比对一个 alias 与一百个 alias 前的 `X-RateLimit-Remaining` 差值 |
| APQ 一直 `PersistedQueryNotFound` | 服务端只认 allowlist，不接受自动注册 | 带 query 重发一次仍失败 = allowlist；成功 = 自动注册可用 |
| hash 对不上但服务端没有报错 | 服务端不校验 `sha256(query)` | 用 `query=A + hash(B)` 注册后只发 hash(B)，取回 A 即证明 |
| WS 握手 101 却收不到任何帧 | 子协议名错或帧类型错配 | 换 `graphql-ws` + `start` 组合重试；对照协议表逐帧比对 |
| WS 连接被 4409 关闭 | 复用了活跃的 operation id | 换新 id 重连，确认是否只在该 id 上触发 |
| `data` 为 `null` 但登录态正常 | 根字段鉴权失败或 resolver 抛错 | 看 `errors[].path` 指向根还是子字段；改打嵌套路径 |
| 前端能查到数据、脚本查不到 | 请求少了 `operationName`、`apollo-require-preflight` 之类自定义头 | 从 DevTools 复制完整请求头逐个加回，直到返回一致 |
| GET 查 mutation 返回 405 | 引擎按 GraphQL-over-HTTP 规范只允许 GET 跑 query | 换 POST；若目标只开了 GET 通道，说明 mutation 面不存在 |

验证纪律：任何「越权/批量」结论都要有对照——同一请求换匿名身份、换不存在的 id、把 alias 数减到 1，三次结果必须能解释差异。GraphQL 的 `data` 里出现 `null` 不等于字段不存在，`errors` 里出现一条无关报错也不等于请求失败，两者必须与 `path` 一起读。

## 进阶方向

- **Federation 面**：`_service { sdl }` 直接给 SDL；`_entities(representations:)` 是批量实体读取原语；`_Any` 标量接受任意 JSON，可能一路传到反序列化或模板层。
- **resolver 下游注入**：GraphQL 参数安全地进了 resolver，但 resolver 把它拼进 SQL/NoSQL/命令/HTTP。判据在响应里：下游的语法错误、超时、DNS 回连。这类问题 GraphQL 层完全看不出，只能靠下游侧信道。
- **复杂度攻击工程化**：先用计时侧信道找出「最贵的字段」（同一 alias 数下比较不同字段的耗时），再把最贵字段做成 N 个别名，用最小 body 换最大开销。
- **客户端 bundle 逆向**：从 JS 里抽 `gql` 模板与 operation 文本，重建 allowlist 的候选集，用于 APQ 只认白名单的场景；同时能拿到未在 schema 里出现的「客户端专用」字段名。
- **订阅放大器**：一个 `subscribe` 可能在服务端触发轮询上游或长事务，连接数 × 订阅数 × 上游开销是三层乘法。
- **限制器的挂载顺序**：parse 前、validate 中、execute 前三种挂载点对「畸形文档」的容忍度完全不同，读框架源码比盲测快。

## 参考来源

- [GraphQL 规范（October 2021）](https://spec.graphql.org/October2021/) — 访问于 2026-12-14
- [GraphQL 内省官方文档](https://graphql.org/learn/introspection/) — 访问于 2026-12-14
- [graphql-js 字段建议实现（suggestionList.ts，16.x）](https://github.com/graphql/graphql-js/blob/16.x.x/src/jsutils/suggestionList.ts) — 访问于 2026-12-14
- [clairvoyance：内省关闭时的 schema 恢复](https://github.com/nikitastupin/clairvoyance) — 访问于 2026-12-14
- [graphql-ws 协议文档 PROTOCOL.md](https://github.com/enisdenjo/graphql-ws/blob/master/PROTOCOL.md) — 访问于 2026-12-14
- [Apollo Server 3 自动持久化查询（APQ）](https://www.apollographql.com/docs/apollo-server/v3/performance/apq) — 访问于 2026-12-14
- [InQL：Burp 的 GraphQL 测试插件](https://github.com/doyensec/inql) — 访问于 2026-12-14
- [graphw00f：GraphQL 引擎指纹](https://github.com/dolevf/graphw00f) — 访问于 2026-12-14
- [graphql-cop：GraphQL 安全检查集](https://github.com/dolevf/graphql-cop) — 访问于 2026-12-14
- [graphql-wordlist：GraphQL 专用词表](https://github.com/Escape-Technologies/graphql-wordlist) — 访问于 2026-12-14
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) — 访问于 2026-12-14
- [PortSwigger：GraphQL API 攻击面](https://portswigger.net/web-security/graphql) — 访问于 2026-12-14
