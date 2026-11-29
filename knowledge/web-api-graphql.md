---
title: CTF Web - API、GraphQL 与批量赋值
categories: ["web"]
topics:
  - GraphQL
  - introspection
  - batching
  - IDOR
  - mass assignment
  - REST
  - Swagger
signals:
  - graphql
  - introspection
  - "/graphql"
  - swagger
  - openapi
  - api/v1
  - mass assignment
  - idor
load_when: 题目是 API 服务（REST/GraphQL），有 schema 暴露、批量查询、隐藏参数或对象引用，需要未授权访问/越权/批量赋值。
---

# CTF Web - API、GraphQL 与批量赋值

> **适用版本**: GraphQL June 2018 spec，Apollo 4，graphql-js 16，Swagger/OpenAPI 3.1，常见 REST 框架
> **最后更新**: 2026-11-28
> **覆盖**: GraphQL 内省与攻击面、batching/alias 绕过限速、IDOR、批量赋值、Swagger 泄露、OAuth/API key 错误配置
> **参考**: GraphQL 官方, OWASP API Security, InQL, clairvoyance, PortSwigger API testing

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [GraphQL 基础](#graphql-基础)
  - [内省与 schema 恢复](#内省与-schema-恢复)
  - [查询攻击面](#查询攻击面)
  - [Batching 与 Alias](#batching-与-alias)
  - [REST 与 Swagger](#rest-与-swagger)
  - [IDOR 与越权](#idor-与越权)
  - [批量赋值](#批量赋值)
  - [认证与限速绕过](#认证与限速绕过)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

API 题的关键不是“注入”，而是“**接口比页面多**”：页面只展示一部分功能，API 暴露全部。先拿 schema/文档，再找未授权/越权/批量赋值。

五分钟内做完：

1. 找 `/graphql`、`/api/graphql`、`/v1/graphql`，发 `{"query":"{__typename}"}`。
2. 试内省 `{__schema{types{name}}}`；被禁就用 `clairvoyance` 猜字段。
3. 找 REST 文档：`/swagger`、`/openapi.json`、`/api-docs`、`/docs`。
4. 对比“页面能做的”和“API 能做的”，找隐藏 mutation/参数。
5. 试 IDOR：把自己的 id 换成别人的。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `{"data":{"__typename":"Query"}}` | GraphQL | 内省拿 schema |
| 内省被禁 | 字段模糊 | clairvoyance 猜 |
| `/openapi.json` 可访问 | REST 文档泄露 | 列全部接口 |
| `id` 参数可遍历 | IDOR | 换 id 读数据 |
| 注册可传 `role` | 批量赋值 | 传 `role=admin` |
| 限速按 IP | 绕过 | 换 header/代理 |

## 核心知识点

### GraphQL 基础

GraphQL 是“单端点 + 声明式查询”：

```graphql
query {
  user(id: 1) { name email role }
}
```

- **Query**：读；**Mutation**：写；**Subscription**：订阅。
- **Type**：对象/标量/枚举/接口/联合。
- **Resolver**：每个字段的服务端函数，漏洞常在这里（越权、注入）。
- **Introspection**：`__schema`/`__type` 暴露全部类型。

CTF 里常见“隐藏 mutation 给 admin 发 flag”或“内省泄露字段”。

### 内省与 schema 恢复

标准内省：

```graphql
{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{name kind ofType{name}}}}}}}
```

工具：

- **InQL**（Burp 插件）：一键导出 schema、生成查询；
- **graphql-voyager**：可视化；
- **GraphQLmap**：交互/攻击。

内省被禁时：

1. 用错误信息猜字段（`Cannot query field "x"`）；
2. `clairvoyance` 基于字典 + 错误差异恢复；
3. 前端 JS 里找 query 字符串（`gql` 模板）。

### 查询攻击面

| 面 | 说明 |
|---|---|
| 字段级越权 | `user.role` 对普通用户可读 |
| 嵌套越权 | `post.author.email` 泄露 |
| 参数注入 | `id: "1 or 1=1"`（resolver 拼 SQL） |
| 深度/复杂度 | 嵌套查询打爆服务 |
| 批量 | 一次请求多个 mutation |
| 别名 | 同一字段多次查询绕过限速 |

### Batching 与 Alias

**Alias**：一个请求里给同一字段多个别名：

```graphql
mutation {
  a: redeem(code: "A") { ok }
  b: redeem(code: "A") { ok }
  c: redeem(code: "A") { ok }
}
```

如果限速按“请求数”，一次就能领多次。

**Batching**：数组形式一次发多个操作（Apollo 支持）：

```json
[{"query":"mutation{...}"},{"query":"mutation{...}"}]
```

同理绕过次数限制/暴力破解。

### REST 与 Swagger

- `/swagger.json`、`/openapi.json`、`/v3/api-docs`、`/api-docs` 常泄露全部接口与参数。
- Swagger UI 的 `/swagger-ui.html` 可交互。
- 隐藏接口：`/api/v1/admin`、`/internal`、`/actuator`。
- 版本差异：`/api/v1` 与 `/api/v2` 鉴权不一致。

### IDOR 与越权

IDOR（Insecure Direct Object Reference）：用可控 id 直接访问对象。测试：

- 数字 id 遍历；
- UUID 泄露（响应/JS/邮件）；
- 参数替换（`user_id`→`other_id`）；
- 方法切换（GET→POST→PUT）。

越权两类：**水平**（同角色他人数据）、**垂直**（低权限做高权限操作）。

### 批量赋值

后端把请求体直接映射到模型：

```python
User(**request.json)     # 危险
```

攻击：注册/更新时加 `role=admin`、`is_admin=true`、`balance=99999`。防御是白名单字段。

GraphQL 里对应“mutation 参数包含敏感字段”。

### 认证与限速绕过

- **API key 位置**：Header/Query/Cookie，试不同位置。
- **JWT**：见 `knowledge/web-auth-jwt.md`。
- **限速绕过**：`X-Forwarded-For`、`X-Real-IP` 轮换；大小写/编码变体；HTTP/2 多路复用。
- **OAuth**：`redirect_uri` 校验不严、`state` 缺失、scope 提升。

## 攻击链与解题流程

### Step 1：发现 API

爬页面 + JS 找 `/api`、`/graphql`；试常见文档路径。

### Step 2：拿 schema

内省 → InQL 导出；被禁 → clairvoyance/错误猜测。

### Step 3：列敏感操作

找 `admin`/`flag`/`delete`/`update` 相关字段与 mutation；对比页面功能。

### Step 4：越权/批量

换 id、加敏感字段、改 role；用 alias/batching 放大。

### Step 5：拿 flag

读 admin 数据、触发隐藏 mutation、批量领券。

### Step 6：验证

确认返回的是他人/管理员数据；注意审计日志。

## 常见变体与绕过

- **内省禁用**：字段建议、错误信息、前端 query。
- **Persisted queries**：只能发 hash，需找允许的 query。
- **GraphQL 文件上传**：multipart + `operations`/`map`。
- **REST 参数污染**：`?id=1&id=2`。
- **API 版本**：老版本无鉴权。
- **OAuth 隐式流**：token 泄露。

## 工具与脚本模板

```bash
# 1. 探测 GraphQL
curl -s -X POST http://target/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{__typename}"}'

# 2. 内省
curl -s -X POST http://target/graphql -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name}}}"}' | jq

# 3. Swagger
for p in /swagger.json /openapi.json /v3/api-docs /api-docs /docs; do
  curl -s -o /dev/null -w "%{http_code} $p\n" "http://target$p"
done
```

```graphql
# 4. 别名批量
mutation {
  a: redeem(code: "CTF") { ok }
  b: redeem(code: "CTF") { ok }
}
```

```python
# 5. IDOR 遍历
import requests
for i in range(1, 100):
    r = requests.get(f'http://target/api/user/{i}', cookies={'session': '...'})
    if r.status_code == 200:
        print(i, r.text[:100])
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 内省 400 | 被禁 | 用 clairvoyance/前端 query |
| 查询报字段不存在 | schema 猜错 | 用错误信息迭代 |
| alias 无效 | 服务端限速按字段 | 换 batching |
| IDOR 403 | 有对象级校验 | 换参数/方法 |
| Swagger 404 | 路径不同 | 爆破常见路径 |
| 批量赋值失败 | 白名单 | 找其他可写字段 |

验证：越权要看到他人数据；批量要看到多次成功；不要只凭状态码。

## 进阶方向

- GraphQL 深度/复杂度攻击。
- persisted query 与 APQ 绕过。
- OAuth/OIDC 错误配置。
- API 网关鉴权不一致。
- 与 JWT/反序列化组合。

## 参考来源

- [GraphQL 官方文档](https://graphql.org/learn/) — 访问于 2026-11-28
- [OWASP API Security](https://owasp.org/www-project-api-security/) — 访问于 2026-11-28
- [InQL](https://github.com/doyensec/inql) — 访问于 2026-11-28
- [clairvoyance](https://github.com/nikitastupin/clairvoyance) — 访问于 2026-11-28
- [PortSwigger API Testing](https://portswigger.net/web-security/api-testing) — 访问于 2026-11-28
- [OpenAPI 规范](https://swagger.io/docs/specification/) — 访问于 2026-11-28
- [GraphQL Voyager](https://github.com/graphql-kit/graphql-voyager) — 访问于 2026-11-28
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — 访问于 2026-11-28
