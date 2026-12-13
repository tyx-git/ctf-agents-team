---
title: "CTF Web - Cognito/Amplify 身份配置错误链"
categories: ["web"]
topics:
  - "Cognito 用户池与身份池模型"
  - "JWT 校验与自定义属性信任"
  - "Amplify 前端配置与 Storage 规则"
  - "未鉴权 API 与隐式授权"
signals:
  - "前端 bundle 含 amplifyconfiguration、userPoolId、identityPoolId"
  - "请求头带 X-Amz-Target、Authorization Bearer eyJ..."
  - "存在 cognito-idp/cognito-identity 端点调用"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Cognito/Amplify 身份配置错误链

> **适用版本**：Cognito User Pool / Identity Pool（2023 年后控制台行为）、Amplify JS v5–v6、API Gateway REST 与 HTTP API、AppSync GraphQL
> **最后更新**：2026-12-10
> **覆盖**：User Pool 与 Identity Pool 模型、JWT 与 JWKS 校验、自定义属性越权、Identity Pool 信任策略缺陷、Amplify Storage 路径授权、API Gateway 与 AppSync 授权模式、guest 凭证横向
> **参考**：Amazon Cognito 开发者指南、OpenID Connect Core 1.0、JSON Web Token 规范、AWS IAM 条件键文档、Amplify JavaScript 库文档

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

- 判读一：Cognito 题的核心不是「破解密码」，而是「找到哪个环节把身份判断交给了客户端」。
- 判读二：能自助注册、能写自定义属性、后端按属性授权，三者同时成立时越权几乎必然。
- 判读三：Identity Pool 的 guest 通道最常被出题人忽视，很多题的真正后门在那里而不是登录框。
- 判读四：先确认业务 API 的授权模式（IAM / Cognito / API Key / NONE），再决定伪造什么，顺序反了会白费力气。
- 判读五：同时出现 User Pool 与 Identity Pool 两套 ID 时，要分别评估「能否注册」与「能否换凭证」，只打一套通常拿不到 flag。
- 判读六：所有参数都能从公开前端拿到时，别急着爆破密码，先找那条根本不需要密码的路。

信号逐条判读：

- 看到前端 bundle 含 `amplifyconfiguration`、`userPoolId`、`identityPoolId`，说明 SPA 直接持有身份平面参数，下一步查同一文件里有没有 `client_secret` 与 `x-api-key`。
- 看到请求头带 `X-Amz-Target: AWSCognitoIdentityProviderService.InitiateAuth`，说明流量直连 cognito-idp，下一步查 `SignUp` 是否开放、`ConfirmSignUp` 是否可跳过。
- 看到 `Authorization: Bearer eyJ...`，说明走 JWT，下一步解 `token_use`、`aud`、`cognito:groups` 三个声明再决定伪造方向。
- 看到 `X-Amz-Target: AWSCognitoIdentityService.GetCredentialsForIdentity`，说明在换 STS 凭证，下一步取 `AccessKeyId` 跑 `sts:GetCallerIdentity` 确认身份。
- 看到 S3 返回 `AccessDenied` 且错误码是 `PermanentRedirect` 或 `NoSuchBucket`，说明区域或桶名猜错，先纠正再判断权限。
- 看到 AppSync 报 `Not Authorized to access` 且响应头无 `x-amzn-ErrorType`，说明授权模式是 `AWS_IAM`，需要用 SigV4 重签请求。

## 核心知识点

### 1. 模型：User Pool 与 Identity Pool 的分工

- User Pool 是用户目录，负责注册、登录、MFA、密码策略，最终产出 JWT；用户不可变标识是 `sub`，登录名落在 `cognito:username`，自定义字段统一带 `custom:` 前缀。
- Identity Pool 不签发 JWT，只做「身份 → AWS 凭证」的兑换：先 `cognito-identity:GetId` 取 `IdentityId`，再 `GetCredentialsForIdentity` 换回 `AccessKeyId`、`SecretAccessKey`、`SessionToken`。
- 两者都用 `region:poolId` 形式标识，例如 `us-east-1:11112222-3333-4444-5555-666677778888`，后段是 UUID；前端一旦泄漏就等于交出身份平面入口。
- `App Client` 是 User Pool 的接入点，重点看是否勾选「生成 client secret」：公有 SPA 不该有 secret，若 bundle 里出现 `client_secret`，说明机密客户端被当成公有客户端部署。
- App Client 的显式授权流决定可用路径：`ALLOW_USER_PASSWORD_AUTH` 能直接拿账号密码换 token，`ALLOW_USER_SRP_AUTH` 要先算 SRP，`ALLOW_REFRESH_TOKEN_AUTH` 只能续期。
- 分清职责：`userPoolId` 回答「你是谁」，`identityPoolId` 回答「你能拿哪些 AWS 权限」，两条链可以各自独立被攻破。
- 常见误判：把 `IdentityId` 当成 `sub`，格式接近但语义无关；把 `client_id` 当成 `aud`，多数场景成立但迁移池后会失效。
- Region 必须与池匹配：`cognito-idp` 的签名端点区分 region，把 `us-east-1` 的池 ID 发往 `ap-northeast-1` 会直接回 `ResourceNotFoundException`。
- 池 ID 形如 `us-east-1_AbCdEfGhI`，前缀是 region 缩写；前缀与 region 不一致说明配置被手工改过，这种池往往还有别的错配。
- Identity Pool 的 `IdentityId` 在同一池内对同一登录用户稳定，可用来把多账号行为关联到同一主体。
- 池配置里出现 `DeveloperProviderName` 说明开了开发者身份通道，这条自定义登录路径常被出题人保留却无人检查。

| 对象 | 作用 | 泄漏后的直接后果 |
| --- | --- | --- |
| `userPoolId` | 用户目录标识 | 可自助注册、可打 InitiateAuth |
| `identityPoolId` | 凭证兑换入口 | 可换 guest STS 临时凭证 |
| `client_id` | App Client 标识 | 可冒充前端发起认证 |
| `client_secret` | 机密客户端密钥 | 可完整模拟服务端调用 |

### 2. 令牌：JWT 三段与 JWKS 校验

- Cognito 的 token 是标准 JWT，三段用 `.` 分隔：header 的 `alg` 与 `kid`、payload 的 `iss`/`aud`/`sub`/`token_use`/`exp`、以及签名段。
- `kid` 指向 JWKS 中的某个公钥，JWKS 发布在 issuer 域名下的 `/.well-known/jwks.json`；issuer 形如 `cognito-idp.<region>.amazonaws.com/<userPoolId>`。
- `iss` 必须与池的 issuer 完全一致，`aud` 必须等于 App Client Id；只验签名不验 `iss`/`aud` 是最典型的实现漏洞。
- `token_use` 区分 `id`（携带用户属性，给前端展示）与 `access`（携带 scope，给 API 鉴权）；后端拿 `id` token 当 `access` 用即越权。
- `cognito:groups` 是组声明，API Gateway 的 Cognito authorizer 靠它做粗粒度授权；后端若只读 payload 不验签，直接改声明就能过。
- `alg: none` 与算法混淆：服务端按 header 的 `alg` 动态选验证器时可改 `none`；把 RS256 降级为 HS256 并把公钥当 HMAC 密钥同样能过。
- `exp` 与 `iat` 一般有 5 分钟时钟偏差容忍；`exp` 过期不等于结束，`RefreshToken` 默认 30 天内仍可换新 token。
- 校验顺序固定：先解 header 看 `alg`/`kid`，再解 payload 看 `iss`/`aud`/`token_use`，最后才决定伪造、重放还是续期。
- `at_hash` 与 `c_hash` 用于在 id token 里绑定 access token，有实现会跳过校验，可配合替换 access token 使用。
- access token 带 `scope`（例如 `aws.cognito.signin.user.admin`），决定能否调用 `UpdateUserAttributes`、`GetUser` 这类自助接口。
- JWKS 会轮换，`kid` 一时找不到对应公钥时先重新拉取一次，别急着判定伪造失败。
- `email`、`custom:*` 这些属性只出现在 `id` token，`access` token 里没有，判读时别找错地方。

| 声明 | 期望值 | 漏校验的后果 |
| --- | --- | --- |
| `iss` | `cognito-idp.<region>.amazonaws.com/<poolId>` | 任意池签发的 token 都能过 |
| `aud` | App Client Id | 同池其他客户端的 token 通用 |
| `token_use` | API 侧必须是 `access` | `id` token 直通业务接口 |
| `cognito:groups` | 与服务端角色映射一致 | 低权用户直接拿到高权 |

### 3. 属性与信任：`custom:` 字段就是授权面的软肋

- `custom:` 前缀属性在 `SignUp` 与 `UpdateUserAttributes` 时由客户端提交，只要 App Client 把它列为可写属性，服务端就照收。
- 因此 `custom:role`、`custom:tier`、`custom:plan`、`custom:isAdmin` 这类命名一旦出现，先假设它可以被自助写入。
- `email_verified` 与 `phone_number_verified` 属系统属性，但部分配置允许客户端自置为 `true`，可绕过「验证后才行权」的前置门槛。
- 后端若从 `event.request.userAttributes` 或 `id_token` payload 读角色，等于把授权决策交给客户端；正确做法是按 `sub` 回查数据库。
- `cognito:preferred_role` 由 User Pool Group 映射成 IAM Role 后写入 claim，并作为 Identity Pool 换凭证的输入；若池未锁定 role，客户端可显式传 `RoleArn` 覆盖。
- 典型链路：自助注册 → `ConfirmSignUp` → `UpdateUserAttributes` 写入高权属性 → 重新登录刷新 token → 后端按属性放行。
- 判据三连：注册是否强制验证、属性更新是否有白名单、后端读角色是读 token 还是读库。

写入高权属性的请求体形态（AccessToken 来自 InitiateAuth）：

```json
{
  "UserAttributes": [
    {"Name": "custom:role", "Value": "admin"},
    {"Name": "email_verified", "Value": "true"}
  ],
  "AccessToken": "<access token>"
}
```

### 4. Identity Pool 与 IAM 信任

- 未认证身份（guest）也能走 `GetId` + `GetCredentialsForIdentity`，只要 Identity Pool 勾了「启用未认证身份」；这是 CTF 最常见的入口。
- 换到的 STS 凭证默认 1 小时有效，权限完全由绑定的 IAM Role 决定；`unauthenticated` 角色常被过度授权，直连 S3 或 DynamoDB。
- trust policy 若只写 `Principal: cognito-identity.amazonaws.com` 而缺少 `Condition` 里的 `aud` 限定，则任意 identity pool 的身份都能 assume 该 role。
- 同样缺失的还有 `aws:SourceArn` 与 `sts:TagSession` 条件；这是「跨池越权」的根本原因，与 token 伪造无关。
- 组合技：先用 `GetOpenIdToken` 拿 OIDC token，再 `AssumeRoleWithWebIdentity` 直接换 role，可绕过 Identity Pool 的 role 绑定。
- 权限枚举顺序：`sts:GetCallerIdentity` 确认身份 → `iam:ListAttachedRolePolicies` 看边界 → 按报错类型决定下一步。
- `AccessDenied` 与 `NoSuchBucket` 的差异能区分「无权限」与「不存在」，是盲测时最有价值的一对信号。
- role 常被授 `s3:GetObject` 而不给 `s3:ListBucket`，此时必须猜 key，路径规则来自前端代码而不是列桶。
- `ListBuckets` 成功不代表能读对象，反过来也一样；两个权限要分别确认。
- 若 role 附带 `lambda:InvokeFunction`，优先找业务 Lambda 名，比死磕 S3 更快拿到 flag。
- 记录 `GetCallerIdentity` 返回的 `Arn` 里的 role 名，它是判断当前处在哪条链上的唯一可靠依据。
- 不要假设 guest 与登录用户绑同一 role；两者通常不同，权限差一个量级。
- `GetId` 的 `Logins` 是「身份提供方 → token」的映射，传错 key 会换到一个全新的 guest 身份，权限也随之改变。
- 临时凭证的 `Expiration` 要记下来，脚本跑太久会中途失效，表现为后半段请求全 403。
- 若 role 允许 `s3:PutObject`，可以借上传后触发的 Lambda 或 CDN 回读，形成间接读取通道。
- `iam:PassRole` 出现在策略里几乎等于可以换到更高权的 role，优先确认目标 role 的 trust policy 是否同样宽松。

### 5. Amplify 前端：配置即攻击面

- `amplifyconfiguration.json`（旧版为 `aws-exports.js`）包含 `aws_project_region`、`Auth`（`userPoolId`/`userPoolWebClientId`/`identityPoolId`）、`Storage`（`bucket`/`region`）、`API`（`endpoint`/`aws_appsync_graphqlEndpoint`）。
- `Storage.put` 的路径规则：`public/` 任何人可读、`protected/` 登录用户可读、`private/` 仅本人可读；prefix 由 Cognito 身份决定，服务端授权按 prefix 匹配。
- 若 bucket policy 按 `public/*` 放行，业务却把敏感对象也放进 `public/`，等于公开；反之 `protected/` 路径若拼接不校验 `sub`，可遍历他人对象。
- `API` 配置里的 `x-api-key` 是 API Gateway 的 usage plan key，前端可见即等于公开，只能限流不能鉴权。
- AppSync 有两种授权：`AWS_IAM` 用 SigV4 签名（guest 凭证也能签），`AMAZON_COGNITO_USER_POOLS` 用 Bearer 校验；模式用错会出现「有 token 却 401」。
- 抓包要点：SPA 首屏必然请求 `amplifyconfiguration.json`，从这个响应能逆推全部后端资源名。

```json
{
  "aws_project_region": "us-east-1",
  "Auth": {
    "userPoolId": "us-east-1_XXXXXXX",
    "userPoolWebClientId": "1a2b3c4d5e6f7g8h9i0j",
    "identityPoolId": "us-east-1:11112222-3333-4444-5555-666677778888"
  },
  "Storage": {"bucket": "app-uploads-prod", "region": "us-east-1"}
}
```

### 6. 检测与利用顺序

- 第一步在前端 JS 与 JSON 里挖资源标识：`userPoolId`、`identityPoolId`、`aws_appsync_graphqlEndpoint`、`bucket`、`endpoint`。
- 第二步用 `cognito-idp:SignUp` 自助注册；若 `ConfirmSignUp` 可跳过（池未强制验证），直接 `InitiateAuth`。
- 第三步拿 token 后先 `sts:GetCallerIdentity` 看自己是谁，再按 role 权限横向，不要一上来就轰业务 API。
- 第四步区分 API Gateway 的授权模式：`AWS_IAM` 要 SigV4，`COGNITO_USER_POOLS` 要 Bearer，`NONE` 加 `x-api-key` 只是限流。
- 第五步看 AppSync：`AWS_IAM` 用 guest 凭证签 SigV4 即可读 schema；`AMAZON_COGNITO_USER_POOLS` 则要有效 token 且 `cognito:groups` 命中。
- 全程记录每个资源标识来自哪个文件或哪个响应，写 wp 时这条溯源链比拿到 flag 更能说明问题。
- 失败时的降级顺序：换 token 类型（id/access）→ 换凭证来源（guest/auth）→ 换 region 或 pool → 最后才考虑爆破。
- 池的 `UsernameAttributes` 若是 email，注册时要用 email 当用户名，否则报 `InvalidParameterException`。
- `PreSignUp` Lambda 触发器可能自动确认用户，这是「无需邮箱验证」的常见来源，别误判成漏洞本身。
- AppSync 的 `AWS_IAM` 还要求请求体哈希进入签名，签名不覆盖 body 会被拒，工具选错会浪费大量时间。
- 若 API 返回 `MissingAuthenticationTokenException`，多数是路径或方法不对，而不是鉴权失败，先核对路由。
- 把每一步的请求与响应 Header 存盘，后面写报告要引用具体的 `x-amzn-RequestId` 才能复现。
- 池同时支持 email 与 `preferred_username` 登录时，`Username` 与 `UserAttributes` 里的 email 是两个字段，别混。
- API Gateway 的 `AWS_IAM` 把 `X-Amz-Date` 纳入签名，本机时钟偏差超过 5 分钟会直接 403。
- 每次换 token 后重新导出 `AWS_*` 环境变量，shell 里残留旧值是最常见的假失败来源。
- 若 `AdminConfirmSignUp` 可达，说明当前凭证已具管理员能力，此时应转去 `ListUsers` 而不是继续打业务接口。

## 攻击链与解题流程

### Step 1：从前端产物里挖资源标识

**目的**：拿到 `userPoolId`、`identityPoolId`、`client_id`、`bucket`、`endpoint` 五项，构成后续所有请求的骨架。
**命令**：`curl -s <前端地址>/amplifyconfiguration.json | jq '.Auth,.Storage'`，或对 `app.<hash>.js` 跑 `strings | grep -E 'us-[a-z]+-[0-9]:[0-9a-f-]{36}'`。
**失败分支**：配置被打进 bundle 且混淆时，改搜 `CognitoIdentityServiceProvider`、`amazonaws.com` 与 UUID 正则；仍无则抓首屏全部 XHR 逐个看响应体。

### Step 2：自助注册并拿到第一枚 token

**目的**：用合法账号进入系统，确认 `token_use`、`aud`、`cognito:groups` 的真实取值，为后续伪造建立基线。
**命令**：`aws cognito-idp sign-up --client-id <id> --username <u> --password 'Passw0rd!23' --region <r>`，再 `aws cognito-idp initiate-auth --auth-flow USER_PASSWORD_AUTH --client-id <id> --auth-parameters USERNAME=<u>,PASSWORD=<p>`。
**失败分支**：若报 `NotAuthorizedException` 说明未开密码流，改 `USER_SRP_AUTH` 用 amplify 库登录；若报 `UsernameExistsException` 换随机后缀重试。

### Step 3：写自定义属性或换 guest 凭证

**目的**：把可控输入变成权限，路径二选一：属性链（`custom:role` 提权）或身份链（Identity Pool 换 STS）。
**命令**：`aws cognito-idp update-user-attributes --access-token <t> --user-attributes Name=custom:role,Value=admin`，或 `aws cognito-identity get-credentials-for-identity --identity-id <id> --region <r>`。
**失败分支**：属性被拒说明不在可写白名单，转去 `GetId` 取未认证 `IdentityId`；若 `GetId` 报 `NotAuthorizedException` 则该池禁用了 guest，回到属性链或找 `PreSignUp` 触发器的确认漏洞。

### Step 4：用凭证验证身份并枚举权限

**目的**：确认当前 STS 凭证对应的 role，画清可访问的资源边界，避免盲猜。
**命令**：`AWS_ACCESS_KEY_ID=<k> AWS_SECRET_ACCESS_KEY=<s> AWS_SESSION_TOKEN=<t> aws sts get-caller-identity`，随后 `aws s3 ls` 与 `aws dynamodb list-tables --region <r>`。
**失败分支**：`AccessDenied` 时看错误里是否点名 action，逐条试 `s3:GetObject`；若全被拒则回到 API Gateway 路线，用 Bearer token 直接打业务接口。

### Step 5：按 role 权限横向到 flag

**目的**：把权限收敛成一份可复现的 flag 路径，并记录每一步的请求证据。
**命令**：`aws s3 cp s3://<bucket>/protected/<sub>/flag.txt -`，或对 AppSync 端点 `curl -H 'Authorization: Bearer <t>' -d '{"query":"{listFlags{items{name}}}"}' <graphql 端点>`。
**失败分支**：对象不存在时按前端代码里的 key 模板重建路径；若 bucket 名不对，用 `HeadBucket` 逐 region 探测；AppSync 401 则改用 SigV4 签 `appsync` service 重放。

## 常见变体与绕过

- **属性提权变体**：`custom:role` 或 `custom:tier` 可写但后端按属性授权，判据是注册后能直接改出 admin 且刷新 token 生效。
- **guest 直连变体**：Identity Pool 开了未认证身份且 role 过度授权，判据是 `GetId` 无需任何 token 即返回 `IdentityId`。
- **跨池信任变体**：role 的 trust policy 缺 `aud` 条件，判据是自建 identity pool 的凭证能 assume 目标 role。
- **id/access 混用变体**：API 只验签名不验 `token_use`，判据是把 `id` token 放到 `Authorization` 头能通。
- **算法混淆变体**：验证器按 header 的 `alg` 选择实现，判据是把 `RS256` 改成 `HS256` 并用 JWKS 公钥当密钥签名能过。
- **Storage 路径穿越变体**：`protected/` 前缀拼接未校验 `sub`，判据是改路径中的身份段能读到他人对象。
- **AppSync 授权错配变体**：声明 `AMAZON_COGNITO_USER_POOLS` 但实际只做 IAM 校验，判据是去掉 Bearer 用 SigV4 仍能查 schema。
- **client_secret 泄漏变体**：机密客户端被打进前端，判据是能用 secret 走 `client_credentials` 或签出管理员 token。

## 工具与脚本模板

    - `aws cognito-idp sign-up --client-id <id> --username <u> --password <p> --region <r>`：自助注册，返回 `UserSub` 即成功。
    - `aws cognito-idp initiate-auth --auth-flow USER_PASSWORD_AUTH --client-id <id> --auth-parameters USERNAME=<u>,PASSWORD=<p>`：拿三枚 token。
    - `aws cognito-idp update-user-attributes --access-token <t> --user-attributes Name=custom:role,Value=admin`：属性提权主命令。
    - `aws cognito-identity get-id --identity-pool-id <pid> --region <r>`：取未认证 `IdentityId`，无需任何 token。
    - `aws cognito-identity get-credentials-for-identity --identity-id <iid>`：换 STS 临时凭证，输出三件套。
    - `aws sts get-caller-identity`：确认当前凭证对应的 role ARN，判断处在哪条链上。
    - `aws cognito-idp list-user-pools --max-results 60 --region <r>`：有 AK 时的横向枚举，常能发现测试池。
    - `jwt_tool <token> -M at -t <payload>`：篡改声明并重签，`-C` 可做算法混淆。
    - `hashcat -m 16500 <jwt> <wordlist>`：对弱 HMAC 密钥的 JWT 做离线爆破。
    - `sigv4 签名脚本（botocore 的 AWSRequest + SigV4Auth）`：给 AppSync 与 API Gateway 的 `AWS_IAM` 请求补签名。
    - `subfinder` 与 `httpx`：枚举同组织其它 Amplify 站点，配置错误常成片出现。
    - `jq` 配合 `grep -oE`：从前端 bundle 批量提取 UUID 与 `us-*` 池前缀，比手工搜快一个量级。

```python
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
import requests

creds = Credentials(ak, sk, token)
req = AWSRequest(method="POST", url=endpoint, data=body,
                 headers={"Content-Type": "application/json"})
SigV4Auth(creds, "appsync", region).add_auth(req)
print(requests.post(endpoint, data=body, headers=dict(req.headers)).text)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `SignUp` 报 `UsernameExistsException` | 用户名被占或池用 email 作登录名 | 换随机后缀，或改用 email 作为 username |
| `InitiateAuth` 报 `NotAuthorizedException` | App Client 未开 `ALLOW_USER_PASSWORD_AUTH` | 改走 `USER_SRP_AUTH`，或用已有 `RefreshToken` 续期 |
| token 看着合法但 API 401 | 用了 `id` token 而 API 只认 `access` | 换 token 类型后重放，注意两者的 `aud` 含义不同 |
| `GetCredentialsForIdentity` 报未授权 | Identity Pool 禁用 guest | 先用真实账号走 authenticated 路径，再换凭证 |
| 凭证有效但 S3 全 `AccessDenied` | role 只授对象级权限，不含列桶 | 按前端模板猜 key，`protected/<sub>/` 是高频路径 |
| AppSync 返回 401 且无错误体 | 授权模式是 `AWS_IAM` 而非 Bearer | 用 SigV4 签 `appsync` service，body 必须进签名 |

- 验证：把 `sts:GetCallerIdentity` 返回的 `Arn` 与前端里的 role 名对齐，确认没走错池。
- 验证：解码 token 后核对 `iss` 是否等于目标池 issuer，防止在测试池上白忙。
- 验证：属性写入后必须重新 `InitiateAuth`，旧 token 不会带新声明，用旧 token 测会误判失败。
- 验证：S3 与 DynamoDB 要分别验证，`ListBuckets` 成功不代表 `GetObject` 可用。
- 验证：AppSync 的 schema 查询成功只说明能读类型定义，业务查询仍需对应 resolver 权限。

## 进阶方向

- 研究 `PreSignUp` 与 `PostConfirmation` Lambda 触发器对账号状态的影响，很多「无需验证」来自这里。
- 深挖 `AssumeRoleWithWebIdentity` 与 `AssumeRoleWithSAML` 的信任条件差异，理解跨池越权的边界。
- 分析 Amplify v6 改为模块化后的配置拆分方式，定位配置从哪个入口模块被加载。
- 研究 API Gateway 的 Lambda authorizer 缓存键，判断改 token 后是否需要换源 IP 绕过缓存。
- 探索 AppSync 的 resolver 直连 DynamoDB 时的字段级授权缺口，尤其是 `filter` 与 `limit` 参数。
- 关注 Cognito 的 `AuthFlow` 新增模式（如 `USER_AUTH`），以及 MFA 与设备记忆在不同流下的差异。
- 分析 S3 Object Lambda 与 Access Point 对 `protected/` 语义的破坏，判断前缀授权是否还成立。
- 对比 CloudFront 与 S3 的签名 URL 时效策略，理解前端直传场景下的越权窗口。

## 参考来源

- Amazon Cognito Developer Guide：User Pools 与 Identity Pools 的身份模型
- OpenID Connect Core 1.0：id token 的声明语义与校验要求
- JSON Web Token 规范（RFC 7519）与 JWK 规范（RFC 7517）
- AWS IAM User Guide：信任策略条件键与跨账户 AssumeRole
- AWS Signature Version 4 签名流程文档
- Amplify JavaScript 库文档：Auth、Storage、API 三个模块的路径与授权约定
