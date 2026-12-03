---
title: CTF Web - OpenID Connect：discovery、id_token 校验与账号绑定
categories: ["web"]
topics:
  - OIDC discovery
  - id_token claims 校验
  - state / nonce / PKCE
  - code flow 与 token exchange
  - mix-up 攻击
  - redirect_uri 校验
  - account linking 接管
  - JWT alg confusion
signals:
  - "/.well-known/openid-configuration"
  - "id_token"
  - "response_type=code"
  - "code_challenge"
  - "redirect_uri"
  - "jwks_uri"
  - "state="
  - "nonce="
load_when: 题目涉及 OIDC/SSO 登录、discovery 文档、id_token 或第三方 IdP 回调，需要绕过签名/claims 校验或劫持账号绑定时加载。
---
# OpenID Connect：discovery、id_token 校验与账号绑定

> **适用版本**: OIDC Core 1.0（errata set 2）；OAuth 2.0（RFC 6749）；PKCE（RFC 7636）；Security BCP（RFC 9700，2025-01）；authlib 1.x；python-jose 3.x；jose4j 0.9.x
> **最后更新**: 2026-12-03
> **覆盖**: discovery 与 issuer 绑定、code flow 全链路、id_token 12 项校验、state/nonce/PKCE 职责、mix-up、redirect_uri、账号绑定接管、alg confusion
> **参考**: 见文末「参考来源」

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

- `GET /.well-known/openid-configuration` 返回 `issuer`、`token_endpoint`、`jwks_uri`、`id_token_signing_alg_values_supported`。
- 授权请求含 `client_id`、`redirect_uri`、`response_type=code`、`scope=openid profile email`、`state`、`nonce`、`code_challenge`。
- 回调出现 `?code=...&state=...`，随后服务端 POST `grant_type=authorization_code` 到 token 端点。
- 响应体或 Cookie 出现三段式 `eyJ...`，payload 有 `iss/aud/sub/exp/nonce/at_hash`；前端出现 `response_mode=fragment|form_post`、`prompt=none`、`id_token_hint` 或「使用 XX 登录」。

### 5 分钟检查清单

```bash
curl -s https://idp.example/.well-known/openid-configuration | tee disc.json   # issuer/alg 列表
jq '{issuer,authorization_endpoint,token_endpoint,jwks_uri,id_token_signing_alg_values_supported}' disc.json
curl -s https://idp.example/jwks.json | jq '.keys[] | {kid,kty,alg,use}'       # kid 稳定性、是否含 HS256
cut -d. -f2 <<< "$ID_TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null | jq .      # 不验签解 id_token
curl -s -i "https://idp.example/authorize?client_id=app&redirect_uri=https://app.example/cb&response_type=code&scope=openid&state=x&nonce=y" | head -20
curl -s -X POST https://idp.example/token -d "grant_type=authorization_code&code=$CODE&redirect_uri=https://app.example/cb&client_id=app&client_secret=$SECRET"  # 重放应 invalid_grant
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `state` 缺失或固定 | 回调 CSRF（login CSRF），把受害者登进攻击者账号 |
| `nonce` 缺失 / 未带 `code_challenge` 也发码 | id_token 可重放；PKCE 只是装饰，可截码换 token |
| `iss` 与 discovery 差一个 `/` 仍通过 | 比较被规范化，可搭恶意 issuer 混入 |
| 用户表按 email 自动建号且不查 `email_verified` | 账号预占/接管，常见拿 admin 的路径 |

## 核心知识点

### 1. Discovery 与 issuer 绑定

| 字段 | 作用 | 攻击价值 |
| --- | --- | --- |
| `issuer` | 唯一标识，必须与 id_token 的 `iss` 完全相等 | 差尾斜杠/大小写 → 伪造 issuer 混入 |
| `authorization_endpoint` / `token_endpoint` | 跳转与换 token | 前端可覆盖 → code 发往他处；mix-up |
| `jwks_uri` | 公钥集合 | 客户端可覆盖 → 自签公钥 |
| `id_token_signing_alg_values_supported` | 允许的签名算法 | 含 `HS256` 且 secret 已知 → 混淆 |

Discovery 不是信任根：`issuer` 必须与**静态配置**的 IdP 元数据比对（库的 `issuer=` 参数），否则「谁提供 discovery 谁就是 IdP」；CTF 常见错法是 `requests.get(f"{base}/.well-known/openid-configuration")` 后直接信任返回的 `jwks_uri`。

### 2. code flow 全链路与 token exchange

```http
GET /authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code
    &scope=openid%20profile&state=s1&nonce=n1&code_challenge=ECf...&code_challenge_method=S256 HTTP/1.1
Host: idp.example

POST /token HTTP/1.1
Host: idp.example
Content-Type: application/x-www-form-urlencoded
Authorization: Basic YXBwOnNlY3JldA==

grant_type=authorization_code&code=abc&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=dBj...
```

响应 `{access_token, token_type:"Bearer", expires_in, id_token, refresh_token?}`。要点：token 请求里的 `redirect_uri` 必须与授权请求一致（否则等于放开校验）；`code` 一次性且短寿命（RFC 6749 §4.1.2）；public client（SPA/移动端）无 secret，PKCE 是唯一绑定。

### 3. id_token 的 12 项校验

| # | 校验项 | 被绕过的后果 |
| --- | --- | --- |
| 1 | 用 `jwks_uri` 中 `kid` 对应公钥验签 | 任意伪造 token |
| 2 | `alg` 在允许列表内且非 `none` | `alg:none` 直通 |
| 3 | `iss` 与配置 issuer 精确相等 | 恶意 IdP 混入 |
| 4 | `aud` 含本 client_id（数组逐个比）；多 aud 时 `azp` 等于本 client_id | 他站 token 可用 |
| 6 | `exp` 未过期、`iat` 合理（容许时钟偏移）；`nonce` 等于本次会话值且一次性 | 长期重放、重放登录 |
| 8 | `sub` 稳定非空（与 `iss` 组成唯一键） | 账号串号 |
| 9 | 按需校验 `acr`/`amr`/`auth_time`；`kid` 缺失时不要盲试全部密钥 | 降级认证强度、kid 注入 |

优先看 1、2、6 三项：CTF 里 id_token 伪造几乎都从「未验签」「alg 可换」「nonce 不复核」进入。

### 4. state / nonce / PKCE 的职责区分

| 机制 | 保护对象 | 出现位置 | 典型错误 |
| --- | --- | --- | --- |
| `state` | 授权**请求**的 CSRF | 授权请求 → 回调 | 不校验；存 Cookie 但不绑会话 |
| `nonce` | **id_token 重放** | 授权请求 → id_token claim | 生成但不比对；只比长度 |
| `code_challenge` | code 被截获后的兑换 | 授权请求 → token 请求 | 只用 `plain`；不校验 verifier |

三者不可互替：有 state 无 nonce 仍可重放旧 id_token；有 nonce 无 PKCE，恶意 App 截获 code 仍可换 token。
### 5. redirect_uri 校验与 mix-up

- 规范要求**精确字符串匹配**（预注册完整 URI）。弱实现：前缀匹配（`/cb` 对 `/cb.evil`）、子域通配（`https://*.app.example` 被 `https://x.app.example.evil` 绕）、路径穿越（`/cb/../evil`）、`@` 混淆（`https://app.example@evil`）、回环端口通配（`http://127.0.0.1:*`）。
- 即使精确匹配，同域有**开放重定向**时可用 `?next=` 把 code 转外域（code 只能换一次，够用）。
- mix-up：RP 支持多 IdP 时，攻击者用自己在 IdP-A 的 client 发起授权，把受害者引到 IdP-B 登录，code 却回到攻击者手里的 A 端点，从而以受害者身份换 token。缓解：`state` 绑定具体 IdP，并校验 RFC 9207 的 `iss` 参数与 id_token `iss` 一致。

### 6. 账号绑定与 email 信任

典型逻辑 `user = User.query.filter_by(email=claims["email"]).first() or User.create(...)` 的缺陷：

- 不校验 `email_verified` → 在任意 IdP（自建、攻击者租户）注册受害者邮箱即可预占，受害者首登时并入攻击者控制的记录（pre-account takeover）。
- 用 `preferred_username`/`name` 当唯一键 → 改显示名即接管；同邮箱多 IdP 不做 `(iss, sub)` 绑定 → 换 IdP 即换身份。
- `sub` 可预测（自增 ID/邮箱）→ 未验签时直接改 `sub`。

## 攻击链与解题流程

### Step 1：判定 client 类型与校验位置

token 请求带 `Authorization: Basic` 或 `client_secret` → confidential client（secret 可能在 JS/配置/备份里）；不带 → public client，PKCE 是唯一绑定。再看 id_token 在哪校验：前端解码后把 `sub` 发后端换 session 时，后端通常**不验签**。

### Step 2：找 state/nonce 缺口

删掉回调里的 `state` 重放，或换成攻击者自己发起流程的值：若被接受即 login CSRF——让受害者以攻击者账号登录，再诱导其上传/绑定敏感数据。

```html
<img src="https://idp.example/authorize?client_id=app&redirect_uri=https://app.example/cb&response_type=code&scope=openid&state=attacker_state">
```

失败分支：回调 400 `state mismatch` 说明绑定有效，转 Step 3/4。

### Step 3：redirect_uri 与开放重定向链

先枚举已注册 URI（错误页常回显 `redirect_uri_mismatch` 并列出允许值），再试后缀/路径/端口变体；拿到同域开放重定向后拼 `?code=` 外带。失败分支：严格匹配则放弃该面，改测 `response_mode` 与 `prompt=none` 静默授权。

### Step 4：伪造 id_token（alg confusion / kid 注入）

```bash
python3 - <<'EOF'
import json, jwt
from cryptography.hazmat.primitives import serialization
jwks = json.load(open('jwks.json'))['keys'][0]
pub = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwks))
pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
claims = {"iss": "https://idp.example", "aud": "app", "sub": "admin", "exp": 4102444800, "nonce": "n1"}
print(jwt.encode(claims, pem, algorithm="HS256", headers={"alg": "HS256", "kid": jwks["kid"]}))
EOF
```

其他签发面：`alg:none`（需库显式 `algorithms=["none"]`）；`kid` 路径穿越读空文件（`../../../../dev/null` → 空密钥）；`jku`/`x5u` 指向自建 JWKS（未锁白名单）；`aud` 传数组骗弱比较。

### Step 5：账号绑定接管拿 flag

拿到任意 `sub`/`email` 的合法 token 后走 RP 的「绑定/首登」分支：按 email 建号 → 直接用 `admin@target` 登录；按 `(iss, sub)` 绑定 → 先在 IdP 注册与管理员同名的用户。部分题目要求**先**用低权账号登录再触发绑定接口，顺序错会被 409 拦。

### Step 6：验证与二次利用

确认 session 能访问特权接口后回看 `exp`/`sid`：有 refresh 则续期；有 front-channel logout 可测 `sid` 固定导致的会话固定。
## 常见变体与绕过

- **只解析不验签**：`jwt.decode(tok, options={"verify_signature": False})`，或前端 `JSON.parse(atob(...))` 后把 `sub` 发后端。
- **issuer 尾斜杠/大小写**：代码做了 `rstrip('/')`/`lower()` 比较时，可注册同名 issuer 混入。
- **aud 子串比较**：`"app" in aud` 让 `aud="app-admin"` 通过；`code` 竞态提交可换出两个 token（先发后删）。
- **nonce 只查存在**：生成后存 Cookie，回调只判断「有 nonce」不比内容 → 重放。
- **PKCE 降级**：`code_challenge_method=plain`；或授权时省略 challenge、token 时补 verifier 观察是否接受。
- **response_mode 注入**：`fragment` 下 token 在 `location.hash`，配合 XSS/`window.name` 外带；`form_post` 下可构造自动提交表单做 CSRF。
- **prompt=none 静默** + **id_token_hint 回显**：前者免交互完成 login CSRF，后者泄露 token。
- **JWKS 缓存投毒**：`kid` 固定 + 长缓存，若能短暂让 jwks 指向自建键集（SSRF/CDN 缓存），缓存期内可伪造。

## 工具与脚本模板

### 全链路 curl

```bash
# 1) 授权（浏览器完成，取 Location 里的 code）→ 2) 换 token → 3) 取 userinfo
curl -s -i "https://idp.example/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code&scope=openid&state=s1&nonce=n1" | grep -i '^location'
curl -s -X POST https://idp.example/token -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=authorization_code' -d "code=$CODE" -d 'redirect_uri=https://app.example/cb' \
  -d 'client_id=app' -d "client_secret=$SECRET" | tee tok.json
curl -s https://idp.example/userinfo -H "Authorization: Bearer $(jq -r .access_token tok.json)"
```

### 验签与 claims 复核

```python
import jwt, json, requests
disc = requests.get("https://idp.example/.well-known/openid-configuration").json()
id_token = json.load(open("tok.json"))["id_token"]
key = jwt.PyJWKClient(disc["jwks_uri"]).get_signing_key_from_jwt(id_token)
claims = jwt.decode(id_token, key.key, algorithms=disc["id_token_signing_alg_values_supported"],
                    audience="app", issuer=disc["issuer"],
                    options={"require": ["iss", "aud", "exp", "iat", "sub"]})
print(json.dumps(claims, indent=2, ensure_ascii=False))
# 补查 nonce 是否等于本次会话值；多 aud 时 azp 是否为本 client
```

### PKCE 计算

```bash
python3 -c "import os,base64,hashlib;v=base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode();print(v);print(base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode())"
```

## 易错点与验证

| 易错点 | 如何确认假设 |
| --- | --- |
| 只解出 `sub=admin` 就断言可登录 | 用自己密钥重签一次重放，确认后端真不看签名 |
| 把 state 当 nonce 用 | 分别删除再重放：state 缺失应 400，nonce 缺失应仍签发 |
| 认为 HS256 一定可行 | 先看 alg 列表与库的 `algorithms` 参数，现代库多锁死 |
| 忽略 aud 数组 | 构造 `["other","app"]` 与 `["app","other"]` 各测一次 |
| 忽略 `email_verified` | 在 IdP 注册未验证邮箱，看 RP 是否照建账号 |
| `iss` 比较位置不对 | 改 `iss` 尾斜杠看是否仍 200，再看错误文案回显的期望值 |

## 进阶方向

- PAR（RFC 9126）/ JAR（RFC 9101）把参数篡改面收敛到 `request_uri`；DPoP（RFC 9449）与 mTLS 绑定让 token 重放失效，转向 `cnf` 缺失。
- Session Management / front-channel logout 的 `sid` 语义与登出 CSRF。
- 与 SAML 并存的「双协议同一账号」缺陷（见 `knowledge/web-auth-jwt.md`）；多租户 IdP（`tid`/`org_id`/realm）租户 claim 不校验即跨租户越权。

## 参考来源

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) — 访问于 2026-12-03
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) — 访问于 2026-12-03
- [RFC 7636: PKCE](https://www.rfc-editor.org/rfc/rfc7636) — 访问于 2026-12-03
- [RFC 9207: AS Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207) — 访问于 2026-12-03
- [RFC 9700: OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700) — 访问于 2026-12-03
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725) — 访问于 2026-12-03
- [PortSwigger: OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth) — 访问于 2026-12-03
- [OWASP Cheat Sheet: OAuth2](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) — 访问于 2026-12-03
