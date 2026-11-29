---
title: CTF Web - 竞态、缓存与 Host 头
categories: ["web"]
topics:
  - race condition
  - TOCTOU
  - cache poisoning
  - host header
  - CORS
  - request smuggling
  - session fixation
signals:
  - race
  - coupon
  - balance
  - cache
  - X-Forwarded-Host
  - Host
  - CORS
  - Transfer-Encoding
load_when: 题目有优惠券/余额/限次、CDN 缓存、密码重置、跨域配置或反向代理，需要竞态、缓存投毒、Host 注入或请求走私。
---

# CTF Web - 竞态、缓存与 Host 头

> **适用版本**: Nginx 1.18–1.26，Varnish 6–7，Cloudflare/Fastly 行为，HTTP/1.1 与 HTTP/2，Burp 2023–2024
> **最后更新**: 2026-11-28
> **覆盖**: 限次竞态、TOCTOU、单包攻击、缓存投毒/欺骗、Host 头注入、CORS 错误配置、请求走私、会话固定
> **参考**: PortSwigger Race/Cache/Host/CORS, Turbo Intruder, RFC 9110

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [竞态的本质](#竞态的本质)
  - [限次与余额竞态](#限次与余额竞态)
  - [TOCTOU 与文件竞态](#toctou-与文件竞态)
  - [单包攻击与同步](#单包攻击与同步)
  - [缓存投毒](#缓存投毒)
  - [缓存欺骗](#缓存欺骗)
  - [Host 头注入](#host-头注入)
  - [CORS 与请求走私](#cors-与请求走私)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

这类题的共同点是“**服务器状态**”：次数、余额、缓存内容、会话归属。单次请求看起来都合法，组合起来才出问题。

五分钟内做完：

1. 找“限次/限领”接口：优惠券、抽奖、转账、每日签到。
2. 找缓存：静态资源、CDN 头（`X-Cache`、`CF-Cache-Status`）、`Vary`。
3. 找 Host 使用：密码重置链接、绝对 URL 生成、`X-Forwarded-Host`。
4. 找跨域：`Access-Control-Allow-Origin` 是否反射 `Origin`。
5. 找代理：`Transfer-Encoding`/`Content-Length` 同时出现、HTTP/2 降级。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 优惠券只能用一次 | 竞态 | 并发提交同一码 |
| 余额扣减在事务外 | 竞态 | 并发转账 |
| 响应有 `X-Cache: HIT` | 缓存 | 找未 key 的头 |
| 重置链接含 Host | Host 注入 | 改 Host 收邮件 |
| `ACAO` 反射任意 Origin | CORS | 带凭据读数据 |
| 同时收 TE/CL | 请求走私 | 构造 CL.TE/TE.CL |

## 核心知识点

### 竞态的本质

竞态是“检查与使用之间状态被改变”。服务端常见模式：

```python
if user.balance >= price:      # check
    user.balance -= price      # use
    give_item(user)
```

两个请求同时通过 check，就“双花”。防御需要原子操作（数据库行锁/`UPDATE ... WHERE balance >= ?`）。

CTF 里通常把窗口做得很大（sleep、外部调用），让并发容易命中。

### 限次与余额竞态

- **优惠券**：同一码并发兑换 N 次；
- **转账**：并发转出超过余额；
- **抽奖**：并发抽多次；
- **签到**：并发领多天奖励；
- **库存**：超卖。

利用要点：**同一会话/同一资源**并发，不要用不同账号分散。用 Turbo Intruder 的 `race` 或自写多线程。

### TOCTOU 与文件竞态

文件系统层：先检查路径再打开，中间换 symlink。Web 里常见：

- 上传临时文件 → 检查 → 移动，中间替换；
- 模板/缓存文件写入 → 包含，中间改内容；
- 权限检查与读取分离。

利用：用 `inotify`/高频替换文件，或上传同名文件竞争。

### 单包攻击与同步

HTTP/1.1 的“最后字节同步”：把多个请求的最后字节放在同一 TCP 包发出，服务器几乎同时处理。Burp 的 **single-packet attack** 与 Turbo Intruder 的 `race` 模式实现。

```python
# Turbo Intruder 伪代码
engine = RequestEngine(endpoint=..., concurrentConnections=1, engine=Engine.HTTP2)
for i in range(20):
    engine.queue(request, gate='race1')
engine.openGate('race1')
```

HTTP/2 用多路复用并发更稳；HTTP/1.1 用 `Connection: keep-alive` + 同连接流水线。

### 缓存投毒

缓存键通常只含 URL，不含某些头。若响应内容受这些头影响，就能把恶意内容缓存给所有人：

- `X-Forwarded-Host`/`X-Host`/`X-Original-URL` 影响绝对 URL；
- `User-Agent`/`Accept-Language` 影响内容；
- `Cookie` 影响个性化；
- 未 key 的查询参数（`?cb=1`）。

步骤：找“响应反射某头”的页面 → 发带恶意头的请求 → 确认缓存命中（`X-Cache: HIT`）→ 受害者访问。

### 缓存欺骗

让缓存把“敏感页面”当成静态资源缓存：

```
/account/profile/evil.css
```

若缓存规则按扩展名，可能把 `/account/profile` 的内容缓存到 `/evil.css`，攻击者再读。

### Host 头注入

应用用 `Host` 生成绝对 URL（密码重置、支付回调）。注入 `Host: evil.com` 让链接指向攻击者：

```
POST /reset  Host: evil.com
→ 邮件链接 https://evil.com/reset?token=...
```

变体：`X-Forwarded-Host`、`X-Host`、`X-Original-Host`、`Forwarded`；有的代理只校验第一个 Host。

### CORS 与请求走私

**CORS 错误配置**：

- `Access-Control-Allow-Origin: <反射 Origin>` + `Allow-Credentials: true` → 任意站点带 cookie 读响应；
- `null` Origin 信任（沙箱 iframe）；
- 正则匹配不严（`evil.com` 匹配 `target.com.evil.com`）。

**请求走私**：前后端对 `Content-Length`/`Transfer-Encoding` 解析不一致，把“后半段”当成下一个请求。经典：

```
POST / HTTP/1.1
Host: target
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

CL.TE / TE.CL / TE.TE 变体；HTTP/2 降级也有新变体。CTF 里常用来绕过前端鉴权、毒化下一个用户的请求。

## 攻击链与解题流程

### Step 1：定位状态接口

列出所有“改变状态”的接口：领券、下单、转账、签到。记录校验逻辑。

### Step 2：判断能否并发

看是否“先查后改”、是否有锁、是否外部调用。单请求先跑一遍看响应。

### Step 3：构造并发

Turbo Intruder/自写脚本，同连接/单包；逐步加并发数，观察是否多领。

### Step 4：缓存/Host 面

找反射头、缓存命中；构造投毒请求，确认缓存；再让 bot/受害者访问。

### Step 5：拿 flag

多领的券/余额换 flag；投毒让 admin 执行；Host 注入收重置 token。

### Step 6：验证

多次重复确认可复现；注意服务端限速/封禁。

## 常见变体与绕过

- **数据库隔离级别**：RR 下并发仍可能双花（快照读）。
- **分布式锁失效**：锁 key 不含用户/资源。
- **缓存键含 cookie**：投毒需先固定 cookie。
- **CDN 不缓存 POST**：改用 GET + 参数。
- **Host 头被代理覆盖**：用 `X-Forwarded-Host` 或绝对 URI。
- **HTTP/2 伪头**：`:authority` 注入。

## 工具与脚本模板

```python
# 1. 简单并发（requests + 线程）
import requests, concurrent.futures
url = 'http://target/redeem'
def hit(i):
    return requests.post(url, cookies={'session': '...'}, data={'code': 'CTF'}, timeout=5).text
with concurrent.futures.ThreadPoolExecutor(30) as ex:
    print(list(ex.map(hit, range(30))))
```

```python
# 2. Turbo Intruder 单包（Burp 内）
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=1,
                           engine=Engine.HTTP2, requestsPerConnection=100)
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')
```

```bash
# 3. 缓存投毒探测
curl -s -H 'X-Forwarded-Host: evil.com' 'http://target/' | grep evil.com
curl -sI 'http://target/' | grep -i 'x-cache\|age\|cf-cache'
```

```bash
# 4. CORS 探测
curl -s -H 'Origin: https://evil.com' -I 'http://target/api/me' | grep -i 'access-control'
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 并发没效果 | 请求未同步/被限流 | 单连接/单包，降并发 |
| 只成功一次 | 有行锁 | 换接口/找无锁路径 |
| 缓存不命中 | 键含 cookie/参数 | 固定 cookie，去掉变化参数 |
| 投毒被覆盖 | 缓存时间短 | 快速访问/延长 TTL |
| Host 不生效 | 代理重写 | 换头/绝对 URI |
| CORS 无凭据 | 未带 cookie | 加 `credentials: include` |

验证：同一 payload 重复 3 次仍成功；缓存投毒要看到 `HIT` 且内容被改。

## 进阶方向

- HTTP/2 请求走私新变体。
- 缓存键注入（`?x=1;.css`）。
- 数据库隔离级别与双花。
- 分布式系统时钟/幂等键绕过。
- 与 XSS/CSRF 组合。

## 参考来源

- [PortSwigger Race Conditions](https://portswigger.net/web-security/race-conditions) — 访问于 2026-11-28
- [PortSwigger Web Cache Poisoning](https://portswigger.net/web-security/web-cache-poisoning) — 访问于 2026-11-28
- [PortSwigger Host Header](https://portswigger.net/web-security/host-header) — 访问于 2026-11-28
- [PortSwigger CORS](https://portswigger.net/web-security/cors) — 访问于 2026-11-28
- [Turbo Intruder](https://github.com/PortSwigger/turbo-intruder) — 访问于 2026-11-28
- [单包攻击研究](https://portswigger.net/research/smashing-the-state-machine) — 访问于 2026-11-28
- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) — 访问于 2026-11-28
- [smuggler](https://github.com/defparam/smuggler) — 访问于 2026-11-28
