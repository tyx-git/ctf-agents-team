---
title: CTF Web - 合法托管滥用
categories: ["web"]
topics: ["合法托管", "C2 承载", "Cloudflare Workers", "对象存储", "域名证书一致性"]
signals: ["业务域名解析到 Cloudflare/AWS/GCP 托管段且不在资产清单内", "请求 Host 与 SNI 一致但证书为托管商通配证书", "响应头出现 cf-worker、x-amz-cf-id、x-goog-generation 或 server: cloudflare", "会话中出现 workers.dev、pages.dev、r2.dev、githubusercontent.com 等平台域", "平台侧访问日志有记录而企业出站代理无对应记录", "Worker 脚本版本部署时间与业务发布节奏不符", "对象存储 GET 使用 X-Amz-Signature 等 presigned 查询参数", "TLS JA4 指纹与 UA 声称的浏览器不一致"]
load_when: "当需要把 C2 或投递落地放在完全合法的托管平台上，或需要判断某段回连流量是否借道合法托管时加载。"
---

# CTF Web - 合法托管滥用

> **适用版本**：Cloudflare Workers/Pages、GitHub raw/Gist、AWS S3、Azure Blob、Google Cloud Storage 等现行服务；各平台策略与日志能力以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：用合法托管平台承载 C2 的域名/证书一致性、平台日志归属、出站分类与残留取证。
> **参考**：Cloudflare Workers 与 IP 段文档、AWS S3 Presigned URL、GitHub REST 文档、RFC 8446、RFC 9110。
> **边界**：与 `knowledge/web-waf-bypass-cloud-vendor.md` 的分工：该文讲云 WAF 厂商的判定面，本文讲「用合法托管平台承载 C2」的域名/证书一致性与平台日志归属。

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

1. **IP 归属与资产清单不符**：域名解析到 Cloudflare、AWS CloudFront、Google Front End 的地址段，但该域名不在企业资产台账里。合法托管滥用的第一特征不是「可疑 IP」，而是「合理 IP 上的不合理域名」。
2. **证书是托管商通配证书**：`*.workers.dev`、`*.pages.dev`、`*.amazonaws.com`、`*.googleusercontent.com` 的证书由平台统一签发，Subject 与业务域名无关。看到「业务域名 + 平台通配证书」的组合，基本可以确定是托管滥用。
3. **平台响应头泄漏**：`cf-worker`、`x-amz-cf-id`、`x-amz-request-id`、`x-goog-generation`、`server: cloudflare`、`x-served-by: cache-*` 这些头会暴露承载平台。攻击者可以删部分头，但平台注入的头往往删不干净。
4. **平台域出现在业务会话**：正常业务不会在运行时访问 `workers.dev`、`pages.dev`、`r2.dev`、`raw.githubusercontent.com`、`gist.githubusercontent.com`。这些域出现在 DNS 查询或 TLS SNI 里就是强信号。
5. **日志归属矛盾**：平台侧访问日志有请求记录，但企业出站代理/防火墙没有对应记录。说明流量走了未受监控的路径（例如终端直连、DoH 解析后直连）。
6. **部署时间与业务节奏不符**：Worker 脚本、Pages 项目、S3 对象的创建/修改时间落在深夜或周末，且与业务发布窗口不重合。平台审计日志里的 `created_on`、`modified_on` 是可查的。
7. **presigned URL 特征**：对象存储 GET 请求携带 `X-Amz-Algorithm`、`X-Amz-Credential`、`X-Amz-Signature`、`X-Amz-Expires` 等查询参数。正常业务也可能用 presigned URL，但短有效期 + 高频轮换 + 非业务 Bucket 的组合可疑。
8. **TLS 指纹不匹配**：UA 声称 Chrome，但 JA4 指纹是 Go/Python 默认栈（cipher suite 顺序、extension 集合不同）。托管平台不改变客户端 TLS 栈，这一层伪装不了。

## 核心知识点

### 四类合法托管载体

| 载体 | 典型域 | 滥用方式 | 平台日志 |
| --- | --- | --- | --- |
| Serverless 边缘函数 | `*.workers.dev`、`*.pages.dev`、Vercel/Deno | 部署一个回显/转发函数，按路径分发 | Workers Logs、Analytics、部署历史 |
| 代码托管 raw | `raw.githubusercontent.com`、`gist.githubusercontent.com` | 把配置/载荷放在公开仓库或 Gist，raw 链接直接取 | GitHub 审计日志、仓库 commit 历史 |
| 对象存储 | `*.s3.amazonaws.com`、`*.blob.core.windows.net`、`storage.googleapis.com` | 放静态文件或用 presigned URL 上传/下载 | S3 Access Logs、CloudTrail、Azure 诊断日志 |
| 边缘/CDN 平台 | Cloudflare、Fastly、Akamai | 反代到源站或直接返回内容 | 平台分析、WAF 日志、缓存日志 |

这四类的共同点：**域名信誉极高、证书合法、IP 属于大厂段、平台本身不恶意**。传统「恶意域名情报」在这里完全失效，检测必须回到「这个域名/这个账号是不是你的资产」和「平台日志与业务日志是否对得上」。

### 域名、SNI 与证书的一致性（为什么域前置已失效）

域前置（domain fronting）曾经是绕过 SNI 审查的经典手法：TLS SNI 用一个无害域名，HTTP Host 用另一个域名，CDN 按 Host 路由。2018 年前后，Cloudflare、Google、AWS 相继禁止 Host/SNI 不一致的请求，域前置基本失效。

合法托管滥用不需要域前置，因为它直接使用托管平台自己的域名或用户自己的自定义域：

- **用平台子域**：`xxx.workers.dev`，证书是 `*.workers.dev`，SNI 与 Host 完全一致，没有任何矛盾。缺点是平台子域可能被企业列为「新注册/动态域名」类别。
- **绑自定义域**：把自己的域名 CNAME 到平台，平台自动签发证书。SNI、Host、证书三者一致，看起来就是正常站点。缺点是域名注册信息（WHOIS、注册时间、DNS 服务商）会暴露。
- **用平台 IP 直连**：直接把域名解析到平台 anycast IP，绕过 DNS 层分类；但证书校验仍需正确 SNI，否则握手失败。

所以「SNI/证书/Host 全一致」是这条路的核心优势，也是它比域前置更稳定的原因。检测方不能靠「不一致」发现它，只能靠「资产归属」和「平台日志」。

### 平台侧日志与归属取证

每个平台都留有日志，关键是知道去哪找：

- **Cloudflare Workers**：Dashboard → Workers & Pages → 选中脚本 → Logs（实时）与 Metrics；部署历史有版本号、部署时间、部署者。Workers Logs 保留期按套餐不同，免费版短、付费版长。
- **Cloudflare 账户审计**：Audit Logs 记录 `workers.script.create`、`workers.script.update`、`workers.route.create` 等动作，含操作者 IP 与时间。
- **GitHub**：仓库的 commit 历史、Gist 的 revision 历史、组织 Audit Log 的 `git.clone`/`git.fetch` 事件。公开仓库的 raw 访问不计入仓库流量图，但 CDN 侧有边缘日志。
- **AWS S3**：Bucket 的 Server Access Logging（需手动开启）、CloudTrail 的 `GetObject` 数据事件（需开启数据事件）、GuardDuty 的异常访问发现。
- **Azure Blob**：存储账户诊断设置里的 `StorageRead`/`StorageWrite`，以及 Entra ID 登录日志。

CTF 取证题如果给的是平台日志导出，优先看「创建者/部署者」与「访问来源 IP」，而不是只看请求内容。

### 出站过滤与分类

企业出站过滤通常分三层：

1. **DNS 层**：按域名分类（新注册、动态 DNS、平台子域）。`workers.dev` 这类共享子域常被整体归类为「未分类/代理规避」，可以直接封。
2. **IP/ASN 层**：按 ASN 封禁会误伤大量正常业务（Cloudflare 承载了半个互联网），所以一般只做告警不做阻断。
3. **TLS 层**：按 SNI 与 JA4 指纹分类。SNI 是明文的（TLS 1.3 的 ECH 除外），可以按域名策略；JA4 能识别客户端栈。

合法托管滥用要过这三层，最弱的一环通常是 DNS 分类：自定义域 + 正常注册信息可以过；平台子域反而容易被整类封。所以进阶用法是「自定义域 + 平台托管」，而不是直接 `workers.dev`。

### 检测：IP 段、响应头、部署元数据

三条独立证据链：

- **网络侧**：DNS 解析结果是否落在已知托管段；TLS 证书的 Issuer/Subject 是否是平台通配；响应头是否含平台注入字段。
- **平台侧**：域名/账号在平台上是否有对应项目；部署时间、部署者、版本号是否与业务变更单匹配。
- **终端侧**：发起连接的进程、命令行、父进程；是否使用 DoH 绕过 DNS 监控；是否直连 IP。

三条里任意两条对上，基本可以定性。只有一条时（例如 IP 在 Cloudflare 段）不足以判定，因为大量正常业务也托管在 Cloudflare。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入/生效时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| Cloudflare Workers 承载 | 2017 起 | 账号可注册、域名可绑 | 可用 |
| Pages/边缘函数 | 2020 起 | 同上 | 可用 |
| GitHub raw / Gist | 长期 | 公开仓库/公开 Gist | 可用，受速率限制 |
| S3 presigned URL | 长期 | 有 AWS 凭证签发 | 可用，注意有效期上限 |
| Azure Blob SAS | 长期 | 有存储账户密钥或用户委托密钥 | 可用 |
| 域前置（domain fronting） | 2015–2018 流行 | CDN 允许 Host/SNI 不一致 | 已失效，主流 CDN 拒绝 |
| 平台子域直连 | 长期 | 企业未整类封禁 | 条件可用，易被 DNS 分类拦截 |
| 自定义域 + 平台托管 | 长期 | 域名注册信息可信 | 可用，当前主流 |
| ECH（Encrypted Client Hello） | TLS 1.3 扩展 | 客户端与服务端同时支持 | 条件可用，覆盖率有限，以版本窗口为准 |

## 攻击链与解题流程

### Step 1：选定托管面与命名策略

**目的**：在「平台子域」与「自定义域」之间做取舍，确定域名、路径与回退方案。

**命令**：

```bash
# 查域名注册信息与 DNS 服务商，判断自定义域是否可信
whois example-cdn.com | grep -Ei 'creation|registrar|name server'
dig +short example-cdn.com A
dig +short example-cdn.com NS
```

```bash
# 枚举平台子域的解析与证书，确认是否可直连
for h in demo.workers.dev demo.pages.dev; do
  echo "== $h"; dig +short "$h" A | head -3
  echo | openssl s_client -connect "$h:443" -servername "$h" 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates
done
```

**失败分支**：自定义域 WHOIS 显示刚注册（< 30 天）→ 换老域名或改用平台子域；平台子域被企业 DNS 分类拦截 → 换自定义域；目标只允许白名单域 → 放弃该路径，改用业务域下的开放重定向/SSRF 做跳板。

### Step 2：部署最小回显服务

**目的**：在平台上放一个只做请求转发/回显的最小函数，验证端到端可达。

**命令**：

```javascript
// Cloudflare Worker 最小骨架：仅演示路由与响应，不含任何外传逻辑
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true, ts: Date.now() }), {
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
    return new Response("not found", { status: 404 });
  },
};
```

```bash
# 部署并记录版本号（wrangler 3.x/4.x 命令基本一致，以本地版本为准）
npx wrangler deploy --name demo-edge --compatibility-date 2026-01-01
npx wrangler deployments list --name demo-edge
```

**失败分支**：部署被平台风控拒绝 → 换账号/换平台；`workers.dev` 子域被占用 → 换名称或绑自定义域；免费版请求配额不足 → 降低心跳频率或换 Pages Functions。

**残留证据/检测点**：平台部署历史中的脚本名、版本号、部署者 IP；`cf-worker` 响应头；Worker 代码里的路由字符串。

### Step 3：域名与证书对齐

**目的**：让 SNI、Host、证书三者一致，避免被「不一致」规则命中。

**命令**：

```bash
# 校验证书链与 SAN 是否覆盖目标域名
openssl s_client -connect cdn.example.com:443 -servername cdn.example.com -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName
```

```bash
# 对比 DNS 解析与证书签发者，确认是否落在托管平台
dig +short cdn.example.com
curl -sSI https://cdn.example.com/health | tr -d '\r' | \
  grep -Ei 'server|cf-ray|x-amz-cf-id|x-goog|via|x-cache'
```

**失败分支**：证书未覆盖 → 检查 CNAME 是否生效、平台是否完成签发（通常需几分钟到几小时）；SNI 与 Host 不一致导致 421 → 统一两者；企业中间人代理替换证书 → 说明出站被解密，此路径暴露。

**残留证据/检测点**：证书 Issuer 为平台 CA、Subject 为通配域；DNS CNAME 指向平台；响应头的 `cf-ray`/`x-amz-cf-id` 与业务其他域名不一致。

### Step 4：客户端解析与失败回退

**目的**：确保客户端能稳定解析到托管平台，并在 DNS 被污染/拦截时回退。

**命令**：

```python
# 仅演示解析与健康检查，不含外传逻辑
import json, socket, urllib.request

def resolve(host: str) -> list[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})

def health(host: str) -> dict:
    with urllib.request.urlopen(f"https://{host}/health", timeout=5) as r:
        return {"status": r.status, "body": json.loads(r.read())}

print(resolve("cdn.example.com"))
print(health("cdn.example.com"))
```

**失败分支**：解析被污染 → 改用 DoH（`https://1.1.1.1/dns-query`）或备用域名；平台 IP 被封锁 → 换平台或换 anycast 段；健康检查 403 → 检查平台防火墙规则与自定义域绑定。

**残留证据/检测点**：终端 DNS 查询记录中出现平台子域；TLS 握手目标域与业务域名清单不符；健康检查请求的 UA/指纹与业务客户端不一致。

### Step 5：平台日志与残留核查

**目的**：确认平台侧日志的可见范围，评估取证暴露面。

**命令**：

```bash
# Cloudflare：查看近期部署与路由（需已登录 wrangler）
npx wrangler deployments list --name demo-edge
npx wrangler routes list --zone example.com 2>/dev/null || true
```

```bash
# 对象存储：检查 Bucket 是否开启访问日志（只读查询）
aws s3api get-bucket-logging --bucket example-bucket 2>/dev/null || echo "logging not enabled"
aws s3api get-bucket-policy --bucket example-bucket 2>/dev/null | jq '.Policy' 2>/dev/null || true
```

**失败分支**：无权限查看平台日志 → 用响应头与 DNS 反推；Bucket 未开日志 → 平台侧无记录，但 CloudTrail 数据事件可能仍有；部署历史被删 → 平台审计日志通常独立保留，查 Audit Logs。

## 常见变体与绕过

1. **Cloudflare Workers 自定义域**：把脚本绑到自己的域名，SNI/Host/证书全一致，平台头保留 `cf-ray`。最主流、最稳定。
2. **Cloudflare Pages Functions**：与 Workers 同源但走 Pages 项目，部署在 `*.pages.dev` 或自定义域；日志在 Pages 项目下。
3. **GitHub raw 配置托管**：把配置/域名列表放在公开仓库，客户端从 `raw.githubusercontent.com` 拉取。优点是零成本、域名信誉高；缺点是内容公开、可被平台删除。
4. **GitHub Gist API**：用 Gist 存配置，通过 API 读取（可私有 Gist + token）。优点是版本历史完整、可回滚；缺点是 API 速率限制 60 次/小时（未认证）。
5. **S3 presigned URL**：用短期签名 URL 做上传/下载，避免暴露长期凭证。优点是权限最小化；缺点是 URL 泄露即失效窗口内可用。
6. **Azure Blob SAS**：与 S3 presigned 类似，支持账户级、容器级、Blob 级 SAS；用户委托 SAS 不依赖账户密钥，更安全。
7. **GCS signed URL**：V4 签名，支持最长 7 天有效期；适合大文件分发，不适合高频小请求。
8. **Deno Deploy / Vercel Edge**：与 Workers 同类，区域与日志能力不同；部分平台对免费账号有域名限制。
9. **域前置（历史）**：2018 年后主流 CDN 拒绝 Host/SNI 不一致，已失效；仍有人用「SNI 与 Host 同域但 CDN 回源到不同源站」的变体，本质是 CDN 配置滥用，不是域前置。
10. **多平台轮换**：同一套客户端按地域/时间切换不同平台，单平台流量降低；缺点是配置分发与一致性维护成本高。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| wrangler | Workers/Pages 部署与日志 | `wrangler deploy`、`wrangler deployments list` |
| dig | DNS 解析与 CNAME 链 | `dig +short host A`、`dig host CNAME` |
| whois | 域名注册信息 | `whois domain \| grep -i creation` |
| openssl s_client | 证书链与 SAN 检查 | `-servername` 必须与目标一致 |
| curl | 响应头与健康检查 | `-sSI`、`-w '%{remote_ip}'` |
| jq | 平台 API 输出解析 | `jq '.result[].name'` |
| AWS CLI | S3 配置与日志查询 | `aws s3api get-bucket-logging` |
| gcloud | GCS 签名 URL/日志 | `gcloud storage buckets describe` |
| gh | GitHub 仓库/Gist 审计 | `gh api /repos/{owner}/{repo}/commits` |
| tcpdump | 出站连接抓包 | `-n host <platform-ip>` |
| Zeek | TLS/DNS 日志关联 | `ssl.log` 的 `server_name` 与 `ja3` |
| RITA | 出站信标分析 | 按目标域聚合连接间隔 |

只读检测脚本（核验证书与托管段归属，不发任何业务请求）：

```python
#!/usr/bin/env python3
# 只读核查：解析域名 -> 查证书 -> 标记平台归属（示例用公开段列表）
import ipaddress, socket, ssl, sys
from datetime import datetime

PLATFORM_HINTS = ("cloudflare", "amazon", "google", "microsoft", "fastly", "akamai")

def cert_info(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
            return {
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "not_after": cert.get("notAfter"),
                "sans": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"],
            }

def main(host):
    print("host:", host)
    for fam, _, _, _, sa in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
        ip = sa[0]
        print("  ip:", ip)
    info = cert_info(host)
    issuer = " ".join(info["issuer"].values()).lower()
    print("  issuer:", info["issuer"])
    print("  sans:", info["sans"][:5])
    print("  platform_hint:", [p for p in PLATFORM_HINTS if p in issuer] or "unknown")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "example.com")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 修正 |
| --- | --- | --- | --- |
| 把平台 IP 当恶意 IP | 大量正常业务误报 | 查 IP 归属 ASN 与平台段列表 | 只对「非资产域名 + 平台段」组合告警 |
| 忽略证书通配 | 认为证书合法即安全 | 看证书 Subject 是否为平台通配 | 结合资产清单判断 |
| 平台子域被整类封 | 请求 403/DNS 无解析 | 换自定义域测试 | 改用自定义域 + CNAME |
| 域前置仍可用 | 以为能绕过 SNI 审查 | 实测 Host/SNI 不一致返回 421 | 放弃域前置，改用自定义域 |
| presigned URL 过期 | 下载 403 | 查 `X-Amz-Expires` 与签发时间 | 缩短有效期或重新签发 |
| 忽略平台日志 | 以为删了本地日志就无痕 | 查 Workers Logs/Audit Logs/CloudTrail | 平台日志独立保留，需评估暴露 |
| Worker 版本可追溯 | 部署历史含旧版本代码 | `wrangler deployments list` | 上线前清理测试版本 |
| JA4 不匹配 | UA 是 Chrome 但指纹是 Go | 用 JA4 工具比对 | 对齐客户端 TLS 栈 |

## 进阶方向

1. **自定义域 + 多平台 CNAME 轮换**：同一域名按地域解析到不同平台，单平台流量分散；难点是证书签发与 DNS TTL 控制。
2. **平台内网转发**：用 Worker 的 Service Binding 或平台内部网络把请求转发到源站，减少外部可见的第三跳；日志会留在平台侧。
3. **对象存储分片与加密**：把配置/载荷切片存多个 Bucket，客户端按索引拉取；优点是单对象无意义，缺点是请求数增加。
4. **平台审计日志对抗**：研究各平台日志保留期与删除语义，评估「删项目」是否真的删日志；结论因平台而异，必须以版本窗口为准。
5. **与合法 SaaS API 混流**：把数据编码进 Slack/Notion/Google Docs 等 SaaS 的 API 调用，域名与证书完全合法；检测只能靠 SaaS 审计日志与数据防泄漏（DLP）。

## 参考来源

- [Cloudflare Workers documentation](https://developers.cloudflare.com/workers/)（访问于 2026-12-14）
- [Cloudflare IP ranges](https://www.cloudflare.com/ips/)（访问于 2026-12-14）
- [Cloudflare Workers: Logs](https://developers.cloudflare.com/workers/observability/logs/)（访问于 2026-12-14）
- [AWS: Sharing objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)（访问于 2026-12-14）
- [Azure: Grant limited access to data with shared access signatures](https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview)（访问于 2026-12-14）
- [GitHub REST API documentation](https://docs.github.com/en/rest)（访问于 2026-12-14）
- [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)（访问于 2026-12-14）
- [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
