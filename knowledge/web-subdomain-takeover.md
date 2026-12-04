---
title: CTF Web - 子域接管与悬空 DNS
categories: ["web"]
topics:
  - 悬空 CNAME 与已释放 SaaS 资源
  - NS 委派接管与悬空 A 记录
  - 云服务未占用响应指纹表
  - 接管后的会话与 OAuth 影响面
  - 子域枚举与自动化检测
signals:
  - subdomain takeover
  - dangling cname
  - "there isn't a github pages site here"
  - "no such app"
  - "the specified bucket does not exist"
  - nxdomain
  - "*.example.com"
  - dns delegation
load_when: 目标域名存在指向第三方 SaaS 的 CNAME 且返回未占用错误页，需要判定能否接管并评估 Cookie/OAuth/CORS 影响时加载。
---
# 子域接管与悬空 DNS

> **适用版本**: BIND 9 / Unbound 1.19+、AWS S3、Azure App Service、GitHub Pages、Heroku、Vercel、Netlify；工具 subfinder v2 / dnsx / subzy / subjack
> **最后更新**: 2026-12-04
> **覆盖**: 悬空 CNAME 判定、NS 委派接管、悬空 A 记录、云服务指纹表、影响面（Cookie/OAuth/CORS/邮件）、CTF 题型与授权边界
> **参考**: 见文末「参考来源」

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

### 第一信号

- 子域返回第三方 SaaS 的"未占用"页而非目标自己的 404：`There isn't a GitHub Pages site here.`、`No such app`、`The specified bucket does not exist`、`DEPLOYMENT_NOT_FOUND`。
- CNAME 指向 `*.s3.amazonaws.com`、`*.herokuapp.com`、`*.vercel.app`、`*.netlify.app`、`*.azurewebsites.net`、`*.github.io` 等。
- CNAME 目标本身 NXDOMAIN（连 SaaS 端都没有该名字）但 CNAME 记录还在——悬空但仍可见。
- 某子域 502/503 且 `Server` 是云厂商（`AmazonS3`、`cloudflare`、`GitHub.com`）；或证书主体是 SaaS 默认域名。
- NS 指向已过期/可注册的第三方 DNS 商，且该 zone 无人维护。

### 5 分钟检查清单

```bash
subfinder -d example.com -all -silent | tee subs.txt                      # 1) 子域清单
dnsx -l subs.txt -cname -resp -silent | tee cname.txt                     # 2) 保留 CNAME
while read -r c; do                                                      # 3) 找悬空
  h=$(echo "$c" | awk '{print $NF}' | sed 's/\.$//')
  nslookup "$h" >/dev/null 2>&1 || echo "DANGLING: $c"
done < cname.txt
for h in $(cat subs.txt); do                                             # 4) 抓未占用指纹
  curl -s -m 6 -o /tmp/p.html -w "$h %{http_code}\n" "http://$h/"
  grep -aoiE "there isn't a github pages site here|no such app|specified bucket does not exist|deployment_not_found|not found - request id" /tmp/p.html
done
nslookup -type=NS sub.example.com 8.8.8.8                                 # 5) NS 委派是否还活着
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| CNAME 指向 SaaS 但目标 NXDOMAIN | 悬空 CNAME，**可尝试注册同名资源接管** |
| CNAME 正常解析且 SaaS 返回 404 未占用页 | 资源已释放，指纹匹配即可接管 |
| CNAME 指向 SaaS 且返回 200 正常内容 | 资源有主，不可动（授权边界） |
| 子域 A 记录指向弹性 IP 段且无响应 | 悬空 A 记录，通常不可行（**需实测**） |
| NS 指向已停运的 DNS 商 | NS 委派接管，可注册同名 NS 控制整区 |
| 403 且 `Server: AmazonS3`，或 200 但是 SaaS 注册页 | 均不代表悬空（bucket 非公开 / 仅默认页） |

## 核心知识点

### 1. 悬空是怎么形成的

业务上云 → DNS 加 `shop.example.com CNAME example.myshopify.com` → 营销活动结束，SaaS 侧删站点但 DNS 记录忘删 → 记录仍指向"现在没人占用的名字" → 任何人在同一 SaaS 注册出同名资源，`shop.example.com` 就解析到他的内容。

关键：**接管的是 SaaS 账户下的资源标识，不是 DNS 记录本身**。能否接管取决于该 SaaS 是否允许自助创建同名资源、是否校验域名归属；厂商陆续加了 TXT 预验证，使一批老服务从"易接管"降级为 edge case。标识三类来源：全局唯一子域（`xxx.herokuapp.com`）、bucket/容器名（`xxx.s3.amazonaws.com`）、平台分配会回收的 ID（`xxx.cloudfront.net`）。

### 2. 检测流程：枚举 → CNAME 链 → 未占用判定

1. **枚举**：证书透明日志（crt.sh）、被动 DNS、爆破字典、JS 硬编码域名。CTF 通常直接给清单。
2. **链展开**：`a.example.com → b.cdn.net → c.s3.amazonaws.com` 必须走完整条链，判定在**最后一跳**做。
3. **未占用判定**：请求最后一跳（HTTP/HTTPS 各一次），比对响应体/状态码是否命中 SaaS 的"不存在"指纹。只靠 `nslookup` 报 NXDOMAIN 不够——很多 SaaS 子域是泛解析。

判定三态：**Vulnerable**（可自助注册同名）、**Edge case**（需旧账号/特定区域/先删验证 TXT）、**Not vulnerable**（已强制域名验证）。

### 3. 云服务"未占用"响应指纹表

对应 can-i-take-over-xyz 的 fingerprints.json 归类（76 条中 36 条标 Vulnerable）：

| 服务 | CNAME 目标特征 | 未占用响应 | 当前状态 |
| --- | --- | --- | --- |
| AWS S3 | `s3.amazonaws.com` | `The specified bucket does not exist` / `NoSuchBucket` | Vulnerable（名字全局唯一） |
| AWS Elastic Beanstalk | `*.elasticbeanstalk.com` | 目标 NXDOMAIN | Vulnerable |
| Microsoft Azure | `cloudapp.net`、`azurewebsites.net`、`blob.core.windows.net` | 目标 NXDOMAIN | Vulnerable（需抢注同名资源） |
| Bitbucket | `bitbucket.io` | `Repository not found` | Vulnerable |
| Ngrok | `ngrok.io` | `Tunnel *.ngrok.io not found` | Vulnerable |
| Pantheon / Surge.sh | `pantheonsite.io` / `surge.sh` | `unknown site!` / `project not found` | Vulnerable |
| WordPress.com | `wordpress.com` | `Do you want to register *.wordpress.com?` | Vulnerable |
| Ghost / Read the Docs / JetBrains | `ghost.io` / `readthedocs.io` / `youtrack.cloud` | 未占用提示页 | Vulnerable |
| Cargo / Discourse / Gemfury / Help Scout | `cargocollective.com` / `trydiscourse.com` / `furyns.com` / `helpscoutdocs.com` | `404 Not Found` / NXDOMAIN | Vulnerable |
| GitHub Pages / Heroku | `github.io` / `herokuapp.com` | `There isn't a GitHub Pages site here.` / `No such app` | Edge case |
| Netlify / Vercel / Shopify | `netlify.app` / `vercel.app` / `myshopify.com` | `Not Found - Request ID:` / `DEPLOYMENT_NOT_FOUND` / `Sorry, this shop is currently unavailable.` | Edge case |

要点：**状态会变**，报告须注明查询日与来源版本；"Not Found" 在 Netlify 与泛泛 404 中含义不同，必须带 `Request ID` 等区分串才算命中。

### 4. NS 委派接管与悬空 A 记录

**NS 委派接管**：`sub.example.com` 的 NS 指向 `ns1.olddns.com`，而该 DNS 商已停运或 zone 无人维护。若攻击者能注册 `olddns.com`（或接管那个 DNS 账户），就能为 `sub.example.com` 添加任意记录——影响面**大于单条 CNAME**。判定：`nslookup -type=NS sub.example.com` 后查 NS 主机域的注册状态。

**悬空 A 记录**：`sub.example.com A 203.0.113.10` 曾属某云弹性 IP，退租后 IP 回池。新租到同一 IP 理论上即可接管，实践中概率极低（分配随机化），列为 edge case。**仅推测**：部分云厂商分配策略仍可能复用，需实测。

### 5. 接管后的影响面

- **Cookie 域共享**：父域 `Domain=example.com` 的 Cookie 会发给被接管子域，`document.cookie`（非 `HttpOnly`）即拿到主站会话。
- **OAuth redirect_uri 白名单**：`redirect_uri=https://sub.example.com/cb` 若在白名单内，攻击者用自己的页面接走 `code` 完成账号接管——最高价值用点。
- **CORS `*.example.com`**：`Access-Control-Allow-Origin` 用通配子域校验时，被接管子域可携凭证读主站 API。
- **邮件 SPF / DMARC**：`include:`/`a:` 指向被接管子域后可伪造发信；`p=none` 时更严重。
- **CSP**：主站 CSP 写 `script-src *.example.com` 时可在被接管子域托管脚本。

## 攻击链与解题流程

### Step 1：收齐子域与 DNS 记录

```bash
subfinder -d example.com -all -silent > subs.txt
dnsx -l subs.txt -a -cname -resp -silent > dns.txt
grep -i cname dns.txt | tee cname.txt
```

CTF 场景通常只给 3–10 个子域，也可手写 `subs.txt` 后 `dnsx` 批量。

### Step 2：展开 CNAME 链到最后一跳

```bash
h=sub.example.com
for i in $(seq 1 6); do                       # 逐跳展开到不再返回 CNAME
  c=$(nslookup -type=CNAME "$h" 8.8.8.8 | awk -F'= ' '/canonical name/{print $2}' | tr -d '.')
  [ -z "$c" ] && break
  echo "$h -> $c"; h=$c
done
```

最后一跳才是判定对象。**需实测**：Python `socket.getaddrinfo` 只返回 A 记录不暴露 CNAME，纯 Python 需用 `dnspython`（本机未装）。

### Step 3：判定未占用（HTTP 与 HTTPS 各一次）

```bash
for h in $(cat subs.txt); do
  for scheme in http https; do
    code=$(curl -sk -m 8 -o /tmp/b -w '%{http_code}' "$scheme://$h/")
    fp=$(grep -aoiE "no such app|specified bucket does not exist|deployment_not_found|project not found|not found - request id" /tmp/b | head -1)
    echo "$h $scheme $code ${fp:-no-fingerprint}"
  done
done
```

命中指纹后须再确认三件事：该 SaaS 是否允许自助创建同名资源、是否要求 TXT 预验证、该名字当前是否真未被占用。

### Step 4：确认可接管（CTF 常在模拟环境提供控制台）

```bash
# 以 S3 为例：bucket 名全局唯一，NoSuchBucket 表示该名字未被占用
curl -s https://ctf-bucket-name.s3.amazonaws.com/ | head -5
```

**边界**：真实授权测试到此步即停止并写报告，不要注册资源占用他人品牌；CTF 允许在赛方范围内创建。

### Step 5：证明接管（拿 flag）

```bash
curl -s "http://sub.example.com/proof.txt"        # 赛方控制台建同名资源后放探测文件
curl -s "http://sub.example.com/" | grep -o 'flag{[^}]*}'
```

CTF 常见变形：flag 就在原 SaaS 残留对象里（如仍可读的 S3 对象），此时只需 `curl` 取值，不必真正接管。

### Step 6：评估影响面（真实报告必写）

```bash
curl -sI http://www.example.com/ | grep -i '^set-cookie'          # Cookie 的 Domain 属性
curl -sI http://api.example.com/ -H 'Origin: https://sub.example.com' | grep -i 'access-control'
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://idp.example.com/oauth/authorize?client_id=demo&redirect_uri=https://sub.example.com/cb&response_type=code"
```

## 常见变体与绕过

- **多层 CNAME**：`a.example.com → b.cdn.net → c.s3.amazonaws.com`，只看第一跳会误判。
- **泛解析干扰**：`*.example.com` 指向同一 IP 会让不存在的子域返回 200，判定要以内容指纹为准。
- **SaaS 默认页伪装**：未占用页可能返回 200 且带品牌页，需比对特定文案（如 Shopify 的 `Sorry, this shop is currently unavailable.`）。
- **TXT 预验证的假象**：仍有 `_github-pages-challenge-xxx` TXT 不代表可接管，反说明厂商在做归属校验。
- **NS 委派绕过 CNAME 检查**：只扫 CNAME 会漏 NS 接管，要把 `-ns` 纳入枚举。
- **CDN 回源差异**：未占用页可能是 CDN 缓存的历史响应，加随机 query 破缓存再验。
- **通配证书**：`*.example.com` 覆盖所有一级子域，接管后 HTTPS 直接可用。
- **多级子域**：`a.b.example.com` 的记录常被漏枚举。

## 工具与脚本模板

批量悬空检测（仅 requests + nslookup，无需 subjack）：

```python
import subprocess, sys, requests
requests.packages.urllib3.disable_warnings()

FINGERPRINTS = {
    "there isn't a github pages site here": "GitHub Pages(edge)",
    "no such app": "Heroku(edge)",
    "specified bucket does not exist": "AWS S3",
    "deployment_not_found": "Vercel(edge)",
    "project not found": "Surge.sh",
    "repository not found": "Bitbucket",
    "404 error unknown site": "Pantheon",
    "not found - request id": "Netlify(edge)",
    "this shop is currently unavailable": "Shopify(edge)",
    "tunnel": "Ngrok",
}

def cname_of(host):
    try:
        out = subprocess.run(["nslookup", "-type=CNAME", host],
                             capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            if "canonical name" in line.lower():
                return line.split("=")[-1].strip().rstrip(".")
    except Exception:
        pass
    return None

def probe(host):
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}/", timeout=8,
                             verify=False, allow_redirects=True)
        except Exception:
            continue
        body = r.text.lower()
        hit = next((n for fp, n in FINGERPRINTS.items() if fp in body), "no-fingerprint")
        return scheme, r.status_code, hit
    return None, None, "unreachable"

for host in [l.strip() for l in open(sys.argv[1]) if l.strip()]:
    scheme, code, verdict = probe(host)
    print(f"{host:40} cname={cname_of(host) or '-':35} {scheme}={code} {verdict}")
```

`verify=False` 只为让 CTF 自签证书目标能跑；真实目标改回 `verify=True` 以免掩盖证书异常。

子域枚举补充（证书透明日志）：`curl -s 'https://crt.sh/?q=%25.example.com&output=json' | python -c "import json,sys;[print(n) for e in json.load(sys.stdin) for n in e['name_value'].split()]" | sort -u > subs.txt`

## 易错点与验证

| 易错点 | 如何确认假设 |
| --- | --- |
| 见 NXDOMAIN 就判定悬空 | 必须展开完整 CNAME 链再看最后一跳 |
| 把泛解析当可接管 | 加随机子域（`random123.example.com`）看是否同样 200 |
| 只看状态码不看内容 | 未占用页常返回 200；必须匹配 SaaS 专属文案 |
| 用单一 "Not Found" 判定 | 需 `Request ID`、`DEPLOYMENT_NOT_FOUND` 等区分串 |
| 认为老漏洞永久有效 | 指纹状态会变（36/76 Vulnerable），须注明查询日与来源版本 |
| 忽略 CDN 缓存 | 加 `?t=<rand>` 破缓存再验，或直连源站 |
| 忘查 NS 记录 | 只扫 CNAME 会漏 NS 委派接管；`nslookup -type=NS` 必查 |
| 直接注册他人品牌资源 | 真实授权测试到"判定为可接管"即止，注册属越界 |

## 进阶方向

- **OAuth 链**：被接管子域 + `redirect_uri` 白名单 = 账号接管，配合 `state` 缺失可完整利用（见 knowledge/web-oauth-oidc.md）。
- **CORS 链**：`*.example.com` 通配校验 + 凭证 Cookie，可跨域读敏感 API。
- **邮件链**：SPF `include:` 指向被接管子域，可伪造发信并绕 DMARC 对齐。
- **ACME 证书**：被接管子域可用 HTTP-01 申请合法证书（RFC 8555）。
- **工程化**：指纹表做成可更新规则集，配合 subfinder/dnsx/subzy 持续监控。

## 参考来源

- [EdOverflow/can-i-take-over-xyz（指纹表与状态）](https://github.com/EdOverflow/can-i-take-over-xyz) — 访问于 2026-12-04
- [fingerprints.json（各服务未占用响应原文）](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json) — 访问于 2026-12-04
- [HackTricks: Domain / Subdomain Takeover](https://hacktricks.wiki/en/pentesting-web/domain-subdomain-takeover.html) — 访问于 2026-12-04
- [Microsoft: Prevent dangling DNS entries and subdomain takeovers](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover) — 访问于 2026-12-04
- [GitHub Docs: Troubleshooting custom domains and GitHub Pages](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/troubleshooting-custom-domains-and-github-pages) — 访问于 2026-12-04
- [AWS: Hosting a static website using Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html) — 访问于 2026-12-04
- [AWS: S3 Error Responses (NoSuchBucket)](https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html) — 访问于 2026-12-04
- [Heroku: Custom Domains](https://devcenter.heroku.com/articles/custom-domains) — 访问于 2026-12-04
- [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) — 访问于 2026-12-04