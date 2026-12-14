---
title: CTF Web - WAF/CDN 侧日志盲区
categories: ["web"]
topics: ["源站直连", "CDN 回源", "vhost 旁路", "SNI 与证书", "日志覆盖缺口"]
signals: ["扫描器流量在 WAF 控制台为零但源站访问日志有记录", "源站安全组允许 0.0.0.0/0 直连 80/443", "同一域名解析出多个 A 记录且部分不经过 CDN", "CDN 回源日志与边缘日志请求数不一致", "备用 vhost 返回默认站点但可 Host 头命中", "证书 SAN 含未在 DNS 中公开的域名", "非标准端口开放 HTTP 服务", "回源请求的 X-Forwarded-For 与边缘记录不匹配"]
load_when: "判断 WAF 日志为何缺失、寻找不打到 WAF 的拓扑路径、核对 CDN 回源与源站日志覆盖时加载"
---

# CTF Web - WAF/CDN 侧日志盲区

> **适用版本**：Cloudflare、AWS CloudFront/ALB、阿里云 CDN/WAF、腾讯云 EdgeOne、Akamai 等主流边缘（以各控制台版本为准）；nginx 1.18+、Apache httpd 2.4+、Caddy 2.x 作源站。
> **最后更新**：2026-12-14
> **覆盖**：WAF/CDN 部署拓扑、日志产生点与覆盖矩阵、源站发现方法、vhost/端口旁路、回源链路与证书证据、检测与残留
> **参考**：Cloudflare 回源与日志文档、AWS CloudFront 日志字段文档、RFC 9110 Host、RFC 6066 SNI、OWASP WSTG
> **边界**：与 `knowledge/web-waf-bypass-cloud-vendor.md` 的分工：该文讲规则绕过，本文讲「请求根本不打到 WAF」的拓扑路径与日志覆盖缺口。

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

1. **两套日志数不上**：WAF/边缘日志只有 1000 条，源站 nginx access_log 有 1200 条，差值即"绕过边缘"的请求量，按 UA、路径、时间窗口对齐可定位。
2. **源站直接可达**：从外部 `curl --resolve` 或直连源站 IP 得到与域名一致的响应，说明源站没有做"仅允许 CDN 回源段"的白名单。
3. **DNS 多 A 记录**：`dig +short` 返回多个地址，其中部分不属于 CDN 厂商 ASN，可能是历史源站或备用线路。
4. **证书 SAN 泄露内网名**：`openssl s_client -connect ip:443 -servername x` 拿到的证书 SAN 含 `*.internal`、`origin-*.example.com` 等未公开域名。
5. **默认 vhost 可命中**：直接访问 IP 得到默认站点，但伪造 `Host: admin.example.com` 返回业务后台，说明存在未接入 WAF 的 vhost。
6. **非标端口**：`nmap -p 80,443,8080,8443,9000` 发现 8080/8443 直连应用服务器，边缘只代理了 80/443。
7. **回源头缺失**：源站日志里没有 `CF-Connecting-IP`、`X-Forwarded-For` 或 `X-Amz-Cf-Id`，而正常经 CDN 的请求一定有，缺失即直连。
8. **回源 Host 不一致**：CDN 回源通常带固定 Host 或源站域名，直连请求带业务域名，源站日志的 `$host` 分布即证据。
9. **缓存命中绕过**：静态资源被 CDN 缓存后不产生回源请求，若攻击者只打缓存键内路径，WAF 与源站都看不到完整请求序列。
10. **日志采样与截断**：边缘产品默认采样（如 1%/10%），或字段截断（URL 只留 1024 字节），导致长 URL、超长 Header 的攻击在日志中不可见。

## 核心知识点

### WAF/CDN 的四种部署拓扑

| 拓扑 | 流量路径 | 日志完整点 | 常见缺口 |
| --- | --- | --- | --- |
| 边缘终结 | 客户端 → CDN/WAF → 源站 | 边缘 + 回源 + 源站 | 源站直连、备用线路 |
| 旁路检测 | 客户端 → 源站，流量镜像给 WAF | 源站（WAF 仅告警） | 镜像丢包、加密流量 |
| DNS 调度 | 客户端 → 多个 CDN → 源站 | 各 CDN 独立 | 未接入的 CDN、旧 CNAME |
| 内网代理 | 客户端 → 负载均衡 → WAF → 应用 | LB/WAF/应用 | 东西向流量、管理网 |

只有"边缘终结"能保证所有请求都过 WAF；其余拓扑都存在"请求不打到检测点"的路径。

### 日志产生点与覆盖矩阵

| 产生点 | 记录内容 | 默认保留 | 缺口 |
| --- | --- | --- | --- |
| CDN 边缘 | 客户端 IP、URL、状态、缓存命中 | 3–30 天 | 采样、字段截断 |
| WAF 规则日志 | 命中规则、动作、请求摘要 | 7–90 天 | 仅记录命中，不记录放行详情 |
| CDN 回源 | 回源 IP、Host、状态、耗时 | 7–30 天 | 不含客户端真实 IP（需头传递） |
| 源站 nginx | `$remote_addr`、`$host`、UA、状态 | 按配置 | 被直连时看不到边缘信息 |
| 负载均衡 | 五元组、健康检查 | 视产品 | 不解析 HTTP |
| 应用日志 | 业务参数、异常栈 | 按框架 | 不记录被 WAF 拦截的请求 |

"WAF 日志缺失"不等于"没有被记录"：同一请求可能在回源日志或源站日志里留下痕迹，反之亦然。

日志完整性取决于三件事，缺一即产生盲区：

1. **产生点覆盖**：链路上每个能处理 HTTP 的组件都必须有日志，否则请求"消失"在无日志的组件里（典型是边缘→源站之间的私有 LB）。
2. **字段保真**：客户端 IP 是否以 `X-Forwarded-For`/`CF-Connecting-IP` 传递、URL 是否被截断到 1024 字节、Body 是否被丢弃，决定了日志能否还原请求。
3. **采样与保留**：采样率低于 100% 时，低频攻击天然落在样本外；保留期短于攻击周期时，历史请求无法回溯。

排查时按"产生点 → 字段 → 采样 → 保留"的顺序逐层确认，比直接猜"WAF 没记"更可靠。

### 源站发现的五条路径

1. **DNS 历史**：SecurityTrails、DNSDB、crt.sh 查历史 A 记录与子域，旧记录常仍指向源站。
2. **证书透明日志**：crt.sh 按域名查证书，`origin-`、`direct-`、`staging-` 前缀的子域常是源站。
3. **邮件头**：目标域发出的邮件 `Received` 头可能暴露真实出口 IP。
4. **SSRF/回显**：应用内 SSRF 或图片代理请求 `http://127.0.0.1`、`http://metadata`，从响应差异判断内网拓扑。
5. **扫描 C 段**：对 CDN 回源段或同 ASN 的相邻 IP 做 HTTP 探测，按证书与标题聚类。

补充两条常被忽略的来源：

- **云存储与备份**：`s3://origin-backup`、OSS 静态站、对象存储直链常直接暴露源站文件结构，不带任何 WAF 日志。用 `target.com.s3.amazonaws.com`、`target.oss-cn-*.aliyuncs.com` 做桶名枚举。
- **监控与通知通道**：源的 uptime 监控、健康检查端点（`/healthz`、`/status`）通常直连源站且不经过 WAF；从边缘配置的"健康检查"页面能读到源站地址与探测路径。

把这些来源与 DNS 记录、证书 SAN 一起做成候选池，再逐个验证，比单一手段命中率高得多。

### vhost 与端口的旁路面

nginx 的 `server_name` 匹配顺序是"精确 → 前导通配 → 后导通配 → 正则 → default_server"。如果边缘只代理了 `www.example.com`，而源站还配置了 `admin.example.com`、`api.example.com` 且未接入 WAF，攻击者用 Host 头即可打到未防护的 vhost。

端口同理：边缘通常只监听 80/443，源站的 8080（Tomcat）、8443（管理口）、9000（PHP-FPM 暴露）可能直连公网。

### 回源链路与证书证据

CDN 回源时可配置"回源 Host"、"回源协议"、"回源端口"与"回源 SNI"。若源站使用 SNI 分流（同一 IP 多证书），回源 SNI 与客户端 SNI 不同，源站日志的 `$ssl_server_name` 可直接区分"经 CDN"与"直连"。

证书链也是证据：源站证书常由 CDN 厂商签发（如 Cloudflare Origin CA），直连时客户端看到的是这张证书；而边缘对外是另一张。对比两张证书的颁发者与 SAN，即可确认是否打到了源站。

### 边缘缓存键与回源抑制

边缘节点只有在缓存未命中时才回源，回源请求才会进源站日志。缓存键通常由「Host + 路径 + 查询串（部分产品默认忽略某些参数）+ 少量请求头」组成，理解缓存键就能构造"边缘命中、源站不可见"的请求序列。

| 缓存键组成 | 默认行为 | 可利用点 | 检测点 |
| --- | --- | --- | --- |
| 路径 | 参与 | 同一路径反复命中 | 边缘 HIT 率 |
| 查询串 | 多数产品参与，部分产品剔除 utm_* | 剔除参数可藏 payload | 回源日志中查询串缺失 |
| Cookie | 默认不参与 | 同一 Cookie 共享缓存 | 会话内容被缓存 |
| Accept-Encoding | 部分产品参与 | 变体缓存 | 响应压缩差异 |
| 设备类型 | 部分产品参与 | 移动端/桌面端分桶 | 两套缓存同时存在 |
| 语言头 | 少数产品参与 | 多语言变体 | Vary 头缺失 |

利用方式：先让边缘缓存住一个"干净"响应，再在缓存有效期内发送带 payload 的请求——若边缘直接命中，payload 根本不到源站与 WAF；若命中后仍回源（如 `Cache-Control: no-cache`），则又回到被记录的状态。因此"缓存命中率"与"回源日志缺失量"是同一现象的两个观测面。

验证缓存行为时要同时看三组头：`Age`（命中时长）、`Cache-Control`（是否被改写）、`Vary`（哪些头参与键）。很多配置事故是"边缘按 `Vary: Accept-Encoding` 分桶，但源站没有回传 Vary"，导致两种压缩形式共用一份缓存，而回源日志里只有第一条请求——后续请求既不在边缘日志的"回源"计数里，也不在源站日志里，形成纯粹的统计黑洞。

### 时效性：当前版本窗口与失效分层

| 技术点 | 版本/时间窗口 | 当前状态 | 说明 |
| --- | --- | --- | --- |
| 源站 IP 白名单 | 各云 2020+ 提供回源段列表 | 部分有效 | 未配置即直连可达 |
| Authenticated Origin Pulls | Cloudflare 2019+ | 可用 | 需源站校验客户端证书 |
| 回源日志字段 | CloudFront 2023+ 增加 `origin-fbl` 等 | 视产品 | 字段随版本变化 |
| 边缘采样 | 多数产品默认开启 | 持续 | 控制台可调，但历史数据不可补 |
| ECH | 2024+ 逐步部署 | 增长 | 隐藏 SNI，但不改变回源路径 |
| 直连源站封禁 | 运维实践 | 视环境 | 安全组仅放行回源段最有效 |

## 攻击链与解题流程

### Step 1 —— 建立"边缘 vs 源站"日志基线

**目的**：确认目标是否经过 CDN/WAF，以及日志字段能否对齐。

```bash
curl -sI https://target/ | grep -Ei 'server|cf-ray|x-cache|x-amz|via'
dig +short target A
whois $(dig +short target A | head -1) | grep -i org
```

同时记录三个基线值，后续对账要用：

- 边缘的**响应头集合**（`cf-ray`、`x-amz-cf-id`、`x-cache`、`via`、`server` 的具体值）；
- 域名的**CNAME 链终点**（`dig +short target CNAME` 逐跳解）；
- 边缘厂商的**回源段列表**（Cloudflare 官方 IP 段、CloudFront 的 `origin-fbl` 段），用于判断"某个 IP 是否只可能是源站"。

**失败分支**：响应头无边缘特征但 DNS 是 CNAME → 可能是 CDN 隐藏了头，继续查 CNAME 链；无 CNAME 且直连 IP → 目标可能本就没有 CDN。

### Step 2 —— 枚举可能绕过边缘的入口

**目的**：列出所有"不经过 WAF"的候选路径：源站 IP、备用 vhost、非标端口、旧 CDN。

```bash
for h in www admin api origin direct staging; do
  curl -s -o /dev/null -w "$h %{http_code} %{remote_ip}\n" --resolve "$h.target:443:1.2.3.4" "https://$h.target/"
done
```

对每个候选入口记录三元组「响应码 / 响应头指纹 / 证书颁发者」：直连源站的响应通常缺失边缘头、证书由 CDN 厂商签发的 Origin CA 或自签，而边缘返回的证书由公共 CA 签发且带边缘头。三者一致才认为"这条路径真的绕过了边缘"。

**失败分支**：全部 403/421 → 源站可能校验 SNI 或 Host；尝试 `-k` 忽略证书、改 `Host` 头、换 80 端口。

**记录模板**：`host / ip / 状态码 / server 头 / 证书颁发者 / 是否带边缘头`，六列写进表格，后续对照时一眼能看出哪条是源站直连。

### Step 3 —— 验证请求是否进入 WAF 日志

**目的**：用唯一标记请求确认"该路径确实不被记录"，而不是"记录延迟"。

```bash
marker="probe-$(date +%s)-$RANDOM"
curl -s "https://target/?x=$marker" -o /dev/null
sleep 60
# 在 WAF/CDN 控制台按 marker 搜索；同时查源站日志
```

**失败分支**：WAF 有记录 → 该入口仍经过边缘，换 vhost/端口再试；源站日志也没有 → 请求被上游丢弃或走了另一台机器。

**样本量**：单个 marker 只能证明"这一条"，至少发 3 条不同路径、跨 2 分钟窗口，避免被日志采样（1%–10%）恰好漏掉而误判。若三条全部缺失而边缘侧也无任何该时段记录，才可判定为拓扑级盲区。

### Step 4 —— 沿盲区路径投递并控制副作用

**目的**：在"无 WAF 日志"的路径上完成测试，同时避免触发源站自身的审计。

```bash
curl -s --resolve "admin.target:443:1.2.3.4" "https://admin.target/health" -H 'User-Agent: Mozilla/5.0'
```

**失败分支**：源站有 ModSecurity/Coraza → 即使无边缘 WAF 仍会被源站规则拦；源站只允许 CDN 段 → 需要先拿下同段主机做跳板或利用 SSRF。

**判定要点**：请求成功不代表"盲区存在"——需要同时满足"源站有日志记录该请求"与"边缘无记录"两个条件。若源站也没有，说明请求在更上游就被丢弃（如安全组、LB 健康检查），不构成可利用的日志缺口。

### Step 5 —— 还原日志覆盖并核对残留

**目的**：确认哪些日志仍有记录、哪些完全没有，形成"证据缺口清单"。

```bash
# 源站侧（有权限时）
grep -c "$marker" /var/log/nginx/access.log
# 边缘侧
# 控制台 → 安全 → 事件日志，按时间窗与 marker 过滤
```

**失败分支**：源站日志被 logrotate 压缩 → `zgrep`；容器日志驱动为 `none` → 无本地文件，只能查 stdout 采集端。

**佐证清单**：格式固定为「marker / 边缘检索结果 / 回源检索结果 / 源站检索结果 / 响应状态」，五列齐备才算闭合证据链。缺任何一列都只能说明"某处没查到"，不能证明"该处没有记录"。

## 常见变体与绕过

1. **旧 CNAME 未下线**：域名曾指向旧 CDN，CNAME 记录仍解析，旧 CDN 配置未删，形成第二条入口。
2. **IPv6 直连**：边缘只代理 IPv4，源站 AAAA 记录直连，攻击者用 IPv6 绕过。
3. **HTTP/3 端口**：QUIC 走 UDP 443，部分边缘只代理 TCP，源站 UDP 443 可直连。
4. **内网回源**：利用 SSRF 让边缘节点从内网访问源站，源站日志只见内网 IP。
5. **Host 头注入**：源站按 Host 路由，伪造内部 Host 命中管理 vhost。
6. **SNI 空值**：`openssl s_client -noservername` 让源站走默认证书与默认 vhost。
7. **CDN 缓存投毒**：只打缓存键内路径，边缘命中缓存不回源，WAF 与源站都无记录。
8. **日志采样绕过**：边缘采样 1%，把攻击拆成大量低速请求，期望大多数不进样本。
9. **备用端口 8443**：管理面板固定在 8443，安全组误放行。
10. **合作伙伴专线**：通过合作方网络进入内网，完全绕过公网 WAF。
11. **缓存键剔除参数**：利用边缘剔除 `utm_*`、`gclid` 的行为，把 payload 放进被剔除的参数，回源时该参数丢失但边缘仍按剔除后的键命中缓存。
12. **HTTP/2 → HTTP/1.1 回源降级**：边缘终结 HTTP/2 后以 HTTP/1.1 回源，伪头（`:path` 中的异常编码）在回源时被重写，源站日志与 WAF 记录不一致。
13. **边缘函数短路**：Cloudflare Workers/Lambda@Edge 在边缘直接返回响应，源站完全无请求，边缘函数自身的日志若未开启即彻底无记录。

## 工具与脚本模板

| 工具 | 用途 | 命令示例 |
| --- | --- | --- |
| dig | DNS 与 CNAME 链 | `dig +short target CNAME` |
| whois | ASN 归属 | `whois 1.2.3.4 | grep -i org` |
| crt.sh | 证书透明日志 | `curl -s 'https://crt.sh/?q=%25.target&output=json'` |
| openssl | 证书与 SNI 探测 | `openssl s_client -connect ip:443 -servername target` |
| curl | 指定 IP/Host 请求 | `curl --resolve target:443:1.2.3.4 https://target/` |
| nmap | 端口与服务 | `nmap -Pn -p 80,443,8080,8443,9000 ip` |
| httpx | 批量存活与标题 | `httpx -l ips.txt -title -tech-detect` |
| massdns | 子域解析 | `massdns -r resolvers.txt -t A subs.txt` |
| tcpdump | 回源流量验证 | `tcpdump -ni any port 443 and host ip` |
| jq | 日志字段统计 | `jq -r '.ClientIP' edge.ndjson | sort | uniq -c` |
| zgrep | 压缩日志检索 | `zgrep marker /var/log/nginx/*.gz` |
| mtr | 路径与中间设备 | `mtr -rw target` |
| asnmap | ASN 归属批量 | `asnmap -d target.com` |
| tlsx | 批量取证书与 SAN | `tlsx -l ips.txt -san -cn` |

```python
# 对比边缘日志与源站日志的请求集合差异（只读）
import json, sys
from collections import Counter

def load(path, key):
    out = Counter()
    for line in open(path, encoding="utf-8"):
        try:
            out[json.loads(line)[key]] += 1
        except Exception:
            pass
    return out

edge = load(sys.argv[1], sys.argv[3] if len(sys.argv) > 3 else "ClientRequestURI")
origin = load(sys.argv[2], "request_uri")
print("仅源站有（疑似绕过边缘）:")
for uri, n in (origin - edge).items():
    print(f"  {uri} x{n}")
```

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把 WAF 无日志当成无请求 | 源站却有 500 | 请求走了直连或备用 vhost | 源站 access_log 对齐时间窗 |
| 忽略日志延迟 | 刚打的请求搜不到 | 边缘日志 1–15 分钟延迟 | 等 15 分钟再查 |
| 只看 443 | 漏掉 8080 管理口 | 边缘只代理 80/443 | nmap 全端口 |
| 证书校验关掉 | 以为打到源站其实是 CDN | `-k` 掩盖了证书差异 | 对比证书颁发者 |
| CNAME 只查当前 | 漏历史源站 | DNS 历史记录 | SecurityTrails/crt.sh |
| 采样率假设为 100% | 统计请求数偏差大 | 产品默认采样 | 控制台查采样设置 |
| 回源 Host 配置差异 | 直连返回 404 | 源站按 Host 路由 | 逐一枚举 Host |
| 把回源日志当成客户端日志 | 客户端 IP 全是边缘段 | 回源请求的 `$remote_addr` 是边缘节点 | 看 `X-Forwarded-For` 链 |
| 只对比总量不看时间分布 | 差异被平均值掩盖 | 攻击集中在短窗口 | 按分钟分桶对齐两源 |
| 忽略边缘健康检查 | 源站有大量 /healthz | 健康检查不经 WAF 但被当成攻击 | 按 UA 与路径过滤 |
| 未记录测试标记 | 事后无法定位本次请求 | 未用唯一 marker | 每个探测请求带唯一串 |
| 把 CDN 缓存命中当绕过 | 请求确实没回源 | 缓存行为而非拓扑缺口 | 加 `Cache-Control: no-cache` 重放 |

## 进阶方向

1. **边缘计算日志**：Cloudflare Workers、Lambda@Edge 的自定义日志，理解边缘函数如何绕过平台默认审计。
2. **mTLS 回源**：Authenticated Origin Pulls 与私有 CA，评估源站校验缺失时的直连风险。
3. **DNS 历史挖掘**：被动 DNS 数据集与证书透明的交叉关联，自动化还原源站拓扑。
4. **IPv6 与 QUIC 的覆盖缺口**：边缘产品对 UDP/HTTP3 的支持差异。
5. **日志管道投毒**：从边缘到 SIEM 的采集链路（Firehose/Kafka/Logpush）中，哪一段可被丢弃或改写。
6. **拓扑测绘自动化**：把 ASN、证书、CNAME、端口、vhost 五类证据做成评分模型。
7. **边缘安全产品差异**：同一厂商的 WAF、DDoS、Bot 管理可能是三条独立链路，日志彼此不共享。
8. **日志对账的统计方法**：用泊松检验判断"两源请求数差异"是采样噪声还是真实缺口。

## 参考来源

1. [Cloudflare: How Cloudflare works](https://developers.cloudflare.com/fundamentals/concepts/how-cloudflare-works/)（访问于 2026-12-14）
2. [Cloudflare: Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)（访问于 2026-12-14）
3. [AWS CloudFront: Access logs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/AccessLogs.html)（访问于 2026-12-14）
4. [AWS: Restrict access to the origin](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/access-to-origin.html)（访问于 2026-12-14）
5. [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
6. [RFC 6066: TLS Extensions (SNI)](https://www.rfc-editor.org/rfc/rfc6066.html)（访问于 2026-12-14）
7. [OWASP WSTG: Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/)（访问于 2026-12-14）
8. [crt.sh: Certificate Search](https://crt.sh/)（访问于 2026-12-14）
