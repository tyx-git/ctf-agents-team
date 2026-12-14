---
title: "CTF Forensics - 域前置与 CDN 前置"
categories: ["forensics"]
topics:
  - "SNI 与 Host 分离的原语与前置条件"
  - "主流 CDN 的 SNI-Host 一致性策略与 2026 现状"
  - "边缘日志、DNS 缺席与 421 计数的交叉反证"
  - "回源链路中 Host 被信任的后果"
  - "ECH 之后前置手法的价值迁移"
signals:
  - "同一 TLS 流的 SNI 与明文 Host 指向不同域"
  - "CDN 边缘日志出现 Host 记录但该域从未被解析"
  - "边缘 421/403 在短时间内成簇出现"
  - "TLS 1.2 证书 SAN 覆盖域名与 Host 不一致"
  - "同一 CDN IP 上前置域名的 JA4 与业务域一致"
  - "客户端只解析了 CDN 的公共域名，未解析真实业务域"
  - "源站访问日志的客户端 IP 全是同一段 CDN 回源地址"
  - "outer SNI 为公共名而 Host 出现在 421 响应体"
load_when: "抓包里出现 SNI 与 Host 不一致、或 CDN 日志里存在从未被解析的 Host、或需要判断某 CDN 在 2026 年是否仍允许 SNI-Host 分离时加载本文"
---

# CTF Forensics - 域前置与 CDN 前置
> **适用版本**：TLS 1.2/1.3；SNI 见 RFC 6066，421 语义见 RFC 9110；CloudFront 与 Google 自 2018 年起封堵，Cloudflare 以 421 拒绝不一致，2024 年后 ECH 改变了可见性前提。
> **最后更新**：2026-12-14
> **覆盖**：域前置的原语、各 CDN 的策略差异、残留面与取证反证链；不覆盖 CDN 计费、WAF 规则与内容解密。
> **参考**：文末 9 条，含 Cloudflare 421 官方文档、AWS CloudFront 日志字段、RFC 9110 与 RFC 6066。
> **边界**：与 `knowledge/forensics-network.md` 分工——那篇做连接级与流统计，本篇只做「域名归属」这一层；与 `knowledge/forensics-cloud.md` 的云审计互补，后者看 API 侧。

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

域前置类题目的给分点通常是一句话：「这条流量实际访问的是哪个后端」。而证据往往被拆成两半——一半在 pcap 的明文 Host 里，一半在 CDN 的边缘日志里，中间缺的那块正是要论证的缺口。

| 观察到的现象 | 初步判断 | 下一步 |
|---|---|---|
| 同一流里 SNI=A、HTTP Host=B，且 A≠B | 前置或反代错配 | 先确认 TLS 终止点在哪一侧 |
| 只有 TLS、没有明文 Host | HTTP/2 或 TLS 1.3 下 Host 已加密 | 放弃 pcap 侧，转边缘日志 |
| 边缘日志有 `Host=B` 的记录，但 DNS 日志无 B 的查询 | 典型前置痕迹 | 反查 B 是否被 CNAME 到同一 CDN |
| 短时间大量 421 | 前置被 CDN 拒绝，客户端在试错 | 统计 421 的目标 SNI 分布 |
| 证书 SAN 覆盖 A 与 B 两个名字 | 同证书多域，可能不触发拒绝 | 见「残留面」一节，勿直接判死 |
| 源站日志里的客户端 IP 全为 CDN 回源段 | 流量经 CDN，源站看不到终端 | 用 `X-Forwarded-For` 与边缘日志对齐 |
| 解析记录里 B 是 CNAME 到 CDN 的边缘域名 | 合法接入，不构成前置 | 区分「接入」与「借用他人域名」 |
| outer SNI 是公共名、无明文 Host | ECH 生效 | 前置判据失效，改看 DNS 与端点 |

判定顺序固定为「先定位 TLS 终止点，再取 Host，再对 DNS」。跳过第一步就会得出错误结论：如果 TLS 在 CDN 边缘终止，那么 SNI 只影响证书选择，Host 才是路由依据；如果 TLS 直通源站（passthrough），则 SNI 与 Host 都必须与源站配置匹配，前置根本不成立。

## 核心知识点

### 原语：SNI 选证书，Host 选后端

域前置依赖一个架构事实：CDN 边缘在 TLS 握手阶段只看 SNI（RFC 6066），用它选证书与虚拟主机；握手完成后才读 HTTP 的 `Host`（HTTP/2 是 `:authority`）决定回源。两个字段由不同层消费，因此理论上可以指向不同域名。

前置成立需要同时满足四个条件：

1. **SNI 对应的域名在该 CDN 上确实存在**，否则边缘拿不到证书，握手直接失败。
2. **边缘不校验 Host 与 SNI 的一致性**，或校验宽松到允许当前组合。
3. **边缘按 Host 路由，而不是按 SNI 路由**——这是「前置」区别于「多域共享证书」的关键。
4. **客户端的出口策略允许连到该 CDN 的 IP**，否则连 SNI 都发不出去。

四个条件里任何一条被堵，手法即失效。2018 年之后主流 CDN 堵的是第 2 条；2024 年之后 ECH 改变的是第 1 条的可观测性——SNI 不再可见，观察者连「A 是什么」都不知道。

### 主流 CDN 的 SNI-Host 一致性策略（2026 快照）

| CDN | 策略 | 触发后的表现 | 对取证的影响 |
|---|---|---|---|
| Amazon CloudFront | 2018 年起要求 SNI 与 Host 一致，不复现经典前置 | 连接被拒或返回错误页 | 标准日志有 `cs(Host)`，但无独立 SNI 字段，单靠日志证不了不一致 |
| Google（GFE / GCP / Firebase） | 2018 年起封堵 | 握手后拒绝或 404 | 无公开的边缘日志可对齐 |
| Microsoft Azure Front Door / App Service | 不支持域前置，自定义域须与 SNI 匹配 | 400/404 或直接断开 | 访问日志含 `hostName` 与 `httpStatusCode`，可做 Host 维度统计 |
| Cloudflare | SNI 与 Host 不一致直接返回 421（官方文档 2026-09 更新） | 421 Misdirected Request，客户端可换连接重试 | 边缘以 `ClientRequestHost` 记 Host；SNI 不单独落字段 |
| Fastly | 要求 SNI 为已配置域名，按 Host 路由 | 421/503 | 日志可按 host 聚合 |
| 自建反代（nginx/HAProxy） | 取决于 `server_name`、`default_server` 与证书配置 | 落到默认站点 | 访问日志同时有 SNI 与 Host，取证最友好 |

需要特别标注的是 Cloudflare 的口径：官方 421 文档在解释成因时写的是「确保证书覆盖所有要服务的域名——例如使用通配符或 SAN 证书」。这意味着 421 的判定与「证书是否覆盖该 Host」强相关，而不是纯粹的字面 SNI==Host 比较。**同一张多 SAN 证书下的两个域名，未必触发 421**。这一点在 2026 年仍是社区反复讨论的边界，具体判定逻辑以线上实测为准（未验证：不同套餐与证书类型可能不同）。

### 仍然可用的残留面

「域前置已死」是 2018 年的结论，直接搬到 2026 年写会失真。当前仍有四类残留面：

1. **同租户多域名**：你自己在同一个 CDN 账号下配置了 A 与 B，边缘同时服务两者，SNI=A、Host=B 完全合法。这不是绕过，而是配置事实；取证上仍需解释「为什么客户端用 A 的 SNI 访问 B」。
2. **证书 SAN 覆盖**：按 Cloudflare 文档的表述，Host 落在证书覆盖范围内时不一致未必被拒。共享证书、通配符证书、SaaS 平台的多 SAN 证书都属于这一类。
3. **CDN for SaaS / 自定义主机名**：平台型 CDN 本就为「同一个边缘 IP 服务大量客户域名」而设计，SNI 选证书、Host 选租户，天然接近前置的形态。区别在于 Host 必须属于已注册的客户域名。
4. **源站自建反代**：nginx 的 `default_server`、HAProxy 的 `default_backend`、以及「证书只配了一张、vhost 却按 Host 匹配」的部署，会让 SNI 与 Host 的错配一路走到源站。这类目标在 CTF 里出现频率最高，因为它不依赖任何 CDN 的策略漏洞。

反过来，2026 年最值得写进结论的一句是：**ECH 让「前置」在被动观察者眼里失去了意义**。SNI 已被加密，HTTP/2 与 TLS 1.3 里的 Host 本来就在密文内，于是「借用他人域名做 SNI」与「正常访问该 CDN」在流量层面无法区分。前置的价值从「骗过旁路观察者」退化为「骗过按 SNI 阻断的主动审查设备」。

### 边缘日志能证明什么、不能证明什么

这是本类题目最容易写错的一段。边缘日志的证据力有明确边界：

- **能证明**：某时刻某个客户端 IP 请求了某 Host、返回了什么状态码、走了哪个 POP、回源到了哪个 origin。
- **不能证明**：TLS 握手时用的 SNI 是什么。主流 CDN 的 HTTP 请求日志以 Host 为主键，SNI 不作为独立字段落盘；因此「SNI≠Host」这个结论**无法只靠边缘日志得出**，必须结合 pcap、客户端侧配置或源站证书选择记录。
- **不能证明**：客户端真实身份。边缘看到的是出口 IP，回源看到的是 CDN 地址。

因此完整的证据链是三角的：pcap 给 SNI（若能看见）、边缘日志给 Host、DNS 日志给「客户端到底解析了谁」。三者缺一，结论就要降级。

### 「Host 从未被解析」：DNS 侧的反证链

这是本类题目最锋利的判据，也是很多人忽略的一步。

正常访问一个域名，客户端必然先解析它（或它的 CNAME 目标）。域前置的特点是：客户端解析的是**前置域名 A**，而 HTTP 请求里的 Host 是**目标域名 B**，B 从未出现在任何 DNS 查询里。于是：

```
DNS 日志：query = a.example-cdn.com     （有）
           query = b.real-target.com    （无）
边缘日志：Host = b.real-target.com      （有）
```

三条记录放在一起，「B 没有解析记录却被访问」就是前置的直接反证。反过来，如果 B 有解析记录、且解析结果指向同一 CDN，那就只是正常接入，不能判前置。

这条判据的失效条件是：B 通过 CNAME 挂到 CDN、且客户端解析了 B 的 CNAME 链（此时 B 会出现）；或者客户端使用了 DoH（DNS 日志整体缺失，见 ECH/DoH 卡）。两种失效都要在报告里写明，否则结论可被一句话推翻。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 经典跨租户域前置（2013–2018） | 借用高信誉域名的 SNI 穿透审查 | 主流 CDN 已在 2018 年前后封堵，不可当现状写 |
| CloudFront 域保护（2018-04） | SNI 与 Host 必须一致 | 仍生效；日志无 SNI 字段 |
| Azure Front Door 自定义域校验 | 域前置不被支持 | 仍生效 |
| Cloudflare 421（文档 2026-09 更新） | SNI≠Host 直接 421 | 仍生效；证书 SAN 覆盖是边界 |
| CDN for SaaS 自定义主机名 | 多租户共享边缘 | 扩张中，是当前最接近前置的合法形态 |
| ECH（RFC 9849，2026-03） | SNI 不可见，前置判据失效 | Cloudflare 生态主导；旁路观察者已无法区分 |
| TLS 1.3 证书加密 | 证书不再可作为关联证据 | 未变；仅 TLS 1.2 可看证书 |
| 自建反代默认站点 | SNI 与 Host 错配可直达源站 | 未变，仍是 CTF 高发场景 |

## 攻击链与解题流程

### Step 1 提取 SNI 与 Host 对

**目的**：先把「能看见的两半」落成表。看不见的部分要显式记为缺失，而不是跳过。

**命令**：

```bash
# SNI（每条握手）
tshark -r case.pcap -Y "tls.handshake.type==1" -T fields \
  -e frame.time_epoch -e ip.src -e tcp.stream -e tls.handshake.extensions_server_name \
  -E separator='|' > sni.tsv
# Host（HTTP/1.1 明文；HTTP/2 需先在密钥可用时解密）
tshark -r case.pcap -Y "http.request" -T fields \
  -e frame.time_epoch -e ip.src -e tcp.stream -e http.host -E separator='|' > host.tsv
# 按 stream 对齐
join -t'|' -1 3 -2 3 <(sort -t'|' -k3 sni.tsv) <(sort -t'|' -k3 host.tsv) | head -30
```

**失败分支**：若 `host.tsv` 为空，说明是 HTTP/2 或 TLS 1.3 直连，Host 已在密文内。此时不要用「没有 Host」当结论，改为在边缘日志里取 Host，并在报告里注明「Host 来源为 CDN 日志，非 pcap」。

### Step 2 判定 TLS 终止点与 CDN 归属

**目的**：前置是否成立，取决于 TLS 在哪终止。这一步决定后面所有推断的有效性。

**命令**：

```bash
# 看证书颁发者与 SAN（仅 TLS 1.2 或有 keylog 时可见）
tshark -r case.pcap -Y "tls.handshake.certificate" -T fields \
  -e tls.handshake.extensions_server_name -e x509sat.uTF8String -E separator='|' | head
# 目标 IP 归属：ASN 与网段
whois -h whois.radb.net -- "-i origin $(whois 203.0.113.10 | awk '/origin:/{print $2; exit}')" | head
# 或直接用 ASN 查询
curl -s "https://api.bgpview.io/ip/203.0.113.10" | jq '.data.prefixes[0].asn'
```

**失败分支**：TLS 1.3 无 keylog 时证书不可见，`x509sat` 字段全空。改用 IP 归属 + 边缘日志的 POP 字段判断；若两者都无法获取，只能按「可能是 passthrough」处理，并明确写出该分支下前置不成立。

### Step 3 DNS 反证：Host 是否被解析过

**目的**：把「SNI≠Host」升级为「客户端从未解析该 Host」，这是最难反驳的判据。

**命令**：

```bash
# 从边缘日志抽出所有 Host，与 DNS 日志的 query 做集合差
cut -d, -f7 edge.csv | sort -u > hosts.txt
zeek-cut query < dns.log | sort -u > queries.txt
comm -23 hosts.txt queries.txt | head -20
```

**失败分支**：差集里出现大量 CDN 自身域名（如 `*.cloudfront.net`）属正常，需先按后缀过滤。若 DNS 日志整体缺失（DoH 场景），此步作废，改在端点侧找解析缓存；两者都没有时，只能退回到「Host 与 SNI 不一致」这一较弱结论。

### Step 4 统计拒绝：421/403 的簇与试错痕迹

**目的**：前置失败会在边缘留下成簇的拒绝，这往往比成功流量更能说明意图。

**命令**：

```bash
# 按分钟统计 421 与其对应的 Host / SNI
awk -F, '{print substr($1,1,16), $7, $9}' edge.csv | grep -w 421 | sort | uniq -c | sort -rn | head
# 同一客户端在 421 之后是否换 SNI 重试
tshark -r case.pcap -Y "http.response.code==421" -T fields \
  -e frame.time_epoch -e ip.dst -e tcp.stream
```

**失败分支**：若全站 421 都来自同一客户端且集中在秒级窗口，更像扫描而非前置；若 421 分散在多个客户端、且每个客户端随后改连其他 SNI，才符合「试错」形态。不要把扫描流量写成前置。

### Step 5 回源与源站日志补洞

**目的**：当前置成立时，源站是唯一看到「Host 被当作路由键」的地方，也是唯一能把 Host 与后端实例绑定的地方。

**命令**：

```bash
# 源站访问日志：按 Host 聚合，看是否存在非预期 vhost
awk '{print $1, $NF}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
# 与边缘日志对齐：边缘的 x-edge-request-id / Ray-ID 能否在源站找到
grep -i 'ray' edge.csv | head -3
```

**失败分支**：源站只记录 IP 不记录 Host（`log_format` 未含 `$host`）时，只能退回 TLS SNI 与 vhost 配置比对。若源站走的是对象存储（无 vhost 概念），则「Host 被信任」这一环不存在，前置在回源段没有额外收益，要在结论里说明。

## 常见变体与绕过

1. **经典跨租户前置**：借高信誉公共域名做 SNI，主流 CDN 已封；仅适合作为历史对照写进报告。
2. **同租户双域名**：自己名下两个域都接在同一 CDN，配置合法，取证上仍要解释「为何用 A 的 SNI 访问 B」。
3. **共享/通配符证书**：Host 落在证书覆盖范围内时，部分边缘不返回 421，这是当前最现实的残留面。
4. **CDN for SaaS 自定义主机名**：平台型 CDN 的多租户模型天然允许「一个边缘 IP 服务多个客户域」，注意区分「合法客户域」与「借用他人域」。
5. **源站默认站点**：nginx `default_server` 或 HAProxy 默认后端，SNI 与 Host 错配可一路到源站，不依赖 CDN。
6. **CDN IP 直连 + Host 注入**：跳过 DNS，直接连边缘 IP 并手工写 Host；DNS 侧完全无记录，反证链从「未解析」变成「无解析」。
7. **CNAME 接入伪装**：把目标域 CNAME 到自己的 CDN 域，外观是正常接入；判据是 Host 与 SNI 归属同一账号。
8. **ECH 替代前置**：SNI 已不可见，前置在旁路观察者眼里失去意义；此时应把结论写成「无法区分」，而不是「使用了前置」。
9. **反向利用 421 探测**：用 421 的有无快速判定某 CDN 是否做 SNI-Host 强校验，属侦察而非外传。
10. **前置 + 回源改写**：边缘把 Host 改写成源站期望值（`originRequest` 配置），源站日志里看到的是改写后的 Host，取证要拿到 CDN 配置才能还原。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
|---|---|---|
| `tshark` | 抽 SNI / Host / 421 | `http.host` 仅明文可见 |
| `zeek` | `ssl.log` 与 `http.log` 按 uid 关联 | `http.log` 的 `host` 字段 |
| CloudFront 标准日志 | `cs(Host)` 与状态码 | 无 SNI 字段 |
| Cloudflare Logpush | `ClientRequestHost` 维度 | 需按字段表确认可用列 |
| Azure Front Door 访问日志 | `hostName`、`httpStatusCode` | 适合 Host 维度统计 |
| `curl --resolve` | 指定 IP + SNI 复现 | 配合 `-H 'Host:'` |
| `openssl s_client` | 手工指定 SNI 看证书 | `-servername` 与 `-connect` 分离 |
| `dig` / `kdig` | 查 CNAME 链与解析结果 | 确认是否真接入 |
| `duckdb` | 大日志 join 与聚合 | 直接读 CSV/Parquet |
| `mlr`（Miller） | CSV 连接与字段重排 | 适合边缘日志 |
| `whois` / BGP 查询 | IP 归属与 ASN | 判定 CDN 段 |
| `jq` | 处理 API/JSON 日志 | 批量提取 Host |

**只读脚本：边缘日志与 DNS 日志的集合差，找出「从未被解析的 Host」**

```python
#!/usr/bin/env python3
# 用法: python3 fronting_check.py edge.csv dns_queries.txt
#   edge.csv 需含表头，至少一列名为 host / Host / cs(Host) / hostName
#   dns_queries.txt 每行一个查询名（例如 zeek-cut query < dns.log | sort -u）
# 目的: 输出「出现在边缘日志、却从未被解析」的 Host —— 域前置的直接反证。只读。
import sys, csv, re

SKIP_SUFFIX = (".cloudfront.net", ".cloudflare.net", ".azurefd.net",
               ".akamaiedge.net", ".fastly.net", ".edgekey.net")

def norm(name):
    """去掉端口、末尾点与通配前缀，统一小写"""
    name = (name or "").strip().strip('"').lower()
    name = re.sub(r":\d+$", "", name)
    return name.rstrip(".")

def main(edge_path, dns_path):
    with open(dns_path, encoding="utf-8", errors="replace") as fh:
        resolved = {norm(x) for x in fh if x.strip()}

    rows, total, miss = [], 0, 0
    with open(edge_path, encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        host_key = next((k for k in reader.fieldnames or []
                         if k and k.lower().strip('"') in ("host", "cs(host)", "hostname")), None)
        if host_key is None:
            print("未找到 Host 列，表头为:", reader.fieldnames)
            return
        for r in reader:
            total += 1
            h = norm(r.get(host_key))
            if not h or h.endswith(SKIP_SUFFIX):
                continue
            if h not in resolved:
                miss += 1
                rows.append(h)

    print(f"边缘日志行数: {total}  未解析 Host 命中: {miss}")
    for h, c in sorted({h: rows.count(h) for h in set(rows)}.items(), key=lambda kv: -kv[1])[:30]:
        print(f"{c:>6}  {h}")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
    else:
        main(sys.argv[1], sys.argv[2])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把「SNI≠Host」直接等同于域前置 | 同租户双域同样满足 | 查两域是否属同一账号/同一证书 |
| 用边缘日志证明 SNI | 日志里根本没有 SNI 字段 | 核对字段表，改由 pcap 或客户端配置出证 |
| 认为 421 一定代表前置 | 扫描与错配也会 421 | 看 421 的分布、客户端数量与后续重试模式 |
| 忽略 TLS 1.3 证书不可见 | 报告引用不存在的证书证据 | 查流的 TLS 版本与是否有 keylog |
| 把 CNAME 接入当成前置 | B 有解析记录且指向同一 CDN | 看 DNS 链与 Host 是否同账号 |
| 用回源 IP 当终端 IP | 归因错误 | 用 `X-Forwarded-For` 与边缘日志对齐 |
| 拿 2018 年的「已封堵」当 2026 现状 | 结论与残留面矛盾 | 分 CDN 列表，标注文档日期 |

## 进阶方向

- 把「Host 未解析」的判据扩展到 DoH 场景：用端点解析缓存与服务端日志重建 DNS 视图（未验证：依赖浏览器导出文件）。
- 统计各 CDN 的 421 触发率，作为「该 CDN 是否强校验」的经验基线，用于快速判断可行性。
- ECH 普及后，前置的取证价值转向「主动审查设备视角」，值得单独建模「按 SNI 阻断」的失败特征。
- CDN for SaaS 的多租户证书值得系统梳理：同一张证书覆盖的域名集合，决定了可借用面的宽度（未验证）。
- 若拿到 CDN 配置（Workers/`originRequest`），可反推 Host 改写规则，从而还原源站真实 vhost。

## 参考来源

- [Cloudflare: Error 421 Misdirected Request](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-421/) （访问于 2026-12-14）
- [RFC 9110: HTTP Semantics（421 定义）](https://www.rfc-editor.org/rfc/rfc9110.html) （访问于 2026-12-14）
- [RFC 6066: TLS Extensions（SNI）](https://www.rfc-editor.org/rfc/rfc6066.html) （访问于 2026-12-14）
- [AWS: Enhanced domain protections for Amazon CloudFront requests](https://aws.amazon.com/blogs/networking-and-content-delivery/enhanced-domain-protections-for-amazon-cloudfront-requests/) （访问于 2026-12-14）
- [Amazon CloudFront 标准日志字段](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/AccessLogs.html) （访问于 2026-12-14）
- [Cloudflare Logpush: HTTP requests 字段](https://developers.cloudflare.com/logs/reference/log-fields/zone/http_requests/) （访问于 2026-12-14）
- [Azure Front Door 诊断日志](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-diagnostics) （访问于 2026-12-14）
- [Cloudflare for SaaS: Custom hostnames](https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/) （访问于 2026-12-14）
- [RFC 9849: TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) （访问于 2026-12-14）
