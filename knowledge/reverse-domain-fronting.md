---
title: "CTF Reverse - Domain Fronting 与 SNI 分离"
categories: ["reverse"]
topics:
  - "TLS SNI 与 HTTP Host/:authority 的三处分离点"
  - "CDN 回源决策与 SNI-Host 一致性校验的位置差异"
  - "TLS 1.3 与 ECH 对可见性的重排"
  - "边缘残留形态：空 SNI、连接复用、缓存键"
  - "pcap 与代理日志上的判定字段与配对基线"
signals:
  - "ClientHello 的 SNI 与随后的 Host/:authority 指向不同注册域"
  - "响应证书 SAN 只覆盖前置域，但请求的 Host 是真实域"
  - "DNS 只解析到 CDN 边缘，真实域名从未出现在任何 DNS 查询里"
  - "同一边缘 IP 上多个 SNI 回落同一 Host，或反之"
  - "边缘返回 421 Misdirected Request 或厂商自定义 4xx，换 Host 后恢复"
  - "JA4/JA3 与客户端声明的 User-Agent 不匹配"
  - "ECH 生效后 ClientHello 只剩 outer SNI，内层域名不可见"
load_when: "在流量样本里看到 SNI 与 Host 不一致、边缘返回 421 或证书只覆盖前置域，需要判断这是历史 Domain Fronting 残留、CDN 一致性校验变更，还是应改走自有域名接 CDN 时加载本文"
---

# CTF Reverse - Domain Fronting 与 SNI 分离

> **适用版本**：TLS 1.2/1.3（RFC 8446）、HTTP/2（RFC 9113）、HTTP/3（RFC 9114）；Windows 11 24H2（26100）、Ubuntu 24.04 LTS（OpenSSL 3.0.x / curl 8.x）、macOS 15
> **最后更新**：2026-12-14
> **覆盖**：SNI 与 Host 分离的历史条件、2026 年「已失效 / 条件可用 / 仅检测面残留」的分层判断、pcap 与代理侧的判定字段、体检脚本；不覆盖 CDN 账号侧配置、自建边缘与证书签发流程
> **参考**：RFC 6066（SNI）、RFC 8446（TLS 1.3）、Cloudflare ECH 技术博客、MITRE ATT&CK T1090.004
> **边界**：与 `knowledge/misc-malware-analysis.md` 分工——该文做样本侧 C2 流量归纳与家族指纹，本文只讲 SNI/Host 分离这一条信道的成立条件与验证方法；自有域名接 CDN 的稳定形态、证书透明度暴露面属于同组的 CDN Fronting 主题，不在本文展开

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

- **看到**：Zeek `ssl.log` 的 `server_name` 与同一 `id.orig_h` 在 `http.log` 的 `host` 不是同一个注册域 → **意味着**：要么是历史 fronting 残留，要么该边缘仍未做一致性校验 → **下一步**：`zeek -r cap.pcap local && zeek-cut server_name < ssl.log | sort | uniq -c | sort -rn`，再用 `id.conn` 对齐 `http.log` 的 `host` 做配对表。
- **看到**：`curl -sv --resolve front.tld:443:EDGE https://front.tld/ -H 'Host: real.tld'` 返回 2xx 而 `Host: front.tld` 返回的页面不同 → **意味着**：Host 参与了路由且未与 SNI 比对 → **下一步**：对同一 URI 换 `--http1.1` 复测，排除 HTTP/2 连接复用的干扰。
- **看到**：响应头带 `X-Cache: Hit` 且 `Age` 在两次不同 Host 的请求间连续增长 → **意味着**：cache key 不含 Host，两个虚拟主机共用缓存对象 → **下一步**：记录该对象 URI，改用两个不同路径确认缓存键组成。
- **看到**：`421 Misdirected Request` → **意味着**：HTTP/2/3 连接复用后被后端拒绝，属 RFC 9110 定义的定向错误，不是封禁 → **下一步**：`--http1.1` 或新连接重试；若此时 200，则分离点只在协议复用层。
- **看到**：证书 SAN 列表只有前置域，且 `openssl s_client -servername real.tld` 握手报 hostname mismatch → **意味着**：真实域在该边缘没有证书，只能靠 Host 借道 → **下一步**：`openssl x509 -noout -ext subjectAltName` 记录覆盖范围与是否含通配符。
- **看到**：`tcpdump` 里只有到边缘 IP 的 443，DNS 里只有 `front.tld` 的 A 记录 → **意味着**：真实域在 DNS 层完全不可见，检测只能靠 SNI/Host 配对 → **下一步**：核对 `dig +short CNAME real.tld` 是否存在指向 CDN 的别名链。
- **看到**：ClientHello 只带一个陌生 SNI，未出现 `encrypted_client_hello` 扩展 → **意味着**：普通 TLS，SNI 明文可读，可用字段级规则 → **下一步**：`tshark -Y 'tls.handshake.extensions_server_name' -T fields -e tls.handshake.extensions_server_name`。
- **看到**：ClientHello 里 SNI 是 CDN 的 `public_name`、且带 `encrypted_client_hello` 扩展 → **意味着**：ECH 生效，内层域名不可见，配对规则失效 → **下一步**：退化到目标 IP + JA4 + 证书 + 该 SNI 的 DoH 查询记录四元组。
- **看到**：TLS 握手完成但首个 HTTP 请求前连接被 RST → **意味着**：边缘在应用层做 Host 白名单或 SNI 一致性校验，属主动封堵 → **下一步**：换前置域重试，若同一 IP 上换域名即通，则是域级策略而非 IP 级封禁。
- **看到**：JA4 与声明 UA 的浏览器族不一致（例如 UA 写 Chrome 但 JA4 无 GREASE、扩展顺序异常）→ **意味着**：客户端是脚本/框架而非真浏览器 → **下一步**：先记录 JA4 基线，再判断这种不一致是检测面还是可忽略的噪声。

把上面的现象收敛成一张快速判据表，先定性再上工具：

| 组合 | 定性 | 说明 |
| --- | --- | --- |
| SNI≠Host，返回 2xx 且内容来自真实域 | 经典分离仍成立 | 边缘无一致性校验，仅见于自建/小型 CDN |
| SNI≠Host，返回 4xx 或 RST | 已封堵 | 校验点在边缘 |
| SNI≠Host，421 | 协议复用问题 | 不是策略，换 `--http1.1` 复测 |
| SNI 缺失，Host 正常 | 空 SNI 直连 | 拿到的是默认虚拟主机证书 |
| SNI 是 CDN `public_name` 且带 ECH 扩展 | ECH 生效 | 域名层判据失效，转 IP+JA4 |

## 核心知识点

### SNI、Host 与 :authority 的三处分离点

ClientHello 的明文结构是 `legacy_version(2) | random(32) | session_id(1+n) | cipher_suites(2+n) | compression_methods(1+n) | extensions(2+n)`，SNI 对应 `extension_type = 0x0000`，其内部 `server_name_list` 中 `name_type = 0x00` 即 `host_name`。TLS 1.3 的 ClientHello 依旧是明文——加密从 ServerHello 之后的 EncryptedExtensions 才开始，所以被动观测方永远看得到 SNI（ECH 例外）。

HTTP 层的路由键则完全不同：HTTP/1.1 是 `Host` 请求头，HTTP/2 与 HTTP/3 是 `:authority` 伪头。于是同一次会话里有三个可独立取值的字段：SNI、`Host`、`:authority`。边缘的常见取值顺序是「TLS 层 SNI 选证书与虚拟主机 → HTTP 层 Host 选 origin 与 cache key」。这个顺序就是分离空间的来源：SNI 决定敲谁的门，Host 决定门后找谁。

需要记住的是可观测性差异：TLS 1.3 把证书放进加密握手，被动方失去 SAN 字段，只剩 SNI、目标 IP 与握手指纹。因此「证书只覆盖前置域」这条判据只在能解 TLS 的代理侧成立，pcap 侧看不到。

还有两个容易被忽略的载域点：HTTP/1.1 的 absolute-form 请求行（`GET http://real.tld/ HTTP/1.1`）本身也带域名，与 `Host` 头可以再次不一致，三者叠加后「代理按哪个字段路由」就成了关键；以及经 `CONNECT` 隧道转发的场景，上游只看得到目标主机名，SNI 与 Host 的关系在隧道口被切断，判定必须回到客户端侧做。

### CDN 回源决策与一致性校验的位置差异

边缘通常做三件事：按 SNI 选证书、按 Host（或 `:authority`）选回源站、按 `scheme + host + path + query` 组缓存键。缓存键一般不含 SNI，这带来两个后果——同一 URI 在不同 SNI 下命中同一缓存对象；以及缓存命中率出现与访客量不匹配的抬升，后者是可用的检测旁证。

2018 年起 AWS、Google 等先后要求 SNI 与 Host 一致，2021 年前主流 CDN 基本完成收紧：不一致时在边缘返回 4xx（各厂商错误码不同，多为 400/403）或直接断连。关键不是「哪家封了」，而是**校验点在哪一层**：

- 校验在边缘（同时看得到 SNI 与 Host）——基本封死，只有实现漏洞或配置开关能留缝。
- 校验只在回源侧（只看到 Host）——边缘仍可被借道，此时前置域的要求退化为「证书能过、域名不被拉黑」。
- 完全不校验——2018 年前的状态，今天只在自建边缘或小型 CDN 上偶见。

判断方法很直接：同一边缘 IP 上，SNI 取前置域、Host 取真实域，如果 200 且内容来自真实域，就说明校验点不在边缘。

缓存键的组成值得单独记一笔：多数厂商是 `scheme + host + path + query`，部分把 `Accept-Encoding`、Cookie 也纳入变体键（`Vary`）。`Vary` 里出现 `Host` 时跨 Host 复用彻底不可行；只有 `Accept-Encoding` 时两个 Host 共享对象，这正是「同一 URI 换 Host 仍拿到缓存内容」的成因。

边缘还有地域差异：同一厂商不同 region 的配置下发时间不同，一次复测成功不代表全局可用，判定必须带节点维度，否则会把「某节点未生效」误读成「策略已放开」。

### TLS 1.3、ECH 与可见性重排

TLS 1.3 的直接影响是被动侧丢了证书字段，SNI 成为唯一的域名级线索；这也让「SNI/Host 配对」成了少见的、仍然有效的网络侧判据。

ECH（`draft-ietf-tls-esni`）把 ClientHello 拆成两层：外层是明文的 `outer SNI`（即 `public_name`），内层是加密的真实 SNI。解密私钥在 client-facing server 手里，客户端先通过 DoH 拿到 HTTPS/SVCB 记录（RFC 9460）中的 ECHConfig 才能构造内层。结果是：

- 分离从「SNI vs Host」变成「outer SNI vs inner SNI」，而后者对第三方完全不可见。
- 只有持有 ECHConfig 私钥的前端能解开内层，**第三方无法借别人的 ECH 通道**——fronting 的「白嫖」属性消失，这是机制层面而非策略层面的封堵。
- 企业 TLS 终止代理也拿不到 inner SNI，除非代理自己充当 client-facing server 并下发自己的 ECHConfig。
- 客户端为取 ECHConfig 而发出的 DoH 查询会反向暴露「它在用哪家解析器/哪家 CDN」，成为新的旁证。
- 首次连接失败时服务端可回 `retry_configs` 让客户端重发，于是抓包里会出现「同一目标两次 ClientHello、第二次才带 ECH」的形态，这个「首包明文」本身就是判据。

### 边缘残留形态：还有哪些路径能分离

把「分离」拆成可枚举的形态，逐条标注现状，比笼统说「domain fronting 已死」有用：

| 形态 | 2026 状态 | 触发条件 |
| --- | --- | --- |
| 经典 SNI≠Host 借道公共 CDN | 已失效 | 需边缘不校验，主流 CDN 已封 |
| 空 SNI / IP 直连 + Host | 条件可用 | 边缘接受空 SNI 或有默认虚拟主机，多数只回默认站点证书 |
| HTTP/2 连接复用下的 `:authority` 漂移 | 条件可用 | 同一证书必须覆盖两个域，否则 421 |
| `alt-svc` 迁移到第三方主机 | 条件可用 | 目标站点主动声明，非攻击者可控 |
| 自有域名 CNAME 到 CDN | 可用 | 需控制域名与证书，代价是 CT 日志 |
| ECH outer/inner | 仅检测面残留 | 私钥在前端，第三方不可借 |

注意最后一行的措辞：ECH 不是「绕过了检测」，而是把可检测的字段从 SNI 换成了 IP + 指纹 + DoH 记录。判据变了，检测面并没消失。

### 检测面：从 pcap 到代理日志的四个字段

- pcap 侧：`tls.handshake.extensions_server_name`、`http.host`、`http2.headers.authority`、`tls.handshake.type`（1 = ClientHello）。
- 代理/网关侧：SNI、Host、目标 IP、证书 SAN，四元组不一致即告警，JA4/JA4H 补指纹维度。
- Sysmon 侧：EventID 22（DnsQuery）给解析结果，EventID 3（NetworkConnect）给五元组；两者结合能回答「解析到的域名」与「TLS 里声明的域名」是否一致——对内置 DoH 客户端会失效，因为解析不再经过 DNS Client API。
- 基线比规则重要：CDN 边缘天然共享 IP，大量合法站点共用同一证书，必须建「SNI ↔ Host」配对基线而不是单字段黑名单。
- 配对表要双向统计：同一 SNI 下的 Host 集合、同一 Host 下的 SNI 集合，两个方向的长尾都是异常来源；只统计一个方向会漏掉「一个前置域服务多个真实域」的复用形态。
- 时间维度也要进基线：正常 CDN 客户的绑定关系稳定，短期出现大量新配对（新注册子域 + 老边缘 IP）比单次不一致更值得报。

### 时效性：当前版本窗口与失效分层

| 能力 | 版本窗口 | 2026 状态 | 失效或生效的原因 |
| --- | --- | --- | --- |
| 借道公共 CDN 的 SNI≠Host | 2015–2018 黄金期 | 已失效 | CDN 边缘强制 SNI/Host 一致性校验 |
| 空 SNI 或 IP 直连 + Host | 全版本 | 条件可用 | 取决于边缘默认虚拟主机与证书策略 |
| HTTP/2/3 连接复用漂移 | RFC 9113 / RFC 9114 实现 | 条件可用 | 421 + 证书需同时覆盖两个域 |
| ECH outer/inner | 2023 起部分 CDN 默认提供 | 仅检测面残留 | 私钥在前端，第三方不可借道 |
| 自有域名接 CDN | 持续 | 可用 | 代价是域名与证书透明度日志暴露 |
| SNI/Host 配对检测 | 持续 | 有效 | ECH 后需叠加目标 IP + JA4 |

近 24 个月（2024–2026）的变化集中在三处：ECH 从「可选实验」变成部分 CDN 的默认行为，客户端不显式关闭时 SNI 字段就退化；HTTP/3 普及让 QUIC 握手里的 SNI 与 `:authority` 又多了一层分离点，同时 `alt-svc` 让「实际连的 IP」与「访问的域名」更容易脱钩；企业侧 DoH 强制化把「DNS 解析到哪」这条旁证削弱，检测重心进一步压到 IP 与握手指纹上。

对 CTF 与红队工程的含义：把 fronting 当作「历史形态 + 少数自建边缘」处理，默认假设公共 CDN 已封；真要用高信誉入口，走自有域名接 CDN，接受 CT 日志暴露的代价。

两条补充。其一，攻击面时效与检测规则时效不同步——ECH 让配对规则失效，但配对规则在非 ECH 流量上仍然有效，规则应按「是否观察到 `encrypted_client_hello` 扩展」分流，而不是整体下架。其二，版本窗口要按构建与套餐看：同一厂商免费套餐与企业套餐在 ECH 默认值、边缘校验强度上都可能不同；CTF 环境里更常见的是「自定义边缘 + 简化配置」，不能拿公有云行为直接推断。

## 攻击链与解题流程

### Step 1 确认边缘归属与证书覆盖

**目的**：确定目标域名落在哪家 CDN、解析到哪些边缘 IP、证书覆盖哪些名字——这是后续所有判断的前提。

**命令**：
```bash
dig +short CNAME www.target.tld
dig +short www.target.tld
openssl s_client -connect EDGE_IP:443 -servername www.target.tld </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName
```

**失败分支**：解析为空或返回内网地址 → 存在内网 DNS 视图或分流，改从代理侧日志取样。证书只有通配符（如 `*.cdn.example`）→ 记录通配范围，选同范围内的前置域，别用边缘不认的子域。

### Step 2 验证分离是否仍被接受

**目的**：判定边缘有无一致性校验。这是「能不能用」的唯一硬条件，比任何历史描述都可靠。

**命令**：
```bash
curl -sv --resolve front.tld:443:EDGE_IP https://front.tld/ -H 'Host: real.tld' -o /dev/null
curl -sv --resolve real.tld:443:EDGE_IP https://real.tld/ -o /dev/null
```

**失败分支**：403/400 或握手后被 RST → 边缘校验生效，这条路由废弃。回到 421 → 是协议复用问题，加 `--http1.1` 复测。返回 200 但正文是前置域首页 → Host 没参与路由，换一个以 Host 为路由键的边缘。

### Step 3 测缓存键与回源差异

**目的**：确认 Host 是否进 cache key、回源是否真的落到真实域。这决定信道能否稳定承载数据。

**命令**：
```bash
for h in front.tld real.tld; do
  curl -s -o /dev/null -D - --resolve $h:443:EDGE_IP https://$h/same-path -H "Host: $h" \
    | grep -Ei 'HTTP/|age:|x-cache|etag'
done
```

**失败分支**：两个 Host 的 `Age` 连续增长、`ETag` 相同 → 缓存键不含 Host，必须靠 URI 区分对象。边缘对未知 Host 回默认站点 → 换前置域；若所有前置域都回默认站点，说明该校验按「已知虚拟主机列表」做，基本无解。

### Step 4 建立最小往返信道

**目的**：验证双向可控——请求侧的 path/query/header 可写，响应侧的 body/header 可读，且顺序与长度稳定。

**命令**（伪代码，只做协议形态验证）：
```text
for seq in 0..2:
    req  = GET /p/<seq>?q=<定长 base64 段>
    resp = 读响应体, 取标记段, 记录长度与 Content-Encoding
断言: seq 顺序单调、长度方差 < 阈值、无边缘注入内容
```

**失败分支**：响应被压缩或改写（`Content-Encoding` 非 identity、边缘注入追踪头）→ 关压缩，或把数据挪到响应头。长度不稳定 → 加定长填充并记录每段长度。响应体被 WAF 关键字拦 → 换编码（先 base64url，再考虑分字符集）。

### Step 5 观测自身流量并准备回退

**目的**：在自己的观测面确认「看起来像什么」，同时准备可用回退——因为单个前置域随时可能被拉黑。

**命令**：
```bash
tcpdump -i any -s 0 -w cap.pcap 'tcp port 443'
tshark -r cap.pcap -Y 'http.request' -T fields -e http.host -e http.request.uri
zeek -r cap.pcap local && zeek-cut server_name id.resp_h < ssl.log | sort | uniq -c
```

**失败分支**：JA4 与所声明浏览器差异明显 → 换客户端栈，或直接改成真实浏览器流量形（自有域名接 CDN）。前置域被单点封禁 → 准备多域轮换，但要清楚证书透明度日志已经把域名关系公开，轮换只提高成本不消除暴露。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 经典 SNI≠Host | 边缘无一致性校验 | 前置域只用于握手，Host 指真实域 | 主流 CDN 已封；SNI/Host 配对一抓即中 |
| 空 SNI + Host | 边缘有默认虚拟主机 | 不声明 SNI，直接发 Host | 只能拿到默认站点证书，TLS 层报警；代理侧一眼可见 |
| IP 直连 + Host | 有固定边缘 IP 段 | 完全跳过域名层 | IP 信誉与段归属暴露，边缘换 IP 即失效 |
| HTTP/2 连接复用漂移 | 同一证书覆盖两域 | 先连前置域，再复用连接发另一 `:authority` | 421 概率高；`:authority` 与 SNI 仍是两个可见字段 |
| HTTP/3 + `alt-svc` | 目标站点声明 alt-svc | 后续请求迁到第三方主机 | 需要服务端配合；QUIC 侧 `alt-svc` 明文可读 |
| 自有域名 CNAME 到 CDN | 可控域名 + 合法证书 | 域名本身就是 CDN 客户，无分离 | CT 日志公开域名关系；域名信誉需养 |
| ECH 双层 SNI | 前端持有 ECHConfig | 外层 SNI 是 `public_name` | 第三方不可借；退化为 IP + JA4 检测 |
| 多前置域轮换 | 有多个可用前置域 | 按会话或时间轮换 SNI | 运维成本高；配对基线里表现为「一对多」 |
| 通配符证书借道 | 前置域证书覆盖目标子域 | 证书合法通过校验，Host 仍不同 | 需要目标落在通配范围内，选择面很窄 |
| 双 CDN 串联 | 第一跳与回源分属不同厂商 | CNAME 链跨两家，校验点可能只在前者 | 链路长、TTL 与证书链更易出错；CT 日志双份暴露 |
| 明文 HTTP 回落到 80 | 边缘对 80 端口校验更松 | 没有 SNI，只有 Host，判定字段少一个 | `X-Forwarded-*` 与 301 行为暴露；现代 CDN 强制跳 HTTPS |

变体之间的取舍只有一条主线：**前置域的信誉越高、证书越通用，越接近「看起来正常」，代价是暴露面越大**。反过来，自建边缘最自由，但域名年龄、证书签发者、IP 段归属全都在暴露面上。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `openssl s_client` | 手工指定 SNI 握手、导出证书 | `-servername`、`-connect`、`-showcerts` |
| `curl` | 分离 SNI 与 Host 复现 | `--resolve`、`-H 'Host:'`、`--http1.1`、`-w` |
| `dig` / `kdig` | CNAME 链、边缘归属 | `+short`、`CNAME`、`+trace` |
| `tshark` | 字段级提取与过滤 | `-Y`、`-T fields -e tls.handshake.extensions_server_name` |
| `Zeek` | 会话级 `ssl.log` / `http.log` | `server_name`、`host`、`id.conn` 关联 |
| `tcpdump` | 采集原始流量 | `-s 0`、`-w`、`-i any` |
| `Wireshark` | 手工看 ClientHello 扩展与 421 响应 | 显示过滤 `tls.handshake.extensions_server_name` |
| `JA4`（FoxIO） | 客户端/服务端握手指纹 | `ja4`、`ja4h`、`ja4s` 输出 |
| `mitmproxy` | 代理侧对照 SNI 与 Host | `--set connection_strategy=lazy` |
| `nghttp` | HTTP/2 `:authority` 与连接复用观测 | `-v`、`-H` |
| `sslyze` | 批量扫边缘证书 SAN 与协议栈 | `--json_out -` |
| Chrome `net-export` | 浏览器实际使用的 SNI/Host 序列 | `chrome://net-export` 导出 JSON |
| `ssldump` | 老环境下的握手字段旁证 | `-a`、`-Ad`、按端口过滤 |
| `h2spec` / `curl --http2-prior-knowledge` | 复现连接复用与 `:authority` 漂移 | `-v` 看 `:authority` 与复用连接 |

最小体检脚本（只做连通与证书覆盖判断，不实现任何隧道）：

```python
# diag_sni_host.py —— 体检：同一边缘 IP 上「SNI 可达」与「证书是否覆盖目标域」
# 用法: python diag_sni_host.py <edge_ip> <sni> <host>
import socket, ssl, sys

def handshake(ip, server_name, port=443, timeout=8):
    """以 server_name 为校验名握手，返回 (状态, 细节)"""
    ctx = ssl.create_default_context()          # 默认 CERT_REQUIRED，校验名即 server_name
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
                return "ok", tls.version()
    except ssl.SSLCertVerificationError as e:
        return "cert-fail", getattr(e, "verify_message", "") or str(e)
    except (socket.timeout, OSError) as e:
        return "net-fail", type(e).__name__

def http_head(ip, sni, host, port=443, timeout=8):
    """用 SNI 握手后发带 Host 的请求，返回状态行——SNI 与 Host 在此处分离"""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                req = ("HEAD / HTTP/1.1\r\nHost: %s\r\n"
                       "User-Agent: Mozilla/5.0 (diag)\r\nConnection: close\r\n\r\n" % host)
                tls.sendall(req.encode())
                return tls.recv(512).decode("latin-1", "replace").split("\r\n")[0]
    except Exception as e:                       # 断连同样是有信息的结论
        return "http-fail: %s" % type(e).__name__

if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("用法: python diag_sni_host.py <edge_ip> <sni> <host>")
    ip, sni, host = sys.argv[1:4]
    print("sni  handshake :", handshake(ip, sni))     # 前置域通常能过
    print("host handshake :", handshake(ip, host))    # hostname mismatch = 证书不覆盖真实域
    print("status line    :", http_head(ip, sni, host))
```

判读规则：`host handshake` 报 hostname mismatch 而 `status line` 是 200，说明该边缘在用 Host 路由且未校验一致性——经典残留形态；两者都失败，说明边缘按 SNI 白名单工作，这条路由不可用。

脚本本身是只读体检：它不构造任何隧道分帧、不发非标准方法、不修改请求语义。要扩展时优先加「对照维度」（换协议版本、换 UA、换 JA4 来源）而不是加「更强的请求」，因为判定价值在对照组差异，不在单次响应。若要把结论落成规则，输出应为 `(edge_ip, sni, host, status, cert_san)` 五元组，便于后续做配对基线聚合。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `curl` 直接访问真实域成功，`--resolve` + `Host` 却 403 | 请求的 SNI 仍是真实域，没发生分离 | 显式把 SNI 指向前置域，用 `-v` 确认 `* Connected` 后的 SNI |
| 同一 IP 上前置域通、真实域 403，改 `--http1.1` 后通 | 421 是 HTTP/2 连接复用语义，不是策略封禁 | 对比 `-v` 输出里的 `:authority` 与握手 SNI |
| 抓包看不到任何明文域名，误判为 ECH | TLS 1.3 加密了证书，但 SNI 仍在明文 | `tshark` 单独取 `tls.handshake.extensions_server_name`，无值才是 ECH |
| `Age` 增长但内容不同，误判为缓存键含 Host | 边缘对两个 Host 命中不同对象，但 `Age` 精度粗糙 | 构造同 URI 双 Host 请求，比对 `ETag` 与 `Cache-Control` |
| 用浏览器测通、脚本测不通 | UA/JA4/头顺序/HTTP 版本指纹差异触发风控 | 记录两端 JA4 与请求头顺序，逐项对齐后复测 |
| `dig` 解析到 CDN，实际访问却回源到别处 | DNS 只决定入口，回源由边缘按 Host/路径决定 | 用 `X-Cache`/`Via`/`Server` 响应头确认边缘厂商 |
| ECH 环境下仍按 SNI/Host 配对做规则，告警全空 | 内层 SNI 不可见，配对输入缺失 | 改用目标 IP + JA4 + 证书 + DoH 查询四元组，并记录规则覆盖率 |
| 把「某家 CDN 2021 年封堵」当成通用结论 | 各厂商校验点位置与时间窗不同 | 在目标边缘上跑 Step 2，以实测结果为准 |
| 复测一次成功就判定「策略放开了」 | 边缘节点/地域配置下发不一致 | 至少取三个不同地域的边缘 IP 重复 Step 2 |

## 进阶方向

- **ECH 普及后的一致性校验何去何从**：前端解开 inner SNI 后若仍比对 Host，机制上仍可封；若只在边缘解密后按 inner SNI 路由，则 `outer SNI` 与 `Host` 的配对规则彻底失效。需实测各厂商在 ECH 路径上的实际取值顺序（未验证）。
- **QUIC 握手里的 SNI 与 `:authority`**：HTTP/3 的 `Initial` 包里 SNI 与后续 `HEADERS` 帧分离更彻底，且连接迁移会影响边缘的会话绑定，这条路径上的 421 语义与 TCP 版是否一致仍需实测（未验证）。
- **证书透明度日志作为反查手段**：自有域名接 CDN 时，域名关系会出现在 CT 日志里，但目前缺少把 CT 记录与具体 C2 会话关联的公开方法，属于「观测得到、归因困难」的灰区。
- **企业侧 DoH 强制化的次生影响**：当解析全部走加密信道，「DNS 只解析到 CDN」这条旁证会变弱，检测需要新的旁证来源，例如 SVCB/HTTPS 记录查询与 ECHConfig 获取行为。
- **小型 CDN 与自建边缘的长尾**：一致性校验多在大型厂商实现，区域性 CDN 与自建反向代理（如基于 nginx/Envoy 的自定义边缘）是否校验取决于配置，这条长尾是当前唯一稳定的技术面。
- **首包重试的可利用性**：ECH 的 `retry_configs` 机制让首包可能不带 ECH，若能在首包阶段观测/注入，就能在「内层不可见」的前提下恢复一部分域名可见性；这条思路目前只有机制依据，没有公开的可行性验证（未验证）。

## 参考来源

- [RFC 6066: TLS Extensions - Server Name Indication](https://www.rfc-editor.org/rfc/rfc6066) （访问于 2026-12-14）
- [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) （访问于 2026-12-14）
- [RFC 9110: HTTP Semantics（421 Misdirected Request 定义）](https://www.rfc-editor.org/rfc/rfc9110) （访问于 2026-12-14）
- [RFC 9460: Service Binding and Parameter Specification via DNS（SVCB/HTTPS 记录）](https://www.rfc-editor.org/rfc/rfc9460) （访问于 2026-12-14）
- [Cloudflare Blog: Encrypted Client Hello - the future of SNI privacy](https://blog.cloudflare.com/encrypted-client-hello/) （访问于 2026-12-14）
- [IETF Datatracker: TLS Encrypted Client Hello (draft-ietf-tls-esni)](https://datatracker.ietf.org/doc/draft-ietf-tls-esni/) （访问于 2026-12-14）
- [MITRE ATT&CK T1090.004: Domain Fronting](https://attack.mitre.org/techniques/T1090/004/) （访问于 2026-12-14）
- [MITRE ATT&CK T1071.001: Web Protocols](https://attack.mitre.org/techniques/T1071/001/) （访问于 2026-12-14）
- [FoxIO JA4+ Network Fingerprinting](https://github.com/FoxIO-LLC/ja4) （访问于 2026-12-14）
