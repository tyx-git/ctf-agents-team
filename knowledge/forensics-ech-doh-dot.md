---
title: "CTF Forensics - ECH/DoH/DoT 下的可见性缺口"
categories: ["forensics"]
topics:
  - "ECH 的握手结构与 outer/inner ClientHello"
  - "HTTPS RR 作为 ECH 启动条件与泄露面"
  - "DoH/DoT/DoQ 对解析链证据的搬移"
  - "端点侧配置、注册表与事件日志的补证"
  - "缺口声明：能证明什么、不能证明什么"
signals:
  - "ClientHello 携带扩展 0xfe0d 且 outer SNI 为公共名"
  - "明文 DNS 中出现 type 65 的 HTTPS RR 查询"
  - "同一域名先 ECH 握手失败后明文 SNI 重试"
  - "主机存在到 1.1.1.1:443 的持续 TLS 而无 dns.log 记录"
  - "浏览器 profile 中 network.trr.mode 非 0"
  - "Windows Dnscache 注册表 EnableAutoDoh=2"
  - "TLS 1.2 流证书 SAN 覆盖域名但 Host 指向另一域"
  - "OCSP/AIA 外联先于应用数据出现"
load_when: "抓包里 SNI 只剩公共名或干脆没有 DNS 记录、而主机确实在访问外部域名时加载本文，用于判断缺口来自 ECH、DoH 还是采集点"
---

# CTF Forensics - ECH/DoH/DoT 下的可见性缺口
> **适用版本**：ECH 于 2026-03 定稿为 RFC 9849；DoH 为 RFC 8484、DoT 为 RFC 7858、DoQ 为 RFC 9250；HTTPS/SVCB 资源记录为 RFC 9460。
> **最后更新**：2026-12-14
> **覆盖**：ECH 与加密 DNS 造成的「域名不可见」缺口如何制造、在哪一层留下残迹、取证侧如何分层补证；不覆盖 TLS 内容解密。
> **参考**：文末 9 条，含 RFC 9849/9848/8484/7858/9250 与 2026 年的 ECH 部署测量。
> **边界**：与 `knowledge/forensics-tls-decrypt.md` 分工——那篇处理拿到会话密钥后的解密，本篇只处理「密钥拿不到时还剩什么」；与 `knowledge/forensics-network.md` 的连接统计互补。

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

这类题的核心不是「解出内容」，而是「证明某个域名确实被访问过」。先判缺口层级，再决定往哪一层要证据；顺序错了会在 pcap 里空转。

| 观察到的现象 | 初步判断 | 下一步 |
|---|---|---|
| 握手带 0xfe0d，outer SNI 是 `cloudflare-ech.com` 一类公共名 | ECH 生效，真实 SNI 已加密 | 转 DNS 层找 HTTPS RR，或转端点侧 |
| 握手带 0xfe0d，但随后同 IP 上有明文 SNI 的第二条握手 | GREASE ECH 或被拒后回退 | 比对两次握手的 SNI 与 ALPN，别直接判攻击 |
| 明文 DNS 里有 `type 65`/`type 64` 查询 | 客户端在取 ECHConfig | 从 HTTPS RR 的 `ech=` 与 `alpn=` 反推目标 |
| 主机持续连 443，但 `dns.log` 里该主机一条查询都没有 | DoH 生效，解析不在网内 | 找 DoH 端点 SNI，统计其流量占比 |
| DoH 端点 SNI 是 `dns.google`/`cloudflare-dns.com`/`dns.quad9.net` | 公共加密解析器 | 解析器日志不在网内，改查端点配置 |
| 端点多条流指向同一 IP 但 SNI 每流不同 | 可能是 CDN 前置或 ECH 混合 | 用证书与 421 计数交叉 |
| TLS 1.2 流证书 SAN 含目标域，但 Host 是另一域 | 证书可见才有此判据 | 转域前置卡，注意 TLS 1.3 下证书不可见 |
| 应用数据前先出现 OCSP/AIA 外联 | 证书校验旁路泄露真实身份 | 把该外联的目标域作为候选真实域名 |
| 浏览器配置里 `network.trr.mode=2/3` | 主动开启 TRR | 该 profile 的 DNS 证据全部下沉到 DoH 侧 |
| 主机侧 `DnsClient` 事件 3006/3008 数量骤降但网络仍活跃 | OS 解析器被绕过 | 与 Sysmon 22 一起看覆盖边界 |

Triage 的判定顺序是「先排除采集点，再排除 GREASE，最后才归因到 ECH/DoH」。采集点问题（snaplen、镜像口丢包、只抓了单向）在表现上与 ECH 高度相似：都是「该有的字段没有」。区别在于采集点问题会连 TCP 选项、TLS 记录长度一起缺失，而 ECH 只隐藏 SNI 与 ALPN。

## 核心知识点

### 三层加密的分工：各自挡住什么

三种机制常被混为一谈，实际挡的是不同层次：

- **ECH（RFC 9849，扩展 0xfe0d）**：把整个 ClientHello（含真实 SNI、ALPN、以及依赖域名的扩展）加密成 `ClientHelloInner`，外面套一层 `ClientHelloOuter`。被动观察者只能看到 outer 的 SNI（即 ECHConfig 里的 `public_name`）、IP 与时序。
- **DoH（RFC 8484）/DoT（RFC 7858）/DoQ（RFC 9250）**：只加密「解析」这一段。查询内容对路径上的观察者不可见，但在解析器与权威服务器之间仍是明文 DNS。
- **TLS 1.3 本身**：`Certificate` 已在加密范围内，所以「证书可见」这个前提在没有 keylog 时根本不成立——这是很多报告的第一处硬伤。

组合效果是：ECH + DoH 时，网内只剩「IP + 公共名 + 包长与时序」；但只要 DNS 仍是明文，HTTPS RR 就会把真实域名重新暴露出来（见下节）。缺口的完整性取决于最弱的一环，而不是最强的那个。

### ECH 的握手结构与可观测字段

ECHConfig 的关键字段可以直接读：`config_id`（1 字节，标识 HPKE 公钥）、`public_name`（≤255 字节，即 outer SNI）、`maximum_name_length`（用于 padding 计算）、以及 HPKE 的 `kem_id`/`kdf_id`/`aead_id`。部署分两种拓扑：**shared mode**（客户端直接连到同时充当源站的服务商）与 **split mode**（client-facing 服务商只做转发，后端终止 TLS）。

可观测的部分比想象中多：

1. **outer SNI**：几乎总是可见的公共名，本身就说明「这是一条 ECH 连接」。RFC 9849 明确把 outer SNI 的取值列为「可区分特征」，属于规范不追求隐藏的部分。
2. **扩展计数与长度**：0xfe0d 会让扩展数 +1，payload 因 padding 而呈现稳定的长度簇，可用来区分实现。
3. **接受/拒绝信号**：服务端接受 ECH 时会把 `ServerHello.random` 的前 8 字节替换为由 `ClientHelloInner.random` 派生的确认值；拒绝时按 outer 完成握手，客户端随后用 `retry_configs` 重试，或在没有可用配置时**退回明文 SNI**。
4. **HRR 与 cookie**：HelloRetryRequest 是明文的，其中的 cookie 长度与结构可能泄露后端身份（RFC 9849 §10.8）。

因此「看到 0xfe0d 就是 ECH 成功」是错的：GREASE ECH 会用随机配置发出同样的扩展，服务端必然拒绝，随后客户端明文重试。Chrome 一类实现大量发送 GREASE ECH 作为掩护，这使「0xfe0d + 明文重试」成为正常流量形态。

### HTTPS RR：ECH 的启动条件，也是最大的泄露面

ECH 的公钥必须通过 DNS 下发，载体是 HTTPS（type 65）或 SVCB（type 64）记录，规则见 RFC 9848。客户端要拿到 `ech=` 参数才能构造 inner ClientHello；没有它就只能明文连接，或者发 GREASE。

这就产生一个结构性矛盾：**要加密 SNI，客户端必须先明文（或半明文）地问一次「这个域名的 ECH 配置是什么」**。

- 若 DNS 是明文：一次 `A/AAAA` 加一次 `HTTPS(65)` 查询，足以让观察者拿到完整目标域名，ECH 的价值被抵消。RFC 9849 §10.2 直言「没有加密 DNS 时 SNI 加密意义有限」。
- 若 DNS 是 DoH：这条泄露被堵住，但代价是所有 DNS 证据都转移到 DoH 解析器侧，网内只剩「到解析器 IP 的 HTTPS」。
- 若解析器与 CDN 同属一家（例如 Cloudflare 的 DoH + Cloudflare 的 ECH）：解析器日志与边缘日志都在同一家手里，本地取证几乎无解，只能靠端点侧。

另外两个细节常被漏掉：HTTPS RR 的 `alpn=` 会暴露协议栈意图；`ipv4hint`/`ipv6hint` 会把后续连接的 IP 提前写进 DNS 应答，让「域名 → IP」的关联在 DNS 日志里就完成，不必等 TLS。

### 解析器日志：DoH 之后证据迁移到哪里

DoH 不是「没有日志」，而是「日志换了持有人」。按链路分层：

| 位置 | 能看到什么 | 拿不到什么 |
|---|---|---|
| 客户端 → DoH 端点 | 目标 IP、SNI、包长、时序 | 查询名、qtype、应答 |
| DoH 解析器 | 完整查询名、客户端 IP、时间戳 | 客户端内网身份 |
| 解析器 → 权威 NS | 查询名与递归链 | 终端真实 IP（被解析器替代） |
| 权威 NS（攻击者控制） | 解析器 IP、查询名、频率 | 终端身份 |

取证时的操作顺序：先确认主机用的是哪个解析器（SNI 或 IP 归属），再判断该解析器是否在可获取范围内（企业内部 CoreDNS/Unbound 有日志，公共解析器没有），最后才决定是否放弃 DNS 层改走端点层。

值得强调：**权威侧的日志永远拿不到终端 IP**。如果题目给的是「攻击者权威 NS 的日志」，那么里面的源 IP 是解析器地址，不能直接当成受害主机；这是 CTF 里最常见的错误归因之一。

### 端点侧补证：配置、注册表与事件缺口

网络层被抹掉后，证据在主机上：

- **Firefox**：`network.trr.mode`（0=关闭，2=TRR 优先，3=仅 TRR）、`network.trr.uri`、`network.trr.bootstrapAddress`、`network.dns.echconfig.enabled`。`prefs.js` 是明文，profile 目录里的时间戳能给出「何时开启」。
- **Chrome/Edge**：策略 `DnsOverHttpsMode`（off/automatic/secure）与 `DnsOverHttpsTemplates`，落在 `HKLM\SOFTWARE\Policies\Google\Chrome\` 或 `HKCU` 对应位置；`chrome://net-export` 的导出文件含每个连接的 SNI 与解析结果，是极强的单点证据。
- **Windows 11**：`netsh dns show encryption` 可列出每个网卡的 DoH 模板；`Get-DnsClientDohServerAddress` 读已注册的解析器；`HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableAutoDoh` 控制自动升级。
- **事件日志**：`Microsoft-Windows-DNS-Client/Operational` 的 3006（发起查询）与 3008（收到应答）只在走 OS 解析器时产生；浏览器自带 DoH 会绕过它们，于是「3006 数量与该主机的出站连接数严重不匹配」本身就是判据。Sysmon 的 EID 22（DnsQuery）同理，只覆盖 OS 解析路径。

这条覆盖边界必须写进报告：**Sysmon 22 全空不等于没有 DNS 行为，只等于「DNS 没走系统解析器」**。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| ECH draft → RFC 9849（2026-03） | 扩展 0xfe0d 与 ECHConfig 格式稳定 | 已定稿；Cloudflare 生态占绝对多数部署 |
| Firefox 内建 ECH | 与 TRR 绑定，默认开启后网内 SNI 消失 | 2023 年底起默认启用，2026 年仍是主要客户端来源之一 |
| Chrome/Android 侧 ECH | 依赖 DoH + HTTPS RR，逐步放量 | 2024 年起扩大范围，Android 17（2026）加入平台级支持（以版本窗口为准） |
| 明文 DNS | 泄露 HTTPS RR 与 A/AAAA | 未变；企业网内仍是主流，ECH 收益被抵消 |
| DoH 公共解析器 | 解析日志外流 | 未变；1.1.1.1、dns.google、dns.quad9.net 三足鼎立 |
| TLS 1.3 证书加密 | 证书不可见 | 未变；只有 TLS 1.2 或 keylog 才能看证书 |
| OCSP/AIA 外联 | 旁路泄露真实域 | 未变，RFC 9849 §10.7 专门提示此风险 |
| GREASE ECH | 造成大量「假 ECH」 | 未变；判据必须结合是否回退明文 |

## 攻击链与解题流程

### Step 1 判定缺口层级：ECH / 加密 DNS / 采集点

**目的**：先把三种成因分开。归错层会让后续所有分析白做。

**命令**：

```bash
# 1) 是否有 ECH 扩展与 outer SNI
tshark -r case.pcap -Y "tls.handshake.type==1" -T fields \
  -e ip.dst -e tls.handshake.extensions_server_name \
  -e tls.handshake.extension.type -E separator='|' | head -50
# 2) DNS 是否可见、是否有 type 65
tshark -r case.pcap -Y "dns.qry.type==65 || dns.qry.type==64" -T fields \
  -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type
# 3) 采集点自检：是否存在单向缺失与重传
tshark -r case.pcap -q -z expert | head -20
```

**失败分支**：若 pcap 完全没有 DNS 包但存在大量 443，先别写「DoH」——也可能是采集点在核心交换机只镜像了上行业务段。用「是否存在解析器方向的流量」区分：DoH 一定有到解析器 IP 的 TLS，采集缺失则连这条 TLS 也没有。

### Step 2 找目标域：从 HTTPS RR 与明文残片反推

**目的**：ECH 加密了 SNI，但启动 ECH 所需的那次 HTTPS 查询往往还在。

**命令**：

```bash
# 从 HTTPS/SVCB 应答里取 ech= 与 alpn= 参数
tshark -r case.pcap -Y "dns.qry.type==65" -T fields \
  -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.txt -e dns.resp.name
# Zeek 侧：dns.log 里所有 type 65 查询及其应答
zeek-cut ts id.orig_h query qtype_name answers < dns.log | grep -i '65'
```

**失败分支**：若 DNS 全是 DoH，此步必然失败，不要伪造结论。改从三条侧路取候选域：TLS 1.2 证书的 SAN（若存在）、OCSP/AIA 的外联目标、以及端点配置里 `network.trr.uri` 之外的 `network.dns.echconfig.enabled` 组合。三条都不成立时，明确写下「目标域不可从网络层恢复」并转 Step 4。

### Step 3 建立关联：用 outer SNI、IP 与时序把流串起来

**目的**：把「一条看不见名字的 ECH 流」挂到某个已确认的域名上，至少给出置信度。

**命令**：

```bash
# 同一 IP 上的连接序列：SNI、时间、上下行字节
tshark -r case.pcap -Y "tls.handshake.type==1 || tls.app_data" -T fields \
  -e frame.time_epoch -e ip.dst -e tls.handshake.extensions_server_name \
  -e tcp.len -E separator='|' | awk -F'|' '{print $2"\t"$3"\t"$4}' | head -80
# 解析器日志里同一时刻的查询（若有）
duckdb -c "select ts, client, qname from read_csv_auto('resolver.csv') where ts between 1000 and 1100"
```

**失败分支**：同一台 CDN 上并发数十条流时，时序关联会退化。此时改用「IP 归属 + 会话复用」：TLS session ticket 复用只在同后端间发生，把带同一 ticket 的流归为一组，比时间窗可靠。

### Step 4 端点补证：配置、事件与浏览器导出

**目的**：网络层缺口无法闭合时，唯一能给出「谁访问了什么」的是主机侧。

**命令**：

```powershell
# Windows：已注册的 DoH 解析器与自动升级策略
Get-DnsClientDohServerAddress | Format-Table -AutoSize
netsh dns show encryption
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' -Name EnableAutoDoh
# DNS 客户端事件计数（3006 发起 / 3008 应答）
Get-WinEvent -LogName 'Microsoft-Windows-DNS-Client/Operational' -MaxEvents 200 |
  Group-Object Id | Select-Object Name, Count
```

**失败分支**：若 `DnsClient/Operational` 日志被关闭或滚动覆盖，退回 `chrome://net-export` 导出文件、Firefox `prefs.js` 与 `about:networking#dns` 的历史；再不行就看 EDR 的 DNS 遥测（多数 EDR 挂在内核 WFP/ETW 上，能绕过浏览器自建解析器）。这一层拿不到就只剩流量形状，结论必须降级为「疑似」。

### Step 5 写缺口声明：区分「已证明」与「不可证明」

**目的**：CTF 判分与真实取证都要求边界清晰。把不可证明的部分写成方法学结论，而不是猜。

**命令**：

```bash
# 汇总可交付的证据面：每种证据覆盖到哪一层
python3 - <<'PY'
rows = [
    ("pcap: outer SNI", "证明连接到某 CDN", "不证明目标域"),
    ("pcap: HTTPS RR", "证明客户端在取 ECH 配置", "不证明随后用了它"),
    ("resolver log", "证明查询名与时刻", "不证明终端身份"),
    ("auth NS log", "证明解析器 IP", "不证明终端 IP"),
]
for a, b, c in rows:
    print(f"{a:<22} | {b:<26} | {c}")
PY
```

**失败分支**：若题目要求「必须给出访问过的域名」而所有层都缺，正确做法是给出候选集合并标注依据强度（例如「HTTPS RR 出现 3 次，时间与 ECH 流相差 80ms，置信中」），而不是从 IP 反查域名硬凑。

## 常见变体与绕过

1. **DoH 到公共解析器**：`dns.google`/`cloudflare-dns.com` 的 SNI 就是判据；日志在第三方手里，网内只剩流量占比。
2. **DoH 到自建解析器**：攻击者自己的域名做 DoH 端点，外观是一条普通 HTTPS；破绽在单 IP 长连接、`application/dns-message` 的内容类型与请求节律。
3. **DoT/DoQ（853）**：端口固定，最容易被防火墙直接封；封不掉时 DoT 的证书仍可见（TLS 1.2 场景）。
4. **浏览器内建 DoH**：Firefox TRR/Chrome secure 模式，绕过 OS 解析器，Sysmon 22 与 DnsClient 事件同时失效。
5. **OS 级 DoH**：Windows 11 的自动升级与 Android Private DNS，覆盖面最广，端点日志反而最全（系统会记录模板）。
6. **ECH + 明文 DNS**：最常见的「假安全」组合，HTTPS RR 直接暴露目标，取证反而变简单。
7. **ECH 被拒后回退**：`retry_configs` 不可用时客户端明文重试，pcap 里出现「加密失败 → 明文 SNI」，是明确的还原点。
8. **ODoH/代理式解析**：解析器与代理分离，客户端只见代理 IP，查询名在代理与解析器之间加密；本地取证退化为纯流量形状。
9. **DoH 混在 CDN 里**：解析器与业务共用 CDN 出口 IP，仅凭 IP 无法区分解析流量与业务流量，需要看 HTTP/2 的路径与 POST 体积。
10. **DNS over 非标端口/TCP 53**：绕开只拦 UDP 53 的策略，`dns.log` 里会出现异常的 `proto` 与端口组合。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
|---|---|---|
| `tshark` | 抽 ECH 扩展与 HTTPS RR | 过滤 `tls.handshake.extension.type==0xfe0d` 需转十进制 65037 |
| `zeek`（`dns.log`/`ssl.log`/`conn.log`） | 结构化三表关联 | `qtype_name` 含 `HTTPS`/`SVCB` |
| `dnstap` | 解析器侧实时抓取 | 需在 Unbound/BIND 侧开启 |
| `kdig`（Knot） | 手工发 DoT 查询 | `+tls` 直连 853 |
| `q`（DoQ 工具） | 验证 DoQ 可用性 | 端口 853/UDP |
| `doh`（Go CLI） | 命令行发 DoH 请求 | 便于复现 `application/dns-message` |
| `chrome://net-export` | 单机连接与解析快照 | 含 SNI 与解析结果，极强 |
| `about:networking#dns` | Firefox 解析缓存 | 配合 `prefs.js` 看 TRR 配置 |
| `netsh dns` / `Get-DnsClientDohServerAddress` | Windows DoH 配置取证 | 只读即可 |
| Sysmon EID 22 | OS 层 DNS 查询 | 浏览器 DoH 不覆盖 |
| `mitmproxy` | 观察 DoH 请求体 | 需能解密 TLS |
| Cloudflare Radar | 判断 ECH 部署面 | 宏观基线，不用于个案 |

**只读脚本：按主机统计「DNS 可见度」并标记 ECH 公共名**

```python
#!/usr/bin/env python3
# 用法: python3 dns_visibility.py conn.log dns.log ssl.log
# 目的: 对每台主机比较「出站 TLS 连接数」与「DNS 查询数」，比值异常低即存在解析缺口；
#       同时统计 outer SNI 命中 ECH 公共名的连接占比。只读，不改任何文件。
import sys, collections

PUBLIC_ECH_NAMES = ("cloudflare-ech.com", "ech.cloudflare.com")
DOH_HINTS = ("dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
             "dns.quad9.net", "doh.opendns.com", "dns.adguard-dns.com")

def load_zeek(path):
    """读取 Zeek TSV，返回 dict 列表；文件不存在时返回空列表"""
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return []
    fields, rows = None, []
    with fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif line.startswith("#") or not line.strip():
                continue
            elif fields:
                rows.append(dict(zip(fields, line.rstrip("\n").split("\t"))))
    return rows

def main(conn_path, dns_path, ssl_path):
    tls_cnt  = collections.Counter()
    dns_cnt  = collections.Counter()
    ech_cnt  = collections.Counter()
    doh_cnt  = collections.Counter()

    for r in load_zeek(ssl_path):
        src = r.get("id.orig_h", "?")
        sni = (r.get("server_name") or "").lower()
        tls_cnt[src] += 1
        if any(sni == n or sni.endswith("." + n) for n in PUBLIC_ECH_NAMES):
            ech_cnt[src] += 1
        if sni in DOH_HINTS:
            doh_cnt[src] += 1

    for r in load_zeek(dns_path):
        dns_cnt[r.get("id.orig_h", "?")] += 1

    print(f"{'主机':<16}{'TLS流':>7}{'DNS查询':>8}{'比值':>7}{'DoH流':>7}{'ECH公共名':>10}")
    for host, tls in tls_cnt.most_common():
        d = dns_cnt.get(host, 0)
        ratio = (d / tls) if tls else 0.0
        flag = "  <-- 解析缺口" if ratio < 0.5 and tls >= 10 else ""
        print(f"{host:<16}{tls:>7}{d:>8}{ratio:>7.2f}{doh_cnt[host]:>7}{ech_cnt[host]:>10}{flag}")

if __name__ == "__main__":
    a = sys.argv[1:] + ["conn.log", "dns.log", "ssl.log"][len(sys.argv) - 1:]
    main(a[0], a[1], a[2])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 GREASE ECH 当成真 ECH | 0xfe0d 出现了，但随后明文重试 | 看服务端是否接受（ServerHello 前 8 字节确认值），看 TLS 版本与 ALPN 是否突变 |
| 认为 TLS 1.3 能看到证书 | 报告里写「证书显示目标域」 | 确认流版本；无 keylog 时改看 TLS 1.2 或 CDN 日志 |
| 把 DNS 缺失一律归为 DoH | 采集点问题同样导致缺失 | 用 `-z expert` 与单向流量比例自检 |
| 用权威 NS 日志里的源 IP 当终端 IP | 归因到解析器 | 查该 IP 是否属于已知解析器网段 |
| 认为 pip 型 DoH 一定不可见 | 忽略了请求体积与节律 | 统计 POST 大小分布与固定间隔 |
| 忽略 `ipv4hint` | 只查 A 记录找不到域名 | 直接解析 HTTPS RR 的 hint 字段 |
| 把 ECH 当作「完全不可见」 | 结论过度 | 列出仍可见项：IP、outer SNI、包长、时序、OCSP |

## 进阶方向

- 用 outer SNI 的分布反推部署方：不同 CDN 的 `public_name` 命名规律不同，可作为归属线索。
- 握手包长聚类：ECH 的 padding 由 `maximum_name_length` 与实现策略共同决定，可形成弱指纹（未验证：样本量要求高）。
- 把 HTTPS RR 的 TTL 与缓存行为结合，估算客户端多久会重新泄露一次目标域。
- 端点 EDR 的 DNS 遥测是当前最可靠的一层，值得单独建基线：正常情况下每个进程的解析次数与出站连接数的比例应稳定。
- ODoH 与代理式解析普及后，本地取证可能只剩「到代理的流量形状」，需要提前建立正常基线（未验证）。

## 参考来源

- [RFC 9849: TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) （访问于 2026-12-14）
- [RFC 9848: Bootstrapping TLS Encrypted Client Hello with DNS Service Bindings](https://www.rfc-editor.org/rfc/rfc9848.html) （访问于 2026-12-14）
- [RFC 8484: DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484.html) （访问于 2026-12-14）
- [RFC 7858: Specification for DNS over TLS](https://www.rfc-editor.org/rfc/rfc7858.html) （访问于 2026-12-14）
- [RFC 9250: DNS over Dedicated QUIC Connections](https://www.rfc-editor.org/rfc/rfc9250.html) （访问于 2026-12-14）
- [RFC 9460: Service Binding and Parameter Specification via the DNS](https://www.rfc-editor.org/rfc/rfc9460.html) （访问于 2026-12-14）
- [Cloudflare: Handshake Encryption: Endgame (an ECH update)](https://blog.cloudflare.com/handshake-encryption-endgame-an-ech-update/) （访问于 2026-12-14）
- [Zscaler: Encrypted Client Hello Is Here to Stay](https://zscaler.com/blogs/product-insights/encrypted-client-hello-ech-here-stay) （访问于 2026-12-14）
- [Mozilla Support: DNS-over-HTTPS in Firefox](https://support.mozilla.org/en-US/kb/dns-over-https) （访问于 2026-12-14）
