---
title: CTF Web - 扫描器指纹与差异化响应
categories: ["web"]
topics:
  - 扫描器指纹
  - 差异化响应
  - 内容协商隐藏
  - WAF 规则落点
signals:
  - 同一 URL 更换 User-Agent 后返回 200 与 404 两种状态
  - 响应体大小随 UA 变化但响应头未声明 Vary
  - 访问日志中出现 nuclei/sqlmap/wpscan/长亭/河马等特征 UA
  - 扫描器请求缺少静态资源与 Referer，首个请求即打敏感路径
  - nginx map 或 Apache RewriteCond 中出现 $http_user_agent 分支
  - 自定义 404 页面与框架默认错误页模板明显不同
  - CDN 缓存键未包含 UA 却缓存了差异化响应
load_when: "排查站点对扫描器返回异常 404、需要设计或识别基于 UA/频率/路径的差异化响应时加载"
---

# CTF Web - 扫描器指纹与差异化响应

> **适用版本**：nginx 1.18+、Apache httpd 2.4+、PHP 7.4–8.4、Cloudflare Workers、主流商业 WAF（以版本窗口为准）
> **最后更新**：2026-12-14
> **覆盖**：扫描器指纹分层、判定规则落点、差异化响应实现、缓存一致性风险、检测面与残留证据
> **参考**：nginx map 模块文档、RFC 9110、OWASP WSTG、wpscan/nikto 源码
> **边界**：与 `knowledge/web-waf-fingerprint-bypass.md` 的分工：该文讲识别 WAF 并绕过规则，本文讲识别「扫描器」并对不同访客返回不同内容的内容协商式隐藏。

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

1. **同一路径换 UA 状态码分裂**：`curl -A "Mozilla/5.0 ..."` 得到 200，`curl -A "sqlmap/1.8"` 得到 404 或 403，说明存在 UA 判定或 UA 白名单，先记录两个响应的长度、哈希与响应头差异。
2. **响应体不同但无 `Vary`**：内容协商式隐藏如果没写 `Vary: User-Agent`，CDN 或反向代理会把某一个版本的响应缓存给所有人，缓存 HIT 率与响应体分布会暴露规则存在。
3. **404 模板不统一**：自定义 404 往往缺少框架默认的 `X-Powered-By`、favicon 引用或错误码结构，对比正常 404 与扫描器 404 的 HTML 骨架即可判断。
4. **访问日志 UA 集中**：`nuclei`、`sqlmap`、`wpscan`、`nikto`、`Xray`、`长亭`、`河马` 等 UA 出现在同一时间段，且请求路径高度集中于字典项。
5. **首包即敏感路径**：正常用户首个请求通常是 `/`、`/favicon.ico`、静态资源，扫描器首个请求常是 `/.env`、`/admin`、`/wp-login.php`。
6. **请求节奏固定**：同一 IP 在 60 秒内以近似固定间隔请求上百个路径，间隔方差极小，属于工具化扫描而非人工浏览。
7. **TLS 指纹与 UA 不一致**：UA 声称 Chrome 126，但 JA3/JA4 与 Chrome 126 的已知指纹不符，说明 UA 是伪造的，判定逻辑若只看 UA 会被绕过。
8. **200 响应是空壳**：扫描器拿到 200 但 body 只有 `<html></html>` 或固定 decoy 内容，正常浏览器拿到完整页面，属于蜜罐式差异化。
9. **robots.txt/sitemap 与真实入口不符**：robots 中列出的路径全部返回 404，真实后台不在其中，说明站点故意投喂错误资产清单。
10. **配置层出现判定痕迹**：`nginx -T` 或站点配置中出现 `map $http_user_agent`、`if ($http_user_agent ~* ...)`、`RewriteCond %{HTTP_USER_AGENT}`，可直接确认规则落点。

## 核心知识点

### 扫描器指纹的四层来源

| 层 | 可观测信号 | 稳定性 | 伪造成本 |
| --- | --- | --- | --- |
| 应用层 | UA、Accept、Accept-Language、Header 顺序、Referer、Cookie | 低（可任意改） | 极低 |
| 路径层 | 字典路径、扩展名、大小写、重复请求、编码变形 | 中（受工具字典限制） | 中 |
| 时序层 | RPS、请求间隔方差、并发数、会话时长 | 中（可加延时） | 中 |
| 传输层 | TLS JA3/JA4、HTTP/2 SETTINGS、TCP 窗口、IP 信誉 | 高（改造成本高） | 高 |

单层判定都不可靠：UA 可伪造、路径可定制、延时可注入，只有多层组合评分才能把误伤和漏判同时压下来。

### 常见扫描器家族的行为对照

| 家族 | 默认 UA 特征 | 典型路径 | 请求节奏 | 可伪造性 |
| --- | --- | --- | --- | --- |
| sqlmap | `sqlmap/x.y#stable` | 参数化 URL、`?id=1'` | 单线程慢速探测 | UA 可改，注入语法难藏 |
| nuclei | `nuclei` 或空 UA | 模板对应路径，数量大 | 高并发、短间隔 | UA 可改，模板特征仍在 |
| wpscan | `WPScan vX` | `/wp-login.php`、`/xmlrpc.php` | 中等并发 | 可改 UA，WordPress 路径固定 |
| nikto | `Mozilla/5.0 (compatible; Nikto/x)` | 大量常见文件 | 顺序遍历 | 可改，但路径字典固定 |
| Xray/长亭 | 常见伪造 Chrome UA | 爬虫式全站遍历 | 低并发、长周期 | UA 难辨，需靠 TLS/行为 |
| 河马/WEBSHELL 查杀 | 服务端本地扫描 | 文件系统遍历，不产生 HTTP | 无网络特征 | 只能从进程与文件访问看 |
| 自研 Python 脚本 | `python-requests/x` | 依字典而定 | 可调 | 极低门槛 |

### 判定规则的落点与代价

| 落点 | 能力 | 代价 | 失效条件 |
| --- | --- | --- | --- |
| nginx `map` + `return` | 请求进入 upstream 前即可分流，性能好 | 需 reload，规则静态 | 无法读取 body，动态 IP 名单需外部文件 |
| Apache `mod_rewrite` | 可按 UA/路径/头组合 | 每条请求都过 rewrite 引擎 | 规则多时性能下降 |
| CDN Edge Worker | 可在边缘按 UA/地理/频率分流 | 依赖 CDN，调试困难 | 源站被直连时绕过 |
| 应用中间件 | 可读 session、业务上下文 | 请求已占用后端资源 | 静态文件不经过应用 |
| WAF 自定义规则 | 可引用情报库与 JA3 | 规则语法受厂商限制 | 只覆盖接入 WAF 的流量 |
| HAProxy ACL | 四层/七层均可判定 | 需维护 ACL 文件 | 与后端头解析不一致 |

### 组合评分：把「像扫描器」量化为分数

```text
score = 0
if ua in scanner_ua_list:            score += 3
if header_order != browser_order:    score += 1
if path in probe_dictionary:         score += 2
if no_referer and no_static_asset:   score += 2
if rps > 20 and interval_var < 0.1:  score += 3
if ja4 not in browser_ja4_set:       score += 2
if ip in cloud_scanner_ranges:       score += 2

if score >= 6: return decoy_response()
elif score >= 4: return challenge_page()
else: return normal_response()
```

阈值需要按业务调：对公开站点，误伤真实用户的代价高于漏判；对后台入口，宁可误判也要返回 404。

### 差异化响应与缓存一致性

`Vary: User-Agent` 是正确做法，但会让 CDN 缓存键按 UA 爆炸，命中率骤降。工程上常见的折中：

- 判定结果写入 cookie（如 `__v=1`），后续请求按 cookie 分流，缓存键只加 cookie。
- 对判定为扫描器的响应加 `Cache-Control: no-store`，避免 decoy 页面被缓存给真实用户。
- 对正常响应保留长缓存，但缓存键必须能区分「是否经过判定」。
- 若使用 `Vary`，确认 CDN 支持并按 UA 归一化（部分 CDN 只按 UA 的 hash 前缀分组）。

**残留证据/检测点**：`Age` 与 `X-Cache` 头、同一 URL 在不同 UA 下的 `ETag` 是否相同、CDN 日志中 `cacheStatus` 与 UA 的交叉分布。

### 蜜罐式 404 与假 200 的取舍

- 统一 404：实现简单，但扫描器可通过「所有路径都 404」判断站点做了拦截。
- 假 200 空壳：扫描器难以区分「不存在」与「存在但无权限」，但会污染正常用户对 404 的预期。
- 假 200 带假漏洞：可拖延攻击者，但会显著增加日志噪声与误报风险。
- 动态 decoy：按路径生成与站点风格一致的假页面，成本最高，效果最好。

**残留证据/检测点**：decoy 模板在多个路径重复使用、响应时间与正常页面差异过大、`Server`/`X-Powered-By` 与站点其他页面不一致。

**判定上线后的观测指标**

| 指标 | 计算方式 | 健康区间 | 异常含义 |
| --- | --- | --- | --- |
| 误伤率 | 被判定为扫描器的真实用户 / 全部真实用户 | < 0.1% | 白名单过严或 JA4 集合缺失 |
| 漏判率 | 通过判定的扫描请求 / 全部扫描请求 | 依业务容忍度 | 评分阈值过低 |
| 缓存命中率 | CDN HIT / 总请求 | 与改造前持平 | `Vary` 引入导致缓存键爆炸 |
| decoy 触发率 | decoy 响应 / 总响应 | 与扫描量同阶 | 规则误伤正常爬虫 |
| 平均判定延迟 | 规则执行耗时 | < 5ms | 正则过复杂或外部名单 IO 阻塞 |

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| UA 黑名单 | 早期 WAF/nginx 时代 | 扫描器不换 UA | 已失效，主流工具默认随机 UA |
| UA 白名单 | 任意版本 | 用户群固定、UA 可控 | 条件可用，API 客户端与旧浏览器易误伤 |
| nginx map 判定 | nginx 0.9.x+ | 可改配置并 reload | 可用，仍是自建站首选 |
| JA3/JA4 指纹 | 云 WAF 2022+ 普及 | TLS 在边缘终止 | 条件可用，直连源站即绕过 |
| Edge Worker 差异化 | Cloudflare Workers 2018+ | 流量必经 CDN | 可用，需处理缓存键 |
| WAF 自定义规则 | 各厂商 | 规则可写、有配额 | 条件可用，复杂逻辑受限 |
| 蜜罐假 200 | 任意 | 响应不被缓存 | 可用，注意 `no-store` |
| 频率+间隔判定 | 任意 | 有状态计数 | 可用，分布式扫描可绕过 |

## 攻击链与解题流程

### Step 1 —— 确认前置层与缓存层

**目的**：判断请求是否经过 CDN/WAF，以及是否存在可被差异化的边缘节点。

```bash
curl -sI https://target.example/ | egrep -i 'server|cf-ray|x-cache|via|age|x-served-by|x-varnish'
dig +short target.example
curl -s https://target.example/cdn-cgi/trace
```

**失败分支**：若响应头无任何 CDN 特征，但 DNS 指向云厂商 IP，可能是四层代理；改用 `mtr` 与证书链确认。若站点禁止 HEAD，改用 `curl -s -o /dev/null -w '%{http_code} %{size_download}'`。

### Step 2 —— 建立正常访客基线

**目的**：用完整浏览器头获取一组参照响应，后续所有差异都相对它计算。

```bash
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'
curl -s -A "$UA" -H 'Accept: text/html,application/xhtml+xml' -H 'Accept-Language: zh-CN,zh;q=0.9' \
  https://target.example/ -o base.html -D base.hdr
sha256sum base.html; wc -c base.html
```

**失败分支**：若基线本身被判定为机器人（返回 challenge），换住宅 IP 或真实浏览器抓包；不要用同一个出口反复试，会把 IP 打进黑名单。

### Step 3 —— 触发判定并记录差异

**目的**：分别用扫描器 UA、空 UA、异常头顺序请求同一 URL，确认响应是否分裂。

```bash
for ua in "sqlmap/1.8" "nuclei" "Mozilla/5.0" ""; do
  code=$(curl -s -o /tmp/r.html -w '%{http_code}' -A "$ua" https://target.example/)
  printf '%-14s %s %s %s\n' "${ua:-<empty>}" "$code" "$(wc -c </tmp/r.html)" "$(sha256sum /tmp/r.html | cut -c1-12)"
done
```

**失败分支**：若所有 UA 响应一致，判定可能基于路径或频率；改测 `/.env`、`/admin`、`/wp-login.php`，并观察是否只有敏感路径触发 404。

### Step 4 —— 定位规则落点

**目的**：区分「边缘判定」与「源站判定」，为后续验证确定观察点。

```bash
# 直连源站（若能拿到源站 IP）与经 CDN 的响应对比
curl -s -o cdn.html -w 'cdn %{http_code} %{size_download}\n' -A 'sqlmap/1.8' https://target.example/
curl -sk -o origin.html -w 'origin %{http_code} %{size_download}\n' --resolve target.example:443:203.0.113.10 \
  -A 'sqlmap/1.8' https://target.example/
diff <(head -c 400 cdn.html) <(head -c 400 origin.html)
```

**失败分支**：直连被 SNI/Host 校验拒绝时，加 `--resolve` 保持 SNI 为域名；若源站只允许 CDN 回源 IP，需要从证书透明度日志或历史 DNS 找旧源站。

### Step 5 —— 验证缓存一致性与残留

**目的**：确认差异化响应不会被缓存串味，并找出可被取证/审计的痕迹。

```bash
for i in 1 2 3; do
  curl -s -o /dev/null -D - -A 'sqlmap/1.8' https://target.example/ | egrep -i 'HTTP/|age|x-cache|cf-cache-status|vary'
done
curl -s -A 'sqlmap/1.8' https://target.example/ | sha256sum
```

**失败分支**：若第二次请求返回正常页面，说明 decoy 未被缓存或缓存键含 UA；若正常用户也收到 decoy，说明 `Vary` 缺失且缓存被污染，这本身就是可报告的缺陷。

## 常见变体与绕过

1. **纯 UA 黑名单**：只匹配 `sqlmap|nikto|nmap`，改 UA 即绕过；检测上看 UA 分布是否只有少数固定值。
2. **路径白名单判定**：只对 `/admin`、`/login` 启用判定，其他路径不设防；扫描器改打其他路径即可。
3. **频率阈值 + 令牌桶**：按 IP 限速，超过阈值返回 429；分布式扫描或慢速扫描可绕过。
4. **JA4/TLS 指纹**：在边缘按 ClientHello 判定，UA 伪造无效；但直连源站或使用真实浏览器内核可绕过。
5. **Header 顺序与大小写**：按头顺序识别非浏览器客户端；HTTP/2 下头顺序被规范化，判定会失效。
6. **IP 信誉段**：云厂商出口 IP 直接判定为扫描器；住宅代理可绕过。
7. **蜜罐假 200**：对判定为扫描器的请求返回带假漏洞的页面，诱导攻击者浪费 time；检测看 decoy 模板复用。
8. **反向诱捕**：记录扫描器请求并封禁，同时把封禁名单同步到 WAF；检测看封禁时间与请求序列。
9. **双层差异化**：CDN 层返回 404，源站层正常；只有直连源站才能看到真实页面。
10. **时间窗判定**：仅在业务低峰或攻击窗口启用严格判定，其他时段放行；检测看规则生效的时间分布。
11. **Cookie 粘性判定**：首次判定后写 cookie，后续按 cookie 分流；清 cookie 即回到未判定状态，检测看同一 IP 的 cookie 反复重建。
12. **多级缓存错配**：边缘节点与源站各自缓存不同版本，同一 UA 在两次请求间看到不同页面；检测看 `Age` 跳变与 `ETag` 不一致。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| curl | 构造 UA/头顺序/HTTP 版本 | `-A`、`-H`、`--http2` |
| nginx `map` | 按 UA/路径分流 | 需 reload |
| Apache `mod_rewrite` | 条件重写与 404 | 注意性能 |
| Cloudflare Worker | 边缘差异化 | 需处理缓存键 |
| HAProxy ACL | 四层/七层判定 | 与后端头解析可能不一致 |
| Python `urllib` | 批量对比响应 | 只读脚本，见下 |
| tcpdump | 抓 ClientHello | 看 JA3 原始字段 |
| Zeek | 连接级日志 | `ssl.log`、`http.log` |
| jq | 解析 JSON 日志 | 统计 UA 分布 |
| GoAccess | 访问日志可视化 | 看 UA/路径分布 |
| wpscan | WordPress 扫描器 | 自带 UA，可改 |
| nikto | 通用 Web 扫描器 | 请求特征明显 |

```python
# read-only: 对同一 URL 用多组 UA 发起 GET，比较状态码/长度/哈希，不修改目标
import hashlib
import urllib.request

URL = "https://target.example/"
UAS = {
    "chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
    "sqlmap": "sqlmap/1.8#stable (https://sqlmap.org)",
    "empty": "",
}
for name, ua in UAS.items():
    req = urllib.request.Request(URL, headers={"User-Agent": ua} if ua else {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read()
            print(f"{name:8} {r.status} {len(body):>7} {hashlib.sha256(body).hexdigest()[:12]} {r.headers.get('Vary')}")
    except Exception as e:
        print(f"{name:8} ERR {e}")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只测首页 | 首页一致就判定无差异化 | 改测敏感路径与静态资源，比较三组响应 |
| 忽略 `Vary` | 正常用户收到 decoy | 连续请求看 `Age`/`X-Cache` 与 body 哈希 |
| UA 白名单误伤 | API 客户端、旧浏览器被 404 | 用真实客户端样本回放，统计误伤率 |
| 规则泄露 | 404 页面含规则名或版本 | 检查响应体与响应头中的厂商指纹 |
| 只测 HTTP/1.1 | HTTP/2 下头顺序规范化导致判定失效 | `curl --http2` 重测同一组用例 |
| 忽略 IPv6 | 只对 IPv4 生效 | `curl -6` 直连源站对比 |
| 日志仍记录真实 IP | 以为隐藏了，日志里全有 | 查 CDN 回源日志与源站 access log |

## 进阶方向

- 被动指纹：从 CDN 边缘日志提取 JA4 与 UA 的联合分布，建立基线而非黑名单。
- 博弈视角：扫描器可随机化 UA/延时/路径，判定方需转向「行为序列」而非单请求特征。
- 隐私合规：差异化响应可能构成对特定群体的歧视性对待，企业环境需评估。
- 与蜜罐联动：把 decoy 页面与蜜罐指纹结合，记录攻击者后续行为。
- 自动化验证：用合成流量持续回放，监控规则误伤率与漏判率。
- 证据保全：差异化本身会成为取证线索，规则配置、decoy 模板与日志应一并留存。

## 参考来源

- [nginx map 模块](https://nginx.org/en/docs/http/ngx_http_map_module.html)（访问于 2026-12-14）
- [RFC 9110 HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)（访问于 2026-12-14）
- [MDN Vary](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary)（访问于 2026-12-14）
- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)（访问于 2026-12-14）
- [Apache mod_rewrite](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html)（访问于 2026-12-14）
- [wpscan 源码](https://github.com/wpscanteam/wpscan)（访问于 2026-12-14）
- [nikto 源码](https://github.com/sullo/nikto)（访问于 2026-12-14）
- [Cloudflare Workers 文档](https://developers.cloudflare.com/workers/)（访问于 2026-12-14）
