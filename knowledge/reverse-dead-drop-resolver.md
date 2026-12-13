---
title: "CTF Reverse - Dead Drop Resolver"
categories: ["reverse"]
topics:
  - "公开内容取址模型"
  - "内容指纹与签名校验"
  - "平台接口与 raw 路径差异"
  - "访问行为暴露面"
  - "回退链与内容轮换"
signals:
  - "样本对 gist.githubusercontent.com、pastebin.com/raw、reddit.com/.../.json 一类只读端点发起偶发请求"
  - "请求频率极低（小时级或天级），与常规 C2 心跳节奏明显不同"
  - "配置里只有平台 URL、签名公钥或哈希，没有直接 C2 域名"
  - "取回的文本里含第二跳 URL 或配置块，并带 HMAC/签名校验逻辑"
  - "请求带固定 User-Agent/Referer，且与宿主平台客户端不符"
  - "主机先访问博客或社交页面，随后才出现后续外联"
  - "同一账号、页面或 gist 在多个样本中被重复引用"
load_when: "当样本只含公开平台 URL 与校验材料、以极低频率读取外部文本，或需要判断 dead drop 取址在当前平台政策下是否仍可读、会留下哪些访问痕迹时加载本文。"
---

# CTF Reverse - Dead Drop Resolver

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100) / Ubuntu 24.04 (kernel 6.8) / macOS 15；平台侧以 2025–2026 年公开 API 与网页结构为准
> **最后更新**：2026-12-14
> **覆盖**：覆盖 GitHub Gist、Pastebin、Reddit、Telegram 频道预览、Steam/YouTube 公开页、IPFS 与 Wayback 作为取址面；不覆盖完整隐蔽信道加密协议与平台账号对抗
> **参考**：GitHub REST 文档、Pastebin API 文档、Reddit API 文档、MITRE ATT&CK T1102
> **边界**：与 `knowledge/misc-malware-analysis.md` 分工——该文负责样本通用分析与检测基线，本文只讲 dead drop 的取址面选择、内容校验与平台时效性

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

Dead drop 的关键是「低频 + 只读 + 内容里带下一跳」。它常被误判为正常更新检查或 RSS 抓取，所以要先确认取回内容是否被解析成地址/配置。

1. **看到** 样本对 `gist.githubusercontent.com`、`pastebin.com/raw/`、`reddit.com/r/.../.json` 之类路径发起请求 → **意味着** 从公开内容取址，而非直连 C2 → **下一步** `strings -a sample.bin | grep -Eo 'https://(gist\.githubusercontent|pastebin|reddit|telegra\.ph|t\.me|steamcommunity)[^"'"'"' ]*' | sort -u`。
2. **看到** 请求间隔是小时或天级，且每次都带 `If-None-Match`/`If-Modified-Since` → **意味着** 用缓存协商降低流量特征 → **下一步** 在代理日志里按 URL 聚合时间戳，统计中位间隔与 304 比例。
3. **看到** 取回文本里出现 `BEGIN`、长 base64 块或 `http` 二次拼接 → **意味着** 内容即配置/下一跳地址 → **下一步** 把响应体落盘，用 `base64 -d` 与 `strings` 逐层还原，但不要执行。
4. **看到** 代码路径里有 HMAC/Ed25519 验签，失败则 `return` → **意味着** 取址面被当作不可信输入，防的是平台内容被篡改 → **下一步** 定位公钥/密钥来源，确认是否硬编码在主样本里。
5. **看到** 请求 User-Agent 与平台客户端一致但 `Accept-Language`、TLS 指纹不符 → **意味着** 伪造 UA 的脚本客户端 → **下一步** `tshark` 取 `http.user_agent` 与 `tls.handshake.ja3`，与真实浏览器对照。
6. **看到** 同一 URL 在多台主机上被访问但内容各不相同（按 IP/时间返回不同内容）→ **意味着** 平台侧按地域/登录态定制页面，抓到的不是同一份内容 → **下一步** 用无登录、同出口的 `curl` 复现，比较响应哈希。
7. **看到** 取回内容在数小时后变化，样本行为随之切换 → **意味着** 内容被人工轮换，属于运营窗口 → **下一步** 对 URL 做定时快照（Wayback/本地），比对 `Last-Modified` 与内容哈希。
8. **看到** 页面引用了境外图床或短链 → **意味着** 可能是二级跳板或统计埋点 → **下一步** 只记录不跟进，避免在取证时反向暴露访问者 IP。

## 核心知识点

Dead drop 把「地址」从 DNS/硬编码挪到公开内容里：植入体只认平台域名，真正下一跳写在页面、gist、评论或频道消息中。它牺牲实时性，换取没有自建基础设施、难以按域名封禁。

### 取址模型：内容即地址

典型流程是「平台 URL → 取文本 → 解析标记 → 得到下一跳或配置」：

```text
url = "https://gist.githubusercontent.com/<user>/<id>/raw/<file>"
body = http_get(url, ua=browser_like, timeout=10)
blob = between(body, "<!--cfg-->", "<!--/cfg-->")   # 标记或 JSON 字段
cfg  = json.loads(b64decode(blob))
next_url, pubkey, expire = cfg["u"], cfg["k"], cfg["e"]
```

要点：

- 平台域名必须是**高信誉、难整体封禁**的；同一封信可挂在多个平台做冗余。
- 内容必须可匿名读取（无登录、无 cookie），否则植入体需要账号，暴露面骤增。
- 解析要容错：平台会改模板、加 CSP 提示、插入统计脚本，纯正则抓 HTML 极易碎。
- 取址结果应带**过期时间**，过期后回退到备用地址，避免长期指向已失效内容。

### 内容指纹与完整性校验

公开内容任何人都能改（账号被盗、平台审核替换、DNS 劫持），所以取址结果必须当不可信输入：

- **哈希固定**：配置里带 `sha256(content)` 或对 `u` 的哈希，取回后比对；能防篡改，但不能防「整段替换 + 同步换哈希」——所以哈希要硬编码在主样本里。
- **签名**：对 `u || expire || nonce` 做 Ed25519/HMAC，公钥或对称密钥编译进样本。HMAC 的问题是一旦样本被逆出密钥，攻击者可伪造内容。
- **规范化**：签名前必须固定编码（UTF-8、去尾空白、字段排序），否则平台加一个换行就验签失败。
- **单调性**：内容带 `version`/`issued_at`，客户端只接受比本地新的版本，防重放旧配置把样本打回旧 C2。
- **可否认性**：内容本身应是密文或无关文本，标记只在客户端约定；但平台仍可读元数据。

### 平台接口差异：API、raw 与页面解析

| 平台 | 匿名可读路径 | 关键限制 | 稳定性 |
| --- | --- | --- | --- |
| GitHub Gist | `GET /gists/{id}`（API）、`gist.githubusercontent.com/.../raw/...` | 未认证 API 约 60 次/小时；raw 无此限制但走 CDN | 高，路径长期稳定 |
| Pastebin | `https://pastebin.com/raw/<key>` | 内容可设过期；免费 API 有频率与档位限制 | 中，公开 paste 可能被删 |
| Reddit | `<permalink>.json`、`/user/<name>/comments.json` | 2023 年起 API 收紧，匿名 JSON 受 UA/频率影响 | 中，常被 403/限流 |
| Telegram 频道 | `https://t.me/s/<channel>` 网页预览 | 仅公开频道；预览可能延迟 | 中高，取决于频道是否公开 |
| Steam 资料 | `?xml=1` 资料 XML | 只含公开字段；评论需登录 | 中，字段随页面改版 |
| YouTube | 视频描述/页面 JSON | Data API 需 key 且有配额（约 1 万单位/日） | 中，抓页面易被反爬 |
| IPFS | `https://<gateway>/ipfs/<cid>` | 内容寻址、不可改；依赖网关可用性 | 高（内容），中（网关） |
| Wayback | `https://web.archive.org/web/<ts>/<url>` | 快照非实时；可被排除抓取 | 高，适合回退 |

选择顺序通常是：先看目标网络放行哪些平台，再选「有 raw/API 路径、无需登录、内容可长期保存」的那一个。

### 与 SaaS 中继的分工

两者都用第三方基础设施，但语义相反：

- **Dead drop**：单向、拉取、无令牌、极低频；控制端写内容，植入体读内容。优势是没有可直接封的 bot/频道凭证，内容公开也难以证明归属；劣势是延迟高、无回执、内容可能被删。
- **SaaS 中继**：双向、轮询或 webhook、有 bot token；优势是实时与可确认；劣势是令牌泄露即信道失守，平台审计能看到 bot 行为。
- 实践中常组合：用 dead drop 下发「当前可用的 SaaS 频道/令牌」，SaaS 承担后续交互；这样即使 SaaS 被封，取址面仍在。

### 访问行为的暴露面

取址请求本身就是证据，且暴露方向往往被忽略：

- **平台侧**：源 IP、时间、UA、Referer、TLS 指纹、账号（若有登录）；公开页也会记录 CDN 访问日志。
- **本地侧**：URL 进代理日志、DNS 日志（若未用 DoH）、浏览器历史（若借浏览器组件）、崩溃转储。
- **关联侧**：同一 gist/频道被多个样本引用，会把不同受害者归并到同一运营者；内容编辑时间与控制端活动时间可对齐。
- **取证反向暴露**：分析人员在样本里看到 URL 后直接浏览器打开，会把分析机 IP 暴露给运营者；应先离线、经代理或只取缓存。

### 时效性：当前版本窗口与失效分层

- **版本窗口**：GitHub REST 仍保持 `2022-11-28` 版本头，Gist raw 路径稳定；Pastebin raw 长期可用但内容生命周期由创建者控制；Reddit 在 2023 年 API 调整后匿名读取更不稳定；Telegram 频道预览与 Steam XML 属页面级接口，随改版漂移。
- **原语仍成立**：公开内容可匿名读取这一点没有变，低频取址仍能工作。
- **条件可用**：需要目标出口放行对应平台；需要内容未被删除；若平台要求登录/验证码（如部分社交页面），脚本取址即失败。
- **已失效或大幅收窄**：X/Twitter 自 2023 年起免费档基本只保留写权限，读回取址需付费档；Reddit 未认证高频 JSON 读取常被 403；用短链跳转隐藏落点，会因短链服务风控与备案审查而不稳。
- **近 24 个月变化（2024–2026）**：平台对自动化抓取的 UA/频率判定更严；Wayback 对部分站点排除抓取，回退面变窄；IPFS 公共网关可用性波动，固定 CID 仍可读但需多网关冗余。

## 攻击链与解题流程

以下用于 CTF 复现或授权评估中的取址链验证，内容为本地构造，不含真实运营账号。

### Step 1 选定平台并验证匿名可读

**目的**：确认无登录、无 cookie 也能拿到内容，且出口放行。

**命令**：

```bash
for u in \
  "https://gist.githubusercontent.com/<user>/<id>/raw/test.txt" \
  "https://pastebin.com/raw/<key>" \
  "https://www.reddit.com/r/test/comments/<id>.json"; do
  echo "== $u"
  curl -sS -o /dev/null -D - --max-time 8 -A 'Mozilla/5.0' "$u" | grep -Ei 'HTTP/|content-type|last-modified|etag|x-ratelimit'
done
```

**失败分支**：403/429 说明 UA 或频率被判定为自动化，换 raw 路径或降低频率；302 到登录页说明该内容非公开，换平台；超时说明出口不放行，先查代理白名单。

### Step 2 发布指针与签名材料

**目的**：验证「写内容 → 客户端读取 → 验签通过」的完整闭环。

**命令**：

```bash
printf 'v=1\nu=https://example.invalid/next\nn=%s\n' "$(date +%s)" > cfg.txt
sha256sum cfg.txt
gh gist create --public cfg.txt          # 仅演示；真实场景用一次性账号与隔离网络
curl -sS "https://gist.githubusercontent.com/<user>/<id>/raw/cfg.txt"
```

**失败分支**：gist 创建失败先查 `gh auth status` 与 scope；内容被平台转义导致哈希变化时，改为对 base64 文本做哈希；发布后被立即删除说明触发了平台审核关键词。

### Step 3 客户端取回与解析

**目的**：稳定解析标记，拿到下一跳并做基本校验。

**命令**：

```python
body = requests.get(url, headers={"User-Agent": UA}, timeout=10).text
m = re.search(r"<!--cfg-->(.*?)<!--/cfg-->", body, re.S)
if not m:
    raise ValueError("marker missing")
cfg = json.loads(base64.b64decode(m.group(1)))
assert sha256(cfg["u"].encode()).hexdigest() == cfg["h"]
```

**失败分支**：标记缺失多半是平台改模板或内容被截断；base64 解码失败检查是否被 HTML 转义（`&amp;`）；哈希不符先确认换行/编码，再判断是否被篡改。

### Step 4 校验失败的回退链

**目的**：主地址失效时仍能取到可信配置，且回退不降低安全性。

**命令**：

```text
try:  main = fetch(primary); verify(main)
except: 
  for alt in [wayback(primary, "2026"), mirror_gist, dns_txt(seed_domain)]:
      try: cfg = verify(fetch(alt)); break
      except: continue
  else: sleep(backoff); exit
```

**失败分支**：回退内容验签失败说明镜像被替换，直接丢弃而不是降级为「不校验」；所有回退都失败时保持静默，不要回连硬编码地址形成第二信道。

### Step 5 轮换与访问观测

**目的**：确认访问模式可解释，并在结束后撤销内容。

**命令**：

```bash
# 平台侧看访问统计/审计；本地看代理日志中的 URL 与时间
grep -F "$URL" /var/log/proxy/access.log | awk '{print $4, $9}' | sort | uniq -c
# 结束后删除 gist/paste，或把内容改为无效标记，验证客户端进入静默
```

**失败分支**：删除后样本仍能取到内容，说明命中了 CDN/浏览器缓存或 Wayback 快照；此时需接受内容已扩散，改用新地址并更换公钥。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| GitHub Gist raw | 出口放行 GitHub | 路径稳定、可匿名读、支持版本历史 | 内容公开可枚举；API 限流 60 次/小时 |
| Pastebin raw | 出口放行 Pastebin | 极简、纯文本 | 免费内容会过期，可能被举报删除 |
| Reddit 评论 `.json` | 目标不拦 Reddit | 藏在正常讨论里，语义自然 | 2023 后匿名读常 403，UA 敏感 |
| 博客文章/评论区 | 有可发评论的站点 | 内容与站点主题混同 | 审核删除、IP 记录、评论区反爬 |
| Telegram 频道预览 | 公开频道 | 更新快、可编辑 | 频道可被封，预览有延迟 |
| Steam 资料 XML | 出口放行 Steam | 资料字段稳定、无需登录 | 字段有限，改版会破坏解析 |
| YouTube 视频描述 | 出口放行 YouTube | 描述可改、可放长文本 | 抓页面易被反爬，API 有配额 |
| GitHub issue/commit 评论 | 有公开仓库写权限 | 混在开发流量里 | 仓库可被举报，账号关联强 |
| IPFS 固定 CID | 有可用网关 | 内容不可改、天然去重 | 网关可用性波动，CID 公开可查 |
| Wayback 快照 | 主地址已删除 | 提供历史回退 | 非实时，且可能被站点排除 |

绕过的核心不是换平台，而是**把「地址」变成「内容里的一段密文」**：平台只看到噪声，真正的落点由客户端解密得到。代价是密钥管理，且平台仍能看到访问时间与源 IP。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 / 用法 |
| --- | --- | --- |
| `curl` | 验证匿名可读与缓存头 | `-sS -D - -A '<UA>' --max-time 8`、`-H 'If-None-Match: ...'` |
| `jq` | 解析 Gist/Reddit JSON | `jq -r '.files[].raw_url'`、`jq -r '.data.children[].data.body'` |
| `gh` | 创建/读取 gist 与 issue 评论 | `gh gist create --public`、`gh api gists/<id>` |
| `python-requests` | 实现带超时与重试的取回 | `Session`、`timeout=(3,10)`、`headers` |
| `BeautifulSoup`/`lxml` | 从 HTML 中提取标记 | `soup.find(string=re.compile(...))` |
| `waybackpy` | 查询/保存 Wayback 快照 | `WaybackMachineSaveAPI(url).save()` |
| `openssl dgst` | 计算/校验内容哈希 | `openssl dgst -sha256 cfg.txt` |
| `gpg` | 验证分离签名（替代 HMAC） | `gpg --verify cfg.sig cfg.txt` |
| `mitmproxy` | 观察客户端真实请求头与重定向 | `mitmproxy -p 8080`、`--set connection_strategy=lazy` |
| `tshark` | 从 pcap 提取 URL 与 UA | `-Y http.request -T fields -e http.host -e http.request.uri -e http.user_agent` |
| `Zeek` | 生成 `http.log`/`dns.log` 做时间线 | `zeek -r cap.pcap`，再用 `zeek-cut` |
| `torsocks` | 取证时隔离分析机源 IP | `torsocks curl ...`（仅隔离，不代表匿名） |

下面的脚本只做「取址体检」：取回内容、报告状态与元数据、按需校验 HMAC，不执行任何取回内容。

```python
#!/usr/bin/env python3
# 用途：dead drop 取址面体检（取回文本、算哈希、可选 HMAC 校验，不执行内容）
import argparse
import hashlib
import hmac
import json
import sys
import urllib.request


def fetch(url: str, ua: str, timeout: float = 10.0):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read()
        meta = {
            "status": resp.status,
            "content_type": resp.headers.get("Content-Type"),
            "last_modified": resp.headers.get("Last-Modified"),
            "etag": resp.headers.get("ETag"),
            "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        return body, meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--ua", default="Mozilla/5.0 (compatible; probe/1.0)")
    ap.add_argument("--hmac-key", help="若内容应带 HMAC，给出十六进制密钥")
    ap.add_argument("--hmac-hex", help="内容末尾的 HMAC 十六进制值")
    args = ap.parse_args()

    try:
        body, meta = fetch(args.url, args.ua)
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}")
        return 2

    print(json.dumps(meta, ensure_ascii=False, indent=2))

    if args.hmac_key:
        key = bytes.fromhex(args.hmac_key)
        got = hmac.new(key, body, hashlib.sha256).hexdigest()
        # 只比较，不打印密钥；失败返回非零便于流水线判断
        ok = hmac.compare_digest(got, (args.hmac_hex or "").lower())
        print(f"hmac={'ok' if ok else 'mismatch'} expected={args.hmac_hex}")
        return 0 if ok else 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

判读：`sha256` 在同一 URL 两次取值间变化，说明内容被轮换或平台返回了定制页；`content_type` 是 `text/html` 却期望纯文本，说明命中了登录/拦截页；`last_modified` 缺失的 CDN 路径不要依赖它做版本判断。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 同一 URL 两次取回哈希不同 | 平台按地区/登录态返回不同页面，或内容被轮换 | 用同一出口、无 cookie 的 `curl` 连续取三次比对；同时记录 `ETag` |
| 标记解析偶尔失败 | HTML 被平台转义或插入统计脚本 | 保存原始字节，搜索标记的 HTML 实体形式；改用 API/raw 路径 |
| 验签总是失败 | 规范化不一致（换行、字段顺序、编码） | 对同一内容分别算原文与 `strip()+sort` 后的哈希，定位差异 |
| 取回内容含下一跳但样本不连 | 版本号未更新/过期时间已过/公钥不匹配 | 检查 `version`、`expire` 与本地状态；打日志确认进入哪个分支 |
| 403 但浏览器能打开 | UA/频率/TLS 指纹被判定为自动化 | 换 UA 与低频重试；对比 `curl` 与浏览器的请求头差异 |
| 内容被删除后样本失联 | 只有单一取址面，无回退 | 检查是否存在备用 URL、Wayback 或 DNS TXT 回退 |
| 分析机一打开 URL 就收到告警 | 访问行为反向暴露给运营者 | 改为离线分析/代理隔离；检查页面是否含探测脚本 |
| 回退内容验签失败仍被执行 | 回退路径降级为不校验 | 审阅代码分支，确认失败即退出而非 `continue` 执行 |

## 进阶方向

1. **平台内容审核的删除时延**：从发布到被删除的窗口在不同平台差异很大，需要实测，标「未验证」。
2. **Wayback 排除规则对回退链的影响**：站点 `robots`/排除策略会让快照缺失，回退成功率需按目标站点统计。
3. **内容指纹的规范化攻击面**：Unicode 归一化与换行差异能否构造「哈希一致但解析不同」的内容，属未验证的边界。
4. **取址请求的 TLS 指纹与浏览器一致性**：脚本客户端能否在 JA3/JA4 上逼近真实浏览器，取决于 TLS 库，需按实现复测。
5. **多平台冗余的切换成本**：主备地址同时失效时的退避策略与静默期，缺乏公开数据，需在演练中测量。

## 参考来源

- [GitHub REST API - Gists](https://docs.github.com/en/rest/gists) （访问于 2026-12-14）
- [GitHub REST API - Rate limits](https://docs.github.com/en/rest/rate-limit) （访问于 2026-12-14）
- [Pastebin API 文档](https://pastebin.com/doc_api) （访问于 2026-12-14）
- [Reddit API 文档](https://www.reddit.com/dev/api/) （访问于 2026-12-14）
- [MITRE ATT&CK T1102: Web Service](https://attack.mitre.org/techniques/T1102/) （访问于 2026-12-14）
- [Internet Archive Wayback Machine](https://web.archive.org/) （访问于 2026-12-14）
- [YouTube Data API 文档](https://developers.google.com/youtube/v3/docs) （访问于 2026-12-14）
- [IPFS 文档](https://docs.ipfs.tech/) （访问于 2026-12-14）
