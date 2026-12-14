---
title: CTF Web - WAF 规则指纹与变异搜索
categories: ["web"]
topics: ["WAF 指纹", "规则集版本", "变异搜索", "进化算法", "payload 基因库"]
signals: ["不同 payload 族在同一 WAF 上命中率差异明显", "403 拦截页文案包含规则 ID 或厂商名", "响应头出现 cf-ray、x-amzn-RequestId、BIGipServer 等特征", "同一参数反复出现 403/200 交替分布", "TLS 指纹与浏览器基线不一致仍被放行", "拦截页大小与正常页大小长期固定", "探测请求呈等间隔序列且参数名固定", "WAF 对编码层数的敏感度随参数位置变化"]
load_when: "需要识别 WAF 厂商与规则版本、设计变异 payload、或建立可复用基因库时读取"
---

# CTF Web - WAF 规则指纹与变异搜索
> **适用版本**：ModSecurity 2.9/3.x + OWASP CRS 3.3/4.x；Cloudflare、AWS WAF、Imperva、Akamai、F5 ASM 等云/硬件 WAF 以各自当前版本为准；HTTP/1.1 与 HTTP/2 均适用。
> **最后更新**：2026-12-14
> **覆盖**：WAF 指纹的三层来源、CRS 规则版本判定、语法感知变异算子、进化搜索适应度设计与基因库缓存。
> **参考**：OWASP CRS 文档、ModSecurity Reference Manual、Cloudflare/AWS WAF 文档、wafw00f、sqlmap tamper 脚本（详见文末）。
> **边界**：与 `knowledge/web-waf-fingerprint-bypass.md` 的分工：该文给指纹表与三基线法，本文讲基于指纹的规则版本判定与「变异搜索/基因库」工程化流程，不重复基础指纹表。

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

先回答两个问题：这是哪家 WAF、规则集大概是什么版本。下面的信号可以单独使用，也可以组合成指纹向量。

- 拦截页含 `ModSecurity`、`[id "942100"]`、`Access denied with code 403` → ModSecurity + CRS，规则 ID 可直接读版本区间。
- WAF 日志中同一源 IP 在短时间内命中大量不同规则 ID → 变异搜索的残留证据/检测点，正常用户不会产生这种分布。
- 响应头有 `cf-ray`、`__cf_bm`、`cf_clearance` Cookie → Cloudflare，管理规则版本不公开，只能按行为分层。
- 响应头有 `x-amzn-RequestId`、`x-amzn-waf-action`，403 页面为 AWS 风格 → AWS WAF，规则组与 WebACL 需按行为探测。
- Cookie 出现 `incap_ses_`、`visid_incap_` → Imperva/Incapsula；出现 `BIGipServer` → F5 BIG-IP。
- `Server: AkamaiGHost` 或响应头带 `akamai-grn` → Akamai 边缘，规则集按 property 配置。
- 同一参数在不同编码层数下命中率不同（单层编码放行、双层拦截）→ 规则对解码顺序敏感，可反推规范化管线。
- 403 页面大小、响应时间、连接复用行为长期稳定 → 规则集未热更新，适合建立基因库。
- 同一 IP 的探测序列呈固定节奏（每 200ms 一次、参数名不变）→ 自动化变异搜索，容易被 WAF 的 bot/速率规则识别。
- TLS 指纹（JA3/JA4）与浏览器基线差异大但仍返回 200 → WAF 未启用 TLS 指纹或只对特定路径启用。
- 同一 payload 在参数 A 被拦、参数 B 放行 → 规则覆盖按参数名/内容类型分层，需按位置分别建模。

## 核心知识点

### 指纹的三层来源

WAF 指纹不是单一响应头，而是网络层、HTTP 层、应用层三组特征的组合；单看一层容易误判。

- 网络层：TLS 版本、ALPN、cipher suite 顺序、JA3/JA4、TCP 选项、HTTP/2 SETTINGS 参数；云 WAF 的终止节点常有稳定指纹。
- HTTP 层：响应头顺序、`Server`、`Via`、`CF-Ray`、`X-Amzn-RequestId`、`X-Sucuri-ID`、`X-Cache`；Cookie 名（`__cfduid`/`__cf_bm`/`incap_ses_`/`BIGipServer`）。
- 应用层：拦截页 HTML 结构、错误码、规则 ID 文案、默认语言、请求 ID 格式；这些最能区分「厂商默认页」与「自定义页」。
- 组合判据：至少两层一致才下结论；例如 `cf-ray` + `__cf_bm` + Cloudflare 拦截页 = 高置信；只有 `Server: nginx` 则无法判断。
- 变化点：CDN 可能同时挂多家（Cloudflare 前置 + 源站 F5），指纹会出现混合，需要按路径分别采样。

### 规则集版本判定

拿到厂商还不够，规则版本决定哪些 payload 族可用；版本判定要从「规则 ID、拦截阈值、编码敏感度」三处入手。

- ModSecurity/CRS：拦截页或审计日志中的 `[id "9xxxxx"]` 是规则 ID；CRS 3.x 与 4.x 的规则编号区间、默认 paranoia level（PL1）、异常评分阈值（入站默认 5）不同。
- 规则 ID 族：920xxx 协议/编码、930xxx 路径遍历、931xxx 命令注入、932xxx 远程命令、933xxx PHP 注入、941xxx XSS、942xxx SQLi、943xxx 会话固定、944xxx Java；按命中族判断规则集覆盖面。
- paranoia level：PL1 只覆盖高置信规则，PL4 覆盖大量低置信规则；同一 payload 在 PL1 放行、PL4 拦截，可用来估算 PL。
- 云 WAF：管理规则版本通常不公开，用「探测矩阵 + 拦截页哈希 + 响应时间」做行为聚类，把「同一版本」的响应归为一组。
- 版本漂移：厂商会静默更新规则；用固定 canary 请求定期重放，命中结果变化即视为版本漂移，基因库要失效重建。

### 语法感知变异算子

变异不是随机替换字符，而是在目标语法的等价类里做「语义不变、字面不同」的变换；算子的选择决定搜索效率。

- 编码层：URL 编码、双重编码、Unicode 转义、HTML 实体、base64（仅在后端会解码时）、大小写十六进制。
- 词法层：关键字大小写、空白替换（空格/Tab/换行/注释）、SQL 注释 `/**/`、内联注释、字符串拼接、反引号/引号变体。
- 语法层：等价函数替换、子查询改写、布尔/时间盲注结构变化、命令分隔符替换（`;`/`|`/`&&`/换行）。
- 传输层：`Content-Type` 切换（form/JSON/multipart）、参数位置（query/body/header）、chunked、HTTP/2 伪头。
- 组合算子：把上述算子按顺序组合成「基因链」，每条链是一个候选；链过长会触发更多规则，需要按适应度剪枝。
- 约束：变异必须保持后端语义；对 CTF 而言，先用回显/布尔差异验证语义，再谈绕过。

### 进化搜索与适应度设计

把 WAF 当作黑盒适应度函数：输入候选 payload，输出「是否放行、响应相似度、延迟」。搜索的目标是找到稳定放行的最小变异链。

- 适应度：状态码 200 且响应体与正常基线相似度 > 阈值记 1.0；403 记 0；5xx 记 0.2（可能触发异常但不可用）；延迟突增说明被限速。
- 种群：初始种群由手工算子生成 20–50 条，避免全随机；每轮保留 top-k，交叉（交换算子链片段）、变异（替换一个算子）。
- 多目标：同时优化「绕过率」与「变异链长度」；链越短越稳定、越不容易被日志规则记住。
- 防过拟合：留出不同参数名、不同路径、不同时间窗的 holdout；只在单一参数上成功的变体不能进基因库。
- 速率控制：按目标 WAF 的速率限制设置并发与间隔；过快会触发 bot 规则，把「被拦」误判为「规则命中」。
- 记录：每条候选保存完整请求指纹（方法、路径、头序、body 哈希）与结果，便于复现与归因。

### 基因库与缓存

「基因库」是把已验证可用的变异链按 WAF 指纹与规则版本索引起来，下一次遇到同版本目标直接复用，减少重复探测。

- 键设计：`vendor + rule_version + endpoint_shape + param_position + content_type`；任一维度变化都可能让旧变体失效。
- 值设计：算子链、完整请求模板、首次/最近验证时间、命中率、平均延迟、触发过的规则 ID。
- 失效策略：TTL + canary 重放；每次使用前先发一条 canary，若被拦则整组降级为「待复验」。
- 去重：对同一语义的变体做规范化哈希，避免基因库被近似重复项撑爆。
- 安全边界：基因库只存「验证方法」与「参数语义」，不存可直接落地的武器化成品；CTF 中用于快速切换编码层与语法结构。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 静态签名规则绕过 | 早期 WAF | 规则为字面匹配、无归一化 | 已失效为主：现代 WAF 均有多层解码与语义规则 |
| CRS 规则 ID 指纹 | CRS 3.x/4.x | 拦截页或审计日志暴露规则 ID | 当前可用：自建 ModSecurity 常见，云 WAF 多隐藏 |
| paranoia level 探测 | CRS 3.x 起 | 可触发不同置信度规则 | 当前可用：需控制请求量避免触发速率限制 |
| 云 WAF 行为聚类 | 各厂商当前版本 | 有稳定拦截页与响应时间 | 当前可用：版本不公开，只能行为推断 |
| 进化/变异搜索 | 研究型方法 | 有自动化请求能力与适应度函数 | 当前可用：需防过拟合与速率识别 |
| TLS/JA3 指纹规避 | 主流云 WAF | WAF 启用 TLS 指纹且客户端可改 | 条件可用：浏览器指纹难伪造，工具栈可调 |
| 基因库复用 | 自建流程 | 指纹与规则版本可稳定识别 | 当前可用：版本漂移时需 canary 失效 |
| 纯随机 fuzzing | 通用 | 目标规则覆盖稀疏 | 已低效：命中率低且请求量大，易被 bot 规则拦截 |

### 残留证据/检测点

- WAF 日志：规则 ID 分布、`ruleId`/`ruleMessage`、`action`、`client_ip`、`request_uri`；同一 IP 短时间命中大量不同规则 ID 是变异搜索的强特征。
- 访问日志：403 比例、同一参数的请求序列、`User-Agent` 与 TLS 指纹不一致；正常用户不会在 10 秒内对同一参数发 50 种编码。
- 拦截页：页面哈希、响应长度、`X-Request-Id` 格式；基因库探测会留下大量「同模板不同参数」的记录。
- 时间序列：请求间隔呈固定节奏（如 200ms）、突发后长时间静默，符合自动化搜索而非人工测试。
- 规则侧：WAF 自带的 `anomaly_score` 累计值；变异搜索常把单条规则的分值压在阈值下，但累计值仍会留下痕迹。
- 应用侧：后端日志中同一参数出现大量「语义相同、字面不同」的请求，且多数被 403 挡在 WAF，形成前后端日志数量差。

## 攻击链与解题流程

### Step 1 采集 WAF 指纹

**目的**：确定厂商与部署形态，建立后续规则版本判定的基线；同时确认哪些响应差异是稳定的。

**命令**：

```bash
# 三次基线：正常请求、路径探测、带可疑参数的请求
for u in "/" "/?q=test" "/?q=test%27"; do
  echo "== $u"
  curl -sS -D - -o /dev/null "http://target$u" | grep -Ei '^(HTTP/|server:|cf-ray:|x-amzn|x-sucuri|via:|set-cookie:)'
done
```

**失败分支**：若三次响应完全一致且无厂商头，说明 WAF 可能透明部署或源站直连；改用 TLS 指纹（`openssl s_client`/JA3 工具）与拦截页差异继续判断。若直接返回 403 且无页面，记录状态码与响应长度作为指纹。

### Step 2 判定规则集与版本

**目的**：通过触发不同规则族，读取规则 ID 或行为差异，估算 CRS 版本/paranoia level 或云 WAF 规则组。

**命令**：

```bash
# 用无害的语法标记逐族探测，记录状态码与拦截页指纹（不发送可利用 payload）
for q in "..%2f" "%3Ctest%3E" "%27" "%3B" "%00"; do
  code=$(curl -sS -o /tmp/r.html -w '%{http_code}' "http://target/?q=$q")
  hash=$(sha256sum /tmp/r.html | cut -c1-16)
  echo "$q -> $code $hash"
done
```

**失败分支**：若全部 200，说明规则集未覆盖这些族或处于监控模式；改看响应头是否出现 `x-amzn-waf-action` 等标记，并用更长的参数值探测长度限制。若全部 403 且页面相同，说明可能是 IP/速率封禁而非规则命中，需换出口 IP 或降速重测。

### Step 3 生成变异矩阵

**目的**：把目标参数转成一组语义等价、字面不同的候选，作为进化搜索的初始种群。

**命令**：

```python
# mutate_matrix.py：对无害 token 生成编码/大小写/空白组合，仅打印，不发请求
import itertools
import urllib.parse

token = "test"
ops = {
    "plain": lambda s: s,
    "upper": lambda s: s.upper(),
    "url": lambda s: urllib.parse.quote(s),
    "double_url": lambda s: urllib.parse.quote(urllib.parse.quote(s)),
    "space_tab": lambda s: s.replace(" ", "\t"),
    "comment": lambda s: s.replace(" ", "/**/"),
}
for name, fn in ops.items():
    print(f"{name:12s} {fn(token)}")
print("-- 组合示例 --")
for a, b in itertools.product(("upper", "url"), ("space_tab", "comment")):
    print(f"{a}+{b:10s} {ops[b](ops[a](token))}")
```

```bash
# 将候选写入文件，供后续批量评估
python3 mutate_matrix.py > /tmp/mutants.txt
wc -l /tmp/mutants.txt
```

**失败分支**：若候选在后端语义不等价（例如 URL 编码被二次解码），先用回显接口验证每条候选的实际值，剔除语义漂移项。若目标对参数长度敏感，删掉长链组合，只保留单算子。

### Step 4 评估适应度

**目的**：用状态码、响应相似度与延迟给每条候选打分，筛出「稳定放行」的变异链。

**命令**：

```bash
# 逐条请求，记录状态码/耗时/响应长度；控制间隔避免触发速率规则
while read -r payload; do
  out=$(curl -sS -o /tmp/resp.bin -w '%{http_code} %{time_total} %{size_download}' \
        --get --data-urlencode "q=$payload" http://target/search)
  echo "$payload | $out"
  sleep 0.5
done < /tmp/mutants.txt
```

**失败分支**：若大量 429/503，说明触发速率限制，降低并发、拉长间隔并减少候选数。若状态码全 200 但响应体是统一错误页，说明「放行」不等于「可用」，需把响应相似度加入适应度，而不是只看状态码。

### Step 5 建立并校验基因库

**目的**：把通过 holdout 的变异链按指纹归档，形成可复用资产，并用 canary 检测规则漂移；canary 结果同时作为版本漂移的残留证据/检测点。

**命令**：

```bash
# 生成基因库条目（仅记录算子链与验证结果，不存武器化 payload）
python3 - <<'PY'
import json, datetime
entry = {
    "vendor": "modsecurity-crs",
    "rule_version": "4.x-pl1",
    "endpoint_shape": "/search?q=",
    "content_type": "application/x-www-form-urlencoded",
    "operator_chain": ["upper", "url"],
    "verified_at": datetime.date.today().isoformat(),
    "hit_rate": 0.0,
    "notes": "holdout 未验证前不标记可用",
}
open("/tmp/gene_library.json", "w", encoding="utf-8").write(json.dumps([entry], ensure_ascii=False, indent=2))
print("written")
PY
jq . /tmp/gene_library.json
```

**失败分支**：若 canary 重放被拦，先检查是否 IP 被封或规则热更新，再决定整组失效；不要直接把失败归因于「变体失效」。若同一变体在不同路径表现不同，说明键维度缺少路径/参数位置，需要拆分条目。

## 常见变体与绕过

1. **大小写变异**：关键字大写/混合大小写，针对大小写敏感的字面规则；条件是后端语言/数据库大小写不敏感。
2. **空白与注释替换**：空格换成 Tab、换行、`/**/`，绕过按单空格写的正则；差异是不同解析器对注释的处理。
3. **单层/双层 URL 编码**：`%27` 与 `%2527`，利用 WAF 与后端解码次数不同；条件是后端会二次解码。
4. **Unicode 归一化**：全角字符、组合字符在归一化后变成目标字符；依赖 WAF 与后端的 Unicode 处理链。
5. **参数污染**：同名参数重复（`q=a&q=b`），WAF 取首、后端取末或数组；差异是框架取值策略。
6. **Content-Type 切换**：同一语义分别用 form、JSON、multipart 发送，规则覆盖按类型分层；条件是后端接受多种类型。
7. **分块传输**：chunked 把关键字拆到不同 chunk，WAF 逐块检查时看不到完整 token；条件是 WAF 不做跨块重组。
8. **HTTP/2 伪头与头压缩**：把参数放进 `:path` 或自定义头，部分 WAF 只解析 H1 语义；条件是 H2 端到端。
9. **JSON 嵌套/重复键**：`{"q":{"q":"..."}}` 或重复键，WAF 解析器与业务解析器取值不同。
10. **multipart boundary 混淆**：boundary 中含特殊字符或重复段，WAF 与后端对 part 边界理解不同。
11. **路径规范化差异**：`//`、`/./`、`%2e%2e` 在 WAF 与源站归一化结果不同，影响规则匹配的路由。
12. **请求头承载**：把参数放进 `X-Forwarded-*`、`Referer` 等头，部分规则只检查 query/body。

## 工具与脚本模板

| 工具/模板 | 用途 | 关键参数或注意点 |
| --- | --- | --- |
| `wafw00f` | 厂商指纹识别 | `-a` 全探测，注意会产生明显扫描流量 |
| `whatwaf` | 多引擎指纹对照 | 与 wafw00f 交叉验证，减少误判 |
| `curl` | 单条手工探测 | `-D -` 看响应头，`-w` 记录状态/耗时 |
| Burp Suite Intruder | 批量变异 | 关闭自动编码，按候选文件逐条发送 |
| Turbo Intruder | 高速评估 | 控制速率，避免触发 bot 规则 |
| `ffuf` | 参数/路径 fuzz | `-rate` 限速，`-mc` 过滤状态码 |
| Python `requests` | 自定义适应度脚本 | 复用 session，记录响应哈希 |
| `jq` | 基因库 JSON 管理 | 按键聚合、TTL 过滤 |
| OWASP CRS 规则集 | 本地复现规则 | 用 Docker 起 ModSecurity 对照测试 |
| ModSecurity 审计日志 | 读取规则 ID | `SecAuditLogFormat JSON` 便于解析 |
| JA3/JA4 工具 | TLS 指纹对照 | 与浏览器基线比较，判断是否被标记 |
| `mitmproxy` | 观察请求改写 | 确认编码层数与头变化 |

下面是一个只读脚本：把「厂商响应特征」映射为指纹评分，输入是手工采集的 JSON，不发起任何请求。

```python
#!/usr/bin/env python3
# waf_fingerprint_score.py —— 只读汇总响应特征并给出厂商置信度
# 用法: python3 waf_fingerprint_score.py features.json
import json
import sys

SIGNATURES = {
    "cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "cookies": ["__cf_bm", "cf_clearance"], "body": ["cloudflare"]},
    "aws-waf": {"headers": ["x-amzn-requestid", "x-amzn-waf-action"], "cookies": [], "body": ["request blocked"]},
    "imperva": {"headers": ["x-iinfo"], "cookies": ["incap_ses_", "visid_incap_"], "body": ["incapsula"]},
    "f5-bigip": {"headers": ["x-wa-info"], "cookies": ["bigipserver"], "body": ["the requested url was rejected"]},
    "modsecurity": {"headers": [], "cookies": [], "body": ["modsecurity", "not acceptable"]},
}


def score(features: dict) -> list:
    headers = {k.lower(): v for k, v in features.get("headers", {}).items()}
    cookies = " ".join(features.get("cookies", [])).lower()
    body = features.get("body", "").lower()
    result = []
    for vendor, sig in SIGNATURES.items():
        hits = 0
        hits += sum(1 for h in sig["headers"] if h in headers)
        hits += sum(1 for c in sig["cookies"] if c in cookies)
        hits += sum(1 for b in sig["body"] if b in body)
        if hits:
            result.append((vendor, hits))
    return sorted(result, key=lambda x: -x[1])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python3 waf_fingerprint_score.py features.json")
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    for vendor, hits in score(data):
        print(f"{vendor:12s} 命中 {hits} 项")
```

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 把 CDN 当 WAF | 看到 Cloudflare 头就认为规则集是 Cloudflare | CDN 可能只做缓存，WAF 在源站或另一层 |
| 用单条响应下结论 | 拦截页可能被自定义 | 至少两层特征一致，并记录采样时间 |
| 忽略 paranoia level | 同一 payload 在 PL1 放行、PL4 拦截 | 先估算 PL，再设计变异强度 |
| 把 403 都当规则命中 | IP 封禁、速率限制也返回 403 | 看响应体、重试间隔与换 IP 后的结果 |
| 变异破坏语义 | 编码后后端解码成不同值 | 每条候选先用回显接口验证实际值 |
| 过拟合单一参数 | 换路径就失效 | 用 holdout 路径/参数名验证后再入库 |
| 忽略版本漂移 | 昨天可用今天被拦 | canary 重放 + TTL，失败整组降级 |
| 请求节奏暴露自动化 | 固定 200ms 间隔被 bot 规则识别 | 随机化间隔、限制并发、模拟正常会话 |

验证清单：① 指纹至少两层一致；② 规则 ID/拦截页哈希可复现；③ 变异候选语义经回显确认；④ holdout 路径仍放行；⑤ canary 重放稳定。五项齐全再写入基因库，否则只作为「单点观察」。

## 进阶方向

1. **规则集逆向**：从 CRS 规则 ID 与异常评分反推部署的规则子集，建立「哪些族被覆盖」的矩阵。
2. **ML WAF 对抗**：研究语义等价改写与对抗样本迁移性，评估模型型 WAF 的置信度边界。
3. **TLS 指纹工程**：JA3/JA4 与浏览器指纹模拟，评估云 WAF 在传输层的识别权重。
4. **自动化搜索框架**：把变异算子、适应度、基因库做成可复现流水线，支持多目标优化与漂移检测。
5. **检测对抗**：从 WAF 日志与 bot 管理侧分析变异搜索的流量特征，设计低可见度的探测节律。
6. **版本情报**：跟踪 CRS 与厂商规则更新日志，把「规则版本 → 可用算子」映射成可查询的知识表。

## 参考来源

- [OWASP Core Rule Set 文档](https://coreruleset.org/docs/)（访问于 2026-12-14）
- [OWASP CRS GitHub 仓库](https://github.com/coreruleset/coreruleset)（访问于 2026-12-14）
- [ModSecurity Reference Manual](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual)（访问于 2026-12-14）
- [Cloudflare WAF Managed Rules 文档](https://developers.cloudflare.com/waf/managed-rules/)（访问于 2026-12-14）
- [AWS WAF Developer Guide](https://docs.aws.amazon.com/waf/latest/developerguide/what-is-aws-waf.html)（访问于 2026-12-14）
- [wafw00f 项目](https://github.com/EnableSecurity/wafw00f)（访问于 2026-12-14）
- [sqlmap Tamper Scripts Wiki](https://github.com/sqlmapproject/sqlmap/wiki/Tamper-scripts)（访问于 2026-12-14）
- [OWASP Web Application Firewall 社区页](https://owasp.org/www-community/Web_Application_Firewall)（访问于 2026-12-14）
- [RFC 9110 HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)（访问于 2026-12-14）
