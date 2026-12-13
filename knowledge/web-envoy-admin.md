---
title: "CTF Web - Envoy 管理接口与配置滥用"
categories: ["web"]
topics:
  - "admin 9901 / Istio 15000 的端点清单"
  - "/config_dump 的结构与情报萃取"
  - "x-envoy-* 头的语义与伪造影响"
  - "ext_authz 与路径规范化绕过"
  - "Lua/WASM filter 的配置注入面"
  - "服务网格侧的端口与命令差异"
signals:
  - "响应头 server: envoy 或 server: istio-envoy"
  - "响应头出现 x-envoy-upstream-service-time"
  - "503 body 含 upstream connect error or disconnect/reset before headers"
  - "9901 端口返回 HTML 索引页并列出 /config_dump /clusters /stats"
  - "/config_dump 返回含 envoy.admin.v3.BootstrapConfigDump 的 JSON"
  - "/stats 返回以 envoy_cluster_upstream_cx_total 开头的纯文本"
  - "请求头出现 x-envoy-internal / x-envoy-external-address / x-envoy-original-dst-host"
  - "服务端口为 15000/15001/15006 且容器内有 istio-proxy"
load_when: "目标出现上述信号、需要判断 Envoy 管理面是否可达或 ext_authz 是否可绕过时加载本文"
---

# CTF Web - Envoy 管理接口与配置滥用

> **适用版本**：Envoy 1.10–1.3x（v3 xDS）；Istio 1.5–1.2x 的 sidecar（admin 端口 15000）；不同版本的 admin 端点与 `runtime_modify` 开关存在差异
> **最后更新**：2026-12-13
> **覆盖**：admin 端点与只读/写操作、config_dump 解析、x-envoy 头语义、ext_authz 与路径规范化绕过、Lua/WASM 配置面、Istio 端口差异
> **参考**：Envoy 官方文档（admin、ext_authz、HTTP header 处理）、Istio 诊断文档、envoyproxy 安全公告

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

Envoy 在 CTF 里通常扮演两种角色：**入口代理**（可被绕过鉴权）和**被 SSRF 的目标**（admin 端口泄露全部上游配置）。判断自己面对的是哪一种，决定了后面是打路由还是打配置。

**判据（看到 X 说明 Y）**

1. 响应头 `server: envoy` → 请求穿过了 Envoy，且该实例没有把 `server_header_transformation` 关掉；说明后面还有一层真实后端。
2. 响应头 `server: istio-envoy` → Istio sidecar，admin 端口是 15000 而不是 9901，`15001` 是 inbound 监听、`15006` 是 outbound 拦截。
3. 响应头 `x-envoy-upstream-service-time` → 由 router filter 添加，值就是上游耗时；有它基本可判定 Envoy 版本在 1.11+。
4. 503 且 body 是 `upstream connect error or disconnect/reset before headers. reset reason: connection failure` → Envoy 主动返回的错误页，说明路由存在但上游挂了，可以据此枚举 cluster 名。
5. `9901` 端口 `/` 返回纯 HTML 索引（`/certs` `/clusters` `/config_dump` `/listeners` `/stats`）→ admin 完全暴露，直接读配置。
6. `/server_info` 返回 `{"version": "1.x.y", "state": "LIVE", ...}` → 拿到精确版本，可对照公告选漏洞。
7. `/config_dump` 返回 JSON 且含 `"@type": "type.googleapis.com/envoy.admin.v3.BootstrapConfigDump"` → 是 v3 xDS 的新版本；出现 `envoy.api.v2.*` 则是老版本。
8. `/stats` 返回 `envoy_cluster_upstream_cx_total{cluster_name="..."}` 这类 Prometheus 文本 → 可枚举全部 cluster 名，等价于拿到内网拓扑。
9. 请求里带 `x-envoy-internal: true` / `x-envoy-external-address` 被透传 → Envoy 默认不剥离客户端自带的 `x-envoy-*`（除非配了 `internal_only_headers`），下游若据此判来源就可伪造。
10. 路由规则按 `:authority`（Host）匹配且存在一个「兜底 cluster」→ 改 `Host` 头即可把请求打到任意注册过的上游，是典型 SSRF 面。
11. 目标路径出现 `/api/v1/...` 但被 401 拦，且响应头有 `x-envoy-*` → 大概率有 ext_authz，先测路径变体再谈爆破。
12. `envoy` 的 503 页面里带 `x-envoy-upstream-healthchecked-cluster` → 该 cluster 配了主动健康检查，可用 `x-envoy-immediate-health-check-fail` 影响摘除。

**决策（看到 X → 下一步做什么）**

- 9901 可直连 → 先 `/config_dump` 再 `/clusters?format=json`，不要急着打业务接口。
- 9901 只在 localhost → 找 SSRF 或 `curl` 注入点，把请求打到 `http://127.0.0.1:9901/config_dump`。
- 是 Istio sidecar → 换 15000，命令层面用 `pilot-agent request GET /config_dump` 或 `istioctl proxy-config`。
- 看到 ext_authz 的 401 → 先测 `/admin/../api`、`//api`、`/%2fapi`、`/api;.css` 四组变体，再判断是否要打 `failure_mode_allow`。
- `/runtime_modify` 可 POST → 尝试改 `envoy.reloadable_features.*` 相关的 runtime key，观察行为变化。
- `/logging` 可 POST → 调 `level=trace` 制造大量日志（CTF 里可用于触发日志注入或拖慢目标）。
- 只有 `/stats` 可读 → 用 cluster 名做内网主机名爆破，配合 DNS 或 Host 头打上游。
- `/quitquitquit` 可达 → 只做一次验证即可，反复调用会把题目打挂，先确认是否允许 DoS。

**补测清单（按序执行，命中即止）**

1. 读响应头，记录 `server`、`x-envoy-*`、`x-request-id`（UUIDv4 形态）。
2. `curl -s http://t:9901/ | head -50`，确认 admin 索引页。
3. `curl -s http://t:9901/server_info | jq .version`，记录版本。
4. `curl -s http://t:9901/config_dump -o dump.json`，离线解析。
5. `curl -s http://t:9901/clusters?format=json | jq '.cluster_statuses[].name'`。
6. 对内网地址做 SSRF 探测：`http://127.0.0.1:9901/config_dump`、`http://169.254.169.254/latest/meta-data/`。
7. 对同一路径发 4 组编码变体，记录 200/401/403 的差异。

## 核心知识点

### admin 端点清单：哪些能读、哪些能写

- admin 默认监听 `127.0.0.1:9901`，由 bootstrap 里的 `admin.address` 决定；很多镜像为了探活会改成 `0.0.0.0`。
- `access_log_path` 默认 `/dev/null`，所以打 admin 通常不会在目标留访问日志，但也意味着你看不到自己的痕迹。
- 只读端点：`/`、`/help`、`/certs`、`/clusters`、`/config_dump`、`/listeners`、`/runtime`、`/server_info`、`/stats`、`/memory`、`/ready`。
- 写端点：`POST /quitquitquit`（退出）、`POST /healthcheck/fail`、`POST /healthcheck/ok`、`POST /logging?level=`、`POST /runtime_modify?key=&value=`、`POST /drain_listeners`。
- `/config_dump?include_eds` 会把 EDS（endpoint discovery）也吐出来，比默认更全。
- `/clusters?format=json` 给结构化输出，`/clusters` 默认是文本表，解析成本更高。
- `/stats?format=json&filter=<regex>` 支持过滤，先 `filter=cluster` 能快速缩小范围。
- `/certs` 输出当前加载的证书链与私钥指纹（不含私钥本体），可用来判断是否做了 mTLS。
- `/runtime` 显示 runtime key 的当前值与默认值，是找 `envoy.reloadable_features` 开关的入口。
- `/hot_restart_version` 与 `--restart-epoch` 有关，容器化环境里基本无意义，但版本号会泄露。

| 端点 | 方法 | 作用 | 风险 |
| --- | --- | --- | --- |
| `/config_dump` | GET | 导出 bootstrap + 全部 xDS 配置 | 泄露上游、密钥、Lua/WASM 代码 |
| `/clusters` | GET | 集群与端点状态 | 内网拓扑与健康状态 |
| `/listeners` | GET | 监听器与 filter chain | 泄露路由与 filter 配置 |
| `/stats` | GET | 计数器/计量器 | cluster 名、上游错误率 |
| `/server_info` | GET | 版本、状态、启动参数 | 精确版本指纹 |
| `/runtime` | GET | runtime key 当前值 | 泄露 reloadable features 开关 |
| `/runtime_modify` | POST | 修改 runtime key | 改变行为/绕过开关 |
| `/logging` | POST | 调整日志级别 | 日志注入、性能影响 |
| `/healthcheck/fail` | POST | 标记不健康 | 摘除实例（DoS） |
| `/quitquitquit` | POST | 进程退出 | 直接 DoS |
| `/drain_listeners` | POST | 摘流 | 影响可用性 |
| `/memory` | GET | 内存分配统计 | 版本与堆实现指纹 |

```bash
# admin 暴露后的最小信息收集（只读，不触发写端点）
B=http://127.0.0.1:9901
curl -s $B/server_info | jq -r '.version, .state'
curl -s "$B/config_dump?include_eds" -o dump.json
jq -r '.. | objects | select(has("cluster_name")) | .cluster_name' dump.json | sort -u
curl -s "$B/stats?format=json&filter=cluster" | jq -r '.stats[] | select(.name|test("upstream_cx_total")) | "\(.name) \(.value)"'
```

### `/config_dump` 的结构与情报萃取

- v3 的 config_dump 是 `{"configs": [{"@type": "...BootstrapConfigDump", "bootstrap": {...}}, {"@type": "...ClustersConfigDump", ...}, ...]}`。
- `BootstrapConfigDump` 里有 `static_resources.clusters[].load_assignment.endpoints[].address.socket_address`，即全部上游的 IP:Port。
- `dynamic_resources.ads_config` 指向控制面（如 `istiod.istio-system.svc:15010`），泄露控制面地址后可进一步打 xDS。
- `ListenersConfigDump` 的 `filter_chains[].filters[].typed_config` 里有 `envoy.filters.network.http_connection_manager`，其 `route_config` 就是全部路由规则。
- `SecretsConfigDump`（若启用 SDS）会给出 secret 名与 TLS 上下文，但通常不含私钥明文。
- `inline_string` 里可能是 Lua 源码、WASM 的 base64 字节、或 `tls_certificate` 的内联证书；这些是「配置即代码」的泄露点。
- `envoy.filters.http.ext_authz` 的 `server_uri` 给出鉴权服务地址，`failure_mode_allow` 决定鉴权服务挂掉时是否放行。
- `envoy.filters.http.lua` 的 `inline_code` 是纯文本 Lua，可直接读出鉴权判断逻辑（很多题把 flag 判定写在 Lua 里）。
- 老版本（v2）的 dump 结构是 `{"configs": [{"@type": "type.googleapis.com/envoy.api.v2.Cluster", ...}]}`，jq 路径要相应调整。

```python
# 依赖：无（标准库）；用途：从 config_dump 提取上游地址、路由与鉴权配置
import json, sys
d = json.load(open(sys.argv[1]))
for c in d.get("configs", []):
    t = c.get("@type", "")
    if "BootstrapConfigDump" in t:
        for cl in c["bootstrap"].get("static_resources", {}).get("clusters", []):
            for ep in cl.get("load_assignment", {}).get("endpoints", []):
                for a in ep.get("lb_endpoints", []):
                    sa = a["endpoint"]["address"].get("socket_address", {})
                    print("UPSTREAM", cl["name"], sa.get("address"), sa.get("port_value"))
    if "ListenersConfigDump" in t:
        for l in c.get("dynamic_listeners", []):
            print("LISTENER", l["name"])
```

### `x-envoy-*` 头的语义与伪造影响

- `x-envoy-upstream-service-time` 是**响应**头，由 router 添加，客户端伪造它没有意义。
- `x-envoy-retry-on` / `x-envoy-max-retries` 只在路由配了 `retry_policy` 时生效，客户端可用它放大对上游的压力（retry 放大）。
- `x-envoy-immediate-health-check-fail: true` 会让当前 host 立即被标记为失败，是「让负载均衡跳过某个实例」的快捷方式。
- `x-envoy-internal: true` 表示请求来自网格内部；下游若据此放行内部接口，就会被打穿。
- `x-envoy-external-address` 已被标记废弃，但老配置仍会读它来判断客户端 IP，可伪造来源。
- `x-envoy-original-dst-host` 在 original_dst cluster 场景下指定目标地址，能直接影响转发目的地。
- `x-envoy-decorator-operation` 用于 tracing 的操作名，某些实现会把它写进日志或审计，属于日志注入面。
- `x-request-id` 会被 Envoy 透传/生成（UUIDv4），若上游用它做幂等键，可尝试固定它做重放。
- Envoy 默认不剥离客户端自带的 `x-envoy-*`，除非 HCM 配了 `internal_only_headers`；这一点是伪造的前提。

### ext_authz 与路径规范化绕过

- `ext_authz` 的 HTTP 模式把请求转发到鉴权服务，鉴权结果由响应码决定（2xx 放行，其余拒绝），`failure_mode_allow: true` 时鉴权服务不可用则**放行**。
- 绕过思路一：让「鉴权服务看到的路径」与「上游看到的路径」不同——利用 `%2f`、`%2e%2e`、`//`、`;` 参数、大小写与尾部点号。
- `path_with_escaped_slashes_action` 控制 `%2F` 的处理：`KEEP_UNCHANGED` 时上游可能自行解码，`UNESCAPE_AND_FORWARD` 则显式解码，两种行为差异就是绕过点。
- `normalize_path`（默认 true）会合并冗余斜杠并解析 `.`/`..`，但**不**解码百分号编码，所以 `%2e%2e%2f` 常常两边解释不同。
- 伪装成静态文件：`/admin/../public/x.css`、`/api/..%2fadmin`、`/admin;/x`（Tomcat 的分号参数）都能让前置判定为「公开路径」。
- 直接打鉴权服务的信任边界：ext_authz 常把 `x-forwarded-*` 原样转发，改 `X-Forwarded-Uri` 可能让鉴权服务校验的路径与实际请求不同。
- 历史公告：Envoy 有过路径规范化导致 ACL 绕过（CVE-2019-9901 系列）与转义斜杠导致 ext_authz 绕过（CVE-2021-28682）的修复记录，测试时按版本对号。
- 若 `ext_authz` 用 gRPC 且配置了 `include_peer_certificate`，mTLS 缺失时的失败分支通常是拒绝，不是放行，别误判。

```bash
# 对同一受保护路径做规范化对比（固定 Host，只看状态码差异）
P=/admin/config
for u in "$P" "/${P#/}" "//admin//config" "/admin/../admin/config" \
         "/%61dmin/config" "/admin%2fconfig" "/admin/config;.css" "/admin/config/."; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://t$u")
  echo "$code  $u"
done
```

### Lua 与 WASM filter：配置即代码

- `envoy.filters.http.lua` 的 `inline_code` 会在每个请求上执行，鉴权逻辑、header 改写、甚至 flag 判定都可能写在这里。
- Lua filter 的 `default_source_code` 可以 `filename` 形式从本地文件加载，`config_dump` 里只会显示文件名，读不到内容。
- WASM filter（`envoy.filters.http.wasm`）支持 `inline_string`（base64 字节）与 `remote.http_uri`（运行时下载）两种来源。
- `remote.http_uri` 模式意味着「谁控制了那个 URL，谁就能注入任意 filter 代码」，若 admin 可达且该 URL 可控，就是代码执行链。
- `envoy.wasm.runtime.null` 是空实现，只在测试配置里出现，遇到说明是演练环境。
- Lua 的 `request_handle:headers():get()` 读到的 header 已经是 Envoy 处理后的结果，header 大小写不影响 `get()`，但重复 header 会拼接。
- 从 `config_dump` 里 grep `inline_code` 常常能直接读到鉴权判据（例如 `if path == "/flag" then ... end`），这是最快拿线索的方式。

- WASM filter 失败时从 `config_dump` 的 `wasm` 段（`vm_id`、`root_id`）定位注入的模块，再找该模块的 hostcall 面。

### Istio 服务网格侧的端口与差异

- sidecar 的 admin 是 `15000`；`15001` 是 inbound listener，`15006` 是 outbound 拦截端口，`15020` 是合并指标/健康端口。
- `15090` 是 Envoy 的 Prometheus 统计端口，`15021` 是健康检查端口，这两者在扫描时容易和业务端口混淆。
- 容器内执行 `pilot-agent request GET /config_dump` 等价于直接打 admin，但不依赖端口暴露。
- `istioctl proxy-config cluster <pod>` / `routes` / `listener` 是只读视图，适合在拿不到 admin 时从集群侧观察。
- Istio 的 `AuthorizationPolicy` 由 ext_authz 实现，`ALLOW`/`DENY` 的匹配基于 `source`/`operation`，路径匹配同样是规范化的，绕过点与上文一致。
- sidecar 模式下业务容器与 `istio-proxy` 共享网络命名空间，`localhost:15000` 对业务进程也是可达的——这就是 SSRF 打 admin 的物理基础。
- `istio-proxy` 以 `1337` 用户运行，读 `/etc/istio/proxy` 等目录需要权限，但 admin 是 HTTP，不需要文件权限。

sidecar 的端口矩阵（先逐个探 `server_info`，再决定打哪个面板）：

| 端口 | 用途 | 攻击价值 |
| --- | --- | --- |
| 15000 | admin 面板 | 最高，读写全在此 |
| 15001 | outbound listener | 直接发请求可绕过 iptables 捕获规则 |
| 15006 | inbound listener | 本机入站流量入口，可造 Host 错配 |
| 15020 | 合并指标/健康 | 泄露集群与上游名 |
| 15021 | 健康探针 | 判断是否 sidecar 注入成功 |
| 15090 | Envoy 自身指标 | `envoy_*` 指标泄露上游与重试配置 |

- 15001/15006 不是 HTTP 面板，直接 `http://127.0.0.1:15006/` 得到的是被劫持后的业务流量，取决于 listener 配置。
- 端口可达性常被 NetworkPolicy 限制：从 Pod 内 `curl` 与从外部打进来结论完全不同，必须标注测试位置。

## 攻击链与解题流程

### Step 1 确认 Envoy 与端口面

**目的**：把「普通反代」与「Envoy」区分开，并定位 admin 端口。
**命令**：`curl -sI http://t/ | grep -iE 'server|x-envoy'; nmap -Pn -p 9901,15000,15001,15006,15020,15090 t`
**失败分支**：响应头被上游覆盖时，用 503 错误页文本或 `x-request-id` 的 UUIDv4 形态判定；端口全关则转 SSRF，从业务参数里打 `127.0.0.1:9901`。

### Step 2 拉取 admin 只读信息

**目的**：拿到版本、cluster 列表与完整配置，建立内网地图。
**命令**：`curl -s http://t:9901/server_info | jq -r .version; curl -s "http://t:9901/config_dump?include_eds" -o dump.json`
**失败分支**：admin 返回 404 说明被禁用（`admin` 段被移除）或路径前缀被改；返回 403 说明有前置 ACL，改从 SSRF 侧发同源请求。

### Step 3 解析配置，提取上游与密钥线索

**目的**：把 dump 变成可打的地址清单、路由规则与鉴权配置。
**命令**：`python dump_parse.py dump.json | sort -u`（脚本见上文），再用 `jq` 过滤 `inline_code` 与 `server_uri`。
**失败分支**：dump 被截断或字段名与预期不符（v2 vs v3）时，先 `jq 'keys'` 看结构，再按版本改路径，别硬套脚本。

### Step 4 用上游地址与 Host 头做横向

**目的**：借 Envoy 的转发能力访问内网服务（含云元数据、其他 pod 的 admin）。
**命令**：`curl -s -H 'Host: internal-svc' http://t/actuator/env`；或把 SSRF 参数指向 `http://127.0.0.1:9901/config_dump`。
**失败分支**：Host 被路由规则限制时，改用绝对 URI 形式 `GET http://internal-svc/ HTTP/1.1`（若 `allow_absolute_url` 开启），或找 `/api/proxy?url=` 这类现成转发点。

### Step 5 绕过鉴权或改写配置落地

**目的**：从「能读」变成「能打穿受保护接口」或「能影响代理行为」。
**命令**：`curl -s -o /dev/null -w '%{http_code}\n' http://t/admin/../api/flag -H 'X-Forwarded-Uri: /public'`
**失败分支**：路径变体全 401 → 检查 `failure_mode_allow`，若能影响鉴权服务可用性则制造其故障；仍不行则转 Lua/WASM 配置泄露找硬编码 token，别在编码上无限试。

## 常见变体与绕过

- **admin 直连暴露**：`0.0.0.0:9901` 可访问；判据是 `/server_info` 返回 200 且带 `version` 字段。
- **SSRF 打 admin**：业务侧有 URL 抓取；判据是 `http://127.0.0.1:9901/config_dump` 的内容出现在响应里。
- **config_dump 泄露上游**：拿到全部 cluster 的 IP:Port；判据是 `jq` 能列出 `socket_address`。
- **Host 头改路由**：按 `:authority` 匹配；判据是改 Host 后 404 变 200。
- **绝对 URI 形式**：`GET http://x/ HTTP/1.1`；判据是同一 socket 上目标主机被改写（需要 `allow_absolute_url`）。
- **`x-envoy-internal: true`**：伪装网格内部来源；判据是加上该头后内部接口从 403 变 200。
- **`x-envoy-immediate-health-check-fail`**：让实例被摘除；判据是后续请求开始 503 或换到别的实例。
- **ext_authz `failure_mode_allow: true`**：鉴权服务故障时放行；判据是让鉴权服务超时后受保护接口返回 200。
- **路径规范化差异**：`%2f`/`..;/`/`//` 组合；判据是同一资源在两种写法下状态码不同。
- **`path_with_escaped_slashes_action`**：`KEEP_UNCHANGED` 时上游自行解码；判据是 `%2Fadmin` 在网关 404、在上游 200。
- **Lua inline 泄露**：`config_dump` 里直接读到判权逻辑与硬编码 token；判据是 `grep inline_code` 命中业务关键字。
- **WASM remote 注入**：filter 从远程 URL 拉代码；判据是 dump 里出现 `remote.http_uri` 且该地址可被影响。

- **admin 只绑 127.0.0.1 但被 SSRF 摸到**：判据是应用侧某一接口返回 `/stats` 的 `envoy_*` 指标文本。
- **`/quitquitquit` 被放行**：POST 即触发进程退出；判据是调用后连接被断、目标重启且版本号不变。
- **`/runtime` 可写 feature flag**：判据是 `POST /runtime` 后 `GET /runtime` 的值改变，且后续请求绕过 ext_authz。

## 工具与脚本模板

- **curl**：`-s` 静默、`-o /dev/null -w '%{http_code}'` 只看状态、`-H 'Host: ...'` 改路由。
- **jq**：`.. | objects | select(has("socket_address"))` 递归抽地址，比 grep 可靠。
- **python3**：写 10 行的 dump 解析器，比 jq 更适合处理 v2/v3 混杂结构。
- **nmap**：`-p 9901,15000,15001,15006,15020,15090 --script=banner` 快速定位网格端口。
- **istioctl**：`proxy-config cluster/routes/listener <pod>`，不需要 admin 就能看配置。
- **pilot-agent**：`pilot-agent request GET /config_dump`，容器内的 admin 等价入口。
- **envoy 二进制**：`envoy --mode validate -c cfg.yaml` 本地验证配置，复现路由/规范化行为。
- **kubectl**：`exec -c istio-proxy -- curl -s localhost:15000/config_dump`，跨命名空间观察。
- **ffuf**：`-w admin_paths.txt -u http://t/FUZZ`，扫被改过前缀的 admin 端点。
- **nuclei**：`-t http/misconfiguration/` 里有 Envoy admin 暴露模板，可做快速确认。
- **grpcurl**：admin 的 gRPC 形态端点（`/envoy.service.admin.v3.*`）可用它直接调。
- **yq**：处理 YAML 形态的 bootstrap（本地复现时），与 jq 互补。

```bash
# 一条命令完成「确认暴露 + 拿版本 + 拉配置 + 列上游」
B=http://127.0.0.1:9901
curl -sf $B/server_info >/dev/null && echo "[+] admin open"
curl -s $B/server_info | jq -r '"version=" + .version'
curl -s "$B/config_dump" | jq -r '.. | .socket_address? // empty | "\(.address):\(.port_value)"' | sort -u
curl -s "$B/listeners" | jq -r '.. | .inline_code? // empty' | head -40
```

- **curl `-X POST`**：`quitquitquit`/`healthcheck/fail`/`runtime` 只接受 POST，用 GET 会 404，别据此判定端点不存在。
- **jq 递归取串**：`jq -r '.. | strings' config_dump.json` 一次性捞出所有上游地址与 header 名。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 9901 连接被拒 | admin 只绑 127.0.0.1 | 走 SSRF，从目标自身发起请求 |
| `/config_dump` 404 | 旧版路径或 admin 被禁用 | 试 `/server_info`、`/clusters`，确认是不是 Envoy |
| dump 解析报字段错 | v2 与 v3 结构不同 | 先看 `@type` 前缀，选对应 jq 路径 |
| 改 Host 后仍 404 | 路由按 `:path` 前缀匹配 | 改用路径变体或找兜底 route |
| 401 一直不变 | ext_authz 在鉴权，路径规范化已生效 | 测 `failure_mode_allow` 或从 Lua 里找 token |
| `/quitquitquit` 后环境挂掉 | 写端点真的会退进程 | CTF 中最多调用一次，先确认允许 DoS |
| `/stats` 没有 cluster 名 | 用了默认文本格式 | 加 `?format=json` 或 `?filter=cluster` |
| wasm/lua 字段读不到 | 配置用 `filename` 而非 inline | 转去读容器内文件或 `istioctl` 视图 |

- 验证：`/config_dump` 里能解析出至少一个 `socket_address`，才算拿到真实上游而非空壳。
- 验证：改 Host 后同一路径从 404 变 200，才算路由按 `:authority` 匹配成立。
- 验证：加 `x-envoy-internal: true` 使状态码变化，才算下游真的信任该头。
- 验证：路径变体下「网关状态码 ≠ 上游状态码」，才算存在规范化差异（只有一侧变化才是真绕过）。
- 验证：`failure_mode_allow` 的判断要以「鉴权服务不可用时接口仍 200」为准，不能只看配置字段。
- 验证：能把 SSRF 响应里的 `config_dump` 片段与直连结果对上，才算打通 SSRF→admin 链。

## 进阶方向

- 对比 `path_with_escaped_slashes_action` 四个取值在 Envoy 1.2x 上的实际行为，做一张「网关/上游」状态码矩阵。
- 研究 xDS 控制面（istiod `15010`/`15012`）在无 mTLS 时的可写性，验证能否注入路由。
- 复现 WASM `remote.http_uri` 的加载链路，确认缓存与签名校验是否真的存在。
- 分析 `internal_only_headers` 默认值在不同版本的变化，验证 `x-envoy-*` 透传的历史差异。
- 在 Istio `AuthorizationPolicy` 下测 `%2F` 与 `..` 的匹配差异，记录 `DENY` 是否可被绕过。
- 研究 Envoy 的 `original_dst` 与 `x-envoy-original-dst-host` 组合在透明代理场景下的目标改写能力。
- 把 `/stats` 的 cluster 名当作字典做内网 DNS 枚举，验证能否从指标反推服务发现。

- 研究 `runtime` 层 feature flag 能否直接关掉 ext_authz 校验，给出最小开关组合。

## 参考来源

- Envoy 官方文档, Administration interface：https://www.envoyproxy.io/docs/envoy/latest/operations/admin （访问于 2026-12-13）
- Envoy 官方文档, ext_authz filter：https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter （访问于 2026-12-13）
- Envoy 官方文档, HTTP header 处理与 x-envoy 头：https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers （访问于 2026-12-13）
- Envoy 官方文档, Lua filter：https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/lua_filter （访问于 2026-12-13）
- Envoy 官方文档, WASM filter：https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/wasm_filter （访问于 2026-12-13）
- GitHub, envoyproxy/envoy 安全公告：https://github.com/envoyproxy/envoy/security/advisories （访问于 2026-12-13）
- Istio 官方文档, 调试 Envoy 与 Istiod：https://istio.io/latest/docs/ops/diagnostic-tools/proxy-cmd/ （访问于 2026-12-13）
- Envoy 官方文档, Bootstrap proto（admin 字段）：https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/bootstrap/v3/bootstrap.proto （访问于 2026-12-13）
