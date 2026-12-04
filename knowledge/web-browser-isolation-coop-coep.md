---
title: 浏览器跨源隔离：COOP / COEP / CORP 与跨源读取判定
categories: ["web"]
topics:
  - COOP 四种取值与浏览上下文组切换
  - COEP 的 require-corp 与 credentialless
  - CORP 与 CORS 的语义差异
  - crossOriginIsolated 与 SharedArrayBuffer
  - Spectre、Site Isolation 与 Origin-Agent-Cluster
  - XS-Leak 判据与跨源侧信道
signals:
  - cross-origin-opener-policy
  - cross-origin-embedder-policy
  - cross-origin-resource-policy
  - crossoriginisolated
  - sharedarraybuffer
  - origin-agent-cluster
  - xs-leak
load_when: 题目出现 COOP/COEP/CORP 响应头、SharedArrayBuffer、跨源窗口引用或跨源侧信道时加载本文
---

# 浏览器跨源隔离：COOP / COEP / CORP 与跨源读取判定

> **适用版本**: Chrome/Edge 106+、Firefox 79+、Safari 15.2+（`credentialless` 仅 Chromium 系）
> **最后更新**: 2026-12-04
> **覆盖**: COOP 四取值、COEP 两取值、CORP≠CORS、crossOriginIsolated 判定、Spectre/Site Isolation、Origin-Agent-Cluster、opener 切断后通信、XS-Leak 判据、CTF 取 SAB 流程
> **参考**: HTML Standard §Cross-Origin-Opener-Policy、Fetch Standard §Cross-Origin-Embedder-Policy、MDN HTTP headers

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 响应头出现 `Cross-Origin-Opener-Policy`、`Cross-Origin-Embedder-Policy`、`Cross-Origin-Resource-Policy` 任一。
- 前端代码出现 `crossOriginIsolated`、`SharedArrayBuffer`、`Atomics.wait`、`performance.now()` 密集采样。
- 报错 `SharedArrayBuffer is not defined`，或警告 `The Cross-Origin-Opener-Policy header has been ignored`。
- 页面用 `window.open` 打开他人站点并读 `w.length` / `w.opener` / `w.frames`，典型 XS-Leak 骨架。

### 5 分钟检查清单

```bash
# 只有顶层文档的头决定隔离，子资源头无关
curl -sS -D- -o /dev/null https://target/ | grep -Ei '^cross-origin-(opener|embedder)-policy'
# 浏览器里直接问环境比读头可靠，Console 执行：
#   ({iso:crossOriginIsolated, sab:typeof SharedArrayBuffer, anc:location.ancestorOrigins.length})
# 要跨源读资源时，区分"能嵌入"与"能读"
curl -sSI https://cdn.target/x.json | grep -Ei 'access-control-allow-origin|cross-origin-resource-policy'
```

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 头齐全但 `crossOriginIsolated === false` | 被 iframe 嵌套，或 COOP 是 `same-origin-allow-popups` | 看 `location.ancestorOrigins` 与 SW 是否重写响应 |
| `SharedArrayBuffer` 未定义 | 未隔离，或非安全上下文（http） | 确认 https/localhost，确认未被 Permissions-Policy 禁用 |
| `opener` 为 null 但 `postMessage` 仍收到 | COOP 已切 BCG，WindowProxy 仍在 | 用已持有引用通信，别指望反向 opener |
| no-cors 成功却读不到 body | CORP 只是嵌入许可，不是读许可 | 找 `Access-Control-Allow-Origin` 或 JSONP 通道 |
| `performance.now()` 小数位只有 2 位 | 计时器被粗化到 100µs 级 | 想精确计时必须凑齐隔离条件 |

---

## 核心知识点

### COOP 四种取值与 BCG 切换

`Cross-Origin-Opener-Policy` 是**文档级**头，决定能否与打开它的文档共享同一个 browsing context group（BCG）。

| 取值 | 语义 | 与 opener 的关系 |
| --- | --- | --- |
| `unsafe-none` | 默认，无隔离 | 跨源同组，`opener`/`length`/`frames` 可探测 |
| `same-origin` | 仅与同源文档同组 | 跨源触发 BCG 切换，`opener` 变 `null` |
| `same-origin-allow-popups` | 自身同源同组，允许自己开的弹窗留在原组 | 保留弹窗可达性，**不产生隔离** |
| `noopener-allow-popups` | 可被无 opener 嵌入，自身开的弹窗强制换组 | 反向策略 |

BCG 切换不可逆：切换后 `WindowProxy` 退化为受限代理，只允许 `postMessage`/`close`/`focus`/读 `closed`；读 `location`、`document`、`length`、`frames[i]` 抛 `SecurityError` 或返回 0。

### COEP 的 require-corp 与 credentialless

| 取值 | 效果 |
| --- | --- |
| `unsafe-none` | 默认，任何跨源子资源都能 no-cors 加载 |
| `require-corp` | 跨源子资源必须带 CORP 或通过 CORS 放行，否则 `ERR_BLOCKED_BY_RESPONSE` |
| `credentialless` | 跨源 no-cors 请求**不带凭据**，响应进独立临时分区，无需对端加 CORP |

COEP 不管同源子资源和 `data:`/`blob:`；被拦的只是"跨源 + 无 CORP + 非 CORS"那一类。

### CORP 与 CORS 的区别

最容易混的一点：**能嵌入 ≠ 能读**。CORP 是"允许被跨源 no-cors 嵌入"（img/script/iframe），取值 `same-origin`/`same-site`/`cross-origin`；CORS 才是"允许读取响应体"（`fetch` 的 `mode:'cors'`，看 `Access-Control-Allow-Origin`）。`CORP: cross-origin` 只解嵌入阻断，CORS 放行也不自动满足 COEP。

### crossOriginIsolated 与 SharedArrayBuffer / 计时器精度

`window.crossOriginIsolated === true` 需同时满足：① 顶层 `COOP: same-origin`（`same-origin-allow-popups` 不算）；② 顶层 `COEP: require-corp` 或 `credentialless`；③ 安全上下文（https/localhost）且未被 fenced frame 包裹。

满足后 `SharedArrayBuffer` 可用、`Atomics.wait` 不再抛 `TypeError`、`performance.now()` 精度从约 100µs 提升到约 5µs。未隔离时 `SharedArrayBuffer` 直接 `undefined`——CTF 里最常见的"差一个头"。

### Spectre、Site Isolation 与 Origin-Agent-Cluster

- **进程级 Site Isolation**：按 site（scheme + eTLD+1）分进程，越界推测读难被计时放大；浏览器默认行为。
- **Web 暴露面收敛**：SAB 与高精度计时器收进 `crossOriginIsolated` 门槛，只有声明"我不嵌陌生资源"的页面才解锁。
- **`Origin-Agent-Cluster: ?1`**：agent cluster 键从 site 改为 origin，同站不同源不再共享，`document.domain` setter 失效。Chromium 已默认 origin-keyed（`: ?0` 退出）。

**opener 被切断后 postMessage 仍通。** COOP 切断的是同步访问而非消息通道：`window.open(url)` 返回的 `WindowProxy` 在 BCG 切换后仍持有，`w.postMessage(...)` 照常投递；但被打开页的 `window.opener` 为 `null`，无法回话——除非切换前存了引用或父页先递一个 `MessagePort`。`event.source` 仍指向对方，故"隔离页做精确计时再 post 回来"这条路不被阻断。

### XS-Leak 判据

需三条同时成立：①**可发起**（对目标站发子资源/导航/弹窗/fetch）；②**可观测**（有与受害者状态强相关、攻击页能读的信号）；③**可放大**（重复采样压抖动）。

| 信号 | 观测方式 | 缓解 |
| --- | --- | --- |
| 帧数 | `iframe.contentWindow.length` | `COOP: same-origin` 使其归 0/抛错 |
| 加载成败 | `<img>/<script>` 的 `onload` vs `onerror` | `CORP`、`nosniff` |
| 时序 | `performance.now()` 差值 | 计时器粗化、`no-store` |
| opener 是否被切断 | `w.opener === null` | 无法缓解，正是 COOP 造成的差异 |
| 缓存命中 | `ResourceTiming` 的 `transferSize` | `no-store`、缓存分区 |

---

## 攻击链与解题流程

### Step 1：定位隔离头并判断差在哪一环

**前提**：能拿到顶层文档原始响应头（不经 SW/代理改写）。

```bash
curl -sS -D /tmp/h.txt -o /dev/null https://target/
grep -Ei '^(cross-origin|origin-agent|content-security)' /tmp/h.txt
# 期望同时有 Cross-Origin-Opener-Policy: same-origin 与 COEP: require-corp
```

**失败分支**：头齐全但浏览器里仍 `false` —— 多为 iframe 嵌套、COOP 写成 `same-origin-allow-popups`、或 SW 重包响应。

### Step 2：在浏览器里直接验证环境能力

**前提**：能执行 JS（控制台或 XSS 注入点）。

```bash
cat > poc.html <<'EOF'
<script>document.title=JSON.stringify({iso:crossOriginIsolated,sab:typeof SharedArrayBuffer,
  wait:typeof Atomics.wait,digits:(performance.now()+'').split('.')[1]?.length??0})</script>
EOF
# 用 http://127.0.0.1:8000/poc.html 打开（localhost 算安全上下文）
```

**失败分支**：`digits` 只有 2 位说明计时器被粗化，高频侧信道做不了；改用加载/解析级整块耗时。

### Step 3：拿到 SharedArrayBuffer

**前提**：能影响顶层文档响应头（同源可控端点、Service Worker，或题目给了配置权）。

```bash
python3 - <<'EOF'
import http.server, socketserver
class H(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Embedder-Policy', 'require-corp')
socketserver.TCPServer(('127.0.0.1', 8000), H).serve_forever()
EOF
```

**失败分支**：本地过、线上不过 —— `require-corp` 把某个第三方资源打挂致页面起不来，改 `credentialless` 或给该资源补 CORP。

### Step 4：判定跨源读取通路

**前提**：目标资源 URL 已知。

```bash
curl -sS -H 'Origin: https://evil.test' -D- -o /dev/null https://cdn.target/x.json \
  | grep -Ei 'access-control-allow-(origin|credentials)'          # CORS 是否回显
curl -sSI https://cdn.target/x.json | grep -i cross-origin-resource-policy  # 能否嵌入
```

**失败分支**：`ACAO: *` 与 `ACAC: true` 并存是非法组合，浏览器直接拒；改走 `<script src>`/JSONP 或 `window.name` 中转。

### Step 5：构造 XS-Leak 侧信道

**前提**：目标页存在会影响可观测面的二值差异（登录/未登录、有/无资源、状态 A/B）。

```bash
cat > xs.html <<'EOF'
<script>async function probe(u){const f=document.createElement('iframe');f.src=u;
 const t0=performance.now();document.body.append(f);await new Promise(r=>f.onload=r);
 return {u,len:f.contentWindow.length,dt:(performance.now()-t0)|0};}
(async()=>console.table(await Promise.all(['https://t/s?q=a','https://t/s?q=b'].map(probe))))()</script>
EOF
```

**失败分支**：`len` 恒 0 且 `dt` 抖动大于信号 —— 目标已开 COOP，转用加载成败或重定向跳数，重复 20 次取中位数。

---

## 常见变体与绕过

- **只加 COOP 不加 COEP**：帧计数/opener 探测已被封，但 SAB 仍拿不到——很多题只考这个"为什么还是 undefined"。
- **`same-origin-allow-popups` 冒充隔离**：名字像 `same-origin` 家族，但刻意保留弹窗可达性，隔离判定不通过。
- **iframe 嵌套失隔离**：内层文档必须自己也带 COOP+COEP，顶层有头不够。
- **SW 重写响应头**：可凭空获得隔离，也可剥掉；检查 `navigator.serviceWorker.controller`。
- **`credentialless` 绕过**：不用对端加 CORP，但请求不带 cookie，只能读公开资源。
- **fenced frame / `<portal>`**：这类上下文天然不提供隔离，`crossOriginIsolated` 恒 false。

---

## 工具与脚本模板

```bash
#!/usr/bin/env bash
# iso-probe.sh: 判断目标能否拿到 cross-origin isolation
set -u
h=$(curl -sS -D- -o /dev/null "${1:?usage: $0 <url>}" | tr -d '\r')
g() { printf '%s\n' "$h" | awk -v k="$1" 'BEGIN{IGNORECASE=1}tolower($0)~"^"k":"{sub("^[^:]*:[[:space:]]*","");print;exit}'; }
coop=$(g cross-origin-opener-policy); coop=${coop:-unsafe-none}
coep=$(g cross-origin-embedder-policy); coep=${coep:-unsafe-none}
printf 'COOP=%-28s COEP=%-16s\n' "$coop" "$coep"
if [ "$coop" = same-origin ] && { [ "$coep" = require-corp ] || [ "$coep" = credentialless ]; }; then
  echo "[+] 预期 crossOriginIsolated=true，SAB 可用"
else
  echo "[-] 预期 crossOriginIsolated=false（allow-popups 与 unsafe-none 均不满足）"
fi
```

---

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 加了 COOP+COEP 但 SAB 仍 undefined | COOP 用了 `same-origin-allow-popups`，或页面被 iframe 嵌套 | 读 `crossOriginIsolated` 与 `ancestorOrigins.length` |
| 白屏 + 一堆 `ERR_BLOCKED_BY_RESPONSE` | `require-corp` 掐掉了未加 CORP 的第三方资源 | Network 按 `blockedReason` 过滤，或切 `credentialless` 对比 |
| `opener` 为 null 就以为通信断了 | 只切断同步访问，WindowProxy 仍在 | 保留 `open()` 返回值直接 `postMessage` 测收包 |
| 以为 `CORP: cross-origin` 能跨源读 | CORP 是嵌入许可不是读许可 | `fetch(mode:'cors')` 看是否还缺 ACAO |
| `performance.now()` 精度没变 | 隔离未生效，或对比用了 `Date.now()` | 打 1000 次 `performance.now()` 看最小增量 |
| `document.domain = 'example.com'` 无效 | origin-keyed agent cluster 禁用 setter | 检查 `Origin-Agent-Cluster` 头与浏览器版本 |

---

## 进阶方向

- 精读 HTML Standard 的 "cross-origin isolated" 与 "agent cluster key"：隔离是**文档级**而非站点级。
- 研究 `credentialless` 的存储分区与 `Sec-Fetch-Site` 组合，理解它为何能替代 CORP。
- 跟进 `Sec-Fetch-Site/Mode/Dest/User` 等请求元数据如何用于服务端缓解 XS-Leak。
- 关注 COOP `noopener-allow-popups` 在弹窗型 OAuth 流程中的落地与误配。

## 参考来源

- [Cross-Origin-Opener-Policy - MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)（访问于 2026-12-04）
- [Cross-Origin-Embedder-Policy - MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)（访问于 2026-12-04）
- [Cross-Origin-Resource-Policy - MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy)（访问于 2026-12-04）
- [Window.crossOriginIsolated - MDN](https://developer.mozilla.org/en-US/docs/Web/API/Window/crossOriginIsolated)（访问于 2026-12-04）
- [Making your website "cross-origin isolated" using COOP and COEP - web.dev](https://web.dev/articles/coop-coep)（访问于 2026-12-04）
- [Why you need "cross-origin isolated" for powerful features - web.dev](https://web.dev/articles/why-coop-coep)（访问于 2026-12-04）
- [Cross-origin resource sharing (CORS) - PortSwigger](https://portswigger.net/web-security/cors)（访问于 2026-12-04）
