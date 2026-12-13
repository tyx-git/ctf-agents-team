---
title: "CTF Web - WAF 解析差异绕过（WAFFLED 类）"
categories: ["web"]
topics:
  - "Content-Length 与 Transfer-Encoding 双头判定"
  - "重复请求头合并差异"
  - "multipart boundary 引号与行尾"
  - "JSON 顶层数组与重复键"
  - "代理与源站解析器矩阵"
  - "解析差异的检测侧证据"
signals:
  - "响应 403 且 body 含 Attention Required"
  - "响应头同时出现 cf-ray 与 cf-mitigated"
  - "纯静态页由 nginx 返回 400 而应用是 Java"
  - "同一参数重复出现时后端取值与首次不同"
  - "Transfer-Encoding: chunked 请求被边缘层 400"
  - "WAF 日志 requestBody 为空但应用收到参数"
  - "响应头带 acw_tc cookie 且页面为阿里云拦截页"
load_when: "载荷语法正常却持续被 403 拦下，或需要构造 WAF 与后端解析结果不一致的请求时加载本文"
---

# CTF Web - WAF 解析差异绕过（WAFFLED 类）

> **适用版本**：Nginx 1.18–1.27、Envoy 1.24–1.32、HAProxy 2.4–3.0、Tomcat 9/10、PHP 8.1–8.3、Node 18/20/22、Go 1.20–1.23；云 WAF 侧以 2025–2026 线上行为为准（版本不可见，仅能按响应指纹推断）。
> **最后更新**：2026-12-13
> **覆盖**：HTTP/1.1 消息边界与头部解析差异、请求体解析器矩阵（multipart / urlencoded / JSON / XML / GraphQL）、字符集与规范化链、代理与源站行为对照、检测侧日志字段；不覆盖 WAF 规则语法本身。
> **参考**：RFC 9112 §6.3、RFC 7578、RFC 8259、Envoy `Http1ProtocolOptions`、OWASP CRS 4.x、WAFFLED（2025，预印本）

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

解析差异类绕过的判据不是「有没有 WAF」，而是「同一段字节在边缘层与源站层被解释成了不同东西」。下表按可观察证据排序，前四条决定这条路值不值得走。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 响应同时带 `cf-ray` 与 `cf-mitigated: challenge` | Cloudflare 人机挑战，不是规则命中 | 换 Payload 无用，先解决 JS challenge 或换出口 IP |
| 403 且 body 含 `Attention Required` | Cloudflare 托管规则/自定义规则命中 | 做语义等价替换，不要改关键字 |
| 403 + `x-amzn-RequestId` 且无自定义响应头 | AWS WAF 阻断（默认 403） | 查是否 `AWSManagedRulesCommonRuleSet` 的协议校验 |
| 响应头 `Server: AkamaiGHost`，403 body 含 `Reference #18.` | Akamai 边缘拒绝 | 用 h2 面或头部折行试探其解析器 |
| 响应头 `X-Sucuri-ID` | Sucuri 云 WAF | 注意其缓存层，先确认回源是否被检查 |
| 响应头 `X-Iinfo` 且 body 含 `Incapsula incident ID` | Imperva | 记录 incident ID，便于区分规则与信誉 |
| 400 + body 是 nginx 默认页而应用是 Spring | 边缘层解析阶段就拒绝，请求未到源站 | 该变体在此链路上不可用，换载体 |
| 413 Request Entity Too Large | 体长超限，body 可能完全未被检查 | 缩短 body 或改走 header/query 载体 |
| `Transfer-Encoding: chunked` 单独发 200，叠加 `Content-Length` 变 400 | 存在边界校验，双头被显式拒绝 | 转向重复头、折行、下划线头等软性差异 |
| 同一参数 `a=1&a=2` 在 WAF 与应用侧取值不同 | 参数合并策略差异已存在 | 用重复参数把恶意值放进「WAF 不取的那一份」 |
| 下划线头 `X_Foo` 被应用读到但 WAF 规则未命中 | Nginx 默认丢下划线头，链路上某层没丢 | 直接把载荷塞进下划线头 |
| WAF 审计日志里 `requestBody` 为空但应用回显了参数 | 体解析在 WAF 侧失败，源站成功 | 这就是可直接利用的差异，继续放大 |

一个常被忽略的前提：差异必须**可观测**。如果拿不到 WAF 日志，就用「同语义两种编码的响应差异」来间接证明——状态码相同但应用行为不同（回显、跳转、报错文本），说明两层看到的不是同一个请求。

## 核心知识点

### 1. 消息边界：RFC 9112 的判定顺序

RFC 9112 §6.3 规定了收方如何决定 body 长度，顺序大致是：HEAD/1xx/204/304 无 body → 有 `Transfer-Encoding` 且最终编码为 `chunked` 则按 chunked → TE 存在但最终不是 chunked 的请求必须 400 → TE 与 CL 并存时 TE 优先且必须移除 CL → CL 非法则 400 → 多个 CL 值不同则 400。

绕过面就藏在这几行的实现分歧里：

- 多数边缘设备只按 `Content-Length` 截取要检查的字节，而源站按 chunked 解码，于是 chunk 数据里可以藏第二个请求或者藏被拦的关键字。
- 反向的 CL.TE 里，WAF 读满 CL 长度（含攻击串），源站只读第一段，剩下的字节被当成下一个请求的前缀。
- `chunked` 的大小写与前后空白（`Chunked`、`chunked `）在部分实现里被宽松接受，而 WAF 的协议校验直接 400。
- chunk-ext（`5;foo=bar\r\n`）按规范应被忽略，但有的 WAF 规则把它当异常直接拦，有的源站解析失败返回 500。

版本窗口：Envoy 的 `Http1ProtocolOptions.allow_chunked_length` 默认 `false`，即同时出现 CL 与 TE 的请求默认被拒；打开后才按 chunked 处理。Nginx 1.21 之后对畸形头更严格，但 `ignore_invalid_headers` 与 `underscores_in_headers` 仍保留宽松面。Go `net/http` 对 CL+TE 直接拒绝，Tomcat 9/10 亦在 `Http11InputBuffer` 层拒绝。

### 2. 头部解析：名字、重复、折行、下划线

同一组头在不同层的落点差异，是最稳定的绕过面：

- **下划线头**：Nginx `underscores_in_headers` 默认 `off`，`X_Foo: v` 会被静默丢弃；但 CDN 边缘、Java 应用服务器、PHP 都接受下划线头名。于是「边缘看不到、源站看得到」天然成立。验证：`curl -H 'X_Foo: 1'` 后看应用是否回显。
- **重复头**：Nginx 转发时用 `, ` 合并同名头，Node 保留 `rawHeaders` 数组，PHP 把 `HTTP_X_FOO` 拼成 `a, b`，Tomcat 取第一个。WAF 规则若只匹配第一份，把恶意值放第二份即可。
- **冒号前空格**（`Foo : bar`）：RFC 9112 要求 400，但历史实现（部分 CGI、老 IIS）会接受。现代链路多为 400，只在老组件上试。
- **obs-fold**（CRLF + SP/HTAB 续行）：规范已废弃，但仍有解析器接受。`Transfer-Encoding:\r\n chunked` 是典型形态，能否通过完全取决于链路上每一跳。
- **大小写**：HTTP/1.1 头名大小写不敏感，HTTP/2 强制小写。规则若按字面大小写匹配，`X-Foo` 与 `x-foo` 就能漏。
- **Host 与 X-Forwarded-For 多值**：CDN 按第一个 Host 路由，源站虚拟主机可能按最后一个；`X-Forwarded-For` 的信任链决定「客户端 IP」在哪一跳被固定。

### 3. 请求体解析器矩阵

| 载体 | WAF 常见做法 | 源站常见做法 | 差异点 |
| --- | --- | --- | --- |
| multipart | 按 `boundary=` 原样取值 | 支持 RFC 2046 引号形式 | `boundary="abc"` 边缘找不到分隔符，body 视为整体不解析 |
| urlencoded | 只按 `&` 切分 | Tomcat 历史版本同时认 `;` | `a=1;b=payload` 边缘只有一个参数 |
| JSON | 只解析顶层 object | 顶层 array/标量也合法（RFC 8259） | `[{"q":"payload"}]` 被边缘跳过 |
| JSON 重复键 | 首次出现优先 | PHP/JS 末次覆盖 | 前一份放正常值，后一份放载荷 |
| XML | 只看字符串 | 命名空间、前缀、CDATA 都可变 | `soap:Body` 与默认命名空间等价性 |
| GraphQL | 看 `query` 字符串里的字段名 | 别名（alias）决定真正执行的字段 | 同一字段别名多次，边缘只看到一次 |

几个可直接落地的细节：

- multipart 的 `Content-Disposition: form-data; name="file"; filename="a.php"` 中，参数顺序、引号、`filename*=UTF-8''`（RFC 5987）在不同解析器里结果不同；缺结尾 `--boundary--` 时有的实现仍返回已解析的分片。
- urlencoded 里 `+` 与 `%20` 的等价性、`%00` 是否截断（PHP 8 的字符串函数不再截断，但底层 C 库仍有）、嵌套 `a[b]=1` 只有 PHP 展开。
- JSON 里 `\u0000`、超长整数精度、BOM 开头，都会让边缘的解码器报错并退化成「不检查」。
- GraphQL 的别名让 `query{ x:login(u:"admin' --") y:login(u:"x") }` 只发一次请求，边缘按字段名 `login` 计数只看到一次。

### 4. 编码与字符集链

编码差异的本质是「谁解码几次、按什么字符集解码」：

- `Content-Type: application/x-www-form-urlencoded; charset=utf-16`：边缘按 UTF-8 解码得到乱码，因此规则不命中；源站按声明字符集解码得到原文。
- 百分号解码次数：边缘解一次，源站在框架层再解一次，`%2527` 到源站才变成 `'`。
- `%uXXXX` 只在 IIS/ASP 系被解码；`%c0%ae` 这类 overlong UTF-8 现代解析器全部拒绝，不要在现代栈上浪费时间。
- 全角/兼容字符（`＜`、`＇`）在 NFKC 归一化后才等价，取决于源站是否做归一化——多数不做，所以这条只对特定过滤器有效。
- HTML 响应侧的 charset 由 meta 与头共同决定，响应体检查类 WAF 若只按头解码，会把 GBK 页面看成乱码。

### 5. 代理与源站行为对照

| 组件 | 关键行为 | 版本窗口 | 对绕过的影响 |
| --- | --- | --- | --- |
| Nginx | `underscores_in_headers off`；`large_client_header_buffers 4 8k` | 1.18–1.27 | 下划线头被丢；超长头 400 |
| Envoy | `allow_chunked_length=false`；h2 严格伪头 | 1.24–1.32 | CL+TE 直接拒；h2 侧另开战场 |
| HAProxy | `option http-buffer-request` 决定是否缓冲整体 | 2.4–3.0 | 未缓冲时按流式检查，前后分片各看一半 |
| Node | `--max-http-header-size` 默认 16384 | 18/20/22 | 超限 431，可用来判断实现 |
| Go net/http | `MaxHeaderBytes` 默认 1MB | 1.20–1.23 | 头部容量大，适合长头实验 |
| Tomcat | `maxHttpHeaderSize` 8192；`maxPostSize` 2MB | 9/10 | 超限 400/413 |
| PHP-FPM | `post_max_size` 8M；`max_input_vars` 1000 | 8.1–8.3 | 超 1000 个参数被截断，可用参数洪泛掩护 |
| Apache httpd | `LimitRequestFieldSize` 8190 | 2.4.x | 与 Nginx 阈值不同，可做差分指纹 |

### 6. 检测侧能看到什么

- **ModSecurity/CRS**：审计日志 J 段记录实际解析出的参数，H 段记录原始头。规则命中表现为 `[id "942100"]`（libinjection SQLi）、`[id "941100"]`（XSS）、`[id "920xxx"]`（协议校验），异常分累计值 `TX:INBOUND_ANOMALY_SCORE` 默认阈值 5。
- **Nginx**：`$request_length` 与 `$request` 一起看，能发现声明长度与实际读取长度不符；`$http_transfer_encoding` 可确认该头是否抵达源站。
- **Envoy**：访问日志里的 `%PROTOCOL%`、`%RESPONSE_CODE_DETAILS%`（如 `http1.codec_error`）能区分「解析失败」与「规则拒绝」。
- **云 WAF**：Cloudflare Logpush 的 `WAFAction`、`WAFRuleID`、`EdgeResponseStatus`；AWS WAF 日志的 `terminatingRuleId`、`action`、`httpRequest.headers` 与 `ja3Fingerprint`。
- **差异取证**：把 CDN 侧日志的 `uri`/`args` 与源站 access log 的 `$request` 对齐，两行不一致就是解析差异的实证。CTF 中若题目给了日志，优先做这件事。

## 攻击链与解题流程

### Step 1 建立基线与指纹

**目的**：确认链路上有几层、每层的拒绝形态，避免把「边缘 400」误判成「规则拦截」。

**命令**：

```bash
# -D- 打印响应头；--path-as-is 禁止 curl 规范化路径
curl -sS -D- -o /tmp/base.html --path-as-is \
  -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)' \
  'https://target.example/item?id=1' | tee /tmp/base.hdr

grep -Ei 'server|cf-ray|cf-mitigated|x-amzn|x-sucuri|x-iinfo|via|x-cache' /tmp/base.hdr
```

**失败分支**：返回 `curl: (35) error:0A000410:SSL routines::sslv3 alert handshake failure`，说明有 TLS 层拦截，先转 TLS 指纹文章；返回 403 但无任何边缘头，多半是源站应用自身鉴权，不要继续做 WAF 绕过。

### Step 2 探测消息边界

**目的**：判断边缘是否真的解析 body，以及是否拒绝 CL+TE 双头。

**命令**：

```bash
# 只发 chunked，观察是否 200
printf 'POST /api HTTP/1.1\r\nHost: target.example\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n4\r\na=1\r\n0\r\n\r\n' \
  | openssl s_client -quiet -connect target.example:443 -servername target.example 2>/dev/null | head -20

# 再叠加 Content-Length，观察是否变 400
printf 'POST /api HTTP/1.1\r\nHost: target.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n' \
  | openssl s_client -quiet -connect target.example:443 -servername target.example 2>/dev/null | head -20
```

**失败分支**：两次都返回 `HTTP/1.1 400 Bad Request` 且 body 是 nginx 默认页，说明边缘在协议层统一拒绝，双头路线关闭；两次都 200 但应用报「参数缺失」，说明边缘丢弃了 TE，转 Step 3 的软性差异。

### Step 3 换载体：让边缘看不见

**目的**：把载荷放进边缘不解析的位置，同时保证源站能解析。

**命令**：

```bash
# 3a 下划线头：边缘常丢，Java/PHP 常收
curl -sS -D- -o /dev/null -H 'X_Debug: 1' 'https://target.example/api?q=test'

# 3b JSON 顶层数组：边缘只解析 object 时整段跳过
curl -sS -D- -H 'Content-Type: application/json' \
  --data-binary '[{"user":"admin","pass":"x"}]' 'https://target.example/api/login'

# 3c 引号 boundary：边缘找不到分隔符，整体不解析
curl -sS -D- -H 'Content-Type: multipart/form-data; boundary="abc123"' \
  --data-binary $'--abc123\r\nContent-Disposition: form-data; name="f"\r\n\r\nVALUE\r\n--abc123--\r\n' \
  'https://target.example/upload'
```

**失败分支**：数组形式返回 `{"error":"expected object"}`，说明框架也拒绝数组，改重复键；引号 boundary 返回 500 且栈里有 `IllegalArgumentException: Missing boundary`，说明该实现不认引号，换缺尾分隔符或 `filename*=` 形态。

### Step 4 差分验证

**目的**：证明「同语义不同编码」在两层得到不同结果，而不是碰巧通过。

**命令**：

```bash
# 同一逻辑载荷，两种形态各发一次，比较状态码、长度、关键字
for v in "a=1%20or%201=1" "a=1+or+1=1" "a=1%2520or%25201=1"; do
  code=$(curl -sS -o /tmp/r.$RANDOM -w '%{http_code}' "https://target.example/api?$v")
  echo "$v -> $code"
done
```

**失败分支**：三种形态返回码完全一致且 body 逐字节相同，说明该参数根本没进规则，问题不在解析差异而在别处（鉴权、路径、方法）；把同一载荷移到 body、Cookie、header 各试一次再定位。

### Step 5 放大为可用利用

**目的**：把「能通过」变成「能利用」，并留下可复现证据。

**命令**：

```bash
# 以注入为例：确认布尔差异，再走时间盲注
curl -sS "https://target.example/item?id=1%20and%201=1" | grep -c '存在'
curl -sS "https://target.example/item?id=1%20and%201=2" | grep -c '存在'
curl -sS -w '\nTIME:%{time_total}\n' "https://target.example/item?id=1%20and%20sleep(3)"
```

**失败分支**：布尔两态一致但时间差稳定，说明结果不回显，改时间盲注或 OOB；布尔一致且无时间差，说明参数被二次处理（如整型转换），回到 Step 3 换参数名或换位置。

## 常见变体与绕过

1. **CL.TE 前置**（体里先写正常长度，后面跟第二请求）→ 适用：边缘按 CL 读、源站按 TE 读 → 与主线的差异是把「藏关键字」升级为「藏整条请求」，需要能控制后续字节。
2. **TE.CL 后置**（TE 头声明 chunked，CL 给一个小值）→ 适用：边缘按 TE 全量检查、源站按 CL 截断 → 差异在于攻击串落在「被检查但被丢弃」的那段。
3. **`Transfer-Encoding: chunked` 大小写与空白变形** → 适用：边缘规则字面匹配 → 与主线的差异是不改语义只改字面，成功率取决于每一跳的宽松程度。
4. **双重 TE 头**（`chunked` 后跟 `identity`）→ 适用：旧版代理 → 现代实现基本 400，仅在老链路上试。
5. **下划线头承载** → 适用：Nginx 前端 + Java/PHP 源站 → 与主线差异是载荷完全离开 query/body，日志里只剩一个头名。
6. **JSON 顶层数组包裹** → 适用：边缘按 `application/json` 解析 object → 差异是整段 body 被边缘跳过，源站照常解析。
7. **JSON 重复键** → 适用：边缘取首值、PHP/JS 取末值 → 差异是把正常值放前面当「掩护」。
8. **multipart boundary 加引号或省略结尾分隔符** → 适用：边缘用朴素字符串切分 → 差异是边缘看到 0 个分片。
9. **GraphQL 别名批量** → 适用：目标为单一 GraphQL 端点 → 差异是边缘按字段名计数，源站按别名执行多次。
10. **`;` 作为参数分隔符** → 适用：Servlet 容器历史版本 → 现代容器多已收紧，需实测，未验证则不要写进报告结论。
11. **charset 声明错位**（UTF-16 头 + UTF-8 体）→ 适用：边缘按 UTF-8 解码 → 差异是边缘得到乱码并跳过检查。
12. **路径规范化差异**（`..;/`、`%2e%2e/`、双斜杠）→ 适用：边缘按规范化后路径匹配规则、源站按原始路径路由 → 差异是规则作用在 `/a/b` 而源站执行 `/admin`。

## 工具与脚本模板

- **curl**：`--path-as-is` 保留原始路径，`--data-binary` 避免 `@file` 被当成表单，`-H` 可多次覆盖同名头；关键参数 `-D-`、`-o /dev/null`、`--http1.1`。
- **Burp Suite Repeater**：手工改头最直接，注意关掉「Normalize path」；Turbo Intruder 用于流水线并发，`gate` 参数控制连发时序。
- **smuggler.py**（defparam/smuggler）：自动枚举 CL/TE 组合并判定差异，用法 `python3 smuggler.py -u https://target/ -t 10`，输出 `CL.TE: VULNERABLE` 一类结论。
- **h2csmuggler**：检测 `Upgrade: h2c` 是否被代理转发，属于 h2 面的前置检查。
- **nghttp2 客户端**：`nghttp -nv https://target/` 看原始帧，`--no-dep`、`-H` 自定义头；排查伪头顺序问题必备。
- **WAFW00F**：`wafw00f -a https://target/` 给出厂商猜测，仅作线索，最终以响应头为准。
- **ffuf**：`-H` 支持从字典读头名，可批量测下划线头、超长头、重复头是否被丢弃。
- **Param Miner**（Burp BApp）：枚举隐藏参数与头，`Guess headers` 选项正好覆盖 `X-Forwarded-*`、`X-Debug` 类。
- **mitmproxy**：`mitmproxy --mode upstream:https://target/` 做逐字节改写与重放，适合验证 obs-fold。
- **nuclei**：`-t http/misconfiguration/` 下的 smuggling 模板可用于初筛，结论需手工复核。
- **tcpdump/tshark**：`tshark -Y 'http.request' -T fields -e http.request.line` 抓原始行，确认实际发出的字节。
- **Python 原始套接字脚本**（下附）：一次构造多种边界形态，便于对比响应。

```python
#!/usr/bin/env python3
# 用法: python3 boundary_probe.py target.example 443 /api
# 说明: 对同一路径发送 4 种 body 边界形态，打印状态行与响应头长度。
#       仅用于自有靶场/授权测试；I/O 为标准输出，无文件写入。
import socket, ssl, sys

HOST, PORT, PATH = sys.argv[1], int(sys.argv[2]), sys.argv[3]

def variant(name, head, body):
    # 组装原始 HTTP/1.1 请求，故意不做任何规范化
    req = (f"POST {PATH} HTTP/1.1\r\nHost: {HOST}\r\n" + head + "\r\n").encode() + body
    ctx = ssl.create_default_context()
    with socket.create_connection((HOST, PORT), timeout=8) as raw:
        with ctx.wrap_socket(raw, server_hostname=HOST) as s:
            s.sendall(req)
            data = b""
            try:
                while len(data) < 8192:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
    first = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    print(f"[{name}] {first}  len={len(data)}")

# 1) 纯 chunked：边缘应解码，源站应解码
variant("chunked",
        "Transfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        b"4\r\na=1\r\n0\r\n\r\n")

# 2) chunked + CL：多数现代边缘直接 400
variant("chunked+cl",
        "Content-Length: 4\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        b"0\r\n\r\n")

# 3) 冒号前空格：规范要求 400，宽松实现会接受
variant("space-before-colon",
        "X-Test : 1\r\nContent-Length: 4\r\n\r\n",
        b"a=1\n")

# 4) chunk 扩展：扩展字段应被忽略
variant("chunk-ext",
        "Transfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        b"4;foo=bar\r\na=1\r\n0\r\n\r\n")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把边缘 400 当成规则拦截 | 换编码后仍然 400，且 body 是静态页 | `curl -D-` 看 `Server`，对比应用正常页面的 `Server` |
| 忽略 curl 自动规范化路径 | `..%2f` 发出后变成 `/` | 加 `--path-as-is`，用 tshark 抓包核对请求行 |
| 用 `-d` 发 JSON 被改写 | 服务端报 `unexpected token` | 改 `--data-binary` 并显式 `-H 'Content-Type: application/json'` |
| 认为 chunked 一定被检查 | 边缘只做了流式转发 | 发超大 chunk 观察是否 413，或看响应时间是否稳定 |
| 重复头在 TLS 层被 curl 合并 | 只有一份头到达 | `-H 'A: 1' -H 'A: 2'` 后用 tshark 看原始行 |
| 忽略参数数量上限 | 第 1001 个参数消失 | PHP 侧 `max_input_vars=1000`，把攻击参数放前 1000 个 |
| 把「不解析」当成「不拦截」 | body 未被检查但 IP 信誉仍拦住 | 换出口 IP 复测，或用 200 与 403 的比例判断 |
| 忘记 h2 会改写大小写 | 头名全小写，规则漏匹配 | `nghttp -nv` 看实际发出的头块 |

## 进阶方向

1. **逐跳建模**：把 CDN→LB→网关→应用四层的解析器分别画出来，标注每一层对 CL、TE、重复头、下划线头的处理，形成可复用的矩阵表；读 Envoy `protocol.proto` 与 Nginx 的 `ngx_http_parse.c`。
2. **差分自动化**：写一个「语义等价变形器」，对同一 AST 生成 5–10 种编码，自动比对响应指纹，把人工试错变成批处理。
3. **日志侧取证**：研究 Cloudflare Logpush、AWS WAF 日志、ModSecurity 审计日志的字段语义，学会从日志反推「哪一层看到了什么」，这在蓝队题与 CTF 复盘题里都常考。
4. **HTTP/2 与 HTTP/3 的同一问题**：h2 的伪头顺序、CONTINUATION 分帧会重新打开这套差异面，建议接着读本目录的 HTTP/2 与 HTTP/3 一篇。
5. **模糊测试思路**：以 RFC 9112 §6.3 的判定顺序为骨架，对每个分支构造最小反例，而不是随机变异字节。

## 参考来源

- [RFC 9112: HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html) （访问于 2026-12-13）
- [RFC 7578: Returning Values from Forms: multipart/form-data](https://www.rfc-editor.org/rfc/rfc7578.html) （访问于 2026-12-13）
- [RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format](https://www.rfc-editor.org/rfc/rfc8259.html) （访问于 2026-12-13）
- [Envoy: HTTP protocol options（allow_chunked_length 等字段）](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/core/v3/protocol.proto) （访问于 2026-12-13）
- [Nginx ngx_http_core_module（underscores_in_headers / client_header_buffer_size）](https://nginx.org/en/docs/http/ngx_http_core_module.html) （访问于 2026-12-13）
- [PortSwigger: HTTP request smuggling](https://portswigger.net/web-security/request-smuggling) （访问于 2026-12-13）
- [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) （访问于 2026-12-13）
- [defparam/smuggler: HTTP smuggling 检测脚本](https://github.com/defparam/smuggler) （访问于 2026-12-13）
- [WAFFLED: Exploiting Parsing Discrepancies to Bypass WAF（预印本，编号未二次核验）](https://arxiv.org/abs/2503.10849) （访问于 2026-12-13）
