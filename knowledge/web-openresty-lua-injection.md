---
title: "CTF Web - OpenResty 与 Lua 脚本注入面"
categories: ["web"]
topics:
  - "nginx+lua 请求生命周期"
  - "动态 Lua 执行与沙箱缺失"
  - "模板与变量拼接注入"
  - "共享内存与 worker 级副作用"
signals:
  - "响应头含 openresty 或 nginx 但行为异常（如动态限流）"
  - "路径或 cookie 被拼进 set_by_lua/access_by_lua 逻辑"
  - "存在 /lua、/api 之类由 Lua 直接处理的入口"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - OpenResty 与 Lua 脚本注入面

> **适用版本**：OpenResty 1.13.6–1.25.x（nginx 1.13–1.25 + LuaJIT 2.1）、lua-nginx-module 0.10.x、lua-resty-core 0.1.x
> **最后更新**：2026-12-10
> **覆盖**：请求生命周期与阶段钩子、动态 Lua 执行原语、变量拼接注入面、沙箱与代码缓存、共享内存与 worker 副作用、检测与利用路线
> **参考**：OpenResty 官方最佳实践、lua-nginx-module 指令手册、lua-resty-core API 文档、nginx 开发指南 phase handler 章节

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

先做四点判读。第一，`Server` 头是否直接给出 `openresty/1.21.4.1` 这类三段式版本，后两段往往决定可用原语。第二，500 页面是否泄露 `lua entry thread aborted`、`stack traceback:` 与带行号的 `content_by_lua` 帧，泄露帧等于给了你源码骨架。第三，同一 URL 在参数微调下是否出现 200/403/500 三态跳变，且 403 不带 nginx 默认错误页特征，这是 `access_by_lua` 拒绝的典型形态。第四，数值型响应头（`X-RateLimit-Limit`、`Retry-After`）是否随你的输入线性变化，这证明输入进了 `tonumber` 与 `string.format`。

- 看到 `Server: openresty` 且响应头里有动态业务字段，说明 Lua 参与了响应构造，下一步查该路径对应的 `*_by_lua` 指令与所在 location 段。
- 看到错误页出现 `attempt to index a nil value (field '...')`，说明变量拼接把未定义字段暴露了，下一步按报错字段名反推 `ngx.var` 或 `ngx.ctx` 的取值链路。
- 看到 `/lua/`、`/api/`、`/internal/` 入口返回结构化数据且响应极快、无 `Via`、无 `X-Powered-By`，说明请求被 `content_by_lua` 当场合成，下一步只在这条链上找可控变量。
- 看到 `Set-Cookie` 是 base64 且解码为 `{uid=1,role="user"}` 形态的 Lua 表，说明会话由 Lua 自行编解码，下一步试表结构注入与反序列化。
- 看到同一 token 的限流行为在并发下不一致，说明计数落在 `lua_shared_dict` 且 `incr` 返回值未被校验，下一步直接对着计数器打。
- 看到 404 页面被改写成 JSON 且带 `code` 字段，说明 Lua 接管了错误渲染，下一步从错误码分支反推 `ngx.exit` 的调用位置。
- 看到响应时间在特定参数下阶梯上升，说明输入进了正则或循环，下一步换 `(a+)+$` 一类回溯模式确认 ReDoS。
- 看到一个参数同时影响响应头与响应体，说明它被多处拼接使用，下一步优先选这个参数做注入。

## 核心知识点

### 1. 请求生命周期与阶段钩子

OpenResty 把一次请求切成固定阶段链，每个阶段都能挂一段 Lua，注入点往往就藏在你没意识到存在的那个阶段里。

- `init_by_lua*`：master 加载配置时执行一次，放常量与模块预热，这里的全局变量被所有 worker 继承。
- `init_worker_by_lua*`：每个 worker fork 后执行，定时器、健康检查、连接池的落脚点。
- `set_by_lua*`：给变量赋值，同步执行，返回值即变量值，只能返回一个值。
- `rewrite_by_lua*`：改写 URI 与参数，`ngx.req.set_uri` 在此生效，可做内部跳转。
- `access_by_lua*`：鉴权与限流的主战场，403 多由这里发出且不带 nginx 默认错误页。
- `content_by_lua*`：自己产出响应，不再走上游，`ngx.say` 与 `ngx.print` 的缓冲顺序要注意。
- `header_filter_by_lua*`：改响应头，此时响应体已确定，改 body 无效。
- `body_filter_by_lua*`：流式改写响应体，同一响应可能被调用多次，必须自己处理分片。
- `log_by_lua*`：记录与统计，禁止阻塞调用，`capture` 在此不可用。
- 阶段顺序固定，但同一阶段可写多条指令，执行顺序按配置出现顺序，后写的会覆盖前面的改动。
- `rewrite_by_lua*` 里 `ngx.exit(ngx.OK)` 只退出当前阶段而非整个请求，被误用时等于静默放行。
- `ngx.req.get_uri_args()` 默认只解析前 100 个参数，超出的静默丢弃，参数污染可借此绕过白名单。
- `ngx.ctx` 的 key 必须自己加前缀，与内置模块撞名后会被互相覆盖。

`ngx.ctx` 是请求级 Lua 表，同请求跨阶段共享，但**不跨 `ngx.timer` 存活**：定时器里读到的是全新空表，把鉴权结果写进 `ngx.ctx` 再交给定时任务，是权限判断静默失效的经典成因。

`ngx.var` 是 nginx 变量的读写代理，可写子集很小：`$args`、`$limit_rate`、部分 `$upstream_*` 可写，`$request_uri`、`$host`、`$remote_addr` 只读，写入直接抛 `variable ... is not writable`。另一个坑是 `ngx.var.arg_x` 每次读取都重新做一次转义解码，循环里读 N 次就解码 N 次，且 `%25` 这类二次编码会让解码结果逐次变化。

### 2. 动态执行：loadstring 与 require 链路

可控字符串一旦流进 `loadstring` / `load` / `dofile` / `loadfile` / `require`，就等于把解释器交给了对方。LuaJIT 沿用 5.1 语义，`load` 是 `loadstring` 的别名，两者第二个参数是 chunkname，chunkname 会原样出现在报错里，可作为"确实执行了"的侧信道。

- `loadstring(s)`：`s` 可控即代码执行，返回的函数还要再调一次，写成 `loadstring(s)()` 才是完整链。
- `load(s, name)`：第三参数可指定环境表，若给的仍是 `_G`，沙箱形同虚设。
- `dofile(path)`：读文件并立即执行，不做缓存，改一次文件即改一次行为。
- `loadfile(path)`：只编译不执行，常被误认为安全，配合 `pcall` 仍会跑起来。
- `require(name)`：按 `package.path` 搜索，名字里的 `.` 变路径分隔符，`..` 可向上穿越。
- `content_by_lua_file` 拼路径：`../` 可让 nginx 读任意位置的文件当脚本执行。
- `package.path` 默认含 `./?.lua`，当前工作目录可写时，任意可写目录都能成为模块源。
- `package.loaded` 可直接赋值，把已加载模块替换成伪造表即劫持后续全部调用。
- `loadstring` 的 chunkname 以 `=` 开头会被当文件名显示，可伪造报错来源误导排查。
- `load` 的 env 参数只在部分 LuaJIT 构建里完整生效，5.1 语义下常被忽略。
- 动态拼接的 `require` 若自带 `.lua` 后缀，会与默认搜索规则冲突，表现为 500 而非加载失败。

`set_by_lua_block` 的返回值被直接赋给变量，块内写 `return ngx.var.arg_x` 时，任意外部输入都能顶替该变量，后续 `if ($myvar = "admin")` 一类判断全部失效。

异步面同样吃输入：`ngx.timer.at(0, function(premature, a) ... end, ngx.var.arg_a)` 的额外参数序列化后传给闭包，闭包在独立协程执行，此时 `ngx.var` 已不可用，误用会抛 `API disabled in the context of ngx.timer` 并让逻辑短路；`ngx.thread.spawn` 与请求共享 `ngx.ctx`，并发写同一 key 没有锁，可制造竞态。

旧版 LuaJIT 对 C 字符串截断敏感，路径里塞 `%00` 曾能越过后缀校验，新版本多数已修，仍需实测而不是照抄结论。

### 3. 变量拼接注入面：从 SSRF 到命令执行

Lua 侧最常见的错误是把 `ngx.var.*` 当可信值直接拼进字符串，以下六类按出现频率排序。

- 内部请求：`ngx.location.capture("/proxy?u=" .. ngx.var.arg_u)` 不发网络包，直接在本 nginx 内重走 location 匹配，等于受控内部 SSRF，能打到 127.0.0.1 上的管理端口。
- 正则：输入拼进 `ngx.re.match(subject, pattern)` 即正则注入，`(a+)+$` 制造灾难性回溯打满 worker，`(?i)`、`\K` 等 PCRE 特性可绕过内容校验。
- SQL：`resty.mysql` 是文本协议客户端，`query("... name='" .. name .. "'")` 没有任何参数化，一个单引号即可注入。
- Redis：`resty.redis` 同理，`\r\n` 可拆分命令实现 RESP 注入，`EVAL` 可用时还能升到 Lua 执行。
- 系统调用：`os.execute("convert " .. ngx.var.arg_f)` 是标准命令注入；`io.open` 配 `../` 读任意文件，读 `/proc/self/environ` 可拿环境变量里的密钥。
- 响应头与跳转：`ngx.header["X-Token"] = ngx.var.arg_t` 可注入换行或污染缓存键，`ngx.redirect(ngx.var.arg_r)` 未校验 host 即开放重定向。
- 文件读取：`io.open(path)` 直读本地文件，`ngx.location.capture` 的 `file://` 形态在部分版本被禁用，两条路要分别试。
- 环境变量：`os.getenv` 未被裁剪时比读 `/proc/self/environ` 更直接，且不产生文件访问日志。
- 模板：值被拼进模板渲染上下文，若引擎支持表达式求值（`${}` 一类），等于二次代码执行。
- 格式化：`string.format("%d", arg)` 传入表或超长串会抛错，错误串本身带出变量的类型与内容。

`ngx.location.capture` 的返回值是带 `status` / `body` / `header` 的表，`body` 会完整回显，这是把内部响应读出来的关键：内网接口返回什么，外层就能看到什么。

判断是否真的走了内部请求，看响应里有没有本该只在内网可见的 `Server` 版本、`X-Internal-*` 头，或耗时明显短于真实上游往返。

`ngx.re.sub` / `ngx.re.gsub` 的替换串同样不能拼外部输入：`$1`、`${name}` 的展开语义可让攻击者从目标串里反向提取内容，形成信息泄露。

### 4. 沙箱与代码缓存：什么时候改代码能生效

`lua_code_cache off` 时每个请求都重新加载 Lua 文件，改文件即生效，这个开关常见于开发配置被误带到线上。

- 性能面：每请求都编译，QPS 掉一个量级，长连接下更容易触发 worker 内存增长。
- 状态面：`require` 的模块被反复重建，模块级 `local cache = {}` 的计数与白名单每次归零，基于它的限流形同不存在。
- 竞态面：重载瞬间旧协程与新协程共存，同一文件的全局变量可能被读到半初始化状态。

`lua_code_cache on` 是生产默认，编译结果常驻、改文件不生效，但共享内存里的状态仍跨请求保留，这才是限流计数被绕过的根因。

标准库裁剪没有统一答案：OpenResty 上游保留 `os` 与 `io`，网关类封装常用白名单 sandbox 在 `init_by_lua` 阶段替换 `_G`，而部分自编译二进制为体积与安全把整段原语移除，于是同一份 PoC 在不同镜像上表现相反。

- 探测一行：`return tostring(type(os.execute))`，返回 `function` 即 `os` 可用，返回 `nil` 说明被裁剪。
- 同类探测：`type(io.open)`、`type(loadstring)`、`type(ngx.re.match)`，一次请求把原语矩阵摸清。
- 把探测放进 `pcall` 并回显错误串，可同时得到"当前阶段允许哪些 API"。
- `lua_code_cache` 与共享字典无关：重载不会清空字典，"改代码不生效但计数还在"是常态。
- `init_by_lua` 阶段禁用 `ngx.sleep` 与多数阻塞 API，探测脚本必须逐条 `pcall` 包住。
- 裁剪版二进制通常仍保留 `ngx.re`，正则注入不受标准库裁剪影响。
- `jit.off()` 可现场关 JIT，用于对比语义差异是否由 JIT 优化引起。

`ngx.*` 也受上下文约束：`init_by_lua` 不能 `capture`、不能读多数 `ngx.var`；`header_filter_by_lua` 不能改响应体；`log_by_lua` 不能阻塞。把调用放错阶段得到的报错，反而能证明该阶段确实存在。

### 5. 共享内存与 worker 级副作用

`lua_shared_dict` 开一块跨 worker 的共享内存，所有 worker 读写同一份数据，是限流、缓存、验证码计数的事实存储。

- `dict:get(k)` 与 `dict:set(k, v, exptime)`：`exptime` 单位为秒，写 0 表示永不过期，写负数行为未定义。
- `dict:incr(k, n)`：key 不存在时返回 `nil` 加错误串；限流脚本写 `local v = dict:incr(k,1) if v > limit then return 403 end`，一旦 `incr` 返回 `nil`，比较抛错或恒为假，限流被静默绕过。
- `dict:add(k, v)`：原子占位，常用于"首次请求"判定，占位失败必须显式处理。
- `dict:get_keys(n)`：可枚举 key，遍历上限受 `n` 限制，配置不当会阻塞 worker。
- `dict:flush_all()` 与 `flush_expired()`：能清空或回收，误暴露为接口即清空全站计数。
- `dict:get` 返回两个值（值、错误串），只接第一个值会把错误静默吞掉。
- `exptime` 精度为秒，同一秒内的并发写互相覆盖，形成天然竞态窗口。
- 字典按 LRU 淘汰，写满后旧 key 被挤掉，攻击者可主动把限流 key 挤出内存。
- key 长度上限 65535 字节，超长 key 直接报错，可用来触发异常分支。
- `dict:incr` 的 `init` 参数若写成 0，计数永远从 0 起算，等于限流从未生效。
- 普通 `local` 变量不跨 worker，任何"全局计数"没落在共享字典里就只是单 worker 计数。

key 本身是注入面：把 `ngx.var.arg_user` 直接拼进 key，可用 `\0`、超长串，或与其它命名空间前缀相同的串制造覆盖与碰撞；字典有容量上限，写满后 `set` 返回 `no memory`，是可主动触发的拒绝服务。

`balancer_by_lua` 在选上游阶段执行，可改写 `ngx.balancer.set_current_peer(host, port)`，输入可控时等于把请求导向任意内网地址。

`ssl_certificate_by_lua` 在握手阶段按 SNI 选证书，输入进了 `ssl.server_name()` 的分支，就可能拿到本不该给的证书内容，同时也是探测内网域名的通道。

### 6. 检测与利用：从指纹到表达式注入

先做无侵入指纹，再逐层加深，不要一上来就爆破。

- 版本：`Server` 头、500 错误页、`X-Openresty-Version` 一类自定义头，三段式版本号决定可用原语。
- 入口：`/api/`、`/lua/`、`/internal/`、`/health`，无上游特征却返回结构化数据的路径优先。
- 反射：把 `?a=1` 换成 `?a=%27%22%3E`，看是否进错误页、响应头或模板。
- 穿越：`../`、`..%2f`、`%2e%2e/`、`%00` 逐个试，重点看 `content_by_lua_file` 与 `io.open` 的分支。
- 表达式：限流脚本里 `tonumber(ngx.var.arg_rate)` 失败时常走默认分支，传超长数字、`1e309`、`nan`、`inf` 观察阈值是否被顶穿。
- 定时器：能触发 `ngx.timer` 的路径上参数会在协程里再次使用，此时 `ngx.var` 失效，报错会暴露闭包变量名。
- 响应头：`X-RateLimit-Limit` 这类数值头若随参数线性变化，说明值被拼进了 `string.format`，可试格式化串注入。
- 方法：`TRACE`、`PUT`、`PROPFIND` 是否被直接放行，看 405 页面由谁渲染。
- 编码：同一参数用 `%2e%2e`、`%252e`、`..;` 三种形态分别看是否被解码两次。
- 长度：超过 `client_max_body_size` 的 413 页面若被 Lua 改写，说明 body 阶段同样被接管。
- 并发：同一 key 并发 50 个请求看计数能否到达预期值，差多少就是可放大的倍数。
- 子请求：`?u=/` 这类内部路径若返回别处页面，说明走的是 `capture` 而不是重定向。

命中后按"能读还是能写"分层验证：能读就先读 `/proc/self/environ` 里的密钥与配置里的上游地址；能写再考虑落文件与提权，多数 CTF 场景停在读文件与内网横向即可拿 flag。

不要把 500 当失败：Lua 堆栈会带出文件绝对路径、函数名与行号，这些是后续构造 payload 的最好素材。

## 攻击链与解题流程

这五步按"先确认、再收敛、后验证"的顺序推进，任何一步失败都退回上一步换假设，而不是继续硬打。

### Step 1：确认 Lua 是否在链路上

**目的**：判定响应由 OpenResty 的 Lua 生成，而非静态文件或普通反代，避免在错误方向浪费时间。
**命令**：`curl -sI 目标 | grep -iE 'server|x-ratelimit|x-cache|set-cookie'`，再对可疑路径追加 `?x=%00`、`?x[]=1` 观察状态码是否跳变。
**失败分支**：若 `Server` 只写 nginx 且无动态头，改用超长 URI 或非法方法逼出带 `lua` 字样的堆栈；仍无则放弃 Lua 假设，转普通 Web 面。

### Step 2：定位由 Lua 处理的入口

**目的**：把攻击面从整个站点收敛到少数几条 `content_by_lua` 路由上。
**命令**：`for p in /api/1 /lua/x /internal/health; do curl -s -o /dev/null -w "$p %{http_code} %{time_total}\n" 目标$p; done`
**失败分支**：全部 404 时看 404 页面是否被自定义（Lua 常自己渲染 404），并试大小写、分号路径参数、`//` 重复斜杠触发 location 前缀匹配差异。

### Step 3：摸清可控变量与反射点

**目的**：确认哪些输入进入了 Lua 的字符串运算，尤其是错误页里能看见的那几个。
**命令**：`curl -s '目标/api/1?a=1&b=%27%22%3E%3C' | head -40`，对比 `a`、`b` 在响应、头、堆栈中的落点。
**失败分支**：输入被过滤时改走 header（`X-Forwarded-For`、`User-Agent` 常被 `access_by_lua` 拿去做限流键）与 cookie，这两处过滤通常更松。

### Step 4：按注入类别逐条验证

**目的**：把反射升级为 SSRF、命令执行或任意文件读，取得可读的实际证据。
**命令**：`curl -s '目标/api/1?u=INNER:8080/'`、`?f=../../etc/passwd`、`?cmd=;id` 三组并行打，看哪组回显。
**失败分支**：全被拦时回到字典与正则分支，用 `incr` 绕过限流后再放大请求；若只有 500 无回显，转盲注式逐字节判断。

### Step 5：横向与取 flag

**目的**：利用已获得的读能力或 SSRF 抵达 flag 所在服务。
**命令**：`curl -s '目标/api/1?u=INNER:8500/v1/kv/?recurse'` 与读 `/proc/self/environ` 两路并行，环境变量里常有 flag 与上游口令。
**失败分支**：内部端口不通时扫 127.0.0.1 常见端口（6379、8500、2375、9000），并用 Redis 未授权或 Docker API 作为二级跳板。

整条链里价值最高的产出通常不是 RCE，而是"能读任意文件"或"能访问内网"：它们足以拿到 flag，日志噪声也最小。

## 常见变体与绕过

- **set_by_lua 表达式注入**：块内把参数交给 `tonumber` 或算术运算，非数字输入走异常分支并回显；判据是响应头数值随参数线性变化。
- **限流计数绕过**：`incr` 返回 `nil` 时未判空，或按 `$binary_remote_addr` 而非 `$remote_addr` 计数；判据是换 `X-Forwarded-For` 后配额立刻恢复。
- **capture 内部 SSRF**：URL 由参数拼接且未白名单；判据是响应里出现仅内网可见的 `Server` 版本或 `X-Internal-*` 头。
- **content_by_lua_file 穿越**：路径拼接 `../` 且未做 `realpath` 校验；判据是错误里出现非预期目录的绝对路径。
- **正则回溯拒绝服务**：用户输入直接作 pattern，`(a+)+$` 卡死 worker；判据是单请求耗时陡增且其他请求一起变慢。
- **Cookie 反序列化**：Lua 表序列化后 base64 存 cookie，服务端直接 `loadstring` 还原；判据是篡改字段后行为随之改变。
- **模板变量二次拼接**：Lua 把值塞进模板引擎再渲染，`{{`、`${` 是否被求值；判据是模板语法在页面里被替换而非原样输出。
- **balancer 改写上游**：`set_current_peer` 的 host 来自参数；判据是请求被导向任意可控地址且回显目标页面。

## 工具与脚本模板

- 指纹采集：`curl -sI 目标 | grep -iE 'server|openresty|x-ratelimit'`，一次拿到版本与动态头。
    - `curl -s -o /dev/null -w '%{http_code} %{time_total}\n' 目标/api/1`：状态码与耗时同看，500 且极快多为 Lua 报错。
    - `curl -s 目标 -H 'Accept-Encoding: gzip' --compressed`：验证 `body_filter_by_lua` 是否改了压缩流。
    - `curl -s '目标/api/1?x='$(python -c 'print("A"*5000)')`：逼出 `stack traceback` 与行号。
    - `ffuf -u 目标/FUZZ -w 字典 -mc all -fs 0`：路由发现，重点比对 403 与 500 的页面大小差异。
    - `arjun -u 目标/api/1`：找出被 Lua 读取但文档里没有出现的参数。
    - `curl -s '目标/api/1?u=INNER:PORT/'`：内部 SSRF 首选验证，回显内网页面即成立。
    - `curl -s --path-as-is '目标/api/1?f=../../../../etc/passwd'`：穿越探测，必须加 `--path-as-is`。
    - `curl -s -H 'X-Forwarded-For: 1.2.3.4' -D- -o /dev/null 目标/api/1`：看限流键取自哪个变量。
    - `for i in 1 2 3; do curl -s -o /dev/null -w '%{time_total}\n' '目标/api/1?p=(a+)+$'; done`：ReDoS 阶梯计时。
    - `seq 50 | xargs -P50 -I{} curl -s -o /dev/null 目标/api/1`：并发打同一 key，看计数是否被击穿。
    - 构造重复 key 观察共享字典计数是否被覆盖，配合 `?user[]=a` 制造类型混淆。

```bash
# 一次性把 Lua 原语矩阵摸清：把这段塞进可控的 content_by_lua 路径
for p in os.execute io.open loadstring dofile require; do
  printf '%s=%s\n' "$p" "$(curl -s "目标/api/probe?k=$p")"
done
# 期望输出形如 os.execute=function，nil 表示该原语被裁剪
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 请求 200 但内容为空 | `ngx.say` 输出被 `return` 提前跳过，或 `body_filter` 把分片吞了 | 用 `ngx.print` 并在末尾显式 `return`，检查 `ngx.arg[2]` 的 eof 分支 |
| 500 且堆栈含 `attempt to call` | 动态加载拿到的不是我方构造的函数，chunkname 与预期不符 | 先回显 `type(loadstring(s))`，确认加载成功再调用 |
| 改文件后行为不变 | `lua_code_cache on`，编译结果常驻 | 改走共享内存侧信道，不要指望热更新 |
| 定时器里读 `ngx.var` 报 disabled | `ngx.timer` 上下文不持有请求对象 | 在 `set_by_lua` 或 `access_by_lua` 里先把值存进局部变量再传参 |
| 限流怎么都打不穿 | 计数 key 用的是 `$binary_remote_addr`，换头无效 | 直接打 `incr` 的 nil 分支或制造 key 碰撞，而不是换 IP |
| 穿越 payload 全 404 | `--path-as-is` 缺失，客户端把 `../` 归一化了 | 加 `--path-as-is`，并试 `..%2f`、`%2e%2e/` 双编码形态 |

- 验证：对比开启与关闭 `lua_code_cache` 下的同一 payload，行为差异能直接证明代码被重载。
- 验证：`curl -s 目标/api/1 -H 'X-Forwarded-For: 1.2.3.4'` 前后看 `X-RateLimit-Remaining`，确认限流键取自哪个变量。
- 验证：内部 SSRF 成功时，`body` 里会出现内网服务的真实 `Server` 头，而外层响应的 `Server` 不会变。
- 验证：命令执行类 payload 用 `sleep 3` 做计时侧信道，避免因无回显误判为失败。
- 验证：读文件成功后立即用 `/proc/self/environ` 交叉确认，环境变量常是 flag 的最短路径。

## 进阶方向

- `lua_code_cache off` 与 `require` 重建的组合下，能否构造模块级全局变量的类型混淆（如把函数替换成表）？
- `ngx.thread.spawn` 与 `ngx.ctx` 共享但无锁，能否用并发写制造权限判定的 TOCTOU？
- `lua_shared_dict` 写满后的 `no memory` 是否能稳定触发，并把正常业务打成 500？
- `balancer_by_lua` 的 `set_current_peer` 在 keepalive 连接池下是否会把后续请求也带偏，形成持久劫持？
- `ssl_certificate_by_lua` 按 SNI 分流时，能否通过伪造 SNI 拿到本不该签发的证书链？
- 老版本 LuaJIT 的 `%00` 截断在路径拼接里还剩多少可用面，如何用错误串区分"截断成功"与"文件不存在"？
- `resty.mysql` 在无参数化前提下，能否用多语句与 `load_file` 把注入升级为文件读写？
- 网关类封装的 sandbox 白名单是否有遗漏原语（`debug`、`package.loaded`、`coroutine`）可以借道恢复 `os`？

## 参考来源

- lua-nginx-module 指令手册：各 `*_by_lua` 的可用上下文与已知限制
- lua-resty-core API 文档：`ngx.re`、`ngx.location`、`ngx.shared`、`ngx.balancer` 的语义与返回值
- OpenResty 官方最佳实践：`lua_code_cache`、共享字典容量、worker 生命周期
- nginx 开发指南 phase handler 章节：阶段顺序与请求处理模型
- Programming in Lua：`load`、`require`、环境表与 chunk 语义
