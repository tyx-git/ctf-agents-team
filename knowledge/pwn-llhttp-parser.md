---
title: "CTF Pwn - llhttp 与 HTTP 报文解析器漏洞面"
categories: ["pwn"]
topics:
  - "HTTP 报文解析状态机"
  - "分块传输与长度字段"
  - "头部缓冲区与大小写处理"
  - "走私相关的解析歧义"
signals:
  - "目标服务端用 Node.js/llhttp 或嵌入 llhttp 的组件"
  - "崩溃落在 llhttp_execute、llhttp__internal_execute 帧"
  - "同一请求在代理与源站间表现不一致"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - llhttp 与 HTTP 报文解析器漏洞面

> **适用版本**：llhttp 6.x–9.x；Node.js 12–22 内嵌的 llhttp 2.x–9.x；nginx、HAProxy、Envoy 仅作对照前端
> **最后更新**：2026-12-10
> **覆盖**：状态机与执行器、增量分片与暂停恢复、Content-Length 与 chunked 解析、头部缓冲与上限、解析歧义与走私、复现与利用路线
> **参考**：RFC 9112、llhttp 项目文档、llparse 生成器说明、Node.js HTTP 模块文档、HTTP Desync 研究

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

**判读一：先分清"解析器"和"使用解析器的人"。** llhttp 本身只产出状态迁移与回调，真正分配内存、拼接 header、决定请求边界的是上层（Node 的 `node::http_parser`、嵌入式网关自己的 handler）。栈顶落在 `llhttp__internal_execute` 的多是 span 越界读，栈顶落在 `append`、`OnHeaderValue` 的多是上层长度算错，两者的利用价值完全不同。

**判读二：版本即攻击面。** llhttp 从 2.x 到 9.x 反复收紧 `Content-Length` 重复、`Transfer-Encoding` 与 `chunked` 的组合、header 名后的空格，还新增了 `on_*_complete` 系列回调。同一个 payload 在 Node 12 与 Node 22 上可能一边 200、一边 `HPE_INVALID_HEADER_TOKEN`，所以版本必须先钉死，再谈构造。

**判读三：看"两侧视图差异"，而不是看单个响应。** 走私类题目的信号往往不是崩溃，而是"前端返回 400/200，后端日志里却出现了第二条请求"。这类题不需要内存破坏，考的是谁在什么位置切断了字节流。

**判读四：内存题优先确认可达性。** llhttp 的输入是纯字节，攻击者能控到每一个字节与分片边界；如果程序只在 `on_headers_complete` 之后才处理数据，那么所有能触发解析期 bug 的路径都必须在头部阶段完成，构造时要控制总字节数在 `maxHeaderSize` 以内。

- 看到符号表里出现 `llhttp_init`、`llhttp_execute`、`llhttp_settings_init`，说明目标是原生 llhttp 使用者，下一步用 `strings` 取版本串并比对行为差异。
- 看到 `process.versions.llhttp` 有值或 `node` 字样，说明是 Node 内嵌解析器，下一步确认 `maxHeaderSize`、`insecureHTTPParser`、`maxHeadersCount` 三个开关的实际取值。
- 看到同一个请求在代理与源站返回不同状态码、或源站日志多出一条请求，说明两侧对报文的切分不同，下一步用原始 socket 逐字节重放并比对 `error_pos`。

**落地顺序（前十分钟）**

- 先固定版本与开关，记下 `llhttp` 版本、`maxHeaderSize`、是否开 lenient，三者共同决定可用的语法空间。
- 再用原始 socket 发一条最小合法请求，确认链路上没有别的中间层改写 `\r\n`。
- 然后构造单点差异（只改一个 `\r\n` 或一个大小写），看哪一层先拒绝。
- 最后才上内存破坏或走私 payload，每一步都保留原始字节与响应码。

## 核心知识点

### 1. 状态机模型：`llhttp__internal_execute` 与状态枚举

llhttp 是 http-parser 用 llparse 重新生成的 C 实现，整个解析器只有一个执行入口 `llhttp__internal_execute(llhttp__internal_t* s, const char* p, const char* endp)`。它由状态枚举驱动，展开后是一段带标签跳转的巨型 switch：每个标签对应一个 `s_*` 状态，沿着 `p` 前进、按字节分支、必要时写回 `s->error`。

```text
s_start_req / s_start_req_or_res / s_start_res          报文起点，可跳过前导空行
s_req_method / s_req_spaces_before_url                  方法识别到 URL 起点
s_req_line_almost_done / s_req_http_start               请求行收尾与协议版本
s_header_field / s_header_value / s_header_almost_done  头部字段名、值、单行收尾
s_headers_almost_done / s_headers_done                  头部结束与 Content-Length 结算
s_chunk_size_start / s_chunk_size / s_chunk_parameters  分块长度与扩展
s_body_identity / s_body_identity_eof                   定长体或读到 EOF 的体
s_message_done / s_dead                                 报文完成与终止态
```

`llhttp_t` 中对外可见的字段是攻击者最关心的状态：`type`（请求或响应）、`method`、`http_major`/`http_minor`、`status_code`、`flags`（`F_CHUNKED`、`F_CONTENT_LENGTH`、`F_CONNECTION_KEEP_ALIVE` 等）、`content_length`、`upgrade`、`error`、`reason`、`error_pos`；真正的游标 `_index`、当前 span 起点与回调归属放在内部结构 `llhttp__internal_t` 里。

`llhttp_settings_t` 决定回调的插入点：`on_message_begin` → `on_url` → `on_header_field`/`on_header_value` → `on_headers_complete` → `on_body` → `on_message_complete`，分块体额外穿插 `on_chunk_header`/`on_chunk_complete`。`on_headers_complete` 的返回值有语义：返回 1 表示不再读 body，返回 2 表示协议升级，其余返回值由上层自行约定含义。

6.x 起补充了 `on_url_complete`、`on_header_field_complete`、`on_header_value_complete`，原因是老接口无法区分"值还在续"和"值已经结束"，同一个字段的回调可能被调用任意多次。安全含义很直接：只要上层把"一次回调"当成"一个完整字段"，分片点就成了注入点。

### 2. 增量解析：任意切分、span 回退与暂停恢复

`llhttp_execute(parser, data, len)` 实际就是 `llhttp__internal_execute(&parser->internal, data, data + len)`，`data` 可以从任意字节处切开，包括 `\r` 与 `\n` 之间、`Content-Length:` 与数字之间、甚至 chunk size 的两位十六进制之间。状态全部保存在 `llhttp_t` 里，所以下一次调用能从原处继续，不需要上层重传。

跨包恢复靠三样东西：`_index` 保存当前数字的累计值（content-length 或 chunk size），`_span_pos*` 保存当前 span 的起点指针，`_span_cb*` 保存这个 span 归属哪个回调。span 结束时用 `p - span_pos` 算长度再回调上层，因此 llhttp 自身不拷贝任何头字段，拷贝责任在上层。

http-parser 时代的 `mark`/`lenient` 概念在 llhttp 里被展平成这两种字段：老代码里的"回退到 mark 重新解析"在新实现里表现为"span 未结束就继续 accumulate"。这带来一个常见误区：以为 llhttp 会在分片处回退重扫，实际上它从不回退，只续写 `_index`。

暂停与恢复：回调返回 `HPE_PAUSED` 时，`llhttp_execute` 立刻返回并把 `error_pos` 指向尚未消费的字节；上层必须用 `llhttp_resume` 继续，而不是重新 `llhttp_init`，否则前面已解析的头部会丢。升级场景用 `HPE_PAUSED_UPGRADE`，WebSocket 与 `Upgrade: h2c` 都走这条路径。

`lenient_flags` 是一组位：`llhttp_set_lenient_headers`、`llhttp_set_lenient_chunked_length`、`llhttp_set_lenient_keep_alive`、`llhttp_set_lenient_transfer_encoding`、`llhttp_set_lenient_version`；Node 的 `insecureHTTPParser: true` 就是把这些位批量打开，等价于把解析器的接受文法放宽一圈。

EOF 由 `llhttp_finish` 收尾：若停在 `s_body_identity` 且 `content_length` 未归零，返回 `HPE_INVALID_EOF_STATE`。若上层忽略这个返回值、直接把已收字节当作完整请求处理，就得到"截断即绕过"的经典场景。

安全含义：任何外部切分器（TLS 记录层、代理缓冲区、Node 的 `parser.execute(chunk)`）与 llhttp 的内部分片点都无关；两者边界不一致时，同一段字节就有了两种解析视图。

- 返回值语义：`HPE_OK` 不等于"整个报文解析完"，只表示这段输入被消费完；停在 `s_body_identity` 等 body 时同样返回 `HPE_OK`，必须靠 `llhttp_finish` 或后续 `execute` 推进。
- 空输入调用（`len = 0`）是合法的 no-op，但 `llhttp_finish` 会把"没有更多数据"当成 EOF，两者混用会出现假性的 `HPE_INVALID_EOF_STATE`。
- 分片实验法：在每个 `\r` 前后各切一刀，逐次跑驱动并记录 `_index`、span 指针与回调序列，一次就能确认目标实现是否分片敏感。
- 不要在回调里直接改 `llhttp_t` 的公开字段（例如手改 `content_length`）：6.x 之后内部状态与公开字段不同步，容易出现"上层看到 10、解析器按 5 读"。
- 结论：跨包边界本身不产生漏洞，产生漏洞的是上层对边界的假设——它假设一次回调等于一个完整字段，或假设一次 execute 等于一个完整请求。

### 3. 长度与分块：Content-Length、chunked 与两种长度并存

`Content-Length` 只接受 ASCII 十进制，逐位执行 `_index = _index * 10 + digit`，乘法经 `llhttp__internal__c_mul_add` 做溢出检查；遇到 `+`、空格、逗号立即报 `HPE_INVALID_CONTENT_LENGTH`。逗号列表形式 `5, 5` 在 llhttp 里是硬错误，但不少代理与框架会 `split(",")` 取首值或校验"全部相等则接受"，这正是分歧点。

重复的 `Content-Length` 在旧 http-parser 里允许同值重复，llhttp 收紧为 `HPE_UNEXPECTED_CONTENT_LENGTH`，是否放行取决于 lenient 位。真正危险的不是 llhttp 怎么判，而是"上游把两个头合并成一个再转发"，此时下游看到的已经是规范化后的单值。

`Transfer-Encoding: chunked` 的解析在 `s_chunk_size`：按 16 进制累计，遇到 `;` 进入 `s_chunk_parameters` 忽略扩展，size 之后必须紧跟 `\r\n`，否则 `HPE_INVALID_CHUNK_SIZE`；`0\r\n` 之后进入 trailer 头，再由一个空行结束整个报文。

```text
chunked-body = *chunk last-chunk trailer-part CRLF
chunk        = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
chunk-size   = 1*HEXDIG            ; 前导 0 与前导空白各版本处理不同
last-chunk   = 1*("0") [ chunk-ext ] CRLF
trailer-part = *( header-field CRLF )
```

两种长度同时出现时 llhttp 默认拒绝（`HPE_UNEXPECTED_CONTENT_LENGTH`），只有 `llhttp_set_lenient_chunked_length` 打开后才让 `Transfer-Encoding` 优先。这就解释了为什么"谁开了 lenient、谁就先被骗"：宽容度高的那一侧会按 chunked 读，严格的那一侧按定长读。

chunk 大小本身没有上限，受限于 `content_length` 与上层缓冲策略：流式转发只保留当前块，整体缓冲的实现会按 size 一次性申请，于是 `0xFFFFFFFFFFFFFFFF` 附近的 size 直接把进程打死，或触发上层整数截断。

trailer 头在 llhttp 里复用同一套 header 状态，`on_header_field` 会再次触发；上层若不区分"头部阶段"与"trailer 阶段"，就可以把一个 `Content-Length` 塞进已经结算完的 headers 表里，造成"声明值"与"实际值"脱节。

数字边界的差异也有价值：前导 `0`、超长数字（>20 位）、`0x` 前缀、负号各自对应不同错误码，盲测时可以用错误码分布反推目标是不是 llhttp、以及是不是老版本。

安全含义：长度字段是"两侧必须一致"的隐含协议，任何不对等都直接落进 CL.TE / TE.CL 的框架里；与其记 payload，不如记"谁先结算、按哪个字段结算"。

### 4. 缓冲区与溢出：span、`c_mul_add` 与 Node 的头部上限

llhttp 不持有头部缓冲，只把 `(起点, 长度)` 交给回调；Node 的 `node::http_parser` 在 `OnHeaderField`/`OnHeaderValue` 里往 `std::string` 逐片 append，最后在 JS 层拼成对象。这意味着"超长头部"的溢出点既可能在 Node 的字符串增长策略上，也可能在上层自己的定长数组上。

`llhttp__internal__c_mul_add(mul1, mul2, add1, out)` 是生成代码里唯一的 64 位乘加入口，content-length 与 chunk size 都走它；溢出时把 `s->error` 置为 `HPE_INVALID_CONTENT_LENGTH` 或 `HPE_INVALID_CHUNK_SIZE` 并不再写 `out`。若某条分支忘了写 `out`，上层就会读到未初始化的 `content_length`，随后按垃圾长度读 body。

Node 的头部字节上限是 `maxHeaderSize`：Node 13 起默认 16384 字节，更早是 8 KiB，可用 `--max-http-header-size` 或 `http.createServer({ maxHeaderSize })` 调整。超限时报 `HPE_HEADER_OVERFLOW`，Node 侧统一转成 431；该上限只计请求行加头部，不含 body。

`maxHeadersCount`（默认 2000）是 JS 层的条数限制，与字节上限互相独立。能过字节限制但头数超限时，Node 直接截断头部数组而不报错，历史上有过由此产生的缓存投毒与走私面：被丢弃的头在下一个解析者眼里仍然存在。

431 之后 Node 仍会短暂读取并丢弃剩余字节，这段 discard 状态是慢速攻击与请求排队的位置；嵌入式 llhttp 使用者通常没有这段保护，一旦停止解析就直接关连接。

整数精度也值得记一笔：`content_length` 是 `uint64_t`，而 JS 的 `Number` 只有 53 位精度，超过 2^53 的声明值在 Node 里会变成浮点数，实际缓冲与声明值不一致，用这种值做对照实验最容易误判。

安全含义：崩溃落在 llhttp 帧多为 span 只读越界（读到的字节还会进 header 值），落在上层多为长度算错后的写越界；前者通常只能泄地址，后者才有机会拿控制流。

- 现场判据：ASAN 报 `READ of size 1` 且地址紧贴输入缓冲末尾，基本可断定 span 多算了一字节；报 `WRITE` 且栈里有 `append`，则是上层按错长度扩容。
- 复现技巧：把 `maxHeaderSize` 调到刚好等于头部字节数，再增删一个字节，就能稳定拿到"超限"与"不超限"两侧的行为对照。
- 嵌入式的坑：不少网关把回调写进固定 64/128 字节的 `char buf`，llhttp 只保证 span 连续、不保证长度，超长字段名直接溢出这个 buf，而崩溃栈顶看起来仍在 llhttp 附近。
- 头部字节的统计口径（是否含 `:`、`\r\n`、请求行）各实现不同，差几个字节就足以让"刚好超限"的 payload 在两侧表现相反。
- `llhttp_t` 的字段布局在 8.x 之后有变动，按偏移硬编码读 `content_length` 的脚本要按版本重编，否则结论全部作废。

### 5. 解析歧义与走私：同一段字节的两种请求序列

单个 `\n` 作为行结束在 llhttp 中被接受，与 `\r\n` 等价；因此 `Content-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\n...` 在按 `\r\n\r\n` 切包的前端眼里是"一个无体请求加上没人要的尾巴"，在 llhttp 眼里尾巴就是一个新请求。只要前端把两段一起转发、后端复用同一个 parser，走私就成立。

前导空行会被 `s_start_req` 直接跳过，且可以连跳多个；若前端把空行计入 body 或请求长度，两边的偏移就会越错越远。

`Transfer-Encoding` 的写法空间最大：冒号前带空格（`Transfer-Encoding : chunked`）、值尾带空格、大小写混写、`chunked` 与其他编码并列。llhttp 对头名后的空格报 `HPE_INVALID_HEADER_TOKEN`，而大量代理会先 trim 再比较，于是同一个头在两侧得到不同结论。

obs-fold 折行（`\r\n` 后跟空格或制表符的续行）由 `s_header_value_discard_lws` 处理，多数版本静默折叠进上一个值；按行切分的实现会把续行当成新头，于是 `Content-Length` 可以被"折"进一个本不该有它的位置。

多个 `Transfer-Encoding` 头、以及 `gzip, chunked` 这类列表，规则是"只看最后一个 token"；llhttp 只认末尾的 `chunked`，而有的中间件认第一个，TE.TE 由此产生。

绝对形式请求行（`GET` 后直接跟完整的目标 URI 而非路径）与 `Host` 头不一致时，不同层取不同 host；`@` 与多重斜杠的归一化差异则能让路由与缓存命中不同资源，这类差异常与走私组合使用。

判据很统一：把同一段字节分别喂给目标和自己的 llhttp，比对"请求条数、method、path、header 条数"四个维度，任一不同就是一个候选取切分点。

- 头名大小写不影响 llhttp（它原样交给回调），但 Node 在 JS 层做小写化，`Content-Length` 与 `content-length` 在 `req.headers` 里合并成同一个键，先到者覆盖后到者。
- chunk data 里出现完整的 `GET /` 不会被 llhttp 当成新请求（它按 size 精确吃掉字节），但前端若先做整包字符串匹配就会误判，这一点可反向用来绕 WAF。
- 把 `\r` 与 `\n` 分到两个 TCP 段发送，是最小代价的分片实验；不同分片下状态码不同，说明中间层按段处理而不是按流处理。
- 头值里的裸 `\r`（后面不跟 `\n`）多数版本当普通字节收进值里，前端若按 `\r` 截断就会读到另一个值。
- 构造顺序永远是：先找两侧都接受的公共文法，再把差异塞进公共文法允许的边界，而不是一上来就堆特殊字符。

### 6. 验证与利用：从错误码到原语

先用官方 C 驱动把字节跑成结构：`llhttp_init` 后调 `llhttp_execute`，打印 `llhttp_get_errno`、`llhttp_get_error_reason`、`llhttp_get_error_pos` 相对输入起点的偏移。这一步能回答"这条报文被解析成了几个请求、停在第几字节"。

Node 侧的最小复现是 `http.createServer` 加 `'clientError'` 监听：`err.code` 给出 `HPE_*` 错误码，`err.rawPacket` 给出触发错误的原始字节，用原始 socket 发送畸形报文即可确认线上版本的行为。

内存类问题用 ASAN 重编：`-fsanitize=address,undefined` 同时编 llhttp 与驱动，看报告里的读/写宽度与越界距离，再回到 payload 找对应字段，确认长度关系是否可调。

区分 bug 来源是这一步的核心：栈顶在 `llhttp__internal_execute` 说明是解析器自身的 span 计算错误（多见于版本回归），栈顶在 `Parser::OnHeader*`、`std::string::append`、`IncomingMessage` 说明上层在拼接或换算时算错，两条路的利用手法不同。

利用路线按收益排序：纯解析歧义（走私）不需要内存破坏，成功率最高；越界读通常只能拿到头部残留或错误回显；长度算错导致的堆溢出才需要布局，且要求请求总字节控制在头部上限内。

如果版本很新又拿不到内存破坏，几乎必然考的是"同一报文的两种视图"：这时应把精力放在前端与后端各自的切包规则上，而不是继续 fuzz 解析器。

- 驱动要记录每次 `llhttp_execute` 的入参长度与返回值，只记最终结果不足以判断"是分片导致还是内容导致"。
- 若目标是自研 C 网关，先确认它在 `HPE_PAUSED` 之后是否用 `data + consumed` 续喂；重复投喂同一段字节会让头部被解析两遍，比走私更直接。
- 内存路线的第一步不是构造 payload，而是确认崩溃点之前 `content_length` 是否已被覆写，否则后续所有长度推理都建立在错的前提上。
- 用 `valgrind --tool=memcheck` 复核未初始化读：`out` 未被写入的分支 ASAN 不一定报，valgrind 更敏感。
- 交付物应包含原始字节文件、驱动输出、ASAN 报告，以及一句"两侧切分差异"的说明，否则复现无法交接。
- 若目标是 Node，`uncaughtException` 是否被捕获决定了崩溃能否转成可控重入，这比 RCE 链更早决定题面难度。

## 攻击链与解题流程

### Step 1：指纹与可达性确认

**目的**：确认目标是原生 llhttp 还是 Node 内嵌，钉死版本与三个关键开关，判断可用的语法空间。
**命令**：`strings -a ./chall | grep -iE "llhttp|node|HTTPParser"` 与 `node -p "process.versions.llhttp"` 与 `printf 'HEAD / HTTP/1.1\r\nHost: a\r\n\r\n' | nc target 80`
**失败分支**：拿不到版本串时改用行为指纹（重复 CL、冒号前空格、LF-only 三种输入的错误码组合）；若前端根本不透传原始字节（例如只收 JSON），说明解析器不可直达，转 Step 2 找真正的入口。

### Step 2：抓原始报文与切分点

**目的**：拿到未经高层库改写的字节流，确定 llhttp 实际收到的分片边界与前端改写规则。
**命令**：`printf 'GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n' | nc target 80`
**失败分支**：链路是 TLS 或存在 HTTP/2 前置时，改在进程内打点（`LD_PRELOAD` 钩 `llhttp_execute`）或抓 loopback 的原始包；若前端把 `\r\n` 规范化成 `\n`，说明它自己重写了报文，走私面改到前端与后端之间。

### Step 3：本地同版本复现

**目的**：用同版本 llhttp 跑同一字节，得到错误码与 `error_pos`，证明差异来自解析器而非网络。
**命令**：`./driver payload.bin`（驱动内 `llhttp_init` + `llhttp_execute` + 打印 `llhttp_get_error_pos - payload`）
**失败分支**：本地行为与远程不同，先核对版本、编译选项（是否开 lenient、是否改过头部长度的编译期常量）与上层封装；对齐后再谈利用，否则所有结论都是版本错配的假象。

### Step 4：判定利用面并选路线

**目的**：区分内存破坏与逻辑走私，前者要原语、后者要两侧切分差异，路线选错会白做一整轮。
**命令**：`ASAN_OPTIONS=abort_on_error=1 ./driver payload.bin` 与 `gdb -q ./driver -ex "b llhttp__internal_execute" -ex "run payload.bin"`
**失败分支**：ASAN 干净但远程 500 或连接被重置，说明问题在上层拼接或框架路由，改到 Node 层打点；若两侧都干净，回到 Step 2 确认是否真的出现两条请求。

### Step 5：远程落地与稳定性回收

**目的**：把差异变成 flag：走私绕过鉴权拿后台、投毒缓存、或内存破坏拿 shell。
**命令**：`python3 exp.py --host target --port 80 --payload smuggle.bin --repeat 1`
**失败分支**：后端不复用连接则走私失效，改 TE.CL 单请求变体或先探测 keep-alive；堆布局不稳时放弃内存路线，回到纯逻辑的差异利用。

## 常见变体与绕过

- **CL.TE**：前端信 `Content-Length`、后端信 `Transfer-Encoding`，前端把 `0\r\n\r\n` 之后的字节当 body 转发，后端当第二个请求；判据是前端 200 而后端日志出现两条请求。
- **TE.CL**：前端信 TE、后端信 CL，把完整请求塞进 chunk data 里；判据是后端对第二段报 400 但副作用已经发生。
- **TE.TE 双 TE 头**：同时给 `Transfer-Encoding: chunked` 与 `Transfer-Encoding: identity`，两侧对"取第一个还是最后一个"判断相反；判据是同一个头在两层得到不同结论。
- **重复 Content-Length**：`Content-Length: 6` 与 `Content-Length: 0` 并存，一侧取首、一侧取末；判据是 400/431 出现在不同层的日志里。
- **逗号列表 CL**：`Content-Length: 5, 5`，llhttp 直接报 `HPE_INVALID_CONTENT_LENGTH`，而按逗号切分的框架取首值放行；判据是代理 200、源站按 5 截断。
- **LF-only 换行**：整包只用 `\n` 作行结束，按 `\r\n\r\n` 切包的前端看不到边界；判据是前端把两个请求当成一个。
- **obs-fold 续行**：在头部值里用 `\r\n ` 续行藏 `Content-Length`；判据是"折叠后的长度"与"逐行统计的长度"不一致。
- **chunk 扩展与 trailer**：`4;ext=1\r\n` 与 trailer 里追加头部；判据是 trailer 头是否进入了后端的 headers 表。

## 工具与脚本模板

- `llhttp` 官方 C 驱动：`llhttp_init` + `llhttp_execute` + `llhttp_get_error_pos`，把任意字节跑成"请求序列 + 错误码 + 偏移"，是所有对照实验的基准。
- `node -p "process.versions.llhttp"`：一行拿到内嵌解析器版本，决定行为差异表用哪一列。
- `node --insecure-http-parser`：打开全部 lenient 位，与严格模式对跑，能直接看出哪些输入走了宽容分支。
- `node --max-http-header-size=65536`：调整头部字节上限，用来验证 431 阈值与超限后的清理行为。
- `nc` / `socat` 原始发送：`printf` 拼字节后用 `nc host port` 直发，确保不多送任何字节。
- Python `socket` + `sendall`：逐字节发送并在字节间 sleep，专门测试分片边界处的 `_index` 累积与 span 续接。
- `tcpdump -i lo -A -s0 port 8080`：同时抓前端与后端，对比两侧看到的字节流是否被改写。
- `gdb -ex "b llhttp__internal_execute"`：断在解析入口，打印 `p`/`endp` 与 `s->_index`，定位跨包续接点。
- `ASAN_OPTIONS=abort_on_error=1` 搭配 `-fsanitize=address,undefined`：内存类问题的定位组合，注意同时编 llhttp 与驱动。
- `http.createServer` 的 `'clientError'` 回调：从 `err.code` 与 `err.rawPacket` 拿错误码和原始字节，不必改服务端代码。
- `python3 -m http.server` 或 nginx 作对照前端：三十秒验证"前端行为 ≠ llhttp"这一前提是否成立。
- 循环跑同一 payload 一百次并统计响应码分布：走私与竞态类问题常偶发，单次成功不算稳定。

```python
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
data = open(sys.argv[3], 'rb').read()
s = socket.create_connection((host, port), 5)
for b in data:
    s.sendall(bytes([b]))
    time.sleep(0.001)
print(s.recv(65535)[:400])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 远程 400 但本地驱动正常 | 版本不同或上层开了 lenient | 用版本号加行为指纹对齐，再比错误码 |
| `HPE_INVALID_HEADER_TOKEN` 却找不到坏头 | 头名后带空格或出现非 ASCII 字节 | 用 `error_pos` 换算偏移，逐字节 dump 该处 |
| 走私 payload 本地通远程不通 | 后端不复用连接，或前端重写了头部 | 换成 TE.CL 单包变体，先探测 keep-alive |
| 超长头部没触发 431 | 上限被调大，或统计不含请求行 | 打印实际头部字节数与 `maxHeaderSize` 对比 |
| CL 设成 2^53 以上后行为诡异 | JS Number 精度丢失 | 改用小于 2^31 的值做对照实验 |
| trailer 里的头出现在 `req.headers` | 上层未区分 trailer 与普通头部 | 读回调序列，确认 `on_headers_complete` 后仍触发 header 回调 |

- 验证：本地驱动与远程对同一字节序列返回相同错误码与 `error_pos`，才能断定版本一致。
- 验证：走私 payload 必须在后端日志或响应里留下"第二个请求"的痕迹，仅前端 400 不算成功。
- 验证：ASAN 报告的读/写宽度与偏移，要和 payload 中对应字段的长度对得上，否则是误读报告。
- 验证：同一 payload 分片发送与整包发送各跑一次，两种都成立才算稳定。
- 验证：加 `--insecure-http-parser` 再跑，行为变化说明命中的正是 lenient 分支。

## 进阶方向

- llparse 生成的 `_span_*` 机制在什么条件下会漏发一次 `on_header_value`，能否构造"回调次数与字节数不符"的稳定输入。
- Node 侧 `std::string` 在多次 append 下的容量增长策略，能否用超长头部做受控堆喷。
- 9.x 引入的 `on_*_complete` 回调是否真的关闭了"分片歧义"面，老接口下还有哪些组合没覆盖。
- h2c 升级路径里 `Upgrade` 与 `Connection` 的交互，`HPE_PAUSED_UPGRADE` 之后谁接管字节流。
- nginx、HAProxy、Envoy 的头部规范化顺序表，逐项与 llhttp 对照，做成可复用的差异矩阵。
- 用差分 fuzz（llhttp 对照自研或老版本解析器）自动挖掘切分点，替代手工构造。
- `llhttp_finish` 在 EOF 处的状态残留，能否稳定复现"截断请求被当作完整请求"。
- 嵌入式使用者常见的定长 header 数组与 llhttp 回调次数不匹配，能否做成越界写原语。

## 参考来源

- RFC 9112：HTTP/1.1 报文语法与连接管理
- RFC 9110：HTTP 语义
- llhttp 项目文档与生成代码说明
- llparse 状态机生成器文档
- Node.js HTTP 模块文档与 `node_http_parser` 源码
- “HTTP Desync Attacks” 请求走私研究
