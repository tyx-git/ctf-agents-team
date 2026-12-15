---
title: CTF Web - 单包竞态：last-byte sync 与 HTTP/2 单包并发
categories:
  - web
topics:
  - 竞态条件
  - 单包攻击
  - HTTP/2 并发 stream
  - Turbo Intruder
  - TOCTOU
  - last-byte sync
signals:
  - 同一毫秒内出现多个等价响应
  - 优惠券/礼品卡可重复核销
  - 提现或转账总额超过余额
  - 写接口响应时间极短（无锁、无事务）
  - 并发请求中部分返回业务错误
load_when: 题目出现「只能兑换一次/余额不足/只能领一次」的限制，且目标是单台服务器（无代理层）时，用本卡把请求压进同一个 TCP 包打穿竞态窗口。
---

# CTF Web - 单包竞态：last-byte sync 与 HTTP/2 单包并发

> **适用版本**: HTTP/1.1（RFC 9112）与 HTTP/2（RFC 9113）；Burp Suite 2023.x+ / Turbo Intruder 2023+；Python 3.9+
> **最后更新**: 2026-12-14
> **覆盖**: sub-state 模型、HTTP/1.1 last-byte sync、HTTP/2 单 TCP 包多 stream、`gate`/`openGate`、并发上限估算、失败归因、与限速/分布式锁的交互
> **参考**: PortSwigger 竞态条件研究、Turbo Intruder 文档、RFC 9112/9113、HTTP/2 并发研究
> **边界**: 缓存投毒/欺骗与 Host 注入见 `knowledge/web-cache-poisoning.md`、`knowledge/web-host-header-injection.md`；HTTP/2 降级走私见 `knowledge/web-http2-stream-layer.md`；限速与批量请求的通用手法见 `knowledge/web-bruteforce-rate-limit.md`。

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 业务有「一次额度/一次余额」的**限值语义**，且限值由应用代码而非数据库约束保证。
- 端点响应极快（< 30ms），且没有明显分布式锁（`SETNX`/`NX PX`）迹象。
- 串行发送时第 2 次起返回「已使用/已领取/余额不足」，说明限值检查与写操作分离。
- 并发请求里出现「部分成功、部分业务错误」，或者「两个成功响应内容相同」。
- 目标只有单台服务器（没有 CDN/负载均衡），并发请求能落到同一进程。

### 5 分钟检查清单

```bash
# 1. 串行基线：确认正常限值
for i in 1 2 3; do curl -s -X POST -d 'id=1' http://t/redeem; echo; done

# 2. 记录响应时间（判断是否有锁/事务）
curl -s -o /dev/null -w '%{time_total}\n' -X POST -d 'id=1' http://t/redeem

# 3. 是否 HTTP/2（h2 才能单包多 stream）
curl -sI --http2 https://t/ | head -1
```

判读：串行第 2 次就失败、响应 < 30ms、且支持 h2 —— 三个条件齐了再上单包。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 串行第二次返回「已领取」 | 限值检查与写分离，存在 TOCTOU |
| 并发时两个请求都成功 | 竞态窗口可命中 |
| 响应时间随并发线性增长 | 服务端串行化，单包无用 |
| 部分请求 500 | 写冲突，说明有唯一约束，换 target |
| 只有第一次拿到奖励 | 可能是幂等键而非竞态，换端点 |

## 核心知识点

### 1. 竞态窗口：sub-state 才是目标

竞态的本质不是「同时发请求」，而是「让两个请求都读到同一个旧状态，再各自写入」。用状态机看：一个请求在处理过程中会经历多个 **sub-state**（例如「已检查余额」→「已扣款」→「已写订单」），如果第二个请求在第一个请求「已检查、未写入」之间进入，就会用同一份余额算出两次成功。

因此要找的是「检查与动作之间有时间差」的端点，而不是「响应慢」的端点。响应慢只是窗口大的副产品；响应快但窗口窄（只在一条 SQL 的执行缝隙里），照样能打。

识别 sub-state 的方法：

- 端点里有两次数据库访问（`SELECT balance` 然后 `UPDATE balance`），中间有业务计算。
- 有外部调用（HTTP、队列、文件）夹在检查与写入之间。
- 有 `sleep`、`usleep`、锁等待、重试逻辑。

CTF 里更常见的是「限值由应用层判断」：`if (user.used >= 1) reject; else user.used++`。这种代码在 PHP/Node/Go 里几乎必然可竞态，因为读与写不是原子的。除非有数据库唯一索引或 `UPDATE ... WHERE used = 0` 这类条件更新，否则窗口一直存在。

判断是否有条件更新：看响应。若并发下只有一个成功、其余返回「条件不满足」而非「已使用」，说明是 `WHERE` 条件更新，竞态打不穿，该换目标。

窗口的宽窄可以用「重复实验的成功率」间接测量：固定并发 N 跑 20 轮，记录出现双成功的轮数比例。比例 < 5% 说明窗口很窄，需要更慢的端点；> 50% 说明窗口宽，可以减并发降低噪声。另一个判据是「两次成功的时间差」：时间差越大，说明中间夹的处理越多，越容易稳定复现，也越容易在 CTF 里一次打通。

还有一类容易忽略的 sub-state：**缓存与数据库之间**。先查缓存、miss 后回源、再写缓存，三步之间也是窗口；并发打这个端点，可能两个请求都 miss、都回源、都写库。CTF 里表现为「第一次请求让缓存失效、后续并发全部击穿」。

### 2. HTTP/1.1：last-byte sync

HTTP/1.1 是「请求-响应」串行协议：一个连接上，服务端要读完一个请求才会处理下一个。想让它「同时」处理多个请求，唯一办法是**让多个请求的最后一个字节同时到达**——服务端在各自连接上都已经收到完整请求头与大部分 body，只差最后一个字节；这个字节一到，多个请求立即进入处理。

这就是 last-byte sync：每条连接先发「除最后一字节外的全部内容」，然后同时补发最后一字节。实现要点：

- 每条连接单独建（HTTP/1.1 不能多路复用），数量 = 目标并发数。
- 先发 `Content-Length` 与实际 body 差 1 字节的请求，服务端会等待。
- 用 `SO_SNDBUF` 调小、关 Nagle（`TCP_NODELAY`）让最后一字节尽快发出。
- 补发时用「一个 send 循环依次写所有连接的最后一字节」，间隔尽量小。

Python 里可以用 `socket` + `select` 手写，也可以用 Turbo Intruder 的 `engine=Engine.BURP2`/`HTTP2` 模式——后者把「last-byte sync」封装成 `gate`。

last-byte sync 的边界：它只对「单连接单请求」的 HTTP/1.1 有效；有反向代理时，代理可能缓冲整个请求再转发，窗口被抹平。判断方法：并发成功率与「直连 vs 经代理」对比，差异大说明代理在缓冲。

实操细节：最后一字节不一定是 body 的最后一字节，也可以是请求头末尾 `\r\n\r\n` 的最后一个 `\n`——只要它决定「请求完整」。对 POST，把 `Content-Length` 设成 body 实际长度，先发 body[:-1]，再补 body[-1:]；对 GET 没有 body，就把 `\r\n\r\n` 的最后两个字节拆开发。

为什么能有效：TCP 的 Nagle 算法会把小包合并，反而破坏同步；`TCP_NODELAY` 关掉它，让每次 `send` 立即发出。若客户端与服务端之间有运营商抖动，补发间隔可能到毫秒级，这时把最后一字节合并成单独一次 `send` 比逐连接循环更稳。

HTTP/1.1 管线化（pipelining）看似能「一次发多个请求」，但它要求服务端按序响应，且大多数服务端默认关闭；即使开启，处理也是串行的，不能用来打竞态。

### 3. HTTP/2：一个 TCP 包塞多个完整请求

HTTP/2 的多路复用让「单包并发」变得自然：一个 TCP 连接上可以同时开几十个 stream，每个 stream 一个完整请求。如果把这些请求的 `HEADERS` 帧（含 `END_STREAM`）打包进同一个 TCP 段，服务端会在收到这一个包后同时开始处理所有 stream。

关键参数是 `SETTINGS_MAX_CONCURRENT_STREAMS`：服务端会告知能同时开多少 stream（常见 100–250）。超过这个值，新 stream 会被拒绝（`REFUSED_STREAM`），所以要分批：每批 = 上限，批间几乎无间隔。

为什么单包有效：h2 服务端在读取一个 TCP 段后解析出 N 个 frame，交给 N 个 handler 并行执行；这 N 个 handler 的「检查」几乎同时发生，窗口重合度远高于「连续发 N 个包」。

实操上，Turbo Intruder 的 `Engine.HTTP2` 会在 `gate` 打开后把队列里的请求一次性写出；PortSwigger 的 `single-packet attack` 文章给的模板就是「`gate` + 队列 + `openGate`」。

一个易错点：h2 的 `HEADERS` 帧如果带 `END_STREAM`，请求体为空；带 body 的 POST 需要 `HEADERS` + `DATA(END_STREAM)`，这时「最后一帧」才是关键，单包要包含完整 `DATA` 帧。

单包的物理限制：以太网 MTU 1500，TCP/IP 头占 40–60 字节，一个段实际能带约 1440–1460 字节。一个 h2 `HEADERS` 帧压缩后通常 200–600 字节，所以一个段能塞 2–6 个请求；想把 20 个请求塞进「同一瞬间」，靠的不是单段，而是关 Nagle 后连续 `writev` 多个段，让它们在几十微秒内到达。

Turbo Intruder 的 h2 引擎内部就是这么做的：`gate` 打开时用一个 `send` 循环把排好序的帧写出去，并依赖内核把相邻段快速发出。自己实现时，把「每个 stream 的 HEADERS+DATA」按顺序拼成一个大 buffer，一次 `sendall`，由内核按 MSS 分段，通常比逐 stream `send` 更同步。

还要注意 `SETTINGS_INITIAL_WINDOW_SIZE` 与流控：请求体大的 POST 在窗口不足时会被服务端阻塞，`DATA` 帧发不出去，单包就失真。要么把 body 压到窗口内，要么先等 `WINDOW_UPDATE`。

### 4. gate / openGate

`gate` 是「把请求准备好但不发」的机制：队列里每条请求都先发到「只差最后一字节」的状态，然后 `openGate` 一次性放出。Turbo Intruder 里写作：

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=20,
                           engine=Engine.HTTP2, requestsPerConnection=100)
    for i in range(20):
        engine.queue(target.req, gate='race1')

def handleResponse(req, interesting):
    table.add(req)

# 配合 ext.py 里的 gate 触发
```

`gate` 的语义是「阻塞在该 gate 上的请求一起放行」，不是「定时」；放行发生在 `openGate` 被调用时。Burp 的 Repeater 里也能手动 `Send group in parallel (single-packet attack)`，效果等价。

`openGate` 的时机要早于「服务端开始处理」，否则第一批已经处理完，窗口错开。实践中把 `openGate` 放在队列填满后立刻调用，不要在中间做日志/计算。

还有「部分 gate」的用法：把请求分到 `race1`/`race2`，先放 `race1` 观察反应再放 `race2`——用于探测「哪一步是检查、哪一步是写」，比一次性全放更好归因。

`openGate` 在 Turbo Intruder 里对应 `engine.openGate(gate_name)`；在 Repeater 里则是选中多个请求后 `Send group in parallel`，实现同样是「先建连接、发到差一字节、再统一补发」，对 h2 会用单包模板。

调参经验：`concurrentConnections` 决定连接数，`requestsPerConnection` 决定每条连接上的队列长度；h2 下单连接就能承载全部 stream，所以连接数设 1–4 即可，多了反而让「单包」变成「多包」。h1 下连接数必须等于并发数。

gate 的命名不影响语义，只是分组键，同一个脚本里可以反复开关。分 gate 归因的例子：把「检查」类请求放 `probe`、把「写」类请求放 `race`，先 `openGate('probe')` 看服务端是否在检查后立刻写入；若 probe 全部成功而 race 只有一个成功，说明检查与写之间确实有锁。

### 5. 并发上限：先算服务器能吃多少

并发不是越多越好：超过服务端处理能力后，请求排队，窗口反而错开。经验值：

| 场景 | 建议并发 | 理由 |
| --- | --- | --- |
| 单进程 PHP-FPM | 10–50 | `pm.max_children` 限制 |
| Node 单进程 | 50–200 | 事件循环，IO 密集可更高 |
| Go/Java 线程池 | 100–500 | 取决于线程池大小 |
| 经 CDN/代理 | 20–100 | 代理连接复用与缓冲 |
| 有 WAF | 10–30 | 触发速率限制风险 |

估算方法：先串行测响应时间 `t`，再用 `n` 并发看 `p95`；当 `p95` 明显上升（> 3t）说明接近饱和，回退到一半。别用「成功数 / 总数」当唯一指标——竞态命中率低时，多跑几轮比加并发有效。

h2 的额外上限是 `MAX_CONCURRENT_STREAMS`：超过会被 `RST_STREAM`。Turbo Intruder 会自动读服务端 SETTINGS 并分批，但自己写 socket 时要处理 `GOAWAY`。

连接数与并发数是两个量：h1 下一条连接只能跑一个请求，所以「并发数 = 连接数」；h2 下一条连接可跑 N 个 stream，连接数只影响「单包能否覆盖全部请求」。判断目标能不能吃下这么多 stream，看初始 `SETTINGS` 里的 `MAX_CONCURRENT_STREAMS` 与 `INITIAL_WINDOW_SIZE`。

饱和的另一个信号是「响应时间方差」：未饱和时 p95 接近串行时间 t，饱和后 p95 抖动明显（因为请求在队列里排队）。CTF 里通常不需要精确估算，跑三组 10/30/60 并发，选「双成功出现率最高、且 5xx 最少」的那组即可。

如果目标是单进程 PHP-FPM，`pm.max_children` 一般 5–20；开 200 并发只是让请求排队，窗口反而错开到几秒。反向代理（nginx）的 `worker_connections` 也会成为瓶颈，且 nginx 默认 `proxy_request_buffering on` 会让单包失效——这一点在 Step 3 的失败分支里验证。

有 WAF 时，并发越大越容易触发 429/403，且 WAF 的日志采样可能让响应分布失真。降到 10–30 再观察，必要时换端点或换 IP。

### 6. 失败归因

竞态失败分四类，归因不同、改法不同：

1. **窗口太窄**：并发够但命中率 0。改法：找更慢的端点（有外部调用/邮件/队列），或放大请求体让处理变慢。
2. **请求没同时到**：串行化。改法：确认是否经代理、用 last-byte sync / h2 单包、关 Nagle。
3. **有原子约束**：并发全失败或只成功一次。改法：换端点（无唯一索引的那个）。
4. **命中但没收益**：两个成功但奖励只发一次。改法：看业务是否幂等，换「可重复消费」的目标（余额、库存、次数）。

归因的判据要看「响应组合」：N 个请求里出现两个「成功」= 竞态成立；全是「已使用」= 串行或原子；全是 500 = 写冲突。把每次实验的响应码分布记下来，比看单个响应有用得多。

归因的顺序建议从响应组合倒推：先看有没有双 200，再看双 200 是否带收益，最后看失败请求的错误码。若失败码是 409/「已存在」，说明有唯一约束（原子），换端点；若是 429，说明限速，降并发；若是 500 且 body 为空，可能是服务端异常而非业务拒绝。

另一个常见误判是「把重试当竞态」：串行重试两次都成功，不代表并发能打穿。区别在「两次成功是否发生在同一毫秒」——串行是毫秒级以上，竞态是同毫秒。用 `curl -w '%{time_starttransfer}'` 或抓包比对时间戳可以区分。

每轮实验记三列：并发数、成功数、错误码分布。连续三轮「成功数=1」且错误码全为「已使用」，基本可判定为原子约束；连续三轮「成功数≥2 但收益=1」，判定为幂等层，该换端点而不是加并发。若目标是库存扣减，收益要看最终库存而不是响应——有时两个响应都成功但库存只减一次，说明收益被对账逻辑抹平。

### 7. 与限速、幂等键、分布式锁的交互

现代应用常加三层防护，竞态要逐层处理：

- **限速**（rate limit）：按 IP/用户计数。单包并发在「同一毫秒」内到达，很多限速器按秒窗口统计，单包能绕过；但按 token bucket 精确计数的会拦。绕过：分散 IP、换用户、降低并发。
- **幂等键**（Idempotency-Key）：服务端对同一 key 只处理一次。若 key 由客户端生成且可预测，换 key 即可；若服务端按「用户+资源」生成，竞态就打在「生成 key 之前」的窗口。
- **分布式锁**（Redis `SETNX`）：锁的粒度决定成败。锁「用户」则同一用户串行，换用户；锁「资源」则同一资源串行，换资源。锁的过期时间也重要——过期太短会有「锁失效窗口」。

判断有没有锁：并发时看响应时间是否严格串行（第二个总比第一个晚一个处理时间），以及是否有「锁等待」类错误。有锁不代表不能打，锁的「检查-加锁」之间仍有微窗口。

三层的绕过矩阵：限速看窗口（固定窗口可卡边界、滑动窗口难）、幂等键看生成方式（客户端可换、服务端绑定资源则打生成前的窗口）、分布式锁看粒度（锁用户换用户、锁资源换资源）与过期时间（过期短则锁失效窗口大）。

实战顺序：先确认有没有锁（响应是否严格串行），再确认限速（是否 429），最后确认幂等（两次成功是否只发一次收益）。三层都挡时，CTF 里通常留一个「未加锁的旁路端点」——例如领券接口加了锁，但「查询券」接口没有，竞态打在查询与核销之间。

分布式锁的经典坑是「锁的检查-加锁」不是原子的：`if not exists(lock): set(lock)` 两步之间仍有窗口，正确写法是 `SET key val NX PX 3000`。看到服务端用两步实现，可以打这个微窗口；看到 `NX`，则只能靠锁过期。

## 攻击链与解题流程

### Step 1：建立串行基线

**前置条件**：已登录/有可用凭证；知道目标端点与参数。

**命令**：

```bash
for i in 1 2 3; do
  curl -s -o /dev/null -w "%{http_code} %{time_total}\n" -X POST -d 'id=1' http://t/redeem
done
```

**预期输出**：第 1 次 200，第 2–3 次 4xx/「已使用」；响应时间稳定。

**失败分支**：

- 全部 200 → 端点本身不限次，换目标或找别的限值点。
- 全部 4xx → 参数不对或需鉴权，先修请求。
- 响应头有 `via`/`x-cache` → 中间有 CDN，后续单包需直连。

### Step 2：定位「检查与动作分离」的端点

**前置条件**：已确认存在限值语义。

**命令**：

```bash
# 用不同并发度试，看响应时间是否线性增长
seq 1 20 | xargs -P20 -I{} curl -s -o /dev/null -w "%{http_code}\n" \
  -X POST -d 'id=1' http://t/redeem | sort | uniq -c
```

**预期输出**：并发时出现多个 200，且响应时间不随并发线性增长（说明并行处理）。

**失败分支**：

- 并发全是「已使用」→ 可能是条件更新，换端点。
- 响应时间线性增长 → 服务端串行化，单包也难打穿。

### Step 3：用单包把请求压进同一毫秒

**前置条件**：目标支持 h2 或可直连；有 Turbo Intruder 或可写 socket。

**命令**：

```python
# Turbo Intruder / ext.py 片段
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=10,
                           engine=Engine.HTTP2, requestsPerConnection=100)
    for i in range(50):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```

**预期输出**：一瞬间收到 50 个响应，其中至少 2 个 200。

**失败分支**：

- 全被 `REFUSED_STREAM` → 超 `MAX_CONCURRENT_STREAMS`，分批。
- 仍串行 → 中间有代理缓冲，改直连或用 last-byte sync。

### Step 4：放大影响并验证收益

**前置条件**：已在单端点命中竞态。

**命令**：

```bash
# 命中后确认实际业务效果：余额/库存/次数是否真的多扣/多发
curl -s http://t/profile | grep -E 'balance|coupon|used'
```

**预期输出**：余额变为负数、优惠券多张、次数超过上限；同时看 `Set-Cookie`/奖励幂等标记是否被重复下发。

**失败分支**：

- 两个成功但只发一次 → 业务幂等，换「真正按成功次数发奖」的端点。
- 余额被修正 → 有对账任务，需在窗口内消费掉收益。

### Step 5：归因并换靶

**前置条件**：已有成功案例或连续失败。

**命令**：

```bash
# 记录每轮响应码分布，判断失败类型
python3 race_probe.py http://t/redeem 100 | tee race.log
```

**预期输出**：日志里能看出「双 200 / 单 200 / 全 4xx」的模式，以及每轮的成功数与错误码分布。

**失败分支**：

- 双 200 但无收益 → 幂等层，换端点。
- 全 4xx → 原子约束，换端点。
- 全 500 且响应为空 → 服务端异常，确认是否打崩了目标。

判读方法：把日志按响应码聚类，若同一轮出现两个 200 且两个响应体都含奖励字段，就是命中；若 200 伴随 409/422，说明第二个被条件更新挡下，属于原子约束。把每轮的并发数与 p95 一并记录，便于判断是窗口问题还是饱和问题。

换靶的优先级：余额/库存类端点最值钱（收益可直接量化），其次是次数类（领券、签到），最后是「只能提交一次」类（表单、投票）。前两类通常没有唯一索引，后两类往往有，先打收益高的。

## 常见变体与绕过

- **HTTP/2 单包**：多 stream 同包到达。
- **last-byte sync**：h1 多连接最后一字节同时发。
- **Turbo Intruder `gate`**：批量阻塞后统一放行。
- **代理缓冲**：代理合并请求，窗口被抹平，需直连。
- **条件更新**：`UPDATE ... WHERE used=0`，竞态失效。
- **滚动重置**：限值按天重置，卡在 23:59:59 打。
- **多资源竞争**：库存与订单两个表分别扣，跨表不一致。
- **反向竞态**：让「删除」与「读取」竞争，读到已删数据。
- **多用户并发**：同一资源被不同用户同时操作。
- **重放 + 竞态**：先抓一个合法请求，再单包重放 N 次。

## 工具与脚本模板

- **Turbo Intruder**：`gate`/`openGate`、h2 单包。
- **Burp Repeater**：`Send group in parallel`。
- **`curl --parallel`**：h1 并发（无同步保证）。
- **`h2load`**：h2 压测与并发 stream。
- **`nghttp`**：h2 手工发包。
- **Python `socket`**：last-byte sync 自实现。
- **`asyncio` + `aiohttp`**：高并发客户端。
- **`hyper`/`h2`**：Python h2 库。
- **`tc`/`iptables`**：本机网络整形，减少抖动。
- **`ss -i`**：看 TCP 重传与窗口。
- **`wrk`/`vegeta`**：压测基线。
- **自写 Python**：见下，h1 last-byte sync 骨架。

```python
#!/usr/bin/env python3
"""只读演示：last-byte sync（准备 N 条连接，最后一字节同时发）。"""
import socket
import sys

HOST, PORT = sys.argv[1], int(sys.argv[2])
N = int(sys.argv[3]) if len(sys.argv) > 3 else 8
BODY = b"id=1"
REQ = (b"POST /redeem HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n"
       b"Connection: keep-alive\r\n\r\n" % (HOST.encode(), len(BODY)))

socks = []
for _ in range(N):
    s = socket.create_connection((HOST, PORT))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(REQ + BODY[:-1])  # 差最后一个字节
    socks.append(s)

for s in socks:
    s.sendall(BODY[-1:])        # 同时补发
for s in socks:
    s.settimeout(2)
    try:
        print(s.recv(200).split(b"\r\n")[0])
    except OSError as exc:
        print("err", exc)
    s.close()
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 以为并发=竞态 | 全串行 | 用单包/last-byte sync |
| 经代理仍单包 | 命中率 0 | 直连或减小并发 |
| 超 `MAX_CONCURRENT_STREAMS` | `REFUSED_STREAM` | 分批 |
| 请求体没发完 | 服务端一直等 | 补最后一字节 |
| 用 GET 打写接口 | 无效果 | 确认方法与 body |
| 命中但幂等 | 只发一次奖 | 换端点 |
| 忽略限速 | 被 429 | 降并发/换 IP |
| 没做串行基线 | 误判 | 先跑 Step 1 |
| 响应码当唯一指标 | 漏掉业务错误 | 同时看 body |

## 进阶方向

- 竞态 + 缓存投毒组合（同一 sub-state 污染缓存）。
- 分布式锁的锁失效窗口。
- HTTP/3 的单包并发（QUIC stream）。
- 用 eBPF 观察服务端的请求到达顺序。
- 自动化竞态探测（响应差异聚类）。

## 参考来源

- [PortSwigger: 竞态条件](https://portswigger.net/web-security/race-conditions) — 访问于 2026-12-14
- [PortSwigger: single-packet attack](https://portswigger.net/research/smashing-the-state-machine) — 访问于 2026-12-14
- [Turbo Intruder](https://github.com/PortSwigger/turbo-intruder) — 访问于 2026-12-14
- [RFC 9112 HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112) — 访问于 2026-12-14
- [RFC 9113 HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) — 访问于 2026-12-14
- [nghttp2 文档](https://nghttp2.org/documentation/) — 访问于 2026-12-14
- [h2load 用法](https://nghttp2.org/documentation/h2load-howto.html) — 访问于 2026-12-14
- [Burp 并行发送](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group) — 访问于 2026-12-14
