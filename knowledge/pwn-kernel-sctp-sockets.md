---
title: "CTF Pwn - Linux SCTP：关联对象、分块解析与套接字堆攻击面"
categories: ["pwn"]
topics:
  - "sctp_sock/sctp_association/sctp_chunk 对象图"
  - "SCTP 分块与参数解析的长度校验缺口"
  - "关联生命周期与 refcount 竞态"
  - "sctp_diag 与 netlink 配置面"
signals:
  - "内核配置 CONFIG_IP_SCTP=y 且 /proc/net/sctp/assocs 可读"
  - "存在 socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP) 或 SCTP_INITMSG 常量"
  - "目标开放 132 端口或 sctp_diag 可枚举"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux SCTP：关联对象、分块解析与套接字堆攻击面

> **适用版本**：Linux 4.19–6.12 的 `net/sctp`，lksctp-tools 1.0.19+，QEMU 8.x；结构体尺寸与函数名随版本变化，偏移一律以 `pahole` 实测为准
> **最后更新**：2026-12-10
> **覆盖**：sctp_sock/sctp_endpoint/sctp_association/sctp_chunk 对象图与 slab 归属、公共头与 chunk 长度语义、INIT/ASCONF 参数链校验、refcount 与 close 竞态、ip netns + raw socket 复现环境、从越界到提权的利用路线
> **参考**：RFC 4960、RFC 9260、Linux `net/sctp/` 源码、`include/uapi/linux/sctp.h`、lksctp-tools 手册、man 7 sctp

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

- 题目给的是内核态 pwn（`/dev/xxx`、自定义 syscall、netlink、或直接 QEMU 启动脚本），但附件里出现了 `sctp` 字样、`IPPROTO_SCTP` 常量、或 `132` 这个协议号。
- 靶机 `lsmod` 没有业务模块，`/proc/kallsyms` 里却有 `sctp_association_new`、`sctp_inq_pop`、`sctp_process_init` 这类符号，说明漏洞在内核自带协议栈而不是自定义驱动。
- `cat /proc/net/sctp/assocs` 有输出、`/proc/net/sctp/eps` 能读，说明 SCTP 编译进内核且当前 netns 里已经存在 assoc，堆喷有现成对象可用。
- 提供的 poc 里出现 `SOCK_STREAM` + `IPPROTO_SCTP` 的 `socket()`、或出现 `SCTP_INITMSG`/`SCTP_EVENTS`/`SCTP_SOCKOPT_BINDX_ADD` 的 `setsockopt` 常量，基本可以直接按本文路线走。

**信号一：内核配置与 procfs 可读** 看到 `CONFIG_IP_SCTP=y` 且 `/proc/net/sctp/assocs` 非空，说明协议栈在且能观察对象，下一步查 `/proc/slabinfo` 里 SCTP 相关 cache 的活跃数与对象尺寸。

**信号二：用户态出现 SCTP 系统调用面** 看到 `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 或 `SCTP_INITMSG` 常量，说明题目至少放行了 SCTP socket，下一步实测 `connect` 返回值区分"只是可用"与"能进 ESTABLISHED"。

**信号三：132 端口或 diag 可枚举** 看到目标 `132/udp` 或 `132/sctp` 开放、`ss --sctp` 能列出连接，说明有真实会话可打，下一步抓一段完整握手的 `tcpdump` 作为变异基线。

**信号四：补丁 diff 落在 net/sctp** 看到修复提交只改 `sctp_verify_param`、`sctp_process_init`、`sctp_inq_pop`、`sctp_assoc_rm` 之一，说明是长度校验或引用计数类缺陷，下一步按函数反查可达的报文/选项入口。

**信号五：KASAN 报告带 sctp 前缀** 看到 `sctp_association_put`、`sctp_chunk_free`、`sctp_sock_migrate` 出现在 free 栈，说明对象已释放仍被使用，下一步确认是 assoc、chunk 还是 `sctp_sock` 的 UAF，再选同尺寸占位对象。

Triage 决策（按序命中即停）：

1. `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 返回 fd → 走本文路线，先量 `sizeof(struct sctp_association)`。
2. 返回 `-EAFNOSUPPORT` → 内核未编 SCTP，改 AF_VSOCK/AF_NETLINK 类原语，本文不适用。
3. 返回 `-EPERM`/`-EACCES` → seccomp 或 LSM 拦截，先 `seccomp-tools dump` 确认是 family 过滤还是 `setsockopt` 过滤。
4. 能建 socket 但 `connect` 超时 → 对端未监听或 checksum 错，先 `tcpdump -vv` 看有没有回 INIT_ACK。
5. 只有 root 能发 raw 包 → 确认 `CAP_NET_RAW` 是否在容器内保留，否则用 lksctp-tools 的普通 socket 造流量。

## 核心知识点

### 1. 对象图：sctp_sock / endpoint / association / chunk

- `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 走 `inet_create` → `sk_alloc(net, PF_INET, ..., &sctp_prot, 0)`；`sctp_prot.obj_size = sizeof(struct sctp_sock)`，`proto_register` 按 proto 名建专用 cache，所以 `/proc/slabinfo` 里要按 `SCTP` 而不是 `kmalloc-1k` 去查。
- `struct sctp_sock` 首成员是 `struct inet_sock inet`，`inet` 首成员又是 `struct sock sk`；因此 `&sp->inet.sk` 就是普通 `struct sock *`，`sctp_sk(sk)` 反向取回，任何按 `struct sock` 布局的写原语都能直接打它。
- `sp->ep` 指向 `struct sctp_endpoint`，由 `sctp_endpoint_init` 从 `sctp_endpoint_cachep`（`KMEM_CACHE(sctp_endpoint, SLAB_HWCACHE_ALIGN)`）取出；里面是 `base.bind_addr` 地址链表、`asocs` 关联链表与 auth 密钥链表。
- `struct sctp_association` 是本文最大的对象：`sctp_ep_common base` + `peer` transport + `c`（cookie 状态）+ `stream` + `outqueue` + `ulpq` + `reasm` + 定时器；未开 debug 常落 kmalloc-2k，开 KASAN/lockdep 或新版本落 kmalloc-4k，部分版本另有专用 assoc cache，一律以 `pahole` 实测为准。
- `struct sctp_chunk` 由 `sctp_chunk_alloc`/`sctp_chunkify` 单独 `kzalloc`，约 0x100 字节，稳定落 kmalloc-256；报文数据在同结构的 `chunk->skb` 里，`alloc_skb` 的 `skb->head` 走 `kmalloc_reserve`，尺寸由 MSS 与分片决定。
- `asoc->stream.out` 是 `kcalloc(outcnt, sizeof(struct sctp_stream_out))` 得到的数组，每项 16 字节（`mid`/`ssn`/`mid_uo`/`ext` 指针）；`outcnt` 来自本地 `SCTP_INITMSG.sinit_num_ostreams`，`setsockopt` 可预置到 `SCTP_MAX_STREAM`（65535），单次就能要到 1 MiB 级 kcalloc。
- `stream.in` 对称分配；每条流的 `struct sctp_stream_out_ext` 是惰性分配，`sctp_stream_init_ext` 在首个 SSN 到达时补上，所以同一条 assoc 的 stream 相关对象分散在三个不同 slab。
- 三张哈希表决定"谁能找到谁"：`sctp_ep_hashtable`（键 `lport+laddr`）、`sctp_assoc_hashtable`（键 `lport/laddr/pport/paddr` 四元组）、每个桶是 `struct sctp_hashbucket { hlist_head chain; rwlock_t lock; }`。
- 收包查找是 `__sctp_lookup_association`：先按四元组遍历 assoc 桶，再 `sctp_endpoint_lookup_assoc` 二次比对；命中后调用方必须 `sctp_association_hold`，漏掉这一句就是 close 并发下的 UAF。
- 尺寸速查（x86_64、默认 config、未开 KASAN）：`sctp_chunk` ≈ 0x100，`sctp_stream_out` 0x10/项，`sctp_endpoint` ≈ 0x1c0，`sctp_sock` ≈ 0x500+，`sctp_association` ≥ 0x700；这些数字只是喷对象的起点，落点用 `/proc/slabinfo` 增量确认。
- 溢出方向判读：越界写 assoc 尾部最先碰到同 cache 下一个 assoc 的 `peer`/`base.sk`；越界写 `stream.out` 数组最先碰到相邻 kcalloc 对象的头部指针；越界写 chunk 只改 skb 线性区，价值最低但能污染后续 chunk 头。
- 释放顺序：`sctp_association_destroy` 先释放 `stream.out`/`stream.in`/`ssnmap`/`outqueue`/`ulpq`/`reasm`，最后才释放 assoc 本体；"assoc 没了但 stream.out 还在"的窗口天然存在，是二次 UAF 的温床。

| 对象 | 分配点 | 典型 slab | 关键字段 |
| --- | --- | --- | --- |
| `sctp_sock` | `sk_alloc` 走 `sctp_prot` | 专用 `SCTP` cache | `ep`、`initmsg`、`subscribe` |
| `sctp_endpoint` | `sctp_endpoint_init` | `sctp_endpoint` cache | `base.bind_addr`、`asocs` |
| `sctp_association` | assoc new（kzalloc 或专用 cache） | kmalloc-2k/4k | `base.refcnt`、`stream`、`peer` |
| `sctp_chunk` | `sctp_chunk_alloc` | kmalloc-256 | `skb`、`chunk_hdr`、`subh` |
| `sctp_stream_out[]` | `kcalloc(outcnt,16)` | kmalloc-512…1M | `ssn`、`ext` |

### 2. 报文与分块：公共头 12 字节与 chunk 长度语义

- SCTP 公共头固定 12 字节：`sport`(2)/`dport`(2)/`vtag`(4)/`checksum`(4)；`checksum` 是 CRC32c，覆盖整个报文且计算时该字段置 0，IPv4 协议号 132、IPv6 也是 132。
- chunk 头固定 4 字节：`type`(1)/`flags`(1)/`length`(2，网络序)；`length` 包含 4 字节头、不包含尾部 padding，下一个 chunk 的起点是 `chunk_start + wordalign(length)`，`wordalign` 即向上取 4 的倍数。
- 长度语义的三种坏值：`length < 4`（游标无法前进，解析器空转）、`wordalign(length)` 越过 `skb->tail`（读到下一个 skb 或非线性区）、`length` 大于封装上限（UDP 封装模式才有）。
- 必须认得的 chunk type：DATA=0、INIT=1、INIT_ACK=2、SACK=3、HEARTBEAT=4、ABORT=6、SHUTDOWN=7、ERROR=9、COOKIE_ECHO=10、COOKIE_ACK=11、SHUTDOWN_COMPLETE=14、AUTH=15、ASCONF=0xc1、I_DATA=0x40。
- INIT 的固定体 16 字节：`init_tag`(4)/`a_rwnd`(4)/`num_outbound_streams`(2)/`num_inbound_streams`(2)/`initial_tsn`(4)，其后才是 TLV 参数链；分块总长至少 4+16=20 才算合法 INIT。
- `num_outbound_streams` 是"我要发几条流"，对端据此分配 `stream.in` 的规模；`a_rwnd` 只影响发送窗口、不参与分配，把两者混淆会让喷对象的尺寸对不上。
- tag 校验规则：INIT 的 `vtag` 必须为 0；其余 chunk 必须等于 `asoc->c.peer_vtag`；`sctp_vtag_verify_either` 额外放行 0，专供 ABORT/ERROR 这类无状态响应。
- 未知 chunk 按 type 的高两比特处理：00 跳过、01 跳过并回 ERROR、10 跳过并回 ERROR（除非本包已报过）、11 直接 ABORT；把 type 伪装成 0x40/0xc0 段能绕开一部分状态机的前置检查。
- 解析入口是 `sctp_inq_pop`：用 `skb_header_pointer` 取 chunk 头、用 `wordalign(ntohs(len))` 推 `chunk_end`，它对 len 下界与 `chunk_end` 上界的校验是历史上补丁最密集的两行。
- 非线性 skb 时 `chunk_end` 可能落在 frag 里，`skb_header_pointer` 会返回临时栈缓冲；若后续代码把这个临时指针当持久指针存进 `chunk->chunk_hdr`，就是栈地址被当成堆对象用的经典错。
- DATA 的 `stream id`/`ssn`/`ppid` 全部来自报文，`sctp_ulpevent` 按 `ssn` 排序重组；`asoc->reasm` 队列只受 `rmem` 约束，是最容易被忽视的堆喷放大器。
- COOKIE_ECHO 的 body 是 opaque cookie，长度完全由 chunk 头决定；`sctp_sf_do_5_1D_ce` 先做 HMAC 校验再按 cookie 内嵌的 `sctp_cookie` 重建 assoc，绕过点通常在"重建时的参数链"而不是 cookie 本体。
- 分片路径：超过 path MTU 的 DATA 会拆成多个 chunk，每个 chunk 重新分配 `sctp_chunk` + skb，一批 `sendmsg` 就能同时把 kmalloc-256 与 kmalloc-1k 刷满，是占位 UAF 的首选。

```c
/* 12B 公共头 + 4B chunk 头；len 含头、不含 padding */
struct sctp_sctphdr  { __be16 sport, dport; __be32 vtag, checksum; };
struct sctp_chunkhdr { __u8 type, flags; __be16 length; };
next = (char *)ch + wordalign(ntohs(ch.length));
if (ntohs(ch.length) < sizeof(ch) || next > skb_tail_pointer(skb)) drop();
```

### 3. 参数解析：TLV 长度字段与 setsockopt 拷贝

- 参数 TLV 头是 `struct sctp_paramhdr { __be16 type; __be16 length; }`，`length` 含 4 字节头、不含 padding、最小值为 4；遍历用 `sctp_get_next_param`，步进同样按 `wordalign` 对齐。
- 必须认得的参数 type：`IPV4_ADDRESS`=5、`IPV6_ADDRESS`=6、`STATE_COOKIE`=7、`UNRECOGNIZED_PARAMETERS`=8、`ECN_CAPABLE`=0x8000、`SUPPORTED_EXT`=0x8008、`FWD_TSN_SUPPORT`=0xc000、`ADD_IP`=0xc001、`DEL_IP`=0xc002、`SET_PRIMARY`=0xc004、`SUCCESS_REPORT`=0xc005。
- `sctp_verify_init` 做必选参数校验：INIT 至少要有地址参数，INIT_ACK 还必须有 `STATE_COOKIE`；缺失就回 ABORT，cause 是 `Missing Mandatory Parameter`，这是伪造 INIT_ACK 时要跨的第一道门。
- `sctp_process_init` 才是消费者：逐参数调 `sctp_process_param`，`SUPPORTED_EXT` 走 `sctp_process_ext_extension`（按位图置 `asoc->peer.ecn_capable` 等），未知参数走 `sctp_process_unk_param` 决定 skip/report/abort。
- 长度缺口的第一种形态：`sctp_process_param` 用 `param.p->length` 减去自身头长得到 payload 长度，若先减后不做下溢判断，指针会变成超大值，`param.p + ntohs(...)` 直接越过 chunk 尾部。
- 第二种形态：`sctp_verify_param` 只校验"该 type 允许的最小长度"，不校验"剩余 chunk 字节是否够"；把合法参数放在 chunk 末尾刚好差 2～4 字节，就能让内核读穿 `skb->tail`。
- 嵌套参数是 ASCONF 的重点：`ADD_IP`/`DEL_IP`/`SET_PRIMARY` 的 payload 又是一个 `sctp_ipv4addr_param`，形成参数里套参数；两层 `length` 各自 wordalign，任一层算错都能越界。
- `sctp_verify_asconf` 先查必选参数序列，再 `sctp_process_asconf` 逐条执行；ASCONF 还要求 `asoc->peer` 的 addip/ecn/auth 状态匹配，状态不满足时走 `sctp_sf_abort`，这条路径本身也参与引用计数。
- setsockopt 的安全模板：`sctp_setsockopt` 的大 switch 里，绝大多数分支都是 `if (optlen < sizeof(struct X)) return -EINVAL;` 再 `copy_from_user(&x, optval, sizeof(x))`，长度被内核固定，没有文章。
- 危险模板是"用户给长度、内核照着算"：`SCTP_SOCKOPT_BINDX_ADD/DEL` 先读一个 `int size`，与 `optlen - sizeof(int)` 比对后逐 `sockaddr` 遍历，而每个 `sockaddr` 的 `sa_family` 又决定 `sockaddr_storage` 的拷贝长度，两处都能对不上。
- `SCTP_AUTH_KEY` 用 `struct sctp_authkey` 的 `sca_keylength` 驱动 `sctp_auth_create_key` 的分配与拷贝，`> SCTP_AUTH_SECRET_KEY_SIZE` 的检查在部分版本晚于拷贝，长度可控时就是堆溢出。
- `SCTP_INITMSG` 是 8 字节定长（`sinit_num_ostreams`/`sinit_max_instreams`/`sinit_max_attempts`/`sinit_max_init_timeo`），直接写进 `sp->initmsg`；紧接着的 `connect` 就按它分配 `stream.out`，因此它是一个"不改报文也能改堆"的入口。
- getsockopt 侧是两段式：`SCTP_STATUS`/`SCTP_GET_PEER_ADDRS`/`SCTP_GET_LOCAL_ADDRS` 先返回 `-ENOMEM` 并把真实长度写回 `optlen`，长度不匹配时的栈拷贝与未初始化填充是经典泄露点。
- 状态相关选项 `SCTP_STATUS`/`SCTP_GET_PEER_ADDR_INFO` 会直接解引用 `asoc` 与 `transport`，若 assoc 已在 close 路径上被释放而 socket 锁未覆盖，这里就是最稳的 UAF 读点。

| 入口 | 长度来源 | 校验点 | 失守后果 |
| --- | --- | --- | --- |
| INIT 参数链 | chunk 内 TLV | `sctp_verify_param` | 越界读/写 |
| ASCONF | `ADD_IP` 内嵌 sockaddr | `sctp_verify_asconf` | 双重解析错位 |
| `BINDX_ADD` | 用户给的 `int size` | `optlen - sizeof(int)` | 短拷贝/越界遍历 |
| `AUTH_KEY` | `sca_keylength` | `SCTP_AUTH_SECRET_KEY_SIZE` | 堆溢出 |

### 4. 生命周期：refcount、RCU 与 close 竞态

- `struct sctp_ep_common base` 同时内嵌在 `sctp_endpoint` 与 `sctp_association` 里，带 `refcount_t refcnt` 与 `dead` 标志；`sctp_endpoint_hold/put`、`sctp_association_hold/put` 都作用在这个字段。
- 归零后的回调分两条：endpoint 走 `sctp_endpoint_destroy`，association 走 `sctp_association_destroy`；后者按 `stream` → `ssnmap` → `outqueue` → `ulpq` → `reasm` → 本体的顺序拆。
- `ep->asocs` 是 assoc 的归属链表：`sctp_endpoint_add_asoc` 挂入，`sctp_assoc_rm` 摘除并 `sctp_association_put`；重复调用 `sctp_assoc_rm` 会把同一节点摘两次，是双重释放的最短路径。
- `sctp_close` 的顺序是 `lock_sock` → 对 `ep->asocs` 每条 assoc 发 `SCTP_EVENT_TX`/SHUTDOWN → `sctp_endpoint_free` → `release_sock`；从置 `SOCK_DEAD` 到真正摘链之间存在窗口。
- 窗口里的三个读侧要求不同：`sctp_rcv` 经 `__sctp_lookup_association` 拿指针（依赖 hold），`getsockopt(SCTP_STATUS)` 在 socket 锁内解引用 `asoc`，`sctp_diag_dump` 走 `sctp_for_each_transport` 且只有 RCU/游标保护。
- RCU 只保护 transport：`sctp_transport_free` 用 `call_rcu`，`sctp_transport_get_next` 在 `rcu_read_lock` 下 `sctp_transport_hold`；assoc 的释放不走 RCU，别把 transport 的宽限区当成 assoc 的。
- `sctp_do_peeloff`/`SCTP_SOCKOPT_PEELOFF` 会把一条 assoc 从原 sk 迁到新建 sk（`sctp_sock_migrate`），迁移期间 asoc 同时被两个 `sctp_sock` 引用，是"同一对象两套归属"的典型。
- 竞态放大器：`userfaultfd` 卡 `copy_from_user`（需 `vm.unprivileged_userfaultfd=1`）、FUSE 卡 `sockaddr` 解析、`epoll` 卡 `sctp_wait_for_*` 的睡眠点；单核环境只能靠 `cond_resched` 制造窗口。
- 引用计数错配的现场证据：`dmesg` 里 `refcount_t: underflow; use-after-free`、`sctp: ASCONF-ACK with invalid chunk`、KASAN 的 `slab-use-after-free in sctp_association_put` 都属于同一族。
- endpoint 的释放条件是"socket 关闭且 asocs 为空"，所以只要让某条 assoc 的 `refcnt` 虚高（漏一个 put），endpoint 就会被吊在 slab 里，形成一个可控的 UAF 对象池。
- `base.bind_addr` 是 `sctp_bind_addr`，`sctp_bindx_add/del` 会改它；对已连接 assoc 做 bindx 会触发 `sctp_sf_do_asconf` 的地址变更路径，该路径同时操作 ep 与 asoc 的引用。
- auth 密钥两份归属：`ep` 上的 `endpoint_shared_keys` 与 `assoc->peer.auth_key` 各存一份，释放时机不对就会出现"assoc 还在用已释放 key 算 HMAC"的读。

```c
close(fd)                        /* sctp_close -> lock_sock */
  -> sctp_primitive_SHUTDOWN(asoc)    /* 仍挂在 ep->asocs */
  -> sctp_endpoint_free(ep)           /* 摘链并 put */
     -> sctp_association_put(asoc)    /* refcnt 归零 */
        -> sctp_association_destroy   /* 释放 stream/queues */
/* 并发侧：getsockopt(SCTP_STATUS) 或 diag dump 未 hold 即 UAF */
```

### 5. 复现环境：ip netns、raw socket 与 KASAN

- 网络命名空间：`ip netns add a; ip netns add b; ip link add va type veth peer name vb; ip link set va netns a; ip link set vb netns b;` 再配 `10.0.0.1/24`、`10.0.0.2/24`，两侧 `lo` 也要 up，SCTP 的 loopback 用例才成立。
- 模块与配置：`modprobe sctp`、`cat /proc/net/protocols | grep -i sctp`、`grep -i sctp /boot/config-$(uname -r)`；`CONFIG_IP_SCTP=y` 时没有 `.ko` 可卸，`CONFIG_SCTP_DIAG` 决定 diag 面是否存在。
- lksctp-tools 起服务端：`sctp_test -H 10.0.0.1 -P 132 -l`；客户端 `sctp_test -H 10.0.0.2 -P 132 -h 10.0.0.1 -p 132 -s`；`-s` 是发送模式，SOCK_STREAM 与 SOCK_SEQPACKET 由 `-S` 选择，编号以本机 `-h` 帮助为准。
- `sctp_darn -H 10.0.0.1 -P 132 -l` 提供交互式收发，能在会话中途手工插步骤，比 `sctp_test` 更适合做状态机试验。
- 抓包：`tcpdump -i any -vv -s0 -w sctp.pcap 'sctp'`，Wireshark 逐 chunk 展开；`tcpdump -X` 直接看 12 字节公共头与 4 字节 chunk 头，用它核对 `wordalign` 最直观。
- `socat` 若编译时带 SCTP 地址族，可用 `socat -x - SCTP:10.0.0.1:132` 观察十六进制收发文；不带的版本直接报地址族错误，退回 `sctp_test` + `tcpdump`。
- raw socket 注入：`socket(AF_INET, SOCK_RAW, IPPROTO_SCTP)` 加 `setsockopt(IPPROTO_IP, IP_HDRINCL, &one, 4)`，需要 `CAP_NET_RAW`；checksum 必须自己算 CRC32c，算错内核静默丢包，不报任何错。
- scapy 的 `SCTP()`/`SCTPChunkInit()` 会回填 `length` 与 checksum，但 padding 与 `vtag` 规则要自己复核，`show2()` 是最终字节序的裁决点。
- 观测面：`cat /proc/net/sctp/assocs`、`/proc/net/sctp/eps`、`ss --sctp -a -i`、`nstat -az | grep -i sctp` 看 `SctpInErrs`/`SctpOutOfBlues` 判断包死在哪个阶段。
- slab 观测：`grep -i sctp /proc/slabinfo`、`slabtop -o | grep -i sctp`；调试时开 `slub_debug=FZPU` 或 `slub_debug=U` 看 poisoning 与 free 链。
- KASAN 环境：`CONFIG_KASAN=y`、`CONFIG_KASAN_INLINE=y`，启动参数 `kasan_multi_shot=1 panic_on_warn=0`，QEMU `-smp 2` 才容易撞竞态。
- 符号与结构体：`pahole -C sctp_association vmlinux`、`gdb vmlinux -ex 'ptype /o struct sctp_association'`；没有 BTF 时用 `drgn` 或运行时 `bpf_probe_read_kernel` 取字段。
- 断点建议：`bpftrace -e 'kprobe:sctp_association_new,kprobe:sctp_association_destroy { printf("%s %p\n", probe, arg0) }'`，把分配/释放地址与用户态 `socket()`/`close()` 时间线对齐。
- 内核自带用例：`tools/testing/selftests/net/sctp` 下有现成的会话测试，改造成畸形包发生器比从零写快，尤其适合做 INIT/COOKIE 阶段的重放。
- 复现清单先存档五项：`uname -r`、`/proc/version`、`CONFIG_IP_SCTP`、`sysctl net.sctp`、`/proc/slabinfo` 中 SCTP 相关行；换机器后尺寸与默认值全变，没有这份基线无法复现。

### 6. 利用路线：从越界写、UAF 到提权

- 第一优先级是"长度字段驱动的越界"：`stream.out` 的 `ssn`/`ext` 指针、assoc 的 `peer`/`base.sk`、chunk 的 `skb` 都是同 cache 邻接的可打击字段。
- 改 `chunk->skb`（或 skb 的 `head`/`data`）能把"报文内容写"升级成"任意地址读写"，前提是溢出点能覆盖 chunk 结构体本体而不是 skb 线性数据区。
- 改 `stream.out[i].ext` 后，下一次 `sctp_sendmsg` 会按 `ext->mid_uo`/调度器取值，形成一次受控解引用；把 `ext` 指向伪造结构体即可接管读取。
- UAF 占位优先用同尺寸原生对象：`sctp_chunk`（kmalloc-256）用 `sendmsg` 批量造；`sctp_stream_out[]` 用 `SCTP_INITMSG` 把 `outcnt` 调到目标尺寸；assoc 本身用新连接造。
- 占位后的读原语：`getsockopt(SCTP_STATUS)` 会拷 `struct sctp_status`（含 `ssn`/`rwnd`/地址），`SCTP_GET_PEER_ADDR_INFO` 会拷 `sctp_paddrinfo`，都能把被覆盖字段读回用户态。
- 占位后的写原语：`setsockopt(SCTP_SET_PEER_PRIMARY_ADDR)`、`SCTP_PRIMARY_ADDR`、`SCTP_SOCKOPT_BINDX_ADD` 都会往 assoc/ep 的地址链表写指针，是最顺手的"写一个指针"入口。
- 跨 cache 时不要硬拼：先用 `msg_msg`/`pipe_buffer`/`setxattr` 把同 cache 的 UAF 转成页级原语（只读页表或直接改 cred 页），再回头处理 `sctp_sock`。
- 提权收尾的常见落点：`modprobe_path`（需任意写且 `CONFIG_STATIC_USERMODEHELPER` 未开）、`core_pattern`、`poweroff_cmd`；`commit_creds` 路线要先解决 SMEP/SMAP/KPTI。
- `sctp_sock` 上的 `sk.sk_prot`/`sk_destruct` 属于控制流劫持类落点，但 5.x 之后 `sk_prot` 为只读常量、`sk_destruct` 受 CFI 类保护，成功率通常低于纯数据面落点。
- 拿到 assoc 的 UAF 时，改 `asoc->peer.primary_addr`/`transport->dst` 能让后续发送对伪造 `dst` 调 `neigh`/`output`，这是第二条控制流入口。
- 时序上先"稳定触发一次"再谈利用：用 `SOCK_SEQPACKET` 加小 `SO_RCVBUF` 让内核频繁丢包/重传，能显著提高竞态命中率。
- 收尾记得保持 `panic_on_oops=0` 并挂 `dmesg -w`：内核 CTF 里多数失败不是 exploit 不成功，而是 flag 读出来之前内核先崩了。

## 攻击链与解题流程

### Step 1：确认 SCTP 攻击面是否可达

**目的**：判断内核是否编入 SCTP、是否有 diag/procfs 可观测，决定后续走真实协议还是纯 raw 注入。
**命令**：`grep -i sctp /proc/net/protocols; cat /proc/net/sctp/assocs; python3 -c "import socket;socket.socket(socket.AF_INET,socket.SOCK_STREAM,132)"`
**失败分支**：返回 `-EAFNOSUPPORT` 说明未编或未加载，先 `modprobe sctp`；仍失败就换协议族，本文不适用。

### Step 2：造一条合法会话并固化基线

**目的**：拿到可复用的 `vtag`/`a_rwnd`/流数三元组，后续所有畸形包都以它为基线。
**命令**：`ip netns exec a sctp_test -H 10.0.0.1 -P 132 -l & ip netns exec b sctp_test -H 10.0.0.2 -P 132 -h 10.0.0.1 -p 132 -s`
**失败分支**：卡在 COOKIE_WAIT 说明 checksum 或 `a_rwnd` 异常，用 `tcpdump -vv` 对比两端 chunk 长度与 padding。

### Step 3：重放并做单字段变异

**目的**：把 chunk `length`、`num_outbound_streams`、参数 `length` 逐个改坏，观察 KASAN 首报栈。
**命令**：`python3 mutate.py --pcap handshake.pcap --field chunk.len --value 0x3 --repeat 1000`
**失败分支**：内核静默丢包时先怀疑 checksum 与 `wordalign`，用 `nstat -az | grep -i sctp` 区分包死在接收还是解析阶段。

### Step 4：把报告收敛到单一缺陷

**目的**：将 KASAN 栈映射到具体函数，确认是 OOB 读、OOB 写还是 UAF，并量出对象尺寸。
**命令**：`grep -rn "sctp_verify_param\|sctp_inq_pop\|sctp_assoc_rm" net/sctp/; pahole -C sctp_association vmlinux`
**失败分支**：报的是通用 `kmalloc` 栈就加 `slub_debug=FZPU` 重跑；报 `refcount_t` 则转 Step 5 的竞态分支。

### Step 5：原语、占位与提权

**目的**：用同尺寸对象占位把 UAF 变成稳定读写，落到 `modprobe_path` 或 cred。
**命令**：`./exploit --spray 256 --obj sctp_chunk --target modprobe_path; cat /proc/sys/kernel/modprobe`
**失败分支**：占位不住就核对 `/proc/slabinfo` 的 active/total 增量；命中但提权失败就检查 SMEP/SMAP、KPTI 与 `CONFIG_STATIC_USERMODEHELPER`。

## 常见变体与绕过

- **COOKIE ECHO 参数链重建**：cookie 内嵌完整 `sctp_cookie`，`sctp_sf_do_5_1D_ce` 会二次跑 `sctp_process_init`；判据是 cookie 校验通过但 assoc 字段异常。
- **INIT_ACK 伪造**：客户端只校验 `vtag` 与必选参数，`sctp_verify_init` 未覆盖的 optional 参数会被直接消费；判据是能进 ESTABLISHED 但 `SCTP_STATUS` 字段错乱。
- **ASCONF 嵌套 TLV**：`ADD_IP` 里再套 `sctp_ipv4addr_param`，两层 `length` 各自 wordalign；判据是 `sctp: ASCONF-ACK with invalid chunk` 且 KASAN 落在 `sctp_process_asconf`。
- **BINDX 地址数组短拷贝**：用户 `size` 与 `optlen - sizeof(int)` 不一致时仍逐 `sockaddr` 遍历；判据是 `setsockopt` 返回 0 但 `ss --sctp` 多出地址。
- **PEELOFF 迁移窗口**：`sctp_do_peeloff` 把 assoc 迁到新 sk，期间两套 `sctp_sock` 同时可达；判据是并发 peeloff/close 时 KASAN 落在 `sctp_sock_migrate`。
- **diag dump 游标**：`sctp_diag_dump` 按 `cb->args` 跨桶续遍历，对象在两次回调之间被 close 释放；判据是 diag 与 close 并发时 UAF 落在 `sctp_diag_fill`。
- **SEQPACKET 分支差异**：`SOCK_SEQPACKET` 走 `sctp_seqpacket_protosw`，`recvmsg` 不合并消息、`sctp_ulpevent` 入队策略不同；判据是同一畸形包在两种 type 下崩溃点不同。
- **非线性 skb 与 GSO**：`MSG_MORE` 或伪造分片让 skb 带 frag，`skb_header_pointer` 返回临时缓冲；判据是 KASAN 报"栈地址被当堆指针"。

## 工具与脚本模板

- `sctp_test`：lksctp-tools 的主工具，`-H`/`-P` 本地、`-h`/`-p` 远端，`-l` 监听、`-s` 发送模式、`-S` 选 socket 类型。
- `sctp_darn`：交互式收发端，会话中途可插命令，适合验证状态机与 cookie 阶段。
- `checksctp`：一行判断内核是否支持 SCTP，比 `socket()` 试探更快。
- `tcpdump -i any -vv -X -s0 'sctp'`：逐 chunk 看 `type/len/flags`，核对 padding 与 tag。
- `ss --sctp -a -i`：列出 assoc 状态、`rwnd` 与地址对，验证对象是否真的建立。
- `nmap -sY -p 132 <target>`：SCTP INIT 扫描；`-sZ` 是 COOKIE ECHO 扫描，可判断目标是否完成握手。
- `pahole -C sctp_association vmlinux`：量尺寸与字段偏移，所有喷对象尺寸以它为准。
- `grep -i sctp /proc/slabinfo`：确认专用 cache 名与 `objsize`，区分专用 cache 与 kmalloc。
- `bpftrace -e 'kprobe:sctp_chunk_alloc { @[kstack] = count(); }'`：统计 chunk 分配栈与频率，判断喷源是否生效。
- `slabtop -o --sort=a | grep -i sctp`：观察 active 对象增长，验证占位是否命中目标 cache。

```python
from scapy.all import IP, SCTP, SCTPChunkInit, send
pkt = IP(dst="10.0.0.2") / SCTP(sport=40000, dport=132, tag=0) / \
      SCTPChunkInit(init_tag=0xdeadbeef, a_rwnd=0x10000,
                    n_outstreams=0xffff, n_instreams=0x10)
pkt.show2()   # 核对 12B 公共头与 wordalign 后的 chunk length
send(pkt)     # 需要 CAP_NET_RAW；checksum 由 scapy 回填
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 发了 INIT 没有回应 | dport 未监听 / `vtag` 非 0 / checksum 算错 | `tcpdump -vv -X` 对齐 12 字节公共头，先手工验 CRC32c |
| `socket(..., IPPROTO_SCTP)` 返回 `-EAFNOSUPPORT` | 未编 `CONFIG_IP_SCTP` 或模块没加载 | `modprobe sctp`，再查 `/proc/net/protocols` |
| `SOCK_SEQPACKET` 连接失败 | 该内核分支未注册 seqpacket protosw | 换 `SOCK_STREAM`，把 type 当语义差异而非可用性差异 |
| KASAN 报 OOB 但栈在 `sctp_inq_pop` | chunk `length` 未 wordalign 或越过 `skb->tail` | 解析前打印 `ntohs(length)`、`wordalign` 与剩余字节数 |
| 释放后同尺寸对象占不住 | 对象在专用 cache 而非 kmalloc | 用 `/proc/slabinfo` 的 active_objs 增量核对，改喷同类对象 |
| UAF 只在 `-smp 2` 复现 | 窗口在 `close` 与 lookup 之间 | 多线程压测配合 `userfaultfd`/FUSE 放大，别在单核死磕 |

- 验证：`pahole -C sctp_association vmlinux` 的 `sizeof` 与 `/proc/slabinfo` 中目标 cache 的 `objsize` 一致，再决定喷哪个尺寸。
- 验证：自造 INIT 与 `sctp_test` 产生的 INIT 在 `tcpdump -vv` 下逐字段相同（`tag=0`、`a_rwnd`、流数、参数链）。
- 验证：KASAN 的 alloc 栈含 `sctp_association_new`、free 栈含 `sctp_association_destroy`，才能判定为 assoc UAF。
- 验证：占位对象写入的 marker 能从 `getsockopt(SCTP_STATUS)` 或 `SCTP_GET_PEER_ADDR_INFO` 原样读回，才算拿到读原语。
- 验证：提权后 `id` 为 root 且 `/proc/sys/kernel/modprobe` 已被改写，再取 flag 并回滚环境。

## 进阶方向

- `refcount_t` 的饱和语义（`REFCOUNT_SATURATED`）如何改变 assoc put 的行为，以及早期 `atomic_t` 实现遗留的 off-by-one（分界版本按目标源码确认）。
- `net.sctp.auth_enable=1` 后 cookie 与 ASCONF 的 HMAC 校验链，哪些路径只在 auth 关闭时可达。
- 较新内核引入的 stream scheduler（`stream.sched` 与 `sctp_stream_sched_*`）新增了哪些可被畸形 SSN 触发的对象与回调。
- `sctp_diag` 的 `SOCK_DESTROY` 路径（`sctp_diag_destroy`）与 `sctp_abort_an_association` 的引用计数交互。
- IPv6 与 v4-mapped 场景下 `sctp_v6_rcv` 对 skb 的处理差异，以及 `IPV6_ADDRESS` 参数的双栈解析。
- 用 syzkaller 的 SCTP 描述做定向 fuzz，把 `SCTP_INITMSG`/`BINDX`/`ASCONF` 参数化成可组合的 mutation 集。
- `CONFIG_SCTP_DIAG` 关闭时 diag 枚举面的替代（`/proc/net/sctp/*` 与 `ss --sctp`），以及 netns 隔离下的可见性差异。

## 参考来源

- RFC 4960《Stream Control Transmission Protocol》
- RFC 9260《Stream Control Transmission Protocol (bis)》
- RFC 8260《Stream Schedulers and User Message Interleaving for SCTP》
- Linux 内核 `net/sctp` 子系统源码（`input.c`、`inqueue.c`、`sm_make_chunk.c`、`sm_statefuns.c`、`socket.c`、`associola.c`、`sctp_diag.c`）
- `include/uapi/linux/sctp.h` 与 `include/net/sctp/structs.h`
- lksctp-tools 的 `sctp_test`/`sctp_darn` 手册与 man 7 sctp
