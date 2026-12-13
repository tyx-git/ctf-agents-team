---
title: "CTF Pwn - Linux TIPC：节点发现、消息队列与内核对象攻击面"
categories: ["pwn"]
topics:
  - "TIPC 套接字与 socket 对象分配"
  - "节点/链路发现消息的解析路径"
  - "port 与 name table 的引用计数"
  - "无特权命名空间下的 TIPC 复现"
signals:
  - "内核配置 CONFIG_TIPC=y 且 /proc/net/tipc 目录可读"
  - "存在 socket(AF_TIPC, SOCK_RDM, 0) 或 AF_TIPC 常量"
  - "可 unshare -Urn 后加载 tipc 模块"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux TIPC：节点发现、消息队列与内核对象攻击面

> **适用版本**：Linux 4.19–6.12（4.x 起 `struct tipc_port` 改名 `struct tipc_sock`），AF_TIPC 值为 30；结构体偏移与 slab 落点必须用目标 vmlinux 实测
> **最后更新**：2026-12-10
> **覆盖**：sockaddr_tipc 三类寻址、tipc_sock 分配与回调、v2 消息头校验、发现与链路状态机、名称表引用、命名空间复现
> **参考**：内核源码 net/tipc、TIPC 协议规范、man 7 tipc、iproute2 的 tipc 工具、内核文档的 TIPC 一节

**与其它文章的分工**：本文只讲 TIPC 自身的对象层级、报文解析与引用计数；整 slab 打穿、Page Spray、跨 cache 占位等通用手法见堆利用与跨缓存两篇，提权收尾见通用内核提权一篇，此处不重复。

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

判读句（按顺序自问，命中即停）：

1. 题面或二进制里出现 TIPC、bearer、node、link 字样，或出现 `AF_TIPC`（30）常量，本文优先于 AF_PACKET、AF_NETLINK 那几套路线。
2. 内核带 `CONFIG_TIPC=y` 且 `/proc/sys/net/tipc/` 可读时，至少存在一条不需要 CAP_NET_ADMIN 的对象分配通道。
3. 补丁 diff 落在 `net/tipc/socket.c`、`msg.c`、`discover.c`、`name_table.c`，攻击面就在报文解析与引用计数，别先翻 slab 加固。
4. 题目只放行 `socket()` 而拦下 `sendto()` 时，仍可用 bind 加 close 反复制造同尺寸对象，用于占位而非触发。
5. 附件给了完整 `vmlinux` 与可写 initramfs 时，先自己编一个只开 TIPC 的最小内核把复现跑通，再对靶机调参，比直接盲打省一半时间。

**信号一：`CONFIG_TIPC=y` 且 `/proc/net/tipc` 目录可读** 看到该目录存在（或 `zcat /proc/config.gz | grep -i tipc` 全为 y/m）说明协议栈已进内核、per-netns 状态已建立，下一步查 `/proc/sys/net/tipc/rmem_max` 与 `lsmod | grep tipc`，确认是编入还是模块，模块才会出现自动加载的时序问题。

**信号二：存在 `socket(AF_TIPC, SOCK_RDM, 0)` 或 `AF_TIPC` 常量** 看到这个调用说明触发点已经给好，下一步用 `strace -f -e trace=socket,bind,sendto,setsockopt,close` 把 `addrtype` 与 `scope` 的真实取值记下来，它决定走 name 表查找还是 ID 直投，也决定要不要先建 name 表条目。

**信号三：可 `unshare -Urn` 后加载 tipc 模块** 说明能在自有 netns 里拿到 `CAP_NET_ADMIN`，下一步试 `tipc bearer enable media eth device veth0` 造出真实 `tipc_link` 与 `tipc_node`；失败则退回 `TIPC_NODE_SCOPE` 自环，只打 socket 与消息解析路径。

Triage 决策（按序命中即停）：

1. `socket(AF_TIPC, SOCK_RDM, 0)` 返回 fd → 走本文路线，第一步量 `tipc_sock` 尺寸。
2. 返回 `-EAFNOSUPPORT` 或 `-EPROTONOSUPPORT` → 内核未编 TIPC 或模块未自动加载，改 AF_UNIX 原语。
3. 返回 `-EPERM`、`-EACCES` → seccomp 或 LSM 拦截，先 `seccomp-tools dump` 拿到规则再谈替代。
4. `bind` 成功但 `sendto` 报 `-ECONNREFUSED` → 名称表里没有匹配项，改用 `TIPC_ADDR_ID` 指向自己的 `node/ref`。
5. 新建 netns 后 `/proc/sys/net/tipc` 消失 → 该 netns 的 TIPC 子系统尚未初始化，先 `socket(AF_TIPC)` 触发 pernet init。
6. `bind` 返回 `-EADDRINUSE` 且确认没有重复 bind → 名称表里留有上一轮的 publication，先 `tipc socket list` 清点再重试。

## 核心知识点

### 1. 体系结构：sockaddr_tipc 与四层对象

- `AF_TIPC` 的值为 30，`SOCK_RDM`、`SOCK_SEQPACKET`、`SOCK_DGRAM`、`SOCK_STREAM` 全部落在 `tipc_sk_create`；`SOCK_RDM` 最常见，因为既有消息边界又有队列语义，最贴近漏洞语义。
- 地址结构 `sockaddr_tipc` 的 `family` 固定为 `AF_TIPC`，`addrtype` 决定寻址类别，`scope` 只在按名称寻址时有意义，`addr` 是联合体。
- 三类寻址：`TIPC_ADDR_NAMESEQ`（值 0，按 `type/lower/upper` 把消息广播给一段服务范围）、`TIPC_ADDR_NAME`（值 2，按 `type/instance` 找单个服务）、`TIPC_ADDR_ID`（值 3，按 `node/ref` 点对点直投）。
- `scope` 取 `TIPC_ZONE_SCOPE`(1)、`TIPC_CLUSTER_SCOPE`(2)、`TIPC_NODE_SCOPE`(3)；复现时一律用 NODE(3)，只有它不依赖 bearer 与任何邻居节点。
- 对象层级：`struct tipc_net`（per-netns，挂在 `net_generic`）→ `struct tipc_node`（对端节点，带 `node_rwlock` 与 `links[]` 数组）→ `struct tipc_link`（每节点每 bearer 一条，带发送窗口与状态机）→ `struct tipc_sock`（4.x 起取代老的 `tipc_port`）。
- `tipc_net` 里还有名称表、bearer 链表、monitor 与节点锁；`tipc_node` 由 `tipc_node_create` 按节点地址建立，可被远端 discovery 报文直接驱动，是少数外部输入能创建的对象。
- 老版本符号是 `tipc_port`（内嵌 `tipc_portid`，`ref` 语义与现在的 `tipc_sock` 不同），读代码时先确认版本再对符号，两套命名不要混着用。
- `TIPC_ADDR_MCAST` 与 `NAMESEQ` 共用同一个 union 成员（值 1），差别只在语义：多播把同一份载荷投给范围内全部 port，是唯一“一份输入产出多份对象”的路径，做喷或做引用计数题都先看它。

```c
struct sockaddr_tipc {              /* 字段顺序在各版本稳定 */
    unsigned short family;          /* AF_TIPC = 30 */
    unsigned char  addrtype;        /* NAMESEQ(0) / NAME(2) / ID(3) */
    signed char    scope;           /* ZONE(1) / CLUSTER(2) / NODE(3) */
    union {
        struct tipc_name_seq nameseq;   /* type, lower, upper */
        struct { struct tipc_name name; __u32 domain; } name;
        struct tipc_socket_addr id;     /* node, ref */
    } addr;
};
```

### 2. 套接字对象：tipc_sock 的尺寸、回调与接收路径

- `tipc_sk_create()` 是 `PF_TIPC` 的唯一创建入口，核心两步是 `sk_alloc(net, PF_TIPC, GFP_KERNEL, &tipc_proto, kern)` 与 `sock_init_data(NULL, sk)`，失败时只走 `sock_put`，不会碰名称表。
- `tipc_proto` 在模块初始化时以 `proto_register(&tipc_proto, 1)` 注册，第二个参数为真即由内核建一个专用 `kmem_cache`（名字取 `tipc_proto.name`），`sk_prot_alloc` 优先从它取，取不到才回落 `kmalloc(prot->obj_size)`。
- 因此 `tipc_sock` 默认不与 `msg_msg`、`sk_buff`、`pipe_buffer` 同 cache；要重叠必须先做 cross-cache（打穿整 slab 归还 buddy），或先耗尽该 proto cache 逼分配回落，这一步决定整题的占位策略。
- 尺寸由 `sizeof(struct tipc_sock)` 决定，即 `sizeof(struct sock)`（约 0x2c0，随配置浮动）再加 TIPC 私有字段；开 KASAN、lockdep 会显著放大，任何结论都必须实测。
- `sk_prot` 指回 `tipc_proto`，`sk_prot->unhash`、`close`、`recvmsg`、`sendmsg` 在每次系统调用里被间接调用，是改函数指针的首选目标；`sk_destruct` 在 `sock_put` 归零时执行，负责把该 socket 从名称表摘除，也是二次释放的高发点。
- 接收路径：`tipc_sk_rcv` 把 skb 挂到 `sk_backlog` 或直接交给 `tipc_sk_filter_rcv`，后者按 `msg_user`、`msg_type` 分流到 ACK、连接管理或用户队列，全程持 `bh_lock_sock`。
- `SO_RCVBUF`、`SO_SNDBUF` 落到窗口字段，`setsockopt` 只做上下界 clamp；clamp 与实际拷贝长度不一致就是可控长度，diff 里最该先看的就是这类判断。
- 同一份 `tipc_sk_create` 代码在 `SOCK_STREAM` 下还会初始化连接状态与 `tsk->peer`，`SOCK_RDM` 直接跳过；题面给的 socket 类型本身就是“哪条初始化路径可达”的提示。

```c
/* 示意：符号名与字段顺序随版本变化，务必 pahole 实测 */
sk = sk_alloc(net, PF_TIPC, GFP_KERNEL, &tipc_proto, kern);
sock_init_data(NULL, sk);
sk->sk_state       = TIPC_OPEN;
sk->sk_backlog_rcv = tipc_sk_backlog_rcv;
/* 私有字段：窗口、peer、publication 链表、group 指针 */
```

### 3. 消息格式：v2 头、分片与 tipc_msg_validate

- TIPC v2 头按 32 位大端字排列，第 0 个字打包 `version`（3 bit，偏移 29）、`user`（4 bit，偏移 25）、`hdr_size`（4 bit，偏移 21，单位 4 字节）、`message_size`（17 bit，偏移 0），读写统一走 `msg_set_bits(m, word, off, mask, val)` 系列宏。
- `version` 正常恒为 2；`user` 区分载荷属于哪个内部使用者（`LINK_CONFIG`、`LINK_PROTOCOL`、`NAME_DISTRIBUTOR`、`NODE_DISCOVERY`、`CONN_MANAGER`、`TIPC_FRAGMENTER`），具体数值见 `net/tipc/msg.h`，不要凭记忆写死。
- `type`、`dest_node`、`dest_ref` 位于第 1 个字之后：`type` 决定上层分发，`dest_ref` 是目标 socket 在节点内的引用号，`dest_node` 是节点地址，三者共同决定消息投给谁。
- `tipc_msg_validate` 的检查顺序就是利用面的地图：`hdr_size < 24` 或 `> 60` 直接拒；`pskb_may_pull(skb, hsz)` 保证头落在首段；`version != 2` 拒；`msg_size < hsz` 拒；`msg_size - hsz > TIPC_MAX_USER_MSG_SIZE` 拒；`skb->len < msg_size` 拒。
- 任一条被绕过，后续 `buf_msg` 取到的 `message_size` 就能大于实际长度，`skb_copy_bits` 或 `memcpy` 立刻变成越界读或越界写；校验放在 `pskb_may_pull` 之前也是常见错位。
- 分片：`user == TIPC_FRAGMENTER` 的消息带 `msg_fragm_no`、`msg_orig_user` 与原始用户字段，重组端按序拼装并恢复 `msg_orig_user`；重组缓冲按 `message_size` 预留而按实际到达数据写入，两个数不一致即堆溢出。
- 加密密钥消息是另一类历史问题：`MSG_CRYPTO` 的密钥长度字段来自报文却直接用于拷贝，公开编号 CVE-2021-43267 正是此路径，影响面是任何能与目标节点互发 TIPC 报文的对端，包括同主机其他 netns 的自环流量。
- `msg_hdr_sz` 返回的是字节数（宏内已左移 2），而 `msg_size` 是含头的总长；把“字”当“字节”写进构造脚本，是最常见的手工伪造错误。

```c
/* 第 0 字的位域划分，msg.h 用 msg_bits/msg_set_bits 封装 */
word0: [31..29] version=2 | [28..25] user | [24..21] hdr_size(字)
       | [16..0]  message_size
hdr_size 允许 24..60 字节；message_size 含头、不含分片头
validate: hsz∈[24,60] && version==2 && hsz<=msz
          && msz-hsz<=TIPC_MAX_USER_MSG_SIZE && skb->len>=msz
```

### 4. 发现与链路：三类内部消息与状态机

- `LINK_CONFIG` 承载节点与链路发现：`tipc_disc_rcv` 收到后按 `msg_type` 分成 DSC_REQ 与 DSC_RESP，先 `tipc_node_create` 建或取节点，再 `tipc_node_check_dest` 校验地址并建 link。
- 竞态点：`tipc_node_create` 在 `node_rwlock` 写锁下先查重再插入，但“查到没有”与“插入”之间若被 `tipc_node_delete` 插队，返回的节点指针可能已从链表摘下；并发 discovery 报文是唯一的外部触发手段。
- `LINK_PROTOCOL` 承载链路协议状态（RESET、ACTIVATE、STATE）：`tipc_link_proto_rcv` 解析窗口、`ackno` 与 domain record；domain record 的长度字段未校验就是栈上越界，公开编号 CVE-2022-0435 即此路径，影响面是 netns 内已持 CAP_NET_ADMIN 的攻击者。
- `NAME_DISTRIBUTOR` 把本节点名称表广播给邻居，报文体是一串 `type/lower/upper/port` 记录；逐条 `tipc_nametbl_insert_publ` 时若不做条数上限校验，就能用单包耗尽内存或制造重复插入。
- `tipc_link_fsm` 是显式状态机，状态含 RESET、RESETTING、ESTABLISHING、ESTABLISHED、PEER_RESET，事件由收到的链路消息驱动；异常转移的典型后果是 link 已释放而 `node->links[]` 仍持有指针。
- 链路消息来自网络上任何能到达 bearer 的主机，因此 `tipc_disc_rcv` 与 `tipc_link_proto_rcv` 是少数“远端可打”的入口，单机复现靠 veth 自环即可覆盖同一条代码路径。
- `tipc_node_create` 找不到节点时会 `kzalloc` 一个新的 `tipc_node`；远端每换一个节点地址发一次 discovery，就能稳定产出固定尺寸的 kmalloc 对象，是天然可计数的喷源，也是观察泄漏量的好探针。

```c
/* 从发现报文到对象创建的最小链路 */
tipc_disc_rcv(net, skb, bearer)
  -> msg_type == DSC_REQ -> tipc_node_create(net, orig, ...)
  -> tipc_node_check_dest(n, ...) -> tipc_link_create()
  -> tipc_link_fsm_evt(l, LINK_ESTABLISHING)
/* link_proto_rcv 处理链路消息；常见缺陷是 link 释放后
   node->links[] 未置空，随后被下一次 discovery 复用 */
```

### 5. 名称表：service/range 的 refcnt 与查找 TOCTOU

- 发布：`bind` 走 `tipc_nametbl_publish`，按 `(type, lower, upper, scope)` 找到或新建 `struct tipc_service`，再在对应的 `struct tipc_service_range` 链上插入 `struct publication`，其中记录 `port`（即目标 socket 的 ref）与 `key`。
- 撤销：`close` 或 `shutdown` 走 `tipc_nametbl_withdraw`，按 `key` 摘除 `publication`；range 与 service 的引用计数归零后由 `kfree_rcu` 延后回收，这正是“看似已释放、实际还能被 RCU 读者看到”的窗口。
- 查找：`tipc_nametbl_lookup` 在 `rcu_read_lock` 下遍历 service 与 range，返回匹配的 `publication` 列表；调用方再由 `publ->sk` 取出 socket 并 `sock_hold`，加引用与读指针不在同一临界区就是 TOCTOU。
- 典型 UAF 形态：线程 A 在 RCU 段内取到 `publ->sk`，线程 B 并发 `withdraw` 并 `sock_put` 使引用归零，A 随后对已释放的 `tipc_sock` 调 `tipc_sk_rcv`；修复一律是把 `sock_hold` 挪进 RCU 段。
- 另一个方向是重复发布：同 `(type, instance)` 反复 `bind` 不同 `lower/upper`，若 range 合并逻辑不校验重叠，就会让同一个 `publication` 挂在两条链上，一次 `withdraw` 只摘一条，留下悬垂项。
- `SOCK_RDM` 的多个接收者共享同一份 skb 语义，查找返回多目标时逐份 `skb_clone` 或共享引用；引用计数与 skb 所有权不匹配时，最后一个读者释放后其余读者拿到已释放 skb。
- `tipc_nametbl_translate` 把 `(type, instance)` 翻成 `node/ref` 时走同一条查找链，返回的指针在函数返回后继续被 `sendmsg` 使用，加锁边界画错就是越界读。
- `bind` 到同名 `(type, instance)` 时 TIPC 允许多个 publication 共存（多播式投递正是靠这一点），因此“重复发布”本身不报错，反而更容易留下只摘一条的残留。
- `publication` 的 `key` 在插入时生成、撤销时比对，key 对不上只会静默失败；若 key 可预测，就能让同一个 socket 被撤销两次。
- netns 销毁时 `tipc_nametbl_stop` 统一清理，若此时仍有 RCU 读者在遍历，清理与查找并发就会踩到已释放节点。
- `SOCK_SEQPACKET` 匹配到多个 port 时逐条投递，每条都要 `sock_hold`；漏掉任一条就是引用不配对，关闭时表现为 `refcount_t` 告警。
- 判据：`tipc socket list` 的条目数与 `/proc/slabinfo` 里 `tipc_sock` 的活跃数对不上，通常是发布残留或引用未减，可作为触发成功的第一手证据。
- 名称表是 per-netns 的，跨 netns 查不到任何条目；“lookup 总是失败”十有八九是 socket 与查询方不在同一个 netns。

### 6. 复现与利用：命名空间、bearer 与占位方向

- 模块加载：`CONFIG_TIPC=m` 时第一次 `socket(AF_TIPC, ...)` 会触发 `request_module("net-pf-30")`；`/proc/sys/kernel/modules_disabled` 为 1 或模块不在 initramfs 里时直接失败，此时只能确认内核是否编入。
- 命名空间：`unshare -Urn` 后在新 netns 内拥有 `CAP_NET_ADMIN`，可以 `ip link add ... type veth` 造设备并 `tipc bearer enable media eth device veth0`；不建 bearer 也能用 `TIPC_NODE_SCOPE` 自环，这是最省事的入口。
- 状态确认：`tipc bearer list` 看 bearer 是否 UP，`tipc node list` 看 discovery 有没有生效，`tipc socket list` 数当前 socket 与 ref，`cat /proc/sys/net/tipc/rmem_max` 确认 per-netns 参数已就位。
- 触发顺序：`socket` → `bind`（NAMESEQ 或 NAME，NODE scope）→ `sendto`（`TIPC_ADDR_ID` 指向自身 `node/ref`，或 `TIPC_ADDR_NAME` 触发名称表查找）→ 对端不读，让队列堆积，制造可控的 skb 与窗口状态。
- 利用方向一：同尺寸对象占位。`tipc_sock` 若在专用 proto cache，先确认该 cache 是否能被逼回 buddy；能则用 `msg_msg`、`pipe_buffer`、`sk_buff` 覆盖，不能则改打 `tipc_node`、`tipc_link` 这类走普通 kmalloc 的对象。
- 利用方向二：改 `sk_prot` 或 `sk_destruct`。前者在下次系统调用时被间接调用，后者在 `sock_put` 归零时执行，两者都能把控制流带到内核既有 gadget；SMEP/SMAP 下不要指望伪造用户态函数表。
- 利用方向三：改 `tipc_sock` 内部指针（peer、group、publication 链表头），让后续 `sendto` 把数据写到任意地址，走纯数据面改 `modprobe_path` 或 `core_pattern`，避开 kpti 与 CFI。
- `setsockopt` 的组播选项（TIPC_GROUP 一族）能在不建 bearer 的前提下把多个 socket 拉进同一个组，组内广播时同一份载荷复制多份，是压引用计数的捷径。
- 若题目直接给 `CAP_NET_ADMIN` 而不给 userns，就在宿主 netns 建 bearer，注意会污染宿主名称表，收尾务必 `tipc bearer disable` 并删掉设备。
- 判据：`close` 之后 `/proc/slabinfo` 里 `tipc_sock` 的活跃数不下降，说明仍有 skb 或 publication 持有引用，此时喷同尺寸对象不会命中。
- 落点选择：`tipc_node`、`tipc_link` 走普通 `kzalloc`，比专用 proto cache 的 `tipc_sock` 更容易与通用 cache 重叠，优先拿它们做占位。
- 数据-only 路线：改 `tipc_sock` 的发送缓冲相关指针，让下一次 `sendmsg` 把用户数据写到内核目标地址，既绕 SMAP，也不必先泄露基址。

```c
/* 最小复现骨架：NODE scope 自环，不需要任何 bearer */
int fd = socket(AF_TIPC, SOCK_RDM, 0);
struct sockaddr_tipc a = { .family = AF_TIPC,
    .addrtype = TIPC_ADDR_NAMESEQ, .scope = TIPC_NODE_SCOPE,
    .addr.nameseq = { .type = 1, .lower = 0, .upper = 0 } };
bind(fd, (struct sockaddr *)&a, sizeof(a));   /* 之后 sendto 到自身 node/ref */
```

## 攻击链与解题流程

### Step 1：确认协议栈与寻址面
**目的**：判定 `socket(AF_TIPC)` 是否可用、内核是编入还是模块、题目给的是哪类寻址，决定后续走 name 表还是 ID 直投。
**命令**：`zcat /proc/config.gz | grep -i tipc`；`python3 -c 'import socket; print(socket.socket(30, socket.SOCK_RDM, 0))'`；`ls /proc/sys/net/tipc/`。
**失败分支**：`-EAFNOSUPPORT` 转 AF_UNIX/AF_NETLINK；`-EPERM` 先跑 `seccomp-tools dump`；`/proc/sys/net/tipc` 为空说明该 netns 未初始化 TIPC，先建一次 socket。

### Step 2：量出对象尺寸与 cache 落点
**目的**：把 `sizeof(struct tipc_sock)`、`tipc_node`、`tipc_link` 与 skb 头尺寸钉成具体数值，作为喷的基准。
**命令**：`pahole -C tipc_sock vmlinux`；`pahole -C tipc_node vmlinux`；`ls /sys/kernel/slab | grep -i tipc`。
**失败分支**：无 BTF 时用 `gdb -batch -ex 'ptype /o struct tipc_sock' vmlinux`；两者都没有就用 bpftrace 读 `kmem:kmalloc` 的 `bytes_alloc`，并在结论里标“需实测”。

### Step 3：建出最小可收发环境
**目的**：在 netns 里拿到一条能进 `tipc_sk_filter_rcv` 的路径，同时保证对象不会因无 bearer 而提前销毁。
**命令**：`unshare -Urn --map-root-user sh -c 'ip link set lo up; ip link add v0 type veth peer name v1; ip link set v0 up; tipc bearer enable media eth device v0'`。
**失败分支**：`tipc bearer enable` 报 invalid media 时换 `eth` 设备或检查 `ARPHRD`；无 `CAP_NET_ADMIN` 就退到 `TIPC_NODE_SCOPE` 自环，只打 socket 与消息解析。

### Step 4：按解析路径构造触发序列
**目的**：让畸形头或畸形内部消息真正走到校验点之后，而不是在 `tipc_msg_validate` 就被丢掉。
**命令**：`bind(fd, {AF_TIPC, TIPC_ADDR_NAMESEQ, TIPC_NODE_SCOPE, {type=1,lower=0,upper=0}})` 后 `sendto(fd, buf, len, 0, {AF_TIPC, TIPC_ADDR_ID, 0, {node=self, ref=self}})`。
**失败分支**：`-ECONNREFUSED` 说明名称表无匹配，补一次带 `NAME` 的 bind；`-EMSGSIZE` 说明超过 `TIPC_MAX_USER_MSG_SIZE`，改走分片路径。

### Step 5：占位、泄露与提权
**目的**：把释放后的对象用同尺寸对象占回，读出内核指针或改写回调，完成提权。
**命令**：`close(fd)` 后立刻批量 `socket(AF_TIPC)` 或喷 `msg_msg`；gdb 里 `x/8gx <addr>+offsetof(struct tipc_sock, sk.__sk_common)` 核对重叠。
**失败分支**：地址对不上就加大喷量并固定 CPU；`sk_refcnt` 非零时释放被推迟，需再关一次对端或清空队列；开了 `CONFIG_STATIC_USERMODEHELPER` 就只能走 ROP。

## 常见变体与绕过

- **无 bearer 纯节点内**：只有 `TIPC_NODE_SCOPE` 自环可用，跨节点必 `-ECONNREFUSED`，但 `tipc_sock` 与消息解析路径照旧可达，改为 bind 加自投。
- **禁用非特权 userns**：`unshare -Urn` 失败后无法建 bearer，只剩已有 netns 里的 socket 面；此时优先找 `setsockopt` 与 `bind` 的参数校验缺陷。
- **只放行 `socket` 不放行 `sendto`**：触发点变成创建与绑定，用 `bind` 的 `nameseq` 反复插入/撤销打名称表引用计数，不需要发一个字节。
- **`CONFIG_TIPC_CRYPTO=y` 且已配密钥**：`MSG_CRYPTO` 路径可达，重点看长度字段与密钥链表操作，这条路径的输入来自报文而非系统调用。
- **老内核 4.x 之前**：对象叫 `tipc_port`，`sendto` 走 `tipc_send2port` 一类老接口，`ref` 语义与新版 `tipc_sock` 不同，别把新偏移套上去。
- **`CONFIG_TIPC_DIAG` 存在**：`ss` 不显示 TIPC，但 diag 模块提供了另一组 netlink 解析入口，可作为额外触发面或信息泄露源。
- **开了 KASAN/lockdep**：结构体被显著放大，喷错 cache 是常态；先读 `/sys/kernel/slab/*/object_size` 校准，再决定喷哪种对象。
- **seccomp 只按 family 过滤**：`socket(AF_TIPC)` 被拦但继承的 fd 仍在时，直接用父进程留下的 fd，绕开创建阶段的过滤。

## 工具与脚本模板

- **iproute2-tipc**：`tipc bearer enable media eth device veth0` 建 bearer，`tipc bearer list`、`tipc link list`、`tipc node list`、`tipc socket list` 分别看链路、节点与 socket，是确认环境是否真的跑起来的第一手段。
- **模块控制**：`modprobe tipc`、`lsmod | grep tipc`、`rmmod tipc`；`CONFIG_TIPC=m` 时 `socket(AF_TIPC)` 会触发 `request_module("net-pf-30")`，注意 initramfs 里是否带模块。
- **配置与状态**：`zcat /proc/config.gz | grep -i tipc`；`ls /proc/sys/net/tipc/`；`cat /proc/sys/net/tipc/rmem_max`；`dmesg | grep -i tipc` 看注册与邻居发现日志。
- **尺寸实测**：`pahole -C tipc_sock vmlinux`、`pahole -C tipc_node vmlinux`；没有 BTF 就 `gdb -batch -ex 'ptype /o struct tipc_sock' vmlinux`，两份结果交叉核对字段偏移。
- **分配观测**：`bpftrace -e 'kretprobe:tipc_sk_create { @[pid] = count(); }'` 确认哪个线程在创建；再挂 `tracepoint:kmem:kmalloc` 按 `bytes_alloc` 统计，反推 cache 落点。
- **报文构造**：Python 里用 `socket.socket(30, socket.SOCK_RDM)` 直接发；要造非法头时用 `sendto` 到自建 bearer，或写 netlink 注入，不要指望标准栈会替你生成畸形字段。
- **抓包核对**：veth 上 `tcpdump -i v0 -xx -s 0` 能看到 discovery 与链路报文原始字节，比对 `hdr_size`、`message_size` 与代码里的期望值最快。
- **QEMU 调试**：`qemu-system-x86_64 -kernel bzImage -initrd initrd.cpio.gz -append "console=ttyS0 nokaslr" -s -nographic`，宿主 `gdb vmlinux -ex 'target remote :1234' -ex 'b tipc_sk_create'`。
- **崩溃定位**：`dmesg -w` 里相关行多为 `tipc:` 前缀，注意区分协议栈日志与 `TIPC:` 打印；oops 里的 `RIP` 落在 `tipc_*` 才算命中。
- **最小 POC 骨架**：`socket(AF_TIPC, SOCK_RDM, 0)` → `bind`（NAMESEQ，NODE scope）→ `sendto`（ID 指向自身），三步就能进 `tipc_sk_filter_rcv`，先跑通再改字段。
- **netlink 观测**：`tipc` 命令本身走 `NETLINK_GENERIC`，`strace -f -e trace=sendmsg,recvmsg tipc link list` 能看到它下发的属性结构，要自己造请求时照抄即可。
- **符号定位**：`grep -i ' tipc_' /proc/kallsyms` 拿到 `tipc_sk_create`、`tipc_disc_rcv`、`tipc_nametbl_lookup` 的运行时地址，gdb 下断点与核对版本差异都靠它。

```bash
# 观测 tipc 对象创建与尺寸分布
bpftrace -e '
kretprobe:tipc_sk_create { @sk[pid] = count(); }
tracepoint:kmem:kmalloc
/args->bytes_alloc >= 512 && args->bytes_alloc <= 4096/
{ @sz[args->bytes_alloc] = count(); }
interval:s:5 { print(@sz); clear(@sz); }'
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `bind` 返回 `-EINVAL` | `addrtype` 与 `scope` 组合非法，或 `lower > upper` | 按 NAMESEQ 填 `type/lower/upper` 且 `lower <= upper`，NODE scope 用 3 |
| `sendto` 返回 `-ECONNREFUSED` | 名称表中没有匹配的同 scope 服务 | 先在同一 netns 内 bind 同名服务，或改用 `TIPC_ADDR_ID` 直投自身 |
| 喷了同尺寸对象却永不重叠 | `tipc_sock` 在专用 proto slab，不与 kmalloc 通用 cache 混用 | 先读 `/sys/kernel/slab` 确认存在独立 cache，再决定走 cross-cache 还是换目标对象 |
| 新建 netns 后 TIPC 完全不可用 | 该 netns 的 pernet 初始化未触发，或模块未加载进 initramfs | 先 `socket(AF_TIPC)` 触发 init；确认 `request_module` 是否被 `modules_disabled` 挡住 |
| `tipc bearer enable` 报 invalid media | 设备类型不被支持，或设备未 `up` | 换 veth/eth 并先 `ip link set up`；无 CAP_NET_ADMIN 时退回 NODE scope |
| 报文在 `tipc_msg_validate` 被静默丢弃 | `hdr_size` 越界、版本不为 2、或 `skb->len < message_size` | 用 tcpdump 对比原始字节，逐条对齐六个校验条件后再谈后续解析 |

- 验证：`pahole` 报的 `sizeof(struct tipc_sock)` 必须与 bpftrace 抓到的 `bytes_alloc` 一致，不一致说明命中的是别的分配点。
- 验证：`tipc socket list` 里的条目数应与实际存活 fd 数吻合，多出来的条目说明名称表有残留或引用未减。
- 验证：故意构造 `hdr_size = 61` 的报文，确认它被丢弃而不是进入解析，证明校验点确实在生效。
- 验证：`close` 之后 `dmesg` 无 `refcount_t` 告警，再开始喷；有告警说明引用计数已异常，先修触发序列。
- 验证：`/proc/slabinfo` 里该 proto cache 的 `active_objs` 在批量 socket 后同步增长，确认对象真的落在预期 cache。

## 进阶方向

- `tipc_node` 的引用计数与 `node_rwlock`：并发 discovery 报文下的创建/删除竞态是否还有未覆盖分支，能否用两个 netns 的 veth 对打稳定复现。
- `tipc_link` 状态机：把 RESET、PEER_RESET 与 ESTABLISHED 之间的转移画全，找出“link 释放但 node 仍持有”的所有路径。
- 名称表并发：`tipc_nametbl_lookup` 与 `tipc_nametbl_withdraw` 在多线程下的临界区边界，`sock_hold` 的位置是否在所有调用方都正确。
- `MSG_CRYPTO` 与密钥管理：`tipc_crypto` 的密钥链表、`keylen` 校验与 `skb` 重组，若目标内核开了加密这条独立攻击面值得单独建模。
- cross-cache 可行性：专用 proto slab 是否能被整片打穿归还 buddy，`CONFIG_SLAB_MERGE_DEFAULT` 与 `CONFIG_RANDOM_KMALLOC_CACHES` 对结论的影响需要逐版本实测。
- 与 AF_UNIX、AF_NETLINK 的对象对照：同一套 `sk_alloc`/`sock_put` 骨架下，哪一族的对象更容易与通用 cache 重叠，可平移的经验在哪里断掉。
- 上游补丁考古：`net/tipc` 的修复提交集中在长度校验与引用计数，按提交信息归纳触发条件，编号需自行核对再引用。
- 与 io_uring 的结合：`IORING_OP_SENDMSG`、`IORING_OP_RECVMSG` 在 worker 线程执行 TIPC 收发，socket 生命周期与异步请求的交叠是否产生新的 UAF 窗口，值得单独建模。

## 参考来源

1. Linux 内核源码 net/tipc — socket.c、msg.c、discover.c、link.c、name_table.c 逐函数对照版本差异
2. TIPC 协议规范（TIPC Protocol Specification）— 头格式、内部消息类型与寻址语义的权威定义
3. man 7 tipc 与 iproute2 的 tipc 工具文档 — bearer、link、node、socket 子命令的用法与状态机可见面
4. 内核文档的 TIPC 一节 — 模块参数、per-netns 配置与 sysctl 说明
5. CVE-2021-43267 的公开分析 — `MSG_CRYPTO` 密钥长度字段导致的堆溢出，影响面为可互发 TIPC 报文的节点
6. CVE-2022-0435 的公开分析 — 链路协议 domain record 的栈溢出，影响面为 netns 内持 CAP_NET_ADMIN 的攻击者
