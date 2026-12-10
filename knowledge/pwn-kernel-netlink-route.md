---
title: "CTF Pwn - Netlink 与 rtnetlink：用户态直通内核的配置通道"
categories: ["pwn"]
topics:
  - "nlmsghdr/nlattr 报文布局与对齐（NLA_ALIGN）"
  - "NETLINK_ROUTE 与 rtnetlink 常用 RTM_* 消息"
  - "netlink_kernel_cfg 与内核侧接收回调"
  - "nla_parse/nla_parse_nested 的属性解析漏洞"
  - "netfilter 表替换与 nftables 的 netlink 面；自定义 netlink 协议族的越界与 UAF"
signals:
  - "socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) 返回 >=0，且 /proc/net/netlink 可读"
  - "报文头 nlmsg_len 与实际字节数不一致时回包 nlmsgerr.error = -22（-EINVAL）"
  - "请求置 NLM_F_DUMP（0x300）后内核 kzalloc 约 112 字节的 netlink_callback，落 kmalloc-128"
  - "nfnetlink 报文 nlmsg_type = 0x0a00，即 (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE"
  - "模块里出现 netlink_kernel_create，用其它协议号建 socket 返回 -EPROTONOSUPPORT"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Netlink 与 rtnetlink：用户态直通内核的配置通道

> **适用版本**：Linux 5.4–6.12（nlmsghdr/nlattr 布局稳定，nftables 消息号与 netlink_kernel_cfg 字段随版本漂移）；QEMU 8.x + 自编译内核
> **最后更新**：2026-12-10
> **覆盖**：报文骨架与对齐、rtnetlink 消息族、内核侧接收回调、nla_parse 漏洞族、nfnetlink 与 nftables 面、自定义协议族原语
> **参考**：man 7 netlink、man 7 rtnetlink、内核源码 net/netlink 与 net/core、UAPI 头 linux/netlink.h、libmnl 与 libnftnl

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

**信号一：能建 AF_NETLINK 的 fd**
`socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` 返回 >=0 是最直接的入口判据，`/proc/net/netlink` 可读时还能直接数出所有 netlink socket 的 `Pid`、`Groups`、`Rmem`。
返回 `-EPROTONOSUPPORT` 说明该协议号未注册（内核会先尝试 `request_module("net-pf-16-proto-N")` 自动加载），`-EPERM` 则多半是容器 cap 或 seccomp 拦下的。

**信号二：题给内核模块且符号里有 netlink**
`cat /proc/kallsyms | grep -E "netlink_kernel_create|netlink_unicast|__nla_parse"` 有符号，说明内核侧收发与属性解析都在；模块名带 `nl`、`netlink`、`route` 字样的，基本就是自研 family。
`dmesg` 里若有 `netlink:` 前缀的注册打印，往往能直接读到协议号与 socket 指针。

**信号三：报文长度被单独校验**
手发一条 `nlmsg_len = 0x100`、实际只发 16 字节的请求：回 `-EINVAL` 说明走的是 `netlink_rcv_skb` 的标准校验；若照样返回 0 甚至进了业务逻辑，说明驱动自己解包，越界面立刻放大。

**信号四：写操作卡在权限上**
`RTM_NEWLINK`、`RTM_NEWQDISC`、nftables 的 `NFT_MSG_*` 都要求目标 netns 的 `CAP_NET_ADMIN`。
能 `unshare(CLONE_NEWUSER | CLONE_NEWNET)` 就直接拿到 cap；`kernel.unprivileged_userns_clone = 0` 或 `user.max_user_namespaces = 0` 时这条线断掉，只能打只读 dumpit 路径。

**信号五：nfnetlink 报文出现 0x0a00 系列**
抓包或日志里见到 `nlmsg_type & 0xff00 == 0x0a00` 即 nftables 子系统，`0x0a00 / 0x0a03 / 0x0a06` 依次是 `NEWTABLE / NEWCHAIN / NEWRULE`。

**信号六：走 dumpit 而不是 doit**
请求带 `NLM_F_DUMP（0x300）` 时，内核会 `kzalloc` 一个 `struct netlink_callback` 挂在 socket 上跨多次 `recvmsg` 存活；这类题真正可利用的对象常常不是业务结构体，而是这个回调块。

Triage 决策（按序命中即停）：

1. 能建 `NETLINK_ROUTE(0)` → 先用 `RTM_GETLINK` 摸清属性解析，再决定要不要进 userns 拿写权限。
2. 只有 `NETLINK_GENERIC(16)` → 枚举 genl family 名，找带 `doit` 的自定义家族。
3. 只有 `NETLINK_NETFILTER(12)` 且能进 userns → 走 nftables 事务，重点看 abort 与 commit 的释放顺序。
4. 自研协议号（如 31）可建 → 直接读模块源码，盯 `input` 回调里的长度字段与 `kfree`。
5. 全部被 seccomp 拒 → 退到 `sendmsg`、`msg_msg`、`io_uring` 等通用堆原语，本文只当布局参考。
6. 报文长度能任意声明且确实进到业务回调 → 优先打接收队列里的 skb 与 `netlink_callback`，别急着找业务结构体自身的洞。

补充：六条不必全中，只要"能建 socket + 有一处长度字段不可信"成立就值得按本文走一遍；反过来，socket 都建不起来时，任何 `nla` 解析技巧都只是纸面推演。

## 核心知识点

六节按"报文怎么拼 → 内核怎么收 → 属性怎么解 → 子系统怎么派发 → 对象怎么堆"排。前两节决定你能不能发出合法请求，中间两节决定洞在哪，后两节决定洞怎么变成原语；对着补丁 diff 按这个顺序读，定位最快。

### 1. 报文骨架：nlmsghdr 16 字节与 nlattr 4 字节

- `struct nlmsghdr` 固定 16 字节；`struct nlattr` 固定 4 字节，两者都按 4 字节对齐：`NLMSG_ALIGN(len) = (len + 3) & ~3`、`NLMSG_HDRLEN = 16`、`NLA_ALIGN(len) = (len + 3) & ~3`、`NLA_HDRLEN = 4`。
- `nlmsg_len` 含头本身，`NLMSG_DATA(nlh)` 就是 `nlh + 16`；`NLMSG_NEXT` 用 `NLMSG_ALIGN(nlh->nlmsg_len)` 前移，所以长度不 4 对齐不会报错，只会让下一条从错位处开始解析。
- `nla_len` 也含头，`nla_data(nla) = (char *)nla + 4`，`nla_len(nla) = nla->nla_len - 4` 是 **u16 减法**：`nla_len < 4` 时结果回绕到 65532 以上，这是嵌套解析越界的总开关。
- `nla_type` 高两位是标志：`NLA_F_NESTED = 0x8000`、`NLA_F_NET_BYTEORDER = 0x4000`，`NLA_TYPE_MASK = 0x3FFF`；直接用 `nla->nla_type` 当下标而不走 `nla_type()` 掩码，属性会被判成未知类型。
- 请求必须置 `NLM_F_REQUEST(0x01)`；要回执就加 `NLM_F_ACK(0x04)`，内核回一条 `NLMSG_ERROR(2)` 且 `nlmsgerr.error = 0` 才算成功；`NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH = 0x300`。
- 最短合法请求是 16 字节的空头；内核用 `nlmsg_len < NLMSG_HDRLEN || skb->len < nlmsg_len` 两道判断挡非法长度，命中给 `-EINVAL`，部分版本直接静默丢弃，表现为 `recvfrom` 一直阻塞。

```c
struct nlmsghdr {              /* 16 字节 */
    __u32 nlmsg_len;           /* 含头总长，须 4 字节对齐 */
    __u16 nlmsg_type;          /* RTM_* / NLMSG_ERROR(2) / NLMSG_DONE(3) */
    __u16 nlmsg_flags;         /* NLM_F_REQUEST(1) | NLM_F_ACK(4) */
    __u32 nlmsg_seq, nlmsg_pid;
};
struct nlattr { __u16 nla_len; __u16 nla_type; };  /* 4 字节，len 含头 */
```

### 2. NETLINK_ROUTE 与 rtnetlink 的 RTM_* 家族

- `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)`，protocol 取 0；`bind` 用 `struct sockaddr_nl`（12 字节：`nl_family(u16)`、`nl_pad(u16)`、`nl_pid(u32)`、`nl_groups(u32)`），`nl_pid = 0` 让内核 `netlink_autobind` 按当前 pid 分配。
- 消息号在 `linux/rtnetlink.h`：链路 `RTM_NEWLINK/DELLINK/GETLINK/SETLINK = 16/17/18/19`、地址 `20/21/22`、路由 `24/25/26`、邻居 `28/29/30`、规则 `32/33/34`、qdisc `36/37/38`、class `40/41/42`、filter `44/45/46`、action `48/49/50`。
- 每条消息头之后先跟一个定长结构体：`ifinfomsg` 16 字节、`ifaddrmsg` 8 字节、`rtmsg` 12 字节、`tcmsg` 20 字节、`ndmsg` 12 字节，再往后才是 `nlattr` 链。
- 链路属性：`IFLA_IFNAME(3)`、`IFLA_MTU(4)`、`IFLA_LINKINFO(18)`；`IFLA_LINKINFO` 内再嵌 `IFLA_INFO_KIND(1)` 字符串与 `IFLA_INFO_DATA(2)`——"kind 字符串决定调哪个 `rtnl_link_ops`"这一层字符串到函数表的派发，是 link/tc 类题目最常见的类型混淆入口。
- 权限边界很清楚：读类 `RTM_GET*` 不查 cap，写类 `RTM_NEWLINK`、`RTM_NEWQDISC`、`RTM_NEWTFILTER` 需要目标 netns 内的 `CAP_NET_ADMIN`，容器里通常靠 userns + 新 netns 自带。
- 回包走 `netlink_unicast(ssk, skb, portid, MSG_DONTWAIT)`，`portid` 取自请求方；请求方 socket 未显式 bind 时用的是自动绑定端口，所以伪造 `nlmsg_pid` 不会改变回包去向，真正决定投递的是 `NETLINK_CB(skb).portid`。
- 一次性抓全量用 `NLM_F_DUMP`（`RTM_GETLINK` + `NLM_F_DUMP`），内核分批回 `NLMSG_DONE(3)` 收尾；`RTM_GETADDR` 等支持按 `ifa_index` 过滤，过滤字段本身也常是漏洞点。
- 多段回包每条都置 `NLM_F_MULTI(0x02)`，最后一条 `NLMSG_DONE(3)` 的 payload 是一个 `int` 结束状态；用户态要循环收直到 `NLMSG_DONE`，只收一包就判结束是最常见的漏数据原因。
- 回执就是一条 `NLMSG_ERROR(2)`，payload 为 `struct nlmsgerr`（20 字节：`int error` 加原请求头 16 字节），`error` 为 0 才算成功，负值可直接当 errno 读。
- `RTM_GETROUTE` 要 `RTA_DST` 与 `rtm_dst_len`（前缀比特数）配合才能定位表项；`rtm_dst_len` 超过 32/128 时不同版本行为不一致，是路由类题最常见的分歧点。

### 3. netlink_kernel_cfg 与内核侧接收回调

- `netlink_kernel_create(struct net *net, int unit, struct netlink_kernel_cfg *cfg)` 返回 `struct sock *`；`unit` 即协议号，合法区间 `0..MAX_LINKS-1`（`MAX_LINKS = 32`），越界或号被占时底层 `sock_create_kern` 失败、函数返回 NULL——模块里最常见的就是不查返回值。
- cfg 的关键字段：`groups`、`flags`（`NL_CFG_F_NONROOT_RECV = 0x1`、`NL_CFG_F_NONROOT_SEND = 0x2`）、`input(skb)`、`cb_mutex`、`bind/unbind/compare` 三个回调。
- `input` 回调在**发送方进程的系统调用上下文里同步执行**：`netlink_unicast` → `netlink_unicast_kernel` → `nlk->netlink_rcv(skb)`；没有独立内核线程，用的是发送方的内核栈，`skb->data` 与 `skb->len` 全由用户决定；回调一返回 skb 就被 `consume_skb` 收走，所以"sendmsg 没反应"不等于没执行，要回包必须显式 `netlink_unicast` 或 `netlink_ack`。
- 从 `input` 到业务解析通常还隔一层 `netlink_rcv_skb(skb, cb)`：它按 `nlmsg_ok()` 逐条遍历、校验 `nlmsg_len` 与 `skb->len`，是自研驱动最容易整层漏掉的地方。
- 回包内存：`nlmsg_new(payload)` 申请 `NLMSG_ALIGN(16 + payload)` 字节，`nlmsg_put` 写头，`nla_put(skb, type, attrlen, src)` 只检查 skb 尾部空间、不检查 `src` 实际长度——`attrlen` 来自用户、`src` 是固定小缓冲时，越界读出的内核数据会随回包一起送到用户态。
- 生命周期：模块 exit 要 `netlink_kernel_release(sk)` 配对；漏掉会 `rmmod` 失败，或留下 `nl_table[unit]` 里指向已释放 `struct sock` 的注册位——而 `registered` 位没清时，非 root 建该协议号会走到一条悬垂分支上。

```c
struct netlink_kernel_cfg cfg = {
    .groups = 0, .flags = NL_CFG_F_NONROOT_RECV,
    .input    = my_input,
    .cb_mutex = &my_mutex,
};
nlk = netlink_kernel_create(&init_net, 31, &cfg);
/* skb->data 是用户报文，skb->len 是长度；netlink_rcv_skb 再按 nlmsg_ok 切分 */
```

### 4. nla_parse / nla_parse_nested 的属性解析漏洞

- 两套入口必须分清：`nla_parse()` / `nla_parse_nested()` 走 `NL_VALIDATE_STRICT`（`type > maxtype` 直接 `-EINVAL`，`NLA_UNSPEC` 策略也拒）；`nla_parse_deprecated()` / `nla_parse_nested_deprecated()` 走 `NL_VALIDATE_LIBERAL`，未知类型原样跳过。5.2 之前是统一的 `nla_parse(..., validate)` 五参数形态。
- **只清零 `maxtype + 1` 个槽位**：`memset(tb, 0, sizeof(struct nlattr *) * (maxtype + 1))`。声明 `struct nlattr *tb[16]` 却传 `maxtype = 4` 时，`tb[5..15]` 保留调用者栈上残留，后续任一处 `tb[i]` 解引用就是可控野指针。
- LIBERAL 模式下 `type > maxtype` 的属性被跳过且不报错，若驱动随后自行按 `nla_type()` 索引数组（而不是只在 `0..maxtype` 内查表），越界读到栈上的指针再解引用，等于白送一次任意读。
- `nla_len(nla)` 的 u16 回绕是嵌套越界的核心：父属性 `nla_len = 0` 时得 65532，`nla_parse_nested` 把放大后的值当 `rem`，而 `nla_ok()` 只校验 `nla_len >= 4 && nla_len <= rem`，于是属性链一路走进 skb 尾部之后。
- typed policy 有最小长度表 `nla_attr_minlen[]`（`NLA_U8 = 1`、`NLA_U16 = 2`、`NLA_U32 = 4`、`NLA_U64 = 8`、`NLA_MSECS = 8`、`NLA_STRING = 1`、`NLA_FLAG = 0`、`NLA_BINARY = 1`），不足即 `-ERANGE`；`NLA_BINARY` 与 `NLA_UNSPEC` 只要求 1 字节，长度必须调用者自检。
- 上界靠 `NLA_POLICY_MAX`、`NLA_POLICY_RANGE`、`NLA_POLICY_EXACT_LEN`、`NLA_POLICY_MIN_LEN`；手写 `if (nla_len(nla) != n)` 的代码常常只在 doit 有、dumpit 漏。
- `nla_get_u32/u16/u64` **完全不校验长度**，短属性会把相邻属性字节读进值里；`nla_memcpy` 反而是安全的（取 `min(count, nla_len)`），真正危险的是自写的 `memcpy(dst, nla_data(nla), user_len)`。
- 嵌套标志不校验时，平面属性会被当嵌套解析：`nla_data()` 直接指向属性体，第一个"内层 nlattr"就是用户数据，`nla_len/nla_type` 也从用户数据里读。

```c
u32 len = nla_get_u32(tb[ATTR_LEN]);              /* 无上界校验 */
if (!tb[ATTR_DATA]) return -EINVAL;
memcpy(info->buf, nla_data(tb[ATTR_DATA]), len);  /* 堆越界写 */
struct nlattr *tb[16];
nla_parse(tb, 4, head, hlen, pol, NULL);          /* 只清零 tb[0..4] */
/* tb[5..15] 仍是栈残留，下面任一处使用即野指针 */
```

### 5. netfilter 表替换与 nftables 的 netlink 面

- 两代接口并存：老式 `setsockopt(SOL_IP, IPT_SO_SET_REPLACE = 64, &repl, size)` 整表替换 `struct ipt_replace`（64 位上 96 字节：`name[32]` + `valid_hooks` + `num_entries` + `size` + `hook_entry[5]` + `underflow[5]` + `num_counters` + `counters` 指针），`entries[]` 紧随其后；`IP6T` 同号，`ARPT_SO_SET_REPLACE = 96`。入口校验全压在用户给的 `size`、`num_entries` 与每个 `ipt_entry.next_offset/target_offset` 的交叉核算上，32/64 位兼容层（`xt_compat_*_from_user`）历史上多次在换算处翻车，复现时先读这一段再谈触发。
- 新式走 `NETLINK_NETFILTER(12)`，消息类型编码为 `(subsys << 8) | msg`：`NFNL_SUBSYS_NFTABLES = 10`，于是 `NEWTABLE = 0x0a00`、`NEWCHAIN = 0x0a03`、`NEWRULE = 0x0a06`、`NEWSET = 0x0a09`、`NEWSETELEM = 0x0a0c`（编号随版本漂移，以目标 uapi 头为准）。
- 每条 nfnetlink 消息体前 4 字节固定是 `struct nfgenmsg { u8 nfgen_family; u8 version; __be16 res_id; }`，`version` 取 `NFNETLINK_V0 = 0`；`res_id` 在被使用时要转成主机序。
- nftables 必须成批提交：`NFNL_MSG_BATCH_BEGIN(16)` 与 `NFNL_MSG_BATCH_END(17)` 之间夹若干 `NFT_MSG_*`，END 时 `nf_tables_commit` 落地，中途出错走 `nf_tables_abort`——**abort 的释放顺序是历史 UAF 高发区**。
- 对象层级 table → chain → rule → expr：`NFTA_RULE_EXPRESSIONS(4)` 下是 `NFTA_LIST_ELEM(1)`，每个 elem 内是 `NFTA_EXPR_NAME(1)` + `NFTA_EXPR_DATA(2)`，`select_ops` 按名字字符串查表，名字可控即"按字符串派发操作函数"。
- set 的 `NFTA_SET_ELEM_LIST_ELEMENTS` 逐元素插入，后端（rbtree/hash/bitmap）决定元素尺寸与释放路径；元素被表达式引用时 `nft_set_elem_destroy` 与 `nft_set_destroy` 的引用计数错一处就是双向 UAF。
- 权限与触发：写操作要 netns 的 `CAP_NET_ADMIN` 与 `CONFIG_NF_TABLES`；规则挂上 hook 后必须真有包经过（`127.0.0.1` 上发 UDP 最省事）才会执行 `nft_do_chain`，否则只是建了又删。

```c
/* 一次 nftables 事务的报文序列 */
[NLMSG: type=16 NFNL_MSG_BATCH_BEGIN][nfgenmsg 4B]
   type=(10<<8)|0 = 0x0a00  NFT_MSG_NEWTABLE
   type=(10<<8)|3 = 0x0a03  NFT_MSG_NEWCHAIN
   type=(10<<8)|6 = 0x0a06  NFT_MSG_NEWRULE
   type=(10<<8)|9 = 0x0a09  NFT_MSG_NEWSET
[NLMSG: type=17 NFNL_MSG_BATCH_END][nfgenmsg 4B]
```

### 6. 自定义 netlink 协议族的越界与 UAF

- 自研 family 有三条注册路：`netlink_kernel_create(net, unit, &cfg)`（裸协议号，最简）、`genl_register_family(&family)`（挂 `NETLINK_GENERIC(16)`，靠 `name[GENL_NAMSIZ=16]` 解析 family id，`hdrsize/maxattr/ops` 决定布局）、`nfnetlink_subsystem`（挂 `NETLINK_NETFILTER(12)` 的子系统）。
- genl 层多 4 字节头 `struct genlmsghdr { u8 cmd; u8 version; __be16 reserved; }`；`genlmsg_put(skb, portid, seq, family, flags, cmd)` 写头与 family id，`genlmsg_parse` 等价于把 `nla_parse` 的 head 后移 `GENL_HDRLEN + family->hdrsize`。
- 第一高频洞是**回包长度算错**：`nlmsg_new(user_len + 4)` 之后 `nla_put(skb, T, user_len, kbuf)`，若 `kbuf` 只有 64 字节，用户态收到的就是内核栈/堆往后数 KB 的内容，一次 `recv` 拿到泄露。
- 第二高频是**超长 payload 撞固定缓冲**：`struct info { char buf[0x100]; ... }` 由 `kzalloc` 分配，回调里 `nla_memcpy(info->buf, tb[ATTR_DATA], nla_len(tb[ATTR_DATA]))`，属性体一超 0x100 就压进相邻 slab 对象。
- 第三是错误路径：`kfree(info)` 之后 `goto out` 又读了 `info->xxx`，或 `nla_parse` 失败仍继续用半初始化的 `tb[]`；netlink 的同步回调让这类错误不经过任何异步线程就被触发，稳定性极高。
- netlink 自身的堆原语：每次 `sendmsg` 至少分配一个 skb，数据段大小是 `SKB_DATA_ALIGN(L) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info))`（x86_64 上后者约 320 字节），于是 `L <= 192` 落 kmalloc-512、`L` 到 704 落 kmalloc-1k；`struct netlink_sock` 本身按 `sizeof(struct netlink_sock)` 分配，通常在 kmalloc-1k，须实测。
- `NLM_F_DUMP` 会 `kzalloc` 一个 `struct netlink_callback`（约 112 字节，kmalloc-128），里面 `dump` 与 `done` 两个函数指针会在后续 `recvmsg` 里被调用；对象在 `netlink_dump_start` 分配、`netlink_dump_done` 释放，用 skb 占回后改写 `dump` 即控 RIP。
- 队列里的 skb 是稳定喷源：`sk_receive_queue` 上挂的 skb 数据段完全由用户 `sendmsg` 内容决定，可当 `msg_msg` 的平替；`recvmsg` 时按 `nlmsg_len` 拷贝，长度与真实数据不符就是越界读。
- 释放侧：内核 exit 里若只置空 `nlk->netlink_rcv` 而没清 `nl_table[unit].registered`，之后的建 socket 会走到指向已释放 `struct sock` 的分支；自研模块的 UAF 十有八九出在这条收尾路径上。
- 自定义 family 的号段没有保留区，`unit` 取 31 或 `NETLINK_CRYPTO(21)` 之后的空位都很常见；先读模块 init 里的常量再试，比逐个号扫快一个数量级。

## 攻击链与解题流程

### Step 1：确认协议族与权限边界
**目的**：定下可用协议号、是否具备 `CAP_NET_ADMIN`，避免整条链押在走不通的接口上。
**命令**：`python3 -c 'import socket;print(socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0))'`；`cat /proc/net/netlink`；`zcat /proc/config.gz | grep -E "CONFIG_NF_TABLES|CONFIG_INET_DIAG|CONFIG_NET_NS"`。
**失败分支**：`-EPROTONOSUPPORT` 说明家族未注册，改试 16 或直接找模块里的号；`-EPERM` 先在 userns 里重试，仍失败就只走读路径。

### Step 2：量报文与内核对象尺寸
**目的**：把头长、属性链偏移、skb 与回调块的 cache 落点钉成具体数值，作为后面喷的基准。
**命令**：`pahole -C netlink_sock vmlinux`；`pahole -C netlink_callback vmlinux`；`bpftrace -e 'tracepoint:kmem:kmalloc /args->bytes_alloc>=128/{@[args->bytes_alloc]=count();}'`。
**失败分支**：无 BTF 时用 gdb `ptype /o`；`bpftrace` 被 `perf_event_paranoid` 挡住就看 `/sys/kernel/slab/*/objs_per_slab` 反推，并在结论里标注"需实测"。

### Step 3：手搓第一条能拿到 ACK 的请求
**目的**：确认 `nlmsg_len / nlmsg_type / nlmsg_flags` 组合被内核接受，拿到 `nlmsgerr.error == 0`，为后续畸形报文建立基线。
**命令**：`p32(total_len) + p16(type) + p16(0x05) + p32(seq) + p32(0) + payload`，`send` 后 `recv(4096)` 用 `p32(pkt[16:20])` 解 error；`strace -f -e trace=sendmsg,recvmsg ./poc`。
**失败分支**：`-EINVAL` 先核对 `nlmsg_len` 是否等于实发字节数且 4 对齐；`-ENOBUFS` 调 `SO_SNDBUF`；一直无回包是漏了 `NLM_F_ACK` 或 portid 对不上。

### Step 4：定位"用户长度 → 内核分配/拷贝"的那一处
**目的**：找出可控长度字段与它驱动的 `memcpy`、`nla_put`、`kfree`，判断是越界写、越界读还是 UAF。
**命令**：`grep -n "nla_get_u32\|nla_memcpy\|memcpy\|kfree" driver.c`；`objdump -d driver.ko | grep -A30 "<my_input>"`；gdb 断在回调上，x86_64 第二参数 `$rsi` 即 `struct nlmsghdr *`。
**失败分支**：回调被内联或 LTO 折叠时断不上，改断 `netlink_rcv_skb` / `__nla_parse`；符号被 strip 就用 `/proc/kallsyms` 里的偏移加 KASLR 基址。

### Step 5：构造越界/UAF 并提权
**目的**：把溢出打成相邻对象函数指针覆盖，或把 UAF 槽位换成 `netlink_callback` / `netlink_sock` 后劫持调用。
**命令**：先 `sched_setaffinity` 绑核，`sendmsg` 批量喷 skb 占位，`close` 触发释放后立刻补喷，gdb 里 `x/8gx $obj` 确认 `dump/done` 被改写。
**失败分支**：SMEP/SMAP 下不能把伪造表放用户页，改走内核既有 gadget 或 `modprobe_path`；开了随机化 kmalloc cache、SLAB_FREELIST_HARDENED 时同 cache 占位会失配，先确认两者是否真的同 cache。

## 常见变体与绕过

- **只有 `NETLINK_GENERIC(16)` 放行** → 用 `genl_ctrl` 枚举 family 名与 `cmd`，挑带 `doit` 的自定义家族下手，别在 `NETLINK_ROUTE` 上硬撞 seccomp。
- **禁 unprivileged userns** → `unshare(CLONE_NEWUSER)` 返回 `-EPERM`，写类 `RTM_*` 与 nftables 全部不可用；转打只读路径（`RTM_GETLINK` 的属性解析、`SOCK_DIAG` 的 dumpit）或纯自研家族。
- **驱动自己解包、不调 `netlink_rcv_skb`** → `nlmsg_len` 无人校验，用户可声明任意长度；应对是把 `skb->len` 当唯一真值，构造 `nlmsg_len` 远大于实发字节数的报文去撞读。
- **走 dumpit 而非 doit** → `netlink_callback` 常驻且 `cb->args[]` 游标可被多次 `recvmsg` 推进；应对是构造"第一次 dump 返回部分数据、第二次从错位继续"的序列，把对象存活期拉长。
- **多播组事件** → `bind` 时置 `nl_groups` 即可收内核主动推送（`RTNLGRP_LINK` 等），无需发请求就能拿到新分配的堆对象，适合做"释放后再分配"的时序。
- **nfnetlink 批量 abort** → 故意让 batch 中间一条失败，走 `nf_tables_abort` 的释放，再让成功路径的对象仍被引用，形成一次双向释放。
- **`NETLINK_SOCK_DIAG(4)` 免 cap** → `SOCK_DIAG_BY_FAMILY` 建 socket 不要 `CAP_NET_ADMIN`，可稳定产出大量 `inet_diag_msg` 回包与 skb，是低权限下的通用喷源。
- **`SOCK_DGRAM` 而非 `SOCK_RAW`** → netlink 两种 type 都走 `netlink_sendmsg`，`DGRAM` 只是把目标换成 peer；喷 skb 的尺寸规则完全一致，`RAW` 被 seccomp 拦时可直接替换。

## 工具与脚本模板

- **手搓报文**：用 pwntools 的 `p32/p16` 直接拼头，比 libmnl 更透明；先写 `nlmsg_put` 等价函数，再写 `nla_put`，长度自己按 `NLA_ALIGN` 累加。
    宁可多写十行，也不要让库替你做对齐——漏洞往往就藏在"库对齐了、内核没对齐"的缝隙里。
- **协议号探针**：循环 0–31 调 `socket(AF_NETLINK, SOCK_RAW, proto)`，捕获 `OSError.errno` 区分 `EPROTONOSUPPORT` 与 `EPERM`。
    结果打印成表，一眼能看出题目只放行了哪几个号。
- **`strace -f -e trace=socket,bind,sendmsg,recvmsg`**：对照自己拼的字节与内核回包里的 `nlmsgerr.error`，定位 `-EINVAL` 究竟卡在哪一层。
- **`cat /proc/net/netlink`**：列出每个 netlink socket 的 `sk`、`Eth`、`Pid`、`Groups`、`Rmem`、`Wmem`，确认协议号、残留对象与接收队列是否已堆起来。
- **`ss -a -f netlink`**：比 `/proc` 直观，能看到 socket 状态与是否正卡在 dump 中。
- **`modprobe nlmon && ip link add nlmon0 type nlmon && ip link set nlmon0 up`**：起 `nlmon` 后 `tcpdump -i nlmon0 -xx` 能把内核侧 netlink 报文完整抓下来，是反差的最快手段。
- **`nft --debug=netlink add table ip t`**：直接打印 `nft` 生成的报文文本，可当属性顺序模板抄；`nft monitor` 观察事务的 begin/commit/abort。
- **`pahole -C netlink_sock netlink_callback nlmsghdr vmlinux`**：喷之前必做，拿到尺寸与字段偏移。
- **`bpftrace` 挂 `kprobe:__nla_parse` / `kretprobe:netlink_unicast`**：读内核实际收到的 `len`、`maxtype` 与返回值，验证用户态算法与内核是否一致。
- **`gdb vmlinux -ex "target remote :1234" -ex "b __nla_parse"`**：QEMU 起调试，断在属性解析点看 `head`、`len` 与 `tb` 的清零范围。
- **`ip -details -s link show`**：用官方工具发一遍 `RTM_GETLINK`，`strace -e sendmsg` 抓到的报文就是最可靠的模板，比读头文件快。
- **`seccomp-tools dump ./pwn`**：确认 `socket` 的 family 与 protocol 过滤，别在已被拦死的协议号上耗时间。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `sendmsg` 后 `recvfrom` 一直阻塞 | 头里漏了 `NLM_F_ACK`，内核本就不回包 | `nlmsg_flags` 同时置 `NLM_F_REQUEST` 与 `NLM_F_ACK`，并用 `SO_RCVTIMEO` 兜底 |
| 回包 `nlmsgerr.error = -22` | `nlmsg_len` 与实发字节数不符或未 4 字节对齐 | 发前打印总长，用 `NLMSG_ALIGN` 与 `NLA_ALIGN` 重算一遍 |
| `nla_parse` 返回 0 但 `tb[X]` 是野指针 | `maxtype` 小于数组长度，超出槽位保留栈残留 | 数组长度与 `maxtype + 1` 严格一致，或调用前整体 `memset` |
| 短属性触发内核崩或读到相邻属性 | 未校验 `nla_len >= NLA_HDRLEN`，也没设 typed policy | 解析入口统一 `nla_validate`，业务层不直接信 `nla_len` |
| 喷了很久始终不重叠 | skb 数据段实际落在别的 kmalloc cache | 按 `SKB_DATA_ALIGN(L) + 约 320` 反算 payload 区间，再用 `bpftrace` 核对 `bytes_alloc` |
| `rmmod` 失败或第二次建 socket 就崩 | `netlink_kernel_release` 漏调，注册位未清 | 模块 exit 里配对释放，并检查 `nl_table[unit]` |

验证要点：

- 用 `strace` 确认发出的总字节数等于 `nlmsg_len` 且 `nlmsg_len % 4 == 0`，这一条能排掉大半 `-EINVAL`。
- 越界类结论必须给出 `skb->len`、声明长度与两者差值，并说明多读/多写的字节落在哪个 slab。
- 释放类结论要凑齐"谁分配、谁释放、引用计数怎么走"三件事，缺一件就别写进 exp。
- 在 KASAN 内核下跑一遍，`slab-out-of-bounds` 的 alloc/free 栈能直接指认出错函数，比猜快得多。
- 用户态看到的 `recvfrom` 返回长度要与内核 `nlmsg_len` 对上，对不上说明有截断或越界拷贝。

## 进阶方向

- 自建 netns 与 `rtnl_link_ops`：把"kind 字符串 → 函数表"做成通用派发原语，可复用到 tc、链路类型自定义场景。
- `nlmon` 加模糊测试：用抓到的真实 `ip`/`nft` 报文当种子，对自研解析器做定向 difuzz，比盲发字节命中率高得多。
- `netlink_callback` 的跨系统调用生命周期：把 dump 拆成多段，让对象存活时间覆盖任意操作，是一种通用的"长寿 UAF"载体。
- skb 与 `msg_msg` 的等价性：`sendmsg` 喷出的 skb 数据段在接收队列上稳定存在，可与 `msg_msg` 互换做占位，适应不同内核配置。
- 兼容层：`xt_compat` 的 32/64 位翻译长期是整型溢出温床，把 `size` 与 `next_offset` 的核算读透即可自己造触发条件。
- 内核加固演进：随机化 kmalloc cache、`SLAB_VIRTUAL`、`KMALLOC_SPLIT_VARSIZE` 会打断同 cache 占位假设，复现前先看目标 config。
- eBPF 侧：较新内核的 `BPF_PROG_TYPE_NETFILTER` 与 `bpf_link` 给 nftables 开了另一条可写路径，值得单独一条线。
- nftables 的对象缓存：`nft_rule` 的 expr blob 按 `sizeof(struct nft_expr) + 表达式数据` 分配、内部带 `ops` 指针，长度可控且生命周期长，是比 skb 更耐放的占位物。

## 参考来源

1. man 7 netlink（Linux 手册页，含 `nlmsghdr` 布局与 `EINVAL` 语义）
2. man 7 rtnetlink（`RTM_*` 消息与 `IFLA_*` 属性）
3. Linux 内核文档 networking 章节中的 netlink 与 rtnetlink 说明
4. Linux 内核源码 `net/netlink/af_netlink.c`、`net/core/rtnetlink.c`、`net/netfilter/nfnetlink.c`
5. Linux UAPI 头 `linux/netlink.h`、`linux/rtnetlink.h`、`linux/nfnetlink.h`、`linux/netfilter/nf_tables.h`
6. libmnl 与 libnftnl 项目（Netfilter 官方用户态库，可对照报文构造）
