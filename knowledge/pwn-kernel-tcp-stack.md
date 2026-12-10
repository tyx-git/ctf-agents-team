---
title: "CTF Pwn - 网络栈攻击面：TCP/协议解析与 sk_buff 生命周期"
categories: ["pwn"]
topics:
  - "sk_buff 与分片重组"
  - "套接字选项与队列"
  - "报文解析器的历史缺陷模式"
  - "无连接协议的可达性"
signals:
  - "题目只给一个远程端口，无二进制"
  - "内核版本出现在提示或 banner 里"
  - "需要 root shell 而非仅仅读 flag"
  - "存在自定义协议解析或 UDP 服务"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 网络栈攻击面：TCP/协议解析与 sk_buff 生命周期

> **适用版本**：Linux 4.19–6.12，QEMU 8.x；`sk_buff` 字段顺序、`skb_shared_info` 布局与各 sysctl 默认值随版本变化，偏移需实测
> **最后更新**：2026-12-10
> **覆盖**：网络栈内存模型、可远程触发的缺陷模式、从网络到本地提权的路径、CTF 简化
> **参考**：docs.kernel.org 网络子系统文档索引、netdev 归档、内核 `net/` 源码、NVD、syzkaller

**与既有文章的分工**：本文只讲"包从网卡或回环进入协议栈"这条链上的对象模型与解析缺陷；释放后的跨缓存占位、整页归还与 Dirty Pagetable 见 `pwn-kernel-heap-cross-cache.md`，需要两个线程同时取用同一 skb 的窗口时配合 `pwn-race-condition.md`。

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

**信号一：只给远程端点，拿不到二进制** 题目形态是 `nc host port` 有响应、却不给可下载的 ELF 或 `.ko`；`nmap` 显示单个 UDP/TCP 端口，交互内容由内核协议栈生成。
此时排查方向不是逆向用户态程序，而是版本、协议与队列，所有偏移都只能靠公开源码与实测确定。

**信号二：内核版本出现在提示或 banner** 启动日志里的 `Linux version 5.15.x`、`uname -r` 输出、或靶机 banner 直接给出内核串，是本题最重要的线索。
版本决定可用的 `net/` 修复集与结构体布局；同一漏洞在 5.4 与 6.6 上的触发条件往往不同，先锁定版本再谈 CVE。

**信号三：需要 root shell 而非仅仅读 flag** 题目要求 `id` 为 0、或 flag 位于仅 root 可读的路径，说明目标是完整提权而不是一次 infoleak。
这排除了"读内核内存即可交卷"的简化题，链尾必须落成 cred 覆盖、`modprobe_path` 改写或 ROP 提权中的一种。

**信号四：存在自定义协议解析或 UDP 服务** 抓包能看到固定 magic、显式长度字段、可选的分片标志；UDP 服务对空包也会回错误码。
自定义解析器通常把"长度来自报文、分配来自内核"这一对矛盾暴露得最彻底，是长度类越界的首选入口。

**信号五：靶机内另有可执行入口** 能 ssh 进去、能读 `dmesg`、能 `unshare`，与只能远程发包是两种完全不同的打法。
有本地 shell 就可以自建 netns 自发自收、精确控制分片偏移与队列深度；只有远程端口时，可达性本身成为第一考点。

Triage 决策（按序命中即停）：

1. banner 或日志含内核版本 → 先按版本查 `net/` 相关修复，把范围缩到 ipv4/ipv6/netlink/llc 中的一支。
2. 只能远程发包、无本地 shell → 只考虑单包可达路径（UDP、ICMP echo、TCP 数据段），直接排除 netlink。
3. 有本地 shell 且可读 `dmesg` → 走 qemu 复现加本地 netns 自发自收，优先做可控分片与队列灌满。
4. 协议带长度字段且服务端有自定义解析 → 先做长度/偏移变异，目标是"必崩"而不是"必控"。
5. 上述都不成立 → 题目可能不在网络栈，回到二进制或驱动侧，别在协议上耗时间。

## 核心知识点

### 1. sk_buff 的四指针与同块分配的 shared_info

- `__alloc_skb` 分两步：`kmem_cache_alloc(skbuff_head_cache)` 拿结构体，`kmalloc_reserve` 或 `__alloc_page_frag` 拿线性区；两者不在同一 cache，溢出打穿的是线性区而非结构体。
- `end` 是分配长度而非数据长度，`skb_shinfo(skb)` 固定落在 `head + end`；因此写到 `tail` 之后不远，就已经在改 `nr_frags`、`frag_list`、`destructor_arg`。
- `shared_info` 的 `frags[]`（`page` + `offset` + `size`）与 `frag_list`（skb 链）是内核"二次解引用"的入口，改一个指针就能让内核读写你指定的页。
- `skb_clone` 只复制结构体并共享 `head`，引用计数 `dataref` 记在 `shared_info`；`skb_release_data` 仅在 `dataref` 归零时释放线性区，这是"释放了 skb 但线性区还在"的根源。

```c
struct sk_buff {                 /* 来自 skbuff_head_cache，与数据区分离 */
    struct sk_buff *next, *prev; /* 队列链表节点 */
    unsigned char *head;         /* 线性区分配起点 */
    unsigned char *data;         /* 当前协议头起点 */
    unsigned char *tail;         /* 已写入数据末尾 */
    unsigned char *end;          /* 线性区末尾；shared_info 从此处开始 */
    ...
};
/* skb_shinfo(skb) == (struct skb_shared_info *)(skb->head + skb->end) */
```

失败分支：若溢出长度只到 `end` 之前，`nr_frags` 与 `frag_list` 仍为 0，越界写没有任何可观察效果；必须用 `pahole` 在目标 vmlinux 上算准 `end + offsetof(struct skb_shared_info, frags)` 再定偏移。

### 2. 分片队列：ip_defrag 与 TCP out_of_order_queue

- IPv4 重组：`ip_defrag` 按（saddr, daddr, id, protocol）找 `fqdir` 里的队列，`ip_frag_queue` 把片挂进 `fragments`，首末片齐且字节数吻合才走 `ip_frag_reasm`。
- 每个 netns 的队列总量受 `ipfrag_high_thresh`、`ipfrag_low_thresh` 与 `ipfrag_time` 控制；超阈值时新到的片被直接 `kfree_skb`，队列不会无限增长。
- TCP 乱序：`tcp_data_queue` 遇缺口把段放进 `tp->out_of_order_queue`（`rb_root`，节点嵌在 `skb->rbnode`），按 seq 排序；`tcp_prune_ofo_queue` 在 `sk_rmem_alloc` 逼近 `sk_rcvbuf` 时清理。
- `tcp_collapse` 把乱序段字节拷进新 skb 再释放原 skb，属"拷贝 + 替换"路径；而队列持有的是 skb 引用（多为 clone），共享 `head` 与 `dataref`，所以 UAF 形态通常是"最后一个引用被提前归还"或"共享区被误 free"，不是队列节点本身。

```c
struct inet_frag_queue {         /* 每个 netns 一个 fqdir，队列按四元组哈希 */
    struct rhash_head node;      /* 挂进 fqdir->rhashtable */
    struct sk_buff *fragments;   /* 已到分片链，按偏移插入 */
    int len;                     /* 重组所需总字节数 */
    u8 last_in;                  /* 首片/末片到齐标记 */
    ...
};
```

失败分支：若 `ipfrag_high_thresh` 过小导致新片全被丢，队列根本不增长；先读 `/proc/sys/net/ipv4/ipfrag_high_thresh` 调大，或改走 TCP 乱序队列（它受 `sk_rcvbuf` 而非该阈值限制）。

### 3. sk_buff_head、接收队列与 SO_RCVBUF 记账

- `skb_queue_tail` / `__skb_dequeue` 只用 skb 自带的 `next/prev`，不额外分配节点；所以队列里的地址就是 `struct sk_buff` 地址，`qlen` 与链长不一致即是被改坏的强信号。
- `SO_RCVBUF` 在 `sock_setsockopt` 里被放大后写入 `sk_rcvbuf`（常见为 `val * 2`），上限是 `net.core.rmem_max`，下限是 `SOCK_MIN_RCVBUF`；设置后 `sk_userlocks` 会锁住，自动调优不再改它。
- 记账：`skb_set_owner_r` 把 `skb->truesize` 累加进 `sk_rmem_alloc`，`sock_queue_rcv_skb` 发现超 `sk_rcvbuf` 就走 drop；这就是"灌队列"的边界。
- groom 思路：先用目标尺寸的包把队列灌到接近 `sk_rcvbuf`，再触发释放，让同尺寸对象按 LIFO 占回；`truesize` 与 `skb->len` 不是一个数，估算必须用前者。

```c
struct sk_buff_head {            /* 哨兵头，双向循环链表 */
    struct sk_buff *next, *prev;
    __u32 qlen;                  /* O(1) 长度，出队时同步维护 */
    spinlock_t lock;
};
/* struct sock 内：sk_receive_queue、sk_error_queue、sk_write_queue */
/* 入队即 skb_set_owner_r：truesize 计入 sk_rmem_alloc，超 sk_rcvbuf 丢弃 */
```

失败分支：`setsockopt(SO_RCVBUF)` 返回 0 不代表生效，可能被 `rmem_max` 截断；用 `getsockopt` 回读并对照 `/proc/sys/net/core/rmem_max`，否则队列容量估算全错。

### 4. 解析器缺陷模式：长度、上限常量与分配失败

- 三个固定套路：长度字段与真实分配不符、`memcpy` 目标 size 取自报文、分配失败后仍继续写；CTF 自定义协议题多半是第一种的变体。
- TCP options 区长度由报文 `doff` 决定（`doff * 4`，最小 20），解析器只保证落在 `th + doff * 4` 内；把 `doff` 写大、options 填满，是最容易命中的 fuzz 面。
- `ip_options` 的 `MAX_IPOPTLEN` 为 40，`ip_options_get` 按 `optlen` 分配并拷贝用户选项；历史缺陷集中在 `optlen` 与 `sizeof(struct ip_options)` 的换算，以及 `ip_options_compile` 的偏移计算。
- `sock_kmalloc` 受 `net.core.optmem_max` 限制，失败返回 NULL；"失败后仍继续写"在补丁里常表现为漏掉一个 `if (!opt) goto drop`。
- `pskb_may_pull` / `skb_header_pointer` 失败即 drop 是正确写法；审题时反过来看，哪个 `goto drop` 被条件绕过，那里就是可利用点。

```c
n = ntohs(hdr->alloc_len);
buf = kmalloc(n, GFP_ATOMIC);
if (!buf) return -ENOMEM;              /* 正确写法；缺陷版会继续往下 */
memcpy(buf, hdr->payload, ntohs(hdr->copy_len));
/* 模式 B：上限常量写死，报文却可声明更长 */
#define MAX_TCP_OPTION_SPACE 40        /* tcp_options 硬上限 */
#define MAX_IPOPTLEN 40                /* ip_options 硬上限 */
```

失败分支：若目标在 `pskb_may_pull` 失败处一律 drop，长度字段根本到不了拷贝点；此时改打"分片重组后再解析"，让第二片绕过首片检查。

### 5. 无连接协议的可达性：UDP/ICMP/LLC/netlink

- UDP 最省事：无握手，一个 `sendto` 直达 `udp_rcv` → `__udp4_lib_rcv` → 按 dport 查 socket；源地址可伪造，适合"只有远程端口"的题。
- ICMP：`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` 受 `net.ipv4.ping_group_range` 约束，`SOCK_RAW` 则需 `CAP_NET_RAW`；echo 请求会走 `icmp_rcv`，可攻击面比 UDP 窄。
- LLC：`socket(AF_LLC, ...)` 在 `llc_ui_create` 里查 `ns_capable`，需 `CAP_NET_RAW`；无特权容器基本不可达，除非能建 userns。
- netlink：无连接、`sendmsg` 即投递，但只在本机进程间可达，远程包打不进来；它是本地原语，不是远程入口，CTF 里常被误当网络攻击面。
- 可达性排序（远程）：UDP > ICMP echo > TCP 数据段（需握手或伪造序列号）> LLC/AF_PACKET（需 cap）；先把题目端口映射到这张表，再决定打哪层。

```c
#define NLMSG_OK(nlh, len) \
    ((len) >= (int)sizeof(struct nlmsghdr) && \
     (nlh)->nlmsg_len >= sizeof(struct nlmsghdr) && \
     (nlh)->nlmsg_len <= (len))
/* 遍历：for (; NLMSG_OK(nlh, len); nlh = NLMSG_NEXT(nlh, len)) */
/* 漏掉 NLMSG_OK、或用未校验的 nlmsg_len 做下标，是 netlink 越界的老来源 */
```

失败分支：`sendmsg` 到 netlink 返回 `-EPERM`（如 `NETLINK_ROUTE` 需要 `CAP_NET_ADMIN`）时换 `NETLINK_USERSOCK`；若题目仅暴露远程端口，直接排除 netlink，别在上面耗时间。

### 6. 从网络到 root：capability、netns 与闭环复现

- 权限分层：`AF_PACKET` / `SOCK_RAW` 要 `CAP_NET_RAW`；`unshare(CLONE_NEWNET)` 要当前 userns 的 `CAP_SYS_ADMIN`，`unshare -Urn` 则依赖 unprivileged userns 未被禁用；`nftables` / `tc` 改包要 `CAP_NET_ADMIN`。
- 本地复现优先：`unshare -Urn` 加 `ip link set lo up`，`sendto` 到 127.0.0.1 就能走完整收包路径，且能精确控制片偏移、队列深度与时序。
- 远程只有端口时：宿主侧用 `tc` 的 `mirred` / `pedit` 或 `nft` 改包再转发进 guest，或在 guest 内起用户态代理把畸形包原样转给目标端口。
- 触发后先读 `dmesg`：KASAN 报告直接给出 cache 名、越界字节数与方向，比盲喷快一个数量级；无 KASAN 时看 `RIP` 与寄存器指向的地址属于哪个对象。
- 提权收尾：确认 `SMEP/SMAP`、`CONFIG_STATIC_USERMODEHELPER`、`modprobe_path` 是否可写；内核栈题常走 `commit_creds(prepare_kernel_cred(0))` 的 ROP，数据-only 则改 `modprobe_path` 或 `core_pattern`。

```bash
qemu-system-x86_64 -m 512 -kernel bzImage -initrd initramfs.cpio.gz \
  -append "console=ttyS0 nokaslr" -nographic \
  -netdev user,id=n0 -device e1000,netdev=n0
unshare -Urn sh -c 'ip link set lo up; python3 poc.py'   # 能 unshare 就自建 netns 自发自收
dmesg | tail -40        # 先看 KASAN/oops 栈，确认踩的是哪个对象
```

失败分支：`unshare -Urn` 报 `Operation not permitted` 说明 userns 被禁；退回复用题目进程所在的 netns，或改由宿主侧 `tc` 注入，别在容器里反复试。

## 攻击链与解题流程

### Step 1：判可达性与入口层
**目的**：确定包能从哪进来（UDP/ICMP/TCP/本地 netlink），以及是否需要先拿本地 shell。
**命令**：`nmap -sU -p- <host>`；`nc -u <host> <port>`；有 shell 时 `ss -lunpt`、`cat /proc/net/udp`。
**失败分支**：UDP 全 drop 而 TCP 有响应 → 改打 TCP 段；两者都不可达 → 题目走本地原语，转 Step 2 的 shell 路线。

### Step 2：锁定版本与子系统
**目的**：把"内核版本 + 可疑子系统"钉死，缩小到具体函数。
**命令**：`uname -r`；`zcat /proc/config.gz | grep -E "KASAN|USER_NS|NETFILTER"`；对照 `net/` 目录与 NVD 条目。
**失败分支**：无 `config.gz` 且无 dmesg 权限时，用 banner 版本加公开利用的适配范围反推，结论标注"需实测"。

### Step 3：构造最小触发包
**目的**：用最少的字段命中缺陷点（长度、分片偏移、队列深度），先求"必崩"。
**命令**：Python `sendto` 或 scapy 构包，固定五元组后逐字段变异；分片用 `frag` 偏移与 `MF` 标志控制。
**失败分支**：变异全不崩 → 缺陷在重组后或队列满时，改为先灌队列再发畸形片。

### Step 4：从崩溃到原语
**目的**：把 KASAN/oops 的越界报告翻译成"哪个对象、往哪个方向、可控多少字节"。
**命令**：`dmesg | grep -A30 KASAN`；`pahole -C sk_buff vmlinux`；gdb 里 `x/40gx <obj>`。
**失败分支**：越界落在只读区或 padding → 换偏移；只能读不能写 → 先转 infoleak 泄基址。

### Step 5：提权与验证
**目的**：把原语落成 root（改 cred、`modprobe_path` 或 ROP），并验证不是"只读了 flag"。
**命令**：`id`；`grep Cap /proc/self/status`；写 `/tmp/x` 后触发 `modprobe`，确认执行者 uid。
**失败分支**：SMEP/SMAP 挡住用户页执行 → 走纯 ROP 或数据-only；`STATIC_USERMODEHELPER` 置位 → 放弃 `modprobe_path`，改 cred 覆盖。

## 常见变体与绕过

- **只有 UDP 可达**：TCP 被防火墙丢、ICMP 被禁，缺陷只在 `udp_rcv` 路径；payload 控制在单包内，别依赖分片。
- **MTU 与分片被中间设备重组**：路径 MTU 发现关闭时大包被丢，分片到不了目标；改用小片加显式偏移，或直接在 guest 内注入。
- **GSO/TSO 重切**：`skb_gso_segment` 按 MTU 把大 skb 重切，线性区与 `frag_list` 结构和你构的不一样；先 `ethtool -K eth0 gso off tso off` 再复现。
- **KASAN/HARDENED_USERCOPY 改变布局**：KASAN 给对象加 redzone，尺寸与 cache 全变；先确认 `CONFIG_KASAN`，别拿生产偏移套调试内核。
- **容器缺 CAP_NET_RAW**：`AF_PACKET` 与 raw socket 直接 `-EPERM`，只能走 UDP 加已开放端口，或利用题目进程自身的 cap。
- **`sk_rcvbuf` 被 sysctl 压小**：队列灌不满就丢包，groom 失效；先用 `getsockopt` 回读，再用 `setsockopt` 抬到 `rmem_max` 以内。

## 工具与脚本模板

**UDP 构包与 rcvbuf 回读**：先在本地自发自收，确认解析路径可达，再换成目标地址；`SO_RCVBUF` 必须回读，否则 `rmem_max` 的截断会让队列容量估算失真。

    import socket, struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    print("rcvbuf =", s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
    pkt = struct.pack(">HH", 0x1337, 0x0040) + b"A" * 16   # magic + 声明长度
    s.sendto(pkt, ("127.0.0.1", 9999))                     # 目标端口按题目替换

**观测分配与阈值**：`@sz` 按 `__alloc_skb` 的 size 参数分桶，能直接看出目标包的尺寸落点；三个 sysctl 决定分片与队列的边界，复现前先读一遍。

    bpftrace -e 'kprobe:__alloc_skb { @sz[arg1] = count(); }'   # arg1 = size
    cat /proc/sys/net/core/rmem_max /proc/sys/net/ipv4/ipfrag_high_thresh
    dmesg -w | grep -E "KASAN|BUG:|RIP:"        # 触发时实时看调用栈

**QEMU 加 gdb 断点**：`-s -S` 让 guest 停在第一条指令，断在 `ip_frag_queue` 或 `tcp_data_queue` 上，可直接观察入队前后的 skb 指针与 `dataref`。

    qemu-system-x86_64 -m 512 -kernel bzImage -initrd init.cpio.gz \
      -append "console=ttyS0 nokaslr" -nographic -s -S \
      -netdev user,id=n0 -device e1000,netdev=n0
    gdb-multiarch vmlinux -ex "target remote :1234" -ex "b ip_frag_queue" -ex c

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `sk_buff` 结构体当溢出目标 | 越界写后结构体完好，程序照跑 | 溢出打穿的是 `skb->head` 线性区与 `shared_info`，结构体在另一个 cache |
| 用 `skb->len` 估算 `sk_rmem_alloc` | 队列容量算少一半以上，groom 失准 | 记账用 `truesize`，它包含结构体与对齐开销 |
| 认为 clone 会复制数据 | 改了 clone 的 `data` 却影响原 skb | clone 共享 `head`，要独立副本得 `pskb_expand_head` 或 `skb_copy` |
| 远程打 netlink | 包根本没到内核 netlink 层 | netlink 只在本机进程间可达，远程题直接排除 |
| 在 KASAN 内核上量偏移 | 喷错 cache，永不重叠 | KASAN 放大对象并加 redzone，偏移必须在目标内核上实测 |
| 忽略 `ipfrag_high_thresh` | 分片发出去没进队列 | 超阈值的新片被丢弃，先调大阈值或换 TCP 乱序队列 |

## 进阶方向

- `shared_info` 的 `destructor_arg` 与 `uarg`：`skb_zcopy` 与 `MSG_ZEROCOPY` 路径上的回调指针，改写即可换一次可控的 `callback` 调用。
- `skb_segment` 与 `skb_gso_segment`：GSO 拆分时对 `nr_frags` 的重算，是"以包造包"的原语来源，值得单独构包验证。
- netfilter：`nft_payload` 与 `nft_byteorder` 对 skb 的读写，以及 conntrack 重组与 `ip_defrag` 的交互，常绕开普通协议路径的校验。
- 冷门协议族：`AF_LLC`、`AF_ECONET`、`AF_X25` 少人审，`llc_ui_recvmsg` 一类路径的边界检查经常缺失。
- syzkaller 语料：从 `syz repro` 直接拿最小触发串，比从补丁倒推快；重点看 netlink、ipv6、batman 的 crash 归档。

## 参考来源

1. Kernel 网络子系统文档索引 — https://docs.kernel.org/networking/ — 访问于 2026-12-10
2. netdev 邮件列表归档 — https://lore.kernel.org/netdev/ — 访问于 2026-12-10
3. Linux 内核源码 net/ 目录 — https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net — 访问于 2026-12-10
4. NVD 漏洞数据库 — https://nvd.nist.gov/ — 访问于 2026-12-10
5. syzkaller 仓库 — https://github.com/google/syzkaller — 访问于 2026-12-10
6. man 7 tcp — https://man7.org/linux/man-pages/man7/tcp.7.html — 访问于 2026-12-10
