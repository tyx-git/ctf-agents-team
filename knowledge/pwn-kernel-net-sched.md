---
title: "CTF Pwn - 流量控制 qdisc：分类器、过滤器与 skb 队列对象"
categories: ["pwn"]
topics:
  - "tc qdisc/class/filter 的 rtnetlink 消息结构"
  - "fq_codel/netem/htb 的 skb 队列与 enqueue/dequeue 回调"
  - "u32/bpf 过滤器的 offset 越界与 mask 校验"
  - "qdisc 对象的引用计数与 UAF 原语"
signals:
  - "进程对 NETLINK_ROUTE 发 RTM_NEWQDISC/RTM_NEWTFILTER，或 strace 里出现 tc 的 0x24/0x2c 消息号"
  - "dmesg 或 slabinfo 出现 fq_codel_sched_data、netem_sched_data、tcf_proto、u32_filter 等名字"
  - "内核 5.x–6.x 且 /proc/net/psched 可读、网络命名空间可 unshare"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 流量控制 qdisc：分类器、过滤器与 skb 队列对象

> **适用版本**：Linux 5.4–6.12（`Qdisc` 首字段顺序、`fq_codel` 与 `netem` 的私有字段、`TCA_*` 属性号都随版本漂移，6.x 新增 slot/chain 相关属性）；QEMU 8.x + 自编译内核
> **最后更新**：2026-12-10
> **覆盖**：tcmsg 与嵌套属性布局、Qdisc_ops 与生命周期、fq_codel/netem/htb 私有结构、tcf_proto 与 u32/bpf/flower、属性校验缺陷、引用计数与 UAF 收尾
> **参考**：man 8 tc、man 7 rtnetlink、Linux 内核 net/sched 代码与文档、iproute2 的 tc-u32 手册、netem 手册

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

**判读一：题目给了 `tc` 相关二进制、或一段成形的 netlink 报文** → 漏洞面在 `net/sched`，不在 socket 协议栈本身，先按 qdisc 路线走。
**判读二：能拿到目标 netns 的 `CAP_NET_ADMIN`** → qdisc/class/filter 三条写路径全开，这是整条链的前提，拿不到就只剩 dumpit。
**判读三：`/proc/net/psched` 可读** → 内核版本与 psched tick 换算可见，netem 的时间参数才有可算的基准。
**判读四：`ip link add veth` 能成功** → 有真实 netdev，`dev_queue_xmit` 才会走到 `enqueue`，否则只能打配置路径。
**判读五：`tc qdisc show` 里是 `noqueue`/`noop`** → 该设备默认无队列，必须自己挂一个真 qdisc 才能触发 tx 侧。
**判读六：`lsmod` 里有非标准 `sch_*`/`cls_*`** → 大概率是对着自定义 qdisc/classifier 出题，直接读模块的 `priv_size`、`init`、`change` 比逆通用代码快。

逐条信号的下一步：

- 看到 `strace -e sendmsg` 里某个报文第 3–4 字节是 `0x24 0x00`，说明在发 `RTM_NEWQDISC(36)`，下一步查 `TCA_KIND` 与 `TCA_OPTIONS` 的内容。
- 看到第 3–4 字节是 `0x2c 0x00`，说明在发 `RTM_NEWTFILTER(44)`，下一步查 `tcm_info` 高 16 位 `prio` 与低 16 位 `protocol`。
- 看到 dmesg 或 `/proc/slabinfo` 里出现 `fq_codel_sched_data`，说明设备已挂 fq_codel，下一步按 `flows_cnt * sizeof(flow)` 估算堆块落点。
- 看到 `netem_sched_data`，下一步核对内部时间 FIFO 的长度（历史版本 `sch->q.qlen`、新版 `t_len`）与 `delay_dist` 的 `s16` 表长度是否与 `size` 一致。
- 看到 `tcf_proto` 或 `u32_knode` 字样，说明过滤器已建立，`tp->root` 与 knode 的 `ht_up` 是悬垂引用的高发点。
- 看到 KASAN 的 `slab-out-of-bounds in u32_change`，说明属性长度校验缺失，直接从 `TCA_U32_SEL` 的 `nla_len` 做减法。
- 看到 `qdisc_tree_reduce_backlog` 的告警打印，说明 parent/child 计数不一致，通常是 graft 时漏掉了 `qlen_notify`。

## 核心知识点

六节按"报文怎么拼 → 对象怎么生 → 私有结构长什么样 → 过滤器怎么匹配 → 校验缺在哪 → 怎么变成原语"排；对着补丁 diff 按这个顺序读，定位最快。

### 1. netlink 面：tcmsg 与 TCA_* 嵌套属性

- `struct tcmsg` 20 字节：`tcm_family`（u8，通常 `AF_UNSPEC`）、`tcm__pad1`、`tcm_ifindex`（int，目标 netdev 的 ifindex）、`tcm_handle`（u32，本对象句柄）、`tcm_parent`（u32，父句柄）、`tcm_info`（u32，仅 filter 用）。
- 句柄编码：`TC_H_MAKE(maj, min)`，`TC_H_MAJ(h) = h & 0xFFFF0000`，`TC_H_MIN(h) = h & 0x0000FFFF`；`TC_H_ROOT = 0xFFFFFFFF`、`TC_H_INGRESS = 0xFFFFFFF1`、`TC_H_CLSACT` 是 `ingress` 的别名语义。
- qdisc 句柄形如 `1:0`（`maj=1, min=0`），class 形如 `1:1`；`parent` 填 `TC_H_ROOT` 挂根，填 `1:1` 挂在某 class 的叶子上。
- filter 的 `tcm_info` 高 16 位是 `prio`、低 16 位是 `protocol`（网络序，`htons(ETH_P_ALL)=0x0003`、`htons(ETH_P_IP)=0x0800`），`TC_H_MAKE(prio << 16, protocol)` 是标准写法。
- 消息号：`RTM_NEWQDISC=36`、`RTM_DELQDISC=37`、`RTM_GETQDISC=38`、`RTM_NEWTCLASS=40`、`RTM_DELTCLASS=41`、`RTM_NEWTFILTER=44`、`RTM_DELTFILTER=45`、`RTM_GETTFILTER=46`。
- 公共属性：`TCA_KIND(1)` 是 NUL 结尾字符串（`"fq_codel"`/`"netem"`/`"htb"`/`"u32"`/`"bpf"`/`"flower"`），`TCA_OPTIONS(2)` 是**按 kind 私有的裸结构加内嵌属性**，另有 `TCA_CHAIN`、`TCA_STAB`、`TCA_INGRESS_BLOCK`/`TCA_EGRESS_BLOCK`。
- `TCA_OPTIONS` 有两种写法并存：老 qdisc（`netem`、`htb`）把 `struct tc_netem_qopt`/`tc_htb_opt` 直接放在属性体开头，后面再跟 `TCA_NETEM_*` 子属性；新代码统一走 `nla_parse_nested`，于是"同一个属性里既有定长头又有嵌套链"是解析错位的第一来源。
- 标志：`NLM_F_REQUEST(0x01)` 必置，创建用 `NLM_F_CREATE(0x400) | NLM_F_EXCL(0x200)`，替换用 `NLM_F_CREATE | NLM_F_REPLACE(0x100)`，要回执加 `NLM_F_ACK(0x04)`。
- ACK 是一条 `NLMSG_ERROR(2)`，`nlmsgerr.error == 0` 才算成功；失败回负 errno（`-EINVAL`/`-ENOENT`/`-EEXIST`/`-EOPNOTSUPP`），可以用 `struct nlmsgerr` 里的原请求头核对是哪一条被拒。
- `-EOPNOTSUPP` 多半是 `TCA_KIND` 在 `qdisc_lookup_ops`/`tcf_proto_lookup_ops` 里查不到（模块未加载或拼错字符串），`-ENOENT` 是 `parent` 句柄在当前 qdisc 树上定位失败。
- 权限边界：`NETLINK_ROUTE` 的写操作要目标 netns 的 `CAP_NET_ADMIN`，容器里靠 `unshare(CLONE_NEWUSER | CLONE_NEWNET)` 自取；部分读操作（`RTM_GETQDISC` 的 dumpit）在不同版本也做了 `ns_capable` 检查。
- 版本差异：`6.x` 增加了 chain/block 相关属性与 `tcm_block_index` 语义，跨版本抄 `tc` 报文时按目标内核 UAPI 头重算属性号，别硬编码。
- `NLA_F_NESTED(0x8000)` 很多内核解析器根本不检查，用户态 `tc` 会置位、手搓报文置不置都能进同一条路径，这本身就是可测点。
- 属性层的两个总开关：`nla_len < NLA_HDRLEN` 时 `nla_len()` 的 u16 减法回绕成 65532 以上；`type > maxtype` 在 strict 策略下报 `-EINVAL`、在 liberal 策略下静默跳过。
- 报文骨架最短是 16 字节空头，`nlmsg_len` 必须等于实发字节数且 4 字节对齐；`NLMSG_ALIGN`/`NLA_ALIGN` 自己算，别信库替你补对齐。
- `tcm_ifindex` 是 netns 内的局部编号：`unshare` 之后要用 `if_nametoindex()` 重新取，否则同一个数字会操作到宿主 netns 的另一台设备。
- `RTM_NEWQDISC` 同时承担"新建"与"改参数"：不带 `TCA_KIND` 时走 `qdisc_lookup` 按 handle 找现有对象，这条路径不会重新 `qdisc_create`，而是对旧对象再调一次 `change()`。
- `TCA_OPTIONS` 缺失时内核走默认值分支；手搓报文时直接省掉这个属性，比给一个长度为 0 的属性更安全（0 长度正好落在 `nla_len < 4` 的回绕边界上）。
- `RTM_GETQDISC` 带 `NLM_F_DUMP` 会按 `tcm_ifindex`/`tcm_handle` 过滤后回多段 `NLM_F_MULTI`，最后一条是 `NLMSG_DONE(3)`；只收一包就判结束是最常见的漏数据原因。

### 2. qdisc 对象：Qdisc_ops 与生命周期

- `struct Qdisc` 最前面是两个回调 `enqueue`/`dequeue`（早期版本顺序相反，按目标内核的 BTF 或 `pahole` 核对），后面依次是 `flags`、`limit`、`ops`、`stab`、`hash`、`handle`、`parent`、`dev_queue`、`refcnt` 与统计字段。
- `struct Qdisc_ops`：`next`、`cl_ops`（只有 classful qdisc 才有）、`id[IFNAMSIZ=16]`、`priv_size`、`enqueue`、`dequeue`、`peek`、`init`、`reset`、`destroy`、`change`、`attach`、`dump`、`owner`。
- `qdisc_alloc(dev_queue, ops, extack)`：整块大小是 `sizeof(struct Qdisc) + ops->priv_size`（旧版本按 `QDISC_ALIGN` 的 64 字节粒度对齐）；`qdisc_priv(q)` 直接返回尾部的柔性数组 `&q->privdata`，所以私有区紧贴对象头、按缓存行对齐。
- `priv_size` 是编译期常量：`sizeof(struct fq_codel_sched_data)`、`sizeof(struct netem_sched_data)`、`sizeof(struct htb_sched)`；私有区与 `Qdisc` 同块分配，不存在"第二个对象"，喷之前按对齐后的整块尺寸算 cache。
- 发送路径：`dev_queue_xmit` → `__dev_queue_xmit` 取 `txq->qdisc` → `q->enqueue(skb, q, &to_free)`；成功后 `__qdisc_run(q)` 循环 `dequeue`，直到 `qdisc_restart` 返回 false 或配额 `weight_p` 耗尽。
- 无队列设备用 `noqueue_qdisc`（`TCQ_F_BUILTIN | TCQ_F_NOLOCK`），`lo` 默认就是它；要打 tx 侧路径必须先 `tc qdisc add dev lo root ...`，否则 `enqueue` 永远不被调用。
- 标志位（6.x 的取值）：`TCQ_F_BUILTIN(1)`、`TCQ_F_INGRESS(2)`、`TCQ_F_CAN_BYPASS(4)`、`TCQ_F_MQROOT(8)`、`TCQ_F_ONETXQUEUE(0x10)`、`TCQ_F_CPUSTATS(0x20)`、`TCQ_F_NOPARENT(0x40)`、`TCQ_F_INVISIBLE(0x80)`、`TCQ_F_NOLOCK(0x100)`、`TCQ_F_OFFLOADED(0x200)`、`TCQ_F_DEQUEUE_DROPS(0x400)`、`TCQ_F_WARN_NONWC(1 << 16)`；5.x 的编号整体更小，跨版本务必按目标头文件核对。
- `TCQ_F_INVISIBLE` 让 qdisc 不出现在 `tc qdisc show` 且 `qdisc_lookup` 搜不到，但对象仍在 `dev->qdisc` 或某个 class 的 `leaf.q` 上；只按枚举找对象会漏掉它们。
- 根替换：`RTM_NEWQDISC` 带 `parent=TC_H_ROOT` → `qdisc_graft()`，先 `dev_graft_qdisc` 换指针，再 `qdisc_put(old)`；旧对象 `refcount_t` 减一，归零才走 `qdisc_destroy` → `ops->destroy` → 释放（RCU 版本还要等一个 grace period）。
- 引用计数的每一笔都要数清：`qdisc_create_dflt`、`qdisc_lookup` 后的 `qdisc_refcount_inc`、`TC_H_INGRESS` 的 ingress qdisc、`clsact`、class 的 `leaf.q`；`TCQ_F_BUILTIN` 的对象（`noop_qdisc`/`noqueue_qdisc`）在 inc/dec 里被直接跳过，伪造对象时这个标志会改变生命周期。
- `qdisc_tree_reduce_backlog(q, n, len)` 把 `q->q.qlen` 与 backlog 统计往回减，并沿 `q->parent` 向上调 `cops->qlen_notify`；父句柄已换人时打印 `qdisc_tree_reduce_backlog on ... with parent`，这条 dmesg 是计数错乱的直接证据。
- `sch->q.qlen` 与私有区自有计数（fq_codel 的 `backlogs[]`、netem 内部 FIFO 的 `sch->q.qlen`/新版 `t_len`、htb 的 class 统计）必须同步；只改一处，`dequeue` 就会在空队列上取到已释放的 skb。
- 生命周期错位三处最常见：`change()` 里 `qdisc_put(cl->leaf.q)` 之后没换新指针、`reset()` 与 `destroy()` 重复释放私有区、`graft` 回滚时只换指针不改计数。
- `qdisc_create` 的链路是 `tc_modify_qdisc` → `qdisc_create(dev, txq, handle, tca, &err)` → `qdisc_alloc` → `ops->init(sch, tca[TCA_OPTIONS], extack)`；`init` 失败只 `qdisc_put` 回收本块，私有区里已经挂出去的指针不会自动拆。
- `qdisc_lookup` 只按 `TC_H_MAJ(handle)` 找，`qdisc_lookup_rcu` 给 RCU 读侧用；`tc qdisc change` 复用现有对象，`tc qdisc replace` 才走 graft，两者对 `refcnt` 的影响完全不同。
- `dev_graft_qdisc(dev_queue, new)` 返回旧 qdisc，由调用方 `qdisc_put`；`ingress` 与 `clsact` 挂在 `dev->miniq_ingress` 而不是 `dev->qdisc`，枚举时要单独取。
- `qdisc_reset` 只清队列不释放对象，`qdisc_purge_queue` 才逐个 `kfree_skb`；`dev_deactivate` 会先 reset 再 graft，少了这一步就是"skb 仍指向已释放 qdisc"。
- 统计字段：`TCQ_F_CPUSTATS` 下 `bstats` 是 per-cpu 的 `gnet_stats_basic_cpu`，`qdisc_tree_reduce_backlog` 只碰 `q->q.qlen` 与聚合后的字节数，per-cpu 版本要靠 `qdisc_qstats_backlog_dec` 同步。

### 3. 具体实现：fq_codel、netem、htb

- `fq_codel_sched_data`：`struct fq_codel_flow {struct sk_buff *head; struct sk_buff *tail; struct list_head flowchain; struct codel_vars cvars;}`；`flows` 由 `kvcalloc(flows_cnt, sizeof(struct fq_codel_flow))` 分配，`backlogs` 是 `kcalloc(flows_cnt, sizeof(u32))`。
- `flows_cnt` 默认 `1024`、上限 `65536 (0x10000)`；`65536` 个 flow 约 2MB，走 vmalloc 而不是 slab，这决定了"喷"与"占位"要用不同的手段。
- `fq_codel_change` 解析 `TCA_FQ_CODEL_LIMIT/TARGET/INTERVAL/QUANTUM/ECN/FLOWS/DROP_BATCH_SIZE/MEMORY_LIMIT/CE_THRESHOLD`；`limit` 默认 `10240`，`quantum` 默认取 `psched_mtu(dev)`（常见 `1514`），`quantum` 为 0 时 codel 的预算判断退化，出队与丢包节奏都和配置对不上。
- flow 选择：`fq_codel_hash(rnd, skb)` 用 `skb_get_hash_perturb` 加 `reciprocal_scale` 压到 `flows_cnt`，命中已有 flow 就链到尾部，`backlogs[flow] += qdisc_pkt_len(skb)`。
- `fq_codel_dequeue` 走 `codel_dequeue`，`cvars` 记录 `first_above_time` 与 `drop_next`；`fq_codel_drop` 在 `q->q.qlen >= limit` 时挑 backlog 最大的 flow 丢包，`drop_batch_size` 控制一次丢几个。
- `netem_sched_data`：内部时间 FIFO 是 `tfifo_*` 系列函数操作的那条队列（历史版本为 `struct qdisc_skb_head q`，新版本用 `t_head`/`t_tail` 表示线性段），排序靠 `struct rb_root t_root`；另有 `struct disttable *delay_dist` 与 `*clg_dist`、`clockid_t clockid`、`psched_tdiff_t latency`/`jitter`、`u32 limit`、`gap`、`duplicate`、`loss`、`corrupt`、`reorder`。
- `netem_change` 先按 `struct tc_netem_qopt`（`latency`/`limit`/`loss`/`gap`/`duplicate`/`jitter` 六个 `__u32`）读公共头，再解析 `TCA_NETEM_CORR`、`TCA_NETEM_DELAY_DIST`、`TCA_NETEM_JITTER64`、`TCA_NETEM_LATENCY64`、`TCA_NETEM_SLOT` 等扩展属性。
- 时间单位：`tc_netem_qopt.latency` 是 psched tick 数，`TCA_NETEM_LATENCY64` 是纳秒 `s64`；换算依赖 `PSCHED_TICKS2NS()` 与 `/proc/net/psched` 暴露的 `psched_tick_ns`、`psched_clock_scale`，tick 当 ns 用会差几个数量级。
- `delay_dist` 是 `struct disttable {u32 size; s16 table[];}`，`size` 来自 `TCA_NETEM_DELAY_DIST` 的属性长度除 2；`size` 与 `table[]` 不匹配、或 `size` 为 0 时，`get_dist_table` 的取模就落在 0 上。
- `netem_enqueue` 顺序是 `corrupt` → `loss`（随机表）→ `duplicate` → `reorder`，最后按 `t_root` 与内部 FIFO 入队；`limit` 比较的是内部 FIFO 长度（历史版本 `sch->q.qlen`、新版本 `t_len`），与 `t_root` 里节点数不同步就会一边涨一边不动。
- `htb_sched`：`struct htb_class` 的 `leaf.q` 指向该 class 的叶 qdisc，`children[]` 是 `struct htb_class **` 数组（`HTB_MAXDEPTH = 8`），`inner`/`level`/`parent` 描述树形与层级。
- `htb_change_class` 解析 `TCA_HTB_PARMS`（`struct tc_htb_opt`：`rate`/`ceil` 的 `tc_ratespec` 加 `buffer`/`cbuffer`/`quantum`/`level`/`prio`）与 `TCA_HTB_RATE64`/`TCA_HTB_CEIL64`；`qdisc_create_dflt` 失败时 `cl->leaf.q` 被赋 `&noop_qdisc`。
- `htb_destroy_class` 显式 `qdisc_put(cl->leaf.q)`；若叶 qdisc 在 `change` 里被换成用户挂的对象，`refcnt` 归零的时机就与树删除顺序强相关。
- 同类入口还有 `qfq`/`sfq`/`prio`/`mq`/`fq`：私有区里各自维护 skb 链表或桶，`change` 时对 `limit`/`quantum`/`bands` 的解析逻辑类似，题目常塞自定义 qdisc 进 `TCA_KIND` 做派发。
- 自定义 qdisc 的 `priv_size` 写小、`init` 里却按更大结构写字段，是 qdisc 类题最直白的堆溢出；反过来 `priv_size` 写大、字段没初始化，则给 `dequeue` 留了野指针。
- `fq_codel` 的 `memory_limit`：按 flow 的 `backlogs` 累加与 `q->q.qlen` 双计，超限时先丢 backlog 最大的 flow；该值为 0 时不同版本分别表示"不限"与"立即丢"，是跨版本行为分歧点。
- `netem` 的 `gap` 控制每 N 个包插入一次额外延迟，`reorder` 借 `t_root` 里 `time_to_send` 的乱序实现；`limit` 过小时重排直接丢包，表现为"延迟配置生效但丢包率异常"。
- `htb` 的 rate 表由 `TCA_HTB_RATE64`（`__u64`）与 `struct tc_htb_opt.rate`（`struct tc_ratespec`）双份给出，只解析其中一个就会让 token bucket 用错值，限速行为与配置不符。

### 4. 过滤器：tcf_proto 与 u32/bpf/flower

- `struct tcf_proto`：`next`、`root`（kind 私有根）、`classify`（`int (*)(struct sk_buff *, const struct tcf_proto *, struct tcf_result *)`）、`protocol`（`__be16`）、`prio`、`data`、`ops`、`chain`、`lock`。
- 建立流程：`tc_new_tfilter` 按 `tcm_info` 的 `prio`/`protocol` 找或建 `tcf_proto` → `tp->ops = tcf_proto_lookup_ops(kind)` → `ops->change(tp, ...)` 把 `tp->root` 建起来。
- 匹配顺序由 `prio` 决定，`protocol` 决定哪些包进这条链：`htons(ETH_P_ALL)` 通吃，`ETH_P_IP` 只对 IPv4；命中后按 `TC_ACT_*` 决定继续、丢弃还是重定向。
- `u32` 的根是 `struct tc_u_common`（按 qdisc 共享，挂在 `q->u32_list` 上）：`hlist` 桶表、`refcnt`、`q` 指针；`u32_destroy` 在 `refcnt` 归零时释放，`tp->root` 悬垂多半从这里来。
- `struct tc_u_hnode {int divisor; u32 hnode_handle; u32 refcnt; struct tc_u_hnode *next; struct list_head ht[];}`，`ht` 是柔性数组、长度由 `divisor` 决定；`divisor` 为 0 或非 2 的幂时索引算法与直觉不同。
- `struct tc_u_knode`：`next`、`knode_handle`、`sel`（`struct tc_u32_sel`）、`exts`、`ht_up`（指回父 hnode）、`ht_down`（子表）、`fshift`、`flags`、`regs`。
- `struct tc_u32_sel`：`flags`（u8）、`offshift`、`nkeys`（u8）、`offmask`/`off`/`off2`（`__be16`）、`keys[]`；每个 `struct tc_u32_key {__be32 mask; __be32 val; int off; int offmask;}`。
- 语义：`flags & TC_U32_TERMINAL` 命中即终局，`TC_U32_OFFSET` 配合 `off`/`off2`/`offshift`/`offmask` 做变长偏移（VLAN、IP 头场景），`TC_U32_EAT` 让内层键继续从协议载荷里取。
- `u32_change` 解析 `TCA_U32_SEL`（键数由 `nla_len / sizeof(struct tc_u32_key)` 得出）、`TCA_U32_CLASSID`、`TCA_U32_HASH`、`TCA_U32_LINK`（绑定 `ht_up`）、`TCA_U32_DIVISOR`、`TCA_U32_FLAGS`、`TCA_U32_PCNT`。
- `u32_classify` 先比 `tp->protocol`，再从 `skb_network_header` 起按 `sel->nkeys` 逐键 `skb_copy_bits(skb, off, &val, 4)`；`skb_copy_bits` 越界会返回 `-EFAULT` 并终止匹配，手写 `memcpy` 的实现没有这层兜底。
- `cls_bpf`：`TCA_BPF_FD` 直接把用户 fd 交给 `bpf_prog_get_type(fd, BPF_PROG_TYPE_SCHED_CLS)`，`TCA_BPF_FLAGS`（`TCA_BPF_FLAG_ACT_DIRECT`）、`TCA_BPF_NAME`、`TCA_BPF_ID` 决定绑定方式与复用。
- `cls_bpf_change` 用 `rcu_assign_pointer` 换新 prog、`bpf_prog_put` 放旧引用；`TC_ACT_UNSPEC` 表示交回上层，`TC_ACT_SHOT` 丢包，方向搞反会让包从错误的一侧出队。
- `cls_flower`：`TCA_FLOWER_KEY_*` 与 `TCA_FLOWER_MASK_*` 成对出现，`fl_set_key` 把 key/mask 交给各 dissector；`mask` 全零与"该字段不参与匹配"在语义上并非等价。
- `flower` 的 dissector 按 `FLOW_DISSECTOR_KEY_BASIC`/`_IPV4`/`_PORTS`/`_ENC_*` 分派，`mask` 与 key 长度不一致时只能依赖入口校验，属性可选与必选由 `fl_set_key` 的 `tb[]` 分支决定。
- 拆除：`tcf_proto_destroy(tp)` 走 `ops->destroy` 再 `kfree(tp)`，`tp->root` 由 kind 的 `destroy` 负责；`ops->destroy` 提前返回或部分失败时，`root` 就悬空。
- `u32` 的 hnode 查找：`TCA_U32_HASH` 按 `ht->divisor` 取模，`divisor` 由 `TCA_U32_DIVISOR` 设定且必须是 2 的幂，旧版本对 `is_power_of_2` 漏检时索引直接算出越界桶号。
- `bpf` 的 `TCA_BPF_OPS`/`TCA_BPF_OPS_LEN` 是给没有 `BPF_PROG_TYPE_SCHED_CLS` fd 通道的内核留的裸字节码入口，`bpf_prog_create_from_user` 会做一次翻译，长度字段完全来自用户。
- `flower` 的 `TCA_FLOWER_FLAGS`（`TCA_CLS_FLAGS_SKIP_HW`/`SKIP_SW`）决定规则只走软件还是硬件，`fl_hw_replace_filter` 失败后的回滚顺序是驱动侧 UAF 的常用入口。

### 5. 校验缺陷：长度、掩码与计数

- `TCA_U32_SEL` 长度未校验：属性体短于 `sizeof(struct tc_u32_sel)` 时，`nkeys` 与 `keys[]` 都从相邻内存读，`nkeys` 可以达到 255。
- `nkeys` 偏大 → `u32_classify` 逐键读越过 `sel` 末尾，读到相邻 `tc_u_knode` 的 `ht_up`/`ht_down`；`nkeys` 偏小 → 尾部键被静默忽略，过滤规则可被绕过。
- `mask` 全零：`val & mask` 恒为 0，任何包都命中；如果这条规则的作用是投递到某个 class 或放行，"全零掩码"就是一条万能匹配，限速与配额随之失效。
- `off`/`off2` 是 `__be16`，与 `offshift`、`offmask` 组合后偏移可超出头部；`off2` 只在 `TC_U32_VAROFFSET` 分支生效，两个 flag 混用时实际偏移与直觉不同。
- `TCA_U32_LINK` 的 `ht_up` 绑定靠 `hnode` 句柄查找，而 `tc_u_common` 是按 qdisc 共享的：句柄号只在 common 内唯一，绑到同号异物的 hnode 就是跨对象引用。
- `fq_codel` 的 `flows_cnt` 上限 `0x10000` 是防溢出的关键；`change` 中途失败若只释放一半，`flows` 与 `flows_cnt` 不一致，后续 `dequeue` 会越过 `flows` 末尾。
- `fq_codel_change` 的 `limit` 与 `flows_cnt` 交叉校验缺失：`limit` 小于 `flows_cnt` 时 `fq_codel_drop` 找不到可丢的 flow，`limit` 为 0 则每次入队都触发丢弃，`backlogs` 与 `qlen` 同时错位。
- `netem` 的 latency 换算溢出：纳秒值过大时 `PSCHED_NS2TICKS` 的乘法在 `u64` 上截断，`t_root` 的 rb 键（`qdisc_skb_cb` 里的发送时间）随之错乱，超长延迟退化成立即出队。
- `netem` 的 `limit` 与内部 FIFO 计数：`qdisc_tree_reduce_backlog` 只认 `sch->q.qlen`，私有 FIFO 长度（新版 `t_len`）单独自增会让父 qdisc 计数偏小，`dequeue` 以为队列里还有包。
- `htb` 的 `level`/`children[]`：`htb_change_class` 用 `level` 校验父子层级，旧版本对 `level > HTB_MAXDEPTH` 不拦时 `children[]` 下标直接越界；`quantum` 为 0 会在 `htb_dequeue` 里空转。
- 属性可重复：`nla_parse` 对同 type 多次出现通常只保留最后一个，手写 `nla_for_each_attr` 的驱动却逐个处理；"校验看第一个、执行用第二个"是可复用的分裂手法。
- 失败路径不释放：`qdisc_create` 在 `ops->init` 失败后 `qdisc_put`，但若 `change()` 已把私有区里的指针链出去（如 `cl->leaf.q`），`destroy` 会顺着悬垂指针再释放一次。
- `TCA_NETEM_DELAY_DIST` 的长度必须是偶数，`size = nla_len / 2`；奇数长度时最后一个 `s16` 从属性外读入，是一条可控但不易察觉的越界读。
- `TCA_FQ_CODEL_FLOWS` 除了上限 `0x10000`，还要看下界：`flows_cnt == 0` 时 `kvcalloc(0, ...)` 返回 `ZERO_SIZE_PTR`，随后 `fq_codel_hash` 的取模就是除零。
- `TCA_HTB_QUANTUM` 为 0 时 `htb_dequeue` 的 watchdog 循环不前进，表现是 soft lockup 而不是崩溃，容易被误判成性能问题。
- `TCA_U32_SEL.flags` 的保留位不报错，`u32_classify` 只按已知位分支，保留位可以用来对比"同一份报文在不同内核版本的行为差异"。
- `TCA_KIND` 的有效长度上限是 `IFNAMSIZ(16)`，超长会被 `strscpy` 截断后再去 `qdisc_lookup_ops`，于是"看起来合法但查到的 ops 不是你以为的那个"。
- 属性对齐：`nla_parse` 只按 `nla_len` 前移，不校验是否 4 字节对齐；构造"错位但长度合法"的属性链，可以让相邻两个字段各自读到对方的字节。

### 6. 利用原语：引用计数、悬垂根与 ops 劫持

- 引用计数面：`Qdisc.refcnt` 是 `refcount_t`，`qdisc_refcount_inc`/`qdisc_put` 各 ±1，归零走 `qdisc_destroy` → `ops->destroy` → 释放；任何一条路径（RCU 读侧、`cl->leaf.q`、`tp->q`）漏掉 `qdisc_put` 都会导致提前释放。
- 替换即释放：`tc qdisc replace` 把旧 qdisc graft 下来 `qdisc_put`；若队列里还挂着 skb 且没走 `qdisc_reset`/`qdisc_purge_queue`，就留下"指向已释放 qdisc 的 skb 队列"。
- UAF → 函数指针：`Qdisc` 最前面就是 `enqueue`/`dequeue`，`ops` 紧随其后；用同尺寸对象占回并改写 `ops`，下一次 `dev_queue_xmit` 就调 `ops->enqueue`。
- `ops` 本身在 `.rodata`（`static struct Qdisc_ops fq_codel_qdisc_ops`），不能直接改；必须让 `qdisc->ops` 指向内核可写内存里的伪造表，`msg_msg`、`pipe_buffer`、skb 数据段都是候选。
- `tcf_proto` 面：`tcf_proto_destroy` 只 `kfree(tp)`，`tp->root` 的释放交给 `ops->destroy`；若 `chain` 上仍留着旧 `tp` 指针（RCU 窗口），`classify` 会读已释放的 `root`。
- `u32` 的 `ht_up` 悬垂：`tc_u_hnode.refcnt` 由 `TCA_U32_LINK` 增减，删除 hnode 时若还有 knode 的 `ht_up` 指向它，匹配路径解引用 `ht_down` 即 UAF。
- `skb` 队列写原语：netem/fq_codel 把 skb 挂在自有链表，`skb->cb`（48 字节）被 `qdisc_skb_cb` 征用（`pkt_len`、`time_to_send` 等），qdisc 参数能间接写进这段；`cb` 与 `skb_shared_info` 的关系决定可写边界。
- `qdisc_skb_cb` 实际占满 48 字节 `cb`，跨层复用者（如桥接的 `nf_bridge`）会互相覆盖；可控字段越界写进来时，先确认落在 `cb` 还是 `head` 之后的数据区。
- 计数错位原语：`qdisc_tree_reduce_backlog` 只动 `qlen` 与统计，若私有区的 `backlogs[]` 不动，`fq_codel_dequeue` 会从空 flow 取 `head`（NULL）或从非空 flow 取到已 drop 的 skb。
- `graft` 竞态：`dev_graft_qdisc` 与 `dev_queue_xmit` 无锁并行时，发送方可能拿到旧 `q` 并调其 `enqueue`；多线程发包即可放大，这条不依赖任何内存破坏。
- 泄漏面：`RTM_GETQDISC`/`RTM_GETTFILTER` 的 dump 会把 `TCA_STATS`、`TCA_KIND`、`TCA_OPTIONS` 回给用户，`nla_put` 的长度与实际拷贝不一致就是稳定的越界读。
- 收尾：拿到 RIP 后优先 `commit_creds(prepare_kernel_cred(0))` 加栈迁移，或改 `modprobe_path`/`core_pattern`（依赖 `CONFIG_STATIC_USERMODEHELPER` 未开）。
- 尺寸实测：`QDISC_ALIGN(sizeof(struct Qdisc))` 在 x86_64 上约 0x180–0x1c0（随版本与 config 变），加 `priv_size` 后落 `kmalloc-512` 或 `kmalloc-1k`，喷之前必须用 BTF 定档。
- 引用计数饱和：`refcount_t` 到顶后 `put` 只告警不释放，UAF 会退化成"永远不释放"；而 `TCQ_F_BUILTIN` 的对象在 inc/dec 里被直接跳过，占位之前先看目标对象的 flags。
- `graft` 之后旧 qdisc 被 `transition` 到 `noop_qdisc` 时，`dev->qdisc` 已是新对象，但 `skb->dev_queue` 缓存的是旧 `txq` 指针，`sch_direct_xmit` 的重试路径会再进一次 `enqueue`。
- 伪造对象首字段：把 `enqueue` 指向栈迁移 gadget 通常比直接指向 `commit_creds` 好做，因为 `enqueue(skb, q, to_free)` 的实参由 `skb` 决定，直接传 cred 参数并不顺手。
- `classify` 劫持更顺手：`tcf_classify` 的返回值是 `TC_ACT_*`，`act_*` 链会把 `skb` 交给 `tcf_action_exec`；先控 `tcf_proto.classify`，参数里天然带 `skb`，可做稳定任意读。
- 泄漏配合：越界读拿到 `qdisc->ops` 可算内核基址（`.rodata` 相对 `_text` 偏移固定），拿到 `skb->head` 可算 `page_offset_base`，两值结合再决定伪造表落点。

## 攻击链与解题流程

五步按"能不能发 → 发得对不对 → 洞在哪 → 怎么摆 → 怎么收"排，前面任一步失败都不要往后硬推。

### Step 1：确认 tc 能力与命名空间边界
**目的**：确认能否创建 netns、拿到 `CAP_NET_ADMIN`，以及目标内核编进了哪些 qdisc/classifier 模块。
**命令**：`unshare -Urn sh -c 'ip link add veth0 type veth peer name veth1; tc qdisc add dev veth0 root fq_codel; tc -s qdisc show dev veth0'`
**失败分支**：`ip link add` 报 `Operation not permitted` 说明 userns 未开或 cap 不给，退到 dumpit 读路径；`Unknown qdisc "fq_codel"` 说明模块未加载，换一个已编入的 kind 或找自定义 `TCA_KIND`。

### Step 2：抓一条真实 tc 报文当模板
**目的**：拿到 `TCA_KIND`/`TCA_OPTIONS` 的真实字节顺序与对齐，避免手拼属性长度时错位。
**命令**：`strace -f -xx -e trace=sendmsg tc qdisc add dev veth0 root handle 1: netem delay 10ms 2ms loss 1%`
**失败分支**：有 `sendmsg` 无回包时先看 `NLM_F_ACK` 是否置位；回 `-EINVAL` 就用 `ip -details` 复现同一操作，逐段比对两次报文的差异。

### Step 3：定位脆弱字段与对象尺寸
**目的**：把"用户可控长度/数量"与内核的分配、拷贝对上号，同时钉死 `Qdisc` 与私有结构的尺寸偏移。
**命令**：`pahole -C Qdisc -C Qdisc_ops -C fq_codel_sched_data -C netem_sched_data -C tc_u_knode vmlinux`
**失败分支**：没有 BTF 时用 `gdb vmlinux` 的 `ptype /o`；符号被 strip 就从 `/proc/kallsyms` 取 `qdisc_create` 偏移，再在 gdb 里按基址断点。

### Step 4：用畸形属性撞出内核反馈
**目的**：分别用 `nkeys`/`mask`/`limit` 三个可控点撞越界读、万能匹配与计数错乱，用 KASAN 或 dmesg 确认落点。
**命令**：`./poc --kind=u32 --sel-len=8 --nkeys=255; dmesg | tail -n 40`
**失败分支**：属性被入口拦下就改走 `TCA_U32_LINK`/`TCA_U32_HASH` 的句柄查找路径；只回 `-EINVAL` 而不崩时，先核对 `maxtype` 与嵌套标志是否与内核期望一致。

### Step 5：对象重占到提权收尾
**目的**：把 UAF 槽位换成能控首字段的对象，劫持 `enqueue`/`dequeue` 或 `classify`，最后落到 `commit_creds` 或 `modprobe_path`。
**命令**：`taskset -c 0 ./exp --spray 4096 --graft-loop 1000 --threads 4`
**失败分支**：始终不重叠时先确认 `CONFIG_SLAB_FREELIST_HARDENED`、`CONFIG_RANDOM_KMALLOC_CACHES` 是否打断同 cache 占位；SMEP/SMAP 下伪造 ops 必须在内核堆，改走 `pipe_buffer` 或 `msg_msg`。

## 常见变体与绕过

- **自定义 qdisc/classifier 模块**：`TCA_KIND` 字符串走 `qdisc_lookup_ops`/`tcf_proto_lookup_ops` 派发，模块自带的 `priv_size` 与 `change` 就是自造洞的入口；判据是 `lsmod` 里有非标准 `sch_*`/`cls_*`，或 `TCA_KIND` 报 `-EOPNOTSUPP`。
- **只给读路径**：`RTM_GETQDISC`/`RTM_GETTFILTER` 的 dumpit 通常不查写 cap，`nla_put` 长度算错就是稳定越界读；判据是 `tc -s qdisc show` 能跑而 `tc qdisc add` 报 `EPERM`。
- **禁 userns 但留 `CAP_NET_ADMIN`**：容器用 `--cap-add=NET_ADMIN` 时不必 unshare，直接对宿主 netns 的 veth 下手；判据是 `capsh --print` 的 bounding set 里有 `cap_net_admin`。
- **`clsact`/`ingress` 方向**：`TC_H_INGRESS` 的 qdisc 在收包路径 `sch_handle_ingress` 上，对象生命周期与 tx 侧不同；判据是 `tc filter show dev X ingress` 有输出。
- **`mq`/`mqprio` 多队列**：每个 txq 一个子 qdisc，带 `TCQ_F_MQROOT` 的根只做转发，真实对象在 `dev->_tx[i].qdisc`；判据是 `tc qdisc show` 显示 `mq` 且 `num_tx_queues > 1`。
- **offload 路径**：带 `TCQ_F_OFFLOADED`（5.x 名为 `TCQ_F_OFFLOAD`）时 `ndo_setup_tc` 把配置推给网卡驱动，洞在驱动不在 net/sched；判据是 `ethtool -k` 里 `hw-tc-offload: on`。
- **`act_*` 动作链**：`TCA_U32_ACT`/`TCA_FLOWER_ACT` 挂 `gact`/`mirred`/`pedit`，`pedit` 能按偏移改写包内容；判据是 `tc filter show` 里出现 `action order`。
- **`TCA_STAB` 尺寸表**：`qdisc_size_table` 用 `tc_sizespec` 的 `cell_log`/`overhead`/`mpu` 描述换算，`cell_log` 越界会让 `qdisc_pkt_len_init` 算错 `pkt_len`；判据是 `tc qdisc show` 的 `refcnt` 与 `stab` 字段异常。

## 工具与脚本模板

- **环境与链路**
    - `unshare -Urn` 后 `ip link add veth0 type veth peer name veth1`、`ip link set veth0 up`/`veth1 up`、`ip addr add 10.0.0.1/24 dev veth0`：造一条只在本地走的双向链路。
    - `tc qdisc add dev veth0 root handle 1: fq_codel limit 10240 flows 1024`：最小可用的 fq_codel 实例，`tc -s qdisc show dev veth0` 看 `backlog` 与 `drops`。
    - `tc qdisc replace dev veth0 root handle 1: netem delay 10ms 2ms loss 1%`：替换即触发旧对象 `qdisc_put`，是 UAF 时序的主操作。
- **报文与观测**
    - `strace -f -xx -e trace=sendmsg,recvmsg tc qdisc add ...`：直接拿 `TCA_KIND`/`TCA_OPTIONS` 的真实字节，比读头文件快。
    - `ip -details -statistics qdisc show dev veth0`：顺带打印 `refcnt`、`backlog`、`qlen`，是计数错乱的第一手证据。
    - `cat /proc/net/psched`：读出 `psched_tick_ns` 与 `psched_clock_scale`，netem 的 tick 与 ns 换算全靠它。
    - `dmesg -w | grep -E "qdisc|tcf|WARNING|KASAN"`：`qdisc_tree_reduce_backlog` 的告警与 KASAN 栈都从这里出。
- **PoC 与调试**
    - 手写 netlink：`socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` 加 `bind(nl_pid=0)`，按 `nlmsghdr → tcmsg → nlattr` 顺序拼，长度用 `NLMSG_ALIGN`/`NLA_ALIGN` 自己算，见下方骨架。
    - `pahole -C Qdisc -C Qdisc_ops -C fq_codel_sched_data -C tc_u_knode vmlinux`：喷之前必做，尺寸与偏移以此为准。
    - `gdb vmlinux -ex "target remote :1234"` 加 `b qdisc_graft`/`b u32_change`：按 ABI 取参，`x86_64` 上第一个参数在 `$rdi`。
    - `bpftrace -e 'kprobe:qdisc_put { @[kstack] = count(); }'`：确认真实释放路径，避免在错误分支上死等 UAF。
    - `tc -s -d qdisc show dev veth0`：`-d` 展开私有参数，`-s` 给统计，能一眼看出 `limit`/`quantum`/`flows` 是否被内核改写过。

```c
struct { struct nlmsghdr n; struct tcmsg t; char buf[256]; } req = {0};
req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
req.n.nlmsg_type = RTM_NEWQDISC;                 /* 36 */
req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
req.t.tcm_family = AF_UNSPEC; req.t.tcm_ifindex = if_nametoindex("veth0");
req.t.tcm_parent = TC_H_ROOT; req.t.tcm_handle = TC_H_MAKE(1 << 16, 0);
addattr_l(&req.n, sizeof(req), TCA_KIND, "fq_codel", 9);   /* 长度含结尾 NUL */
sendmsg(fd, &msg, 0);   /* 回包 nlmsgerr.error == 0 才算成功 */
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 建 qdisc 回 `RTNETLINK answers: Invalid argument` | `tcm_parent`/`tcm_handle` 编码错，或 `TCA_KIND` 长度漏了结尾 NUL | 用 `TC_H_MAKE` 重算句柄，`TCA_KIND` 的 `nla_len` 含 `\0` |
| 对象确实建了但 `tc qdisc show` 看不到 | qdisc 带 `TCQ_F_INVISIBLE`，或挂在某个 class 的 `leaf.q` 上 | 从 `dev->qdisc` 与 class 私有区取指针，别只信枚举 |
| 发包后 `enqueue` 从不被调用 | 设备是 `noqueue`（如 `lo` 默认），`dev_queue_xmit` 直接下发 | 先 `tc qdisc add dev X root ...` 装上真 qdisc，或改用 veth |
| KASAN 报 `slab-out-of-bounds in u32_change` 但线上不崩 | `nla_len` 在 `nla_parse` 层被 strict 策略提前拦掉 | 确认内核走的是 strict 还是 `nla_parse_deprecated` 的 liberal 版本 |
| 释放后怎么喷都不回同 cache | 整块尺寸算错（漏了 `QDISC_ALIGN`），或开了随机 kmalloc cache | 用 `bpftrace` 抓 `kmalloc` 的 `bytes_alloc` 实测定档 |
| `qdisc_tree_reduce_backlog` 告警刷屏 | 私有区队列计数与 `sch->q.qlen` 不同步 | 改 `qlen` 时同步私有计数，并统一走 `qdisc_tree_reduce_backlog` |

验证要点：

- 验证：`strace` 抓到的 `sendmsg` 字节要与自己拼的逐字节相等，且 `nlmsg_len == 实发长度` 并 4 字节对齐，能排掉大半 `-EINVAL`。
- 验证：每个 UAF 结论都要凑齐"谁分配、谁放引用、何时归零"三件事，并在 KASAN 内核上跑出 alloc/free 双栈。
- 验证：越界类结论必须给出属性长度、结构体期望长度与差值，并说明多读的字节落在哪个 slab 对象之后。
- 验证：竞态类结论要在 `-smp 2` 以上的 QEMU 里跑够次数，单核复现不算证据。
- 验证：劫持 `ops` 之前先用 `pahole` 确认偏移与伪造对象尺寸，别靠版本号猜。

## 进阶方向

- `Qdisc_ops.cl_ops`：htb/qfq/cbq 这类 classful qdisc 走 `RTM_NEWTCLASS`，`cl->leaf.q` 的 graft 原子性与引用计数比根 qdisc 更深。
- `tcf_chain`/`tcf_block`：`TCA_CHAIN` 与 `chain 0` 共享 block，`tcf_chain_tp_insert` 的 RCU 窗口可以构造"删除后仍可 classify"的长寿 UAF。
- `pedit` 动作：`TCA_PEDIT_PARMS_EX` 的 `keys[]` 能按偏移改写包内容，是把过滤器变成任意写的隐藏通道。
- `TCA_STAB`/`cell_log`：`qdisc_size_table` 的换算表在 `qdisc_pkt_len_init` 里被查表，越界的 `cell_log` 是少见的非堆型原语。
- `netem` 的 `TCA_NETEM_SLOT`：slot 环形队列切换会重排 `tfifo`，`slot`/`slot_dist` 的边界校验是 6.x 新增面。
- `cls_bpf` 与 `bpf_link`：`TCA_BPF_ID`/`TCA_BPF_FLAGS_GEN` 走 `bpf_prog` 引用，`prog->aux->offload` 与 `ndo_bpf` 的交互是另一条驱动侧线。
- RCU 与 qdisc：`qdisc_destroy` 走 `call_rcu` 的版本里，`qdisc_put` 返回后对象仍活一个 grace period，喷的时机要按 `rcu_barrier` 校准。
- 设备拆除路径：`dev_deactivate`/`dev_close` 会 purging 所有队列并 graft 到 `noop_qdisc`，把"释放 qdisc"和"释放 netdev"两条时序交叉，可以做出单线程也能稳定的竞态窗口。

## 参考来源

1. man 8 tc（qdisc/class/filter 的命令行语义与句柄编码）
2. man 7 rtnetlink（`RTM_*` 消息族与 netlink 属性约定）
3. Linux 内核文档 networking 章节中 tc/qdisc 与 netem 的说明
4. Linux 内核源码 `net/sched/sch_api.c`、`sch_fq_codel.c`、`sch_netem.c`、`sch_htb.c`、`cls_u32.c`、`cls_bpf.c`、`cls_flower.c`
5. Linux UAPI 头 `linux/pkt_sched.h`、`linux/pkt_cls.h`、`linux/rtnetlink.h`
6. iproute2 的 tc 工具及其 u32/netem 手册
