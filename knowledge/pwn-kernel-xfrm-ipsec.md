---
title: "CTF Pwn - Linux XFRM/IPsec：SA 状态生命周期与 netlink 攻击面"
categories: ["pwn"]
topics:
  - "xfrm_state/xfrm_policy 的对象图与分配来源"
  - "NETLINK_XFRM 报文构造与所需权限"
  - "ESP/AH 输入路径的状态查找与引用计数"
  - "SA 删除竞态与模板拷贝长度校验缺口"
signals:
  - "内核配置 CONFIG_XFRM=y 且 /proc/net/xfrm_stat 可读"
  - "能创建 netns 且有 CAP_NET_ADMIN（或 user namespace 映射）"
  - "存在 ip xfrm 相关的 setuid 封装或容器内 NET_ADMIN 权限"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux XFRM/IPsec：SA 状态生命周期与 netlink 攻击面

> **适用版本**：Linux 4.19 – 6.12（`net/xfrm` 与 `net/ipv4/esp4.c` 主线实现），5.10/6.1 LTS 为常见靶机内核
> **最后更新**：2026-12-10
> **覆盖**：xfrm_state/xfrm_policy 对象图、NETLINK_XFRM 报文布局与权限、ESP 输入路径引用计数、SA 删除竞态、模板与 algo 长度校验缺口、堆占位与 hardening 影响
> **参考**：Linux 内核 `net/xfrm` 子系统源码、RFC 4303（ESP）、RFC 4302（AH）、RFC 2367（PF_KEY）、iproute2 的 ip-xfrm 手册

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

- 判读一：`/proc/net/xfrm_stat` 存在且可读，说明 `CONFIG_XFRM_STATISTICS` 已开，IPsec 控制面与数据面都在内核里，攻击面在 netlink 而不在 syscall 表。
- 判读二：题目给了 `vmlinux`/`System.map` 且符号里有 `xfrm_state_alloc`、`esp_input`、`xfrm_user_rcv_msg`，说明预期解落在这三个函数附近，不是通用堆题。
- 判读三：启动脚本或镜像里出现 `setkey`、`ip xfrm state add`，说明作者已经替你搭好 SA，你只需要在生命周期和长度校验上做文章。
- 判读四：容器给了 `NET_ADMIN`，或 `/proc/sys/user/max_user_namespaces` 非 0，说明前置门槛只是命名空间内的 `CAP_NET_ADMIN`，不要求真 root。
- 判读五：`dmesg` 里出现 `refcount_t: underflow; use-after-free` 且栈里有 `xfrm_state_*`，说明已经踩中 SA 引用计数缺陷，不用再找别的入口。

按信号逐条判读：

- 看到 `/proc/net/xfrm_stat` 可读且 `XfrmInNoStates` 随发包增长，说明报文已经进到 `xfrm_state_lookup` 却没查中，下一步核对 `spi` 的字节序（netlink 里按网络序填）与 `daddr` 是否与 SA 一致。
- 看到能 `unshare -Urn` 且 `ip xfrm state` 不报权限错，说明 `CAP_NET_ADMIN` 已在 netns 内生效，下一步直接手搓 `NETLINK_XFRM`，方便任意改 `nlmsg_len` 与 `nla_len`。
- 看到存在 `ip xfrm` 的 setuid 封装（或容器内直接挂 `NET_ADMIN`），说明不用自己造 namespace，下一步查这个封装有没有透传全部 `xfrm_usersa_info` 字段、有没有做长度与 `family/mode` 组合校验。

- 一句话收束：XFRM 题真正的门槛不是"找到 bug"，而是"证明数据面确实走到了那一行"——先让 `/proc/net/xfrm_stat` 的计数涨起来，再谈利用。

## 核心知识点

### 1. 对象图：xfrm_state 与 xfrm_policy 的分配来源

- `struct xfrm_state` 由 `xfrm_state_alloc()` 在 `net/xfrm/xfrm_state.c` 中用 `kmem_cache_zalloc(xfrm_state_cachep, GFP_ATOMIC)` 分配，走的是专用 slab cache 而不是裸 `kmalloc`。
- 该 cache 由 `KMEM_CACHE(xfrm_state, SLAB_HWCACHE_ALIGN)` 建立，`sizeof(struct xfrm_state)` 在 4.19–6.12 上约 0x2c0–0x400 字节，实际落在 1k 量级的 slab 上。
- 它没有加 `SLAB_ACCOUNT`，因此属于普通 `kmalloc-1k` 语义域，而不是 `kmalloc-cg-1k`；这一条直接决定后面选什么对象去占位。
- 打开 `CONFIG_SLAB_MERGE_DEFAULT` 时，该 cache 可能被 slab 合并器并入同尺寸通用 cache，此时"xfrm_state 专用"的说法失效，可占位对象的范围反而变大。
- 关键字段：`xs_net`（所属 netns，`possible_net_t`）、`id`（`daddr` + `spi` + `proto`）、`props`（`family`、`saddr`、`reqid`、`mode`）、`km.state`、`refcnt`。
- `km.state` 是它自己的状态机：`XFRM_STATE_VALID`、`XFRM_STATE_ACQ`、`XFRM_STATE_ERROR`、`XFRM_STATE_EXPIRED`、`XFRM_STATE_DEAD`；`xfrm_input` 只对 VALID 继续往下走。
- `refcnt` 是 `refcount_t`，带饱和检测；归零之后再 `xfrm_state_hold` 会打出 `refcount_t: underflow` 并让对象进入不可恢复状态。
- `curl` 是 `struct xfrm_lifetime_cur`（`bytes`、`packets`、`add_time`、`use_time` 四个 u64），纯记账，不是回调表。
- `lft` 是 `struct xfrm_lifetime_cfg`（`soft/hard_byte_limit`、`soft/hard_packet_limit`、`soft/hard_add_expires_seconds`、`soft/hard_use_expires_seconds`），决定 GC 何时把 SA 摘链。
- 真正的回调入口是 `xs->type`（`struct xfrm_type`，含 `input`/`output`/`hdr_offset`），ESP 的 `type->input` 就是 `esp_input`；`xs->encap`（`xfrm_encap_tmpl`）描述 NAT-T 的 `encap_sport/dport`。
- `struct xfrm_policy` 由 `xfrm_policy_alloc()` 分配，内嵌 `xfrm_vec[XFRM_MAX_DEPTH]` 模板数组（`XFRM_MAX_DEPTH` 为 6），另有 `bundles`/`bundle6` 哈希缓存解析结果。
- `struct xfrm_tmpl` 是策略到 SA 的"配方"：`id`、`saddr`、`reqid`、`mode`、`share`、`optional`、`aalgos`/`ealgos`/`calgos` 位图，方向由 policy 的 `dir` 决定。
- 三者关系：policy 按 `(dir, daddr, selector)` 命中 → 拿 tmpl 去 `xfrm_state_find` → 命中就挂进 `dst->xfrm`，未命中就触发 ACQUIRE 让用户态建 SA。
- `GFP_ATOMIC` 的后果：分配不能睡眠，只能吃 per-CPU 页缓存，NUMA 上不保证本地节点，内存紧张时更容易失败；利用前要先做预热。
- 同一 netns 内一个 `xfrm_state` 同时挂在 `byspi`、`bydst`、`bysrc`、`byseq` 四个 hlist 上，删除时四条链都要摘，漏一条就是悬空指针。
- `net->xfrm.state_all` 是全局链表，`XFRM_MSG_FLUSHSA` 遍历它批量释放，是"一次性制造大量 UAF"的最短路径。
- 计数上还有 `net->xfrm.state_num`，`xfrm_state_delete` 会减它；如果竞态让同一个对象被删两次，`state_num` 会提前到 0 而链表仍有残留。

### 2. netlink 面：NETLINK_XFRM 报文与权限模型

- `NETLINK_XFRM` 的协议号是 6，接收函数是 `net/xfrm/xfrm_user.c` 里的 `xfrm_netlink_rcv`，按 `nlmsg_type - XFRM_MSG_BASE` 查分发表。
- `XFRM_MSG_BASE` 是 0x10；写类常用 `NEWSA`(0x10)、`DELSA`(0x11)、`NEWPOLICY`(0x13)、`DELPOLICY`(0x14)、`ALLOCSPI`(0x16)、`UPDSA`(0x1a)、`FLUSHSA`(0x1c)。
- 只读类 `GETSA`(0x12)、`GETPOLICY`(0x15)、`GETAE`(0x1f) 支持 `NLM_F_DUMP` 遍历，也是回读堆内容最方便的一条路。
- 权限判定在 `xfrm_user_rcv_msg` 里按分发表的 `cap_net_admin` 位做 `netlink_net_capable(skb, CAP_NET_ADMIN)`，校验的是**发送者 socket 所属的 user_ns 对目标 netns 的能力**。
- 因此 `unshare -Urn` 之后自己就是新 netns 的 owner，写类消息全部放行；这也是容器逃逸与 CTF 靶机里最常见的入口。
- `struct xfrm_usersa_info` 的字段顺序是硬契约，内核 `nlmsg_parse` 之后按这个布局直接读，错一位就会让 `family`/`mode` 读到垃圾值：

```
struct xfrm_usersa_info {
    struct xfrm_selector sel;   /* 顺序与内核逐字节一致，错一位即崩 */
    struct xfrm_id       id;    /* daddr + spi + proto */
    xfrm_address_t       saddr;
    /* 其后依次是 lft、curl、stats 三个结构体 */
    __u32 seq, reqid; __u16 family; __u8 mode, replay_window, flags;
};
```

- 属性走 `struct nlattr` 链：`XFRMA_ALG_AUTH`(1)、`XFRMA_ALG_CRYPT`(2)、`XFRMA_ENCAP`(4)、`XFRMA_TMPL`(5)、`XFRMA_ALG_AEAD`(18)、`XFRMA_ALG_AUTH_TRUNC`(20)、`XFRMA_MARK`(21)、`XFRMA_REPLAY_ESN_VAL`(23)、`XFRMA_IF_ID`(31)。
- `nlmsg_len` 必须 ≥ `NLMSG_LENGTH(sizeof(struct xfrm_usersa_info))`，否则在 `xfrm_msg_min` 的最小长度表就被挡掉，报 `-EINVAL` 而不是崩溃。
- `NLM_F_EXCL`/`NLM_F_CREATE`/`NLM_F_REPLACE` 决定插入语义：`NEWSA` 撞已有 SPI 时，带 `REPLACE` 会走 `xfrm_state_update` 释放旧 SA，是另一个 UAF 候选点。
- `XFRM_MSG_ALLOCSPI` 用 `struct xfrm_userspi_info`（`xfrm_usersa_info` + `min` + `max`），内核在 `[min, max]` 里找空闲 SPI，找不到就在慢路径里自旋。
- ESP 的 SPI 合法区间是 0x100–0xffffffff，0 保留表示"请内核分配"；`min > max` 或自增到 0xffffffff 之后再 `++` 就绕回 0，表现为长时间自旋而不是直接内存破坏。

### 3. ESP 输入路径：lookup / hold / put 的完整引用链

- ESP 报文从 `ip_local_deliver` 走到 `xfrm4_rcv`，`nexthdr` 为 `IPPROTO_ESP`，最终进 `xfrm_input(skb, nexthdr, spi, encap_type)`。
- `xfrm_input` 用 `(daddr, spi, proto, mark, family)` 组键调 `xfrm_state_lookup()`，底层是 `__xfrm_state_lookup` 加 `xfrm_state_hold()`。
- 也就是说 `xfrm_state_lookup` **返回时 refcnt 已经加一**，调用方必须配对一次 `xfrm_state_put()`；漏掉就是泄漏，多减就是 UAF。
- 查不到就 `XFRM_INC_STATS(net, LINUX_MIB_XFRMINNOSTATES)` 丢包，这就是 `/proc/net/xfrm_stat` 里 `XfrmInNoStates` 的来源。
- 查到后先看 `x->km.state != XFRM_STATE_VALID`，报 `XfrmInStateInvalid`；再取 `x->lock` 做 replay window 检查。
- replay 用 `xfrm_replay_check()` 与 `xfrm_replay_advance()`，窗口宽度来自 `usersa_info.replay_window`（`u8`，语义上限 32），越界计 `XfrmInReplay`。
- 通过后调 `x->type->input(x, skb)`，对 ESP 就是 `esp_input()`，此时状态机的引用已经吃在手上。
- `esp_input` 先取 `esp_hdr = ip_esp_hdr(skb)`，用 `ntohl(esp_hdr->seq)` 推 IV，再 `skb_to_sgvec` 把密文映射成散列，填充长度由 `plen` 决定。
- 认证走 `xfrm_algo_auth` 的 `alg_name`，`crypto_ahash` 直接读 `skb` 尾部；`alen` 与 `alg_key_len` 校验不足时会读穿 slab。
- 解密完成进 `esp_input_done`，`pskb_may_pull` 出内层 IP 头后转 `xfrm_policy_check()` 做策略匹配。
- `xfrm_policy_check` 会看 `skb_dst(skb)->xfrm` 与 skb 的 `secpath`，这两处持有的是**隐式引用**，不走 `xfrm_state_hold`，是最典型的竞态窗口来源。
- 若走异步 crypto 分支，完成回调 `esp_input_done2` 还要再持一次引用直到回调结束，所以"一条包恰好一对 hold/put"只在同步路径成立。
- 正常出口是 `xfrm_state_put(x)` 减回原值，净变化为 0，但中间存在一个 +1 的窗口期。
- 删 SA 恰好在窗口内把 `km.state` 置 DEAD 并 `xfrm_state_put`，就能让引用在真正用完之前归零，形成 UAF。
- 归零也不等于立刻 free：`__xfrm_state_destroy` 走 `call_rcu` 加 `xfrm_state_gc_task`，释放被推迟到 RCU 宽限期之后，这层延迟决定了利用窗口的大小。
- `XfrmInError`/`XfrmInHdrError` 增长说明已经进到 `esp_input` 但字段不对（IV 长度、`alen`、`plen`），优先调 `replay_window` 与算法参数。
- `xfrm_state_check_expire()` 的定时器在 `hard_add_expires_seconds` 到点时把 `km.state` 置 `XFRM_STATE_EXPIRED`，这与用户态 DELSA 是两条独立的摘链路径，可以互相干扰。

### 4. 经典缺陷类型：删除竞态与长度校验缺口

- 删/收竞态是这一族里最稳定的：`XFRM_MSG_DELSA` 经 `xfrm_del_sa` → `xfrm_state_delete`，先把 `km.state` 置 `XFRM_STATE_DEAD` 并从四条链上摘下，再 `xfrm_state_put`。
- 若此时软中断侧已经拿到 `x` 指针但尚未 `xfrm_state_hold`（刚从 `xfrm_state_lookup` 返回，或从 `skb_dst`/`secpath` 反查），`refcnt` 会先归零，随后的 `put` 触发 underflow。
- 更隐蔽的一支：`secpath` 与 `dst->xfrm` 的引用本来就不计数，删 SA 只保证"哈希查不到"，不保证"队列里没有 skb 还指着它"。
- 模板拷贝长度：`copy_from_user_tmpl()` 遍历 `XFRMA_TMPL` 属性里的 `nlattr` 链，`pol->xfrm_nr` 递增时必须先对 `XFRM_MAX_DEPTH`（6）做上限检查。
- 如果边界检查写成"按用户态给出的条数循环"，越界的模板会直接写到 `xfrm_vec` 之后，属于线性堆溢出而不是栈溢出。
- 单条模板还要校验 `nla_len < sizeof(struct xfrm_user_tmpl)`：不校验就继续读，会把相邻属性当成模板字段解析，`mode`/`share` 直接变成可控值。
- algo 认证长度：`xfrm_algo_auth.alg_key_len` 的单位是**比特**，真实拷贝长度是 `(alg_key_len + 7) / 8`。
- 校验缺失时 `xfrm_algo_auth` 按小尺寸分配、按大尺寸拷贝（或反过来），前者是 slab 越界写，后者是越界读造成信息泄露。
- 同一族还有 `alg_key_len` 与 `nla_len` 不一致的写法：属性只声明 8 字节 key，`alg_key_len` 却写成个大值，长度运算里的取整方向决定溢出成小值还是巨大值。
- `XFRM_MSG_ALLOCSPI` 的 SPI 回绕：合法值从 0x100 起，0 保留；`min > max` 或边界处自增，会把搜索绕回 0 继续找。
- 后果是长时间自旋而不是直接内存破坏，把它当"可控延迟原语"用，配合删除竞态能把微秒窗口拉到毫秒。
- `NEWPOLICY` 的 `(index, dir)` 唯一性在 `xfrm_policy_insert()` 里判定，带 `NLM_F_REPLACE` 时会释放旧 policy，而旧的 `bundles` 可能仍被 `dst` 引用着。
- `XFRMA_ENCAP` 的 `encap_sport`/`encap_dport` 只做非零检查，NAT-T 场景下 `esp_input` 用这两个端口匹配 UDP 封装，配错就一路 `XfrmInNoStates`，看起来像 bug 其实是配置问题。
- `replay_window` 是 `u8`，语义上限 32；这个上限必须在 `verify_newsa_info` 里显式挡住，漏检就是 `xfrm_replay_check` 里的位图索引越界。
- `XFRMA_ALG_AEAD` 与 `XFRMA_ALG_AUTH` 互斥，同时给会被拒；但 `ALG_CRYPT` 与 `ALG_AUTH_TRUNC` 组合时 `aalg` 与 `aalg_trunc` 的长度语义不同，最容易只校验一侧。
- `spi = 0` 的 `NEWSA` 走 `xfrm_alloc_spi` 慢路径，与 `ALLOCSPI` 的边界条件共用同一段代码，缺陷会同时出现在两条入口上。

### 5. 探测与复现：从 ip xfrm 到 KASAN 现场

- 先确认内核能力：`zcat /proc/config.gz | grep -E 'CONFIG_XFRM|CONFIG_INET_ESP|CONFIG_XFRM_STATISTICS'`，没有 `/proc/config.gz` 就直接 `ls /proc/net/xfrm_stat`。
- 造最小命名空间：`unshare -Urn sh -c 'ip xfrm state'`，不报错说明映射成功，后续操作全部只影响这个 netns。
- 双端链路：`ip link add v0 type veth peer name v1`，两端分别 `10.0.0.1/24`、`10.0.0.2/24` 并 `up`，否则 ESP 报文根本走不通。
- 最小 SA：`ip xfrm state add src 10.0.0.1 dst 10.0.0.2 proto esp spi 0x100 reqid 1 mode transport auth sha256 0x<32字节hex> enc aes 0x<32字节hex>`。
- 最小策略：`ip xfrm policy add dir out src 10.0.0.1/32 dst 10.0.0.2/32 tmpl src 10.0.0.1 dst 10.0.0.2 proto esp mode transport`，入向再补一条 `dir in`。
- 打一发：`ping -c1 10.0.0.2`，然后 `cat /proc/net/xfrm_stat`；只涨 `XfrmOutPkts` 不涨 `XfrmInPkts` 说明数据面没接上。
- `nstat -az | grep -i xfrm` 等价且能看增量；`ip -s xfrm state` 直接看 `curl.bytes`/`curl.packets` 是否在累加。
- KASAN 调试内核：`qemu-system-x86_64 -kernel bzImage -append "console=ttyS0 kasan_multi_shot=1"`，崩了会同时打分配栈与释放栈。
- 只有 SLUB debug 时用 `slub_debug=FZPU`（freelist 校验、红区、poison、user tracking），能抓到越界写，但会显著改变堆布局，定位到代码后必须关掉再复现。
- 竞态需要放大器：一个线程循环 `ip xfrm state delete`，另一个线程循环发包；或用 `tc qdisc add dev v0 root netem delay 50ms` 把窗口从微秒拉到毫秒。
- 用 `bpftrace -e 'kprobe:xfrm_state_put { @[kstack] = count(); }'` 确认 `put` 的调用点数量与理论值一致，多出来的那个点就是缺陷位置。
- 复现脚本一定带 `NLM_F_ACK`，`sendmsg` 返回成功不代表内核接受；真正的结果在 `NLMSG_ERROR` 的 `error` 字段（`-EINVAL`/`-EPERM`/`-EEXIST`）。
- `dmesg -w` 盯 `refcount_t: underflow; use-after-free` 与 `net/xfrm/xfrm_state.c` 的 `WARN`，这是最早、最便宜的可观测信号。
- 崩溃后先看 `slab-use-after-free` 的 "Freed by task" 那一栏，是哪个用户态线程调的 `DELSA`，就知道该放大哪条路径。
- 抓栈前先 `dmesg -c` 清零，否则历史日志会把本次的分配栈与释放栈挤掉，只剩一行 `BUG:`。
- 把 `/proc/sys/kernel/panic_on_warn` 设成 0，否则第一次 `refcount_t` 告警就直接 panic，后面的栈全拿不到。
- 区分"真 UAF"与"告警后的连带崩溃"：前者有 `Freed by task`，后者只有 `WARNING` + `refcount_t` 行号，处理顺序完全不同。
- 5.15 之后 `ip xfrm state add` 会自动补 `XFRMA_SA`、`XFRMA_MARK` 等属性，手搓报文要显式对齐，否则 `verify_newsa_info` 里对应分支根本进不去。
- 开 `CONFIG_DEBUG_LIST` 时，四条 hlist 的 `pprev` 被污染会先在 `__list_del_entry_valid` 报错；它出现在 `xfrm_state_delete` 之前，说明"摘链没摘干净"。

### 6. 利用路线：占位对象选择与 hardening 约束

- 先分类原语：能拿到的是"UAF 后重占位"还是"线性堆溢出改相邻对象"。前者靠删除竞态，后者靠 algo 长度或模板拷贝越界。
- 占位第一原则是**同 cache**：`xfrm_state` 在普通 `kmalloc-1k` 语义域，而 `msg_msg`、`pipe_buffer` 这类 `GFP_KERNEL_ACCOUNT` 的对象在 `kmalloc-cg-1k`，两者永不相交。
- 可用的非 accounted 占位：`setxattr` 的临时缓冲、`sendmsg` 造的 `sk_buff` 线性区（`kmalloc_reserve`）、`add_key` 的 `user_key_payload`（注意 quota 与 cgroup 记账差异）。
- 占位成功判据：`XFRM_MSG_GETSA` 回读到的 `saddr`/`id`/`encap` 被你写入的图案污染，或 `curl.bytes` 变成非零垃圾值。
- 回调劫持的现实目标不是 `curl`（它只有 `bytes`/`packets`/`add_time`/`use_time` 四个计数器），而是 `xs->type`；`curl` 被写花只说明覆写深度已越过前段字段，可用来反推偏移。
- `xs->type` 指向的是 `struct xfrm_type`，改它等于改 `input`/`output` 两个函数指针的落点，但需要一次内核基址泄露来指向自己的 gadget。
- 更省事的是改 `xs->encap` 或把整个对象伪造成"看起来合法"的 SA，让 `esp_input` 走到你能控制的分支去。
- 线性溢出路线：从短分配的 `xfrm_algo_auth` 溢出到相邻 `xfrm_state`，优先改相邻对象的 `refcnt`（制造第二个可控 UAF），而不是直接改指针。
- `CONFIG_SLAB_FREELIST_HARDENED` 用 `ptr ^ random ^ swab(addr)` 混淆并校验 freelist 指针，"直接写 freelist 拿任意分配"的老套路失效。
- `CONFIG_RANDOM_KMALLOC_CACHES`（6.6 起）按调用点哈希把 `kmalloc-1k` 拆成 16 个随机命名的 cache，占位对象必须与 `xfrm_state_alloc` 同族才能落到同一 cache，"随便找个 1k 对象"不再成立。
- `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 会把新分配清零，"靠刚 free 的残留数据骗过校验"的写法失效，只能在同一 cache 内做 groom 而不是依赖脏数据。
- `CONFIG_RANDOM_KMALLOC_CACHES` 打开时更现实的路线是数据泄露：让污染对象经 `GETSA` 回读 `saddr`/`id`/`encap`，把相邻对象的指针读出来，再决定第二阶段。
- KASLR 只影响最终回调目标与内核基址，本主题的溢出基本发生在 slab 上，所以泄露优先级高于布局。
- 收尾仍是 `commit_creds(prepare_kernel_cred(NULL))`；若只能写数据不能调函数，就转向 `modprobe_path`、`core_pattern` 这类纯数据目标（受 `CONFIG_STATIC_USERMODEHELPER` 限制）。
- 提权后记得 `setns` 回初始 netns 与 mount ns 再读 flag，否则拿到的还是自己命名空间里的视图。

## 攻击链与解题流程

### Step 1：确认攻击面与权限

**目的**：判断能不能自造 netns 拿 `CAP_NET_ADMIN`，还是必须借已有的 setuid 封装。
**命令**：`unshare -Urn sh -c 'ip xfrm state'`；`cat /proc/net/xfrm_stat`；`zcat /proc/config.gz | grep XFRM`
**失败分支**：`unshare: Operation not permitted` → user ns 被关或 seccomp 拦了 `unshare`，退回找 `ip`/`setkey` 的 setuid 封装或容器内已有 `NET_ADMIN`。

### Step 2：建立最小可用 IPsec 环境

**目的**：让 ESP 输入/输出路径真的被走到，拿到 `/proc/net/xfrm_stat` 的基线计数。
**命令**：veth 建链 + `ip xfrm state add` + 双向 `ip xfrm policy add` 三条，然后 `ping -c1` 对端
**失败分支**：`RTNETLINK answers: Operation not permitted` → 权限没映射成功；`No such file or directory` → `CONFIG_INET_ESP` 没编进内核，换 AH 或直接控制面攻击。

### Step 3：定位缺陷并写最小触发器

**目的**：把崩溃点收敛到 `xfrm_state.c` 或 `xfrm_user.c` 的具体一行。
**命令**：`socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM)` + `sendmsg` 手搓 `NEWSA`/`DELSA`/`NEWPOLICY`
**失败分支**：返回 `NLMSG_ERROR -EINVAL` 但不崩 → 校验层先挡住了，回头对 `nlmsg_len`、每个 `nla_len`、`alg_key_len` 逐个对齐后再变异。

### Step 4：堆布局与占位

**目的**：把 UAF 或越界写变成可控的读/写原语。
**命令**：`/proc/slabinfo` 或 `bpftrace` 观察 `xfrm_state` cache 的 active 数，再用非 accounted 的 1k 分配循环 groom
**失败分支**：占位对象怎么都不命中 → 检查 cg 归属（`kmalloc-cg-1k` 还是 `kmalloc-1k`）与 `RANDOM_KMALLOC_CACHES` 是否把 cache 拆开。

### Step 5：稳定化与取 flag

**目的**：把偶发竞态拉到可复现，再落最终提权原语。
**命令**：多线程交替 `DELSA`/发包 + `tc netem` 延时，成功后 `setns` 回初始命名空间读 flag
**失败分支**：成功率低于 5% → 用 `ALLOCSPI` 回绕或 `FLUSHSA` 批量制造更长窗口，必要时改成纯数据目标（`modprobe_path`）避开函数指针。

## 常见变体与绕过

- **删/收竞态 UAF**：`DELSA` 与软中断同时持有同一 `xfrm_state`，`refcnt` 在真正用完前归零；判据是 `refcount_t: underflow` 紧跟一条 `slab-use-after-free`。
- **模板数组越界**：`XFRMA_TMPL` 的条数超过 `XFRM_MAX_DEPTH`，`copy_from_user_tmpl` 按用户态计数写入 `xfrm_vec`；判据是 `NEWPOLICY` 成功后相邻 1k 堆内容被模板数据污染。
- **algo key 长度混用**：`alg_key_len` 按比特声明、拷贝按字节，短分配长拷贝；判据是 `GETSA` 回读到本对象之外的字节。
- **ALLOCSPI 回绕**：`min/max` 不合法让 SPI 搜索绕回 0 自旋或重复分配；判据是 `xfrm_state` 数量异常增长且软锁死告警出现。
- **policy 替换 UAF**：`NLM_F_REPLACE` 插入同 `(index, dir)` 的 policy 会释放旧对象，而 `dst->xfrm` 仍指着它；判据是并发发包时崩在 `xfrm_policy_check`。
- **secpath 隐式引用**：`skb` 的 secpath 条目不独立计数，SA 删除后 skb 还在队列里；判据是给链路加 `netem` 延迟后命中率显著上升。
- **NAT-T 端口混淆**：`XFRMA_ENCAP` 的 `encap_sport/dport` 让 `esp_input4` 走错 UDP 封装分支；判据是 `XfrmInNoStates` 只在特定端口组合下增长。

## 工具与脚本模板

- `ip xfrm state/policy`：控制面构造与回读，`ip -s xfrm state` 直接看 `curl.bytes`/`curl.packets`。
- `ip netns` + veth：造隔离双端链路，`ip netns exec` 里跑发包程序，避免污染宿主网络。
- `unshare -Urn`：一行拿到 netns 与映射后的 `CAP_NET_ADMIN`，最省事的前置条件。
- `socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM)`：绕过 `ip` 直接控制 `nlmsg_len`/`nla_len`，做字段级越界实验必备。
- `nstat -az` / `cat /proc/net/xfrm_stat`：确认 `XfrmInNoStates`/`XfrmInStateInvalid` 是否随发包增长。
- `bpftrace`：`kprobe:xfrm_state_hold`、`kprobe:xfrm_state_put`、`kprobe:xfrm_state_delete` 三处统计调用次数与栈。
- `slabinfo -a` 或 `/proc/slabinfo`：看 `xfrm_state` 所在 cache 的 active/num，判断占位是否进了同一个 cache。
- `pahole -C xfrm_state vmlinux`：dump 真实字段偏移，不要照源码猜，编译选项会改布局。
- `qemu-system-x86_64` + KASAN 内核：`-append "console=ttyS0 kasan_multi_shot=1"` 让一次启动能抓多轮崩溃。
- `tc qdisc add dev v0 root netem delay 50ms`：放大 UAF 窗口，把偶发变稳定。
- `crash`/`gdb vmlinux` + `lx-symbols`：对 vmcore 做结构体走查，确认 `km.state` 与 `refcnt` 的最终值。
- 最小 netlink 发送骨架（字段级变异的起点）：

```
int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
char buf[512] = {0};
struct nlmsghdr *nlh = (void *)buf;
struct xfrm_usersa_info *si = (void *)(nlh + 1);
nlh->nlmsg_type  = XFRM_MSG_NEWSA;
nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL;
nlh->nlmsg_len   = NLMSG_LENGTH(sizeof(*si));
struct iovec iov = { buf, nlh->nlmsg_len };
struct msghdr msg = { .msg_name = &sa, .msg_namelen = sizeof(sa), .msg_iov = &iov, .msg_iovlen = 1 };
sendmsg(fd, &msg, 0);
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ip xfrm state add` 报 `RTNETLINK answers: Invalid argument` | `sel`/`id.family` 与 `mode` 组合非法，或 `reqid` 没填 | 先用 `pahole` 对字段，`mode transport` 时 `sel` 留空、`reqid` 给非零值 |
| ESP 包发出去了但 `XfrmInPkts` 不动 | 对端缺入向策略，或 `spi`/`daddr` 对不上 `byspi` 哈希键 | 补 `ip xfrm policy add dir in`，再核对 netlink 里 `spi` 是否按网络序填写 |
| `NLMSG_ERROR` 的 error 是 0 但对象没建 | 没带 `NLM_F_ACK`，解析失败的消息被静默丢弃 | 每发必带 `NLM_F_ACK`，把 `nlmsgerr.error` 打出来 |
| KASAN 报 `slab-out-of-bounds` 落在 `xfrm_algo_auth` | `alg_key_len` 是比特，拷贝长度没换算成字节 | 打印 `(alg_key_len+7)/8` 与 `nla_len - NLA_HDRLEN` 对比 |
| 占位对象怎么都不命中 | 目标在 `kmalloc-cg-1k` 而你用了 `kmalloc-1k`（或相反） | 查 `/proc/slabinfo` 两个 cache 的 active 数，换非 accounted 的 1k 分配 |
| 偶发崩溃、复现率极低 | 窗口在微秒级，且 RCU 宽限期又额外推迟了释放 | `tc netem` 加延迟 + 多线程交替 `DELSA`/发包，把窗口拉到毫秒级 |

- 验证：`pahole -C xfrm_state vmlinux | grep -E 'refcnt|km.state|type|curl'`，确认偏移与目标内核版本一致，别拿错版本源码硬套。
- 验证：`bpftrace -e 'kprobe:xfrm_state_put { @[kstack] = count(); }'` 跑一轮，同步路径下 `hold`/`put` 应恰好配对，多出来的调用点就是缺陷处。
- 验证：删除后立刻 `ip xfrm state` 应查不到该 SA；还能查到说明 `DELSA` 只改了 `km.state` 没摘链。
- 验证：`grep -c . /proc/net/xfrm_stat` 的项数要与内核 `LINUX_MIB_XFRM*` 枚举对齐，对不上说明版本或 config 与预期不同，先修环境再谈利用。

## 进阶方向

1. `xfrm_policy` 的 `bundles` 哈希缓存与 policy 删除之间的生命周期，是否存在与 SA 侧完全对称的 UAF。
2. `CONFIG_XFRM_OFFLOAD` 下 `xfrm_dev_offload` 的 `xso` 字段与驱动回调，是否提供新的可控函数指针槽位。
3. `XFRM_MSG_MIGRATE`（依赖 `CONFIG_XFRM_MIGRATE`）在跨 netns 迁移时的两次查找，引用计数是否严格配对。
4. 6.x 新增的 `espintcp` 把 ESP 封进 TCP，`sock` 与 `xfrm_state` 相互引用，释放顺序是否引入新的 use-after-free。
5. `CONFIG_XFRM_INTERFACE` 的 `ip link add xfrm0 type xfrm` 把 SA 挂到 `net_device`，`dev->xfrm` 在 `ip link del` 与收包并发时的释放顺序。
6. ESN 分支 `XFRMA_REPLAY_ESN_VAL` 里 `bitmap` 是变长分配，`replay_window` 与 `bmp_len` 的一致性校验是否完备。
7. 与 netfilter 的交互：`xfrm_policy_check` 与 `nf_conntrack` 在同一个 skb 上的 secpath 生命周期，能否用 `NFQUEUE` 人为延长窗口。
8. 对 `XFRM_MSG_*` 做结构化字段变异 fuzz，重点看"校验时用一份字段、使用时用另一份"的 TOCTOU 型不一致。

## 参考来源

- Linux 内核源码 `net/xfrm/xfrm_state.c`、`net/xfrm/xfrm_user.c`、`net/ipv4/esp4.c`（子系统权威实现与校验逻辑）
- RFC 4303：IP Encapsulating Security Payload (ESP)，报文格式与 SPI 语义
- RFC 4302：IP Authentication Header，AH 输入路径与认证长度
- RFC 2367：PF_KEY Key Management API，可与 `NETLINK_XFRM` 的字段语义对照
- iproute2 的 `ip-xfrm` 手册页，`ip xfrm state/policy` 的参数与内核字段映射
- Linux 内核文档 `Documentation/networking` 下的 XFRM 章节与 `refcount_t` 使用规范
