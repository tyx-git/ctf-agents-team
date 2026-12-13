---
title: "CTF Pwn - 网络栈 sk_buff 与内核堆布局"
categories: ["pwn"]
topics:
  - "sk_buff 的 head/data/tail 与线性区"
  - "skb 分配尺寸与 kmalloc 缓存换算"
  - "msg_msg 与 skb 的交叉布局"
  - "netfilter/socket 路径的溢出模式"
  - "crash 与 gdb 的内核堆调试"
signals:
  - "/proc/slabinfo 出现 skbuff_head_cache 且 objsize 为 256"
  - "崩溃栈含 __alloc_skb、skb_release_data 或 kfree_skb"
  - "题目给 socketpair/sendmsg/AF_PACKET 等网络原语"
  - "slab-out-of-bounds 报告的内存紧邻 skb_shared_info"
  - "内核版本与 netfilter 相关 CVE 的修复区间重合"
  - "dmesg 出现 BUG: KASAN: slab-out-of-bounds in skb_"
  - "目标进程可 unshare(CLONE_NEWUSER|CLONE_NEWNET)"
  - "存在 /proc/net/netfilter 或 nft 可用的 netns"
load_when: "漏洞或利用原语落在网络子系统（socket、netfilter、协议栈）且需要在 kmalloc 缓存里做对象布局时加载本文"
---

# CTF Pwn - 网络栈 sk_buff 与内核堆布局

> **适用版本**：Linux 4.14–6.8；`skbuff_head_cache` 对象 256 字节，`skb_shared_info` 为 0x140 字节（随 `MAX_SKB_FRAGS` 变化）；msg_msg 头 0x30 字节
> **最后更新**：2026-12-13
> **覆盖**：skb 结构与内存布局、尺寸→缓存换算、与 msg_msg 的交叉布局、netfilter 溢出模式、堆调试手段
> **参考**：内核 `include/linux/skbuff.h` 与 `net/core/skbuff.c`、`msg_msg` 实现、公开 netfilter CVE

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

网络子系统的堆利用有个固定套路：skb 的数据区是"长度完全由报文决定"的 kmalloc 分配，因此它既是最好用的堆喷器，也是最常见的溢出受害者。先判断题目给的是哪一种。

- 看到 `/proc/slabinfo` 里 `skbuff_head_cache` 的 objsize 是 256、且 `active_objs` 随发包量增长 → 说明每个 skb 的元数据固定占一个 256 字节对象，可用来做精确占位。
- 看到崩溃栈出现 `__alloc_skb` → `kmalloc_reserve` → `kfree`，且 faulting address 落在某个 `kmalloc-*` 的 slab 页尾 → 说明溢出发生在 skb 数据区末端，紧邻的 `skb_shared_info` 是第一个被踩的结构。
- 看到 KASAN 报告 `slab-out-of-bounds` 且对象名是 `kmalloc-1024` 之类，同时调用栈里有 `memcpy`/`skb_put` → 说明是"按报文长度拷贝但缓冲区不够"的经典模式。
- 看到题目提供 `socketpair(AF_UNIX, SOCK_DGRAM)` 或 UDP socket → 说明可以用 `sendmsg` 精确控制一次 `kmalloc` 的大小与内容，这是最便宜的堆喷原语。
- 看到题目要求 `CAP_NET_RAW` 或允许 `AF_PACKET` → 说明可以用 `PACKET_TX_RING` 做批量、低开销的 skb 分配。
- 看到可用 `unshare(CLONE_NEWUSER|CLONE_NEWNET)` → 说明可以在自己的 netns 里用 netfilter（nft/iptables），对应 CVE-2021-22555、CVE-2022-25636、CVE-2024-1086 这一大类。
- 看到 `dmesg` 里 `general protection fault` 的 RIP 在 `skb_release_data` 或 `kfree_skb` → 说明 `skb->head` 指针被踩，属于"数据区溢出改到了元数据"。
- 看到 `msg_msg` 的 `m_ts` 被改大后 `msgrcv` 读到超长数据 → 说明 msg_msg 与 skb 的交叉布局已成立，可以做任意读。
- 看到内核版本在 5.16.2 之前且有 netfilter 可用 → 说明 CVE-2022-0185（fs_context）之外还可以试 netfilter 系列，先按补丁版本筛选。
- 看到崩溃只在多包并发时出现 → 说明是竞态或 per-CPU 缓存相关，绑核并降低并发再复现。
- 看到 `/proc/net/protocols` 里 `PACKET`/`RAW` 的 `memory` 被限制 → 说明发送缓冲区受 `net.core.wmem_max` 约束，喷的量可能不够。
- 看到容器里 `CAP_NET_ADMIN` 存在但 `CAP_SYS_ADMIN` 缺失 → 说明 netfilter 规则可写，仍能触发 nft 路径的漏洞。

决策路径：

- 有任意长度的 `sendmsg` 且无过滤 → 直接用 skb 数据区做堆喷，选目标缓存反推报文长度。
- 漏洞是 netfilter 的栈/表溢出 → 用 msg_msg 占位（头 0x30 可控、可读回），比 skb 更好观测。
- 需要泄露内核指针 → 优先 `msg_msg` 的越界读，或改 `skb->len` 后 `recvmsg` 读回相邻对象。
- 只拿到 skb 元数据覆盖 → 改 `skb->head`/`destructor_arg` 走任意读写或控制流，但要注意 `skb_release_data` 的引用计数。
- 目标内核开了 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` → 新分配清零，靠残留指针的写法失效，改用"先占位再释放"的顺序。
- 只有 UDP 且无 `CAP_NET_ADMIN` → 用 `SO_SNDBUF` 调到上限内，靠多 socket 分摊。

按序补测清单（命中即止）：

```bash
uname -r
awk '/skbuff_head_cache|kmalloc-1024|kmalloc-512/' /proc/slabinfo
cat /proc/sys/net/core/wmem_max /proc/sys/net/core/rmem_max
capsh --print | grep -E 'net_admin|net_raw|sys_admin'
unshare -Urn true && echo netns-ok
nft list ruleset 2>&1 | head -3
```

## 核心知识点

### sk_buff 的三段结构与线性区

- `struct sk_buff` 是元数据，本身约 0xe0 字节，由 `skbuff_head_cache`（objsize 256）分配；它不存放报文内容，只持指针。
- 报文内容在 `skb->head` 指向的独立缓冲区里，`data` 与 `tail` 是相对 `head` 的偏移，`end` 是可用数据区长度。
- 布局是 `[head, head+end)` 放报文，`[head+end, head+ksize)` 放 `skb_shared_info`；`skb_shinfo(skb)` 就是 `head + end` 处的结构。
- `skb_shared_info` 在 `MAX_SKB_FRAGS=17` 的 x86_64 上是 0x140 字节，内含 `frags[]`、`frag_list`、`dataref`、`destructor_arg`，是溢出最先踩到的目标。
- `skb->len` 是线性区 + 分片的总长度，`skb->data_len` 是分片部分，`skb_headlen()` = `len - data_len` 才是线性区可读长度。
- `skb_put()` 增加 `tail` 并返回可写指针，`skb_push()` 减少 `data`，两者都只改偏移，不做容量检查——溢出正是从这里发生。
- `skb->users`（4.14 起是 `refcount_t`）控制元数据生命周期，`skb->head` 的释放由 `skb_shared_info.dataref` 控制，两者不同步是很多 UAF 的根源。
- `skb->destructor` 与 `skb_shinfo(skb)->destructor_arg` 在 `skb_release_head_state()` 里被调用，是控制流劫持的经典落点。
- `skb->cb[48]` 是各协议私有区，网络层与链路层会复用同一块，跨层时被覆盖是逻辑 bug 的常见来源。
- TCP 的 `skb->head` 用 `kmalloc_reserve` 分配时会尝试 `ksize()`，实际可用内存可能大于请求，`SKB_WITH_OVERHEAD(ksize)` 会把多余空间算进 `end`。

```c
/* 关键字段（顺序与内核版本相关，仅示意布局关系） */
struct sk_buff {
    struct sk_buff *next, *prev;      /* 链表 */
    struct sock    *sk;               /* 归属 socket */
    char            cb[48];           /* 各层私有 */
    unsigned int    len, data_len;    /* 总长 / 分片长 */
    __u16           mac_len, hdr_len;
    sk_buff_data_t  tail, end;        /* 相对 head 的偏移 */
    unsigned char  *head, *data;      /* 缓冲区与当前数据 */
    unsigned int    truesize;
    refcount_t      users;
    /* ... destructor / dev / tstamp / 各类 offload 字段 ... */
};
```

### 尺寸换算：报文长度决定缓存

- 分配公式：`alloc_size = SKB_DATA_ALIGN(payload) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info))`，其中 `SKB_DATA_ALIGN(x) = (x + 63) & ~63`。
- 在 0x140 字节的 `skb_shared_info` 下，`payload + 0x140` 落在哪个区间就进哪个缓存：payload 0x2c0（704）恰好凑成 1024，进 `kmalloc-1024`。
- 反过来推：要落进 `kmalloc-N`，取 `payload = N - 0x140`，再向上对齐到 64；payload 为 0 时仍有 0x140 的头部开销，所以最小的 skb 数据区也在 `kmalloc-512` 附近。
- 元数据走 `skbuff_head_cache`，与数据区完全分离；想让元数据与数据区相邻是不可能的，必须分别布局。
- 报文被 clone 时 `skb_clone()` 只复制元数据并 `dataref++`，共享同一 `head`；`pskb_copy()` 才复制数据区。
- `skb_copy()` 会新分配一个"够大"的缓冲区，`skb_copy_expand()` 可指定 headroom，是制造特定尺寸分配的便捷接口。
- 分片（frags）走 `skb_frag_t` 指向的页，不占 kmalloc；想只用线性区就不要走 `sendfile`/`splice`/`MSG_ZEROCOPY`。
- UDP 与 AF_UNIX 的 `SOCK_DGRAM` 都在 `sendmsg` 里做 `sock_alloc_send_skb`，长度直接来自用户，最适合做精确喷。
- `SO_SNDBUF` 上限受 `net.core.wmem_max` 约束，普通用户默认几十 KB，喷几百个 skb 就会 `ENOBUFS`；多开 socket 或收包线程可以绕过。
- `sendmmsg` 一次提交多条，减少 syscall 开销；`MSG_MORE` 会合并到同一个 skb，反而破坏尺寸控制，喷的时候不要加。

| 目标缓存 | payload 长度 | 备注 |
| --- | --- | --- |
| `kmalloc-512` | 0x140–0x1c0 | 与 msg_msg 头 + 小消息重叠 |
| `kmalloc-1024` | 0x1c1–0x2c0 | 最常用的喷点 |
| `kmalloc-2048` | 0x2c1–0x6c0 | 适合放大后做越界读 |
| `kmalloc-4096` | 0x6c1–0xec0 | 接近整页，注意 order 变化 |

### msg_msg：与 skb 交叉布局的另一半

- `struct msg_msg` 头是 0x30 字节：`m_list`（16）、`m_type`（8）、`m_ts`（8）、`next`（8）、`security`（8）。
- 单条消息超过 `DATALEN_MSG`（`PAGE_SIZE - 0x30` = 0xfd0）时，剩余部分挂到 `msg_msgseg` 链上，每段头 8 字节。
- `msg_msg` 的分配尺寸 = 0x30 + `min(len, 0xfd0)`，因此 `len` 决定缓存；要落 `kmalloc-1024`，`len` 取 0x400 左右。
- 与 skb 的交叉：skb 数据区末尾有 0x140 的 `skb_shared_info`，两者在同一缓存里相邻时，溢出 skb 会先踩到邻居的 `msg_msg` 头。
- 反过来，用 `msg_msg` 占住 skb 释放后的空位，再让 skb 数据覆盖 `m_ts`，就能让 `msgrcv` 读到超出原长度的相邻数据，拿到内核指针。
- `m_list.next/prev` 是双向链表指针，被踩后会形成任意写（unlink 场景），但现代内核有 `CONFIG_DEBUG_LIST` 检查，成功前多半先 panic。
- `msg_msgseg->next` 被踩可直接做出任意地址读：`msgrcv` 会顺着 `next` 把"段"拷回用户空间。
- `msg_msg` 的分配受 `kernel.msgmni`/`msgmax` 限制，`msgsnd` 失败先查 `/proc/sys/kernel/msgmax`。
- 与 skb 相比，msg_msg 的优势是"可读回、可校验"，劣势是每次都要 `msgget` 一个队列，句柄管理麻烦。
- 两者可以混用：skb 做喷，msg_msg 做"哨兵"，被踩后立刻能从 `msgrcv` 的返回值看出偏移。

```bash
# 用 ipcs 观察 msg 队列占用，确认喷的规模
ipcs -q
cat /proc/sys/kernel/msgmax /proc/sys/kernel/msgmnb /proc/sys/kernel/msgmni
# 观察 skb 缓存变化
watch -n0.5 "grep -E 'skbuff_head_cache|kmalloc-1024' /proc/slabinfo | awk '{print \$1,\$2,\$3}'"
```

### netfilter 与 socket 路径的溢出模式

- 用户态可控长度 + 内核按长度拷贝，是这一类的共同点：`nft_payload`、`xt_compat`、`esp6_output_head` 都栽在这上面。
- CVE-2021-22555：`xt_compat_target_from_user` 在 32 位兼容转换时按错误长度清零，越界写约 0x2 字节的 0，公开利用用 msg_msg 把 OOB 放大成任意读写。
- CVE-2022-25636：`nft_fwd_dup_netdev_offload` 在一组 netdev 指针上做批量写入，越界覆盖相邻对象，属于"表项数量与分配数量不一致"。
- CVE-2022-27666：`esp6` 的输出路径把 ESP 头塞进线性区时长度计算错误，造成 skb 到 skb 的堆溢出，溢出内容与报文完全可控。
- CVE-2024-1086：`nf_tables` 的 verdict 处理存在 double free，被利用成 UAF 后在野提权；判据是内核在 6.8 之前且允许非特权 userns。
- 共同前提：能在自己的 netns 里写规则（通常需要 userns 或 `CAP_NET_ADMIN`），否则连触发点都到不了。
- 溢出内容受协议字段限制：nft 的表达式数据、ESP 的 SPI/序列号都在报文里，构造时要按协议格式拼，不能随便填。
- 触发后先看 `dmesg` 的 first oops：`RIP` 在 `memcpy`/`skb_put` 说明是写越界，`RIP` 在 `kfree` 说明是对象生命周期问题。
- 这类漏洞的利用顺序几乎固定：KASLR 泄露 → 堆地址泄露 → 任意写 → 改 `modprobe_path` 或 cred。

### 堆调试：从 oops 反推布局

- `slub_debug=FZPU` 打开 SLUB 的完整性检查（`F` 隔离、`Z` 填充、`P` 毒化、`U` 用户跟踪），能在第一次越界时就 panic，方便定位。
- `/sys/kernel/slab/<cache>/` 下有 `object_size`、`objs_per_slab`、`cpu_partial`、`slabs`、`align`，是算布局最直接的来源。
- `crash` 工具可以用 `kmem -S <cache>` 遍历 slab 中的对象，用 `rd` 读内存，适合没有 KASAN 的现场。
- gdb 挂 qemu 时用 `lx-symbols` 加载内核符号，`p *(struct sk_buff *)addr` 能直接看字段；`container_of` 反推 `msg_msg` 也一样。
- KASAN 的报错会打印"对象属于哪个缓存、分配栈、释放栈"，是判断"谁踩了谁"最快的证据。
- `bpftrace -e 'kprobe:__alloc_skb { @[kstack] = count(); }'` 可以统计哪些路径在分配 skb，帮助确认喷点。
- 复现时把 `panic_on_oops=0` 与 `oops=panic` 关掉，让一次失败不至于重启整台机器。
- `CONFIG_DEBUG_LIST`、`CONFIG_SLAB_FREELIST_HARDENED`、`CONFIG_INIT_ON_ALLOC` 会改变失败形态，本地与线上要分别校准。
- 记录每次喷的地址（通过 msg_msg 的 m_list 指针泄露）能画出堆的"水位"，比盲目重试有效。

```bash
# qemu + gdb：断在 skb 释放处，检查 head 与 shinfo
qemu-system-x86_64 -kernel bzImage -initrd rootfs.cpio \
  -append "console=ttyS0 nokaslr slub_debug=FZPU" -s -S -nographic
gdb -q vmlinux -ex 'target remote :1234' \
  -ex 'b skb_release_data' -ex 'b __kmalloc' -ex c
```

### 从堆原语到提权

- 有了任意读，先泄露 `kernel_base`（从 `sk_buff` 的 `destructor` 或 `msg_msg` 相邻的函数指针）与当前 `task_struct` 地址。
- 有了任意写，最省事的是 `modprobe_path`（覆盖成 `/tmp/x`，触发未知二进制格式），其次 `core_pattern`，最后才是改 cred。
- 若 `CONFIG_STATIC_USERMODEHELPER` 打开，`modprobe_path` 失效，必须回到 cred 或 `poweroff_cmd`。
- `modprobe_path` 的触发：执行一个 magic 不对的可执行文件，内核调 `call_modprobe`，以 root 跑 `modprobe_path`。
- 改 cred 需要先泄露 `task_struct`：可从 `current` 的 `thread_info`/`stack` 反推，或从 `sk_buff->sk` 找到 `socket` 再找 `task`。
- 提权后立刻 `setresuid(0,0,0)` 固化，再起 shell；只改 `cred` 指针而不改 `real_cred` 会在 `execve` 时被打回。
- 收尾：恢复被改的全局变量，否则机器上的其他进程会随机 panic，CTF 里可能直接判失败。

## 攻击链与解题流程

### Step 1 识别可用的网络原语

**目的**：确认能不能发包、能不能写 netfilter 规则、能不能建 netns，决定走 skb 喷还是 netfilter 触发。

**命令**：

```bash
uname -r
capsh --print | grep -E 'net_raw|net_admin|sys_admin'
python3 -c 'import socket;s=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM);print("unix-dgram-ok")'
unshare -Urn nft list ruleset 2>&1 | head -3
```

**失败分支**：`unshare` 被拒但已有 `CAP_NET_ADMIN` 时，直接在当前 netns 写规则并做好清理；两者都没有时只能用 `AF_UNIX` 的 skb 路线，放弃 netfilter 触发点。

### Step 2 反推目标缓存并校准喷点

**目的**：确定"发多大报文能落进目标缓存"，并用 slabinfo 验证。

**命令**：

```bash
python3 spray.py --size 0x2c0 --count 256 --sock unix
grep -E 'kmalloc-1024|skbuff_head_cache' /proc/slabinfo
```

**失败分支**：slabinfo 没变化说明报文被合并或走了分片，检查是否用了 `MSG_MORE`/`splice`；`active_objs` 涨了但目标对象没被覆盖，说明尺寸差了一个缓存，按 64 字节步进重扫。

### Step 3 堆整形：把受害者放到喷点旁边

**目的**：通过"先占满、再释放、再喷"的顺序，让目标对象与喷出的 skb 在物理上相邻。

**命令**：

```bash
./groom --fill 512 --holes 64 --hole-size 0x400
./trigger --once            # 只触发一次，观察是否命中
dmesg | tail -20
```

**失败分支**：命中率极低时改用"页级"思路：先填满整页再整页释放，让喷点从同一页分配；仍不行则检查 `cpu_partial`，把进程绑到单核并关掉中断噪声。

### Step 4 触发溢出或 UAF

**目的**：让漏洞路径写坏相邻对象，并立刻用可读回的原语确认。

**命令**：

```bash
./exploit --stage=overflow --delta 0x20
./exploit --stage=check --msgid 3      # 读回哨兵，确认 m_ts 被改
dmesg | tail -5
```

**失败分支**：一触发就 panic 说明溢出量过大踩到了不可恢复字段，把 `delta` 从 0x20 递减到 0x8 试；没有 panic 也没有效果，说明溢出方向反了（向低地址写），调整喷点顺序。

### Step 5 泄露、写全局变量、提权

**目的**：把"相邻对象被改"升级成任意读写，再落成 root。

**命令**：

```bash
./exploit --stage=leak-kbase
./exploit --stage=write --addr $MODPROBE_PATH --data /tmp/x
echo -ne '\xff\xff\xff\xff' > /tmp/dummy && chmod +x /tmp/dummy && /tmp/dummy
cat /proc/self/status | grep -E 'Uid|CapEff'
```

**失败分支**：泄露失败时改用 `msg_msgseg->next` 做任意读；`modprobe_path` 写入成功但不执行，检查 `CONFIG_STATIC_USERMODEHELPER` 与 `/proc/sys/kernel/modprobe` 是否只读；仍不行则改 cred 路线。

## 常见变体与绕过

- **纯 skb 数据区溢出**：payload 直接写穿 `skb_shared_info`；判据是 KASAN 的越界对象名为 `skbuff_head_cache` 或相邻 `kmalloc-*`。
- **msg_msg 交叉布局**：用 0x30 头 + 数据块占位，改 `m_ts` 做越界读；判据是 `msgrcv` 返回长度大于 `msgsnd` 时的长度。
- **skb 元数据覆盖**：改 `skb->head` 指向伪造缓冲区，`recvmsg` 时读回任意内存；判据是同一 socket 两次 `recv` 得到不同来源的数据。
- **destructor 劫持**：覆盖 `skb_shinfo()->destructor_arg` 与 `skb->destructor`，在 `kfree_skb` 时触发；判据是 oops 的 RIP 落在被覆盖的地址上。
- **AF_PACKET 环形缓冲**：用 `PACKET_TX_RING` 批量发包，降低 syscall 开销；判据是 `tpacket_stats` 的发送计数与 slabinfo 同步增长。
- **netfilter 表达式溢出**：按 nft 规则格式构造超长表达式；判据是 `nft` 提交成功但 `dmesg` 出现 `slab-out-of-bounds`。
- **double free 转 UAF**：如 CVE-2024-1086，先释放再让 skb/msg 占位；判据是 `dmesg` 的 `Object already free` 与后续任意读同时成立。
- **page-level 回收**：当对象太小无法精确命中时，把整页退回 buddy 再整页接管；判据是 slabinfo 中该缓存的 `slabs` 下降。
- **禁用 userns 的绕过**：用已有 `CAP_NET_ADMIN` 的 netns 或 `nf_tables` 的 `NETLINK` 直接下发；判据是 `nft list ruleset` 在无 userns 时仍可执行。
- **KASAN 环境适配**：KASAN 会放大对象间距并改变相邻关系，喷点尺寸要在开/关 KASAN 两种内核上分别校准。

## 工具与脚本模板

| 工具 | 用途与关键参数 |
| --- | --- |
| `socketpair`/`sendmsg` | 精确控制一次 skb 数据区的尺寸与内容 |
| `sendmmsg` | 批量发包，降低 syscall 开销 |
| `msgsnd`/`msgrcv` | msg_msg 喷与越界读回 |
| `ipcs -q` | 查看消息队列占用，确认喷的规模 |
| `ss -m` | 看 socket 的内存占用与 skb 计数 |
| `nft`/`iptables` | 构造 netfilter 触发路径 |
| `slub_debug=FZPU` | 打开 SLUB 完整性检查，首次越界即 panic |
| `/sys/kernel/slab/<cache>/` | 读 `object_size`、`objs_per_slab`、`cpu_partial` |
| `crash` | `kmem -S` 遍历 slab、`rd` 读内存 |
| `gdb` + `lx-symbols` | 解析 `struct sk_buff`、`msg_msg` 现场 |
| `bpftrace` | 统计 `__alloc_skb`/`kfree_skb` 的调用栈 |
| `syzkaller` | 生成可复现的 netfilter 触发序列 |

最小可复制脚本（依赖 python3 标准库，用于校准喷点尺寸）：

```python
#!/usr/bin/env python3
"""按尺寸向 AF_UNIX dgram socket 喷 skb，并报告 slabinfo 差值。"""
import socket, sys, time

def slab(name):
    with open("/proc/slabinfo") as f:
        for line in f:
            if line.split()[:1] == [name]:
                p = line.split()
                return int(p[1]), int(p[2])
    return (0, 0)

def spray(size, count, sndbuf=1 << 20):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    for s in (a, b):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
    payload = b"A" * size
    sent = 0
    for _ in range(count):
        try:
            a.send(payload)
            sent += 1
        except BlockingIOError:
            b.recv(size)          # 收走一条腾出缓冲
            a.send(payload)
            sent += 1
        except OSError as e:
            print("stop:", e); break
    return sent

if __name__ == "__main__":
    size = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x2c0
    cnt = int(sys.argv[2]) if len(sys.argv) > 2 else 256
    before = slab("skbuff_head_cache")
    n = spray(size, cnt)
    time.sleep(0.1)
    after = slab("skbuff_head_cache")
    print(f"size=0x{size:x} sent={n} skb_active {before[0]}->{after[0]}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| slabinfo 完全没变化 | 报文走了 GSO/分片，或用了 `MSG_MORE` 合并 | 关掉合并，改用 `SOCK_DGRAM` 单条发送 |
| 喷了但没覆盖到目标 | 尺寸差一个缓存，`skb_shared_info` 占据了尾部 | 用 `payload = cache - 0x140` 反推，按 64 字节步进 |
| 一发包就 `ENOBUFS` | `SO_SNDBUF` 受 `net.core.wmem_max` 限制 | 多开 socket，或起收包线程持续排空 |
| 溢出后内核直接 panic | 踩到 `skb_shared_info` 的 `dataref`/`frags` | 减小溢出量，只写到目标对象的头几个字节 |
| `msgrcv` 读到乱码 | `m_ts` 被改但 `next` 链未对齐 | 先只改 `m_ts` 做小范围越界读，确认偏移 |
| 只在多线程下复现 | per-CPU 缓存与竞态 | `taskset` 绑核，降低并发后重测 |
| KASAN 下偏移全部错位 | KASAN 红区改变了对象间距 | 关 KASAN 校准布局，再开 KASAN 验证 |
| 提权后立刻掉权 | 只改了 `cred` 没改 `real_cred` | 两个都改，或在 payload 内 `setresuid(0,0,0)` |

验证判据（可证伪）：

- 验证：`/proc/slabinfo` 中目标缓存的 `active_objs` 增量约等于发包数，才说明尺寸换算正确。
- 验证：KASAN 报告的越界对象名与预期缓存一致，且分配栈来自 `__alloc_skb`，才说明喷点命中的是 skb。
- 验证：`msgrcv` 返回长度严格大于发送长度、且前 0x30 字节仍是合法 `m_type`，才算越界读成立。
- 验证：`modprobe_path` 修改后执行未知格式文件，`/tmp/x` 的 `stat` 属主为 root，才算任意写落成提权。
- 验证：连续 10 轮至少 6 轮不 panic，才算布局稳定；否则先修堆整形再谈成功率。

## 进阶方向

- 在 6.1+ 上重测 `skb_shared_info` 的大小（`MAX_SKB_FRAGS` 随 `PAGE_SIZE` 变化），给出不同页大小下的尺寸换算表。
- 研究 `MSG_ZEROCOPY` 与 `splice` 下分片 skb 的堆布局，验证"不用线性区也能做占位"是否成立。
- 对比 `CONFIG_SLAB_FREELIST_RANDOM` 开启前后同一喷法的命中率，量化随机化的实际防护效果。
- 把 `nf_tables` 的表达式长度与分配尺寸做成映射表，验证哪些表达式组合能精确落进 `kmalloc-512`。
- 用 eBPF 统计生产环境 `__alloc_skb` 的尺寸分布，评估"报文长度即分配尺寸"这一原语的可利用面。
- 验证 `PACKET_TX_RING` 在无 `CAP_NET_RAW` 的容器里是否仍能创建，给出权限边界。
- 研究 `skb->destructor_arg` 在现代内核上被 `kfree_skb` 调用的前置条件，给出可稳定触发的构造。

## 参考来源

- 内核 `struct sk_buff` 定义（字段与 `skb_shared_info`）：<https://elixir.bootlin.com/linux/latest/source/include/linux/skbuff.h>（访问于 2026-12-13）
- 内核 `net/core/skbuff.c`（`__alloc_skb` 与 `skb_release_data`）：<https://elixir.bootlin.com/linux/latest/source/net/core/skbuff.c>（访问于 2026-12-13）
- 内核 `ipc/msgutil.c`（`msg_msg` 与 `msg_msgseg` 分配）：<https://elixir.bootlin.com/linux/latest/source/ipc/msgutil.c>（访问于 2026-12-13）
- `sendmsg(2)` 手册页（`iovec`、`MSG_MORE`、`MSG_ZEROCOPY`）：<https://man7.org/linux/man-pages/man2/sendmsg.2.html>（访问于 2026-12-13）
- `socket(7)` 手册页（`SO_SNDBUF` 与协议族差异）：<https://man7.org/linux/man-pages/man7/socket.7.html>（访问于 2026-12-13）
- `packet(7)` 手册页（`PACKET_TX_RING` 与 `CAP_NET_RAW`）：<https://man7.org/linux/man-pages/man7/packet.7.html>（访问于 2026-12-13）
- 内核网络子系统文档索引（netfilter 与协议栈章节）：<https://docs.kernel.org/networking/>（访问于 2026-12-13）
- kernelCTF 公开利用集（netfilter/skb 布局实例）：<https://github.com/google/security-research/tree/master/pocs/linux/kernelctf>（访问于 2026-12-13）
- `msgget(2)` 手册页（消息队列限制与 `msgmax`）：<https://man7.org/linux/man-pages/man2/msgget.2.html>（访问于 2026-12-13）
