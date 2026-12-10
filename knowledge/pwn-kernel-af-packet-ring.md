---
title: "CTF Pwn - AF_PACKET：tpacket 环形缓冲区利用"
categories: ["pwn"]
topics:
  - "AF_PACKET 环形缓冲的 pg_vec 分层、块分配与帧布局"
  - "tpacket V1/V2/V3 帧头字段、16 字节对齐与 TP_STATUS 状态机"
  - "packet_set_ring 的校验、alloc_pg_vec 分配与 mmap 映射生命周期"
  - "帧头被内核信任后形成的越界读写与零拷贝引用原语"
  - "ring 整页释放后复用为 cred、tty_struct 的 UAF 路线"
signals:
  - "补丁只改 net/packet/af_packet.c 的 packet_set_ring 或 alloc_pg_vec，diff 只有几行校验"
  - "题目调用 setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V2) 后再设 PACKET_RX_RING/PACKET_TX_RING"
  - "ring 参数出现 tp_block_size=0x8000、tp_frame_size=0x800、tp_block_nr=4、tp_frame_nr=128 一类整数组合"
  - "帧头偏移可对照：V2 的 tp_status 在 0x00、tp_mac 在 0x0c，V3 的 tp_status 在 0x14、tp_mac 在 0x18"
  - "/proc/net/packet 可读，题目给了 veth/tun 设备或要求用 AF_PACKET 收发自定义帧"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - AF_PACKET：tpacket 环形缓冲区利用

> **适用版本**：Linux 4.19–6.6 主线，`af_packet.c` 的校验随版本增删，偏移以目标 vmlinux 的 pahole 结果为准
> **最后更新**：2026-12-10
> **覆盖**：pg_vec 分层与帧布局、V1–V3 帧头差异、packet_set_ring 的分配与回收、帧头信任原语、ring 页 UAF 与观测
> **参考**：内核源码 net/packet/af_packet.c、include/uapi/linux/if_packet.h、man 7 packet、内核文档 packet_mmap、Unit 42 的 CVE-2020-14386 分析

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

**信号：补丁只落在 `packet_set_ring` 或 `alloc_pg_vec`。** 先看 diff 删的是 `PAGE_ALIGNED(tp_block_size)`、`tp_frame_size >= min_frame_size`、`frames_per_block * tp_block_nr == tp_frame_nr` 中的哪一条：删第一条是 order 错配，删第二条是帧内越界，删第三条是 `pg_vec[]` 下标越界。

**信号：代码在 `mmap` 之后还调 `setsockopt`。** 上游在 `po->mapped != 0` 时返回 EBUSY，若补丁把这个判断提前、挪走或只判 `closing`，就能在映射仍存活时换掉 `pg_vec`，用户态保留已释放页的读写视图。

**信号：`/proc/net/packet` 可读且题目给了 veth。** 说明 socket 可枚举、帧内容可自造，用 veth 对打即可精确控制进入 ring 的每一帧长度与字节，不必等外部流量。

**判读：崩在 `tpacket_rcv` 还是 `tpacket_snd`。** 崩在 `skb_copy_bits` 或 `virtio_net_hdr_from_skb` 附近，问题在 `macoff`/`snaplen` 的算术；崩在 `pgv_to_page` 或 `skb_fill_page_desc` 附近，问题在 TX 帧头里的 `tp_mac`/`tp_net`/`tp_len` 被直接信任。

**判读：KASAN 报的是 slab 还是 page。** 报 `kmalloc-*`、`cred_jar` 说明打的是 `pg_vec` 数组或复用后的对象；报无 slab 名的整页越界说明是 ring 块 UAF，回收时要按 `pg_vec_order` 算阶数。

## 核心知识点

### 1. 三层结构与帧内布局

ring 的层次是 `struct packet_sock` → `rx_ring`/`tx_ring`（`struct packet_ring_buffer`）→ `pg_vec`（`struct pgv[]`）→ block → frame。`pg_vec` 本身是 `kcalloc(tp_block_nr, sizeof(struct pgv))` 出来的指针数组，每个元素指向一次 `__get_free_pages(order)` 的块首地址。

`frames_per_block = tp_block_size / tp_frame_size` 是整数除法，余数直接浪费；帧绝不跨块。寻址公式为 `pg_vec[position / frames_per_block].buffer + (position % frames_per_block) * frame_size`，所以 `frames_per_block` 与 `tp_frame_nr` 一旦对不上，除法的商就会跑出 `pg_vec` 数组。

帧内顺序是：帧头（V1 28 字节、V2 32 字节、V3 48 字节）→ 补齐到 16 字节 → `struct sockaddr_ll`（16 字节）→ 16 字节间隙 → 载荷。`TPACKET_ALIGNMENT` 为 16，`tp_frame_size` 必须是 16 的倍数。

`po->tp_hdrlen` 在 V1/V2 下是 48（32 字节头部对齐 + 16 字节 `sockaddr_ll`），V3 下是 64（48 字节头部对齐 + 16）。对 SOCK_DGRAM，载荷起点 `macoff = netoff = TPACKET_ALIGN(tp_hdrlen) + 16 + tp_reserve`，即 V1/V2 是 64+reserve、V3 是 80+reserve；对 SOCK_RAW，先算 `netoff = TPACKET_ALIGN(tp_hdrlen + max(maclen,16)) + tp_reserve`（开 `PACKET_VNET_HDR` 时再加 `vnet_hdr_sz`），再回退 `macoff = netoff - maclen`。

三套帧头的字段偏移完全不同，这是版本混用类题目的核心：V2 的 `tp_status` 在 0x00、`tp_len` 在 0x04、`tp_snaplen` 在 0x08、`tp_mac` 在 0x0c、`tp_net` 在 0x0e；V3 的 `tp_next_offset` 在 0x00、`tp_sec` 在 0x04、`tp_nsec` 在 0x08、`tp_snaplen` 在 0x0c、`tp_len` 在 0x10、`tp_status` 在 0x14、`tp_mac` 在 0x18、`tp_net` 在 0x1a。V1 的 `tp_status` 是 8 字节的 `unsigned long`，64 位下 `tp_len` 落在 0x08。

`TP_STATUS_*` 是所有权令牌：RX 侧 `KERNEL=0`、`USER=1<<0`、`COPY=1<<1`、`LOSING=1<<2`、`VLAN_VALID=1<<4`、`BLK_TMO=1<<5`、`VLAN_TPID_VALID=1<<6`、`CSUM_VALID=1<<7`；TX 侧 `AVAILABLE=0`、`SEND_REQUEST=1<<0`、`SENDING=1<<1`、`WRONG_FORMAT=1<<2`。同一个位在 RX/TX 下含义不同，读错方向就会把“内核正在写”当成“用户可读”。

V3 多出块描述符 `struct tpacket_block_desc`：`block_status`、`num_pkts`、`offset_to_first_pkt`、`blk_len` 与 `seq_num`，块的有效载荷从 `BLK_PLUS_PRIV(tp_sizeof_priv)` 之后开始。描述符本身也在用户可写的 ring 页里，内核的 `prb_*` 路径会读它，这是 V3 特有的一类“用户数据被当作控制信息”。

### 2. 分配、映射与回收顺序

`packet_set_ring` 的第一道门是互斥：`po->mapped != 0` 直接 EBUSY，`rb->pg_vec` 非空也 EBUSY，因此正常路径上“映射存活”与“重设 ring”不能共存。

第二道门是参数：`tp_block_size` 必须大于 0 且页对齐；`min_frame_size = tp_hdrlen + tp_reserve`；`tp_frame_size` 不小于它且 16 字节对齐；V3 还要求 `tp_block_size >= BLK_PLUS_PRIV(tp_sizeof_priv) + min_frame_size`；`frames_per_block` 不能为 0，不能超过 `UINT_MAX / tp_block_nr`，且乘回 `tp_block_nr` 必须等于 `tp_frame_nr`。

第三道是分配：`order = get_order(tp_block_size)`，`alloc_pg_vec` 先 `kcalloc` 指针数组，再逐块 `__get_free_pages(GFP_KERNEL | __GFP_COMP | __GFP_ZERO | __GFP_NOWARN | __GFP_NORETRY, order)`；高阶分配失败时退回 `vzalloc`，还失败就整组释放返回 NULL。4K/32K/64K/1M 的块分别对应 order 0/3/4/8；超过 `MAX_ORDER` 的请求会稳定失败。

分配成功后把新 `pg_vec` 换进 `rb`：`frame_max = tp_frame_nr - 1`、`head = 0`、`frame_size = tp_frame_size`、`pg_vec_len = tp_block_nr`、`pg_vec_order = order`、`pg_vec_pages = tp_block_size / PAGE_SIZE`；旧的 `pg_vec` 在解锁后按交换出来的旧 order 与旧长度释放。

`mmap` 的长度不是任意的：它必须等于 rx 与 tx 两个 ring 的 `pg_vec_len * pg_vec_pages * PAGE_SIZE` 之和，内核逐页 `vm_insert_page` 并 `atomic_inc(&po->mapped)`；`vm_ops->open/close` 在 fork、mremap 分裂时继续增减这个计数。

回收有两层门：`packet_release` 以 `closing=1` 调 `packet_set_ring` 释放两环，但 VMA 持有 `vm_file` 引用，`close(fd)` 在映射存活时并不会触发 release；真正让 ring 消失的是 `munmap` 后的最后一次 `fput`，或者用户主动用全零参数重设 ring。

重设 ring 时先 `skb_queue_purge` 掉两个队列，再在 `pg_vec_lock` 与 `rb_queue->lock` 下交换，然后释放旧数组；V3 还会走 `prb_shutdown_retire_blk_timer`，在锁内置 `delete_blk_timer` 后调 `del_timer_sync`。顺序错一步就是 UAF 或 double free。

### 3. 常见漏洞面

**块大小与阶数错配。** `tp_block_size` 只校验页对齐、不校验上界时，`get_order` 可算出超大 order；若补丁把 `order` 存成更窄的类型，释放时按错误阶数 `free_pages`，就会把 buddy 的相邻块一并交还。反向的错配是分配用新 order、释放用旧 order，交换顺序写错就会踩到。

**`frames_per_block` 与 `tp_frame_nr` 脱钩。** 去掉乘法相等校验后，`frame_max` 可以大于 `pg_vec_len * frames_per_block - 1`；`packet_lookup_frame` 用 `position / frames_per_block` 取 `pg_vec` 元素，直接读到数组外的指针，再按 `frame_size` 加上偏移，形成任意指针读写。

**`tp_reserve` 与帧长的边界。** `min_frame_size` 只保证头部放得下，不保证载荷放得下；载荷起点还要再加 16 字节间隙。若补丁删掉 `tp_frame_size >= min_frame_size`，`macoff` 会大于 `frame_size`，V1/V2 的 `snaplen` 被截成 0、`vnet_hdr_sz` 被清零，帧静默变成空包；单独删这条不构成越界，但配合下一条的 `netoff` 截断，就能把 `macoff` 推到帧首之前。

**`netoff` 截断。** 2020 年公开的 CVE-2020-14386 就是这条：`netoff` 是 `unsigned short`，而 `tp_reserve` 可到 `INT_MAX`，两者相加回绕后 `macoff = netoff - maclen` 可能小于 `sizeof(struct virtio_net_hdr)`（10 字节），`virtio_net_hdr_from_skb` 于是在帧起始之前写下 10 字节的 `virtio_net_hdr`，打到紧邻的 slab 对象上；修法是 `netoff` 改用 `unsigned int` 并加 `netoff > USHRT_MAX` 丢弃。

**部分分配失败的清理。** `alloc_pg_vec` 在中间某块失败时会 `free_pg_vec` 已分配部分并返回 NULL；若外层又按 `req->tp_block_nr` 释放一次，或者交换后仍用新的 `tp_block_nr` 去释放旧数组，就是 double free。释放必须用交换出来的旧 order 与旧长度。

**V3 的块描述符与定时器。** `block_status`、`num_pkts` 在用户页里，内核 `prb_close_block`/`prb_retire_current_block` 会读；`prb_retire_rx_blk_timer` 到期路径与重设 ring 并发时，若没有 `del_timer_sync` 或锁不覆盖，定时器会拿着已经释放的 `pg_vec` 继续写。

**版本切换。** `PACKET_VERSION` 在已有 ring 时返回 EBUSY；补丁若允许在 ring 存在时切版本，`tp_hdrlen` 变了但 `frame_size` 没变，内核对 `tp_status` 的读写偏移整体错位，可能把用户的载荷当成 status，进而把帧错误地交给内核写。

### 4. 原语构造

最直接的原语是“内核分配、用户态可写的页”：ring 块由 `__get_free_pages` 分配，用户态通过 `mmap` 拿到同一批物理页的用户映射。一旦这些页被释放而映射仍存活，映射就变成对复用对象的读写视图。

32 KB 的块对应 order 3，释放后会被 buddy 拆成 8 个 order 0 页，可以分别被 `cred`（`cred_jar`）、`tty_struct`、`msg_msg` 等对象复用；用户态手里是连续 8 页的读写窗口，能直接定位并改写落在其中的对象。

第二个原语来自帧头被信任：TX 侧开 `PACKET_TX_HAS_OFF` 后，内核用用户写的 `tp_mac` 或 `tp_net` 作为相对帧首的偏移，只检查 `off_min <= off <= frame_size - tp_len`；若边界检查缺失或可绕过，`data` 就能指到块外，`pgv_to_page` 把该地址翻成页，`skb_fill_page_desc` 把它挂成 skb 的 frag，发到 veth 后用户态抓包即可读回内核内存。

TX 零拷贝还会制造延迟引用：`tpacket_fill_skb` 对 ring 页 `get_page` 并挂进 skb，发送完成后 skb 的 destructor 才用保存的帧指针回写 `tp_status`；如果 ring 在发送完成前被拆掉并复用，这个回写就是对复用对象的一次受控写。

第三个原语是状态位伪造：内核靠帧头 `tp_status` 判断帧归属，用户在 `TP_STATUS_USER` 与 `TP_STATUS_KERNEL` 之间做文章，可让内核往用户仍在读的帧里写入新包，帧头里带 `tp_sec`、`tp_nsec` 与内核指针派生的 `tp_mac`，形成 ring 内信息泄露。

组合起来：先用帧头偏移读泄露 KASLR，再让 ring 页被 `cred` 复用并改写 uid，或用 TX 任意读定位 `modprobe_path`/`core_pattern`，最后触发一次即可。

### 5. 观测手段

`/proc/net/packet` 给出每个 packet socket 的 `sk`、`RefCnt`、`Type`、`Proto`、`Iface`、`R`、`Rmem`、`User`、`Inode`；把 `Inode` 与 `/proc/<pid>/fd` 对上，就能确认目标进程持有哪些 ring，以及 ring 是否已被拆掉而 fd 还在。

`/proc/slabinfo` 里能看到的只有 `pg_vec` 指针数组（`kmalloc-*`）和复用后的 `cred_jar`、`kmalloc-cg-*`；ring 块本身是 buddy 页，不在 slab 里。看块要用 `/proc/buddyinfo`、`/proc/pagetypeinfo`，开了 `page_owner` 后可从 `/sys/kernel/debug/page_owner` 直接看到“谁申请了这个 order”。

`bpftrace` 挂在 `packet_set_ring`、`alloc_pg_vec`、`free_pg_vec`、`__get_free_pages` 上，统计 `arg1` 的 order 分布与调用次数，能在不重启内核的情况下看清每次重设 ring 的分配/释放配对。

`gdb` 断在 `packet_set_ring` 与 `alloc_pg_vec`，用 `p rb->pg_vec`、`p/x rb->pg_vec[0].buffer`、`p rb->frames_per_block`、`p rb->frame_size`、`p po->mapped`、`p po->tp_version` 逐项对照；对 `pg_vec[0].buffer` 下硬件 watchpoint，可精确抓到释放后仍被写的那一次。

`slub_debug=FZPU` 与 KASAN 双跑：前者抓 use-after-free 的 poison 与 redzone，后者给出越界的精确对象；`page_owner=on` 与 `CONFIG_DEBUG_PAGEALLOC` 用来确认整页 UAF 的归属。若块退到了 `vzalloc`，改看 `/proc/vmallocinfo`。

抓包侧用 `tcpdump -i veth0 -xx` 或 `socat` 对打，确认自定义帧确实按预期进入/离开 ring；对 TX 任意读路线，抓到的字节就是泄露结果，可直接与 `gdb` 读到的内存比对。

### 6. 常见题型

**补丁题。** 给一个只改了几行校验的 `af_packet.c`，让选手在 `packet_set_ring` 的参数组合里找越界；典型是删掉 `frames_per_block * tp_block_nr == tp_frame_nr`，或用 `tp_block_size` 的 32 位截断骗过页对齐检查。

**竞态题。** 多线程反复 `setsockopt(PACKET_RX_RING)`、`mmap`/`munmap`、`close`，目标是让 `pg_vec` 或整块 ring 页在仍被引用时释放；拿到页后喷射 `cred` 或 `tty_struct`，改 uid 或 `ops`。

**版本混用/切换题。** 运行中切 `PACKET_VERSION`，或让驱动用 V1 的偏移解析 V3 的帧；`tp_status` 落在错误偏移后，内核与用户对帧归属的判断相反。

**驱动/模块题。** 模块把 tpacket 帧当作命令缓冲区，信任 `tp_len`、`tp_mac`、`tp_status` 而不做帧内边界检查；构造超长 `tp_len` 或越界 `tp_mac`，把模块的拷贝变成内核堆越界写。

**TX 任意读题。** 只给 `PACKET_TX_RING`，要求读出内核内存；开 `PACKET_TX_HAS_OFF`，把 `tp_net` 指到目标地址附近，靠 veth 抓包回读，再用结果打 KASLR。

**veth/fanout 编排题。** 用 `PACKET_FANOUT` 把多个 socket 编成一组，控制哪个 ring 收到哪一帧；在 ring 满、rollover、fanout 重排的瞬间制造竞态或重复投递。

**信息泄露题。** 只要求读内核指针：利用帧头里的时间戳、`tp_mac`/`tp_net` 派生值或未初始化帧的残留内容，从 ring 里直接读出内核地址。

## 攻击链与解题流程

### Step 1：确认版本、ring 类型与补丁意图

**目的**：把题目缩小到“参数校验”“竞态”“帧头信任”三类之一，避免一上来就写利用。

**命令**：`strings vmlinux | grep -i "Linux version"`、`pahole -C packet_sock vmlinux`、`pahole -C tpacket3_hdr vmlinux`、`grep -n "packet_set_ring\|alloc_pg_vec\|min_frame_size" af_packet.c`，再读题目 diff 与启动脚本里的 `console=`、`nokaslr`、`slub_debug`。

**失败分支**：若 `CONFIG_PACKET` 未开或 `setsockopt` 返回 `ENOPROTOOPT`，题目就不是 AF_PACKET 路线；若 `pahole` 显示结构体被裁剪，改用 `gdb` 的 `ptype` 与运行时偏移。

### Step 2：在本地把 ring 建起来并映射

**目的**：拿到 `pg_vec`、块地址与帧地址的实测值，验证参数组合能通过校验。

**命令**：用下方 pwntools 骨架建 V2 RX ring，`mmap` 后 `gdb` 附上，`p rb->pg_vec`、`p/x rb->pg_vec[0].buffer`、`p rb->frame_size`；再用 `bpftrace` 打 `kprobe:alloc_pg_vec` 确认 order。

**失败分支**：`mmap` 返回 `EINVAL` 多半是长度不等于 `pg_vec_len * pg_vec_pages * PAGE_SIZE` 之和；`setsockopt` 返回 `EBUSY` 说明已有 ring 或 `mapped` 非零，先发全零参数拆环。

### Step 3：构造触发条件

**目的**：把“参数错配”变成一次可复现的越界，或把“竞态”变成稳定的释放窗口。

**命令**：按漏洞面选择——改 `tp_frame_nr` 触发 `pg_vec` 下标越界；调大 `tp_reserve` 触发 `macoff`/`snaplen` 回绕；多线程 `setsockopt(PACKET_RX_RING)` 与 `mmap`/`munmap` 对打；TX 侧把 `tp_net` 指到块外。配合 `ip link add veth0 type veth peer name veth1` 与 `tcpdump -i veth0` 造包、看包。

**失败分支**：若 KASAN 没有报错但行为异常，先确认帧的 `tp_status` 是否被内核正确置位；若竞态窗口太窄，用 `sched_setaffinity` 绑核、`userfaultfd` 或加大分配次数放大窗口。

### Step 4：确认释放与复用

**目的**：证明 ring 页已经回到 buddy 并被目标对象拿走，而不是仍被内核引用。

**命令**：`bpftrace` 打 `kprobe:free_pg_vec` 与 `kprobe:__free_pages` 记录 order 与次数；`cat /proc/buddyinfo` 看 order 3 的计数变化；开 `page_owner` 后查 `/sys/kernel/debug/page_owner`；`slabinfo` 里 `cred_jar` 的 active 数增加说明喷射命中。

**失败分支**：若页没有回到 buddy，检查 VMA 是否仍持有 `vm_file`（`munmap` 之前 `close(fd)` 不算释放）；若被 `vzalloc` 接走，改看 `/proc/vmallocinfo` 并换释放路径。

### Step 5：把原语变成权限

**目的**：用泄露解决 KASLR，用写原语改 `cred`、`tty_struct` 或 `modprobe_path`，完成提权。

**命令**：泄露侧读 ring 帧头与 TX 任意读结果；写侧在复用页内定位 `cred` 的 `uid`/`gid`（全 0 即 root）或 `tty_struct->ops`，改完调用 `setuid(0)` 或触发 `ops->ioctl`；若目标禁用 `modprobe_path`，改 `core_pattern` 并触发 core。

**失败分支**：改完不生效常见于改到了旧 cred（进程已 `commit_creds` 换过）或 SMAP/SMEP 下用户页不可执行；改用数据-only 路线，避免跳用户态代码。

## 常见变体与绕过

- **只给 `setsockopt`、不给 `mmap`**：映射视图不存在，改打 `pg_vec` 指针数组本身（`kmalloc-*`），用越界下标读写数组元素，而不是整页 UAF。
- **只允许 V1**：`tp_status` 是 8 字节，`tp_len` 在 0x08；按 64 位布局算对象偏移，别套 V2 的 4 字节 status。
- **只允许 V3**：重点转向块描述符与 `prb_retire_rx_blk_timer`，用 `tp_next_offset`、`block_status`、`num_pkts` 制造内核读用户控制字段的路径。
- **`PACKET_TX_RING` 被裁掉**：只剩 RX，改打 `tpacket_rcv` 的 `macoff`/`snaplen`，用大 `tp_reserve` 或超长帧触发截断/回绕。
- **`mmap` 被 seccomp 禁用**：没有第二视图，改打内核侧越界（`skb_copy_bits`、`virtio_net_hdr_from_skb`）与 `pg_vec` 数组破坏。
- **无 `CAP_NET_ADMIN`、建不了 veth**：用题目预置的 `tun`，或在 `lo` 上以 `ETH_P_ALL` 自打自收；`PACKET_OUTGOING` 能让本机 socket 收到自己发出的帧。
- **`PACKET_FANOUT` 可用**：把多个 socket 编组，利用 rollover 与重排让同一帧进入指定 ring，配合 ring 满的瞬间放大竞态窗口。
- **32 位内核/ compat 进程**：V1 的 `tp_status` 退回 4 字节、指针 4 字节，`pg_vec` 元素大小与帧头偏移全部重算。

## 工具与脚本模板

- **环境与链路**
    - `qemu-system-x86_64`：`qemu-system-x86_64 -m 1G -smp 2 -kernel bzImage -initrd rootfs.cpio.gz -append "console=ttyS0 nokaslr page_owner=on slub_debug=FZPU" -nographic -s`，`-s` 留 gdb 端口，`nokaslr` 先排除地址随机化干扰。
    - `ip link add veth0 type veth peer name veth1` 后 `ip link set veth0 up`、`ip link set veth1 up`、`ip addr add 10.0.0.1/24 dev veth0`：本机造一条可控的双向链路，帧只在本地走，不依赖外网。
    - `tcpdump -i veth0 -xx -c 8`：逐帧打印十六进制，确认自定义帧的 MAC 头、`tp_len` 与载荷是否按预期进出 ring；`socat -u FILE:payload.bin INTERFACE:veth1` 可做批量注入。
- **观测与埋点**
    - `bpftrace`：按函数签名解释参数，`packet_set_ring` 的第一个参数是 `struct sock *`，`alloc_pg_vec`/`free_pg_vec` 的第二个参数是 order，脚本见下。
    - `gdb vmlinux` + `target remote :1234`：`b packet_set_ring`、`b alloc_pg_vec`、`p rb->pg_vec`、`p/x rb->pg_vec[0].buffer`、`p rb->frames_per_block`、`p po->tp_version`，配合 `watch *(void **)&rb->pg_vec[0].buffer` 抓释放后写入。
    - `/proc/slabinfo`：`grep -E "kmalloc-32k|kmalloc-cg|cred_jar" /proc/slabinfo`；`pg_vec` 不在 slab 名里，实际看 `kmalloc-*` 的 active 数与 `cred_jar` 增量。
    - `/proc/net/packet`：`cat /proc/net/packet` 拿 `Inode`，再到 `/proc/<pid>/fd` 里找同 inode 的 fd，确认 ring 仍在还是已被拆。
    - `strace -e trace=setsockopt,mmap,munmap,close -f ./exp`：核对 `PACKET_VERSION`、`PACKET_RX_RING` 的参数顺序与 `mmap` 长度，排掉“长度算错”的低级失败。
- **偏移与编组**
    - `pahole -C packet_sock vmlinux`、`pahole -C tpacket2_hdr vmlinux`、`pahole -C tpacket3_hdr vmlinux`：拿目标内核的真实偏移，别用通用头文件里的常量。
    - `PACKET_FANOUT`：把两个 socket 用 `setsockopt(SOL_PACKET, PACKET_FANOUT, ...)` 编到同一 `id`，再用 `PACKET_FANOUT_ROLLOVER` 观察满 ring 的丢帧与重排。

```
bpftrace -e '
kprobe:packet_set_ring { @enter[tid] = nsecs; }
kretprobe:packet_set_ring /@enter[tid]/ {
  @lat_us = hist((nsecs - @enter[tid]) / 1000);
  delete(@enter[tid]);
}
kprobe:alloc_pg_vec { @order[arg1] = count(); }
kprobe:free_pg_vec { @freed[arg1] = count(); }
'
```

```
from pwn import log
import socket, struct
from mmap import mmap, MAP_SHARED, PROT_READ, PROT_WRITE
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind(("veth0", 0))
s.setsockopt(263, 10, 1)                 # SOL_PACKET, PACKET_VERSION, TPACKET_V2
bs, fs, bn = 0x8000, 0x800, 4
fn = bs // fs * bn
s.setsockopt(263, 5, struct.pack("IIII", bs, bn, fs, fn))  # PACKET_RX_RING
ring = mmap(s.fileno(), bs * bn, flags=MAP_SHARED,
            prot=PROT_READ | PROT_WRITE)
log.info(f"ring={len(ring)} frame_nr={fn}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `setsockopt(PACKET_RX_RING)` 返回 `EBUSY` | 已有 ring，或映射仍存活使 `po->mapped` 非零 | 先发全零请求拆环，`munmap` 后再重建 |
| `mmap` 返回 `EINVAL` | 长度不等于 rx+tx 全部块的 `pg_vec_len * block_size` 之和 | 逐 ring 求和后再映射，偏移只对 rx 环 |
| `tp_frame_nr` 被内核改成别的值 | 6.x 要求 `block_size/frame_size*block_nr == tp_frame_nr` | 用整数除法算，余数丢弃；V3 另加 `tp_sizeof_priv` |
| ring 块在 `slabinfo` 里找不到 | 块由 `__get_free_pages` 分配，是 buddy 页不是 slab | 看 `buddyinfo`/`page_owner`，`slabinfo` 只看复用对象 |
| `close(fd)` 后 ring 没被释放 | VMA 持有 `vm_file`，`release` 要等最后一次 `fput` | `munmap` 后再 `close`，或按题目补丁的路径确认 |
| 用 V2 偏移读 V3 帧，`tp_status` 总是 0 | V3 的 `tp_status` 在 0x14，不在 0x00 | 按 `tp_version` 选偏移，不要共用一套常量 |

**验证要点**：

- `pahole -C tpacket3_hdr vmlinux` 与 `pahole -C packet_sock vmlinux` 的偏移必须与代码里的常量逐项对上，尤其 `tp_status`、`tp_mac`、`tp_net`。
- 用 `bpftrace -e 'kprobe:__get_free_pages { @[arg1] = count(); }'` 确认实际 order 与 `get_order(tp_block_size)` 一致；不一致说明走了 `vzalloc` 或参数被改。
- `gdb` 里 `p rb->pg_vec_len`、`p rb->pg_vec_pages`、`p rb->frame_max` 三者与用户参数互相印证，能提前发现 `tp_frame_nr` 被内核修正。
- 释放验证要看到 `free_pg_vec` 被调用且 `buddyinfo` 对应 order 计数回升；只看到 `munmap` 成功不算释放。
- 32 位与 64 位各跑一次 `sizeof` 对照，V1 的 `tp_status` 宽度差异会让整张帧头表偏移。

## 进阶方向

- **`PACKET_FANOUT` 生命周期**：`fanout_add`/`fanout_release` 与 ring 重建并发时的引用计数，是另一条 UAF 路线，值得单独做交卷。
- **V3 定时器替代实现**：把 `del_timer_sync` 换成 `timer_shutdown_sync` 或自己加锁时，注意 `prb_retire_rx_blk_timer` 仍可能持旧 `pg_vec`。
- **`vm_ops->open/close` 计数偏差**：fork、`mremap`、`split_vma` 下 `po->mapped` 的增减不配对时，`mmap` 与重设 ring 的互斥会被绕过。
- **`vnet_hdr` 路径**：开 `PACKET_VNET_HDR` 后 `netoff` 增加 `vnet_hdr_sz`，`virtio_net_hdr` 的 10 字节边界是 2020 年那条漏洞的核心，值得单独复现。
- **32 位 compat 与旧头文件**：`tpacket_hdr` 的 `tp_status` 宽度、`TPACKET_HDRLEN` 常量在 compat 下的差异，会直接改变帧布局。
- **与页级原语结合**：ring 页复用成 PTE page（Dirty Pagetable）或 `pipe_buffer`，可把“页 UAF”升级为任意物理读写。

## 参考来源

1. Linux 内核源码 `net/packet/af_packet.c` 与 `include/uapi/linux/if_packet.h`（6.6 主线）。
2. man 7 packet：`PACKET_RX_RING`、`PACKET_TX_RING`、`PACKET_VERSION`、`PACKET_RESERVE` 的语义与限制。
3. 内核文档 `Documentation/networking/packet_mmap.rst`：块/帧布局、`TPACKET_ALIGNMENT` 与示例代码。
4. Unit 42 对 AF_PACKET `netoff` 溢出漏洞的分析（2020 年，`tpacket_rcv` 的 10 字节越界清零）。
5. Project Zero 关于 packet socket 的利用分析（2017 年，`packet_set_ring` 的整数与生命周期问题）。
6. libpcap 的 `pcap-linux.c`：用户态如何遍历 tpacket 帧、如何按 `tp_status` 与 `tp_next_offset` 取包。
