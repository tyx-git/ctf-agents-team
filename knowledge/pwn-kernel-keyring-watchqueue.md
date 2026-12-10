---
title: "CTF Pwn - keyring 与 watch_queue：少见的 socket/密钥环内核对象"
categories: ["pwn"]
topics:
  - "add_key/keyctl 的对象生命周期"
  - "user_key_payload 的可控长度"
  - "watch_queue 管道与页引用"
  - "对象大小与 kmalloc 缓存落点"
signals:
  - "目标是 unprivileged 容器或 user namespace 可用"
  - "题目禁止 unshare 但允许 syscall add_key/keyctl"
  - "内核版本 5.8–6.x 且开启了 CONFIG_KEYS/CONFIG_WATCH_QUEUE"
  - "需要一种不依赖 msg_msg 的跨缓存原语"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - keyring 与 watch_queue：少见的 socket/密钥环内核对象

> **适用版本**：Linux 5.8–6.6 主线；watch_queue 自 5.8 引入，CONFIG_KEYS 与 CONFIG_WATCH_QUEUE 必须为 y；结构体尺寸与偏移随版本变化，一律用 pahole 复核
> **最后更新**：2026-12-10
> **覆盖**：keyring 对象模型，user_key_payload 的溢出点，watch_queue 的 note 页与 bitmap，与 msg_msg 的替代关系
> **参考**：man 2 add_key、man 2 keyctl、man 2 pipe、security/keys 与 kernel/watch_queue.c 源码、kernel.org 文档

**与既有文章的分工**：`pwn-kernel-heap-cross-cache.md` 讲 msg_msg 与整 slab 页级复用；本文只处理 keyring 与 watch_queue 这两个不与 SysV IPC、socket 绑定的对象面，用来在 msg_msg 被堵时补出同等的跨缓存能力。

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

**信号一：题目只给 syscall 权限**：目标里没有自研的 `/dev` 字符设备、也没有可用的 SysV IPC 或 AF_PACKET，但 seccomp 白名单放行了 `add_key` 与 `keyctl`，或者允许先 `unshare -Ur` 再自行降权。这类题的对象面通常只剩 keyring 与 watch_queue。先 `grep -E "add_key|keyctl" /proc/kallsyms` 确认符号没被裁掉。

**信号二：内核 5.8+ 且两份 config 命中**：`CONFIG_KEYS=y` 是 `add_key` 的前提，`CONFIG_WATCH_QUEUE=y` 才有 `O_NOTIFICATION_PIPE`。5.8 之前没有 watch_queue，只能走纯 keyring。解包 initramfs 查 `/proc/config.gz` 或题目附带的 `config-*`，比按版本猜可靠。

**信号三：能控制写入长度**：模块或 syscall 允许你把几十到几千字节、内容和长度都自定的数据写进内核，且目标对象大小由你决定。这正是 keyring 的强项：一次 `add_key` 就是一次精确尺寸的 `kmalloc` 加一次完整可控的 `memcpy`。

**信号四：msg_msg 路线被堵**：`MSGMNB`/`MSGMNI` 被压到很小、`CONFIG_SYSVIPC=n`、或 seccomp 拦了 `msgget`/`msgsnd`，喷不出足够的 msg_msg。此时 keyring 是少数还能提供"任意长度 + 可回读"的堆对象。

**信号五：需要跨 cache 占位**：同 cache 内被 freelist 随机化挡住，需要一个能覆盖多个 kmalloc 尺寸、释放时机又可控的对象做 feng shui。payload 覆盖 kmalloc-32 到 kmalloc-4k 全谱，watch_queue 还额外贡献 order-0 整页。

Triage 决策（按序命中即停）：

1. 先跑 `unshare -Ur true`：成功就映射到新 kuid，拿到一份全新的 `key_user` 配额，喷量上限立刻翻倍。
2. 若 `add_key` 返回 `EDQUOT`：配额已耗尽，直接改走 watch_queue，它走 pipe buffer 配额，与 key 配额互不相干。
3. 只需可控长度写入且要回读：选 user_key_payload。
4. 需要整页对象或 page 级改写：选 watch_queue，`SET_SIZE` 会分配 `struct page*[]` 与 order-0 页。
5. 两条路都被拦：回到 `pwn-race-condition.md` 的竞态或纯数据-only 路线，不要硬凑原语。

## 核心知识点

### 1. add_key 的对象布局与 cache 落点

`add_key` 从 `KEY_SPEC_PROCESS_KEYRING`(-2) 起步：内核先 `key_alloc` 出 `struct key`，再 `user_preparse` 分配 payload。前者在专用 `key_jar` 缓存里，不在任何 `kmalloc-*` 目录下；后者才是我们要喷的块。

```c
struct user_key_payload {      /* kmalloc(0x18 + datalen) */
    struct rcu_head rcu;       /* 0x00，16 字节 */
    unsigned short datalen;    /* 0x10，u16，决定 read 返回长度 */
    char data[] __aligned(8);  /* 0x18，payload 原样 memcpy */
};
```

- 落点按 `0x18 + plen` 算：1–40 → 64，41–104 → 128，105–232 → 256，233–488 → 512，489–1000 → 1024，1001–4072 → 4096。
- `user_preparse` 拒绝 `datalen <= 0` 与 `datalen > 32767`，所以最小对象是 0x19（kmalloc-32），最大受配额而非 32767 限制。
- 配额按 `datalen` 计（`prep->quotalen = datalen`），与 `maxbytes` 比较，所以喷多少块可以直接由 plen 换算。
- `struct key` 里有 `datalen`、`payload` 指针、`sem`、`type`；越界写如果能碰到它，改 `payload` 指针比改 payload 内容更值钱。
- `user_update` 允许新旧 plen 不同，等于同一个 key 在 cache 之间迁移，旧块留在原 cache 形成空洞；而 process keyring 随进程退出被 GC，调试收尾最省事。
- 同一尺寸的 payload 里 `data` 从 0x18 起就是原始字节，不做转义，可以直接放二进制指针或 ROP 链。

失败分支：把 `sizeof(struct key)` 当喷点会在 kmalloc 里永远找不到块；先 `pahole -C key vmlinux` 看清它落在 `key_jar`。

### 2. KEYCTL_UPDATE/READ/REVOKE 的时序与 UAF 窗口

```c
key_serial_t k = add_key("user", "d", buf, plen, KEY_SPEC_PROCESS_KEYRING);
long n = keyctl(KEYCTL_READ, k, NULL, 0);   /* 返回 datalen，长度探针 */
keyctl(KEYCTL_UPDATE, k, buf2, plen2);      /* 新块替换旧块，旧块 call_rcu */
keyctl(KEYCTL_REVOKE, k);                   /* payload 指回 NULL */
/* 此后 KEYCTL_READ 返回 -1，errno == EKEYREVOKED */
```

- `user_update` 全程持 `key->sem` 写锁：先 `rcu_assign_keypointer` 换指针，再对旧块 `call_rcu(user_free_payload_rcu)`，于是新旧两个同尺寸块在一个 grace period 内同时存在。
- `user_revoke` 立刻 `key_payload_reserve(key, 0)` 归还配额，但内存仍走 `call_rcu`；配额与内存解绑，这就是"喷—换—再喷"的节奏来源。
- `user_read` 先把 `upayload->datalen` 返回给用户，再按 `min(buflen, datalen)` 拷贝：把 `datalen` 改大即 OOB read，改小则只泄露一段。
- 只有当你手上还留着旧块地址时 update 才构成真正 UAF，否则它只是制造同尺寸空洞。
- `add_key` 先在目标 keyring 里按 (type, description) 查找，命中就等价于一次 `KEYCTL_UPDATE`；描述带序号才是批量喷，描述相同则是反复换块且只占 1 个 nkeys 名额。
- revoked 的 key 要到 GC 才真正释放（`keys/gc_delay` 默认 300 秒），期间 nkeys 名额仍被占用，喷量大时必须算进 200 的上限。
- `KEYCTL_READ` 传 NULL buffer 只取长度、不触发拷贝，是最安全的尺寸探针，也是判断 `datalen` 是否被改坏的基准。

失败分支：`KEYCTL_READ` 在 revoked 之后走 `key_validate` 直接返回 `-EKEYREVOKED`，不会进 `user_read`；因此"先 revoke 再读"拿不到任何数据。

### 3. watch_queue：note 页、bitmap 与 ring

```c
int p[2];
pipe2(p, O_NOTIFICATION_PIPE);                /* 5.8+，等于 O_EXCL */
ioctl(p[0], IOC_WATCH_QUEUE_SET_SIZE, 512);   /* 5.16 上限 512 条 note */
/* nr_pages = ceil(512/32) = 16 → kcalloc(16*8)=128B 的 struct page*[] */
/* 每页 alloc_page()，32 note/页，每条 128B；page->index 存本页首个 note 号 */
/* notes_bitmap = kmalloc(64B)；pipe ring 同时被 pipe_resize_ring 扩到 512 槽 */
```

- `WATCH_QUEUE_NOTE_SIZE` 为 128、`WATCH_QUEUE_NOTES_PER_PAGE` 为 32（4K 页）。一次 `SET_SIZE` 同时制造四类分配：`struct watch_queue`（kzalloc）、`struct page*[]`、bitmap、512 个 `pipe_buffer` 的 ring。
- note 数据页来自 buddy 的 order-0 页，不在 slab 里；每个队列 16 页，是现成的 page-level 喷。
- `pipe_buffer` 的 `private` 存 `watch_queue` 指针、`ops` 指向静态 `watch_queue_pipe_buf_ops`；release 路径用 `offset+len` 与 `page->index` 算出 bit 号，再 `set_bit` 到 `notes_bitmap`。
- CVE-2022-0995 的教训在 `watch_queue_set_filter`：计数遍用 `sizeof(type_filter)*8`（=64）限制 `nr_filter`，拷贝遍却用 `*BITS_PER_LONG`（=512），于是按至多 64 条分配、最多写 512 条，约 16 倍堆越界写。审同一函数里"同一语义的两次边界检查"是最省力的找洞动作。
- `pipe2` 一返回就有一个 `kzalloc(sizeof(struct watch_queue))` 的块（约 0x70，落 kmalloc-128），空管道本身就是可数的喷点。
- `pipe_resize_ring` 把 ring 撑到 512 槽，512×40B ≈ 20KB，这是 `SET_SIZE` 附赠的大块分配，足以触发 order-3 量级分配。
- note 只有被 `read()` 消费、release 回调把 bit 还回 bitmap 后才能复用；`notes` 非空时再 `SET_SIZE` 返回 `-EBUSY`。

失败分支：`nr_notes` 不在 1..512 或 `wqueue->notes` 已非空（重复 SET_SIZE）时返回 `-EINVAL`/`-EBUSY`；非特权用户触碰 pipe buffer 软限制直接 `-EPERM`。

### 4. 利用思路：溢到函数指针，或把 note 写进页表

```c
/* A 路线：溢出相邻对象 */
spray(kmalloc_192, obj_with_ops);      /* 先把 victim 排到 wfilter 之后 */
set_filter_overflow(extra = 496);      /* 用多余 filter 写出 16 倍长度 */
/* B 路线：改 notes[]，把一条 note 写进页表页 */
notes[idx] = page_of_pte;              /* 需要 notes[] 地址或越界写 */
post_one_notification();               /* kmap + memcpy(128B 槽) → 改 PTE */
```

- A 路线：`struct watch_filter` 是 `0x20 + 16*nr_filter`，n ≤ 16 时覆盖 kmalloc-64..512；16 倍越界足以横跨数页，优先撞 `pipe_buffer->ops`、`tty_operations`、`msg_msg.m_ts`。
- B 路线：`post_one_notification` 里 `page = wqueue->notes[note/32]`，随后 `kmap_atomic` 再 `memcpy(p + offset, n, len)`，`len ≤ 0x7f`、`offset` 128 字节对齐；一旦 `notes[]` 可控，就能把至多 127 字节写进任意页的 128 对齐槽位，包括 PTE 页。
- 但 `notes[]` 是独立 `kcalloc` 小块，且 post 需要真的挂上 watch；5.8–5.16 期间 key 通知的用户态入口并不完整，要用 `KEYCTL_WATCH_KEY`(32) 与 `KEYCTL_CAPABILITIES` 的 `KEYCTL_CAPS1_NOTIFICATIONS` 位实测是否可用。
- 实战优先级：先找能写函数指针或 `struct page*` 的溢出（A），B 路线留作拿到任意写之后的 Dirty Pagetable 落点。
- 16 倍越界的绝对量约 496×16 ≈ 7.9KB，足以横跨两页，所以先按页排布 victim、再用固定偏移撞，比逐字节试稳得多。
- B 路线通常要 A 路线先给出 `notes[]` 的写能力，两条路线是链上的先后，不是并列选项。
- A 路线优先撞 `pipe_buffer`：同页率高，且 `ops` 与 `page` 两个字段都值钱，改 `page` 就等于拿到任意页读写。

失败分支：`notes[]` 与 `notes_bitmap` 不是同一块，越界长度算错会先踩坏 bitmap；`post_one_notification` 里 `test_and_clear_bit` 失败会直接 `BUG()`。

### 5. 配额、user namespace 与 sysctl

```bash
cat /proc/sys/kernel/keys/maxkeys        # 每 key_user 的块数上限，默认 200
cat /proc/sys/kernel/keys/maxbytes       # 每 key_user 的字节上限，默认 20000
cat /proc/sys/kernel/keys/root_maxkeys   # uid 0 配额，默认 1000000
cat /proc/sys/kernel/keys/root_maxbytes  # uid 0 字节配额，默认 25000000
unshare -Ur cat /proc/self/uid_map       # 新 userns → 新 kuid → 新配额
```

- `key_user` 以 kuid 为键；`unshare -Ur` 映射出新的 kuid，等于白拿一份 200 块 / 20000 字节预算，这是容器题里最便宜的扩容。
- watch_queue 的 note 页要 `account_pipe_buffers`，超过 `pipe-user-pages-soft` 且是非特权用户时，`SET_SIZE` 直接 `-EPERM`。
- 两种原语配额互不相干：key 配额满了仍能开 watch_queue，反之也可以，可交替压榨。
- `add_key` 只把 `datalen` 计入配额，0x18 的头不计，所以选大 plen 在同预算下更"划算"。
- `cat /proc/key-users` 直接给出每个 kuid 的 nkeys/nbytes 当前值与上限，是把喷量算准最快的入口。
- 只有 init_user_ns 的真实 uid 0 才吃 `root_*` 配额；userns 里的 uid 0 仍按 20000 字节算（需实测）。
- 配额按 kuid 而非进程计，同一容器里所有进程共享一份，并发跑 exp 会互相偷配额。

失败分支：`unshare` 被 seccomp 或 `user.max_user_namespaces=0` 挡住时，keyring 喷量被钉在 200 块左右，此时改走 watch_queue 或换回 `msg_msg`。

### 6. 与 msg_msg 的取舍

| 决策维度 | keyring（user_key_payload） | msg_msg |
|---|---|---|
| 落点与尺寸 | `0x18 + plen`，plen 1..32767，覆盖 kmalloc-32..4k，一次一块 | `0x30 + payload`，超 0xfd0 自动分段，一次可占多块 |
| 回读与泄露 | `KEYCTL_READ` 直接回读，`datalen` 被改大即 OOB read | 需 `MSG_COPY`（`CONFIG_CHECKPOINT_RESTORE`）才能不 unlink 回读 |
| 释放与配额 | 配额立即归还、内存走 `call_rcu`；200 块/20000 字节每 kuid | `msgrcv` 立即 unlink 释放；受 `MSGMNB`/`MSGMNI` 字节与队列限制 |

- 选 keyring：seccomp 放行 `add_key` 却拦 IPC；要"写多少读多少"的精确尺寸；想把 RCU 延迟释放当窗口用。
- 选 msg_msg：要一次占多块、要非破坏性回读、或 keyring 配额已被卡死。
- 组合打：keyring 做 32/64/128 小尺寸占位，msg_msg 做大尺寸与 OOB 读，watch_queue 补 order-0 页。
- 决策顺序：先按 seccomp 决定能用谁，再按配额算能不能铺满目标 slab，最后才看回读方式。
- 20000 字节预算下 plen=232 只有约 86 块，够铺 5–6 个 order-0 slab（16 对象/slab，需按 sysfs 复核）；要更多就换 plen 或换 watch_queue。

失败分支：把 keyring 当 msg_msg 用会算错对象数——payload 永远是一整块，没有 `next` 段链，也没有 `m_ts` 可以放大。

## 攻击链与解题流程

### Step 1：确认对象面与配额

**目的**：判断 keyring 与 watch_queue 哪条路真的可达，别把时间花在编不存在的 syscall 上。
**命令**：`grep -E "add_key|keyctl" /proc/kallsyms`、`cat /proc/sys/kernel/keys/maxbytes`、`unshare -Ur true`。
**失败分支**：`add_key` 返回 `ENOSYS` 说明 `CONFIG_KEYS=n`；`pipe2` 带 `O_NOTIFICATION_PIPE` 返回 `ENOPKG` 说明 `CONFIG_WATCH_QUEUE=n`。

### Step 2：测出 payload 的真实落点

**目的**：确认 `0x18 + plen` 与目标 cache 的对应，而不是照抄本文的表。
**命令**：循环 plen ∈ {24, 40, 41, 104, 105, 232}，每轮 `add_key` 后对比 `/proc/slabinfo` 里 `kmalloc-*` 的 active 计数。
**失败分支**：`RANDOM_KMALLOC_CACHES` 开启时计数分散进 `kmalloc-rnd-*`，要按实际 cache 名重新统计。

### Step 3：建立喷与换块的节奏

**目的**：在配额内把目标 cache 填满，并制造可复用空洞。
**命令**：`add_key` 一批 → 全部 `KEYCTL_REVOKE` → 立刻再 `add_key`，配额已还、内存未还。
**失败分支**：RCU 回调没跑完就重喷会拿回旧块；用 `usleep(10000)` 或把喷量翻倍压过去。

### Step 4：把越界或悬垂指针转成读写

**目的**：拿到函数指针、`struct page*` 或 payload `datalen` 的控制权。
**命令**：wfilter 溢出撞相邻 `pipe_buffer`；或改 payload 的 `datalen` 后 `KEYCTL_READ` 做 OOB 读。
**失败分支**：溢出跨页先踩 slab 元数据，表现为 `general protection fault`；收敛越界长度、换同页对象。

### Step 5：泄露与提权

**目的**：把读写能力变成 root。
**命令**：`KEYCTL_READ` 读走 `pipe_buffer->ops`/`seq_operations->show` 泄露基址；写 `modprobe_path`，或按 Dirty Pagetable 改 PTE。
**失败分支**：`STATIC_USERMODEHELPER` 或只读 `modprobe_path` 时改走 `commit_creds` ROP，或直接 patch `setresuid`。

## 常见变体与绕过

- seccomp 只漏一个 syscall：`add_key` 与 `keyctl` 是两个独立系统调用，白名单常只放行其一；先分别探测，缺 `keyctl` 时只能靠 payload 自身的溢出，不能 update/revoke。
- `CONFIG_KEYS=y` 但 `CONFIG_WATCH_QUEUE=n`：watch_queue 全部返回 `ENOPKG`，`struct page*[]` 的活交给 `pipe_buffer` 喷。
- 5.16.12 之后 `watch_queue_set_filter` 已修：16 倍越界写不可用，改打 `SET_SIZE` 的重复调用边界（`-EBUSY` 保护需核对）或纯 keyring 路线。
- `logon` 类型：`user_preparse` 同样分配 payload，但 `key_type_logon` 没有 `.read` op，只能写不能读，适合"只喷不读"的占位。
- `big_key` 类型：payload 超过阈值后落到 tmpfs 文件而不是 kmalloc，别把 `big_key` 当大块堆喷，会白费配额还喷不到 slab。
- 同一 payload 被多个 keyring 链接（`KEYCTL_LINK`/`KEYCTL_MOVE`）时，revoke 一个 key 并不会释放块，喷/放计数会失真；先 `KEYCTL_UNLINK` 再 revoke。

## 工具与脚本模板

环境探针：`zcat /proc/config.gz | grep -E "CONFIG_KEYS|CONFIG_WATCH_QUEUE|CHECKPOINT_RESTORE|RANDOM_KMALLOC"`，配合 `ls /sys/kernel/slab | grep -c kmalloc` 一次确认对象面与 cache 数量；`uname -r` 决定该读 5.16 还是 6.6 的源码。

keyring 波浪喷与免费换块，`PLEN` 按目标 cache 反算（`PLEN = cache_size - 0x18`），`N` 受 20000/max(PLEN,1) 与 200 双重约束：

```c
/* 每轮：喷满配额 → 全部 revoke（配额立刻还）→ 再喷（内存尚未还） */
for (int i = 0; i < N; i++) {
    char b[PLEN]; memset(b, 'A', PLEN);
    key[i] = add_key("user", "d", b, PLEN, KEY_SPEC_PROCESS_KEYRING);
}
for (int i = 0; i < N; i++) keyctl(KEYCTL_REVOKE, key[i]);
usleep(10000);                 /* 等 RCU 回调，或把 N 翻倍硬压 */
```

收尾触发 `modprobe_path`：`printf '\xff\xff\xff\xff' > /tmp/x && chmod +x /tmp/x && /tmp/x`；四个 0xff 让内核认不出可执行格式，转去 `request_module`，从而执行被改写的路径。

配额校准：`awk '{print $1, $5, $6}' /proc/key-users` 打印 kuid 与 nkeys/nbytes 的"当前/上限"，喷前喷后各跑一次，差值就是真实占用，比按公式估更可靠。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 按 `sizeof(struct key)` 找块 | kmalloc-* 里怎么数都对不上 | `struct key` 在 `key_jar` 专用 cache，只有 payload 在 kmalloc |
| 忘掉 0x18 的 payload 头 | 落点整体偏一个 cache | 用 `0x18 + plen` 对齐，plen=40 才是 kmalloc-64 的上沿 |
| 以为 revoke 立刻释放内存 | 立刻重喷拿不到同一地址 | 内存走 `call_rcu`，立即释放的只是配额 |
| 用 `plen=0` 做空 payload | `add_key` 返回 `EINVAL` | `user_preparse` 拒绝 `datalen <= 0`，最小 1 字节 |
| 把 `nr_notes` 当最终 note 数 | bitmap 与 notes 对不上 | `wqueue->nr_notes` 被改成 `nr_pages * 32`，按页算 |
| 用 root 配额估算喷量 | 远程直接 `EDQUOT` | 非特权只有 20000 字节，先 `unshare -Ur` 换新 kuid |

## 进阶方向

- `KEYCTL_WATCH_KEY` 的实际可用版本：用 `KEYCTL_CAPABILITIES` 的 `KEYCTL_CAPS1_NOTIFICATIONS` 位探测，决定 post 通知能否当写原语。
- `watch_queue_set_size` 里 `pipe_resize_ring` 与 note 页的双重分配：ring 撑到 512 槽时的 `pipe_buffer` 数组本身就是一个大对象喷点。
- `big_key`/`trusted`/`encrypted` 类型的附加分配面：tmpfs 文件、`key_preparsed_payload` 与 `key->payload` 的双重指针。
- RCU 时序量化：用 `membarrier`、`sched_yield`、跨 CPU 迁移测 grace period 长度，把 UAF 窗口从"碰运气"变成"可复现"。
- 与具备 `struct page*` 的原语（io_uring、nftables、pipe）组合，把 note 页改写成 PTE，做 watch_queue 版 Dirty Pagetable。

## 参考来源

1. man 2 add_key：`add_key` 的参数、keyring 特殊 ID 与错误码——https://man7.org/linux/man-pages/man2/add_key.2.html 访问于 2026-12-10
2. man 2 keyctl：`KEYCTL_UPDATE`/`READ`/`REVOKE`/`WATCH_KEY` 的命令号与语义——https://man7.org/linux/man-pages/man2/keyctl.2.html 访问于 2026-12-10
3. man 2 pipe：`pipe2` 与 `O_NOTIFICATION_PIPE`、通知管道的读取格式——https://man7.org/linux/man-pages/man2/pipe.2.html 访问于 2026-12-10
4. 内核文档 watch_queue：note 环、过滤器与 `IOC_WATCH_QUEUE_SET_SIZE`——https://docs.kernel.org/core-api/watch_queue.html 访问于 2026-12-10
5. NVD CVE-2022-0995：watch_queue 越界写，`watch_queue_set_filter` 边界检查不一致——https://nvd.nist.gov/vuln/detail/CVE-2022-0995 访问于 2026-12-10
6. Linux 主线源码 security/keys/：`user_defined.c` 的分配与 `call_rcu` 路径——https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/security/keys 访问于 2026-12-10
