---
title: "CTF Pwn - ALSA Sequencer：snd_seq 客户端池、事件队列与定时器对象"
categories: ["pwn"]
topics:
  - "snd_seq 的 open/ioctl 接口与 SNDRV_SEQ_IOCTL_* 命令号"
  - "client/port/queue 三类对象与 pool 分配器的生命周期"
  - "事件 enqueue 的拷贝路径与长度字段校验"
  - "timer/queue 回调与 use-after-free 原语"
signals:
  - "目标有 /dev/snd/seq 或 /proc/asound/seq/clients，ioctl 里出现 0xC0 开头的 SNDRV_SEQ_IOCTL 号"
  - "dmesg 出现 snd_seq_ 或 seq_client 相关 slab 名（snd_seq_client、snd_seq_pool）"
  - "内核版本 6.x 且 /sys/module/snd_seq 存在，模块自动加载无需特权"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - ALSA Sequencer：snd_seq 客户端池、事件队列与定时器对象

> **适用版本**：Linux 4.19–6.x 主线 `sound/core/seq/`；`snd_seq_client` 的 ports 字段在 6.x 从指针数组改成链表，所有偏移以目标 vmlinux 的 pahole 输出为准
> **最后更新**：2026-12-10
> **覆盖**：`/dev/snd/seq` 的 open/read/write/ioctl 面、client/port/queue/timer 四类对象、`snd_seq_pool` 的 cell 分配器、变长事件的二次拷贝与 `len` 校验、订阅链表的 RCU 释放、队列定时器回调与 UAF 原语
> **参考**：ALSA Sequencer API 文档、Linux 内核 snd-seq 模块说明、内核 ioctl 约定文档、`include/uapi/sound/asequencer.h` 与 `include/sound/seq_kernel.h`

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

**判读：节点在 ≠ 模块活**：`ls -l /dev/snd/seq` 只说明 char-major-116 的 sequencer 设备节点存在，`cat /proc/asound/seq/clients` 能打出 `Client info` 才是真的初始化过（`snd_seq_info_clients_read()` 至少要能遍历到 `clienttab[]`）。

**判读：先看 ioctl 号的第一字节**：`0xC0xxxxxx` 是 `_IOWR`（用户态送结构体、内核回填），`0x40xxxxxx` 是 `_IOW`，`0x80xxxxxx` 是 `_IOR`；sequencer 的结构体都在 0x50–0xC0 字节之间，所以第二字节就近似 `sizeof(struct)`，`0x00A8` 基本就是 `snd_seq_port_info`。

**判读：三类对象的生存期完全不同**：client 跟 fd 同寿，port 跟 client 同寿但会被订阅链表从别的 client 引用，queue 是全局 32 个槽且 owner 只是个整数；先把"崩的是哪一类"定死，再决定喷什么、喷多少。

**判读：池子是整块分配，不是逐对象 slab**：`snd_seq_pool_init()` 用一次 `kvmalloc_objs(struct snd_seq_event_cell, size)` 把 200–1000 个 48 字节的 cell 拿成连续一块，所以 KASAN 报的 cache 名是 `kmalloc-*` 或 `vmalloc-*`，报告里带 `snd_seq_` 前缀的是调用栈符号，不是 cache 名。

**信号：题目给了 `sound/core/seq/` 的 diff**：hunk 落在 `seq_memory.c` 是池与 cell 面，落在 `seq_ports.c` 是订阅与 port 释放面，落在 `seq_clientmgr.c` 是 ioctl 与 client 生命周期面，落在 `seq_timer.c` 是 tempo/ppq 除法与回调面；看到哪一面就只打哪一面，别交叉试。

**信号：seccomp 放行了 `open`+`ioctl` 但没放 `socket`**：sequencer 是纯 fd 接口，不依赖 netlink，这种白名单几乎就是在说"去打 `/dev/snd/seq`"；下一步先确认 `0xC0A85320`（CREATE_PORT）与 `0x4058534C`（SET_CLIENT_POOL）在不在允许列表里，按号过滤的题常把 size 位写错成 `0xC0B85320`。

**信号：`/proc/asound/seq/clients` 里已经有 Client 128**：128–191 是动态段，用户 client 只能落在这里；题面出现 128 说明前面已经有一个 user client（init 脚本或题目自己开的），你再 open 拿到的是 129，写脚本时别把号写死。

**信号：KASAN 栈里出现 `snd_seq_cell_free`/`snd_seq_dispatch_event`**：说明踩的是 cell 生命周期而不是 slab 边界，报告里的 `Freed by task` 往往指向另一条 `close`/`REMOVE_EVENTS` 路径，把两条栈并起来看才是完整时序。

**信号：`/proc/asound/seq/queues` 里队列的 owner 是已消失的 client**：owner 只存整数，client 走了队列还在，`locked` 队列从此无人可动但 `timer` 仍挂着 `timeri`；这类"死队列"是给 `SET_QUEUE_TIMER` 与回调做文章的最佳载体。

**信号：`/proc/asound/seq/*` 被裁但 `/dev/snd/seq` 还在**：说明 `CONFIG_SND_PROC_FS` 关了，`snd_seq_info_clients_read()` 那条只读路径用不了，而 ioctl 面一点没变；改用 `GET_CLIENT_INFO` + `QUERY_NEXT_CLIENT` + `GET_CLIENT_POOL` 三个 ioctl 自己遍历，信息量与 proc 输出等价。

Triage 决策按序命中即停，不要同时铺三条线：

1. 补丁只动一处 → 直接读 hunk，按函数名归到上面四个面之一，跳过整题逆向。
2. 只有 open/write/read 没有 ioctl → 打 fifo 与 `snd_seq_event_dup` 的变长拷贝，别碰 timer。
3. 有 `SET_QUEUE_TIMER` 且能 `START` → 先把队列与 timer 的打开/关闭顺序画出来，再谈回调 UAF。
4. 有 `SET_CLIENT_POOL` → 池尺寸可调到 1000、`room` 可压到 1，喷物按 48 字节步长重排。
5. 三条都不成立 → 换题或退回通用内核堆路线，别硬凑原语。

## 核心知识点

### 1. 打开与 ioctl：`/dev/snd/seq` 的命令号与结构体

`/dev/snd/seq` 由 `snd_sequencer_device_init()` 注册成 `SNDRV_DEVICE_TYPE_SEQUENCER` 字符设备，`file_operations` 只有 `.open`/`.release`/`.read`/`.write`/`.poll`/`.unlocked_ioctl`；控制面全部压在一个 ioctl 上，`snd_seq_ioctl()` 用静态数组 `ioctl_handlers[]` 按 `cmd` 精确匹配，匹配不到直接 `-ENOTTY`，所以命令号差一位就是另一个命令、另一个错误。

- `SNDRV_SEQ_IOCTL_PVERSION` 是 `_IOR('S',0x00,int)`，按 `dir<<30 | size<<16 | 'S'<<8 | nr` 编出来是 `0x80045300`；把 `'S' 'E' 'Q'` 连读成 `0x53455100` 只是记忆用的字面，内核表里没有这个号，拿它去 ioctl 必然 `-ENOTTY`。
- `SNDRV_SEQ_IOCTL_CLIENT_ID` = `_IOR('S',0x01,int)` = `0x80045301`，回填当前 fd 的 client 号；用户 client 只能落在 128–191，`SNDRV_SEQ_MAX_CLIENTS` = 192。
- `SNDRV_SEQ_IOCTL_CREATE_PORT` = `_IOWR('S',0x20,struct snd_seq_port_info)`，64 位下结构体 168 字节，size 位就是 `0xA8`，实际号 `0xC0A85320`；`DELETE_PORT`/`GET_PORT_INFO`/`SET_PORT_INFO` 分别是 0x21/0x22/0x23。
- `SNDRV_SEQ_IOCTL_CREATE_QUEUE` = `_IOWR('S',0x32,struct snd_seq_queue_info)`（`0xC08C5332`），`GET/SET_QUEUE_TIMER` 是 0x45/0x46，`GET/SET_CLIENT_POOL` 是 0x4b/0x4c，其中 `SET_CLIENT_POOL` 是 `_IOW('S',0x4c,..)` = `0x4058534C`。
- `SNDRV_SEQ_IOCTL_SUBSCRIBE_PORT`（0x30）与 `UNSUBSCRIBE_PORT`（0x31）都是 `_IOW('S',...,struct snd_seq_port_subscribe)`，结构体 80 字节，所以是 `0x40505330`/`0x40505331`。
- `snd_seq_client_info`：`client`/`type`/`name[64]`/`filter`/`multicast_filter[8]`/`event_filter[32]`/`num_ports`/`event_lost`/`card`/`pid`/`midi_version`/`group_filter`/`reserved[48]`，`filter` 就是 `SNDRV_SEQ_FILTER_*` 那几位。
- `snd_seq_port_info`：`addr`(2)/`name[64]`/`capability`/`type`/`midi_channels`/`midi_voices`/`synth_voices`/`read_use`/`write_use`/`kernel`/`flags`/`time_queue`/`direction`/`ump_group`/`reserved[57]`；`time_queue` 只有 1 字节，超过 31 的号填不进去。
- `snd_seq_queue_info`：`queue`/`owner`/`locked:1`/`name[64]`/`flags`/`reserved[60]`，共 140 字节；`owner` 是 client 号的整数值，`locked` 为 1 时只有 owner 能 `START` 与 `SET_QUEUE_TIMER`。
- `snd_seq_ioctl()` 取 `size = _IOC_SIZE(handler->cmd)` 而不是用户传进来的长度，只在 `cmd & IOC_IN` 时 `copy_from_user`，"把 size 位改小让它少拷"这条路绕不过去。
- `SET_QUEUE_CLIENT`(0x4a) 与 `SET_CLIENT_POOL`(0x4c) 声明成 `_IOW` 却在返回前额外 `copy_to_user` 回填，属于历史遗留；只按 `_IOW` 语义写脚本会漏掉读回的那一份结构体。
- 32 位 compat 进程走 `seq_compat.c` 的 `snd_seq_ioctl_compat()`，同一批号但结构体按 32 位重排；判据是目标开了 `CONFIG_COMPAT` 且你的 exploit 是静态 32 位编译。
- 设备节点是 `crw-rw---- root:audio`，容器里 `/dev/snd` 默认不挂；`write(2)` 才投递事件，`read(2)` 只从输入 fifo 取，两者权限位由 `open` 时的 `O_RDWR`/`O_RDONLY` 决定 `accept_input`/`accept_output`。
- `GET_CLIENT_INFO`/`QUERY_NEXT_CLIENT` 的 `client` 字段既是入参也是出参：`QUERY_NEXT_CLIENT` 的语义是"当前号 +1"，遍历全表要一直循环到 `-ENOENT`，写成 `while (1)` 很容易把用户态自己转死。
- `SNDRV_SEQ_IOCTL_SYSTEM_INFO` 回填 `queues`/`clients`/`ports`/`channels` 四个上限加 `cur_clients`/`cur_queues` 两个现值，一次 ioctl 就能替代半页 `/proc` 解析，是最省事的"还剩多少槽"探测。
- `SNDRV_SEQ_IOCTL_RUNNING_MODE` 回填 `client`/`big_endian`/`cpu_mode`，内核据此解释后续提交的事件；跨架构打远程题时先读一次，别把本地的 x86 语义当默认。
- `SNDRV_SEQ_IOCTL_GET_NAMED_QUEUE`(0x36) 按 `name[64]` 找队列、不看 owner，能拿到队列号但拿不到操作权——`locked` 的写操作仍要在 `snd_seq_queue_check_access()` 里过 owner 校验。

### 2. 对象模型：client、port、queue、timer

`struct snd_seq_client` 是这棵树的总根：`number`（ioctl 结构体里叫 `client`，两边是同一个号）、`type`（`USER_CLIENT`/`KERNEL_CLIENT`/`NO_CLIENT`）、`pool`（输出 cell 池）、`num_ports` 加 `ports_list_head`（6.x 是链表；老版本是 `struct snd_seq_port **ports` 指针数组，下标即 port 号）、`filter`/`event_filter[32]`、`use_lock`、`data.user.fifo`。它由 `seq_create_client1()` 一次 `kzalloc_obj` 分配，open 时按文件读写位设 `accept_input`/`accept_output`。

- 客户端号段是硬编码的：0–15 全局、16–127 静态卡号、128–191 动态段（卡与用户程序共用），192 个槽由 `clienttab[SNDRV_SEQ_MAX_CLIENTS]` 线性表管理，`clienttablock[]` 负责"释放中不可复用"。
- `struct snd_seq_client_port` 的关键字段是 `capability`（`PORT_CAP_READ/WRITE/SUBS_READ/SUBS_WRITE/NO_EXPORT/INACTIVE`，决定 `check_port_perm()` 与订阅能不能过）、`time_queue`（时间戳记到哪个队列）、`c_src`/`c_dest` 两组订阅（`snd_seq_port_subs_info` 里带 `rwsem`、`count`、`exclusive`）、`private_data`/`private_free`、`use_lock`。
- port 的删除要等引用排干：`snd_seq_port_use_ptr()` 拿 `use_lock`，`snd_seq_delete_port()` 末尾 `snd_use_lock_sync()` 之后才 `kfree`；所以"fd 一关 port 立刻没"是错的，"port 还在但 capability 被改了"才是常态。
- `struct snd_seq_queue`：`queue` 是 0–31 的号，`owner` 是 int 的 client 号、`locked` 表示只有 owner 能动它，`timer` 是 `snd_seq_timer *`，`tickq`/`timeq` 是两个 `snd_seq_prioq`（tick 时间戳与实时时间戳各一路），`clients_bitmap` 记录谁在用，`use_lock` 做引用。
- `struct snd_seq_timer`：`tempo`（默认 500000us）、`ppq`（默认 96）、`tempo_base`（只允许 10 或 1000）、`tick.resolution`、`timeri`（`snd_timer_instance *`，`SET_QUEUE_TIMER` 之后才有）、`running`、`skew`/`skew_base`（0x10000）、`last_update`。
- `snd_seq_timer_new()` 的顺序是 `kzalloc_obj` → `spin_lock_init` → `snd_seq_timer_defaults()` → `seq_timer_reset()`；`snd_seq_timer_delete()` 先在锁内把 `timeri` 摘下置 NULL，再 `snd_timer_close()` + `snd_timer_instance_free()`，最后才 `kfree(tmr)`。
- 因为 `owner` 只是整数，client 退出不留悬垂指针：`snd_seq_queue_client_leave()` 把 client 从 `clients_bitmap` 摘掉，队列对象活到有人 `DELETE_QUEUE`，于是"没人能操作的 locked 队列 + 仍挂着 timeri"是常态。
- 反过来，`timer`、`timeri`、prioq 里的 cell 都不是引用计数对象，只靠调用顺序保护；这三类东西谁的释放序列被改过，谁就是原语。
- queue 与 client 的绑定是双向的：`clients_bitmap` 记队列侧，`snd_seq_queue_client` 的 `used` 记 client 侧；`SET_QUEUE_CLIENT` 只改后者，所以"client 以为自己在用、队列侧没记"这种不一致可以人为制造。
- `SET_CLIENT_INFO` 只认 `name`/`filter`/`multicast_filter`/`event_filter` 四块，`client`/`type`/`num_ports`/`event_lost` 都是只读统计：把 `num_ports` 改大不会让 port 数组变长，别指望用它做索引越界。
- `data.user.fifo` 是输入方向的另一套 cell 管理：`snd_seq_fifo_new(SNDRV_SEQ_DEFAULT_CLIENT_EVENTS=200)` 建链，`resize` 走 `SET_CLIENT_POOL` 的 `input_pool`，与输出池 `pool` 互不相干，喷输出池时别把两者算在一起。
- 只有 `KERNEL_CLIENT` 才有 `data.kernel.card`、port 的 `event_input` 与 `private_free`；user client 这几处永远是 NULL 或未使用，想打函数指针必须先看清 `type`。

### 3. 池分配器：`snd_seq_pool` 与 cell 空闲链表

`struct snd_seq_pool` 是"一整块 cell 数组 + 一条单向空闲链表"：`ptr` 指向 `kvmalloc_objs()` 的基址，`size` 是 cell 数，`total_elements` 等于 `size`，`counter` 是已借出计数，`free` 是链头，`room` 是"至少还剩多少空闲才算可写"的水位，另有 `closing`、`max_used`、两个统计量。

- `snd_seq_pool_init()` 分配后逐 cell 设 `cell->pool = pool` 并头插进 `free`，最后写 `room = (size + 1) / 2`——默认水位正好一半。
- 默认尺寸来自 `snd_seq_open()` 里的 `seq_create_client1(-1, SNDRV_SEQ_DEFAULT_EVENTS)`（200）；老内核 `seq_memory.c` 另有 `module_param(max_queue, int, 0444)` 默认 1024 用来封顶，`cat /sys/module/snd_seq/parameters/max_queue` 有文件就说明是带这个参数的老版本，没有就按新逻辑走。
- `SNDRV_SEQ_IOCTL_SET_CLIENT_POOL` 是唯一能改尺寸的入口，校验很硬：`info->client` 必须等于自己；`output_pool` 落在 `[1, SNDRV_SEQ_MAX_EVENTS=1000]`；池里还有借出的 cell（`counter != 0`）直接 `-EBUSY`；`input_pool` 落在 `[1, 1000]` 且要有 fifo 才能 `snd_seq_fifo_resize()`。
- 同一个 ioctl 里的 `output_room` 落在 `[1, pool->size]` 时直接写 `pool->room`——这是唯一一个用户可控又无其他副作用的池字段，喷量与阻塞时机都靠它。
- 尺寸变更的流程是 `snd_seq_pool_mark_closing()` → `snd_seq_pool_done()` → 改 `size` → `snd_seq_pool_init()`；`done()` 先把 `counter` 等到 0（`schedule_timeout_uninterruptible(1)` 轮询），再 `kvfree(ptr)` 并把 `ptr`/`free`/`total_elements` 清零。
- `snd_seq_cell_alloc()` 从 `free` 摘头、`atomic_inc(counter)`，链表空且非阻塞就 `-EAGAIN`；`ptr == NULL` 回 `-EINVAL`，`closing` 置位回 `-ENOMEM`。
- `snd_seq_cell_free()` 是唯一的放回路径：`cell->next = pool->free; pool->free = cell; atomic_dec(&pool->counter)`，随后按 `event.data.ext.len & SNDRV_SEQ_EXT_CHAINED` 判断要不要把整条 payload 链也一起放回。
- 最要紧的一点：`cell->pool` 是 cell 自带的后向指针，释放时以它为准加锁、改链表、减计数——它一旦被改写，`snd_seq_cell_free()` 就退化成"在任意地址上执行 `pool->free = cell` 与 `atomic_dec(&pool->counter)`"。
- `free` 链表是单链且无环检测，`counter` 只是计数器：同一 cell 被两次放回就会成环，之后 `alloc` 会反复摘到同一个 cell，把它同时交给两条投递路径。
- `snd_seq_pool_delete()` 先 `mark_closing()` 再 `done()` 再 `kfree(pool)`，`done()` 里的等待是**不可中断睡眠**，池子里 cell 泄不完就是驱动线程卡死，不是内存破坏。
- `snd_seq_total_cells()`/`snd_seq_unused_cells()` 只是对 `size`/`counter` 的封装，`/proc/asound/seq/clients` 里那两行 `Pool size`/`Cells in use` 就是它们，不用另算。
- `snd_seq_pool_init()` 开头有 `if (pool->ptr) { kvfree(cellptr); return 0; }` 的早退：重复 init 不会重建链表，池子处于"ptr 非空但 free 已乱"的半死状态时再 init 也救不回来。
- 单个 cell 是 48 字节（32 字节 `snd_seq_ump_event` 头 + `pool` 指针 + `next` 指针），喷量与偏移都按 48 的倍数算，不然跨到隔壁 cell 的头 8 字节就把 `ump` 字段踩了。
- 整块走 `kvmalloc_objs` 意味着 200 个 cell 约 9.6KB 落在 `kmalloc-16k`，1000 个约 48KB 会退到 `vmalloc`；`/proc/vmallocinfo` 里能直接看到挂在 `snd_seq_pool_init` 下的那块。
- `snd_seq_pool_done()` 结尾会把 `closing` 清零，所以 `snd_seq_pool_delete()` 只是 `done()` 后 `kfree(pool)`：谁在 `done()` 之后还拿着 pool 指针，看到的是一个 `ptr == NULL`、`size` 仍是旧值的结构体，`snd_seq_cell_alloc()` 会以 `-EINVAL` 收场——这种"不崩但静默失败"最容易被误判成没打中。

### 4. 事件拷贝：固定头、变长 payload 与 `len` 校验

`struct snd_seq_event` 是 28 字节的固定头（64 位）：`type`(1)、`flags`(1)、`tag`(1)、`queue`(1)、`time`(8)、`source`(2)、`dest`(2)、`data` 联合体（12）。`flags` 的低 8 位承载全部语义：`TIME_STAMP_TICK/REAL`（bit0）、`TIME_MODE_ABS/REL`（bit1）、`LENGTH_FIXED/VARIABLE/VARUSR`（bit2–3）、`PRIORITY`（bit4）、`EVENT_UMP`（bit5）。

- 变长事件靠 `data.ext`（`struct snd_seq_ev_ext{unsigned int len; void *ptr;}`，packed 12 字节）：`len` 低位带标记，`SNDRV_SEQ_EXT_USRPTR` 表示 `ptr` 是用户态地址、`SNDRV_SEQ_EXT_CHAINED` 表示 payload 已拆成一串 cell。
- `get_var_len()` 先用 `flags & LENGTH_MASK == LENGTH_VARIABLE` 卡类型，再用 `len & ~EXT_MASK` 取真实长度并判 `len <= 0`；`TYPE` 是 130（`SNDRV_SEQ_EVENT_SYSEX`）一类变长类型才走这条路，`EXT` 只是它的载荷结构名。
- `write(2)` 进内核时先过 `check_event_type_and_length()`，变长事件按 `DIV_ROUND_UP(len, sizeof(struct snd_seq_event))` 估算 cell 数，**只要 `ncells >= pool->total_elements` 就直接 `-ENOMEM`**，这是长度字段最硬的一道闸。
- 真正落池的是 `snd_seq_event_dup()`：先拷固定头，再按 32 字节一块把 payload 拆进新 cell，`cell->event.data.ext.ptr` 被改写为链头、`len` 被改写为 `extlen | SNDRV_SEQ_EXT_CHAINED`；任何一步失败都走 `snd_seq_cell_free()` 回滚整条链。
- 用户态读回变长事件要过 `snd_seq_expand_var_event(event, count, buf, in_kernel, size_aligned)`：先算 `newlen = roundup(len, size_aligned)`，`count < newlen` 回 `-EAGAIN`，拷完把尾部 `memset`/`clear_user` 清零。
- `count` 是 `read(2)` 剩下的用户缓冲，所以截断只会得到 `-EAGAIN` 而不是半条事件；想拿"部分展开"的效果得用带 `offset` 的 `snd_seq_expand_var_event_at()`。
- `read(2)` 里变长事件分两段拷：先 `copy_to_user` 一个把 `ext.len` 清掉标记、`ext.ptr` 置 NULL 的头（防内核指针泄露），再 expand；中途失败会 `snd_seq_fifo_cell_putback()` 把 cell 放回输入队列。
- `SNDRV_SEQ_FILTER_*` 是接收侧的闸：`USE_EVENT` 位置位才按 `event_filter[32]` 位图过滤事件类型，`BROADCAST`/`MULTICAST` 决定要不要收广播与组播，`BOUNCE` 决定投递失败时回不回错误事件。
- `BOUNCE` 回给用户 client 的是"原事件嵌在变长 payload 里"，回给内核 client 的是 `EVENT_KERNEL_ERROR` 加 `data.quote.event` 内核指针；后一条路径是唯一会把内核指针塞进事件的地方。
- 投递本身还有 `SNDRV_SEQ_MAX_HOPS` = 16 的跳数上限，超过回 `-EMLINK`；订阅转发时 `event->dest` 会被逐条改写再还原，别把 `event` 当只读。
- `snd_seq_dispatch_event()` 对 NOTE 事件有特殊处理：先用同一 cell 的副本投 `NOTEON`，再把 cell 改写成 `NOTEOFF` 重新入队（`time += duration`），入队失败才释放——这是"一个 cell 两次入队"的唯一合法路径。
- `time` 是 8 字节联合体（`snd_seq_real_time{tv_sec,tv_nsec}`），加上 packed 后 12 字节的 `quote`，整个 `snd_seq_event` 是 28 而非 32；但 `snd_seq_read()` 按 `aligned_size`（UMP client 是 32）算缓冲，按 28 取整会稳定漏拷 4 字节。
- `check_event_type_and_length()` 还会拦 `SNDRV_SEQ_EVENT_NONE`(255) 与内核专用的 `KERNEL_ERROR`/`KERNEL_QUOTE`(150/151)，用户态提交这几个类型直接 `-EINVAL`，别拿它们当"未定义行为"去试。
- `ncells = DIV_ROUND_UP(extlen, 32)` 在 `unsigned int` 上做加法，`extlen` 超过 `0xFFFFFFE0` 时回绕成 0–7 这种小值，于是出现"声明长度 4GB、实际链只有几块"；后续消费方要么在 `get_var_len()` 的 `len <= 0` 上被挡，要么沿链走到 NULL 就停，是状态不一致而不是直接越界。
- `bounce_error_event()` 回给用户 client 的那份把原事件嵌进变长 payload 并清掉 `ext.ptr`，但 `len` 写的仍是 `sizeof(struct snd_seq_event)`；按这个长度读回来就是一份完整的原事件副本，是少数不依赖 `/proc` 的自省手段。

### 5. 队列与定时器：`SET_QUEUE_TIMER`、tempo 除法与出队顺序

`struct snd_seq_queue_timer{int queue; int type; union { struct { struct snd_timer_id id; unsigned int resolution; } alsa; } u; char reserved[64];}`；`type` 按题面写 NONE/ALSA/HPET 会踩空：现行合法值只有 `SNDRV_SEQ_TIMER_ALSA`(0)、`MIDI_CLOCK`(1)、`MIDI_TICK`(2)，NONE 不是合法 type，HPET 分支早被删干净、头文件里连常量都不剩，填它只会拿到 `-EINVAL`。

- `snd_seq_timer_open()` 卡两道：`tmr->timeri` 已存在回 `-EBUSY`，`tmr->type != SNDRV_SEQ_TIMER_ALSA` 回 `-EINVAL`；只有走通这两道才会 `snd_timer_instance_new()` 并把 `t->callback = snd_seq_timer_interrupt`、`t->callback_data = q`。
- 回调里 `q = timeri->callback_data` 拿的是**裸指针**，没有引用计数；`tmr = q->timer` 再去读 `tmr->running`，最后 `snd_seq_check_queue(q, 1, 0)` 在定时器软中断上下文里跑完整个出队流程。
- `snd_seq_timer_close()` 先在锁内把 `tmr->timeri` 置 NULL 再 `snd_timer_close()` + `snd_timer_instance_free()`；顺序反了就是"回调还在跑、实例已释放"，UAF 窗口在这里。
- `snd_seq_timer_set_tempo_ppq()` 的校验：`tempo <= 0 || ppq <= 0` 直接 `-EINVAL`，`tempo_base` 只允许 0/10/1000，队列正在跑时改 `ppq` 回 `-EBUSY`。
- `snd_seq_timer_set_tick_resolution()` 里 `threshold = (tempo_base == 1000) ? 1000000 : 10000`；`tempo < threshold` 就走 `resolution = (tempo * tempo_base) / ppq`，否则先取模再除以防溢出，最后 `resolution <= 0` 时钳成 1。
- 也就是说 `ppq` 的除法被 `ppq <= 0` 的入参校验和 `resolution <= 0` 的结果钳制双重保护，现行内核里 `SET_QUEUE_TEMPO` 打不出除零；除非 diff 正好删掉其中一处，否则别在这上面浪费一轮。
- `ASTART`/`STOP` 走的是 `snd_seq_timer_start()`/`stop()`：`start` 先 `seq_timer_reset()` 再 `initialize_timer()`，用 `preferred_resolution`（默认 1000，钳在 10–6250 Hz）算出 `ticks`，然后 `snd_timer_start(timeri, ticks)`。
- `snd_seq_check_queue()` 从 `tickq`（tick 时间戳）与 `timeq`（实时时间戳）两个 prioq 里按时间顺序弹出到期 cell，逐个 `snd_seq_dispatch_event()`；期间若有并发访问会置 `check_again` 再补一轮。
- `queue == SNDRV_SEQ_ADDRESS_SUBSCRIBERS` 或 `dest.client == SUBSCRIBERS`(254) 时走订阅广播面，否则按 `dest` 单播；`SNDRV_SEQ_QUEUE_DIRECT`(253) 完全绕过 queue 直接投递，不入队也不占 cell。
- 队列的创建/删除是 `snd_seq_queue_alloc()`/`snd_seq_queue_delete()`，后者先 `snd_seq_queue_check_access()` 再关 timer、删两个 prioq、删 timer 对象；`queueptr()` 拿 `use_lock` 引用，所以"号还在、对象已换"必须靠 `use_lock` 兜。
- `snd_seq_queue_timer` 里的 `alsa.id` 是 `struct snd_timer_id{dev_class,dev_sclass,card,device,subdevice}`；`dev_class != SNDRV_TIMER_CLASS_SLAVE` 时内核会先把 `dev_sclass` 改成 `SCLASS_SEQUENCER` 再打开，填错只影响选哪个底层 timer，不影响后面任何原语。
- `snd_seq_timer_open()` 有兜底：非 SLAVE 且不是 `GLOBAL/SYSTEM` 时改用 `SNDRV_TIMER_CLASS_GLOBAL` + `SNDRV_TIMER_GLOBAL_SYSTEM` 重试一次，所以题面里 timer 型号不对不等于打不通。
- `skew`/`skew_base` 只在 `snd_seq_timer_interrupt()` 里参与 `resolution` 缩放，`skew_base` 必须等于 0x10000；`SET_QUEUE_TEMPO` 的 `skew_value`/`skew_base` 就是改这两个字段，改错只让 tick 变快变慢。
- 出队顺序由 prioq 的 `tick`/`time` 排序决定，同一时刻按入队先后；`GET_QUEUE_STATUS` 回填的 `events` 是队列当前长度，可以当"还有多少 cell 没回池子"的计数器用。

### 6. 利用原语：从悬垂 cell 到任意写

三条真实的悬垂来源：cell 的 `pool` 后向指针、订阅节点 `snd_seq_subscribers` 的 RCU 释放、client/queue 退出时的"已经没人引用的排队事件"。它们共同的收尾都是"让一块可控内存被当成 `snd_seq_pool` 或 `snd_seq_event_cell` 解释"。

- client 释放后 port 仍被订阅引用的场景：`DELETE_PORT` 走 `snd_seq_delete_port()`，先把订阅从 `c_src`/`c_dest` 两条链表摘掉再释放；如果哪条路径漏摘了一半（或 `ref_count` 的减操作挪到 RCU 回调之外），`__deliver_to_subscribers()` 就会在 `rcu_read_lock` 下拿到已经回炉的 `snd_seq_subscribers`。
- `__deliver_to_subscribers()` 的守卫是 `atomic_read(&subs->ref_count) != 2` 就跳过——两个 port 各持一份引用；把这条判据绕过（让计数停在 2 而链表节点已释放）就是最干净的 UAF。
- `room` 只是水位不是索引，想靠它越界是直觉错误；真正的索引混乱来自 `free` 链表与 `counter` 失配：同一个 cell 两次入 `free`，`alloc` 反复摘到它，两条投递路径共享一个 cell，一条改写 `event` 一条在读。
- 把 `cell->pool` 改成攻击者控制的内存，`snd_seq_cell_free()` 就给出"在 `pool->free` 处写 `cell` 指针 + 对 `pool->counter` 做 `atomic_dec`"的组合；伪造一个 `snd_seq_pool` 结构体即可把它变成稳定的写任意地址。
- 同理，伪造 `event.data.ext.ptr` 指向的链，`snd_seq_cell_free()` 会沿 `curp = next` 逐个 `free_cell()`，等于连做多次任意地址的"入表 + 减计数"，比单次写更好用。
- queue 面的窗口在 `snd_seq_queue_timer_close()` 与 `snd_seq_timer_interrupt()` 之间：回调里的 `q` 是裸指针，只要在 `DELETE_QUEUE` 与 `SET_QUEUE_TIMER` 的竞态里让 `callback_data` 指向已释放的队列，软中断上下文就会踩上去。
- `snd_seq_open` 的并发面在新内核里被 `clienttablock[]` + `synchronize_rcu()` + `snd_use_lock_sync()` 三重堵住；`grep -c clienttablock seq_clientmgr.c` 为 0 说明是没这几段的老内核，那才是能打"open 竞态拿到半死 client"的版本。
- 收尾三选一：伪造 `snd_seq_pool` 拿写原语后改 `modprobe_path`/`core_pattern`；伪造 `ext.ptr` 链做多次任意 free 再把目标块 `alloc` 回来当 cell 用；或者盯内核 client 的 `event_input`/`private_free` 函数指针（只有内核侧 client 才有，用户 client 拿不到）。
- 泄露面别忽略 `/proc/asound/seq/clients` 与 `/proc/asound/seq/queues`：前者会打印 `Pool size`/`Cells in use`/`Alloc failures`，后者打印 owner 与 timer 状态，用来判断你的喷物到底落没落进池子。
- 想验证"是不是 cell 池"最快的方法：把 `output_pool` 改成 1000 复现一次、再改成 1 复现一次，现象随尺寸线性变化就说明打的是池子，不变就是别的对象。
- 订阅节点的释放是 `call_rcu` 加 `ref_count` 双保险：`snd_seq_subscribers_put()` 减到 0 才 `kfree_rcu()`，所以"读到已释放节点"必须发生在计数已归零、节点却仍挂在 `c_src`/`c_dest` 上的窗口里；把计数改成非原子或漏减一次就能造出这个窗口。
- `snd_seq_port_disconnect()` 要同时从 `src->c_src` 与 `dest->c_dest` 两条链表摘除并在两侧各减一次引用；只摘一边的补丁会在另一侧留下指向已 RCU 释放节点的 `hlist_node`。
- `snd_seq_client` 上会被调用的函数指针只有 `KERNEL_CLIENT` 分支的 `event_input`/`private_free` 与 port 的 `private_free`；user client 想摸控制流得先把 `type` 从 1 改成 2，而 `type` 就在结构体头部，一次写就能改。
- 把 `pool->free` 指到目标地址后，下一次 `snd_seq_cell_alloc()` 会把那块内存当 cell 返回，`snd_seq_event_dup()` 紧接着 `memcpy` 28–32 字节事件头进去——这才是稳定可控的"写内容"，`free_cell()` 里那次指针写只是铺垫。

## 攻击链与解题流程

### Step 1：确认设备、模块与号段

**目的**：分清"节点在"与"模块初始化过"，顺手把 client 号、队列数、池尺寸记下来当基线。
**命令**：`ls -l /dev/snd/seq; cat /proc/asound/seq/clients | head -20; cat /proc/asound/seq/queues; lsmod | grep -E 'snd_seq|snd-seq'`
**失败分支**：节点不存在先 `modprobe snd-seq`（模块名带连字符，`snd_seq` 只是符号前缀）；`cat` 报 `No such file` 说明 `CONFIG_SND_SEQUENCER` 没开，直接换题。

### Step 2：用目标头文件重算 ioctl 号

**目的**：让 size 位与目标结构体一致，避免把 `-ENOTTY` 误判成"没这个命令"而走错分支。
**命令**：`printf '#include <sound/asequencer.h>\n#include <stdio.h>\nint main(){printf("%%#x %%zu\\n",SNDRV_SEQ_IOCTL_CREATE_PORT,sizeof(struct snd_seq_port_info));}' | gcc -x c - -o /tmp/seqno && /tmp/seqno`
**失败分支**：编译环境是 6.x 头、题目镜像是 5.x 时结构体大小不同，先用 `pahole -C snd_seq_port_info` 拿真值手算 `(size<<16)|0x5300|nr`，别硬信编出来的常量。

### Step 3：跑通最小 client 骨架

**目的**：open → `CLIENT_ID` → `CREATE_PORT` → `CREATE_QUEUE` → `SUBSCRIBE_PORT` 全链路走通，确认没被 seccomp 或权限位掐断。
**命令**：`strace -f -e trace=openat,ioctl,read,write ./probe 2>&1 | grep -E '0x[48cC]0' | head -40`
**失败分支**：`EPERM` 多半是 fd 只读导致 `accept_output` 为 0；`ENOTTY` 回 Step 2；`ENOSPC` 是 port 到 64 上限；`EBUSY` 是 `timeri` 已挂上，先 `GET_QUEUE_TIMER` 看类型。

### Step 4：把池子调成想要的形状

**目的**：用 `SET_CLIENT_POOL` 把 `output_pool` 顶到 1000、`output_room` 压到 1，拿到"能塞满、能卡住写者"的池子，喷物按 48 字节步长对齐。
**命令**：`./probe --set-pool 1000 --room 1; sed -n '/Client 128/,/Input pool/p' /proc/asound/seq/clients`
**失败分支**：回 `-EBUSY` 是池里还有借出 cell，先 `read` 干净或 `REMOVE_EVENTS`；回 `-EINVAL` 是 `info->client` 填错（必须等于自己）；回 `-ENOMEM` 说明 `max_queue` 老参数在封顶。

### Step 5：撑开窗口并收尾

**目的**：按题目给的 bug 选"每轮 open/close 重建 client"或"长驻 queue+timer"，让悬垂对象落进可控喷物，再把原语换成写。
**命令**：`for i in $(seq 1 200); do ./probe --cycle 1 || break; done; dmesg -w | grep -m1 -A40 'BUG: KASAN'`
**失败分支**：没有 KASAN 崩溃说明窗口没命中，先降温（每轮 `usleep` 或 `sched_setaffinity` 钉核）再放大倍数；本地复现不了就退回静态审 diff，别盲喷。

## 常见变体与绕过

- **变体：只给 read/write，不给 ioctl** — 题面把 ioctl 掩掉只留数据面，机制是逼你打 `snd_seq_fifo_event_in` 与 `snd_seq_event_dup` 的变长拷贝；判据是 `strace` 里只有 `read`/`write` 没有 `0x4*`/`0xC0*`。
- **变体：新增一层自研 char dev 包住 sequencer** — 机制是把 ioctl 转发但漏改 `_IOC_SIZE`；判据是对同一命令两种长度都试，能过的是内核按 handler 表算的那一份。
- **变体：把 `snd_seq_pool_done()` 的 `counter` 等待删掉** — 机制是让 `kvfree(ptr)` 与在飞的 `snd_seq_cell_free()` 撞车；判据是 `free` 之后 `dmesg` 里出现 use-after-free 的 `kvmalloc` 栈。
- **变体：`SUBSCRIBE_PORT` 的 `EXCLUSIVE` 位误用** — 机制是独占订阅把别人的订阅挤掉但 `count` 没回退；判据是 `cat /proc/asound/seq/clients` 里 `Connecting To` 数量与 `ref_count` 对不上。
- **变体：`REMOVE_EVENTS` 的时间/标签过滤** — 机制是按 `time` 或 `tag` 批量释放 cell，过滤条件写宽就会连别人的 cell 一起放；判据是 `remove_mode` 里 `TIME_BEFORE/AFTER` 与 `TAG_MATCH` 的组合。
- **变体：UMP（MIDI 2.0）字段** — 机制是 6.5 之后 `midi_version != 0` 的 client 走 `snd_seq_ump_event`（32 字节头），`aligned_size` 从 28 变 32；判据是 `GET_CLIENT_INFO` 回填的 `midi_version` 非 0。
- **变体：32 位 compat 进程** — 机制是 `seq_compat.c` 按 32 位重排结构体，指针宽度变化让 size 位整体缩水；判据是 `getconf LONG_BIT` 与 `file` 结果不一致。
- **变体：把 `/dev/snd/seq` 放进 user namespace** — 机制是设备节点跟着挂载点走、`audio` 组权限继承；判据是 `ls -l` 的组与当前 `id` 是否匹配，不匹配就先 `chgrp`/换 `--group-add`。

## 工具与脚本模板

    - `ls -l /dev/snd`：确认 `seq` 节点与权限位，`crw-rw----` 且当前用户在 `audio` 组才开得动
    - `cat /proc/asound/seq/clients`：client/port/池三块一次看全，`Pool size`/`Cells in use` 就是 `pool->size`/`pool->counter`
    - `cat /proc/asound/seq/queues`：每个队列的 owner、timer、tick，先核对 `locked` 与 `type` 再动手
    - `gcc -x c -`：把 `_IOWR('S', 0x20, struct snd_seq_port_info)` 交给编译器算号，永远别手抄常量
    - `pahole -C snd_seq_client portal vmlinux`：拿真实偏移；6.x 的 `ports_list_head` 与 5.x 的 `ports` 数组不是一回事
    - `strace -f -e trace=openat,ioctl`：过滤出 `0x4*`/`0x8*`/`0xC0*` 的号，一眼看出走的是哪条命令、size 位对不对
    - `grep -E 'snd_seq|kmalloc-16k|kmalloc-32k' /proc/slabinfo`：cell 池是整块分配，别指望在这里看到 snd_seq_* 的 cache 名
    - `slabtop -o`：按增长排序，配合 `--set-pool 1000` 前后的差值判断池子落在哪个 kmalloc 桶
    - `modprobe snd-seq`：模块名带连字符；`rmmod snd_seq` 会连同 `snd_pcm`/`snd_timer` 一起被拒，先卸依赖
    - `qemu-system-x86_64 -device intel-hda -device hda-duplex`：本地复现要给内核一块能注册 sequencer client 的声卡，否则 `clienttab` 里只有 Client 0
    - `dmesg -w`：等 KASAN 报告，栈里带 `snd_seq_cell_free`/`snd_seq_dispatch_event` 就直接定位到 cell 面
    - `bpftrace -e 'kprobe:snd_seq_cell_alloc { @[comm] = count(); }'`：看谁在吃池子，配 `interval:s:2 { print(@); }` 打印

`/tmp/seqno` 那段编译自检可以顺手做成断言，尺寸不对当场炸出来：

```c
#include <sound/asequencer.h>
_Static_assert(sizeof(struct snd_seq_port_info) == 168, "port_info size");
_Static_assert(sizeof(struct snd_seq_event) == 28, "event size");
/* 期望输出 0xc0a85320 / 0x80045300 */
printf("%#x %#x\n", SNDRV_SEQ_IOCTL_CREATE_PORT, SNDRV_SEQ_IOCTL_PVERSION);
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ioctl` 全部 `ENOTTY` | 命令号按字面拼或按错版本的结构体大小算 | 用目标头文件重算；`_IOC_SIZE` 位不同就是另一个命令，不是"命令不存在" |
| `CREATE_PORT` 回 `EPERM` | fd 只读，`client->accept_output` 为 0 | 用 `O_RDWR` 打开；只读 fd 只能建读方向 port，`capability` 也受 `check_port_perm` 限制 |
| `SET_CLIENT_POOL` 回 `EBUSY` | `pool->counter != 0`，还有 cell 借出 | 先 `read` 干净或 `REMOVE_EVENTS` 清空，再改尺寸；`-EBUSY` 不是权限问题 |
| `write` 回 `ENOMEM` | 变长事件 `ncells >= total_elements`，长度闸挡住 | 把 `output_pool` 顶到 1000，或把 payload 切块；别把 `-ENOMEM` 当池子没分配 |
| `read` 回 `EAGAIN` 但没数据 | `count < roundup(len, size_aligned)`，expand 拒绝截断 | 按 32 字节（UMP client 是 32）对齐预留缓冲，或先只读固定头拿 `len` |
| KASAN 报 `kmalloc-*` 而非 `snd_seq_*` | cell 池整块 `kvmalloc_objs`，client/pool 是 `kzalloc_obj` | 别按 cache 名找对象，按栈里的 `snd_seq_*` 符号定位，再用 `pahole` 对偏移 |

- 验证：`pahole -C snd_seq_client_port` 与 `-C snd_seq_pool` 各跑一次，把本文的字段顺序换成目标真值，尤其确认 `ports` 是数组还是链表。
- 验证：`output_pool` 改 200→1000 再改回来，观察 `/proc/asound/seq/clients` 里 `Pool size` 与 `Alloc failures` 的变化，确认池子真的重建过而不是被 `-EBUSY` 挡住。
- 验证：本地起一个只有 `open`+`ioctl` 的最小 client，跑 `cat /proc/asound/seq/clients` 看 `Client 128` 是否出现、`Port 0` 的 capability 字母串是否与 `CREATE_PORT` 提交的一致。
- 验证：用 `bpftrace` 在 `snd_seq_cell_alloc`/`snd_seq_cell_free` 上各挂一个计数器，跑一轮"建池→发 N 条→关 fd"，两个数应该相等，不等就是有 cell 没回来。
- 验证：把 `SET_QUEUE_TIMER` 与 `DELETE_QUEUE` 的先后顺序对调各跑一次，只有一种顺序会留下 `timeri` 非空，`cat /proc/asound/seq/queues` 里能看到差异。

## 进阶方向

- `snd_seq_dispatch_event()` 里 NOTE 事件的"同一 cell 先投 NOTEON 再改成 NOTEOFF 重新入队"，是唯一合法的一 cell 两用路径；如果 diff 动过这里的失败分支，能直接换成双入队。
- `snd_seq_cell_free()` 沿 `EXT_CHAINED` 遍历 `ext.ptr` 时对 `curp->next` 没有任何来源校验，伪造链就是多次任意 free；值得单独写一个只动链表的 PoC 验证可控性。
- `snd_seq_queue_timer_close()` 与 `snd_seq_timer_interrupt()` 的竞态在软中断上下文，`callback_data` 无引用计数；可以先在本地用 `timerfd` 拉高 tick 频率把窗口放大到毫秒级。
- `clienttablock[]` + `synchronize_rcu()` + `snd_use_lock_sync()` 这三件套是否齐全，决定了 `open` 竞态能不能打；把 4.19、5.10、6.1 三个版本的 `seq_free_client1()` 并排看一遍。
- `snd_seq_port_subs_info` 的 `exclusive` 与 `count` 是两套独立状态，独占订阅失败时 `count` 的回退路径值得读；这里最容易留下"链表摘了、计数没减"的半死订阅。
- UMP 引入的 `snd_seq_ump_event` 让 `aligned_size` 从 28 变 32，`snd_seq_expand_var_event` 的 `count` 判断随之变化；6.5+ 的题要先确认 client 的 `midi_version`。
- 池子用 `kvmalloc_objs` 而不是 `kmalloc`，尺寸过页时会走 vmalloc，`vmalloc` 段的 UAF 与 `kmalloc` 段在物理连续性上完全不同；喷物选型前先确认 `pool->ptr` 落在哪个区间。
- `REMOVE_EVENTS` 的 `remove_mode` 位组合是唯一能"按时间批量释放"的入口，`queue_remove_cells` 的清理逻辑与 `snd_seq_dispatch_event` 的释放路径重叠，值得做交叉覆盖测试。

## 参考来源

1. ALSA Sequencer API 文档：`snd_seq_open`/`snd_seq_create_simple_port`/`snd_seq_alloc_queue` 的用户态契约与事件模型
2. Linux 内核 snd-seq 模块说明：`seq_clientmgr`、`seq_ports`、`seq_queue`、`seq_timer`、`seq_memory` 五个子模块的职责划分与锁序
3. 内核 ioctl 约定文档：`_IOW`/`_IOR`/`_IOWR` 的位域编码、13 位 size 限制与 compat 处理
4. `include/uapi/sound/asequencer.h` 头文件：命令号、`struct snd_seq_*` 与事件类型的权威定义
5. `include/sound/seq_kernel.h`：`SNDRV_SEQ_MAX_CLIENTS/PORTS/QUEUES/EVENTS/HOPS` 与默认池尺寸常量
6. ALSA proc 接口说明：`/proc/asound/seq/clients`、`/proc/asound/seq/queues` 的输出字段含义
