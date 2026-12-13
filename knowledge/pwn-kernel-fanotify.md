---
title: "CTF Pwn - fanotify/inotify：事件队列、FID 与标记对象的生命周期"
categories: ["pwn"]
topics:
  - "fanotify_init/fanotify_mark 的权限与 FID 模式"
  - "事件读取缓冲区的长度计算与 copy_to_user 边界"
  - "mark/group 对象的引用计数与 UAF"
  - "用 fanotify 做权限代理绕过与提权"
signals:
  - "目标进程调用 fanotify_init(0x2, O_RDONLY|O_LARGEFILE) 或 /proc 里出现 fanotify 的 fd"
  - "dmesg 或 slabinfo 出现 fanotify_event、fanotify_perm_event 对象名"
  - "内核 5.9+ 且支持 FAN_REPORT_FID（flags 含 0x200），或 inotify 的 /proc/sys/fs/inotify/max_queued_events 被调大"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - fanotify/inotify：事件队列、FID 与标记对象的生命周期

> **适用版本**：Linux 5.1–6.6 主线；`FAN_REPORT_FID` 自 5.1，`FAN_REPORT_NAME` 自 5.9，`FAN_REPORT_TARGET_FID` 自 5.17，`FAN_FS_ERROR` 自 5.16；5.13 前后 `fsnotify` 做过一次重构，函数名与结构体字段以目标 `vmlinux` 的 `pahole` 输出为准
> **最后更新**：2026-12-10
> **覆盖**：init/mark 的 capability 与 userns 边界、事件记录布局与 FID 变长字段、read 缓冲长度与 `copy_to_user` 边界、mark/group 的引用计数与释放顺序、权限代理的响应语义与绕过面、从事件对象到任意写的四类原语
> **参考**：man 7 fanotify、man 7 inotify、Linux 内核 fsnotify 文档、内核头文件 fanotify.h 与 fsnotify_backend.h、file_handle 结构说明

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

**判读：先分清这是"接口题"还是"生命周期题"**：补丁落在 `fanotify_init`/`fanotify_mark` 的参数校验上，考点就是 flag 组合与 mask 位；补丁落在 `fanotify_remove_mark`、`fsnotify_detach_mark`、`fsnotify_put_mark` 上，考点是引用计数与释放顺序。两者的复现手段完全不同，先归到哪一类能省半天。

**判读：`read()` 的返回值是最快的分层器**：返回 `-EINVAL` 说明用户缓冲不够或内核侧长度算错；返回 `-EFAULT` 是用户指针问题；正常返回但各条 `event_len` 之和与返回值不等，说明事件被截断，优先怀疑 `metadata_len` 与 `hdr.len` 的递推。

**判读：`metadata.fd` 为 -1 说明走的是 FID 模式**：内核用 `FAN_NOFD` 代替 fd，此时没有可 `close` 的 file，攻击面从 fd 生命周期整体转到 `file_handle` 解析与长度运算。

**判读：崩溃栈里的对象名决定打哪个 cache**：`fanotify_event` 是通知事件，`fanotify_perm_event` 是权限事件，`kmalloc-cg-*` 是 FID 变长事件，三者的分配尺寸与释放路径都不同。

**信号：进程调到 `fanotify_init(0x2, O_RDONLY|O_LARGEFILE)`**：`0x2` 是 `FAN_NONBLOCK` 而不是任何 `FAN_CLASS_*`（`FAN_CLASS_NOTIF` 本身就是 0），说明目标只建了个非阻塞通知组；下一步查 `fanotify_mark` 的 `mask` 是否带 `FAN_OPEN_PERM` 或 `FAN_ACCESS_PERM`。

**信号：`/proc/slabinfo` 或 `dmesg` 出现 `fanotify_event`、`fanotify_perm_event`**：说明内核没裁掉专用 cache，下一步用 `grep fanotify /proc/slabinfo` 看 active 与 total 的差，差值持续偏大就是泄漏或悬垂的线索。

**信号：内核 5.9+ 且 flags 含 `0x200`（`FAN_REPORT_FID`）**：说明事件里带 `fsid` 与 `file_handle`，变长记录、4 字节对齐、`hdr.len` 补齐全都要参与计算；下一步反编译看 `alloc_len` 的加法有没有截断。

**信号：`/proc/sys/fs/inotify/max_queued_events` 被调大**：说明目标在灌事件队列，下一步测 `IN_Q_OVERFLOW`（`wd == -1`）能否把 `inotify_event` 的 `len` 与 `name` 边界逼出来。

Triage 决策按序命中即停，别同时铺三条线：

1. 补丁只改参数校验 → 只做 flag/mask 组合面，先手测 `EINVAL`/`EPERM` 的边界。
2. 补丁改 mark 生命周期 → 直接进引用计数与 remove/flush/close 三路并发。
3. 目标用 `FAN_REPORT_FID` → 先把事件布局与对齐算清，再谈长度溢出。
4. 有监控守护进程 → 这是代理绕过题，先找 `O_PATH`、`execveat`、`mmap` 三个口子。
5. 三条都不成立 → 退回 inotify 的 `len`/`name` 边界，或换题。

## 核心知识点

### 1. 接口与权限

`fanotify_init(unsigned int flags, unsigned int event_f_flags)` 的第一个参数决定"事件类别 + 报告格式"，第二个参数是内核为事件构造 fd 时用的 open 标志；原型只在定义了 `_GNU_SOURCE` 时由 `sys/fanotify.h` 暴露，否则隐式声明会把 64 位参数截断。

- `event_f_flags` 的合法取值是 `O_RDONLY`/`O_WRONLY`/`O_RDWR` 之一，再或上 `O_LARGEFILE`、`O_CLOEXEC`、`O_APPEND`、`O_NONBLOCK`、`O_DSYNC`、`O_NOATIME` 这类标志；`O_PATH` 或凑不出合法 `FMODE` 的组合直接 `-EINVAL`。
- 所以 `fanotify_init(0x2, O_RDONLY|O_LARGEFILE)` 的真实含义是"非阻塞的普通通知组、事件 fd 只读"：`0x2` 是 `FAN_NONBLOCK`，x86_64 上 `O_LARGEFILE` 恒为 0，等于没传。
- 三个类别：`FAN_CLASS_NOTIF`(0x0) 只发通知；`FAN_CLASS_CONTENT`(0x4) 额外发权限事件；`FAN_CLASS_PRE_CONTENT`(0x8) 在内容落盘前发事件，只对写路径有意义。
- 类别与权限：`FAN_CLASS_CONTENT`、`FAN_CLASS_PRE_CONTENT`、`FAN_UNLIMITED_QUEUE`(0x10)、`FAN_UNLIMITED_MARKS`(0x20) 都要求 `CAP_SYS_ADMIN`；`FAN_CLASS_NOTIF` 在较新主线对文件属主放宽，别照抄"全都需要 root"的旧结论。
- 报告格式位：`FAN_REPORT_FID`(0x200)、`FAN_REPORT_DIR_FID`(0x400)、`FAN_REPORT_NAME`(0x800)、`FAN_REPORT_TARGET_FID`(0x1000)；`NAME` 依赖 `DIR_FID`，`TARGET_FID` 依赖 `NAME`，缺一个就是 `-EINVAL`。
- 开了 `FAN_REPORT_FID` 就没有事件 fd：`metadata.fd` 恒为 `FAN_NOFD`(-1)，事件靠 `fsid` 加 `file_handle` 定位对象；这一条决定后面所有 fd 生命周期打法是否成立。
- `fanotify_mark(int fd, unsigned int flags, uint64_t mask, int dfd, const char *path)`：`flags` 选 `FAN_MARK_ADD`(0x1)、`FAN_MARK_REMOVE`(0x2)、`FAN_MARK_FLUSH`(0x80)，再或上 `FAN_MARK_MOUNT`(0x10)、`FAN_MARK_FILESYSTEM`(0x100)、`FAN_MARK_ONLYDIR`(0x8)、`FAN_MARK_DONT_FOLLOW`(0x4)。
- `mask` 的通知位：`FAN_ACCESS`(0x1)、`FAN_MODIFY`(0x2)、`FAN_CLOSE_WRITE`(0x8)、`FAN_OPEN`(0x20)、`FAN_CREATE`(0x100)、`FAN_DELETE`(0x200)、`FAN_DELETE_SELF`(0x400)，以及内核回吐的 `FAN_Q_OVERFLOW`(0x4000)。
- `mask` 的权限位：`FAN_OPEN_PERM`(0x10000) 拦 `open`，`FAN_ACCESS_PERM`(0x20000) 拦已打开 fd 的 `read`/`write`，`FAN_OPEN_EXEC_PERM`(0x40000) 专拦 `execve` 路径；三者只有 `CONTENT`/`PRE_CONTENT` 组能发。
- `FAN_MARK_FLUSH` 的 `mask` 必须为 0 且只能单独使用，它清空本组在目标对象上的全部标记，语义上等于批量 `REMOVE`，也是并发面上最容易出事的入口。
- capability 检查落在哪个 userns 是容器题的分水岭：`capable(CAP_SYS_ADMIN)` 只认 init userns，`ns_capable(sb->s_user_ns, ...)` 认挂载所属 userns；在 `unshare -Ur` 里对自建的 tmpfs 打 `FAN_MARK_MOUNT` 能成功，就说明走的是后者。
- `path` 在 `dfd` 为 `AT_FDCWD` 时按进程 cwd 解析，`FAN_MARK_DONT_FOLLOW` 决定是否跟随末段符号链接，这一点与"检查 A、打开 B"的代理绕过直接相关。
- 常见错误码：`EPERM` 能力不足、`EINVAL` 组合非法、`ENOENT` 是 `REMOVE` 找不到 mark、`ENOSPC` 超出 `max_user_marks`、`ENOSYS` 是内核未编 `CONFIG_FANOTIFY`。
- `event_f_flags` 里塞 `O_WRONLY` 时，通知事件带出来的 fd 只能写，`read` 会 `EBADF`；题目常拿这个当"你以为能读其实只能写"的坑。
- inotify 一侧：`inotify_init1(IN_NONBLOCK|IN_CLOEXEC)` 加 `inotify_add_watch(fd, path, IN_*)`，没有类别与权限事件，只有 `IN_ACCESS`/`IN_MODIFY`/`IN_OPEN` 这些位，容量由 `max_user_instances`、`max_user_watches`、`max_queued_events` 三个 sysctl 决定。

### 2. 事件结构

通知事件由"定长元数据 + 若干变长 info 记录"拼成，`read` 一次返回的是若干个这样的拼接体，所有解析都必须按长度字段步进而不是按 `sizeof`。

- `struct fanotify_event_metadata`：`event_len`(0x00, u32)、`vers`(0x04, u8)、`reserved`(0x05, u8)、`metadata_len`(0x06, u16)、`mask`(0x08, u64)、`fd`(0x10, s32)、`pid`(0x14, s32)，`sizeof` 为 0x18。
- `FAN_EVENT_METADATA_LEN` 就是 24，`vers` 固定为 3（`FANOTIFY_METADATA_VERSION`）；`metadata_len` 表示定长头长度，正常就等于 24，它不是整条事件的长度。
- FID 模式下 `fd` 是 `FAN_NOFD`(-1)，`pid` 在 `FAN_REPORT_PIDFD` 下是 `FAN_NOPID`，其余情况填触发进程的 tgid。
- 每条 info 以 `struct fanotify_event_info_header` 开头：`info_type`(u8)、`pad`(u8)、`len`(u16)，`len` 含这 4 字节头，上限 65535。
- `info_type` 常用值：1 = `FAN_EVENT_INFO_TYPE_FID`、2 = `DFID_NAME`、3 = `DFID`、4 = `PIDFD`、5 = `ERROR`；5.17 起重命名事件还会带 `OLD_DFID_NAME`/`NEW_DFID_NAME` 两条。
- `struct fanotify_event_info_fid` 紧跟头部：先 `fsid`（`__kernel_fsid_t`，8 字节），偏移 0x0c 起就是 `file_handle` 的 8 字节头。
- `file_handle` 的布局：`handle_bytes`(u32)、`handle_type`(s32)、`f_handle[]`；`MAX_HANDLE_SZ` 是 128，`handle_type` 常见 1（`FILEID_INO32_GEN`）与 2（`FILEID_INO32_GEN_PARENT`），2 表示 `f_handle` 里还有父目录的 inode 与 generation。
- `FAN_REPORT_DIR_FID|FAN_REPORT_NAME`（即 `DFID_NAME`，0xC00）时，文件名紧跟在 `file_handle` 之后，以 NUL 结尾，名字只含末段、不含路径分隔符。
- 名字长度没有独立字段，只能反推：`name_len = hdr.len - 0x0c - 0x08 - handle_bytes`；凡是自己按 `strlen` 算的解析器，在名字被截断或含非 UTF-8 字节时都会跑偏。
- 对齐规则：info 记录与整条事件都按 4 字节边界补齐（源码里是 `ALIGN()`，5.x 主线的第二个参数为 4），所以 `event_len` 常大于各字段 `sizeof` 之和，按 `sizeof` 递推会在第二条 info 上错位。
- 遍历宏：`FAN_EVENT_NEXT(m, len)` 就是 `(char *)m + m->event_len`，`FAN_EVENT_OK(m, len)` 检查剩余长度不小于 24 且 `event_len` 落在 `[24, len]`；`event_len` 为 0 会让 `FAN_EVENT_NEXT` 原地踏步，这是 fuzz 出来的题最常见的死循环点。
- `read` 一次可以返回多条事件，总长度由返回值给出，遍历时要同时维护"已消费字节"与"剩余字节"两个量，否则最后一条会被越界读。
- 对比 inotify：`struct inotify_event` 是 `wd`(s32, 0x00)、`mask`(u32, 0x04)、`cookie`(u32, 0x08)、`len`(u32, 0x0c) 共 16 字节定长头，`name[len]` 紧随其后且内核会把 `len` 补齐到 NUL 结尾，`len` 与真实 `strlen` 不一致是 inotify 侧的老坑。
- `fanotify_alloc_event` 里算的是 `alloc_len = 元数据长 + info 头 + fsid + file_handle 头 + handle_bytes + name_len`，再按对齐补齐；任何一处用 `u16` 或 `int` 承接这个和，都可能截断成"分配小、复制大"。
- 观察手段：`event_len` 与 `metadata_len` 的关系就是一条最便宜的不变量校验，正常满足 `event_len >= metadata_len + 12 + 8 + handle_bytes`，反了就是被改过。

### 3. 读取边界

`read()` 是唯一把内核事件搬进用户态的入口，长度计算全在这条路上，CTF 里绝大多数"看不到崩溃但能泄露"的题都出在这里。

- 调用路径：`fanotify_read` → 从 `notification_list` 取事件 → 旧版本走 `fill_event_metadata`，新版本拆成 `create_fd` 与 `copy_event_info_to_user` → 最后 `copy_to_user(buf, ..., event_len)`。
- 缓冲长度检查：`count < FAN_EVENT_METADATA_LEN`（24）时直接 `-EINVAL`，此时队列里的第一条事件原样留着，不会丢。
- 单条事件放不下时行为随版本变化：较老主线直接 `-EINVAL` 并把该事件摘链丢弃（事件真的丢了），较新版本允许截断返回；写 PoC 前先用 `strace` 确认目标内核属于哪一种。
- `metadata_len` 与 `event_len` 不一致是核心攻击面：解析器若按 `metadata_len` 找 info，而内核把它写成了 `event_len`，第一条 info 的起点就落到事件中间；反过来按 `event_len` 找，会直接跳过整条记录。
- `copy_to_user` 的长度来自 `event_len`，而 `hdr.len` 只有 16 位：当 `handle_bytes` 接近 64K 或 `name_len` 很大时，`12 + 8 + handle_bytes` 在 `u16` 里回绕，内核按小值分配、按 `hdr.len` 步进复制，就是"小分配、大拷贝"的 slab 越界读。
- 反过来也有"大分配、小拷贝"：`alloc_len` 用 `size_t` 算对，但 `hdr.len` 被截断，用户态按 `hdr.len` 步进时会提前停止，看起来一切正常，实际漏掉了后续 info。
- 用户态防御写法：先把 `p = (char *)m + m->metadata_len`，校验 `p + 4 <= (char *)m + m->event_len`，再读 `hdr.len` 并校验 `hdr.len >= 4 && p + hdr.len <= (char *)m + m->event_len`，三步缺一不可。
- 返回值与事件长度不匹配也是信号：`read` 返回 `n`，但按 `FAN_EVENT_NEXT` 走完累计长度大于 `n`，说明步进宏被喂了错的 `event_len`，此时继续解析就是越界读。
- `FAN_EVENT_NEXT` 本身不校验，`FAN_EVENT_OK` 才校验；把 `FAN_EVENT_OK` 换成 `while (m->event_len)` 一类的写法，`event_len` 为 0 就死循环，为负（被改写）就反向越界。
- `poll` 与 `FAN_NONBLOCK`：非阻塞组在队列空时 `read` 返回 `-EAGAIN`；阻塞组会睡在 `notification_waitq` 上，`FAN_MARK_FLUSH` 或 group 关闭时被唤醒，这条路径是竞态题常用的"唤醒源"。
- `FAN_Q_OVERFLOW`（mask 0x4000）表示队列满丢了事件，`fd` 是 `FAN_NOFD`；它常被当成"确认灌队列成功"的哨兵，也是判断 `max_queued_events` 有没有被调大的直接证据。
- 权限事件的读取不走队列：perm 事件的 metadata 只有 fd 与 mask，用户态拿到后必须 `write` 回响应，`read` 返回时对应进程仍挂在 `access_waitq` 上。
- 与 `close` 的竞态：`read` 拿到事件 fd 之后若立刻 `close` 该 fd，事件对象里的 file 引用被放掉，另一线程正在遍历同一事件时就是 UAF——这是"读到就关"写法的经典坑。
- 观测：`strace -e trace=read -e read=none -x` 把每次 `read` 的返回长度与缓冲内容打出来，配合手写的解析器就能定位是 `metadata_len` 还是 `hdr.len` 先不对。

### 4. 生命周期

fanotify 的对象图只有三层：`fsnotify_group`（一个 fd 一个）、`fsnotify_mark`（一次 mark 一个）、事件对象（每条事件一个）；三层各自有引用计数，错位全部发生在"谁还持有谁"上。

- `struct fsnotify_group` 的 `refcnt` 至少有两个持有者：打开它的 `struct file`（`private_data`）与每个 mark；`fanotify_release` 只减 file 那一份，mark 没清完 group 就不会释放。
- fanotify 私有数据挂在 group 内：通知事件队列 `notification_list` 与 `notification_waitq`，权限事件链表 `access_list` 与 `access_waitq`，以及 `q_len`、`max_queued_events`、`num_marks` 这些计数，都在 `notification_lock`/`mark_mutex` 的保护下。
- `struct fsnotify_mark` 关键字段：`mask`、`refcnt`、`group`、`g_list`（挂在 `group->marks_list`）、`obj_list`（挂在 connector 上）、`connector`（指向 inode/mount/sb 的连接器）、`ignored_mask`、`flags`。
- `struct fanotify_mark` 就是 `fsnotify_mark` 加一个 `fsid`，从专用 cache `fanotify_mark_cache` 分配，带 `SLAB_ACCOUNT`，所以计入 memcg。
- 一个 mark 同时挂在两处：`group->marks_list` 与 `connector->list`；摘一处漏一处，剩下那一半就是被事件路径解引用的悬垂指针。
- `FAN_MARK_REMOVE` 的路径是 `fanotify_remove_mark` → 查表 `fsnotify_find_mark` → `fsnotify_destroy_mark`（持 `group->mark_mutex`）→ `fsnotify_detach_mark` → `free_mark` → `fsnotify_put_mark`。
- `fsnotify_detach_mark` 先把 mark 从 connector 与 `g_list` 上摘掉、`num_marks--`，之后即使还有 in-flight 事件持有指针，也不会再被遍历到；顺序反过来（先 free 再 detach）就是典型的 UAF 入口。
- 真正 `kfree` 发生在 `fsnotify_put_mark` 把 `refcnt` 减到 0 的那一刻，调用 `group->ops->free_mark`；所以在 `REMOVE` 返回时对象未必已经死，还在等 RCU 宽限期或别的持有者，这是判断"能不能喷"的关键。
- `connector` 用 RCU 保护，`fsnotify_destroy_connector` 走 `call_rcu`；宽限期内旧的 connector 仍可被 reader 看到，喷子太早会打在新分配的对象上而不是悬垂对象上。
- `FAN_MARK_FLUSH` 与 `FAN_MARK_REMOVE` 并发时两者都在 `mark_mutex` 下串行，但 flush 遍历用的是 `list_for_each_entry_safe`；补丁把它换成非 safe 版本，就是"遍历中删自己"的教科书 UAF。
- group 关闭时的清理顺序：`fanotify_release` → 唤醒所有 pending 的 perm 事件 → `fanotify_free_group_priv` 遍历 `access_list` 与 `marks_list`；两步顺序反了会 double free，漏了会泄漏。
- perm 事件对象单独存在：`fanotify_alloc_event` 在 `fanotify_is_perm_event(mask)` 为真时从 `fanotify_perm_event_cachep` 分配，其余从 `fanotify_event_cachep` 分配，FID 事件则是 `kzalloc(alloc_len, GFP_KERNEL_ACCOUNT)` 变长分配。
- `destroy_mark` 与 `put_mark` 的引用计数泄漏表现很直观：`/proc/slabinfo` 里 `fanotify_mark` 的 active 只增不减，`rmmod` 不掉的题目先查这里。
- group 与 mark 是单向依赖：mark 持有 group 引用，group 不持有 mark 的强引用，所以"先关 fd 再删 mark"不会立刻释放 group，但"先删 mark 再关 fd"会把释放时机提前。
- 事件对象的 `list_del` 必须在 `free_event` 之前完成；若补丁把 `fsnotify_remove_first_event` 里的摘链挪到 `free_event` 之后，`notification_list` 上就会出现指向已释放对象的节点。

### 5. 权限代理

`FAN_CLASS_CONTENT` 组一旦把 `FAN_OPEN_PERM` 挂到某个路径上，每次 `open` 都会在 `may_open` 之后、返回 fd 之前停下来等用户态裁决，这个"用户态 LSM"就是权限代理题的模型。

- perm 事件的 `metadata.fd` 不是被打开文件的 fd，而是专用于回写响应的 fd；响应结构是 `struct fanotify_response { __s32 fd; __u32 response; }`，共 8 字节。
- 语义只有两个值：`FAN_ALLOW`(0x01) 放行，`FAN_DENY`(0x02) 让原系统调用返回 `-EPERM`；写其他值内核返回 `-EINVAL`。
- 被阻塞的进程睡在 `access_waitq` 上（信号可打断的版本用的是 `wait_event_killable`），只有收到响应、group 关闭或进程被杀才会离开，所以"代理进程卡住"等于"所有 open 卡住"。
- `write` 的长度会被 clamp 到 8 字节：`count` 小于 8 时未覆盖的字段保持初始值 -1，于是 `response` 校验失败返回 `-EINVAL`；分两次写完也不会拼起来。
- 匹配靠 `event->fd`：内核对 `access_list` 逐项比较 fd，找到后置 `event->response` 并唤醒；同一个 fd 第二次写返回 `-ENOENT`。
- 只有 `FAN_CLASS_CONTENT` 与 `FAN_CLASS_PRE_CONTENT` 能收 perm 事件，`FAN_CLASS_NOTIF` 组即使 mask 里带 `FAN_OPEN_PERM` 也收不到，`fanotify_mark` 阶段就会被 `-EINVAL` 挡回。
- 三个权限位的覆盖面不同：`FAN_OPEN_PERM` 只拦"新建 fd"的那次 open，`FAN_ACCESS_PERM` 拦已打开 fd 上的 `read`/`write`/`exec`，`FAN_OPEN_EXEC_PERM` 拦 `execve` 的执行路径。
- 绕过一：`O_PATH`。`do_o_path` 不调用 `fsnotify_open`，所以 `open(path, O_PATH)` 不产生 `FAN_OPEN`/`FAN_OPEN_PERM`，代理看不到；拿到 O_PATH fd 后 `fstat`、`readlink`、`fchmod` 这类只吃 fd 的操作都能用，读写内容仍要重新 open，那一步会被拦。
- 绕过二：`execveat`。用 O_PATH fd 执行时走的是 `FAN_OPEN_EXEC_PERM` 而不是 `FAN_OPEN_PERM`，只挂了 `FAN_OPEN_PERM` 的代理会眼睁睁看着程序被执行。
- 绕过三：`mmap`。`FAN_ACCESS`/`FAN_ACCESS_PERM` 由 `vfs_read`/`vfs_write` 里的 `fsnotify_access` 产生，缺页异常读页不触发；代理若在 open 时校验内容，校验完再改文件内容、然后 `mmap` 读，就是干净的 TOCTOU。
- 绕过四：路径替换。代理对被监视路径做检查，攻击者在检查与真正 open 之间用符号链接、`renameat2(RENAME_EXCHANGE)`、bind mount 换掉目标；`FAN_MARK_DONT_FOLLOW` 只能挡末段链接，挡不住祖先目录被换。
- 只读挂载的绕过思路不同：只读只挡写，`FAN_DENY` 返回的是 `-EPERM` 而不是 `EROFS`，能区分出"是代理拒绝"还是"文件系统拒绝"，这个差异常被用来反推代理的规则表。
- 状态机的坑：perm 事件没有超时，代理进程异常退出时内核在 `fanotify_free_group_priv` 里遍历 `access_list` 统一了断（主线语义是按 `FAN_DENY` 处理），具体行为随版本变化，写利用前必须实测。
- `FAN_ENABLE_AUDIT`(0x40) 让事件带上 audit 上下文（需要 `CAP_AUDIT_WRITE`），perm 决策会进 audit 日志；这既是交叉观测手段，也是"代理做了什么"的取证线索。
- 提权视角：能创建 `FAN_CLASS_CONTENT` 组的用户，实际上掌握了"root 的某次 open 成不成功"的否决权；把 `FAN_DENY` 打在 setuid 程序依赖的配置文件上可让 root 程序走错误分支，配合可写的回退路径就是提权链。
- 另一个方向是把代理当"内容校验员"打：代理只读一次内容就放行，攻击者用 `FAN_MARK_FLUSH` 让它漏掉后续事件，或者灌满 `max_queued_events` 让通知类事件丢失，代理的账本和真实状态就分叉了。

### 6. 利用原语

事件对象、mark、group 三者的释放都带引用计数，凡是"看起来释放了"的地方都要问一句：谁还持有指针，事件路径会不会再走一遍。

- 原语 A：mark 释放后 group 仍持有指针。补丁漏了 `g_list` 的 `list_del`，下一次 `fsnotify()` 遍历 `group->marks_list` 时读到已释放的 `mask`、`connector`，可控性来自同尺寸对象的复用。
- 原语 B：`FAN_MARK_REMOVE` 与正在 dispatch 的事件并发。`fsnotify_iter_next` 在遍历 connector 上的 mark 时若不加 `refcnt`，另一线程的 `REMOVE` 就能把当前节点释放掉，属于经典的"遍历中删自己"。
- 原语 C：`file_handle` 长度越界读。`handle_bytes` 由文件系统填、`name_len` 由 dentry 名决定，任一环用窄类型相加后截断，`copy_to_user` 就会多拷几百字节相邻 slab，泄露 `msg_msg`、`pipe_buffer` 之类的邻居。
- 原语 D：`name_len` 的整数运算。`DFID_NAME` 下 `hdr.len = 0x14 + handle_bytes + name_len`，`hdr.len` 是 `u16`，`handle_bytes` 是 `u32`，把和写回 `u16` 就是回绕，回绕后内核按小值分配、按大值遍历。
- slab 尺寸：FID 事件是 `kzalloc(alloc_len, GFP_KERNEL_ACCOUNT)`，`alloc_len` 随文件名长度线性变化，等于给了攻击者一个"按名字长度选 cache"的调节旋钮，`kmalloc-cg-128`/`256`/`512` 都能精确命中。
- 两个专用 cache：`fanotify_event_cachep`（`sizeof(struct fanotify_event)`）与 `fanotify_perm_event_cachep`（`sizeof(struct fanotify_perm_event)`），都带 `SLAB_ACCOUNT`；对象被释放后若 `notification_list` 还挂着它，`free_event` 会二次释放。
- 原语 E：改 `mark->mask`。把 `FAN_OPEN_PERM` 位补到目标 inode 的 mark 上，等于凭空获得一次"拦截任意 open"的能力，比直接拿任意写更隐蔽。
- 原语 F：改 `mark->connector` 或 `connector->obj`。下一次 `fsnotify()` 会按这个指针找 `inode`/`vfsmount`/`super_block`，把事件投递到攻击者选定的对象上。
- 原语 G：list 头覆盖。`notification_list` 与 `access_list` 都是 `list_head`，UAF 后覆盖 `next`/`prev` 配合一次 `list_del` 就是任意地址写（unlink 写），SMAP 开着也能用。
- 原语 H：group 级劫持。`group->ops` 是只读的全局 `fanotify_fsnotify_ops`，改不了；但 `handle_event`（有的练习题版本把它改名成 `notification_handler`）在调用前会解引用 `group` 与其内部指针，把 `group` 换掉就能把间接调用导向受控地址。
- 收尾：有稳定任意写就直接改 `modprobe_path` 或 `core_pattern`；只有控制流劫持而没有写时，走栈迁移 ROP 到 `commit_creds(prepare_kernel_cred(0))`，注意 SMEP/SMAP 与 KPTI 的组合。
- 判断依据：KASAN 报 `fanotify_event` 说明打通知事件，报 `fanotify_perm_event` 说明打权限事件，报 `kmalloc-cg-*` 说明打的是 FID 变长事件——三种对象的可控字段完全不同，别拿一套喷子硬套。
- 尺度提醒：`fanotify_mark` 本身就在 `mark_mutex` 下，绝大多数竞态窗口只有几微秒；能用"组关闭 + pending perm 事件"这种确定性时序，就不要赌双线程。

## 攻击链与解题流程

### Step 1：判断题目给的是哪条线

**目的**：在写任何 PoC 之前，把"接口/长度/生命周期/代理"四类里锁定一类。
**命令**：`grep -n "fanotify\|fsnotify" <给定补丁>`，再 `dmesg -T | tail -50` 看有没有现成的 KASAN 栈。
**失败分支**：补丁里只有空白改动或版本号，说明考点在运行时行为，转去做 Step 2 的行为测绘，别在 diff 上耗。

### Step 2：测绘目标内核的事件布局

**目的**：拿到 `event_len`、`metadata_len`、`hdr.len` 三者在目标上的真实关系。
**命令**：`gcc -D_GNU_SOURCE -O0 probe.c -o probe && ./probe`，用 `FAN_REPORT_FID|FAN_REPORT_NAME` 建组、对 `/tmp` 挂 `FAN_OPEN`，逐字节 hexdump 事件。
**失败分支**：`fanotify_init` 直接 `EPERM`，说明 `CONTENT` 类要 capability，降级到 `FAN_CLASS_NOTIF` 重新测，或换 `unshare -Ur` 加自建 tmpfs。

### Step 3：把长度问题做成可观测的泄露

**目的**：验证 `alloc_len` 与 `copy_to_user` 的长度是否可以被截断或放大。
**命令**：把缓冲设为 24、32、64 三档各读一次，比较返回值与首条 `event_len`，再用 `KASAN` 或 `slabinfo` 的 active 变化确认有没有分配小、复制大。
**失败分支**：三档行为一致且无告警，说明长度计算是干净的，转去打 Step 4 的 mark 生命周期。

### Step 4：构造 mark/group 的悬垂窗口

**目的**：让一个 mark 在被释放后仍被事件路径引用，或者让 group 在 mark 清空前释放。
**命令**：双线程，一线 `fanotify_mark(FAN_MARK_ADD)` 与 `FAN_MARK_FLUSH` 交替，另一线持续 `open` 触发事件；用 `slabinfo` 采样 `fanotify_mark` 的 active 与 `dmesg` 的 KASAN 栈。
**失败分支**：窗口太窄打不中，改用"组关闭 + pending perm 事件"：先让 root 进程的 open 卡在 perm 事件上，主线程 `close` 组 fd，内核在清理 pending 事件时释放对象，确定性高得多。

### Step 5：从原语到 root

**目的**：把可控字段换成稳定的写或控制流。
**命令**：有任意写就 `echo /tmp/x > /proc/sys/kernel/modprobe_path` 后触发未知二进制；只有控制流就 ROP 到 `commit_creds(prepare_kernel_cred(0))`，最后 `cat /flag` 验证。
**失败分支**：SMAP/SMEP 挡住用户页时改走核内 fake 结构（`f_op`、`seq_operations`）；KASLR 没泄露就先补一条 `file_handle` 越界读做基址泄露。

## 常见变体与绕过

- **只有 inotify 没有 fanotify**：完整走 `fsnotify` 的 `copy_event_to_user`，但事件只有 `wd`/`len`，机制差异在 `len` 与 `name` 的边界；判据是 `/proc/slabinfo` 里有 `inotify_inode_mark` 而没有 `fanotify_*`。
- **补丁只在 `fanotify_read`**：说明长度计算被动手脚，直接按 Step 3 打 `metadata_len`/`hdr.len` 的不一致；判据是补丁 hunk 落在 `fanotify_read` 或 `copy_event_to_user`。
- **补丁只在 mark 生命周期**：打 `REMOVE`/`FLUSH`/组关闭三路并发；判据是 hunk 落在 `fsnotify_detach_mark`、`fanotify_destroy_marks`、`fsnotify_put_mark`。
- **`FAN_REPORT_FID` 被关掉**：没有变长 info，攻击面转为事件 fd 的泄漏与 `close` 竞态；判据是 `metadata.fd >= 0` 且事件长度恒为 24。
- **`SLAB_FREELIST_RANDOM` 与 `CONFIG_MEMCG_KMEM` 全开**：专用 cache 不能跨，必须整页跨 cache 或改打 `kmalloc-cg-*` 的 FID 事件；判据是 `slabinfo` 里出现 `kmalloc-cg-*` 与 `fanotify_event` 并存。
- **seccomp 只放行 read/write/close**：只能建 `FAN_CLASS_NOTIF` 组做纯监控，打不了 perm 语义，转 `event_len` 解析面；判据是 `fanotify_mark` 之后没有任何 perm 事件返回。
- **容器内没有 `CAP_SYS_ADMIN`**：新内核对 `FAN_CLASS_NOTIF` 加 inode mark 放宽到属主，先用它把组建起来；判据是 `unshare -Ur` 后 `fanotify_mark` 对自建 tmpfs 成功。
- **监控守护进程型题目**：不要碰内存破坏，直接打 `O_PATH`、`execveat`、`mmap`、路径替换四个语义口子；判据是 `ps` 里有个长期持有 fanotify fd 的进程且题目要求拿到被保护文件。

## 工具与脚本模板

先建立"看得见"的观测，再动喷子；每条输出都存盘，竞态题的第二次复现基本靠对比第一次的 slab 计数。下面按"观测—复现—编译调试"三组给可执行入口。

- 观测
    - `cat /proc/sys/fs/fanotify/max_queued_events`：确认队列上限（通常 16384），判断能否靠灌队列丢通知事件
    - `grep -E "fanotify_(perm_)?event|fanotify_mark" /proc/slabinfo`：看 active/total 差，判断事件或 mark 是否泄漏
    - `strace -f -e trace=fanotify_init,fanotify_mark,read,write,close -x ./poc`：把 fd 与 mask 落成可读日志，先看序再看数
    - `cat /proc/sys/fs/inotify/max_queued_events`：inotify 侧对照，确认是否被调大以及 `IN_Q_OVERFLOW` 能否被触发
    - KASAN 读法：先读 `BUG: KASAN: ... in <函数>` 定位命中的对象类型，再读 `Allocated by` 与 `Freed by` 两段栈确定分配点与释放点
- 复现
    - `unshare -Ur`：在新 userns 里测 capability 边界，同时换一份新的 `user_struct` 重置 marks 计数
    - `auditctl -w <path> -p rwa`：与 fanotify 交叉观察，区分事件到底由哪个机制产生
    - `inotifywait -m -r <dir>`：对照基准，确认"没有 fanotify 也能看到"的事件不该当成漏洞
- 编译与调试
    - `gcc -D_GNU_SOURCE -O0 -g poc.c -o poc`：不定义 `_GNU_SOURCE` 原型就不暴露，隐式声明容易把 64 位参数截断
    - `pahole -C fanotify_event vmlinux` 与 `pahole -C fsnotify_mark vmlinux`：拿真实偏移，别背本文的常量
    - `dmesg -T | grep -i "fanotify\|WARNING"`：内核的 WARNING 往往直接给出 `event_len` 计算所在的函数名

下面这段是解析事件最小的骨架，重点在"先校验 `metadata_len` 与 `hdr.len` 再步进"，别省这两步：

```c
char buf[4096];
ssize_t n;
while ((n = read(gfd, buf, sizeof buf)) > 0) {
    struct fanotify_event_metadata *m = (void *)buf;
    char *end = buf + n;
    for (; FAN_EVENT_OK(m, (char *)end - (char *)m); m = FAN_EVENT_NEXT(m, (char *)end - (char *)m)) {
        /* 1. vers==3 且 metadata_len>=24  2. 每条 info 的 hdr.len 不越过 m+event_len */
        if (m->fd >= 0) close(m->fd);
    }
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `read` 返回 `-EINVAL` | 缓冲小于 24，或小于当前单条 `event_len` | 缓冲至少 4096 起，并按 `FAN_EVENT_OK` 逐条消费 |
| `metadata.fd == -1` | 用了 `FAN_REPORT_FID`，内核以 `FAN_NOFD` 代替 fd | 不要 `close(-1)`，改用 info 里的 `fsid` 与 `file_handle` 定位文件 |
| `fanotify_mark` 返回 `EPERM` | `CAP_SYS_ADMIN` 不在挂载所属 userns 里，或类别需要能力 | 降级到 `FAN_CLASS_NOTIF` 加 inode mark，或在目标 userns/自建挂载上打 |
| `FAN_REPORT_NAME` 被 `-EINVAL` 拒绝 | 少了 `FAN_REPORT_DIR_FID`，`NAME` 依赖 `DIR_FID` | flags 用 `DFID_NAME`(0xC00) 组合，`TARGET_FID` 再叠 0x1000 |
| 事件里定位不到 info | 按 `sizeof` 或 `metadata_len` 递推，忽略了 4 字节对齐与 `hdr.len` 补齐 | 统一从 `m + m->metadata_len` 起，再按每条 `hdr.len` 前进 |
| 竞态稳定复现不了 UAF | `REMOVE` 返回时对象仍在 RCU 宽限期或别的引用持有期 | 改用组关闭清理 pending perm 事件的确定性时序，并用 `slabinfo` 确认已 free |

验证要点：

- 验证：先用 `pahole -C fanotify_event_metadata` 核对 24 字节与 `fd` 偏移 0x10，本文所有偏移结论都以此为准。
- 验证：写一个只 `open` 不读的进程，确认 `FAN_OPEN_PERM` 能拦出 `-EPERM`；再换 `execveat(O_PATH fd)`，只有 `FAN_OPEN_EXEC_PERM` 被触发，说明代理口子成立。
- 验证：在 `mark`/`remove` 循环里采 `/proc/slabinfo`，active 回不到基线就是漏了 `fsnotify_put_mark` 或 `free_event`。
- 验证：把 `read` 缓冲故意设成 24、25、31 各一次，记录返回值差异，确认目标内核的"缓冲不足"到底是 `EINVAL` 丢弃还是截断。
- 验证：`dmesg` 里的 `fanotify` WARNING 会带函数名与长度值，先读它再写喷子，比盲试快一个数量级。

## 进阶方向

- `fsnotify` 重构后的共享路径：6.x 把事件拷贝收敛到公共函数，哪些边界校验被共享、哪些仍各写各的，是找新面的第一站。
- `FAN_REPORT_TARGET_FID`（5.17）下的重命名事件带两条 FID，第二条 info 的偏移与对齐规则是全新的整数面。
- `FAN_FS_ERROR`（5.16）的错误事件信息里 `error_count`/`error_type` 的用户可控程度，以及它与 `FAN_Q_OVERFLOW` 的区别。
- `FAN_MARK_IGNORE` 与 `FAN_MARK_IGNORED_MASK` 的忽略语义：被忽略的事件还会不会占队列、会不会影响 `q_len` 的计数。
- 用 `userfaultfd` 把 `read` 卡在 `copy_to_user` 里，把 perm 事件的响应窗口从微秒拉到可调度级别。
- userns 里能否创建 `FAN_CLASS_CONTENT` 组的判定函数差异（`capable` 与 `ns_capable(sb->s_user_ns)`），决定容器题的可行路线。
- mount mark 与 `open_tree`/`move_mount` 的关系：标记跟 `super_block` 走还是跟 `vfsmount` 走，直接决定 bind mount 能不能绕过。
- fanotify 作为"用户态 LSM"与 Landlock、SELinux 的组合：两层规则出现冲突时以谁为准，是语义绕过题的富矿。

## 参考来源

1. fanotify(7)、fanotify_init(2)、fanotify_mark(2)：类别、报告格式位与错误码的定义
2. inotify(7)、inotify_init1(2)、inotify_add_watch(2)：`inotify_event` 布局与三个 sysctl 上限
3. Linux 内核 fsnotify 文档：事件与通知组的分层、mark 的挂载点语义
4. file_handle 结构说明与 exportfs 接口：`handle_bytes`、`handle_type` 与 `MAX_HANDLE_SZ` 的约束
5. 内核源码 fs/notify/fanotify、fs/notify/mark.c 与 include/linux/fsnotify_backend.h：引用计数与释放顺序的权威实现
