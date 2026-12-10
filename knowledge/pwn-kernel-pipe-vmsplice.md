---
title: "CTF Pwn - vmsplice 与管道：用户页固定与脏页写回面"
categories: ["pwn"]
topics:
  - "vmsplice 的 SPLICE_F_GIFT 与 get_user_pages 语义"
  - "pipe_buffer 结构与页引用计数生命周期"
  - "splice 到文件时的页缓存复用与写回时序"
  - "MSG_SPLICE_PAGES 与 sendfile 的现代路径"
  - "页 cache 页被用户态持有的攻击面与 pinned page 泄漏观测（Dirty Pipe 仅作对照）"
signals:
  - "内核能 splice/vmsplice 且 /proc/sys/fs/pipe-max-size 可写"
  - "目标二进制有 splice、vmsplice、tee 调用链"
  - "page cache 与管道交互出现异常 dirty 页或数据回写"
  - "内核 5.15–6.12 且 /proc/kallsyms 可见 splice_to_pipe、iter_file_splice_write、splice_to_socket"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - vmsplice 与管道：用户页固定与脏页写回面

> **适用版本**：Linux 5.15–6.12；`vmsplice_to_pipe()`、`iter_file_splice_write()`、`splice_to_socket()` 结构稳定，`pipe_buffer` 布局与 `pipe-max-size` 默认值以目标内核源码为准
> **最后更新**：2026-12-10
> **覆盖**：vmsplice 的 GUP 语义与 GIFT 契约、pipe_buffer 字段与引用计数、splice 到文件的拷贝与回写、MSG_SPLICE_PAGES 与 sendfile、页持有攻击面、pin 泄漏观测
> **参考**：Linux 源码 `fs/splice.c`、`fs/pipe.c`、`include/linux/pipe_fs_i.h`、man 2 `vmsplice`/`splice`/`sendfile`

**本文边界**：只讨论"用户页被管道固定、页缓存页被管道持有、写回时序"三条线；`pipe_buffer` 自身的堆破坏与通用内核堆利用不在范围内，所有版本结论都要拿目标内核源码复核。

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

**信号：目标在管道写端调用 vmsplice**
`strace -f -e trace=pipe2,vmsplice,splice,tee,sendfile` 看到 `vmsplice(fd, iov, n, SPLICE_F_GIFT)` 且 fd 来自 `pipe2()` 的 `p[1]`。只有写端可能把用户页塞进管道，读端的 vmsplice 只是拷贝回用户缓冲区。

**信号：iov 指向可写映射且长度跨页**
反汇编里 iov 的 base 来自 `mmap`/`malloc`，len 由输入决定，既没有按 `PAGE_SIZE` 对齐也没有限长。跨页 iov 会被拆成多个 `pipe_buffer`，`offset` 取页内偏移，`len` 可能只有 1 字节。

**信号：管道容量被显式放大**
程序调用 `fcntl(fd, F_SETPIPE_SZ, n)`，或 `/proc/sys/fs/pipe-max-size` 被改大。默认只有 16 个槽（4 KiB 页下 64 KiB），`iter_to_pipe()` 一批最多抓 16 页，容量决定一次能固定多少页。

**信号：splice 的 out 是普通文件**
`iter_file_splice_write()` 被调用，说明数据要进目标文件的页缓存。此时要问的是"进去的是拷贝还是用户页本身"，答案决定后续能否靠用户映射改文件。

**信号：sendfile/splice 的 out 是 socket**
`sendfile(out_sock, in_file, ...)` 或 `splice(pipe, NULL, sock, NULL, n, 0)`，内核给 `sock_sendmsg()` 打上 `MSG_SPLICE_PAGES`，页随 skb 走，生命周期交给网络栈。

**判读顺序**
先看有没有 vmsplice（用户页入管道），再看 splice 的去向（文件还是 socket），最后看页有没有用户映射别名。三者同时出现时，优先找"页被管道持有后仍可被用户态改写"的违约路径。

## 核心知识点

### 1. vmsplice：方向、批大小与 GIFT 契约

- `vmsplice(int fd, const struct iovec *iov, unsigned long nr_segs, unsigned int flags)` 先按 fd 的 `f_mode` 分流：`FMODE_WRITE` 走 `vmsplice_to_pipe()`（ITER_SOURCE，用户页直接入管道），`FMODE_READ` 走 `vmsplice_to_user()`（ITER_DEST，`pipe_to_user()` 里只有 `copy_page_to_iter()`），两者都不满足返回 `-EBADF`；`flags & ~SPLICE_F_ALL` 返回 `-EINVAL`。
- 标志位全表：`SPLICE_F_MOVE 0x01`、`SPLICE_F_NONBLOCK 0x02`、`SPLICE_F_MORE 0x04`、`SPLICE_F_GIFT 0x08`，内核用 `SPLICE_F_ALL 0x0F` 做越界校验；只有 GIFT 会落成 `PIPE_BUF_FLAG_GIFT 0x04` 存进 buffer。
- 页从哪来：`iter_to_pipe()` 调 `iov_iter_get_pages2(from, pages, ~0UL, 16, &start)`，每批最多 16 页，底层是 `get_user_pages_fast()` 的 `FOLL_GET` 路径，而不是 `pin_user_pages()` 的 `FOLL_PIN`；所以释放侧是 `put_page()`，`/proc/<pid>/status` 的 `VmPin` 不会变化。
- 每个 iov 段按页切开：`buf->page` 取页指针，`buf->offset = start`（首段的页内偏移），`buf->len = min(left, PAGE_SIZE - start)`，`buf->ops = &user_page_pipe_buf_ops`；`nr_segs` 再大也不是一段一个 buffer，而是按页一个。
- GIFT 是契约不是开关：调用者承诺这些页交出去后不再读写、不再释放。内核因此允许 `user_page_pipe_buf_try_steal()` 在页只被管道引用时把它偷进页缓存；`buf->flags` 没有 GIFT 时该函数第一行就 `return false`。
- 部分成功是常态：管道满（`add_to_pipe()` 返回 `-EAGAIN`）或读端全关（`-EPIPE`）时，`iter_to_pipe()` 停止并把已入管道的字节数返回，同时 `iov_iter_revert()` 回退未消费的 iov、`put_page()` 释放多取的页。
- 未映射页给 `-EFAULT`（来自 `get_user_pages_fast()`），但已经成功的部分不回滚，返回值是正数——这是"以为 vmsplice 失败，其实进了几页"的经典来源，判定必须看返回值而不是只看 errno。
- 对齐与偏移：`offset != 0` 只会出现在首段，后续页 `offset = 0`；想精确控制从页内第几字节开始，把用户缓冲区的起始地址放到页中间即可，`len` 会自动截到页尾。
- 读端方向没有页技巧：`vmsplice_to_user()` 逐 buffer 把字节拷进用户 iov，语义等价于一次 `read()`，不要把它当成"把管道页映射回用户态"。
- `SPLICE_F_NONBLOCK` 只影响可能睡眠的等待，不改变页固定语义；在非阻塞管道上 `add_to_pipe()` 仍然可能直接给 `-EAGAIN`。

```c
/* 写端：用户页入管道，flags 决定要不要把页交出去 */
n = vmsplice(p[1], iov, 1, SPLICE_F_GIFT);
/* 读端：只是把管道里的字节拷回用户缓冲区，没有页共享 */
n = vmsplice(p[0], iov, 1, 0);
```

### 2. pipe_buffer：字段、ops 表与引用计数

```c
struct pipe_buffer {
    struct page *page;      /* 指向的物理页 */
    unsigned int offset;    /* 页内起始偏移，offset + len 不超过 PAGE_SIZE */
    unsigned int len;       /* 有效长度 */
    const struct pipe_buf_operations *ops;  /* release/get/try_steal */
    unsigned int flags;     /* GIFT 0x04、CAN_MERGE 0x10 ... */
    unsigned long private;  /* 仅 packet_pipe_buf_ops 等实现使用 */
};
```

- `flags` 位图：`PIPE_BUF_FLAG_LRU 0x01`、`ATOMIC 0x02`、`GIFT 0x04`、`PACKET 0x08`、`CAN_MERGE 0x10`、`WHOLE 0x20`，开 `CONFIG_WATCH_QUEUE` 时还有 `LOSS 0x40`。
- `ops` 决定生命周期：`user_page_pipe_buf_ops` 是 `release = page_cache_pipe_buf_release`、`get = generic_pipe_buf_get`、`try_steal = user_page_pipe_buf_try_steal`；只读文件页用 `page_cache_pipe_buf_ops`，`copy_splice_read()` 分配的新页用 `default_pipe_buf_ops`。
- 引用计数规则：GUP 取页 +1，`pipe_buf_get()`（tee 与部分 splice 复制）再 +1，`pipe_buf_release()` -1，管道销毁时逐槽 release；计数归零前页不会被回收，也不会被换出。
- `pipe_buf_release()` 先写 `buf->ops = NULL` 再调 `ops->release`，所以第二次对同一槽 release 会踩空指针；模块里"清 buffer 但忘了置 ops"是稳定崩点。
- 跨管道复制会改写 flags：`tee()` 与部分 splice 拿到新 buffer 后执行 `obuf->flags &= ~PIPE_BUF_FLAG_GIFT` 与 `obuf->flags &= ~PIPE_BUF_FLAG_CAN_MERGE`，防止第二个管道再把页偷一次；整槽转移则是 `*obuf = *ibuf; ibuf->ops = NULL`。
- 槽复用与端计数：`pipe_inode_info` 的 `head`/`tail` 是单调递增的槽索引，`max_usage` 是上限、`ring_size` 是真实槽数（`F_SETPIPE_SZ` 改后者）；`PIPE_DEF_BUFFERS 16`、`pipe_max_size 1048576`，按 `PAGE_SIZE` 换算才是字节容量；`readers` 归零后 `add_to_pipe()` 给 `-EPIPE`，`writers` 归零后读返回 0。

### 3. splice 到文件：bvec 拷贝与回写时序

- `splice(pipe_rd, NULL, fd, &off, len, flags)` 进 `do_splice()`：in 要 `FMODE_READ`、out 要 `FMODE_WRITE`，否则 `-EBADF`；out 带 `O_APPEND` 返回 `-EINVAL`；pipe 到 pipe 时任一偏移指针非空返回 `-ESPIPE`，同一管道自拼返回 `-EINVAL`。
- 普通文件的 `.splice_write` 是 `iter_file_splice_write()`：按 `pipe->max_usage` 分配 `bio_vec` 数组，逐槽 `pipe_buf_confirm()` 后 `bvec_set_page(&array[n], buf->page, this_len, buf->offset)`，再 `iov_iter_bvec()` + `vfs_iter_write(out, &from, &sd.pos, 0)`。
- 关键判读：v6.6 与 v6.12 的文件写路径里只有 confirm 与 bvec 组装，看不到 `try_steal` 调用，数据是**拷贝**进页缓存，用户页不会变成文件页；只有老内核或厂商回移的 steal 路径才会出现"用户页直接成为页缓存页"。
- `pipe_buf_confirm()` 对 `user_page_pipe_buf_ops` 是空操作（没有 `->confirm` 直接返回 0），对 `page_cache_pipe_buf_ops` 才等页 `uptodate`，失败给 `-ENODATA` 或 `-EIO`。
- 反过来，file → pipe 才是挂页缓存页：`filemap_splice_read()` 用 `page_cache_pipe_buf_ops`，此时槽里的 `page` 就是文件页，引用计数比常态多 1。
- `O_DIRECT` 或 DAX 文件走 `vfs_splice_read()` → `copy_splice_read()`，分配匿名页（`default_pipe_buf_ops`），与页缓存没有别名关系，照搬 exploit 会在这里翻车。
- 写回时序：脏页由 `dirty_writeback_centisecs`（默认 500，即 5 s）周期性唤醒回写线程，`dirty_expire_centisecs`（默认 3000，即 30 s）后才算过期；`fsync()`、`sync_file_range()` 可显式触发，`/proc/sys/vm/dirty_ratio` 控制节流。
- 可见性：同一 inode 的 `read()` 走页缓存，写入后立刻能读到新内容，但磁盘上可能还是旧数据；`i_size` 之外的尾部字节在回写时可能被丢掉。
- "复用"的准确含义：页缓存页会被后续 splice 再次挂进管道（引用计数 +1），而不是被用户页替换；判断复用要看 `page` 指针是否相同，不是看内容相同。
- 落盘判据：`sync` 后重新 `read` 只能证明页缓存内容，证明落盘要读块设备或换个挂载点再看，或者干脆用 `fsync` 的返回值。

```c
bvec_set_page(&array[n], buf->page, this_len, buf->offset);
iov_iter_bvec(&from, ITER_SOURCE, array, n, total);
ret = vfs_iter_write(out, &from, &sd.pos, 0);
```

### 4. MSG_SPLICE_PAGES 与 sendfile 的零拷贝路径

`MSG_SPLICE_PAGES` 是内核内部标志，理解它的关键不是能不能设，而是谁在什么时候替用户设。

- `splice(pipe_rd, NULL, sock, NULL, len, 0)` 走 `splice_to_socket()`：`struct bio_vec bvec[16]` 装页，`msg.msg_flags = MSG_SPLICE_PAGES`（还有剩余就加 `MSG_MORE`），然后 `sock_sendmsg()`；页引用在 skb 里延续，由网络栈归还。
- `MSG_SPLICE_PAGES` 的值是 `0x8000000`，被列进 `MSG_INTERNAL_SENDMSG_FLAGS`（连同 `MSG_SENDPAGE_NOPOLICY`、`MSG_SENDPAGE_DECRYPTED`），`sendmsg`/`sendmmsg` 入口会先清掉这些位，所以用户态自己传不生效，只能由内核路径设置。
- `MSG_ZEROCOPY 0x4000000` 是另一条路：用户页直接进 skb，靠 `SO_ZEROCOPY` 与 error queue 的 completion 归还，语义与 `MSG_SPLICE_PAGES` 不同，别混用。
- 分片上限：一个 skb 的 frags 受 `MAX_SKB_FRAGS` 限制（x86_64 4 KiB 页通常 17），超过就拆多个 skb，`splice_to_socket()` 的 16 个 bvec 刚好一批。
- 每页长度按 `min(len, PAGE_SIZE - buf->offset)` 切，`offset` 非零的槽在 socket 侧表现为不完整页，抓包会看到分片边界与页边界不对齐。
- `sendfile(out, in, &off, count)` 不是独立实现：`do_sendfile()` 拿 `current->splice_pipe` 私有管道，把 in 的数据 splice 进管道再 splice 到 out，等于串起两条路径。
- 两个硬条件：in 必须有 `FMODE_LSEEK`（否则 `-EINVAL`），out 不能带 `O_APPEND`（`do_splice_direct()` 检查）；socket 有 `.splice_write = splice_to_socket`，没有 `.splice_read` 时回落到 `copy_splice_read()`。
- 零拷贝不等于不可改：页还在用户映射里时对端看到的内容可能随后被改写（TOCTOU），用 GIFT 交出页的代码尤其要注意；`MSG_SPLICE_PAGES` 只保证不复制，不保证内容冻结。
- `sendfile` 到普通文件仍是 `iter_file_splice_write()` 的拷贝路径，只有 file → socket 才是真正的零拷贝；中间管道容量不足时 `sendfile` 会分多次循环。
- `tee()` 只能接两个管道 fd，想"转发到 socket"必须再走一次 splice，多一层就多一次页引用。
- `sock_splice_read()` 在 socket 未实现 `ops->splice_read` 时回落 `copy_splice_read()`，所以 socket → 管道多数是拷贝，别指望从 socket 侧拿到页缓存页。
- `splice_write` 只挂在 `socket_file_ops` 上，普通文件描述符没有这条路径，把两者混淆会直接收到 `-EINVAL`。
- `sendfile()` 的 `count` 受管道容量与 socket `sndbuf` 双重约束，返回值可能小于请求，循环里要处理短写。
- 零拷贝优化的是吞吐不是延迟，小包场景与 `read()` + `write()` 差别很小，别为它改整体架构。

### 5. 用户态持有页缓存页的攻击面

先分清页在谁手里：管道、skb、还是页缓存本身；持有者不同，能改的时机和判据完全不同。

- 面一：只读打开文件再 `splice()` 到管道，管道持有页缓存页；此后槽里的 `page` 与文件页同物理页，`_refcount` 比常态多 1，`truncate` 与回收都要等管道放手。
- 面二：`vmsplice()` 带 GIFT 把用户页交进管道，若不经过 steal，用户页永远只是用户页；此时改用户映射会让管道内容跟着变，但页缓存不动。
- 面三：页缓存页与用户映射共享时，用户写直接改文件内容，直到回写覆盖或 `truncate` 丢掉；这是"改文件不需要写权限"的物理基础（Dirty Pipe 是这一条的一个实例，本文不复述其 flags 细节）。
- GUP 只加引用，不改映射权限：页被固定后用户仍可 `mprotect()`、`mremap()`、`fork()`；`fork` 后子进程写会触发 COW，父进程固定的是旧页，别指望子进程能改到管道里的页。
- 别名验证：`mmap` 一页写标记 → `vmsplice` 进管道 → 改用户映射 → 从管道读回比对；再换 `splice` 到文件、改映射、重新 `read` 文件，内容跟着变才说明共享。
- 页表层证据：`/proc/self/pagemap` 每项 8 字节，bit 63 是 present、低 55 位是 pfn，非 root 读出来全零；pfn 相同是别名最直接的证据。
- FUSE 与 overlayfs 要小心：`copy_splice_read()` 或下层只读页会让别名不成立，先 `stat -f` 看文件系统类型再决定赌不赌。
- 可执行面：页缓存内容被 `execve` 或动态链接器读走时，改页缓存等价于改代码；前提仍是先拿到写页缓存的原语。
- 只读 fd 够不够：`splice()` 要求 `FMODE_READ`，与 `read()` 同级，不是权限绕过；能开 fd 才谈得上后续。
- 回收压力：被固定的页不可回收，内存紧张时先 OOM 而不是换出，这是观测泄漏的辅助信号。
- `pagemap` 的 pfn 只对 `CAP_SYS_ADMIN` 开放，容器里通常拿不到，行为判据比读 pfn 可靠。
- 页被固定期间 `madvise(MADV_DONTNEED)` 不会真的回收，`clear_refs` 清的是访问位，都不动 `_refcount`。
- 把栈页交进管道时，栈增长可能让同一虚拟页对应不同物理页，别名验证要在固定之后立刻做。
- `fork()` 后父子共享同一物理页直到写时复制，父进程固定住的是写前的页，子进程的修改不会回流到管道。

### 6. 页固定失败与 pinned page 泄漏的观测

- 失败码：未映射或无权限给 `-EFAULT`；`VM_IO`/`VM_PFNMAP` 映射（设备内存）默认也是 `-EFAULT`，要 `FOLL_FORCE` 才取得到；`RLIMIT_MEMLOCK` 只约束 `FOLL_LONGTERM`，vmsplice 不受它限制。
- 部分固定：`iov_iter_get_pages2()` 只返回本次成功的页数，`iter_to_pipe()` 把失败当终止条件，返回值是正数时 errno 没有意义。
- 泄漏形态一：模块覆盖 `pipe_buffer` 却丢掉 `ops`，`release` 永远不跑，页引用计数只增不减，`free_pipe_info()` 也救不回来。
- 泄漏形态二：`ops` 被置 NULL 后再次 `pipe_buf_release()`，崩在空指针；崩溃栈里出现 `pipe_buf_release` 通常说明二次释放而不是泄漏。
- 观测一：`crash` 里 `page <pfn>` 看 `_refcount`，`pipe <addr>` 打印 `head`/`tail`/`ring_size` 与每个槽的 `page`、`offset`、`len`、`flags`。
- 观测二：`bpftrace` 对 `get_user_pages_fast` 与 `__put_page` 各自计数，差值持续为正且不回落就是泄漏；`put_page()` 是内联的，探针要打在 `__put_page` 或 `release_pages` 上。
- 观测三：判据用 `MemFree`/`MemAvailable` 前后差值加页是否可回收，别用 `VmPin`（只记 `FOLL_LONGTERM`），也别用 `/proc/kpagecount`（那是 mapcount 不是 `_refcount`）。
- 观测四：`page_owner`（`CONFIG_PAGE_OWNER`）能给分配栈，只能说明页从哪来，说明不了谁还持有。
- 自证：同一页固定前后各读一次 `/proc/self/pagemap` 的 pfn，配合 `crash` 的 `_refcount` 差值，能区分"没固定"与"固定了没释放"。
- 复现脚本要留好关闭路径：正常 close 全部 fd 后计数应回到基线，回不去就是泄漏，先把 `ops` 与 `pipe_buffer` 的写入点找出来。

```bash
bpftrace -e 'kprobe:get_user_pages_fast { @get = count(); }
             kprobe:__put_page { @put = count(); }'
```

## 攻击链与解题流程

先固定路线，再验证别名，最后才谈写回；每一步都把返回值记进笔记，部分成功是常态。

### Step 1：确认内核版本与可用符号

**目的**：判定 vmsplice/splice 走拷贝路径还是 steal 路径，并确认管道容量上限。
**命令**：`uname -r`；`cat /proc/sys/fs/pipe-max-size`；`grep -E ' (iter_to_pipe|splice_to_pipe|iter_file_splice_write|splice_to_socket)$' /proc/kallsyms`
**失败分支**：`kptr_restrict=2` 时 kallsyms 全零，改用 `/boot/System.map-$(uname -r)` 或题目给的 `vmlinux`；符号缺失说明路径被裁剪或回移，按拷贝路径处理。

### Step 2：定位调用链与数据流

**目的**：确认哪一端是管道写端、iov 来自哪里、splice 的 out 是文件还是 socket。
**命令**：`strace -f -e trace=pipe2,vmsplice,splice,tee,sendfile ./challenge 2>&1 | head -60`；`objdump -d ./challenge | grep -B6 -A8 'call.*vmsplice'`
**失败分支**：静态链接或去符号，用 gdb 在 `syscall` 处断，看 `rax=278`（x86_64 的 vmsplice）；只看到 `write` 说明走拷贝路径，转 Step 5 的观测。

### Step 3：量出管道容量与单次可固定页数

**目的**：算清一次能固定多少页，避免"以为全固定了，其实只进了 16 页"。
**命令**：`python3 -c "import fcntl,os;r,w=os.pipe();print(fcntl.fcntl(w,1032));fcntl.fcntl(w,1031,1<<20);print(fcntl.fcntl(w,1032))"`
**失败分支**：`OSError: [Errno 1] EPERM` 表示超过 `pipe-max-size` 且无 `CAP_SYS_RESOURCE`；`EINVAL` 表示长度非法或非页对齐；改 sysctl 扩上限需要 root。

### Step 4：构造页别名并验证共享

**目的**：确认用户映射与管道里的页是同一物理页，同一页才会出现"改用户内存、管道或文件跟着变"。
**命令**：`mmap` 一页写标记 → `vmsplice(p[1], &iov, 1, SPLICE_F_GIFT)` → 改用户映射 → 从 `p[0]` 读回比对；再用 `/proc/self/pagemap` 对比 pfn。
**失败分支**：读回仍是旧内容，说明走的是拷贝（GIFT 未置位或 `copy_splice_read()` 路径）；pagemap 全零说明缺 `CAP_SYS_ADMIN`，改用行为判据。

### Step 5：写回时序与释放核对

**目的**：判断脏页何时落盘、内容是否还会变，并确认页引用是否释放。
**命令**：`sync` 后重新 `read` 文件；`echo 3 > /proc/sys/vm/drop_caches`（需 root）；关闭管道 fd 后对比 `/proc/meminfo` 的 `MemFree`。
**失败分支**：读回变了但磁盘没变，说明还在 dirty 窗口（默认 5 s 唤醒、30 s 过期）；关 fd 后内存不降说明 `release` 没跑，回第 6 节查 `ops` 与 `_refcount`。

## 常见变体与绕过

下面这些分叉决定还要不要继续走页别名路线，逐条对照特征再选应对。

- **只给 vmsplice 不给 splice**：页只在管道里，拿不到页缓存别名 → 判据换成"改用户页后管道内容是否变"，用读端确认，不要去找文件。
- **tee 复制到第二个管道**：`obuf->flags` 被清掉 GIFT 与 CAN_MERGE，二次偷页不成立 → 别指望链式 tee 放大攻击面，它只增加引用计数。
- **splice 的 out 是 socket**：`MSG_SPLICE_PAGES` 把页挂进 skb，回收由网络栈决定 → 观测点换成 `sock_sendmsg()` 与 `MAX_SKB_FRAGS`，别再用页缓存那套判据。
- **O_DIRECT 或 DAX**：`copy_splice_read()` 分配匿名页 → 别名不成立，继续按拷贝路线走，别在 `try_steal` 上浪费时间。
- **overlayfs/FUSE 下层只读**：splice 读到的是上层页或回落拷贝 → 先看挂载类型，再决定要不要赌别名。
- **管道容量受限**：`F_SETPIPE_SZ` 返回 `EPERM` 或 `EINVAL` → 分批 `vmsplice` 加循环，按返回值累计，别假设一次成功。
- **内核模块直接改 bufs**：丢 `ops` 会泄漏，重复 release 会崩在 NULL → 用 `crash` 的 `pipe` 命令逐槽核对 `page`、`ops`、`flags`，别只看崩溃栈。
- **64 KiB 页或 32 位**：`offset`/`len` 单位随 `PAGE_SIZE` 变，管道容量与 `MAX_SKB_FRAGS` 也跟着变 → 所有硬编码页数按目标内核重算。

共同点：先确定页到底在谁手里（管道、skb、页缓存），再谈能不能改；搞错持有者，后面所有观测都是噪声。

## 工具与脚本模板

    - **strace**：`-e trace=pipe2,vmsplice,splice,tee,sendfile` 抓整条链，先看 fd 方向与返回值。
    - **fcntl 探针**：`F_GETPIPE_SZ(1032)` / `F_SETPIPE_SZ(1031)` 量容量，决定一次能固定多少页。
    - **FIONREAD**：对读端 `ioctl(fd, FIONREAD, &n)` 取可读字节，判断管道里实际积压多少。
    - **/proc/kallsyms**：确认 `iter_to_pipe`、`splice_to_pipe`、`splice_to_socket` 是否存在，判断路径形态。
    - **pagemap**：每项 8 字节，bit 63 present、低 55 位 pfn，非 root 读出来全零。
    - **mincore**：判断用户映射页是否驻留，配合 `madvise()` 观察固定是否阻止回收。
    - **crash/drgn**：`page <pfn>` 看 `_refcount`，`pipe <addr>` 看 `head`/`tail`/`ring_size` 与每槽 `flags`。
    - **bpftrace**：`kprobe:get_user_pages_fast` 与 `kprobe:__put_page` 配对计数，差值常正即泄漏。
    - **page_owner**：开 `CONFIG_PAGE_OWNER` 后看分配栈，只能定位来源，定位不到持有者。
    - **perf trace**：`perf trace -e splice,vmsplice,tee` 看系统调用返回值，适合没有 strace 的环境。
    - **QEMU 加自编译内核**：在 `fs/splice.c` 加 `printk` 打印 `buf->page`、`offset`、`len`、`flags`，最直接。
    - **pwntools**：用 `process` 起目标并喂输入，splice 由目标自己发，外部只负责比对结果。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `vmsplice()` 返回字节数少于 iov 总长 | 管道满，`add_to_pipe()` 给 `-EAGAIN` 后停止 | 以返回值为准循环续传，别假设一次进完 |
| 改用户页后管道 `read` 出来没变 | 页没进管道，或走了 `copy_splice_read()` | 查 `flags` 与文件是否 `O_DIRECT`/DAX |
| `splice()` 返回 `-EINVAL` | out 带 `O_APPEND`，或管道侧给了偏移指针 | 去掉 `O_APPEND`，管道侧偏移传 NULL |
| 读回内容变了但磁盘没变 | 还在 dirty 窗口，回写没发生 | `fsync()` 后再读，或 `sync_file_range()` 定点刷 |
| 关 fd 后 `MemFree` 不回升 | `release` 没跑，`ops` 被覆盖或二次释放 | `crash` 看 `pipe_buffer.ops` 与 `page._refcount` |
| `kpagecount` 没变化就断言没固定 | 它是 mapcount，GUP 加的是 `_refcount` | 用 `crash page` 或 `__put_page` 计数验证 |

验证要点：

- 用返回值判断处理了多少字节，errno 只在返回负值时才有意义。
- 别名判据要双向：改用户映射看管道，改管道看用户映射；单向变化只能说明拷贝。
- `VmPin` 不动是预期（`FOLL_GET`），别拿它当"没固定"的证据。
- 关 fd 前后各取一次 `MemFree`/`MemAvailable`，差值稳定为 0 才算没有泄漏。
- `-ESPIPE` 基本只有一个来源：给管道那侧传了偏移指针，先查这个再怀疑别的。

## 进阶方向

想继续深挖，可以从下面几个方向把页的持有关系拆得更细。

- `iov_iter_extract_pages()` 与 `FOLL_PIN` 在部分子系统的迁移：6.5 之后 pin 语义从 `put_page` 换成 `unpin_user_page`，泄漏检测的计数点随之改变。
- `F_SETPIPE_SZ` 扩容与 `pipe_resize_ring()` 的竞态：旧 `bufs` 数组在并发 splice 下的释放时序。
- `tee()` 的多次引用与 GIFT/CAN_MERGE 清除策略，能否用两个管道把一页的引用计数堆到上限。
- `MSG_SPLICE_PAGES` 在 `MAX_SKB_FRAGS`、GSO 与 SG 合并下的分片行为，以及 `MSG_MORE` 的边界。
- `splice_to_socket()` 与 `MSG_ZEROCOPY` 两条零拷贝路径的 completion 语义差异。
- `copy_splice_read()` 分配匿名页后的固定生命周期，和 vmsplice 的页回收路径对比。
- FUSE 页缓存与 splice 的交互，尤其是 writeback 与 truncate 的竞态窗口。
- 开 `CONFIG_WATCH_QUEUE` 时 `PIPE_BUF_FLAG_LOSS` 与槽复用的关系，是否还有别的 flags 残留面。

共同前提：所有结论都要在目标内核版本上复核，`fs/splice.c` 的形态在 5.x 到 6.x 之间改过不止一次。

## 参考来源

- Linux 内核源码 `fs/splice.c`、`fs/pipe.c`、`lib/iov_iter.c`
- 内核头文件 `include/linux/pipe_fs_i.h`、`include/linux/uio.h`
- man 手册 `vmsplice(2)`、`splice(2)`、`tee(2)`、`sendfile(2)`
- man 手册 `pipe(7)`、`fcntl(2)`
- 内核文档 `Documentation/core-api/pin_user_pages.rst`
- 内核文档 `Documentation/filesystems/proc.rst`