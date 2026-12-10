---
title: "CTF Pwn - iovec/msghdr 越界与 SCM_RIGHTS 文件描述符原语"
categories: ["pwn"]
topics:
  - "readv/writev 的 iov 数组与页边界"
  - "msghdr 控制消息长度与 SCM_RIGHTS 传递"
  - "sendmsg 越界读与堆风水"
  - "unix socket 的 peek 语义与引用计数"
  - "结构体字段对齐与内核/用户态长度校验"
signals:
  - "程序使用 readv/writev/recvmsg/sendmsg 处理用户数据"
  - "存在 AF_UNIX socketpair 或 SCM_RIGHTS 传 fd 的逻辑"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - iovec/msghdr 越界与 SCM_RIGHTS 文件描述符原语

> **适用版本**：Linux 4.x–6.x，x86_64 下 `struct msghdr` 为 0x38 字节、`struct iovec` 为 16 字节；glibc ≥ 2.27。
> **最后更新**：2026-12-10
> **覆盖**：`readv`/`writev`/`recvmsg`/`sendmsg` 的长度校验缺陷、`SCM_RIGHTS` 传 fd 原语、AF_UNIX 引用计数与堆布局。
> **参考**：见文末「参考来源」，以内核源码文件名定位，不依赖外链。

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

- **信号：程序里同时出现 `socketpair(AF_UNIX, ...)` 与 `sendmsg`/`recvmsg`。**
  操作面在内核对象上（`sk_buff`、`scm_fp_list`），先按内核堆利用排路线，而不是先找栈溢出。

- **信号：`writev`/`readv` 的 `iov_len` 直接来自输入，且看不到与真实缓冲区长度的比较。**
  立刻构造超长 `iov_len` 试泄漏；`writev` 返回值是否等于请求长度，就是"有没有被截断"的判据。

- **信号：栈上 `struct iovec iov[N]`，`N` 或 `iovcnt` 由输入决定。**
  检查是否漏了 `IOV_MAX`（1024）上限；漏了的话，一次 `readv` 就能连续覆盖数组之后的栈内容。

- **信号：程序回显或记录 `msg_controllen`、fd 个数、`cmsg_len`。**
  说明控制消息长度被当成可信值，测试 `cmsg_len` 与 `msg_controllen` 不自洽时的越界读或装错 fd。

- **判读：保护全开、无格式化串、无经典堆溢出，但 fd 操作很花。**
  把力气转到跨对象引用：`MSG_PEEK` 不消费 skb、关闭 fd 后内核仍持有 `struct file`、`unix_gc` 竞态。

- **判读：二进制里出现常量 1/1（`SOL_SOCKET`/`SCM_RIGHTS`）、`SCM_MAX_FD` 附近的 253/255。**
  基本可断定要走 fd 传递原语，准备 `SCM_MAX_FD` 边界与 `unix_gc` 环检测两个实验方向。

## 核心知识点

### 1. 结构布局：iovec 16 字节、msghdr 0x38 字节

`struct iovec` 只有两个机器字：`void *iov_base` 在 0x00、`size_t iov_len` 在 0x08，合计 16 字节；
数组在内存里就是连续的 `(base, len)` 对，`iovcnt` 一旦被放大，读到或写到的就是数组之后的内存。
`msghdr` 的字段顺序决定了每一个"只校验指针、不校验计数"的漏洞最终落在哪个偏移上。

```c
struct msghdr {                                     /* sizeof == 0x38 */
    void         *msg_name;       /* 0x00 */
    socklen_t     msg_namelen;    /* 0x08，后 4 字节为 padding */
    struct iovec *msg_iov;        /* 0x10 */
    size_t        msg_iovlen;     /* 0x18 */
    void         *msg_control;    /* 0x20 */
    size_t        msg_controllen; /* 0x28 */
    int           msg_flags;      /* 0x30，内核写回，用户传入值被忽略 */
};
```

要形成条件反射：`msg_iovlen` 紧跟在 `msg_iov` 之后 8 字节，`msg_controllen` 紧贴 `msg_control`。
32 位目标上指针变 4 字节、`msghdr` 排布完全不同，写利用脚本前先按目标 ABI 重新量一遍偏移。

### 2. 越界模式：iov_len 与真实缓冲区脱钩

**写方向即泄漏**：`writev`/`sendmsg` 按 `iov_len` 从用户内存拷贝，`iov_len` 大于真实缓冲区就多读，
把相邻的 canary、返回地址、堆指针一并送进 socket，接收端直接拿到字节。
**读方向即写穿**：`readv`/`recvmsg` 反过来，`iov_len` 大于目标缓冲时，收到的数据写到缓冲之后。
内核只用 `access_ok` 检查 `[base, base+len)` 是否落在用户地址空间，并不检查这块内存属于哪个对象，
所以越界在用户态"完全合法"，被踩到的只是你自己的栈或堆，内核不会拦。
`import_iovec` 在内核侧统一做 `iovcnt > UIO_MAXIOV` 与 `access_ok` 两件事，
漏洞几乎总出现在"调用完 `import_iovec` 之后又信任了自己另算的长度"这类二次加工上。

**栈上小数组**：`struct iovec iov[2]` 后面紧邻 saved rbp 与返回地址，放大 `iovcnt` 后每个 iovec
都被读满，一次 `readv` 就退化成受控栈溢出；写方向同理，多出来的 iovec 把拷贝偏移写进栈。
**上限**：`UIO_MAXIOV`=1024（即 `IOV_MAX`），`readv`/`writev`/`recvmsg` 都按它拒绝超大 `iovcnt`；
绕过方向不是抬上限，而是让程序自己循环，用逐次前移的 `iov_base` 把多轮小越界拼成大越界。
**跨页边界**：一段 iov 跨越未映射页时内核只成功拷贝前半段，返回值小于请求长度，
把这次"短读"当成完整泄漏是最常见的自欺。
**零长度段**：`iov_len = 0` 的 iovec 不产生任何拷贝，却照样占用一个 `iovcnt` 名额；
用它把真正越界的那一段推到数组末槽，越界长度就能算得刚好，不多不少。
**对齐陷阱**：同样一段越界，`iov_base` 贴着页尾时能读到的"下一次映射"最多，贴着页首最少；
做泄漏时先把 base 挪到页尾再放大 `iov_len`，命中率明显不同。
**相邻接口**：`process_vm_readv`/`process_vm_writev`、`vmsplice` 的长度信任问题同源，可作备选路线。

### 3. SCM_RIGHTS：cmsghdr 布局与 fd 数组上限

```c
struct cmsghdr { size_t cmsg_len; int cmsg_level; int cmsg_type; };   /* 0x00 / 0x08 / 0x0c */
/* SCM_RIGHTS：cmsg_level = SOL_SOCKET(1)、cmsg_type = SCM_RIGHTS(1)，0x10 起是 int fd[] */
/* 长度：cmsg_len = 0x10 + 4 * n，整段再按 CMSG_ALIGN 的 8 字节对齐 */
```

`msg_controllen` 与每段 `cmsg_len` 必须自洽：内核按 `CMSG_OK` 逐段推进，要求
`cmsg_len >= sizeof(struct cmsghdr)` 且不越过 `msg_controllen` 边界，任一条不满足就返回 `EINVAL`。
`__scm_send` 遍历 fd 数组时逐个 `fget`，中途失败要回滚已经拿到的引用；数组长度上限是
`SCM_MAX_FD`=253（老内核 255），超限直接拒绝。
`unix_attach_fds` 通过 `scm_fp_dup` 复制一份 `scm_fp_list` 挂到 `UNIXCB(skb).fp`，
接收端 `unix_detach_fds` → `scm_detach_fds` 才用 `scm_install_fd` 把 fd 装进对端 fd 表。
于是"发送端立刻 close、接收端照样拿到活的 fd"是设计行为，不是漏洞；漏洞在于这条链上
引用计数与长度校验任一环被写错——例如漏掉 `n > SCM_MAX_FD`，或 `cmsg_len` 只与用户传入的
`msg_controllen` 比较而不与实际控制缓冲比较，内核就会把控制缓冲之外的数据当成 fd 去 `fget`。

### 4. 引用计数与 UAF：fget、sock_alloc_file、MSG_PEEK

`sendmsg` 成功后，fd 的引用由 `scm_fp_list` 持有，用户态 `close(fd)` 只减掉自己那一份；
这段窗口就是经典原语：fd 号被释放、可被 `dup`/`open` 复用，而内核里那份引用仍然活着。
`fget` 与 `fdget` 的区别要记牢：前者加引用并返回带引用的 `struct file *`，后者在
`files_struct` 未被替换时省一次原子操作，返回值同样不能长期持有。
`sock_alloc_file` 把 `struct socket` 绑成 `file->private_data`，`file->f_op` 指向
`socket_file_ops`；能改写 `f_op` 或 socket 指针，就等于拿到一条现成的内核调用链。
`MSG_PEEK` 是另一半：`unix_stream_read_generic` 遇到 PEEK 只拷贝、不 `consume_skb`，
同一条消息可以被反复读。带 `SCM_RIGHTS` 时每次 peek 都 `scm_detach_fds` 装一批新 fd，
而 skb 仍留在队列里——fd 表与引用计数同时膨胀，close 次数算错就多减一次引用。
反过来，把 PEEK 误当成"已消费"，会在真正的 `recvmsg` 之前就 `fput`，直接造成 UAF。
还有一条常被忽略：`SCM_RIGHTS` 里的 fd 若指向同一个 socket 自身，就构成引用环，
`unix_gc` 需要额外一轮标记才能判定不可达，这多出来的一轮正是计时窗口。

### 5. 堆风水：skb 数据区、scm_fp_list 与可控 chunk

AF_UNIX 上一次 `sendmsg` 至少产生两块可观测分配：skb 的线性数据区（`kmalloc_reserve`，
尺寸约等于载荷加 `sizeof(struct skb_shared_info)`，小载荷落 `kmalloc-256`，KB 级落 `kmalloc-1k`），
以及随 fd 数量变化的 `scm_fp_list`（结构体约 2 KB，整表常落 `kmalloc-2k`；少 fd 的变体或
skb 侧小对象则落在 `kmalloc-256` 到 `kmalloc-1k`，具体要看该版本的 `SCM_MAX_FD` 与结构体大小）。
载荷内容 100% 由 `iov_base` 决定，释放时机由 `recvmsg` 决定，所以它同时是
"内容可控"和"时间可控"的 chunk，是最顺手的喷与放工具。
经典节奏：先同尺寸连喷占位，再 `recvmsg` 掉中间一个制造空洞，让漏洞对象落进空洞，
最后再 `sendmsg` 一次覆盖它；空洞前后各留一个"哨兵"便于判断是否命中。
`skb_shared_info` 就在数据区尾部，`frags[]` 与 `destructor_arg` 都在其中，
溢出到它等于控制释放路径上的回调参数。
AF_UNIX STREAM 会把相邻 send 合并成一个 skb，做布局时优先 `SOCK_DGRAM`，或每发一条立刻读走。
尺寸对不上时先做归位实验：同尺寸连喷 32 次再触发崩溃，用崩溃偏移反推落在哪个 cache。

### 6. 已公开利用面：GC 竞态与 ubuf_info 回调

`SCM_RIGHTS` 的 fd 引用环让 `unix_gc` 必须在"回收垃圾"与"并发 sendmsg"之间做判断，
CVE-2021-0920 一类问题就出在这里：GC 依据 inflight 计数认定环已不可达并回收 skb，
而另一条路径仍在使用它，于是拿到 UAF。要点是"计数更新与对象释放不同步"，不是某个具体字节。
`MSG_ZEROCOPY` 是第二个面：发送时把 `ubuf_info`（内含 `callback` 函数指针）挂到
`skb_shinfo(skb)->destructor_arg`，skb 释放时按该指针回调；能改写它，就等价于一次
带可控首参的控制流劫持，而 `ubuf_info` 自身往往也落在可喷的 kmalloc 区间。
`io_uring` 的 fixed file 表自己维护 `struct file *` 引用，与 `SCM_RIGHTS` 的引用环叠加后
会让 `unix_gc` 的环检测失效，这是近年容器逃逸与本地提权里反复出现的组合。
也有纯用户态的玩法：伪造 `cmsg` 让内核把 0/1/2 或某个敏感 fd（已打开的 flag、`memfd`）
装进另一进程，再配合 `/proc` 完成信息泄露或越权读。
选路线先问两个问题：能否写内核内存？能就奔 `ubuf_info` 或 `sk_buff` 篡改；
不能但能控 fd，就走引用环加 `unix_gc` 竞态，用时间换空间。

## 攻击链与解题流程

### Step 1：枚举接口与长度校验点

**目的**：列出全部 `readv`/`writev`/`recvmsg`/`sendmsg` 调用点，标出 `iovcnt`、`iov_len`、`msg_controllen` 的来源，找出缺少长度比较的那一处。
**命令**：`objdump -d --no-show-raw-insn ./chal | grep -nE 'readv|writev|recvmsg|sendmsg|socketpair'`，再用 `strace -f -e trace=readv,writev,sendmsg,recvmsg ./chal` 看运行期实参。
**失败分支**：符号被静态链接或内联，改用 Ghidra 搜 syscall 号（`readv`=19、`writev`=20、`sendmsg`=46、`recvmsg`=47），或 `ltrace` 抓 libc 包装。

### Step 2：把越界读变成稳定泄漏

**目的**：用放大后的 `iov_len` 带出栈 canary、PIE 基址与堆指针，为后续写原语准备地址。
**命令**：发 `iovcnt=2`、第二段 `iov_len=0x1000`，从回显里挑 `0x7f...`（libc/PIE）与低字节为 `00` 的 8 字节（canary）。
**失败分支**：程序对长度做了 `min(len, sizeof(buf))` 截断，改为前移 `iov_base`，用多轮小越界逐段拼出完整泄漏。

```python
from pwn import *
p = process("./chal")
iov = p64(buf) + p64(0x40) + p64(buf + 0x40) + p64(0x1000)
p.send(p64(2) + iov)          # iovcnt 被放大，第二段越过真实缓冲区
leak = p.recvn(0x1040)
canary = u64(leak[0x48:0x50])
pie    = u64(leak[0x58:0x60]) - 0x1234
libc   = u64(leak[0x70:0x78]) - 0x29d90
log.info("canary=%#x pie=%#x libc=%#x", canary, pie, libc)
```

### Step 3：确认可控 chunk 的尺寸与释放时机

**目的**：确定 skb 数据区与 `scm_fp_list` 落在哪个 `kmalloc-*`，建立"喷—放—占"的可复现节奏。
**命令**：`bpftrace -e 'kprobe:__kmalloc { @[arg1] = count(); }'` 统计尺寸分布，或用 `/proc/slabinfo` 观察 `kmalloc-256`、`kmalloc-1k` 活跃数随喷放的变化。
**失败分支**：无 `CAP_BPF` 或 `perf_event_paranoid` 过高，退回黑盒归位：同尺寸连喷 32 次，看崩溃偏移落在哪个 chunk 尾部。

### Step 4：把原语升级成任意读写或控制流

**目的**：用 `ubuf_info->callback`、伪造 `struct file`，或与 `msg_msg` 相邻对象搭桥，取得可调用的内核跳转点。
**命令**：构造 `sendmsg(MSG_ZEROCOPY)` 让 `destructor_arg` 指向可控 chunk，再 `recvmsg` 触发 skb 释放。
**失败分支**：`MSG_ZEROCOPY` 返回 `EOPNOTSUPP`/`ENOBUFS`（未开 `SO_ZEROCOPY` 或内存不足），改走 `skb_shared_info` 尾部篡改。

```c
/* 关键是把控制块本身放进可喷的 chunk，让内核读到的长度与实际分配脱钩 */
struct msghdr m = {0};
struct iovec  v = {.iov_base = page, .iov_len = len};
char cbuf[0x100];
m.msg_iov = &v;  m.msg_iovlen = 1;
m.msg_control = cbuf;  m.msg_controllen = sizeof(cbuf);
/* cmsg_len 被改成大于 cbuf，越界部分就被当作 fd 数组处理 */
```

### Step 5：稳定提权并收尾

**目的**：一次完成 `commit_creds(prepare_kernel_cred(0))` 或 `modprobe_path` 覆写，回读 flag 并复现成功率。
**命令**：ROP 链收尾用 `swapgs; iretq` 回用户态起 shell；纯数据路线则覆写 `modprobe_path` 后触发未知格式执行。
**失败分支**：SMEP/SMAP 挡住用户态 ROP，改用内核 ROP 或 `core_pattern`；连跑 20 次统计成功率，单次成功不算稳定。

## 常见变体与绕过

1. **变体：`recvmsg` 只校验 `msg_controllen`、不校验 `cmsg_len`。** 超长 `cmsg_len` 会让内核把控制缓冲之外的字节当作 fd 数组继续 `fget`；应对是先泄漏再伪造，别指望一次打穿。
2. **变体：`MSG_PEEK` + `SCM_RIGHTS` 重复安装。** 每次 peek 都 `scm_detach_fds`，fd 表爆炸但内核侧只有一份引用；应对是记录 peek 次数按次回收，制造引用计数缺口。
3. **变体：`SOCK_DGRAM` 下 `MSG_PEEK|MSG_TRUNC` 能读到消息真实长度。** 这是天然的长度 oracle；应对是先用它量尺寸，再决定 iovec 排布，避免盲喷。
4. **变体：`sendmmsg`/`recvmmsg` 批量接口。** 一次 syscall 内跑多轮 iov 迭代，审计极易漏；应对是把批量拆成 N 次单发逐条对长度，并注意部分成功时的返回值。
5. **变体：`io_uring` 的 `IORING_OP_SENDMSG`/`RECVMSG` 把 `msghdr` 二次拷进内核。** 内核侧另有一份长度校验；应对是 syscall 与 `io_uring` 两条入口各验一遍，别假设等价。
6. **变体：`SCM_CREDENTIALS`/`SCM_SECURITY` 与 `SCM_RIGHTS` 混在同一 `msg_control`。** 用变短的 `cmsg` 让后续段错位解析，可读到相邻栈数据；应对是按 `CMSG_ALIGN` 手工排布多段。
7. **变体：32 位兼容层的 `compat_msghdr`。** 指针 4 字节而 `cmsg_len` 仍是 8 字节，长度折算处最易错位；应对是在 32 位环境重测全部偏移。
8. **变体：`unix_gc` 竞态窗口极窄，单线程几乎打不中。** 应对是绑核加多线程加 `SCHED_FIFO`，先用多个 socket 组成引用环放大窗口，再谈稳定性。

## 工具与脚本模板

- 定位与观测（先看清长度从哪来、对象落在哪）：
    - pwntools：拼 `iovec`/`cmsghdr` 与交互，`struct.pack` 直接按偏移写字段，省去手算。
    - strace：`-y -e trace=readv,writev,sendmsg,recvmsg,sendmmsg` 看每次 syscall 的 `iovcnt`、fd 号与返回值。
    - Ghidra：定位 `readv` 之前对 `iovcnt` 的比较指令，快速判断校验是否缺失。
    - gdb + pwndbg：`p *(struct msghdr*)$rdx` 直接读寄存器里的布局，断在 syscall 入口最省事。
    - pwn checksec：确认 PIE/canary/RELRO，决定先泄漏还是先写。
- 内核侧追踪（确认分配尺寸与释放时序）：
    - bpftrace：`kprobe:__kmalloc`、`kretprobe:scm_fp_dup` 统计尺寸与时序，验证分配落点。
    - perf probe / perf trace：没有 bpftrace 时的替代品，抓 `kmalloc` 调用点与调用者。
    - `/proc/slabinfo`：观察 `kmalloc-256`/`kmalloc-1k` 活跃对象数随喷放变化，验证归位假设。
- 构造与验证（把原语串成链并压成功率）：
    - `CMSG_FIRSTHDR`/`CMSG_NXTHDR` 宏：用户态先按内核规则自检控制消息，避免构造出非法 `cmsg`。
    - socat / `nc -U`：起一个 AF_UNIX 对端做对照实验，确认 fd 传递与 peek 行为。
    - syzkaller 描述文件：把 `sendmsg` + `SCM_RIGHTS` 的参数空间批量跑一遍，比手写用例覆盖广。
    - qemu-system-x86_64 + 自编译内核：需要内核符号、关 KASLR 调试时必备。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `writev` 返回 `-1`/`EFAULT` | `iov_base + iov_len` 越过用户地址空间上限 | 前移 `iov_base`，或拆成不跨页的多段 iov |
| 泄漏出来一大片 0 | 越界跨进未映射页，内核只成功拷了前半段 | 用返回值反推实际拷贝长度，再按页对齐重排 |
| `recvmsg` 装回的 fd 是 `-1` | `cmsg_len` 与真实 fd 数组长度不符，`scm_install_fd` 失败 | 按 `0x10 + 4*n` 算完再 `CMSG_ALIGN` 对齐 |
| 喷了 32 次布局还是乱 | STREAM socket 把相邻 send 合并成一个 skb | 换 `SOCK_DGRAM`，或每发一条立刻读走 |
| peek 后 fd 数翻倍、close 报 `EBADF` | 每次 peek 都装新 fd，而 skb 从未被消费 | 记录 peek 次数按次回收，别假设 peek 幂等 |
| `unix_gc` 竞态十次零命中 | 容器内 CPU 少，时间窗口压不掉 | 绑核加多线程加 `SCHED_FIFO`，先放大引用环 |

- 验证要点：`iov_len` 放大后 `writev` 的返回值是否等于请求长度，等长才说明越界读没被截断。
- 验证要点：`strace -y` 下发送端 fd 号与接收端装回的 fd 号必须不同，证明是复制而非移动。
- 验证要点：`close` 原 fd 之后仍能 `recvmsg` 拿到同一文件，才算真的拿到"空中 fd"。
- 验证要点：用 `/proc/slabinfo` 前后差值确认目标 chunk 落进预期 cache，不要凭直觉。
- 验证要点：提权脚本连跑至少 20 次统计成功率，单次成功只说明窗口存在。

## 进阶方向

- 精读 `iov_iter` 的 `copy_page_to_iter`/`copy_page_from_iter`，搞清跨页 iov 的边界与短路条件。
- 研究 `skb_shared_info` 里 `frags[]` 与 `destructor_arg` 的生命周期，写一个纯数据版控制流劫持。
- 审计 `net/unix/garbage.c` 的环检测算法，找 inflight 计数与对象释放之间的时序缺口。
- 对比 `SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET` 三种类型下 skb 的归属与释放路径差异。
- 看 `io_uring` 的 `io_sendmsg`/`io_recvmsg` 如何二次拷贝 `msghdr`，找与 syscall 路径的校验差异。
- 组合 `msg_msg`、`pipe_buffer`、`sk_buff` 三大通用堆原语，做跨 cache 的布局与占位。
- 关注 `sendpage`/零拷贝页路径上的引用计数，`MSG_SPLICE_PAGES` 附近同样是雷区。
- 在自建 QEMU 内核上先关 KASLR 与 SMEP 打通全链，再逐项打开逼近真实环境。

## 参考来源

- `man 2 sendmsg`、`man 7 unix`：控制消息与 `SCM_RIGHTS` 的用户态约定。
- Linux 内核源码 `net/core/scm.c`：`__scm_send`、`scm_fp_dup`、`scm_detach_fds`、`scm_install_fd`。
- Linux 内核源码 `net/unix/af_unix.c`：`unix_stream_sendmsg`、`unix_attach_fds`、`unix_stream_read_generic`。
- Linux 内核源码 `net/unix/garbage.c`：`unix_gc` 的环检测与 inflight 计数。
- Linux 内核头文件 `include/linux/socket.h`、`include/uapi/linux/uio.h`：`struct msghdr` 与 `UIO_MAXIOV`。
- `Understanding the Linux Kernel` 与 `Linux Kernel Development`：socket 层与内核内存分配背景。
