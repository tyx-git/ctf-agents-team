---
title: "CTF Pwn - AF_VSOCK 与 socket 族内核对象利用"
categories: ["pwn"]
topics:
  - "vsock 的 virtio 传输与对象分配"
  - "socket 族对象的 kmalloc 落点"
  - "setsockopt 可控长度字段"
  - "协议族缺失时的替代路径"
signals:
  - "题目运行在 QEMU/云主机，内核含 CONFIG_VSOCKETS"
  - "允许 socket(AF_VSOCK, ...) 但禁用了其它协议族"
  - "漏洞点在 SO_* 选项或 sk_buff 处理"
  - "需要一条不依赖 user namespace 的触发路径"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - AF_VSOCK 与 socket 族内核对象利用

> **适用版本**：Linux 5.10–6.12（VMADDR_CID_LOCAL 自 5.6 起），QEMU 8.x，virtio 1.2；结构体偏移与 op 表调用点需实测
> **最后更新**：2026-12-10
> **覆盖**：vsock 对象模型、套接字相关 kmalloc 缓存、常见 UAF 触发点、容器内可用性判断
> **参考**：man 7 vsock、man 7 socket、内核 net/vmw_vsock 源码、docs.kernel.org 的 sysctl/net 一节、virtio 1.2 规范

**与既有文章的分工**：本文只讲 vsock 与 socket 族对象自身的分配位置、触发链与释放顺序；整 slab 归还、Page Spray、Dirty Pagetable 等跨缓存手法见 `pwn-kernel-heap-cross-cache.md`，此处不重复。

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

**信号一：QEMU/云主机且内核带 VSOCKETS** 启动脚本里出现 `-device vhost-vsock-pci` 或 Firecracker、Kata 字样时，优先怀疑本题围绕 vsock。
靶机内 `zcat /proc/config.gz | grep -E "CONFIG_VSOCKETS|CONFIG_VIRTIO_VSOCKETS|CONFIG_VSOCKETS_DIAG"` 见 y/m 才谈得上这条路线；即使没有 virtio 设备，CID 1 的 loopback 仍是可用的对象来源。

**信号二：只放行 AF_VSOCK** 题目或 seccomp 规则允许 `socket(AF_VSOCK, ...)`，但 `socket(AF_PACKET)`、`socket(AF_INET)` 被拒；`seccomp-tools dump ./pwn` 能看到对 `socket` 的 family 过滤。
这类题把 vsock 当作唯一可用的大对象来源，因为 `vsock_sock` 比普通 `sock` 多出 transport、地址与队列字段。

**信号三：漏洞点落在 SO_* 选项或 sk_buff 处理** 补丁 diff 集中在 `vsock_setsockopt`、`virtio_transport_alloc_skb`、`virtio_transport_release` 一类函数，或自定义 `.ko` 里出现 `sockfd_lookup` 与 `sk_alloc`。
见到 `copy_from_user(&val, optval, sizeof(val))` 却不检查 `optlen` 的写法时，优先往长度字段方向想。

**信号四：需要不依赖 user namespace 的路径** 题目禁用了 unprivileged userns，`unshare(CLONE_NEWUSER)` 失败，但容器内 `socket(AF_VSOCK)` 仍返回 fd。
此时 loopback transport 与 per-netns 的 transport 实例正好提供了不升权也能分配、绑定对象的通道。

**信号五：日志里出现 vsock 前缀** `dmesg | grep -i vsock` 能看到 `vsock:` 或 `virtio_vsock:` 前缀的注册与连接失败信息，`lsmod | grep vsock` 见 `vsock`、`virtio_vsock`、`vmw_vsock_virtio_transport`。
这既证明协议栈在，也提示可用 transport 集合（VMCI、virtio、Hyper-V、loopback）。

Triage 决策（按序命中即停）：

1. `socket(AF_VSOCK, SOCK_STREAM, 0)` 返回 fd → 走本文路线，先量对象尺寸。
2. 返回 `-EAFNOSUPPORT` → 内核未编 vsock，改 AF_UNIX/AF_NETLINK 原语。
3. 返回 `-EPERM` 或 `-EACCES` → seccomp 或 LSM 拦截，先 dump 规则再谈替代。
4. 只有 loopback（无 virtio 设备）→ 用 CID 1 建 listener，connect 到 CID 2 会 `-ENODEV`，对象仍可堆。
5. 有 virtio 设备且 `/dev/vsock` 可读 → 追加 `IOCTL_VM_SOCKETS_GET_LOCAL_CID`，按真实收发路径构造。

## 核心知识点

### 1. 两个对象：vsock_sock 与 virtio_vsock_sock

- `socket()` 只分配 `struct vsock_sock`：`struct sock` 是首成员，`vsock_proto.slab` 为空，`sk_alloc` 走通用 `kmalloc`，落点由 `sizeof(struct vsock_sock)` 决定，常见 kmalloc-1k（lockdep/KASAN 下会更大，需实测）。
- 传输私有对象 `struct virtio_vsock_sock` 由 `virtio_transport_do_socket_init` 里的 `kzalloc` 得到，挂在 `vsk->trans`，尺寸仅百字节量级，与 `vsock_sock` 不在同一 cache。
- 生命周期：`vsock_sock` 随 fd 存亡；`vvs` 在首次 `vsock_assign_transport` 成功后才出现，在 `vsock_sk_destruct` → `vsock_deassign_transport` 里释放并置 NULL。

```c
/* 示意；字段顺序随版本变化，用 pahole 实测 */
struct vsock_sock {
    struct sock sk;                 /* 首成员，决定 kmalloc 尺寸 */
    const struct vsock_transport *transport;
    struct sockaddr_vm local_addr, remote_addr;
    struct list_head bound_table, connected_table;
    struct list_head accept_queue;
    struct sock *listener;
    u64 buffer_size;
    void *trans;                    /* 指向 virtio_vsock_sock */
};
```

失败分支：无 BTF 或符号时 `pahole` 不可用，改用 gdb `ptype /o`；两者都没有就按 `sizeof(struct sock) + 0x80` 估，并在结论里标“需实测”。

### 2. 无设备也能分配：触发链与失败点

- `socket(AF_VSOCK, SOCK_STREAM, 0)` → `__sock_create` → `vsock_create` → `sk_alloc`；返回 fd 时 `vsk->transport` 仍为 NULL，设备缺失不影响这一步。
- `bind()` 到 `VMADDR_CID_LOCAL`（值 1）时 `vsock_assign_transport` 选 loopback transport，`listen()` 同样走它，因此无 virtio 设备也能造出 listener、accept 队列与 `vvs`。
- `connect()` 到 `VMADDR_CID_HOST`（值 2）需要 virtio transport，无设备时返回 `-ENODEV`，但对象已分配、fd 有效，可反复 `socket()` 堆喷。

```c
/* 示意：无 virtio 设备时的分配与失败顺序 */
socket(AF_VSOCK, SOCK_STREAM, 0)   /* kmalloc(vsock_sock) 成功 */
  -> vsock_create -> sk_alloc
bind(VMADDR_CID_LOCAL)             /* loopback transport，成功 */
  -> vsock_assign_transport -> vsk->trans = kzalloc(...)
listen()                           /* 建 accept 队列，无需设备 */
connect(VMADDR_CID_HOST /*2*/)     /* -ENODEV，对象不释放 */
  -> close(fd) -> vsock_release
     -> transport->release -> sock_put -> destruct
```

失败分支：`SOCK_DGRAM` 虽在 man 页里合法，可用性取决于 transport（loopback 与 virtio 实现不同），先实测；vsock 的 `MSG_OOB` 直接 `-EOPNOTSUPP`，别指望它。

### 3. 原语：setsockopt 长度、sendmsg 分片与 alloc_skb 拷贝

- `setsockopt(SOL_VSOCK, SO_VM_SOCKETS_BUFFER_SIZE, &v, optlen)` 在 `vsock_setsockopt` 里固定按 `sizeof(u64)` 拷入 `val`，部分版本不看 `optlen` 是否足够；`BUFFER_MIN_SIZE`/`BUFFER_MAX_SIZE` 也直接写 `vsk->buffer_*`，min/max 缺少联动校验时可造出矛盾区间。
- 该值经 `vsock_update_buffer_size` 落到 `vvs->buf_alloc`，决定 `sendmsg` 可排队的字节数；设成极大值即可让单次 `sendmsg` 进入 64 KiB 分片路径，一次产出大量 skb。
- `sendmsg` 的 iovec 由 `iov_iter` 逐段拷进 `virtio_transport_alloc_skb` 分配的 skb；`len` 由上游 clamp 得到，clamp 与实拷长度不一致就是尾部未初始化（信息泄露）或越界写。
- `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE` 为 64 KiB，超过即拆包；每个 skb 固定带 `virtio_vsock_hdr` 头，是尺寸可控的堆喷源。

```c
/* 示意：老版本 vsock_setsockopt 的取值路径 */
case SO_VM_SOCKETS_BUFFER_SIZE:
    if (copy_from_user(&val, optval, sizeof(val)))  /* 未看 optlen */
        return -EFAULT;
    lock_sock(sk);
    vsock_update_buffer_size(vsk, transport, val);  /* 直写 buffer_size */
    ...
/* sendmsg: iov_iter -> vsock_stream_sendmsg -> stream_enqueue
   -> virtio_transport_alloc_skb(len + hdr) -> skb 入队
   clamp 与实拷长度不一致时，尾部未初始化或越界写 */
```

失败分支：选项返回 `-ENOPROTOOPT` 说明目标版本没这个 optname，改用 `sendmsg` 分片；`-ENOBUFS` 或阻塞说明窗口已满，先把 `buf_alloc` 调大再发。

### 4. 释放：vsock_release、transport release 与 sk_wmem_alloc

- `close()` → `vsock_release`：先 `transport->release(vsk)`（`virtio_transport_release` 摘队列、发 RST、减 tx 计数），再 `sock_put(sk)`；`kfree(vvs)` 在 `vsock_sk_destruct` → `vsock_deassign_transport` → `virtio_transport_destruct`。
- 双重释放的经典形态：`virtio_transport_release` 被“已连接队列清理”与“listener 清理”两条路径各调一次，而 `vsk->trans` 未及时置 NULL；修复通常就是补状态位与判空。
- `sk_wmem_alloc` 在发 tx skb 时由 `skb_set_owner_w` 加一、`sock_wfree` 减一；socket 引用归零但队列里仍有 skb 时 `sk_free` 被推迟，`skb->sk` 就成了指向已释放 `vsock_sock` 的悬垂指针。
- 利用节奏：先塞满 `buf_alloc`（对端不读）→ `close` 让 socket 先释放 → 同 cache 对象占位 → 再让 skb 释放触发对 `skb->sk` 的写。
- `sk_wmem_alloc` 是 `refcount_t`，溢出会 saturate 并告警，别做算术溢出；它只用来控制 `sk_free` 时机。

```c
/* 示意：释放顺序与悬垂点 */
vsock_release():
    transport->release(vsk)     /* 摘队列、发包；不清 vsk->trans */
    sock_put(sk)                /* 引用归零才真正释放 */
vsock_sk_destruct():
    vsock_deassign_transport()  /* -> destruct -> kfree(vvs) */
    /* 若 skb 仍持有 sk：sock_wfree -> sk_free 延后，
       skb->sk 成为指向已释放 vsock_sock 的悬垂指针 */
```

失败分支：若 `release` 返回时 `vsk->trans` 已为 NULL，二次调用不一定崩，改为盯 `vsock_remove_connected` 漏摘导致的队列悬挂。

### 5. 替代路径：AF_UNIX / AF_NETLINK / AF_PACKET

- AF_UNIX 最稳：`socketpair(AF_UNIX, SOCK_STREAM, 0)` 通吃；`SCM_RIGHTS` 每传一个 fd 在 `unix_scm_to_skb` 里分配 `scm_fp_list`，`MSG_OOB` 让 stream 走紧急 skb 分支，`unix_gc` 的 in-flight 引用还能延迟释放。
- AF_NETLINK：`NETLINK_ROUTE`/`NETLINK_SOCK_DIAG` 无需特权即可 socket+send；消息长度直接决定 `sk_buff`、`nlmsg` 的分配尺寸，`SOCK_DIAG` 也是 `ss --vsock` 的后端。
- AF_PACKET：`socket(AF_PACKET, SOCK_RAW, ...)` 需 `CAP_NET_RAW`；userns 里自建 netns 可拿 cap，但题目常禁 unprivileged userns，`tpacket` ring 则是页级喷。
- 对照价值：AF_UNIX 与 vsock 在 socket 层共用 `sk_alloc`、`sock_init_data`、`sock_put` 骨架，既有的 unix 侧对象布局经验可平移，差异只在 transport 与队列实现。
- 选型顺序：先 `seccomp-tools dump` 看哪族被拦，再按“能否稳定产出目标 cache 对象”挑；vsock 独有优势是对象大、字段多、带 transport 函数表指针，天然适合泄露。

```c
/* 逐个探测协议族可用性，失败即跳过 */
socket(AF_UNIX, SOCK_DGRAM, 0);                    /* 容器基线 */
socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG);  /* 无特权 */
socket(AF_VSOCK, SOCK_STREAM, 0);                 /* 本文主体 */
socket(AF_PACKET, SOCK_RAW, 0);                   /* 需 CAP_NET_RAW */
/* AF_UNIX + SCM_RIGHTS: 每传一个 fd 分配 scm_fp_list */
```

失败分支：若 `AF_VSOCK` 与 `AF_UNIX` 同时被 seccomp 拒绝，只剩 `AF_NETLINK` 的 `SOCK_DIAG`，此时对象尺寸受限，需换 `io_uring` 或 `msg_msg` 路线。

### 6. 调试：ss --vsock、/proc/net/vsock、dmesg 与 bpftrace

- `ss -x` 列的是 AF_UNIX，不是 vsock；vsock 用 `ss --vsock`（等价 `ss -A vsock`），后端是 `NETLINK_SOCK_DIAG`，需 `CONFIG_VSOCKETS_DIAG`。
- `/proc/net/vsock`（4.19+，per-netns）列出已 bind 的 socket 的序号、CID 与端口，可直接数出 bind 数量与残留；`/proc/sys/net/vsock` 的 netns 模式（global/local）会改变 CID 语义。
- 该表只含 bind 过的 socket，未 bind 的 fd 不在其中；要数未 bind 的对象只能靠 `vsock_create` 计数或 slab 统计。
- `dmesg` 中相关行前缀是 `vsock:` 或 `virtio_vsock:`（transport 注册失败、CID 非法、缓冲区告警等），具体措辞随版本变化，别 grep 固定串。
- `bpftrace` 挂 `vsock_create` 返回可拿到 `struct sock *`，再配合 `kmem:kmalloc` 的 `bytes_alloc` 反推 cache 落点，是最快的确认方式。

```bash
# 观察 vsock 对象分配与尺寸
bpftrace -l 'kprobe:vsock*'                  # 列出可用函数
bpftrace -e '
kretprobe:vsock_create { printf("sk=%p pid=%d\n", retval, pid); }
tracepoint:kmem:kmalloc /args->bytes_alloc >= 512/
{ @sz[args->bytes_alloc] = count(); }'
# 退出时打印 @sz 直方图，对照 pahole 的 sizeof 结论
```

失败分支：`bpftrace` 被 `perf_event_paranoid` 或容器 capability 挡住时，退化为 `dmesg` 加 gdb 断点；没有调试符号则用 `kallsyms` 找 `vsock_create` 地址。

## 攻击链与解题流程

### Step 1：确认协议族与内核配置
**目的**：判定 `socket(AF_VSOCK)` 是否被放行、内核带哪些 transport，决定要不要换替代族。
**命令**：`zcat /proc/config.gz | grep VSOCKETS`；`python3 -c 'import socket; print(socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM, 0))'`。
**失败分支**：`-EAFNOSUPPORT` 转 AF_UNIX/AF_NETLINK；`-EPERM`/`-EACCES` 先跑 `seccomp-tools dump`，别盲目改 exp。

### Step 2：量出对象尺寸与 cache
**目的**：把 `sizeof(struct vsock_sock)`、`vvs` 尺寸和 skb 头尺寸钉死到具体数值，作为喷的基准。
**命令**：`pahole -C vsock_sock vmlinux`；`pahole -C virtio_vsock_sock vmlinux`；`cat /sys/kernel/slab/kmalloc-1024/objs_per_slab`。
**失败分支**：无 BTF 时用 gdb `ptype /o`；再无符号就靠 bpftrace 读 `bytes_alloc`，样本要够多，标“需实测”。

### Step 3：用 setsockopt 与 sendmsg 造可控对象
**目的**：通过 buffer 选项放大窗口、用分片 sendmsg 造出目标尺寸的 skb，并留出可悬垂的引用。
**命令**：`setsockopt(fd, SOL_VSOCK, SO_VM_SOCKETS_BUFFER_SIZE, &v, 8)` 后 `sendmsg(fd, &msg, 0)`，对端保持不读。
**失败分支**：`-ENOPROTOOPT` 换纯 sendmsg 分片；`-ENOBUFS` 或卡在 write 说明窗口满，先调大 `buf_alloc` 或换 listener 侧。

### Step 4：按释放顺序占位
**目的**：让 `vsock_sock` 或 `vvs` 先于 skb 释放，再用同 cache 对象占回该地址。
**命令**：`close(fd)` 后立刻喷 `msg_msg` 或 `socketpair` 造 skb；必要时先 `sched_setaffinity` 固定 CPU。
**失败分支**：地址对不上就加大喷量、先耗尽 per-cpu partial；`sk_wmem_alloc` 非零时释放被推迟，需再触发一次 skb 释放。

### Step 5：泄露与提权
**目的**：从 `transport` 指针、`sk_destruct` 或队列里的 skb 读内核地址，再改函数指针或走数据-only。
**命令**：gdb 里 `x/gx <uaf_addr>+offsetof(struct vsock_sock, transport)`，再 `info symbol <leaked>` 反查基址。
**失败分支**：SMEP/SMAP 下不能把表伪造在用户页，改用内核既有 gadget 或 `modprobe_path`；开了 `STATIC_USERMODEHELPER` 就只能走 ROP。

## 常见变体与绕过

- **无 virtio 设备**：只有 CID 1 的 loopback 可用，connect 到 CID 2 必 `-ENODEV`，
  但对象照旧可分配，改为 bind+listen 制造 accept 队列。
- **seccomp 只放行部分 family**：优先 AF_UNIX，其次 AF_NETLINK 的 `SOCK_DIAG`；两者都被拦时考虑 `io_uring` 或 `msg_msg` 路线。
- **netns 模式为 global**：CID 语义变成全局视图，绑定非本机 CID 会 `-EADDRNOTAVAIL`，先读 `/proc/sys/net/vsock` 再选 CID。
- **loopback transport 未注册**：`CONFIG_VSOCKETS_LOOPBACK` 未编或模块未加载时 bind CID 1 也失败，退回 AF_UNIX。
- **VMware/VMCI 环境**：`vsk->trans` 是 `vmci_sock` 而非 `virtio_vsock_sock`，字段与释放点都不同，
  必须按 transport 分支读代码，别把 virtio 的偏移直接套上去。
- **`sk_wmem_alloc` 提前归零**：说明 skb 已全部 wfree，悬垂窗口关闭；检查是否用了 `skb_orphan` 或对端已读走数据。

## 工具与脚本模板

- **协议族探针**：`python3 -c 'import socket; s=socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); print("vsock ok")'` — 返回即说明 socket 层放行；
  把 `socket.AF_VSOCK` 换成 `socket.AF_UNIX` 做基线对照，捕获 `OSError` 后打印 `e.errno` 可区分 `-EPERM` 与 `-EAFNOSUPPORT`。
- **分配观测**：`bpftrace -e 'kretprobe:vsock_create { @n = count(); } interval:s:5 { print(@n); clear(@n); }'` — 每 5 秒统计创建速率；
  配合 `/proc/net/vsock` 的 bind 数确认对象是否残留，`printf` 里加 `pid` 可定位是哪个线程在喷。
- **QEMU 复现**：`qemu-system-x86_64 -kernel bzImage -initrd initramfs.cpio.gz -append "console=ttyS0" -nographic -device vhost-vsock-pci,guest-cid=3`；
  宿主机先 `modprobe vhost_vsock`，随后 `gdb-multiarch vmlinux -ex "target remote :1234" -ex "b vsock_create"` 断在创建点。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 照抄 `sizeof(struct vsock_sock)` | 喷错 cache，永不重叠 | 用目标 vmlinux 的 `pahole` 或 BTF 实测，lockdep、KASAN 会显著放大结构体 |
| 用 `ss -x` 观察 vsock | 表里一条 vsock 都没有 | 改 `ss --vsock`，并确认 `CONFIG_VSOCKETS_DIAG` |
| 认为无 virtio 设备就不能用 | 直接放弃整条路线 | `socket()` 与 `bind(CID_LOCAL)` 不依赖设备，只有 connect 到 CID 2 会失败 |
| `connect()` 失败后 close 重来 | 对象反复释放，喷不上 | connect 失败不释放对象，保留 fd 用于占位与后续写 |
| close 后立即喷 | 命中率不稳 | 固定 CPU、批量分配，并考虑 `sk_wmem_alloc` 非零导致的延迟 `sk_free` |
| 把 `sk_wmem_alloc` 当可溢出计数器 | 触发 `refcount_t: saturated` 告警 | 只用非零值延迟释放，不做加法溢出 |

## 进阶方向

- vhost 侧：`vhost_vsock` 的 `vhost_vsock_alloc_pkt` 与 iotlb 映射，host 侧对象生命周期与 guest 不同，
  可从 host 内核重做同一原语。
- `sk_buff` 生命周期：`skb_orphan`、`skb_set_owner_w`、`SKBFL_*` 在 netlink/unix/packet 上的差异，决定同一洞在不同协议族的可用性。
- io_uring：`IORING_OP_SENDMSG` 由内核 worker 执行，socket 释放与异步发送的竞态窗口比同步路径更大。
- eBPF：`sk_msg`、`sock_ops` 程序能否 attach 到 vsock 取决于 family 与 `BPF_CGROUP_*` 配置，attach 成功即多一个对象注入点。
- 补丁考古：`git log -- net/vmw_vsock` 里集中在 `virtio_transport_release` 与 buffer 校验的修复，可自行归纳触发条件，编号需核对。

## 参考来源

1. man 7 vsock — https://man7.org/linux/man-pages/man7/vsock.7.html — 访问于 2026-12-10
2. man 7 socket — https://man7.org/linux/man-pages/man7/socket.7.html — 访问于 2026-12-10
3. man 2 setsockopt — https://man7.org/linux/man-pages/man2/setsockopt.2.html — 访问于 2026-12-10
4. Linux 内核源码 net/vmw_vsock — https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/vmw_vsock — 访问于 2026-12-10
5. Virtio 1.2 规范（含 Socket Device 一章） — https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html — 访问于 2026-12-10
6. 内核文档 /proc/sys/net（含 vsock 一节） — https://docs.kernel.org/admin-guide/sysctl/net.html — 访问于 2026-12-10
