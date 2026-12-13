---
title: "CTF Reverse - Linux io_uring 后门"
categories: ["reverse"]
topics:
  - "io_uring 提交/完成队列与操作下发路径"
  - "io-wq worker 线程与 syscall 审计错位"
  - "auditd、seccomp 与 LSM 的可见性边界"
  - "内核版本窗口与 io_uring_disabled 策略"
  - "fdinfo、tracepoint 与 /proc 侧检测"
signals:
  - "进程 fd 表里出现 anon_inode:[io_uring]"
  - "fdinfo 含 SqHead/SqTail/CqHead 等环游标字段"
  - "进程树外出现 iou-wrk-<pid> 或 iou-sqp-<pid> 内核线程"
  - "auditd 有 io_uring_setup 但缺对应 openat/connect 记录"
  - "容器内 io_uring_setup(425) 未被 seccomp 拦截"
  - "同一进程高频 setup/close 短生命周期 ring"
  - "路径 watch 命中而 -S syscall 规则无记录"
load_when: "当目标 Linux 主机或容器出现 io_uring fd、iou-wrk 线程、auditd syscall 规则缺口，或需要判断 io_uring 能否作为绕开 syscall 级审计的后门通道时加载本文"
---

# CTF Reverse - Linux io_uring 后门

> **适用版本**：Linux 5.15 / 6.1 / 6.6 / 6.8（Ubuntu 22.04·24.04、Debian 12、RHEL 9、openEuler 24.03）；auditd 3.0+；runc 1.1+ 与 containerd 1.7+
> **最后更新**：2026-12-14
> **覆盖**：io_uring 的 ring 结构、提交路径（task_work / io-wq / SQPOLL）、worker 归因错位、auditd 与 seccomp/LSM 的可见性边界、版本窗口与检测面；不覆盖 io_uring 自身的内核内存破坏漏洞利用，也不覆盖 eBPF 程序隐藏与内核态 hook 细节
> **参考**：io_uring(7) 与 io_uring_setup(2) 手册页、liburing 源码与 examples、Linux 内核 Documentation/admin-guide/sysctl/kernel.rst、audit-userspace 文档
> **边界**：与 `knowledge/misc-linux-ebpf-evasion.md` 分工——本文只讨论 io_uring 这条用户态可见的异步执行通道及其审计归因；eBPF 程序的自隐藏、tracepoint 摘除与内核态对抗留给该文件；syscall 注入与 ptrace 侧见 `knowledge/pwn-ptrace-injection.md`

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

- **`/proc/<pid>/fd` 出现 `anon_inode:[io_uring]`**：说明该进程持有 ring。普通业务进程罕见，长驻服务更罕见；下一步 `cat /proc/<pid>/fdinfo/<fd>`，看 `SqHead`/`SqTail`/`CqTail` 是否在动，静止 ring 往往是「已建好、等指令」的后门通道。
- **`fdinfo` 里出现 `SqRingMask`/`CqRingMask`/`Features`**：这是 io_uring 私有字段，`lsof` 只列 fd 名不列这些。看到就把该 pid 的 `comm`、`cmdline`、父进程、容器 id 一起记下，作为「ring 属于谁」的锚点。
- **`ps -eLo pid,tid,comm` 出现 `iou-wrk-<数字>`**：数字是被代理进程的 pid，不是 worker 自己的 pid。这意味着有进程正在用 io-wq 异步下发操作；下一步 `cat /proc/<tid>/status` 看 `PPid`（多数内核上是 2/kthreadd），确认它不在目标进程的线程组里。
- **`iou-sqp-<pid>` 出现**：说明用了 `IORING_SETUP_SQPOLL`，内核线程替用户态轮询 SQ。该模式需要 `CAP_SYS_ADMIN`，在容器里基本见不到——**在容器里看到它，优先怀疑特权容器或 hostPID 逃逸面**。
- **`auditd` 中 `ausearch -sc io_uring_setup` 有记录，但同一时间窗内没有对应的 `openat`/`connect`**：这是最直接的「审计错位」证据。`-S` 规则只管 syscall 入口，io_uring 下发的文件与网络操作根本不走 syscall 表；下一步用 `ausearch -ts recent -m SYSCALL | grep -E 'openat|connect'` 对比时间线。
- **`-w /etc/` 之类路径 watch 命中，记录里的 `pid=` 却不是可疑进程**：路径 watch 走 VFS/fsnotify，仍会触发，但 `pid`/`comm` 记的是执行该操作的上下文（worker 或提交线程）。归因错位本身就是信号：**watch 命中 + 无 syscall 记录 + pid 对不上**三者同时出现时，基本可判定 io_uring 参与。
- **容器内 `io_uring_setup` 返回 0 而不是 `-EPERM`**：说明 seccomp 没拦。较新的容器运行时默认 profile 已在部分发行版加入 `io_uring_setup` 拦截，但并非所有 runtime/版本都跟进；下一步看 `grep Seccomp /proc/self/status`（`Seccomp: 2` 表示 filter 模式）并实测一次 `io_uring_setup(8, &p)`。
- **`/proc/sys/kernel/io_uring_disabled` 不存在**：内核早于 6.6，没有全局开关，只能靠 seccomp/LSM 拦。存在时读值：`0` 全放行、`1` 仅 `CAP_SYS_ADMIN`、`2` 全禁——读到 `1` 而进程是非特权用户却建起了 ring，说明它有额外 capability。
- **同一进程在不同时间反复 `setup`/`close`（fd 号复用、ring 生命周期极短）**：典型是「每次任务建一个新 ring，用完即弃」的模块化后门，避免 ring 常驻被巡检发现。用 `bpftrace -e 'tracepoint:io_uring:io_uring_create { printf("%d %s\n", pid, comm); }'` 做计数，正常服务通常个位数。
- **`ss -tanp` 里某进程无 `connect` 却出现已建立连接**：若该连接由 io_uring 的 `IORING_OP_CONNECT`/`SOCKET` 建立，`ss` 仍能看到 socket，但 syscall 审计链断掉。交叉验证 `/proc/<pid>/net/tcp` 与 `ausearch` 的缺口。

## 核心知识点

### ring 结构与提交路径：一次操作怎么绕开 syscall 表

`io_uring_setup(entries, &params)` 返回一个 fd，内核在 `mmap` 出来的共享内存里放 SQ/CQ 两个环。`struct io_uring_params` 的关键字段：`sq_entries`、`cq_entries`、`flags`、`features`，以及 `sq_off`/`cq_off` 两组偏移（`head`、`tail`、`ring_mask`、`ring_entries`、`flags`、`dropped`、`array`）。用户态拿到的是偏移，不是指针，必须 `params.sq_off.array + io_uring_mmap(...)` 自己算基址。

提交一个 SQE 的偏移（64 字节 SQE，未开 `IORING_SETUP_SQE128`）：`opcode` 在 +0、`flags` +1、`fd` +4、`off` +8、`addr` +16、`len` +24、`user_data` +32。把 SQE 写进 `sq.array[tail & *sq_ring_mask]` 指向的槽位，`sq.tail++`，再 `io_uring_enter(fd, to_submit, min_complete, flags, ...)`。

关键在于 `io_uring_enter` 之后操作在哪执行，这决定了审计看到什么：

- **task_work 模式**：操作在提交者自己的上下文里、于返回用户态前执行。syscall 表只看到 `io_uring_enter`，但 `current` 是提交线程，`/proc` 归因正确。
- **io-wq 模式**：操作被塞进 workqueue，由 `iou-wrk-*` 内核线程执行，`current` 变成 worker。
- **SQPOLL 模式**：内核线程轮询 SQ，连 `io_uring_enter` 都可以不调（`IORING_ENTER_SQ_WAKEUP` 只在需要唤醒时用）。

三种模式里，**`-S openat` 一类的 syscall 规则一律不触发**，因为根本不存在那次 syscall；差别只在归因和可见性。这就是「后门」定位的物理基础：它不是隐藏进程，而是让操作绕过 syscall 这一层观测点。

```c
/* 最小验证：建 ring、提交一次 OPENAT、不产生 openat syscall */
struct io_uring_params p = {0};
int ring = syscall(425 /* io_uring_setup */, 8, &p);
void *sq = mmap(0, p.sq_off.array + p.sq_entries * sizeof(__u32),
                PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring,
                IORING_OFF_SQ_RING);
/* 之后 strace -f -e trace=openat 里看不到任何 openat */
```

### io-wq worker：操作在 iou-wrk-* 中执行

io-wq 是内核侧的异步工作池，worker 由 `create_io_thread()` 创建，带 `PF_IO_WORKER` 标志，`comm` 形如 `iou-wrk-<提交者 pid>`。worker 借用提交者的 `files_struct`、`fs_struct` 与凭据，所以**它打开的文件描述符会出现在提交者的 fd 表里**，但内核栈与 `current->pid` 是 worker 自己的。

这带来两个直接后果：

1. `auditd` 的 `SYSCALL` 记录（如果某个 LSM/审计点确实产生了记录）里 `pid=` 是 worker 的 tid，`ppid=` 往往是 2，`comm="iou-wrk-1234"`。按 pid 关联「谁干的」会失败，必须回到 `fd` 归属或 `user_data` 语义去还原。
2. worker 是内核线程身份，但持有用户凭据——`/proc/<worker>/` 下看不到目标进程的 `maps`，却能在目标进程 `fd/` 里看到它开的 fd。这种「身份与 fd 分离」是排查时最容易绕晕的地方。

worker 池不是常驻的：空闲会退出，负载高时按 `IORING_REGISTER_IOWQ_MAX_WORKERS` 上调。所以**看不到 worker 不等于没用过 io_uring**，只能说明当前没有在途的异步操作。

```bash
# 观察 worker 的创建与退出
bpftrace -e 'tracepoint:sched:sched_process_fork /comm=="iou-wrk-0"/ { }' 2>/dev/null
ps -eLo pid,tid,ppid,comm | grep -E 'iou-(wrk|sqp)-'
cat /proc/<worker_tid>/status | grep -E 'Name|PPid|Uid|CapEff'
```

### 审计归因：auditd、eBPF 与 LSM 各自看到什么

三层观测点对 io_uring 的覆盖完全不同，混淆它们是这类分析最常见的错误：

| 观测层 | 是否覆盖 io_uring 下发的操作 | 记录形态 | 备注 |
| --- | --- | --- | --- |
| auditd `-S` syscall 规则 | 否 | 只有 `io_uring_setup/enter/register` 三条 | 需显式加规则才有 |
| auditd `-w` 路径 watch | 是（走 VFS/fsnotify） | `PATH`/`SYSCALL` 记录，pid 可能错位 | 受 watch 数量与 `audit_backlog_limit` 限制 |
| eBPF tracepoint `io_uring:*` | 部分 | `io_uring_create`/`io_uring_submit_sqe`/`io_uring_complete` | 需要 `CONFIG_FTRACE` 与权限 |
| eBPF LSM / kprobe 挂 VFS | 是 | 自建结构，需自行取 `current` | 归因仍需额外字段 |
| seccomp | 只拦 syscall | 拦 `io_uring_setup` 即整体封死 | 粒度最粗但最有效 |

所以「io_uring 绕过 auditd」这句话只在 `-S` 语义下成立。**如果目标同时部署了 `-w` 关键路径 watch，或用了带 io_uring 事件的新一代 agent，缺口会被部分补上**——这正是判断「这条后门在目标环境值不值得用」的核心。

### 自隐藏：注册文件、fixed buffer 与 fd 表痕迹

`IORING_REGISTER_FILES` 把一批 fd 交给 ring 管理，之后 SQE 用 `file_index` 而不是 `fd` 引用它们。效果是**业务代码不必反复 open/close，fd 表更安静**；但注册本身仍是 fd 表里的真实 fd，`/proc/<pid>/fd` 一样看得见，只是打开时间点集中在注册那一刻。

`IORING_REGISTER_FILES_UPDATE` 可以在不重建 ring 的情况下换 fd 集合；`IORING_REGISTER_PBUF_RING` 提供内核侧缓冲区环，让收发数据不经过用户态拷贝。后者的检测含义是：**进程的 `maps` 里可能出现一块由内核填充的共享缓冲区，且与任何已加载文件无关**（匿名共享内存），静态基线容易漏。

`IORING_REGISTER_RESTRICTIONS` 是反向工具：systemd、Chrome 一类沙箱用它把 ring 限制为白名单 opcode。看到目标进程注册了 restriction，说明它主动收窄了自身能力，通常不是攻击者——但**攻击者也可以注册 restriction 来伪装成「合规使用者」**，这类伪装在审计里只留下一次 `io_uring_register`。

### 时效性：当前版本窗口与失效分层

按「原语是否仍成立」拆三层，避免把某一版的结论当通用结论：

- **原语仍成立（5.15–6.8，用户态可控）**：`io_uring_setup` + `IORING_OP_OPENAT/READ/WRITE/SOCKET/CONNECT/ACCEPT` 的组合在所有主流内核上都能跑，且都不产生被操作的 syscall。容器里能否用，取决于 seccomp：早期 runc 默认 profile 不拦，较新的默认 profile 已在部分发行版加入 `io_uring_setup` 拦截，**必须在目标 runtime 上实测返回码**，不能按发行版猜。
- **条件可用（需要额外前置）**：`IORING_SETUP_SQPOLL` 需要 `CAP_SYS_ADMIN`；`IORING_SETUP_SQ_AFF` 在部分内核上另需 `CAP_SYS_NICE`；`kernel.io_uring_disabled=1` 时非特权用户被拒，只有带 `CAP_SYS_ADMIN` 的进程能建 ring。`IORING_OP_OPENAT2` 要 5.15+，`IORING_OP_SOCKET`/`IORING_OP_URING_CMD` 要 5.19 级别的新内核，老内核上提交会得到 `-EINVAL`（容易误判成「被拦了」）。
- **已被默认策略封堵**：`kernel.io_uring_disabled=2`（6.6+ 提供的全局开关）等于整条面关闭；启用该 sysctl 的发行版/加固基线（部分云镜像、gVisor、部分 Kubernetes 节点池）会直接拒绝。gVisor 与部分沙箱运行时根本不实现 io_uring，表现为 `ENOSYS`。

近 24 个月（2024–2026）的变化集中在三处：**内核侧把 `io_uring_disabled` 做成正式 sysctl（6.6）**，让「整机关掉」从补丁变成配置；**容器运行时把 `io_uring_setup` 加进 seccomp 默认拒绝清单**，让「容器内可用」从默认成立变成要实测；**审计与 agent 侧开始消费 `io_uring:*` tracepoint**，把「完全看不见」变成「看得见提交、看不清语义」。

因此本文的定位是：**原语在宿主机上仍然成立，价值在于「审计语义缺口」而不是「隐身」**；一旦目标把 seccomp 或 sysctl 打开，这条面退化为「仅检测面残留」——攻击者仍能建 ring（若有权限），但拿不到绕过收益。

### 检测面：fdinfo、tracepoint 与 /proc 侧证据

三条低成本检测线，按部署难度排序：

1. **`fdinfo` 巡检**：遍历 `/proc/*/fdinfo/*`，找 `SqMask`/`CqMask` 字段。零依赖、零内核要求，缺点是只能看到「存在」，看不到「做了什么」。
2. **tracepoint 计数**：`io_uring:io_uring_create`（建 ring）、`io_uring:io_uring_submit_sqe`（提交）、`io_uring:io_uring_complete`（完成）、`io_uring:io_uring_queue_async_work`（进 io-wq）。用 bpftrace 按 `comm`/`pid` 聚合，异常点是「长期进程突然高频建 ring」或「建 ring 但 `comm` 不在白名单」。
3. **审计补规则**：`-a always,exit -F arch=b64 -S io_uring_setup -S io_uring_enter -S io_uring_register -k uring`。这条规则抓不到下发的操作，但能抓「谁在用」，配合 `-w` 关键路径可以三角定位。

另一个容易忽略的证据是 **`/proc/<pid>/status` 的 `Seccomp` 字段与 `CapEff`**：非特权进程建 ring 成功且 `CapEff=0`，说明 seccomp 没拦；`CapEff` 含 `CAP_SYS_ADMIN` 且出现 `iou-sqp-*`，说明用了 SQPOLL。这两条组合能把「环境允许度」量化，比猜发行版默认值可靠。

## 攻击链与解题流程

### Step 1 — 确认内核与策略窗口

**目的**：先判定这条面在目标上是「可用 / 条件可用 / 已封堵」，避免在 `io_uring_disabled=2` 的机器上白做。

**命令**：

```bash
uname -r
cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo "no-sysctl(<6.6)"
grep -c . /proc/kallsyms 2>/dev/null
ausearch -sc io_uring_setup -ts today 2>/dev/null | tail -20
```

**失败分支**：`io_uring_disabled=2` → 直接放弃这条面，转 `knowledge/misc-linux-ebpf-evasion.md` 描述的 eBPF 路线；sysctl 不存在但 `uname -r` 是 5.x → 说明没有全局开关，改看 seccomp 与 LSM；`ausearch` 无输出且无报错 → 审计没开或规则没加，不能据此认为「没人用过」。

### Step 2 — 建最小 ring 并验证 syscall 缺口

**目的**：证明「操作发生了，但对应 syscall 没出现」，这是整条链的证据基础。

**命令**：

```bash
strace -f -e trace=io_uring_setup,io_uring_enter,io_uring_register,openat \
  ./uring_openat /etc/hostname 2>&1 | tail -20
# 期望：只有 io_uring_setup / io_uring_enter，没有 openat
```

**失败分支**：`io_uring_setup` 返回 `-1 EPERM` → seccomp 拦截，检查 `grep Seccomp /proc/self/status`，改走 `IORING_OP_*` 以外的路径或换有 `CAP_SYS_ADMIN` 的上下文；返回 `-1 ENOSYS` → 内核/沙箱不实现，整条面不可用；`openat` 反而出现 → 说明该 opcode 走了同步 fallback（例如某些内核上 `OPENAT` 在特定 flags 下回退），换 `IORING_OP_READ`/`WRITE` 复测。

### Step 3 — 验证归因错位

**目的**：确认审计记录里的 `pid`/`comm` 指向 worker 而不是发起进程，从而判断「按 pid 关联」的检测会漏。

**命令**：

```bash
# 触发一次异步 OPENAT（带 IOSQE_ASYNC 强制走 io-wq）
grep -h 'iou-wrk' /proc/*/task/*/comm 2>/dev/null | sort -u
ausearch -m SYSCALL -ts recent 2>/dev/null | grep -E 'iou-wrk|io_uring'
```

**失败分支**：找不到 `iou-wrk-*` → 操作走了 task_work（同步完成），归因反而正确；此时要显式给 SQE 打 `IOSQE_ASYNC`（`sqe->flags |= IOSQE_ASYNC`）再试。`ausearch` 里有记录但 `pid` 是发起者 → 该内核/审计版本在 task_work 路径上保留了 `current`，说明这条检测思路在目标上不成立。

### Step 4 — 收敛痕迹：注册文件与长驻 ring

**目的**：把「每步都建 ring」改成「一次注册、长期复用」，减少 `io_uring_setup` 的审计计数。

**命令**：

```c
// 伪代码：注册文件后用 file_index 引用，避免重复 open
io_uring_register(ring, IORING_REGISTER_FILES, fds, nfds);
sqe->flags |= IOSQE_FIXED_FILE;
sqe->file_index = idx;
// 关闭原 fd 后仍可操作，但 /proc/<pid>/fd 里 ring fd 始终存在
```

**失败分支**：`IORING_REGISTER_FILES` 返回 `-EMFILE`/`-ENOMEM` → 触到 `RLIMIT_NOFILE` 或 memlock 上限，用 `ulimit -n`/`IORING_REGISTER_FILES_UPDATE` 分批；注册后操作返回 `-EBADF` → `file_index` 与注册顺序不一致，或者 `IOSQE_FIXED_FILE` 没置位。

### Step 5 — 自查与对抗检测

**目的**：在交付前用与防守方相同的三条线自查，确认没有留下「建 ring 不做事」「ring 常驻但 fd 数异常」这类低级特征。

**命令**：

```bash
bpftrace -e 'tracepoint:io_uring:io_uring_create { @[comm] = count(); }' &
sleep 60; kill %1
for p in /proc/[0-9]*; do
  grep -l 'SqRingMask' "$p"/fdinfo/* 2>/dev/null | sed "s|^|ring: |"
done
```

**失败分支**：bpftrace 报无权限/无 tracepoint → 目标内核未开 `CONFIG_FTRACE` 或容器缺 `CAP_BPF`，改用 `auditctl` 的 syscall 规则做替代观测；`fdinfo` 扫不到但进程行为可疑 → ring 可能建在别的 pid namespace（`lsns -t pid`），要进对应 namespace 看。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| task_work 同步完成 | 任意 5.1+ | 不产生 worker，`current` 正确 | 每次都要 `io_uring_enter`，syscall 计数明显 |
| io-wq 异步（`IOSQE_ASYNC`） | 任意 5.1+ | 出现 `iou-wrk-*`，归因错位 | worker 线程可见，`sched_process_fork` 有记录 |
| SQPOLL 轮询 | 有 `CAP_SYS_ADMIN` | 连 `enter` 都可省，`iou-sqp-*` 常驻 | 特权进程特征极强，几乎等于自曝 |
| 短生命周期 ring（每次新建） | 任意 | `setup`/`close` 高频，fd 号复用 | tracepoint 计数会暴露，长期看更显眼 |
| 注册文件 + `IOSQE_FIXED_FILE` | 5.6+ | fd 表安静，操作不重复 open | 注册那一刻的 fd 集合固定，基线可比对 |
| `IORING_OP_SPLICE`/`TEE` 中转 | 5.7+ 级别 | 不直接 open 目标，经管道搬运 | 管道 fd 与 splice 语义在 `-w` 下仍留痕 |
| `IORING_OP_URING_CMD` 走设备 | 5.19+ 且设备支持 | 操作直达驱动，绕过通用 VFS | 设备节点访问本身受限，兼容性差 |
| 加 `IORING_REGISTER_RESTRICTIONS` 伪装 | 5.6+ | 白名单 opcode，表现像合规沙箱 | 多一次 `io_uring_register`；白名单反而缩小能力 |
| 配合 `memfd_create` 传载荷 | 任意 5.x | 载荷不落磁盘，fd 匿名 | `memfd:` 链接在 `/proc/*/fd` 下很显眼 |

## 工具与脚本模板

- **liburing**：C 侧标准封装，`io_uring_queue_init`/`io_uring_prep_*`/`io_uring_submit`。关键点是它替你算好了 `sq_off`/`cq_off`，做验证时比手写 mmap 快；`examples/` 下有 `io_uring-cp`、`ucontext-cp` 可直接改。
- **fio（`--ioengine=io_uring`）**：唯一「合法且大量」产生 io_uring 流量的工具，用来在目标上验证「环境是否允许建 ring」而不暴露自研程序。关注 `--iodepth`、`--sqthread-poll`（对应 SQPOLL）。
- **strace**：`-e trace=io_uring_setup,io_uring_enter,io_uring_register` 精确看 syscall 面具，配合 `-f` 跟线程。它是验证「缺口是否成立」的第一手工具。
- **bpftrace**：一条 `tracepoint:io_uring:*` 就能覆盖创建/提交/完成/入队四个点，按 `comm` 聚合做基线。
- **perf**：`perf trace -e io_uring:*` 不需要写脚本，适合快速确认内核有没有埋点。
- **auditctl / ausearch**：`-a always,exit -F arch=b64 -S io_uring_setup -k uring` 加规则，`ausearch -k uring -i` 读；注意 `-S` 只覆盖三条 syscall。
- **seccomp-tools**：`seccomp-tools dump ./binary` 反汇编进程的 seccomp BPF，确认 `425` 有没有被拦；比猜默认 profile 可靠。
- **sysdig**：`sysdig -p '%proc.pname %proc.name %evt.type' 'evt.type=io_uring_setup'`，容器场景比宿主机 grep 好使。
- **crash / drgn**：离线分析 vmcore 时看 `io_ring_ctx`、`io_wq` 结构，确认 ring 是否被拆、worker 是否残留。
- **osquery**：`SELECT * FROM process_open_files` 能找到 `anon_inode:[io_uring]`，适合做端点侧批量巡检。
- **`/proc` 手工三件套**：`/proc/<pid>/fd`、`/proc/<pid>/fdinfo/<fd>`、`/proc/<pid>/task/*/comm`，零依赖，任何最小化镜像都能用。

下面这个脚本只做体检：枚举 ring、读环游标、找 worker，不上传也不修改任何东西。

```python
#!/usr/bin/env python3
# io_uring 体检：枚举 ring fd、打印环状态、定位 iou-wrk/iou-sqp 线程
import glob
import os
import re

def read_text(path):
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except (PermissionError, FileNotFoundError, ProcessLookupError):
        return ""

def main():
    hits = 0
    for pid_dir in glob.glob("/proc/[0-9]*"):
        pid = os.path.basename(pid_dir)
        comm = read_text(f"{pid_dir}/comm").strip()
        for fd_path in glob.glob(f"{pid_dir}/fd/*"):
            try:
                target = os.readlink(fd_path)
            except OSError:
                continue
            if "io_uring" not in target:
                continue
            fd = os.path.basename(fd_path)
            info = read_text(f"{pid_dir}/fdinfo/{fd}")
            # fdinfo 里的 SqHead/SqTail/CqTail 是环的实时游标
            head = re.search(r"^SqHead:\s*(\d+)", info, re.M)
            tail = re.search(r"^SqTail:\s*(\d+)", info, re.M)
            feat = re.search(r"^Features:\s*(.*)$", info, re.M)
            print(f"pid={pid} comm={comm} fd={fd} "
                  f"sq_head={head.group(1) if head else '?'} "
                  f"sq_tail={tail.group(1) if tail else '?'} "
                  f"features={feat.group(1).strip() if feat else '?'}")
            hits += 1
    # worker 线程名带被代理进程的 pid，不在其线程组里
    for task_dir in glob.glob("/proc/[0-9]*/task/[0-9]*"):
        comm = read_text(f"{task_dir}/comm").strip()
        if comm.startswith(("iou-wrk-", "iou-sqp-", "iou-rcu-")):
            print(f"worker {task_dir} comm={comm}")
    print(f"[*] rings={hits}")

if __name__ == "__main__":
    main()
```

运行约束：在目标 pid namespace 内执行才有完整视图；`/proc` 挂载带 `hidepid=2` 时非 root 看不到别人的 fd，需要 `CAP_SYS_PTRACE` 或进 root namespace。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `strace` 里有 `io_uring_enter` 却仍看到 `openat` | 该 opcode 在当前内核走了同步 fallback，或程序本身还有一条同步路径 | `strace -f -e trace=openat` 单独跑一次，确认调用者线程；换 `IORING_OP_READ` 复测 |
| `io_uring_setup` 返回 `-ENOSYS` | 内核未编 `CONFIG_IO_URING`，或运行在 gVisor 一类不实现该 syscall 的沙箱 | `zcat /proc/config.gz \| grep IO_URING`；容器里看 `dmesg \| grep -i uring` |
| 建 ring 成功但提交操作返回 `-EINVAL` | 用了内核不支持的新 opcode（如老内核上的 `OPENAT2`/`SOCKET`） | 用 `IORING_REGISTER_PROBE` 探测支持的 opcode 位图，按位判断 |
| 找不到 `iou-wrk-*` 就断言「没用 io_uring」 | worker 按需创建、空闲即退；也可能全走 task_work | 用 `io_uring:io_uring_create` tracepoint 计数，而不是看线程名 |
| `auditd` 里 `pid=` 与可疑进程对不上 | 操作在 worker 上下文执行，`pid`/`comm` 属于 worker | 用 `-w` 路径 watch 交叉验证，再看 fd 归属（`/proc/<pid>/fd` 里的目标文件） |
| `ss` 看得到连接但审计无 `connect` | 连接由 `IORING_OP_CONNECT` 建立，没有 syscall | `ausearch -sc connect -ts recent` 应为空；对比 `/proc/<pid>/net/tcp` 的 inode |
| 容器里权限足够却建不了 ring | 默认 seccomp profile 拦了 `io_uring_setup`（返回 `EPERM` 而非 `ENOSYS`） | `seccomp-tools dump` 或 `grep Seccomp /proc/self/status`，再实测返回码 |
| 自研程序一切正常但巡检脚本扫不到 | 脚本跑在别的 pid namespace，或 `/proc` 带 `hidepid=2` | `lsns -t pid`、`mount \| grep proc`；进目标 namespace 重跑 |

## 进阶方向

- **io_uring 与 LSM 的归因字段**：`security_file_open` 一类 hook 里能否拿到提交者 pid（而非 worker pid），取决于内核版本是否把 `io_uring` 的 `current` 重写，需在 6.1/6.6/6.8 上分别实测（未验证）。
- **`IORING_OP_URING_CMD` 的观测缺口**：直通驱动的命令不经过通用 VFS，`-w` watch 与多数 LSM hook 都覆盖不到，适合做「比 openat 更深一层」的通道，但设备兼容性差，实际可用性未验证。
- **审计侧把 `io_uring:*` tracepoint 落成结构化事件**：目前主流 agent 多只做计数，缺语义还原（哪条 SQE 对应哪个文件），这是防守方的空白，也是攻击方最后的价值窗口。
- **`kernel.io_uring_disabled=1` 下的 `CAP_SYS_ADMIN` 滥用路径**：拿到该 cap 后不仅能建 ring，还能用 SQPOLL，特权组合的检测特征（`iou-sqp-*` + 高 `CapEff`）值得单独建基线（未验证）。
- **在 eBPF 受限环境下的替代观测**：`CAP_BPF` 缺失时只能退回 `auditd` + `/proc` 轮询，采样率与误报的平衡点需要按环境标定。

## 参考来源

- [io_uring(7) — Linux manual page](https://man7.org/linux/man-pages/man7/io_uring.7.html) （访问于 2026-12-14）
- [io_uring_setup(2) — Linux manual page](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html) （访问于 2026-12-14）
- [axboe/liburing — io_uring 用户态库与 examples](https://github.com/axboe/liburing) （访问于 2026-12-14）
- [Lord of the io_uring — 教程与结构讲解](https://unixism.net/loti/) （访问于 2026-12-14）
- [LWN: Ringing in a new asynchronous I/O API](https://lwn.net/Articles/776703/) （访问于 2026-12-14）
- [Linux kernel sysctl 文档（kernel.io_uring_disabled）](https://docs.kernel.org/admin-guide/sysctl/kernel.html) （访问于 2026-12-14）
- [linux-audit/audit-documentation — auditd 规则与字段](https://github.com/linux-audit/audit-documentation) （访问于 2026-12-14）
- [torvalds/linux — io_uring 内核实现目录](https://github.com/torvalds/linux/tree/master/io_uring) （访问于 2026-12-14）
