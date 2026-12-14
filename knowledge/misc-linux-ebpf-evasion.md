---
title: "CTF Misc - Linux eBPF 与 io_uring 监控盲区"
categories: ["misc"]
topics:
  - "kprobe/tracepoint/LSM 监控点"
  - "io_uring 与 syscall 审计盲区"
  - "io-wq worker 的 pid 归因"
  - "memfd_create + fexecve"
  - "CAP_BPF 与 unprivileged_bpf_disabled"
  - "bpf() 审计与 /sys/fs/bpf 挂载"
signals:
  - "bpftool prog show 列出 kprobe 或 tracepoint 类型程序，且 /sys/fs/bpf 已挂载"
  - "ps -eo comm 中出现 falco、tetragon、tracee 或常驻 bpftrace"
  - "auditctl -l 中存在 -a always,exit -F arch=b64 -S bpf 规则"
  - "/proc/<pid>/fdinfo/<fd> 中出现 SqHead、SqTail、CqHead 字段"
  - "auditctl -l 缺失 io_uring_setup 与 bpf 相关规则"
  - "sysctl kernel.unprivileged_bpf_disabled 返回 1 或 2"
  - "/proc/<pid>/exe 指向 /memfd:name (deleted)"
  - "strace -f 输出里只有 io_uring_enter，没有对应的 openat"
load_when: "目标 Linux 装有 eBPF 型 EDR（Falco/Tetragon/Tracee），需要判断其观测面、寻找 syscall 审计盲区，或评估 memfd 与 io_uring 路径的可见性时加载"
---

# CTF Misc - Linux eBPF 与 io_uring 监控盲区

> **适用版本**：Ubuntu 22.04（kernel 5.15 GA，HWE 5.19/6.2/6.5/6.8）、Ubuntu 24.04（kernel 6.8）；关键特性窗口为 BPF LSM 5.7+、`CAP_BPF` 5.8+、`BPF_TRACE_KPROBE_MULTI` 5.18+、`kernel.io_uring_disabled` 6.6+
> **最后更新**：2026-12-13
> **覆盖**：eBPF 四类监控点与加载前置、io_uring 的执行模型与 syscall 审计缺口、worker 上下文的 pid 归因错位、`memfd_create`+`fexecve` 的审计样貌、容器 capability 边界、双模块互相看护的隐藏思路，以及 `bpf()` 审计、`/sys/fs/bpf` 与 fdinfo 三类检测
> **参考**：`bpf(2)`、`io_uring(7)`、`io_uring_setup(2)`、`memfd_create(2)`、`execveat(2)`、`capabilities(7)` 手册页，kernel.org 的 BPF 文档与 liburing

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

“装了 eBPF 监控”不等于“什么都看得见”。eBPF 程序的观测点决定了它能看见什么，而 io_uring 把系统调用拆成了“提交”和“执行”两段，正好落在多数监控点的缝隙里。先确定监控形态，再谈盲区。

| 观察点 | 含义 | 下一步 |
|---|---|---|
| `bpftool prog show` 有 kprobe/tracepoint 程序 | 存在 syscall 级观测 | 记录 attach 的目标函数名，判断是否只覆盖 `__x64_sys_*` |
| `/sys/fs/bpf` 已挂载且有 pin 文件 | 程序/映射被持久化，重启后仍在 | `find /sys/fs/bpf -maxdepth 2 -type f` 看命名空间与程序名 |
| 常驻 `falco`/`tetragon`/`tracee` 进程 | 用户态 agent + eBPF 后端 | 读其配置：syscall 驱动还是 LSM 驱动，决定盲区大小 |
| `auditctl -l` 有 `-S bpf` 规则 | 加载行为被记录，含 `a0=5`（PROG_LOAD） | 尝试非特权加载，确认返回 `EPERM` |
| `auditctl -l` 无 `io_uring_setup` | syscall 审计对 io_uring 无覆盖 | 用 fdinfo 与 bpftrace 补观测 |
| `kernel.io_uring_disabled` 为 1 或 2 | io_uring 被策略限制 | 1 表示仅限特权，2 表示完全禁用 |
| `kernel.unprivileged_bpf_disabled` 为 2 | 非特权加载被锁死，需 `CAP_BPF` | 检查进程 `CapEff` 是否含 bit 39 |
| `/proc/<pid>/fdinfo/<fd>` 有 `SqHead` | 目标进程在用 io_uring | 统计该进程的 `io_uring_enter` 频次 |
| `/proc/<pid>/exe` 指向 `/memfd:` | 无文件执行，路径审计失效 | 关联 `execveat` 记录与 fd 编号 |
| `strace` 只有 `io_uring_enter` 没有 `openat` | 操作在 worker 上下文执行 | 归因对象应是 `iou-wrk-*` 而非原进程 |

关键区分：**LSM 型 agent 看得见操作但算错进程，syscall 型 agent 连操作都看不见**。这两类失效模式对应的绕过策略完全不同——前者要处理归因，后者只需换 syscall 入口。

## 核心知识点

### eBPF 的四类监控点与加载前置

`kprobe`/`kretprobe` 挂在任意内核函数上，传统实现走 `perf_event_open` + `PERF_EVENT_IOC_SET_BPF`，5.18 起可用 `BPF_LINK_CREATE` 的 `BPF_TRACE_KPROBE_MULTI` 批量挂载，避免逐个 perf event 的开销。`tracepoint` 挂在预定义的静态探针上（`syscalls:sys_enter_openat`、`sched:sched_process_exec`），比 kprobe 稳定但覆盖面窄。`fentry`/`fexit` 依赖 BTF 与 BPF trampoline（5.5+），性能最好，需要 `/sys/kernel/btf/vmlinux` 存在。`LSM`（5.7+）挂在 `security_*` 钩子上，常用的有 `security_bprm_check`、`security_file_open`、`security_inode_unlink`、`security_socket_connect`、`security_mmap_file`；它默认不启用，需要内核 `CONFIG_BPF_LSM=y` 且启动参数 `lsm=` 列表里包含 `bpf`，可用 `cat /sys/kernel/security/lsm` 确认。

加载统一走 `bpf(BPF_PROG_LOAD)`，cmd 值为 5。权限在 5.8 之后被拆细：`CAP_BPF`（bit 39）允许加载大部分程序类型，`CAP_PERFMON`（bit 38）允许 `perf_event_open`，跟踪类程序还需要 `CAP_PERFMON` 或 `CAP_SYS_ADMIN`；在 5.8 之前只能靠 `CAP_SYS_ADMIN`（bit 21）。非特权路径由 `kernel.unprivileged_bpf_disabled` 控制：0 允许受限加载，1 禁止，2 禁止且本次启动内不可再改。

版本差异要记清：Ubuntu 22.04 的 5.15 GA 内核没有 `BPF_TRACE_KPROBE_MULTI`，只能用 perf event 方式挂 kprobe；24.04 的 6.8 两者都有。`BPF_LSM` 在 5.15 上可用但需要 `lsm=bpf` 显式启用，很多发行版默认不开，这直接决定了“基于 LSM 的 agent 到底有没有在工作”。

### io_uring 的执行模型：为什么 auditd 看不到 openat

`io_uring_setup(2)` 创建提交队列（SQ）与完成队列（CQ）的共享内存环，用户态把 SQE 写进环，再调 `io_uring_enter(2)` 通知内核。内核处理 SQE 时有两条路径：能立即完成的操作（如命中页缓存的读、非阻塞 socket）在**调用者上下文**内联执行；需要等待的操作被排队到 `io-wq` worker 执行。

`io-wq` worker 是内核线程，名字形如 `iou-wrk-<pid>`，它通过 `use_mm()` 借用发起进程的地址空间，按请求者的凭据执行。因此在 worker 上下文里，`openat`/`statx`/`unlinkat`/`connect` 这些操作是**真实发生**的，VFS 与 LSM 钩子都会被调用——但它们不是由发起进程通过 syscall 表进入的。

这正是审计缺口：auditd 的 `-a always,exit -F arch=b64 -S openat` 规则挂在 syscall 入口，`io_uring_enter` 不在规则里，worker 内部的 `do_filp_open` 也不是 syscall 入口，所以**一条记录都不会产生**。同理，seccomp 过滤器属于发起任务的 `seccomp.mode`，worker 是内核线程、不继承该过滤器，过滤器被完全绕过。基于 `ptrace` 的监控只能看到 `io_uring_enter` 的参数（一个指针），看不到环里的 SQE 内容。

`IORING_SETUP_SQPOLL` 更进一步：内核线程轮询 SQ，用户态连 `io_uring_enter` 都不用调（除了注册与等待完成），可见的 syscall 数量降到接近零。该标志在多数发行版上要求特权，普通用户 `io_uring_setup` 直接返回 `EPERM`，可用 `strace -e io_uring_setup` 验证。

### 归因错位：pid/tgid 在 worker 上下文里是谁

假设 agent 用 `kprobe:vfs_open` 记录“谁打开了什么”，取 `bpf_get_current_pid_tgid()` 作为进程标识。当打开动作发生在 `iou-wrk-1234` 上时，返回的是 worker 的 pid，`bpf_get_current_comm()` 返回 `iou-wrk-1234`，于是告警里出现一个不存在的“进程”，而真正的发起者从告警里消失。

凭据维度又制造了第二层混乱：worker 执行时 `current->cred` 被替换为请求者的凭据，所以基于 uid/gid 的过滤会把操作归到正确用户，看起来“正常”；而基于 pid 的关联（父子进程、会话、cgroup）全部错位。`bpf_get_current_cgroup_id()` 取的是 worker 所在 cgroup，与发起进程的 cgroup 也不一定相同。

可行的修正有三条：在 `io_uring_enter` 上记录“发起者 pid + ring fd”，再在 worker 侧用 ring 的 `ctx->task`（内核结构里的发起任务指针）做关联；用 `bpf_get_current_task()` 读 `task_struct` 里的 `io_uring` 上下文；或者干脆放弃 pid 关联，改用 inode + 时间窗做聚合。三条都要求 agent 显式支持 io_uring，而多数开源 agent 的默认规则集没有这一层。

### 可执行映射：memfd_create + fexecve 的审计样貌

`memfd_create("stage", MFD_CLOEXEC)` 返回一个匿名文件的 fd，内容只存在于内存与 swap，`/proc/<pid>/fd/<n>` 可读。配合 `MFD_ALLOW_SEALING` + `F_SEAL_WRITE` 可以防止内容被改写，这也是不少 loader 的做法。

执行靠 `fexecve(fd, argv, envp)`，glibc 在 Linux 3.19+ 上把它实现为 `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`。审计侧看到的是 `execveat`，`a0` 是 fd 数字、`a1` 为空字符串——**没有路径**。`/proc/<pid>/exe` 会显示 `/memfd:stage (deleted)`，`/proc/<pid>/maps` 里对应的可执行段路径也是 memfd 名。

LSM 的 `security_bprm_check` 仍然触发，`bprm->file` 指向 memfd 的 `struct file`，`dentry` 名是 `memfd:stage`；所以“从匿名文件执行”这件事在 LSM 层可见，但任何基于**路径前缀白名单**的规则都会放行。检测要落到 inode 与 `(deleted)` 标记上，而不是路径字符串。

一个实现约束：`MFD_CLOEXEC` 会在 exec 时关闭 fd，动态链接的 ELF 需要动态加载器重新打开 `/proc/self/fd/<n>`，因此要么不设 `MFD_CLOEXEC`，要么改用静态链接的 ELF；脚本类（shebang）几乎必然失败，因为解释器按路径打开文件。

### 容器与 capability：有 root 不等于能加载 BPF

Docker 默认 capability 集不含 `CAP_BPF`、`CAP_PERFMON`、`CAP_SYS_ADMIN`，因此在容器里 `BPF_PROG_LOAD` 一律 `EPERM`，即使 uid 是 0。要加载跟踪类程序，需要 `--cap-add=BPF --cap-add=PERFMON`，把程序 pin 到 `/sys/fs/bpf` 还需要挂载 bpffs（需要 `CAP_SYS_ADMIN`）。

`io_uring` 的情况相反：Docker 默认 seccomp 历史上放行 `io_uring_setup`，部分较新的运行时配置已把它列入拒绝列表，因此“能不能用”必须实测——直接调用看返回 `ENOSYS`（内核未编入）、`EPERM`（seccomp 或权限）还是 0。这个返回值本身就是 Triage 的一条判据。

`kernel.io_uring_disabled`（6.6+）是另一个闸门：值为 1 时只有 `CAP_SYS_ADMIN` 能用，值为 2 时所有进程都被拒绝。Ubuntu 24.04 的 6.8 内核提供该 sysctl，但默认值通常为 0；发行版与加固基线可能改过，必须现场读。

### 双模块互相看护的隐藏思路

目标不是“让程序不可见”，而是“让枚举接口返回的列表里没有自己”。`bpftool prog show` 走的是 `bpf(BPF_PROG_GET_NEXT_ID)`（cmd 11）逐个取 id，再用 `BPF_OBJ_GET_INFO_BY_FD`（cmd 15）取详情；`bpftool map show` 走 `BPF_MAP_GET_NEXT_ID`（cmd 12）。只要在 `bpf` 的入口处把这些 id 序列里的自身项跳过去，枚举就看不见。

以 LinkPro 为代表的公开设计用两个程序分工：模块 A 挂 kprobe 在 `__x64_sys_bpf` 上，改写 `BPF_PROG_GET_NEXT_ID`/`BPF_MAP_GET_NEXT_ID` 的返回，使自身 id 不被返回；模块 B 挂目录遍历类钩子（`getdents64` 或 `iterate_dir` 相关路径），隐藏 `/sys/fs/bpf` 下 pin 的文件名与 `/proc/<pid>/fd` 里的 `bpf-prog`/`bpf-map` 链接。两者通过一个 `BPF_MAP_TYPE_ARRAY` 共享状态，互为看护：卸载 A 则 B 的 id 暴露，卸载 B 则 A 的 pin 文件暴露。

设计约束比思路更重要：改写 `next_id` 必须保持单调递增，否则 `bpftool` 会在空转中报 `Invalid argument`；`BPF_OBJ_GET_INFO_BY_FD` 对未知 fd 要返回 `EBADF` 而不是 `ENOENT`，否则调用方会重试；内核对返回的 id 有范围校验，越界会直接失败。此外 `/proc/kallsyms` 里的 `bpf_prog_*` 地址段、`dmesg` 的加载日志、`/sys/kernel/btf` 下的类型信息都可能成为旁路证据。

### 检测侧：bpf() 审计、/sys/fs/bpf 与 io_uring 使用率

第一层是加载审计：`-a always,exit -F arch=b64 -S bpf -F a0=5 -k bpf_prog_load` 记录所有程序加载，`-F a0=0` 记录 map 创建，`-F a0=6` 记录 pin。注意 `bpftool` 自己也会调用 `bpf()`，所以检测行为本身会被记录——这是区分“管理员排查”与“攻击者加载”的关键上下文。

第二层是文件系统：`mount | grep bpf` 确认 bpffs 是否挂载，`find /sys/fs/bpf -maxdepth 3` 列出 pin 的文件，`ls -l /proc/*/fd 2>/dev/null | grep -E 'bpf-(prog|map)'` 找持有 fd 的进程。pin 文件被隐藏时，`/proc/<pid>/fd` 的符号链接仍是可靠旁路，因为链接目标由内核在 `readlink` 时生成。

第三层是 io_uring 使用率：`bpftrace -e 'tracepoint:syscalls:sys_enter_io_uring_enter { @[comm] = count(); }'` 统计调用频次；`/proc/<pid>/fdinfo` 里的 `SqHead`/`CqHead` 比值可以判断环是否在活跃提交。一个只做文件读写的进程突然出现 io_uring 环，且在 `auditd` 里没有任何对应的 `openat`，这个组合比任何单点都强。

第四层是执行链：`execveat` 的 `a0` 是 fd、`a1` 为空时，去 `/proc/<pid>/fd/<a0>` 与 `/proc/<pid>/exe` 交叉验证；`fanotify` 的 `FAN_OPEN_EXEC` 能在 exec 时拿到 inode，是路径审计失效后的替代。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（内核执行模型本身是否还给出观测盲区）｜L2 实现/库层（内核 5.15/6.8/6.12 的 BPF 与 io_uring 子系统、`CAP_BPF`、`io_uring_disabled` 的具体行为）｜L3 工具/环境层（Ubuntu 22.04/24.04 基线、容器 seccomp 与 capability、bpftool 与 auditd 规则）｜L4 题型/出题层（写 rootkit 还是读审计配置做判断）；盲区成因在 L1，能不能用取决于 L2 的 sysctl 与 L3 的容器策略。
- **L1｜io_uring 的提交与执行分离模型**：仍然成立。`io_uring_setup` 建环、`io_uring_enter` 提交、内核把需要等待的操作丢给 `iou-wrk-*` 执行，这套两段式在 5.15 与 6.8 上没有变化，所以 worker 内部的 `openat`/`statx` 仍然不经过发起进程的 syscall 入口，本文"auditd 只挂 `-S openat` 就一条记录都收不到"的结论继续成立。
- **L2｜`kernel.io_uring_disabled`**：窗口收窄。该 sysctl 从 6.6 引入，上游默认 0，Ubuntu 24.04 的 6.8 提供该文件但默认放行；2024 年后部分加固基线与发行版会把它设成 1 或 2，值 2 是"本次启动内所有进程都禁用且不可再改"，所以必须先 `cat /proc/sys/kernel/io_uring_disabled` 再谈路线，不能按发行版猜。
- **L2｜`CAP_BPF` 与 `unprivileged_bpf_disabled`**：仍然成立。5.8 把权限拆细后，加载跟踪类程序要 `CAP_BPF` 加 `CAP_PERFMON`，而 Docker 默认 capability 集不含这三者，容器里 uid 为 0 也照样 `EPERM`；`unprivileged_bpf_disabled` 取值 2 表示本次启动不可再放开，本文"先读 sysctl 再判断能不能加载"的步骤今天一个字都不用改。
- **L3｜BPF LSM 的启用条件**：条件可用。`security_*` 钩子从 5.7 起就有，但要内核 `CONFIG_BPF_LSM=y` 且启动参数 `lsm=` 列表里带 `bpf`；Ubuntu 22.04 的 5.15 通常需要显式加 `lsm=bpf`，24.04 的 6.8 多数已把 `bpf` 列入，判据是 `cat /sys/kernel/security/lsm` 的输出里有没有这一项。
- **L3｜`memfd_create` 加 `fexecve` 的审计样貌**：仍然成立。glibc 在 Linux 3.19 起把 `fexecve` 实现为 `execveat(fd, "", AT_EMPTY_PATH)`，审计侧看到的仍是 `a0` 是 fd、`a1` 为空串、`/proc/<pid>/exe` 指向 `/memfd:name (deleted)`；2023 年后 fanotify 的 `FAN_OPEN_EXEC` 成为路径审计失效后的替代观测点，因为它拿的是 inode 而不是路径字符串。
- **L3｜容器里 io_uring 的可用性**：条件可用。Docker 默认 seccomp 在 2024 年前后的运行时配置里已有把 `io_uring_setup` 列入拒绝的版本，具体以 `docker info` 显示的 seccomp 状态与 moby 默认 profile 为准；唯一可靠的判据仍是直接调用看返回码，`ENOSYS` 表示内核未编入、`EPERM` 表示被 seccomp 或权限拦住、返回 0 才代表能用。
- **L3｜双模块隐藏与 `BPF_PROG_GET_NEXT_ID`**：仅历史题。改写 `next_id` 让自身 id 不被返回的公开设计（LinkPro 一类）在 5.15 与 6.8 上仍能跑通，但它要求 kprobe 挂在 `bpf()` 上改返回值、必须有 `CAP_SYS_ADMIN`，实战与出题都少见；检测侧不需要跟着它走，`ls -l /proc/*/fd` 里的 `bpf-prog` 链接仍是可靠旁路。
- **L4｜题型迁移**：条件可用。2023 年后这类题从"写一个隐藏模块"转向"给一份 auditd 规则集与 `/proc/<pid>/fdinfo`，判断攻击者走的是哪条 syscall 路径"，纯内核利用题基本绝迹；判据是 fdinfo 里有没有 `SqHead` 与 `CqHead`，有环且审计里没有对应 `openat` 就是本文的场景。
- **验证**：`uname -r` 定内核、`cat /proc/sys/kernel/io_uring_disabled`（无此文件即低于 6.6）、`grep -E 'CapEff' /proc/self/status` 看 bit 39 与 bit 38、`cat /sys/kernel/security/lsm` 看 bpf 是否在列，四条一分钟内读完；再写一个只做一次 `open` 的小程序分别用普通 `openat` 与 io_uring 各执行一次，`strace -f -e trace=io_uring_setup,io_uring_enter,openat` 对照哪条路径没有 openat 记录。

## 攻击链与解题流程

### Step 1 盘点监控栈与内核能力
**目的**：确认是否存在 eBPF 监控、它挂在哪些点、当前进程有没有加载权限。
**命令**：

```bash
uname -r
cat /proc/sys/kernel/unprivileged_bpf_disabled
cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo "no io_uring_disabled (kernel < 6.6)"
cat /sys/kernel/security/lsm 2>/dev/null
ls -l /sys/kernel/btf/vmlinux 2>/dev/null
mount | grep -E 'bpf|tracefs|debugfs'
ps -eo pid,comm | grep -Ei 'falco|tetragon|tracee|bpftrace|sysdig'
command -v bpftool && bpftool prog show 2>&1 | head -20
grep -E 'CapEff|Seccomp' /proc/self/status
```

**失败分支**：`bpftool` 不存在时用 `ls /sys/fs/bpf` 与 `ps` 间接判断；`bpftool prog show` 返回 `Operation not permitted` 说明缺 `CAP_BPF`，改为只读 `/proc/*/fd` 与 `/sys/fs/bpf`；`/sys/kernel/btf/vmlinux` 缺失说明内核没开 BTF，fentry/LSM 类程序根本加载不了，可排除这一路监控。

### Step 2 盘点审计规则与 syscall 覆盖
**目的**：确定 auditd 到底记了哪些 syscall，找出 `io_uring` 与 `bpf` 是否在覆盖范围内。
**命令**：

```bash
auditctl -s
auditctl -l | grep -E 'bpf|io_uring|memfd|execveat|openat'
grep -rE 'io_uring|bpf' /etc/audit/rules.d/ 2>/dev/null | head
systemctl is-active auditd
ausearch -m EXECVE -ts recent 2>/dev/null | tail -5
```

**失败分支**：`auditctl -l` 返回 `No rules` 说明审计只开了默认规则集（登录、用户管理等），文件与进程维度基本空白；`/etc/audit/rules.d/` 有规则但 `auditctl -l` 为空，说明 `augenrules` 没加载或 auditd 未启动，检查 `systemctl status auditd` 与 `/var/log/audit/audit.log` 是否存在。

### Step 3 做一次 io_uring 可观测性对照实验
**目的**：用同一个“打开文件”动作分别走 `openat` 与 io_uring，对比 auditd 与 strace 的记录差异。
**命令**：

```bash
sudo apt-get install -y liburing-dev >/dev/null 2>&1
cat > /tmp/ioopen.c <<'EOF'
#include <liburing.h>
#include <fcntl.h>
#include <stdio.h>
int main(void){
    struct io_uring ring;
    if (io_uring_queue_init(8, &ring, 0) < 0) { perror("queue_init"); return 1; }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_openat(sqe, AT_FDCWD, "/etc/hostname", O_RDONLY, 0);
    io_uring_submit(&ring);
    struct io_uring_cqe *cqe;
    io_uring_wait_cqe(&ring, &cqe);
    printf("openat_via_uring res=%d\n", cqe->res);
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);
    return 0;
}
EOF
gcc -O2 -o /tmp/ioopen /tmp/ioopen.c -luring
strace -f -e trace=openat,io_uring_setup,io_uring_enter -o /tmp/io.strace /tmp/ioopen
grep -E 'io_uring|openat' /tmp/io.strace
ausearch -ts recent -k openat 2>/dev/null | tail -3
```

**失败分支**：`io_uring_queue_init` 返回 `EPERM` 说明被 seccomp 或 `kernel.io_uring_disabled` 拦住，改用 `-1` 参数确认是策略还是内核不支持；`strace` 里既没有 `io_uring_enter` 也没有 `openat`，说明 `IORING_SETUP_SQPOLL` 生效（strace 默认不跟内核线程），此时看 `/proc/<pid>/fdinfo` 的 `SqTail` 是否推进。

### Step 4 验证 memfd 执行与 execveat 记录
**目的**：确认无文件执行在 auditd 与 `/proc` 里分别留下什么，理解“路径为空”的成因。
**命令**：

```bash
cat > /tmp/memexec.c <<'EOF'
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
extern char **environ;
int main(void){
    int fd = memfd_create("stage", 0);
    char buf[65536]; ssize_t n;
    int src = open("/bin/true", O_RDONLY);
    while ((n = read(src, buf, sizeof buf)) > 0) write(fd, buf, n);
    lseek(fd, 0, SEEK_SET);
    char *argv[] = {"stage", NULL};
    fexecve(fd, argv, environ);
    perror("fexecve"); return 1;
}
EOF
gcc -O2 -o /tmp/memexec /tmp/memexec.c
/tmp/memexec & sleep 0.2; p=$!
readlink -f /proc/$p/exe 2>/dev/null; grep -i memfd /proc/$p/maps 2>/dev/null | head -3
ausearch -m EXECVEAT,EXECVE -ts recent 2>/dev/null | tail -10
```

**失败分支**：`fexecve` 报 `ETXTBSY` 或 `ENOEXEC`，多半是 `memfd_create` 用了 `MFD_CLOEXEC` 导致动态加载器打不开 fd，去掉该标志重试；动态链接的 ELF 仍失败时改用静态二进制（`gcc -static`），或把 `/bin/true` 换成静态编译的测试程序。

### Step 5 评估隐藏方案可行性并自检
**目的**：判断“双模块自隐藏”在当前内核与权限下是否能落地，以及自检时会暴露什么。
**命令**：

```bash
capsh --print | grep -E 'Current:|Bounding'
ls /sys/fs/bpf 2>/dev/null | head
bpftool prog show 2>/dev/null | grep -E 'kprobe|tracepoint' | head
cat /proc/kallsyms | grep -c 'bpf_prog_'
dmesg 2>/dev/null | grep -iE 'bpf|io_uring' | tail -5
```

**失败分支**：`capsh` 显示无 `cap_bpf` 时双模块方案不可行，退回用户态 hook；`/proc/kallsyms` 里 `bpf_prog_` 计数在加载前后不变，说明 JIT 未开启或程序未驻留，检查 `/proc/sys/net/core/bpf_jit_enable`；`dmesg` 受限（`kernel.dmesg_restrict=1`）时改用 `journalctl -k`。

## 常见变体与绕过

1. **`IORING_OP_OPENAT` 代替 `openat`** → 需要能创建 io_uring（非禁用状态）→ 与主线差异：auditd 零记录，LSM 仍触发但归因到 worker。
2. **`IORING_SETUP_SQPOLL` 全轮询** → 需要特权 → 差异：连 `io_uring_enter` 都消失，用户态只剩 `mmap` 与 setup。
3. **`ioring_cmd`/passthrough 类操作** → 面向 NVMe 等设备 → 差异：绕过 VFS 层部分钩子，但需要对应设备与特权。
4. **老接口 `io_submit`（AIO）** → 5.x 内核仍可用 → 差异：同样在 worker 上下文执行，auditd 对 `io_submit` 的覆盖取决于规则，常被忽略。
5. **`memfd_create` + `fexecve`** → 需要能写 memfd 与执行 → 差异：路径审计失效，只能靠 inode/`(deleted)` 标记。
6. **`pidfd_getfd` 偷 fd** → 需要 `ptrace` 权限或同用户 → 差异：绕过文件路径审计，直接复用已打开的描述符，`/proc` 侧无新记录。
7. **`open_by_handle_at`** → 需要 `CAP_DAC_READ_SEARCH` → 差异：文件句柄来自 `name_to_handle_at`，不经过路径解析，`fanotify` 与 LSM 的路径钩子都可能漏。
8. **静态 musl/Go 二进制** → 无 libc 可 hook → 差异：所有用户态 LD_PRELOAD 类监控失效，只剩内核层可见。
9. **容器内降级** → 无 `CAP_BPF` 时无法加载 eBPF → 差异：改用 `ptrace`/`LD_PRELOAD`，观测面从内核转到用户态。
10. **`kernel.io_uring_disabled=2` 环境** → 完全禁用 → 差异：只能回到传统 syscall，盲区消失，需换别的入口（如 `memfd` 或 `process_vm_writev`）。

## 工具与脚本模板

- **`bpftool`** — 枚举程序、映射、链路与 pin 文件，判断监控是否在位 — 关键参数：`bpftool prog show`、`bpftool map show`、`bpftool net`、`bpftool feature probe`。
- **`bpftrace`** — 一行式内核追踪，验证某个 syscall 是否真的被调用 — 关键参数：`bpftrace -l 'tracepoint:syscalls:*openat*'`、`-e '...'`。
- **`auditctl` / `ausearch`** — 规则管理与事件检索 — 关键参数：`auditctl -l`、`ausearch -k <key> -i`、`aureport --summary`。
- **`liburing`（含 `io_uring-cp` 示例）** — 构造 io_uring 操作的参考实现 — 关键参数：`./io_uring-cp <src> <dst>`，观察 fdinfo 变化。
- **`fio`** — 用 `--ioengine=io_uring` 生成大规模 io_uring 流量做对照 — 关键参数：`fio --name=t --ioengine=io_uring --rw=randread --size=16m --bs=4k`。
- **`strace`** — 看 syscall 入口，确认 `io_uring_enter` 与 `openat` 的缺失 — 关键参数：`strace -f -e trace=io_uring_setup,io_uring_enter,openat,execveat`。
- **`perf`** — 用 `sched:sched_process_exec` 补 exec 侧观测 — 关键参数：`perf trace -e sched:sched_process_exec`。
- **`sysdig`/`falco`** — 现成的 syscall 与容器行为监控，用于对照“默认规则能看见什么” — 关键参数：`falco -r rules.yaml`、`sysdig -p '%proc.name %evt.type'`。
- **Tracee** — 基于 eBPF 的运行时安全，覆盖 syscall 与部分 LSM 事件 — 关键参数：`tracee --events openat,execve --output json`。
- **Tetragon** — 以 eBPF + LSM 为核心的执行期策略引擎 — 关键参数：`tetra tracingpolicy list`、`tetra getevents`。
- **`capsh`** — 查看当前 capability 集，判断能否加载 BPF — 关键参数：`capsh --print`、`capsh --decode=<hex>`。
- **`memfd` 测试程序** — 验证无文件执行链路 — 关键参数：`memfd_create` 不带 `MFD_CLOEXEC`，配合 `fexecve`。
- **`readelf`/`objdump`** — 确认二进制是静态还是动态，决定 memfd 执行是否可行 — 关键参数：`readelf -d <bin> | head`。

监控面体检脚本（Python 3，仅读 `/proc`、`/sys`、`/etc`，输出一张“层 × 状态”表；不需要 root，越权项标记 `denied`）：

```python
#!/usr/bin/env python3
"""统计 eBPF/io_uring 观测面；只读，不修改系统。"""
import glob, json, os, sys

def read(path, default=None):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return default

def bpffs():
    mounts = read("/proc/mounts", "") or ""
    return [l.split()[1] for l in mounts.splitlines() if " bpf " in l]

def rings():
    """扫描 /proc/*/fdinfo，按 SqHead 字段判断 io_uring 环。"""
    out = []
    for p in glob.glob("/proc/[0-9]*/fdinfo/*"):
        txt = read(p)
        if txt and "SqHead" in txt:
            pid = p.split("/")[2]
            comm = read(f"/proc/{pid}/comm", "?")
            out.append({"pid": int(pid), "comm": comm, "fdinfo": p})
    return out

def memfd_exec():
    hits = []
    for p in glob.glob("/proc/[0-9]*/exe"):
        tgt = read(p)
        if tgt and ("/memfd:" in tgt or "(deleted)" in tgt):
            hits.append({"pid": int(p.split("/")[2]), "exe": tgt})
    return hits

def audit_rules():
    txt = read("/etc/audit/audit.rules", "") or ""
    for f in glob.glob("/etc/audit/rules.d/*.rules"):
        txt += read(f, "") or ""
    return {k: (k in txt) for k in ("-S bpf", "io_uring", "memfd_create", "execveat")}

print(json.dumps({
    "kernel": read("/proc/sys/kernel/osrelease"),
    "unprivileged_bpf_disabled": read("/proc/sys/kernel/unprivileged_bpf_disabled"),
    "io_uring_disabled": read("/proc/sys/kernel/io_uring_disabled"),
    "lsm": read("/sys/kernel/security/lsm"),
    "btf": os.path.exists("/sys/kernel/btf/vmlinux"),
    "bpffs": bpffs(),
    "audit_rules": audit_rules(),
    "io_uring_rings": rings()[:20],
    "memfd_exec": memfd_exec(),
}, indent=2, ensure_ascii=False))
```

I/O 说明：输入全部来自 `/proc` 与 `/sys` 的只读文件；输出为 JSON，`io_uring_rings` 与 `memfd_exec` 为空表示当前没有活跃 ring 或匿名执行；`audit_rules` 的四个布尔值直接对应“auditd 能否看见 bpf 加载、io_uring、memfd 创建与 execveat”。权限不足时相应字段为 `null`，这本身说明观测面存在缺口。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 以为 auditd 能看到 io_uring 的 openat | 规则配了 `-S openat` 却零记录 | 跑 Step 3 的程序，对比 `ausearch -k openat` 与 `strace` 输出 |
| 以为 LSM 钩子对 io_uring 不触发 | 实际触发了，但 pid 是 `iou-wrk-*` | `bpftrace -e 'kprobe:vfs_open { printf("%d %s\n", pid, comm); }'` 观察 comm |
| 用 `bpftool` 判断“没有 eBPF 程序” | 非 root 下 `bpftool` 直接报权限错误 | `capsh --print` 确认 `cap_bpf`，或换 root 重跑 |
| 认为 `unprivileged_bpf_disabled=0` 就能随便加载 | 跟踪类程序仍被 `EPERM` 拒绝 | `bpftool feature probe` 看各类程序的 allowed 状态 |
| 忽略 `/sys/fs/bpf` 未挂载 | pin 到 `/sys/fs/bpf/x` 返回 `ENOENT` | `mount \| grep bpf`，未挂载先 `mount -t bpf bpf /sys/fs/bpf` |
| memfd 用 `MFD_CLOEXEC` 后 exec 失败 | `fexecve` 报 `ENOEXEC` 或 loader 报错 | 去掉标志重编译，或改静态 ELF；`readlink /proc/<pid>/exe` 对照 |
| 把 `(deleted)` 路径当白名单通过 | 基于路径前缀的放行规则被绕过 | `ls -l /proc/<pid>/exe` 看是否指向 `/memfd:`，改用 inode 判定 |
| 以为容器里 root 就能 `bpftool` | `EPERM`，默认 cap 集不含 `CAP_BPF` | `capsh --print` 与 `docker run --rm alpine capsh --print` 对照 |
| 在 5.15 内核用 `BPF_TRACE_KPROBE_MULTI` | `EINVAL`，该特性 5.18 才有 | `uname -r` 与 `/sys/kernel/btf/vmlinux` 双重确认 |

## 进阶方向

1. **io_uring 内核路径**：读 `io_uring/io_uring.c` 与 `io-wq.c`，理解 `io_wq_enqueue` 如何决定内联执行还是入队，这决定了哪些操作会留下 syscall 痕迹。
2. **BPF LSM 的启用条件**：读 `Documentation/bpf/bpf_lsm.rst` 与 `security/bpf/hooks.c`，理解 `lsm=bpf` 与 `CONFIG_BPF_LSM` 的关系，避免误判“LSM agent 在运行”。
3. **epoll 与 io_uring 的语义差异**：从 `IORING_OP_POLL_ADD` 入手，理解为什么网络侧监控（基于 socket syscall）对 io_uring 连接的可见性更差。
4. **主流 agent 的覆盖矩阵**：对比 Falco（syscall 驱动）、Tetragon（LSM 为主）、Tracee（混合）对 io_uring 与 memfd 的实际覆盖，找出规则集的空白。
5. **JIT 与 kallsyms**：研究 `bpf_jit_enable`、`bpf_jit_harden` 与 `/proc/kallsyms` 的关系，理解自隐藏方案在加固内核上的失效点。

## 参考来源

- [bpf(2) - perform a command on an extended BPF map or program](https://man7.org/linux/man-pages/man2/bpf.2.html) （访问于 2026-12-13）
- [io_uring(7) - asynchronous I/O facility](https://man7.org/linux/man-pages/man7/io_uring.7.html) （访问于 2026-12-13）
- [io_uring_setup(2) - setup a context for performing asynchronous I/O](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html) （访问于 2026-12-13）
- [memfd_create(2) - create an anonymous file](https://man7.org/linux/man-pages/man2/memfd_create.2.html) （访问于 2026-12-13）
- [execveat(2) - execute a program relative to a directory file descriptor](https://man7.org/linux/man-pages/man2/execveat.2.html) （访问于 2026-12-13）
- [capabilities(7) - Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html) （访问于 2026-12-13）
- [Linux kernel BPF documentation](https://docs.kernel.org/bpf/) （访问于 2026-12-13）
- [eBPF - what is eBPF](https://ebpf.io/what-is-ebpf/) （访问于 2026-12-13）
- [liburing - io_uring library and examples](https://github.com/axboe/liburing) （访问于 2026-12-13）
