---
title: "CTF Pwn - process_vm_readv/writev：跨进程内存原语与 ptrace 边角"
categories: ["pwn"]
topics:
  - "process_vm_readv/writev 的 syscall 实现与 iovec 校验"
  - "access_process_vm 与 get_user_pages_remote 的权限门"
  - "ptrace 的 PTRACE_PEEK/POKE 与 PTRACE_SEIZE 差异"
  - "/proc/pid/mem 的 open 权限与 ptrace_may_access、yama ptrace_scope 与 dumpable 位"
  - "跨进程原语在容器与 userns 里的边界"
signals:
  - "/proc/sys/kernel/yama/ptrace_scope 为 1 或 2，说明 ptrace 受血缘限制"
  - "/proc/self/status 里 Dumpable 为 0，导致 /proc/pid/mem 打不开"
  - "process_vm_readv 返回 -EPERM 或 -EFAULT，需要先判 ptrace_may_access 失败原因"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - process_vm_readv/writev：跨进程内存原语与 ptrace 边角

> **适用版本**：Linux 5.4–6.12，x86_64 与 i386/arm64 的 syscall 表；5.10 起 process_vm 走 `pin_user_pages_remote`，5.4 仍用 `get_user_pages_remote`；`access_process_vm` 与 `access_remote_vm` 两符号长期并存
> **最后更新**：2026-12-10
> **覆盖**：三条跨进程原语的权限门与 errno 语义、ATTACH 与 SEIZE 的差异、yama 与 dumpable、容器与 userns 边界、利用链与观测手段
> **参考**：man 2 process_vm_readv、man 2 ptrace、Linux 源码 mm/process_vm_access.c 与 kernel/ptrace.c、Yama LSM 内核文档、Docker 默认 seccomp profile

**本文边界**：只讨论"一个进程合法/非法地读写另一个进程地址空间"这条面，以及它在提权链和 CTF 题型里的用法。内核堆 UAF、eBPF、页表改写属于别的路线，本文不展开。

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

这类题目的失败大多不是 exploit 写错，而是权限门没过或地址选错。先按 errno 归类到某一层，再决定是补权限、换原语还是换地址。

**信号：ptrace_scope 非 0**
读 `/proc/sys/kernel/yama/ptrace_scope`：1 只放行血缘与 `PR_SET_PTRACER` 例外，2 必须持有 `CAP_SYS_PTRACE`，3 连例外都不看。值不是 0 时，先确认 tracer 与目标的父子关系，再谈读内存。

**信号：Dumpable 为 0**
`/proc/<pid>/status` 的 `Dumpable: 0` 来自 setuid/setgid 的 execve，或目标自己调过 `prctl(PR_SET_DUMPABLE, 0)`。此时 `mm_access()` 一律拒绝，打开 `/proc/pid/mem` 得到 `EACCES`。

**信号：process_vm_readv 返回 EPERM**
不要急着改 exploit：`EPERM` 可能来自 seccomp 的 `SCMP_ACT_ERRNO`，也可能是内核把 `mm_access()` 的 `EACCES` 显式改写成 `EPERM`。先看 `Seccomp` 字段与 `CapEff`，再看 yama。

**信号：返回 EFAULT 而不是 EPERM**
说明权限层已经过了，问题在地址：目标页未映射、目标 VMA 只读（writev 无 `FOLL_FORCE`）、或本地 iovec 指向不可写缓冲。按 `/proc/<pid>/maps` 切块重试。

**信号：/proc/pid/mem 能 open 但 read 得 EIO**
open 已通过，`read` 时 `access_remote_vm()` 返回 0 字节，通常是地址落在空洞或写在只读共享页上。用 `lseek` 跳到 VMA 段首再读。

**判读顺序**
seccomp → capability → yama → dumpable → VMA 是否存在。前四层失败都发生在 syscall 入口，不会产生缺页或页错误；第五层才会表现为 `EFAULT`/`EIO`。

## 核心知识点

### 1. syscall 入口与 iovec 校验

```c
/* x86_64: 310 readv / 311 writev; i386: 347/348; arm64: 270/271 */
long process_vm_readv(pid_t pid, const struct iovec *lvec, unsigned long liovcnt,
                      const struct iovec *rvec, unsigned long riovcnt,
                      unsigned long flags);  /* flags 非 0 即 -EINVAL */
```

- 两个系统调用都在 `mm/process_vm_access.c`，共用 `process_vm_rw()`，只差最后一个 `vm_write` 参数；readv 时本地 iovec 是 `ITER_DEST`，writev 时是 `ITER_SOURCE`。
- `flags != 0` 直接 `-EINVAL`；本地 iovec 由 `import_iovec()` 解析，远端由 `iovec_from_user()` 解析，`in_compat_syscall()` 为真时按 32 位 `compat_iovec` 布局读。
- 条数上限 `UIO_MAXIOV`（1024），总长被 `MAX_RW_COUNT`（0x7ffff000）截断；任何一条 `iov_len` 让计数溢出都按 `-EINVAL` 处理。
- 拷贝 iovec 数组失败是 `-EFAULT`，链路中途 pin 页失败也是 `-EFAULT`，不要把这两处混为一谈。
- `process_vm_rw_core()` 先 `find_get_task_by_vpid(pid)`，拿不到 task 是 `-ESRCH`；随后 `mm_access(task, PTRACE_MODE_ATTACH_REALCREDS)`。
- 源码里有一行显式改写：`if (rc == -EACCES) rc = -EPERM;`，注释说明 EPERM 更贴合"拒绝访问他人内存"的语义，这是用户态总看到 EPERM 的原因。
- 页数 `nr_pages` 由远端 `iov_base + iov_len` 反推：栈上数组 `PVM_MAX_PP_ARRAY_COUNT`（16）项，超出改 kmalloc，上限 `PVM_MAX_KMALLOC_PAGES`（2 页），再超就是 `-ENOMEM`。
- 真正取页是 `pin_user_pages_remote(mm, pa, pinned_pages, flags, ...)`，writev 时置 `FOLL_WRITE`；返回值 ≤0 立即 `-EFAULT`，所以未映射页的错误码是 EFAULT 而非 EIO。
- 返回值有陷阱：`total_len` 只在拷贝成功时递减，只要拷过一字节就返回字节数；第二个 iovec 的 EFAULT 会被掩盖成短读，必须自己拿返回值和 `iov_len` 之和比对。

### 2. access_process_vm 与取页路径

- 6.6 的 `access_process_vm(tsk, addr, buf, len, gup_flags)` 只做 `get_task_mm`、`__access_remote_vm`、`mmput`，函数体里没有任何权限判断，还带 `EXPORT_SYMBOL_GPL` 给模块用。
- 真正的门在调用者：`ptrace_access_vm()` 要求 `tsk->ptrace`、`current == tsk->parent`，且 `get_dumpable(mm) == SUID_DUMP_USER` 或 `ptracer_capable(tsk, mm->user_ns)`；任一不满足返回 0，不是负 errno。
- `__access_remote_vm()` 持 `mmap_read_lock_killable`，先 `vma_lookup` 再 `expand_stack`，循环里每次 `get_user_page_vma_remote(mm, addr, gup_flags, &vma)` 取一页。
- 取到页后经 `kmap` 用 `copy_from_user_page`/`copy_to_user_page` 搬运；写路径额外 `set_page_dirty_lock`，把页标脏。
- `gup_flags` 决定能不能写：ptrace 与 `/proc/pid/mem` 都带 `FOLL_FORCE`，它绕过 `check_vma_flags` 的 `VM_WRITE` 检查，并允许对私有只读页破 COW。
- `process_vm_writev` 只带 `FOLL_WRITE` 没有 `FOLL_FORCE`，写只读私有映射直接失败；这是三条原语最实用的分水岭。
- `access_remote_vm()` 返回实际字节数，0 表示 VMA 不存在或取页失败；`mem_rw()` 与 `ptrace_readdata()` 都把 0 转成 `-EIO`。
- 版本差异：5.4 的 process_vm 调 `get_user_pages_remote`，5.10 起换成 `pin_user_pages_remote`，配 `unpin_user_pages_dirty_lock(pages, n, vm_write)` 解 pin 并按需标脏。
- pin 的副作用：对目标 `MAP_SHARED` 的可写文件映射做 writev，脏页会进 page cache，等于借目标的映射写文件内容，CTF 里常用来改配置或脚本。
- 内核线程、僵尸进程的 `get_task_mm` 为空，`access_process_vm` 返回 0，调用方看到的就是 EIO，而不是 ESRCH。
- 遇到底端接近 `[stack]` 的地址，`expand_stack()` 会顺手扩栈，所以读栈低端几百字节也能成功；这是 `access_remote_vm` 与裸 `get_user_pages` 的行为差别之一。
- `access_process_vm` 收 `task_struct *`，`access_remote_vm` 收 `mm_struct *`；已经持有 mm 时用后者能省一次 `get_task_mm`/`mmput`，模块里更常见。
- `get_user_pages_remote` 的 `locked` 出参会告诉调用方 mmap_lock 是否仍被持有，`process_vm_rw_single_vec` 靠它决定要不要 `mmap_read_unlock`；漏解锁会挂死而不是报权限错。
- `__access_remote_vm` 的注释是 "ignore errors, just check how much was successfully transferred"，所以短路时返回已拷字节数，调用方必须自己判 0。
- `VM_IO|VM_PFNMAP` 段（vfio、`/dev/mem` 一类）会走 `vma->vm_ops->access` 回调，读写的是 MMIO 而不是 RAM，读出的值可能每次都不一样。

### 3. ptrace PEEK/POKE 与 ATTACH/SEIZE

- 请求号：`PTRACE_PEEKTEXT/PEEKDATA/PEEKUSER` 为 1/2/3，`POKETEXT/POKEDATA/POKEUSER` 为 4/5/6，`PTRACE_ATTACH` 为 16，`PTRACE_SEIZE` 为 0x4206，`PTRACE_INTERRUPT` 为 0x4207，`PTRACE_LISTEN` 为 0x4208。
- PEEK/POKE 落到 `generic_ptrace_peekdata()`/`generic_ptrace_pokedata()`，每次按 `sizeof(long)` 调 `ptrace_access_vm(..., FOLL_FORCE[, FOLL_WRITE])`，不经过 `copy_from_user`。
- 长度不足即 `-EIO`：跨页、落在空洞、目标 mm 不存在，全都表现成 EIO 而不是 EFAULT，这是排障时最容易误判的一处。
- PEEK 用返回值传数据，`-1` 可能是合法值；调用前必须 `errno = 0`，返回 -1 后再看 errno 是否被置位。
- 进入 `arch_ptrace` 前统一走 `ptrace_check_attach(child, false)`，tracee 必须处于 `TASK_TRACED`，否则 `-ESRCH`；`PTRACE_KILL` 与 `PTRACE_INTERRUPT` 例外，走 `ignore_state = true`。
- `PTRACE_ATTACH` 在 `ptrace_attach()` 里 `send_sig_info(SIGSTOP)` 把目标打进 group-stop；`PTRACE_SEIZE` 只置 `PT_SIEZED` 标志，不发信号，源码注释写着 "SEIZE doesn't trap tracee on attach"。
- SEIZE 之后要停住目标必须 `PTRACE_INTERRUPT`；INTERRUPT 与 LISTEN 在非 SEIZE 连接上直接 `-EIO`，因为函数开头就是 `if (!seized) break;`。
- 已被 trace 的 task 再次 ATTACH 返回 `-EPERM`；`PF_KTHREAD`、同一线程组、`exit_state` 非零同样是 EPERM，全部在 `ptrace_attach()` 里提前拦掉。
- POKE 能改私有只读页（COW），改不动只读 `MAP_SHARED` 映射；改完代码页不恢复可执行权限，目标下一步就崩在 W^X。
- `current != tsk->parent` 时 `ptrace_access_vm` 返回 0，PEEK 得到 EIO：DETACH 后 fd 还在、或换一个线程当 tracer 都会踩到这条。
- 批量搬寄存器用 `PTRACE_GETREGSET`/`PTRACE_SETREGSET`，x86_64 的 `NT_PRSTATUS` 一次 27 个 8 字节，比逐字 POKE 快，也同受 `ptrace_check_attach` 约束。
- `PTRACE_PEEKUSER`/`POKEUSER` 的地址是 `struct user` 内的偏移（x86_64 从 `offsetof(struct user, regs)` 起算），不是进程虚拟地址，越界一样 EIO。
- ATTACH 后必须 `waitpid` 收掉那次 SIGSTOP，否则下一次 `PTRACE_CONT` 会把 SIGSTOP 投递给目标，表现为目标莫名停住。
- `PTRACE_O_TRACESYSGOOD` 让 syscall-stop 的 SIGTRAP 带 0x80，配合 `PTRACE_SYSCALL` 才能把系统调用停点与普通断点分开。

### 4. /proc/pid/mem 的 open 与读写

- `mem_open()` → `__mem_open(inode, file, PTRACE_MODE_ATTACH)` → `proc_mem_open()` 执行 `mm_access(task, mode | PTRACE_MODE_FSCREDS)`；这里用 fsuid/fsgid，而 process_vm 用 real uid。
- open 失败返回 `-EACCES`（`mm_access` 原样错误），与 process_vm 的 EPERM 不同；同一套门，两种 errno。
- 成功后 `file->private_data` 保存 `mmgrab` 过的 mm，并置 `FMODE_UNSIGNED_OFFSET`，允许负的 `loff_t` 偏移被当作无符号处理。
- read/write 阶段不再复查凭证：`mem_rw()` 只用 `access_remote_vm(mm, addr, page, len, FOLL_FORCE | write ? FOLL_WRITE : 0)` 按页搬，一次最多 `PAGE_SIZE`。
- 目标地址不可达时 `access_remote_vm` 返回 0，且此前没拷到数据 → `-EIO`；拷过一部分则返回已拷字节数，与普通文件短读同形。
- 打开后目标 execve 会换新 mm，旧 fd 仍指向旧 mm：读到的是旧布局甚至已回收页，"尽早 open"类题目的核心就在这里。
- 写只读私有映射靠 `FOLL_FORCE` 破 COW 成功，写只读共享映射仍 EIO；写 `PROT_NONE` 页同样失败。
- 与 process_vm 的分工：mem 没有 1024 条 iovec 上限、没有 flags 校验、按页流式；process_vm 一次多段、少一次 open，但受 iovec 与总长限制。
- 读大段时按 `/proc/<pid>/maps` 的 VMA 切块，`lseek` 到段首再 `read`，比逐页试探快一个量级，也不会把空洞误判成"目标已退出"。
- `mem_read`/`mem_write` 的 `-EIO` 只说明这一页不可达，fd 本身没坏；把 EIO 当成权限失败去补 capability 是常见弯路。
- `llseek` 只改 `f_pos` 不做校验，负偏移靠 `FMODE_UNSIGNED_OFFSET` 变成巨大正数，真正失败要到 `read` 时才暴露成 EIO。
- 跨页写会按页拆成多次 `access_remote_vm`，中途失败时前面已写的部分不回滚，写之前最好先读一遍确认整段可写。
- 对 `VM_IO|VM_PFNMAP` 段，mem 也走 `vma->vm_ops->access`，读写的是设备 MMIO；同一地址连读两次可能不同，别把它当成内存证据。
- `O_RDONLY` 打开 mem 仍要 `PTRACE_MODE_ATTACH`，只读不是降级权限；只想要内存布局就用 `/proc/<pid>/maps`，那一层只要 `PTRACE_MODE_READ`。

### 5. yama 与 dumpable 位

- `ptrace_scope`：0 关闭，1 只放行血缘（`YAMA_SCOPE_RELATIONAL`，编译期与 Ubuntu 默认值），2 必须 `CAP_SYS_PTRACE`（`YAMA_SCOPE_CAPABILITY`），3 完全禁止 ATTACH。
- Yama 钩子只在 `mode & PTRACE_MODE_ATTACH` 时生效；`PTRACE_MODE_READ` 的 `/proc/pid/maps`、`stat` 等不受限，所以"能读 maps"不等于"能读 mem"。
- scope 1 的放行条件是三者之一：`task_is_descendant(current, child)`、`ptracer_exception_found()`、`ns_capable(child->cred->user_ns, CAP_SYS_PTRACE)`。
- scope 2 只认最后一条；scope 3 连例外都不看，直接 `-EPERM`。写 sysctl 需要 `CAP_SYS_PTRACE`，且一旦写成 3，`max_scope` 逻辑会把上界锁死，回不去。
- 例外由**目标**调 `prctl(PR_SET_PTRACER, tracer_pid)` 注册，任意 tracer 用 `PR_SET_PTRACER_ANY`（-1）；该 prctl 号是 0x59616d61。
- dumpable：execve 一个 setuid/setgid 程序会把 mm 的 dumpable 清 0，`/proc/<pid>/status` 的 `Dumpable` 随之变 0，`prctl(PR_SET_DUMPABLE, 1)` 可恢复。
- `__ptrace_may_access()` 的顺序：同线程组直接放行 → uid/gid 全等 → `ns_capable(CAP_SYS_PTRACE)` → dumpable 检查 → `security_ptrace_access_check()`（Yama 在这一层）。
- 两种 creds 模式不能混：`ATTACH_REALCREDS` 用 real uid（process_vm、attach），`ATTACH_FSCREDS` 用 fsuid（/proc/pid/mem）；setuid 程序靠 euid 提权也拿不到 process_vm。
- dumpable 为 0 时 `ptrace_access_vm` 还额外查 `ptracer_capable()`，比对的是 `ptracer_cred` 里 attach 时存下的凭证，不是当前线程的凭证。
- 排查顺序固定：先 `cat ptrace_scope`，再 `grep Dumpable`，最后看 `CapEff` 第 19 位（`CAP_SYS_PTRACE`，掩码 0x80000）。
- `security_ptrace_access_check()` 是 LSM 钩子链，Yama 只是其中一环；SELinux、AppArmor 会在同一层再拒一次，用户态看到的仍然是 EPERM。
- `ptrace_scope` 的写权限由 `yama_dointvec_minmax()` 把关：`write && !capable(CAP_SYS_PTRACE)` 直接 EPERM，与读权限无关。
- dumpable 影响的不只是 ptrace：`/proc/<pid>/` 下多数文件的属主判定也看它，dumpable=0 时目录归 root，普通用户连列目录都失败。
- `get_dumpable()` 读的是 `mm->flags` 的两位掩码（`MMF_DUMPABLE_MASK`），不是 task 字段；`mm_struct` 的偏移随内核配置变化，别写死。

### 6. 容器与 userns 边界

- Docker 默认 seccomp profile 把 `ptrace`、`process_vm_readv`、`process_vm_writev` 放进同一个 `includes.caps: ["CAP_SYS_PTRACE"]`、`minKernel: 4.8` 的允许项；缺该 cap 时返回 `SCMP_ACT_ERRNO`，用户态看到 EPERM，与 Yama 的拒绝完全同形。
- 判据：`/proc/self/status` 的 `Seccomp: 2`，`capsh --print` 里没有 `cap_sys_ptrace`，且 strace 显示 syscall 立刻 EPERM 而内核不产生任何缺页记录。
- `CAP_SYS_PTRACE` 是 capability 19；`ns_capable(target->user_ns, CAP_SYS_PTRACE)` 沿 user namespace 逐级上溯，userns 里的 root 只对本 userns 的任务成立。
- 容器 root 通常没有 init userns 的 CAP_SYS_PTRACE，读宿主进程必然失败；要跨过这条边界得先有别的穿透点，而不是换 syscall。
- pid namespace 决定 `pid` 参数的解析：容器里 `process_vm_readv(1, ...)` 指的是容器 init，不是宿主 pid 1。
- `hidepid=1/2` 隐掉 `/proc/<pid>` 目录，`hidepid=invisible`（5.8 起）连 `stat` 都按 ENOENT 处理；拿不到 maps 时只能盲扫或改用 ptrace。
- `yama/ptrace_scope` 是全局 sysctl，不随 pid 或 user namespace 隔离，容器里读到的就是宿主机值，且一般没有写权限。
- Android 上还有 SELinux 的 `ptrace` 权限与 `hidepid`，同 uid 也会被 domain 策略挡住，先看 `dmesg` 里的 `avc: denied`。
- 越界判断的次序：seccomp → capability → yama → dumpable → VMA 存在性；前四层失败在 syscall 入口就返回，永远看不到页错误。
- `CAP_SYS_PTRACE` 在 `CapEff` 里是第 19 位（0x0000000000080000），`CapBnd` 里没有时即使 root 也补不回来，容器创建那一刻就决定了。
- `no_new_privs` 与 seccomp 的 `SCMP_ACT_ERRNO` 叠加时，syscall 连 LSM 都到不了，errno 是过滤器直接给定的，与内核权限判断无关。
- `user.max_user_namespaces` 为 0 时无法新建 userns，"先 unshare 再靠 userns 的 CAP_SYS_PTRACE 提权"这条路径直接断掉。

## 攻击链与解题流程

拿到"目标进程里有 flag/密钥"的题，先把权限层摸清再选原语：读不到的进程不是原语问题，是四层门之一没过。下面五步按"先判权限、再建关系、后选工具"的顺序排。

### Step 1：摸清四层权限门
**目的**：确定当前身份能不能读目标，把 seccomp、capability、yama、dumpable 逐层排除。
**命令**：`cat /proc/sys/kernel/yama/ptrace_scope`；`grep -E 'Dumpable|CapEff|Seccomp' /proc/self/status /proc/<pid>/status`；`capsh --print`。
**失败分支**：`ptrace_scope=3` 直接放弃 ATTACH 路线；`Seccomp: 2` 且无 `cap_sys_ptrace` 时先改容器配置，别在 EPERM 上反复重试。

### Step 2：建立合法关系
**目的**：让 tracer 成为目标的祖先，或让目标自己登记 `PR_SET_PTRACER` 例外。
**命令**：先 fork 再 exec 目标拿到血缘；或在目标进程侧执行 `prctl(PR_SET_PTRACER, tracer_pid)`，允许任意 tracer 用 `PR_SET_PTRACER_ANY`。
**失败分支**：目标不可控、又不是子孙时 scope 1 无解；scope 2 需要补 `CAP_SYS_PTRACE`；dumpable=0 时即使血缘成立也还要 cap。

### Step 3：选原语
**目的**：按数据量与目标页属性，在 process_vm、/proc/pid/mem、ptrace PEEK 三条路里选一条。
**命令**：多段批量读用 `process_vm_readv`（x86_64 号 310）；大段流式读用 `pread` 打 `/proc/<pid>/mem`；单字改代码或寄存器用 `PTRACE_POKEDATA`。
**失败分支**：process_vm 报 EFAULT 就换 mem；mem open 报 EACCES 就换 ptrace；PEEK 报 EIO 先确认 tracee 是否真在 `TASK_TRACED`。

### Step 4：按 VMA 分块读
**目的**：绕开空洞与只读页，把 EFAULT/EIO 变成可定位的失败，而不是整段放弃。
**命令**：解析 `/proc/<pid>/maps`，对每个 `r--p`/`rw-p` 段 `lseek` 后 `read`；用 process_vm 时每段一个 iovec，长度不超过段长。
**失败分支**：段内仍 EIO 说明匿名页尚未 fault，先用 PEEK 触碰或跳过；跨段读取一律拆开，别把两个段塞进同一个 iovec。

### Step 5：写入与收尾
**目的**：把读升级成写，并在退出前恢复 tracee 状态，避免目标收到多余信号。
**命令**：`process_vm_writev` 或 `POKEDATA` 写目标；结束后 `PTRACE_DETACH` 带 signal 0，ATTACH 场景不要补发 SIGSTOP。
**失败分支**：写只读共享页失败是设计如此，改私有 COW 页或先 `mprotect`；写后目标崩在 W^X，说明改到了代码页且没恢复可执行权限。

收尾检查：确认目标没有停在 group-stop、没有收到本不该投递的信号、`/proc/<pid>/status` 的 `TracerPid` 已归零。三者都满足才算干净退出，否则下一次运行会看到"目标已被 trace"的 EPERM。

批量读的骨架如下，每段独立一个 iovec，失败能定位到具体段：

```c
/* 按 VMA 分块读：每段一个 iovec，失败只影响本段 */
for (int i = 0; i < nseg; i++) {
    struct iovec local  = { buf + off, seg[i].len };
    struct iovec remote = { (void *)seg[i].addr, seg[i].len };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n < 0 && errno == EFAULT) continue;   /* 段内空洞，跳过 */
    if (n != (ssize_t)seg[i].len) report_short(i, n);
}
```

## 常见变体与绕过

- **scope=1 且目标不是子孙** → 让目标侧 `prctl(PR_SET_PTRACER, ...)` 登记例外；目标不可控时找它的祖先进程当 tracer，或改走目标主动导出的接口。
- **setuid 目标 dumpable=0** → 需要 init userns 的 `CAP_SYS_PTRACE`；否则等目标自己 `PR_SET_DUMPABLE`，或在 exec 之前就把 mem fd 打开。
- **process_vm_writev 报 EFAULT** → 目标 VMA 只读且非私有，没有 `FOLL_FORCE` 写不进去；换 POKE 或 mem，且只对私有 COW 页有效。
- **32 位目标** → 号是 347/348，iovec 为 8 字节 compat 布局，指针要按 32 位截断；内核用 `in_compat_syscall()` 选解析器，64 位 tracer 必须自己换算。
- **不想让目标收到 SIGSTOP** → 用 `PTRACE_SEIZE` 加 `PTRACE_INTERRUPT`，等 `waitpid` 的 group-stop；需要放行 group-stop 时用 `PTRACE_LISTEN`。
- **容器里 EPERM 但 cap 齐全** → 先看 seccomp 是否 `SCMP_ACT_ERRNO`；profile 放行后仍要过 yama 与 userns 两道，三层会给出同一个 errno。
- **hidepid 导致看不到 maps** → 直接对常见段区间做 `process_vm_readv` 扫读，或从 `/proc/self/maps` 推目标布局，再按 ELF 头特征定位。
- **借目标映射改文件** → 对目标的 `MAP_SHARED` 可写映射做 writev，脏页落进 page cache，适合改配置、脚本与计划任务。

## 工具与脚本模板

    - **gdb**：`attach <pid>` 走 `PTRACE_ATTACH`，与手写 tracer 受同一套门限制，可用来快速验证权限是否成立。
    - **gcore**：对已 attach 的进程批量 dump，内部同时用到 ptrace 与 `/proc/pid/mem`，失败点能反推是哪层门没过。
    - **strace**：`strace -f -e trace=ptrace,process_vm_readv,process_vm_writev -p <pid>`，看 syscall 是否真的进了内核。
    - **capsh / getpcaps**：`capsh --print`、`getpcaps <pid>`，确认 `cap_sys_ptrace` 是否在集合里，别只看 euid。
    - **libc 直调**：用 `ctypes` 声明 `process_vm_readv` 的 6 个参数，比手写 syscall 少踩寄存器约定的坑。
    - **dd 读 mem**：`dd if=/proc/<pid>/mem bs=1 skip=$((0x400000)) count=4096 iflag=skip_bytes,count_bytes`，跳过空洞时看返回码。
    - **maps 解析**：`awk '$2 ~ /r/ {print $1}' /proc/<pid>/maps` 取可读段，作为分块读取的输入。
    - **prctl 小工具**：封装 `PR_SET_PTRACER` 与 `PR_SET_DUMPABLE`，在目标侧执行以绕过 yama 与 dumpable 两道门。
    - **bpftrace**：uprobe `__access_remote_vm` 统计调用次数与返回字节数，判断到底是取页失败还是拷贝失败。
    - **auditd**：`auditctl -a always,exit -F arch=b64 -S ptrace` 记录请求号，区分 ATTACH、SEIZE 与 PEEK。
    - **pahole**：`pahole -C mm_struct vmlinux` 核对 `flags` 里 dumpable 两位的位置，别按记忆里的偏移硬编码。
    - **/proc/self/status**：`Seccomp`、`CapEff`、`NoNewPrivs` 三个字段一起看，能一次排除 seccomp 与 capability 两层。

## 易错点与验证

下面六种现象覆盖权限层与地址层的主要分界：先按 errno 定位到层，再按地址定位到页。

| 现象 | 原因 | 对策 |
|---|---|---|
| process_vm_readv 返回 -EPERM | `mm_access` 被拒（yama、dumpable、userns 或 seccomp），内核把 EACCES 改写成 EPERM | 依次查 ptrace_scope、Dumpable、CapEff、Seccomp 四个值 |
| open /proc/pid/mem 返回 -EACCES | 同一套权限门在 open 阶段拒绝，这里保留 EACCES 不改写 | 用 PR_SET_PTRACER 建例外，或补 CAP_SYS_PTRACE |
| process_vm_readv 返回 -EFAULT | `pin_user_pages_remote` 取页失败：地址未映射，或 writev 打到只读 VMA | 按 maps 分块；前面已拷字节时返回值是字节数，需自行比对 |
| PTRACE_PEEKDATA 返回 -1 EIO | `ptrace_access_vm` 返回 0：非 trace parent、dumpable=0 且无 cap，或地址不可达 | 确认 current 是 tsk->parent，且目标处于 TASK_TRACED |
| read /proc/pid/mem 返回 -EIO | `access_remote_vm` 返回 0 字节，地址落在空洞或只读共享页 | lseek 到 VMA 段首重读，逐页对齐，跳过 ---p 段 |
| SEIZE 后 PEEK 返回 -ESRCH | 没有 INTERRUPT，tracee 不在 TASK_TRACED，`ptrace_check_attach` 失败 | 先 `PTRACE_INTERRUPT`，再 waitpid 收 group-stop |

验证要点：

- 调用 PEEK 前把 `errno` 清零，返回 -1 且 errno 仍为 0 说明这是合法数据 `0xffffffffffffffff`，不是失败。
- 用 process_vm 读一个已知段，再用 `pread` 从 mem 读同一地址，两边字节必须完全一致，否则说明分块边界错了。
- 读到的字节数与请求长度不符时，先比对各 iovec 的 `iov_len` 之和，再判断是短读还是 EFAULT 被掩盖。
- 写测试选私有匿名页，写后立刻读回；再写只读私有页验证 COW，写只读共享页应当失败，三条都符合才算摸清语义。
- strace 里 syscall 没有进入内核却返回 EPERM，基本可以判定是 seccomp，而不是 yama 或 capability。

## 进阶方向

- `pidfd_getfd`（5.6）、`process_madvise`（5.10）、`process_mrelease`（5.15）共用 `mm_access` 与 `PTRACE_MODE_ATTACH_REALCREDS`，值得逐个比对 errno 与能力要求。
- `FOLL_FORCE` 与 COW：写私有大页时 PMD 会被拆分，THP 场景下 COW 粒度与页表状态需要单独确认。
- `PTRACE_MODE_ATTACH_FSCREDS` 与 fsuid：setuid 程序访问 `/proc/pid/mem` 时的凭证语义，与 process_vm 的 real uid 形成对照。
- 跨进程写 page cache：writev 加 `MAP_SHARED` 组合能改文件内容而不触发 `mprotect`，在只读根文件系统场景里尤其有用。
- capability 的三套判定：`capable()`、`ns_capable()`、`file_ns_capable()` 在 userns 与挂载命名空间下的差异，决定了容器逃逸链的终点。
- Android 的 SELinux `ptrace` 权限：同 uid 不同 domain 时被拒，需要看 `avc: denied` 的 scontext/tcontext 而不是 errno。
- 32 位 compat 的 iovec 转换：`compat_import_iovec` 与 `in_compat_syscall()` 的组合，是跨架构 tracer 最容易写错的一段。
- `CONFIG_SECURITY_YAMA` 的 `max_scope` 锁定：值一旦写成上界就不可再调大，评估目标环境时要把这条算进"能否恢复"的判断。

## 参考来源

1. man 2 process_vm_readv（含 process_vm_writev 的错误码与返回值语义）
2. man 2 ptrace（PTRACE_SEIZE、PTRACE_INTERRUPT、PTRACE_LISTEN 与 PEEK/POKE 小节）
3. Linux 内核源码 mm/process_vm_access.c、kernel/ptrace.c、mm/memory.c、fs/proc/base.c
4. Linux 内核文档 admin-guide/LSM/Yama 与 filesystems/proc（/proc/pid/mem 条目）
5. man 5 proc（/proc/pid/status 的 Dumpable、Seccomp、TracerPid 字段）
6. Docker 默认 seccomp profile 与 capabilities(7) 中 CAP_SYS_PTRACE 的定义

检索顺序建议：先读 man 2 process_vm_readv 的错误码表，再对照 mm/process_vm_access.c 里 EACCES 到 EPERM 的改写，最后看 kernel/ptrace.c 的 `ptrace_access_vm` 与 Yama 的 scope 分支；顺序颠倒最容易把 EPERM 的来源判错。

版本核对建议：手里有目标内核的源码树时，先 grep `pin_user_pages_remote` 与 `get_user_pages_remote` 的调用点，确认 process_vm 走的是哪条路径；再 grep `access_process_vm`，确认它是否仍作为薄包装存在。两条都对上，本文的错误码推断才成立。
