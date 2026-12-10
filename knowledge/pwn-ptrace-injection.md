---
title: "CTF Pwn - ptrace 注入与跨进程内存改写"
categories: ["pwn"]
topics:
  - "PTRACE_POKETEXT 与 PEEKDATA 原语"
  - "进程内存映射与 /proc/pid/mem"
  - "寄存器注入与 ROP 链移植"
  - "反调试与 ptrace 自身互斥"
  - "Linux 与 Windows 注入对照"
signals:
  - "目标允许 fork/exec 子进程或提供了 pid 输入"
  - "出现了 /proc/self/mem 或 process_vm_writev 的调用"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - ptrace 注入与跨进程内存改写

> **适用版本**：Linux 4.8+（Yama 与 `process_vm_*` 行为稳定）、glibc 2.27–2.42、pwntools 4.x、Windows 10/11、macOS 13+
> **最后更新**：2026-12-10
> **覆盖**：ptrace 权限门槛、PEEK/POKE 与寄存器原语、`/proc/pid/mem` 语义、注入后状态恢复、jail 场景用法、Windows/macOS 对照
> **参考**：man7 的 ptrace 与 proc 手册页、Linux 内核 `kernel/ptrace.c`、Yama LSM 文档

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

先判断这是一道"改二进制"的题，还是一道"改别的进程"的题。后者漏洞点往往不在程序逻辑里，而在 uid、dumpable、Yama 这几个开关上。

**信号：题目给出 pid 或要求 attach 到某个已在跑的进程。** 这是最直接的注入题标识，先别急着逆二进制，先看目标的 `Uid`、`Dumpable`、`TracerPid` 三个字段。

**判读：`ptrace_scope` 决定你走哪条路。** 读 `/proc/sys/kernel/yama/ptrace_scope`：为 0 时同 uid 任意 attach；为 1 时只有目标的后代或目标显式 `PR_SET_PTRACER` 才能 attach；为 2 需要 `CAP_SYS_PTRACE`；为 3 彻底禁止。

**信号：二进制里出现 `PTRACE_ATTACH` 字面量或 `/proc/%d/mem` 拼串。** 说明出题人自己就要用这套原语，通常会顺手关掉 `PR_SET_DUMPABLE`，或者开一个 `CAP_SYS_PTRACE` 给 jail 内的子进程。

**判读：目标进程的 `TracerPid` 非 0。** ptrace 是排他资源，同一时刻只允许一个 tracer。若目标被它自己的父进程或反调试桩占着，你的 attach 一定返回 `EPERM`，需要先处理那个 tracer 或改从 `/proc/<pid>/mem` 切入。

**信号：seccomp filter 只对某个进程生效，而它 fork 出的守护还活着。** 子进程不会自动继承父进程的 filter（`fork` 会，`exec` 后仍带着），但 fork 出来的兄弟进程各有一套，注入那个没装 filter 的往往能绕开整个沙箱。

**判读：`no_new_privs: 1` 但仍有持有 flag 的进程存在。** `PR_SET_NO_NEW_PRIVS` 只拦 `execve` 的权限提升，不拦注入。这是注入题最常见的"明明限制了却还能打"的原因。

一句话收束：只要能拿到目标内存的一个字节写权限，剩下的就是"往哪写、写完怎么跳"两个工程问题。

## 核心知识点

### 1. 权限与门槛

`ptrace(PTRACE_ATTACH, pid)` 进入内核后由 `ptrace_attach()` 调 `ptrace_may_access()`，后者最终落到 `mm_access()`，检查模式固定为 `PTRACE_MODE_ATTACH_REALCREDS`。`REALCREDS` 意味着不采信 `seteuid` 造出来的有效身份——很多题在这里埋了"你以为降权了其实没有"的坑。

`/proc/<pid>/mem` 的 `open` 用的却是 `PTRACE_MODE_ATTACH_FSCREDS`，两者在 `seteuid`/`setfsuid` 场景下会给出不同结论。同一个目标，attach 被拒而 mem 能打开，或者反过来，都属于正常现象。

- **uid 层**：调用者的 real/effective/saved uid 与目标三件套全等，或调用者在**目标所属 user namespace** 里持有 `CAP_SYS_PTRACE`。`ns_capable` 判的是目标 userns，不是当前进程的，跨 userns 时这点极容易误判。
- **dumpable 层**：`mm->dumpable` 必须非 0。带 `setuid`/`setgid` 位的程序 `execve` 后内核自动清零，`prctl(PR_SET_DUMPABLE, 0)` 也能主动清；清零后只剩 `CAP_SYS_PTRACE` 一条路，`/proc/<pid>/mem` 的 `open` 一样被挡。`fork` 出的子进程会继承这个值，不会自动恢复。
- **Yama 层**：`ptrace_scope=0` 放开；`=1` 只允许祖先关系，除非目标自己调 `prctl(PR_SET_PTRACER, tid)` 或 `PR_SET_PTRACER_ANY`；`=2` 只有 `CAP_SYS_PTRACE`；`=3` 谁都不许 attach，只能改内核参数。Yama 是 LSM 钩子，排在常规能力检查之后，所以前面几层不过时它根本不会被调用到。
- **容器层**：较老版本 Docker 的默认 seccomp 白名单不含 `ptrace`，直接返回 `EPERM`；同时还需要 `--cap-add=SYS_PTRACE` 补能力位。注意 `/proc/<pid>/mem` 的 `open` 不经过 ptrace 系统调用，只受 `mm_access` 约束，所以它常是 seccomp 下的漏网路径。
- **LSM 层**：SELinux/AppArmor 的 `ptrace` 规则会在上述检查全过之后再拒一次，拒绝痕迹是 `dmesg` 里的 `avc: denied`。纯 CTF 题少见，但容器镜像的默认策略常带着它。
- **另一条入口**：`PTRACE_TRACEME` 不走 attach 检查——由目标自己声明"我要被父进程 trace"，父进程不需要任何能力，一个 `waitpid` 就能接管。题目只要允许你当父进程，这是最省事的形式。
- **时间窗**：`/proc/<pid>/mem` 的权限在 `open` 那一刻判定一次，之后目标即使改了 dumpable 也不影响已打开的 fd——拿到 fd 就等于拿到一条长效写入口。
- **冻结语义**：一旦 attach 成功，目标的 `dumpable` 在 detach 前被冻结，它自己再调 `prctl` 也不生效；反过来，别人想在你 attach 期间抢 tracer 同样会失败。
- **pid 命名空间**：`/proc/<pid>/` 里的号是**调用者所在 pid namespace** 的编号，跨 namespace 要先 `setns` 换算，否则会 attach 到同号的另一个进程——这是"attach 成功但行为完全不对"的经典原因。
- **能力粒度**：`CAP_SYS_PTRACE` 是全有或全无，没有"只许读不许写"的中间态；想限制成只读，只能靠目标侧的 LSM 策略。

顺序上先读 `ptrace_scope`，再 `cat /proc/<pid>/status` 看 `Uid`/`Dumpable`/`TracerPid`，最后 `capsh --print` 确认能力集，比在 gdb 里反复试快得多。

若以上四层全过、attach 仍然失败，先怀疑目标已被别的 tracer 占住，而不是继续堆能力位——ptrace 的排他性比权限检查更早生效，`TracerPid` 是唯一可靠的判据。

### 2. 读写原语：PEEK/POKE 与寄存器

`PTRACE_PEEKTEXT`/`PTRACE_PEEKDATA` 以 `long` 为单位读目标地址，x86_64 上是 8 字节，数据直接作为返回值；失败返回 `-1` 且置 `errno`。于是 `-1` 既是合法数据又是错误码，必须先把 `errno` 清零再判断，否则碰到 `0xffffffffffffffff` 这种值就会误判成失败。

```c
errno = 0;
long word = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, NULL);
if (word == -1 && errno != 0) { perror("peek"); return -1; }
```

写侧 `PTRACE_POKETEXT`/`PTRACE_POKEDATA` 同样按字长写，越界一个字节就可能踩坏相邻指令，所以短载荷要在本地按 8 字节对齐做读—改—写：先 peek 出整字，替换目标字节，再 poke 回去。`PEEKDATA` 与 `PEEKTEXT` 在多数架构上等价，区别只在指令/数据空间分离的架构上有意义。

- `PTRACE_PEEKUSER`/`POKEUSER` 的偏移是 `struct user` 内的字节偏移；`regs` 是该结构体首成员，因此字段偏移等于 `offsetof(struct user_regs_struct, rip)`。但 i386 与 x86_64 的 `user_regs_struct` 布局毫不相同，跨 ABI 会整体错位，别背常量。
- 直接上 `PTRACE_GETREGS`/`SETREGS` 更省事，一次拿到完整的 `user_regs_struct`；要可移植就用 `PTRACE_GETREGSET`/`SETREGSET` 配 `NT_PRSTATUS`，后者还能取 FPU 与 TLS 段寄存器。
- `PTRACE_SYSCALL` 让目标每次进出系统调用都停一次，配合 `orig_rax`（入口的调用号）与 `rax`（出口的返回值）就能逐条观察；`PTRACE_CONT` 则只停信号。
- `PTRACE_SEIZE` 不投递 `SIGSTOP`，可在目标运行中挂接，再用 `PTRACE_INTERRUPT` 在需要的时刻停下；`PTRACE_ATTACH` 做不到这一点。
- `process_vm_readv`/`writev` 一次搬多个 iovec，比逐字 POKE 快一个量级，但同样要过 `ptrace_may_access`，且走的是不带 `FOLL_FORCE` 的路径（见下节）。
- `PTRACE_POKEUSER` 改 `orig_rax`：在 syscall 入口把调用号换掉，目标自己完全察觉不到，适合"只想让它执行一个 syscall"的轻量需求。
- `PTRACE_GETSIGINFO` 读出 `siginfo_t`：判断这次停下是 `SIGSEGV`（真出事了）还是我们放的 `int3`（`si_code == SI_KERNEL && si_signo == SIGTRAP`），别把断点当成崩溃。
- `PTRACE_SETOPTIONS` 的 `PTRACE_O_EXITKILL`：让 tracer 死掉时内核顺手杀掉被 trace 的进程，调试期防止留下跑到一半的僵尸目标。

### 3. `/proc/pid/mem` 这条路

`open("/proc/<pid>/mem", O_RDWR)` 由 `proc_mem_open()` 调 `mm_access(task, PTRACE_MODE_ATTACH_FSCREDS)`——注意这里是 effective creds，比 ptrace 的 `REALCREDS` 略宽松，两者在 `seteuid` 场景下会给出不同结论。拿到 fd 后 `lseek` 定位、`pread`/`pwrite` 搬字节，完全不受 8 字节粒度限制，适合整段 dump 和批量打补丁。

```c
int fd = open(path, O_RDWR);
if (fd < 0 && errno == EACCES) { /* mm_access 拒绝，查 uid 与 dumpable */ }
pwrite(fd, payload, len, (off_t)addr);  /* 直接落到目标 VMA */
```

写入最终走 `mem_rw()` → `access_remote_vm()` → `get_user_pages_remote(..., FOLL_FORCE)`。`FOLL_FORCE` 跳过了"VMA 必须带 `VM_WRITE`"的检查，所以只读私有映射也能被改写：`r-xp` 的代码段、`r--p` 的 .rodata 都行，只要该 VMA 可 COW——也就是它属于带 `VM_MAYWRITE` 的私有映射。反过来，`VM_SHARED` 的文件映射、`VM_DONTCOPY` 的特殊区（如 `[vvar]`、`[vdso]` 的某些页）会返回 `EFAULT`。

三条容易混淆的错误码，正好对应三种不同的失败层：

- `open` 返回 `EACCES`：`mm_access` 拒绝，通常是 uid 不同或 `dumpable=0`，属于权限问题，改地址没用。
- `read`/`write` 返回 `EIO`：地址未映射、跨进 guard 页，或该 VMA 不支持该操作；按 `/proc/<pid>/maps` 的段边界分次搬即可。
- `read`/`write` 返回 `EFAULT`：`FOLL_FORCE` 也救不了的映射类型，换 `PTRACE_POKETEXT` 或先 `mmap` 一块新页。

`/proc/pid/mem` 与 `PTRACE_POKETEXT` 的分工很清楚：前者适合大块搬运、离线分析、按页打补丁；后者适合目标没有 `/proc`、或 seccomp 只放行 `ptrace` 的场合。而 `process_vm_writev` 因为不带 `FOLL_FORCE`，写只读页会直接失败，只适合写本来就 `rw-` 的区。
还有一点常被忽略：mem 的读写是"每个 `read`/`write` 调用独立做一次地址翻译"，所以一次写跨页时，前一半成功、后一半失败会留下半截补丁；要么按页切分，要么先确认整段都在同一个 VMA 内。

### 4. 注入流程与状态恢复

五步骨架：`PTRACE_ATTACH` → `waitpid` 收到 `SIGSTOP` → `PTRACE_GETREGS` 存档 → 选落点写载荷 → 改 `rip`/`rsp` → `PTRACE_CONT`/`DETACH`。真正决定成败的是下面这些细节，而不是顺序。
最容易被忽略的一条是"停在哪里"：`waitpid` 返回时目标停在信号投递前的那个点上，此时 `rip` 属于内核要返回的位置，但你写的载荷一旦执行完 `syscall`，返回路径会重新走一遍信号处理。

```c
ptrace(PTRACE_ATTACH, pid, 0, 0);  waitpid(pid, &st, 0);
ptrace(PTRACE_GETREGS, pid, 0, &saved);
/* 此处写入载荷，并构造 inj：inj.rip = 落点; inj.rsp = 对齐后的栈 */
ptrace(PTRACE_SETREGS, pid, 0, &inj);
ptrace(PTRACE_CONT, pid, 0, 0);    waitpid(pid, &st, 0);
ptrace(PTRACE_SETREGS, pid, 0, &saved);
ptrace(PTRACE_DETACH, pid, 0, 0);
```

- **落点选择**：优先 `[stack]` 顶端往下 0x100～0x400 的空白区；或者先注入一次 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)`，拿到匿名 RWX 页再写第二段，这样完全不碰目标栈。
- **不能占 red zone**：被中断函数在 `rsp` 以下 128 字节内有临时数据，写进去会在它恢复执行时被踩掉，表现为"注入成功了但目标随即崩溃"。
- **对齐**：`movaps`/`movdqa` 要求 `rsp` 16 字节对齐，入口前把 `rsp` 设成 `(rsp & ~0xf) - 8`，末位那个 8 字节留给一个 `int3` 桩。
- **恢复**：让载荷最后跳到 `int3`，等 `SIGTRAP` 后 `SETREGS` 回存档值再 `DETACH`；直接 `DETACH` 而不恢复 `rip`，目标会从注入点继续跑，基本必然 `SIGSEGV`。
- **detach 的信号参数**：`PTRACE_DETACH(pid, 0, NULL)` 不补信号；若原进程本阻塞在 `read` 上、被 attach 打断，则传 `SIGCONT` 才能回到业务逻辑。

### 5. 该场景的 CTF 用法

这一类题的分值通常不在"写出 shellcode"，而在"想明白让谁去执行"。下面几种形态几乎覆盖了九成场景。

- **给定 pid 的 jail 逃逸**：题目只给你一个跑在别处的 pid 和一句"读 /flag"，正解就是 attach 到持权限进程，把 `open/read/write` 序列写进去，借它自己的 fd 表完成读取。
- **`no_new_privs` 限制下的绕过**：`PR_SET_NO_NEW_PRIVS` 只约束 `execve` 的提权，注入不产生新程序，因此 NNP 完全不设防——这是它最常被低估的用法。
- **持权限 daemon 已降权**：daemon 启动时打开 flag fd 后 `setuid` 掉，直接读 fd 会被 `O_CLOEXEC` 或权限挡；注入一段以它自身 creds 执行的 `read` 加 `write`，输出直接回到你的 socket。
- **用 `PTRACE_SEIZE` 代替 `ATTACH`**：目标若对 `SIGSTOP` 敏感、或正卡在系统调用里，`SEIZE` 加 `PTRACE_INTERRUPT` 能不打断它地暂停，避免 attach 本身改变目标状态。
- **`/proc` 未挂载时**：容器里没有 `/proc` 就只剩 `ptrace` 与 `process_vm_*`；反过来 `ptrace` 被 seccomp 拦掉时，`/proc/<pid>/mem` 往往是唯一还能走的路。
- **syscall 级改写**：`PTRACE_SYSCALL` 停在 `execve` 入口改 `rdi`（路径指针）、停在 `openat` 入口改 `rsi`，比重写代码段更隐蔽，也不破坏任何指令。
- **只给 socket 不给 shell 的题**：注入载荷里把结果 `write` 到继承的 fd 上，先 `ls -l /proc/<pid>/fd` 确认哪个 fd 连着网络。
- **目标是静态链接的 busybox**：没有 libc 符号可用，载荷必须用纯 syscall，且地址全靠 `maps` 现场算，不能依赖任何 gadget 表。
- **题目要求"不许 exec"**：注入天然满足，因为它不产生新进程映像；此时唯一要小心的是别让载荷里出现 `execve`。
- **多阶段 jail**：外层只允许写一个受限 fd，那就把注入载荷的第一件事做成"把 flag 读进共享内存"，第二段再来取。
- **先搜再注**：`grep -a 'flag{' /proc/<pid>/mem` 常常直接命中已经读进内存的 flag，能省掉整个注入流程——先试这一步，再动寄存器。
- **父进程优先**：能自己 `fork` 出目标时就用 `PTRACE_TRACEME`，天然绕开 Yama 的祖先判定，比抢一个已有 pid 稳定得多。
- **目标带 watchdog**：父进程可能盯着子进程状态，注入期间别让它停太久；用 `SEIZE` 加尽快 `DETACH` 把暂停窗口压到毫秒级。

### 6. Linux / Windows / macOS 对照

三套系统的 API 名字不同，抽象却完全一致：拿一个"能操作别人地址空间"的句柄，改内存，改执行流。差别全在"句柄怎么拿、拿到后受什么约束"。

- **Windows**：`OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)` → `VirtualAllocEx` 拿 RWX → `WriteProcessMemory` → `CreateRemoteThread`。目标没有 alertable 线程时 `QueueUserAPC` 更稳，完全无法创建线程时用 `SetThreadContext` 改 RIP 兜底；32 位目标要改用 `Wow64SetThreadContext`。
- **Windows 的两个坑**：`VirtualAllocEx` 给的页默认就是 `PAGE_EXECUTE_READWRITE`，但 CFG 开启后新线程的间接调用会被拦；另外 `WriteProcessMemory` 写 `PAGE_EXECUTE_READ` 的映像页也会失败，得先 `VirtualProtectEx`。
- **权限模型差异**：Windows 侧能否打开别人由 `SeDebugPrivilege` 决定，但同用户进程默认就能打开；PPL（Protected Process Light）进程不看这个特权，`OpenProcess` 直接 `ACCESS_DENIED`，只能靠 ELAM 签名策略放行。
- **macOS**：`task_for_pid(mach_task_self(), pid, &task)` 需要 root，或目标二进制带 `com.apple.security.get-task-allow` entitlement；受 SIP 保护的系统进程拿不到 task port。之后 `mach_vm_write` 写内存、`thread_set_state` 改寄存器。
- **macOS 的额外门槛**：Hardened Runtime 下即使拿到 task port，写 `__TEXT` 也会触发代码签名校验；想执行新代码得走 `MAP_JIT` 区，并处理 `pthread_jit_write_protect_np` 的开关。
- **地址空间差异**：Windows 有 `VirtualProtectEx` 可原地改页权限，Linux 只能 `mprotect`（需要注入一次调用），macOS 用 `mach_vm_protect`；后者对 `__TEXT` 段的改写同样会被签名校验拦住。
- **观察接口差异**：Linux 用 `waitpid` 收事件，Windows 用 `DebugActiveProcess` 加 `WaitForDebugEvent`，macOS 用 `mach` 异常端口。换系统时"停—读—改—放"的骨架可以原样平移。
- **反调试演进**：Windows 从 `IsDebuggerPresent` 走到 PPL 与内核回调，Linux 从 `ptrace(PTRACE_TRACEME)` 走到 Yama 与 seccomp，macOS 从 `ptrace(PT_DENY_ATTACH)` 走到 hardened runtime。三代机制的共同点都是"把'谁有权观察我'从 API 层挪到策略层"。
- **共性**：三条路线都是"拿调试句柄 → 改写映射 → 改寄存器 → 恢复执行"，也都由同一个开关支配——目标是否允许被调试。Linux 是 Yama 与 dumpable，Windows 是 PPL 与签名策略，macOS 是 entitlement 与 SIP。
- **选型建议**：打 Linux 题优先 `/proc/pid/mem`（简单、无对齐问题），被 seccomp 挡了再上 ptrace；打 Windows 题先看目标位数与 CFG，再决定 `CreateRemoteThread` 还是线程劫持。
- **可移植的载荷**：真要跨系统复用，就把"读 flag 并写回 fd"写成与 OS 无关的机器码骨架，只替换 syscall 号与调用约定，其余逻辑靠相对地址。
- **调试器即注入器**：gdb 的 `call` 与 `set var $rip`、WinDbg 的 `.call`、lldb 的 `expr`，本质上都是同一条注入路径，临时验证时不必另写工具。
- **失败面差异**：Linux 的失败几乎都表现为 `EPERM`/`ESRCH`，Windows 是 `GetLastError` 的 5/87/299 三件套，macOS 是 `KERN_FAILURE`/`KERN_INVALID_ARGUMENT`——排错时先看错误码族，比看现象快。

## 攻击链与解题流程

注入题的目标通常不是拿到 shell，而是让另一个进程替你做一件你没权限做的事。因此流程的重心在"权限判定"和"状态恢复"两端，中间写载荷反而是最短的一步。

下面按可执行的顺序拆成五步，每一步都给出失败时该往哪看。

### Step 1：确认权限门槛

**目的**：在写任何载荷之前，判定你是否有资格 attach，以及走 ptrace 还是 `/proc/pid/mem`。
**命令**：`cat /proc/sys/kernel/yama/ptrace_scope; grep -E 'Uid|Dumpable|TracerPid|Seccomp' /proc/<pid>/status; capsh --print | grep ptrace`
**失败分支**：返回 `EPERM` 说明卡在 Yama 或 dumpable，优先找目标里能触发 `PR_SET_PTRACER` 的路径；`TracerPid` 非 0 说明已有 tracer，改从 mem 切入或先处理它。

### Step 2：测绘目标地址空间

**目的**：拿到可写落点与稳定的基址，决定载荷形态。
**命令**：`grep -E 'rw-p|rwxp|\[stack\]|\[heap\]' /proc/<pid>/maps; cat /proc/<pid>/auxv | xxd | head`
**失败分支**：没有 `rw-` 段就先注入 `mmap`；ASLR 每次不同就用相对 `[stack]` 顶的偏移，或用 `/proc/<pid>/stat` 里的 `startstack`。

### Step 3：写入载荷

**目的**：把 shellcode 或 ROP 链落到目标内存，并保证字节完整。
**命令**：`dd if=payload.bin of=/proc/<pid>/mem bs=1 seek=$((0x7ffd0000)) conv=notrunc`，或自写 C 循环 `PTRACE_POKEDATA`
**失败分支**：`EIO` 表示地址没映射；`EACCES` 表示 open 阶段就被 `mm_access` 拒；写入长度不是 8 的整数倍时用读—改—写补齐尾字。

### Step 4：改寄存器并放行

**目的**：让目标从载荷入口开始执行，同时保留原始状态以便回滚。
**命令**：`gdb -p <pid> -batch -ex 'set $rip=<addr>' -ex 'set $rsp=<aligned>' -ex detach`，或直接用 `PTRACE_SETREGS`
**失败分支**：目标立刻 `SIGSEGV` 就查栈对齐、red zone 与是否踩到活跃栈槽；`SIGILL` 则多半是载荷写到了指令中间。

### Step 5：取回结果并清理

**目的**：拿到 flag 或命令输出，并把目标恢复成可继续运行的状态。
**命令**：注入 `write(1, buf, n)` 后用 `PTRACE_SYSCALL` 观察 `rax`，或让结果落到已知可读地址再用 `pread` 取回
**失败分支**：没有任何输出就检查目标 stdout 是否已 `dup2` 到别处，以及 `write` 的 fd 号；收尾务必 `SETREGS` 回存档再 `DETACH`。

## 常见变体与绕过

同一个注入原语在不同题目里会被包成不同形态，但绕法只有三类：换注入通道、换权限来源、换暂停时机。下面按"特征 → 应对"列出，遇到时对号入座即可。

1. **只给 pid、不给二进制** → 无法静态定位，只能靠 `/proc/<pid>/maps` 与 `PTRACE_GETREGS` 盲找栈顶，再试相对偏移；先用 `gcore` 整段 dump 离线分析。
2. **目标 `PR_SET_DUMPABLE 0` 或带 setuid 位** → 直接 attach 必失败。找目标里任何一次 `execve`，在 `PTRACE_O_TRACEEXEC` 之后 dumpable 会被重置，或改从父进程继承的 fd 入手。
3. **Yama scope=1 且你不是祖先** → `PR_SET_PTRACER` 必须目标自己调。把攻击点前移到"让目标是你的子孙"：先 `clone`/`fork` 再由它 `exec` 目标，你就成了合法祖先。
4. **容器默认 seccomp 拦 `ptrace`** → 换 `/proc/<pid>/mem`，它的 `open` 不是 ptrace 系统调用，只受 `mm_access` 约束；若 dumpable 与 uid 都满足，这条路照样通。
5. **目标多线程** → `PTRACE_ATTACH` 只停主线程，其他线程继续跑，改 `rip` 期间可能被别的线程改内存。用 `PTRACE_SEIZE` 加 `PTRACE_INTERRUPT` 逐个 tid 处理。
6. **目标自己就是反调试程序** → ptrace 排他，它若已 `PTRACE_TRACEME` 或已被父进程 trace，你必然 `EPERM`。此时不要硬碰，改 `process_vm_writev` 或等它 detach 的空窗。
7. **目标装了 seccomp 白名单** → filter 是 per-thread 的，注入的 shellcode 一样受限，只能用白名单里的 syscall 重排逻辑（比如只允许 `write` 就直接算地址写出去）。
8. **只能改一两个字节** → 不写完整载荷，只把某个 `call` 的目标改成已有 gadget 或改成 `int3`，用最小的寄存器改动换取可控执行流。

## 工具与脚本模板

按"能不能用 Python"分两套：有 pwntools 就走库，没有就在目标机上手写 C。下面按用途分三组，组内越靠前越常用。

- 调试与接管：
    - `gdb -p <pid>`：attach 后 `info registers`、`x/20i $rip`，`call` 直接在目标上下文里调函数。
    - `pwntools`：`gdb.attach` 起调试窗口，`shellcraft.amd64` 生成注入桩，`asm` 结果按 8 字节补齐。
    - 手写 ptrace 小工具：一个 `attach` + `PEEKDATA` + `SETREGS` 的百行 C，跑在无 Python 的最小 jail 里。
    - `gcore <pid>`：整进程 dump，离线用 `readelf`/`objdump` 分析，不必反复 attach。
- 观测与信息收集：
    - `cat /proc/<pid>/status`：`TracerPid`、`Dumpable`、`Seccomp`、`Uid` 四个字段一次性看全。
    - `cat /proc/<pid>/maps`：确认哪段 `rw-`、哪段 `rwx`，以及 `[stack]` 的实际范围。
    - `ls -l /proc/<pid>/fd`：找目标已打开的 flag fd，省掉自己 `open` 的麻烦。
    - `capsh --print`：确认 `cap_sys_ptrace` 是否在集合里，以及 `NoNewPrivs` 当前值。
- 改写与载荷：
    - `dd of=/proc/<pid>/mem`：`seek` 定点、`conv=notrunc` 保内容，最快的单点补丁方式。
    - `process_vm_readv` / `writev`：批量搬运整段映射，注意它不走 `FOLL_FORCE`。
    - `strace -p <pid> -f -e trace=openat,read,write`：观察目标的 syscall 时序，找注入窗口。
    - `checksec` / `readelf -lW`：确认 NX 与 PIE，决定写 shellcode 还是移植 ROP 链。

## 易错点与验证

下表按"先看到什么现象"排序，前三条是权限与地址问题，后三条是状态恢复问题。每一条都配了能直接执行的验证动作。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `PTRACE_ATTACH` 返回 -1 且 `errno=EPERM` | Yama scope=1 且非祖先，或目标 `dumpable=0` | 先读 `ptrace_scope`；让目标 `PR_SET_PTRACER`，或改走 `/proc/<pid>/mem` |
| `PEEKTEXT` 返回 -1，但该地址确实是 `0xff…ff` | 没清 `errno` 就把返回值当错误码 | 调用前 `errno = 0`，仅在 `errno != 0` 时判失败 |
| 载荷写入成功，但目标随即 `SIGSEGV` | 占了 `rsp` 以下 128 字节 red zone，或栈未 16 字节对齐 | 落点抬到栈顶下 0x100 以外；`rsp` 对齐到 `& ~0xf` 再减 8 |
| `open("/proc/<pid>/mem")` 返回 `EACCES` | `mm_access` 拒绝：uid 不匹配或 `dumpable=0` | 检查 `Uid` 与 `Dumpable`；有 `CAP_SYS_PTRACE` 才可能强行打开 |
| 读写 mem 返回 `EIO` | 地址未映射，或跨越到 guard 页/段边界之外 | 按 `maps` 的段边界分次搬，单次不超过一页 |
| 注入后目标直接退出，无任何输出 | 收尾没恢复寄存器，或 detach 时丢了待处理信号 | `SETREGS` 回存档再 `DETACH`；阻塞中的进程 detach 时补 `SIGCONT` |

验证要点：

- `cat /proc/<pid>/status | grep TracerPid` 回到 0，说明 detach 干净，没有残留 tracer 关系。
- 用 `PTRACE_SYSCALL` 单步打印 `orig_rax` 与 `rax`，确认注入的调用号与返回值符合预期，而不是靠"看起来有输出"判断。
- 把目标内存读回与本地载荷逐字节比对，确认没有尾字截断或被对齐补齐写坏。
- 在 gdb 里 `set follow-fork-mode child` 复现一次，确认 `rip` 落在预期地址且栈可读。
- 目标若继续跑业务逻辑，确认 `rsp` 以下 128 字节与原始存档逐字节一致。

## 进阶方向

掌握上面的原语之后，剩下的提升几乎都来自"换一条通道"或"把手动流程自动化"。下面这些方向按投入产出比排列，越靠前越值得先看。

- `PTRACE_O_TRACESECCOMP` 与 `PTRACE_EVENT_SECCOMP`：在 syscall 真正执行前拦截并改参数，比事后改内存更精确。
- `SECCOMP_RET_USER_NOTIF` 加 `SECCOMP_IOCTL_NOTIF_ADDFD`：向目标注入文件描述符，绕过"注入代码但没有 fd"的困境。
- `userfaultfd` 与 `process_madvise` 组合：不做 ptrace 也能制造页级可控窗口，用于对抗 ptrace 被完全禁用。
- eBPF 的 `bpf_probe_write_user`（需 `CAP_BPF`）：内核侧改写用户态内存的另一条路径，不走 `mm_access`。
- `core_pattern` 配管道处理器：利用崩溃转储的执行上下文，作为注入的替代入口。
- Windows 侧的 `NtCreateThreadEx`、线程劫持与 PPL 签名策略，以及 `SeDebugPrivilege` 的启用时机。
- macOS 的 `task_for_pid` 加 `thread_set_state`，以及 Hardened Runtime 下 JIT entitlement 对 RWX 页的影响。
- `PTRACE_SYSEMU` 与 syscall 模拟：把目标的所有系统调用接管到 tracer 侧执行，适合完全沙箱化的场景。

## 参考来源

- man7 项目的 `ptrace(2)` 手册页，含 `PTRACE_SEIZE` 与全部 `PTRACE_EVENT_*` 事件码
- man5 `proc(5)` 手册页中 `/proc/<pid>/mem`、`/proc/<pid>/maps`、`/proc/<pid>/status` 三节
- Linux 内核源码 `kernel/ptrace.c`、`fs/proc/base.c` 的 `mem_rw`、`mm/memory.c` 的 `access_remote_vm`
- 内核文档 `Documentation/admin-guide/LSM/Yama.rst`
- Microsoft Learn 的 Process and Thread Functions 与 Protected Process Light 文档
- Apple Platform Security Guide 中 task port、Hardened Runtime 与 entitlement 章节
