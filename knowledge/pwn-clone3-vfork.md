---
title: "CTF Pwn - clone3/vfork 无 fork 执行"
categories: ["pwn"]
topics:
  - "clone3 与 struct clone_args 的按 size 扩展"
  - "vfork 与 CLONE_VM|CLONE_VFORK 的内存共享语义"
  - "seccomp 对 clone3 的 ENOSYS 回退与 cl_args TOCTOU"
  - "pidfd、ppid 与 sched_process_fork 审计面"
  - "一次 syscall 完成执行的时序压缩"
signals:
  - "沙箱里 clone3 恒返回 ENOSYS，而 clone() 正常"
  - "strace 只出现 clone3，没有 fork 的 COW 页表峰值"
  - "子进程与父进程共享同一块缓冲，写后立刻可见"
  - "/proc/<pid>/stat 第 4 列 ppid 指向已退出的中间进程"
  - "seccomp 白名单允许 clone 却不允许 clone3"
  - "进程树里出现 ppid=1 的短命子进程且无 execve"
  - "tracepoint sched_process_fork 有记录但用户态看不到 fork()"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - clone3/vfork 无 fork 执行

> **适用版本**：Linux 5.3+（clone3，2019-09）至 7.x 主线；glibc 2.34+ 的 pthread_create/posix_spawn 默认先试 clone3；Android 12+ bionic 同路径
> **最后更新**：2026-12-14
> **覆盖**：clone3/vfork 这条「少一次完整 fork」的执行路径：cl_args 布局与版本窗口、CLONE_VM|CLONE_VFORK 语义、seccomp 回退、pidfd 与进程树审计
> **参考**：clone(2)/vfork(2)、LWN "Shadow-stack control in clone3()"（2025-08）、seccomp_filter 内核文档
> **边界**：与 `pwn-fork-server-brute.md` 分工——那篇讲 fork 型服务端的连接复用与爆破，本文只讲「如何少 fork / 不 fork 地拿到一次执行」，不重复服务端爆破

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

题面里出现 `clone`、`clone3`、`vfork`、`posix_spawn`，或日志里只剩一次进程创建而没有 `execve`，按下面这张表逐行对齐。判据都可在只读条件下拿到。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `clone3` 返回 `-ENOSYS`，但 `clone` 成功 | seccomp/容器默认策略把 clone3 打成 ENOSYS，逼 glibc 回退 | `grep Seccomp /proc/self/status`，再看 `seccomp-tools dump` |
| 只有一次 `clone3`，`execve` 计数为 0 | 执行被压进子进程的一次 syscall，没有走 ELF 加载 | 关注子进程共享的 buffer 与 `CLONE_VM` |
| 父进程在某段时间不调度（`state` 为 `D`/`S` 且无 `wait4`） | 走了 `CLONE_VFORK`，父进程挂在 `vfork_done` 上 | 找子进程的 `_exit`/`execve` 落点 |
| 子进程写 buffer 后父进程立刻可见，无 COW 页错误 | `CLONE_VM` 生效，页表共享 | 该 buffer 就是跨进程的数据通道 |
| `/proc/<pid>/stat` 的 ppid 指向已消失的 pid | `CLONE_PARENT` 让父指针错位到祖父 | 用 `NSpid` 与 pidfd 反查真实关系 |
| `sched_process_fork` tracepoint 有两条，但用户态只看到一次调用 | 内核在 `copy_process` 里统一发事件，与 libc 包装无关 | 以 tracepoint 为准，不要以 libc 调用为准 |
| `set_tid` 相关调用返回 `-EPERM` | 缺 `CAP_CHECKPOINT_RESTORE`，或被 pidns 限制 | 放弃指定 pid，改用默认分配 |
| `clone3` 返回 `-E2BIG` | 传入的 struct 比内核已知的 `CLONE_ARGS_SIZE_*` 大 | 用头文件里的 VER 常量重算 size |
| `clone3` 返回 `-EINVAL` 且 size 很小 | size 小于 `CLONE_ARGS_SIZE_VER0`（64） | 直接量内核窗口，见工具章节脚本 |
| `pkey`/`clone3` 组合题里出现 shadow stack 字样 | 目标构建带 CET/GCS，需用 `shadow_stack_token` | 转 [核心知识点](#核心知识点) 的版本窗口小节 |

## 核心知识点

### clone3 的 ABI：按 size 扩展的 struct clone_args

`clone3(unsigned long *args, size_t size)` 与 `clone` 的根本差别是**参数走内存结构**，且结构体按 `size` 做版本协商。内核只接受 `size >= CLONE_ARGS_SIZE_VER0`（64 字节）且不超过它认识的 `CLONE_ARGS_SIZE_VER2` 之类的上界，超出返回 `-E2BIG`，不足返回 `-EINVAL`。这带来两个 CTF 上很实用的副作用：其一，同一个二进制在不同内核上会拿到不同字段集；其二，seccomp 只能看到指针，看不到结构体内容。

字段顺序（uapi/linux/sched.h）：`flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup`，2025-08 之后候选字段是 `shadow_stack_token`。`set_tid` 自 5.5 起可用（需要 `CAP_CHECKPOINT_RESTORE`），`cgroup` 与 `CLONE_INTO_CGROUP` 自 5.7 起可用。x86_64 与 arm64 的 `__NR_clone3` 都是 435（asm-generic 表）。

### vfork 与 CLONE_VM|CLONE_VFORK 的真实语义

Linux 的 `vfork()` 就是 `clone(CLONE_VM|CLONE_VFORK|SIGCHLD)`。关键点不是「更快」，而是**不复制页表、不建 COW 映射**：子进程直接跑在父进程的 `mm` 上，父进程在内核里等 `vfork_done` 完成量，直到子进程 `execve` 或 `_exit` 才恢复调度。因此 fork 那一瞬间的页表复制开销与随后写触发的 COW 缺页风暴都不存在，RSS 曲线是平的——这正是「缩短暴露窗口」的机制来源。

代价同样明确：子进程只允许调用 `execve` 与 `_exit`（POSIX 语义），在子进程里 `malloc`、`printf`、加锁都可能踩坏父进程的堆或直接死锁；父进程若是多线程程序，`vfork` 属于未定义行为。CTF 里正确姿势是子进程只用寄存器与栈上的局部数据，直接发 syscall。

### CLONE_VM 下的栈与 TLS 布局

`clone` 系列的 `stack` 参数是**子进程栈顶**，不是栈底，且必须 16 字节对齐；`CLONE_VM` 意味着父子共用同一套页表，因此内核不会替你分配栈——不给栈就是让子进程在你的红区或堆上跑。`clone3` 把 `stack` 与 `stack_size` 分开传，内核按架构约定自己决定 `sp` 落在 `stack` 还是 `stack+stack_size`（x86_64 向下增长，取 `stack+stack_size` 的经典写法更容易踩到 `stack` 语义）。

`tls` 字段只在 `CLONE_SETTLS` 时生效，指向 `struct user_desc`；在 `CLONE_VM` 下，子进程沿用父进程的 TLS 基址，一旦子进程调用任何使用 `%fs`/`TPIDR_EL0` 的 libc 函数，就会读到父进程的线程控制块——这是「子进程里调 libc 会炸」的第二个原因，与分配器死锁并列。

### 无 fork 执行：把一次运行压进一个 syscall

「无 fork 执行」的目标不是制造进程，而是**让一段受控代码跑起来，同时不产生 fork 的 COW 与 execve 的加载审计点**。三条路：一是 `clone3(CLONE_VM|CLONE_VFORK)` 后在子进程里直接发 syscall（没有 `execve`，进程映像不变）；二是 `clone3(CLONE_VM)` 单飞，父进程不挂起，适合需要并发的场景，但要自己管栈与竞争；三是走 `posix_spawn`/`execveat(AT_EMPTY_PATH)`/`fexecve` 的快路径，仍然是一次 `execve`，审计面不会消失。

判断题目要哪条，看两件事：目标是否对 `execve` 设了审计/拦截，以及是否需要父子共享内存。前者决定「能不能不 exec」，后者决定「要不要 CLONE_VM」。

### seccomp 视角：ENOSYS 回退与 cl_args 的 TOCTOU

seccomp-BPF 只能比较寄存器里的标量，无法解引用 `args` 指针。于是所有基于 `SECCOMP_RET_USER_NOTIF` / `SECCOMP_RET_TRACE` 的沙箱在面对 clone3 时都陷入同一个两难：要么读目标内存做检查，此时同线程组 peer 可以用 `process_vm_writev` 在检查后、内核读取前改掉结构体（TOCTOU）；要么干脆对 clone3 返回 `-ENOSYS`，让 glibc 透明回退到 `clone`。后者是 2021 年以来容器默认策略的主流做法，也是 2025-08 LWN《Shadow-stack control in clone3()》一文评论串里被反复论证的结论。

对攻击方，这条回退是**可利用的信息**：只要 `clone3` 回 ENOSYS 而 `clone` 不被拦，就说明沙箱只做了 syscall 号过滤；反过来，若沙箱完整模拟 clone3，则新特性（`set_tid`、`CLONE_INTO_CGROUP`、`shadow_stack_token`）全部不可用。检测方则可以把「clone3 → ENOSYS」当成沙箱指纹。

### 进程树与可观测面：ppid、pidfd、tracepoint

`copy_process` 是所有进程创建路径的唯一收口，因此无论 `fork`、`vfork`、`clone`、`clone3`，`sched_process_fork` tracepoint 都会发，且带 `parent_pid/child_pid`。差别只在参数：`CLONE_PARENT` 让子进程的父指针指向调用者的父进程，`/proc/<pid>/stat` 第 4 列会显得「错位」；`CLONE_NEWPID` 让子进程成为新 pidns 的 1 号，`/proc/<pid>/status` 的 `NSpid` 会给出层级；pidfd 让父进程不必 `wait4` 也能回收与发信号，`/proc` 里只剩短暂可见的 pid。

审计侧要同时看三处：`auditd` 的 `-S clone,clone3,vfork` 规则、`bpftrace` 的 tracepoint，以及 `/proc/<pid>/sched` 里 `nr_switches` 的突变。任何一处缺失都说明观测点被绕开，而不是事件没发生。

### 时效性：当前版本窗口与失效分层

- **clone3 本体**：5.3 引入（2019-09），当前状态**可用**；参数结构按 size 协商，越界给 `E2BIG`。
- **set_tid**：5.5 引入，**条件可用**——需要 `CAP_CHECKPOINT_RESTORE`；在用户命名空间里通常拿不到。
- **CLONE_INTO_CGROUP**：5.7 引入，**条件可用**——需要可写的 cgroup v2 目录 fd，容器内多为只读。
- **clone3 + seccomp 的 ENOSYS 回退**：2021 年起成为 runc/Docker 默认行为，2025-08 仍未收敛（LWN 1034442 文下的 seccomp 讨论串）。状态**条件可用**：能用，但拿不到新字段。
- **shadow_stack_token**：Mark Brown 的补丁集到 2025-08 是 v19，尚未合入主线。**条件可用**，且必须现场自证：`grep -n shadow_stack_token /usr/include/linux/sched.h` 有输出才算可用，否则 clone3 只能拿到内核隐式分配的 shadow stack。
- **x86 CET shadow stack**：6.6 起内核支持，新线程默认分配 shadow stack。**条件可用**：返回地址被硬件影子栈二次校验，覆盖栈上 LR 会得到 `SEGV_CPERR`，不再是纯用户态可控的栈。
- **arm64 GCS**：6.13 起给用户态用（`HWCAP_GCS`、`PR_SET_SHADOW_STACK_STATUS`）。**条件可用**：新线程继承创建者的 GCS 配置，`exec` 时关闭。
- **vfork 本身**：**长期可用**，但多线程父进程属 UB；glibc 2.34+ 的 `posix_spawn` 走 `clone(CLONE_VM|CLONE_VFORK)` 而非 `vfork()`，二进制里看不到 `vfork` 符号是正常的。
- **已封堵的写法**：靠「seccomp 看不到 cl_args」来夹带敏感字段，在完整模拟 clone3 的沙箱下已不成立；被「全量 emulate」取代，而不是被某个内核版本修掉。

## 攻击链与解题流程

### Step 1：确认 syscall 面与 seccomp 策略

**目的**：先分清「内核不支持」「沙箱拒绝」「参数写错」三种 ENOSYS/EINVAL，否则后面全在猜。

**命令**：

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
strace -f -e trace=clone,clone3,vfork,execve ./target 2>&1 | head -40
```

**失败分支**：`Seccomp: 2` 且 clone3 恒 `-ENOSYS`，说明是策略层回退，改用 `clone` 号 56（x86_64）；`Seccomp: 0` 仍 ENOSYS，则是内核 < 5.3 或头文件/内核不匹配，直接降到 `clone`。

### Step 2：量出本机的 cl_args 版本窗口

**目的**：确定能安全传多大的结构体，避免 `E2BIG` 与误读尾部字段。

**命令**：

```bash
grep -n 'CLONE_ARGS_SIZE' /usr/include/linux/sched.h
python3 probe_clone3.py    # 见工具章节，只读探测 size 窗口与 errno
```

**失败分支**：头文件比运行内核新（自编译工具链常见），以脚本探到的上界为准；探到 `E2BIG` 的最小 size 就是内核认识的上界，往下退一档再试。

### Step 3：选最小原语：vfork 还是 clone3

**目的**：按「要不要共享内存」「能不能被 seccomp 拦」两个维度选路，而不是按习惯选。

**命令**：

```c
/* 父子共享缓冲、无 COW 的最小骨架；子进程只发 syscall 后 _exit */
static char child_stack[16384] __attribute__((aligned(16)));
int shared = 0;
if (clone(child_fn, child_stack + sizeof(child_stack),
          CLONE_VM | CLONE_VFORK | SIGCHLD, &shared) < 0)
    perror("clone");
```

**失败分支**：`clone` 返回 `-1` 且 `errno == EINVAL`，多为 flags 组合非法（`CLONE_VFORK` 缺 `CLONE_VM`、或 `CLONE_THREAD` 与 `CLONE_VFORK` 同用）；子进程里一旦调用 libc 分配器就可能死锁，改为纯 syscall。若父进程是多线程的，不要用这条路径，改走 `posix_spawn` 或独立进程。

### Step 4：把「执行」塞进子进程的一次调用

**目的**：在不产生 `execve` 的前提下让受控代码跑起来，同时保住父进程的内存不被踩坏。

**命令**：

```python
from pwn import *
context.clear(arch='amd64')
stub = asm('''mov rax, 1
              mov rdi, 1
              lea rsi, [rip+buf]
              mov rdx, 4
              syscall''')
print(disasm(stub))          # 先确认没有 null 字节，再决定是否迁移
```

**失败分支**：子进程写坏共享页后父进程读到垃圾，说明栈没单独分配（`CLONE_VM` 下必须给子进程一块独立栈）；`SIGSEGV` 且 `si_code == SEGV_MAPERR`，检查 `stack_size` 是否为 0；`disasm` 里出现 `00` 说明需要重排指令而不是硬塞。

### Step 5：验证可观测面，对照检测结论

**目的**：确认自己的路径在进程树、审计、tracepoint 三处各留下什么，避免「以为无痕」。

**命令**：

```bash
bpftrace -e 'tracepoint:sched:sched_process_fork { printf("%d->%d\n", args->parent_pid, args->child_pid); }' &
awk '{print "ppid="$4}' /proc/$PID/stat
```

**失败分支**：tracepoint 有事件但 `auditd` 无记录，说明 audit 规则挂在 `arch=b64` 之外或 syscall 号写错；`ppid` 与预期不符时先看 `NSpid` 再下结论。

## 常见变体与绕过

1. **clone3 + CLONE_VM|CLONE_VFORK**：默认推荐。父进程挂起、子进程共享 `mm`，无 COW。失效条件：多线程父进程、子进程调用 libc。
2. **clone3 + CLONE_VM 单飞**：父子并发，适合需要「父进程继续跑」的场景。失效条件：没有独立栈就是自毁；竞争窗口需自己加同步。
3. **clone3 + CLONE_PARENT**：让子进程的 ppid 指向调用者的父进程，进程树出现错位。失效条件：`/proc/<pid>/status` 的 `NSpid` 与 pidfd 仍能关联，审计侧照样能串起来。
4. **clone3 + set_tid**：指定子进程 pid，5.5+。失效条件：无 `CAP_CHECKPOINT_RESTORE` 直接 `EPERM`；pidns 内 pid 号空间受限。
5. **clone3 + CLONE_INTO_CGROUP**：子进程直接落到目标 cgroup，绕过「先创建再迁移」的两步审计。失效条件：cgroup v2 且目录 fd 可写，否则 `EBADF`。
6. **clone3 + CLONE_NEWUSER|CLONE_NEWPID**：一次调用直接建命名空间。失效条件：`kernel.unprivileged_userns_clone=0`、AppArmor 限制、或 seccomp 拦 `unshare`/`clone3`。
7. **vfork() 直调**：最老的原语，libc 里就是 `clone` 包装。失效条件：子进程碰 libc；父进程多线程。
8. **posix_spawn 快路径**：glibc 内部用 `clone(CLONE_VM|CLONE_VFORK)`。失效条件：仍然产生 `execve`，审计面没有消失。
9. **clone 老号 56/220 + CLONE_VM|CLONE_VFORK**：seccomp 只白名单 `clone` 时的替代。失效条件：拿不到 clone3 的新字段（`set_tid`、`cgroup`、`shadow_stack_token`）。
10. **fork + execve 对照**：有 COW 峰值、有 `execve` 事件。作为基线，用于证明「无 fork 路径确实少了一层」。

## 工具与脚本模板

1. `strace -f -e trace=clone,clone3,vfork,execve,wait4 ./target`：看真实 syscall 序列，别信 libc 符号。
2. `seccomp-tools dump ./target`：导出 BPF，确认 clone3 是被 ENOSYS 还是被 EPERM。
3. `bpftrace -e 'tracepoint:sched:sched_process_fork {...}'`：唯一收口的事件源。
4. `perf trace -e clone3,clone,vfork -a`：系统级对照，适合看不到目标进程时。
5. `auditctl -a always,exit -F arch=b64 -S clone3 -k newproc`：审计侧最小规则。
6. `grep -n 'CLONE_ARGS_SIZE\|shadow_stack_token' /usr/include/linux/sched.h`：版本窗口自证。
7. `awk '{print $4}' /proc/<pid>/stat`：ppid 速查。
8. `python3 -c 'import os; print(os.pidfd_open(os.getpid()))'`：pidfd 可用性探测。
9. `unshare --fork --pid --mount-proc bash`：作为「有 fork」的对照实验。
10. `qemu-x86_64 -strace ./target`：在用户态模拟里看 syscall，不必真跑内核。
11. `pwntools: asm()/shellcraft`：生成最小 stub，避免手写编码错误。
12. `readelf -n ./target` 与 `grep -i bti\|pac /proc/cpuinfo`：判断目标是否带 CET/GCS 属性。

下面这个脚本只做只读探测：拿 `clone3` 的 size 窗口与 errno，不创建进程。

```python
#!/usr/bin/env python3
# 只读探测 clone3 的 size 窗口：不创建任何进程，只观察 errno
import ctypes, errno, os, platform

libc = ctypes.CDLL(None, use_errno=True)
NR = {"x86_64": 435, "aarch64": 435}.get(platform.machine())
if NR is None:                     # 非 asm-generic 架构，直接放弃
    raise SystemExit("unsupported arch: " + platform.machine())

buf = ctypes.create_string_buffer(160)   # 全零的 clone_args

def probe(size: int) -> str:
    ctypes.set_errno(0)
    r = libc.syscall(NR, ctypes.byref(buf), ctypes.c_size_t(size))
    e = ctypes.get_errno()
    return f"size={size:<4} ret={r:<3} errno={errno.errorcode.get(e, e)}"

for size in (0, 8, 63, 64, 72, 80, 88, 96, 104, 112, 120, 128, 160):
    print(probe(size))

print("--- 判读 ---")
print("EINVAL@小 size = 低于 CLONE_ARGS_SIZE_VER0；E2BIG@大 size = 超过内核已知上界")
print("两者之间最宽的 size 就是本机可安全传递的结构体长度")
```

第二个片段只做编译期对照：打印本机头文件里的字段偏移与版本常量，用来解释为什么「同一份代码在别人的内核上 `E2BIG`」。

```c
/* check_clone_args.c: 只打印字段偏移与版本常量，不创建任何进程 */
#include <stddef.h>
#include <stdio.h>
#include <linux/sched.h>

#define OFF(f) printf("  %-14s %3zu\n", #f, offsetof(struct clone_args, f))

int main(void)
{
    printf("VER0=%d VER1=%d VER2=%d sizeof=%zu\n",
           CLONE_ARGS_SIZE_VER0, CLONE_ARGS_SIZE_VER1,
           CLONE_ARGS_SIZE_VER2, sizeof(struct clone_args));
    OFF(flags); OFF(pidfd); OFF(child_tid); OFF(parent_tid);
    OFF(exit_signal); OFF(stack); OFF(stack_size); OFF(tls);
#if defined(CLONE_ARGS_SIZE_VER1)
    OFF(set_tid); OFF(set_tid_size);
#endif
#if defined(CLONE_ARGS_SIZE_VER2)
    OFF(cgroup);
#endif
    return 0;
}
```

```bash
gcc -O0 -o /tmp/check_clone_args check_clone_args.c && /tmp/check_clone_args
```

判读：`sizeof` 大于运行内核的已知上界时，`clone3` 会 `E2BIG`；正确做法是用脚本探到的最大成功 size，而不是 `sizeof`。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `clone3` 恒 `-ENOSYS`，就断言内核 < 5.3 | 实际是 seccomp 默认动作把 clone3 打成 ENOSYS | `grep Seccomp /proc/self/status` + `seccomp-tools dump`；换 `clone` 号验证 |
| `clone3` 返回 `-E2BIG` | 传入 size 超过内核已知的 `CLONE_ARGS_SIZE_VER*` | 用工具章节脚本二分 size，取最大成功值 |
| 子进程 `printf` 后父进程堆损坏或死锁 | `CLONE_VM` 下子进程调用了 libc 分配器/锁 | 子进程只保留 syscall 与 `_exit`，重跑对照 |
| 子进程一开始就 `SIGSEGV`，`si_code=SEGV_MAPERR` | 没给子进程独立栈，或 `stack_size` 为 0 | 打印 `clone` 的返回与栈顶地址；确认 stack 页已 map |
| `CLONE_VM` 但不带 `CLONE_VFORK`，父进程数据被踩 | 父子并发执行同一段栈 | 加 `CLONE_VFORK` 或显式同步；用 `strace` 看父子 syscall 交错 |
| 以为没有 `fork()` 就没有进程创建事件 | `copy_process` 统一发 `sched_process_fork` | `bpftrace` 看 tracepoint；事件一定在 |
| `CLONE_PARENT` 后仍被关联到真实父进程 | `NSpid`/pidfd 保留完整关系链 | `grep NSpid /proc/<pid>/status`；用 pidfd 反查 |
| 用 `set_tid` 指定 pid 报 `EPERM` | 缺 `CAP_CHECKPOINT_RESTORE` 或被 pidns 限制 | `capsh --print`；在 namespace 内外各试一次 |

## 进阶方向

- 服务端反复 fork 的连接复用与爆破：转 `pwn-fork-server-brute.md`，本文不覆盖。
- 无文件执行与 `memfd_create`+`fexecve` 的落地细节：转 `pwn-memfd-fexecve.md`。
- 纯 syscall shellcode 的编码与调用约定：转 `pwn-shellcode-syscall-only.md`。
- 把共享页做成「按线程可见」的隐藏缓冲：转 `pwn-pku-exec.md`，两者可组合成 clone3 + PKU 的时序。
- 跨架构同一原语：`pwn-arm64-svc-pac.md`（`svc #0`）与 `pwn-riscv-ecall.md`（`ecall`）。
- 下一步研究方向：`clone3` 的 `shadow_stack_token` 一旦合入，`CLONE_VFORK` + shadow stack 的组合会改变「子进程栈可控」的前提，值得跟踪 LWN 与 linux-arch 邮件列表。
- 对照阅读：`pwn-cet-shadow-stack.md` 讲 x86 CET 的检测与绕过模型，本文只处理「谁创建线程」这一侧，两者在 `PR_SET_SHADOW_STACK_STATUS`/`map_shadow_stack` 处交集。
- 工程化方向：把 clone3 的 size 协商写进利用脚本的自检流程，避免在目标机上一上来就 `E2BIG`；这条经验同样适用于 `openat2`、`io_uring_setup` 等按结构体大小扩展的新 syscall。

## 参考来源

1. [clone(2) — clone3 与 struct clone_args](https://man7.org/linux/man-pages/man2/clone.2.html)（访问于 2026-12-14）
2. [vfork(2)](https://man7.org/linux/man-pages/man2/vfork.2.html)（访问于 2026-12-14）
3. [pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)（访问于 2026-12-14）
4. [LWN: Shadow-stack control in clone3()（2025-08-26）](https://lwn.net/Articles/1034442/)（访问于 2026-12-14）
5. [seccomp(2)：SECCOMP_RET_USER_NOTIF 与参数不可解引用的约束](https://man7.org/linux/man-pages/man2/seccomp.2.html)（访问于 2026-12-14）
6. [seccomp filter 内核文档](https://docs.kernel.org/userspace-api/seccomp_filter.html)（访问于 2026-12-14）
7. [uapi/linux/sched.h（struct clone_args 定义）](https://github.com/torvalds/linux/blob/master/include/uapi/linux/sched.h)（访问于 2026-12-14）
8. [cachetlb 与 I-cache 一致性要求（跨架构对照）](https://docs.kernel.org/core-api/cachetlb.html)（访问于 2026-12-14）
