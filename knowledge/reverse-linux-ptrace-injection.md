---
title: "CTF Reverse - Linux ptrace 注入"
categories: ["reverse"]
topics:
  - "PTRACE_ATTACH 与寄存器/内存原语"
  - "process_vm_writev 与 /proc/pid/mem 变体"
  - "Yama ptrace_scope 权限矩阵"
  - "已运行进程的写保护与架构差异"
  - "auditd 与 eBPF 检测面"
signals:
  - "目标进程 /proc/pid/status 的 TracerPid 非 0"
  - "注入后进程状态出现 t 或 T（group-stop）"
  - "maps 里出现 rwx 匿名段或与 ELF 不符的可执行页"
  - "ptrace attach 返回 EPERM 且 ptrace_scope 为 1"
  - "process_vm_writev 返回 EFAULT 或 EPERM"
  - "auditd 出现 ptrace 系统调用规则命中 record"
  - "容器内 ptrace 失败但裸机相同 uid 成功"
load_when: "当需要向已运行的 Linux 进程写入数据或劫持控制流、而 attach 被拒或进程带反调试时加载本文，用于按 Yama/能力/写保护分层定位拒绝原因并选择检测与验证手段"
---

# CTF Reverse - Linux ptrace 注入

> **适用版本**：Linux 6.1 LTS / 6.8（Ubuntu 24.04）/ 6.12 LTS（Debian 13）；Yama 与 process_vm 语义以本机 `/usr/include/linux/ptrace.h` 与 `man 2 ptrace` 为准
> **最后更新**：2026-12-14
> **覆盖**：attach/poke/regs 原语链、process_vm_writev 与 /proc/pid/mem 变体、Yama ptrace_scope 与能力门槛、已运行进程的写保护与 x86-64/arm64 差异、auditd 与 eBPF 检测面；不覆盖内核态 ptrace 实现分析与 eBPF 程序开发
> **参考**：man7 的 ptrace(2)/process_vm_readv(2)/proc(5)、Linux 内核 Yama 文档、linux-audit 审计规则仓库
> **边界**：与 `knowledge/pwn-ptrace-injection.md` 分工——该文从 pwn 题角度讲 ptrace 反调试与调试器对抗，本文讲「向别人注入」的原语与门槛；与 `knowledge/pwn-kernel-process-vm.md` 分工——该文讲内核侧 `access_process_vm`/`get_user_pages` 的实现，本文只讲用户态接口与拒绝条件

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

ptrace 注入的失败几乎都发生在三个门之一：Yama/能力的**权限门**、`/proc` 视图的**可见门**、页属性与架构的**写入门**。先分清是哪一门，比换 payload 有效得多。

| 观测 | 含义 | 下一步 |
| --- | --- | --- |
| `cat /proc/sys/kernel/yama/ptrace_scope` 为 1 | 只允许 attach 子孙进程或已 `PR_SET_PTRACER` 的进程 | 用「先 fork 再 exec」的父子模型，或调 `PR_SET_PTRACER_ANY` |
| 为 2 或 3 | 需要 `CAP_SYS_PTRACE`（2）或完全禁止（3） | 检查 `CapEff`，容器里看 `--cap-add=SYS_PTRACE` |
| attach 返回 `EPERM` 而 uid 相同 | 权限门：Yama、AppArmor `ptrace` 规则或 `PR_SET_DUMPABLE=0` | 读 `/proc/pid/status` 的 `TracerPid` 与 `Dumpable` |
| attach 返回 `ESRCH` | 进程不存在，或 pid namespace 视图错位 | `ls -l /proc/<pid>/ns/pid` 与自身比对 |
| `/proc/pid/status` 出现 `TracerPid: <非0>` | 已有调试器/反调试在跟 | 换目标，或先处理占用者（会互相干扰） |
| 进程状态为 `t`/`T` 且不是被 Ctrl-Z | 被 group-stop（attach 后未 `PTRACE_CONT`） | `PTRACE_CONT`/`PTRACE_DETACH` 释放，否则目标挂死 |
| `process_vm_writev` 返回 `EPERM` | 走了和 ptrace 相同的 `PTRACE_MODE_ATTACH_REALCREDS` 检查 | 同样受 Yama 约束，回第一条 |
| `process_vm_writev` 返回 `EFAULT` | 目标地址不在可写映射内（或跨页越界） | 先 `process_vm_readv` 试读，或读 `/proc/pid/maps` 核对 |
| `maps` 出现 `rwxp` 匿名段 | 已有注入或 JIT 页（也可能是正常 JIT） | 结合 `smaps` 的 `Anonymous` 与 inode 判断 |
| auditd 出现 `key=ptrace_attach` 记录 | 检测面命中，注入行为已被记录 | 读 `ausearch -k ptrace_attach -i` 确认调用者与目标 |

补充一条：`ptrace` 是 **per-thread** 的。多线程目标里 attach 主线程不会拦住其他线程继续执行，因此「注入后目标没停在预期位置」通常是线程选择问题，不是权限问题。

## 核心知识点

### PTRACE_ATTACH 与寄存器/内存原语

最小链条是四步：`PTRACE_ATTACH` → `waitpid(pid, &st, 0)` 等 stop → `PTRACE_GETREGS` 取 `user_regs_struct` → `PTRACE_POKETEXT`/`PTRACE_POKEDATA` 写内存 → 改 `rip` → `PTRACE_CONT`。`PTRACE_PEEK*`/`POKE*` 一次搬一个机器字（x86-64 上 `sizeof(long)=8`），未对齐地址要「读整字 → 改目标字节 → 写回整字」，否则会把相邻字节写坏。

x86-64 的 `user_regs_struct` 字段顺序（glibc `sys/user.h`）：`r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs`。注入时通常只需 `rip`/`rsp`/`rax` 与两个参数寄存器。

```c
struct user_regs_struct regs;
ptrace(PTRACE_ATTACH, pid, 0, 0);
waitpid(pid, &st, 0);
ptrace(PTRACE_GETREGS, pid, 0, &regs);
long word = ptrace(PTRACE_PEEKTEXT, pid, regs.rip, 0);   // 先读原值
ptrace(PTRACE_POKETEXT, pid, regs.rip, word);            // 再写回，验证写原语
regs.rip = (unsigned long)payload;
ptrace(PTRACE_SETREGS, pid, 0, &regs);
ptrace(PTRACE_CONT, pid, 0, 0);
```

`PTRACE_ATTACH` 会向目标发 SIGSTOP 并使其进入 group-stop；`PTRACE_SEIZE` + `PTRACE_INTERRUPT` 则不产生这一步，目标不会出现「被 SIGSTOP 停住」的可观测状态，隐蔽性略好，但需要 3.4+ 内核。

### process_vm_writev 与 /proc/pid/mem 变体

`process_vm_readv`/`process_vm_writev`（3.2+）把「逐字 poke」换成一次 iovec 批量搬移，适合写入大段 payload；代价是它只做内存搬运，**不能改寄存器**，控制流仍要 ptrace 或 `/proc/pid/mem` 配合。

```python
import ctypes, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
local = ctypes.create_string_buffer(b"HELLO")
remote = 0x7f0000000000          # 必须来自 maps 的 rw 段
n = libc.process_vm_writev(pid, (ctypes.c_void_p * 1)(ctypes.addressof(local)),
                           (ctypes.c_size_t * 1)(5),
                           (ctypes.c_void_p * 1)(remote),
                           (ctypes.c_size_t * 1)(5), 0)
print(n, ctypes.get_errno())     # -1 + EPERM 说明权限门没过
```

两者共用同一条内核检查：`ptrace_may_access(task, PTRACE_MODE_ATTACH_REALCREDS)`。所以 `PR_SET_DUMPABLE=0`、Yama 限制、AppArmor/SELinux 的 ptrace 规则对 ptrace 与 process_vm 同时生效。`/proc/pid/mem` 是第三条路：`open` 成功后用 `pread`/`pwrite` 直接改内存，写入走 `FOLL_FORCE`，能改只读映射（这也是它与 `process_vm_writev` 的关键差别）。

### Yama ptrace_scope 的权限矩阵

`/proc/sys/kernel/yama/ptrace_scope`（Ubuntu 默认 1，容器常继承宿主或为 0）：

| 值 | 语义 | 绕过条件 |
| --- | --- | --- |
| 0 | 经典模式，同 uid + dumpable 即可 attach | 无需额外条件 |
| 1 | restricted：只允许 attach 自己的子孙，或已声明 `PR_SET_PTRACER` 的进程 | 用 fork/exec 建立父子关系；或目标自己调 `prctl(PR_SET_PTRACER, ...)` |
| 2 | admin-only：需要 `CAP_SYS_PTRACE` | 提升能力或改 sysctl（需 root） |
| 3 | no attach：完全禁止 | 只能改 sysctl 或走内核面 |

`PR_SET_PTRACER` 的取值：具体 pid、`PR_SET_PTRACER_ANY`（`(unsigned long)-1`，放开给同 uid 任意进程）。注意这是**目标进程**主动声明，攻击者无法替目标设置——所以 scope=1 时唯一稳的路线是「自己做父进程」。

```bash
cat /proc/sys/kernel/yama/ptrace_scope
grep -E 'CapEff|TracerPid|Dumpable' /proc/<pid>/status
capsh --decode=$(grep CapEff /proc/self/status | awk '{print $2}')
```

容器侧：Docker 默认 capabilities 不含 `CAP_SYS_PTRACE`，且默认 seccomp profile 通常放行 `ptrace`（是否放行以 `docker inspect` 的 profile 为准），所以「能力缺失」比「syscall 被拦」更常见；Kubernetes 里 `securityContext.capabilities.add: ["SYS_PTRACE"]` 就是显式开这个面。

### 已运行进程的写保护与架构差异

写 `.text`（`r-xp`）时，`PTRACE_POKEDATA` 走 `access_process_vm` + `FOLL_FORCE`，内核直接改物理页，**不需要**先 `mprotect`；这是 ptrace 注入比「远程 dlopen」更省事的原因。但有三点限制：

1. `FOLL_FORCE` 只对「私有可写映射」或 COW 页生效；对 `MAP_SHARED` 的只读文件映射（例如共享库代码段）写入可能改到 page cache，影响所有进程，风险与检测面都更大。
2. x86-64 的 I-cache 与 D-cache 一致，写完即可执行；arm64 需要 I-cache 失效，`PTRACE_POKETEXT` 路径内核会处理，但经 `/proc/pid/mem` 写入不会——以本机 `arch/arm64/kernel/ptrace.c` 为准，实测为准。
3. 写完不恢复原字节、不恢复寄存器，目标会在下一次执行到该地址时崩溃；「注入成功」与「目标存活」要分开验证。

大页与 THP 也会带来偏移问题：`PTRACE_PEEKTEXT` 以字为单位，跨大页边界不会出错，但计算 payload 地址时用 `maps` 的段起点加偏移更稳。

### 检测面：auditd、TracerPid 与 maps

三层可见性，从便宜到贵：

- `/proc/<pid>/status` 的 `TracerPid`：任何时刻一次读取即可，最便宜的检测；`Dumpable: 0` 也是强信号（正规程序很少关）。
- auditd：`-a always,exit -F arch=b64 -S ptrace -k ptrace_attach` 记录所有 ptrace 调用（含 `PTRACE_TRACEME`），`ausearch -k ptrace_attach -i` 可看 `pid`/`ppid`/`comm`/`exe`。`process_vm_writev` 需要单独加 `-S process_vm_writev`。
- eBPF：`bpftrace -e 'tracepoint:syscalls:sys_enter_ptrace { @[comm, args->request] = count(); }'`，比 auditd 轻，但需要 root 与 `CAP_BPF`；kprobe `security_ptrace_access_check` 能看到被拒的那次尝试（auditd 看不到拒绝原因）。

补充信号：注入后目标线程的 `/proc/<pid>/task/<tid>/stack` 会显示停在 `ptrace_stop`；`smaps` 里匿名可执行段的 `VmFlags` 与正常 JIT 不同（JIT 一般有 `sd` 或与 `[anon:...]` 命名相关，需按发行版实测）。

### 时效性：当前版本窗口与失效分层

- 依赖：ptrace 本身无版本门槛；`process_vm_*` 需 3.2+；`PTRACE_SEIZE`/`INTERRUPT` 需 3.4+；`PTRACE_GET_SYSCALL_INFO` 需 5.3+；`PTRACE_O_SUSPEND_SECCOMP` 需 `CAP_SYS_ADMIN` 且内核开启 `CONFIG_CHECKPOINT_RESTORE`。
- 当前状态：同 uid 且 dumpable 的进程 —— **可用**（scope=0 时无附加条件）；scope=1 下的非子孙进程 —— **条件可用**（必须建立父子关系或目标主动 `PR_SET_PTRACER`）；容器内 —— **条件可用**（取决于 capabilities 与 seccomp）；`PTRACE_TRACEME` 反调试 —— **仍有效**，但很容易被 `PTRACE_DETACH` + 重新 attach 绕开。
- 失效原因：不是「ptrace 被禁」，而是**默认值收紧**——Ubuntu 等发行版把 `ptrace_scope` 设为 1；容器运行时默认丢弃 `CAP_SYS_PTRACE`；`PR_SET_DUMPABLE=0` 在安全敏感进程里变常见。
- 近 24 个月（2024–2026）变化：Ubuntu 24.04 起默认限制非特权 user namespace（`kernel.apparmor_restrict_unprivileged_userns=1`），影响的是「先造 userns 再提权」的链路，不改变 ptrace 检查本身；AppArmor 的 `ptrace` 规则在新版本里更常被策略启用；内核对 `FOLL_FORCE` 的收紧持续进行，具体补丁以发行版内核 changelog 为准（**不在此处引用编号**）。

## 攻击链与解题流程

### Step 1：确认目标与权限门

**目的**：在动手前判定 attach 会不会被 Yama/能力/dumpable 拒绝，避免把 `EPERM` 误判成代码问题。

**命令**：

```bash
cat /proc/sys/kernel/yama/ptrace_scope
grep -E 'TracerPid|Dumpable|CapEff' /proc/<pid>/status
ps -o pid,ppid,user,stat,comm -p <pid>
readlink /proc/<pid>/exe
```

**失败分支**：`CapEff` 的 bit 19（`CAP_SYS_PTRACE`）为 0 且 scope=2 → 该环境无法 attach，转「自己当父进程」的模型或放弃；`Dumpable: 0` → 目标主动关闭，只有 root（带 `CAP_SYS_PTRACE`）能覆盖；`TracerPid` 非 0 → 已有 tracer，先确认是不是自己的调试器。

### Step 2：选注入点与 payload 落点

**目的**：找到可写且可执行（或可改为可执行）的地址，避免写到共享库只读映射造成全局污染。

**命令**：

```bash
grep -E 'rw-p|rwxp' /proc/<pid>/maps | head -20
awk '/rw-p/ && $6 == "" {print}' /proc/<pid>/maps | head   # 匿名可写段
grep -A3 -E '^[0-9a-f]+-[0-9a-f]+ rw-p' /proc/<pid>/smaps | head -20
```

**失败分支**：没有匿名可写段 → 用栈（`[stack]`）或堆（`[heap]`）尾部空隙，注意别覆盖活跃数据；目标有大量 `rwxp` JIT 段 → 优先复用 JIT 页（有合法来源，检测面更低），但要确认其生命周期。

### Step 3：写入 payload 并校验

**目的**：先验证「能写」再验证「能执行」，两步分开，失败时能立刻定位。

**命令**：

```c
/* 伪代码：写入 + 回读校验 */
write_mem(pid, addr, buf, len);              /* PTRACE_POKEDATA 或 process_vm_writev */
unsigned char check[16];
read_mem(pid, addr, check, sizeof check);    /* PTRACE_PEEKDATA / process_vm_readv */
memcmp(buf, check, sizeof check) == 0 ? puts("write ok") : puts("write mismatch");
```

**失败分支**：写入返回 `EPERM`/`EFAULT` → 回 Step 1（权限门）或 Step 2（地址不可写）；回读一致但执行崩溃 → 页不可执行（`rw-p` 且未改权限），需要改页属性或用 `mprotect` 的 ROP 调用（这会引入新的调用面）。

### Step 4：劫持控制流并等待命中

**目的**：把 `rip` 指到 payload，保留可返回的路径，确认代码真的执行。

**命令**：

```c
regs.rip = payload_addr;                 // 或压一个返回地址后跳到 payload
ptrace(PTRACE_SETREGS, pid, 0, &regs);
ptrace(PTRACE_CONT, pid, 0, 0);
waitpid(pid, &st, 0);                    // 等下一次 stop / 退出
```

**失败分支**：目标直接退出（`WIFEXITED`）→ payload 触发崩溃或 `exit`，用 `WIFSIGNALED` 的 `WTERMSIG` 判断是 SIGSEGV 还是 SIGILL；停在非预期地址 → 多线程目标被别的线程抢了执行，改为 attach 具体 tid（`/proc/<pid>/task/`）。

### Step 5：还原、取证与检测面核对

**目的**：把目标恢复到可继续运行的状态，并留下可复核证据。

**命令**：

```bash
ausearch -k ptrace_attach -i | tail -20
bpftrace -e 'tracepoint:syscalls:sys_enter_ptrace { @[comm] = count(); }'   # 需 root
```

```c
restore_bytes(pid);                      /* 写回原字节 */
ptrace(PTRACE_SETREGS, pid, 0, &orig);   /* 恢复寄存器 */
ptrace(PTRACE_DETACH, pid, 0, 0);        /* 释放，信号 0 避免注入 SIGSTOP */
```

**失败分支**：`PTRACE_DETACH` 返回 `ESRCH` → 目标已退出，原字节恢复无意义，改为在 writeup 里记录「不可恢复」；`ausearch` 无记录 → 审计未开或规则未加载，用 `auditctl -l` 确认。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价与检测面 |
| --- | --- | --- | --- |
| attach + POKETEXT | 经典路径，scope=0 或目标为子孙 | 产生 group-stop，目标状态可见 | `TracerPid` 与 `ptrace_stop` 栈立刻暴露 |
| SEIZE + INTERRUPT | 3.4+ 内核 | 不注入 SIGSTOP，状态更干净 | 需要处理 `PTRACE_EVENT_STOP` 语义 |
| process_vm_writev + setregs | 需要写大段数据 | 批量搬移，快；仍需 ptrace 改寄存器 | 共用权限门，auditd 需单独加规则 |
| `/proc/pid/mem` pwrite | 目标 dumpable 且可 open | 可写只读映射（`FOLL_FORCE`） | open 行为在 ES/审计里可见 |
| fork/exec 建立父子关系 | scope=1 的默认场景 | 不碰 sysctl，直接满足 Yama | 需要控制目标的启动方式 |
| `PR_SET_PTRACER_ANY` | 目标是自家程序 | 目标主动放开 attach | 写入的是目标自己的代码，实战少见 |
| gdb/lldb `call` 注入 | 有调试器且允许 attach | 直接调用函数而非写 shellcode | 调试器自身进程树显眼 |
| eBPF uprobe 注桩 | 有 `CAP_BPF`/`CAP_SYS_ADMIN` | 不改目标内存，走内核插桩 | 需 root；bpffs/程序加载可审计 |
| `memfd_create` + `/proc/pid/mem` 搬 ELF | 目标可 open mem | 不落地文件，直接铺 ELF 段 | 匿名可执行段增多，`maps` 可辨 |
| 容器内 `SYS_PTRACE` + host pid ns | 容器有该 capability 且共享 pid ns | 直接对宿主进程操作 | 容器配置本身就是审计点 |

选型建议：CTF 里优先 fork/exec 模型（绕开 scope=1 无需特权）；真实环境里优先 `/proc/pid/mem`（一次性写完、少 syscall），但要接受 `open` 的系统调用痕迹。

## 工具与脚本模板

1. `gdb`：`attach <pid>`、`info registers`、`call (void)func()`、`set {char}addr=0x90`；`--batch` 模式适合脚本化。
2. `lldb`：`process attach --pid`、`register write rip`、`memory write`；macOS/Linux 通用。
3. `strace -f -e trace=ptrace,process_vm_writev,openat -p <pid>`：观察注入方自己的 syscall 序列，最快确认「哪一步被拒」。
4. `auditctl`/`ausearch`：`-a always,exit -F arch=b64 -S ptrace -k ptrace_attach` 建规则，`ausearch -k ptrace_attach -i` 读记录。
5. `bpftrace`：`tracepoint:syscalls:sys_enter_ptrace`、`kprobe:security_ptrace_access_check`，后者能看到被拒绝的那次检查。
6. `perf trace -e ptrace,process_vm_writev`：无 auditd 时的轻量替代。
7. `capsh --print` / `capsh --decode=<hex>`：确认 `CAP_SYS_PTRACE` 是否存在，容器里最常用。
8. `setcap cap_sys_ptrace+ep <binary>`：给单个二进制授能（实验室用），比改 sysctl 影响面小。
9. `unshare`/`nsenter`：构造 pid namespace 视图，验证「在 host ns 能看到但容器内看不到」的差异。
10. `pwntools`：`process`/`ELF`/`ROP`，CTF 里做寄存器与内存读写的常用封装。
11. `readelf -l`/`objdump -d`：定位可执行段与 gadget，配合计算 payload 地址。
12. `smaps` + `pmap -x`：核对匿名可执行段与页属性，判断注入点是否会被回收。

下面脚本用 ctypes 直接调 `ptrace`，对**自己 fork 出来的子进程**做一次完整体检：读 scope、读寄存器、读一页、原值写回、detach。它不注入任何代码，只验证原语是否可用。

```python
#!/usr/bin/env python3
"""ptrace 体检：对自建子进程做 attach / GETREGS / PEEKTEXT / 原值写回 / detach。"""
import ctypes
import os
import sys
import time

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]

PEEKTEXT, POKETEXT, GETREGS, ATTACH, DETACH = 1, 4, 12, 16, 17

class UserRegs(ctypes.Structure):
    """x86-64 的 user_regs_struct；arm64 字段不同，需按 arch 分支。"""
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax "
        "rip cs eflags rsp ss fs_base gs_base ds es fs gs").split()]

def call(req, pid, addr=0, data=0):
    ctypes.set_errno(0)
    ret = libc.ptrace(req, pid, addr, data)
    err = ctypes.get_errno()
    if ret == -1 and err:
        raise OSError(err, os.strerror(err))
    return ret

def read_kv(pid, key):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith(key + ":"):
                return line.split()[1]
    except OSError:
        pass
    return "?"

def scope():
    try:
        return open("/proc/sys/kernel/yama/ptrace_scope").read().strip()
    except OSError:
        return "n/a"

def main(pid):
    print(f"scope={scope()} pid={pid} tracer_before={read_kv(pid, 'TracerPid')}")
    call(ATTACH, pid, 0, 0)
    os.waitpid(pid, 0)                       # ptrace-stop 会被报告给 tracer
    regs = UserRegs()
    call(GETREGS, pid, 0, ctypes.addressof(regs))
    print(f"rip={regs.rip:#x} rsp={regs.rsp:#x} rax={regs.rax:#x}")
    word = call(PEEKTEXT, pid, regs.rip, 0)
    print(f"peek @rip={ctypes.c_ulonglong(word).value:#018x}")
    call(POKETEXT, pid, regs.rip, word)      # 原值写回，只验证写原语
    call(DETACH, pid, 0, 0)
    print(f"tracer_after={read_kv(pid, 'TracerPid')}（detach 后应为 0）")

if __name__ == "__main__":
    target = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    if not target:
        target = os.fork()
        if target == 0:
            time.sleep(30)
            os._exit(0)
        time.sleep(0.3)
    main(target)
```

判读：`scope=1` 时用无参调用（脚本自己 fork）应当成功；换成外部 pid 会得到 `EPERM`，这就是 Yama 门的直接对比实验。arm64 上 `GETREGS` 返回的是 `user_pt_regs`（`regs[31]`、`sp`、`pc`、`pstate`），脚本要改写结构体才能用。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| attach 立刻 `EPERM`，uid 相同 | Yama scope=1 且不是子孙进程 | 脚本自 fork 对照，或读 `ptrace_scope` |
| `GETREGS` 返回 `EIO` | 目标还没进入 ptrace-stop（漏了 `waitpid`） | 确认 `waitpid(pid, &st, 0)` 返回且 `WIFSTOPPED(st)` |
| 写入成功但目标执行崩溃 | 页不可执行，或写到共享库只读映射污染了 page cache | `grep <addr> /proc/pid/maps` 看权限位，`smaps` 看是否 shared |
| 注入后目标卡死不动 | attach 后没 `PTRACE_CONT`/`DETACH`，目标停在 group-stop | `ps -o stat` 出现 `t`，补一次 `PTRACE_CONT` |
| 多线程目标只停了主线程 | ptrace 是 per-thread，其他线程照常跑 | 遍历 `/proc/pid/task`，按需 attach 具体 tid |
| `process_vm_writev` 返回 `EFAULT` | 目标地址未映射或 iovec 跨页越界 | 先 `process_vm_readv` 试读同地址 |
| 目标 `Dumpable: 0` 时全部失败 | 进程主动关闭 dumpable，`/proc/pid/mem` 与 ptrace 都受影响 | `grep Dumpable /proc/pid/status`；root 带 `CAP_SYS_PTRACE` 例外 |
| 容器内失败、宿主成功 | 容器缺 `CAP_SYS_PTRACE` 或 pid ns 不同 | `capsh --print`、`ls -l /proc/1/ns/pid` 对比 |
| arm64 上写入成功但执行 SIGILL | I-cache 未失效（经 `/proc/pid/mem` 路径写入） | 改用 `PTRACE_POKETEXT`，或以本机内核实现为准实测 |

## 进阶方向

- `PTRACE_SEIZE` 下 `PTRACE_EVENT_STOP` 与 `PTRACE_LISTEN` 的组合对「不打断目标」的注入影响——**未验证**，需要在 6.x 内核上测 group-stop 语义。
- arm64 上经 `/proc/pid/mem` 写代码段后的 I-cache 一致性是否可靠——**未验证**，以 `arch/arm64/kernel/ptrace.c` 与实测为准。
- `PTRACE_O_SUSPEND_SECCOMP` 在 `CONFIG_CHECKPOINT_RESTORE` 关闭的发行版内核上的行为——**未验证**。
- 用 `security_ptrace_access_check` 的 eBPF 挂点做「拒绝原因归因」（Yama vs AppArmor vs dumpable）——**未验证**，但比 auditd 更适合做检测工程。
- 内核 `FOLL_FORCE` 收紧对 `/proc/pid/mem` 写只读映射的长期影响，需要跟踪各发行版 LTS 内核的 changelog 而非上游主线。

## 参考来源

- [ptrace(2) - Linux man page](https://man7.org/linux/man-pages/man2/ptrace.2.html) （访问于 2026-12-14）
- [process_vm_readv(2) - Linux man page](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html) （访问于 2026-12-14）
- [Yama - Linux Kernel Documentation](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) （访问于 2026-12-14）
- [proc(5) - Linux man page](https://man7.org/linux/man-pages/man5/proc.5.html) （访问于 2026-12-14）
- [linux-audit/audit-userspace](https://github.com/linux-audit/audit-userspace) （访问于 2026-12-14）
- [MITRE ATT&CK T1055.008 - Ptrace System Calls](https://attack.mitre.org/techniques/T1055/008/) （访问于 2026-12-14）
- [kprobetrace - Linux Kernel Documentation](https://www.kernel.org/doc/html/latest/trace/kprobetrace.html) （访问于 2026-12-14）
