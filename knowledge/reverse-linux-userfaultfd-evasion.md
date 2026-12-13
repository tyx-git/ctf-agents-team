---
title: "CTF Reverse - Linux userfaultfd 规避"
categories: ["reverse"]
topics:
  - "userfaultfd 注册与事件环"
  - "缺页窗口的利用与规避两方向"
  - "vm.unprivileged_userfaultfd 门槛"
  - "seccomp 与容器拦截面"
  - "syscall 审计与内存异常检测"
signals:
  - "syscall userfaultfd 返回 EPERM 而进程以普通用户运行"
  - "/proc/sys/vm/unprivileged_userfaultfd 为 0"
  - "进程有线程长期阻塞在 poll 且 maps 存在匿名缺页区"
  - "UFFDIO_API 返回 EINVAL（features 超出内核支持）"
  - "UFFDIO_REGISTER 返回 EPERM 或 EINVAL（模式或权限不足）"
  - "auditd 出现 key=uffd 的 userfaultfd 记录"
  - "同一 uid 在裸机可用、容器内 EPERM"
load_when: "当目标出现被外部暂停的缺页、竞争窗口异常稳定，或需要判断 userfaultfd 在这台机器上是否可用时加载本文，用于区分 sysctl 门槛、seccomp 拦截与 ioctl 参数错误并选择验证命令"
---

# CTF Reverse - Linux userfaultfd 规避

> **适用版本**：Linux 5.15 / 6.1 LTS / 6.8（Ubuntu 24.04）/ 6.12 LTS（Debian 13）；`UFFDIO_*` 的可用集合以本机 `/usr/include/linux/userfaultfd.h` 为准
> **最后更新**：2026-12-14
> **覆盖**：userfaultfd 的注册流程与事件结构、缺页窗口的利用/规避两种用法、`vm.unprivileged_userfaultfd` 与 `UFFD_USER_MODE_ONLY` 门槛、seccomp 与容器的拦截面、auditd/eBPF 检测；不覆盖具体内核漏洞的利用链与 eBPF 程序编写
> **参考**：man7 的 userfaultfd(2)/ioctl_userfaultfd(2)、Linux 内核 admin-guide 的 userfaultfd 文档、uapi/linux/userfaultfd.h
> **边界**：与 `knowledge/pwn-race-condition.md` 分工——该文讲竞态的一般方法与时间窗口统计，本文只讲「用缺页把窗口变成可控」这一原语；与 `knowledge/pwn-kernel-usermodehelper-race.md` 分工——该文讲 usermodehelper 的具体竞态，本文不重复该链路的利用步骤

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

userfaultfd 的失败几乎都在 syscall 入口（权限）或 ioctl 参数（能力）上，两者错误码都是 `EPERM`/`EINVAL`，非常容易混淆。判断顺序：先看 sysctl 与能力，再看该内核支持哪些 feature，最后看注册模式是否合法。

| 观测 | 含义 | 下一步 |
| --- | --- | --- |
| `syscall(SYS_userfaultfd, O_CLOEXEC)` 返回 `EPERM` | 非特权进程被 sysctl 拒绝 | 读 `/proc/sys/vm/unprivileged_userfaultfd` |
| 返回 `ENOSYS` | 内核未编 `CONFIG_USERFAULTFD` | `zgrep USERFAULTFD /boot/config-$(uname -r)` |
| `cat /proc/sys/vm/unprivileged_userfaultfd` 为 0 | 非特权只能做 user-mode fault | 加 `UFFD_USER_MODE_ONLY` 标志重试，或提权 |
| 为 1 | 全功能可用（含内核态缺页） | 注意这是安全弱化配置，常出现在测试机 |
| `UFFDIO_API` 返回 `EINVAL` | `api` 不是 `UFFD_API` 或 `features` 位超出支持 | 先以 `features=0` 探测，读回 `ioctls` 掩码再按位启用 |
| `UFFDIO_REGISTER` 返回 `EINVAL` | 地址未按页对齐、长度非法或该 VMA 不支持该模式 | `UFFDIO_REGISTER` 前先 `mmap` 一块匿名区，按页对齐 |
| 返回 `EPERM`（在 `UFFDIO_REGISTER`） | `USER_MODE_ONLY` 模式下尝试了需要内核态 fault 的模式 | 去掉 `MODE_WP`，或改提权路径 |
| 有线程长期停在 `poll`，且 `wchan` 为 `do_sys_poll` | 典型 handler 线程 | `cat /proc/<tid>/wchan` 与 `syscall` 交叉确认 |
| 目标进程 `maps` 有匿名区且首次访问即停 | 缺页被外部接管（可能就是 uffd） | `cat /proc/<pid>/status` 看 `VmFlags`，`smaps` 看 `Anonymous` |
| auditd 出现 `key=uffd` 记录 | 检测面已命中 | `ausearch -k uffd -i` 看调用者与返回码 |

容器里额外看一层：同一 uid 在宿主可用、容器内 `EPERM`，通常是 capability 或 seccomp profile 差异，不是 sysctl 变了。

## 核心知识点

### 注册流程与事件结构

userfaultfd 的本质是「把某个 VMA 的缺页交给用户态处理」。注册分四步：`syscall(SYS_userfaultfd, flags)` 拿 fd → `ioctl(fd, UFFDIO_API, &api)` 握手声明特性 → `ioctl(fd, UFFDIO_REGISTER, &reg)` 绑定地址区间与模式 → 处理线程 `poll(fd)` + `read(fd, &msg, sizeof msg)`，对每次缺页 `ioctl(fd, UFFDIO_COPY, &copy)` 填充。

关键结构（64 位，按 `uapi/linux/userfaultfd.h` 的 `__packed` 布局）：

| 结构 | 字段 | 说明 |
| --- | --- | --- |
| `uffdio_api` | `api`、`features`、`ioctls` | 入参 `api=UFFD_API`、`features` 请求位；出参 `ioctls` 是本内核支持的 ioctl 掩码 |
| `uffdio_register` | `range{start,len}`、`mode`、`ioctls` | `mode` 取 `MODE_MISSING`/`MODE_WP`/`MODE_MINOR` 的或 |
| `uffdio_copy` | `dst`、`src`、`len`、`mode`、`copy` | `mode` 可取 `UFFDIO_COPY_MODE_DONTWAKE`/`_WP` |
| `uffd_msg` | `event`@0、`pagefault.flags`@8、`pagefault.address`@16 | packed 32 字节；`flags` 含 `UFFD_PAGEFAULT_FLAG_WP`/`_MINOR` |

```c
int fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_PAGEFAULT_FLAG_WP };
ioctl(fd, UFFDIO_API, &api);                       /* 失败先降 features=0 再试 */
struct uffdio_register reg = {
    .range = { .start = (unsigned long)area, .len = PAGE },
    .mode  = UFFDIO_REGISTER_MODE_MISSING,
};
ioctl(fd, UFFDIO_REGISTER, &reg);
```

语义要点：**缺页发生在哪个线程，暂停的就是哪个线程**，handler 必须是另一个线程或另一个进程；fd 是进程级资源，fork 后子进程继承的 VMA 仍指向同一 uffd 上下文，因此「父进程注册、子进程触发、父进程处理」是常见结构（要为新 uffd 拿事件才需要 `UFFD_FEATURE_EVENT_FORK`）。

### 两个方向的用法：内核利用与规避

**利用方向**：缺页把「不可控的时序」变成「可控的暂停点」。典型原语是在 handler 里做一件与目标对象生命周期冲突的事（释放、重新分配、`mremap` 搬家、改 `mprotect`），再 `UFFDIO_COPY` 放行访问，从而把原本需要反复撞概率的竞态变成确定性执行。CTF 里它常被用来稳定复现 UAF 或越界，而不是加速爆破。

**规避方向**：检测方会把「匿名页缺页被外部接管」当成可疑信号（正常程序极少这么做），所以防护实现会用 uffd 伪装行为——例如把载荷页设为 `MISSING`、只在真正执行前瞬间填充，让静态扫描看到的是未映射页；或反过来在检测程序里用 uffd 观察目标是否在缺页时被暂停（判断对方是否在注入）。

两条方向都要写清「谁在等谁」：uffd 不是加密也不是混淆，它只是**放大器**，放大的是时间窗口。

### vm.unprivileged_userfaultfd 与能力门槛

- `vm.unprivileged_userfaultfd`（5.2 起）为 0 时，非特权进程必须加 `UFFD_USER_MODE_ONLY`，只能处理用户态缺页；为 1 时可处理内核态缺页（`copy_to_user`/`copy_from_user` 触发的 fault），后者是很多内核利用链的前提。
- 上游默认值就是 0，发行版差异来自 `sysctl.d` 覆盖与容器运行时；Ubuntu、Debian 等默认收紧，安全测试机常被手工改成 1。
- `UFFD_USER_MODE_ONLY` 只处理用户态缺页；`MODE_WP`/`MODE_MINOR` 这类可能涉及内核态 fault 的模式在该标志下会受限（具体以 ioctl 返回值为准，不要凭文档推断）。
- 需要 `CAP_SYS_PTRACE` 的说法只在部分发行版/内核配置下成立，判断依据应是「sysctl 值 + 能力 + 实测返回值」三者一致，而不是单一文档。

```bash
cat /proc/sys/vm/unprivileged_userfaultfd
capsh --print | grep -E 'cap_sys_ptrace|cap_sys_admin'
zgrep -E 'CONFIG_USERFAULTFD|CONFIG_HAVE_ARCH_USERFAULTFD' /boot/config-$(uname -r)
```

### seccomp 与容器侧的拦截面

seccomp 只能看 syscall 号与寄存器里的**数值**参数，不能解引用指针，因此：

- 可以拦 `userfaultfd` 这个 syscall 号（返回 `EPERM`，与 sysctl 拒绝不可区分）。
- 可以按 `ioctl` 的 `request` 数值（`arg1`）过滤特定 `UFFDIO_*`，但**看不到** `uffdio_register.range` 里的地址，也就无法判断注册了哪段内存。
- 无法拦「handler 线程的 `poll`/`read`」，这些是普通 syscall。

容器侧两个独立变量：默认 seccomp profile 是否放行 `userfaultfd`（随 runtime 版本变动，务必在目标容器内实测），以及是否授予 `CAP_SYS_PTRACE`/`CAP_SYS_ADMIN`。`docker inspect` 的 `HostConfig.SecurityOpt` 与 `CapAdd` 是最快的证据源。

```bash
grep Seccomp /proc/self/status 2>/dev/null
cat /proc/self/status | grep -E 'Seccomp|CapEff'
# 最小探测：不管返回什么，把 errno 打出来就能区分 ENOSYS/EPERM/EINVAL
```

### 检测面：syscall 审计、handler 线程与内存异常

三层可用信号，成本从低到高：

1. 进程形态：handler 线程长期阻塞在 `poll`/`epoll_wait`，`/proc/<tid>/wchan` 是 `do_sys_poll`，且进程 `maps` 里有一块从未被填充的匿名区。正常服务很少长时间「注册缺页但不填」。
2. syscall 审计：`auditd` 加 `-a always,exit -F arch=b64 -S userfaultfd -k uffd`，能拿到 pid/comm/exe 与返回码；`ioctl` 需要另加规则（量大，慎用）。
3. eBPF：`bpftrace -e 'tracepoint:syscalls:sys_enter_userfaultfd { @[comm] = count(); }'` 适合做基数统计；kprobe `handle_userfault` 能看到真正进入缺页处理的进程与地址，比 syscall 层更贴近行为。

再叠加一条：`UFFDIO_REGISTER_MODE_WP` 的写保护缺页会表现为「写操作被暂停」，在 `perf`/`ftrace` 上看是长时间的 `handle_userfault` 栈，这类栈在正常负载里几乎不出现，是很强的检测点。

### 时效性：当前版本窗口与失效分层

- 依赖：`userfaultfd` 4.3+；`vm.unprivileged_userfaultfd` 5.2+；`UFFD_USER_MODE_ONLY` 由后续版本引入（以本机头文件为准）；`UFFDIO_MOVE` 在 6.8 出现（以本机 uapi 头为准）。
- 当前状态：非特权 + 匿名内存 + MISSING 模式——**条件可用**（需 sysctl 为 1 或加 `USER_MODE_ONLY`）；内核态 fault 接管——**默认不可用**（sysctl=0）；`MODE_WP`——**条件可用**（受 `USER_MODE_ONLY` 与内核支持位限制）；容器内——**取决于 profile**。
- 失效原因：不是机制被删，而是**默认值收紧**——上游 sysctl 默认 0，发行版与容器运行时继承并强化；沙箱与 EDR 把 `userfaultfd` 列为可疑 syscall。
- 近 24 个月（2024–2026）变化：6.8 引入 `UFFDIO_MOVE`，给「页在地址空间之间搬迁」提供了新原语，也让基于缺页的竞态有了新玩法；主线持续修补 `handle_userfault` 路径上的竞态与 refcount 问题（具体补丁不在此引用编号）；容器运行时对 `userfaultfd` 的默认态度仍不一致，跨 runtime 的结论必须实测。

## 攻击链与解题流程

### Step 1：判定可用性与模式

**目的**：确认这台机器上「哪种用法可行」，避免写完一整套 handler 才发现 syscall 就被拒。

**命令**：

```bash
cat /proc/sys/vm/unprivileged_userfaultfd
python3 - <<'PY'
import ctypes, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
fd = libc.syscall(323, os.O_CLOEXEC | os.O_NONBLOCK)   # x86-64 上 SYS_userfaultfd=323
print("fd =", fd, "errno =", ctypes.get_errno())
PY
```

**失败分支**：`errno=1`（`EPERM`）→ 加 `UFFD_USER_MODE_ONLY` 重试，仍失败则本机不可用；`errno=38`（`ENOSYS`）→ 内核未编该特性；`fd>=0` 但 `UFFDIO_API` 失败 → 进 Step 2 处理 features。

### Step 2：建区、握手与注册

**目的**：完成 `UFFDIO_API` 与 `UFFDIO_REGISTER`，并把「本内核支持什么」记录下来（`api.ioctls` 掩码），后面所有 ioctl 都以此为准。

**命令**：

```c
struct uffdio_api api = { .api = UFFD_API, .features = 0 };
ioctl(fd, UFFDIO_API, &api);                       /* 先探测，不请求任何 feature */
printf("features=%#llx ioctls=%#llx\n", api.features, api.ioctls);
char *area = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
struct uffdio_register reg = { .range = { (unsigned long)area, PAGE },
                               .mode = UFFDIO_REGISTER_MODE_MISSING };
ioctl(fd, UFFDIO_REGISTER, &reg);
```

**失败分支**：`UFFDIO_REGISTER` 返回 `EINVAL` → 检查地址页对齐与长度；返回 `EPERM` → 回 Step 1 的 `USER_MODE_ONLY`；`api.ioctls` 里没有 `UFFDIO_COPY` 位 → 该内核只支持 `ZEROPAGE` 一类填充方式，改用零页。

### Step 3：分工——谁等、谁触发

**目的**：确保缺页发生在「被观察者」而处理发生在「观察者」，否则同线程自我缺页会直接死锁。

**命令**：

```c
pid_t child = fork();
if (child == 0) { area[0] = 'A'; _exit(0); }       /* 触发者：首次访问即缺页 */
/* 父进程：poll + read + UFFDIO_COPY */
```

**失败分支**：`poll` 超时 → 页已被其他路径填好（触发线程在 fork 前就 touch 过），换成 `MAP_NORESERVE` 的新区或先 `madvise(MADV_DONTNEED)`；handler 自己触发缺页导致挂死 → 确认 handler 线程没有访问被注册区间。

### Step 4：在 handler 里插入竞争动作

**目的**：把原本靠时间窗口的动作（释放、重分配、`mremap`）放到「目标已停、尚未放行」的确定时刻执行。

**命令**：

```c
/* handler 收到 pagefault 后，先做竞争动作，再放行 */
free(obj);                       /* 或 mremap / 改 mprotect / 触发回收 */
struct uffdio_copy cp = { .dst = (unsigned long)area, .src = (unsigned long)zero,
                          .len = PAGE, .mode = 0 };
ioctl(fd, UFFDIO_COPY, &cp);     /* 放行，目标线程从此处继续 */
```

**失败分支**：`UFFDIO_COPY` 返回 `EEXIST` → 目标线程已重复访问该页（handler 太慢），改用 `UFFDIO_COPY_MODE_DONTWAKE` 或先在另一页做同步；竞争动作导致自身崩 → 说明动作作用在了错误对象上，回到 `smaps`/`maps` 核对地址。

### Step 5：观测、复现率与检测面核对

**目的**：把「跑通一次」变成「可解释的稳定复现」，并记录检测侧会看到什么。

**命令**：

```bash
strace -f -e trace=userfaultfd,ioctl,poll,read -o uffd.trace ./demo
auditctl -a always,exit -F arch=b64 -S userfaultfd -k uffd
ausearch -k uffd -i | tail -10
bpftrace -e 'kprobe:handle_userfault { @[comm] = count(); }'
```

**失败分支**：`strace` 显示只注册不触发 → 触发线程从未访问该页；`ausearch` 为空 → 规则未加载或审计服务未运行（`auditctl -l` 确认）；复现率不稳 → 说明窗口里还有别的时序依赖，回到 Step 4 把动作拆细，先只做「暂停放行」验证确定性本身。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价与检测面 |
| --- | --- | --- | --- |
| `MODE_MISSING` | 默认路线，非特权也可能可用 | 首次访问触发缺页 | handler 线程形态明显，`poll` 长阻塞 |
| `MODE_WP` | 需要观察写操作而非读 | 写保护缺页，读不触发 | 需要 `UFFD_FEATURE_PAGEFAULT_FLAG_WP`，受 `USER_MODE_ONLY` 限制 |
| `UFFD_FEATURE_EVENT_FORK` | 多进程结构、新 uffd 需要事件 | 父 uffd 能收到 fork 事件 | 增加消息处理分支，逻辑更复杂 |
| `UFFD_FEATURE_EVENT_REMAP` | 竞争动作里含 `mremap` | 搬家后地址失效需要重建注册 | 漏处理会导致后续缺页无人应答，目标挂死 |
| `UFFDIO_MOVE`（6.8+） | 需要在地址空间间搬页 | 不经过 `COPY` 的整页拷贝 | 新接口，老内核不可用 |
| `UFFDIO_ZEROPAGE` | 只需零页填充 | 不用准备源页，最省事 | 只能填零，不能携带数据 |
| `UFFD_USER_MODE_ONLY` | sysctl=0 的非特权场景 | 只处理用户态缺页 | 内核态 fault 场景直接失效 |
| 用户态 handler + `epoll` | 高并发多区间 | 一次等多个 fd，减少线程数 | 逻辑复杂，错误传播难定位 |
| shmem/hugetlbfs 的 MINOR 模式 | 5.13+ 内核、共享内存场景 | 只处理「页已在 page cache」的缺页 | 需要 `MINOR_SHMEM`/`MINOR_HUGETLBFS` 支持位 |
| 容器内 + host pid ns | 容器有权限、共享 pid ns | 直接对宿主进程布局做实验 | 容器配置本身是审计点 |

选型建议：CTF 题里先用 `MODE_MISSING` 把窗口固定住，确认确定性之后再考虑 `WP`；一旦流程里出现 `mremap`，必须同时处理 `EVENT_REMAP`，否则就是「偶发挂死」的经典来源。

## 工具与脚本模板

1. `strace -f -e trace=userfaultfd,ioctl,poll,read`：确认注册与处理的完整时序，失败时第一手证据。
2. `bpftrace`：`tracepoint:syscalls:sys_enter_userfaultfd` 做基数统计，`kprobe:handle_userfault` 看实际缺页进程。
3. `perf trace -e userfaultfd,ioctl`：无 auditd 时的轻量替代，带时间戳。
4. `auditctl`/`ausearch`：`-S userfaultfd -k uffd` 建规则，`ausearch -k uffd -i` 读记录。
5. `capsh --print`：确认 `cap_sys_ptrace`/`cap_sys_admin`，容器里判断门槛的第一条命令。
6. `sysctl -a | grep userfaultfd`：确认运行时取值，避免只看 `/etc/sysctl.d` 的静态配置。
7. `zgrep CONFIG_USERFAULTFD /boot/config-$(uname -r)`：确认内核是否编入该特性。
8. `pahole -C uffd_msg /path/to/vmlinux`：核对结构体布局与 padding，写 ctypes/C 结构时最可靠。
9. `gdb` + `vmlinux`：断 `handle_userfault`，观察 fault 路径与返回值。
10. `unshare -Urm`：构造受限命名空间，复现「非特权 + 无 capability」的失败路径。
11. `pwntools`：`process`/`tube` 封装，CTF 里做多进程时序编排。
12. `qemu-system-x86_64 -kernel`：需要特定内核版本行为时，用自编内核做对照实验。

下面这段 C 是最小可运行原语：注册一页，子进程首次写入触发缺页，父进程收到消息后用 `UFFDIO_COPY` 填零页并放行。它只演示机制，不含任何利用逻辑。

```c
/* uffd 原语体检：注册 -> 触发 -> UFFDIO_COPY 放行。只做机制验证。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096

int main(void) {
    int fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { perror("userfaultfd"); return 1; }   /* EPERM 见 sysctl 与 USER_MODE_ONLY */

    struct uffdio_api api = { .api = UFFD_API, .features = 0 };
    if (ioctl(fd, UFFDIO_API, &api) < 0) { perror("UFFDIO_API"); return 1; }
    printf("features=%#llx ioctls=%#llx\n",
           (unsigned long long)api.features, (unsigned long long)api.ioctls);

    char *area = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) { perror("mmap"); return 1; }

    struct uffdio_register reg = { 0 };
    reg.range.start = (unsigned long)area;
    reg.range.len = PAGE;
    reg.mode = UFFDIO_REGISTER_MODE_MISSING;
    if (ioctl(fd, UFFDIO_REGISTER, &reg) < 0) { perror("UFFDIO_REGISTER"); return 1; }

    pid_t child = fork();                 /* 子进程继承该 VMA，缺页仍由同一 uffd 处理 */
    if (child == 0) { area[0] = 'A'; _exit(area[0]); }

    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    if (poll(&pfd, 1, 5000) <= 0) { perror("poll"); return 1; }
    struct uffd_msg msg;
    if (read(fd, &msg, sizeof msg) != sizeof msg) { perror("read"); return 1; }
    if (msg.event != UFFD_EVENT_PAGEFAULT) { fprintf(stderr, "event=%u\n", msg.event); return 1; }
    printf("fault @ %#llx flags=%#llx\n",
           (unsigned long long)msg.arg.pagefault.address,
           (unsigned long long)msg.arg.pagefault.flags);

    char *zero = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct uffdio_copy cp = { .dst = (unsigned long)area, .src = (unsigned long)zero,
                              .len = PAGE, .mode = 0 };
    if (ioctl(fd, UFFDIO_COPY, &cp) < 0) { perror("UFFDIO_COPY"); return 1; }

    int status = 0;
    waitpid(child, &status, 0);
    printf("child exit=%d\n", WEXITSTATUS(status));
    return 0;
}
```

编译与运行：`gcc -O2 -o uffd_demo uffd_demo.c && ./uffd_demo`。输出里 `flags` 位可判模式（`_WP` 位存在说明是写保护缺页）；`poll` 超时说明该页在 fork 前已被填充，需要换新区。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `userfaultfd()` 返回 `EPERM` | sysctl=0 且未带 `UFFD_USER_MODE_ONLY` | `cat /proc/sys/vm/unprivileged_userfaultfd` |
| 返回 `ENOSYS` | 内核未编 `CONFIG_USERFAULTFD` | `zgrep USERFAULTFD /boot/config-$(uname -r)` |
| sysctl=1 但仍 `EPERM` | 容器 seccomp 或 capability 限制 | 容器内对比裸机；看 `Seccomp` 与 `CapEff` |
| `poll` 一直超时 | 页已被填充，或注册模式不匹配访问类型 | 换新 `mmap` 区；核对 `MODE_MISSING` 与读写类型 |
| `UFFDIO_COPY` 返回 `EEXIST` | 目标线程重复访问，页已被别人填 | 用 `DONTWAKE` 模式，或缩小窗口 |
| `UFFDIO_API` 返回 `EINVAL` | `features` 位超内核支持 | 先 `features=0` 探测，读回 `ioctls` 掩码 |
| handler 崩后目标永久挂死 | 缺页无人应答，内核让目标一直等 | `cat /proc/<pid>/status` 的 `State`，`ls -l /proc/<pid>/fd` |
| `MODE_WP` 注册失败 | 未声明 `UFFD_FEATURE_PAGEFAULT_FLAG_WP` 或受 `USER_MODE_ONLY` 限制 | 核对 `api.features` 与 `reg.mode`，逐位排查 |
| `mremap` 后目标挂死 | 未处理 `EVENT_REMAP`，注册地址失效 | 打开 `UFFD_FEATURE_EVENT_REMAP`，日志打印 remap 事件 |

## 进阶方向

- `UFFDIO_MOVE` 与 `mremap` 组合出的新竞态面——**未验证**，需在 6.8+ 上构造地址空间搬迁与缺页交错的实验。
- per-VMA lock（6.x 引入）对 `handle_userfault` 路径的影响，是否改变窗口长度——**未验证**，以本机内核源码与实测计时为准。
- seccomp user notification 与 uffd 组合出的「全用户态 syscall 监管」结构，检测侧能否用它替代 ptrace——**未验证**。
- 各容器运行时默认 profile 对 `userfaultfd` 的放行差异，是否存在跨 runtime 的稳定判据——**未验证**，需逐个 runtime 实测并记录版本。
- `MODE_WP` 在未填充页上的行为（`UFFD_FEATURE_WP_UNPOPULATED` 一类新特性）跨版本一致性——**未验证**。

## 参考来源

- [userfaultfd(2) - Linux man page](https://man7.org/linux/man-pages/man2/userfaultfd.2.html) （访问于 2026-12-14）
- [ioctl_userfaultfd(2) - Linux man page](https://man7.org/linux/man-pages/man2/ioctl_userfaultfd.2.html) （访问于 2026-12-14）
- [Userfaultfd - Linux Kernel Documentation](https://docs.kernel.org/admin-guide/mm/userfaultfd.html) （访问于 2026-12-14）
- [fs/userfaultfd.c - Linux 内核源码](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/fs/userfaultfd.c) （访问于 2026-12-14）
- [include/uapi/linux/userfaultfd.h - Linux 内核源码](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/userfaultfd.h) （访问于 2026-12-14）
- [Seccomp BPF - Linux Kernel Documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html) （访问于 2026-12-14）
- [strace(1) - Linux man page](https://man7.org/linux/man-pages/man1/strace.1.html) （访问于 2026-12-14）
