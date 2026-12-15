---
title: CTF Pwn - 用户态竞态与状态机漏洞
categories: ["pwn"]
topics:
  - race condition
  - TOCTOU
  - double fetch
  - thread safety
  - use-after-free
  - fd reuse
  - userfaultfd
signals:
  - pthread_create
  - sleep
  - race
  - TOCTOU
  - thread
  - double fetch
  - userfaultfd
  - dup2
  - atomic
  - lock
load_when: 题目出现多线程、sleep/超时、共享文件描述符、限次菜单或“检查后使用”逻辑，需要把时间窗口放大成 UAF、越权或重复领取。
---

# CTF Pwn - 用户态竞态与状态机漏洞

> **适用版本**: Linux 5.4–6.12, glibc 2.31–2.41, gcc 9–13, pwntools 4.x
> **最后更新**: 2026-11-28
> **覆盖**: TOCTOU、多线程菜单题、fd 复用、对象复用竞态、double fetch、userfaultfd 放大、稳定化与成功率量化
> **参考**: ctf-wiki race-condition, Linux man pages, LWN userfaultfd, pwn.college 并发模块

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [竞态模型与临界区](#竞态模型与临界区)
  - [TOCTOU 文件与路径](#toctou-文件与路径)
  - [多线程菜单题](#多线程菜单题)
  - [fd 复用竞态](#fd-复用竞态)
  - [对象复用与 double fetch](#对象复用与-double-fetch)
  - [userfaultfd 放大窗口](#userfaultfd-放大窗口)
  - [稳定化与成功率量化](#稳定化与成功率量化)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

用户态竞态题通常不会写“race”两个字，而是给你一个看起来正常的业务：转账、抢券、上传审批、编辑器自动保存、多连接聊天。信号是“两个操作之间可以插进第三个操作”，以及“检查时和使用时不是同一个状态”。

五分钟内做完：

1. 找并发原语：`pthread_create`、`fork`、`signal`/`alarm`、`select`/`epoll` 多路复用。
2. 列共享状态：全局堆指针、fd 表、余额、文件名/路径、引用计数。
3. 找检查-使用对：`access`/`open`、`stat`/`rename`、`if (used) use`、`if (balance) pay`。
4. 判断窗口能否被用户输入放大：`sleep`、慢速 IO、缺页、锁粒度。
5. 想清楚竞态赢了之后拿到什么：UAF、越权读写、重复领取、任意文件写。

| 观察到的现象 | 推断 | 下一步 |
|---|---|---|
| `pthread_create` + 全局指针 | 线程共享对象，可能 UAF | 找 free 与使用交错点 |
| 菜单有 `sleep(1)` 或延迟 | 时间窗口可被利用 | 并发调用制造交错 |
| 同一 fd 被 close 后仍 read/write | fd 复用 | 用 `dup2`/`open` 抢同号 fd |
| `access(path)` 后再 `open(path)` | 路径 TOCTOU | 并发替换符号链接 |
| 余额/库存检查与扣减分开 | 逻辑竞态 | 并发请求绕过上限 |
| 上传后“审核”再“发布” | 状态机 TOCTOU | 在审核前替换内容 |
| 出现 userfaultfd | 缺页阻塞放大 | 控制缺页时机与拷贝顺序 |
| 崩溃随机、日志顺序错乱 | 典型竞态 | 先稳定复现再谈利用 |

## 核心知识点

### 竞态模型与临界区

竞态成立需要三个条件：两个及以上执行流、共享可变状态、缺少互斥。CTF 里常见的“互斥”其实只是 `if` 检查，检查与操作之间没有锁，就存在窗口。

把代码拆成“读-改-写”三步看：如果两个线程都读旧值、各自改、再写回，后写者覆盖前者（丢失更新）；如果一个线程在“读”之后释放了对象，另一个线程还拿着指针（UAF）；如果一个线程在“检查”后状态被另一个线程改掉（TOCTOU）。

量化窗口：窗口 = 操作之间指令数 / 频率。CTF 里通常用 `sleep`、IO、锁竞争把窗口拉到毫秒级。若窗口只有几条指令，用绑核 + 高并发 + 重试提高命中率。

### TOCTOU 文件与路径

文件系统 TOCTOU 的经典形态：

```c
if (access("/tmp/userfile", W_OK) == 0) {   // 检查
    int fd = open("/tmp/userfile", O_WRONLY); // 使用
    write(fd, buf, len);
}
```

在两次调用之间把 `/tmp/userfile` 换成指向 `/flag` 的符号链接，`open` 就打开了目标文件。防御正确的写法是 `openat` + `O_NOFOLLOW` + `fstat` 后只操作 fd。

变体：先 `stat` 判断大小再 `read`；先 `realpath` 再 `fopen`；先检查文件名后缀再解压（zip slip）；先检查上传目录再 `rename`。利用时用 `inotify` 或忙等监测状态，在窗口内切换路径。

### 多线程菜单题

典型结构：主线程打印菜单、读命令；工作线程执行耗时任务并操作同一个堆。漏洞点：

- `delete` 在工作线程里执行，主线程仍能 `show`/`edit` 同一索引（UAF）；
- 两个线程同时 `malloc/free`，tcache 链表被并发修改（double free 或链表损坏）；
- 线程 A 读取对象指针，线程 B 释放并重占，A 继续写入（类型混淆式 UAF）；
- `pthread_join` 缺失导致对象在线程退出后仍被使用。

利用时先让“释放”发生在“使用”之前：例如提交一个慢任务触发 `free`，主线程立刻 `show`。glibc 的 tcache 在 2.31+ 有 `tcache_key` 检测，并发 double free 容易 abort，优先做 UAF 读写而不是直接 double free。

### fd 复用竞态

fd 是进程级小整数。关闭一个 fd 后，下一次 `open`/`dup` 会复用最小可用编号。若程序在关闭后仍用旧编号读写，而攻击者让另一个文件占用该编号，就能把数据写进别的文件。

```c
close(fd);              // 攻击者触发
int nfd = open("/flag", O_RDONLY);  // 抢到同一编号
read(fd, buf, n);       // 读到 /flag
```

另一形态是 `dup2` 把 stdout 重定向到文件，再让程序把 flag 打印到“屏幕”。多线程下每个线程的 fd 表共享，竞态更容易。

### 对象复用与 double fetch

double fetch 指同一份数据被取两次，两次之间被修改。用户态版本常见于“先检查结构体字段，再拷贝结构体”：

```c
if (req->size <= MAX) {          // 第一次读
    copy_from_user(buf, req->data, req->size);  // 第二次读，size 可能已变
}
```

用户态没有内核的 `copy_from_user` 语义，但共享内存 + 多线程可以复现：一个线程改 `req->size`，另一个线程执行拷贝。利用结果通常是越界读写。

对象复用竞态：free 后对象被同尺寸新对象占用，旧指针仍被使用。与普通 UAF 的区别是“谁先谁后”由调度决定，需要多次尝试。

### userfaultfd 放大窗口

`userfaultfd` 让缺页处理回到用户态：访问未映射页时内核阻塞该线程，直到用户态 `UFFDIO_COPY`。把它用在“拷贝源页”上，就能把一次 `copy_from_user` 卡在中间，精确控制交错。

```c
int uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
ioctl(uffd, UFFDIO_REGISTER, &reg);   // 注册缺页区域
// 线程 A：访问注册页 -> 阻塞
// 线程 B：UFFDIO_COPY 填充内容 -> A 继续
```

注意 `vm.unprivileged_userfaultfd` 在部分发行版为 0，需要 `CAP_SYS_PTRACE`；CTF 容器里常已放开。userfaultfd 也可用于内核题（见 `knowledge/kernel-pwn.md`），本篇只讲用户态对象竞态中的用法。

### 稳定化与成功率量化

竞态利用的第一目标是可复现。做法：

1. `taskset -c 0,1` 固定 CPU，减少调度抖动；双线程尽量绑到不同核。
2. 在关键路径插入延迟：`LD_PRELOAD` 覆盖 `sleep`/`usleep`/`malloc`，或让输入走慢速管道。
3. 多进程/多线程同时打，统计成功次数；单次失败不影响整体。
4. 用 `strace -f -tt` 观察系统调用顺序，确认窗口位置。
5. 远程环境可能更慢或更快，脚本里做成“重试直到成功”，并限制总时长。

成功率公式化：`P ≈ 窗口时长 / 调度周期`。把窗口从微秒拉到毫秒，成功率能从千分之一升到几十个百分点。

## 攻击链与解题流程

### Step 1：识别并发与共享状态

```bash
nm -C ./chall | grep -Ei "pthread|thread|mutex|atomic"
strings -a ./chall | grep -Ei "sleep|race|thread|lock"
```

源码题直接搜 `pthread_create`、`std::thread`、`fork`；无源码时在 `strace -f` 里看 `clone`/`futex`。

### Step 2：画出检查-使用对

把每个功能拆成“检查什么 → 使用什么 → 中间谁能改”。重点看：指针是否在检查后被释放、长度是否被二次读取、fd 是否在检查后被关闭。

### Step 3：放大并稳定窗口

用绑核、并发、延迟注入三种手段。先写一个只验证“交错发生”的探针脚本（打印两次操作的顺序），确认窗口存在，再写利用。

### Step 4：把竞态转成原语

常见转化：

- 释放后使用 → UAF 读泄露、UAF 写覆写 vptr/函数指针；
- 重复领取 → 余额/库存变负，买 flag；
- fd 复用 → 任意文件读/写；
- 状态机跳过审核 → 上传 webshell/读 flag。

### Step 5：堆利用或逻辑绕过

拿到 UAF 后按 `knowledge/pwn-heap-glibc.md` 的套路做 tcache/unsorted bin；逻辑类直接构造请求序列，不碰内存。

### Step 6：远程验证与重试

远程延迟不可控，脚本要能重试；每次尝试前把状态复位（重新登录/重新连接）。用超时和最大尝试次数封顶，避免卡死。

## 常见变体与绕过

- **信号竞争**：`SIGALRM`/`SIGCHLD` 处理函数里 `free`，主流程仍在使用；用 `setitimer` 精确触发。
- **fork 继承 fd**：子进程关闭 fd 影响父进程语义（fd 表是复制的，但文件偏移共享），可制造读写错位。
- **`system` 并发**：`system` 内部 `fork`，与父进程的缓冲区/临时文件竞争。
- **limit overrun**：HTTP 层并发绕过次数限制，见 `knowledge/web-single-packet-race.md`。
- **tcache 并发**：glibc 2.31 前 tcache 无锁保护，2.32+ 有 `tcache_key`，直接并发 double free 大概率 abort。
- **文件锁误用**：`flock` 只锁 fd 不锁路径，换路径即绕过。

## 工具与脚本模板

```bash
# 1. 绑核 + 观察系统调用顺序
taskset -c 0,1 strace -f -tt -e trace=clone,futex,openat,close,read,write ./chall

# 2. 并发压测（外部进程版）
for i in $(seq 1 200); do ./chall & done; wait

# 3. 注入延迟，放大窗口
cat > slow.c <<'EOF'
#define _GNU_SOURCE
#include <unistd.h>
unsigned int sleep(unsigned int s) { usleep(200000); return 0; }
EOF
gcc -shared -fPIC -o slow.so slow.c
LD_PRELOAD=./slow.so ./chall
```

```python
# 4. 双线程打同一菜单（pwntools）
from pwn import *
import threading, time

def worker(n):
    io = remote('127.0.0.1', 1337)
    io.sendlineafter(b'> ', b'1')       # 创建
    io.sendlineafter(b'idx: ', str(n).encode())
    io.sendlineafter(b'data: ', b'A' * 0x20)
    io.close()

ths = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
[t.start() for t in ths]
[t.join() for t in ths]
```

```c
/* 5. userfaultfd 缺页阻塞骨架 */
#include <linux/userfaultfd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
int main() {
    int uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    struct uffdio_api api = { .api = UFFD_API };
    ioctl(uffd, UFFDIO_API, &api);
    /* mmap 一页 -> UFFDIO_REGISTER -> 线程访问时阻塞 */
    return 0;
}
```

```python
# 6. 重试封装：竞态题的基本功
def try_until(cond, attempts=1000, setup=None):
    for i in range(attempts):
        if setup: setup()
        if cond(): return i
    raise RuntimeError('race lost')
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 本地成功远程失败 | 远程 CPU 数/调度不同 | 增加重试与并发数，绑核参数去掉 |
| 崩溃在 `malloc` 内部 | 并发破坏了 tcache/fastbin | 优先做 UAF 读写，不做并发 double free |
| 交错始终不出现 | 窗口太短或串行化 | 用 `LD_PRELOAD` 延迟、慢速 IO 放大 |
| `userfaultfd` 返回 EPERM | `vm.unprivileged_userfaultfd=0` | 检查容器权限；改用其他阻塞点 |
| fd 编号抢不到 | 进程里有其他 fd 占用 | 先 `close(0/1/2)` 或用 `dup2` 精确占位 |
| 重复领取只成功一次 | 服务端有事务/唯一约束 | 换竞态点（检查与扣减之间），或改为批量并发 |
| 日志顺序正常但状态错了 | 竞态发生在内存而非日志 | 在 `free`/`write` 处下断点看真实顺序 |
| 远程触发但无 flag | 赢了竞态但原语方向错 | 先验证读到/写到什么，再改利用链 |

验证：先在本地用 `strace` 确认交错点，再统计 100 次成功率；远程按同样节奏跑，成功率过低就继续放大窗口。

## 进阶方向

- 用 `perf`/`ftrace` 定位调度点，精确控制线程暂停（`ptrace` + `SIGSTOP`）。
- 内核侧 double fetch 与 `userfaultfd` 利用，见 `knowledge/kernel-pwn.md`。
- 并发下的引用计数攻击（`shared_ptr`、`std::atomic` 误用）。
- 与文件系统结合：`overlayfs`、`/proc/self/fd`、`O_TMPFILE` 的竞态。
- 自动化竞态搜索：对检查-使用对做模式匹配，生成并发测试。

## 参考来源

- [ctf-wiki Race Condition](https://ctf-wiki.org/pwn/linux/user-mode/race-condition/introduction/) — 访问于 2026-11-28
- [ctf-wiki Race Condition 题目](https://ctf-wiki.org/pwn/linux/user-mode/race-condition/problem/) — 访问于 2026-11-28
- [man7 pthreads(7)](https://man7.org/linux/man-pages/man7/pthreads.7.html) — 访问于 2026-11-28
- [man2 userfaultfd(2)](https://man7.org/linux/man-pages/man2/userfaultfd.2.html) — 访问于 2026-11-28
- [LWN: Userfaultfd](https://lwn.net/Articles/615809/) — 访问于 2026-11-28
- [man2 dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html) — 访问于 2026-11-28
- [stress-ng](https://github.com/ColinIanKing/stress-ng) — 访问于 2026-11-28
- [pwn.college](https://pwn.college/) — 访问于 2026-11-28
