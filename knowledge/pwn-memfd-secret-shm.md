---
title: "CTF Pwn - shm_open 与 memfd_secret"
categories: ["pwn"]
topics:
  - shm_open 命名共享内存载体
  - memfd_secret 秘密内存的可见性边界
  - 匿名载体在 /proc 下的审计痕迹
  - 无文件 payload 的落地与取证对抗
signals:
  - maps 中出现 /dev/shm 或 /memfd 路径，且带 (deleted) 后缀
  - 目标只给 fd 不给路径，需要靠 /proc/pid/fd 反推载体
  - 题目出现 secretmem、memfd_secret 或"秘密内存"字样
  - ptrace/process_vm_readv 读某段映射始终 EFAULT
  - seccomp 放开了 shm_open/memfd_create 却封掉 open/openat
  - 需要判断 payload 是否落盘、崩溃后能否被取回
load_when: "目标出现共享内存或秘密内存载体信号、需要判断 payload 落地方式与审计可见性时加载本文"
---

# CTF Pwn - shm_open 与 memfd_secret

> **适用版本**：shm_open 全版本可用（glibc 2.34+ 带 O_NOFOLLOW）；memfd_secret 需 Linux 5.14+，6.5 起默认开启，2026-12 现场内核窗口 6.6.164 / 6.12.121 / 6.18.67 LTS 与 stable 7.3.8。
> **最后更新**：2026-12-14
> **覆盖**：shm_open/shm_unlink 载体链、memfd_secret 的启用条件与 syscall 契约、直接映射剥离造成的取证边界、/proc 三类可见性对照。
> **参考**：memfd_secret(2)、shm_open(3)、mm/secretmem.c、lwn 865256。
> **边界**：本文只谈"载体与可见性"；memfd_create + fexecve 的无文件执行主线见 `knowledge/pwn-memfd-fexecve.md`，seccomp 侧的放行与封堵见 `knowledge/pwn-seccomp-orw.md`。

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

先看 `/proc/<pid>/maps` 的第六列。这一列同时编码了三件事：载体类型、是否已去名、是否有可执行位。

1. **看到** `rwx` 且路径为 `/dev/shm/xxx (deleted)`。**意味着** 进程用 shm_open 建了命名共享内存，写入后立刻 shm_unlink，靠存活 fd 保持映射。**下一步** 读 `/proc/<pid>/fd` 找指向该 inode 的 fd 号，它是唯一还能重新映射的把手。
2. **看到** `/memfd:xxx (deleted)`。**意味着** 载体是 memfd_create，比 shm 更"干净"（从诞生起就没有目录项）。**下一步** 转 `knowledge/pwn-memfd-fexecve.md` 的执行链，本文只负责把它与 shm 区分开。
3. **看到** 一行形如 `/secretmem (deleted)`、或干脆没有路径但权限位带 `s`（共享）的映射。**意味着** 极可能是 memfd_secret 的秘密内存；内核用 `alloc_file_pseudo()` + `simple_dname()` 渲染，所以尾部恒有 `(deleted)`。**下一步** 用 `smaps` 的 `VmFlags:` 与 fd 链接交叉确认，不要只 grep 字符串。
4. **看到** `/proc/<pid>/status` 的 `VmLck` 远大于实际 mlock 用量。**意味着** secretmem 的页按 `RLIMIT_MEMLOCK` 记账，账目记在 `locked_vm` 上。**下一步** 估算映射页数，页数 × 4K 应能与 VmLck 增量对上，对不上说明走了 mlock 而非 secretmem。
5. **看到** 某段可读映射用 gdb `dump memory`、`process_vm_readv`、`/proc/pid/mem` 全部失败。**意味着** 该 VMA 的页已从 direct map 摘除，GUP 拒绝穿透。**下一步** 改用 `core` 之外的通道（目标自己打印、CAP_SYS_ADMIN + 模块），或放弃 dump 转向 ROP 劫持。
6. **看到** seccomp 白名单里 `shm_open`/`memfd_create` 在，`open`/`openat` 不在。**意味着** 出题人主动把"无路径载体"作为预期解法，pend 的 payload 一定走这两条 syscall 之一。**下一步** 按 65/66 两条线分别试，别在 open 上硬碰。
7. **看到** `/dev/shm` 目录为空但进程内有大量匿名 `rw-s` 页。**意味着** 要么是匿名 mmap，要么是同族伪文件映射（secretmem/memfd 的路径都被 `(deleted)` 修饰过）。**下一步** 用 `ls -l /proc/<pid>/fd` 里是否出现 `(deleted)` 目标来分流。
8. **看到** 容器内 `df -h /dev/shm` 只有 64M 且挂载选项含 `noexec`。**意味着** shm 页不能直接取指，`mmap(PROT_EXEC)` 会 EPERM，`mprotect` 到 RX 会 EACCES。**下一步** 把它降级为"暂存区"，拷进匿名页再执行。
9. **看到** 目标进程 `fdinfo` 里某个 fd 的 `pos` 反复变化却没有任何文件路径。**意味着** 可能是 sendfile/splice 链在搬运数据，载体本身只是中转。**下一步** 转向 `knowledge/pwn-openat2-splice.md` 的受限 IO 视角。
10. **看到** 一道 pwn 题给了 `memfd_secret` 相关的 seccomp 条目但本机 `uname -r` < 5.14。**意味着** 环境与题面不一致，filter 里的 syscall 号会命中别的系统调用。**下一步** 先确认远端内核版本，再决定是否把 447 当成可用原语。

## 核心知识点

把 shm_open 和 memfd_secret 放在一起看，是因为它们回答同一个问题的两端：**内存里的字节，凭什么让审计看不见？** shm 的答案是"删名字"，secretmem 的答案是"删内核自己的映射"。

### shm_open 的本质：tmpfs 上的一具文件尸体

- Linux 的 POSIX shm 没有独立实现，就是 tmpfs 上的普通文件；默认挂在 `/dev/shm`（`tmpfs`，size 取内存一半，容器常压到 64M）。
- 名字必须是 `/` 开头的单个分量（`/foo`），glibc 把它拼成 `/dev/shm/foo` 再 `open(..., O_NOFOLLOW | O_CLOEXEC)`，长度受 `NAME_MAX`（255）限制。
- `shm_unlink()` 只摘目录项，已打开的 fd 与其映射纹丝不动；此时 `maps` 里路径尾部被内核补上 `(deleted)`，这是"还有人在用、但找不到入口"的唯一标记。
- 权限是 `mode & ~umask`，`/dev/shm` 带 sticky 位；同用户下其它进程只要知道名字就能打开——这正是要立刻 unlink 的原因。
- 与 memfd 的关键差异：shm 在 unlink 之前是**有路径**的，审计方可以在 `/dev/shm` 里直接 `cp` 走；memfd 从创建瞬间就没有路径，只能靠 fd 或 maps。

### memfd_secret 的 syscall 契约与启用条件

- 编号固定为 **447**，asm-generic 里由 `__ARCH_WANT_MEMFD_SECRET` 保护；x86_64/arm64 有，部分架构没有——在这些架构上调用号会落到别的 syscall 或直接 ENOSYS。
- `flags` 只接受 `O_CLOEXEC`，源码里是 `if (flags & ~(SECRETMEM_FLAGS_MASK | O_CLOEXEC)) return -EINVAL;`，传别的位立刻 EINVAL。
- 入口第一句是 `if (!secretmem_enable || !can_set_direct_map()) return -ENOSYS;`。也就是说"内核没编译"、"启动参数关了"、"架构改不了 direct map"三种情况**返回同一个 ENOSYS**，无法从 errno 区分。
- 拿到 fd 后必须先 `ftruncate()` 撑到目标长度：fault 路径要求 `pgoff << PAGE_SHIFT < i_size`，而新 inode 的 `i_size` 是 0，漏了这一步首次触碰就是 SIGBUS。
- `mmap` 必须是共享语义：`secretmem_mmap_prepare()` 只要 `VMA_SHARED_BIT` 或 `VMA_MAYSHARE_BIT` 任一缺失就 `-EINVAL`；`MAP_PRIVATE` 直接失败。
- 该 fops 没有 `read`/`read_iter`，`read(2)` 返回 `-EINVAL`；因此它**不能当 ELF 载体**（`fexecve` 读不出内容），只能当数据页/代码页。

### 直接映射剥离：为什么 ptrace 也读不到

- 缺页时 `set_direct_map_invalid_noflush()` 把该 folio 从内核线性映射里摘成 not-present，内核自己也只能通过用户 PTE 访问这几页。
- GUP 路径对 secretmem VMA 直接拒绝，导致 `ptrace(PTRACE_PEEKDATA)`、`process_vm_readv`、`/proc/<pid>/mem` 全部拿不到字节；这与"页被 mlock"是两件完全不同的事。
- `mmap_prepare` 强制打上 `VMA_DONTDUMP_BIT`，core dump 里也不会出现这些页，崩溃后无从恢复。
- 页不可迁移：`secretmem_migrate_folio()` 恒返回 `-EBUSY`，NUMA balancing、内存热插拔、`move_pages` 都推不动它。
- 唯一"合法"的读取通道是目标进程自己；攻击者侧的出路是劫持执行流让它自己打印，或拿到 CAP_SYS_ADMIN 后装模块。

### 三类载体的可见性对照

| 观察点 | shm_open | memfd_create | memfd_secret |
| --- | --- | --- | --- |
| maps 路径 | `/dev/shm/x (deleted)` | `/memfd:x (deleted)` | `/secretmem (deleted)` |
| `/proc/pid/fd` 链接 | 可读，指向已删路径 | 可读，指向已删路径 | 可读，指向伪路径 |
| `read(2)` 取内容 | 可以 | 可以 | `-EINVAL` |
| ptrace 读取 | 可以 | 可以 | 拒绝（GUP 拦截） |
| 可直接取指执行 | 取决于 noexec | 可以 | 可以（但无 ELF 语义） |
| 跨进程共享 | 可以（SCM_RIGHTS） | 可以 | 可以（同一 fd） |

### 载体选择的判据

- 要 `fexecve`、要骗过"有没有落盘"的检查 → `memfd_create`，这是姊妹篇的主场。
- 要和另一个进程共享一段可写内存、且对方只认路径 → `shm_open`。
- 要抗 core dump、抗 ptrace、抗内存扫描 → `memfd_secret`，代价是吃 `RLIMIT_MEMLOCK` 且不能执行 ELF。
- 沙箱只放开了 `shm_open` → 走 shm，但记得它是**有名字**的，攻击窗口在 unlink 之前。

### 时效性：当前版本窗口与失效分层

- **shm_open**：POSIX 1b 起就有，Linux 全版本可用，无失效风险；唯一变化是 glibc 2.34 起补了 `O_NOFOLLOW`，让"用软链打劫 `/dev/shm` 名字"的老技巧失效。
- **memfd_secret**：5.14（2021-07）引入，5.14–6.4 期间默认关闭，必须给 `secretmem.enable=y` 启动参数；**6.5 起该参数默认值为 1**，主流发行版内核随即开箱可用——这是 2024 年之后大量题面出现 secretmem 的直接原因。
- **当前状态（2026-12）**：stable 7.3.8、longterm 6.18.67/6.12.121/6.6.164 全部带 secretmem；`can_set_direct_map()` 在 x86 上仅在 `rodata_full` 或 `debug_pagealloc` 等配置下为真，云厂商内核若裁掉这些选项，447 依旧 ENOSYS。
- **常被误判的两点**：一是把 ENOSYS 当成"没这个 syscall"（其实也可能是启动参数关了）；二是以为 `memfd_secret` 是 `memfd_create` 的 flag（它俩毫无关系，一个是独立 syscall，一个只是标志位）。
- **未失效但已不划算**：`/dev/shm` + `mprotect(PROT_EXEC)` 的老套路在容器 `noexec` 挂载下稳定 EACCES，2024 年后应默认按"shm 只当暂存"设计。

## 攻击链与解题流程

下面这条链假设拿到了一次任意 syscall 或函数调用原语（`gdb call`、ROP、或题目直接给的 helper），目标是在不落盘的前提下把第二段字节送进可执行内存。

### Step 1：确认 447 与 shm 的可用性

**目的**：在动手前把"内核支不支持"与"沙箱放不放行"分开，避免把 ENOSYS 误诊成 seccomp 拦截。

**命令**：

```
uname -r; zcat /proc/config.gz 2>/dev/null | grep -E 'CONFIG_(SECRETMEM|TMPFS|SHMEM)='
python3 -c 'import ctypes,os;ctypes.CDLL(None,use_errno=True).syscall(447,0);print(os.strerror(ctypes.get_errno()))'
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

**失败分支**：

- 返回 `Function not implemented` → 内核没开或被启动参数关掉，直接放弃 secretmem 转 shm。
- 返回 `Invalid argument` 且 seccomp 模式为 2 → 过滤器把 447 改成了 ERRNO，说明出题人只想让你走 shm。
- `/proc/config.gz` 不存在 → 改读 `/boot/config-$(uname -r)`；两者都没有就按 ENOSYS 处理。

### Step 2：在目标进程内立起 shm 载体

**目的**：拿到一个只属于自己的 fd，且名字在写入后立刻消失，减少被审计窗口。

**命令**：

```
(gdb) call (int)shm_open("/.c-01", 0x42, 0600)     # O_RDWR|O_CREAT
(gdb) call (int)ftruncate($1, 0x1000)
(gdb) call (void*)mmap(0, 0x1000, 3, 1, $1, 0)     # PROT_READ|PROT_WRITE, MAP_SHARED
(gdb) call (int)shm_unlink("/.c-01")
(gdb) info proc mappings
```

**失败分支**：

- `shm_open` 返回 -1 且 errno 为 ENOENT → `/dev/shm` 未挂载（`hidepid` 或极简 initramfs），改走 memfd_create。
- `ftruncate` 失败 → tmpfs 的 size 上限被打满（容器 64M 常见），换更小的 stage 或先 `dd` 清掉旧文件。
- `mmap` 返回 MAP_FAILED 且 errno 为 EACCES → 挂载点带 `noexec`，此时只能当数据页，见 Step 3。

### Step 3：把字节搬进可执行页

**目的**：绕开 `noexec`，让 shm 只承担"仓库"角色，真正的执行页是匿名映射。

**命令**：

```
(gdb) call (void*)mmap(0, 0x1000, 7, 0x22, -1, 0)   # PROT_RWX, MAP_PRIVATE|MAP_ANONYMOUS
(gdb) call (void*)memcpy($3, $2, 0x1000)
(gdb) call (int)mprotect($3, 0x1000, 5)             # 需要 W^X 时再降权
(gdb) x/4i $3
```

**失败分支**：

- 匿名 `PROT_EXEC` 被拒 → 多半是 SELinux/PaX 的 execmem 策略，先 `cat /proc/self/attr/current` 确认域。
- `mprotect` 返回 EACCES 而目标是文件页 → 正是 noexec 的表现，别在文件映射上反复试。
- 拷贝后指令不对 → 检查 shm 页首是否有残留旧内容（同名未 unlink 的上一轮产物）。

### Step 4：用 secretmem 藏起敏感第二段

**目的**：让后续字节既不出现在 core dump 里，也不被 ptrace 取走；适合放密钥、配置或一次性 shellcode。

**命令**：

```
(gdb) call (int)syscall(447, 0)
(gdb) call (int)ftruncate($4, 0x1000)
(gdb) call (void*)mmap(0, 0x1000, 3, 1, $4, 0)
(gdb) call (void*)memcpy($5, $2, 0x1000)
```

**失败分支**：

- 返回 -1/ENOSYS → 环境不支持，退化成普通匿名页，但要接受 core dump 会带出内容。
- `mmap` 返回 -1/EINVAL → 用了 `MAP_PRIVATE`，secretmem 只认共享语义。
- 首次写入 SIGBUS → 漏了 `ftruncate`，`i_size` 仍为 0。
- 返回 -1/ENOMEM → `RLIMIT_MEMLOCK` 用尽，先 `setrlimit` 或改小映射。

### Step 5：验证痕迹并清理

**目的**：确认"从外部看只剩一条 (deleted) 路径"，且没有多余 fd 暴露载体。

**命令**：

```
grep -nE 'shm|memfd|secretmem|deleted' /proc/<pid>/maps
ls -l /proc/<pid>/fd | grep -E 'deleted|secretmem'
grep -E 'VmLck|Seccomp' /proc/<pid>/status
```

**失败分支**：

- maps 里仍能读到完整路径 → 忘了 `shm_unlink`，审计方可以直接 `cp /dev/shm/名字` 取走。
- fd 表里多出几个无名 fd → 每轮都新建载体没关旧 fd，用 `close_range()` 批量收尾。
- `VmLck` 异常增长 → secretmem 映射没释放，长时间驻留会被资源监控发现。

## 常见变体与绕过

1. **名字伪装**：`shm_open("/SYSV00000000")` 之类，让 `ls /dev/shm` 的人以为是 System V 残留；只是障眼法，不改变可见性。
2. **即时去名**：`shm_open` → 写 → `shm_unlink` 三步紧挨着做，把"有名字"的窗口压到微秒级。
3. **memfd 替代**：同样是无路径载体，但额外支持 `fexecve`，属于 `knowledge/pwn-memfd-fexecve.md` 的主线。
4. **O_TMPFILE 半落地**：`open(dir, O_TMPFILE|O_RDWR)` 得到无名 inode，`linkat` 才给它名字；适合需要真实文件系统语义又不能立刻可见的场景。
5. **fd 传递**：`SCM_RIGHTS` 把载体 fd 递给子进程，父进程立刻关闭，maps 里只剩子进程一条记录。
6. **secretmem 只放数据**：把 shellcode 留在一段一次性的匿名页，secretmem 只装密钥/配置，规避"不能 fexecve"的限制。
7. **tmpfs 换挂载点**：`/run`、`/dev`、`/tmp` 在很多发行版也是 tmpfs，名字不在 `/dev/shm` 里，简单 `ls /dev/shm` 的检查会漏。
8. **载体复用**：`shm_open` 同名再 `O_CREAT`（不带 `O_EXCL`）会拿到上一次的 inode，旧内容仍在——这在题里既可能是坑也可能是提示。
9. **降级到纯匿名页**：当 `noexec` + seccomp 同时封死文件映射取指时，只剩匿名 `PROT_EXEC` 一条路。
10. **把 shm 当 ROP 数据页**：不执行它，只借它的"可写且不在栈上"特性存放 gadget 参数，规避栈上覆盖长度限制。

## 工具与脚本模板

- `proc-maps`：`grep -E 'shm|memfd|secretmem|deleted' /proc/<pid>/maps`，第一现场。
- `proc-fd`：`ls -l /proc/<pid>/fd`，`readlink` 是唯一能确认"这具尸体还活着"的证据。
- `smaps`：`grep -A20 'secretmem' /proc/<pid>/smaps`，看 `VmFlags` 与 `Anonymous/Shared` 字段。
- `strace`：`strace -f -e trace=memfd_create,memfd_secret,shm_open`；旧版 strace 不认 447 会显示 `syscall_447`，这本身就是版本线索。
- `bpftrace`：`bpftrace -e 'kprobe:__x64_sys_memfd_secret { printf("%d\n", pid); }'`，比 strace 更抗隐藏。
- `perf trace`：`perf trace -e memfd_secret`，静态编译的目标也能跟到。
- `gdb`：`call (int)syscall(447,0)` 是最短的探针；`info proc mappings` 看 `(deleted)`。
- `lsof`：`lsof -p <pid> | grep -E 'deleted|/dev/shm'`，一次看全 fd 类型。
- `ulimit -l`：secretmem 的容量上限就是它（KB），`getconf PAGE_SIZE` 配合换算页数。
- `auditctl`：`-a always,exit -F arch=b64 -S memfd_secret` 做长期监控。
- `checksec/syscall 表`：确认目标架构是否在 `__ARCH_WANT_MEMFD_SECRET` 名单内。

```python
#!/usr/bin/env python3
# audit_shm.py —— 只读审计：区分 shm / memfd / secretmem 三类内存载体
# 用法: python3 audit_shm.py <pid>。只读 /proc，不修改目标进程任何状态。
import os
import sys

MARKERS = ("/dev/shm/", "/memfd:", "/secretmem", "[secretmem]")

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fp:
            return fp.read()
    except OSError as exc:            # hidepid 或进程已退出时走这里
        return f"<unreadable: {exc}>"

def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("usage: audit_shm.py <pid>")
        return 2
    pid = sys.argv[1]

    # 1) 先收 fd 表：maps 里的路径可能已被 (deleted) 修饰，fd 链接是更硬的证据
    links = {}
    for name in os.listdir(f"/proc/{pid}/fd"):
        try:
            links[name] = os.readlink(f"/proc/{pid}/fd/{name}")
        except OSError:
            links[name] = "<gone>"

    # 2) 逐行解析 maps。形如: 7fxx-7fxx rw-s 00000000 00:01 123 /dev/shm/a (deleted)
    hits = 0
    for line in read_text(f"/proc/{pid}/maps").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        rng, perms = parts[0], parts[1]
        path = parts[5].strip() if len(parts) == 6 else ""
        if not path:
            # 无路径的共享匿名映射：secretmem 在部分内核上就长这样
            if "s" in perms:
                print(f"[anon-shared] {rng} {perms}")
                hits += 1
            continue
        if any(m in path for m in MARKERS):
            print(f"[carrier] {rng} {perms} {path}")
            hits += 1

    # 3) fd 侧旁证：匿名 inode 没有可读路径时，链接目标往往才露馅
    for fd in sorted(links, key=int):
        if any(m in links[fd] for m in MARKERS):
            print(f"[fd] {fd} -> {links[fd]}")

    # 4) VmLck 会随 secretmem 映射增长（按 RLIMIT_MEMLOCK 记账）
    for line in read_text(f"/proc/{pid}/status").splitlines():
        if line.startswith(("VmLck", "Seccomp", "NoNewPrivs")):
            print(f"[status] {line.strip()}")

    print(f"[*] 可疑载体 {hits} 处")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 447 返回 ENOSYS，就断定"内核太老" | 启动参数 `secretmem.enable=0` 或 `can_set_direct_map()` 为假，与版本无关 | 读 `/proc/cmdline` 找 `secretmem`，再看 `dmesg` 是否有 secretmem 初始化日志 |
| mmap 成功但第一次写就 SIGBUS | 漏调 `ftruncate`，`i_size` 仍为 0，fault 走 `vmf_error(-EINVAL)` | gdb 看 `$_siginfo.si_code`；对 fd `fstat` 看 `st_size` |
| `mmap(MAP_PRIVATE)` 直接 EINVAL | `secretmem_mmap_prepare` 要求 `VM_SHARED`/`VM_MAYSHARE` 至少一个 | 改成 `MAP_SHARED` 重试，观察是否变成功 |
| ptrace 读 secretmem 映射始终 EFAULT | GUP 拒绝穿透，页已从 direct map 摘除 | 对同一进程读普通 shm 映射做对照，若那边成功即可确认 |
| maps 里 grep 不到 `(deleted)` 却确实有载体 | 不同内核对手写 dentry 的渲染有差异 | 用 `/proc/pid/fd` 链接与 `smaps` 交叉确认，别只依赖字符串 |
| 目标进程里 shm 名被别的进程占用 | `shm_open` 未带 `O_EXCL`，复用了旧 inode | `ls -l /dev/shm` 看残留，或先 `shm_unlink` 再建 |
| 容器里 mmap shm 页返回 EACCES/EPERM | `/dev/shm` 以 `noexec` 挂载，文件映射不可取指 | `findmnt -no OPTIONS /dev/shm`，确认后改走匿名页 |
| `VmLck` 暴涨后被 OOM/审计盯上 | secretmem 按 `RLIMIT_MEMLOCK` 记账，不是"免费"的 | `grep -E 'VmRSS|VmLck' /proc/pid/status`，与映射页数换算比对 |
| strace 里看到 `syscall_447` 而非 `memfd_secret` | strace 版本早于该 syscall 的符号表 | `strace -V`，或换 `bpftrace`/`perf trace` |

## 进阶方向

- 载体本身只是入口。要把"无文件"做完整，必须接上 `fexecve` 或 `execveat(AT_EMPTY_PATH)`，这条链在 `knowledge/pwn-memfd-fexecve.md` 里有完整的 fd 到 ELF 的过渡。
- 若沙箱把 `memfd_create` 也掐了，只剩 `shm_open` 与 `O_TMPFILE`，这时题目考的其实是"哪条 syscall 还在白名单里"，见 `knowledge/pwn-openat2-splice.md` 对受限 IO 白名单的分析。
- misc 视角下同一套技术用于"无文件落地"取证，读 `knowledge/pwn-memfd-fexecve.md` 可以补全从磁盘镜像侧反查内存载体的方法。
- 审计对抗的反面是审计增强：`bpftrace`/`auditd` 对 447 的观测与 `knowledge/misc-linux-ebpf-evasion.md` 里 eBPF 侧信道是一组对照阅读。
- io_uring 的 `IORING_OP_*` 可以在不进入常规 syscall 路径的情况下读写 fd，这条绕过思路见 `knowledge/pwn-io-uring.md`。

## 参考来源

1. memfd_secret(2) 手册页，syscall 语义、GUP 拒绝与 ftruncate 要求的权威描述：<https://man.archlinux.org/man/memfd_secret.2.en>（访问于 2026-12-14）
2. 内核源码 `mm/secretmem.c`，`secretmem_enable` 默认值、`mmap_prepare` 的共享位检查与无 `read` 实现的 fops：<https://github.com/torvalds/linux/blob/master/mm/secretmem.c>（访问于 2026-12-14）
3. LWN 对 memfd_secret 并入 5.14 的报道与设计争论：<https://lwn.net/Articles/865256/>（访问于 2026-12-14）
4. shm_open(3) 手册页，glibc 侧 `/dev/shm` 拼接与 `O_NOFOLLOW` 行为：<https://man.archlinux.org/man/shm_open.3.en>（访问于 2026-12-14）
5. 引入 secretmem 的原始提交，含 "off by default, must be enabled at boot" 的说明：<https://github.com/torvalds/linux/commit/1507f51255c9ff07d75909a84e7c0d7f3c4b2f49>（访问于 2026-12-14）
6. 关于 secretmem 按 `RLIMIT_MEMLOCK` 记账的补丁讨论，`VmLck` 观测方式的依据：<https://lkml.iu.edu/hypermail/linux/kernel/2608.2/11873.html>（访问于 2026-12-14）
7. nosecmem 项目，用内核模块从 direct map 侧读回"秘密内存"，说明其边界并非绝对：<https://github.com/JonathonReinhart/nosecmem>（访问于 2026-12-14）
8. 2026 年对 memfd_secret 安全模型的回顾文章，含当前内核下的实际限制：<https://kernelcardistry.com/posts/secretmem>（访问于 2026-12-14）
