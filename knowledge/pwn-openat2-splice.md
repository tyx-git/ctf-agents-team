---
title: "CTF Pwn - openat2/sendfile/splice 受限 IO"
categories: ["pwn"]
topics:
  - openat2 的 RESOLVE 解析约束
  - sendfile/splice/copy_file_range 的输入合法性
  - 只有文件描述符时的字节搬运
  - seccomp 白名单下的 IO 原语建模
signals:
  - seccomp 里只剩 openat2/sendfile/splice 少量 syscall
  - 目标只给 fd 不给路径，需要在不重开文件的情况下读内容
  - 题面出现 RESOLVE_BENEATH、NO_MAGICLINKS 等解析标志
  - 用 /proc/self/fd 重开文件时稳定 ELOOP
  - copy_file_range 返回 EXDEV 或 ENOSYS
  - 需要把 payload 从一块映射搬进另一段内存而不落盘
load_when: "目标出现受限 IO 白名单、只给文件描述符或 openat2 解析约束信号时加载本文"
---

# CTF Pwn - openat2/sendfile/splice 受限 IO

> **适用版本**：openat2 需 Linux 5.6+（RESOLVE_CACHED 5.12+）；sendfile 的 out_fd 任意文件需 2.6.33+，写出到 pipe 的语义在 5.12 变更；copy_file_range 需 4.5+，跨文件系统规则在 5.19 收紧；当前窗口对齐 stable 7.3.8 与 longterm 6.18/6.12/6.6。
> **最后更新**：2026-12-14
> **覆盖**：openat2 的 open_how 契约与 RESOLVE 组合语义、三种零拷贝原语的合法输入矩阵、只持 fd 时的重开与搬运路径、白名单建模方法。
> **参考**：openat2(2)、sendfile(2)、splice(2)、copy_file_range(2)。
> **边界**：本文聚焦"搬字节"，不展开 shellcode 注入与沙箱逃逸，后者见 `knowledge/pwn-seccomp-orw.md`；无文件载体本身见 `knowledge/pwn-memfd-fexecve.md`。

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

1. **看到** `seccomp-tools dump` 里 `openat` 被 EPERM、只留 `openat2`。**意味着** 出题人希望你受 `RESOLVE_*` 约束地打开文件，而不是随便拼路径。**下一步** 把 filter 里 openat2 的 `args[2]`（resolve 指针）当作重点，静态看它是否被限制成常量。
2. **看到** 某次 `openat2` 返回 `EXDEV`。**意味着** 路径逃出了 `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` 的边界，或者跨了挂载点触发 `RESOLVE_NO_XDEV`。**下一步** 用 `namei -l` 看每一跳是否跨 mount，改用 dirfd 相对路径。
3. **看到** 打开 `/proc/self/fd/N` 失败且 errno 是 `ELOOP`。**意味着** `RESOLVE_NO_MAGICLINKS` 生效，procfs 的 magiclink 被封。**下一步** 放弃路径重开，改走 `sendfile`/`splice` 或 `linkat(AT_EMPTY_PATH)`。
4. **看到** `sendfile` 返回 `EINVAL`，而两端 fd 看起来都正常。**意味着** `in_fd` 不支持 mmap 语义（socket 就是典型）。**下一步** 先用 `fstat` 判 `S_ISSOCK`，再决定换 `splice` 走管道中转。
5. **看到** `sendfile` 返回值远小于请求长度但没有报错。**意味着** 单次调用被 `0x7ffff000` 上限截断，或者遇到短写。**下一步** 循环推进 offset，把返回值累加，别把短写当失败。
6. **看到** `copy_file_range` 返回 `EXDEV`，但两边都在本机。**意味着** 跨了文件系统，且 5.19 之后只允许同类型文件系统之间直接拷。**下一步** 用 pipe 中转的 `splice` 链替代。
7. **看到** `copy_file_range` 返回 `ENOSYS`。**意味着** 内核太老或 glibc 2.30+ 取消了用户态回退。**下一步** 直接发 syscall 号 326（x86_64 的 copy_file_range），绕过 glibc。
8. **看到** 题目只交给你一个 fd，`/proc/<pid>/fd` 的链接指向 `(deleted)`。**意味着** 路径已经消失，任何基于路径的重开都不可行。**下一步** 用 fd 直接搬运，或用 `pidfd_getfd`/`SCM_RIGHTS` 拿到副本。
9. **看到** `splice` 两端都不是 pipe 却成功了。**意味着** 内核版本在 2.6.31 之后，pipe 不再是硬约束的其中一端（但至少一端仍需可 splice）。**下一步** 复核两端 fd 的真实类型，别被旧文档误导。
10. **看到** `openat2` 返回 `EAGAIN`。**意味着** 调用方带了 `RESOLVE_CACHED`，而目标没命中 dcache。**下一步** 先做一次普通 open 预热缓存，或换不带 CACHED 的路径。

## 核心知识点

受限 IO 类题目的共同结构是：**内核只留了几把钥匙，你要用它们把数据从 A 搬到 B**。先把每把钥匙的齿形记住。

### openat2：把路径解析交给内核裁决

- 原型是 `openat2(int dirfd, const char *pathname, struct open_how *how, size_t size)`，`how` 里塞 `flags`、`mode`、`resolve` 三个 u64。
- `size` 必须 ≥ 基础结构大小，且大于内核已知长度的部分必须全零，否则 `E2BIG`；传 `0` 或 `sizeof(指针)` 一律 `EINVAL`。
- 结构体必须清零：`resolve` 里任何一个未定义的位都会让调用直接 `EINVAL`，栈上的垃圾值是最常见的翻车原因。
- `flags`/`mode` 接受的就是 `open(2)` 那套取值，`O_CREAT`/`O_TMPFILE` 才需要非零 `mode`，其余情况给 0。
- 不带任何 `RESOLVE_*` 时，openat2 等价于 openat（多一层显式契约），并不会额外放宽或收紧权限检查。
- 路径总长仍受 4096 限制，末尾斜杠、空路径等边界行为与 openat 一致。

### RESOLVE_* 的组合语义与逃逸面

- `RESOLVE_NO_XDEV`：解析过程中跨挂载点即 `EXDEV`，包括经由 magiclink 跳到别的 mount。
- `RESOLVE_NO_MAGICLINKS`：禁止一切 magiclink（`/proc/*/fd/*`、`/proc/*/exe` 都在此列），命中即 `ELOOP`。这是封杀"用 fd 重开文件"最直接的一刀。
- `RESOLVE_NO_SYMLINKS`：普通软链也禁，命中 `ELOOP`；与上一条可叠加。
- `RESOLVE_BENEATH`：路径必须严格落在 `dirfd` 之下，绝对路径或 `..` 越界返回 `EXDEV`。
- `RESOLVE_IN_ROOT`：把 `dirfd` 当成 `/`，绝对路径被重解释为相对它，越界同样 `EXDEV`——注意它与 BENEATH 的差别在"绝对路径怎么处理"，不在"能不能越界"。
- `RESOLVE_CACHED`（5.12+）：只走 dcache，未命中返回 `EAGAIN`，用于把"解析是否需要 IO"暴露给调用方。
- 这些位两两组合是被支持的，但 `BENEATH` 与 `IN_ROOT` 同时给会 `EINVAL`（互斥语义），写之前先查 man 页而不是猜。

### 三种零拷贝原语的合法输入

- `sendfile(out_fd, in_fd, offset, count)`：`in_fd` 必须支持 mmap 语义，socket 不行；`out_fd` 自 2.6.33 起可以是任意文件，2.6.33 之前必须是 socket。单次 `count` 上限 `0x7ffff000`，返回值可能小于请求值。
- `splice(fd_in, off_in, fd_out, off_out, len, flags)`：至少一端是 pipe（2.6.31 起两端都可是 pipe 的用法也被接受）；非 pipe 端若给了 `off` 指针，文件偏移不动，否则按当前位置推进。
- `splice` 的 `SPLICE_F_MOVE` 自 2.6.21 起是 no-op，`SPLICE_F_GIFT` 从未真正生效——别把"零拷贝"当成省内存的保证。
- `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)`：两端都必须是普通文件，否则 `EINVAL`；4.5 引入，5.19 起跨文件系统只在同类型 fs 之间允许，否则 `EXDEV`。
- 5.12 起 `sendfile` 的 `out_fd` 若是 pipe，内核按 `splice` 处理并继承其约束——这是很多"版本间行为不一致"的根源。
- 辅助原语：`vmsplice` 把用户页塞进 pipe，`tee` 复制 pipe 缓冲，二者配合可以在完全不落盘、甚至不进进程地址空间的情况下转手数据。

### 只持 fd 时的三条重开路径

- **`/proc/self/fd/N`**：最顺手，但被 `RESOLVE_NO_MAGICLINKS` 一刀封死（`ELOOP`），且 `NO_XDEV` 会拦掉 procfs 到目标文件系统的跨 mount。
- **`linkat(fd, "", AT_FDCWD, dst, AT_EMPTY_PATH)`**：只要有 `CAP_DAC_READ_SEARCH`（或该 fd 是 `O_TMPFILE` 建的）就能把无名 inode 挂到目录里，从而获得可再次 open 的路径。
- **`pidfd_getfd(pidfd, targetfd, 0)`**：跨进程复制 fd，5.6 引入，需要 ptrace 级别的权限；拿不到权限就退回 `SCM_RIGHTS`。
- 三条都不通时，只剩"在 fd 上直接操作"：读用 `read`/`pread`/`mmap`，搬用 `sendfile`/`splice`，都不需要路径。

### 搬运矩阵：谁到谁

| 源 → 目标 | 可用原语 | 备注 |
| --- | --- | --- |
| 普通文件 → 普通文件 | `sendfile`、`copy_file_range`、`splice` 经 pipe | copy_file_range 要求同 fs 类型 |
| 普通文件 → socket | `sendfile`、`splice` 经 pipe | 文件端不能是 socket |
| socket → 普通文件 | `splice` 经 pipe | `sendfile` 的 in_fd 不接受 socket |
| pipe → 普通文件 | `splice` | 最常用的一跳 |
| 普通文件 → 用户内存 | `mmap`、`read`/`pread` | `splice` 到不了用户地址空间 |
| 用户内存 → pipe | `vmsplice` | 页被 pin 住，注意生命周期 |

### 时效性：当前版本窗口与失效分层

- **openat2**：5.6 引入；`RESOLVE_CACHED` 5.12 加入；2025 年提出的 `OPENAT2_REGULAR`（只接受普通文件，否则 `EFTYPE`）在 7.2 进入主线，2026-12 的 stable 7.3.8 已带，longterm 6.x 系列全部没有——写跨版本利用脚本时必须探测。
- **sendfile**：2.2 就有；2.6.33 放开 `out_fd`；5.12 起 `out_fd` 为 pipe 时改走 splice 语义，这一条让"老脚本在新内核上行为不同"。
- **splice**：2.6.17 引入，2.6.31 起允许两端都是 pipe；`SPLICE_F_MOVE` 自 2.6.21 起就是 no-op，文档里仍有人当它有效。
- **copy_file_range**：4.5 引入；5.3–5.18 期间一度允许跨文件系统，5.19 收紧为仅同类型 fs；glibc 2.30 起删掉用户态回退，于是老内核上直接 `ENOSYS`。
- **已失效的写法**：把 `sendfile` 当"永远能发到 socket"是 2.6.33 之前的记忆；把 `/proc/self/fd` 当万能重开手段在带 `NO_MAGICLINKS` 的过滤器下必然失败。

## 攻击链与解题流程

以下链路假设已拿到目标进程的一次调用原语，或者题目本身就是一个"受限 IO 小程序"。

### Step 1：把白名单翻译成能力清单

**目的**：先确定"哪些 syscall 还在"，再决定搬运用哪一把钥匙，避免在已封堵的路径上试错。

**命令**：

```
seccomp-tools dump ./chall | head -50
strace -f -e trace=openat2,sendfile,splice,copy_file_range,read,write ./chall
grep -E 'Seccomp' /proc/self/status
```

**失败分支**：

- 过滤器读不出来 → 目标静态链接且自装 filter，改用 `bpftrace -e 'kprobe:__x64_sys_openat2'` 动态观测。
- 白名单里一个搬运原语都没有 → 只剩 `read`/`write`，题目考的是堆布局而非 IO。
- 出现 `SECCOMP_RET_USER_NOTIF` → 有用户态裁决进程，转 `knowledge/pwn-sigsys-user-notif.md`。

### Step 2：判定 fd 的真实类型

**目的**：`sendfile` 和 `copy_file_range` 对 fd 类型有硬要求，先分类再选原语。

**命令**：

```
python3 -c 'import os,stat,sys;m=os.fstat(int(sys.argv[1])).st_mode;print(stat.S_ISREG(m),stat.S_ISFIFO(m),stat.S_ISSOCK(m))' 3
ls -l /proc/<pid>/fd | head -20
```

**失败分支**：

- `fstat` 返回 `EBADF` → fd 号已被目标关闭，需要重新在目标上下文里拿。
- 全是 socket → `copy_file_range` 直接不可用，只能 `splice` 经 pipe。
- 类型是 `S_IFREG` 但 `st_size` 为 0 → 可能是 `memfd_secret`，它不支持 `read`，见 `knowledge/pwn-memfd-secret-shm.md`。

### Step 3：选定搬运原语并打通一跳

**目的**：用最小的一跳验证整条链路合法，再放大到全量数据。

**命令**：

```
(gdb) call (long)sendfile(1, 3, 0, 0x1000)
(gdb) call (long)splice(3, 0, 4, 0, 0x1000, 0)
(gdb) call (long)copy_file_range(3, 0, 4, 0, 0x1000, 0)
```

**失败分支**：

- `EINVAL` 且 in 端是 socket → 换 `splice` 经 pipe。
- `EXDEV` → 跨文件系统，`copy_file_range` 出局，转 `splice` 中继。
- 返回 0 → 源已到 EOF，或 `count` 传了 0；检查 `lseek(3, 0, SEEK_END)`。

### Step 4：在 openat2 约束下拿到目标文件

**目的**：当只能通过路径访问时，构造一个不触发 `RESOLVE_*` 的合法调用。

**命令**：

```
(gdb) call (void*)memset($buf, 0, 24)
(gdb) call (int)openat2(AT_FDCWD, "etc/passwd", $buf, 24)
namei -l /etc/passwd
findmnt -T /etc/passwd -o TARGET,FSTYPE
```

**失败分支**：

- `EXDEV` 且路径是绝对路径 → `BENEATH` 不接受绝对路径，改成相对 dirfd。
- `ELOOP` → 路径里有 magiclink 或软链，`NO_MAGICLINKS`/`NO_SYMLINKS` 命中，改用真实路径。
- `EINVAL` → `open_how` 没清零或 `size` 不对，这是最高频的一类。

### Step 5：端到端验证与痕迹清理

**目的**：确认全量数据完整、没有触发被禁 syscall、也没有留下可被审计的中间文件。

**命令**：

```
strace -f -e trace=%file,%desc ./chall 2>&1 | grep -vE 'ENOSYS|EPERM' | tail -20
sha256sum /tmp/out.bin
ls -l /proc/<pid>/fd
```

**失败分支**：

- hash 不匹配 → 短写没循环，按返回值推进 offset 重跑。
- strace 里出现被禁 syscall 的 `EPERM` → 说明走了 fallback 分支，白名单建模有误。
- 留下临时文件 → 改用 pipe 中转，全程不落盘。

## 常见变体与绕过

1. **`RESOLVE_NO_MAGICLINKS` 绕过**：改用 `linkat(AT_EMPTY_PATH)` 把 inode 挂进某目录，再从普通路径打开。
2. **`RESOLVE_BENEATH` 绕过**：把 dirfd 换成目标文件所在目录本身，路径里不出现 `..`，自然不越界。
3. **`RESOLVE_NO_XDEV` 绕过**：先 `open` 到跨 mount 之前的目录拿到 dirfd，再相对它解析，避免解析过程跨 mount。
4. **pipe 中继**：`splice(file→pipe)` + `splice(pipe→sock)`，绕开 `sendfile` 对 in_fd 的限制。
5. **`tee` 复制**：一次读入 pipe 后 `tee` 出两份，同时喂给两个消费者，不重复读源。
6. **`vmsplice` 直送**：把用户态缓冲直接挂进 pipe，省掉一次 `write` 拷贝。
7. **`O_PATH` + `dirfd`**：只用 `O_PATH` 打开目录（不触发读权限检查），再以它为 dirfd 做 openat2。
8. **`pidfd_getfd` 抢 fd**：跨进程复制目标 fd，绕过路径解析这一整套约束。
9. **io_uring 固定文件**：把 fd 注册成 fixed file，再提交 `IORING_OP_SPLICE`，全程不进入常规 syscall 检查点。
10. **退化到 mmap**：当所有搬运原语都被封、只剩 `mmap` 时，直接映射源文件读取，代价是必须能映射。
11. **短写循环**：把 `sendfile` 返回值当进度条推进，处理 `0x7ffff000` 上限。

## 工具与脚本模板

- `seccomp-tools dump`：把 filter 反编译成易读的 BPF，是建模白名单的第一步。
- `strace -e trace=openat2`：直接看到 `resolve` 实参的取值，比猜快得多。
- `bpftrace kprobe:__x64_sys_openat2`：目标自带 filter 且无法静态分析时的动态观测。
- `namei -l`：逐跳打印路径上每个分量的权限与挂载，定位 `EXDEV` 的来源。
- `findmnt -T`：确认目标路径属于哪个挂载点，判断是否会触发 `NO_XDEV`。
- `python3 os.fstat`：一行判定 fd 是普通文件/管道/socket。
- `capsh --print`：确认是否有 `CAP_DAC_READ_SEARCH`，决定 `linkat(AT_EMPTY_PATH)` 是否可行。
- `perf trace -e splice,sendfile`：静态二进制也能跟，开销小。
- `sysdig -A -c echo_fds`：一次性看全进程 fd 读写字节数。
- `gdb call`：在目标上下文里直接发 syscall，绕过 libc 封装与 seccomp 的 glibc 侧过滤。
- `man 2 openat2`：`RESOLVE_*` 的互斥关系以 man 页为准，别背博客。

```python
#!/usr/bin/env python3
# plan_copy.py —— 只读"搬运规划器"：按 fd 类型给出合法原语，不实际搬运任何字节
# 用法: python3 plan_copy.py <src_fd> <dst_fd>；只做 fstat，不读不写不改 offset。
import os
import stat
import sys

def kind(mode):
    # 只区分对本问题有意义的四类，其余归为 other
    if stat.S_ISREG(mode):
        return "reg"
    if stat.S_ISFIFO(mode):
        return "pipe"
    if stat.S_ISSOCK(mode):
        return "sock"
    return "other"

def main():
    if len(sys.argv) != 3 or not (sys.argv[1].isdigit() and sys.argv[2].isdigit()):
        print("usage: plan_copy.py <src_fd> <dst_fd>")
        return 2
    src, dst = int(sys.argv[1]), int(sys.argv[2])
    try:
        sk = kind(os.fstat(src).st_mode)
        dk = kind(os.fstat(dst).st_mode)
    except OSError as exc:
        # EBADF 说明 fd 已被目标关闭，需要回到目标上下文重新取
        print(f"[!] fstat 失败: {exc}")
        return 1

    print(f"[*] src={src}({sk}) dst={dst}({dk})")

    # sendfile: 源必须是可 mmap 的普通文件，目标是任意可写 fd
    if sk == "reg":
        print("  [+] sendfile 可用（源为普通文件，单次上限 0x7ffff000）")
    else:
        print("  [-] sendfile 不可用：源不是普通文件（socket 尤其不行）")

    # copy_file_range: 两端都必须是普通文件，且同文件系统类型
    if sk == "reg" and dk == "reg":
        print("  [+] copy_file_range 可用（跨 fs 时可能 EXDEV，5.19 后收紧）")
    else:
        print("  [-] copy_file_range 不可用：两端都必须是普通文件")

    # splice: 至少一端是 pipe
    if sk == "pipe" or dk == "pipe":
        print("  [+] splice 可用（直接一跳）")
    elif sk == "reg" and dk in ("reg", "sock"):
        print("  [+] splice 可用，但需要 pipe 中继：reg->pipe->dst")
    else:
        print("  [-] splice 不可用：两端都不是 pipe，且无法构成合法一跳")

    # vmsplice 只在"用户内存 -> pipe"方向成立
    if dk == "pipe":
        print("  [+] vmsplice 可用（前提是源来自用户态缓冲，而非 fd）")

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `openat2` 返回 `EINVAL`，路径明明合法 | `open_how` 未清零，`resolve` 里的垃圾位被判为非法标志 | 调用前 `memset(how, 0, sizeof(*how))`，或打印 `how.resolve` 确认 |
| `openat2` 返回 `EINVAL` 且 `size` 传了 `sizeof(how*)` | `size` 必须是结构体字节数，传指针大小不足 | 固定传 24（VER0）或 `sizeof(struct open_how)` |
| `RESOLVE_BENEATH` 下绝对路径总失败 | BENEATH 要求严格相对 dirfd，绝对路径直接越界 | 改成相对路径，或换 `RESOLVE_IN_ROOT` |
| 想用 `/proc/self/fd/N` 重开，稳定 `ELOOP` | 该路径是 magiclink，被 `RESOLVE_NO_MAGICLINKS` 拦下 | `strace` 看 resolve 值，确认后改 `linkat(AT_EMPTY_PATH)` |
| `sendfile` 报 `EINVAL`，两端 fd 都正常 | `in_fd` 不支持 mmap 语义（socket 是最常见情形） | `fstat` 判 `S_ISSOCK`，改用 `splice` 经 pipe |
| `sendfile` 只搬了一部分且无错误 | 单次 `count` 上限 `0x7ffff000`，或遇到短写 | 循环调用并按返回值推进 offset |
| `copy_file_range` 报 `EXDEV` | 两端跨文件系统，5.19 起仅同类型 fs 直接拷 | `findmnt -T` 比对两端挂载点与 fstype |
| `copy_file_range` 报 `ENOSYS` | 内核 < 4.5，或 glibc 2.30+ 无用户态回退 | `uname -r`，必要时直接发 syscall 326 |
| `splice` 报 `EINVAL` 且两端都不是 pipe | 至少一端必须是 pipe，这是硬约束 | `fstat` 两端类型，插入 pipe 中继 |
| 给了 `off` 指针后文件偏移没动 | 非 pipe 端传 `off` 时内核不改文件位置，这是设计 | 显式维护自己的 offset，别假设 `lseek` 会前进 |

## 进阶方向

- 白名单里出现 `SECCOMP_RET_TRAP` 或 `USER_NOTIF` 时，IO 问题会变成"信号/用户态通知如何模拟 syscall"，见 `knowledge/pwn-sigsys-user-notif.md`。
- 搬运的终点往往是"让一段字节变成可执行的"，这一步属于 `knowledge/pwn-seccomp-orw.md` 的范畴。
- 若搬运目标是"不落盘的 ELF"，`copy_file_range` 之外的整套载体选择参考 `knowledge/pwn-memfd-fexecve.md`。
- io_uring 把 `splice`/`sendfile` 变成 SQE 提交，绕开了常规 syscall 检查点，见 `knowledge/pwn-io-uring.md`。
- 真实内核里 `RESOLVE_*` 的组合语义仍在演进，跟踪主线提交比背 man 页更可靠。

## 参考来源

1. openat2(2) 手册页，`open_how` 契约、`RESOLVE_*` 互斥关系与错误码：<https://man.archlinux.org/man/openat2.2.en>（访问于 2026-12-14）
2. sendfile(2) 手册页，`in_fd` 的 mmap 要求、`0x7ffff000` 上限与 5.12 的 pipe 语义变更：<https://man.archlinux.org/man/sendfile.2.en>（访问于 2026-12-14）
3. splice(2) 手册页，pipe 约束、`SPLICE_F_MOVE` 的 no-op 说明：<https://man.archlinux.org/man/splice.2.en>（访问于 2026-12-14）
4. copy_file_range(2) 手册页，普通文件限制、跨文件系统规则与无回退行为：<https://man.archlinux.org/man/copy_file_range.2.en>（访问于 2026-12-14）
5. 内核版本窗口的现场依据：<https://origin.kernel.org/finger_banner>（访问于 2026-12-14）
6. seccomp 过滤器语义（白名单建模的原点，含返回码优先级）：<https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html>（访问于 2026-12-14）
7. openat2(2) 的 Debian 镜像版本，用于交叉核对不同 man-pages 版本的措辞差异：<https://manpages.debian.org/unstable/manpages-dev/openat2.2.en.html>（访问于 2026-12-14）
