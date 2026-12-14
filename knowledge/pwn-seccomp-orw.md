---
title: "CTF Pwn - seccomp 白名单 ORW"
categories: ["pwn"]
topics:
  - "从 seccomp-tools dump 还原允许面"
  - "openat2 与 open_how 结构体约束"
  - "sendfile/splice 替代 read-write 的输出链"
  - "fd 来源：dup2、已打开句柄与 /proc/self/fd"
  - "SECCOMP_RET_LOG/USER_NOTIF 的审计与旁路"
signals:
  - "seccomp-tools dump 只剩 openat2/read/write 少数几条"
  - "open/openat 被过滤，但 openat2 放行"
  - "read 可用而 write 被杀，需要换输出 syscall"
  - "过滤器的 RET 是 KILL，错一条 syscall 立刻退出"
  - "RET 为 ERRNO(0)，调用返回 0 被误当成成功"
  - "白名单里有 sendfile 或 splice，反映到 fd 语义上"
  - "flag 已作为 fd 3 打开，无需任何 open 类调用"
  - "dump 里出现 arch 等值比较，需切 ABI 才能过"
load_when: "目标进程被 seccomp 白名单收窄到只剩 openat2/read/write/sendfile/splice 等少数 syscall，需要在这些约束下拼出完整 ORW 读 flag 时加载本文"
---

# CTF Pwn - seccomp 白名单 ORW

> **适用版本**：Linux 3.5+（seccomp filter syscall 形式）、5.0+（`SECCOMP_RET_USER_NOTIF`）、5.6+（`openat2`）、5.12+（`RESOLVE_CACHED`）；x86_64 为主线，i386 编号单列
> **最后更新**：2026-12-14
> **覆盖**：白名单只剩少数 syscall 时如何拼出完整的 ORW；fd 来源、路径约束与结构体三类坑，以及审计侧的可见性
> **参考**：man-pages seccomp(2)/openat2(2)/sendfile(2)/splice(2)、内核 seccomp_filter 文档
> **边界**：只讲过滤器允许面内的构造；切 ABI 绕 arch 检查见 `pwn-seccomp-arch-bypass.md`，纯 syscall 载荷的写法见 `pwn-shellcode-syscall-only.md`，SROP 版 ORW 见 `pwn-vdso-sigreturn-orw.md`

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

白名单 ORW 的核心不是「写 shellcode」，而是「把允许面读对，然后找一条不越界的最短路」。先 dump，再判断 fd 与输出通道。

| 观察到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| dump 只剩 `openat2` 一类 | 老接口被整体摘掉，出题人要求用新结构体 | 按 `open_how` 布局准备 24 字节，`resolve=0` |
| `open`/`openat` 被杀，`openat2` 在列 | 典型「新接口留口子」题型 | `openat2(AT_FDCWD, path, &how, sizeof(how))` |
| `read` 在列、`write` 被杀 | 出题人不想让你直接往 stdout 打 | 换 `sendfile`/`splice`，或改写到别的 fd |
| 只有 `read`/`write`，没有 open 类 | flag 的 fd 必须已经存在 | 翻 `maps` 与 `ls -l /proc/self/fd`，找 fd 3 起的句柄 |
| 白名单含 `splice` 但无 `pipe` | 单独一个 `splice` 用不出来 | 确认 `pipe`/`pipe2`/`socketpair` 是否也在列 |
| 过滤器的 `RET` 是 `KILL` | 一次越界调用直接终止，不给你回退机会 | 先在本地用 dump 复现，逐条核对再上目标 |
| 过滤器对 `arch` 做等值比较 | 存在 ABI 维度，允许面分架构生效 | 见 `pwn-seccomp-arch-bypass.md`，别在本文件硬绕 |
| `RET` 为 `ERRNO(0)` | 被拦的调用「成功」返回 0，极易误判 | 把返回值打印出来；`openat` 返回 0 其实是 stdin |
| `Seccomp: 2` 且无监听器 | 过滤器已加载且不可撤销 | 放弃「关掉过滤器」，只在白名单内部做文章 |
| `sendfile` 在列且 stdout 是 socket | 可以直接把文件内容送进连接 | `sendfile(1, flagfd, NULL, 0x100)` |

## 核心知识点

### 白名单的读法：先还原「允许面」再设计链

`seccomp-tools dump` 输出的是 BPF 指令，人眼要先把它翻译成三条信息：**哪些 syscall 返回什么动作**、**有没有参数级判断**、**arch 分支覆盖了哪些 ABI**。

一条 `ERRNO` 动作后面跟的数据是 `errno` 值，`KILL` 后跟 0 是 `KILL_THREAD`、跟 `KILL_PROCESS` 是整进程；`ALLOW` 与 `LOG` 只关心「是否放行」。参数级判断通常表现为 `ld [x]` 后跟 `jeq/jgt` 比较 `args[0]` 等，遇到这类要记下被硬编码的常量——它们往往就是出题人留的唯一通道（例如只允许 `fd == 3` 或只允许 `dirfd == AT_FDCWD`）。

### 「fd 从哪来」：ORW 的真正起点

ORW 的 O 只是起点，真正的瓶颈是 **fd 的取得方式**与**输出通道**。可用来源按代价排序：

1. **外部已打开**：父进程 `open` 后 `execve` 继承（`O_CLOEXEC` 未设），fd 通常是 3。这类题不需要任何 open 类 syscall，只要 `read(3, buf, n)` + `write(1, buf, n)`。
2. **`openat`/`openat2` 自取**：最常规，需要 `O_RDONLY`（值为 0），`dirfd = AT_FDCWD`（-100）。
3. **`dup2` 搬家**：过滤器把 fd 硬编码成 1/0 时，先 `dup2(3, 1)` 再 `read`/`write`。
4. **`/proc/self/fd/N` 重开**：需要 open 类允许且路径可控，等价于「用 cwd 换 fd」。
5. **`mmap` 文件**：能 `open` 就能 `mmap`，之后用 `write` 直接输出映射内容，省一次 `read`。

先数清楚「允许面里有几个能产生 fd 的 syscall」，再决定链，比先写 shellcode 再改要快得多。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入 | 当前状态（2026-12） | 约束/失效点 |
| --- | --- | --- | --- |
| seccomp filter（syscall 形式） | 3.5 | 主流，容器与浏览器沙箱默认 | 不可叠加放宽，只能越叠越严 |
| `SECCOMP_RET_KILL_PROCESS` | 4.14 | 常见于「零容忍」题型 | 与 `KILL_THREAD` 混用时行为差一整进程 |
| `SECCOMP_RET_LOG` / `FILTER_FLAG_LOG` | 4.14 | 可用，审计侧首选 | 只记日志不拦，绕过它不产生效果 |
| `SECCOMP_RET_USER_NOTIF` | 5.0 | 可用，现代沙箱用它做参数级检查 | 监督进程可读地址空间，路径级过滤才真正成立 |
| `openat2` | 5.6 | 可用，成为「唯一 open 通道」的新型考点 | `open_how` 结构体字段错一个字节就 `EINVAL`/`E2BIG` |
| `RESOLVE_IN_ROOT` | 5.8 | 可用 | 把绝对路径钉在 root 下，chroot 语义题常用 |
| `RESOLVE_CACHED` | 5.12 | 可用，只走 dcache | 未缓存时返回 `EAGAIN`，别当失败 |
| `io_uring_setup` 封禁开关 | 6.6 | `kernel.io_uring_disabled` 常见设为 1/2 | 一度是「跳过 seccomp 走异步 IO」的绕过面 |

要特别强调分层：**过滤器只能看见 `seccomp_data`（`nr`、`arch`、`ip`、6 个 `args`）**，看不见指针指向的内存。所以「路径级白名单」在纯 BPF 里根本不存在，白名单题里所谓「路径约束」通常体现为：cwd 固定、`dirfd` 被硬编码、或干脆由 `USER_NOTIF` 的监督进程来判断。搞清这一点，就不会浪费时间去找「绕过 openat2 路径检查」的偏方。

### openat2 的结构体陷阱（open_how）

`openat2(int dirfd, const char *pathname, struct open_how *how, size_t size)` 的 `how` 是三个 `__u64`：`flags`、`mode`、`resolve`。约束逐条记：

- `size` 必须 ≥ `OPEN_HOW_SIZE_VER0`（24），且 ≤ 一页；小于 24 返回 `EINVAL`。
- `size` 大于 24 时，多出来的字节必须是 0，否则 `E2BIG`——「结构体后面留着脏数据」是最常见的一次性失败。
- `resolve` 里出现内核不认识的位返回 `EINVAL`；只想普通读取就写 0。
- `flags` 只接受 open 系列标志的子集，`O_PATH`、`O_TMPFILE` 等有额外语义；`O_CREAT` 需要同时给 `mode`。
- 它**不接受** `AT_*` 系列标志（那属于 `fstatat`），用 `resolve` 表达「不跟随符号链接」。

在 shellcode 里准备这块结构体的正解是：`sub rsp, 0x20` 后连写三个 8 字节 0 与目标 flags，再把 `rsp` 当指针传；不要复用栈上残留的旧数据。

### sendfile/splice：没有 write 时的输出路径

`sendfile(out_fd, in_fd, offset, count)` 的约束是：`in_fd` 必须支持 `mmap`（普通文件可以，pipe/socket 不行），`out_fd` 自 2.6.33 起可以是任意文件（更早版本要求必须是 socket）。所以「flag 是普通文件、stdout 是普通文件或 socket」时，`sendfile(1, flagfd, NULL, 0x100)` 一条就把内容送出去，完全不需要 `read` 与 `write`。

`splice(fd_in, off_in, fd_out, off_out, len, flags)` 的硬约束是**两个 fd 里至少有一个是 pipe**；两个都是普通文件会直接 `EINVAL`。因此 `splice` 链必须配 `pipe2`，而 `pipe2` 往往和 `splice` 一起被列进白名单——如果 dump 里只有 `splice` 没有 `pipe*`，说明这条链是摆设，应回到 `sendfile` 或 `dup2` 方案。

`splice` 的价值在于「内核内部搬页」，它对 `count` 与对齐不敏感，但会把数据搬到 pipe 后需要第二次 `splice` 才能出到 `stdout`；两次调用之间要自己保存 pipe 的 fd。

### seccomp 审计：从过滤器到日志

防守侧（以及写 wp 时论证「为什么必须这么绕」）要知道三个可见性层次：

1. **过滤器自身**：`/proc/<pid>/status` 的 `Seccomp:` 字段只有 0/1/2，看不出内容；要 dump 得有进程句柄或 `PTRACE_SECCOMP_GET_FILTER`（需 `CAP_SYS_ADMIN`）。
2. **内核对被拦调用的记录**：`SECCOMP_RET_LOG` 与 `SECCOMP_FILTER_FLAG_LOG` 会把每次动作写进 audit 子系统，`ausearch -m SECCOMP` 可查；`KILL` 类动作同时进 `dmesg`。
3. **监督进程**：`USER_NOTIF` 下监督进程能读被拦进程的内存，因此可以按路径字符串做判断并 `SECCOMP_IOCTL_NOTIF_ADDFD` 注入 fd——这是唯一让「路径级白名单」真正生效的机制，也是审计与绕过的分界线。

CTF 里若发现 `user_notif` 存在，先看监督进程是否校验路径、是否只允许特定 syscall 组合；很多题目的「绕过」其实是发现监督进程只检查第一次 `openat2`，之后 `dup`/`read` 全放行。

## 攻击链与解题流程

### Step 1：把过滤器翻译成允许面

**目的**：得到「syscall → 动作/参数约束」的完整清单，而不是凭 dump 的第一眼印象。

**命令**：
```bash
seccomp-tools dump ./chall
seccomp-tools dump ./chall | grep -E 'openat2|openat|read|write|sendfile|splice|pipe' 
strace -f -e trace=openat2,sendfile,splice ./chall 2>&1 | head
```

**失败分支**：`seccomp-tools` 拿不到过滤器时改用 `gdb` 断在 `prctl`/`seccomp` 调用后，或直接 `objdump` 反查内嵌的 BPF 数组；若 dump 显示 `arch` 分支只覆盖一种 ABI，把这一点记下来，交给架构绕过篇。

### Step 2：定位或制造 fd

**目的**：确认 flag 的 fd 编号，或确认能自己 open。

**命令**：
```bash
ls -l /proc/self/fd            # 在目标进程内跑，或看 coredump 的 fdinfo
grep -E 'flag|3 ->' /proc/<pid>/fdinfo/3 2>/dev/null
```

**失败分支**：`/proc` 不可用时，用「读 fd 3 前 8 字节看是否为文件」的盲探法；若白名单无 open 类且 fd 3 不是 flag，考虑 `dup2` 把已知 fd 挪到被硬编码的位置，或改用 `mmap` 已映射的文件。

### Step 3：选最短读路径

**目的**：在允许面内挑一条调用次数最少、参数最不容易错的链。

**命令**：
```bash
python3 orw_plan.py --allowed openat2,read,write,sendfile
```

**失败分支**：脚本报「无可用链」时，回到 Step 1 检查是否有 `open_by_handle_at`、`statx`、`getdents` 等冷门入口；若确实只有 `write`，那 flag 必然已在内存里，改去翻栈、堆与 `.rodata`。

### Step 4：拼出调用序列

**目的**：把链写成可移植的 shellcode 或 ROP 链，参数寄存器按 ABI 就位。

**命令**：
```nasm
; x86_64：openat2(AT_FDCWD, path, &how, 24)
xor eax, eax
mov r10, rsp                  ; open_how 放在栈顶
mov qword [r10], 0            ; flags = O_RDONLY
mov qword [r10+8], 0          ; mode  = 0
mov qword [r10+16], 0         ; resolve = 0
mov eax, 437
mov rdi, -100                 ; AT_FDCWD
lea rsi, [rip+path]
mov rdx, r10
mov r10, 24
syscall
```

**失败分支**：`EINVAL` 多为 `size` 或 `flags` 错；`E2BIG` 是结构体尾部有脏数据；`ENOENT` 说明 cwd 或路径前缀不对（很多题目 cwd 不是 `/`），先用 `gets`/`write` 把 cwd 探出来。

### Step 5：输出与校验

**目的**：确认真正读到了 flag，而不是 `ERRNO(0)` 造成的假成功。

**命令**：
```bash
gdb -batch -ex 'b *$pc' -ex 'catch syscall' -ex 'info registers rax' ./chall   # 看返回值与 errno，别只看有无输出
```

**失败分支**：输出为空但进程正常退出，多半是 `read` 返回 0（`ERRNO(0)` 或 EOF）；输出乱码说明 `count` 与实际文件长度不匹配，用 `sendfile` 时可以给 `count=0x100` 让内核截断；`write` 返回 `EPIPE` 是 stdout 被关，改用 `sendfile` 到另一个 fd。

## 常见变体与绕过

1. **经典三件套**：`open`/`openat` + `read` + `write`，允许面最宽，先试这条。
2. **openat2 单点**：只留 `openat2`，重点在 24 字节结构体；`size` 给 `sizeof(struct open_how)` 即可。
3. **openat + sendfile**：没有 `read` 时直接文件转出，`offset` 传 `NULL` 让内核维护偏移。
4. **read + sendfile**：flag 已是 fd 3，`sendfile(1, 3, NULL, 0x100)` 一步到位。
5. **splice 链**：`splice(fd, NULL, p[1])` + `splice(p[0], NULL, 1)`，必须先 `pipe2`；两个普通文件之间直接 `EINVAL`。
6. **dup2 归一化**：过滤器把 `fd` 硬编码成 1 时，先 `dup2(3, 1)`，再走「read 到缓冲区 + write 到 1」的标准式。
7. **mmap 直读**：`open` + `mmap(PROT_READ)` + `write`，跳过 `read`；适合大文件且允许 `mmap` 的白名单。
8. **`/proc/self/fd/N` 重开**：`openat2(AT_FDCWD, "/proc/self/fd/3", ...)`，在「只允许特定 dirfd」的题里换一条路径。
9. **`RESOLVE_IN_ROOT` 钉路径**：把绝对路径解释为相对 root，配合 `chroot` 题把 `/flag` 映射到可控位置。
10. **`O_PATH` 两段式**：先 `O_PATH` 拿 fd 再经 `/proc/self/fd` 重开为可读，用于「open 只允许 O_PATH」的变种。

## 工具与脚本模板

- `seccomp-tools dump ./chall`：还原 BPF，首选入口。
- `seccomp-tools disasm ./filter.bpf`：手里只有二进制过滤器时反汇编。
- `strace -f -e trace=openat2,sendfile,splice,read,write ./chall`：确认实际调用顺序与返回值。
- `ausearch -m SECCOMP -ts recent`：审计侧看 `RET_LOG` 记录。
- `scmp_sys_resolver 437`：把 syscall 号翻回名字（libseccomp 自带）。
- `gdb` + `catch syscall openat2`：断在入口，检查 `rdx` 指向的结构体。
- `objdump -d ./chall | grep -A40 '<seccomp'`：反查内嵌过滤器与 `prctl` 调用点。
- `pwntools` 的 `shellcraft.openat2/read/write/sendfile`：现成模板，注意它会自己算结构体。
- `linux/audit.h` 与 `asm/unistd_64.h`：核对 `AUDIT_ARCH_*` 与 syscall 号，避免抄错表。
- `bpftrace -e 'tracepoint:syscalls:sys_enter_openat2{printf("%s\n", str(args->filename))}'`：验证路径是否真被执行。
- `checksec --file=./chall`：确认 `Seccomp` 与 `NX`，决定要不要叠加 `pwn-wx-two-step.md` 的技巧。

下面脚本是「允许面 → 最小 ORW 链」的决策器：读入 syscall 名单，按代价从低到高试候选链，输出建议与每步的参数要点，不生成任何字节串。

```python
#!/usr/bin/env python3
"""orw_plan.py —— 给定 seccomp 允许面，选出最短的 ORW 链并列出参数要点
用法: python3 orw_plan.py --allowed openat2,read,write,sendfile"""
import argparse, sys

CHAINS = [  # 每条链: (名称, 需要的 syscall 集合, 步骤说明)
    ("read+write (fd 已就绪)", {"read", "write"},
     ["read(3, buf, 0x100)", "write(1, buf, 0x100)"]),
    ("openat2+read+write", {"openat2", "read", "write"},
     ["how={0,0,0} 24B", "openat2(AT_FDCWD, path, &how, 24)",
      "read(fd, buf, 0x100)", "write(1, buf, 0x100)"]),
    ("openat2+sendfile", {"openat2", "sendfile"},
     ["openat2(...)", "sendfile(1, fd, NULL, 0x100)"]),
    ("openat+sendfile", {"openat", "sendfile"},
     ["openat(AT_FDCWD, path, O_RDONLY)", "sendfile(1, fd, NULL, 0x100)"]),
    ("openat2+read+sendfile", {"openat2", "read", "sendfile"},
     ["openat2(...)", "read(fd, buf, n)", "sendfile(1, fd, NULL, 0x100)"]),
    ("openat2+splice 链", {"openat2", "splice", "pipe2"},
     ["pipe2(p, 0)", "splice(fd, NULL, p[1], NULL, n, 0)",
      "splice(p[0], NULL, 1, NULL, n, 0)"]),
    ("openat2+mmap+write", {"openat2", "mmap", "write"},
     ["openat2(...)", "mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0)",
      "write(1, addr, n)"]),
    ("dup2 归一化+read+write", {"dup2", "read", "write"},
     ["dup2(3, 1)   # 过滤器把 fd 硬编码成 1 时", "read(3, buf, n)",
      "write(1, buf, n)"]),
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--allowed", required=True, help="逗号分隔的允许 syscall 名单")
    ap.add_argument("--has-fd3", action="store_true", help="flag 已作为 fd 3 打开")
    a = ap.parse_args()
    allow = {s.strip() for s in a.allowed.split(",") if s.strip()}
    fd3 = a.has_fd3

    # {"read","write"} 这条只有在 flag 的 fd 已就绪时才成立，否则会误导
    hits = [(n, need, d) for n, need, d in CHAINS
            if need <= allow and (need != {"read", "write"} or fd3)]
    if not hits:
        print("[-] 无可用链：检查是否有 open_by_handle_at/statx/getdents 等冷门入口")
        print("[-] 若只剩 write，flag 应已在内存，改翻栈/堆/.rodata")
        return 1

    print(f"[+] 允许面: {', '.join(sorted(allow)) or '(空)'}     fd3={fd3}")
    for i, (name, need, steps) in enumerate(hits, 1):
        print(f"\n[{i}] {name}   需要: {', '.join(sorted(need))}")
        for s in steps:
            print(f"    - {s}")
    print("\n[*] 提醒: openat2 的 size 必须 >=24 且结构体尾部为 0；"
          "ERRNO(0) 会让 openat 返回 0（=stdin），务必检查返回值")
    return 0

sys.exit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `openat2` 返回 `EINVAL` | `size` 小于 24，或 `resolve` 带了未知位 | 打印 `size` 与 `resolve`；先全 0 跑通再逐位加 |
| `openat2` 返回 `E2BIG` | `size` > 24 但结构体尾部是脏数据 | `sub rsp,0x20` 后显式三连写 0，别复用旧栈 |
| `openat` 返回 0 却读不到内容 | 过滤器 `ERRNO(0)`，返回 0 被当成 fd | 打印返回值；0 是 stdin，真正的 fd 应 ≥3 |
| `read` 返回 0 认为 EOF | 同上，或文件偏移已耗尽 | 打印 `errno`；换 `sendfile` 时用 `offset=NULL` 重置语义 |
| `sendfile` 返回 `EINVAL` | `in_fd` 是 pipe/socket，或 `out_fd` 在旧内核上非 socket | 用 `read+write` 替代；或先 `dup2` 换出目标 |
| `splice` 返回 `EINVAL` | 两个 fd 都不是 pipe | 先 `pipe2`；确认白名单同时放了 `pipe2` |
| 跳转后立刻被杀 | 白名单是 `KILL`，某条 syscall 不在列 | 用 Step 1 的清单逐条比对，别靠猜 |
| shellcode 里 `syscall` 号对了但参数全错 | 只改了 `rax`，忘了 `rdi/rsi/rdx/r10` | 在 `syscall` 前打断点看寄存器快照 |

## 进阶方向

- **架构维度**：`int 0x80`、x32、`modify_ldt` 让 `arch` 检查失效，见 `pwn-seccomp-arch-bypass.md`。
- **用户态通知**：`SECCOMP_RET_USER_NOTIF` 下监督进程可读内存，路径级过滤成为可能，绕过点从 BPF 转到监督进程逻辑。
- **纯 syscall 载荷**：不依赖 libc、只靠寄存器传参的写法，见 `pwn-shellcode-syscall-only.md`。
- **SROP 版 ORW**：寄存器与栈都受限时用 `rt_sigreturn` 一次性铺好全参数，见 `pwn-vdso-sigreturn-orw.md`。
- **静态 PIE 场景**：没有 libc 符号时靠 `syscall; ret` gadget 起链，见 `pwn-static-pie-ret2syscall.md`。
- **过滤器与载荷的联动**：`pwn-seccomp-orw.md` 讨论「自己写过滤器再自破」的对偶题。
- **审计与取证**：把 `RET_LOG`、`dmesg`、`ausearch` 三条线拉通，能还原攻击者的 syscall 序列。
- **异步 IO 面**：`io_uring` 在 6.6 起有系统级开关，曾被视为绕开 seccomp 的旁路，值得跟踪策略变化。

## 参考来源

- [seccomp(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/seccomp.2.html)（访问于 2026-12-14）
- [openat2(2) — open_how 与 RESOLVE_* 语义](https://man7.org/linux/man-pages/man2/openat2.2.html)（访问于 2026-12-14）
- [sendfile(2) — in_fd/out_fd 约束](https://man7.org/linux/man-pages/man2/sendfile.2.html)（访问于 2026-12-14）
- [splice(2) — 至少一端必须是 pipe](https://man7.org/linux/man-pages/man2/splice.2.html)（访问于 2026-12-14）
- [seccomp_unotify(2) — 监督进程与 ADDFD](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)（访问于 2026-12-14）
- [Seccomp BPF — Linux kernel docs](https://docs.kernel.org/userspace-api/seccomp_filter.html)（访问于 2026-12-14）
- [kernel/seccomp.c — Linux 内核源码](https://github.com/torvalds/linux/blob/master/kernel/seccomp.c)（访问于 2026-12-14）
- [seccomp-tools — dump/disasm/asm](https://github.com/david942j/seccomp-tools)（访问于 2026-12-14）
