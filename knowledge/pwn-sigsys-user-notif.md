---
title: "CTF Pwn - SIGSYS 与 SECCOMP_RET_USER_NOTIF"
categories: ["pwn"]
topics:
  - SECCOMP_RET_TRAP 的 SIGSYS 信号契约
  - 信号帧里恢复执行与伪造返回值
  - seccomp 用户态通知的 fd 与响应协议
  - 模拟被禁 syscall 的语义边界
signals:
  - 目标进程收到 SIGSYS，si_code 为 SYS_SECCOMP
  - seccomp 过滤器里出现 TRAP 或 USER_NOTIF 返回值
  - 进程 fd 表里有 anon_inode 形式的监听描述符
  - 某个 syscall 表现异常，返回值与内核实现不符
  - 题目给出独立 supervisor 进程或需要注入 fd
  - 静态链接程序自装 filter，且 handler 里改了 ucontext
load_when: "目标出现 SIGSYS 或 seccomp 用户态通知信号、需要判断信号帧与模拟 syscall 语义时加载本文"
---

# CTF Pwn - SIGSYS 与 SECCOMP_RET_USER_NOTIF

> **适用版本**：`SECCOMP_RET_TRAP` 随 seccomp filter 在 3.5 落地；`SECCOMP_RET_USER_NOTIF` 需 5.0+，`CONTINUE` 5.5+，`NOTIF_ADDFD` 5.9+，`ADDFD_FLAG_SEND` 5.14+；2026-12 窗口对齐 stable 7.3.8 与 longterm 6.18/6.12/6.6。
> **最后更新**：2026-12-14
> **覆盖**：TRAP 转 SIGSYS 的 siginfo 字段、处理器侧恢复执行的寄存器操作、USER_NOTIF 的 ioctl 协议与响应语义、模拟 syscall 的 TOCTOU 与状态一致性边界。
> **参考**：seccomp_unotify(2)、seccomp_filter.rst、seccomp(2)、TLPI 示例。
> **边界**：本文只讲"信号/通知这一层"，不重复 filter 本身的写法与绕过，filter 构造见 `knowledge/pwn-seccomp-orw.md`；受限 IO 场景见 `knowledge/pwn-openat2-splice.md`。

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

1. **看到** 程序死因是 `SIGSYS` 且 `si_code == SYS_SECCOMP`。**意味着** 某个过滤器返回了 `KILL_PROCESS`/`KILL_THREAD`/`TRAP`，而不是被普通信号打死。**下一步** 用 gdb 在 `catch signal SIGSYS` 处停下，读 `$_siginfo` 定位是哪个 syscall。
2. **看到** `si_code == SYS_SECCOMP` 但进程没死、还能继续跑。**意味着** 有 `SIGSYS` 处理器接管了 `TRAP`，返回值是它伪造的。**下一步** 反编译 handler，重点看它是否改写 `ucontext` 的返回寄存器。
3. **看到** `seccomp-tools dump` 里出现 `trap` 或 `notify` 字样。**意味着** 出题人不是简单封 syscall，而是要你"模拟"它。**下一步** 按返回值分流：TRAP 走同进程 handler，NOTIF 找 supervisor。
4. **看到** `/proc/<pid>/fd` 里有指向 `anon_inode:*seccomp*` 的链接，且该进程同时在等子进程。**意味着** 存在一个用户态通知监听者。**下一步** 确认监听 fd 在父还是子，处理方式完全不同。
5. **看到** 某个 `open` 成功返回了一个 fd，但该 fd 对应的文件内容与路径不符。**意味着** supervisor 用 `ADDFD` 塞了一个替代 fd，这是"假成功"最典型的形态。**下一步** 对返回的 fd 做 `readlinkat` 与 `fstat`，比对真实来源。
6. **看到** 程序对某个 syscall 的返回值信任到不安全（例如把 `getrandom` 结果当密钥）。**意味着** 如果该 syscall 被 `USER_NOTIF` 接管，supervisor 可以返回常量。**下一步** 检查该返回值是否被用于安全决策，是则直接利用"可预测性"。
7. **看到** trace 里 `ioctl(fd, 0xC0502100, ...)` 频繁出现。**意味着** 这是 `SECCOMP_IOCTL_NOTIF_RECV`，说明当前进程就是 supervisor。**下一步** 抓它调用 `SEND` 时填的 `val`/`error`，那就是被模拟 syscall 的"返回值"。
8. **看到** supervisor 进程崩溃后目标进程行为突变（多半是 `ENOSYS`）。**意味着** 监听 fd 被关闭，`USER_NOTIF` 退化为无监听者路径。**下一步** 利用这个窗口在 supervisor 重启前完成操作。
9. **看到** 过滤器安装了却没生效，目标照旧调用被禁 syscall。**意味着** 装 filter 时没 `PR_SET_NO_NEW_PRIVS`，调用直接 `EACCES` 失败但被忽略。**下一步** 检查返回值，别只看有没有报错日志。
10. **看到** `strace` 里出现 `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, ...)`。**意味着** 监听者就是这个进程，且拿到的 fd 可经 `SCM_RIGHTS` 传给别的进程。**下一步** 顺着 fd 传递链找真正的裁决点。

## 核心知识点

这一层的关键是分清两件事：**内核替你做了决定**（TRAP/ERRNO），还是**有人假扮内核**（USER_NOTIF/TRACE）。

### SECCOMP_RET_TRAP 的信号契约

- 内核拒绝执行该 syscall，转而投递 `SIGSYS`；`si_code` 恒为 `SYS_SECCOMP`，`si_errno` 承载过滤器返回值里的 `SECCOMP_RET_DATA`（16 位）。
- `si_call_addr` 指向触发的那条 syscall 指令，`si_syscall` 与 `si_arch` 给出调用号与 ABI；这三个字段是"到底发生了什么"的唯一权威来源。
- 程序计数器已经按"syscall 已执行"推进（x86_64 上越过 2 字节的 `syscall`），所以 handler 若直接 `return` 而不改返回寄存器，会带着一个**架构相关**的残留值继续跑。
- 内核文档明确写了"返回寄存器里是架构相关的值，恢复执行时请自己设成有意义的值"——这就是为什么 `ENOSYS` 不能被内核直接填：那会覆盖掉有用信息。
- `KILL_PROCESS`/`KILL_THREAD` 下即使注册了 `SIGSYS` handler 也会被忽略，父进程看到 `wstatus & 0x7f == SIGSYS`，别把它和 TRAP 混为一谈。
- vsyscall 是特例：`si_call_addr` 指向 vsyscall 入口而非 syscall 指令之后，试图"重放"会再次触发 vsyscall 的安全检查。

### 在信号处理器里恢复执行

- 用 `sigaction` 且必须带 `SA_SIGINFO`，否则拿不到 `siginfo_t`，也就没有 `si_syscall`。
- x86_64 上返回值写在 `ucontext_t.uc_mcontext.gregs[REG_RAX]`；不写就等于把上一条指令的残留当返回值。
- 想让 syscall "看起来成功"，就把 `RAX` 设成伪造的返回值（例如自建对象的 fd 号）；想让它失败，就设成 `-errno`。
- 若需要重放（先改参数再重新执行），必须把 PC 退回到 `si_call_addr`，并确保重放不会再次命中同一条 TRAP 规则——否则无限递归。
- handler 自身用到的 syscall 也在过滤器管辖内，这是最阴的坑：在 handler 里 `write` 日志时若 `write` 也被 TRAP，直接栈溢出式递归。
- `si_arch` 必须校验：同一进程可能通过 `int 0x80` 或 x32 ABI 进入，调用号语义完全不同。

### SECCOMP_RET_USER_NOTIF 的 fd 与响应协议

- 装 filter 时带 `SECCOMP_FILTER_FLAG_NEW_LISTENER`，`seccomp()` 会返回一个监听 fd；该 fd 属于 filter 而非线程，fork 后多个任务的通知都落到同一个 fd 上。
- 通知结构是 `struct seccomp_notif`：`id`（每 filter 唯一）、`pid`、`flags`、`data`（含 `nr`/`arch`/`ip`/`args[6]`）。
- 缓冲区大小**不能凭结构体猜**：必须先 `SECCOMP_GET_NOTIF_SIZES` 拿到内核视角的尺寸，再取"我们编译期结构体"与内核尺寸的较大者分配，否则 `RECV` 直接 `EINVAL`。
- 主循环：`RECV` 取通知 → 决策 → `SEND` 写 `seccomp_notif_resp{id, val, error, flags}`；`error` 非零时目标看到 `-error`，`val` 作为成功返回值。
- `SECCOMP_USER_NOTIF_FLAG_CONTINUE`（5.5+）让内核**真正执行**原 syscall；不带这个标志时，syscall 根本不会发生，一切效果都来自 supervisor。
- `SECCOMP_IOCTL_NOTIF_ADDFD`（5.9+）由 supervisor 打开文件并把 fd 装进目标，`ADDFD_FLAG_SEND`（5.14+）让"注入 fd"与"返回该 fd 号"在同一个原子操作里完成。
- `ID_VALID` 用来在操作前确认通知仍有效，防的是目标被信号打断后 TID 被复用导致的错杀。
- 没有监听者时（fd 已关闭），`USER_NOTIF` 行为退化为返回 `-ENOSYS`，与 `TRACE` 无 tracer 时一致。

### 模拟 syscall 的语义边界

- 这不是安全策略机制，只是"把 syscall 交给用户态处理"的管道；man 页对此有明确警告。
- `CONTINUE` 存在 TOCTOU：supervisor 校验完参数内存后、内核真正执行前，目标线程可以改写那块内存。
- 内核只给寄存器值，不给指针内容；要读目标内存必须走 `ptrace`/`/proc/pid/mem`，而这两条路本身可能被同一套沙箱限制。
- 模拟出的"成功"没有内核状态支撑：`open` 被模拟返回 42，不代表 42 是个真 fd；后续 `read(42)` 会 `EBADF`，除非 supervisor 用 `ADDFD` 真的塞了一个。
- 文件系统、网络、进程状态都不会因模拟而改变，所以"骗过检查"和"真的做成事"是两件事，题目往往利用前者。
- 通知可被信号打断：`RECV` 可能 `EINTR`；带 `RESTART_BEFORE_RECV` 时还可能返回 `ENOENT`（通知被重启撤回），supervisor 应把 `ENOENT` 当"再等一次"而非错误。

### TRAP 与 USER_NOTIF 的选型

- 只有一个进程、要求"就地伪造返回值" → TRAP，零 IPC 开销，但 handler 与业务共享地址空间，容易自伤。
- 需要跨进程裁决、需要注入真实 fd、需要审计日志 → USER_NOTIF，代价是多一个 supervisor 进程与一次上下文切换。
- 需要"改 syscall 号再放行" → TRACE + ptrace，但无 tracer 时退化为 `ENOSYS`。
- 只想"让调用失败得好看点" → `ERRNO`，最轻，且完全在内核里完成。

### 时效性：当前版本窗口与失效分层

- **TRAP**：3.5 起可用，全版本稳定，无失效风险；唯一需要注意的是 `si_call_addr` 在 vsyscall 场景的特殊语义一直没变。
- **USER_NOTIF**：5.0（2019）引入，`CONTINUE` 5.5、`NOTIF_ADDFD` 5.9、`ADDFD_FLAG_SEND` 5.14 逐级补齐；5.0–5.4 的内核上只能"完全模拟"，不能"校验后放行"。
- **2025–2026 的新增**：`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` 让目标在等待期忽略非致命信号；`SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV` 会在通知未被取走前重启 syscall，并使 `RECV` 在无可取通知时返回 `ENOENT`。两者在 7.x 主线可见，6.x LTS 需逐版本确认。
- **当前状态（2026-12）**：stable 7.3.8 带上述两个 flag；longterm 6.18/6.12 大概率不带 `RESTART_BEFORE_RECV`，写跨版本 supervisor 时必须探测 `SECCOMP_GET_ACTION_AVAIL` 之外还要探测 flag 是否被接受（装 filter 时失败即 `EINVAL`）。
- **已失效的写法**：`SECCOMP_RET_TRACE` 靠"没有 tracer 就返回 ENOSYS"来探测沙箱，这个行为从 3.x 至今没变，但很多文章把它当成"可以绕过"——它只是"失败得很安静"。

## 攻击链与解题流程

假设目标 syscall 被拦，你要让它"看起来成功"，或者反过来要利用别人的模拟过程。

### Step 1：确定拦截方式

**目的**：分清是内核拒绝（TRAP/ERRNO/KILL）还是有人代答（USER_NOTIF/TRACE），后续手段完全不同。

**命令**：

```
seccomp-tools dump ./chall | sed -n '1,60p'
gdb -q ./chall -ex 'catch signal SIGSYS' -ex run -ex 'p $_siginfo._sifields._sigsys' -ex bt
ls -l /proc/<pid>/fd | grep -i seccomp
```

**失败分支**：

- gdb 停在 `SIGSYS` 但 `si_code` 不是 `SYS_SECCOMP` → 是目标自己 `kill` 的，与 seccomp 无关。
- 静态链接且 filter 内联 → `seccomp-tools` 读不到，改 `bpftrace -e 'kprobe:__seccomp_filter { printf("%d\n", pid) }'`。
- fd 表里没有 seccomp 相关链接 → 不是 USER_NOTIF，回到 TRAP 分支。

### Step 2：在 handler 侧接管返回值

**目的**：让被 TRAP 的 syscall 返回一个"合理"的值，使后续逻辑继续走下去。

**命令**：

```
(gdb) p $_siginfo._sifields._sigsys.si_syscall
(gdb) p $_siginfo._sifields._sigsys.si_arch
(gdb) p ((ucontext_t*)$rdx)->uc_mcontext.gregs[15]
(gdb) set ((ucontext_t*)$rdx)->uc_mcontext.gregs[15] = 3
```

**失败分支**：

- `si_syscall` 是 -1 → `si_arch` 与预期 ABI 不符（compat/x32），按 `AUDIT_ARCH_*` 重新映射调用号。
- 改完寄存器仍崩溃 → handler 返回后执行流已越过 syscall，参数内存没准备好，需要先构造返回值指向的结构体。
- 进程陷入递归 SIGSYS → handler 内部用了同样被 TRAP 的 syscall，改用 `syscall()` 直发未被过滤的号或内联汇编。

### Step 3：接管通知通道

**目的**：找到监听 fd 并理解响应格式，才能伪造 `SEND` 或截获 `RECV`。

**命令**：

```
python3 triage_unotif.py <pid>
(gdb) call (int)ioctl($fd, 0xC0502100, $buf)
(gdb) call (int)ioctl($fd, 0xC0182102, $resp)
```

**失败分支**：

- `RECV` 返回 `EINVAL` → 缓冲区小于内核视角结构体，先 `SECCOMP_GET_NOTIF_SIZES` 取尺寸。
- `RECV` 返回 `ENOENT` → 带 `RESTART_BEFORE_RECV` 时通知被撤回，重新等待即可。
- `SEND` 返回 `ENOENT` → `id` 已失效（目标被信号打断），需重新 `RECV`。

### Step 4：伪造一次"成功"的 syscall

**目的**：用最小代价让目标拿到可用的 fd 或可信的返回值。

**命令**：

```
(gdb) call (int)ioctl($fd, 0xC0182102, $resp)   # SEND: val=fd, error=0, flags=0
(gdb) call (int)ioctl($fd, 0x40402103, $addfd)  # ADDFD: 注入真实 fd（5.9+）
```

**失败分支**：

- 目标后续 `read` 报 `EBADF` → 只 `SEND` 了假 fd 号，必须用 `ADDFD` 真的注入。
- `ADDFD` 返回 `EINVAL` → 结构体 `size`/`flags` 不合法，或内核早于 5.9。
- 目标行为仍不符 → 检查是否带了 `CONTINUE`，那会让内核真的执行原 syscall 并覆盖你的返回值。

### Step 5：验证语义一致性

**目的**：确认"假成功"没有在后续调用链上暴露，也没有改变真实系统状态。

**命令**：

```
strace -f -e trace=ioctl,seccomp ./chall 2>&1 | grep -E 'NOTIF|ENOENT|ENOSYS'
ls -l /proc/<pid>/fd
```

**失败分支**：

- 出现成对的 `RECV`/`SEND` 但没有 `ADDFD` → 目标拿到的是伪造 fd，后续必然失败。
- supervisor 侧 `RECV` 持续 `EINTR` → 目标在发信号，考虑加 `WAIT_KILLABLE_RECV`。
- 目标进程莫名 `ENOSYS` → 监听 fd 被关闭（supervisor 崩了），或 `TRACE` 找不到 tracer。

## 常见变体与绕过

1. **TRAP 内联模拟**：handler 里直接返回一个自建对象（如 `memfd`)的 fd，完全不进内核。
2. **TRAP 重放**：改参数内存后把 PC 退回 `si_call_addr`，让 syscall 真正执行；注意防递归。
3. **CONTINUE 透明放行**（5.5+）：校验后让内核执行原 syscall，目标几乎无感。
4. **ADDFD 注入**（5.9+）：supervisor 替目标打开文件并塞 fd，是唯一能给出"真 fd"的模拟方式。
5. **ADDFD_FLAG_SEND**（5.14+）：注入与返回合并成一次原子 ioctl，避免中间态被目标观察到。
6. **listener fd 传递**：用 `SCM_RIGHTS` 把监听 fd 交给子进程做 supervisor，父进程专心跑业务。
7. **多过滤器叠加**：优先级是 `KILL > TRAP > ERRNO > USER_NOTIF > TRACE > LOG > ALLOW`，同优先级取最新安装的那个的 `DATA`。
8. **TRACE 改号**：让 ptrace tracer 把调用号改成 `-1`（跳过）或换一个合法号；无 tracer 时退化为 `ENOSYS`。
9. **只改返回值不改行为**：handler 里返回 `-ENOSYS` 假装"内核不支持"，骗过能力探测逻辑。
10. **接管随机源**：用 USER_NOTIF 接管 `getrandom` 返回固定字节，制造可预测的密钥/Canary。
11. **用 `si_errno` 传侧信道**：`SECCOMP_RET_DATA` 会原样进 `si_errno`，可作为内核到 handler 的隐蔽通道。

## 工具与脚本模板

- `seccomp-tools dump`：把 BPF 反编译成可读动作，第一眼就能看出 `trap`/`notify`。
- `gdb` 的 `$_siginfo._sifields._sigsys`：直接读 `si_syscall`/`si_arch`/`si_call_addr`，比打日志快。
- `strace -f -e trace=seccomp,ioctl`：看 filter 安装参数与通知 ioctl 的往返。
- `bpftrace kprobe:__seccomp_filter`：静态二进制也能确认 filter 是否真的装上了。
- `ls -l /proc/<pid>/fd`：监听 fd 的链接目标会暴露 supervisor 身份。
- `/proc/<pid>/status` 的 `Seccomp:` 字段：0 无、1 strict、2 filter，一眼分辨。
- `perf trace -e seccomp`：低开销长期观测，适合复现偶发拦截。
- `sysdig -A -c echo_fds`：把 fd 级读写与进程关联，定位"假 fd"失败点。
- `auditd -a always,exit -F arch=b64 -S seccomp`：留证据链，赛后复盘用。
- `man 2 seccomp_unotify`：ioctl 语义以 man 页为准，尤其是 `CONTINUE` 的 TOCTOU 警告。
- TLPI 的 `seccomp_unotify_openat.c`：一份可读的 ADDFD 完整示例，照着改比自己拼快。

```python
#!/usr/bin/env python3
# triage_unotif.py —— 只读排查：判断目标处在 seccomp 的哪种模式，并给出通知 ioctl 编号
# 用法: python3 triage_unotif.py <pid>；只读 /proc，不发送任何 ioctl。
import ctypes
import os
import sys

# 与内核 uapi 对齐的结构体定义，用来算 ioctl 的 size 字段
class SeccompData(ctypes.Structure):
    _fields_ = [("nr", ctypes.c_int), ("arch", ctypes.c_uint),
                ("ip", ctypes.c_ulonglong), ("args", ctypes.c_ulonglong * 6)]

class SeccompNotif(ctypes.Structure):
    _fields_ = [("id", ctypes.c_ulonglong), ("pid", ctypes.c_uint),
                ("flags", ctypes.c_uint), ("data", SeccompData)]

class SeccompNotifResp(ctypes.Structure):
    _fields_ = [("id", ctypes.c_ulonglong), ("val", ctypes.c_longlong),
                ("error", ctypes.c_int), ("flags", ctypes.c_uint)]

def ioc(dir_, type_, nr, size):
    # dir: 1=写 2=读 3=读写；seccomp 的 magic 字符是 '!'
    return (dir_ << 30) | (size << 16) | (ord(type_) << 8) | nr

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fp:
            return fp.read()
    except OSError as exc:
        return f"<unreadable: {exc}>"

def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("usage: triage_unotif.py <pid>")
        return 2
    pid = sys.argv[1]

    # 1) Seccomp 字段是判断"有没有装 filter"的唯一直接证据
    for line in read_text(f"/proc/{pid}/status").splitlines():
        if line.startswith(("Seccomp", "NoNewPrivs", "SigQ")):
            print(f"[status] {line.strip()}")

    # 2) 监听 fd 是 anon_inode；名字里通常带 seccomp，不同版本可能省略
    for name in sorted(os.listdir(f"/proc/{pid}/fd"), key=int):
        try:
            target = os.readlink(f"/proc/{pid}/fd/{name}")
        except OSError:
            continue
        if "seccomp" in target or "anon_inode" in target:
            print(f"[fd] {name} -> {target}")

    # 3) 当前正在执行的 syscall 与参数，用于确认卡在哪一次调用上
    cur = read_text(f"/proc/{pid}/syscall").strip()
    print(f"[syscall] {cur}")

    # 4) ioctl 编号必须按本地结构体尺寸现场算，别抄网上的十进制常量
    print(f"[ioc] RECV     = 0x{ioc(3, '!', 0, ctypes.sizeof(SeccompNotif)):08X}"
          f"  (struct seccomp_notif = {ctypes.sizeof(SeccompNotif)}B)")
    print(f"[ioc] SEND     = 0x{ioc(3, '!', 2, ctypes.sizeof(SeccompNotifResp)):08X}"
          f"  (struct seccomp_notif_resp = {ctypes.sizeof(SeccompNotifResp)}B)")
    print(f"[ioc] ID_VALID = 0x{ioc(1, '!', 1, 8):08X}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| handler 里改了 `RAX` 但进程仍然崩溃 | 改的是错误副本，`ucontext_t` 指针取自错误的参数位 | gdb 打印 `uc_mcontext.gregs` 前后值对比，确认改在真正恢复的那份上下文上 |
| `si_syscall` 恒为 -1 | `si_arch` 与预期 ABI 不符（compat/x32） | 同时打印 `si_arch`，按 `AUDIT_ARCH_*` 重映射调用号 |
| 进程反复收到 SIGSYS 直至栈溢出 | handler 内部调用的 syscall 同样被 TRAP | `strace` 看 handler 期间的调用序列，把日志/内存操作改成直发未过滤的 syscall |
| `RECV` 返回 `EINVAL` | 缓冲区按编译期结构体分配，小于内核视角尺寸 | 先 `SECCOMP_GET_NOTIF_SIZES`，取内核尺寸与本地尺寸的较大者 |
| `RECV` 返回 `ENOENT` | 带 `RESTART_BEFORE_RECV` 时通知被撤回 | 把 `ENOENT` 当"再等一次"，不要当致命错误 |
| `SEND` 返回 `ENOENT` | 通知 `id` 已失效（目标被信号打断后 TID 复用） | 用 `ID_VALID` 先探测，失效则重新 `RECV` |
| 目标拿到 fd 后 `read` 报 `EBADF` | 只 `SEND` 了伪造的 fd 号，没有 `ADDFD` 注入真实 fd | `ls -l /proc/pid/fd` 确认该号是否存在且可读 |
| 带 `CONTINUE` 后返回值被覆盖 | 内核真的执行了 syscall，返回值为真实结果 | 去掉 `CONTINUE` 重测，或改为 `ADDFD_FLAG_SEND` 原子注入 |
| 装 filter 时返回 `EACCES` | 缺 `PR_SET_NO_NEW_PRIVS` 且无 `CAP_SYS_ADMIN` | 检查 `NoNewPrivs` 字段与 capability 集合 |
| supervisor 崩溃后目标行为变成 `ENOSYS` | 监听 fd 关闭，`USER_NOTIF` 退化为无监听者 | 让 supervisor 主动 `exit` 复现，确认目标错误码 |

## 进阶方向

- filter 本身的构造、多层叠加与绕过手段属于 `knowledge/pwn-seccomp-orw.md` 的范围，本文只处理"信号与通知"。
- 若被拦截的是文件系统调用，`CONTINUE` 与 `ADDFD` 的选择会直接影响 `openat2` 的 `RESOLVE_*` 语义，见 `knowledge/pwn-openat2-splice.md`。
- 模拟 `memfd_secret` 时要注意该 fd 的 `read` 恒为 `EINVAL`，伪造成功会立刻暴露，见 `knowledge/pwn-memfd-secret-shm.md`。
- `TRACE` 路线实质是 ptrace 编程，与调试器注入同源，可与 eBPF 侧观测结合，见 `knowledge/misc-linux-ebpf-evasion.md`。
- 通知监听 fd 的跨进程传递与 fd 生命周期管理，是"沙箱逃逸"类题目的常见突破口。

## 参考来源

1. 内核 seccomp 文档，`RET_TRAP` 的 `si_call_addr`/`si_syscall`/`si_arch` 语义与 `USER_NOTIF` 协议总览：<https://kernel.org/doc/html/latest/userspace-api/seccomp_filter.html>（访问于 2026-12-14）
2. seccomp_unotify(2) 手册页，ioctl 列表、`CONTINUE` 的 TOCTOU 警告与"不是安全机制"的定性：<https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html>（访问于 2026-12-14）
3. seccomp(2) 手册页，`NEW_LISTENER` 装载方式与各返回码优先级：<https://kernel.org/doc/man-pages/online/pages/man2/seccomp.2.html>（访问于 2026-12-14）
4. `kernel/seccomp.c` 中 `seccomp_init_siginfo()` 的实现，`si_code`/`si_errno`/`si_arch` 的赋值来源：<https://android.googlesource.com/kernel/common/+/35556bed836f/kernel/seccomp.c>（访问于 2026-12-14）
5. TLPI 的 `seccomp_unotify_openat.c` 示例，`NOTIF_ADDFD` 的完整可运行用法：<https://man7.org/tlpi/code/online/dist/seccomp/seccomp_unotify_openat.c.html>（访问于 2026-12-14）
6. 2026 年关于通知监听者生命周期的分析，含 supervisor 崩溃与语义一致性边界：<https://danielcosenza.com/posts/lx-seccomp-user-notification-supervisor-boundaries>（访问于 2026-12-14）
7. 系统调用拦截的实践总结，对比 `ptrace`/seccomp notify 的可靠性与代价：<https://blog.mggross.com/intercepting-syscalls>（访问于 2026-12-14）
8. 内核版本窗口的现场依据（stable 7.3.8 / longterm 6.18.67 等）：<https://origin.kernel.org/finger_banner>（访问于 2026-12-14）
