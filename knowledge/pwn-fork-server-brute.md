---
title: "CTF Pwn - fork 型服务的爆破与状态复用"
categories: ["pwn"]
topics:
  - "fork 的地址空间与 canary 继承判据"
  - "canary 逐字节爆破与成功判定"
  - "低熵地址爆破与 partial overwrite"
  - "进程池/线程池/exec 模型的差异"
  - "pwntools 多连接爆破框架"
signals:
  - "二进制内部出现 for(;;){ fork(); accept(); } 形式的循环"
  - "两次连接的泄露地址完全相同，但返回的 pid 不同"
  - "checksec 显示 Canary found + PIE enabled，且程序没有任何输出型泄露"
  - "错误串 '*** stack smashing detected ***' 会出现在客户端收到的数据里"
  - "启动脚本为 'socat TCP-LISTEN:9999,reuseaddr,fork EXEC:./pwn'"
  - "程序只有一次 read，之后没有任何输出就退出"
  - "32 位 ELF + 默认 ASLR，栈地址高 8–12 位随连接变化"
load_when: "目标是常驻服务、能反复连接，且需要靠反复尝试 canary/地址才能打通时加载本文"
---

# CTF Pwn - fork 型服务的爆破与状态复用

> **适用版本**：glibc 2.23–2.41、Linux 4.x–6.x 的 fork/execve 语义；`mmap_rnd_bits` 默认 28（x86_64）/8（i386）
> **最后更新**：2026-12-13
> **覆盖**：fork 继承判据、canary 逐字节爆破、地址爆破与 partial overwrite、成功判定与噪声、多连接框架
> **参考**：fork(2)/execve(2)/clone(2)、Linux 内核 sysctl 文档、pwntools remote 文档、pthreads(7)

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

### 判读信号

- `strace -f` 里 `fork()` 之后子进程**没有** `execve` → 真正的 fork server，地址空间与 canary 全部继承，可复用。
- `socat ... EXEC:./pwn` 或 `xinetd` 的 `server = ./pwn` → fork 之后紧跟 exec，ASLR 重新随机化，爆破无效。
- 连续三次连接泄露出同一个指针 → 复用成立，一次泄露即可服务所有尝试。
- 同一指针在 N 个值之间轮换 → 多 worker（`SO_REUSEPORT`/多进程）各自 ASLR，成功率约 1/N。
- canary 爆破时第 0 字节永远失败 → 不是偏移问题，而是低位本来就是 `\x00`，应先写 `\x00` 再往后猜。
- 第 k 字节的所有 256 种猜测都失败 → 前面已知字节错了一位，或输入被换行/截断改写。
- 客户端能看到 `stack smashing detected` → stderr 被 dup 到 socket，可直接当 oracle。
- 客户端只看到 EOF 且没有任何字节 → oracle 缺失，需要换判定方式（连接状态/时序/协议回显）。
- checksec 全开且无任何输出 → 典型"爆破 canary + partial overwrite"题型。
- 32 位二进制 + 默认 ASLR → 栈/mmap 熵只有 8–12 位，可整段爆破。

### 决策分叉

- 看到子进程无 execve → 先做一次泄露，把 base/canary 固化，再开始爆破。
- 看到子进程有 execve → 不要爆破地址，改找信息泄露或 partial overwrite。
- 看到 canary → 逐字节 7 轮（64 位），每轮最多 256 次连接。
- 看到 "stack smashing detected" → 以此消息的有无作为该字节的判定。
- 看到完全无输出 → 用"能否收到第二次提示符/连接何时断开"做判定。
- 看到 PIE 且无泄露 → 先算 saved RIP 的低 2 字节，做 partial overwrite。
- 看到地址在多个值间轮换 → 收集每个 worker 的泄露，按池化策略分别爆破。

### 补测清单（命中即止）

1. `for i in 1 2 3; do nc -q1 127.0.0.1 9999; done` 对比 banner 与泄露。
2. `strace -f -e trace=clone,fork,vfork,execve ./srv` 看子进程有没有 execve。
3. `cat /proc/sys/kernel/randomize_va_space` 确认全局 ASLR 状态（2 为默认全随机）。
4. `ps -eLf | grep pwn` 看进程数/线程数，判断进程池还是线程池。
5. `nm ./pwn | grep -E 'fork|clone|accept|pthread_create'` 确认服务模型。
6. `gdb -p <父pid> -ex 'p/x $fs_base' -ex 'x/gx $fs_base+0x28'` 直接读 canary（仅本地）。

## 核心知识点

### fork 继承的到底是什么

- ASLR 在 `execve` → `load_elf_binary` 中完成：PIE/libc 基址由 `arch_pick_mmap_layout` 与 `ELF_ET_DYN_BASE` 决定，栈顶由 `randomize_stack_top` 决定；`fork` 只复制 `mm_struct`，这些值全部原样继承。
- 因此 fork server 的所有子进程共享：libc/ld 基址、PIE 基址、heap 基址（COW 复制后虚拟地址相同）、栈地址、以及 `AT_RANDOM` 派生出来的 canary。
- canary 在 `__libc_start_main` 的 `security_init()` 中从 `AT_RANDOM` 取 8 字节写入 `__stack_chk_guard`，并强制最低字节为 `\x00`；fork 继承父进程 TLS 页，所以子进程 canary 恒等。
- 但 fork 之后如果子进程自己 `execve`，新的 `AT_RANDOM` 与新的映射布局会把上面所有值重新随机化，这才是"看起来是 fork 但不能爆破"的根因。
- `clone(CLONE_VM)` 创建线程时地址空间共享，libc 基址天然恒定；每个线程的栈由 `mmap` 单独分配，地址随分配顺序变化，不要假设线程栈恒定。
- 子进程的堆虽然是 COW 副本，但虚拟地址不变；如果一个子进程把堆写坏，不会影响父进程与其它子进程。
- 父进程在 `fork` 前 `malloc` 出来的数据（如 flag 读入缓冲区）会被子进程继承，这经常是"无需泄露直接读内存"的题眼。
- 判据必须来自实测：同一二进制在不同启动方式下的行为完全不同，先跑三次连接对比再下结论。
- 例外：`vfork` 与 `posix_spawn` 走的是 exec 路径，不继承地址空间。
- 例外：`seccomp`/`personality(ADDR_NO_RANDOMIZE)` 可以在运行时关掉某一进程的随机化，此时普通 PIE 也可爆破。

| 服务模型 | 启动方式 | 地址空间 | canary | 可爆破性 |
|---|---|---|---|---|
| 进程内 fork | 二进制自己 `fork()`，不 exec | 全部继承 | 继承 | 完全可复用 |
| socat/xinetd | `fork` 后 `execve` | 重新随机化 | 重新生成 | 不可复用 |
| 线程池 | `pthread_create`/`clone` | 共享 | 进程级 | 地址可复用，栈需实测 |
| 多 worker | `SO_REUSEPORT` + 多进程 | 每个 worker 独立 | 每个 worker 独立 | 需按 worker 池化 |

### canary 逐字节爆破

- 64 位 canary 8 字节，最低字节固定 `\x00`，实际只需猜 7 字节，最坏 7×256 = 1792 次连接。
- 偏移 = `canary 地址 - 输入缓冲区地址`；先用 `cyclic` 定位到覆盖 canary 的第一个字节，不能靠猜。
- 每一轮发送 `b'A'*offset + known + guess`，其中 `known` 是已确认的前缀（含开头的 `\x00`）。
- 判定 oracle 的三种形态：程序继续输出（最好）、连接保持到下一次 read（次好）、进程立刻 abort（需要区分 RST 与 FIN）。
- `__stack_chk_fail` 会调用 `__fortify_fail` → `__libc_message` → `abort()`，最终 SIGABRT；若 stderr 被 dup 到 socket，客户端能读到 `*** stack smashing detected ***`。
- 若程序在 canary 正确后直接 `return` 退出，成功与失败都是关闭连接，此时必须自己制造差异：把返回地址覆盖成会 `write`/`puts` 的 gadget，成功时能收到额外字节。
- 网络抖动会伪装成失败：每个字节至少成功一次即锁定，失败重试 2–3 次，不要因为一次 EOF 就换字节。
- 爆破期间不要用 `recvuntil` 等长 banner，改成 `recvuntil(b'> ')` 这类短同步点，把单次耗时压到 RTT 量级。
- 服务端如果有 `alarm(1)` 之类的超时，单次连接必须在该时间内完成一次交互，不要把多个字节合并到一次连接里试。
- 32 位 canary 只有 4 字节（低字节 `\x00`），3×256 次即可；但 32 位往往同时需要爆地址，注意两类爆破的 oracle 不能混用。

```python
def try_canary(offset, known, guess, host, port):
    p = remote(host, port, timeout=0.5)
    p.recvuntil(b'> ')                       # 同步到菜单
    p.send(b'A' * offset + known + bytes([guess]))
    try:
        p.recv(timeout=0.3)                  # 有数据 = 通过了 canary
        return True
    except EOFError:
        return False
    finally:
        p.close()
```

### 地址爆破与 partial overwrite

- x86_64 下 PIE/libc 基址熵约 28 位（`mmap_rnd_bits=28`），直接爆破不可行；i386 下通常只有 8 位，可以整段爆破。
- partial overwrite 只覆盖返回地址的低 1–2 字节：基址页对齐保证低 12 位恒定，fork 又保证同一个二进制每次的低 12 位一样。
- 只覆盖低 8 位时目标必须与原返回地址在同一个 0x100 页内；跨 0x100 就要覆盖 2 字节，跨 0x1000 页则需要额外猜 4 位（16 分之一）。
- 计算方式：`orig = base + ret_off`（ret_off 来自 `objdump`/`nm` 的返回地址偏移），`target = base + gadget_off`，只把 `orig` 的低 2 字节替换成 `target` 的低 2 字节。
- 覆盖进去的字节里如果含 `\x00`，`strcpy`/`gets` 会截断；必须确认题目用的是 `read`/`recv` 这类按长度读的接口。
- 4 位未知时用 16 次连接遍历 nibble，每次换一个高半字节；因为 fork 保证其余位不变，这是确定性枚举而不是碰运气。
- 若无泄露又必须拿完整基址，优先找 partial 到"再读一次"的路径：把返回地址改回 `main` 或读函数入口，利用同一进程内的第二次交互继续构造。
- 泄露优先：一次 `write(1, addr, 8)` 的泄露能省掉全部地址爆破，fork 模型下这份泄露对所有连接有效。
- 32 位栈地址爆破时把返回地址写成"重复 N 次"的滑动覆盖，命中任意一个即可；注意 `\x00` 结尾会截断，通常只能爆到 `0xffffd???` 这种非零高位。
- 地址爆破的 oracle 与 canary 爆破不同：成功通常表现为拿到 shell 或读到 flag，失败是崩溃，务必用 `echo PWNED` 这种可验证的回显确认。

```python
from pwn import *
elf = ELF('./pwn')
ret_off  = 0x11a9                       # 溢出点返回地址在二进制内的偏移（objdump 取）
gadget   = 0x1278                       # 想要跳到的 gadget 偏移
payload  = flat({ 0x40: b'\x00' * 8,                 # canary 占位（已爆破则填真值）
                  0x48: p16(gadget & 0xffff) })      # 只改低 2 字节
```

### 成功判定与噪声抑制

- socket 层区分：子进程 `abort()` 通常触发 RST（`ConnectionResetError`），正常 `exit` 是 FIN（`EOFError`）；但 socat 可能在中间层把两者都变成 FIN，必须实测。
- 最可靠的判定是"让成功路径产生独有输出"：覆盖返回地址到 `puts("ok")`、或者成功后再 `read` 一次并回显。
- 时间差只能作为辅助：崩溃通常在毫秒级返回，成功路径可能等待下一次输入而超时，两者的耗时分布不同。
- 每次尝试都要 `p.close()`，否则大量 TIME_WAIT/CLOSE_WAIT 会耗尽本地端口或服务端 fd。
- 把 `context.log_level` 设为 `error`，避免 pwntools 的调试输出把爆破日志淹没。
- 单个字节锁定后再进入下一字节；不要并行爆同一字节的不同猜测，会把"哪次成功"搞混。
- 并发只用于不同字节之间的预取（不推荐）或不同 worker 的分池爆破；并发过高会触发服务端 `accept` 队列溢出或限流。
- 记录每次尝试的耗时与结果，出现连续异常（全部 EOF、全部超时）时先停手检查服务端是否还活着。

### 进程池、线程池与 socket 复用

- 进程内 fork 模型：父进程只负责 `accept`，子进程处理请求后 `exit`；子进程崩溃不影响父进程，因此爆破可以无限重试。
- 线程池模型：`pthread_create` 每连接一线程，地址空间共享，但任一线程触发 `abort()`/SIGSEGV 默认会杀死整个进程，爆破中途服务可能整体消失。
- 线程池的栈是每线程独立 `mmap`，不一定恒定；如果题目把返回地址写在栈上，partial overwrite 之前先泄露一次栈地址。
- 父进程如果对 `SIGCHLD` 处理不当，会积累僵尸进程；长时间爆破时注意 `ps` 里的 `Z` 状态。
- 服务端 `SO_REUSEADDR` 只影响它自己 bind；客户端每次新建连接不需要设置，但高频短连接会留下 TIME_WAIT，必要时设置 `SO_LINGER` 让关闭更快。
- 多 worker（`SO_REUSEPORT`）时，内核把连接哈希到不同进程，每个进程的 ASLR 不同；泄露会在 N 个值之间跳变，必须按 worker 分池。
- 判断 worker 数量的方法：连续采 20 次泄露，统计不同地址的个数；如果恰好命中某个 worker，后续尝试也可能被哈希到别的 worker，成功率上限是 1/N。
- 对策：把每个泄露到的 base 都写成候选，爆破时对每个候选各试一次（相当于对地址也做一轮枚举），成本乘以 N 但确定成功。

## 攻击链与解题流程

### Step 1 判定服务模型与可复用性

**目的**：确认"反复连接是否共享地址空间"，这决定后面所有爆破是否有意义。
**命令**：`strace -f -e trace=clone,fork,vfork,execve ./srv`；再 `for i in 1 2 3; do python3 -c "from pwn import *;p=remote('127.0.0.1',9999);print(p.recvline())"; done`。
**失败分支**：子进程出现 `execve` → 放弃状态复用，转向信息泄露或 partial overwrite；泄露在多个值间跳 → 按 worker 分池。

### Step 2 定位溢出偏移与 canary 位置

**目的**：得到 `buf → canary` 与 `canary → saved RIP` 两段距离，后续 payload 全部依赖这两个数。
**命令**：`pwn cyclic 0x100` 发送后看崩溃地址；`gdb -ex 'b *main+0x??' -ex run`，`p/x $rsp`、`x/20gx $rsp`，`p/x $fs_base` 后 `x/gx $fs_base+0x28` 读 canary。
**失败分支**：gdb 跟不到子进程时用 `set follow-fork-mode child`；仍不行就用"二分长度 + 观察崩溃与否"手工定位。

### Step 3 逐字节爆破 canary

**目的**：在没有任何泄露的前提下拿到 8 字节 canary（低字节已知为 `\x00`）。
**命令**：`python3 brute.py --offset 0x48 --host 127.0.0.1 --port 9999`，内部按上文 `try_canary` 循环并打印进度。
**失败分支**：某字节全 256 次失败 → 回 Step 2 复核偏移；oracle 全无差异 → 改成"成功时跳转到 `puts` 的回显"作为判定。

### Step 4 取基址：泄露或 partial overwrite

**目的**：得到 PIE/libc 基址，或者在不需基址的前提下把控制流改到目标 gadget。
**命令**：有泄露时 `p.recvuntil(b'0x')` 取址后 `base = leak - elf.symbols['main']`；无泄露时按 Step 2 的返回地址偏移算低 2 字节，`flat({off: p16(target & 0xffff)})`。
**失败分支**：目标与返回地址不同页且 4 位未知 → 遍历 16 个 nibble；目标含 `\x00` 且输入用 `strcpy` → 换 gadget 或先 `read` 到 BSS。

### Step 5 复用 canary 打 ROP 并验证

**目的**：把 canary、基址、gadget 组装成最终链，拿到 shell 或 flag。
**命令**：`payload = b'A'*off + canary + b'B'*8 + ret + p64(pop_rdi) + p64(binsh) + p64(system)`；成功后发 `echo PWNED` 并 `p.recvrepeat(1)` 验证。
**失败分支**：`system` 崩在 `movaps` → 链首加一个 `ret`；seccomp 拦 execve → 换 ORW；one_gadget 不满足约束 → 退回 `system` 或 `execve` 系统调用。

## 常见变体与绕过

- **进程内 fork（真复用）**：`fork()` 后不 exec；判据是 `strace` 子进程无 `execve`，且三次连接泄露一致。
- **socat/xinetd 伪 fork**：fork 后 exec，地址重新随机化；判据是每次连接泄露都不同。
- **多 worker（SO_REUSEPORT）**：N 个进程各自 ASLR；判据是泄露在 N 个值之间轮换，成功率约 1/N。
- **线程池**：地址共享但崩溃杀全进程；判据是 `ps -eLf` 的线程数随连接增长。
- **32 位全爆破**：栈/mmap 熵 8–12 位；判据是泄露地址只有高 2 字节变化，低 12 位恒定。
- **partial overwrite（跨页 nibble）**：只改低 2 字节，4 位未知；判据是 1/16 的成功率且失败必定崩在同一地址。
- **无输出 oracle**：只能靠 RST/FIN 或时序；判据是成功与失败在 `recv` 异常类型上有稳定差异。
- **`__stack_chk_fail` 被改写**：二进制把失败路径改成 `exit(0)`；判据是错误输入不再产生 SIGABRT，需要换 oracle。
- **子进程共享父进程数据**：flag 在 fork 前读入堆；判据是 `fork` 前的 `malloc` 与 flag 字符串出现在同一进程映像里。
- **`personality(ADDR_NO_RANDOMIZE)`**：二进制自己关随机化；判据是同一连接多次启动地址恒定，可直接固定地址打。

## 工具与脚本模板

- `socat TCP-LISTEN:9999,reuseaddr,fork EXEC:./pwn,stderr`：复现"fork+exec"型服务（注意它会重新随机化）。
- `nc -v 127.0.0.1 9999`：手工连一次看 banner 与交互节奏。
- `strace -f -e trace=clone,fork,vfork,execve ./srv`：一眼区分真 fork 与 fork+exec。
- `cat /proc/sys/kernel/randomize_va_space`：确认 ASLR 全局开关（0/1/2）。
- `setarch $(uname -m) -R ./pwn`：本地关闭 ASLR，用于验证偏移。
- `pwn checksec ./pwn`：确认 canary/PIE/NX/RELRO 组合。
- `gdb -ex 'set follow-fork-mode child' -ex 'set detach-on-fork off' ./srv`：跟子进程调试。
- `gdb -p <pid> -ex 'x/gx $fs_base+0x28'`：直接读运行中进程的 canary（本地）。
- `ps -eLf | grep pwn`：看进程/线程数量，判断服务模型。
- `ss -ltnp | grep 9999`：确认监听者与 backlog。
- `tcpdump -i lo -nn 'port 9999'`：看 RST 与 FIN，辅助设计 oracle。
- `taskset -c 0 ./srv`：把服务绑单核，降低调度带来的时序噪声。
- `pwnlib.tubes.remote.remote(host, port, timeout=0.3)`：爆破用的连接原语。
- `python3 -c "from pwn import *;print(remote('127.0.0.1',9999).recvline())"`：最小连通性测试。

```python
#!/usr/bin/env python3
# pip install pwntools；对 in-process fork 服务逐字节爆 canary
from pwn import *
context.log_level = 'error'

HOST, PORT, OFFSET = '127.0.0.1', 9999, 0x48

def alive(guess_blob):
    """发送到 canary 为止的 payload，返回 True 表示没触发 stack_chk_fail。"""
    try:
        p = remote(HOST, PORT, timeout=0.4)
        p.recvuntil(b'> ')
        p.send(b'A' * OFFSET + guess_blob)
        data = p.recv(timeout=0.25)
        p.close()
        return bool(data)          # 需要按题目替换成真实 oracle
    except (EOFError, PwnlibException):
        return False

canary = b'\x00'
for i in range(1, 8):
    for b in range(256):
        if alive(canary + bytes([b])):
            canary += bytes([b])
            print(f'[+] byte {i} = {b:#04x} -> {canary.hex()}')
            break
    else:
        raise SystemExit(f'[-] byte {i} 全部失败，检查 OFFSET 或 oracle')
print('[+] canary =', canary.hex())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 每次连接泄露都不同 | 服务端 fork 后 execve | 放弃爆破，改泄露/partial overwrite |
| canary 第 0 字节就失败 | 忘了低位固定 `\x00` | payload 从 `b'\x00'` 开始拼 |
| 某字节 256 次全失败 | 偏移错 1 字节或输入被 `\n` 截断 | 用 `send` 而不是 `sendline`，复核 gdb 偏移 |
| 成功与失败都收到 EOF | oracle 无区分能力 | 覆盖返回地址到会输出的 gadget，制造差异 |
| 爆破中途服务消失 | 线程池模型下 abort 杀死整个进程 | 降并发、加重启检查、改打非崩溃路径 |
| 成功率只有 1/N | 多 worker 各自 ASLR | 收集地址池，逐个候选尝试 |
| partial overwrite 总是崩在同一地址 | 低 2 字节算错或跨了 0x1000 页 | 用 `objdump` 复核偏移，遍历 16 个 nibble |
| 脚本跑几百次后卡死 | 未 `close`，本地端口/fd 耗尽 | 每次 `try/finally` 关闭连接 |
| 爆破极慢 | `recvuntil` 等长 banner + 大 timeout | 用短同步点，timeout 压到 0.2–0.3s |

- 验证：三次连接的泄露地址完全一致，才算"状态可复用"成立。
- 验证：`strace` 中子进程没有 `execve`，才算真 fork server。
- 验证：爆出的 canary 在 gdb 里 `x/gx $fs_base+0x28` 完全一致，才算字节顺序与偏移都对。
- 验证：成功尝试必须能收到独有回显（如 `PWNED`），仅凭"没崩"不算成功。
- 验证：最终 ROP 在同一 canary/基址下连续成功两次，才算摆脱偶发因素。

## 进阶方向

- 用 `perf trace` 或 eBPF 统计 `fork`/`execve` 次数，精确刻画服务模型与每连接开销。
- 测量 RTT 分布并做自适应 timeout：把 timeout 设为 P99 的 1.5 倍，兼顾速度与误判。
- 研究 `clone` 的 `CLONE_VM`/`CLONE_THREAD` 标志与线程栈分配顺序，解释线程池下栈地址为何漂移。
- 在本地用 `ptrace` 附加父进程直接读 canary，比较"真爆破"与"直接读"的耗时差，验证爆破脚本的正确性。
- 构造基于 `SO_LINGER` 的 RST oracle：强行让失败路径发 RST、成功路径走 FIN，从而在无输出场景下也能判定。
- 研究 `personality(ADDR_NO_RANDOMIZE)` 与 `setarch -R` 在容器内的可用性，评估"关随机化后固定地址打"的可行性。
- 对多 worker 场景建模：把 worker 选择看成带噪声的哈希，估算需要多少次尝试才能覆盖全部 worker。

## 参考来源

- pwntools `remote` tube 文档（timeout/关闭语义）：https://docs.pwntools.com/en/stable/tubes/remote.html （访问于 2026-12-13）
- fork(2) 手册（地址空间复制语义）：https://man7.org/linux/man-pages/man2/fork.2.html （访问于 2026-12-13）
- execve(2) 手册（exec 后重新布局）：https://man7.org/linux/man-pages/man2/execve.2.html （访问于 2026-12-13）
- clone(2) 手册（CLONE_VM/CLONE_THREAD）：https://man7.org/linux/man-pages/man2/clone.2.html （访问于 2026-12-13）
- pthreads(7) 手册（线程与栈）：https://man7.org/linux/man-pages/man7/pthreads.7.html （访问于 2026-12-13）
- Linux 内核 sysctl 文档（`kernel.randomize_va_space` 等）：https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html （访问于 2026-12-13）
- socket(7) 手册（SO_REUSEADDR/SO_REUSEPORT/SO_LINGER）：https://man7.org/linux/man-pages/man7/socket.7.html （访问于 2026-12-13）
- pwntools 项目仓库：https://github.com/Gallopsled/pwntools （访问于 2026-12-13）
- pthread_create(3) 手册（栈大小与属性）：https://man7.org/linux/man-pages/man3/pthread_create.3.html （访问于 2026-12-13）
