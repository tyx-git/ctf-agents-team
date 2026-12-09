---
title: CTF Pwn - 部分覆盖与 ASLR 爆破
categories: ["pwn"]
topics:
  - 部分覆盖
  - ASLR 暴力破解
  - fork server
  - 单字节覆写
signals:
  - 程序存在 fork 或 xinetd 托管，可反复连接
  - 溢出长度只够覆盖 1–2 字节返回地址
  - 题目给出 libc.so.6 但未泄露地址
  - PIE 开启但可泄露栈上指针
load_when: 溢出长度受限且 ASLR 熵可爆破时加载本文
---

# CTF Pwn - 部分覆盖与 ASLR 爆破

> **适用版本**：glibc 2.27–2.39，Linux x86-64
> **最后更新**：2026-12-08
> **覆盖**：partial overwrite、1/1.5/2 字节覆写、fork server 熵复用、单包爆破
> **参考**：见文末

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

溢出长度受限不等于不可利用。Linux x86-64 上 ASLR 的随机化粒度是**页**（0x1000），任何一次 `mmap`/`brk`/栈映射的基址低 12 位恒为 `0`；某个函数或返回地址的低 12 位就等于它在该段内的页偏移，是编译期常量。因此只要溢出能碰到返回地址的最低 1–2 个字节，就足以把它"拨"到**同一页**内的另一个位置，完全不需要泄露。当目标与原地址还落在同一 64KB 段内时，只有 bit 12–15 是随机的，命中率 1/16；再叠加 fork server 让布局在父进程 `fork()` 后固定，十几次连接几乎必然命中。这就是本类题的核心杠杆：把 2^28 量级的猜测降到 2^4。

判定顺序建议固定为：**(1)** 有没有任何泄露原语；**(2)** 溢出到返回地址还差几字节可写；**(3)** 目标进程是 exec 出来的还是 fork 出来的；**(4)** 目标低字节与原始值是否同段。

| 题目特征 | 推断 |
| --- | --- |
| 连接前 `ps aux` 就能看到目标进程常驻，端口由它自己 `accept` | 真 fork server，布局只定型一次，可直接爆破 |
| `socat ... fork exec:./chall` 托管 | 每次连接都 `exec`，ASLR 重新摇，2 字节爆破不可行，只能打 1 字节 |
| 溢出偏移到 saved RIP 只剩 1 字节 | 只需改低 8 bit，确定性利用，无需爆破 |
| `checksec` 显示 PIE enabled 但题面没有任何 `printf("%p")` | 考虑 partial overwrite 打同页 gadget 或返回 `main` |
| 题目附 libc.so.6 却没有输出函数泄露 | 目标可能是 `_IO_2_1_stdout_`、`tls_dtor_list`、`__libc_start_main` 返回链 |
| `read(0, buf, 0x10)` 长度被硬编码卡死 | 单包 payload，注意 `shutdown(SHUT_WR)` 让对端 `read` 返回 |
| `vmmap` 中栈/libc/PIE 基址末三位恒为 `000` | 页对齐成立，低 12 位可控，符合局部覆写前提 |
| 同一泄露点连两次，地址低 16 位相同、高位不同 | 页内偏移稳定，同段爆破 1/16 成立 |
| 程序里有 `while(1){ accept(); fork(); }` 且 handler 不 `exec` | 熵复用，可放心 `while True` 爆破 |
| 目标函数与当前返回地址相距超过 0x10000 | 2 字节不够，必须找泄露或换落点 |

> 结论：能不能打，取决于"子进程是 `exec` 出来的还是 `fork` 出来的"，以及"目标是否落在同一 64KB 段内"。其余都是细节。

## 核心知识点

### ASLR 的熵只落在页对齐以上的位

内核在建立新映射时按页取随机偏移。x86-64 上 PIE/libc 的 load bias 由 `arch_mmap_rnd()` 产生，默认 `mmap_rnd_bits = 28`（页为单位，即约 1TB 的候选范围）；栈顶由 `randomize_stack_top()` 用 `STACK_RND_MASK`（22 bit）随机化后再按页对齐；heap 由 `brk` 在随机化后的基址上生长。这些常数随内核版本与发行版配置浮动，**做题时一律以 `vmmap` 实测为准**，不要背数字。

不变量只有一条：**页内偏移（bit 0–11）永远不变**。所以：

- `main` 的地址 `0x55d3a1b2c4a0`，下一页内的任意位置只会改 `0x4a0` 这一段；
- libc 里 `system` 与 `__libc_start_main` 的低 12 位由 libc 版本固定，换成 `libc.so.6` 后必须重算；
- 栈上 saved RIP 的低 12 位由调用链深度决定，通常稳定，但栈迁移/`alloca`/变长数组会改变它。

一句话：**ASLR 不动低 12 位，爆破只针对它上面的那几位。**

### 部分覆盖的最小可行字节数

| 覆写宽度 | 实际控制的位 | 被随机化的位 | 命中概率 | 典型场景 |
| --- | --- | --- | --- | --- |
| 1 字节 | bit 0–7 | 无 | 1/1 | 同 0x100 段内改返回地址、改 GOT 最低字节 |
| 1.5 字节 | bit 0–11（page offset） | 无（理论） | 1/1（理论） | 目标与原值同页，需精确落到页内偏移 |
| 2 字节 | bit 0–15 | bit 12–15 | 1/16 | 同 64KB 段内换函数或 gadget，fork server 下主力 |
| 3 字节 | bit 0–23 | bit 12–23 | 1/4096 | 实际不可爆破，必须配合泄露 |
| 6 字节 | 全地址 | bit 12–47 | ~2^28 | 不存在，说明溢出根本没受限 |

需要强调 **1.5 字节是控制粒度，不是传输粒度**：字节是网络上最小的写入单位，你不可能只写 4 bit。所以真实落地的只有两种：

1. **只写 1 字节**，目标恰好与原始返回地址在同一 0x100 范围内（最常见，零爆破成本）；
2. **写满 2 字节**，但语义上只依赖低 12 位的页内偏移，此时第 2 字节的高 4 位（bit 12–15）被覆盖成随机值，必须按 1/16 爆破。

所谓"1.5 字节覆写不需要爆破"的题解，通常是因为原始返回地址与目标地址的 bit 12–15 恰好相同（同一个 16 字节小块），写 2 字节时这 4 位本来就没变。判定方法：把 `target & 0xf000 == orig & 0xf000` 算一遍，相等则无需爆破。

### fork server 让熵只摇一次

ASLR 发生在 `execve` 装载 ELF 的时刻。此后父进程调用 `fork()`，子进程通过 COW 完整继承父进程的页表，**所有映射基址、栈顶、libc 加载地址完全一致**。所以：

- **真 fork server**：二进制自己 `listen` + `accept`，每来一个连接 `fork()` 一个子进程处理，父进程常驻。熵只摇一次，爆破成立。判断特征：连接之前 `ps aux | grep chall` 已经能看到进程；`vmmap` 多次连接基址不变。
- **`socat TCP-LISTEN:1337,reuseaddr,fork EXEC:./chall`**：`socat` 先 `fork`，子进程再 `execve` 目标，`execve` 会重新随机化。每次连接布局都不同，2 字节爆破彻底失效。
- **xinetd / inetd**：传统实现是"来连接 → `fork` → `dup2` → `exec`"，同样每次重摇。除非题目的 service 配置写成常驻，否则不要假设熵固定。
- **`pwninit` 生成的 `run` 脚本**：默认模板常用 `socat ... fork EXEC:...`，本地测试时会"看起来可以爆破"却永远打不中，因为本地和远程行为不一致。

一个不用泄露的判定技巧：写一个只覆写 1 字节、目标必中的 payload（例如把返回地址拨回 `main` 开头），连 20 次。若每次都稳定回到 `main`，说明低 12 位可控；再写 2 字节版本，若命中率约 1/16，说明段内熵为 4 bit 且 fork 有效；若始终 0 命中且偶发 SIGSEGV，基本可以判定是 `exec` 型托管。

### 可被部分覆盖的高价值目标

- **栈上 saved RIP**：拨到同页的 `leave; ret`、`main` 开头、或一段 `pop rdi; ret`（若恰好同页）。这是最经典也最稳的落点。
- **`_IO_2_1_stdout_` 的 vtable 低字节**：glibc 2.27–2.39 的 FSOP 常把 vtable 指针低字节从 `_IO_file_jumps` 拨到 `_IO_str_jumps`（两者常在同一页），配合 `_flags` 与 `_IO_write_base` 做 house of apple。
- **`tls_dtor_list`**：glibc 2.35+ 在 `exit` 时遍历 `tls_dtor_list` 调用 `__call_tls_dtors`，覆写其低字节可把控制流导到同页的 `system` 或 gadget。
- **Partial RELRO 下已解析的 GOT 项**：把 `printf@got` 的低字节拨到同页另一个 PLT/GOT 槽，或拨到 `one_gadget` 所在页（需同页）。
- **`__libc_start_main` 的返回链**：`main` 返回后回到 `__libc_start_main+243`，其低字节在同版本 libc 中固定，可拨到 `__libc_csu_init` 附近制造二次调用。
- **`environ` 泄露后的栈指针**：拿到栈地址后，用 1 字节把 `saved RIP` 改到同一页的 `system` 调用点（需要该页有可用 gadget）。

### 页内偏移从哪来：三种可信来源

部分覆盖最容易翻车的地方不是爆破，而是**算错低字节**。可信度从高到低：

1. **本地同版 libc + 同 loader 实测**：`patchelf` 后 `vmmap` + `p/x &main`，取 `& 0xfff`。最可靠，但要求远程 libc 与 loader 版本一致。
2. **libc 数据库反查**：拿到 `puts`/`read`/`write` 的泄露偏移后，用 libc-database 定位版本，再算目标符号的 `& 0xffff`。前提是泄露真的拿到了。
3. **静态反汇编推算**：没有 libc 时，从 `_start` / `__libc_start_main` 的调用约定反推返回地址。误差大，只能用来排除候选，不能直接当答案。

反面教材：直接抄 writeup 里的 `0x1a40`。glibc 小版本之间 `system`、`_IO_file_jumps`、`tls_dtor_list` 的页内偏移都可能变动，抄来的常数有一半概率错页。

### 一个常被忽略的前提：目标地址必须"可执行且可落脚"

把低字节改到某个位置，要求三件事同时成立：

- **该地址在映射内**：目标必须落在已有的 `r-xp` 段，不能落到未映射区；
- **该地址是指令边界**：x86 变长指令下，落到指令中间可能被解释成完全不同的指令流（这也是 partial overwrite 的"意外福利"，某些题靠它歪打正着）；
- **该地址上下文可用**：例如拨到 `main` 的中间位置时，栈帧预期与当前不符，可能立刻崩。

所以选题顺序应是：**同页的 `main` 开头 > 同页的函数入口 > 同页的 gadget > 同页的指令中间**。前两者稳定，后两者靠运气。

## 攻击链与解题流程

### Step 1：确认是否 fork server

> **目的**：判断熵是否固定，决定能不能爆破
> **命令**：连接前先 `ps aux | grep -i chall`；`nc` 连两次分别触发一次泄露；`objdump -d ./chall | grep -A5 "<accept>"` 看 `accept` 后是否 `call fork`
> **失败分支**：若连接前看不到常驻进程，或两次泄露的高位不同且低 16 位也不同 → 判定为 `exec` 型托管，放弃 2 字节爆破，退回 1 字节确定性打法或寻找新泄露

### Step 2：量出溢出偏移与可写字节数

> **目的**：确定"还能写几个字节"
> **命令**：`cyclic 200` + `gdb` 看崩溃时 `rsp` 上的 `cyclic` 偏移；`checksec --file=./chall`；反编译确认 `read`/`gets` 的长度参数与 `buf` 大小
> **失败分支**：若只能覆盖到 saved RBP 而碰不到 saved RIP，改打 `leave; ret` 的栈迁移，或寻找局部变量里的函数指针；若 canary 横在中间，先解决 canary 泄露

### Step 3：选定落点并计算目标低字节

> **目的**：把"想跳哪"翻译成"改哪个字节"
> **命令**：`vmmap` 拿到当前段基址与目标符号地址；`p/x &main`、`p/x $rip`；手算 `target & 0xff` 与 `target & 0xffff`
> **失败分支**：若目标与原始返回地址的 bit 12–15 不同，准备 1/16 爆破；若 bit 16 以上也不同，说明跨了 64KB 段，2 字节不够，必须换落点或找泄露

### Step 4：编写单包爆破循环

> **目的**：把 1/16 的概率变成确定性
> **命令**：`for i in range(64): try: p = remote(HOST, PORT) ...`，命中判据用"收到 shell 提示"或"能执行 `echo PWNED`"，不要靠 `recv` 超时猜
> **失败分支**：若 64 次全失败，先怀疑 payload 截断（`p64(x)[:2]` 忘了切片）、`send` 后没 `shutdown`、或本地/远程 libc 不一致

### Step 5：命中后升级利用

> **目的**：从"控制 RIP"走到"拿到 flag"
> **命令**：命中后立刻在同一连接里发第二阶段 payload；若只有一次输入机会，则把 `system("/bin/sh")` 或 ORW ROP 链预先拼进同一包
> **失败分支**：若命中后立刻断开，说明只拿到一次跳转、栈不可控，改打 `one_gadget` 或 `setcontext` 类迁移；若 `system` 参数不可控，退化为 `execve` ROP 或 SROP

### Step 6：稳定性收敛与远程对齐

> **目的**：让脚本在远程也稳定复现
> **命令**：固定 `libc.so.6`、用 `patchelf` 对齐本地 loader；爆破时加 `timeout`、限制并发、每次 `close()`；失败重连前 `sleep(0.05)` 避免 fd 耗尽
> **失败分支**：若本地必中远程不中，检查远程是否 `exec` 型托管、libc 版本是否一致、`ASLR` 是否被宿主机关闭（`/proc/sys/kernel/randomize_va_space`）

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 1 字节回 `main` | 溢出只到 saved RIP 最低字节 | `payload = b'A'*off + b'\x??'`，`??` 取 `main & 0xff` | 零爆破，最稳，先试这个 |
| 2 字节拨同段 gadget | 目标与原地址同 64KB 段 | 写满 2 字节，`while True` 重连，1/16 | fork server 下主力打法 |
| 1.5 字节同页 | 目标与原地址 bit 12–15 相同 | 其实等价于 2 字节写满，只是 4 位天然不变 | 先算 `& 0xf000` 再决定是否爆破 |
| 拨 `_IO_2_1_stdout_` vtable | 有任意写/堆溢出且能改 stdout 结构 | 低字节从 `_IO_file_jumps` 改到 `_IO_str_jumps` | glibc 2.27–2.39 均可用，注意版本偏移 |
| `tls_dtor_list` 低字节 | glibc 2.35+，能写到 TLS 附近 | 覆写 dtor 指针低字节指向同页 `system` | `exit` 触发，不需要栈可控 |
| `environ` 泄露 + 1 字节改栈 | 有格式化字符串或任意读 | 读 `environ` 得栈地址，把返回地址低字节拨到同页 `system` 调用点 | 需要该页存在可用 gadget |
| PIE 下 `pop rbp` 栈迁移 | 溢出只够改 RBP 低字节 | `leave; ret` 链把 `rsp` 迁到可控区 | 目标区需可写且地址低字节可控 |
| 跨段 2 字节失败改 3 字节 | 目标超出 64KB | 放弃爆破，改用 `partial overwrite + ret2csu` 分步 | 3 字节命中率 1/4096，实战不可行 |
| `exec` 型托管下打 1 字节 | socat/xinetd 每次重摇 | 只改低 8 位，靠"同页"而非"同段" | 命中率 1/1，但落点范围只有 0x100 |
| 单包爆破（one-shot） | `read` 只允许一次输入 | 每次连接只发一包，命中即 shell，未命中直接断 | 不能依赖"失败后重试同一连接" |
| 多字节分批覆写 | 一次只能写 1 字节，但可多次触发 | 每轮只改 1 字节，分 2–3 轮把地址拼到目标 | 需要程序能重复回到同一溢出点 |

### 爆破预算怎么估

动手前先算一遍成本，避免"已知 1/4096 还硬爆"：

| 覆盖宽度 | 命中率 | 期望连接数 | 单连接 ~50ms 时 | 是否值得 |
| --- | --- | --- | --- | --- |
| 1 字节 | 1 | 1 | <0.1s | 必做 |
| 2 字节（同段） | 1/16 | 16 | ~1s | 必做 |
| 2 字节（跨段） | ≈1/256 | 256 | ~13s | 可接受，注意超时 |
| 3 字节 | 1/4096 | 4096 | ~3.5min | 边缘，先找泄露 |
| 完整 6 字节 | ~1/2^28 | — | — | 不可行 |

经验阈值：**期望时间超过 60 秒就该停下来找泄露**。CTF 环境常有连接速率限制（每题每秒 5–20 次），实际耗时会比纸面估算高一个量级。反过来，如果一次命中就够，把 `while True` 写成"最多 20 次"能避免脚本在错误 payload 上死循环。

另一个常被忽略的成本是**日志**：爆破循环里每轮都 `log.info` 会把终端刷爆并拖慢速度。正确做法是 `context.log_level='error'`，只在命中时打一行。

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| pwntools | 4.11+ | 连接管理、`p64/u64`、`ELF`/`ROP` 解析、爆破循环 |
| gdb + pwndbg 或 gef | 2024 以后 | `vmmap` 看映射、`telescope` 看栈、确认页对齐 |
| one_gadget | 1.10+ | 从 libc 里找满足约束的 `execve("/bin/sh")` 偏移 |
| ROPgadget | 7.x | 找 `pop rdi; ret`、`leave; ret` 等同页 gadget |
| patchelf | 0.18+ | 给二进制换 `--set-interpreter` 与 `--replace-needed`，对齐远程 libc |
| qemu-user | 8.x | 非 x86 架构题目的本地复现（arm/mips 的 partial overwrite 同理） |
| checksec | pwntools 内置 | 快速确认 PIE / RELRO / canary / NX |

### 模板 1：fork server 下的 2 字节爆破骨架

```python
#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF('./chall', checksec=False)
context.log_level = 'error'          # 爆破时关掉噪音，命中后再开

HOST, PORT = '127.0.0.1', 1337
OFFSET     = 0x48                    # 到 saved RIP 的偏移，Step 2 量出来
TARGET_LO  = 0x1a40                  # 目标页内地址，来自 vmmap + 符号
PROB       = 1.0 / 16                # 2 字节覆写：bit12-15 随机

def attempt() -> bool:
    try:
        p = remote(HOST, PORT, timeout=2)
        payload  = b'A' * OFFSET
        payload += p16(TARGET_LO)    # 写满 2 字节，高 4 bit 交给运气
        p.send(payload)
        p.shutdown('send')           # 关键：让对端 read 返回，别干等
        p.sendline(b'echo PWNED; id')
        data = p.recvuntil(b'PWNED', timeout=2)
        p.close()
        return b'PWNED' in data
    except (EOFError, PwnlibException, TimeoutError):
        try:
            p.close()
        except Exception:
            pass
        return False

for i in range(1, 129):              # 1/16 期望 16 次，给 8 倍余量
    if attempt():
        log.success(f'hit after {i} attempts (p={PROB:.4f})')
        break
    if i % 16 == 0:
        log.info(f'{i} attempts, still unlucky')
else:
    log.failure('no hit: 检查是否 exec 型托管 / payload 是否被截断')
```

> 注意：`p16()` 会写满 2 字节并覆盖 bit 12–15；若已确认目标与原值同段且只需 1 字节，把 `p16` 换成 `p8` 并把循环次数设为 1。

### 模板 2：在 gdb 里确认低 12 位不变

```gdb
set pagination off
set confirm off

# 1) 先看一眼整体布局：gef/pwndbg 都提供 vmmap
b *main
run
vmmap
p/x &main

# 2) 连续启动 3 次，打印 &main 的低 12 位
python
import gdb
for i in range(3):
    gdb.execute('run', to_string=True)
    addr = int(gdb.parse_and_eval('(unsigned long)&main'))
    print('[*] &main = 0x%x  page_off = 0x%03x  page = 0x%x'
          % (addr, addr & 0xfff, addr & ~0xfff))
    gdb.execute('kill', to_string=True)
end

# 3) 若是 fork server，切到子进程观察布局是否与父进程一致
set follow-fork-mode child
set detach-on-fork on
```

> 输出里 `page_off` 三次相同、`page` 三次不同，就证明"低 12 位是常量、上面才随机"。若二进制是 `exec` 型托管，`page_off` 同样不变——所以这个测试只能证明页对齐，**不能**证明熵复用，熵复用仍需 Step 1 的进程常驻判据。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| `p64(target)[:2]` 忘了截断 | payload 长度超出可用空间，覆盖到 canary 或直接崩溃 | `len(payload)` 打印出来与 `OFFSET + 2` 对拍 |
| `send` 后没 `shutdown` | 对端 `read` 等不满长度，卡住不返回，脚本超时 | `p.shutdown('send')` 或用 `sendline` 触发换行 |
| 爆破时不关 socket | 几百次后 `Too many open files`，后续全失败 | `finally: p.close()`；`ulimit -n` 检查 |
| canary 被误覆盖 | 100% `__stack_chk_fail`，没有一次命中 | 先确认 `OFFSET` 只到 saved RIP，不含 canary 之后 |
| 把 1 字节写成 `p64(...)` 的尾部 | 覆写了 8 字节，栈全乱 | 用 `p8`/`p16`，不要手工切字符串 |
| ARM Thumb 习惯带 `+1` | x86-64 上跳转地址多 1，落到指令中间 | x86-64 不加 1；确认 `file` 输出是 `x86-64` |
| 本地 libc 与远程不同 | 本地必中，远程 0 命中 | `patchelf` 换 libc 后重算 `TARGET_LO` |
| 误把 `exec` 型当 fork server | 爆破几百次全失败，日志里地址每次都变 | 连接前 `ps` 看不到常驻进程就要怀疑 |
| 目标跨 64KB 段 | 2 字节写满后 100% SIGSEGV | 手算 `target>>16 == orig>>16`，不等就别浪费爆破 |
| `printf` 泄露被截断 | `%p` 只打 12 位，误以为地址只有 48 位 | `recvline` 收完整，检查是否含 `0x` 前缀 |

## 进阶方向

- **把爆破做成"单连接多次尝试"**：少数题目在 `fork` 前就 `accept` 并循环读，一个连接内可以覆盖多次返回地址，把 1/16 的等待压到一次 TCP 握手。
- **研究 `_IO_str_jumps` 与 `_IO_wfile_jumps` 的页内关系**：glibc 2.35+ 把大批 vtable 放在同一页，1 字节覆写即可完成 FSOP，比重写整条链稳定得多。
- **关注 `tls_dtor_list` 与 `__call_tls_dtors`**：2.35 之后 `exit` 路径的新攻击面，低字节覆写的命中条件比 `_IO_2_1_stdout_` 更宽松。
- **量化熵**：写脚本统计同一泄露点在 N 次连接中的 bit 12–15 分布，用卡方检验确认是否真随机，能提前排除"题目人为固定基址"的陷阱。
- **QEMU / 非 x86 场景**：arm、mips 的页大小可能是 0x4000 甚至 0x10000，低 12 位不变的前提不成立，必须按实际 `getpagesize()` 重新计算粒度。
- **内核态对照**：`arch/x86/mm/mmap.c` 里 `mmap_rnd_bits`、`mmap_rnd_compat_bits` 的取值决定了用户态可爆的位数，理解它能把"1/16 还是 1/4096"算在动手之前。

## 参考来源

1. [CTF Wiki - ASLR 与栈溢出](https://ctf-wiki.org/pwn/linux/user-mode/mitigation/aslr/) — 访问于 2026-12-08
2. [pwntools 官方文档](https://docs.pwntools.com/en/stable/) — 访问于 2026-12-08
3. [how2heap - glibc 利用技术合集](https://github.com/shellphish/how2heap) — 访问于 2026-12-08
4. [one_gadget - 一键定位 execve("/bin/sh")](https://github.com/david942j/one_gadget) — 访问于 2026-12-08
5. [ROPgadget - gadget 搜索工具](https://github.com/JonathanSalwan/ROPgadget) — 访问于 2026-12-08
6. [pwndbg - GDB 增强插件](https://github.com/pwndbg/pwndbg) — 访问于 2026-12-08
7. [Linux 源码 arch/x86/mm/mmap.c（mmap_rnd_bits）](https://elixir.bootlin.com/linux/latest/source/arch/x86/mm/mmap.c) — 访问于 2026-12-08
8. [pwninit - 题目环境初始化工具](https://github.com/io12/pwninit) — 访问于 2026-12-08
