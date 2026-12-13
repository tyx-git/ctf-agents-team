---
title: "CTF Pwn - one_gadget 约束与可用性判断"
categories: ["pwn"]
topics:
  - "one_gadget 的生成原理与 execve 调用点"
  - "constraints 三类语义与栈/寄存器判读"
  - "逐条验证脚本与 gdb 快照"
  - "栈迁移、setcontext 与 magic gadget 配合"
  - "glibc 版本差异与偏移重算"
  - "失败原因排查与替代路线"
signals:
  - "one_gadget libc.so.6 输出形如 0xe6c7e execve(\"/bin/sh\", r15, r12) 加若干 constraints 行"
  - "ROP 已能控制 rip，但 system 缺 /bin/sh 参数或栈不可控，libc 内 execve 调用点更省 gadget"
  - "gdb 里 r15/r12/rdx 在跳转前已为 0（info registers 可读）"
  - "rsp+0x40 起的 8 字节为 0（x/4gx $rsp+0x30 全零），命中栈约束型 gadget"
  - "libc 版本串命中 GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9.x) 或 2.27-3ubuntu1.x"
  - "checksec 显示 PIE: true、NX: true，且目标 libc 的 build-id 与本地不一致"
  - "gadget 触发后 SIGSEGV 落在 execve 内部而非 ret 指令，说明参数不可读而非地址错误"
  - "同一 payload 在本地拿到 shell、远程 EOF，说明约束依赖环境变量/栈偏移"
load_when: "已有任意地址写或 ROP 控制流、需要判断 one_gadget 约束能否满足或为何失败时加载本文"
---

# CTF Pwn - one_gadget 约束与可用性判断

> **适用版本**：glibc 2.23–2.41（x86-64 为主，aarch64 有对应支持）；one_gadget 0.10+；偏移随发行版构建变化，必须用目标 libc 重新生成
> **最后更新**：2026-12-13
> **覆盖**：execve gadget 来源、constraints 三类语义、寄存器/栈快照验证、栈迁移与 setcontext 配合、版本偏移表、失败排查与替代方案
> **参考**：one_gadget 仓库、libc-database、glibc 源码 `sysdeps/posix/system.c`、execve(2)、setcontext(3)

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

### 判读：看到 X 说明 Y

- **看到 `one_gadget` 输出 `execve("/bin/sh", r15, r12)`**：说明 gadget 直接跳到 `__execve` 调用点，`r15` 被当作 argv、`r12` 被当作 envp，寄存器内容由调用者残留决定。
- **看到约束是 `[rsp+0x40] == NULL`**：说明 argv 指向栈上 `rsp+0x40`，该处首元素必须为 NULL（空数组才合法），本质是"栈槽是否干净"的问题。
- **看到约束是 `r12 == NULL`**：说明 envp 直接取寄存器，`r12` 清零即可满足，属于最容易达成的一类。
- **看到约束是 `[rbp-0x70] == NULL`**：说明 argv 由 `rbp` 相对寻址，栈迁移后要重新保证 `rbp` 指向可控帧。
- **看到 `execve("/bin/sh", rsi, rdx)`**：说明两个参数全是寄存器，ROP 能 `pop rsi; pop rdx; ret` 就基本必成，优先选这条。
- **看到 gadget 偏移落在 `do_system` 附近（2.31 约 0xe6c7e）**：说明它借用了 `do_system` 里 `__execve("/bin/sh", argv, __environ)` 的现场，跳过了参数构造。
- **看到 gadget 触发后进程收到 SIGSEGV 而非 SIGILL**：说明控制流已进入 libc，崩在解引用 argv 时，问题在参数不在地址。
- **看到本地成功远程失败**：说明约束依赖栈布局（`rsp+0x40`）或环境变量长度，远程栈帧不同。
- **看到 `libc.so.6` 里 `strings` 有 `GNU C Library` 版本串**：说明可以按版本查偏移；没有版本串就只能按 build-id 反查。

### 决策：看到 X → 下一步

- 看到约束全是寄存器型 → 下一步：在 ROP 链里加 `pop r12; pop r15; ret` 清零，再跳 gadget，成功率高且不依赖栈。
- 看到约束是 `[rsp+0x40] == NULL` → 下一步：先 `x/8gx $rsp+0x30` 看该槽，若被 argv/envp 占用就做栈迁移把 rsp 落到自己写的零区。
- 看到 gadget 在 `do_system` 内 → 下一步：确认 `__environ` 指针可读（`p __environ`），否则 execve 的 envp 会 EFAULT。
- 看到 seccomp 禁 `execve` → 下一步：放弃 one_gadget，改 ORW（open/read/write）ROP。
- 看到远程 build-id 与本地不同 → 下一步：用 libc-database 拉同 build-id 的 libc，重新跑 `one_gadget`，不要平移偏移。
- 看到栈可写且可控 → 下一步：优先"栈迁移 + 预留零槽"而不是硬凑原约束，稳定性最高。
- 看到 2.27/2.23 → 下一步：优先试 `[rsp+0x40]`/`[rsp+0x30]` 这几条，它们对栈的要求只是"某槽为 0"，在 `main` 刚返回时经常天然满足。
- 看到 2.34+ 且 hook 已移除 → 下一步：one_gadget 只能通过 `_IO` FSOP 或 `setcontext` 间接调用，先解决"怎么跳到 gadget"。

### 补测清单（按序执行，命中即止）

1. `one_gadget libc.so.6`：拿到全部候选与约束，先记 offset 与约束原文。
2. `readelf -n libc.so.6 | grep -A2 'Build ID'`：确认 build-id，远程不一致就换 libc。
3. `ROPgadget --binary libc.so.6 --only 'pop|ret' | grep -E 'pop r12|pop r15|pop rdx'`：确认能否清零约束寄存器。
4. gdb `b *($base+offset)` + `x/8gx $rsp+0x30`：确认栈槽是否天然为 0。
5. `p __environ`、`x/gx __environ`：确认 envp 可读，避免 EFAULT。
6. `seccomp-tools dump ./chal`：确认 `execve` 没被过滤，否则整条路线作废。

## 核心知识点

### 生成原理：execve 调用点从哪来

- one_gadget 在 libc 里找"最终会执行 `execve` 且 `rdi` 已指向 `/bin/sh` 的指令序列"，把入口地址作为 gadget。
- 最常见的来源是 `do_system()`：`system()` 内部用 `__execve("/bin/sh", argv, __environ)` 执行命令，编译后留下完整的调用现场。
- gadget 并不是新函数，而是**跳进 `do_system` 中间**：跳过构造 argv 的指令，直接落在 `execve` 调用前，于是 `rsi`/`rdx` 取调用者残留值。
- 另一类来源是 `posix_spawn`/`__spawni` 路径里的 `execve` 调用点，参数同样来自寄存器或栈槽。
- 因为入口在函数中间，gadget 不建立新栈帧，`rsp` 保持调用者状态，所以约束里大量出现 `rsp+0xNN`。
- 工具对从入口到 `execve` 的路径做符号执行，凡是"被当作指针使用但没有确定来源"的值都变成约束。
- 偏移是相对 libc 基址的 `st_value`，PIE/ASLR 下必须加 `libc_base`；同一版本不同发行版构建，偏移不同。
- gadget 依赖 `do_system` 的存在；静态链接或 musl 上通常没有可直接用的等价物。
- 工具会同时给出"约束更少"的候选（`-l 1` 之类），但约束少不代表可用，仍要按现场判断。

```text
$ one_gadget ./libc-2.23.so
0x45216 execve("/bin/sh", rsp+0x30, environ)
constraints:
  rax == NULL

0x4526a execve("/bin/sh", rsp+0x30, environ)
constraints:
  [rsp+0x30] == NULL
```

| 来源 | 典型偏移区间 | 参数来源 | 备注 |
|---|---|---|---|
| `do_system` | 2.23 0x452xx / 2.27 0x4f2xx / 2.31 0xe6cxx | 栈槽 + 寄存器 | 最常见，约束多为栈 |
| `posix_spawn` | 各版本不同 | 寄存器 | 约束偏多，成功率一般 |
| `setcontext` 间接 | 0x58xxx（2.31） | 全寄存器 | 不是 one_gadget，但常配合使用 |

### constraints 三类语义

- **寄存器为 NULL**：如 `r12 == NULL`，表示 envp 传空，`execve` 接受 `envp == NULL`。
- **寄存器指向的内存首元素为 NULL**：如 `[r15] == NULL`，表示 argv 是空数组 `{NULL}`；`execve` 允许空 argv。
- **栈槽为 NULL**：如 `[rsp+0x40] == NULL`，等价于"argv 指针 = rsp+0x40，且该处为 0"。
- **rbp 相对槽**：如 `[rbp-0x70] == NULL`，栈迁移后 `rbp` 变了，这个槽可能已经不在可控区。
- 约束的本质：`execve` 要求 argv 是"以 NULL 结尾的指针数组"，空数组合法，垃圾指针非法（EFAULT）。
- 满足手段一：ROP 里用 `pop` 把寄存器清零，最简单，前提是能找到 `pop rXX; ret`。
- 满足手段二：栈迁移到自己的 buffer，在 `rsp+0xNN` 处预先写 0，再跳 gadget。
- 满足手段三：`setcontext+61` 一次性恢复 `rsp/rip/r12–r15/rbx/rbp`，把约束变成"填 fake ucontext"。
- 注意：约束只描述"能否正确进入 execve"，不保证 shell 一定起来；seccomp、stdio 关闭都会让 shell 立刻退出。
- 约束判定可以完全离线做，不需要真跑 exploit：在跳转点 dump 寄存器与内存即可。

| gadget 形态 | 约束例子 | 达成难度 | 达成手段 |
|---|---|---|---|
| 全寄存器 | `r12 == NULL`、`r15 == NULL` | 低 | `pop` 清零 |
| 寄存器解引用 | `[r15] == NULL` | 中 | 让 r15 指向可控零区 |
| 栈槽 | `[rsp+0x40] == NULL` | 中 | 栈迁移/预留零槽 |
| rbp 相对 | `[rbp-0x70] == NULL` | 高 | 伪造 rbp 帧 |

```gdb
# 在 gadget 入口 dump 现场，逐条核对约束
set pagination off
p/x $r15
p/x $r12
p/x $rdx
p/x $rsi
x/4gx $rsp+0x30
x/gx $r15
```

### 版本差异与偏移表

- 2.23：`0x45216`（`rax == NULL`）、`0x4526a`（`[rsp+0x30] == NULL`）、`0xf02a4`（`[rsp+0x50] == NULL`）、`0xf1147`（`[rsp+0x70] == NULL`），四条都是经典入口。
- 2.27：常见 `0x4f2a5`（`[rsp+0x40] == NULL`）与 `0x10a2fc`（`[rsp+0x70] == NULL`），Ubuntu 18.04 的 libc 上高频出现。
- 2.31：`0xe6c7e`（r15/r12）、`0xe6c81`（r15/rdx）、`0xe6c84`（rsi/rdx），三条都是寄存器型，最适合 ROP 清零后直接跳。
- 2.32/2.33：偏移随构建漂移，`do_system` 结构未变，重新生成即可。
- 2.34+：hooks 移除，但 gadget 本身仍在；问题从"写 hook"变成"找到能跳到 gadget 的调用链"。
- 2.35：`do_system` 编译结果变化，gadget 数量与约束都变，不能沿用 2.31 的 `0xe6c7e`。
- aarch64 上 one_gadget 同样可用，但寄存器是 `x0–x7`，约束表达与 x86-64 不同。
- 静态链接（static PIE）里 libc 被合并，偏移要减加载基址重新算，且 `do_system` 可能被裁剪。
- 表内偏移只作"版本指纹"参考，真正利用必须用目标 libc 重新生成。

| libc 版本 | 常见 gadget | 约束 | 备注 |
|---|---|---|---|
| 2.23 | 0x45216 | `rax == NULL` | 只需 `rax` 清零 |
| 2.23 | 0x4526a | `[rsp+0x30] == NULL` | 栈槽型 |
| 2.27 | 0x4f2a5 | `[rsp+0x40] == NULL` | Ubuntu 18.04 常见 |
| 2.31 | 0xe6c7e | `r15`/`r12` 为 NULL | 最优，`pop` 即可 |
| 2.31 | 0xe6c84 | `rsi`/`rdx` 为 NULL | 次优 |
| 2.35 | 需重新生成 | 多见 `rbp` 相对 | 别照抄 2.31 |

### 栈迁移与 setcontext 配合

- 栈迁移的目的：把 `rsp` 落到一块自己写的、指定偏移处为 0 的内存，从而满足 `[rsp+0xNN] == NULL`。
- 常用入口：`leave; ret`（`rsp=rbp; pop rbp; ret`）或 `pop rsp; ret`，前者要求 `rbp` 可控。
- 迁移目标选可写且地址已知的区域：堆上的 buffer（需 leak）、`.bss`（无 PIE 时固定）、或 `mmap` 出来的页。
- 迁移后要保证 `rsp` 16 字节对齐，否则 gadget 内的 `movaps` 类指令会崩（与 one_gadget 无关但与 ROP 常一起出现）。
- 在 fake stack 的 `+0x30/+0x40/+0x50/+0x70` 处统一填 0，等于同时满足所有栈槽型 gadget，切 gadget 不用重写 payload。
- `setcontext+61`（2.29+，2.31 常用）：从 `rdi` 指向的 fake ucontext 恢复 `rsp`、`rip` 与 `r12–r15`，一步满足所有寄存器约束。
- 组合方式：`__free_hook`（≤2.33）或 `_IO` 调用链把控制流导到 `setcontext+61`，`rdi` 指向堆上的 fake ucontext，里面 `rip = gadget`。
- 2.34+ 没有 hook 时，用 FSOP 的 `_IO_wfile_jumps` 把 `rdi` 控制住，再接 `setcontext`。
- `magic gadget`：从同一 libc 里找 `add rsp, 0xNN; ret`，把 `rsp` 平移过脏槽后再跳目标 gadget，常用于"只差一个槽"的情况。

```python
# 栈迁移：把 rsp 落到堆上的 fake stack，并在约束槽预置 0
fake = b'A' * 0x30 + p64(0)          # rsp+0x30 = 0
fake = fake.ljust(0x70, b'B') + p64(0)  # rsp+0x70 = 0
payload = flat(
    b'A' * 0x48,
    pop_rbp_ret, heap_addr,          # 让 rbp = fake stack 基址
    leave_ret,                       # rsp -> fake stack
    libc.address + 0xe6c7e,          # 迁移后直接跳 gadget
)
```

### 失败原因与判定顺序

- 先判地址：gadget 偏移是否加了 `libc_base`、是否用了错版本的 libc；崩在 `ret` 上说明 rip 就没写对。
- 再判约束：在 gadget 入口断点看寄存器与栈槽，逐条对约束；`[rsp+0x40] != 0` 是最常见失败。
- 再判可读性：argv/envp 指向未映射页时 `execve` 返回 EFAULT，进程可能不崩但也没 shell。
- 再判环境：`execve` 成功但 stdin 是管道且对端已关，shell 立即退出；用 `sendline('id')` 而不是只等回显。
- 再判 seccomp：`seccomp-tools dump` 看 `execve` 是否被拒；被拒时 `execve` 返回 EPERM，程序继续跑。
- 再判截断：payload 经 `strcpy`/`gets` 写入时，gadget 地址里的 `\x0a`/`\x00` 会截断，改用 `read` 或换 gadget。
- 最后判稳定性：fork 型服务每次连接都是新进程，ASLR 与栈布局可能不同，需要重试或改用寄存器型 gadget。

## 攻击链与解题流程

### Step 1：确定 libc 与候选列表

**目的**：把"用哪个 libc、有哪些 gadget、各自约束"钉死，避免拿错偏移。
**命令**：`one_gadget ./libc.so.6`；`readelf -n ./libc.so.6 | grep 'Build ID'`；`strings -a ./libc.so.6 | grep 'GNU C Library'`。
**失败分支**：没有 libc 文件 → 先泄一个 libc 地址，用 libc-database 的 `./find` 按低 12 位反查；版本串被裁剪 → 按 build-id 查，仍无则用 `one_gadget` 对候选 libc 批量比对偏移。

### Step 2：找控制流入口与可写目标

**目的**：确定怎么把 rip 送到 gadget（hook、返回地址、FSOP），以及是否能清零约束寄存器。
**命令**：`ROPgadget --binary ./libc.so.6 --only 'pop|ret' | grep -E 'pop r12|pop r15|pop rdx|pop rsi'`；`readelf -sW ./libc.so.6 | grep -E '__free_hook|_IO_list_all|setcontext'`。
**失败分支**：找不到 `pop r12` → 改用寄存器型里只需 `rsi/rdx` 的那条，或用 `setcontext` 一次恢复全部；2.34+ 无 hook → 转 FSOP 路径。

### Step 3：离线验证约束

**目的**：在真正打远程前，确认跳转瞬间每条约束都成立，避免盲试。
**命令**：本地起进程，gdb `b *($base+offset)`，`info registers r12 r15 rdx rsi rsp`、`x/4gx $rsp+0x30`、`x/gx $r15`。
**失败分支**：栈槽非 0 → 先做栈迁移；寄存器非 0 → 在链里加 `pop`；`r15` 指向不可读页 → 改为把 `r15` 清零（空 argv 合法）。

### Step 4：构造完整利用并本地跑通

**目的**：把"控制流 + 约束 + 参数"合成一个稳定 payload。
**命令**：pwntools 脚本逐条尝试候选 gadget，每条独立起进程，`sendline(b'echo PWNED')` 后 `recvrepeat(1)` 判定。
**失败分支**：本地全失败 → 回到 Step 3 重看约束，不要直接换 gadget；本地只有一条成功 → 把它记为首选，其余作备份。

### Step 5：远程适配与兜底

**目的**：处理远程 libc/环境差异，保证有退路。
**命令**：远程先泄 libc 基址，按远程 build-id 重新 `one_gadget`；若约束依赖 `rsp+0x40`，改用寄存器型 gadget 或先栈迁移。
**失败分支**：远程仍失败 → 回退到 `system("/bin/sh")` ROP（需 `pop rdi` + `/bin/sh`），再不行用 ORW（seccomp 禁 execve 时唯一解）。

## 常见变体与绕过

- **寄存器约束型**：`r12/r15/rdx` 全为 NULL 才成立；判据是 `info registers` 里对应寄存器为 0，ROP 加 `pop` 即可。
- **栈槽约束型**：`[rsp+0x40] == NULL`；判据是 `x/gx $rsp+0x40` 读到 0，否则先迁移。
- **内存解引用型**：`[r15] == NULL`；判据是 `r15` 指向可读页且首 8 字节为 0。
- **rbp 相对型**：`[rbp-0x70] == NULL`；判据是 `rbp` 落在可控栈帧内，迁移后需重算。
- **栈迁移满足型**：先 `leave; ret` 到 fake stack，再跳 gadget；判据是迁移后 `rsp` 等于 fake stack 基址。
- **magic gadget 平移型**：用 `add rsp, 0xNN; ret` 跳过脏槽再跳；判据是平移后目标槽为 0 且落点仍对齐。
- **setcontext 全控型**：`setcontext+61` 从 fake ucontext 恢复全部寄存器；判据是崩点不在 setcontext 内部。
- **FSOP 间接型**：2.34+ 通过 `_IO_wfile_jumps`/`_wide_data` 把控制流送到 gadget；判据是崩点在 `_IO_wfile_overflow` 一族。
- **hook 直跳型**：`__free_hook = gadget` 后 free 一个块；判据是 free 瞬间 rip 落到 gadget。
- **静态链接变体**：libc 合并进主程序，偏移按加载基址重算，`do_system` 可能被裁剪；判据是 `one_gadget` 输出为空。

## 工具与脚本模板

- `one_gadget`：`one_gadget libc.so.6` 列候选；`--raw` 只输出偏移，便于脚本解析；`-l 1` 放宽约束。
- `libc-database`：`./find build-id <id>`、`./find printf <低 12 位>`，反查远程 libc。
- `glibc-all-in-one`：`python3 download 2.31-0ubuntu9.9` 取指定版本 libc 与 ld。
- `pwninit`：自动 patch 解释器，保证本地跑的是目标 libc。
- `readelf -n/-sW`：读 build-id 与 `__free_hook`/`setcontext` 符号。
- `ROPgadget --only 'pop|ret'`：找清零寄存器的 gadget。
- `ropper --search 'add rsp'`：找 magic gadget 做栈平移。
- `gdb`：`b *($base+off)`、`x/4gx $rsp+0x30`、`p $r12`，逐条核对约束。
- `pwndbg`/`gef`：`context` 一眼看全寄存器与栈，`telescope $rsp` 看槽内容。
- `seccomp-tools dump`：确认 `execve` 没被过滤。
- `objdump -d --start-address`：反汇编 gadget 附近，确认跳入点与调用点。
- `patchelf`：换 interpreter/rpath，配合本地 libc 调试。

```python
#!/usr/bin/env python3
# 依赖：pwntools；libc 必须是目标版本
from pwn import *
context.update(arch='amd64', os='linux', log_level='info')
libc = ELF('./libc.so.6', checksec=False)

def attempt(offset, build_payload):
    io = process('./chal')
    try:
        io.send(build_payload(libc.address + offset))
        io.sendline(b'echo PWNED')
        out = io.recvrepeat(1.0)
        return b'PWNED' in out
    except EOFError:
        return False
    finally:
        io.close()

for off in [0xe6c7e, 0xe6c81, 0xe6c84]:      # 按 one_gadget 输出替换
    if attempt(off, lambda addr: flat(b'A' * 0x48, addr)):
        print('hit', hex(off))
        break
```

```gdb
# 逐条核对 constraints 的现场快照
set pagination off
break *($base + 0xe6c7e)
commands
  silent
  printf "r12=%p r15=%p rdx=%p rsi=%p rsp=%p\n", $r12, $r15, $rdx, $rsi, $rsp
  printf "  [rsp+0x30]=%p [rsp+0x40]=%p [rsp+0x50]=%p\n", \
         *(void**)($rsp+0x30), *(void**)($rsp+0x40), *(void**)($rsp+0x50)
  continue
end
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 本地能打、远程 EOF | 远程 libc 版本或栈布局不同，约束不成立 | 用远程 build-id 重生成 gadget，改寄存器型 |
| 崩在 `ret` 而不是 gadget 内部 | 偏移没加 `libc_base`，或加了两次 | 断点打在 `libc.address + off` 确认命中 |
| `execve` 返回 EFAULT 但程序不崩 | argv/envp 指向不可读页 | 把寄存器清零或指向可控零区 |
| 拿到 shell 却立刻退出 | stdin 被关/对端已关闭 | 用 `sendline('id')` 交互，或 `sh -i` |
| `[rsp+0x40]` 本地为 0、远程非 0 | 环境变量/argv 长度改变了栈帧 | 栈迁移或换寄存器型 gadget |
| 2.31 用 2.27 的 0x4f2a5 失败 | 偏移跨版本平移无效 | 用目标 libc 重新 `one_gadget` |
| 2.34+ 找不到 `__free_hook` | hooks 已移除 | 走 FSOP/setcontext 间接跳转 |
| `execve` 被 seccomp 拒绝 | 沙箱只允许 ORW | 放弃 one_gadget，改 ORW 链 |

- **验证：** 只有在 gadget 入口断点处 `x/gx $rsp+0x40` 为 0（或寄存器为 0），才算该约束满足。
- **验证：** 只有在 `info registers` 里 `rip == libc.address + offset` 时，才算跳转地址正确。
- **验证：** 只有 `recvrepeat` 里出现自己发送的命令回显（如 `echo PWNED`），才算拿到真 shell，而不是程序崩溃前的输出。
- **验证：** 只有 `seccomp-tools dump` 显示 `execve` 未被 DENY，才值得继续试 one_gadget。
- **验证：** 只有同一 payload 在本地用目标 libc 复现三次都成功，才可以拿去打远程。
- **验证：** 只有远程泄漏的 libc 基址页对齐、且 `base + offset` 落在 libc 映射内，才算偏移可用。

## 进阶方向

- 用 angr 对从 gadget 入口到 `execve` 的路径做符号执行，自动求出"哪些寄存器/栈槽必须为 0"，比手工看约束更完整。
- 对比 2.31 与 2.35 的 `do_system` 编译产物，量化 gadget 数量、约束分布的变化，形成版本适配表。
- 在 aarch64 上复现 one_gadget 流程，验证 `x0–x7` 约束与 x86-64 的差异（PAC/BTI 场景另算）。
- 研究 2.34+ 无 hook 时代的最短调用链：`_IO_wfile_jumps` → `setcontext+61` → gadget，测量所需伪造字段数。
- 写一个"约束求解 + 自动选 gadget"的小工具：输入现场寄存器快照，输出可用的 gadget 列表与所需 `pop` 序列。
- 对比 `system("/bin/sh")`、one_gadget、SROP 三条路在 seccomp、栈可执行性、字节长度上的成本，形成决策表。
- 在 musl/uclibc 上搜索等价的 `execve` gadget，验证 `do_system` 结构差异是否导致完全不可用。

## 参考来源

- one_gadget 官方仓库：https://github.com/david942j/one_gadget （访问于 2026-12-13）
- libc-database：https://github.com/niklasb/libc-database （访问于 2026-12-13）
- glibc-all-in-one：https://github.com/matrix1001/glibc-all-in-one （访问于 2026-12-13）
- execve(2) 手册：https://man7.org/linux/man-pages/man2/execve.2.html （访问于 2026-12-13）
- setcontext(3) 手册：https://man7.org/linux/man-pages/man3/setcontext.3.html （访问于 2026-12-13）
- glibc 源码 `sysdeps/posix/system.c`：https://elixir.bootlin.com/glibc/latest/source/sysdeps/posix/system.c （访问于 2026-12-13）
- pwntools 文档：https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
- pwndbg 仓库：https://github.com/pwndbg/pwndbg （访问于 2026-12-13）
- GDB 官方文档：https://sourceware.org/gdb/current/onlinedocs/gdb.html （访问于 2026-12-13）
