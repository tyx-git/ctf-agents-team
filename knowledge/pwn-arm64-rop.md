---
title: "CTF Pwn - AArch64 ROP 与调用约定"
categories: ["pwn"]
topics:
  - "AArch64 寄存器语义与调用约定"
  - "LDP/STP 型 gadget 与链布局"
  - "ret2csu 的 aarch64 等价写法"
  - "PAC/BTI 对 ROP 链的阻断与绕法"
  - "qemu-aarch64 与 gdb-multiarch 联调"
signals:
  - "file 输出含 ELF 64-bit LSB shared object, ARM aarch64"
  - "题目目录内出现 ld-linux-aarch64.so.1 或 aarch64 版 libc.so.6"
  - "启动命令带 qemu-aarch64 或 qemu-aarch64-static 前缀"
  - "反汇编大量出现 ldp x29, x30, [sp], #0x10"
  - "函数序言为 stp x29, x30, [sp, #-0x20]!"
  - "反汇编出现 paciasp/autiasp/retab 或 bti c 指令"
  - "参数寄存器是 x0-x7，找不到 pop rdi/pop rsi"
load_when: "目标是 aarch64 二进制、需要构造 ROP/JOP 链，或需判断 PAC/BTI 是否封死 ret2libc 时加载本文"
---

# CTF Pwn - AArch64 ROP 与调用约定

> **适用版本**：AArch64（ARMv8-A/ARMv9-A）用户态 ELF；glibc 2.17–2.41；gcc 9–14 默认 `-mbranch-protection` 行为差异；QEMU 用户态 5.0+
> **最后更新**：2026-12-13
> **覆盖**：寄存器与调用约定、LDP/STP gadget 形态、参数装载与 ret2csu 等价物、栈对齐陷阱、PAC/BTI 的影响、qemu 联调与链模板
> **参考**：Arm Architecture Reference Manual (ARMv8-A)、AAPCS64、pwntools 文档、QEMU 用户态文档、glibc 源码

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

- **看到 `file ./pwn` 输出 `ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV)`**：确认是 AArch64 而非 armhf/armv7，指令定长 4 字节，没有 Thumb/ARM 双态切换，所有 gadget 都 4 字节对齐。
- **看到 `ELF 64-bit MSB ... ARM aarch64`**：大端 AArch64 极少见但存在（部分网络设备），pwntools 需 `context.endian='big'`，`p64` 行为随之改变，gadget 字节序全部反转。
- **看到题目目录里附带 `ld-linux-aarch64.so.1` 与 `libc.so.6`**：出题人给了目标运行时，本地 `qemu-aarch64 -L .` 即可复现同一 libc 偏移，不要用宿主机的 aarch64 库。
- **看到启动命令是 `qemu-aarch64 ./pwn`**：说明在 x86 宿主上跑，QEMU 用户态默认关闭地址随机化的部分特性，本地泄露值与远程可能完全不同，别把本地偏移当远程偏移。
- **看到反汇编里成片 `ldp x29, x30, [sp], #0x10 ; ret`**：这是 AArch64 的「pop {x29, x30}」等价物，但它一次消耗 16 字节栈，链布局必须按 16 字节步进，不能按 x86 的 8 字节想象。
- **看到 `stp x29, x30, [sp, #-0x20]!` 开头、`ldp x29, x30, [sp], #0x20 ; ret` 结尾**：标准帧，说明溢出偏移通常等于帧大小（如 0x20 或 0x30）+ 保存的 x29/x30 共 16 字节。
- **看到 `paciasp` / `autiasp` / `retab`**：二进制启用了指针认证（`-mbranch-protection=pac-ret`），直接覆盖返回地址会在 `autiasp` 处验签失败并跳到错误地址，必须先判断密钥与签名粒度。
- **看到函数入口第一条是 `bti c`**：启用了分支目标识别（BTI），间接跳转（`blr`/`br`）只能落在 `bti` 指令上，gadget 选取必须从 `bti` 边界开始，否则触发 SIGILL。
- **看到 `svc #0` 且 x8 附近有常量 221/226/63/64**：说明程序内含系统调用点，可用 syscall 链替代 ret2libc，x8 装调用号、x0-x5 装参数。
- **看到 `adrp x16, ... ; ldr x17, [x16, #off] ; add x16, x16, #off ; br x17`**：这是 AArch64 的 PLT0 桩，`ret2dlresolve` 与「调用任意已解析符号」都要复用它，x16/x17 是 IP0/IP1。
- **看到 binary 里没有 `__libc_csu_init`**：新工具链已删除 csu，x86 那套 `ret2csu` 迁移不过来，需要另找「多寄存器装载 + 间接调用」的 gadget 簇。
- **看到目标开了 Full RELRO + PIE + 无泄露点**：优先考虑 partial overwrite 返回低 12 位（页内偏移固定），AArch64 的 PIE 基址页对齐同样是 0x1000。

- **看到 `ldr x0, [sp, #0x10]` 这类带偏移的装载**：说明该 gadget 从 sp 相对位置取参数，链上参数与返回地址交错排布，偏移算错就会把地址当参数传。
- **看到崩溃时 `pc` 与 `x30` 相差固定值**：多半是 `blr`/`bl` 的返回地址特征，说明命中的不是纯 `ret` gadget，而是「调用后返回」型部件，链需要预留返回槽。

### 决策：看到 X 就做 Y

- 有 `system` 且能控制 x0 → 直接 `ret2libc`，不要绕 syscall 链。
- 无 `system` 但有 `svc #0` 且 x8 可控 → 走 `execve("/bin/sh",0,0)`（x8=221），省掉 libc 依赖。
- 有 `mprotect` 可调用且栈可写 → `mprotect(page, 0x1000, 7)` 后跳 shellcode，绕开 gadget 稀缺。
- 完全找不到 `ldp x29, x30` 型 gadget → 检查 libc：libc 里几乎必有，且 `setcontext` 可做整寄存器恢复。
- 出现 PAC 且无法泄露签名 → 放弃改返回地址，转而改函数指针数据（GOT/虚表/回调）或走 `execve` 前的数据破坏。
- 出现 BTI 且 gadget 不在 `bti` 边界 → 只选 `bti c` 起始的 gadget，或用 `blr xN` 直接调用函数入口（函数入口必然有 `bti`）。
- 泄露到 libc 但版本未知 → 先按低 12 位查 libc-database，再决定 `setcontext` 偏移，不要用本地偏移硬套。
- 栈上可写且含 `svc #0` → 优先 mprotect+shellcode，比凑三参数 gadget 更稳。

### 补测清单（按序执行，命中即止）

1. `checksec --file=./pwn` 或 pwntools `ELF('./pwn').checksec()`：确认 PIE/NX/Canary/RELRO 与架构。
2. `readelf -h ./pwn | grep -E 'Machine|Class|Data'`：确认 AArch64 与大小端。
3. `readelf -n ./pwn | grep -i -E 'aarch64|bti|pac'`：看 GNU property 是否声明 BTI/PAC。
4. `objdump -d ./pwn | grep -c 'ldp.*x29, x30'`：确认 gadget 丰度，数量为 0 就直接去 libc 找。
5. `ROPgadget --binary ./pwn --only 'ldp|ret' | head`：先验证工具能否正常解析 AArch64。
6. `qemu-aarch64 -L . ./pwn` 跑一次看崩溃点：确认输入路径与偏移是否与静态分析一致。

## 核心知识点

### 寄存器语义与调用约定（AAPCS64）

- 参数寄存器 x0–x7，返回值 x0/x1；x8 在系统调用中装调用号，在普通调用中作间接结果指针（sret）。
- x9–x15 是调用者保存临时寄存器；x16（IP0）、x17（IP1）专供 PLT/链接器使用，写链时要意识到被覆盖。
- x18 是平台寄存器（Linux 用户态通常保留，勿依赖）；x19–x28 被调用者保存，函数返回前必须恢复。
- x29 是帧指针，x30 是链接寄存器（LR），`ret` 实际是 `br x30` 的别名，**不弹栈**。
- sp 必须 16 字节对齐：函数入口、`bl` 执行点、以及任何 `stp q`/`ldr q` 访问都要求 16 字节对齐，错位会 SIGBUS。
- 栈向下增长；标准序言 `stp x29, x30, [sp, #-0x20]!`（前索引写回）一次压 32 字节，其中高 16 字节存 x29/x30。
- 调用者负责清理栈参数：超过 8 个参数时第 9 个起放栈上，被调用者不弹栈。
- 结构体按值传参大于 16 字节时改为「调用者分配、x8 传地址」，这类函数的 gadget 需求与普通函数不同。
- 变参函数（printf 类）要求 `va_list` 走栈，且浮点参数走 v0–v7，纯整数链通常不受影响。
- 系统调用号与 x86_64 不同：read=63、write=64、openat=56、mprotect=226、execve=221、rt_sigreturn=139。
- `svc #0` 返回后 x0 是返回值，负数是 `-errno`；链上要在下一次调用前重新装 x0。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 覆盖返回地址 | 帧尾 `ldp x29, x30, [sp], #0x20 ; ret` | 偏移 = 帧大小 + 16，x29 位置填垃圾 |
| gadget 不足 | `ldp x29, x30` 计数为 0 | 去目标 libc 找，或用 `setcontext` 全恢复 |
| 调用 libc 函数 | 需要 x0/x1/x2 同时可控 | 找 `ldp x0, x1, [sp, #..]` 或 `mov x0, x1` 链 |
| 栈对齐失败 | `ldr q0, [sp, #..]` 处 SIGBUS | 在链中插入一个 8 字节填充或成对 `ret` |

```bash
# 确认架构、属性与 gadget 丰度
file ./pwn
readelf -h ./pwn | grep -E 'Machine|Data'
readelf -n ./pwn | grep -iE 'bti|pac|aarch64'
objdump -d ./pwn | grep -c 'ldp.*x29, x30'
```

### gadget 形态：LDP/STP 与后索引

- AArch64 没有 `pop`，最常见的等价物是 `ldp xN, xM, [sp], #0x10 ; ret`：从 sp 读两个寄存器再 sp+=16。
- `ldp x29, x30, [sp], #0x10 ; ret` 就是「pop {fp, lr}; ret」，链上每跳一次推进 16 字节，布局必须成对填。
- 只有 x29/x30 可控时，`ret` 直接跳 x30，所以单寄存器 gadget 也够用：只要找到「装 x0，然后 `ldp x29,x30`」的组合。
- `ldr x0, [sp, #0x10] ; ldp x29, x30, [sp], #0x20 ; ret` 是典型的「带参数弹栈」gadget，一次性装 x0 并前进 0x20。
- `mov x0, x1 ; ... ; ret` 这类寄存器搬运 gadget 用于把已知值转进参数位，常与 `ldr` 组合。
- `add x0, x0, #N ; ret`、`sub sp, sp, #N ; ret` 可用于栈迁移与指针微调，注意后索引形式会写回。
- `br xN` / `blr xN` 可实现寄存器间接跳转，是 JOP 与「跳函数指针」的基础，`blr` 会写 x30。
- `cbz/cbnz/tbz` 型 gadget 少见但可做条件跳转，在链中相当于一次分支预测。
- 栈迁移常用 `mov sp, x0 ; ret`、`ldr x29, [sp], #0x10 ; mov sp, x29` 或 libc 的 `setcontext`（aarch64 版偏移与 x86 完全不同）。
- 注意 `ret` 前的 `autiasp`：若目标启用 PAC，任何以 `autiasp ; ret` 结尾的函数都不能作为普通 gadget 使用。
- gadget 搜索要限定 4 字节对齐：`ROPgadget --binary ./pwn --only 'ldp|ret'` 在非对齐偏移上会给出无法执行的「假 gadget」。

```python
from pwn import *
context.update(arch='aarch64', os='linux', endian='little', log_level='info')
elf = ELF('./pwn')
rop = ROP(elf)
# 典型链：x0 = binsh, x1 = 0, x2 = 0 -> system
rop.raw(rop.find_gadget(['ldp x29, x30, [sp], 0x10']).address)
rop.raw(0)                    # x29 占位
rop.raw(pop_x0_x1_x2)         # 假设存在的多寄存器装载
rop.raw(next(elf.search(b'/bin/sh')))
rop.raw(0)
rop.raw(0)
rop.raw(elf.plt['system'])
print(rop.dump())
```

### 参数装载与 ret2csu 等价物

- 新 gcc 不再生成 `__libc_csu_init`，AArch64 上不存在「万能 csu gadget」，这是从 x86 迁移过来最常踩的坑。
- 替代一：在 libc 内找 `ldp x0, x1, [sp, #..] ; ldp x2, x3, ... ; ret` 型簇，libc 体量大，通常能找到 3 参数装载。
- 替代二：找 `mov x0, x1 ; blr x2` 型 gadget，配合前面的 `ldr` 把三个值分别装进 x1/x2，再统一搬运。
- 替代三：`setcontext+offset`。libc 的 `setcontext` 会从 ucontext 结构恢复 x0–x30、sp、pc，一次完成全部寄存器设置，是 AArch64 最可靠的「大礼包」。
- 替代四：静态链接或 musl 目标里搜 `svc #0` 前后的 `mov x8, #..`，直接走系统调用避开参数寄存器压力。
- 替代五：用 `__libc_start_main` 的 `main` 指针作跳板，本质仍是改函数指针，需要可控的 GOT/数据区。
- 替代六：目标含 `longjmp`/`siglongjmp` 时，伪造 `jmp_buf` 可一次性恢复 sp/pc 与 callee-saved 寄存器。
- 判断是否可用 `setcontext` 的关键：能否把 x0 指向可控内存（通常是栈上或已知可写段），并让 `setcontext` 的恢复偏移与 libc 版本一致。
- 参数为 64 位地址时注意 `ldr w0` 会截断高 32 位；找 gadget 要确认是 `ldr x0` 而非 `ldr w0`。
- 需要传浮点/向量参数（极少见于 CTF）时，v0–v7 无法用通用 gadget 装，通常改走 `execve` 或 `system` 的字符串路径。

```text
# 典型 setcontext 恢复片段（libc 2.31 aarch64，偏移随版本变）
ldp x0, x1, [x0, #0x10]      <- 需要先让 x0 指向 fake ucontext
...
ldr x30, [x0, #0xXX]
ldr sp,  [x0, #0xXX]
br  x30
```

### 栈对齐与 SIMD 访问

- AArch64 上 `ldr q0, [sp]`、`stp q0, q1, [sp, #-0x20]!` 要求地址 16 字节对齐，glibc 的 `memcpy`/`printf` 内部大量使用，错位直接 SIGBUS 而非 SIGSEGV。
- 判断链是否错位：崩溃地址 `si_addr` 为 `...f` 或 `...8` 结尾且指令是 `ldr q`/`stp q`，就是对齐问题。
- 修正方法一：在链首插一个 `ret` gadget（不弹栈但推进逻辑）无效，必须插 8 字节填充让 sp 回到 16 字节边界。
- 修正方法二：把「调用点」改到函数入口而不是中段，函数序言自己会做 `sub sp` 补正。
- 修正方法三：用 `and sp, xN, #-16` 型 gadget 强制对齐，但会破坏已布局的链，需要重排。
- `movaps` 是 x86 的叫法，AArch64 对应的是 `ldr/str q` 与 `stp q`，排查思路一致但指令名不同，别在 objdump 里搜 `movaps`。
- 某些 libc 的 `system` 在调用 `/bin/sh` 前会做 `stp q` 保存现场，因此即使 `system` 本身不需要对齐，进入后仍会崩。
- 对齐问题在 QEMU 用户态下可能被掩盖（QEMU 对非对齐访问较宽容），本地通过不代表远程通过，必须按 16 字节严格布局。

- 对齐诊断小技巧：在链首插入两条连续 `ret` gadget，看崩溃位置是否变化——位置变化说明 sp 在推进，位置不变说明卡在第一条 gadget 内部。
- 若目标 libc 的 `system` 实现里有 `stp q`，可以在调用前把 sp 调成 16 的倍数并额外预留 0x20 字节影子空间，避免写坏链尾数据。
- QEMU 用户态可以用 `-d in_asm` 观察崩在哪个块，真机则直接看 `si_addr` 与 `si_code`（BUS_ADRALN 表示对齐错误）。
- 不要把「栈对齐」和「栈迁移」混为一谈：对齐只调 sp 的末 4 位，迁移会改 sp 的高位指向，两者错误现象不同。

### PAC/BTI 与分支保护

- PAC（Pointer Authentication）用 APIA/APIB 密钥对 x30 或任意指针签名，`paciasp` 把签名写进 x30 高位，`autiasp` 验签失败即 `ret` 到错误地址。
- 启用条件通常是 `-mbranch-protection=pac-ret` 且有硬件支持；QEMU 用户态默认不实现 PAC，本地跑不出崩溃，极易误判「没有保护」。
- `retab` = authenticate + branch，函数用 `retab` 结尾时同样需要有效签名。
- 绕过思路一：不覆盖返回地址，改覆盖之后才被加载的函数指针（GOT、虚表、回调结构体），这些指针不经 PAC。
- 绕过思路二：覆盖数据指针（如 `FILE*`、`atexit` 链表），走 FSOP 类路径，完全绕开代码指针认证。
- 绕过思路三：利用已经签过名的 x30 复用（ROP 到同一函数内的合法返回点），即「签名复用」攻击，需要对栈布局有精确控制。
- BTI 把间接分支目标限制在 `bti c`（调用）/`bti j`（跳转）/`bti jc` 指令上，gadget 必须从这些指令起始。
- 实战中 BTI 常与 `-z force-bti` 一起出现，`readelf -n` 的 GNU property 会写明 `AArch64 feature: BTI`。
- 混合场景：有 BTI 无 PAC，则仍可 ROP，但 gadget 只能取函数入口开头；有 PAC 无 BTI，则重点转向数据指针。
- 判断优先级：先看 `readelf -n` 的 property，再看序言/尾声指令，最后用 gdb 单步确认 `autiasp` 是否真的执行。

### 栈迁移与 JOP 备选

- `mov sp, x0 ; ret` 是最干净的迁移原语：只要能把 x0 指向可控缓冲区（堆、bss、栈上第二段），整条链就能搬到那里。
- 找不到 `mov sp, x0` 时，`ldr x29, [sp], #0x10 ; ... ; mov sp, x29` 组合可用：先弹一个 x29 值，再赋给 sp。
- `setcontext` 是官方「迁移 + 寄存器全恢复」，x0 指向 fake ucontext 即可，代价是需要知道该 libc 版本的恢复偏移。
- JOP 思路：用 `blr xN` 串起「装寄存器 → 跳转」的部件，x30 在每次 `blr` 后被改写，需要显式重装。
- 栈迁移后原栈上的数据可能被后续函数调用覆盖，可控缓冲区应选堆或 mmap 区，而非原栈帧上方。
- 迁移目标必须 16 字节对齐，否则第一条 `stp` 就崩。
- QEMU 下 `sp` 的初始值与宿主栈布局相关，本地调试时不要硬编码绝对地址。
- 迁移成功的第一判据：gdb 中 `info registers sp` 落在预期缓冲区地址区间内，且后续 `x/8gx $sp` 与链内容一致。

- 迁移后的链如果还要调用 libc 函数，注意 `setcontext` 恢复的是「调用者视角」的寄存器，x8 与 x16/x17 需要显式设置。
- 若可控缓冲区在 bss，用 `read(0, bss, n)` 二次写入比一次性塞满更稳，能绕开长度限制。
- 迁移前务必确认该缓冲区不被 `free` 或 `memset` 在后续路径中清空，gdb 里下 watchpoint 验证最直接。

## 攻击链与解题流程

### Step 1：确认架构、保护与运行时

**目的**：拿到 PIE/NX/Canary/RELRO 与 PAC/BTI 结论，决定后续走 ret2libc、syscall 还是数据指针路线。

**命令**：`checksec --file=./pwn; readelf -h ./pwn; readelf -n ./pwn; qemu-aarch64 -L . ./pwn`

**失败分支**：若 `qemu-aarch64` 报 `Could not open '/lib/ld-linux-aarch64.so.1'`，改用 `-L` 指向题目给的库目录，或 `patchelf --set-interpreter ./ld-linux-aarch64.so.1`；若 `readelf -n` 无 property 但仍见 `paciasp`，说明是手写汇编，按有 PAC 处理。

### Step 2：定位溢出偏移与可控字节

**目的**：确定覆盖到 x30（返回地址）的字节数，并确认 x29 位置是否也被写入。

**命令**：`python3 -c "from pwn import *; print(cyclic(0x100))" | qemu-aarch64 -L . ./pwn`，崩溃后看 `x30` 值在 pattern 中的偏移。

**失败分支**：若崩溃时 x30 未被控制，说明溢出点不在该函数返回路径，改查 `str`/`memcpy` 的写入长度；若 QEMU 下 core 不可用，用 gdb-multiarch 连 `-g 1234` 的 stub 直接读寄存器。

### Step 3：寻找并验证 gadget 基座

**目的**：拿到「弹 x29/x30 的 gadget」「装 x0–x2 的 gadget」或 `setcontext` 基址，并确认基址随 PIE 的偏移。

**命令**：`ROPgadget --binary ./pwn --only 'ldp|ret|mov|ldr' > gadgets.txt; ROPgadget --binary ./libc.so.6 --only 'ldp|ret' | grep -m5 'x29, x30'`

**失败分支**：若 binary 里 gadget 稀少，全部转移到 libc；若 `ROPgadget` 输出乱码 gadget，改用 `ropper --file ./pwn --search 'ldp x29, x30'` 或 capstone 自写扫描，务必校验 4 字节对齐与指令边界。

### Step 4：构造调用链（system 或 execve）

**目的**：把参数寄存器与返回地址串起来，得到一次性可用的 `system("/bin/sh")` 或 `execve("/bin/sh",0,0)`。

**命令**：`python3 exp.py` 内用 pwntools 拼链，本地 `process(['qemu-aarch64','-L','.','./pwn'])` 起进程，`gdb.debug` 走 `-g` 端口。

**失败分支**：若在 `autiasp` 崩溃，转数据指针路线；若在 `ldr q` 上 SIGBUS，按 16 字节重排链；若 `system` 进入后无 shell，检查 x1/x2 是否为 0 以及 sp 对齐。

### Step 5：稳定化与远程适配

**目的**：把本地链迁移到远程，处理 libc 版本差异、ASLR 与网络交互。

**命令**：`nc <host> <port>` 配合 `pwn.context.log_level='debug'`；泄露 libc 基址后 `libc.address = leak - symbol_offset`。

**失败分支**：若远程 libc 与本地不同，用 `libc.rip`/`libc-database` 按泄露的低 12 位匹配；若 QEMU 与真机行为不一致，优先相信真机（AArch64 硬件对非对齐访问更严格）。

## 常见变体与绕过

- **ret2libc 三参链**：在 libc 内找 `ldp x0, x1, [sp, #N]` 簇；判据是链执行到 `system` 时 gdb 显示 x0 指向 `/bin/sh`。
- **ret2syscall（execve）**：需要 `mov x8, #221` 与 `svc #0` 相邻 gadget；判据是 `svc` 前 x8 寄存器值为 0xdd。
- **SROP**：x8=139 触发 `rt_sigreturn`，配合伪造的 sigframe 恢复全部寄存器；判据是 `svc #0` 后 sp/pc 跳到 frame 内设定值。
- **mprotect + shellcode**：先 `mprotect(0x10000, 0x1000, 7)` 再跳到该页；判据是 `si_addr` 落在 mprotect 返回成功之后才可执行的地址。
- **partial overwrite**：只覆盖 x30 低 2 字节，复用已知代码段；判据是崩溃地址高字节与 PIE 基址一致。
- **栈迁移到堆**：`mov sp, x0` 把整链搬到堆缓冲区；判据是 gdb 中 sp 落在堆地址范围且链内容完整。
- **数据指针覆盖**：改 `__free_hook` 外的 aarch64 等价物（如 `__malloc_hook` 已移除，改用 GOT/虚表）；判据是覆写后下一次间接调用跳到目标。
- **setcontext 全恢复**：x0 指向 fake ucontext；判据是 `br x30` 前 sp/pc 已被改写为设定值。
- **JOP 链**：用 `blr xN` 串联，每段重装 x30；判据是每跳一次 x30 都指向下一段 gadget。
- **BTI 边界 gadget**：只取 `bti c` 开头的 gadget，绕过 SIGILL；判据是 `objdump` 中 gadget 首条指令为 `bti`。
- **PAC 绕过走数据指针**：不碰返回地址，改 GOT/回调；判据是崩溃点不在 `autiasp` 而在间接调用处。

- **libc 内 `svc #0` 直调**：不依赖 PLT，x8 装号后直接进内核；判据是 `svc` 执行前 `p/x $x8` 为目标号。
- **经 `__libc_start_main` 二次入 main**：覆盖 GOT 后让程序重跑 main 拿第二次机会；判据是 main 入口断点第二次命中。
- **`longjmp` 恢复**：伪造 `jmp_buf` 恢复 sp/pc 与保存寄存器；判据是 `longjmp` 返回处 sp 指向伪造缓冲。

## 工具与脚本模板

- `checksec --file=./pwn`：快速看 PIE/NX/Canary/RELRO，注意它不报告 PAC/BTI，需 `readelf -n` 补充。
- `readelf -h/-n/-S ./pwn`：确认架构、GNU property（BTI/PAC）、段布局与可写段。
- `objdump -d ./pwn`：反汇编；`grep -c 'ldp.*x29, x30'` 快速统计 gadget 丰度。
- `aarch64-linux-gnu-objdump`：宿主无原生 objdump 时使用，`-M no-aliases` 可看真实指令名。
- `ROPgadget --binary ./pwn --only 'ldp|ret|mov|ldr|br'`：生成 gadget 库，注意 AArch64 需较新版本。
- `ropper --file ./pwn --search 'ldp x29, x30'`：与 ROPgadget 互补，输出指令边界更严格。
- `pwntools`：`context.arch='aarch64'` 后用 `ROP(elf)`、`ELF.search`、`process(['qemu-aarch64','-L','.','./pwn'])`。
- `qemu-aarch64 -L . -g 1234 ./pwn`：起 gdb stub，`-strace` 看系统调用，`-d in_asm,cpu` 看指令流。
- `gdb-multiarch`：`set architecture aarch64`、`target remote :1234`、`x/20gx $sp`。
- `patchelf --set-interpreter ./ld-linux-aarch64.so.1 --set-rpath .`：把题目 libc 绑到本地。
- `one_gadget`：AArch64 支持有限，多数情况需手工在 libc 里找 `execve` 调用点并核对约束。
- `capstone`：自写 gadget 扫描器时用 `Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)`。

```python
#!/usr/bin/env python3
# 依赖: pwntools >= 4.9, qemu-user (aarch64)
from pwn import *

context.update(arch='aarch64', os='linux', endian='little')
elf = ELF('./pwn')
libc = ELF('./libc.so.6')
io = process(['qemu-aarch64', '-L', '.', './pwn'])

payload  = b'A' * 0x20          # 帧大小
payload += p64(0)               # 保存的 x29
payload += p64(elf.symbols['main'])  # 覆盖 x30（先回 main 做二次利用）
io.sendline(payload)
io.interactive()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 按 x86 思路找不到 `pop rdi` | AArch64 参数走 x0–x7，无 pop 指令 | 改找 `ldp x0, x1, [sp, #N]` 或 `mov x0, x1` 链 |
| 崩溃在 `ldr q0, [sp]` 且 `si_addr` 尾数为 8 | sp 未 16 字节对齐 | 链中插 8 字节填充或改用函数入口 |
| 本地 QEMU 跑通、远程崩 | QEMU 对非对齐访问与 PAC 更宽容，且无 ASLR 差异 | 远程优先，本地仅验证逻辑 |
| 覆盖 x30 后跳到随机地址 | 命中了 `autiasp` 的 PAC 验签 | 改数据指针或复用已签名返回点 |
| gadget 在 gdb 里执行 SIGILL | 落在非指令边界或 BTI 未覆盖位置 | 只取 4 字节对齐、`bti` 起始的 gadget |
| `system` 进了但没 shell | x1/x2 非 0 或 sp 错位导致 `/bin/sh` 解析失败 | 显式清零 x1/x2，检查 `si_addr` |
| 链上第二次 `ret` 跳飞 | `ret` 不弹栈，误以为会推进 sp | 每跳一次显式放 16 字节 `ldp` 对 |

- **验证**：gdb 中 `x/4i $pc` 显示的第一条指令与 gadget 库记录完全一致，才算 gadget 可用。
- **验证**：崩溃时 `x30` 的值等于 payload 中对应 8 字节，才算偏移正确。
- **验证**：`info registers sp` 落在预期可控缓冲区区间内，才算迁移成功。
- **验证**：`svc #0` 前 `p/x $x8` 等于目标调用号，才算 syscall 链正确。
- **验证**：远程拿到 shell 后执行 `id` 有输出，才算端到端打通（而非仅本地）。

- **验证**：`readelf -n` 的 property 与序言指令结论一致（有 `bti c` 必见 property 或编译选项），才算保护判定可靠。
- **验证**：把链在 gdb 里单步走完，每一步 `$pc` 都等于脚本中 `rop.dump()` 对应行地址，才算链布局无错位。

## 进阶方向

- **PAC 密钥粒度实验**：在 `qemu-aarch64` 与真机上分别编译 `-mbranch-protection=pac-ret` 的程序，测量 `paciasp` 后 x30 高位变化位数，验证签名是否与 sp 绑定（APIA 用 sp 作 modifier）。
- **BTI 边界统计**：对一个发行版 libc 统计 `bti c` 到下一个 `bti` 之间的指令数分布，量化 BTI 开启后可用 gadget 的缩减比例。
- **setcontext 偏移自动化**：写脚本从 libc 符号表定位 `setcontext`，用 capstone 找到「最后一条 `br x30` 前的 `ldr sp`」并自动算出 ucontext 各字段偏移。
- **QEMU 与真机差异量化**：同一崩溃用例在 QEMU 用户态与树莓派/鲲鹏上对比 `si_code` 与 `si_addr`，形成「哪些 bug 只在真机复现」的清单。
- **MTE 实验**：在支持 MTE 的环境（ARMv8.5+ 或 QEMU `-cpu max,mte=on`）下跑堆溢出，观察 `stg`/`ldg` 的标签检查是否把溢出变成同步异常。
- **JOP 编译器**：尝试用 `blr` 串把一段逻辑编译成纯 JOP 链，测量相对 ROP 的 gadget 数量与链长代价。

- **`ret2dlresolve` 在 aarch64 的可行性**：手写 `Elf64_Rela` 与 `Elf64_Sym` 塞进可写段，复用 PLT0 桩，验证 x16/x17 是否被正确装载。
- **跨架构链比较**：同一漏洞在 x86_64 与 aarch64 上分别构链，统计 gadget 数量与链长，量化「定长指令 + 无 pop」带来的布局差异。

## 参考来源

- Arm Architecture Reference Manual for AArch64（ARMv8-A 指令集与异常模型）https://developer.arm.com/documentation/ddi0487/latest/ （访问于 2026-12-13）
- Procedure Call Standard for the Arm 64-bit Architecture (AAPCS64) https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst （访问于 2026-12-13）
- Armv8-A 架构学习指南（寄存器与 PAC/BTI 概览）https://developer.arm.com/documentation/102374/latest/ （访问于 2026-12-13）
- pwntools 文档（ROP、ELF、process 与 aarch64 支持）https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
- ROPgadget 项目仓库 https://github.com/JonathanSalwan/ROPgadget （访问于 2026-12-13）
- QEMU 用户态模式文档 https://www.qemu.org/docs/master/user/main.html （访问于 2026-12-13）
- glibc 源码（setcontext/启动代码与 aarch64 汇编实现）https://sourceware.org/git/?p=glibc.git （访问于 2026-12-13）
- Linux 内核 aarch64 信号帧定义（sigcontext 布局）https://elixir.bootlin.com/linux/latest/source/arch/arm64/include/uapi/asm/sigcontext.h （访问于 2026-12-13）
