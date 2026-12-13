---
title: "CTF Pwn - setjmp/longjmp 与 jmp_buf 劫持"
categories: ["pwn"]
topics:
  - "jmp_buf 布局与 ABI 差异"
  - "sigsetjmp 与信号掩码"
  - "异常处理栈与 C++ 交互"
  - "劫持原语与加固机制"
signals:
  - "程序使用 setjmp/longjmp 或 sigsetjmp 做错误恢复"
  - "栈上有可写的 jmp_buf 结构且附近存在溢出点"
  - "崩溃时 RIP 落在 longjmp 目标而非正常返回"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - setjmp/longjmp 与 jmp_buf 劫持

> **适用版本**：glibc 2.27–2.39（x86_64 / i386 / aarch64）、musl 1.2.x
> **最后更新**：2026-12-10
> **覆盖**：jmp_buf 布局、longjmp 恢复语义、sigsetjmp 信号掩码、栈与堆上的劫持原语、C++ 异常交互、CET 与 FORTIFY 加固
> **参考**：glibc Non-Local Exits 手册、glibc setjmp 实现源码、System V AMD64 ABI 补充文档、POSIX sigsetjmp 规范、Intel CET 规范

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

判读先看三件事：二进制里有没有非局部跳转符号、`jmp_buf` 落在栈还是堆、崩溃点是不是 `longjmp` 的落地地址。

- 导入表出现 `_setjmp`、`__sigsetjmp`、`longjmp`、`siglongjmp`、`__longjmp_chk`，说明程序用非局部跳转做错误恢复或协程式调度。
- 反汇编里出现 `lea rax, [rbp-0x...]` 紧接 `call _setjmp`，那个 `[rbp-0x...]` 就是 `jmp_buf` 的基址，先把偏移记下来。
- 同一函数里 `setjmp` 的返回值被 `if` 判非 0 后走"恢复"分支，说明这里存在一条可被 `longjmp` 触发的异常路径。
- 崩溃现场 `RIP` 落在一个没有 `call` 来源的地址、`RSP` 指向明显不属于当前栈的内存，基本就是 `jmp_buf` 劫持已经生效。
- 看到 `*** longjmp causes uninitialized stack frame ***`，说明撞上了 `__longjmp_chk` 的方向检查，先修 `rsp` 槽再谈利用。

信号到判读的一一对应：

- 看到 `setjmp`/`sigsetjmp` 做错误恢复，说明存在"出错即 `longjmp`"的控制流，下一步查该 `jmp_buf` 的可写性与生命周期。
- 看到栈上可写 `jmp_buf` 且附近有溢出点，说明可以改写 `rip`/`rsp` 槽，下一步用 pattern 量出覆盖到槽位的距离。
- 看到崩溃时 RIP 落在 `longjmp` 目标而非正常返回，说明劫持路径已跑通但落地栈不可用，下一步检查 `rsp` 槽指向的内存是否可读可执行。

本地复现前先对齐三件事，否则后面所有偏移都是白算：

- 目标 libc 与本地是否同版本、架构是否同为 x86_64、是否开启 CET 与 PIE；任何一个不一致，先把偏移当未知量重算。
- 看到 `sigsetjmp` 的第二个参数是常量 0，说明掩码槽不会被写，`__saved_mask` 里是残留数据，可以当信息泄露点。
- 看到 `setjmp` 之后紧跟 `pthread_create`，说明 `jmp_buf` 可能被跨线程使用，先确认线程归属再算地址。
- 看到调用被判给 `__longjmp_chk` 且二进制开了 FORTIFY，说明溢出目标必须落在栈区间之外才能通过检查。

## 核心知识点

### 1. glibc x86_64 布局：8 个 long + 掩码标志

- `struct __jmp_buf_tag` 由三部分拼成：`__jmp_buf __jmpbuf`、`int __mask_was_saved`、`__sigset_t __saved_mask`，x86_64 下整块 200 字节。
- `__jmp_buf` 在 x86_64 上是 8 个 `long`，写入顺序与 `setjmp` 汇编里的 `movq` 一一对应，顺序固定、不要凭印象调换。
- 槽位 6（偏移 0x30）是 `rsp`，槽位 7（偏移 0x38）是 `rip`，`longjmp` 用它们恢复栈指针和落地地址，这两个槽就是劫持的第一目标。

| 偏移 | 槽位 | `longjmp` 恢复后的含义 |
| --- | --- | --- |
| 0x00 | `__jmpbuf[0]` | `rbx` |
| 0x08 | `__jmpbuf[1]` | `rbp` |
| 0x10 | `__jmpbuf[2]` | `r12` |
| 0x18 | `__jmpbuf[3]` | `r13` |
| 0x20 | `__jmpbuf[4]` | `r14` |
| 0x28 | `__jmpbuf[5]` | `r15` |
| 0x30 | `__jmpbuf[6]` | `rsp`，栈迁移支点 |
| 0x38 | `__jmpbuf[7]` | `rip`，控制流目标 |
| 0x40 | `__mask_was_saved` | `int`，非 0 才恢复掩码 |
| 0x48 | `__saved_mask` | 128 字节位图，内核只用前 8 字节 |

- `rsp` 槽决定 `longjmp` 落地后的栈：把它改成 bss 上的假栈或堆上的 ROP 链，一次 `longjmp` 就完成栈迁移。
- `rip` 槽是直接的控制流目标，可以填 one_gadget、`leave; ret` 之类的 pivot，也可以填一个 `pop rdi; ret` 开启常规 ROP。
- `__sigset_t` 虽然 128 字节，但 `rt_sigprocmask` 的 `sigsetsize` 只取 8 字节，实际生效的只有前 64 个信号位，多写的部分无人读取。

### 2. 其他架构与 ABI：i386、aarch64、musl

- i386 的 `__jmp_buf` 是 6 个 `int`，槽序 `ebx`、`esi`、`edi`、`ebp`、`esp`、`eip`，偏移 0x00 到 0x14，第 5 槽就是栈指针、第 6 槽就是落地地址。
- i386 的 tag 在 `__jmpbuf` 之后是 0x18 的 `__mask_was_saved`、0x1c 的 `__saved_mask`，整块 156 字节，和 x86_64 的 200 字节不能混用。
- aarch64 的 `__jmp_buf` 是 22 个 `long`：`x19`–`x30` 占前 12 槽，`sp` 在 0x60，`d8`–`d15` 占 0x68–0x98，最后一槽存的是 `PTR_MANGLE(x30)`。
- aarch64 的槽序与是否保存 `d8`–`d15` 在不同 glibc 版本间调整过，跨版本移植必须按目标 libc 重新确认，不能照抄教程里的 0x60/0x68。
- aarch64 的 `__sigset_t` 同样是 128 字节，但 64 位内核的 `rt_sigprocmask` 仍只接受 8 字节掩码，位图后半段是死区。
- musl 的 tag 用 `unsigned long __fl` 加 `unsigned long __ss[]` 取代 glibc 的 `int __mask_was_saved` 加 `__sigset_t`，字段宽度与后续偏移全都不一样。
- musl 的 `__jmp_buf` 只收录 `pc`、`sp` 与 callee-saved 寄存器（x86_64 下恰好也是 8 槽），但两套 libc 的对外结构没有兼容承诺。
- 把 glibc 算出的偏移套到 musl 目标上，典型现象是：写穿之后 `longjmp` 按脏的 `__fl` 去恢复掩码，落地地址和你写入的值毫无关系。
- i386 的 `esp`/`eip` 槽同样能做栈迁移，但 32 位下只有 4 字节对齐要求、可用 gadget 更多，且通常没有影子栈，成功率反而更高。
- aarch64 的 `sp` 槽要求 16 字节对齐，落地前若把它写成非对齐值，第一条访存指令就会 `SIGBUS`，这条约束比 x86 严格得多。
- 静态链接或 musl 目标无法用 `ldd` 判版本，改为看 `strings` 里的 libc 版本串，或直接反汇编 `setjmp` 找出最后一个 `mov` 的偏移。
- 32 位与 64 位混编时 `longjmp` 的 `env` 指针宽度不同，跨位宽传递 `jmp_buf` 属于未定义行为，不要在逆向里假设可移植。
- i386 的 `__sigset_t` 同样是 128 字节，但 `unsigned long` 只有 4 字节，位图元素是 32 个而不是 16 个，按元素索引解析时要换算。
- aarch64 上 `d8`–`d15` 属于 SIMD 寄存器，若目标函数用到了浮点/向量运算，`longjmp` 之后这些值会被恢复成 `setjmp` 时刻的快照，可能影响后续计算。
- 用 `qemu-aarch64` 本地跑 aarch64 目标时，libc 与 `/proc` 都要用镜像内那一套，否则量出来的偏移依然是错的。
- 结论先写在纸上：**跨 libc 移植要重新确认**，先取结构体大小，再取 `rip` 槽偏移，最后才写 payload。

### 3. `longjmp` 的真实行为

- `longjmp` 先按槽位恢复 callee-saved 寄存器，然后把 `rsp`、`rip` 无条件写回，最后间接跳到 `rip` 槽指向的地址。

```
; 伪代码：__longjmp 的关键动作
rbx, rbp, r12, r13, r14, r15 = jmpbuf[0..5]
rsp = jmpbuf[6]
rdx = jmpbuf[7]
eax = (val == 0) ? 1 : val
jmp rdx
```

- 返回值改写规则是 `val ? val : 1`：`setjmp` 首次返回 0，`longjmp(env, 0)` 让 `setjmp` 返回 1，传 0 永远拿不到 0。
- 落地时只有少数寄存器可预判：`rdi` 通常仍指向 `jmp_buf`（一块可控内存），`rsi` 是 `val`，`rax` 是改写后的返回值，其余 caller-saved 寄存器是垃圾。
- 这条对 one_gadget 极关键：先按 `rdi = &jmp_buf`、`rsi` 受限的约束筛候选，再看命中率，否则选出来的约束永远不满足。
- `siglongjmp` 在恢复寄存器前会调用 `rt_sigprocmask(SIG_SETMASK, &__saved_mask, NULL, 8)`，只有 `__mask_was_saved` 非 0 才走这一步。
- glibc 里 `setjmp` 实际是 `_setjmp`（不保存掩码），只有 `sigsetjmp(env, 1)` 才走 `__sigsetjmp` 并把掩码写进 `__saved_mask`；逆向时先分清这两个符号。
- `_FORTIFY_SOURCE` 打开时，头文件把 `longjmp` 重定向到 `__longjmp_chk`，后者只做一件事：检查目标栈指针是否比当前栈指针更靠外（更高地址）。
- 检查失败时打印 `*** longjmp causes uninitialized stack frame ***` 并 abort，这就是"想往内层帧跳"被拦下的现场。
- `__libc_longjmp` 还会调 `_longjmp_unwind` 执行被跳过帧上的 pthread 清理函数，这部分状态不在 `jmp_buf` 里，改写结构体也影响不到它。

### 4. 劫持原语：栈、堆、掩码

- 栈布局上 `jmp_buf` 常紧邻字符数组，具体谁在高地址取决于编译器与优化级别，溢出写穿 `buf` 就能顺路改写 `__jmpbuf[7]`，先用 pattern 确认方向。
- 只要程序随后走到 `longjmp`（哪怕是错误分支），控制流就交给 `rip` 槽；这比覆盖返回地址更隐蔽，因为溢出函数可以正常返回、栈回溯也很干净。
- 堆上的 `jmp_buf`（`malloc` 之后 `setjmp` 进去）配合 UAF 是第二条路：释放后让同尺寸 chunk 被用户数据填满，再触发 `longjmp` 读脏。
- 堆路径要记住 `__jmp_buf_tag` 是 200 字节，落在 tcache 的 0x100–0x110 区间；想要稳定复用，分配尺寸要与该区间对齐。
- 直接改 `rsp` 槽做栈迁移：把 `rsp` 指向 bss/堆上的假栈，`rip` 填 `leave; ret` 或 `pop rsp; ret`，之后就是常规 ROP，约束最少。
- `rip` 槽也可以直接填 one_gadget，但要同时满足 `rdi`/`rsi` 与栈对齐，成功率通常不如"先迁移、再 ROP"的两段式。
- 伪造 `__mask_was_saved = 1` 加一段构造位图，能让 `siglongjmp` 在落地前改掉信号掩码；实战价值在于解除对 `SIGSEGV` 的阻塞，配合已有 handler 制造第二次机会。
- 多个 `jmp_buf` 并存时先确认哪一个真的会被 `longjmp` 到：看错误分支的调用顺序与 `longjmp` 的第一个参数，不要盲改最近的那个。
- `setjmp` 只是把当前寄存器快照写进结构体，它不分配内存、也不注册任何东西，所以 `jmp_buf` 的生存期完全由调用者负责。
- 错误分支里的 `longjmp` 往往在 `fclose`/`free` 之前执行，这意味着劫持点通常出现在资源尚未释放、堆状态还可控的时刻。
- 单次写入长度不够覆盖到第 7 槽时，可以先把 `rsp` 槽改到下一段可控区，再用第二段写入补齐，不要指望一次到位。
- `jmp_buf` 也能当信息源：结构体里存的 `rbp`/`rsp` 是栈地址、`__saved_mask` 是固定值，可用来判断是否写到了正确位置。
- 有的题目把 `jmp_buf` 放在全局区，此时没有栈地址可泄露，但地址固定，迁移目标直接取它自己附近的内存即可。

### 5. 与 C++ 异常、线程清理的交互

- `throw` 的展开走 `.eh_frame` 的 CFI 与 LSDA，由 personality routine（如 `__gxx_personality_v0`）逐帧决策，完全不读 `jmp_buf`。
- 反过来 `longjmp` 也不走 CFI，所以异常与 `longjmp` 是两套互不相通的展开机制，谁也不会唤醒谁。
- `setjmp` 跨过带非平凡析构的 C++ 栈帧是未定义行为：析构不执行、锁不释放，资源泄漏只是最轻的后果。
- 启用异常支持的构建里，glibc 的 `__libc_longjmp` 在某些版本会直接 abort 而不是静默跳过；行为与版本、与是否链接 libstdc++ 都相关，先在目标环境实测再决定路线。
- `catch` 块不会捕获 `longjmp`，`setjmp` 也不会被 `throw` 唤醒；混用时只能靠一个显式标志位在两条路径之间传递状态。
- `pthread_cleanup_push` 注册的是栈上链表，不是 `jmp_buf`；只有走 `__libc_longjmp` 的路径才会通过 `_longjmp_unwind` 执行它们。
- 调试影响：`longjmp` 之后 `backtrace` 常断在 `__longjmp` 或 `__libc_siglongjmp`，因为 CFI 链被跳过，别据此判断栈已损坏。
- 逆向时若看到 `__cxa_throw` 与 `_setjmp` 同现，先分清哪条路径负责错误恢复，再决定改写哪个结构，改错目标会得到"肯定崩但不一定可控"。
- `setjmp` 的返回值判定发生在 `longjmp` 之后，因此错误处理代码里的局部变量若是非 `volatile` 的，在 `longjmp` 后可能被寄存器回滚成旧值。
- 这条对利用有副作用：想靠 `longjmp` 之后的变量控制后续行为时，要先确认该变量有没有被优化进寄存器。
- `catch (...)` 也拦不住 `longjmp`，所以"用异常兜底"的程序在 `longjmp` 路径上会直接跳过所有 handler。
- 某些构建把 `setjmp` 编译成 `__builtin_setjmp`（编译器内部版本），它与 libc 的 `jmp_buf` 不兼容，逆向时要看调用的是哪个符号。
- 放在线程局部存储（`__thread`）里的 `jmp_buf` 不能跨线程使用，但地址在每个线程内固定，适合做稳定的劫持目标。

### 6. 利用与加固：CET、FORTIFY、canary

- CET 影子栈：glibc 在 `__longjmp` 里用 `INCIDENT_SP` 对应的 `incsspq`，按 `jmp_buf` 中 `rsp` 与当前影子栈指针的差值弹出影子栈条目。
- 一旦 `rsp` 槽被改成另一块内存，影子栈的弹栈量就对不上，落地时触发 #CP 或 `SIGSEGV`，表现为"劫持成功但立刻崩"。
- IBT 下 `jmp *%rdx` 属于间接跳转，目标必须以 `endbr64` 开头，否则同样 #CP；挑 gadget 时先确认目标有没有这条前缀。
- 栈保护只管返回地址，`jmp_buf` 是普通数据，改写它不会触发 canary 检查——除非溢出路径先跨过了 canary 才会被拦。
- `_FORTIFY_SOURCE` 的 `__longjmp_chk` 只校验栈方向，不校验目标是否合法；跳到 bss 或堆上（不属于同一栈）反而直接放行，这是它最大的盲区。
- 因此真正挡路的是 CET 与 PIE/ASLR，而不是 fortify 或 canary；拿到目标先 `checksec` 再选路线。
- 实操顺序固定为：确认 libc 版本与架构 → 按结构体算偏移 → 按寄存器约束筛 gadget → 本地打通 → 上远端。
- 用 gdb 的 `p/x *(struct __jmp_buf_tag*)buf` 直接看槽位，比手工累加偏移可靠；没有调试符号时退回 `x/8gx buf` 逐槽对。
- 影子栈开启时，`longjmp` 的目标必须是当前线程影子栈里真实存在的返回地址，否则 `incsspq` 之后的 `ret` 会直接 #CP。
- 因此在 CET 环境里"改 `rsp` 槽做栈迁移"基本失效，能用的只剩"`rip` 槽填合法返回点、且该帧仍可继续执行"的窄路线。
- 判断是否启用 CET 可看 `readelf -n ./chall` 的 GNU property 里有没有 `x86 feature: IBT, SHSTK` 标记。
- 同一版本 libc 在不同发行版上的 CET 默认状态可能不同，不能按版本号推断，必须看目标二进制的 property 段。
- `-fstack-protector` 与 `_FORTIFY_SOURCE` 都是编译期开关，题目给了源码时先看编译参数，别在二进制上盲猜。

## 攻击链与解题流程

### Step 1：确认非局部跳转的存在与调用形态

**目的**：确定程序用的是 `_setjmp`、`__sigsetjmp` 还是 `siglongjmp`，并定位每一处 `jmp_buf` 的栈上地址。
**命令**：`objdump -d -M intel ./chall | grep -nE '(_setjmp|__sigsetjmp|longjmp|__longjmp_chk)'`，再用 `readelf -r ./chall` 确认这些是 PLT 还是内部实现。
**失败分支**：符号被静态链接或内联掉时，改为搜 `call` 之后紧跟比较返回值的模式，或直接搜 `.eh_frame` 之外的大块 `mov [rbp-x]` 序列。
**判据**：至少找到一处"取栈地址 → `call _setjmp` → 判返回值"的三连，否则本文路线不适用。

### Step 2：确定目标 libc 与结构体大小

**目的**：拿到 `__jmp_buf_tag` 的真实尺寸与 `rip`/`rsp` 槽偏移，避免把教程常量套到别的 libc 上。
**命令**：`ldd ./chall` 与 `strings -a ./chall | grep -E 'libc-[0-9]'` 先锁定版本，再 `gdb -q ./libc.so.6 -ex 'p sizeof(struct __jmp_buf_tag)'`。
**失败分支**：无调试符号时用 `nm -D` 加反汇编 `setjmp` 找到写入的最后一个 `movq` 偏移，该偏移即 `rip` 槽位置；musl 目标则改为读 `__fl`/`__ss` 字段宽度。
**判据**：大小与槽偏移都和本地一致才继续，不一致就当未知量重算。

### Step 3：找出可写 `jmp_buf` 的原语

**目的**：把"能写到 `jmp_buf`"变成"能写到 `jmp_buf` 的指定偏移"，并确定写入字节数是否够覆盖到第 7 槽。
**命令**：`python -c "from pwn import *; print(cyclic(400))"` 喂给溢出点，崩溃后用 `cyclic_find` 反查覆盖到 `jmp_buf` 基址的距离。
**失败分支**：距离大于单次写入长度时，改用多段写入或换堆路径（UAF 复用），不要在栈上硬凑。
**判据**：能稳定写到 `__jmpbuf[7]` 且不破坏 canary（若存在），否则先解决 canary 再做下一步。

### Step 4：构造 payload 与两段式落地

**目的**：用 `rsp` 槽把栈迁到假栈，用 `rip` 槽做第一跳，绕开 one_gadget 的寄存器约束。
**命令**：`ROPgadget --binary ./chall | grep -E 'pop rsp ; ret|leave ; ret'` 取 pivot，`one_gadget ./libc.so.6` 只作备选。
**失败分支**：假栈不可写或地址不确定时，退回"`rip` 槽直跳 one_gadget"，并按 `rdi = &jmp_buf` 重新筛约束；命中不了就改成 `system` 加可控参数。
**判据**：落地后 `RSP` 落在选中区间、`RIP` 是预期 gadget，两者都成立才算迁移成功。

### Step 5：触发、验证与稳定化

**目的**：确认劫持在目标环境（同 libc、同 CET 状态）下可复现，并排除偶发失败。
**命令**：`gdb -q ./chall` 里 `b longjmp`、`x/8gx $rdi`、`i r rip rsp`，配合 `p/x *(struct __jmp_buf_tag*)buf` 逐槽比对。
**失败分支**：落地即崩就回到 Step 2 复核偏移；能控制 `rip` 但拿不到 shell 则回到 Step 4 换 gadget 或补栈对齐。
**判据**：连续三次运行命中同一落地地址，且远端 libc 哈希与本地一致。

## 常见变体与绕过

- **栈上相邻溢出**：`jmp_buf` 紧跟可溢出缓冲区，一次写穿同时改 `rip` 与 `rsp` 槽；判据是崩溃时 `RIP` 等于 payload 里的地址而函数本身从未 `ret`。
- **堆上 UAF**：`jmp_buf` 由 `malloc` 分配，释放后同尺寸 chunk 被用户数据复用；判据是 `longjmp` 读到的槽位等于写入的填充字节。
- **两段式栈迁移**：先用 `rsp` 槽把栈搬到 bss/堆上的假栈，再用 `rip` 槽跳 pivot gadget；判据是落地后 `RSP` 落在选定的地址区间。
- **one_gadget 直跳**：`rip` 槽直接填 libc 里的 one_gadget，靠 `rdi = &jmp_buf` 满足约束；判据是候选约束里恰好允许一个可控指针。
- **掩码伪造**：把 `__mask_was_saved` 置 1 并构造 `__saved_mask`，让 `siglongjmp` 恢复出"信号未阻塞"的状态；判据是后续能收到此前被屏蔽的信号。
- **多 `jmp_buf` 选靶**：函数里嵌套多层 `setjmp`，只有最外层会在错误路径上被 `longjmp`；判据是断点命中时 `longjmp` 的第一个参数指向哪一块。
- **pthread 取消缓冲**：`pthread_cancel` 内部用 `__pthread_unwind_buf_t`，其中嵌了 `jmp_buf`；判据是程序有 `pthread_cancel` 且崩溃落在 `__pthread_unwind`。
- **musl 目标误用偏移**：把 glibc 的 0x38 当 `rip` 抄到 musl 上，实际改到 `__fl`；判据是 `longjmp` 落地地址与 payload 完全无关。

## 工具与脚本模板

先定性再定量，命令按下面的顺序跑；缺少某个工具时用等价手工法替代，不要跳过定性步骤。

    - `checksec --file=./chall`：先看 PIE、RELRO、canary 与 CET 标记，决定偏移是否要加基址。
    - `objdump -d -M intel ./chall | grep -E '<(_setjmp|__sigsetjmp|longjmp|__longjmp_chk)@plt>'`：定位调用点与 `jmp_buf` 的取址指令。
    - `nm -D ./chall | grep -i jmp`：确认导入的是 `_setjmp` 还是 `__sigsetjmp`，两者掩码行为不同。
    - `readelf -sW ./libc.so.6 | grep -E ' (longjmp|__longjmp_chk|__sigsetjmp)$'`：核对目标 libc 的符号与实现分支。
    - `gdb -q ./libc.so.6 -ex 'p sizeof(struct __jmp_buf_tag)' -ex 'p &((struct __jmp_buf_tag*)0)->__jmpbuf[7]'`：直接问编译器要大小与 `rip` 槽偏移。
    - `gdb -q ./chall` 内 `p/x *(struct __jmp_buf_tag*)$buf`：运行时打印整块结构，比手算靠谱。
    - `pattern_create 400` 配合 `pattern_offset`：量出从缓冲区到 `jmp_buf` 基址的距离。
    - `ROPgadget --binary ./chall | grep -E 'pop rsp ; ret|leave ; ret'`：找迁移第一跳。
    - `one_gadget ./libc.so.6`：列出候选，再按 `rdi`/`rsi` 与栈对齐约束过滤。
    - `pahole -C __jmp_buf_tag ./libc.so.6`：有调试信息时直接导出成员偏移与填充。
    - `gdb` 里 `b longjmp` 加 `x/8gx $rdi`：确认断点命中时槽位是否已被污染。
    - `set follow-fork-mode child`：多进程目标里让 gdb 跟住真正触发 `longjmp` 的子进程。

```python
from pwn import *
libc = ELF("./libc.so.6")
JB = 200                       # __jmp_buf_tag 在 x86_64 下的大小
fake = 0x404800                # bss 上的假栈基址
payload  = b"A" * off          # 覆盖到 jmp_buf 的偏移, off 由 cyclic 求出
payload += p64(0) * 6          # rbx rbp r12 r13 r14 r15
payload += p64(fake + 0x100)   # rsp 槽：迁移目标
payload += p64(pop_rdi_ret)    # rip 槽：第一跳
p.sendline(payload)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `RIP` 已是 payload 地址，落地即 `SIGSEGV` 且落点报 `movaps` | 假栈没做 16 字节对齐，`system` 里的 `movaps` 要求对齐 | 假栈地址取 16 对齐，并在链首放一个 `ret` 消化多余的 8 字节 |
| 溢出后没走到 `longjmp`，程序在别处先崩 | `jmp_buf` 与返回地址之间的 canary 或临时对象先被写坏 | 只写到 `jmp_buf` 边界，或用 pattern 求最小必要写入长度 |
| `longjmp` 报 `uninitialized stack frame` 并 abort | 命中 `__longjmp_chk`，目标栈指针比当前栈指针更靠内 | 让 `rsp` 槽指向更高地址的外层帧，或直接跳出当前栈 |
| 偏移本地对、远端全错 | 远端 libc 或 musl 版本不同，结构体大小与槽序变了 | 泄露 libc 版本或哈希，按目标重算，别复用本地常量 |
| CET 机器上"劫持成功"但立刻 #CP | 影子栈弹栈量按伪造的 `rsp` 计算，对不上真实影子栈 | 先确认是否启用影子栈，再改走合法调用链或放弃该原语 |
| 多线程目标里 `longjmp` 到别的线程栈 | `jmp_buf` 只在同线程内有效，跨线程跳转是 UB | 确认 `setjmp` 与 `longjmp` 同线程，或换线程内的写原语 |

- 验证：`p/x *(struct __jmp_buf_tag*)buf` 的第 7 个 `long` 应等于你写入的地址，否则偏移算错。
- 验证：在 `longjmp` 下断点，用 `finish` 前后比较 `$rsp`，确认它变成了 `rsp` 槽里的值。
- 验证：先用只含 `0x41` 的 payload 跑一遍，确认崩溃点落在间接跳转处而不是溢出函数内部。
- 验证：本地与远端 `longjmp` 的反汇编应一致（比对 `jmp *%rdx` 附近字节），不一致则重新取偏移。
- 验证：payload 里所有地址都基于运行时基址计算，先在关闭 ASLR 下打通，再开 ASLR 复测一次。

## 进阶方向

- aarch64 上 22 槽布局的版本差异：哪些 glibc 版本把 `x30` 做了 `PTR_MANGLE`，脱壳后如何还原。
- musl 的 `__fl` 与 `__ss` 语义：`sigsetjmp(env, 0)` 之后 `__ss` 是否保留上一次内容，能否被复用。
- CET 影子栈下 `incsspq` 的弹栈量如何计算，伪造成本与"差值合法"的可行区间。
- `pthread_cancel` 的 `__pthread_unwind_buf_t` 与普通 `jmp_buf` 的字段差异，能否用它做取消路径劫持。
- C++ `__cxa_throw` 的 LSDA 与 `longjmp` 混用时，哪些帧会被静默跳过、哪些会 abort，边界在哪。
- `__longjmp_chk` 的检查边界：目标地址落在栈区间之外时为何直接放行，这条规则能否被反向利用。
- 内核 `rt_sigprocmask` 只吃 8 字节掩码，剩下 120 字节的 `__saved_mask` 在 glibc 内部还有没有别的读者。
- 能否用一次 `setjmp` 的返回值差异做侧信道，判断 `longjmp` 是否被调用过（比如靠返回值区间反推路径）。

## 参考来源

- glibc Manual：Non-Local Exits 章节
- glibc 源码：`setjmp/longjmp.c` 与 `sysdeps/x86_64/__longjmp.S`
- System V ABI：AMD64 Processor Supplement（寄存器与栈约定）
- POSIX.1：`sigsetjmp` / `siglongjmp` 行为规范
- Intel CET 规范（影子栈与 IBT 对间接跳转的约束）
- musl libc 源码：`src/setjmp/x86_64` 与 `arch/x86_64/bits/setjmp.h`
