---
title: "CTF Pwn - 内核栈溢出与栈迁移（stack pivot）"
categories: ["pwn"]
topics:
  - "内核栈布局与中断帧"
  - "canary 泄漏与绕过"
  - "xchg rsp 型 gadget 与 pivot"
  - "KPTI 下的 ret2usr 限制"
signals:
  - "内核模块 copy_from_user 到固定大小栈缓冲区且长度可控"
  - "oops 日志显示栈帧里有可控字节序列"
  - "程序提供 /proc 接口读写或 ioctl 参数直接落到栈"
  - "题目给了 vmlinux 与启动脚本"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 内核栈溢出与栈迁移（stack pivot）

> **适用版本**：Linux 5.4–6.12 的 x86_64 CTF 内核题，典型组合是 STACKPROTECTOR_STRONG + SMEP/SMAP + KPTI；帧偏移与 trampoline 位置随构建变化，需实测
> **最后更新**：2026-12-10
> **覆盖**：内核栈帧结构、canary 与 KASLR 信息泄漏、pivot gadget 挑选、SMEP/SMAP/KPTI 下的绕行、提权收尾
> **参考**：内核文档 x86 Kernel Stacks / Kernel Entries、kernel.org 源码树、CTF Wiki 内核 pwn 章节、ROPgadget 仓库、QEMU gdbstub 文档

**与既有文章的分工**：`pwn-kernel-heap-cross-cache.md` 讲 SLUB freelist 与跨 cache 的堆原语，`pwn-stack-rop.md` 讲用户态的栈溢出与 ROP 基础；本文只处理「一次落在内核栈上的越界写」，以及随后把执行流迁到可控内存的收尾。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

**信号一：固定栈缓冲区 + 可控长度**
模块里出现 `char buf[0x40]` 这类栈数组，紧接着 `copy_from_user(buf, arg, len)` 且 `len` 来自用户、没有与 `sizeof(buf)` 比较。这类代码在 ioctl 的 `_IOW` 分支和 `write` 回调里最常见。反汇编特征是 `sub rsp, 0xNN` 之后直接调用 `_copy_from_user`，中间没有 `cmp`。

**信号二：oops 里出现可控字节序列**
崩溃日志的 `RSP: 0018:ffffc90000...` 附近，`x/20gx` 或日志里能看到自己填的 `41 41 41 41`。这说明溢出已经踩到返回地址或栈上指针，只是值不对。凡是能把 oops 逐次读回来（`dmesg` 可读、题目不 panic），就可以把内核当成「带反馈的 oracle」来对偏移。

**信号三：/proc 接口读写或 ioctl 参数直接落到栈**
题目在 `/proc` 下开了读写接口，或 `unlocked_ioctl` 里直接把用户指针当内核指针用。`read` 路径常伴随 `copy_to_user` 把未初始化栈内容读回，这既是 canary 泄漏面，也是内核基址泄漏面。

**信号四：题目给了 vmlinux 与启动脚本**
附件里有 `vmlinux`（带符号）、`bzImage`、`rootfs.cpio.gz`、`run.sh`。有符号 vmlinux 意味着 gadget、`commit_creds`、trampoline 都能直接算偏移；启动脚本里的 `-append` 决定 KASLR、KPTI、`panic_on_oops` 是否开启，必须逐字读。

**信号五：栈上局部变量在返回前被读回**
同一函数里既有写（`copy_from_user`）又有读（`copy_to_user`），或者 `snprintf` 之后整块回传。这说明存在「不溢出也能泄漏」的路线：先读 canary 与返回地址，再打第二次。

**Triage 决策（按序命中即停）：**

1. 读到 `nokaslr` 或 `kptr_restrict=0`、且 `/proc/kallsyms` 可读 → 直接拿基址，跳过所有泄漏步骤。
2. 存在 copy_to_user 回读面 → 先做泄漏（canary + 内核基址），走标准 ROP。
3. 无泄漏面但有 oops 回显、`panic_on_oops=0` → 逐字节爆破 canary，再打返回地址。
4. 溢出距离短、栈上放不下整条链 → 用 pivot gadget 迁到固定低地址 mmap 区。
5. 上述都不通 → 转 ret2pt_regs 复用 syscall 帧，或回退堆路线看 `pwn-kernel-heap-cross-cache.md`。

---

## 核心知识点

### 1. 内核栈与用户栈的根本差异

内核栈只有 `THREAD_SIZE` 大小，x86_64 默认 16KB（4 页，KASAN 下 32KB），从 `task->stack` 顶端向下生长。4.9 之后 `thread_info` 被移进 `task_struct`（`CONFIG_THREAD_INFO_IN_TASK`），栈上只剩 `pt_regs` 与普通栈帧，`current` 改由 per-CPU 的 `current_task` 取得，不再用栈指针掩码。syscall 入口会在栈顶现场构造 `pt_regs`；中断/异常则由 CPU 先压 `SS/RSP/RFLAGS/CS/RIP`，再由入口代码补齐通用寄存器。

```c
/* arch/x86/include/asm/ptrace.h，按地址从低到高 */
r15 r14 r13 r12 bp bx r11 r10 r9 r8 ax cx dx si di orig_ax  /* 通用寄存器 */
ip cs flags sp ss                                           /* iret 帧，返回用户态时被直接消费 */
```

返回用户态统一经过 `swapgs_restore_regs_and_return_to_usermode`：先 `POP_REGS` 恢复通用寄存器，再以 `mov %rsp, %rdi` 取到 iret 帧拷到 trampoline 栈，切回用户 CR3，最后 `swapgs; iretq`。这也是所有 KPTI 收尾写法的锚点。

失败分支：照老文章用 `rsp & ~0x3fff` 反推 `thread_info`/`current`，在现代内核上算出来的是 `pt_regs` 附近的地址，读到的全是可控字节，后续判断全错。

### 2. canary：一个引导期常量

内核 canary 存在 per-CPU 的 `fixed_percpu_data.stack_canary`，启动时由 `get_random_canary()` 生成一次，所有 CPU、所有进程共用同一个值，且最低字节恒为 `0x00`。函数序言里表现为 `mov %gs:0x28, %rax`（旧构建的固定偏移）或对 per-CPU 符号的读取，两者等价。

```c
char buf[0x40];                    /* 模块栈上的缓冲区 */
copy_from_user(buf, arg, len);     /* len 未校验，直接越界写 */
/* 低址 -> 高址：buf[0x40] | canary(8) | saved rbp(8) | saved rip(8) */
payload = b"A" * 0x40 + canary + p64(0) + p64(pivot);
```

`CONFIG_STACKPROTECTOR_STRONG` 只给「含数组或取地址局部变量」的函数插桩，因此模块里常能找到不带 canary 的薄 wrapper；`CONFIG_STACKPROTECTOR`（basic）覆盖面更窄。泄漏途径有三条：格式化字符串（4.15 起 `%p` 被 hash，`%px` 才原样）、未初始化栈的 `copy_to_user` 回读、oops 里的栈 dump。都不可用时才做逐字节爆破：fork 子进程每次试一个字节，猜错则 oops 杀掉子进程，父进程读回结果继续；最低字节已知，实际只需爆破 7 字节。

失败分支：爆破依赖 oops 只杀当前 task，若 `panic_on_oops=1` 或题目在崩溃后重启整机，几百次尝试会把环境打断，只能回头找泄漏面。

### 3. pivot gadget：把 rsp 换成自己可控的地址

内核 `.text` 体量巨大，gadget 密度远高于用户态，但可用的 pivot 只有几类。搜索命令按指令过滤，避免几十万条输出刷屏：

`ROPgadget --binary vmlinux --only "xchg|ret" | grep "xchg eax, esp"`、`ROPgadget --binary vmlinux --only "leave|ret"`、`ROPgadget --binary vmlinux --only "pop|ret" | grep "pop rdi"`；ropper 等价写法 `ropper --file vmlinux --search "xchg eax, esp"`。

- `xchg eax, esp; ret`：只交换 32 位，写入 ESP 时零扩展到 RSP，于是栈落到低 4GB 内某个用户可控地址。前提是执行到它时 RAX 已经由 `pop rax` 填好，链从该地址 +0 开始被 `ret` 消费。用户态要提前 `mmap(0x10000000, 0x1000, PROT_READ|WRITE|EXEC, MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)`，地址须高于 `mmap_min_addr`。
- `leave; ret`：语义是 `mov rsp, rbp; pop rbp; ret`。溢出必须覆盖 saved rbp 为目标地址，链从目标地址 +8 开始（前 8 字节被 `pop rbp` 吃掉）。要求溢出能覆盖到 rbp，比只改返回地址多 8 字节。
- `push rXX; ret`：把寄存器值压栈后立即返回，等价 `jmp rXX`，常用来直接调用 RAX 里的函数指针，或把已知地址塞进栈。
- `add rsp, 0xNN; ret`：栈上已有关键数据、只想跳过一段时用，配合 `pop` 序列调整对齐。

在 RETHUNK 内核上 `ret` 可能被替换成 `jmp __x86_return_thunk`，标准 gadget 搜不到，需要把 `--only` 放宽到 `xchg|jmp`、`pop|jmp`。

失败分支：链放在用户页却没先关 SMAP，第一次 `ret` 就缺页（CR2 是用户地址）；或 `pop rax` 之后又被别的 gadget 覆盖了 RAX，`xchg eax, esp` 把栈迁到随机低地址。

### 4. 提权收尾：commit_creds 与 KPTI trampoline

最短的提权链是 `commit_creds(prepare_kernel_cred(0))`：`pop rdi; ret` 传 0 给 `prepare_kernel_cred`，再用 `mov rdi, rax; ...; ret` 把返回值转进 `commit_creds`。若内核导出 `init_cred`，直接 `commit_creds(&init_cred)` 能省掉前半段，但要确认 `init_cred` 没有被只读保护挡住。

```python
chain  = flat([pop_rdi, 0, prepare_kernel_cred])
chain += flat([mov_rdi_rax, commit_creds])
chain += flat([kpti_tramp, 0, 0, user_shell,
               0x33, 0x202, user_sp, 0x2b])
```

返回用户态有两种走法。走法一（KPTI 开启时的标准做法）：跳到 `swapgs_restore_regs_and_return_to_usermode` 里 `POP_REGS` 之后、`mov %rsp, %rdi` 那条指令，栈上依次摆 `dummy_rdi、dummy_orig_ax、rip、cs、rflags、rsp、ss` 七个 qword；这个偏移常被写成 `+22`/`+0x16`，但不同构建差很多，必须自己 `objdump` 核对。走法二：KPTI 关闭（启动参数 `nopti`/`pti=off`）或自己先用 gadget 把 CR3 切回用户页表时，直接用 `swapgs; iretq`；CS 用 `0x33`、SS 用 `0x2b`、rflags 用 `0x202`。

没有 KPTI 的老题还可以走 shellcode：`mmap` 一段 RWX，写入 `mov rdi, 0; mov rax, prepare_kernel_cred; call rax; mov rdi, rax; mov rax, commit_creds; call rax; swapgs; iretq`，把返回地址直接指向这段用户页。该写法要求 SMEP 已关且无 KPTI，否则第一步就 #PF。

失败分支：帧里少写一个 dummy，或 CS 误用 32 位的 `0x23`，iret 直接 #GP；KPTI 仍开着却用 `swapgs; iretq`，用户态第一条指令就崩。

### 5. SMEP/SMAP/KPTI/FGKASLR 下的收尾顺序

SMEP 是 CR4 的 bit20，SMAP 是 bit21。经典写法是 `pop rdi; <cr4 值>; native_write_cr4`，值常用 `0x6f0`（不含 SMEP/SMAP 的默认位）。但较新内核给 CR4 加了 pinning：`native_write_cr4` 会拒绝清掉被 pin 的位，并打印警告，SMEP 实际上仍然开着。此时要改用 `mov cr4, rXX; ...; ret` 这类直接写控制寄存器的 gadget，绕过 `native_write_cr4` 的校验。

```python
rop  = flat([pop_rdi, 0x6f0, native_write_cr4])  # 清 SMEP(20)/SMAP(21)
rop += flat([pop_rax, user_chain_low32])         # 目标必须在 4GB 内
rop += flat([xchg_eax_esp_ret])                  # rsp = eax，完成迁移
```

顺序不能颠倒：SMAP 拦的是内核读用户数据，所以 `pivot` 到用户链之前必须先关 SMAP，而关 SMAP 的短链只能先跑在内核栈上。KPTI 并不阻止把栈迁到用户页（kernel CR3 仍映射用户空间，`copy_from_user` 依赖这点），它拦的是「不切 CR3 就回用户态」，因此收尾必须走 trampoline。FGKASLR 打乱函数级顺序，gadget 的绝对偏移每次启动都变，`ROPgadget` 在静态 vmlinux 上给的偏移不能直接用，只能以「某函数基址 + 函数内固定偏移」的方式定位。

失败分支：在 5.3+ 内核上仍用 `native_write_cr4(0x6f0)`，日志出现 pinned 位告警而 SMEP 依旧生效，随后 `ret` 到用户页立刻 #PF。

### 6. 调试：qemu gdbstub 与 oops 读法

`qemu-system-x86_64 -s -S` 是最省事的组合：`-s` 在 1234 端口开 gdbstub，`-S` 让 CPU 停在第一条指令等连接。调试期建议加 `nokaslr`，让 `vmlinux` 的链接地址直接可用；正式复现再去掉，验证真实偏移。完整命令行与 gdb 连接串见「工具与脚本模板」里的模板二，两者配合使用。

`add-symbol-file` 的第二个参数是内核加载基址：KASLR 关闭时是 `0xffffffff81000000`，开启时必须用 oops 或 `/proc/kallsyms` 反推 slide 后修正。模块符号用 `add-symbol-file mod.ko <模块基址>`，基址从 `/proc/modules` 或 oops 的 `Modules linked in` 附近取。oops 里 `RIP: 0010:mod_write+0x1a/0x40` 给出崩溃点，`RSP: 0018:ffffc900...` 给出栈顶，`Call Trace` 从下往上是调用链，`CR2` 是缺页地址——它比 RIP 更能区分「链写错了」还是「目标地址压根没映射」。在 gdb 里 `x/40gx $rsp` 直接看栈帧，比对 canary 位置。

失败分支：断点不命中、反汇编明显错位，多半是忘了 KASLR slide，或把 `bzImage` 当成了带符号镜像（解压后的内核实地址与链接地址差一个 slide），此时 `info registers rip` 与断点地址一对就暴露了。

---

## 攻击链与解题流程

### Step 1：核对保护与运行参数

**目的**：先确定 canary、SMEP/SMAP、KPTI、KASLR、`panic_on_oops` 的实际状态，决定后面走泄漏还是爆破。

**命令**：`cat /proc/cmdline`、`cat /proc/sys/kernel/panic_on_oops`、`zcat /proc/config.gz | grep -E "STACKPROTECTOR|RANDOMIZE_KSTACK|PAGE_TABLE_ISOLATION|FG_KASLR|RETHUNK"`，再逐字读 `run.sh` 的 `-append`。

**失败分支**：容器里没有 `/proc/config.gz` 就改看 `vmlinux` 的 `IKCONFIG` 段，或直接 `strings vmlinux | grep -i "stack protector"`；`panic_on_oops` 为 1 时爆破路线直接放弃。

### Step 2：定位溢出点与偏移

**目的**：算出 `buf` 到 canary、canary 到返回地址的精确距离，并确认该函数是否插桩。

**命令**：`objdump -d mod.ko | grep -B2 -A6 "_copy_from_user"` 看 `sub rsp, 0xNN` 与 `mov %gs:0x28` 是否存在；在 gdb 里 `b *mod_write+offset` 后 `x/40gx $rsp`，用填充图案（`A` 段 + `B` 段）定位边界。

**失败分支**：找不到 `%gs:0x28` 说明该函数无 canary，可直接覆盖返回地址；若偏移每次差 0x10 的整数倍，多半是 `RANDOMIZE_KSTACK_OFFSET` 在起作用，先在启动参数里关掉再量。

### Step 3：取 canary 与内核基址

**目的**：把两个随机量变成常量，后面所有 gadget 地址才能算出来。

**命令**：优先走回读接口（`read(fd, buf, n)` 拿未初始化栈）；其次格式化字符串 `%px`；最后才是 fork 逐字节爆破。基址用 `/proc/kallsyms`（`kptr_restrict=0`）、oops 里的 `RIP`，或模块 `.text` 泄漏地址反推。

**失败分支**：`/proc/kallsyms` 全是 0 说明 `kptr_restrict=1/2`，转 oops 泄漏；canary 爆破到第 1 字节就整机重启，说明 `panic_on_oops=1`，爆破不可用，回到「识别与 Triage」的信号二/信号五找真正的泄漏面。

### Step 4：组链并完成 pivot

**目的**：在受限栈空间里先关 SMEP/SMAP，再把栈迁到用户可控区，跑完整提权链。

**命令**：`ROPgadget --binary vmlinux --only "pop|ret" > gadgets.txt` 后按需 grep；payload 用 pwntools 拼，先发「填充 + canary + 保存 rbp + pivot gadget」，确认能稳定落到用户链首地址。

**失败分支**：落到用户链后第一条就崩，看 CR2 是否用户地址——是则 SMAP 没关；若 CR2 是内核地址，说明 pivot 的目标地址算错（RAX 被覆盖或没做零扩展）。

### Step 5：收尾回用户态并验证

**目的**：拿到 root 并确认不是「看起来成功」。

**命令**：`commit_creds` 之后走 trampoline 回用户态，执行 `getuid()`、`setuid(0)`、`cat /flag`；连续跑 5 次确认稳定，记录 canary 偏移、slide、trampoline 偏移。

**失败分支**：`getuid()` 仍是 1000 说明 `commit_creds` 没生效（返回地址被 canary 挡回或链错位）；`getuid()==0` 但 `cat /flag` 权限不足，检查是否只提了有效 uid 而没提 `fsuid`，或 flag 在 initramfs 里需要另外的路径。

---

## 常见变体与绕过

- `CONFIG_RANDOMIZE_KSTACK_OFFSET`（5.13+，6.x 默认开）：每次 syscall 入口把栈随机下移 0–1023 字节（16 对齐），写死的溢出偏移全部失效，需先用越界读量出当次偏移，或加 `randomize_kstack_offset=off`。
- `CONFIG_VMAP_STACK`：内核栈在 vmalloc 区，栈底有 guard page，溢出到底直接 oops 而不是踩坏别的栈——这反而让「子进程试错、父进程读结果」的爆破判定更干净。
- RETHUNK/RETPOLINE：编译期把 `ret` 换成 `jmp __x86_return_thunk`，ROPgadget 搜不到常规结尾，需接受 thunk 结尾的 gadget，或改用 `__x86_indirect_thunk_*` 做 JOP。
- FGKASLR：函数顺序每次启动重排，gadget 绝对偏移不稳定；以「已知函数基址 + 函数内偏移」为锚，或干脆走 ret2pt_regs 不依赖大量 gadget。
- `CONFIG_INIT_STACK_ALL_ZERO` / `INIT_ON_ALLOC`：未初始化栈被清零，回读泄漏 canary 的路子失效，只剩格式化字符串与爆破。
- 模块带签名或只读：不能改 `.ko`，但 vmlinux 里的 gadget 与符号照常可用，偏移靠 oops 反复对；`noinstr` 段与内联汇编函数常无 canary，是优先找的落点。

---

## 工具与脚本模板

**模板一：payload 生成（pwntools）**

`slide` 是泄漏地址与链接地址之差；`P(off)` 把 `nm` 与 ROPgadget 落到笔记里的偏移常量（`pop_rdi`、`mov_rdi_rax`、`kpti_tramp` 等）换算成运行地址，这样换一次启动只改 `leak_base`。

```python
slide = leak_base - 0xffffffff81000000
P     = lambda off: slide + off           # off 来自 nm / ROPgadget
def build(canary, user_sp):
    c  = flat([P(pop_rdi), 0, P(prepare_kernel_cred)])
    c += flat([P(mov_rdi_rax), P(commit_creds)])
    c += flat([P(kpti_tramp), 0, 0, shell, 0x33, 0x202, user_sp, 0x2b])
    return b"A" * 0x40 + p64(canary) + p64(0) + c
```

**模板二：qemu 与 gdb 联调**

`-s` 开 gdbstub、`-S` 冻结等待、`-nographic` 把串口接到终端、`nokaslr` 让符号地址直接可用；`add-symbol-file` 的地址必须与 `-kernel` 实际加载基址一致。

```bash
qemu-system-x86_64 -s -S -m 256M -kernel bzImage -initrd rootfs.cpio.gz \
  -append "console=ttyS0 nokaslr" -nographic
gdb -q -ex "add-symbol-file vmlinux 0xffffffff81000000" \
    -ex "target remote :1234" -ex "b *mod_write+0x33" -ex "c"
```

**模板三：一次性侦察命令**

`nm vmlinux | grep -E "commit_creds|prepare_kernel_cred|swapgs_restore"` 先确认符号存在；`ROPgadget --binary vmlinux --only "xchg|ret" | grep "xchg eax"` 找 pivot；`strings bzImage | grep -i "Linux version"` 核对内核版本。三条命令的输出都记进同一个笔记，后面偏移对不上时按版本回溯。

---

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 canary 整 8 字节都覆盖成填充 | oops 打印 `Kernel stack is corrupted`，崩溃点在函数返回前 | 必须原样写回 canary；最低字节已知为 `0x00`，其余 7 字节靠泄漏或爆破 |
| pivot 目标地址 ≥ 4GB | `xchg eax, esp` 后 RSP 落在未映射区，CR2 是垃圾值 | 用 `MAP_FIXED` 映射到 `0x10000000` 一类低地址，且高于 `mmap_min_addr` |
| 用户页上放链却没关 SMAP | 第一次 `ret` 就缺页，CR2 是用户地址 | 先在内核栈短链里写 CR4 关 SMAP，再执行 pivot |
| KPTI 仍开着就用 `swapgs; iretq` | 回用户态立即 SIGSEGV 或整机静默 | 改走 `swapgs_restore_regs_and_return_to_usermode`，自己排 7 个 qword |
| iret 帧少写一个 dummy | iret #GP，CS/RFLAGS 变成垃圾 | 帧固定为 `rdi、orig_ax、rip、cs、rflags、rsp、ss` 七项 |
| 偏移写死不考虑随机化 | 换一次启动就崩，KASAN 下整体再偏 0x200 | `RANDOMIZE_KSTACK_OFFSET`/KASAN 会改布局，用泄漏或显式关掉随机化 |

---

## 进阶方向

- ret2pt_regs：复用 syscall 入口已压好的 `pt_regs`，省掉自建 iret 帧，对栈空间紧张的题特别有效。
- RETHUNK 内核里的 JOP：用 `__x86_indirect_thunk_*` 串起 `push rXX; jmp thunk`，绕开 `ret` gadget 短缺。
- FGKASLR 下的 gadget 定位：以函数内相对偏移为锚，配合一次任意读或 oops 泄漏，把绝对偏移逐次重建。
- 把栈溢出降级成任意读：只改长度字段或局部指针，先做信息泄漏，再转 `pwn-kernel-heap-cross-cache.md` 的堆原语组合。
- 用 `kprobe`/`perf` 或自建模块在内核里量栈偏移，比反复 oops 更快，但需要题目允许加载模块。

---

## 参考来源

1. Linux 内核文档：x86 Kernel Stacks — https://docs.kernel.org/arch/x86/kernel-stacks.html，访问于 2026-12-10
2. Linux 内核文档：Kernel Entries（对应 Documentation/x86/entry_64.rst）— https://docs.kernel.org/arch/x86/entry_64.html，访问于 2026-12-10
3. kernel.org 源码树：arch/x86/entry/entry_64.S — https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/x86/entry/entry_64.S，访问于 2026-12-10
4. CTF Wiki：Linux 内核 pwn 基础知识 — https://ctf-wiki.org/pwn/linux/kernel-mode/basic-knowledge/，访问于 2026-12-10
5. ROPgadget 仓库 — https://github.com/JonathanSalwan/ROPgadget，访问于 2026-12-10
6. QEMU 文档：GDB usage — https://www.qemu.org/docs/master/system/gdb.html，访问于 2026-12-10