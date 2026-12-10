---
title: "CTF Pwn - CET 与影子栈：控制流保护下的 ROP 突围"
categories: ["pwn"]
topics:
  - "shadow stack 与 IBT 机制"
  - "SSP 页与 WRSS 指令"
  - "禁用与检测判据"
  - "绕过面与降级路线"
signals:
  - "二进制含 `endbr64` 且 ret 触发 #CP 崩溃"
  - "崩溃地址正常但进程被 SIGSEGV/SIGILL 杀掉"
  - "题目说明启用了 CET/shadow stack"
  - "ldd 能看到 libc 里 `__libc_start_call_main` 带 endbr"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - CET 与影子栈：控制流保护下的 ROP 突围

> **适用版本**：Linux 6.6+（用户态影子栈自 6.6 起支持）、glibc 2.32+（含 `glibc.cpu.x86_*` tunable）、GCC 13/Clang 17 的 `-fcf-protection`；标"需实测"处必须本机复现
> **最后更新**：2026-12-10
> **覆盖**：CET 两个子特性、SSP 页与合法写入途径、检测与交叉判据、CTF 中的关闭与绕过路线
> **参考**：Intel SDM、Linux 内核 x86 影子栈文档、glibc Wiki、LLVM 与 GCC 的 cf-protection 文档

**与既有文章的分工**：本文只讲 CET 这两层保护本身如何判定、如何降级；栈溢出到 ROP 链的基本构造、canary/ASLR 等前置条件见 `pwn-stack-rop.md`，与之配合的时序、缓存类信息泄露见 `pwn-side-channel.md`。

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

**信号一：`endbr64` 满屏**：`objdump -d` 里每个函数入口都有 `endbr64`，说明编译期开了 `-fcf-protection` 的 IBT 分支。这只证明"二进制想做 IBT"，是否真正启用要看运行期状态，不能单独下结论。

**信号二：ret 崩在一个完全合法的地址**：覆写返回地址后填的明明是可执行的 gadget 或函数入口，进程却直接死。普通栈溢出会崩在非法地址上，而影子栈不匹配是"地址合法但被拒绝"，这是最典型的 CET 指纹。

**信号三：崩在 `main` 返回的瞬间**：`__libc_start_call_main` 调用 `main` 后那条 `ret` 是常见的第一个受害者，因为它在 glibc 里且不可绕。若栈上布局正常、只改了 `main` 的返回地址，崩点就落在这里。

**信号四：信号号反直觉**：同一条链在本机是 SIGSEGV、在远程是 SIGILL。`#CP`（Control Protection）的上报方式随内核版本与配置不同，可能带 `SEGV_CPERR`，也可能表现为 SIGILL，不能拿信号号当唯一判据。

**信号五：题目描述或镜像里有 CET 字样**：出题人在 Dockerfile 里加 `-fcf-protection=full`、或在 README 里写"启用了 shadow stack"。这类题通常还配了固定的内核版本，务必按题目镜像复现而不是按本机。

Triage 决策（按序命中即停）：

1. 先查 ELF 属性：`readelf -n` 有无 `GNU_PROPERTY_X86_FEATURE_1_*` 的 SHSTK/IBT 位。
2. 再查运行期：`/proc/<pid>/status` 的 `x86_Thread_features` 是否出现 `shadow_stack`/`ibt`。
3. 跑一次"合法地址覆写 ret"的对照实验，看信号与 `dmesg` 里的 `control protection fault`。
4. 用一次间接 `call`/`jmp` 劫持对照，区分是 SHSTK 还是 IBT 在拦。
5. 两条都确认后，按 `## 攻击链与解题流程` 的 Step 4 选降级路线，别再试 ret 链。

## 核心知识点

### 1. 两个子特性：SHSTK 与 IBT 各自独立

CET 不是"一个开关"，而是两个互不相干的机制打包在同一个 CPUID 特性族里。

- 影子栈（SHSTK）：硬件维护一份返回地址的影子副本，`call` 时两份同时压入，`ret` 时弹出并比对，不一致抛 `#CP`。它只约束 `ret`，对 `jmp`、`call`、内存里的函数指针一概不管。
- IBT：所有间接 `call`/`jmp` 的目标必须以 `endbr64`（64 位）/`endbr32`（compat 模式）开头，否则 `#CP`。它只约束间接跳转的落点，完全不看栈。

两者按线程独立开关，一个进程完全可以只开其中一个。glibc 把这两件事拆成 `glibc.cpu.x86_shstk` 与 `glibc.cpu.x86_ibt` 两个 tunable，就是最直接的证据。CTF 里遇到"ret 崩、jmp 正常"或"jmp 崩、ret 正常"，先按这个二分定位。

```asm
0000000000401176 <vuln>:
  401176: f3 0f 1e fa        endbr64        # IBT：间接跳转必须落在这里
  40117a: 55                 push   %rbp
  40119b: e8 60 ff ff ff     call   401100 <gets@plt>
  4011a0: c3                 ret            # SHSTK 不一致 -> #CP，chain 不进 gadget
# 同一份产物里 endbr64 出现在每个函数入口，是最快的 IBT 指纹
```

失败分支：把 `#CP` 一律当成"栈溢出踩坏了返回地址"，于是反复调偏移，而真实原因是地址合法但被影子栈拒绝。

### 2. 状态与布局：IA32_U_CET / IA32_S_CET 与 SSP 页

每线程的 CET 状态落在 MSR 上：`IA32_U_CET`（用户态）与 `IA32_S_CET`（内核态）各有一组语义相同的开关位，最常用的是 `SH_STK_EN`（启用影子栈）、`WR_SHSTK_EN`（允许 WRSS 写影子栈）、`ENDBR_EN`（启用 IBT）。

`IA32_PL0_SSP` 到 `IA32_PL3_SSP` 是一组按特权级分开的影子栈指针；用户态实际使用 `IA32_PL3_SSP`，进入内核时硬件切换到 `IA32_PL0_SSP`——这正是内核影子栈不会干扰用户态的原因。

用户进程眼里影子栈就是一段 VMA：`/proc/<pid>/maps` 里带 `[shadow stack]` 标注，PTE 被设成写保护，普通 `mov [ssp], x` 直接 SIGSEGV。所以在 CET 下改返回地址不是"内存写"问题，而是"权限"问题：要么走 WRSS，要么重新装载 SSP。

```text
IA32_U_CET   (0x6a0)  bit0 SH_STK_EN  bit1 WR_SHSTK_EN  bit2 ENDBR_EN
IA32_S_CET   (0x6a2)  ring0 侧同名位，语义一致
IA32_PL3_SSP (0x6a7)  用户态 SSP；PL0..PL2 各特权级各一个
影子栈 VMA            maps 里标 [shadow stack]，PTE 只读
rsp -> 普通栈 0x7ffd..        ssp -> 影子栈 0x7f..
mov %rax,(%ssp)       -> SIGSEGV（写保护，不是 #CP）
```

失败分支：把 SSP 当普通栈指针去 `pop`、`add`、`mov`，第一次写就 SIGSEGV，被误判成"影子栈地址算错了"。

### 3. 合法写入途径：rdsspq / rstorssp / saveprevssp 与 WRSS

- `rdsspq` 读当前 SSP；`incsspq` 按立即数推进 SSP（`setjmp` 存、`longjmp` 恢复时用）。
- `saveprevssp` 把当前 SSP 编码成 restore token；`rstorssp` 从 token 恢复 SSP；`clrssbsy` 清 busy 位。
- `wrssq`/`wrssd` 直接写影子栈内存，**只有 `WR_SHSTK_EN=1` 时才生效**，否则 `#UD`。

`WR_SHSTK_EN` 是 MSR 位，用户态不能 `wrmsr`，只能由内核通过 `arch_prctl` 设置。内核提供 `ARCH_SHSTK_ENABLE`、`ARCH_SHSTK_DISABLE`、`ARCH_SHSTK_LOCK`、`ARCH_SHSTK_UNLOCK`、`ARCH_SHSTK_STATUS` 这组命令，配合 `ARCH_SHSTK_SHSTK`/`ARCH_SHSTK_IBT` 位分别控制两个子特性；这些常量的具体数值随内核头文件版本变动，写死前必须核对本机 `<asm/prctl.h>`。对 CTF 的意义：拿到"能调用任意函数"的原语后，先用 `arch_prctl(ARCH_SHSTK_DISABLE, ARCH_SHSTK_SHSTK)` 关掉影子栈，后续 ret 链就退化成普通 ROP；出题人若加了 `ARCH_SHSTK_LOCK`，这条路会被封死。

```asm
rdsspq  %rax          # 读当前 SSP（Intel 语法 rdsspq rax）
saveprevssp           # 当前 SSP -> restore token
rstorssp -8(%rbp)     # token -> SSP，重新装载
wrssq   %rax, (%rbx)  # 仅 WR_SHSTK_EN=1 时可写影子栈
wrssd   %eax, (%rbx)
incsspq $8, %rax      # SSP 前移一格，setjmp/longjmp 用
```

失败分支：没确认 `WR_SHSTK_EN` 就用 `wrssq` 改影子栈，指令 `#UD`，现场被误读成"gadget 偏移算错了"。

### 4. 检测判据：三条交叉

1. 链接期属性：`readelf -n` 里 `GNU_PROPERTY_X86_FEATURE_1_AND`（显示为 `x86 feature:`）带 `SHSTK`/`IBT` 位。这是 `-fcf-protection` 写进 `.note.gnu.property` 的，只说明"二进制想做 CET"，不说明进程真开了——内核还要求可执行段全部带 `endbr64` 才为 SHSTK 放行。
2. 运行期状态：`/proc/<pid>/status` 的 `x86_Thread_features` 行（部分内核另有 `x86_Thread_features_locked`），出现 `shadow_stack`/`ibt` 即该线程已启用。这是最硬的判据。
3. 崩溃现场：`dmesg` 里的 `control protection fault`（大小写随内核版本，用 `grep -i`），以及 `si_code` 是否为 `SEGV_CPERR`。

两条弱信号做旁证：内核是否编了 `CONFIG_X86_USER_SHADOW_STACK`（用户态支持自 6.6 起才完整，老内核根本没这个选项）、glibc 是否以 `--enable-cet` 编译。

```bash
$ readelf -n ./chall | grep -iA1 'x86 feature'
  x86 feature: IBT, SHSTK
$ grep -i x86 /proc/$(pgrep -f ./chall)/status
x86_Thread_features:	shadow_stack
x86_Thread_features_locked:
$ dmesg -T | grep -i 'control protection' | tail -2
[Thu Dec 10 ..] traps: chall[4127] control protection fault ip:4011a0 ..
```

失败分支：只凭 `readelf -n` 有属性就断定"这题不能打 ret"，实际老内核加未开 CET 的 glibc 根本没启用，白白把整条路线换掉。

### 5. 绕过面：影子栈看不见的那些路径

影子栈的盲区很清楚：它只在 `ret` 时比对"弹出的值与影子副本"，所以凡是不经过 ret、或能让 SSP 与内存重新自洽的路径都能用。

- call-oriented programming（COP）：用 `call [reg]` 取代 `ret` 做链式派发。`call` 时硬件向两个栈同时压地址，天然一致，影子栈看不到任何异常。
- JOP：用 `jmp [reg]` 串联 gadget。IBT 开着时落点必须从 `endbr64` 开始，gadget 筛选条件从"以 ret 结尾"变成"以 endbr64 开头"；`endbr64` 在无 CET 的 CPU 上解码为 NOP，不影响正常执行。
- 先关 CET 再打 ret：任意调用原语加 `arch_prctl(ARCH_SHSTK_DISABLE, ...)`，把后续链降级成普通 ROP。
- `setcontext`/sigreturn 恢复的上下文：glibc 从 `ucontext_t` 恢复 SSP 并重建影子栈入口，`rt_sigreturn` 则按信号帧里的 SSP 字段重建；两处结构可控就等于把 SSP 指向攻击者安排好的位置，后续 ret 比对随之"合法化"（细节随 glibc 版本变化，需实测）。
- 数据面攻击：GOT、函数指针、回调表——影子栈完全不管这些，只要最后用 `call`/`jmp` 触发即可。

```text
# COP：链上每一步都是 call，影子栈不参与
call *0x10(%rbx)        # 目标来自数据段，不来自栈
# IBT 开启时，上面这行的落点首字节必须是 endbr64
# gadget 筛选条件：从"以 ret 结尾"改成"以 endbr64 开头"
ROPgadget --binary ./chall --only 'jmp|call' | grep endbr64 | head
```

失败分支：在开了 IBT 的环境里沿用旧的"ret 结尾 gadget"表，链一跳就 `#CP`，还以为是栈没对齐。

### 6. CTF 现实：先验，再选最短路线

2024 年以后多数题目的 CET 其实是关的，原因很现实：用户态影子栈要 Linux 6.6+，比赛镜像常停在 5.x；glibc 多是未 `--enable-cet` 的发行版包；出题人静态编译时也常忘了加 `-fcf-protection`。所以第一步永远是验证而不是换攻击面。

验证只要两件事：`endbr64` 的密度（计数为 0 说明编译期就没开，IBT 无从谈起），以及跑一次可控的 ret 覆写，看进程是崩在 gadget 上还是崩在 `#CP` 上。对照实验必须填真实存在的 gadget 地址，否则分不清是地址错还是影子栈拦。

真开了 CET，常见可行路线按代价排序：找 SSP 页写原语（WRSS/`rstorssp`）< 改信号帧或 `setcontext` 上下文 < 先调 `arch_prctl` 关 SHSTK < 纯 COP/JOP 重构整条链（最费工）。

```python
from pwn import *
context.log_level = "error"
p = process(["./chall"])
p.sendline(b"A" * 0x28 + p64(0x4011c6))   # 目标填真实存在的 gadget
print("wait:", p.wait())                  # -11 / -4 都可能，须配 dmesg
```

失败分支：用非法地址做实验，崩溃原因在"地址不可执行"和"影子栈拒绝"之间无法区分，结论全废。

## 攻击链与解题流程

### Step 1：确认保护栈与内核能力

**目的**：先分清"编译期有 CET 属性"与"运行期真的启用"，这决定了后面是打 ret 还是换形态。
**命令**：`readelf -n ./chall | grep -i 'x86 feature'`、`uname -r`、`grep -i user_shadow_stack /boot/config-$(uname -r)` 三条并排看。
**失败分支**：`/boot/config-*` 不可读时改查 `/proc/config.gz`，两处都没有就退化成"跑一次看崩溃现场"。

### Step 2：跑基准崩溃，抓现场指纹

**目的**：拿到 `#CP` 的信号号与 dmesg 指纹，作为后续所有判断的基线。
**命令**：固定偏移覆写 ret，记录 `echo $?` 与 `dmesg -T | tail -5`；再用一次间接 `call [reg]` 的劫持做对照。
**失败分支**：容器里 `dmesg_restrict=1` 读不到内核日志时，只能靠信号号加 `/proc/<pid>/status` 推断，结论必须标注"未验证"。

### Step 3：二分判断是哪个子特性在拦

**目的**：ret 崩而间接跳转正常是 SHSTK；间接跳转崩而 ret 正常是 IBT；两者都崩是双开。
**命令**：`ROPgadget --binary ./chall --only 'jmp|call' | grep endbr64` 换掉原链里的 ret 节点试跑。
**失败分支**：双开时单换一种无效，必须两条降级路线一起解，别在原地反复调偏移。

### Step 4：选降级路线

**目的**：把 ret 链换成不触发校验的形态，或直接关掉保护。
**命令**：优先找 `arch_prctl@plt` 与可用的调用原语；没有就找 `setcontext`、`longjmp`、`rt_sigreturn` 的可控上下文；再没有才做 COP 重构。
**失败分支**：`ARCH_SHSTK_LOCK` 已置位时 `DISABLE` 会返回错误而非崩溃，链会停在原地，此时只能走上下文路线。

### Step 5：稳定化与远程对齐

**目的**：让 exploit 在题目容器里可重复，不依赖本机巧合。
**命令**：按题目给的 libc 重算 gadget 偏移（`pwninit`、`libc-database`），最后连跑 10 次统计成功率。
**失败分支**：本地通远程不通，多半是远程内核/glibc 版本不同导致 CET 状态不同，需要在远程侧重做 Step 1–3。

## 常见变体与绕过

- 只开 SHSTK：ret 受限但 `jmp [reg]` 自由，最省事的是 JOP/COP 重构，gadget 选择反而比 IBT 宽松。
- 只开 IBT：ret 链完全可用，只需保证每个间接跳转落点以 `endbr64` 开头，老 ROP 表加一道过滤即可。
- glibc tunable 关闭：`GLIBC_TUNABLES=glibc.cpu.x86_shstk=off:glibc.cpu.x86_ibt=off` 只影响 glibc 自己发起的启用，题目若靠启动脚本注入该变量就是白送。
- 无 `.note.gnu.property`：二进制没有 CET 属性时内核不为其启用 SHSTK（强制模式除外），这类题的保护只是"看起来有"。
- 有 WRSS 原语：直接 `wrssq` 覆盖影子栈里对应的槽位，之后 ret 正常返回，是最"正统"的绕过。
- 容器与老内核：5.x 内核没有用户态影子栈支持，题目描述的 CET 往往只体现在编译产物上，跑起来毫无防护。

## 工具与脚本模板

第一段是三条 triage 命令，任一为空都要在结论里注明。

    readelf -n ./chall | grep -iA1 'x86 feature'      # ELF 是否声明 SHSTK/IBT
    objdump -d ./chall | grep -c endbr64              # 0 = 编译期未开 IBT
    uname -r; grep -i user_shadow_stack /boot/config-$(uname -r)   # 内核能力

第二段做崩溃指纹采样，关键是目标地址必须是真实 gadget，否则实验无效。

    python3 - <<'EOF'
    from pwn import *
    context.log_level = "error"
    p = process(["./chall"])
    p.sendline(b"A"*0x28 + p64(0x4011c6))   # 真实存在的 gadget
    print("exit:", p.wait())                # -11 SIGSEGV / -4 SIGILL
    EOF
    dmesg -T | grep -i 'control protection' | tail -3

第三段是关保护的最小封装，拿到任意调用后先跑它。

    /* 常量值按本机 <asm/prctl.h> 取，不要跨内核版本硬编码 */
    long r = syscall(SYS_arch_prctl, ARCH_SHSTK_DISABLE, ARCH_SHSTK_SHSTK);
    if (r) perror("disable shstk");   /* LOCK 已置位时会失败 */

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `endbr64` 当普通 NOP 忽略 | 在 IBT 环境里跳到 gadget 中段，直接 `#CP` | 无 CET 的 CPU 上它确实是 NOP，但开 IBT 后它是硬性入口标记，gadget 必须从它开始 |
| 只看 `readelf -n` 就下结论 | 属性齐全，ret 链却跑得好好的 | ELF 属性只是"想做 CET"，是否启用看 `/proc/<pid>/status` 的 `x86_Thread_features` |
| 拿信号号当唯一判据 | 同一条链本机 SIGSEGV、远程 SIGILL | `#CP` 上报随内核版本不同，必须配 dmesg 与 `SEGV_CPERR` 交叉验证 |
| 不查 `WR_SHSTK_EN` 就用 `wrssq` | 指令 `#UD`，被误判成 gadget 偏移错 | 该位只能由内核置位，先看 `ARCH_SHSTK_STATUS` 再决定能否写 |
| `ARCH_SHSTK_LOCK` 之后调 `DISABLE` | 返回错误但不崩溃，链停在原地 | LOCK 不可逆，只能改走 setcontext 或 sigreturn 路线 |
| 用本机新内核复现老镜像题 | 本地怎么打都通，远程全崩 | 用户态影子栈需 6.6+，先在远程侧重做 Step 1–3 的判定 |

## 进阶方向

- restore token 的格式与 `rstorssp` 的 busy 位语义值得单独做实验，它决定了 `setcontext` 类绕过的边界。
- CET 与 ARM 的 BTI、RISC-V 的 Zicfiss 横向对照，适合写进偏架构比较的笔记。
- 内核态影子栈（`IA32_S_CET`）与 eBPF、io_uring 的交互，是更偏的 kernel pwn 方向。
- 用 `ptrace`/`perf` 采集 `#CP` 的故障地址与错误码，可做成自动化的"CET 指纹"工具。
- 影子栈页在 `fork`、`mremap`、COW 下的继承语义，是少数还没被写透的细节。

## 参考来源

1. Intel 64 and IA-32 Architectures Software Developer's Manuals（CET 章节） https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html 访问于 2026-12-10
2. Linux 内核 x86 影子栈文档 https://docs.kernel.org/arch/x86/shstk.html 访问于 2026-12-10
3. glibc Wiki（CET / Control Flow Protection 相关条目） https://sourceware.org/glibc/wiki/ 访问于 2026-12-10
4. Clang 用户手册（cf-protection 选项） https://clang.llvm.org/docs/UsersManual.html 访问于 2026-12-10
5. GCC 手册 x86 Options（-fcf-protection） https://gcc.gnu.org/onlinedocs/gcc/x86-Options.html 访问于 2026-12-10
6. man-pages：arch_prctl(2) https://man7.org/linux/man-pages/man2/arch_prctl.2.html 访问于 2026-12-10