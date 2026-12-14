---
title: "CTF Pwn - RISC-V ecall 与 fence.i"
categories: ["pwn"]
topics:
  - "ecall 的寄存器约定与 asm-generic 调用号"
  - "fence.i 的合法性边界与 riscv_flush_icache"
  - "Zicfiss 的 sspush/sspopchk 与 SSP token 切换"
  - "Zicfilp 的 lpad 落点校验与豁免规则"
  - "RV32/RV64 栈布局与压缩指令对 gadget 的影响"
signals:
  - "目标是 riscv64/riscv32 ELF，反汇编里是 ecall 而不是 svc/syscall"
  - "改完代码段后仍执行旧指令，或直接非法指令"
  - "prctl 的 CFI 相关命令返回 EINVAL"
  - "崩溃是 SIGSEGV 且 si_code 为 SEGV_CPERR"
  - "某页 PTE 是 rw-，往里 store 却报 access fault"
  - "objdump 输出里出现 c. 前缀的压缩指令"
  - "GNU_PROPERTY_RISCV_FEATURE_1_BCFI / _FCFI 出现在 readelf -n 里"
  - "riscv_flush_icache 返回 0，后续执行仍是旧指令"
load_when: "目标为 RISC-V 且出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - RISC-V ecall 与 fence.i

> **适用版本**：riscv64/riscv32 + Linux（asm-generic 调用号）；Zicfiss/Zicfilp 需硬件扩展与加载器认可 ELF 属性，文档已进主线、内核补丁集到 2025-12 为 v24
> **最后更新**：2026-12-14
> **覆盖**：ecall 的传参与返回值、fence.i 在 Linux ABI 下的合法路径、Zicfiss/Zicfilp 对 ROP 的实际约束、RV32/RV64 与压缩指令的差异
> **参考**：内核 zicfiss / zicfilp / cmodx / uabi 四篇文档、RISC-V ELF psABI
> **边界**：与 `pwn-riscv-exploit.md` 分工——那篇讲整体利用链与 gadget 构造，本文只讲 ecall/fence.i 的语义与 CFI 的边界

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

RISC-V 题的岔路比 aarch64 更多一层：同一份二进制可能跑在 RV32 或 RV64 上，可能是纯 RVC 压缩指令，可能带 CFI 属性。先钉住这四件事，再谈利用。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `file` 输出 `UCB RISC-V, RVC, double-float ABI` | 有压缩指令，gadget 可能落在 2 字节边界 | 用支持 RVC 的反汇编器，别按 4 字节步长扫 |
| `readelf -h` 的 `Class` 是 `ELF32` / `ELF64` | XLEN 决定寄存器宽度与栈槽大小 | RV32 用 4 字节槽、RV64 用 8 字节槽，pop 链要重算 |
| 反汇编里 `ecall` 前有 `li a7, 0xdd` | asm-generic 编号（`0xdd`=221 execve） | 按 asm-generic 表换算，与 aarch64 同表 |
| `readelf -n` 有 `RISCV_FEATURE_1_BCFI` | 二进制声称支持 shadow stack（Zicfiss） | 还需硬件扩展与加载器认可，实测 `prctl` 返回 |
| `readelf -n` 有 `RISCV_FEATURE_1_FCFI` | 声称支持 landing pad（Zicfilp） | 看 `lpad` 是否真出现在间接跳转目标处 |
| `prctl` 返回 `EINVAL` | 该内核未实现 CFI 相关命令（未实现即 `EINVAL`） | 判定为「CFI 不可用」，按无保护处理 |
| `SIGSEGV` 且 `si_code` 为 `SEGV_CPERR` | 软件检查异常被内核转成控制流保护错误 | 分清 `*tval`=2（lpad）还是 3（shadow stack 不匹配） |
| 某页 `rw-` 但 store 报 access fault | 很可能是 shadow stack 页（PTE 用 R=0,W=1,X=0 编码） | 用 load 读它（允许），别用 store |
| 改完代码执行旧指令 | icache 未同步，或 `fence.i` 在当前 ABI 下没生效 | 改走 `riscv_flush_icache` 或 `prctl` 打开 SW flush |
| 反汇编出现 `c.jr` / `c.jalr` / `c.mv` | 压缩指令参与控制流，长度不齐 | 按 2 字节粒度重建 gadget 索引 |
| 同一段代码在 `qemu-riscv64` 正常、真机崩 | 模拟器与真机的 icache/hart 行为不同 | 真机复测；把 flush 路径写成可切换分支 |
| `readelf` 看到 `FCFI` 但程序行为毫无变化 | 属性只是「声称支持」，加载器/内核未启用 | 看 `prctl` 返回值与 `/proc/cpuinfo` 的扩展串 |

## 核心知识点

### ecall 的约定与 asm-generic 调用号

RISC-V 用 `ecall` 陷入内核，调用号放 `a7`，参数依次在 `a0`–`a5`，返回值在 `a0`；失败时 `a0` 是 `-errno`（落在 `-4095`…`-1` 区间），与 aarch64 一样需要自己判区间。U-mode 和 S-mode 用的都是 `ecall` 这条助记符（老汇编里写作 `scall`），区别只在当前特权级。

调用号走 asm-generic：`openat`=56、`read`=63、`write`=64、`exit`=93、`prctl`=167、`clone`=220、`execve`=221、`mmap`=222、`mprotect`=226、`munmap`=215、`memfd_create`=279、`clone3`=435，以及架构私有段里的 `riscv_flush_icache`=259（=`__NR_arch_specific_syscall`(244) + 15）。这套号和 aarch64 完全相同，和 x86_64 完全不同——跨架构改 exp 时最容易在这里翻车。

两个实操细节：`ecall` 不会恢复 `a7`，连续 syscall 必须重设；`a0`–`a7` 之外的寄存器由内核保证不变，但 `a0` 与 `a7` 一律当作被破坏。

### fence.i 的合法性边界

RISC-V 的指令存储与指令缓存**不保证一致**，改完代码必须显式同步。硬件层面提供的工具是非特权指令 `fence.i`，但 Linux 的默认 ABI **不允许**用户态随手发它：`fence.i` 只影响当前 hart，任务被调度到另一个 hart 后 icache 可能又是脏的，单靠它会得到「本机测试通过、换核就崩」的结果。

内核给出的两条合法路径：一是 `riscv_flush_icache(start, end, flags)` 这个 syscall（号 259），由内核负责跨 hart 的失效；二是先 `prctl(PR_RISCV_SET_ICACHE_FLUSH_CTX, ctx, scope)` 声明「本进程自己会做 flush」，再由代码发 `fence.i`——`ctx` 取 `PR_RISCV_CTX_SW_FENCEI_ON`/`OFF`，`scope` 取 `PR_RISCV_SCOPE_PER_PROCESS`/`PER_THREAD`。另外内核的 `copy_to_user_page()` 会触发一次 deferred icache flush，所以「先 mmap RWX 写入、再由内核拷一次」这条路径有时能白拿到同步，但这属于实现细节，不能当契约。

### Zicfiss：sspush/sspopchk 与 SSP token 切换

Zicfiss 是 RISC-V 的 shadow stack。它的页用 PTE 的保留编码 `R=0, W=1, X=0` 标记（这个编码以前是保留的，正好被复用），普通 store 打进去会报 store access fault，普通 load 反而允许（方便 backtrace 与调试器）。对只读页做 shadow stack 操作报 AMO/store page fault——这是为了 fork 时的 COW；对 RW/RWX 页做 shadow stack 操作则是致命 access fault。

指令只有两条：`sspush x1|x5` 压栈、`sspopchk x1|x5` 与栈顶比较。不匹配产生 software check exception（`*tval = 3`），内核转成 `SIGSEGV` + `SEGV_CPERR`。切换 shadow stack 要写 `CSR_SSP`，且必须做 token 校验：切出时把当前 SSP 存到 shadow stack 自身，切入时读 token 并验证它指向自己——所以攻击者要借 `sigreturn` 改 SSP，必须构造出合法 token，这条路径被堵得相当死。

信号路径是唯一的内核代劳点：投递信号时内核把 token 压栈，`sigreturn` 时校验再切换，`sigcontext` 里新增了 `struct __sc_riscv_cfi_state { unsigned long ss_ptr; }`。

### Zicfilp：lpad 落点与两条豁免

Zicfilp 约束间接跳转的落点：目标必须是 `lpad`，即 `auipc rd, imm20` 且 `rd=x0` 的 HINT 形式，且必须 4 字节对齐。比较规则有两条豁口：`rs1` 是 `x1`/`x5` 时（返回类跳转）直接放行，交给 shadow stack 去管；`rs1` 是 `x7` 时走「软件守护跳转」，`imm20` 为 0 则不做比较，否则必须等于 `x7`。违规产生 software check exception（`cause=18`，`*tval = 2`），同样是 `SIGSEGV` + `SEGV_CPERR`。

开关在 `prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS, flags)`，`flags` 位掩码里有 `PR_CFI_ENABLE`/`PR_CFI_LOCK`/`PR_CFI_DISABLE`，配套 `PR_GET_CFI` 读回。ELF 侧靠 `GNU_PROPERTY_RISCV_FEATURE_1_BCFI`（对 Zicfiss）与 `..._FCFI`（对 Zicfilp）声明，放在 `GNU_PROPERTY_RISCV_FEATURE_1_AND` 里，由动态加载器决定是否启用——也就是说「属性有、实际没开」是常态。

### RV32 与 RV64：栈宽、寄存器与压缩指令

RV64 的指针 8 字节、栈槽 8 字节，`ra`/`s0` 成对压栈共 16 字节，栈对齐也是 16 字节；RV32 的槽是 4 字节，同样一对只需 8 字节。移植 gadget 链时最容易错的就是「槽宽」与「对齐」这两件事——RV64 上少 pop 一个 8 字节，整条链会偏一个指针位。

压缩指令（RVC）把常用指令压到 2 字节，直接改变 gadget 密度与落点：`c.jr rs1`（`rs1=x1` 就是 `ret`）只编码 `x8`–`x15` 这组寄存器，`c.jalr` 同理，`c.mv`/`c.addi` 也只有子集可用。后果是反汇编要按 2 字节粒度扫，很多 4 字节对齐的扫描器会漏掉一半 gadget；同时「函数中间 2 字节处恰好是一条 `c.jr`」这种落点在 RVC 二进制里极其常见。

### 三家的影子栈对照：x86 / arm64 / RISC-V

同样是 shadow stack，交接点完全不同，这决定了「改返回地址」这条老路在哪个架构上先断：

- **启用时机**：x86 CET 自 6.6 起由内核在创建线程时自动分配，程序基本无感；arm64 GCS 自 6.13 起要程序自己 `prctl(PR_SET_SHADOW_STACK_STATUS, ...)` 主动开；RISC-V Zicfiss 走 ELF 属性 `RISCV_FEATURE_1_BCFI` 加加载器判断，`prctl` 用架构无关的那组命令。
- **信号路径**：三家都在信号帧里保存影子栈指针并做 token 校验——x86 是 restore token，arm64 是 `gcs_context`，RISC-V 是 `sigcontext` 里的 `__sc_riscv_cfi_state.ss_ptr`。想把 `sigreturn` 当「任意上下文写入」用，三家都得先构造出合法 token。
- **违规表现**：arm64 的 GCS 违规是异常类 0x2d，RISC-V 是 software check exception（`*tval`=2/3），x86 侧归入同一族控制流保护错误；跨架构工具一般按 `si_code` 的名字匹配，不按数值。

对照的价值在于：一家上被堵死的技巧，往往能在另一家的「未启用」窗口里复用——尤其 GCS 与 Zicfiss 都还是主动启用制，这是当前最大的可利用面。

### 时效性：当前版本窗口与失效分层

- **ecall 与 asm-generic 调用号**：长期稳定，`riscv_flush_icache` 固定在架构私有段 244+15。状态**可用**。
- **`fence.i` 与 CMODX**：文档明确「默认 ABI 禁止用户态 `fence.i`」，两条替代路径是 flush syscall 与 `prctl(PR_RISCV_SET_ICACHE_FLUSH_CTX, ...)`。状态**条件可用**：不加 `prctl` 就只能靠 syscall。
- **Zicfiss（shadow stack）**：Linux 文档已进主线（docs 7.4.0-rc6 快照可见），内核补丁集到 2025-12 仍是 **v24**。状态**未合入主线**，遇到即说明是打了补丁的内核；`prctl` 未实现时返回 `EINVAL`，这是最快的判据。
- **Zicfilp（landing pad）**：同上，属性位 `RISCV_FEATURE_1_FCFI`，`prctl(PR_SET_CFI, ...)` 控制。状态**未合入主线**。
- **RVC 压缩指令**：早已是 RVA20/RVA22 基线的一部分，几乎所有 riscv64 用户态二进制都带。状态**默认存在**，不属于可选缓解。
- **非对齐访问**：内核 uabi 文档给出的口径是标量用户态支持、向量要 `Zicclsm`；这决定了能否用未对齐的载荷直接当结构体读。状态**取决于扩展**。
- **已被取代/不成立的写法**：把 `fence.i` 当万能同步（只作用于本 hart，任务迁移后失效）；以为 `PR_CFI_LOCK` 能挡住 ptrace（与 arm64 的 GCS 一样，调试路径另有入口）；把 `SEGV_CPERR` 当成普通页错误（`si_code` 不同，`*tval` 还能进一步区分 2 与 3）。

## 攻击链与解题流程

### Step 1：钉死 XLEN、RVC 与 CFI 属性

**目的**：先确定栈宽、gadget 粒度与是否有 CFI，否则后面每次偏移都不可信。

**命令**：

```bash
file ./chall && readelf -h ./chall | grep -E 'Class|Machine'
readelf -n ./chall | grep -iE 'RISCV_FEATURE_1|GNU_PROPERTY'
python3 riscv_triage.py ./chall      # 见工具章节
```

**失败分支**：`readelf -n` 没有 RISC-V 属性段，说明构建时没开 CFI 相关选项；有属性但 `prctl(PR_GET_CFI)` 返回 `EINVAL`，说明内核没打补丁，按无保护打但要留一次实测。

### Step 2：用 ecall 直调验证约定

**目的**：确认调用号与返回值语义，拿到不依赖 libc 的输出原语。

**命令**：

```asm
# write(1, msg, 6) —— a7=64, a0/a1/a2 传参
li   a0, 1
la   a1, msg
li   a2, 6
li   a7, 64
ecall
```

**失败分支**：`a0` 返回 `-38`（`ENOSYS`）说明号错了，回去查 asm-generic 表；返回 `-14`（`EFAULT`）说明 `a1` 指向不可读页；程序直接非法指令，多半是这段字节没被当成代码（见 Step 3）。

### Step 3：把 icache 同步做成确定动作

**目的**：让写进去的指令一定被执行，且不依赖「本 hart 恰好干净」这种运气。

**命令**：

```bash
grep -i riscv /proc/cpuinfo | head -1        # 看 isa 扩展串，确认是否带 Zicfiss/Zicfilp/zicbom 等
```

**失败分支**：写完执行旧指令 → 先走 `riscv_flush_icache(start, end, 0)`（号 259，`flags=0` 表示同步整个进程），仍不行再检查是否漏了 `fence.i` 之前的 `fence`/`fence rw,rw`；`prctl(PR_RISCV_SET_ICACHE_FLUSH_CTX, ...)` 返回 `EINVAL` → 内核不支持 SW flush 上下文，只能用 syscall 路径；跨 hart 偶发失效 → 说明某处依赖了 `fence.i` 的本 hart 语义。

### Step 4：判断返回地址面是否被 CFI 收紧

**目的**：确认能不能用「覆盖 `ra`」这条最省事的路。

**命令**：

```bash
objdump -d ./chall | grep -cE '\bsspush\b|\bsspopchk\b'
objdump -d ./chall | grep -cE '\blpad\b'
grep -m1 -o 'isa:[^ ]*' /proc/cpuinfo     # 扩展串里是否真带 zicfiss / zicfilp
```

**失败分支**：`sspush/sspopchk` 成对出现 → shadow stack 生效，改 `ra` 会在 `sspopchk` 处 `SEGV_CPERR`（`*tval=3`）；只有 `lpad` 没有 shadow stack 指令 → 只约束间接跳转落点，返回地址面仍可打；`prctl` 返回 `EINVAL` → 内核未实现，按无保护处理。

### Step 5：按 `si_code` 与 `*tval` 归因并验证

**目的**：把「崩了」细分成「落点错」「shadow stack 不匹配」「普通页错误」三类，避免瞎调链路。

**命令**：

```bash
# 用 gdb 在崩溃现场读内核填的 si_code 与 si_addr，再对照 *tval 区分 2/3
gdb-multiarch -q ./chall \
  -ex 'run' \
  -ex 'p $_siginfo.si_code' \
  -ex 'p $_siginfo._sifields._sigfault.si_addr'
```

**失败分支**：`si_code` 是 `SEGV_CPERR` 且 `*tval=2` → 落点不是 `lpad`，换 `lpad` 目标或改走 `rs1=x1/x5` 的返回类跳转；`*tval=3` → shadow stack 不匹配，`ra` 的覆盖被 `sspopchk` 抓住，转数据面；`SEGV_ACCERR` → 普通页权限问题，与 CFI 无关。

## 常见变体与绕过

变体按「绕哪一层」排：1–3 处理取指同步，4–7 处理 CFI 落点，8–10 借 RVC 与栈宽做文章。

1. **ecall-only 载荷**：不链 libc，直接 `ecall` 发 `write`/`openat`/`execve`，避免 PLT 与符号痕迹。失效条件：需要字符串常量，必须内联并自己取址。
2. **`riscv_flush_icache` 路径**：用号 259 让内核跨 hart 同步。失效条件：沙箱 seccomp 拦了架构私有 syscall。
3. **`prctl` 打开 SW flush 后自己发 `fence.i`**：省一次 syscall，但要按进程/线程声明 scope。失效条件：内核不支持该 prctl（返回 `EINVAL`）。
4. **纯 ROP（无 CFI）**：`ra` 覆盖 + `ret`（`c.jr ra`）拼链。失效条件：出现 `sspopchk`。
5. **绕 Zicfilp 走返回类跳转**：`rs1=x1/x5` 的间接跳转豁免，把控制流做成「像返回」。失效条件：同时开了 Zicfiss，返回地址受 shadow stack 保护。
6. **`auipc x7; jalr x7` 软件守护跳转**：`rs1=x7` 且 `imm20` 等于 `x7` 时合法。失效条件：`imm20=0` 分支不做比较，但目标仍受其他约束。
7. **借 `lpad` 的函数入口复用**：不跳中间，直接调用带 `lpad` 的入口，用参数控制行为，属于「合规调用」。失效条件：入口有参数/状态校验。
8. **RV32 的短槽链**：4 字节槽让 `pop` 链更紧凑，一屏栈能塞更多 gadget。失效条件：移植到 RV64 必须整体重算偏移。
9. **RVC 2 字节 gadget**：`c.jr`、`c.mv`、`c.addi` 在 2 字节边界密集分布，能绕开 4 字节对齐扫描器的漏检。失效条件：反汇编器不支持 RVC，或 CPU 未实现 C 扩展。
10. **识别 shadow stack 页做规避**：PTE `R=0,W=1,X=0` 的页不要 store（会 access fault），但可以 load 出来做 backtrace 分析。失效条件：没有读权限的进程看不到页表。

## 工具与脚本模板

1. `readelf -n ./chall`：看 `RISCV_FEATURE_1_BCFI/FCFI`。
2. `readelf -A ./chall`：属性段交叉验证。
3. `riscv64-linux-gnu-objdump -d ./chall`：宿主机没有原生 objdump 时的主力。
4. `objdump -d ./chall | grep -c ecall`：syscall 站点密度。
5. `objdump -d ./chall | grep -E 'c\.jr|c\.jalr'`：RVC 控制流点。
6. `ROPgadget --binary ./chall --only 'ret|jr'`：注意它可能漏掉 2 字节 gadget。
7. `ropper --file ./chall --search 'ecall'`：另一种 gadget 索引。
8. `qemu-riscv64 -strace ./chall`：无硬件时的 syscall 级验证。
9. `qemu-riscv64 -g 1234 ./chall` + `gdb-multiarch -ex 'target remote :1234'`：软调。
10. `spike --isa=rv64gc ./chall`：纯 ISA 模拟器，验证 `fence.i` 语义最干净。
11. `grep -m1 isa /proc/cpuinfo`：读扩展串判断是否带 `zicfiss`/`zicfilp`。
12. `strace -e trace=prctl,riscv_flush_icache ./chall`：真机确认真实走了哪条同步路径。

下面这段脚本只解析文本输出，把「架构/XLEN/CFI 属性/ecall 密度/RVC 占比」一次列清：

```python
#!/usr/bin/env python3
# riscv_triage.py：静态盘点 riscv ELF 的架构、CFI 属性与指令构成
import re, subprocess, sys

def run(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout
    except FileNotFoundError:
        return ""

path = sys.argv[1] if len(sys.argv) > 1 else "./chall"

hdr = run("readelf", "-h", path)
cls = re.search(r"Class:\s+(\S+)", hdr)
machine = re.search(r"Machine:\s+(.+)", hdr)
print("Class:", cls.group(1) if cls else "未知",
      "| Machine:", machine.group(1).strip() if machine else "未知")
if machine and "RISC-V" not in machine.group(1):
    print("警告：这不是 RISC-V 二进制，后续统计无意义")

notes = run("readelf", "-n", path)
props = sorted(set(re.findall(r"RISCV_FEATURE_1_(\w+)", notes)))
print("CFI 属性:", ", ".join(props) if props else "无（未开 CFI 相关构建选项）")

dis = run("objdump", "-d", path) or run("riscv64-linux-gnu-objdump", "-d", path)
if not dis:
    print("没有可用的反汇编器，跳过指令统计"); sys.exit(0)

lines = [l for l in dis.splitlines() if re.match(r"^\s+[0-9a-f]+:", l)]
total = len(lines)
ecall = sum(1 for l in lines if re.search(r"\becall\b", l))
ss    = sum(1 for l in lines if re.search(r"\bss(push|popchk)\b", l))
lpad  = sum(1 for l in lines if re.search(r"\blpad\b", l))
rvcin = sum(1 for l in lines if re.search(r"\bc\.[a-z]", l))

print("指令行: %d" % total)
print("ecall: %d, sspush/sspopchk: %d, lpad: %d" % (ecall, ss, lpad))
if total:
    print("RVC 压缩指令占比: %.1f%%（高占比意味着按 4 字节扫描会漏 gadget）" % (100.0 * rvcin / total))
if ss:
    print("=> shadow stack 指令存在：改 ra 大概率在 sspopchk 处 SEGV_CPERR(*tval=3)")
elif lpad:
    print("=> 只有 landing pad：间接跳转需落 lpad，返回地址面仍可打")
else:
    print("=> 未见 CFI 指令：按普通 ROP 处理，重点仍是 icache 同步")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 按 x86_64 的号写 `execve=59`，得到 `ENOSYS` | asm-generic 里 `execve=221` | `grep -n execve /usr/include/asm-generic/unistd.h` |
| 第二个 syscall 失败 | `a7` 不会被内核恢复 | 每次 `ecall` 前重设 `li a7, nr` |
| RV32 的链搬到 RV64 就错位 | 槽宽 4 → 8 字节，对齐也变 | 按 XLEN 重算每个 pop 的偏移 |
| gadget 少了一半 | 反汇编器没按 2 字节粒度处理 RVC | 用 `objdump -M no-aliases` 或支持 RVC 的工具复核 |
| 改完代码执行旧指令 | 只发了 `fence.i`，任务迁到别的 hart 后失效 | 换成 `riscv_flush_icache` 复测；对比 `strace` |
| `prctl` 全线 `EINVAL` | 内核未实现 CFI/ICACHE 相关命令 | 看内核版本与补丁集；未实现即返回 `EINVAL` |
| 明明覆盖了 `ra` 却崩在别处 | `sspopchk` 先校验失败，PC 不在 `ret` | 打印 `si_code` 与 `*tval`，3 即 shadow stack 不匹配 |
| 往 shadow stack 页 store 直接 access fault | 该页 PTE 是 `R=0,W=1,X=0`，只接受 shadow stack 指令 | 改用 load 读取，别用 store 探测 |

## 进阶方向

- 整体利用链与 gadget 库：转 `pwn-riscv-exploit.md`，本文只解决语义与边界。
- aarch64 的同类原语：转 `pwn-arm64-svc-pac.md`，`GCS` 与 `Zicfiss` 是同一思路的两套实现，对比 token 校验位置很有价值。
- x86 侧 shadow stack 对照：转 `pwn-cet-shadow-stack.md`，看清楚三家在「信号路径如何恢复影子栈」上的分歧。
- 线程创建时的影子栈交接：转 `pwn-clone3-vfork.md`，`clone3` 是三家共同的交接点。
- 只走 syscall 的载荷构造：转 `pwn-shellcode-syscall-only.md`，asm-generic 表与本文共享。
- 缓存维护的内核视角：转 `pwn-memfd-fexecve.md`，理解 `execve` 路径上内核如何顺手做一次同步。

## 参考来源

1. [Zicfiss shadow stack — Linux 内核 RISC-V 文档](https://docs.kernel.org/arch/riscv/zicfiss.html)（访问于 2026-12-14）
2. [Zicfilp landing pad — Linux 内核 RISC-V 文档](https://docs.kernel.org/arch/riscv/zicfilp.html)（访问于 2026-12-14）
3. [CMODX：指令存储与 icache 的一致性规则](https://docs.kernel.org/arch/riscv/cmodx.html)（访问于 2026-12-14）
4. [RISC-V user ABI — 内核 arch/riscv 文档](https://docs.kernel.org/arch/riscv/uabi.html)（访问于 2026-12-14）
5. [RISC-V ELF psABI（属性位与调用约定）](https://github.com/riscv-non-isa/riscv-elf-psabi-doc)（访问于 2026-12-14）
6. [Cache and TLB Flushing — 内核 core-api 文档](https://docs.kernel.org/core-api/cachetlb.html)（访问于 2026-12-14）
7. [RISC-V 虚拟内存布局 — 内核文档](https://docs.kernel.org/arch/riscv/vm-layout.html)（访问于 2026-12-14）
8. [hwprobe：运行时探测扩展的接口](https://docs.kernel.org/arch/riscv/hwprobe.html)（访问于 2026-12-14）
