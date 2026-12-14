---
title: "CTF Pwn - ARM64 svc 与 PAC/BTI"
categories: ["pwn"]
topics:
  - "svc #0 的调用约定与 asm-generic 调用号"
  - "PAC 签名/验签与 BTI landing pad 的入口约束"
  - "DC CVAU / IC IVAU 的手工缓存维护顺序"
  - "GCS 与 clone3 的 shadow stack 交接"
  - "PAC/BTI/GCS 各自的绕过面与实测判据"
signals:
  - "目标是 aarch64 ELF，反汇编里是 svc #0 而不是 syscall"
  - "readelf -n 里出现 GNU_PROPERTY_AARCH64_FEATURE_1_BTI 或 _PAC"
  - "崩溃是 SIGSEGV 且 si_code 打印为 SEGV_CPERR"
  - "函数入口是 paciasp / autiasp，返回地址一改就崩"
  - "覆盖返回地址后目标停在 autiasp 附近，而不是 ret"
  - "gadget 地址正确但 br 过去直接非法指令"
  - "改完代码段内容，执行流还是旧指令"
  - "clone3 的 cl_args 里 shadow_stack_token 非 0"
load_when: "目标为 aarch64 且出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - ARM64 svc 与 PAC/BTI

> **适用版本**：aarch64 + Armv8.3-A（PAC）/ Armv8.5-A（BTI）；Linux 5.x 起通过 ELF HWCAP 暴露 PACA/PACG，GCS 自 6.13 进主线
> **最后更新**：2026-12-14
> **覆盖**：svc #0 的传参约定、PAC 验签与 BTI landing pad 对 ROP 的实际影响、改码后的 DC CVAU/IC IVAU 顺序、GCS 的启用与交接
> **参考**：内核 pointer-authentication / GCS / elf_hwcaps 三篇文档、syscall(2)、AAPCS64
> **边界**：与 `pwn-arm64-pac-mte.md` 分工——那篇讲 PAC 与 MTE 的组合绕过，本文只讲 svc 入口约束、BTI 落点与指令缓存维护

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

aarch64 题的第一个岔路口不是「怎么打」，而是「哪些缓解真的开着」。PAC、BTI、GCS 三者可以任意组合，判据各不相同，而且 ELF 属性位与实际生效状态经常不一致。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `file` 输出 `ELF 64-bit LSB ..., ARM aarch64` | 独立的一套 syscall 号与调用约定 | 换 aarch64 的 headers 与 gadget 工具链 |
| 反汇编里 `svc #0` 前有 `mov x8, #0xdd` | asm-generic 编号（`0xdd`=221 execve） | 按 asm-generic 表换算，别照抄 x86 的 59 |
| `readelf -n` 有 `AARCH64_FEATURE_1_BTI` | 该二进制**声称**支持 BTI，是否真启用看内核与硬件 | 查 `AT_HWCAP2` 的 `HWCAP2_BTI`，再实测间接跳转 |
| `readelf -n` 有 `AARCH64_FEATURE_1_PAC` | 声称支持 PAC，函数入口通常配 `paciasp/autiasp` | `objdump -d` 数 `paciasp` 与 `autiasp` 的数量 |
| `paciasp` 出现但 `ret` 前没有 `autiasp` | 走的是「签名后不验」的路径，可能是叶子函数或异常展开 | 顺着 `xpaclri` 与异常表找真实返回点 |
| 覆盖 LR 后崩在 `autiasp` 下一条 | 验签失败，PAC 生效 | 走数据面（函数指针/结构体）而非返回地址面 |
| 跳到目标地址得到 `SIGILL` | BTI 落点不匹配（目标没有对应 landing pad） | 改用 `ret` 进入，或改跳 `bti c` 的函数入口 |
| `SIGSEGV` 且 `si_code` 为 `SEGV_CPERR` | 控制流保护类违规（GCS/BTI 家族），不是普通页错误 | 查 `PR_GET_SHADOW_STACK_STATUS` 与 GCS 页 |
| 改了 shellcode 执行流却是旧的 | 数据缓存已写但指令缓存未失效 | 补 `DC CVAU` → `DSB` → `IC IVAU` → `ISB` |
| `clone3` 返回 `EINVAL`，其余参数正确 | `size` 与内核认识的 `clone_args` 版本不匹配 | 用 `CLONE_ARGS_SIZE_VER0`（64）起步，别一次传满 |
| 反汇编里 `autiasp` 前有一条 `mov x30, ...` | 返回地址在验签前被覆盖过，这条路径本身就不合法 | 顺着 `x30` 的写入点回溯，找不到合法来源即放弃该路径 |
| `AT_HWCAP2` 有 BTI 位，但进程根本没开 | HWCAP 描述硬件能力，不描述进程状态 | 判进程状态只能靠 `PR_GET_SHADOW_STACK_STATUS` 这类接口 |

## 核心知识点

### svc #0：aarch64 的系统调用约定

aarch64 用 `svc #0` 陷入内核，调用号放 `x8`，参数依次在 `x0`–`x5`，返回值在 `x0`。失败时 `x0` 落在 `-4095`…`-1` 区间（即 `-errno`），这与 libc 的 `errno` 约定不同——shellcode 里要自己判断区间并取负。

调用号是 asm-generic 那一套，与 x86_64 完全不同：`read`=63、`write`=64、`close`=57、`openat`=56、`mmap`=222、`mprotect`=226、`execve`=221、`clone`=220、`clone3`=435、`prctl`=167、`memfd_create`=279、`rt_sigreturn`=139。写 shellcode 时记错一个数字就是「syscall 返回 `ENOSYS` 但程序不崩」的经典现象。

还有两个容易忽略的点：`svc` 之后 `x8` 不会被内核恢复，想连续发多个 syscall 必须重新赋值；`x0`–`x7` 之外的寄存器由内核保证在 syscall 前后不变（`x19`–`x29` 是 callee-saved，天然保留），但 `x8` 与 `x0`–`x5` 一律当作被破坏。

### PAC 的密钥与入口约束

PAC（Pointer Authentication）用 QARMA 对指针做 MAC，签名值塞进指针未使用的高位（具体位置取决于 VA 宽度）。密钥分五把：`APIAKey`/`APIBKey` 给指令地址（`PACIASP`/`PACIBSP` 签 LR），`APDAKey`/`APDBKey` 给数据，`APGAKey` 给 `PACGA` 通用签名。

编译器在 `-mbranch-protection=pac-ret` 下的固定形状是：函数入口 `paciasp`（用 SP 作 modifier 签 x30 并压栈），返回前 `autiasp`（验签后恢复）。这带来两个直接后果：栈上那个 LR 槽不再是可用地址，篡改它只会在 `autiasp` 处验签失败；而 gadget 扫描器看到的 `ret` 依然是 `ret`，只要控制流能绕过 `autiasp` 就照常生效。

`xpaclri`（hint #7）是配套的「去掉 x30 签名」指令，异常展开与部分 trampoline 会用它，也是找 PAC 绕过面的入口之一。指纹层面：`objdump -d` 里 `paciasp`/`autiasp` 的成对出现率、以及是否存在「只有 paciasp 没有 autiasp」的函数，直接决定返回地址面能不能打。

### BTI 与 landing pad：间接分支的落点约束

BTI（Branch Target Identification）要求间接分支落到合法的 landing pad 上，标记有三种：`bti c`（可被 `blr` 进入，函数入口的默认形态）、`bti j`（可被 `br` 进入，跳转表目标）、`bti jc`（两者皆可）。落点没有匹配标记时触发分支目标异常，内核把它转成非法指令类信号——与 PAC 验签失败的 `SIGSEGV` 不是同一族，`si_code` 也会不同，实测时要把两者分开打印。

有两处细节常被误判成「BTI 失效」：一是 `br x16` / `br x17` 属于兼容分支，允许落到 `bti c`（PLT 就靠这个），所以用 x16/x17 中转可以进普通函数入口；二是 `ret` 不受 BTI 约束，返回型分支天然豁免。后者是 BTI 下 ROP 仍然可行的根本原因——**BTI 拦的是「跳进函数中间」，不拦「返回到函数中间」**。

### DC CVAU / IC IVAU：改完代码后的缓存维护

I-cache 与 D-cache 在 ARMv8 上不保证一致，把 shellcode 写进可写页之后，CPU 取指可能仍命中旧的 icache 行。正确顺序是：`DC CVAU`（按 VA 把数据缓存 clean 到 PoU）→ `DSB ISH` → `IC IVAU`（按 VA 失效指令缓存到 PoU）→ `DSB ISH` → `ISB`（冲刷流水线）。少任何一步都可能出现「小代码量时正常、代码一变长就崩」的偶发。

这两条指令在 EL0 是允许执行的，但有两个提速开关：`CTR_EL0.IDC` 为 1 时 `DC CVAU` 可省，`CTR_EL0.DIC` 为 1 时 `IC IVAU` 可省——内核正是用这两条 alternatives 在启动时打补丁的。CTF 里更省事的做法是直接调 libc 的 `__clear_cache`（编译器 builtin 也生成同一串指令），或者退一步用 `mprotect` 制造一次内核侧同步（不保证，不能当契约）。

### GCS 与 clone3：shadow stack 的交接点

GCS（Guarded Control Stack）是 Arm 的 shadow stack，用户态自 Linux 6.13 可用，`HWCAP_GCS` 在 `AT_HWCAP2` 里。启用方式是 `prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_ENABLE, ...)`，它**只影响调用线程**，一旦启用立刻生效（所以正常用法是程序极早期开启，无法从调用 prctl 的函数里正常返回）；新线程继承创建者的 GCS 配置，`execve` 时关闭。违规的异常类（EC 0x2d）被内核转成 `SIGSEGV` + `SEGV_CPERR`。

配套还有 `map_shadow_stack()` 显式分配（`SHADOW_STACK_SET_TOKEN` 会在栈顶放一个 cap token）、`PR_LOCK_SHADOW_STACK_STATUS` 锁定后进程内无法再解锁、以及信号路径上的 `gcs_context`（信号帧会往 GCS 写 cap token，`sigreturn` 时先恢复再做校验，且只能关不能开）。取证面是 `/proc/<pid>/smaps` 里 GCS 页的 VmFlags 带 `ss`，以及 coredump 里的 `NT_ARM_GCS` notes。

PT 层面最值得记的一条：`NT_ARM_GCS` regset 支持经 `PTRACE_SETREGSET` 启停 GCS，且**忽略锁定位**——也就是说 `PR_LOCK_SHADOW_STACK_STATUS` 挡不住调试器。`clone3` 侧的 `shadow_stack_token` 字段到 2025 年底仍是补丁集（v19）状态，尚未合入主线，题目里出现该字段说明是自己改的内核或打了补丁。

### 只走 svc 的落地骨架

不依赖 libc 的 aarch64 载荷通常只有四块：取自身基址（`adr x0, .`）、按 asm-generic 号发 syscall（`write`=64、`execve`=221、`exit`=93）、错误码区间判断（`cmn x0, #4095; b.hi err`）、收尾退出。三个细节决定成败：`adr` 只能覆盖 ±1MB，代码变大要换成 `adrp + add` 指令对；内联字符串必须跟代码同段，否则算不出基址就取不到地址；不是为了改权限就别调 `mprotect`，每多一次 syscall 就多一条可枚举的行为痕迹。

这条骨架和 PAC/BTI 的关系是：它本身不制造任何间接分支，也不碰返回地址，所以天然不受 BTI 落点约束；但一旦要从 `execve` 走到用户态的新入口，入口地址就会被 BTI 检查，此时要么让目标首指令是 `bti c`，要么保留一次 `ret` 中转。

### 时效性：当前版本窗口与失效分层

- **PAC**：Armv8.3-A 起。内核通过 `HWCAP_PACA`/`HWCAP_PACG` 暴露能力，用户态是否真启用取决于编译选项（`-mbranch-protection`）与二进制 notes。状态**可用**，且是当前 aarch64 发行版默认开启的一项。
- **BTI**：Armv8.5-A 起。需要 `GNU_PROPERTY_AARCH64_FEATURE_1_BTI` 且内核/加载器认可，状态**条件可用**：同一份二进制在没有 BTI 的 CPU 上照常跑，所以「本地能打通、远程打不通」是常态，必须实测。
- **GCS**：Linux 6.13 起用户态可用（x86 shadow stack 是 6.6，arm64 跟进）。状态**条件可用**，需要硬件 + 内核 + 程序主动 `prctl`；默认不启用，这是当前最大的可利用窗口。
- **clone3 的 shadow-stack 交接**：`shadow_stack_token` 仍停留在补丁集 v19（2025-08），未合入。状态**未上线**，遇到即说明是定制内核。
- **Android 侧的强制阈值**：不同 SoC 与厂商构建差异很大，本文不给统一版本号——只能靠 `readelf -n` 加 `AT_HWCAP2` 实测，不要凭机型年份推断。
- **失效分层**：PAC 只保护「被签名的那类指针」（返回地址、部分函数指针），数据指针普遍不签；BTI 只约束间接分支的落点，不约束返回；GCS 只保护返回地址链，不保护数据。三者都不阻止「合法 landing pad + 合法签名 + 任意参数」的调用式利用，所以真正被封死的是「栈溢出直接改 LR」这一条最省事的路。
- **已确定不成立的写法**：把 BTI 当成 ROP 终结者（`ret` 豁免）；把 PAC 当成通用指针保护（数据面大多没开）；以为 `PR_LOCK_SHADOW_STACK_STATUS` 能挡住 ptrace（`NT_ARM_GCS` 忽略锁定位）。

## 攻击链与解题流程

### Step 1：钉死架构与缓解组合

**目的**：先把「有几层保护、哪层真的生效」问清楚，否则后面每次崩溃都无法归因。

**命令**：

```bash
file ./chall && readelf -h ./chall | grep -E 'Machine|Class'
readelf -n ./chall | grep -E 'AARCH64_FEATURE_1|GNU_PROPERTY'
python3 arm64_triage.py ./chall      # 见工具章节
```

**失败分支**：`readelf -n` 完全没有 AARCH64 属性，说明没开 `-mbranch-protection`，可直接按无 PAC/BTI 处理；有属性但 `AT_HWCAP2` 没有对应位，说明是「声称支持但硬件/内核不启用」，按无保护打，但要留一次实测确认。

### Step 2：用 svc 直调验证约定

**目的**：确认调用号表与返回值语义，顺便拿到一个不受 libc 干扰的 write 原语。

**命令**：

```asm
// write(1, msg, len) —— x8=64, x0..x2 传参
mov x0, #1
adr x1, msg
mov x2, #6
mov x8, #64
svc #0
```

**失败分支**：返回 `-38`（`ENOSYS`）说明调用号错了，回去查 asm-generic 表；返回 `-14`（`EFAULT`）说明 `x1` 指向不可读页；程序直接 `SIGILL` 说明这段字节没被当成代码执行（多半是缓存没同步，见 Step 5）。

### Step 3：确定返回地址面是否可用

**目的**：判断能不能走「覆盖 LR」这条最省事的路，还是必须换数据面。

**命令**：

```bash
objdump -d ./chall | grep -cE '\bpaciasp\b'
objdump -d ./chall | grep -cE '\bautiasp\b'
objdump -d ./chall | grep -B2 -A2 'autiasp' | grep -E 'ret|br' | head
```

**失败分支**：两者数量相当且 `ret` 紧跟在 `autiasp` 后 → PAC 生效，改 LR 必崩在 `autiasp`；`paciasp` 多而 `autiasp` 少 → 存在「签名后不验签」的函数，重点看它们的返回路径；全是 0 → 无 PAC 返回地址保护，按普通 aarch64 ROP 打。

### Step 4：在 BTI 约束下找落点

**目的**：让控制流落到能执行的位置，而不是撞非法指令。

**命令**：

```bash
objdump -d ./chall | grep -nE '\bbti\b' | head -20
ROPgadget --binary ./chall --only 'ret' | head -20
```

**失败分支**：跳 `br` 过去得到 `SIGILL` → 目标没有 `bti j/jc`，改跳带 `bti c` 的函数入口，或改用 `br x16/x17` 的兼容分支；`ret` gadget 全部可用但链一执行就崩 → 问题不在 BTI，回去看栈对齐（aarch64 要求 16 字节）与 PAC。

### Step 5：改码后的缓存维护与 GCS 状态确认

**目的**：保证写进去的指令真的被执行，并确认目标有没有开 shadow stack。

**命令**：

```bash
grep -i 'ss' /proc/$PID/smaps | head        # GCS 页的 VmFlags 带 ss
cat /proc/$PID/status | grep -i seccomp
```

**失败分支**：执行流仍旧 → 补 `DC CVAU`/`IC IVAU`/`DSB`/`ISB` 全序列，或改调 `__clear_cache`；`smaps` 出现 `ss` → GCS 已开，返回地址面彻底封死，转数据面或找 `sigreturn` 的 cap token 构造；`gcs_context` 出现在信号帧里 → 注意 `sigreturn` 只能关不能开 GCS。

## 常见变体与绕过

变体按「打哪一层」排：1–4 打返回地址与签名，5–7 打落点，8–10 打 shadow stack 与缓存。每条后面的失效条件比手法本身更重要，它决定了换一台机器还能不能复现。

1. **返回地址面（无 PAC）**：栈溢出直接改 LR，配 `ret` gadget 做 ROP。失效条件：出现 `paciasp/autiasp` 成对。
2. **PAC 下的数据面切换**：改函数指针/结构体回调而不是返回地址，这类指针普遍没被签名。失效条件：目标开了 `-mbranch-protection=pac-ret+b-key` 且对数据也签。
3. **找「签名后不验签」的函数**：`paciasp` 后走异常展开或长跳转，`autiasp` 被跳过。失效条件：全量 `-fstack-protector` 化的构建。
4. **`xpaclri` 中转**：先跳到一个 `xpaclri; ret` 的序列把 x30 的签名抹掉，再回自己的链。失效条件：二进制的 `xpaclri` 只出现在不可控路径。
5. **BTI 下的 ret-ROP**：`ret` 不受落点约束，用返回型 gadget 拼链。失效条件：同时开了 PAC，返回地址不可控。
6. **用 `br x16/x17` 走兼容分支**：能进 `bti c` 的函数入口，等于绕过 `bti j` 的限制。失效条件：目标 gadget 附近没有 x16/x17 可控点。
7. **跳转表 / PLT 复用**：合法的 `blr` 到 `bti c` 入口，再用参数控制行为，属于「合规调用」而非劫持。失效条件：入口本身有参数校验。
8. **GCS 未启用时的 sigreturn**：没开 GCS 就还是老式 `rt_sigreturn` 改上下文。失效条件：`smaps` 里 GCS 页带 `ss`，或 `PR_GET_SHADOW_STACK_STATUS` 非 0。
9. **ptrace 关 GCS**：`NT_ARM_GCS` 经 `PTRACE_SETREGSET` 可启停且忽略锁定位。失效条件：无 ptrace 权限 / Yama 限制。
10. **缓存维护绕过**：利用 `CTR_EL0.DIC/IDC` 为 1 的机器省掉 flush，直接写码即生效。失效条件：换到 DIC=0 的机器上同一份 exp 失效，属于环境依赖而非绕过。

## 工具与脚本模板

1. `readelf -n ./chall`：看 `GNU_PROPERTY_AARCH64_FEATURE_1_BTI/_PAC`。
2. `readelf -A ./chall`：ARM 属性段，交叉验证 notes 的说法。
3. `objdump -d ./chall | grep -cE 'paciasp|autiasp'`：PAC 覆盖率。
4. `objdump -d ./chall | grep -nE '\bbti\b'`：landing pad 分布。
5. `ROPgadget --binary ./chall --only 'ret'`：BTI 下唯一稳的 gadget 类型。
6. `ropper --file ./chall --search 'svc #0'`：直接搜 syscall 点。
7. `qemu-aarch64 -strace ./chall`：无硬件时的 syscall 级验证（注意 PKU/GCS 类特性不模拟）。
8. `qemu-aarch64 -g 1234 ./chall` + `gdb-multiarch -ex 'target remote :1234'`：软调。
9. `aarch64-linux-gnu-objdump -d`：宿主机没有原生 objdump 时的替代。
10. `python3 -c 'import ctypes; ...'`：用 `prctl` 读 `PR_GET_SHADOW_STACK_STATUS` 判断 GCS 状态。
11. `strace -e trace=prctl,mprotect,clone3 ./chall`：在原生 arm64 机器上看是否真的调了 GCS。
12. `perf stat -e L1I-dcache` 类计数：确认 icache 行为是否与 flush 假设一致。

下面这段脚本只用 binutils 的文本输出做静态分类，不做任何地址猜测，可离线跑：

```python
#!/usr/bin/env python3
# arm64_triage.py：从 readelf/objdump 文本里提取 aarch64 缓解与入口特征
import re, subprocess, sys

def run(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout
    except FileNotFoundError:
        return ""

path = sys.argv[1] if len(sys.argv) > 1 else "./chall"

notes = run("readelf", "-n", path)
props = sorted(set(re.findall(r"AARCH64_FEATURE_1_(\w+)", notes)))
print("ELF notes 属性:", ", ".join(props) if props else "无（未开 -mbranch-protection）")

dis = run("objdump", "-d", path)
if not dis:
    dis = run("aarch64-linux-gnu-objdump", "-d", path)
if not dis:
    print("没有可用的 objdump，跳过反汇编统计"); sys.exit(0)

pac_in  = len(re.findall(r"\bpaciasp\b", dis))
pac_out = len(re.findall(r"\bautiasp\b", dis))
bti_c   = len(re.findall(r"\bbti\s+c\b", dis))
bti_j   = len(re.findall(r"\bbti\s+j\b", dis))
bti_jc  = len(re.findall(r"\bbti\s+jc\b", dis))
svcs    = len(re.findall(r"\bsvc\s+#0x0\b", dis))
xpaclri = len(re.findall(r"\bxpaclri\b", dis))

print("paciasp/autiasp: %d/%d" % (pac_in, pac_out))
print("bti c/j/jc: %d/%d/%d" % (bti_c, bti_j, bti_jc))
print("svc #0 站点: %d, xpaclri: %d" % (svcs, xpaclri))

# 结论只看比例，不做绝对判断：PAC 生效但存在签名后不验签的函数时，差值就有意义
if pac_in == 0 and pac_out == 0:
    print("=> 未见 PAC：返回地址面可直接打")
elif pac_in > pac_out:
    print("=> paciasp 多于 autiasp：存在不验签路径，重点看 %d 个差值" % (pac_in - pac_out))
else:
    print("=> PAC 成对出现：返回地址面被封，转数据面或找 xpaclri")
if bti_c + bti_j + bti_jc == 0:
    print("=> 未见 landing pad：BTI 大概率未启用")
else:
    print("=> 有 landing pad：优先用 ret gadget，或走 br x16/x17 兼容分支")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 按 x86_64 的号写 `execve=59`，得到 `ENOSYS` | aarch64 用 asm-generic，`execve=221` | `grep execve /usr/include/asm-generic/unistd.h` |
| `svc` 之后连续第二个 syscall 失败 | `x8` 不会被内核恢复，须重新赋号 | 每次 `svc` 前都显式 `mov x8, #nr` |
| `readelf -n` 有 BTI 属性，跳过去却 `SIGILL` | 属性只表示「支持」，落点仍需匹配 landing pad | 目标地址 `objdump` 看首条指令是否为 `bti c/j/jc` |
| 跳到函数中间的 gadget 就崩，跳到入口就好 | BTI 拦「跳进中间」，不拦「返回到中间」 | 同一地址用 `ret` 进入对照一次 |
| 覆盖 LR 后总停在 `autiasp` 位置 | 验签失败，崩溃 PC 就是验签指令 | 打印 `si_code` 与 PC，确认落在 `autiasp` 附近 |
| 改完 shellcode 前几次正常，后面偶发崩 | 只写了 D-cache，没有 `IC IVAU` | 全序列 `DC CVAU; DSB; IC IVAU; DSB; ISB` 后复测 |
| `smaps` 有 `ss`，`rt_sigreturn` 链失效 | GCS 已启用，信号帧的 cap token 校验不过 | 读 `PR_GET_SHADOW_STACK_STATUS`，确认是否被 `PR_LOCK_*` 锁定 |
| `clone3` 的 `shadow_stack_token` 被忽略 | 主线未合入该字段（补丁集 v19） | 看内核版本与 `clone3` 返回值，`EINVAL` 多为 size 不匹配 |
| 同一份 exp 在这台机器成功、换机失败 | BTI/GCS 依赖硬件与内核，不是二进制单方面决定 | 两台机器各跑一次 `arm64_triage.py` 与 HWCAP 比对 |
| 手工 flush 后仍然执行旧指令 | `DSB ISH` 与 `ISB` 缺失，或漏掉代码页的 `DC CVAU` | 用 `perf` 观察，或退化成 `__clear_cache` 复测 |

## 进阶方向

- PAC 与 MTE 的组合绕过面：转 `pwn-arm64-pac-mte.md`，本文只覆盖返回地址与落点这一层。
- aarch64 的通用 ROP 构造与 gadget 筛选：转 `pwn-arm64-rop.md`。
- x86 侧的同类缓解对照：转 `pwn-cet-shadow-stack.md`，理解 shadow stack 在两套架构上的差异（6.6 vs 6.13）。
- 线程级权限切换：转 `pwn-pku-exec.md`，arm64 的 `POR_EL0` 连取指都能约束，与本文的 BTI 形成「落点 + 权限」两层。
- 同代 RISC-V 的 CFI 对照：转 `pwn-riscv-ecall.md`，`sspopchk` 与 GCS 是同一思路的两套实现。
- 生成线程时的 GCS 交接：转 `pwn-clone3-vfork.md`，`shadow_stack_token` 与 `CLONE_VM` 的交互是两边交集。
- 内存标签与 PAC 的乘法关系：转 `pwn-arm64-pac-mte.md`，MTE 打的是数据引用，和 PAC 打的是控制流，同时开启时两套 faults 会混在一起。
- 移植到真机做时间侧验证：用 `qemu-aarch64` 起验证逻辑、用真机验证落点与缓存，两边结论不一致时以真机为准。

## 参考来源

1. [Pointer Authentication — Linux 内核 arm64 文档](https://docs.kernel.org/arch/arm64/pointer-authentication.html)（访问于 2026-12-14）
2. [Guarded Control Stack — 内核 6.13 arm64 文档](https://kernel.org/doc/html/v6.13/arch/arm64/gcs.html)（访问于 2026-12-14）
3. [ELF HWCaps — Linux 内核 arm64 文档](https://docs.kernel.org/arch/arm64/elf_hwcaps.html)（访问于 2026-12-14）
4. [LWN：Shadow-stack control in clone3()（2025-08-26，含 x86 6.6 与 arm64 6.13 的时间线）](https://lwn.net/Articles/1034442/)（访问于 2026-12-14）
5. [syscall(2)：aarch64 的 x8/x0–x5 约定](https://man7.org/linux/man-pages/man2/syscall.2.html)（访问于 2026-12-14）
6. [AAPCS64：Arm 64-bit 过程调用标准](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)（访问于 2026-12-14）
7. [Memory Tagging Extension — Linux 内核 arm64 文档](https://docs.kernel.org/arch/arm64/memory-tagging-extension.html)（访问于 2026-12-14）
8. [prctl(2)：PR_SET_SHADOW_STACK_STATUS 等 GCS 接口](https://man7.org/linux/man-pages/man2/prctl.2.html)（访问于 2026-12-14）
