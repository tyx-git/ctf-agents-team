---
title: "CTF Pwn - Egghunter 与小缓冲利用"
categories: ["pwn"]
topics:
  - "egghunter 的 tag 结构与两次匹配"
  - "小缓冲区分段加载与跳板"
  - "Windows 内存可访问性探测原语"
  - "Linux access 系统调用探测"
  - "连续页探测的检测特征"
signals:
  - "可控字节数小于载荷长度，且栈或堆上已有大块数据"
  - "反汇编出现 66 81 CA FF 0F（or dx, 0xfff）后紧跟探测循环"
  - "线程在极短时间内产生上万次 access 或 NtQueryVirtualMemory 调用"
  - "进程里出现两段相同的 4 字节重复标记（如 77 30 30 74 77 30 30 74）"
  - "strace 统计里出现大量 access 返回 -EFAULT"
  - "可执行标记从栈上跳到堆区的一个不可预测地址"
  - "PE-sieve 报告线程起始地址落在非模块页"
load_when: "注入点只有几十字节、完整载荷放不下，需要先放一小段引导代码再在进程内存里找到大载荷时加载"
---

# CTF Pwn - Egghunter 与小缓冲利用

> **适用版本**：Windows XP 至 Windows 11 24H2（x86/x64，32 位原语为主）；Linux 2.6 至 6.x（x86_64 / i386）；本文 syscall 号以 x86_64 3.x 之后为准
> **最后更新**：2026-12-13
> **覆盖**：egghunter 的体积预算、tag 布局、Windows 与 Linux 两套探测原语、页步进、可打印化约束、syscall 级检测
> **参考**：skape 的 egghunter 原文思路、Linux `access(2)` 手册、Metasploit 的 egghunter 实现、hasherezade/moneta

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

egghunter 只有一个存在理由：能写的字节数比载荷短一个数量级。判断要不要上它，先量三个数——可控字节数、载荷长度、以及"大块数据现在在内存的哪个位置、是否可执行"。很多题其实不需要 hunter：如果溢出点能重复触发（先写一段 `read` 循环），直接分两次读入即可；只有当栈帧在返回前就销毁、或者只能写一次时，hunter 才不可替代。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 可控字节数 vs 载荷长度 | 差距小于 2 倍时优先用"缩小载荷"，大于 4 倍才值得上 hunter | 先试 `execve("/bin/sh")` 的 23 字节版本，再决定 |
| 架构：x86 / x64 | x86 可用 32 位 `NtAccessCheckAndAuditAlarm`；x64 更常用 `VirtualQuery` | 反汇编入口确认位数 |
| 调用约定 | hunter 自己是一段裸代码，内部只依赖寄存器与 syscall，不涉及参数传递 | 检查调用前是否会被栈上的残留值破坏 |
| 保护开关：NX / DEP | hunter 找到的载荷所在页若不可执行，跳过去也白搭 | `cat /proc/<pid>/maps` 或 `checksec` 看栈与堆的可执行位 |
| 内存属性 | 目标页必须 `MEM_COMMIT` 且非 `PAGE_NOACCESS`/`PAGE_GUARD` | `VirtualQuery` 或 `/proc/self/maps` 逐段核对 |
| 系统调用号 | Linux `access` = 21（x86_64），Windows 的 ntdll 序号随版本变 | 用 `ausyscall` 或 `grep access /usr/include/asm/unistd_64.h` 核对 |
| 是否只能写一次 | 只写一次才需要"引导 + 查找"两段式 | 看漏洞点是否在循环里、栈帧是否马上返回 |
| 标记是否可控 | tag 必须能出现在大载荷开头，且不破坏载荷本身 | 在载荷前面塞 8 字节标记，注意栈对齐 |
| 扫描范围 | 从栈顶往上扫 vs 从 0x10000 扫，代价差几个数量级 | 优先从当前 `RSP` 或已知堆基址附近开始 |
| 环境是否被审计 | 大量 `access`/`NtQueryVirtualMemory` 是显式异常 | 先跑 `strace -c` 或 `perf trace` 看调用量 |

判据的核心是一个不等式：`hunter 体积 + 覆盖返回地址的字节数 <= 可控字节数`。32 位 Windows hunter 约 32 字节，Linux x86_64 hunter 约 40 字节（因为 `access` 需要 `rax/rdi/rsi` 三个寄存器赋值），可打印化后要乘 2 到 2.5。如果算下来放不下，正确做法是放弃 hunter 改找二次写入口，而不是把 hunter 压到 20 字节——压到那个程度基本只能靠栈上的残留寄存器，稳定性极差。

## 核心知识点

### 问题定义与体积预算

典型场景是：栈溢出只有 24 字节可写，覆盖完返回地址只剩 8 字节，而完整载荷有 200 字节，已经被程序读进堆上的一个缓冲区（比如 `read(0, heap_buf, 0x400)` 之后只溢出了栈）。此时需要的不是"更短的 shellcode"，而是"一段能在内存里找到那 200 字节并跳过去的代码"。

体积预算按架构分档：

| 目标 | hunter 体积 | 说明 |
| --- | --- | --- |
| Windows x86，syscall 探测 | 30–40 字节 | `NtAccessCheckAndAuditAlarm` 或 `NtDisplayString`，参数少 |
| Windows x86，SEH 探测 | 60–90 字节 | 要装 `fs:[0]` 链并恢复，体积翻倍 |
| Windows x64，`VirtualQuery` | 70–110 字节 | 需要解析 kernel32 导出（见 `pwn-shellcode-peb-walk`） |
| Linux x86_64，`access` | 35–45 字节 | `mov al,21; syscall` 加页步进 |
| Linux i386，`access` | 30–40 字节 | syscall 号 33，`int 0x80` |
| 可打印化后的任意一项 | 原体积 × 2 至 2.5 | 字节被限制在 0x20–0x7e，需要编码器 |

如果预算是 8 字节，那么 32 位 Windows 的 32 字节 hunter 也放不下——这时候要退一步：把返回地址直接指到一个"已经存在的 gadget"，用 `jmp esp` 之类的短跳转把执行流带回刚才写入的大缓冲区。只有当大缓冲区地址不可预测（ASLR）或不在可执行页时，才真的需要 hunter 去搜索。

### tag 结构与两次匹配

tag 的作用是让 hunter 在大片内存里"闭眼"匹配到一个几乎不可能误命中、又能在跳转后自校验的标记。标准结构是 4 字节标记重复两次，共 8 字节：

```
+0x00  77 30 30 74     ; "w00t"
+0x04  77 30 30 74     ; 再重复一次
+0x08  <真正的载荷>
```

两次匹配的理由很实际：单次 4 字节的误命中概率是 2^-32，在几百 MB 内存里已经有实际概率撞上（尤其是全零页、填充的 `0xCC`、堆里的重复结构），而连续两次命中把误判压到 2^-64。同时，hunter 在匹配到第一个 4 字节后不需要重扫，直接比较 `+4` 处的 4 字节即可，代价只有一条比较指令。

x64 下可以用 8 字节 tag 一次比较（`mov rax, [rdx]; cmp rax, imm64`，10 字节指令），但立即数 `imm64` 需要 8 字节，编码后整条指令 10 字节，反而比两次 4 字节比较更长。所以绝大多数 x64 hunter 仍然沿用"两次 4 字节"。

tag 本身有三个约束：不能包含 `0x00`（会截断字符串型输入）、不能与 hunter 自己的字节流重合（否则 hunter 会先找到自己），以及在编码后仍然保持可识别。第一条最容易被忽略：`w00t` 之所以流行，是因为四个字节都在可打印区间。

### Windows 侧的可访问性探测

32 位时代的标准原语是 `NtAccessCheckAndAuditAlarm`：它接收一个对象名指针，内核在把 `UNICODE_STRING` 里的缓冲区读进来时做 `ProbeForRead`，遇到不可访问的地址返回 `STATUS_ACCESS_VIOLATION`（`0xC0000005`）而不是抛异常。于是"调用一次 → 看返回值 → 决定是否可读"就成了一次无副作用探测。

问题在于这个函数的 syscall 号随 Windows 版本重排：XP、Vista、7、10 上同一个函数的编号并不一致，硬编码 `mov eax, N` 的 hunter 换一个系统就调用到别的函数（轻则返回错误码，重则改坏进程状态）。所以现代写法有两条替代路线：

- **`NtDisplayString`**：接收 `UNICODE_STRING` 指针，同样会对缓冲区做探测。它在部分版本上会真的往调试输出写东西，副作用可见但不致命。
- **`VirtualQuery`**：完全不碰内核的"探测即调用"模型，直接查询地址属于哪个区域，返回 0 表示无效但**不会**触发异常。缺点是它需要先解析出 kernel32 的导出（见 `pwn-shellcode-peb-walk`）， hunter 体积从 32 字节涨到 70 字节以上。

`VirtualQuery` 的判定条件是三条同时成立：`State == MEM_COMMIT`（0x1000）、`Protect & 0xFF` 不等于 `PAGE_NOACCESS`（0x01）、且没有 `PAGE_GUARD`（0x100）。`MEMORY_BASIC_INFORMATION` 在 x64 上的布局是 `BaseAddress +0x00`、`AllocationBase +0x08`、`AllocationProtect +0x10`、`RegionSize +0x18`、`State +0x20`、`Protect +0x24`、`Type +0x28`，整个结构 0x30 字节。

还有一个必须知道的事实：`VirtualQuery` 返回的区域信息可以直接用来跳过大片不可访问内存——`next = AllocationBase + RegionSize`。按区域步进比按页步进少几个数量级的调用，这也是现代 hunter 与老式 hunter 最大的差别。

### Linux 侧的 access 探测

Linux 上的等价物是 `access(2)`：内核对路径名做 `getname()`，会把用户指针指向的字符串逐字节拷进内核缓冲，遇到未映射页返回 `-EFAULT`，**不会**给进程发 `SIGSEGV`。这就是 hunter 能"安全试错"的全部依据。

x86_64 下的调用约定是 `rax = 21`（`__NR_access`）、`rdi = 待测地址`、`rsi = 0`（`F_OK`）、`syscall`，返回值在 `rax`：`-14`（`-EFAULT`）表示不可读，`0` 或 `-2`（`ENOENT`）都说明这一页至少能被内核读到。i386 下 syscall 号是 33，用 `int 0x80`。

正因为返回值有"可读但内容不是路径"这种情况，`access` 探测的判据只能是"返回值不等于 -EFAULT"，不能是"返回 0"。这一点和 Windows 侧 `NtAccessCheckAndAuditAlarm` 的判据（返回 `STATUS_SUCCESS`）不同，移植时最容易写错。

```asm
; x86_64 片段：探测 rdi 指向的页是否可读
    mov  al, 21          ; __NR_access
    xor  esi, esi        ; F_OK
    syscall
    cmp  al, 0xf2        ; -14 的低字节，即 -EFAULT
    je   .next_page
```

`cmp al, 0xf2` 这个写法只在返回值确实落在 `-4095..-1` 范围内成立（内核错误码约定），比 `cmp rax, -14` 短 4 字节，是体积敏感场景的常用技巧。

如果目标环境禁用了 `access`（seccomp 过滤、容器里的默认策略），退路是 `mincore`（syscall 27）或直接读 `/proc/self/maps`。`mincore` 的问题是它对未映射页返回 `ENOMEM` 而不是 `EFAULT`，语义上更绕，但同样是"不抛异常"的探测。

### 搜索顺序、页步进与命中窗口

hunter 的搜索起点决定了它的实际耗时。三种常见起点：

1. **从当前 `RSP` 往上扫**：适用于载荷就在栈上、且离当前栈帧不远的情况。缺点是栈上方通常是未映射的 `guard page`，很快就撞到边界。
2. **从 `0x10000` 往上扫**：32 位时代的默认做法，因为低 64KB 永远不可访问（NULL 页保护），从 `0x10000` 开始可以跳过一整段无效区域。
3. **从堆基址附近扫**：如果题目把大缓冲区放在 `malloc` 返回的块里，从 `PEB.ProcessHeap` 或 `brk` 边界附近开始能少扫几百 MB。

页步进的标准写法是 `or dx, 0xfff` 后跟 `inc edx`：前者把地址对齐到本页最后一字节，后者跨到下一页第一字节，下一轮再对齐。这样每页只探测一个地址，调用量从"每字节一次"降到"每 4KB 一次"。x64 上必须用 `or rdx, 0xfff` 的 64 位形式，用 `edx` 会把高位截断，地址一过 4GB 就绕回低地址，表现为"扫到一半开始重复扫同一段"。

命中窗口不是整个地址空间，而是"已提交且可读"的区域。以 64 位进程为例，用户态地址空间名义上有 128TB，实际提交的通常只有几十到几百 MB，但按 4KB 步进仍然要几万到几十万次调用。这就是为什么 x64 上的 hunter 更倾向于"先枚举区域再扫区域内"，而不是"逐页试"。

### 体积、可打印化与编码约束

当输入被限制为可打印字符（`0x20`–`0x7e`）时，hunter 的每一条指令都要用编码器重写，体积膨胀到原来的 2 到 2.5 倍。膨胀主要来自两点：一是 `syscall` 的两个字节 `0F 05` 本身可打印，但前置的寄存器赋值大多不可打印，需要插入无副作用的填充指令构造出目标字节；二是跳转偏移被限制，短跳转要改成多段跳板。

```text
原始形态（不可打印区多）：      b0 15 31 f6 0f 05
可打印化后（示意，非最终字节）：需要把 b0/31/f6 逐个替换为等价的可打印指令序列
```

这里的原则是：**可打印化之后不要相信任何"从网上抄的" hunter 字节串**，因为不同编码器的填充策略不同，抄来的字节串往往依赖特定的寄存器初值。正确做法是用编码器从汇编源码重新生成，并在目标环境里跑一遍。

另外，体积紧张时有一个常被忽略的优化：hunter 不需要"恢复寄存器"——它执行完就 `jmp` 走了，只有被搜索的载荷才需要干净的寄存器状态。所以 hunter 里可以随意破坏 `rax/rcx/rdx/rsi`，只要保留 `rsp` 和（如果载荷要用）`rbp`。

### 检测侧证据：连续探测的访问模式

hunter 的行为在系统调用层是极其显眼的，因为它做的是"人类程序不会做的事"：以固定步长、几万次地探测自己地址空间的可读性。

- **Linux**：`strace -c -e trace=access <pid>` 会看到 `access` 调用数以万计且返回值几乎全是 `-1 EFAULT`。auditd 规则 `-a always,exit -F arch=b64 -S access -F a1=0` 能把它们记进审计日志（`a1` 是第二个参数 `mode`，`0` 即 `F_OK`）。seccomp 过滤器可以直接对这种模式返回 `EPERM`，让 hunter 的判据失效。
- **Windows**：老式 syscall hunter 会产生大量 `NtAccessCheckAndAuditAlarm` 调用，EDR 在 ntdll stub 上的用户态 hook 能按线程统计调用频率；`VirtualQuery` 版本的调用量小得多（每个区域一次），但会在极短时间内连续查询上百个不同基址，同样构成"地址空间枚举"特征。
- **内存特征**：`66 81 CA FF 0F`（`or dx, 0xfff`）是这套技术最稳定的字节签名，配合 `0F 05` 或 `0F 34` 的邻近距离可以做到很低误报。YARA 规则通常写成 `$a = { 66 81 CA FF 0F }` 加上 `#a > 0`。
- **行为链**：hunter 之后必然跟着一次远跳转（跳到刚找到的地址），在 ETW 的 `Microsoft-Windows-Kernel-Process`/线程事件里看不到，但在 EDR 的调用栈采样里，"栈顶从一个可执行页换到另一个完全无关的可执行页"是可用信号。
- **页属性组合**：hunter 本身所在的页通常是"刚被写过的可执行页"（RWX 或 RW→RX 刚切换），这与正常模块页的"加载时即 RX"不同，PE-sieve 的 `private_rx`/`implanted_shc` 会同时命中两处。

## 攻击链与解题流程

### Step 1 量出可控字节与载荷长度
**目的**：确认 hunter 到底放不放得下，避免写了一晚上发现差 6 个字节。
**命令**：

```bash
# 找溢出点与写入长度，确认是否只写一次
objdump -d -M intel ./chall | grep -B6 -A6 'call.*read\|call.*gets\|call.*strcpy'
# 量出栈帧到返回地址的距离
python - <<'PY'
print("padding =", 0x20 + 8)   # 依实际反汇编改这两个数
print("room after ret =", 24 - 8)
PY
```

**失败分支**：`room after ret` 为 0 或负数时不要硬上 hunter，改找"二次读入"路径（`read` 在循环里、或 `main` 返回后还能再触发一次）；如果程序用 `strcpy` 且遇到 `\x00` 截断，tag 必须选全非零字节，同时 hunter 里不能出现 `\x00`。

### Step 2 选定探测原语并验证它在目标上真的不抛异常
**目的**：确认"探测失败只返回错误码"这个前提在目标内核上成立，这是整套技术唯一的地基。
**命令**：

```bash
# Linux：直接验证 access 对未映射地址返回 -EFAULT 而不杀进程
python - <<'PY'
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
bad = 0xdead0000_0000
r = libc.syscall(21, ctypes.c_void_p(bad), 0)   # __NR_access = 21
print("ret =", r, "errno =", ctypes.get_errno(), "(14 = EFAULT)")
PY
```

**失败分支**：如果这里收到 `SIGSEGV` 而不是返回 `-1`，说明环境是 seccomp 沙箱或内核行为不同，转 `mincore`（syscall 27）或直接读 `/proc/self/maps` 做区域枚举；Windows 侧若 `NtAccessCheckAndAuditAlarm` 返回 `0xC0000005` 以外的怪值，改用 `VirtualQuery` 路线。

### Step 3 构造 hunter 并在本地跑通一次完整搜索
**目的**：在真实注入前，用同一份内存布局验证"起始地址 → 页步进 → 匹配 tag → 跳转"整条路径。
**命令**：

```bash
# 用 mmap 造一块带 tag 的区域，再从低地址往上跑 hunter 的等价逻辑
python - <<'PY'
import mmap, ctypes, struct
TAG = b"w00tw00t"
buf = mmap.mmap(-1, 0x4000, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
buf.write(b"\x90" * 0x100 + TAG + b"\xc3")
base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
libc = ctypes.CDLL(None, use_errno=True)
addr = base & ~0xfff
while addr < base + 0x4000:
    probe = (addr | 0xfff) + 1 - 1
    if libc.syscall(21, ctypes.c_void_p(probe), 0) != -1 or ctypes.get_errno() != 14:
        if buf.find(TAG) != -1:
            print("hit at", hex(base + buf.find(TAG))); break
    addr += 0x1000
PY
```

**失败分支**：`mmap` 的 `PROT_EXEC` 被 SELinux 的 `deny_execmem` 拦下时，改用 `PROT_READ|PROT_WRITE` 只验证搜索逻辑；如果 hunter 找到了自己而不是载荷，检查 tag 是否被编进了 hunter 自己的字节流（把 tag 换成不与自身代码重叠的值）。

### Step 4 把 tag + 载荷放到可预测位置
**目的**：保证 hunter 一定能在有限的搜索窗口内命中，而不是扫到地址空间尽头。
**命令**：

```bash
# 确认大缓冲区落在哪个区域、是否可执行
grep -E 'rwx|r-x' /proc/$(pgrep chall)/maps | head
# Windows 侧：查类型与保护属性
python - <<'PY'
import ctypes
from ctypes import wintypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
class MBI(ctypes.Structure):
    _fields_ = [("Base", ctypes.c_void_p), ("AllocBase", ctypes.c_void_p),
                ("AllocProtect", wintypes.DWORD), ("Pad", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]
mbi = MBI(); mbi.Base = 0x10000
print("VirtualQuery ok =", k32.VirtualQuery(ctypes.c_void_p(0x10000), ctypes.byref(mbi), ctypes.sizeof(mbi)))
print("state=0x%x protect=0x%x type=0x%x" % (mbi.State, mbi.Protect, mbi.Type))
PY
```

**失败分支**：目标区域 `Protect` 为 `0x04`（`PAGE_READWRITE`）说明不可执行，hunter 跳过去也会 `0xC0000005`，必须先做一次 `VirtualProtect` 或改走 ROP；如果缓冲区在 32 位进程的 `0x7f000000` 以上而 hunter 用 `edx` 步进，高位被截断会扫不到，改用完整 32 位寄存器。

### Step 5 过检测自检
**目的**：确认 hunter 会不会在落地前就被 syscall 审计或内存扫描抓住。
**命令**：

```bash
# Linux：统计 access 调用量与返回值分布
strace -f -c -e trace=access ./chall 2>&1 | tail -15
# 事件侧：审计规则是否已挂上
auditctl -l | grep -E 'access|mprotect'
```

**失败分支**：`strace` 显示 `access` 调用量只有几十次却仍然命中，说明 hunter 的起点选得很好（从栈顶附近开始），这本身是优点也是特征——检测侧会看"起点是否等于当前栈指针"；如果 `auditctl -l` 为空，不能据此判断"不会被记录"，容器与云主机的审计往往在宿主机侧。

## 常见变体与绕过

1. **单 tag 加长度校验**：命中一次 4 字节后不比较第二次，改为检查 `+4` 处是否是合法的载荷首字节 → 适用条件：内存很干净、误命中概率可接受 → 差异是省 6 字节，但误跳概率上升。
2. **tag 放在载荷尾部**：hunter 匹配到 tag 后往回跳固定偏移 → 适用条件：载荷头部字节受限（比如必须以 `\x00` 开头）→ 差异是偏移要写死，且回头跳的距离必须小于一页。
3. **`VirtualQuery` 区域枚举**：一次拿到 `RegionSize`，直接跳到区域末尾 → 适用条件：x64、能解析 kernel32 → 差异是调用量从几万降到几百，但 hunter 体积翻倍。
4. **SEH 兜底探测**（仅 x86）：装 `fs:[0]` 异常链，直接 `mov eax,[edx]` 硬读 → 适用条件：目标没有启用 SafeSEH 之外的额外保护 → 差异是每次命中异常都要走一遍内核分发，慢 10 倍以上，且异常事件本身会被 EDR 记录。
5. **`mincore` 探测**（Linux）：syscall 27，返回 `ENOMEM` 表示未映射 → 适用条件：`access` 被 seccomp 拦掉 → 差异是判据从"不等于 -EFAULT"变成"返回值是否为 0"，且要传一个 `unsigned char` 输出缓冲。
6. **读 `/proc/self/maps` 解析**：完全不探测，直接按映射表定位 → 适用条件：能调 `open/read` → 差异是零风险但体积暴涨（需要字符串与解析逻辑），几乎不可能塞进小缓冲。
7. **多阶段 hunter**：第一段只找 tag，找到后把控制权交给 tag 后面的第二段，第二段再做权限切换 → 适用条件：载荷需要 RX 页才能跑 → 差异是把"搜索"与"准备执行环境"拆开，两段各自都能很小。
8. **反向搜索**：从高地址往下扫 → 适用条件：载荷一定在栈上方的高地址区 → 差异是起始点更接近目标，但如果范围估计错误会直接扫到边界。
9. **可打印化 hunter**：全部字节落在 `0x20`–`0x7e` → 适用条件：输入被 `isprint` 过滤 → 差异是体积 ×2.5，且需要重新验证每一条指令的副作用。
10. **tag 用栈上已有数据**：不额外写 tag，直接搜索栈上已知的返回地址模式 → 适用条件：栈布局完全确定 → 差异是零额外字节，但任何编译选项变化都会失效。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `strace` | 统计探测类 syscall 的次数与返回值 | `-f -c -e trace=access,mincore` |
| `perf trace` | 无 `strace` 时的 syscall 采样 | `perf trace -e access -p <pid>` |
| `ausyscall` | 查 syscall 号与名称对应 | `ausyscall x86_64 access` |
| `auditctl` | 挂 syscall 审计规则 | `-a always,exit -F arch=b64 -S access` |
| `gdb` | 断在 hunter 循环里看寄存器步进 | `b *0x...` + `info registers rdx` |
| `pwndbg` | `vmmap` 直接看哪些页可读可执行 | `vmmap`、`search -t string w00t` |
| `ROPgadget` | 找 `jmp rsp` 等短跳板替代 hunter | `--only "jmp|call"` |
| `msfvenom` | 生成参考 hunter 并对比体积 | `-p windows/exec` 与 `-p linux/x64/exec` |
| `nasm` | 汇编 hunter 并看字节长度 | `-f bin -o h.bin h.asm` |
| `xxd` | 检查 tag 与 hunter 是否有字节重叠 | `xxd -g1 h.bin` |
| `moneta` | 扫线程与私有 RX 页 | `--pid N --option scan_private_rx` |
| `pe-sieve` | 扫注入与 shellcode 特征 | `/pid N /shellc /dmode 3` |

下面这个脚本在 Linux 上用真实的 `access` 语义模拟 hunter 的搜索过程，输出每一步的探测地址、返回值与最终命中位置，用来在写汇编之前确认搜索窗口与步进策略：

```python
#!/usr/bin/env python3
# hunter_sim.py —— 用 access(2) 语义模拟 egghunter 的搜索过程
# 输入：--size 区域大小（默认 0x8000）、--tag 标记（默认 w00tw00t）
# 输出：每个页的探测结果；命中时打印绝对地址与相对偏移
import argparse, ctypes, mmap, sys

NR_ACCESS = 21          # x86_64；i386 为 33
EFAULT = 14

def probe(libc, addr: int) -> bool:
    """返回该地址是否可读（内核能读到，不要求是合法路径）。"""
    ctypes.set_errno(0)
    ret = libc.syscall(NR_ACCESS, ctypes.c_void_p(addr), 0)
    return not (ret == -1 and ctypes.get_errno() == EFAULT)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0x8000)
    ap.add_argument("--tag", default="w00tw00t")
    args = ap.parse_args()

    tag = args.tag.encode()
    buf = mmap.mmap(-1, args.size,
                    prot=mmap.PROT_READ | mmap.PROT_WRITE)
    off = args.size // 2
    buf.seek(off); buf.write(tag + b"\x90" * 16 + b"\xc3")
    base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    libc = ctypes.CDLL(None, use_errno=True)

    addr = base & ~0xFFF
    end = base + args.size
    while addr < end:
        page_end = (addr | 0xFFF)          # hunter 里的 or dx,0xfff
        ok = probe(libc, page_end)
        print(f"probe {page_end:#x} readable={ok}")
        if ok:
            pos = buf.find(tag, max(0, page_end - base & ~0xFFF))
            if pos != -1:
                print(f"tag at {base + pos:#x} (offset {pos:#x})")
                return 0
        addr += 0x1000                      # hunter 里的 inc edx
    print("not found")
    return 1

if __name__ == "__main__":
    sys.exit(main())
```

脚本的 I/O：标准输出每行一个探测点，便于用 `grep readable=True` 快速看命中页；退出码 0 表示找到、1 表示扫完未命中。把 `--size` 调大就能观察"逐页探测"的调用量增长——这正是检测侧看到的那条曲线。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| x64 用 `edx` 做步进 | 扫到 4GB 边界后地址回绕，重复扫低地址 | 在 gdb 里看 `rdx` 高位是否被清零，或直接改用 `or rdx, 0xfff` |
| 判据写成"返回 0 即可读" | 大部分页被判为不可读，扫不到 tag | 用 `hunter_sim.py` 打印返回值，确认判据是 `!= -EFAULT` |
| tag 出现在 hunter 自身字节里 | hunter 立刻"找到"自己，跳进自己的中间 | `xxd hunter.bin` 搜 tag 的 4 字节，确认不重叠 |
| 目标页不可执行 | hunter 正确命中，跳过去 `SIGSEGV`/`0xC0000005` | 命中后先 `VirtualQuery`/`maps` 看保护位，再决定是否 `mprotect` |
| 起始地址从 0 开始扫 | 要几百万次调用，目标进程直接卡死或超时 | 把起点改成 `rsp & ~0xfff` 或 `0x10000`，对比调用量 |
| 32 位 hunter 放进 x64 进程 | 段寄存器与位数不匹配，探测原语直接崩 | `file` 与 `uname -m` 对照，或看 `checksec` 的架构输出 |
| 忘了 hunter 会破坏寄存器 | 跳转后载荷用到 `rax/rcx` 的旧值，行为异常 | 在跳转前打印寄存器快照，与载荷首指令的期望值对照 |
| seccomp 把 `access` 拦成 `EPERM` | 判据永远为"可读"，hunter 乱扫 | `grep Seccomp /proc/<pid>/status` 看过滤模式，改用 `mincore` |

其中"目标页不可执行"与"起点选错"是最常见的两个浪费时间的坑：前者表现为 hunter 明明命中却崩在载荷第一条指令，后者表现为程序跑了十几秒还没反应。两者的验证方法都很直接，写 hunter 之前先把这两项确认掉，能省掉大部分调试。

## 进阶方向

1. **区域枚举优先的现代 hunter**：读 `VirtualQuery`/`NtQueryVirtualMemory` 的返回结构，理解"按 `AllocationBase + RegionSize` 跳转"为什么能把调用量降两个数量级。
2. **seccomp 与探测原语的对抗**：研究 `seccomp-bpf` 如何按 syscall 号与参数过滤，以及为什么 `EPERM` 返回值会让 hunter 的"可读"判据整体翻转。
3. **异常驱动的探测**：对比 x86 的 `fs:[0]` SEH 与 x64 的 VEH（`AddVectoredExceptionHandler`），理解为什么 x64 上"硬读再捕获"的成本高到不值得。
4. **编码器约束下的体积优化**：读可打印 shellcode 编码器的实现，理解"用等价指令构造目标字节"如何把 32 字节变成 80 字节，以及哪些指令是"编码友好"的。
5. **检测侧的 syscall 频率基线**：采集正常进程的 `access` 调用分布，理解为什么"几万次 EFAULT"是一个几乎零误报的特征（本文未给出具体阈值，需按环境实测）。

## 参考来源

- [access(2) - Linux man page](https://man7.org/linux/man-pages/man2/access.2.html) （访问于 2026-12-13）
- [mincore(2) - Linux man page](https://man7.org/linux/man-pages/man2/mincore.2.html) （访问于 2026-12-13）
- [Linux x86_64 syscall table](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl) （访问于 2026-12-13）
- [VirtualQuery - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery) （访问于 2026-12-13）
- [MEMORY_BASIC_INFORMATION - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information) （访问于 2026-12-13）
- [Metasploit egghunter 源码（windows/x86）](https://github.com/rapid7/metasploit-framework/tree/master/external/source/shellcode/windows/x86/src/egghunter) （访问于 2026-12-13）
- [moneta - GitHub](https://github.com/hasherezade/moneta) （访问于 2026-12-13）
- [seccomp(2) - Linux man page](https://man7.org/linux/man-pages/man2/seccomp.2.html) （访问于 2026-12-13）
