---
title: "CTF Misc - 直接与间接系统调用（Syscall Stub 与门控）"
categories: ["misc"]
topics:
  - "x64 stub 字节结构"
  - "SSN 运行时解析"
  - "Halo's Gate 邻居推算"
  - "Tartarus 与 RecycledGate"
  - "间接 syscall 跳板"
  - "调用栈与门控"
signals:
  - 'ntdll 的 Nt* stub 前导为 4C 8B D1 B8 与 0F 05 C3 之间的立即数'
  - '调用栈里 syscall 指令地址落在匿名私有页而非 ntdll .text'
  - '内存中出现大量 21 字节左右的小段 stub 与 SSN 表'
  - 'PE-sieve 的 shellc 报告标记 ntdll 多个导出被 JMP 到私有页'
  - '线程 RIP 在静态反汇编中对不上任何模块的导出区间'
  - 'ETW-TI 记录的调用方栈顶模块为 UNKNOWN'
  - '同一二进制在不同 build 上调用返回 0xC0000003/C00000BB 等异常状态'
load_when: "遇到 ntdll 被 hook 后要自建 syscall、需要判断直接 syscall 与间接 syscall 哪个还能过门控、或要为 CTF 写 POC 时加载"
---

# CTF Misc - 直接与间接系统调用（Syscall Stub 与门控）

> **适用版本**：Windows 10 19041–19045（x64）、Windows 11 22631/26100（x64）；SSN 与 ntdll 布局随 build 变化，所有方案都必须在运行时解析，不可硬编码；x86/WOW64 走的是另一条 `wow64cpu` 路径。
> **最后更新**：2026-12-13
> **覆盖**：x64 syscall stub 的字节结构与 `0x20` 对齐排布、Hell's Gate/邻居推算/Tartarus/RecycledGate/FreshyCalls 五类 SSN 解析法的适用边界、直接 syscall 在调用栈与 RIP 上的两个破绽、间接 syscall 与 `syscall; ret` 跳板、硬件断点与 instrumentation callback 门控、PE-sieve 与 ETW-TI 的检测面。
> **参考**：MDSec 2020 直接系统调用分析、HellsGate/TartarusGate/FreshyCalls/RecycledGate 四个公开实现、SysWhispers3 的 egg-hunting 设计、Microsoft Learn 的 `NtAllocateVirtualMemory` 文档。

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

判断一个样本用了哪种 syscall 方案，先看 stub 长什么样、`syscall` 指令在哪、调用栈顶端是谁。三条线索里任意一条成立，就进入对应分支。

| 观察点 | 含义 | 下一步 |
|---|---|---|
| 代码里出现 `4C 8B D1 B8` 紧接 `0F 05` | 自建 stub，SSN 硬编码或运行时填充 | 读立即数，与基线 SSN 表对照 |
| 只有 `B8 <ssn>` 没有 `0F 05` | 间接 syscall：`jmp` 进 ntdll 的 `syscall` | 解跳转目标，确认落在 ntdll `.text` |
| 多个桩间隔 `0x20` | 按 SSN 顺序批量生成的 stub 表 | 数数量，判断覆盖了哪些内核操作 |
| 栈顶返回地址指向堆/私有页 | 直接 syscall 的典型指纹 | 用 x64dbg 断在 `0F 05` 看 `[rsp]` |
| 二进制里没有 `0F 05` 但确有系统调用 | 间接或 JOP 跳板 | 搜 `FF 25`/`jmp rax` 类转发 |
| `GetProcAddress("Nt*")` 被大量调用且立即数被写进缓冲区 | 运行时解析 SSN（Halo's Gate 类） | 跟踪解析结果与写回位置 |
| 同一操作在不同 build 上返回 `0xC0000003`（非法参数） | SSN 错位，跨 build 硬编码 | 换运行时解析，见核心知识点 2 |
| pe-sieve `shellc` 列出私有页中的 stub | 内存里有非映像代码 | 导出手册核对 SSN |

反过来的经验同样成立：**只要在私有页里看到 `B8 xx xx xx xx 0F 05`，基本可以断定是自建 syscall**，无论它最终是直接执行还是跳进 ntdll——因为合法的 Windows 二进制不会把 stub 放在堆上。

## 核心知识点

### x64 stub 的字节结构与 SSN 排布

x64 上每个 `Nt*`/`Zw*` 导出的 stub 是固定形状：

```
4C 8B D1              mov r10, rcx
B8 <imm32>            mov eax, <SSN>
0F 05                 syscall
C3                    ret
```

`r10` 承载第一个参数相关的约定（`syscall` 会覆盖 `rcx`，所以内核 ABI 用 `r10` 传第一个参数），`eax` 放系统调用号。四个字段的位置是固定的：`+0` 到 `+2` 是 `4C 8B D1`，`+3` 是 `B8`，`+4` 到 `+7` 是 SSN（小端 32 位），`+12` 是 `0F`，`+13` 是 `05`。

stub 在 ntdll 的 `.text` 里**按 SSN 递增连续排列，每个间隔 `0x20`**。这条不变式是整个 SSN 解析体系的地基：地址相差 `0x20` 的两个 stub，SSN 恰好相差 1。实测基线（19041 x64，以本机 `Bytes` 输出为准，换 build 必变）：`NtAllocateVirtualMemory` 立即数为 `0x18`，`NtProtectVirtualMemory` 为 `0x50`。把这两个数字硬编码进二进制是最常见的翻车原因。

WOW64 进程完全不同：32 位 ntdll 的 stub 调 `SharedUserData + 0x300` 处的 `Wow64SystemServiceCall`，由 `wow64cpu!CpupSyscallStub` 切到 64 位再执行 `syscall`，参数表还要经过一次翻译。所以在 32 位进程里直接用 x64 stub 一定失败，返回的是参数类型错误而不是「找不到函数」。

### 从 stub 读 SSN：Hell's Gate 与邻居推算

最直接的做法（Hell's Gate）是把 `Nt*` 的地址取出来，验证 `+0..+2` 是 `4C 8B D1`、`+3` 是 `B8`，然后读 `+4` 的 32 位立即数。干净环境下这一步就结束了。

被 hook 时 stub 首字节变成 `E9`（或 `68 ... C3`），立即数读不到，于是用邻居推算：沿地址向两侧找间隔为 `0x20` 的整数倍、且形态完好的 stub，记其 SSN 为 `s`、偏移为 `delta` 个槽位，则目标 SSN = `s - dir * delta`（`dir` 为 `+1` 表示向高地址找）。伪代码：

```
for delta in 1..20:
  for dir in (+1, -1):
    q = p + dir * delta * 0x20
    if read32(q+4) valid and (q+12,q+13) == (0x0F, 0x05):
        return read32(q+4) - dir * delta
```

关键校验是 `+12/+13` 必须是 `0F 05`——只校验前 4 字节会把 EDR 的 trampoline 当成干净 stub，算出偏移一位的 SSN，最终表现为调用返回 `0xC0000003` 而不是崩溃，极难定位。邻居扫描的上限设 20 个槽位（`0x280` 字节）足够，因为 hook 只覆盖入口，不会连续改几十个函数。

### 邻居也被 hook：Tartarus 与 RecycledGate

Halo's Gate 假设"被 hook 的函数旁边至少有一个干净的"，当 EDR 对整段敏感函数批量下 hook 时这个假设不成立。两种补救：

- **Tartarus Gate**：对邻居做二次校验，不只看前 4 字节，还要确认被改的邻居是「真正的 hook」而非「本身就在 syscall 段外」，并处理邻居的 `jmp` 落点仍在 ntdll 内的情况——此时可以从落点里的原始字节恢复 SSN。
- **RecycledGate**：顺着 `jmp` 的目标地址走进 EDR 的 trampoline，在 trampoline 里找到被搬走的原始 `mov eax, imm32` 或 `0F 05`，从那里取 SSN。前提是 EDR 用的是「搬迁原始指令」型 hook，而不是「吃掉前 5 字节直接跳评估函数」型。

另有一条完全绕开 stub 的路——**FreshyCalls**：把 `Nt*` 导出按函数地址排序，序号即 SSN（因为地址顺序等于 SSN 顺序）。它不读任何 stub 字节，所以对 hook 完全免疫；代价是依赖「导出表包含全部 `Nt*`」这一事实，遇到被裁剪的导出表或 `win32u` 转发会漏项，且必须处理 `Zw*` 与 `Nt*` 指向同一地址的去重。

| 方法 | 依赖的不变式 | 抗 hook | 失效条件 |
|---|---|---|---|
| 读立即数 | stub 未被改 | 否 | 任何入口 hook |
| Halo's Gate | 邻居间隔 `0x20` 且干净 | 部分 | 批量 hook |
| Tartarus Gate | 邻居可校验、hook 落点在 ntdll | 较强 | hook 落点出 ntdll |
| RecycledGate | trampoline 内有原始指令 | 较强 | 评估型 hook |
| FreshyCalls | 地址序 = SSN 序 | 是 | 导出表裁剪/去重失败 |

### 直接 syscall 的两个破绽

自己执行 `syscall` 指令看起来干净，但留下两处痕迹：

1. **`syscall` 指令的地址**。合法调用时该地址在 ntdll `.text` 内；直接 syscall 时它在你的私有页或映像里。任何能读指令指针的消费者（ETW-TI 的部分事件带 `InstructionPointer`，或内核回调里读 `KTHREAD` 的 `UserRip`）都能一眼分辨。
2. **用户栈顶的返回地址**。进入内核时 `[rsp]` 是 `syscall` 的下一条指令地址：合法调用指向 ntdll stub 的 `ret`，直接 syscall 指向你自己的模块或堆。EDR 在进程/线程回调里读用户栈或用 `RtlVirtualUnwind` 展开，就能看到「调用链里没有 ntdll 帧」或者「帧的模块归属是匿名内存」。

第二条比第一条更难绕过，因为它不依赖指令指针的采集，只需要一次读内存。这也是 2022 年之后大量「直接 syscall」样本被判定的主因——不是 `0F 05` 本身可疑，而是它周围没有 ntdll；把 `ret` 换成 `jmp`/`call` 的变体也绕不开这两条推论。

### 间接 syscall：让 `syscall` 指令留在 ntdll

间接 syscall 的思路是：SSN 还是自己填，但 `syscall` 指令借用 ntdll 里的那一条。

```
4C 8B D1          mov r10, rcx
B8 <imm32>        mov eax, <SSN>
FF 25 <disp32>    jmp qword ptr [rip+disp32]   ; → ntdll!...0F 05 C3
```

跳转目标用两种方式取：在 ntdll `.text` 里搜 `0F 05 C3` 序列（`syscall; ret`），或找任意已知 stub 的 `+12` 地址。用 `jmp` 而不是 `call` 是关键——`ret` 会把控制权交还给**你的调用者**，栈上只多出一帧「调用者 → stub」，而不会多出一帧假的 ntdll。

效果：`syscall` 指令地址回到 ntdll 内，破绽 1 被消掉；但破绽 2 依然存在——栈顶返回地址仍指向你的 stub，只是因为 stub 与调用者相邻，看起来比直接 syscall 自然一些。所以间接 syscall 属于「降低可疑度」而非「消除痕迹」。当前状态：在只做指令指针校验的环境里可用，在展开用户栈的环境里条件可用。

### 门控：硬件断点、instrumentation callback 与栈伪装

要在「调用栈也要像 ntdll」这一层继续加固，公开手段有三类：

| 手段 | 机制 | 代码改动 | 遗留痕迹 | 当前状态 |
|---|---|---|---|---|
| 硬件断点门控 | `DR0 = ntdll 内 0F 05` 地址，VEH 捕获 `EXCEPTION_SINGLE_STEP` 后改 `eax` 再续跑 | 无 | 调试寄存器、VEH 链、单步异常频率 | 条件可用 |
| instrumentation callback | `NtSetInformationProcess(ProcessInstrumentationCallback, ...)` 注册返回钩子 | 无 | 回调地址、`ProcessInstrumentationCallback` 信息类 | 条件可用 |
| 栈伪造 | 在私有页伪造一帧「假 ntdll 返回地址」，`syscall` 前切换 `rsp` | 有 | 栈上出现指向 ntdll 但语义不通的帧 | 实验性 |
| `syscall; ret` JOP | 把 `0F 05 C3` 当 gadget 串起来 | 有 | gadget 地址、ROP 链形态 | 条件可用 |

硬件断点门控的细节值得记：`EXCEPTION_SINGLE_STEP` 在 `syscall` 之前触发（断点命中在指令执行前），此时 `eax` 还是你的值，VEH 可以改写它再 `Continue`，于是「指令在 ntdll 内、SSN 是你选的」同时成立。代价是 `DR0`–`DR3` 可被 `GetThreadContext` 读到，且新线程不继承断点，需要每线程设置。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是 x64 系统调用的 ABI 与 ntdll stub 的字节结构（mov r10,rcx / mov eax,SSN / syscall / ret，按 0x20 对齐排布）；L2 实现/库层是 Hell's Gate、邻居推算、Tartarus、RecycledGate、FreshyCalls 五类 SSN 解析与直接、间接两种调用形态；L3 工具/环境层是 x64dbg 断点、pe-sieve 的 shellc 与 hooks、ETW-TI 会话；L4 题型/出题层是「stub 长什么样、syscall 在哪、栈顶是谁」三条线索。
- **L1｜stub 结构与 0x20 间隔是不变式，SSN 不是**：仍然成立。地址相差 0x20 的两个 stub SSN 恰好相差 1，这条从 Win10 19041 到 Win11 26100（2024 年） 都成立，是整个解析体系的地基；但立即数本身随 build 变，把 NtAllocateVirtualMemory 为 0x18、NtProtectVirtualMemory 为 0x50 这类基线硬编码进二进制，是跨版本必翻车的写法。
- **L2｜硬编码 SSN 跨 build 使用已经不可行**：已失效。错位的表现不是崩溃而是调用返回 0xC0000003（非法参数），极难定位；正确做法是运行时解析，并在启动时用两条独立方法互校，一旦不一致就先停下，这比事后调试省时间。
- **L2｜Halo's Gate 的邻居推算只在「邻居干净」时成立**：条件可用。沿地址按 0x20 的正负整数倍找形态完好的 stub，用 s 减 dir 乘 delta 回推 SSN；关键校验是 +12 与 +13 必须是 0F 05，只校验前 4 字节会把 EDR 的 trampoline 当干净 stub，算出的 SSN 偏一位而调用仍返回错误码而不是崩溃。
- **L2｜批量 hook 下 Tartarus 与 RecycledGate 是两条补救**：条件可用。Tartarus 对邻居做二次校验并处理落点仍在 ntdll 内的情况，RecycledGate 顺 trampoline 找被搬走的原始 mov eax,imm32；两者都依赖 hook 形态，遇到「吃掉前 5 字节直接跳评估函数」的实现就失效，判断前要先看目标 EDR 的 hook 类型。
- **L2｜FreshyCalls 完全不读 stub 字节**：条件可用。把 Nt 系列导出按函数地址升序排列，序号即 SSN，对入口 hook 免疫；代价是依赖导出表完整，遇到裁剪过的导出表或 win32u 转发会漏项，且必须处理 Zw 与 Nt 同址去重，否则排序整体偏移。
- **L2｜直接 syscall 的两个破绽里栈顶更难绕**：窗口收窄。0F 05 落在私有页会被指令指针校验发现；更致命的是进入内核时栈顶指向自己的模块或堆而不是 ntdll stub 的 ret，任何能展开用户栈的消费者一次读内存就能判定，2022 年之后大量直接 syscall 样本正是败在这一条。
- **L2｜间接 syscall 只降低可疑度，不消除痕迹**：条件可用。做法是自己填 SSN、用 jmp qword ptr [rip+disp] 跳进 ntdll 的 0F 05 C3，让 syscall 指令地址回到映像内；必须用 jmp 而不是 call，否则栈上多出一帧假 ntdll。第二个破绽仍在，所以只对做指令指针校验的环境成立，对展开用户栈的环境条件可用。
- **L3｜门控手段都带各自的 IOC**：条件可用。硬件断点门控让 DR0 指向 ntdll 的 0F 05、由 VEH 捕获 EXCEPTION_SINGLE_STEP 后改 eax，零代码改动但调试寄存器可被读、新线程不继承；InstrumentationCallback 一次注册对所有线程生效，但回调地址本身可枚举；伪造栈帧属实验性，还会留下语义不通的 ntdll 帧。
- **L3｜WOW64 走的是另一条路径**：仍然成立。32 位 ntdll 的 stub 调 SharedUserData+0x300 处的 Wow64SystemServiceCall，由 wow64cpu!CpupSyscallStub 切到 64 位再执行 syscall，参数表还要翻译一次；在 32 位进程里套 x64 stub 一定失败，返回的是参数类型错误而不是「找不到函数」。
- **验证**：读 `[W.Ssn]::Bytes('ntdll.dll','NtClose',16)` 确认 +12 与 +13 是 0F-05、前四字节是 4C-8B-D1-B8，再用 `[W.Ssn]::WhereIs([W.Ssn]::SyscallAddr())` 确认跳板页属性为 MEM_IMAGE 且带 EXECUTE，最后 `pe-sieve /pid <pid> /shellc /hooks` 看私有页是否被列出；注意 Sysmon 没有 syscall 事件，查不到任何记录不能当作「无检测」的证据。

## 攻击链与解题流程

### Step 1 建立本机 SSN 基线

**目的**：拿到当前 build 的真实 SSN 表，作为后续 stub 生成与校验的唯一真源。

**命令**：

```powershell
# 依赖「工具与脚本模板」里的 Ssn.ps1（定义 [W.Ssn]）
. .\Ssn.ps1
[W.Ssn]::Table() | Format-Table -AutoSize       # Name/Ssn/Addr/Form
[W.Ssn]::Ssn('NtAllocateVirtualMemory')          # 单个查询，被 hook 时自动邻居推算
[W.Ssn]::Bytes('ntdll.dll','NtCreateFile',16) -join ' '
```

**失败分支**：`Ssn` 抛 `stub unreadable`，说明目标函数入口被改且邻居全被改，改用 `FreshyCalls` 排序法（`[W.Ssn]::ByAddressOrder()`）；`Table()` 半数条目 `Form=HOOK` 说明 ntdll 被整体 hook，先按《用户态 Hook 移除》一篇恢复或直接换间接路线；读到 `0x18`/`0x50` 之外的怪值，核对是否把 `Zw*` 与 `Nt*` 混用（两者同址，SSN 相同）。

### Step 2 选择直接还是间接

**目的**：根据目标环境的检查强度选形态，避免过度设计或不足。

**命令**：

```powershell
. .\Ssn.ps1
[W.Ssn]::SyscallAddr()                          # ntdll 内 0F 05 C3 的地址，0 表示 stub 已被 hook
[W.Ssn]::WhereIs([W.Ssn]::SyscallAddr())        # 跳板必须在 MEM_IMAGE 且带 EXECUTE
[W.Ssn]::Ssn('NtClose') -eq [W.Ssn]::ByAddressOrder('NtClose')   # 两法互校，True 才算一致
```

**失败分支**：`SyscallAddr` 返回 0（连 `NtClose` 都被 hook），改走 FreshyCalls + 直接 syscall 或硬件断点门控；`WhereIs` 显示 `MEM_PRIVATE`，说明拿到的地址不在 ntdll 映像内，不能当跳板；两法互校得 `False`，说明 SSN 偏位或 `Ntdll*` 前缀污染了排序，先用 `Table()` 核对单个函数。

### Step 3 生成 stub 并验证返回码

**目的**：让 stub 跑通一个无害的 `Nt*` 调用，确认 SSN、参数布局、跳转目标三者都对。

**命令**：

```powershell
. .\Ssn.ps1
$ssn = [W.Ssn]::Ssn('NtAllocateVirtualMemory'); $tgt = [W.Ssn]::SyscallAddr()
$stub = [byte[]](0x4C,0x8B,0xD1,0xB8) + [BitConverter]::GetBytes([int]$ssn) + [byte[]](0xFF,0x25,0,0,0,0) + [BitConverter]::GetBytes([long]$tgt)
[W.Ssn]::Hex($stub) + "  len=" + $stub.Length    # 22 字节，前 4 字节恒为 4C-8B-D1-B8
```

**失败分支**：`$tgt` 为 0 时 `FF 25` 跳到 NULL，调用即 `0xC0000005`，先回 Step 2 修跳板；调用返回 `0xC0000003` 是 SSN 偏一位或参数顺序错（`NtAllocateVirtualMemory` 为 `BaseAddress/ZeroBits/RegionSize/AllocationType/Protect`，与 Win32 完全不同）；`AccessViolation` 说明这段字节所在页没有执行权限，`Add-Type` 生成的内存不可执行，真正调用要交给编译好的 C 桩或 x64dbg 手工调用。

### Step 4 加固：让栈与调用点更像 ntdll

**目的**：在指令指针之外，把用户栈顶的返回地址问题降到最低。

**命令**：

```powershell
. .\Ssn.ps1
[W.Ssn]::WhereIs([W.Ssn]::SyscallAddr())          # 跳板页属性，必须 MEM_IMAGE + EXECUTE
[W.Ssn]::Bytes('ntdll.dll','NtClose',16) -join ' ' # 干净 stub 的第 12/13 字节应为 0F-05
```

**失败分支**：`WhereIs` 报 `MEM_PRIVATE`，说明跳板其实落在私有页，间接方案退化成直接 syscall；`Bytes` 的 `+12` 不是 `0F 05`，说明 `NtClose` 也被 hook，换另一个干净 stub 或改走 FreshyCalls；若 x64dbg 在 `0F 05` 处断下后看到 `[rsp]` 指向 `UNKNOWN`，这是最强的栈指纹，只能靠 instrumentation callback 或伪造栈帧继续压，而两者本身都会留下新的 IOC。

### Step 5 检测侧核对：哪些遥测能看到你

**目的**：量化痕迹，判断方案在目标环境是否还成立。

**命令**：

```powershell
.\pe-sieve.exe /pid $PID /shellc /hooks /out .\sieve.json
Get-Content .\sieve.json -Raw | ConvertFrom-Json | Select-Object -ExpandProperty scans
# Sysmon 无 syscall 事件；ETW-TI 消费端过滤 TASK_ALLOCVM(6)/TASK_PROTECTVM(2)/TASK_MAPVIEW(3)
```

**失败分支**：`pe-sieve` 没报 stub 但内存里确实有，说明该版本按 `shellc` 特征不覆盖间接跳板，改用 `/hooks` 或手工扫私有页；`Sysmon` 通道为空属正常（它没有 syscall 事件），不要据此得出「无检测」结论；ETW-TI 无记录时先确认会话是否以 `EVENT_TRACE_FLAG_SYSTEMCALL` 开启，关闭状态下所有 syscall 分析都是盲区。

## 常见变体与绕过

1. **直接 syscall + 运行时解析 SSN** → 适用条件：ntdll 被 hook；与主线差异：不硬编码，跨 build 可用，但 `0F 05` 在私有页的指纹最强。
2. **间接 syscall（jmp 到 `0F 05 C3`）** → 适用条件：能找到 ntdll 内的 `syscall; ret`；与主线差异：指令地址回归 ntdll，栈顶仍指向自身。
3. **SysWhispers3 式 egg-hunting** → 适用条件：需要在不同 build 上免维护；与主线差异：stub 里放标记字节，运行时回填 SSN，避免立即数被静态匹配。
4. **FreshyCalls 排序法** → 适用条件：导出表完整；与主线差异：完全不读 stub 字节，对入口 hook 免疫。
5. **RecycledGate 顺 trampoline** → 适用条件：EDR 用搬迁型 hook；与主线差异：从 trampoline 里取原始立即数，抗批量 hook。
6. **Tartarus Gate 邻居二次校验** → 适用条件：邻居部分被 hook；与主线差异：多一层落点归属判断，误判率更低。
7. **硬件断点门控** → 适用条件：能在本线程装 VEH；与主线差异：零代码修改，但 DR 寄存器与新线程需逐个处理。
8. **instrumentation callback 门控** → 适用条件：有 `PROCESS_SET_INFORMATION`；与主线差异：一次注册对所有线程生效，但回调本身就是可枚举的 IOC。
9. **`syscall; ret` ROP 链** → 适用条件：能控栈；与主线差异：完全不用自建 stub，代价是链形态极易被静态识别。

## 工具与脚本模板

| 工具 | 版本区间 | 用途与关键参数 | 已知被杀/检测特征 |
|---|---|---|---|
| `HellsGate`（参考实现） | 2020+ | 读立即数取 SSN，演示最小可行 stub | 源码含固定字节序列，静态可查 |
| `TartarusGate` | 2021+ | 邻居校验 + 落点判断 | 同上 |
| `FreshyCalls` | 2021+ | 地址排序得 SSN，不读 stub | 需处理 `Zw*` 去重 |
| `RecycledGate` | 2022+ | 从 trampoline 恢复 SSN | 依赖 hook 形态 |
| `SysWhispers3` | 3.x | `--resolve`/`--egg` 生成跨 build stub | 生成物带特征字符串 |
| `pe-sieve` | 0.3.x | `/shellc /hooks` 找私有页代码 | 注入式扫描可能被拦 |
| `x64dbg` | 2023+ 构建 | 断在 `0F 05` 看 `[rsp]` 归属 | 调试器附加触发反调试 |
| `WinDbg` | 10.x | `!address`、`u` 核对 stub 与页属性 | 需配置 |
| `dumpbin` | VS 2022 | `/exports` 取导出地址，做排序基线 | 无 |
| `Sysmon` | 15.x | 事件 7/8/10，对 syscall 本身盲 | 无 syscall 事件 |

下面脚本做三件事：读 SSN（含邻居推算）、找 ntdll 的 `syscall; ret`、按地址序解析。I/O：返回对象数组并在控制台格式化，`SelfTest` 会在当前进程分配一页并释放。

```powershell
# Ssn.ps1 —— 只读 ntdll，不修改任何代码页
Add-Type -Namespace W -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class Ssn {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
  static extern IntPtr GetModuleHandle(string n);
  [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
  static extern IntPtr GetProcAddress(IntPtr h, string n);
  [DllImport("kernel32.dll")]
  static extern UIntPtr VirtualQuery(IntPtr a, out MBI m, UIntPtr len);

  [StructLayout(LayoutKind.Sequential)]
  public struct MBI {
    public IntPtr Base; public IntPtr AllocBase; public uint AllocProtect; public uint Pad0;
    public UIntPtr RegionSize; public uint State; public uint Protect; public uint Type; public uint Pad1;
  }

  static readonly string[] Targets = {
    "NtAllocateVirtualMemory","NtProtectVirtualMemory","NtCreateFile","NtOpenProcess",
    "NtWriteVirtualMemory","NtReadVirtualMemory","NtCreateThreadEx","NtMapViewOfSection",
    "NtQueueApcThread","NtSetContextThread","NtResumeThread","NtClose"
  };
  const int Space = 0x20;

  static IntPtr Addr(string fn) {
    IntPtr h = GetModuleHandle("ntdll.dll"), p = GetProcAddress(h, fn);
    if (p == IntPtr.Zero) throw new ArgumentException("export not found: " + fn);
    return p;
  }
  public static byte[] Bytes(string mod, string fn, int n) {
    var b = new byte[n];
    Marshal.Copy(Addr(fn), b, 0, n);
    return b;
  }
  static bool IsClean(IntPtr q) {
    var b = new byte[14];
    try { Marshal.Copy(q, b, 0, 14); } catch { return false; }
    return b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1 && b[3] == 0xB8
        && b[12] == 0x0F && b[13] == 0x05;
  }
  static string Form(byte[] b) {
    if (b[0] == 0xE9) return "HOOK_JMP";
    if (b[0] == 0x68) return "HOOK_PUSH_RET";
    if (b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1) return "CLEAN";
    return "UNKNOWN";
  }

  static int Imm(IntPtr q) {
    var b = new byte[8];
    Marshal.Copy(q, b, 0, 8);
    return BitConverter.ToInt32(b, 4);
  }

  public static int Ssn(string fn) {
    IntPtr p = Addr(fn);
    if (IsClean(p)) return Imm(p);
    for (int d = 1; d <= 20; d++)
      foreach (int dir in new[] { -1, 1 }) {
        IntPtr q = (IntPtr)((long)p + dir * d * Space);
        if (IsClean(q)) return Imm(q) - dir * d;   // 邻居 SSN 按槽位回推
      }
    throw new InvalidOperationException("stub unreadable: " + fn);
  }

  public static object[] Table() {
    var list = new List<object>();
    foreach (var fn in Targets) {
      try {
        int s = Ssn(fn);
        list.Add(new { Name = fn, Ssn = "0x" + s.ToString("X2"), Addr = Addr(fn), Form = Form(Bytes("ntdll.dll", fn, 8)) });
      } catch (Exception e) { list.Add(new { Name = fn, Ssn = "ERR", Addr = IntPtr.Zero, Form = e.Message }); }
    }
    return list.ToArray();
  }

  // FreshyCalls：Nt* 导出按地址升序即 SSN 序；必须排除 NtdllDefWindowProc_A 这类前缀干扰
  public static int ByAddressOrder(string fn) {
    IntPtr b = GetModuleHandle("ntdll.dll");
    long nt = (long)b + Marshal.ReadInt32((IntPtr)((long)b + 0x3C));
    long exp = (long)b + Marshal.ReadInt32((IntPtr)(nt + 24 + 112));   // OptionalHeader64.DataDirectory[0]
    int n = Marshal.ReadInt32((IntPtr)(exp + 24));
    long names = (long)b + Marshal.ReadInt32((IntPtr)(exp + 32));
    long ords = (long)b + Marshal.ReadInt32((IntPtr)(exp + 36));
    long funcs = (long)b + Marshal.ReadInt32((IntPtr)(exp + 28));
    var rvas = new List<long>(); long want = -1;
    for (int i = 0; i < n; i++) {
      string nm = Marshal.PtrToStringAnsi((IntPtr)((long)b +
        Marshal.ReadInt32((IntPtr)(names + i * 4))));
      if (nm == null || !nm.StartsWith("Nt") || nm.StartsWith("Ntdll")) continue;
      long rva = Marshal.ReadInt32((IntPtr)(funcs +
        Marshal.ReadInt16((IntPtr)(ords + i * 2)) * 4));
      if (!rvas.Contains(rva)) rvas.Add(rva);
      if (nm == fn) want = rva;
    }
    rvas.Sort();
    return rvas.IndexOf(want);
  }

  // 任一干净 stub 的 +12 就是 syscall;ret 跳板；返回 0 表示该 stub 已被 hook
  public static IntPtr SyscallAddr() {
    IntPtr p = Addr("NtClose");
    return IsClean(p) ? (IntPtr)((long)p + 12) : IntPtr.Zero;
  }

  public static string WhereIs(IntPtr a) {
    MBI m;
    VirtualQuery(a, out m, (UIntPtr)Marshal.SizeOf(typeof(MBI)));
    string kind = m.Type == 0x1000000 ? "MEM_IMAGE" : (m.Type == 0x20000 ? "MEM_PRIVATE" : "OTHER");
    return String.Format("0x{0:X} {1} Protect=0x{2:X}", (long)a, kind, m.Protect);
  }

  public static string Hex(byte[] b) { return BitConverter.ToString(b); }
}
'@
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 硬编码 SSN 跨 build 使用 | 调用返回 `0xC0000003` 而非崩溃 | `[W.Ssn]::Table()` 与本机二进制里的立即数逐项对照 |
| 只校验 `4C 8B D1 B8` 不校验 `0F 05` | 从 trampoline 读出假 SSN，偏一位 | `IsClean` 必须检查 `+12/+13`，用 `Bytes(...,16)` 打印确认 |
| 邻居搜索步长算错 | SSN 偏移 ±N 且随距离放大 | 步长固定 `0x20`；打印邻居地址差是否为 `0x20` 整数倍 |
| `NtAllocateVirtualMemory` 参数照抄 Win32 | `0xC0000003`/`0xC0000018` | 按 `BaseAddress/ZeroBits/RegionSize/AllocationType/Protect` 顺序重写 |
| 32 位进程里用 x64 stub | 直接崩溃或 `0xC00000BB` | `[Environment]::Is64BitProcess` 为 False 时换 WOW64 路线 |
| 用 `call` 而非 `jmp` 进 ntdll | 栈上多出一帧，`ret` 回到错误位置 | `TraceStack` 看 `[rsp]` 与返回地址数量 |
| 认为 Sysmon 能看 syscall | 查不到任何事件就判「无检测」 | Sysmon 无 syscall 事件；改查 ETW-TI 与 pe-sieve |
| stub 页没执行权限 | `AccessViolation` 在 `0F 05` 处 | `VirtualQuery` 确认 `Protect` 含 `PAGE_EXECUTE_*` |

## 进阶方向

1. 研究 `ProcessInstrumentationCallback` 的注册与回调时机：它让 syscall 返回路径经过用户态代码，既是 EDR 的手段也可被反向利用，值得单独分析其可枚举性与跨进程限制。
2. 测「用户栈展开」在实际 EDR 里的实现差异：`RtlVirtualUnwind`、`StackWalk64`、内核直接读 `[rsp]` 三种视角对间接 syscall 的判定结果不同，可以构造对照实验。
3. 把 FreshyCalls 的地址排序与 `win32u.dll` 的导出合并，做一张跨模块 SSN 映射表，评估「哪个模块的导出最干净、可信度最高」。
4. 分析 `wow64cpu!CpupSyscallStub` 的参数翻译过程，理解 32 位进程里 syscall 方案的额外约束（参数宽度、指针截断、`Wow64SystemServiceCall` 的调用约定）。

## 参考来源

- [Bypassing User-Mode Hooks and Direct Invocation of System Calls for Red Teams](https://www.mdsec.co.uk/2020/12/bypassing-user-mode-hooks-and-direct-invocation-of-system-calls-for-red-teams/) （访问于 2026-12-13）
- [HellsGate](https://github.com/am0nsec/HellsGate) （访问于 2026-12-13）
- [TartarusGate](https://github.com/trickster0/TartarusGate) （访问于 2026-12-13）
- [FreshyCalls](https://github.com/crummie5/FreshyCalls) （访问于 2026-12-13）
- [RecycledGate](https://github.com/naksyn/RecycledGate) （访问于 2026-12-13）
- [SysWhispers3](https://github.com/klezvirus/SysWhispers3) （访问于 2026-12-13）
- [NtAllocateVirtualMemory function (wdm)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ntallocatevirtualmemory) （访问于 2026-12-13）
- [pe-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
