---
title: "CTF Pwn - 硬件断点与 VEH 对抗"
categories: ["pwn"]
topics:
  - "DR0–DR7 与 #DB 触发语义"
  - "VEH 分发顺序与 handler 契约"
  - "patchless hook 的收尾与重入"
  - "EDR 断点自检与检测面"
  - "多线程与线程池覆盖"
signals:
  - "导入 AddVectoredExceptionHandler 与 NtGetContextThread，却没有 VirtualProtect"
  - "可执行段字节与磁盘文件完全一致，目标 API 行为却被改写"
  - "运行期规律性出现 STATUS_SINGLE_STEP（0x80000004）首次异常"
  - "DR7 只有 L0 位被置起，DR0 指向 ntdll 中的函数"
  - "线程栈上出现 KiUserExceptionDispatcher 与 VEH handler 的帧"
  - "PE-sieve 报 hooked:0，而 API Monitor 看到实参被替换"
  - "调试器里硬件断点被样本清掉，软件断点仍然命中"
  - "Win11 24H2 上 VEH handler 跳到 ret gadget 后进程立刻 #CP"
load_when: "题目或样本出现无内存补丁却被 hook、#DB 风暴或 DR 值异常时加载本文"
---

# CTF Pwn - 硬件断点与 VEH 对抗

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2/25H2；x64 与 WOW64；CET 相关差异单列
> **最后更新**：2026-12-14
> **覆盖**：DRx 的硬件语义、#DB 到 VEH 的分发链、patchless hook 的完整契约与收尾失效条件、EDR 侧自检与多线程覆盖
> **参考**：Praetorian（2025-01）、CrowdStrike（2025-06-17）、Vectored Exception Handling
> **边界**：写 DR 时产生什么遥测见 `pwn-etw-ti-dr-registers.md`；线程级隐藏见 `pwn-hide-from-debugger.md`；SEH 覆盖写见 `pwn-windows-seh-overwrite.md`，本文聚焦「断点怎么用、什么时候失效」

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

硬件断点路线的第一判据不是「有没有 hook」，而是「有没有改内存」。两个判据一起看，几乎不会误判。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 导入 `AddVectoredExceptionHandler` 但无 `VirtualProtect`/`WriteProcessMemory` | 走异常而非改字节的 hook | 查 DR0–DR3 与 DR7 |
| `.text` 与磁盘文件逐字节相同，行为却被改 | patchless，扫描器与完整性校验都会放过 | `NtGetContextThread` 回读 DR，按地址反查符号 |
| 只有 `STATUS_SINGLE_STEP` 没有其他异常 | 执行型硬件断点在消耗 | 统计 Rip 分布，判断 hook 了几个函数 |
| `DR7` 的 L0=1，其余槽位为 0 | 单断点、最小实现，常见于教学样本与 CTF | 直接看 DR0 指向哪个函数 |
| 进程里出现周期性 #DB 空洞（睡眠期无异常） | 睡眠期把断点撤了，醒来重设 | 与内存权限翻转、`NtDelayExecution` 对齐 |
| `DR6` 的 B0–B3 长期不清零 | handler 没做粘滞位清理，可能漏事件 | 读回 DR6，看是否每次命中都叠在同一位 |
| VEH 里返回 `EXCEPTION_CONTINUE_SEARCH` | 该断点只是观测，不拦截 | 继续追下一条异常链，别假设它一定改控制流 |
| 新起的线程立刻不再命中断点 | DR 不继承，线程创建时被清零 | 在线程入口/TLS 回调里重设 |
| 24H2 上 handler 一跳 `ret` 就崩 | 用户态 shadow stack 校验返回地址 | 改用 `jmp` 或直接改 Rip 到目标 |
| 调试器里硬件断点消失但软件断点还在 | 样本主动清 DR，或 EDR 与调试器抢槽位 | 对比 `GetThreadContext` 前后值 |

## 核心知识点

### DR0–DR7 的硬件语义

- DR0–DR3 存 4 个线性地址，DR4/DR5 在启用 DE 时是 DR6/DR7 的别名，现代系统上不要碰。
- DR6 是状态寄存器：B0–B3 表示哪个槽位命中（粘滞，需软件清）、BD 表示访问 DR 触发、BS 表示单步触发。
- DR7 是控制寄存器：L/G 位成对启用槽位，R/W 两位选类型（00 执行、01 写、11 读写、10 I/O），LEN 两位选宽度（1/2/8/4 字节）。
- 执行断点必须 `RW=00` 且 `LEN=00`，宽度恒为 1 字节；把执行断点写成 2 字节宽不会「多断几个字节」，而是行为未定义。
- 数据断点用 `RW=01/11` 配 `LEN`，命中条件是地址落在 `[addr, addr+len)` 区间内；`LEN` 的编码顺序是 1→00、2→01、8→10、4→11，容易写反。
- 断点按线程生效：内核在线程创建时清零 DR，父子线程不继承；这意味着「一次设置、全局生效」的想法从根上不成立。

### #DB 的分发链与 VEH 的插入点

- 硬件断点命中产生 `#DB`（向量 1），内核把它翻译成用户态异常 `STATUS_SINGLE_STEP`（`0x80000004`），经 `KiUserExceptionDispatcher` 进入用户态分发。
- 分发顺序固定：调试器（若已附加）先拿首次机会 → VEH（按注册顺序，`First!=0` 的插到链首）→ SEH → 未处理异常过滤器 → VCH。Microsoft 文档对 VEH 的描述是「在调试器拿到首次机会之后、系统开始展开栈之前」被调用。
- VEH 不是帧基的，所以它能在任意调用深度上截住异常；这也是它能做 hook 的原因——不依赖被 hook 函数自己的 SEH 链。
- handler 拿到的 `CONTEXT` 是可写的：改 `Rip` 改流程、改 `Rax` 改返回值、改 `Rcx/Rdx/R8/R9` 改实参、改 `EFlags` 改继续方式。
- 返回 `EXCEPTION_CONTINUE_EXECUTION` 表示「已处理，从修改后的上下文继续」；返回 `EXCEPTION_CONTINUE_SEARCH` 表示「不归我管」。返回错一次，进程就没了。
- 同一个异常可能在 VEH 链上被多个 handler 看到；注册顺序决定谁先看到，`First` 参数是唯一的顺序控制手段。

### patchless hook 的完整契约

一次可用的执行断点 hook 需要同时满足下面六条，缺一条就退化成调试玩具：

1. **槽位**：`slot ∈ [0,3]`，`DR{slot}=target`，`DR7` 置 `L{slot}=1`、`RW{slot}=00`、`LEN{slot}=00`。
2. **地址**：`target` 必须是用户态可执行地址，且是**指令边界**；下在指令中间会触发在半个指令上。
3. **参数读取**：x64 下前四个整数参数在 `Rcx/Rdx/R8/R9`，浮点在 `Xmm0–3`，第 5 个起在栈上（`Rsp+0x28` 起）。handler 必须按被 hook 函数的原型去读，读错就是拿垃圾。
4. **返回值伪造**：同步函数直接改 `Rax`；异步或需要「假装成功」时改 `Rax` 后再把 `Rip` 指到调用点之后。
5. **收尾**：置 `RF`（`EFlags` bit16）防止同址重复触发；清理 `DR6` 的粘滞位；保证恢复后的栈可继续执行。
6. **重入保护**：handler 自己不能触发同一个断点（比如 handler 里调用了被 hook 的函数），需要线程局部标志或临时关槽位。

```c
/* 契约骨架：只做参数观测与返回值伪造，不落地完整 loader */
LONG CALLBACK h(EXCEPTION_POINTERS *ep) {
    if (ep->ExceptionRecord->ExceptionCode != STATUS_SINGLE_STEP)  /* 0x80000004 */
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    if (c->Rip == (DWORD64)g_target) {           /* 命中点确认，防误伤 */
        c->Rax = 0;                              /* 伪造成功返回 */
        c->Rip = (DWORD64)g_after;               /* 跳过原函数体 */
        c->EFlags |= (1u << 16);                 /* RF：避免反复命中 */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
```

### 收尾的三种落点与各自的失效条件

| 收尾方式 | 写法 | 失效条件 |
| --- | --- | --- |
| 直接改 Rip 到目标函数 | `c->Rip = (DWORD64)real_fn;` | 目标函数有前置状态假设时崩；CET 不影响这条 |
| 跳到 `jmp` gadget | `c->Rip = (DWORD64)jmp_thunk;` | gadget 所在页被 CFG/XFG 校验时可能被拦 |
| 跳到 `ret` gadget | `c->Rip = (DWORD64)ret_gadget;` | 用户态 shadow stack 启用时 `#CP`；这是 24H2 上最常见的崩法 |

- 三种里 `ret` gadget 最脆弱：它依赖「栈顶正好是返回地址」，而 shadow stack 会让 `ret` 去比对影子栈里的值，二者不一致就快速失败。
- `jmp` gadget 与直接改 Rip 都不动返回地址，是 CET 时代更稳的收尾。
- 若必须用 `ret`，需要在 handler 里同步影子栈（`INCSSP`/`WRSS` 一类原语），这已经超出最小原语的范围，且依赖 CR4.CET 与进程的 CETCOMPAT 标记。

### EDR 侧的 DR 使用与自检

- EDR 用硬件断点做 patchless hook 的动机与攻击者相同：不改字节、不留可扫描痕迹、能绕过完整性校验。
- 常见布局是 DR0/DR1 挂在 `ntdll` 的关键 syscall stub 上，DR2/DR3 留给运行时；一旦被覆盖，EDR 的观测就出现盲区。
- 因此成熟产品会做自检：周期性 `NtGetContextThread` 回读自己的槽位，值与预期不符即告警；有的还会在关键路径上再下一次断点做交叉校验。
- 反过来，攻击者清 DR 的行为在 ETW-TI 侧可能完全静默（`NtContinue` 路径），只能靠「槽位消失」这种状态证据发现——这也是 `pwn-etw-ti-dr-registers.md` 与本文必须一起看的原因。
- 检测侧的另一个抓手是 #DB 频率：正常程序几乎没有 `0x80000004`，而 hook 型样本会稳定产生；把频率与 Rip 做聚合，比单看 API 导入准得多。
- 2025 年 CrowdStrike 对 patchless AMSI 绕过的分析把「硬件断点」与「ETW-TI 上下文事件」放在同一条检测链上，这是当前最接近实战的口径。

### 多线程、线程池与断点覆盖

- 断点是线程属性：主线程设了，`CreateThread` 出来的新线程没有；线程池 worker 更是由系统按需创建，时机不可控。
- 覆盖手段有三类：线程创建回调（`NtCreateThreadEx` 的包装）、TLS 回调里重设、以及在每个可能触发 hook 的入口处惰性重设。
- 全局覆盖的代价是竞争：每次重设都要读改写 DR7，多线程并发下会互相覆盖，需要原子或串行化。
- 线程池（`TP_WORK`/`TP_TIMER`）的回调线程由系统复用，可能在你设置之前就已经跑过一轮；CTF 题里如果 hook 不生效，先怀疑这一条。
- 目标线程被 `ThreadHideFromDebugger` 隐藏时，调试器收不到事件，但 VEH 仍在用户态正常分发——隐藏不影响 hook 本身，只影响「谁来观测」。

### 时效性：当前版本窗口与失效分层

| 能力/缓解 | 引入版本 | 当前状态 | 被谁取代/影响 |
| --- | --- | --- | --- |
| x86 调试寄存器 | 386 起 | 可用，语义未变 | 无 |
| 通过 CONTEXT 读写 DR | Windows NT 起 | 可用 | 无 |
| CFG（间接调用目标校验） | Win8.1+ | 可用，但不校验 `#DB` 后的 Rip | 被 XFG 加强，仍不管异常路径 |
| XFG（原型哈希） | Win11 22H2+ | 条件可用：只校验间接调用点 | 影响 `jmp` gadget 选择，不影响 DR |
| ACG（动态代码策略） | Win10 1709+ | 可用：拦新可执行页，不拦 DR hook | 影响 handler 能否 JIT，不影响断点 |
| 用户态 shadow stack（CET） | Win10 20H1 支持，二进制需 CETCOMPAT | 条件可用：`ret` 收尾失效 | 收尾改用 `jmp`/直接改 Rip |
| 24H2 内核 shadow stack | Win11 24H2 公开研究 | 与用户态 hook 无关 | 压缩内核 ROP 面 |
| ETW-TI 上下文事件 | Win10 1703+ | 可用：记录 `SetThreadContext` | 被 `NtContinue` 路径绕过（2025-01） |
| 调用栈归因 | 2025 Elastic、LACUNA | 部分可用 | 需要栈伪造，见 `pwn-callstack-spoofing.md` |

结论：硬件断点 hook 在 2024–2026 仍然可用，但「用 `ret` 收尾」这条最省事的写法在 CET 进程里已经失效；同时「只靠断点不留其他痕迹」也不再成立，栈与异常密度都会说话。

## 攻击链与解题流程

### Step 1 判定是不是 patchless

**目的**：先排除「内存补丁」与「IAT hook」，避免在错误假设上做 DR 分析。
**命令**：`PE-sieve /pid <pid> /shellc /hooks`；再对 `.text` 做一次磁盘与内存的逐字节比对（`pe-sieve` 的 `patched` 字段即此意）。
**失败分支**：`patched>0` → 直接按 inline hook 处理，不必看 DR；`hooked>0` → 查 IAT/EAT；两者皆 0 且行为异常 → 进入 Step 2。

### Step 2 回读并定位断点

**目的**：确认 DR 是否被设置、设在哪个地址、属于哪类断点。
**命令**：`NtGetContextThread(hThread, &ctx)`（`ContextFlags` 带 `CONTEXT_DEBUG_REGISTERS`），再按 DR0–DR3 的地址在模块表里做区间归属。
**失败分支**：DR 全 0 → 断点已撤（可能在睡眠期）；DR 指向不可执行页 → 数据断点或陈旧值；回读失败 → 权限不足或线程已退出。

```powershell
# 用 WinDbg 复核同一件事：先切线程，再读调试寄存器
# 0:000> ~*k        # 列出所有线程
# 0:000> ~0s       # 切到 0 号线程
# 0:000> r dr0 dr1 dr2 dr3 dr6 dr7
```

### Step 3 复现 hook 契约

**目的**：按六条契约重放一次最小 hook，确认是「断点没设对」还是「handler 写错」。
**命令**：只用 DR0 + `DR7=1` 挂一个函数，handler 里打印 `Rcx/Rdx/R8/R9` 与 `Rip`，返回 `EXCEPTION_CONTINUE_EXECUTION` 且只置 RF、不改流程。
**失败分支**：完全不进 handler → 地址错/页不可执行/槽位没开；进了但进程崩 → 返回码错或没置 RF；进了且死循环 → `Rip` 改到了自身。

```c
/* 最小可观测版本：不改流程，只打印一次上下文 */
if (c->Rip == (DWORD64)g_target) {
    printf("hit rcx=%p rdx=%p r8=%p r9=%p\n",
           (void*)c->Rcx, (void*)c->Rdx, (void*)c->R8, (void*)c->R9);
    c->EFlags |= (1u << 16);
}
return EXCEPTION_CONTINUE_EXECUTION;   /* 观察模式下也不要返回 SEARCH */
```

### Step 4 覆盖所有执行线程

**目的**：让 hook 在线程池与后续新线程上同样生效，而不是只在主线程有效。
**命令**：在 TLS 回调与 `NtCreateThreadEx` 包装里各调一次「设置 DR」的同一函数；用线程局部标志避免重入。
**失败分支**：只在主线程生效 → 典型 DR 不继承问题；并发覆盖互相清掉 → 加锁串行；池线程早已跑完 → 换在回调入口处设置。

### Step 5 验证与清理

**目的**：确认 hook 可撤、可复现、且不留下会自伤的残留状态。
**命令**：撤 hook 时把 `DR7` 对应 L 位清 0、DR{slot} 置 0、DR6 粘滞位清 0，再回读确认；重复三次确认无累积副作用。
**失败分支**：撤了仍命中断点 → 只清了 DR7 没清 DR6，或 handler 缓存了旧地址；撤后崩溃 → 撤的时机在被 hook 函数执行中间（需要先挂起线程）。

## 常见变体与绕过

1. **SEH 替代 VEH**：适用于被 hook 函数自身有 SEH 帧；失效于异常发生在帧建立之前，覆盖率远不如 VEH。
2. **VCH（向量化继续处理器）**：适用于「观测但不拦截」；失效于它只能看到已判定为「可继续」的异常，收不到被 VEH 处理掉的 #DB。
3. **数据断点（watchpoint）监视全局变量**：适用于抓「谁写了这个标志」；失效于变量被频繁写导致 #DB 风暴，以及写操作在别的线程。
4. **单步（TF）代替 DR 做指令级 trace**：适用于短片段解混淆；失效于性能与「TF 本身是异常源」，极易被统计特征识别。
5. **`int3` 软件断点 + VEH**：适用于一次性拦截；失效于会改字节，PE-sieve/完整性校验直接命中。
6. **`PAGE_GUARD` 页异常 hook**：适用于监控内存访问；失效于它触发的是访问违例而非 `#DB`，且会与正常栈增长冲突。
7. **把断点下在 syscall stub 而非导出函数**：适用于更靠近内核、参数已就位；失效于 stub 与被调函数之间有转发（`KERNELBASE` 转发、`ApiSet` 解析）。
8. **断点只改返回值不改流程**：适用于「让校验函数恒真」；失效于调用方还检查副作用（文件是否真的读了、句柄是否变了）。
9. **在 WOW64 进程里用 32 位 CONTEXT 设 DR**：适用于 32 位目标；失效于 64 位进程，且 DR 地址必须落在 32 位用户空间。
10. **断点 + 线程挂起做「窗口期」操作**：适用于在 hook 里改内存；失效于挂起顺序错导致死锁（`SuspendThread` 后目标正持锁）。
11. **清掉 EDR 的断点后再挂自己的**：适用于对抗环境；失效于 EDR 周期性自检，槽位变化即告警。
12. **用 `ret` gadget 收尾**：适用于未启用 CET 的进程；失效于 Win11 24H2 上带 CETCOMPAT 的进程（`#CP`）。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| WinDbg `r dr0 dr1 dr2 dr3 dr6 dr7` | 运行时读 DR | 需切到目标线程 |
| WinDbg `ba e 1 <addr>` | 下执行型硬件断点 | 等价于 `DR7` 置 L 位 |
| WinDbg `sxn sse` | 让单步异常继续传给用户态 handler | 内核调试时必用 |
| x64dbg 硬件断点面板 | 图形化设置/查看 DR | 能看到槽位占用 |
| Cheat Engine | 数据断点（watchpoint）调试 | 适合找「谁写了这个值」 |
| Process Hacker / System Informer | 线程枚举与栈查看 | 不显示 DR，需配合调试器 |
| PE-sieve `/shellc /hooks` | 证明是否存在内存补丁 | patchless 时应为 0 |
| Moneta | private RX / 线程起始地址 | 与 DR hook 互为补充 |
| Volatility3 | 内存镜像里的线程上下文 | 需 `windows` 插件集 |
| `dumpbin /imports` | 看是否导入异常/上下文 API | 快速判路线 |
| `rabin2 -i` / `objdump -d` | Linux 侧静态分析 | CTF 主机常用 |
| API Monitor | 观察被 hook 函数的实参 | 与 DR 回读交叉验证 |

可直接跑的只读脚本（生成 DR7 编码，或从 DR6 判断命中槽位）：

```python
#!/usr/bin/env python3
# dr7_plan.py —— 只读：DR7 编码 / DR6 解码，避免手算位域出错
# 用法：./dr7_plan.py                      # 内置样例
#       ./dr7_plan.py 0 0x7ffb12341000 exec 1
import sys

KIND = {"exec": 0, "write": 1, "io": 2, "rw": 3}    # R/W 编码
WIDTH = {1: 0, 2: 1, 8: 2, 4: 3}                     # LEN 编码：注意 8→10b

def encode(slot, addr, kind="exec", width=1):
    """返回 (addr, dr7)；执行断点必须 width=1"""
    assert 0 <= slot <= 3, "槽位只有 0..3"
    assert not (kind == "exec" and width != 1), "执行断点宽度只能是 1"
    dr7 = 1 << (2 * slot)                            # L{slot} = 1
    dr7 |= KIND[kind] << (16 + 4 * slot)             # R/W{slot}
    dr7 |= WIDTH[width] << (18 + 4 * slot)           # LEN{slot}
    return addr, dr7

def hit_slots(dr6):
    """DR6 的 B0–B3：哪几个槽位命中过（粘滞，需软件清）"""
    return [i for i in range(4) if (dr6 >> i) & 1]

if __name__ == "__main__":
    a, d = encode(0, 0x7FFB12341000)
    print(f"DR0={a:#x} DR7={d:#x} 命中槽={hit_slots(0x1)}")
    if len(sys.argv) >= 3:
        slot, addr = int(sys.argv[1]), int(sys.argv[2], 0)
        kind = sys.argv[3] if len(sys.argv) > 3 else "exec"
        width = int(sys.argv[4]) if len(sys.argv) > 4 else 1
        _, dr7 = encode(slot, addr, kind, width)
        print(f"DR{slot}={addr:#x} DR7={dr7:#x}")
```

配套一行检查：`dumpbin /imports x.exe | findstr /i "AddVectoredExceptionHandler NtGetContextThread NtSetContextThread"`，三者同时出现基本可以锁定「DR + VEH」组合。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 断点完全没命中 | 地址不在用户态可执行页，或 DR7 的 L 位没置 | 回读 DR7 与模块区间 |
| 命中一次后进程崩 | handler 返回了 `EXCEPTION_CONTINUE_SEARCH` | 打印返回值与异常码 |
| 命中后在同一地址反复进 | RF 未置位，DR6 粘滞位未清 | 回读 `EFlags` bit16 与 DR6 |
| 断点命中在指令中间 | `target` 不是指令边界 | 反汇编确认指令起始地址 |
| 执行断点改成 2 字节宽后行为异常 | 执行断点必须 `LEN=00` | 检查 DR7 的 LEN 字段 |
| 新线程没有 hook | DR 不继承，创建时被清零 | 线程入口处回读 DR7 |
| 24H2 上 handler 一跳就崩 | `ret` gadget 触发影子栈校验 | 换 `jmp`，或确认进程未启用 CET |
| 数据断点风暴导致卡死 | `LEN` 覆盖范围过大或目标被高频写 | 缩小 `LEN`、限定线程、加节流 |
| 回读 DR 全 0 就认定没有 hook | 断点可能只在特定线程或特定时刻存在 | 逐线程回读，并在目标调用前后各读一次 |

建议的验证顺序：先用 PE-sieve 证明「可执行段没被改」，再证明「某个线程的 DR 有值」，最后证明「handler 确实改写了上下文」。三步都过才算复现成功；跳过任何一步，都容易把「断点没设上」误判成「handler 逻辑写错」。

## 进阶方向

- 遥测侧：为什么 `NtContinue` 写 DR 不留事件，见 `pwn-etw-ti-dr-registers.md`；两篇合起来才是「写入 + 使用」的完整图。
- 栈侧：`#DB` 发生在 `KiUserExceptionDispatcher`，调用栈天然「不像正常调用」；伪造调用栈见 `pwn-callstack-spoofing.md`，伪造展开信息见 `pwn-unwind-spoofing.md`。
- CET 侧：用户态 shadow stack 与 `INCSSP`/`WRSS` 的边界见 `pwn-cet-shadow-stack.md`；内核侧见 `pwn-cet-shadow-stack.md` 引用的 24H2 研究。
- 隐藏侧：线程被 `ThreadHideFromDebugger` 隐藏后，调试器看不到事件但 VEH 仍工作，见 `pwn-hide-from-debugger.md`。
- 异常链侧：SEH 覆盖写与 VEH 的交互见 `pwn-windows-seh-overwrite.md`，不要在本文里混淆两者的触发条件。
- 研究向：把「DR 槽位占用」当作可观测信号，做 EDR 与样本抢槽位的博弈建模，比继续找「更隐蔽的 API」更有空间。

## 参考来源

- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian，2025-01-23）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [CrowdStrike Investigates the Threat of Patchless AMSI Bypass Attacks（2025-06-17）](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)（访问于 2026-12-14）
- [Vectored Exception Handling（Microsoft Learn，2025-07-14 更新）](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)（访问于 2026-12-14）
- [Control Flow Guard for platform security（Microsoft Learn，2024-12-17 更新）](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)（访问于 2026-12-14）
- [Exploit Development: Between a Rock and a (Xtended Flow) Guard Place: Examining XFG（Connor McGarr，2020-08-23）](https://connormcgarr.github.io/examining-xfg/)（访问于 2026-12-14）
- [Investigating Kernel Mode Shadow Stacks on Windows（Connor McGarr，2025-02-03）](https://connormcgarr.github.io/km-shadow-stacks/)（访问于 2026-12-14）
- [Analyzing the Windows kernel shadow stack mitigation（SSTIC 2025，Synacktiv）](https://www.sstic.org/media/SSTIC2025/SSTIC-actes/windows_kernel_shadow_stack_mitigation/SSTIC2025-Article-windows_kernel_shadow_stack_mitigation-aulnette_jullian.pdf)（访问于 2026-12-14）
- [LACUNA Chain: Ghost Frames defeats call-stack-based detection（0xmaz）](https://0xmaz.me/posts/LACUNA-Chain-Ghost-Frames-defeats-All-EDR-layers-of-call-stack-based-detection)（访问于 2026-12-14）
