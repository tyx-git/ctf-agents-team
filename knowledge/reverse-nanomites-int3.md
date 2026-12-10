---
title: "CTF Reverse - Nanomites：INT3 断点劫持与父进程接管还原"
categories: ["reverse"]
topics:
  - "INT3 单步陷阱与父进程调试循环"
  - "CC 指令替换与原始字节还原"
  - "DR0–DR7 硬件断点与陷阱标志"
  - "父子进程通信与状态表重建"
  - "静态脱壳与 IDA 批量补丁"
signals:
  - "二进制里出现大量孤立的 CC 字节或 int 3 指令"
  - "程序启动后立即 CreateProcess/execve 自身并带父进程调试逻辑"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Nanomites：INT3 断点劫持与父进程接管还原

> **适用版本**：Windows 7–11 x64（调试 API 自 XP 起语义未变）、Linux 5.x–6.x（ptrace 用户态接口稳定）；IDA Pro 7.6+/8.x、x64dbg、GDB 13+
> **最后更新**：2026-12-10
> **覆盖**：父进程调试循环、CC 替换与单步还原、Windows/Linux 双平台实现、映射表定位与动态导出、静态修复与批量补丁、硬件断点与异常变体
> **参考**：见文末「参考来源」，核心为 Intel SDM 卷 3 调试章节与 ptrace 系统调用手册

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

**信号：`0xCC` 密度异常。** 反汇编器把大片区域显示成 `int3`，或十六进制视图里每几十字节就出现一个孤立 `CC`，且它不在函数返回后的对齐填充区——编译器填充是连续多个 `CC` 直到对齐边界，孤立单个 `CC` 才可疑。

**信号：进程自己启动自己。** `argv[0]` 被再次 `CreateProcess`/`execve`，命令行多出 `-child`、`--slave`、`/run` 之类参数；用 Process Explorer 看父子关系，子进程 PPID 就是父进程，两者映像路径完全相同。

**信号：调试 API 进了导入表。** 静态看到 `WaitForDebugEvent`、`ContinueDebugEvent`、`GetThreadContext`、`SetThreadContext`、`DebugActiveProcess`，或 ELF 里存在 `PTRACE_TRACEME` 的系统调用号；这几个符号在普通 GUI 程序里几乎不会同时出现。

**判读：是 nanomite 还是普通反调试。** 普通反调试只在检测点放一个 `int3`，自己接管异常后继续；nanomite 的特征是命中后 RIP 不一定前进到 `CC+1`，寄存器会按外部逻辑被改写，同一个 `CC` 在不同输入下行为不同。

**判读：父子是否共用一张表。** 父进程通常不执行被保护的逻辑，只做「收到断点 → 查表 → 改上下文」；若父进程的 `.data` 里有一段长度与子进程 `CC` 数量同量级的定长记录数组（常见 4/8/12 字节一条），表基本就在这里。

**判读：先动态还是先静态。** 表被加密、或 `CC` 一址多义时，静态逆表会绕死人；优先在父进程「写回原字节」的那次调用下断，把（地址, 原字节）序列直接抓出来，再谈静态复原。

## 核心知识点

### 1. 机制：父进程接管，`0xCC` 只是占位符

父进程用调试器身份启动子进程，随后把自己当作 CPU 的「异常处理单元」：被保护指令的首字节被替换成 `0xCC`，子进程执行到那里触发断点，控制权回到父进程；父进程查到该地址对应的动作，还原原始字节、改寄存器或跳转，单步执行完这条真实指令，再把 `0xCC` 写回去并继续。

关键设计在于「执行语义外置」：子进程的镜像本身是错的，正确行为只存在于父进程的一张表里。因此拿到镜像不等于拿到程序——还原表才是真正的代码。

对 CTF 而言这意味着三件事：静态 dump 出来的代码段不可直接读；动态跑的时候父进程才是观察点；还原后的代码规模通常等于表项数，表多大还原就多大。

代价是性能：每条被保护指令都要两次上下文切换，所以 nanomite 只覆盖关键分支（比较、跳转、`switch` 分派），密集出现的位置往往就是校验逻辑的核心。

```text
child:  exec self with child flag
parent: CreateProcess(DEBUG_ONLY_THIS_PROCESS)  /  PTRACE_ATTACH
loop:
  ev = wait_for_event()
  if ev.kind == BREAKPOINT:
      orig = table[ev.addr]        # 原始字节
      write(ev.addr, orig)         # 临时脱掉 CC
      set_regs(action_of(ev.addr)) # 改 rip / rax / eflags
      single_step()                # 执行真实指令
      write(ev.addr, 0xCC)         # 重新穿上
  continue(ev)
```

注意「单步」的实现差异：Windows 上是在 `Eflags` 里置 `TF` 后 `ContinueDebugEvent`，Linux 上是 `PTRACE_SINGLESTEP`；两者都会在真实指令执行后再产生一次 `EXCEPTION_SINGLE_STEP`/`SIGTRAP`，必须在那次事件里把 `0xCC` 写回去，否则钩子只生效一次。

### 2. Windows 实现：`WaitForDebugEvent` 循环

创建子进程时传 `DEBUG_ONLY_THIS_PROCESS`（只调这一个进程）而不是 `DEBUG_PROCESS`（会级联调试它再创建的进程），后者会让事件流里混进无关进程，反而干扰计数。

进程创建后第一件事是在 `ntdll!LdrpDoDebuggerBreak` 处收到一次系统断点，这是加载器主动 `int3` 让人接管，必须直接 `DBG_CONTINUE` 跳过，不能当表项处理。

真正要处理的是 `EXCEPTION_DEBUG_EVENT` 且 `ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT`（`0x80000003`）；`ExceptionAddress` 就是 `CC` 所在地址，而 `Rip` 已经指向 `CC+1`。

取上下文用 `GetThreadContext`，`ContextFlags` 必须显式包含 `CONTEXT_CONTROL | CONTEXT_INTEGER`（x64 下还要含 `CONTEXT_AMD64`），否则改 `Rip`/`Rax`/`Eflags` 不会生效。

改完 `SetThreadContext`，再 `ContinueDebugEvent(dwProcessId, dwThreadId, DBG_CONTINUE)`；返回 `DBG_EXCEPTION_NOT_HANDLED` 会把异常抛回子进程，通常直接崩。

若不用单步而用「改完直接跑」，下次命中同一地址时 `CC` 还在；若用 `TF` 单步，则后续 `EXCEPTION_SINGLE_STEP`（`0x80000004`）里负责清 `TF` 并写回 `CC`——两条路线必须选一条，混用会重复命中。

附加已有进程用 `DebugActiveProcess(pid)`，退出前 `DebugSetProcessKillOnExit(FALSE)` 可以避免父进程被杀时连带杀掉子进程，这对脱壳取镜像很关键。

```c
while (WaitForDebugEvent(&ev, INFINITE)) {
    if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
        CONTEXT c = {0}; c.ContextFlags = CONTEXT_FULL;
        GetThreadContext(hThread, &c);
        c.Rip -= 1;                          /* 回到 CC 所在处 */
        c.Rax  = lookup(c.Rip)->value;       /* 查表改寄存器 */
        SetThreadContext(hThread, &c);       /* 或置 TF 单步后再写回 */
    }
    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
}
```

### 3. Linux 实现：`ptrace` 与 `SIGTRAP`

子进程侧先 `ptrace(PTRACE_TRACEME, 0, 0, 0)` 再 `execve` 自身，或在 `fork` 后让子进程自陷；父进程 `waitpid` 到第一次 stop 才算附加完成，此时子进程停在 `execve` 之后的第一条指令。

事件循环用 `waitpid(pid, &status, 0)`，只有 `WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP` 才是断点；`SIGSEGV`/`SIGILL`/`SIGFPE` 说明触发了变体，应交给同一套处理逻辑而不是直接放行。

读写寄存器用 `PTRACE_GETREGS`/`PTRACE_SETREGS` 配合 `struct user_regs_struct`，关注 `rip`、`rax`、`eflags`（`TF` 是 bit 8，置 `0x100`）。

改内存必须整字：`PTRACE_PEEKTEXT` 读出包含 `CC` 的那个机器字，用 `(word & ~0xff) | orig` 换掉最低字节，再 `PTRACE_POKETEXT` 写回同一地址；只写 1 字节的接口并不存在。

单步用 `PTRACE_SINGLESTEP`，等下一个 `SIGTRAP` 后再写回 `0xCC`，然后 `PTRACE_CONT` 让它继续跑；这条 stop 的 `si_code` 通常是 `TRAP_TRACE`，与断点的 `TRAP_BRKPT` 可区分。

附加已有进程用 `PTRACE_ATTACH`，更现代的做法是 `PTRACE_SEIZE` + `PTRACE_INTERRUPT`（不会向目标注入 `SIGSTOP`，行为更干净）；结束时 `PTRACE_DETACH` 恢复。

系统调用也能被当断点用：把 `syscall` 指令换掉，stop 时 `rax == -ENOSYS` 表示尚未执行，父进程补完动作再重试——这是 nanomite 思路的另一条支线。

```c
while (waitpid(pid, &st, 0) > 0 && WIFSTOPPED(st)) {
    if (WSTOPSIG(st) != SIGTRAP) { ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(st)); continue; }
    struct user_regs_struct r; ptrace(PTRACE_GETREGS, pid, 0, &r);
    long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(r.rip - 1), 0);
    ptrace(PTRACE_POKETEXT, pid, (void *)(r.rip - 1), (void *)((word & ~0xffL) | orig));
    r.rax = action(r.rip - 1); ptrace(PTRACE_SETREGS, pid, 0, &r);
    ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
    waitpid(pid, &st, 0);                  /* 吃掉单步 SIGTRAP */
    ptrace(PTRACE_POKETEXT, pid, (void *)(r.rip - 1), (void *)((word & ~0xffL) | 0xcc));
    ptrace(PTRACE_CONT, pid, 0, 0);
}
```

### 4. 识别与定位：找表，而不是找指令

IDA 侧不要用「搜单字节 `CC`」，噪声太大；按「前后是否构成合法指令边界」过滤：孤立 `CC` 且前一条指令不以 `jmp`/`ret` 结尾，才是被替换点。

x64dbg 侧用 `Ctrl+B` 在内存里搜 `CC`，配合 `TraceInto` 记录每次命中的 `RIP` 与寄存器；`TraceRecord` 落盘后按 `RIP` 去重，就得到「被保护地址集合」。

核心洞察是：不必逆表结构，去 hook 表的使用者。父进程每处理一次断点必然调用 `SetThreadContext` 或 `PTRACE_POKETEXT`，在这两处下断并打印参数，一次跑完就得到完整的（地址, 动作）序列，比静态逆表快一个量级。

表的形态常见三种：定长三元组 `[偏移, 类型, 参数]`、pair 列表 `(地址, 动作字节)`、以及「索引表 + 动作表」两级结构；前两种可以直接按记录长度切，两级结构要先找到索引的基址。

若表被加密：找解密函数（通常在导入表使用之后、`CreateProcess` 之前），在解密完成处 dump 内存；或者干脆让程序自己解密——在第一次 `SetThreadContext` 命中时读父进程内存即可。

判断「一址多义」：同一个地址在不同 trace 里出现不同原字节或动作，说明表不是纯静态映射，必须按执行路径还原，不能一次性打补丁。

交叉验证：表项数与被打补丁的 `CC` 数量对比；差得太多说明表里还有未触发条目（常见于反调试分支），需要换输入多跑几遍覆盖。

```python
import ida_bytes, idc
ea, end, isolated = idc.min_ea(), idc.max_ea(), []
while ea < end:
    if ida_bytes.get_byte(ea) == 0xCC and ida_bytes.get_byte(ea - 1) != 0xCC:
        if ida_bytes.get_byte(ea + 1) != 0xCC:      # 孤立 CC，而非对齐填充
            isolated.append(ea)
    ea = ida_bytes.next_head(ea, end)
print(len(isolated), [hex(x) for x in isolated[:20]])
```

### 5. 静态还原：把 `0xCC` 换成真实指令

dump 优先用调试器侧的转储（Scylla、OllyDumpEx 或 `procdump -ma`），内存 dump 才能拿到已解压、已重定位的映像；直接从磁盘复制的文件只是壳。

补丁前先统一地址口径：表里的值可能是 RVA、VA 或「指令序号」，三者互相转换要写清楚并打印首项人工核对，这一步错了后面全错。

一址多义不要硬 patch：给每个地址写「最可能」的原字节，其余分支在 IDA 里手工 `undefine` 后 `Make code`，或用条件断点补齐缺失路径。

IAT 与重定位要单独修：dump 出来的 IAT 项指向真实地址，需按原结构重建；若有 ASLR，先关闭随机化（或在调试器里禁用）再 dump，否则 VA 不可复现。

写回字节之后必须重新解码：`patch_bytes` 只是改内存内容，反汇编缓存仍显示 `int3`，要 `del_items` + `auto_make_code` 让它重新分析，否则你会以为补丁没生效。

还原后立刻做一次「结构自检」：函数边界是否连续、`call` 目标是否落在函数头、栈平衡是否对称；这三项能快速暴露表项错位或漏 patch。

```python
import ida_bytes, ida_auto, idc
base = idc.get_imagebase()
for rva, orig in patch_table:        # (RVA, 原始字节)
    ea = base + rva
    ida_bytes.patch_bytes(ea, bytes([orig]))
    ida_bytes.del_items(ea, ida_bytes.DELIT_EXPAND)
ida_auto.auto_make_code(0x401000)    # 从入口重新解码
ida_auto.auto_wait()
```

### 6. 变体：异常种类、硬件断点与自接管

变体只沿三个方向发散：换触发方式（不用 `CC`）、换处理者（不用第二个进程）、换存放位置（表或代码不在常规段里）。先判方向，再决定工具链。

**换触发方式：**

- 硬件执行断点：`DR0–DR3` 存线性地址，`DR7` 的 `L0–L3`/`G0–G3` 使能、`R/W0–3` 选条件（`00` 执行、`01` 写、`11` 读写）、`LEN0–3` 选长度；命中产生 `#DB`，Windows 上是 `0x80000004` 而非 `0x80000003`。
- 识别特征：内存里找不到 `CC`，但父进程 `GetThreadContext` 拿到的 `Dr0–Dr3` 非零；导入表里只有改上下文的调用，没有写内存的调用。
- 双字节 `0xCD 0x03`：对抗只扫单字节 `CC` 的工具，扫描改成双字节模式匹配再判指令边界。
- `UD2`（`0F 0B`）走非法指令异常，除零走 `SIGFPE`/`EXCEPTION_INT_DIVIDE_BY_ZERO`，处理逻辑与断点同构，只是异常码不同。
- `TF`（`Eflags` bit 8）本身就是「每条指令一次 `#DB`」，等于全程序指令级单步；父进程忘了清 `TF` 会表现为假死而不是崩溃。

**换处理者：**

- 自接管：不 fork，直接 `AddVectoredExceptionHandler` 或 `sigaction` 在本进程内处理——此时「父进程」是错觉，表就在本进程数据段，静态可定位。
- 隐式恢复：用 `NtContinue`/`sigreturn` 直接恢复上下文而不调用调试 API，导入表里只剩恢复函数，很容易被判成普通程序。

**换存放位置：**

- 表加密与惰性解密：按页加密、首次访问某地址才解密对应项；静态 dump 只能拿到部分表，必须跑够路径或在解密函数返回处转储。
- JIT 场景（CLR、V8、LuaJIT）：替换点在 `RWX` 堆页里，按段名找会落空，应改为按内存属性（可执行）扫描。

## 攻击链与解题流程

### Step 1：确认父子关系与接管方式

**目的**：确定这是 nanomite 而不是普通反调试，并选对观察进程。
**命令**：Process Explorer 看 PPID 与命令行；`strings` 搜 `-child`/`--slave`；在 `CreateProcessW` 返回处看子进程参数。
**失败分支**：没有第二个进程时，改查本进程的异常处理器（`AddVectoredExceptionHandler`、`sigaction`），表就在本进程内。

### Step 2：定位或动态导出映射表

**目的**：拿到「地址 → 原字节/动作」的完整映射。
**命令**：父进程里 `bp SetThreadContext` / `catch syscall ptrace`，命中后打印 `ExceptionAddress` 与写入寄存器；日志按地址去重。
**失败分支**：表惰性解密导致一次运行只覆盖部分路径，换输入重跑并合并日志，直到连续两轮没有新地址。

### Step 3：dump 子进程映像

**目的**：拿到已解压、已重定位的镜像作为补丁基底。
**命令**：Scylla/OllyDumpEx 对子进程转储，或 `procdump -ma <pid>` 取全内存；同时记录模块基址。
**失败分支**：ASLR 开启导致 VA 不可复现，dump 前禁用随机化，或改用 RVA 并把表换算成 RVA。

### Step 4：批量还原并重新分析

**目的**：把 `0xCC` 换回真实指令，让反汇编输出可读代码。
**命令**：用 Step 2 的表跑补丁脚本，逐条 `patch_bytes` 后 `del_items` 再 `auto_make_code`；一址多义保留多份快照。
**失败分支**：补丁后仍是 `int3`，多半是基址算错（RVA/VA 混用）或表项本身是加密的。

### Step 5：修复并验证语义

**目的**：确认还原后的代码与原程序行为一致。
**命令**：对比「还原后静态反汇编的关键分支」与「动态 trace 记录的分支走向」；同一输入跑原程序与还原版比较输出。
**失败分支**：语义对不上时，检查被表改写的寄存器（常见 `rax` 或 `zf`）是否在静态代码里没有对应表达，需手工补隐含动作。

## 常见变体与绕过

1. `0xCC` 换成 `0xCD 0x03` → 扫描改为双字节模式匹配，`get_bytes(ea, 2) == b"\xcd\x03"` 过滤后再判边界。
2. 换成 `UD2` 或除零 → 事件类型变成非法指令/除零异常，处理函数仍在同一处，按异常码分支即可。
3. 硬件断点代替软件断点 → 内存里没有 `CC`，改看父进程上下文里的 `Dr0–Dr3` 与 `Dr7`。
4. 表加密或惰性解密 → 在解密函数返回处转储，或让程序自己跑够路径后再读内存。
5. 一址多义 → 一个地址对应多条指令，必须按执行路径还原，用多次 trace 的并集而非单次结果。
6. 本进程自接管（VEH/SEH） → 没有第二个进程，直接在异常处理器下断，表在本进程数据段。
7. JIT 代码替换 → 目标在可执行堆页，按内存属性扫描而不是按代码段扫描。
8. 断点计数反调试 → 父进程统计断点次数，与预期表项数不符就退出；清空计数或在事件循环里改计数。

## 工具与脚本模板

- IDA Pro：`Search > Sequence of bytes` 找 `CC`，配合 IDAPython 统计孤立 `CC`。
- x64dbg：`Ctrl+B` 内存搜 `CC`，`TraceInto`/`TraceRecord` 记录命中序列。
- WinDbg：`ba e1 <addr>` 设硬件执行断点，`!dr` 查看 `DR` 状态，`dt _CONTEXT` 看上下文布局。
- Process Explorer：确认 PPID 与命令行，判断是否自启动子进程。
- Scylla：dump 子进程内存映像并修复 IAT，脱壳流程与普通壳一致。
- PE-bear：检查节表、重定位与 IAT 结构，确认 dump 结果完整。
- GDB + pwndbg：`catch syscall ptrace`、`info registers`、`x/8i $pc-8`。
- strace：`-f -e trace=ptrace,wait4` 观察父子等待与 `ptrace` 调用序列。
- Frida：hook `SetThreadContext`/`ptrace`，一次运行导出完整表。
- IDAPython：`idc.patch_byte` 与 `ida_bytes.patch_bytes` 做批量还原。
- Capstone：自写解码器验证补丁后指令边界是否合法。
- pefile：解析 dump 的节表与重定位，脚本化修复装载地址。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 补丁后仍显示 `int3` | 只改了字节没重新解码，或基址算错 | `del_items` + `auto_make_code`，并打印基址核对首项 |
| 只还原了一部分地址 | 表惰性解密，运行路径没覆盖 | 换输入多跑几轮，日志取并集直至无新增 |
| 命中次数远多于表项数 | 把加载器的系统断点也算进了表 | 首个 `EXCEPTION_BREAKPOINT` 直接继续，不查表 |
| 单步之后程序跑飞 | 忘记写回 `0xCC` 或忘记清 `TF` | 在单步事件分支里恢复状态并复位标志 |
| 子进程启动即退出 | 父进程被结束，子进程失去调试器 | `DebugSetProcessKillOnExit(FALSE)`，或退出前 `PTRACE_DETACH` |
| dump 代码与运行行为不符 | 一址多义被当成静态映射处理 | 按路径还原，保留多份快照并按输入选择 |

**验证要点**：

- 还原后统计剩余 `int3` 数量，应只落在未覆盖分支上，且能逐条解释。
- 同一地址多次 trace 得到的原字节必须一致，不一致即为多义点。
- 还原版与原件在至少三组输入下输出一致，包括一组非法输入。
- 断点命中的 `RIP` 集合应与表项集合同构，数量与顺序都能对上。

## 进阶方向

- 用 Intel PT 做指令级 trace，绕开父进程直接取真实执行流。
- 把父进程事件循环当解释器，写「表 → 中间表示 → 反编译」的转换器。
- 研究基于时间侧信道检测 nanomite 的方法（两次上下文切换的周期数异常）。
- 分析 JIT 场景下断点落在动态生成代码里的变体与其定位手法。
- 在表完全未知时用符号执行（angr、Triton）探索分支并反推动作。
- 把还原流程做成 IDA 插件：断点日志 → 补丁 → 自动重分析一条龙。
- 对比商业壳里的 nanomite 变体与反调试组合，总结可复用的识别特征。
- 在 Linux 上用 `PTRACE_SEIZE` + `PTRACE_INTERRUPT` 实现无 `SIGSTOP` 注入的附加。

## 参考来源

- Intel 64 and IA-32 Architectures Software Developer's Manual，卷 3「Debugging」章节
- Microsoft Learn：Debugging Functions 文档族（`WaitForDebugEvent`、`GetThreadContext`、`ContinueDebugEvent`）
- Linux man-pages：`ptrace(2)`，含 `PTRACE_GETREGS`、`PTRACE_POKETEXT`、`PTRACE_SINGLESTEP`
- nanomite 技术的公开描述（1990 年代末商业保护壳文档与逆向社区分析文章）
- IDA Pro 官方文档：IDAPython 的 `ida_bytes` 与 `idc` 模块
- x64dbg 官方文档：Trace、内存搜索与脚本命令参考
