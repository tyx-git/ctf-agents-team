---
title: "CTF Pwn - 调用栈伪造"
categories: ["pwn"]
topics:
  - "栈遍历的输入与展开契约"
  - "合成帧三要素"
  - "desync 与休眠期清洗"
  - "检测侧语义标签与内存归属"
  - "CET 之后的边界"
signals:
  - "栈回溯显示调用链合法，但各帧返回地址前都不是 CALL 指令"
  - "帧与帧之间的栈步长恰好等于若干 small alloc 之和"
  - "目标 API 由 ntdll 内部发起，调用者却指向未导出地址"
  - "线程在睡眠窗口内栈内存被改写，唤醒后恢复"
  - "返回地址落在 JMP [reg] 或 ADD RSP,X;RET 型 gadget 内部"
  - "Eclipse/Elastic 标签出现 proxy_call、image_rop 或 truncated_stack"
  - "同一进程的影子栈与主栈记录不一致（CET 开启时）"
load_when: "遇到栈回溯可疑但模块与线程都正常，或需要在不创建线程的检测下隐藏调用来源时加载"
---
# CTF Pwn - 调用栈伪造
> **适用版本**：x64 Windows 通用；CET 影子栈自 Windows 10 20H1 起在支持硬件上启用，此后所有"只改返回地址"的手段失效；Moonwalk++ 于 2025-12 更新
> **最后更新**：2026-12-14
> **覆盖**：合成帧的机器码级条件、desync 与休眠期清洗、Eclipse/Elastic 的检测语义、CET 之后的迁移方向
> **参考**：IBM X-Force 反射调用栈、Elastic 调用栈检测、Moonwalk++、SilentMoonwalk、x64 exception handling
> **边界**：unwind 元数据级伪造见 `pwn-unwind-spoofing.md`，CFG/XFG 对间接调用的校验见 `pwn-windows-cfg-bypass.md`，异常链改写见 `pwn-windows-seh-overwrite.md`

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

栈伪造的判据要同时看"图上的链"和"链背后的字节"：前者能骗过截图，后者骗不过反汇编。

- 看到调用链每一帧都像正常 API 调用，但返回地址前一条不是 `CALL` → 意味着帧是合成的，检测算法的第二项检查会命中 → 下一步：反汇编返回地址前 8 字节确认。
- 看到某帧的"调用者"是一个只含 `JMP [reg]` 的 gadget → 意味着它被当作跳板使用，`JMP` 不压返回地址，栈上的返回地址是人写的 → 下一步：找谁把地址写进去。
- 看到相邻帧之间的 `RSP` 差值恰好等于 `UWOP_ALLOC_SMALL` 的 `opinfo*8+8` → 意味着伪造者按 unwind 数据精确对齐了步长 → 下一步：查该帧的 unwind 表是否被改过（第 32 篇）。
- 看到整个链在某个点突然结束、`RSP` 越过了真实栈边界 → 意味着 desync（失步）：伪造者让遍历器提前停住 → 下一步：对比影子栈或人工扫描真实栈区。
- 看到线程睡眠期间栈内容被加密/搬移，唤醒后恢复 → 意味着休眠期清洗（sleep obfuscation），检测窗口在睡眠中 → 下一步：在睡眠窗口内采集两次栈快照做 diff。
- 看到 `proxy_call` 类标签且回调是 `TpAllocWork`/`TpPostWork` → 意味着走的是线程池代理帧，不是传统伪造 → 下一步：归因到线程池提交点而非执行点。
- 看到 `image_rop` 或 `unbacked_rwx` 标签 → 意味着检测器已判定返回地址落在 ROP 链或私有可执行内存 → 下一步：换到合法 image 内的 gadget，或改走 unwind 伪造。
- 看到帧里出现 `BaseThreadInitThunk` 但线程根本不是该进程正常创建的 → 意味着链尾被补了一个"看起来正常"的终止帧 → 下一步：核对 `TEB` 的 `StackBase` 与链尾距离。
- 看到 CET 开启的进程里 `RET` 触发 #CP → 意味着返回地址与影子栈失配，伪造被硬件拦下 → 下一步：放弃改返回地址，转上下文或 unwind 路线。
- 看到同一段代码在 debug 与 release 下栈形态不同 → 意味着 release 的 shrink-wrapping 让 unwind 数据更碎，帧步长计算必须按实际 unwind 项 → 下一步：用 `dumpbin /unwindinfo` 对齐。
- 看到链尾的 `RSP` 与 `TEB.StackBase` 之差超过栈实际大小 → 意味着 `RSP` 被手工改过，中间帧是假的 → 下一步：按 `StackBase` 反推真实帧数上限。
- 看到同一返回地址在链里出现两次 → 意味着伪造者复用了模板帧，或真实递归被误判 → 下一步：对比两次出现的 `RSP` 距离，判断是递归还是复制。
- 看到调试器里链正常、但进程内 `StackWalk64` 输出截断 → 意味着 `dbghelp` 的模块缓存没看到动态代码 → 下一步：换 OS 侧遍历器复核（第 32 篇）。

## 核心知识点

### 栈遍历的输入只有 RSP 与 unwind 元数据
- x64 的栈遍历是"数据驱动"的：给定 `RIP` 与 `RSP`，用 `RUNTIME_FUNCTION` 找该函数的 `UNWIND_INFO`，按 unwind code 反推 prolog 分配量，再加 8 得到返回地址。
- 找不到 `RUNTIME_FUNCTION` 时按 leaf 函数处理：`[RSP]` 就是返回地址，`RSP += 8` 继续；这条兜底规则是很多"伪造帧"能成立的原因。
- 因此遍历器看到的不是"调用关系"，而是"一串 (RIP, RSP) 对"；只要每一对自洽，链看起来就合法。
- `RtlVirtualUnwind` 是 OS 侧实现，`dbghelp!StackWalk64` 走自己的模块库与缓存，两者对动态生成代码的可见性不同（第 32 篇详述）。
- 影子栈是第三份输入：它只存返回地址，不受主栈改写影响，所以能直接戳穿伪造（`ShadowStackWalk`）。
- 这条"输入只有两样"的性质决定了攻防焦点：要么让 (RIP, RSP) 自洽，要么让遍历器看不到真实帧。
- 遍历器不校验"这条 `CALL` 是否真的执行过"，它只读数据；这也是"看起来对就行"的根源。
- 但 `CALL` 指令与返回地址一一对应的物理事实没有被消除，检测器可以从指令模式反推，这是唯一天然的反证。

### 合成帧三要素：返回地址、帧大小、CALL 前驱
- 返回地址要落在一个"有 unwind 数据"的函数内部，否则遍历器按 leaf 处理，步长会算错。
- 帧大小要与该函数的 unwind code 一致：`UWOP_ALLOC_SMALL`/`UWOP_ALLOC_LARGE` 决定 `RSP` 加多少，写错一步后面全错。
- CALL 前驱是最容易被忽略的一项：正常帧的返回地址前一条指令是 `CALL`，而 gadget 型返回地址前往往是 `JMP`/`ADD RSP`，这条差异是 Eclipse 的核心判据。
- Stack Moonwalk 的帧序列要求四项同时满足：执行 `UWOP_SET_FPREG`、保存 `RBP`（`UWOP_PUSH_NONVOL`）、含 `JMP [非易失寄存器]` gadget、以及以 `UWOP_ALLOC_SMALL` + `ADD RSP,X; RET` 收尾的 pivot 帧。
- 三个要素缺一：缺返回地址合法性 → 步长错；缺帧大小匹配 → 链断；缺 CALL 前驱 → 被检测器一眼看穿（Moonwalk++ 专门补这一项）。
- 合成帧的成本主要在"挑 gadget"：既要满足 unwind 语义，又要满足指令模式，可用组合并不多。

### desync 与休眠期清洗
- desync 的目标是让遍历器在真实帧之前停住：常见做法是让某个伪造帧的"返回地址"指向一个 `RET` 之后不再有可展开帧的位置，或直接把 `RSP` 越过真实栈。
- desync 的优点是不需要伪造整条链，只需伪造到某个"看起来合理"的边界；缺点是深度不一致，短链与长链对比会暴露。
- 休眠期清洗：线程进入 sleep 后把栈上的真实返回地址搬走/加密，唤醒前恢复；检测器在睡眠窗口采样时只能看到伪造链。
- 清洗的难点是"谁在跑"：执行清洗的代码本身也要用栈，所以实践中常用 ROP 链或独立栈完成切换（Moonwalk++ 在被隐藏帧区内用 ROP 改权限并加密）。
- desync 与清洗常叠加：清洗负责睡眠窗口，desync 负责唤醒后的首帧，两者共同决定"任意时刻采样"的结果。
- 这类手段的克星是"多次采样 + 影子栈交叉验证"：单点快照无法区分，时间序列可以。
- desync 的深度必须与真实调用深度一致，否则"短链与长链"的对比会暴露；实践中要按目标 API 的实际深度校准。
- 清洗窗口的大小由 ROP 链长度决定，链越长越容易被计时采样命中，这是它固有的成本。

### 检测侧三段式：unwind → 语义标签 → 内存归属
- 第一段展开：用 OS 或 dbghelp 的遍历器还原调用链，得到每帧的返回地址与 `RSP`。
- 第二段语义：给每帧打标签（`native_api`、`direct_syscall`、`proxy_call`、`shellcode`、`image_indirect_call`、`image_rop`、`image_rwx`、`unbacked_rwx`、`truncated_stack`），标签由返回地址所在内存与指令模式决定。
- 第三段归因：查该地址属于哪个模块/私有内存、页权限如何、是否在映像内；Elastic 的两阶段（caller identification + caller qualification）就是这一段的工程化。
- Eclipse 的判据更具体：逐帧判断"返回地址处是否 JOP/COP/ROP gadget"、"前一条是否 `CALL`"、"该 `CALL` 的目标是否等于当前帧的 `BeginAddress`"。
- 三段式意味着"改一处不够"：躲过 unwind 检查可能被语义标签抓住，躲过标签可能被内存归属抓住。
- 合法软件也会出现 `proxy_call`（COM、RPC、线程池），所以标签是"可疑度"而非"定罪"。

### 与检测赛跑：采样时机决定结论
- 单次快照只能看到"当下"的栈；desync 与清洗类手段都在改变时间维度上的可见性。
- 采样点通常有三处：进程创建、线程唤醒、API 调用返回；伪造者会把最敏感的帧藏在采样点之间。
- 对抗方式是提高采样频率并做差分：同一线程连续两次快照结构一致，才值得信任。
- 检测侧还应记录"`RSP` 变化与 unwind 步长是否匹配"，这比单看某个返回地址更稳。
- 对 CTF 的含义：题目只给一次 dump 时，伪造链几乎无法被证伪；给两个时间点才有区分度。

### 时效性：当前版本窗口与失效分层
- 2020 前后：ThreadStackSpoofer 只伪造 1 个返回地址；CallStackSpoofingPOC 做到 1–2 帧 → 条件可用，但链深度一眼假。
- 2022（DEFCON 31）：Stack Moonwalk 把"合成帧 + unwind 自洽"系统化，SilentMoonwalk 开源 → 可用，Eclipse 随后针对性检测 `CALL` 前驱。
- 2023–2024：Elastic 与 IBM 把"反射调用栈"检测产品化（语义标签 + 调用者归因）→ 单纯 gadget 帧的可疑度上升。
- 2025-12：Moonwalk++ 用 wrapper（`VirtualAllocEx` → `VirtualAllocExNuma`）绕开 `direct_syscall` 判定，并在伪装帧里放伪 `CALL` 通过前驱检查 → 当前可用；同时它把加密/改权限放进被隐藏帧区。
- CET 影子栈（Win10 20H1 起）：`RET` 与影子栈比对，改返回地址直接 #CP → 这一整类手段在新硬件上失效，攻防转向 unwind 元数据（第 32 篇）。
- 结论分层：老系统（无 CET）上"合成帧 + desync"仍是最稳的隐藏方式；新系统上必须换成"不经过 `RET`"的路径（`NtContinue`）或篡改 unwind 数据。

### CET 之后的边界：为什么改返回地址不再够用
- 影子栈只记录"真正执行过的 `CALL` 压入的返回地址"，伪造帧里的地址从未被 `CALL` 压过，天然对不上。
- 这意味着 desync、休眠期清洗、合成帧三者在 CET 下同时失效：它们都基于"主栈是唯一真相"。
- 仍然可用的方向：① 让执行不经过 `RET`（`NtContinue` 恢复上下文）；② 篡改 unwind 数据，让"真实帧"看起来不存在（BYOUD）；③ 把执行搬到影子栈也认可的真实调用链上（代价高）。
- 检测侧反而变简单：影子栈与主栈不一致即高置信；所以新样本更倾向"不改栈，改元数据"。
- 对 CTF 的含义：题目若在 Win11 + CET 环境跑，栈伪造成本远高于上下文改写；先确认环境再选路线。
- 影子栈并非无解，但绕过它的手段已经不属于"调用栈伪造"这一类（第 32 篇与 `pwn-cet-shadow-stack.md`）。
- 迁移成本要提前估算：CET 环境下"栈伪造"路线基本报废，选型时应直接看第 32 篇。
- 影子栈只覆盖返回地址，不覆盖 `RSP` 与参数，所以"栈内容伪装"在 CET 下仍有残余空间。

## 攻击链与解题流程

最小验证目标是"让 `StackWalk64` 与 OS 遍历器都还原出一条看起来合法的链"，按下面五步推进。

**判读顺序**：先拿到真实链（Step 1），再挑 gadget 与帧序列（Step 2），步长必须逐帧核对（Step 3）；只有 Step 1–3 都对上，Step 4 的执行才有意义。

### Step 1 · 采集真实栈布局
**目的**：知道自己要伪造的链长什么样，包括每帧的 `RSP` 差值与返回地址。
**命令**：
```
cdb -p <pid> -c "~*k 20; q" | Out-File stack_before.txt
```
**失败分支**：只看到 `ntdll!NtWaitFor*` 之类的短链 → 说明线程在等待态、真实帧很少；改为在目标 API 调用期间采样，或直接手工扫栈。

### Step 2 · 选 conceal gadget 与帧序列
**目的**：挑出同时满足 unwind 语义与指令模式的 gadget，减少"链一展开就断"。
**命令**：
```
dumpbin /unwindinfo target.exe | Select-String -Pattern "BeginAddress|UnwindData|ALLOC_SMALL"
```
**失败分支**：目标模块里找不到"`JMP [非易失寄存器]` + 合法 unwind"的组合 → 换成"多帧 small alloc"方案，或改用 unwind 伪造。

### Step 3 · 计算帧步长链
**目的**：保证每个伪造帧的 `RSP` 递增量与 unwind 数据完全一致。
**命令**：
```python
# 按 unwind code 反推步长：ALLOC_SMALL 的步长 = opinfo*8+8
def frame_step(unwind_codes, rsp):
    for op, info in unwind_codes:      # 按 prolog 偏移降序处理
        if op == 2:                    # UWOP_ALLOC_SMALL
            rsp += info * 8 + 8
        elif op == 1:                  # UWOP_ALLOC_LARGE(opinfo=0)
            rsp += info * 8
    return rsp
```
**失败分支**：算出的 `RSP` 与实测差 8 的整数倍以外 → 说明漏了 `UWOP_PUSH_NONVOL` 或 `UWOP_PUSH_MACHFRAME`，逐项核对后再继续。

### Step 4 · 执行目标调用并恢复
**目的**：在伪造链生效的窗口内完成目标 API 调用，随后把栈恢复原状。
**命令**：
```c
// 关键点：保存/恢复 RSP 与需要保持的寄存器，别让编译器优化掉
uintptr_t saved_rsp = (uintptr_t)_AddressOfReturnAddress();
// ... 在伪造栈上调用目标 API ...
// 恢复：把 RSP 写回 saved_rsp - 8（对齐语义）
```
**失败分支**：恢复后调用方读到错误局部变量 → 栈被写坏；改为"调用完直接长跳/`NtContinue` 离开"，不要试图原路返回。

### Step 5 · 验证 unwind 全链
**目的**：确认两种遍历器都能走完整条链，而不是只在你本机的调试器里好看。
**命令**：
```
cdb -p <pid> -c "kn 30; q" > stack_after.txt
```
**失败分支**：`kn` 在某一帧后显示 `???` 或直接截断 → 该帧的返回地址不在任何 `RUNTIME_FUNCTION` 内；换地址或补 unwind 数据（第 32 篇）。

## 常见变体与绕过

- ThreadStackSpoofer 式单帧伪造：只改一个返回地址，成本最低；失效条件是链深度对比与 `CALL` 前驱检查。
- CallStackSpoofingPOC：1–2 帧，验证原语足够，实战链一眼假。
- SilentMoonwalk / Stack Moonwalk：合成多帧并保证 unwind 自洽；CET 下整体失效。
- desync：让遍历器在真实帧前停住，不伪造整条链；对深度采样敏感。
- 休眠期清洗：sleep 期间加密/搬移栈，唤醒恢复；Moonwalk++ 在此之上补了伪 `CALL`。
- wrapper 绕过：把敏感 API 换成同类未 hook 的导出（如 `VirtualAllocEx` → `VirtualAllocExNuma`），让 `direct_syscall` 标签不成立。
- 线程池代理帧：回调经 `TpAllocWork`/`TpPostWork` 进入，链上出现合法的线程池帧；归因落在提交点。
- 动态代码帧：给 JIT 生成的代码注册 `RUNTIME_FUNCTION`，让遍历器有据可依；需要 `RtlAddFunctionTable` 或回调表。
- 假栈区：把 `RSP` pivot 到堆上的伪造栈，整条链都是编的；与 desync 叠加时极难从单帧判断。
- CET 下改走 unwind 伪造：不再改返回地址，而是让真实帧"不存在"，见第 32 篇。
- 栈复制到堆：把整段真实栈搬到堆区并改 `RSP`，desync 更彻底，代价是堆区的权限与生命周期要单独处理。
- 多层混合：清洗负责睡眠窗口、desync 负责唤醒首帧、wrapper 负责绕过 hook，三者叠加；失效条件是任一层被单独识别。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 关键点 |
| --- | --- | --- |
| `cdb -p <pid> -c "kn"` | 看展开后的链 | 与 `~*k` 结果对照 |
| `dbghelp!StackWalk64` | 应用侧遍历 | 与 OS 遍历器结论可能不同 |
| `RtlVirtualUnwind` | OS 侧逐帧展开 | 动态表可见性更好 |
| `dumpbin /unwindinfo` | 读 `UNWIND_INFO` | 帧步长的唯一依据 |
| Eclipse | 调用栈伪造检测 | 三项判据可复现 |
| PE-sieve / hollows_hunter | 非映像执行与 patched 页 | 与链标签互补 |
| Hunt-Sleeping-Beacons | 睡眠窗口检测 | 清洗类手段的对照组 |
| `ShadowStackWalk` | 影子栈交叉验证 | CET 下的真相来源 |
| WinDbg `!dh` | 看异常目录 | 确认 `.pdata` 覆盖范围 |
| `x64dbg` + 脚本 | 动态改栈验证 | 快速试 gadget |
| `dumpbin /disasm` | 确认 `CALL` 前驱 | 检测算法第二项 |
| `Get-ProcessMitigation` | 查 CET/CFG 状态 | 决定路线是否可行 |
| `!address` | 看栈区提交与保护 | 判断 `RSP` 是否越界 |
| `!teb` | 读 `StackBase`/`StackLimit` | 校核链深度 |

下面脚本只读：扫描当前线程栈上"像返回地址"的 8 字节值，用来对比"原始指针"与"展开器输出"的差异。

```python
# stack_scan.py —— 只读：扫描本线程栈上的模块内指针（近似栈回溯的输入）
import ctypes
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p),
                ("SizeOfImage", wintypes.DWORD),
                ("EntryPoint", ctypes.c_void_p)]


def module_ranges():
    """返回本进程所有模块的 [base, end)，用于判定指针归属。"""
    h = k32.GetCurrentProcess()
    needed = wintypes.DWORD()
    psapi.EnumProcessModules(h, None, 0, ctypes.byref(needed))
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    arr = (ctypes.c_void_p * count)()
    psapi.EnumProcessModules(h, arr, needed, ctypes.byref(needed))
    out = []
    for i in range(count):
        mi = MODULEINFO()
        if psapi.GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
            base = mi.lpBaseOfDll or 0
            out.append((base, base + mi.SizeOfImage))
    return out


def main():
    low, high = ctypes.c_size_t(), ctypes.c_size_t()
    k32.GetCurrentThreadStackLimits(ctypes.byref(low), ctypes.byref(high))
    print(f"stack: {low.value:#x} - {high.value:#x}")
    # 从 StackLimit 起扫 4KB：真实帧在栈顶附近，这里从低端开始做整体对照
    mods = module_ranges()

    text = []
    for off in range(0, 0x1000, 8):
        v = int.from_bytes(ctypes.string_at(low.value + off, 8), "little")
        note = ""
        if any(b <= v < e for b, e in mods):
            note = " <- 模块内地址（候选返回地址）"
        if v:
            text.append(f"[{low.value + off:#x}] {v:#018x}{note}")
    print("\n".join(text[:64]))
    print("提示：真实 RSP 由调用点决定，此脚本从 StackLimit 起扫，仅作对照。")


if __name__ == "__main__":
    main()
```

用法：`python stack_scan.py`。它展示的是"遍历器的原始输入"，配合 `kn` 输出即可看出哪一帧是编出来的。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 链在某一帧后截断 | 该帧返回地址不在任何 `RUNTIME_FUNCTION` 内 | `kn` 与 `dumpbin /unwindinfo` 对照 |
| 帧步长差 8 或 16 | 漏算 `UWOP_PUSH_NONVOL` / `PUSH_MACHFRAME` | 按 unwind code 逐项累加后复测 |
| 链看起来正常但检测报警 | 返回地址前不是 `CALL` | `dumpbin /disasm` 看前一条指令 |
| debug 下正常、release 下断 | shrink-wrapping 改变了 unwind 项 | 换 release 版本重算步长 |
| 恢复后局部变量损坏 | 栈被改写后没有完整还原 | 保存 `RSP` 与关键寄存器，用快照对比 |
| 睡眠窗口内被检出 | 只在唤醒后恢复，窗口内栈仍是伪造态 | 在 sleep 期间连续两次采样 |
| CET 下直接 #CP | 返回地址与影子栈不一致 | 关闭伪造，改用 `NtContinue` 或 unwind 伪造 |
| 同一模块不同函数行为不一致 | 部分函数无 unwind 数据（leaf） | `dumpbin /unwindinfo` 查 `RUNTIME_FUNCTION` 是否覆盖 |
| 链深度与真实调用不符 | desync 未按实际深度校准 | 对比同一 API 的正常与伪造深度 |
| 堆上假栈被识别 | 栈指针指向非栈内存 | 检查 `RSP` 是否落在 `[StackLimit, StackBase)` |
| 两次采样结论矛盾 | 存在清洗窗口 | 提高采样频率并记录时间戳 |

## 进阶方向

- 研究"合法 `CALL` 前驱"的自动挑选：从模块里找 `CALL` 后紧跟合法返回位置的序列，减少手工试错。
- 对比 `dbghelp` 与 OS 遍历器在同一伪造栈上的差异，找出只骗过其中一方的组合。
- 把 desync 与影子栈交叉验证放在一起建模，判断新硬件上还剩多少可操作空间。
- 跟踪 Moonwalk++ 之后的检测更新：Eclipse 对伪 `CALL` 的处理是下一步的关键。
- 研究线程池代理帧的归因弱点：提交点与执行点的日志缺口是天然盲区。
- 在合法软件上收集 `proxy_call` 样本，建立"正常代理帧"的基线分布。
- 把栈伪造成本与 unwind 伪造成本做量化对比，作为选型依据。
- 关注 ARM64 上等价的展开契约差异（`pdata` 结构不同），迁移思路一致但数据不同。
- 把"指令模式反推"做成工具：从返回地址回溯找 `CALL`，自动标注可疑帧。
- 评估"让执行不经过 `RET`"的路线在 CTF 环境中的可复现性，作为 CET 下的默认选型。

## 参考来源

- [Reflective call stack detections and evasions（IBM X-Force, 2025-03）](https://www.ibm.com/think/x-force/reflective-call-stack-detections-evasions)（访问于 2026-12-14）
- [Call Stacks: No More Free Passes for Malware（Elastic）](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)（访问于 2026-12-14）
- [Malware Just Got Its Free Passes Back!（Moonwalk++，2025-12）](https://klezvirus.github.io/posts/Moonwalk-plus-plus/)（访问于 2026-12-14）
- [klezVirus/Moonwalk--](https://github.com/klezVirus/Moonwalk--)（访问于 2026-12-14）
- [klezVirus/SilentMoonwalk](https://github.com/klezVirus/SilentMoonwalk)（访问于 2026-12-14）
- [SilentMoonwalk 课程 Module 2：x64 栈帧与展开](https://racoten.github.io/Self-Taught-Course/Project/SilentMoonwalk/modules/module2.html)（访问于 2026-12-14）
- [SilentMoonwalk 课程 Module 8：检测与对策](https://racoten.github.io/Self-Taught-Course/Project/SilentMoonwalk/modules/module8.html)（访问于 2026-12-14）
- [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)（访问于 2026-12-14）
