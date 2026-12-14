---
title: CTF Pwn - ACG 线程级豁免
categories: ["pwn"]
topics: ["ACG 与动态代码策略位", "ThreadDynamicCodePolicy 线程豁免", "JIT 与 W^X 的边界", "豁免线程的遥测可见性", "策略位组合与创建期锁定"]
signals: ["VirtualAlloc RWX 返回 STATUS_DYNAMIC_CODE_BLOCKED", "RW 分配成功但 VirtualProtect 到 RX 失败", "策略显示 ProhibitDynamicCode 同时 AllowThreadOptOut", "SetThreadInformation 返回 ERROR_INVALID_PARAMETER", "主线程能执行生成代码而池线程崩溃", "需要在加固进程里继续 JIT 或 self-modifying code", "GetThreadInformation(ThreadDynamicCodePolicy) 取回 1", "Security-Mitigations 事件 1 与事件 2 的差异"]
load_when: "当目标进程开启了 ACG/动态代码策略、常规 RWX 或改保护被拒，而题目仍要求在其中执行生成代码（JIT、解压壳、反射加载）时加载。"
---

# CTF Pwn - ACG 线程级豁免

> **适用版本**：Windows 10 1709 – Windows 11 24H2/25H2（ACG 强化后的策略位语义）；`PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` 结构页最低标 Windows 8.1/Server 2016，`ThreadDynamicCodePolicy` 枚举页标最低 Build 22000，落地以运行时探测为准。
> **最后更新**：2026-12-14
> **覆盖**：动态代码策略的四个位、线程级 opt-out 的调用契约、ACG 的真实判定点、豁免线程在遥测与扫描器里的可见性、与 JIT 负载的兼容边界，以及创建期锁定与降级的区别。
> **参考**：Microsoft Learn 的动态代码策略结构、线程信息类与 SetThreadInformation 文档；Security-Mitigations 事件清单；本文脚本以 winnt.h 实值与运行时探测为准。
> **边界**：只讲进程内线程豁免与兼容执行路径，不展开内核回调与驱动侧实现；进程级降级与策略查询的完整矩阵见 [pwn-mitigation-downshift.md](pwn-mitigation-downshift.md)，CET 与影子栈的返回约束见 [pwn-cet-shadow-stack.md](pwn-cet-shadow-stack.md)，代码页扫描特征见 [pwn-moneta-evasion.md](pwn-moneta-evasion.md)。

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

ACG（Arbitrary Code Guard）落地为 `ProcessDynamicCodePolicy`。它的失败方式很有辨识度：不是「没有权限」，而是「这个动作在这个进程里不被允许」。先把错误码、失败点和策略位对上号，再决定是走线程豁免、换映射方式还是换宿主。

- `VirtualAlloc` 申请 `PAGE_EXECUTE_READWRITE` 返回 `NULL`，NTSTATUS 为 `0xC0000604`（`STATUS_DYNAMIC_CODE_BLOCKED`） → ACG 在**分配**判定点拦截 → 下一步：改申请 RW，再试改保护，看拦截点是否后移。
- RW 分配成功，`VirtualProtect` 到 `PAGE_EXECUTE_READ` 失败 → ACG 在「页变为可执行」判定点拦截，而不是分配失败 → 说明策略只允许映像来源的可执行页。
- 普通 DLL 加载正常、只有生成代码失败 → ACG 不拦映像映射，只拦动态代码 → 优先考虑映像/文件映射路径，而不是豁免。
- `GetProcessMitigationPolicy(ProcessDynamicCodePolicy)` 返回 `ProhibitDynamicCode=1` 且 `AllowThreadOptOut=1` → 存在线程级豁免通道 → 走 `SetThreadInformation`，先在一个专用线程上验证。
- 同一查询返回 `ProhibitDynamicCode=1`、`AllowThreadOptOut=0` → 没有豁免通道 → 只能创建期关闭、远端降级或换宿主。
- 同一次读取里 `AuditProhibitDynamicCode=1` → 处于审计模式：操作会成功，但会留下「would have been blocked」事件 → 这不是可用性豁免，是检测信号。
- `SetThreadInformation(hThread, ThreadDynamicCodePolicy, &allow, 4)` 返回 `ERROR_INVALID_PARAMETER` → 类号或结构大小不对（该类是 2、入参是 `DWORD`） → 用 `winnt.h` 的枚举与 `THREAD_DYNAMIC_CODE_ALLOW` 对齐。
- 同一条调用返回 `ERROR_ACCESS_DENIED` → 线程句柄缺 `THREAD_SET_INFORMATION` → 重新 `OpenThread`，不要用 `THREAD_QUERY_LIMITED_INFORMATION` 凑合。
- 主线程执行生成代码正常，线程池回调一进去就崩 → 豁免是**按线程**的，池线程没有被豁免 → 把执行收敛到显式创建并已豁免的线程上。
- 事件日志里出现「was blocked from generating dynamic code」（事件 2）但进程还活着 → 被拦的是另一条线程，不是你以为的那条 → 用事件里的线程字段与豁免列表对拍。
- `GetThreadInformation` 对一条明显在执行 JIT 的线程返回 0 → 该线程从未显式豁免，只是宿主把代码生成放在了别处 → 顺着线程起始地址找到真正的生成者，不要盲改当前线程。
- EDR 报了「私有可执行页」却没有任何动态代码拦截事件 → 要么处在 audit 模式（事件 1），要么操作发生在已豁免线程（两件事件都不产生） → 先读策略位，再确认执行线程 ID。

## 核心知识点

### ACG 的真实判定点：W^X 与「可执行页必须有映像来源」

ACG 不是一个开关，而是两处内核判定：一是「不可同时可写可执行」，二是「可执行页必须来自映像/文件映射，而不是匿名分配」。这解释了三类常见现象：

- 匿名 `RWX` 分配直接被拒（第一处判定）；
- 匿名 `RW` 分配成功，但 `VirtualProtect` 到可执行被拒（第二处判定）；
- 映像里已有的代码页可以正常执行，因为「映像来源」条件天然满足。

因此「把 shellcode 写进新页再执行」在 ACG 下必然失败，除非绕开判定点（豁免线程、映像映射、或把代码塞进已有可执行页的缝隙）。注意判定发生在内核，用户态的 `VirtualAlloc`/`VirtualProtect` hook 只能观察到调用，不能改变结果。

### AllowThreadOptOut 与 ThreadDynamicCodePolicy 的语义

`PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` 是 32 位位域（winnt.h）：

```c
DWORD ProhibitDynamicCode      : 1;  // bit0 禁止动态代码
DWORD AllowThreadOptOut        : 1;  // bit1 允许线程自行退出该策略
DWORD AllowRemoteDowngrade     : 1;  // bit2 允许远端放宽全部动态代码设置
DWORD AuditProhibitDynamicCode : 1;  // bit3 审计模式（只记录不拦截）
DWORD ReservedFlags           : 28;
```

线程豁免的调用契约有三段：线程信息类 `ThreadDynamicCodePolicy = 2`；入参是一个 `DWORD`，取值 `THREAD_DYNAMIC_CODE_ALLOW = 1`（winnt.h 注释为「Opt-out of dynamic code generation」）；句柄需要 `THREAD_SET_INFORMATION`。对应的读取接口是 `GetThreadInformation`，同一类号传 2 即可取回该线程当前是否允许生成动态代码。

关键点：`AllowThreadOptOut` 必须**在策略启用时就已置位**，事后再想打开这个位属于「放宽」，会被拒（除非 `AllowRemoteDowngrade` 且请求方满足远端条件）。官方文档也明确提示：`AllowThreadOptOut` 加 `ThreadDynamicCodePolicy` 不能当作强安全边界使用——它本来就是给 JIT 引擎留的兼容口。

### 创建期锁定与 AllowRemoteDowngrade

如果进程创建时就用 `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`（线程属性 7）把 ACG 打开且不带 `AllowThreadOptOut`，运行期基本没有合法的进程内出口。此时剩下的路径只有：

1. 换宿主：在未开 ACG 的进程里执行生成代码，再把结果带回；
2. 远端放宽：仅当创建时置了 `AllowRemoteDowngrade`（bit2），且请求方具备相应权限；公开的 `SetProcessMitigationPolicy` 只作用于自身，跨进程放宽属于未文档化路径，落地前必须先确认 bit2；
3. 映像/文件映射：把代码放进可执行的映像页，完全避开动态代码判定。

这三条都不是「线程豁免」，混用会让失败现象难以归因：明明是策略不可放宽，却被当成句柄权限问题反复重试。

### 豁免线程的可见性与遥测缺口

线程一旦豁免，最直接的变化是「事件 2 不再出现」——`Microsoft-Windows-Security-Mitigations` 的 1/2 号事件是成对的：奇数号是审计（would have been blocked），偶数号是实际拦截（was blocked）。豁免线程做同样的操作，两条都不会产生，于是检测侧看到的是「进程有可执行私有页，但没有对应的拦截事件」这种缺口。

用户态可见性还有两条：

- `GetThreadInformation(ThreadDynamicCodePolicy)` 直接返回 1，任何能打开该线程的进程都能读到；
- `GetProcessMitigationPolicy` 仍显示 `ProhibitDynamicCode=1`，也就是说「进程整体仍受策略约束，只是这条线程例外」。

扫描器通常把「私有可执行页 + 线程级豁免 + 无拦截事件」三件事放在一起看，单独一项都不足以定性。

### 与 JIT 引擎的边界：为什么池线程会失败

JIT 引擎的执行线程往往不是调用方线程：CLR 的 tiered compilation、浏览器的 JIT 都在自己的 worker 上生成并执行代码。你豁免了主线程，只代表主线程能生成动态代码；worker 线程仍然受策略约束，一旦它尝试 JIT 就会命中拦截。反过来，如果宿主进程本来就靠 `AllowThreadOptOut` 工作，那么它的 JIT 线程大概率已经是豁免状态——这种线程是「天然的合法执行载体」，把负载挂上去比自己造线程更隐蔽。

### 豁免生效的最小验证闭环

豁免调用本身只说明「内核接受了这次请求」，不说明「执行路径真的通了」。一个不依赖调试器的闭环是五步：

1. 读进程策略位，确认 `ProhibitDynamicCode=1` 且 `AllowThreadOptOut=1`；
2. 打开线程句柄（`THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION`），确认不是 `NULL`；
3. 调用 `SetThreadInformation`，检查返回值与 `GetLastError`；
4. 用 `GetThreadInformation` 读回，确认取值为 `THREAD_DYNAMIC_CODE_ALLOW`；
5. 在同一条线程上执行一条探针指令（`ret` 或 `int3` + VEH 接住），确认页确实可执行。

任何一步失败都能把问题收敛到一层：策略位不足 → 换路径；句柄失败 → 权限或竞态；读回为 0 → 类号或线程归属错；探针崩溃 → 页属性或执行跨线程。闭环之外还有一个容易忽略的竞态：线程可能在你设置之后、执行之前退出，句柄仍有效但操作对象已消失，读回值会保留最后一次成功状态——所以读回也要和 `Thread32` 枚举到的存活线程对拍。

### 时效性：当前版本窗口与失效分层

- **可用（全窗口）**：`SetThreadInformation(ThreadDynamicCodePolicy)` 的 opt-out 语义在 Win10 1709 之后的 ACG 强化版本上成立，Win11 22H2–25H2 行为一致；这是文档化的兼容口，不是漏洞。
- **条件可用**：只有当创建/启用策略时 `AllowThreadOptOut=1` 才成立；事后置位属于放宽，会被拒绝。
- **条件可用**：`ThreadDynamicCodePolicy` 的枚举页标注最低 Build 22000，但实际可调用性取决于运行库与内核，必须用 `GetThreadInformation` 实测，不能只看文档版本号。
- **已封堵（叙事层面）**：「进程开了 ACG 就完全不能执行生成代码」是 2017 年以前的简化说法；自 `AllowThreadOptOut` 文档化后，准确的表述是「默认线程不能，显式豁免的线程可以」。
- **被取代**：把「申请 RWX」当作通用第一步的写法，在 ACG 下已失效，取而代之的是「先读策略位，再选豁免/映像/换宿主」的分支流程。

## 攻击链与解题流程

### Step 1 读取策略位，判断有没有豁免通道

**目的**：把「能不能在本进程内执行生成代码」变成四个布尔值，避免盲目尝试分配。

**命令**：

```powershell
# 读取目标进程的动态代码策略（只读）
python .\acg_threads.py <pid>
```

脚本输出 `ProhibitDynamicCode / AllowThreadOptOut / AllowRemoteDowngrade / Audit` 四个位，并列出每个线程的豁免状态。

**失败分支**：`GetProcessMitigationPolicy` 返回 `ERROR_INVALID_PARAMETER` → 策略号或结构大小不对（策略号是 2，结构 4 字节）；`OpenProcess` 失败 → 换 `PROCESS_QUERY_LIMITED_INFORMATION` 重试，仍失败则说明连读都不允许。

### Step 2 在一个专用线程上验证豁免调用

**目的**：先用最小动作确认「策略允许 + 句柄权限够 + 类号正确」，再谈执行负载。

**命令**：

```c
// 线程豁免：allow = THREAD_DYNAMIC_CODE_ALLOW (1)
DWORD allow = 1;
HANDLE h = OpenThread(THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION,
                      FALSE, tid);
BOOL ok = SetThreadInformation(h, ThreadDynamicCodePolicy, &allow, sizeof(allow));
DWORD got = 0;
GetThreadInformation(h, ThreadDynamicCodePolicy, &got, sizeof(got)); // 期望 1
```

**失败分支**：`ERROR_INVALID_PARAMETER` → 类号/大小错；`ERROR_ACCESS_DENIED` → 句柄权限不足或线程已退出；调用成功但 `GetThreadInformation` 仍返回 0 → 该线程不属于此进程，或策略位根本没开 `AllowThreadOptOut`。

### Step 3 在豁免线程上生成并执行代码

**目的**：把「分配 → 写入 → 改保护 → 执行」全部收敛到同一条已豁免线程上，避免跨线程踩策略。

**命令**：在该线程内先 `VirtualAlloc(RW)`，写入后 `VirtualProtect(PAGE_EXECUTE_READ)`，再以函数指针调用；不要在主线程分配、到豁免线程执行——判定按「执行时的线程」还是「分配时的线程」在不同构建上有差异，最稳的是全程同线程。

**失败分支**：改保护仍返回 `STATUS_DYNAMIC_CODE_BLOCKED` → 豁免没生效（读回值确认）；执行即崩 → 页保护只给了 `PAGE_READWRITE`，忘了改可执行；被拦截的是别的线程 → 用事件里的线程 ID 对拍。

### Step 4 处理宿主 JIT 与池线程

**目的**：当负载必须交给运行库的 worker 线程（反射加载、脚本引擎、反序列化）时，避免「主线程成功、worker 失败」的假阳性。

**命令**：先枚举宿主已有线程并读取其豁免状态；对已豁免的 worker 直接投递任务，对未豁免的 worker 不要尝试从外部改策略（多数情况下没有权限），而是把生成代码的动作挪回自己的线程。

**失败分支**：`OpenThread` 对 worker 返回 `ERROR_ACCESS_DENIED` → 无法读取豁免状态，只能通过行为判断（该线程能否执行生成代码）；误判导致崩溃 → 用 `GetThreadInformation` 的返回值做硬判据，不要靠猜测。

### Step 5 复核策略未变、记录可见性

**目的**：确认自己没有在无意中放宽了进程级策略（那会改变整个进程的检测面），并留下可复现的观测记录。

**命令**：再次调用 `GetProcessMitigationPolicy(ProcessDynamicCodePolicy)`，比对四个位与 Step 1 完全一致；同时用 `GetThreadInformation` 记录被豁免线程的 ID 与时间点。

**失败分支**：策略位发生变化 → 说明有别的组件在改策略（或你自己调用了 `SetProcessMitigationPolicy`），必须回滚；事件日志出现审计事件 1 → 说明仍处在 audit 模式，实际拦截并未发生，别把「没报错」当成「已豁免」。

## 常见变体与绕过

- **标准线程豁免**：`SetThreadInformation` + `THREAD_DYNAMIC_CODE_ALLOW`，适用于策略已带 `AllowThreadOptOut` 的宿主；失效条件是 bit1 为 0。
- **创建期关闭 ACG**：用 `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` 在创建时把 `ProhibitDynamicCode` 置 0，适用于自己拉起子进程的场景；对已存在的目标无效。
- **远端放宽**：仅当 bit2（`AllowRemoteDowngrade`）存在且请求方满足条件时可用；公开 API 无跨进程入口，属于未文档化路径，失败率最高。
- **映像/文件映射**：把代码放进可执行的映像页（加载器映射、section 映射），完全避开动态代码判定；代价是需要一个可写文件或可构造的映像，且页属性仍会被扫描。
- **审计模式探测**：策略为 `ProhibitDynamicCode|Audit` 时操作会成功，但会产生「would have been blocked」事件；适合在 CTF 里判断「对手到底看什么」，不适合长期驻留。
- **借宿主 JIT 线程**：把负载交给本来就有豁免的 JIT worker（脚本引擎、CLR），不需要自己开豁免；失效条件是宿主没有这类线程或线程不暴露句柄。
- **线程池路径**：直接在线程池回调里执行生成代码，通常失败；需要先确认池线程是否被豁免，否则会得到「时好时坏」的随机结果。
- **32 位 / WOW64 宿主**：策略位与调用契约一致，但部分加固组合（如 ACG + CFG）在 32 位上的实现差异较大，行为要以实测为准。
- **ACG + CIG 组合**：CIG 限制未签名映像加载，ACG 限制动态代码，两者叠加时「映像路径」也被堵死，只剩线程豁免或换宿主。
- **解释执行替代生成代码**：不落地机器码，把逻辑编译成字节码交给已有解释器（脚本引擎、表达式求值器），完全不触发动态代码判定；失效条件是缺少可用解释器，或解释器自身的 JIT 线程已被策略锁死。
- **检测侧变体**：统计「私有可执行页数量 vs 拦截事件数量」的缺口，或直接读 `GetThreadInformation` 找豁免线程；前者不依赖权限，后者需要线程句柄。

## 工具与脚本模板

- **Get-ProcessMitigation（PowerShell）**：`Get-ProcessMitigation -Id <pid>` 一次性读出 ACG/CFG/CIG 位，作为脚本结果的交叉验证。
- **Set-ProcessMitigation**：在自己拉起测试进程时构造不同策略组合，用于复现「有豁免/无豁免」两种宿主。
- **System Informer / Process Hacker**：查看线程列表、线程起始地址与内存页属性，快速定位「哪个线程在执行私有页」。
- **WinDbg**：`dt nt!_EPROCESS` 观察进程级 mitigation 字段，`!thread` 观察线程对象；适合确认「策略位与用户态读到的一致」。
- **API Monitor**：过滤 `NtSetInformationThread`，确认 `SetThreadInformation` 最终走的是哪个信息类。
- **PE-sieve / HollowsHunter**：扫描私有可执行页与被写入的映像页，评估豁免后的可见性。
- **dumpbin /headers**：确认宿主是否带 CFG/CET 兼容标记，预判组合策略下的行为。
- **SilkETW / ETW 消费者**：抓 `Microsoft-Windows-Security-Mitigations`，对比事件 1（audit）与事件 2（blocked）的出现时机与线程字段。
- **ctypes 脚本**（见下）：不需要符号即可读策略位与逐线程豁免状态。
- **自建线程探针**：在目标进程内创建一个线程，先读豁免状态再执行一条 `ret`，用于验证「豁免是否随线程创建继承」。
- **ProcessMitigations 模块的 JSON 输出**：`Get-ProcessMitigation -Id <pid> | ConvertTo-Json` 便于把策略快照写进题解记录。

```python
# acg_threads.py -- 只读：读取动态代码策略与逐线程豁免状态
# 用法: python acg_threads.py <pid>
import ctypes, sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_INFORMATION         = 0x0040
TH32CS_SNAPTHREAD                = 0x00000004
ProcessDynamicCodePolicy         = 2   # winnt.h 枚举值
ThreadDynamicCodePolicy          = 2   # processthreadsapi.h 枚举值
THREAD_DYNAMIC_CODE_ALLOW        = 1

class DYN_CODE(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]

class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ThreadID", wintypes.DWORD), ("th32OwnerProcessID", wintypes.DWORD),
                ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
                ("dwFlags", wintypes.DWORD)]

def bits(flags):
    names = ["ProhibitDynamicCode", "AllowThreadOptOut",
             "AllowRemoteDowngrade", "AuditProhibitDynamicCode"]
    return ", ".join(n for i, n in enumerate(names) if flags & (1 << i)) or "none"

def main():
    if len(sys.argv) < 2:
        print(__doc__ or "usage: acg_threads.py <pid>"); return 1
    pid = int(sys.argv[1])
    hp = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hp:
        print(f"[!] OpenProcess 失败: {ctypes.get_last_error()}"); return 1

    pol = DYN_CODE()
    ok = k32.GetProcessMitigationPolicy(ProcessDynamicCodePolicy,
                                        ctypes.byref(pol), ctypes.sizeof(pol))
    print(f"pid={pid} policy={'ok' if ok else 'fail'} flags=0x{pol.Flags:08x}")
    print(f"  bits: {bits(pol.Flags)}")

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    total = exempt = 0
    if k32.Thread32First(snap, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                total += 1
                ht = k32.OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
                val = wintypes.DWORD(0)
                if ht and k32.GetThreadInformation(ht, ThreadDynamicCodePolicy,
                                                   ctypes.byref(val), 4):
                    if val.value & THREAD_DYNAMIC_CODE_ALLOW:
                        exempt += 1
                        print(f"  tid={te.th32ThreadID} allow_dynamic_code=1")
                if ht:
                    k32.CloseHandle(ht)
            if not k32.Thread32Next(snap, ctypes.byref(te)):
                break
    k32.CloseHandle(snap)
    print(f"threads={total} exempt={exempt}")
    if pol.Flags & 1 and not (pol.Flags & 2):
        print("[i] ProhibitDynamicCode=1 且无 AllowThreadOptOut: 进程内无合法豁免通道")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| RWX 分配失败就认定「整进程不能执行代码」 | ACG 有分配与改保护两个判定点，失败点不同结论不同 | 分别试 RWX 分配、RW 分配 + 改保护，记录各自 NTSTATUS |
| 豁免调用成功，执行仍被拦 | 执行发生在未豁免的线程（池线程/worker） | `GetThreadInformation` 逐线程读回值，对照执行线程 ID |
| `ERROR_INVALID_PARAMETER` 反复出现 | 类号写成别的值，或结构大小传成 8 字节 | 用枚举符号而不是硬编码；大小传 `sizeof(DWORD)` |
| 策略位显示有 `AllowThreadOptOut`，却设不上 | 句柄只有查询权限，或线程已退出 | 检查 `OpenThread` 的访问掩码与返回句柄；重开线程再试 |
| 审计模式被当成成功豁免 | `AuditProhibitDynamicCode` 只记录不拦截，操作本来就会成功 | 查看事件 1（would have been blocked）是否出现；比对 `GetLastError` 与返回值 |
| 进程重启后豁免失效 | 豁免是运行时线程状态，不随进程持久化 | 重启后重新读 `GetThreadInformation`；把豁免动作写进启动流程 |
| 事件 2 出现但进程正常 | 被拦的是另一条未豁免线程 | 用事件里的线程字段与豁免列表对拍，而不是看进程整体 |
| 豁免后仍崩在第一条探针指令 | 分配与执行不在同一线程，或页保护只到 `PAGE_READWRITE` | 同线程内分配并改保护；`VirtualQuery` 确认 `Protection` 含执行位 |

## 进阶方向

- **进程级策略矩阵**：什么时候该线程豁免、什么时候该换宿主、什么时候只能接受「不可执行」，完整判定见 [pwn-mitigation-downshift.md](pwn-mitigation-downshift.md)。
- **与 CFG/XFG 的组合**：豁免只解除动态代码限制，间接调用仍要过调用目标校验，见 [pwn-windows-cfg-bypass.md](pwn-windows-cfg-bypass.md)。
- **CET 影子栈**：即使拿到动态代码能力，返回地址仍受影子栈约束，ROP 链要按 CET 规则重写，见 [pwn-cet-shadow-stack.md](pwn-cet-shadow-stack.md)。
- **豁免后的扫描特征**：私有可执行页与「无拦截事件」的缺口如何被关联，见 [pwn-moneta-evasion.md](pwn-moneta-evasion.md)。
- **无线程执行模型**：不想创建线程时，用回调或 APC 承载执行，见 [pwn-instrumentation-callback.md](pwn-instrumentation-callback.md) 与 [pwn-apc-variants.md](pwn-apc-variants.md)。
- **JIT 宿主选择**：哪些运行库默认带 `AllowThreadOptOut`、哪些会在启动时锁死策略，属于宿主指纹的一部分，值得单独建表。

## 参考来源

- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY（四个策略位与官方警告）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)（访问于 2026-12-14）
- [THREAD_INFORMATION_CLASS（ThreadDynamicCodePolicy = 2）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ne-processthreadsapi-thread_information_class)（访问于 2026-12-14）
- [SetThreadInformation（线程句柄权限与类号）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadinformation)（访问于 2026-12-14）
- [GetThreadInformation（读回线程级豁免状态）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadinformation)（访问于 2026-12-14）
- [GetProcessMitigationPolicy（读取进程策略位）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy)（访问于 2026-12-14）
- [SetProcessMitigationPolicy（策略启用与「不可放宽」约束）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)（访问于 2026-12-14）
- [Microsoft-Windows-Security-Mitigations 事件清单（事件 1/2 的审计与拦截配对）](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Security-Mitigations.tsv)（访问于 2026-12-14）
- [PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY（与 ACG 组合时的返回约束）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_user_shadow_stack_policy)（访问于 2026-12-14）
