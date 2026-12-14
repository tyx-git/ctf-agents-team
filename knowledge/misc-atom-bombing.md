---
title: "CTF Misc - AtomBombing 全局原子表注入"
categories: ["misc"]
topics: ["全局原子表", "APC 注入", "NtQueueApcThread", "跨进程数据通道", "EDR 可见面"]
signals: ["目标线程的 APC 队列里 NormalRoutine 指向 user32 的 GlobalGetAtomNameW 或 GlobalGetAtomNameA", "全局原子表 0xC000-0xFFFF 区段出现大量长度接近 255 的高熵字符串项", "注入进程对目标只做了极小规模的 VirtualAllocEx 加 WriteProcessMemory，载荷字节从不经过写内存调用", "目标进程出现 MEM_PRIVATE 可写可执行页，内容为多个原子字符串按序拼接", "目标线程处于可警报等待（SleepEx 或 WaitForSingleObjectEx 的 UserRequest 等待），随后从非模块地址开始执行", "同一会话里原子表条目数在攻击前后突增又骤降，GlobalDeleteAtom 调用密集", "ETW-TI 或内核审计里出现跨进程 NtQueueApcThread 排队，且调用方与目标线程不属于同一进程", "目标进程崩溃时异常地址落在 user32 的原子 API 内部，栈上参数指向已释放页"]
load_when: "遇到不通过写内存就能把载荷送进目标进程的注入题、内存镜像里出现大量等长原子字符串或 APC 例程是 GlobalGetAtomNameW、需要解释 APC 排队却无 CreateRemoteThread 的日志时加载。"
---

# CTF Misc - AtomBombing 全局原子表注入

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2 全系（全局原子表 API 自 NT 时代未变）；`NtQueueApcThread` 全版本可用，`QueueUserAPC2`/special user APC 自 Windows 10 1709 之后逐步可用，最小支持版本以当前 SDK 头文件为准。
> **最后更新**：2026-12-14
> **覆盖**：全局原子表的编号区段、255 字符上界、16384 项容量与引用计数；把原子表当跨进程数据通道的原语；`NtQueueApcThread` 的可警报投递契约；与常规 APC 注入的差异；内核与用户态两条取证线。
> **参考**：enSilo《AtomBombing》（2016）与 Fortinet 复现、Microsoft「About Atom Tables」与 GlobalAddAtom/GlobalGetAtomName 文档、phnt 头文件、MITRE ATT&CK T1055.004。
> **边界**：与 `knowledge/misc-windows-process-injection-modern.md` 分工：该文覆盖 CreateRemoteThread / Early Bird / 线程池劫持等「有远程写 + 建线程」的主线，本文只讲「数据走原子表、执行走 APC」这条不需要远程写载荷的支线；APC 在回调类注入中的另一用法见 `knowledge/misc-windows-callback-injection.md`。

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

1. **APC 例程名异常**：WinDbg 里 `!apc <pid>` 或遍历 `KTHREAD->ApcState.ApcListHead` 时，`NormalRoutine` 落在 `user32!GlobalGetAtomNameW`/`GlobalGetAtomNameA`；正常程序极少把原子 API 当地线程入口点。
2. **等长字符串群**：在自己会话里从 `0xC000` 枚举到 `0xFFFF` 调用 `GlobalGetAtomNameW`，出现成批 240–255 字符的字符串，且相邻 atom 的编号接近、内容像二进制切片（含不可打印字符）。
3. **远程写缺失**：ETW-TI 里对目标进程只有一次 `VirtualAllocEx`（几 KB 的缓冲），没有对应的 `WriteProcessMemory` 大块写入，载荷字节从内核视角「凭空出现」。
4. **目标进程的私有页**：`pe-sieve /pid <pid> /shellc` 报出 `MEM_PRIVATE` 的 RW 或 RWX 区域，内容是多段字符串按 255 字节边界拼接的产物，且与任何模块无关。
5. **线程等待状态**：`Get-Process -Id <pid> | Select-Object -ExpandProperty Threads` 里目标线程 `ThreadState = Waiting`、`WaitReason = UserRequest`，说明它正处在 `SleepEx`/`WaitForSingleObjectEx` 这类可警报等待中——这是 APC 能投递的前提。
6. **原子计数抖动**：同一会话的攻击前后，`GlobalAddAtom` 调用数突增、随后 `GlobalDeleteAtom` 密集出现（清理载荷片），原子表条目数快速回落到基线。
7. **跨进程排队**：内核审计/ETW-TI 中出现由非目标进程发起的 `NtQueueApcThread`，且目标线程的 `KTHREAD` 归属与调用方不同；同时**没有** `CreateRemoteThread` 记录。
8. **崩溃地址**：目标进程异常退出时 `0xC0000005` 的访问地址落在 `user32!GlobalGetAtomNameW+offset`，栈参数指向一块已被释放的 RW 页（缓冲被提前 `VirtualFreeEx`）。
9. **会话不匹配**：目标进程在另一个登录会话里时，攻击侧 `GlobalAddAtom` 成功，目标侧 `GlobalGetAtomNameW` 返回 0——原子表按会话隔离，这条差异常被误判为「payload 没写进去」。
10. **无新线程**：注入完成后目标进程线程数不变，`Microsoft-Windows-Kernel-Process` 没有线程创建事件，但该进程开始对外发起连接或有文件访问。

## 核心知识点

### 全局原子表的布局与上限

原子表是 win32k 侧维护的字符串驻留表，`GlobalAddAtomW`/`GlobalGetAtomNameW` 在用户态只是薄封装（Win10 之后大量调用经 `win32u.dll` 转发）。它有三个硬约束，直接决定了 AtomBombing 的形态：

- **编号区段**：`0x0001`–`0xBFFF` 是整数原子（`MAKEINTATOM`，只存 16 位值），`0xC000`–`0xFFFF` 是字符串原子，由 `GlobalAddAtom` 分配并返回。只有字符串原子能承载数据，可用空间 0x4000 项。
- **单项长度**：单个字符串上限 255（`MAX_ATOM_LEN`；ANSI 版按字节、宽字符版按字符计）。因此一个完整载荷必须切成多片，每片一个 atom，顺序由返回的 atom 编号隐含——这是「等长字符串群」信号的根本原因。
- **表容量与引用计数**：每个原子表最多 16384 项（0x4000）；表满时 `GlobalAddAtom` 返回 0、`GetLastError()` 为 `ERROR_NOT_ENOUGH_MEMORY (8)`。同一字符串重复添加返回同一 atom 并递增引用计数，`GlobalDeleteAtom` 递减，减到 0 才真正移除——所以「加了没删」不一定泄露，但「删早了」会让 payload 在投递瞬间消失。
- **可见范围**：全局原子表按**会话**组织（同一会话内跨进程共享，跨会话不可见）。这条比句柄权限更容易踩：会话 0 的服务进程加进去的 atom，登录会话里的目标进程查不到。

### 原语：把原子表当跨进程数据通道

AtomBombing 的关键不是「原子表能共享字符串」，而是**目标进程自己把数据搬进自己的地址空间**：

1. 攻击进程 `GlobalAddAtomW` 把载荷切片写入当前会话的全局原子表，得到一串 atom。
2. 目标进程里由 `GlobalGetAtomNameW(atom, buf, size)` 完成复制：`buf` 是目标进程的地址，复制的执行上下文属于目标进程。
3. 于是「写载荷」这一步不再需要 `WriteProcessMemory` 的大块写入——只需为目标缓冲准备一块可写内存（`VirtualAllocEx`，通常只有载荷大小，或干脆复用栈/堆的已有 RW 区）。

这条链的代价与限制同样明确：

- 载荷必须能被切成 255 字符以内的片段，且切片之间不能依赖重定位——通常要求位置无关代码。
- 目标侧需要一个「循环取片 + 拼接」的执行体；原版把拼接逻辑塞进同一个 APC 里多次排队，或用 `GlobalGetAtomNameW` 依次覆盖同一缓冲区的不同偏移。
- 原子表是**会话级全局**资源，任何同会话进程都能枚举到这些字符串，隐蔽性来自「没人会去枚举原子表」，而不是权限隔离。

### APC 触发：NtQueueApcThread 的调用契约

```c
NTSTATUS NtQueueApcThread(
    HANDLE ThreadHandle,      // 需要 THREAD_SET_CONTEXT
    PVOID  ApcRoutine,        // 目标进程里可执行的地址，如 user32!GlobalGetAtomNameW
    PVOID  ApcArgument1,      // atom（整数，直接塞指针位）
    PVOID  ApcArgument2,      // 目标进程可写缓冲
    PVOID  ApcArgument3);     // 缓冲长度
```

- **投递条件**：普通用户 APC 只在线程进入**可警报等待**时交付（`SleepEx(..., TRUE)`、`WaitForSingleObjectEx`、`MsgWaitForMultipleObjectsEx`、`SignalObjectAndWait`、`NtTestAlert`）。线程在纯计算或不可警报等待里，APC 会一直挂在 `ApcState.ApcListHead` 上。
- **参数语义**：三个参数由内核随 `KAPC` 保存，投递时由 `ntdll!KiUserApcDispatcher` 按 x64 约定布置调用帧。约束是**参数指向的内存在目标进程里必须可解引用**：atom 与长度是整数值，缓冲必须是目标进程的可写地址。
- **为什么老 PoC 往目标栈上写参数块**：`GlobalGetAtomNameW` 的调用帧需要 shadow space 与 16 字节对齐，而目标线程的栈是进程内现成的 RW 区域；不同 build 的分发细节（谁负责写 shadow space）以实测为准，写工具时应先用调试器在 `KiUserApcDispatcher` 下断确认参数落点，而不是照抄偏移。
- **特殊用户 APC**：`QueueUserAPC2`（Win11 起在 SDK 中暴露）与 `NtQueueApcThreadEx` 的 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC` 可以在线程**不处于可警报等待**时投递，代价是仍不能在线程处于内核/用户临界区时强插。这条把「必须等目标 Sleep」的窗口约束大幅放宽，是 2021 年后注入器的主流做法。

### 与常规 APC 注入的差异

| 维度 | AtomBombing | 常规 APC 注入（VirtualAllocEx + WriteProcessMemory + QueueUserAPC） |
| --- | --- | --- |
| 载荷字节路径 | 全局原子表 → 目标进程自行复制 | 攻击进程直接写目标内存 |
| 远程写规模 | 通常为 0 或仅参数块 | 等于载荷大小，是 EDR 的主要抓手 |
| 目标可写内存需求 | 缓冲 + 栈/参数块 | 整块载荷页 |
| 载荷大小上限 | 255 × 可用 atom 数，且受 16384 项与残留 atom 挤压 | 受可提交内存限制，基本无实际瓶颈 |
| 投递条件 | 可警报等待（或被 special APC 放宽） | 同样需要可警报等待 |
| 主要可见面 | APC 例程名 + 原子表内容 + 目标私有页 | 远程分配/写入 + 线程创建 |
| 清理动作 | `GlobalDeleteAtom` 逐片删除 | `VirtualFreeEx` + 关句柄 |
| 典型失败 | 表满（`ERROR 8`）、跨会话不可见（返回 0） | 句柄权限不足、目标线程不可警报 |

差异的核心是**检测面从「写」挪到了「谁在排队」**：没有大块远程写，但 APC 例程名和原子表内容变成了新的指纹。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明与锚点 |
| --- | --- | --- |
| L1 原子表原语 | 仍然成立 | Win7–11 25H2 的 `GlobalAddAtom`/`GlobalGetAtomName` 语义未变；255 字符上界与 16384 项容量在 2024–2026 仍是硬约束 |
| L2 APC 投递 | 条件可用 | 目标线程必须可警报；1709 之后的 special user APC 把条件放宽到「不在临界区」 |
| L3 数据通道隐蔽性 | 窗口收窄 | 2024–2026 的 EDR/内存扫描已把「APC 例程 = 原子 API」「成批等长原子」列为规则；原子表本身可被枚举，隐蔽性依赖对手不去看 |
| L4 跨会话/跨完整性 | 已失效 | 原子表按会话隔离，跨会话根本取不到；跨完整性还叠加句柄权限与 `THREAD_SET_CONTEXT` 校验 |
| L5 大载荷场景 | 已失效 | 「一个 atom 装下整个 payload」在 255 字符上限下不成立；超过数 MB 的载荷在 atom 容量与残留项挤压下不可行 |
| 历史结论 | 仅历史题 | 「AtomBombing 对 EDR 完全不可见」（2016 年论文口径）只在当年成立；「不需要任何目标可写内存」也不成立，缓冲与参数块总得落在目标里 |

判断口径：先确认会话一致（`ProcessIdToSessionId`），再确认目标线程可警报或可用 special APC，最后确认 atomic 表还有空位（`GlobalAddAtom` 返回值非 0）。三步都过才谈「窗口内」。

### 取证与检测面

- **用户态枚举**：在自己进程里从 `0xC000` 循环到 `0xFFFF` 调 `GlobalGetAtomNameW`，能读到同会话全部字符串原子。检测规则不应只看长度，还要看「成批出现、长度接近 255、内容不可打印」三者同时成立。
- **内核态**：内存镜像里沿 `KTHREAD->ApcState.ApcListHead` 遍历 `KAPC`，看 `NormalRoutine` 是否落在 `user32`；再顺 `KAPC->NormalContext`/`SystemArgument*` 找到目标缓冲地址。
- **线程状态**：`ETHREAD` 的等待原因、`Alertable` 位、以及注入前后的 `ThreadState` 变化，是「为什么这个 APC 现在才触发」的唯一解释链。
- **内存页**：目标进程的 `MEM_PRIVATE` 可执行页是最直接的执行证据；原子字符串本身可能已被删除，只剩这页残留。
- **原子表水位**：`GlobalAddAtom` 失败计数、表项高水位、以及密集 `GlobalDeleteAtom` 调用在 ETW/内核审计里留下时间线；原子表泄漏排查的思路见 Microsoft 的 `ntdebugging` 归档文章。

## 攻击链与解题流程

### Step 1 侦察：会话、线程与表容量

**目的**：确认「原子表可见」「目标线程可投递」「表还有空位」三个前提。

**命令**：

```powershell
# 只读：会话号与线程等待状态
$p = Get-Process -Id <pid>
$p.SessionId
$p.Threads | Select-Object Id, ThreadState, WaitReason, StartAddress

# 只读：确认当前会话与目标一致（不一致时原子表不可见）
[System.Diagnostics.Process]::GetProcessById(<pid>).SessionId
(Get-Process -Id $PID).SessionId
```

**失败分支**：

- 会话号不同：`GlobalAddAtom` 成功但目标侧取不到，`GlobalGetAtomNameW` 返回 0、`GetLastError()` 常见 `87`（`ERROR_INVALID_PARAMETER`）或 `6`（`ERROR_INVALID_HANDLE`）；换到目标会话的进程上下文，或放弃该路径。
- 所有线程 `ThreadState = Running`：普通 APC 无法投递，改用 special user APC（`QueueUserAPC2`/`NtQueueApcThreadEx`），或等待下一次 IO/等待点。
- 目标线程 `WaitReason = Executive`/`Suspended`：不可警报，强行排队只会挂住，换线程。

### Step 2 切片写入全局原子表

**目的**：把载荷按 255 字符上限切片，写入当前会话的全局原子表，并记住 atom 顺序。

**命令**：

```powershell
# 只读：先看表里现有条目，确认没有同名/等长残留
Add-Type -Namespace Win32 -Name AtomApi -MemberDefinition @'
[DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern ushort GlobalAddAtomW(string lpString);
[DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern uint GlobalGetAtomNameW(ushort nAtom, System.Text.StringBuilder lpBuffer, int nSize);
'@
[Win32.AtomApi]::GlobalAddAtomW("probe-string")   # 返回 0xC000 以上的 atom 表示可用
```

**失败分支**：

- `GlobalAddAtomW` 返回 0：表已满（`GetLastError() = 8`），先清理自己的残留 atom；别人的条目不要动。
- 返回 0 且 `GetLastError()` 为 `87`：传入的是空串或超过 255 字符的字符串，切片没切干净。
- 写入后立刻被别的东西删掉：说明会话内有另一个进程在同一批 atom 上做引用计数，改用随机前缀避免碰撞。

### Step 3 在目标进程准备可写缓冲

**目的**：给 `GlobalGetAtomNameW` 一个目标进程里可写的落点，并尽量少留新页。

**命令**：

```c
// 伪代码：只为缓冲与参数块分配，不写载荷字节
PVOID buf = VirtualAllocEx(hTarget, NULL, payloadLen, MEM_COMMIT, PAGE_READWRITE);
PVOID arg = VirtualAllocEx(hTarget, NULL, 0x100, MEM_COMMIT, PAGE_READWRITE);
// 把 atom 列表与偏移写进 arg；这部分是「参数」，不是载荷本体
```

```powershell
# 只读：注入前后对比目标进程私有页数量
(Get-Process -Id <pid>).Modules.Count
```

**失败分支**：

- `VirtualAllocEx` 返回 NULL 且 `GetLastError() = 5`：目标进程拒绝 `PROCESS_VM_OPERATION`，换目标或改用已有 RW 页（PEB、堆）。
- 分配成功但页被 EDR 标记：新的 `MEM_PRIVATE` RW 页本身就是信号，改用目标已提交的栈/堆区域，代价是地址不稳定。
- 目标为 32 位而调用方 64 位：`VirtualAllocEx` 会落到错误地址空间，需从 WoW64 侧或用 32 位宿主。

### Step 4 排队 APC 并等待可警报点

**目的**：让目标线程在可警报等待时进入 `KiUserApcDispatcher`，执行 `GlobalGetAtomNameW` 把原子写进缓冲。

**命令**：

```c
// 伪代码：线程句柄需要 THREAD_SET_CONTEXT
HANDLE hThread = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
NtQueueApcThread(hThread, pGlobalGetAtomNameW, (PVOID)atom, buf, (PVOID)size);
```

```powershell
# 只读：观察目标线程是否被唤醒并执行
Get-Process -Id <pid> | Select-Object -ExpandProperty Threads |
  Select-Object Id, ThreadState, WaitReason, TotalProcessorTime
```

**失败分支**：

- `NtQueueApcThread` 返回 `0xC0000022`（`STATUS_ACCESS_DENIED`）：缺 `THREAD_SET_CONTEXT`，或目标线程属于受保护进程。
- 返回 `0xC000000D`（`STATUS_INVALID_PARAMETER`）：`ApcRoutine` 在目标进程不可执行（跨位数或地址无效）。
- 排队成功但线程始终不醒：目标不在可警报等待，改用 special user APC；若目标处于临界区，仍会延迟到离开临界区。
- 目标崩溃 `0xC0000005` 且地址在 `GlobalGetAtomNameW`：缓冲太小或 `size` 超过缓冲长度，`GlobalGetAtomNameW` 写越界。

### Step 5 执行、验证与清理

**目的**：让拼接后的载荷被执行，并检查「原子表是否清干净、目标页是否残留」两条线。

**命令**：

```powershell
# 只读：残留枚举（只读，不要删除别人的 atom）
$sb = New-Object System.Text.StringBuilder 1024
for ($a = 0xC000; $a -le 0xFFFF; $a++) {
  $sb.Clear() | Out-Null
  $len = [Win32.AtomApi]::GlobalGetAtomNameW([uint16]$a, $sb, 512)
  if ($len -gt 200) { '{0:X4} len={1}' -f $a, $len }
}
```

```powershell
# 只读：进程内存中的私有可执行页（需要 pe-sieve 或等效工具）
# pe-sieve64.exe /pid <pid> /shellc /dmode 3
```

**失败分支**：

- 原子表清空后目标执行失败：载荷片在被复制前就被删除，说明清理发生在投递完成之前；顺序必须是「先全部复制、后删除 atom」。
- 目标进程存活但无行为：APC 执行的是「复制」，真正的跳转需要另一个原语（改线程上下文/回调），不要把复制当成执行。
- 残留大量 atom：下次注入会因表满失败（`ERROR 8`），且残留本身就是取证证据；测试环境用完即删。

## 常见变体与绕过

### 变体 1：ANSI 版原子 API

用 `GlobalGetAtomNameA` 把 ANI 版本塞进 APC，缓冲按字节计。检测差异：APC 例程名变成 A 版，其余特征一致，规则要同时覆盖两个导出名。

### 变体 2：special user APC

改用 `QueueUserAPC2` 或 `NtQueueApcThreadEx` 的 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`，绕过「必须可警报等待」。检测差异：不再需要线程处于 Sleep 状态，时间线更紧，破绽转为「线程在纯计算时突然进入用户回调」。

### 变体 3：主动唤醒

先用 `NtAlertThread`/`NtTestAlert` 或投递一个无害 APC 把线程逼到可警报点，再排真正的载荷 APC。检测差异：短时间内两次 APC 排队，且第一个例程是 `NtTestAlert` 之类的系统函数。

### 变体 4：原子只传 DLL 路径

不传 shellcode，只把 DLL 路径写进 atom，APC 例程换成 `LoadLibraryA`/`LdrLoadDll`，缓冲里是路径字符串。检测差异：载荷字节仍走原子表，但执行面变成模块加载，映像加载事件（Sysmon 7）会暴露 DLL 来源。

### 变体 5：复用目标已有 RW 页

不调 `VirtualAllocEx`，把缓冲指向目标堆上已提交的区域（如 `PEB->ProcessParameters` 附近的空闲页）。检测差异：没有新私有页，但目标堆内容被改写，堆完整性检查与页属性对比能发现。

### 变体 6：原子表淹没

先灌入大量正常字符串（如一次性注册几百个无害 atom），再插入载荷片。检测差异：枚举结果里 payload 片被稀释，规则必须按「长度分布 + 熵」而不是按出现顺序筛选。

### 变体 7：时间分离

先把载荷片写入原子表，隔数分钟再排 APC。检测差异：`GlobalAddAtom` 与 APC 排队的时间差拉开，单点关联规则失效，只能靠原子表高水位与后续私有页出现建立跨时段链条。

### 变体 8：线程池 APC

把 APC 排到目标进程的线程池 worker（它们经常在可警报等待里）而不是主线程。检测差异：APC 出现在 `ntdll!TppWorkerThread` 上，看起来像正常线程池行为，需要看例程名才能分辨。

### 变体 9：先删后重建

投递完成后删除全部 atom，再用同名 atom 重建无害字符串覆盖痕迹。检测差异：原子表内容正常但编号区间与时间戳异常，需结合内核审计的添加/删除序列。

## 工具与脚本模板

1. **WinDbg**：`!apc <pid>` 与 `dt nt!_KAPC` 查看 APC 队列；`dt nt!_KTHREAD` 看等待状态与 `Alertable`。
2. **Process Explorer / System Informer**：看线程状态、等待原因与私有内存区域。
3. **pe-sieve**：`/shellc /dmode 3` 扫目标进程的私有可执行页与 implant 报告。
4. **HollowsHunter**：全量扫描时对比注入前后的 `MEM_PRIVATE` 区域。
5. **API Monitor**：抓 `GlobalAddAtom`/`GlobalGetAtomName`/`NtQueueApcThread` 调用与参数。
6. **Process Monitor**：看原子相关注册表/内核对象访问的旁证（原子表本身不出现在文件/注册表事件里）。
7. **ETW-TI**：`Microsoft-Windows-Threat-Intelligence` 的 APC/API 审计事件，事件 ID 随 build 变化，采集时以 provider manifest 为准。
8. **Sysmon**：事件 8（CreateRemoteThread）缺失但有 10（进程访问）时，是 APC 路径的间接旁证。
9. **Volatility 3**：内存镜像里枚举 `_KTHREAD` 的 APC 链表与 `_EPROCESS` 私有页。
10. **`dumpbin /exports user32.dll`**：确认目标系统上 `GlobalGetAtomNameW` 的实际导出与转发。
11. **phnt 头文件**：`NtQueueApcThread`/`NtQueueApcThreadEx`/`QUEUE_USER_APC_FLAGS_*` 的原型与常量。
12. **只读核查脚本**（PowerShell，仅枚举当前会话原子表）：

```powershell
# 只读：枚举本会话全局原子表，标出长度异常的条目（不做删除）
Add-Type -Namespace Win32 -Name AtomApi -MemberDefinition @'
[DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern uint GlobalGetAtomNameW(ushort nAtom, System.Text.StringBuilder lpBuffer, int nSize);
'@

$sb = New-Object System.Text.StringBuilder 1024
$rows = for ($a = 0xC000; $a -le 0xFFFF; $a++) {
    $sb.Clear() | Out-Null
    $len = [Win32.AtomApi]::GlobalGetAtomNameW([uint16]$a, $sb, 512)
    if ($len -eq 0) { continue }
    [pscustomobject]@{
        AtomHex = '{0:X4}' -f $a
        Length  = [int]$len
        Preview = if ($len -gt 80) { $sb.ToString(0, 40) + '...' } else { $sb.ToString() }
    }
}
$rows | Where-Object { $_.Length -ge 200 } | Format-Table -AutoSize
"total=$($rows.Count) suspicious=$((@($rows | Where-Object { $_.Length -ge 200 })).Count)"
```

> 枚举本身不改变原子表；`GlobalDeleteAtom` 会递减别人的引用计数，取证阶段一律不调。可疑判定应结合「长度接近 255」「成批出现」「预览含不可打印字符」三条，单看长度会误报字体名与类名。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 认为原子表全局唯一 | 目标侧读不到 atom | 原子表按会话隔离 | `ProcessIdToSessionId` 对比攻击方与目标 |
| 用单个 atom 装整个载荷 | `GlobalAddAtom` 失败或数据被截断 | 单项上限 255 字符 | `GlobalGetAtomNameW` 回读长度是否等于写入长度 |
| 表满后反复重试 | 一直返回 0 | `ERROR_NOT_ENOUGH_MEMORY (8)`，容量 16384 项 | 先清理自己的 atom，再统计枚举总数 |
| 把「复制完成」当成「执行完成」 | 目标有缓冲但无行为 | APC 只负责把原子写进内存 | 看是否还有第二步（改上下文/回调/跳转） |
| 在不可警报等待上排队 | APC 永远不触发 | 普通用户 APC 只在线程可警报时交付 | `Threads.WaitReason` + `SleepEx`/`WaitForSingleObjectEx` 栈 |
| 提前删除 atom | 投递时缓冲为空 | 复制发生在 APC 分发时，晚于删除 | 记录 `GlobalDeleteAtom` 与 APC 排队的先后顺序 |
| 忘记 `THREAD_SET_CONTEXT` | `0xC0000022` | 线程句柄权限不足 | 打开线程时打印 `DesiredAccess` |
| 跨位数投递 | `0xC000000D` | `ApcRoutine` 在目标进程不可执行 | 对比调用方与目标 `IsWow64Process` |

## 进阶方向

- **原子表语义逆向**：在 `win32kbase` 里定位原子表结构与哈希桶，验证「同串返回同 atom + 引用计数」在内核侧的实现，解释为什么删除操作会影响到其他进程。
- **special APC 的边界**：在 24H2/25H2 上测 `QueueUserAPC2` 在临界区、内核等待、被挂起线程上的投递行为，形成「什么状态下一定不会交付」的清单。
- **检测工程**：用 ETW-TI 采集 APC 排队事件，结合 `ApcRoutine` 的模块归属做基线，量化「原子 API 作为 APC 例程」在正常软件里出现的概率。
- **内存取证**：在 Volatility 3 里写一个插件，从 `_KTHREAD` 的 APC 链表反推目标缓冲，再与原子表内容比对，恢复被删掉的载荷片。
- **CTF 出题**：给一份只含「线程状态 + APC 链表 + 原子表枚举」三份材料的题，要求选手判断注入是否成立、载荷片顺序如何、以及为什么目标没有立刻执行。

## 参考来源

1. [Fortinet — AtomBombing: A Brand New Code Injection Technique for Windows](https://www.fortinet.com/blog/threat-research/atombombing-brand-new-code-injection-technique-for-windows)（访问于 2026-12-14）
2. [Microsoft Learn — About Atom Tables](https://learn.microsoft.com/en-us/windows/win32/dataxchg/about-atom-tables)（访问于 2026-12-14）
3. [Microsoft Learn — GlobalAddAtomW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-globaladdatomw)（访问于 2026-12-14）
4. [Microsoft Learn — GlobalGetAtomNameW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-globalgetatomnamew)（访问于 2026-12-14）
5. [Microsoft Learn — QueueUserAPC](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc)（访问于 2026-12-14）
6. [phnt — Windows Native API 头文件（NtQueueApcThread 原型与 APC 常量）](https://github.com/winsiderss/phnt)（访问于 2026-12-14）
7. [MITRE ATT&CK T1055.004 Asynchronous Procedure Call](https://attack.mitre.org/techniques/T1055/004/)（访问于 2026-12-14）
8. [pe-sieve — 进程内存扫描（私有可执行页与 implant 报告）](https://github.com/hasherezade/pe-sieve)（访问于 2026-12-14）
