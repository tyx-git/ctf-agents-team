---
title: "CTF Pwn - FLS/ETW 回调执行面"
categories: ["pwn"]
topics:
  - "FLS 回调注册与执行时机"
  - "PEB->FlsCallback 回调表"
  - "EventRegister 使能回调"
  - "回调驱动执行与线程无关"
  - "fiber/FLS 的检测盲区"
  - "回调原语的选型对照"
signals:
  - "导入表出现 kernel32!FlsAlloc / FlsSetValue / FlsFree 且参数里带函数指针"
  - "出现 ConvertThreadToFiber / CreateFiber，配合 FLS 使用"
  - "进程退出或线程结束时执行了一段与主流程无关的代码，栈落在 ntdll 的回调派发路径"
  - "样本注册 ETW 提供者（EventRegister）后只等待会话使能，自身不写日志"
  - "回调地址位于非镜像内存，且只在特定生命周期事件上触发"
  - "没有任何 CreateThread / CreateRemoteThread，但存在 FLS 索引与回调指针"
  - "用调试器改写 PEB 中回调表后，进程退出时执行流跳到攻击者代码"
  - "CFG 启用时篡改回调表的间接调用被拦截（STATUS_CONTROL_FLOW_GUARD 类异常）"
load_when: "题目或样本只在进程退出、线程结束或 fiber 切换这类生命周期节点上取得执行流，或者出现 FLS/ETW 相关 API 却没有明显的线程创建路径时加载。"
---

# CTF Pwn - FLS/ETW 回调执行面

> **适用版本**：FLS 自 Windows Vista 起取代 TLS 作为 fiber 级存储；`FlsAlloc` 带回调的形式全版本可用。`EventRegister` 自 Vista / Server 2008 起提供，每进程最多 1024 个 provider；内核对应物 `EtwRegister` 自 Windows 7 起，仅内核驱动可用。CFG 对回调表间接调用的校验自 Windows 10 起默认随编译选项生效，与系统版本无关。
> **最后更新**：2026-12-14
> **覆盖**：`PFLS_CALLBACK_FUNCTION` 的三个触发时机、`PEB->FlsCallback` 表的结构与改写可行性、`EventRegister` 的使能回调语义、fiber 与线程的调度差异，以及「回调驱动执行」相对「线程驱动执行」在检测面上的差别。
> **参考**：`PFLS_CALLBACK_FUNCTION` 与 `FlsAlloc` 官方文档（2024-02-22）、dronesec 2019 年关于 FLS 代码执行的实证分析、Black Hat Asia 2024 的 Immoral Fiber 议题、`EventRegister`/`PENABLECALLBACK` 的 evntprov 文档。
> **边界**：本篇讲 FLS 与 ETW 两类回调面，不重复 TLS 回调（见 `pwn-loader-notification-tls.md`）、不展开 APC 投递（见 `pwn-queue-user-apc2.md`）、也不改写线程上下文（见 `pwn-thread-hijack.md`）。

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

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 导入表有 `FlsAlloc` 且第一参数是本地函数地址 | 注册了 FLS 回调，执行点绑定在生命周期事件上 | 记下索引值与槽值，确认回调在何时被调 |
| 同时出现 `ConvertThreadToFiber` 与 `FlsSetValue` | 走 fiber 路径，回调会在 fiber 删除时触发 | 找 `DeleteFiber`/`ConvertFiberToThread` 的调用点 |
| 没有线程创建，但进程退出时执行陌生代码 | 典型 FLS 回调模式：线程退出/索引释放时派发 | 用 WinDbg 在 `_freefls` 下断，看回调目标 |
| `FlsAlloc` 返回索引被写进全局变量并跨线程共享 | 多线程共用回调，任意线程退出都可能触发 | 统计线程数，估算触发次数 |
| 样本调 `EventRegister` 却不调 `EventWrite` | 目的是拿使能回调，不是真写日志 | 查谁会使能该 provider（wpr/logman） |
| 回调目标在非镜像内存，且回调不随线程创建出现 | 回调地址被改写或槽值被当作指针 | 读 `PEB->FlsCallback` 表项，比对合法回调 |
| 篡改后触发 `STATUS_CONTROL_FLOW_GUARD` 类异常 | CFG 校验了间接调用目标，回调地址不合法 | 检查目标是否在 CFG 有效目标集里 |
| 32 位与 64 位偏移对不上导致表项读错 | 表项步长是 `2*sizeof(SIZE_T)`，偏移随版本变 | 先用 WinDbg `dt` 校准偏移，再写代码 |

## 核心知识点

### FLS 回调的注册与执行时机

Fiber Local Storage 是 TLS 的进程内替代品：`FlsAlloc(PFLS_CALLBACK_FUNCTION)` 分配一个索引并可选地绑定回调，`FlsSetValue`/`FlsGetValue` 按索引读写，`FlsFree` 释放索引。回调原型是 `VOID CALLBACK FlsCallback(PVOID lpFlsData)`，参数就是该线程该索引上保存的值——这一点很关键，因为槽值完全由调用者控制，等于把「回调执行时的第一个参数」交给攻击者。

文档给出的触发时机有三个：fiber 删除、线程退出、以及 FLS 索引被释放。三种时机都不需要目标做任何额外配合，也不需要新线程。对免杀侧而言这是「生命周期劫持」：代码执行被挂在进程/线程的销毁路径上，运行时机晚于绝大多数检测窗口，且栈属于目标自己的退出流程。

一个容易误判的点：如果槽值是 NULL，回调仍会被调用（参数为 NULL），所以「必须先设值」不是硬约束；反之如果槽值被反复覆盖，最后一次的值决定回调看到的参数。

### 回调表的落点：PEB->FlsCallback 与 CFG

每个进程有一张全局 FLS 回调表，表头指针存放在 PEB 的 `FlsCallback` 字段。dronesec 在 2019 年的分析里给出了实证：32 位下该字段偏移为 `0x20c`、64 位下为 `0x320`（以当时 Win10 构建为准），表项之间的距离是 `2*sizeof(SIZE_T)`，回调被调用前槽值会被放进第一个参数寄存器。

这张表的价值在于它比函数指针更「安静」：改写一个已有索引对应的回调指针，不需要新建线程、不需要改代码段、甚至不需要目标再次调用 `FlsAlloc`，只要等下一次线程退出或进程退出就会触发。但有两个硬约束：其一，偏移随版本与架构变化，写死偏移在不同构建上会读错位置；其二，如果是 CFG 编译的宿主，间接调用会先校验目标是否在有效目标集合内，随便填一个非镜像地址会被拦下来。

这也解释了为什么这类手法在实战里常与「合法间接调用目标」配合：先把执行流交给一个合法的 CFG 目标，再从那里二次跳转，代价是多一步。

### ETW 提供者回调：EventRegister 的使能契约

`EventRegister(LPCGUID ProviderId, PENABLECALLBACK EnableCallback, PVOID CallbackContext, PREGHANDLE RegHandle)` 注册一个用户态 ETW 提供者，返回的句柄用 `EventUnregister` 注销。当某个 trace session 使能或去使能这个 provider 时，ETW 会调用 `EnableCallback`，并把 `SourceId`、`IsEnabled`、`Level`、`MatchAnyKeyword`、`EnableContext`、`FilterData` 一并交过去。

这个回调的执行上下文不是「目标进程的某个业务线程」这么简单：它由 ETW 在使能/去使能的处理路径上同步派发，触发者通常是发起使能的那个控制器（例如管理员的 `logman` 或 `wpr`）。因此它适合做「外部门控」——只有当防守方试图打开该 provider 时才执行回调代码。CTF 里这类题通常给一个「只要被采集就改变行为」的样本，判据是样本注册了 provider 却从不 `EventWrite`。

工程上有两个限制：每进程 provider 数量上限 1024，超出直接失败；`EnableCallback` 必须是 `__stdcall`，x86 上写错调用约定会在第一次使能时崩。此外 provider GUID 需要能通过 `EventRegister` 校验（不能是 0），随手填一个非零 GUID 即可，不要求已注册到系统清单。

### 回调面与线程创建面的差异

把「执行」和「线程创建」解耦，是这一类手法的共同点。线程创建面（`CreateRemoteThread`、`NtCreateThreadEx`）有非常成熟的内核与用户态遥测；回调面没有对应的「注册事件」，`LdrRegisterDllNotification`、`FlsAlloc`、`EventRegister` 全都不产生日志。防守方只能靠三件事补：用户态 hook 这些导出、周期性扫内存找回调目标、以及在生命周期事件附近看异常调用栈。

代价也很明显：回调面不掌控时机，只能等。等进程退出意味着目标可能已经完成全部业务；等线程退出意味着要猜线程寿命；等 ETW 使能意味着防守方不采集就不触发。选型时必须先回答「我能不能接受延迟」这个问题，再谈隐蔽性。

### 归因：回调执行落在谁的调用栈上

FLS 回调的调用栈非常好认：`ntdll!_freefls`（或 `RtlFlsCallback` 的派发路径）→ 回调地址。如果回调在非镜像内存，这个栈会立刻显示「ntdll 派发 → 未知页」，是高质量告警素材。ETW 使能回调的栈则落在 `ntdll!EtwpNotificationThread` 或发起使能的线程上，具体取决于版本，不能当作稳定判据。

所以归因策略要分开写：FLS 看「ntdll 派发 + 非镜像目标」这个组合；ETW 看「注册了 provider 但从不写事件」这个行为组合，再加「使能回调里出现内存权限变化」的次生行为。单看一个字段都容易误报。

### 时效性：当前版本窗口与失效分层

| 能力/路径 | 引入版本 | 生效窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- | --- |
| FLS + 回调 | Vista 起 | 全版本 | 可用，主力回调面 | 无替代；CFG 编译宿主会限制回调目标 |
| `PEB->FlsCallback` 表改写 | Win7 起有公开分析 | 全版本 | 条件可用 | 偏移随构建变化，CFG 会校验间接调用 |
| fiber 回调（删除 fiber 时） | Windows 95 起（fiber） | 全版本 | 可用但需目标用 fiber | 现代进程很少主动用 fiber，触发面窄 |
| `EventRegister` 使能回调 | Vista / Server 2008 | 全版本 | 可用，属门控型 | 需防守方主动使能，被动等待 |
| 依赖 hook `FlsAlloc` 检测 | Win7 时代 | 已削弱 | 条件可用 | 直接改 PEB 表不经过任何导出，hook 看不到 |
| 「回调目标一定是镜像内地址」的旧假设 | — | 已失效 | 失效 | 内存扫描已成标配，非镜像回调会被单独标出 |

版本窗口：2026-12 的支持基线为 24H2（26100）、25H2（26200）、26H1（28000，仅新设备）、26H2（26300，2026-09-29 GA），21H2/22H2/23H2 均已 EOL。FLS 与 ETW 回调的语义在这些版本上没有变化，`PEB->FlsCallback` 的偏移需要用目标构建实测校准——这一点在 2024 年之后的公开分析里反复被强调，硬编码 0x320 只对部分构建成立。

## 攻击链与解题流程

### Step 1：判定目标是否使用 FLS/fiber

**目的**：确认回调面是否存在，避免对纯 TLS 目标套用 FLS 手法。

**命令**：

```
dumpbin /imports target.exe | findstr /i "Fls ConvertFiber CreateFiber"
# 交叉看是否真有 fiber 生命周期调用
dumpbin /imports target.exe | findstr /i "DeleteFiber ConvertFiberToThread"
```

**失败分支**：只有 `FlsAlloc` 没有 fiber 调用是正常的（FLS 可在线程上用），但如果连 `FlsSetValue` 都没有，说明索引分配后从未使用，回调可能永远不会带有效参数触发；此时把注意力转到 TLS 或 DLL 通知面。

### Step 2：本进程最小复现三种触发时机

**目的**：先把「注册—设值—触发」这条链在自己的进程里跑通，再谈跨进程。

**命令**：

```c
PVOID g_idx = NULL;
void CALLBACK OnFls(PVOID v) { /* 只记录，不做动作 */ (void)v; }
g_idx = FlsAlloc(OnFls);          // 绑定回调
FlsSetValue(g_idx, (PVOID)0x4141); // 槽值即回调参数
FlsFree(g_idx);                    // 触发时机三：索引释放，同步调用
```

**失败分支**：`FlsAlloc` 返回 `FLS_OUT_OF_INDEXES` 说明索引耗尽（上限 128 个/进程），需要先释放；`FlsFree` 后回调没跑，检查是不是把索引当成了 `DWORD` 而 API 期望 `DWORD` 但传入的是未初始化值。

### Step 3：定位并读取回调表

**目的**：找到 `PEB->FlsCallback`，确认索引与表项的对应关系。

**命令**：

```
0:000> dt ntdll!_PEB @$peb FlsCallback
0:000> dd poi(@$peb+FlsCallbackOffset) L10
# 表项步长 2*sizeof(SIZE_T)，索引 i 对应第 i*step 处
```

**失败分支**：`dt` 报字段不存在说明符号服务器没加载 ntdll 私有符号，改用 `dd poi(@$peb+0x320)` 直接读；读出来的值不像代码地址，说明偏移不适用于当前构建，必须按版本重新校准。

### Step 4：写入门控（ETW 使能回调）或改写表项

**目的**：在两种回调面里选一个落地，验证触发确实不依赖新线程。

**命令**：

```c
// ETW 侧：注册 provider，只在被使能时记录状态
static REGHANDLE g_reg = 0;
void CALLBACK OnEnable(LPCGUID src, ULONG code, UCHAR level,
                       ULONGLONG anyKw, ULONGLONG allKw,
                       PEVENT_FILTER_DESCRIPTOR fd, PVOID ctx) {
    (void)src; (void)code; (void)level; (void)anyKw; (void)allKw; (void)fd; (void)ctx;
}
EventRegister(&providerGuid, OnEnable, NULL, &g_reg);
```

**失败分支**：`EventRegister` 返回非 0 多半是 GUID 全零或回调调用约定错误；注册成功但永远不被调用，是因为没有任何 session 使能该 provider——用 `logman start` 手动使能一次做对照实验。

### Step 5：验证触发路径与清理

**目的**：确认回调在预期时机执行，并把注册与表项恢复原状。

**命令**：

```
0:000> bp ntdll!_freefls
0:000> g
# 命中后看栈：ntdll 派发帧 -> 回调地址
0:000> kb
```

**失败分支**：如果在 `_freefls` 断点命中前进程就退出，说明触发发生在更早的线程退出路径上；若回调被调用两次，检查是不是同一个回调被多个索引复用。

## 常见变体与绕过

1. **索引释放即时触发**：`FlsFree` 同步调用回调，最可控，适合做「投递后立刻验证」。
2. **线程退出触发**：把回调绑在短生命周期线程上，线程结束即执行，无需任何后续操作。
3. **fiber 删除触发**：`DeleteFiber` 或 `ConvertFiberToThread` 时派发，配合 fiber 栈切换可做到不依赖线程。
4. **PEB 表项改写**：不动注册逻辑，只改回调指针，绕开所有对 `FlsAlloc` 的 hook。
5. **CFG 兼容跳板**：回调先指向一个合法间接调用目标，再由它跳向非镜像代码，规避 CFG 校验。
6. **ETW 使能门控**：只在防守方打开 provider 时执行，把「被采集」本身当作触发器。
7. **ETW provider 数量探测**：批量注册占位 provider（上限 1024）来干扰依赖 provider 枚举的工具，属于噪声型变体。
8. **FLS + APC 组合**：回调里只做「准备好地址」，执行交给 `pwn-queue-user-apc2.md` 的投递面。
9. **FLS + 上下文改写**：回调里拿到目标线程句柄，交给 `pwn-thread-hijack.md` 的 CONTEXT 路径。
10. **回调里自校验**：先比对模块基址与版本号，不匹配直接返回，避免在不兼容构建上崩。
11. **多索引冗余**：同一回调注册到多个索引，任一触发即执行，提高命中率。
12. **fiber 栈切换自旋**：在 fiber 上执行自旋 gadget 保持寄存器，为下一次跳转预留状态。

## 工具与脚本模板

- **WinDbg**：`dt ntdll!_PEB @$peb FlsCallback`、`bp ntdll!_freefls`、`kb` 看派发栈。
- **API Monitor**：过滤 `Fls*` 与 `EventRegister`，抓索引与回调指针。
- **Frida**：`Interceptor.attach` 包 `FlsAlloc`，记录每个索引与回调地址的对应关系。
- **wpr / logman**：手动使能一个 provider，验证 ETW 使能回调是否被触发。
- **xperf**：图形化看 ETW 会话与 provider 状态变化。
- **pywintrace**：Python 侧消费 ETW 事件，做「provider 被注册但无事件」的对照实验。
- **Process Hacker**：看线程与句柄，确认样本确实没有创建新线程。
- **pe-sieve / Moneta / hollows_hunter**：扫描回调目标是否落在非镜像内存。
- **IDA / Ghidra**：定位 `FlsAlloc` 调用点与槽值来源。
- **Volatility 3**：离线镜像里按 PEB 找回调表与可疑表项。
- **pestudio**：快速看导入表里是否出现 FLS/ETW 组合。

下面脚本在本进程内复现「注册 FLS 回调 → 设值 → 释放索引触发」，并给出只读的 TEB/PEB 定位段（不改任何表项、不写目标内存）。

取 TEB 不要用 `NtCurrentTeb`：它是 `winnt.h` 里的内建函数，不是 `ntdll` 导出，`GetProcAddress` 或 `getattr` 会直接报找不到。可靠做法是 `OpenThread(THREAD_QUERY_INFORMATION)` 后调 `NtQueryInformationThread(ThreadBasicInformation)`，且长度参数必须**恰为 `0x30`**（`sizeof(THREAD_BASIC_INFORMATION)`）；传 `0x40`、`0x100`、`0x400` 都会被拒成 `STATUS_INFO_LENGTH_MISMATCH`（`0xC0000004`），用伪句柄 `GetCurrentThread()` 也会失败。拿到 TEB 后，x64 下 `PEB = TEB + 0x60`。

`FlsCallback` 的偏移**不要硬编码**：公开分析常引 Win10 时代的 `0x320`，但在 23H2（22631）上按该偏移读出来是 0，必须先用 `dt ntdll!_PEB @$peb FlsCallback` 校准，再把结果填进脚本里的 `FLS_CALLBACK_OFFSET`。

```python
# probe_fls.py —— 最小 FLS 回调复现 + TEB/PEB 只读定位，不写任何表项
import ctypes, ctypes.wintypes as wt

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

FLS_OUT_OF_INDEXES = 0xFFFFFFFF
CB = ctypes.WINFUNCTYPE(None, ctypes.c_void_p)      # PFLS_CALLBACK_FUNCTION

seen = []                                          # 回调里只记录，不做任何动作

@CB
def on_fls(value):
    seen.append(value)

k32.FlsAlloc.argtypes = [CB]
k32.FlsAlloc.restype = wt.DWORD
k32.FlsSetValue.argtypes = [wt.DWORD, ctypes.c_void_p]
k32.FlsSetValue.restype = wt.BOOL
k32.FlsFree.argtypes = [wt.DWORD]
k32.FlsFree.restype = wt.BOOL

idx = k32.FlsAlloc(on_fls)
if idx == FLS_OUT_OF_INDEXES:
    raise SystemExit("[!] FLS 索引耗尽（每进程上限 128）")
print(f"[*] FlsAlloc -> index={idx}")

# 槽值就是回调执行时拿到的参数，选一个可辨认的值
k32.FlsSetValue(idx, ctypes.c_void_p(0x4141))
print(f"[*] FlsFree -> {bool(k32.FlsFree(idx))}")
print(f"[*] callback seen = {[hex(v) for v in seen]}  (期望 [0x4141])")

# --- 只读探针：TEB -> PEB。FlsCallback 偏移随构建变化，默认不读表 ---
FLS_CALLBACK_OFFSET = None          # 校准后填 int，例如 0x320；留 None 则跳过

k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.restype = wt.HANDLE
ntdll.NtQueryInformationThread.argtypes = [
    wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG)]
ntdll.NtQueryInformationThread.restype = ctypes.c_long

th = k32.OpenThread(0x0040, False, k32.GetCurrentThreadId())   # THREAD_QUERY_INFORMATION
buf = (ctypes.c_uint64 * 6)()                                  # THREAD_BASIC_INFORMATION = 0x30
st = ntdll.NtQueryInformationThread(th, 0, ctypes.byref(buf), 0x30, None)
if st != 0:
    raise SystemExit(f"[!] NtQueryInformationThread 失败: {st:#x}")
teb = buf[1]                                                   # TebBaseAddress 在 x64 偏移 8
peb = ctypes.c_void_p.from_address(teb + 0x60).value           # x64: TEB->ProcessEnvironmentBlock
print(f"[*] TEB={teb:#x} PEB={peb:#x}")

if FLS_CALLBACK_OFFSET is not None:
    tbl = ctypes.c_void_p.from_address(peb + FLS_CALLBACK_OFFSET).value
    print(f"[*] PEB+{FLS_CALLBACK_OFFSET:#x} -> FlsCallback={tbl:#x}")
    for i in range(4):                                         # 只读前 4 项，步长 2*sizeof(SIZE_T)
        print(f"    [{i}] {ctypes.c_void_p.from_address(tbl + i * 16).value:#x}")
```

上面两段的分工：前半段证明「索引释放会同步派发回调、参数取自槽值」，后半段是可复用的 TEB/PEB 定位原语——把同一段拿去读 `FlsCallback`，就能在动态调试之外静态确认回调表位置。

在 23H2（22631.4602）上实测输出：

```text
[*] FlsAlloc -> index=6
[*] FlsFree -> True
[*] callback seen = ['0x4141']  (期望 [0x4141])
[*] TEB=0xd6231cb000 PEB=0xd6231ca000
```

这段输出把本文两条最关键的事实钉死了：**索引释放会同步调用回调**，且**回调参数取自槽值**。把 `FlsFree` 换成线程退出，复现的就是第二条触发路径；把 `FLS_CALLBACK_OFFSET` 校准后填上再读表，应当能看到注册的回调指针落在表内第 `index` 项（步长 `2*sizeof(SIZE_T)`）。若第 N 项对不上，先怀疑偏移抄错，而不是怀疑注册失败。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `FlsFree` 后回调没执行 | 索引分配时传了 NULL 回调，或索引已被释放过一次 | 打印 `FlsAlloc` 返回值与 `GetLastError`；确认只释放一次 |
| 回调执行但参数是 0 | 槽值从未 `FlsSetValue`，NULL 也会触发回调 | 在回调里打印参数；对照设置前后的行为 |
| `PEB+0x320` 读出来不是代码地址 | 偏移随版本/架构变化，硬编码失效 | 用 `dt ntdll!_PEB @$peb FlsCallback` 取真实偏移 |
| 改写表项后触发 `STATUS_CONTROL_FLOW_GUARD` | 宿主启用了 CFG，间接调用目标不在有效集合 | 查进程的 CFG 状态；先用合法目标做跳板 |
| `EventRegister` 总是失败 | GUID 全零或 `EnableCallback` 调用约定错误 | 用固定非零 GUID；x86 上确认 `__stdcall` |
| provider 注册成功但回调从不触发 | 没有 session 使能该 provider | 用 `logman start` 手动使能一次对照 |
| 回调被调用两次导致重复执行 | 同一回调注册到多个索引，或多个线程同时退出 | 给回调加一次性标志，统计索引数量 |
| 32 位样本上表项读串位 | 步长按 4 字节算成了 8 字节 | 步长取 `2*sizeof(SIZE_T)`，按架构分支 |

## 进阶方向

- 用 `dt` 在多台不同构建（26100 / 26200 / 26300）上采样 `FlsCallback` 偏移，形成版本对照表，替代硬编码。
- 研究 CFG 有效目标集与回调表的交互：在什么条件下合法目标可以作为跳板而不被拦截。
- 把 ETW 使能回调与「防守方采样策略」对齐，量化「使能一次能触发几次回调」。
- 在 26H1/26H2 上复测 fiber 相关路径，确认是否存在新的内核遥测覆盖 `DeleteFiber`。
- 对比 FLS 回调、TLS 回调、DLL 通知三条生命周期路径的检测覆盖度，产出一张选型矩阵。

## 参考来源

- [PFLS_CALLBACK_FUNCTION callback function (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nc-winnt-pfls_callback_function)（访问于 2026-12-14）
- [FlsAlloc function (fibersapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/fibersapi/nf-fibersapi-flsalloc)（访问于 2026-12-14）
- [Code Execution via Fiber Local Storage — dronesec](https://dronesec.net/blog/code-execution-via-fiber-local-storage/)（访问于 2026-12-14）
- [JanielDary/ImmoralFiber](https://github.com/JanielDary/ImmoralFiber)（访问于 2026-12-14）
- [EventRegister function (evntprov.h)](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventregister)（访问于 2026-12-14）
- [PENABLECALLBACK callback function (evntprov.h)](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nc-evntprov-penablecallback)（访问于 2026-12-14）
- [EtwRegister function (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwregister)（访问于 2026-12-14）
- [Doubling Down: Detecting In-Memory Threats with Kernel ETW Call Stacks — Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/doubling-down-etw-callstacks)（访问于 2026-12-14）
- [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)（访问于 2026-12-14）
