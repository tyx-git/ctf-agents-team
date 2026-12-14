---
title: CTF Pwn - 缓解策略查询与降级
categories: ["pwn"]
topics: ["ProcessMitigationPolicy 查询矩阵", "策略位与兼容执行路径", "哪些策略可以放宽", "降级产生的遥测信号", "策略组合的交叉约束"]
signals: ["题目只给 mitigation 列表或进程 dump", "需要先知道目标开了哪些缓解再选原语", "GetProcessMitigationPolicy 返回 ERROR_INVALID_PARAMETER", "SetProcessMitigationPolicy 放宽被拒", "同一进程同时出现 CFG/ACG/CIG 策略位", "策略位为 0 但行为仍被拦", "枚举策略号时越界到 19", "降级后旧路径仍然崩溃"]
load_when: "当题目要求判断目标进程启用了哪些缓解、只给出策略清单或 dump、或需要在多种策略组合下选择兼容执行路径并评估降级可行性时加载。"
---

# CTF Pwn - 缓解策略查询与降级

> **适用版本**：Windows 8.1 – Windows 11 24H2/25H2；`PROCESS_MITIGATION_POLICY` 在 26100 SDK 中为 0–18 共 19 项，各策略的最低系统版本不一致，运行时以 `GetProcessMitigationPolicy` 返回值为准。
> **最后更新**：2026-12-14
> **覆盖**：19 个策略号的读取原语与结构大小、关键策略位的含义、`SetProcessMitigationPolicy` 允许与禁止的修改方向、降级动作留下的遥测、策略组合矩阵，以及按策略位选择执行路径的流程。
> **参考**：Microsoft Learn 的 Get/SetProcessMitigationPolicy、CFG 与动态代码策略结构页，26100 SDK 的 winnt.h 实值，以及 Security-Mitigations 事件清单。
> **边界**：本文只讲「读策略、判方向、选路径」，线程级 opt-out 的调用细节见 [pwn-acg-exemption.md](pwn-acg-exemption.md)，CFG/XFG 调用目标校验见 [pwn-windows-cfg-bypass.md](pwn-windows-cfg-bypass.md)，CET 影子栈的返回约束见 [pwn-cet-shadow-stack.md](pwn-cet-shadow-stack.md)。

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

多数「打不进去」的题，问题不在利用链本身，而在对目标缓解状态的无知：选了 RWX 分配，结果 ACG 在；选了未签名 DLL 加载，结果 CIG 在；选了 `CreateProcess` 派生，结果子进程策略被禁。先建立策略快照，再谈原语。

- 题目给出了 mitigation 列表但没有加载器/进程 → 按列表逐项读文档，标注「读取方法、可否放宽、对原语的约束」 → 下一步：用脚本核对真实主机上的同名策略位，确认字段含义。
- 拿到进程 dump 或现场 → `GetProcessMitigationPolicy` 逐个策略号读，19 项一次读全，不要只读你关心的那几项 → 因为「另一项」往往才是拦住你的原因。
- `GetProcessMitigationPolicy(2, &buf, 4)` 返回 `ERROR_INVALID_PARAMETER`（87） → 策略号越界或结构大小写错（这些结构全是 4 字节 DWORD） → 用枚举值而不是猜数字，大小统一 `sizeof(DWORD)`。
- 读到 `DynamicCode=1` 且 `AllowThreadOptOut=0` → 进程内没有合法的动态代码出口 → 立刻转到「换宿主 / 映像映射 / 解释执行」分支，不要在 `VirtualAlloc` 上反复试。
- 读到 `Signature=1`（CIG） → 只能加载 Microsoft/Store/WHQL 签名映像 → 放弃未签名 DLL 与反射加载，改用已签名宿主或纯内存原语。
- 读到 `ControlFlowGuard=1` 且 `StrictMode=1` → 未开 CFG 的 DLL 会直接加载失败 → 任何「塞进去的模块」都要带 CFG 标记。
- 读到 `UserShadowStack=1` → 返回地址受影子栈约束，普通 ROP 会触发不匹配 → 先看 [pwn-cet-shadow-stack.md](pwn-cet-shadow-stack.md)，再决定是否改走数据面。
- 读到 `ChildProcess=1` → `CreateProcess` 系列会失败 → 不要设计「拉子进程执行」的链，改为同进程线程/回调。
- 读到 `ExtensionPointDisable=1` → AppInit_DLLs、IFEO、IME 等扩展点加载路径失效 → 换注入位置。
- 读到 `SystemCallFilter=1` → 只允许白名单系统调用 → `Nt*` 直发会失败，改用白名单内的等价 API 组合。
- 读到 `ImageLoad=1` → 只允许 Microsoft 签名映像 → 与 CIG 的区别是它拦「加载」而不拦「执行」，组合时更严。
- 所有位都是 0，但操作仍然被拦 → 拦截发生在策略之外（EDR hook、ETW-TI、内核回调、或查询被 hook 返回了假值） → 用行为探针交叉验证，而不是相信一次查询。

## 核心知识点

### 策略枚举：0–18 与它们的结构大小

26100 SDK 的 `winnt.h` 里，`PROCESS_MITIGATION_POLICY` 是纯追加的枚举：

```c
typedef enum _PROCESS_MITIGATION_POLICY {
    ProcessDEPPolicy,                    // 0
    ProcessASLRPolicy,                   // 1
    ProcessDynamicCodePolicy,            // 2
    ProcessStrictHandleCheckPolicy,      // 3
    ProcessSystemCallDisablePolicy,      // 4
    ProcessMitigationOptionsMask,        // 5
    ProcessExtensionPointDisablePolicy,  // 6
    ProcessControlFlowGuardPolicy,       // 7
    ProcessSignaturePolicy,              // 8
    ProcessFontDisablePolicy,            // 9
    ProcessImageLoadPolicy,              // 10
    ProcessSystemCallFilterPolicy,       // 11
    ProcessPayloadRestrictionPolicy,     // 12
    ProcessChildProcessPolicy,           // 13
    ProcessSideChannelIsolationPolicy,   // 14
    ProcessUserShadowStackPolicy,        // 15
    ProcessRedirectionTrustPolicy,       // 16
    ProcessUserPointerAuthPolicy,        // 17
    ProcessSEHOPPolicy,                  // 18
    MaxProcessMitigationPolicy           // 19
} PROCESS_MITIGATION_POLICY;
```

每个策略对应一个 4 字节的位域结构。这一点很实用：查询时不需要为每个策略准备不同大小的缓冲区，`sizeof(DWORD)` 对全部 19 项都成立；差异只在「位怎么解释」。`MaxProcessMitigationPolicy` 是边界哨兵，读它会返回 `ERROR_INVALID_PARAMETER`，可以拿它验证自己的循环上界。

### 读取原语：GetProcessMitigationPolicy 的四个坑

签名是 `BOOL GetProcessMitigationPolicy(HANDLE hProcess, PROCESS_MITIGATION_POLICY Policy, PVOID lpBuffer, SIZE_T dwLength)`。坑集中在四处：

1. **句柄权限**：查询自身可传 `GetCurrentProcess()` 伪句柄（内核按全权限处理）；查别的进程需要 `PROCESS_QUERY_INFORMATION`（部分构建上 `PROCESS_QUERY_LIMITED_INFORMATION` 也能过），失败表现为 `ERROR_ACCESS_DENIED`。
2. **长度**：结构长度必须是 4 的倍数且不小于该策略结构大小；传 8 在部分策略上仍成功，但语义上是在读越界，别依赖。
3. **失败不设 last error 的错觉**：返回 `FALSE` 时一定要读 `GetLastError`，`ERROR_INVALID_PARAMETER` 表示策略号/长度问题，`ERROR_ACCESS_DENIED` 表示句柄问题，两者的处置完全不同。
4. **假值**：用户态 hook 可以拦截 `GetProcessMitigationPolicy` 返回自定义位图。CTF 里遇到「策略说关着但就是执行不了」，先怀疑查询被 hook，再用行为探针（分配/改保护/加载）复核。

### 允许与禁止：SetProcessMitigationPolicy 的修改方向

`SetProcessMitigationPolicy` 同一签名，但每个策略的可修改方向不同，文档写得很克制：

- **ASLR**：文档明确「ASLR mitigation policies cannot be made less restrictive after they have been applied」——一旦应用，不能再放宽，只能在创建时决定。
- **CFG**：`EnableControlFlowGuard` 与 `EnableExportSuppression` 两个位**不能通过 SetProcessMitigationPolicy 修改**；`StrictMode` 可以在进程启动后打开，但**一旦打开不能关闭**，而且打开后未启用 CFG 的 DLL 会加载失败。
- **DynamicCode**：`AllowRemoteDowngrade` 位允许非 AppContainer 进程修改本进程的**全部**动态代码设置，包括在设置之后放宽；没有这一位，运行期放宽会被拒。
- **ShadowStack**：结构里带两个「放宽」开关（`CetDynamicApisOutOfProcOnly` 与 `SetContextIpValidationRelaxedMode`），说明 CET 的上下文校验存在按进程放宽的路径，但同样受策略本身约束。

一句话总结方向性：**加严通常随时可以，放宽要看位、看时机、看请求方**。解题时若计划「运行期把某个策略关掉」，必须先证明对应放宽位存在，否则就是空想。

### 降级动作的遥测：事件配对与策略快照

降级不是隐形的。Security-Mitigations provider 的多数事件是「审计/拦截」成对出现：奇数号记录「本会被拦截」（would have been blocked），偶数号记录「已拦截」（was blocked）。对动态代码策略，1/2 号事件就是这个配对；对 CET 返回不匹配，25/26 号是配对；对 EAT/IAT 过滤与 ROP 检测，13–24 号同样是成对。

因此降级会留下两类痕迹：

- **策略位变化本身**：任何把 `ProhibitDynamicCode` 从 1 改 0 的动作都会让「后续没有拦截事件」与「先前有拦截事件」形成时间断层；关联分析看的就是这个断层。
- **审计模式**：`AuditProhibitDynamicCode=1` 时操作会成功，但事件 1 照常产生；这是「看起来降级成功、实际被记录」的典型陷阱。

此外，事件记录的是「调用进程/目标进程/原始进程」三组主体，降级动作如果发生在代理进程里，主体字段会直接暴露这条链。

### 策略组合矩阵：谁和谁会互相打架

单看一个策略容易得出错误结论，组合才是实际约束：

| 组合 | 现象 | 处置 |
|---|---|---|
| ACG + CFG | 线程豁免能生成代码，但间接调用目标仍要合法 | 生成代码只用直接调用，或注册为合法调用目标 |
| ACG + CIG | 映像路径与动态代码路径同时被封 | 只剩线程豁免、解释执行、换宿主 |
| CFG + StrictMode | 未开 CFG 的 DLL 加载失败 | 只带 CFG 兼容模块，或不用 DLL |
| CET + CFG | 返回地址校验叠加调用目标校验 | 走数据面或 JOP，别指望普通 ROP |
| CIG + ImageLoad | 未签名映像既不能加载也不能执行 | 已签名宿主代理 |
| ChildProcess + CIG | 不能拉子进程，也不能塞未签名模块 | 同进程线程/回调承载 |
| SystemCallFilter + EDR hook | 直发 syscall 被白名单挡，API 被 hook 挡 | 找白名单内的等价调用组合 |

矩阵的用法是**剪枝**：先按已读到的位划掉不可能的路径，再在剩下的路径里选成本最低的，而不是先写利用再撞墙。

### 时效性：当前版本窗口与失效分层

- **可用（全窗口）**：`GetProcessMitigationPolicy` 从 Windows 8.1 起提供，19 个策略号在 Win10 1709 之后基本齐备；26100 SDK 的枚举顺序是当前权威顺序。
- **条件可用**：运行期放宽只在对应位允许时成立——DynamicCode 看 `AllowRemoteDowngrade`，CFG 的 `EnableControlFlowGuard`/`EnableExportSuppression` 根本不可改，CET 看两个 relaxed 开关。
- **已封堵**：「把 ASLR 关掉再打」这类叙事在文档层面就不成立（应用后不可放宽），只能从创建参数入手。
- **已封堵**：「策略全 0 就代表没有检测」在 2024–2026 的对抗里不成立——ETW-TI、内核回调、EDR hook 都可以在策略之外拦截，见 [pwn-etw-ti-fields.md](pwn-etw-ti-fields.md)。
- **被取代**：早期用 `Get-ProcessMitigation` 单条命令下结论的做法，正在被「策略快照 + 行为探针 + 事件对拍」三件套取代，因为查询本身可以被 hook。

## 攻击链与解题流程

### Step 1 建立完整策略快照

**目的**：一次性拿到 19 个策略号的可读结果，避免「只查了关心的几项」导致误判。

**命令**：

```powershell
# 只读：逐项查询并解码
python .\mitigations.py <pid>
```

脚本对 0–18 逐项调用 `GetProcessMitigationPolicy`，打印原始 `Flags` 与已知位名；读不到的项标注错误码而不是中断。

**失败分支**：`OpenProcess` 失败 → 换 `PROCESS_QUERY_LIMITED_INFORMATION`；全部项都返回 `ERROR_INVALID_PARAMETER` → 策略号或结构大小传错，先验证 0 号 DEP 能否读出。

### Step 2 按策略位剪枝执行路径

**目的**：把「可能的执行路径」收敛成一到两条，再投入时间。

**命令**：人工决策，规则如下：

```text
DynamicCode=1 且 AllowThreadOptOut=1  -> 线程豁免（见 pwn-acg-exemption.md）
DynamicCode=1 且 AllowThreadOptOut=0  -> 映像映射 / 解释执行 / 换宿主
Signature=1 或 ImageLoad=1           -> 只用已签名宿主，放弃未签名模块
CFG=1 且 StrictMode=1                -> 模块必须 CFG 兼容
UserShadowStack=1                    -> 数据面优先，ROP 需 CET 规则
ChildProcess=1                       -> 不设计子进程链
```

**失败分支**：剪枝后无路可走 → 说明约束不是策略给的，回到行为探针找真正的拦截点；路径选错导致崩溃 → 用单步探针定位是分配、改保护还是调用目标被拒。

### Step 3 用行为探针验证策略位

**目的**：区分「策略真的关着」与「查询被 hook 成假值」。

**命令**：在当前线程做三个最小动作——`VirtualAlloc(RW)`、`VirtualProtect(RX)`、对结果页执行一条 `ret`。三步的成败组合能反推真实策略，而不依赖查询返回值。

**失败分支**：分配成功、改保护失败 → 动态代码策略在起作用；分配就失败 → 分配判定点被拦（可能是 ACG，也可能是 EDR hook）；三步都成功但调用目标崩 → 问题在 CFG 或 CET，不在动态代码。

### Step 4 评估降级选项（创建期 vs 运行期）

**目的**：确定「能不能合法地把限制放宽」，以及放宽的代价。

**命令**：先看放宽位（DynamicCode 的 bit2、CET 的两个 relaxed 位），再看时机（ASLR 要创建期、CFG 的 StrictMode 不可逆）。创建期路径需要用 `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` 构造启动参数；运行期路径只有 `SetProcessMitigationPolicy` 一个公开入口。

**失败分支**：`SetProcessMitigationPolicy` 返回 `FALSE` 且 `GetLastError` 为 `ERROR_ACCESS_DENIED`/`ERROR_INVALID_PARAMETER` → 该策略不可放宽或参数结构错；放宽成功但行为没变 → 拦截在策略之外。

### Step 5 记录快照并做事件对拍

**目的**：留下可复现的证据链，确认降级到底有没有被记录。

**命令**：把 Step 1 的 JSON 快照、Step 3 的探针结果、以及 Security-Mitigations 事件（1/2、25/26、13–24 的成对关系）按时间排序；如果出现「先有拦截事件、后无事件」的断层，就说明降级动作被关联分析盯上了。

**失败分支**：抓不到事件 → 会话未启用或权限不足（ETW-TI 尤其如此）；事件与行为不一致 → 说明还有第三方 hook 在起作用，继续往下分层排查。

## 常见变体与绕过

- **只读探测**：不改任何策略，只读位 + 探针，适用于不允许降级的场景；失效条件是查询被 hook 且探针也被拦。
- **创建期全关**：自己拉起子进程时用属性 7 指定 mitigation，适用于「需要一个干净执行环境」的题；对已存在的目标无效。
- **远端放宽**：仅当 `AllowRemoteDowngrade` 置位且请求方满足条件；公开 API 无跨进程入口，成功率最低。
- **已签名宿主代理**：CIG/ImageLoad 下把执行交给已签名进程，自己只做数据交换；失效条件是宿主不提供可用的执行入口。
- **反射加载**：在 CIG 下加载未签名映像会失败；在仅 ACG 的环境里仍可用，前提是内存页属性满足要求。
- **解释执行**：不生成机器码，绕开动态代码策略；失效条件是缺少解释器。
- **系统调用直发**：绕用户态 hook，但过不了 `SystemCallFilter` 白名单；两者叠加时基本无解。
- **硬件断点**：用 `NtContinue` 写 DR 寄存器改执行流，不触发 `EtwTiLogSetContextThread`；失效条件是调试寄存器被清理或被检测方监控。
- **策略位伪造对抗**：对手 hook 查询返回假值时，用行为探针与事件对拍交叉验证；这是「检测查询本身」的变体。
- **检测侧变体**：把「策略位快照」与「后续事件流」做时间关联，找降级断层；不依赖单一事件，抗规避性更强。

## 工具与脚本模板

- **Get-ProcessMitigation（PowerShell）**：`Get-ProcessMitigation -Id <pid>` 输出策略摘要，适合和脚本结果对照。
- **Set-ProcessMitigation**：构造不同策略组合的测试宿主，用于复现「有 ACG / 无 ACG」两类环境。
- **Process Hacker / System Informer**：图形化查看 mitigation 与内存页属性，适合现场排查。
- **WinDbg**：`dt nt!_EPROCESS` 观察进程对象的 mitigation 字段，验证用户态读数。
- **API Monitor**：过滤 `NtQueryInformationProcess`/`GetProcessMitigationPolicy`，确认查询是否被 hook。
- **Sysinternals Sigcheck**：判断映像签名级别，预判 CIG/ImageLoad 下的可加载性。
- **dumpbin /headers**：检查模块的 CFG/CET 兼容标记，对应 `StrictMode` 的加载失败。
- **SilkETW**：抓 Security-Mitigations 事件，观察 1/2 的审计与拦截配对。
- **PE-sieve**：扫描私有可执行页与模块异常，评估执行路径的可见性。
- **ctypes 脚本**（见下）：零依赖读 19 项策略，适合在靶机上直接跑。
- **自建探针模块**：把「分配/改保护/执行」三步封装成一个可复用的检测函数，避免每道题重写。

```python
# mitigations.py -- 只读：枚举 PROCESS_MITIGATION_POLICY 0..18 并解码关键位
# 用法: python mitigations.py [pid]   (缺省为当前进程)
import ctypes, sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

# 26100 SDK winnt.h 的枚举顺序
POLICIES = [
    "DEP", "ASLR", "DynamicCode", "StrictHandleCheck", "SystemCallDisable",
    "MitigationOptionsMask", "ExtensionPointDisable", "ControlFlowGuard",
    "Signature", "FontDisable", "ImageLoad", "SystemCallFilter",
    "PayloadRestriction", "ChildProcess", "SideChannelIsolation",
    "UserShadowStack", "RedirectionTrust", "UserPointerAuth", "SEHOP",
]

# 只解码有明确语义的位；未列出的按原始十六进制显示
BITS = {
    "DEP": ["Permanent", "Emulation", "DisableAtlThunkEmulation"],
    "ASLR": ["BottomUp", "HighEntropy", "ForceRelocateImages", "DisallowStrippedImages"],
    "DynamicCode": ["ProhibitDynamicCode", "AllowThreadOptOut",
                    "AllowRemoteDowngrade", "AuditProhibitDynamicCode"],
    "ControlFlowGuard": ["EnableControlFlowGuard", "EnableExportSuppression",
                         "StrictMode", "EnableXfg", "EnableXfgAuditMode"],
    "Signature": ["MicrosoftSignedOnly", "StoreSignedOnly", "MitigationOptIn"],
    "ImageLoad": ["NoRemoteImages", "NoLowLabelImages", "PreferSystem32Images"],
    "ExtensionPointDisable": ["DisableExtensionPoints"],
    "ChildProcess": ["NoChildProcessCreation", "AuditNoChildProcessCreation",
                     "AllowSecureProcessCreation"],
    "UserShadowStack": ["EnableUserShadowStack", "AuditUserShadowStack",
                        "SetContextIpValidation", "AuditSetContextIpValidation",
                        "EnableUserShadowStackStrictMode", "BlockNonCetBinaries",
                        "BlockNonCetBinariesNonEhcont", "AuditBlockNonCetBinaries",
                        "CetDynamicApisOutOfProcOnly", "SetContextIpValidationRelaxedMode"],
}

def decode(name, flags):
    names = BITS.get(name, [])
    hit = [n for i, n in enumerate(names) if flags & (1 << i)]
    return ", ".join(hit) if hit else "none"

def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else None
    hp = k32.GetCurrentProcess() if pid is None else \
         k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hp:
        print(f"[!] OpenProcess 失败: {ctypes.get_last_error()}"); return 1

    for idx, name in enumerate(POLICIES):
        flags = wintypes.DWORD(0)
        ok = k32.GetProcessMitigationPolicy(idx, ctypes.byref(flags), 4)
        if not ok:
            err = ctypes.get_last_error()
            print(f"[{idx:2d}] {name:<22} ERR={err}")
            continue
        print(f"[{idx:2d}] {name:<22} 0x{flags.value:08x}  {decode(name, flags.value)}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 只读 DynamicCode 就下结论 | 真正拦住原语的是 CIG/CFG/CET 里的另一项 | 按 0–18 全量读一遍，再对每项做探针 |
| `ERROR_INVALID_PARAMETER` | 策略号越界或结构长度不是 4 | 先读 0 号 DEP，确认调用形态正确再扩展 |
| 用 `SetProcessMitigationPolicy` 关 ASLR | 文档明确应用后不可放宽 | 改为创建参数；运行期调用只会失败 |
| 关掉 CFG 的 `EnableControlFlowGuard` | 该位文档标注不可通过 Set 修改 | 只能从创建参数或载荷自身 CFG 兼容性入手 |
| 认为 `StrictMode` 可关 | 一旦打开不可关闭 | 用 `GetProcessMitigationPolicy` 读回，确认只能是 0→1 |
| 降级后以为无痕 | 事件 1/2 的成对关系会留下断层 | 抓 Security-Mitigations 事件按时间排序对拍 |
| 读到的位全 0 但执行失败 | 查询被 hook，或拦截在策略之外 | 三步行为探针 + 事件交叉验证 |

## 进阶方向

- **线程级豁免**：进程位允许时如何在单线程上继续 JIT，见 [pwn-acg-exemption.md](pwn-acg-exemption.md)。
- **CFG/XFG 的调用目标校验**：策略位之外的校验逻辑与绕过成本，见 [pwn-windows-cfg-bypass.md](pwn-windows-cfg-bypass.md)。
- **CET 与影子栈**：策略位读到 15 号之后，返回地址约束怎么处理，见 [pwn-cet-shadow-stack.md](pwn-cet-shadow-stack.md)。
- **ETW-TI 的事件字段**：降级之后仍会被记录的那一层，见 [pwn-etw-ti-fields.md](pwn-etw-ti-fields.md)。
- **无文件执行模型**：不落映像也不落 RWX 的执行方式，见 [pwn-instrumentation-callback.md](pwn-instrumentation-callback.md) 与 [pwn-apc-variants.md](pwn-apc-variants.md)。
- **策略快照的自动化**：把 19 项读数、探针结果、事件流合并成一份时间线，作为每道题的固定开场动作。

## 参考来源

- [GetProcessMitigationPolicy（读取原语与句柄权限）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy)（访问于 2026-12-14）
- [SetProcessMitigationPolicy（修改方向与 ASLR 不可放宽）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)（访问于 2026-12-14）
- [PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY（CFG 位与不可修改说明）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_control_flow_guard_policy)（访问于 2026-12-14）
- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY（AllowRemoteDowngrade 语义）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)（访问于 2026-12-14）
- [PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY（两个 relaxed 开关）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_user_shadow_stack_policy)（访问于 2026-12-14）
- [Microsoft-Windows-Security-Mitigations 事件清单（1/2 等的审计与拦截配对）](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Security-Mitigations.tsv)（访问于 2026-12-14）
- [Microsoft-Windows-Threat-Intelligence 事件清单（策略之外的另一层记录）](https://github.com/jdu2600/Windows10EtwEvents/blob/main/manifest/Microsoft-Windows-Threat-Intelligence.tsv)（访问于 2026-12-14）
- [Praetorian：ETW-TI 与硬件断点（策略外拦截的实例）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
