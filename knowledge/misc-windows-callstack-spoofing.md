---
title: "CTF Misc - 调用栈伪造与调用源隐藏"
categories: ["misc"]
topics:
  - "x64 栈回溯与 unwind 数据"
  - "伪造返回地址与栈参数"
  - "SilentMoonwalk gadget 组合"
  - "CET shadow stack 限制"
  - "ETW-TI 调用栈检测"
  - "Sysmon CallTrace 字段"
signals:
  - "Sysmon 10 的 CallTrace 出现 UNKNOWN 或 0x0 帧"
  - "CallTrace 只有一到两帧且全部落在 ntdll"
  - "线程起始地址位于 MEM_PRIVATE 可执行页而非已加载模块"
  - "Get-ProcessMitigation 输出中 UserShadowStack 为 OFF"
  - "ETW-TI 事件 CallStack 字段深度小于 3"
  - "栈上返回地址落在模块内 add rsp, X 与 ret 之间的片段"
  - "调试器 kb 输出的帧数与 TEB 栈范围推算不符"
load_when: "看到调用栈深度异常、返回地址不在模块内，或需要先判断目标进程是否启用 CET 再决定伪造栈帧是否值得时加载"
---

# CTF Misc - 调用栈伪造与调用源隐藏

> **适用版本**：Windows 10 1809–22H2（17763–19045）、Windows 11 21H2–24H2（22000–26100）、Windows Server 2019/2022/2025；x64 为主，ARM64 单独标注差异
> **最后更新**：2026-12-13
> **覆盖**：unwind 数据来源与可伪造性、伪造帧三要素与不变量、SilentMoonwalk 类 JOP 组合的约束、CET/CFG 与 24H2 栈硬化的真实边界、ETW-TI 与 Sysmon 的调用栈检测面
> **参考**：Microsoft Learn「Exception handling (x64)」「PE Format」、SilentMoonwalk、Sysmon 文档、Elastic Security Labs 的 ETW-TI 与 sleeping beacon 研究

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

调用栈伪造不是"把返回地址改掉"这么一件事，它要同时骗过三套消费者：用户态 `RtlVirtualUnwind` 驱动的回溯、内核 `EtwpStackTrace` 采集的栈事件、以及 EDR 内存扫描器对"栈上地址是否可归属模块"的判定。先按观察点分层，再决定要不要动手。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| Sysmon 10 事件 `CallTrace` 含 `UNKNOWN` 或 `0x0` | 某帧的 PC 不在任何已加载模块的 `.pdata` 区间 | dump 该地址前后 0x40 字节，看是否为栈上的假帧 |
| `CallTrace` 深度只有 1–2 帧 | 正常跨进程 API 至少 ntdll+kernelbase+调用方三层 | 判断是否只伪造了单帧、后续帧链被截断 |
| 线程 `StartAddress` 在 `MEM_PRIVATE` 页 | 线程不是由 `RtlUserThreadStart` 进入 | 取该页首字节，看是否为 `mov rcx,...` 开头的壳 |
| `CallTrace` 中返回地址都落在同一模块 | 真实的跨模块调用必然跨模块 | 检查该模块是否被当作 gadget 供货商 |
| `kb` 输出的栈帧大小不连续 | unwind code 推出的 `rsp` 增量与前一帧参数槽矛盾 | 用 `!teb` 的 StackBase 校验帧链是否越界 |
| ETW-TI 事件 `CallStack` 深度 < 3 | 内核侧采集栈时解卷提前终止 | 对齐同一时间窗的 Sysmon 10 |
| `Get-ProcessMitigation` 显示 `UserShadowStack: ON` | 目标启用 CET，`ret` 会比对影子栈 | 放弃伪造本进程栈，转向跨进程改上下文 |
| 栈上连续 8 字节指向模块内 `add rsp, 0x??` 处 | JOP gadget 而非函数入口 | 反汇编该地址，确认是否为 `ret` 结尾 |
| `RtlCaptureStackBackTrace` 帧数比调试器少 | 合成栈未覆盖全部帧，或跳过帧参数被滥用 | 用 `FramesToSkip=0` 重新采样对比 |
| 进程无 EDR 模块但 `CallTrace` 出现 EDR 模块名 | 栈内容被手工写入 | 交叉验证该模块是否真在 `EnumProcessModules` 里 |

判据的可靠度是有顺序的：**"返回地址不属任何模块"**最硬，**"深度不足"**次之，**"帧大小不连续"**最软（编译器优化与尾调用也会造成类似形态）。遇到软判据命中时，必须补一次原始栈 dump。

三类消费者里，用户态回溯最容易被骗，因为 `RtlVirtualUnwind` 只读两样东西：PC 落在哪个 `RUNTIME_FUNCTION` 区间，以及该函数的 `UNWIND_INFO`。栈上其它内容它一律不看，也不校验这个返回地址是否真的被 `call` 压入过。

## 核心知识点

### 1. `.pdata`、`RUNTIME_FUNCTION` 与 `UNWIND_INFO` 的实际布局

x64 PE 的异常目录是数据目录第 3 项（`IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3`），指向 `.pdata`。内容是 `RUNTIME_FUNCTION` 数组，每项 12 字节：`BeginAddress`(4)、`EndAddress`(4)、`UnwindInfoAddress`(4)，全部是 RVA，按 `BeginAddress` 升序排列，查找走 `RtlLookupFunctionEntry` 的二分。

`UNWIND_INFO` 头部 4 字节：`Version:3`、`Flags:5`、`SizeOfProlog`、`CountOfCodes`、`FrameRegister:4`、`FrameOffset:4`。`Flags` 的位含义是 `UNW_FLAG_EHANDLER = 0x1`、`UNW_FLAG_UHANDLER = 0x2`、`UNW_FLAG_CHAININFO = 0x4`。紧随其后是 `UNWIND_CODE` 数组，每项 2 字节：低 8 位是 prolog 偏移，高 4 位是操作码，低 4 位是操作信息。操作码取值里最常被伪造逻辑利用的是 `UWOP_PUSH_NONVOL = 0`、`UWOP_ALLOC_LARGE = 1`、`UWOP_ALLOC_SMALL = 2`、`UWOP_SET_FPREG = 3`、`UWOP_SAVE_NONVOL = 4`、`UWOP_SAVE_XMM128 = 8`、`UWOP_PUSH_MACHFRAME = 10`。

`UWOP_PUSH_MACHFRAME` 是异常分发时硬件压栈的机器帧，伪造遇到它时解卷结果会一次性推进 5 个槽（`rip`、`cs`、`eflags`、`rsp`、`ss`），帧大小会突然跳到 0x28 以上——这是"帧大小不连续"判据的来源。

伪造得以成立，是因为 unwind 的输入只有"当前 PC + 当前 RSP + 栈内存"，输出只有"上一帧 PC + 上一帧 RSP"。没有任何一环去核对 `[rsp]` 处的值是否由 `call` 指令写入，也没有对照影子栈（除非 CET 开启）。

### 2. 伪造帧三要素：返回地址、栈参数、栈大小

返回地址必须落在某个 `RUNTIME_FUNCTION` 的 `[BeginAddress, EndAddress)` 内，最优是 `BeginAddress` 本身（偏移 0）。原因是 `RtlVirtualUnwind` 在区间内按 prolog 偏移决定"这个 PC 处在 prolog 的哪一步"，偏移落在函数中段时要求栈布局与 prolog 已完成状态一致，稍有偏差就会推出错误的 `rsp`。若 PC 完全不在任何区间，`RtlVirtualUnwind` 返回 NULL，调用方按 leaf 函数处理，只做 `rsp += 8`，帧链立刻断裂。

栈参数方面，x64 ABI 要求调用者在 `[rsp+0x00]` 留出 32 字节 shadow space，第 5 个及以后的参数从 `[rsp+0x28]` 开始，且 `call` 发生时 `rsp % 16 == 8`（进入函数体后 `rsp % 16 == 0`）。伪造时若目标函数在 prolog 里做了 `sub rsp, 0x28` 之外的分配，栈上的参数槽位置会随之偏移，容易与真实调用形态对不上。

栈大小是常被忽略的一条：伪造出来的 `EstablisherFrame` 必须落在 TEB 的 `StackLimit` 与 `StackBase` 之间，并且 8 字节对齐。越界时内核在异常分发阶段直接以 `STATUS_STACK_OVERFLOW`（0xC00000FD）终止进程，而不是抛一个可捕获的异常。

| 要素 | 硬约束 | 破坏后的典型现象 |
| --- | --- | --- |
| 返回地址 | 落在 `.pdata` 覆盖区间，优选偏移 0 | 帧链只剩 1 帧，`CallTrace` 出现 `UNKNOWN` |
| 栈参数 | 32 字节 shadow space + 16 字节调用对齐 | 参数被目标函数读成垃圾，行为异常但栈看着正常 |
| 栈大小 | 在 `[StackLimit, StackBase]` 内且 8 对齐 | 进程直接 0xC00000FD 退出，无 dump 可分析 |
| 槽位时序 | 写栈必须在目标线程挂起或已离开该栈时 | 目标线程踩到半成品帧，随机崩在 `ret` |

### 3. SilentMoonwalk 一类的 JOP 组合

公开实现（SilentMoonwalk）把伪造拆成三段：第一段是一个 `call` 型 gadget，作用是把"下一个地址"压栈并转移控制；第二段是 `jmp qword ptr [rbx]` 型或 `add rsp, 8; ret` 型 gadget，用来消耗/替换栈上的槽；第三段是目标函数本身。串联后栈上留下的是精心排布的返回地址序列，而不是一条真实的调用链。

它最常借用的两个"合法锚点"是 `kernel32!BaseThreadInitThunk` 与 `ntdll!RtlUserThreadStart`。原因很直接：任何由系统正常创建的线程，其 0 号/1 号帧天然就是这两个函数，检测方看到它们不会报警。把伪造链的末端接到这两个函数上，等于借用"线程起点即合法"的启发式。

两种模式要分清：**全合成**模式从零布置整条链，风险是深度固定、参数槽不自然；**Legit 搬运**模式先真实调用一次目标 API，在其内部取回真实栈，再把这段真实栈复制进伪造栈并改写最上面一帧。后者的 `CallTrace` 与真实调用几乎无差异，代价是必须在调用发生前完成搬运，时序窗口很窄。

CFG 与这条路径的关系常被误解：CFG 只约束间接 `call`/`jmp` 的目标是否在有效目标表内，`ret` 不在其管辖范围，所以伪造返回地址不受 CFG 影响。真正会拦住它的是 CET 影子栈。

### 4. 合成栈与真实栈的可检测差异

真实调用链有几个稳定特征：跨模块（`kernel32`→`kernelbase`→`ntdll`→EDR 模块）、深度随 API 复杂度变化、参数槽里能读出可解释的值（例如 `NtWriteVirtualMemory` 的 5 个参数恰好是句柄、基址、缓冲、长度、返回值指针）、以及返回地址的偏移量通常不会齐刷刷落在函数首字节。

合成栈最容易暴露的是"参数不像参数"：`NtProtectVirtualMemory` 的第二个参数应当是 8 字节对齐的指针、第三个参数是长度、第四个是 `PAGE_*` 常量，如果栈上对应槽位是 `0x0000000000000001` 这类无意义值，人工看一眼就能否掉。

另一个差异是**返回值槽**。真实调用在 `ret` 之后会把 `eax` 写回，而伪造链的调用方往往没有真实的"调用后指令"，于是 `CallTrace` 里最上面一帧的返回地址指向的指令附近找不到对 `eax` 的使用。这条判据需要反汇编上下文，成本较高，通常在 CTF 里由出题人直接给出可疑地址让人判断。

深度差异也值得记：`RtlCaptureStackBackTrace` 默认最多 62 帧（`USHORT` 上限 0xFFFF 但受栈大小限制），而 Sysmon 的 `CallTrace` 字段在实现上截断到 16 帧并用 `|` 分隔。也就是说，"深度只有 2"既可能是伪造，也可能是采集侧截断——必须看同一事件的其它字段交叉验证。

### 5. CET、CFG 与 Windows 11 24H2 的实际边界

CFG 自 Windows 10 起对系统二进制默认开启，编译开关是 `/guard:cf`，PE 上体现为 `IMAGE_DLLCHARACTERISTICS_GUARD_CF`（0x4000）。它校验的是间接转移目标，对 `ret` 无效——所以对"改返回地址"这条路，CFG 从来不是障碍。真正被 CFG 卡住的是载荷入口那段：从伪造栈 `ret` 进 payload 之后，payload 里任何 `call [rax]` 都会过一遍 CFG 校验，落点不在有效目标表就直接 `0xC0000409` 快速失败。

CET 影子栈是另一回事。Windows 10 20H1 起提供 Hardware-enforced Stack Protection，进程需要在 PE 上带 `CETCOMPAT` 兼容标记才会启用；`Get-ProcessMitigation -Name <exe>` 里的 `UserShadowStack` 一行能直接看到 `ON/OFF`，`Set-ProcessMitigation` 可以按镜像名开关。启用后每次 `ret` 都与影子栈顶比对，不匹配触发 `#CP`，通常转成 fail-fast。此时**本进程内**的伪造帧链彻底失效，因为影子栈不受普通写内存影响。

但影子栈保护的是"本线程的 `ret`"。跨进程 `SetThreadContext` 改写 `Rip`/`Rsp` 不经过 `ret`，不会触发 `#CP`；代价是载荷一旦执行 `ret` 返回，仍要与目标线程的影子栈对上，否则崩在返回点。所以跨进程场景的正确做法是把载荷写成不再返回（直接 `ExitThread` 或长循环），而不是 `ret` 回伪造帧。

Windows 11 24H2 的变化是 OS 自带二进制默认启用影子栈（可 opt-out），第三方程序仍取决于是否用 CETCOMPAT 链接。对攻击方的影响是分层的：**伪造本进程栈**在 24H2 上成功率明显下降；**跨进程改上下文 + 不返回载荷**仍可用；**只伪造一帧且帧落在 `RtlUserThreadStart`** 在有影子栈的进程上会直接 #CP。

| 机制 | 约束对象 | 对伪造栈帧的影响 | 当前状态 |
| --- | --- | --- | --- |
| CFG（0x4000） | 间接 call/jmp 目标 | 不影响 ret，但限制 payload 内部间接调用 | 可用，需避开间接调用 |
| CET 影子栈 | 本线程 ret | 本进程伪造链失效 | 开启即失效 |
| 24H2 默认策略 | OS 二进制影子栈 | 系统进程内伪造成功率下降 | 条件可用（第三方视 CETCOMPAT） |
| 内核栈校验 | 异常分发时 rsp 范围 | 越界即 0xC00000FD | 一直生效 |

### 6. 检测侧：Sysmon、ETW-TI 与内存扫描节律

Sysmon 事件 10（ProcessAccess）自 13.x 起带 `CallTrace` 字段，格式是 `模块!函数+偏移` 用 `|` 串接、最多 16 帧，取的是**发起 `OpenProcess` 那一侧**的栈。事件 8（CreateRemoteThread）则给出 `SourceImage`、`TargetImage`、`NewThreadId`、`StartAddress`、`StartModule`；`StartAddress` 落在私有页且 `StartModule` 为空是硬信号。

ETW-TI（`Microsoft-Windows-Threat-Intelligence`，GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）里与伪造栈相关的字段是事件自带的 `CallStack`，语义上由内核在系统调用入口采集，比用户态 `RtlCaptureStackBackTrace` 难骗：内核走的是 `EtwpStackTrace`，在用户栈上做同样的 unwind，但采样点在内核态、不受用户态 hook 影响。该 provider 只对满足签名与 PPL 条件的消费者开放，普通管理员 `logman` 订阅会拿到空流，这是排查"为什么没事件"的第一课。

`Microsoft-Windows-Kernel-Process`（GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`）的 `ThreadStart` 事件带 `StartAddr`，与 `ProcessStart` 的 `ImageName` 一联，就能判断"线程起点是否在映像的 `.text` 内"。这条比 Sysmon 8 更早，因为它在内核里发，不依赖用户态 hook 是否装上。

内存扫描的节律要写清：EDR 通常在 `NtProtectVirtualMemory` 返回后的毫秒级窗口内对新页做定向扫描（判 PE 头、判 shellcode、判熵），另有分钟级（常见 2–10 分钟）的周期性 sweep 扫描所有私有可执行页。伪造栈本身不在扫描范围内（栈不是可执行页），但栈上出现的地址会被当作线索去 dump 对应页——所以栈伪造只能隐藏"谁调用的"，藏不住"调用到了哪"。

## 攻击链与解题流程

### Step 1 建立版本与缓解基线

**目的**：先确认目标机的 build、CFG 与影子栈状态，决定伪造栈帧这条路线是否还值得投入。

**命令**：

```powershell
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) build=$($os.BuildNumber) ver=$($os.Version)"
$exe = "notepad.exe"
Get-ProcessMitigation -Name $exe |
  Select-String -Pattern 'CFG|UserShadowStack|StrictMode|BinarySignature'
# 若镜像名无策略，退化为系统级
Get-ProcessMitigation -System | Select-String -Pattern 'CFG|UserShadowStack'
```

**失败分支**：`Get-ProcessMitigation` 报 `The request is not supported`（Windows 10 1709 之前或无 ProcessMitigations 模块）时，改用 `bcdedit /enum {current}` 看 `nx` 与 `hypervisorlaunchtype`，并用注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel\MitigationOptions` 判断；若 `UserShadowStack` 为 `ON`，直接跳到"跨进程改上下文 + 不返回载荷"的分支，不要在进程内做链。

### Step 2 解析目标模块的异常目录，圈定可用返回地址

**目的**：把"能当合法返回地址"的集合从"模块内任意地址"缩小到"有 `RUNTIME_FUNCTION` 条目的函数首地址"，否则伪造帧在 unwind 时会被当 leaf 直接截断。

**命令**：

```powershell
$src = @'
import struct, sys
pe = open(sys.argv[1], "rb").read()
e = struct.unpack_from("<I", pe, 0x3C)[0]
opt = e + 24
magic = struct.unpack_from("<H", pe, opt)[0]
dd = opt + (112 if magic == 0x20B else 96)
rva, size = struct.unpack_from("<II", pe, dd + 12)
off = rva
n = size // 12
print("exception dir rva=0x%x entries=%d" % (rva, n))
for i in range(min(n, 5)):
    b, e2, u = struct.unpack_from("<III", pe, off + i * 12)
    print("  [%d] begin=0x%x end=0x%x unwind=0x%x" % (i, b, e2, u))
'@
$src | Set-Content -Encoding UTF8 .\pdata_scan.py
python .\pdata_scan.py C:\Windows\System32\ntdll.dll
```

**失败分支**：脚本报 `struct.error: unpack_from requires a buffer` 说明文件小于头部预期（读到的是 stub 或被截断）；`entries=0` 说明该 PE 没有 `.pdata`（32 位 WOW64 模块或手工构造的 shellcode），此时改用 `RtlLookupFunctionEntry` 在运行期动态探测，或放弃"函数首地址"策略、改走"已知导出函数 + 固定偏移"。

### Step 3 采样真实栈，量出可对照的基线

**目的**：记录同一 API 在无伪造时的真实栈形态（深度、模块序列、参数槽），后面所有"伪造像不像"的判断都以它为参照。

**命令**：

```powershell
$pidTarget = (Get-Process notepad).Id
procdump64.exe -accepteula -ma $pidTarget .\t.dmp
cdb -z .\t.dmp -c "~0kb; !teb; q" `
    -y "srv*C:\sym*https://msdl.microsoft.com/download/symbols"
```

**失败分支**：`procdump` 报 `Access is denied` 是目标受 PPL 保护或完整性级别更高，换 `-ma` 为 `-mp` 也无效，只能改用 ETW 侧采集；`cdb` 报 `Could not find the C:\sym\...` 是符号服务器不可达，加 `-y "cache*C:\sym"` 用本地缓存，退化为只看模块名与偏移（`kb` 仍可用，只是无行号）。

### Step 4 复现"帧链异常"的检测判据

**目的**：用公开工具独立验证可疑进程的线程栈，确认是否存在非模块返回地址或假栈。

**命令**：

```powershell
.\pe-sieve64.exe /pid $pidTarget /threads /shellc /dmode 3 /reports .\reps
Get-ChildItem .\reps\*.json | ForEach-Object {
  (Get-Content $_.FullName -Raw | ConvertFrom-Json).scans |
    Where-Object { $_.threads } |
    Select-Object -ExpandProperty threads
}
```

**失败分支**：`pe-sieve` 输出 `Failed to load the module` 是位数不匹配（32 位进程要用 `pe-sieve32.exe`）；`threads` 为空说明该版本只在 `/threads` 与 `/shellc` 同时给出时才采集线程信息，补 `/data 3` 重跑。

### Step 5 从检测侧复现完整链路

**目的**：确认 Sysmon 已经把调用栈写进日志，并能把事件 10 的 `CallTrace` 与事件 8 的 `StartAddress` 关联起来。

**命令**：

```powershell
sysmon64.exe -accepteula -i .\sysmon-stack.xml
Start-Sleep -Seconds 5
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=10} -MaxEvents 40 |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    [pscustomobject]@{
      Time  = $_.TimeCreated
      Src   = ($x.Event.EventData.Data | Where-Object Name -eq 'SourceImage').'#text'
      Tgt   = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetImage').'#text'
      Trace = ($x.Event.EventData.Data | Where-Object Name -eq 'CallTrace').'#text'
    }
  } | Where-Object { $_.Trace -match 'UNKNOWN|0x0' }
```

**失败分支**：`Get-WinEvent` 报 `No events were found` 说明 Sysmon 规则里没开 `ProcessAccess` 的 `CallTrace`（默认配置可能不含），检查 XML 的 `<ProcessAccess onmatch="include">` 段；若 `CallTrace` 字段整体缺失，是 Sysmon 版本低于 13，升级后重装配置。

## 常见变体与绕过

1. **单帧覆写** → 仅把某个 API 的返回地址改成另一模块的函数首地址 → 适用于只需隐藏"最后一跳"的场景，与全合成链的差异是深度不变、参数槽全真。
2. **全合成 JOP 链（SilentMoonwalk 式）** → 适用于需要完全虚构调用来源、且目标进程未开 CET → 差异是必须准备 gadget 表，链长与 gadget 可用性强相关。
3. **Legit 栈搬运** → 目标 API 调用频繁、时序可控时 → 把真实栈整体复制后改首帧，`CallTrace` 与真实调用几乎一致，代价是窗口窄。
4. **`NtContinue` / `RtlRestoreContext` 改上下文** → 不改栈，只改 `CONTEXT` 的 `Rip`/`Rsp` → 与栈伪造的差异是根本不产生"返回"这个动作，CET 下更安全，但 `NtContinue` 本身是 ETW-TI 关注点。
5. **APC 投递时预置栈** → 目标线程 alertable 时 → 在 APC 例程地址上布置 `RtlUserThreadStart` 形态的帧，差异是帧必须在 APC 触发前写好。
6. **线程池回调伪造** → 载荷走 `TpAllocWork`/`TpPostWork` → 栈顶天然是 `ntdll!TppWorkerThread`，只需伪造其下两帧，成本低于全合成。
7. **跨进程 `SetThreadContext` 造起始帧** → 拥有 `THREAD_SET_CONTEXT` 时 → 直接把 `Rip` 设为 `RtlUserThreadStart`、`Rcx` 设为载荷，`CallTrace` 从线程起点看完全正常。
8. **自注册 unwind 信息（`RtlAddFunctionTable`）** → 载荷在私有页、但希望 `RtlVirtualUnwind` 能解卷 → 差异是把自己的 JIT 代码登记成合法函数，帧链不再断在私有页。
9. **ARM64 的 packed unwind** → ARM64 Windows 上 `.pdata` 是 `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`，低 2 位标记 packed/ 分片形式，指令按 4 字节对齐 → 伪造约束与 x64 不同，`x29`/`x30` 帧链语义也变了。
10. **WOW64 下的 32 位回溯** → 32 位进程由 `RtlVirtualUnwind` 的 32 位实现处理，`.pdata` 结构为 `RUNTIME_FUNCTION` 的 x86 变体，帧链靠 `ebp` → 差异是老式 `push ebp; mov ebp, esp` 覆盖即可，但现代编译默认省略帧指针。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| SilentMoonwalk | 合成栈与合法返回地址链的参考实现 | 需自备 gadget 表，输出调用链描述而非成品 |
| pe-sieve | 扫描进程内注入、线程栈与私有可执行页 | `/pid`、`/threads`、`/shellc`、`/dmode 3` |
| hollows_hunter | 全机扫描注入痕迹，含线程起点异常 | 无参全量，`/min` 控制最小可疑度 |
| System Informer | 图形化看线程栈与模块归属 | Threads 面板的 Stack 页、Modules 页的基址 |
| WinDbg / cdb | 离线栈解卷与 `!teb` 校验 | `kb`、`!teb`、`.exr`、`-y` 符号路径 |
| Sysmon | 采集 8/10/25 与 `CallTrace` | 事件 10 的 `CallTrace`、事件 8 的 `StartModule` |
| ETW-TI 消费者（PPL 签名） | 读内核侧 `CallStack` | provider GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}` |
| logman | 建立 ETW 会话抓 Kernel-Process | `logman start kp -p Microsoft-Windows-Kernel-Process` |
| hunt-sleeping-beacons | 周期采样线程等待原因与栈 | 采样间隔、进程白名单、最小栈深度 |
| Get-InjectedThread（PowerShell） | 快速判断线程起点是否在模块内 | 需管理员，按 `StartAddress` 与模块区间比对 |
| dumpbin / llvm-readobj | 静态查看 `.pdata` 与 unwind 信息 | `dumpbin /headers`、`llvm-readobj --unwind` |

可复制脚本：把候选返回地址列表与某个模块的 `.pdata` 做交叉校验。输入是一个 PE 路径与一个每行一个十六进制 RVA 的文本文件，输出每条地址是否落在可解卷的函数区间内、命中的是哪个函数起点。

```python
#!/usr/bin/env python3
# pdata_check.py <pe_path> <candidate_rva_file>
# 输出: 每条候选 RVA 是否在 RUNTIME_FUNCTION 区间内, 以及区间起点
import struct
import sys

def load(path):
    pe = open(path, "rb").read()
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    opt = e + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    rva, size = struct.unpack_from("<II", pe, dd + 12)
    ents = []
    for i in range(size // 12):
        b, e2, u = struct.unpack_from("<III", pe, rva + i * 12)
        if b:
            ents.append((b, e2, u))
    ents.sort()
    return pe, ents

def main():
    if len(sys.argv) != 3:
        print("usage: pdata_check.py <pe> <rva_list>")
        return 2
    pe, ents = load(sys.argv[1])
    hit = 0
    for line in open(sys.argv[2]):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rva = int(line, 16)
        lo, hi = 0, len(ents) - 1
        found = None
        while lo <= hi:
            mid = (lo + hi) // 2
            b, e2, u = ents[mid]
            if rva < b:
                hi = mid - 1
            elif rva >= e2:
                lo = mid + 1
            else:
                found = ents[mid]
                break
        if found:
            hit += 1
            print("0x%08x ok  begin=0x%08x end=0x%08x unwind=0x%08x"
                  % (rva, found[0], found[1], found[2]))
        else:
            print("0x%08x MISS (leaf 或非代码段)" % rva)
    print("hit %d / total lines %d" % (hit, len(ents)))

if __name__ == "__main__":
    sys.exit(main())
```

I/O 说明：第一个参数是目标 PE（建议直接从 `C:\Windows\System32\ntdll.dll` 复制一份再跑，避免占用系统文件），第二个参数是候选 RVA 文本，十六进制不带 `0x` 也可。脚本只读不写，不修改被测文件。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把模块内任意地址当返回地址 | `CallTrace` 出现 `UNKNOWN`，深度骤降 | `python pdata_check.py ntdll.dll cand.txt` 看是否 MISS |
| 忽略 shadow space | 参数槽读出垃圾，目标函数行为异常 | 在 `kb` 里看 `rsp+0x28` 处是否有第 5 参数 |
| 伪造帧栈大小越界 | 进程直接 0xC00000FD，无 dump | `!teb` 比对 `StackLimit`/`StackBase` |
| 忘记 16 字节对齐 | `movaps` 类指令在伪造返回点崩 | 反汇编返回地址，确认有无对齐敏感指令 |
| 在 CET 开启进程内伪造 | 立即 fail-fast，事件里只有 `#CP` | `Get-ProcessMitigation -Name x.exe` 看 `UserShadowStack` |
| 认为 CFG 会拦 `ret` | 预期失败但实际执行成功 | 对照 `IMAGE_DLLCHARACTERISTICS_GUARD_CF` 与间接调用点 |
| 用 Sysmon 8 判断线程合法性 | `StartModule` 为空就下结论 | 与 `Microsoft-Windows-Kernel-Process` 的 `ThreadStart` 对照 |
| 只看用户态 `CallTrace` | 与内核侧事件矛盾，误判 | 同一时间窗对齐 ETW-TI 的 `CallStack` |

## 进阶方向

- 深挖 unwind 的边界语义：读 Microsoft Learn 的 x64 异常处理长文与 LLVM 的 Win64 unwind 实现，重点看 `UNW_FLAG_CHAININFO` 与分片函数表，这两块在真实二进制里经常被伪造者误用。
- 研究内核侧栈采集：`EtwpStackTrace`/`RtlWalkFrameChain` 与用户态 `RtlVirtualUnwind` 的差异点，决定了"能骗用户态但骗不了 TI"的边界在哪。
- ARM64 与 CET 下的帧模型：`x29`/`x30` 链、PAC 与影子栈的组合，是 2024 年之后新载荷必须正面处理的问题。
- 反向读检测实现：把 `hunt-sleeping-beacons` 与 `pe-sieve` 的线程扫描逻辑读完，能直接推出哪些伪造形态会被稳定识别。

## 参考来源

- [Exception handling (x64) - Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) （访问于 2026-12-13）
- [PE Format - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [CaptureStackBackTrace function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-capturestackbacktrace) （访问于 2026-12-13）
- [CONTEXT structure - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context) （访问于 2026-12-13）
- [Get-ProcessMitigation - Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/processmitigations/get-processmitigation) （访问于 2026-12-13）
- [Sysmon - Sysinternals - Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [SilentMoonwalk - GitHub](https://github.com/klezvirus/SilentMoonwalk) （访问于 2026-12-13）
- [hunt-sleeping-beacons - GitHub](https://github.com/elastic/hunt-sleeping-beacons) （访问于 2026-12-13）
- [Process Injection, T1055 - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-13）
