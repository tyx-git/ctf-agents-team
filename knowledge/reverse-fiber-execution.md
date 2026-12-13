---
title: "CTF Reverse - Fiber 纤程本地执行转移"
categories: ["reverse"]
topics:
  - "ConvertThreadToFiber/CreateFiber/SwitchToFiber 三件套"
  - "同一线程内的执行转移与栈切换"
  - "纤程栈、TLS 与 FLS 的约束"
  - "与回调式执行（EnumFonts）的对比"
  - "ETW 线程事件缺口与检测面"
signals:
  - "样本导入 ConvertThreadToFiber、CreateFiber、SwitchToFiber 或 IsThreadAFiber"
  - "导入表中同时出现 VirtualAlloc/VirtualProtect 与纤程三件套"
  - "CreateRemoteThread 的起始地址是一小段 stub，而不是载荷主体"
  - "目标线程数不增加，但线程的栈基址在运行中发生变化"
  - "内存里出现一块不带线程栈标记的私有可执行内存"
  - "ETW 的 Kernel-Process 提供者没有任何线程创建事件，进程却开始执行新代码"
  - "调试器里 k 栈回溯只看到载荷帧，下面没有宿主调用链"
  - "样本在自身主线程上先转换再切换，用于重置栈或隐藏返回地址"
load_when: "遇到导入纤程 API 的样本、需要解释“没有新建线程却执行了新代码”的现场、分析栈回溯断裂或线程栈基址变化的异常，以及要把纤程执行与 APC、回调注入、线程劫持区分开时加载本文。"
---

# CTF Reverse - Fiber 纤程本地执行转移

> **适用版本**：Windows 10 22H2 (19045)、Windows 11 23H2 (22631) 与 24H2 (26100)、Server 2019/2022；纤程 API 自 Windows NT 起存在，行为在 64 位构建上稳定
> **最后更新**：2026-12-14
> **覆盖**：纤程 API 的语义、同一线程内的执行转移、远程注入中 stub 的构造要点、栈与 TLS/FLS 约束、与回调式执行的差异、检测与取证；不覆盖 APC 排队机制本身的细节
> **参考**：Microsoft Learn《Fibers》《Using Fibers》《ConvertThreadToFiber》《CreateFiber》《SwitchToFiber》、MITRE ATT&CK T1055
> **边界**：APC 与线程池调度的完整家族见 `knowledge/reverse-apc-ex2-scheduling.md`；现代注入原语的横向对比与选型见 `knowledge/misc-windows-process-injection-modern.md`；本文只讲“把执行流在一次线程内搬走”的纤程路线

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

纤程的识别价值在于“执行流换了地方，但线程没换”。只看线程数会得出“没有注入”的结论，必须从导入、栈状态和遥测缺口三方面交叉验证。

- **导入表出现 `ConvertThreadToFiber`/`CreateFiber`/`SwitchToFiber` 任意组合** → 直接指向纤程路线；单独出现 `IsThreadAFiber` 往往是检测或反调试用途 → `dumpbin /imports sample.exe | Select-String -Pattern 'Fiber'`。
- **`CreateRemoteThread` 的起始地址落在一小段代码上而非载荷本体** → 该 stub 很可能在做转换与切换，载荷随后以纤程身份运行 → 在调试器里对起始地址下断，单步看它调用了什么。
- **目标进程线程数不变，却出现了新的可执行页被运行** → 纤程、APC、回调三条路线的共同特征，需要用栈信息进一步区分 → 用工具节的脚本列出所有线程的栈基址，观察是否发生切换。
- **某线程的栈基址/栈顶在运行中被改写** → `SwitchToFiber` 会替换线程的栈边界，这是区别于回调注入的硬指标 → `!teb` 前后对比 `StackBase`/`StackLimit`。
- **内存中存在一块私有的、不带线程栈标记的可执行内存** → 纤程栈由 `CreateFiber` 单独分配，与线程栈不是同一类区域 → `!vad` 看区域标记，或用 `VirtualQueryEx` 输出 `Type/Protect`。
- **ETW 的 `Microsoft-Windows-Kernel-Process` 没有任何线程创建事件，进程却执行了新代码** → 纤程不产生线程事件，这是设计上的遥测缺口 → `wpr` 抓该提供者并与进程行为时间线对齐。
- **Sysmon 中既没有 8（CreateRemoteThread）也没有 10（ProcessAccess）** → 若注入发生在进程自身（自转换）或通过更早的许可获得，这两类事件都可能缺席 → 结合内存扫描与镜像一致性判断。
- **栈回溯在载荷入口处断开，下面没有宿主调用链** → 纤程切换后原栈被换走，unwinder 找不到上一帧；这既是隐蔽性也是破绽（调用链异常短） → `k` 与线程栈范围一起看。
- **样本在自身主线程上先 `ConvertThreadToFiber` 再 `CreateFiber` 切换** → 典型的本地执行转移，动机通常是重置栈、隐藏早期返回地址或绕过用户态 hook → 观察样本是否在启动早期就做这一步。
- **调试器附加后行为改变、或 `IsThreadAFiber` 结果被用于分支** → 样本用纤程状态做环境判定，静态分析时应把该分支两侧都还原 → 交叉引用 `IsThreadAFiber` 的调用点。

## 核心知识点

### 纤程不是线程：调度权在应用手里

线程由内核调度，纤程由应用显式调度。这个差别决定了它在攻防两侧的用途：

- 纤程是**协作式**的：只有调用 `SwitchToFiber` 才会切换，不会被打断，也不参与优先级与时间片。因此纤程内的代码不会被内核在任意点抢占——这让时序敏感的逻辑更可控，也让调试更难（断点触发时机不受调度影响）。
- 纤程**依附于线程**：由 `SwitchToFiber` 在当前线程上运行，不产生新的内核调度实体。线程数、线程创建事件、线程句柄都不会变化。
- 每个纤程有自己的栈，切换时线程的栈边界随之改变；同一个线程在不同时刻可以跑在不同纤程上，也可以在一个线程上建多个纤程来回切。
- 纤程数据（`FiberData`）与纤程局部存储（FLS）随纤程走，而 TLS 随线程走——这是后文所有坑的根源。

在 CTF 语境里，最重要的一句是：**“执行了新代码”和“创建了新线程”是两件可以解耦的事**。纤程把两者拆开，于是“线程数没变”不再能证明“没有注入”。

### 转换、创建、切换：三个 API 的分工

三个 API 的名字容易混，作用完全不同：

- `ConvertThreadToFiber(lpParameter)`：把**当前线程**变成纤程，返回纤程地址；`lpParameter` 成为纤程数据，之后可用 `GetFiberData` 取回。已经是纤程的线程再调用会失败（`ERROR_ALREADY_FIBER`）。
- `CreateFiber(dwStackSize, lpStartAddress, lpParameter)`：**只创建**纤程对象与其栈，不执行任何代码，返回纤程地址。`dwStackSize` 为 0 时用默认大小。
- `SwitchToFiber(lpFiber)`：切换到目标纤程，目标从上次让出的位置继续（首次则是从 `lpStartAddress` 开始）。调用者本身必须是纤程，否则行为未定义。
- 配套的 `ConvertFiberToThread()` 把当前纤程还原成线程；`IsThreadAFiber()` 判断当前线程是否已是纤程。

两个必须记住的副作用：

1. **`SwitchToFiber` 不返回，直到有人切回来**。所以“切过去执行载荷再切回来继续宿主逻辑”是可行的，但载荷必须有机会执行到切回的那条指令。
2. **纤程入口函数返回会结束承载它的线程**，与线程入口返回的效果一致。因此注入 stub 不能简单 `ret`，而要在载荷结束时切回原纤程；否则宿主线程直接消失，进程状态崩坏。

访问权限上，这套 API 都是用户态导出（kernel32 转发到 ntdll 的 `Rtl*` 实现），不涉及跨进程操作——这也是它“看起来无害”的原因：单看 API 调用，它在做的是本进程内的线程管理。

### 远程场景：stub 必须在目标线程里执行

纤程 API 只能作用于**调用它的那个线程**，没有“在别的线程上建纤程”的接口。想在目标进程里用纤程执行载荷，必须先让一段代码在目标线程上跑起来，再由这段 stub 完成转换与切换：

1. 在目标进程分配内存，写入载荷（位置无关或自行修复重定位）。
2. 再分配一小段 stub，内容大致是：取载荷地址 → `ConvertThreadToFiber(NULL)` → `CreateFiber(0, payload, NULL)` → `SwitchToFiber(fiber)`。
3. 让 stub 在目标线程上执行。两条常见路径：
   - 新线程：`CreateRemoteThread(stub)`。简单，但会产生线程创建事件，等于放弃纤程最大的优势。
   - 现有线程：通过 APC、回调或线程劫持让 stub 在既有线程上运行。这样线程数不变，遥测上只剩 APC/上下文相关的痕迹。
4. 载荷执行完切回原纤程，stub 返回，宿主线程继续原来的工作。

两条路径的取舍很直接：**新线程路线只剩下“绕开线程起始地址检测”的价值**（起始地址是一小段 stub，不像直接指向载荷），而**现有线程路线才拿到“无线程事件”的收益**，代价是必须先有一个能在目标线程上触发执行的入口。

CTF 样本里还有一种纯本地的用法：样本启动后立刻把主线程转成纤程，再把载荷作为新纤程运行，目的是让原始调用栈整体消失。这类样本不需要任何跨进程权限，静态上看只是“用了纤程”，容易被判成正常代码。

### 纤程栈与 TLS/FLS：为什么载荷会踩到坑

纤程栈不是线程栈，围绕它的假设大多不成立：

- **栈大小与增长**：纤程栈由 `CreateFiber` 分配，大小固定，不会像线程栈那样自动增长（线程栈靠 guard page 扩展，纤程栈没有同样的保护）。载荷里深递归、大局部数组、`alloca` 都可能直接撞穿。
- **栈边界变化**：切换纤程会改写当前线程记录的栈基址/栈顶。任何依赖“栈范围在启动时确定”的代码都会失效，包括部分 CRT 的异常处理、栈溢出检测与安全 cookie 校验。
- **SEH 与栈回溯**：纤程栈上没有宿主的异常注册链，异常向上传播会落到宿主之外；而回溯工具看到的是纤程自己的栈，帧链往往在载荷入口处就断了。
- **TLS 是线程级的**：载荷若访问 `__declspec(thread)` 变量或 `TlsGetValue`，拿到的是**宿主线程**的 TLS，不是“它自己的”。多线程宿主里同一份载荷可能读到不同值，行为不稳定。
- **FLS 才是纤程级的**：`FlsAlloc`/`FlsSetValue` 才是随纤程走的那套；样本若用 FLS 保存状态，说明作者清楚这个区别，通常也意味着更复杂的多阶段逻辑。
- **浮点状态**：`ConvertThreadToFiberEx`/`CreateFiberEx` 带 `FIBER_FLAG_FLOAT_SWITCH` 时会保存/恢复浮点上下文，不带则切换时浮点寄存器状态可能串味——涉及 SIMD 的载荷在这里会算出错误结果。

一句话总结：纤程给了你一个干净的栈，但也剥夺了线程栈带来的一切便利。载荷越复杂，越容易在栈和 TLS 上翻车。

### 与回调式执行（EnumFonts 等）的分工

回调式执行（典型如 `EnumFonts`、`EnumWindows`、`EnumChildWindows` 这类枚举 API 的回调）和纤程解决的是同一个表面问题——“在既有线程上执行我的代码”，但机制与痕迹完全不同：

| 维度 | 回调式执行 | 纤程执行 |
| --- | --- | --- |
| 触发方式 | 调用枚举 API，由系统在枚举过程中回调 | 显式 `SwitchToFiber` |
| 执行次数 | 每次 API 调用通常回调一次，回调返回即结束 | 可反复切换，载荷可持续运行、可保存状态 |
| 栈的形态 | 复用当前线程栈，栈上有系统/GDI 帧作为“锚点” | 换到纤程栈，栈上只有自己的帧 |
| 返回值约束 | 回调必须按原型返回，返回后控制权回系统 | 载荷可自行决定何时切回 |
| 线程事件 | 无 | 无 |
| 主要痕迹 | 用户态栈上出现枚举 API 的调用链 | 栈基址变化、无宿主调用链、纤程数据非空 |

关键差别在**栈锚点**：回调式执行的载荷跑在真实线程栈上，回溯能看到 `EnumFonts` 之类的系统帧，检测方可以据此判断“这段代码是被枚举回调带起来的”；纤程切换后原栈被整体换走，回溯里连锚点都没有，看起来像是一个凭空出现的线程栈——这本身就是异常。

反过来，回调式执行更适合“一次性、短小”的载荷（回调返回就必须结束），纤程更适合“需要持续运行、需要保存状态、需要多次进出”的载荷。样本同时用两者时，通常是用回调做第一次落地，再用纤程把执行流搬到独立栈上长期运行。

### 时效性：当前版本窗口与失效分层

| 环节 | 版本窗口 | 当前状态 | 说明 |
| --- | --- | --- | --- |
| 纤程 API 本体 | Windows NT 起，Win10 22H2 / Win11 24H2 (26100) 均在 | 稳定可用 | 文档完整、导出稳定，不属于弃用接口 |
| 现有线程触发 stub（APC 路径） | Win10 1903+ 有专用排队标志 | 条件可用 | 需要能对目标线程排队；线程处于可中断等待时更可靠 |
| 纤程栈上的载荷运行 | 同上 | 条件可用 | 栈大小固定、无 guard 增长，复杂载荷易撞栈 |
| 无线程事件这一优势 | 同上 | 仍成立 | 纤程切换不产生线程创建/销毁事件，遥测缺口未被填补 |
| 用户态 hook 视角 | 同上 | 部分失效 | 主流 EDR 会检查线程栈一致性，栈基址突变是可观测信号 |

近 24 个月（2024–2026）没有出现“纤程被禁用”这类变化，API 与语义保持稳定；变化发生在检测侧：内存扫描与栈一致性校验的普及让“栈上没有宿主帧”从隐蔽变成可疑。因此写作时按三层分开：`原语仍成立`（三个 API 与语义不变）、`需要额外前置条件`（要先把 stub 送进目标线程、载荷要能承受固定栈与线程级 TLS）、`已被默认策略覆盖`（无线程事件不再是盲区，栈异常本身会被记录）。

## 攻击链与解题流程

### Step 1：确认纤程是否真的参与执行

**目的**：把“导入里有纤程 API”与“执行流真的走了纤程”区分开，避免把反调试或死代码当成注入链。

**命令**：

```powershell
dumpbin /imports sample.exe | Select-String -Pattern 'Fiber'
[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('sample.exe')) | Select-String -Pattern 'ConvertThreadToFiber|SwitchToFiber' -AllMatches
```

**失败分支**：导入存在但没有调用点，说明是编译进来的死代码或延迟导入；改用交叉引用找调用点，并检查 `IsThreadAFiber` 是否只用于分支判断。

### Step 2：定位 stub 与载荷的边界

**目的**：找出哪段代码负责转换/创建/切换，哪段是被执行的载荷，二者通常不在同一块内存。

**命令**：

```text
# IDA/Ghidra 中围绕 SwitchToFiber 的调用点回溯
1) 第一个参数（纤程地址）来自 CreateFiber 的返回值，还是来自全局变量/栈上的值
2) CreateFiber 的第二个参数即载荷入口，检查它是否落在刚分配的可执行页内
3) ConvertThreadToFiber 的返回值是否被保存（保存了才可能切回）
```

**失败分支**：若 `CreateFiber` 的入口参数指向模块自身的函数，说明纤程只用于内部逻辑（协程式实现），不是注入；此时应转而分析该函数的业务语义，而不是套用注入结论。

### Step 3：判断 stub 的送达方式

**目的**：确定是“新线程”还是“既有线程”，这决定了遥测上有哪些痕迹、以及复现时该准备什么。

**命令**：

```powershell
# 观察是否有线程创建事件（应为空才符合"既有线程"路线）
wpr -start Microsoft-Windows-Kernel-Process -filemode
# 复现新线程路线时对照
.\inject_demo.exe --pid <pid> --mode thread
```

**失败分支**：既没有线程事件也没有 APC 痕迹时，检查是否是样本自身（自注入）完成——此时不需要跨进程权限，所有操作都在同一进程内，遥测上只剩内存与栈的异常。

### Step 4：验证纤程状态

**目的**：在活体进程上证明某线程当前正跑在纤程上，拿到可复核的证据。

**命令**：

```powershell
python triage_fiber_threads.py <pid>
# 或调试器内直接看
windbg -p <pid> -c "~*e !teb; q"
```

**失败分支**：脚本读不到 TEB 通常是权限不足（需要 `PROCESS_VM_READ`）或目标是跨位数进程（32 位脚本读 64 位进程偏移不对）；改用同位数脚本或直接在调试器里看。

### Step 5：还原栈与载荷的对应关系

**目的**：确认载荷确实跑在纤程栈上，并把栈区间与内存中的可执行区域对应起来。

**命令**：

```text
!teb                     # 记录 StackBase / StackLimit / FiberData
!vad                     # 找到该栈区间及其保护属性
db <payload_entry> L40   # 确认载荷入口处的机器码与预期一致
```

**失败分支**：`StackBase` 与某个已分配区域的基址对不上时，说明读取时机太晚（已经切回）或读的是别的线程；改为在切换瞬间断下再读，或对 `SwitchToFiber` 下断点。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 本地自转换（主线程转纤程） | 无需跨进程权限 | 只是把执行流搬到新栈，不注入 | 原始调用栈消失，栈基址与模块不符 |
| 新线程 + stub | 有 `CreateRemoteThread` 权限 | 起始地址是小 stub，载荷随后以纤程运行 | 线程创建事件仍在，收益仅剩“起始地址不像载荷” |
| 既有线程 + APC 触发 stub | 能对目标线程排队 | 线程数不变，遥测只剩 APC 相关痕迹 | 需要目标线程处于可中断等待，否则排队不生效 |
| 线程劫持 + 纤程 | 能拿到线程上下文 | 先改上下文进入 stub，再切纤程 | `SetThreadContext` 是独立的高价值遥测项 |
| 纤程 + 栈迁移 | 载荷需要 ROP/SROP 链 | 在纤程栈上布置链，切换即跳转 | 栈内容形态异常，且栈区间可执行性可疑 |
| 纤程 + FLS 回调 | 需要二次执行点 | 用 FLS 回调在纤程/线程退出时再次触发 | 回调注册本身可被枚举，且触发时机固定 |
| 纤程 + 异常分发 | 需要绕开用户态 hook | 在纤程内主动抛异常走 VEH | 异常事件与栈不匹配，易被关联 |
| 纤程 + 多阶段载荷 | 载荷需要保存状态 | 反复切换，状态放 FLS 或纤程数据 | 切换频率异常，栈边界反复变化 |
| 与回调式执行混用 | 需要第一次落地 | 回调负责起步，纤程负责长驻 | 两种入口痕迹同时出现，反而更容易串起来 |

## 工具与脚本模板

- **WinDbg**：`~*e !teb` 批量看所有线程的栈与纤程字段，`!vad` 对照栈区间，`k` 看回溯是否断裂。
- **Process Explorer / System Informer**：线程页看栈地址与起始地址，判断起始地址是否落在私有内存。
- **WPR / xperf**：抓 `Microsoft-Windows-Kernel-Process` 提供者，确认没有线程创建事件却有新代码执行。
- **Sysmon**：8（CreateRemoteThread）、10（ProcessAccess）、25（ProcessTampering）三条事件交叉，缺失本身就是线索。
- **API Monitor**：对 `ConvertThreadToFiber`/`CreateFiber`/`SwitchToFiber` 下断，记录参数与调用线程。
- **x64dbg**：对 `SwitchToFiber` 下断点，观察切换前后 `RSP` 与栈区间。
- **Frida**：hook 三个纤程 API，打印调用栈与返回值，适合动态确认路线。
- **pe-sieve**：扫描私有可执行区域与模块外映像，`/pid` 指定目标。
- **Volatility 3**：`windows.threads`、`windows.vadinfo` 在内存镜像上找异常栈与私有可执行页。
- **IDA / Ghidra**：交叉引用三个 API，定位 stub 与载荷入口。
- **dumpbin**：`/imports` 快速确认纤程依赖，`/headers` 看节属性。

体检脚本（只读，列出每个线程的栈边界与当前纤程数据，x64）：

```python
# 用途：找出"正在以纤程身份运行"的线程，并对比其栈边界是否脱离线程栈
import ctypes, ctypes.wintypes as wt, struct, sys

k32, ntdll = ctypes.WinDLL('kernel32', use_last_error=True), ctypes.WinDLL('ntdll')
PROCESS_QUERY_INFORMATION, PROCESS_VM_READ = 0x0400, 0x0010
THREAD_QUERY_INFORMATION, TH32CS_SNAPTHREAD = 0x0040, 0x00000004

class THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ThreadID', wt.DWORD),
                ('th32OwnerProcessID', wt.DWORD), ('tpBasePri', ctypes.c_long),
                ('tpDeltaPri', ctypes.c_long), ('dwFlags', wt.DWORD)]

class TBI(ctypes.Structure):
    _fields_ = [('ExitStatus', ctypes.c_long), ('TebBaseAddress', ctypes.c_void_p),
                ('UniqueProcess', ctypes.c_void_p), ('UniqueThread', ctypes.c_void_p),
                ('AffinityMask', ctypes.c_void_p), ('Priority', ctypes.c_long),
                ('BasePriority', ctypes.c_long)]

pid = int(sys.argv[1])
hp = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
if not hp:
    sys.exit(f'OpenProcess 失败: {ctypes.get_last_error()}')

snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
te, te.dwSize = THREADENTRY32(), ctypes.sizeof(THREADENTRY32)
if not k32.Thread32First(snap, ctypes.byref(te)):
    sys.exit('Thread32First 失败')

while True:
    if te.th32OwnerProcessID == pid:
        ht = k32.OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
        if ht:
            tbi, ret = TBI(), ctypes.c_ulong(0)
            ntdll.NtQueryInformationThread(ht, 0, ctypes.byref(tbi),
                                           ctypes.sizeof(tbi), ctypes.byref(ret))
            raw, n = (ctypes.c_char * 0x30)(), ctypes.c_size_t(0)
            if tbi.TebBaseAddress and k32.ReadProcessMemory(
                    hp, ctypes.c_void_p(tbi.TebBaseAddress), raw, 0x30, ctypes.byref(n)):
                exc, sbase, slim = struct.unpack_from('<QQQ', raw, 0)
                fiber = struct.unpack_from('<Q', raw, 0x20)[0]
                tag = 'FIBER' if fiber else 'thread'
                print(f'[{tag}] tid={te.th32ThreadID:<6} stack={hex(sbase)}-{hex(slim)} '
                      f'fiber={hex(fiber)}')
            k32.CloseHandle(ht)
    te.dwSize = ctypes.sizeof(THREADENTRY32)
    if not k32.Thread32Next(snap, ctypes.byref(te)):
        break
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 脚本读到的纤程字段全是 0 | 读的不是 TEB 起始地址，或偏移按 32 位算 | 用 `NtQueryInformationThread` 返回的 `TebBaseAddress`；x64 上纤程字段在 `0x20` |
| `ConvertThreadToFiber` 返回失败 | 该线程已经是纤程 | `IsThreadAFiber()` 先判断，失败码 `ERROR_ALREADY_FIBER` |
| 切过去之后宿主线程消失 | 载荷入口直接返回，没有切回原纤程 | 在 stub 里保存原纤程地址，载荷结束时 `SwitchToFiber` 切回 |
| 载荷运行一段后崩溃 | 纤程栈固定大小，撞穿或大分配失败 | 观察栈顶是否逼近栈限；缩小局部变量或改堆分配 |
| 载荷读到的 TLS 值不对 | TLS 是线程级，跟着宿主线程走 | 改用 FLS，或让载荷自建状态结构 |
| 单步调试行为与运行不一致 | 纤程切换不受调度影响，断点时机与预期不同 | 对 `SwitchToFiber` 下断点固定观察点，不要依赖时间 |
| 事件日志里既无线程创建也无线程退出 | 纤程本身就是线程内的，不产生线程事件 | 改用内存扫描与栈一致性判断，不要以事件缺失否定执行 |
| 栈回溯只剩下载荷帧 | 切换后原栈被换走，unwinder 没有上一帧 | 与 `!vad` 的栈区间对照，确认当前栈属于哪个纤程 |

## 进阶方向

- **纤程与 CET/影子栈的交互**：`SwitchToFiber` 需要同步影子栈指针，否则切换后首次返回即被判定违规；具体行为取决于硬件与构建，缺少公开结论（未验证）。
- **纤程栈与栈溢出缓解**：固定大小栈上没有 guard page 增长，`/GS` cookie 与栈探测在切换后是否仍然有效需要实测（未验证）。
- **无线程执行的横向对比**：纤程、回调、APC 三者在 EDR 侧的可观测性差异，缺少公开统一口径，建议自行在目标构建上做对照实验（未验证）。
- **纤程 + 内存完整性**：HVCI 下纤程栈与可执行页的映射限制是否影响该路线，尚无明确资料（未验证）。

## 参考来源

- [Fibers](https://learn.microsoft.com/en-us/windows/win32/procthread/fibers) （访问于 2026-12-14）
- [Using Fibers](https://learn.microsoft.com/en-us/windows/win32/procthread/using-fibers) （访问于 2026-12-14）
- [ConvertThreadToFiber](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-convertthreadtofiber) （访问于 2026-12-14）
- [CreateFiber](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfiber) （访问于 2026-12-14）
- [SwitchToFiber](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-switchtofiber) （访问于 2026-12-14）
- [IsThreadAFiber](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-isthreadafiber) （访问于 2026-12-14）
- [MITRE ATT&CK T1055: Process Injection](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
