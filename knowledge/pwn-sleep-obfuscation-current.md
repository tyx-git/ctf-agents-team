---
title: "CTF Pwn - 休眠混淆（Ekko/Foliage/RtlCreateTimer）"
categories: ["pwn"]
topics:
  - "睡眠期加密与权限翻转的原语链"
  - "APC 与计时器两条唤醒路径"
  - "栈清理与调用栈伪装"
  - "睡眠期的可观测面与取证"
  - "Ekko/Foliage 的版本窗口与失效分层"
signals:
  - "线程长期处于 Wait:DelayExecution，醒来后可执行区权限翻了一次"
  - "同一 RX 区在两次快照里内容不同，一次高熵一次正常"
  - "栈上出现连续的返回地址加少量参数组成的链"
  - "ETW-TI 里 NtProtectVirtualMemory 与 NtQueueApcThread 相邻出现"
  - "线程起始地址落在 ntdll 的 RtlpTpTimerCallback 或 TppWorkerThread"
  - "进程创建了计时器队列，但用户态代码里没有对应的计时逻辑"
  - "同一睡眠毫秒数在样本里反复出现且是整千"
  - "内存中有 RC4/AES 密钥常量，长度与睡眠前的块长度匹配"
load_when: "样本或题目出现睡眠期内存被加密、线程挂起后权限翻转、栈上有可疑 ROP 链时，需要判断休眠混淆实现与取证路径时加载本文"
---
# CTF Pwn - 休眠混淆（Ekko/Foliage/RtlCreateTimer）
> **适用版本**：Windows 10 20H1–22H2 与 Windows 11 21H2–24H2（x64/ARM64），对应 ntdll 10.0.19041–10.0.26100
> **最后更新**：2026-12-14
> **覆盖**：睡眠期加密 + 改权限 + 栈清理的组合原语、APC 与计时器两条唤醒路径、睡眠窗口内的取证与还原
> **参考**：Ekko（2022）、FOLIAGE、Hunt-Sleeping-Beacons、Elastic 2025 调用栈归因
> **边界**：睡眠期的 API 代理与调用栈隐藏是另一条独立主线，见 `pwn-sleepmask-beacongate.md`；静态加密与解密 stub 见 `pwn-shellcode-encrypted-loader.md`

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

- **线程长期处于 `Wait:DelayExecution`，醒来后可执行区权限翻了一次** → 定时休眠混淆而非普通 sleep → 先记下挂起时长与权限翻转的先后顺序。
- **同一 RX 区在两次快照里内容不同** → 睡眠期被加密（高熵）→ 在权限变 RW 的瞬间 dump，而不是在挂起中途随便抓。
- **栈上出现连续的"返回地址 + 少量参数"** → ROP 型恢复链 → 遍历**所有**线程的栈，链大概率不在主线程上。
- **ETW-TI 里 `NtProtectVirtualMemory` 与 `NtQueueApcThread` 相邻出现** → APC 唤醒路径 → 看 APC 目标线程与回调地址是否在 ntdll。
- **线程起始地址落在 `RtlpTpTimerCallback`/`TppWorkerThread`** → 计时器唤醒 → 说明控制流跑在线程池 worker 上，主线程并不知情。
- **进程创建了计时器队列但用户态没有对应逻辑** → `RtlCreateTimerQueue`/`RtlCreateTimer` 直调 → 排查 ntdll 未文档化导出。
- **同一毫秒数反复出现且是整千** → 硬编码睡眠参数 → 用它做时间对齐抓窗口，比盲采样高效。
- **内存中有 RC4/AES 密钥常量，长度与睡眠前块长匹配** → `SystemFunction032`/`SystemFunction041` 风格 → 在密钥旁下只读断点，看谁在睡眠前访问。
- **唤醒后立刻出现网络/文件动作** → 睡眠被"夹"在 check-in 之间 → 反转点就是加密与解密的边界，取证从这两侧对齐。
- **进程导入 advapi32 的 `SystemFunction0xx` 却没用到加密功能** → 强静态信号 → 交叉验证是否配合计时器回调使用。

## 核心知识点

### 原语链：捕获上下文 → 伪造栈 → 加密 → 等待 → 恢复

- **第一步是拿到一个可用的 `CONTEXT`**：`RtlCaptureContext` 把当前寄存器状态（含 RIP/RSP）写进一块内存，这是唯一能在用户态完整保存线程状态的未文档化途径。
- **第二步是把控制流引到伪造的栈上**：构造一段"栈"（返回地址 + 参数），最后用一个 `NtContinue` 把 `CONTEXT` 恢复回去，于是线程从新栈继续跑——本质是一次受控的 ROP 跳转。
- **第三步是按顺序执行一串动作**：`VirtualProtect(RX→RW)` → 加密 → 真正睡眠（`WaitForSingleObjectEx`/`NtDelayExecution`）→ 唤醒后解密 → `VirtualProtect(RW→RX)`。
- **链条挂在计时器回调线程上**，而不是主线程。这是 Ekko 的关键设计：挂起一个"本来就是临时工"的线程不会拖死进程，主线程照常跑功能逻辑。
- **顺序不可交换**：先改权限再加密，会留下"可写且有明文"的窗口；先加密再改权限，RX 页上写入直接崩。所以实现里必然是"改权限 → 加密"或"复制到可写缓冲 → 加密 → 改原页"，前者窗口更短。
- **代价**：链条本身在栈上可见、在内存里可见，翻权限动作必留 ETW 痕迹。这套原语的"隐蔽"完全依赖于**时间窗极短**与**栈被清理**，两者任一失手就白给。

### 唤醒路径一：APC（NtQueueApcThread / QueueUserAPC）

- 用户态 `QueueUserAPC` 与 `NtQueueApcThread` 都能把回调排到目标线程；区别是后者能指定更底层的参数形式，且不要求线程处于 alertable wait 之外的条件。
- 目标线程必须处于**可告警等待**（alertable），否则 APC 只是排队不执行——`WaitForSingleObjectEx` 的 `bAlertable=TRUE` 与 `SleepEx(..,TRUE)` 都满足。
- 回调在目标线程上下文执行，因此"加密 → 睡眠 → 解密"可以完全跑在一个线程里，权限翻转与数据改写都是同线程的连续动作。
- **可观测点**：`NtQueueApcThread` 的 ETW-TI 事件、APC 队列的内核对象、回调地址是否落在 ntdll/非模块内存。
- **失效条件**：目标线程被限制 APC（`PsSetThreadHardErrors`/反注入策略）、或用 `NtTestAlert` 之外的路径绕开告警状态；以及在 EDR 对 `NtQueueApcThread` 全量记录的环境里，这一跳本身就是强信号。

### 唤醒路径二：计时器（CreateTimerQueueTimer / RtlCreateTimer）

- `CreateTimerQueueTimer` 的回调有两类执行位置：`WT_EXECUTEDEFAULT` 排到线程池 worker；`WT_EXECUTEINTIMERTHREAD` 由计时器线程以 APC 形式执行。后者更贴近"临时线程"的意图。
- FOLIAGE 走的是更底层的一条：直接调 ntdll 的 `RtlCreateTimerQueue` + `RtlCreateTimer`，回调落在 `TppWorkerThread` 上，绕开 kernel32 的封装。
- **精度**：系统默认时钟分辨率约 15.6ms（1000/64），意味着 1s 的睡眠实际可能在 0.98–1.02s 之间漂移；提高精度要 `timeBeginPeriod` 或 `NtSetTimerResolution`，而这本身又是可观测动作。
- **线程池上限**：默认 worker 上限 500，回调长时间阻塞会拖慢后续回调——所以睡眠链条一般会挑独立队列，避免全局线程池饥饿。
- **可观测点**：线程起始地址、`tp` 相关堆分配（`RtlpTpTimerCallback` 附近的 `TppAllocThreadData` 分配痕迹）、以及"没有对应 Wait 的主线程"这一组合。

### 睡眠期的三个动作与栈清理

- 三个动作：**加密内容**、**翻转权限**、**清栈**。前两个保护"内容不被读懂"，第三个保护"控制流不被走穿"。
- **栈清理**的实现通常是把睡眠前写入的那段伪造链用 0 覆盖，或者把 `RSP` 恢复到捕获前的原值让链不再可达。未清理时，`WalkStack` 会看到指向堆/匿名内存的返回地址，这是最廉价的检测入口。
- **ThreadStackSpoofer 是另一条路线**：不动数据，只把栈顶的返回地址换成合法模块内的 `ret`，让栈回溯"看起来正常"。它不加密、不翻权限，因此单靠内存扫描无效，但 Call Stack 归因（Elastic 2025）仍能把"调用链终点不是真正的 API 入口"揪出来。
- **时间窗**：从"改权限"到"加密完成"之间是毫秒级窗口，此时页可写且可能仍有明文。检测方要抓的就是这个瞬间，防守方要压缩的也是这个瞬间。
- **CTF 视角**：复现题一般允许你在睡眠中途 attach，这时内存已经是密文——不要因此断定"没有 payload"，先找密钥。

### 加密算法与密钥管理

- `SystemFunction032` 是 RC4 变体的未文档化导出，参数为 `USTRING`（数据）与 `DATA_KEY`（密钥）；`SystemFunction041` 是 AES 风格，参数结构不同。两者都在 advapi32 里，Win10/11 仍导出。
- 用它们的好处是"不引入第三方加密库、不在导入表里出现 BCrypt/CryptoAPI 特征"；坏处是**导入这两个函数本身就是强信号**，静态扫描一抓一个准。
- 自实现 RC4/XOR 更隐蔽，但会增加代码体积与常量特征（S 盒初始化、256 字节置换表）；用 CNG 的 `BCryptEncrypt` 则把特征转移到 `bcryptprimitives.dll` 的调用模式上。
- **密钥来源**：硬编码常量、配置解密后派生、或运行时哈希环境值。无论哪种，睡眠期密钥必须驻留在内存里（否则醒来无法解密），所以"在密钥附近下断点"永远有效。
- **数据长度**：常见做法是对整个 `beacon` 区段加密（含 PE 头），这使得密文块的起始地址与长度都不是 4K 对齐，本身就是一个可统计的特征。

### 时效性：当前版本窗口与失效分层

- **Ekko 原语**：2022-06 公开，Win10 19041–Win11 26100 均可用。当前状态：**可用但强特征**；被商业 sleep mask + BeaconGate 封装取代，单用 Ekko 已属"教科书式"样本。
- **`RtlCaptureContext` + `NtContinue` 恢复**：两函数在 ntdll 长期稳定导出，窗口从 Win7 至今。当前状态：**可用**；但 CET 影子栈下，若链条用 `ret` 回到目标会被控制保护异常拦截，必须改成 `jmp`/`NtContinue` 原生路径。
- **`CreateTimerQueueTimer`**：Vista+ 引入，当前**可用**；`WT_EXECUTEINTIMERTHREAD` 语义未变。被"直接 syscall 的 `NtCreateTimer`"部分取代，因为后者不经过 kernel32 的线程池簿记。
- **`SystemFunction032`/`041`**：Win10/11 仍导出，当前**可用**；但 advapi32 导入是静态强特征，被 CNG/自实现 RC4 部分取代。
- **ETW-TI**：`NtProtectVirtualMemory`、`NtQueueApcThread`、`NtContinue` 自 Win10 起被稳定覆盖。当前状态：**已覆盖**；只要翻权限，必留痕——这是该技术最硬的失效面。
- **ThreadStackSpoofer 式 ret 替换**：Win10 20H1+ 支持硬件影子栈，Win11 视硬件与进程策略启用。当前状态：**条件失效**；影子栈打开后 `ret` 与栈上返回地址不一致立即触发异常。
- **内核侧扩展**：Win11 24H2 在内核态扩大影子栈支持范围；对用户态 ROP 链的直接影响仍取决于硬件与策略，但"栈上伪造链"这条路的寿命已在倒计时。当前状态：**部分失效**，需以 `NtContinue`/`SetThreadContext` 这类"合法寄存器恢复"替代。

## 攻击链与解题流程

### Step 1：抓进程、线程与等待状态

**目的**：确认存在"挂起后权限翻转"的时序，拿到目标线程与候选可执行区，避免盲目 dump。

**命令**：

```text
!threads                 # WinDbg：看 Wait Reason 是否为 DelayExecution
!thread <addr> 1f        # 展开该线程的栈与起始地址
!address -summary        # 私有 RWX / 私有 RX 的分布
```

**失败分支**：目标进程有反调试或 `DebugPort` 被清 → 改用 ETW-TI 旁路观测；若一开始就 attach 不上，改用 dump 文件离线分析（`windows.malfind` 的 `PAGE_EXECUTE_READWRITE` 变体）。

### Step 2：判定唤醒路径

**目的**：区分 APC 与计时器两条路径，因为它们对应的断点和残留物完全不同。

**命令**：

```text
!thread <addr> 1f        # 起始地址在 TppWorkerThread → 计时器路径
dt ntdll!_TP_TIMER       # 队列对象
```

```powershell
# 用户态只读枚举线程起始地址与等待原因
Get-Process -Id <pid> | Select-Object -ExpandProperty Threads |
  Select-Object Id, ThreadState, WaitReason, StartAddress
```

**失败分支**：起始地址读不到（受保护进程）→ 用 ETW 的 `ThreadStart` 事件；若回调地址在堆上而非模块内，说明链条是"分配即执行"，转 Step 3 直接抓内容。

### Step 3：在睡眠窗口内 dump 加密区

**目的**：拿到密文而不是明文，且保证 dump 时页处于可读状态，后续才能确定性解密。

**命令**：

```text
!vprot <addr>            # 确认当前是 RW 还是 RX
.writemem C:\tmp\enc.bin <start> L?<len>
```

```python
# 只读：OpenProcess + ReadProcessMemory，两时刻采样对比
import ctypes, time
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
h = k32.OpenProcess(0x0410, False, PID)          # QUERY_INFORMATION|VM_READ
buf = ctypes.create_string_buffer(0x1000)
n = ctypes.c_size_t(0)
k32.ReadProcessMemory(h, ctypes.c_void_p(ADDR), buf, 0x1000, ctypes.byref(n))
print(buf.raw[:16].hex())
```

**失败分支**：`ReadProcessMemory` 返回 5（拒绝访问）→ 需要 `PROCESS_VM_READ` 与相同完整性级别；受保护进程改用内核驱动或 dump 文件，别硬来。

### Step 4：定位密钥与算法、离线解密

**目的**：把密文还原成可反汇编的镜像，确认睡眠前/后的内容一致，排除"二次加密"。

**命令**：

```python
# 离线 RC4（SystemFunction032 的算法族），仅用于分析已 dump 的数据
def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256)); j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0; out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)

blob = open("enc.bin", "rb").read()
head = rc4(KEY, blob)[:2]
print("magic", head.hex())        # 4d5a 说明是 PE，否则试错密钥/算法
```

**失败分支**：头部不是 `4d5a`/`ffd8` 一类有效魔数 → 密钥错、长度错（`USTRING` 的 `MaximumLength` 常大于实际长度）、或先 XOR 后 RC4 的两段式；换 `SystemFunction041` 的 AES 路径复测。

### Step 5：验证时间窗与残余痕迹

**目的**：确认这条路径在目标策略下真的成立，并量化"可写且明文"的窗口，这是 CTF 里判定"是否真的免杀"的唯一客观标准。

**命令**：

```text
!address -f:PAGE_EXECUTE_READWRITE     # 窗口内是否存在 RWX
s -a 0 L?0x7fffffff "MZ"               # 解密后是否残留第二份明文
```

```powershell
# 周期性采样保护属性，统计 RX↔RW 翻转次数
1..200 | ForEach-Object {
  Get-Process -Id <pid> | Out-Null
  Start-Sleep -Milliseconds 50
} | Out-Null
```

**失败分支**：采样间隔大于窗口（毫秒级）→ 改 hook `VirtualProtect` 或 ETW 计数；若一次翻转都没抓到，说明技术没跑起来，或加密发生在映射前（转"静态加密"路线）。

## 常见变体与绕过

- **Ekko 原版**：计时器回调里 `RtlCaptureContext` + 伪造栈 + RC4 + `VirtualProtect`；失效条件：ETW-TI 记录翻权限、栈未清理被抓。
- **FOLIAGE**：改走 ntdll 的 `RtlCreateTimerQueue`/`RtlCreateTimer`，绕开 kernel32 的线程池封装；失效条件：线程起始地址仍落在 `TppWorkerThread`，线程池堆分配可查。
- **ThreadStackSpoofer**：不加密不动权限，只把栈顶返回地址换成合法模块地址；失效条件：CET 影子栈、以及调用栈归因发现"调用点不是真 API 入口"。
- **SilentMoonwalk / Moonwalk++**：栈伪装 + 清理的组合，用 gadget 造"看起来合法"的调用链；失效条件：`hollows_hunter /obfus 3` 仍能定位加密区，且 gadget 来源可被统计。
- **直接 `NtDelayExecution` + 自建线程**：不用线程池，代价是得自己管线程生命周期；失效条件：裸 `NtDelayExecution` 的线程没有任何合法皮肤，起始地址检查一抓就中。
- **事件驱动而非定时**：`WaitForSingleObject(event, INFINITE)`，由外部信号唤醒；失效条件：外部信号源本身暴露（命名事件、共享内存句柄）。
- **双缓冲**：睡眠期只保留密文副本，唤醒后解密到另一块新分配的内存；失效条件：新旧两块的内容差异让"两次快照比对"更显眼。
- **加密落在映射前**：把加密载荷写文件、运行时读入即解密，等于把睡眠期压缩到零；失效条件：退化为静态加密题，转 `pwn-shellcode-encrypted-loader.md` 的思路。
- **商业 sleep mask + BeaconGate**：把加密/代理/栈处理打包成可配置 mask；失效条件：mask 只覆盖"受支持 API 集合"，越界调用仍暴露，详见 `pwn-sleepmask-beacongate.md`。

## 工具与脚本模板

1. **WinDbg**：`!threads`、`!thread <addr> 1f`、`!address`、`!vprot`、`s -a` 搜索内存。
2. **System Informer / Process Hacker**：线程页签直接看 Wait Reason、起始地址、栈。
3. **ETW-TI**（`Microsoft-Windows-Threat-Intelligence`）：SilkETW 或 `logman` 订阅 `NtProtectVirtualMemory`/`NtQueueApcThread`。
4. **Process Monitor**：看 `VirtualProtect` 与计时器相关的文件/注册表副作用。
5. **PE-sieve**：`/obfus 3` 检测睡眠期被加密的区域。
6. **hollows_hunter**：`/obfus` 对全进程做同类扫描。
7. **Moneta**：区域/线程/私有 RX 三视角，适合看"线程起始地址不在模块内"。
8. **Volatility3**：`windows.malfind`、`windows.vadinfo`、`windows.callbacks`（离线镜像）。
9. **Frida**：hook `VirtualProtect`/`NtContinue`，在窗口内同步 dump。
10. **API Monitor**：不需要符号也能看 advapi32 加密调用的参数结构。
11. **x64dbg**：条件断点 `bp VirtualProtect` + 日志脚本，抓旧/新保护值。
12. **自写 `sleepwin_triage.py`**：只读采样，两次读数比对熵与内容变化。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sleepwin_triage.py —— 只读采样目标进程的内存区，找"两次快照内容不同"的页

用法:
    python sleepwin_triage.py <pid> [间隔毫秒]
说明:
    只用 OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ) + VirtualQueryEx
    + ReadProcessMemory，不写目标内存、不挂调试器。
"""
import ctypes
import math
import sys
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", ctypes.c_ulong), ("RegionSize", ctypes.c_size_t),
                ("State", ctypes.c_ulong), ("Protect", ctypes.c_ulong),
                ("Type", ctypes.c_ulong)]


MEM_COMMIT, PAGE_READABLE = 0x1000, {0x02, 0x04, 0x20, 0x40, 0x80}


def entropy(data: bytes) -> float:
    """香农熵，单位 bit/byte；>7.2 通常意味着加密或压缩。"""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def readable(protect: int) -> bool:
    """去掉 guard/noaccess 位后判断是否可读。"""
    return (protect & 0xFF) in PAGE_READABLE and not (protect & 0x100)


def snapshot(h, base: int, size: int) -> bytes:
    """读一页（最多 4K）。"""
    buf = ctypes.create_string_buffer(min(size, 0x1000))
    got = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf,
                          min(size, 0x1000), ctypes.byref(got))
    return buf.raw[: got.value]


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    pid = int(sys.argv[1])
    gap = int(sys.argv[2]) / 1000.0 if len(sys.argv) > 2 else 0.2
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        print("OpenProcess 失败:", ctypes.get_last_error())
        return 1

    mbi = MBI()
    addr = 0
    regions = []
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                             ctypes.byref(mbi), ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT and readable(mbi.Protect):
            regions.append((mbi.BaseAddress or 0, mbi.RegionSize, mbi.Protect))
        addr = (mbi.BaseAddress or 0) + mbi.RegionSize
        if addr <= 0:
            break

    first = {b: snapshot(h, b, s) for b, s, _ in regions}
    time.sleep(gap)
    print(f"扫描 {len(regions)} 个可读区，间隔 {gap * 1000:.0f}ms")
    for base, size, prot in regions:
        now = snapshot(h, base, size)
        old = first[base]
        if now == old:
            continue
        changed = sum(1 for a, b in zip(old, now) if a != b)
        print(f"  变化 {base:#x} size={size:#x} prot={prot:#x} "
              f"差异字节={changed}/{len(old)} "
              f"熵 {entropy(old):.2f}->{entropy(now):.2f}")
    k32.CloseHandle(h)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 在 sleep 之前 dump 到明文就以为"没有加密" | 加密发生在恢复上下文之后的那条链上 | 断在 `VirtualProtect` 返回处再 dump |
| 认为线程"死了"所以放弃 | `Wait:DelayExecution` 表示仍在等待，线程活着 | `!thread` 看 Wait Reason 与 Alertable，别只看 State |
| 解密出来是乱码 | 密钥长度或 `USTRING.Length`/`MaximumLength` 用错 | 校验密钥长度与缓冲区长度，先试"头 2 字节是否为 4d5a" |
| 以为睡眠时长等于配置的 beacon 间隔 | 时钟分辨率约 15.6ms，且链中可能有多次 wait | 用 ETW 时间戳算实际间隔，别用配置值反推 |
| 往 RX 页上写导致目标直接崩 | 忘了它是只读页，或 `VirtualProtect` 没返回旧保护 | 先读旧保护值，写完立刻恢复 |
| 主线程栈干净就断言"没清理" | 链在计时器/APC 线程的栈上 | 遍历全部线程的栈，不只看主线程 |
| ARM64 上解密后仍执行旧指令 | 未做指令缓存同步 | 调用 `FlushInstructionCache` 后再跳 |
| 抓到的样本"两次快照一模一样" | 采样间隔大于加密窗口 | 改 hook `VirtualProtect` 或用 ETW 触发采样 |

## 进阶方向

- 睡眠期的 API 代理与调用栈隐藏（BeaconGate 路线）：`pwn-sleepmask-beacongate.md`。
- 静态加密与解密 stub 的构造、以及"解密即执行"的最小化：`pwn-shellcode-encrypted-loader.md`。
- 权限翻转的通用策略与 ACG/NX 约束：`pwn-wx-two-step.md`。
- 影子栈与 CFG 对 ROP 型恢复链的长期影响：`pwn-cet-shadow-stack.md`、`pwn-windows-cfg-bypass.md`。
- 值得动手的实验：在 24H2 上分别用 `NtContinue` 与 `ret` 版链，记录影子栈开启/关闭两种策略下的失败码差异。

## 参考来源

- https://github.com/Cracked5pider/Ekko —— 睡眠混淆的原始实现，`RtlCaptureContext` + 伪造栈 + RC4 的完整链条（访问于 2026-12-14）。
- https://github.com/y11en/FOLIAGE —— 用 ntdll `RtlCreateTimerQueue`/`RtlCreateTimer` 复现同一思路的变体（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/threadpoollegacyapiset/nf-threadpoollegacyapiset-createtimerqueuetimer —— 两类回调执行位置与 `WT_EXECUTE*` 语义（访问于 2026-12-14）。
- https://github.com/mgeeky/ThreadStackSpoofer —— 只伪装栈、不加密不动权限的对偶路线（访问于 2026-12-14）。
- https://github.com/klezVirus/SilentMoonwalk —— 栈伪装 + 清理的组合实现（访问于 2026-12-14）。
- https://github.com/thefLink/Hunt-Sleeping-Beacons —— 直接针对"睡眠期信标"的检测工具与判据（访问于 2026-12-14）。
- https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware —— 调用栈归因，解释为何"栈看起来正常"不再够用（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect —— 保护属性翻转与旧保护返回值（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobjectex —— alertable 等待与 APC 投递的前提（访问于 2026-12-14）。
