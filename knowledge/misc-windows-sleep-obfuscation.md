---
title: "CTF Misc - Sleep 混淆与内存加密休眠"
categories: ["misc"]
topics:
  - "beacon 心跳与 sleep 窗口"
  - "Ekko ROP 链与 RC4"
  - "APC 与定时器唤醒路径"
  - "休眠期页权限翻转"
  - "sleepmask 检出判据"
  - "内存扫描节律"
signals:
  - "线程 WaitReason 长期为 WrUserRequest 且唤醒周期精确到秒"
  - "同一私有页两次采样内容全变但长度完全不变"
  - "pe-sieve 报告 PAGE_EXECUTE_READWRITE 的私有区"
  - "VirtualQueryEx 看到 RX 页在数十秒窗口内短暂变为 RW"
  - "代码段熵在两次采样间于 5.0 与 7.9 之间跳变"
  - "线程栈上出现指向非模块地址的返回帧"
  - "CallTrace 中 ntdll 等待函数与非模块帧混排"
  - "配置字符串在内存中始终明文而代码段已加密"
load_when: "载荷需要长时间驻留、要评估休眠期被内存扫描抓到的概率，或看到私有可执行页周期性加密解密时加载"
---

# CTF Misc - Sleep 混淆与内存加密休眠

> **适用版本**：Windows 10 1809–22H2、Windows 11 21H2–24H2；Cobalt Strike 4.9–4.11+ 的 Sleepmask Kit；Ekko/Foliage/Cronos/DeathSleep 等公开 PoC 的 2022–2024 版本
> **最后更新**：2026-12-13
> **覆盖**：sleep 窗口的可观测结构、Ekko 的 timer+上下文切换链、APC/定时器/函数表三类替代实现、休眠期页权限的期望值与检测判据、密钥与栈堆残留
> **参考**：Ekko 仓库、Cobalt Strike Sleepmask Kit 文档、Elastic hunt-sleeping-beacons、Microsoft Learn 的 VirtualProtect/NtContinue 文档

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

Sleep 混淆要解决的问题很具体：载荷在两次心跳之间什么都不做，但它的代码页一直躺在内存里，任何一次周期性内存扫描都能把明文 shellcode 读走。所有实现都在做同一件事——**在休眠窗口内让代码页变成"不可执行且内容无意义"，醒来前再变回来**。差别只在"谁来做这件事"和"用什么原语"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 线程 `WaitReason` 稳定为 `WrUserRequest`(6) 或 `WrDelayExecution`(4) | 线程在等待事件或 `Sleep`，符合 beacon 心跳模型 | 记录唤醒时刻，算周期与抖动 |
| 唤醒周期落在 30–120 秒且抖动不超过 20% | 典型 beacon sleep 配置 | 与网络侧信标时间对齐 |
| 同一地址两次 dump 内容不同但长度相同 | 原地加密，未搬移内存 | 算两次熵值，确认是否密文 |
| 私有页权限在 RX 与 RW 之间翻转 | sleepmask 的 `VirtualProtect` 特征 | 高频采样 `VirtualQueryEx` 抓翻转瞬间 |
| 私有页权限长期保持 RWX | 未做权限收敛，或解密后忘了改回 | 直接转内存扫描取证 |
| 代码段熵 > 7.5 而字符串区仍有明文 URL | 只加密了 `.text`，配置未处理 | 从 `.data`/堆里捞配置 |
| 栈上存在 `VirtualProtect` 与 `WaitForSingleObject` 相邻的返回地址 | 栈上 ROP 链未清理 | 反汇编相邻 gadget 确认 |
| `NtContinue` 出现在非常规调用点 | 用上下文切换代替真实调用 | 看 `CONTEXT.Rip` 是否指向模块 gadget |

判据的强弱要分清：**"加密与解密在固定周期反复发生"** 是最硬的，因为它几乎不可能由正常程序产生；**"权限翻转"** 次之，因为 JIT 与浏览器也会翻转；**"熵高"** 最弱，加壳程序同样熵高。CTF 场景里通常给出内存 dump 或时序快照，重点是判断"这个进程在休眠时该是什么样"。

还有一个常见误判：`Sleep()` 走的是 `NtDelayExecution`，等待原因是 `DelayExecution`(4)；而 `WaitForSingleObject(hEvent, ms)` 走 `NtWaitForSingleObject`，原因是 `WrUserRequest`(6)。很多 sleepmask 用后者以便被远程唤醒（`SetEvent` 提前结束休眠），所以看到 6 比看到 4 更符合"可被打断的心跳"。

## 核心知识点

### 1. beacon 心跳的线程状态与可观测结构

休眠中的线程在内核里是一条 `KTHREAD`，用户态能读到的是 `SYSTEM_THREAD_INFORMATION`：`KernelTime` 0x00、`UserTime` 0x08、`CreateTime` 0x10、`WaitTime` 0x18、`StartAddress` 0x20、`ClientId` 0x28、`Priority` 0x38、`BasePriority` 0x3C、`ContextSwitches` 0x40、`ThreadState` 0x44、`WaitReason` 0x48，结构体大小 0x50。`ThreadState = 5` 表示 Waiting，配合 `WaitReason` 就能区分"睡"和"等锁"。

取这些数据走 `NtQuerySystemInformation(SystemProcessInformation = 5)`：`SYSTEM_PROCESS_INFORMATION` 头部的 `NextEntryOffset` 在 0x00、`NumberOfThreads` 在 0x04、`ImageName`（`UNICODE_STRING`）在 0x38、`UniqueProcessId` 在 0x50，线程数组从 0x100 开始；每个进程条目按 `NextEntryOffset` 串联，返回长度不足时 `NtQuerySystemInformation` 返回 `STATUS_INFO_LENGTH_MISMATCH`（0xC0000004），重试即可。

`sleep` 的时间精度也是判据。`NtDelayExecution(TRUE, &interval)` 的 `interval` 是 100ns 单位（相对时间传负数），实际唤醒受 15.6ms 时钟粒度影响；如果观测到的唤醒间隔抖动严格小于 16ms，说明用的是 `NtWaitForSingleObject` 配合高精度定时器，而不是 `Sleep`。

真实 beacon 的休眠窗口里线程不是唯一的线索：`ContextSwitches` 在休眠期间基本不增长，醒来瞬间跳变。取两次采样做差，能把"看起来在睡"和"真的在睡"分开。

### 2. Ekko：timer + 上下文切换 + RC4 的状态机

Ekko 的核心不是加密算法，而是"让加密这件事发生在被监控的那条线程上"。流程是：主线程调用 `RtlCaptureContext` 保存自己的上下文，注册一个定时器队列回调（`CreateTimerQueueTimer` 或 ntdll 的 `RtlCreateTimer`），回调在**定时器线程**上执行，取到主线程上下文后改写 `CONTEXT.Rip` 指向链首、`CONTEXT.Rsp` 指向预留的假栈，然后 `NtContinue(&ctx, FALSE)` 把执行流切回主线程。

链上依次是：`VirtualProtect(beacon_image, size, PAGE_READWRITE=0x04, &old)` → `SystemFunction032`（advapi32 导出的 RC4，参数是 `USTRING { ULONG Length; ULONG MaximumLength; PVOID Buffer; }` 的 data 与 key）→ `WaitForSingleObject(g_event, sleep_ms)` → 再 `SystemFunction032` 解密 → `VirtualProtect(..., old, &old2)` → `NtContinue(原始 ctx, FALSE)`。

三个容易记错的点：第一，ROP 只需要栈**可读可写**，不需要可执行，所以 `VirtualProtect` 的目标是代码页而不是栈；第二，`NtContinue` 的第二个参数是 `RaiseAlert`，传 `FALSE` 才不会在返回时触发 APC；第三，整条链跑在目标线程的栈上，`EstablisherFrame` 与栈上 gadget 的偏移必须与 `RtlCaptureContext` 时刻的 `rsp` 严格对齐，差 8 字节就会在第一个 `ret` 上崩。

版本与状态：Ekko 思路在 Win10 1809–Win11 24H2 上仍可用，前提是进程未启用 CET 影子栈（`ret` 链会被 #CP 打断）且栈可写。它在 2022 年公开后已被大量 EDR 覆盖，主要特征是"定时器回调里出现 `NtContinue` + 栈上出现 `VirtualProtect` 返回地址"。

### 3. Foliage / Cronos / DeathSleep / Sleepmask Kit 的差异

**Foliage** 把 timer 换成 APC：用一串 `NtQueueApcThread` 依次挂"改权限→加密→等待→解密→恢复"，每个 APC 做一步。前提是目标线程进入 alertable 等待（`SleepEx`/`WaitForSingleObjectEx`/`MsgWaitForMultipleObjectsEx`），否则 APC 只在队列里排队；用 `NtQueueApcThreadEx` 的 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`（值为 1）可以不等 alertable，在内核→用户转换点投递。

**Cronos** 保留 timer，但把回调里做的事压缩成"上下文切换 + 直接在目标线程执行"，减少栈上 gadget 数量。它与 Ekko 的差异是链更短、对栈布局的敏感性更低，代价是仍然依赖 `NtContinue` 这个强特征。

**DeathSleep** 走另一条路：不再依赖栈上 ROP，而是提前 `RtlAddFunctionTable` 注册一段自带 `RUNTIME_FUNCTION` 的私有页，构造 `CONTEXT` 直接跳进去执行加密/解密，再用 `NtContinue` 回原上下文。好处是不需要可写栈上的链；坏处是内存里多出一块带异常目录的私有可执行页，`pe-sieve` 一眼能看出"私有页里有 `.pdata`"。

**Sleepmask Kit**（Cobalt Strike 4.9 起公开接口，`sleep_mask.c` 编译成 `sleepmask.x64.o`）思路与 Ekko 同源：定位 beacon 的 `.text`、`VirtualProtect` 到 `PAGE_READWRITE`、用 RC4 或 AES 加密、`WaitForSingleObject`、解密、改回 `PAGE_EXECUTE_READ`。4.11 前后默认实现有调整（掩码范围、密钥派生、是否顺带混淆堆上的配置），具体以生成的 mask 代码为准，改配置后必须重新编译 kit。

| 实现 | 唤醒原语 | 加密执行位置 | 主要内存特征 | 当前状态 |
| --- | --- | --- | --- | --- |
| Ekko | `CreateTimerQueueTimer` | 目标线程栈上 ROP | 栈上 gadget 链、`NtContinue` | 可用（CET 关） |
| Foliage | `NtQueueApcThread` | APC 例程 | APC 队列残留、alertable 线程 | 条件可用 |
| Cronos | waitable timer | 上下文切换后执行 | 短链、timer 对象 | 可用 |
| DeathSleep | `NtContinue` | 私有页 + 自注册 unwind | 私有页含 `.pdata` | 可用（更易被扫） |
| Sleepmask Kit | `WaitForSingleObject` | 原线程直接执行 | `.text` 熵周期跳变 | 可用 |

### 4. 休眠期的页权限期望值与实现约束

正常进程的可执行页只有两类：`MEM_IMAGE` 且 `PAGE_EXECUTE_READ`（映射自文件），或 JIT 产生的 `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE`。sleepmask 会把第一类临时变成 `PAGE_READWRITE`(0x04)，这是**权限降级**，与 JIT 的"一直 RWX"完全不同，所以检测方盯的是"RX→RW→RX 的周期性翻转"，而不是"有没有 RWX"。

`VirtualProtect` 的参数细节：`flNewProtect` 传常量（0x04/0x20/0x40），`lpflOldProtect` 必须给有效地址，传 NULL 会返回 `FALSE` 并置 `ERROR_NOACCESS`(998)；跨页区域必须整段在同一保留区内，否则 `ERROR_INVALID_ADDRESS`(487)。加密范围通常按 `SizeOfImage` 向上对齐到 0x1000，若只加密到 `SizeOfRawData`，节区尾部对齐填充仍是明文，内存扫描能从中恢复指令片段。

大页是另一个边界：用 `MEM_LARGE_PAGES`（需 `SeLockMemoryPrivilege`）分配的 2MB 页不会出现在常规的 4KB 遍历里，部分扫描器按 4KB 步进会漏；但 Windows 10 之后大页分配需要显式权限且 `VirtualProtect` 对大页的粒度限制更严，实际载荷很少用。

权限翻转本身有代价：`VirtualProtect` 会刷新 TLB 并触发 `NtProtectVirtualMemory`，如果目标进程有 EDR 的内核回调，这一次调用会被记录；因此高质量实现会把"整段一次翻转"而不是"逐页翻转"，以减少事件数量。

### 5. 密钥、栈与堆的残留面

Sleepmask 只解决"代码页在休眠期是密文"，不解决"密钥在哪"。Ekko 与多数 kit 的密钥是进程内的常量或由 `GetTickCount` 之类派生，攻击者能读，防守方也能读——内存里密文旁边往往就躺着密钥与 `USTRING` 结构（`Length`/`MaximumLength`/`Buffer` 三个字段连续排列，`Buffer` 指向密钥字节）。

`RtlEncryptMemory` 这条路要看清语义：`OptionFlags` 取 `RTL_ENCRYPT_OPTION_SAME_PROCESS = 0x1`、`RTL_ENCRYPT_OPTION_CROSS_PROCESS = 0x2`、`RTL_ENCRYPT_OPTION_SAME_LOGON = 0x3`，它做的是进程内可逆混淆，密钥由系统按登录会话派生，目的是防止同机其它进程读，不防本进程自己被 dump。把 `RtlEncryptMemory` 当密码学保护是常见误解。

栈上的残留更致命：`RtlCaptureContext` 写出的 `CONTEXT` 有 0x4D0 字节（x64），里面 `Rip`/`Rsp`/`Rbp` 全是明文地址；链跑完后如果没清零，下一次扫描照样能还原出 gadget 布局。堆上则是配置块：C2 地址、URI、公钥常常在 `.data` 或 `HeapAlloc` 出来的块里，加密范围若只覆盖 `.text`，这些内容在整个休眠期都可读。

`SecureZeroMemory` 与 `volatile` 是必要不充分的：编译器可能把清零优化掉，正确写法是用 `RtlSecureZeroMemory` 或带 `volatile` 指针的循环，并在清零后插入 `MemoryBarrier`。

### 6. 检测侧：采样节律与判据组合

`hunt-sleeping-beacons`（Elastic）的做法值得完整记下来：先枚举线程，按 `WaitReason` 与 `WaitTime` 过滤出"长时间在等"的线程；再对这个线程做栈回溯，检查是否有返回地址不落在任何已加载模块内；最后对被标记进程的可执行区做两次间隔采样，比较内容哈希与熵。三步里任意两步同时命中，基本可以定性。

采样节律决定能不能抓到窗口：如果 sleep 是 60 秒、加密窗口覆盖其中 55 秒，那么 1 秒一次的采样几乎必然落在密文期；反过来如果实现是"只在网络请求前后各加密 200ms"，就必须按 `NtProtectVirtualMemory` 事件触发定向采样，靠周期采样会漏。工程上通常两条腿走：内核回调事件驱动 + 秒级轮询兜底。

Sysmon 没有直接的 sleepmask 事件，可用的是 8（CreateRemoteThread）、10（ProcessAccess 的 `CallTrace`）、25（ProcessTampering）。事件 25 的 `Type` 为 `Image is replaced` 时说明主映像被换过，与 sleepmask 无直接关系但常同现于注入链。真正的强信号来自 ETW-TI 的 `TASK_PROTECTVM_REMOTE`（事件 2）：它只覆盖**跨进程**的 `VirtualProtect`，进程内自我改权限不会进 TI，这正是自查时的常见误判点。

`Microsoft-Windows-Kernel-Process` 的 `ThreadStart`（GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`）能给出线程起点，配合 `ProcessStart` 的镜像路径，可发现"线程起点在私有页"的 beacon。Defender 侧的周期性内存扫描由 `Get-MpPreference` 的 `ScanScheduleDay`/`ScanScheduleTime`/`ScanParameters` 决定，默认是快速扫描而非全内存，这解释了为什么很多 sleepmask 在真实环境里能活很久。

## 攻击链与解题流程

### Step 1 采样线程状态，确认是否存在心跳式休眠

**目的**：把"可疑进程"缩小到"有线程按固定周期醒来"的集合，并拿到该线程的 `StartAddress` 与等待原因。

**命令**：

```powershell
$src = @'
import ctypes, struct, sys
from ctypes import wintypes as w
nt = ctypes.WinDLL("ntdll")
class US(ctypes.Structure):
    _fields_ = [("Length", w.USHORT), ("MaximumLength", w.USHORT), ("Buffer", ctypes.c_void_p)]
buf = ctypes.create_string_buffer(1 << 22)
ret = w.ULONG(0)
st = nt.NtQuerySystemInformation(5, buf, len(buf), ctypes.byref(ret))
if st != 0:
    print("status=0x%08x need=%d" % (st & 0xffffffff, ret.value)); sys.exit(1)
off = 0
while True:
    nxt, nthreads = struct.unpack_from("<II", buf, off)
    pid = struct.unpack_from("<Q", buf, off + 0x50)[0]
    name = buf[off + 0x40: off + 0x40 + struct.unpack_from("<H", buf, off + 0x38)[0]]
    t = off + 0x100
    for _ in range(nthreads):
        start, state, reason = struct.unpack_from("<Q", buf, t + 0x20)[0], \
            struct.unpack_from("<I", buf, t + 0x44)[0], struct.unpack_from("<I", buf, t + 0x48)[0]
        if state == 5:
            print("pid=%5d %-16s start=0x%016x reason=%d" % (pid, name.decode("utf-16le", "ignore"), start, reason))
        t += 0x50
    if nxt == 0:
        break
    off += nxt
'@
$src | Set-Content -Encoding UTF8 .\threads.py
python .\threads.py | Select-String -Pattern 'reason=6|reason=4'
```

**失败分支**：`status=0xc0000004` 说明缓冲区不够，把 `1 << 22` 调到 `1 << 24` 重跑；输出里 `reason` 全是 0 或结构错位，是 32 位 Python 解释器导致指针宽度不对，换 64 位解释器；`name.decode` 抛 `UnicodeDecodeError` 是 `UNICODE_STRING.Length` 为 0，跳过该进程。

### Step 2 定位私有可执行页与异常权限

**目的**：找出 beacon 的代码区，确认它是 `MEM_PRIVATE` 还是 `MEM_IMAGE`，以及当前权限是否已经收敛。

**命令**：

```powershell
$p = (Get-Process -Name beacon -ErrorAction SilentlyContinue).Id
.\pe-sieve64.exe /pid $p /data 3 /shellc /threads /dmode 3 /reports .\reps
(Get-Content (Get-ChildItem .\reps\*.json | Select-Object -First 1).FullName -Raw |
  ConvertFrom-Json).scans | Select-Object pid, @{n='susp';e={$_.suspicious}}
```

**失败分支**：`pe-sieve` 输出 `not found` 是进程名写错或已退出，改用 `Get-Process` 列出的 PID 直接传 `/pid`；`/data 3` 报 `invalid mode` 是版本差异，老版本只接受 `/data`（无参），去掉数字重跑；扫出 `PAGE_EXECUTE_READWRITE` 但 `suspicious=0` 说明该区被判定为 JIT，需要结合模块归属手工判断。

### Step 3 双时刻采样，验证"原地加密"

**目的**：在同一虚拟地址读两次，确认内容整体改变而长度不变，这是原地加密最直接的证据。

**命令**：

```powershell
$src = @'
import ctypes, hashlib, sys, time
from ctypes import wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
pid, addr, size, gap = int(sys.argv[1]), int(sys.argv[2], 16), int(sys.argv[3], 0), int(sys.argv[4])
h = k32.OpenProcess(0x0410, False, pid)
if not h:
    print("OpenProcess failed", ctypes.get_last_error()); sys.exit(1)
def snap():
    b = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), b, size, ctypes.byref(n))
    return b.raw[:n.value] if ok else b""
a = snap(); time.sleep(gap); b = snap()
print("len", len(a), len(b))
print("sha_a", hashlib.sha256(a).hexdigest()[:16])
print("sha_b", hashlib.sha256(b).hexdigest()[:16])
print("changed", a != b)
'@
$src | Set-Content -Encoding UTF8 .\snap.py
python .\snap.py 4321 0x7ff6a0000000 0x1000 70
```

**失败分支**：`ReadProcessMemory` 返回 0 且 `get_last_error` 为 5 是权限不足，`OpenProcess` 的 `0x0410` 需要加 `PROCESS_VM_READ`(0x10)，确认已含；错误 299 是目标区域不可读（`PAGE_NOACCESS`），换相邻区域；两次 `sha` 相同说明采样间隔小于加密窗口，把 `gap` 调到大于一个 sleep 周期。

### Step 4 采样权限翻转，抓 `VirtualProtect` 的瞬间

**目的**：确认该页在休眠期是不是从 `PAGE_EXECUTE_READ` 降级到 `PAGE_READWRITE`，这是区分 sleepmask 与普通加壳的关键。

**命令**：

```powershell
$src = @'
import ctypes, sys, time
from ctypes import wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", w.DWORD), ("__a1", w.DWORD), ("RegionSize", ctypes.c_ulonglong),
                ("State", w.DWORD), ("Protect", w.DWORD), ("Type", w.DWORD), ("__a2", w.DWORD)]
pid, base, n = int(sys.argv[1]), int(sys.argv[2], 16), int(sys.argv[3])
h = k32.OpenProcess(0x0410, False, pid)
mbi = MBI(); cur = base
for _ in range(n):
    if not k32.VirtualQueryEx(h, ctypes.c_void_p(cur), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        break
    print("0x%016x size=0x%-8x state=%d type=%d prot=0x%02x"
          % (mbi.BaseAddress, mbi.RegionSize, mbi.State, mbi.Type, mbi.Protect))
    cur = mbi.BaseAddress + mbi.RegionSize
'@
$src | Set-Content -Encoding UTF8 .\vq.py
1..30 | ForEach-Object { python .\vq.py 4321 0x7ff6a0000000 3; Start-Sleep -Milliseconds 500 } |
  Select-String -Pattern 'prot=0x04|prot=0x20' | Select-Object -First 20
```

**失败分支**：`VirtualQueryEx` 一直返回同一个区域说明起点在保留区外，改用 `0x0` 从低地址遍历；`prot=0x01`（`PAGE_NOACCESS`）是保护页，跳过；30 次采样一次都没抓到翻转，说明加密窗口短于 0.5 秒，改用 ETW 事件驱动（见 Step 5）。

### Step 5 从检测侧闭环：事件驱动 + 定时采样

**目的**：把"抓不到"变成"能复现"，用 ETW 会话与 Sysmon 同时记录，确认翻转事件在日志里留下痕迹。

**命令**：

```powershell
logman create trace kproc -p "Microsoft-Windows-Kernel-Process" 0x10 -o .\kproc.etl -ets
sysmon64.exe -accepteula -i .\sysmon-sleep.xml
Start-Sleep -Seconds 90
logman stop kproc -ets
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=8,10,25} -MaxEvents 30 |
  Select-Object TimeCreated, Id, @{n='img';e={($_.ToXml() -replace '.*TargetImage>([^<]+).*','$1')}} |
  Format-Table -AutoSize
```

**失败分支**：`logman` 报 `The specified provider is not registered` 是 provider 名拼写或系统版本不含该 provider，改用 `logman query providers | findstr Kernel-Process` 取准确名称；ETL 大小为 0 是会话没起来（需要管理员），加 `-ets` 前先 `logman -stop` 清理同名会话。

## 常见变体与绕过

1. **timer + 栈上 ROP（Ekko 型）** → 栈可写、CET 关 → 与主线的差异是依赖 gadget 表，链长且易被栈扫描抓。
2. **APC 链（Foliage 型）** → 目标线程 alertable 或可用 special user APC → 差异是无需 timer 对象，但 APC 队列本身是可疑点。
3. **waitable timer + 上下文切换（Cronos 型）** → 需要更短的链、更低栈敏感性 → 差异是 `NtContinue` 特征更集中。
4. **自注册 unwind + 私有页执行（DeathSleep 型）** → 不想在栈上放链 → 差异是内存里多出带 `.pdata` 的私有页，反而更好扫。
5. **Sleepmask Kit（Cobalt Strike）** → 使用 CS payload → 差异是配置化程度高，掩码范围与密钥派生可改，重编译后特征变化。
6. **搬移到新地址的加密** → 固定地址扫描被针对性绕过时 → 把加密镜像写到新 `VirtualAlloc` 页并 `MEM_FREE` 旧页，差异是地址漂移，但分配/释放序列本身是事件。
7. **只加密热点页** → 追求低开销、降低翻转率 → 差异是内存中始终存在部分明文，采样足够密仍能恢复。
8. **模块踩踏 + 加密** → 目标进程已加载大体积签名 DLL → 把加密体放进 DLL 的节区 padding，差异是权限翻转发生在 `MEM_IMAGE` 上，告警等级更高。
9. **直接系统调用版 `NtProtectVirtualMemory`** → 用户态 hook 被绕过、但内核回调仍在 → 差异是绕过的是用户态 EDR hook，不绕过 ETW-TI 与内核 minifilter。
10. **内核态加密（BYOVD 驱动）** → 已取得内核执行 → 由驱动改用户页 PTE/内容，用户态完全看不到 `VirtualProtect`，差异是必须携带签名驱动且受 HVCI 与易受攻击驱动黑名单约束。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| pe-sieve | 扫私有可执行页、线程栈、shellcode 特征 | `/pid`、`/data 3`、`/shellc`、`/threads` |
| hollows_hunter | 全机批量扫描，含异常页权限 | `/min`、`/dmode` |
| hunt-sleeping-beacons | 线程等待原因 + 栈 + 内存双采样 | 采样间隔、最小栈深度、输出 JSON |
| System Informer | 观察线程等待状态与内存区属性 | Threads 的 Wait Reason 列、Memory 页 |
| Process Hacker 内存页视图 | 手工确认 RX/RW 翻转 | 右键 Memory 查看 Protect 列 |
| WinDbg / cdb | 离线分析 dump 里的 CONTEXT 与栈链 | `!teb`、`kb`、`dt _CONTEXT` |
| Sysmon | 采集 8/10/25 事件做关联 | 事件 25 的 `Type` 字段 |
| logman | 起 ETW 会话抓 Kernel-Process | `-p "Microsoft-Windows-Kernel-Process" 0x10` |
| Get-MpPreference | 查 Defender 扫描计划与内存扫描开关 | `ScanScheduleTime`、`ScanParameters` |
| Volatility 3 | dump 后离线找加密区与配置 | `windows.malfind`、`windows.vadinfo` |
| YARA | 对内存 dump 匹配 RC4 密钥结构/配置 | `-s` 显示命中偏移 |
| Entropy 计算器（自写） | 判定密文窗口 | 按 4KB 分块、0–8 标度 |

可复制脚本：对一个进程的指定区域按固定间隔采样 N 次，输出每次的权限、哈希与熵，用来证明"原地加密"并量出窗口长度。输入 PID、起始地址、长度、采样次数与间隔；输出是一张时序表，可直接贴进分析记录。

```python
#!/usr/bin/env python3
# sleepwatch.py <pid> <hex_addr> <size> <count> <interval_ms>
import ctypes
import hashlib
import math
import sys
import time
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", w.DWORD), ("__a1", w.DWORD),
                ("RegionSize", ctypes.c_ulonglong), ("State", w.DWORD),
                ("Protect", w.DWORD), ("Type", w.DWORD), ("__a2", w.DWORD)]


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = float(len(data))
    return -sum((c / n) * math.log2(c / n) for c in freq if c)


def main():
    pid, addr, size, count, gap = (int(sys.argv[1]), int(sys.argv[2], 16),
                                   int(sys.argv[3], 0), int(sys.argv[4]), int(sys.argv[5]))
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        print("OpenProcess err=%d" % ctypes.get_last_error())
        return 1
    mbi = MBI()
    print("idx  time      protect  entropy  sha16")
    for i in range(count):
        k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))
        data = buf.raw[:got.value] if ok else b""
        print("%3d  %.3f  prot=0x%02x  ent=%.2f  %s"
              % (i, time.time() % 1000, mbi.Protect, entropy(data),
                 hashlib.sha256(data).hexdigest()[:16]))
        time.sleep(gap / 1000.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

I/O 说明：只读，不写目标进程；`size` 建议取 0x1000 的整数倍，跨区域时 `VirtualQueryEx` 返回的是起始页所在区域，需要自行分段。输出中 `ent≈7.9` 且哈希每次不同即为密文，`ent≈5.x` 且哈希稳定即为明文。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 JIT 的 RWX 当 sleepmask | 误报浏览器/CLR 进程 | 查 `Type` 是否为 `MEM_IMAGE`，JIT 多为 `MEM_PRIVATE` 且随代增长 |
| 采样间隔短于加密窗口 | 两次哈希相同，误判未加密 | 把 `gap` 调到一个 sleep 周期以上重跑 |
| 认为 `RtlEncryptMemory` 是密码学保护 | 以为密钥不可恢复 | 同进程内直接 `RtlDecryptMemory` 即可还原 |
| 只加密 `.text` 就以为全加密 | 内存里仍有明文 C2 与公钥 | 对 `.data`、堆区间单独 `strings` |
| 忽略 `lpflOldProtect` 为 NULL | `VirtualProtect` 返回 `ERROR_NOACCESS`(998) | 传入有效 `DWORD` 地址并检查返回值 |
| 以为 ETW-TI 覆盖进程内改权限 | 抓不到 `PROTECTVM` 事件 | TI 的 VM 事件是 `*_REMOTE` 语义，进程内需靠扫描 |
| 假设 `Sleep()` 的等待原因是 `WrUserRequest` | 线程过滤条件写错，漏掉 beacon | `Sleep` 走 `NtDelayExecution`，原因应为 `DelayExecution`(4) |
| 在 CET 开启进程上用栈上 ROP | 首个 `ret` 即 fail-fast | `Get-ProcessMitigation` 看 `UserShadowStack` |

## 进阶方向

- 把 ROP 链的构造读透：`RtlCaptureContext` 的 `CONTEXT` 布局（0x4D0 字节）与栈偏移对齐，是所有 timer/APC 变体的共同地基。
- 研究 APC 投递语义：`QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC` 的内核实现路径决定了"不等 alertable"到底在哪个转换点生效。
- 读检测实现：`hunt-sleeping-beacons` 的栈判据与双采样逻辑，反向推出哪类实现（短窗口、部分加密、搬移地址）能躲开。
- 关注 CET 与 sleepmask 的交集：影子栈开启后栈上 ROP 退出历史舞台，`NtContinue` 与私有页执行的变体会成为主线。

## 参考来源

- [VirtualProtect function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-13）
- [VirtualQueryEx function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex) （访问于 2026-12-13）
- [QueueUserAPC function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc) （访问于 2026-12-13）
- [NtQuerySystemInformation - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation) （访问于 2026-12-13）
- [Ekko - GitHub](https://github.com/Cracked5pider/Ekko) （访问于 2026-12-13）
- [hunt-sleeping-beacons - GitHub](https://github.com/elastic/hunt-sleeping-beacons) （访问于 2026-12-13）
- [Sysmon - Sysinternals - Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [pe-sieve - GitHub](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
