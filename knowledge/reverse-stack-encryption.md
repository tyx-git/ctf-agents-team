---
title: "CTF Reverse - 栈加密与休眠期栈隐藏"
categories: ["reverse"]
topics:
  - "休眠期线程栈上的返回地址链与参数残留"
  - "改写返回地址与栈区加密的时序与代价"
  - "Ekko 式 timer 队列配合 NtContinue 的上下文切换"
  - "栈加密与映像加密的配合边界"
  - "栈回溯视角下的检测证据与稳定性风险"
signals:
  - "样本动态解析 CreateTimerQueueTimer / RtlCaptureContext / NtContinue"
  - "Sleep 前后同一线程栈内存的熵值明显不同，出现不可读的随机字节"
  - "挂起线程的栈回溯只剩 ntdll 少数帧，返回地址被改成 0 或模块外地址"
  - "休眠窗口内映像页被改成 RW，醒来又改回 RX，找不到对应的写入源"
  - "线程池回调线程 TppWorkerThread 中执行了加密循环"
  - "SystemFunction032/040 或 BCryptEncrypt 紧邻 Sleep 调用出现"
  - "调试器单步跨过 Sleep 后栈帧错乱或直接访问违例"
load_when: "样本在休眠期对线程栈或自有映像做加密/改写、栈回溯异常干净或调试器跨过 Sleep 就崩时，加载本文判断属于哪一类休眠期隐藏并规划明文恢复路径。"
---

# CTF Reverse - 栈加密与休眠期栈隐藏

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)·24H2 (26100)，x64 为主；CET/影子栈需 Intel 12 代或 AMD Zen3 之后的硬件配合策略才能生效
> **最后更新**：2026-12-14
> **覆盖**：休眠期线程栈上的可见面、改写返回地址与栈区加密的实现时序、Ekko 式定时器上下文切换、检测与稳定性代价；不覆盖堆加密的完整实现、不覆盖 C2 信道本身
> **参考**：mgeeky/ThreadStackSpoofer、Cracked5pider/Ekko、Microsoft 的 CONTEXT 与线程池 API 文档、hasherezade/pe-sieve
> **边界**：与 `knowledge/misc-windows-sleep-obfuscation.md` 分工——该文讲休眠混淆的整体谱系与选型，本文只讲「栈」这一层的暴露面、加密时序与恢复方法，堆/映像加密只取与栈配合的部分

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

- **导入表或动态解析里出现 `CreateTimerQueueTimer` 与 `NtContinue` 的组合** → 这不是普通业务代码的写法，定时器线程 + 上下文切换是「在自己的线程之外改内存」的标准骨架 → `dumpbin /imports sample.exe | findstr /i "TimerQueue RtlCaptureContext NtContinue"`，动态解析的则搜 `GetProcAddress` 的参数字符串。
- **同一线程栈内存在 `Sleep` 前后熵值差异极大** → 休眠期被加密，醒来被解密；正常线程栈是低熵的地址与少量局部变量 → 在 `Sleep` 前后各 dump 一次 `rsp` 附近 0x1000 字节，比较 `ent` 或直接看是否出现长段随机字节。
- **线程栈回溯在挂起时只剩 `ntdll`/`win32u` 的少数几帧，且某一帧返回地址是 0** → 返回地址链被主动截断，遍历在此终止；这是「伪造栈」的典型形态，不是栈损坏 → `StackWalk64` 或 `RtlVirtualUnwind` 走到返回 0 时打印当前帧的 `RIP`/`RSP`，确认截断点是否落在 `BaseThreadInitThunk` 之上。
- **休眠窗口内某映像页的保护从 RX 变成 RW，醒来又变回 RX** → 映像加密（Ekko 一类）在 sleep 期间把代码页改成可写并原地加密，扫描器此时看不到 RX 页 → 用 ETW 或 `VirtualQueryEx` 轮询记录保护变化，记下起始地址与 `RegionSize`。
- **加密循环跑在 `TppWorkerThread` 里，而不是载荷线程里** → 定时器回调在 timer/线程池线程执行，载荷线程被 `NtContinue` 停在另一个上下文上；这正是「线程池线程做脏活」的隐蔽点 → 在 `TppWorkerThread` 上下断，回溯它调用到的回调，记录 callback 参数。
- **`SystemFunction040`/`SystemFunction032` 或 `BCryptEncrypt` 出现在 `Sleep` 之前** → 前者是未文档化的 `RtlEncryptMemory`/`RtlDecryptMemory`（RC4 变体），后者是标准 BCrypt；密钥通常就地生成或来自配置 → 在这些函数的入口抓 `(缓冲区, 长度, 密钥指针)`，长度与栈区间大小对得上即可确认。
- **调试器单步执行越过 `Sleep` 后立刻栈帧错乱或访问违例** → 软件断点（`0xCC`）被写在随后会被加密的内存里，或单步 trap 与加密窗口重叠 → 改用硬件断点，或把断点下在解密函数返回之后。
- **进程在收到 APC/定时器信号时崩溃在不可读地址** → 加密窗口内没有屏蔽 APC，回调在栈已加密的状态下执行 → 看在崩溃线程的 `TEB` 里 `StackBase`/`StackLimit` 是否已被改动，以及崩溃地址是否落在原栈区间。

## 核心知识点

### 休眠期栈上到底留了什么

一个正在 `Sleep` 的线程，栈上至少有三类东西：一是**返回地址链**，从当前帧一路指回 `RtlUserThreadStart`，每一环都落在某个模块的代码段里，是栈回溯与调用栈归因的全部依据；二是**参数与局部变量**，包括刚调用过的 API 的实参（可能是指向 C2 配置、密钥、缓冲区的指针）以及未清理的临时缓冲区；三是**异常与展开相关结构**，x64 上的 `RUNTIME_FUNCTION` 查找依赖返回地址能映射到模块，栈被破坏时异常分发会走不下去。

线程自己的边界记在 `TEB` 里：x64 下 `gs:[0x08]` 是 `StackBase`、`gs:[0x10]` 是 `StackLimit`，两者之间就是这块栈的合法范围。任何「整段加密」的实现都必须先拿到这两个值（或直接读 `TEB`），否则会算错范围，把相邻的 guard page 或堆一起卷进去。

### 改写返回地址：栈回溯看到什么、看不到什么

最轻的一种做法是不动内容、只动链：找到栈上指向 `BaseThreadInitThunk` 或 `RtlUserThreadStart` 的那个返回地址，把它改成 0（或改成一个「看起来像正常模块」的地址）。栈回溯走到这一环时 `RtlVirtualUnwind` 找不到对应的 `RUNTIME_FUNCTION`，要么直接终止，要么返回一个不属于任何模块的 `RIP`；EDR 侧看到的就是「栈很短、终点异常」。

这种做法的代价极低（只写一个指针），但覆盖面也窄：它只骗过「从当前帧向上遍历」的归因逻辑，栈上其余内容（参数、局部变量、字符串指针）原封不动，按内容扫描的规则照样能命中。它和「加密」是两件事，很多样本两者都做，顺序是先加密再截断，恢复时反过来。

### 栈区加密：复制、加密、恢复的时序

真正的栈加密需要三步：先把 `[StackLimit, StackBase)` 或当前帧以下的活跃区间读出来（或就地处理），用对称算法加密，再把恢复所需的元数据（原 `RSP`、长度、密钥、`CONTEXT`）放到加密区之外——通常是新分配的堆块或另一个线程的栈上——最后把 `RSP` 切走，让当前线程在别处等待。

顺序错一步就会崩：先切 `RSP` 再加密，加密函数本身的栈帧会落在待加密区里，把自己的返回地址一起加密掉；先加密再切 `RSP`，加密函数返回时读的返回地址已经被改写。正确做法是「用一段不依赖当前栈的代码完成切换」，这也是定时器方案存在的原因——回调运行在另一个线程的栈上，天然避开了这个矛盾。

解密必须严格逆序，并且要在**任何可能触发的回调之前**完成：APC、定时器、异常都可能在窗口内到达，任何一条路径用到被加密的栈都会直接失败。

### Ekko 式做法：timer 队列 + 上下文切换

Ekko 的思路是把「等待」和「干活」分开：载荷线程把自己的 `CONTEXT` 用 `RtlCaptureContext` 保存下来，然后通过 `NtContinue` 跳到一个预先准备好的一次性栈上（相当于主动放弃原栈）；随后用 `CreateTimerQueueTimer` 排一串一次性回调，每个回调在 timer 线程里执行一个阶段——加密映像、改保护、等待、解密、恢复保护——最后再 `NtContinue` 回最初保存的上下文，载荷线程从 `Sleep` 之后继续，仿佛什么都没发生。

关键参数是 `WT_EXECUTEINTIMERTHREAD`(0x20)：它让回调在 timer 自己的线程里跑，而不是丢进线程池；这样回调的执行栈与载荷线程的栈完全分离，才能安全地加密载荷线程的栈或映像。代价是回调里不能做阻塞调用，否则会卡住整个 timer 队列。

`NtContinue(Context, TestAlert)` 的第二个参数决定是否在恢复前处理挂起的 APC：传 `TRUE` 会让 APC 在新上下文上执行，传 `FALSE` 则原样恢复。想「恢复瞬间不被插入」就传 `FALSE`，但那样挂起的 APC 会在下一次 alertable 等待时才跑，行为可能与预期不同——这一点在复现时经常被忽略，表现为「恢复后第一次 `SleepEx` 才崩」。

### 组合顺序：先停放线程，再加密，最后逆序恢复

把两种手法合起来时，顺序几乎固定：停放（保存 `CONTEXT`、切到一次性栈）→ 截断返回地址链 → 加密栈与需要保护的映像段 → 等待 → 解密 → 恢复返回地址 → `NtContinue` 回原上下文。任何一步的逆操作顺序错了，恢复出来的上下文都是「半新半旧」的，表现是恢复后执行几条指令就跳飞。

停放阶段还有一个容易忽略的点：线程被停放时，它的 `TEB` 里 `StackBase` 仍然指向原栈，而 `RSP` 已经指向一次性栈。如果此时有代码按 `TEB` 的范围去读栈（调试器、崩溃转储、某些遥测），读到的就是「范围合法但内容已被加密」的区域。这既是隐藏生效的证据，也是取证时最容易抓到的矛盾点。

### 稳定性代价：异常、APC、调试器

栈被加密的那段时间，进程实际上处于「不能处理异常」的状态：x64 的异常分发要先 `RtlLookupFunctionEntry` 找到 `RUNTIME_FUNCTION`，再展开栈帧，而这两步都依赖栈上的返回地址。窗口内任何一个访问违例都会变成不可恢复的二次异常，最终表现为 `0xC0000005` 出现在一个与原始错误无关的地址上。

APC 是第二个雷：`QueueUserAPC` 投递的回调会在目标线程下一次 alertable 等待时执行，如果那次等待正好落在加密窗口里，回调就在加密栈上跑。缓解手段包括在窗口内避免 alertable 等待、用 `NtContinue(..., FALSE)` 抑制、或把窗口压到极短。调试器是第三个：软件断点会往目标内存写 `0xCC`，如果这段内存随后被加密，断点就消失了；反过来解密又可能把断点字节当数据一起还原，导致断点错位。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：`RtlCaptureContext`/`NtContinue`/`CreateTimerQueueTimer` 都是长期稳定的接口，Win10 19045 与 Win11 22631/26100 上语义一致；`SystemFunction040`（`RtlEncryptMemory`）是 advapi32 的未文档化导出，仍然存在但不在任何兼容性承诺里，依赖它就要接受「某天消失」的风险，替代品是 BCrypt。

**当前状态分层**：原语成立；「需要额外前置条件」包括——目标必须是 x64（x86 上 `CONTEXT` 布局与一次性栈的构造差异大，公开实现少）、加密窗口内不能有异常或 alertable 等待、定时器回调不能阻塞；「已被默认策略封堵」这一层不适用于加密本身，被封的是「不可见」：CET/影子栈在硬件支持且策略开启时（Win11 22H2 之后逐步铺开，24H2 覆盖更广）会额外维护一份返回地址副本，改写普通栈上的返回地址不再能同时骗过影子栈，栈伪造这一类手法在该配置下会触发控制保护异常。

**失效原因与 2024–2026 变化**：没有针对栈加密的补丁，变化来自遥测与硬件两条线。遥测侧，栈回溯已经从「用户态 `StackWalk64`」扩展到内核提供的调用栈事件，截断栈与「模块外返回地址」都是常规判据；页保护变化的记录粒度也在变细。硬件侧，CET 让「只改数据栈」的伪造失效，但对「整段加密」影响有限（加密的是内容，不是控制流），所以 2024–2026 的趋势是**加密仍在用、单纯改返回地址的做法在收缩**。另外 Win10 22H2 常规支持已于 2025-10 结束，新样本基本按 22631/26100 的行为来设计。

## 攻击链与解题流程

### Step 1：确认样本在休眠期做了处理

**目的**：先分清「普通 `Sleep`」与「带处理的休眠」，否则后面所有断点都下错位置。

**命令**：

```bash
dumpbin /imports sample.exe | findstr /i "Sleep TimerQueue RtlCaptureContext NtContinue BCrypt"
rizin -2 -q -c 'aaa;axt @ sym.imp.Sleep' sample.exe
strings -a sample.exe | findstr /i "SystemFunction0 NtContinue TppWorker"
```

**失败分支**：导入表里什么都没有。说明全部动态解析，回到 `GetProcAddress` 的参数构造处下断，或者直接按字符串常量（`NtContinue`、`SystemFunction040`）的交叉引用找。

### Step 2：在 Sleep 边界抓两次栈快照

**目的**：拿到「加密前」与「加密后」两份原始数据，才能判断算法、范围与密钥形态。

**命令**（WinDbg，附加后）：

```text
bp kernel32!Sleep
g
dt _TEB @$teb StackBase StackLimit
.writemem C:\dump\stack_before.bin @rsp-0x800 L0x2000
gu
.writemem C:\dump\stack_after.bin @rsp-0x800 L0x2000
```

**失败分支**：`gu` 之后再没停下来，或者根本没命中 `kernel32!Sleep`。可能是 `SleepEx`/`WaitForSingleObject`/`NtDelayExecution`，改断 `ntdll!NtDelayExecution`（所有等待最终都到这里），命中的概率最高。

### Step 3：识别加密原语与密钥来源

**目的**：确定「用什么算法、密钥从哪来、范围多大」，这三件事决定能否在窗口外复现。

**命令**：

```text
bp advapi32!SystemFunction040
bp advapi32!SystemFunction032
bp bcrypt!BCryptEncrypt
# 命中后看参数：rcx=缓冲区, rdx=长度, r8=密钥结构（RC4 时是 {长度, 指针}）
```

**失败分支**：三个都不断。可能是自实现 RC4/AES（找 S 盒初始化或 `0x9E3779B9` 一类常量），也可能是就地异或（看循环里是否有单字节 key 与 `xor`）。用 Step 2 的两份快照直接异或，若得到规律性字节串，多半是单字节密钥或重复密钥流。

### Step 4：在恢复瞬间取明文

**目的**：加密只是中间态，真正的载荷行为发生在恢复之后；与其破解算法，不如等它自己解密。

**命令**：

```text
bp ntdll!NtContinue
# 命中后看第一个参数 CONTEXT*，其中 Rip 指向恢复点，Rsp 指向原栈
# 在恢复点（Rip）下一次性断点，命中的瞬间原栈已解密
```

**失败分支**：`NtContinue` 被内联或直调（少见但有）。改在解密函数返回处下断：`SystemFunction041`（`RtlDecryptMemory`）返回后 dump 目标缓冲区；若算法是自实现，就在加密循环的「写回」指令之后下断。

### Step 5：恢复载荷行为并复现

**目的**：从「解出来了」走到「它在做什么」。

**命令**：

```text
在恢复点之后跟到第一个网络 API（ws2_32!connect/send）或文件 API
记录参数缓冲区，判断是配置、命令还是回连地址
```

**失败分支**：恢复后很快再次进入休眠，且每次窗口极短。这是刻意设计的「短窗口 + 高频」模式，靠单次断点抓不到全貌；改为在解密函数上打日志式断点（命中即打印长度与首字节），先统计窗口节奏，再挑一个窗口完整跟踪。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 只截断返回地址链 | 只需要骗过栈回溯 | 不加密内容，只把某一帧返回地址写成 0 | 成本极低；但参数与局部变量原样暴露，按内容扫描仍能命中 |
| 只加密栈，不碰映像 | 载荷代码本身不敏感 | 窗口内无 RX 页变化，页保护监控看不到 | 需要额外的元数据存放点；解密前不能有任何回调 |
| 只加密映像（Ekko 原味） | 想隐藏 PE 结构与代码特征 | 栈不动，栈回溯正常，但 `RX→RW→RX` 的保护变化明显 | 保护变化序列是强信号；对已经 dump 过的代码无保护作用 |
| 栈 + 映像都加密 | 追求窗口内「什么都不像」 | 需要两套元数据与严格逆序，实现复杂度翻倍 | 任何一步顺序错都表现为恢复后立即崩；调试器几乎无法介入 |
| 用 `SleepEx` + `QueueUserAPC` 触发恢复 | 想省掉定时器 | 恢复由 APC 驱动，窗口时长取决于 APC 到达时间 | 窗口不可控，APC 可能早到；但线程池痕迹更少 |
| 改用 `WaitForSingleObject` + 事件 | 想避免 `Sleep` 这一显眼导入 | 等待原语换掉，加密逻辑不变 | 事件对象与句柄名是新证据；行为轮廓与 `Sleep` 一致 |
| 定时器回调里只做加密，恢复放在主线程 | 想缩短 timer 线程占用 | 恢复时机依赖主线程被唤醒，容易出现「加密了没解开」 | 挂起线程无法自恢复，必须有第二个唤醒源 |
| 加密范围按 `TEB` 的 `StackLimit/StackBase` 全量 | 想一次覆盖干净 | 范围大，可能卷进 guard page 与相邻映射 | 崩溃概率高；但覆盖最彻底 |
| 不加密、改用可执行内存搬迁（把栈搬到堆上） | 想避开「栈内容异常」这一判据 | 栈指针指向堆区，`TEB` 边界与实际使用区不一致 | 一眼可辨：`RSP` 不在 `[StackLimit, StackBase)` 内 |

## 工具与脚本模板

- **x64dbg**：断 `Sleep`/`NtDelayExecution`/`NtContinue`，用「内存断点」抓加密写回；对加密区必须用硬件断点，软件断点会被一起加密。
- **WinDbg**：`dt _TEB @$teb` 看 `StackBase`/`StackLimit`，`.writemem` 落盘栈快照，`!threads`/`~*k` 批量看各线程栈，是分析多线程加密最顺手的组合。
- **Process Hacker / System Informer**：看线程的栈地址范围与起始地址，能快速判断某线程的 `RSP` 是否已不在自己的栈区间内。
- **procdump**：`-ma` 全内存转储，在加密窗口内触发转储可以直接拿到密文与元数据；`-t` 在终止时转储用于对比。
- **Volatility 3**：`windows.malfind` 找私有可执行页，`windows.vadinfo` 看区域属性，对已退出的进程同样能做栈/映像取证。
- **pe-sieve**：`/pid <pid> /shellcode /data 3`，在窗口外确认映像是否被就地改写过（页哈希与磁盘不一致）。
- **wpr / wpa**：`wpr -start Microsoft-Windows-Kernel-Process -filemode` 之类采集线程与栈事件，观察休眠窗口内的栈回溯形态变化。
- **ThreadStackSpoofer（mgeeky）**：公开参考实现，用来对照「截断返回地址」这一支的具体做法与它的已知缺陷。
- **Ekko（Cracked5pider）**：公开参考实现，timer 队列 + `NtContinue` 的骨架基本都源自它，读一遍比猜十遍快。
- **DbgHelp 的 `StackWalk64`**：自己写脚本时用它复现「回溯到哪一帧断掉」，比肉眼读栈准。
- **BCrypt / advapi32 导出表**：`dumpbin /exports advapi32.dll | findstr SystemFunction` 确认未文档化导出在当前构建上是否还在。

下面这段脚本做只读体检：枚举目标进程的线程，取每个线程的 `RSP`，把栈上疑似返回地址的 8 字节值逐个做区域归因，标出「落在私有可执行区」的那些——它们是「栈上出现了不属于任何模块的返回地址」的直接证据。

```python
#!/usr/bin/env python3
"""线程栈返回地址归因（只读体检，需与目标进程同位数并以管理员运行）。"""
import ctypes
import struct
import sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
TH32CS_SNAPTHREAD = 0x0004
THREAD_SUSPEND_RESUME, THREAD_GET_CONTEXT = 0x0002, 0x0008
CONTEXT_FULL = 0x0010000B          # AMD64: CONTROL|INTEGER|FLOATING_POINT
MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE = 0x1000, 0x1000000, 0x20000
EXEC = (0x10, 0x20, 0x40, 0x80)    # PAGE_EXECUTE*


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("_pad1", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD),
                ("_pad2", wintypes.DWORD)]


class TE32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ThreadID", wintypes.DWORD), ("th32OwnerProcessID", wintypes.DWORD),
                ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
                ("dwFlags", wintypes.DWORD)]


def regions(hp):
    mbi, out, addr = MBI(), [], 0
    while k32.VirtualQueryEx(hp, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT:
            out.append((mbi.BaseAddress or 0, mbi.RegionSize, mbi.Protect, mbi.Type))
        addr = (mbi.BaseAddress or 0) + mbi.RegionSize
        if not addr:
            break
    return out


def main(pid):
    hp = k32.OpenProcess(0x0410 | 0x0010, False, int(pid))   # QUERY_INFO|VM_READ
    regs = regions(hp)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    te = TE32(); te.dwSize = ctypes.sizeof(TE32)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == int(pid):
            ht = k32.OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, False, te.th32ThreadID)
            if ht:
                k32.SuspendThread(ht)
                ctx = ctypes.create_string_buffer(0x4D0 + 16)   # CONTEXT 需 16 字节对齐
                if k32.GetThreadContext(ht, ctx):
                    rsp = struct.unpack_from("<Q", ctx, 0x98)[0]
                    buf = ctypes.create_string_buffer(0x800)
                    n = ctypes.c_size_t(0)
                    if k32.ReadProcessMemory(hp, ctypes.c_void_p(rsp), buf, 0x800, ctypes.byref(n)):
                        for i in range(0, n.value - 8, 8):
                            v = struct.unpack_from("<Q", buf, i)[0]
                            hit = [r for r in regs if r[0] <= v < r[0] + r[1]]
                            if hit and (hit[0][2] & 0xFF) in EXEC and hit[0][3] == MEM_PRIVATE:
                                print(f"tid={te.th32ThreadID} rsp+0x{i:03x} -> 0x{v:x} "
                                      f"（私有可执行区，无模块背书）")
                k32.ResumeThread(ht)
                k32.CloseHandle(ht)
        ok = k32.Thread32Next(snap, ctypes.byref(te))


if __name__ == "__main__":
    main(sys.argv[1])
```

它只读、只 suspend/resume，不写目标内存。结果里出现「rsp+偏移 → 私有可执行区」是最值得追的信号：正常线程栈上的返回地址应当落在 `MEM_IMAGE` 的 RX 段里，落在私有区只有两种解释——代码是从私有内存执行的（反射加载/COFF），或者返回地址被人为写过。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 断 `Sleep` 后程序再没停下来 | 样本用的是 `SleepEx`/`WaitForSingleObject`/`NtDelayExecution` | 改断 `ntdll!NtDelayExecution`，所有等待最终都经过这里 |
| 单步跨过休眠后立刻访问违例 | 软件断点字节 `0xCC` 随栈一起被加密，恢复后断点已失效或错位 | 全程改用硬件断点；或在解密函数返回后再设断 |
| 加密后读取栈全是随机字节，进程却还在跑 | 这正是加密生效的正常状态，不是崩溃 | 等解密窗口或直接断 `NtContinue`，恢复瞬间取明文 |
| 栈回溯只剩两帧，看不出截断点 | 返回地址被改成 0，`RtlVirtualUnwind` 直接失败返回 | 用 `StackWalk64` 逐帧打印 `RIP`/`RSP`，返回 0 的那次即截断点 |
| 定时器回调里一调用阻塞 API 就卡死 | 回调跑在 timer 线程且用了 `WT_EXECUTEINTIMERTHREAD` | 看回调是否在新线程里做 `WaitForSingleObject`/大块 IO |
| 恢复后执行几条指令就跳飞 | 恢复顺序错：先恢复返回地址再解密，或 `CONTEXT` 只恢复了一半 | 检查 `NtContinue` 前 `ContextFlags` 是否覆盖 `CONTEXT_FULL`，以及解密是否在恢复之前完成 |
| 加密窗口内收到 APC 就崩 | 回调在已加密的栈上执行 | 看崩溃线程 `RSP` 是否仍在原栈区间内，且该区间内容为高熵 |
| 进程被 dump 后分析不出载荷 | 转储正落在加密窗口内，拿到的是密文 | 用 `procdump -ma` 多次采样，选解密窗口内的那一份 |

## 进阶方向

- CET/影子栈开启时，只改写普通栈返回地址的做法是否还会被 EDR 的栈回溯采信，需要在 22631/26100 且硬件支持的机器上实测（未验证）。
- `RtlEncryptMemory` 一类未文档化导出在 ARM64 与未来构建上的存续状态，没有公开承诺，只能逐版本核对导出表（未验证）。
- 定时器回调与线程池回调（`WT_EXECUTEINTIMERTHREAD` 与默认池线程）在遥测里的可区分度，取决于 provider 是否上报回调来源（未验证）。
- 把栈搬到堆上（`RSP` 指向堆区）这一变体的稳定性边界：哪些 API 会显式校验 `RSP` 是否在 `TEB` 栈范围内，需逐 API 实测（未验证）。
- 加密窗口内异常的真实恢复率：理论上不可恢复，但若异常由内核在处理前已碰不到用户栈，是否存在幸存路径，未验证。

## 参考来源

- [ThreadStackSpoofer（mgeeky）](https://github.com/mgeeky/ThreadStackSpoofer) （访问于 2026-12-14）
- [Ekko（Cracked5pider）](https://github.com/Cracked5pider/Ekko) （访问于 2026-12-14）
- [GetThreadContext — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext) （访问于 2026-12-14）
- [VirtualProtect — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-14）
- [CreateTimerQueueTimer — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/threadpoollegacyapiset/nf-threadpoollegacyapiset-createtimerqueuetimer) （访问于 2026-12-14）
- [MITRE ATT&CK T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [pe-sieve（hasherezade/pe-sieve）](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [Windows Internals — Sysinternals 资源页](https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals) （访问于 2026-12-14）
