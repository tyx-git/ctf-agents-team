---
title: "CTF Forensics - EDR-Freeze 与 WER PPL 挂起安全进程"
categories: ["forensics"]
topics:
  - "WerFaultSecure 的 PPL 身份与 dump 能力"
  - "MiniDumpWriteDump 的 SuspendThread 语义"
  - "目标进程与采集器同时被冻结"
  - "进程句柄访问掩码与线程状态取证"
  - "事件日志与 Sysmon 的可观测面"
signals:
  - "命令行出现 WerFaultSecure.exe /h /pid /tid /encfile /cancel /type 268310"
  - "某进程全部线程 WaitReason=Suspended 且持续数小时不恢复"
  - "WerFaultSecure.exe 自身长期存活且线程同为 Suspended"
  - "Sysmon EID 10 显示 WerFaultSecure 打开目标进程含 0x800 挂起权限"
  - "临时目录残留 dump_<pid>.txt 或 t.txt 之类的小文本"
  - "EDR 服务进程仍在但不再产生遥测，心跳中断"
  - "事件日志出现 1001 或 WER 相关条目但 dump 文件缺失"
  - "任务管理器能结束进程却无法恢复其线程"
load_when: "遇到安全产品突然静默、进程 CPU 归零不可杀或现场采集工具失灵时，判断是否 PPL 转储组件被利用冻结目标"
---

# CTF Forensics - EDR-Freeze 与 WER PPL 挂起安全进程
> **适用版本**：Windows 10 1809+ / Windows 11 / Server 2019+（WER 与 PPL 组件齐备）；WerFaultSecure.exe 的可用性与签名级别随累积更新变化。
> **最后更新**：2026-12-14
> **覆盖**：PPL 转储链、挂起机理、句柄/线程/事件三层证据、采集中断后的替代取证路径。
> **参考**：Zero Salarium 2025-09 公开分析、Tracepoint 内存复盘、Elastic 预置检测规则、Microsoft MiniDumpWriteDump 文档。
> **边界**：本文只讨论“冻结与取证对抗”这条线；Windows 常规工件基线见 `forensics-windows`，内存镜像采集规范见 `forensics-linux-memory`，跨源时间线见 `misc-log2timeline`。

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

这类案件的表象是“安全产品忽然瞎了”，而不是“出现告警”。Triage 的第一原则：**先判断是产品坏了，还是它的线程被冻住了**。

| 观察到的现象 | 指向 | 需要排除的正常情况 |
| --- | --- | --- |
| 安全服务进程存在但 CPU 长期为 0 | 全部线程被挂起 | 空闲待机、策略被禁用 |
| 结束进程无效，重启服务才恢复 | PPL 组件持有句柄，挂起状态跟随句柄 | 服务依赖未退出 |
| 出现 WerFaultSecure.exe 且长时间不退出 | 转储流程被中断 | 真正崩溃后 dump 进行中（通常数秒） |
| 目标进程线程 WaitReason 全为 Suspended | 被 SuspendThread 冻结 | 调试器附加（会有 DebugPort） |
| 事件日志有 WER 1001 但无 dump 文件 | 转储被 `/cancel` 或写到加密文件 | 磁盘空间不足导致写失败 |
| Sysmon EID 10 出现 WerFaultSecure 访问目标 | 转储组件被当作挂起代理 | 正常 WER 也会访问崩溃进程 |
| EDR 遥测在某一分钟整齐中断 | 采集线程被冻 | 网络中断、策略变更 |
| 内存镜像里句柄表有 SUSPEND_RESUME 掩码 | 有人显式申请了挂起权限 | 调试器、任务管理器 |

Triage 顺序建议：**进程状态 → 线程状态 → 句柄 → 事件日志 → 内存镜像**。前四步在现场即可完成，且不需要关闭目标进程。

## 核心知识点

### PPL 与 WER 的正常职责

Windows Error Reporting 在应用崩溃时由 `WerFault.exe` 接管；涉及受保护进程（PPL）的崩溃则由 `WerFaultSecure.exe` 处理。后者以 Protected Process Light 身份运行，具备两个关键能力：

- 能打开普通用户态进程无法打开的受保护进程；
- 能调用 `dbghelp!MiniDumpWriteDump` 生成（加密）转储。

PPL 的设计初衷是让转储链路不被低权限代码劫持。副作用是：**它同时也是一把能打开任意高价值进程的钥匙**。EDR-Freeze 正是把这把钥匙当成挂起工具使用。

注意 PPL 不是“无敌”：PPL 进程仍需遵守内核的线程调度与句柄语义，任何持有其线程句柄的更高权限代码都可以对它调用 `SuspendThread`。

### 挂起机理：MiniDumpWriteDump 的内部 SuspendThread

`MiniDumpWriteDump` 为保证快照一致，会在写 dump 期间挂起目标进程的其它线程，写完后恢复。这条语义写在文档里，是正常设计。

攻击链把它拆成两半：

1. 让 `WerFaultSecure.exe` 对目标调用 `MiniDumpWriteDump`，目标线程被内核挂起；
2. 在 dump 完成前挂起 `WerFaultSecure.exe` 自己的执行线程，使“恢复目标线程”的那段代码永远不执行。

结果：目标被冻结，且冻结者是一个微软签名的 PPL 进程。即便安全产品发现异常，它也已经没有线程可以用来处置。

关键前提是攻击者要能拿到 `WerFaultSecure` 线程的句柄并对其调用 `SuspendThread`——这通常意味着攻击者已在更高权限上下文（SYSTEM 或具备调试权限）中运行。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| EDR-Freeze 公开（2025-09） | 首次把 WER PPL 转储链武器化 | 公开 PoC 已被厂商特征覆盖，但思路被大量复刻 |
| Elastic 预置规则 2026-11 | 规则名 “Potential EDR-Freeze via WerFaultSecure Abuse” | 依赖命令行与进程访问遥测，禁用 Sysmon 时失效 |
| HarfangLab 2025-09 | 用内核驱动阻断挂起链 | 属产品侧缓解，非系统机制 |
| Microsoft 侧修复 | 收紧 WerFaultSecure 的命令行参数校验/调用条件 | 具体补丁号未公开确认（未验证） |
| Sysmon EID 10 可用性 | 提供进程访问掩码 | 需自行部署，默认不开 |
| `MiniDumpWriteDump` 语义 | 未改变“挂起目标线程”的行为 | 该原语本身仍是合法能力，不能靠它判恶 |
| PPL 保护等级 | 随 Windows 版本调整 | 不同累积更新下 WerFaultSecure 的可调用性不同（未逐版本验证） |

结论：**这条链的“机制”没被废除，被废的是“无痕”**。检测重心从“能不能挂起”转向“谁在挂起、挂了多久、挂了之后有没有恢复”。

### 内存取证需要看到什么：句柄、线程状态与调用栈

现场采集器常常和目标一起被冻住，因此内存镜像往往是唯一完整证据。要提取四类对象：

- **线程状态**：`KTHREAD.State` 为 Waiting，`WaitReason` 指向 Suspended；内核里 `SuspendCount > 0`。
- **句柄表**：WerFaultSecure 对目标进程的句柄带 `PROCESS_SUSPEND_RESUME (0x0800)`；对目标线程的句柄带 `THREAD_SUSPEND_RESUME (0x0002)`。
- **调用栈**：WerFaultSecure 线程停在内核态或 `ntdll!NtSuspendThread` 返回附近，栈上残留 `dbghelp` 帧。
- **残留文件**：`%TEMP%` 下的 `dump_<pid>.txt`、`t.txt` 之类小文件，是加密 dump 路径的副产品。

Tracepoint 的复盘给出了具体数字：WerFaultSecure 对安全产品进程申请的访问掩码为 `0x18C4A`，其中包含 `0x0002 CREATE_THREAD`、`0x0008 VM_OPERATION`、`0x0040 DUP_HANDLE`、`0x0400 QUERY_INFORMATION`、`0x0800 SUSPEND_RESUME`、`0x100000 SYNCHRONIZE`；对线程申请的是 `0x1FFFFF`（全权限）。这些掩码组合是判断“不是正常崩溃转储”的强特征——正常 WER 只为读内存而打开进程，不需要 `CREATE_THREAD`。

### 取证手脚架被一并冻住：为什么现场采集会失真

三个常见失真：

1. **采集器自身被挂起**：如果采集器也调用受保护接口或被同一机制针对，它不会报错，只会不返回。
2. **遥测队列未 flush**：EDR 把事件放在用户态环形缓冲，线程被冻后缓冲区不再写出，磁盘上看到的“最后一条”并不是“最后发生”。
3. **看门狗失效**：SCM 的失败恢复只对**进程退出**生效；进程还活着只是线程全挂起时，服务控制管理器不会重启它。

因此“日志到某时刻为止都正常”不能证明该时刻之后没有活动，只能证明该时刻之后**没有写出**。

### 检测面：从命令行到内核回调的三层证据

- **命令行层**：`WerFaultSecure.exe /h <handle> /pid <pid> /tid <tid> /encfile <handle> /cancel <handle> /type 268310`。正常 WER 由系统内部调用，命令行形态不同，`/encfile` 与手工传入的句柄值很可疑。
- **进程访问层**：Sysmon EID 10，`SourceImage` 为 WerFaultSecure，`GrantedAccess` 含 `0x800`，且 `TargetImage` 是安全产品。
- **内核层**：ETW 的 `Microsoft-Windows-Kernel-Process` 线程事件、以及 EDR 自己的内核回调；若驱动已实现挂起监控，可在挂起时长超阈值时告警。

三层缺一层都可绕过，因此判据应是“多源同时异常”，而不是单条规则命中。

### 一屏判定：进程、线程、句柄的最小证据集

现场响应往往只有几分钟，需要一次拿到三类证据，避免反复登录打草惊蛇：

```powershell
$p = Get-Process -Id <pid>
"线程数: $($p.Threads.Count)  挂起数: $(@($p.Threads | Where-Object WaitReason -eq 'Suspended').Count)"
Get-CimInstance Win32_Process -Filter "Name='WerFaultSecure.exe'" |
  ForEach-Object { "{0} parent={1} cmd={2}" -f $_.ProcessId,$_.ParentProcessId,$_.CommandLine }
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 |
  Where-Object { $_.Id -eq 10 -and $_.Message -match 'WerFaultSecure' } |
  Select-Object -First 5 TimeCreated,@{n='m';e={($_.Message -replace "`r`n",' ').Substring(0,180)}}
```

判读顺序固定为：线程是否全挂起 → 是否存在带手工句柄参数的 WerFaultSecure → 是否有 `GrantedAccess` 含 `0x800` 的进程访问事件。三条同时成立可定性；只成立一条时按“疑似”记录，继续采集内存镜像，不要在现场做恢复尝试。

## 攻击链与解题流程

### Step 1 确认进程与线程的冻结形态

**目的**：用不依赖安全产品的方式，判断目标到底是被挂起还是已退出。

**命令**：

```powershell
Get-Process WerFaultSecure,WerFault -ErrorAction SilentlyContinue |
  Select-Object Id,ProcessName,StartTime,CPU,HandleCount,Responding
Get-CimInstance Win32_Process -Filter "Name='WerFaultSecure.exe'" |
  Select-Object ProcessId,ParentProcessId,CommandLine
```

**失败分支**：进程已退出 → 转内存镜像与事件日志；`Responding` 对无窗口进程恒为 True，不能作为判据，改用线程状态。

### Step 2 逐线程看状态与等待原因

**目的**：确认“全部线程 Suspended”这一特征，并区分调试器附加。

**命令**：

```powershell
$p = Get-Process -Id <pid>
$p.Threads | Group-Object ThreadState,WaitReason |
  Select-Object Count,Name | Sort-Object Count -Descending
($p.Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count
```

**失败分支**：`Threads` 集合为空（权限不足或进程已受保护）→ 以 SYSTEM 运行或用内核工具；若 `WaitReason` 为 `UserRequest` 而非 `Suspended`，优先怀疑调试器。

### Step 3 采集内存镜像并枚举挂起线程

**目的**：在进程无法交互时，从物理内存恢复线程与句柄。

**命令**：

```powershell
winpmem_mini_x64_rc2.exe mem.raw
python vol.py -f mem.raw windows.pstree
python vol.py -f mem.raw windows.suspended_threads
python vol.py -f mem.raw windows.handles --pid <werfault_pid>
```

**失败分支**：`windows.suspended_threads` 报错无输出（Tracepoint 复盘遇到过）→ 换 MemProcFS 的 `forensic` 模式或直接解析 `EPROCESS.ThreadListHead`；镜像不完整 → 标注“内存证据缺失”，不要用磁盘日志推断线程状态。

### Step 4 复核句柄访问掩码与调用栈

**目的**：把“挂了谁”落实到具体句柄与权限位，形成可复现结论。

**命令**：

```powershell
python vol.py -f mem.raw windows.handles --pid <werfault_pid> |
  Select-String -Pattern "Process|Thread"
python vol.py -f mem.raw windows.malfind --pid <target_pid>
```

**失败分支**：Volatility 句柄插件对高版本 Windows 结构偏移不匹配 → 用 MemProcFS `-forensic 1` 的 handle 输出；拿不到调用栈 → 用符号服务器补齐 `dbghelp.pdb` 后重跑。

### Step 5 固化时间线与检测规则

**目的**：把单点发现变成可复用判据，回答“冻结了多久、影响了哪些遥测”。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=10} -MaxEvents 200 |
  Where-Object { $_.Message -match 'WerFaultSecure' } |
  Select-Object TimeCreated,@{n='Msg';e={$_.Message.Substring(0,200)}}
Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Windows Error Reporting'} -MaxEvents 50 |
  Select-Object TimeCreated,Id,Message
```

**失败分支**：Sysmon 未部署 → 退回安全产品自身遥测与 `Microsoft-Windows-Kernel-Process`；事件日志被清 → 从内存镜像的 `CmKey` 恢复日志文件元数据（未验证可行性，需实测）。

## 常见变体与绕过

1. **换宿主**：不用 WerFaultSecure，改挑其它 PPL/高权限组件作为挂起代理，规则里的进程名就失效。
2. **不挂起 dump 线程**：直接对目标反复调用 `SuspendThread`，不依赖 WER，只需 `THREAD_SUSPEND_RESUME`。
3. **挂起整个 Job**：Windows 8+ 支持对 Job object 整体挂起，一次冻结一组进程，句柄痕迹更集中。
4. **只冻关键线程**：不冻全部，只冻 EDR 的扫描线程或上报线程，让产品“看起来正常”但功能残缺。
5. **先挂起再改内存**：冻结后 patch 内存中的检测逻辑，解冻后行为恢复，磁盘与日志都不留痕。
6. **利用 `/cancel`**：让 dump 主动失败，但线程仍停在挂起态，形成“无 dump 文件的冻结”。
7. **循环短挂起**：每次挂起数秒后恢复，避开“长时间 Suspended”阈值，靠高频采样才看得出。
8. **快照式冻结**：VM 层 pause 虚拟机，guest 内无任何线程事件；只能靠宿主侧证据（未验证）。
9. **签名组件滥用**：用其它微软签名的 dump/调试组件（如 `procdump` 的签名版）做类似事，命令行特征不同。
10. **时间窗口放大**：把恢复动作放到定时任务里延后执行，冻结窗口跨越取证响应时间。
11. **伪装成调试会话**：用 `DebugActiveProcess` 让目标进入被调试状态，线程同样停住，但进程的 `DebugPort` 与调试对象句柄会暴露真实路径。
12. **换 dump 类型拉长窗口**：`MiniDumpWithFullMemory` 这类全内存转储耗时更长，冻结窗口随之变长；反过来，窗口长度也能反推攻击者用了哪种转储类型。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `Get-Process` / `Get-CimInstance Win32_Process` | 进程与命令行 | 原生，无需额外部署 |
| `Get-WinEvent` | Sysmon/Application 日志 | 需相应日志启用 |
| Process Explorer | 线程栈与挂起状态 | 需 Sysinternals |
| `winpmem` | 内存镜像 | 只读采集 |
| Volatility3 | `windows.suspended_threads` / `handles` | 插件对版本敏感 |
| MemProcFS | 内存文件系统化浏览 | `-forensic` 模式更全 |
| `tasklist /v` / `wmic process` | 快速核对 | 老系统兼容 |
| Elastic 预置规则 | 命令行+进程访问检测 | 需 Elastic Defend 或等效遥测 |
| `procexp` 的 Threads 视图 | 直观确认 Suspended | 现场响应友好 |
| `handle.exe` | 枚举句柄与权限 | 需 Sysinternals |
| ETW `Kernel-Process` | 线程创建/退出事件 | 可作为旁路证据 |

只读脚本（PowerShell，列出“全部线程挂起”且与 WerFault 同期的进程）：

```powershell
# 只读：找出线程全为 Suspended 的进程，并标注是否有 WerFault* 同时存活
$wer = Get-Process WerFaultSecure,WerFault -ErrorAction SilentlyContinue
$suspects = foreach ($p in Get-Process) {
    $threads = @($p.Threads)
    if ($threads.Count -eq 0) { continue }        # 受保护或无权限读取
    $susp = @($threads | Where-Object { $_.WaitReason -eq 'Suspended' })
    if ($susp.Count -eq $threads.Count) {
        [pscustomobject]@{
            Pid        = $p.Id
            Name       = $p.ProcessName
            Threads    = $threads.Count
            StartTime  = $p.StartTime
            HasWerPeer = [bool]$wer
        }
    }
}
$suspects | Sort-Object StartTime | Format-Table -AutoSize
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把空闲当挂起 | CPU 为 0 就判冻结 | 看 `WaitReason`，空闲是 `Executive`/`UserRequest` |
| 忽略调试器 | 线程也 Suspended | 检查 `DebugPort` 与 `BeingDebugged` |
| 只信事件日志 | “最后一条之后无异常” | 线程被冻时缓冲区不 flush，必须用内存镜像 |
| 认为杀进程可解 | 任务管理器结束无效 | 挂起跟随句柄，需释放句柄或重启 |
| 把正常 WER 判恶 | 崩溃时也有 WerFaultSecure | 正常转储秒级完成，且命令行不含手工句柄 |
| 只看进程名 | 变体换宿主就漏 | 以“访问掩码含 0x800 + 目标为安全产品”为主判据 |
| 内存插件报错即放弃 | `suspended_threads` 无输出 | 换 MemProcFS 或手工遍历 `ThreadListHead` |
| 忽略残留小文件 | 只找 dump 文件 | 搜 `%TEMP%` 下 `dump_*.txt`、`t.txt` |

## 进阶方向

- **PPL 攻击面系统化梳理**：把可被用作“高权限代理”的签名组件做成清单，逐个给出可观测特征（未验证）。
- **挂起检测的内核实现**：在 `NtSuspendThread` 与 `KeSuspendThread` 上加回调，统计挂起时长分布，形成基线告警。
- **遥测完整性证明**：用单调序号（如 ETW 事件序号、EDR 批次号）证明“没有写出”而非“没有发生”。
- **跨层时间对齐**：把内核线程事件、Sysmon、产品遥测三条时间轴对齐，定位冻结窗口的精确边界。
- **响应侧韧性**：让看门狗监控“线程存活”而不只是“进程存活”，避免 SCM 语义盲区。
- **采集器自保**：用只读句柄、独立进程与独立会话采集，避免与被查进程共享同一挂起风险（工程细节未验证）。

## 参考来源

- [Zero Salarium：EDR-Freeze Puts EDRs & Antivirus Into Coma](https://www.zerosalarium.com/2025/09/EDR-Freeze-Puts-EDRs-Antivirus-Into-Coma.html) （访问于 2026-12-14）
- [Elastic 预置规则：Potential EDR-Freeze via WerFaultSecure Abuse](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_edr_freeze_via_werfaultsecure) （访问于 2026-12-14）
- [Tracepoint：EDR-Freeze 内存取证复盘](https://itamarhall.github.io/Tracepoint/blog/writeups/edr-freeze-investigation/) （访问于 2026-12-14）
- [HarfangLab：EDR-Freeze 自动防护](https://www.harfanglab.io/blog/product/edr-freeze-auto-protection) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001：Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [Microsoft Learn：MiniDumpWriteDump](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump) （访问于 2026-12-14）
- [Microsoft Learn：SuspendThread](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-suspendthread) （访问于 2026-12-14）
- [MemProcFS 项目](https://github.com/ufrisk/MemProcFS) （访问于 2026-12-14）
- [Volatility3 项目](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
