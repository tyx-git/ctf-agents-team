---
title: "CTF Forensics - AMSI provider 禁用与 patchless AMSI"
categories: ["forensics"]
topics:
  - "AMSI 进程内三段链：amsi.dll 加载、provider 初始化、送检回调"
  - "Providers 与 InprocServer32 两跳注册表及断链后果"
  - "硬件断点 patchless 路径的 DR0/VEH 机制与前置条件"
  - "「脚本全文在、检测为零」的交叉验证与缺口定位"
  - "AMSI 相关版本窗口与 2026 年失效分层"
signals:
  - "`HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers` 子键缺失，或其 InprocServer32 指向不存在的 Platform 目录"
  - "脚本宿主已加载 `amsi.dll`（Sysmon EID 7）但从未加载 `MpOav.dll`"
  - "PowerShell 4104 有完整脚本块，Defender 1116/1117 在窗口内为 0"
  - "`CONTEXT.Dr0` 落在 amsi.dll 映像范围内（需内核或跨线程读取）"
  - "`NtSetContextThread` 类线程上下文操作出现在脚本宿主进程"
  - "`SOFTWARE` hive 的 `AMSI\\Providers` 键 LastWrite 落在攻击窗口且无对应配置事件"
  - "同一脚本在 4688 命令行与 4104 中都可见，却没有任何扫描侧记录"
load_when: "目标机上脚本内容完全可见但杀软检测为零、或内存镜像里脚本宿主加载了 amsi.dll 却没有 provider DLL，需要判断是注册表断链、内存补丁还是硬件断点致盲，并给出可验证的缺口结论时加载本文"
---

# CTF Forensics - AMSI provider 禁用与 patchless AMSI

> **适用版本**：Windows 10 1507 以上 / Windows 11 22H2–25H2；AMSI 随 Windows 10 引入，provider 两跳注册结构至今未变；硬件断点路径要求 x64 且在同一进程内执行。
> **最后更新**：2026-12-14
> **覆盖**：AMSI 在进程内的三段链、两跳注册表的断点位置、三种致盲形态（注册表断链、内存补丁、硬件断点）的原语与前置条件，以及「脚本全文在、检测为零」如何被证明。
> **参考**：Microsoft AMSI 文档、`AmsiScanBuffer` 与 `AMSI_RESULT` 参考、CrowdStrike 2025 年 patchless AMSI 分析、MITRE T1562.001。
> **边界**：本文只写「送检被切断后如何取证」。AMSI provider 的正常实现与注册细节见 `misc-windows-amsi-provider`；各类绕过手法的横向对比与可用性见 `misc-windows-amsi-bypass-current`。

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

AMSI 的致盲有两个反直觉的性质，决定了取证方法：**第一，provider 缺失不会让 `AmsiInitialize` 失败**——它照样返回成功，只是 provider 列表为空，于是每次送检都「干净」返回；**第二，切断送检完全不阻碍脚本执行**，4104 该记还是记。所以「脚本全文在日志里、检测一条都没有」不是「脚本无害」，而是本文要拆的缺口。

| # | 观察到的现象 | 更可能的机制 | 下一步验证 |
|---|---|---|---|
| 1 | `AMSI\Providers` 键存在但子键为 0 | provider 注册被删 | 查 `SOFTWARE` hive 的键 LastWrite 与空闲单元残留 |
| 2 | Providers 子键在，但 InprocServer32 指向不存在的 `Platform\<旧版本>` 目录 | 路径被改到失效位置（比删键更隐蔽） | 读取该值并与实际 `Platform` 目录比对 |
| 3 | 32 位宿主无检测，64 位宿主正常 | 只改了 `WOW6432Node` 分支 | 分别查 64 位与 32 位两套注册表视图 |
| 4 | 进程已加载 `amsi.dll`，但没有 `MpOav.dll` | 初始化时 provider 链断，DLL 从未被加载 | Sysmon EID 7 按进程过滤，看两个 DLL 的加载顺序 |
| 5 | `.text` 有私有页且首字节变化 | 内存补丁 `AmsiScanBuffer` | 与磁盘 `amsi.dll` 分段哈希对比 |
| 6 | `.text` 完全干净，但扫描永不发生 | 硬件断点（DR0 指向 `AmsiScanBuffer`） | 跨线程读 `CONTEXT.Dr0`，落在 amsi 映像范围即命中 |
| 7 | PowerShell 4104 有全文，1116 为 0，但网络/文件证据齐全 | 送检被切断而非行为未发生 | 三源对齐：4104 文本、Sysmon EID 11、EID 3/22 |
| 8 | 脚本宿主是 `powershell.exe` 且命令行带 `-Version 2` | PSv2 引擎既不接 AMSI 也不接 4104 | 4688 命令行 + EID 400 的 `HostVersion` 字段 |

Triage 的顺序应当是「先看注册表链、再看模块加载链、最后看线程上下文」：注册表链是持久化且可离线验证的，模块加载链在内存镜像里最直观，线程上下文最贵（要么有内核可见性，要么能跨进程读线程）。顺序反了会在「到底是没送检还是没检出」上原地打转——而这两者的取证结论完全不同：前者是攻击，后者是漏报。

一个必须提前建立的判据：**AMSI 只负责「送检」，不负责「记录」**。它不产生事件日志，检测结果通过 provider（Defender）转成 1116/1117。因此「AMSI 有没有工作」在日志侧永远是间接证据，必须靠模块加载、内存状态、以及「本该出现的检测」这三类旁证。

## 核心知识点

### 进程内三段链：加载、初始化、送检

AMSI 不是服务，是**每个进程各自加载的一份 DLL**。三段链的每一段都可以被打断，且打断后的现象不同：

| 段 | 动作 | 依赖 | 被打断后的现象 |
|---|---|---|---|
| 加载 | 宿主调用 `LoadLibrary("amsi.dll")` | 宿主自身逻辑（PowerShell/WSH/Office/VBA） | 若宿主根本不加载，则整条链不存在；此时看 EID 7 有无 `amsi.dll` |
| 初始化 | `AmsiInitialize(appName)` 枚举 provider 并 `CoCreateInstance` | `HKLM\SOFTWARE\Microsoft\AMSI\Providers` 与 CLSID 两跳 | 成功但 provider 为空 → 后续全部返回 CLEAN |
| 送检 | `AmsiScanBuffer(buffer, len, name, session, &result)` | provider 的 `IAntimalwareProvider::Scan` | 若函数被 patch 或提前返回，provider 根本不被调用 |

送检结果的语义要记准，否则会把「被管理员阻断」误判成「检出」：`AMSI_RESULT_CLEAN = 0`、`AMSI_RESULT_NOT_DETECTED = 1`、`AMSI_RESULT_BLOCKED_BY_ADMIN_START = 0x4000` 到 `0x4FFF` 为管理端阻断区间、`AMSI_RESULT_DETECTED = 0x8000` 及以上为检出。宿主通常按 `>= 0x8000` 判定拦截，所以把返回值改成 0 和改成 1 在效果上等价，但内存里的痕迹不同（0 更像「正常干净」）。

哪些宿主会走这条链，直接决定题目里该找哪个进程：`powershell.exe`、`pwsh.exe`、`wscript.exe`/`cscript.exe`、`mshta.exe`、Office 的 VBA 宿主、以及 .NET Framework 4.8 之后对内存程序集加载的接入（后者的覆盖范围随版本变化，`未验证` 具体边界）。PowerShell 2.0 引擎在这条链之外——它早于 AMSI，这构成了后面「降级即双盲」的基础。

### 两跳注册表：为什么删一跳就够

provider 的发现是标准 COM 两跳：

```
第 1 跳：HKLM\SOFTWARE\Microsoft\AMSI\Providers\{CLSID}
         └─ 子键名 = CLSID，默认值 = provider 显示名
第 2 跳：HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32
         └─ 默认值 = provider DLL 的绝对路径
```

Defender 的 provider DLL 位于版本化目录 `C:\ProgramData\Microsoft\Windows Defender\Platform\<平台版本>\MpOav.dll`。这个「版本化目录」是取证上的关键：平台每次升级都会换目录名，**旧路径自然失效**，所以「InprocServer32 指向一个不存在的 Platform 目录」既可能是攻击者改的，也可能是升级残留——必须用目录的实际存在性与 `MpOav.dll` 的文件时间来判断，不能只看字符串。

断链有三种粒度，残留各不相同：

- **删第 1 跳子键**：Providers 下少一个子键。父键 LastWrite 变化，空闲单元里可能残留旧子键名（可被 hive 级雕复恢复）。最容易被 `reg query` 一眼看穿。
- **删第 2 跳的 `InprocServer32`**：CLSID 键还在，Providers 键也还在，但 `CoCreateInstance` 失败。这种断法在「只看 Providers」的检查里完全隐形，必须解析到第 2 跳。
- **改第 2 跳路径**：指向不存在的目录或一个无害 DLL。键结构完整，属于「配置错误」伪装，最难判，只能靠「该 DLL 是否被加载过」反证。

32 位宿主走 `WOW6432Node` 分支，两套视图独立。只改一套会造成「32 位无检测、64 位正常」的诡异现象，这是 CTF 里常见的半盲设计。

### 禁用之后的静默语义：为什么「没检测」不等于「没送检」

provider 为空时，`AmsiInitialize` 返回 `S_OK`，`AmsiScanBuffer` 直接返回 `AMSI_RESULT_CLEAN`，**没有任何错误码、没有任何事件**。这意味着：

1. 脚本照常执行，4104 照常记录全文，AMSI 侧零输出。
2. 没有任何「AMSI 被禁用」的事件。Defender 的 5007（配置变更）只在它自己的配置面变化时产生，删 AMSI provider 键不在其列。
3. 唯一可靠的正面证据是**模块加载链**：宿主加载了 `amsi.dll` 却从未加载 `MpOav.dll`。`MpOav.dll` 是在 provider 实例化时才被 `LoadLibrary` 的，provider 为空就不会加载，这个先后关系很硬。

由此得到第一条可写进报告的推论：**在同一个脚本宿主进程里，`amsi.dll` 已加载 + `MpOav.dll` 未加载 + 4104 有脚本内容 = 送检链断在 provider 发现阶段**。反过来，如果两个 DLL 都加载了而仍无检测，问题就在更后面（内存补丁、硬件断点、或脚本本身无害），需要换证据。

还要注意一个「假缺口」：Defender 在被动模式（第三方 AV 注册后）或平台更新窗口内，provider 可能短时不可用。判断依据是 `Get-MpComputerStatus` 的 `AMRunningMode` 与 `AMServiceEnabled`，以及平台目录的时间戳——不能把运维窗口当成攻击。

### patchless 路径：DR0 + VEH 的机制与前置条件

硬件断点是 x86 调试设施：每个线程有 `Dr0`–`Dr3` 四个地址寄存器、`Dr6` 状态、`Dr7` 控制。把 `Dr0` 指向 `amsi!AmsiScanBuffer`、`Dr7` 打开对应的 local breakpoint（`L0=1`，`RW0=00` 执行断点，`LEN0=00` 一字节），执行到该地址时 CPU 触发 `EXCEPTION_SINGLE_STEP`，进程内注册的向量化异常处理器（`AddVectoredExceptionHandler`）先于任何 `__try/__except` 拿到控制权，此时把 `Rip` 改成返回地址、`Rax` 写成 `AMSI_RESULT_CLEAN`，再 `NtContinue` 恢复执行——`AmsiScanBuffer` 一条指令都没执行，`.text` 一个字节都没改。

前置条件与限制，逐条对应取证判据：

- **必须同进程**：调试寄存器是线程私有的，无法从外部进程给别人的线程设断点（除非已有 `THREAD_SET_CONTEXT` 且目标线程可被挂起）。所以这条路径只能用于脚本宿主自身被控的场景（宏、注入、`Invoke-Expression` 之类）。
- **必须逐线程设置**：新线程不会继承 `Dr0`，线程池线程尤其容易漏。漏设的线程会正常送检，形成「部分脚本被检出、部分没有」的斑驳现象——这本身就是判据。
- **对 `.text` 无改动**：内存完整性校验、分段哈希、`malfind` 全部看不出问题。这是它取代内存补丁的根本原因。
- **可被跨进程读取**：`GetThreadContext` 在持有 `THREAD_GET_CONTEXT` 句柄时可读目标线程的调试寄存器，所以用户态 EDR 也能扫。2025 年公开的 VEH² 一类变体正是针对这一点做规避（先探测、再决定是否设置），具体实现细节 `未验证`。

检测上要分清两类痕迹：**设置动作**（`NtSetContextThread` 作用在非自身线程、或 `AddVectoredExceptionHandler` 在脚本宿主里被调用）和**持续状态**（`Dr0` 落在 `amsi.dll` 映像范围）。前者是瞬时的，需要 ETW-TI 这类内核可见性；后者是稳态的，只要能在任意时刻读到线程上下文就能定案。CTF 给内存镜像时只能拿到后者，所以题目通常会在镜像里留下一个「线程的 Dr0 指向 amsi 段」的稳态特征。

### 检测面：四条互相独立的交叉线

| 交叉线 | 数据源 | 能证明什么 | 不能证明什么 |
|---|---|---|---|
| 注册表链 | `SOFTWARE` hive、`AMSI\Providers` 与 CLSID | provider 是否还在、路径是否有效 | 进程内是否真的用了它 |
| 模块加载链 | Sysmon EID 7、`dlllist` | 宿主是否走到 provider 实例化 | 实例化后是否被 patch |
| 内存状态 | 分段哈希、`malfind`、线程上下文 | 是否有补丁、是否有硬件断点 | 断点是否在关键时刻生效 |
| 行为缺口 | 4104 全文 + 1116/1117 缺失 + 文件/网络证据 | 送检被切断的效果 | 具体是哪一种切断方式 |

四条线要**至少两条同向**才能定案。单看「没有 1116」是最弱的，因为漏报、排除项、样本无害都会造成同样现象。反过来，如果注册表链完好、模块链完好、内存干净、仍然无检测，那结论应当是「该脚本本身没有触发检测」，而不是「AMSI 被致盲」——这个区分是这类题的核心得分点。

补充一条常被忽略的旁证：`MpOav.dll` 的**签名与版本**。攻击者若把第 2 跳指向一个自制的「永远返回 CLEAN」的代理 DLL，模块列表里会出现一个非 Microsoft 签名、路径不在 `Platform` 目录下的 DLL。这比删键更隐蔽，但模块链上更显眼。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| Windows 10（2015）引入 AMSI | provider 两跳注册结构确立 | 结构未变，仍是所有分析的基线 |
| PowerShell 5.0 / WMF 5（2016）接入 AMSI 与 4104 | 脚本内容与送检同时可见 | 仍有效；两条管道互相独立，这是「单点抑制会露馅」的根源 |
| 2018–2020 内存补丁 `AmsiScanBuffer` 主流 | 改首字节即可让扫描短路 | 基本失效：厂商以内存扫描与已知补丁形态覆盖，且改动留下的私有页极易定位 |
| .NET Framework 4.8（2019）为内存程序集加载接入 AMSI | 反射加载也被送检 | 覆盖范围随宿主与版本变化，边界 `未验证` |
| 2022 起硬件断点（DR0+VEH）公开 | 无代码改动即可致盲，成为主流 | 2026 年仍是最可靠的一类，代价是必须同进程且逐线程设置 |
| 2024–2025 VEH² 一类变体 | 规避「DR 被枚举」的检测 | 公开细节有限，`未验证` 具体规避手段 |
| Windows 11 24H2 / Server 2025（2024）移除 PSv2 引擎 | `-Version 2` 双盲路径大幅收窄 | PSv2 在多数新装环境不可用；老系统仍是有效缺口，需按版本判断 |
| 2025–2026 Defender 平台版本化目录 | `MpOav.dll` 路径随平台版本变化 | 旧路径失效成为常态噪声，判「路径被改」必须先排除升级残留 |

读这张表的关键：**越靠上的机制越依赖「留下字节改动」，越靠下的越依赖「运行时状态」**。2026 年做这类题，若目标机是 24H2 且 PSv2 已移除，那么「降级双盲」这条解释直接不成立，剩下的只能在注册表链、内存补丁、硬件断点三者里选，而这三者的证据位置完全不同，选错就白做。

## 攻击链与解题流程

### Step 1 确认宿主与送检链是否存在

**目的**：先确定「该有 AMSI 的进程」到底有没有加载 AMSI，避免在错误的进程上找缺口。

**命令**：

```powershell
# 1) 进程侧：哪些进程加载了 amsi.dll / MpOav.dll
Get-Process | Where-Object { $_.Modules.ModuleName -contains 'amsi.dll' } |
  Select-Object Id, ProcessName, @{n='MpOav';e={ ($_.Modules.ModuleName -contains 'MpOav.dll') }}

# 2) 注册表侧：provider 两跳
reg.exe query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /s
reg.exe query "HKLM\SOFTWARE\Classes\CLSID" /f "MpOav.dll" /s /d

# 3) 32 位视图
reg.exe query "HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers" /s
```

**失败分支**：`Get-Process | ... Modules` 对受保护进程会抛「访问被拒绝」，需要逐个 `try/catch`；若目标进程已退出，只能转向内存镜像（`windows.dlllist`）或 Sysmon EID 7 历史。注册表查询返回「系统找不到指定的注册表项」时，先确认是不是 32/64 位视图搞错，再确认是不是真的被删。

### Step 2 判断断点在第几跳

**目的**：把「provider 不可用」拆成「第 1 跳缺失」「第 2 跳缺失」「路径失效」三种，因为三者的取证结论和恢复难度不同。

**命令**：

```powershell
$clsid = (Get-ChildItem "HKLM:\SOFTWARE\Microsoft\AMSI\Providers").PSChildName
foreach ($c in $clsid) {
  $p = "HKLM:\SOFTWARE\Classes\CLSID\$c\InprocServer32"
  if (Test-Path $p) {
    $dll = (Get-ItemProperty $p).'(default)'
    [pscustomobject]@{
      Clsid = $c
      Dll   = $dll
      Exist = Test-Path -LiteralPath $dll
      Ver   = if (Test-Path -LiteralPath $dll) { (Get-Item $dll).VersionInfo.FileVersion }
    }
  } else {
    [pscustomobject]@{ Clsid = $c; Dll = '<第 2 跳缺失>'; Exist = $false; Ver = $null }
  }
}
```

**失败分支**：`Providers` 键为空时循环不执行，输出为空表——这本身就是结论（第 1 跳被清空）。`Test-Path` 对含通配符的路径会误判，路径里有 `[` `]` 时要用 `-LiteralPath`。若 `Dll` 字段为空但键存在，说明默认值被删，`CoCreateInstance` 同样失败，属于「半缺失」。

### Step 3 制造缺口（三种粒度，按前置条件选）

**目的**：在可控时间点切断送检，并记录 t0 与采用的方式（方式决定后面能查到什么）。

**命令**：

```powershell
# 前置：管理员 + 确认 Tamper Protection 状态
Get-MpComputerStatus | Select-Object AMRunningMode, IsTamperProtected

# 方式 A：备份后删除第 1 跳子键（最直观，残留最大）
reg.exe export "HKLM\SOFTWARE\Microsoft\AMSI\Providers" C:\Windows\Temp\amsi_providers.reg /y
reg.exe delete "HKLM\SOFTWARE\Microsoft\AMSI\Providers\{PROVIDER-CLSID}" /f

# 方式 B：只把第 2 跳路径改到不存在的目录（结构完整，更隐蔽）
reg.exe add "HKLM\SOFTWARE\Classes\CLSID\{PROVIDER-CLSID}\InprocServer32" /ve /d "C:\ProgramData\Microsoft\Windows Defender\Platform\0.0.0.0\MpOav.dll" /f
```

**失败分支**：Tamper Protection 开启时对 AMSI 相关键的写入结果随版本不同（部分版本放行、部分返回拒绝访问），失败时不要反复重试，直接转内存路径。方式 B 的「不存在的路径」若恰好被平台更新创建出来，会在下一次启动时自动恢复——这会让缺口「自己愈合」，是实际交付中最容易翻车的地方，必须在 t0 之后立刻验证 `MpOav.dll` 是否仍未被加载。

### Step 4 在缺口内送检对照并留存三源证据

**目的**：用同一段良性脚本，证明「送检被切断」而不是「脚本无害」，同时留下独立于 AMSI 的三源对照。

**命令**：

```powershell
# 良性对照脚本：内容会进 4104，但不含任何恶意行为
$demo = 'Write-Output "amsi-probe-2026"'
Invoke-Expression $demo

# 三源取证：4104 全文、模块加载、检测事件
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 20 |
  Where-Object Id -eq 4104 | Select-Object TimeCreated, @{n='Text';e={$_.Properties[2].Value}}

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 50 |
  Where-Object { $_.Id -in 1116,1117,5007 } | Select-Object TimeCreated, Id, Message
```

**失败分支**：4104 未启用时对照为空，此时改用 Sysmon EID 1（命令行含 `Invoke-Expression`）或文件证据。Defender 日志被禁用或服务不在跑时，`Get-WinEvent` 报「找不到通道」，需要先确认 `WinDefend` 服务状态——注意「Defender 不在跑」本身就是另一种解释，不能和 AMSI 致盲混为一谈。

### Step 5 取证反推：把「零检测」证明成「链路被断」

**目的**：给出可复核的结论：断点位置、缺口时间窗、以及排除「漏报」的理由。

**命令**：

```powershell
# 1) 模块加载链：amsi 已加载但 MpOav 未加载的进程
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -Oldest |
  Where-Object Id -eq 7 |
  Group-Object { $_.Properties[3].Value } |   # Image 字段
  Where-Object { $_.Name -match 'amsi\.dll|MpOav\.dll' } |
  Select-Object Name, Count

# 2) 注册表键时间（需离线 hive 或 reg 侧时间工具）
reg.exe query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /s

# 3) 分段哈希：内存 vs 磁盘
Get-FileHash C:\Windows\System32\amsi.dll -Algorithm SHA256
```

**失败分支**：EID 7 未配置 `ImageLoad` 规则时没有模块事件，改走内存镜像 `windows.dlllist`。注册表键本身不带时间戳，`LastWrite` 必须从 hive 结构解析（`reg query` 看不到），离线场景用 `hivex`/`regripper` 一类工具；活体场景可用 `SOFTWARE` hive 文件的 `$MFT` 时间做粗粒度参考。若时间解析失败，明确写「时间不可得」，不要用文件访问时间顶替键写入时间。

## 常见变体与绕过

1. **清空 Providers 子键**：最粗暴，`reg query` 直接看到空。恢复也最简单（导出即恢复），所以只适合「一次性」场景。
2. **只改 InprocServer32 路径**：结构完整，检查者若只看第 1 跳会完全漏掉。判据是「该 DLL 是否存在」与「是否被加载过」。
3. **只动 WOW6432Node**：32 位宿主盲、64 位正常。CTF 里常用来制造「部分脚本被检出」的斑驳现象。
4. **指向自制代理 DLL**：模块列表出现非 Microsoft 签名、非 `Platform` 路径的 DLL，且它必须实现 `IAntimalwareProvider` 才能被 `CoCreateInstance` 成功——签名与路径是硬指纹。
5. **内存补丁 `AmsiScanBuffer` 首部**：`.text` 私有页 + 分段哈希不一致。检测最成熟，2026 年基本只作为「教学样例」出现。
6. **硬件断点 DR0 + VEH**：无字节改动，逐线程设置。判据是线程上下文里的 `Dr0`，以及「部分线程有检测、部分没有」的斑驳。
7. **VEH² 一类变体**：先探测是否存在 DR 枚举，再决定是否设置断点（2025 年公开，细节 `未验证`）。表现为「有时有效、有时无效」，是这类题里最难判的一种。
8. **反射调用绕过函数级检查**：在托管宿主里通过反射拿到扫描函数并直接置位「已失败」标志，属于老式手法，在 .NET Framework 4.8 之后覆盖范围收窄，需按版本判断。
9. **PSv2 降级**：v2 引擎既不加载 AMSI 也不写 4104，一次降级双盲。Windows 11 24H2 起该技巧基本失效。
10. **从宿主侧移除调用**：改脚本宿主的插件/模块清单，使某类脚本根本不走 `AmsiScanBuffer`。检测面在宿主安装目录的文件时间与插件加载记录，而不是 AMSI 本身。

## 工具与脚本模板

| 工具/命令 | 用途 | 读写性质 |
|---|---|---|
| `reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /s` | 第 1 跳枚举 | 只读 |
| `reg query "HKLM\SOFTWARE\Classes\CLSID" /f "MpOav.dll" /s /d` | 反查第 2 跳 | 只读 |
| `tasklist /m amsi.dll` | 快速看哪些进程加载了 AMSI | 只读 |
| `Get-Process ... .Modules` | 模块链（含 `MpOav.dll` 是否存在） | 只读 |
| `Get-MpComputerStatus` | `AMRunningMode`、`IsTamperProtected` | 只读 |
| `Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational"` | 1116/1117/5007 检索 | 只读 |
| Sysmon EID 7 过滤 | `amsi.dll` / `MpOav.dll` 加载顺序 | 只读 |
| `sigcheck -h` / `Get-AuthenticodeSignature` | provider DLL 签名与版本 | 只读 |
| Volatility3 `windows.dlllist` | 离线模块链 | 只读 |
| Volatility3 `windows.malfind` | 私有可执行页（内存补丁） | 只读 |
| `GetThreadContext`（跨进程读 `Dr0`） | 硬件断点稳态判据 | 只读 |
| `hivex` / `regripper` / `yarp` | 离线 hive 键时间与删除残留 | 只读 |

下面是一个只读巡检脚本，一次输出「provider 两跳是否完整 + DLL 是否存在 + 签名是否可信」：

```powershell
# 只读巡检：AMSI provider 链完整性。不写注册表、不加载任何 DLL。
# 用法：powershell -NoProfile -File .\amsi_provider_audit.ps1
$ErrorActionPreference = 'Continue'
$roots = @(
  'HKLM:\SOFTWARE\Microsoft\AMSI\Providers',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers'
)

foreach ($root in $roots) {
  if (-not (Test-Path $root)) {
    Write-Output "[缺失] 第 1 跳整键不存在: $root"
    continue
  }
  $subs = Get-ChildItem $root -ErrorAction SilentlyContinue
  if (-not $subs) { Write-Output "[空] 第 1 跳下无子键: $root"; continue }

  foreach ($s in $subs) {
    $clsid = $s.PSChildName
    $key2  = "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
    if (-not (Test-Path $key2)) {
      Write-Output "[断链] $clsid 缺第 2 跳 InprocServer32"
      continue
    }
    $dll = (Get-ItemProperty $key2 -ErrorAction SilentlyContinue).'(default)'
    if ([string]::IsNullOrWhiteSpace($dll)) {
      Write-Output "[断链] $clsid 第 2 跳默认值为空"
      continue
    }
    $exists = Test-Path -LiteralPath $dll
    $sig = if ($exists) { (Get-AuthenticodeSignature -LiteralPath $dll).Status } else { 'N/A' }
    $ver = if ($exists) { (Get-Item -LiteralPath $dll).VersionInfo.FileVersion } else { 'N/A' }
    # Platform 目录版本化：路径不在 Platform 下、或签名非 Valid，都值得报警
    $suspicious = (-not $exists) -or ($sig -ne 'Valid') -or ($dll -notmatch '\\Platform\\')
    $mark = if ($suspicious) { '[可疑]' } else { '[正常]' }
    Write-Output ("{0} {1} -> {2} | exists={3} sig={4} ver={5}" -f $mark, $clsid, $dll, $exists, $sig, $ver)
  }
}
```

判读规则：出现任意 `[断链]` 或 `[缺失]` 即说明送检链在 provider 发现阶段被切断；`[可疑]` 需要结合文件时间判断是攻击还是平台升级残留（升级残留的典型形态是「路径指向旧 Platform 版本 + 目录已不存在」）。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把「没有 1116」直接判成 AMSI 被致盲 | 结论与「脚本无害」无法区分 | 必须同时给出模块链或注册表链证据，单靠事件缺失不定案 |
| 只看第 1 跳就宣布 provider 正常 | 漏掉第 2 跳被改路径的情况 | 必须解析到 `InprocServer32` 并验证文件存在性 |
| 把 Platform 目录版本不匹配当成攻击 | 平台升级后旧路径天然失效 | 对比目录实际版本与 `MpOav.dll` 文件时间，看是否与升级窗口重合 |
| 混用 32/64 位注册表视图 | 「改了却没生效」或「明明没改却异常」 | 两套视图分别查，`WOW6432Node` 单独列一行 |
| 进程模块读取被拒后直接判「没加载」 | 受保护进程抛异常，被误读成缺模块 | 用 `try/catch` 区分「拒绝访问」与「不存在」，离线改用内存镜像 |
| 把 `GetLastWriteTime` 当成注册表键时间 | 拿到的是文件时间，不是键的 LastWrite | 用 hive 解析工具读键时间；活体只有文件级时间时明确标注精度 |
| 认为 4104 能证明送检发生 | 两条管道完全独立 | 4104 只证明脚本内容，送检要看模块链与检测事件 |
| 硬件断点判据只查主线程 | 线程池线程漏设，形成斑驳检测 | 枚举全部线程的 `Dr0`，或解释「为何只有部分脚本被检出」 |

## 进阶方向

1. **DR 枚举的可靠性边界**：`GetThreadContext` 在不同保护级别进程上的可用性差异，以及它对「正在运行」线程的读取一致性（可能需要先挂起），`未验证`。
2. **VEH² 的探测逻辑**：公开资料只给出「规避 DR 检查」的结论，具体探测信号与反制方式 `未验证`，可作为复现课题。
3. **代理 DLL 路径的可行性**：自制 `IAntimalwareProvider` 实现需要满足的接口与注册条件，以及签名检查在 `CoCreateInstance` 阶段是否介入，`未验证`。
4. **AMSI 与 ETW-TI 的交叉**：内核态能否观测到 `AmsiScanBuffer` 的调用次数，从而给出「送检次数为零」的正面证据。
5. **平台版本化目录的取证价值**：把 `Platform\<ver>` 目录的创建/删除时间做成时间线，用于区分「升级残留」与「定向改路径」。

## 参考来源

- [Antimalware Scan Interface (AMSI) 门户](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) （访问于 2026-12-14）
- [AmsiScanBuffer 函数](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer) （访问于 2026-12-14）
- [AMSI_RESULT 枚举](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result) （访问于 2026-12-14）
- [CrowdStrike：patchless AMSI bypass 分析](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [AddVectoredExceptionHandler 函数](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler) （访问于 2026-12-14）
- [GetThreadContext 函数](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext) （访问于 2026-12-14）
- [wizardy0ga/Frogger：patchless AMSI 研究仓库](https://github.com/wizardy0ga/frogger) （访问于 2026-12-14）
- [Volatility 3 文档](https://volatility3.readthedocs.io/en/latest/) （访问于 2026-12-14）
