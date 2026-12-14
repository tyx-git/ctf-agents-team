---
title: "CTF Forensics - Sysmon 句柄复制与 ETW 对象篡改"
categories: ["forensics"]
topics:
  - "Sysmon 进程/驱动/私有 ETW 会话三段结构与事件来源分工"
  - "停服、杀进程、改配置、会话控制、句柄与对象篡改五类致盲路径"
  - "SystemExtendedHandleInformation 枚举到 NtDuplicateObject 的对象级原语"
  - "缺口形状判读：全盲、半盲、选择性盲的区分"
  - "Sysmon 13–15 版本窗口与 2026 年失效分层"
signals:
  - "Sysmon EID 1 在窗口内整段缺失，但 EID 4/16 与 4688 正常"
  - "`logman query -ets` 中 Sysmon 私有会话消失而 Sysmon64 仍在运行"
  - "System 日志无 7036/7034，但 Sysmon 事件流出现整齐的起点断口"
  - "Sysmon EID 10 出现对 Sysmon64.exe 的 PROCESS_DUP_HANDLE 访问"
  - "Sysmon EID 25（ProcessTampering）存在但对应 EID 1 缺失"
  - "`HKLM\\SYSTEM\\CurrentControlSet\\Services\\SysmonDrv\\Parameters\\Config` 的 LastWrite 与 EID 16 不匹配"
  - "Sysmon64.exe 的 .text 页变成私有无备份页，与磁盘副本哈希不一致"
  - "同一时段 4688 有 cmd/powershell 创建，Sysmon 侧 0 条 EID 1"
load_when: "目标主机 Sysmon 服务在跑但事件流出现整段或按 EventID 的选择性缺失，需要判断是配置过滤、停服、ETW 会话控制还是进程内对象篡改导致，并从其他证据源反推缺口窗口时加载本文"
---

# CTF Forensics - Sysmon 句柄复制与 ETW 对象篡改

> **适用版本**：Sysmon 13–15.x（2021–2026）；Windows 10 1809 以上 / Windows 11 22H2–25H2；ETW 会话控制与会话重启均需管理员（或 `SeSystemProfilePrivilege`）权限。
> **最后更新**：2026-12-14
> **覆盖**：从攻击方视角拆 Sysmon 的三段结构，逐条给出五类致盲路径的原语、前置条件与必然残留；再给出把「进程仍在但事件缺失」证明成篡改的四条证据链，含 ETW 注册句柄对象篡改与跨进程句柄复制。
> **参考**：Sysmon 官方文档、ETW 参考、`logman` 文档、MITRE T1562.006、Volatility3 文档；具体版本行为以本文「时效性」表为准。
> **边界**：本文只写「致盲原语与缺口证明」，Sysmon 事件的完整语义、Sigma 规则写法分别见 `misc-windows-edr-telemetry` 与 `misc-sigma`，不在此重复。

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

Sysmon 的「消失」从来不是一个状态，而是三种形状：**全盲**（驱动停止或服务停止，几乎所有 EventID 同时断）、**半盲**（只断用户态消费侧，网络与 DNS 事件先死，进程与文件事件还活着）、**选择性盲**（配置过滤、通道禁用、转发断链，事件看着正常但覆盖不到目标进程）。取证第一步不是找恶意文件，而是判断缺口的**形状**——形状决定机制，机制决定去哪里补洞。

| # | 观察到的现象 | 更可能的机制 | 下一步验证 |
|---|---|---|---|
| 1 | EID 1/5/11/12/13 全断，Sysmon64 进程不在，System 有 7034/7036 | 停服务或杀进程 | 7034 时间戳与最后一条 EID 的差值；EID 4 是否存在 |
| 2 | EID 1 正常，EID 3/22 整段为空 | 私有 ETW 会话被停（用户态消费者死掉） | `logman query -ets`；Sysmon64 的 PID 与启动时间 |
| 3 | 所有 EID 都在，但某类进程/路径从不出现 | 配置 include/exclude 过滤 | 读注册表 `SysmonDrv\Parameters\Config` 里的规则文本 |
| 4 | EID 1 与 4688 的时间差 >1s 且数量系统性偏少 | 通道容量覆盖、WEF 转发中断、消费侧丢弃 | 通道 `MaximumSizeInBytes`；订阅状态；两源逐条对齐 |
| 5 | 通道 `enabled: false` | `wevtutil sl <channel> /e:false` | `wevtutil gl` 输出；1102/104 是否出现 |
| 6 | Sysmon64 进程仍在，但 EID 10 记录到对它的 `PROCESS_DUP_HANDLE` 访问 | 句柄复制前的探测/准备 | 4688 命令行、调用方进程的父子链、掩码 0x40 |
| 7 | Sysmon64 的 `.text` 页为私有无备份页 | 进程内 `EtwEventWrite` 一类函数被改写 | 内存镜像 `malfind` + 磁盘副本哈希对比 |
| 8 | 堆上 ETW 注册结构 `IsEnabled=0` | 注册句柄对象篡改（无代码补丁） | 与同 build 正常进程的同结构对比 |
| 9 | 服务 running 但 `fltmc filters` 里没有 385201 的 `SysmonDrv` | 驱动被单独卸载/未加载 | EID 6（驱动加载）有无；`sc query SysmonDrv` |
| 10 | Sysmon 时间戳出现回退或整齐跳跃 | 时钟侧伪造或采集侧改包 | 与 4688、文件系统 `$MFT` 时间三方对齐 |

Triage 的固定顺序是「先自证、再对管道、最后对驱动」：先看 Sysmon 有没有被改动过自己（EID 4/16/255、服务 7036、配置键时间），再看事件管道是否通畅（通道大小、转发订阅、会话名单），最后才看内核侧（驱动是否加载、minifilter 高度是否在、回调是否生效）。顺序颠倒会在「事件缺失」上浪费大量时间，因为三者都会表现成「没有日志」。判断闸门可以写成一句可执行的话：**如果 EID 1 缺失而 `SysmonDrv` 仍在运行且高度 385201 仍在，那么用户态的任何篡改都无法解释这个缺口**——EID 1 是驱动用内核 `EtwWrite` 直接写进通道的，用户态进程既不能拦截也不能撤销它。此时只剩两种解释：配置把该进程过滤掉了，或者内核侧被干预。这条闸门把排查范围从「十几种可能」压缩到「两种」，是后面所有步骤的基础。

## 核心知识点

### Sysmon 的三段结构与事件来源分工

Sysmon 不是一个进程，而是**服务进程 + 内核驱动 + 若干私有 ETW 会话**的组合，三段各有独立的事件来源，这正是「半盲」能够存在的原因：

| 组件 | 实体 | 负责的事件 | 被打掉后的现象 |
|---|---|---|---|
| 用户态服务 | `Sysmon64.exe`（32 位安装为 `Sysmon.exe`） | DNS 消费、网络事件消费、配置装载、服务状态事件 | EID 22/3 断，EID 4 停止产生 |
| 内核驱动 | `SysmonDrv.sys`，minifilter 高度 **385201** | 进程/线程/镜像/文件/注册表/管道/驱动加载 | EID 1/5/6/7/11/12/13/14/17/18/23/26–29 全断 |
| 私有 ETW 会话 | 名称随版本，常见 `SysmonDnsEtwSession`、`SysmonNetEtwSession` | 从 DNS Client / TCPIP provider 拉取事件 | 仅 EID 3/22 断，其余照常 |

驱动侧的实现可归纳为四类回调，取证时要能把「哪一类事件没了」映射回「哪一类回调没了」：

- 进程/线程通知：`PsSetCreateProcessNotifyRoutineEx` → EID 1、5。
- 镜像加载通知：`PsSetLoadImageNotifyRoutine` → EID 6（驱动）、7（DLL/EXE）。
- 对象回调：`ObRegisterCallbacks` → EID 10（ProcessAccess，含 `GrantedAccess` 掩码）。
- 微过滤与注册表回调：`FltRegisterFilter` → 文件类 EID；`CmRegisterCallbackEx` → EID 12/13/14。
- 定时轮询：WMI 永久订阅 → EID 19/20/21。

关键结论：**EID 1 由内核直接 `EtwWrite`，用户态拿不到也改不了**。攻击方在用户态能做的只有三件事——让驱动不再被调用（停服务/卸驱动）、让驱动调用后不写（改配置过滤）、让通道收不到（禁通道/断转发）。把这三件事和「进程内 ETW 篡改」区分开，是本文全部分析的骨架。

### 五类致盲路径：改的是什么，留下什么

| 路径 | 具体动作 | 进程是否还在 | 事件形态 | 最硬的残留 |
|---|---|---|---|---|
| 停服务 | `sc stop Sysmon64` 或 `sc stop SysmonDrv` | 进程退出/驱动卸载 | 全断 | 7036/7034、EID 4、服务控制管理器记录 |
| 杀进程 | 结束 `Sysmon64.exe` | 进程不在，驱动可能仍在 | 22 断，其余在 | 7034、EID 255、WER 报告 |
| 改配置 | 覆盖 `SysmonDrv\Parameters\Config` 或 `sysmon64 -c` | 全在 | 选择性缺失 | EID 16、配置键 LastWrite、规则文本 |
| 会话控制 | 停私有 ETW 会话（`logman stop` 或 `NtTraceControl`） | 全在 | 3/22 断 | 会话停止记录、会话名单缺项、进程重启时间 |
| 对象/句柄 | 改注册句柄 `IsEnabled`、复制句柄跨进程写 | 全在 | 该进程对特定 provider 静默 | 堆结构差异、EID 10、内存页属性 |

前两条是「暴力」，代价是日志里出现非常干净的一次终止记录；后三条是「静默」，代价是必须精确知道结构或名字。CTF 题里如果只给内存镜像，暴力路径几乎必然留 WER/Sysmon EID 4，反而是静默路径更难判——所以题目常把「事件缺失」和「进程仍在」同时给出，考的就是后面第四节。

### 两种对象级原语：注册句柄的 EnableMask 与跨进程句柄复制

**原语 A：注册句柄对象篡改（进程内，无代码补丁）。** ETW 的 `EventRegister` 返回的 `REGHANDLE` 在现代 Windows 上指向 ntdll 在该进程堆上分配的注册结构，`EtwEventWrite` 家族在写入前会检查该结构里的 `ProviderEnableInfo`（`IsEnabled`/`Level`/`EnableMask`）。把 `IsEnabled` 清零，该 provider 在这个进程里的事件就全部静默丢弃，而 `amsi.dll`、`ntdll` 的 `.text` 一个字节都没变。

- 前置条件：必须在目标进程内执行（脚本宿主、注入、或该进程自己的插件），跨进程写堆结构需要 `PROCESS_VM_WRITE|PROCESS_VM_OPERATION` 且要定位结构地址。
- 结构布局随 build 变化，字段偏移必须以目标 build 的符号为准，**具体偏移未验证，不要硬编码**。
- 边界：只影响**该进程自己发出**的事件。Sysmon 的 EID 1 从内核发出，不受影响；这也意味着拿这条原语去解释「Sysmon EID 1 缺失」是错的。

**原语 B：跨进程句柄复制。** 先 `NtQuerySystemInformation(SystemExtendedHandleInformation)`（信息类 64）枚举全系统句柄，按 `UniqueProcessId` 过滤出目标进程，再按对象类型索引筛出 ETW 相关对象（会话、注册表项、事件对象），最后用 `DuplicateHandle`（目标进程需 `PROCESS_DUP_HANDLE`）把句柄复制到自己进程。

- 对象类型索引**随 build 变化**，不能硬编码；判据应放在对象名/类型名而不是索引值上。
- 复制到句柄之后能做的事分两种：会话类对象可用于 `NtTraceControl` 的控制操作（查询/停止/更新），注册类对象多数只能读——想改内容还得回到 `VM_WRITE` 路径。
- 对 Sysmon 而言，这条路径的价值不是「让 EID 1 消失」，而是**打开 Sysmon64 拿它的配置与会话状态**，或者为后续跨进程补丁做准备。EID 10 会忠实记录这次打开，掩码里 `0x40`（`PROCESS_DUP_HANDLE`）是最直接的判据。

这两条原语在 2024–2026 的公开致盲方法论里被反复组合：先复制句柄确认目标结构，再决定是停会话（最干净，但会话停止有记录）还是改进程内结构（最隐蔽，但只覆盖单进程）。取证方要证明的是**哪一种**，因为三种的补洞位置完全不同。

### ETW 会话控制与其可见边界

会话控制的原语层是 `NtTraceControl` 的查询/停止/更新三类操作，工程层是 `logman query -ets` 与 `logman stop <name>`。要点：

1. **能列出不等于能停**。列出活动会话只需要读权限，停止需要管理员或 `SeSystemProfilePrivilege`；非管理员执行 `logman query -ets` 会直接报 `Access is denied`，这不代表会话不存在——这是最常见的误判。
2. **停会话不写 Sysmon 事件**。Sysmon 只在服务状态变化时写 EID 4；会话被外力停掉时它并不知情，所以「EID 4 缺失 + 事件流断」恰恰是外力停会话的指纹，而不是「服务被正常停止」。
3. **通道禁用是另一层**。`wevtutil sl <channel> /e:false` 让通道不再接收写入，事件在产生端就被丢弃，`wevtutil gl` 会显示 `enabled: false`。它既不留 1102（那是清空日志），也不留 104，只在通道配置里留痕。
4. **重启的代价**。任何「恢复」动作都会制造第二条断口：重启服务写 EID 4、重载配置写 EID 16、重装驱动写 7045/7040。攻击链里最容易被抓的不是致盲本身，而是恢复时那一下。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| Sysmon 8（2018）配置迁到注册表 `SysmonDrv\Parameters\Config` | 改配置不再需要重装，直接写二进制 blob 即可 | 仍有效；但 EID 16 只在通过 Sysmon 自身接口改配置时写，直接写注册表不写 16，需重启服务才生效 |
| Sysmon 10（2019）网络事件改走 ETW | 断私有会话即可让 EID 3 消失，且不影响进程事件 | 仍有效，半盲手法的主力 |
| Sysmon 13（2021）新增 EID 25 ProcessTampering | 反向利用：杀 Sysmon 前后的进程篡改会被记录，缺口窗口被夹逼 | 仍有效；EID 25 只能证明「有篡改」，不能证明「Sysmon 被篡改」 |
| Sysmon 15（2023）新增 EID 27/28/29 文件可执行检测 | 文件类事件增多，过滤规则的改动更容易被 EID 16 暴露 | 仍有效；默认配置未开启 27–29，需显式配置 |
| Windows 10 1903+ 的 ETW-TI（Threat-Intelligence） | 内核态向 PPL 消费者投递进程/线程/内存操作事件，用户态补丁无法致盲 | 仍是 2026 年最主要的补洞面；消费端必须是 PPL，普通管理员拿不到 |
| Windows 11 24H2（2024）强化 HVCI/CFG 默认姿态 | 内核代码补丁更难，用户态补丁仍可行 | 用户态 `EtwEventWrite` 补丁在 HVCI 下依旧可写（不同地址空间），检测靠内存完整性而非阻止 |
| 2025 年公开的 ETW 致盲方法论 | 组合「会话控制 + 注册结构篡改 + 句柄复制」，避免 `.text` 改动 | 仍有效；主要被 EDR 的 ETW-TI 与内存扫描覆盖，Sysmon 单点无法自证 |

读这张表的方法：**越靠上的机制越容易被版本更新削弱，越靠下的越依赖内核可见性**。2026 年做这类题，如果目标机是 Win11 24H2 且开启了 ETW-TI，那么「用户态补丁 + 会话控制」这一整层都只能解释部分缺口，剩下的必须解释成配置或内核侧，否则证据链自相矛盾。

### 把「进程仍在但事件缺失」证明成篡改

这是本文的核心交付：四条互相独立的证据链，任意两条同时成立即可闭环。

**链一：差值法（最强）。** 同一窗口内，`4688`（需开启进程创建审核 + 命令行）与 Sysmon EID 1 应当近似 1:1。计算缺口率：

```
缺口率 = 1 - (窗口内 EID 1 条数 / 窗口内 4688 条数)
```

正常主机这个值在 0.05 以下（4688 会漏掉内核态创建、System 进程创建），一旦超过 0.5 且 4688 侧有完整的父子链，就不是「没有活动」，而是「Sysmon 没记」。注意 4688 需要 `Audit Process Creation` 与 `Include command line in process creation events` 同时开启，否则只能对数量不能对命令行。

**链二：断口形状法。** 正常停服会在 System 日志留下 7036（服务状态变化），杀进程留 7034（意外终止），卸驱动留 7045/7040（服务安装/启动类型变化）。如果事件流断了而这三类记录一个都没有，断口就只能是「非服务路径」造成的：会话被停、通道被禁、或配置被改。

**链三：内存侧自证法。** 对 `Sysmon64.exe` 做内存取证：

- `.text` 页属性：正常应为 `IMAGE`（映射）且与磁盘副本一致；被 patch 后变成 `PRIVATE`，`malfind` 一类插件会直接标出 `PAGE_EXECUTE_READWRITE` 或私有可执行页。
- 哈希对比：把内存中的代码段与 `C:\Windows\Sysmon64.exe`（或安装目录）的磁盘副本做分段哈希，差异页即补丁页。
- 堆结构：注册结构里 `IsEnabled` 为 0、而 `Level`/`EnableMask` 仍保留，是「对象篡改」而非「从未注册」的区别——后者三个字段全 0。

**链四：句柄与对象法。** 内存镜像里枚举 `Sysmon64.exe` 的句柄表，看 ETW 会话对象是否还在。会话被停后对象通常已释放，句柄表出现空洞；而正常运行时每个私有会话都应有对应句柄。配合 `logman query -ets`（活体）或注册表/内存里的会话名清单，可以判断「少的是哪一个会话」。

四条链的强弱排序：差值法 > 断口形状法 > 内存自证 > 句柄对象。CTF 里如果只给 EVTX，用前两条就能定案；给内存镜像才用后两条。

## 攻击链与解题流程

### Step 1 建立基线：确认三段结构的当前状态

**目的**：在动手之前把「正常长什么样」固化下来，否则后面无法区分缺口与噪声。

**命令**：

```powershell
# 1) 服务与驱动状态（只读）
sc.exe query Sysmon64
sc.exe query SysmonDrv
fltmc.exe filters | Select-String -Pattern "Sysmon|385201"

# 2) 当前配置（-c 打印，不写盘）
& "C:\Windows\Sysmon64.exe" -c

# 3) 活动 ETW 会话（需管理员）
logman.exe query -ets | Select-String -Pattern "Sysmon"

# 4) 自身状态事件基线
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object { $_.Id -in 4,16,255 } |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：非管理员时第 3 步报 `Access is denied`，第 4 步可能因通道 ACL 报「Attempted to perform unauthorized operation」。此时不要下「会话不存在」的结论，改用注册表侧与进程侧判断：`Get-Process Sysmon64 | Select-Object Id,StartTime,Path`，再用 `Get-CimInstance Win32_Service -Filter "Name='Sysmon64'"` 看 `State` 与 `ProcessId`。若 `Sysmon64` 根本不存在，说明这台机器没装 Sysmon，整条分析链要换成别的证据源。

### Step 2 选定路径并确认前置条件

**目的**：按「残留最小」原则选路径，并验证前置条件是否成立，避免打到一半失败留下半截痕迹。

**命令**：

```powershell
# 是否管理员
whoami /groups | Select-String -Pattern "S-1-5-32-544|S-1-16-12288"

# 驱动是否可被停止（有些环境配了恢复策略）
sc.exe qc SysmonDrv
sc.exe qfailure Sysmon64

# 会话名单（决定能否走半盲路径）
logman.exe query -ets -v | Select-String -Pattern "Sysmon" -Context 0,3
```

**失败分支**：`sc stop` 返回 1051/1052（依赖服务或标记删除）说明有依赖或正在删除，此时停服务路径不可用，改走「改配置过滤」——但改配置需要重启服务才生效，等于又回到暴力路径。若 `sc qfailure` 显示配置了 `restart` 动作，则杀进程后服务会在 60 秒内自动拉起，缺口窗口被压缩到一分钟内，必须把后续动作压进这个窗口。

### Step 3 制造缺口并记录缺口起点

**目的**：在可控时间点让指定事件流停止，并记住 t0。

**命令**：

```powershell
# 路径 A：停服务（全盲，残留最大）
sc.exe stop Sysmon64; Get-Date -Format o

# 路径 B：只停私有会话（半盲，最隐蔽）
logman.exe stop SysmonDnsEtwSession -ets
logman.exe stop SysmonNetEtwSession -ets

# 路径 C：禁通道（事件不再落盘，但驱动仍在写）
wevtutil.exe sl Microsoft-Windows-Sysmon/Operational /e:false

# 记录 t0 到独立位置，避免被后续清理带走
"t0=$(Get-Date -Format o)" | Out-File -Encoding utf8 C:\Windows\Temp\t0.txt
```

**失败分支**：`logman stop` 报「找不到会话」可能是因为会话名与版本不符（不同 Sysmon 版本命名有差异），先用 `logman query -ets` 取真实名字；`wevtutil sl` 报 5（拒绝访问）说明通道 ACL 受保护，改走配置过滤。三条路径全部失败时，说明环境有额外保护（如通过 GPO 固定了通道状态），此时应放弃本地致盲，转而在采集侧制造缺口（转发订阅、容量覆盖），但要接受「缺口不完整」的事实并在后续分析里显式声明。

### Step 4 在缺口内执行目标行为并留下对照

**目的**：让「缺口」和「行为」在时间上对齐，同时留下一个不依赖 Sysmon 的对照证据，用于后面算缺口率。

**命令**：

```powershell
# 目标行为（示例：创建服务 + 落地文件，均为可审计动作）
sc.exe create demoSvc binPath= "C:\Windows\Temp\demo.exe" start= demand
Set-Content -Path C:\Windows\Temp\demo.txt -Value "marker" -Encoding utf8

# 对照证据：Security 4688（需审核策略已开）
Get-WinEvent -LogName Security -MaxEvents 50 |
  Where-Object { $_.Id -eq 4688 } |
  Select-Object TimeCreated, @{n='Cmd';e={$_.Properties[8].Value}}
```

**失败分支**：4688 未开启时对照为空，此时只能退化为「文件系统证据 + 网络证据」对照：`$MFT` 里 `demo.txt` 的创建时间、`$UsnJrnl` 的记录、以及 Sysmon 本该产生的 EID 11。若连文件系统证据都没有（因为文件被删），则必须先做雕复再谈缺口。注意本步不要用会触发 Defender 的动作，否则会引入 1116 这条额外证据，干扰缺口判读。

### Step 5 取证反推：把缺口还原成时间窗与机制

**目的**：从缺失本身出发，确定 [t0, t1]、缺口覆盖的 EventID 集合、以及机制类别。

**命令**：

```powershell
# 1) 缺口窗口：最后一条正常事件 -> 第一条恢复事件
$ev = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -Oldest
$ev | Group-Object Id | Select-Object Name, Count, @{n='First';e={($_.Group[0]).TimeCreated}}, @{n='Last';e={($_.Group[-1]).TimeCreated}}

# 2) 断口形状：System 侧有无 7034/7036/7045
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7034,7036,7040,7045} -MaxEvents 100 |
  Select-Object TimeCreated, Id, Message

# 3) 通道状态与容量
wevtutil.exe gl "Microsoft-Windows-Sysmon/Operational"
```

**失败分支**：如果所有 EventID 都断而 System 侧也无记录，说明通道被禁用而非服务停止——回到 Step 3 路径 C 判断，并检查 `wevtutil gl` 的 `enabled` 字段。如果只有部分 EventID 断，用第二节的五类路径表逐条排除；排除到最后仍无解释时，才考虑内核侧（BYOVD 摘回调、ETW-TI 摘链），并明确标注「未验证」。

## 常见变体与绕过

1. **只停驱动不停进程**：`sc stop SysmonDrv` 后 `Sysmon64.exe` 仍在跑但所有回调失效。现象是进程在、句柄在、EID 1/11 全无，而 EID 22 可能还有残余（消费侧未死）。
2. **只停私有会话**：EID 3/22 断而 1/11/12/13 正常。这是「看起来 Sysmon 完全正常」的假象，只有按 EventID 分组才看得出来。
3. **杀进程但利用恢复策略空隙**：服务配置了 60 秒重启，攻击方在窗口内完成动作，恢复后 EID 4 会写一条「服务已启动」，看起来像一次普通重启。
4. **直接写配置注册表**：跳过 `sysmon64 -c`，直接修改 `SysmonDrv\Parameters\Config` 二进制 blob，重启服务后生效。EID 16 不会产生，因为 16 是 Sysmon 自己改配置时写的；识别靠配置键 LastWrite 与「没有任何 EID 16」的矛盾。
5. **配置层过滤**：在 include/exclude 里排除目标进程或路径。事件真的产生了但被规则丢弃，最干净，检测面是配置文本本身——CTF 里常把 `-c` 输出作为唯一线索。
6. **通道禁用**：`wevtutil sl ... /e:false`，事件在写入端被丢弃。`wevtutil gl` 的 `enabled: false` 是硬指纹，但很多采集脚本只读事件不读配置，于是漏判。
7. **跨进程补丁 `EtwEventWrite`**：复制句柄后 `NtWriteVirtualMemory` 改目标进程 `.text`。短命（重启即失效），但 `malfind` 与哈希对比能定位。
8. **注册句柄对象篡改**：改 `ProviderEnableInfo.IsEnabled`，`.text` 干净、无远程线程、无新模块，只能靠堆结构对比与行为差异（该 provider 事件永不出现）识别。
9. **容量覆盖**：调小通道 `MaximumSizeInBytes`，让旧事件被覆盖。不删日志、无 1102，缺口边界模糊，是「看起来像运维」的致盲。
10. **转发侧断链**：停 WEF 订阅或改 `SubscriptionManager`，本地事件仍在但集中侧没有。此时本地取证会得出「一切正常」的错误结论，必须同时拿集中侧数据。

## 工具与脚本模板

| 工具/命令 | 用途 | 读写性质 |
|---|---|---|
| `sysmon64 -c` | 打印当前配置 XML | 只读 |
| `sc query` / `sc qc` / `sc qfailure` | 服务与驱动状态、失败恢复策略 | 只读 |
| `fltmc filters` | 确认 `SysmonDrv` 与高度 385201 是否在 | 只读 |
| `logman query -ets` | 枚举活动 ETW 会话（需管理员） | 只读 |
| `wevtutil gl <channel>` | 通道启用状态与容量 | 只读 |
| `Get-WinEvent -FilterHashtable` | 按 EventID 取事件（注意 `-Oldest`） | 只读 |
| `handle64.exe -p <pid>`（Sysinternals） | 句柄表枚举，看 ETW 会话对象 | 只读 |
| `sigcheck64 -h` | 内存/磁盘副本哈希对比 | 只读 |
| Volatility3 `windows.handles` / `malfind` | 离线句柄表与可疑页 | 只读 |
| `chainsaw hunt` + SigmaHQ 规则 | 批量筛故意盲相关事件 | 只读 |

下面是一个只读脚本，对导出的 Sysmon CSV 做「按 EventID 的缺口统计」，直接给出每个 EventID 的最大空档与断口位置：

```python
#!/usr/bin/env python3
# 只读脚本：统计导出 CSV 中每个 Sysmon EventID 的时间缺口
# 导出：Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -Oldest |
#       Export-Csv -NoTypeInformation -Encoding utf8 sysmon.csv
# 用法：python gap_scan.py sysmon.csv --min-gap 600
import argparse
import csv
import sys
from collections import defaultdict
from datetime import datetime

# 兼容 Export-Csv 的本地化时间与 ISO 两种写法
FORMATS = ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S")


def parse_time(text: str):
    text = (text or "").strip()
    if not text:
        return None
    for fmt in FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_path")
    ap.add_argument("--min-gap", type=int, default=600, help="报告超过该秒数的空档")
    args = ap.parse_args()

    buckets = defaultdict(list)
    with open(args.csv_path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            ts = parse_time(row.get("TimeCreated"))
            if ts is None:
                continue
            try:
                eid = int(row.get("Id") or row.get("EventID") or 0)
            except ValueError:
                continue
            buckets[eid].append(ts)

    if not buckets:
        print("没有可解析的事件，检查列名是否为 TimeCreated / Id")
        return 1

    for eid in sorted(buckets):
        times = sorted(buckets[eid])
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        biggest = max(gaps) if gaps else 0.0
        flag = "  <== 断口" if biggest >= args.min_gap else ""
        print(f"EID {eid:>3} 条数={len(times):>6} 首={times[0]} 末={times[-1]} "
              f"最大空档={biggest:>8.0f}s{flag}")
        for a, b in zip(times, times[1:]):
            if (b - a).total_seconds() >= args.min_gap:
                print(f"        缺口 {a} -> {b}  ({(b - a).total_seconds():.0f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本只读 CSV，不修改任何文件；输出里「最大空档」比总条数更有诊断价值，因为选择性致盲会表现为某个 EID 的空档而其他 EID 密集。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 EID 1 缺失直接当成「没有进程创建」 | 结论是「机器很安静」，实际有 4688 记录 | 同窗口取 4688 计数，算缺口率；>0.5 即判异常 |
| 只看 Sysmon/Operational 不看 System | 漏掉 7034/7036/7045 这一层断口形状 | 同时 `Get-WinEvent -LogName System -FilterHashtable @{Id=7034,7036,7040,7045}` |
| 非管理员执行 `logman query -ets` 报拒绝访问 | 误判为「会话不存在」 | 换管理员或改用注册表/进程侧判断 |
| 把服务重启后的第一条 EID 4 当成攻击起点 | 时间线整体偏移 | 用「前一条事件的 Last」与「后一条的 First」夹出真实窗口 |
| 内存中 `.text` 与磁盘不一致即判「被 patch」 | 可能是 Sysmon 自动升级导致版本不同 | 先比文件版本/签名，再比同版本哈希 |
| 把配置过滤当成致盲 | 事件确实产生了，只是不被记录 | 读配置 XML，看目标是否命中 include/exclude |
| 用本地时间直接拼接跨源时间线 | 差 8 小时导致「事件在缺口之后」的错觉 | 统一转 UTC，或全部用 `TimeCreated.ToUniversalTime()` |
| 把通道覆盖当成删除 | 找不到 1102 就以为「没被清」 | 比对通道容量与首条事件时间，覆盖会留下均匀截断 |

## 进阶方向

1. **ETW-TI 消费端复现**：自建 PPL 消费者验证「用户态补丁无法致盲 ETW-TI」这一断言在目标 build 上是否成立（需签名与 PPL 配置，实践门槛高，未验证具体步骤）。
2. **注册结构布局的版本差异**：对 22H2/23H2/24H2/25H2 各做一次结构对比，确认 `ProviderEnableInfo` 的相对偏移是否稳定；目前公开资料不足以支持硬编码，未验证。
3. **句柄复制的对象类型判定**：研究用对象类型名（而非索引）做判定的可靠方法，避免换 build 即失效。
4. **云侧对账**：把本地缺口与 MDE/第三方 EDR 云侧 `DeviceProcessEvents` 逐条对齐，量化「本地可见率」，这是 2026 年最实用的补洞手段。
5. **HVCI 下的补丁可行性**：验证开启 HVCI 后用户态 `.text` 补丁是否仍不受影响（推测仍可行，因为 HVCI 保护的是内核代码页，未验证）。

## 参考来源

- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Event Tracing for Windows (ETW) 门户](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal) （访问于 2026-12-14）
- [logman 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logman) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.006 Indicator Blocking](https://attack.mitre.org/techniques/T1562/006/) （访问于 2026-12-14）
- [DuplicateHandle 函数](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle) （访问于 2026-12-14）
- [NtQuerySystemInformation 函数](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation) （访问于 2026-12-14）
- [Volatility 3 文档](https://volatility3.readthedocs.io/en/latest/) （访问于 2026-12-14）
- [SigmaHQ/sigma 规则仓库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
