---
title: "CTF Reverse - EDR 进程与服务枚举"
categories: ["reverse"]
topics:
  - "EDR 宿主进程、服务与驱动的三层枚举面"
  - "受保护进程（PPL）句柄被拒后的替代判定"
  - "SCM 与 Services 注册表双源交叉及服务错误码语义"
  - "minifilter、内核模块与签名主体推断安全产品"
  - "枚举行为自身的 ETW/Sysmon 遥测与时序指纹"
signals:
  - "进程名命中厂商 agent：MsMpEng.exe、CSFalconService.exe、SentinelAgent.exe、ekrn.exe、CylanceSvc.exe"
  - "sc query 目标服务返回 5（拒绝访问）而不是 1060（服务不存在）"
  - "对存在的 PID 用 PROCESS_VM_READ 打开返回 ERROR_ACCESS_DENIED，但 PROCESS_QUERY_LIMITED_INFORMATION 成功"
  - "fltmc filters 里出现 WdFilter、eamonm、SymEFA 一类反病毒 minifilter"
  - "Services 注册表键下存在 Start=0 或 Start=1 的厂商驱动，且 ImagePath 指向厂商安装目录"
  - "进程镜像的 Authenticode 签名主体是安全厂商而非 Microsoft"
  - "单个进程在数秒内连续做进程枚举、服务枚举与服务键读取"
  - "Sysmon EventID 1 记录 tasklist、sc query、Get-CimInstance 的命令行与父进程链"
load_when: "需要在目标主机上判断装了哪家 EDR、评估其保护强度与可打击面，或要解释「为什么我的枚举被拦/被记录」时加载本文，按场景直接跳到对应小节取命令。"
---

# CTF Reverse - EDR 进程与服务枚举
> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）、Windows Server 2019（17763）/ 2022（20348）；Defender 与第三方 agent 的版本差异只在「时效性」小节讨论
> **最后更新**：2026-12-14
> **覆盖**：只覆盖用户态可观测面——怎么枚举进程/服务/驱动、句柄被拒时怎么旁路取证、这些动作会留下什么遥测；不覆盖内核回调摘除、PPL 绕过与驱动利用
> **参考**：Microsoft Learn（Toolhelp32 / EnumServicesStatusEx / Protecting anti-malware services）、MITRE ATT&CK T1518.001 与 T1007、Sysinternals Sysmon 文档、SigmaHQ 规则库
> **边界**：本文只讲「枚举与判定」这一侧，产品矩阵、字段级告警调优与 EDR 自身的日志结构交给 `knowledge/misc-windows-edr-telemetry.md`；涉及内核回调摘除请看 `knowledge/pwn-windows-byovd.md`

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

1. **进程名命中厂商 agent** → 只说明「像」，同名合法工具与改名的恶意样本都能伪造 → `tasklist /svc /fo csv | findstr /i "msmpeng csfalcon sentinelagent ekrn cylance"`
2. **服务名能查到但 `sc query` 返回 5** → 服务的 SDDL 或厂商 tamper 通道在拦 `SERVICE_QUERY_STATUS`，5 与 1060 的区别比服务是否存在更重要 → `sc query WinDefend & echo exit=%ERRORLEVEL%`
3. **`fltmc filters` 有反病毒 minifilter** → 内核 I/O 路径被挂过滤，文件落地/读取都会过它，这条比进程名更难伪造 → `fltmc filters & fltmc instances -v C:`
4. **Services 键下有 Start=0/1 的厂商驱动** → 该驱动随内核在启动早期加载（ELAM/早启），用户态停服务删不掉它 → `reg query "HKLM\SYSTEM\CurrentControlSet\Services" /s /f "Start" | findstr /i "0x0"`
5. **对存在的 PID 用 `PROCESS_VM_READ` 打开报 5，而 `PROCESS_QUERY_LIMITED_INFORMATION` 成功** → 典型的 PPL/签名级别保护，说明这是受保护进程而不是僵尸 PID → 见「核心知识点」的访问掩码对照表
6. **镜像签名主体是安全厂商** → 产品身份最稳的一票，比进程名和服务名都稳，但读文件可能被自我保护拦 → `sigcheck -a -h -q "C:\Program Files\...\agent.exe"`
7. **`root\SecurityCenter2` 能查到 AntiVirusProduct** → 只说明注册了安全中心，Server SKU 上该命名空间可能整体缺省，缺省不等于没装 → `Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct`
8. **`Microsoft-Windows-WMI-Activity/Operational` 有 5857/5860/5861** → 有人在该主机上做 WMI 查询，查询语句与客户端 PID 会被记录，样本用 CIM 反而更好定位 → `wevtutil qe Microsoft-Windows-WMI-Activity/Operational /c:20 /rd:true /f:text`
9. **Sysmon 1 里出现「父进程不是交互式 shell」的 tasklist/sc 组合** → 自动化枚举，史上最容易被规则打中的形态 → 按 ParentImage 聚合看 5 分钟内同源子进程
10. **版本资源可读但产品版本明显落后当前分支** → 大概率是降级或长期未更新的 agent，绕过面比最新版大，但也可能是厂商的 LTS 分支 → `(Get-Item $p).VersionInfo.FileVersion` 与厂商发布说明对照

## 核心知识点

### 三层枚举面：Toolhelp32 / PSAPI / NtQuerySystemInformation
机制上，三条路径的差别不在「能不能看到」，而在「要不要打开句柄」——这直接决定受保护进程能否被枚举到。

| 路径 | 关键 API | 返回内容 | 需开句柄 | 受保护进程可见性 |
| --- | --- | --- | --- | --- |
| Toolhelp32 | `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32First/Next` | PID、父 PID、`szExeFile`（仅基名） | 否 | 能列出 |
| PSAPI | `EnumProcesses` + `OpenProcess` + `GetModuleBaseNameW` | PID 列表，名字依赖句柄 | 是（`PROCESS_QUERY_INFORMATION`） | 名字经常拿不到 |
| 原生 | `NtQuerySystemInformation(SystemProcessInformation=5)` | 一次性快照，含 `ImageName`、线程数、句柄数 | 否 | 能列出（基名） |
| WMI/CIM | `Win32_Process` | 含 `ExecutablePath`、`CommandLine` | 由 WMI 服务代开 | 路径常为空 |

```c
// 只读：取全量进程快照，不打开任何目标句柄
ULONG len = 0;
NTSTATUS st = NtQuerySystemInformation(SystemProcessInformation, NULL, 0, &len);
// STATUS_INFO_LENGTH_MISMATCH (0xC0000004) 是预期结果，按 len + 64KB 重试
```

`SYSTEM_PROCESS_INFORMATION` 的 `NextEntryOffset` 在结构首 4 字节，`ImageName` 是一个 `UNICODE_STRING`，x64 上通常落在 0x38 附近；**不要硬编码偏移**，解析前用 `NumberOfThreads`/`CreateTime` 的合理性做自校验，否则换构建就静默读错。

### 受保护进程：访问掩码分层与 PS_PROTECTION
PPL 不是「不能访问」，而是「按掩码分级放行」。同一 PID 上不同掩码的行为差异，恰恰是最可靠的本地判据：

| 请求的掩码 | PPL 进程上的结果 | 说明 |
| --- | --- | --- |
| `PROCESS_QUERY_LIMITED_INFORMATION` | 通常成功 | 拿镜像路径、读退出码够用 |
| `PROCESS_QUERY_INFORMATION` | 拒绝，`ERROR_ACCESS_DENIED` | 任务管理器旧版本在这里翻车 |
| `PROCESS_VM_READ` | 拒绝 | 内存扫描器被挡在门外 |
| `PROCESS_CREATE_THREAD` | 拒绝 | APC/远程线程注入失败点 |
| `PROCESS_SUSPEND_RESUME` | 拒绝 | 挂起式篡改失败点 |

进一步可以用 `NtQueryInformationProcess(ProcessProtectionInformation)`（类号 61，返回 `PS_PROTECTION`：低 3 位 `Type`、第 3 位 `Audit`、高 4 位 `Signer`、低 4 位 `Level`）读出保护类型。`Signer=3`（Antimalware）+ `Level=1`（Light）是 MsMpEng 一类反病毒进程的常见形态；`Signer=5`（WinTcb）+ `Level=2`（Full）出现在更核心的受保护服务上。**类号与位域在个别构建上有出入，落地前用已知 PPL 进程（例如 Defender 的 MsMpEng）标定一次**。

拿不到句柄时的三条替代链：
- 服务侧反查：`EnumServicesStatusEx` 用 `SC_ENUM_PROCESS_INFO` 拿到 `SERVICE_STATUS_PROCESS.dwProcessId`，把 PID 与服务名绑起来，完全不需要开进程句柄。
- 文件侧反查：服务的 `ImagePath` 与 `ServiceDll` 值 → 文件存在性与签名主体。
- 内核侧反查：`fltmc`/驱动清单里出现同名厂商前缀，说明保护在内核，不在用户态。

### 服务与驱动：SCM 与 Services 键必须双读
`OpenSCManager` + `EnumServicesStatusEx` 拿到的是 SCM 的视图：状态、启动类型、服务 PID、依赖。注册表 `HKLM\SYSTEM\CurrentControlSet\Services\<Name>` 拿到的是配置真源：`Type`（1=内核驱动、2=文件系统驱动/minifilter、16=独占进程服务、32=共享进程服务）、`Start`（0=boot、1=system、2=auto、3=demand、4=disabled）、`ImagePath`、`ObjectName`、`Group`、`DependOnService`。

两边不一致本身就是情报：
- SCM 查不到、注册表有 → 服务被隐藏或 ACL 收紧，先怀疑 tamper 而不是「没装」。
- SCM 有、注册表 `Start=4` → 已被禁用但二进制还在，重启后不会再起。
- `Type=2` 且 `Instances\Altitude` 存在 → minifilter，卸载受过滤器管理器约束，不是 `sc stop` 就完事。

常见 `sc`/SCM 错误码语义（别混用）：`5` 拒绝访问、`1058` 服务已禁用无法启动、`1060` 服务不存在、`1061` 服务当前不接受控制、`1072` 服务被标记删除、`1075` 依赖服务不存在或被标记删除。

### 过滤器与内核模块：谁真正在 I/O 路径上
用户态进程可以被改名、被卸载，minifilter 不行——它挂在卷的 I/O 栈上，必须按 altitude 顺序排队。反病毒类的 altitude 落在 Microsoft 文档定义的 `320000–329998` 区间（FSFilter Anti-Virus 组），因此看到 `WdFilter`、`eamonm`、`SymEFA` 落在该区间，就能判断「文件读写会过谁」。

```powershell
fltmc filters                       # 过滤器名 + altitude + frame
fltmc instances -v C:               # 卷上的实例与绑定顺序
driverquery /v /fo csv | Select-String -Pattern "Running"
```

内核模块清单可以走 `NtQuerySystemInformation(SystemModuleInformation=11)` 拿 `SYSTEM_MODULE_INFORMATION`（基址、大小、`FullPathName`，注意路径字段是 `ANSI_STRING` 且有 256 字节上限，长路径会被截断）。模块清单的价值在于：**驱动名与文件名可以不一致**，签名主体才是产品身份，`sigcheck -a` 读 .sys 的签名比看文件名可靠。

### 枚举行为的遥测面：时序指纹比单条事件值钱
单看一条 `tasklist`，任何管理员都会跑；但「同一 PID 在 8 秒内做了快照 + SCM 枚举 + Services 键遍历 + 签名校验」是极强指纹，因为正常运维工具不会这么组合。可观测点：

- Sysmon `EventID 1`：`Image`、`CommandLine`、`ParentImage`、`IntegrityLevel`、`User`。这是最便宜的证据源。
- Sysmon `EventID 7`：`ImageLoad`，读取厂商 DLL 或 .sys 的路径会暴露探针目标。
- Sysmon `EventID 13`：`RegistryEvent (Value Set)`，`TargetObject` 里含 `\Services\` 的更值钱。
- `Microsoft-Windows-WMI-Activity/Operational`：`5857`（操作开始，含 `ClientProcessId` 与查询语句）、`5860/5861`（操作完成/失败）。
- ETW-TI：内核态威胁情报 provider 会把「跨进程访问受保护对象」直接送进 EDR，绕开用户态 hook 也躲不掉这一层。
- Defender 自身行为监控：即使关掉实时保护，只要 agent 还在跑，行为序列仍上报（云端策略决定采样率）。

### 时效性：当前版本窗口与失效分层
**依赖窗口**：进程/服务枚举原语本身不随版本失效——`CreateToolhelp32Snapshot`、`EnumServicesStatusEx`、`NtQuerySystemInformation` 在 Win10 22H2 到 Win11 24H2 均可用，Server 2019/2022 一致。失效的是「枚举完之后能不能动手」。

**三层状态（2026-12 视角）**：
- **原语仍成立**：枚举、签名读取、注册表回读、`fltmc` 查询。这些是无害只读操作，不依赖提权。
- **需要额外前置条件**：想拿到受保护进程的完整路径，需要 `PROCESS_QUERY_LIMITED_INFORMATION`（多数场景够）或改走服务侧 `dwProcessId`；想读被自我保护的安装目录，需要 SYSTEM 或先用服务侧字段绕开文件读。
- **已被默认策略封堵/仅剩检测面**：把枚举当作「无痕侦察」已经不成立。Sysmon 与 ETW-TI 覆盖了进程创建与跨进程访问，厂商云端还会做序列聚合。

**近 24 个月变化（2024–2026）**：
1. `wmic` 在 Win11 24H2 变成按需功能、默认不装，样本纷纷改用 `Get-CimInstance`；这反而让「用 CIM 做枚举」成为区分新老样本的特征。
2. Windows 11 24H2 的内核进程事件补齐得更好，快照式枚举的代价上升——不是被拦，而是留下的证据变多。
3. Defender 的篡改保护在企业侧由 Intune/MDE 统一下发，`sc query WinDefend` 返回 5 的比例明显高于 2022 年。
4. 第三方厂商把「进程枚举 + 服务枚举」组合纳入行为规则，纯命令行枚举在默认配置下更容易触发人工复核。

**结论**：本技术今天仍是**判断面**而不是**绕过面**。它决定你后面走哪条路（BYOVD / BYOI / 配置降级 / 直接放弃），但不提供任何隐蔽性。

## 攻击链与解题流程

**Step 1 · 只读测绘，先建立主机基线**

**目的**：确认目标是不是企业主机、装了哪几类 agent，避免在不了解保护面的情况下贸然动手。

**命令**：
```powershell
$base = [ordered]@{
  Host   = $env:COMPUTERNAME
  OS     = (Get-CimInstance Win32_OperatingSystem).Caption
  Build  = (Get-CimInstance Win32_OperatingSystem).BuildNumber
  Procs  = (Get-Process | Select-Object -Expand Id).Count
}
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'Program Files' } |
  Select-Object Name, State, StartMode, PathName | Format-Table -Auto
fltmc filters
```

**失败分支**：`Get-CimInstance` 报 `Access denied`（WMI 被策略限制）→ 改用 `tasklist /svc` 与 `sc query type= service state= all`；`fltmc` 不可用（非管理员）→ 退回 `driverquery` 只读视图，或直接读 Services 键的 `Type=2` 项。

**Step 2 · 交叉验证产品身份**

**目的**：把「进程名像」升级为「签名主体 + 安装路径 + 驱动 altitude 三者一致」的证据链，避免被改名的诱饵骗。

**命令**：
```powershell
$p = Get-Process MsMpEng -ErrorAction SilentlyContinue
if ($p) {
  (Get-AuthenticodeSignature $p.Path).SignerCertificate.Subject
  (Get-Item $p.Path).VersionInfo | Select-Object FileVersion, ProductName
}
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' |
  Select-Object Name, DisplayName, PathName
```

**失败分支**：读路径报 `拒绝访问`（自我保护）→ 用 `EnumServicesStatusEx` 的 `dwProcessId` + 服务 `ImagePath` 反推；签名读取报 `0x800B0109`（证书链不受信）→ 记录为「时间戳签名/链不全」，不要据此判定伪造，改看 `ProductName` 与安装目录。

**Step 3 · 判定保护级别与 tamper 状态**

**目的**：区分「有 agent」与「agent 真的挡得住」——很多主机装的是休眠/降级配置。

**命令**：
```powershell
# 只读：用三种掩码试探同一 PID，观察返回码差异
$pidTarget = (Get-Process MsMpEng).Id
foreach ($mask in 0x1000, 0x0400, 0x0010) {
  $h = [Kernel32]::OpenProcess($mask, $false, $pidTarget)
  "{0:X4} -> {1}" -f $mask, $(if ($h) { "OK" } else { "win32=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error() })
}
(Get-MpComputerStatus).IsTamperProtected
```

**失败分支**：`Get-MpComputerStatus` 不可用（非 Defender 产品）→ 改查该产品服务的 `SERVICE_QUERY_CONFIG` 是否返回 5，以及配置键是否只读；三种掩码全失败 → 说明不是 PPL 而是更严的隔离（如 AppContainer/虚拟化），转入内核面判断。

**Step 4 · 自检枚举行为是否被记录**

**目的**：确认取证假设成立——如果本机连 Sysmon 都没装，那么「枚举会留痕」这个前提在该目标上不成立。

**命令**：
```powershell
Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue | Select Name, Status
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue
wevtutil qe Microsoft-Windows-WMI-Activity/Operational /c:5 /rd:true /f:text
```

**失败分支**：日志被 `wevtutil cl` 清过（`1102` 事件）→ 转向 ETW 实时订阅或网络侧证据；无权限读安全日志 → 只统计可读日志的缺口，把「不可读」本身记成结论的一部分。

**Step 5 · 形成可复核结论**

**目的**：输出「产品 + 版本 + 保护面 + 最薄弱入口」四元组，供后续选路（BYOVD/BYOI/配置降级）。

**命令**：
```powershell
[pscustomobject]@{
  Product   = 'Microsoft Defender'
  Version   = (Get-Item (Get-Process MsMpEng).Path).VersionInfo.FileVersion
  Protected = (Get-MpComputerStatus).IsTamperProtected
  Filters   = (fltmc filters | Select-String 'WdFilter').ToString()
} | ConvertTo-Json
```

**失败分支**：版本不可读 → 在结论里显式标注「未验证」，不要用「最新版」或「已知漏洞版」这类无法证伪的表述；保护面判定冲突（进程名像 A、签名像 B）→ 以签名为准，并把冲突写进结论。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价/检测面 |
| --- | --- | --- | --- |
| 纯注册表枚举 | 无管理员、不能开进程句柄 | 只读 `Services` 与 `SOFTWARE` 分支，零进程访问 | 触发面最小，但看不到运行态与 PID |
| 服务 PID 反查 | 目标进程是 PPL | 用 `SERVICE_STATUS_PROCESS.dwProcessId` 绕开 `OpenProcess` | 需要 `SERVICE_QUERY_STATUS`，被 tamper 拦时同样返回 5 |
| 模块枚举替代 | 进程名被改名 | `EnumProcessModulesEx(LIST_MODULES_ALL)` 找厂商 DLL | `PROCESS_VM_READ` 被拒时整体失效，需降级到 `ImageLoad` 日志 |
| PEB 手工遍历 | 用户态 API 被 hook | 走 `LdrEnumerateLoadedModules` 或自解析 PEB | 32/64 位与 WOW64 重定向坑多，且行为更像恶意代码 |
| `fltmc` 过滤器指纹 | 只想知道有无文件防护 | 不依赖任何进程信息 | `fltmc` 需管理员；非反病毒类产品可能不挂 minifilter |
| 签名主体匹配 | 产品改名/换壳 | 用 Authenticode subject 而非文件名 | 需读文件，遇到自我保护会失败；证书吊销状态要单独查 |
| 性能计数器/ETW 消费 | 想长期低噪声监控 | 订阅 `Microsoft-Windows-Kernel-Process` 而非轮询 | 需要 ETW 权限，且自身会被记为消费者 |
| 网络侧指纹 | 主机侧全部受限 | 看 agent 回连的域名/证书/JA3 | 只能判产品族，判不出保护级别 |
| 安装目录残留 | agent 被卸载 | 查 `Program Files` 与驱动残留 | 卸载后无运行态，结论容易过期 |

## 工具与脚本模板

1. **tasklist**：`tasklist /svc /fo csv`，服务到 PID 的最快映射，无需提权。
2. **sc.exe**：`sc query`/`sc qc`/`sc sdshow`/`sc enumdepend`，看配置、SDDL 与依赖；注意退出码与 `FAILED nnnn` 文本同时出现。
3. **Get-CimInstance**：`Win32_Service`、`Win32_SystemDriver`、`Win32_Process`，替代已移除的 wmic。
4. **fltmc**：`fltmc filters`、`fltmc instances -v <vol>`，唯一可靠的 minifilter 视图。
5. **driverquery**：`driverquery /v /fo csv`，非管理员可用的驱动清单。
6. **sigcheck**：`sigcheck -a -h -q <file>`，签名链、时间戳、版本资源一次读完。
7. **Get-AuthenticodeSignature**：PowerShell 内置，适合批量遍历安装目录。
8. **Process Explorer / System Informer**：图形化看签名、命令行、句柄与加载模块，注意它们本身也会被记进 ImageLoad。
9. **Sysmon**：`sysmon64 -i <config>`，EventID 1/7/11/13 是本文所有判定的事件源。
10. **Autoruns**：`autorunsc -a -nobanner`，服务/驱动自启项的全景视图，含签名列。
11. **wevtutil**：`wevtutil qe <channel> /c:N /rd:true /f:text`，无 GUI 时的日志读取。
12. **NtQuerySystemInformation 原生封装**：任何需要「不开句柄拿全量快照」的场合都靠它。

```python
#!/usr/bin/env python3
# 用途：只读体检。枚举进程并按访问掩码分层，区分普通进程与 PPL/受保护进程。
# 不注入、不读内存、不修改目标；输出 JSON 供人工与产品清单交叉比对。
import ctypes
import ctypes.wintypes as wt
import json

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MASKS = {
    "QUERY_LIMITED": 0x1000,   # 通常可开，用于拿路径
    "QUERY": 0x0400,           # PPL 上被拒
    "VM_READ": 0x0010,         # PPL 上被拒，内存扫描失败点
}


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD), ("szExeFile", wt.WCHAR * 260),
    ]


def snapshot():
    """用 Toolhelp32 取 PID 与基名，不需要打开目标句柄。"""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        raise OSError(f"快照失败: {ctypes.get_last_error()}")
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
    rows = []
    while ok:
        rows.append((entry.th32ProcessID, entry.szExeFile))
        ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    kernel32.CloseHandle(snap)
    return rows


def classify(pid):
    """用不同掩码试探同一 PID，返回每档结果；失败只记录 GetLastError。"""
    result = {}
    for name, mask in MASKS.items():
        ctypes.set_last_error(0)
        handle = kernel32.OpenProcess(mask, False, pid)
        result[name] = "ok" if handle else f"err={ctypes.get_last_error()}"
        if handle:
            kernel32.CloseHandle(handle)
    return result


def main():
    out = []
    for pid, name in snapshot():
        access = classify(pid)
        # 只有 QUERY_LIMITED 成功、更强的掩码被拒 → 典型受保护进程形态
        protected = access["QUERY_LIMITED"] == "ok" and access["VM_READ"].startswith("err=5")
        out.append({"pid": pid, "name": name, "protected": protected, "access": access})
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `OpenProcess(PROCESS_VM_READ)` 返回 5，就断定目标进程已退出 | 受保护进程按掩码放行，强掩码被拒是设计行为 | 用 `PROCESS_QUERY_LIMITED_INFORMATION` 再试一次；或从服务的 `dwProcessId` 反查该 PID 仍存活 |
| `sc query` 返回 1060 就认定「没装该产品」 | 服务被 tamper 通道隐藏，或产品换了服务名 | 直接读 `HKLM\SYSTEM\CurrentControlSet\Services` 下同厂商目录，并用 `fltmc` 看内核侧 |
| 用 `tasklist` 拿到 PID 但 `Get-Process` 报 Path 为空 | PPL 下 `Path` 属性依赖强掩码 | 换 `QueryFullProcessImageNameW(PROCESS_QUERY_LIMITED_INFORMATION)` 或读服务 `ImagePath` |
| 32 位进程里枚举 64 位模块得到一个空列表 | WOW64 重定向 | 用 `EnumProcessModulesEx` 且传 `LIST_MODULES_ALL` |
| 把 `root\SecurityCenter2` 查不到当成「无安全软件」 | Server SKU 与部分精简镜像没有该命名空间 | 交叉 `fltmc` + `Services` 键 + 进程签名三源，缺一不可 |
| 硬编码厂商服务名做判断，换主机就失灵 | 产品线更名/服务拆分（同一厂商不同版本服务名不同） | 以签名主体 + 安装目录 + 驱动 altitude 为主键，服务名只做辅助 |
| 认为枚举是「无痕」的 | Sysmon 1、ETW-TI、WMI-Activity 都覆盖枚举 | 在实验机上开 Sysmon，重跑同一条命令，比对 EventID 1 字段 |
| 拿到的版本号被当成「可利用版本」 | 厂商 LTS 分支版本号低但补丁齐全 | 对照厂商发布说明或更新日志，不看版本号大小直接下结论 |

## 进阶方向

1. **枚举时序指纹的阈值**：多快、多少种枚举组合会触发厂商云端聚合，公开资料只给方向不给阈值，需在授权环境实测（未验证）。
2. **`ProcessProtectionInformation` 在不同构建上的类号与位域漂移**：类号 61 与 `Signer/Level` 位域在个别 Insider 构建上出现过差异，需固定构建复测（未验证）。
3. **ETW 消费者自检**：能否通过订阅 `Microsoft-Windows-Kernel-Process` 反推「本机 EDR 采了哪些事件」，目前只有厂商文档侧证据（未验证）。
4. **跨会话/远程枚举**：`WMI over DCOM` 在 WinRM 被禁后仍是可行面，但其客户端 PID 归因与本地不同，取证链条会断，值得单独建卡。
5. **altitude 表推断产品族**：Microsoft 的过滤器 altitude 分配表是公开的，但厂商自定义 altitude 常落在保留段，映射到具体产品需要实测样本（未验证）。

## 参考来源

- [MITRE ATT&CK T1518.001 Security Software Discovery](https://attack.mitre.org/techniques/T1518/001/) （访问于 2026-12-14）
- [MITRE ATT&CK T1007 System Service Discovery](https://attack.mitre.org/techniques/T1007/) （访问于 2026-12-14）
- [Microsoft Learn: Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-) （访问于 2026-12-14）
- [Microsoft Learn: EnumServicesStatusExW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw) （访问于 2026-12-14）
- [Microsoft Learn: CreateToolhelp32Snapshot](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot) （访问于 2026-12-14）
- [Microsoft Learn: QueryFullProcessImageNameW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queryfullprocessimagenamew) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [SigmaHQ 检测规则库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
