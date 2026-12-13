---
title: "CTF Reverse - AppInit_DLLs 与 IFEO 执行面"
categories: ["reverse"]
topics:
  - "AppInit_DLLs 的加载点与签名门槛"
  - "IFEO Debugger 的进程创建期改写"
  - "VerifierDlls 与 Application Verifier 加载链"
  - "SilentProcessExit 的退出期触发"
  - "注册表执行面的遥测与取证"
signals:
  - "样本字符串或导入表中出现 AppInit_DLLs、LoadAppInit_DLLs、Image File Execution Options"
  - "Sysmon 13 事件写入 Image File Execution Options 下的 Debugger 或 VerifierDlls"
  - "进程创建事件的父进程是 rundll32/cmd 等非预期宿主，命令行尾部带目标镜像路径"
  - "同一个 DLL 被大量互不相关的进程加载，且路径不在 System32"
  - "AppInit_DLLs 非空但 LoadAppInit_DLLs 为 0，或 RequireSignedAppInit_DLLs 与 Secure Boot 状态矛盾"
  - "GlobalFlag 出现 0x100 或 0x200，并伴随 VerifierDlls 列表或 SilentProcessExit 子键"
load_when: "在样本静态特征、主机注册表或 Sysmon 事件里看到 AppInit_DLLs、IFEO Debugger、VerifierDlls、SilentProcessExit 痕迹，需要判断该执行面在当前构建上是否仍然生效、如何复现与如何取证时加载本文。"
---

# CTF Reverse - AppInit_DLLs 与 IFEO 执行面

> **适用版本**：Windows 10 22H2 (19045)、Windows 11 23H2 (22631) 与 24H2 (26100)、Server 2019/2022；需区分 UEFI Secure Boot 开启与关闭两种状态
> **最后更新**：2026-12-14
> **覆盖**：AppInit_DLLs 的加载点与签名约束、IFEO 下 Debugger/VerifierDlls/SilentProcessExit 三条触发路径、对应注册表值与遥测面；不覆盖 DLL 搜索顺序与旁加载清单构造
> **参考**：Microsoft Learn《AppInit DLLs》《Secure Boot and AppInit DLLs》、MITRE ATT&CK T1546.010/T1546.012、Sysinternals Sysmon 文档
> **边界**：DLL 搜索顺序与 KnownDLLs 的机制见 `knowledge/misc-windows-dll-search-order.md`；已签名 DLL 的借用与清单构造见 `knowledge/misc-windows-dll-sideloading.md`；本文只讨论这两个注册表键作为“执行面”的触发条件、当前状态与取证方法，不重复讲搜索顺序与旁加载细节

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

AppInit 与 IFEO 的共同点是“用注册表把执行点挪到进程生命周期的两端”：AppInit 挪到 `user32.dll` 附加期，IFEO 挪到进程创建期或退出期。Triage 时先把“键存在”与“键生效”分开，再看写入者与触发对象。

- **`AppInit_DLLs` 非空** → 只要加载 `user32.dll` 的进程都会走这条路径，扇出极大；先确认开关与签名要求，而不是急着找 DLL 本体 → `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v LoadAppInit_DLLs`，再查 `/v RequireSignedAppInit_DLLs` 与 `/v AppInit_DLLs`（三个值必须一起看，单独看 `AppInit_DLLs` 会误判）。
- **`LoadAppInit_DLLs` = 0** → 键存在但路径不执行，这是“残留痕迹”而不是“活动持久化”；值为 `REG_DWORD`，Windows 8 起默认 0 → `reg query ... /v LoadAppInit_DLLs` 直接给结论，别用“值非空”当证据。
- **`RequireSignedAppInit_DLLs` = 1 且列表里 DLL 未签名** → 加载被拒，注册表里仍留着配置；这类主机上出现的“DLL 没加载”不是写错路径 → `Get-AuthenticodeSignature -LiteralPath <dll>` 看 `Status`/`SignerCertificate`，再 `Confirm-SecureBootUEFI` 确认 Secure Boot 状态。
- **IFEO 子键下存在 `Debugger`** → 目标镜像每次启动都会被改写成“调试器 + 目标路径 + 原参数”的命令行，父进程变成调试器映像 → Sysmon 1 里看 `ParentImage` 与 `CommandLine` 尾部是否为目标镜像；`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger`。
- **IFEO 子键下存在 `VerifierDlls`** → 该值本身不触发加载，必须同键 `GlobalFlag` 含 `0x100`（`FLG_APPLICATION_VERIFIER`）才由 `verifier.dll` 读取 → `reg query "<IFEO 键>\<镜像名>" /v GlobalFlag`；`GlobalFlag` 缺失时这条痕迹是死配置。
- **IFEO 子键下存在 `SilentProcessExit\MonitorProcess`** → 目标进程退出时由系统拉起监控进程，属于“退出期”而非“创建期”触发 → `reg query "<IFEO 键>\<镜像名>\SilentProcessExit" /s`；同时看同键 `GlobalFlag` 是否含 `0x200`。
- **Sysmon 13 的 `TargetObject` 命中 `\Image File Execution Options\`** → 谁在写、写的是哪个镜像键；事件里的 `Image` 字段是写入进程，`Details` 是写入值 → `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath "*[System[EventID=13]]" | Where-Object { $_.Message -match 'Image File Execution Options' }`。
- **Sysmon 7 里同一 DLL 出现在几十个进程的模块列表** → AppInit 的扇出特征；正常业务 DLL 不会跨进程无差别出现 → 统计 `ImageLoaded` 的进程数，再看 `Signed`/`Signature` 字段是否为空；路径在 `System32` 之外时优先级最高。
- **安全日志 4657 没有记录但键确实被改过** → 4657 依赖注册表对象的 SACL（对象访问审计），默认不开；不能因为“没有 4657”就认定没人写过 → `auditpol /get /category:"Object Access"` 看 `Registry` 子类是否启用。
- **进程被“调试器”拉起却看不到调试器窗口** → IFEO `Debugger` 指向的是无界面宿主（`rundll32`、`cmd`、`wscript`），目标进程实际未被调试 → 看命令行是否含目标镜像全路径，以及 `Debugger` 值是否带参数；真正的调试器会带 `-p`/`-o` 之类参数。

## 核心知识点

### AppInit_DLLs 的加载点：user32 的进程附加期

`AppInit_DLLs` 的机制不在加载器，而在 `user32.dll` 自己的初始化路径：进程加载 `user32.dll` 时，其 DLL 初始化代码读取 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows` 下的两个值，把列表里的 DLL 逐个 `LoadLibrary`。因此：

- 触发条件不是“进程启动”，而是“进程加载 user32”。不加载 user32 的进程（部分服务宿主、纯控制台工具、精简容器镜像里的进程）收不到，这是“我的 DLL 只进了一半进程”的第一解释。
- 注入发生在目标进程主线程仍在模块初始化链里的时候，DLL 的 `DLL_PROCESS_ATTACH` 早于许多业务 DLL 的初始化，适合做早期挂钩，也容易被“模块加载顺序异常”类检测命中。
- 键下的三个值分工明确：`AppInit_DLLs`（`REG_SZ`/`REG_EXPAND_SZ`，DLL 列表）、`LoadAppInit_DLLs`（`REG_DWORD`，总开关）、`RequireSignedAppInit_DLLs`（`REG_DWORD`，签名强制）。只改第一个值而不动第二个，在 Windows 8 以后等于没改。

对逆向的用处：拿到一个“全机行为异常”的样本时，如果它只在 GUI 进程里起作用、服务里没动静，先怀疑 AppInit 而不是注入框架。验证命令：`Get-Process -Name notepad | Select-Object -ExpandProperty Modules | Where-Object ModuleName -eq 'user32'`，能列出即说明该进程会走 AppInit 路径。

### 签名与 Secure Boot：三道门槛的耦合

现代构建上 AppInit 能不能用，取决于三道门槛是否同时放行，缺一道就只剩注册表痕迹：

1. **总开关**：`LoadAppInit_DLLs`。Windows 7 及更早默认 1，Windows 8 起默认 0——这是该技术从“默认可用”变成“需要显式打开”的分水岭。
2. **Secure Boot**：固件开启 Secure Boot 的机器上，微软文档要求 AppInit DLL 必须由能链到 Microsoft 根的证书签名，`RequireSignedAppInit_DLLs` 默认置 1。消费级新机普遍默认开启 Secure Boot，所以这条路径在这些机器上事实上被封死。
3. **位数与注册表视图**：64 位进程加载 64 位 `user32.dll`，读 64 位视图的键；32 位进程加载 `SysWOW64` 下的 `user32.dll`，读写被重定向到 `HKLM\SOFTWARE\WOW6432Node\...\Windows`。只写 64 位视图时，32 位进程一个都不会中招。

三条结论要分开写清楚，不能混成“AppInit 还能用”：`原语仍成立`（机制没被移除）、`需要额外前置条件`（关 Secure Boot、开开关、签名）、`已被默认策略封堵`（默认配置的 Win10/11）。CTF 题里出现 AppInit 时，先问“出题机是不是关了 Secure Boot”，再决定往哪个方向找证据。

### IFEO Debugger：把执行面提前到进程创建

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<镜像名>` 这个键的历史用途是给指定映像挂调试器。`Debugger`（`REG_SZ`）被读取后，原本的 `CreateProcess` 调用被改写成“先启动 Debugger，再把目标镜像路径和原参数作为命令行传给 Debugger”。几个必须写进判断里的细节：

- **键名是镜像文件名，不是全路径**，比较时不区分大小写；同名的不同目录映像共享同一份配置。
- **改写发生在 `CreateProcessInternalW` 这一层**，所以绕过 `CreateProcess*`、直接走 `NtCreateUserProcess` 创建的进程可能不命中这条改写（这一点随构建实现变化，需在目标构建上复测，不要当通用结论）。
- **32 位目标走 WOW64 重定向**：给 32 位程序配 `Debugger` 时值要写在 `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<镜像名>`，否则“配置成功但不触发”。
- **受保护进程不适用**：PPL/ELAM 保护的系统进程跳过 IFEO `Debugger`，这也是“拿系统进程做靶子必然失败”的原因。
- **同一键还是逐映像缓解措施的存放点**：`MitigationOptions`、`DisableExtensionPoints` 一类值也在这里，取证时不要只盯 `Debugger`，误把缓解配置当成执行配置。

从攻击链角度，`Debugger` 的价值不是“注入代码”，而是“让合法签名宿主替我启动”。所以真正要审的是 `Debugger` 指向的宿主是否接受尾部参数、是否会把参数当脚本/模块加载。若宿主忽略参数，目标镜像根本不会运行，链路就断在第一步。

### VerifierDlls 与 GlobalFlag：加载器里的第二道门

`VerifierDlls` 常被写成“IFEO 注入”，但它有一条独立的前置条件：同键 `GlobalFlag` 的 `0x100` 位（`FLG_APPLICATION_VERIFIER`）。置位后，加载器在进程初始化早期加载 `verifier.dll`，后者读取 `VerifierDlls` 列表（`REG_SZ`，多个 DLL 以分隔符并列），逐个 `LoadLibrary`。要点：

- DLL 的 `DLL_PROCESS_ATTACH` 发生在主映像入口点之前，且早于多数业务初始化，适合做“入口前”动作。
- 没有 `0x100` 时 `VerifierDlls` 只是无害字符串；反过来只有 `0x100` 而没有列表也不会加载任何东西。两者必须同时存在。
- 位数必须匹配：64 位目标要 64 位 DLL，32 位目标要 32 位 DLL（同样受 WOW64 视图影响）。
- 现代构建对加载的 DLL 有签名要求，未签名 DLL 在启用签名强制的环境中会被拒绝；具体拒绝条件随构建不同，写结论时必须带“在 <构建> 上复测”。
- 观测点很明确：目标进程模块列表里出现 `verifier.dll`，而该进程平时不跑 Application Verifier，这本身就是异常信号。

CTF 场景里，这类题通常给一个“带 Application Verifier 配置”的样本，让你从注册表还原出被加载的 DLL 名，再去分析 DLL 里的导出与 `DllMain`。注意 `VerifierDlls` 里可能是相对路径或环境变量，解析时要按目标进程的工作目录展开。

### SilentProcessExit：进程退出期的第二跳

同一 IFEO 键下的 `SilentProcessExit` 子键把执行点放到“目标退出”这一刻：`GlobalFlag` 置 `0x200`（`FLG_MONITOR_SILENT_PROCESS_EXIT`）后，系统在目标进程退出时按 `SilentProcessExit\MonitorProcess`（`REG_SZ`）拉起监控进程，`ReportingMode`（`REG_DWORD`）控制上报行为。它的价值在于：

- 触发者是“刚退出的进程”，进程树里父进程已经消失或正在消失，时间窗极短，基于父子关系的关联容易断。
- 监控进程只在目标退出时出现一次，常驻扫描看不到；适合做“延迟执行”或“清理后动作”。
- 与 `Debugger` 的区别：一个是创建期改写命令行，一个是退出期旁路拉起，二者可以并存于同一镜像键，取证时要分别看。

验证方式：`gflags` 里能直观看到该键的监控配置；命令行侧用 `Get-WinEvent` 拉 Sysmon 1，筛 `ParentImage` 为刚退出进程名的事件。若目标进程被强杀（`TerminateProcess`）也应触发退出路径，但“系统崩溃/断电”不触发，这是判断“为什么没起来”的一条分界。

### 时效性：当前版本窗口与失效分层

| 执行面 | 版本窗口 | 当前状态 | 失效原因 / 代价 |
| --- | --- | --- | --- |
| AppInit_DLLs | Win10 22H2 / Win11 23H2·24H2；Server 2019·2022 | 已被默认策略封堵（默认配置），关闭 Secure Boot 并手工开开关时条件可用 | Win8 起 `LoadAppInit_DLLs` 默认 0；Secure Boot 机器要求签名链到 Microsoft 根；32/64 位视图分离 |
| IFEO `Debugger` | Win10 1809 起至 Win11 24H2 (26100) 仍在 | 条件可用 | 受保护进程跳过；指向非系统目录映像时 EDR 默认告警；32 位目标需写 WOW6432Node |
| IFEO `VerifierDlls` | 同上 | 条件可用 | 必须同时有 `GlobalFlag` 0x100；DLL 需匹配位数；现代构建对签名有要求 |
| IFEO `SilentProcessExit` | 同上 | 条件可用 | 必须同时有 `GlobalFlag` 0x200；只在进程退出路径触发；写入即留 Sysmon 13 痕迹 |

近 24 个月（2024–2026）的变化可以用三句话概括：微软没有移除这些键，文档仍把它们当受支持的配置面；消费级机器的 Secure Boot 默认开启让 AppInit 从“可用”退化成“仅取证价值”；主流 EDR 已把 IFEO 键写入纳入默认告警，`Debugger` 指向用户目录映像几乎必然被拦。写免杀结论时应按“原语仍成立 / 需额外前置 / 默认封堵”三层分开表述，不要把某一版的可用性写成通杀。

## 攻击链与解题流程

### Step 1：从样本里定位执行面

**目的**：先分清样本写的是 AppInit、IFEO `Debugger`、`VerifierDlls` 还是 `SilentProcessExit`，避免在错误的键上找证据。

**命令**：

```powershell
strings -n 8 sample.exe | Select-String -Pattern 'AppInit|Image File Execution|VerifierDlls|SilentProcessExit|LoadAppInit'
# 没有 strings 时：把原始字节转成 ASCII 再粗筛（样本较小时可行）
[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('sample.exe')) -split "`0" |
  Select-String -Pattern 'AppInit_DLLs|Image File Execution Options'
```

**失败分支**：字符串被加密或压缩时改看导入表——`reg.exe` 不会被导入，但 `advapi32!RegSetValueExW`/`RegCreateKeyExW` 会在；再退一步用 Procmon 在受控环境里跑一次，按 `RegSetValue` 操作过滤。

### Step 2：核对生效条件

**目的**：把“键存在”变成“键生效”，确定目标机是否满足开关、签名、位数三个条件。

**命令**：

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v LoadAppInit_DLLs
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v RequireSignedAppInit_DLLs
Confirm-SecureBootUEFI
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger
```

**失败分支**：`Confirm-SecureBootUEFI` 在非 UEFI 机器上报错（返回错误而非 False），此时按“Secure Boot 未启用”处理但要在报告里注明是“查询失败”而不是“已关闭”；`reg query` 报“系统找不到指定的注册表项”说明键根本不存在，转向别的持久化面。

### Step 3：用无害 DLL 复现加载路径

**目的**：确认目标构建上这条路径到底会不会走，而不是只靠文档推断。

**命令**：编译一个只在 `DllMain` 里追加一行日志的测试 DLL（见工具节），把路径写进 `AppInit_DLLs` 并置 `LoadAppInit_DLLs=1`，然后启动 `notepad.exe`。检查日志与模块列表：

```powershell
Start-Process notepad.exe; Start-Sleep -Seconds 2
Get-Process notepad | Select-Object -ExpandProperty Modules |
  Where-Object { $_.FileName -like '*testhook*' } | Format-List ModuleName, FileName
```

**失败分支**：日志为空且模块列表没有该 DLL 时，依次排除——目标没加载 `user32.dll`、签名要求未满足（看 `RequireSignedAppInit_DLLs`）、32/64 位视图写错、DLL 依赖缺失导致 `LoadLibrary` 失败（用 `dumpbin /dependents` 查）。

### Step 4：验证触发点与遥测

**目的**：确认触发时机（创建期/退出期/附加期）与留下的证据，供写报告或做检测规则。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object { $_.Id -in 1,7,13 -and $_.Message -match 'testhook|Image File Execution' } |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：Sysmon 没装或没配 13 类事件时，退回 `Microsoft-Windows-Kernel-Registry` ETW 或 Procmon 的 `RegSetValue` 记录；安全日志 4657 需要先开对象访问审计，不能拿“没有 4657”当“没发生”。

### Step 5：取证收尾与清理判定

**目的**：把痕迹还原成时间线，并确认实验环境已恢复，避免把测试配置当成样本行为。

**命令**：

```powershell
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<镜像名>" /f
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" |
  ForEach-Object { Get-ItemProperty $_.PSPath } | Select-Object PSChildName, Debugger, VerifierDlls, GlobalFlag
```

**失败分支**：删除报“拒绝访问”说明当前不是管理员或键被 ACL 保护，先 `Get-Acl` 看权限；若删除后行为仍在，检查是否存在 32 位视图的同名键，以及是否有第二个持久化点（服务、计划任务）在维持。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| AppInit + 借用第三方签名的 DLL | Secure Boot 开启、`RequireSignedAppInit_DLLs=1` | 需要一枚能链到 Microsoft 根的签名，通常来自合法软件组件 | 签名主体与 DLL 行为不符，容易被证书信誉与文件哈希关联 |
| AppInit + 系统目录同名 DLL | 目标搜索顺序可被利用 | 列表里只写文件名，靠搜索顺序落到可写目录 | 与旁加载同源风险，见 `knowledge/misc-windows-dll-sideloading.md` |
| AppInit 只写 32 位视图 | 目标为 32 位进程 | 写 `WOW6432Node` 才生效，64 位进程不受影响 | 覆盖面减半，容易被“只有部分进程中招”误判为失败 |
| IFEO `Debugger` → `rundll32.exe` | 目标键可写、宿主接受参数 | 宿主用 `,` 语法调用导出，命令行尾部参数被当作目标镜像路径 | 进程树里出现 `rundll32` 且父进程异常，Sysmon 1 直接可见 |
| IFEO `Debugger` → `cmd.exe /c` | 需要多跳或串联脚本 | 多一层 shell，便于串联多条命令 | 命令行里出现 `cmd /c` 与目标路径同现，启发式极易命中 |
| IFEO `Debugger` → 系统宿主（如 `WerFault.exe`） | 想把父进程“正常化” | 父进程是系统目录里的合法签名宿主 | 宿主自身行为与参数不匹配，且 `Debugger` 值仍留在注册表可查 |
| `VerifierDlls` + `GlobalFlag=0x100` | 需要入口前执行、目标键可写 | DLL 在 `DllMain` 阶段被加载，早于主映像入口 | 模块列表出现 `verifier.dll` 与陌生 DLL，且 0x100 位可查 |
| `VerifierDlls` + 已签名 DLL 侧载 | 签名要求严格时 | 列一个合法签名 DLL，再由它加载同目录载荷 | 组合拳，但每一步都留痕（模块加载 + 文件落地） |
| `SilentProcessExit` + `GlobalFlag=0x200` | 需要退出期触发 | 只在目标退出时拉起监控进程，常驻扫描看不到 | 进程树父子关系断裂，需按“父进程刚退出”特征关联 |
| `GlobalFlag` 同时置 `0x100` 与 `0x200` | 同时要入口前与退出期动作 | 一个键承载两条路径，取证时容易只看到一条 | 位掩码同时非零，反而是强特征 |

## 工具与脚本模板

- **reg.exe**：查/写注册表值。关键参数 `/v` 取值、`/s` 递归、`/reg:32`/`/reg:64` 指定视图（排查 32 位重定向必用）。
- **PowerShell `Get-ItemProperty` / `Get-AuthenticodeSignature`**：批量枚举 IFEO 子键并核对签名状态，无需额外安装。
- **Sysinternals Autoruns**：`AppInit` 与 `Image File Execution Options` 两个页签直接列出现存配置，勾掉 `Hide signed Microsoft entries` 才能看到借用签名的项。
- **Sysinternals Process Explorer**：`View → Lower Pane → DLLs` 看某进程是否加载了可疑 DLL，`Image → Verify` 校验签名。
- **Sysinternals Process Monitor**：过滤 `Operation is RegSetValue` 且 `Path contains Image File Execution Options`，抓写入者与写入时机。
- **Sysinternals Sysmon**：至少开 1（进程创建）、7（映像加载）、13（注册表值设置）；13 是 IFEO 写入的主证据。
- **Sysinternals Sigcheck**：`sigcheck -a -h <dll>` 看签名链、哈希与熵，批量核对 AppInit 列表里的 DLL。
- **gflags.exe**：查看/设置 `GlobalFlag` 的 `0x100`、`0x200` 位，比手写 `reg add` 少出错。
- **Application Verifier（appverif.exe）**：验证 `VerifierDlls` 语义与加载时机，理解“为什么只配列表不生效”。
- **dumpbin /dependents**：确认测试 DLL 的依赖是否齐全，排除 `LoadLibrary` 静默失败。
- **wevtutil / Get-WinEvent**：导出 Sysmon 13 与安全 4657 做时间线，`wevtutil qe` 适合离线取证。
- **PE-bear / CFF Explorer**：看 DLL 导出、`DllMain` 是否存在、机器类型（x86/x64）是否与目标匹配。

最小体检脚本（只读，不修改任何配置）：

```powershell
# 用途：枚举 AppInit_DLLs 与 IFEO 下的执行类键值，标出可疑项与签名状态
$win = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'

# 1) AppInit 三件套
$w = Get-ItemProperty -Path $win -ErrorAction SilentlyContinue
[pscustomobject]@{
    AppInit_DLLs              = $w.AppInit_DLLs
    LoadAppInit_DLLs          = $w.LoadAppInit_DLLs
    RequireSignedAppInit_DLLs = $w.RequireSignedAppInit_DLLs
} | Format-List

# 2) IFEO 三类触发值与签名
Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.Debugger -or $p.VerifierDlls -or $p.GlobalFlag) {
        $status = 'n/a'
        if ($p.Debugger) {
            $exe = ($p.Debugger -split '\s+')[0].Trim('"')   # 去掉参数只取宿主路径
            if (Test-Path $exe) { $status = (Get-AuthenticodeSignature -LiteralPath $exe).Status }
        }
        [pscustomobject]@{
            Image        = $_.PSChildName
            Debugger     = $p.Debugger
            VerifierDlls = $p.VerifierDlls
            GlobalFlag   = ('0x{0:X}' -f [int]$p.GlobalFlag)   # 0x100 入口前 / 0x200 退出期
            HostSig      = $status
        }
    }
} | Format-Table -AutoSize
```

用于验证加载路径的无害测试 DLL（只写日志，不做其他动作）：

```c
// 编译：cl /LD /EHsc testhook.c  （目标位数需与进程一致）
#include <windows.h>
static void LogLine(const char* tag) {
    HANDLE h = CreateFileA("C:\\temp\\testhook.log", FILE_APPEND_DATA, FILE_SHARE_READ,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD n; WriteFile(h, tag, (DWORD)lstrlenA(tag), &n, NULL);   // 只记录标签
    WriteFile(h, "\r\n", 2, &n, NULL);
    CloseHandle(h);
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) LogLine("attached");        // 附加期即落日志
    return TRUE;
}
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 注册表里 `AppInit_DLLs` 有值，DLL 却从不加载 | `LoadAppInit_DLLs` 为 0（Win8 起默认） | 同键查 `LoadAppInit_DLLs`，为 0 时手动置 1 后再测 |
| 部分进程加载、部分不加载 | 目标进程没有加载 `user32.dll` | `Get-Process <name> \| Select-Object -ExpandProperty Modules` 过滤 `user32` |
| 32 位程序不加载，64 位正常 | 键写在 64 位视图，32 位进程读 `WOW6432Node` | `reg query ... /reg:32` 对比两个视图 |
| 配了 `VerifierDlls` 但没有效果 | 缺 `GlobalFlag` 的 `0x100` 位 | 查同键 `GlobalFlag`，用 `gflags` 置位后重测 |
| `VerifierDlls` 指向的 DLL 被拒绝 | 位数不匹配或签名不满足要求 | 用 `dumpbin /headers` 看机器类型，`Get-AuthenticodeSignature` 看状态 |
| IFEO `Debugger` 对某系统进程无效 | 目标受 PPL/ELAM 保护 | Process Explorer 的 `Protection` 列显示 `PsProtectedSigner...` |
| `Debugger` 配好后目标程序反而起不来 | 宿主不处理尾部参数，目标镜像没被执行 | 手动用同样命令行跑一次宿主，看是否拉起目标 |
| `SilentProcessExit` 从未触发 | 缺 `GlobalFlag` 的 `0x200`，或目标被非正常路径终止 | `gflags` 查看监控配置；用正常退出与强杀各测一次 |
| 打不开注册表键，报“拒绝访问” | 键 ACL 限制或当前非管理员 | `Get-Acl <键路径>` 看 ACE；用管理员上下文重试 |

## 进阶方向

- **`Debugger` 与 `NtCreateUserProcess` 的关系**：改写发生在用户态 `CreateProcessInternalW` 一层，直接 syscall 创建进程是否绕过 IFEO，需要在 26100 上逐版本实测（未验证）。
- **`VerifierDlls` 的签名校验策略**：不同构建对签名链、EKU、目录的要求是否一致，缺少公开的逐版本矩阵（未验证）。
- **`SilentProcessExit` 的调度主体**：监控进程由哪一层拉起、强杀与正常退出的差异，需要在 ETW 上抓进程创建的父亲链路确认（未验证）。
- **AppInit 在容器与会话 0 的行为**：容器镜像里 `user32.dll` 的加载路径与桌面会话不同，是否完全跳过 AppInit 尚未系统验证（未验证）。

## 参考来源

- [AppInit DLLs](https://learn.microsoft.com/en-us/windows/win32/dlls/appinit-dlls) （访问于 2026-12-14）
- [Secure Boot and AppInit DLLs](https://learn.microsoft.com/en-us/windows/win32/dlls/secure-boot-and-appinit-dlls) （访问于 2026-12-14）
- [MITRE ATT&CK T1546.010: AppInit DLLs](https://attack.mitre.org/techniques/T1546/010/) （访问于 2026-12-14）
- [MITRE ATT&CK T1546.012: Image File Execution Options Injection](https://attack.mitre.org/techniques/T1546/012/) （访问于 2026-12-14）
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Autoruns for Windows](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) （访问于 2026-12-14）
- [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) （访问于 2026-12-14）
- [gtworek/PSBits](https://github.com/gtworek/PSBits) （访问于 2026-12-14）
