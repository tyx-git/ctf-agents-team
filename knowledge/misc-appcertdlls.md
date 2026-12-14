---
title: "CTF Misc - AppCertDlls 进程创建全局注入"
categories: ["misc"]
topics: ["AppCertDlls", "DLL 注入", "Session Manager", "持久化", "CreateProcess", "注册表 ACL"]
signals:
  - 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls 下出现指向非系统目录的字符串值'
  - 'Sysmon 7 中同一个 Image 被 explorer.exe、svchost.exe、services.exe 等互不相关的进程反复加载'
  - '该 Image 路径不在 System32/WinSxS 下，且 Signed 字段为 false 或签名为非微软'
  - 'ImageLoad 时间紧贴 ProcessCreate 之前，加载者是父进程而不是新建的子进程'
  - '线程栈上出现 kernelbase 的 CreateProcess 路径，其上方的模块正是该 DLL'
  - 'SYSTEM hive 中 Session Manager\AppCertDlls 键的 mtime 与系统补丁/装机时间不符'
  - '4657 注册表审计事件记录该键 SetValue，主体是普通用户 SID 而非 SYSTEM/TrustedInstaller'
  - 'Amcache.hve 里该 DLL 的首次出现时间与键写入时间落在同一分钟'
load_when: "加载本文的条件：题目给出注册表 SAM/SYSTEM hive、Sysmon 7 映像加载日志或一组「同一 DLL 被大量进程加载」的记录，需要判断是否为 AppCertDlls 全局注入；或需要在授权环境验证该持久化点是否仍然生效、与 AppInit_DLLs/IFEO 如何区分时。"
---

# CTF Misc - AppCertDlls 进程创建全局注入

> **适用版本**：Windows 7 SP1–Windows 11 25H2 / Server 2008 R2–2025；该键在 NT 系内核上一直存在，加载行为随版本微调，是否生效以目标版本实测为准。
> **最后更新**：2026-12-14
> **覆盖**：AppCertDlls 键结构、加载时机与调用方语义、位数与错误码、与 AppInit_DLLs/IFEO/ServiceDll 的差异、权限门槛与三线检测。
> **参考**：MITRE ATT&CK T1546.009 及其原子测试、Sysinternals 文档、注册表与映像加载取证工具文档。
> **边界**：与 `knowledge/misc-windows-dll-sideloading.md` 的分工：它讲"借合法宿主加载恶意同名 DLL"的搜索顺序与劫持点；本文讲"由内核路径在每个创建进程的宿主里强制加载"的全局注入点，二者检测差异完全不同。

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

1. **键下非系统路径**：`reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"` 返回值里出现 `C:\Users\...`、`C:\ProgramData\...`、`%TEMP%` 展开式，而不是 System32/WinSxS。
2. **同一 DLL 跨进程复现**：Sysmon 7 里该 Image 的 `ProcessId` 覆盖 explorer、svchost、services、第三方应用等互不相关的宿主，且没有共同的产品目录。
3. **加载顺序倒置**：ImageLoad 时间戳早于被创建子进程的 ProcessCreate 事件几百微秒到几毫秒，说明 DLL 进的是**调用方**，不是新进程。
4. **调用栈形状**：在调试器里对 `DllMain` 下断，栈顶向上的调用者是 `kernelbase!CreateProcessInternalW` 一线，而不是 `LoadLibraryEx` 或 `LdrLoadDll` 的显式调用。
5. **签名与路径矛盾**：Image 有微软签名但落在用户可写目录，或签名主体是"个人开发者"，与"系统组件"的外观不符。
6. **键 ACL 异常**：`Get-Acl` 显示 `Everyone`/`Users` 对该键有 `SetValue`，正常系统只应给 SYSTEM/Administrators/TrustedInstaller。
7. **审计缺口**：该键没有设置 SACL，所以 4657 根本不会记；取证时必须先说明"没有 4657 不等于没人改"。
8. **落地时间线**：`Amcache.hve` 的 `Root\InventoryApplicationFile` 里该 DLL 的记录时间与键 mtime 接近，而系统补丁记录（CBS 日志）里没有对应组件。
9. **加载失败痕迹**：位数不匹配时 `CreateProcess` 仍成功，但事件日志/调试输出里出现 `STATUS_INVALID_IMAGE_FORMAT (0xC000007B)` 的加载失败记录，这种"失败但无报错"是 AppCertDlls 特有的。
10. **卸载后仍加载**：键被删除后新进程仍在加载该 DLL——说明加载器把映像缓存进了某个长驻宿主（services/explorer），需要重启宿主才能完全消失。

## 核心知识点

### 键结构与生效面：谁在什么时候被注入

注册表位置固定：

```
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls
```

- 值名是**任意字符串**（不是固定名），值数据是 DLL 的完整路径，常见 `REG_SZ`/`REG_EXPAND_SZ`；因此"看起来像系统组件的值名 + 用户目录的路径"是最典型的伪装。
- 生效时机：**每次调用 `CreateProcess`、`CreateProcessAsUser`、`CreateProcessWithTokenW`、`CreateProcessWithLogonW`、`WinExec` 时**，由调用方进程在真正创建子进程之前加载。
- 加载对象是**调用方**，不是被创建的子进程。这条语义决定了两个后果：一是 DLL 会进入大量完全无关的宿主；二是 `DllMain` 里做重活会拖慢每一次进程创建，容易把系统拖到卡死。
- 该键位于 `HKLM\SYSTEM` 下，**不受 WOW64 重定向影响**：32 位与 64 位调用方读同一份列表，因此无法用 `Wow6432Node` 给两个位数分别配置。

### 加载语义：调用方进程、位数与错误码

| 观察项 | 表现 | 解释 |
| --- | --- | --- |
| 加载者 | Sysmon 7 的 `ProcessId` 是 explorer/svchost 等 | 加载发生在调用 CreateProcess 的进程里 |
| 位数不匹配 | 64 位 DLL 放进 32 位调用方 | 加载失败 `0xC000007B`（`STATUS_INVALID_IMAGE_FORMAT`），但 `CreateProcess` 本身仍返回成功 |
| 依赖缺失 | DLL 依赖非系统 CRT/DLL | 加载失败 `0xC0000135`（`STATUS_DLL_NOT_FOUND`），同样不影响子进程创建 |
| 初始化失败 | `DllMain` 返回 FALSE | `0xC0000142`（`STATUS_DLL_INIT_FAILED`）写进加载失败记录 |
| 加载次数 | 每创建一次进程就加载一次 | 高频创建场景（编译、脚本循环）会放大痕迹与开销 |

做题时的关键判据：**"DLL 出现在父进程里、且父进程随后创建了子进程"** 这一对组合，比"DLL 出现"本身更有价值；单纯看 ImageLoad 会被正常的显式 `LoadLibrary` 淹没。

### 与 AppInit_DLLs / IFEO / ServiceDll 的差异

| 维度 | AppCertDlls | AppInit_DLLs | IFEO Debugger | ServiceDll |
| --- | --- | --- | --- | --- |
| 键位置 | `Session Manager\AppCertDlls` | `...\Windows NT\CurrentVersion\Windows` | `...\Image File Execution Options\<image>` | `Services\<svc>\Parameters` |
| 触发 | 每次 CreateProcess 调用 | 每个加载 user32 的 GUI 进程初始化 | 指定映像启动时替换执行 | 服务启动时由 svchost 加载 |
| 注入对象 | 调用方进程 | 目标 GUI 进程自身 | 被替换的映像 | 服务宿主 |
| 是否需重启 | 否（新进程即生效） | 否（新进程即生效） | 否 | 是（服务重启） |
| 签名门槛 | 无强制签名（受 CI/WDAC 约束） | Win8 起要求已签名且 `LoadAppInit_DLLs=1` | 无 | 无（受驱动/服务签名策略约束） |
| 主要证据 | Sysmon 7 + 键 mtime | Sysmon 7 + 两个值 | 键 + 命令行替换 | Sysmon 7 + 服务键 |

这四者的共同点是"合法宿主 + 非系统目录 DLL"，差异在于**谁被注入**与**什么时候被注入**；CTF 题常把两条链同时放进去，要求按"注入对象"分类。

### 权限、签名与 CI 门槛

- **写权限**：默认只有 SYSTEM、Administrators、TrustedInstaller 可写；普通用户改写会得到 `ERROR_ACCESS_DENIED (5)`。因此该点是**管理员级持久化**，不能用于低权限驻留。
- **签名**：与 `AppInit_DLLs` 不同，AppCertDlls 没有"必须已签名"的硬门槛；但 2023 年后企业环境的 WDAC/CI 策略、以及 EDR 的"unsigned image load"规则会直接命中，实际可用性取决于策略而非内核。
- **HVCI/VBS**：属于内核代码完整性，不影响用户态 DLL 加载，因此不能靠 HVCI 阻断，也不能靠它绕过。
- **加载器锁**：加载发生在进程创建的敏感路径上，`DllMain` 里调用 `LoadLibrary`、等待其它线程、做网络请求都可能死锁；这也是"能装上但系统卡死"的常见原因。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| 键仍被读取 | 仍然成立 | Windows 10/11（含 24H2/25H2）与 Server 2016–2025 的 CreateProcess 路径仍查询该键，2024–2026 的原子测试仍以其为目标 |
| 管理员写入 | 仍然成立 | 需要 SYSTEM/Administrators 权限，无用户级变体 |
| 全局加载面 | 仍然成立 | 每次进程创建都加载，痕迹量极大，2023 年后主流 EDR 把它列为高噪声规则 |
| 无签名可用 | 窗口收窄 | 无签名 DLL 在开启 WDAC/CI 的环境中会被拒；企业环境实际需要签名或复用已签名 DLL |
| 免重启生效 | 仍然成立 | 新进程即加载；但已加载的宿主不刷新，删除键后旧宿主仍带模块 |
| "完全隐蔽" | 已失效 | 2010 年代"只在少数进程出现、难以发现"的说法不成立；现在的问题是痕迹太多而不是太少 |
| 仅历史题 | 仅历史题 | 依赖 `AppCertDlls` + `Wow6432Node` 分别配置位数的写法不存在（该键不受重定向），遇到即错题 |

判断口径：先确认键是否可写（ACL），再确认目标版本是否有 CI 策略，最后确认位数匹配；三条都成立才谈"当前可用"。

### 检测面：Sysmon 7、注册表审计、Amcache 三线

- **Sysmon 7（ImageLoad）**：字段 `Image`、`ImageLoaded`、`Signed`、`Signature`、`ProcessId`。多数发行配置会裁剪 7 号事件，做题时先确认配置里是否包含 `ImageLoad`。
- **注册表审计 4657**：只有给该键预先设置 SACL 才会记录；事件里带 `ObjectName`、`NewValue`、`ProcessName`，是"谁改的"的唯一直接证据。
- **Amcache**：`Amcache.hve` 记录映像首次出现与 SHA1，可与键 mtime 交叉；它不记录"被谁加载"。
- **ShimCache（AppCompatCache）**：记录"被执行过的映像"，**不记录仅被加载的 DLL**，所以 AppCertDlls 的 DLL 通常不在 ShimCache 里——这个"缺失"本身可以当反向证据。
- **Prefetch**：DLL 不产生 Prefetch，宿主进程的 Prefetch 才有；不要用"没有 Prefetch"推断"没加载"。

## 攻击链与解题流程

### Step 1：只读确认键、值与 ACL

**目的**：在改任何东西之前，先确认该持久化点是否存在、是否可写、值指向哪里。

**命令**：

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
if (Test-Path $k) {
    Get-Item $k | Select-Object Name, LastWriteTime
    Get-ItemProperty $k | Format-List
    (Get-Acl $k).Access | Select-Object IdentityReference, RegistryRights, AccessControlType
} else { 'AppCertDlls 键不存在' }
```

```powershell
# 离线 hive 路径（取证场景）
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls" /s
```

**失败分支**：

- 键不存在：正常系统默认不创建该键；"没有键"不能证明"从未被用过"，需查 hive 的未分配单元与日志（`SYSTEM.LOG1/LOG2`）。
- `Get-Acl` 报 `UnauthorizedAccess`：当前不是管理员；改用离线 hive 挂载（`reg load`）读 ACL。
- 值存在但路径指向 `System32` 下不存在的文件：可能是已清理的残留，去 `Amcache` 核对是否真的加载过。

### Step 2：用 Sysmon 7 统计"跨进程重复加载"

**目的**：把"注入"从"正常加载"里分出来——判据是同一 Image 出现在大量无关宿主中。

**命令**：

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 |
  Where-Object { $_.Id -eq 7 } |
  ForEach-Object { [xml]$_.ToXml() } |
  ForEach-Object {
      [pscustomobject]@{
          Time   = $_.Event.System.TimeCreated.SystemTime
          Proc   = $_.Event.EventData.Image
          Loaded = $_.Event.EventData.ImageLoaded
          Signed = $_.Event.EventData.Signed
      }
  } |
  Where-Object { $_.Loaded -like '*\Users\*' -or $_.Signed -eq 'false' } |
  Group-Object Loaded | Sort-Object Count -Descending | Select-Object -First 10
```

**失败分支**：

- 一条 7 号事件都没有：Sysmon 配置裁剪了 ImageLoad，或 Sysmon 未安装；改用 `Microsoft-Windows-Kernel-Process`/ETW 提供者，或直接上 Process Monitor。
- 全是 `Signed=true` 的微软模块：过滤条件太宽，改按"路径不在 System32/WinSxS"收窄。
- 事件被截断：`-MaxEvents` 太小，按时间窗（`-FilterHashtable @{LogName=...; StartTime=...}`）重取。

### Step 3：确认加载发生在调用方

**目的**：验证"注入的是父进程"这一核心语义，避免把它误判成"子进程被注入"。

**命令**：

```powershell
# 只读：按 PID 对齐 7 号（ImageLoad）与 1 号（ProcessCreate）
$ev = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1, 7
    StartTime = (Get-Date).AddHours(-2)
}
$ev | ForEach-Object {
    [xml]$x = $_.ToXml()
    $d = $x.Event.EventData.Data
    [pscustomobject]@{
        Time = $_.TimeCreated
        Id   = $_.Id
        PID  = ($d | Where-Object Name -eq 'ProcessId').'#text'
        Path = (($d | Where-Object { $_.Name -in 'Image', 'ImageLoaded' }).'#text') -join ' -> '
    }
} | Sort-Object Time | Select-Object -First 40
```

```text
# 期望形态：7 号事件的 ProcessId == 1 号事件的 ProcessId（父），
# 而 1 号事件的 ProcessId 是新建子进程；两者 PID 不同才是正常形态。
```

**失败分支**：

- 7 号与 1 号的 PID 相同：说明是子进程自己在初始化时显式加载，不是 AppCertDlls；回到 Step 1 查键。
- 时间差为负（ImageLoad 晚于 ProcessCreate）：Sysmon 事件顺序受缓冲区影响，改用 Process Monitor 的 `Process Start` + `Load Image` 顺序复核。
- 看不到 7 号事件但进程确实带模块：用 Process Explorer 的 `Lower Pane → DLLs` 直接看已加载模块列表。

### Step 4：验证位数与依赖匹配

**目的**：解释"键写了、DLL 也在，但某些进程里就是没有"的现象，避免把位数问题当成"失效"。

**命令**：

```powershell
# 只读：读 PE 头判断机器类型与子系统
function Get-PEMachine($p) {
    $fs = [IO.File]::OpenRead($p); $br = New-Object IO.BinaryReader($fs)
    $fs.Position = 0x3C; $peOff = $br.ReadInt32()
    $fs.Position = $peOff + 4; $machine = $br.ReadUInt16()
    $br.Close(); $fs.Close()
    switch ($machine) { 0x8664 {'x64'} 0x14c {'x86'} 0xAA64 {'ARM64'} default {"0x{0:X}" -f $machine} }
}
Get-PEMachine 'C:\ProgramData\probe.dll'
```

**失败分支**：

- 返回 x64 但目标是 32 位宿主：跨位数必失败（`0xC000007B`），需要两套不同位数的 DLL，且无法用注册表值按位数区分——只能选一类宿主。
- DLL 依赖 `vcruntime140.dll` 等非系统 CRT：在精简系统/沙箱里 `0xC0000135`；改成静态链接或只依赖 `ntdll`/`kernel32`。
- 机器类型是 ARM64 但宿主是 x64 仿真：仿真层加载 x64 DLL 可能成功、ARM64 原生进程失败，需按进程分别核对。

### Step 5：取证对账与回滚

**目的**：把"键、加载记录、审计、落地文件"四条线对齐，形成可复核结论，并给出安全的回滚顺序。

**命令**：

```powershell
# 只读：三线对账
Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue |
  Select-Object LastWriteTime
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657} -MaxEvents 50 -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'AppCertDlls' } | Select-Object TimeCreated, Message
Get-ChildItem 'C:\Windows\AppCompat\Programs' -Filter 'Amcache.hve' -ErrorAction SilentlyContinue
```

```text
回滚顺序（先取证后动作）：
1) 导出键值与 ACL 快照；2) 导出 Amcache 中该 DLL 记录；3) 记录已加载宿主 PID；
4) 删除值；5) 重启承载宿主（或重启系统）让模块消失；6) 复查 7 号事件不再出现。
```

**失败分支**：

- 删值后仍看到加载：模块已被长驻宿主缓存，重启 explorer/services 才会消失；这不是"没删掉"。
- 4657 没有任何记录：键未设 SACL，属于正常；用键 mtime + Amcache 时间兜底，并在报告中标注审计缺口。
- Amcache 被清理：改看 `$MFT` 中该 DLL 的创建时间与 `USN` 日志，时间线精度会下降但方向一致。

## 常见变体与绕过

### 变体 1：值名伪装系统组件

值名写成 `AppCertDll`、`CertDll`、`CryptSvc` 一类，路径仍指向用户目录。差异只在"读键的人会不会看值名"；检测应忽略值名、只看路径与签名。

### 变体 2：借用已签名 DLL 落地

把已签名的合法 DLL 复制到用户可写目录并在 `DllMain` 前加跳板（或直接 side-load 其依赖），使 `Signed=true`。差异：签名检查通过，命中点变成"签名者与路径不匹配"。

### 变体 3：只针对 64 位宿主

只放 64 位 DLL，32 位调用方的加载失败被静默吞掉。差异：32 位进程里完全无痕迹，取证时容易得出"未生效"的错误结论。

### 变体 4：借 SYSTEM 宿主放大

依赖 `services.exe`、`svchost.exe`、`winlogon.exe` 等 SYSTEM 进程会调用 CreateProcess 这一事实，让 DLL 首次加载就落在高完整性上下文。差异：没有提权动作，但模块出现在 SYSTEM 进程里。

### 变体 5：代理转发 DLL

DLL 只做转发（`.def` 导出转发到系统同名 DLL），逻辑放在延迟加载的私有段里。差异：导出表与系统 DLL 一致，静态比对容易漏；动态行为才暴露。

### 变体 6：条件触发

`DllMain` 里判断父进程名、用户名、时间窗，只在目标场景动作。差异：绝大多数宿主里"加载了但什么都没做"，行为检测拿不到后续动作。

### 变体 7：与 AppInit_DLLs 双写

同时在 `AppInit_DLLs` 与 `AppCertDlls` 写入，覆盖 GUI 进程与控制台进程两个面。差异：两组键同时异常，取证时容易被误判成"一个点被写两次"。

### 变体 8：卸载键、保留内存

删除键值但不断开已加载宿主，模块继续驻留直到宿主重启。差异：注册表干净、内存仍有；只查注册表会漏。

### 变体 9：放宽键 ACL 做二次入口

把 `AppCertDlls` 键的 `SetValue` 授予 `Users`，让低权限用户以后自行写入。差异：键 ACL 本身成为持久化证据，且是最容易被忽略的一条。

### 变体 10：与 IFEO 组合双层

`Image File Execution Options\<image>\Debugger` 负责替换执行，`AppCertDlls` 负责在替换后的进程里再注入一层。差异：两条链的键完全不同，需要分别取证。

## 工具与脚本模板

1. **`reg.exe`**：`reg query ... /s`、`reg save` 导出 hive；参数以 `reg /?` 为准。
2. **Registry Explorer / RECmd**：离线读 SYSTEM hive，看键 mtime 与未分配单元。
3. **RegRipper**：`rip.exe -r SYSTEM -p appcert` 一类插件（插件名以 `-l` 列表为准）。
4. **Sysinternals Autoruns**：`Options → Hide Signed Microsoft Entries`，看 `AppCertDlls` 分类条目。
5. **Sysinternals Process Monitor**：过滤 `Operation is Load Image` 与 `Process Start`，看加载顺序。
6. **Sysinternals Process Explorer / System Informer**：`Lower Pane → DLLs` 看宿主已加载模块与路径。
7. **Sysmon**：事件 7（ImageLoad）、1（ProcessCreate）、11（FileCreate）；先确认配置包含 7。
8. **`Get-AuthenticodeSignature` / `sigcheck`**：判定签名主体、是否微软签名、是否时间戳过期。
9. **`dumpbin /headers`**：读 `machine` 与 `subsystem`，判断位数与是否 native。
10. **API Monitor**：挂钩 `CreateProcessInternalW`，看加载调用是否发生在其中。
11. **x64dbg / WinDbg**：在 `DllMain` 下断，验证调用栈来自 CreateProcess 路径。
12. **Amcache 解析器（AmcacheParser）**：核对 DLL 首次出现时间与 SHA1。
13. **只读核查脚本**（PowerShell，只读）：

```powershell
# 只读：输出 AppCertDlls 键值、ACL、每个值的 PE 位数与签名状态
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
if (-not (Test-Path $k)) { 'key-absent'; return }
$props = Get-ItemProperty $k
$props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
    $path = [Environment]::ExpandEnvironmentVariables([string]$_.Value)
    $exists = Test-Path $path
    $sig = if ($exists) { (Get-AuthenticodeSignature $path).Status } else { 'missing' }
    $machine = if ($exists) {
        $fs = [IO.File]::OpenRead($path); $br = New-Object IO.BinaryReader($fs)
        $fs.Position = 0x3C; $off = $br.ReadInt32(); $fs.Position = $off + 4
        $m = $br.ReadUInt16(); $br.Close(); $fs.Close()
        switch ($m) { 0x8664 {'x64'} 0x14c {'x86'} 0xAA64 {'ARM64'} default { '0x{0:X}' -f $m } }
    } else { 'n/a' }
    [pscustomobject]@{ ValueName=$_.Name; Path=$path; Exists=$exists; Machine=$machine; Signature=$sig }
} | Format-Table -AutoSize
(Get-Acl $k).Access | Select-Object IdentityReference, RegistryRights | Format-Table -AutoSize
```

> 脚本只读注册表与文件元数据，不加载、不注册、不修改任何 DLL；输出用于判断"值是否存在、位数是否匹配、签名是否可疑"。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 以为 DLL 注入子进程 | 在新进程里找不到模块 | 加载发生在调用方 | 对比 Sysmon 7 与 1 的 ProcessId |
| 找 `Wow6432Node` 下的键 | 找不到、误判"未配置" | `HKLM\SYSTEM` 不受 WOW64 重定向 | 直接查原路径 `/reg:64` 与 `/reg:32` |
| 位数不匹配当成"失效" | 部分进程无模块、无报错 | 加载失败 `0xC000007B` 被吞 | 读 PE `machine` 与宿主位数 |
| 只查 Sysmon 7 | 报告"无加载" | 发行配置常裁剪 ImageLoad | 先确认配置包含 7 号事件 |
| 用 ShimCache 找 DLL | 查不到 | ShimCache 只记被执行映像 | 换 Amcache + 内存模块列表 |
| 忽略键 ACL | 认为"只有管理员能写"就行 | 被放宽 ACL 后低权限可写 | `Get-Acl` 看 `SetValue` 主体 |
| 删值后仍加载 | 以为没删干净 | 长驻宿主缓存了模块 | 重启宿主后复查 7 号事件 |
| 把"值名像系统组件"当合法 | 漏掉用户目录路径 | 值名任意，路径才是判据 | 只看路径与签名，不看值名 |
| 用 HVCI 解释被阻断 | 结论与现象矛盾 | HVCI 管内核，不管用户态加载 | 查 WDAC/CI 策略与 EDR 规则 |

## 进阶方向

- **加载路径定位**：在 `kernelbase!CreateProcessInternalW` 下断，单步跟到注册表查询与 `LdrLoadDll`，把"查询键 → 加载 DLL → 创建子进程"的调用序列固化成图。
- **痕迹量实验**：在测试机上记录 10 分钟内该 DLL 被加载的次数与宿主分布，量化"痕迹太多"这一结论，作为检测阈值依据。
- **CI 策略边界**：在开启 WDAC 审计模式的机器上放无签名 DLL，观察 `CodeIntegrity/Operational` 是"拒绝"还是"仅审计"，确认企业环境里的真实门槛。
- **与 IFEO/AppInit 的交叉取证**：构造三条链同时存在的样本，练习按"注入对象"和"触发时机"把四条线索拆开。
- **CTF 出题**：给一份 Sysmon 7 日志（同一 Image 出现在 12 个宿主）与一个 SYSTEM hive，要求选手指出注入点、加载对象与回滚顺序。

## 参考来源

1. [ATT&CK T1546.009 AppCert DLLs](https://attack.mitre.org/techniques/T1546/009)（访问于 2026-12-14）
2. [ATT&CK T1546 Event Triggered Execution](https://attack.mitre.org/techniques/T1546/)（访问于 2026-12-14）
3. [Atomic Red Team T1546.009 测试定义](https://atomicredteam.io/docs/atomics/T1546.009)（访问于 2026-12-14）
4. [DLL injection — AppCertDlls 加载语义（Wikipedia）](https://en.wikipedia.org/wiki/DLL_injection)（访问于 2026-12-14）
5. [检测 AppCertDlls 注入的 SIEM 用例 — ManageEngine](https://manageengine.com/log-management/siem-use-cases/threats/dll-injection-via-registry.html)（访问于 2026-12-14）
6. [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)（访问于 2026-12-14）
7. [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
8. [Eric Zimmerman 取证工具集（Registry Explorer / AmcacheParser）](https://ericzimmerman.github.io/)（访问于 2026-12-14）
