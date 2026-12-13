---
title: "CTF Pwn - AppContainer/沙箱进程逃逸"
categories: ["pwn"]
topics:
  - "AppContainer capability 与令牌模型"
  - "低完整性级别与命名对象 ACL"
  - "Broker 进程与句柄继承"
  - "符号链接、COM 与命名管道逃逸原语"
  - "Job object 约束与 Linux 侧类比"
signals:
  - "whoami /groups 出现 Mandatory Label\\Low Mandatory Level"
  - "令牌组里含 S-1-15-2-1（ALL APPLICATION PACKAGES）"
  - "TokenIsAppContainer 返回 TRUE"
  - "进程无法写入 %USERPROFILE% 但可写 Packages 子目录"
  - "存在以完整令牌运行的 broker 进程与命名管道"
  - "题目给出 sandbox.exe 并通过 SECURITY_CAPABILITIES 启动子进程"
  - "Seccomp/AppContainer 相关 API 名出现在导入表"
  - "目标进程可创建目录联接（junction）但无 SeCreateSymbolicLinkPrivilege"
load_when: "遇到 Windows 沙箱/低权限进程需要逃逸到宿主，或需要判断 AppContainer、低完整性级别、Job object 限制的绕过路径时加载本文"
---

# CTF Pwn - AppContainer/沙箱进程逃逸

> **适用版本**：Windows 8–11 / Server 2012–2025；AppContainer 自 Win8 引入，LPAC 自 Win10 1803；`PROC_THREAD_ATTRIBUTE_*_POLICY` 自 Win10 起可用
> **最后更新**：2026-12-13
> **覆盖**：令牌与 capability 模型、低完整性 ACL、broker 与句柄继承、符号链接/COM/命名管道原语、Job object 约束与 Linux 类比
> **参考**：Microsoft Learn 的 AppContainer Isolation 与 Mandatory Integrity Control 文档、Sysinternals AccessChk/WinObj、Project Zero 的沙箱攻击面工具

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

Windows 沙箱题的核心不是"打内存破坏"，而是"找一个被授予了过多权限的对象"。先确认自己处在哪一层沙箱里，再找 broker 与继承句柄。

- 看到 `whoami /groups` 里有 `Mandatory Label\Low Mandatory Level`（S-1-16-4096）→ 说明当前进程是低完整性，写不了 Medium 的对象，逃逸要么提完整性，要么借高完整性进程的手。
- 看到组里出现 `S-1-15-2-1`（ALL APPLICATION PACKAGES）或 `S-1-15-3-*`（capability SID）→ 说明是 AppContainer，访问检查会同时看包 SID 与 capability，普通用户组的权限在这里不算数。
- 看到组里有 `S-1-15-2-2`（ALL RESTRICTED APPLICATION PACKAGES）而不是 `S-1-15-2-1` → 说明是 LPAC（Less Privileged AppContainer），可用 capability 更少，能访问的对象也更少。
- 看到 `TokenIsAppContainer` 为 TRUE（可用 PowerShell 或 `TokenViewer` 查）→ 说明进程处在 AppContainer 里，`CreateProcess` 默认会继承容器身份，必须显式指定 `SECURITY_CAPABILITIES` 才能起普通进程。
- 看到进程能写 `%LOCALAPPDATA%\Packages\<包名>\LocalState` 却写不了 `%USERPROFILE%\Desktop` → 说明文件重定向生效，这是 AppContainer 的标准布局，不是权限 bug。
- 看到父进程以 Medium/High 完整性运行并创建了命名管道 → 说明存在 broker，管道名与 ACL 是首要攻击面。
- 看到父进程把 `hProcess`/`hFile` 之类的句柄以 `PROCESS_ALL_ACCESS` 传给子进程 → 说明句柄继承绕过了 ACL 检查，直接 `ReadFile`/`ReadProcessMemory` 就能读 flag。
- 看到 `Get-AppxPackage`/`PackageFamilyName` 出现在题目描述里 → 说明沙箱是按 UWP 包模型搭的，注册表与文件都在包容器内。
- 看到 `icacls` 输出里 `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(RX)` → 说明该目录对容器可读，可能就是 flag 的落点。
- 看到进程能创建目录联接（junction）但没有 `SeCreateSymbolicLinkPrivilege` → 说明可以用 junction 做路径重定向，不必用符号链接。
- 看到 `CreateJobObject`/`AssignProcessToJobObject` 在导入表里 → 说明进程被 Job 约束，`KILL_ON_JOB_CLOSE` 会在 broker 退出时连带杀你，逃逸前要先脱离 Job。
- 看到 `NtQueryInformationToken` 的 `TokenIntegrityLevel` 返回 0x1000 → 说明完整性级别是 Low，写 Medium 对象会得到 `ERROR_ACCESS_DENIED`。

决策路径：

- 有高完整性 broker 且它按名字连接对象 → 先做命名对象占位（squatting），比打内存破坏稳定。
- broker 传了句柄进来 → 直接枚举句柄表，找 `File`/`Process` 类型的高权限句柄，这是最快的路径。
- 只有文件写权限、没有 broker → 找可写的"被高权限进程读取"的路径，做 DLL 侧加载或配置文件注入。
- 能创建 junction 且目标路径由高权限进程拼接 → 用 junction 重定向，把写入引到受保护目录。
- 被 Job object 的 UI 限制或 `KILL_ON_JOB_CLOSE` 约束 → 先 `NtSetInformationProcess` 或 `CreateProcess` 带 `CREATE_BREAKAWAY_FROM_JOB` 脱离。
- 完全没有 broker、也没有继承句柄 → 回到"找内核/驱动漏洞"或"找 COM 提权点"，纯 AppContainer 的 ACL 是设计正确的。

按序补测清单（命中即止）：

```powershell
whoami /all
[Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value }
icacls "$env:LOCALAPPDATA\Packages" 2>$null
Get-Process | Where-Object { $_.SessionId -eq $PID.SessionId } | Select-Object Id,ProcessName
Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $PID } | Select-Object ProcessId,Name
handle64.exe -p $PID 2>$null | Select-Object -First 30
```

## 核心知识点

### 令牌模型：包 SID、capability 与完整性

- AppContainer 进程的令牌带一个"包 SID"（形如 `S-1-15-2-<hash>`），它是访问检查的主体之一；普通用户 SID 仍在令牌里，但对象 ACL 若不授予它就没有意义。
- capability SID 形如 `S-1-15-3-<hash>`，代表"某类资源的使用权"（如 `internetClient`、`documentsLibrary`）；没有对应 capability 的组，就访问不了该类资源。
- 两个特殊组决定"默认可见性"：`ALL APPLICATION PACKAGES`（`S-1-15-2-1`）与 `ALL RESTRICTED APPLICATION PACKAGES`（`S-1-15-2-2`），后者用于 LPAC。
- 完整性级别是独立维度：`S-1-16-4096` 是 Low（0x1000），`S-1-16-8192` 是 Medium（0x2000），`S-1-16-12288` 是 High（0x3000）；低完整性写高完整性对象默认被拒。
- AppContainer 默认跑在 Low IL；LPAC 也是 Low，但 capability 更少、可访问的命名对象目录更窄。
- 令牌还有一个"受限令牌"维度（`CreateRestrictedToken` 的 `DISABLE_MAX_PRIVILEGE`/`LUA_TOKEN`），它把权限裁剪到只剩显式列出的组。
- 判断是否在容器里：`GetTokenInformation(TokenIsAppContainer)`（信息类 29）返回 TRUE；用 `TokenViewer` 或 PowerShell 都能看到。
- 容器进程创建子进程时若不带 `SECURITY_CAPABILITIES`，子进程默认继承容器身份；要"跳出"必须由外部以完整令牌创建。
- capability 不是"权限"，它只是让 ACL 检查多一个可匹配的 SID；所以"有 capability"不等于"能读文件"，还要看对象 ACL 是否授予该 SID。
- `SeChangeNotifyPrivilege` 在容器里通常保留，`SeDebugPrivilege`/`SeBackupPrivilege` 通常被移除，这决定了能不能用备份语义绕过 ACL。

| 维度 | 取值 | 影响 |
| --- | --- | --- |
| 包身份 | `S-1-15-2-*` | 决定能访问哪些包私有资源 |
| capability | `S-1-15-3-*` | 决定能匹配哪些 ACL 条目 |
| 完整性 | Low/Medium/High | 决定"写"操作是否被强制策略拦 |
| 受限令牌 | 有无 | 决定用户组权限是否生效 |

### 命名对象、ACL 与低完整性写入

- AppContainer 的命名对象不在全局 `\BaseNamedObjects`，而在 `\Sessions\<SessionId>\AppContainerNamedObjects\<PackageSid>`；`GetAppContainerNamedObjectPath` 就是算这个路径的。
- 该目录的默认 DACL 只授予本包 SID 与 `ALL APPLICATION PACKAGES`，所以容器之间默认隔离，跨包要显式授权。
- 命名管道、事件、互斥体、共享内存节都走这套路径；broker 若按"名字"去打开对象，就给了占位机会。
- 文件侧的等效机制是包容器目录：`%LOCALAPPDATA%\Packages\<PackageFamilyName>\` 下有 `LocalState`/`RoamingState`/`TempState`，写入被重定向到这里。
- 低完整性写入被"强制完整性控制"（MIC）拦：对象的安全描述符里有 `SACL` 形式的 mandatory label，低完整性主体只能写"低或更低"的对象。
- `icacls` 看不到 mandatory label，要用 `Get-Acl` 的 `Sddl` 或 `AccessChk -l` 才能看到 `LW`/`NR` 之类的完整性 ACE。
- 目录联接（junction）由 `FSCTL_SET_REPARSE_POINT` 创建，不需要 `SeCreateSymbolicLinkPrivilege`；符号链接（`CreateSymbolicLinkW`）才需要该特权或开发者模式。
- 因此"能写一个目录"往往等价于"能把写入重定向到任意目录"，前提是后续有高权限进程会经过这个路径。
- `\\?\GLOBALROOT\Device\...` 前缀可以绕过 Win32 路径规范化，直接把 NT 路径传给对象管理器，是路径类绕过的常用手法。
- 注册表侧对应 `HKLM`/`HKCU` 的虚拟化与 `Registry::` 路径，容器默认对 `HKCU` 的包私有 hive 有写权限。

### Broker 与句柄继承

- 典型结构：高权限的 host 进程创建 AppContainer 子进程，并通过 `STARTUPINFOEX` 的 `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` 指定包 SID 与 capability。
- 同时它会 `DuplicateHandle` 一些句柄给子进程；若句柄带 `PROCESS_ALL_ACCESS`/`FILE_ALL_ACCESS`，子进程就绕过了 ACL，因为访问检查在打开时已经完成。
- 所以拿到沙箱后的第一件事是枚举句柄表：`handle64.exe -p <pid>` 或 `NtQuerySystemInformation(SystemHandleInformation)`。
- 句柄类型里 `File` 指向的可能是 flag 目录，`Process` 指向的可能是高完整性 broker，`Section` 可能是共享内存。
- 共享内存节是双向的：broker 写进去的数据你能读，你写进去的数据 broker 可能当作"命令"执行，这就是 confused deputy。
- 若 broker 通过命名管道通信，先看管道的 DACL：`Get-Acl \\.\pipe\<name>`；若你能连上，就能发它期待的命令。
- 若管道是 broker 主动连你的（反向连接），那就更容易：你当服务端，broker 当客户端，你可以决定给它什么响应。
- 句柄继承也带来"降权"风险：如果 broker 传了 `Token` 句柄，`SetThreadToken` 可能让你临时获得更高身份。
- 判断 broker 是否"信任"子进程：看它的输入校验点，尤其是路径、命令、DLL 名、注册表键这四类字符串。
- 常见错误模式：broker 用 `GetFullPathName` 规范化后再拼接，但拼接后的路径仍可以被 junction 重定向；或者 broker 只检查前缀字符串，没做 `\\?\` 归一化。

### 逃逸原语：符号链接、COM 与命名管道

- 命名对象占位（squatting）：容器先创建同名对象并设置宽松 DACL，broker 后创建时失败或打开到你的对象，之后它写入的数据就落到你手里。
- 管道占位更直接：先 `CreateNamedPipe` 占用名字，broker 连接后你可以读取它的请求、伪造响应。
- 目录联接重定向：把"可写目录\logs"做成指向 `C:\Windows\System32\` 的 junction，broker 以为在写日志，实际写进了系统目录。
- 符号链接在 Win10 开发者模式或带 `SeCreateSymbolicLinkPrivilege` 时可用，语义比 junction 更强（可指向文件），但权限门槛更高。
- COM 激活：容器可激活注册在包内的 COM 服务器；若该服务器的方法接受路径或命令，就形成 confused deputy，典型是"打开文档""导出日志"这类接口。
- `CoGetObject`/`ShellExecute` 的 `shell:` 与 `ms-*` 协议处理器由高权限进程实现时，参数里的路径可能被再次解析，形成二次重定向。
- DLL 侧加载：若 broker 从"容器可写"的目录加载 DLL（当前目录、`%TEMP%`、包目录），直接放一个同名 DLL 就能在 broker 进程里执行代码。
- 环境变量与搜索路径：`PATH`/`COMSPEC`/`windir` 被 broker 继承或被容器修改时，`CreateProcess` 的相对路径解析可能落到你的目录。
- Job object 的 UI 限制（`JOB_OBJECT_UILIMIT_HANDLES`）会阻止你访问 broker 的窗口与剪贴板，但不阻止文件与命名对象，绕行时优先选后两者。
- 逃逸成功的判据不是"能弹计算器"，而是"能在 broker 的身份下读到 flag"，两者权限模型不同。

### Job object 与进程树约束

- `CreateJobObject` + `AssignProcessToJobObject` 把进程树关进一个 Job，`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 让 Job 句柄关闭时连带杀掉所有成员。
- `JOB_OBJECT_LIMIT_BREAKAWAY_OK` 允许子进程用 `CREATE_BREAKAWAY_FROM_JOB` 脱离；`SILENT_BREAKAWAY_OK` 则允许静默脱离，二者默认都没开。
- 判断是否在 Job 里：`IsProcessInJob(GetCurrentProcess(), NULL, &b)`；判断限额：`QueryInformationJobObject(JobObjectExtendedLimitInformation)`。
- UI 限制（`JOBOBJECT_BASIC_UI_RESTRICTIONS`）会限制 `ReadClipboard`、`SwitchDesktop`、`ExitWindows`，做交互式逃逸时会卡住。
- 进程数/内存限额可能让"喷"失败，报错是 `ERROR_NOT_ENOUGH_QUOTA` 而不是权限错误。
- 脱离 Job 的合法路径很少：要么父进程显式允许 breakaway，要么借一个不在 Job 里的 broker 起进程。
- 沙箱题里 Job 常与 AppContainer 叠加：AppContainer 管"能访问什么"，Job 管"能活多久、能用多少资源"，两者要分别突破。
- 时间维度上，`KILL_ON_JOB_CLOSE` 意味着必须在 broker 退出前完成逃逸，脚本要避免长时间 sleep。

### 与 Linux 沙箱的类比及检测

- Linux 的对应物是 seccomp-bpf：过滤器按 syscall 号与参数返回 `SECCOMP_RET_ALLOW`/`ERRNO`/`KILL`，粒度是单次调用而不是对象 ACL。
- `SECCOMP_RET_USER_NOTIF` 把决定权交给一个 supervisor 进程，supervisor 若滥用 `SECCOMP_IOCTL_NOTIF_ADDFD` 注入 fd，就是典型的 confused deputy。
- Landlock 提供文件系统级的"只能访问这些路径"约束，语义上更接近 AppContainer 的包容器目录，但它是自愿施加、不可逆的。
- 用户命名空间 + `PR_SET_NO_NEW_PRIVS` 是容器逃逸题的另一半：前者给"假 root"，后者确保 setuid 不生效。
- Flatpak/Snap 的 portal 机制本质就是 broker：应用通过 D-Bus 请 portal 代它打开文件，portal 的接口校验就是攻击面。
- 检测侧：Windows 看事件日志的 4688（进程创建）与 Sysmon 的命名管道事件；Linux 看 `audit` 的 seccomp 拒绝记录与 `landlock` 规则。
- 加固侧：Windows 用 `CreateRestrictedToken` 最小化、显式 DACL、禁用不必要 capability、把 broker 也放进 Job；Linux 用 seccomp 白名单 + Landlock + 只读挂载。

## 攻击链与解题流程

### Step 1 判定沙箱类型与层级

**目的**：区分"AppContainer 隔离""低完整性""Job 约束""seccomp"四种机制，确定主攻方向。

**命令**：

```powershell
whoami /all
[Security.Principal.WindowsIdentity]::GetCurrent().Groups.Value
(Get-Process -Id $PID).SessionId
Get-CimInstance Win32_Process | Where-Object ParentProcessId -eq $PID | Select ProcessId,Name
```

**失败分支**：`whoami` 被裁掉时用 `[Security.Principal.WindowsPrincipal]::new(...)` 读组；`Get-CimInstance` 被禁时改读 `NtQueryInformationProcess` 的父进程；若组里没有 `S-1-15-2-*`，说明不是 AppContainer，改按普通低权限令牌处理。

### Step 2 枚举 broker、句柄与命名对象

**目的**：找到"高权限且信任容器输入"的对象，这是逃逸的入口。

**命令**：

```powershell
handle64.exe -p $PID -nobanner | Select-Object -First 40
Get-ChildItem \\.\pipe\ | Where-Object Name -match 'sandbox|broker|host' | Select Name
accesschk64.exe -l -o "\Sessions\*\AppContainerNamedObjects" 2>$null
```

**失败分支**：`handle64` 需要驱动或权限，失败时改用 `NtObjectManager` 的 `Get-NtHandle -ProcessId $PID`；管道列表为空说明 broker 走的是 socket/共享内存，转去 Step 2 的句柄枚举看 `Section` 类型。

### Step 3 选择并构造逃逸原语

**目的**：按 broker 的输入形态选一条最稳的原语：占位、重定向、侧加载或 COM。

**命令**：

```powershell
# 目录联接重定向
New-Item -ItemType Directory "$env:LOCALAPPDATA\Packages\pkg\LocalState\logs" -Force
cmd /c mklink /J "$env:LOCALAPPDATA\Packages\pkg\LocalState\logs" "C:\Windows\System32"

# 命名管道占位
$p = New-Object System.IO.Pipes.NamedPipeServerStream("sandbox_cmd")
$p.WaitForConnection()
```

**失败分支**：`mklink /J` 返回"拒绝访问"说明目标已存在，先删再建；管道占位报 `AlreadyExists` 说明 broker 先创建了，改做客户端连上去观察协议；两条都不通就改用 DLL 侧加载。

### Step 4 借 broker 身份读写目标

**目的**：在 broker 的完整令牌下完成一次读或写，验证 confused deputy 成立。

**命令**：

```powershell
# 若拿到高权限句柄
$h = [IO.File]::Open("\\?\GLOBALROOT\Device\HarddiskVolume3\flag.txt", 'Open', 'Read')
[IO.StreamReader]::new($h).ReadToEnd()

# 若走 broker 命令协议
$np.Write([Text.Encoding]::ASCII.GetBytes("READ C:\flag.txt`r`n"))
```

**失败分支**：`UnauthorizedAccessException` 说明句柄没拿到或路径被 MIC 拦，换 `FileShare.ReadWrite` 重开并确认 broker 是否真的在用它自己的令牌打开；读到空内容说明 broker 做了路径白名单，回到 Step 3 换原语。

### Step 5 固化与清理

**目的**：把逃逸结果变成可复现的 flag 读取，并清掉会暴露的 junction、管道与临时 DLL。

**命令**：

```powershell
Get-Content C:\flag.txt
cmd /c rmdir "$env:LOCALAPPDATA\Packages\pkg\LocalState\logs"
Remove-Item "\\\\.\\pipe\\sandbox_cmd" -ErrorAction SilentlyContinue
```

**失败分支**：`rmdir` 失败说明句柄未关，先 `Dispose()` 再删；flag 读到但进程随后被杀，说明触发了 `KILL_ON_JOB_CLOSE`，改为"读完立即退出"而不是常驻。

## 常见变体与绕过

- **命名对象占位**：容器先建同名对象并设宽松 DACL；判据是 broker 侧的 `CreateFile` 返回 `ERROR_ALREADY_EXISTS` 或打开到你的对象。
- **管道反向连接**：容器当服务端、broker 当客户端；判据是 `WaitForConnection` 立即返回且能读到 broker 的请求字节。
- **目录联接重定向**：用 `mklink /J` 把可写目录指向受保护目录；判据是写入后受保护目录里出现同名文件。
- **符号链接绕过**：有 `SeCreateSymbolicLinkPrivilege` 时用文件级链接；判据是 `GetFinalPathNameByHandle` 解析出真实目标。
- **DLL 侧加载**：在 broker 的搜索路径里放同名 DLL；判据是 `Process Monitor` 显示 broker 从你的目录加载了该模块。
- **COM 代理调用**：激活包内注册的 COM 服务器并传路径参数；判据是调用返回成功但文件出现在特权目录。
- **共享内存篡改**：改 broker 与我方共享的 `Section` 内容；判据是 broker 行为随你写入的数据变化。
- **句柄提权**：broker 传了 `Token` 或 `Process` 句柄时直接 `SetThreadToken`/`ReadProcessMemory`；判据是 `OpenProcessToken` 成功且 `TokenElevationType` 变化。
- **Job 脱离**：父进程允许 breakaway 时用 `CREATE_BREAKAWAY_FROM_JOB` 重开进程；判据是 `IsProcessInJob` 返回 FALSE。
- **环境变量劫持**：改 `PATH`/`COMSPEC` 让 broker 的相对路径解析落到你的目录；判据是 broker 启动的命令行在日志里指向你的路径。
- **协议处理器滥用**：通过 `shell:`/`ms-*` 让高权限组件解析你提供的路径；判据是该组件的进程树里出现了你的输入。
- **完整性提升**：找到标记为 Medium 但可写的对象做"写入即提升"；判据是写入后同进程的 `TokenIntegrityLevel` 仍是 Low 但文件已落盘。

## 工具与脚本模板

| 工具 | 用途与关键参数 |
| --- | --- |
| `whoami /all` | 一次看全组、特权、完整性级别与登录会话 |
| `icacls` | 看文件/目录 DACL，`/save` 可导出 SDDL 便于比对 |
| `accesschk64 -l -o` | 看对象与注册表键的 ACL 与完整性标签 |
| `handle64 -p <pid>` | 枚举进程句柄，找继承来的高权限句柄 |
| `WinObj` | 浏览 `\Sessions\*\AppContainerNamedObjects` 下的对象 |
| `Process Explorer` | 看进程的令牌、完整性与父进程；`Security` 页可直接看组 |
| `Process Monitor` | 抓 broker 的文件/注册表/命名管道访问，定位可控输入 |
| `TokenViewer` | 解析令牌的每个字段，确认 `TokenIsAppContainer` |
| `NtObjectManager` | PowerShell 里做 `Get-NtToken`/`Get-NtHandle`，脚本化枚举 |
| `sigcheck` | 查进程/模块签名，判断侧加载目标是否受保护 |
| `WinDbg` | 附加 broker 或内核，验证句柄与对象类型 |
| `seccomp-tools` | Linux 侧 dump seccomp 过滤器，类比分析沙箱规则 |

最小可复制脚本（PowerShell，判定 AppContainer 与可用 capability）：

```powershell
# 输出：是否 AppContainer、完整性级别、capability 列表、是否在 Job 内
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$groups = $id.Groups | ForEach-Object { $_.Value }
$isAc  = $groups -match '^S-1-15-2-'
$il    = ($groups | Where-Object { $_ -match '^S-1-16-' })
$caps  = ($groups | Where-Object { $_ -match '^S-1-15-3-' })
$inJob = $false
Add-Type -Namespace W -Name K -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern bool IsProcessInJob(IntPtr p, IntPtr j, out bool r);
'@
[void][W.K]::IsProcessInJob([Diagnostics.Process]::GetCurrentProcess().Handle, [IntPtr]::Zero, [ref]$inJob)
[pscustomobject]@{
    AppContainer = [bool]$isAc
    IntegritySid = $il
    Capabilities = ($caps -join ',')
    InJob        = $inJob
    User         = $id.Name
} | Format-List
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `whoami` 显示普通用户却写不了桌面 | 完整性是 Low，不是权限问题 | 读 `S-1-16-*` 组，按 MIC 而非 ACL 分析 |
| `icacls` 看着可写但实际拒绝 | AppContainer 还要匹配包 SID/capability | 用 `accesschk -l` 看完整性标签与 capability ACE |
| `mklink /D` 提示需要特权 | 目录符号链接要 `SeCreateSymbolicLinkPrivilege` | 改用 `mklink /J` 的目录联接 |
| 管道创建成功但 broker 不连 | 名字不在容器的命名对象目录下 | 用 `GetAppContainerNamedObjectPath` 算真实路径 |
| 拿到句柄却读不到文件 | 句柄权限是 `FILE_READ_ATTRIBUTES` 而非 `READ_DATA` | `handle64` 看 GrantedAccess，换一个句柄 |
| 子进程起不来 | 父进程用 `SECURITY_CAPABILITIES` 限制了子进程策略 | 显式传 `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY` |
| 逃逸后瞬间被杀 | `KILL_ON_JOB_CLOSE` 生效 | 先 breakaway 或"读完即退" |
| 侧加载的 DLL 没被加载 | 目标目录不在 broker 的搜索路径 | 用 ProcMon 看它真实的加载路径再放文件 |

验证判据（可证伪）：

- 验证：`Format-List` 输出 `AppContainer=True` 且 `IntegritySid=S-1-16-4096`，才算定位到 AppContainer + Low IL。
- 验证：`accesschk` 在目标对象上能看到 `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES` 的 ACE，才说明该对象对容器开放。
- 验证：`handle64 -p <pid>` 里存在 `File` 类型且 `GrantedAccess` 含 `0x1`（`FILE_READ_DATA`）的句柄，才说明继承句柄可用。
- 验证：读完 flag 后 `Get-Content C:\flag.txt` 在**容器内**仍失败，才证明这次读是借 broker 身份完成的，而不是本来就能读。
- 验证：`IsProcessInJob` 返回 FALSE 且进程存活超过 10 秒，才说明 Job 约束已解除。

## 进阶方向

- 用 `NtObjectManager` 写一个自动化脚本：枚举所有继承句柄并按类型/权限排序，量化"句柄逃逸"在真实样本中的出现率。
- 研究 LPAC 与 AppContainer 的 capability 差集，给出"哪些资源在 LPAC 下仍然可达"的对照表。
- 在 Win11 上验证 `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` 对子进程的影响，确认"默认继承"与"显式允许"的边界。
- 构造一个最小 broker + 沙箱的复现环境，逐个注入命名对象占位、junction、DLL 侧加载，比较三种原语的稳定性。
- 把 Windows 的命名对象占位映射到 Linux 的 `abstract namespace` socket 或 `/tmp` 竞态，验证同类 confused deputy 模式。
- 分析 `SECCOMP_RET_USER_NOTIF` 的 supervisor 实现，构造 `ADDFD` 注入的对照实验，给出检测规则。
- 用 Sysmon 采集命名管道与进程创建事件，评估本文各类原语在 EDR 下的可检出性。

## 参考来源

- Microsoft Learn：AppContainer Isolation（令牌、capability、命名对象）：<https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation>（访问于 2026-12-13）
- Microsoft Learn：`GetAppContainerNamedObjectPath`（命名对象目录路径）：<https://learn.microsoft.com/en-us/windows/win32/api/securityappcontainer/nf-securityappcontainer-getappcontainernamedobjectpath>（访问于 2026-12-13）
- Microsoft Learn：Mandatory Integrity Control（完整性级别与 SID）：<https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control>（访问于 2026-12-13）
- Microsoft Learn：`AssignProcessToJobObject`（Job 约束与 breakaway）：<https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject>（访问于 2026-12-13）
- Microsoft Learn：`CreateSymbolicLinkW`（符号链接与特权要求）：<https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createsymboliclinkw>（访问于 2026-12-13）
- Sysinternals AccessChk（ACL 与完整性标签检查）：<https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk>（访问于 2026-12-13）
- Sysinternals WinObj（命名对象目录浏览）：<https://learn.microsoft.com/en-us/sysinternals/downloads/winobj>（访问于 2026-12-13）
- Project Zero sandbox-attacksurface-analysis-tools（`NtObjectManager`/`TokenViewer`）：<https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools>（访问于 2026-12-13）
- `seccomp(2)` 手册页（Linux 侧沙箱类比与 `RET_USER_NOTIF`）：<https://man7.org/linux/man-pages/man2/seccomp.2.html>（访问于 2026-12-13）
