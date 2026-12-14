---
title: CTF Misc - TSF 输入法框架注入
categories: ["misc"]
topics: ["tsf", "text-services-framework", "tip-registration", "input-method", "inproc-com"]
signals:
  - HKLM\SOFTWARE\Microsoft\CTF\TIP 下出现新的 {CLSID} 子键，且对应 InProcServer32 指向非系统目录
  - 同一份 DLL 被 explorer.exe、msedge.exe、taskmgr.exe 等没有输入法需求的 GUI 进程重复加载（Sysmon 7）
  - 语言栏/输入指示器里多出描述为空、图标缺失或名字乱码的输入法条目
  - 进程模块列表里 msctf.dll 与目标 DLL 的加载时间差小于 1 秒，且目标 DLL 无签名
  - 目标机没有安装第三方输入法，CTF\TIP 却比基线多出条目
  - CLSID 的 InProcServer32 只写文件名不带全路径，或路径落在 %TEMP%、%APPDATA%
  - 注销重登后 DLL 自动回到浏览器主进程，全程没有任何父进程拉起动作
  - 注册表 12/13 事件集中在 CTF\TIP\{CLSID}\LanguageProfile，同一时段没有对应安装包日志
load_when: '在 Windows 主机上遇到无法解释的跨进程 DLL 加载、语言栏多出陌生输入法条目，或 CTF 给出 CTF\TIP 注册表快照要求判断注入面与持久化方式时加载本文。'
---

# CTF Misc - TSF 输入法框架注入

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2（TSF 自 Vista 起内置，`msctf.dll` 全版本存在）；Server 2008 R2 至 Server 2025 同构；32/64 位双注册面覆盖。
> **最后更新**：2026-12-14
> **覆盖**：TSF 的进程模型与 TIP 加载时机、`CTF\TIP` 与 `CLSID\InProcServer32` 双注册面、最小文本服务的接口约束、注册与回滚、语言栏与模块加载的取证对账。
> **参考**：Microsoft Learn 的 TSF 文本服务注册文档、`msctf` 接口文档，以及 2025-02 的公开红队研究（Praetorian Labs）与 Keyman 的键盘布局注册说明。
> **边界**：首篇。TSF 这条链与常规远程线程注入的差别在「宿主是被动加载方」，本文只讲这条被动加载面；其它注入原语与非 TSF 宿主不在本文展开。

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

1. **注册面多出条目**：`reg query "HKLM\SOFTWARE\Microsoft\CTF\TIP" /s` 里出现基线没有的 `{CLSID}`，且其 `LanguageProfile\<LANGID>\<ProfileGUID>` 下 `Enable` 为 `1`。这条键是「已注册的输入法」的唯一权威位置。
2. **同一 DLL 跨进程重复出现**：Sysmon 事件 7 里同一 `ImageLoaded` 同时命中 `explorer.exe`、`msedge.exe`、`taskmgr.exe`，而这些进程之间没有父子关系，也没有共同的注入父进程。
3. **加载与输入焦点相关**：把焦点切到某个程序，该程序立刻多出这个模块；焦点移走再回来，模块仍在（TIP 在进程生命周期内常驻，`Deactivate` 不卸载 DLL）。
4. **语言栏异常条目**：`HKCU\Control Panel\International\User Profile` 下多出语言/输入法项，或任务栏输入指示器出现空白图标。
5. **CLSID 指向可写目录**：`reg query "HKCR\CLSID\{...}\InProcServer32" /ve` 返回 `C:\Users\...\AppData\...\x.dll`、`%TEMP%`、或只有一个裸文件名（依赖 DLL 搜索顺序）。
6. **模块路径与签名不符**：`Get-AuthenticodeSignature` 为 `NotSigned`，但该进程（浏览器、任务管理器）本身是微软签名组件。
7. **host 进程行为异常**：`ctfmon.exe` 常驻属正常，但 `ctfmon.exe` 的子进程/网络连接、或 `TextInputHost.exe` 加载非系统 DLL 才是异常面；只看 `ctfmon` 是否存在会误判。
8. **注册表 12/13 事件成对出现**：同一秒内先写 `CTF\TIP` 再写 `CLSID\...\InProcServer32`，顺序反了说明是脚本化注册而非安装包行为。
9. **安装痕迹缺失**：`Get-AppxPackage`、`Msi` 产品列表、`setupapi.dev.log` 里都没有对应的安装记录，说明是手工写键。
10. **回滚残留**：`CTF\TIP` 键还在、`InProcServer32` 指向的文件已被删，加载时报 `0x8007007E`（模块找不到），但键值仍能被枚举出来。

## 核心知识点

### 进程模型：TIP 是进程内 COM 组件，不是 ctfmon 的插件

把 TSF 当成「往 ctfmon.exe 里塞 DLL」是最常见的误判。真实模型是三层：

- **TSM（Text Services Manager）**：每个线程通过 `ITfThreadMgr` 访问，实现落在 `msctf.dll`。任何调用 `TF_CreateThreadMgr`/初始化 TSF 的 GUI 进程都会把 `msctf.dll` 映射进来。
- **TSF Client**：需要文本输入的进程（浏览器、记事本、任务管理器搜索框、Office）。客户端在需要输入时向 TSM 请求当前语言配置文件对应的文本服务。
- **TSF Text Service（TIP）**：一个 **in-proc COM 服务器**（DLL），由客户端进程自己 `CoCreateInstance` 加载，实现 `ITfTextInputProcessor`。

结论：TIP 的 DLL 落在**前台客户端进程**里，不是 `ctfmon.exe` 里。`ctfmon.exe`（CTF Loader）负责语言栏、输入法切换热键、`HKCU` 语言配置的落地；Windows 11 起输入体验 UI 由 `TextInputHost.exe` 承载，但 TIP 的加载位置没有变——仍在消费输入的进程内。这一点决定了它的攻防含义：**没有 `CreateRemoteThread`、没有 `WriteProcessMemory`，目标进程自己把 DLL 读进来**，EDR 的注入类规则（跨进程写入 + 远程线程）全部不触发，只剩模块加载可见。

2025-02 的公开研究（Praetorian Labs）给出的高危宿主清单是 `msedge.exe`、`chrome.exe`、`firefox.exe`、`taskmgr.exe`、`explorer.exe`、`msedgewebview2.exe`——共同点是「都初始化了 TSF 且都是高价值目标」，浏览器还有 JIT 可执行内存与同名子进程，便于 fork-and-run。

### 注册面：CTF\TIP 与 CLSID\InProcServer32 的两份键

一个 TIP 要在系统里「存在」，必须同时满足两份注册：

```text
HKLM\SOFTWARE\Microsoft\CTF\TIP\{TIP-CLSID}\LanguageProfile\0x00000804\{PROFILE-GUID}
    Enable        REG_DWORD  1
    Description   REG_SZ     语言栏里显示的名字
    Profile       REG_SZ     可选，配置文件名

HKCR\CLSID\{TIP-CLSID}\InProcServer32
    (Default)     REG_SZ     DLL 全路径
    ThreadingModel REG_SZ    Apartment（TIP 必须套间线程模型）
```

- `LanguageProfile` 下一层是 **LANGID**（`0x00000804` 简体中文、`0x00000409` 英文…），再下一层是 **ProfileGUID**（这个输入法在该语言下的唯一标识）。同一个 CLSID 可以对多个语言各注册一次。
- `InProcServer32` 支持「只写文件名」——此时由 `LoadLibrary` 按标准 DLL 搜索顺序解析，这就是侧载面（见变体 3）。
- 32 位 TIP 在 64 位系统上还要写 `HKLM\SOFTWARE\WOW6432Node\Microsoft\CTF\TIP\...` 与 `HKCR\WOW6432Node\CLSID\...`，只写一边会出现「32 位程序能切、64 位程序切不出来」的半残状态。
- **必须 HKLM**：公开测试的结论是 HKCU 下的同名键不会产生可用插件（TSM 只从 HKLM 枚举）。这条把门槛抬到管理员，也是它比 COM 劫持类技术「更贵」的原因。

### 加载时机：语言配置文件激活与线程 TSM 初始化

TIP 不是开机就加载，触发点有三类：

1. **线程初始化 TSM**：进程第一次创建输入上下文，TSM 读取当前线程语言，激活对应 profile，`CoCreateInstance` 出 TIP 并调 `ITfTextInputProcessor::Activate(ITfThreadMgr*, TfClientId)`。
2. **profile 被显式激活**：`ITfInputProcessorProfileMgr::ActivateProfile` 带 `TF_IPPMF_FORPROCESS`（只影响本进程）或 `TF_IPPMF_FORSESSION`（影响本会话所有后续初始化的进程）。语言栏切换输入法走的就是这条。
3. **热键/输入法切换**：`Ctrl+Space`、`Win+Space`、`Alt+Shift` 会切 profile，切到你的 profile 时新进程会加载，已在运行的进程视 TSM 状态决定是否重载。

三个直接后果：

- 加载时机由**用户行为**决定，样本可以「等用户点浏览器」而不是「主动注入」，时间上极难和正常安装区分。
- `Activate` 里不能做重活：此时仍在 COM 激活路径上，阻塞会卡住目标进程的输入。工程上一般只在 `Activate` 里起线程/记标志。
- `Deactivate` 被调用不代表 DLL 卸载；TIP 常驻到进程退出。取证时「模块还在、但 profile 已切走」是正常现象。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 HKLM 双注册 + 进程内加载 | 仍然成立 | Windows 10 全系到 Windows 11 24H2/25H2 行为一致，2025-02 的公开研究仍按此复现 |
| L2 HKCU 注册 | 已失效 | HKCU 下的 `CTF\TIP` 能被 `reg query` 看到，但 TSM 不枚举，等于没注册；这是最常被写错的点 |
| L3 语言栏可见性 | 条件可用 | 条目是否出现在语言栏取决于 `Enable`、`HKCU\Control Panel\International\User Profile` 与登录会话；Win11 的输入指示器 UI 已迁到 `TextInputHost.exe`，条目可能不显眼但加载照旧 |
| L4 UWP/WinUI 宿主 | 窗口收窄 | 这类应用的文本输入经输入宿主代理，TIP 可能落在 `TextInputHost.exe` 而不是应用进程；具体落点以目标 build 的实测为准（22H2 与 24H2 表现不同） |
| L5 检测对抗 | 窗口收窄 | 2023 年后主流 EDR 把「`msctf` 相邻加载的未签名模块」纳入基线比对，Sysmon 7 的跨进程重复加载是低成本高命中的信号 |
| 历史结论 | 仅历史题 | 「改 `ctfmon.exe` 的 AppInit/劫持其导入表」属另一条链；TSF 这条从 Vista 起就是 in-proc COM，不存在「DLL 注入 ctfmon」的官方路径 |

判断顺序：先确认键在 HKLM（L2 直接出局）→ 再看宿主进程是 Win32 还是 UWP（L4）→ 最后看 EDR 是否做模块基线（L5）。

### 取证面：模块、键值与语言栏三线对账

- **模块线**：`Get-Process -Id <pid> -Module | Where-Object ModuleName -match 'msctf|你的DLL'`，或 Sysmon 7 的 `ImageLoaded` + `Signed`/`Signature` 字段。关键判据是**同一 DLL 出现在多个无关联进程**，而不是单点出现。
- **键值线**：`CTF\TIP\{CLSID}\LanguageProfile\*` 的 `LastWriteTime`（`reg export` 后看文件时间，或直接看 `Get-Item` 的 PS 属性）与 `InProcServer32` 的路径；两侧时间必须接近。
- **语言栏线**：`HKCU\Control Panel\International\User Profile` 的 `Languages`、`1A\...` 子键，对应输入指示器里的条目。
- **进程线**：`ctfmon.exe` 与 `TextInputHost.exe` 的启动时间、命令行、加载模块；`ctfmon` 本身常驻，只有它加载非系统 DLL 才有意义。
- **失败线**：键在但加载失败时，目标进程的事件日志里会出现 `0x8007007E`（找不到模块）或 `0x80040154`（类未注册），这比「什么都没有」更能证明曾被注册过。

### 与常规 DLL 注入的差异（为什么它出现在「免注入」类题里）

| 维度 | 远程线程注入 | TSF TIP |
| --- | --- | --- |
| 写入方 | 攻击进程 `WriteProcessMemory` | 目标进程自己 `LoadLibrary` |
| 触发 | `CreateRemoteThread`/APC | 输入焦点 + TSM 初始化 |
| 权限 | `PROCESS_VM_WRITE`+`CREATE_THREAD` | 管理员写 HKLM 一次即可 |
| 生命周期 | 随线程结束 | 随宿主进程存活，跨会话重登仍在 |
| 可见面 | 跨进程句柄 + 线程创建 | 模块加载 + 注册表键 |
| 失败模式 | 句柄被拒 `0x5` | 键写错 → 静默不加载 |

这张表解释了 CTF 里常见的设问方式：给出「浏览器里有一个陌生模块、但全盘找不到注入器」的现场，答案往往落在 TSF/COM 这类**被动加载**面上。

## 攻击链与解题流程

### Step 1 只读盘点：已注册 TIP 与语言配置文件

**目的**：建立基线，判断「多出来的条目」到底是第几层的问题（缺 LanguageProfile、缺 InProcServer32、还是 DLL 已丢）。

**命令**：

```powershell
# 只读：枚举所有已注册 TIP
$tip = 'HKLM:\SOFTWARE\Microsoft\CTF\TIP'
Get-ChildItem $tip | ForEach-Object {
  $clsid = $_.PSChildName
  $dll = (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$clsid\InProcServer32" -ErrorAction SilentlyContinue).'(default)'
  [pscustomobject]@{ CLSID = $clsid; DLL = $dll; Exists = [bool](Test-Path $dll) }
} | Format-Table -AutoSize
```

**失败分支**：

- `Get-ChildItem` 报 `Requested registry access is not allowed`：当前不是管理员，改读 `reg query` 的导出文件（离线 hive 用 `reg load`）。
- 某 CLSID 在 `CTF\TIP` 有键、`CLSID` 下没有：这是「注册了一半」的残留，DLL 一定加载不了，返回 `0x80040154`。
- `DLL` 为空但键存在：`InProcServer32` 的默认值被删，`CoCreateInstance` 报 `0x8007007E`。

### Step 2 确认宿主与 msctf 基线

**目的**：确定目标机上哪些进程真的会加载 TIP，避免把「只在记事本生效」误判成「全系统生效」。

**命令**：

```powershell
# 只读：找出加载了 msctf.dll 的进程（即 TSF 客户端）
Get-Process | ForEach-Object {
  $p = $_
  try { if ($p.Modules.ModuleName -contains 'msctf.dll') { $p } } catch {}
} | Select-Object Id, ProcessName, MainWindowTitle
```

```powershell
# 只读：Sysmon 7 的跨进程重复加载
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 2000 |
  Where-Object Id -eq 7 |
  Where-Object { $_.Message -match 'msctf|YourDllName' } |
  Select-Object TimeCreated, @{n='Msg';e={$_.Message.Substring(0,160)}}
```

**失败分支**：

- `$p.Modules` 抛 `Access is denied`：32/64 位不匹配或权限不足，改用 Sysmon 7 或 `Get-Process -Module` 以管理员运行。
- 一个 `msctf` 进程都没有：目标会话没有交互式 GUI（Session 0/服务会话），TSF 不会初始化，整条链不成立。
- Sysmon 未安装：退到 ETW `Microsoft-Windows-Kernel-Process` 或直接看 `Get-Process -Module` 的采样。

### Step 3 构造最小文本服务（接口与线程模型约束）

**目的**：确认实现面——TIP 只有满足 COM 与 TSF 两套契约才会被激活，否则注册成功但永不加载。

**命令**：

```c
// 接口面（示意，只列必须实现的部分）
STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void **ppv); // 必须支持 IClassFactory
// 类工厂 CreateInstance 返回的对象必须实现：
//   ITfTextInputProcessor::Activate(ITfThreadMgr *ptim, TfClientId tid)
//   ITfTextInputProcessor::Deactivate()
// 可选：ITfTextInputProcessorEx::ActivateEx（新版 TSM 会优先查询）
// 注册：DllRegisterServer 写 CTF\TIP 与 CLSID\InProcServer32 两份键
```

```text
约束清单（缺一即静默失败）：
1. ThreadingModel 必须是 Apartment，TIP 是 STA 对象
2. DLL 必须是 in-proc server，导出 DllGetClassObject
3. Activate 返回非 S_OK → TSM 放弃该 TIP，无任何提示
4. 在 Activate 里做阻塞操作会卡住宿主输入（浏览器表现为输入框假死）
```

**失败分支**：

- `CoCreateInstance` 返回 `0x80040111`（`CLASS_E_CLASSNOTAVAILABLE`）：`InProcServer32` 缺失或 32/64 位不匹配。
- 返回 `0x8007007E`：`InProcServer32` 路径不存在；若只写了裸文件名，检查是否被同目录同名 DLL 抢先。
- 返回 `0x80004005`：`Activate` 里返回了失败码，TSM 静默丢弃，事件日志里只有 TSF 的调试通道可见。

### Step 4 注册与触发加载

**目的**：把两份键写到位，并制造一次「目标进程初始化 TSM」的时机，观察 DLL 是否按预期落进宿主。

**命令**：

```powershell
# 写注册面（需要管理员；实际题目里通常给的是已写好的 hive 或 .reg）
reg add "HKLM\SOFTWARE\Microsoft\CTF\TIP\{TIP-CLSID}" /f
reg add "HKLM\SOFTWARE\Microsoft\CTF\TIP\{TIP-CLSID}\LanguageProfile\0x00000804\{PROFILE-GUID}" /v Enable /t REG_DWORD /d 1 /f
reg add "HKCR\CLSID\{TIP-CLSID}\InProcServer32" /ve /d "C:\path\to\impl.dll" /f
reg add "HKCR\CLSID\{TIP-CLSID}\InProcServer32" /v ThreadingModel /d Apartment /f
```

```powershell
# 只读验证：注册后重新枚举，确认两份键都在
reg query "HKLM\SOFTWARE\Microsoft\CTF\TIP\{TIP-CLSID}\LanguageProfile" /s
reg query "HKCR\CLSID\{TIP-CLSID}\InProcServer32" /s
```

**失败分支**：

- `reg add` 报 `ERROR_ACCESS_DENIED`（5）：非管理员；HKLM 写不进去时整条链不用继续。
- 键都写了、语言栏没出现：大概率是 HKCU 语言配置没同步（`HKCU\Control Panel\International\User Profile`），或该 LANGID 不是当前输入语言。
- 键都写了、进程仍不加载：宿主进程在 profile 激活**之前**就初始化过 TSM 且已缓存，需要重启该进程或换会话。

### Step 5 验证、回滚与取证留痕

**目的**：确认加载确实发生（而非「注册成功」），并列出清理时会被留下的痕迹。

**命令**：

```powershell
# 只读：确认模块真的进了宿主
Get-Process msedge, explorer, taskmgr -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Modules | Where-Object ModuleName -eq 'impl.dll' |
    Select-Object @{n='Proc';e={$_.ModuleName}}, FileName, FileVersionInfo }
```

```powershell
# 只读：列出可回滚项（键 + 文件 + 语言配置）
reg query "HKLM\SOFTWARE\Microsoft\CTF\TIP\{TIP-CLSID}" /s
Get-ChildItem 'C:\path\to\impl.dll' | Select-Object FullName, Length, LastWriteTime
Get-ItemProperty 'HKCU:\Control Panel\International\User Profile' -ErrorAction SilentlyContinue
```

**失败分支**：

- 模块名对不上：DLL 内部可能改了导出名或用了延迟加载，按 `FileName` 而不是 `ModuleName` 过滤。
- 回滚后仍加载：宿主进程还活着且已缓存 profile，必须重启宿主或重登；只删键不会立刻卸载。
- `CTF\TIP` 删了、`CLSID` 没删：留下孤立的 COM 注册，后续任何 `CoCreateInstance` 都返回 `0x80040154`，这是可被取证的破绽。

## 常见变体与绕过

### 变体 1：只写 CLSID 不写 CTF\TIP

只注册 COM 服务器，不注册语言配置文件；这种情况下 TSM 不会主动激活，但任何显式 `CoCreateInstance` 的进程都能拉起它。检测差异：注册表只有 `CLSID` 侧变更，`CTF\TIP` 干净。

### 变体 2：顶替合法输入法的 InProcServer32

保留合法 IME 的 CLSID 与 LanguageProfile，只把 `InProcServer32` 的路径改到自己的 DLL。检测差异：`CTF\TIP` 完全无变化，唯一破绽是 `CLSID` 路径与合法 IME 的安装目录不一致。

### 变体 3：裸文件名 + DLL 搜索顺序侧载

`InProcServer32` 只写 `impl.dll`，由 `LoadLibrary` 按「应用目录 → 系统目录 → PATH」解析。落一个同名 DLL 到目标程序目录即可劫持。检测差异：注册表里看不到路径，必须比对实际加载路径。

### 变体 4：32/64 位双写

同时写 `SOFTWARE` 与 `WOW6432Node`、`CLSID` 与 `WOW6432Node\CLSID`。检测差异：只查 64 位视图会漏掉 32 位宿主里的加载。

### 变体 5：只对冷门 LANGID 启用

把 `LanguageProfile` 挂在很少使用的语言下（例如某个用户从不切换的输入语言），平时不加载、切到才加载。检测差异：语言栏条目几乎不可见，但键值齐全。

### 变体 6：走 API 注册而非裸写键

用 `ITfInputProcessorProfileMgr::RegisterProfile` 注册，由 `msctf` 自己写键。检测差异：写入进程是宿主自己（`msctf` 在进程内），注册表事件的「发起进程」字段不是脚本解释器。

### 变体 7：冒充键盘布局

把条目伪装成 `Keyboard Layout`（`HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layouts`）而不是输入法。检测差异：这条链实际走的是布局 DLL 的加载面，和 TIP 的 `CTF\TIP` 不是同一份键，取错键会得出「无异常」的结论。

### 变体 8：UWP/WinUI 宿主旁路

目标应用是 UWP/WinUI 时，输入经输入宿主代理，TIP 可能落在 `TextInputHost.exe`。检测差异：应用进程里看不到模块，只有宿主进程里有；按应用进程查会漏。

### 变体 9：卸载后留残键

删 DLL 不删键，或删键不删 DLL。检测差异：前者加载报 `0x8007007E`，后者留下无主 DLL；两种残留都能反推注册顺序。

### 变体 10：借安装包落地

把注册写进 MSI/MSIX 的自定义动作，让键值由安装服务写入。检测差异：注册表事件的发起进程是 `msiexec.exe`/`AppXDeploymentClient`，与手工 `reg add` 的签名完全不同。

## 工具与脚本模板

1. **reg.exe**：`reg query ... /s` 做只读枚举，`reg export` 导出 hive 供离线比对。
2. **PowerShell Registry provider**：`Get-ChildItem HKLM:\SOFTWARE\Microsoft\CTF\TIP` 递归列 CLSID。
3. **Sysinternals Process Explorer**：`Find > Find Handle or DLL` 输入 DLL 名，直接看哪些进程加载了它。
4. **Sysinternals Process Monitor**：过滤 `Path contains CTF\TIP` 与 `Operation is RegSetValue`，抓注册顺序。
5. **Sysmon**：事件 7（ImageLoaded）看跨进程重复加载；12/13 看键值写入；11 看文件落地。
6. **dumpbin /exports**：确认 DLL 是否导出 `DllGetClassObject`、`DllRegisterServer`。
7. **sigcheck -a**：核对 DLL 的签名者、时间戳与版本资源，判断是否为「借用签名」。
8. **API Monitor**：挂钩 `ITfInputProcessorProfiles::RegisterProfile`、`ITfTextInputProcessor::Activate`，看调用序列。
9. **WinDbg**：目标进程里 `lm vm msctf`、`!dlls -c msctf`，确认 TSM 与服务对象的创建时机。
10. **wevtutil**：导出 `Microsoft-Windows-Sysmon/Operational` 供离线分析。
11. **注册表离线挂载**：`reg load HKLM\OFF C:\case\SOFTWARE.hiv`，在取证镜像上复现枚举。
12. **只读核查脚本**（PowerShell，仅枚举与比对）：

```powershell
# 只读：枚举 TIP 注册面，输出键、路径、文件是否存在、签名状态
$out = @()
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\CTF\TIP' -ErrorAction SilentlyContinue | ForEach-Object {
  $clsid = $_.PSChildName
  $dll = (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$clsid\InProcServer32" -ErrorAction SilentlyContinue).'(default)'
  $sig = if ($dll -and (Test-Path $dll)) { (Get-AuthenticodeSignature $dll).Status } else { 'Missing' }
  $out += [pscustomobject]@{
    CLSID = $clsid
    DLL   = $dll
    Exists = [bool]($dll -and (Test-Path $dll))
    Signature = $sig
    Profiles = (Get-ChildItem $_.PSPath -Recurse -ErrorAction SilentlyContinue).Count
  }
}
$out | Sort-Object Signature, DLL | Format-Table -AutoSize
```

> 脚本只读注册表与文件元数据，不写键、不注册、不加载 DLL；用于在取证阶段先判断「多出来的条目是否完整、是否指向可写目录、是否无签名」。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 以为 DLL 落在 ctfmon.exe | 在 ctfmon 里找不到模块，判定「没成功」 | TIP 是 in-proc COM，落在客户端进程 | `Get-Process msedge -Module` 找模块，而不是只看 ctfmon |
| 写 HKCU 就以为注册了 | `reg query` 能看到键，但从不加载 | TSM 只枚举 HKLM | 同机对比 HKLM 是否有同名 CLSID |
| 只写 CTF\TIP 不写 CLSID | 注册成功、永不加载 | 缺 COM 注册，`CoCreateInstance` 失败 | `reg query HKCR\CLSID\{...}\InProcServer32` |
| ThreadingModel 写成 Both/Free | 偶发崩溃或激活失败 | TIP 要求 STA | 读 `InProcServer32` 的 `ThreadingModel` |
| 32 位宿主看不到模块 | 64 位浏览器有、32 位程序无 | 只写了 64 位视图 | 查 `WOW6432Node` 两份键 |
| Activate 里做阻塞 | 宿主输入框假死 | 激活路径上不能长阻塞 | Procmon 看 `Activate` 后的线程等待 |
| 删键后以为已卸载 | 模块仍在宿主里 | 已加载的 DLL 不会因删键卸载 | 重启宿主再查模块 |
| 把语言栏条目当唯一证据 | 条目在但无加载 | 条目来自 HKCU 语言配置，与 TIP 注册不同源 | 键值线 + 模块线双向对账 |

## 进阶方向

- **TSM 加载时序**：用 ETW 的 `Microsoft-Windows-TSF`（若目标 build 开启）或 API Monitor 记录 `Activate`/`Deactivate` 的先后，解释「为什么焦点切换后模块不二次加载」。
- **UWP 输入宿主**：对比 Win11 22H2 与 24H2 在 UWP 文本控件上的 TIP 落点，确认是 `TextInputHost.exe` 代理还是应用进程内加载。
- **签名借用**：研究「合法 IME 的 CLSID + 自己的 DLL」在签名校验上的差异，以及 EDR 是否比对 CLSID 与 DLL 的签名者一致性。
- **离线取证**：只给 `SOFTWARE`/`NTUSER.DAT` 两个 hive 与一份进程模块快照，要求还原「注册 → 加载 → 残留」的完整时间线。
- **与 COM 劫持的分界**：TSF 走 `CTF\TIP` 枚举，普通 COM 劫持走 `CLSID` 查找；出题时把两者混在一份 hive 里，考「哪条键真正被加载」。

## 参考来源

1. [Microsoft Learn — Text Service Registration](https://learn.microsoft.com/en-us/windows/win32/tsf/text-service-registration)（访问于 2026-12-14）
2. [Microsoft Learn — ITfTextInputProcessor 接口](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nn-msctf-itftextinputprocessor)（访问于 2026-12-14）
3. [Microsoft Learn — ITfInputProcessorProfiles 接口](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nn-msctf-itfinputprocessorprofiles)（访问于 2026-12-14）
4. [Microsoft Learn — Text Services Framework 概览](https://learn.microsoft.com/en-us/windows/win32/tsf/text-services-framework)（访问于 2026-12-14）
5. [Praetorian — Leveraging Microsoft Text Services Framework (TSF) for Red Team Operations](https://praetorian.com/blog/leveraging-microsoft-text-services-framework-tsf-for-red-team-operations)（访问于 2026-12-14）
6. [Keyman — Making sense of the Windows Layout Registration](https://github.com/keymanapp/keyman/wiki/Making-sense-of-the-Windows-Layout-Registration)（访问于 2026-12-14）
7. [Microsoft Learn — Sysmon（Sysinternals）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
8. [MITRE ATT&CK — T1546 Event Triggered Execution](https://attack.mitre.org/techniques/T1546/)（访问于 2026-12-14）
