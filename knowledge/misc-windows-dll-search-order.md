---
title: "CTF Misc - DLL 搜索顺序与代理转发劫持"
categories: ["misc"]
topics:
  - "KnownDLLs 强绑定与 ExcludeFromKnownDlls"
  - "SetDefaultDllDirectories 安全加载标志"
  - "代理 DLL 全量导出转发构造"
  - "幻影 DLL 与延迟加载劫持"
  - "Sysmon 7 ImageLoad 检测特征"
signals:
  - "Sysmon 7 事件 ImageLoaded 指向 C:\\Users\\<user>\\AppData\\Local\\... 且 Signed=false"
  - "宿主进程启动即弹出「无法定位程序输入点 xxx 于动态链接库 yyy.dll 上」"
  - "Procmon 中 Load Image 先 NAME NOT FOUND，随后同名 DLL 从用户可写目录 SUCCESS"
  - "程序安装目录出现与 System32 同名、版本信息为空的 version.dll 或 winmm.dll"
  - "导入表里有 SetDefaultDllDirectories，但 LoadLibraryEx 未见 LOAD_LIBRARY_SEARCH_* 标志"
  - "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\ExcludeFromKnownDlls 含目标 DLL 名"
  - "Get-ProcessMitigation 输出中 PreferSystem32 为 ON"
  - "Sysmon 7 的 ImageLoaded 公司字段为 Microsoft 但路径不在 C:\\Windows\\ 下"
load_when: "目标程序以裸名 LoadLibrary 或静态导入加载非 KnownDLLs 模块，需要判断走同目录劫持、代理转发还是幻影 DLL 时加载"
---

# CTF Misc - DLL 搜索顺序与代理转发劫持

> **适用版本**：Windows 10 22H2 / Windows 11 23H2–24H2（含 Server 2019/2022），x64 与 WOW64 双视图
> **最后更新**：2026-12-13
> **覆盖**：六层搜索顺序与两个前置检查、KnownDLLs 强绑定、`LOAD_LIBRARY_SEARCH_*` 安全加载、代理 DLL 转发导出构造、幻影 DLL、延迟加载窗口、检测侧 Sysmon 7/11 与 4688
> **参考**：MITRE ATT&CK T1574.001、Microsoft Learn「Dynamic-Link Library Search Order」、HijackLibs 候选清单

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

搜索顺序劫持的判据不是「程序目录里有 DLL」，而是「loader 在用户可写目录里成功解析了一个本应来自 System32 的裸名模块」。先定位 loader 的真实决策路径，再决定构造代理还是幻影。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| Sysmon 7 `ImageLoaded` 落在 `%APPDATA%`/`%TEMP%`/`C:\ProgramData`，`Signed=false` | 非系统路径模块被签名宿主加载 | 记录 `Image` 与 `ImageLoaded` 全路径，回查落地时间（Sysmon 11） |
| 进程启动即弹「无法定位程序输入点」 | 代理 DLL 导出名或序号不匹配 | `dumpbin /exports` 与原版对比，补 `.def` 序号 |
| 安装目录出现同名系统 DLL 副本 | app 目录优先于 System32 | 检查宿主是否调用 `SetDefaultDllDirectories` |
| 导入表出现 `SetDefaultDllDirectories` | 已启用安全加载，CWD/PATH 被排除 | 转 KnownDLLs 排除项或已加载模块路径 |
| Procmon 中 `Load Image` 先 `NAME NOT FOUND` 再从用户目录成功 | 搜索路径回退命中可写目录 | 抓完整 `Path` 列，确认是 CWD 还是 PATH 层 |
| `ExcludeFromKnownDlls` 含目标名 | 该模块不再强绑定 System32 | 重启后直接同目录投毒即可 |
| 存在 `app.exe.local` 目录或 manifest `<file>` 重定向 | SxS 重定向改变了搜索根 | 目标目录是否可写；可写则直接放 DLL |
| `Get-ProcessMitigation` 显示 `PreferSystem32: ON` | 系统目录被提到最前，app 目录劫持失效 | 改走延迟加载点或不同宿主 |
| Sysmon 7 时间点明显晚于 Sysmon 1 | 延迟加载或运行期 `LoadLibrary` | 定位触发功能，选择对应 DLL 名 |
| 宿主带有效签名、模块无签名 | Defender 会按 search order hijacking 归类 | 先自检 `Get-MpThreatDetection` 再上线 |

判据 4 与判据 8 是最容易被忽略的两条：很多程序只对部分 `LoadLibrary` 调用加了安全标志，另一部分仍是裸调用，`dumpbin /imports` 只能证明「某个 API 被导入」，不能证明「每次都用了安全标志」，最终仍要回到 Procmon/调试器看单次调用的 `SearchPath`。

## 核心知识点

### 六层顺序与两个前置检查

`LoadLibrary`/静态导入解析时，loader 先做两个前置检查：先查**已加载模块表**（同 basename 直接复用，不碰磁盘），再查 **KnownDLLs**（从 `\KnownDlls\` 对象目录映射 section，节内容来自 System32）。两者都不命中，才进入六层顺序：

| 层 | 位置 | 可写入者 | 劫持常用度 |
| --- | --- | --- | --- |
| 1 | 可执行文件所在目录 | 安装目录 ACL 决定 | 最高（安装器常留 Users 写权限） |
| 2 | `C:\Windows\System32` | TrustedInstaller | 低（需提权 + 替换系统文件告警） |
| 3 | 16 位系统目录 `C:\Windows\System` | TrustedInstaller | 基本不用 |
| 4 | `C:\Windows` | TrustedInstaller | 低 |
| 5 | 当前工作目录（CWD） | 启动者控制 | 高（快捷方式「起始位置」可设） |
| 6 | `PATH` 各目录 | 常含用户可写项 | 中（取决于 PATH 污染） |

控制点：`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SafeDllSearchMode`，默认 `1`，此时 CWD 排在 System32 之后；设为 `0` 会把 CWD 提到第 2 位，等于「从哪个目录启动」直接决定加载结果。该值改动需重启相关进程（对新进程生效）。

`LOAD_WITH_ALTERED_SEARCH_PATH (0x00000008)` 让搜索从「被加载 DLL 的目录」开始，很多插件机制用它加载同目录依赖，这也是一个稳定劫持点。

边界：一旦目标模块已被加载进进程（哪怕是干净副本），再放同名 DLL 无效 —— 已加载模块表按 basename 命中，这是「放了没反应」的第一大原因。

### KnownDLLs：为什么 kernel32/ntdll 劫持不了

注册表位置 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`，值名是模块名（不带 `.dll`），数据是目标文件名（通常同名）：

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs' |
  Select-Object * -ExcludeProperty PS* | Format-List
```

- 64 位系统另有 `KnownDLLs32` 子键，供 WOW64 进程使用；两套名字集合不完全相同。
- KnownDLLs 中的模块由 `\KnownDlls\<name>` section 对象直接映射，loader 不会按路径解析磁盘，所以同目录投毒 100% 无效。
- 这也解释了选型：`version.dll`、`winmm.dll`、`dbghelp.dll`、`mqrt.dll`、`TextShaping.dll` 常被当作目标，因为它们不在 KnownDLLs 里，且被大量签名程序裸名导入。
- `ExcludeFromKnownDlls`（同键下 `REG_MULTI_SZ`）把某名字从强绑定中排除，**重启后生效**（KnownDLLs 在系统启动阶段装载）。改完不重启就判定「无效」是常见误判。
- 只读核对：`reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"`；排除项在 `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v ExcludeFromKnownDlls`。

### 安全加载：三个 API 与旗标语义

`SetDefaultDllDirectories`、`AddDllDirectory`、`LoadLibraryEx` 的 `LOAD_LIBRARY_SEARCH_*` 是同一套机制的不同粒度：

| 旗标/参数 | 值 | 语义 |
| --- | --- | --- |
| `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` | 0x00000200 | 只查 app 目录 |
| `LOAD_LIBRARY_SEARCH_SYSTEM32` | 0x00000800 | 只查 System32 |
| `LOAD_LIBRARY_SEARCH_USER_DIRS` | 0x00000400 | 只查 `AddDllDirectory` 注册目录 |
| `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` | 0x00001000 | 上面三者组合 |
| `LOAD_LIBRARY_SAFE_CURRENT_DIRS` | 0x00002000 | Win10 1607+，把 CWD 从搜索中排除 |
| `LOAD_WITH_ALTERED_SEARCH_PATH` | 0x00000008 | 以被加载 DLL 所在目录为起点 |

调用 `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` 后，该进程内所有裸名 `LoadLibrary` 只查 app 目录、System32 与 `AddDllDirectory` 注册目录，CWD 与 `PATH` 被彻底忽略。`AddDllDirectory` 注册的目录有数量上限（以当前文档为准），`RemoveDllDirectory` 撤销，且只对同一位宽生效。

兼容性：Win7/2008R2 需要 KB2533623 补丁；Win8 起内置。`SetDllDirectory("")` 是旧式等价手段（移除 CWD），与 `SetDefaultDllDirectories` 同时存在时后者优先。

验证要点：`dumpbin /imports app.exe | findstr /i "SetDefaultDllDirectories AddDllDirectory LoadLibraryEx"`。但导入不等于生效，最可靠的是在 `ntdll!LdrLoadDll` 下断点看第五个参数（`SearchPath`），或用 Procmon 观察是否还出现 CWD 路径探测。

### 代理 DLL：转发导出如何构造

代理（proxy/forwarder）的目标是**保持宿主全部功能可用**：原 DLL 的每个导出都要能被解析，否则 `GetProcAddress` 返回 NULL，宿主可能直接退出或功能静默失效。

`.def` 写法，等号右边是「模块名.导出名」，`@N` 固定序号：

```
EXPORTS
  GetFileVersionInfoSizeW=version_orig.GetFileVersionInfoSizeW @1
  GetFileVersionInfoW=version_orig.GetFileVersionInfoW @2
  VerQueryValueW=version_orig.VerQueryValueW @3
```

MSVC 也可用链接器 pragma：`#pragma comment(linker, "/export:GetFileVersionInfoSizeW=version_orig.GetFileVersionInfoSizeW,@1")`。

五条硬限制：

1. **只能转发函数，不能转发数据导出**（全局变量、常量表）。数据导出必须在代理里真实定义，否则链接期 `LNK2001` 或运行期取到错误地址。
2. 被转发目标必须能被 loader 解析（已加载，或按标准顺序找得到）。目标写成原文件名（把原 DLL 改名，如 `version_orig.dll`），否则会转发到自己，触发 `ERROR_CIRCULAR_DEPENDENCY`。
3. 名字必须逐字匹配，包括 `W`/`A` 后缀与序号。只按名字转发、忽略序号导入，会让按序号调用的宿主拿到 NULL。
4. 位宽必须匹配：x64 宿主用 x64 代理，WOW64 宿主走 `SysWOW64` 版本；混用得到 `ERROR_BAD_EXE_FORMAT (193)`。
5. `DllMain` 里只做最小初始化（`DisableThreadLibraryCalls` + 保存 HINSTANCE），真实动作放到导出函数首次调用时，避免 loader lock 死锁。

### 幻影 DLL：导出齐全、实现为空

适用前提：宿主只做 `LoadLibrary` 而不立即调用（可选插件、遥测组件、旧版本兼容层），或调用前先 `GetProcAddress` 判空。

做法：复制原 DLL 的导出表（名字 + 序号）到空实现，函数体 `return 0;` / `return FALSE;`，不转发。价值是不需要维护转发目标，落地即完成「模块被加载」，崩溃面比残缺代理小。

风险：一旦宿主真的调用（例如 `version.dll` 的 `GetFileVersionInfoSizeW`），返回 0 会让后续逻辑拿到空缓冲区，表现为功能失效、空白对话框或 `0xc0000005`。用 Procmon 看该 DLL 的调用频率，或先上代理再降级为幻影。

与代理的区别一句话：幻影保「加载」，代理保「功能」。

### 延迟加载与运行期解析窗口

`/DELAYLOAD:version.dll` 会生成 thunk，首次调用该 DLL 的导入函数时才真正 `LoadLibrary`。劫持窗口因此从「进程启动瞬间」推迟到「功能首次使用」：

- 触发点在 `__delayLoadHelper2`，可用 `__pfnDliNotifyHook2` 的 `dliNotePreLoadLibrary` 观察加载前的决策。
- 检测侧表现为 Sysmon 7 的 `UtcTime` 比同进程 Sysmon 1 晚数十秒到数分钟，`Image` 相同、`ImageLoaded` 在用户目录。
- 显式 `LoadLibrary("x.dll")` 的窗口同样取决于代码路径（打开某对话框、点某菜单、插某设备）。

这条知识点决定「什么时候投放」：如果目标程序启动即校验模块签名，延迟加载点比启动期更安全；反之若目标只在启动时加载一次，延迟加载窗口就无从利用。

### 检测侧：Sysmon 7 与四类遥测

Sysmon 7（`ImageLoad`）可用字段：`Image`、`ImageLoaded`、`FileVersion`、`Description`、`Product`、`Company`、`OriginalFileName`、`Hashes`、`Signed`、`Signature`、`SignatureStatus`、`User`。

高价值规则组合：

- `Signed=false` 且 `ImageLoaded` 不在 `C:\Windows\` 下；
- `Company` 为空，或为 `Microsoft Corporation` 但路径在 `%APPDATA%`（签名伪造/复制签名文件的典型矛盾）；
- `ImageLoaded` 位于 `%TEMP%`、`%APPDATA%`、`C:\ProgramData` 或 `C:\Users\Public`；
- 同一 `Image` 下 `ImageLoaded` 的目录与安装目录不一致。

配套遥测：Sysmon 11（`FileCreate`）证明落地时间；Sysmon 1（`ProcessCreate`）给父子链与命令行；安全日志 4688 需要开启「审核进程创建 + 命令行包含在事件中」才有 `CommandLine`；4104 覆盖 PowerShell 侧的投放脚本。

缓解面：`PreferSystem32` 进程缓解（`Set-ProcessMitigation -Name app.exe -Enable PreferSystem32`）把 System32 提到最前，可直接压掉 app 目录劫持；WDAC/AppLocker 的 DLL 规则默认不启用，实际兜底仍靠签名策略与行为检测。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是 loader 的六层搜索顺序、SafeDllSearchMode 默认值与 KnownDLLs 的强绑定语义；L2 实现/库层是 SetDefaultDllDirectories 与 LoadLibraryEx 的 LOAD_LIBRARY_SEARCH_* 旗标、代理 DLL 的转发导出与幻影实现；L3 工具/环境层是 Procmon 的 Load Image 轨迹、dumpbin 与 pefile 的导入导出表、Sysmon 7；L4 题型/出题层是「已加载模块表与 KnownDLLs 两个前置检查是否已经把劫持点排掉」。顺序错一层，结论就整条反转。
- **L1｜六层顺序与 SafeDllSearchMode 默认值**：仍然成立。XP SP2 起因 SafeDllSearchMode=1 生效，Win7 到 Win11 24H2（2024 年）行为一致：exe 目录 → System32 → 16 位系统目录 → Windows → CWD → PATH；把它设为 0 会把 CWD 提到第 2 位，等于「从哪个目录启动」直接决定加载结果，改完只对新进程生效。
- **L1｜KnownDLLs 的强绑定无法用同目录投毒绕过**：仍然成立。这些模块从 \KnownDlls\ 的 section 对象直接映射，loader 不按路径解析磁盘；version.dll、winmm.dll、dbghelp.dll、TextShaping.dll 之所以常被选作目标，正因为它们不在列表里。ExcludeFromKnownDlls 能把名字从强绑定中排除，但重启后才生效，改完立刻测试再判「无效」是常见误判。
- **L2｜SetDefaultDllDirectories 关掉了 CWD 与 PATH 两层**：条件可用。Win8 起内置、Win7 需 KB2533623；调用后裸名 LoadLibrary 只查 app 目录、System32 与 AddDllDirectory 注册目录。导入表里出现该 API 只证明「某个调用用了安全旗标」，不证明每次都用，最终仍要回到 Procmon 的 Load Image 路径或 LdrLoadDll 的 SearchPath 参数上确认。
- **L2｜代理 DLL 只能转发函数，不能转发数据导出**：仍然成立。全局变量与常量表必须在代理里真实定义，否则链接期 LNK2001 或运行期取到错误地址；转发目标只能写模块名不能写路径，而且要把原 DLL 改名成 version_orig.dll 之类避免转发到自己触发 ERROR_CIRCULAR_DEPENDENCY，序号与 W/A 后缀还要逐字对齐。
- **L2｜幻影 DLL 保「加载」，代理保「功能」**：条件可用。适用前提是宿主只 LoadLibrary 不立即调用，或调用前先 GetProcAddress 判空；一旦宿主真的调用（例如 version.dll 的 GetFileVersionInfoSizeW），返回 0 会让后续逻辑拿到空缓冲区，表现为功能失效或 0xc0000005，所以先用 Procmon 看该 DLL 的调用频率再决定降到哪一档。
- **L3｜PreferSystem32 进程缓解把 app 目录劫持压掉**：窗口收窄。Set-ProcessMitigation -Enable PreferSystem32 把 System32 提到最前，安装目录投毒直接失效；这条缓解在新版 Windows 上并非全局默认，判断时必须对本机 Get-ProcessMitigation 取实际值，不能按「默认开」或「默认关」任一侧假设。
- **L3｜Sysmon 7 是唯一能证明模块来源的遥测**：条件可用。字段是 Image、ImageLoaded、Signed、Company、Hashes，但 7 号事件在默认配置里常被裁剪，先 sysmon64 -c 确认；高价值组合是 Signed=false 且 ImageLoaded 不在 C:\Windows\ 下，或 Company 为 Microsoft 而路径在 AppData，这比看进程名可靠得多。
- **L4｜题型判据：先过两个前置检查再谈搜索顺序**：仍然成立。同 basename 已在进程里（哪怕加载的是干净副本）就直接复用、不再碰磁盘，这是「放了没反应」的第一大原因；其次是 KnownDLLs 命中。把这两条排除后仍然没加载，才轮到讨论六层顺序、CWD 与 PATH 污染。
- **验证**：先 `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"` 与 `Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name SafeDllSearchMode` 排除两个前置条件，再 `dumpbin /imports app.exe | findstr /i "SetDefaultDllDirectories LoadLibraryEx"` 看宿主是否已启用安全加载；最后把 DLL 放进 exe 目录启动一次，以 `(Get-Process app).Modules | Where-Object ModuleName -eq 'version.dll' | Select-Object FileName` 的 FileName 是否仍指向 System32 作为唯一结论，Procmon 里的 SUCCESS 不能单独作数。

## 攻击链与解题流程

### Step 1 枚举裸名导入与候选模块

**目的**：拿到「本进程会按名解析哪些模块」，并剔除 KnownDLLs 里的不可劫持项。

**命令**：

```powershell
$exe = "C:\Program Files\TargetApp\app.exe"
python -c "import pefile,sys;pe=pefile.PE(sys.argv[1]);[print(e.dll.decode()) for e in pe.DIRECTORY_ENTRY_IMPORT]" "$exe"
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs' |
  Select-Object * -ExcludeProperty PS* | Format-List
```

**失败分支**：`ModuleNotFoundError: No module named 'pefile'` → `pip install pefile`，或改用 VS 的 `dumpbin /imports "$exe"`；`DIRECTORY_ENTRY_IMPORT` 不存在（纯延迟加载/手工解析 PEB）→ 跳过静态表，直接进 Step 2 动态观察。

### Step 2 动态确认 loader 的真实搜索轨迹

**目的**：区分「静态导入」与「运行期裸名 `LoadLibrary`」，并看清回退到可写目录的那一步。

**命令**：

```powershell
$pm = "$env:ProgramFiles\Sysinternals\Procmon64.exe"
& $pm /Quiet /Minimized /BackingFile C:\tmp\dll.pml
Start-Sleep -Seconds 3
& "C:\Program Files\TargetApp\app.exe"
Start-Sleep -Seconds 10
& $pm /Terminate
& $pm /OpenLog C:\tmp\dll.pml /SaveAs C:\tmp\dll.csv
Import-Csv C:\tmp\dll.csv | Where-Object { $_.Operation -eq 'Load Image' } |
  Select-Object Path, Result | Format-Table -Auto
```

**失败分支**：`/Quiet` 报需要管理员 → 以管理员启动 PowerShell；`/SaveAs` 报文件被占用 → 先 `/Terminate` 再转换；若 `Load Image` 全为 `SUCCESS` 且路径都在 System32，说明目标被 KnownDLLs 覆盖或已调用安全加载，转 Step 4 的延迟加载分支。

### Step 3 生成代理 DLL 并验证导出对齐

**目的**：产出一个能通过宿主全部 `GetProcAddress` 的代理模块。

**命令**：

```powershell
# 1) 解析原 DLL 导出表，生成 .def（脚本见「工具与脚本模板」）
python .\gen_proxy_def.py C:\Windows\System32\version.dll .\version.def version_orig
# 2) 编译（在 VS 开发者命令提示符中执行）
cl /nologo /LD /O1 proxy.c /link /DEF:version.def /OUT:version.dll
# 3) 核对导出数量与序号
dumpbin /exports .\version.dll | Select-String -Pattern '^\s+\d+'
```

**失败分支**：`LNK2001: unresolved external symbol` → `.def` 缺项或 C++ 名字修饰问题（导出函数加 `extern "C"`）；`LNK1104: cannot open file 'version.dll'` → 目标文件被宿主占用，先停进程或换输出名；`ERROR_BAD_EXE_FORMAT (193)` → 位宽不匹配，换对应平台的 `cl`。

### Step 4 投放并确认模块来源

**目的**：证明 `LoadLibrary` 真的从投毒路径取模块，而不是已加载缓存或 System32。

**命令**：

```powershell
$dst = "C:\Program Files\TargetApp"
Copy-Item .\version.dll "$dst\version.dll" -Force
Start-Process "$dst\app.exe"
Start-Sleep -Seconds 3
Get-Process app -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Modules } |
  Where-Object { $_.ModuleName -eq 'version.dll' } |
  Select-Object FileName, @{n='Ver';e={$_.FileVersionInfo.FileVersion}}
```

**失败分支**：`FileName` 仍是 `C:\Windows\System32\version.dll` → 命中 KnownDLLs 或进程已缓存模块，换目标或改走延迟加载点；`Access is denied` → 安装目录 ACL 不允许写入，转 `%LOCALAPPDATA%` 安装副本或 CWD 变体（第 2、3 条变体）。

### Step 5 检测自检：确认被抓的是哪一层

**目的**：在交付前确认哪条遥测会记录本次加载，避免「本地成功、目标秒杀」。

**命令**：

```powershell
$x = @"
<QueryList><Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
<Select Path="Microsoft-Windows-Sysmon/Operational">*[System[(EventID=7)]]</Select>
</Query></QueryList>
"@
Get-WinEvent -FilterXml $x -MaxEvents 200 -ErrorAction SilentlyContinue |
  Where-Object { $_.Properties[4].Value -notlike 'C:\Windows\*' } |
  Select-Object TimeCreated,
    @{n='Host';e={$_.Properties[3].Value}},
    @{n='Loaded';e={$_.Properties[4].Value}},
    @{n='Signed';e={$_.Properties[11].Value}} |
  Format-Table -Auto
Get-MpThreatDetection -ErrorAction SilentlyContinue |
  Sort-Object InitialDetectionTime -Descending | Select-Object -First 5
```

**失败分支**：`No events were found` → Sysmon 未安装或 7 号事件被配置关闭（`sysmon64 -c` 查看当前配置）；`Get-MpThreatDetection` 拒绝访问 → 需要管理员；字段序号对不上 → 先 `Get-WinEvent ... | Select-Object -First 1 -ExpandProperty Properties` 打印真实顺序，不同 Sysmon 版本的属性排列会变。

## 常见变体与绕过

1. **app 目录劫持** → 安装目录 ACL 允许 Users 写（安装器遗留）→ 与主线差异仅在于路径，不需要改宿主启动参数。
2. **CWD 劫持** → 宿主裸名 `LoadLibrary` 且从可写目录启动（快捷方式的「起始位置」）→ 需要 `SafeDllSearchMode=1` 之外的条件配合，通常还要把 DLL 放在启动目录。
3. **PATH 劫持** → `PATH` 含用户可写目录（如 `C:\Python\Scripts`、旧版工具目录）→ 不需要写安装目录，但要求同名 DLL 在 PATH 中先于 System32 命中，实际只在 `SafeDllSearchMode` 被关或 `LoadLibraryEx` 无系统标志时成立。
4. **代理转发（proxy）** → 宿主会真正调用导出 → 与幻影的差异是要维护全量导出与转发目标，功能完整。
5. **幻影 DLL（phantom）** → 宿主只加载不调用 → 与代理差异是不转发、实现为空，体积小、崩溃面小。
6. **延迟加载劫持** → 导入表用 `/DELAYLOAD` → 与主线差异是执行窗口推迟到功能首次调用，绕过启动期签名校验。
7. **KnownDLLs 排除项劫持** → 具备管理员并已改 `ExcludeFromKnownDlls` → 与主线差异是可劫持原本强绑定的模块，代价是必须重启。
8. **SxS / `.local` 重定向** → 目录存在 `app.exe.local` 或 manifest `<file>` 重定向 → 与主线差异是 loader 直接改搜索根，不走常规六层。
9. **换位宽宿主** → 目标进程是 WOW64 → 与主线差异是必须提供 32 位代理并放到 `SysWOW64` 语义对应的目录。
10. **签名宿主 + 代理 DLL 组合** → 宿主本身有有效 Authenticode → 与纯 sideloading 的差异是「主动执行链」成立，日志上表现为签名进程加载未签名模块，而非父进程异常。

## 工具与脚本模板

- **Process Monitor（Procmon64）**：观察 `Load Image`、`CreateFile` 与 `NAME NOT FOUND` 回退。关键参数 `/Quiet /Minimized /BackingFile`、`/OpenLog ... /SaveAs`；过滤器设 `Operation is Load Image`。
- **ListDLLs（Sysinternals）**：`listdlls64.exe -u <pid>` 只列未签名模块，快速找可疑加载。
- **dumpbin（VS）**：`/imports` 看裸名导入，`/exports` 看名字/序号/是否转发，`/headers` 确认 machine 类型。
- **pefile（Python）**：脚本化解析导入/导出表，CI 友好；`pe.DIRECTORY_ENTRY_EXPORT.symbols`。
- **CFF Explorer / PE-bear**：图形化查看导出表 `Address` 是否落在 `.text`（转发标记指向导出目录）。
- **Dependencies（lucasg）**：现代 Dependency Walker，能模拟搜索顺序并标出缺失模块。
- **HijackLibs（wietze）**：按二进制名查已知可劫持模块候选与受影响程序，减少盲试。
- **Process Hacker / System Informer**：实时看进程模块全路径与签名，验证 Step 4 结果。
- **API Monitor**：hook `LoadLibraryExW`/`LdrLoadDll`，打印实际传入的 flags 与路径。
- **x64dbg + ScyllaHide**：在 `LdrLoadDll` 下断点，读 `SearchPath` 参数确认是否走安全加载。
- **sigcheck**：`sigcheck64 -a -q <dll>` 输出签名主体与时间戳，判断模块是否「签名但非微软」。
- **AccessChk**：`accesschk64 -w "C:\Program Files\TargetApp"` 判断安装目录是否可写，决定变体 1 是否可行。

可复制脚本：从原 DLL 生成全量转发的 `.def`。

```python
#!/usr/bin/env python3
"""gen_proxy_def.py：把原 DLL 的导出表转成代理 DLL 的 .def。

用法: python gen_proxy_def.py <原DLL> <输出.def> <转发目标模块名(不含.dll)>
输入: 一个 PE 文件（DLL/EXE）与其导出表
输出: EXPORTS 段，每行 "Name=target.Name @ordinal"；仅序号导出的项打印到 stderr 供手工处理
"""
import sys
import pefile

def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    src, out, target = sys.argv[1], sys.argv[2], sys.argv[3]
    pe = pefile.PE(src, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
    )
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        print("[!] 无导出表", file=sys.stderr)
        return 1
    lines = ["EXPORTS"]
    named = ordinal_only = 0
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            name = exp.name.decode("ascii", "replace")
            lines.append(f"  {name}={target}.{name} @{exp.ordinal}")
            named += 1
        else:
            ordinal_only += 1
            print(f"[!] 仅序号导出 ordinal={exp.ordinal}，需在 DllMain 里 "
                  f"按序号转发或单独 stub", file=sys.stderr)
    with open(out, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[+] 命名导出 {named} 条，仅序号 {ordinal_only} 条 -> {out}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只按名字生成 `.def`，忽略序号导入 | 宿主启动后部分功能静默失效，`GetProcAddress` 返回 NULL | `dumpbin /imports 原DLL` 查是否出现 `Ordinal` 列；`.def` 补 `NONAME` 与 `@N` |
| 忘记把原 DLL 改名 | 加载时递归转发，进程卡死或栈溢出 | 检查转发目标字符串是否为独立文件名；目录里同时存在两个文件 |
| 32/64 位混用 | 事件日志 `ERROR_BAD_EXE_FORMAT (193)`，或模块列表不出现 | `dumpbin /headers .\version.dll | findstr machine` 对比宿主 |
| 选了 KnownDLLs 中的模块 | 投放后模块路径仍指向 System32 | `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"` 搜名字 |
| 改 `ExcludeFromKnownDlls` 后立刻测试 | 注册表已改但劫持无效 | 重启（或至少重启目标会话）后再抓 Sysmon 7 |
| 在 `DllMain` 里做重活 | 进程启动挂起、调试器看到 loader lock 等待 | 用 Wait Chain Traversal 看 `LdrpLoaderLock`；把逻辑移到导出函数 |
| 用 `SetDllDirectory` 做「安全加载」对照 | 对照实验无效，flags 未生效 | `dumpbin /imports` 确认是否导入了 `SetDefaultDllDirectories` |
| 转发数据导出 | 链接期 `LNK2001`，或运行期取到垃圾地址 | 查导出表 `Address` 是否落在 `.data` 节，改为真实定义 |
| 以为 Procmon 里 `SUCCESS` 就是命中 | 实际是已加载模块缓存，路径仍是 System32 | 对比 `Get-Process ... Modules` 的 `FileName` 而不是只看操作结果 |

## 进阶方向

1. **转发器的 loader 语义**：读 Windows Internals 第 7 版上册第 3 章（Image Loader）关于 forwarder 解析与 `LdrpLoadDll` 的流程，理解为什么「先加载一份干净副本」能锁死劫持。
2. **KnownDLLs 的 section 对象**：用 WinObj 观察 `\KnownDlls\` 下的 section 与 `\Sessions\0\...`，结合 `NtOpenSection` 理解为什么改磁盘无效。
3. **打包/安装器的搜索路径缺陷**：研究 HijackLibs 的收录逻辑（哪些宿主在哪个版本引入了可写目录），把它当作「候选筛选器」而不是结论。
4. **Defender 的行为归类**：读 Microsoft 关于 DLL search order hijacking 检测的描述与 Sysmon 7 的默认配置差异，理解为什么同一动作在不同机器上告警不一致。
5. **替代执行面**：把本文与「DLL 侧加载」「模块踩踏」对照，判断同一宿主上「被动加载」与「主动执行」哪条链的日志面更小。

## 参考来源

- [MITRE ATT&CK T1574.001 DLL Search Order Hijacking](https://attack.mitre.org/techniques/T1574/001/) （访问于 2026-12-13）
- [Microsoft Learn - Dynamic-Link Library Search Order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order) （访问于 2026-12-13）
- [Microsoft Learn - SetDefaultDllDirectories](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-setdefaultdlldirectories) （访问于 2026-12-13）
- [Microsoft Learn - LoadLibraryExW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw) （访问于 2026-12-13）
- [Microsoft Learn - Dynamic-Link Library Security](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security) （访问于 2026-12-13）
- [Microsoft Learn - Dynamic-Link Library Redirection](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-redirection) （访问于 2026-12-13）
- [GitHub - wietze/HijackLibs](https://github.com/wietze/HijackLibs) （访问于 2026-12-13）
- [Microsoft Sysinternals - Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
