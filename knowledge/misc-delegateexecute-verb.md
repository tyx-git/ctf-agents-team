---
title: "CTF Misc - DelegateExecute 文件关联动词劫持"
categories: ["misc"]
topics: ["DelegateExecute", "用户级文件关联", "COM 本地服务器", "shell 动词解析", "UsrClass.dat 残留"]
signals: ['HKCU\Software\Classes 下 ProgID 或扩展名的 shell\open\command 默认值指向用户可写目录', 'command 键下出现 DelegateExecute 值，且为 CLSID 形态或空串', 'HKCU\Software\Classes\CLSID\{guid}\LocalServer32 指向 %LOCALAPPDATA% 下的 EXE', 'explorer.exe 直接派生非系统目录进程，命令行带目标文件名', 'DLL 出现在 explorer.exe 的模块列表但无对应进程创建事件', 'Sysmon 13 的 TargetObject 落在 \REGISTRY\USER\<SID>\Software\Classes 分支', '双击文件弹出「你要如何打开这个文件？」而非直接执行', 'COM 激活失败并返回 0x80040154 或 0x80080005']
load_when: "题目给出 Windows 用户目录取证、UsrClass.dat、被改写的文件关联或提权宿主行为，需要还原 DelegateExecute 动词劫持链与残留时加载。"
---

# CTF Misc - DelegateExecute 文件关联动词劫持

> **适用版本**：Windows 10 20H1–11 25H2 客户端，Windows Server 2019/2022/2025 桌面体验；COM 激活与 UserChoice 行为以对应累积更新版本为准
> **最后更新**：2026-12-14
> **覆盖**：HKCR 合并视图的 shell 动词解析、DelegateExecute 到 IExecuteCommand 的激活链、进程外/进程内两种 COM 落地、触发面、UsrClass.dat 与 Sysmon 13 的取证对账
> **参考**：Microsoft Learn 的 shell 与 COM 文档、MITRE ATT&CK 子技术、Sysinternals 工具文档、UACME 开源实现、2025 年围绕 UCPD 的公开分析
> **边界**：与 `knowledge/misc-windows-com-hijacking.md`、`knowledge/misc-windows-dll-sideloading.md` 的分工：它们讲 COM 劫持的注册表面与 DLL 侧载的通用方法，本文讲 explorer 一侧的文件关联动词解析顺序、DelegateExecute 的委托执行语义与 UsrClass.dat 残留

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

文件关联劫持的现场通常只剩三样东西：HKCU 的注册表分支、`UsrClass.dat` 的时间戳、以及一条父子关系可疑的进程树。先回答「键是谁写的、文件是怎么被拉起的、CLSID 有没有注册」，再谈还原动作。

1. `HKCU\Software\Classes\<ProgID>\shell\open\command` 的默认值（REG_SZ）指向用户可写目录（`%APPDATA%`、`%LOCALAPPDATA%\Temp`、`C:\Users\Public`）。系统自带的 `txtfile` 是 `"%SystemRoot%\system32\NOTEPAD.EXE" "%1"`，任何非系统路径都是第一信号。
2. 同一个 `command` 键下出现 `DelegateExecute`（REG_SZ）。该值不是给用户配置的选项，正常系统键里几乎见不到；值要么是 `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` 形态的 CLSID，要么是空串。
3. `HKCU\Software\Classes\CLSID\{guid}\LocalServer32` 存在且默认值为用户目录 EXE；若同时有 `InprocServer32`，DLL 会被 `explorer.exe` 直接加载，进程列表里看不到新进程。
4. `UsrClass.dat`（`%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`）的 LastWrite 与 NTUSER.DAT 不一致，且旁边存在未合并的 `UsrClass.dat.LOG1/.LOG2`。HKCU 的 `Software\Classes` 就落在这个 hive 里。
5. Sysmon 13 事件的 `TargetObject` 形如 `\REGISTRY\USER\S-1-5-21-...\Software\Classes\.pdf\shell\open\command`，`Details` 里是带引号的用户路径加 `"%1"`。
6. 进程树异常：`explorer.exe` 直接派生非系统目录子进程；若走 LocalServer32，父进程是 `svchost.exe`（DcomLaunch 托管）而非 explorer，子进程命令行带 `-Embedding`。
7. 双击文件弹出「你要如何打开这个文件？」（Windows 10/11 的选择应用对话框）。说明 UserChoice 或 ProgID 没解析到被改写的键，常见于只写了扩展名键、而 UserChoice 仍指向 AppX 应用。
8. 提权链残余：4688 里出现 `fodhelper.exe` 或 `computerdefaults.exe`，命令行不带参数，紧接着派生目标进程；这类自动提权宿主是空 DelegateExecute 回落的典型载体。
9. `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\<ext>\OpenWithProgids` 新增了未知 ProgID 值，或 `UserChoice` 的 `ProgId` 与 `Hash` 不匹配（哈希校验失败时系统回退默认应用）。
10. 事件与返回码：COM 激活失败留下 `0x80040154`（CLASSNOTREG）或 `0x80080005`（SERVER_EXEC_FAILURE），Procmon 里能看到 `RegOpenKey ...\CLSID\{guid}` 之后紧跟 `Process Start`。
11. `HKCU\Software\Classes\CLSID\{guid}` 下存在 `AppID` 值，且对应 `HKCR\AppID\{appid}\DllSurrogate` 为空串——这会改变宿主进程，任务管理器里只多一个 `dllhost.exe` 实例，容易漏看。
12. MSIX/UWP 参与时，`HKCU\Software\Classes` 出现 `PackagedCom` 或 `AppX` 重定向键，关联解析走包激活而不是裸 Win32 命令键，注册表路径看着「正常」但执行主体是包容器。

## 核心知识点

### 关联解析：HKCR 是合并视图，用户级键优先

- `ShellExecuteEx` 最终查的是 `HKEY_CLASSES_ROOT` 这个合并视图：先铺 `HKLM\Software\Classes`，再叠加 `HKCU\Software\Classes`，同名子键以用户级为准。合并发生在每个键的层级上，不是整棵树覆盖。
- 解析顺序：`.ext` 的默认值给出 ProgID；若 `.ext` 键自身含 `shell\open\command`，则跳过 ProgID 直接使用；否则落到 `HKCR\<ProgID>\shell\open\command`。
- Windows 8 起 `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\<ext>\UserChoice` 优先级最高，且带 `Hash`（输入含扩展名、SID、ProgId、时间戳与固定盐的 MD5）。直接改写 UserChoice 需要重算哈希，代价高于改 ProgID。
- 因此最省事的路径是：不动 UserChoice，只覆写 ProgID 的命令键，或覆写扩展名键自身的 `shell` 子树。`assoc .ext` 与 `ftype` 读的是 HKCR 解析结果，可作为一次快速验证。
- 2023 年底开始随累积更新出现的 `UCPD.sys`（User Choice Protection Driver）会拦截对 `FileExts\UserChoice` 及部分 http/https 关联的写入；它对任意扩展名的覆盖范围随版本变化，**目标扩展名是否被拦以实测为准**。
- `AssocQueryString` 与 `ShellExecuteEx` 走同一套解析，但 flags 会影响是否读 UserChoice；写测试脚本时用最小 flags 才能复现双击路径。
- 32 位进程在 64 位系统上看到的是 `HKEY_CLASSES_ROOT\Wow6432Node` 重定向视图：用户级键不受影响，机器级键会分裂成两份，排错前先确认进程位数。
- 企业环境常用「禁止改文件关联」类策略与 AppLocker 限制；策略生效时键能写进去但 shell 不读，表现为「写得进、不生效」，这类现象不能当成劫持失败。
- `OpenWithProgids` 是「推荐打开方式」列表，不等同默认动词；只有 UserChoice 或用户显式选择后才会成为默认。
- `Applications\<exe>\shell\open\command` 与 `SupportedTypes` 影响「打开方式」候选，不改变双击的默认路径。
- 扩展名键的 `PerceivedType` 决定是否落到 `SystemFileAssociations` 分支，改它可把同一扩展名导向另一套动词。
- `HKCU` 只覆盖同名值；`command` 默认值在用户级缺失时回落到 `HKLM` 的旧命令，表现为「删了没删干净」。
- `reg add HKCR\...` 实际写入 `HKLM\Software\Classes`（需管理员）或失败；用户级写入必须显式写 `HKCU\Software\Classes`。

### DelegateExecute 的语义：从命令键到 IExecuteCommand

- `DelegateExecute` 位于 `command` 键下，类型 REG_SZ，值是 CLSID。存在该值时 shell 不直接 `CreateProcess`，而是 `CoCreateInstance` 该 CLSID 取 `IExecuteCommand`，依次调用 `SetKeyState`、`SetParameters`、`SetPosition`、`SetDirectory`、`SetNoShowUI`，最后 `Execute`。
- `SetParameters` 拿到的是命令键默认值里 `%1` 展开后的参数串。所以命令键仍需写一个「看起来正常」的默认值，哪怕执行体根本不读它 —— 这也是为什么残余的命令行往往仍带 `"%1"`。
- 值为空串时，shell 进入委托分支但没有 CLSID 可激活，会回落到命令键直接执行。fodhelper/computerdefaults 一类自动提权宿主被滥用正是靠这一点：宿主以高完整性调用 `ShellExecuteEx("ms-settings:")`，读到的是 HKCU 的动词，回落执行用户命令，令牌继承宿主。
- 上述回落没有正式文档，随 shell32 版本变化，**不要把空串当稳定原语**，只能当历史题与特定版本现象。
- 自定义 CLSID 时，EXE 需实现 `IExecuteCommand`（可选 `IExecuteCommandApplicationHostEnvironment`），并注册 `HKCU\Software\Classes\CLSID\{guid}\LocalServer32`；COM 以 `-Embedding` 拉起宿主。DLL 实现则注册 `InprocServer32`，由 `explorer.exe` 加载。
- `IExecuteCommandApplicationHostEnvironment::GetValue` 返回 `AHE_DESKTOP` 或 `AHE_IMMERSIVE`，shell 据此决定宿主环境；不实现也能被激活，默认按桌面处理。
- 委托对象在 shell 的 STA 线程上创建；`ThreadingModel` 只对 `InprocServer32` 有意义，写在 `LocalServer32` 下不起作用。
- `SetNoShowUI` 为真时实现方不应弹窗。真实投放物通常忽略该提示，这本身就是行为侧的一个差异点。
- `IInitializeCommand`/`IObjectWithSelection` 是可选接口；shell 在读参数前先调 `IInitializeCommand`，缺实现时某些动词路径会跳过激活。
- `Execute` 返回失败 HRESULT 时 explorer 不弹错误框，只在事件日志或调试器里留下激活失败，容易误判为「没触发」。
- `DelegateExecute` 为空串与值不存在是两种状态：空串走回落分支，值不存在则纯命令行执行。
- CLSID 已注册但 `LocalServer32` 指向不存在的路径时返回 `0x80070002`；与完全未注册的 `0x80040154` 要分开报。

### 两种落地：进程外与进程内

| 维度 | LocalServer32（进程外） | InprocServer32（进程内） |
| --- | --- | --- |
| 加载者 | COM SCM，父进程通常是 `svchost.exe` | `explorer.exe` 自身 |
| 命令行特征 | 带 `-Embedding`，无目标文件参数 | 无新进程，只有模块加载 |
| 失败返回 | `0x80080005` CO_E_SERVER_EXEC_FAILURE | `0x8007007E` 模块找不到、`0x80070005` 拒绝访问 |
| 主要证据 | 4688/4686 命令行与父进程 | Sysmon 7 ImageLoad 落在 explorer 上的非微软 DLL |
| 稳定性 | explorer 重启不影响 | explorer 重启即丢驻留，需重新触发 |

- 进程内落地受 explorer 的 DLL 加载策略约束：签名、路径信誉与 AppContainer 隔离都会影响加载结果；路径带空格时必须用引号包裹注册值。
- 进程外落地更容易被看见：`svchost.exe` 派生的未知 EXE、`-Embedding` 参数、以及与任何用户操作都不对应的启动时间。
- 第三种形态：`LocalServer32` 配合 `AppID` 下的 `DllSurrogate` 注册，宿主变成 `dllhost.exe`，父进程不是 svchost，命令行里也没有可识别的 EXE 名。
- 进程内注册还可能经 `TreatAs` 或 `InprocHandler32` 转发到另一个 CLSID，实际加载的 DLL 与命令键里写的 GUID 并不一致，按 GUID 搜模块会落空。
- 用户级 COM 注册在提升令牌下的可见性取决于激活方（shell32、COM SCM、AppContainer），必须在目标上下文里触发才作数。
- 同一 CLSID 若在 `Wow6432Node` 下另有一份注册，32 位宿主与 64 位宿主会解析到不同服务器，表现成「同一台机器两种结果」。
- AppID 下还有 `RunAs`、`AuthenticationLevel` 等值会影响激活成败；排错时以 Procmon 里真实的 `RegOpenKey` 路径为准，不要靠猜 hive。

### 触发面：哪些操作真的会读动词

- 双击/回车打开文件、`start file.ext`（cmd 内建走 ShellExecute）、`explorer.exe file.ext`、拖放到任务栏或开始菜单、`rundll32 shell32.dll,ShellExec_RunDLL <file>`。
- `CreateProcess("file.ext")` 不走关联，直接失败 `ERROR_BAD_EXE_FORMAT (193)`。用错验证方法会得出「劫持没生效」的错误结论。
- explorer 会缓存 verb。写键后需要 `SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL)` 或重启 explorer；`assoc`/`ftype` 命令写入会广播变更，直接写注册表不会。
- Windows 11 的 XAML 上下文菜单与旧 shell verb 双轨并存：右键菜单里可能看不到异常项，但双击仍走旧动词。取证时不要只查右键菜单。
- 服务器核心版没有 explorer 交互链，动词劫持通常只影响 `start` 与计划任务里的 ShellExecute 调用。
- 从服务或计划任务触发时没有交互桌面，`ShellExecuteEx` 会因 station/desktop 不匹配返回 0x80070005 或静默不执行。
- `explorer.exe /select,<file>` 只选中不执行，不能当触发验证；`explorer.exe <file>` 才走关联。
- `SEE_MASK_INVOKEIDLIST` 会让 shell 走 `IContextMenu` 而不是动词表，测试脚本带了这个 flag 就会得出相反结论。
- 「打开方式」对话框走 `OpenWithProgids` 与 `Applications`，不一定经过 `shell\open`。
- 预览窗格走 `ShellEx` 下的处理器 CLSID，不读取动词，别把预览日志当触发证据。
- 显式指定 `lpVerb`（如 `edit`、`print`）时走对应 `shell\<verb>` 子树，与双击默认动词无关。
- 文件无关联时 shell 弹「打开方式」，该路径不经过 `shell\open`；脚本断言应看 `SE_ERR_NOASSOC (31)`。

### 时效性：当前版本窗口与失效分层

| 档位 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | HKCU 覆写 ProgID 或扩展名动词，DelegateExecute + CLSID 的进程外/进程内落地 | Windows 10 20H1 至 Windows 11 25H2 均按合并视图解析 |
| 条件可用 | 空 DelegateExecute 回落执行；InprocServer32 注入 explorer；UCPD 未覆盖的扩展名 | 依赖 shell32 版本与宿主提权路径，2024–2026 各累积更新行为有差异 |
| 窗口收窄 | 直接改写 `FileExts\UserChoice`；http/https 关联改写 | 2023 年底起 UCPD 介入，2024–2025 的公开分析显示拦截面随更新扩大 |
| 已失效 | 无哈希直改 UserChoice（Windows 8 起）；普通用户改 HKLM 关联（需管理员） | Windows 8 / Vista 之后的 UAC 与哈希校验 |
| 仅历史题 | 只写 `HKEY_CLASSES_ROOT\.ext\shell\open\command` 就生效的 XP/2003 形态 | 无哈希、无 UCPD、无合并视图保护的年代 |

- 版本判断的可操作口径：先看 `UsrClass.dat` 是否存在对应键，再看 `UCPD` 服务/驱动是否在运行，最后用一次 `start` 复现确认回落分支是否还存在。三步都不成立时，按「以实测为准」记录，不要套用旧结论。
- 25H2 没有改变合并视图的解析语义，变的是保护面（UCPD、关联相关策略、EDR 对 UsrClass.dat 的监控），不能把「新版本一定不支持」当结论。
- 2025 年起部分预览通道对用户级 COM 激活叠加策略限制，企业环境常见 WDAC/AppLocker 先于 shell 拦截。
- 2024 年后的公开样本显示 UCPD 对 `http`/`https` 关联的拦截面大于普通扩展名；题面给浏览器关联时优先按「窗口收窄」处理。

### 残留与取证：UsrClass.dat、Sysmon 13 与时间线

- HKCU 的 `Software\Classes` 全部落在 `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`。注册表事务日志 `UsrClass.dat.LOG1`/`.LOG2` 未合并时，被删掉的旧值仍可从日志里恢复出来，这是 CTF 里最常见的翻盘点。
- 键的 LastWrite 时间与值写入时间不同：`reg add` 会刷新键的 LastWrite，删除子键也一样。用 Registry Explorer 或 python-registry 读 key 的 LastWrite，而不是看文件系统时间。
- Sysmon 12/13/14 分别对应键创建删除、值写入、键值重命名；安全日志 4688 需要开命令行审核才有 `CommandLine`；`Microsoft-Windows-Shell-Core/Operational` 记录 shell 激活过程，但默认未开启详细级别。
- 执行痕迹：Prefetch 的 `APP-<hash>.pf`、Amcache 的 `Root\InventoryApplicationFile`、以及 `MuiCache` 里的首次运行记录，可以和注册表写入时间对齐成一条时间线。
- 清理不等于消失：删键本身会产生新的 Sysmon 13；`.LOG` 未合并时旧值可恢复；`OpenWithProgids`、`Applications\<exe>` 等旁路键经常被漏删。
- `UsrClass.dat` 的 hive 头（`regf`）里 `Sequence1` 与 `Sequence2` 不相等，说明存在未重放日志，必须先重放 `.LOG1` 再解析，否则读到的是旧快照。
- `$MFT` 里 `UsrClass.dat` 的 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 时间戳可能被复制工具改写，优先信 hive 内部键的 LastWrite。
- 镜像里若同时有 `NTUSER.DAT`，`Software\Classes` 的写入可能被重定向到 `UsrClass.dat`，两个 hive 都要查，不能只解析其中一个。
- `Prefetch` 与 `Amcache` 能补上进程外落地 EXE 的首次执行时间，但进程内 DLL 没有 Prefetch，缺证不等于没执行。
- `UserAssist` 只记录 explorer 内的执行，`start` 与脚本触发不会留下条目，不能用它否定触发行为。
- `UsrClass.dat` 被删除的记录可能留在 `$UsnJrnl:$J`，可从 USN 记录里恢复被删键的路径线索。
- `Shell-Core/Operational` 默认未开启，企业镜像可能被策略打开；先确认通道 enabled，再判断「没有日志」。
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Applets\Regedit\LastKey` 能证明有人手工改过键，但不等于自动化投放。

## 攻击链与解题流程

### Step 1：只读解析目标扩展名的关联链

**目的**：确定当前 ProgID、命令键位置与 UserChoice 状态，避免盲写导致「写了但不生效」。

**命令**：

```powershell
$ext = '.pdf'
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$ext\UserChoice" `
  -ErrorAction SilentlyContinue | Select-Object ProgId, Hash
Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\$ext" -ErrorAction SilentlyContinue | Select-Object '(default)'
reg query "HKCU\Software\Classes\$ext\shell\open\command" /ve
reg query "HKCU\Software\Classes\<ProgID>\shell\open\command" /ve
assoc .pdf
reg query "HKCR\SystemFileAssociations\.pdf\shell" /s
```

**失败分支**：`Get-ItemProperty` 报 `Cannot find path` 说明没有 UserChoice，解析直接落到 ProgID，反而更好写；`reg query` 返回 `ERROR: The system was unable to find the specified registry key or value.` 说明键还没被写过，需要新建；HKLM 分支报 `拒绝访问` 说明当前不是管理员，改走 HKCU；`assoc` 输出 `<==>` 前为空说明扩展名根本没有关联。

### Step 2：在 HKCU 建立动词覆写

**目的**：让 shell 解析到攻击者可控的命令键，同时不触碰 UserChoice 哈希。

**命令**：

```powershell
$progid = 'txtfile'
$key = "HKCU:\Software\Classes\$progid\shell\open\command"
reg export "HKCU\Software\Classes\$progid" .\backup.reg /y 2>$null
New-Item -Force $key | Out-Null
Set-ItemProperty $key -Name '(default)' -Value '"C:\Users\Public\app.exe" "%1"'
Set-ItemProperty $key -Name 'DelegateExecute' -Value '{11111111-2222-3333-4444-555555555555}'
Get-ItemProperty $key | Format-List
```

**失败分支**：`Set-ItemProperty : Requested registry access is not allowed` 多半是 UCPD 或 ACL 拦截，换一个未被保护的扩展名或改覆写非保护 ProgID；写成功但 `assoc .txt` 仍显示旧关联，说明 UserChoice 覆盖了扩展名层，需要改覆写 UserChoice 指向的 ProgID 键；`New-Item` 报 `已存在` 但 `Get-ItemProperty` 读不到默认值，说明写到了 32 位重定向视图，换 `Registry::HKEY_CURRENT_USER` 全路径。

### Step 3：注册 DelegateExecute 的 COM 服务器

**目的**：让 CLSID 可激活，并按需选择进程外或进程内两条路。

**命令**：

```powershell
$clsid = '{11111111-2222-3333-4444-555555555555}'
$ls = "HKCU:\Software\Classes\CLSID\$clsid\LocalServer32"
New-Item -Force $ls | Out-Null
Set-ItemProperty $ls -Name '(default)' -Value '"C:\Users\Public\app.exe"'
# 进程内落地：
# New-Item -Force "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32" | Out-Null
# Set-ItemProperty "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32" -Name '(default)' -Value 'C:\Users\Public\hook.dll'
# Set-ItemProperty "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32" -Name 'ThreadingModel' -Value 'Apartment'
Test-Path "HKCU:\Software\Classes\CLSID\$clsid\LocalServer32"
```

**失败分支**：激活返回 `0x80040154`（REGDB_E_CLASSNOTREG）说明 CLSID 没写到被查询的 hive，或 GUID 花括号/大小写写法不一致；返回 `0x80080005` 说明 LocalServer32 路径错、EXE 秒退或没处理 `-Embedding`；普通用户态能激活、提权上下文失败，说明每用户 CLSID 在提升令牌下可能被跳过，此时应改用 HKLM 注册（需管理员）或改走空 DelegateExecute 回落。

### Step 4：触发并验证激活路径

**目的**：区分「shell 直接起进程」与「COM 激活后执行」，两条路的证据完全不同。

**命令**：

```powershell
Start-Process "$env:USERPROFILE\Desktop\sample.txt"
(Get-Item "$env:USERPROFILE\Desktop\sample.txt").Length
Get-CimInstance Win32_Process -Filter "Name='app.exe'" |
  Select-Object ProcessId, ParentProcessId, CommandLine
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 30 |
  Where-Object { $_.Id -in 1, 7, 13 } |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message -split "`n" | Select-Object -First 4}}
```

**失败分支**：`Start-Process` 抛 `No application is associated with the specified file for this operation.`（Win32 1155）说明关联未命中，回到 Step 1 检查 ProgID 与 UserChoice；进程起来但父进程是 explorer 且命令行没有 `-Embedding`，说明走的是直接执行分支，DelegateExecute 没被识别（值类型不是 REG_SZ 或键位置不对）；Sysmon 无任何事件，说明服务未安装或 manifest 未启用 1/7/13。

### Step 5：清点残留并与日志对账

**目的**：取证题要能回答「写了哪几处、什么时候写的、日志里留下什么」，而不是只证明「能执行」。

**命令**：

```powershell
reg export "HKCU\Software\Classes\txtfile" .\verb.reg /y
Get-Item "$env:LOCALAPPDATA\Microsoft\Windows\UsrClass.dat" | Select-Object LastWriteTime, Length
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Windows\UsrClass.dat.LOG*" -ErrorAction SilentlyContinue |
  Select-Object Name, LastWriteTime
reg query "HKCU\Software\Classes" /s /f "DelegateExecute" 2>$null
reg query "HKCU\Software\Classes\Applications" /s /f "app.exe" 2>$null
reg delete "HKCU\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}" /f
```

**失败分支**：`reg export` 报 `ERROR: The system was unable to find the specified registry key or value.` 说明 ProgID 拼错或已被清理；`UsrClass.dat` 报占用说明 explorer 正在运行，需 `reg save` 导出或直接分析关机镜像；删除 CLSID 后 `assoc` 仍指向旧值，说明还有 `Applications\<exe>` 或 `OpenWithProgids` 在起效，必须全量搜。

## 常见变体与绕过

1. **ProgID 覆写**：改 `HKCU\Software\Classes\txtfile\shell\open\command`，不动扩展名键与 UserChoice。检测差异：`assoc .txt` 仍显示 `txtfile`，只有命令路径变了，按键值而非按 ProgID 归属找异常。
2. **扩展名直写**：直接在 `HKCU\Software\Classes\.pdf\shell\open\command` 建命令键，绕过 ProgID 一层。检测差异：键路径少了 ProgID 段，`OpenWithProgids` 可能完全没有对应值。
3. **DelegateExecute + LocalServer32**：命令键带 CLSID，EXE 以 `-Embedding` 被 COM 拉起。检测差异：父进程是 `svchost.exe` 而非 explorer，命令行带 `-Embedding`，与用户双击动作之间有明显时间差。
4. **DelegateExecute + InprocServer32**：DLL 注册为用户级进程内服务器，由 explorer 加载。检测差异：没有新进程，只有 Sysmon 7 的 ImageLoad 落在 explorer.exe 上，且 DLL 位于用户目录。
5. **空 DelegateExecute + 自动提权宿主**：命令键的 `DelegateExecute` 为空串，借 `fodhelper.exe`/`computerdefaults.exe` 的高完整性上下文回落执行。检测差异：4688 里宿主命令行无参数，紧接着派生目标进程，且宿主的父进程是 `svchost.exe`。
6. **`Applications\<exe>\shell\open\command`**：针对某个具体 EXE 的「用此程序打开」行为覆写。检测差异：键路径在 `Applications` 下，只影响通过该 EXE 打开的文件，`assoc` 完全看不出来。
7. **`SystemFileAssociations\<ext>\shell\...`**：不换默认程序，只给某类文件追加右键动词。检测差异：需要右键触发，双击不受影响；`shell` 下出现非系统动词名（如 `Open`、`Edit` 之外的词）。
8. **`*\shell` / `Directory\shell` / `Drive\shell`**：给所有文件、目录或驱动器加动词。检测差异：影响面极大但对双击无影响，右键菜单里多一项，注册表写入落在 `Classes\*\shell`。
9. **URL Protocol 处理器**：在 `HKCU\Software\Classes\<scheme>` 写 `URL Protocol` 空值加 `shell\open\command`，接管自定义协议。检测差异：触发源是网页或文档里的链接，进程树里出现浏览器派生未知 EXE。
10. **OpenWithProgids / OpenWithList 干扰**：在 `FileExts\<ext>\OpenWithProgids` 塞入恶意 ProgID，让「打开方式」列表出现诱饵项。检测差异：没有改默认值，只污染候选项，`UserChoice` 的 Hash 仍然有效。
11. **MSIX 声明的文件类型关联**：包清单里声明 `windows.fileTypeAssociation`，部署后由 AppX 注册面写入 HKCU。检测差异：`HKCU\Software\Classes` 下出现 `AppX` 相关重定向，应用来自包部署而非裸 EXE。
12. **机器级 HKLM 覆写**：改 `HKLM\Software\Classes` 下的同名键，需管理员或镜像预置，对所有用户生效。检测差异：时间线落在 SYSTEM/Software hive 而非 UsrClass.dat，UCPD 的用户级拦截对它不适用，排查要换 hive。
13. **`Applications\<exe>\SupportedTypes` 配套诱饵**：先在 `Applications\<exe>` 下声明 `SupportedTypes`，让该 EXE 出现在「打开方式」，再用其 `shell\open\command` 接管。检测差异：`OpenWithList` 出现陌生 EXE，`SupportedTypes` 与命令键同处一棵键树，属于「合法功能被滥用」而非裸改默认值。

## 工具与脚本模板

1. `reg.exe`：`query /ve` 看默认值、`export` 留证、`save` 导出 hive 片段做离线比对；删除动作也会留下 13 类事件。
2. PowerShell 注册表 provider：`HKCU:\Software\Classes` 与 `Registry::HKEY_CLASSES_ROOT` 两条路径解析规则不同，混用会读错视图。
3. Sysinternals Autoruns：Logon 与 Explorer 页能列出部分关联与 COM 注册，适合做第一轮清点；参数以 GUI/`--help` 为准。
4. Sysinternals Process Monitor：过滤 `RegOpenKey` 与 `Process Start`，可以直接看到 shell 依次查了哪些键。
5. Sysmon：1（进程创建）、7（镜像加载）、12/13/14（注册表）是这条链的核心证据源，manifest 需显式开启。
6. NirSoft ShellExView / ShellMenuView：只读枚举 shell 扩展与静态动词，适合快速比对基线。
7. Registry Explorer / python-registry：离线读 `UsrClass.dat` 与 NTUSER.DAT，能看键的 LastWrite 与未合并日志。
8. `assoc` / `ftype`：只读查看当前关联与命令模板，写入会广播变更，读不会。
9. `Get-WinEvent`：拉 Sysmon、Shell-Core、Security 三条时间线做对齐。
10. `sigcheck`：校验 LocalServer32 指向的 EXE 签名与编译时间，快速区分系统组件与投放物。
11. `Get-Process -Module` / `handle.exe`：确认 DLL 是否已进入 explorer 的模块列表。
12. `reg save`：导出单个 hive 分支，配合离线解析器做「写入前/写入后」对比。
13. `reg load`：把离线镜像的 hive 挂到 `HKLM\TempHive` 下用 `reg query` 只读比对，避免直接啃二进制格式；操作完 `reg unload` 释放句柄。

```powershell
# enum-delegateexecute.ps1 —— 只读：枚举 HKCU 下的 shell 动词与 DelegateExecute 目标
$hits = Get-ChildItem 'HKCU:\Software\Classes' -ErrorAction SilentlyContinue | ForEach-Object {
  $root = $_
  Get-ChildItem -Path $root.PSPath -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -eq 'command' } | ForEach-Object {
      $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
      if ($null -ne $p.DelegateExecute) {
        $clsid = [string]$p.DelegateExecute
        [pscustomobject]@{
          VerbKey        = ($_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_CURRENT_USER', 'HKCU')
          Command        = [string]$p.'(default)'
          DelegateExecute = $clsid
          ClsidState     = if ([string]::IsNullOrWhiteSpace($clsid)) { 'empty' }
                           elseif (Test-Path "HKCU:\Software\Classes\CLSID\$clsid") { 'registered' }
                           else { 'missing' }
        }
      }
    }
}
$hits | Sort-Object VerbKey | Format-Table -AutoSize -Wrap
"共 {0} 处 DelegateExecute 动词" -f @($hits).Count
```

- 脚本只读不写，输出四项：动词键路径、命令默认值、CLSID、CLSID 是否已注册。`empty` 状态直接对应空串回落的历史用法。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 双击仍弹「选择应用」 | UserChoice 指向 AppX 或未命中被改的 ProgID | `reg query ...\FileExts\.ext\UserChoice`，比对 `ProgId` 与 `Hash` |
| 触发后无进程，返回 0x80040154 | CLSID 未注册在查询的 hive，或 GUID 写法不一致 | `reg query HKCU\Software\Classes\CLSID\{guid}` 与 Procmon 的 RegOpenKey 对照 |
| 进程起来秒退，0x80080005 | LocalServer32 未处理 `-Embedding`、路径含空格未加引号 | Procmon 看 CreateProcess 命令行，检查 EXE 是否立即退出 |
| 普通用户能触发，提权宿主不行 | 提升令牌下每用户 CLSID 激活可能被跳过 | 同一 CLSID 在 HKLM 注册后重测，对比两种令牌的结果 |
| 改完立即测试毫无变化 | explorer 关联缓存未刷新 | 调 `SHChangeNotify(SHCNE_ASSOCCHANGED)` 或重启 explorer 后重测 |
| 用 `CreateProcess` 测试失败 193 | 该 API 不走 shell 关联解析 | 改用 `start` / `Start-Process` / 双击复现 |
| 清理后仍能触发 | `OpenWithProgids`、`Applications\<exe>` 等旁路键残留 | `reg query HKCU\Software\Classes /s /f "app.exe"` 全量搜 |
| Sysmon 有 13 没有 1 | 只写了键没触发，或 manifest 未启用进程创建 | 检查 Sysmon 配置与触发动作，补一次 `start` |
| UsrClass.dat 时间对不上键的写入 | 写入落在未合并的 `.LOG1` 中 | 解析 `UsrClass.dat.LOG1`，或读 key 的 LastWrite |
| `reg query` 查不到刚写的值 | 进程是 32 位，落在 `Wow6432Node` 重定向视图 | 用 `reg query ... /reg:64` 与 `/reg:32` 各查一次 |
| 触发后父进程是 `dllhost.exe` | CLSID 注册了 `DllSurrogate`，不是普通 LocalServer32 | 查 `HKCR\AppID\{appid}` 下的 `DllSurrogate` 与 `RunAs` |

## 进阶方向

- 逆向 shell32 的委托执行分支：确认空串回落、CLSID 激活失败回退与参数展开的确切顺序，得到可复现的版本矩阵。
- 把 InprocServer32 落地与 explorer 的 DLL 加载策略结合，评估签名、路径信誉与 AppContainer 对加载成功率的影响。
- 研究 UCPD 的拦截面：注册表回调、驱动回调与云配置的交互，划出「哪些扩展名仍可直写」的边界。
- 用 ETW（Shell-Core、COM 运行时）重建一次完整激活时间线，对比 Sysmon 13 的盲区。
- 把动词劫持与 AppExecutionAlias、`WindowsApps` 重解析点组合，测试双重解析下的优先级。
- 在离线镜像上做「键 LastWrite + `.LOG` 恢复 + Prefetch」三线对齐，形成可复用的取证模板。
- 对比 `InprocServer32`、`LocalServer32`、`DllSurrogate` 三种注册形态在 EDR 遥测里的可见度：进程、映像加载、COM 激活事件各自缺哪一段。
- 把 UserChoice 哈希算法与 UCPD 拦截点做成实验矩阵，标出各版本仍可直写的扩展名集合，作为「以实测为准」的落地依据。

## 参考来源

- [Program IDs（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/shell/fa-progids)（访问于 2026-12-14）
- [IExecuteCommand（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nn-shobjidl_core-iexecutecommand)（访问于 2026-12-14）
- [Context Menu Handlers（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/shell/context-menu-handlers)（访问于 2026-12-14）
- [T1546.015 Component Object Model Hijacking（MITRE ATT&CK）](https://attack.mitre.org/techniques/T1546/015/)（访问于 2026-12-14）
- [UACME（hfiref0x）](https://github.com/hfiref0x/UACME)（访问于 2026-12-14）
- [Autoruns for Windows（Sysinternals）](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)（访问于 2026-12-14）
- [Sysmon（Sysinternals）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
- [UCPD.sys 再调查（FreeBuf，2025）](https://www.freebuf.com/articles/system/448708.html)（访问于 2026-12-14）
