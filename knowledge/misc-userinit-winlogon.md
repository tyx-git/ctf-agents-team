---
title: "CTF Misc - Userinit 与 Winlogon 登录链"
categories: ["misc"]
topics: ["Winlogon", "Userinit", "Notify 包", "登录链", "持久化", "Wow6432Node"]
signals:
  - 'Winlogon 键的 Userinit 值出现逗号分隔的第二个路径'
  - 'Shell 值不是 explorer.exe，或 explorer.exe 后面跟了额外参数'
  - 'Winlogon\Notify 下出现新的子键，内含 DllName 且路径不在 System32'
  - 'Sysmon 7 中 winlogon.exe 自身加载了非微软签名的 DLL'
  - 'explorer.exe 的父进程不是 userinit.exe，或 userinit.exe 长时间不退出'
  - 'Wow6432Node 下的同名 Winlogon 键被改写，而 64 位键保持默认值'
  - '4657 注册表审计记录 Winlogon 键写入，主体是普通用户 SID'
  - 'HKCU 的 Winlogon\Shell 被设置成本地路径，而 HKLM 仍是 explorer.exe'
load_when: "加载本文的条件：题目给出注册表 SOFTWARE hive 的 Winlogon 键、登录期进程树或 4624/4657 事件，需要判断登录链是否被改写、改写点属于 Userinit/Shell/Notify 哪一类；或需要区分 Winlogon 链与计划任务、Run 键、GPO 登录脚本的分工时。"
---

# CTF Misc - Userinit 与 Winlogon 登录链

> **适用版本**：Windows 7 SP1–Windows 11 25H2 / Server 2008 R2–2025；`Userinit`/`Shell` 两个值全版本有效，`Notify` 包与 `Wow6432Node` 副本的加载门槛随版本变化，以目标版本实测为准。
> **最后更新**：2026-12-14
> **覆盖**：winlogon→userinit→shell 的顺序语义、三个可写面的差异、Notify 包结构与事件掩码、32 位副本与按用户副本、三线检测与回滚。
> **参考**：MITRE ATT&CK T1547.004、登录链取证社区笔记、Sysinternals 与注册表取证工具文档。
> **边界**：与 `knowledge/misc-windows-com-hijacking.md` 的分工：它讲 COM/CLSID 劫持与 `DelegateExecute` 一类激活路径；本文讲登录阶段由 winlogon 直接读取的注册表值（Userinit/Shell/Notify），两者的触发者与证据面不同。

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

1. **Userinit 多出第二项**：默认值是 `C:\Windows\system32\userinit.exe,`（注意末尾逗号），追加后形如 `C:\Windows\system32\userinit.exe,C:\Users\Public\a.exe`；系统不校验第二项，追加即执行。
2. **Shell 非默认**：`Shell` 值不是 `explorer.exe`；更隐蔽的是 `explorer.exe,<payload>`——界面看起来正常，但登录时多起一个进程。
3. **Notify 子键**：`Winlogon\Notify\<任意名>` 下出现 `DllName`，且 DLL 路径落在 `Users`、`ProgramData`、`Temp` 等非系统目录。
4. **winlogon 加载非微软 DLL**：Sysmon 7 的 `Image` 是 `C:\Windows\System32\winlogon.exe`，`ImageLoaded` 是第三方 DLL——这是 Notify 包最直接的证据（DLL 进的是 winlogon 进程，不是 explorer）。
5. **父子关系异常**：`explorer.exe` 的 `ParentProcessId` 指向的不是 `userinit.exe`；或 `userinit.exe` 存活时间远超正常的一两秒。
6. **登录事件之后**：Security 4624（LogonType 2 交互 / 11 缓存交互）之后 30 秒内出现 Sysmon 1 的非常规进程，命令行与登录脚本无关。
7. **32 位副本**：`HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon` 被改写而 64 位键干净；32 位宿主（如部分安装器）读的是这一份。
8. **按用户副本**：`HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` 被设成本地路径，而 `HKLM` 仍是 `explorer.exe`；这种改写只影响当前用户。
9. **注册表审计**：为该键设置 SACL 后，4657 会记录 `ObjectName`、`NewValue`、`ProcessName`；没有 4657 只能说明"没设审计"，不能说明"没改"。
10. **自动化痕迹**：键 mtime 与某次 `reg add`/PowerShell 会话时间吻合，而同时间段 `explorer.exe` 的启动参数里出现了 `-Embedding` 之外的异常项。

## 核心知识点

### 登录链的固定顺序：winlogon → userinit → shell

交互式登录的正常顺序（每一步都可作为判据）：

1. `winlogon.exe` 在会话 1（早期系统为会话 0 控制台）启动，加载凭据提供程序与登录 UI。
2. 凭据通过后，winlogon 为新用户创建进程 `userinit.exe`。
3. `userinit.exe` 运行登录脚本（组策略/本地脚本），再按 `Shell` 值启动外壳（默认 `explorer.exe`）。
4. 外壳启动完成后 `userinit.exe` 退出，`explorer.exe` 成为孤儿进程（父 PID 仍记录为 userinit）。

因此"`userinit.exe` 常驻不退出"与"`explorer.exe` 的父进程不是 userinit"都是强信号；反过来说，`explorer.exe` 父进程显示为 `userinit.exe` 并不代表没被动过手脚——被追加的第二项同样由 userinit 拉起。

### 三个可写面：Userinit / Shell / Notify 的语义差异

| 面 | 值/键 | 执行者 | 上下文 | 主要痕迹 |
| --- | --- | --- | --- | --- |
| Userinit | `Winlogon\Userinit`（REG_SZ，逗号分隔） | `userinit.exe` 依次启动列表项 | 新登录用户的完整令牌 | Sysmon 1 中 userinit 的子进程 |
| Shell | `Winlogon\Shell`（REG_SZ） | `userinit.exe` 启动 | 同上 | explorer 的替代进程、桌面缺失 |
| Notify | `Winlogon\Notify\<name>` 子键 | `winlogon.exe` 自身加载 DLL | SYSTEM 令牌 | Sysmon 7 中 winlogon 的 ImageLoad |
| 32 位副本 | `Wow6432Node\...\Winlogon` | 32 位宿主读取 | 取决于宿主 | 键 mtime、两份值不一致 |
| 按用户副本 | `HKCU\...\Winlogon\Shell` | userinit 读取 | 当前用户 | 只影响单用户的启动项 |

三个面的关键差异在**执行身份**：`Userinit`/`Shell` 跑在用户上下文，`Notify` 跑在 `winlogon.exe` 的 SYSTEM 上下文。CTF 题常问"哪一处能在不提升权限的情况下拿到 SYSTEM"——答案是 Notify（但需要写 HKLM 的权限，等于已经是管理员）。

### Notify 包结构与事件掩码

`Winlogon\Notify\<包名>` 的典型值：

```
DllName      REG_SZ      DLL 完整路径（有的版本支持 REG_EXPAND_SZ）
Asynchronous REG_DWORD   1 表示异步调用
Impersonate  REG_DWORD   1 表示以登录用户身份回调
Logon        REG_DWORD   登录事件掩码
Logoff       REG_DWORD   注销事件掩码
Startup      REG_DWORD   启动事件掩码
Shutdown     REG_DWORD   关机事件掩码
Lock         REG_DWORD   锁定事件掩码
Unlock       REG_DWORD   解锁事件掩码
Assert       REG_DWORD   断言事件掩码
```

- 掩码值为 0 通常表示"不关心该事件"；不同来源对位含义的记载不一致，**以目标版本实测为准**，不要背具体位值。
- `DllName` 的解析发生在 winlogon 进程内，因此 DLL 必须与 winlogon 位数一致（64 位系统上 winlogon 是 64 位），32 位 DLL 会加载失败。
- 自 Vista 起微软逐步收紧该面（签名与路径校验的实现随版本变化），2024–2026 的环境里能否落地取决于签名与 CI 策略，不能照抄 2010 年代的结论。

### Wow6432Node 与按用户副本

- `HKLM\SOFTWARE` 受 WOW64 重定向：32 位进程读 `Wow6432Node` 下的副本，64 位进程读主键。因此同一逻辑位置存在**两份可独立改写的键**，只查一份会漏。
- `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` 是按用户副本，登录时由 userinit 优先读取（具体优先级随版本有差异）；它不需要管理员权限，是用户级持久化的常见落点。
- 排查顺序建议：HKLM 主键 → HKLM `Wow6432Node` → HKCU 主键 → HKCU `Wow6432Node`，四份都看。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| `Userinit` 追加项 | 仍然成立 | Windows 10/11（含 24H2/25H2）与 Server 2016–2025 都按逗号列表依次启动 |
| `Shell` 替换 | 仍然成立 | 值仍被 userinit 读取；但桌面缺失/替代外壳极易被用户与 EDR 同时发现 |
| `Notify` 包 | 条件可用 | 需要 HKLM 写权限，且受签名/CI 与 EDR 规则约束；2024–2026 年未签名 DLL 基本不可用 |
| `Wow6432Node` 副本 | 仍然成立 | 32 位宿主仍读该副本；只改一份即可造成"某些进程异常、其它正常" |
| 按用户 `Shell` | 仍立成立 | 无需管理员，但只影响当前用户会话，且 `HKCU` 改动易被 4657 抓到 |
| `GinaDLL` | 已失效 | Vista 起移除 GINA 机制，相关题面属 2003 时代历史题 |
| "登录链改动不可见" | 已失效 | 2023 年后 Sysmon 1/7 + 4624 时间线足以还原大部分改动 |

判断口径：先确认值是否被改（四份键都读），再确认执行身份（用户 vs SYSTEM），最后确认该版本是否还接受该面（Notify 尤其要看签名与 CI）。

### 检测面：父子进程、4657、winlogon 的映像加载

- **Sysmon 1**：`winlogon.exe` 的子进程应只有 `userinit.exe`（以及少数系统组件）；`userinit.exe` 的子进程应是登录脚本与外壳。
- **Sysmon 7**：`Image` 为 `winlogon.exe` 且 `ImageLoaded` 非微软签名，是 Notify 包的直接证据；`Signed=false` 时优先级最高。
- **Security 4624/4634/4647**：4624 的 `LogonType` 2/11、`LogonProcess` 与 `AuthenticationPackage` 组合可确认"这是一次交互式登录"，把后续进程钉在时间线上。
- **4657**：需预先给 Winlogon 键设 SACL 才记录；`ProcessName` 字段能指出是 `reg.exe`、`powershell.exe` 还是安装器。
- **Autoruns**：`Logon` 与 `Winlogon` 分类会列出 Userinit/Shell/Notify 条目，适合快速盘点但不是全量证据。

## 攻击链与解题流程

### Step 1：读取四个位置的 Winlogon 键

**目的**：一次性拿到主键、32 位副本、按用户副本与 `Notify` 子树，避免只查一份得出错误结论。

**命令**：

```powershell
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
)
foreach ($p in $paths) {
  if (Test-Path $p) {
    "-- $p"
    Get-ItemProperty $p | Select-Object Userinit, Shell, AppSetup, GinaDLL | Format-List
    Get-ChildItem "$p\Notify" -ErrorAction SilentlyContinue |
      ForEach-Object { $_.PSChildName; (Get-ItemProperty $_.PSPath).DllName }
  }
}
```

**失败分支**：

- `HKCU` 键不存在：多数用户默认没有该键，属正常；不要把它当成"被清理过"。
- `Notify` 子树为空：Windows 10/11 默认可能没有 Notify 子键；空不等于干净，仍需看其它面。
- 读键报 `UnauthorizedAccess`：`Notify` 子键可能被设了拒绝 ACL；用 `Get-Acl` 看，再决定是否离线挂载 hive。

### Step 2：用进程树确认登录链是否完整

**目的**：把注册表改动落到"登录时真的执行了"这一层，区分"写了但没生效"与"写了且生效"。

**命令**：

```powershell
Get-CimInstance Win32_Process -Filter "Name='explorer.exe' OR Name='userinit.exe'" |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate
```

```powershell
# 只读：登录期的父子链（Sysmon 1）
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddHours(-6)} |
  ForEach-Object {
    [xml]$x = $_.ToXml()
    [pscustomobject]@{
      Time   = $_.TimeCreated
      Image  = ($x.Event.EventData.Data | Where-Object Name -eq 'Image').'#text'
      Parent = ($x.Event.EventData.Data | Where-Object Name -eq 'ParentImage').'#text'
      PID    = ($x.Event.EventData.Data | Where-Object Name -eq 'ProcessId').'#text'
    }
  } | Sort-Object Time
```

**失败分支**：

- `explorer.exe` 父进程已被回收（父 PID 变成 0 或 4）：正常现象，userinit 退出后会这样；改用时间戳与 4624 对齐。
- 无 Sysmon：用 4688（需开启"审核进程创建"）或 Prefetch 时间戳替代，精度下降但仍可定位。
- `userinit.exe` 根本没出现：可能不是交互式登录（服务/远程），此时 Winlogon 面根本不会触发。

### Step 3：定位 Notify 包并验证加载位

**目的**：确认 DLL 进的是 `winlogon.exe` 还是别的进程，避免把它误判为 Userinit/Shell 的载荷。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=7} -MaxEvents 2000 |
  ForEach-Object { [xml]$_.ToXml() } |
  ForEach-Object {
    [pscustomobject]@{
      Time   = $_.Event.System.TimeCreated.SystemTime
      Image  = ($_.Event.EventData.Data | Where-Object Name -eq 'Image').'#text'
      Loaded = ($_.Event.EventData.Data | Where-Object Name -eq 'ImageLoaded').'#text'
      Signed = ($_.Event.EventData.Data | Where-Object Name -eq 'Signed').'#text'
    }
  } | Where-Object { $_.Image -like '*winlogon.exe' } | Format-Table -AutoSize
```

**失败分支**：

- 无 7 号事件：配置裁剪了 ImageLoad；改用 Process Explorer 的 `Lower Pane → DLLs` 直接看 winlogon 的模块列表。
- 有加载但 `Signed=true`：可能是被替换的合法 DLL 或代理转发 DLL，需比对哈希与签名主体。
- 加载失败：位数不匹配（32 位 DLL 进 64 位 winlogon）返回 `0xC000007B`；DLL 依赖缺失返回 `0xC0000135`。

### Step 4：核对执行身份与时间线

**目的**：把"哪个面被执行、以什么身份执行"钉死，这是判题与写报告的核心结论。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 20 |
  Select-Object TimeCreated, @{n='LogonType';e={($_.Message -split "`n" | Select-String '登录类型|Logon Type').Line}}
```

```powershell
# 只读：把 4624 与用户进程创建按时间对齐（粗粒度，够判题）
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5 |
  Select-Object TimeCreated, RecordId
```

**失败分支**：

- 4624 被审核策略关掉：改用 `Microsoft-Windows-Winlogon/Operational` 的 7001/7002（每用户登录/注销通知）与 Sysmon 1 时间对齐。
- 时间线全在同一秒：登录期事件密集，需用 `RecordId` 单调性排序，而不是只按 `TimeCreated`。
- 找不到 SYSTEM 上下文的加载：检查是否改的是 `HKCU` 副本（只影响用户会话）而非 `Notify`。

### Step 5：取证对账与回滚

**目的**：先固化证据再动键，避免回滚动作破坏时间线。

**命令**：

```powershell
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Get-Item $k | Select-Object Name, LastWriteTime
reg export "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "$env:TEMP\winlogon-backup.reg" /y
Get-Acl $k | Select-Object -ExpandProperty Access | Format-Table IdentityReference, RegistryRights
```

```text
回滚顺序：导出键 → 截图/记录 mtime 与 ACL → 恢复默认值
（Userinit=C:\Windows\system32\userinit.exe,  Shell=explorer.exe）
→ 删除 Notify 子树 → 注销并重新登录验证 → 复查 7 号事件不再出现。
```

**失败分支**：

- `reg export` 报拒绝访问：键 ACL 被改；先用 `Takeown`/`icacls`（需管理员）恢复权限，再导出。
- 恢复后桌面仍异常：`Shell` 被改的会话已经建立，需注销重登；仅 `explorer.exe` 重启不会重跑 userinit。
- 删了 Notify 子键但 DLL 仍在 winlogon 里：模块已加载，必须重启（winlogon 不重启就无法卸载）。

## 常见变体与绕过

### 变体 1：Userinit 追加第二项

在默认值后追加 `,C:\path\a.exe`。差异：`userinit.exe` 仍是父进程，进程树看起来"正常"，命中点变成"userinit 有第二个子进程"。

### 变体 2：Shell 追加参数

`Shell=explorer.exe,C:\path\a.exe`。差异：桌面正常、用户无感；检测点是 explorer 命令行里的多余项。

### 变体 3：替换 Shell

`Shell=C:\path\shell.exe`。差异：没有 explorer，桌面/任务栏直接缺失，极易被发现，通常只用于 kiosk 或短时任务。

### 变体 4：Notify 包加载到 winlogon

写 `Notify\<name>\DllName`，DLL 在 winlogon（SYSTEM）里执行。差异：执行身份最高，但 DLL 必须 64 位且通常需要签名，2024 年后门槛最高。

### 变体 5：只改 32 位副本

改 `Wow6432Node` 下的 `Userinit`。差异：64 位登录流程不受影响，只有 32 位宿主读取时生效——适合"定向影响某个 32 位应用"的题面。

### 变体 6：按用户 Shell

写 `HKCU\...\Winlogon\Shell`。差异：无需管理员，只影响该用户；检测点是 HKCU 键的存在本身（默认不存在）。

### 变体 7：代理 DLL + 合法签名

`DllName` 指向已签名 DLL 的副本（或 side-load 其依赖），把逻辑藏在转发之后。差异：签名检查通过，命中点变成"签名者与路径不匹配"。

### 变体 8：事件掩码挑单一动作

只在 `Lock`/`Unlock` 掩码上注册，让 DLL 在锁屏解锁时动作。差异：登录期没有痕迹，检测窗口被推到日常操作。

### 变体 9：与登录脚本叠加

GPO 登录脚本负责落地文件，Winlogon 值负责执行；两条链互补，检测需要同时看 `gpscript`/`userinit` 的子进程与键值。

### 变体 10：恢复默认值做"清洁"

把值改回默认但保留 `Notify` 子键（或反之），制造"只改了一处"的假象。差异：多面交叉核对才能发现残留。

## 工具与脚本模板

1. **Sysinternals Autoruns**：`Logon`、`Winlogon` 分类列出 Userinit/Shell/Notify；参数以 `autorunsc /?` 为准。
2. **Sysinternals Process Explorer / System Informer**：看 explorer 的父进程、winlogon 的模块列表。
3. **Sysinternals Process Monitor**：过滤 `Path contains Winlogon` 的 `RegQueryValue`，看登录期读了哪些值。
4. **Registry Explorer / RECmd**：离线读 SOFTWARE hive，看键 mtime、`Wow6432Node` 副本与未分配单元。
5. **RegRipper**：`winlogon` 插件一次输出 Userinit/Shell/Notify 与异常判定。
6. **Sysmon**：事件 1（进程创建）、7（winlogon 的 ImageLoad）、11（文件创建）。
7. **`wevtutil` / `Get-WinEvent`**：4624/4634/4647、4657、`Microsoft-Windows-Winlogon/Operational` 7001/7002。
8. **`reg.exe`**：`reg query`、`reg export`、`reg compare`（对比两份键的差异）。
9. **`Get-Acl` / `icacls`**：确认 Winlogon 键 ACL 是否被放宽。
10. **`Get-AuthenticodeSignature` / `sigcheck`**：判定 Notify DLL 的签名主体与时间戳。
11. **Volatility 3**：内存镜像里 `windows.pslist`/`pstree` 还原登录期进程树，`dlllist` 看 winlogon 模块。
12. **x64dbg / WinDbg**：在 `DllMain` 下断，确认调用来自 winlogon 的通知分发而非显式 `LoadLibrary`。
13. **只读核查脚本**（PowerShell，只读）：

```powershell
# 只读：四份 Winlogon 键 + Notify 子树 + 签名状态，输出为表格
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
)
foreach ($p in $paths) {
  if (-not (Test-Path $p)) { continue }
  $v = Get-ItemProperty $p
  [pscustomobject]@{ Key=$p; Userinit=$v.Userinit; Shell=$v.Shell; Mtime=(Get-Item $p).LastWriteTime }
  Get-ChildItem "$p\Notify" -ErrorAction SilentlyContinue | ForEach-Object {
    $dll = (Get-ItemProperty $_.PSPath).DllName
    $sig = if ($dll -and (Test-Path $dll)) { (Get-AuthenticodeSignature $dll).Status } else { 'missing' }
    [pscustomobject]@{ Key=$_.PSChildName; Userinit=''; Shell="DllName=$dll"; Mtime=$sig }
  }
} | Format-Table -AutoSize
```

> 脚本只读注册表与签名元数据；不写键、不加载 DLL、不重启 winlogon。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 只查 HKLM 主键 | 漏掉 32 位副本的改写 | `HKLM\SOFTWARE` 受 WOW64 重定向 | 同时查 `Wow6432Node` 并 `reg compare` |
| 把末尾逗号当异常 | 误报默认配置 | 默认值本身带结尾逗号 | 与默认串逐字比对 |
| 认为 Notify 一定可用 | 写了子键但 DLL 没加载 | 版本收紧 + 位数/签名门槛 | 看 Sysmon 7 中 winlogon 的加载 |
| 把 winlogon 的 ImageLoad 当 explorer | 结论错位 | Notify 在 winlogon 进程内 | 核对 `Image` 字段是 winlogon.exe |
| 用 explorer 父进程判定 | 大量误报 | userinit 退出后父 PID 会被回收 | 用 4624 时间 + Sysmon 1 组合 |
| 认为 HKCU 改动影响全机 | 换用户后现象消失 | 按用户副本只影响当前用户 | 换账户复测 |
| 无 4657 就判定"没改" | 结论与键 mtime 矛盾 | 键未设 SACL 时不记录 | 以 mtime + Amcache + 事件时间兜底 |
| 回滚只改值不重启 | DLL 仍在 winlogon 里 | 已加载模块无法卸载 | 重启后复查 7 号事件 |
| 用 GinaDLL 讲现代系统 | 找不到键、无法复现 | Vista 起移除 GINA | 归入历史题，改看 Notify/Userinit |

## 进阶方向

- **登录链时间量化**：在同一台机器上采集 50 次登录的 `4624 → userinit → explorer` 间隔分布，给出"30 秒窗口"的经验依据。
- **Notify 掩码实测**：逐位设置 `Lock/Unlock/Logon` 掩码，观察 DLL 在哪些动作后被调用，补上"位含义以实测为准"的空白。
- **HKCU 与 HKLM 优先级**：构造两份冲突的 `Shell`，验证目标版本 userinit 的读取顺序，形成可复用的判据。
- **与登录脚本的边界**：对比 GPO 登录脚本（`gpscript.exe`）与 Userinit 追加项的执行顺序与父进程差异。
- **CTF 出题**：给一份 SOFTWARE hive + 一次登录的 Sysmon 1/7，要求选手指出"哪一处能在 SYSTEM 执行、哪一处只有用户权限"。

## 参考来源

1. [ATT&CK T1547.004 Winlogon Helper DLL](https://attack.mitre.org/techniques/T1547/004)（访问于 2026-12-14）
2. [Winlogon Persistence — Infiltr8 Red Book](https://red.infiltr8.io/windows/persistence/winlogon)（访问于 2026-12-14）
3. [Persistence – Winlogon Helper DLL — PentestLab](https://pentestlab.blog/2020/01/14/persistence-winlogon-helper-dll)（访问于 2026-12-14）
4. [Winlogon Shell 与 Userinit 取证 — registryparser.com](https://registryparser.com/en/blog/winlogon-plugin)（访问于 2026-12-14）
5. [Winlogon Helper DLL 技术说明 — reverseengineering.app](https://reverseengineering.app/en/techniques/winlogon-helper-dll)（访问于 2026-12-14）
6. [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)（访问于 2026-12-14）
7. [Sysinternals Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)（访问于 2026-12-14）
8. [RegRipper3.0 — Winlogon 插件](https://github.com/keydet89/RegRipper3.0)（访问于 2026-12-14）
