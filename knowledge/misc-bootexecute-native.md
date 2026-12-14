---
title: "CTF Misc - BootExecute 原生应用加载"
categories: ["misc"]
topics: ["BootExecute", "原生应用", "Session Manager", "smss.exe", "启动链", "持久化"]
signals:
  - 'BootExecute 值中出现 autocheck autochk * 之外的额外行或路径'
  - 'BootExecute 被改成 REG_SZ，或值里出现 %SystemRoot% 以外的绝对路径'
  - '出现名为 autocheck 或 autochk 的可执行文件但签名/路径与系统文件不符'
  - 'System32 下存在 PE Subsystem=1(NATIVE) 且导入表只有 ntdll 的可执行文件'
  - 'Session Manager 键的 mtime 异常，或 BootExecute 指向的文件已从镜像中删除'
  - 'smss.exe 在启动早期创建了非系统映像子进程，且该进程无 Win32 事件痕迹'
  - 'ControlSet001 与 CurrentControlSet 下的 BootExecute 内容不一致'
  - '注册表出现未文档化的 BootExecuteNoPnpSync 值并被非空填充'
load_when: "加载本文的条件：题目给出 SYSTEM hive 的 Session Manager 键、启动期进程列表或一个 Subsystem=NATIVE 的 PE，需要判断 BootExecute 是否被改写、原生应用为何绕过常规 EDR 与 Sysmon、以及它与驱动/服务/登录链持久化的分工差异。"
---

# CTF Misc - BootExecute 原生应用加载

> **适用版本**：Windows 7 SP1–Windows 11 25H2 / Server 2008 R2–2025；`BootExecute` 语义全版本一致，`BootExecuteNoPnpSync` 等附加值的出现与行为随版本变化，以目标版本实测为准。
> **最后更新**：2026-12-14
> **覆盖**：启动早期 smss 阶段的时间轴、原生 PE 的判定方法、值类型与解析细节、遥测空窗的成因、五步解题流程与回滚。
> **参考**：PE 格式规范、启动链社区研究、离线 hive 与内存取证工具文档。
> **边界**：与 `knowledge/misc-windows-driver-signing.md` 的分工：它讲内核驱动的签名强制、测试签名与加载器策略；本文讲由 Session Manager 直接启动的**用户态原生 exe**，不涉及 `.sys` 加载路径，也不讨论 Secure Boot 信任根（那部分见 `knowledge/misc-secureboot-firmware-trust.md`）。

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

1. **值内容偏离默认**：默认是单行 `autocheck autochk *`；出现第二行、出现 `C:\Users\...`、`%TEMP%`、`ProgramData` 等路径即为异常。
2. **被改类型**：`BootExecute` 本应是 `REG_MULTI_SZ`；如果有人用 `reg add /t REG_SZ` 写入，值类型会变，Session Manager 读取行为随之改变——可以直接作为"人工改写"的判据。
3. **同名伪装**：`autocheck`/`autochk` 出现在非 `System32` 目录，或 `System32` 下的同名文件签名主体不是微软、版本资源缺失。
4. **原生 PE 特征**：PE 头的 `Subsystem` 字段为 `1`（NATIVE），可选头里没有 GUI/CUI 子系统的常规特征，导入表通常只有 `ntdll.dll` 一项。
5. **进程证据缺失但确有行为**：启动后出现了某个副作用（服务被创建、文件被写入），而 Sysmon/4688 里找不到对应进程——时间点上应该怀疑 smss 阶段。
6. **两份控制集不一致**：`ControlSet001` 与 `CurrentControlSet` 下的 `BootExecute` 内容不同，说明有人只改了一份（或改了但没生效）。
7. **未文档化附加值**：`BootExecuteNoPnpSync` 出现在同一键下且非空；正常安装很少主动写它。
8. **离线 hive 的孤儿值**：BootExecute 指向的文件在镜像里已不存在，但值仍保留——常见于"用完删除载荷、忘了清键"。
9. **键 mtime 异常**：`Session Manager` 键的 LastWriteTime 明显晚于系统安装时间，且与某次 `reg.exe`、安装器或 PowerShell 会话吻合。
10. **smss 的可疑子进程**：内存镜像 `pstree` 里 `smss.exe` 的子进程不是 `smss.exe`（新会话）或正常引导组件，而是一个陌生映像。

## 核心知识点

### 启动阶段的时间轴：smss 之前与之后

正常启动的粗粒度顺序：

1. 固件 → Windows 引导管理器 → `winload` → 内核初始化。
2. 内核加载 boot 类驱动后，创建第一个用户态进程 `smss.exe`（Session Manager）。
3. `smss` 初始化会话、创建分页文件、加载已知 DLL 列表，然后读取 `Session Manager\BootExecute` 并逐个启动其中的程序。
4. 之后 `smss` 启动 `csrss.exe` 与 `wininit.exe`/`winlogon.exe`，服务控制管理器与用户态安全产品才陆续就位。

关键结论：BootExecute 里的程序运行在 **Session 0、Win32 子系统就绪之前**，此时 Sysmon 服务尚未启动、多数 EDR 的用户态代理也未加载。这解释了为什么"进程存在但没有任何 1/7 号事件"。

### 原生 PE 的判定：Subsystem、入口点与导入表

BootExecute 项必须是**原生（native）映像**，普通 Win32 控制台程序不会被正确启动。判定三件套：

- **Subsystem = 1**：`IMAGE_OPTIONAL_HEADER.Subsystem` 的 `IMAGE_SUBSYSTEM_NATIVE`；这是最硬的一条，用 `dumpbin /headers`、`pefile` 或十六进制都能看。
- **入口点形态**：原生映像的入口是 `NtProcessStartup` 风格的函数，没有 CRT 初始化、不接收 `argc/argv`；参数需从 PEB 的 `ProcessParameters` 里自己取。
- **导入表**：通常只导入 `ntdll.dll`（`NtCreateFile`、`NtQueryValueKey`、`RtlCreateProcessParametersEx` 等），不导入 `kernel32`/`user32`。若导入表里有 `kernel32.dll`，它就不是合格的原生映像，需要重新链接。

自检方法：把候选文件丢进任意 PE 查看器看 `Subsystem` 与 `Imports`；两项同时满足才值得继续分析。

### BootExecute 值的类型与解析细节

- 类型必须是 `REG_MULTI_SZ`：以 `\0` 分隔多个字符串、以双 `\0` 结尾。写成 `REG_SZ` 时读取方拿到的块结构与预期不符，常见结果是"值看起来对，但启动时什么都没跑"。
- **每一行是一个完整命令行**，可带参数，例如 `autocheck autochk *` 就是"程序名 + 两个参数"。不是"每行一个裸路径"。
- 解析发生在 `smss.exe` 内，路径按系统路径规则解析；不存在的工作目录继承、没有 shell 展开，`%SystemRoot%` 这类变量能否展开取决于写入方式（写 `REG_EXPAND_SZ` 才谈得上展开）。
- 项按顺序逐个启动，且启动是**同步等待**语义：前一项不返回，后一项不会开始。这一条既可用于构造"卡死启动"的题面，也是判断"为什么我的 payload 没跑"的第一嫌疑。
- 该键在 `HKLM\SYSTEM` 下，**不受 WOW64 重定向**，不存在 `Wow6432Node` 副本；与之相对，`HKLM\SOFTWARE` 下的持久化点要额外查 32 位副本。

### 谁在执行：失败行为与可见性

- 执行者固定是 `smss.exe`，不再经过 `services.exe`、`winlogon.exe`，因此 4688 的"父进程"链在常规遥测里是断的。
- 失败（映像不存在、Subsystem 不对、入口崩溃）通常表现为启动被拉长、黑屏或蓝屏，具体错误码与版本相关；**以版本窗口为准**，不要背固定错误码。
- 原生 exe 不是内核驱动，因此驱动签名强制（针对 `.sys`）不直接作用于它；2024 年后部分平台引入更严格的 CI 策略，能否加载要按目标环境实测。
- 唯一较粗的痕迹是启动日志：开启 bootlog 后系统写 `C:\Windows\ntbtlog.txt`，但它记录的是 boot 期**驱动**加载，原生应用是否留痕以实测为准，不能当唯一判据。

### 与相邻持久化点的分工

| 位置 | 执行者 | 阶段 | 身份 | 主要证据 |
| --- | --- | --- | --- | --- |
| BootExecute | `smss.exe` | Win32 之前 | SYSTEM | 键值、原生 PE、ntbtlog（弱） |
| 服务（`Services\`） | `services.exe` | Win32 之后 | SYSTEM/LocalService | 7045、4697、服务键 |
| Winlogon（Userinit/Notify） | `winlogon.exe`/`userinit.exe` | 登录时 | SYSTEM/用户 | Sysmon 1/7、4624 |
| Run 键 | `explorer.exe` | 登录后 | 用户 | Sysmon 1、注册表审计 |
| 驱动 | 内核 | 更早 | 内核 | 驱动加载事件、签名 |

选择哪一层，取决于"要绕开哪一类遥测"：绕 Sysmon 选 BootExecute，绕用户态 EDR 选驱动，只需用户权限就只能选 Run 键。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| 追加额外 BootExecute 行 | 仍然成立 | 2023–2026 的 Windows 10/11（含 24H2/25H2）与 Server 2016–2025 仍按行启动 |
| 替换 `autocheck autochk *` | 仍然成立 | 值仍被读取，但命名/签名不一致极易被离线审计发现 |
| 未文档化 `BootExecuteNoPnpSync` | 条件可用 | 2026 年社区研究在 26100 构建上确认其存在，语义未文档化，行为以实测为准 |
| 无签名原生 exe | 条件可用 | 不受 `.sys` 签名强制直接约束，但 2024 年后受 CI/EDR 策略影响，需按环境验证 |
| "启动期完全无痕" | 已失效 | 2023 年后内核遥测、内存取证与离线 hive 审计足以还原该键改动 |
| 依赖 ntbtlog.txt 佐证 | 已弱化 | 该文件可被清空，且对非驱动项覆盖不完整；2025 年后不宜单独采信 |

判断口径：先看值（类型 + 行内容），再看文件（Subsystem + 签名 + 路径），最后看时间线（键 mtime 与启动日志）。

## 攻击链与解题流程

### Step 1：离线定位 BootExecute 键

**目的**：在不启动样本的前提下拿到值、类型与 mtime，这是整条链的唯一硬证据。

**命令**：

```powershell
# 只读：直接读本机键（类型与行）
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$v = Get-ItemProperty $k
$v.PSObject.Properties |
  Where-Object { $_.Name -like 'BootExecute*' } |
  Select-Object Name, Value, @{n='Type';e={ (Get-Item $k).GetValueKind($_.Name) }}
```

```powershell
# 只读：离线挂载 SYSTEM hive 后按同样方式读取（先 reg load 到临时键）
reg load HKLM\CTF_SYS "$env:TEMP\SYSTEM"
(Get-Item 'HKLM:\CTF_SYS\ControlSet001\Control\Session Manager').GetValueKind('BootExecute')
(Get-ItemProperty 'HKLM:\CTF_SYS\ControlSet001\Control\Session Manager').BootExecute
reg unload HKLM\CTF_SYS
```

**失败分支**：

- `GetValueKind` 报错：值不存在，或键路径里 `CurrentControlSet` 在离线 hive 中不可解析——离线镜像要改用 `ControlSet00N` 具体编号。
- `reg load` 报拒绝访问：先确认当前进程有管理员权限；仍失败则改用 Registry Explorer 直接打开 hive 文件（不需要挂载）。
- 值存在但为空：`REG_MULTI_SZ` 空值也算"存在"，说明被清过；结合键 mtime 判断是清理还是从未设置。

### Step 2：确认两份控制集与相邻值

**目的**：排除"只改了一份"的假象，并检查未文档化的附加值。

**命令**：

```powershell
# 只读：枚举所有 ControlSet 下的 BootExecute 与同键值名
Get-ChildItem 'HKLM:\SYSTEM' |
  Where-Object PSChildName -like 'ControlSet*' |
  ForEach-Object {
    $p = Join-Path $_.PSPath 'Control\Session Manager'
    if (Test-Path $p) {
      $item = Get-Item $p
      [pscustomobject]@{
        Set    = $_.PSChildName
        Mtime  = $item.LastWriteTime
        Values = ($item.GetValueNames() -join ',')
      }
    }
  } | Format-Table -AutoSize
```

**失败分支**：

- 只有 `ControlSet001`：正常，`CurrentControlSet` 是符号链接视图，离线场景下不存在。
- `GetValueNames()` 里出现大量值：不要只盯 BootExecute，逐个看 `PendingFileRenameOperations`、`BootExecuteNoPnpSync`、`SetupExecute` 一类同键值。
- 读 `CurrentControlSet` 报路径不存在：它对 `HKLM\SYSTEM` 是运行时映射，离线解析要走 `Select` 当前控制集编号。

### Step 3：判定目标文件是不是原生 PE

**目的**：把"值被改"升级为"改的东西真能在该阶段跑"，避免把普通 exe 误当载荷。

**命令**：

```powershell
# 只读：用 pefile 看 Subsystem 与导入表（需要 python + pefile）
python -c "import pefile,sys; p=pefile.PE(sys.argv[1]); print('Subsystem', p.OPTIONAL_HEADER.Subsystem); print('Imports', [e.dll.decode() for e in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])])" .\suspect.exe
```

```powershell
# 只读：签名与版本资源
Get-AuthenticodeSignature .\suspect.exe | Select-Object Status, SignerCertificate
(Get-Item .\suspect.exe).VersionInfo | Select-Object CompanyName, FileDescription, OriginalFilename
```

**失败分支**：

- `Subsystem` 是 `2`（GUI）或 `3`（CUI）：不是原生映像，放在 BootExecute 里不会被正确启动；先怀疑"值写了但没跑通"。
- 导入表含 `kernel32.dll`：同上，属于 Win32 程序，需重新链接或另找载荷。
- 签名 `Status=NotSigned` 且 `Subsystem=1`：这是最值得继续追的组合，进入 Step 4 核对时间线。
- `pefile` 未安装：改用 `dumpbin /headers`（VS 工具链）或十六进制读 `0x5C` 偏移处的 Subsystem 字段。

### Step 4：用启动日志与内存镜像补时间线

**目的**：把静态结论落到"这次启动真的执行了"，并解释遥测缺失的原因。

**命令**：

```powershell
# 只读：bootlog 是否开启、日志是否存在
bcdedit /enum "{current}" | Select-String -Pattern 'bootlog|identifier|description'
Get-Item C:\Windows\ntbtlog.txt -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
```

```text
内存镜像（Volatility 3，离线）：
  windows.pslist / windows.pstree   → 找 smss.exe 的陌生子进程
  windows.cmdline                   → 该进程命令行与 BootExecute 行是否逐字吻合
  windows.registry.printkey --key "ControlSet001\Control\Session Manager" → 运行时值
```

**失败分支**：

- `ntbtlog.txt` 不存在：bootlog 未开启（默认关闭），这是常态；不要据此判定"没有启动期活动"。
- 内存镜像里没有 smss 子进程：原生进程可能已退出（短命载荷），改为看文件落地时间与服务创建事件。
- `windows.registry.printkey` 拿不到值：hive 未完整驻留或被换出，改用离线 hive 结果作为主证据，内存只作旁证。

### Step 5：固化证据并回滚

**目的**：先导出再改键，保证报告里的"原始状态"可复核。

**命令**：

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
Get-Item $k | Select-Object Name, LastWriteTime
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" "$env:TEMP\sm-backup.reg" /y
Get-Content "$env:TEMP\sm-backup.reg" | Select-String 'BootExecute' -Context 0,3
```

```text
回滚：导出键 → 记录原始值类型与行 → 恢复为单行 autocheck autochk *（REG_MULTI_SZ）
→ 删除残留的 BootExecuteNoPnpSync（若原本不存在）→ 删除载荷文件
→ 冷启动一次，确认没有黑屏/卡死 → 复查键 mtime 与值类型。
```

**失败分支**：

- 恢复后仍异常：检查 `PendingFileRenameOperations` 是否也被写入，以及是否有配套服务项。
- `reg export` 报拒绝访问：键 ACL 被改，先看 `Get-Acl`；没有管理员权限时只能离线处理 hive。
- 冷启动失败：值类型写错（写成了 `REG_SZ`）会导致解析异常；用 `Set-ItemProperty -Type MultiString` 重写。

## 常见变体与绕过

### 变体 1：追加第二行

保留 `autocheck autochk *` 不动，另起一行指向载荷。差异：启动流程表面正常，命中点是"多出来的那一行"。

### 变体 2：替换 autocheck 项

把第一行改成自定义路径，让原生的自动检查不再运行。差异：磁盘检查缺失，长期看有异常（脏卷不修），短期无感。

### 变体 3：同名伪装

把载荷命名为 `autocheck.exe` 或 `autochk.exe` 放到 `System32`（甚至覆盖原文件）。差异：值看起来是默认的，命中点变成"签名主体/版本资源/文件哈希不对"。

### 变体 4：未文档化附加值

写 `BootExecuteNoPnpSync` 而不是 `BootExecute`。差异：常规排查只读 `BootExecute` 会漏；该值语义未文档化，2026 年研究给出的是"存在且被读取"的观察，**行为以实测为准**。

### 变体 5：只改一份控制集

只写 `ControlSet001`，不写 `CurrentControlSet`（或反之）。差异：可能"这次启动没跑、下次跑了"，取决于当前控制集编号；离线审计时要两份都看。

### 变体 6：命令行参数化

同一行里带参数，把真正逻辑放在参数分支上。差异：文件本身可复用，行为随参数变化；命中点是"值里的参数与文件默认行为不匹配"。

### 变体 7：最小原生 stub + 外置载荷

原生 exe 只做"读文件/解密/映射"三件事，真正的 PE 由它手动映射。差异：静态看主文件极小、导入表仅 ntdll；需要内存取证或看落地文件才能还原。

### 变体 8：与驱动互补

驱动负责保活与恢复注册表值，BootExecute 负责延迟执行。差异：删掉 BootExecute 值后会被驱动写回；需要先处置驱动。

### 变体 9：条件触发

原生程序先读某个注册表值、卷标或文件存在性，条件不满足就直接返回。差异：分析机上不触发、目标机上触发；复现需要还原环境条件。

### 变体 10：用完即删

执行后删除载荷文件并把值改回默认，只留键 mtime 与启动日志。差异：静态只剩"值看起来正常 + mtime 异常"；必须靠时间线而非值内容定案。

## 工具与脚本模板

1. **Registry Explorer / RECmd**：离线打开 SYSTEM hive，看值类型、行内容与键 mtime，不依赖挂载。
2. **RegRipper**：`boot` 一类插件可批量输出 `Session Manager` 下的启动相关值。
3. **Autoruns**：`Boot Execute` 分类直接列出该键条目，适合快速盘点（不是全量证据）。
4. **pefile**：读 `Subsystem`、导入表、节表，判定是否原生映像。
5. **dumpbin / CFF Explorer**：PE 头可视化核对，适合写报告时截图。
6. **`reg.exe`**：`reg query`、`reg export`、`reg add /t REG_MULTI_SZ`（回滚时用）。
7. **`bcdedit`**：`/set bootlog Yes`、`/enum` 查看 bootlog 状态。
8. **Volatility 3**：`windows.pstree`、`windows.cmdline`、`windows.registry.printkey` 还原启动期状态。
9. **Sysinternals Process Monitor**：在可复现环境里抓 `smss.exe` 的注册表读取（启动早期可能抓不到，属正常）。
10. **Get-AuthenticodeSignature / sigcheck**：签名主体与时间戳核对。
11. **`wevtutil`**：导出安全/系统日志，确认 `smss` 阶段没有对应进程创建事件（反证遥测空窗）。
12. **`Get-WinEvent`**：核对 7045/4697 等服务创建事件的时间，判断是否在 BootExecute 之后就位。
13. **只读核查脚本**（PowerShell，只读）：

```powershell
# 只读：汇总所有控制集的 BootExecute 家族值 + 目标文件 PE 特征 + 签名状态
$sets = Get-ChildItem 'HKLM:\SYSTEM' | Where-Object PSChildName -like 'ControlSet*'
foreach ($s in $sets) {
  $p = Join-Path $s.PSPath 'Control\Session Manager'
  if (-not (Test-Path $p)) { continue }
  $item = Get-Item $p
  foreach ($n in ($item.GetValueNames() | Where-Object { $_ -like 'BootExecute*' })) {
    [pscustomobject]@{
      Set   = $s.PSChildName
      Name  = $n
      Kind  = $item.GetValueKind($n)
      Mtime = $item.LastWriteTime
      Lines = ($item.GetValue($n) -join ' | ')
    }
  }
} | Format-List

# 对第一行里的可执行文件做 PE/签名粗判（只读，不执行）
$cand = 'C:\Windows\System32\autochk.exe'
if (Test-Path $cand) {
  (Get-AuthenticodeSignature $cand) | Select-Object Status, @{n='Signer';e={$_.SignerCertificate.Subject}}
  (Get-Item $cand).VersionInfo | Select-Object CompanyName, FileVersion
}
```

> 脚本只读键值与文件元数据；不写键、不启动原生程序、不改 bootlog。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把普通 exe 当载荷 | 值改了但"没跑" | 非 `Subsystem=1` 的映像不会被正确启动 | 读 PE 头 Subsystem 字段 |
| 忽略值类型 | 值内容看着对，行为为空 | 写成了 `REG_SZ` 而非 `REG_MULTI_SZ` | `GetValueKind` 对比 |
| 只查 `CurrentControlSet` | 离线 hive 读不到 | 它是运行时映射，离线只有 `ControlSet00N` | 枚举所有 ControlSet |
| 找 `Wow6432Node` 副本 | 找不到、白费时间 | `HKLM\SYSTEM` 不受 WOW64 重定向 | 直接在 SYSTEM 下查 |
| 用 Sysmon 找启动期进程 | 完全无记录 | Sysmon 服务在 smss 之后启动 | 改看内存镜像与文件落地 |
| 把 ntbtlog 缺失当"没执行" | 结论与文件痕迹矛盾 | bootlog 默认关闭，且主要记驱动 | `bcdedit /enum` 确认 bootlog 状态 |
| 认为签名强制一定拦 | 无签名原生 exe 也跑起来了 | 签名强制面向 `.sys` 驱动 | 按目标环境的 CI 策略实测 |
| 只看 `BootExecute` 一个值 | 漏掉未文档化附加值 | `BootExecuteNoPnpSync` 等价可写面 | 枚举同键全部值名 |
| 删值不删文件 | 再次排查时误判"仍有风险" | 值已清但载荷残留 | 按值里路径回收文件并核对哈希 |

## 进阶方向

- **原生开发的工程细节**：用最小导入表构造 stub（仅 `ntdll`），对比不同 Windows 版本下 `RtlCreateProcessParametersEx` 的可用性差异，形成可复用的编译模板（只在授权环境）。
- **BootExecute 列表的完整语义**：2026 年社区研究给出的五类启动列表与 `BootExecuteNoPnpSync` 观察值，可复现验证"哪些值在哪些构建上真的被读"。
- **遥测空窗的量化**：统计从 `smss` 启动到 Sysmon 服务就绪的时间窗，给出"这段时间内哪些行为一定没有事件"的可引用数字。
- **与驱动的组合检测**：若驱动负责写回键值，单次排查会误判"已清除"；需要连续两次冷启动对比。
- **CTF 出题**：给一份 SYSTEM hive + 一个原生 PE + 一段被截断的启动日志，要求选手判断"值是否被改、载荷是否真的执行、证据链缺哪一环"。

## 参考来源

1. [PE Format — Subsystem 与可选头字段](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)（访问于 2026-12-14）
2. [ATT&CK T1542 Pre-OS Boot](https://attack.mitre.org/techniques/T1542/)（访问于 2026-12-14）
3. [bcdedit 命令参考（bootlog）](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit)（访问于 2026-12-14）
4. [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)（访问于 2026-12-14）
5. [rad9800/BootExecuteEDR](https://github.com/rad9800/BootExecuteEDR)（访问于 2026-12-14）
6. [wesmar/BootBypass](https://github.com/wesmar/BootBypass)（访问于 2026-12-14）
7. [Volatility 3 文档](https://volatility3.readthedocs.io/)（访问于 2026-12-14）
8. [RegRipper3.0](https://github.com/keydet89/RegRipper3.0)（访问于 2026-12-14）
