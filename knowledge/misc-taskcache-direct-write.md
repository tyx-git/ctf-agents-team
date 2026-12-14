---
title: "CTF Misc - TaskCache 直写计划任务"
categories: ["misc"]
topics: ["TaskCache", "计划任务", "注册表直写", "Tarrask", "取证对账"]
signals: ["TaskCache Tree 下有任务 GUID 但 System32 下没有对应 XML 文件", "schtasks 与 Get-ScheduledTask 对同一任务名的可见性不一致", "Tree 子键缺少 SD 值导致任务在计划任务控制台消失", "Tasks 下的 Hash 与磁盘 XML 内容对不上", "Tasks 条目存在于重启前的注册表快照中、重启后消失", "TaskScheduler 操作日志出现 106 注册但无对应的 4698 审计", "同一任务名在 Tree 与 Tasks 中的 GUID 不一致", "$MFT 中无 Tasks 目录新建记录而注册表 Tree 有新键"]
load_when: "加载本文的条件：需要在 Windows 上判断某个计划任务是否被注册表直写伪造、解释 schtasks 与注册表可见性矛盾、或从离线 SOFTWARE hive 还原被隐藏任务时。"
---

# CTF Misc - TaskCache 直写计划任务

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2 / Server 2008 R2–2025；TaskCache 键族结构自 Vista 起稳定，`Tasks\{GUID}` 的值名在 1903 之后有小幅增补。
> **最后更新**：2026-12-14
> **覆盖**：`TaskCache\Tree` 与 `TaskCache\Tasks` 的键值语义、服务缓存与磁盘 XML 的双源模型、直写的可见窗口、五种不一致面的对账方法、事件与 `$MFT`/`$J` 时间线。
> **参考**：Microsoft Learn 的 Task Scheduler Schema 与 `schtasks` 文档、微软 Tarrask 分析（2022）、RegRipper `taskcache` 插件、MFTECmd / USN 解析工具、社区取证手册。
> **边界**：与 `knowledge/misc-registry-hive-deep.md` 的分工：它讲 hive 的二进制结构、事务日志与离线挂载，本文讲 `TaskCache` 这两个键族如何与磁盘 XML、事件日志三线对账；键被删后的残留清理见 `knowledge/forensics-registry-artifact-wipe.md`。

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

1. **注册表有、磁盘无**：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<name>` 存在，但 `C:\Windows\System32\Tasks\<name>` 不存在（含子目录）。这是「直写」的最强单点信号，因为正常注册只会由服务在写完 XML 后同步写入缓存。
2. **`SD` 值缺失**：`Tree\<name>` 下没有 `SD` 值（或 `SD` 为 0 字节）。Tarrask（2022-04 微软披露）正是删掉该值让任务从 `schtasks` 与控制台消失，但 XML 与 `Tasks\{GUID}` 都还在。
3. **两套 API 答案不同**：`schtasks /query /tn "<path>"` 与 `Get-ScheduledTask -TaskPath "<path>"` 一个能查到一个查不到，或都查不到而 `reg query` 有——三者读的是不同的层（服务内存 / 磁盘 XML / 注册表缓存）。
4. **GUID 对不上**：`Tree\<name>` 的 `Id` 值与 `Tasks\{GUID}` 的键名不一致，或同一 `Path` 在 `Tasks` 下出现两个 GUID。复制任务、手工改键、跨机器导入都会造成这种撕裂。
5. **`Hash` 与 XML 不匹配**：`Tasks\{GUID}` 的 `Hash` 是服务用于校验 XML 内容的摘要；手工编辑 XML 而没同步 `Hash`，重启后服务会拒绝加载或重写缓存。
6. **`DynamicInfo` 时间异常**：`Tasks\{GUID}` 的 `DynamicInfo` 里记录的创建时间早于 XML 的 `$STANDARD_INFORMATION` 创建时间，或「上次运行时间」在未来——直接说明该值被回填过。
7. **事件缺口**：`Microsoft-Windows-TaskScheduler/Operational` 有 106（任务已注册），但安全日志没有 4698；或两者都有而 `$MFT` 里没有对应 XML 的创建记录——直写绕过了「写文件」这一步，审计链一定断在某一环。
8. **`$MFT` 与 `$J` 的差异**：`$MFT` 里 `Tasks` 目录下没有该文件名条目，`$UsnJrnl` 里也没有 `FileCreate`，但注册表 `Tree` 的 `LastWriteTime` 是新的——注册表写入不产生文件系统记录，这是架构性的。
9. **`Boot` / `Logon` 子键的孤项**：`TaskCache\Boot`、`TaskCache\Logon` 下出现 `Tree` 里不存在的 GUID，说明有人只补了触发器缓存没补任务本体。
10. **任务名伪装**：路径形如 `\Microsoft\Windows\UpdateOrchestrator\...`、`\Microsoft\Windows\AppID\...` 的合法前缀下出现拼写近似名（`UpdateOrchestrater`、尾部空格、全角字符），配合 `Tree` 的 `Index` 值异常。

## 核心知识点

### 三处落点：注册表缓存、磁盘 XML、事件

计划任务在 Windows 上有三个独立落点，任何一处的缺失都能定位到「谁写的」：

| 落点 | 位置 | 谁写 | 缺失意味着 |
| --- | --- | --- | --- |
| 定义文件 | `C:\Windows\System32\Tasks\<相对路径>`（UTF-16 XML） | Task Scheduler 服务（`RegisterTaskDefinition`） | 任务不是通过正常注册流程创建，或 XML 被删 |
| 注册表缓存 | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache` | 同上，服务维护 | 缓存被清、被直写覆盖，或 hive 未正常卸载 |
| 事件 | `Microsoft-Windows-TaskScheduler/Operational`（106/140/141/200/129）、安全 4698/4699/4700/4701/4702 | 服务与审计子系统 | 审计未开、日志被清、或动作来自服务内存而非注册 |

关键认知：**XML 是唯一权威定义，TaskCache 是缓存**。缓存的用途是让服务与工具不必每次解析 XML，因此它天然会与权威源分叉——直写攻击就是把分叉当成持久化。

### Tree 与 Tasks 的键结构

`Tree` 是「名字 → GUID」的映射树，目录层级与任务的相对路径逐段对应：

```text
TaskCache\Tree\<task-name>            ← 根任务
  Id            REG_SZ   GUID
  Index         REG_DWORD 任务类别索引
  SD            REG_BINARY 自相对安全描述符
TaskCache\Tree\Microsoft\Windows\<name>  ← 子目录任务，逐段嵌套
```

`Tasks\{GUID}` 是任务本体的序列化，常见值（值名随版本略有增补）：

| 值 | 类型 | 语义 |
| --- | --- | --- |
| `Path` | REG_SZ | 任务相对路径，如 `\Microsoft\Windows\Foo` |
| `URI` | REG_SZ | 完整 URI（`\` + 路径），与 `Path` 冗余 |
| `Author` | REG_SZ | XML `<RegistrationInfo><Author>` 的副本 |
| `Date` | REG_SZ | 注册日期字符串 |
| `Hash` | REG_BINARY | 服务用于比对 XML 内容的摘要，篡改 XML 后不一致 |
| `Triggers` | REG_BINARY | 触发器序列化（时间/事件/登录/启动） |
| `Actions` | REG_BINARY | 动作序列化（`IExecAction`/`IComHandlerAction`/`IExecAction` 的路径与参数） |
| `DynamicInfo` | REG_BINARY | 创建时间、上次运行时间等 FILETIME 组 |
| `SecurityDescriptor` | REG_BINARY | 与 `Tree` 的 `SD` 互为副本 |

三个额外子键容易被忽略：`TaskCache\Boot`（启动触发的缓存）、`TaskCache\Logon`（登录触发的缓存）、`TaskCache\Plain`（GUID 到名字的平表，部分版本存在）。它们不含动作定义，只影响「服务启动时扫哪些任务」，因此**只补 `Boot`/`Logon` 不补 `Tasks` 的任务永远不会执行**，是典型的半成品直写。

### 服务的加载与缓存重建语义

理解直写能活多久，必须理解服务的启动顺序：

1. **服务启动**（`Schedule`，运行在 `svchost.exe -k netsvcs`）：扫描 `System32\Tasks` 整棵树，逐个解析 XML；对每个任务计算 `Hash`，写回 `TaskCache\Tree` 与 `Tasks\{GUID}`。
2. **运行期**：以内存中的任务表为准。`schtasks`、`Get-ScheduledTask`、任务计划程序 GUI 都向服务查询，因此它们看到的是**内存表**。
3. **服务停止/重启**：内存表丢弃，下一次启动重新扫描 XML 并**覆盖缓存**。只存在于注册表、没有 XML 的条目，在这一步通常被清理——是否清理、清理到什么程度随版本不同，以本机实测为准。
4. **`RegisterTaskDefinition` 路径**：COM 接口把 XML 写到磁盘、同时更新缓存，两步都在服务上下文里完成，所以三处一致。直写省略了第 1 步，等于只做了「缓存」，因此只在**服务尚未重建缓存**的窗口内有效。

由此得到直写的真实能力边界：它更适合做「**可见性操纵**」（让注册表读者看到、让服务读者看不到，或反过来），而不是跨重启的持久化。Tarrask 的用法正是前者：XML 与任务本体都在，只把 `SD` 删掉，服务照常执行，但基于 `Tree` 枚举的工具全部失明。

### 一致性对账：五种不一致面

| 不一致形态 | 观察点 | 可能成因 |
| --- | --- | --- |
| `Tree` 有、XML 无 | `reg query` vs `Get-ChildItem System32\Tasks` | 直写、XML 被删、服务缓存未重建 |
| `Tree` 有、`Tasks\{GUID}` 无 | `Tree\<name>` 的 `Id` 在 `Tasks` 下找不到 | 半成品直写、GUID 被改 |
| `SD` 缺失/异常 | `Tree\<name>` 值列表 | Tarrask 式隐藏、ACL 伪造 |
| `Hash` 与 XML 不符 | 重算摘要比对 `Hash` | XML 被手工改、跨机导入 |
| `DynamicInfo` 与文件时间矛盾 | `DynamicInfo` FILETIME vs XML 的 `$SI` | 时间戳回填、镜像克隆 |

对账的原则是**先定权威源**：以 XML 为真，注册表为缓存；若 XML 缺失，则以「注册表 + 事件」互证。永远不要只信 `schtasks /query`——它读的是服务内存，而服务内存正是直写**不**影响的那一层。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 锚点与说明 |
| --- | --- | --- |
| TaskCache 作为取证/对账证据源 | 仍然成立 | 2023–2026 各版本键族稳定；`Tree`/`Tasks` 与 XML 的三线对账仍是发现隐藏任务的主方法 |
| 删 `SD` 隐藏任务（Tarrask 式） | 条件可用 | 2022-04 披露；`schtasks` 与 GUI 失明，但 2024 年后主流 EDR 已有「`SD` 缺失」规则，且 `Get-ScheduledTask` 走服务仍能看到 |
| 直写 `Tree`+`Tasks` 制造可见任务 | 窗口收窄 | 仅在服务未重建缓存的窗口内对注册表读者可见；重启后按版本可能被清理，跨重启持久化不可靠 |
| 「`schtasks /query` 看不到就是没有」 | 已失效 | 它读服务内存，直写与 `SD` 删除都能让它失明；必须回落到注册表与 XML |
| 「写 XML 就一定有 4698」 | 已失效 | 4698 需要「其他对象访问」审计子类开启；默认策略下多数主机没有 |
| 「`TaskCache\Tasks` 里存的是明文命令行」 | 已失效 | 动作是二进制序列化，字符串搜索命中率低；需解析或从 COM/XML 取 |
| `Tasks\*.job`（XP/2003 的二进制任务） | 仅历史题 | Vista 起改为 XML；老题里 `.job` 文件仍可能残留于 `C:\Windows\Tasks` |

判断口径：先问「XML 在不在」（定权威源），再问「服务内存里有没有」（定可见性），最后问「事件与 `$MFT` 有没有」（定写入路径）。三问的答案组合决定这是正常注册、直写、还是 Tarrask 式隐藏。

### 事件与审计面

- **`Microsoft-Windows-TaskScheduler/Operational`**：106（用户注册了任务，带 SID 与任务路径）、140（任务已更新）、141（任务已删除）、100（任务已开始）、200（动作已启动）、129（已创建任务进程）、201（动作已完成）。106 是「有人写了定义」的最直接证据，但它**不区分** XML 与注册表来源。
- **安全日志**：4698（创建任务）、4699（删除）、4700（启用）、4701（禁用）、4702（更新）。需要「审核对象访问 → 其他对象访问事件」开启，默认关闭，所以「没有 4698」不能反证没有创建。
- **进程面**：`schtasks.exe /create`、`Register-ScheduledTask`、`ITaskService::RegisterTaskDefinition` 的调用者进程；服务端动作由 `svchost.exe`（`Schedule` 组）派生，`129` 事件的 `创造进程` 字段给出 `Task Engine` 的 PID。
- **文件系统**：`$MFT` 的 `Tasks` 目录条目、`$UsnJrnl` 的 `FileCreate`/`FileDelete`/`DataExtend`。直写不产生任何一条，这是「注册表写入」与「服务注册」的分水岭。

## 攻击链与解题流程

### Step 1：枚举三处并建立 GUID 映射

**目的**：把「名字 → GUID → XML → 事件」四条线拉平成一张表，后面的判断都基于这张表。

**命令**：

```powershell
# 只读：注册表侧（需要管理员读 HKLM\SOFTWARE）
$base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
$tree = Get-ChildItem "$base\Tree" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    $id = (Get-ItemProperty $_.PSPath -Name Id -ErrorAction SilentlyContinue).Id
    $sd = (Get-ItemProperty $_.PSPath -Name SD -ErrorAction SilentlyContinue).SD
    [pscustomobject]@{
        RegPath = $_.PSPath.Replace('Microsoft.PowerShell.Core\Registry::','')
        Name    = Split-Path $_.PSPath -Leaf
        Id      = $id
        HasSD   = [bool]$sd
    }
}
$tree | Where-Object { -not $_.HasSD -or -not $_.Id } | Format-Table -Auto
```

```powershell
# 只读：磁盘侧
Get-ChildItem 'C:\Windows\System32\Tasks' -Recurse -File -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, CreationTime, LastWriteTime
```

**失败分支**：

- `Get-ChildItem` 报 `拒绝访问 (5)`：`TaskCache` 的 ACL 只给 SYSTEM/Administrators，用管理员 PowerShell 或离线挂载 hive。
- `Tree` 下键名带反斜杠（如 `Microsoft\Windows\Foo` 以一个键名出现）：少数版本把整条路径塞进单个键名，解析时按 `\` 拆分再与 XML 比对。
- `Id` 为空：键是手工建的半成品，直接记为「无 GUID 的孤项」。

### Step 2：解析 `Tasks\{GUID}` 的动作与触发器

**目的**：在不依赖 XML 的前提下拿到任务实际会执行什么，这是判断「是不是后门」的唯一硬证据。

**命令**：

```powershell
# 只读：先看值清单与大小，再决定解析方式
$g = '<GUID>'
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$g" |
  Select-Object Path, URI, Author, Date |
  Format-List
(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$g").Actions.Length
```

```powershell
# 只读：优先走服务拿结构化定义（能拿到就说明服务内存里有）
$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
$folder = $svc.GetFolder('\')
$folder.GetTasks(1) | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; Path = $_.Path; State = $_.State; Xml = $_.Xml }
} | Select-Object -First 5
```

**失败分支**：

- `New-Object -ComObject Schedule.Service` 报 `0x80070005`：当前用户无 `Schedule` 服务的连接权限，改用 `Get-ScheduledTask`（同样受限）或直接解析 `Actions` 二进制。
- `Actions` 是 `System.Byte[]` 且长度 < 100：该任务只有 COM handler 动作，可执行路径在 `CLSID` 里，需查 `HKCR\CLSID\{...}\InprocServer32`。
- `GetTasks(1)` 返回空但注册表有：服务内存未加载该任务，正好印证「直写只在缓存层」。

### Step 3：定位不一致并分类

**目的**：把「不一致」归到五种形态之一，避免把正常缓存延迟当成攻击。

**命令**：

```powershell
# 只读：注册表有、磁盘无
$regNames = $tree | Where-Object { $_.RegPath -match '\\Tree\\' } | ForEach-Object { $_.Name }
$diskNames = Get-ChildItem 'C:\Windows\System32\Tasks' -Recurse -File |
  ForEach-Object { $_.FullName.Substring('C:\Windows\System32\Tasks\'.Length) }
Compare-Object $regNames $diskNames | Format-Table -Auto
```

```powershell
# 只读：GUID 双向缺失
$taskGuids = (Get-ChildItem "$base\Tasks").PSChildName
$treeGuids = $tree.Id | Where-Object { $_ }
Compare-Object $taskGuids $treeGuids
```

**失败分支**：

- `Compare-Object` 输出成对差异但任务名带路径分隔：注册表用嵌套键、磁盘用相对路径，先统一分隔符再比。
- 磁盘侧多出文件：多为「XML 在、缓存被清」，服务下次启动会补回，不算攻击。
- 注册表侧多出条目但 GUID 指向一个已删除的 XML：这是直写或 Tarrask 组合，继续 Step 4 定时间。

### Step 4：建时间线（`$MFT` / `$J` / 106 / 4698）

**目的**：判断该条目是「服务正常写入后被删 XML」还是「从未有过 XML」，两者的处置完全不同。

**命令**：

```powershell
# 只读：$MFT 里 Tasks 目录的条目（MFTECmd 输出 CSV 后筛）
# MFTECmd.exe -f C:\evidence\$MFT -o C:\evidence\out --csv mft
Import-Csv C:\evidence\out\mft.csv |
  Where-Object { $_.ParentPath -like '*\Windows\System32\Tasks*' } |
  Select-Object FileName, Created0x10, LastModified0x10, Created0x30, LastModified0x30
```

```powershell
# 只读：任务注册事件
Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -MaxEvents 2000 |
  Where-Object { $_.Id -in 106,140,141,200,129 } |
  Select-Object TimeCreated, Id, @{n='Task';e={ ($_.Properties[0]).Value }}
```

**失败分支**：

- `$MFT` 里完全没有该文件名：从未写过 XML，直写成立；注意 `$MFT` 记录被复用时旧条目会消失，需结合 `$J`。
- 106 有记录但 4698 没有：审计子类未开，不能反推「未注册」。
- 事件日志滚动覆盖：`Operational` 日志默认上限小（常见 1 MB 量级），早期记录会被覆盖，改用 `$MFT` 与 `$J` 定时间。

### Step 5：结论、清理与验证

**目的**：给出「任务来源 + 隐藏手法 + 残留」的完整结论，并验证清理是否真的生效。

**命令**：

```powershell
# 只读：导出证据副本（先备份再删）
reg export "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<name>" .\tree.reg /y
Get-Content 'C:\Windows\System32\Tasks\<name>' -ErrorAction SilentlyContinue | Out-File .\task.xml
```

```powershell
# 清理后验证：三处都应为「不存在」
Test-Path 'C:\Windows\System32\Tasks\<name>'
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<name>"
Get-ScheduledTask -TaskPath '\' -TaskName '<name>' -ErrorAction SilentlyContinue
```

**失败分支**：

- `reg export` 报「系统找不到指定的注册表项或值」(2)：键名含 `\` 被当成路径，用 `reg export` 的完整路径或 `Get-Item` 复制 hive。
- 删 XML 后重启任务复活：缓存里仍有 `Tasks\{GUID}`，需同时删 `Tree`、`Tasks`、`Boot`/`Logon` 引用，否则服务重建时可能按残留 GUID 复活。
- `Get-ScheduledTask` 仍返回该任务：服务内存未刷新，`Restart-Service Schedule` 后复查；重启服务本身会产生 7036 事件，可作为验证锚点。

## 常见变体与绕过

### 变体 1：删 `SD` 值（Tarrask）

只删 `Tree\<name>` 的 `SD`，XML 与 `Tasks\{GUID}` 原样保留。机制差异：服务照常执行，但基于 `Tree` 枚举的工具（部分 EDR、部分 GUI）失明。检测差异：`SD` 缺失是强规则，`Get-ScheduledTask` 仍能看到任务。

### 变体 2：`SD` 写成拒读的 DACL

比删除更隐蔽：`SD` 存在但安全描述符不含 Administrators 的读权限，工具读键时静默失败而不是报缺失。检测差异：`Get-Acl` 与 `sc` 类工具返回空/拒绝，需用 SYSTEM 权限或离线 hive 才能读出。

### 变体 3：只写 `Tree` 不写 `Tasks`

空壳任务：注册表读者看到名字，服务没有动作可执行。检测差异：`Tasks\{GUID}` 缺失；`schtasks /query /tn` 报「系统找不到指定的文件」(2)。

### 变体 4：补 `Boot` / `Logon` 缓存但不动 `Tasks`

让「触发器缓存」看起来有任务，实际无动作。检测差异：`Boot`/`Logon` 里的 GUID 在 `Tasks` 下找不到，是典型的半成品。

### 变体 5：用 COM 覆盖已有任务但保留 GUID

`RegisterTaskDefinition(TASK_CREATE_OR_UPDATE)` 重写同名任务的 XML，GUID 与名字不变，动作换成自己的。机制差异：三处都「一致」，只有 XML 的 `$SI` 修改时间与 140/4702 事件暴露。检测差异：与上一次 `Hash` 比对、看 `DynamicInfo` 是否被重置。

### 变体 6：伪装合法路径前缀

把任务放到 `\Microsoft\Windows\UpdateOrchestrator\`、`\Microsoft\Windows\AppID\` 等系统目录下，名字用拼写近似或尾部空格。检测差异：尾随空格在 `reg query` 输出里不可见，需按字节比较；`Tree` 的 `Index` 与同目录其他任务不一致。

### 变体 7：`<Hidden>true</Hidden>`

XML 里设置隐藏，任务计划程序 GUI 默认不显示，但 API 与注册表可见。检测差异：GUI「显示隐藏的任务」勾选后可见；`schtasks /query` 默认不列隐藏项。

### 变体 8：COM handler 动作（无文件载荷）

`<ComHandler><ClassId>{...}</ClassId></ComHandler>` 指向已注册的 COM 服务器，动作里没有可执行路径。检测差异：`Actions` 二进制的字符串搜不到命令行；需解析 CLSID 并查 `InprocServer32`/`LocalServer32`。

### 变体 9：`$MFT` 有、注册表无（反向伪装）

删掉缓存但保留 XML：服务下次启动会重建缓存，期间 `reg query` 看不到任务。检测差异：磁盘 XML 仍在，`schtasks` 可能已加载，形成「注册表缺、执行正常」的错觉。

## 工具与脚本模板

1. **`schtasks.exe`**：`/query /tn <path> /xml`、`/query /fo LIST /v`；读的是服务内存，注意它不是注册表读者。
2. **`Get-ScheduledTask` / `Get-ScheduledTaskInfo`**（ScheduledTasks 模块）：走 CIM/服务，能拿到 `Actions`、`Triggers`、`Principal` 的结构化视图。
3. **`ITaskService` COM**：`Schedule.Service` 的 `GetFolder().GetTasks()` 与 `RegisterTaskDefinition`，是唯一能同时读写三处的接口。
4. **RegRipper 3.0**：`rip.exe -r SOFTWARE -p taskcache` 直接导出 `Tree`/`Tasks` 的解析结果，离线 hive 首选。
5. **Registry Explorer（Eric Zimmerman）**：带 `TaskCache` 书签与时间戳列，可查键的 `LastWriteTime`。
6. **MFTECmd**：解析 `$MFT`/`$J`，输出 `ParentPath`、`Created0x10`、`LastModified0x30`，用于「有没有写过 XML」。
7. **USN Journal Parser**：`$UsnJrnl:$J` 的 `FileCreate`/`FileDelete`/`RenameOldName`，直写不产生任何一条。
8. **Autoruns（Sysinternals）**：Scheduled Tasks 页读注册表与磁盘两处，可对照 `schtasks` 的差异。
9. **Process Monitor**：过滤 `Schedule` 服务的 `RegSetValue` 与 `CreateFile`，观察正常注册时两处写入的先后。
10. **`reg export` / `reg query`**：离线取证时先整树导出为 `.reg`，再用文本工具做 GUID 关联。
11. **Volatility 3**：内存镜像里 `windows.registry.*` 插件取 hive，`windows.svcscan` 不覆盖任务，任务要自写插件。
12. **只读核查脚本**（PowerShell，仅枚举与比对，不写任何键）：

```powershell
# 只读：输出「注册表 Tree / Tasks / 磁盘 XML」三方差异表
$base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
$root = 'C:\Windows\System32\Tasks'

$treeRows = Get-ChildItem "$base\Tree" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Kind = 'Tree'
        Name = ($_.PSPath -replace '^.*\\TaskCache\\Tree\\', '')
        Id   = $props.Id
        SD   = [bool]$props.SD
    }
}
$taskRows = Get-ChildItem "$base\Tasks" -ErrorAction SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    [pscustomobject]@{ Kind = 'Tasks'; Name = $props.Path; Id = $_.PSChildName; SD = $null }
}
$diskRows = Get-ChildItem $root -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ Kind = 'Xml'; Name = $_.FullName.Substring($root.Length); Id = $null; SD = $null }
}

$all = @($treeRows) + @($taskRows) + @($diskRows)
$all | Group-Object { ($_.Name -replace '/', '\').TrimStart('\') } | ForEach-Object {
    $kinds = ($_.Group.Kind | Sort-Object -Unique) -join '+'
    if ($kinds -ne 'Tasks+Tree+Xml') {
        [pscustomobject]@{
            Task      = $_.Name
            Present   = $kinds
            Guid      = ($_.Group | Where-Object Kind -eq 'Tree').Id
            HasSD     = ($_.Group | Where-Object Kind -eq 'Tree').SD
            Anomaly   = if ($kinds -notmatch 'Xml') { '注册表有、XML 无' } else { 'XML 有、缓存缺' }
        }
    }
} | Sort-Object Anomaly, Task | Format-Table -Auto
```

> 该脚本只读注册表与文件列表，输出「哪一处缺什么」的差异表；不创建、不删除、不调用 `RegisterTaskDefinition`。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `schtasks /query /tn` 报「系统找不到指定的文件」(2) 但注册表有键 | 服务内存未加载，或 `SD` 被删（Tarrask） | 对比 `Get-ScheduledTask`、`reg query` 三处结果 |
| `Get-ScheduledTask` 报 `0x80070002` | 任务在缓存里但 XML 缺失，服务拒绝构造对象 | 直接读 `Tasks\{GUID}` 的 `Actions` 二进制 |
| 重启后直写的任务消失 | 服务启动重扫 XML 并覆盖缓存 | 重启前后各导出一次 `TaskCache` 树做 diff |
| `Hash` 与 XML 重算结果不一致 | 手工改过 XML，或跨机复制 | 重新计算摘要与 `Hash` 值比对 |
| `Actions` 里搜不到命令行 | 动作是二进制序列化，非明文 | 解析 `Actions` 结构，或从 COM/XML 取 `Exec` 节点 |
| `4698` 没有但任务确实被创建 | 「其他对象访问」审计未开 | 查 `auditpol /get /subcategory:"Other Object Access Events"` |
| `$MFT` 有 XML 记录但注册表无 | 缓存被清、hive 未加载 | 服务重启后复查，或直接读 hive 文件 |
| `Tree` 键名含完整路径 | 版本差异，路径塞进单键名 | 按 `\` 拆分后与磁盘相对路径比对 |
| `Compare-Object` 出现大量成对差异 | 分隔符/大小写不一致导致伪差异 | 统一 `\` 与 `ToLowerInvariant()` 后再比 |

## 进阶方向

- **缓存重建的版本差异**：在 Win10 21H2、Win11 22H2/24H2 上分别做「直写 → 重启 → 查残留」实验，量化服务清理的边界，这是本方向最有价值的一手数据。
- **`Actions` 二进制结构**：用 `RegisterTaskDefinition` 造已知动作，逐字节 diff `Actions` 值，反推序列化格式，才能在没有 XML 时还原命令行。
- **`SD` 与访问控制**：研究 `Tree` 的 `SD` 如何影响 `schtasks` 的枚举路径（哪一步检查失败导致静默跳过），可解释「为什么删 `SD` 能隐藏」。
- **跨 hive 关联**：把 `SOFTWARE` 的 `TaskCache` 与 `SYSTEM` 的 `Schedule` 服务启动时间、`Amcache` 的 `schtasks.exe` 执行记录串成时间线。
- **检测工程化**：把「XML 缺失 + `SD` 缺失 + 106 事件」做成三条件状态机，评估误报（系统自带任务在升级后也会短暂缺 XML）。

## 参考来源

1. [Microsoft Learn — Task Scheduler Schema（任务 XML 元素与属性）](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema)（访问于 2026-12-14）
2. [Microsoft Learn — schtasks 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks)（访问于 2026-12-14）
3. [Microsoft Security Blog — Tarrask malware uses scheduled tasks for defense evasion](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/)（访问于 2026-12-14）
4. [MITRE ATT&CK — T1053.005 Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)（访问于 2026-12-14）
5. [RegRipper 3.0 — taskcache 插件源码](https://github.com/keydet89/RegRipper3.0)（访问于 2026-12-14）
6. [MFTECmd — $MFT/$J 解析工具](https://github.com/EricZimmerman/MFTECmd)（访问于 2026-12-14）
7. [TaskCache Registry Forensics: Tree, Tasks and DynamicInfo](https://scheduledtasksparser.com/en/blog/taskcache-registry-forensics)（访问于 2026-12-14）
8. [Scheduled Tasks Forensics Cheat Sheet](https://windowsforensics.app/en/artifacts/scheduled-tasks)（访问于 2026-12-14）
9. [Microsoft Learn — Task Scheduler 起始页与 COM 接口](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page)（访问于 2026-12-14）
