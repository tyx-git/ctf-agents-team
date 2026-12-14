---
title: "CTF Misc - WMI 永久事件订阅持久化"
categories: ["misc"]
topics: ["WMI 永久订阅", "__FilterToConsumerBinding", "ActiveScriptEventConsumer", "5861 事件", "WMI 仓库"]
signals: ["WMI-Activity/Operational 出现 5861 且订阅 XML 含 CommandLineEventConsumer", "root\\subscription 命名空间出现非默认的 __EventFilter 实例", "scrcons.exe 出现且父进程为 WmiPrvSE.exe", "WmiPrvSE.exe 长期挂有 cmd.exe 或 powershell.exe 子进程", "__EventConsumer 的 ScriptText 含 WScript.Shell 或 -EncodedCommand", "OBJECTS.DATA 与 INDEX.BTR 修改时间落在无人值守时段", "Sysmon 19/20/21 与运维排期不对应", "查询订阅类返回空但 5861 记录显示绑定已创建"]
load_when: "加载本文的条件：需要在 Windows 上判断 WMI 永久订阅是否被用于持久化、解释 WmiPrvSE 或 scrcons 的异常子进程、或从离线镜像还原被删改的 __EventFilter 与 __FilterToConsumerBinding 时。"
---

# CTF Misc - WMI 永久事件订阅持久化

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2 / Server 2008 R2–2025；WMI 仓库目录 `%SystemRoot%\System32\wbem\Repository\` 自 Vista 起结构稳定，`Microsoft-Windows-WMI-Activity/Operational` 自 Win7 存在，5861 作为永久订阅注册的主记录点大致自 Win8/2012 起（以具体版本发布说明为准）。
> **最后更新**：2026-12-14
> **覆盖**：`__EventFilter`／`__EventConsumer`／`__FilterToConsumerBinding` 三对象契约、注册表与仓库的双层存储、事件到进程的触发链、5861 与 Sysmon 19/20/21 审计面、删除与拒读两种静默化手法。
> **参考**：Microsoft Learn 的 WMI 永久订阅与 consumer 类文档、Sysinternals Sysmon 文档、MITRE T1546.003、`winmgmt` 与 `wevtutil` 命令参考。
> **边界**：与 `knowledge/reverse-wmi-sandbox-probe.md` 的分工：它从**查询侧**讲怎么用 CIM/WMI 探测环境、把进程创建溯源到 WMI 调用；本文讲**订阅对象本身**怎么落地、怎么被触发、怎么在日志与仓库里对账。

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

1. **5861 出现在 `Microsoft-Windows-WMI-Activity/Operational`**：事件文本带完整订阅 XML，`Consumer` 的 `__CLASS` 是 `CommandLineEventConsumer` 或 `ActiveScriptEventConsumer` 时几乎可定；正常企业运维极少用这两类。
2. **`root\subscription` 出现陌生实例**：`Get-CimInstance -Namespace root\subscription -ClassName __EventFilter` 除已知基线外多出条目，`Name` 常伪装成 `WindowsUpdate`、`SystemHealth`、`SCM Event Filter` 一类。
3. **`scrcons.exe` 与 `WmiPrvSE.exe` 的父子关系**：`ActiveScriptEventConsumer` 由 `scrcons.exe` 执行脚本，而它的父进程是承载订阅的 `WmiPrvSE.exe`；正常系统上 `scrcons.exe` 几乎不该出现。
4. **`WmiPrvSE.exe` 挂着 shell 子进程**：`CommandLineEventConsumer` 直接 `CreateProcess`，父进程是 `WmiPrvSE.exe`，子进程命令行常含 `powershell -w hidden`／`-EncodedCommand`／`cmd /c`。
5. **仓库文件时间异常**：`Repository\OBJECTS.DATA`、`INDEX.BTR`、`MAPPINGS*.MAP` 的修改时间落在凌晨无人时段，或晚于最近一次系统更新而当日无补丁活动。
6. **绑定对象的引用不对称**：`__FilterToConsumerBinding` 的 `Filter`/`Consumer` 指向的对象在对应类里查不到（已被删），但绑定本身仍在——这是「删了一半」的典型残留。
7. **Sysmon 19/20/21 单边出现**：只有 20（consumer）没有 19（filter），或绑定事件 21 的 `Consumer` 字段与 20 的 `Destination` 对不上，说明有对象被后续删除。
8. **查询返回空但日志有记录**：对 `root\subscription` 的查询结果为空或报拒读，而 5861/5858 里明确有创建行为——说明命名空间 DACL 被改，属于主动隐藏。
9. **`mofcomp` 或 `wbemtest` 的执行痕迹**：`4688`/`Sysmon 1` 里出现 `mofcomp.exe <path>.mof` 或 `wbemtest.exe`，前者可直接把 `.mof` 编译成永久订阅。
10. **同名订阅跨命名空间**：检测工具默认只查 `root\subscription`，攻击者把 `EventNamespace` 写成 `root\cimv2` 或自建命名空间，订阅在默认视图中不可见但依然生效。

## 核心知识点

### 三个对象与一个绑定

永久订阅由三个 WMI 对象组成，缺一不可：

| 类 | 关键属性 | 作用 |
| --- | --- | --- |
| `__EventFilter` | `Name`、`Query`、`QueryLanguage`（`WQL`）、`EventNamespace` | 定义「什么事件」，`Query` 里常带 `WITHIN <秒>` 轮询间隔 |
| `__EventConsumer`（抽象基类） | 子类决定行为 | 定义「触发后做什么」 |
| `__FilterToConsumerBinding` | `Filter`、`Consumer`、`DeliverSynchronously` | 把前两者绑定，绑定存在才生效 |

常见的四个 consumer 子类：

| 子类 | 行为 | 可见面 |
| --- | --- | --- |
| `CommandLineEventConsumer` | 用 `ExecutablePath` + `CommandLineTemplate` 起进程 | `WmiPrvSE.exe` 的子进程、命令行 |
| `ActiveScriptEventConsumer` | 用 `ScriptText`（VBScript/JScript）在 `scrcons.exe` 里执行 | `scrcons.exe` 进程、脚本引擎加载 |
| `LogFileEventConsumer` | 把事件写进文本文件 | 目标文件增长、内容为事件 XML |
| `SMTPEventConsumer` | 发邮件外传 | 出站 SMTP 连接（现代环境多被禁） |

三个对象的 `Name` 与 `__PATH` 是取证主键：`__PATH` 形如 `\\.\root\subscription:__EventFilter.Name="X"`，日志与仓库里都能互相呼应。

### 存储三层：注册表、仓库、内存

1. **注册表**：`HKLM\SOFTWARE\Microsoft\Wbem` 下的配置与 `HKLM\SOFTWARE\Microsoft\WBEM\CIMOM` 的 `Autostart`、`Repository` 等值，决定 WMI 服务是否自启、仓库位置。订阅对象本身**不在**注册表里，注册表只给配置面。
2. **仓库（持久层）**：`%SystemRoot%\System32\wbem\Repository\` 的 `OBJECTS.DATA`（对象实例，B-tree 页）、`INDEX.BTR`（索引）、`MAPPINGS*.MAP`。订阅对象真正落盘在这里，离线镜像里可以直接搜字符串定位 `Consumer` 类名与命令行。
3. **内存（运行时）**：`WmiPrvSE.exe` 把仓库页缓存进堆，`__FilterToConsumerBinding` 被解析成内部订阅表；即使对象已经被删，已注册的订阅在进程重启前可能仍在。

由此产生两个关键结论：

- **只查注册表查不到订阅**，必须查 `root\subscription` 命名空间或直接解析 `OBJECTS.DATA`。
- **删对象不等于停止**：`winmgmt` 的仓库与内存不同步时，需要 `Restart-Service Winmgmt` 或重启，才能确认订阅真的消失。

仓库维护命令（只读优先）：`winmgmt /verifyrepository` 校验一致性，`winmgmt /salvagerepository` 修复，`winmgmt /resetrepository` 重置（会丢全部订阅，属于破坏性操作，取证题里只作为「题设已发生」的事实处理）。

### 触发链：事件如何变成进程

一次触发经过四段：

1. **事件源**：`__EventFilter.Query` 里的 WQL 决定监听什么。`__InstanceCreationEvent`/`__InstanceModificationEvent` 监听实例变化，`__TimerEvent`（配合 `WITHIN`）按轮询周期产生心跳，`__ProcessStartTrace` 一类则监听进程启动。
2. **订阅匹配**：WMI 在 `WmiPrvSE.exe` 内把事件与 `__FilterToConsumerBinding` 匹配，`DeliverSynchronously` 决定是否阻塞提供程序线程。
3. **消费者执行**：`CommandLineEventConsumer` 直接创建进程（父进程为 `WmiPrvSE.exe`）；`ActiveScriptEventConsumer` 启动 `scrcons.exe` 并把 `ScriptText` 交给脚本引擎；`LogFileEventConsumer` 只写文件，不产生子进程。
4. **回填状态**：WMI 更新订阅的执行统计，必要时写 `WMI-Activity/Operational` 的 5857/5858/5859/5860/5861 系列。

版本差异要点：Win7 时代 `WmiPrvSE.exe` 与 `scrcons.exe` 的父子关系更直观，Win8 之后 WMI 提供程序宿主可能被拆分到独立 `WmiPrvSE` 实例（按提供程序分进程），因此「父进程是谁」要看命令行里的 `-Embedding` 与提供程序归属，不能只看进程名。

### 审计面：5861 与 Sysmon 19/20/21

| 来源 | 事件 | 语义 |
| --- | --- | --- |
| `Microsoft-Windows-WMI-Activity/Operational` | 5857 | 提供程序已启动（`ProviderName`） |
| 同上 | 5858 | 提供程序返回错误（含 `HRESULT`） |
| 同上 | 5859 | 提供程序操作超时 |
| 同上 | 5860 | 临时（非永久）订阅注册 |
| 同上 | 5861 | **永久订阅注册**，事件数据含 filter/consumer/绑定三者的属性 |
| Sysmon | 19 | `WmiEventFilter`（`EventNamespace`、`Name`、`Query`） |
| Sysmon | 20 | `WmiEventConsumer`（`Type`、`Name`、`Destination`） |
| Sysmon | 21 | `WmiEventConsumerToFilter`（`Consumer`、`Filter`） |

两个易错点：

- **5861 只在「永久订阅」创建时写**，临时订阅（`Register-CimIndicationEvent` 一类）走 5860；反过来，5860 大量出现也不是持久化，只是当前会话在监听。
- **5861 需要日志通道被启用**，默认状态下不少镜像该通道是关闭或只有错误级；题面若完全没有 WMI-Activity 记录，先查通道状态再下结论，不要直接判「无持久化」。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 锚点与说明 |
| --- | --- | --- |
| 三对象 + 绑定模型 | 仍然成立 | 2023–2026 各版本未变；`__FilterToConsumerBinding` 仍是唯一生效入口 |
| `CommandLineEventConsumer` 起进程 | 仍然成立 | `WmiPrvSE.exe` 直接 `CreateProcess`，与版本无关；受进程创建审计约束 |
| `ActiveScriptEventConsumer` 跑脚本 | 条件可用 | 依赖 WMI 策略未禁用脚本 consumer；企业组策略可关掉，脚本引擎也会留下 `scrcons.exe` 痕迹 |
| `SMTPEventConsumer` 外传 | 已失效 | 现代环境基本禁用且易被邮件网关拦；只在历史题里出现 |
| 「查遍 `root\subscription` 就能发现所有订阅」 | 窗口收窄 | `EventNamespace` 可指向其他命名空间；2023 年后检测需按命名空间全量枚举或直接解析仓库 |
| 「删除订阅对象即可清除持久化」 | 已失效 | 内存订阅表与仓库页可能残留，必须重启 `Winmgmt` 或系统并复核 |
| 「5861 必然出现」 | 条件可用 | 通道默认可能关闭，且部分精简镜像裁掉了 WMI-Activity 提供程序 |
| WMI 仓库离线解析只在老版本可行 | 仅历史题 | 新旧仓库格式都可用字符串检索，但对象页结构随版本变化，定位需以实测为准 |

判断顺序：先看命名空间里有没有三对象齐全的绑定，再看 consumer 类型是否落在「会起进程」的两类，最后用 5861 与 Sysmon 19/20/21 确认「创建过」而非「只是留下对象」。

### 三种静默化：删绑定、删 Filter、改 DACL

| 手法 | 现象 | 影响 |
| --- | --- | --- |
| 只删 `__FilterToConsumerBinding` | 绑定对象消失，filter 与 consumer 还在 | 订阅停止生效，但留下两个孤儿对象，容易被误读为「配置错误」 |
| 删 filter 保 consumer | 查询结果不对称，20 有、19 无 | 检测侧若只看 consumer 会漏掉「已失效但仍被创建」的意图 |
| 改命名空间 DACL 拒读 | 查询返回空或 `0x80041003` | 客户端枚举失败，但订阅照常触发；必须靠事件日志或离线仓库反证 |

这三者共同的取证要点：**别信「查询结果为空」**。空的来源可以是「真没有」「没权限」「查错命名空间」三种，必须用 5861 或仓库字符串交叉验证。

## 攻击链与解题流程

### Step 1：枚举三个订阅类

**目的**：拿到全部 filter / consumer / binding，建立对象图，先看有没有三缺一。

**命令**：

```powershell
# 只读：三个类全量
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Select-Object Name, QueryLanguage, EventNamespace, Query
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer |
  Select-Object __CLASS, Name, ExecutablePath, CommandLineTemplate
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  Select-Object Filter, Consumer, DeliverSynchronously
```

**失败分支**：

- 报 `0x8004100E`（`WBEM_E_INVALID_NAMESPACE`）：命名空间不存在或被重定向；先 `Get-CimInstance -Namespace root -ClassName __Namespace` 列出实际命名空间。
- 报 `0x80041003`（`WBEM_E_ACCESS_DENIED`）：命名空间 DACL 拒绝读，转 Step 3 用日志与仓库反证。
- 三个类都返回空但系统明显有 WMI 活动：检查是否在 32/64 位 WMI 提供程序视图之间串了，换 `-ComputerName`/`-Namespace` 再试。

### Step 2：读取绑定与 consumer 细节

**目的**：把「监听什么」和「做什么」拼起来，判断是否起进程/跑脚本。

**命令**：

```powershell
# 只读：CommandLineEventConsumer 的命令行模板
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer |
  Select-Object Name, ExecutablePath, CommandLineTemplate, WorkingDirectory
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer |
  Select-Object Name, ScriptingEngine, ScriptText
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  ForEach-Object { [pscustomobject]@{ Filter = $_.Filter; Consumer = $_.Consumer } }
```

**失败分支**：

- `ScriptText` 为空：`ActiveScriptEventConsumer` 的脚本可能放在 `ScriptFileName`（指向磁盘文件），去查该路径是否存在。
- 命令行模板里带 `%` 变量：`CommandLineTemplate` 支持 `%TargetInstance.X%` 一类替换，静态读不出完整命令，需结合事件数据还原。
- consumer 类名不在前四个子类里：可能是自定义 consumer（派生自 `__EventConsumer`），需要看 `__CLASS` 与提供程序注册。

### Step 3：交叉事件日志 5861 与 Sysmon 19/20/21

**目的**：证明「订阅是被创建过的」，即使对象已被删。

**命令**：

```powershell
# 只读：通道状态 + 5861 全量
wevtutil gl Microsoft-Windows-WMI-Activity/Operational
Get-WinEvent -LogName 'Microsoft-Windows-WMI-Activity/Operational' -MaxEvents 2000 |
  Where-Object { $_.Id -eq 5861 } |
  Select-Object TimeCreated, Message
```

```powershell
# 只读：Sysmon 的 WMI 三事件
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 |
  Where-Object { $_.Id -in 19,20,21 } |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：

- `wevtutil gl` 显示 `enabled: false`：通道被关闭，无法事后取证；只能走离线仓库。
- 有 5861 无 19/20/21：Sysmon 未安装或未启用 WMI 事件，属正常现象；不要反过来否掉 5861。
- 事件里 `Consumer` 名字与 Step 1 结果对不上：说明对象在创建后被改名或删除重建，按时间线重排。

### Step 4：判定执行痕迹

**目的**：区分「订阅存在」与「订阅真的跑过」。

**命令**：

```powershell
# 只读：scrcons 与 WmiPrvSE 的进程谱系
Get-CimInstance Win32_Process |
  Where-Object { $_.Name -in 'scrcons.exe','WmiPrvSE.exe','wscript.exe','cscript.exe' } |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate
```

```powershell
# 只读：WMI 承载进程的子进程
$hosts = (Get-CimInstance Win32_Process -Filter "Name='WmiPrvSE.exe'").ProcessId
Get-CimInstance Win32_Process |
  Where-Object { $hosts -contains $_.ParentProcessId } |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine
```

**失败分支**：

- 找到订阅但没有任何子进程：事件可能从未触发（查询条件永不满足），或 `WITHIN` 轮询周期还没到。
- `scrcons.exe` 存在但无 `ScriptText`：脚本可能来自 `ScriptFileName`，或 `ActiveScriptEventConsumer` 被策略禁用后残留进程。
- 进程已经退出：改用 `Sysmon 1`（进程创建）、`4688`、Prefetch/AmCache 回溯，注意 `WmiPrvSE` 的 PID 会复用。

### Step 5：清理与验证

**目的**：按正确顺序移除绑定→consumer→filter，并证明订阅不再触发。

**命令**：

```powershell
# 只读：先固定证据（对象导出为文本）
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  Export-Clixml .\evidence\bindings.xml
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Export-Clixml .\evidence\filters.xml
```

```powershell
# 复核：清理后的对象数量与仓库一致性
@(
  (Get-CimInstance -Namespace root\subscription -ClassName __EventFilter).Count
  (Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding).Count
) -join ' / '
winmgmt /verifyrepository
```

**失败分支**：

- `Remove-CimInstance` 报 `0x80041010`（无效类）或 `0x80041001`（调用失败）：顺序错了——必须先删绑定再删 consumer/filter，否则 `__FilterToConsumerBinding` 引用悬空导致删除失败。
- 删除后订阅仍触发：内存订阅表未刷新，`Restart-Service Winmgmt` 后复查；仍存在则查是否有重复命名空间副本。
- `winmgmt /verifyrepository` 报不一致：仓库页损坏，取证阶段只记录不修复，修复用 `/salvagerepository`。

## 常见变体与绕过

### 变体 1：`CommandLineEventConsumer` 直起解释器

最常见形态：`ExecutablePath=C:\Windows\System32\cmd.exe`，模板里拼 `powershell -w hidden -enc ...`。机制差异：无脚本引擎，父进程是 `WmiPrvSE.exe`。检测差异：进程谱系 + 5861 的 consumer 类名。

### 变体 2：`ActiveScriptEventConsumer` 内嵌 VBScript

`ScriptText` 里用 `WScript.Shell` 调 `Run`。机制差异：多一层 `scrcons.exe`，脚本内容本身不进命令行。检测差异：`scrcons.exe` 出现、脚本引擎 DLL 加载、5861 里 consumer 为 ActiveScript。

### 变体 3：`LogFileEventConsumer` 低噪声落盘

只写文件不起进程，常被当作「数据搬运」或掩人耳目的前半段。机制差异：无子进程，难用进程谱系发现。检测差异：目标文件持续追加事件 XML，5861 的 consumer 为 LogFile。

### 变体 4：定时轮询代替事件驱动

`Query` 写 `SELECT * FROM __TimerEvent WHERE TimerID='X'` 并配 `WITHIN 30`。机制差异：按秒级心跳触发，不依赖用户动作。检测差异：固定周期出现同一命令行，`WITHIN` 值在 filter 的 `Query` 里可读。

### 变体 5：`__InstanceCreationEvent` 条件触发

监听特定注册表/进程对象的创建（如某服务注册、某文件生成），把「首次运行」变成「安装后运行」。机制差异：触发点由业务事件决定。检测差异：filter 的 `TargetInstance` 路径指向敏感对象，5861 中的 `Query` 字符串即证据。

### 变体 6：绑定的「一半删除」

只删 `__FilterToConsumerBinding` 或只删 filter，留下孤儿对象。机制差异：订阅失效但对象残留，制造「配置残留」的错觉。检测差异：三对象数量不对称，Sysmon 19/20/21 只有部分事件。

### 变体 7：命名空间 DACL 拒读

对 `root\subscription` 的 `__EventFilter` 等类设 deny read。机制差异：枚举失败但订阅照常工作。检测差异：查询报 `0x80041003` 或返回空，而 5861 有记录；离线仓库里对象仍在。

### 变体 8：跨命名空间藏 filter

`__EventFilter.EventNamespace` 写成 `root\cimv2` 或自建命名空间，检测脚本默认只查 `root\subscription` 就漏掉。机制差异：对象落在别的命名空间，绑定仍在 `root\subscription`。检测差异：绑定事件的 `Filter` 路径前缀不是 `root\subscription`。

### 变体 9：`.mof` 批量投递

用 `mofcomp.exe` 把 `.mof` 编译进仓库，一次性建立 filter/consumer/binding。机制差异：命令行极短，对象一次成型。检测差异：`4688`/Sysmon 1 里出现 `mofcomp`，仓库修改时间突变。

### 变体 10：仓库离线改写

关机后直接改 `OBJECTS.DATA`/`INDEX.BTR` 注入对象，再启动让 WMI 加载。机制差异：不经过任何 API，无 5861。检测差异：仓库文件哈希与时间异常、`winmgmt /verifyrepository` 报不一致、对象属性里缺 `CreatorSID` 时间线。这类需要以仓库格式实测为准。

## 工具与脚本模板

1. **`Get-CimInstance -Namespace root\subscription`**：三对象枚举的首选，返回强类型对象，便于 Select 属性。
2. **`Get-WmiObject`（旧）**：老版本或需 `-List` 探查时使用，行为与 CIM 略有差异。
3. **`wmic.exe`**：`wmic /namespace:\\root\subscription path __EventFilter get *`；Win11 24H2 起默认存在性有变化，以本机实测为准。
4. **`mofcomp.exe`**：编译 `.mof`，既能投递也能复盘「对象是怎么被一次性创建的」。
5. **`wbemtest.exe`**：图形化查询与手工建对象，操作会留下进程痕迹。
6. **`winmgmt.exe`**：`/verifyrepository`、`/salvagerepository`、`/resetrepository`（最后一个是破坏性）。
7. **WMI Explorer / CIMTool**：浏览命名空间树，适合确认 `root` 下还有哪些自建命名空间。
8. **Sysmon**：19/20/21 三事件，字段 `EventNamespace`、`Name`、`Query`、`Type`、`Destination`。
9. **`wevtutil`**：`gl` 查通道是否启用，`qe` 精确过滤 5861，避免全量拉取。
10. **`Get-WinEvent`**：带 `-FilterHashtable` 组合查询，适合把 5861 与 19/20/21 按时间对齐。
11. **Autoruns**：WMI 标签页会把 filter/consumer 列成一行，按「未签名/路径异常」排序最快。
12. **Process Explorer**：查 `WmiPrvSE.exe` 的子进程与命令行，定位已退出的历史子进程需靠事件日志。
13. **只读核查脚本**（PowerShell，只枚举与判定，不删不建）：

```powershell
# 只读：把三个类拼成对象图，标出「起进程/跑脚本」的绑定与可疑命名空间
$ns = 'root\subscription'
$filters   = @{}; Get-CimInstance -Namespace $ns -ClassName __EventFilter  -ErrorAction SilentlyContinue |
             ForEach-Object { $filters[$_.Name] = $_ }
$consumers = @{}; Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue |
             ForEach-Object { $consumers[$_.Name] = $_ }
$bindings  = Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue

if (-not $bindings) { 'NO_BINDING_VISIBLE (可能是命名空间拒读或订阅已被删)' }

foreach ($b in $bindings) {
    $cName = ($b.Consumer -split '\.Name="')[1] -replace '"$',''
    $fName = ($b.Filter   -split '\.Name="')[1] -replace '"$',''
    $c = $consumers[$cName]; $f = $filters[$fName]
    [pscustomobject]@{
        ConsumerName   = $cName
        ConsumerClass  = if ($c) { $c.CimClass.CimClassName } else { 'MISSING' }
        ConsumerTarget = if ($c.CommandLineTemplate) { $c.CommandLineTemplate }
                         elseif ($c.ScriptText)        { ($c.ScriptText -replace '\s+',' ').Substring(0, [Math]::Min(120, $c.ScriptText.Length)) }
                         elseif ($c.ScriptFileName)    { $c.ScriptFileName } else { $c.LogFileName }
        FilterName     = $fName
        FilterMissing  = -not $f
        EventNamespace = if ($f) { $f.EventNamespace } else { '' }
        Query          = if ($f) { $f.Query } else { '' }
        Risky          = ($c.CimClass.CimClassName -in 'CommandLineEventConsumer','ActiveScriptEventConsumer') -or
                         ($f -and $f.EventNamespace -notmatch '^root\\subscription$')
    }
} | Format-List
```

> 该脚本只读三类的实例属性并做关联，输出 consumer 类型、目标（命令行/脚本片段/日志文件）与命名空间异常标记；不创建、不删除任何订阅。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `0x8004100E` 无效命名空间 | 命名空间拼错或被删除 | `Get-CimInstance -Namespace root -ClassName __Namespace` 列出真实命名空间 |
| `0x80041003` 拒绝访问 | 命名空间或类 DACL 拒绝读 | 管理员会话重试，仍失败则查 5861/仓库字符串 |
| 查询三对象全空但 5861 有创建记录 | 对象已被删，或查询的是另一个命名空间 | 按 5861 里的 `__PATH` 精确取对象，或解析 `OBJECTS.DATA` |
| `Remove-CimInstance` 报 `0x80041001` | 删除顺序错，绑定引用悬空 | 先删 binding，再 consumer，最后 filter |
| 删完订阅仍触发 | 内存订阅表未刷新 | `Restart-Service Winmgmt` 后再验证一次 |
| 有订阅但从不产生进程 | `WITHIN` 周期未到，或 `Query` 条件永不满足 | 读 filter 的 `Query` 判断条件是否可达，或用 `wbemtest` 手动订阅验证 |
| 5861 完全缺失 | 通道未启用或精简镜像裁了提供程序 | `wevtutil gl` 看 `enabled`，用离线仓库兜底 |
| `scrcons.exe` 不存在 | `ActiveScriptEventConsumer` 被组策略禁用 | 查 WMI 策略键与 5861 里该订阅是否报错 |
| `winmgmt /verifyrepository` 不一致 | 仓库页损坏或曾被离线改写 | 记录状态，不修复；`/salvagerepository` 只在允许改写时使用 |

## 进阶方向

- **仓库格式解析**：把 `OBJECTS.DATA` 的页结构按版本拆开，验证「已删除对象是否仍在空闲页中可恢复」，这决定离线取证能否还原被删订阅。
- **`WITHIN` 与实际触发精度**：同一 filter 在 `WITHIN 5` 与 `WITHIN 60` 下的触发时间抖动，用来判断「进程时间戳对不上」是漂移还是伪造。
- **命名空间 DACL 的最小可检测集**：验证「只拒读 `__EventFilter` 而不拒读 binding」时，枚举脚本会得到什么形状，从而设计更鲁棒的检测。
- **`WmiPrvSE` 宿主拆分的影响**：在 Win10/11 上确认订阅由哪个 `WmiPrvSE` 实例承载，父子进程判定的可靠性边界在哪。
- **与 `reverse-wmi-sandbox-probe.md` 拼接**：从查询侧与订阅侧各拿一半证据，还原「谁在什么时候通过 WMI 起了什么」。

## 参考来源

1. [Microsoft Learn — `__FilterToConsumerBinding` 类](https://learn.microsoft.com/en-us/windows/win32/wmisdk/--filtertoconsumerbinding)（访问于 2026-12-14）
2. [Microsoft Learn — `__EventFilter` 类](https://learn.microsoft.com/en-us/windows/win32/wmisdk/--eventfilter)（访问于 2026-12-14）
3. [Microsoft Learn — `CommandLineEventConsumer` 类](https://learn.microsoft.com/en-us/windows/win32/wmisdk/commandlineeventconsumer)（访问于 2026-12-14）
4. [Microsoft Learn — `ActiveScriptEventConsumer` 类](https://learn.microsoft.com/en-us/windows/win32/wmisdk/activescripteventconsumer)（访问于 2026-12-14）
5. [Microsoft Learn — Receiving Events at All Times（永久订阅）](https://learn.microsoft.com/en-us/windows/win32/wmisdk/receiving-events-at-all-times)（访问于 2026-12-14）
6. [Sysinternals — Sysmon（事件 19/20/21）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
7. [MITRE ATT&CK — T1546.003 WMI Event Subscription](https://attack.mitre.org/techniques/T1546/003/)（访问于 2026-12-14）
8. [Microsoft Learn — winmgmt 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/winmgmt)（访问于 2026-12-14）
9. [Microsoft Learn — wevtutil 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)（访问于 2026-12-14）
