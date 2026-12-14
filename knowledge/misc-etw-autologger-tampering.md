---
title: "CTF Misc - ETW Autologger 关键字篡改"
categories: ["misc"]
topics: ["etw", "autologger", "telemetry-tampering", "registry", "event-tracing"]
signals:
  - "HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger 下会话的 Start 值变为 0 或整键消失"
  - "会话下 {ProviderGuid} 子键的 Enabled 为 0，或该子键被删除"
  - "MatchAnyKeyword 非 0 且与 provider 实际发出的事件关键字不相交，导致定向丢事件"
  - "Autologger 键的 LastWriteTime 晚于系统启动时间，说明是启动后改的"
  - "logman query -ets 里看不到本应在启动时就自动开始的会话"
  - "%SystemRoot%\\System32\\LogFiles\\WMI\\<session>.etl 体积长期不增长或 mtime 停在某天"
  - "Microsoft-Windows-Kernel-EventTracing 出现事件 2（会话启动失败）或事件 0（写日志失败）"
load_when: "遇到「同一个 provider 在别的机器有事件、这台机器没有」「日志文件在却不增长」「停掉会话后重启又恢复」这类题，需要判断 Autologger 会话与 provider 关键字在注册表层是否被改过、以及改动何时生效时读本文"
---

# CTF Misc - ETW Autologger 关键字篡改

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2、Server 2008 R2 至 Server 2025；Autologger 注册表布局在这些版本上一致，`Boot` 值与部分会话的默认关键字随构建变化，以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：Autologger 的会话/provider 两级注册表结构、`MatchAnyKeyword` 的匹配语义、改动生效的时机与启动顺序、`logman`/`ControlTrace`/ETL 三处对账。
> **参考**：Microsoft Learn 的 Autologger 配置文档、`EnableTraceEx2` / `ControlTrace` API 文档、`logman` 与 `tracerpt` 的命令行说明、MITRE ATT&CK T1562.006。
> **边界**：本文只讲「注册表层把会话与 provider 关掉/改窄」这一路；用户态 ETW patch 与 EDR 采集层的整体对抗见 `knowledge/misc-windows-edr-telemetry.md`，日志落地成 evtx 之后的取证见 `knowledge/misc-evtx-forensics.md`。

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

1. **先看会话键有没有 `Start`**：`HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\<Session>` 下 `Start` 为 `1` 表示下次启动时自动开始；值缺失或为 `0`，会话就不会自动跑，这一条是最直接的信号。
2. **再看 provider 子键**：会话下每个 `{ProviderGuid}` 子键控制「这个 provider 在这个会话里记不记、记多少」，`Enabled` 为 `0` 或子键不存在，等于该 provider 的遥测被摘掉。
3. **看关键字而不是只看开关**：`MatchAnyKeyword` 是 64 位掩码，provider 发事件时按「事件关键字 & MatchAnyKeyword」判定是否落盘；改成不相交的值，`Enabled` 仍是 1，但事件全被丢弃。
4. **看键的 mtime**：`Get-ItemProperty` 拿不到写入时间，要用 `reg query` 的注册表编辑器视图或 Procmon 的写入记录；键时间晚于开机时间就是「启动后改的」，与目标机器的时间线直接冲突。
5. **看 `logman query -ets`**：它列出当前所有正在运行的 ETW 会话（含内核会话与 autologger），注册表里有而这里没有，说明会话没起来或已被停掉。
6. **看 ETL 文件的成长**：`%SystemRoot%\System32\LogFiles\WMI\` 下会话对应的 `.etl`，正常会按 `FlushTimer` 周期增长或按 `MaxFileSize` 滚动；长时间不增长说明写入被掐断。
7. **看 Kernel-EventTracing 日志**：事件 2 是会话启动失败（例如 `0xC0000035`，名字冲突），事件 0 是写日志文件失败；这两个事件是「注册表配错」与「有人在动手」的共同落点。
8. **看 provider 侧证据**：事件通道里某 provider 完全无事件、而同版本机器上有，说明问题在 enable 阶段，不在事件生成之后。
9. **看 `Status` 值**：会话键里 `Status` 存的是上次启动的 Win32 错误码，非 0 就是「上次起来失败了」，比事件日志更早能看到症状。
10. **看 ACL**：会话键被改成 SYSTEM 也无权写时，会话启动会失败且不留下明显错误，只有 `Status` 与 Kernel-EventTracing 对得上才看得出来。

## 核心知识点

### Autologger 的三层结构：会话 → 日志文件 → provider 键

Autologger 的全部配置都在一个注册表树里，结构固定：

- **一级是会话**：`HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\<SessionName>`，`Start`（`1` 表示下次开机自动开始）与 `Guid`（会话 GUID）是必填项，缺一个会话就起不来。
- **二级是文件与缓冲策略**：同一会话键下的 `FileName`（默认 `%SystemRoot%\System32\LogFiles\WMI\<session>.etl`）、`MaxFileSize`（默认 100MB）、`FileMax`、`BufferSize`、`FlushTimer`、`LogFileMode`、`ClockType` 决定「写到哪、写多大、多久落盘」。
- **三级是 provider**：会话下的 `{ProviderGuid}` 子键，`Enabled`（默认 `0`）、`EnableLevel`、`MatchAnyKeyword`、`MatchAllKeyword`、`EnableFlags`、`EnableProperty` 决定「这个 provider 记不记、记什么级别、记哪些关键字」。
- **`Status` 是诊断位**：会话启动后把结果写回 `Status`，非 0 就是失败码；它比事件日志更贴近配置本身。
- **两种 GUID 别混**：会话键的 `Guid` 标识「这条流水线」，provider 子键名里的 GUID 标识「哪个生产者」；ETL 头里记录的是前者，事件元数据里带的是后者。
- **文件参数各管一段**：`MaxFileSize` 是单文件上限，`FileMax` 是文件个数上限（有上限且较小），`LogFileMode` 决定顺序写、循环写还是实时消费；`EVENT_TRACE_FILE_MODE_NEWFILE` 在 Autologger 里不被支持。
- **`FileName` 的写法**：可以写绝对路径，也可以写相对 `%SystemRoot%` 的路径；改动它等于把证据挪走，是变体 6 的核心。
- **遗留的 `GlobalLogger`**：`WMI\GlobalLogger` 是更老的特殊会话键，仍然能被识别；老题里常与新式 Autologger 混着出现。

三层是嵌套的：关掉会话影响所有 provider，改 provider 键只影响一个。题目里「只丢一类事件」的现象，基本可以断定是三级被动过。

### 关键字与级别：MatchAnyKeyword=0 为什么等于「全记」

关键字过滤是这套机制里最容易搞反的一处：

- **匹配规则**：provider 调用 `EventWrite` 时带一个 `Keyword`，ETW 判断 `(Keyword & MatchAnyKeyword) != 0` 才落盘；`MatchAllKeyword` 只在 `MatchAnyKeyword` 非 0 时参与更严格的过滤。
- **`0` 是特例**：`MatchAnyKeyword = 0` 表示「不过滤」，所有事件都记；所以「把它改成 0」不是关闭，而是全开——这是 CTF 里典型的反向陷阱。
- **级别是另一维**：`EnableLevel` 是 1–5 的级别门限，事件级别高于门限才记；调低它反而记更多，调高它才丢事件。
- **两者是「与」关系**：关键字不相交就丢，级别不够也丢；只改一处时现象是「部分事件消失」，两处都改才是「彻底安静」。
- **类型别写错**：`MatchAnyKeyword` 是 `REG_QWORD`（64 位），写成 `REG_DWORD` 会被忽略或截断，注册表里看着对、行为不对。
- **关键字位是 provider 私有的**：同一个数值在不同 provider 上代表不同事件类，所以「照抄别的会话的关键字」几乎必然丢事件。
- **`EnableProperty` 是另一码事**：它控制附加字段（SID、时间戳、栈回溯、进程启动键），与「记不记」无关，改它只会让事件变瘦。
- **膨胀也是信号**：把某 provider 的 `MatchAnyKeyword` 设成 0 会让它全记，ETL 迅速变大——篡改不一定让日志变少，也可能让日志爆掉。

记住这个方向感：**数值变大不等于记更多**。关键字掩码的「大」只是位更多，与哪些事件相交取决于 provider 自己定义的关键字位。

### 启动顺序：为什么「先启动后改」只对下一次生效

Autologger 的生命周期决定了改动的生效时机：

- **开机早期**：会话在启动阶段由 ETW 子系统按注册表配置建立，此时就把 provider 的 `EnableTraceEx2` 通知发下去了；provider 在初始化时读取「我被 enable 了吗」。
- **运行期改注册表无效**：改 `Enabled`/`MatchAnyKeyword` 只写注册表，已经建立的会话与已经完成的 enable 不会重读，所以现象是「注册表改了，事件照旧」。
- **要生效只能重开会话**：停掉会话（`logman stop ... -ets` 或 `ControlTrace`）再按新配置启动，provider 才会收到新的 enable 通知；但停止本身会在 Kernel-EventTracing 留痕。
- **重启才彻底**：改 `Start=1` 并重启，是最「干净」的生效方式，代价是机器重启这一动作本身很显眼。
- **`Boot` 值更早**：更早启动的会话（部分新版系统支持）会抢在更多服务之前，这既可能让篡改更有效，也可能让排查更难——会话比日志服务先起来。
- **重开会话换 GUID**：停掉再按新配置启动，ETL 里会出现两个会话头，新头的 GUID 与旧的不同；这个细节是判断「有人重开过」的直接证据。
- **服务重启也会触发**：安全产品自己的服务在启动时重新写入会话配置，于是手工改的值被覆盖；这也解释了为什么有的题「改完一会儿就恢复」。
- **`Status` 记上次结果**：会话每次都把启动结果写回，非 0 说明这次没起来，且原因可以在 Kernel-EventTracing 里找到对应事件。

所以判断「改动是启动前还是启动后」，只要比较键的写入时间与开机时间，再对照 ETL 的起始时间，就能把时序钉死。

### 与用户态 ETW patch 的分工：一个改开关，一个改管道

两条路都能让遥测消失，但作用面完全不同：

- **Autologger 是「开关」**：改注册表影响的是「provider 有没有被 enable」，对全系统所有进程生效，但需要管理员/SYSTEM 且通常要重启。
- **用户态 patch 是「管道」**：在目标进程里改 `EtwEventWrite` 的实现，让写入直接返回成功；只影响该进程，不需要重启，但每个新进程都要重新打。
- **内核侧抑制是第三种**：改 ETW 内核分发的写入路径，影响全部 provider，但代码页受 PatchGuard 与 HVCI 约束，只有一个很短的窗口。
- **反查方向相反**：Autologger 被改 → 会话不在、provider 不被 enable；用户态被 patch → 会话在跑、provider 收到了 enable，但进程就是不产出事件。
- **取证上要一起看**：ETL 里有会话头但没有目标事件，指向用户态 patch；ETL 里压根没有会话，才是 Autologger 层的问题。
- **痕迹位置不同**：Autologger 的痕迹在注册表与 ETL 头里，用户态 patch 的痕迹在进程内存与（可能被查出来的）代码页哈希里，内核侧抑制则要在 `!chkimg` 里找。
- **优先级**：三层同时被动时，先找最早被改的那层——它通常决定了攻击者原本最在意哪条遥测。
- **安全产品自己的会话更敏感**：它们往往有独立的会话名与 GUID，被改之后会由服务或策略重新写回，反而留下额外的日志。

分清这三层，才能回答题目最常问的那句「事件是没生成，还是生成了没记下来」。

### 时效性：当前版本窗口与失效分层

| 档位 | 状态词 | 说明 | 年份锚点 |
| --- | --- | --- | --- |
| L1 | 仍然成立 | `Autologger\<Session>\{ProviderGuid}` 的两级布局、`Start`/`Guid` 必填、`logman query -ets` 可见性 | 2023–2026 |
| L2 | 条件可用 | 改注册表需管理员或 SYSTEM；改动在会话重开或重启后才生效，运行期改键无效果 | 2023–2026 |
| L3 | 窗口收窄 | 部分会话（尤其安全产品自己的）在服务启动时会重新写入配置，手工改的值会被覆盖回来 | 2024–2026 |
| L4 | 已失效 | 用 `logman stop` 停会话只能撑到下次重启，且会写 Kernel-EventTracing，等于自曝 | 2019 之后 |
| L5 | 仅历史题 | Win7 时代 `GlobalLogger` + `Autologger` 组合的题、依赖 32 位会话 GUID 格式的题 | 2015 之前 |

判定档位看三件事：改的是会话级还是 provider 级（L1）、有没有重启或重开会话（L2）、目标会话是否会被安全软件自己重建（L3）。只改不重启，是这类题里最常见的「做了但没生效」。

再补一个判档的快捷方式：先看目标会话的 `Start` 是不是 1，再看 `Status` 是否非 0，最后才看 provider 键——顺序反了会在「会话根本没起来」的题上白查半小时 provider。历史题里最常见的误判是把「L2 的未生效」判成「L1 的布局理解错误」，其实改完重启一次就能自证。

版本侧还要留意 `Boot`：它只在较新的服务器版本上才有实际意义，客户端版本读到这个值不代表会提前启动；`FileMax` 的有效上限也在不同构建上收紧过。所以档位判断以 `Start` + `Status` + 键写入时间为准，其余值只作佐证。

另一层时效性是工具：`logman`、`wpr`、`tracerpt` 在较新构建上会提示部分旧用法不再推荐，输出格式也可能微调。脚本解析文本时不要把列位置写死，按字段名匹配才不会因为一次系统更新就全盘失效。

### 验证：logman / ControlTrace / ETL 三处对账

三处独立来源互相验证，才能区分「配置改了」与「会话真的没跑」：

- **`logman query -ets`**：看会话在不在跑、provider 列表是否含目标 GUID；它读的是运行时状态，不受注册表假象影响。
- **`ControlTrace`**：API 层用 `EVENT_TRACE_CONTROL_QUERY` 查询会话属性，能拿到当前 buffer 与 logger 状态；脚本化时比解析 `logman` 文本稳。
- **ETL 文件头**：用 `tracerpt` 等工具读会话元数据，确认文件里记录的是哪个会话 GUID、有多少 provider 被 enable。
- **事件通道**：`wevtutil gp <provider>` 看 provider 的清单与通道映射，确认「这个 provider 本来应该有事件」。
- **时间对齐**：把键写入时间、开机时间、ETL 起始时间、Kernel-EventTracing 事件时间排成一条时间线。
- **GUID 对得上才算真**：`logman query -ets` 输出里每个会话带一个 GUID，要与会话键的 `Guid` 逐字比对；名字像但 GUID 不同，说明是另一个同名会话。
- **统计用 CSV 更省事**：`tracerpt -of CSV` 出来的行能直接按 `ProviderId` 分组计数，比在 XML 里翻快得多。

对账失败的典型组合是「`logman` 说会话在跑、ETL 不增长」——那多半是写文件失败（事件 0）而不是 provider 被关。

## 攻击链与解题流程

### Step 1 枚举全部会话

**目的**：拿到现场所有 Autologger 会话及其 `Start`/`Guid`/`Status`，建立基线。

**命令**：

```powershell
$root = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger'
Get-ChildItem $root | ForEach-Object {
  $p = Get-ItemProperty $_.PSPath
  [pscustomobject]@{
    Session = $_.PSChildName
    Start   = $p.Start
    Guid    = $p.Guid
    Status  = $p.Status
    File    = $p.FileName
  }
} | Format-Table -AutoSize
```

**失败分支**：`Get-ChildItem` 报 `拒绝访问` 说明当前不是管理员，改用 `reg query "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger" /s`；该命令同样需要权限，权限不足时先确认这是否正是题目的「低权限视角」。

### Step 2 判断会话是否真的在跑

**目的**：区分「注册表配好了」与「会话实际建立了」。

**命令**：

```powershell
logman query -ets
logman query "EventLog-Security" -ets
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Kernel-EventTracing/Admin'} -MaxEvents 50 |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：`logman` 提示找不到会话名时，名字里可能带空格或大小写差异，用 `-ets` 全量输出再过滤；`Kernel-EventTracing/Admin` 未启用时读不到事件，不能据此断言「没启动过」。

### Step 3 定位 provider 键与关键字

**目的**：确认目标 provider 在这个会话里是「没 enable」还是「enable 了但关键字不相交」。

**命令**：

```powershell
$sess = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security'
Get-ChildItem $sess -ErrorAction SilentlyContinue | Where-Object PSChildName -like '{*}' |
  ForEach-Object {
    $v = Get-ItemProperty $_.PSPath
    [pscustomobject]@{ Provider=$_.PSChildName; Enabled=$v.Enabled
      Level=$v.EnableLevel; AnyKw=$v.MatchAnyKeyword; AllKw=$v.MatchAllKeyword }
  } | Format-Table -AutoSize
```

**失败分支**：`Enabled` 读出来是 `$null` 说明值不存在，按文档默认是 `0`（不记录）；`MatchAnyKeyword` 显示成十进制大数时用 `"{0:X16}" -f $v.MatchAnyKeyword` 转成十六进制再判断位。

### Step 4 判断改动时点

**目的**：把「配置被改」落到「启动前还是启动后」，这决定结论是「预谋」还是「事后补救」。

**命令**：

```powershell
(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\WMI\Autologger', $false)
# 键写入时间需要 Procmon 记录或注册表 hive 解析；运行期可用 Procmon 的 RegSetValue 事件时间
Get-ChildItem 'C:\Windows\System32\LogFiles\WMI' -Filter *.etl |
  Select-Object Name, Length, CreationTime, LastWriteTime
```

**失败分支**：`LastBootUpTime` 在快速启动（Fast Startup）机器上不等于真实内核启动时间，需用 `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime` 与 `System` 日志 6005 交叉；键写入时间没有原生 API，只能用 Procmon 或离线解析 hive。

### Step 5 对账并给结论

**目的**：把三层证据对齐，回答「是没生成、没 enable、还是没写进去」。

**命令**：

```powershell
wevtutil gp "Microsoft-Windows-Kernel-EventTracing"
tracerpt "C:\Windows\System32\LogFiles\WMI\EventLog-Security.etl" -o "$env:TEMP\s.xml" -of XML -y
Select-String -Path "$env:TEMP\s.xml" -Pattern 'Provider|Session' | Select-Object -First 20
```

**失败分支**：`tracerpt` 报文件被占用时说明会话正在写，先 `logman stop ... -ets` 再解析，但这会改变现场，应先在副本上做；`wevtutil gp` 对无清单 provider 会报错，改用 `wevtutil gl` 看通道。

## 常见变体与绕过

### 变体 1：`Start=0`

只把会话的 `Start` 置 0，其它不动。现象是「配置看着完整，重启后会话没了」，ETL 不再增长，`Status` 可能还是上次的成功值。

### 变体 2：删掉 provider 子键

整键删除，等价于「这个 provider 从不参与该会话」。`Enabled=0` 与「键不存在」在行为上一样，但在注册表层面留下的痕迹不同，取证时要区分。

### 变体 3：`Enabled=0`

最直白的一种，`logman query` 里会话仍在跑、provider 列表里也没有它；很容易被误判成「这个版本本来就不记」。

### 变体 4：`MatchAnyKeyword` 改窄

保留 `Enabled=1`，把掩码改成只覆盖一小类关键字，现象是「偶发丢事件」，最像真实故障，也最难证伪。

### 变体 5：`EnableLevel` 调高

只记严重级别高的事件，低级别全部丢弃；安全产品的低级别遥测往往信息量最大，这一刀切得很隐蔽。

### 变体 6：改 `FileName` / `MaxFileSize`

把日志写到别处或把上限调小，让文件瞬间滚动覆盖；现象是「文件在，但历史很短」，与「删日志」的取证结论几乎一样。

### 变体 7：改 ACL 让 SYSTEM 写不进

会话启动时报 `0xC0000035` 之类的错误，`Status` 有值但事件里可能什么都没有；这种「看起来是系统故障」的变体最适合做伪装。

### 变体 8：删整棵会话键

连文件都不建，`logman query -ets` 干净得像没配过；只能靠「同版本机器应该有这个会话」的基线对比发现。

### 变体 9：运行期 `logman stop`

不动注册表，直接停正在跑的会话。重启后一切恢复，痕迹只剩 Kernel-EventTracing 的停止记录。

### 变体 10：改 `Boot` 抢跑

把更早启动的标志打开（部分新版系统支持），让会话在更多服务之前建立；副作用是排查工具常常晚于它启动，看起来像「天生就没有」。

## 工具与脚本模板

1. **`reg query /s`**：最原始的树形输出，含每个值，权限要求低于 PowerShell 的 `Get-ChildItem`。
2. **`Get-ItemProperty`**：脚本化首选，能直接拿 `Start`/`Guid`/`Status`/`MatchAnyKeyword`。
3. **`logman query -ets`**：运行时权威视图，列所有活动 ETW 会话；`-ets` 是必须的，不加就只看已保存的数据收集器集。
4. **`logman stop <session> -ets`**：停止正在跑的会话；会改变现场，取证阶段慎用。
5. **`wevtutil gp <provider>`**：读 provider 清单，确认它本来会写哪些事件、映射到哪个通道。
6. **`wevtutil gl <log>`**：看事件日志通道的 `enabled`/`retention`/`maxSize`，与 Autologger 是两套东西。
7. **`tracerpt`**：把 ETL 转成 XML/CSV，能看到会话头、provider 列表与事件计数。
8. **`wpr -start` / `wpr -stop`**：抓一段自定义 trace 做对照，能证明「同一 provider 在被抓的时间窗里确实在工作」。
9. **Process Monitor**：过滤 `RegSetValue` + `WMI\Autologger` 路径，是拿到「谁在什么时候改了哪个值」的唯一直接手段。
10. **`Get-WinEvent`**：读 `Microsoft-Windows-Kernel-EventTracing/Admin`，事件 2/0 是配置类故障的落点。
11. **事件查看器**：图形化看通道与 provider 映射，适合快速确认「这个 provider 有没有对应通道」。
12. **`icacls`**：确认会话键的 ACL，对应「改权限让写失败」这一类变体。

只读巡检脚本，列会话与 provider 配置并与运行时状态比对，不做任何写入：

```powershell
param([string]$Out = "$env:TEMP\autologger-report.txt")
$root = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger'
$rep = [System.Collections.Generic.List[string]]::new()
$rep.Add("== running sessions (logman -ets) ==")
$ets = (logman query -ets) 2>&1
$rep.AddRange([string[]]$ets)
$rep.Add("== autologger registry ==")
foreach ($s in Get-ChildItem $root -ErrorAction SilentlyContinue) {
  $v = Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue
  $rep.Add(("session={0} Start={1} Guid={2} Status={3} File={4}" -f
    $s.PSChildName, $v.Start, $v.Guid, $v.Status, $v.FileName))
  foreach ($p in Get-ChildItem $s.PSPath -ErrorAction SilentlyContinue) {
    if ($p.PSChildName -notmatch '^\{[0-9A-Fa-f\-]+\}$') { continue }
    $pv = Get-ItemProperty $p.PSPath -ErrorAction SilentlyContinue
    $kw = if ($null -ne $pv.MatchAnyKeyword) { "{0:X16}" -f [int64]$pv.MatchAnyKeyword } else { "<absent>" }
    $rep.Add(("  provider={0} Enabled={1} Level={2} AnyKw={3}" -f
      $p.PSChildName, $pv.Enabled, $pv.EnableLevel, $kw))
  }
}
$rep.Add("== etl files ==")
Get-ChildItem 'C:\Windows\System32\LogFiles\WMI' -Filter *.etl -ErrorAction SilentlyContinue |
  ForEach-Object { $rep.Add(("{0} size={1} mtime={2}" -f $_.Name, $_.Length, $_.LastWriteTime)) }
$rep.Add("== kernel-eventtracing events ==")
$rep.AddRange([string[]](Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Kernel-EventTracing/Admin'} -MaxEvents 30 -ErrorAction SilentlyContinue |
  ForEach-Object { "{0} Id={1}" -f $_.TimeCreated, $_.Id }))
$rep -join "`r`n" | Set-Content -Path $Out -Encoding UTF8
Write-Output "written: $Out ($($rep.Count) lines)"
```

> 脚本只读：不写注册表、不停会话、不删 ETL。输出里 `<absent>` 表示值不存在（默认按 0 处理），与显式 `0` 是两回事，写报告时要分开记录。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 认为改注册表立即生效 | 改完 `Enabled=0`，事件照旧 | 已建立的会话与 enable 不会重读 | 停会话或重启后复测 |
| 把 `MatchAnyKeyword=0` 当关闭 | 改完事件反而变多 | `0` 表示不过滤、全记 | 读文档语义并用同一 provider 对照 |
| 用 `REG_DWORD` 写关键字 | 值看着对，行为不对 | 关键字是 `REG_QWORD` | 看值类型并转成 16 位十六进制 |
| 混淆通道配置与 Autologger | 关掉通道 `enabled`，ETL 还在写 | evtx 通道与 ETW 会话是两套栈 | `logman query -ets` 与 `wevtutil gl` 分别看 |
| 用 `logman stop` 当隐藏手段 | 重启后自动恢复 | 注册表配置没变，只是运行时停了 | 比较重启前后的会话列表 |
| 只看 ETL 不增长就断被关 | 抓不到写入，但会话确实在跑 | 写文件失败或缓冲未刷 | 查 Kernel-EventTracing 事件 0 |
| 用 `LastBootUpTime` 当开机时间 | 时间线算错 | 快速启动让「启动」不完全是重启 | 与 `System` 6005 交叉 |
| 忽略值缺失与值 0 的区别 | 报告结论与实测不符 | 默认值语义与显式值不同 | 用 `reg query` 确认值是否存在 |

## 进阶方向

1. **读 `EnableTraceEx2` 的过滤参数**：理解 `MatchAnyKeyword`/`MatchAllKeyword`/`EnableLevel` 在 API 层的组合语义，能解释「为什么改了一个字段反而记更多」。
2. **研究会话启动时序**：把 `Boot`、`Start` 与各服务启动顺序排开，能判断「某会话是否来得及记录开机阶段的行为」。
3. **对比 `Win32_DeviceGuard` 与 ETW 抑制**：HVCI 开不开影响的是「内核侧能不能改代码」，而 Autologger 是数据面，两者互不替代，需要分开评估。
4. **解析 ETL 头的 provider 列表**：会话元数据本身就记录了「谁被 enable 了」，这是脱离注册表假象的直接证据。
5. **建立同版本基线**：干净的 `Autologger` 子树导出文件是排查这一类题最快的手段，比逐个值猜语义可靠得多。

## 参考来源

- [Configuring and Starting an AutoLogger Session](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session)（访问于 2026-12-14）
- [Event Tracing (ETW)](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)（访问于 2026-12-14）
- [EnableTraceEx2 function](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2)（访问于 2026-12-14）
- [ControlTraceW function](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-controltracew)（访问于 2026-12-14）
- [logman](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logman)（访问于 2026-12-14）
- [WPR command-line options](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options)（访问于 2026-12-14）
- [tracerpt](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tracerpt)（访问于 2026-12-14）
- [Impair Defenses: Indicator Blocking (T1562.006)](https://attack.mitre.org/techniques/T1562/006/)（访问于 2026-12-14）
