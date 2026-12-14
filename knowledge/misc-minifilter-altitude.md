---
title: "CTF Misc - 自注册 minifilter 与 Altitude 伪装"
categories: ["misc"]
topics: ["minifilter", "altitude", "fltregisterfilter", "fltmc", "filter-manager"]
signals:
  - 'fltmc filters 出现陌生 Filter Name，Altitude 落在 320000-329999 段却没有对应厂商签名'
  - 'fltmc instances -f <name> 只在系统卷挂载一个实例，而同类安全产品通常多卷多实例'
  - 'Services\<name> 的 Type 为 2 且 Group 属于文件系统过滤组，但 Publisher 信息为空或与驱动签名者不符'
  - 'Instances\<name>\Altitude 的 REG_SZ 值与 INF 中声明的不同，说明注册表被单独改过'
  - '某一进程打开指定文件返回 0xC0000034，而同目录其它文件正常，dir 也仍能看到该文件名'
  - '目录枚举正常但所有打开请求失败，说明只挂了 IRP_MJ_CREATE 的 pre-op'
  - 'filter 的 Frame 列为 0 而同组安全产品在非 0 frame，说明它不是通过正规安装进入 frame'
  - '驱动加载时间紧贴系统启动且没有 pnputil 安装记录，只剩 Services 键与 Instances 子键'
load_when: "加载本文的条件：需要在文件系统层对特定路径做「看起来不存在」、解释某文件打不开但目录仍在、从 fltmc 与 Services 注册表反推是否装了自研 minifilter、或 CTF 给出过滤驱动清单要求判断哪个是植入的时。"
---

# CTF Misc - 自注册 minifilter 与 Altitude 伪装

> **适用版本**：Windows 10 1507–11 25H2 / Server 2016–2025；Filter Manager（`fltmgr.sys`）接口自 Vista 起稳定；Windows 11 22H2 起新装机型默认开启 HVCI，未通过 WHQL 的内核驱动在加载阶段被拒。
> **最后更新**：2026-12-14
> **覆盖**：`FltRegisterFilter` 注册链与 `FLT_REGISTRATION` 字段、官方 altitude 段与真实产品取值、`IRP_MJ_CREATE` 上伪造 `STATUS_OBJECT_NAME_NOT_FOUND` 的原语与约束、`fltmc`/注册表/加载时序三类取证锚点。
> **参考**：Microsoft Learn 的 minifilter 加载顺序与 altitude 文档、`FLT_REGISTRATION` 与 `FltRegisterFilter` 参考、Project Zero 的 minifilter 漏洞研究、WDK 示例结构。
> **边界**：与 `knowledge/misc-windows-byovd.md` 的分工：它讲用已签名但存在漏洞的第三方驱动去摘链、杀进程、弱化 EDR；本文讲自己写一个合法的 minifilter 注册进 Filter Manager，用 altitude 与路径伪造达成「文件不存在」的效果，不涉及漏洞利用。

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

1. **陌生 filter 名**：`fltmc filters` 输出里出现非微软、非已知安全产品的 `Filter Name`，`Num Instances` 只有 1 且挂在系统卷。
2. **Altitude 与厂商不符**：该 filter 的 `Altitude` 落在 320000–329999（FSFilter Anti-Virus 段）或 400000–409999（FSFilter Top 段），但 `Get-AuthenticodeSignature` 的签名主体不是任何安全厂商。
3. **服务键组别异常**：`Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>'` 的 `Type=2`（文件系统驱动）、`Group` 为 `FSFilter Anti-Virus` 之类，但 `DisplayName`/`Description` 缺失或与 INF 不符。
4. **Altitude 双写不一致**：`HKLM:\SYSTEM\CurrentControlSet\Services\<name>\Instances\<instance>` 的 `Altitude` 值与 INF 里 `[Strings]` 段声明不同，说明有人改过注册表以调整顺序。
5. **加载早于安装**：`System` 日志里该驱动加载时间与 `6005` 启动事件相差在秒级，却找不到 `pnputil`/`setupapi.dev.log` 的安装记录，只剩服务键。
6. **打开失败但目录可见**：目标进程 `CreateFile` 返回 `0xC0000034`（`STATUS_OBJECT_NAME_NOT_FOUND`），`dir` 仍列出该文件名，`Get-ChildItem` 也正常，说明拦截点在 create 的 pre-op 而非目录枚举。
7. **只拦打开不拦读**：文件能被复制/读取的路径全部失败，但 `Get-Item`、`Get-FileHash` 之外的元数据查询正常，符合只注册 `IRP_MJ_CREATE` 的实现特征。
8. **Frame 为 0**：`fltmc filters` 的 `Frame` 列为 0，而同组正规安全产品显示非 0，说明它未通过标准 frame 注册路径进入。
9. **卸载后残留**：`fltmc filters` 已无该 filter，但 `Services\<name>` 键与 `Instances` 子键仍在，`ImagePath` 指向已删除文件；`fltmc instances -f <name>` 只有系统卷一个实例也是典型最小实现的旁证。

## 核心知识点

### 注册链：DriverEntry → FltRegisterFilter → FltStartFiltering

minifilter 不是靠 IRP 挂钩进来的，而是向 Filter Manager 注册自己，由 `fltmgr.sys` 在 I/O 栈里插入对应的 frame。最小注册序列：

1. `DriverEntry` 里填 `FLT_REGISTRATION`：`Size` 必须等于 `sizeof(FLT_REGISTRATION)`，`Version` 必须是 `FLT_REGISTRATION_VERSION`（版本不匹配直接 `STATUS_INVALID_PARAMETER`）。
2. 调 `FltRegisterFilter(DriverObject, &Registration, &FilterHandle)`，把回调表交给 Filter Manager。
3. 调 `FltStartFiltering(FilterHandle)` 才会真正开始收 I/O；**只注册不 start，`fltmc filters` 看不到**。
4. 卸载时 `FltUnregisterFilter(FilterHandle)`，并等待在途回调返回。

`FLT_REGISTRATION` 里的关键成员与作用：

| 成员 | 作用 | 写错的后果 |
| --- | --- | --- |
| `Size` / `Version` | 结构版本协商 | `FltRegisterFilter` 返回 `STATUS_INVALID_PARAMETER`，`DriverEntry` 失败，服务启动报 1053 |
| `Flags` | 是否支持卸载、是否被动加载等 | 置了不允许卸载，`fltmc unload` 报拒绝 |
| `ContextRegistration` | 每卷/每流/每文件的上下文类型 | 上下文大小写错，`FltAllocateContext` 返回 `STATUS_INSUFFICIENT_RESOURCES` |
| `OperationRegistration` | 注册哪些 IRP 的 pre/post 回调 | 数组末项未以 `IRP_MJ_OPERATION_END` 收尾，注册失败 |
| `InstanceSetupCallback` | 卷挂载时决定是否 attach | 返回错误会让该卷不挂 instance |

`InstanceSetupCallback` 还有一个少见的用途：官方文档说明 instance 定义（含 altitude）也可以在 `FLT_REGISTRATION` 结构的 `InstanceSetupCallback` 相关调用中指定，而不只来自 INF。这意味着 altitude 不必然写在 INF 的 `[Strings]` 段，注册表与 INF 不一致时要考虑代码内指定这条路径。

### Altitude 段与真实取值

Altitude 是「无限精度字符串」，按十进制数值比较：**数值越大越靠上（离文件系统越远），I/O 请求先经过它**。官方分段如下（同段内数值大的在上）：

| Load order group | Altitude 区间 | 段含义 |
| --- | --- | --- |
| Filter | 420000–429999 | 最后加载，挂得离文件系统最远 |
| FSFilter Top | 400000–409999 | 必须位于所有 FSFilter 之上 |
| FSFilter Activity Monitor | 360000–389999 | 观测与上报文件 I/O |
| FSFilter Undelete | 340000–349999 | 恢复已删除文件 |
| FSFilter Anti-Virus | 320000–329999 | 文件 I/O 期间检测与清毒 |
| FSFilter Replication | 300000–309999 | 向远端复制数据 |
| FSFilter Continuous Backup | 280000–289999 | 向备份介质复制 |
| FSFilter Content Screener | 260000–269999 | 阻止特定文件/内容创建 |
| FSFilter Quota Management | 240000–249999 | 增强配额 |
| FSFilter System Recovery | 220000–229999 | 维护系统完整性（如系统还原） |
| FSFilter Cluster File System | 200000–209999 | 跨网络的文件服务器元数据 |
| FSFilter HSM | 180000–189999 | 分级存储管理 |
| FSFilter Imaging | 170000–175000 | 虚拟命名空间（类 ZIP） |
| FSFilter Compression | 160000–169999 | 文件数据压缩 |
| FSFilter Encryption | 140000–149999 | 加解密 |
| FSFilter Virtualization | 130000–139999 | 路径虚拟化（如 LUA filter） |
| FSFilter Physical Quota Management | 120000–129999 | 按物理块计数配额 |
| FSFilter Open File | 100000–109999 | 已打开文件快照 |
| FSFilter Security Enhancer | 80000–89999 | 加固与增强 ACL |
| FSFilter Copy Protection | 60000–69999 | 介质带外数据检查 |
| FSFilter Bottom | 40000–49999 | 必须位于所有 FSFilter 之下 |
| FSFilter System | 20000–29999 | 系统保留 |
| FSFilter Infrastructure | <20000 | 系统保留，最先加载、最贴近文件系统 |

真实取值可直接用来做「像不像正规产品」的判断：`WdFilter` 约 328010（AV 段）、`FileInfo` 45000（Bottom 段）、`luafv` 135000（Virtualization 段）、`bindflt` 约 409800（Top 段）、`Wcifs` 约 189900（HSM 段）。一个自称杀毒却把 altitude 放在 120000 的 filter，行为与其声明不符。

伪装要点：**altitude 必须唯一**。同一 altitude 上再注册一个 filter，Filter Manager 会拒绝挂载（`fltmc` 里看不到，`System` 日志可能出现无对应服务的加载失败）。所以伪装不能直接抄 `WdFilter` 的 328010，要取同段内未被占用的数值，例如 328500 这类空档。

### 路径伪造：在 IRP_MJ_CREATE 上返回 STATUS_OBJECT_NAME_NOT_FOUND

原语很小：在 `PFLT_PREOP_CALLBACK_STATUS` 回调里对目标路径提前完成请求。

1. 取名字：`FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &NameInfo)`，再 `FltParseFileNameInformation` 拆出卷/路径/扩展名。
2. 匹配：用 `RtlEqualUnicodeString(&Name, &Target, TRUE)`（第二参数 `TRUE` 表示大小写不敏感）比较。用 `wcsicmp` 手写比较容易在长路径与非 ASCII 上出错。
3. 完成：`Data->IoStatus.Status = STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)`；`Data->IoStatus.Information = 0`；返回 `FLT_PREOP_COMPLETE`。

四个硬约束：

- **必须 `Information = 0`**。create 成功才写 `FILE_OPENED`/`FILE_CREATED` 之类的值，失败路径留非零会让调用方拿到矛盾结果。
- **只影响经过 FS 栈的打开**。对 `\\.\C:` 的 raw volume 读、以及其它 filter 在自己 post-op 里缓存的内容，这条拦截无效。
- **看不到上层 filter**。altitude 比你高的 filter 在你的 pre-op 之前拿到请求，它若已缓存或直接完成，你不会被调用。
- **自身也要能打开文件**。若要读配置或写日志，得用 `FltCreateFileEx` 或对自身进程 PID 放行，否则会把自己锁死。

对 EDR 的实际效果：EDR 用普通 `CreateFile` 打开目标文件时收到「不存在」，其扫描逻辑跳过；但 EDR 若改用目录枚举 + 卷直接读，或在自己的 minifilter 里以更高 altitude 先取到内容，则不受影响。这决定了它的适用范围是「对抗用户态按路径打开」而非「对抗一切检测」。

### fltmc 与注册表里的硬证据

两端对齐才能定性：

- **`fltmc filters`**：列为 `Filter Name`、`Num Instances`、`Altitude`、`Frame`。顺序即加载顺序，Altitude 汇总行是该 filter 各实例 altitude 的最小值呈现。
- **`fltmc instances -f <name>`**：列出每个卷的 `Volume Name`、`Altitude`、`Frame`，能看出是只挂系统卷还是全卷。
- **注册表**：`HKLM\SYSTEM\CurrentControlSet\Services\<name>` 的 `Type=2`、`Start`（0 boot / 1 system / 2 auto / 3 demand）、`Group`（如 `FSFilter Anti-Virus`）、`ImagePath`；`Instances\<instance>\Altitude` 是 REG_SZ，与 INF 声明应一致。
- **INF 侧**：`[Strings]` 段的 `Instance1.Altitude`、`[Instance]` 段的 `Altitude` 引用；`DefaultInstance` 决定默认实例名。
- **加载时序**：`System` 日志 6005/6006 标出启动边界，boot-start filter 的加载在 6005 之前完成，因此其「加载时间」实际体现在服务键与驱动对象的 `DriverStart`，不在事件日志里。

CTF 里最常见的矛盾组合：`fltmc filters` 有陌生项、`Services` 键有 `Type=2`、但 `setupapi.dev.log` 与 `oem*.inf` 都没有记录——指向「手工写服务键 + boot start」而非正规 INF 安装。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 自研 minifilter + altitude 伪装 | 条件可用 | Windows 10 1507 至 11 25H2 接口不变；但需要能加载未通过 WHQL 的驱动，见 L2 |
| L2 测试签名/自签驱动加载 | 窗口收窄 | Windows 11 22H2 起新装机型默认 HVCI，未通过 WHQL 的驱动被拒（`0xC0000428` / `577`）；需 `bcdedit /set testsigning on` 并关闭内存完整性，桌面水印是硬指标 |
| L3 同段 altitude 借用厂商数值 | 已失效 | altitude 必须唯一，抄 `WdFilter` 的 328010 会导致挂载失败；只能取段内空档 |
| L4 对 EDR 的路径级隐藏 | 仍然成立 | 2024–2026 的 EDR 用户态仍以 `CreateFile` 为主路径，伪造 name-not-found 有效；但改用卷直接读或自身 filter 缓存即可绕过 |
| L5 拦截 raw volume 访问 | 不可能 | minifilter 位于文件系统栈内，`\\.\C:` 直读不经由它；这不是版本问题而是架构边界 |
| L6 legacy filter（sfilter 风格） | 已失效 | 不再被推荐，`Frame` 为空、与 minifilter 混用时排序不可预期；历史题里才出现 |
| 仅历史题 | `FltRegisterFilter` 之前版本的 `Size` 常量 | 旧 WDK 样本的 `FLT_REGISTRATION_VERSION` 与现版本不兼容，编译后注册失败 |

判断顺序：先看目标机型是否开 HVCI（决定驱动能不能加载），再看 `fltmc` 里目标段有哪些已占用 altitude（决定伪装落点），最后看要拦的进程用的是 `CreateFile` 还是卷直读（决定手段是否有效）。

### 能力边界与 CTF 出题面

minifilter 能做什么、不能做什么，必须写清楚，否则题目条件会读错：

- **能**：在 IRP 级拦截 create/read/write/setinfo/directory-control；按进程、按路径、按扩展名条件化；对上层 filter 隐藏自身处理结果（返回 name-not-found 而不是拒绝访问）。
- **不能**：拦截已缓存的 Cache Manager 读（数据已在内存页里）；拦截高于自己 altitude 的 filter 的决策；拦截 raw volume I/O；阻止别人用另一个 minifilter 先看到文件。
- **副作用**：返回 `STATUS_OBJECT_NAME_NOT_FOUND` 而不改目录枚举，会造成「`dir` 有、打开没有」的不一致，这种不一致本身就是最强的检测信号。

典型出题面：给 `fltmc filters` 与 `Services` 注册表导出，问「哪个 filter 是植入的、它拦了什么」；或给一个「某文件 `dir` 可见但所有工具打不开」的现象，要求判定是 minifilter 路径伪造而非权限问题；或给驱动二进制，要求从 `FLT_REGISTRATION` 的 `OperationRegistration` 数组推断注册了哪些 IRP。

## 攻击链与解题流程

### Step 1 侦察：枚举 filter、实例与服务键

**目的**：建立「系统上现在有哪些 filter、各自 altitude 与挂载范围」的基线，避免与厂商产品混淆。

**命令**：

```cmd
fltmc filters
fltmc instances
```

```powershell
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
  ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.Type -eq 2 -and $p.Group -like 'FSFilter*') {
      [pscustomobject]@{ Name = $_.PSChildName; Group = $p.Group; Start = $p.Start; Image = $p.ImagePath }
    }
  } | Sort-Object Group
```

**失败分支**：

- `fltmc` 报「拒绝访问」：需要管理员；非提权上下文看不到实例明细。
- 服务键里有 `FSFilter*` 组但 `fltmc` 没有对应项：驱动未加载或 `FltStartFiltering` 未调用，转 `driverquery /v` 看 State。
- 同一 altitude 出现两行：其中一个是 legacy filter 或未正常 attach，`Frame` 列为空即是线索。

### Step 2 选 altitude 并确认空档

**目的**：挑一个段内未被占用的 altitude，既能伪装成目标段，又不触发唯一性冲突。

**命令**：

```powershell
# 只读：列出当前所有 filter 的 altitude，找目标段空档
fltmc filters | Select-String 'FSFilter|^[A-Za-z]'
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
  ForEach-Object {
    $inst = Join-Path $_.PSPath 'Instances'
    if (Test-Path $inst) {
      Get-ChildItem $inst | ForEach-Object {
        $alt = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Altitude
        if ($alt) { [pscustomobject]@{ Filter = $_.PSParentPath.Split('\')[-1]; Instance = $_.PSChildName; Altitude = $alt } }
      }
    }
  } | Sort-Object {[double]$_.Altitude}
```

**失败分支**：

- 目标段（如 320000–329999）已被填满：不要硬挤，向上取 Top 段或改用同段小数后缀（如 `328500.5`），小数是官方允许的写法。
- 取到与现有值相同的 altitude：加载后 `fltmc filters` 里没有该 filter，`System` 日志无对应服务，属静默挂载失败。
- 用了 `<20000` 的 Infrastructure 段：虽然能加载，但挂在最贴近文件系统处，看不到上层 filter 已处理的请求，行为与预期相反。

### Step 3 注册并挂载 filter

**目的**：让 filter 进入 Filter Manager 并被至少一个卷 attach，`fltmc` 能看到。

**命令**：

```text
# 结构提示，不提供可直接编译的完整驱动代码
DriverEntry:
  Registration.Size    = sizeof(FLT_REGISTRATION)
  Registration.Version = FLT_REGISTRATION_VERSION
  Registration.OperationRegistration = <IRP_MJ_CREATE pre-op 表，末项 IRP_MJ_OPERATION_END>
  FltRegisterFilter(DriverObject, &Registration, &g_FilterHandle)
  FltStartFiltering(g_FilterHandle)
```

```cmd
:: 已注册为服务时，可用 fltmc 手工加载/卸载
fltmc load <name>
fltmc filters
```

**失败分支**：

- `DriverEntry` 返回非 0，服务启动报 1053：`FLT_REGISTRATION.Size` 与 `Version` 不匹配，按当前 WDK 头文件的 `FLT_REGISTRATION_VERSION` 对齐。
- `fltmc load` 报「找不到指定的服务」：服务键不存在，先用 INF 安装或 `sc create type= filesys`。
- 注册成功但 `fltmc filters` 无实例：`InstanceSetupCallback` 返回了错误，或 INF 未声明 `DefaultInstance`，导致没有卷 attach。

### Step 4 实现路径拦截并验证返回码

**目的**：确认只有目标路径受影响，返回码是 `0xC0000034` 而不是拒绝访问。

**命令**：

```powershell
# 验证端：从被拦进程视角观察打开结果
$p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c type C:\target\secret.txt' -PassThru -Wait
$p.ExitCode
```

```cmd
:: 对照：同目录其它文件应正常
type C:\target\normal.txt
dir C:\target
```

**失败分支**：

- 返回 `0xC0000022`（拒绝访问）而不是 `0xC0000034`：pre-op 里返回了 `FLT_PREOP_COMPLETE` 但 `IoStatus.Status` 设成了 `STATUS_ACCESS_DENIED`，语义完全不同，检测特征也不同。
- 所有文件都打不开：匹配逻辑写成了无条件完成，检查 `RtlEqualUnicodeString` 的比较对象是否为空。
- `dir` 也看不到文件：改动影响到了 `IRP_MJ_DIRECTORY_CONTROL`，说明注册的回调表串了，或对其他 minifilter 的 post-op 做了处理。

### Step 5 卸载与痕迹对账

**目的**：正常摘除 filter，并确认哪些痕迹无法消除（CTF 里用于反推）。

**命令**：

```cmd
fltmc unload <name>
```

```powershell
fltmc filters | Select-String '<name>'
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>' -ErrorAction SilentlyContinue |
  Select-Object ImagePath, Start, Group, Type
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>\Instances' -ErrorAction SilentlyContinue
```

**失败分支**：

- `fltmc unload` 报「设备正在使用」：有实例仍 attach 或有句柄未释放，先 `fltmc detach <volume>` 再卸载。
- 卸载后服务键仍在：属正常残留，`Start` 值决定下次开机是否重新加载，取证时必须读它。
- 卸载后 `fltmc filters` 排序变化：altitude 空档被释放，前后两次 `fltmc filters` 的 diff 能证明「曾经有过一个 filter」。

## 常见变体与绕过

### 变体 1：只挂 IRP_MJ_CREATE

只注册 create 的 pre-op，不碰 read/write。机制差异：开销最小、行为最像「文件不存在」。检测差异：`dir` 正常而打开失败的组合本身就是特征；ProcMon 里能看到 create 在 pre-op 阶段被完成。

### 变体 2：按请求进程条件化

用 `FltGetRequestorProcessId` 取 PID，只对特定进程返回 name-not-found。机制差异：其它进程完全无感，EDR 只在扫描时被误导。检测差异：同一文件不同进程打开结果不同，是极强的矛盾点。

### 变体 3：用 FLT_FILE_NAME_OPENED 取短名

改用 `FLT_FILE_NAME_OPENED` 而非 `NORMALIZED` 拿路径。机制差异：更快，拿到的是调用方传入的路径形式（可能是 8.3 短名或相对路径）。检测差异：短名路径不匹配会导致漏拦，用长路径打开即可绕过。

### 变体 4：按扩展名或目录前缀拦

不比对完整路径，只比对扩展名或目录前缀。机制差异：规则简单、命中面大。检测差异：改个扩展名或换目录就能绕过，题目里常作为「不完整实现」的线索。

### 变体 5：altitude 落在 Activity Monitor 段

放到 360000–389999，伪装成「只观测不上报」的监控类产品。机制差异：比 AV 段更靠上，能先于多数安全产品看到请求。检测差异：该段的正规产品都有明确厂商与数字签名，无签名者即为异常。

### 变体 6：用小数 altitude 抢占缝隙

在厂商已占用值后追加小数（如 `328010.5`）。机制差异：官方允许的写法，能精确插到某个产品上方。检测差异：`fltmc filters` 里出现带小数的 altitude，正规产品极少这样部署。

### 变体 7：配合 post-op 恢复

pre-op 放行真实打开，post-op 里改结果。机制差异：对某些 filter 更隐蔽，因为看到的是「打开成功后被改写」。检测差异：`IoStatus` 在 post-op 被改写会与底层 filter 的记录冲突，ETW 的 file I/O 事件里能看出。

### 变体 8：只对指定卷 attach

`InstanceSetupCallback` 里只对系统卷返回成功。机制差异：其它卷完全无过滤，行为面最小。检测差异：`fltmc instances -f <name>` 只有一个卷，而同类产品通常全卷。

### 变体 9：借用合法安全产品的 altitude 段做共存

与某安全产品同段但不同值，让 `fltmc filters` 排序看起来自然。机制差异：靠排序混淆视听。检测差异：同段内出现两个厂商不明的 filter，与「同厂商多组件」的正常形态不同。

## 工具与脚本模板

1. **fltmc.exe**：`filters`、`instances`、`load`、`unload`、`detach`、`volumes`；参数以 `fltmc /?` 为准。
2. **WinDbg**：`!fltkd.filters`、`!fltkd.filter <addr>`、`lm` 定位 fltmgr 与各 filter 的模块基址。
3. **Process Monitor**：过滤 `Operation is CreateFile` 与 `Result is NAME NOT FOUND`，对照文件是否真实存在。
4. **Driver Verifier**：对自研 filter 开标准校验，抓 IRQL、内存与句柄误用。
5. **sigcheck**：`-i` 查 filter 驱动的签名链，快速区分厂商产品与自签样本。
6. **infverif.exe**（WDK）：校验 INF 的 `[Instance]`/`Altitude` 声明是否合法。
7. **sc.exe / driverquery**：`sc qc <name>` 看 `TYPE`、`START_TYPE`、`GROUP`；`driverquery /v` 看 `State`。
8. **OSR Driver Loader**：图形化加载/卸载测试驱动，避免反复写 INF。
9. **DebugView / ETW**：接 `Microsoft-Windows-FilterManager` 提供程序，看 attach/detach 事件。
10. **API Monitor**：观察用户态 `CreateFile` 的返回值与 `NTSTATUS`，区分 name-not-found 与 access-denied。
11. **WDK minifilter 示例**：`SwapBuffers`/`Scanner` 等官方示例是最小骨架的对照基准。
12. **只读核查脚本**（PowerShell，仅枚举）：

```powershell
# 只读：汇总文件系统过滤驱动、实例 altitude 与签名状态
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue |
  ForEach-Object {
    $svc = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($svc.Type -ne 2 -or $svc.Group -notlike 'FSFilter*') { return }
    $inst = Join-Path $_.PSPath 'Instances'
    $alts = @()
    if (Test-Path $inst) {
      Get-ChildItem $inst -ErrorAction SilentlyContinue | ForEach-Object {
        $a = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Altitude
        if ($a) { $alts += $a }
      }
    }
    $img = $svc.ImagePath -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    $sig = if ($img -and (Test-Path $img)) { (Get-AuthenticodeSignature $img).Status } else { 'n/a' }
    [pscustomobject]@{ Name = $_.PSChildName; Group = $svc.Group; Start = $svc.Start; Alts = ($alts -join ','); Sig = $sig }
  } | Sort-Object Group | Format-Table -AutoSize

'== fltmc filters =='
fltmc filters
```

> 脚本只读注册表、调用 `fltmc filters` 与 `Get-AuthenticodeSignature`；不加载、不卸载、不改 altitude，用于先筛出可疑 filter 再进 Step 2 精查。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 只注册不 start | `fltmc filters` 无该 filter，驱动却已加载 | 未调用 `FltStartFiltering` | `driverquery /v` 看 State 为 Running 但 fltmc 无项 |
| 抄厂商 altitude | 加载后静默失败，日志无记录 | altitude 必须唯一 | 比对 `fltmc filters` 现有值，取段内空档 |
| `FLT_REGISTRATION` 版本错 | 服务启动报 1053，`DriverEntry` 失败 | `Size`/`Version` 与头文件不匹配 | 对齐当前 WDK 的 `FLT_REGISTRATION_VERSION` |
| 返回拒绝访问而非不存在 | 目标进程拿到 `0xC0000022` | `IoStatus.Status` 设错 | 用 API Monitor 看实际 NTSTATUS |
| 忘了清零 Information | 调用方拿到矛盾结果，行为不稳定 | create 失败路径 `Information` 非零 | pre-op 里显式置 0 |
| 大小写敏感比较 | 换个大小写就能打开被拦文件 | 用了 `wcsicmp` 或默认比较 | 改用 `RtlEqualUnicodeString(..., TRUE)` |
| 拦到自己 | 日志/配置读不到，filter 行为异常 | 未对自身 PID 放行 | 加 `FltGetRequestorProcessId` 白名单 |
| 以为能拦卷直读 | 目标文件仍被读到 | minifilter 在 FS 栈内，raw I/O 不经过 | 用 `\\.\C:` 直读测试，观察是否被拦 |

## 进阶方向

- **Filter Manager 内部结构**：用 `!fltkd` 系列扩展读 `FLT_FILTER`/`FLT_INSTANCE`/frame 链表，理解 altitude 如何映射到 frame 顺序。
- **回调表逆向**：对现成驱动二进制定位 `FLT_REGISTRATION` 的 `OperationRegistration` 数组，静态推断它拦截了哪些 IRP，不依赖运行。
- **与 ETW 的交叉验证**：接 `Microsoft-Windows-Kernel-File` 提供程序，对比 user-mode 看到的结果与内核 file I/O 事件，判断拦截发生在哪一层。
- **altitude 冲突实验**：构造两个同 altitude 的 filter，观察哪个挂载成功、失败方留下什么日志，确定唯一性检查的确切时机。
- **与 BYOVD 的边界**：研究「用已签名的合法 filter 卸载 EDR 的 filter」与「自研 filter 覆盖 EDR 视野」两种路线的痕迹差异，衔接 `knowledge/misc-windows-byovd.md`。
- **HVCI 下的加载失败谱**：系统化记录不同签名状态下 `FltRegisterFilter` 之前的加载失败返回码，建立「签名 → 错误码」对照表。

## 参考来源

- [Microsoft Learn — Load order groups and altitudes for minifilter drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/load-order-groups-and-altitudes-for-minifilter-drivers)（访问于 2026-12-14）
- [Microsoft Learn — Allocated altitudes](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/allocated-altitudes)（访问于 2026-12-14）
- [Microsoft Learn — Loading and unloading a minifilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/loading-and-unloading)（访问于 2026-12-14）
- [Microsoft Learn — Creating an INF file for a minifilter driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)（访问于 2026-12-14）
- [Microsoft Learn — FLT_REGISTRATION structure](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/ns-fltkernel-_flt_registration)（访问于 2026-12-14）
- [Microsoft Learn — FltRegisterFilter function](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltregisterfilter)（访问于 2026-12-14）
- [Microsoft Learn — Filter Manager and minifilter driver architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-and-minifilter-driver-architecture)（访问于 2026-12-14）
- [Google Project Zero — Hunting for bugs in Windows mini-filter drivers](https://projectzero.google/2021/01/hunting-for-bugs-in-windows-mini-filter.html)（访问于 2026-12-14）
