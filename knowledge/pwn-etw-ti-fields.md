---
title: CTF Pwn - ETW-TI 事件字段规避
categories: ["pwn"]
topics: ["ETW-TI 事件与字段布局", "ALLOCVM/PROTECTVM 的地址与保护字段", "三组主体字段与关联键", "字段裁剪与事件缺口", "内核回调与用户态可见性"]
signals: ["需要判断动作会不会产生 ETW-TI 事件", "内存分配事件里的 BaseAddress/RegionSize 被重点关注", "同一地址反复改保护产生多条 PROTECTVM", "事件缺失但内存页已经可执行", "需要评估检测方是否在消费 Threat-Intelligence", "清单里找不到 CREATE_THREAD 事件", "PROTECTVM 的 LastProtectionMask 形成保护链", "V1/V2/V3 字段宽度不一致"]
load_when: "当题目或对抗场景涉及 ETW-TI 的 ALLOCVM/PROTECTVM 事件、需要评估哪些内存动作会被记录、或要判断「事件缺口」是否等于「规避成功」时加载。"
---

# CTF Pwn - ETW-TI 事件字段规避

> **适用版本**：Windows 10 1809 – Windows 11 24H2/25H2（Threat-Intelligence provider 的 ALLOCVM/PROTECTVM 字段版本以清单为准，V2/V3 为后续追加）；清单取自 jdu2600 的 Windows10EtwEvents 仓库，字段名逐字保留。
> **最后更新**：2026-12-14
> **覆盖**：Threat-Intelligence provider 的事件编号与字段、ALLOCVM/PROTECTVM 的地址与保护语义、三组主体字段的关联方式、官方承认的事件丢失原因、以及「减少事件」与「事件缺失」的区别。
> **参考**：Microsoft-Windows-Threat-Intelligence 事件清单 TSV、Security-Mitigations 清单、Microsoft Learn 的 ETW 模型与内存 API 文档、Praetorian 关于 `NtContinue` 与上下文事件的实测。
> **边界**：只讨论字段语义与可见性，不提供内核驱动或消费端实现；策略查询与降级见 [pwn-mitigation-downshift.md](pwn-mitigation-downshift.md)，线程级动态代码豁免见 [pwn-acg-exemption.md](pwn-acg-exemption.md)，回调劫持见 [pwn-instrumentation-callback.md](pwn-instrumentation-callback.md)。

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

ETW-TI 的特别之处在于：事件由内核在系统调用路径上产生，用户态既不能关也不能改。因此「规避」在这里的真实含义只有两种——**减少事件数量**，或者**让事件缺少可用于关联的字段**；伪造字段不在选项内。

- 题目给出内存操作序列，问「哪几步会被记录」 → 按事件编号表逐条映射（分配=1/6，改保护=2/7，映射=3/8，读写=11/12/13/14） → 下一步：确认本地与远端变体的区别。
- 事件里 `BaseAddress` 与 `RegionSize` 明显是页对齐值 → 这是 ALLOCVM/PROTECTVM 的核心关联键 → 后续所有 PROTECTVM 都能被串到同一次分配上。
- 同一次分配后出现多条 `PROTECTVM`，且 `LastProtectionMask` 逐条变化 → 保护链被完整记录 → 想降噪就要合并保护变更，而不是反复改。
- 清单里找不到 `CREATE_THREAD` 类事件 → 创建线程本身不产生 TI 事件（这是清单事实，不是漏洞） → 但线程会作为 `CallingThreadId`/`TargetThreadId` 出现在别的事件里。
- 找不到「本地 QUEUEUSERAPC」事件，只有远端 4 号 → 本地 APC 队列在清单层面就是缺口 → 但别把它当成通用规避：其他动作仍会记录。
- 事件里的 `VaVadMmfName` 为空 → 该区域多为匿名分配；有值则是文件/section 映射 → 这是 V2 之后才稳定出现的字段，老事件读不到，别据此下结论。
- 同一 `BaseAddress` 先后出现 1 号与 2 号事件，且 `ProtectionMask` 从 `PAGE_READWRITE` 变为可执行 → 这是「分配后可执行化」的标准判定模式 → 降噪要从打断地址关联入手，而不是只减少事件条数。
- 用 `NtSetContextThread` 改上下文会产生 5 号事件，而 `NtContinue` 走 `KeContextToTrapFrame` 时不产生 → 这是「路径差异」而非「字段缺失」 → 结论要写成「该路径不触发该事件」，不能写成「ETW-TI 看不到上下文修改」。
- 事件流的 `SignatureLevel`/`SectionSignatureLevel` 是内核填的签名级别 → 未签名模块在这两个字段上直接暴露 → 想隐藏就得让动作发生在已签名主体里。
- 内存已可执行但没有任何 PROTECTVM → 先怀疑事件丢失（缓冲、消费者太慢、事件过大），再怀疑规避 → 官方文档明确列出四类丢失原因。
- 检测方报「同一地址先 ALLOCVM 后 PROTECTVM 到可执行」 → 这正是关联分析的典型模式 → 规避要从「打断地址关联」入手，而不是从「隐藏 API」入手。
- 想确认检测层是否存在 → 观察系统是否有 Analytic 会话、是否有高权限消费者；普通用户态进程读不到 TI 事件 → 这也意味着「没看到事件」不等于「没被记录」。

## 核心知识点

### 事件模型：内核侧产生，高权限消费

Threat-Intelligence 是 Analytic 通道的 provider，事件由内核在系统调用路径里写入，符号以 `EtwTiLog*` 命名（如 `EtwTiLogAllocExecVm`、`EtwTiLogProtectExecVm`、`EtwTiLogMapExecView`、`EtwTiLogSetContextThread`、`EtwTiLogInsertQueueUserApc`、`EtwTiLogReadWriteVm`）。这决定了三件事：

1. 用户态 patch 不掉产生点——`ntdll` 里的 hook 只能改「用户态看到的调用」，改不了内核里的记录；
2. 事件字段由内核填写，用户态无法伪造；
3. 消费需要足够权限（管理员/SYSTEM 级别的会话），普通进程订阅不到，所以「本机看不到事件」不等于「没有事件」。

### ALLOCVM 与 PROTECTVM 的字段语义

清单里这两类事件是核心，字段按语义分组：

- `BaseAddress`：本次操作的起始地址，页对齐；跨事件关联的主键。
- `RegionSize`：区域大小。V1/V2 里是指针宽度，V3 提升为 `UInt64` 并追加 `TargetAddress` 与 `FullRegionSize`——同一语义在不同版本里宽度不同，解析时必须按事件版本选类型。
- `AllocationType`：分配类型（提交/保留/映像），决定这次操作是「新占地址」还是「在已有区域上动作」。
- `ProtectionMask`：本次请求的保护值；`LastProtectionMask` 只在 PROTECTVM 上出现，是「改之前是什么」。
- `OperationStatus`：READVM/WRITEVM 才有，记录操作是否成功；ALLOCVM/PROTECTVM 的成功与否要看 `ProtectionMask` 是否真的生效。

规避视角的关键结论：**内核记录的是「这次系统调用做了什么」，不是你「打算做什么」**。一次 `VirtualProtect(PAGE_EXECUTE_READ)` 就是一条 PROTECTVM，无论你之前做了多少铺垫。

### 三类内存事件的字段对照

同样落在同一个 `BaseAddress` 上，ALLOCVM、PROTECTVM、MAPVIEW 记录的重点并不相同：

| 维度 | ALLOCVM（1/6/21/26） | PROTECTVM（2/7/22/27） | MAPVIEW（3/8/23/28） |
|---|---|---|---|
| 主键 | BaseAddress + AllocationType | BaseAddress + ProtectionMask | BaseAddress + RegionSize |
| 前态字段 | 无 | LastProtectionMask | 无（区域来自 section） |
| 语义 | 新占地址或提交 | 修改既有区域的保护 | 把 section 映射进地址空间 |
| 版本差异 | 本地/远端成对 | V2 增七个 VaVad 字段，V3 改 RegionSize 宽度 | 本地/远端成对 |

对照的用途是判断「两条事件是不是同一个动作」：ALLOCVM 的 `AllocationType` 若为保留（reserve），后续 PROTECTVM 只改保护、不改变占用；MAPVIEW 的区域大小由 section 决定，`RegionSize` 往往等于映射大小而非分配粒度。把三者混在一起按地址聚合，会把「映射」误判成「分配」。

### 三组主体字段与关联键

每个内存事件都带三组主体：`CallingProcess*`、`TargetProcess*`、`OriginalProcess*`，每组含 `ProcessId`、`CreateTime`、`StartKey`、`SignatureLevel`、`SectionSignatureLevel`、`Protection`；线程侧有 `CallingThreadId`/`CreateTime` 与 `TargetThreadId`/`CreateTime`。

这组字段的实战意义在于「跨进程动作无法隐身」：如果 A 进程去操作 B 进程的内存，事件里同时出现 A（Calling）与 B（Target），`OriginalProcess` 还会保留最初的请求者。关联键不是 PID（会复用），而是 `StartKey` + `CreateTime` 的组合；只用 PID 做关联会在进程重启后把两条无关事件串在一起。

`SignatureLevel`/`SectionSignatureLevel` 是另一个隐性判据：未签名模块、低完整性模块在这两个字段上很难伪装，因为值来自内核的映像验证结果。

### 字段裁剪与事件缺口：哪些是版本差异，哪些是真的没有

「字段裁剪」要分三种情况，混为一谈会得出错误结论：

1. **版本差异**：PROTECTVM V1→V2 增加了 `VaVadQueryResult`、`VaVadAllocationBase`、`VaVadAllocationProtect`、`VaVadRegionType`、`VaVadRegionSize`、`VaVadCommitSize`、`VaVadMmfName` 七个 Vad 相关字段；V3 再把 `RegionSize` 提为 `UInt64` 并加 `TargetAddress`、`FullRegionSize`。老解析器读新事件会漏字段，新解析器读老事件会读到 0——这是「看起来字段被裁了」的最常见原因。
2. **清单缺口**：清单里没有 `CREATE_THREAD` 事件，也没有本地 `QUEUEUSERAPC` 事件（只有远端 4 号与内核调用者 24 号）。这些是「本来就不记录」，不是「被规避掉了」。
3. **传输丢失**：Microsoft Learn 的 ETW 文档明确列出四类丢事件原因——事件总大小超过 64K、ETW 缓冲小于事件、实时消费者跟不上、写盘磁盘太慢。这类缺口是**不确定**的，不能拿来当稳定手段。

### 规避的现实边界：不能伪造，只能减少与错位

在字段由内核填写的前提下，可操作的空间只有三处：

- **减少事件数量**：一次分配反复使用，避免「分配→改保护→释放」循环；把多次保护变更合并成一次；用已有的可执行区域而不是新建。
- **打断关联**：让后续动作不再落在同一个 `BaseAddress` 上（区域拆分/重映射），使「同一地址先分配后改保护」的链断掉；代价是产生新的映射事件。
- **换路径**：某些路径不产生某类事件（如 `NtContinue` 设调试寄存器不触发 `EtwTiLogSetContextThread`），但会留下别的痕迹（硬件断点行为、后续异常）。

反过来说，任何「改字段」「关 provider」「让内核不记录」的方案，在没有驱动/内核权限时都不成立；CTF 里如果题目暗示能做到，通常是给了驱动或内核原语，而不是用户态能完成的事。

三层记录的取舍也值得写进题解：策略层回答「允不允许」，事件层回答「做过没有」，调用栈/行为层回答「是不是这个主体做的」。只压事件层而不处理另外两层，等于把成本转移而不是消除；如果只能改一层，优先让动作发生在「本来就该这样」的已签名主体里，因为主体字段比时间字段更难解释。

### 时效性：当前版本窗口与失效分层

- **可用（全窗口）**：ALLOCVM/PROTECTVM 的本地/远端事件在 Win10 1809 之后的 Threat-Intelligence 清单里稳定存在；V2/V3 字段为后续追加。
- **条件可用**：`NtContinue` 不触发上下文事件这一点在 2025 年的公开实测中成立（Praetorian，2025-01-23），但它只覆盖「设置调试寄存器」这条路径，不覆盖内存事件。
- **已封堵**：「ETW-TI 靠用户态 patch `ntdll` 就能关」的叙事，随着 provider 落在内核侧而失效；patchless 方案改写的是 `NtTraceEvent`/`AmsiScanBuffer` 的返回值，不是 ETW-TI 自身的记录。
- **被取代**：早期「事件缺失=规避成功」的判断，正被「版本差异 + 清单缺口 + 传输丢失」三分法取代；2024–2026 的检测侧更倾向做「地址复用 + 时间序列」关联，而不是数事件条数。
- **边界提醒**：内核态 shadow stack 与调用栈归因的研究（2025）让「只改返回地址」的路径成本上升，ETW-TI 只是多层记录中的一层。
- **条件可用**：`VaVadMmfName` 等 V2 字段只在新版本事件里出现，想用它区分「匿名 vs 映射」必须先确认字段存在，否则会把「没有值」误读成「匿名」。
- **被取代**：单看 `ProtectionMask` 判断可执行性的做法，正被「保护链 + 页类型 + 时间序列」的组合判断取代，因为单字段太容易在不同路径下产生歧义。

## 攻击链与解题流程

### Step 1 判定检测层是否存在

**目的**：先确认目标是否在消费 Threat-Intelligence，避免为不存在的检测做无用功。

**命令**：检查系统上是否有 Analytic 会话与高权限消费者（`logman query -ets` 列出会话；ETW-TI 会话通常以 `EtwTi` 相关名称或私有 GUID 出现）。这一步需要管理员权限，普通权限只能看到部分会话。

**失败分支**：`logman` 报权限不足 → 说明你处在低权限上下文，无法判断；此时按「有检测」处理；会话列表为空但事件仍缺失 → 大概率是传输丢失而不是没有记录。

### Step 2 把计划动作映射到事件号

**目的**：在动手前就知道会产生哪些记录，避免「以为只有一条、实际五条」。

**命令**：按清单对照：

```text
分配可执行内存（本地）      -> 6 ALLOCVM6        （远端 -> 1）
改保护为可执行（本地）      -> 7 PROTECTVM7      （远端 -> 2）
映射可执行视图（本地）      -> 8 MAPVIEW8        （远端 -> 3）
向目标进程写内存            -> 12 WRITEVM         （远端 -> 14）
读目标进程内存              -> 11 READVM          （远端 -> 13）
改线程上下文                -> 5 SETTHREADCONTEXT（远端）
向线程插 APC                -> 远端 4 / 内核调用者 24（本地无对应事件）
挂起/恢复线程               -> 15 / 16
挂起/恢复/冻结/解冻进程     -> 17 / 18 / 19 / 20
本地 APC 入队              -> 清单无事件（4/24 只覆盖远端与内核调用者）
创建线程                   -> 清单无事件
驱动/设备加载              -> 29 / 30 / 31 / 32（DriverName、DeviceName、CodeIntegrityOption）
令牌模拟/恢复              -> 33 / 34 / 36
```

内核调用者变体（21–28）与驱动/设备事件（29–32）另算，它们的关键字带 `_KERNEL_CALLER`。

**失败分支**：映射与实际事件对不上 → 先核对事件版本（V1/V2/V3），再核对「本地/远端」；远端事件里的 `TargetProcessId` 才是被操作方，别拿 `CallingProcessId` 当目标。

### Step 3 设计降噪动作序列

**目的**：在满足功能的前提下把事件条数与关联强度压到最低。

**命令**：三条经验规则——(1) 分配一次、复用到底，避免「分配→释放→再分配」；(2) 保护变更合并，能一次 `VirtualProtect` 覆盖的区域不要拆成多次；(3) 需要改上下文时优先考虑不触发 5 号事件的路径，但要同时接受它留下的行为痕迹。

**失败分支**：复用区域导致内容串味 → 每次复用前显式清零/重写，别依赖页初始状态；合并保护导致部分区域权限过大 → 用 `VirtualQuery` 核对实际保护；换路径后功能异常 → 回退到 5 号事件路径，接受记录。

### Step 4 验证事件缺口

**目的**：区分「真的没记录」和「你没看到记录」。

**命令**：导出事件（JSONL/CSV）后用关联脚本按 `BaseAddress` 分组，检查是否存在「ALLOCVM → PROTECTVM 到可执行」的完整链；若链不完整，逐条排查版本、本地/远端、传输丢失。

**失败分支**：事件完全为空 → 消费权限不足或会话未启用，不能据此得出「无检测」；链存在但你预期没有 → 说明动作映射算错了，回到 Step 2。

### Step 5 评估残余信号

**目的**：即使事件被压到最少，仍有几个字段无法消除，需要在题解里明确写出来。

**命令**：检查三处——`StartKey`+`CreateTime`（主体身份）、`SignatureLevel`/`SectionSignatureLevel`（主体可信度）、时间相关性（分配与执行之间的间隔是否异常短）。这三处是关联分析的立足点，也是「降噪」无法覆盖的部分。

**失败分支**：主体字段显示的是代理进程 → 说明跨进程链路仍被完整记录，需要重新设计载体；时间间隔过于规律 → 行为检测更容易命中，考虑引入随机化延迟（但不要伪造事件）。

## 常见变体与绕过

- **单次分配复用**：一次 ALLOCVM 覆盖全部需求，后续只做读写，事件条数最少；失效条件是区域大小受限或需要不同保护。
- **保护变更合并**：用一次 PROTECTVM 覆盖相邻区域，减少 `LastProtectionMask` 链的长度；代价是权限粒度变粗。
- **映像映射替代匿名分配**：走 MAPVIEW（3/8），字段语义不同（区域来自 section），但仍有事件；失效条件是 CIG/ImageLoad 限制。
- **section 共享**：多进程共享同一 section，事件集中在映射时刻；失效条件是需要独立可写区域。
- **NtContinue 设调试寄存器**：不触发 5 号事件；失效条件是调试寄存器被清理、或行为侧监控硬件断点。
- **线程创建承载**：创建线程本身没有 TI 事件（清单缺口），但线程会在其他事件的 `CallingThreadId` 里出现；不要把它当成隐身。
- **内核调用者路径**：驱动侧操作产生 21–28 的 `_KERNEL_CALLER` 变体，仍被记录，只是主体字段不同；用户态拿不到这条路径。
- **本地 APC 缺口**：清单里没有本地 QUEUEUSERAPC 事件；但 APC 例程执行时的内存动作仍会记录，缺口只覆盖「入队」这一瞬间。
- **传输层干扰**：让实时消费者跟不上会导致丢事件，但这是不确定且高风险的，不能当稳定手段。
- **检测侧变体**：用 `BaseAddress` 复用 + 时间序列找「分配后极短间隔内改可执行」的模式；不依赖单条事件，抗降噪性最强。
- **区域拆分重映射**：把同一块逻辑拆成多个 `BaseAddress`，打断地址关联；代价是 ALLOCVM/MAPVIEW 条数上升，反而更容易被「事件总数」这一类启发式盯上。
- **预映射占位**：先映射一块大区域，再在内部切分子区使用，使 PROTECTVM 落在不同子地址上；失效条件是事件完整记录了区域大小。
- **延迟执行**：在分配与执行之间插入无关动作，弱化时间相关性；对基于地址的关联完全无效，只能对抗纯时间窗检测。

## 工具与脚本模板

- **jdu2600 的 manifest 仓库**：Threat-Intelligence 与 Security-Mitigations 的字段级清单，写解析器前先对表。
- **EtwExplorer**：浏览 provider 与事件 schema，确认事件版本与字段偏移。
- **SilkETW**：命令行 ETW 消费者，适合快速抓一段事件做验证。
- **PerfView / WPA**：图形化查看 ETW 会话，适合确认「会话到底有没有数据」。
- **logman**：`logman query -ets` 列会话，判断检测层是否在运行。
- **WPR/WPT**：采集系统级 trace，配合 WPA 观察内存事件的时间分布。
- **Process Hacker / System Informer**：查看目标进程的内存区域与保护，和事件里的 `BaseAddress` 对拍。
- **PE-sieve**：扫描私有可执行页，评估「没有事件」的区域是否真的干净。
- **自建消费者**：用 `TraceEvent`/`OpenTrace` 订阅 Analytic 会话（需高权限），把事件落成 JSONL。
- **关联脚本**（见下）：离线读 JSONL，按地址分组找 ALLOCVM→PROTECTVM 链。
- **解析器模板**：按事件版本切换 `RegionSize` 类型（V1/V2 指针宽度、V3 `UInt64`），避免读到 0。
- **会话缓冲调优**：把 Analytic 会话的缓冲与刷新间隔调大，可显著降低传输丢失，让「缺口」判断更可信。
- **时间线合并**：把 TI 事件、Security-Mitigations 事件与进程创建时间放到同一时间轴，是复现检测逻辑最快的办法。
- **字段字典**：把清单 TSV 的字段名与类型抄成一张表，解析器按表生成，避免手写偏移在版本切换时错位。

```python
# ti_correlate.py -- 只读：把导出的 ETW-TI 事件按 BaseAddress 分组，找保护升级链
# 用法: python ti_correlate.py events.jsonl
# 输入每行形如 {"EventId":7,"ProcessId":1234,"BaseAddress":"0x1f0000",
#               "RegionSize":"0x1000","ProtectionMask":"0x20","LastProtectionMask":"0x04"}
import json, sys
from collections import defaultdict

EXEC_BITS = 0x10 | 0x20 | 0x40 | 0x80   # PAGE_EXECUTE 家族的高位组合，按需扩展
ALLOC_IDS = {1, 6}
PROTECT_IDS = {2, 7}
MAPVIEW_IDS = {3, 8}

def as_int(v):
    return int(v, 16) if isinstance(v, str) else int(v)

def is_exec(mask):
    return bool(as_int(mask) & EXEC_BITS)

def main():
    if len(sys.argv) < 2:
        print("usage: ti_correlate.py events.jsonl"); return 1
    events = []
    with open(sys.argv[1], encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                ev["_addr"] = as_int(ev["BaseAddress"])
                ev["_line"] = lineno
                events.append(ev)
            except (KeyError, ValueError) as exc:
                print(f"[!] 第 {lineno} 行跳过: {exc}")
    events.sort(key=lambda e: (e["_addr"], e.get("EventId", 0)))

    by_addr = defaultdict(list)
    for ev in events:
        by_addr[ev["_addr"]].append(ev)

    chains = 0
    for addr, group in sorted(by_addr.items()):
        ids = {e.get("EventId") for e in group}
        if not (ids & ALLOC_IDS or ids & MAPVIEW_IDS):
            continue
        protect = [e for e in group if e.get("EventId") in PROTECT_IDS]
        exec_edges = [e for e in protect if is_exec(e.get("ProtectionMask", 0))]
        if not exec_edges:
            continue
        chains += 1
        print(f"0x{addr:x}: alloc/map={sorted(ids & (ALLOC_IDS | MAPVIEW_IDS))} "
              f"protect={[hex(as_int(e['ProtectionMask'])) for e in exec_edges]} "
              f"pids={sorted({e.get('ProcessId') for e in group})}")
        for e in group:
            print(f"    line={e['_line']} id={e.get('EventId')} "
                  f"last={e.get('LastProtectionMask', '-')} "
                  f"size={e.get('RegionSize', '-')}")
    print(f"[i] 可疑保护升级链: {chains} 条 / 事件 {len(events)} 条")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 把 V1/V2 的 `RegionSize` 当 64 位读，得到 0 | V3 才提升为 `UInt64`，老版本是指针宽度 | 按事件版本选解析宽度，用两条不同版本事件对拍 |
| 认为创建线程有 TI 事件 | 清单里没有 `CREATE_THREAD` 类事件 | 查清单事件编号表，确认「本来就不记录」 |
| 认为本地 APC 队列也被记录 | 只有远端 4 号与内核调用者 24 号 | 对照清单，区分「入队」与「例程执行时的内存动作」 |
| 用 PID 关联跨事件 | PID 会复用，重启后串线 | 改用 `StartKey` + `CreateTime` |
| 事件为空就判定无检测 | 消费权限不足或会话未启用 | `logman query -ets` 与会话状态交叉验证 |
| 把传输丢失当成规避成功 | 事件超过 64K、缓冲不足、消费者太慢都会丢 | 复跑并调整缓冲，观察是否稳定缺失 |
| 以为 `NtContinue` 整条路径都无事件 | 它只绕开上下文事件，内存事件照常记录 | 用同一序列分别走 `NtSetContextThread` 与 `NtContinue` 对比事件集合 |
| MAPVIEW 的 `RegionSize` 与分配大小不一致 | 映射大小由 section 决定，不等于分配粒度 | 用 `VirtualQuery` 读 `RegionSize` 与 `Type` 交叉确认 |

## 进阶方向

- **策略层与事件层的叠加**：先读策略位再判断事件面，见 [pwn-mitigation-downshift.md](pwn-mitigation-downshift.md)。
- **线程级动态代码豁免**：豁免后事件缺口如何呈现，见 [pwn-acg-exemption.md](pwn-acg-exemption.md)。
- **回调承载的执行**：不创建线程时的执行路径与可见性，见 [pwn-instrumentation-callback.md](pwn-instrumentation-callback.md)。
- **APC 路径的细节**：入队与执行的事件差异，见 [pwn-apc-variants.md](pwn-apc-variants.md)。
- **调用栈归因**：2025 年检测侧转向「调用栈能否走通」的判定，与字段关联互补；反射调用栈与调用栈伪造是后续方向。
- **消费端实现**：自建 Analytic 会话消费者并把事件落成时间线，是复现检测逻辑的最快方式。
- **消费端权限模型**：哪些主体能订阅 Analytic 会话、为什么低权限进程看不到，决定了「本地验证无事件」到底有多可信。

## 参考来源

- [Microsoft-Windows-Threat-Intelligence 事件清单（事件号与字段）](https://github.com/jdu2600/Windows10EtwEvents/blob/main/manifest/Microsoft-Windows-Threat-Intelligence.tsv)（访问于 2026-12-14）
- [Microsoft-Windows-Security-Mitigations 事件清单（相邻的缓解层记录）](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Security-Mitigations.tsv)（访问于 2026-12-14）
- [Praetorian：ETW-TI 与硬件断点（`NtContinue` 路径实测）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [Microsoft Learn：About Event Tracing（provider/consumer 模型与事件丢失原因）](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing)（访问于 2026-12-14）
- [Microsoft Learn：VirtualAlloc（分配语义与保护常量）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc)（访问于 2026-12-14）
- [Microsoft Learn：VirtualProtect（改保护语义）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)（访问于 2026-12-14）
- [Microsoft Learn：MapViewOfFile（映射视图路径）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile)（访问于 2026-12-14）
- [jdu2600/Windows10EtwEvents（清单仓库与事件收集说明）](https://github.com/jdu2600/Windows10EtwEvents)（访问于 2026-12-14）
