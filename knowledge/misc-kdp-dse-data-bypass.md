---
title: "CTF Misc - KDP 与 DSE 数据型绕过"
categories: ["misc"]
topics: ["kdp", "dse", "ci.dll", "hvci", "driver-signature"]
signals: ["启用 VBS 的机器上写 ci!g_CiOptions 后回读值不变且 NtLoadDriver 仍返回 0xC0000428", "写入内核全局后立即 CRITICAL_STRUCTURE_CORRUPTION (0x109) 或 VBS 违规错误检查", "Win32_DeviceGuard 的 SecurityServicesRunning 含 2 且 VirtualizationBasedSecurityStatus=2", "ci.dll 代码节与磁盘映像一致（!chkimg 无差异）但 DSE 已被关闭", "内存中的 WDAC 策略副本与磁盘 SiPolicy.p7b 的选项位不一致", "未签名驱动加载成功但 CodeIntegrity 日志里只有更早的一次验证事件", "CodeIntegrity/Operational 出现 3033 或 3077 并带有映像路径与哈希", "驱动文件 Get-AuthenticodeSignature 返回 NotSigned 但 driverquery 显示 Running"]
load_when: "加载本文的条件：需要在启用了 VBS/HVCI 的 Windows 上解释「为什么改 g_CiOptions 无效」、判断某次驱动加载绕过发生在数据面还是代码面、或 CTF 给出未签名驱动已加载却查不到代码补丁时。"
---

# CTF Misc - KDP 与 DSE 数据型绕过

> **适用版本**：Windows 10 20H1（19041）–Windows 11 25H2 的 client 版；KDP 依赖 VBS/Secure Kernel，未开 VBS 的机器退化为传统 DSE；Server 2019–2025 同族行为一致。
> **最后更新**：2026-12-14
> **覆盖**：KDP 的 SLAT 只读机制、`MmProtectDriverSection` 与 KDP 池、`ci.dll` 的代码面/全局面/策略数据面/哈希缓存面、`SystemCodeIntegrityInformation` 判读、数据型绕过的四条路径与残留。
> **参考**：Microsoft 安全博客的 KDP 发布文、WDK 的 `MmProtectDriverSection` 文档、windows-internals 对 KDP 池的拆解、HVCI 文档、phnt 的结构定义。
> **边界**：与 `knowledge/reverse-driver-signing-bypass.md`（讲 DSE 校验链的整体绕过路线与历史 payload）、`knowledge/reverse-hvci-patchguard-bypass.md`（讲 HVCI/W^X 与 PatchGuard 的对抗面）分工：它们讲「怎么把校验函数弄失效」，本文只讲 KDP 生效之后「改代码先死、改数据才有戏」这一层的对象选择、写入约束与取证判据。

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

1. **关不掉 DSE**：在启用 VBS 的机器上用内核写 `ci!g_CiOptions`，`!dd` 回读值仍是原值，随后 `NtLoadDriver` 依然返回 `0xC0000428`（`STATUS_INVALID_IMAGE_HASH`）；说明目标页被 KDP 以 SLAT 置只读，写入被静默丢弃或触发故障。
2. **一写就崩**：写入后立刻 `CRITICAL_STRUCTURE_CORRUPTION (0x109)`，或出现与 VBS 相关的错误检查；前者是 PatchGuard 周期校验命中，后者是安全内核侧违规，两者时间尺度不同（分钟级 vs 立即）。
3. **HVCI 在跑**：`Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard` 的 `SecurityServicesRunning` 含 `2`、`VirtualizationBasedSecurityStatus=2`；`msinfo32` 的「基于虚拟化的安全性」显示「正在运行」。
4. **代码页确实只读**：WinDbg 里 `!address ci!CiValidateImageHeader` 的 `Protection` 不含可写位，`!chkimg ci` 与磁盘 `ci.dll` 无差异 → 没有人做过 inline patch，DSE 失效只能来自数据面。
5. **策略数据不一致**：`ci!g_CipPolicy` 的选项位与磁盘 `C:\Windows\System32\CodeIntegrity\SiPolicy.p7b` 解出的策略不一致，说明内存里的策略副本被改过（或策略被热更新而未重启）。
6. **加载成功但无验证记录**：未签名驱动 `driverquery /v` 显示 `Running`，而 `CodeIntegrity/Operational` 里没有与之对应的成功/失败记录，只有更早一次针对同哈希的验证事件 → 命中 `ci!g_KernelHashBucketList`。
7. **事件面**：`Microsoft-Windows-CodeIntegrity/Operational` 出现 3033（映像未通过签名校验）或 3077（WDAC 阻止）；3033 事件文本带映像路径、哈希与签名者，是判断「拦在 CI 还是在 WDAC」的第一手材料。
8. **注册表口径对不上**：`HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy` 的 `PolicyGuid`/`WhqlSettings` 与 `SystemCodeIntegrityInformation` 返回的 `CodeIntegrityOptions` 位掩码互相矛盾，说明有人改了内存态或改完又回滚了文件态。
9. **启动配置旁证**：`bcdedit /enum {current}` 里 `testsigning`、`nointegritychecks` 均为 `Off`，Secure Boot 为 `On` → 已排除「改启动项」这条最容易的路，剩下的只能是内存路径。
10. **签名链断在本地而不是上游**：驱动文件 `Get-AuthenticodeSignature` 返回 `NotSigned`/`HashMismatch`，但同一机器上另一份同名驱动能正常加载，说明差异在本地策略/缓存，不在证书链本身。

## 核心知识点

### KDP 的机制：从 VBS 到 SLAT 只读

Kernel Data Protection 由 Microsoft 在 2020-07-08 公布，随 Windows 10 20H1（19041）落地。它的目标不是「阻止代码执行」，而是「阻止对安全敏感数据的写」：受保护页在 VTL0（普通内核）侧被 hypervisor 的二级地址转换（SLAT）标成只读，写入会触发 SLAT 违规，而不是返回一个普通的 `STATUS_ACCESS_DENIED`。

- **静态 KDP**：驱动在自己的初始化路径里调用 `MmProtectDriverSection(PVOID AddressWithinSection, SIZE_T Size, ULONG Flags)`（声明在 `wdm.h`），把某个已映射的数据节按页置只读。约束是页必须属于该驱动的映像节、必须已映射、不能是分页或可丢弃节；`Flags` 目前保留为 0。
- **动态 KDP（KDP 池）**：Windows 11 之后以「KDP 池」取代原先的 Secure Pool。分配时使用一个专用的驱动节（节名 `KDPRO`），由安全内核在分配阶段登记只读，之后普通内核只能读。具体分配 API 与标志位随构建变化，以 windows-internals 的对照文章与实测为准。
- **保护粒度是页**：KDP 不认字段。一个 4 KB 页里只要有一个受保护变量，整页对 VTL0 只读；这也是为什么「只改 1 个 bit」的补丁在 KDP 机器上会连相邻的合法数据一起写失败。
- **与 HVCI 的分工**：HVCI 管的是「内核代码页只读 + W^X」，KDP 管的是「指定数据页只读」。两者叠加之后，传统 DSE 绕过的两条主干（改 `ci.dll` 代码、改 `g_CiOptions` 全局）同时被堵。
- **失败形态**：对受保护页的写在内核里通常表现为访问违例并升级为错误检查；如果攻击者用 `MmMapIoSpace`/MDL 之类的手段换一条映射再写，SLAT 仍然按物理页判定，照样拦。
- **谁受保护**：KDP 的名单由系统在启动时决定，不同构建保护的对象不同；公开讨论里最常被点名的就是 CI 的全局变量与策略数据，但「某台机器上这一页是否受保护」只能实测，不能按版本号推断。
- **不可逆性**：`MmProtectDriverSection` 只提供「置只读」，没有对应的解除 API；这也是 KDP 与 PatchGuard 的根本差异——PG 是事后检测，KDP 是事前拦截。

CTF 里这条机制的考法不是「让你真的关掉 KDP」，而是给你一台已经关掉 DSE 的机器，让你解释「为什么 `!chkimg` 干净、`g_CiOptions` 也是原值，但驱动就是加载成功了」。

判断顺序也固定：先看 VBS 是否在跑（决定静态 KDP 有没有生效的前提），再看目标页的 `!address` 属性（决定这一页是否真的被保护），最后才看写入结果。跳过前两步直接写，得到的结论通常是错的——写失败可能只是因为页号算错或符号解析到了另一个变量。

### ci.dll 的可写面：代码、全局、策略数据、哈希缓存

DSE 的判定全部发生在 `ci.dll` 里。把「可写面」按对象类型列清楚，才能判断哪条路在 KDP 机器上还活着：

| 面 | 具体对象 | 改动后的效果 | 2023–2026 状态 |
| --- | --- | --- | --- |
| 代码面 | `ci!CiValidateImageHeader` 首字节、`nt!MiCreateSection` 里的调用点 | 校验直接返回成功 | HVCI 下代码页只读，PG 校验命中 → 0x109 |
| 全局面 | `ci!g_CiOptions`（DWORD 位掩码） | 整体关闭 DSE | 开 VBS 的 20H1+ 被 KDP 静态保护 |
| 策略数据 | `ci!g_CipPolicy`（WDAC 策略的内存副本） | 放宽允许列表 / 关掉某类检查 | 强制模式下受保护，审计态常可写 |
| 哈希缓存 | `ci!g_KernelHashBucketList`（已验证映像缓存） | 未签名映像直接命中缓存 | 2019 后条目加校验，窗口收窄 |
| 调用者数据 | `_IMAGE_INFO`、`SECTION_IMAGE_INFORMATION`、`DriverObject->DriverSection` | 只影响自己这条加载路径 | 不改全局，隐蔽但用途有限 |
| 文件/目录 | `CatRoot2` 下的 `.cat` 目录 | 用目录签名替代嵌入签名 | 有效，见 `knowledge/misc-catroot2-trust-poisoning.md` |

判读要点：

- **代码面**：HVCI 开启时内核代码页在 VTL0 侧是只读的，改法只有「换映射」或「借一个能写代码页的内核漏洞」，两条都会在 PG 的代码页校验里留下 `0x109`。
- **全局面**：`g_CiOptions` 是位掩码，`0x0` 表示关闭、`0x6` 是常见的「DSE 开」取值；位定义随构建演进，写文章时不要把它当常量背，实测为准。
- **策略数据**：WDAC 策略在内存里有一份解析后的副本，改它等于改「允许什么」，不改「要不要校验」。审计模式下这份数据通常不受 KDP 保护，是实验环境里最容易验证的一条。
- **哈希缓存**：CI 会把「已验证通过的映像」按哈希缓存起来，后续同哈希映像走快路径。伪造缓存条目的前提是知道条目结构（含时间戳/大小等字段），公开实现多在 2019 年前，之后随着字段校验加强而收窄。

### g_CiOptions 与调用点：为什么「改代码」先死

DSE 的开关变量在历史上换过位置，这一点决定了老 payload 为什么在新机器上必然失败：

- Windows 7–8.1 时代：开关在 `nt!g_CiEnabled`，一个字节/布尔量，改完立刻生效。
- Windows 10 1607 起：CI 逻辑从 `ntoskrnl` 拆到 `ci.dll`，开关变成 `ci!g_CiOptions`，语义从「布尔」变成「位掩码」，还带上了 UMCI、HVCI、审计模式等位。
- Windows 10 20H1 起：开 VBS 的机器上 `g_CiOptions` 所在的页被 KDP 置只读，写操作不再改变量值；这条来自公开复现，具体哪些页进保护名单由启动时的系统决定，构建之间会变，以版本窗口为准。
- 无论哪个版本：`ci.dll` 的代码页都在 PatchGuard 的校验集合里，`CiValidateImageHeader` 被 inline patch 之后，PG 会在一个随机周期内以 `0x109` 结束系统。

「改代码」这条路的技术细节值得记住，因为它解释了为什么老 payload 是「改—用—恢复」三段式：

- 调用路径是 `NtLoadDriver` → `nt!MiCreateSection` → `ci!CiValidateImageHeader`（数据面还有 `CiValidateImageData`），校验点只在这两处；只要让其中一处返回 `STATUS_SUCCESS`，映像就会被映射。
- PG 是周期校验而非每次加载都校验，所以老技术在加载完成后把字节改回去，就能躲过下一次扫描；这个窗口的大小取决于 PG 的随机周期，不可预测。
- 一旦 HVCI 生效，代码页在 VTL0 侧只读，写代码页本身就成了「需要内核漏洞」的动作；即使写成功，W^X 与 PG 仍会在下一次扫描里发现。

因此「改代码」在 2023 年之后基本只剩两种情况可用：目标机没开 HVCI（老硬件、虚拟机未启用 VBS），或者攻击者本身握有一个能改写只读页的内核漏洞（此时问题已经从「免杀」变成「提权链」）。

对比之下，数据面的优势是**不改执行流**：`!chkimg` 干净、代码页哈希匹配、PG 不报警，唯一的痕迹是某个数据结构的值与「应该的样子」不符。

### 数据型绕过的四条路径

按可验证性从高到低排列，这四条都能在实验机上复现，且都不需要写代码页：

1. **策略数据放宽**：定位 `ci!g_CipPolicy`，把「强制」相关的选项位改成审计，或把某个 `Deny` 项从策略副本里摘掉。前提是这份副本没有被 KDP 覆盖（审计态、或策略由用户态热更新后的窗口）。验证方式是对比内存副本与磁盘策略的解析结果。
2. **哈希缓存注入**：向 `ci!g_KernelHashBucketList` 插入一条与目标映像匹配的条目。要点是条目里的映像大小、时间戳、校验和必须自洽，否则快路径会回落完整校验。验证方式是加载前后各查一次缓存链长度。
3. **目录签名替代嵌入签名**：不改 CI 的任何内存结构，而是让目标文件「变成」目录签名文件——前提是能把一份可信发布者签名的 `.cat` 放进 `CatRoot2` 并让哈希匹配。这条路把问题转给了信任库，细节见 `knowledge/misc-catroot2-trust-poisoning.md`。
4. **合法签名载体 + 数据侧隐藏**：直接用已签名的易受攻击驱动（BYOVD）做事，不碰 CI；再用 `PsLoadedModuleList` 摘链把驱动从枚举里藏掉，见 `knowledge/misc-systemmoduleinformation-hiding.md`。这条路不解决「加载」，只解决「加载之后不被看见」。

四条路径有三个共同前提，缺一条就做不下去：

- **目标结构不在 KDP 名单里**：策略副本、缓存链、目录文件三者中，只有前两者可能被保护；目录文件在磁盘上，不受 SLAT 约束。
- **有可用的内核写原语**：无论是借驱动漏洞还是借合法接口，写操作必须发生在 PASSIVE_LEVEL 且不被 EDR 的 `ObRegisterCallbacks` 拦下。
- **能回读验证**：写完必须能读回同一个地址，否则无法区分「写成功但被忽略」和「压根没写进去」。

判据：如果一次绕过之后 `SystemCodeIntegrityInformation` 的 `CodeIntegrityOptions` 仍然带 `0x1`（内核模式 CI 开启），却成功加载了未签名驱动，那几乎一定是路径 1/2/3 之一，而不是把 DSE 关了。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 版本/年份锚点 |
| --- | --- | --- |
| 改 `nt!g_CiEnabled` | 仅历史题 | Windows 10 1607 之后该变量不再是 DSE 开关；2016 年前的题面才会出现 |
| 改 `ci!g_CiOptions` | 条件可用 | 未开 VBS 的机器仍有效；开 VBS 的 20H1+ 被 KDP 拦，2024 年后新装机默认开 VBS |
| inline patch `CiValidateImageHeader` | 窗口收窄 | 无 HVCI 且能抢在 PG 周期前恢复时可用；HVCI 机器上写入即失败 |
| 改 WDAC 策略内存副本 | 条件可用 | 审计态、或策略热更新窗口内可写；强制模式通常受保护，2023 年后企业机型更严 |
| 哈希缓存注入 | 窗口收窄 | 条目校验加强后需要精确构造；公开工具多在 2019 年前，2024 年后成功率依赖构建 |
| 目录签名路径 | 仍然成立 | 依赖信任库而非 CI 内存，2025 年仍有公开案例（恶意 `.cat` + 可信发布者） |
| BYOVD + 枚举隐藏 | 仍然成立 | 2023–2026 的主流组合：签名过关、加载正常，只在枚举层做手脚 |
| 改启动项（testsigning/nointegritychecks） | 已失效 | Secure Boot 开启时无效；2015 年后出厂机器普遍开启 |

窗口判断顺序：先看 VBS/HVCI 状态（决定代码面与全局面是否可写），再看 WDAC 是强制还是审计（决定策略数据面），最后看目标驱动是嵌入签名还是目录签名（决定要不要动信任库）。

### 「绕了数据还是绕了代码」的取证链

三类证据互相独立，两两能对上才能定性：

- **代码完整性**：`!chkimg ci` / `!chkimg nt` 与磁盘映像比对；干净说明没改代码。再叠加 `Get-FileHash C:\Windows\System32\ci.dll`，排除「磁盘上就被替换」。
- **CI 选项位**：`SystemCodeIntegrityInformation` 的 `CodeIntegrityOptions`；`0x1` 是内核模式 CI 开启、`0x2` 是允许测试签名驱动、`0x20`/`0x40` 对应测试/预发布构建、`0x400` 起是 HVCI 相关的 KMCI 位。位含义随构建演进，以实测为准。
- **事件与时间线**：`Microsoft-Windows-CodeIntegrity/Operational` 的 3033/3077 时间点，与驱动 `Running` 的起始时间对齐；数据型绕过常常表现为「有加载、无对应验证事件」。
- **内存快照对比**：同一台机器在写入前后各取一份内核转储，直接 diff `ci!g_CipPolicy` 与缓存链的原始字节；文本层面的「看起来像」不算证据，字节差异才算。
- **卷影/备份旁证**：`vssadmin list shadows` 与 `Get-WinEvent` 的 `System` 6005，确认「这次改动发生在本轮启动之后」，排除「安装时就带着」。 
- **加载事件的替代来源**：即便 CI 日志缺行，Sysmon 的驱动加载事件与 `Microsoft-Windows-DriverFrameworks` 仍可能留下映像路径，可以反推「当时确实加载过」。

反过来，如果 `!chkimg` 有差异、`g_CiOptions` 是 0，那这就是一条最普通的 DSE 绕过，不需要往数据面想。

三个判据里最容易出错的是第二项：`CodeIntegrityOptions` 读到的是**当前构建**的位定义，拿旧文档的位表去解释新值会得出完全相反的结论。稳妥做法是同时抓一台未改动的同版本机器做对照，只比较两台机器的差异位，不去解释每一个位的含义。

## 攻击链与解题流程

### Step 1：确认 VBS/HVCI 与 CI 现状

**目的**：先判断目标机属于「KDP 生效」还是「传统 DSE」，避免把实验时间浪费在必然失败的写入上。

**命令**：

```powershell
# 只读：VBS/HVCI 状态与 CI 选项
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus
bcdedit /enum '{current}' | Select-String -Pattern 'testsigning|nointegritychecks|hypervisorlaunchtype'
Get-ComputerInfo -Property 'DeviceGuard*','HyperV*' | Format-List
```

```powershell
# 只读：驱动签名状态与 CI 事件
Get-ChildItem C:\Windows\System32\drivers\*.sys |
  Select-Object -First 20 Name, @{n='Sig';e={(Get-AuthenticodeSignature $_.FullName).Status}}
Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 3033, 3077 } | Select-Object TimeCreated, Id, Message
```

**失败分支**：

- `Win32_DeviceGuard` 类不存在：机型/版本过老（Win10 1709 之前），按传统 DSE 处理，直接走 `g_CiOptions`。
- `SecurityServicesRunning` 不含 2 但 `VirtualizationBasedSecurityStatus=2`：VBS 开了 HVCI 没开，代码面可能仍可写，但 `g_CiOptions` 是否受 KDP 保护要单独验证。
- `bcdedit` 抛 `0xC0000001` 或提示权限不足：不在管理员上下文，改用离线注册表 `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard` 判断。

### Step 2：建立目标页的可写性地图

**目的**：在动手写之前，先用只读手段确认「要改的那个地址所在的页」在 VTL0 是否可写，避免把系统写崩。

**命令**：

```text
0: kd> !address ci!g_CiOptions
0: kd> !pte ci!g_CiOptions
0: kd> !chkimg ci
0: kd> lmvm ci
```

```text
0: kd> dt ci!g_CiOptions          # 回读当前位掩码
0: kd> dt ci!g_CipPolicy           # 策略副本指针与选项位
0: kd> !pool <g_KernelHashBucketList 地址>   # 缓存链所在池页属性
```

**失败分支**：

- `!address` 报 `Unable to read`：符号没加载，先 `.reload /f ci.dll`，再 `x ci!g_CiOptions` 确认符号名存在（私有符号才带全局名）。
- 页属性显示 `PAGE_READONLY` 且 `!pte` 的 SLAT 相关位不可见：说明 KDP 已生效，改走数据面路径 1/2/3。
- 拿不到符号：用特征码/字符串定位（`g_CiOptions` 常被 `CiInitialize` 引用），但这类定位在新构建上极易偏移，属于最后手段。

### Step 3：选择数据目标并做最小写入验证

**目的**：在实验机上验证「写这个数据结构确实能改变 CI 的判定」，只做一次最小写入并立刻回读，不做批量修改。

**命令**：

```text
0: kd> ed ci!g_CiOptions 0              # 仅在未开 VBS 的实验机
0: kd> dd ci!g_CiOptions L1             # 回读：值变了才算写成功
0: kd> dt ci!g_CipPolicy OptionFlags    # 策略数据面的目标字段
```

```powershell
# 只读：写入前后用事件面交叉验证
Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 20 |
  Select-Object TimeCreated, Id, @{n='Head';e={$_.Message.Substring(0,[Math]::Min(120,$_.Message.Length))}}
```

**失败分支**：

- 回读值不变：页被 KDP 保护，或写入被安全内核吞掉；换目标（策略副本）或换机器。
- 回读值变了但下一次 `NtLoadDriver` 仍返回 `0xC0000428`：CI 在每次加载时都会重新读取策略/重新校验，改全局不是充分条件。
- 系统在三分钟内 `0x109`：PG 命中，说明目标在保护名单内；停止实验并在快照上回滚。

### Step 4：加载测试驱动并收集失败码

**目的**：用返回值区分「被 CI 拦」「被 WDAC 拦」「被驱动自身加载失败」，把失败码作为后续判断的唯一依据。

**命令**：

```powershell
# 只读：创建一个最小测试服务（不做真实加载前先看错误码）
sc.exe create kdptest type= kernel start= demand binPath= C:\test\kdptest.sys
sc.exe start kdptest
```

```text
# 内核侧观察返回值
0: kd> bp nt!NtLoadDriver
0: kd> g
# 命中断点后看返回码与映像路径
0: kd> r rax
```

**失败分支**：

- `0xC0000428`（`STATUS_INVALID_IMAGE_HASH`）：CI 拦下，签名校验没有通过；对应事件是 3033。
- `0xC000036B` 或 WDAC 相关错误：策略层拦下，对应 3077；此时改 `g_CiOptions` 无效，应改策略数据面。
- `0xC0000034`/`0xC000010E`：路径或映像本身有问题，与 DSE 无关，先修驱动文件。
- 服务创建成功但 `start` 提示「系统找不到指定的文件」：`binPath` 用了正斜杠或未加引号，改回原生路径再试。

### Step 5：残留核对与时间线重建

**目的**：把「改了什么」压缩成可验证的残留清单，供 CTF 反推或事件响应定性。

**命令**：

```powershell
# 只读：文件态与内存态的差异面
Get-FileHash C:\Windows\System32\ci.dll -Algorithm SHA256
Get-Item C:\Windows\System32\ci.dll | Select-Object LastWriteTime, Length
Get-WinEvent -LogName System -MaxEvents 40 | Where-Object { $_.Id -in 6005, 6008 } |
  Select-Object TimeCreated, Id
```

```text
0: kd> !chkimg nt
0: kd> !chkimg ci
0: kd> dt nt!_KLDR_DATA_TABLE_ENTRY <可疑条目> BaseDllName
```

**失败分支**：

- 磁盘 `ci.dll` 的哈希与 `Win32_DeviceGuard` 记录的版本不匹配：说明有人替换了系统文件，问题已经从 DSE 绕过升级为文件替换。
- `!chkimg` 报大量差异但哈希一致：符号版本与映像不匹配（`lmvm` 里看 PDB GUID 与时间戳），不是补丁。
- 事件日志被清空：`System` 日志会留 104（日志清除）事件，这本身是比 DSE 绕过更强的信号。

## 常见变体与绕过

### 变体 1：只改策略选项位不改策略内容

把「强制」降为「审计」，让 3077 变成 3076，实际加载仍被记录但不阻止。机制差异是「不改规则、只改等级」；检测差异是从「没有事件」变成「只有审计事件」，容易被当成运维配置。

### 变体 2：先写缓存再加载

先让一份**已签名**的同哈希替代文件走一遍正常加载，污染缓存，再换成未签名文件。机制差异是不伪造缓存结构、只复用真实条目；检测差异是缓存链里条目的时间戳早于文件 mtime。

### 变体 3：借目录签名绕开嵌入签名

目标文件本身不带 Authenticode，改由 `CatRoot2` 里的目录提供签名。机制差异是把校验对象从文件转到目录；检测差异是 PE 的 Security Directory 为空但 `Get-AuthenticodeSignature` 仍返回 `Valid`。

### 变体 4：BYOVD 不做任何 CI 修改

用一份合法签名但存在任意写漏洞的驱动完成后续动作，CI 全程没被碰。机制差异是「不绕校验、绕的是校验之后」；检测差异是加载链完全干净，只有漏洞驱动的行为异常。

### 变体 5：MDL 换映射写只读页

用 `IoAllocateMdl` + `MmMapLockedPagesSpecifyCache` 建立第二套映射再写。机制差异是绕 PTE 而不绕 SLAT；检测差异是这条路径在 KDP 机器上仍失败，且会留下 MDL 池块（池标签 `Mdl `）。

### 变体 6：改调用者数据而非被调用者

不动 `ci.dll`，改自己驱动映像的 `_IMAGE_INFO`/节属性，让 CI 读到「这是一份已签名映像」。机制差异是把篡改点前移到输入；检测差异是 `!chkimg` 与 `ci.dll` 全干净，只能靠加载前后的结构对比发现。

### 变体 7：热更新窗口抢写

等 WDAC 策略热更新（`CiTool --update-policy` 不带重启）那一瞬间，策略副本重建但保护尚未生效时写入。机制差异是利用时序而非漏洞；检测差异是策略版本号跳变与文件 mtime 不匹配。

### 变体 8：快照回滚制造「从未发生」

在虚拟机快照上完成绕过与验证，取证前回滚。机制差异是销毁证据而非隐藏证据；检测差异是 `ci.dll` 与事件日志的时间线出现「系统运行时长 > 事件条数」的缺口。

### 变体 9：KDP 目标页相邻数据的连带破坏

只改一个字段却写整页，把同页的合法变量一起写坏。机制差异是「写放大」；检测差异是系统出现与 DSE 无关的随机崩溃，事件里最先坏掉的往往不是 CI。

### 变体 10：把 DSE 问题降级为「服务配置」问题

不关 DSE，改驱动服务的 `Start` 类型或依赖，让驱动以「已在运行」的形态存在（例如从内存加载而非 SCM）。机制差异是绕开加载路径；检测差异是服务键存在但没有对应的 `ImagePath` 文件。

## 工具与脚本模板

1. **WinDbg（内核调试）**：`!address`、`!pte`、`!chkimg`、`dt ci!g_CiOptions`；判断页属性与代码完整性。
2. **Sysinternals Autoruns**：核对驱动启动项与服务，确认「文件在、服务不在」的差异。
3. **sigcheck**：批量核对 `drivers\*.sys` 的签名者与版本，快速找出未签名但已加载的驱动。
4. **Process Explorer**：看内核模块列表（下限受 `PsLoadedModuleList` 影响，需与 pool scan 交叉）。
5. **DeviceGuard WMI 查询**：`Win32_DeviceGuard` 的 `SecurityServicesRunning`、`CodeIntegrityPolicyEnforcementStatus`。
6. **`bcdedit`**：读取 `testsigning`/`nointegritychecks`/`hypervisorlaunchtype`，排除启动项路线。
7. **`sc.exe`**：`create`/`start`/`qc`，用返回码区分 CI 拦截与配置错误。
8. **`wevtutil`**：导出 `Microsoft-Windows-CodeIntegrity/Operational`，按 3033/3077 过滤。
9. **PE-bear / CFF Explorer**：看 `Security Directory` 是否为空，判断是嵌入签名还是目录签名。
10. **`Get-AuthenticodeSignature`**：单文件签名状态，配合 `-FileHash` 使用（PowerShell 5.1 起）。
11. **phnt（systeminformer）**：常量与结构定义，用于写枚举/对比脚本。
12. **只读核查脚本**（PowerShell，只采集证据）：

```powershell
# 只读：汇总 VBS 状态、CI 事件、已加载驱动的签名状态
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
[pscustomobject]@{
  VbsStatus      = $dg.VirtualizationBasedSecurityStatus
  ServicesRunning= ($dg.SecurityServicesRunning -join ',')
  CiEnforcement  = $dg.CodeIntegrityPolicyEnforcementStatus
} | Format-List

Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 100 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 3033, 3076, 3077 } |
  Select-Object TimeCreated, Id, @{n='Head';e={$_.Message.Substring(0,[Math]::Min(160,$_.Message.Length))}} |
  Format-Table -AutoSize

Get-ChildItem C:\Windows\System32\drivers\*.sys -ErrorAction SilentlyContinue |
  Where-Object { (Get-AuthenticodeSignature $_.FullName).Status -ne 'Valid' } |
  Select-Object Name, LastWriteTime, @{n='Sig';e={(Get-AuthenticodeSignature $_.FullName).Status}}
```

> 脚本只读取 WMI、事件日志与文件签名状态，不写内核内存、不改服务、不碰策略文件；用于在动手前建立「这台机器本来是什么样」的基线。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 在 KDP 机器上照抄老 payload | 写入成功提示、回读值不变 | 页被 SLAT 置只读，写被丢弃 | `!address` + `dd` 回读对比 |
| 把 `g_CiEnabled` 当现行开关 | 符号找不到或改完无效 | 1607 之后开关移到 `ci.dll` | `x nt!g_CiEnabled` 与 `x ci!g_CiOptions` 对比 |
| 以为改完立即生效 | 值改了、加载仍失败 | CI 每次加载重新判定 | 加载前后各读一次策略副本 |
| 混淆 3033 与 3077 | 定性错误、方向跑偏 | 前者是签名校验，后者是策略阻止 | 看事件文本里的「policy」字样 |
| 用文件哈希判断内存态 | 结论与现象相反 | 内存补丁不落盘 | `!chkimg` 与磁盘 `Get-FileHash` 分开看 |
| 忽略 PG 的随机周期 | 实验时好时坏 | PG 校验周期随机，几分钟内触发 | 记录从写入到 `0x109` 的间隔 |
| 把 `0xC0000428` 一律当 DSE | 改了半天策略无效 | 也可能是策略/目录签名失败 | 同时对 3033 与 3077 两条线取证 |
| 只看事件条数不看内容 | 漏掉「有加载无验证」 | 缓存命中不产生新事件 | 对比缓存链长度与事件时间戳 |

## 进阶方向

- **KDP 池的分配路径**：跟踪一次 `KDPRO` 节的分配，画出「谁在什么时候要求只读」，理解为什么某些全局在启动早期就不可写。
- **策略热更新的窗口**：对 `CiTool --update-policy` 做时间测量，看策略副本重建与保护生效之间的间隔是否稳定可抢。
- **缓存条目的字段自洽性**：在实验机上构造一条故意不自洽的缓存项，观察 CI 是回落完整校验还是直接拒绝，从而确定校验边界。
- **HVCI 与 KDP 的叠加面**：把 HVCI 单独关掉、KDP 保留（反之亦然），用对照实验分离两者的拦截效果。
- **取证自动化**：把「`!chkimg` + 选项位 + 事件时间线」三件套做成一次性输出，用于 CTF 现场快速定性。

## 参考来源

- [Microsoft Security Blog — Introducing Kernel Data Protection (KDP)](https://www.microsoft.com/en-us/security/blog/2020/07/08/introducing-kernel-data-protection-a-new-platform-security-technology-for-preventing-data-corruption)（访问于 2026-12-14）
- [Microsoft Learn — MmProtectDriverSection function (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectdriversection)（访问于 2026-12-14）
- [windows-internals — Goodbye Secure Pool, Hello KDP Pool](https://windows-internals.com/goodbye-secure-pool-hello-kdp-pool)（访问于 2026-12-14）
- [Microsoft Learn — Enable memory integrity (HVCI)](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)（访问于 2026-12-14）
- [Microsoft Learn — App Control for Business 概览](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol)（访问于 2026-12-14）
- [GitHub — winsiderss/systeminformer（phnt 结构定义）](https://github.com/winsiderss/systeminformer)（访问于 2026-12-14）
- [MITRE ATT&CK — T1014 Rootkit](https://attack.mitre.org/techniques/T1014/)（访问于 2026-12-14）
- [Microsoft Learn — WinVerifyTrust function (wintrust.h)](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)（访问于 2026-12-14）
