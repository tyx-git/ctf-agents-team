---
title: "CTF Misc - LSAISO 与 Credential Guard 隔离"
categories: ["misc"]
topics: ["Credential Guard", "LSAISO", "VBS 安全内核", "Win32_DeviceGuard", "Kerberos 票据旁路"]
signals: ["lsaiso.exe 常驻且命令行无可执行参数", "Win32_DeviceGuard 的 SecurityServicesRunning 含 bit 1", "注册表 Scenarios\\CredentialGuard\\Enabled=1 且 WasEnabledBy 非零", "Lsa\\LsaCfgFlags=1 与 DeviceGuard\\Locked=1 同时成立", "Secure System 进程与 securekernel 模块存在", "sekurlsa 只出票据不出 NTLM 哈希", "OpenProcess(lsass) 返回 0xC0000022", "DeviceGuard 通道记录 VBS 启动与失败原因"]
load_when: "题目给出 Windows 内存镜像、EDR 日志或注册表导出，需要判断 Credential Guard 是否生效、为什么读不到 lsass 凭据，或者要在 CG 主机上找仍可用的票据与凭据面时加载本文。"
---

# CTF Misc - LSAISO 与 Credential Guard 隔离

> **适用版本**：Windows 10 1507–11 25H2（Credential Guard 自企业版 1507 代引入；Windows 11 22H2 起企业/教育版新装默认开启，家庭版不支持该功能；Server 2016–2025 同机制）
> **最后更新**：2026-12-14
> **覆盖**：VBS 隔离模型、LSAISO 进程与内存可观测面、`Win32_DeviceGuard` 三线判定、CG 主机上的票据与 DPAPI 残余面、以及读不到 lsass 之后的替代路径。
> **参考**：Microsoft Learn 的 Credential Guard / VBS / LSA protection 文档、mimikatz 与 Rubeus 的开源实现、Sysmon 与 Volatility3 的公开实现。
> **边界**：与 `knowledge/web-kerberos-ntlm-web.md` 的分工是——它讲 Kerberos/NTLM 协议层与中继投毒，本文只讲隔离生效后票据与密钥还剩什么可读；与 `knowledge/misc-windows-byovd.md` 的分工是——它讲驱动签名与内核信任链攻防，本文讲 VTL1 这层用户态进程根本摸不到的内存。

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

Credential Guard（下文缩写 CG）在题面上的出现方式只有三类：内存镜像里多出一个你读不动的进程、注册表导出里出现一组 VBS 键值、日志里出现一个「服务位掩码」。先按下面九条把三类线索对齐，再决定走「读凭据」还是「绕凭据」。

- `lsaiso.exe` 常驻：`Get-Process lsaiso` 能列出，`SessionId` 通常为 0，命令行只有映像路径、无参数，工作集远小于 lsass（几十 MB 量级）。它存在不等于 CG 生效，只说明 Isolated LSM 载体被加载。
- `Win32_DeviceGuard` 的 `SecurityServicesRunning` 含 `1`：该字段是位掩码，`1`=Credential Guard，`2`=HVCI（内存完整性）。值为 `3` 表示两者同开——这是 2024 年后企业机的常见组合。
- `VirtualizationBasedSecurityStatus` 为 `2`：`0` 未启用、`1` 已配置但未运行、`2` 正在运行。`1` 是最容易被误判成「已防护」的状态。
- 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` 的 `LsaCfgFlags`：`0` 关闭、`1` 启用并用 UEFI 变量锁定、`2` 启用但不锁。`1` 意味着你改注册表也没用。
- 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard` 下 `Enabled=1`、`WasEnabledBy` 非零：这是「谁开启的」的落点，默认开启、组策略、MDM 会写出不同值。
- `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Locked=1`：VBS 配置被 UEFI 锁死，注册表成为只读视图。看到它就别再设计「改键重启」的路。
- 存在名为 `Secure System` 的进程与 `securekernel.exe` 模块：这是 VBS 的 VTL1 宿主。内存镜像里若只有 `lsaiso.exe` 而没有它，说明 VBS 根本没跑起来，`lsaiso` 只是空壳。
- `sekurlsa::msv` / `sekurlsa::wdigest` 无输出，而 `sekurlsa::tickets` / `sekurlsa::ekeys` 仍有数据：这是 CG 生效后最典型的「半可读」指纹。只出票据不出哈希，几乎可以直接定为 CG 主机。
- `OpenProcess` 打开 lsass 返回 `0xC0000022`（NTSTATUS，不是 Win32 的 5），`MiniDumpWriteDump` 返回 `0x80070005`：PPL 拒绝的返回值形态与普通 ACL 拒绝不同，看到 `0xC0000022` 应先想到保护级别而不是权限不足。
- 事件侧：`Microsoft-Windows-DeviceGuard/Operational` 有 VBS 启动/失败记录，`System` 日志里 LSA protection 相关条目与 4688 里 `lsaiso.exe` 的创建记录可以互相印证。

## 核心知识点

### 隔离模型：lsass / LSAISO / securekernel 三层

传统 lsass 承担三件事：认证协议包（Kerberos/NTLM/MSV1_0）、凭据缓存、以及向 SSP 提供秘密。CG 把第三件事搬进 VBS：VTL0 的 lsass 仍处理协议与句柄，但真正的域凭据（NTLM 哈希、Kerberos TGT 的会话密钥、Credential Manager 里的域凭据）由 VTL1 中的 Isolated LSM 持有。

三层结构各自的可见性：

| 层 | 载体 | 数据 | 用户态可读性 |
| --- | --- | --- | --- |
| VTL0 协议层 | `lsass.exe` | 票据缓存、SSP 句柄、部分会话元数据 | PPL 下需 PPL 级调用方，普通管理员读不动 |
| VTL0 隔离载体 | `lsaiso.exe` | 与 VTL1 通信的 stub、RPC 端点 | 可枚举进程与模块，读内存拿不到秘密 |
| VTL1 安全内核 | `Secure System` / `securekernel.exe` | 派生凭据、NTLM 哈希、TGT 会话密钥 | 不存在用户态映射，调试器不可见 |

因此「CG 主机上凭据在哪」这个问题要改成「哪一类凭据还在 VTL0」：票据在，哈希不在，DPAPI 主密钥仍在用户 profile 里（由用户密码保护，不由 CG 保护）。这是绝大多数题的分叉点。

依赖链也要一次记清：CG 需要 64 位系统、UEFI + Secure Boot、CPU 虚拟化扩展与 SLAT、以及 TPM（UEFI 锁场景必需）。任一缺失时 VBS 会停在 `VirtualizationBasedSecurityStatus=1`，看起来「配置了」但实际没有隔离。

### 进程与内存面：LSAISO 到底能不能读

`lsaiso.exe` 是 Isolated LSM 的 VTL0 侧宿主，它的保护级别与 lsass 同属受保护进程（PPL）。可用 `NtQueryInformationProcess` 的 `ProcessProtectionInformation`（类号 61）读取保护级别；lsass 常见返回 `0x41`（ProtectedLight + Lsa signer），lsaiso 的取值随版本不同，**以实测为准**。Process Explorer 的 Protection 列会显示成 `PsProtectedSignerLsa-Light` 这类字符串，比数字直观。

三条常见读取路径的实际结果：

- `OpenProcess(PROCESS_VM_READ)`：对 lsass 返回 `0xC0000022`；对 lsaiso 同样被拒。即使以 SYSTEM 运行也不改变结论——拒绝来自保护级别，不来自令牌。
- `PssCaptureSnapshot`：对受保护进程返回 `ERROR_ACCESS_DENIED (5)`，这是 Win32 形态的错误，容易被误读成「权限不够、提升就好」。
- `MiniDumpWriteDump`：返回 `0x80070005`，落盘文件为 0 字节或直接不创建。

关键认知：**即使拿到 lsaiso 的完整内存也没有价值**。VTL1 的 trustlet 内存不映射进任何 VTL0 进程，`lsaiso.exe` 里只有调用约定与句柄表。所以「dump lsaiso 代替 dump lsass」是伪路径，题面里出现这种思路基本是干扰项。

真正的可观测面在别处：`lsaiso.exe` 的模块列表（`ntdll`、`lsaext`、少量 provider）、它的 RPC 端点（`\RPC Control\` 下的端点名随版本变化）、以及它与 lsass 之间的 ALPC 流量。弄清这三样，比研究「怎么读它的内存」有用。

### 票据与密钥面：CG 之后还剩什么

CG 保护的是「可派生的域凭据」，不是「已签发的票据」。这是它设计上的边界，也是题目最常考的一句话。CG 生效后仍然可用的东西：

- **Kerberos 票据**：`klist` 仍列出 TGT 与服务票；`sekurlsa::tickets` 在 CG 主机上通常仍有输出，导出的 `.kirbi` 可用 `kerberos::ptt` 注入。这条路径的存在与版本相关，**以实测为准**，但在 CTF 里是默认假设。
- **DPAPI 主密钥**：`%APPDATA%\Microsoft\Protect\<SID>` 下的 master key 由用户密码派生密钥保护，CG 不介入。知道用户密码就能 `dpapi::masterkey` 解开，进而读 Credential Manager 的 `.vcrd`。
- **缓存域登录**：`HKLM\SECURITY\Cache` 里的 `mscache` 条目（DCC2 形态）仍在，离线可破解。它属于「登录缓存」，不在 VTL1。
- **本地账户哈希**：SAM 里的本地账户与 CG 无关，`sekurlsa::msv` 在纯本地账户场景下仍可能出哈希——这正是最容易被误判成「CG 没生效」的地方。
- **浏览器与会话凭据**：Cookie、令牌、SSO 会话都不经 lsass 的域凭据路径。

反过来，CG 生效后被切断的路径：overpass-the-hash（拿不到 NTLM 哈希，无法派生 Kerberos 会话密钥）、pass-the-hash 到远程、以及从 lsass 直接取明文口令（WDigest 早已默认关闭，CG 又抽走了 msv 侧的秘密）。

### 判定矩阵：注册表 / WMI / 事件三线对账

单看一条线一定会错。三线对齐的判定表：

| 判据 | 位置 | 期望值 | 误判风险 |
| --- | --- | --- | --- |
| `LsaCfgFlags` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `1` 或 `2` | 键存在但 VBS 未跑，等于没开 |
| `Scenarios\CredentialGuard\Enabled` | `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard` | `1` | 只在「显式配置」时落键，默认开启的机器可能没有 |
| `Locked` | `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard` | `0` 或 `1` | `1` 时前面所有键都是只读视图 |
| `SecurityServicesRunning` | `root\Microsoft\Windows\DeviceGuard` | 含 bit `1` | 非管理员在某些版本读不到 |
| `VirtualizationBasedSecurityStatus` | 同上 | `2` | `1` 是「配了没跑」，最常见的坑 |
| VBS 运行状态 | `msinfo32` 的「基于虚拟化的安全性」行 | 「正在运行」 | 中文/英文系统行名不同，脚本匹配要放宽 |
| 启动记录 | `Microsoft-Windows-DeviceGuard/Operational` | 启动时记录成功/失败原因 | 通道默认可能未启用 |

矛盾组合的解读：`LsaCfgFlags=1` 而 `SecurityServicesRunning=0`，说明配置在但虚拟化没起来——常见原因是 BIOS 关了 VT-x/AMD-V、Secure Boot 被关、或机器是嵌套虚拟化里的 guest。`SecurityServicesRunning=3` 而 `LsaCfgFlags` 不存在，说明是「默认开启」路径，此时注册表侧的证据要换成 `WasEnabledBy`。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 判据与说明 | 年份 / 版本锚点 |
| --- | --- | --- | --- |
| 仍然成立 | VBS 三层隔离与 `lsaiso.exe` 载体 | VTL1 不映射进用户态，dump lsaiso 无收益 | 2016–2026，Server 2016 至 25H2 一致 |
| 仍然成立 | 票据可读、哈希不可读 | `sekurlsa::tickets` 有输出、`msv` 无输出 | 2023 年后社区与厂商分析反复确认 |
| 条件可用 | UEFI 锁下的配置读取 | `Locked=1` 时注册表只反映启动时策略 | 企业机 2024 年后普遍 | 
| 条件可用 | 缓存域登录与 DPAPI 主密钥 | 与 CG 无关，取决于用户密码强度 | 2019 至 2026 未变 |
| 窗口收窄 | Windows 11 22H2 起新装企业/教育版默认开启 CG | 默认开启后「未配置即未防护」的旧假设失效 | 2022-09 起的默认值，24H2 沿用 |
| 窗口收窄 | LSA protection 默认开启 | lsass 先被 PPL 挡住，CG 只是第二层 | 22H2 新装默认，具体以官方 LSA protection 文档为准 |
| 已失效 | 「改 `LsaCfgFlags=0` 重启即关」 | UEFI 锁 + 默认策略双重阻断 | 2023 年后企业机基本不可行 |
| 仅历史题 | Win10 1507/1511 早期 CG 形态 | 早期 Isolated LSM 名称与键位不同，且需手动启用 | 2015–2017 样本 |

结论性判断：2024–2026 的题里，看到 `SecurityServicesRunning=1` 就应当直接放弃「从 lsass 掏哈希」，转向票据、DPAPI、缓存登录与配置误配四个方向。

### LSA 保护与 Credential Guard 的叠加关系

两者常被混为一谈，实际是两道独立闸门：

- **LSA protection（RunAsPPL）**：`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL`，`1` 启用并 UEFI 锁、`2` 启用不锁。它把 lsass 变成 PPL，只允许 PPL 级调用方打开。挡的是「读进程内存」这个动作。
- **Credential Guard**：把秘密搬到 VTL1。挡的是「秘密存在于可读内存」这个前提。

叠加效果：RunAsPPL 让 `OpenProcess(lsass)` 先失败，即使你用 PPL 级驱动绕过，CG 也让 lsass 里没有哈希。所以「先卸 PPL 再 dump」这条路在 CG 主机上是白工。反过来，只有 CG 没有 PPL 的机器（少见，多为早期配置）才是「能 dump 但 dump 不出哈希」的形态。

题面识别技巧：镜像里 lsass 的 Protection 字段为空而 `lsaiso.exe` 存在 → CG 开了、PPL 没开；两者都有 → 企业默认配置；只有 PPL 没有 lsaiso → 普通加固机，此时 dump lsass 仍可能出哈希。

## 攻击链与解题流程

### Step 1：先判 VBS/CG 是否真的在跑

**目的**：把「配置了」与「正在运行」分开，避免在没开的机器上白忙。

**命令**：

```powershell
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured,
                SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus, AvailableSecurityProperties
msinfo32 /report "$env:TEMP\vbs.txt" /categories +SystemSummary
Select-String -Path "$env:TEMP\vbs.txt" -Pattern '虚拟化|Virtualization|Credential'
```

**失败分支**：`Get-CimInstance : 无效的类`（`Invalid class`）说明命名空间写错或系统过旧（< 1507）；`拒绝访问` 在部分版本需要提升，可退回 `msinfo32` 的汇总行；返回空对象或全 0 且 `msinfo32` 无「基于虚拟化的安全性」行，说明这是家庭版或虚拟化被禁用——直接判定为无 CG，后续按普通加固机处理。

### Step 2：注册表三键与 UEFI 锁

**目的**：拿到「谁开启、能否关闭」的证据，决定是否还有配置绕过空间。

**命令**：

```powershell
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags
reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v Locked
reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard" /v Enabled
reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard" /v WasEnabledBy
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL
```

**失败分支**：`错误: 系统找不到指定的注册表项或值。(2)` 表示场景键未落盘（默认开启路径常见），此时以 WMI 为准，不要据此判定「未启用」；`拒绝访问。(5)` 需要 SYSTEM 上下文；`Locked` 读出 `1` 时，前述键值只是启动快照，改键后不重启或重启都不会生效，必须转 Step 4 的残余面。

### Step 3：确认进程与保护级别

**目的**：区分「lsass 被 PPL 挡」与「lsaiso 只是空壳」，为后续选择读内存还是读票据定调。

**命令**：

```powershell
Get-Process lsass, lsaiso -ErrorAction SilentlyContinue |
  Select-Object Name, Id, SessionId, @{n='WS_MB';e={[int]($_.WorkingSet64/1MB)}}
Get-CimInstance Win32_Process -Filter "Name='lsaiso.exe'" | Select-Object ProcessId, ParentProcessId, CommandLine
```

**失败分支**：`Get-Process : 找不到名为 "lsaiso" 的进程` → CG 未运行或已退化，按无 CG 处理；`CommandLine` 为空说明查询权限不足（需 SYSTEM），可改用 `Get-CimInstance Win32_Process` 的 `ExecutablePath`；`WorkingSet64` 异常小（几 MB）同时没有 `Secure System` 进程，说明 VBS 起了一半就失败，查 Step 1 的 `AvailableSecurityProperties`。

### Step 4：盘点 CG 之后仍然可用的凭据面

**目的**：在「哈希读不到」的前提下，找出题面真正想让你用的东西。

**命令**：

```powershell
klist
cmdkey /list
Get-ChildItem "$env:APPDATA\Microsoft\Protect" -Recurse -Force -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
reg query "HKLM\SECURITY\Cache" 2>$null
```

**失败分支**：`klist` 输出「当前没有登录会话」或票证列表为空 → 该上下文没有 TGT（服务账户/网络登录），改查 `klist -li 0x3e7` 的会话或从镜像里找票据；`cmdkey /list` 输出 `* NONE *` 说明该用户没存凭据；`reg query HKLM\SECURITY\Cache` 返回 `拒绝访问` 是正常的（SECURITY 需 SYSTEM），离线应改为对 hive 文件取证。

### Step 5：三线对账并给出结论

**目的**：把 WMI、注册表、日志三处的结论写成一个可复核的判断，避免单线误判。

**命令**：

```powershell
wevtutil qe "Microsoft-Windows-DeviceGuard/Operational" /c:8 /rd:true /f:text
wevtutil gl "Microsoft-Windows-DeviceGuard/Operational"
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object { $_.ProviderName -match 'Lsa|DeviceGuard|CodeIntegrity' } |
  Select-Object TimeCreated, Id, ProviderName, Message
```

**失败分支**：`wevtutil qe` 报 `The specified channel could not be found` → 该版本未注册此通道，改用 `Get-WinEvent -ListLog *DeviceGuard*` 找实际通道名；输出 `Could not open channel`（0x3A）→ 通道被禁用，`wevtutil gl` 会显示 `enabled: false`，此时日志线缺失要在报告里明确标注「不可用」而不是「无事件」。

## 常见变体与绕过

### 变体 1：只有 LSA protection，没有 CG

`RunAsPPL=1` 但 `SecurityServicesRunning=0`。机制差异是秘密仍在 lsass 内，只是进程被 PPL 保护；检测差异是 dump 会失败但一旦用 PPL 级调用方绕过就能拿到哈希，题面通常会给出驱动或已有 PPL 进程作为跳板。

### 变体 2：CG + HVCI 同开

`SecurityServicesRunning=3`，`Scenarios\HypervisorEnforcedCodeIntegrity\Enabled=1`。机制差异在于内核代码页也被 SLAT 保护，任何改内核数据的路子都要先过 HVCI；检测差异是 `CodeIntegrityPolicyEnforcementStatus` 与驱动加载失败会同时出现。

### 变体 3：UEFI 锁定配置

`Locked=1` 且 `LsaCfgFlags=1`。机制差异是策略在启动时从 UEFI 变量读入，注册表只是镜像；检测差异是同一台机器上注册表与 WMI 可能短暂不一致，必须重启后复采。

### 变体 4：默认开启（无显式策略）

`Scenarios\CredentialGuard` 键不存在，但 `SecurityServicesRunning=1`。机制差异是 22H2 起的默认值接管；检测差异是「找不到配置键」不能作为未启用的证据，要改用 `WasEnabledBy` 或直接看服务位。

### 变体 5：VBS 半启动

`VirtualizationBasedSecurityStatus=1`、`lsaiso.exe` 存在、`SecurityServicesRunning=0`。机制差异是虚拟化层起来了但 trustlet 没加载；检测差异是此时 lsass 里哈希仍在，题面常用这个状态制造「看起来有 CG」的假象。

### 变体 6：嵌套虚拟化 / 云主机

Hyper-V guest 或云 VM 里 `AvailableSecurityProperties` 缺项。机制差异是 VBS 依赖宿主暴露的虚拟化特性；检测差异是 `msinfo32` 显示「基于虚拟化的安全性：未启用」而注册表却写着启用。

### 变体 7：Protected Users 组叠加

用户在 `Protected Users` 组内，同时 CG 生效。机制差异是 Kerberos 侧只剩 AES、禁 NTLM、TGT 生命周期缩短；检测差异是票据加密类型只有 `aes256-cts-hmac-sha1-96`，`rc4-hmac` 票据直接不存在。

### 变体 8：离线镜像取证路线

拿不到活体时，全部结论来自 hive 与内存镜像。机制差异是「注册表 + 事件」替代「WMI 查询」；检测差异是 Volatility3 的 `windows.registry.printkey` 能直接读 `ControlSet001` 下的 DeviceGuard 键，但要自己处理 `CurrentControlSet` 的符号链接。

### 变体 9：服务账户 / 网络登录上下文

目标会话没有交互登录，`klist` 为空但进程在跑。机制差异是凭据来自服务账户而非用户 TGT；检测差异是 `sekurlsa::logonpasswords` 里没有 `Kerberos` 条目，却可能有 `NTLM` 或 `CredMan` 条目。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `Win32_DeviceGuard` WMI 类 | 读 VBS 状态与服务位掩码 | 命名空间 `root\Microsoft\Windows\DeviceGuard`，非管理员可能受限 |
| `msinfo32 /report` | 汇总「基于虚拟化的安全性」 | 中英文行名不同，脚本匹配要放宽 |
| `reg query` | 取 `LsaCfgFlags` / `Locked` / `Scenarios` | `Locked=1` 时只是快照 |
| `Get-Process` / `tasklist /m` | 枚举 `lsaiso.exe` 与模块 | 命令行常为空，别据此判断「无参数即恶意」 |
| Process Explorer | Protection 列看 `PsProtectedSignerLsa-Light` | 比 `NtQueryInformationProcess` 直观 |
| Sysmon（EventID 10） | ProcessAccess 与 `GrantedAccess` 掩码 | `0x1010`/`0x1410` 是常见读内存组合 |
| `wevtutil` / `Get-WinEvent` | DeviceGuard、LSA、CodeIntegrity 通道 | 通道可能默认禁用，先 `gl` 看 enabled |
| `klist` | 票据枚举 | 会话维度看，`-li 0x3e7` 需提升 |
| Rubeus `triage` | 只读枚举登录会话与票据 | 仅用 triage，不落票据 |
| `pypykatz` | 离线解析 minidump | CG 主机上通常无 msv 条目，属预期 |
| Volatility3 | `windows.registry.printkey` / `windows.cmdline` | hive 离线路径的主力 |
| `certutil` / `Get-Tpm` | 确认 TPM 与平台就绪 | 判定 VBS 能否起来的旁证 |

只读取证脚本（PowerShell，输出证据不修改任何状态）：

```powershell
# cg-posture.ps1 - 只读采集 Credential Guard 姿态，输出 JSON
$out = [ordered]@{ collected_at = (Get-Date).ToString('o'); host = $env:COMPUTERNAME }
try {
  $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  $out.vbs_status        = $dg.VirtualizationBasedSecurityStatus
  $out.services_running  = $dg.SecurityServicesRunning
  $out.services_configured = $dg.SecurityServicesConfigured
  $out.ci_enforcement    = $dg.CodeIntegrityPolicyEnforcementStatus
} catch { $out.wmi_error = $_.Exception.Message }

$keys = @(
  @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; n = 'LsaCfgFlags' },
  @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; n = 'RunAsPPL' },
  @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'; n = 'Locked' },
  @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard'; n = 'Enabled' },
  @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard'; n = 'WasEnabledBy' }
)
foreach ($k in $keys) {
  $v = (Get-ItemProperty -Path $k.p -Name $k.n -ErrorAction SilentlyContinue).($k.n)
  $out["reg_$($k.n)"] = if ($null -eq $v) { 'MISSING' } else { $v }
}

$out.proc = Get-Process lsass, lsaiso -ErrorAction SilentlyContinue |
  ForEach-Object { [ordered]@{ name = $_.Name; pid = $_.Id; ws_mb = [int]($_.WorkingSet64 / 1MB) } }
$out | ConvertTo-Json -Depth 4 | Tee-Object -FilePath "$env:TEMP\cg-posture.json"
```

脚本只做四件事：读 WMI、读五个注册表值、枚举两个进程、落一份 JSON。它不写注册表、不打开 lsass 句柄，拿到报告后可以直接和题面给的证据做 diff。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `SecurityServicesRunning=1` 但 `sekurlsa::msv` 仍出哈希 | 目标账户是本地账户，本地哈希在 SAM，CG 只管域凭据 | `whoami /user` 看 SID 前缀；`net user` 确认账户来源 |
| `LsaCfgFlags=1` 但服务位为 0 | VBS 没起来（BIOS 关虚拟化 / 无 Secure Boot / TPM 缺失） | `msinfo32` 的 VBS 行 + `systeminfo` 的 Hyper-V 要求段落 |
| 注册表改成 0 重启后依旧开启 | `DeviceGuard\Locked=1`，配置由 UEFI 变量供给 | `reg query ... /v Locked`；再看 `WasEnabledBy` |
| 打开 lsass 返回 `0xC0000022` 却以为是权限不足 | 这是 NTSTATUS，来自 PPL 拒绝，不是 Win32 `ERROR_ACCESS_DENIED` | 看 API 是 `NtOpenProcess` 还是 `OpenProcess`，比对返回值域 |
| 镜像里有 `lsaiso.exe`，`Win32_DeviceGuard` 却读不到 | 镜像来自 guest/容器，或 VBS 只在宿主层运行 | 检查镜像的 `Secure System` 进程与 `securekernel` 模块 |
| `klist` 有票但注入后仍认证失败 | 票据绑定了 SPN/会话密钥类型，或已过期 | `klist -v` 看 `Valid Until` 与加密类型；对齐目标服务 SPN |
| `RunAsPPL=1` 但 Protection 列为空 | 策略未生效（未重启）或进程已重启于策略之前 | Process Explorer 的 Protection 列 + `Get-Process lsass` 的 StartTime |
| 事件通道存在但查不到任何事件 | 通道默认禁用，或清理过日志 | `wevtutil gl <channel>` 看 `enabled`；比对 `System` 日志时间线 |

## 进阶方向

1. 用 Volatility3 在内存镜像里同时定位 `lsaiso.exe` 的 EPROCESS 与 `Secure System` 的 VTL1 页表，确认「VTL1 内存不进 VTL0」这一结论在镜像层面如何体现。
2. 复现 `PssCaptureSnapshot` 对受保护进程的失败路径，记录 Win32 错误码与 NTSTATUS 的映射差异，形成一张 API → 错误码对照表。
3. 在实验机上分别构造「仅 PPL」「仅 CG」「两者同开」三种配置，用同一份 dump 脚本跑一遍，比较 `sekurlsa` 各模块的输出集合。
4. 研究 Kerberos 票据在 CG 主机上的可移植性边界：哪些票据能跨主机使用、哪些绑定到 TGT 会话密钥、哪些受 `Protected Users` 限制。
5. 把 `Microsoft-Windows-DeviceGuard/Operational` 与 Sysmon 10 做时间线对齐，找出「配置启用」与「首次拒绝访问」之间的时间差。
6. 阅读 VBS 的 UEFI 变量布局（`Locked` 背后的变量），理解为什么「清 UEFI 变量」比「改注册表」更接近根因。

## 参考来源

- [Credential Guard overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)（访问于 2026-12-14）
- [Credential Guard configuration and deployment](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)（访问于 2026-12-14）
- [Virtualization-based Security (VBS) 硬件与固件要求](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs)（访问于 2026-12-14）
- [LSA protection](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/lsa-protection)（访问于 2026-12-14）
- [NtQueryInformationProcess](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess)（访问于 2026-12-14）
- [mimikatz sekurlsa 模块说明](https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa)（访问于 2026-12-14）
- [Rubeus](https://github.com/GhostPack/Rubeus)（访问于 2026-12-14）
- [pypykatz](https://github.com/skelsec/pypykatz)（访问于 2026-12-14）
