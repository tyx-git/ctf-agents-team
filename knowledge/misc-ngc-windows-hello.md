---
title: "CTF Misc - NGC 与 Windows Hello 密钥容器"
categories: ["misc"]
topics: ["NGC 容器", "Windows Hello for Business", "TPM 密钥绑定", "PIN 校验", "NgcCtnrSvc"]
signals: ["%LOCALAPPDATA%\\Microsoft\\Ngc 下出现 GUID 目录", "目录内含 1.dat / 2.dat 与 PinHash", "NgcCtnrSvc 与 NgcSvc 服务在运行", "dsregcmd 的 NgcSet 为 YES", "certutil -csp 列出平台加密提供程序密钥", "复制容器到另一台机器后 PIN 失效", "事件通道记录 Hello 注册与解锁失败", "TPM 被清除后 Hello 需重新注册"]
load_when: "题目给出 Windows 用户目录、注册表或内存镜像，需要判断目标是否设置了 Windows Hello、NGC 容器里有什么、为什么复制容器换机器后 PIN 或私钥不可用，以及还能从哪一侧拿到可用凭据时加载本文。"
---

# CTF Misc - NGC 与 Windows Hello 密钥容器

> **适用版本**：Windows 10 1607–11 25H2（Hello/Passport 自 1607 引入；容器目录与 `1.dat`/`2.dat` 结构在 2004 之后基本稳定；24H2 起同一容器体系开始承载 passkey）
> **最后更新**：2026-12-14
> **覆盖**：NGC 容器的磁盘布局、TPM 与软件 KSP 两条密钥归属、PIN 到私钥的三层校验、跨机复制的失效点、以及注册表/事件/服务三线取证。
> **参考**：Microsoft Learn 的 Windows Hello for Business 与 CNG 文档、`dsregcmd`/`certutil` 命令行文档、Impacket 与 pypykatz 的 DPAPI 实现。
> **边界**：与 `knowledge/misc-password-cracking.md` 的分工是——它讲哈希离线破解与规则，本文讲密钥被 TPM 绑定后「拿到文件也解不开」；与 `knowledge/misc-pki-certificate-forensics.md` 的分工是——它讲证书与私钥材料的取证与信任链，本文讲容器这一层的封装与失效条件。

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

NGC（Next Generation Credentials，Windows Hello 的内部代号）在题面上通常表现为「一个你打不开的目录 + 一个你解不开的 blob + 一个和 TPM 有关的错误码」。先按下表把「有没有 Hello」「密钥归谁管」「文件能不能读」三件事分开，再谈利用。

- 目录：`%LOCALAPPDATA%\Microsoft\Ngc\` 下存在 GUID 命名的子目录，每个子目录对应一个容器；非当前用户时路径是 `C:\Users\<user>\AppData\Local\Microsoft\Ngc`，SYSTEM 也要显式拼用户名。
- 文件集合：容器目录内通常有 `1.dat`、`2.dat`、`PinHash`、`PinLongHash`，以及 `Protectors` 子目录；文件集合随版本略有差异，**以目标机的实际列出结果为准**。
- 体积特征：`1.dat` 一般几十 KB 到几百 KB，`PinHash` 只有几百字节到几 KB；`PinHash` 首部常见 DPAPI blob 头 `01 00 00 00` 加 provider GUID `DF9D8CD0-1501-11D1-8C7A-00C04FC297EB`。
- 服务：`NgcCtnrSvc`（NGC Container Service）与 `NgcSvc` 在运行；同时 `KeyIso`（CNG Key Isolation）、`VaultSvc`（Credential Manager）、`WbioSrvc`（生物识别）构成周边依赖。
- `dsregcmd /status` 的输出里 `NgcSet : YES` 表示该设备上的该用户已注册 Hello 容器；`NgcSet : NO` 时去看 `NgcPreReq` 的失败原因。
- 注册表：`HKLM\SOFTWARE\Policies\Microsoft\PassportForWork` 或 `HKLM\SOFTWARE\Microsoft\Policies\PassportForWork` 下的策略键存在，说明设备受 WHfB 策略管理（是否用 TPM、是否允许生物识别都在这组键里）。
- 进程形态：服务宿主为 `svchost.exe` 且带 `-k` 与 `-s NgcCtnrSvc` 参数；`Windows Hello` 的 UI 进程是 `CredentialUIBroker.exe` 与 `LogonUI.exe` 的组合，不是 `lsass.exe`。
- 事件侧：`Microsoft-Windows-HelloForBusiness/Operational`、`Microsoft-Windows-User Device Registration/Admin` 在注册、PIN 变更、解锁失败时落事件；通道名与事件号随版本演进，**以 `Get-WinEvent -ListLog *Hello*` 的实际结果为准**。
- 失败指纹：把容器目录复制到另一台机器后，登录界面会出现 PIN 不可用；应用侧调用私钥会拿到 `0x8009000B`（`NTE_BAD_KEY_STATE`）或 `0x80090016`（`NTE_BAD_KEYSET`）。
- 时间线特征：`Ngc` 目录与 `%APPDATA%\Microsoft\Protect\<SID>` 下 master key 的创建时间通常相差几秒到几分钟，可用作「这台机器何时完成 Hello 注册」的旁证。

## 核心知识点

### 容器布局：Ngc 目录、GUID 与 Protectors

NGC 的磁盘布局是「一个用户目录 + N 个容器目录 + 每容器若干 blob」。层级关系如下：

```text
C:\Users\<user>\AppData\Local\Microsoft\Ngc\
├── <ContainerGuid>\
│   ├── 1.dat            # 容器主体（受保护的结构化数据）
│   ├── 2.dat            # 容器附属数据（版本相关）
│   ├── PinHash          # PIN 校验材料，DPAPI 封装
│   ├── PinLongHash      # 较长 PIN 的校验材料
│   ├── Container        # 容器元数据
│   └── Protectors\      # 每个 protector 一个条目，命名以 GUID 为准
└── <另一个 ContainerGuid>\ ...
```

要点有三：

- GUID 是容器标识，不是用户 SID。同一用户可以有多个容器（改过 PIN、切换过认证方式、注册过 passkey 之后都会多出来），这是题面里「为什么有两个目录」的答案。
- `Protectors` 保存的是「谁能解锁这个容器」：PIN、生物识别、passkey 各对应一个 protector。旧 protector 在重置后常常残留，取证时要按 `LastWriteTime` 排时间线而不是只看最新目录。
- 整个 `Ngc` 目录不在漫游范围内。Enterprise State Roaming 同步的是设置，不含密钥材料，所以「换了设备登录同一账号，Hello 仍然要重新设置」是设计行为，不是故障。

目录权限也值得看一眼：默认只有该用户与 SYSTEM 可读。取证脚本以管理员跑却读不到，多半是没切到目标用户上下文或没带 `-Force` 处理隐藏项，而不是被 ACL 挡住——这两者的区别在报告里要写清。

### 密钥归属：TPM 持久对象 vs 软件 KSP

NGC 容器本身只是「加密后的文件」，真正决定能不能解开的是保护它的密钥在谁手里。两条路径：

| 归属 | 密钥提供程序 | 判据 | 可移植性 |
| --- | --- | --- | --- |
| TPM 绑定 | `Microsoft Platform Crypto Provider`（PCP） | `Get-Tpm` 就绪、`certutil -csp "Microsoft Platform Crypto Provider" -key` 能列出对象 | 不可移植，换机即失效 |
| 软件 KSP | `Microsoft Software Key Storage Provider` | 无 TPM 或策略允许回退时出现 | 可随用户配置文件搬走（仍受 DPAPI 保护） |

判定顺序建议固定为：`Get-Tpm` → `certutil -csp` → 容器文件时间线。原因是 TPM 状态会直接决定「这个容器是不是纸面容器」：如果机器其实没有可用 TPM，那么容器即使存在，密钥也一定在软件 KSP 里，复制到别处仍可能被解开——这是「跨机复制必失效」这条经验法则唯一的例外，也是题目最爱设的陷阱。

TPM 侧的枚举要点：`certutil -csp "Microsoft Platform Crypto Provider" -key` 会列出该提供程序下的密钥容器名；`tpm.msc` 只显示 TPM 自身状态，不显示具体密钥。想确认某个对象是否属于 Hello，只能靠名字与创建时间对齐，**不要凭名字猜算法或用途**。

清 TPM（`Clear-Tpm` 或固件里的 clear）会销毁 TPM 内的存储主密钥，容器随之永久失效，且无法通过恢复文件救回。这条性质在取证题里常被用来区分「文件被删」与「TPM 被清」：前者容器目录消失，后者目录还在但所有 blob 都解不开。

### PIN 的三层校验：从 PIN 到私钥

PIN 不是一个「密码哈希」，而是一把解锁容器密钥的钥匙。三层结构：

1. **PIN 校验层**：`PinHash` / `PinLongHash` 保存的是 PIN 经 KDF 后的校验材料，外层再套 DPAPI。它的作用是判断「你输的 PIN 对不对」，本身不派生私钥。
2. **容器解锁层**：PIN 正确后，系统用 TPM（或软件 KSP）释放容器密钥，解开 `1.dat` 里的容器主体。这一层的关键约束是「密钥不出 TPM」——签名/解密操作在 TPM 内部完成。
3. **私钥使用层**：容器内的私钥被用于登录（WHfB 证书信任）、解密 EFS、访问受保护资源。调用方拿到的是句柄，不是私钥字节。

由此得出三条实用结论：

- 拿到 `PinHash` 不等于拿到 PIN 的明文，也不等于能离线爆破出 PIN——外层 DPAPI 需要用户 master key，而 master key 需要用户密码或已解锁的会话。
- 即便算出 PIN，没有同一台机器的 TPM 也解不开容器。所以「PIN 很短所以能爆破」这条路只在软件 KSP 场景下有意义。
- PIN 重试次数由策略控制（默认 10 次后进入 TPM 防暴力锁定），爆破在物理机上会先把 TPM 锁死，属破坏性操作，CTF 里一般不需要真跑。

### 跨机复制为什么失效（以及例外）

容器与机器绑定的锚点是 TPM 内的存储密钥，不是文件路径、不是 SID、也不是机器名。所以「把 `Ngc` 目录拷到测试机 + 拷 `Protect` 目录」这套组合在 TPM 绑定的机器上必然失败，失败点出现在「释放容器密钥」这一步，而不是文件读取。

可观测的失败序列：

```text
读容器文件            -> 成功（文件就是普通文件）
DPAPI 解 PinHash      -> 失败或得到无意义数据（缺 master key）
TPM 释放容器密钥      -> 失败，NTE_BAD_KEY_STATE (0x8009000B) / NTE_BAD_KEYSET (0x80090016)
登录界面              -> "你的 PIN 不可用"，回退到密码
```

例外与边界：

- **软件 KSP 回退**：无 TPM 的机器（部分虚拟机、老旧设备）上容器可能由软件密钥保护，复制后配合正确的用户 profile 仍可能解开。
- **同机不同用户**：容器属于用户，不属于机器。同一台机器上把容器挪到另一个用户目录没有意义，master key 与 SID 绑定。
- **TPM 迁移**：少数平台支持 TPM 密钥迁移/备份，企业环境可借此恢复；消费级设备几乎不可用，遇到时按个案处理。
- **虚拟 TPM**：Hyper-V 的 vTPM 存在 `.vmrs`/状态文件里，复制整台 VM（含 vTPM 状态）是唯一能让容器「跟着走」的方式，这也是取证题里常见的「整机快照」场景。

### 事件与注册表：Hello 的可观测面

三条对账线，缺一条就会把「没注册」误判成「注册了但被删」：

| 线 | 位置 | 能证明什么 |
| --- | --- | --- |
| 文件 | `%LOCALAPPDATA%\Microsoft\Ngc\<Guid>` | 容器存在过、最近一次写入时间 |
| 注册/策略 | `HKLM\SOFTWARE\Policies\Microsoft\PassportForWork`、`HKLM\SOFTWARE\Microsoft\Policies\PassportForWork` | 设备是否被 WHfB 策略管辖、是否强制 TPM |
| 服务 | `NgcCtnrSvc`、`NgcSvc`、`KeyIso`、`WbioSrvc` 的启动类型与状态 | Hello 子系统是否具备运行条件 |
| 事件 | `Microsoft-Windows-HelloForBusiness/Operational`、User Device Registration 通道 | 注册、PIN 变更、解锁失败的时序 |
| 会话 | `dsregcmd /status` 的 `NgcSet` / `NgcPreReq` | 设备侧是否认为 Hello 已就绪 |

注册表里还有两个常被忽略的键：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` 下的登录相关策略（是否允许 PIN 登录），以及 `HKLM\SYSTEM\CurrentControlSet\Services\NgcCtnrSvc` 的 `Start` 值（`4` 表示被禁用——有些加固基线会直接关掉容器服务，此时 Hello 整体不可用）。

事件侧的读法：注册成功与失败通常成对出现，失败事件里会带 HRESULT。看到 `0x8009000B`/`0x80090016` 就要回到 TPM 线去查；看到 `0x80090005`（`NTE_BAD_DATA`）则更像数据被篡改或版本不匹配。不要用事件数判断「有没有 PIN」，事件会被清理。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 判据与说明 | 年份 / 版本锚点 |
| --- | --- | --- | --- |
| 仍然成立 | `Ngc` 目录 + `1.dat`/`2.dat`/`PinHash` 布局 | 2019 之后的多版本样本一致 | Windows 10 1903–11 25H2 |
| 仍然成立 | 容器与 TPM 绑定、跨机复制失效 | 失败点在密钥释放而非文件读取 | 2016 引入至今 |
| 条件可用 | 软件 KSP 回退 | 仅无 TPM 或策略允许时出现 | 虚拟机、老旧设备 |
| 条件可用 | 生物识别模板与 PIN 共存 | 取决于 `WbioSrvc` 与硬件 | 2016 后各版本 |
| 窗口收窄 | 「删 Ngc 目录即可重置 Hello」 | 删除只影响下一次解锁，TPM 内对象残留，重注册可能失败 | 2024 年后的实践共识 |
| 窗口收窄 | Passkey 进入同一容器体系 | 24H2 起同一目录下出现 passkey 相关 protector，旧脚本按 PIN 假设解析会漏 | 2024–2025 的 24H2/25H2 |
| 已失效 | 「复制容器 + 复制 Protect 目录就能接管 PIN」 | TPM 绑定使这条路径在产品机上不成立 | 2018 年后的默认配置 |
| 仅历史题 | Windows 10 1607 的 Microsoft Passport 形态 | 早期路径与容器命名不同，且需手动启用 | 2016–2017 |

判断口径：2024–2026 的题里，只要 `Get-Tpm` 显示就绪，就按「容器不可移植」处理；题目若要求「从容器里取私钥」，正确解法通常是找软件 KSP 回退、找未清的登录会话，或者干脆走 DPAPI master key 这条侧路。以目标 Windows 版本的 Hello 实现细节为准，不确定处写「以实测为准」而不是硬套旧文章。

## 攻击链与解题流程

### Step 1：确认是否注册过 Hello

**目的**：先分清「没有容器」与「容器被删」，避免在空目录上做无用分析。

**命令**：

```powershell
dsregcmd /status | Select-String -Pattern 'AzureAdJoined|NgcSet|NgcPreReq|DeviceId'
Get-Service NgcCtnrSvc, NgcSvc, KeyIso, VaultSvc, WbioSrvc |
  Select-Object Name, Status, StartType
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Ngc" -Force -ErrorAction SilentlyContinue |
  Select-Object Name, Mode, LastWriteTime
```

**失败分支**：`dsregcmd /status` 输出 `AzureAdJoined : NO` 且 `NgcSet : NO`，说明设备没加入租户或没注册过，转向本地 PIN 场景；`Get-Service` 报 `找不到服务 NgcCtnrSvc` 说明该版本没有容器服务（极老版本或精简镜像）；`Get-ChildItem` 返回 `路径不存在` 是正常结论，不要当成权限错误。

### Step 2：枚举容器与时间线

**目的**：拿到容器清单与每个 blob 的规模、时间，判断有几个 protector、最近一次改动是什么。

**命令**：

```powershell
$root = "$env:LOCALAPPDATA\Microsoft\Ngc"
Get-ChildItem $root -Recurse -Force -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime, Attributes |
  Sort-Object LastWriteTime |
  Format-Table -AutoSize
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Protect" -Recurse -Force -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
```

**失败分支**：只有目录没有文件 → 容器被部分清理（只删了文件没删目录）；`LastWriteTime` 全部相同且等于镜像制作时间 → 取证副本的时间戳不可信，改用 `$MFT` 或 USN 日志；`Get-ChildItem` 报 `拒绝访问` → 用 SYSTEM 或离线挂载，不要在当前用户上下文反复重试。

### Step 3：判定密钥归属（TPM 还是软件 KSP）

**目的**：这一步决定「容器能不能带走」，是整道题的分叉点。

**命令**：

```powershell
Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled, ManagedAuthLevel
Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm |
  Select-Object IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion
certutil -csp "Microsoft Platform Crypto Provider" -key
```

**失败分支**：`Get-Tpm` 报 `无法启动 TPM 管理`（`The TPM could not be started`）→ TPM 被固件禁用或不存在，按软件 KSP 处理；`Win32_Tpm` 返回 `Invalid class` → 极老系统或 TPM 1.2 且 WMI 提供程序缺失；`certutil -csp ... -key` 返回 `0x80090016 (NTE_BAD_KEYSET)` → 该 CSP 下没有密钥容器，容器一定由别的 KSP 保护。

### Step 4：验证「跨机失效」与「删目录不等于清 TPM」

**目的**：把两条最常见的错误经验用可复现的实验否掉，形成报告里的硬证据。

**命令**：

```powershell
# 在隔离测试机上：只复制 Ngc 与 Protect 目录，然后尝试解锁
robocopy "$env:LOCALAPPDATA\Microsoft\Ngc" "D:\ngc-copy" /E /COPY:DAT
# 观察凭据 UI 与事件（不要在生产机上做）
wevtutil qe "Microsoft-Windows-HelloForBusiness/Operational" /c:10 /rd:true /f:text
```

**失败分支**：复制后 PIN 界面出现但输入即失败 → 符合 TPM 绑定预期，记录错误码即可；若复制后竟能解锁，说明源机是软件 KSP，回到 Step 3 重新确认 `certutil` 输出；`wevtutil` 报通道不存在（`The specified channel could not be found`）→ 用 `Get-WinEvent -ListLog *Hello*` 找实际通道名再查。

### Step 5：与应用侧证据对账

**目的**：确认容器是否被真正使用过（而不是注册后闲置），并给出「还能从哪拿凭据」的结论。

**命令**：

```powershell
cmdkey /list
Get-ChildItem "$env:APPDATA\Microsoft\Vault" -Recurse -Force -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
Get-WinEvent -ListLog *Hello*,*Device Registration* -ErrorAction SilentlyContinue |
  Select-Object LogName, IsEnabled, RecordCount
```

**失败分支**：`cmdkey /list` 输出 `* NONE *` 且 Vault 目录为空 → 该用户没有存凭据，结论应写「容器存在但无凭据可取证」；Vault 目录有 `.vcrd` 但解不开 → 缺 master key，改走 DPAPI 路径；事件日志 `RecordCount` 为 0 且 `IsEnabled=False` → 通道被禁用，日志线不可用，报告里要标注缺失而不是「无活动」。

## 常见变体与绕过

### 变体 1：无 TPM 的软件 KSP 回退

虚拟机上 `TpmPresent=False`，容器由软件密钥保护。机制差异是密钥在用户 profile 里而非 TPM；检测差异是复制容器 + master key 后仍可能解锁成功，此时「跨机失效」不成立。

### 变体 2：WHfB 云信任 vs 证书信任

云信任下设备只用 NGC 容器里的密钥换 PRT，证书信任下 `Certificates -CurrentUser\My` 里还有一张登录证书、其私钥在容器内。机制差异是凭据链多一跳；检测差异是证书信任场景要同时查证书容器与 NGC 目录。

### 变体 3：只设 PIN 不开生物识别

`WbioSrvc` 停止，`Protectors` 下只有 PIN 相关条目。机制差异是解锁面单一；检测差异是容器目录里没有生物识别 protector，取证时不要去找「指纹模板」。

### 变体 4：生物识别模板

`WbioSrvc` 运行时，模板存于 `C:\Windows\System32\WinBioDatabase` 下的数据库文件。机制差异是模板与 NGC 分离存放；检测差异是模板文件的 mtime 与 `%ProgramData%` 的日志能对上，而 NGC 目录里看不到模板。

### 变体 5：passkey 与 PIN 共存

24H2 之后同一 `Ngc` 根下出现 passkey 相关容器。机制差异是保护器类型增加；检测差异是按「只有 PIN protector」写的解析脚本会漏掉 passkey 容器，取证清单要按目录遍历而不是按固定文件名。

### 变体 6：PIN 重置后的旧 protector 残留

同一用户出现两个容器 GUID。机制差异是重置只新建容器、不保证清理旧的；检测差异是旧容器仍能读出 `PinHash`，容易被误判为「当前 PIN 的校验材料」。

### 变体 7：Enterprise State Roaming 打开

`Ngc` 不漫游但设置项漫游。机制差异是换设备后策略一致、密钥全无；检测差异是两台设备 `dsregcmd` 都显示 `NgcSet : YES`，但只有一台有容器目录。

### 变体 8：域内证书信任下的容器重建

`certutil -DeleteHelloContainer` 删容器后重新注册。机制差异是删除只清文件、不清 TPM 对象；检测差异是重注册可能失败并落 `0x80090016`，此时才需要清 TPM——这也解释了为什么「直接删目录」是坏建议。

### 变体 9：整机快照 / vTPM 迁移

Hyper-V 的 vTPM 状态随虚拟机文件走。机制差异是绑定对象变成虚拟 TPM；检测差异是快照还原后容器仍可用，与物理机的结论相反。

### 变体 10：与 Credential Guard 同存

CG 生效时派生凭据不可得，但 Hello 容器里的私钥仍可用于签名/解密。机制差异是两套隔离并行；检测差异是 `SecurityServicesRunning=1` 与 `Ngc` 目录同时存在，不要因为看到 CG 就放弃 Hello 这条线。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `dsregcmd /status` | 设备加入状态与 `NgcSet` | 无参数，输出分节，建议 `Select-String` 过滤 |
| `Get-Tpm` / `tpm.msc` | TPM 就绪与版本 | 固件禁用时报「无法启动 TPM 管理」 |
| `Win32_Tpm` WMI | `SpecVersion`、启用状态 | 命名空间 `root\CIMV2\Security\MicrosoftTpm` |
| `certutil -csp` | 列 PCP 密钥容器 | 用于判定 TPM 绑定 |
| `certutil -DeleteHelloContainer` | 删除当前用户 Hello 容器 | 破坏性，仅在隔离机验证 |
| `Get-ChildItem -Force` | 枚举容器与时间线 | 注意隐藏项与 ACL |
| Impacket `dpapi` | 离线解 DPAPI blob | 需要 master key 或用户密码 |
| `pypykatz` | 从镜像/minidump 取 DPAPI 材料 | 与 `Ngc` 目录交叉验证 |
| mimikatz `dpapi::` | master key 与凭据解密 | 仅用读侧子命令 |
| Volatility3 | `windows.registry.printkey` 读 PassportForWork | 离线 hive 路线 |
| Process Monitor | 抓 `NgcCtnrSvc` 的文件与注册表访问 | 过滤 `Path contains Ngc` |
| `wevtutil` / `Get-WinEvent` | Hello 与设备注册通道 | 通道可能默认禁用 |

只读采集脚本（PowerShell，输出证据，不删不改）：

```powershell
# ngc-triage.ps1 - 只读盘点 Hello/NGC 状态
$report = [ordered]@{ at = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME" }
$root = Join-Path $env:LOCALAPPDATA 'Microsoft\Ngc'
$report.ngc_exists = Test-Path $root
if ($report.ngc_exists) {
  $report.containers = Get-ChildItem $root -Directory -Force -ErrorAction SilentlyContinue |
    ForEach-Object {
      $files = Get-ChildItem $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue
      [ordered]@{
        guid        = $_.Name
        last_write  = $_.LastWriteTime.ToString('o')
        file_count  = $files.Count
        total_bytes = ($files | Measure-Object Length -Sum).Sum
        names       = @($files.Name | Select-Object -Unique)
      }
    }
}
$report.services = Get-Service NgcCtnrSvc, NgcSvc, KeyIso, VaultSvc, WbioSrvc -ErrorAction SilentlyContinue |
  ForEach-Object { [ordered]@{ name = $_.Name; status = "$($_.Status)"; start = "$($_.StartType)" } }
$report.tpm = try {
  $t = Get-Tpm -ErrorAction Stop
  [ordered]@{ present = $t.TpmPresent; ready = $t.TpmReady; enabled = $t.TpmEnabled }
} catch { [ordered]@{ error = $_.Exception.Message } }
$report.dsreg = (dsregcmd /status 2>$null) | Select-String -Pattern 'AzureAdJoined|NgcSet|NgcPreReq' |
  ForEach-Object { $_.Line.Trim() }
$report | ConvertTo-Json -Depth 6 | Tee-Object "$env:TEMP\ngc-triage.json"
```

脚本的边界写清楚：它不调用 `certutil -DeleteHelloContainer`，不打开 TPM 句柄，也不尝试解锁容器；只读目录、服务、TPM 状态与 `dsregcmd` 输出四类事实。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 删掉 `Ngc` 目录后系统仍能登录，重设 PIN 又报错 | 删除只清文件，TPM 内对象残留，重注册时键冲突 | `certutil -csp "Microsoft Platform Crypto Provider" -key` 仍列出对象；对照事件里的 `0x80090016` |
| 复制容器到另一台机器，PIN 界面出现但解锁全失败 | 容器密钥由源机 TPM 释放，目标机拿不到 | 目标侧错误码 `0x8009000B`；`Get-Tpm` 两台都就绪 |
| `NgcSet : YES` 但找不到 `Ngc` 目录 | 容器在另一个用户 profile，或设备已重装但注册状态未清 | 遍历 `C:\Users\*\AppData\Local\Microsoft\Ngc`；比对 `dsregcmd` 的 `DeviceId` |
| `Get-Tpm` 报「无法启动 TPM 管理」 | 固件禁用 TPM 或 TPM 1.2 无对应 WMI 提供程序 | `tpm.msc` 的状态页；`Win32_Tpm` 是否返回 `Invalid class` |
| 把 `1.dat` 当标准 DPAPI blob 解，工具报格式错误 | 容器是自有封装，只有 `PinHash` 等字段带 DPAPI 头 | 看首 4 字节是否为 `01 00 00 00` 且后跟 provider GUID |
| 打开 ESR 后以为换机可继承 Hello | 密钥不随设置漫游 | 新设备上有策略无容器目录，`NgcSet` 仍为 YES |
| `certutil -DeleteHelloContainer` 在非提升下也「成功」 | 它只删当前用户容器，不需要管理员 | 删后目录消失但 TPM 对象仍在，属预期而非失败 |
| 事件通道查到 0 条就断言「没注册过」 | 通道默认禁用或日志被清理 | `Get-WinEvent -ListLog` 看 `IsEnabled`；对照文件时间线 |

## 进阶方向

1. 用 Process Monitor 抓一次完整 PIN 解锁，记录 `NgcCtnrSvc` 打开了哪些文件、哪些 TPM 命令，形成「解锁序列」基线。
2. 在无 TPM 虚拟机上复现软件 KSP 回退，比较 `Protectors` 目录与 TPM 机器上的差异，找出可判定的文件级特征。
3. 研究 `1.dat` 的封装格式：用已知 PIN 的样本做差分，确认哪些字段随 PIN 变化、哪些随机器变化。
4. 把 `WinBioDatabase` 模板文件的 mtime 与 `Ngc` 目录 mtime 对齐，验证「先设 PIN 再录指纹」的注册顺序假设。
5. 在 24H2 上枚举 passkey 容器，观察它与 PIN 容器在 `Protectors` 下的命名差异，更新解析脚本。
6. 对比整机快照（含 vTPM）与仅复制目录两种迁移方式，写出各自的成功/失败判据，作为报告里的对照实验。

## 参考来源

- [Windows Hello for Business 概述](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/)（访问于 2026-12-14）
- [Windows Hello for Business 部署指南](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/deploy/)（访问于 2026-12-14）
- [certutil 命令行参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)（访问于 2026-12-14）
- [CNG 密钥存储与检索](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-and-retrieval)（访问于 2026-12-14）
- [使用 dsregcmd 排查设备注册问题](https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd)（访问于 2026-12-14）
- [Inside the NGC Container（从业者分析）](https://endpointweekly.com/blog/whfb-ngc-container-explained.html)（访问于 2026-12-14）
- [Impacket（含 dpapi 模块）](https://github.com/fortra/impacket)（访问于 2026-12-14）
- [pypykatz](https://github.com/skelsec/pypykatz)（访问于 2026-12-14）
