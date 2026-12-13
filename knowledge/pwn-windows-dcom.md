---
title: "CTF Pwn - Windows DCOM 与 COM 激活攻击面"
categories: ["pwn"]
topics:
  - "COM/DCOM 激活与 OXID 解析"
  - "AppID 与 RunAs 身份继承"
  - "MSRPC 接口与反序列化"
  - "跨会话与远程激活"
signals:
  - "目标枚举出 DCOM 应用或 CLSID/AppID 注册表项可写"
  - "RPC 端点上暴露 IRemoteSCMActivator 或 IRemUnknown"
  - "程序调用 CoCreateInstance/CoGetClassObject 且 CLSID 从外部配置读取"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows DCOM 与 COM 激活攻击面

> **适用版本**：Windows 7 至 Windows 11 24H2 / Server 2008 至 2025，COM 基础设施版本自 NT 5.0 起基本稳定
> **最后更新**：2026-12-10
> **覆盖**：CLSID 解析与三条激活路径、AppID 与 RunAs 身份继承、Registry 覆盖与 DACL、ORPC/OBJREF 封送与认证级别、CoGetInstanceFromFile 类加载、跨会话横向与提权组合、oleview 枚举与返回值判读
> **参考**：Component Object Model Specification、DCOM Remote Protocol、MSRPC 认证级别定义、OleView .NET 与 DCOMCNFG 文档、Enigma0x3 的 DCOM 横向移动研究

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

DCOM 题的核心从来不是"能不能打通"，而是"谁替你启动进程、用哪个令牌"。先判断激活发生在哪一侧（进程内 / 本地服务器 / 远程），再决定要不要碰注册表。

看到 `CoCreateInstance` 失败但 `CoGetClassObject` 成功，说明类对象工厂被注册而实例化被权限拦住，下一步查 `AppID` 的 `LaunchPermission`；看到进程树里凭空出现 `DllHost.exe /Processid:{...}`，说明激活已落到 COM 代理宿主，下一步反查该 `AppID` 对应的 `RunAs`。

看到服务端只接受 `PKT_PRIVACY`，说明未认证的 ORPC 会被直接拒绝，下一步转向已认证的绑定或找 `IRemUnknown` 侧信道；看到 `0x80040154`（`REGDB_E_CLASSNOTREG`）而注册表明明有键，说明位宽视图错位，下一步检查 `Wow6432Node`。

看不到任何 `DCOM` 流量而只有本地 ALPC 调用，说明题目其实是本地 COM 劫持，身份继承的价值归零，重心应转到 DLL 搜索顺序与写权限。

- **任意 CLSID 注册表子键可写**：说明可做 COM 劫持，下一步确认写入位置是 `HKCU`（仅本用户）还是 `HKLM`（全局，含服务进程）。
- **AppID 的 `RunAs` 为 `Interactive User`**：说明激活进程会继承当前交互会话的令牌，下一步找 `LocalServer32` 路径是否可写。
- **`rpc ping` 通且 epmapper 未认证**：说明可枚举接口并解析 OXID，下一步抓 `ServerAlive2` 返回的绑定串确定端口与网卡。
- **程序从外部配置文件读 CLSID**：说明存在可控 CLSID 注入，下一步验证是否走到 `CoGetInstanceFromFile`/`CoGetInstanceFromIStorage`。
- **目标进程以 Session 0 运行而攻击载荷在 Session 1**：说明图形界面对象不可用，下一步改走服务或计划任务链。
- **`CoInitializeSecurity` 在进程早期被调用**：说明进程级安全描述符已固化，下一步确认它是否把认证级别压到了 `NONE`。

## 核心知识点

### 1. 激活模型：CLSID 解析与 OXID

COM 激活的本质是"给定一个 CLSID，由系统决定谁来承载对象"，`CoCreateInstance` 先查注册表再分派到三条路径之一。

- **进程内**：`HKCR\CLSID\{GUID}\InprocServer32` 存在时直接 `LoadLibrary` 该 DLL，代码运行在调用方进程，权限等同调用者。
- **本地服务器**：`LocalServer32` 指向 EXE，由 `DllHost.exe`、`svchost.exe` 或该 EXE 自身承载，令牌由 `AppID` 的 `RunAs` 决定。
- **远程**：`RemoteServerName` 或 OXID 绑定把激活请求封装成 ORPC，投递到目标机的 `IRemoteSCMActivator::RemoteCreateInstance`。
- **OXID 解析**：`ServerOxid` 给出 OXID 的 GUID，`ServerOxidBindings` 给出字符串绑定，`IOXIDResolver::ServerAlive2` 在未认证时即可返回网卡列表与端口。
- **绑定串形态**：`ncacn_ip_tcp:host[port]`、`ncacn_np:\\host\pipe\epmapper`，动态端口常落在 49152–65535 区间。
- **注册表视图**：32 位与 64 位进程读不同的 `Wow6432Node` 分支，CLSID 只注册一侧时另一侧直接未命中。
- **`CLSCTX` 组合语义**：`INPROC_SERVER`(1)、`INPROC_HANDLER`(2)、`LOCAL_SERVER`(4)、`REMOTE_SERVER`(16)，组合时按进程内优先、本地次之、远程最后的顺序尝试。
- **`CoGetClassObject` 与 `CoCreateInstance` 的差别**：前者返回 `IClassFactory` 并可复用，后者每次实例化；工厂对象被缓存时表现为激活流量缺失。
- **`CoInitializeSecurity` 的影响**：进程级安全描述符一旦设置就不可撤销，会覆盖接口级的注册值，读流量前先确认它是否被压到 `RPC_C_AUTHN_LEVEL_NONE`。
- **`ROT` 运行对象表**：`RegisterActiveObject` 把已实例化的对象挂进 ROT，`GetActiveObject` 可绕过激活直接取指针，枚举 ROT 等于拿到资产清单。

常见返回值可以直接映射到根因：

- `REGDB_E_CLASSNOTREG`（`0x80040154`）：CLSID 未注册，或只注册在另一侧位宽视图。
- `CO_E_SERVER_EXEC_FAILURE`（`0x80080005`）：`LocalServer32` 指向的 EXE 不存在或无法启动。
- `0x80070005`（`E_ACCESSDENIED`）：`LaunchPermission` 的 DACL 拒绝当前主体。
- `CO_E_CLASSSTRING`：注册表值被写成非法类型，常见于劫持后格式错误。

追踪激活链路优先抓 `DllHost.exe` 子进程，命令行里带 `/Processid:{AppID}`，可直接反查 `AppID` 键；远程激活失败时先用 `rpc ping` 确认 epmapper 可达，再判断 SCM 是否只允许已认证调用。

### 2. 注册表与权限：AppID、RunAs 与 DACL

`AppID` 是身份继承的枢纽：同一个 CLSID 挂在哪个 `AppID` 下，决定了激活进程跑成谁。

- **`RunAs` 取值**：`Interactive User` 表示以当前登录的交互用户身份启动，是典型的跨权限提权点；`LocalSystem` 表示服务令牌；普通用户名则走凭据解析。
- **`Service` 取值**：与 `RunAs` 组合后由 SCM 决定是否复用已有服务进程，`Service` 存在时激活多半落在 `svchost.exe`。
- **`LaunchPermission`**：二进制安全描述符（`O:BAG:BAD:(A;;CCDCLCSWRP;;;SY)` 这类 SDDL 形态），控制谁能启动服务器。
- **`AccessPermission`**：控制谁能连上已运行的对象，`LaunchPermission` 放开而 `AccessPermission` 收紧时表现为"起得来、连不上"。
- **`HKCU\Software\Classes\CLSID`**：用户级注册表优先于 `HKLM` 的机器级注册，普通用户无需管理员即可覆盖系统 CLSID，但只对该用户生效。
- **`HKCU` 覆盖面**：以服务身份运行的进程读不到交互用户的 `HKCU`，想影响 `LocalSystem` 必须落到 `HKLM`。
- **`LocalService`/`NetworkService`**：两个键把激活进程钉在低权服务账户上，后者带机器账户凭据可做网络认证，前者只能用匿名或协商认证。
- **`RunAs` 与登录类型的交互**：`Interactive User` 走 `LOGON32_LOGON_INTERACTIVE`，取不到交互会话时直接激活失败而非降权。
- **`AppID` 的 `AuthenticationLevel`**：该值覆盖 CLSID 级的认证要求，值为 1 表示无认证，是服务端被降级配置的直接证据。
- **注册表虚拟化**：32 位进程写 `HKLM\Software` 会被重定向到 `Wow6432Node`，改错分支等于没改，回读必须用同一视图。

判读顺序建议先看 `LocalServer32` 是否落在可写目录（`%TEMP%`、用户目录、`ProgramData` 子目录），再看 `RunAs` 是不是 `Interactive User`，最后确认 DACL 是否允许写入。三者同时满足时，劫持一条注册表路径即可让高权限进程加载任意模块。

一个常被忽略的细节：`TreatAs` 与 `InprocServer32` 缺省值不同，`TreatAs` 会把激活重定向到另一个 CLSID，只写 `InprocServer32` 的空值（空字符串）则让系统回落到 `LocalServer32`，两种写法在不同 Windows 版本上表现不一致。

### 3. MSRPC 与接口：ORPC、OBJREF 与认证级别

DCOM 的跨进程传输建立在 MSRPC 之上，但对象语义由 ORPC（Object RPC）承载，理解封送格式才有机会做中间人或伪造。

- **ORPC 头**：请求携带 `ORPCThis`/`ORPCThat` 结构（版本号、`flags`、`reserved1`），其中 `flags` 的 `ORPCF_LOCAL` 与 `ORPCF_NULL` 影响接收端如何解析后续参数。
- **`OBJREF` 自定义封送**：跨公寓传递接口指针时序列化为 `OBJREF` 结构，签名为小端 `0x574f454d`，即 `MEOW` 魔数，后接 `OBJREF_STANDARD`/`OBJREF_HANDLER`/`OBJREF_CUSTOM` 变体。
- **`OBJREF_CUSTOM`**：直接内嵌一段 `CLSID` + `IStorage` 字节流，接收端调用 `CoUnmarshalInterface` 时按该 CLSID 加载反序列化器，是对象劫持的落点。
- **认证级别**：`RPC_C_AUTHN_LEVEL_NONE`(1) 无认证、`CONNECT`(2) 仅握手、`CALL`(3) 每调用校验、`PKT`(4) 完整性、`PKT_INTEGRITY`(5)、`PKT_PRIVACY`(6) 加密；服务端只接受高等级时低等级请求返回 `RPC_S_SEC_PKG_ERROR`。
- **认证服务**：`RPC_C_AUTHN_WINNT`（NTLM）与 `RPC_C_AUTHN_GSS_NEGOTIATE`（Kerberos）决定能否做中继，NTLM 下 `PKT_PRIVACY` 依赖会话密钥，无凭据无法伪造。
- **常见接口**：`IStorage`（复合文档访问）、`IRemoteSCMActivator`（远程激活）、`ISystemActivator`（旧版激活）、`IRemUnknown2`（引用计数与查询接口）、`IDispatch`（后期绑定）。
- **`IDispatch` 滥用**：脚本宿主按 `ProgID` 做后期绑定，`GetIDsOfNames` + `Invoke` 可在无类型库的情况下调用任意 `DISPID`，是钓鱼文档与 HTA 载荷的通用跳板。
- **`NDR` 封送约定**：参数按 `[in]`/`[out]` 方向复制，`[size_is]` 与 `[length_is]` 决定数组边界，长度字段与缓冲区不同步处即经典的堆溢出窗口。
- **`IPID` 三元组**：`OBJREF` 内含 `OXID` 与 `IPID`，`IPID` 指向具体接口，伪造 `IPID` 无法命中，必须走完整的解析路径。
- **`IDL` 与代理桩**：类型库里的 `DISPID` 与 `vtable` 顺序决定调用约定，逆向时先还原 `IDL` 再谈构造请求。

判断能不能做未认证交互，看 `ServerAlive2` 是否返回绑定串、`RemoteCreateInstance` 是否在 `NONE` 级别接受；只要服务端强制 `PKT_PRIVACY`，就必须先拿到可用凭据，攻击面立刻从"协议漏洞"退化为"凭据问题"。

### 4. 序列化与对象劫持：从文件到进程

"让高权限进程加载我的代码"在 COM 语境下有几条成熟路径，区别只在加载入口是注册表、文件还是封送流。

- **`CoGetInstanceFromFile`**：传入文件名与 `CLSID`，函数打开复合文档并从其中读出类标识，再实例化；文件内容可控即等于类可控。
- **`CoGetInstanceFromIStorage`**：同上但由调用方提供 `IStorage`，常见于 Office 文档嵌入对象的场景，攻击者控制 `OLE` 流即可。
- **`IPersistFile`/`IPersistStorage`**：对象加载时回调 `Load`，实现方若按文件内容决定后续 DLL，就形成二次加载点。
- **`CoLoadLibrary` 搜索顺序**：优先应用程序目录，其次系统目录与 `PATH`，模块名不带路径时可被同名 DLL 侧加载。
- **`OBJREF` 类型混淆**：低权限进程解析高权限进程投递的 `OBJREF_CUSTOM` 时按攻击者给的 `CLSID` 反序列化，得到的是攻击者选择的对象类型。
- **`CoUnmarshalInterface` 的副作用**：反序列化即触发 `QueryInterface` 与工厂加载，属于"解析即执行"，不需要业务层再调用任何方法。
- **`CompObj` 流结构**：复合文档的 `\x01CompObj` 流首部为 `Reserved1`、`Version`、`CLSID`，偏移固定，可脚本化改写后重新打包。
- **`ThreadingModel` 与加载时机**：`InprocServer32` 的 `ThreadingModel` 为 `Both`/`Free` 时模块在 `CoInitialize` 之后立即被加载，早于任何方法调用。
- **`LocalServer32` 命令行未加引号**：路径中的空格可被拆成"程序 + 参数"，用同名 EXE 抢占参数位置。
- **低完整性进程解析**：`AppContainer` 或 `Low IL` 进程跨完整性封送会被 `RPC_S_ACCESS_DENIED` 拒绝，不是所有劫持在低权上下文都成立。

判据是看调用点的参数来源：`CLSID` 硬编码则只能打注册表劫持，`CLSID` 来自配置/文件/网络则可以直接注入；`IStorage` 来自用户上传文件时优先检查复合文档内的 `\x01Ole` 流与 `CompObj` 流中的 `CLSID` 字段。

注意 `CoGetInstanceFromFile` 返回成功不等于对象已执行 `Load`，真正的执行要观察 `LoadImage` 事件或文件句柄变化，否则容易把"注册成功"误判为"加载成功"。

### 5. 跨会话与提权组合

DCOM 的价值在于它能借一个已有身份的进程做当前会话做不了的事，横向与提权往往共用同一套激活原语。

- **Session 0 隔离**：服务会话没有交互桌面，`ShellWindows`、`Shell.Application` 这类对象在 Session 0 里拿不到可用窗口，载荷必须有非图形路径。
- **激活上下文与令牌**：`SeTcbPrivilege` 只在部分激活路径上影响令牌选择，真正决定身份的是 `AppID` 的 `RunAs` 与 SCM 的登录类型。
- **`MMC20.Application`**：取 `Document.ActiveView` 后调 `ExecuteShellCommand`，等价于在宿主进程身份下起一个子进程。
- **`ShellWindows`**：`Item().Document.Application.ShellExecute` 走 `explorer.exe` 的身份，适合从低权限上下文跳到交互用户。
- **`Shell.Application`**：`ShellExecute` 与 `NameSpace().CopyHere` 可做落地与执行，判据是目标会话里存在 explorer。
- **`Win32_Process::Create`**：WMI 侧的同构原语，DCOM 激活 `WbemLocator` 后调用，返回 `ProcessId` 与 `ReturnValue`。
- **横向组合**：DCOM 触发 + 服务/计划任务落地，配合 `System32` 或服务目录可写性完成持久化。
- **会话枚举**：`WTSEnumerateSessions` 与 `ProcessIdToSessionId` 定位目标会话，`WTSQueryUserToken` 取会话令牌后才能 `CreateProcessAsUser`。
- **窗口站与桌面**：Session 0 的 `WinSta0` 不可交互，`STARTUPINFO.lpDesktop` 指向不存在的桌面会让 `CreateProcess` 静默失败。
- **`UAC` 提权类型**：`TokenElevationTypeLimited` 时拿到的是过滤令牌，必须经 `LinkedToken` 才能取回完整管理员令牌。

提权的最后一步通常不是 DCOM 自己完成的，而是 `ImpersonateLoggedOnUser`（拿到令牌后模拟）或 `CreateProcessAsUser`（带令牌起进程）。DCOM 负责把"以谁的身份执行"这一步解决掉，剩下的令牌复制交给 Win32 API。

### 6. 检测与利用要点

利用前先做一遍静态盘点，比盲打省时间：能枚举出的 `AppID`、可写的 CLSID 子键、暴露的 RPC 端点，三者交叉就能得到候选链。

- **枚举**：`oleview`（OleView .NET）列出全部 CLSID 与接口，`dcomcnfg` 的"组件服务"看 `AppID` 的 `RunAs` 与安全页。
- **探活**：`rpc ping -t ncacn_ip_tcp -e 135 host` 判断 epmapper 可达，`rpc dump` 类工具枚举端点。
- **注册表盘点**：对比 `HKLM` 与 `HKCU` 同名 CLSID，差异项就是可利用的覆盖点。
- **返回值判读**：`REGDB_E_CLASSNOTREG` 查位宽视图，`CO_E_SERVER_EXEC_FAILURE` 查 `LocalServer32` 路径，`E_ACCESSDENIED` 查 DACL。
- **进程取证**：`DllHost.exe` 的 `/Processid:{AppID}` 参数、`svchost.exe -k DcomLaunch` 的加载模块列表。
- **提权收尾**：`ImpersonateLoggedOnUser` 或 `CreateProcessAsUser`，注意 `SeImpersonatePrivilege` 是否在令牌里。
- **写权限边界**：`HKCU` 覆盖只影响当前用户，打服务进程必须 `HKLM` 写；`HKLM` 写通常意味着已经是管理员，此时 DCOM 只是持久化手段。
- **接口试探**：用 `RemQueryInterface` 逐 `IID` 请求，记录 `E_NOINTERFACE` 与成功返回，得到可用接口白名单。
- **日志审计**：`Microsoft-Windows-DistributedCOM` 通道记录激活失败码，权限类事件会直接暴露 DACL 配置错误。
- **端口认知**：135 只是 epmapper，真正的对象端点由动态端口承载，防火墙放行 135 不代表 ORPC 可达。
- **最小化验证**：先用只写日志的 DLL 验证加载路径，再替换为载荷，避免调试期反复触发目标防护。
- **可回滚**：劫持前导出原键值，验证后恢复，别把环境留在半劫持状态。

## 攻击链与解题流程

下面五步按"能不能通、通了用谁的身份、身份怎么固定"推进；每步的失败分支都指向下一处该看的证据，而不是盲目重试。

### Step 1：确认 DCOM 可用面

**目的**：确定目标是否开放 epmapper、是否存在可激活的 `AppID`，以及当前权限能写哪些注册表分支。
**命令**：`rpc ping -t ncacn_ip_tcp -e 135 <host>`；`oleview` 导出 CLSID 列表；`reg query "HKLM\SOFTWARE\Classes\AppID" /s /f "RunAs"`
**失败分支**：135 不通则退到 `ncacn_np`（`\pipe\epmapper`）或 `ncacn_http`；无 `RunAs=Interactive User` 的 AppID 则改看 `LocalServer32` 路径可写性。

判读：能枚举出 CLSID 但 ping 不通，说明对象在本地注册，题目重心是本地劫持而不是远程激活。

### Step 2：定位可写注册表点

**目的**：找出普通用户即可写入、且会被高权限进程读取的 CLSID 或 AppID 子键。
**命令**：`reg query "HKCU\Software\Classes\CLSID" /s`；`icacls` 检查 `LocalServer32` 指向目录的写权限；对比 `HKLM` 同名键确认覆盖效果
**失败分支**：`HKCU` 覆盖对服务无效时，检查目标进程的完整性级别与会话号，必要时改打 `HKLM` 或转向文件侧加载。

判读：只有 `HKLM` 可写时先确认当前令牌是否已是管理员，否则该路径不通，应回到用户级覆盖。

### Step 3：构造激活触发

**目的**：让目标以期望的身份实例化被劫持的 CLSID，把加载动作推进到 `LoadLibrary`。
**命令**：`CoCreateInstance(CLSID, NULL, CLSCTX_LOCAL_SERVER, IID_IUnknown, &p)`；远程用 `CoCreateInstanceEx` 指定 `COSERVERINFO` 的 `pwszName` 与认证信息
**失败分支**：`E_ACCESSDENIED` 说明 DACL 拦住，改请求 `CLSCTX_INPROC_SERVER` 验证注册表本身是否生效；`CO_E_SERVER_EXEC_FAILURE` 说明路径或依赖缺失。

判读：进程内分支成功而本地分支失败，说明注册表被读到了但服务启动受限，问题在启动权限而非劫持本身。

### Step 4：验证执行身份

**目的**：确认载荷跑在预期的用户与完整性级别下，而不是调用者自身的令牌。
**命令**：载荷内 `whoami /all`、`GetTokenInformation(TokenUser/TokenSessionId)`，或反连比对 SMB 会话用户名
**失败分支**：身份等于调用者说明命中了 `InprocServer32`（进程内分支不带提权），必须逼出 `LocalServer32` 分支或改走 `AppID` 的 `RunAs`。

判读：身份对了但会话号仍是 0，说明横向可用而交互不可用，下一步改非图形载荷。

### Step 5：提权收尾与横向

**目的**：把已获得的执行上下文转成稳定权限，或复制到相邻主机。
**命令**：`ImpersonateLoggedOnUser` + `CreateProcessAsUser` 起新进程；横向用 `Win32_Process::Create` 或 `MMC20.Application` 的 `ExecuteShellCommand`
**失败分支**：令牌缺 `SeImpersonatePrivilege` 时改用 `CreateProcessWithTokenW` 或回到服务/计划任务路径；跨会话失败则确认目标是否在 Session 0。

判读：令牌里 `TokenType` 为 `Impersonation` 时只能影响当前线程，需要 `DuplicateTokenEx` 转成 `Primary` 再起进程。

## 常见变体与绕过

- **HKCU CLSID 覆盖**：在用户注册表写同名 CLSID 的 `InprocServer32` 指向自有 DLL，系统优先读 `HKCU`；判据是同一 CLSID 在 `HKLM` 与 `HKCU` 下值不同。
- **`RunAs=Interactive User` 提权**：借交互用户令牌起本地服务器，低权限用户可获得该用户权限；判据是 `AppID` 安全页里 `RunAs` 显示为交互用户。
- **`TreatAs` 重定向**：改写 `TreatAs` 让系统把原 CLSID 当另一个类激活，绕过只检查 `InprocServer32` 的检测；判据是目标键下存在 `TreatAs` 子键。
- **复合文档 CLSID 注入**：在 `IStorage` 的 `CompObj` 流里写自定义 `CLSID`，`CoGetInstanceFromFile` 会照单加载；判据是文件可上传且被 COM 打开。
- **未认证 OXID 信息泄露**：`ServerAlive2` 在 `NONE` 级别返回绑定串与网卡，为横向提供端口与地址；判据是 135 端点允许匿名 `IOXIDResolver` 调用。
- **`OBJREF_CUSTOM` 反序列化**：用自定义封送流让接收端加载指定 CLSID 的反序列化器；判据是业务代码调用 `CoUnmarshalInterface` 且数据来自不可信通道。
- **`MMC20.Application` 横向**：通过 `Document.ActiveView.ExecuteShellCommand` 在目标用户身份下执行命令；判据是目标存在 `MMC20.Application` 的 `LocalServer32` 且 SMB 可达。
- **`ShellWindows` 借 explorer 执行**：`Item().Document.Application.ShellExecute` 借交互会话执行载荷，绕开 Session 0 限制；判据是目标有活跃 explorer 进程。

## 工具与脚本模板

- `oleview`：枚举全部 CLSID、接口与类型库，导出注册表快照用于比对劫持点。
- `dcomcnfg`：图形化查看 `AppID` 的 `RunAs`、`LaunchPermission`、`AccessPermission` 三项关键配置。
- `reg query /s /f`：批量筛 `RunAs`、`LocalServer32`、`TreatAs`，配合 `findstr` 缩小候选。
- `rpc ping -t ncacn_ip_tcp -e 135`：判断 epmapper 与 `ncacn_np` 端点是否可达，决定认证策略。
- `impacket` 的 `rpcclient`/`dcom` 模块：在 Linux 侧枚举端点、发起远程激活，便于脚本化。
- `icacls`：检查 `LocalServer32` 指向目录与 `%TEMP%` 的写权限，确认是否能落 DLL。
- `procmon`：过滤 `RegOpenKey` 与 `LoadImage`，观察 CLSID 解析顺序与模块加载路径。
- `Process Explorer`：看 `DllHost.exe` 的 `/Processid:{AppID}` 参数，反查承载进程的令牌。
- `whoami /all` 与 `GetTokenInformation`：确认载荷的 `TokenUser`、`TokenSessionId`、完整性级别。
- `powershell Get-Acl`：读取注册表键的 DACL，判断当前主体是否具备写入与设置值权限。
- `strings` 与复合文档解析脚本：从 `.doc`/`.xls` 的 `CompObj` 流里取出嵌入 `CLSID` 做比对。
- `wireshark` 的 DCE/RPC 解析器：确认 `bind`/`alter_context` 里的认证级别与认证服务类型。

```powershell
# 枚举 AppID 中带 RunAs 的条目，定位身份继承点
Get-ChildItem "HKLM:\SOFTWARE\Classes\AppID" | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.RunAs) { "{0} -> RunAs={1} Service={2}" -f $_.PSChildName, $p.RunAs, $p.LocalService }
}
# 对比用户级 CLSID 覆盖，差异项即劫持点
Get-ChildItem "HKCU:\Software\Classes\CLSID" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.PSChildName } | Sort-Object -Unique
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `REGDB_E_CLASSNOTREG` 但注册表有键 | 32/64 位视图错位，键只注册在一侧 | 分别查 `HKLM\SOFTWARE\Classes\CLSID` 与 `Wow6432Node` 分支 |
| 载荷进程身份等于当前用户 | 命中了 `InprocServer32` 进程内分支 | 换 `CLSCTX_LOCAL_SERVER` 或改 `LocalServer32` 触发服务分支 |
| `CO_E_SERVER_EXEC_FAILURE` | `LocalServer32` 路径不存在、引号缺失或依赖 DLL 缺失 | 核对命令行引号与工作目录，用绝对路径重试 |
| `HKCU` 覆盖对服务无效 | 服务进程不加载交互用户的用户注册表 | 改为写 `HKLM`，或选一个以交互用户运行的 `AppID` |
| OXID 解析成功但激活被拒 | 服务端强制 `PKT_PRIVACY` 认证 | 补齐 NTLM/Kerberos 凭据或改走已认证的绑定 |
| Session 0 里拿不到窗口对象 | 服务会话无交互桌面 | 改用 `Win32_Process::Create` 或计划任务落地 |

- 验证：写注册表后先用 `reg query` 回读确认值类型为 `REG_SZ` 且无尾随引号，再触发激活。
- 验证：抓 `procmon` 的 `LoadImage` 事件确认真实加载路径，排除 DLL 搜索顺序导致的误判。
- 验证：载荷内打印 `TokenUser`、`TokenSessionId`、`TokenElevationType`，与预期身份逐项比对。
- 验证：远程场景先用 `rpc ping` 与 `ServerAlive2` 确认绑定串可用，再发起 `RemoteCreateInstance`。
- 验证：横向执行后核对目标进程的父进程 PID，确认是 COM 宿主而非当前 shell 拉起的。

## 进阶方向

- `OBJREF_CUSTOM` 的完整字节布局：如何构造自定义封送流让 `CoUnmarshalInterface` 走到攻击者选定的 `CLSID`。
- `IRemUnknown2` 的引用计数语义：能否用 `RemQueryInterface` 在代理侧换取未授权接口。
- `OXID` 解析的时序问题：`ServerAlive2` 与 `ResolveOxid2` 在认证边界上的差异，是否存在竞态泄露。
- `AppID` 的 `Service` 与 `RunAs` 组合在 SCM 内部的令牌选择逻辑，哪些组合会落到 `LocalSystem`。
- 复合文档的 `IStorage` 结构与 `CompObj` 流解析，如何在文件层伪造被信任的 `CLSID`。
- DCOM 与 ALPC 的关系：`CoCreateInstance` 在本地是否会走 `ALPC` 端口，能否从端口名反推对象。
- 服务化场景下的 `System32` 写权限路径：`AppID` 的 `LocalService` 与 `ServiceDll` 组合能否形成持久化。
- 认证降级：服务端同时接受 `PKT_PRIVACY` 与 `NONE` 时，是否存在按接口粒度回落到无认证的路径。

## 参考来源

- Component Object Model Specification（Microsoft，COM 基础规范）
- DCOM Remote Protocol（MS-DCOM，远程激活与 OXID 解析章节）
- MSRPC 认证级别定义（`RPC_C_AUTHN_LEVEL_*` 常量语义）
- OleView .NET 与 DCOMCNFG 官方工具文档
- Enigma0x3 的 DCOM 横向移动系列研究（`MMC20.Application`、`ShellWindows`）
- James Forshaw 的 Windows 提权与 COM 研究（对象封送与令牌滥用）
