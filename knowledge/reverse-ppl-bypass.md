---
title: "CTF Reverse - PPL 保护绕过"
categories: ["reverse"]
topics:
  - "PS_PROTECTION 位域与 Signer 等级"
  - "受保护进程的句柄权限矩阵"
  - "内核任意写改写 EPROCESS.Protection"
  - "WerFault 反射加载与 PPL 上下文"
  - "ELAM 驱动回调与签名链约束"
signals:
  - "OpenProcess 打 lsass 返回 5 且 SeDebugPrivilege 已启用"
  - "驱动 IOCTL 里出现 EPROCESS.Protection 偏移写"
  - "WerFaultSecure.exe 被非系统进程拉起"
  - "Sysmon 10 对 PPL 进程的 GrantedAccess 请求被拒"
  - "RunAsPPL 注册表值被改写"
  - "ELAM 回调阻断第三方驱动加载"
  - "同一进程的 Token 与 Protection 字段不匹配"
load_when: "目标上出现受保护进程拒绝访问、驱动具备任意写、或需要判断 PPL 绕过路线在当前构建是否仍有效时加载本文"
---

# CTF Reverse - PPL 保护绕过

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) / 24H2 (26100)，x64 与 ARM64 语义一致
> **最后更新**：2026-12-14
> **覆盖**：PS_PROTECTION 位域、句柄权限矩阵、内核写原语、WerFault 加载信任链、ELAM 约束与检测面；不覆盖易受攻击驱动选型与驱动签名策略
> **参考**：Microsoft Learn「Configuring Additional LSA Protection」、Microsoft Learn ELAM 文档、Windows Internals 7th Ed. Part 2、Sysinternals 文档
> **边界**：与 `knowledge/pwn-windows-byovd.md` 分工是本文只讲 PPL 自身保护语义与绕过原语、不展开易受攻击驱动清单；与 `knowledge/misc-windows-byovd.md` 分工是本文不重复驱动加载与签名链的取证流程，仅在需要时一句带过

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

1. **看到 `OpenProcess` 返回 `5`（ERROR_ACCESS_DENIED），而当前进程已是管理员且 `SeDebugPrivilege` 处于 Enabled** → 意味着目标不是 DACL 拦截，而是 PPL 的对象引用检查在拦你 → 下一步 `Get-Process lsass | Select-Object Id` 拿到 PID，再用 Process Explorer 的 Security 页或 WinObjEx64 确认 `Protection` 列是 `PsProtectedSignerLsa` 还是 `PsProtectedSignerAntimalware`。
2. **看到 `NtQueryInformationProcess` 的 `ProcessProtectionInformation`（类 61）返回 `Type=1, Signer!=0`** → 这是 PPL（Light）的判据，`Type=2` 才是完整 PP（WinSystem），后者连内核态改字段都受额外约束 → 下一步按 Signer 值决定路线：4（Lsa）/3（Antimalware）优先走内核写，5/6（Windows/WinTcb）要评估补丁窗口。
3. **`tasklist /svc` 或 Process Explorer 里 `MsMpEng.exe`、`lsass.exe`、`csrss.exe` 的 Protection 列非空** → 说明这些进程已被保护，常规 minidump、`procdump -ma`、`TerminateProcess` 全会失败 → 下一步别急着写利用，先用 `Get-CimInstance Win32_DeviceGuard` 看 Memory integrity 是否开启，HVCI 开着时内核改代码页这条路直接排除。
4. **驱动 IOCTL 分发器里出现对进程对象的 `ObOpenObjectByPointer` 再写 `+0x??` 单字节** → 典型的 `EPROCESS.Protection` 清零原语 → 下一步用 `dt nt!_EPROCESS Protection` 确认偏移宽度是 1 字节、且相邻字段是 `+1` 的 `_EPROCESS` 其他位，避免写 4 字节踩坏邻居。
5. **Sysmon 事件 10（ProcessAccess）里出现 `TargetImage=lsass.exe`、`GrantedAccess=0x1fffff` 且 `CallTrace` 落在未知驱动** → 意味着有人试图整体打开 PPL 进程 → 下一步抓 `SourceImage` 与驱动签名者，判断是 BYOVD 还是自签测试驱动。
6. **`WerFaultSecure.exe` 的父进程不是 `svchost.exe`/`WerFault.exe`，或它加载了非 `System32` 路径的模块** → 这是 WerFault 反射加载路线的残留信号 → 下一步看进程的模块列表与 `Microsoft-Windows-WER-Diag` 事件，确认是否命中未修补构建。
7. **`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` 被改成 0 并且系统已重启** → 意味着 LSA 保护被关闭（不是绕过而是降级）→ 下一步核对该键是否被 Tamper Protection 自动回滚，以及 `Microsoft-Windows-Security-Mitigations` 有无告警。
8. **ELAM 驱动加载回调（`IoRegisterBootDriverCallback`）在启动早期阻断某第三方驱动，事件里出现 `BdcbClassifyImage` 失败** → 意味着 ELAM 策略生效，靠「加载一个自签驱动去改 PPL」这条链被掐断 → 下一步改走已签名驱动（BYOVD）或纯用户态路线。
9. **进程 Token 指向 `SYSTEM` 但 `Protection` 为 0，或反之** → 说明有人手工改过其中一个字段，两个字段本应同源 → 下一步用 Volatility 3 从内存镜像交叉验证 `_EPROCESS.Token` 与 `_EPROCESS.Protection`。
10. **`sc.exe query` 显示 EDR 服务 `STATE: 4 STOPPED` 但进程仍在跑** → 服务被停但内核回调还挂着，属于「假停」→ 下一步检查 `ObRegisterCallbacks` 是否被摘，以及服务恢复策略 `sc qfailure`。

## 核心知识点

### PS_PROTECTION 位域与 Signer 等级

`_EPROCESS` 里保护信息只有一个字节，结构定义在 `winternl.h` 的 `PS_PROTECTION`：

```c
typedef struct _PS_PROTECTION {
    union {
        UCHAR Level;
        struct {
            UCHAR Type   : 3;   // 0=None 1=Light(PPL) 2=Full(PP)
            UCHAR Audit  : 1;   // 1=仅审计不拦截
            UCHAR Signer : 4;   // 0..7，见下表
        };
    };
} PS_PROTECTION;
```

Signer 取值：0 `None`、1 `Authenticode`、2 `CodeGen`、3 `Antimalware`、4 `Lsa`、5 `Windows`、6 `WinTcb`、7 `WinSystem`。数值越大信任越高，**比较是「调用者 Signer ≥ 目标 Signer」才放行**，因此把目标 Signer 从 4 降到 1 就能被 3 的进程打开。

关键点在于：保护等级不是 ACL，`Protection` 字节不参与 `SeAccessCheck`，它是在对象管理器递增句柄计数时被单独读取的。所以「给 lsass 加一个允许 Everyone 的 ACE」这种思路完全无效；反过来，只要能把这一字节改成 0，DACL 立刻重新变成唯一门槛，而管理员本来就有 `SeDebugPrivilege`。

偏移必须从符号取：`dt nt!_EPROCESS Protection`。同一台机器换构建号（例如 22631 → 26100）偏移就会变，硬编码偏移是这个方向最常见的翻车点。

### 句柄权限矩阵：为什么 SeDebugPrivilege 无效

`SeDebugPrivilege` 的作用是让 `SeAccessCheck` 跳过 DACL 判断，它**不参与** PPL 检查。检查发生在 `ObpIncrementHandleCountEx` 里：当对象类型是 `PsProcessType` 且目标 `Protection.Type != 0` 时，会调用保护判定，调用者 Signer 不足就返回 `STATUS_ACCESS_DENIED`，`NtOpenProcess` 把它翻译成 `ERROR_ACCESS_DENIED`（5）。

实测可直接记忆的矩阵（PPL 目标，管理员令牌）：

| 请求权限 | 结果 | 说明 |
| --- | --- | --- |
| `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000) | 成功 | 唯一稳定的只读口 |
| `SYNCHRONIZE` (0x100000) | 成功 | 可 `WaitForSingleObject` |
| `PROCESS_QUERY_INFORMATION` (0x400) | 拒绝 | 连基础查询都不给 |
| `PROCESS_VM_READ` (0x10) | 拒绝 | 读内存被掐 |
| `PROCESS_CREATE_THREAD` (0x2) | 拒绝 | 注入失效 |
| `PROCESS_TERMINATE` (0x1) | 拒绝 | 击杀失效 |

两个容易踩的细节：`OpenProcess(PROCESS_ALL_ACCESS)` 会连带失败，而 `0x1000|0x100000` 组合能拿到一个「只能等、只能查基本信息」的句柄；另外进程退出时 `SYNCHRONIZE` 句柄仍然有效，可以据此做存活探测而不触发拒绝日志。

### 内核侧改写：EPROCESS.Protection 的写原语

拿到任意内核写之后，最省事的做法是只改 1 个字节：

```c
// 伪代码：仅示意原语，不含武器化实现
PEPROCESS p = NULL;
PsLookupProcessByProcessId((HANDLE)Pid, &p);   // 引用计数 +1
PUCHAR prot = (PUCHAR)p + g_ProtectionOffset;  // 偏移来自 PDB
UCHAR old = *prot;
*prot = 0;                                     // 降为无保护
// ... 做你的事 ...
*prot = old;                                   // 收尾还原
ObDereferenceObject(p);
```

三点必须注意。第一，`PsLookupProcessByProcessId` 之后进程可能已经退出，`_EPROCESS` 内存被回收再分配，写进去就是随机破坏，正确做法是配合 `PsGetProcessExitStatus` 或先挂 `PsSetCreateProcessNotifyRoutineEx` 记录。第二，写之前要确认目标页可写：`_EPROCESS` 在非分页池，正常情况下可写，但某些内核缓解（如 `Kernel Data Protection` 在 22H2 之后对部分结构启用只读映射）会让直接写触发 `KERNEL_SECURITY_CHECK_FAILURE`（`0x139`）。第三，**PatchGuard 不检查 `EPROCESS.Protection`**，所以这个改法不会蓝屏；会被蓝屏的是改 SSDT/IDT/模块链表那一类，本文边界外。

如果手上只有「任意地址读」没有写，那就得换路线：找驱动里 `IoAllocateMdl` + `MmMapLockedPagesSpecifyCache` 的现成写原语，或者找 `MmMapIoSpace` 的封装。HVCI 开着时这类映射对代码页无效，但对 `_EPROCESS` 所在的数据页仍然有效，这也是「数据面攻击在 HVCI 时代仍是主战场」的原因。

### WerFault / WerFaultSecure 的 PPL 加载信任链

这条路线不碰内核，而是借一个**本身就是 PPL 的进程**替你去打开目标。`WerFaultSecure.exe` 在 Windows 10 1809 之后以 PPL 身份运行，职责之一是对受保护进程（含 lsass）生成转储，因为只有 PPL 才有权限读 lsass 的内存。

原始缺陷的形态是：崩溃进程可以影响 WER 侧的行为，包括让 WER 以 PPL 身份加载某个模块（反射加载 / 侧加载），一旦加载成功，代码就运行在 PPL 上下文里，此时再用它自己的权限去 `OpenProcess(PROCESS_VM_READ, lsass)` 就能成功。2024 年公开的 PPLFault 一类研究走的就是这条「PPL 代打」的信任链，微软在后续累积更新里收紧了加载路径与调用者校验。

复现要点只有三个：目标必须是**该构建尚未修补**（19045 与 22631 的修补节奏不同，必须逐 build 复测）；崩溃进程与 WER 之间的参数传递要能落到「加载哪个文件」上；加载完成后要能稳定拿到 PPL 上下文的执行权。三条缺一条这条链就断。

CTF 里更常见的考法是给一个「异常」的 WER 调用栈或一份 `WerFaultSecure` 的模块列表，让你判断它是不是被侧加载了——看模块路径是否在 `System32` 之外、签名者是否为 Microsoft、以及 `Microsoft-Windows-WER-Diag` 事件里 `AppPath` 与 `ReportId` 的对应关系。

### ELAM 与签名链的约束

ELAM（Early Launch Antimalware）驱动在 `Boot` 阶段之前加载，必须带 EKU `1.3.6.1.4.1.311.61.1.1` 且由微软交叉签名，加载后可以注册 `IoRegisterBootDriverCallback`，在 `BdcbClassifyImage` 回调里对**其他驱动的镜像**给出「放行 / 阻止」，在 `BdcbStatusUpdate` 里拿到初始化结果。

对攻防双方的含义是双向的：防守方可以用 ELAM 在启动早期就把「不在白名单里的驱动」掐掉，让 BYOVD 与自签驱动在第一跳就失败；攻击方则要意识到，如果目标机器的 ELAM 策略收得很紧，那么「加载一个驱动去改 PPL」这条最直观的路会被堵死，此时只剩「已签名且未进阻止列表的驱动」与「纯用户态 PPL 代打」两条路。

还要区分 ELAM 与 WDAC/HVCI 的职责：ELAM 管的是「启动早期加载哪些驱动」，HVCI 管的是「内核代码页是否可写、签名是否合规」，WDAC 管的是「按策略允许哪些二进制运行」。三者叠加时，绕过其中一层不等于绕过全部，判断时必须分别取证。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：`PS_PROTECTION` 位域从 Windows 8.1 起稳定；`WerFaultSecure` 的 PPL 化从 1809 起；HVCI 默认开启从 Windows 11 22H2 起（新装设备）。

**当前状态分层**：

- **可用**：内核任意写改 `_EPROCESS.Protection`（1 字节），在所有未启用 KDP 只读映射的构建上有效，且不触发 PatchGuard。
- **条件可用**：WerFault 反射加载路线，只在**未打对应累积更新的构建**上成立，19045/22631/26100 三个 build 的修补时间点不同，必须逐 build 复测，不能写「通杀」。
- **已失效**：用户态直接 `OpenProcess` + `SeDebugPrivilege` 打 PPL；`DuplicateTokenEx` 拿到 SYSTEM 令牌再打 PPL（令牌等级与 Signer 是两套判断）。
- **仅检测面残留**：`RunAsPPL=0` 降级后重启，这条在启用了 Tamper Protection 的机器上会被回滚，只留下 `Microsoft-Windows-Security-Mitigations` 的告警。

**失效原因**：WerFault 路线是微软按 build 打补丁（加载路径校验 + 调用者身份校验）；`RunAsPPL` 路线是 Tamper Protection 默认开启后注册表写入被守护；「改 Signer 冒充 Antimalware」在 ELAM 与 HVCI 同时开启时会被镜像校验拦住。

**近 24 个月（2024–2026）变化**：2024 年 PPLFault 一类研究把「PPL 代打」推到台前后，微软在 2024 下半年到 2025 年的累积更新里连续收紧了 WER 的加载路径与参数校验；同期 HVCI 在消费级新装设备上从「建议开启」变成「默认开启」，使得「先加载自签驱动再改 PPL」的两段式路线在默认配置下直接断掉；2025 年起驱动阻止列表开始覆盖更多「带合法签名但可被滥用」的安装器与驱动，BYOVD 的可用面继续收窄，但**已签名安装器的滥用（BYOI）**仍是活跃面。

## 攻击链与解题流程

### Step 1 建立基线：确认目标保护等级与当前权限

**目的**：在动手之前分清「DACL 拒绝」还是「PPL 拒绝」，这两条路的后续完全不同。

**命令**：

```powershell
whoami /priv | Select-String "SeDebugPrivilege|SeTakeOwnership"
Get-Process lsass,MsMpEng -ErrorAction SilentlyContinue | Select-Object Name,Id
# 类 61 = ProcessProtectionInformation
.\ppl-probe.ps1 -Name lsass
```

**失败分支**：如果 `ppl-probe.ps1` 连 `PROCESS_QUERY_LIMITED_INFORMATION` 都打不开（返回 5），说明不是 PPL 而是内核对象被 filter driver 拦了，转去查 minifilter 高度；如果 `SeDebugPrivilege` 根本没启用，先用 `whoami /priv` 确认令牌，别把「没提权」误判成「PPL 拦住」。

### Step 2 枚举可用写原语

**目的**：确认手上到底有没有「能写内核数据页」的能力，没有就换 PPL 代打路线。

**命令**：

```text
!drvobj \Driver\YourDriver 2      # 看 MajorFunction 与 DeviceObject
!devobj \Device\YourDevice        # 看设备扩展
# IDA 里跟 IRP_MJ_DEVICE_CONTROL 的分发器，找 memcpy / ProbeForWrite / MmMapLockedPages
```

**失败分支**：如果驱动只做 `METHOD_BUFFERED` 且长度被 `Information` 截断，写不了任意地址，改找 `METHOD_NEITHER` 的 IOCTL；如果整机没有任何可用驱动，转 Step 3 的备选路线（PPL 代打或服务降级）。

### Step 3 定位偏移并只改 Protection 字节

**目的**：把「写一个字节」精确落到 `_EPROCESS.Protection` 上，不踩坏相邻字段。

**命令**：

```text
kd> dt nt!_EPROCESS Protection
   +0x87a Protection : _PS_PROTECTION     # 偏移以本机符号为准
kd> dt nt!_EPROCESS Protection -b         # 看位域展开
```

**失败分支**：如果 `dt` 报「symbol not found」，说明没加载正确的 `ntoskrnl.exe` PDB，用 `.reload /f nt` 或手动 `.symfix+`；如果写进去之后进程直接退出，多半是把 `Protection` 后面的 `_EPROCESS` 字段写坏了，回退到「先读 16 字节、确认位域、再单字节写」。

### Step 4 取句柄完成原语

**目的**：验证保护确实被解除——用 `PROCESS_VM_READ` 或 `PROCESS_TERMINATE` 打开目标。

**命令**：

```powershell
# 用最小权限验证，不要一上来就 all access
.\handle-probe.exe --pid (Get-Process lsass).Id --right 0x10
```

**失败分支**：仍然返回 5，说明写的位置不对（改了别的进程的 `_EPROCESS`）或被 KDP 只读映射挡住；此时用 `!process <addr>` 确认改的确实是目标，再用 `dq` 复读该字节。

### Step 5 收尾与验证

**目的**：还原现场，确认没有留下 PatchGuard / ETW-TI 的痕迹。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Kernel-Boot" -MaxEvents 20 |
  Where-Object Id -in 29,30
wevtutil qe Microsoft-Windows-Threat-Intelligence /c:5 /rd:true /f:text
```

**失败分支**：如果出现 `0x109 CRITICAL_STRUCTURE_CORRUPTION` 蓝屏，说明顺带改了 PG 监控的结构（SSDT/IDT/回调数组），不是你想要的路线，回退并只保留 `Protection` 单字节写；如果 ETW-TI 有大量 `OpenProcess` 拒绝记录却没告警，说明采集侧没配 PPL 消费者，属于检测盲区而非安全。

## 常见变体与绕过

| 变体 | 适用条件 → 差异 → 代价/检测面 |
| --- | --- |
| 单字节清零 `Protection` | 有任意内核写 → 最干净，不触发 PG → 代价是必须精确偏移；检测看驱动写非分页池的调用栈 |
| 只降 `Signer` 到 1 | 目标是 Antimalware/Lsa，且调用者本身是 PPL → 不破坏 Type 位 → 检测面看「Signer 与镜像签名者不一致」 |
| 改 `Audit` 位 | 只想过审计 → 完全不解除保护，只让日志变「审计通过」 → 适合做实验对照 |
| WerFault 反射加载 | 目标构建未打补丁 → 不碰内核，绕开 HVCI → 代价是 build 敏感；检测看 WER 模块路径 |
| 合法 PPL 进程代打（如备份/诊断组件） | 存在以 PPL 运行的合法工具 → 用它自己的权限读 lsass → 检测看「PPL 进程读另一个 PPL 进程」 |
| ELAM 驱动阻断 EDR 驱动 | 有 ELAM 签名能力 → 在启动早期掐掉对方 → 代价是必须重启；检测看 `BdcbClassifyImage` 阻断事件 |
| 服务降级 + 重启 | 目标是 EDR 服务且 Tamper Protection 关 → 不碰内存 → 检测看 7045/4697 与服务恢复策略 |
| 令牌交换后冒充 | 能拿到 SYSTEM 令牌 → 对 PP（Type=2）无效，只对 PPL 有效 → 检测看 `SeDebugPrivilege` 与令牌来源 |
| 卸载内核回调 | 目标是 `ObRegisterCallbacks` → 摘回调后句柄检查消失 → 检测看回调数组的完整性校验（PG 会查） |
| 关闭 `RunAsPPL` | 有管理员且 Tamper Protection 关 → 需要重启 → 检测看注册表写入与安全中心告警 |

变体的选择顺序是固定的：**先看有没有内核写，再看构建有没有补丁，最后才考虑重启类降级**。重启类操作在 CTF 里通常不可用（环境会重置），在红队场景里代价最高，永远排在最后。

## 工具与脚本模板

- **WinDbg Preview**：`dt nt!_EPROCESS Protection` 取偏移，`!process 0 0` 列进程，`!chkimg -d nt` 查代码页是否被改。
- **System Informer（原 Process Hacker）**：进程属性 → Protection 页直接显示 Type/Signer，还能看句柄表与内核回调。
- **Process Explorer**：`Security` 选项卡 + `Protection` 列，用于快速判断目标是不是 PPL。
- **WinObjEx64**：只读浏览 `\ObjectTypes\Process` 与驱动对象，确认 `ObRegisterCallbacks` 是否有 EDR 注册。
- **API Monitor**：挂 `NtOpenProcess`，直接看返回码与请求的 `DesiredAccess`，区分 DACL 与 PPL 拒绝。
- **x64dbg**：用户态最小复现，验证 `OpenProcess` 的返回码，别一上来就上内核调试器。
- **IDA / Ghidra**：跟驱动 `IRP_MJ_DEVICE_CONTROL` 分发器，找 `ProbeForWrite` 与长度校验。
- **capstone + pefile**：批量解析驱动里的 `mov byte ptr [rax+imm8], 0` 形态，辅助定位写原语。
- **Volatility 3**：内存镜像里用 `windows.pslist` / `windows.psscan` 交叉验证 `_EPROCESS.Protection`。
- **Sysinternals Procmon**：`Result=ACCESS DENIED` 且 `Path` 是进程对象时，看调用栈定位是哪个 filter。
- **`whoami /priv`、`sc.exe query/qfailure`、`wevtutil`**：权限、服务恢复策略、事件日志三件套，排查「假停」必用。
- **WPR / WPA**：采集 ETW-TI 与 `Microsoft-Windows-Kernel-Process`，确认有没有被内核侧记录。

**最小体检脚本（只读，不做任何写入）**：

```powershell
# ppl-probe.ps1 —— 枚举指定进程的 PPL 保护等级（ProcessProtectionInformation = 61）
# 只调用 NtQueryInformationProcess 读取一个字节，不修改任何状态
Add-Type -Namespace W32 -Name Nt -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("ntdll.dll")]
public static extern int NtQueryInformationProcess(
    System.IntPtr h, int cls, System.IntPtr buf, int len, out int ret);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern System.IntPtr OpenProcess(int access, bool inherit, int pid);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern bool CloseHandle(System.IntPtr h);
'@ -ErrorAction Stop

$TypeName = @{0='None';1='Light(PPL)';2='Full(PP)'}
$SignerName = @{0='None';1='Authenticode';2='CodeGen';3='Antimalware';
                4='Lsa';5='Windows';6='WinTcb';7='WinSystem'}

foreach ($p in (Get-Process)) {
    # 0x1000 = PROCESS_QUERY_LIMITED_INFORMATION，PPL 目标唯一稳定可用的权限
    $h = [W32.Nt]::OpenProcess(0x1000, $false, $p.Id)
    if ($h -eq [System.IntPtr]::Zero) { continue }
    $buf = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(1)
    $ret = 0
    $status = [W32.Nt]::NtQueryInformationProcess($h, 61, $buf, 1, [ref]$ret)
    if ($status -eq 0) {
        $b = [System.Runtime.InteropServices.Marshal]::ReadByte($buf)
        $type   = $b -band 0x07          # 低 3 位
        $audit  = ($b -shr 3) -band 0x01 # 第 4 位
        $signer = ($b -shr 4) -band 0x0F # 高 4 位
        if ($type -ne 0) {
            "{0,-24} pid={1,-6} type={2} signer={3} audit={4}" -f `
                $p.ProcessName, $p.Id, $TypeName[$type], $SignerName[$signer], $audit
        }
    }
    [System.Runtime.InteropServices.Marshal]::FreeHGlobal($buf)
    [void][W32.Nt]::CloseHandle($h)
}
```

脚本只做读取：`AllocHGlobal(1)` 是本地缓冲区，`NtQueryInformationProcess` 的类 61 不会写目标进程地址空间。跑出来如果 lsass 显示 `signer=Lsa`，就说明 LSA 保护是开着的；显示 `type=None` 则说明保护未启用，后续所有 PPL 绕过尝试都是无意义的。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 管理员身份 `OpenProcess` 仍返回 5 | `SeDebugPrivilege` 不参与 PPL 判定 | 用类 61 读出 `Type=1`，确认是 PPL 而非 DACL |
| 改了 `Protection` 但目标照旧打不开 | 写到了镜像偏移或别的进程 | `!process <addr>` 对地址，`dq` 复读该字节 |
| 写入后立刻 `0x139` | 该页被 KDP 只读映射保护 | 查 `Kernel Data Protection` 状态，改走可写数据页 |
| 写入后 `0x109` 蓝屏 | 顺带改了 PG 监控的结构 | 确认只写 `Protection` 单字节，别用 4/8 字节写 |
| WerFault 路线在 26100 上不触发 | 该构建已修补加载路径 | 用 19045 对照复现，记录 build 号 |
| 杀掉 PPL 进程后服务又起来 | 服务恢复策略 `sc qfailure` | 先看失败动作，再决定要不要停服务 |
| ETW-TI 无记录但 Sysmon 有 | 采集器不是 PPL，TI 通道被掐 | 检查消费者进程签名与 `SeAuditPrivilege` |
| 内存镜像里 `Protection` 全 0 | 镜像取自休眠文件，页未落盘 | 换完整内存转储，或用 `psscan` 交叉 |

## 进阶方向

- **KDP（Kernel Data Protection）对 `_EPROCESS` 的只读化范围**：22H2 之后部分结构被划入只读池，哪些字段受影响、按 build 的差异如何，需要在 22631 与 26100 上各做一次写入对照实验（未验证）。
- **ARM64 上的 PPL 语义**：`_EPROCESS.Protection` 位域一致，但对象管理器路径与 `ObpIncrementHandleCountEx` 的实现有差异，偏移与调用约定需要重新取符号（未验证）。
- **WerFault 路线在 2025 年后的残余面**：微软收紧了加载路径校验，但 WER 的插件化架构仍有其他入口（如自定义 `ReportQueue`），是否还能落到 PPL 上下文需要实测（未验证）。
- **ELAM 与 HVCI 的组合效应**：两者同时开启时，自签驱动在哪个阶段被拦、日志落在哪个通道，目前只有零散观察，缺少系统化对照。
- **PPL 进程自身的内存破坏面**：与其绕过保护，不如在 PPL 进程里找内存破坏漏洞，这条路的门槛是审计成本，但收益是「一次性拿到最高 Signer」（未验证）。

## 参考来源

- [Configuring Additional LSA Protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection) （访问于 2026-12-14）
- [Early Launch Antimalware (ELAM)](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam--early-launch-antimalware) （访问于 2026-12-14）
- [NtQueryInformationProcess (winternl.h)](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess) （访问于 2026-12-14）
- [Privilege Constants (SeDebugPrivilege)](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants) （访问于 2026-12-14）
- [OpenProcess function](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess) （访问于 2026-12-14）
- [Process Explorer - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) （访问于 2026-12-14）
- [gtworek/PSBits — PPL 与受保护进程相关样本](https://github.com/gtworek/PSBits) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
