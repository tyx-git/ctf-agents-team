---
title: CTF Misc - UIAccess 清单与跨级输入
categories: ["misc"]
topics: ["uiaccess", "uipi", "manifest", "code-signing", "token"]
signals:
  - 进程令牌带 UIAccess 标志，但对应映像没有有效 Authenticode 签名
  - 映像带 uiAccess=true 清单却放在 %APPDATA%、%TEMP% 等非安全路径
  - 同一用户下出现新目录 C:\Program Files\<陌生名>，目录内只有单个 exe 或指向用户目录的 junction
  - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System 的 EnableSecureUIAPaths 被改为 0
  - 低完整性进程成功向高完整性窗口发送输入或窗口消息（UIPI 未拦截）
  - 事件链上 shell 启动了一个带 uiAccess 清单的未签名程序，父进程是 explorer.exe
  - TokenUIAccess 为 1 的进程在 Sysmon 1 里 IntegrityLevel 仍是 Medium
  - 程序签名者为自签证书，且该根证书在受信任根存储里没有安装记录的时间线
load_when: '在 Windows 主机上遇到低权限进程能向管理员窗口发输入、或 CTF 给出进程令牌与清单要求判断提权与跨级输入可行性时加载本文。'
---

# CTF Misc - UIAccess 清单与跨级输入

> **适用版本**：Windows 7 至 Windows 11 25H2；`uiAccess` 清单属性自 Vista 起存在，`EnableSecureUIAPaths` 策略在客户端与服务器 SKU 上同名同义；Server 2008 R2 至 Server 2025 同构。
> **最后更新**：2026-12-14
> **覆盖**：`uiAccess` 清单的裁决链（签名 + 安全路径 + AppInfo 启动）、`TokenUIAccess` 的实际权限边界、UIPI 例外、跨级输入的验证方法与签名代价。
> **参考**：Microsoft Learn 的辅助技术安全模型、UAC 安全策略设置、应用清单与 `signtool` 文档，以及 Sysinternals/`NtObjectManager` 的令牌查询实践。
> **边界**：首篇。本文只讲「靠清单拿到 UIAccess 令牌」这条面；UAC 绕过（`fodhelper`/`computerdefaults` 一类）与令牌窃取属于其它链，不在本文展开。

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

1. **策略被关**：`reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableSecureUIAPaths` 返回 `0x0`，意味着安全路径检查可被跳过，这是整条链最便宜的入口。
2. **令牌带标记但映像无签名**：`TokenUIAccess=1` 且 `Get-AuthenticodeSignature` 为 `NotSigned`——两者同时成立基本不可能是正常软件。
3. **路径越界**：清单里写了 `uiAccess="true"`，但 exe 位于 `%APPDATA%`、`%TEMP%`、`C:\Users\Public` 或用户可写的 `C:\Tools`。
4. **Program Files 下的陌生目录**：`Get-ChildItem 'C:\Program Files' | Sort-Object LastWriteTime -Descending` 出现新目录，且目录 ACL 允许当前用户写（`icacls` 里有 `Users:(F)`）。
5. **junction 伪装**：`Get-Item 'C:\Program Files\X' | Select LinkType, Target` 显示 `Junction`，实际内容落在用户目录。
6. **跨级输入成功**：以 Medium 完整性运行的进程向 Elevated 窗口 `PostMessage`/`SendInput` 未被静默丢弃（对照实验里普通进程会被 UIPI 拦）。
7. **父进程是 explorer**：Sysmon 1 里该程序的 `ParentImage` 是 `explorer.exe`（说明走了 shell/AppInfo 启动路径），而正常运维工具通常由部署代理拉起。
8. **签名者异常**：`sigcheck -a` 的签名者与文件版本资源里的公司名不一致；或证书是自签、且 `Cert:\LocalMachine\Root` 里找不到安装时间。
9. **清单与二进制不一致**：`mt.exe -inputresource:app.exe;#1` 导出的清单含 `uiAccess="true"`，但文件哈希与「签名时那份」对不上（重签会把清单一起覆盖，对不上说明是签名后改的）。
10. **UIPI 相关日志缺失**：正常被 UIPI 拦的场景会在窗口消息路径上静默失败；如果同一操作在一台机器上成功、另一台上失败，先比对两台机的 `EnableSecureUIAPaths` 与文件路径。

## 核心知识点

### 清单声明与 AppInfo 的启动裁决

UIAccess 不是权限提升，而是**给同一用户令牌加一个标志**。声明写在应用清单里：

```xml
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="true" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
```

裁决链在启动时发生，顺序固定：

1. **清单被发现**：嵌入式资源优先；外部 `.manifest` 在多数构建下不参与 UIAccess 裁决，以嵌入式为准（不确定时用 `mt` 导出比对）。
2. **`uiAccess="true"` 被读到** → 交给 AppInfo（Application Information 服务）处理，而不是父进程直接 `CreateProcess`。
3. **AppInfo 校验两件事**：映像必须有**有效 Authenticode 签名**（证书链能到受信任根），且位于**安全路径**（`%ProgramFiles%`、`%ProgramFiles(x86)%`、`%SystemRoot%\System32`）。
4. **两项都过** → 以同一用户令牌启动，并把 `TokenUIAccess` 置 1。
5. **任一项不过** → 启动被拒（`CreateProcess` 侧常见 `ERROR_ELEVATION_REQUIRED`，740），或进程起来但 `TokenUIAccess=0`；具体落哪种以目标 build 实测为准。

安全路径检查受策略 `EnableSecureUIAPaths`（`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`）控制：默认 `1`（强制），改成 `0` 后路径约束消失，只剩签名约束——这是攻防双方都该先看的一个 DWORD。

### 令牌标志：TokenUIAccess 到底给了什么

`TokenUIAccess`（令牌信息类）为 1 时，进程获得的是**窗口与输入层的例外**，不是内存层的：

- 可以 `SendInput`/`keybd_event` 向更高完整性级别的窗口投递输入（普通进程会被 UIPI 静默丢弃）。
- 可以 `SendMessage`/`PostMessage` 到高 IL 窗口（普通进程需要目标窗口用 `ChangeWindowMessageFilterEx` 放行特定消息）。
- 可以 `SetWindowsHookEx` 挂钩到高 IL 进程的消息队列（键盘/鼠标全局钩子的跨级安装）。
- 可以 `SetForegroundWindow` 抢前台（前台锁对 UIAccess 放宽）。

**拿不到的能力**：`PROCESS_VM_READ`。读高 IL 进程内存仍要句柄权限，UIAccess 不改变 DACL 判定。把 UIAccess 当成「读 LSASS 的通行证」是这类题最常见的错误前提。

设置这个标志本身受限：`NtSetInformationToken` 的 `TokenUIAccess` 需要 `SeTcbPrivilege`（SYSTEM 级），普通管理员也拿不到。所以**唯一的常规获得路径就是清单 + 签名 + 安全路径**，没有第二条便宜路。

### UIPI 的边界：能发输入不等于能读内存

UIPI（User Interface Privilege Isolation）拦的是「低 IL 进程对高 IL 窗口的窗口消息与输入」，实现点在 win32k 的消息投递路径上，判据是**发送方令牌 IL vs 目标窗口所属进程 IL**：

| 操作 | 普通 Medium 进程 → Elevated 窗口 | UIAccess 进程 → Elevated 窗口 |
| --- | --- | --- |
| `SendMessage`/`PostMessage` | 被拦，返回失败或静默丢 | 放行 |
| `SendInput` | 输入被丢弃 | 投递成功 |
| `SetWindowsHookEx`（全局） | 只能挂同 IL 或更低 | 可挂更高 IL |
| `SetForegroundWindow` | 受前台锁限制 | 放宽 |
| `OpenProcess(PROCESS_VM_READ)` | 依 DACL 判定 | 依 DACL 判定（不变） |
| `ReadProcessMemory` | 依句柄权限 | 依句柄权限（不变） |

替代方案是 `ChangeWindowMessageFilterEx` 对**单个窗口单条消息**放行（需要目标进程自己调），覆盖面远小于 UIAccess，但不需要签名。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 清单 + 签名 + 安全路径 | 仍然成立 | Windows 10 全系与 Windows 11 22H2/23H2/24H2 判定逻辑一致；签名与路径两项缺一不可 |
| L2 策略关闭后的路径豁免 | 条件可用 | `EnableSecureUIAPaths=0` 时只校验签名；该键在受管终端上通常被 GPO 锁死并会被合规扫描发现 |
| L3 自签证书 | 条件可用 | 自签能过「有效签名」判定，但必须先把根证书装进目标机受信任根（需管理员），跨机器投放时这一步最容易漏 |
| L4 未签名二进制 | 已失效 | 无签名时清单写了 `uiAccess="true"` 也不会拿到令牌；Windows 11 22H2+ 的 Smart App Control 在开启状态下还会直接拦未受信任二进制 |
| L5 直接改令牌 | 仅历史题 | 用 `NtSetInformationToken(TokenUIAccess)` 强行置位的路线需要 `SeTcbPrivilege`，等价于已拿到 SYSTEM，没有独立价值 |
| L6 签名后改清单 | 已失效 | 改清单会破坏签名，`WinVerifyTrust` 立刻失败；2024 年后 EDR 普遍对「清单 uiAccess 与签名状态不一致」单独告警 |

判断顺序：`EnableSecureUIAPaths` → 文件是否在安全路径 → 签名链是否在本机可信 → 最后才看清单本身。前三项任一不过，都不用往下做。

### 检测面：令牌、清单与签名三方对账

- **令牌线**：`TokenUIAccess` 只能用令牌 API 查（脚本见后），Task Manager 与 `whoami` 都不显示。CTF 里给「进程列表 + 令牌快照」时，这一位才是关键。
- **清单线**：`mt.exe -inputresource:<exe>;#1 -out:app.manifest` 导出，grep `uiAccess`；没有 `mt` 时用 `sigcheck -m` 也能打印清单。
- **签名线**：`Get-AuthenticodeSignature` 的 `Status`（`Valid`/`NotSigned`/`HashMismatch`）与 `SignerCertificate`；`HashMismatch` 说明签名后被改过。
- **路径线**：`icacls` 看目录是否对普通用户可写；`Get-Item | Select LinkType` 看 junction。
- **行为线**：进程 IL 是 Medium、却能向 Elevated 窗口发消息——这个组合本身就是异常，不需要看清单也能起疑。

## 攻击链与解题流程

### Step 1 只读侦察：策略、路径与签名基线

**目的**：判断这台机器上「清单 + 签名 + 安全路径」三关里哪一关是松的，决定后续走哪条路。

**命令**：

```powershell
# 只读：三关现状
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' |
  Select-Object EnableSecureUIAPaths, ConsentPromptBehaviorAdmin, EnableLUA
Get-AuthenticodeSignature 'C:\Program Files\SomeApp\app.exe' |
  Select-Object Status, @{n='Signer';e={$_.SignerCertificate.Subject}}
(Get-Acl 'C:\Program Files').Access | Where-Object { $_.IdentityReference -match 'Users|Authenticated' }
```

```powershell
# 只读：枚举已在跑的 UIAccess 进程（需要令牌查询，见工具第 12 项）
python uiaccess_scan.py
```

**失败分支**：

- `EnableSecureUIAPaths` 键不存在：等价默认值 1（强制），不要当成 0。
- `Get-AuthenticodeSignature` 报 `UnknownError`：文件被占用或路径是 32 位重定向视图，换 `Sysnative` 路径重试。
- 无管理员权限读 `C:\Program Files` 的 ACL：`Get-Acl` 仍可读，但 `icacls` 的部分条目会被截断，改用 `accesschk -w`。

### Step 2 生成清单并嵌入

**目的**：让映像携带 `uiAccess="true"`，且是**嵌入式**清单（外部清单不参与裁决）。

**命令**：

```powershell
# 1) 写清单文件 app.manifest（level 用 asInvoker，uiAccess 置 true）
# 2) 嵌入为资源 ID 1
mt.exe -manifest app.manifest -outputresource:app.exe;#1
# 3) 只读校验：导出清单确认字段真的进去了
mt.exe -inputresource:app.exe;#1 -out:check.xml
Select-String -Path check.xml -Pattern 'uiAccess|requestedExecutionLevel'
```

**失败分支**：

- `mt.exe` 报 `The specified resource type cannot be found`：目标 exe 没有资源节，先链接一个 `.res` 或用 `/outputresource:app.exe;#1` 让它新建。
- 导出后 `uiAccess` 不在：八成写进了 `<application>` 之外的节点，`requestedExecutionLevel` 必须在 `trustInfo/security/requestedPrivileges` 下。
- 嵌入成功但启动报 `side-by-side` 错误：清单 XML 命名空间写错，`asm.v3` 用于 `trustInfo`、`asm.v1` 用于 `assembly`。

### Step 3 签名：证书链与时间戳

**目的**：满足「有效 Authenticode 签名」这一关，并让签名在证书过期后仍可验证（时间戳）。

**命令**：

```powershell
# 自签（仅实验机；跨机器需把根证书装进受信任根）
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=LabSigner' `
     -CertStoreLocation 'Cert:\CurrentUser\My' -KeyUsage DigitalSignature
signtool sign /fd SHA256 /sha1 $c.Thumbprint /tr http://timestamp.digicert.com /td SHA256 app.exe
# 只读校验
Get-AuthenticodeSignature .\app.exe | Format-List Status, StatusMessage, SignerCertificate
```

**失败分支**：

- `SignerSign() failed` / `0x8007000B`：证书没有 `Code Signing` EKU，或私钥不可导出/未授权。
- 签名成功但 `Status=UntrustedRoot`：根证书没进目标机 `Cert:\LocalMachine\Root`；跨机器投放必须补这一步。
- 签名后 `Status=HashMismatch`：签名之后又改过文件（哪怕只改清单），必须重签。

### Step 4 放到安全路径并经 shell 启动

**目的**：让 AppInfo 走裁决路径，拿到 `TokenUIAccess=1` 的令牌。

**命令**：

```powershell
# 复制到安全路径（需要管理员）
Copy-Item .\app.exe 'C:\Program Files\LabApp\app.exe' -Force
# 经 shell 启动，让 AppInfo 参与
Start-Process 'C:\Program Files\LabApp\app.exe'
# 只读校验：令牌标志
python uiaccess_scan.py --pid (Get-Process app).Id
```

**失败分支**：

- 进程起来但脚本报 `UIAccess=0`：文件不在安全路径（`%ProgramFiles(x86)%` 也算）、或签名链在本机不受信。
- `Start-Process` 报 `0x800704EC`（被策略阻止）：AppLocker/WDAC 或 Smart App Control 拦了该二进制，先看 `CodeIntegrity` 事件。
- 用 `CreateProcess` 直拉报 740：这是预期行为——UIAccess 需要 shell/AppInfo 裁决，换 `ShellExecuteEx` 或 `Start-Process`。

### Step 5 验证跨级输入与清理

**目的**：证明「跨级输入确实通」而不是「进程起来了」，并列出会被留下的痕迹。

**命令**：

```powershell
# 对照实验：普通进程 vs UIAccess 进程，向同一个 Elevated 窗口发同一条消息
# 只读侧：确认目标窗口的所属进程与 IL
Get-Process -Name mmc, powershell -ErrorAction SilentlyContinue |
  Select-Object Id, ProcessName, Path
```

```powershell
# 清理：删安全路径目录与自签根（按需）
Remove-Item 'C:\Program Files\LabApp' -Recurse -Force
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -match 'LabSigner' | Remove-Item
```

**失败分支**：

- 消息发出但目标无反应：目标窗口有 `ChangeWindowMessageFilterEx` 白名单，或消息本身被目标过滤；换 `SendInput` 验证输入层。
- `SendInput` 返回 0 且 `GetLastError` 为 5：UIPI 仍在拦，说明令牌没真正带 UIAccess。
- 清理后签名根删不掉：证书被其它进程引用，先 `certutil -delstore Root <thumbprint>`，仍失败则重启后再删。

## 常见变体与绕过

### 变体 1：策略关闭后任意路径

`EnableSecureUIAPaths=0` 时只剩签名关；把 exe 放 `%APPDATA%` 也能拿令牌。检测差异：路径线失效，只剩签名线与令牌线。

### 变体 2：自签根预置

自签证书 + 把根装进 `LocalMachine\Root`。检测差异：`Get-AuthenticodeSignature` 显示 `Valid`，破绽是签名者不在微软/常见厂商列表，且根的安装时间与程序落地时间接近。

### 变体 3：Program Files 下的 junction

在 `C:\Program Files` 建目录，再把它做成指向用户可写目录的 junction。检测差异：路径检查看的是名字，实际文件可被普通用户替换；`Get-Item | Select LinkType` 是唯一直接证据。

### 变体 4：借合法 UIAccess 程序

系统自带 `osk.exe`、`narrator.exe` 一类本就带 `uiAccess` 的组件，改其依赖或旁加载。检测差异：签名与路径都合法，破绽在「同目录多出 DLL」或「加载了非系统目录模块」。

### 变体 5：时间戳续命

证书已过期但签名带时间戳，`WinVerifyTrust` 仍判有效。检测差异：`SignerCertificate.NotAfter` 早于当前时间但 `Status=Valid`。

### 变体 6：32 位落在 Program Files (x86)

32 位 exe 放 `%ProgramFiles(x86)%` 同样算安全路径。检测差异：只查 `C:\Program Files` 会漏掉一半。

### 变体 7：`requireAdministrator` + `uiAccess`

同时写 `level="requireAdministrator"` 与 `uiAccess="true"`。检测差异：这条组合在多数 build 上不产生 UIAccess 令牌（先提权再谈 UIAccess），属于常见写错而不是绕过。

### 变体 8：外部清单

只放 `app.exe.manifest` 不嵌入。检测差异：多数情况下裁决读不到该清单，表现为「清单看着对、令牌没标志」；`mt -inputresource` 导出为空即是证据。

### 变体 9：子进程不继承

UIAccess 父进程 `CreateProcess` 出的子进程默认不带该标志。检测差异：只有父进程能跨级输入，子进程不能；想扩面必须让子进程自己也走一遍裁决。

### 变体 10：清单与签名错位

先签名一个不含 `uiAccess` 的版本，再用「同哈希不同清单」的构造试图骗过校验。检测差异：清单在签名覆盖范围内，改了就 `HashMismatch`；这类样本在 `sigcheck -a` 下必然暴露。

## 工具与脚本模板

1. **mt.exe**（Windows SDK）：`-manifest` 嵌入、`-inputresource` 导出，是核对清单的唯一可靠手段。
2. **signtool.exe**：`sign /fd SHA256 /tr <ts> /td SHA256`，签名与时间戳一条命令。
3. **New-SelfSignedCertificate**：生成 `CodeSigningCert` 类型的自签证书，实验环境足够。
4. **Get-AuthenticodeSignature**：`Status`、`SignerCertificate`、`TimeStamperCertificate` 三列足够定性。
5. **sigcheck -a / -m**：一次给出签名者、版本资源与清单内容。
6. **Process Explorer**：看进程 IL、父进程、加载模块；令牌标志本身要另查。
7. **NtObjectManager**：`Get-NtToken -Process <pid>` 读令牌，配合 `-UIAccess` 过滤。
8. **accesschk / icacls**：判断安全路径目录是否对普通用户可写。
9. **Sysmon**：事件 1 的 `IntegrityLevel`/`ParentImage`、事件 7 的模块加载，用于还原「谁拉起了它」。
10. **API Monitor**：挂钩 `SendInput`、`SendMessage`、`SetWindowsHookEx`，对比 UIPI 前后的返回值。
11. **certutil**：`-store Root`、`-delstore` 管理受信任根，取证时看根的安装时间。
12. **只读脚本**（Python + ctypes，枚举 `TokenUIAccess`，不做任何写入）：

```python
# 只读：列出带 UIAccess 标志的进程（TokenUIAccess = 26）
import ctypes, ctypes.wintypes as w, subprocess, sys
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
adv = ctypes.WinDLL('advapi32', use_last_error=True)
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY, TokenUIAccess = 0x0008, 26

def uia(pid):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h: return None
    tok = w.HANDLE()
    if not adv.OpenProcessToken(h, TOKEN_QUERY, ctypes.byref(tok)):
        k32.CloseHandle(h); return None
    val, ret = w.DWORD(0), w.DWORD(0)
    ok = adv.GetTokenInformation(tok, TokenUIAccess, ctypes.byref(val),
                                 ctypes.sizeof(val), ctypes.byref(ret))
    k32.CloseHandle(tok); k32.CloseHandle(h)
    return bool(val.value) if ok else None

pids = [int(x) for x in subprocess.check_output(
    ['tasklist', '/fo', 'csv', '/nh']).decode('utf-8', 'ignore').splitlines()
    and [l.split('","')[1] for l in subprocess.check_output(
    ['tasklist', '/fo', 'csv', '/nh']).decode('utf-8', 'ignore').splitlines()]]
for p in pids:
    if uia(p):
        print(f'UIAccess pid={p}')
```

> 脚本只打开进程并查询令牌信息，不修改令牌、不发送输入；用于在取证/对照实验里确认「哪些进程真的带 UIAccess」。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 以为 UIAccess 能读内存 | 拿到令牌仍读不了 LSASS | UIAccess 只改窗口/输入层判定 | `OpenProcess(PROCESS_VM_READ)` 的返回值仍是唯一判据 |
| 清单写外部文件 | 字段看着对、令牌没标志 | 裁决读嵌入式清单 | `mt -inputresource` 导出是否为空 |
| 忘装受信任根 | 本机 `Status=UntrustedRoot` | 证书链不可信 | `certutil -store Root` 查签名者 |
| 放用户目录 | 启动被拒或令牌为 0 | 安全路径检查 | `EnableSecureUIAPaths` 与文件路径两查 |
| 用 CreateProcess 直拉 | 返回 740 | UIAccess 需 shell/AppInfo 裁决 | 换 `Start-Process`/`ShellExecuteEx` 复现 |
| 签名后又改文件 | `Status=HashMismatch` | 签名覆盖整文件 | `Get-AuthenticodeSignature` 的 Status |
| 以为子进程继承 | 子进程跨级输入失败 | 令牌标志不自动继承 | 对子进程再跑一次令牌查询 |
| 把 `requireAdministrator` 当同义 | 令牌无 UIAccess | 两个属性语义不同 | 导出清单看 `level` 与 `uiAccess` 是否同时存在 |

## 进阶方向

- **AppInfo 裁决链**：用 Procmon 抓 `appinfo` 服务在启动 uiAccess 程序时的注册表与文件访问顺序，确认「签名先查还是路径先查」。
- **UIPI 实现点**：在 win32k 的消息投递路径上定位 IL 比较位置，解释为什么 `PostMessage` 静默失败而不是返回错误。
- **清单解析差异**：对比嵌入式清单与外部清单在不同 Windows 版本上的裁决差异，尤其是 Win11 24H2 下的行为。
- **签名生态**：研究「有效期已过但带时间戳」与「根被吊销」两种情况下 `WinVerifyTrust` 的差异，以及 EDR 对签名状态的判读。
- **CTF 出题**：给一份进程列表（IL + 令牌标志 + 映像路径 + 签名状态），要求选手判断「哪个进程能跨级输入、哪个不能」，把三关拆成三条互斥线索。

## 参考来源

1. [Microsoft Learn — Security Considerations for Assistive Technologies](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-securityoverview)（访问于 2026-12-14）
2. [Microsoft Learn — UAC: Only elevate UIAccess applications that are installed in secure locations](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)（访问于 2026-12-14）
3. [Microsoft Learn — User Account Control（UIPI 与令牌）](https://learn.microsoft.com/en-us/windows/win32/secauthn/user-account-control)（访问于 2026-12-14）
4. [Microsoft Learn — SendInput 函数](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput)（访问于 2026-12-14）
5. [Microsoft Learn — ChangeWindowMessageFilterEx 函数](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-changewindowmessagefilterex)（访问于 2026-12-14）
6. [Microsoft Learn — Application Manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)（访问于 2026-12-14）
7. [Microsoft Learn — signtool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)（访问于 2026-12-14）
8. [Microsoft Learn — Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)（访问于 2026-12-14）
