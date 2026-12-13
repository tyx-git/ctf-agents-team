---
title: "CTF Reverse - 用户画像痕迹检查"
categories: ["reverse"]
topics:
  - "UserAssist 与 RecentDocs 的存储结构"
  - "TypedPaths、RunMRU 与 Jump List 的互补痕迹"
  - "下载目录/桌面的文件计数与熵"
  - "账户创建时间与登录次数"
  - "企业域机痕迹与画像过新的判据"
signals:
  - "导入表出现 shell32!SHGetKnownFolderPath / SHGetFolderPathW 且紧随文件遍历调用"
  - "字符串区出现 UserAssist、RecentDocs、TypedPaths、RunMRU 等注册表路径（或 ROT13 形态）"
  - "进程启动早期调用 NetUserGetInfo / NetUserEnum 枚举本机账户"
  - "对 %USERPROFILE%\\Downloads 与 Desktop 做 FindFirstFileW 计数但无业务写入"
  - "读取 SAM\\Domains\\Account\\Users 失败后继续读 ProfileList"
  - "GetUserNameW 之后拼接路径并做 IsDirectoryEmpty 类判断"
  - "启动 3 秒内读取 Explorer\\Shell\\BagMRU 或 Recent\\AutomaticDestinations"
load_when: "样本在启动早期检查用户目录、最近打开记录或账户登录次数，或在干净账户上直接退出；需要判断这类画像判据的含义、误报面与复现路径时加载本文。"
---

# CTF Reverse - 用户画像痕迹检查

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) 与 24H2 (26100) / Windows Server 2019·2022；UserAssist 的 72 字节布局自 Win7 起沿用，RecentDocs 的 shell item 格式随 Shell 版本微调
> **最后更新**：2026-12-14
> **覆盖**：用户画像类痕迹的存储位置、解析偏移、判据含义、误报面与最小复现；不覆盖浏览器历史/邮件库的深度取证，也不覆盖内存镜像中的注册表恢复
> **参考**：Microsoft Learn SHGetKnownFolderPath、NetUserGetInfo/NetUserEnum、MITRE ATT&CK T1082/T1087、libyal libregf 文档
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 分工——该文给的是系统信息/硬件指纹的通用框架，本文只展开"用户活动痕迹"这一条线：痕迹在哪、怎么解析、为什么在新装系统上天然为空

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

1. **看到**：导入 `shell32!SHGetKnownFolderPath`（或老式 `SHGetFolderPathW`），返回后立刻 `FindFirstFileW`/`FindNextFileW` 循环。
   **意味着**：在数目录里的文件，典型目标是 `Downloads`、`Desktop`、`Documents`、`Recent`。
   **下一步**：`dumpbin /imports sample.exe | findstr /i "shell32 kernel32"`，再看 `strings -el` 里是否有 `\\Downloads`、`\\Desktop` 或 `FOLDERID_` 相关 GUID。

2. **看到**：字符串区出现 `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`，或出现一堆 ROT13 后的可执行文件名（如 `pynzgeb` → `notepad`）。
   **意味着**：直接解析 UserAssist 二进制值，判断"这台机器是否被人用过"，比数文件更隐蔽。
   **下一步**：把字符串做 ROT13 还原再搜；`python -c "import codecs;print(codecs.decode('pynzgeb','rot13'))"`。

3. **看到**：启动早期调用 `netapi32!NetUserGetInfo`（`level 2/3`）或 `NetUserEnum`，随后不发起任何认证。
   **意味着**：读 `usri2_num_logons`、`usri2_last_logon` 一类字段，判断账户是否"刚建好"。
   **下一步**：x64dbg 断 `netapi32!NetUserGetInfo`，读 `level` 与返回的 `USER_INFO_*` 结构，记录 `last_logon`、`num_logons`。

4. **看到**：读取 `SAM\Domains\Account\Users` 被拒（`ERROR_ACCESS_DENIED`），然后转去读 `ProfileList`。
   **意味着**：样本知道 SAM 需要 SYSTEM 权限，退化为读 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>` 的 `ProfileImagePath`。
   **下一步**：Procmon 过滤 `RegOpenKey` 与 `Result != SUCCESS`，看它如何优雅降级。

5. **看到**：同一函数里 `GetUserNameW` + `GetComputerNameExW` + 目录计数，且名字匹配 `user`、`admin`、`test`、`sandbox`、`malware`。
   **意味着**：账户名黑名单式判据，成本极低但准确率取决于沙箱命名习惯。
   **下一步**：把本机账户名改成沙箱常见名复跑，确认是否只按名字否决。

6. **看到**：读取 `Explorer\Shell\BagMRU` 或 `Recent\AutomaticDestinations` 目录下的 `*.automaticDestinations-ms` 数量。
   **意味着**：用 Shell 的"访问过哪些文件夹"记录判断交互历史，属于 RecentDocs 的旁证。
   **下一步**：`dir /a "%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations"` 看文件数与修改时间分布。

7. **看到**：样本在 Administrator 账户下正常、在新建的标准用户下退出。
   **意味着**：判据可能与权限或"配置文件是否首次加载"绑定，而非纯粹的痕迹数量。
   **下一步**：用 `runas /user:test` 新建账户复跑，比较 `ProfileList` 里该 SID 的 `RefCount`/`State`。

9. **看到**：启动早期 `GetTickCount64` 小于若干分钟并结合目录为空退出。
   **意味着**：用"开机时长 + 无痕迹"联合判定新快照，单靠痕迹数量会有漏判。
   **下一步**：查 `NtQuerySystemInformation(SystemTimeOfDayInformation)` 的 `BootTime`（注意快速启动会让"开机时长"失真）。

## 核心知识点

### UserAssist：ROT13 路径与 72 字节结构

位置：`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`。两个 GUID 分工不同：

- `{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}`：记录**直接执行**的程序（Explorer 双击/开始菜单启动）。
- `{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}`：记录**快捷方式**（.lnk）的解析结果。

值名是路径的 ROT13（仅字母变换，`\`、`.`、数字不变），值是二进制。Win7 之后常见 72 字节布局：

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x00 | 4 | 会话 ID |
| 0x04 | 4 | 运行次数（`run count`） |
| 0x08 | 4 | 焦点次数 |
| 0x0C | 4 | 焦点时长（毫秒） |
| 0x3C | 8 | 最后一次执行的 FILETIME（UTC） |

早期的 16 字节条目只含会话与运行次数，解析时必须按长度分支，不能无条件读 0x3C。`run count` 是"这台机器被真正使用过"最直接的证据：沙箱模板里通常为 0 或整键缺失。

ROT13 还原用一行即可：`codecs.decode(name, 'rot13')`。注意值名里可能有 `UEME_CTLSESSION` 这类非路径项，过滤掉以 `UEME_` 开头的名字。

### RecentDocs、TypedPaths 与 Jump List 的互补

三条痕迹的价值在于**互补的时间粒度**：

1. `HKCU\...\Explorer\RecentDocs`：按扩展名分子键（`.txt`、`.pdf`…），主键下 `0`..`N` 是二进制 shell item，`MRUListEx` 是 DWORD 数组、以 `0xFFFFFFFF` 结尾，数组顺序即最近使用顺序。shell item 内部通常直接嵌 UTF-16 路径，解析器可以在二进制里搜 `\x00` 交错的宽字符串。
2. `HKCU\...\Explorer\TypedPaths`：地址栏手输的路径，值名 `url1`..`urlN`，REG_SZ，纯文本、最容易读。企业环境里常见 `\\fileserver\share` 一类 UNC。
3. `HKCU\...\Explorer\RunMRU`：Win+R 历史，值名是 `a`..`z` 单字母、`MRUList` 记录顺序，值内容形如 `cmd\1`。
4. `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms`：OLE 复合文档，每个文件对应一个应用的跳转列表，内部有 `DestList` 流记录条目与访问时间。

写入时机不同：`TypedPaths`/`RunMRU` 是即时写，`RecentDocs` 在文档关闭或会话结束时落盘，Jump List 由应用自己维护。所以"RecentDocs 为空但 TypedPaths 有值"完全可能是正常机器——单看一条会误判。

### 目录熵：Downloads/Desktop 的文件计数

用 `SHGetKnownFolderPath(&FOLDERID_Downloads, KF_FLAG_DEFAULT, NULL, &p)` 拿路径（Win11 上可能被 OneDrive 已知文件夹移动重定向），再 `FindFirstFileExW(..., FindExInfoBasic, ...)` 计数。

| 环境 | Downloads 文件数 | Desktop 项数 | 备注 |
| --- | --- | --- | --- |
| 新装/沙箱模板 | 0–3 | 0–2（仅回收站/此电脑） | 常见只有 `desktop.ini` |
| 真实办公终端 | 30–500 | 5–80 | 大量 `.tmp`、`.crdownload` |
| 域内跳板/服务器 | 0–10 | 0–3 | **与沙箱重合，是主要误报源** |

计数时要注意：`desktop.ini`、`Thumbs.db` 不算"用户痕迹"；`Downloads` 里全是 `.tmp` 说明是浏览器临时产物而非人工下载；目录被重定向到 OneDrive 时本路径可能为空，必须同时看 `%USERPROFILE%\OneDrive\Downloads`（若存在）。

### 账户元数据：创建、登录次数与最后登录

三个层次，权限要求递增：

- **NetUserEnum(level 0/1, FILTER_NORMAL_ACCOUNT)**：列出本地账户名与 `usri1_priv`（`USER_PRIV_ADMIN`/`USER_PRIV_USER`）。普通用户权限即可，是最常见的"账户画像"入口。
- **NetUserGetInfo(level 2/3)**：`usri2_last_logon`（Unix 时间戳）、`usri2_num_logons`、`usri2_bad_pw_count`、`usri2_logon_hours`。`num_logons` 为 0 或 1 是"刚建好的账户"的强信号。
- **SAM 的 `F` 值**：`HKLM\SAM\SAM\Domains\Account\Users\<RID>\F`，需要 SYSTEM。常见解析中：`0x08` 最后登录 FILETIME、`0x18` 最后改密、`0x28` 最后错误密码、`0x30` RID、`0x38` 账户标志位（禁用/锁定/不过期）。偏移在不同构建上曾有微调，解析前先核对长度与已知 RID 是否对得上。

辅助项：`ProfileList\<SID>` 的 `ProfileImagePath` 与 `State`（`0x0004` 表示已加载配置文件），部分构建上还有 `ProfileLoadTimeHigh/Low` 可当登录耗时基线。

### 企业环境痕迹：域机与"过新画像"的判据

域内主机几乎必然留下：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History` 下的策略 GUID、映射盘/UNC 快捷方式、`HKCU\Software\Microsoft\Windows NT\CurrentVersion\Devices` 里的打印机、Outlook `.ost`/Teams 缓存目录、`%LOCALAPPDATA%\Microsoft\OneDrive`。

反过来，"过新"的判据是：只有 `Administrator` 一个账户、主机名形如 `WIN-XXXXXXX`/`DESKTOP-XXXXXXX`/`PC`、`ProfileList` 只有一个 SID、`RecentDocs` 与 `UserAssist` 都为空、`GetTickCount64` 很小。这套组合在真实新采购但已投入使用的终端上也会短暂成立（部署当天），所以是降噪不是边界。

需要注意 Win10 起默认启用**快速启动**：`GetTickCount64` 从内核休眠恢复后不清零，但 `BootTime` 语义会变，用它算"开机多久"并不可靠。

### 时效性：当前版本窗口与失效分层

- **依赖版本**：UserAssist 的 ROT13 + 72 字节布局在 Win10 22H2 / Win11 23H2·24H2 上仍被 Explorer 维护（可用）；RecentDocs 的 `MRUListEx` 格式稳定；Jump List 目录结构未变。
- **当前状态分层**：
  - 「读痕迹判断是否被使用」——**原语仍成立**，解析逻辑没有补丁。
  - 「据此判定沙箱」——**条件可用**：服务器镜像、跳板机、刚部署的终端与沙箱在"痕迹为空"上完全重合。
  - 「`wmic useraccount get name,lastlogon` 探针」——**已失效**：Win11 24H2 起 `wmic` 是按需功能、默认不安装。旧样本拿到"命令不存在"会当成判据命中，实际是环境错误。
- **失效原因**：
  1. 环境层：OneDrive 已知文件夹移动（Win11 默认引导开启）把 `Downloads`/`Desktop` 重定向出 `%USERPROFILE%`，按老路径计数得 0。
- **近 24 个月（2024–2026）变化**：24H2 移除 `wmic`；Win11 22H2+ 默认引导 OneDrive 备份已知文件夹；Explorer 对 `RecentDocs` 的落盘更依赖会话结束（强制关机易丢）；`Windows\Recent` 在部分企业策略下被清理脚本周期性清空，使"空 = 新机"的推断更容易出错。

## 攻击链与解题流程

### Step 1：静态定位画像类 API 与路径常量

**目的**：先分清样本走的是"注册表痕迹"还是"文件系统计数"，两者的复现手段完全不同。

**命令**：

```powershell
dumpbin /imports .\sample.exe | findstr /i "shell32 netapi32 advapi32 userenv"
strings -el .\sample.exe | findstr /i "UserAssist RecentDocs TypedPaths RunMRU Downloads Desktop ProfileList BagMRU"
```

**失败分支**：字符串加密或只用 `RegOpenKeyExW` 动态拼路径 → 直接进 Step 2 抓注册表调用；只导入 `kernel32` 而没有任何 `advapi32` → 走的是文件系统计数或 COM（`Shell.Application`），改查 `ole32`/`shell32` 的 `SHGetKnownFolderPath`。

### Step 2：动态记录注册表读取序列

**目的**：还原"读了哪些键、以什么顺序、拿到什么结果"，这一步决定后续伪造哪些痕迹。

**命令**：

```text
Process Monitor:
  Filter: Operation is RegOpenKey / RegQueryValue, Path contains UserAssist|RecentDocs|TypedPaths|ProfileList
x64dbg:
  bp advapi32!RegQueryValueExW
  bp shell32!SHGetKnownFolderPath
  记录 lpSubKey / lpValueName 与返回 ERROR_SUCCESS / ERROR_FILE_NOT_FOUND
```

**失败分支**：Procmon 下样本行为改变（检测到调试/过滤驱动）→ 换 ETW 或在内核回调之外用 Frida hook `RegQueryValueExW`；命中即退出 → 判据在读之前（如 `GetUserNameW` 名字匹配），回到 Triage 用账户名复跑。

### Step 3：三类环境建基线

**目的**：知道同一份判据在"真实老终端 / 新装系统 / 沙箱"上分别返回什么，避免把"新装系统"当沙箱。

**命令**：

```powershell
# 账户与配置文件
Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
  ForEach-Object { $_.PSChildName; (Get-ItemProperty $_.PSPath).ProfileImagePath }
# 痕迹规模
(Get-ChildItem "$env:USERPROFILE\Downloads" -Force).Count
(Get-ChildItem "$env:USERPROFILE\Desktop" -Force).Count
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" /s | findstr /c:"Count"
```

**失败分支**：`Get-LocalUser` 在精简镜像/旧 PowerShell 上不可用 → 用 `net user` 或直接读 `SAM`（需 SYSTEM）；OneDrive 重定向导致 Downloads 为 0 → 同时统计 `OneDrive\Downloads` 与 `Desktop`，并在报告中注明重定向状态。

### Step 4：单点伪造，二分定位判据

**目的**：确认是"数量阈值"还是"键存在性"，以及哪一项是否决点。

**命令**：

```powershell
# 只造一条 TypedPaths（最小、可回滚），观察样本是否继续
$k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
if (-not (Test-Path $k)) { New-Item $k | Out-Null }
New-ItemProperty -Path $k -Name 'url1' -Value 'C:\Users\Public\Documents' -PropertyType String -Force

# 反向：只清空一条，观察是否变成"沙箱"
Remove-ItemProperty -Path $k -Name 'url1' -ErrorAction SilentlyContinue
```

**失败分支**：造了痕迹仍退出 → 判据是 `UserAssist` 的运行次数或账户 `num_logons`，需要造注册表二进制值（不建议手改 `Count` 下的 72 字节值，容易写坏；改用新建本地账户并真实登录一次）；伪造后样本崩溃 → 解析器对长度/格式敏感，先备份键再用导出 `.reg` 回滚。

### Step 5：验证与收敛

**目的**：证明"补齐痕迹"即可通过，并确认没有第二判据（域加入、时区、显示器）。

**命令**：

```powershell
# 连续三次运行，确认判定稳定（排除一次性时间窗判据）
1..3 | ForEach-Object { (Start-Process .\sample.exe -PassThru -Wait).ExitCode }
```

**失败分支**：三次结果不一致 → 存在时间窗/随机化判据（如启动后等待 N 秒再查），需要拉长观察窗口；新账户下仍通过 → 判据与账户无关，回到 Step 2 的读取序列重新比对差异项。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 只判断 `UserAssist\...\Count` 键是否存在 | 最省事 | 真实新账户也可能没有该键，误判率高 | 一次 `RegOpenKey` 即可完成，行为极短 |
| 解析 72 字节值取运行次数 | 要区分"用过"与"刚建" | 需要正确偏移与长度分支，写错即崩 | 注册表读取序列长，易被 EDR 规则整体命中 |
| 数 `RecentDocs` 的 `MRUListEx` 长度 | 需要"最近打开过文件" | 长度阈值主观，0–2 与 3 之间没有硬边界 | 只读一个值，痕迹小 |
| 读 `TypedPaths` 条数或内容 | 目标含 UNC 访问需求 | 纯文本最好解析，但很多机器该项为空 | 命中"地址栏历史"这一具体键，特征明确 |
| 遍历 `Downloads` 文件数 | 不依赖注册表 | OneDrive 重定向后失效，服务器上恒为 0 | `FindFirstFile` 循环 + 目录句柄，Procmon 可见 |
| `NetUserEnum` + `num_logons` | 想判断账户新旧 | 需要 netapi32，普通权限可读 | `netapi32` 导入是强特征；域机上字段语义不同 |
| 账户名黑名单（user/admin/test/sandbox） | 廉价降噪 | 只对命名规范的沙箱有效 | 字符串可被混淆，但改名成本极低 |
| 开机时长 + 空痕迹联合 | 对抗"新快照" | 快速启动让时长语义失真，需要 `BootTime` | 组合判据，单点伪造无效 |

## 工具与脚本模板

1. **Process Monitor**——`Operation is RegQueryValue` + `Path contains UserAssist`，还原读取序列与返回码。
2. **x64dbg**——断 `RegQueryValueExW`/`NetUserGetInfo`，直接看 `lpValueName` 与返回结构。
3. **API Monitor**——按 `Registry` 与 `Security and Management` 组过滤，适合非调试器场景。
4. **Frida**——hook `advapi32!RegQueryValueExW` 打印键名，规避调试器检测。
5. **reg.exe**——`reg query "HKCU\...\UserAssist" /s`、`reg export` 做备份与回滚。
6. **RECmd**（Eric Zimmerman）——批量解析注册表 hives，`RECmd.exe -d hive -f UserAssist` 一类批处理可直接导出痕迹。
7. **Registry Explorer**——图形化看 UserAssist 的解析结果与时间戳，适合人工核对偏移。
8. **JLECmd / LECmd**——解析 Jump List 与 .lnk，补上"打开过哪些文件/目录"的时间线。
9. **libregf**（libyal）——程序化解析 hive，适合把上面的手工偏移固化成脚本。
10. **PowerShell**——`Get-LocalUser`、`Get-ChildItem -Force`、`Get-ItemProperty` 做基线采集。

最小解析脚本（只读，不修改任何键）：

```python
# -*- coding: utf-8 -*-
"""用户画像痕迹体检：解析 UserAssist、统计目录熵、读账户登录次数（只读）"""
import codecs
import ctypes
import ctypes.wintypes as wt
import datetime
import os
import winreg

HKCU = winreg.HKEY_CURRENT_USER
UA_ROOT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
UA_GUIDS = {"{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "executed",
            "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "shortcut"}


def filetime_to_dt(v):
    """FILETIME(100ns since 1601) -> UTC；0 表示从未执行"""
    return datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10) if v else None


def parse_userassist():
    """遍历两个 GUID 的 Count 键；值名 ROT13，值体 72 字节（老格式 16 字节）"""
    out = []
    for guid, kind in UA_GUIDS.items():
        try:
            with winreg.OpenKey(HKCU, UA_ROOT + "\\" + guid + "\\Count") as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    name, data, _ = winreg.EnumValue(k, i)
                    if name.startswith("UEME_") or not isinstance(data, bytes):
                        continue
                    item = {"path": codecs.decode(name, "rot13"), "kind": kind}
                    if len(data) >= 68:      # 0x04 运行次数，0x3C 最后执行 FILETIME
                        item["runs"] = int.from_bytes(data[4:8], "little")
                        item["last_exec_utc"] = str(
                            filetime_to_dt(int.from_bytes(data[60:68], "little")))
                    else:
                        item["layout"] = f"legacy-{len(data)}"
                    out.append(item)
        except OSError:
            continue
    return out


def dir_entropy(path):
    """数目录条目；desktop.ini/Thumbs.db 不算用户痕迹"""
    if not os.path.isdir(path):
        return -1
    return len([e for e in os.scandir(path)
                if e.name.lower() not in ("desktop.ini", "thumbs.db")])


class USER_INFO_2(ctypes.Structure):
    """字段顺序按 Win32 文档，ctypes 自动补对齐；last_logon 是 1970 起的秒数"""
    _fields_ = [
        ("usri2_name", wt.LPWSTR), ("usri2_password", wt.LPWSTR), ("usri2_password_age", wt.DWORD),
        ("usri2_priv", wt.DWORD), ("usri2_home_dir", wt.LPWSTR), ("usri2_comment", wt.LPWSTR),
        ("usri2_flags", wt.DWORD), ("usri2_script_path", wt.LPWSTR), ("usri2_auth_flags", wt.DWORD),
        ("usri2_full_name", wt.LPWSTR), ("usri2_user_comment", wt.LPWSTR), ("usri2_parms", wt.LPWSTR),
        ("usri2_workstations", wt.LPWSTR), ("usri2_last_logon", wt.DWORD), ("usri2_last_logoff", wt.DWORD),
        ("usri2_acct_expires", wt.DWORD), ("usri2_max_storage", wt.DWORD), ("usri2_units_per_week", wt.DWORD),
        ("usri2_logon_hours", ctypes.POINTER(ctypes.c_ubyte)),
        ("usri2_bad_pw_count", wt.DWORD), ("usri2_num_logons", wt.DWORD), ("usri2_logon_server", wt.LPWSTR),
        ("usri2_country_code", wt.DWORD), ("usri2_code_page", wt.DWORD),
    ]


def user_info():
    """NetUserGetInfo(level=2)：num_logons 与 last_logon"""
    api = ctypes.WinDLL("netapi32", use_last_error=True)
    api.NetUserGetInfo.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                                   ctypes.POINTER(ctypes.c_void_p)]
    api.NetUserGetInfo.restype = wt.DWORD
    buf = ctypes.c_void_p()
    rc = api.NetUserGetInfo(None, os.environ["USERNAME"], 2, ctypes.byref(buf))
    if rc != 0:
        return {"error": f"NetUserGetInfo={rc}"}
    try:
        info = ctypes.cast(buf, ctypes.POINTER(USER_INFO_2)).contents
        last = info.usri2_last_logon
        return {"num_logons": info.usri2_num_logons,
                "last_logon_utc": datetime.datetime.fromtimestamp(
                    last, datetime.timezone.utc).isoformat() if last else None}
    finally:
        api.NetApiBufferFree(buf)     # 每个 Net* 返回的缓冲都必须释放


def main():
    home = os.environ.get("USERPROFILE", "")
    appdata = os.environ.get("APPDATA", "")
    entries = parse_userassist()
    report = {
        "account": user_info(),
        "userassist_entries": len(entries),
        "userassist_sample": entries[:5],
        "downloads": dir_entropy(os.path.join(home, "Downloads")),
        "desktop": dir_entropy(os.path.join(home, "Desktop")),
        "onedrive_downloads": dir_entropy(os.path.join(home, "OneDrive", "Downloads")),
        "recent_jumplists": dir_entropy(os.path.join(
            appdata, r"Microsoft\Windows\Recent\AutomaticDestinations")),
    }
    new = report["userassist_entries"] == 0 and report["downloads"] <= 1
    report["verdict"] = "profile-looks-new" if new else "profile-has-history"
    for k, v in report.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
```

注意 `usri2_last_logon` 是 1970 起的秒数（不是 FILETIME），和 UserAssist 的时间基准不同；把两者直接比较会得到荒谬的年份。另一点：**任何"固定偏移"都要先用已知样本校准**——结构体最好用 `ctypes.Structure` 声明，而不是硬编码偏移。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| UserAssist 解析出乱码路径 | 忘了 ROT13，或把 `UEME_CTLSESSION` 当路径 | 打印原始值名与 `codecs.decode(name,'rot13')` 对照 |
| `last_exec` 显示 1601 年或异常大 | 读了 16 字节老格式的偏移，或 FILETIME 当成 Unix 时间 | 先看 `len(data)`，68 字节以下走 legacy 分支 |
| 明明用过机器，`Count` 下却是空 | 该账户用微软账户登录，痕迹写到了另一 SID | 对 `ProfileList` 里每个 SID 都查一次，别只看当前 |
| Downloads 计数恒为 0 | OneDrive 已知文件夹移动把目录重定向了 | 查 `HKCU\...\User Shell Folders` 的 `{374DE290-...}` 值 |
| 伪造 TypedPaths 后样本仍退出 | 真正判据是 `num_logons` 或 UserAssist 运行次数 | 逐项单变量，配合 Step 2 的读取序列 |
| Procmon 下样本不触发判据 | 过滤驱动被检测，或读取走了不同 API | 换 ETW/Frida，对比无 Procmon 时的行为 |

## 进阶方向

- **UserAssist 在 Win11 24H2 上的写入时机**：会话结束/休眠恢复时的落盘差异缺乏公开量化数据，需要用同一账户做对照实验（未验证）。
- **ETW 注册表读取事件的可用性**：`Microsoft-Windows-Kernel-Registry` 在默认策略下是否记录读取、事件量代价多大，需在目标构建上实测（未验证）。
- **SAM `F` 值偏移的构建差异**：不同 Windows 版本的字段偏移是否一致，建议用已知 RID 与 `net user` 输出交叉校准（未验证）。

## 参考来源

- [SHGetKnownFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath) （访问于 2026-12-14）
- [KNOWNFOLDERID 列表](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid) （访问于 2026-12-14）
- [NetUserGetInfo](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusergetinfo) （访问于 2026-12-14）
- [NetUserEnum](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusierenum) （访问于 2026-12-14）
- [MITRE ATT&CK T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/) （访问于 2026-12-14）
- [MITRE ATT&CK T1087 Account Discovery](https://attack.mitre.org/techniques/T1087/) （访问于 2026-12-14）
- [RECmd](https://github.com/EricZimmerman/RECmd) （访问于 2026-12-14）
- [libregf - Windows NT Registry File format](https://github.com/libyal/libregf) （访问于 2026-12-14）
