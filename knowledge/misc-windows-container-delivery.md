---
title: "CTF Misc - 容器镜像与快捷方式投递（ISO/IMG/VHD/LNK）"
categories: ["misc"]
topics:
  - "ISO/IMG/VHD 挂载链"
  - "LNK 结构与参数利用"
  - "URL 与 library-ms 处理器"
  - "24H2 载体限制变化"
  - "Office 宏封锁后的替代"
  - "虚拟盘挂载事件"
signals:
  - "Sysmon 11 新建 .iso/.img/.vhd 后紧接 Mount-DiskImage 或 diskpart"
  - "LNK 的 Target 为 cmd.exe、rundll32.exe 或 mshta.exe"
  - "快捷方式参数含 UNC 路径或 -EncodedCommand"
  - "地址栏或快捷方式出现 search-ms:query="
  - "下载目录出现 *.library-ms 且内含 url 节点"
  - "Office 进程创建 cmd.exe 或 wscript.exe 子进程"
  - "System 日志 disk 或 VDS 提供程序出现新卷到达记录"
  - "24H2 双击 LNK 提示 此应用已被阻止"
load_when: "收到 ISO/IMG/VHD 容器或 LNK/URL/库文件样本、需要判断该载体在当前 Windows 版本是否仍能传递 MOTW 并拉起执行时加载"
---

# CTF Misc - 容器镜像与快捷方式投递（ISO/IMG/VHD/LNK）

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/24H2（26100）；NTFS/UDF/ISO9660/exFAT；Office 2016–2024/365（2022-04 之后的宏策略）；Sysmon 15.x
> **最后更新**：2026-12-13
> **覆盖**：ISO/IMG/VHD/VHDX 的挂载链与只读卷语义、LNK/URL/`.library-ms` 的字段与处理器、Office 宏封锁后的替代载体、22H2→24H2 的载体限制变化、Sysmon 1/7/11 与 System 挂载事件的对账
> **参考**：Microsoft Learn Shell Links 与 Mount-DiskImage 文档、ATT&CK T1553.005 与 T1547.009、liblnk 与 LECmd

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

容器与快捷方式投递的判断分两段：先看**容器是什么、怎么挂上来的**，再看**挂上来的卷里什么东西会被点**。两段任何一段没落地，后面"为什么没执行"就只能靠猜。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 双击后 `explorer.exe` 出现 `Mount` 动词行为，随后多出卷符 | ISO/IMG 被挂载，走 shell 的 mount verb | `Get-DiskImage` 与 `Get-Volume` 枚举卷内内容 |
| Sysmon 11 新建 `.iso`/`.img`/`.vhd`，紧接 Sysmon 1 的 `Mount-DiskImage` | 容器投递的标准两步 | 取容器文件的 `Zone.Identifier` 判断来源 |
| `Get-DiskImage -ImagePath <x>` 的 `Attached` 为 `True` | 当前已挂载，正在被使用 | `Get-Volume -DiskImage` 取卷符 |
| 卷内文件系统为 UDF/ISO9660 | 只读、不支持 ADS | 卷内不可能有 `Zone.Identifier`，行为由 shell 合成判定 |
| 卷内出现 `.lnk` 且 `Target` 是 `cmd.exe`/`rundll32.exe`/`mshta.exe` | 快捷方式当启动器，图标可伪装成文档 | 读 `Arguments` 与 `IconLocation` 四字段 |
| LNK 的 `Arguments` 含 `\\host\share\` 或 `-EncodedCommand` | 远程载荷或长命令，几乎无正常用途 | 抓 SMB 出站连接；比对 `WorkingDirectory` |
| 地址栏出现 `search-ms:query=...&crumb=location:\\...` | search 连接器指向远程共享 | 看 `displayname` 伪装成什么名字 |
| 下载目录出现 `*.library-ms` | 库描述文件，打开即列出远程位置 | `Get-Content` 读 `simpleLocation/url` |
| Office 进程创建 `cmd.exe`/`wscript.exe`/`mshta.exe` 子进程 | 宏/对象/OLE 触发，宏被封锁后的替代面 | 4688 与 Sysmon 1 比对父进程与命令行 |
| 双击 `.lnk` 弹"此应用已被阻止" | SmartScreen 或 Attachment Manager 拦截带 MOTW 的快捷方式 | 查 `Zone.Identifier` 与 SmartScreen 事件 |

补充判据：容器文件本身是否带 MOTW 决定了后面所有路径。**先看容器，再看卷内**——容器带 `ZoneId=3` 而卷内文件无流，是"解析层传播"的典型中间态；容器不带流，则卷内无流是必然结果，与绕过无关。

## 核心知识点

### ISO/IMG/VHD 的挂载链与只读语义

ISO/IMG 的挂载入口是外壳注册的 `mount` 动词（`HKCR\Windows.IsoFile\shell\mount`），双击即可挂载，普通用户无需提权；VHD/VHDX 走 `virtdisk.dll` 的 `AttachVirtualDisk`，脚本侧对应 `Mount-DiskImage -ImagePath <vhd>`，这条路径在多数 build 上需要管理员令牌。

挂载后的关键差异在文件系统：

| 容器 | 常见文件系统 | 可写 | 支持 ADS | 卷内能否存 `Zone.Identifier` |
| --- | --- | --- | --- | --- |
| ISO / IMG | ISO9660 / UDF | 否 | 否 | 否（只读、无流） |
| VHD / VHDX | NTFS（也可能 exFAT/FAT32） | 是（NTFS 卷） | 是（NTFS） | 是（制作镜像时预置） |
| 挂载的 exFAT 分区 | exFAT | 是 | 否 | 否 |

所以"卷内文件有没有 MOTW"不是一个关于容器格式的问题，而是关于**卷内文件系统是否支持 ADS** 以及 **shell 是否在打开时合成区信息** 的问题。ISO 上的文件永远不可能真的带流；当它被拦住时，拦它的是 shell 依据容器 MOTW 做出的动态判定，这条判定随 build 变化：

- Windows 10 21H2 及更早：不合成，卷内文件按"本地文件"处理（历史上的主要绕过点）。
- Windows 11 22H2 起：打开挂载卷内文件时按容器区信息判定，多数场景会触发 SmartScreen/受保护视图。
- Windows 11 24H2：延续 22H2 行为，并对"容器来源"校验更严（要求容器本身带 `ZoneId=3`）。

结论必须实测：在目标 build 上把容器挂起来，`Get-Item <卷内文件> -Stream Zone.Identifier` 与"直接双击是否被拦"各做一次，两个结果都要记录，不能只记一个。

### LNK 的二进制结构与四个可利用字段

`.lnk` 是 Shell Link Binary Format：76 字节头（`HeaderSize=0x0000004C`）+ CLSID `00021401-0000-0000-C000-000000000046`，随后是 `LinkFlags`、`LinkTargetIDList`、`LinkInfo`、`StringData`、`ExtraData`。标志位里最有用的几个：

| LinkFlags | 值 | 作用 |
| --- | --- | --- |
| HasLinkTargetIDList | 0x00000001 | 带 Shell 项 ID 列表，决定"点开去哪" |
| HasLinkInfo | 0x00000002 | 带目标路径/卷信息 |
| HasArguments | 0x00000020 | 带命令行参数（真正放命令的地方） |
| HasIconLocation | 0x00000040 | 带图标路径（伪装成 PDF/Word 的关键） |
| IsUnicode | 0x00000080 | 字符串为 UTF-16LE |

四个字段的组合决定了"用户看到什么"与"实际执行什么"的分离：`Target` 指向 `cmd.exe` 或 `rundll32.exe`，`Arguments` 放整条命令，`IconLocation` 指到 `%SystemRoot%\System32\imageres.dll` 的某个图标索引，`WorkingDirectory` 决定相对路径解析基准。Windows 打开 LNK 时先解析 `LinkInfo`/`IDList` 找目标，找不到再尝试 `RelativePath`；这条回退链是"LNK 换机器就失效"的原因。

检测面：LNK 自身若带 `ZoneId=3`，SmartScreen 会拦（Win11 22H2 起对下载的快捷方式做信誉检查）；LNK 里的 `Arguments` 在 Sysmon 1 的 `CommandLine` 里完整可见，这是最可靠的取证点。

### URL、library-ms 与 search-ms 三个处理器

- **`.url`**：INI 格式，`[InternetShortcut]` 下的 `URL=`、`IconFile=`、`WorkingDirectory=`。`URL` 可以是 `https://`、`file://`、`\\host\share\x`，打开时由 shell 交给对应处理器；`IconFile` 同样用于伪装。
- **`.library-ms`**：XML，`<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>\\host\share</url>`。打开后 Explorer 以"库"的形态列出该位置内容，看起来像本地文件夹。
- **`search-ms:`**：URI 协议，形如 `search-ms:query=<词>&crumb=location:<UNC>&displayname=<显示名>`，由 Windows Search 打开一个结果窗口，内容来自 `crumb` 指定的位置。它与 `.library-ms` 是两种不同的入口，但都能把"远程共享"呈现成"本地搜索结果"。

这三个处理器的共同点是：**执行的不是代码，而是"让用户看到远程内容"**。真正的载荷通常放在共享里，等用户双击。它们的限制来自网络侧（SMB/WebDAV 出站、NTLM 是否可用）与 shell 的警告策略，而不是文件签名。Windows 11 22H2 之后，从不可信位置打开这类处理器会先弹安全警告；24H2 上 SMB 客户端默认要求签名、部分环境禁用 NTLM，UNC 目标可能直接以 `STATUS_ACCESS_DENIED` 失败。

### Office 宏封锁之后还剩什么

2022 年 4 月起，Office 对带 MOTW 的文件默认阻止 VBA 宏执行（策略值 `HKCU\Software\Policies\Microsoft\Office\16.0\common\security\blockcontentexecutionfrominternet`，DWORD 1 为阻止）。这直接终结了"zip 里放 docm"的主线，替代面按可用性排序大致是：

| 载体 | 触发方式 | 现状（22H2/23H2/24H2） |
| --- | --- | --- |
| ISO/IMG 内 LNK + exe | 用户点快捷方式 | 仍可用，但受容器 MOTW 合成判定影响 |
| `.lnk` 直接投递 | 用户双击 | 带 MOTW 时被 SmartScreen 拦，需用户点"仍要运行" |
| `.hta` + `mshta.exe` | 双击或 LNK 拉起 | 可用，但 MOTW 有安全警告，ASR 覆盖 Office 子进程链 |
| `.url` / `.library-ms` | 双击打开远程位置 | 可用，取决于 SMB/WebDAV 可达性 |
| MSI | 双击安装 | 见 MSI 篇，签名与 1040/11707 是主检测面 |
| VBScript/`.vbs` | `wscript.exe` | 24H2 起 VBScript 为按需功能（默认装，后续版本不默认） |
| `ms-msdt:` | 协议处理器 | 已由 2022-06 更新修复（CVE-2022-30190），仅用于识别旧样本 |

24H2 的另外两项变化会间接影响这些链：`wmic.exe` 不再默认安装（按需功能），PowerShell 2.0 引擎默认移除。依赖 `wmic process call create` 或 `-Version 2` 降级的旧链在 24H2 上直接断掉，这是"换 build 就失效"的典型例子。

### 检测面：挂载事件 + 卷内执行 + 流

- **Sysmon 11**：容器文件落地（`.iso`/`.img`/`.vhd`/`.vhdm`），是投递第一步的唯一直接证据。
- **Sysmon 1**：`Mount-DiskImage`/`diskpart`/`explorer.exe` 的挂载动作，以及卷内程序的执行（`Image` 为新卷符路径，如 `D:\setup.exe`）。
- **Sysmon 7**：`rundll32.exe` 从新卷符加载 DLL（`ImageLoaded` 以 `D:`/`E:` 开头），这是"卷内 DLL 被执行"的最强信号。
- **Sysmon 15**：`.lnk`/`.iso` 自身的 `Zone.Identifier` 创建，用来判断"容器是否来自 Internet"。
- **System 日志**：`Microsoft-Windows-Kernel-PnP`、`disk`、`VDS` 提供程序记录卷到达与虚拟磁盘挂载；`Get-WinEvent -ProviderName disk` 能拿到卷符分配时间线。
- **Office 侧**：4688 与 Sysmon 1 的 `ParentImage` 为 `WINWORD.EXE`/`EXCEL.EXE` 且子进程为 `cmd.exe`/`mshta.exe`，配合 ASR"阻止 Office 创建子进程"规则。
- **网络侧**：`search-ms`/`.library-ms` 指向 UNC 时，客户端会向共享发起 SMB 445 或 WebDAV 连接，这是比文件更可靠的信号。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是 MOTW 与 NTFS 备用数据流的语义（Zone.Identifier 只能存在于支持 ADS 的卷）；L2 实现/库层是 ISO9660/UDF 只读卷、LNK 的 Shell Link Binary Format 字段、.url 与 .library-ms 与 search-ms 处理器、Office 的 blockcontentexecutionfrominternet 策略；L3 工具/环境层是 Mount-DiskImage、Get-DiskImage、LECmd 与 Sysmon 11/15；L4 题型/出题层是「先看容器有没有流，再看卷内文件被谁拦住」。越靠 L1 越稳，L3 的判定会随 build 静默改变。
- **L1｜ISO9660/UDF 卷内不可能有真正的 Zone.Identifier**：仍然成立。只读且无 ADS，卷内文件永远读不到流，这不是绕过手法而是文件系统事实；被拦时拦住它的是 shell 依据容器 MOTW 做的动态判定，所以任何「卷内文件带流」的结论都应先去确认它其实是 VHD 或 exFAT 卷，而不是接受一个自相矛盾的前提。
- **L1｜容器 MOTW 合成行为随 build 变化**：窗口收窄。Win10 21H2 及更早不合成、卷内按本地文件处理，这是历史题的主要立足点；Win11 22H2 起打开挂载卷内文件会按容器区信息判定并触发 SmartScreen 或受保护视图，24H2 延续该行为且对「容器本身必须带 ZoneId=3」校验更严，旧 writeup 的「ISO 无流」结论只在 21H2 之前成立。
- **L2｜LNK 的四个字段造成「看到什么」与「执行什么」分离**：仍然成立。Target 指 cmd.exe 或 rundll32.exe 或 mshta.exe、Arguments 放整条命令、IconLocation 指到 imageres.dll 的图标索引、WorkingDirectory 决定相对路径基准；解析时只看 TargetPath 会漏掉真正的命令，Windows 先按 LinkInfo 与 IDList 找目标再回退 RelativePath，这条回退链就是「LNK 换机器就失效」的原因。
- **L2｜.url 与 .library-ms 与 search-ms 只暴露远程内容**：条件可用。它们让 Explorer 把 UNC 位置显示成本地文件夹或搜索结果，载荷仍在共享里等用户双击；22H2 之后从不可信位置打开会先弹安全警告，24H2 上 SMB 客户端默认要求签名、部分环境禁用 NTLM，UNC 目标可能直接以 STATUS_ACCESS_DENIED 失败，能否用取决于网络侧而不是文件签名。
- **L2｜blockcontentexecutionfrominternet 封掉了宏主线**：仍然成立。2022 年 4 月起带 MOTW 的文件默认阻止 VBA 执行，策略值在 HKCU\Software\Policies\Microsoft\Office\16.0\common\security 下，DWORD 1 为阻止；把「宏已被阻止」当成文件损坏是判断题里的高频误判，替代面转向 ISO 内 LNK、.hta、.url 与 MSI。
- **L3｜VBScript 从 24H2 起变成按需功能**：窗口收窄。2024 年 5 月微软公布弃用时间线，24H2 上 VBScript 以按需功能提供、后续版本不再默认安装，mshta vbscript: 在未装引擎的机器上报脚本引擎缺失而 JScript 仍在；依赖 wscript.exe 跑 .vbs 的旧链先 Get-WindowsOptionalFeature 确认引擎是否存在，具体批次以发布说明为准。
- **L3｜wmic 与 PowerShell 2.0 在 24H2 上消失**：已失效。24H2 起 wmic.exe 不再默认安装而是按需功能，PowerShell 2.0 引擎默认移除，依赖 wmic process call create 或 -Version 2 降级的旧链直接断掉；这是「换 build 就失效」的典型例子，替代是 Invoke-CimMethod -ClassName Win32_Process -MethodName Create 与当前版本 PowerShell。
- **L4｜ms-msdt: 只作为历史题识别项保留**：已失效。2022 年 6 月的更新修复了 Follina（CVE-2022-30190），协议处理器键可能还在但调用被补丁限制，打过补丁的环境不可用；遇到 2022 年前的样本可以拿它解释「零文件投递」，但不要再把它当可执行路径写进新方案。
- **验证**：先 `Mount-DiskImage -ImagePath <iso> -PassThru | Get-Volume` 取卷符与文件系统类型，再对卷内文件跑 `Get-Item "<卷符>:\x.lnk" -Stream Zone.Identifier` 并实际双击一次，两个结果都要记录；最后用 `Get-WinEvent -LogName System -MaxEvents 200 | Where-Object { $_.ProviderName -in 'disk','VDS' }` 对账卷到达时间。只记录其中一个结果就下结论，是这类题最常见的错误。

## 攻击链与解题流程

### Step 1 判定容器类型、来源与 MOTW
**目的**：先把"容器是什么、从哪来"钉死，后面的所有判断都依赖这两个事实。
**命令**：

```powershell
$c = "C:\Users\public\Downloads\update.iso"
# 魔数与大小
Get-Content $c -Encoding Byte -TotalCount 8 | ForEach-Object { '{0:X2}' -f $_ }
(Get-Item $c).Length
# MOTW（容器本身）
Get-Item $c -Stream Zone.Identifier -ErrorAction SilentlyContinue | Get-Content
# 扩展名与实际类型是否一致（ISO 常见偏移 0x8001 处有 CD001）
$bytes = [IO.File]::ReadAllBytes($c)
[Text.Encoding]::ASCII.GetString($bytes[32769..32773])
```

**失败分支**：偏移 32769 处不是 `CD001` → 不是 ISO9660，可能是 UDF（标识在 32768 处为 `BEA01`/`NSR02`）或根本是改名的压缩包；`Get-Item -Stream` 无输出 → 容器无 MOTW，卷内被拦的可能性大幅下降，但仍需 Step 4 实测；读取抛 `IOException`（文件被占用）→ 容器已被挂载，先 `Get-DiskImage` 确认再操作。

### Step 2 挂载并枚举卷内内容（只读，不执行）
**目的**：拿到卷内文件清单与文件系统类型，判断"卷内是否可能有流"。
**命令**：

```powershell
$c = "C:\Users\public\Downloads\update.iso"
$img = Mount-DiskImage -ImagePath $c -PassThru
$vol = $img | Get-Volume
$vol | Select-Object DriveLetter,FileSystemType,FileSystemLabel,Size
Get-ChildItem "$($vol.DriveLetter):\" -Recurse -Force |
  Select-Object FullName,Length,LastWriteTime |
  Sort-Object LastWriteTime -Descending | Select-Object -First 20
# 只读性验证：尝试写一个临时文件，预期失败
try { Set-Content "$($vol.DriveLetter):\probe.txt" "x" -ErrorAction Stop } catch { "readonly: $($_.Exception.Message)" }
```

**失败分支**：`Mount-DiskImage` 报 `Access is denied` → 非管理员或策略限制，改为在资源管理器双击挂载，或让有权限的会话挂载；`Get-Volume` 返回空 → 容器是 IMG 且分区表不被识别，用 `diskpart` 的 `attach vdisk` 再看；写入探测**成功** → 该卷可写，说明不是 ISO9660/UDF，转去确认它是不是 VHD。

### Step 3 解析快捷方式与描述文件的真实目标
**目的**：在不执行的前提下，取出 `Target`/`Arguments`/`IconLocation`/`WorkingDirectory` 四字段与库文件的远程位置。
**命令**：

```powershell
$sh = New-Object -ComObject WScript.Shell
Get-ChildItem "D:\" -Recurse -Include *.lnk,*.url -Force | ForEach-Object {
  if ($_.Extension -eq '.lnk') {
    $s = $sh.CreateShortcut($_.FullName)
    [pscustomobject]@{ File=$_.Name; Target=$s.TargetPath; Args=$s.Arguments; Icon=$s.IconLocation; WorkDir=$s.WorkingDirectory }
  } else {
    $ini = Get-Content $_.FullName -Raw
    [pscustomobject]@{ File=$_.Name; Target=($ini | Select-String 'URL=(.+)').Matches.Groups[1].Value; Args=''; Icon=''; WorkDir='' }
  }
} | Format-List
# 库文件里的远程位置
Get-ChildItem "D:\" -Recurse -Filter *.library-ms -Force |
  ForEach-Object { ([xml](Get-Content $_.FullName)).libraryDescription.searchConnectorDescriptionList.searchConnectorDescription.simpleLocation.url }
```

**失败分支**：`CreateShortcut` 抛 `没有注册类` → COM 未注册（极少见），改用 `LECmd.exe -f <lnk>` 或 `liblnk` 解析；`Target` 为空但 `Args` 有内容 → LNK 用的是 `IDList` 相对目标，需按 `WorkingDirectory` 手工拼；`.library-ms` 解析出多个 `url` 节点 → 取第一个可解析的，其余可能是兜底地址。

### Step 4 验证消费链：谁会真的把它跑起来
**目的**：把"文件存在"变成"执行发生"，并确认拦在哪一层。
**命令**：

```powershell
# 宏策略现状（决定 Office 文件是否直接可用）
Get-ItemProperty "HKCU:\Software\Policies\Microsoft\Office\16.0\common\security" -Name blockcontentexecutionfrominternet -ErrorAction SilentlyContinue
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Office\16.0\Common\Security\ProtectedView" -ErrorAction SilentlyContinue
# 脚本宿主与协议处理器是否还在
Get-Command mshta.exe,wscript.exe,cscript.exe -ErrorAction SilentlyContinue | Select-Object Name,Source
Get-ItemProperty "HKCR:\ms-msdt" -ErrorAction SilentlyContinue
# 卷内程序的签名与信誉（不是所有 exe 都会被拦）
Get-AuthenticodeSignature "D:\setup.exe" | Select-Object Status,@{n='Signer';e={$_.SignerCertificate.Subject}}
```

**失败分支**：`Get-Command mshta.exe` 为空 → 目标删了 HTA 宿主（精简镜像或策略），改 MSI 或 LNK 直连 exe；`HKCR:\ms-msdt` 不存在 → Follina 链不可用，别在旧 writeup 上浪费时间；`Get-AuthenticodeSignature` 返回 `NotSigned` 且卷内 exe 带 MOTW → SmartScreen 大概率拦，需要换签名宿主或改走"卷内无流"的 build。

### Step 5 检测对账：挂载 → 执行 → 持久化三段
**目的**：确认这条投递在目标遥测下留下的是"挂载 + 新卷执行"还是"完全无痕"。
**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,7,11} -MaxEvents 100 |
  Where-Object { $_.Message -match '\.(iso|img|vhd|lnk)\b|Mount-DiskImage|\\[D-Z]:\\' } |
  Select-Object TimeCreated,Id,@{n='Msg';e={($_.Message -split "`n")[0..2] -join ' | '}}
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object { $_.ProviderName -in 'disk','Microsoft-Windows-Kernel-PnP','VDS' } |
  Select-Object TimeCreated,ProviderName,Id,@{n='Msg';e={($_.Message -split "`n")[0]}} |
  Select-Object -First 20
```

**失败分支**：System 日志没有 `disk`/`VDS` 记录 → 该 build 的卷到达事件走别的提供程序，用 `Get-WinEvent -ListProvider *disk*` 找；Sysmon 无 7 号事件 → 未开 `ImageLoad`，只能靠 1 号命令行；全部为空 → 目标没有 Sysmon 且日志被清，转文件时间线与 prefetch/`Amcache`。

## 常见变体与绕过

1. **ISO/IMG 内放 LNK + exe** → 条件：目标 build 未做容器 MOTW 合成（Win10 21H2 及更早）→ 差异是卷内完全无流，用户点开即执行，检测面只剩 Sysmon 11/1。
2. **VHD/VHDX 内 NTFS 卷** → 条件：挂载需要管理员或磁盘管理权限 → 差异是卷内文件**可以**预置流（制作时就写入），因此行为可被制作者精确控制。
3. **LNK 的 `Target` 指向 `cmd.exe` 且 `Arguments` 放全命令** → 条件：无 → 差异是命令行在 Sysmon 1 里完整可见，是最容易被抓的形态。
4. **LNK → `rundll32.exe` + 远程 DLL** → 条件：SMB/WebDAV 可达 → 差异是载荷不落地本地，`ImageLoaded` 显示 `\\host\share\x.dll` 或临时缓存路径。
5. **LNK → `mshta.exe` + URL** → 条件：HTA 宿主存在 → 差异是脚本在 mshta 进程内执行，文件不落地；ASR 的 Office 子进程规则覆盖不到 explorer 拉起的情况。
6. **`.url` 指向 `file://` 或 UNC** → 条件：shell 处理器未禁用 → 差异是文件体积极小（< 200 字节），静态扫描几乎无特征。
7. **`.library-ms` + `search-ms:` 组合** → 条件：Windows Search 服务运行、SMB/WebDAV 出站允许 → 差异是"看到远程共享内容"而非"打开文件"，用户交互步骤更多。
8. **`IconLocation` 伪装成 PDF/Word 图标** → 条件：图标资源存在（`imageres.dll`、`shell32.dll`）→ 差异是纯社工层，不改变执行链。
9. **嵌套容器（zip → ISO → LNK）** → 条件：每层解压都可能丢流（见 MOTW 篇）→ 差异是最终文件的 MOTW 状态由最外层容器与解压工具共同决定。
10. **`ms-msdt:` 协议处理器** → 条件：未打 2022-06 补丁 → 差异是零文件投递；**已修复环境不可用**，仅用于识别 2022 年前的样本。
11. **OneNote `.one` 内嵌附件** → 条件：OneNote 版本较旧、附件未被执行策略拦截 → 差异是 2023 年之后微软陆续收紧了该路径，按目标 patch level 判断。
12. **`search-ms:` 指向 WebDAV 而非 SMB** → 条件：出站 80/443 可达、WebClient 服务运行 → 差异是绕过 445 封锁，流量看起来像 HTTP。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `Mount-DiskImage` | 挂载 ISO/IMG/VHD | `-ImagePath <p> -PassThru` |
| `Get-DiskImage` / `Dismount-DiskImage` | 查挂载状态/卸载 | `-ImagePath <p>`，或用管道接 `Select Attached` |
| `Get-Volume` | 取卷符与文件系统 | `Get-DiskImage <p>` 管道接 `Get-Volume` |
| `diskpart` | 低层挂载/分区查看 | `select vdisk file=...` + `attach vdisk readonly` |
| `WScript.Shell` COM | 只读解析 LNK 四字段 | `CreateShortcut($lnk)` |
| `LECmd`（Eric Zimmerman） | LNK 取证（含 ExtraData 块） | `LECmd.exe -d <dir> --csv out.csv` |
| `liblnk` | 跨平台 LNK 解析 | `lnkinfo <file.lnk>` |
| `7-Zip` | 直接浏览 ISO/VHD 内容（不挂载） | 右键 → 打开压缩包 |
| `Get-AuthenticodeSignature` | 判断卷内 exe 是否签名 | 管道接 `Select Status,SignerCertificate` |
| `Sigcheck` | 检查签名 + 版本资源 | `sigcheck -a -h <file>` |
| `Sysmon 15.x` | 1/7/11/15 事件 | `sysmon -c <config>`，7 号需显式开 |
| `Process Monitor` | 追 LNK 解析与卷访问 | Filter: `Path contains .lnk` 或 `Operation is CreateFile` |

可复制的投递物解析脚本（PowerShell 5.1+，只读，不执行任何目标）：

```powershell
<#
.SYNOPSIS  批量解析目录下 LNK / URL / library-ms，输出目标与参数，不做任何执行。
.EXAMPLE   .\parse-delivery.ps1 -Path D:\ -Recurse
输出: 每条一行 "类型 | 文件名 | Target | Args | Icon | 备注"
#>
param(
  [Parameter(Mandatory)][string]$Path,
  [switch]$Recurse
)

$sh = New-Object -ComObject WScript.Shell
$opt = if ($Recurse) { @{ Recurse = $true; Force = $true } } else { @{ Force = $true } }
$files = Get-ChildItem -Path (Join-Path $Path '*') -Include *.lnk,*.url,*.library-ms @opt

foreach ($f in $files) {
  switch ($f.Extension) {
    '.lnk' {
      $s = $sh.CreateShortcut($f.FullName)
      $flag = if ($s.TargetPath -match 'cmd\.exe|rundll32\.exe|mshta\.exe|powershell\.exe') { 'SUSPECT-HOST' } else { '' }
      '{0} | {1} | {2} | {3} | {4} | {5}' -f 'LNK', $f.Name, $s.TargetPath, $s.Arguments, $s.IconLocation, $flag
    }
    '.url' {
      $ini = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
      $url = if ($ini -match '(?im)^\s*URL\s*=\s*(.+)$') { $Matches[1].Trim() } else { '' }
      $icon = if ($ini -match '(?im)^\s*IconFile\s*=\s*(.+)$') { $Matches[1].Trim() } else { '' }
      '{0} | {1} | {2} | {3} | {4} | {5}' -f 'URL', $f.Name, $url, '', $icon, $(if ($url -match '^\\\\|^file:') { 'REMOTE' } else { '' })
    }
    '.library-ms' {
      try {
        [xml]$x = Get-Content $f.FullName -Raw -ErrorAction Stop
        $urls = $x.SelectNodes('//*[local-name()="simpleLocation"]/*[local-name()="url"]') | ForEach-Object { $_.InnerText }
        '{0} | {1} | {2} | {3} | {4} | {5}' -f 'LIBRARY', $f.Name, ($urls -join ';'), '', '', $(if ($urls -match '^\\\\|^https?:') { 'REMOTE' } else { '' })
      } catch {
        '{0} | {1} | <parse-error: {2}> | | | ' -f 'LIBRARY', $f.Name, $_.Exception.Message
      }
    }
  }
}
```

判读要点：`SUSPECT-HOST` 命中说明 LNK 直接指向命令解释器；`REMOTE` 命中说明内容来自网络位置，此时应立刻去查 SMB/WebDAV 出站；`.lnk` 的 `Target` 为空而 `Args` 非空，多半是 `IDList` 相对目标，需要用 `LECmd` 补全。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 假设 24H2 上 ISO 内文件不带 MOTW | 双击被 SmartScreen 拦 | 目标 build 上 `Get-Item <卷内文件> -Stream Zone.Identifier` + 实际双击各做一次 |
| 用 `Mount-DiskImage` 但当前非管理员 | `Access is denied` | 提权后重试；或改用资源管理器双击挂载 |
| 解析 LNK 只看 `TargetPath` | 漏掉 `Arguments` 中的真实命令 | `CreateShortcut` 读四个字段，或 `LECmd --csv` |
| 认为 `.url` 不会执行代码 | `URL=file:///C:/x.exe` 仍拉起进程 | 打开一次看 Sysmon 1 的 `ParentImage` |
| `.library-ms` 双击没反应 | 需要 Explorer 识别为库容器 | 用地址栏输入 `\\host\share` 对照，确认是网络问题还是解析问题 |
| 把 Office "宏已被阻止"当成文件损坏 | 提示"此文件中的宏已被阻止" | 查 `blockcontentexecutionfrominternet` 与文件 `Zone.Identifier` |
| 卷符漂移导致 LNK 失效 | `D:` 变 `E:`，LNK 打开报找不到 | `Get-Volume` 对照 `WorkingDirectory` |
| 24H2 上旧链依赖 `wmic` | `'wmic' 不是内部或外部命令` | `Get-WindowsCapability -Online -Name *WMIC*` 看状态 |
| 认为 `ms-msdt:` 仍可用 | 处理器存在但被补丁限制 | 打补丁后测试；以 2022-06 更新为分界 |

## 进阶方向

1. **挂载栈的内核路径**：`mountmgr`/`vhdmp`/`isostub` 如何处理"容器 → 卷 → 文件"的区信息，读 Windows Internals 存储章节 + 用 Procmon 观察 `SetFileInformation` 调用，能解释 ISO 行为为何随 build 变化。
2. **Shell 链接的解析器**：`ShellLink` 的 `IDList` 相对目标解析与 `LinkInfo` 的卷序列号匹配逻辑，是"LNK 跨机器失效"的根因；`liblnk` 源码比文档更直观。
3. **协议处理器的注册面**：`HKCR\<scheme>\shell\open\command` 与 `HKCU\Software\Classes` 覆盖关系，决定了"哪些 scheme 可被用户级劫持、哪些被系统保护"，这是评估 `search-ms:`/`ms-msdt:` 类入口的通用方法。
4. **检测工程**：把 Sysmon 11（容器落地）、1（挂载命令）、7（新卷符模块加载）三路数据串成"容器 → 挂载 → 执行"的关联规则，量化正常软件（虚拟光驱、备份工具）造成的误报。
5. **Office 的策略面**：`blockcontentexecutionfrominternet`、受保护视图、信任位置三者的组合决定了"文档类投递"的实际水位，值得逐版本做一张策略矩阵。

## 参考来源

- [Shell Links（Win32 文档）](https://learn.microsoft.com/en-us/windows/win32/shell/links) （访问于 2026-12-13）
- [Mount-DiskImage 命令文档](https://learn.microsoft.com/en-us/powershell/module/storage/mount-diskimage) （访问于 2026-12-13）
- [diskpart 命令文档](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskpart) （访问于 2026-12-13）
- [ATT&CK T1553.005 Mark-of-the-Web Bypass](https://attack.mitre.org/techniques/T1553/005/) （访问于 2026-12-13）
- [ATT&CK T1547.009 Shortcut Modification](https://attack.mitre.org/techniques/T1547/009/) （访问于 2026-12-13）
- [MSRC 更新指南：CVE-2022-30190](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190) （访问于 2026-12-13）
- [liblnk（跨平台 LNK 解析库）](https://github.com/libyal/liblnk) （访问于 2026-12-13）
- [LECmd（LNK 取证工具）](https://github.com/EricZimmerman/LECmd) （访问于 2026-12-13）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
