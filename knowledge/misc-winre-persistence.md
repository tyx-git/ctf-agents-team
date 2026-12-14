---
title: "CTF Misc - WinRE 恢复环境持久化"
categories: ["misc"]
topics: ["winre", "recovery-partition", "reagentc", "bcd-recoverysequence", "wim-mount"]
signals:
  - 'reagentc /info 的 Windows RE 状态为 Enabled，但位置指向非默认分区，或 BCD identifier 与 bcdedit 里的 recoverysequence 不一致'
  - '恢复分区内 \Recovery\WindowsRE\Winre.wim 的 Size 与 LastWriteTime 和 C:\Windows\System32\Recovery\Winre.wim 对不上'
  - 'dism /Get-WimInfo 显示 Winre.wim 的索引数或映像描述与厂商基线不同，多出非微软条目'
  - 'BCD 里 recoverysequence 指向的设备项使用了非默认 ramdisksdidevice，或 recoveryenabled 从 Yes 变成 No'
  - 'ReAgent.xml 的 InstallState 与 reagentc /info 输出相互矛盾，说明文件被单独改过'
  - '恢复分区被分配了盘符，正常安装下该分区应无盘符且不挂载'
  - 'Winre.wim 内出现非微软签名的 startup.bat、WinREConfig.xml 或额外可执行文件'
load_when: "加载本文的条件：需要在只有恢复分区可用的机器上做开机即执行、解释重启后 WinRE 做了什么、从 reagentc 输出与 BCD 反推是否改过恢复环境、或 CTF 给出 Winre.wim 与 ReAgent.xml 要求还原改造步骤时。"
---

# CTF Misc - WinRE 恢复环境持久化

> **适用版本**：Windows 10 1507–11 25H2 / Server 2016–2025；`reagentc.exe` 全版本内置；Windows 11 24H2 起安全 OS 更新对恢复分区容量要求提高，分区过小的机型需要扩容。
> **最后更新**：2026-12-14
> **覆盖**：恢复分区与 Winre.wim 的物理布局、ReAgent.xml 与 reagentc 状态机、BCD recoverysequence 语义、WIM 挂载与改写、WinRE 启动上下文约束、四类取证锚点。
> **参考**：Microsoft Learn 的 Deploy Windows RE、ReAgentC 命令行、Customize Windows RE 文档，DISM 与 BCD 参考，wimlib 项目文档。
> **边界**：与 `knowledge/misc-wdac-edr-block.md` 分工：它只把 WinRE 当作「删除策略文件」的救援通道，一句带过；本文讲恢复环境本身如何被改造、改造点在镜像哪一层、以及哪些改动会被安全 OS 更新覆盖。与 `knowledge/misc-secureboot-firmware-trust.md` 的分工是：它讲 Secure Boot 与固件信任根，本文讲恢复环境这一层。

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

1. **状态与位置矛盾**：`reagentc /info` 显示 `Windows RE 状态: Enabled`，但「Windows RE 位置」是 `\\?\GLOBALROOT\device\harddisk0\partition4\...` 这类非预期分区，而系统盘所在磁盘的分区表里该分区不是 OEM 恢复分区。
2. **两份 wim 不一致**：`Get-Item 'C:\Windows\System32\Recovery\Winre.wim'` 与 `Get-Item 'R:\Recovery\WindowsRE\Winre.wim'` 的 Length、LastWriteTime 不同；正常安装下二者内容同源，长期不同步说明有人只改了一处。
3. **索引异常**：`dism /Get-WimInfo /WimFile:Winre.wim` 输出的索引数与「映像描述」出现非微软字样，或出现第 2 个索引——官方 Winre.wim 通常只有一个索引。
4. **BCD 指向漂移**：`bcdedit /enum {current}` 的 `recoverysequence` GUID 与 `reagentc /info` 的 `Boot Configuration Data (BCD) identifier` 不一致；或出现两个 `ramdisk` 设备项。
5. **恢复开关被关**：`bcdedit /enum {current}` 的 `recoveryenabled` 为 `No`，但恢复分区与 wim 都在——可能是有人先禁用再改，避免正常触发恢复流程。
6. **分区被挂载**：`Get-Partition` 里恢复分区有盘符，或 `mountvol` 能看到 `\Recovery\WindowsRE` 被显式挂载过，说明做过离线编辑。
7. **镜像内有脚本**：把 `Winre.wim` 解包后检查 `\Windows\System32\startup.bat`、镜像根的 `startup.bat`、`WinREConfig.xml`，出现非微软内容或 `cmd.exe /c` 调用即为可疑点。
8. **ReAgent.xml 时间线**：`C:\Windows\System32\Recovery\ReAgent.xml` 的 LastWriteTime 晚于系统安装日期，且该时间点没有对应的 `reagentc` 运行记录（`System` 日志或 `Microsoft-Windows-ReAgent` 事件缺失）。
9. **容量异常**：恢复分区使用率接近 100%，或分区大小明显小于同版本新装机基线（Win11 24H2 前后差异明显），说明被塞过东西或重建过。
10. **SafeOS 更新痕迹**：`C:\Windows\Logs\` 下与安全 OS 更新相关的日志时间点与 wim 的 mtime 冲突，可判断改动是「更新前」还是「更新后被覆盖」。

## 核心知识点

### WinRE 的三处载体：恢复分区、系统目录、BCD

WinRE 不是一个文件，而是三处对象拼起来的启动流程：

- **恢复分区**：典型为 `WinRE` 类型分区（`de94bba4-06d1-4d40-a16a-bfd50179d6ac`），挂载后路径 `\Recovery\WindowsRE\`，内有 `Winre.wim` 与 `boot.sdi`。默认**不分配盘符**。
- **系统目录副本**：`C:\Windows\System32\Recovery\Winre.wim` 与 `ReAgent.xml`。前者是「源镜像」，`reagentc /enable` 会把它部署到恢复分区；后者记录当前注册状态。
- **BCD 项**：`{current}`（或 Windows Boot Manager 下的 default loader）里的 `recoverysequence` 指向一个 ramdisk 设备项，`recoveryenabled` 决定失败时是否自动进入。

三者的关系是：恢复分区存映像，系统目录存「部署源」，BCD 存「怎么启」。任何一处被改而另外两处没跟上，就会出现「状态显示 Enabled 但按 F8 进不去」这种矛盾现象，这正是 Triage 的入口。

对攻击方：改恢复分区里的 wim 会被下次 `reagentc /enable` 覆盖；只改系统目录的 wim 不会立刻生效；只改 BCD 可以指向一个完全自制的 PE。三条路各有痕迹。

### Winre.wim 内部结构与可改点

Winre.wim 就是一个 WinPE 映像，挂载后能看到标准目录树。可改点按「生效时机」排序：

| 位置 | 生效时机 | 说明 |
| --- | --- | --- |
| 镜像根 `startup.bat` | WinRE 启动早期 | 由 WinRE 的初始化流程调用；不同版本路径可能是镜像根或 `\Windows\System32\`，挂载后 `dir /s /b startup.bat` 确认 |
| `\Windows\System32\startnet.cmd` | WinPE 初始化网络前 | 偏底层，改动会影响 WinRE 自身初始化 |
| `WinREConfig.xml` | WinRE 启动时读取 | 官方支持的自定义入口，可指定启动行为与自定义工具 |
| `\Windows\System32\winpeshl.ini` | shell 启动 | 可直接把默认 shell 换成自己的程序 |
| 任意 `.exe`/`.dll` | 被上述脚本调用时 | 载荷本体，需自带依赖 |

三个硬约束：

1. **体积**：恢复分区容量固定，塞入大文件后 `dism /Unmount-Image /Commit` 可能成功但 `reagentc /enable` 报 `0x80070070`（磁盘空间不足）。
2. **压缩与校验**：`dism /Export-Image` 会重新压缩并改变文件哈希；只 `Mount`+`Commit` 则保留原压缩类型（以 `dism /Get-WimInfo` 的 `Compression` 字段为准）。
3. **启动上下文**：WinRE 内是 `SYSTEM` 权限但运行在 WinPE，盘符与正常系统不同，`C:` 往往是 ramdisk `X:`，真实系统盘是别的字母。脚本里写死 `C:\` 是最高频的失败点。

### reagentc 的状态机与 ReAgent.xml 字段

`reagentc` 是 ReAgent.xml 的命令行前端，几个动作的副作用必须分清：

- `reagentc /info`：只读，输出状态、位置、BCD identifier、Recovery image location/index、Custom image location/index。
- `reagentc /enable`：把 `C:\Windows\System32\Recovery\Winre.wim` 部署到恢复分区并写 BCD 的 `recoverysequence`。**会覆盖恢复分区里已有的 wim**。
- `reagentc /disable`：移除 BCD 的 recoverysequence，但**保留**恢复分区里的 wim，同时把 wim 拷回系统目录。
- `reagentc /setrecoveryimage /path <wim> /index <n>`：指定自定义恢复映像，写进 `Recovery image location`。
- `reagentc /boottore`：下次启动直接进 WinRE，一次性；适合做「触发验证」而不留常驻配置。
- `reagentc /setosimage`：与恢复环境无关，指的是重装用 OS 映像，容易被混淆。

ReAgent.xml 里的关键元素：`<WinreBCD>`（对应的 BCD GUID）、`<WinreLocation>`（恢复分区路径）、`<WinreImageInfo>`（索引与哈希）、`<InstallState>`（是否已注册）、`<WinreStaged>`。当 `<InstallState>` 与实际 BCD 不一致时，`reagentc /info` 会显示 Enabled 但启动失败——这是最典型的「文件被单独改过」的证据。

### WinRE 启动时的执行上下文与约束

WinRE 启动链：固件 → `bootmgfw.efi` → BCD 的 `recoverysequence` → ramdisk 设备项加载 `boot.sdi` 与 `Winre.wim` → `winload.efi` → WinPE 内核 → WinRE 初始化脚本。

执行上下文的实际影响：

- **权限**：进程以 `SYSTEM` 运行，不需要登录，不经过 UAC；但**没有**完整服务控制管理器，`sc` 能读不能随意起服务。
- **盘符**：WinPE 的 `X:` 是内存盘，真实卷由 `diskpart`/`Get-Volume` 枚举后才分配字母，顺序不保证。可靠做法是按卷 GUID 或卷标定位。
- **网络**：默认只带通用网卡驱动，Wi-Fi 基本不可用；要靠注入驱动或走本地文件。
- **持久性**：WinRE 里的改动默认不落盘（`X:` 是 ramdisk），要持久必须写到真实卷。
- **时限**：进入 WinRE 后若长时间无操作，部分机型会按恢复策略重启，长任务需要先禁用自动重启或把状态写盘。

这些约束决定了载荷形态：静态链接、不依赖 .NET、不假设盘符、失败要能写日志到真实卷。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 改 Winre.wim 内启动脚本 | 仍然成立 | Windows 10 1507 至 11 25H2 均可；`dism` 挂载 + Commit 后由 `reagentc /enable` 重新注册 |
| L2 改 ReAgent.xml 指向自定义 wim | 条件可用 | 需要恢复分区可写与 BCD 一致；官方等价动作是 `reagentc /setrecoveryimage`，手工改字段容易与 `<WinreImageInfo>` 的哈希对不上 |
| L3 直接改 BCD recoverysequence | 窗口收窄 | 2023 年起启用 BitLocker 的机型修改 BCD 会改变 PCR7 度量，触发恢复密钥提示；UEFI 安全启动机型还会校验引导链完整性 |
| L4 恢复分区容量假设 | 窗口收窄 | Windows 11 24H2 起安全 OS 更新需要更大恢复分区，微软为分区过小的设备提供过扩容脚本；按旧基线（500MB）规划载荷体积会失败 |
| L5 SafeOS 更新覆盖 | 仍然成立 | WinRE 通过 Windows Update 的安全 OS 更新整体替换，任何对 wim 的改动会被冲掉；改动存活期取决于下次更新 |
| L6 打补丁改 bootmgr/winload | 已失效 | 安全启动下引导链有签名校验，修改即拒绝启动；此类手法只在关闭安全启动的旧机型与历史题里成立 |
| 仅历史题 | `Recovery\WindowsRE\WinREConfig.xml` 早期格式 | 旧版本字段与新版本不完全兼容，按现版本解析会读不到 |

判断顺序：先看 `reagentc /info` 是否 Enabled，再看恢复分区容量是否够，最后看是否启用 BitLocker 与安全启动（决定 BCD 能不能动）。三者决定走「改 wim」还是「只做一次性 `/boottore`」。

### 取证锚点与 CTF 出题面

四个必查锚点：

1. **`reagentc /info` 全文**：状态、位置、BCD identifier、两个 image index。任何一项与「同版本新装机」基线不同都值得追。
2. **两份 wim 的元数据**：恢复分区 wim 与 `System32\Recovery\Winre.wim` 的 size/mtime/哈希；不一致说明只改了一处。
3. **`ReAgent.xml`**：`<InstallState>`、`<WinreBCD>`、`<WinreImageInfo>` 的时间与内容。
4. **BCD 的 `recoverysequence` 与设备项**：`bcdedit /enum all` 里 ramdisk 项的 `device`、`osdevice`、`ramdisksdidevice`，指向哪个分区、哪个 wim。

典型出题面：给一台「正常系统 + 异常恢复分区」的镜像，问「重启进恢复环境会发生什么」；或给 `Winre.wim` 与 `reagentc /info` 输出，问「改动是否已被 SafeOS 更新覆盖」。答题关键是把「注册状态」（reagentc）与「文件内容」（wim）分开看，二者可以独立为真。

## 攻击链与解题流程

### Step 1 侦察：恢复环境当前状态

**目的**：确认 WinRE 是否启用、指向哪个分区、容量是否够下一步改动。

**命令**：

```cmd
reagentc /info
```

```powershell
Get-Partition | Select-Object DiskNumber, PartitionNumber, DriveLetter, Size, Type, GptType
Get-Item 'C:\Windows\System32\Recovery\Winre.wim' -ErrorAction SilentlyContinue |
  Select-Object Length, LastWriteTime
```

**失败分支**：

- `reagentc /info` 返回「Windows RE 状态: Disabled」：恢复分区里 wim 可能还在，只是 BCD 项被移除，先确认再决定是否 `/enable`。
- 输出「无法找到恢复映像」且退出码非 0：wim 被删或分区被重建，需要从安装介质取同版本 Winre.wim 重新部署。
- `Get-Partition` 看不到 `WinRE` 类型分区：机型把 WinRE 放在系统分区内的隐藏目录，或使用厂商自定义恢复方案，改走 `C:\Recovery\` 路径。

### Step 2 备份并挂载 Winre.wim

**目的**：在不破坏原件的前提下取得可编辑副本，并记录原始哈希作为基线。

**命令**：

```powershell
$src = 'C:\Windows\System32\Recovery\Winre.wim'
Copy-Item $src 'C:\stage\Winre.orig.wim'
Get-FileHash 'C:\stage\Winre.orig.wim' -Algorithm SHA256
New-Item -ItemType Directory 'C:\stage\mnt' -Force | Out-Null
```

```cmd
dism /Mount-Image /ImageFile:C:\stage\Winre.orig.wim /Index:1 /MountDir:C:\stage\mnt
dism /Get-WimInfo /WimFile:C:\stage\Winre.orig.wim
```

**失败分支**：

- `0x800f080c`（映像文件无效）：wim 被截断或不是 WIM 格式，先用 `dism /Get-WimInfo` 只读确认。
- `0x80070020`（共享冲突）：文件被 `reagentc` 或其他进程占用，重启到普通系统后重试，不要在 WinRE 里挂载自己。
- 挂载成功但目录为空：索引号写错（可能只有索引 1，写成 0 会失败），按 `Get-WimInfo` 输出的索引改。

### Step 3 在镜像内布置执行点

**目的**：让 WinRE 启动后按预期执行，同时把失败信息写到真实卷以便验证。

**命令**：

```powershell
# 挂载点内定位启动脚本的真实位置
Get-ChildItem 'C:\stage\mnt' -Recurse -Filter 'startup.bat' -ErrorAction SilentlyContinue |
  Select-Object FullName
Get-ChildItem 'C:\stage\mnt' -Filter 'WinREConfig.xml' -ErrorAction SilentlyContinue
```

```text
# 说明性结构，不提供可直接复用的载荷内容
startup.bat 内应包含：定位真实系统卷 → 写日志到该卷 → 执行主体 → 记录返回码
```

**失败分支**：

- 找不到 `startup.bat`：该版本把启动脚本放在 `\Windows\System32\` 或改用 `WinREConfig.xml`，按实际布局改，不要凭空创建到错误路径。
- 挂载点不可写：`dism` 挂载默认只读需要 `/MountDir` 未被占用；用 `/ReadOnly` 挂过之后必须 `/Unmount` 再重新挂。
- 脚本里用 `C:\` 定位系统盘：WinRE 里盘符漂移，改为按卷标或卷 GUID 枚举，否则必然找不到文件。

### Step 4 提交镜像并重新注册

**目的**：把改动固化进 wim，并让 BCD 与 reagentc 指向它。

**命令**：

```cmd
dism /Unmount-Image /MountDir:C:\stage\mnt /Commit
```

```powershell
# 官方注册路径：把改好的 wim 放回系统目录后重新 enable
Copy-Item 'C:\stage\Winre.orig.wim' 'C:\Windows\System32\Recovery\Winre.wim' -Force
reagentc /enable
reagentc /info
```

**失败分支**：

- `reagentc /enable` 报 `0x80070070`：恢复分区空间不足，先 `reagentc /disable` 清理再试，或按容量基线扩容分区。
- 报「无法更新引导配置数据」：BCD 被 BitLocker 或安全启动策略保护，改用 `reagentc /setrecoveryimage` 指定外部 wim，不动 BCD。
- `reagentc /info` 仍指向旧位置：`ReAgent.xml` 的 `<WinreLocation>` 未刷新，先 `/disable` 再 `/enable` 强制重建。

### Step 5 触发与验证，然后对账痕迹

**目的**：证明「重启进恢复环境会执行」，并列出无法抹掉的元数据。

**命令**：

```cmd
reagentc /boottore
shutdown /r /t 0
```

```powershell
# 触发后回到正常系统，核对元数据
Get-Item 'C:\Windows\System32\Recovery\Winre.wim','C:\Windows\System32\Recovery\ReAgent.xml' |
  Select-Object Name, Length, LastWriteTime
bcdedit /enum '{current}' | Select-String 'recoverysequence','recoveryenabled'
Get-WinEvent -LogName System -MaxEvents 100 | Where-Object { $_.Id -in 1074,6005,6006,6008 } |
  Select-Object TimeCreated, Id
```

**失败分支**：

- 重启后直接进系统没进 WinRE：`/boottore` 被 OEM 恢复流程覆盖，改用 `shutdown /r /o` 走高级启动菜单验证。
- 进了 WinRE 但脚本没执行：启动脚本路径不对，或 `WinREConfig.xml` 的入口覆盖了默认流程；回 Step 3 用 `dir /s /b` 重新定位。
- 执行了但没有日志：脚本写到了 ramdisk（`X:`），重启即丢；改为写真实卷并先枚举卷。

## 常见变体与绕过

### 变体 1：只改 startup.bat 不动注册状态

最小改动面：不碰 BCD、不碰 ReAgent.xml，只在 wim 内加脚本。机制差异：`reagentc /info` 完全正常。检测差异：只能靠 wim 与系统目录副本的哈希对比、以及镜像内文件清单。

### 变体 2：用 WinREConfig.xml 指定自定义工具

走官方支持的自定义入口，把启动行为替换为自有程序。机制差异：不需要劫持默认脚本，兼容性更好。检测差异：`WinREConfig.xml` 本身不是微软签名文件，出现即异常；`dism /Get-WimInfo` 的映像描述也可能被改。

### 变体 3：整包替换 Winre.wim

用自制 PE 直接覆盖恢复分区里的 wim。机制差异：改动量最大，行为完全自定义。检测差异：size 与哈希与同版本基线差异巨大，`reagentc /info` 的 image index 常对不上。

### 变体 4：`reagentc /setrecoveryimage` 指向外部 wim

把自定义 wim 放在普通分区，注册为「自定义恢复映像」。机制差异：不动恢复分区，回滚只需再指回去。检测差异：`reagentc /info` 的 `Custom image location` 非空，指向非恢复分区路径。

### 变体 5：只改 BCD 指向另一个 PE

完全不碰 Winre.wim，新建 ramdisk 设备项并改 `recoverysequence`。机制差异：恢复分区内容不变，取证时 wim 哈希完全正常。检测差异：`bcdedit /enum all` 出现多余 ramdisk 项，`ramdisksdidevice` 指向非恢复分区。

### 变体 6：一次性触发而非常驻

只执行 `reagentc /boottore`，不改任何持久对象。机制差异：零持久化痕迹，重启一次即完成。检测差异：`System` 日志的 1074（计划重启）与随后的 WinRE 启动事件是唯一线索。

### 变体 7：双份 wim 不一致

只改恢复分区那份，系统目录保持原样。机制差异：正常启动不受影响，只在进 WinRE 时生效。检测差异：`reagentc /enable` 一旦被执行就会覆盖，两份哈希长期不一致是强信号。

### 变体 8：先禁用再改再启用

`reagentc /disable` → 改 wim → `/enable`。机制差异：绕开「wim 被占用」的问题，改动序列更干净。检测差异：`ReAgent.xml` 的 mtime 与 wim 的 mtime 呈现「先 disable 后 enable」两次写入。

### 变体 9：借 SafeOS 更新窗口投放

在 Windows Update 推送安全 OS 更新的时间窗口内替换 wim，让改动看起来像更新产物。机制差异：时间线伪装。检测差异：更新日志里没有对应的下载记录，`C:\Windows\Logs` 的更新条目缺失。

### 变体 10：恢复分区扩容后投放

先扩容恢复分区再放更大的 wim。机制差异：突破容量约束。检测差异：分区表里恢复分区大小与同版本基线不同，`Get-Partition` 的 Size 是硬证据。

## 工具与脚本模板

1. **reagentc.exe**：`/info`、`/enable`、`/disable`、`/boottore`、`/setrecoveryimage`；参数以 `reagentc /?` 为准。
2. **bcdedit.exe**：`/enum all`、`/set {current} recoverysequence`、`/set {current} recoveryenabled`；改前先 `/export` 备份。
3. **dism.exe**：`/Mount-Image`、`/Unmount-Image`、`/Get-WimInfo`、`/Export-Image`、`/Add-Driver`。
4. **wimlib-imagex**：跨平台读写 WIM，`info`、`extract`、`update`、`capture`；Linux 侧取证首选。
5. **7-Zip**：只读浏览 wim 内容，快速确认某文件是否存在，不做写操作。
6. **diskpart**：`select partition`、`assign letter`、`detail partition`，给恢复分区临时挂载点。
7. **mountvol**：`mountvol R: /s` 挂载系统卷的影子副本，用于对比不同时间点。
8. **Get-Partition / Get-Volume**：PowerShell 枚举分区与 `GptType`，确认是不是 `WinRE` 类型。
9. **sigcheck**：检查 wim 内可执行文件的签名，快速筛出非微软二进制。
10. **Get-FileHash**：对 wim 与 ReAgent.xml 做 SHA256 基线，比对改动前后。
11. **WinPE 介质工具（MakeWinPEMedia）**：制作对照用标准 WinPE，验证「自制 PE 与官方 WinRE」的差异。
12. **只读核查脚本**（PowerShell，仅采集与对账）：

```powershell
# 只读：汇总 WinRE 注册状态、分区、两份 wim 与 BCD 关键字段
$wimSys = 'C:\Windows\System32\Recovery\Winre.wim'
$xml    = 'C:\Windows\System32\Recovery\ReAgent.xml'

'== reagentc =='
reagentc /info

'== WinRE 类型分区 =='
Get-Partition -ErrorAction SilentlyContinue |
  Where-Object { $_.GptType -eq '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}' } |
  Select-Object DiskNumber, PartitionNumber, DriveLetter, Size

'== 系统目录 wim 与 ReAgent.xml =='
Get-Item $wimSys, $xml -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
if (Test-Path $wimSys) { Get-FileHash $wimSys -Algorithm SHA256 }

'== BCD 恢复字段 =='
bcdedit /enum '{current}' | Select-String 'recoverysequence', 'recoveryenabled'

'== 最近的启动与重启事件 =='
Get-WinEvent -LogName System -MaxEvents 200 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 1074, 6005, 6006, 6008 } |
  Select-Object -First 10 TimeCreated, Id
```

> 脚本只调用 `reagentc /info` 与 `bcdedit /enum` 这两个只读命令，采集分区与文件元数据；不挂载、不注册、不改 BCD，可直接在 CTF 取证阶段跑。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 改完 wim 又跑 `reagentc /enable` | 重启后改动消失 | `/enable` 从系统目录副本重新部署，覆盖恢复分区 | 比对两份 wim 哈希；改完先同步系统目录副本 |
| 只改系统目录的 wim | 系统里一切正常，进 WinRE 还是老样子 | 真正启动的是恢复分区那份 | `reagentc /info` 的 Windows RE 位置指向哪个分区 |
| 恢复分区无盘符时无法访问 | `Test-Path` 全为假 | 恢复分区默认不挂载 | `diskpart` 里 `assign letter` 临时挂载后操作 |
| 脚本用 `C:\` 定位系统盘 | WinRE 里找不到文件 | WinPE 盘符漂移，`C:` 是内存盘 | 按卷标或卷 GUID 枚举，输出实际盘符到日志 |
| 恢复分区容量不足 | `reagentc /enable` 报 `0x80070070` | 24H2 起基线变大，旧分区不够 | `Get-Partition` 看 Size 与可用空间 |
| 改 BCD 触发 BitLocker | 重启要求输入 48 位恢复密钥 | BCD 参与 PCR7 度量 | `manage-bde -status` 看保护状态与密钥托管 |
| `ReAgent.xml` 与 BCD 不一致 | `/info` 显示 Enabled 但进不去 | 只改了文件没刷新注册 | 对比 `<WinreBCD>` 与 `bcdedit` 的 recoverysequence |
| 把 `/setosimage` 当恢复环境 | 以为改了 WinRE，实际改的是重装映像 | 两个参数语义不同 | 看 `/info` 的 `Recovery image` 与 `OS image` 两行 |

## 进阶方向

- **SafeOS 更新的覆盖机制**：抓一次安全 OS 更新的完整流程（下载、暂存、替换、`reagentc /enable`），确定自定义 wim 的存活期上限。
- **恢复分区自动扩容**：复现 24H2 前后的分区基线差异，研究 `diskpart shrink` 与恢复分区前移的可行性边界。
- **WinPE 依赖裁剪**：把一个自研工具裁剪到能在 WinRE 内静态运行，验证「无 .NET、无 VC 运行库」的最小依赖集。
- **BCD 与度量启动**：用 TPM 的 PCR 日志（`tpmtool getdeviceinformation` 或事件日志）确认修改 BCD 后哪一段度量变化，理解 BitLocker 触发的确切原因。
- **离线镜像取证**：对 `VHDX`/`WIM` 离线分析恢复分区与 `ReAgent.xml`，建立不依赖开机的时间线重建方法。
- **与 WDAC 回滚场景衔接**：结合 `knowledge/misc-wdac-edr-block.md` 的「进 WinRE 删策略文件」路径，评估恢复环境被改造后该回滚路径的可信度。

## 参考来源

- [Microsoft Learn — Deploy Windows RE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/deploy-windows-re)（访问于 2026-12-14）
- [Microsoft Learn — REAgentC command-line options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/reagentc-command-line-options)（访问于 2026-12-14）
- [Microsoft Learn — Customize Windows RE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-windows-re)（访问于 2026-12-14）
- [Microsoft Learn — Windows Recovery Environment technical reference](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-recovery-environment--windows-re--technical-reference)（访问于 2026-12-14）
- [Microsoft Learn — BCDEdit command-line options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcdedit-command-line-options)（访问于 2026-12-14）
- [Microsoft Learn — DISM image management command-line options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism-image-management-command-line-options-s14)（访问于 2026-12-14）
- [Microsoft Learn — Update Windows RE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/update-windows-re)（访问于 2026-12-14）
- [wimlib — 跨平台 WIM 工具文档](https://wimlib.net/)（访问于 2026-12-14）
