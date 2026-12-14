---
title: "CTF Misc - WSL2 载荷暂存与遥测盲区"
categories: ["misc"]
topics: ["WSL2", "ext4-vhdx", "wsl.exe", "遥测盲区", "虚拟化取证"]
signals: ["ext4.vhdx 的 mtime 持续增长但 Windows 侧无对应文件写入审计", "wsl.exe 命令行含 -d、-- 或 bash -c 参数而子进程只有 wslhost.exe", "vmmem 或 wslservice.exe 常驻且生命周期与 wsl.exe 不同步", "Microsoft-Windows-Subsystem-Linux 通道存在但默认未启用", "存在 vEthernet (WSL) 适配器与 NAT 网段却无 Windows 进程持有套接字", ".wslconfig 或 wsl.conf 出现 boot command 等非默认项", "\\\\wsl.localhost 或 \\\\wsl$ 被访问但无文件复制审计", "WSLService 与 LxssManager 二选一存在且启动时间早于可疑活动"]
load_when: "加载本文的条件：遇到只看到 wsl.exe 却找不到真正执行体的 Windows 主机、需要在 ext4.vhdx 里定位暂存载荷、或 CTF 给出 vhdx 镜像要求还原 Linux 侧时间线时。"
---

# CTF Misc - WSL2 载荷暂存与遥测盲区

> **适用版本**：Windows 10 2004（19041）至 Windows 11 25H2；WSL2 内核算子与 Store 版 WSL 2.x（2024–2026 的发布节奏）；WSL1（`lxcore.sys`）仅作对照。
> **最后更新**：2026-12-14
> **覆盖**：`ext4.vhdx` 的落盘位置与格式、`wsl.exe` 触发链、`vmmem`/`wslservice` 的进程语义、默认关闭的事件通道、NAT 与 mirrored 网络的残留差异、vhdx 只读挂载与时间线对账。
> **参考**：Microsoft Learn 的 WSL 与 `wsl-config` 文档、`microsoft/WSL` 仓库发布说明、Sleuth Kit / QEMU / `debugfs` 文档、Sysmon 事件定义。
> **边界**：与 `knowledge/misc-windows-lolbins.md` 的分工：它讲 `wsl.exe` 这类合法二进制被当作代理执行体时的通用命令行特征与清单，本文讲载荷为什么能只存在于 `ext4.vhdx`、虚拟机侧留下什么、以及默认缺失的遥测；Linux 侧的内存与追迹对抗见 `knowledge/misc-linux-ebpf-evasion.md`。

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

1. **`ext4.vhdx` 的 mtime 伪时间线**：`Get-ChildItem -Recurse -Filter ext4.vhdx` 找到文件后，比对 `LastWriteTime` 与同一时间窗的 Sysmon 11（FileCreate）/ 安全 4663。Linux 侧写入只让 Windows 看到一个「块设备内容变化」的 mtime，**没有文件名、没有大小增量、没有进程**——这是三个同时缺失的信号。
2. **`wsl.exe` 的子进程为空**：Sysmon 1 记录 `wsl.exe` 命令行（常见形态 `wsl.exe -d Ubuntu -- bash -lc "<cmd>"`），但它的子进程只有 `conhost.exe`、`wslhost.exe`、`wslg.exe`。真正干活的进程在虚拟机里，`ParentProcessId` 永远指不到它。
3. **`vmmem` / `vmmemWSL` 的生命周期错位**：任务管理器里 `vmmem`（旧版）或 `vmmemWSL`（较新版本）常驻且占用内存，而 `wsl.exe` 早已退出。WSL2 的虚拟机是**按需启动、延迟关闭**的，`wsl.exe` 只是一次性客户端。
4. **服务二选一**：`Get-Service WSLService, LxssManager` —— Store 版 WSL（2.x）注册 `WSLService`（`wslservice.exe`），Windows 自带的 inbox 版走 `LxssManager`。两者不同时存在，出现哪个直接说明安装来源与内核路径。
5. **事件通道「有壳无肉」**：`Get-WinEvent -ListLog *Subsystem-Linux*` 能列出通道，但 `Microsoft-Windows-Subsystem-Linux` 通常不启用或只有 Analytic/Debug 级，默认 `Get-WinEvent` 读不到条目。**通道存在不等于有日志**，这条常被误判为「已清日志」。
6. **网络残留对不上进程**：`Get-NetAdapter` 出现 `vEthernet (WSL)`，`Get-NetIPAddress` 有 `172.x` 段；但 `Get-NetTCPConnection` 里持有连接的 Windows 进程为空或只有一个 `wslrelay.exe`。连接的另一端在 VM 的 NAT 后面。
7. **`.wslconfig` 的非默认项**：`%USERPROFILE%\.wslconfig` 里的 `[wsl2] networkingMode=mirrored`、`[boot] command=`、`[experimental] autoMemoryReclaim` 都会改变可见面；镜像网络模式下 `vEthernet (WSL)` 直接消失，只剩主机网卡上的共享地址。
8. **UNC 访问的 9P 痕迹**：资源管理器或命令行访问 `\\wsl.localhost\<distro>\`（旧别名 `\\wsl$\<distro>\`）时走 9P 协议，Linux 侧文件被读写，但 Windows 侧没有 `CopyFile` 审计、没有卷影、没有 USN 记录。
9. **`/etc/wsl.conf` 的自启动**：`[boot] command=` 在发行版启动时以 root 执行，触发点不是登录也不是计划任务；对应 Windows 侧只有一次 `wsl.exe` 启动，之后没有任何新进程。
10. **vhdx 体积与内容不匹配**：动态 VHDX 只按写入块增长，`Length` 与 `Get-VHD` 的 `FileSize`/`Size` 不同；执行过 `Optimize-VHD`、`diskpart compact vdisk` 或 `wsl --manage --move` 后体积骤降但内容未变，**体积不是内容指纹**。

## 核心知识点

### 运行形态：轻量级工具虚拟机

WSL2 不是「NT 内核里的 Linux 子系统」，而是 Hyper-V 之上的**轻量级工具虚拟机**（lightweight utility VM），由主机侧计算服务（HCS，`vmcompute` 服务）创建与托管：

- **内核**：微软编译的真实 Linux 内核（`bzImage`），随 WSL 版本分发；`uname -r` 里带 `microsoft-standard-WSL2` 后缀。
- **进程模型**：Linux 侧 PID 1 是发行版的 `init`（或 `wsl-init`），所有载荷都是它的后代。Windows 的 `_EPROCESS` 链表里**没有**这些进程，只有承载 VM 的 `vmmem`/`vmmemWSL`。
- **文件系统**：根文件系统在一个 ext4 格式的 VHDX 里，通过 `virtio-9p`（以及较新的 `virtiofs` 实验路径）与 Windows 侧共享 `\\wsl.localhost`。**只有 vhdx 是持久化载体**，其余都是运行时。
- **对照 WSL1**：WSL1 用 pico provider（`lxcore.sys`/`lxss.sys`）在 NT 里直接实现 Linux 系统调用，文件放在 NTFS 的 `%LOCALAPPDATA%\lxss\rootfs`，**没有 vhdx、没有 vmmem**，Sysmon 能看到每个 Linux 进程的 Windows 对应体。凡是「vhdx 找不到」的题，先怀疑 WSL1 或纯 Windows 侧。

这条差异决定了取证方向：WSL2 的答案在**磁盘镜像里**，WSL1 的答案在**NTFS 与进程树里**。

### ext4.vhdx：位置、格式与增长语义

路径有三代，随安装方式分叉，必须实测而不是背路径：

- Store 发行版（旧）：`%LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalState\ext4.vhdx`，例如 `CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc`。
- `wsl --import` 导入：目标目录由 `--import <distro> <install-location> <tar-file>` 的第二个参数决定，`<install-location>\ext4.vhdx`。
- 较新的 Store 版 WSL（2.x）：统一挪到 `%LOCALAPPDATA%\wsl\<distro>\ext4.vhdx`，`wsl --manage <distro> --move <path>` 也能搬走。

格式与增长：

- VHDX 是**动态扩展**虚拟磁盘，默认 1 TB 逻辑容量、块大小 1 MB（`Get-VHD` 可见 `BlockSize`）。文件大小 ≈ 已写入块数 × 块大小，所以「只改一个字节」也可能让文件涨几 MB。
- ext4 侧是完整的日志文件系统：`/etc`、`/root`、`/var`、`/tmp`（tmpfs 除外）都落在 vhdx 里。**载荷、脚本、bash history、apt 缓存、systemd 单元**全在里面。
- Windows 侧写入不会进 `$MFT` 的文件名记录，只有 vhdx 这一个文件在 NTFS 上有元数据。这就是「无文件落地」类题的核心：**有落地，但落在容器里**。
- 复制 vhdx 前必须 `wsl --shutdown`：运行中 VHDX 被独占打开，`Copy-Item` 返回 `ERROR_SHARING_VIOLATION (32)`；只读打开（`[System.IO.File]::Open` 带 `FileShare.Read`）在部分版本可用但镜像不一致。

### 触发面：wsl.exe 的命令行与宿主链

`wsl.exe` 是唯一稳定出现在 Windows 进程表里的入口，命令行即证据：

| 形态 | 命令行示例 | 语义 |
| --- | --- | --- |
| 指定发行版执行 | `wsl.exe -d Ubuntu -- bash -lc "id"` | `-d` 选发行版，`--` 之后全部交给 Linux |
| 默认发行版 | `wsl.exe -e /bin/sh -c "..."` | `-e`/`--exec` 不经过默认 shell |
| 用户切换 | `wsl.exe -u root ...` | 免密码切 root，受 `wsl.conf` 的 `[user] default` 影响 |
| 管道喂 stdin | `... \| wsl.exe bash -s` | 命令行里没有 payload 文本，内容只在管道里 |
| 系统发行版 | `wsl.exe --system ...` | 进入 WSL 自带的系统发行版（较新版本），与用户发行版隔离 |
| 管理动作 | `wsl.exe --shutdown` / `--terminate` / `--unregister` | 销毁证据或重置状态 |

宿主链（可见的那半条）：

```text
explorer.exe / cmd.exe / <任意宿主>
        └─ wsl.exe            ← Sysmon 1 有命令行，无有效子进程树
             ├─ conhost.exe   ← 控制台宿主
             ├─ wslhost.exe   ← 端口/IP 中继（NAT 模式）
             ├─ wslg.exe      ← GUI 中继（带 WSLg 时）
             └─ [VM 内进程]    ← Windows 侧完全不可见
```

关键点：`wsl.exe` 是**短命客户端**，任务完成后退出，而 VM 继续存活（默认空闲超时后才回收，可用 `wsl --shutdown` 立即结束）。因此「`wsl.exe` 已退出」不能证明活动结束。

### 遥测面：默认有什么、默认没有什么

**默认有**：

- Sysmon 1 / 安全 4688：`wsl.exe` 的进程创建与完整命令行（含 `-d`、`--`、`bash -c` 的内容）。
- Sysmon 7 / 11：`wsl.exe`、`wslservice.exe`、`vmmem` 的映像加载；vhdx 的文件创建/写入（只记 vhdx 本身）。
- 服务状态：`WSLService` 或 `LxssManager` 的启动（System 7045 只在安装时出现，之后是 7036 状态变更）。
- 网络：`vEthernet (WSL)` 适配器、NAT 网段、`wslrelay.exe` 的端口转发。

**默认没有**：

- Linux 侧的进程创建、命令行、文件写入——这些只在 VM 内核的审计里（`auditd` 默认不装）。
- `ext4.vhdx` 内部的文件名与路径——NTFS 只看到一个容器文件。
- `Microsoft-Windows-Subsystem-Linux` 的常规事件——通道多为 Analytic 级，默认不落盘；准确可用性以 `Get-WinEvent -ListLog *Subsystem-Linux*` 与本机策略实测为准。
- 内存取证路径：`vmmem` 的内存不落 pagefile 之外的常规转储，`procdump` 对 VM 进程无意义。

因此「主机日志齐全但缺执行链」不是删日志，而是**架构性盲区**：日志覆盖的是客户端，不是执行环境。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 锚点与说明 |
| --- | --- | --- |
| WSL2 = 独立 VM、执行体不在 Windows 进程表 | 仍然成立 | 2023–2026 各版本一致；`vmmem`/`vmmemWSL` 是唯一宿主痕迹 |
| Store 版 WSL 用 `WSLService` 托管 | 条件可用 | 2024 年后 Store 版成为主流安装方式；inbox 版仍是 `LxssManager`，两条路径的日志面不同 |
| 默认 vhdx 位置 `%LOCALAPPDATA%\Packages\...` | 窗口收窄 | 较新 WSL 2.x 迁到 `%LOCALAPPDATA%\wsl\<distro>\`；只背旧路径会漏检（以 `wsl --manage` 与实机目录为准） |
| `networkingMode=mirrored` 镜像网络 | 条件可用 | WSL 2.0.0（2024）引入，需 Windows 11 22H2+；开启后 `vEthernet (WSL)` 消失，NAT 侧证据链断裂 |
| `wsl.exe` 命令行可见、可审计 | 仍然成立 | 命令行是唯一稳定的 Windows 侧文本证据；用 `bash -s` 走 stdin 时连文本也没有 |
| 「WSL 活动对 EDR 完全不可见」 | 已失效 | 2024–2026 主流 EDR 已把 `wsl.exe` 命令行 + vhdx mtime + 服务状态做成关联规则；盲区是「执行链」不是「存在性」 |
| 「`ext4.vhdx` 无法在 Windows 侧挂载」 | 已失效 | `wsl --mount --vhd`（Win11）与 `qemu-img` + 离线解析都能读，只读挂载是标准取证步骤 |
| WSL1 的 NTFS rootfs 路径 | 仅历史题 | 2019 年前的题面；新系统默认 WSL2，WSL1 需显式安装 |

判断口径：先确认「WSL 装没装、哪一代」（服务名 + vhdx 是否存在），再确认「有没有真的执行过」（`wsl.exe` 命令行、vhdx mtime、VM 存活），最后才谈「执行了什么」（只能进 vhdx）。

### 检测视角：四条对账线

1. **文件线**：`ext4.vhdx` 的 `CreationTime`/`LastWriteTime`/`Length` 三元组，配合 NTFS `$MFT` 的 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 两份时间戳（后者可被时间戳篡改绕过）。
2. **进程线**：`wsl.exe` 的命令行 + 父进程 + 退出时间；`vmmem`/`wslservice.exe` 的启动时间；两者时间差就是「客户端来过」与「VM 还在」的分界。
3. **网络线**：`vEthernet (WSL)` 的 DHCP 租约、NAT 表、`wslrelay.exe` 监听端口；mirrored 模式下改为查主机网卡的共享地址与 `Get-NetNatStaticMapping`（若存在）。
4. **配置线**：`%USERPROFILE%\.wslconfig`、`/etc/wsl.conf`、`HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` 下的发行版注册项（`BasePath`、`Flags`、`Version`）——注册项直接给出 vhdx 路径，是绕开默认目录的捷径。

## 攻击链与解题流程

### Step 1：确认 WSL 是否存在、哪一代

**目的**：把「有 WSL」与「有 WSL 活动」分开，先定环境再谈证据。

**命令**：

```powershell
# 只读：服务、发行版注册项、命令行版本
Get-Service WSLService, LxssManager -ErrorAction SilentlyContinue |
  Select-Object Name, Status, StartType
Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue |
  ForEach-Object { Get-ItemProperty $_.PSPath } |
  Select-Object DistributionName, Version, BasePath, Flags
$env:WSL_UTF8 = 1
wsl.exe --version
```

**失败分支**：

- `wsl.exe --version` 返回 `0x8007019e`：WSL 可选组件未启用（`dism /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux`），环境里只有注册表残项，按「未安装」处理。
- 返回 `0x800701bc`：WSL2 内核组件缺失，说明只装了 WSL1，走 `lxcore.sys` 路径，vhdx 不存在。
- 返回 `0x80370102`：虚拟化未开启（BIOS/Hyper-V），WSL2 无法启动，历史 vhdx 仍在但不可执行。
- 输出乱码：`wsl.exe` 默认输出 UTF-16LE，先 `$env:WSL_UTF8=1`，再 `[Console]::OutputEncoding`，否则 `-l -v` 的发行版名会解析失败。

### Step 2：定位 vhdx 与真实容量

**目的**：拿到持久化载体的绝对路径、体积、时间，作为后续所有对账的基准。

**命令**：

```powershell
# 只读：三处候选路径一次扫完
$roots = @("$env:LOCALAPPDATA\Packages", "$env:LOCALAPPDATA\wsl", "$env:USERPROFILE\WSL")
foreach ($r in $roots) {
  Get-ChildItem -Path $r -Recurse -Filter ext4.vhdx -ErrorAction SilentlyContinue |
    Select-Object FullName, Length, CreationTime, LastWriteTime
}
# 有 Hyper-V 模块时看逻辑容量与块大小
Get-VHD -Path '<vhdx>' -ErrorAction SilentlyContinue |
  Select-Object Path, FileSize, Size, BlockSize, VhdFormat
```

**失败分支**：

- `Get-VHD` 报「无法识别 cmdlet」：Hyper-V PowerShell 模块未装（客户端系统默认没有），改用 `Get-Item.Length` + `qemu-img info`。
- 只找到 0 字节或几 MB 的 vhdx：发行版安装失败或已被 `--unregister`，去 `Lxss` 注册项的 `BasePath` 找工作目录残骸。
- 找到多个 vhdx：每个对应一个发行版（含 `docker-desktop`、`docker-desktop-data`），按 `BasePath` 与 mtime 排序，别默认取最大的。

### Step 3：只读获取镜像内容

**目的**：在不破坏证据的前提下把 ext4 内容暴露出来，供文件枚举与时间线使用。

**命令**：

```powershell
wsl.exe --shutdown                                # 释放独占句柄，必须在复制前
Copy-Item '<vhdx>' '.\evidence\ext4.vhdx' -Force   # 或先做哈希再复制
Get-FileHash '.\evidence\ext4.vhdx' -Algorithm SHA256
```

```bash
# 转换与离线解析（在取证机 / Linux 上）
qemu-img convert -O raw evidence/ext4.vhdx evidence/ext4.raw
mmls evidence/ext4.raw            # 分区表；单分区镜像可能无分区表
fls -r -m / evidence/ext4.raw     # 递归列文件（Sleuth Kit）
debugfs -R "stat <inode>" evidence/ext4.raw   # 看 inode 的 atime/mtime/ctime
```

```powershell
# Windows 侧只读挂载（Win11，需管理员）
wsl.exe --mount --vhd '.\evidence\ext4.vhdx' --bare
Get-Disk | Where-Object PartitionStyle -ne 'RAW' | Select-Object Number, FriendlyName
```

**失败分支**：

- `Copy-Item` 报 `ERROR_SHARING_VIOLATION (32)`：`wsl.exe --shutdown` 没生效或还有 `wslhost.exe` 存活，先 `Get-Process wsl*` 确认再重试。
- `qemu-img convert` 报 `Could not open`：源文件是稀疏 VHDX 且被 Windows 压缩/去重，改用 `qemu-img convert -S 0` 或先 `Optimize-VHD -Mode Full`。
- `debugfs` 报 `Bad magic number in super-block`：转换出的 raw 带分区表偏移，加 `-o offset=` 或先 `mmls` 取起始扇区×512。
- `wsl --mount --vhd` 报 `0x80070057`：参数顺序错（`--vhd` 在 `--bare` 前已被弃用形态），或系统不是 Win11；改用离线解析。

### Step 4：在 ext4 里建时间线

**目的**：把 Windows 侧的唯一 mtime 展开成 Linux 侧的文件级时间线，定位暂存与执行。

**命令**：

```bash
# 按 mtime 排序取最近写入的文件（含隐藏目录）
fls -r -m / evidence/ext4.raw | sort -k5 | tail -n 50
# 重点目录：/tmp /var/tmp /root /home/* /etc/systemd/system /var/spool/cron
debugfs -R "ls -l /root" evidence/ext4.raw
```

```powershell
# 交叉：Windows 侧只看到这一个 mtime
Get-Item '.\evidence\ext4.vhdx' | Select-Object LastWriteTime, Length
```

**失败分支**：

- ext4 时间全为 0 或被抹：`debugfs` 的 `stat` 显示 `mtime: 0x00000000`，说明镜像被 `--import` 重建过（新 vhdx 只有 tar 解包时间），时间线只能退到 tar/文件内容。
- 时间整体差 8 小时：ext4 存 UTC，Windows 资源管理器按本地时区显示，比对前统一到 UTC。
- `fls` 输出太多噪音：加 `-p` 只列已分配项，或先 `ils` 看已删除 inode，**删除文件常是载荷残留的主战场**。
- 文件名乱码：Linux 文件名是字节串，`fls` 按当前 locale 解码；加 `-z` 或 `LANG=C.UTF-8`。

### Step 5：对账与结论

**目的**：把「存在 WSL 活动」升级为「某个时间点执行过某类载荷」，并写清证据缺失面。

**命令**：

```powershell
# 只读：四条线一次性导出
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 500 |
  Where-Object { $_.Message -match 'wsl\.exe' } |
  Select-Object TimeCreated, @{n='Cmd';e={ ($_.Message -split "`n" | Where-Object { $_ -match 'CommandLine' }) -join ';' }}
Get-NetAdapter | Where-Object Name -like '*WSL*' | Select-Object Name, Status, MacAddress
Get-Process vmmem, vmmemWSL, wslservice -ErrorAction SilentlyContinue | Select-Object Name, Id, StartTime
Test-Path "$env:USERPROFILE\.wslconfig"
```

**失败分支**：

- Sysmon 1 里没有 `wsl.exe`：Sysmon 未装或 `ProcessCreate` 被排除；退回安全 4688（需开命令行审计 `ProcessCreationIncludeCmdLine_Enabled`），仍无则只能靠 vhdx 时间。
- 有 `wsl.exe` 但 vhdx mtime 不变：执行的是 `--system` 发行版或命令只读（`cat`/`id`），载荷没落盘；扩大范围到 `%LOCALAPPDATA%\wsl` 下的所有 vhdx。
- 网络线全空：多半是 mirrored 模式，检查 `.wslconfig` 的 `networkingMode`，改查主机网卡与 `wslrelay` 端口。
- 结论与日志冲突：以 vhdx 的 SHA256 + ext4 内部时间戳为准，Windows 侧日志只证明「客户端来过」。

## 常见变体与绕过

### 变体 1：stdin 喂脚本，命令行不留文本

`Get-Content x.sh | wsl.exe bash -s` 或 `echo <b64> | wsl.exe -e base64 -d | bash`。命令行里只有 `bash -s`，payload 全在管道。检测差异：Sysmon 1 仍记 `wsl.exe`，但没有任何可读命令；只能靠 vhdx 里的落盘物或 stdin 来源进程（`Get-Content` 的父进程）反推。

### 变体 2：`wsl --system` 走系统发行版

较新 WSL 的 `--system` 进入微软自带的系统发行版，与用户发行版隔离，路径与注册项都不同。检测差异：用户发行版的 vhdx mtime 不变，容易漏；要枚举 `%LOCALAPPDATA%\wsl` 下所有 `ext4.vhdx`，并注意系统发行版默认没有普通用户家目录。

### 变体 3：`--import` 到任意路径或可移动介质

`wsl --import <name> D:\stage\ <rootfs.tar>` 让 vhdx 落在 U 盘、网络盘或 `%TEMP%`。检测差异：默认路径扫描全部落空，必须靠 `Lxss` 注册项的 `BasePath` 或全盘 `ext4.vhdx` 搜索；可移动介质还绕开卷影。

### 变体 4：把载荷塞进 Docker Desktop 的 vhdx

`docker-desktop` / `docker-desktop-data` 两个发行版各有 vhdx，镜像层落在 `docker-desktop-data`。检测差异：`wsl.exe -l -v` 里出现的是 docker 发行版名，正常开发机也常见，需要按 mtime 与镜像层内容区分。

### 变体 5：WSL1 的 NTFS rootfs（历史题）

WSL1 把 rootfs 放在 `%LOCALAPPDATA%\lxss\rootfs`，没有 vhdx、没有 vmmem，`lxcore.sys` 在 NT 里翻译系统调用。检测差异：文件名、路径、时间戳全在 NTFS 上，Sysmon 11 直接可见；但 `lxss` 目录默认隐藏且 ACL 特殊，需要管理员读取。

### 变体 6：`/etc/wsl.conf` 的 `[boot] command=`

发行版启动即以 root 执行一次命令，触发点既不是登录也不是计划任务。检测差异：Windows 侧只有一次 `wsl.exe` 启动，之后无新进程；持久化点在 vhdx 内的 `/etc/wsl.conf`，离线解析才能看到。

### 变体 7：mirrored 网络，NAT 痕迹消失

`[wsl2] networkingMode=mirrored`（WSL 2.0.0，2024，需 Win11 22H2+）让 Linux 直接共享主机网络栈。检测差异：`vEthernet (WSL)` 与 `172.x` 网段不再出现，`Get-NetTCPConnection` 里能看到 Linux 端口但归属进程是 `wslservice.exe`，容易被当成主机服务。

### 变体 8：UNC 写入，Windows 侧无复制审计

往 `\\wsl.localhost\<distro>\tmp\x` 写文件时，9P 服务代劳，Windows 侧没有 `CopyFile`、没有卷影、没有 USN。检测差异：只有 `explorer.exe`/`cmd.exe` 的 1 号事件与 `wslhost.exe` 的存活；文件内容只能进 vhdx 找。

### 变体 9：`--mount --vhd` 反向暴露

把 ext4 镜像挂成 Windows 盘符（`--bare` 后 `Get-Disk` 可见），等于给 Linux 文件系统开了一个 Windows 入口。检测差异：出现新磁盘与 `vhdx` 的挂载事件（`Microsoft-Windows-VHDMP`），盘符内容可被常规文件审计覆盖。

### 变体 10：压缩/迁移制造体积假象

`Optimize-VHD`、`diskpart compact vdisk`、`wsl --manage --move` 都会改 `Length` 而不改内容。检测差异：体积骤降但 SHA256 不变（move 会变，compact 不变），用哈希而非体积证明「未替换」。

## 工具与脚本模板

1. **`wsl.exe`**：`--list --verbose`、`--export`、`--import`、`--mount --vhd`、`--manage --move`；输出是 UTF-16LE，脚本里先设 `WSL_UTF8=1`。
2. **Sysinternals Sysmon**：事件 1（`wsl.exe` 命令行）、7（`wslservice.exe`/`vmmem` 映像加载）、11（vhdx 文件写入）、3/22（网络）。
3. **Sysinternals Process Explorer / System Informer**：看 `vmmem` 的私有内存、`wslhost.exe` 的套接字与句柄。
4. **`qemu-img`**：`info` 看虚拟容量与块大小，`convert -O raw` 转裸镜像；参数以 `qemu-img --help` 为准。
5. **Sleuth Kit**：`mmls`（分区）、`fls -r -m`（递归清单）、`icat`（按 inode 取内容）、`ils`（已删除 inode）。
6. **`debugfs`**（e2fsprogs）：`stat <inode>` 取三时间，`ls -l`、`dump`、`rdump` 在只读模式下列目录；对 raw 镜像操作，务必 `-w` 之外的模式。
7. **`libguestfs` / `guestfish`**：`guestfish --ro -a ext4.vhdx -i ls /` 直接读 VHDX（自动识别格式），比手工转换省两步。
8. **Arsenal Image Mounter / FTK Imager**：把 VHDX 只读挂成物理盘，配合常规取证工具；注意挂载会改 `$LogFile` 之外的卷标志。
9. **Volatility 3**：只有拿到 VM 内存转储（`vmmem` 的完整 dump 需要 Hyper-V 侧能力）才有意义，常规主机镜像里拿不到 Linux 进程。
10. **RegRipper / registry 解析**：`HKCU\...\Lxss` 的 `BasePath`、`Version`、`Flags` 是发行版清单的权威来源。
11. **`Get-VHD` / `Optimize-VHD`**：需 Hyper-V 模块；`Get-VHD` 读元数据只读，`Optimize-VHD` 会改文件，取证阶段禁用。
12. **只读核查脚本**（PowerShell，仅枚举，不挂载、不复制）：

```powershell
# 只读：汇总 WSL 的存在性证据，输出 JSON 供比对
$out = [ordered]@{}
$out.Services = Get-Service WSLService, LxssManager -ErrorAction SilentlyContinue |
    Select-Object Name, Status, StartType
$out.Distros = Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue |
    ForEach-Object {
        $p = Get-ItemProperty $_.PSPath
        [pscustomobject]@{ Name = $p.DistributionName; Version = $p.Version; BasePath = $p.BasePath }
    }
$out.Vhdx = foreach ($r in @("$env:LOCALAPPDATA\Packages", "$env:LOCALAPPDATA\wsl")) {
    Get-ChildItem $r -Recurse -Filter ext4.vhdx -ErrorAction SilentlyContinue |
        Select-Object FullName, Length, CreationTime, LastWriteTime
}
$out.Procs = Get-CimInstance Win32_Process -Filter "Name='wsl.exe' OR Name='wslservice.exe' OR Name='vmmemWSL'" |
    Select-Object Name, ProcessId, ParentProcessId, CommandLine
$out.Adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Name -like '*WSL*' |
    Select-Object Name, Status, MacAddress
$out.WslConfig = if (Test-Path "$env:USERPROFILE\.wslconfig") { Get-Content "$env:USERPROFILE\.wslconfig" }
$out | ConvertTo-Json -Depth 4
```

> 该脚本只读注册表、文件元数据与进程快照，不启动 WSL、不挂载 vhdx、不写盘；用于在取证第一步固定「环境存在性」，再决定是否做镜像级解析。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `Copy-Item` vhdx 报 `ERROR_SHARING_VIOLATION (32)` | VM 仍持有独占句柄 | `wsl --shutdown` 后 `Get-Process wsl*` 为空再复制 |
| `wsl -l -v` 输出乱码、解析失败 | 默认 UTF-16LE 输出 | 设 `$env:WSL_UTF8=1`，或按 UTF-16 解码 |
| `Get-VHD` 不存在 | 客户端系统未装 Hyper-V 模块 | 改用 `Get-Item.Length` + `qemu-img info` |
| `debugfs` 报 `Bad magic number in super-block` | raw 镜像带分区表偏移 | `mmls` 取起始扇区，`-o offset=$((start*512))` |
| ext4 时间戳全是 0 | vhdx 由 `--import` 重建，只有解包时间 | 看 inode 的 `ctime` 是否等于 vhdx 创建时间 |
| 时间线整体差 8 小时 | ext4 存 UTC，Windows 按本地时区显示 | 统一转 UTC 再比对，别用资源管理器时间 |
| `\\wsl.localhost` 打不开 | 发行版未运行或 9P 服务未起 | `wsl -d <distro> true` 先拉起，再看 `wslhost.exe` |
| vhdx 体积骤降但哈希不变 | `Optimize-VHD`/`compact` 只压实块 | 用 SHA256 与 ext4 内部时间，不用体积判断替换 |
| `Microsoft-Windows-Subsystem-Linux` 无事件 | 通道默认 Analytic 级、未启用 | `wevtutil gl` 看 `enabled`，`Get-WinEvent -ListLog` 看 `LogMode` |

## 进阶方向

- **`virtiofs` 与 9P 的取证差异**：新版 WSL 逐步引入 `virtiofs`，共享目录的实现变化会改变 UNC 访问在主机侧的可见痕迹，值得用 `wsl --debug-shell` 对照实验。
- **vhdx 块级差异**：对同一发行版前后两次快照做块哈希比对，定位「只改了一个文件」的块范围，绕开全量 `fls`。
- **`vmmem` 的内存获取边界**：验证在 Hyper-V 未开「保存 VM 状态」时能否从 `pagefile`/`hiberfil` 里恢复 Linux 页表，结论多半是否定的，但边界本身是考点。
- **eBPF 与 auditd 的补盲**：在 vhdx 里预置 `auditd` 规则，比较开启前后同一载荷的可观测面，量化「架构性盲区」到底缺多少。
- **WSL 与容器后端的交叉**：Docker Desktop、Podman Desktop 各自有 vhdx 布局，做一张「发行版名 → vhdx 路径 → 日志面」的映射表。

## 参考来源

1. [Microsoft Learn — Windows Subsystem for Linux 文档](https://learn.microsoft.com/en-us/windows/wsl/)（访问于 2026-12-14）
2. [Microsoft Learn — WSL 配置参考（.wslconfig 与 wsl.conf）](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)（访问于 2026-12-14）
3. [Microsoft Learn — 挂载磁盘与 VHD（wsl --mount）](https://learn.microsoft.com/en-us/windows/wsl/wsl2-mount-disk)（访问于 2026-12-14）
4. [microsoft/WSL — 版本发布说明](https://github.com/microsoft/WSL/releases)（访问于 2026-12-14）
5. [The Sleuth Kit — fls/mmls/icat 文档](https://www.sleuthkit.org/sleuthkit/)（访问于 2026-12-14）
6. [QEMU — qemu-img 参考手册](https://www.qemu.org/docs/master/tools/qemu-img.html)（访问于 2026-12-14）
7. [debugfs(8) — ext2/ext3/ext4 文件系统调试器](https://man7.org/linux/man-pages/man8/debugfs.8.html)（访问于 2026-12-14）
8. [Sysinternals — Sysmon 事件参考](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
9. [MITRE ATT&CK — T1059.004 Command and Scripting Interpreter: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)（访问于 2026-12-14）
