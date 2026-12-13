---
title: "CTF Reverse - 显示与设备指纹"
categories: ["reverse"]
topics:
  - "分辨率与显示器数量的取值路径"
  - "EnumDisplayDevices 与 GetSystemMetrics 的差异"
  - "DPI 虚拟化对像素值的改写"
  - "远程桌面会话与无交互沙箱的判别"
signals:
  - "SM_CXSCREEN/SM_CYSCREEN 固定在 1024x768 或 800x600"
  - "SM_CMONITORS 恒为 1 且虚拟屏尺寸等于主屏"
  - "GetLastInputInfo 的输入时间戳长期不变"
  - "EnumDisplayDevices 返回 RDPUDD 或带 REMOTE 标志"
  - "GetDeviceCaps(LOGPIXELSX) 恒为 96 无缩放"
  - "GraphicsDrivers\\Configuration 里只有单条配置"
load_when: "样本在启动阶段读取屏幕参数、显示器数量、DPI 或输入空闲时间，或需要在沙箱里解释一条显示面判据为何成立时加载本文"
---

# CTF Reverse - 显示与设备指纹
> **适用版本**：Windows 10 22H2（19045）/ Windows 11 23H2（22631）、24H2（26100）；user32 的显示相关导出与 `DISPLAY_DEVICEW` 布局在这些构建上未变，变化集中在默认缩放与 RDP 多显示器行为
> **最后更新**：2026-12-14
> **覆盖**：显示面四组判据（分辨率、显示器数量、DPI、输入活跃度）的取值 API、返回值差异、无交互沙箱典型值与伪装代价；不覆盖 GPU 型号与 EDID 深度伪造
> **参考**：Microsoft Win32 user32 显示接口文档、GetLastInputInfo 与 QueryDisplayConfig 参考、MITRE ATT&CK T1497.001
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 的分工是「全维度清单与组合加权 vs 显示这一面的 API 细节与误判分析」——该文回答「哪些证据一起用」、本文回答「每个像素值从哪个接口来、为什么两个接口会打架」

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

显示面判据的特点是「值本身不敏感，分布才敏感」。下面十条按「静态能看到什么 → 运行期取到什么 → 取到的值是否自洽」排列。

1. **字符串里出现 `GetSystemMetrics`、`SM_CXSCREEN`、`SM_CMONITORS`**
   这三个符号连用几乎只出现在环境探测里；`SM_CMONITORS` 的常量值是 80，编译后看不到名字，要靠导入表定位。
   下一步：`dumpbin /imports` 找 `user32.dll`，再看调用点附近的常量（`0x0`、`0x1`、`0x50`、`0x1000`）。

2. **导入 `EnumDisplayDevicesW` 或 `EnumDisplayMonitors`**
   正常 UI 程序也导入这两个，但只调一次就拿结果的很少见；结合 `DISPLAY_DEVIE` 结构初始化里的 `cb = sizeof(DISPLAY_DEVICEW)` 可确认。
   下一步：`rabin2 -i` 看导入，配合交叉引用判断是否在 `main` 早期调用。

3. **导入 `GetLastInputInfo`**
   这是「人有没有在操作」的直接探针，正常桌面程序几乎不用；配套常量是 `LASTINPUTINFO` 结构与 `GetTickCount`。
   下一步：看调用点前后是否计算 `GetTickCount() - lii.dwTime`，差值大于 60 秒通常是判定阈值。

4. **注册表 `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration` 被读取**
   这个键按「显示器配置哈希」分组，每条下有 `PrimSurfSize.cx/cy`，是分辨率的第二数据源；读它说明样本在做交叉验证。
   下一步：Procmon 过滤 `RegQueryValue` 且路径含 `GraphicsDrivers`。

5. **`SM_CXSCREEN/SM_CYSCREEN` 返回 1024x768 或 800x600**
   这两个值在 2026 年的物理机上几乎不存在，是 Headless 虚拟显示驱动与最小化 RDP 会话的默认值。
   下一步：`GetSystemMetrics` 取值后立刻与 `EnumDisplaySettingsW` 的 `dmPelsWidth/dmPelsHeight` 对照。

6. **`SM_CMONITORS` 为 1 且 `SM_CXVIRTUALSCREEN` 等于 `SM_CXSCREEN`**
   说明只挂了一个显示器且没有扩展桌面布局；多显示器机器上虚拟屏尺寸必然大于主屏。
   下一步：`EnumDisplayMonitors` 数回调次数，与 `SM_CMONITORS` 比对。

7. **`EnumDisplayDevices` 的 `DeviceString` 含 `RDPUDD`，或 `StateFlags` 带 `DISPLAY_DEVICE_REMOTE`（0x04000000）**
   这是远程桌面会话的显示驱动痕迹，与本地虚拟机的虚拟 GPU 名称完全不同。
   下一步：同时查 `SM_REMOTESESSION`，两者一致才下结论。

8. **`GetLastInputInfo` 的 `dwTime` 与 `GetTickCount` 差值极大**
   无交互沙箱里没有鼠标键盘事件，只有启动初期的零星输入；差值上百秒是常态，而真实用户桌面上很少超过一分钟。
   下一步：连续采样两次，看 `dwTime` 是否变化。

9. **`GetDeviceCaps(hdc, LOGPIXELSX)` 返回 96，但窗口实际 DPI 不是 96**
   进程未声明 DPI 感知时会拿到虚拟化后的值；沙箱常用 100% 缩放，真实终端常见 125%/150%。
   下一步：对照 `GetDpiForSystem` 与 `GetDpiForWindow`，三者不一致即 DPI 虚拟化生效。

10. **`Sysmon` 事件 1 里样本进程没有伴随任何交互式父进程（`explorer.exe`）**
    显示面判据的旁证：无交互会话里样本由服务或计划任务拉起，父进程链上没有资源管理器。
    下一步：看 4688 或 Sysmon 1 的 `ParentImage` 与 `SessionId`。

## 核心知识点

### 分辨率的三条取值路径

- `GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN)`：返回主显示器在**调用进程 DPI 上下文**中的尺寸，未声明 DPI 感知时会被缩放改写，是三条路径里最容易被挂钩的一条。
- `EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &DEVMODEW)`：返回显示模式的原始像素与刷新率（`dmPelsWidth/dmPelsHeight/dmBitsPerPel/dmDisplayFrequency`），是「真实模式」的口径。
- `QueryDisplayConfig`（`QDC_ONLY_ACTIVE_PATHS`）：返回活动路径与源/目标模式，需要先 `GetDisplayConfigBufferSizes` 拿缓冲区大小，实现最啰嗦但最接近内核视图。
- 三者不一致就是结论：`GetSystemMetrics` 与后两者不同，说明要么进程 DPI 上下文不同，要么有人挂了 user32 的导出。
- `SM_CXVIRTUALSCREEN/SM_CYVIRTUALSCREEN` 是虚拟屏（所有显示器并集）尺寸，单显示器时与主屏一致。

### 显示器数量与虚拟屏

- `SM_CMONITORS` 统计的是「挂在桌面上的显示器」，不是适配器数量；RDP 客户端默认只映射一个，除非显式启用多显示器。
- `EnumDisplayMonitors(NULL, NULL, ...)` 是权威枚举，配合 `GetMonitorInfoW` 拿 `rcMonitor/rcWork` 与 `MONITORINFOF_PRIMARY`。
- `EnumDisplayDevicesW(NULL, i, ...)` 枚举的是**适配器**（显示设备），不是显示器；要看物理显示器得用适配器名再枚举一次，或走 `SetupAPI`/DDC。
- 适配器与显示器的关系在虚拟机里经常退化为一对一，这本身就是特征：物理机上多适配器（核显 + 独显）很常见。
- `DISPLAY_DEVICE.StateFlags` 的 `DISPLAY_DEVICE_ATTACHED_TO_DESKTOP`（0x1）与 `DISPLAY_DEVICE_PRIMARY_DEVICE`（0x4）同时为真，才是主显示路径。

### DPI 虚拟化与缩放

- 默认 DPI 是 96；`GetDeviceCaps(LOGPIXELSX/LOGPIXELSY)` 是老的取值口径，新代码用 `GetDpiForSystem`/`GetDpiForWindow`。
- 未声明 DPI 感知的进程会拿到虚拟化值：150% 缩放下，1920x1080 的屏幕对进程表现为 1280x720，`SM_CXSCREEN` 也跟着变。
- 因此「用 `GetSystemMetrics` 算出的分辨率」不能单独当判据，必须先确定自己进程的 DPI 感知级别（`GetProcessDpiAwareness`）。
- 沙箱与 CI 镜像普遍是 100% 缩放；真实终端上 125%/150% 很常见。这是「比例特征」而不是「绝对值特征」，统计上比分辨率更稳。
- 伪造 DPI 的成本高于伪造分辨率：它需要同时骗过 `GetSystemMetrics`、`GetDeviceCaps` 与窗口的非客户区计算，改动面大。

### 无交互沙箱的典型值与判定强度

- 分辨率：`1024x768` 与 `800x600` 是 headless 虚拟显示驱动的默认模式；`1280x1024` 出现在部分 RDP 自动化配置里。
- 显示器数量：`SM_CMONITORS = 1`，虚拟屏尺寸等于主屏；`EnumDisplayMonitors` 只回调一次。
- 刷新率：虚拟显示常报 60 Hz，也有报 1 Hz 或 0 的实现，`DEVMODEW.dmDisplayFrequency` 为 0/1 都是信号。
- 输入活跃度：`GetLastInputInfo` 的 `dwTime` 长期不变，两次采样差值为 0；真实桌面上鼠标移动会持续刷新它。
- 声音与摄像头：`waveOutGetNumDevs()` 为 0、`MFEnumDeviceSources` 返回空，是完全无外设的镜像特征；但带虚拟声卡的宿主（VMware/VirtualBox）会破坏这一条，只能降级为加权。
- 强度排序：输入活跃度 > 分辨率分布 > 显示器数量 > DPI 恒 96 > 外设空集。前两条组合起来误判率最低。
- 会话维度：样本常由服务或计划任务拉起，落在会话 0 或独立会话里，`GetSystemMetrics` 的返回值随窗口站变化；记录「值 + 会话号 + 窗口站」三元组才有意义。

### 远程桌面会话判别

- `GetSystemMetrics(SM_REMOTESESSION)`（0x1000）是官方口径，返回非零即 RDP 会话。
- `DISPLAY_DEVICEW.StateFlags` 的 `DISPLAY_DEVICE_REMOTE`（0x04000000）给出同一结论的显示侧证据；两者不一致说明有钩子或伪造。
- `ProcessIdToSessionId` + `WTSQuerySessionInformation(WTSWinStationName)` 能拿到会话名，`console` 与 `RDP-Tcp#N` 区分本地与控制台。
- 服务/会话 0 上下文里 `GetSystemMetrics` 可能返回 0 或默认值，这类「异常值」本身就是「进程不在交互式桌面」的证据，但不要把它当成沙箱专属特征。
- 检测方常用「`SM_REMOTESESSION` 为真 + 分辨率恰好 1024x768」这对组合来标记自动化评测环境，因此只伪造其中一条是无效的。

### 时效性：当前版本窗口与失效分层

- 当前窗口：Win10 22H2 与 Win11 22H2–24H2 上，`GetSystemMetrics` 的索引值、`DISPLAY_DEVICEW` 布局、`GetLastInputInfo` 语义均未变，本文的常量可直接用。
- 已变化的部分：Windows 11 的默认缩放与「每显示器 DPI」更普遍，旧代码假设「`SM_CXSCREEN` 就是物理像素」在 23H2 之后更容易出错；RDP 多显示器默认行为也随客户端版本变化。
- 已失效的判据：「双显示器 + 1920x1080」曾可作为物理机证据，现在评测机与 CI 也能配出来；反过来「1024x768」在 2026 年仍是强信号，因为物理机几乎不再使用。
- 检测侧在升级：EDR 与反作弊开始用 `QueryDisplayConfig` 与 EDID 交叉验证 `GetSystemMetrics`，挂钩这一条 API 的性价比在下降。
- 一句话：显示面适合做**降噪与加权**，不适合做单点判定；它的价值在于「和硬件面冲突时暴露钩子」，而不在于「值本身有多特殊」。

## 攻击链与解题流程

### Step 1 确定自己的显示口径

**目的**：先搞清楚「我看到的像素」属于哪条路径，否则后面所有比较都无意义。
**命令**：

```powershell
Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name LogPixels -ErrorAction SilentlyContinue
Get-CimInstance Win32_VideoController | Select CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate
```

**失败分支**：`LogPixels` 不存在 → 说明用的是系统默认 96，不会影响判断；WMI 与 GDI 值不同 → 先记录两条口径，说明这台机器上二者本来就不一致。

### Step 2 同时采集 GDI 与显示配置两条口径

**目的**：拿到可比对的三组值（`GetSystemMetrics` / `DEVMODEW` / `QueryDisplayConfig`），用于识别钩子。
**命令**：跑工具节的 `display_probe.ps1`，它会打印三组值与显示器数量、输入空闲秒数。
**失败分支**：`QueryDisplayConfig` 返回 `ERROR_INSUFFICIENT_BUFFER` → 必须先调用 `GetDisplayConfigBufferSizes` 两次，属正常流程而非失败；`EnumDisplayDevices` 只返回一个设备 → 记录后继续，这不影响判据。

### Step 3 采样输入活跃度

**目的**：判断「有没有人在操作」这条最强信号。
**命令**：间隔 5 秒连续两次 `GetLastInputInfo`，比较 `dwTime`；同时记录 `GetTickCount` 以便处理 32 位回绕（约 49.7 天一次）。
**失败分支**：两次 `dwTime` 相同但用户确实在动 → 检查是否有程序在 `SendInput` 伪造输入；`dwTime` 比当前 tick 还大 → 发生了回绕，需要按无符号减法处理。

### Step 4 与硬件面、用户画像合并

**目的**：把显示面结论降级为加权项，避免被单一特征带偏。
**命令**：把 Step 2/3 的结果与 `Win32_ComputerSystem` 的厂商/内存、用户目录文件数一起写进一张表，逐条标强/中/弱。
**失败分支**：硬件面完全正常但显示面异常 → 以显示面为「疑似挂钩」结论，而不是「疑似沙箱」；两者都正常但用户画像为空 → 判定为新建账户，不要判成沙箱。

### Step 5 验证判据的抗钩能力

**目的**：确认目标环境里这条判据还能不能成立。
**命令**：在目标上对比 `GetSystemMetrics` 与 `QueryDisplayConfig` 的返回值；若前者被改而后者未变，说明存在 user32 钩子。
**失败分支**：两者都返回 1024x768 → 这是真实的无交互环境，判据成立但只能说明环境，不能单独证明是沙箱；两者都异常且互不相同 → 环境被动过手脚，放弃显示面判据，改用输入活跃度与用户画像。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价与检测面 |
| `GetSystemMetrics` 单点取值 | 只需要一个数 | 一条 API、零依赖 | 最容易被挂钩，也最容易被 DPI 虚拟化改写 |
| `EnumDisplaySettingsW` 取模式 | 需要「未被缩放」的真值 | 读 `DEVMODEW` 的像素与刷新率 | 虚拟显示驱动可能返回 0/1 Hz，需额外解释 |
| `EnumDisplayMonitors` 数回调 | 需要显示器数量权威值 | 每个显示器回调一次，带 `rcMonitor` | 与 `SM_CMONITORS` 不一致时无法自证谁对 |
| `QueryDisplayConfig` 读活动路径 | 需要内核视图、抗钩 | 两段式缓冲区分配，代码最重 | 实现复杂，且旧系统上有兼容差异 |
| DPI 感知级别自检 | 需要解释「为什么像素被改写」 | 先查 `GetProcessDpiAwareness` 再取值 | 只解释值，不产生判据 |
| `GetLastInputInfo` 两次采样 | 判断有无人工交互 | 比较 `dwTime`，处理回绕 | 可被 `SendInput` 伪造输入刷新 |
| `SM_REMOTESESSION` + `DISPLAY_DEVICE_REMOTE` 双查 | 判定远程桌面会话 | 两条独立证据互校 | 伪造需同时改 user32 与显示驱动信息 |
| `WTSQuerySessionInformation` | 需要会话名与连接状态 | 会话级 API，不依赖显示 | 需要 `wtsapi32`，服务上下文可能受限 |
| 注册表 `GraphicsDrivers\Configuration` 交叉 | 需要显示配置的历史记录 | 按配置哈希分组，含 `PrimSurfSize` | 键名与结构随显卡驱动版本变动 |
| 摄像头/音频设备枚举 | 判断外设齐全度 | `MFEnumDeviceSources` 与 `waveOutGetNumDevs` | 虚拟声卡会破坏该判据，只能加权 |

## 工具与脚本模板

1. **display_probe.ps1（本文脚本）** —— 一次打印三组分辨率口径、显示器数量、DPI 与输入空闲秒数，可直接做基线采集。
2. **Process Monitor** —— 过滤 `RegQueryValue` 路径 `GraphicsDrivers`，确认样本是否读了第二数据源。
3. **API Monitor** —— 直接观察 `GetSystemMetrics`/`EnumDisplayDevicesW` 的入参与返回值，验证是否被挂钩。
4. **WinSpy / Spy++** —— 看窗口实际尺寸与 DPI，与 API 返回值对照。
5. **dxdiag** —— 图形适配器与显示的官方汇总，快速确认虚拟 GPU 名称。
6. **Autoruns** —— 排查是否有显示相关注入（AppInit、代理 DLL）影响了取值。
7. **Sysinternals VMMap** —— 观察 hooked 模块是否被映射进进程。
8. **RDP 客户端（mstsc）** —— 用 `/multimon` 开关复现「一个会话两个显示器」的边界情况。
9. **Windows 性能记录器（wpr）** —— 采集显示状态变化事件，辅助判断分辨率是否被动态改过。
10. **QRes / 分辨率切换小工具** —— 在测试机上改分辨率，验证判据在不同值下的稳定性。
11. **EDID 读取工具（如 MonitorInfoView）** —— 确认物理显示器信息，判断显示设备是否为虚拟。

下面的脚本只读：打印三组分辨率口径、显示器数量、DPI 与输入空闲时间，不修改任何系统设置。

```powershell
# display_probe.ps1 —— 采集显示面指纹（只读，不修改系统设置）
Add-Type -Namespace Probe -Name Display -MemberDefinition @'
[DllImport("user32.dll")] public static extern int GetSystemMetrics(int nIndex);
[DllImport("user32.dll", CharSet=CharSet.Unicode)]
public static extern bool EnumDisplaySettingsW(string dev, int mode, ref DEVMODE dm);
[DllImport("user32.dll", CharSet=CharSet.Unicode)]
public static extern bool EnumDisplayDevicesW(string dev, uint i, ref DISPLAY_DEVICE dd, uint flags);
[DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref LASTINPUTINFO li);
[StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
public struct DISPLAY_DEVICE { public int cb; public string DeviceName; public string DeviceString;
  public int StateFlags; public string DeviceID; public string DeviceKey; }
[StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
public struct DEVMODE { [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string dmDeviceName;
  public short a,b; public int c; public short d,e; public int f; public short g,h,i,j;
  public int dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
  public int m,n,o,p,q,r; public short s; public short t; public int u,v,w,x,y,z; }
[StructLayout(LayoutKind.Sequential)] public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
'@

$SM_CXSCREEN = 0; $SM_CYSCREEN = 1; $SM_CMONITORS = 80
$SM_CXVIRTUALSCREEN = 78; $SM_CYVIRTUALSCREEN = 79; $SM_REMOTESESSION = 0x1000

$w = [Probe.Display]::GetSystemMetrics($SM_CXSCREEN)
$h = [Probe.Display]::GetSystemMetrics($SM_CYSCREEN)
$n = [Probe.Display]::GetSystemMetrics($SM_CMONITORS)
$vw = [Probe.Display]::GetSystemMetrics($SM_CXVIRTUALSCREEN)
$vh = [Probe.Display]::GetSystemMetrics($SM_CYVIRTUALSCREEN)
$rdp = [Probe.Display]::GetSystemMetrics($SM_REMOTESESSION)

# 第二口径：DEVMODEW 的当前模式，不受进程 DPI 虚拟化影响
$dm = New-Object Probe.Display+DEVMODE
$dm.c = [Runtime.InteropServices.Marshal]::SizeOf($dm)
$modeOk = [Probe.Display]::EnumDisplaySettingsW($null, -1, [ref]$dm)   # -1 = ENUM_CURRENT_SETTINGS

# 适配器枚举：RDP 会话会带 DISPLAY_DEVICE_REMOTE(0x04000000)
$devs = @(); $i = 0
while ($true) {
    $dd = New-Object Probe.Display+DISPLAY_DEVICE
    $dd.cb = [Runtime.InteropServices.Marshal]::SizeOf($dd)
    if (-not [Probe.Display]::EnumDisplayDevicesW($null, $i, [ref]$dd, 0)) { break }
    $devs += [pscustomobject]@{ Name = $dd.DeviceName; Str = $dd.DeviceString
        Remote = [bool]($dd.StateFlags -band 0x04000000) }
    $i++
}

# 输入活跃度：无交互环境里 dwTime 长期不变
$lii = New-Object Probe.Display+LASTINPUTINFO
$lii.cbSize = [Runtime.InteropServices.Marshal]::SizeOf($lii)
[void][Probe.Display]::GetLastInputInfo([ref]$lii)
$idle = ([uint32]([Environment]::TickCount) - $lii.dwTime) -as [uint32] / 1000

[pscustomobject]@{
    Mode      = if ($modeOk) { "$($dm.dmPelsWidth)x$($dm.dmPelsHeight)@$($dm.dmDisplayFrequency)Hz" } else { 'enum-failed' }
    Metrics   = "${w}x${h}"
    Monitors  = $n
    Virtual   = "${vw}x${vh}"
    RdpFlag   = [bool]$rdp
    Adapters  = ($devs.Name -join ',')
    RemoteDev = ($devs | Where-Object Remote).Count
    IdleSec   = [math]::Round($idle, 1)
} | Format-List
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| 同一台机器两段代码取到不同分辨率 | 进程 DPI 感知级别不同，`GetSystemMetrics` 被虚拟化 | `GetProcessDpiAwareness` 确认级别，再用 `EnumDisplaySettingsW` 对照 |
| `SM_CMONITORS` 与 `EnumDisplayMonitors` 计数不一致 | 前者只数挂在桌面上的显示器，后者受镜像/克隆模式影响 | 两种枚举各打一遍，同时看 `DISPLAY_DEVICE_ATTACHED_TO_DESKTOP` |
| `EnumDisplayDevices` 只返回一个设备但物理机双屏 | 该 API 枚举适配器而非显示器 | 用适配器名再枚举一次，或改走 `SetupAPI` |
| `dmDisplayFrequency` 为 0 或 1 | 虚拟显示驱动不实现刷新率 | 记录为特征，不要当错误；与真实机器的 60/144 对照 |
| `GetLastInputInfo` 的 `dwTime` 大于当前 tick | 32 位 tick 约 49.7 天回绕 | 用 `[uint32]` 无符号减法，不要用有符号比较 |
| 判定「无交互」但实际有人操作 | 某个程序用 `SendInput` 伪造输入刷新了时间戳 | 同时看鼠标位置变化与窗口焦点事件 |
| `SM_REMOTESESSION` 为真但分辨率是 1920x1080 | RDP 客户端可协商高分辨率，会话标志与分辨率无关 | 两条判据分开用，不要互相当替代 |
| 服务上下文里 `GetSystemMetrics` 返回 0 | 非交互式窗口站没有屏幕 | 先判断进程所在会话与窗口站，再解释返回值 |
| 挂钩 `GetSystemMetrics` 后仍被识破 | 检测方用了 `QueryDisplayConfig` 或 EDID 交叉 | 在目标机上对跑三条路径，任一不一致都会暴露 |
| `EnumDisplaySettingsW` 以 `ENUM_CURRENT_SETTINGS` 调用返回失败 | 该适配器没有当前模式（无头显示或待机） | 退回 `ENUM_REGISTRY_SETTINGS`（-2）取注册表中的模式 |
| `DEVMODE` 结构没初始化 `dmSize` | 函数需要 `dmSize` 判断缓冲区版本，未设置时直接返回 false | 调用前赋 `dmSize = Marshal.SizeOf($dm)` |
| 虚拟屏尺寸等于主屏就断言单显示器 | 镜像/克隆模式下多显示器也可能给出相同尺寸 | 用 `EnumDisplayMonitors` 的回调次数复核 |
| 服务会话里所有显示值都是 0 | 非交互窗口站没有屏幕对象 | 先取 `ProcessIdToSessionId` 与会话名，再解释返回值 |

## 进阶方向

- `QueryDisplayConfig` 与 `EnumDisplaySettingsW` 在不同虚拟显示驱动上的返回值差异，能否作为「虚拟机 vs RDP」的细分判据（未验证）。
- EDID 的厂商 ID 与序列号在模板镜像里是否被保留，可作为比分辨率更硬的显示面证据（未验证）。
- DPI 虚拟化的实现细节（`SetProcessDpiAwarenessContext` 之后 `SM_CXSCREEN` 的重算时机）对「启动早期取值」的样本有何影响（未验证）。
- 输入活跃度与 `GetTickCount` 回绕的组合能否被用来识别「加速时间」型沙箱（未验证）。
- `dmDisplayFrequency` 为 0/1 Hz 与 `dmDisplayFlags` 的组合能否区分「无头虚拟显示」与「镜像驱动」（未验证）。
- 未创建窗口时 `GetDpiForWindow` 的失败分支，是否被样本用作「仍在启动早期」的旁证（未验证）。
- `QueryDisplayConfig` 返回的路径数量与 `SM_CMONITORS` 在 RDP 多显示器场景下的偏差规律（未验证）。

## 参考来源

- [GetSystemMetrics — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getsystemmetrics) （访问于 2026-12-14）
- [EnumDisplayDevicesW — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-enumdisplaydevicesw) （访问于 2026-12-14）
- [DISPLAY_DEVICEW — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-display_devicew) （访问于 2026-12-14）
- [GetMonitorInfoW — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmonitorinfow) （访问于 2026-12-14）
- [GetLastInputInfo — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getlastinputinfo) （访问于 2026-12-14）
- [QueryDisplayConfig — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-querydisplayconfig) （访问于 2026-12-14）
- [GetDeviceCaps — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-getdevicecaps) （访问于 2026-12-14）
- [Virtualization/Sandbox Evasion: System Checks, T1497.001 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1497/001/) （访问于 2026-12-14）
