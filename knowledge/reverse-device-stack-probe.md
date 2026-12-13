---
title: "CTF Reverse - 音频与摄像头设备栈探测"
categories: ["reverse"]
topics:
  - "MMDevice API 音频端点枚举"
  - "DirectShow 与 Media Foundation 摄像头枚举"
  - "设备栈的注册表与 PnP 侧写"
  - "虚拟机与沙箱的设备栈缺口判据"
  - "设备枚举的导入表与 ETW 检测面"
signals:
  - "导入表出现 ole32!CoCreateInstance，且二进制内含 CLSID_MMDeviceEnumerator 的 GUID"
  - "非多媒体进程在启动早期加载 mfplat.dll / mfreadwrite.dll / mf.dll"
  - "二进制内含 CLSID_VideoInputDeviceCategory 或 CLSID_SystemDeviceEnum 常量"
  - "启动数秒内查询 Win32_SoundDevice / Win32_PnPEntity，之后没有其它业务行为"
  - "EnumAudioEndpoints 返回 0x80070490（ERROR_NOT_FOUND）后立刻以固定退出码结束"
  - "同一函数内组合 EnumAudioEndpoints、GetSystemMetrics(SM_CMONITORS) 与 GetTickCount64"
  - "样本功能与多媒体无关，却导入 strmiids 相关 IID 常量或 mfapi!MFCreateAttributes"
load_when: "样本启动早期枚举音频端点或摄像头、在缺少设备的机器上静默退出，或需要判断设备栈缺失究竟是无交互沙箱特征还是真实主机配置时加载本文。"
---

# CTF Reverse - 音频与摄像头设备栈探测

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) 与 24H2 (26100) / Windows Server 2019·2022（Desktop Experience）；MMDevice 自 Vista 起稳定，Media Foundation 依赖桌面体验组件
> **最后更新**：2026-12-14
> **覆盖**：音频端点与摄像头设备栈的枚举原语、返回码语义、沙箱缺口判据与检测面；不覆盖驱动层伪造音频端点、内核过滤驱动，也不覆盖显示器指纹（另文）
> **参考**：Microsoft Learn MMDevice API、DirectShow System Device Enumerator、Media Foundation SDK、MITRE ATT&CK T1497
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 分工——该文讲注册表/系统信息类通用指纹与整体判据框架，本文只讲音频与摄像头设备栈这一条线，以及它作为门控点时为何容易误判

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

1. **看到**：导入表里有 `ole32!CoCreateInstance`，字符串区能扫到 `{BCDE0395-E52F-467C-8E3D-C4579291692E}`（`CLSID_MMDeviceEnumerator`）。
   **意味着**：走 MMDevice API 枚举音频端点，是无交互沙箱最常用的"有没有声卡"门控。
   **下一步**：`dumpbin /imports sample.exe | findstr /i "ole32 mmdeviceapi mfplat"`；若没有 `mmdeviceapi` 导入而仍有该 GUID，说明是按 vtable 槽位直接调用，需在 `CoCreateInstance` 返回后跟 vtable。

2. **看到**：非多媒体进程在入口附近加载 `mfplat.dll`、`mfreadwrite.dll`、`mf.dll`。
   **意味着**：执行了 `MFStartup`，下一步通常是 `MFEnumDeviceSources` 枚举摄像头或 `MFCreateDeviceSource` 取流。
   **下一步**：Sysmon EID 7 看加载顺序与调用栈；导入表确认 `mfplat!MFStartup`、`mf!MFCreateAttributes` 是否静态导入。

3. **看到**：二进制内含 `CLSID_VideoInputDeviceCategory`（`{860BB310-5D01-11D0-BD3B-00A0C911CE86}`）或 `CLSID_SystemDeviceEnum`。
   **意味着**：DirectShow 的 `ICreateDevEnum::CreateClassEnumerator` 路径，比 Media Foundation 更老但更轻。
   **下一步**：在 `ole32!CoCreateInstance` 下断，比对第二个参数 IID 是否 `IID_ICreateDevEnum`，再看 `IEnumMoniker::Next` 的返回是否 `S_FALSE`（无设备）。

4. **看到**：启动 3 秒内查询 `Win32_SoundDevice` 或 `Win32_PnPEntity`，但进程没有任何多媒体行为。
   **意味着**：WMI 侧写，多为 2018–2021 年的旧样本写法，用来避开 COM。
   **下一步**：`Microsoft-Windows-WMI-Activity` 事件或 Process Monitor 过滤 `wmiprvse.exe`；注意 24H2 上 `wmic` 已被移除，样本可能改用 PowerShell CIM，从"是否启动 powershell 子进程"也能反推年代。

5. **看到**：`EnumAudioEndpoints` / `GetDefaultAudioEndpoint` 返回 `0x80070490`（`ERROR_NOT_FOUND`）后立刻固定退出码结束。
   **意味着**：门控点就在这两次调用之间，返回码本身就是判据。
   **下一步**：不改二进制，先用 x64dbg 把返回的 `HRESULT` 与 `*ppDevices` 置成"正常值"，观察后续分支是否继续（见攻击链 Step 4）。

6. **看到**：同一函数内同时出现 `EnumAudioEndpoints`、`GetSystemMetrics(SM_CMONITORS)`、`GetTickCount64` 或 `GlobalMemoryStatusEx`。
   **意味着**：组合判据，单点伪造过不了，必须找出各项的阈值与先后顺序。
   **下一步**：对每一项做单变量伪造，用"是否发生第二次设备查询"确认哪一项才是否决点。

7. **看到**：直接读 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render` 或 `...\Capture` 的 GUID 子键数量。
   **意味着**：绕开 COM 的注册表侧写，静态上更隐蔽，但只反映"注册过"而非"当前可用"。
   **下一步**：与 `Get-PnpDevice -Class AudioEndpoint` 的 `Status` 对照，注册表非空而 PnP 全 `Unknown/Error` 是典型沙箱形态。

8. **看到**：`SetupDiGetClassDevs` 搭配音频/摄像头接口类 GUID。
   **意味着**：走 PnP 设备接口层，能看到 MMDevice 默认过滤掉的禁用设备（`DEVICE_STATE_DISABLED`），判据更细。
   **下一步**：用 `pnputil /enum-devices /class AudioEndpoint` 与 `Get-PnpDevice` 交叉，确认样本查的是 present 还是 active。

9. **看到**：同一二进制在 RDP 会话下行为不同，或只在 `SM_REMOTESESSION=1` 时退出。
   **意味着**：判据与交互式会话绑定；音频端点按会话隔离，远程会话里默认端点可能不存在。
   **下一步**：`query session` 对照会话号，再在控制台会话里复跑一次，区分"设备缺失"与"会话类型"。

## 核心知识点

### MMDevice API：三层对象模型与端点状态

音频枚举的对象链是 `IMMDeviceEnumerator` → `IMMDeviceCollection` → `IMMDevice`，三层各自有独立的空结果语义，这是误判的主要来源。

```c
IMMDeviceEnumerator *pEnum = NULL;
CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER,
                 &IID_IMMDeviceEnumerator, (void **)&pEnum);
pEnum->lpVtbl->EnumAudioEndpoints(pEnum, eRender, DEVICE_STATE_ACTIVE, &pCol);
pCol->lpVtbl->GetCount(pCol, &n);          /* 沙箱模板常见 n == 0 且返回 S_OK */
pEnum->lpVtbl->GetDefaultAudioEndpoint(pEnum, eRender, eConsole, &pDev);
```

要点：

- `DEVICE_STATE_ACTIVE=0x1`、`DISABLED=0x2`、`NOTPRESENT=0x4`、`UNPLUGGED=0x8`、`ALL=0xF`。只用 `ACTIVE` 时"被禁用的真实声卡"与"沙箱无声卡"不可区分。
- vtable 槽位（`IUnknown` 占 0–2）：`IMMDeviceEnumerator` 3=`EnumAudioEndpoints`、4=`GetDefaultAudioEndpoint`、5=`GetDevice`；`IMMDeviceCollection` 3=`GetCount`、4=`Item`；`IMMDevice` 3=`Activate`、4=`OpenPropertyStore`、5=`GetId`、6=`GetState`。无导入表的样本按这些槽位直接调用，断点要下在 vtable 上而不是 `mmdeviceapi!` 导出上。
- `EnumAudioEndpoints` 返回 `S_OK` 但 `GetCount==0`，与返回 `E_NOTFOUND` 是两种不同写法；前者常用于"静默降级"，后者直接退出。判断门控点前先确认是哪一种。
- 端点数量为 0 时，`GetDefaultAudioEndpoint` 返回 `0x80070490`；这个码在真机"所有播放设备被禁用"时同样出现，不能单独当沙箱证据。

### DirectShow 与 Media Foundation：摄像头枚举的两条栈

**DirectShow 路线**：`CoCreateInstance(CLSID_SystemDeviceEnum)` 取 `ICreateDevEnum`，`CreateClassEnumerator(CLSID_VideoInputDeviceCategory, ...)` 枚举 moniker，`IMoniker::GetDisplayName` 得到形如 `@device:pnp:\\?\usb#vid_xxxx&pid_xxxx#...` 的设备路径。`IEnumMoniker::Next` 返回 `S_FALSE` 即"该类无设备"，不产生错误码，容易被写成"没崩就是有摄像头"。

**Media Foundation 路线**：`MFStartup(MF_VERSION)` → `MFCreateAttributes` → 设 `MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID` → `MFEnumDeviceSources(pAttributes, &ppActivate, &count)`。返回 `S_OK` 且 `count` 为 0 表示无采集设备；返回失败多半是 `mfplat.dll` 缺失或 `MFStartup` 未调用。

差异点：

| 维度 | DirectShow | Media Foundation |
| --- | --- | --- |
| 组件依赖 | `quartz.dll`/`devenum.dll` | `mfplat.dll`、`mf.dll`、`mfreadwrite.dll` |
| 空结果语义 | `S_FALSE`（枚举空） | `S_OK` + `count==0` |
| 设备路径 | moniker display name | `MF_DEVSOURCE_ATTRIBUTE_SYMBOLIC_LINK` |
| 隐私开关 | 不受"摄像头访问"隐私开关阻断枚举 | 同样能枚举，但激活流会被策略拒绝 |

Win11 22H2 之后摄像头有按应用的隐私授权（`CapabilityAccessManager\ConsentStore\webcam`）。于是出现新形态：**枚举得到设备，但 `Activate`/取流失败**。只看枚举数量的判据会把它当成"有摄像头"，样本如果在取流后才决定行为，就会在沙箱里卡住。

### 设备栈在注册表与 PnP 层的侧写

三条可离线核对的线：

1. `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\{guid}` 与 `...\Capture\{guid}`：每个端点一个 GUID 子键，`Properties` 下是 `PKEY_Device_FriendlyName` 等属性。数量为 0 说明从未注册过端点（安装时就没有声卡驱动）。
2. `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\MMDEVAPI\{guid}`：软件设备枚举器节点，与上面的 GUID 一一对应；两者不一致说明注册表被清理过或快照被裁剪。
3. `HKLM\SYSTEM\CurrentControlSet\Control\Class\{class-guid}`：按设备类挂实例。遍历该键，读子键的 `Class` 值（`AudioEndpoint`、`Camera`、`Image`、`Media`）比硬编码类 GUID 更抗版本差异。

PnP 侧用 `SetupDiGetClassDevs(&GUID_DEVINTERFACE_AUDIO_RENDER, NULL, NULL, DIGCF_PRESENT|DIGCF_DEVICEINTERFACE)`，或命令行 `pnputil /enum-devices /class AudioEndpoint`。`DIGCF_PRESENT` 与不带该标志的结果差，正好对应"设备存在但未启动"。

虚拟化/沙箱的典型形态：`Enum` 下有 `PCI\VEN_1AF4`（virtio）、`PCI\VEN_15AD`（VMware）、`PCI\VEN_80EE`（VirtualBox）一类的显示/总线设备，但 `Media`/`AudioEndpoint` 类为空；或者反过来，装了 null 音频驱动，端点存在、`GetId` 却指向一个没有物理链路的设备实例。

### 沙箱/虚拟机设备缺口的判据与误报

**稳定的缺口**（无交互沙箱）：`EnumAudioEndpoints(eRender, ACTIVE)` 计数 0；`GetSystemMetrics(SM_CMONITORS)==1`；分辨率固定 1024x768 或 800x600；`SM_REMOTESESSION==0` 但无任何输入设备活动。

**必须排除的误报**：

- Server Core / 精简镜像根本没有音频栈，`CoCreateInstance` 直接 `REGDB_E_CLASSNOTREG`，与沙箱"有组件但无端点"不同。
- 真实办公主机禁用全部播放设备（合规要求）也会 `GetCount==0`，但 `DEVICE_STATE_ALL` 下能看到 `DISABLED` 端点。
- 无麦克风的真实主机：`eCapture` 空、`eRender` 非空。只查 `eCapture` 的样本在大量真实终端上误判。
- 无头工作站/服务器：有音频芯片但未接输出，`GetDefaultAudioEndpoint` 可能失败而 `GetCount>0`。
- RDP 会话：端点按会话隔离，`SM_REMOTESESSION==1` 时 `eRender` 可能为空，但主机是真实终端。

因此设备栈只适合当**降噪**：命中"设备全空"可以加分，单靠它退出会丢掉大量真实目标。

### 检测面：导入表、ETW 与调用序列

- **导入表/常量**：`CLSID_MMDeviceEnumerator`、`CLSID_VideoInputDeviceCategory`、`mfplat!MFStartup` 三个特征任一出现，就足以把样本标成"设备枚举型"。用 capa 的 host-interaction 规则也能命中。
- **镜像加载**：非媒体进程加载 `mfplat.dll` 是强信号。Sysmon EID 7（Image loaded）配 `ImageLoaded` 过滤即可；无 Sysmon 时用 ETW `Microsoft-Windows-Kernel-Process` 的 image 事件。
- **COM 激活**：`CoCreateInstance` 本身没有默认 ETW 事件，但 `Microsoft-Windows-COM` 提供程序在部分构建上可开启（事件集随构建变化，需在目标上 `logman query providers` 枚举）。
- **音频栈 ETW**：音频服务与端点构建设有 `Microsoft-Windows-Audio` 前缀的提供程序，事件 ID 随构建变动，**不要写死**；用 `logman query providers | findstr /i audio` 在目标机确认。
- **WMI**：`Microsoft-Windows-WMI-Activity` 的 `Operation` 事件能看到 `Win32_SoundDevice` 这类查询，字段 `ClientProcessId` 直接指回样本。
- **句柄与调用序列**：`mfplat.dll` 加载后 200ms 内出现 `DeviceIoControl` 到 `\Device\AudioEngine` 一类句柄，是"真的在取流"而非"只枚举"的差别。

### 时效性：当前版本窗口与失效分层

- **依赖版本**：MMDevice API 在 Win10 22H2 / Win11 23H2·24H2 上接口未变；Media Foundation 需要桌面体验组件，Server Core 默认不含（具体构建需实测，标"未验证"）。
- **当前状态**：
  - 「枚举端点判断有无声卡」——**原语仍成立**（可用）。
  - 「据此判定沙箱」——**条件可用**：成熟沙箱已普遍挂虚拟/null 音频端点，计数不再为 0。
  - 「`wmic sounddev` / `wmic path win32_sounddevice` 探针」——**已失效**：Win11 24H2 起 `wmic` 是按需功能，默认不安装，命令直接报"不是内部或外部命令"，旧样本会把这种失败误读成"沙箱命中"，属于自伤。
- **失效原因分层**：
  1. 原语层：`EnumAudioEndpoints` 未变，vtable 槽位未变——没有补丁。
  2. 环境层：沙箱模板补齐音频端点（多数商业沙箱 2023 年后默认配置），使"空端点"判据失真。
  3. 策略层：Win11 22H2+ 摄像头隐私开关按应用授权，枚举成功但取流失败，判据从"有无设备"退化为"能否取流"。
- **近 24 个月（2024–2026）变化**：24H2 移除 `wmic`；桌面体验组件在精简镜像里被裁掉的比例上升，导致"无音频"更多是镜像问题而非沙箱；EDR 对 `mfplat.dll` 的加载打点普遍化，设备枚举的隐蔽性下降；虚拟摄像头驱动（OBS Virtual Camera 一类）在真实终端上普及，`CLSID_VideoInputDeviceCategory` 非空不再等于真实摄像头。

## 攻击链与解题流程

### Step 1：静态定位设备枚举调用点

**目的**：确认样本是否真的用设备栈做门控，以及走的是 COM、注册表还是 WMI 三条线中的哪一条。

**命令**：

```powershell
dumpbin /imports .\sample.exe | findstr /i "ole32 mmdeviceapi mfplat mf mfreadwrite devenum setupapi wbemuuid"
rabin2 -zz .\sample.exe | findstr /i "BCDE0395 860BB310 MMDevice AudioEndpoint Camera webcam"
capa -v .\sample.exe | findstr /i "host-interaction"
```

**失败分支**：导入表干净但字符串里有 COM 类名 → 走动态解析（`LoadLibrary`+`GetProcAddress` 或 `CoGetClassObject`），改在 `ole32!CoCreateInstance` 与 `kernel32!LoadLibraryExW` 上一起下断；字符串被加密 → 放弃静态，直接进 Step 2 用 API Monitor 抓调用序列。

### Step 2：动态取真实返回值

**目的**：拿到 `HRESULT`、端点计数、默认端点 ID，确定门控发生在哪一次调用之后。

**命令**：

```text
x64dbg:
  bp mmdeviceapi!EnumAudioEndpoints        ; 若静态导入
  bp ole32!CoCreateInstance                ; 记录 r8 = riid，比对 CLSID/IID
  返回后: dd [rbp-xx] 取 count; 记录 eax(HRESULT)
API Monitor: 过滤 Audio and Video > MMDevice / Media Foundation > Device Enumeration
```

**失败分支**：断点不命中或进程立刻退出 → 可能直接按 vtable 调用（断在 `[rax+0x18]` 一类间接调用上），或有反调试（`IsDebuggerPresent`/PEB 检查）→ 换 Frida 在 `CoCreateInstance` 导出上 hook，或用 ETW/Procmon 观察注册表读取作为侧信道。

### Step 3：建立三组环境基线

**目的**：把"设备缺失"从"沙箱"里剥出来，确认判据在你手上的三类机器上分别取什么值。

**命令**：

```powershell
# 真实终端（有音频）
Get-CimInstance Win32_SoundDevice | Select-Object Name,Status,DeviceID
Get-PnpDevice -Class AudioEndpoint,Camera,Media -ErrorAction SilentlyContinue |
  Select-Object Class,FriendlyName,Status,Present
pnputil /enum-devices /class AudioEndpoint
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render').PSChildName
```

**失败分支**：`Get-PnpDevice` 在精简镜像上缺 `PnpDevice` 模块 → 退回注册表与 `pnputil`；注册表键不存在 → 该镜像根本没有音频栈，样本走 COM 会拿 `REGDB_E_CLASSNOTREG`，此时"退出"不代表沙箱判据命中，需要换判据（显示器/用户画像）验证。

### Step 4：单变量伪造，二分门控条件

**目的**：找出真正的否决点，而不是所有异常点。

**命令**（Frida 片段，仅改返回值做二分）：

```javascript
// 只改枚举计数，不改返回码：观察样本是否继续
const f = Module.getExportByName('mmdeviceapi.dll', 'EnumAudioEndpoints');
Interceptor.attach(f, {
  onLeave(ret) {
    if (ret.toInt32() === 0) {
      // 第三个参数是 IMMDeviceCollection**，读其 vtable 的 GetCount
      // 这里只打印，不硬改，避免破坏引用计数
      console.log('[enum] ret=0 flags=' + this.context.rdx);
    }
  }
});
```

**失败分支**：改返回值后样本仍退出 → 否决点不在设备数量，检查是否在读 `GetId` 字符串（含 `SWD\MMDEVAPI` 前缀）、或在比对设备友好名；改返回值导致崩溃 → 引用计数/对象生命周期被破坏，改在更上层（调用者比较处）打补丁。

### Step 5：反证与收敛

**目的**：证明"补齐设备"就足以通过，并确认没有第二判据（显示器、用户画像、时区）。

**命令**：

```powershell
# 装一个虚拟音频端点后复跑；再单独切换显示器数量做对照
Start-Process .\sample.exe -PassThru | Select-Object Id,ExitCode
Get-Content .\probe.log -Tail 20
```

**失败分支**：装了虚拟音频端点仍退出 → 判据是"设备类型/名称"而非数量（例如要求 `USB\VID_` 前缀的真实麦克风），或另有显示器/时区门控 → 回到 Triage 用组合判据逐项排除；虚拟端点被样本识别（驱动名含 Virtual）→ 换物理 USB 声卡或改设备友好名做对照。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 只查 `eRender` 端点计数 | 绝大多数样本 | 无麦克风的真机不误判，但静音终端会误判 | 假阴性高；检测只看 `EnumAudioEndpoints` 一次调用 |
| 只查 `GetDefaultAudioEndpoint` | 判据更"业务化" | 端点被禁用即失败，误判率高于计数法 | 返回码 `0x80070490` 可直接作为特征 |
| 用 `DEVICE_STATE_ALL` 查禁用端点 | 想区分"沙箱"与"合规禁用" | 真机禁用设备可见，沙箱仍为 0 | 需要额外读 `GetState`，调用序列更长 |
| 读 `MMDevices\Audio\Render` 注册表键 | 静态免 COM | 只反映"注册过"，快照裁剪后为空 | Procmon 有 `RegOpenKey` 记录；键路径是强特征 |
| 走 WMI `Win32_SoundDevice` | 旧样本（2018–2021） | 24H2 上依赖 `wmic` 的写法直接失败 | `Microsoft-Windows-WMI-Activity` 可见，`wmiprvse.exe` 子进程显眼 |
| DirectShow moniker 枚举 | 需要设备路径字符串 | `S_FALSE` 空枚举不报错，代码易写错 | 加载 `devenum.dll`/`quartz.dll`，导入表特征明显 |
| Media Foundation `MFEnumDeviceSources` | 需要同时判摄像头 | 枚举成功但取流被隐私策略拒绝 | `mfplat.dll` 加载 + `MFStartup` 调用序列 |
| 匹配设备实例 ID 里的虚拟机厂商串 | 针对特定沙箱 | 命中 `VEN_1AF4`/`VEN_15AD`/`VEN_80EE` 即退出 | 真机装过 VM 工具会误伤；字符串可被混淆 |

## 工具与脚本模板

1. **dumpbin**（VS 开发者命令行）——看导入表与延迟导入：`dumpbin /imports /dependents sample.exe`。关键是找 `mmdeviceapi.dll`、`mfplat.dll`、`devenum.dll`。
2. **rabin2**（radare2）——扫宽字符与 GUID：`rabin2 -zz sample.exe`，GUID 以 `{XXXXXXXX-....}` 文本或 16 字节小端结构出现，两种都要搜。
3. **capa**（mandiant/capa）——把"设备枚举"归到 host-interaction：`capa -v sample.exe`，重点看 `query environment` 与 COM 相关规则命中。
4. **API Monitor**（rohitab）——按 API 组过滤 Audio/Media，能直接看到 `HRESULT` 与 `IMMDevice*` 指针，适合 Step 2。
5. **x64dbg**——断 COM 导出与 vtable 槽位；配合 `ScyllaHide` 处理常见反调试。
6. **Frida**——不落盘改返回值做二分，脚本见 Step 4；`frida -f sample.exe -l hook.js --no-pause`。
7. **Process Monitor**——过滤 `Operation is RegOpenKey` 且 `Path contains MMDevices`，定位注册表侧写。
8. **Sysinternals Sysmon**——EID 7 看 `mfplat.dll` 加载，EID 1 看命令行；配置 `ImageLoaded` 条件收敛噪声。
9. **WPR/WPA**（Windows Performance Recorder/Analyzer）——抓音频栈启动序列，量化"从进程启动到首个音频端点事件"的延迟。
10. **System Informer**——查进程加载的模块与句柄，确认 `\Device\AudioEngine` 一类句柄是否存在（区分"枚举"与"取流"）。
11. **pnputil / Get-PnpDevice**——命令行侧的设备基线，`pnputil /enum-devices /class AudioEndpoint` 在无 PowerShell 模块的镜像上也能用。

最小体检脚本（只读注册表与系统指标，不触碰样本）：

```python
# -*- coding: utf-8 -*-
"""设备栈体检：判断"无音频/无摄像头"是真机配置、精简镜像，还是沙箱模板。
只读注册表与 user32 指标，不做任何修改。"""
import ctypes
import json
import subprocess
import winreg

HKLM = winreg.HKEY_LOCAL_MACHINE


def guid_children(path):
    """数 GUID 子键；键不存在返回 -1，与"存在但为空"(-0) 区分开"""
    try:
        with winreg.OpenKey(HKLM, path) as k:
            n = winreg.QueryInfoKey(k)[0]
            return len([i for i in range(n)
                        if winreg.EnumKey(k, i).startswith("{")])
    except OSError:
        return -1


def device_classes():
    """遍历 Control\\Class，按 Class 值统计音频/摄像头类实例数，避免硬编码类 GUID"""
    want = {"AudioEndpoint", "Camera", "Image", "Media"}
    out = {}
    base = r"SYSTEM\CurrentControlSet\Control\Class"
    try:
        with winreg.OpenKey(HKLM, base) as root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                sub = winreg.EnumKey(root, i)
                try:
                    with winreg.OpenKey(HKLM, base + "\\" + sub) as k:
                        cls = winreg.QueryValueEx(k, "Class")[0]
                        if cls in want:
                            out[cls] = out.get(cls, 0) + winreg.QueryInfoKey(k)[0]
                except OSError:
                    continue
    except OSError:
        pass
    return out


def metrics():
    u = ctypes.windll.user32
    return {
        "monitors": u.GetSystemMetrics(80),      # SM_CMONITORS
        "cx": u.GetSystemMetrics(0),             # SM_CXSCREEN
        "cy": u.GetSystemMetrics(1),             # SM_CYSCREEN
        "remote": u.GetSystemMetrics(0x1000),    # SM_REMOTESESSION
    }


def service_state(name):
    try:
        r = subprocess.run(["sc", "query", name], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            if "STATE" in line:
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return "unknown"


def main():
    report = {
        "mmdevices_render": guid_children(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render"),
        "mmdevices_capture": guid_children(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Capture"),
        "swd_mmdevapi": guid_children(r"SYSTEM\CurrentControlSet\Enum\SWD\MMDEVAPI"),
        "device_classes": device_classes(),
        "metrics": metrics(),
        "audiosrv": service_state("Audiosrv"),
    }
    # 判定：端点注册为 0 且无音频类实例 -> 该机器没有音频栈
    # 若同时单显示器、非远程会话 -> 更像无交互沙箱模板而非办公机
    no_audio = report["mmdevices_render"] <= 0 and not report["device_classes"].get("AudioEndpoint")
    sandboxish = no_audio and report["metrics"]["monitors"] == 1 and report["metrics"]["remote"] == 0
    report["verdict"] = ("no-audio-stack" if no_audio else "has-audio-stack") + \
                        ("/sandbox-like" if sandboxish else "")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
```

输出解读：`mmdevices_render == -1` 表示键不存在（镜像没有音频栈），`== 0` 表示有组件但没有任何端点（沙箱或设备全禁），`> 0` 时再看 `device_classes.AudioEndpoint` 是否同为 0——两者不一致说明设备被停用或快照被裁剪。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `CoCreateInstance` 返回 `0x80040154`（`REGDB_E_CLASSNOTREG`） | 镜像裁掉了 MMDevice COM 注册，或进程跑在 session 0 | 查 `HKCR\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}` 是否存在；换桌面会话复跑 |
| `EnumAudioEndpoints` 返回 0 但系统有声音 | 查的是 `eCapture`（无麦克风）或只查了 `ACTIVE` | 用 `DEVICE_STATE_ALL` 重跑同一进程，对比计数与 `Get-PnpDevice` |
| `GetDefaultAudioEndpoint` 失败而 `GetCount>0` | 默认端点未选中 / 端点被策略禁用 | `Get-PnpDevice -Class AudioEndpoint` 看 `Status`，再读 `MMDevices\...\Role` 属性 |
| 加载 `mfplat.dll` 失败、`MFStartup` 返回 `0x8007007E` | 精简镜像缺 Media Foundation 运行库 | 确认 `%SystemRoot%\System32\mfplat.dll` 是否存在；Server Core 需实测 |
| 摄像头枚举非空但取流失败 | Win11 22H2+ 摄像头隐私授权按应用拒绝 | 查 `CapabilityAccessManager\ConsentStore\webcam` 的 `Value`，用相机应用对照 |
| Frida hook 不生效 | 样本按 vtable 槽位直接调用，不经过导出 | 在 `CoCreateInstance` 返回的 vtable 地址上 `Interceptor.attach(ptr.add(0x18))` |
| 装上虚拟音频端点后仍退出 | 判据其实是设备名字符串或厂商 ID | 改设备友好名（`FriendlyName`）做对照，或用物理 USB 声卡 |
| x64dbg 附加后行为改变 | 反调试（PEB `BeingDebugged`、`NtQueryInformationProcess`） | 用 Frida/ETW 侧信道观察，或先过反调试再定位门控 |

## 进阶方向

- **虚拟音频端点的可识别特征**：多数沙箱的 null 驱动产品名与物理声卡在 `PKEY_Device_FriendlyName`、驱动版本、`DeviceDesc` 上有差异，能否稳定区分需在多家沙箱上实测（未验证）。
- **取流时序作为判据**：从 `MFStartup` 到首个 `IMFSourceReader` 采样回调的延迟，在真机与沙箱上量级差异是否足够大，需要对同一构建多次采样（未验证）。
- **Server Core 与沙箱的可分性**：两者都"无声卡"，但 `Control\Class` 下残留类实例与 `mfplat.dll` 缺失模式不同，值得用大样本统计建判据（未验证）。

## 参考来源

- [MMDevice API](https://learn.microsoft.com/en-us/windows/win32/coreaudio/mmdevice-api) （访问于 2026-12-14）
- [IMMDeviceEnumerator::EnumAudioEndpoints](https://learn.microsoft.com/en-us/windows/win32/api/mmdeviceapi/nf-mmdeviceapi-immdeviceenumerator-enumaudioendpoints) （访问于 2026-12-14）
- [Using the System Device Enumerator](https://learn.microsoft.com/en-us/windows/win32/directshow/using-the-system-device-enumerator) （访问于 2026-12-14）
- [Microsoft Media Foundation SDK](https://learn.microsoft.com/en-us/windows/win32/medfound/microsoft-media-foundation-sdk) （访问于 2026-12-14）
- [SetupDiGetClassDevsW](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupdigetclassdevsw) （访问于 2026-12-14）
- [MITRE ATT&CK T1497 Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/) （访问于 2026-12-14）
- [System Informer](https://github.com/winsiderss/systeminformer) （访问于 2026-12-14）
- [capa](https://github.com/mandiant/capa) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
