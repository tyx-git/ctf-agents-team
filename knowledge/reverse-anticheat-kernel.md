---
title: CTF Reverse - 游戏反作弊与内核保护逆向（EAC / BattlEye / Vanguard）
categories: ["reverse"]
topics: ["windows", "kernel-driver", "anticheat", "eac", "battleeye", "vanguard", "ppl", "objcb"]
signals: ["存在内核驱动与用户态服务进程组", "目录下有 EasyAntiCheat/EasyAntiCheat_x64.sys 或 BEService/BEDaisy.sys", "进程无法用常规方式打开或句柄被剥离", "测试模式下单步即被检测", "题目给了 .sys 驱动要求还原校验结构"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 游戏反作弊与内核保护逆向（EAC / BattlEye / Vanguard）

> **适用版本**：Windows 10/11 x64 为主（EAC/BattlEye/Vanguard 现役版本持续更新，具体行为与偏移需实测）
> **最后更新**：2026-12-09
> **覆盖**：三大反作弊架构谱系、驱动攻击面与调试检测向量、mini 反作弊驱动题目分析流程、合规边界
> **参考**：easy.ac / BattlEye 官方、微软 PPL/ELAM 文档、LOLDrivers 项目、ScyllaHide

**与既有文章的分工**：`misc-game-protocol.md` 讲服务端协议与时间校验，`reverse-anti-analysis.md` 讲通用反调试；本文专攻游戏反作弊系统的架构识别与客户端逆向对抗。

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

**信号一：游戏目录出现反作弊组件组合。** `EasyAntiCheat/` 目录（`EasyAntiCheat.exe` 服务安装器 + `EasyAntiCheat_x64.sys` 驱动）、`BEService.exe` + `BEDaisy.sys`（BattlEye）、`vgc.service` + `vgk.sys`（Riot Vanguard）、`ACE-BASE.sys`/`TesSafe` 类（腾讯 ACE/TP）。看到这些文件名组合即可确定题目的"反作弊阵营"，后续按对应架构分析。CTF 中出题人常自造模拟驱动（`MiniAC.sys` 之类），结构上模仿这几家但不会真调厂商组件。

**信号二：进程打开被拒或句柄被剥离。** 附加调试器/读内存工具（CE、x64dbg、frida）时报"拒绝访问"，或工具显示的内存内容明显被过滤。这是 ObRegisterCallbacks / PsSetCreateProcessNotifyRoutine 这类内核回调在起作用（见核心知识点第 2 节）——用户态排查永远找不到原因，必须进内核视角。

**信号三：系统侧出现可疑驱动加载。** 驱动列表（WinDbg `lm`、`driverquery`）多出与游戏无直接关系的条目，或服务列表出现 `EasyAntiCheat`、`BEDaisy`、`vgc` 等条目且启动类型为"系统"或"自动"。Vanguard 最显著的特征是**开机即启动**（`vgk.sys` 开机加载，游戏不开也在），因为它的设计目标是阻止 cheat 在开机阶段抢先加载。

**信号四：题目给了 .sys 驟动要"还原检测逻辑"。** CTF 常见题型：给一个 mini 反作弊驱动（模拟 EAC 结构），要求逆向分析其校验逻辑，找"作弊检测返回值"或还原它检测的内存数据结构。这类题的边界在驱动本身（合法的分析对象），不会要求你去对抗真实厂商系统。

**信号五：双机调试附加即断/蓝屏。** 一 attach 就被检测踢下线甚至蓝屏，是内核态时钟差分、模块完整性校验在生效（核心知识点第 3 节），说明该系统对调试环境的对抗等级较高，需换隐蔽度更高的分析方式。

Triage 决策（按序命中即停）：

1. 题目给了 .sys 文件且要求"分析"：直接走静态分析流程（攻击链 Step 1），不需要对抗真实反作弊。
2. 文件名匹配三大厂商/国内厂商之一：按核心知识点第 1 节对应架构建立预期，再决定是否需要绕过。
3. 分析对象是真实游戏且涉及客户端 mod/私服：先确认合规边界（核心知识点第 5 节），再决定是否继续。
4. 需要绕过调试检测做分析：按核心知识点第 3 节的检测向量逐项对抗，从 ScyllaHide 这类现成方案开始，不要一上来就上 hypervisor。
5. 上述都不适用（题目是纯用户态、无内核组件）：转 `reverse-anti-analysis.md`。

## 核心知识点

### 1. 三大反作弊架构谱系

- **EasyAntiCheat (EAC)**：内核驱动 + 用户态服务（EasyAntiCheat_Service），玩家模式对应不同保护级别，目前已并入 Epic 的 Easy Anti-Cheat 体系，是 Fortnite 等游戏使用的方案。驱动文件名 `EasyAntiCheat_EOS.sys`（Epic Online Services 版）。是否使用 PPL（Protected Process Light）保护服务进程需实测（早期资料提到其服务以 PPL 运行，近年版本变化需实测确认）。
- **BattlEye**：内核驱动（BEDaisy.sys，曾被玩家戏称"蓝色雏菊"）+ 用户态服务（BEService.exe），架构与 EAC 类似，但驱动加载时间点、检测策略不同；被 PUBG、Rust、DayZ 等广泛采用，"检测式封禁"（事后扫描封号）为主。
- **Riot Vanguard (vgk.sys)**：开机即启动的内核驱动（`vgc.service` 服务自动启动），设计上"任何在 Vanguard 之后加载的驱动都可疑"，玩家需关闭 Vanguard 才能使用部分调试工具，是三大方案中最激进的。
- **国内**：腾讯 ACE/TP（Anti-Cheat Expert / TenProtect，英雄联盟、和平精英等），网易 UU（较少单独出现，多为加速器场景），结构与国外方案类似但检测样本、加密方式独立。
- **主机（console）方案差异**：PS5/Xbox 上反作弊走系统级签名校验 + 独占执行环境，不存在"第三方厂商加载内核驱动"这个维度，作弊面从"绕内核保护"转移为"伪造输入/硬件外挂"，与 PC 方案不可直接迁移。

```powershell
# 列出系统当前加载的驱动（快速确认反作弊驱动存在与否）
driverquery /v | findstr /i "EasyAntiCheat BEDaisy vgk ACE"
Get-Service | Where-Object {$_.Name -match "EasyAntiCheat|BEService|vgc"}
```
失败分支：驱动已加载但名字被改（某些题设），`driverquery` 查不到，需用 WinDbg `lm` 或 `fltmgr` 遍历内核模块列表确认。

### 2. 驱动攻击面：ObRegisterCallbacks 与句柄剥离

反作弊驱动最常用的内核攻击面是**对象回调**：`ObRegisterCallbacks` 注册 `OB_OPERATION_HANDLE_CREATE`/`OB_OPERATION_HANDLE_DUPLICATE` 回调，在目标进程被其他进程 `OpenProcess` 时拦截，用 `StripHandleAccess`（实际 API 是 `OB_PREOP_CALLBACK_INFO` 参数里清掉 `DesiredAccess` 中的 `PROCESS_VM_READ`/`PROCESS_VM_WRITE`/`PROCESS_VM_OPERATION` 等敏感位）剥夺句柄能力——这就是"能打开进程但读不了内存"的原因。配合 `PsSetCreateProcessNotifyRoutine`（进程创建回调）感知"哪些进程在启动"，反作弊能在作弊进程落地前就记录特征。

```c
// 出题人 mini 反作弊驱动里常见的回调结构（静态识别特征）
OB_OPERATION_REGISTRATION opReg = {0};
opReg.ObjectType = PsProcessType;
opReg.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
opReg.PreOperation = AntiCheatPreCallback;
OB_CALLBACK_REGISTRATION cbReg = {0};
cbReg.OperationRegistrationCount = 1;
cbReg.OperationRegistration = &opReg;
status = ObRegisterCallbacks(&cbReg, &hRegistration);

// PreCallback 内：剥离敏感访问权限（伪代码）
OperationInformation->Parameters->CreateHandleInformation.DesiredAccess
    &= ~(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION);
```
失败分支：`ObRegisterCallbacks` 要求驱动有镜像签名校验通过（否则返回失败），出题驱动若没签名会用测试模式加载，此时系统事件日志可查 `CodeIntegrity` 错误。

### 3. 调试检测向量：从用户态到内核态

反作弊对"分析工具/调试器"的检测是分层的，从用户态轻量检测到内核态时钟级检测：

- **调试端口检测**：内核读 `EPROCESS->DebugPort` 字段（或对等字段）判断进程是否被调试——用户态工具如 ScyllaHide 通常会伪装 `DebugPort` 为 0，但内核驱动看到的是"未被伪装过的真相"层面。
- **DbgUiRemoteBreakin 检测**：调试器附加时会注入 `DbgUiRemoteBreakin` 线程，反作弊遍历线程起始地址，发现指向 `ntdll!DbgUiRemoteBreakin` 即判定被调试。
- **时钟差分（rdtsc）**：`rdtsc` 前后差值异常（单步/断点会显著拉长执行间隔），是内核态反调试的经典手法；hypervisor/Intel PT 这类无断点方案可绕过时间检测。
- **模块完整性校验**：把磁盘上的 PE 文件与内存中的映像 `memcmp`，若不一致（被 inline-hook、被打补丁）即判定篡改。对抗思路：hook 完成校验后恢复原字节（部分 hook 框架如 polyhook 有此能力），或从驱动层面挂起校验线程。
- **驱动签名校验（CI.dll）**：内核 Code Integrity 模块（ci.dll）负责校验驱动签名，反作弊驱动会读取系统启动配置确认签名校验未关闭（`testsigning` 模式可被部分反作弊直接检测到）。

```c
// rdtsc 差分检测的典型形式（识别题目代码中的模式）
unsigned long long t0 = __rdtsc();
TargetFunction();                   // 被测函数
unsigned long long t1 = __rdtsc();
if (t1 - t0 > THRESHOLD) { /* 判定被单步/断点 */ }
```
失败分支：阈值过小会把正常运行的环境（慢速 VM、低功耗模式）也判为调试，需实测；对题目给的驱动可以直接 patch 掉比较分支绕过检测。

### 4. PPL/ELAM：服务保护机制

微软为反作弊提供了与反恶意软件共用的进程保护机制：ELAM（Early Launch Anti-Malware）驱动在系统启动阶段先于其他第三方驱动加载，其资源节中嵌入的证书哈希用于注册受保护服务；受保护服务以 PPL（Protected Process Light）运行，`PROCESS_TERMINATE`/`PROCESS_VM_READ` 等访问被 Code Integrity 强制限制，未授权进程几乎无法打开句柄。EAC 曾使用 PPL 保护其服务进程（具体版本是否仍走 PPL 需实测）。内核调试 PPL 进程需要 `dt -r1 nt!_EPROCESS` 查 `Protection._PS_PROTECTION` 字段确认保护级别。

```bash
# WinDbg 内核调试中确认进程保护级别
dt -r1 nt!_EPROCESS <addr>
# 关注 Protection 字段（_PS_PROTECTION 结构）
# Type=1(Protected)/2(Light)/3(Windows) Level=0-7，AntiMalware=4，需实测确认各版本映射
```
失败分支：PPL 进程在未启用内核调试时普通工具直接 `Access Denied`，这是行为特征而非 bug；题目环境下若驱动注册 PPL 失败，检查 ELAM 资源节是否正确签名。

### 5. 合规边界：什么分析是合法的

对抗真实厂商反作弊（绕过、patch 驱动、伪造签名）涉及 DMCA、EULA 以及破坏计算机服务相关的法律法规，**本文只覆盖以下合规场景**：

- **CTF 题目环境**：出题人自造的 mini 反作弊驱动，分析其校验逻辑/还原数据结构，是题目设定内的合法分析对象。
- **取证/安全研究**：分析恶意软件是否伪装成反作弊驱动（合法驱动列表对比 loldrivers.io），或研究驱动加载顺序异常。
- **游戏 mod（合法 mod 场景）**：游戏官方支持 mod 或单机模式下的 mod 兼容性调试（此时反作弊通常未启用，调试对象是游戏本身而非反作弊系统）。
- **私服**：**未授权私服本身在多数司法辖区违反服务条款乃至法律**，不在本文覆盖范围内。
- 对真实联网游戏的实时对抗（外挂开发）：不在本文覆盖范围内，也不应出现在 CTF 出题意图中。

Hypervisor 隐身（SimpleVisor/BluePill 这类"在虚拟机监控器层隐藏调试痕迹"的思路）仅作知识性一句话提及，指向合规用途（安全研究、恶意软件分析），不作为反作弊对抗手段展开。KDMapper 类"手动映射驱动"工具利用有漏洞的合法驱动加载无签名代码——这是反作弊系统检测的重点对象，也是 CTF 中理解"为什么无签名驱动加载会被识别"的关键知识点，但实际使用（绕过签名加载外挂驱动）违反系统安全策略且违法。

### 6. CTF 高频题型速览

- **题型 A：mini 反作弊驱动逻辑分析**。给 `.sys` 文件，要求还原其"作弊检测"分支（比如某内存比较函数的判定条件），输出检测的 magic 值或被检测数据结构。Ghidra 直接载入（需处理 SEH xdata），找 `ObRegisterCallbacks` 调用或 `memcmp` 校验循环。
- **题型 B：驱动加载顺序取证**。题目给系统快照（事件日志/`PnPLog`/内存 dump），要求还原哪些驱动何时加载、是否存在伪造。利用 ELAM/启动驱动链知识判断。
- **题型 C：mod 检测数据结构还原**。题目给了"检测到 mod 的内存扫描代码"（驱动或用户态），要求还原它检测的数据结构布局（版本号、CRC 表、函数地址表）。本质是数据结构逆向，套了反作弊外壳。

## 攻击链与解题流程

### Step 1：静态识别驱动组件

**目的**：确认题目/环境里反作弊的"阵营"与架构，决定后续分析深度。
**命令**：
```bash
# 查文件签名与版本信息，确认厂商组件
sigcheck.exe -a -h MiniAC.sys
# 字符串快速识别
strings -a MiniAC.sys | grep -i "EasyAntiCheat\|BattlEye\|Vanguard\|ACE\|check\|detect"
# Ghidra 载入（.sys 是 PE64 格式，选 x86-64:LE 处理）
```
**失败分支**：字符串全被加密/混淆（题目刻意），跳过字符串直接进入函数级分析（Step 2）。

### Step 2：Ghidra 分析驱动内部结构

**目的**：还原驱动的校验逻辑、回调注册点、数据结构。
**命令**：
```bash
# Ghidra：File → Import → 选 .sys，Language 选 x86-64:LE（PE64）
# 处理 SEH xdata：Ghidra 已原生支持 x64 PE 的 .pdata 节（异常目录），
# 若函数边界识别混乱，手工用 .pdata 的 RUNTIME_FUNCTION 数组确认函数起止
# DriverEntry 通常在入口点，先定位；再找 IoCreateDevice、ObRegisterCallbacks 等关键 API
```
**失败分支**：函数边界识别混乱是因为混淆器打乱了 `.pdata`，手工反汇编修正；驱动是打包过的（MMPacker 类），先脱壳再分析。

### Step 3：定位回调与校验点

**目的**：找到驱动"检测作弊"的具体路径——从回调（拦截点）到校验函数（判定逻辑）到报告/处置动作（写共享内存/给服务发消息）。
**命令**：
```bash
# Ghidra 内搜索特征常量与 API 引用
# 1. 搜 ObRegisterCallbacks 的导入表引用
# 2. 搜 PsSetCreateProcessNotifyRoutine 的引用点
# 3. 搜 memcmp/RtlCompareMemory 调用，附近通常是校验逻辑
# 4. 搜 IoCreateSymbolicLink/共享节名（与用户态服务通信的线索）
```
**失败分支**：驱动没有导入表（动态解析内核 API，用 MmGetSystemRoutineAddress），需要先还原 API 解析表再定位；此时扫描驱动内的字符串哈希/特征码定位。

### Step 4：还原数据结构与校验算法

**目的**：题目要求输出检测条件或还原被检测数据结构，需要把汇编层面的访问逻辑（`[rax+0x18]` 这类）还原成 C 结构体。
**命令**：
```bash
# Ghidra：对校验函数使用 Structure Editor，逐字段命名
# 关注：CRC/哈希常量、固定 magic 值、函数指针表（vtable 类检测）
# 导出 C 结构体（File → Export Program → C/C++）
```
**失败分支**：结构体大小与对齐不确定（编译器 padding），用交叉引用的偏移访问范围反推边界；题目给的 hint 常量常直接提示字段含义。

### Step 5：动态验证（需要时可上双机调试）

**目的**：静态还原的结论需要动态确认，特别是检测的触发条件与时序。
**命令**：
```bash
# 双机内核调试（主机 WinDbg + 目标机测试模式）
bcdedit /debug on               # 目标机
bcdedit /dbgsettings net hostip:192.168.1.10 port:50000 key:1.1.1.1
# 主机：
windbg -k net:port=50000,key=1.1.1.1
# 目标机重启后，主机断下：lm 确认驱动加载，bp 驱动!函数 下断
```
**失败分支**：目标机没开测试模式加载未签名驱动会蓝屏（`CodeIntegrity` 错误），`bcdedit /set testsigning on` 后重启；WinDbg 连不上检查防火墙/网段（网络内核调试需 UDP 直通）。

### Step 6：对抗调试检测（如果环境要求）

**目的**：题目/环境主动检测调试器（rdtsc 差分、模块校验），需要让分析过程不被发现。
**命令**：
```bash
# x64dbg + ScyllaHide 插件（用户态检测对抗）
# 设置：PEB BeingDebugged=0、NtGlobalFlag 清零、隐藏调试端口
# 若是内核态检测（时钟差分），考虑用 Intel PT/ETW 无断点跟踪（无断点不延长执行间隔）
# 或直接 patch 检测比较分支（静态改驱动的 rdtsc 阈值判断）
```
**失败分支**：ScyllaHide 对内核态检测无效（它伪装的是用户态视角），需 patch 驱动本身或换无断点跟踪方案；patch 后要重签名或测试模式加载。

## 常见变体与绕过

- **变体：句柄剥离策略升级**。反作弊不直接拒绝 `OpenProcess`（会被检测到失败），而是返回"剥掉写权限、保留读"的句柄，让工具误以为可以读但读到的是过滤/伪造数据。绕过：用双机内核调试在内核层读内存，或对比已知数据（PE 头 vs 应有内容）确认是否被伪造。
- **变体：启动顺序抢占**。反作弊驱动设计成"先于 cheat 加载"（Vanguard 开机启动是最极端形式），cheat 想抢跑需要 hijack 一个更早加载的合法驱动。这是检测思路而非绕过思路，CTF 中体现为"分析驱动加载链"题目（题型 B）。
- **变体：跨内核版本偏移变化**。`EPROCESS` 字段偏移随 Windows 版本变化（`DebugPort`、`Protection` 位置不同），驱动内部通过 `PsGetVersion`/`RtlGetVersion` 分发偏移表。分析时先确认目标系统版本对应的偏移表分支。
- **变体：用户态服务作为"第二层检测"**。内核驱动只做最敏感的部分，其余（模块枚举、窗口标题、外置设备）在用户态服务里做，避免蓝屏风险。分析时不要只看 `.sys`，配套服务二进制同样要进分析列表。
- **变体：驱动热更新**。真实厂商（EAC/BattlEye/Vanguard）频繁推送驱动更新（一天多次都常见），任何写死的偏移/特征码有时效性——CTF 里的模拟驱动无此问题，但若题目给的是真实厂商驱动快照，分析结论要标注"仅适用该版本"。

## 工具与脚本模板

```bash
# 快速确认系统有哪些"可疑"驱动（对比 LOLDrivers 已知漏洞驱动库）
# loldrivers.io 提供 API 与 CSV/JSON 数据集，可离线比对驱动哈希
curl -s https://www.loldrivers.io/api/drivers.json -o loldrivers.json
# 检查本地驱动是否在漏洞驱动列表（哈希比对）
python - <<'EOF'
import json, hashlib
db = json.load(open('loldrivers.json'))
local = {'C:/Windows/System32/drivers/SomeDriver.sys'}
for d in db:
    for h in d.get('KnownVulnerableSamples', []):
        for f in local:
            if hashlib.sha1(open(f,'rb').read()).hexdigest() == h.get('SHA1',''):
                print('[!] LOLDriver match:', d['Names'], f)
EOF
```

```bash
# WinDbg 内核调试常用命令（双机）
ed nt!KdDebuggerEnabled 1     # 确认调试器启用（观察内核行为）
!process 0 0                  # 列出所有进程（看 EPROCESS 结构）
dt nt!_EPROCESS <addr> Protection  # 查 PPL 保护级别
!devobj \driver\MiniAC        # 查目标驱动的设备对象
bp MiniAC!CheckLogic "g"      # 条件断点（命中检测函数时执行）
```

```powershell
# Ghidra 命令行批处理分析（Headless Analyzer，驱动自动化初步分析）
& 'C:\ghidra\support\analyzeHeadless.bat' C:\work MiniACProject `
  -import C:\ctf\MiniAC.sys -processor x86-64 -postScript ExportSymbols.java
```

```text
# 测试模式与驱动加载相关（题目环境常用）
bcdedit /set testsigning on       # 允许加载未签名驱动（需重启）
bcdedit /set nointegritychecks on # 关闭完整性校验（部分系统/安全启动关闭时才生效）
sc create MiniAC type= kernel binPath= "C:\ctf\MiniAC.sys"
sc start MiniAC
# 注意：testsigning 模式本身会被部分反作弊检测，题目环境无此问题
```

工具组合建议：Ghidra 做静态主体分析（载入 PE64 + 处理 `.pdata`），WinDbg 双机调试做动态确认（事件时序、回调触发条件），ScyllaHide 只对用户态检测有效（不适用于内核态），LOLDrivers 数据集用于识别"驱动是否伪装/复用已知漏洞驱动"。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 误把 EAC 服务当游戏子进程 | EAC 服务是独立 Windows 服务，游戏通过它启动校验，父子关系是"服务→游戏"而非"游戏→服务" | 用 Process Explorer 看真实父子链，别假设"游戏进程的子进程是反作弊" |
| 64 位未签名驱动直接加载失败 | `sc start` 报"驱动签名不符"或直接蓝屏 | 先 `bcdedit /set testsigning on` 并重启，或关闭安全启动（题设环境） |
| 混淆 EAC 与 BattlEye 组件 | 服务名/驱动名相似导致分析错对象 | `EasyAntiCheat_EOS.sys` vs `BEDaisy.sys`，先确认文件哈希再分析 |
| 写死 `EPROCESS` 偏移 | 在另一版本 Windows 上读字段全错、蓝屏 | 用 WinDbg `dt` 动态查版本对应偏移，不要照抄网上偏移表 |
| 静态分析结论不动态验证 | 以为找到了校验函数但实际是死代码/未注册回调 | 双机调试下断确认路径真的会执行；或 patch 后观察行为翻转 |
| 用 ScyllaHide 对抗内核检测 | 用户态伪装了但内核层仍被识别（时钟差分/内核读内存） | 换无断点跟踪（Intel PT）或 patch 驱动检测分支 |
| PEL 与 PPL 概念混用 | PPL 是"Protected Process Light"级别，非所有保护进程都是 PEL | 看 `Protection.Type`/`Level` 具体值，PPL 是 Type=2（需实测确认版本映射） |
| 假设反作弊版本行为不变 | 官方驱动热更新频繁，offset/特征码每天可能变 | 分析结论标注具体驱动版本/哈希，复现时用同版本文件 |

验证标准：静态还原的结构体能通过动态调试的内存值比对（dump 出来的字段与汇编访问逻辑一致）；patch 检测分支后调试附加不再被识别；题目要求的"检测条件/数据结构"能稳定复现触发。

## 进阶方向

- Windows 驱动签名体系全貌：ELAM/PPL/HVCI 的组合保护链，以及 Code Integrity 检测无签名驱动的具体行为（`CI.dll` 逆向）。
- Intel PT / ETW 无断点跟踪用于对抗时钟级调试检测，兼顾合法分析需求（恶意软件分析、漏洞研究）。
- 驱动加载链取证：利用 `PnP` 事件、`LoadedModules` 列表、`ELAM` 注册表痕迹还原"驱动何时/被谁加载"的时间线。
- `reverse-windows-driver-ioctl.md` 的驱动题方法论（IRP 分发、DeviceIoCtl 接口）如何直接迁移到 mini 反作弊驱动的分析。
- 国内反作弊（ACE/TP）的检测样本面与国外方案的差异（样本库、上报机制），从公开安全研究角度对比架构。
- 反作弊与系统安全机制的边界研究：为什么 Vanguard 模式（开机加载）在技术上有争议，操作系统厂商视角的安全权衡。

## 参考来源

1. [Easy Anti-Cheat 官方站点](https://www.easy.ac/) — 访问于 2026-12-09
2. [BattlEye 官方站点](https://www.battleye.com/) — 访问于 2026-12-09
3. [Microsoft Learn: Early Launch Anti-Malware（ELAM）](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware) — 访问于 2026-12-09
4. [Microsoft Learn: Protecting Anti-Malware Services（PPL）](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-) — 访问于 2026-12-09
5. [LOLDrivers：Live-Off-the-Land 漏洞驱动数据集](https://www.loldrivers.io/) — 访问于 2026-12-09
6. [ScyllaHide（x64dbg 反反调试插件）](https://github.com/x64dbg/ScyllaHide) — 访问于 2026-12-09
7. [Riot Games 官方：Vanguard 说明页](https://www.riotgames.com/en) — 访问于 2026-12-09
8. [Windows 内核调试（WinDbg）官方文档](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/) — 访问于 2026-12-09
