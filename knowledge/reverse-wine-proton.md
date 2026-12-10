---
title: "CTF Reverse - Wine/Proton 兼容层：Windows 程序在 Linux 上的逆向"
categories: ["reverse"]
topics:
  - "PE 加载与 ntdll 实现差异"
  - "Wine 的 syscall 转发与 unixlib"
  - "Proton 与 DXVK 的调用路径"
  - "在 Wine 下调 QEMU/调试器的取舍"
  - "跨平台反调试与真实行为差异"
signals:
  - "样本是 Windows PE 但题目只给 Linux 环境或 Docker"
  - "依赖 DirectX/D3D 或 .NET，且存在 wine/proton 运行脚本"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Wine/Proton 兼容层：Windows 程序在 Linux 上的逆向

> **适用版本**：Wine 8.x–10.x、Proton 9.x、DXVK 2.x、VKD3D-Proton 2.x
> **最后更新**：2026-12-10
> **覆盖**：PE 加载路径、syscall 转发、调试与反调试差异、工具链取舍
> **参考**：Wine 官方文档、Proton 仓库说明、DXVK 项目文档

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

**信号：PE 头加上纯 Linux 题面** — 附件以 `MZ` 开头、`e_lfanew` 指向 `PE\0\0`，但题目只给 Docker 或 Linux 容器，`file` 输出为 `PE32+ executable (console) x86-64, for MS Windows`。

**信号：启动脚本里出现 wine 前缀** — 同目录存在 `WINEPREFIX=./pfx wine app.exe` 之类的包装脚本、`.desktop` 启动项，或 `proton` 运行时目录与 `steamrt` 的影子。

**判读：160000 这个版本号是人为埋点** — 它常对应 `RtlGetVersion` 返回的 `dwBuildNumber` 被改成固定值，说明"版本检测分支"就是入口之一，先定位比较处再决定是否 patch。

**判读：D3D 依赖先确认有没有软渲染回退** — 导入表出现 `d3d11.dll`/`dxgi.dll` 而容器无 GPU 时，程序大概率落到 `warp` 软渲染，画面与分支逻辑都会和真机不同。

**信号：反调试恒假或恒真** — 在受控 Wine 环境里 `IsDebuggerPresent` 只取决于启动方式，若脚本用 `winedbg` 拉起，所有相关分支会整体翻转。

**判读：先跑通再逆向** — 能在 Wine 下走到关键分支并抓到输入输出，比在真机上硬跟 anti-debug 省一半时间；跑不通时先分清是环境缺失还是检测命中。

## 核心知识点

### 1. 加载架构：从 PE 到 unixlib

Wine 不是模拟器，而是一套 Win32 兼容实现：`wine` 加载器读取 PE，把导入表解析到自带的 `kernel32`/`ntdll` 实现，再由 `ntdll` 通过 `unixlib`（形如 `ntdll.so` 的 ELF 共享库）转发到 Linux 系统调用。

`wineserver` 是独立进程，负责同步对象（event/mutex/semaphore）、句柄表与注册表持久化；`ntdll` 与它通过 socket 通信，所以 `strace` 只能看到 socket 读写，看不到原始 syscall。

`WINEPREFIX` 是自包含目录：`drive_c` 映射 `C:\`，`dosdevices` 里是 `c:` 之类的符号链接，`user.reg`/`system.reg` 保存注册表，`pfx.lock` 标记正在使用。

```
WINEPREFIX/
  drive_c/                 # C:\ 根
  dosdevices/c: -> ../drive_c
  user.reg                 # HKCU
  system.reg               # HKLM
  pfx.lock
```

理解这层结构的价值在于：所有"路径""注册表查询""版本信息"的返回值都能在 prefix 里找到来源，改文件即改行为。

调试前先确认 prefix 是全新的还是题目预置过的——预置过的 `user.reg` 往往藏着版本伪装、区域设置或 DLL 覆盖项。

### 2. 差异点一：内存与加载基址

`VirtualAlloc` 在 Wine 上最终落到 `mmap`，`MEM_RESERVE` 与 `MEM_COMMIT` 的两段式语义被合并处理：预留区在 `ntdll` 的地址空间管理器里记账，提交时才真正映射。

`VirtualProtect` 请求 `PAGE_EXECUTE_READWRITE` 时，Linux 侧需要 `PROT_EXEC`；启用 `selinux` 或 `PaX` 的发行版会拒绝，表现为 API 返回 `STATUS_ACCESS_DENIED`，而真机成功。

PE 加载基址：Wine 对 `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` 的处理更宽松，不少在 Windows 上会随机化的镜像在 Wine 下固定落在 `0x140000000` 附近。

`TEB`/`PEB` 填充差异：`TEB->ProcessId`、`TEB->ThreadId` 是真实 Linux 线程号，`PEB->OSMajorVersion` 来自 Wine 自身版本而非宿主内核，`PEB->ImageBaseAddress` 可直接读出。

`NtAllocateVirtualMemory` 的 `ZeroBits` 参数在 Wine 上支持不完整，依赖高位对齐的样本会拿到与预期不同的地址；`NtMapViewOfSection` 的节对齐则按 64KB 粒度处理，`SEC_IMAGE` 映射出的可执行节权限由 PE 的 `Characteristics` 决定，忘记设 `IMAGE_SCN_MEM_EXECUTE` 的壳在真机能跑、在 Wine 上会触发 NX。

TLS 回调：`IMAGE_TLS_DIRECTORY` 的 `AddressOfCallBacks` 在 Wine 上由加载器在 `LdrpInitialize` 阶段调用，顺序与 Windows 一致，但回调里若依赖 `kernel32` 尚未初始化的 API 会拿到 `NULL`。

堆实现：`RtlAllocateHeap` 走 Wine 自己的堆管理器（与 `ntdll` 版本相关），`HeapCreate` 的 `HEAP_NO_SERIALIZE`、`LowFragmentationHeap` 行为与 Windows 有细微差别，靠堆布局做利用的题必须先确认 Wine 版本。

`PEB->Ldr` 的双向链表在 Wine 上可用，但节点里的 `FullDllName` 是 `UNICODE_STRING` 且指向 prefix 内的真实路径，遍历时按 `InMemoryOrderLinks` 走更稳。

这些差异直接冲击"硬编码地址""偏移计算"类题目：同一份 shellcode 在 Wine 下的落点可能与题解给出的地址不同，必须先算基址再做重定位。

### 3. 差异点二：调试与反调试

`IsDebuggerPresent` 读 `PEB->BeingDebugged`，Wine 只在通过 `winedbg` 启动时才置位；直接 `wine app.exe` 时为 0，因此该检测在 Wine 下天然失效。

`NtQueryInformationProcess` 的 `ProcessDebugPort`（0x07）在 Wine 上恒返回 0，`ProcessDebugFlags`（0x1F）返回 1，与"被调试时非零"的真机语义相反，是经典误判点。

`OutputDebugString` 在 Wine 下写入 `WINEDEBUG` 通道，配合 `+debugstr` 可以直接看到明文；真机上则需要 DBWin 监听器才能接收。

SEH：Wine 用 `__wine_set_unhandled_exception_filter` 接管未处理异常，`SetUnhandledExceptionFilter` 的注册与调用顺序与 Windows 基本一致，但栈展开依赖 `.eh_frame` 而非 `pdata`，手工构造的异常链常失败。

`NtSetInformationThread` 的 `ThreadHideFromDebugger`（0x11）在 Wine 上被忽略，反调试样本会误以为"隐藏成功"而继续执行。

硬件断点：Wine 通过 `ptrace` 管理 DR0–DR3，`GetThreadContext` 能读写调试寄存器，但对 DR 的修改在子线程上可能丢失，多线程样本的硬件断点会漏；`NtQueryInformationThread`（`ThreadBasicInformation`）返回的 `TebBaseAddress` 是 Wine 侧 TEB，字段布局与 Windows 对齐，但 `Teb->LastErrorValue` 的维护时机略有差异。

异常分发：`AddVectoredExceptionHandler` 在 Wine 上先于 SEH 链被调用，注册顺序是后进先出，`CONTINUE_EXECUTION` 的语义与 Windows 相同，可以放心作为 hook 点。

`OutputDebugString` 之外的 `DbgPrint` 不走 Win32 路径，Wine 的 `ntdll` 有独立实现，抓日志时两个通道都要开。

时间检测：`GetTickCount` 在 Wine 上是 `clock_gettime(CLOCK_MONOTONIC)` 的毫秒截断，分辨率高于真机的 15.6ms，`rdtsc` 差值检测容易误报。

### 4. Proton 层：steamrt 与 DXVK

Proton 是 Wine 的发行版封装：`steamrt`（Steam Linux Runtime）提供容器化的 `soldier`/`sniper` 运行时，`proton` 脚本在容器内设置 `WINEPREFIX` 与 `STEAM_COMPAT_*` 环境变量后调用 `wine`。

图形栈上，`DXVK` 提供 `d3d11.dll`/`dxgi.dll` 的 PE 前端与 `.so` 后端，`d3d11.dll` 内部把 D3D11 调用翻译成 Vulkan；`VKD3D-Proton` 同理处理 D3D12。

`WINEDLLOVERRIDES` 是覆盖入口：`d3d11=n,b` 表示优先 builtin 再 native，`d3d11=n` 强制原生。逆向时若样本自带 `d3d11.dll`，要判断是正常分发还是 DLL 劫持。

交换链：`dxgi.dll` 的 `IDXGISwapChain::Present` 在 DXVK 里被翻译成 `vkQueuePresentKHR`，若样本用 `Present` 的返回码判断渲染状态，无窗口环境下会一直拿到 `DXGI_STATUS_OCCLUDED`。

运行时容器：`pressure-vessel` 负责把宿主路径挂进 `steamrt` 容器，`/usr/share/vulkan` 与显卡驱动必须显式放行，否则 `d3d11` 初始化成功但 `vkCreateDevice` 失败。

.NET 分支：Wine 的 `mscoree` 走 `mono` 兜底，与 Windows 的 CLR 在 JIT 行为、异常类型名上有差别，托管样本优先用 `dnSpy` 静态还原而不是在 Wine 里动态跟。

`WINEDLLOVERRIDES` 同时影响加载顺序与签名校验：设成 `n` 后 Wine 不再检查 PE 的 `WIN_CERTIFICATE`，题目若靠证书校验做保护，这个开关会直接绕过。

Anti-cheat 直接失败的原因很直接：`EasyAntiCheat`/`BattlEye` 依赖内核驱动与 `NtQuerySystemInformation` 的精确语义，Wine 不实现内核态，加载即报错。

对 CTF 的意义：若题目来自游戏样本，先把反作弊相关分支关掉，否则在 Wine 下连主逻辑都进不去；优先 patch 驱动检测而不是死磕环境。

### 5. 工具链取舍

`winedbg`：Wine 自带，支持 `--gdb` 把 GDB 挂到 PE 进程上，能看 PE 符号与源码级断点；缺点是命令界面老旧，多线程下容易卡死。

原生 `gdb`：`gdb --pid` 可以直接 attach 到 wine 进程，看到的是 ELF 视图（`ntdll.so`、`kernel32.so`），PE 代码位于匿名映射区，需要自己算基址。

`x64dbg`：在 Wine 下可运行但依赖 `dbghelp`/`DIA`，栈回溯与内存断点不稳定；仅在必须复现 Windows 调试器行为时使用。

`IDA` 远程调试：通过 `winedbg --gdb` 暴露的 gdbstub 接入，比直接 attach 稳定，适合需要反编译视图的场景。

`Frida`：`frida-server` 是 Linux ELF，无法注入 Wine 的 PE 进程；替代方案是写 `unixlib` 或把 agent 编成 PE 再注入，成本高，一般直接改 `ntdll` 打日志更快。

`ltrace`/`strace`：对 PE 层无效，只能在 `unixlib` 边界看到 `ntdll.so` 的导出调用，配合 `WINEDEBUG=+relay` 才有意义。

`gdb` 插件：`pwndbg`/`gef` 假定目标是 ELF，对 PE 的 `argc`/`argv` 与栈布局解析会出错，必要时用 `--nx` 关掉自动加载，只保留原生 `info registers`。

`rr` 记录回放：只能记录 Linux 进程，Wine 进程录下来后 PE 侧地址全部变成 `mmap` 匿名区，回放价值有限；需要确定性复现时改用 `WINEPREFIX` 快照。

QEMU 用户态：`qemu-x86_64` 可跨架构跑 Linux ELF，但对 PE 无解；跨架构场景应走 `box64` 或真机。

### 6. 实战判断：行为差异的常见来源

版本伪造：`GetVersion`/`GetVersionEx` 在 Wine 上返回 Wine 报告的系统版本，若样本用 `RtlGetVersion` 绕过，需要去 prefix 里看 `Version` 键的真实值。

路径分隔符：`GetTempPath` 返回 `C:\users\<user>\Temp\`，Wine 映射到 `$WINEPREFIX/drive_c/users/...`；硬编码 `C:\` 的样本在大小写敏感文件系统上可能失败。

时间与随机：`CryptGenRandom` 在 Wine 上走 `/dev/urandom`，输出与真机不同，依赖固定随机序列的题会直接崩。

硬件信息：`GetSystemInfo` 的核数、`GlobalMemoryStatusEx` 的内存来自宿主，容器里常是 1 核 2G，容易触发样本的"低配分支"。

图形回退：无 GPU 时 `D3D11CreateDevice` 返回 `DXGI_ERROR_UNSUPPORTED`，样本若未处理会直接退出；`LIBGL_ALWAYS_SOFTWARE=1` 可救。

字符串：`GetComputerName`、`GetUserName` 返回容器内的主机名与 `root`，依赖"机器名等于某值"的授权逻辑在容器里必然失败，需要先改 prefix 里的环境。

`CompareString`/`LCMapString`：Wine 依赖 `libicu` 或内置表，中文区域下的排序与大小写折叠可能与真机不同，做字符串比较型 flag 校验时要小心。

策略：先在 Wine 里跑通主流程并记录所有失败点，再决定是 patch 检测还是上真机；真机只用于验证"Wine 下确实走不通"的分支。

## 攻击链与解题流程

### Step 1：判定运行环境归属

**目的**：确认样本该在 Wine 下跑还是必须上 Windows，避免在错误环境里跟死循环。

**命令**：`file app.exe`、`objdump -p app.exe | grep -i dll`、`grep -r "wine\|proton" .`。

**失败分支**：若既无 PE 头又无 wine 脚本，回到普通 PE 逆向流程，不要强行套用本文。

### Step 2：建干净 prefix 并首次运行

**目的**：拿到可控基线，区分"程序自身 bug"与"环境缺失"。

**命令**：`export WINEPREFIX=$PWD/pfx && wineboot -u && WINEDEBUG=+relay wine app.exe 2>&1 | tail -50`。

**失败分支**：缺 `msvcp`/`vcruntime` 时先用 `winetricks` 装运行库；`winetricks` 不可用则从题目附件里找随附 DLL。

### Step 3：定位版本与反调试分支

**目的**：找出 `160000` 之类的版本比较点，以及所有 `IsDebuggerPresent` 调用。

**命令**：`objdump -d app.exe | grep -B4 -A8 "call.*IsDebuggerPresent"`，配合 `WINEDEBUG=+debugstr` 观察命中。

**失败分支**：导入表被混淆时改用 `rabin2 -i app.exe` 或 IDA 的交叉引用；仍找不到就上 `Frida` 的 PE 注入方案。

### Step 4：patch 或 hook 掉检测

**目的**：让主逻辑在 Wine 下走通，同时保留可回滚的原始副本。

**命令**：`cp app.exe app.orig && python3 -c "d=bytearray(open('app.exe','rb').read()); d[0x1234]=0x90; open('app_patched.exe','wb').write(d)"`。

**失败分支**：patch 破坏了 PE 校验和时用 `pefile` 重算，或改在运行时 hook `ntdll` 导出。

### Step 5：在 Wine 内完成动态验证

**目的**：确认输入输出、算法与题解一致，再回头做静态还原。

**命令**：`winedbg --gdb app_patched.exe` 后接 `gdb -ex "target remote :1234"`，或直接 `WINEDEBUG=+relay` 看调用序列。

**失败分支**：`winedbg` 卡死时改用 `gdb --pid`，并在 `mmap` 区里按 PE 基址 + RVA 下断点。

## 常见变体与绕过

1. **变体：静态链接的 MinGW 程序** → 导入表极简，`ntdll` 调用少；应对是直接看 `main` 附近的 `__mingw` 初始化，别指望 `kernel32` 断点。
2. **变体：.NET 单文件发布** → PE 里只有 `mscoree` 引导；应对是先 `dotnet` 解包再用 `ILSpy`，Wine 的 `mono` 只做兜底。
3. **变体：自解压壳** → 入口点先 `VirtualAlloc` 再 `memcpy`；应对是在 `VirtualProtect` 的 `PAGE_EXECUTE_*` 处下断，dump 出真实镜像。
4. **变体：DLL 侧加载** → 主程序只做 `LoadLibrary`；应对是把 `WINEDLLOVERRIDES` 设成 `n`，确认加载的是题目给的 DLL 而非 builtin。
5. **变体：反调试多层嵌套** → `IsDebuggerPresent` 之外还有 `NtQueryInformationProcess` 与时间差；应对是逐层 patch 并记录每层的返回值，不要一次改完。
6. **变体：依赖注册表授权** → 启动时读 `HKLM\Software\...` 的序列号；应对是直接编辑 prefix 里的 `system.reg`，比 patch 更快。
7. **变体：图形界面阻塞** → 主逻辑在窗口消息循环里；应对是 `xvfb-run` 起虚拟显示，或用 `wine` 的 headless 模式。
8. **变体：样本分裂成父子进程** → 父进程只做校验、子进程跑主逻辑；应对是 `WINEDEBUG=+process` 观察 `CreateProcess` 参数，再单独对子进程下断。

## 工具与脚本模板

- wine：加载 PE 并运行，`WINEPREFIX` 控制隔离环境。
- wineboot：初始化 prefix，等价于首次登录时生成注册表与目录树。
- winedbg：Wine 自带调试器，`--gdb` 暴露 gdbstub。
- winetricks：安装运行库与字体，解决 `msvcp`/`vcruntime` 缺失。
- DXVK：D3D11 到 Vulkan 的翻译层，排查图形分支时用。
- VKD3D-Proton：D3D12 到 Vulkan 的翻译层，与 DXVK 配套。
- pefile：Python 侧解析 PE 头、导入表、重算校验和。
- rabin2：radare2 的二进制信息工具，快速列导入导出与节表。
- x64dbg：Windows 调试器，Wine 下仅作行为对照。
- IDA：反编译与远程调试，配合 gdbstub 使用。
- Frida：动态插桩，需自行解决 PE 注入路径。
- box64：跨架构运行 x86-64 程序，替代 QEMU 用户态。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 程序启动即退出，无输出 | 缺 `msvcp140`/`vcruntime140` | `winetricks vcrun2019` 后重跑 |
| `IsDebuggerPresent` 分支异常 | 用 `winedbg` 启动导致 `BeingDebugged` 置位 | 改用 `wine` 直接启动 |
| `VirtualProtect` 返回拒绝 | 宿主开启 `selinux`/`PaX` 禁止 `PROT_EXEC` | 换 prefix 或临时关策略 |
| 地址与题解对不上 | Wine 关闭了 PE 的 ASLR 随机化 | 先读 `PEB->ImageBaseAddress` 再算偏移 |
| 图形程序黑屏退出 | 无 GPU 且未处理 `DXGI_ERROR_UNSUPPORTED` | 设 `LIBGL_ALWAYS_SOFTWARE=1` |
| `CryptGenRandom` 结果不同 | Wine 走 `/dev/urandom`，非 Windows 算法 | 用固定种子重放或 hook 该调用 |

**验证要点一**：`WINEPREFIX` 必须是全新目录，复用旧 prefix 会带入历史注册表，导致版本判断漂移。

**验证要点二**：patch 前后各跑一次并 diff 输出，确认改动只影响目标分支。

**验证要点三**：所有 `NtQueryInformationProcess` 调用点都要单独确认返回值，不能假设与 Windows 一致。

**验证要点四**：涉及图形时先跑 `vulkaninfo` 确认后端可用，再判断是逻辑问题还是渲染问题。

**验证要点五**：跨机器复现时记录 Wine 版本与 prefix 来源，版本差异本身就可能改变分支走向。

## 进阶方向

1. 阅读 Wine 源码中 `dlls/ntdll/unix/` 的实现，理解 `unixlib` 的调用约定与参数封送。
2. 研究 `wineserver` 的协议，尝试自己写客户端读取句柄表。
3. 分析 `DXVK` 的 `d3d11` 前端如何把状态对象映射到 Vulkan 管线，用于识别图形侧埋点。
4. 学习 `VKD3D-Proton` 的着色器转换流程，处理 D3D12 样本。
5. 掌握 `box64` 的 dynarec 与 native 库混合模式，应对跨架构题目。
6. 研究 `Proton` 的 `steamrt` 容器隔离，理解环境变量对行为的影响。
7. 对比 `Wine` 与 `Windows` 的 `SEH` 展开差异，用于异常流混淆的还原。
8. 关注 `FEX-Emu` 等新方案在 ARM 宿主上的表现，作为跨架构备选。

## 参考来源

- Wine 官方文档（Developer Guide 与 `winebuild` 手册）
- Wine 源码仓库中的 `dlls/ntdll` 与 `dlls/kernel32` 实现
- Proton 项目仓库说明与 `steamrt` 运行时文档
- DXVK 项目文档与 `d3d11` 翻译层设计说明
- VKD3D-Proton 项目文档
- 《Windows 核心编程》中关于 `PEB`/`TEB` 与异常处理的章节
