---
title: "CTF Reverse - .NET CLR Hosting 加载"
categories: ["reverse"]
topics:
  - "CLR Hosting 接口链与运行时启动"
  - "托管程序集的内存加载路径"
  - "与原生 loader 的内存和模块差异"
  - "CLR ETW、AMSI 与镜像加载检测面"
  - "AppDomainManager 与环境变量旁路"
signals:
  - "原生 PE 导入 mscoree.dll，或进程里出现 clr.dll/clrjit.dll 但没有托管主模块"
  - "内存中发现 MZ 头与 BSJB 元数据签名，磁盘上找不到对应文件"
  - "ETW 出现 AssemblyLoad/ModuleLoad，而 Sysmon 事件 7 没有对应镜像加载"
  - "EXE 同目录出现 app.exe.config，含 appDomainManagerAssembly/appDomainManagerType"
  - "命令行或环境变量出现 COMPLUS_Version、COR_PROFILER 等 CLR 相关键"
  - "进程主模块的入口跳转到 mscoree!_CorExeMain（托管 PE 的 native stub）"
  - "32 位宿主进程加载 AnyCPU/64 位程序集失败并报 BadImageFormatException"
  - "Defender 事件 1116/1117 与某次 Assembly.Load 时间点重合"
load_when: "样本是原生 EXE 却加载 CLR、内存里出现 BSJB/MZ 但无落盘程序集，或需要判断 CLR Hosting 与 AppDomainManager 路径的检测面时加载本文。"
---

# CTF Reverse - .NET CLR Hosting 加载

> **适用版本**：Windows 11 24H2（26100）；.NET Framework 4.8/4.8.1（系统组件）、.NET 8/10 的 hostfxr 路径作对比（CoreCLR 无完整 AppDomain）
> **最后更新**：2026-12-14
> **覆盖**：CLR Hosting 接口链、Assembly.Load(byte[]) 内存加载、ETW/AMSI 检测面、AppDomainManager 环境旁路；不覆盖 .NET 反序列化漏洞利用与托管代码逆向基础
> **参考**：Microsoft CLR Hosting Interfaces、CLR ETW Events、Assembly.Load 文档、MITRE ATT&CK T1620
> **边界**：与 `knowledge/pwn-clr-dotnet.md` 的分工：该文讲 CLR 内部结构与托管漏洞利用，本文只讲宿主加载路径与检测面；与 `knowledge/misc-windows-appdomainmanager.md` 的分工：该文讲 AppDomainManager 注入细节，本文只把它作为变体一句话带过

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

CLR Hosting 的核心矛盾是“进程看起来是原生程序，实际执行的是托管代码”。判断顺序应为：先看主模块是不是托管 PE，再看进程有没有加载 CLR，最后看程序集从哪来。

1. **主模块导入 mscoree.dll** → 该 EXE 是托管程序集（入口为 `_CorExeMain` 的 native stub），不是宿主 → `dumpbin /imports app.exe | findstr /i mscoree`；若同时存在 `BSJB`，直接按托管样本处理。
2. **主模块无 mscoree 导入，但进程加载了 clr.dll** → 原生宿主通过 `CLRCreateInstance` 启动 CLR → `listdlls -p <pid> | findstr /i "clr mscoree"`；这是本文的主场景。
3. **内存出现 `MZ` 后接 `PE\0\0`，且元数据以 `BSJB` 开头，磁盘无对应文件** → 程序集以 byte[] 形式加载 → `pe-sieve /pid <pid>`、`strings -a -el dump.bin | grep BSJB`。
4. **Sysmon 事件 7 只有 clr.dll/mscoree.dll，没有业务程序集** → 内存加载的程序集不会产生 image load 事件 → 用 ETW `Microsoft-Windows-DotNETRuntime` 的 AssemblyLoad 补位。
5. **EXE 同目录有 `app.exe.config` 且含 `appDomainManagerAssembly`/`appDomainManagerType`** → AppDomainManager 注入，托管代码在默认域创建前执行 → `Get-Content app.exe.config`，并核对文件写入时间与签名。
6. **进程环境块含 `COMPLUS_Version`、`COMPLUS_ProfAPI_*` 或 `COR_PROFILER`** → 运行时版本选择或 profiler 注入被环境变量改写 → `Get-Process` 拿不到环境块时用 Process Explorer 的 Environment 页。
7. **32 位进程加载失败并抛 `BadImageFormatException`** → 宿主与程序集位数/ABI 不匹配 → 用 `corflags` 或脚本读 COR20 的 `32BITREQUIRED`/`ILONLY`。
8. **Defender 事件 1116/1117 与某次程序集加载时间重合** → AMSI 在内存程序集路径上被触发 → `Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational"` 过滤 1116/1117。
9. **进程创建链出现 `InstallUtil.exe`、`msbuild.exe`、`regasm.exe`** → 合法 .NET 工具被当作宿主加载程序集（LOLBIN 路径）→ 看命令行参数是否指向非标准目录的程序集。

## 核心知识点

### CLR Hosting 的三段式接口链

原生程序要启动 CLR，必须先拿到 `ICLRMetaHost`，再枚举/选择运行时，最后取到 `ICorRuntimeHost` 并 `Start`。这条链的每一步都有对应的导出函数与 CLSID/IID，断点位置也由此确定。

```text
CLRCreateInstance(CLSID_CLRMetaHost, IID_ICLRMetaHost)          -> ICLRMetaHost
ICLRMetaHost->GetRuntime(L"v4.0.30319", IID_ICLRRuntimeInfo)    -> ICLRRuntimeInfo
ICLRRuntimeInfo->GetInterface(CLSID_CorRuntimeHost, IID_ICorRuntimeHost)
ICorRuntimeHost->Start()
ICorRuntimeHost->GetDefaultDomain()                             -> _AppDomain
```

`ICLRRuntimeInfo::GetInterface` 还支持 `CLSID_CLRRuntimeHost`（legacy `ICLRRuntimeHost`），后者提供 `ExecuteInDefaultAppDomain`，要求目标方法签名严格为 `static int Method(string)`，返回值经 HRESULT 传出。参数不匹配时返回 `0x80131513` 一类错误，这是判断“入口签名对不对”的最快方式。`CLRCreateInstance` 由 `mscoree.dll` 导出，因此宿主进程必然加载 mscoree，这一点在模块列表里藏不住。

版本选择上，`.NET Framework 4.x` 共用 `v4.0.30319` 运行时目录，2.0/3.5 是 `v2.0.50727`；`ICLRMetaHost::EnumerateInstalledRuntimes` 能列出机器上装了哪些。宿主可以指定 `COMPLUS_Version` 强制版本，这也是检测点之一。

### 内存程序集加载的三条路径

第一条是 `ICorRuntimeHost::GetDefaultDomain` 拿到 `_AppDomain` 后经 IDispatch 调 `Load(byte[])`；第二条是托管侧 `Assembly.Load(byte[])`，通常在已有一小段托管引导代码时使用；第三条是 `AppDomain.CreateDomain` 后 `CreateInstanceFromAndUnwrap`，它需要文件路径，属于“半落地”。

`Assembly.Load(byte[])` 的关键后果是：程序集以 PE 镜像的字节形式存在于托管堆，不是 `MEM_IMAGE` 映射，因此没有 image load 事件、没有磁盘文件、也没有正常的模块路径。JIT 之后代码页是 RW→RX 两次映射（现代 CLR 的 W^X），不会留下 RWX 页，靠“找 RWX”并不可靠。

```text
# 内存取证时按顺序找：MZ -> PE 头 -> 元数据 BSJB -> #~ 流
# 只做定位，不执行任何字节
```

`ExecuteInDefaultAppDomain` 的限制反而成了指纹：它只能调用默认域里签名为 `int(string)` 的静态方法，调用栈干净、参数只有一个字符串，适合“传一个路径/URL 进去”的极简引导。看到这种形态，优先怀疑 `ICLRRuntimeHost` 路径。

### 与非托管 loader 的差别

内存布局上，托管程序集不以模块形式映射，`VirtualQuery` 看到的是 `MEM_PRIVATE` 的托管堆页；而反射加载的非托管 PE 通常以 `MEM_IMAGE` 或 `MEM_PRIVATE`+`PAGE_EXECUTE_READWRITE` 出现。模块列表上，宿主只多了 `mscoree.dll`、`clr.dll`、`clrjit.dll`，业务程序集不在其中。

线程上，CLR 会启动自己的 GC 线程、JIT 线程与 finalizer 线程，线程起始地址落在 `clr.dll` 范围内；这是“原生进程里为什么有一堆 clr.dll 线程”的直接解释。若宿主是 32 位而系统是 64 位，还会看到 WOW64 相关模块。

行为上，托管代码的 API 调用最终仍落到 `kernel32`/`ntdll`，但调用栈中间会穿插 `clr.dll` 的 JIT 辅助与 `System.Private.CoreLib`/`mscorlib` 帧。用 API Monitor 抓 `CreateFileW` 时，看调用栈里有没有 `clr.dll`，比看导入表更直接。

### 检测面：ETW、AMSI 与镜像加载

CLR 自带 ETW provider `Microsoft-Windows-DotNETRuntime`，`LoaderKeyword`（0x8）打开后会吐 `AssemblyLoad`、`ModuleLoad`、`AppDomainLoad` 等事件。它与 Sysmon 事件 7 的分工是：镜像加载看“文件映射”，CLR ETW 看“程序集对象”，内存程序集只有后者能看见。事件 ID 随运行时版本浮动，规则应按 provider + 事件名而不是硬编码 ID。

```powershell
logman start clrtrace -p "Microsoft-Windows-DotNETRuntime" 0x8 0x5 -o clr.etl -ets
# 复现后
logman stop clrtrace -ets
tracerpt clr.etl -o clr.xml -of XML
```

AMSI 方面，.NET Framework 4.8 起 CLR 在内存程序集加载路径上与已注册的 AMSI provider 有交互，是否真正扫描取决于宿主与 AV 注册状态（以实测为准）。因此“`Assembly.Load(byte[])` 一定免杀”是过时结论；反过来，“一定被拦”也不成立，必须用目标环境的 Defender 版本验证。

镜像加载层面，`clr.dll` 被非托管进程加载本身就是强信号：正常桌面软件很少在非 .NET 主模块里启动 CLR。EDR 常把“主模块无 CLR 头 + 加载 clr.dll + 首次外联”作为组合规则。

### AppDomainManager 与环境变量旁路

AppDomainManager 走的是配置文件：`app.exe.config` 的 `<runtime>` 下写 `appDomainManagerAssembly` 与 `appDomainManagerType`，CLR 在创建默认域时先实例化该类型，从而在业务代码之前执行。它需要落一个 config 文件，属于“半落地”，文件本身与 EXE 的修改时间差、签名覆盖范围都是取证点。细节见 `knowledge/misc-windows-appdomainmanager.md`，本文不重复。

环境变量旁路主要有两类：`COMPLUS_Version` 影响运行时选择；`COR_PROFILER`/`COR_PROFILER_PATH` 让 CLR 在启动时加载指定 profiler DLL，这是“ETW/APM 式”注入的合法机制被滥用。两者都会出现在进程环境块里，但默认审计不记录环境块，需要 Process Explorer 或 EDR 的 process context 遥测。

```powershell
# 只看当前进程，不要对未知样本直接运行
[Environment]::GetEnvironmentVariables() | Format-Table -AutoSize
```

### 时效性：当前版本窗口与失效分层

- **依赖窗口**：.NET Framework 4.8.1 是最后一代 Framework（Windows 11 26100 自带），CLR Hosting 接口自 4.x 起未变；.NET 8（2023-11）/9（2024-11）/10（2025-11）走 `nethost`/`hostfxr`，是另一条链。
- **当前状态**：`CLRCreateInstance` 路径“可用”，没有任何系统策略默认禁止原生进程启动 CLR；`Assembly.Load(byte[])` “条件可用”，受 AMSI 与 EDR 订阅面影响；`AppDomainManager` 仅 Framework “可用”，CoreCLR 无完整 AppDomain，该路径在 .NET 5+ 上失效。
- **失效原因**：.NET Core/5+ 移除 AppDomain 隔离后，AppDomainManager 注入不再通用；同时 Defender 对内存程序集的 AMSI 覆盖与 CLR ETW 订阅在 2024 年后更普遍，纯内存加载不再是盲区（覆盖率随版本与策略变化，未逐版本验证）。
- **近 24 个月变化（2024–2026）**：.NET 9/10 继续推进 single-file/AOT，hostfxr API 保持稳定；Framework 4.8.1 只出安全更新，行为不变；EDR 侧对 `clr.dll` 加载与非托管宿主组合的规则更成熟，但误报仍来自合法的 profiler/APM 产品。
- **检测面残留**：即使程序集被加密，`mscoree.dll`/`clr.dll` 的模块加载、CLR ETW 的 provider 启用记录、以及进程线程起始地址落在 `clr.dll`，都仍然可查。

## 攻击链与解题流程

### Step 1：判定宿主类型与运行时版本

**目的**：区分“托管 PE”与“原生宿主”，并确定是 Framework 还是 CoreCLR。

**命令**：
```bash
python pe_clr_check.py sample.exe
dumpbin /imports sample.exe | findstr /i "mscoree hostfxr coreclr"
strings -a sample.exe | findstr /i "v4.0.30319"
```

**失败分支**：导入表为空但进程仍加载 CLR，说明 mscoree 是 `LoadLibrary` 动态取的；改在 `LoadLibraryExW`/`GetProcAddress` 下断，或在模块列表里等 mscoree 出现。

### Step 2：抓 CLR ETW，确认程序集加载

**目的**：在无文件、无镜像加载的情况下证明“有程序集被加载”，并拿到名字与 AppDomain。

**命令**：
```powershell
logman start clrtrace -p "Microsoft-Windows-DotNETRuntime" 0x8 0x5 -o clr.etl -ets
# 触发样本行为后
logman stop clrtrace -ets
tracerpt clr.etl -o clr.xml -of XML
```

**失败分支**：ETW 无事件，可能是 provider 未启用或会话冲突；`logman query -ets` 查现有会话，换 provider GUID 直连；若 EDR 已占用同一 provider，改用 `wpr -start` 的 .NET profile 或直接读 EDR 遥测。

### Step 3：定位加载点并 dump 程序集

**目的**：在 `Assembly.Load`/`_AppDomain.Load` 返回处拿到内存中的 PE 字节。

**命令**：
```text
x64dbg: bp mscoree.CLRCreateInstance
x64dbg: bp clr.dll!AssemblyNative::Load  (符号可用时)
pe-sieve /pid <pid> /out .\dump
```

**失败分支**：断点命中但缓冲区已加密，说明加载前才解密；在 `Load` 返回后对返回值（`Assembly` 对象）用 ClrMD 读 `Location`/`RawAssembly`，或按 `BSJB` 在托管堆搜索。

### Step 4：静态分析 dump 出的程序集

**目的**：恢复入口、配置与第二阶段，判断是否需要继续动态。

**命令**：
```bash
strings -a -n 6 dump.bin | grep -E "BSJB|https?://|\.config" | head
# dnSpy/ILSpy 打开 dump 出的 PE；或用 dnfile 读 #~ 流
```

**失败分支**：dnSpy 报“无效的元数据”，说明 dump 起点错了（从 `BSJB` 往前找 `MZ`，按 PE 头重切）；仍失败则用 ClrMD 直接在活进程里枚举模块与程序集。

### Step 5：归因并固化检测

**目的**：把宿主路径、加载路径、落地物与检测事件对应起来，形成可回归结论。

**命令**：
```powershell
Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 50 |
  Where-Object Id -in 1116,1117 | Format-List TimeCreated, Id, Message
Get-AuthenticodeSignature .\app.exe | Format-List Status, SignerCertificate
```

**失败分支**：日志被清或未开，转用 Sysmon/EDR 的模块加载与网络事件，并用文件哈希与签名时间做时间线重建。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| `ExecuteInDefaultAppDomain` | 只需传一个字符串参数 | 调用栈最干净，要求 `int(string)` 签名 | 签名不符即失败；入口参数单一 |
| `_AppDomain.Load(byte[])` | 已有 `_AppDomain` 指针 | 走 IDispatch，兼容性好 | 需 COM 调用样板；AMSI 可能介入 |
| `CreateDomain`+`CreateInstanceFromAndUnwrap` | 程序集可落盘 | 需要文件路径，落地明显 | 文件与 Zone.Identifier 可查 |
| AppDomainManager 注入 | Framework、可写 EXE 目录 | 在默认域创建前执行 | 需 config 文件；细节见边界卡 |
| `CorBindToRuntimeEx` | 兼容旧运行时 | 已废弃但仍可用 | 导入/调用特征明显 |
| `ICLRRuntimeHost`（legacy） | 只需执行入口 | 仅默认域、无 `_AppDomain` | 与 4.x 新接口并存时可疑 |
| 托管 PE 的 `_CorExeMain` stub | 把宿主伪装成普通托管程序 | 主模块直接是程序集 | 导入 mscoree 即暴露 |
| `nethost`/`hostfxr` | .NET Core/5+ | 需 runtimeconfig.json 与 hostfxr | 导入 nethost/hostfxr，路径固定 |
| 合法 .NET 工具作宿主 | 目标装有 InstallUtil/msbuild | 白名单进程加载任意程序集 | 命令行与父进程链可疑 |
| 加载后 `EntryPoint.Invoke` | 绕过默认域入口限制 | 可用反射调任意签名入口 | 反射调用栈与 ETW 仍可见 |

## 工具与脚本模板

- **Process Monitor**：过滤进程名看文件/注册表；重点看 `app.exe.config`、临时目录与程序集路径。
- **API Monitor**：抓 `LoadLibraryExW`、`CLRCreateInstance`、`CreateFileW`，看调用栈是否含 `clr.dll`。
- **x64dbg**：断 `mscoree.CLRCreateInstance`、`clr.dll` 导出；配合 Scylla 修 dump 导入。
- **WinDbg + SOS**：`!dumpdomain`、`!dumpassembly`、`!clrstack`；适合活进程取证。
- **dotnet-dump**：CoreCLR 侧的 `collect`/`analyze`，Framework 不适用。
- **ClrMD（Microsoft.Diagnostics.Runtime）**：用 C#/PowerShell 枚举 AppDomain、Assembly、模块与堆对象。
- **pe-sieve**：`/pid` 扫内存中的 PE 与 shellcode，能抓 `MEM_PRIVATE` 的程序集镜像。
- **HollowsHunter**：批量扫描进程，适合在多个宿主里找同一份内存程序集。
- **Sysmon**：事件 1/7/11 建立进程、镜像、文件时间线；事件 7 不含内存程序集，需 ETW 补。
- **logman / wpr**：启用 `Microsoft-Windows-DotNETRuntime` 会话，抓 AssemblyLoad。
- **dnSpy / ILSpy**：反编译 dump 出的程序集，支持调试托管代码。
- **dnfile（Python）**：解析 `#~`/`#Strings` 流，适合批量提取类型与方法名。
- **CFF Explorer**：看 COR20 头、Flags、入口 token，快速判 ILONLY/NATIVE_ENTRYPOINT。
- **pestudio**：静态评分与 CLR 头识别，适合第一轮 Triage。
- **sigcheck**：`-a -q` 看签名与版本资源；宿主签名有效不代表加载的程序集可信。
- **Frida**：hook `Assembly.Load` 与 `LoadLibraryExW`，在脚本层打印参数（实验环境）。

```python
#!/usr/bin/env python3
# pe_clr_check.py —— 只读体检：区分托管程序集与 CLR 宿主，校验 COR20/元数据
# 用法: python pe_clr_check.py app.exe
import struct
import sys

FLAGS = {0x1: "ILONLY", 0x2: "32BITREQUIRED", 0x8: "STRONGNAMESIGNED",
         0x10: "NATIVE_ENTRYPOINT", 0x10000: "TRACKDEBUGDATA"}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def sections(d, opt, n, optsz):
    """返回 (VA, VirtualSize, RawPtr, RawSize)"""
    out = []
    for i in range(n):
        h = opt + optsz + i * 40
        vsize, va, rsize, raw = struct.unpack_from("<IIII", d, h + 8)
        out.append((va, vsize, raw, rsize))
    return out


def rva2off(rva, secs):
    for va, vsize, raw, rsize in secs:
        if va <= rva < va + max(vsize, rsize):
            return raw + (rva - va)
    return None


def import_dlls(d, opt, secs, plus):
    dd = opt + (112 if plus else 96)
    rva = u32(d, dd + 8)
    off = rva2off(rva, secs) if rva else None
    out = []
    while off is not None:
        name_rva = u32(d, off + 12)
        if name_rva == 0:
            break
        no = rva2off(name_rva, secs)
        if no is None:
            break
        end = d.find(b"\x00", no)
        out.append(d[no:end].decode("latin-1", "replace"))
        off += 20
    return out


def main(path):
    d = open(path, "rb").read()
    if len(d) < 0x40 or d[:2] != b"MZ":
        print("[-] 不是 MZ 文件")
        return 1
    pe = u32(d, 0x3C)
    if d[pe:pe + 4] != b"PE\x00\x00":
        print("[-] PE 签名缺失")
        return 1

    nsec = u16(d, pe + 6)
    optsz = u16(d, pe + 20)
    opt = pe + 24
    plus = u16(d, opt) == 0x20B
    secs = sections(d, opt, nsec, optsz)
    dlls = import_dlls(d, opt, secs, plus)

    # 数据目录 14 = COM Descriptor（COR20）
    dd = opt + (112 if plus else 96)
    nrv = u32(d, opt + (108 if plus else 92))
    com_rva = com_size = 0
    if nrv >= 15:
        com_rva, com_size = struct.unpack_from("<II", d, dd + 14 * 8)

    print(f"[+] 文件: {path}  PE32+: {plus}  导入: {', '.join(dlls) or '（无）'}")
    if not com_rva or not com_size:
        print("[=] 无 COR20 头：原生 PE，可能是 CLR 宿主（看是否导入 mscoree）")
        if any("mscoree" in x.lower() for x in dlls):
            print("[=] 导入 mscoree：更可能是托管 PE 的 stub，检查入口跳转")
        return 0

    off = rva2off(com_rva, secs)
    if off is None:
        print("[-] COR20 RVA 无法映射，文件可能被截断")
        return 1

    cb = u32(d, off)
    major, minor = u16(d, off + 4), u16(d, off + 6)
    meta_rva, meta_size = struct.unpack_from("<II", d, off + 8)
    flags = u32(d, off + 16)
    token = u32(d, off + 20)
    meta_off = rva2off(meta_rva, secs) if meta_rva else None
    bsjb = meta_off is not None and d[meta_off:meta_off + 4] == b"BSJB"

    print(f"[+] COR20: cb={cb} 运行时=v{major}.{minor} 元数据={meta_size} 字节 BSJB={bsjb}")
    print(f"[+] Flags: {', '.join(v for k, v in FLAGS.items() if flags & k) or '无'}")
    print(f"[+] 入口 token: 0x{token:08X}（NATIVE_ENTRYPOINT 时是 RVA）")
    print("[=] 判定: 托管程序集" if bsjb else "[=] 判定: COR20 存在但元数据异常，疑似裁剪/加壳")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else print("用法: python pe_clr_check.py <pe>"))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 导入表没有 mscoree 就认为不是 CLR 宿主 | mscoree 可由 `LoadLibrary` 动态加载 | 进程模块列表查 mscoree/clr，或在 `LoadLibraryExW` 下断 |
| 搜不到 `BSJB` 就判“没有托管代码” | 程序集加密/压缩，加载时才解密 | 在 `Assembly.Load` 返回后 dump，或按托管堆扫描 |
| Sysmon 没有事件 7 便认为没加载程序集 | 内存程序集不是镜像映射 | 用 CLR ETW 的 AssemblyLoad 补位 |
| ETW 一条事件都没有 | provider 未启用或会话被占用 | `logman query -ets`，换 provider GUID 或 `wpr` |
| dnSpy 打不开 dump | 起点不是 PE 头，或元数据被裁剪 | 从 `BSJB` 往前找 `MZ`，按 PE 头重切 |
| 32 位宿主加载程序集报 `BadImageFormatException` | 位数/ABI 不匹配 | 读 COR20 的 `32BITREQUIRED` 与宿主机 Machine |
| `ExecuteInDefaultAppDomain` 返回 `0x80131513` | 目标方法签名不是 `int(string)` | 用 ILSpy 看签名，或改走反射入口 |
| 以为 .NET 4.8 一定触发 AMSI | 取决于宿主与 AV provider 注册 | 在目标环境用 Defender 事件 1116/1117 实测 |

## 进阶方向

- CLR ETW 的 AssemblyLoad 在 .NET Framework 4.8.1 与 CoreCLR 上的字段差异，需要按 provider manifest 对齐（未验证）。
- AMSI 在内存程序集路径上的实际覆盖范围（是否扫描全部 byte[] 加载）随 Defender 版本变化，需实测（未验证）。
- hostfxr 的 `load_assembly_and_get_function_pointer` 路径在 .NET 9/10 上是否产生与 Framework 等价的 ETW 事件（未验证）。
- 用 `COR_PROFILER` 加载的 profiler DLL 在 EDR 里的可见度，以及合法 APM 产品的误报边界（未验证）。
- AppDomainManager 在混合模式程序集与 32 位宿主上的行为差异（未验证）。

## 参考来源

- [CLR Hosting Interfaces](https://learn.microsoft.com/en-us/dotnet/framework/runtime-hosting/clr-hosting-interfaces) （访问于 2026-12-14）
- [.NET Framework Runtime Hosting](https://learn.microsoft.com/en-us/dotnet/framework/runtime-hosting/) （访问于 2026-12-14）
- [Assembly.Load Method](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.assembly.load) （访问于 2026-12-14）
- [CLR ETW Events](https://learn.microsoft.com/en-us/dotnet/framework/performance/clr-etw-events) （访问于 2026-12-14）
- [Antimalware Scan Interface (AMSI)](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) （访问于 2026-12-14）
- [dotnet/runtime](https://github.com/dotnet/runtime) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [MITRE ATT&CK T1620: Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
