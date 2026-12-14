---
title: "CTF Pwn - JIT 区复用"
categories: ["pwn"]
topics:
  - "V8 code space 与 W^X 写保护模型"
  - "CoreCLR 双映射与 DOTNET_EnableWriteXorExecute"
  - "macOS MAP_JIT 与 pthread_jit_write_protect_np"
  - "JIT 区识别、归因与审计"
  - "借宿主 JIT 页执行的最小原语"
signals:
  - "目标进程为浏览器/Node/CLR/LuaJIT 且存在大块 RX 匿名区"
  - "同一区域出现等长的 RW 与 RX 两条映射（双映射）"
  - "maps 中出现 memfd:jit / [anon:code] / jit-cache 命名"
  - "私有可执行页分配被 ACG 拒绝，只剩 JIT 页可执行"
  - "页属性在 RW 与 RX 之间周期性切换"
  - "wasm 模块实例化后 code space 明显增长"
  - "macOS 二进制带 com.apple.security.cs.allow-jit entitlement"
load_when: "私有可执行页被封堵、需要借宿主 JIT code space 承载执行面时加载本文"
---

# CTF Pwn - JIT 区复用

> **适用版本**：V8 11.x–13.6（Chrome 11x–13x / Node 24）；.NET 7–10（CoreCLR W^X）；macOS 10.14–26；Windows 10 1709–11 25H2（ACG/CFG）；Linux 5.15–6.12（PKU 需 5.2+）
> **最后更新**：2026-12-14
> **覆盖**：三种 JIT 内存模型、各宿主写保护差异、JIT 区识别方法、借页执行的原语与验证
> **参考**：V8 Sandbox、CoreCLR W^X、Apple MAP_JIT entitlement
> **边界**：V8 堆沙箱与对象布局利用归 `pwn-v8-heap-sandbox.md`，CLR 托管堆利用归 `pwn-clr-dotnet.md`；本文只讨论「code space 这一块可执行页怎么被复用」，不重复引擎侧漏洞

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

JIT 区复用的前提是「目标进程里存在一块由合法引擎管理的可执行页，且写入路径在攻击者可控范围内」。先判断是哪一类 JIT 模型，再决定能否写入。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 同一进程出现大小相同、地址相邻的 RW 与 RX 区域 | 双映射 W^X：写视图与执行视图分离 | 找到 RW 视图并确认它与 RX 指向同一物理页 |
| 只有大片 RX 匿名区，没有对应 RW 视图 | 单映射只读执行；写入需 API 切换或 PKU | 查引擎是否提供写保护切换原语（PKU/MAP_JIT） |
| 页属性在 `rw-` 与 `r-x` 间抖动 | 写时切换型 JIT（每次编译只开窗口） | 用轮询或断点捕获窗口，评估可利用性 |
| 进程启动参数含 `--jitless` | V8 不生成 JIT 代码，无 code space | 该路线直接放弃，改找 wasm/interpreter 面 |
| `maps` 里有 `memfd:jit` 或 `[anon:code]` | 引擎用匿名文件承载 code space | 记下 fd 与 offset，可用 `/proc/<pid>/map_files` 复核 |
| 私有可执行页分配返回失败，但进程有 JIT 页 | ACG 等策略封了私有可执行页 | JIT 页是唯一执行面，转本文路线 |
| macOS 进程 entitlements 无 `allow-jit` | `mmap(MAP_JIT)` 被拒 | 只能借已有 JIT 页，不能新建 |
| 线程 start address 落在 RX 匿名区 | 引擎的 JIT 线程（编译/执行） | 归因明确，检测侧容易标记 |
| ETW-TI 里 `PROTECTVM` 成对出现且地址落在同一区间 | 写保护切换被完整记录 | 评估窗口是否短于采集粒度 |

补充判据：

- JIT 区通常按 64 KB～256 KB 粒度预留，`RegionSize` 明显大于普通分配，可作为初筛。
- V8 的 code space 与堆 cage 分离；`.NET` 的 code heap 与 GC 堆分离；两者都不在模块 `[base, base+SizeOfImage)` 内。
- 若目标是 Unity/Mono，`mono_jit` 的 code 区与 `libmono` 模块相邻但不在模块范围，属于「邻近模块的匿名 RX」。

## 核心知识点

### 宿主 JIT 的三种内存模型

| 模型 | 代表 | 写入方式 | 检测特征 |
|---|---|---|---|
| 单映射 RWX | 老版本 JIT、部分 wasm baseline、HotSpot 默认 code cache | 直接写 | 页同时 `w` 与 `x`，一眼可见 |
| 双映射 W^X | CoreCLR（.NET 7+）、部分 V8 配置、Android ART | 写 RW 视图，执行 RX 视图 | 两块等长映射，`/proc/maps` 中成对出现 |
| 写保护切换 | V8（PKU 或 mprotect）、macOS MAP_JIT | 短暂放开写权限，写完立即收回 | 权限位抖动 + `PROTECTVM` 事件 |

三种模型对应三种「能不能写」的答案：RWX 随时可写；双映射要找写视图；切换型只能在窗口内写。CTF 与真实目标的差别是：CTF 往往给足时间窗口，真实目标窗口只有微秒级。

### V8：code space、写保护与 Sandbox

- V8 把生成的机器码放在独立 code space（`CodeRange`），与 JS 堆分离；code space 默认 RX，写入通过 `RwxMemoryWriteScope` 临时放开。
- 放开方式取决于平台：x64 Linux/Windows 上若可用 PKU（`pkey_alloc`/`pkey_mprotect`，Linux 5.2+），V8 把 code space 挂到独立 protection key，切换只改 PKRU 寄存器，不产生 `mprotect`；否则退回逐页 `mprotect`。
- Node 24 起 V8 为 13.6（2025-05 发布），code space 与写保护的总体模型未变；`--jitless` 仍是关闭 JIT 的开关，可用于对照实验。
- V8 Sandbox（2024-04 公开）把堆对象指针限制在保留的 cage 内，主要用于阻断「伪造对象指针 → 任意读写」；它不改变 code space 的可执行属性，但会让「从堆里伪造一个指向 code space 的 Code 对象」变难。
- wasm 的 code space 与 JS 的 code space 分属不同 region；wasm 实例化时一次性提交较大块，因此更容易被识别为「JIT 区」。

### CoreCLR/.NET：double mapping 与开关

- .NET 7 起 CoreCLR 默认启用 W^X：同一物理页映射两次，一份 RW 供 JIT 写入，一份 RX 供执行；写完后不再需要 `mprotect`。
- 回退开关是 `DOTNET_EnableWriteXorExecute=0`（旧名 `COMPlus_EnableWriteXorExecute`），关闭后退回单映射 RWX；可用 runtimeconfig 或环境变量设置。
- JIT 代码由 `ExecutableAllocator` 管理，页大小与预留策略随版本变化；.NET 8/9/10 沿用同一模型。
- 因此「借 .NET JIT 页执行」的难点不在写保护，而在**没有合法的写入 API**：只能通过引擎自身的编译流程（表达式树、`DynamicMethod`、反射 emit）间接生成代码，等于放弃任意写入。

### macOS MAP_JIT 与线程级写保护

- `mmap(..., MAP_JIT, ...)` 需要 hardened runtime 下的 `com.apple.security.cs.allow-jit` entitlement；缺失时调用失败并返回 `EPERM`。
- 带 `MAP_JIT` 的页默认不可写；线程通过 `pthread_jit_write_protect_np(0)` 切到可写、`(1)` 切回可执行，切换是**线程级**的，不影响其他线程。
- Apple Silicon 上该机制与 APRR 硬件配合，切换不产生页表权限变更事件，因此传统 `mprotect` 监控看不到；识别只能靠「谁在这个区间里调用 `pthread_jit_write_protect_np`」。
- 对攻击者而言，这意味着：即使拿到写原语，也要在目标线程上下文里完成切换，否则写入时页仍不可写。

### JIT 区识别与归因

| 判据 | 具体方法 | 误报来源 |
|---|---|---|
| 地址归属 | 枚举模块范围，标记不在任何模块内的 RX 区 | JIT、私有 RX、image section slack |
| 双映射配对 | 找大小相同、相邻、`offset` 相同的 RW/RX 对 | 大块 `mmap` 的 guard 页 |
| 页权限抖动 | 轮询 `maps` 或挂 `PROTECTVM` 回调 | GC 压缩导致的正常重映射 |
| 线程归属 | 线程 start address 是否落在该区 | 引擎编译线程本身就在区内 |
| 内容特征 | 函数序言密度、常量池、跳转表 | 引擎版本差异大 |

检测侧之所以对 JIT 区谨慎，是因为浏览器与 CLR 正常运行时 JIT 区一直在增长与回收；把「RX 匿名区」直接判恶意会产生大量误报，所以通常要叠加「写窗口 + 线程上下文 + 调用栈」才定罪。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/生效窗口 | 当前状态（2026-12） | 取代/压制关系 |
|---|---|---|---|
| RWX code space | 早期 JIT 普遍做法 | **已封堵**：主流引擎默认 W^X，RWX 只剩少数回退配置 | 被双映射/切换模型取代 |
| V8 W^X + PKU | PKU 需 Linux 5.2+；V8 11.x 起广泛使用 | **条件可用**：窗口存在于 `RwxMemoryWriteScope` 内，极短 | 被 `PROTECTVM` 或 PKU 切换监控压制 |
| V8 Sandbox | 2024-04 公开，随后在 Chrome 逐步启用 | **条件可用**：限制堆内伪造指针，不影响 code space 属性 | 让「伪造 Code 对象」路线变难 |
| CoreCLR W^X | .NET 7 默认 | **条件可用**：写视图存在但无对外写入 API | 只能借引擎编译流程 |
| macOS MAP_JIT | 10.14+；hardened runtime 强制 entitlement | **条件可用**：需 entitlement，且写保护是线程级 | 传统权限监控失效，改看 API 调用 |
| Windows ACG | Win10 1709+ | **已封堵**（对私有可执行页）：ACG 进程只能执行映像页与 JIT 豁免线程的页 | JIT 页成为唯一执行面，需 `ThreadDynamicCodePolicy` 豁免 |
| Android ART JIT cache | Android 7+ | **条件可用**：JIT cache 受 SELinux 与 W^X 约束 | 越狱/调试版本差异大 |
| ARM64 PAC/BTI | ARMv8.3+ / ARMv8.5+ | **条件可用**：BTI 要求间接跳转目标带 landing pad | JIT 生成的入口需 `bti c`，否则 `BRK` |

2026 年的判断：JIT 区复用不是「绕过 W^X 的银弹」，而是「在私有可执行页被封死后，唯一还合法可执行的匿名页」。它的成本从「写内存」转移到「找到能写的窗口或能生成代码的 API」。

## 攻击链与解题流程

### Step 1：判定 JIT 模型与引擎版本

**目的**：确定目标属于 RWX、双映射还是切换型，避免按错误模型找写入点。

**命令**：

```bash
# Linux：列出可执行匿名区，观察是否成对出现 RW/RX
awk '$2 ~ /x/ && $6 == "" {print}' /proc/$(pgrep -n node)/maps | head -20
# 引擎版本
node -p "process.versions.v8"          # 例：13.6.x
dotnet --list-runtimes | head -3       # CoreCLR 版本
```

**失败分支**：若只有 RX 而没有配对 RW 区，且进程参数含 `--jitless`，说明根本没有 JIT，转 wasm 解释器或宿主自身的可执行段。

### Step 2：确认写窗口的形态

**目的**：判断写入是「写另一个视图」还是「抢一个短暂窗口」。

**命令**：

```python
# 轮询采样，观察同一区间权限位是否抖动（只读，不修改目标）
import time
pid = 1234
def snap():
    out = {}
    for line in open(f"/proc/{pid}/maps"):
        rng, perms, *_rest = line.split()
        if "x" in perms or "w" in perms:
            out[rng] = perms
    return out
for _ in range(20):
    print(snap()); time.sleep(0.05)
```

**失败分支**：采样看不到抖动，可能是窗口短于采样间隔，或写入走的是双映射（不抖动）。此时改用 `gdb` 在 `mprotect`/`pkey_mprotect` 上下断点，或在 Windows 上挂 ETW-TI 的 `PROTECTVM` 观察。

### Step 3：定位 code space 中的可控槽

**目的**：找到一块「引擎会写入、地址可预期、内容部分可控」的区域，而不是盲写整页。

**命令**：

```bash
# 在调试器里按区域取样，找常量池/跳转表特征
gdb -q -p 1234 -ex 'info proc mappings' \
    -ex 'find /b 0x7f0000000000, +0x20000, 0x48, 0x8b, 0x05'
```

**失败分支**：找不到可利用槽位时，转「借 JIT 页只放数据」：把 ROP 链或参数表写进 code space 的空隙，执行仍留在合法入口，只把 `rsp` 迁过去（与 `pwn-stack-execution-pivot.md` 衔接）。

### Step 4：借页执行的最小原语

**目的**：在不新建可执行页的前提下，让 CPU 执行到目标区。

**命令**：

```c
// 最小原语：确认目标区可写窗口后，写入一条相对跳转并让已有函数入口落到该处
// 仅示意参数契约，不含完整加载器
BOOL ok = VirtualProtectEx(hProc, target, 0x1000, PAGE_EXECUTE_READWRITE, &old);
// 写入 5 字节 E9 rel32，rel = dst - (src + 5)
```

**失败分支**：`VirtualProtectEx` 返回失败且 `GetLastError()==ERROR_ACCESS_DENIED`，多半是 ACG 或 W^X 策略；此时不要重试，改走双映射的 RW 视图或 `pthread_jit_write_protect_np` 切换。

### Step 5：验证执行与审计可见性

**目的**：确认代码真的在 JIT 区执行，并评估被归因的概率。

**命令**：

```powershell
pe-sieve64.exe /pid <PID> /shellc /data
windbg -p <PID> -c "!address <addr>; !vprot <addr>; q"
```

**失败分支**：PE-sieve 把该区判为 JIT 而跳过（引擎白名单），说明检测侧也认为它合法；若目标是 CTF 只需执行，可直接结束；若是红队场景，需额外处理线程 start address 与调用栈。

## 常见变体与绕过

1. **wasm code space 复用**：wasm 模块实例化提交大块 RX，常量池与跳转表在区内；把数据写进空隙，执行仍走合法导出函数。
2. **JS JIT 立即数嵌入（JIT spraying）**：把常量编译进指令流，借助 `xor`/`mov` 立即数拼出目标字节；受引擎常量折叠与类型反馈影响，成功率随版本下降。
3. **.NET 双映射写视图**：找到 RW 视图写入，RX 视图立即生效；难点是拿到写视图地址，通常需要读进程内存或利用引擎 API。
4. **.NET 单映射回退**：设置 `DOTNET_EnableWriteXorExecute=0` 后 code heap 变 RWX；适用于自建宿主，真实目标少见。
5. **macOS MAP_JIT 切换**：在目标线程里调 `pthread_jit_write_protect_np(0)` 写入，再 `(1)` 收回；不产生页表事件，但需要线程上下文。
6. **Android ART JIT cache**：JIT cache 由 `art::jit::JitCodeCache` 管理，写入受 SELinux 与 W^X 限制；调试版与 user 版差异明显。
7. **HotSpot code cache**：默认 RWX（未开 `UseWX` 时），是 JVM 上最直接的 JIT 执行面；开启 `-XX:+UseWX` 后退回双映射。
8. **LuaJIT mcode area**：mcode 区默认 RWX 且大小固定，写入后需 `__builtin___clear_cache` 同步指令缓存（ARM64 上尤其关键）。
9. **wasm 运行时（wasmtime/wasmer）**：JIT 页由 Cranelift 管理，通常 W^X；可借其 `mmap` 预留区放数据。
10. **JIT 页只放数据**：不写代码，只把 ROP 链/参数表放进 JIT 区空隙，执行仍走合法 gadget；绕开「写代码」这一类检测。
11. **双映射别名**：两个 VA 指向同一物理页，写 A 执行 B；识别方法是两块等长映射的 `offset` 相同或物理页号相同。
12. **降级到解释执行**：`--jitless` 或 `DOTNET_TieredCompilation=0` 并不产生执行面，只用于对照「JIT 是否为目标」。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键参数 |
|---|---|---|
| `vmmap`（Sysinternals） | 看 RX 匿名区与模块归属 | `-p <pid>`，关注 `Type=Private` |
| WinDbg `!address` / `!vprot` | 页属性与保护位 | `!address <addr>` |
| `pe-sieve64.exe` | 内存扫描（含 JIT 特判） | `/pid <pid> /shellc /data` |
| `VirtualQueryEx` 脚本 | 批量分类可执行区 | 见下方脚本 |
| `gdb` `info proc mappings` | Linux 侧映射与权限 | 配合 `maintenance info sections` |
| `node --v8-options` | 查 JIT/写保护相关开关 | `grep -E 'jitless|write.protect'` |
| `d8 --print-code` | 打印生成的机器码（调试版） | 需 debug 构建 |
| `dotnet --info` | CoreCLR 版本与运行时配置 | 判断 W^X 默认值 |
| `COMPlus_`/`DOTNET_` 环境变量 | 切换 W^X、TieredCompilation | `DOTNET_EnableWriteXorExecute=0` |
| `vmmap`（macOS） | 看 `__TEXT`/JIT 区 | `vmmap <pid> | grep -i jit` |
| `wasm-objdump` | 确认 wasm 段与代码大小 | `-x module.wasm` |
| `perf`/`ETW`（`PROTECTVM`） | 捕获权限切换事件 | 需管理员/内核组件 |

最小可跑检查脚本（Windows：找出不属于任何模块的可执行私有区）：

```python
#!/usr/bin/env python3
"""jit_region_scan.py — 只读扫描目标进程的可执行私有区，区分 JIT 候选与模块页。

用法: python jit_region_scan.py <pid>
依赖: Windows + 同位数进程（32 位脚本扫 32 位进程）。不做任何写入。
"""
import ctypes
import ctypes.wintypes as wt
import sys

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
EXEC_PROT = {0x10, 0x20, 0x40, 0x80}          # PAGE_EXECUTE*
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD), ("__a1", wt.DWORD),
        ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
        ("Protect", wt.DWORD), ("Type", wt.DWORD), ("__a2", wt.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD),
        ("th32ProcessID", wt.DWORD), ("GlblcntUsage", wt.DWORD),
        ("ProccntUsage", wt.DWORD), ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE),
        ("szModule", wt.WCHAR * 256), ("szExePath", wt.WCHAR * 260),
    ]


def module_ranges(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    ranges = []
    if snap == -1:
        return ranges
    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(me)
    ok = k32.Module32FirstW(snap, ctypes.byref(me))
    while ok:
        base = me.modBaseAddr or 0
        ranges.append((base, base + me.modBaseSize, me.szModule))
        ok = k32.Module32NextW(snap, ctypes.byref(me))
    k32.CloseHandle(snap)
    return ranges


def in_modules(addr, ranges):
    for lo, hi, _name in ranges:
        if lo <= addr < hi:
            return True
    return False


def main(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        sys.exit(f"OpenProcess 失败: {ctypes.get_last_error()}")
    ranges = module_ranges(pid)
    addr, mbi = 0, MBI()
    found = []
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                             ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT and mbi.Protect in EXEC_PROT:
            base = mbi.BaseAddress or 0
            if not in_modules(base, ranges):
                kind = "JIT?-large" if mbi.RegionSize >= 0x10000 else "anon-exec"
                found.append((base, mbi.RegionSize, mbi.Protect, kind))
        addr = (mbi.BaseAddress or 0) + mbi.RegionSize
        if addr == 0:
            break
    for base, size, prot, kind in found:
        print(f"{base:#012x}  size={size:#08x}  prot={prot:#04x}  {kind}")
    print(f"合计 {len(found)} 个非模块可执行区；size>=64KB 的优先按 JIT 区复核")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python jit_region_scan.py <pid>")
    main(int(sys.argv[1]))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 写入 JIT 页立即 `SIGSEGV`/`0xC0000005` | 页是 RX，写保护只有窗口内可写 | 查写视图（双映射）或切换原语；不要直接 `memcpy` |
| .NET 目标按 RWX 处理，写入后不生效 | .NET 7+ 默认双映射 W^X | `DOTNET_EnableWriteXorExecute` 是否为 0；查 code heap 是否成对映射 |
| macOS 上 `mmap(MAP_JIT)` 返回 `EPERM` | 缺 `com.apple.security.cs.allow-jit` | `codesign -d --entitlements` 查看 |
| 写入成功但执行旧指令 | 指令缓存未同步（ARM64 尤其明显） | 调 `__builtin___clear_cache`/`FlushInstructionCache` 后再执行 |
| 找到 RX 区但无法定位写入点 | JIT 页由引擎分配器管理，无对外 API | 转「只放数据」路线，执行仍走合法入口 |
| 轮询 `maps` 看不到抖动 | 窗口短于采样间隔，或走 PKU 不产生页表变更 | 断点 `mprotect`/`pkey_mprotect`，或看 `PROTECTVM` 事件 |
| wasm code space 写入越界崩溃 | 区尾有 guard page | 读 `maps` 确认区间末端，留出余量 |
| 执行后进程被标记 | 线程 start address 落在 JIT 匿名区 | `jit_region_scan.py` 自查；真实场景需清理线程归因 |

## 进阶方向

- **V8 侧深入**：堆沙箱的 cage 约束如何影响「伪造 Code 对象」，见 `pwn-v8-heap-sandbox.md`；wasm 运行时的代码页管理见 `pwn-wasm-runtime.md`。
- **托管运行时**：CLR 的 `ExecutableAllocator` 与 JIT 编译流程细节见 `pwn-clr-dotnet.md`，JVM code cache 见 `pwn-jvm-runtime.md`，LuaJIT mcode 见 `pwn-luajit-jit.md`。
- **ACG 与 JIT 豁免**：进程要生成代码必须开 `ThreadDynamicCodePolicy` 豁免，豁免线程本身就是可见面，见 `pwn-wx-two-step.md` 与 `pwn-windows-cfg-bypass.md`。
- **macOS 平台**：`MAP_JIT` + `pthread_jit_write_protect_np` 的时序与 entitlement 校验，实战面见 `pwn-webkit-safari.md`。
- **执行面归因**：JIT 区没有模块归属，调用栈伪造见 `pwn-callstack-spoofing.md`，映像页与 JIT 页的归属差异见 `pwn-mem-image-patch.md`、`pwn-sec-image-slack.md`；借线程与回调执行见 `pwn-threadpool-execution.md`。
- **跨架构**：ARM64 上 JIT 入口需 `bti c`，PAC 会签名返回地址，JIT 生成器的 landing pad 策略决定能否复用，见 `pwn-arm64-pac-mte.md`。

## 参考来源

1. V8 团队，《The V8 Sandbox》——2024-04-04 发布，说明 cage 与指针约束对利用面（含 code space 交互）的影响。https://v8.dev/blog/sandbox （访问于 2026-12-14）
2. V8 源码，《src/common/code-memory-access.cc》——`RwxMemoryWriteScope` 与 PKU 写保护的实现。https://chromium.googlesource.com/v8/v8/+/main/src/common/code-memory-access.cc （访问于 2026-12-14）
3. V8 文档，《Heap Overview》——code space 与堆 cage 的分层。https://chromium.googlesource.com/v8/v8.git/+/HEAD/docs/heap/heap-overview.md （访问于 2026-12-14）
4. Node.js，《Node.js 24.0.0 (Current)》——2025-05-06 发布，V8 升级至 13.6。https://nodejs.org/en/blog/release/v24.0.0 （访问于 2026-12-14）
5. dotnet/runtime，《Possible backport of "Read EnableWriteXorExecute from runtimeConfig" to .NET 8》——W^X 开关与版本行为。https://github.com/dotnet/runtime/issues/103340 （访问于 2026-12-14）
6. Start Debugging，《What is the W^X flag in .NET and does Native AOT need it?》——2026-09 文章，CoreCLR 双映射实现细节。https://startdebugging.net/2026/09/what-is-the-w-xor-x-flag-in-dotnet-and-does-native-aot-need-it/ （访问于 2026-12-14）
7. Apple Developer，《Allow execution of JIT-compiled code entitlement》——`com.apple.security.cs.allow-jit` 的语义与 hardened runtime 约束。https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit （访问于 2026-12-14）
8. Microsoft Learn，《VirtualQueryEx function》——跨进程读页属性，脚本分类可执行区的基础。https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex （访问于 2026-12-14）
9. Microsoft Learn，《SetProcessMitigationPolicy function》——ACG 与动态代码策略的开关。https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy （访问于 2026-12-14）
