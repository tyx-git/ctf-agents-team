---
title: "CTF Pwn - 沙箱指纹规避"
categories: ["pwn"]
topics:
  - CPUID 与虚拟化厂商叶
  - RDTSC 时序侧信道
  - Windows 调试查询链
  - Linux 容器与 seccomp 痕迹
  - 指纹伪造与误报权衡
signals:
  - "CPUID.1:ECX[31] hypervisor 位被置 1"
  - "leaf 0x40000000 返回 VMwareVMware/VBoxVBoxVBox/KVMKVMKVM"
  - "RDTSC 在 CPUID 前后出现数量级跳变"
  - "NtQueryInformationProcess 的 ProcessDebugPort/Flags 异常"
  - "/proc/self/status 出现 TracerPid 或 Seccomp_filters"
  - "Win11 默认 VBS 导致裸机也报 hypervisor"
  - "sleep 被加速、GetTickCount64 与 QPC 漂移"
  - "题目在检测是否运行于沙箱/自动化环境"
load_when: "题目出现反调试、反虚拟机、环境检测或载荷在沙箱中行为异常时加载，用于判定指纹面与规避边界。"
---

# CTF Pwn - 沙箱指纹规避
> **适用版本**：Windows 10 1507–11 24H2；Linux 4.14–6.12；x86-64 与 ARM64 分支
> **最后更新**：2026-12-14
> **覆盖**：常见指纹的识别、误报来源、伪造成本与 2025–2026 的失效分层
> **参考**：Check Point Evasions、pafish、MITRE T1497
> **边界**：本文只讲指纹识别与规避判定；自毁时序见 pwn-self-destruct.md，注入原语见 pwn-threadless-injection.md 与 pwn-poolparty-injection.md。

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

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 程序开头连续执行 `cpuid` 并比较 `ecx` 高位 | 在查 hypervisor 位，属于最廉价指纹 | 看后续是否还有厂商叶与行为检测，单点不足以判定 |
| 出现 `rdtsc` 夹 `cpuid` 的差值比较 | 时序侧信道，测 VM exit 开销 | 在裸机与目标沙箱各跑一遍，确认阈值是否重叠 |
| 导入 `NtQueryInformationProcess` 且参数为 7/30/31 | 查调试端口、调试对象、调试标志 | 结合 PEB `BeingDebugged` 与 `NtQuerySystemInformation` 交叉验证 |
| 读取 SMBIOS/固件表或 `Win32_ComputerSystem` | 查厂商型号，判断虚拟机 | 与 MAC OUI、磁盘型号、内存大小一起看 |
| 出现 `ptrace(PTRACE_TRACEME)` 且失败即退出 | Linux 反调试，父进程已被 trace | 检查 `TracerPid`，区分 gdb、strace 与沙箱 supervisor |
| 读取 `/.dockerenv`、`/proc/1/cgroup`、`mountinfo` | 容器指纹 | 容器不等于沙箱，需再看 seccomp 与网络行为 |
| `sleep` 明显被加速或返回值异常 | 沙箱为缩短分析时间 hook 了时间函数 | 用 `CLOCK_MONOTONIC` 与 `CLOCK_BOOTTIME` 交叉测 |
| 导入 `GetLastInputInfo`、`GetCursorPos` | 查“有没有真人操作” | 无输入不等于沙箱，服务器也会无输入 |
| 程序在本地正常、在评测机崩溃或走不同分支 | 环境判定生效，或载荷依赖了不存在的指纹 | 先定位判定点，再决定伪造还是移除检测 |

## 核心知识点

### 指纹的三层：硬件虚拟化、调试器、自动化环境

三层要分开看，因为误报率与伪造成本完全不同：

1. **硬件虚拟化层**：CPUID hypervisor 位、厂商叶、SMBIOS、MAC OUI、磁盘与内存型号。可被 VBS/Hyper-V 干扰，裸机也会命中。
2. **调试器层**：PEB `BeingDebugged`、`NtQueryInformationProcess` 的调试类信息、`ptrace`、`TracerPid`。误报低，但只说明“被调试”，不说明“在沙箱”。
3. **自动化层**：输入设备活动、睡眠加速、进程树、用户名/计算机名、最近文件、网络代理。单看任何一条都容易误判。

CTF 题目常见的坑是把第 1 层当充分条件：一看到 hypervisor 位就 `exit`，结果在开了 VBS 的 Windows 11 上直接失败。正确做法是“多层与或 + 记录证据”，而不是单点否决。

### CPUID：hypervisor 位与厂商叶

x86 上最直接的指纹是 `CPUID.1:ECX[31]`，置 1 表示“运行在 hypervisor 之下”。它只能说明有虚拟化层，不能区分 VMware、Hyper-V、KVM 还是 Windows 自带的 VBS。

厂商字符串在 `CPUID.0x40000000`：EBX/ECX/EDX 拼出 12 字节，常见值包括 `VMwareVMware`、`VBoxVBoxVBox`、`KVMKVMKVM`、`Microsoft Hv`、`XenVMMXenVMM`、`TCGTCGTCGTCG`。其中 `Microsoft Hv` 在启用了 Hyper-V/VBS 的裸机上也会出现，`TCG` 是 QEMU 的纯软件模拟，性能特征非常明显。

还有一个老技巧是 VMware 后门 I/O 端口：`in eax, dx`，`EAX=0x564D5868`、`DX=0x5658`，返回版本信息。它在部分配置下会被禁用或触发异常，且非 VMware 平台会直接崩溃，不能作为唯一判据。`sgdt/sidt/sldt/str` 的“红丸”类检测依赖虚拟化层对系统表基址的处理差异，在新版 hypervisor 上已不稳定。

### RDTSC 与时序：最便宜也最容易误报

`CPUID` 在虚拟化环境中通常触发 VM exit，开销远高于原生。测量方式是：

```c
uint64_t t0 = __rdtsc();
__cpuid(...);          /* 强制陷入 */
uint64_t t1 = __rdtsc();
/* t1 - t0 在裸机上是几十到几百周期，VM exit 可能是数千到数万 */
```

问题在于阈值不稳定：不同 CPU 频率、不同 hypervisor、是否开启 `TSC_SCALING`、是否被调度打断，都会让分布重叠。更稳的做法是多次采样取中位数，并同时测 `rdtsc` 自身的开销作基线。

同类思路还有：`rdtscp` 的有序性、`invlpg` 的开销、`cpuid` 叶子 0 的最大值异常、`xgetbv` 在旧 hypervisor 上的行为。它们都只能作为“加权证据”，不能单独定性。

### Windows 查询链：NtQueryInformationProcess 与固件表

用户态反调试的主线是 `NtQueryInformationProcess`：

- `ProcessDebugPort = 7`：被调试时返回非 0（通常是 `-1`）。
- `ProcessDebugObjectHandle = 30`：有调试对象时返回句柄；无调试对象时返回失败。
- `ProcessDebugFlags = 31`：返回 `NoDebugInherit`，被调试时为 0。

再叠加 PEB 的 `BeingDebugged` 与 `NtQuerySystemInformation(SystemKernelDebuggerInformation = 0x23)`，可以覆盖用户态与内核调试器。注意这些 API 都可能被 EDR/沙箱 hook，返回值本身不可全信；要和“行为是否真的受限”交叉验证。

虚拟化/硬件侧则看：`GetSystemFirmwareTable('RSMB', ...)` 取 SMBIOS 原始表，搜索 `VMware`、`VirtualBox`、`QEMU`、`Hyper-V` 字样；`Win32_ComputerSystem` 的厂商与型号；MAC OUI（`00:0C:29`、`00:50:56`、`08:00:27`、`00:15:5D`、`52:54:00`）；磁盘型号、内存大小、开机时长。这些在云主机与 VPS 上同样会命中，必须结合“是否有人操作”判断。

### Linux 查询链：/proc、seccomp 与 ptrace

Linux 侧的指纹更分散：

- `/proc/self/status`：`TracerPid` 非 0 表示被 trace；`Seccomp`/`Seccomp_filters` 表示 seccomp 已启用；`NoNewPrivs` 常见于容器与沙箱。
- `/proc/1/cgroup`、`/proc/self/mountinfo`：`docker`、`kubepods`、`overlay` 等字样说明在容器里。
- `/.dockerenv`：Docker 的经典痕迹，但可被删除或伪造。
- `/proc/self/maps`：qemu-user 场景会出现 `qemu-*` 或异常的解释器路径；`AT_PLATFORM`/`AT_EXECFN` 也能暴露模拟层。
- `ptrace(PTRACE_TRACEME)`：已被 trace 时返回 `-1/EPERM`；这是反调试，不是反沙箱。

容器不等于沙箱：CI、生产服务、CTF 评测机本身都可能在容器里。把 `/.dockerenv` 当沙箱判据，误报率极高。真正有区分度的是 seccomp 策略、只读根文件系统、受限的 `/proc`、缺失的设备节点，以及 supervisor 对 `SECCOMP_RET_USER_NOTIF` 的接管。

### 时效性：当前版本窗口与失效分层

| 指纹/技术 | 引入或生效窗口 | 当前状态（2026-12） | 失效或被削弱的原因 |
| --- | --- | --- | --- |
| `CPUID.1:ECX[31]` hypervisor 位 | 长期存在 | 条件可用，误报高 | Win11 默认 VBS/Hyper-V 使裸机也置位 |
| 厂商叶 `0x40000000` | 长期存在 | 可用，但可被伪造 | hypervisor 可配置隐藏或返回自定义字符串 |
| VMware 后门端口 | 旧版 VMware | 条件可用，风险高 | 非 VMware 平台直接异常；新版本可禁用 |
| `sgdt/sidt` 红丸 | 早期 VMware | 基本失效 | 新 hypervisor 已对齐系统表行为 |
| RDTSC + CPUID 时序 | 长期存在 | 条件可用 | 阈值受频率/调度干扰，需多次采样 |
| `NtQueryInformationProcess` 调试类 | Windows NT 起 | 可用，但常被 hook | EDR/沙箱可篡改返回值，需行为交叉验证 |
| SMBIOS / 固件表 | Windows Vista+ | 可用，云主机同样命中 | 需与输入、进程树、网络联合判定 |
| VBS/Hyper-V 默认开启 | Win10 1903+ 逐步、Win11 默认 | 使硬件指纹失真 | 检测方必须区分“虚拟化层存在”与“沙箱” |
| 用户态 CET shadow stack | Win11 22H2+、Linux 6.6+ 硬件 | 与指纹无直接关系 | 但会影响 hook/自修改类规避手段 |
| ARM64 上的 CPUID | 不适用 | 检测面不同 | 无 CPUID，需看 `/proc/cpuinfo`、MIDR 与设备树 |
| seccomp user notification | Linux 5.0+ | 使 supervisor 可见系统调用 | 传统“直接 syscall 绕过 libc hook”不再隐身 |
| eBPF/LSM 观测 | Linux 4.x–6.x | 内核侧可见性增强 | 用户态指纹伪造无法覆盖内核审计 |

结论：2026 年还把“hypervisor 位 = 沙箱”当判据的题目，本质是在考误报；而把 `/.dockerenv` 当沙箱证据的，误报更高。可靠的判定是“至少两层证据 + 行为差异”，并且要在目标镜像里实测阈值。

### 指纹可伪造性与对抗成本

- **最容易伪造**：环境变量、用户名、计算机名、`/.dockerenv`、MAC（在驱动允许时）、SMBIOS 字符串（需权限）。
- **中等成本**：CPUID 厂商叶（需 hypervisor 配置或 hook）、`NtQueryInformationProcess` 返回值（用户态 hook）、时间函数（hook 或改时钟源）。
- **高成本**：真实硬件性能特征、输入设备历史、GPU 型号与驱动行为、内核审计留下的时序。

规避的方向通常不是“把指纹全抹掉”，而是“让判定落在灰区”：让 hypervisor 位存在但厂商叶正常、让时序差值落在裸机分布内、让输入历史看起来像真人。成本最低的往往是直接定位检测点并改分支，而不是伪造整个环境。

## 攻击链与解题流程

### Step 1：建立裸机基线

**目的**：先知道“正常”长什么样，否则无法判断阈值是否合理。

**命令**：

```bash
# Linux：记录当前环境的指纹面
uname -a; systemd-detect-virt || true
grep -E 'hypervisor|vmx|svm' /proc/cpuinfo | head
cat /proc/self/status | grep -E 'TracerPid|Seccomp|NoNewPrivs'
cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null
```

**失败分支**：`systemd-detect-virt` 不存在（非 systemd 发行版）。改读 `/proc/1/cgroup`、`/sys/class/dmi/id/*` 与 `/proc/cpuinfo` 的 `hypervisor` 标志。

### Step 2：定位检测点

**目的**：把“程序行为异常”收敛到具体指令或 API，而不是猜。

**命令**：

```bash
# 动态侧：在 cpuid/rdtsc 与关键 API 上观察
gdb -q ./chall -ex 'catch syscall' -ex run 2>/dev/null
perf trace -e msr:*,syscalls:sys_enter_ptrace ./chall 2>&1 | head -30
```

**失败分支**：程序静态链接、去符号或使用内联 syscall，`perf` 抓不到符号。改用 `strace -f -e trace=openat,read,ptrace` 看文件与 ptrace 行为，或在反编译里搜索 `0x40000000`、`0x564D5868` 等立即数。

### Step 3：用多层证据判定，而不是单点

**目的**：避免把 VBS、容器、CI 环境误判为沙箱。

**命令**：

```python
# 只读采集，不修改环境：把证据分开记录
import os, platform
ev = {
    "hypervisor_flag": "hypervisor" in open("/proc/cpuinfo").read(),
    "dockerenv": os.path.exists("/.dockerenv"),
    "tracer_pid": [l for l in open("/proc/self/status") if l.startswith("TracerPid")],
    "seccomp": [l for l in open("/proc/self/status") if l.startswith("Seccomp")],
    "dmi_vendor": open("/sys/class/dmi/id/sys_vendor").read().strip(),
}
print(platform.platform(), ev)
```

**失败分支**：`/sys/class/dmi/id/*` 在容器里不可读（`PermissionError`）。用 `try/except` 记录为“未知”，不要把“读不到”当成“裸机”。

### Step 4：决定伪造、绕过还是移除检测

**目的**：选成本最低且不引入新指纹的路径。

**命令**：

```bash
# 先确认检测是否只发生在用户态、是否可被 LD_PRELOAD 覆盖
ldd ./chall
strings -a ./chall | grep -E 'cpuid|rdtsc|ptrace|dockerenv|cpuinfo'
```

**失败分支**：二进制是静态链接或 setuid，`LD_PRELOAD` 无效。改为在 gdb 里改寄存器/返回值，或直接 patch 分支；注意 patch 后的文件哈希与签名会变。

### Step 5：验证误报率与沙箱覆盖率

**目的**：确认规避在“目标环境”有效，而不是只在本机有效。

**命令**：

```bash
# 至少在三类环境各跑一次：裸机、容器、目标沙箱
for i in 1 2 3; do ./chall; echo "exit=$?"; done
# 记录每次的分支与耗时，比较分布
```

**失败分支**：只有目标沙箱里失败，说明规避依赖了某个不稳定指纹。回退到 Step 3，检查是否把“容器”误当“沙箱”，或阈值过窄。

## 常见变体与绕过

1. **只看 hypervisor 位**：最廉价，但在开启 VBS 的 Win11 与云主机上误报。失效条件是目标本身就是虚拟机。
2. **厂商叶匹配**：比 hypervisor 位精确，但 hypervisor 可配置隐藏或返回 `Microsoft Hv`。需要与 SMBIOS 联合判断。
3. **VMware 后门端口**：在非 VMware 平台会触发异常，必须用 `SEH`/信号保护；新版本可能禁用，不能作为唯一判据。
4. **RDTSC + CPUID 时序**：对 VM exit 敏感，但受频率与调度影响。改进是多次采样取中位数，并测 `rdtsc` 基线。
5. **`sgdt/sidt` 红丸**：老方法，新 hypervisor 已对齐，基本失效；只在旧版 VMware 题目里有意义。
6. **`NtQueryInformationProcess` 三连**：`ProcessDebugPort`、`ProcessDebugObjectHandle`、`ProcessDebugFlags` 一起查，误报低；但沙箱可 hook 返回值。
7. **PEB `BeingDebugged`**：实现简单，容易被 patch；只能作为辅助证据。
8. **SMBIOS/固件表 + MAC OUI**：对“真虚拟机”有效，对云主机同样命中；需要看是否有人类输入与真实网络行为。
9. **睡眠加速检测**：比较 `Sleep(1000)` 前后的 `GetTickCount64` 与 `QueryPerformanceCounter`；沙箱若加速时间会出现漂移。
10. **Linux `TracerPid` + `PTRACE_TRACEME`**：能发现 gdb/strace，但无法区分沙箱 supervisor；结合 `Seccomp_filters` 看策略。
11. **容器痕迹组合**：`/.dockerenv` + cgroup + overlay 挂载 + 只读根；单看任一条误报都高。
12. **ARM64 替代面**：没有 CPUID，改看 `/proc/cpuinfo` 的 implementer/part、设备树 model、`MIDR_EL1` 相关暴露；检测逻辑不能照搬 x86。

## 工具与脚本模板

1. **`pafish`**：Windows 反沙箱/反虚拟机检测集合，适合对照观察哪些点会命中。
2. **`al-khaser`**：更全的反调试、反虚拟机、反沙箱测试集，适合做误报基线。
3. **`CAPE`**：开源沙箱，观察载荷在自动化环境中的行为与上报字段。
4. **`systemd-detect-virt`**：Linux 上快速判断容器/虚拟机类型。
5. **`seccomp-tools dump`**：导出目标进程的 seccomp 策略，判断哪些 syscall 会被 supervisor 看到。
6. **`strace -f -e trace=ptrace,openat,read`**：观察反调试与环境探测的实际调用序列。
7. **`perf trace`**：在 `strace` 受限于静态链接时观察 syscall 入口。
8. **`gdb` + `catch syscall`**：在 `ptrace`、`openat` 上断点，定位检测点。
9. **`cpuid` 工具 / 内联汇编**：直接读 hypervisor 位与厂商叶，验证 hook 是否生效。
10. **`dmidecode`**：读 SMBIOS，确认厂商字符串与宿主机型号。
11. **`Volatility3`**：在内存镜像里看进程环境与注入痕迹，辅助判断沙箱行为。
12. **`Wireshark`/`tcpdump`**：对比沙箱与真实网络的 DNS/代理差异，属于行为层证据。

下面脚本只做只读采集，不修改任何系统配置，输出用于人工比对。

```python
#!/usr/bin/env python3
# 沙箱指纹只读探针：采集证据，不做判定，不修改环境
import ctypes
import os
import platform
import sys
import time

def read_first(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readline().strip()
    except OSError as exc:
        return "unreadable:%s" % exc.__class__.__name__

def linux_probe():
    status = {}
    try:
        for line in open("/proc/self/status", encoding="utf-8"):
            if ":" in line:
                key, val = line.split(":", 1)
                status[key.strip()] = val.strip()
    except OSError as exc:
        print("status 读取失败:", exc)
    print("TracerPid      =", status.get("TracerPid"))
    print("Seccomp        =", status.get("Seccomp"), "filters=", status.get("Seccomp_filters"))
    print("NoNewPrivs     =", status.get("NoNewPrivs"))
    print("dockerenv      =", os.path.exists("/.dockerenv"))
    print("cgroup         =", read_first("/proc/1/cgroup"))
    print("dmi sys_vendor =", read_first("/sys/class/dmi/id/sys_vendor"))
    print("dmi product    =", read_first("/sys/class/dmi/id/product_name"))
    print("cpu hypervisor =", "hypervisor" in open("/proc/cpuinfo").read())
    print("uptime(s)      =", read_first("/proc/uptime").split()[0])

def windows_probe():
    k32 = ctypes.windll.kernel32
    k32.GetTickCount64.restype = ctypes.c_ulonglong
    k32.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
    k32.QueryPerformanceFrequency.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
    k32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]
    print("IsDebuggerPresent =", bool(k32.IsDebuggerPresent()))
    tick0 = k32.GetTickCount64()
    qpc = ctypes.c_longlong()
    k32.QueryPerformanceCounter(ctypes.byref(qpc))
    freq = ctypes.c_longlong()
    k32.QueryPerformanceFrequency(ctypes.byref(freq))
    time.sleep(0.2)
    tick1 = k32.GetTickCount64()
    qpc2 = ctypes.c_longlong()
    k32.QueryPerformanceCounter(ctypes.byref(qpc2))
    # 两个时间源若明显不一致，说明时间函数可能被 hook 或加速
    print("tick_delta_ms =", tick1 - tick0)
    print("qpc_delta_ms  =", (qpc2.value - qpc.value) * 1000.0 / freq.value)
    class MEMSTAT(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    ms = MEMSTAT(); ms.dwLength = ctypes.sizeof(ms)
    k32.GlobalMemoryStatusEx(ctypes.byref(ms))
    print("RAM(GiB) =", round(ms.ullTotalPhys / 1024**3, 1))

if __name__ == "__main__":
    print("platform:", platform.platform())
    if sys.platform.startswith("linux"):
        linux_probe()
    elif sys.platform == "win32":
        windows_probe()
    else:
        print("未覆盖的平台，仅打印基本信息")
```

运行方式：`python3 probe.py`（Linux）或 `python probe.py`（Windows）。所有读取失败都降级为文本，不会中断。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 裸机 Win11 也命中 hypervisor 位 | VBS/Hyper-V 默认启用，裸机也有虚拟化层 | 查 `msinfo32` 的“基于虚拟化的安全性”，并对比厂商叶 |
| 容器里判定为沙箱，CI 正常失败 | 把 `/.dockerenv` 当充分条件 | 同时看 seccomp、只读根、supervisor；容器不等于沙箱 |
| 时序检测在本机通过、目标机失败 | 阈值按本机 CPU 频率设定 | 多次采样取中位数，并在目标镜像里重测 |
| `NtQueryInformationProcess` 返回被篡改 | EDR/沙箱 hook 了 ntdll | 直接 syscall 对照，或与 PEB/行为证据交叉验证 |
| `ptrace(PTRACE_TRACEME)` 永远失败 | 进程已被 gdb/strace/supervisor 附着 | 读 `TracerPid` 区分父进程类型，再决定是否退出 |
| `cpuid` 厂商叶显示 `Microsoft Hv` | Hyper-V/VBS 而非沙箱 | 看 SMBIOS、输入历史与网络行为，不要单点否决 |
| 规避后程序行为更可疑 | 伪造引入了新的异常（时间跳变、API 不一致） | 对比 hook 前后的调用序列与返回值，确保一致性 |
| ARM64 上检测逻辑直接崩溃 | 照搬 x86 的 `cpuid` 指令 | 改用 `/proc/cpuinfo`、设备树与系统寄存器暴露面 |

## 进阶方向

- 自毁与反取证：见 [pwn-self-destruct.md](pwn-self-destruct.md)，沙箱可能加速 `sleep` 并改变删除时序。
- 注入面：见 [pwn-threadless-injection.md](pwn-threadless-injection.md)，EDR 的调用栈检测比环境指纹更难绕过。
- 线程池面：见 [pwn-poolparty-injection.md](pwn-poolparty-injection.md)，线程启动地址合法但回调落在私有页，属于行为层指纹。
- 内核侧观测：seccomp user notification、eBPF/LSM 审计，用户态伪造无法覆盖。
- 时间源：`CLOCK_MONOTONIC`、`CLOCK_BOOTTIME`、`QueryPerformanceCounter` 的交叉验证，是识别时间加速的稳定手段。

## 参考来源

1. [Check Point Evasions - Timing techniques](https://evasions.checkpoint.com/src/Evasions/techniques/timing.html)（访问于 2026-12-14）
2. [al-khaser - anti-debug/anti-VM test suite](https://github.com/LordNoteworthy/al-khaser)（访问于 2026-12-14）
3. [pafish - anti-sandbox/anti-VM tool](https://github.com/a0rtega/pafish)（访问于 2026-12-14）
4. [MITRE ATT&CK T1497 - Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)（访问于 2026-12-14）
5. [NtQueryInformationProcess](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess)（访问于 2026-12-14）
6. [seccomp filter 文档](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html)（访问于 2026-12-14）
7. [CAPE 沙箱文档](https://capev2.readthedocs.io/)（访问于 2026-12-14）
8. [Elastic - Doubling down on ETW call stacks](https://www.elastic.co/security-labs/threat-command/doubling-down-etw-callstacks)（访问于 2026-12-14）
