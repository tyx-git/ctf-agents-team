---
title: Windows 驱动 IOCTL 逆向与漏洞模式
categories: ["reverse"]
topics: ["DeviceIoControl 调用链", "IRP 与 IO_STACK_LOCATION", "IOCTL 码构造", "符号链接与权限"]
signals: ["DeviceIoControl", "IOCTL", "IRP_MJ_DEVICE_CONTROL", "METHOD_BUFFERED", "IoCreateDevice", "\\Device\\", "DosDevices"]
load_when: 分析 Windows 内核驱动暴露的攻击面，或对用户态程序调用 DeviceIoControl 的流程与 IOCTL 码做还原和漏洞判断。
---

# Windows 驱动 IOCTL 逆向与漏洞模式

> **适用版本**：Windows 10 21H2 / Windows 11 23H2 内核（NT 10.0.19041–22631），WDK 10.0.22621，WinDbg 10.0.22621，IDA 9.x / Ghidra 11.x。
> **最后更新**：2026-12-05
> **覆盖**：DeviceIoControl 用户态到内核的完整路径、IRP 结构与参数布局、IOCTL 码四段式构造、三种缓冲方式的边界语义、设备符号链接与 ACL、常见任意读写/提权漏洞形态。
> **参考**：Microsoft Learn 的驱动 IO 文档、Windows Internals 7th Part 1、ReactOS 源码中的 I/O 管理器实现、HEVD（HackSys Extreme Vulnerable Driver）。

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

**第一信号**：用户态代码里出现 `CreateFileW(L"\\\\.\\XXX")` 紧跟 `DeviceIoControl`，而 `IoControlCode` 是 `0x0022xxxx` 这类常量；或者驱动里出现 `IoCreateDevice` + `IoCreateSymbolicLink` + `IRP_MJ_DEVICE_CONTROL` 分发。

**5 分钟命令清单**

```bash
# 1. 用户态侧：找出所有设备句柄与 IOCTL 常量
strings -el target.exe | grep -iE '\\\\.\\|\\\\Device\\\\|DosDevices'
# IDA/Ghidra 中交叉引用 DeviceIoControl

# 2. 驱动侧：找设备名、符号链接、分发函数
strings -el drv.sys | grep -iE 'Device|DosDevices|GLOBALROOT'
# 反汇编找 IoCreateDevice/IoCreateSymbolicLink 的 RAX 返回值

# 3. 枚举已加载设备对象（需管理员）
# WinObj (sysinternals) 看 \GLOBAL??\ 下的符号链接
# 或 powershell:
Get-CimInstance Win32_PnPEntity | Where-Object {$_.Name -match 'YourDevice'}

# 4. 检查 ACL：默认 DACL 是否只允许 SYSTEM/Administrators
# 用 accesschk（sysinternals）
accesschk.exe -qo "\Device\YourDevice"

# 5. 静态标志位：快速判断缓冲方式
# IOCTL 码的 bit0-1 即 TransferType
```

| 现象 | 推断 |
| --- | --- |
| IOCTL 码 `& 3 == 0` | METHOD_BUFFERED，`SystemBuffer` 是内核池拷贝双方共用 |
| IOCTL 码 `& 3 == 1` | METHOD_IN_DIRECT，读缓冲 `SystemBuffer`/`MdlAddress` 指向用户输入 |
| IOCTL 码 `& 3 == 2` | METHOD_OUT_DIRECT，写缓冲同上但方向相反 |
| IOCTL 码 `& 3 == 3` | METHOD_NEITHER，`Type3InputBuffer`/`UserBuffer` 是**原始用户指针**，危险 |
| 设备名 `\Device\Xxx` 且符号链接 `\DosDevices\Xxx` | 用户态可 `CreateFile("\\.\Xxx")` |
| `CreateFile` 返回 `ERROR_ACCESS_DENIED` | 符号链接 DACL 限制，或设备对象 `FILE_DEVICE_SECURE_OPEN` 生效 |
| 分发函数先 `ProbeForRead/ProbeForWrite` 再访问 | 作者意识到 METHOD_NEITHER 风险 |
| 分发函数直接把 `Type3InputBuffer` 当结构体读 | 典型任意地址读/写原语 |
| `ExAllocatePool` 大小来自 `Parameters.DeviceIoControl.InputBufferLength` 未校验 | 池溢出/整数溢出候选 |

## 核心知识点

### 用户态调用链

```
DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped)
  → ntdll!NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
                                IoStatusBlock, IoControlCode,
                                InputBuffer, InputBufferLength,
                                OutputBuffer, OutputBufferLength)
    → 内核 nt!NtDeviceIoControlFile
      → IopXxxControlFile 构造 IRP，MajorFunction = IRP_MJ_DEVICE_CONTROL
        → IoCallDriver(DeviceObject, Irp)
          → 驱动的 DispatchDeviceControl(DeviceObject, Irp)
```

关键点：`dwIoControlCode` 直接透传为 `IrpSp->Parameters.DeviceIoControl.IoControlCode`，不做任何变换。用户态与内核看到的是同一个 32 位数。

### IRP 与 IO_STACK_LOCATION 参数布局

`IRP_MJ_DEVICE_CONTROL` 时，`IrpSp = IoGetCurrentIrpStackLocation(Irp)`，其 `Parameters.DeviceIoControl` 结构：

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| OutputBufferLength | ULONG | 输出缓冲长度 |
| InputBufferLength | ULONG | 输入缓冲长度 |
| IoControlCode | ULONG | 原始 IOCTL 码 |
| Type3InputBuffer | PVOID | 仅 METHOD_NEITHER 有效，用户态原始输入指针 |

`Irp->AssociatedIrp.SystemBuffer`：BUFFERED 下是内核池（输入输出共用一块，大小 = max(In, Out)）；DIRECT 下指向 MDL 描述的用户页。

`Irp->UserBuffer`：METHOD_NEITHER 时的用户输出指针（**未验证**）。

`Irp->MdlAddress`：IN_DIRECT/OUT_DIRECT 时为描述用户缓冲的 MDL。

`Irp->IoStatus.Information`：完成时返回的字节数，用户态 `lpBytesReturned` 取这个值。

### IOCTL 码四段式构造

```
#define CTL_CODE(DeviceType, Function, Method, Access) \
  (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
```

| 位段 | 宽度 | 位置 | 说明 |
| --- | --- | --- | --- |
| DeviceType | 16 | 16–31 | `FILE_DEVICE_UNKNOWN`=0x22，`FILE_DEVICE_NETWORK`=0x12 等 |
| Access | 2 | 14–15 | 0=ANY 1=READ 2=WRITE 3=READ\|WRITE（仅用于 IoBuildDeviceIoControlRequest 校验） |
| Function | 12 | 2–13 | 0x800–0xFFF 为厂商自定义区间 |
| Method | 2 | 0–1 | 0=BUFFERED 1=IN_DIRECT 2=OUT_DIRECT 3=NEITHER |

所以 `0x0022E000` = DeviceType 0x22 / Access 0 / Function 0x3800?? ——注意 Function 只有 12 位，`0xE000>>2 = 0x3800` 溢出，说明手写常量常把 Function 当 14 位用。**实测**：`0x0022E000 & 0x3 = 0` → BUFFERED。

逆向时快速解析：

```python
def parse(ioctl):
    return {
        'DeviceType': ioctl >> 16,
        'Access': (ioctl >> 14) & 3,
        'Function': (ioctl >> 2) & 0xFFF,
        'Method': ioctl & 3,
    }
```

### 三种缓冲方式的语义差异

| Method | Irp->AssociatedIrp.SystemBuffer | 输入在哪 | 输出在哪 | 内核必须做 |
| --- | --- | --- | --- | --- |
| BUFFERED(0) | 内核非分页池，I/O 管理器把用户 In 拷进来 | SystemBuffer | 同一块 SystemBuffer（偏移 0） | 写回后 I/O 管理器再拷出；设置 Information |
| IN_DIRECT(1) | 指向 MDL 描述的用户页（只读语义） | SystemBuffer/MdlAddress | UserBuffer 经 MDL 锁定 | Probe 由 I/O 管理器做，但长度仍需自校验 |
| OUT_DIRECT(2) | 同上，用户页可写 | SystemBuffer | 同上 | 同左 |
| NEITHER(3) | 为 NULL | `Type3InputBuffer`（用户指针） | `UserBuffer`（用户指针） | **必须** `ProbeForRead/Write` 并 `__try/__except` |

BUFFERED 的陷阱：输入输出**共用**同一块池，大小取两者最大值。若驱动先读输入结构、后写输出，且 `InputBufferLength < sizeof(input)`，读到的是未初始化池内存或输出缓冲区残留。

### 设备名、符号链接与权限

- `IoCreateDevice(DriverObject, sizeof(DEVICE_EXTENSION), &devName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &DeviceObject)` —— `FILE_DEVICE_SECURE_OPEN` 让打开时检查设备对象 DACL。
- `IoCreateSymbolicLink(&linkName, &devName)`，`linkName` 形如 `\DosDevices\MyDev`（用户态可见为 `\\.\MyDev`）。
- 不带 `SECURE_OPEN` 且无显式 DACL 时，**任何用户**都能 `CreateFile`，这是大量提权链的起点。
- 也可用 `\GLOBALROOT\Device\MyDev` 直接打开设备名绕过符号链接 ACL（`CreateFile` 支持 `\\?\GLOBALROOT` 前缀）。
- 现代驱动多用 `WdfDeviceCreateDeviceInterface` + `GUID_DEVINTERFACE_*`，用户态通过 `SetupDiGetClassDevs` 枚举，符号链接名形如 `\\?\GLOBALROOT\Device\000000XX`。

### 常见漏洞形态清单

| 模式 | 触发条件 | 后果 |
| --- | --- | --- |
| 任意地址读（Arbitrary Read） | NEITHER 下直接 `*(PUCHAR)Type3InputBuffer`，或从输入结构取 `Address` 字段 | 泄露内核内存、KASLR 绕过 |
| 任意地址写（Arbitrary Write） | 输入结构含 `Where`/`What` 字段且无校验 | 覆写 `_EPROCESS.Token` 提权 |
| 池溢出 | `ExAllocatePoolWithTag(size)` 后 `RtlCopyMemory(dst, SystemBuffer, InputBufferLength)` 且 size 来自另一字段 | 堆喷提权 |
| 整数溢出 | `size = count * elemsize` 用于分配，`count` 未限上界 | 小分配大拷贝 |
| 空指针解引用 | 未校验 `SystemBuffer` 直接解引用，NEITHER 下 `UserBuffer` 可为 NULL | BSOD / 可控 0 页映射提权 |
| 双重释放 / UAF | 设备扩展里缓存 MDL 或缓冲，未清指针即释放 | 池喷 |
| 未 Probe 的用户指针 | NEITHER 下不 `ProbeForWrite` 直接写 | 内核态任意写（用户可传内核地址） |
| 缺少 IoStatus 设置 | 成功路径未设 `Information`，用户态读到旧值 | 信息泄露（小） |
| 竞态 | 多线程同时发同一 IOCTL 改共享缓冲 | UAF |

## 攻击链与解题流程

### Step 1 — 定位设备接口

**目的**：确定用户态程序能打开哪个设备，以及分发路径是否真的存在。
**命令**

```powershell
# 静态：strings 找设备名与符号链接
strings -el app.exe | Select-String -Pattern '\\\\.\\|GLOBALROOT'

# 动态：Process Monitor 过滤 CreateFile + 结果，看 Name 与 Desired Access
# 或 API Monitor 挂 DeviceIoControl

# 内核侧枚举
# WinObj: \GLOBAL??\ 下找符号链接，双击看 Target
```

**前提**：有目标二进制；动态分析需同架构环境或 QEMU/VM。
**失败分支**：`CreateFile` 一直 `ACCESS_DENIED` → 换 `\\?\GLOBALROOT\Device\Xxx`；仍失败 → 设备 `SECURE_OPEN` 且 DACL 只给 SYSTEM，需先拿到管理员或利用其他驱动。

### Step 2 — 还原 IOCTL 码表

**目的**：把用户态每个调用点与内核分发分支一一对应。
**命令**

```text
IDA: 在 DeviceIoControl 上按 X 看调用点 → 第二个参数即 IOCTL 码
内核: DispatchDeviceControl 里常见形态
  cmp dword ptr [rsp+..], <code>
  je  handler_xxx
或 jump table: mov eax, [rip+table + rax*4]; jmp rax
```
**前提**：驱动未做控制流平坦化；有 PDB 更佳（`symchk /r drv.sys /s srv*C:\symbols*https://msdl.microsoft.com/download/symbols`）。
**失败分支**：是 switch jump table → 在 IDA 里 `Edit > Other > Specify switch idiom` 或手动解析 `.rdata` 表；驱动换了好几层分发（`IRP_MJ_CREATE` 里改 `DriverObject->MajorFunction`）→ 先跑一次再 dump，或看 `IoRegisterDriverReinitialization`。

### Step 3 — 判定缓冲方式与输入结构

**目的**：知道用户传的字节以何种方式进入内核，决定利用原语。
**命令**

```python
# 由 IOCTL 码反推 method，再从 handler 反推结构
ioctl = 0x0022E004
print(hex(ioctl & 3))  # 0 = BUFFERED
# handler 里观察:
#   读 [Irp+0x??] 取 SystemBuffer（BUFFERED/DIRECT 通用）
#   读 [IrpSp+0x08] 取 Type3InputBuffer（NEITHER）
```
**前提**：拿到 `_IRP` 与 `_IO_STACK_LOCATION` 的正确偏移（WinDbg `dt nt!_IRP`，Win11 22621 上 `AssociatedIrp.SystemBuffer` 在 0x18，`UserBuffer` 在 0x70，`MdlAddress` 在 0x08，`Tail.Overlay.CurrentStackLocation` 在 0xB8）。
**失败分支**：偏移对不上导致结构错位 → 用 `dt` 在目标版本确认；驱动自己 `IoGetCurrentIrpStackLocation` 是宏，反汇编里表现为 `mov rax,[rcx+0xB8]` 后 `sub rax, 0x48`。

### Step 4 — 施加原语并验证

**目的**：把"看起来有漏洞"变成可复现的读写。
**命令**

```c
// 任意读：先读 _EPROCESS.UniqueProcessId 确认地址正确
HANDLE h = CreateFileW(L"\\\\.\\VulnDev", GENERIC_READ|GENERIC_WRITE,
                       0, NULL, OPEN_EXISTING, 0, NULL);
struct { ULONG64 where; ULONG64 what; ULONG size; } in = { addr, 0, 8 };
ULONG64 out = 0; DWORD br = 0;
DeviceIoControl(h, 0x0022E00C, &in, sizeof(in), &out, sizeof(out), &br, NULL);
```
**前提**：已确认结构字段顺序（用 BUFFERED 时可先发一次合法请求让驱动回显结构布局）。
**失败分支**：读回全 0 或异常 → 结构字段顺序错、或驱动对 `where` 做了 `MmIsAddressValid` 检查；写操作 BSOD → 目标地址不可写（`_EPROCESS` 字段偏移随版本变，用 `dt nt!_EPROCESS Token` 查）。

### Step 5 — 从漏洞到提权/CTF flag

**目的**：把原语转化为稳定成果。
**命令**

```text
典型链：任意读 → 泄露 nt! 基址与当前 _EPROCESS → 任意写覆盖 Token 为 System
或：池溢出 → 覆盖相邻对象的 FunctionPointer / 回调
CTF 场景：常见是读 flag 所在内核地址，或写一个 callback 执行 shellcode
```
**前提**：能稳定触发；SMEP/SMAP/KVA Shadow 需考虑（用户态 shellcode 不可直接执行）。
**失败分支**：开了 HVCI/KDP → 写代码段无效，改数据段（Token）；开了 SMEP → 用 ROP 或改 CR4（需先找 gadget）。

## 常见变体与绕过

- **WDF/KMDF 驱动**：不再手写 `DispatchDeviceControl`，逻辑在 `EvtIoDeviceControl`。反汇编仍是同一个 `IRP_MJ_DEVICE_CONTROL` 路径，但会先进 `Wdf01000!FxIoQueueDispatchIoControl`，定位 handler 要找 `WdfRequestRetrieveInputBuffer/OutputBuffer` 的调用者。
- **设备名混淆**：驱动在 `DriverEntry` 里动态构造名字（`RtlInitUnicodeString` 拼接），静态 strings 看不到 → 断 `IoCreateSymbolicLink` 看参数。
- **IOCTL 码运行时计算**：`CTL_CODE(...)` 内联成移位或指令，静态是常量但 IDA 可能显示为表达式 → 手动算或断点看 `IrpSp->Parameters.DeviceIoControl.IoControlCode`。
- **过滤驱动**：上层 filter 会改 `IoControlCode` 或直接完成 IRP；用 `!irp` 扩展看栈。
- **`FILE_DEVICE_SECURE_OPEN` 缺失** 是最常见的绕过点，用户态直接 `CreateFile` 成功即说明无保护。
- **消息型 vs 请求型**：`IRP_MJ_INTERNAL_DEVICE_CONTROL` 只能内核调用，但部分驱动把相同 handler 挂到两个 MajorFunction 上，导致 `DeviceIoControl` 也能触发内部功能（**仅推测，需实测**）。
- **32/64 位结构差异**：WOW64 进程调用 `DeviceIoControl` 时驱动看到的结构仍是 64 位内核布局，但用户传入的指针被截断/符号扩展，容易造成地址校验绕过。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| WinDbg (Preview) | 10.0.22621 | 内核调试、`dt`、`!irp` |
| IDA Pro | 9.0+ | 驱动反汇编、switch 识别 |
| Ghidra | 11.0.3 | 免费替代，需手动加载 nt 类型库 |
| API Monitor | v2 alpha | 用户态 DeviceIoControl 参数记录 |
| Process Monitor | 3.9x | 看 CreateFile/结果 |
| WinObj | 2.3x | 枚举 `\GLOBAL??` 符号链接 |
| accesschk | 6.02 | 查设备 ACL |
| Visual Studio + WDK | 10.0.22621 | 编测试驱动/客户端 |
| HEVD | git head | 漏洞练习靶场 |

### 模板 1：IOCTL 码解析与枚举

```python
#!/usr/bin/env python3
import sys, struct
FUNCS = {0: 'BUFFERED', 1: 'IN_DIRECT', 2: 'OUT_DIRECT', 3: 'NEITHER'}
for a in sys.argv[1:]:
    v = int(a, 0)
    print(f"{v:#010x} dev={v>>16:#06x} access={(v>>14)&3} "
          f"func={(v>>2)&0xFFF:#05x} method={FUNCS[v&3]}")
```

### 模板 2：最小复现客户端（NEITHER 任意读）

```c
#include <windows.h>
#include <stdio.h>
#pragma pack(push,1)
typedef struct { unsigned long long where; unsigned long size; } REQ;
#pragma pack(pop)
int main(int argc, char** argv) {
    if (argc < 3) return 1;
    HANDLE h = CreateFileA("\\\\.\\VulnDev", GENERIC_READ|GENERIC_WRITE,
                           0, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 1; }
    REQ r = { _strtoui64(argv[1], 0, 0), (unsigned long)atoi(argv[2]) };
    unsigned char buf[256] = {0}; DWORD br = 0;
    BOOL ok = DeviceIoControl(h, 0x0022E00C, &r, sizeof r, buf, sizeof buf, &br, 0);
    printf("ok=%d br=%lu err=%lu\n", ok, br, GetLastError());
    for (DWORD i = 0; i < br && i < 256; i++) printf("%02x ", buf[i]);
    return 0;
}
```

### 模板 3：WinDbg 常驻命令

```text
!drvobj \Driver\VulnDrv 2        // 看 MajorFunction 表
dt nt!_IRP AssociatedIrp UserBuffer MdlAddress
dt nt!_IO_STACK_LOCATION Parameters.DeviceIoControl
!irp <addr> 1                    // 看当前栈位置与参数
ba e 1 nt!NtDeviceIoControlFile  // 断所有 IOCTL 入口
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 `SystemBuffer` 偏移当成固定 0x18 | 读结构得到垃圾 | WinDbg `dt nt!_IRP` 看目标版本实际偏移 |
| 认为 BUFFERED 下输入输出是两块内存 | 写输出后输入被覆盖 | 源码/汇编里两者都是 `SystemBuffer`，同一块 |
| 混淆 `Information` 与 `lpBytesReturned` | 用户态读到 0 字节 | `Irp->IoStatus.Information` 才是来源 |
| NEITHER 下直接解引用 `SystemBuffer` | 空指针 BSOD | `SystemBuffer` 在 NEITHER 下为 NULL，应用 `Type3InputBuffer` |
| IOCTL 码 Access 位当作权限检查 | 以为 Access=READ 就不能写 | Access 位只在 `IoBuildDeviceIoControlRequest` 校验，用户态 `DeviceIoControl` 不检查 |
| Function 字段算成 14 位 | 解析出的码与原常量不符 | 用 `(v>>2)&0xFFF`，对比 `CTL_CODE` 宏展开 |
| 忽略 `IoStatus.Information` 必须 ≤ 输出长度 | 用户态 `DeviceIoControl` 返回 `ERROR_MORE_DATA` 或内存破坏 | 驱动里 clamp `Information = min(Information, OutputBufferLength)` |
| 静态分析假设驱动已 `FILE_DEVICE_SECURE_OPEN` | 用户态直接打开成功 | `accesschk -qo "\Device\Name"` 看 DACL，实际跑一次 `CreateFile` |
| 用 32 位客户端测 64 位驱动 | 指针被截断，原语打不中 | 编 x64 客户端；或看 `IsWow64Process` |

## 进阶方向

- **IRP 重定向/hook**：`IoAttachDeviceToDeviceStack` 实现过滤，理解 `DeviceObject->StackSize` 与 `IoSkipCurrentIrpStackLocation` 的正确用法。
- **WDF 队列**：`WdfIoQueueCreate` 的 `PowerManaged`/`Serial` 语义影响竞态窗口，是找 UAF 的方向。
- **Driver Verifier**：开 `Special Pool`/`Pool Tracking`/`IRQL Checking` 快速暴露溢出与非法 IRQL 访问。
- **补丁对比（Patch Diffing）**：拿修好前后两个 `.sys` 在 BinDiff/Diaphora 里对比，`IoControlCode` 分支差异直接指到漏洞点。
- **符号服务器与类型重建**：`pdb` 缺失时用 Ghidra + 手写 `_IRP` 结构体，或从 `ntoskrnl` 的 PDB 复制类型。

## 参考来源

1. DeviceIoControl 函数文档（Microsoft Learn） — https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol（访问于 2026-12-05）
2. CTL_CODE 宏与 IOCTL 缓冲方式 — https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes（访问于 2026-12-05）
3. IRP 主要功能码参考 — https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/irp-major-function-codes（访问于 2026-12-05）
4. _IO_STACK_LOCATION 结构（WinDbg 文档） — https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location（访问于 2026-12-05）
5. Buffer Descriptions for I/O Control Codes — https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes（访问于 2026-12-05）
6. HackSys Extreme Vulnerable Driver (HEVD) — https://github.com/hacksysteam/HackSysExtremeVulnerableDriver（访问于 2026-12-05）
7. Windows Internals 7th Edition Part 1（I/O 管理器章节） — https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals（访问于 2026-12-05）
8. ReactOS I/O 管理器源码 — https://github.com/reactos/reactos/tree/master/ntoskrnl/io（访问于 2026-12-05）
9. IoCreateDevice / FILE_DEVICE_SECURE_OPEN — https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatedevice（访问于 2026-12-05）
