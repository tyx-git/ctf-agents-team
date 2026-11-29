---
title: CTF Pwn - Windows 内核漏洞利用
categories: ["pwn"]
topics:
  - windows kernel
  - kmdf driver
  - ioctl
  - pool spray
  - token stealing
  - eprocess
  - kaslr
  - windbg
signals:
  - .sys
  - IOCTL
  - DeviceIoControl
  - Windows kernel
  - pool
  - token
  - HEVD
  - WinDbg
  - _EPROCESS
  - SeDebugPrivilege
  - testsigning
load_when: 附件是 Windows 驱动 .sys 加测试 exe，题目要求提权到 NT AUTHORITY\SYSTEM 读 flag，需要分析 IOCTL 接口并做池风水/令牌窃取。
---

# CTF Pwn - Windows 内核漏洞利用

> **适用版本**: Windows 10 21H2/22H2、Windows 11 23H2/24H2；WDK 10.0.22621+、WinDbg Preview、Visual Studio 2022
> **最后更新**: 2026-11-29
> **覆盖**: 驱动题形态、IOCTL 解码、驱动通信、漏洞类型、池风水与令牌窃取、KASLR/SMEP/SMAP/CFG 绕过、WinDbg 双机调试、HEVD 练习
> **参考**: Sekai CTF 2024 Process Flipper 题解、vergiliusproject、HEVD、Microsoft WDK 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [题目环境与文件构成](#题目环境与文件构成)
  - [驱动通信与 IOCTL 解码](#驱动通信与-ioctl-解码)
  - [常见漏洞类型](#常见漏洞类型)
  - [利用原语与关键偏移](#利用原语与关键偏移)
  - [地址泄露与 KASLR](#地址泄露与-kaslr)
  - [保护机制与绕过](#保护机制与绕过)
  - [双机调试与符号](#双机调试与符号)
  - [HEVD 练习路线](#hevd-练习路线)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Windows 内核题的特征非常好认：附件里有一个 `.sys`、一个 `run.bat`/`start.bat`、一个测试用的 `.exe`，有时再给 `.pdb` 或 `.inf`。虚拟机是 Win10/Win11，题目要求把普通进程提权到 `NT AUTHORITY\SYSTEM` 后读 `C:\flag.txt`（或 `\\.\flag`、共享目录）。

1. `file *.sys`、`dumpbin /headers`：KMDF 还是 WDM、有没有 `/guard:cf`；`strings -el` 找设备名与符号链接（`\Device\`、`\DosDevices\`）。
2. 读 `run.bat`：用什么加载驱动（`sc create`、OSRLoader、`kdmapper`）、是否 `testsigning on`、有没有开内核调试口。
3. IDA/Ghidra 找 `DriverEntry`，顺 `IRP_MJ_CREATE`、`IRP_MJ_DEVICE_CONTROL` 找到 `IoControlCode` 的 `switch`。
4. 把每个 IOCTL 的 `DeviceType/Access/Function/Method` 解出来，标出处理函数与缓冲区长度校验。
5. 看测试 exe：`CreateFileA("\\\\.\\Xxx")` + `DeviceIoControl`，它的参数结构体就是输入格式。

| 现象 | 含义 | 下一步 |
|---|---|---|
| `\\\\.\\Foo` 可 `CreateFile` | 无 ACL 限制，用户态直达 | 直接构造 IOCTL |
| 只有 `\\Device\\Foo` | 需要 `DefineDosDevice` 或管理员 | 先提权或找符号链接 |
| `Method 3 (NEITHER)` | 驱动直接解引用用户指针 | 查 `ProbeForRead/Write`，可能任意读写 |
| `Method 0 (BUFFERED)` | 系统缓冲区 | 看 `InputBufferLength` 校验 |
| IOCTL 设置任意 bit | 经典 bit-flip 原语 | 直接改 `_EPROCESS` 字段 |
| `bcdedit /debug on` | 出题人鼓励调试 | 接 WinDbg，省大量时间 |

## 核心知识点

### 题目环境与文件构成

附件通常包含 `run.bat`、目标驱动 `Xxx.sys`、测试客户端 `Xxx.exe`、VM 内的 `flag.txt`（普通用户不可读），可能还有 `.pdb`。本地复现时以管理员加载驱动：

```bat
bcdedit /set testsigning on
bcdedit /set nointegritychecks on
sc create Flipper type= kernel binPath= C:\chal\ProcessFlipper.sys
sc start Flipper
```

Win11 24H2 默认开 HVCI 时会拒自签名驱动，需要 `bcdedit /set hvci off`；题目环境通常已配好，别在远程改。测试客户端：

```c
HANDLE h = CreateFileA("\\\\.\\ProcessFlipper", GENERIC_READ|GENERIC_WRITE,
                       0, NULL, OPEN_EXISTING, 0, NULL);
DWORD ret = 0;
DeviceIoControl(h, 0x222004, &in, sizeof(in), NULL, 0, &ret, NULL);
```

### 驱动通信与 IOCTL 解码

IOCTL 由 `CTL_CODE(DeviceType, Function, Method, Access)` 拼成：`DeviceType` 在 bit 31..16，`Access` 在 15..14，`Function` 在 13..2，`Method` 在 1..0。以 Sekai CTF 2024 Process Flipper 为例：

| IOCTL | DeviceType | Access | Function | Method | 语义 |
|---|---|---|---|---|---|
| `0x222004` | 0x22 | 0 | 0x801 | 0 | 置位（BUFFERED） |
| `0x222008` | 0x22 | 0 | 0x802 | 0 | 清位（BUFFERED） |

四种 Method 的语义与坑：

| Method | 驱动拿到的指针 | 注意 |
|---|---|---|
| 0 BUFFERED | `Irp->AssociatedIrp.SystemBuffer` | 输入输出共用，长度看 `InputBufferLength` |
| 1 IN_DIRECT | `Irp->MdlAddress` → `MmGetSystemAddressForMdlSafe` | 长度 `InputBufferLength` |
| 2 OUT_DIRECT | 同上 | 长度 `OutputBufferLength` |
| 3 NEITHER | `Type3InputBuffer` / `Irp->UserBuffer` | 必须 `ProbeForRead/Write`，否则任意地址读写 |

Python 快速探测（不编译）：

```python
import ctypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
h = k32.CreateFileA(b"\\\\.\\ProcessFlipper", 0xC0000000, 0, None, 3, 0, None)
buf = (ctypes.c_char * 8)(); ret = ctypes.c_ulong(0)
k32.DeviceIoControl(h, 0x222004, buf, 8, None, 0, ctypes.byref(ret), None)
```

连续调用、改变输入长度看返回码变化，就能反推 `if (len < N) return STATUS_INVALID_PARAMETER;` 的边界。

### 常见漏洞类型

| 类型 | 驱动里的样子 | 触发 | 典型利用 |
|---|---|---|---|
| 栈溢出 | `RtlCopyMemory(buf, in, len)` 未校验 | 大输入 IOCTL | 覆盖返回地址 → ROP |
| 池溢出 | 分配 `size` 后拷贝 `len > size` | 大输入 | 覆盖相邻池块对象头/回调指针 |
| 任意写 | `*(uint64_t*)addr = value` | 地址可控 | 改 `_EPROCESS.Token` |
| 任意读 | 把 `addr` 内容写回输出 | 地址可控 | 泄露内核基址、对象地址 |
| 空指针解引用 | 未校验 `ExAllocatePool` 返回值 | 制造分配失败 | 映射零页（Win7 可行） |
| UAF | 释放后另一 IOCTL 仍可访问 | 释放 + 重分配 | 池风水后覆盖对象 |
| 未初始化泄露 | 输出缓冲区未清零 | 读回残留 | 泄露指针破 KASLR |

反编译时重点盯三件事：长度是否与分配大小比较、`addr`/`offset` 是否范围检查、用户值是否被当指针或下标。

### 利用原语与关键偏移

CTF 驱动题最省事的路线是**不写 shellcode，直接改令牌**。偏移全部随 build 变化，必须 `dt` 现场确认：

```text
kd> dt nt!_EPROCESS
   +0x440 UniqueProcessId        (Win10 1903 附近，示例)
   +0x4b8 Token                  (Win10 22H2，示例)
   +0x8b8 DiskCounters           (Win10 22H2，示例)
kd> dt nt!_TOKEN                 ; +0x040 Privileges
kd> dt nt!_SEP_TOKEN_PRIVILEGES  ; +0x000 Present / +0x008 Enabled
```

必记事实：

- `Token` 是 `EX_FAST_REF`，低 4 位是引用计数，取值 `token & ~0xf`；若掩码后不是 `0xffff8...` 开头的对象地址，试 `& ~0x7`。
- `Privileges.Present/Enabled` 各 64 位，置 bit 20 即 `SeDebugPrivilege`；直接写全 `0xffffffffffffffff` 更省事。
- 按 `UniqueProcessId == 4` 沿 `ActiveProcessLinks` 找 System 进程并复制 `Token` 是经典提权，但通常要求两次写。
- `PreviousMode` 在 `_KTHREAD`（示例 0x232 一带），改它可让 `Nt*` 把用户指针当内核指针，现代版本另有校验。
- 池风水（pool spray）：用同名同大小的 `NtAllocateReservedVirtualMemory`、命名管道 EA、`NtCreateEvent` 等占位，先喷满再释放目标大小，让 UAF/溢出落到可控对象上。

Sekai Process Flipper 的路线值得单记：驱动提供「翻转 `_EPROCESS` 任意 bit」的原语，参数是 bit 序号（内部乘 8 转字节偏移）。先把 `+0x8b8` 的 `DiskCounters.BytesWritten` 指针改成 `目标地址 - 0x8`，再用 `WriteFile` 写临时文件让计数器自增，于是「计数器递增」变成「向任意地址写 8 字节」；读侧用 `NtQuerySystemInformation(SystemProcessInformation)` 把 `SYSTEM_PROCESS_INFORMATION` 尾部的 `PROCESS_DISK_COUNTERS` 读回来，得到任意地址 8 字节读。拿到 token 指针后用同一原语把 `Privileges` 全置 1，再 `OpenProcess` 拿 SYSTEM token。

### 地址泄露与 KASLR

| 手段 | API | 可用性 |
|---|---|---|
| 驱动对象/内核模块 | `NtQuerySystemInformation(SystemModuleInformation)` | Win7 可用；Win8.1 后返回 0 基址 |
| 内核模块基址 | `EnumDeviceDrivers`/`K32EnumDeviceDrivers` | 多数版本可用 |
| 句柄表泄露 | `SystemExtendedHandleInformation` | 部分 build 泄露对象地址 |
| 大池信息 | `SystemBigPoolInformation (66)` | 老版本泄露池块地址与 tag |
| 驱动自带泄露 | 题目 IOCTL 读回未初始化缓冲区 | 最可靠，优先找 |
| 计时侧信道 | `QueryPerformanceCounter` | 少见、不稳定 |

拿到 `ntoskrnl` 基址后，函数地址 = base + RVA；RVA 必须从**目标版本**的 `ntoskrnl.exe` 用 `dumpbin /exports` 或 `? nt!ExAllocatePool` 取。CTF 一般固定镜像，算一次即可。

### 保护机制与绕过

| 机制 | 作用 | 绕过 |
|---|---|---|
| KASLR | 内核基址随机 | 泄露基址，或用驱动内绝对地址 gadget |
| SMEP | 内核不能执行用户页 | ROP `mov cr4, rax` 清位，或直接改 token 不执行代码 |
| SMAP | 内核不能读写用户页 | `stac/clac`，或走 `ProbeFor*` 包装 |
| CFG | 间接调用目标校验 | 只调带 metadata 的合法函数入口，或用 `ret` gadget |
| HVCI | 代码完整性 | 题目通常关闭；开启时只能数据攻击 |
| KPTI | 用户/内核页表隔离 | 内核态利用不受影响 |

实践顺序：**先找数据攻击目标**（token、`PreviousMode`、回调、`_SEH` 表），确实要执行自定义代码时才做 ROP 关 SMEP。

### 双机调试与符号

被调试机（管理员）：

```bat
bcdedit /debug on
bcdedit /dbgsettings serial debugport:1 baudrate:115200
```

VM 串口 1 映射到命名管道 `\\.\pipe\com_1`，宿主机 WinDbg：`File → Kernel Debug → COM → Pipe`。常用命令：

```text
!process 0 0            ; 列进程与 EPROCESS 地址
dt nt!_EPROCESS 0xffff... Token
lm m ProcessFlipper     ; 驱动基址与符号
.reload /f ProcessFlipper.sys
bp ProcessFlipper!DriverEntry
!pool <addr>            ; 查池块
!analyze -v             ; 蓝屏原因
```

有 `.pdb` 自动加载符号；没有就用 `dumpbin /exports` 找导出，再用 IDA 里的 `DriverEntry` 偏移 `add-symbol-file` 重定位。

### HEVD 练习路线

| 练习 | 原语 | 关键点 |
|---|---|---|
| StackOverflow | 栈溢出 | 找 `__security_cookie`，ROP 提权 |
| WriteWhatWhere | 任意写 | 直接改 token |
| ArbitraryOverwrite | 固定值任意写 | 配合池风水改回调 |
| UseAfterFree | UAF | `NtAllocateReservedVirtualMemory` 占位 |
| DoubleFetch | 双取 | 用户态线程改参数制造 TOCTOU |

HEVD 的 Write-What-Where 里有 `mov rcx, [rbx+0x358]`——`0x358` 是 1809 时代的 token 偏移，说明**照抄偏移必然失败**，必须按目标 build 重新 `dt`。

## 攻击链与解题流程

1. **侦察**：`strings -el` 找设备名；IDA 找 `DriverEntry` → `IRP_MJ_DEVICE_CONTROL`；列全 IOCTL 与处理函数。
2. **建立通信**：写最小 exe，`CreateFileA` + `DeviceIoControl` 打通，记录每个 IOCTL 的返回码。
3. **定位原语**：把参数与内存操作对上——offset/长度/指针哪个可控；用「读自己写的值」验证读写原语真实存在。
4. **泄露**：优先驱动自带泄露，确定 `ntoskrnl` 基址与目标 `_EPROCESS` 地址；没有就试 `EnumDeviceDrivers`。
5. **提权**：改 token 或 `Privileges`，验证 `whoami`；失败先查 `EX_FAST_REF` 掩码与偏移。
6. **读 flag**：以 SYSTEM 打开 `C:\flag.txt`，或 `OpenProcess` SYSTEM 进程 + `ReadProcessMemory`；也可以 `system("cmd /c type C:\flag.txt")`。
7. **稳定化**：远程每次重启 ASLR 变化，脚本必须现场泄露，禁止硬编码基址。

## 常见变体与绕过

- **只有 `Method 3` 且无 probe**：直接构造任意读写，用 `MmGetSystemRoutineAddress` 或已知 RVA 定位函数。
- **驱动限制调用进程**：检查 `PsGetCurrentProcessId`，用 `CreateProcessAsUser` 或直接改比较值。
- **对象/注册表回调劫持**：`ObRegisterCallbacks` 的 `PreOperation` 在池里，UAF 后覆盖（需 SMEP 绕过）。
- **Win11 24H2 结构变化**：`_EPROCESS` 大小 `0xb80`，token、`DiskCounters` 偏移都变，务必 `dt`。
- **HVCI 开启**：不能执行 shellcode，专用数据攻击改 token。
- **flag 在 SYSTEM 进程内存里**：提权后 `ReadProcessMemory` 读 `lsass`/`services`，按 `flag{` 搜。

## 工具与脚本模板

C 侧通信骨架（`cl /nologo /O2 client.c /link /out:client.exe`）：

```c
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv) {
    HANDLE h = CreateFileA("\\\\.\\ProcessFlipper", GENERIC_READ|GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("open fail %lu\n", GetLastError()); return 1; }
    DWORD in[2] = { (DWORD)strtoul(argv[1],0,0), (DWORD)strtoul(argv[2],0,0) }, ret = 0;
    BOOL ok = DeviceIoControl(h, 0x222004, in, sizeof(in), NULL, 0, &ret, NULL);
    printf("ok=%d err=%lu\n", ok, GetLastError());
    return 0;
}
```

Python 编排（上传 exe、执行、收 flag）：

```python
from pwn import *
io = remote(host, port)
io.sendlineafter(b'> ', b'client.exe 0x1234 8')
io.sendline(b'type C:\\flag.txt')
print(io.recvall(timeout=10))
```

内核 shellcode（令牌替换，偏移按 build 改，仅示意）：

```asm
mov rax, gs:[0x188]      ; KPCR->CurrentThread (x64 示例)
mov rax, [rax+0x220]     ; KTHREAD->Process (示例)
mov rcx, [rax+0x4b8]     ; 当前 Token，链表遍历省略
and rcx, ~0xf
```

## 易错点与验证

| 坑 | 表现 | 处理 |
|---|---|---|
| 照抄网上偏移 | 改完 token 蓝屏或无效 | 用目标 VM 的 `dt nt!_EPROCESS` 重新取值 |
| `Token` 未去低位 | 得到非法地址，访问即蓝屏 | `& ~0xf`，验证页对齐 |
| `NEITHER` 未 probe | 用户指针解引用崩溃 | `ProbeForRead/Write` 或 `MmProbeAndLockPages` |
| 池风水失败 | 覆盖到错误 chunk | 固定 tag/大小，先喷 0x1000 个再释放空洞 |
| WinDbg 连不上 | 管道名/波特率错 | `bcdedit /dbgsettings` 核对，串口映射成 pipe |
| 驱动加载失败 0x577 | 签名/测试模式 | `testsigning on` 后重启，`sc query` 看状态 |
| 远程无回显 | 交互只走 TCP 包装 | 输出重定向到文件或管道再读 |

验证里程碑：`DeviceIoControl` 成功 → 原语自测 → 泄露值与 WinDbg 一致 → `whoami` 变化 → flag 含 `flag{`。

## 进阶方向

- 读 WDK 的 `IRP_MJ_DEVICE_CONTROL` 与 `METHOD_*` 章节，理解 `SystemBuffer` 生命周期。
- 练完 HEVD 全部练习，再做 2–3 个真实 CVE POC（如 CVE-2021-1732，Win32k 提权，细节以官方公告为准）。
- 与 [pwn-windows-userland.md](pwn-windows-userland.md) 对照：用户态堆/CFG 技巧可迁移；驱动逆向参考 [reverse-static-analysis.md](reverse-static-analysis.md)。
- Windows 大版本更新后，用 vergiliusproject 重新核对 token、`DiskCounters`、`ActiveProcessLinks` 三处偏移。

## 参考来源

- [Sekai CTF 2024 - Windows Kernel Challenge Process Flipper](https://nu1lptr0.github.io/2024/10/10/windows-kernel-challenge-process-flipper.html) — 访问于 2026-11-29
- [Vergilius Project - _EPROCESS](https://www.vergiliusproject.com/kernels/x64/windows-10/22h2/_EPROCESS) — 访问于 2026-11-29
- [Vergilius Project - _TOKEN](https://www.vergiliusproject.com/kernels/x64/windows-10/22h2/_TOKEN) — 访问于 2026-11-29
- [HackSys Extreme Vulnerable Driver](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver) — 访问于 2026-11-29
- [Microsoft WDK - IRP_MJ_DEVICE_CONTROL](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/irp-mj-device-control) — 访问于 2026-11-29
- [HEVD Win10 22H2 ArbitraryOverwrite](https://0dr3f.github.io/HEVD_Win10_22H2_ArbitraryOverwrite) — 访问于 2026-11-29
- [WinDbg Kernel-Mode Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/setting-up-a-null-modem-cable-connection) — 访问于 2026-11-29
