---
title: "CTF Pwn - BYOVD：自带易受攻击驱动与被吊销的黑名单"
categories: ["pwn"]
topics:
  - "驱动加载门槛：签名、WHQL、微软黑名单与 Vulnerable Driver Blocklist"
  - "IOCTL 通信模型：METHOD_BUFFERED / IN/OUT_DIRECT 与 SYSTEM_BUFFER"
  - "任意物理内存读写驱动的典型实现与指针校验缺口；从驱动原语到内核任意读写：MmMapIoSpace / \\Device\\PhysicalMemory"
  - "关闭 DSE 与 pgm 的目标内核差异"
  - "EDR 检测面：驱动加载审计与 IOCTL 行为特征"
signals:
  - "目标机上有第三方驱动 .sys 且服务 ImagePath 可写"
  - "存在 \\Device\\ 或 \\DosDevices\\ 设备对象名可被 CreateFile 打开"
  - "驱动版本号落在已知易受攻击驱动清单区间"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - BYOVD：自带易受攻击驱动与被吊销的黑名单

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2（x64）；WDK 10.0.22621+；WinDbg Preview
> **最后更新**：2026-12-10
> **覆盖**：加载门槛、IOCTL 解码、物理内存原语、DSE 与 PatchGuard、EDR 检测面
> **参考**：Microsoft 驱动签名与易受攻击驱动阻止列表文档、LOLDrivers、Windows Internals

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

BYOVD 不是写一个漏洞驱动，而是借一枚微软仍放行的签名驱动。Triage 只回答三件事：能不能加载、能不能通信、原语有多强。

- **信号：第三方 .sys 落在用户可写目录**：`ImagePath` 指向 `%TEMP%`、`C:\Users\Public` 或下载目录，且服务 `Type=1`、`Start=3`，说明加载链没有被硬化。
- **信号：`\\.\Name` 可直接 `CreateFile`**：`WinObj` 里能看到对应的 `\Device\Name` 与 `\DosDevices\Name`，`IoCreateDevice` 没设严格 SDDL，普通用户即可发 IOCTL。
- **信号：驱动版本停在旧区间**：文件版本或签名时间戳早于厂商修复版本，哈希命中公开的易受攻击驱动清单，通常仍能过签名校验。
- **判读：`Method 3 (NEITHER)` 优先**：处理函数直接解引用 `Irp->UserBuffer` 且没有 `ProbeForRead/Write` 时，任意地址读写几乎白送。
- **判读：结构体里有物理地址字段**：`ULONGLONG PhysicalAddress` 加 `ULONG Length` 的组合配上 `MmMapIoSpace`，等价于整机物理内存。
- **判读：加载被拦的返回码**：`577` 是签名问题，`1275` 是阻止列表，`1058` 是服务被禁用，三者对应完全不同的绕法。

先判加载面再判原语强度：加载被拦时先换驱动，通信不通时先换 IOCTL，原语不足时才进页表。

## 核心知识点

六节按「能不能加载 → 怎么通信 → 原语怎么来 → 怎么变成任意读写 → 怎么关防护 → 怎么被看见」排列。

### 1. 驱动加载门槛：签名、WHQL、微软黑名单与 Vulnerable Driver Blocklist

x64 Windows 的内核模块要过三道彼此独立的闸门：镜像签名验证、内存完整性（HVCI）、易受攻击驱动阻止列表。BYOVD 的前提正是第一道放行、第三道没命中，借的是「合法签发但实现有洞」的驱动。

签名验证在镜像映射前由 `ci.dll` 完成。Win10 1607 之后微软不再签发新的交叉签名证书，正式渠道只剩 WHQL 与 Attestation；测试签名要 `bcdedit /set testsigning on` 且关闭 Secure Boot，CTF 环境通常已经配好。

阻止列表是另一套机制：按文件名、文件哈希、版本区间匹配，由 WDAC 策略随 Windows 更新下发。Win11 22H2 起在默认开启内存完整性的机器上自动生效，Win10 则取决于「内存完整性」开关，所以同一枚驱动可能 A 机能加载、B 机报 `1275`。

服务注册表键决定「能不能被加载」：`HKLM\SYSTEM\CurrentControlSet\Services\<Name>` 下的 `ImagePath`、`Type=1`（内核驱动）、`Start=3`（按需）、`ErrorControl=1`。`ImagePath` 可写就等于可以在不改二进制的前提下换驱动。

```bat
sc create byovd type= kernel binPath= C:\temp\drv.sys start= demand
sc start byovd
sc query byovd
```

`sc create` 只写注册表，真正加载走 `NtLoadDriver`，需要 `SeLoadDriverPrivilege`；被 UAC 降权的进程即使属于管理员组也没有这项特权。

`kdmapper` 一类手动映射器绕过服务与 `NtLoadDriver`：在池里手工铺 PE、修导入与重定位、直接调 `DriverEntry`。它不产生服务键也就没有 `7045`，但驱动对象缺少合法加载记录，在启用加载回调的机器上更显眼；返回码则是另一套诊断语言，`577` 签名无效、`1275` 被策略阻止、`1058` 服务被禁用、`5` 权限不足、`2` 路径错误。

### 2. IOCTL 通信模型：METHOD_BUFFERED / IN/OUT_DIRECT 与 SYSTEM_BUFFER

IOCTL 码不是随便取的数，它由四段拼成：`CTL_CODE(DeviceType, Function, Method, Access)`。

```c
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
```

位域要背下来：bit31–16 是 `DeviceType`，bit15–14 是 `Access`，bit13–2 是 `Function`，bit1–0 是 `Method`。自定义驱动常取 `DeviceType=0x22`（`FILE_DEVICE_UNKNOWN`），`Function` 落在 `0x800–0xFFF` 的厂商区间，`Access` 取 `FILE_ANY_ACCESS=0`、`FILE_READ_ACCESS=1`、`FILE_WRITE_ACCESS=2`，它只参与 I/O 管理器的访问检查，大量驱动根本不看；于是 `CTL_CODE(0x22, 0x801, 0, 0)` 等于 `0x220000 | 0x2004` 即 `0x222004`，Method 换成 3 就是 `0x222007`。

| Method | 值 | 驱动侧指针 | 长度字段 |
|---|---|---|---|
| BUFFERED | 0 | `Irp->AssociatedIrp.SystemBuffer` | `InputBufferLength` / `OutputBufferLength` |
| IN_DIRECT | 1 | MDL → `MmGetSystemAddressForMdlSafe` | `InputBufferLength` |
| OUT_DIRECT | 2 | 同上 | `OutputBufferLength` |
| NEITHER | 3 | `Irp->Type3InputBuffer` / `Irp->UserBuffer` | 两个长度都不可信 |

`BUFFERED` 下输入输出共用同一块 `SystemBuffer`，驱动通常把入参结构体整个 `memcpy` 出来；只校验 `InputBufferLength < sizeof(REQ)` 而没校验上限，就是池溢出的起点。典型请求结构体是 `ULONG64 Address`、`ULONG Length`、`ULONG Reserved`、`UCHAR Data[1]`。`NEITHER` 是分水岭：驱动直接解引用 `Irp->UserBuffer`，漏掉 `ProbeForRead` / `ProbeForWrite` 就等于用户态传什么地址它就读写什么地址。设备名则是三段式：`\\.\Foo` → `\DosDevices\Foo` → `\Device\Foo`，分别由 `CreateFileW`、`IoCreateSymbolicLink`、`IoCreateDevice` 串起来。

### 3. 任意物理内存读写驱动的典型实现与指针校验缺口

最经典的实现只有三个调用：`MmMapIoSpace(PhysicalAddress, Length, MmNonCached)` 拿到内核虚拟地址，`RtlCopyMemory` 拷进拷出，`MmUnmapIoSpace` 收尾。漏洞不在 API，而在参数。

```c
PREQ r = (PREQ)irp->AssociatedIrp.SystemBuffer;
PVOID m = MmMapIoSpace(r->Address, r->Length, MmNonCached);
if (!m) return STATUS_INVALID_PARAMETER;
if (r->Write) RtlCopyMemory(m, r->Data, r->Length);
else          RtlCopyMemory(r->Data, m, r->Length);
MmUnmapIoSpace(m, r->Length);
```

上面这段少了四类校验，每一类都能单独变成原语：地址未按 4KB 对齐、`Length` 未限制上限、`Length` 为 0 时映射结果未判空、`SystemBuffer` 同时承载输入输出导致长度语义混淆。

物理地址的边界检查最容易写错：`if (r->Address + r->Length > 0x100000000)` 在 32 位 `ULONG` 上会回绕，`0xFFFFFFFF + 0x1000` 变成 `0xFFF`，检查直接失效；应改用 `ULONG64` 并做 `Address > MaxPhysical - Length` 的减法判断。长度字段也常被截断：结构体里是 `ULONG Length`，内部却传给 `SIZE_T` 参数，`0xFFFFFFFF` 无符号扩展后变成巨值。

`METHOD_NEITHER` 的变体更直接：驱动把 `Irp->UserBuffer` 当内核指针用，`ProbeForWrite(UserBuffer, Length, 1)` 的对齐参数写成 1，等于允许任意字节对齐的越界写；正确写法是按目标类型对齐，指针用 `sizeof(PVOID)`。还有一种「虚拟地址读写」驱动直接 `*(ULONG64*)Address`，不需要 `MmMapIoSpace`，但同样缺 `MmIsAddressValid` 与范围校验，拿到 `ntoskrnl` 基址后就是全内核任意读写。

通用判据：只要用户可控值最终出现在 `RtlCopyMemory`、`memcpy`、`*(T*)p` 的地址或长度位置，且中间没有 `ProbeFor*`、`MmIsAddressValid`、页对齐与上限检查，就按任意读写处理。

### 4. 从驱动原语到内核任意读写：MmMapIoSpace 与 \Device\PhysicalMemory

物理读写本身不是终点，终点是知道「写哪个物理页对应哪个内核对象」。三条常见路径：扫物理内存找内核镜像、用页表把虚拟地址翻译成物理地址、或者让驱动直接开 `\Device\PhysicalMemory` 段对象。

第一条最粗暴：从物理基址开始按 4KB 扫，找 `MZ` 头、`PE\0\0` 与导出表里的 `PsInitialSystemProcess`，命中即为 `ntoskrnl` 的物理页；再由 `_EPROCESS` 的 `ImageFileName`（`System`）与 `UniqueProcessId`（`4`）定位目标进程。

第二条是页表自映射：把 PML4 的物理页映射进用户态，按 `VA >> 39`、`>> 30`、`>> 21`、`>> 12` 逐级取表项，把目标物理页的 PFN 写进 PTE 并置 RW/US 位，用户态就多出一块指向任意物理页的可读写映射。

```python
pml4 = map_phys(read_cr3() & ~0xfff)
pdpt = map_phys(pml4[(va >> 39) & 0x1ff] & ~0xfff)
pd   = map_phys(pdpt[(va >> 30) & 0x1ff] & ~0xfff)
pt   = map_phys(pd  [(va >> 21) & 0x1ff] & ~0xfff)
pte  = pt[(va >> 12) & 0x1ff]
```

第三条是 `\Device\PhysicalMemory`：Vista 之后用户态 `NtOpenSection` 已被拒绝，但内核驱动仍可 `ZwOpenSection` 加 `ZwMapViewOfSection`，把任意物理区间映射进内核空间，再由 IOCTL 转发给用户态。

把三者串起来的标准链条：物理读 → 找 `ntoskrnl` 物理页 → 读 `PsInitialSystemProcess` 得 System 的 `_EPROCESS` → 沿 `ActiveProcessLinks` 找到当前进程 → 读 `Token`（`EX_FAST_REF`，取值要 `& ~0xf`）→ 用物理写把 System 的 token 覆盖过去。`MmMapIoSpace` 在部分 build 上对超出 RAM 的物理地址直接返回 `NULL`，HVCI 开启时也可能拒绝映射，失败时先按 4KB 分页再核对 `MmGetPhysicalMemoryRanges` 区间。

### 5. 关闭 DSE 与 pgm 的目标内核差异

DSE（驱动签名强制）的开关是一块数据，不是一段代码：Win7 在 `nt!g_CiEnabled`（1 字节），Win8 以后在 `ci.dll!g_CiOptions`（`DWORD`，常见 0 为关闭、6 或 8 为开启，随 build 变化）。改数据不碰指令，是规避 PatchGuard 的首选。

```text
kd> lm m ci
kd> x ci!g_CiOptions
kd> ed ci!g_CiOptions 0
kd> dt nt!_EPROCESS
```

PatchGuard（`pgm`）校验的是关键结构而不是任意数据：SSDT、IDT、GDT、`IA32_LSTAR` 与 `IA32_STAR` 等 MSR、`ntoskrnl` 代码段与部分内核对象，触发后的 bugcheck 是 `0x109 CRITICAL_STRUCTURE_CORRUPTION`，通常几十秒到几分钟内到达。因此策略是「只改数据、不做 hook」：改 `g_CiOptions`、改 `_EPROCESS.Token`、改 `_EPROCESS.Protection` 一般不会立刻触发 `pgm`，而 inline hook `NtOpenProcess`、改 SSDT 表项几乎必炸。

| 目标 | DSE 开关 | HVCI 默认 | 备注 |
|---|---|---|---|
| Win7 SP1 x64 | `nt!g_CiEnabled` | 无 | 交叉签名驱动仍可用 |
| Win10 21H2 | `ci.dll!g_CiOptions` | 视机型 | 先确认内存完整性 |
| Win11 23H2+ | 同上，但受 VBS 约束 | 开 | 阻止列表默认生效 |

目标内核差异要按版本分：Win7 只有 `g_CiEnabled` 且 `pgm` 只覆盖 x64；Win10 21H2/22H2 用 `ci.dll!g_CiOptions`，HVCI 开启时 CI 判定移到 secure kernel，改普通内核的开关不再放行新驱动；Win11 23H2/24H2 默认 HVCI 加阻止列表，`pgm` 与 KDP 都在，物理写成了更可靠的落点。调试器则是合法后门：内核调试器 attached 时 `pgm` 被禁用，`bcdedit /debug on` 的机器上可以随意 hook 做实验；但 CTF 远程环境通常没有这个条件，别把本地实验结果直接搬到远程。

### 6. EDR 检测面：驱动加载审计与 IOCTL 行为特征

加载与行为两侧都会留痕，区别只是日志源不同。

- **服务安装**：System `7045` 记录 `ImagePath`、`ServiceType` 与启动类型，Security `4697` 是同一事件的安全审计副本。
- **驱动加载**：Sysmon 事件 `6` 带签名者、`SignatureStatus` 与哈希，是判断「已签名但被滥用」的第一现场。
- **策略拒绝**：CodeIntegrity 的 `3033` 与 `3077` 记录被阻止的镜像，配合 `1275` 返回码可确认是阻止列表而非签名问题。
- **路径异常**：`ImagePath` 落在 `%TEMP%`、`C:\Users\Public` 或下载目录，正规反作弊与外设驱动几乎不会这样部署。
- **签名异常**：签名者与厂商资源不一致、文件版本缺失、编译时间戳与签名时间倒挂，都会提高评分。
- **哈希命中**：文件哈希落在 LOLDrivers 一类公开清单里，直接命中阻止列表，也最容易在事件里被标注。
- **IOCTL 形状**：同一进程高频 `DeviceIoControl`、输入恒为页对齐的 8 字节地址加 `0x1000` 长度、Function 从 `0x800` 顺序探测。
- **时间线关联**：驱动加载后数秒内 EDR 服务停止、进程回调被摘、内核回调链表被改，三者同时出现基本可判定为攻击链。
- **自保护绕过**：PPL 进程的 `_EPROCESS.Protection` 受 KDP 保护，普通内核写会失败，物理写是少数稳定绕过。
- **红队规避**：用已签名旧版本、从 `System32\drivers` 复制、加载后尽快删服务键，但这些只降低评分，不消除 `7045`。

## 攻击链与解题流程

整个链条只有一句判据：每一步都要先用最小代价验证，再进入下一步；任何一步返回码异常，先读日志再换工具。

### Step 1：确认加载面与拦截状态

**目的**：判断目标机是否允许加载第三方驱动，以及设备对象能否从用户态打开。
**命令**：`driverquery /v`、`sc query type= driver`、`reg query HKLM\SYSTEM\CurrentControlSet\Services /s /v ImagePath`、`bcdedit /enum {current}` 看 `testsigning` 与 `hypervisorlaunchtype`。
**失败分支**：Secure Boot 开着且 `testsigning` 关闭 → 放弃测试签名路线，改找已签名旧驱动；服务键不可写 → 需要管理员，或改走手动映射。

### Step 2：注册并启动驱动服务

**目的**：让驱动进入内核、创建 `\Device\` 对象与符号链接。
**命令**：`sc create byovd type= kernel binPath= C:\temp\drv.sys start= demand`，随后 `sc start byovd`；加载失败用 `sc query byovd` 与系统日志 `7045` 对照。
**失败分支**：`577` → 签名链不可信；`1275` → 命中阻止列表，换哈希或版本；`1058` → 服务被策略禁用，先 `sc config byovd start= demand`。

### Step 3：打开设备并指纹 IOCTL

**目的**：拿到句柄，确定哪个 Function 对应读、哪个对应写。
**命令**：ctypes 调 `CreateFileW(r"\\.\Xxx", 0xC0000000, 0, None, 3, 0, None)`，再把 Function 从 `0x800` 到 `0x8FF`、Method 从 0 到 3 遍历 `DeviceIoControl`，按返回码与输出长度聚类。
**失败分支**：`CreateFile` 返回 `5` → 设备 ACL 或权限不足；返回 `2` → 符号链接名不对，用 `WinObj` 复核；IOCTL 全 `0xC000000D` → 结构体长度或对齐不符。

### Step 4：验证原语并定位内核对象

**目的**：证明读写真实可控，并取得 `ntoskrnl` 基址与当前进程的 `_EPROCESS`。
**命令**：先读物理 `0x1000` 验证 `MZ`，再用 `EnumDeviceDrivers` 的基址做交叉校验；`dt nt!_EPROCESS` 现场取 `Token`、`UniqueProcessId`、`ActiveProcessLinks` 偏移。
**失败分支**：读回全 `0xFF` 或全 `0` → 物理页未映射，改 4KB 分页重试；读回随机值 → 驱动走的是虚拟地址而非物理地址，换 IOCTL。

### Step 5：关防护、结束 EDR、提权读 flag

**目的**：解除 DSE、终止受保护进程、拿到 SYSTEM 权限。
**命令**：写 `ci!g_CiOptions = 0`；读当前 `_EPROCESS.Token` 并复制 System 进程的 token（记得 `& ~0xf`）；`whoami /priv` 与 `type C:\flag.txt` 验收。
**失败分支**：`0x109` → PatchGuard 命中，改回纯数据攻击；`0x50` → 地址错页，先读后写逐步验证；EDR 服务自动重启 → 先停依赖服务或改 `Start` 值再删。

五步走完还没拿到 flag 时，回退点只有两个：Step 3 的 IOCTL 指纹错了，或 Step 4 的偏移取错了；其余失败基本都能从返回码直接读出原因。

## 常见变体与绕过

1. **服务 ImagePath 可写** → 把 `ImagePath` 指向同目录下已签名的旧驱动并重启服务，注册表改动即可完成替换。

2. **只给物理映射** → 页表自映射：把 PML4 物理页映射进用户态，改 PTE 的 PFN 与 RW 位，得到任意虚拟地址读写。

3. **有 IOCTL 白名单** → 复用合法 Function，把越界字段塞进结构体尾部；或用合法长度触发内部 `memcpy` 的整数回绕。

4. **HVCI 加阻止列表双开** → 换不在清单里的旧版本或换哈希；离线环境可关 `hypervisorlaunchtype` 后重启，但会丢失 VBS 相关保护。

5. **驱动卸载不掉** → 先关句柄再 `sc stop` 与 `sc delete`，残留设备对象会让下次 `CreateFile` 返回 `0x20`（共享冲突）。

6. **只能读不能写** → 用读泄露 `CR3` 与页表，再找另一条物理写路径改 PTE；或利用驱动里带读回显的 IOCTL 做写侧信道。

7. **Win11 24H2 的 KDP** → `_EPROCESS.Protection` 受保护，普通内核写无效，改走物理写或直接改页表映射。

8. **手动映射规避服务审计** → 没有 `7045`，但驱动对象无签名记录、池里有 PE 特征，需要同时处理加载回调与内存扫描。

## 工具与脚本模板

按「加载 → 通信 → 验证」三段准备工具，同一段里的工具可以互相替代。

    - `sc.exe`：注册与启动内核服务，注意 `type= kernel`、`binPath=` 后的空格与 `start= demand`。
    - `WinObj`：枚举 `\Device` 与 `\DosDevices` 符号链接，确认可打开的设备名。
    - `kdmapper`：手动映射驱动，绕过 DSE 与服务审计（仅授权测试环境使用）。
    - `OSRLoader` / `KmdManager`：交互式加载驱动并直接看到 NTSTATUS 返回值。
    - `IDA` / `Ghidra`：从 `DriverEntry` 追 `IRP_MJ_DEVICE_CONTROL` 的 `switch`，按立即数反推 IOCTL。
    - `WinDbg`：`!drvobj`、`lm`、`dt nt!_EPROCESS`、`ba w4` 观察写入与结构偏移。
    - `signtool verify /pa /v`：核对签名链、签名者与是否 WHQL。
    - `dumpbin /headers`：看节表、`DllCharacteristics` 与是否启用 `/guard:cf`。
    - `driverquery /v` 与 `Get-CimInstance Win32_SystemDriver`：枚举已加载驱动、路径与状态。
    - `Sysmon`：开启 DriverLoad(6) 与 ImageLoad(7)，保留签名状态字段用于回溯。
    - `LOLDrivers` 清单：比对文件名与哈希，判断是否落在已知易受攻击区间。
    - `DeviceIoControl` 探测脚本（ctypes）：Function 暴力枚举加返回码聚类，快速指纹设备。

## 易错点与验证

下表是最常见的翻车点，按「先看返回码、再看地址、最后看结构」的顺序排查。

| 现象 | 原因 | 对策 |
|---|---|---|
| `sc start` 返回 `577` | 驱动签名链不可信或未签名 | 换已签名驱动；测试签名需关 Secure Boot 后开 `testsigning` |
| `sc start` 返回 `1275` | 命中易受攻击驱动阻止列表 | 换版本或换哈希，不要改系统策略 |
| `CreateFile` 返回 `5` | 设备 ACL 限制或进程无管理员权限 | 提升权限；用 `WinObj` 查设备对象的 SDDL |
| IOCTL 返回 `0xC000000D` | 结构体长度或对齐与驱动期望不符 | 按真实 `sizeof` 传参，核对 `InputBufferLength` 校验 |
| 读回数据全 `0xFF` | 物理地址超出 RAM 或未映射 | 按 4KB 分页，校验 `MmGetPhysicalMemoryRanges` 区间 |
| 改完开关立刻 `0x109` | PatchGuard 命中被改的关键结构 | 只改数据字段并回滚 hook；本地先用 KD 禁用 `pgm` |

验证要点：

- 加载后用 `driverquery /v` 或 `lm m <name>` 确认模块基址与镜像路径一致。
- 原语自测：向已知物理页写入魔数再读回，读回值必须逐字节相等。
- 偏移自测：脚本读出的 `UniqueProcessId` 与 `GetCurrentProcessId()` 一致，才说明 `_EPROCESS` 定位正确。
- 提权验收：`whoami /priv` 出现 `SeDebugPrivilege`，且 `type C:\flag.txt` 返回内容而不是拒绝访问。
- 稳定性：连续重启三次后同一脚本仍成功，说明没有依赖固定物理地址。

## 进阶方向

- 读 `ci.dll` 的 `CiValidateImageHeader` 与 `CipInitializePolicy`，理解 WHQL 与测试签名在策略层如何分流。
- 研究 WDAC 的 driver block 规则格式与策略更新机制，搞清文件名、哈希、版本三类匹配的优先级。
- 在 HVCI 与 VBS 环境里跟 `securekernel.exe` 的 CI 判定路径，理解为何改普通内核的开关无效。
- 实现完整的页表自映射读写器，支持 1GB、2MB、4KB 三种页粒度并处理大页拆分。
- 研究 KDP 与 PPL 的保护字段，验证物理写绕过 KDP 的边界条件与失败表现。
- 对照 MITRE ATT&CK 的 `T1068`、`T1543.003`、`T1562.001` 梳理检测点与日志来源。
- 阅读公开的 BYOVD 家族分析，提炼加载路径、清理手法与 EDR 对抗的共性。
- 把 `7045`、Sysmon `6`、CodeIntegrity `3033` 三类事件做成时间线脚本，练习从日志反推加载顺序。

## 参考来源

- Microsoft Learn：Driver signing policy 与 Windows 内核模式代码签名要求
- Microsoft Learn：Vulnerable driver blocklist（内存完整性与易受攻击驱动阻止列表）
- Microsoft Learn：Virtualization-based Security 与 HVCI、Code Integrity 文档
- Microsoft Learn：Buffer Descriptions for I/O Control Codes（`METHOD_*` 与 `SystemBuffer`）
- LOLDrivers 项目（magicsword-io/loldrivers）：公开的易受攻击驱动清单与哈希
- 《Windows Internals》第 7 版：对象管理器、I/O 管理器与内核对象章节