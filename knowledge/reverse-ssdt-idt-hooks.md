---
title: "CTF Reverse - SSDT 与 IDT Hook 对抗"
categories: ["reverse"]
topics:
  - "SSDT 布局与 x64 相对偏移编码"
  - "CR0.WP、MDL 与 HVCI 三层写保护"
  - "IDT 门描述符与 IRP 分发表定位"
  - "PatchGuard 检查项与 0x109 取证"
  - "minifilter 与内核回调的替代路径"
signals:
  - "ServiceTableBase 落在 nt 镜像范围之外"
  - "LSTAR 指向的地址与符号表不符"
  - "KiSystemCall64 开头出现 e9 或 ff 25"
  - "sidt 取出的 IDT 基址不等于 nt!KiIdt"
  - "cr0 的 WP 位被清零"
  - "MajorFunction 指向驱动镜像之外"
  - "蓝屏 0x109 的 Param1 指向服务表"
  - "KiServiceTable 项指向分页池地址"
load_when: "目标出现系统调用行为异常、内核代码页校验不一致、或需要判断 SSDT/IDT hook 在 HVCI 与 PatchGuard 下是否还可行时加载本文"
---

# CTF Reverse - SSDT 与 IDT Hook 对抗

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) / 24H2 (26100)，x64；x86 的表项编码差异单独标注
> **最后更新**：2026-12-14
> **覆盖**：SSDT/IDT/IRP 表的结构与定位、写保护三层、PatchGuard 触发面、现代替代路径与取证；不覆盖 hypervisor 层 EPT hook 的完整实现
> **参考**：Microsoft Learn「Using Nt and Zw Versions of the Native System Services Routines」、Microsoft Learn Bug Check 0x109、Windows Internals 7th Ed. Part 2、ReactOS 内核源码
> **边界**：与 `knowledge/pwn-kernel-kprobe-ftrace.md` 分工是本文只讲 Windows 内核表结构与 hook 对抗、不涉及 Linux 的 kprobe/ftrace；与 `knowledge/reverse-windows-driver-ioctl.md` 分工是本文不展开 IOCTL 分发器的逆向细节，只在定位写原语时引用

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

1. **`dq nt!KeServiceDescriptorTable` 的第一项（`ServiceTableBase`）落在 `nt` 镜像的 `.text` 之外** → 意味着整张表被搬走或换成了自建表，属于「表重定向」而不是「表项改写」 → 下一步 `lm m nt` 拿镜像基址与大小，再 `dq` 该地址附近确认是不是分页池。
2. **`rdmsr 0xC0000082`（LSTAR）读出的地址与 `nt!KiSystemCall64` 不符** → x64 的系统调用入口被改，或者机器开了 KVA shadow（此时 LSTAR 应指向 `KiSystemCall64Shadow`，不是 `KiSystemCall64`）→ 下一步先 `u` 该地址看前 16 字节，再判断是补丁还是影子入口。
3. **`u nt!KiSystemCall64 L8` 首字节是 `e9`（相对 jmp）或 `ff 25`（间接 jmp）** → 典型的 inline hook，跳板通常落在驱动镜像或可执行池 → 下一步顺着 `e9` 的目标算绝对地址，再用 `!chkimg -d nt` 看是否被判为 mismatch。
4. **`sidt` 得到的基址不等于 `nt!KiIdt`** → IDT 被重建或整体搬移，常见于老式 rootkit → 下一步解析 16 字节门描述符，重点看 `OffsetHigh/OffsetLow` 拼出的处理函数是否落在 `nt` 之外。
5. **`cr0` 的 bit 16（WP）为 0** → 有人关掉了写保护，紧接着通常会改只读代码页 → 下一步看 `cr0` 与 `cr4` 是否符合当前构建的期望值（KVA shadow 下 `cr3` 也有特征）。
6. **`!drvobj \Driver\X 2` 里 `MajorFunction[IRP_MJ_CREATE]` 指向的地址不在该驱动镜像内** → IRP 分发表被 hook（数据面，不触发 PG）→ 下一步 `u` 该地址看是 trampoline 还是直接指向别的驱动。
7. **蓝屏 `0x109 CRITICAL_STRUCTURE_CORRUPTION`，`Param1` 取值为「System service table」类** → PatchGuard 抓到了表改写，说明这条路线在本机不可用 → 下一步 `!analyze -v` 拿完整参数，确认是 SSDT 还是 IDT。
8. **`dd nt!KiServiceTable L10` 的某项解码后指向 `0xffff8xxx` 开头的分页池** → 表项被替换成 shellcode 或 trampoline，属于最粗暴的 hook → 下一步用干净镜像的同索引项做差分。
9. **`KiServiceTable` 前后出现非 4 字节对齐的写入痕迹（整段 `0xCC` 或 `0x00`）** → 有人用 `memset` 批量清了表 → 下一步比对整表哈希与干净镜像，确认被清的索引范围。
10. **ETW-TI 通道里出现 `SystemCall` 相关事件但没有任何对应的过滤驱动** → 说明检测面用 ETW-TI 而不是回调，绕过回调不等于绕过它 → 下一步确认采集器是否为 PPL 消费者。

## 核心知识点

### SSDT 的内存布局与 x64 表项编码

`KeServiceDescriptorTable` 在 x64 上是导出符号，结构固定：

```c
typedef struct _KSERVICE_TABLE_DESCRIPTOR {
    PVOID ServiceTableBase;      // 指向 KiServiceTable
    PVOID ServiceCounterTable;   // checked build 才有意义
    ULONG NumberOfServices;      // SSN 上界，越界即蓝屏
    PVOID ParamTableBase;        // 参数长度表，用于栈拷贝
} KSERVICE_TABLE_DESCRIPTOR;
```

`NumberOfServices` 是硬边界：`syscall` 传进来的 SSN 超过它就会被 `KiSystemServiceStart` 判为非法。做表项枚举时必须用它做循环上界，不要凭经验写 `0x200`。

x64 的表项是 **4 字节相对偏移**，不是绝对指针（x86 才是绝对指针）。常见解码式：

```text
target = (PBYTE)&table[i] + ((INT32)table[i] >> 4)
```

`>>4` 的原因是低 4 位被复用为别的语义。但这个式子在不同构建/不同反汇编版本上存在差异，落库之前必须用 `u nt!KiSystemServiceRepeat` 看现场指令核对——这是本文所有公式里最容易出错的一条。表项若被改成指向池地址，`>>4` 之后会得到一个明显不在 `nt` 范围内的地址，这本身就是检测信号。

`KeServiceDescriptorTableShadow` **未导出**，win32k 的服务表就在它后面（历史上与主表相邻，常见说法是偏移 `0x20`）。win32k 的服务号带高位标志用于选择影子表，这也是「同一个 SSN 在两台机器上指向不同函数」的原因。

### 写保护：CR0.WP、MDL 与 HVCI 的三层

第一层是 `CR0.WP`（bit 16）。清掉它之后，内核态可以直接写只读页：

```c
// 仅示意原语顺序，不含完整实现
ULONG64 cr0 = __readcr0();
_disable();
__writecr0(cr0 & ~(1ULL << 16));   // 清 WP
// ... 写代码页 ...
__writecr0(cr0);                   // 立刻恢复
_enable();
```

`CR0` 本身是 PatchGuard 的检查项（`0x109` 的「processor control register」类），所以「清 WP → 改代码 → 恢复」这个窗口必须极短，且**改代码页这件事本身**仍然会被 `!chkimg` 与 PG 的 `.text` 校验抓到。

第二层是 MDL 映射。`IoAllocateMdl` + `MmProbeAndLockPages` + `MmMapLockedPagesSpecifyCache` 可以给只读页建一个可写别名，但前提是目标页允许这种映射；对内核代码页，这条在未开 HVCI 时可行，开了 HVCI 之后 EPT 层面就是只读，别名映射写下去照样触发 fault。

第三层是 HVCI。它把「内核代码页只读」下沉到 hypervisor 的二级地址转换：`CR0.WP` 清了没用，MDL 别名没用，`MmProtectMdlSystemAddress` 也没用。HVCI 生效时，唯一还能改的是**数据页**，这也是现代对抗从「改代码」转向「改数据」的根本原因。

结论要按机器状态分：`CR0.WP` 路线只在 HVCI 关闭时有意义；HVCI 开启时不要浪费时间在代码页上，直接看 `_EPROCESS`、回调数组、令牌这类数据面。

### IDT 与 IRP 表的定位

`sidt` 返回 10 字节：前 2 字节是 limit，后 8 字节是基址。x64 的门描述符是 16 字节：

```text
+0x0  OffsetLow   (16 bit)
+0x2  Selector    (16 bit)
+0x4  IST(3) | 保留(5) | Type(5) | DPL(2) | P(1)
+0x6  OffsetMiddle(16 bit)
+0x8  OffsetHigh  (32 bit)
+0xC  保留        (32 bit)
```

处理函数地址 = `OffsetHigh << 32 | OffsetMiddle << 16 | OffsetLow`。hook 单个向量（例如把某个不常用的 `int` 向量指向自己的处理函数）不需要改代码页，但 IDT 整体是 PG 的检查项，改门描述符同样会触发 `0x109`。

IRP 分发表在 `DRIVER_OBJECT` 里，是 `MajorFunction[IRP_MJ_MAXIMUM_FUNCTION+1]` 的指针数组。它位于驱动对象（非分页池），**不在 PG 的检查清单里**，所以 IRP hook 在纯数据面意义上是「不会蓝屏」的；代价是可发现性强——`!drvobj` 的输出与驱动镜像的 `.text` 一对就露馅。

另一个容易被忽略的表是 `ObjectType` 的回调：`ObRegisterCallbacks` 注册的回调挂在 `_OBJECT_TYPE` 上，EDR 用它做句柄剥离。摘这个回调属于改数据，不触发 PG，但会与系统里其他回调互相影响（高度、注册顺序）。

### PatchGuard 的检查项与触发面

PatchGuard 是内核里一组周期性校验，触发时统一走 `KeBugCheckEx(0x109, ...)`。`Param1` 表示损坏区域类型（函数序言 / 处理器控制寄存器 / IDT / GDT / MSR / 模块链表 / 回调 / 服务表等，具体取值以微软 `0x109` 文档为准，不同构建的映射表有差异），`Param2` 是被检查的地址。

检查范围可以粗略记成四类：

- **表类**：SSDT 主表与影子表、IDT、GDT、`PsLoadedModuleList`。
- **代码类**：`nt`/`hal` 关键函数的序言与整段 `.text` 校验和。
- **寄存器类**：`CR0`、`CR4`、`LSTAR`/`STAR`/`CSTAR` 等 syscall 相关 MSR。
- **回调类**：进程/线程/镜像加载/注册表回调数组。

两个关键工程事实。第一，**触发不是即时的**：PG 的检查周期是随机化的分钟级，改完之后系统可能正常运行十几分钟才蓝屏，这会让「改完没蓝屏 = 成功」的判断彻底失效。第二，**PG 的检查上下文本身是被保护的**：试图 hook `KeBugCheckEx` 或在检查例程上下手里做手脚，通常只会把蓝屏提前。

对 CTF 而言，`0x109` 的价值主要在取证：拿到 dump 后 `!analyze -v` 会直接给出参数，`Param1` 告诉你被改的是哪一类结构，`Param2` 给出地址，两者一交叉就能反推攻击者动了哪张表。

### 现代替代：minifilter 与内核回调

既然改代码页会被 HVCI 挡、改表会被 PG 抓，现代 EDR 全部转向**文档化的回调接口**：

- `FltRegisterFilter` + `FLT_REGISTRATION`：文件系统 minifilter，按 altitude 排序，能看 `IRP_MJ_CREATE` 级别的文件名与进程上下文。
- `ObRegisterCallbacks` + `OB_OPERATION_REGISTRATION`：在句柄创建前拿到 `PreOperation`，既能记录也能改 `DesiredAccess`（句柄剥离）。
- `PsSetCreateProcessNotifyRoutineEx` / `PsSetLoadImageNotifyRoutine` / `CmRegisterCallbackEx`：进程、镜像、注册表三类事件。
- ETW-TI（`Microsoft-Windows-Threat-Intelligence`）：内核侧直接上报可疑操作，消费者需要以 PPL 运行。

这套接口的共同点是**不改任何被 PG 监控的结构**，因此在 HVCI + PG 全开时依然工作。反过来，攻击方要做的不再是「hook SSDT」，而是「让回调看不到自己」——手段包括提前加载、抢占 altitude、摘回调数组（数据面，但会被交叉视图发现）、以及在回调返回后做事。

判断一个 rootkit 是「老派」还是「现代」，看它有没有改表就够了：改表的必然老派，且大概率在开启 HVCI 的机器上直接失败。

### 时效性：当前版本窗口与失效分层

**依赖的版本面**：x64 PatchGuard 自 Vista 起强制；HVCI 自 Windows 10 起可选，Windows 11 22H2 起对新装设备默认开启；KVA shadow 自 1809 起在部分 CPU 上默认开启，会改变 syscall 入口符号。

**当前状态分层**：

- **已失效**：直接改写 `KiServiceTable` 表项。PG 必查，且表项一旦指向非 `nt` 地址，`!chkimg` 与内存扫描都能一眼看出。
- **已失效（HVCI 开启时）**：清 `CR0.WP` 改代码页、MDL 别名写代码页、`MmProtectMdlSystemAddress` 改页属性。EPT 层只读，全部无效。
- **条件可用**：`KiSystemCall64` 入口 inline hook，仅在 HVCI 关闭且 PG 未覆盖该位置的构建上成立；KVA shadow 开启时还要处理 `KiSystemCall64Shadow` 两个入口。
- **条件可用**：IRP `MajorFunction` hook，不触发 PG，但需要改驱动对象，属于数据面，HVCI 不拦。
- **可用**：minifilter 与内核回调（合法注册），以及各种数据面改写（`_EPROCESS` 字段、令牌、回调数组）。

**失效原因**：表类 hook 死于 PatchGuard 的周期性校验；代码类 hook 死于 HVCI 的 EPT 只读；`int 0x2e` 兼容路径的 hook 死于微软在新构建里对 `KiSystemServiceHandler` 一侧的收敛（具体 build 需逐版本复测）。

**近 24 个月（2024–2026）变化**：22H2 之后 HVCI 在新装消费设备上默认开启，让「先关 WP 再改代码」这条教科书路线在默认配置下直接不可用；24H2 上部分平台默认启用 KVA shadow，导致按旧符号（`KiSystemCall64`）定位的脚本误判为「未 hook」；同期驱动阻止列表扩大，使「加载一个驱动去 hook」的前置成本继续上升。

## 攻击链与解题流程

### Step 1 建立基线：确认是否真的存在 hook

**目的**：先分清「系统本来就这样」与「被改过」，避免把 KVA shadow 的正常行为当成 hook。

**命令**：

```text
kd> lm m nt
kd> dd nt!KiServiceTable L4
kd> u nt!KiSystemCall64 L8
kd> rdmsr 0xC0000082
kd> !chkimg -d nt
```

**失败分支**：如果 `!chkimg` 报大量无关 mismatch，说明符号与镜像不匹配（常见于打了累积更新的机器用了旧 PDB），先 `.reload /f nt` 或换匹配的符号服务器；如果 `u` 的地址根本不是代码（`??`），说明镜像基址错了，回退到 `lm` 重新取。

### Step 2 定位表与索引

**目的**：拿到 `ServiceTableBase`、`NumberOfServices`，并确认索引空间是否被整体搬移。

**命令**：

```text
kd> dt nt!_KSERVICE_TABLE_DESCRIPTOR poi(nt!KeServiceDescriptorTable)
kd> ? poi(nt!KeServiceDescriptorTable+0x10)      # NumberOfServices
kd> db poi(nt!KeServiceDescriptorTable) L40
```

**失败分支**：若 `KeServiceDescriptorTable` 本身解析不出来（符号缺失或表被搬走），改用特征扫描：在 `nt` 的 `.data` 段按「指针指向 `.text` + 合理 `NumberOfServices`」的形态找候选，再用 `KiSystemServiceRepeat` 的引用反查。

### Step 3 解析表项并还原目标函数

**目的**：把 SSN 映射到真实函数地址，找出异常项。

**命令**：

```text
kd> dd nt!KiServiceTable L20
# 用 ssdt-decode.py 解码，再与干净镜像做差分
python ssdt-decode.py dd.txt --base 0xfffff800`12340000 --low 0xfffff800`10000000 --high 0xfffff800`14000000
```

**失败分支**：解码出来的地址全部落在镜像外，多半是 `>>4` 公式用错（试直接符号扩展），或者 `base` 取成了影子表；此时用 `u nt!NtCreateFile` 与 `NtCreateFile` 的 SSN 反推，验证解码器本身。

### Step 4 判断 hook 类型与可用性

**目的**：区分「表项改写」「入口 inline」「IDT 门」「IRP 表」四类，并评估在目标机状态下还能不能复现。

**命令**：

```text
kd> u <decoded_target> L10
kd> !drvobj \Driver\Suspicious 2
kd> sidt
kd> cr0
```

**失败分支**：如果目标机开着 HVCI（`Get-CimInstance Win32_DeviceGuard` 的 `SecurityServicesRunning` 含 2），那么「改代码页」的复现路线直接判死，只保留数据面结论；如果 PG 已经触发过 `0x109`，主机可能随时蓝屏，先取 dump 再继续。

### Step 5 复原与验证

**目的**：给出「原始字节是什么、被改成了什么、能不能恢复」的完整结论。

**命令**：

```text
kd> !chkimg -d nt -v
kd> .for (r $t0=0; @$t0<0x10; r $t0=@$t0+1) { .echo @$t0; dd nt!KiServiceTable+@$t0*4 L1 }
```

**失败分支**：如果没有干净镜像可对比，用 `ntoskrnl.exe` 的磁盘副本（`C:\Windows\System32\ntoskrnl.exe`）在 IDA 里按 RVA 取原始字节；若连版本都对不上，只能给「被改位置 + 语义影响」而不能给原始字节，这一点要在报告里写明。

## 常见变体与绕过

| 变体 | 适用条件 → 差异 → 代价/检测面 |
| --- | --- |
| SSDT 表项改写 | 无 HVCI、能关 PG → 最经典但最易发现 → 检测看 `!chkimg` 与表项落点 |
| `KiSystemCall64` 入口 inline | HVCI 关闭、KVA shadow 已处理 → 一次 hook 覆盖全部 syscall → 检测看入口字节与跳板归属 |
| `int 0x2e` 兼容路径 hook | 目标仍保留该路径 → 绕开 syscall 入口 → 检测看 IDT 向量与 `KiSystemServiceHandler` |
| IDT 单向量 hook | 需要稳定触发点（如某个硬件中断） → 不改代码页 → PG 抓 IDT 整体 |
| IRP `MajorFunction` hook | 目标是文件/设备访问 → 数据面、不触发 PG → 检测看 `!drvobj` 与镜像归属 |
| 驱动对象替换（假驱动） | 能加载合法驱动 → 用合法分发器转发 → 检测看驱动签名与加载链 |
| minifilter 抢占 altitude | 有合法签名 → 完全合规、HVCI 不拦 → 检测看 altitude 冲突与注册顺序 |
| 回调数组摘除 | 有任意写 → 数据面、PG 会查回调区 → 检测看数组完整性与交叉视图 |
| 页表级拆分（PTE 重映射） | 能改页表且 HVCI 关闭 → 粒度最细 → 检测看 PTE 与 `cr3` 差异 |
| Hypervisor EPT hook（guest 内） | 有 VT-x 且能落 hypervisor → 完全绕过 guest 内检测 → 代价极高，需处理嵌套虚拟化 |

选择逻辑很简单：**HVCI 开 → 只考虑数据面（IRP/回调/EPROCESS）；HVCI 关 → 才轮到代码页与表**。任何跳过这一步直接给「改 SSDT」的方案，在 22H2 之后的默认机器上都是空谈。

## 工具与脚本模板

- **WinDbg Preview**：`dd nt!KiServiceTable`、`u nt!KiSystemCall64`、`!chkimg -d nt`、`!drvobj`、`sidt`、`rdmsr`，内核取证的主力。
- **LiveKD（Sysinternals）**：在活体系统上以本地内核调试方式执行上面的命令，适合不方便重启进调试模式的场景。
- **Volatility 3**：内存镜像里做 `windows.pslist`、`windows.driverscan`，配合符号解析 `KiServiceTable`；SSDT 专项插件在部分版本以第三方形式提供（未验证默认可用）。
- **WinObjEx64**：只读浏览驱动对象、设备对象与对象类型，快速确认 `MajorFunction` 的归属。
- **System Informer**：内核回调页能看到 EDR 注册的回调与 altitude。
- **capstone**：脚本化反汇编入口字节，批量识别 `e9`/`ff 25`/`push+ret` 三类跳板。
- **IDA / Ghidra**：给 `ntoskrnl.exe` 建库，按 RVA 取干净字节做差分。
- **dumpbin / link /lib**：从 PDB 或导入库确认导出符号与结构偏移。
- **ReactOS 源码**：对照 `KiSystemServiceStart` 的实现理解索引计算（版本较老，仅作语义参考）。
- **Windows-driver-samples**：找 minifilter 与 `ObRegisterCallbacks` 的官方最小样例。
- **Procmon / API Monitor**：从用户态观察系统调用行为异常，反向定位被 hook 的服务。
- **WPR / WPA**：采集 ETW-TI，确认内核侧是否上报了异常系统调用。

**最小解析脚本（只读，输入是 WinDbg 的 `dd` 输出）**：

```python
# ssdt-decode.py —— 把 WinDbg `dd nt!KiServiceTable L..` 的输出解码成目标地址
# 只做解析，不连接目标、不写任何文件
import argparse, re, struct

def parse_dd(path):
    """解析形如 'fffff800`12340000  00000000 00000000 ...' 的行"""
    rows = []
    pat = re.compile(r"^([0-9a-f`]{16,20})\s+((?:[0-9a-f]{8}\s*)+)$", re.I)
    for line in open(path, encoding="utf-8", errors="ignore"):
        m = pat.match(line.strip())
        if not m:
            continue
        base = int(m.group(1).replace("`", ""), 16)
        for i, w in enumerate(m.group(2).split()):
            rows.append((base + i * 4, int(w, 16)))
    return rows

def decode(entry_addr, value):
    """x64 表项：target = entry_addr + (int32(value) >> 4)，公式需按构建核对"""
    s = struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]
    return (entry_addr + (s >> 4)) & 0xFFFFFFFFFFFFFFFF

ap = argparse.ArgumentParser()
ap.add_argument("dd_dump")
ap.add_argument("--low", type=lambda x: int(x, 16), required=True)
ap.add_argument("--high", type=lambda x: int(x, 16), required=True)
args = ap.parse_args()

for idx, (addr, val) in enumerate(parse_dd(args.dd_dump)):
    tgt = decode(addr, val)
    # nt 镜像之外的落点单独标注，这是最直接的 hook 信号
    flag = "OK " if args.low <= tgt < args.high else "OUT"
    print(f"[{idx:4d}] {addr:016x} -> {tgt:016x}  {flag}")
```

脚本只处理文本，不接触目标机。`--low/--high` 用 `lm m nt` 输出的起止地址。解出来的 `OUT` 行就是需要重点看的索引，再回 WinDbg 用 `u` 确认它是跳板还是数据。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码出的目标全在镜像外 | `>>4` 公式或 `base` 取错 | 用已知 SSN（如 `NtCreateFile`）反推解码器 |
| `u KiSystemCall64` 显示 `??` | 符号或镜像基址错 | `lm m nt` 重新取基址，`.reload /f nt` |
| 改完表项当场不蓝屏 | PG 周期随机，分钟级触发 | 等 10–20 分钟或用干净机复现，别急着判成功 |
| `!chkimg` 报一堆 mismatch | PDB 与镜像版本不匹配 | 换匹配符号，或只关注落在 syscall 入口的 mismatch |
| KVA shadow 机器上找不到入口 | LSTAR 指向 `KiSystemCall64Shadow` | `rdmsr 0xC0000082` 后直接 `u` 该地址 |
| 清了 WP 仍写不进代码页 | HVCI 的 EPT 只读 | `Win32_DeviceGuard.SecurityServicesRunning` 含 2 |
| IRP hook 后系统随机蓝屏 | 分发器返回值契约被破坏 | 用 `!irp` 跟一次完整请求，确认 `IoStatus` 与 `Information` |
| 回调数组摘除后 EDR 静默 | 摘的是副本或已被重注册 | 交叉视图对比 `ObRegisterCallbacks` 与实际表项 |

## 进阶方向

- **KVA shadow 与 syscall 入口的双符号处理**：`KiSystemCall64` 与 `KiSystemCall64Shadow` 在不同 CPU 厂商、不同缓解开关下谁被 `LSTAR` 选中，缺少系统的对照表，需要逐平台实测（未验证）。
- **HVCI 下 EPT 只读的边界**：哪些内核页仍可通过别名映射写入（如 `.data` 中的函数指针表），目前只有零散观察，需要构造实验确认（未验证）。
- **IRP hook 的兼容性代价**：不同文件系统栈（NTFS/ReFS/网络重定向）下 hook `IRP_MJ_CREATE` 的返回值契约差异，需要按栈分别验证（未验证）。
- **24H2 上 PatchGuard 的检查周期分布**：随机化的区间是否随构建变化，缺乏公开测量数据，需要用可控环境长时间观测。
- **hypervisor 层 EPT hook 在 guest 内的可见性**：guest 侧能否通过时序或 `cpuid` 特征发现被 EPT hook，属于开放问题（未验证）。

## 参考来源

- [Using Nt and Zw Versions of the Native System Services Routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-nt-and-zw-versions-of-the-native-system-services-routines) （访问于 2026-12-14）
- [Bug Check 0x109: CRITICAL_STRUCTURE_CORRUPTION](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x109--critical-structure-corruption) （访问于 2026-12-14）
- [Kernel-Mode Code Signing Policy (Windows Vista and Later)](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) （访问于 2026-12-14）
- [microsoft/Windows-driver-samples](https://github.com/microsoft/Windows-driver-samples) （访问于 2026-12-14）
- [hfiref0x/WinObjEx64](https://github.com/hfiref0x/WinObjEx64) （访问于 2026-12-14）
- [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
- [capstone-engine/capstone](https://github.com/capstone-engine/capstone) （访问于 2026-12-14）
- [MITRE ATT&CK T1014 — Rootkit](https://attack.mitre.org/techniques/T1014/) （访问于 2026-12-14）
- [reactos/reactos — 内核服务分发实现参考](https://github.com/reactos/reactos) （访问于 2026-12-14）
