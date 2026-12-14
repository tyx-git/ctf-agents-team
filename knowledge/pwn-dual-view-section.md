---
title: "CTF Pwn - 双视图 Section 映射"
categories: ["pwn"]
topics:
  - "NtCreateSection/NtMapViewOfSection 别名视图"
  - "同一物理页的 RW 写与 RX 执行"
  - "零 PROTECTVM 事件与 ETW-TI 遥测转移"
  - "PAGE_EXECUTE_WRITECOPY 的 COW 捷径"
  - "ACG/CFG/XFG/CET 对别名映射的分层封堵"
signals:
  - "反汇编里 NtCreateSection 与两次 NtMapViewOfSection 出现在同一函数"
  - "常量 0x1000000(SEC_IMAGE) 或 0x80(PAGE_EXECUTE_WRITECOPY) 被引用"
  - "进程内存在两个非相邻 VAD，一个 PAGE_READWRITE 一个 PAGE_EXECUTE_READ"
  - "ETW-TI 里 TaskMapViewSection 有记录但 TaskProtectVM 为零"
  - "CreateFileMapping(INVALID_HANDLE_VALUE) 造出无名 section 后直接执行"
  - "VirtualProtect 的导入被抹掉或 IAT 被指向 stub"
  - "题面给出两个长度字段与两个基址，第二段紧跟第一段"
load_when: "目标出现上述信号、需要判断是利用别名映射还是常规 VirtualAlloc 执行路线时加载本文"
---

# CTF Pwn - 双视图 Section 映射

> **适用版本**：Windows 10 22H2（19045，已于 2025-10-14 结束支持）、Windows 11 22H2/23H2（22621/22631）、24H2（26100）、25H2（26200）、Server 2022（20348）与 Server 2025（26100）；x64 与 ARM64 的 NtCreateSection 语义一致，WOW64 进程受 32 位地址空间约束。
> **最后更新**：2026-12-14
> **覆盖**：用户态「一段物理页、两个 VAD」的别名映射原语，含保护属性分叉、零 PROTECTVM 事件的真实代价、ACG/XFG/CET 边界，以及一个只读检测脚本。
> **参考**：Microsoft Memory Protection Constants / MEMORY_BASIC_INFORMATION、Praetorian ETW-TI 研究（2025-01）
> **边界**：本文只讲同一 section 两个视图的原语与开销；文件后备映像的节表改造归 `pwn-sec-image-slack.md`，覆盖已加载模块 `.text` 归 `pwn-module-stomping-family.md`，单页 COW 补丁归 `pwn-mem-image-patch.md`，页权限语义对照 `pwn-wx-two-step.md`。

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

先分清「分配-写-改权限-执行」和「建 section-映射两次-写一视图-跳另一视图」：前者在 `TaskProtectVM` 上一定会留痕，后者把信号挪到映射点。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 同一函数内 `NtCreateSection` + 两次 `NtMapViewOfSection` | 刻意制造别名视图 | `!vad` 按 Subsection 归并两个基址，确认 RegionSize 相同 |
| 立即数 `0x40`（PAGE_EXECUTE_READWRITE）出现在 `NtCreateSection` 的第 5 参 | section 本身就可执行可写，两个视图都继承 | 看 view 的 Protect 是否被降级成 0x20，降级才是「零 PROTECTVM」的关键 |
| 立即数 `0x80` / `0x1000000` | WRITECOPY 捷径或 SEC_IMAGE 映像映射 | 判定文件后备还是页文件后备，两者失败码完全不同 |
| 两个非相邻 VAD，Protect 分别为 0x04 与 0x20 | 典型写-执行分离 | `NtQueryVirtualMemory(MemorySectionName)` 看是否同名 |
| ETW-TI 中 `TaskMapViewSection` 有条目、`TaskProtectVM` 为空 | 用映射替代改权限 | 数事件条数与 BaseAddress，别名一定≥2 条 |
| `CreateFileMappingW(INVALID_HANDLE_VALUE, ...)` 后用返回句柄映射两次 | 页文件后备、无文件名可查 | 只能靠内核侧 ControlArea 归并，用户态脚本有盲区 |
| 输入结构里两个 size、两个 ptr 且 ptr2 紧邻 ptr1 | 一段承载一段执行 | 硬件执行断点设在 ptr2，确认执行流真的落到第二段 |
| `VirtualProtect` 导入被置零或 IAT 被改写 | 作者在规避 PROTECTVM 类遥测 | 反向找替代原语：section、COW、堆执行、JIT 区 |
| 出现 `NtQueryVirtualMemory(..., 0x22, ...)` 自检调用 | 恶意代码自查 `MemoryImageInformation` | 直接跟进它关心的页，往往就是载荷页 |

判据之外的负向信号：如果进程已开 ACG（`PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.ProhibitDynamicCode=1`），双视图路径基本走不通，不要去逆向 section 参数，先确认缓解策略。

## 核心知识点

### 原语：一个 ControlArea，两个 VAD

`NtCreateSection` 创建的是 section object，内核为它建立 ControlArea 与 Subsection 树。同一个 section 句柄调用两次 `NtMapViewOfSection`，进程里得到两个独立 VAD，但两个 VAD 指向同一个 Subsection，也就指向同一批物理页。区别只在于每个 VAD 带自己的 `Protect`。

```c
// 占位 stub，不是可执行载荷：只用 int3;ret 观察控制流是否真的迁移
NTSTATUS s = NtCreateSection(&hSec,
    SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE,
    NULL, &maxSize, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
NtMapViewOfSection(hSec, GetCurrentProcess(), &rw, 0, 0, NULL, &sz, ViewUnmap, 0, PAGE_READWRITE);
NtMapViewOfSection(hSec, GetCurrentProcess(), &rx, 0, 0, NULL, &sz, ViewUnmap, 0, PAGE_EXECUTE_READ);
```

`rw` 与 `rx` 通常落在不同的 64KB 保留区，`RegionSize` 相等是最直接的静态判据。

### 保护属性从哪来：section access 与 view Protect 必须相容

| section Access | 请求的 view Protect | 结果 |
| --- | --- | --- |
| `SECTION_MAP_WRITE` | `PAGE_READWRITE` | 成功，页可写不可执行 |
| `SECTION_MAP_EXECUTE` | `PAGE_EXECUTE_READ` | 成功，页可执行不可写 |
| `SECTION_MAP_WRITE \| SECTION_MAP_EXECUTE` | `PAGE_EXECUTE_READWRITE` | 成功，但两视图都暴露 RWX |
| 只有 `SECTION_MAP_READ` | `PAGE_READWRITE` | 失败，返回 `STATUS_SECTION_PROTECTION` 一类错误 |
| 只有 `SECTION_MAP_READ` | `PAGE_EXECUTE_READ` | 失败，需 `SECTION_MAP_EXECUTE` |

关键取舍：section 的 access 必须同时覆盖两个视图，所以 section 对象本身是「可执行+可写」的高危对象；把它当作隐身手段是误解，它只是把「改权限」换成「建对象」。

### 零 PROTECTVM 事件的代价：遥测挪到了映射点

ETW-TI 的 `TaskProtectVM` 只在保护属性变化时产生，`NtMapViewOfSection` 走的是 `TaskMapViewSection`/`TaskMapViewFile`，事件里带 `SectionHandle`、`BaseAddress`、`ViewSize`、`Protect`。于是代价清晰起来：

1. 别名一定产生两条映射事件，同一句柄两次出现本身就是强信号；
2. section 创建与映射是内核侧可见的，用户态 hook 与否无关；
3. 页文件后备的匿名 section 没有 `MemorySectionName`，用户态扫描器靠名字归并会失效，但内核侧 ControlArea 归并仍然成立；
4. 视图的 `AllocationBase` 各自独立，按 `AllocationBase` 分组看不出别名，必须按 Subsection 或名字分组。

结论：它躲的是一条具体规则（private RX + ProtectVM 组合），不是整条检测链。

### PAGE_EXECUTE_WRITECOPY：把改权限换成 COW

`PAGE_EXECUTE_WRITECOPY`（0x80）只对文件映射对象有意义，Microsoft 文档明确它「对文件映射对象的视图启用执行、只读或写时复制访问」，并写明「写入提交的写时复制页会产生私有副本，私有页被标为 PAGE_EXECUTE_READWRITE」。这句话是双视图与 `.text` 补丁两篇的共同支点：第一次写不经过 `VirtualProtect`，页自己变成 RWX。

代价有三条：页从 RX 变 RWX（保护属性本身更可疑）、`QueryWorkingSetEx` 的 Shared 位从 1 变 0、文件后备链断开导致磁盘比对必然命中。它适合「写一次、跑一次」的场景，不适合长期驻留。

### 三条硬墙：ACG、XFG、CET

`PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` 的 `ProhibitDynamicCode` 从 Windows 10 1709 起可用，语义是禁止把非映像页变成可执行、也禁止把映像页改成可写可执行。它在 `SetProcessMitigationPolicy` 里设置，PowerShell 与部分系统进程默认开启。开着的进程里，双视图与 WRITECOPY 两条路同时失效。

CFG（Windows 8.1+）要求间接调用目标是合法调用目标，别名视图的 RX 区域默认不是；XFG（Windows 11 22H2+）在此基础上再校验函数原型哈希，跳到 `.text` 中间偏移的间接调用会失败。CET 影子栈从 Windows 10 20H1 起在硬件支持时可用，Windows 11 24H2 把内核模式影子栈推向默认，用 `ret` 做跳板的迁移方式会直接触发控制保护异常。

因此双视图解决的是「怎么写」，不解决「怎么被调用」：后续要么用直接 `jmp`/`call` 从自身代码进入（不走 CFG 检查点），要么调用 `SetProcessValidCallTargets` 登记范围为有效目标。

### 时效性：当前版本窗口与失效分层

| 层 | 引入/生效窗口 | 2026-12 状态 | 被谁取代或封堵 |
| --- | --- | --- | --- |
| SEC_IMAGE section 再当数据视图写 | NT6 起加载器独占该语义 | 已封堵 | 加载器拒绝数据视图映射，只能另建数据 section，物理页不再共享 |
| 页文件 section 双视图（RW 写 / RX 跑） | NT6 起稳定，Win10 1809+ 有映射遥测 | 条件可用 | 非 ACG 进程可用；遥测由 PROTECTVM 转到 MAPVIEW |
| WRITECOPY COW 捷径（0x80） | NT6 起 | 条件可用 | ACG（Win10 1709+）禁止；页变 RWX 被 Shared=0 抓到 |
| 仅 PROTECTVM 一条 ETW-TI 事件 | Win10 1809+ | 已补全 | `TaskMapViewSection`/`TaskMapViewFile` 覆盖映射点 |
| CFG 合法目标检查 | Win8.1+ | 可用但受限 | XFG（Win11 22H2+）追加原型哈希 |
| 用户态影子栈 | Win10 20H1 起硬件支持 | 按镜像 opt-in | Win11 24H2 内核影子栈普及，`ret` 型迁移失效 |

## 攻击链与解题流程

### Step 1：把原语钉死在二进制里

**目的**：确认目标真的在建 section，而不是用 `VirtualAlloc` 换个马甲；确认调用点与参数顺序。

**命令**：

```powershell
dumpbin /imports .\chall.exe | Select-String -Pattern 'NtCreateSection|NtMapViewOfSection'
llvm-objdump -d .\chall.exe | Select-String -Pattern 'NtMapViewOfSection' -Context 3,3
```

**失败分支**：导入表被剥或走 PEB 手工解析。此时不要硬编码 syscall 号——x64 上 Win11 24H2/25H2 与 Server 2025 的号并不一致，改为在 `ntdll!NtCreateSection` 上下断点，或按 build 现查。

### Step 2：在调试器里数 VAD，而不是数分配

**目的**：拿到「同一 Subsection 两个 VAD」或「同一 PFN 两个虚拟地址」的铁证。

**命令**：

```text
0:000> !vad 1
0:000> !pte 000001d4`12340000
0:000> !pte 000001d4`12350000
```

**失败分支**：WinDbg 的 `!vad` 不打印 Subsection 指针时，退化为 PFN 比对；两个基址的 PTE 若指向同一 PFN 且页属性不同，等价成立。若 PTE 不可读（无内核调试），改用脚本从 `NtQueryVirtualMemory` 取 `RegionSize`/`Protect` 组合做弱判据。

### Step 3：最小复现双视图

**目的**：在受控进程里验证「RW 写进去的字节能被 RX 视图执行」，排除题目自定义的伪原语。

**命令**：

```powershell
# demo.c 中把 stub 写成 int3;ret，其余按上文三行 API 序列
cl /nologo /O1 /Zi demo.c ntdll.lib
.\demo.exe
```

**失败分支**：`NtMapViewOfSection` 返回 `STATUS_SECTION_PROTECTION` 表示 section access 与 view Protect 不相容，补 `SECTION_MAP_EXECUTE`；返回 `STATUS_COMMITMENT_LIMIT` 表示页文件配额不够，把 `maxSize` 降到 0x1000 再试。

### Step 4：写 RW 视图、跳 RX 视图

**目的**：观察写入是否触发任何保护属性变化事件，并验证跳转是否被 CFG 拦截。

**命令**：

```c
memcpy(rwView, stub, sizeof(stub));       // 写入走 RW 视图
((void (*)(void))rxView)();               // 执行走 RX 视图
```

**失败分支**：进程以 `0xC0000409` 快速失败退出，说明 CFG 拒绝了这次间接调用；改为从自身代码段直接 `jmp`，或先 `SetProcessValidCallTargets` 登记 RX 范围为有效目标。若是 `0xC0000005` 读执行失败，多半跳到了 `RegionSize` 之外。

### Step 5：量化检测面，把「隐身」翻译成「换了信号」

**目的**：用只读脚本复现检测侧视角，输出同一 section 的两个视图，形成可写入报告的结论。

**命令**：

```powershell
python .\scan_alias.py
```

**失败分支**：匿名 section 的 `MemorySectionName` 为空，脚本归并不到一起。此时把结论降级为「存在 W+X 分离的两个 MEM_MAPPED 区」，并在报告里注明这是符号缺失导致的盲区，需内核侧 ControlArea 才能闭合。

## 常见变体与绕过

- **页文件 section 双视图**：最标准形态，无文件后备、无路径可查；代价是 section 对象本身必须带 `SECTION_MAP_EXECUTE`，创建点暴露。
- **文件后备 + WRITECOPY 单视图**：不做别名，靠 COW 把写和执行的权限合成一步；少一条映射事件，多一个 RWX 页。
- **RWX 单视图**：直接以 `PAGE_EXECUTE_READWRITE` 建 section 并映射一次，放弃「零 PROTECTVM」，换取「零别名」；检测面从别名转到 RWX。
- **`ViewShare` 相邻布局**：把两个视图放在同一 64KB 保留区相邻位置，让别名看起来像一段连续分配的代码+数据，干扰按距离聚类的启发式。
- **`NtDuplicateObject` 跨进程传递**：把 section 句柄复制给子进程，子进程只负责执行，事件分散到两个 PID，单进程时间线拼不出别名。
- **SEC_IMAGE 映像映射后只写页尾空隙**（详见 `pwn-sec-image-slack.md`）：不算真正的别名，但同样零 PROTECTVM，且页类型仍是 `MEM_IMAGE`。
- **AWE/`MEM_PHYSICAL` 物理页别名**：两条虚拟地址映射同一物理页帧，绕开 section 对象；需要 `SeLockMemoryPrivilege`，CTF 里更多出现在提权题而非免杀题。
- **`NtCreateProcessEx` 以 section 为映像**：把 section 当进程映像启动，载荷不在任何已加载模块里，别名退化为「进程即载荷」。
- **堆上执行 + section 只做载体**：`HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)` 承载代码，section 只用于把密文递进进程；检测面分成两段，需分别覆盖。
- **ARM64 变体**：映射完成后必须 `FlushInstructionCache`（或对该范围执行 `IC IVAU`），否则执行到旧字节；这是 x64 上不存在的额外失败点。

失效条件统一记一条：进程开了 ACG，上述所有「自己造可执行页」的变体一起失效，只能走映像页路线。

## 工具与脚本模板

- `dumpbin /imports`、`/headers`：快速定位 `Nt*` 导入与节表，Windows SDK 自带。
- `llvm-objdump -d --no-show-raw-insn`：反汇编侧定位两次 `NtMapViewOfSection`，比 `objdump` 对 PE 更稳。
- WinDbg `!vad` / `!pte`：唯一能直接看 Subsection 与 PFN 的用户态可行手段。
- Process Hacker：图形化看 VAD 的 `Type`、`Protect`、`Use`，适合快速确认 `MEM_MAPPED` 还是 `MEM_IMAGE`。
- Sysinternals VMMap：按类型聚合，适合确认「同一文件两个视图」的存在。
- x64dbg + `NtMapViewOfSection` 断点：记录每次映射的 BaseAddress 与 Protect。
- pe-sieve：跑一遍看是否报告 suspicious RWX / 未后备可执行区。
- Moneta：私有 RX、线程起始地址、模块一致性三类视图，用来对照自己的脚本。
- API Monitor：观察 `NtCreateSection` 的 `SectionPageProtection` 与 `AllocationAttributes`。
- `wpr -start Microsoft-Windows-Kernel-...`：抓 ETW-TI 事件流，验证 `TaskMapViewSection` 计数。
- Frida：在 `NtMapViewOfSection` 上挂钩打印参数，适合题目给了脚本运行环境时快速取证。
- Python `ctypes` 只读脚本（下附）：枚举自身 VAD，按 section 名归并可疑别名。

```python
# scan_alias.py —— 只读枚举本进程/目标进程的映射视图，按 section 名归并别名
# 依赖：Windows + Python 3.9+，不需要管理员（只能查有权限打开的进程）
import ctypes
import ctypes.wintypes as wt
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

MEM_COMMIT, MEM_IMAGE, MEM_MAPPED = 0x1000, 0x1000000, 0x40000
PAGE_EXECUTE_MASK = 0x10 | 0x20 | 0x40 | 0x80  # 只看低字节的四类执行位


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wt.USHORT), ("MaximumLength", wt.USHORT),
                ("Buffer", ctypes.c_void_p)]


def region_name(handle, base):
    """NtQueryVirtualMemory(MemoryMappedFilenameInformation=2) 取 section 名"""
    buf = ctypes.create_string_buffer(0x1000)
    ret = ctypes.c_size_t(0)
    st = ntdll.NtQueryVirtualMemory(handle, ctypes.c_void_p(base), 2,
                                    buf, ctypes.sizeof(buf), ctypes.byref(ret))
    if st != 0:
        return ""          # 匿名 section（页文件后备）在这里拿不到名字
    us = UNICODE_STRING.from_buffer(buf)
    if not us.Length:
        return ""
    return ctypes.wstring_at(us.Buffer, us.Length // 2).split("\\")[-1]


def enum_regions(pid):
    h = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        raise SystemExit(f"OpenProcess({pid}) 失败，错误码 {ctypes.get_last_error()}")
    out, addr = [], 0
    while addr < 0x7FFF_FFFF_FFFF:
        mbi = MBI()
        got = k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                                 ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not got:
            addr += 0x1000
            continue
        if mbi.State == MEM_COMMIT and mbi.Type in (MEM_IMAGE, MEM_MAPPED):
            out.append((mbi.BaseAddress or 0, mbi.RegionSize or 0,
                        mbi.Protect, mbi.Type, region_name(h, mbi.BaseAddress or 0)))
        addr = (mbi.BaseAddress or addr) + (mbi.RegionSize or 0x1000)
    return out


def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else ctypes.windll.kernel32.GetCurrentProcessId()
    buckets = {}
    for base, size, prot, typ, name in enum_regions(pid):
        buckets.setdefault(name or f"<anonymous@{typ:#x}>", []).append((base, size, prot))
    for name, views in buckets.items():
        rw = [v for v in views if v[2] & 0x04]
        x = [v for v in views if v[2] & PAGE_EXECUTE_MASK]
        if rw and x and len(views) > 1:
            print(f"[alias?] {name}")
            for base, size, prot in views:
                print(f"          base={base:#012x} size={size:#x} prot={prot:#x}")


if __name__ == "__main__":
    main()
```

判读要点：脚本只对「有名字的 section」有效；页文件后备的匿名视图全部进 `<anonymous>` 桶，这本身就是一条结论——要么改用内核侧 ControlArea 归并，要么承认用户态检测在这一维度上有盲区。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `NtMapViewOfSection` 返回保护相关失败 | section access 缺 `SECTION_MAP_EXECUTE` 或 `SECTION_MAP_WRITE` | 打印 `SectionAccess` 与请求的 `Protect`，按上表逐项对齐 |
| 建好 SEC_IMAGE section 后想再映射 RW 数据视图，被拒 | 映像 section 的语义由加载器独占，不允许数据视图 | `NtQueryVirtualMemory` 看两次调用的返回；不要试图绕过，改为两个独立 section |
| 两个 section 分别映射同一文件，写一个另一个看不到 | 两个 section 各有 ControlArea，物理页不共享 | `!pte` 比对 PFN；共享必须落在同一个 section 句柄上 |
| 以为没有 VirtualProtect 就没有遥测 | 映射点本身有 `TaskMapViewSection`/`TaskMapViewFile` | `wpr` 抓 ETW-TI，数事件条数；两条同 handle 即别名 |
| 跳转到 RX 视图后进程 `0xC0000409` 退出 | CFG 拒绝未登记的间接调用目标 | 查 `MitigationFlags` 的 CFG 位；改用直接 `jmp` 或登记有效目标 |
| 脚本报告「无别名」但内存里明显有两段 | 匿名 section 没有 `MemorySectionName` | 看脚本输出里 `<anonymous>` 桶的数量；这是已知盲区 |
| ARM64 上跳过去执行到旧指令 | 未做 I-cache 维护 | 映射后 `FlushInstructionCache`，或对该范围执行 `IC IVAU` |
| 32 位进程里 section 映射总失败 | 跨架构 section 或地址空间不足 | 确认进程位数与 `maxSize`，WOW64 下不要用 64 位对齐假设 |

## 进阶方向

- 想继续往「文件后备映像」走：读 `pwn-sec-image-slack.md`，那里讲节表改造与 `MEM_IMAGE` 维持，是本文 WRITECOPY 分支的自然延伸。
- 想覆盖「已加载模块的代码」：读 `pwn-module-stomping-family.md`，把本文的「造页」换成「借页」。
- 只关心单页补丁与 COW 语义：读 `pwn-mem-image-patch.md`，那里把 Shared 位与磁盘差分讲透。
- 想补页权限基础：读 `pwn-wx-two-step.md`，先把 `PAGE_*` 与 `MEM_*` 的语义钉牢。
- 想研究缓解策略侧：读 `pwn-windows-cfg-bypass.md` 与 `pwn-cet-shadow-stack.md`，本文只给了结论，绕过细节在那两篇。
- 想往内核侧归并别名：研究 `MiQueryAddressState`、VAD 树遍历与 `NtQueryVirtualMemory` 的 `MemoryRegionInformation`，这是用户态脚本补不上的那一半。
- 下一步可做的实验：在同一进程里对比「双视图」与「单 RWX 视图」在 ETW-TI 上的事件序列差异，形成可复用的检测规则草稿。

## 参考来源

- [Memory Protection Constants（WinNT.h）](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)：`PAGE_EXECUTE_WRITECOPY`、`PAGE_TARGETS_*` 的权威语义（访问于 2026-12-14）
- [MEMORY_BASIC_INFORMATION structure（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)：`MEM_IMAGE`/`MEM_MAPPED`/`MEM_PRIVATE` 与 `Protect` 字段定义（访问于 2026-12-14）
- [CreateFileMappingW function（memoryapi.h）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw)：文件映射对象与 section 保护的关系（访问于 2026-12-14）
- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)：ACG 的字段与语义（访问于 2026-12-14）
- [SetProcessMitigationPolicy function](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)：设置缓解策略的入口（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian，2025-01-23）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)：ETW-TI 事件面与用户态可观测边界（访问于 2026-12-14）
- [CrowdStrike Investigates the Threat of Patchless AMSI Bypass Attacks（2025-06-17）](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)：patchless 路线与硬件断点的关联分析（访问于 2026-12-14）
- [4.1. Detect shellcodes (shellc) · hasherezade/pe-sieve Wiki](https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc))：扫描器如何看待未后备可执行区（访问于 2026-12-14）
