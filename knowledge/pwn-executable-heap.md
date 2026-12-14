---
title: "CTF Pwn - 可执行堆"
categories: ["pwn"]
topics:
  - "HeapCreate/HEAP_CREATE_ENABLE_EXECUTE 的授权路径"
  - "堆段到页的权限继承与大块分配例外"
  - "堆地址归属与 MEM_PRIVATE 检测面"
  - "Linux brk/mmap 可执行堆与 mseal 冻结"
  - "堆扫描器判据与残留窗口"
signals:
  - "题目给出 HeapCreate/HeapAlloc 链或私有堆句柄"
  - "堆页 Protection 为 PAGE_EXECUTE_READWRITE"
  - "栈空间不足以放 shellcode，只能写堆"
  - "/proc/self/maps 中 [heap] 带 x 权限位"
  - "堆地址可泄漏且分配尺寸可控"
  - "扫描器报告 private RWX 页但不落在任何模块范围"
  - "payload 必须留在 MEM_PRIVATE 页内"
load_when: "堆页可执行或只能写堆时，判断堆执行路线、页权限继承与扫描规避边界"
---

# CTF Pwn - 可执行堆

> **适用版本**：Windows 10 1607–11 25H2（26100/26200 分支）；Linux 5.15–6.12（glibc 2.35–2.41）；示例以 Win11 24H2 与 Ubuntu 24.04 复核
> **最后更新**：2026-12-14
> **覆盖**：堆页为什么能执行、段级标记如何继承到页、地址归属与扫描判据、CTF 中的最小验证路径
> **参考**：HeapCreate 文档、PE-sieve heap scan、glibc MallocInternals
> **边界**：与 `pwn-heap-grooming-deep.md` 分工——该文讲 glibc 堆布局与 tcache/fastbin 利用，本文只讲「堆页能否执行、执行后被谁看见」；CFG 对间接调用的拦截只在与堆执行相关处提及，细节归 `pwn-windows-cfg-bypass.md`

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

可执行堆的关键不是「能不能写」，而是「写下去的那一页由谁授权、落在谁的地址范围、被哪类扫描器看见」。先按下面 9 条快速定位，再决定是走堆执行、堆上 ROP，还是干脆换执行面。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 反编译里出现 `HeapCreate(0, size, 0)` 且该句柄后续 `HeapAlloc` 的指针被当函数指针 | 私有堆承载代码，但 DEP 仍生效，页默认 RW | 用 `VirtualQuery` 读回 `Protect`，确认是否为 `PAGE_EXECUTE_*` |
| 出现 `HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, ...)` 或常量 `0x40000` | 段级执行标记，提交页直接 RWX | 直接查分配块的 `Protect`，再看偏移是否越过块头 |
| `HeapAlloc` 请求超过约 1 MB（64 位） | 大块走 `VirtualAlloc`，不继承段标记 | 不要假设可执行，单独 `VirtualProtect` 后再验 |
| `/proc/<pid>/maps` 里 `[heap]` 为 `rwxp` 或 `rwx` | Linux 侧堆页已可执行，通常是 `mprotect` 结果 | 记录页基址与长度，检查是否只覆盖单页 |
| `maps` 中 `[heap]` 只有 `rw-p`，但存在 `rwxp` 匿名段 | 代码不在堆上，而在 mmap 区 | 转到 `pwn-wx-two-step.md` 的权限翻转思路 |
| 进程开启 ACG（`ProcessDynamicCodePolicy`） | 私有可执行页分配被拒 | 堆执行路线直接放弃，改用 JIT 区或模块页 |
| 堆块地址可泄漏且分配顺序可控 | 可以「喷射 + 固定偏移」定位 stub | 先测 LFH 是否开启，再决定块大小 |
| PE-sieve 报 `private RWX`，但地址不在模块 [base, base+size) 内 | 堆段或大块私有页，属高置信执行面 | 用 `!address` 或 `VirtualQuery` 复核 `Type=MEM_PRIVATE` |
| 目标进程已有线程从非模块地址启动 | 可能借堆/JIT 回调触发 | 查线程 start address 与所属分配区 |

补充三条低成本判据：

- `HeapValidate(handle, 0, NULL)` 为真且块内容高熵，多半是「活着的堆里塞了代码」，而不是悬空指针。
- 堆段 reserve 通常以 64 KB 为粒度向上取整，块地址与段基址之差可用来确认「是否同一段」。
- 32 位进程的堆基址在无 ASLR 或低熵环境下更稳定，`HeapAlloc` 返回值的低 16 位常可预测。

## 核心知识点

### 三种「可执行堆」形态及其授权路径

Windows 上有三条互不等价的路径，混淆三者是最常见的判断失误来源：

1. **段级标记**：`HeapCreate(HEAP_CREATE_ENABLE_EXECUTE=0x00040000, ...)`。文档原话是「All memory blocks that are allocated from this heap allow code execution, if the hardware enforces data execution prevention」。标记落在 `HEAP` 对象上，提交新页时由堆管理器把保护位设成可执行。
2. **大块旁路**：`dwMaximumSize=0` 且单次请求超过固定堆上限（64 位约 1 MB）时，堆管理器转调 `VirtualAlloc`，得到的是独立 `MEM_PRIVATE` 页，保护位由这次调用决定，与段标记无关。
3. **显式翻转**：无论堆页原来是什么保护，`VirtualProtect` 改成 `PAGE_EXECUTE_READWRITE` 都能执行；代价是必然产生一次 `PROTECTVM` 事件，也是扫描器最稳定的信号。

Linux 侧没有「段级标记」概念：`mprotect(heap_page, len, PROT_READ|PROT_WRITE|PROT_EXEC)` 是唯一路径，而 `mseal()` 可以把 VMA 权限冻结，冻结后 `mprotect` 返回 `EPERM`。

### 堆段到页的权限继承

理解继承顺序，才能解释「为什么段可执行而块不可执行」：

- `HeapCreate` 先 reserve 一段地址空间，首次 `HeapAlloc` 触发 `NtAllocateVirtualMemory` 提交页；提交时的保护位来自堆对象的 flags。
- 后续 `HeapAlloc` 在同一段内复合提交时沿用段标记；跨段扩容会新建 `HEAP_SEGMENT`，同样继承。
- LFH（低碎片堆）只改变分配策略与块尺寸分档，不改变页权限；因此「开了 LFH 就不能执行」是错误结论。
- `HeapFree` 只把块归还空闲链表，**不撤销页的可执行权限**：段仍保持 RWX 直到 `HeapDestroy`，这就是释放后仍能执行的残留窗口。
- `HeapDestroy` 会解除整段映射，此时任何仍在执行的线程立刻 `0xC0000005`。

### 地址归属：为什么堆执行「看起来合法」

扫描器并不只看保护位，还看「这块内存属于谁」：

- 堆页的 `Type` 是 `MEM_PRIVATE`，`AllocationBase` 指向堆段基址，不属于任何 PE 模块的 `[base, base+SizeOfImage)`。
- 因此「private + executable + 不属于模块」是绝大多数内存扫描器的核心三元组；堆执行并不隐身，只是把「分配者」从 `VirtualAlloc` 换成了堆管理器。
- 堆提交内部仍走 `NtAllocateVirtualMemory`，ETW-TI 的 `ALLOCVM` 能看到这批提交（BaseAddress/RegionSize/Protection），只是调用栈落在 `ntdll!RtlpAllocateHeap` 一带，容易被当成正常堆增长。
- 块头（64 位通常 16 字节，32 位 8 字节）在用户数据之前，stub 若从块首写入会破坏 `_HEAP_ENTRY`，表现为 `HeapFree`/`HeapValidate` 崩溃，而不是执行失败。

### 堆扫描器的四个判据

| 判据 | 具体看什么 | 规避成本 |
|---|---|---|
| 页属性 | `Protect` 是否含 `PAGE_EXECUTE_*` 且 `Type=MEM_PRIVATE` | 需要执行后立刻降权，窗口极短 |
| 地址归属 | 是否落在模块映射内 | 堆页天然不属于模块，只能改走模块/JIT |
| 堆结构一致性 | 遍历堆段、校验块头与空闲链表；PE-sieve 的 heap 扫描会报可疑块 | 必须保留合法块头，stub 只能从 `+0x10` 开始 |
| 内容特征 | 熵、PIC bootstrap、PEB 访问、API 哈希常量 | 需要低熵化或换成数据驱动 |

这也解释了为什么实战里「堆执行」常被判为高风险：前两条判据几乎无法同时满足，只能靠第三、四条把置信度压下去。

### Linux 侧：brk 堆、mmap 与大页对齐

- `[heap]` 由 `brk` 管理，`mprotect` 只能按页操作；页内偏移不是 0 时，改权限会连带影响相邻块。
- `malloc` 超过 `MMAP_THRESHOLD`（默认 128 KB，可被 `mallopt` 调整）走 `mmap`，与 `[heap]` 分离；CTF 里「堆上 shellcode」经常其实落在 mmap 段。
- `MAP_ANONYMOUS|MAP_PRIVATE` + `mprotect` 是最干净的路径，但会留下 `PROT_EXEC` 的匿名 VMA，`/proc/maps` 一眼可见。
- `seccomp` 若禁止 `mprotect`（少见但存在），堆页翻转直接失败，只能回到「堆上放 ROP 数据」。
- Android 的 SELinux `execmod` 会拒绝把文件映射改成可执行；匿名页也受 `W^X` 策略约束，见 `pwn-android-scudo-heap.md` 的环境差异。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/生效窗口 | 当前状态（2026-12） | 被谁取代或压制 |
|---|---|---|---|
| DEP 强制（`/NXCOMPAT`） | Win XP SP2 起可选，Win 8.1 起强制 | **已封堵**：未带 `ENABLE_EXECUTE` 的堆页执行直接 `0xC0000005` | 无，属默认基线 |
| `HEAP_CREATE_ENABLE_EXECUTE` | Win XP 文档化，Win10 1607–Win11 25H2（26200）仍有效 | **条件可用**：段标记有效，但被内存扫描器重点覆盖 | 被 PE-sieve/Moneta 类工具压制，未被系统封堵 |
| ACG（`ProcessDynamicCodePolicy`） | Win10 1709+ | **已封堵**：进程开启后私有可执行页分配被拒，RWX 提交失败 | 只能退回模块页/JIT 页（见 `pwn-jit-region-reuse.md`） |
| CFG | Win8.1+，Win11 22H2+ 增加 XFG 原型哈希 | **条件可用**：`ret` 到堆不受检，`call/jmp` 到堆地址会因不在位图被拦 | XFG 进一步限制间接调用目标 |
| CET 影子栈 | Win10 20H1 支持，Win11 24H2 内核侧研究公开；用户态按进程 opt-in | **条件可用**：只影响返回地址链，不影响「堆上代码本身」 | 影响堆上 ROP，见 `pwn-cet-shadow-stack.md` |
| Linux `mseal()` | 6.10+（`mseal` 系统调用） | **条件可用**：未使用时堆页仍可 `mprotect`；一旦冻结则 `EPERM` | 被内核 VMA 锁定取代 |
| Android SELinux `execmod`/W^X | Android 10+ 收紧 | **已封堵**：匿名页可执行也受策略与 `PROT_EXEC` 检查限制 | 走 JIT cache（见 `pwn-android-scudo-heap.md`） |

结论：2026 年「堆执行」不是被封堵，而是被**看见**——系统层仍允许，检测层把 private RWX 当高置信信号。CTF 与红队场景的差别在于：CTF 只需要执行一次，检测层的代价可以忽略；实战要考虑残留窗口与降权时序。

## 攻击链与解题流程

### Step 1：确认执行面

**目的**：确定堆页当前保护位与地址归属，排除「堆其实是 RW」的误判。

**命令**：

```bash
# Linux：看清 [heap] 的权限位与起止地址
grep -E '\[heap\]' /proc/$(pgrep -n target)/maps
# 例：55d0..000-55d0..000 rwxp 00000000 00:00 0  [heap]
```

**失败分支**：若只有 `rw-p`，说明 NX 生效。此时不要急着 `mprotect` 整段：先确认目标页是否被 `mseal` 冻结（`mprotect` 返回 `EPERM` 即冻结），冻结则换执行面。

### Step 2：定位可控块并算偏移

**目的**：拿到一个「用户数据可控、块头未被破坏、地址可预测」的堆块。

**命令**：

```python
from pwn import *
p = process("./chall")
p.recvuntil(b"data: ")
# 泄漏块地址后，按块头 0x10 偏移写入
addr = int(p.recvline().strip(), 16)
payload = p64(0x9090909090909090)  # 占位，实际写解码 stub
p.send(payload)
log.info(f"target block = {addr:#x}, user data at {addr + 0x10:#x}")
```

**失败分支**：LFH 开启导致同尺寸块地址随机。改用「大块路线」（> 1 MB，走 `VirtualAlloc`，64 KB 对齐可预测），或先 `HeapFree` 再申请同尺寸块占据同一槽位。

### Step 3：写 stub（跳过块头）

**目的**：在不破坏堆结构的前提下把解码器与数据写进块内。

**命令**：

```c
// 只写用户数据区，块头保持原样
PVOID blk = HeapAlloc(h, 0, 0x200);
PBYTE dst = (PBYTE)blk;           // blk 已指向用户数据，块头在其前
memcpy(dst, stub, stub_len);      // stub 自带解码循环
memcpy(dst + stub_len, enc, enc_len);
```

**失败分支**：`HeapValidate(h, 0, NULL)` 返回 FALSE，说明写越界到块头或相邻块。把写入长度限制在 `HeapSize(h, 0, blk)` 内，并复核 `dst + stub_len + enc_len <= blk + size`。

### Step 4：把控制流交给堆

**目的**：用最小原语让 CPU 跳到堆页，避免触发 CFG 的间接调用检查。

**命令**：

```c
// 方式 A：ret 进入堆（CFG 不校验 ret）
__asm__ volatile("push %0; ret" :: "r"(dst));
// 方式 B：把堆地址写进已有的函数指针/回调槽位，由宿主调用
```

**失败分支**：若用 `call [ptr]` 且进程开了 CFG，目标不在合法位图会触发 `STATUS_CONTROL_FLOW_GUARD_VIOLATION`（0xC0000409）。改为 `ret`、`jmp reg` 或把入口设在已注册的合法目标上（见 `pwn-windows-cfg-bypass.md`）。

### Step 5：验证执行与收拾现场

**目的**：确认代码真的执行、并评估扫描可见性。

**命令**：

```powershell
# 外部扫描：只读检查，不注入
pe-sieve64.exe /pid <PID> /shellc /data
# 调试器内：确认页属性与块归属
windbg -p <PID> -c "!address @rip; !heap -p -a @rip; q"
```

**失败分支**：PE-sieve 只报 `private RWX` 而不报 shellcode，说明它把块当作合法堆块；若要进一步降低可见度，执行后立刻 `VirtualProtect` 回 `PAGE_READWRITE` 或 `VirtualFree`，把窗口压到毫秒级。

## 常见变体与绕过

1. **私有堆 + LFH 小块**：把 stub 拆成多个小块顺序写入，单块熵低；代价是需要一次跳转拼接，且 LFH 让地址不稳定。
2. **大块旁路**：直接 `HeapAlloc` 超过 1 MB 触发 `VirtualAlloc`，再用 `VirtualProtect` 加执行位；本质是私有页，堆只是「分配器外衣」。
3. **复用默认堆**：用 `GetProcessHeap()` 而非 `HeapCreate`，减少一条「创建私有堆」的可见事件；风险是与宿主分配交错，容易踩坏相邻块。
4. **释放后执行**：`HeapFree` 后页权限仍是 RWX，块头变成空闲块；扫描器遍历时看到的是「空闲块里的数据」，置信度下降。适用于执行窗口极短的场景。
5. **Linux brk + 单页翻转**：只对包含 stub 的那一页 `mprotect`，其余保持 `rw-`；跨页时尾部缺页，必须按页对齐扩到 `stub_end`。
6. **mmap 匿名页**：脱离 `[heap]`，但 `/proc/maps` 里匿名 `rwxp` 段更显眼；适合配合 `PR_SET_VMA_ANON_NAME` 伪装（映射命名与构造见 `pwn-elf-handcrafted.md`）。
7. **堆喷 + 固定偏移**：32 位进程或关闭 ASLR 时，重复分配同尺寸块使目标地址落在可预测区间；64 位下成功率骤降。
8. **堆上只放数据**：不执行堆代码，只用堆承载 ROP 链/`SigreturnFrame`，把执行面留给已有可执行段；避开 private RWX 判据，但需要栈迁移原语（见 `pwn-stack-execution-pivot.md`）。
9. **跨进程远程堆**：在目标进程内 `HeapCreate` 并写入，再把线程入口指过去；需要 `NtCreateThreadEx` 一类原语，线程 start address 会落在堆范围，极易被线程归因发现。
10. **借 JIT 页**：把代码写进浏览器/CLR 的 JIT code space，堆只是暂存；此时页属于 JIT 区而非 `MEM_PRIVATE` 匿名页，判据整体失效（见 `pwn-jit-region-reuse.md`）。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键参数 |
|---|---|---|
| `vmmap`（Sysinternals） | 看进程地址空间中 private/executable 区域 | `-p <pid>`，关注 `Private` + `Executable` 列 |
| WinDbg `!heap -s` | 列出所有堆与段 | 配合 `!heap -p -a <addr>` 定位块归属 |
| WinDbg `!address <addr>` | 查页属性、Type、AllocationBase | 判断 `MEM_PRIVATE` 与保护位 |
| `pe-sieve64.exe` | 内存扫描，报 shellcode/private RWX | `/pid <pid> /shellc /data /help` |
| `moneta` | private RX、线程 start 地址扫描 | `--scan <pid>`，看 `private_rwx` 区 |
| `Process Hacker`/System Informer | 图形化堆与内存页浏览 | 右键进程 → Properties → Memory |
| `ctypes` + `VirtualQuery` | 脚本内读回页属性 | 见下方脚本 |
| `/proc/<pid>/maps` | Linux 侧权限与归属 | `grep -E 'rwx|\[heap\]'` |
| `gdb` + `info proc mappings` | 调试时同步 maps | 配合 `maintenance info sections` |
| `pwntools` `process`/`ELF` | 起进程、泄漏、交互 | `context.log_level='debug'` |
| `readelf -lW` | 看 `GNU_STACK` 是否 `RWE` | 判断 NX 是否整体关闭 |
| `checksec` | 一次性看 NX/PIE/RELRO | `checksec --file=./chall` |

最小可跑检查脚本（只读探测，不写 payload）：

```python
#!/usr/bin/env python3
"""heap_exec_probe.py — 检查堆页是否可执行（只读探测）。

Windows: 创建带 HEAP_CREATE_ENABLE_EXECUTE 的私有堆，读回块所在页的保护位。
Linux  : 打印 [heap] 权限，并在子进程里试 mprotect(RWX)，观察 errno。
不执行任何写入的代码，不改父进程映射。
"""
import ctypes
import os
import platform
import sys

EXEC_PROT = {0x10, 0x20, 0x40, 0x80}  # PAGE_EXECUTE / _READ / _READWRITE / _WRITECOPY


class MBI(ctypes.Structure):  # MEMORY_BASIC_INFORMATION（64 位布局）
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32), ("__a1", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t), ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32), ("Type", ctypes.c_uint32),
        ("__a2", ctypes.c_uint32),
    ]


def windows_probe():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.HeapCreate.restype = ctypes.c_void_p
    k32.HeapCreate.argtypes = [ctypes.c_uint32, ctypes.c_size_t, ctypes.c_size_t]
    k32.HeapAlloc.restype = ctypes.c_void_p
    k32.HeapAlloc.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t]
    k32.HeapDestroy.argtypes = [ctypes.c_void_p]

    heap = k32.HeapCreate(0x00040000, 0x1000, 0)  # HEAP_CREATE_ENABLE_EXECUTE
    if not heap:
        print("HeapCreate 失败，errno =", ctypes.get_last_error())
        return
    blk = k32.HeapAlloc(heap, 0, 0x100)
    mbi = MBI()
    ok = k32.VirtualQuery(ctypes.c_void_p(blk), ctypes.byref(mbi), ctypes.sizeof(mbi))
    if ok:
        print(f"块 {blk:#x}  Protect={mbi.Protect:#x}  Type={mbi.Type}  "
              f"可执行={mbi.Protect in EXEC_PROT}")
    k32.HeapDestroy(ctypes.c_void_p(heap))


def linux_probe():
    for line in open("/proc/self/maps", encoding="utf-8"):
        if "[heap]" in line:
            print("heap:", line.strip())
            print("可执行 =", "x" in line.split()[1])
    pid = os.fork()  # 子进程里翻转权限，父进程映射不受影响
    if pid == 0:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        buf = ctypes.create_string_buffer(0x100)
        page = ctypes.addressof(buf) & ~0xFFF
        rc = libc.mprotect(ctypes.c_void_p(page), 0x1000, 0x7)  # RWX
        print(f"mprotect(RWX) rc={rc} errno={ctypes.get_errno()}"
              f"（13=EACCES，1=EPERM，通常表示被策略/mseal 拒绝）")
        os._exit(0)
    os.waitpid(pid, 0)


if __name__ == "__main__":
    if platform.system() == "Windows":
        windows_probe()
    elif platform.system() == "Linux":
        linux_probe()
    else:
        sys.exit("仅支持 Windows / Linux 堆页探测")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| `HeapCreate` 带执行标记后仍 `0xC0000005` | 请求走大块 `VirtualAlloc` 旁路，未继承段标记 | `VirtualQuery` 看 `AllocationBase` 与 `Protect`，大块页通常是 `0x04` |
| `HeapFree` 时崩溃，异常码 `0xC0000374` | stub 从块首写入，覆盖 `_HEAP_ENTRY` | `HeapValidate(h, 0, NULL)`；用 `HeapSize` 校验写入上界 |
| `call` 到堆地址触发 `0xC0000409` | CFG 位图不含堆地址 | 改 `ret`/`jmp reg`；或 `GetProcessMitigationPolicy` 确认 CFG 状态 |
| `mprotect` 返回 `EPERM` 而非 `EACCES` | VMA 被 `mseal` 冻结（Linux 6.10+） | 检查内核版本；`/proc/self/smaps` 无直接标志，用返回值与 errno 区分 |
| 只有 stub 前半段执行成功 | 翻转按页取整，尾部跨到下一页仍是 `rw-` | `mprotect` 长度按 `stub_end` 向上取整到页 |
| 同一 payload 换机器失效 | LFH 随机化 + 堆基址 ASLR，偏移漂移 | 用大块（64 KB 对齐）或先泄漏段基址再算相对偏移 |
| PE-sieve 报「堆内 shellcode」 | 块头合法但内容高熵且含 PIC 特征 | 降低熵（见 `pwn-moneta-evasion.md`）或把 stub 拆散 |
| ACG 进程里 `VirtualProtect` 成功但执行仍崩 | 页被标记为不可执行，保护位读回是假象 | 读回 `Protect` 并与 `VirtualQuery` 的 `State` 交叉确认 |

## 进阶方向

- **权限时序**：执行后立刻降权（`VirtualProtect` 回 RW）与「执行完就 `VirtualFree`」的取舍，取决于目标进程是否会在之后遍历堆；见 `pwn-wx-two-step.md` 的分页权限模型。
- **地址归属伪装**：把代码放进模块 slack、`.text` 补丁或双视图 section，直接消掉「private」这一维；见 `pwn-mem-image-patch.md` 与 `pwn-dual-view-section.md`。
- **JIT 区复用**：不新建可执行页，借宿主已有的 JIT code space；检测面从「页属性」变成「JIT 区审计」，见 `pwn-jit-region-reuse.md`。
- **堆结构可信化**：让 stub 所在块在 `HeapWalk` 下完全合法（正确块头、正确空闲链表），把 PE-sieve 的 heap 扫描从「可疑」压到「正常」，需要理解 `_HEAP_ENTRY` 的编码（Win8+ 的 `XOR` cookie）。
- **Linux 侧延伸**：`mseal` 的冻结语义、`brk` 与 `mmap` 的边界（`MMAP_THRESHOLD`）、`PR_SET_VMA_ANON_NAME` 伪装；`mseal` 的冻结语义见 `pwn-kernel-vmalloc-user-map.md`，`PR_SET_VMA_ANON_NAME` 的映射伪装见 `pwn-elf-handcrafted.md`。
- **跨架构**：ARM64 上堆页执行还受 `BTI` 约束（间接调用目标需 `bti c`），`mprotect` 之后仍可能因缺少 landing pad 触发 `BRK`。

## 参考来源

1. Microsoft Learn，《HeapCreate function (heapapi.h)》——`HEAP_CREATE_ENABLE_EXECUTE=0x00040000` 的语义与 DEP 关系。https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapcreate （访问于 2026-12-14）
2. Microsoft Learn，《Enumerating a Heap》——`HeapWalk`/`HeapFirst` 遍历块与块头的官方说明。https://learn.microsoft.com/en-us/windows/win32/memory/enumerating-a-heap （访问于 2026-12-14）
3. Microsoft Learn，《VirtualQuery function》——读回 `MEMORY_BASIC_INFORMATION` 的 `Protect/Type/AllocationBase`。https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery （访问于 2026-12-14）
4. hasherezade，《pe-sieve》——堆扫描与 shellcode 检出模型的开源实现。https://github.com/hasherezade/pe-sieve （访问于 2026-12-14）
5. hasherezade，《moneta》——private RX / 线程 start 地址扫描器。https://github.com/hasherezade/moneta （访问于 2026-12-14）
6. glibc Wiki，《MallocInternals》——`brk`/`mmap` 分配路径与 `MMAP_THRESHOLD` 行为。https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-14）
7. man7.org，《mprotect(2)》——页权限变更的约束与 `EACCES` 语义。https://man7.org/linux/man-pages/man2/mprotect.2.html （访问于 2026-12-14）
8. man7.org，《mseal(2)》——VMA 权限冻结后 `mprotect` 返回 `EPERM`。https://man7.org/linux/man-pages/man2/mseal.2.html （访问于 2026-12-14）
9. Sysinternals，《VMMap》——private/executable 区域的图形化核对。https://learn.microsoft.com/en-us/sysinternals/downloads/vmmap （访问于 2026-12-14）
