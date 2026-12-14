---
title: "CTF Pwn - 自修改解码器与指令缓存刷新"
categories: ["pwn"]
topics:
  - "SMC 三段式：写、刷、跳与顺序不可交换性"
  - "跨架构指令缓存语义：x86 预取、AArch64 四步、RISC-V fence.i"
  - "W^X 与两段式 mprotect / VirtualProtect"
  - "无文件执行与 JIT 场景的权限例外"
  - "检测面：RX 页来源与线程起始地址"
signals:
  - "解码写入成功，跳过去执行却是 SIGSEGV 或 SIGILL"
  - "崩溃地址正好落在刚写入的页或 mprotect 之后的下一跳"
  - "反汇编完全正确，实际执行随机崩溃"
  - "目标页是 R-X，写入直接被拒（EPERM/段错误）"
  - "需要跨架构（AArch64 / RISC-V）确定刷新原语"
  - "ARM 上写完立刻读到旧指令，二次修改后行为不一致"
  - "沙盒或 SELinux 拒绝 PROT_EXEC 的匿名映射"
load_when: "当解码后的代码需要执行、出现写入成功却执行崩溃（SIGSEGV/SIGILL）、或需要在 W^X 与指令缓存语义下判断刷新原语与权限窗口时加载本文"
---

# CTF Pwn - 自修改解码器与指令缓存刷新

> **适用版本**：Linux 6.12/6.18 LTS 与 7.x（man-pages 6.20）；Windows 10 22H2、Windows 11 23H2–26H2；macOS 14+ 的 `MAP_JIT`；AArch64 与 RISC-V 64；GCC 14+ / Clang 18+
> **最后更新**：2026-12-14
> **覆盖**：从「字节写入」到「可以安全执行」这一步：缓存语义、页权限、两段式窗口与检测面
> **参考**：Intel SDM、ARM ARM、Microsoft FlushInstructionCache
> **边界**：本文假设字节已经合法；坏字符约束怎么求见 `pwn-shellcode-z3-constraints.md`；多层载荷的长度自描述见 `pwn-nested-decoder.md`；纯元字符编码问题见 `pwn-shellcode-meta-safe.md`

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

SMC 类问题的失败点几乎全在「写完到能执行」这一段。先用下表把现象归到「权限」还是「缓存」。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 写入成功，跳过去 SIGSEGV | 页不可执行 | 查 `/proc/self/maps` 的权限位，确认是否 R-X |
| 执行 SIGILL 且字节反汇编正确 | 指令缓存未刷新（ARM）或跳到了数据 | 补 `IC IVAU`/`fence.i`，或在 x86 上加 `jmp` |
| 反汇编正确、执行随机 | 跳转落在指令中部 | 打印跳转目标，确认是否对齐到指令起始 |
| 目标页 R-X 且 `mprotect` 返回 EPERM | SELinux `execmem`/PaX 拒绝 W^X 变通 | 改两段式，或改 file-backed 映射 |
| AArch64 首次执行正常，改第二次异常 | 缺 `DC CVAU` + `IC IVAU` + 屏障 | 按四步序列补齐，顺序不可换 |
| RISC-V 上取到旧指令 | 缺 `fence.i` | 在写路径与跳转之间插入 |
| Windows 上 `VirtualProtect` 失败 | 页属于 image section 且无写权限 | 先 `PAGE_READWRITE` 再 `PAGE_EXECUTE_READ` |
| 沙盒里 `mmap(PROT_EXEC)` 返回 EPERM | 强制 W^X | 先 RW 写，再改 RX 执行 |
| 崩溃在 `__clear_cache` 内部 | 传入区间非法（`begin > end` 或越界） | 断言 `begin <= end` 且落在映射内 |
| JIT 环境写代码段崩 | 缺 `pthread_jit_write_protect_np(0)` 或 entitlement | 检查签名与 JIT 权限 |
| 多线程下偶发不一致 | 刷新与执行的可见性未同步 | 加屏障并在同一线程内跳转 |

## 核心知识点

### 三段式模型：写、刷、跳

- **写**：把解码后的字节落到目标地址。目标必须可写，否则先改权限。
- **刷**：让指令取指路径看到新字节。这一步在 x86 上常被「跳转即隐式完成」，在 ARM 系上必须显式。
- **跳**：控制流转到目标起始地址，且必须对齐到指令边界。
- 三段顺序不可交换：先跳后刷会执行旧指令；先刷后写会刷新了个寂寞；跳转不对齐会从指令中部开始解码。
- 失败时先问「哪一段没做」，而不是直接改 payload——三段的症状互不相同（见 Triage 表）。

### x86 的特殊性：不需要显式刷新，但需要序列化

- Intel SDM 明确：处理器无法感知对已预取代码的修改，软件必须在修改后执行跳转或序列化指令。实践中的 `jmp`/`call`/`ret` 已经足够让取指流水线丢弃旧字节。
- 但这不等于「什么都不用做」：Windows 上 `FlushInstructionCache` 的文档明确要求，应用自行生成或修改代码时必须调用；它保证的是所有处理器核心的解码缓存一致，而不是当前核心的流水线。
- 跨核场景（写线程与执行线程不同）必须走系统调用，仅靠 `jmp` 不足以保证另一核看到新字节。
- 结论：单核自修改可以只靠 `jmp`；一旦涉及线程迁移或多核，就要显式刷新原语。

### AArch64：四步序列，顺序不可乱

- 标准序列是 `DC CVAU`（按虚拟地址清理数据缓存到 PoU）→ `DSB ISH`（等待清理完成）→ `IC IVAU`（按虚拟地址失效指令缓存）→ `ISB`（同步取指流水线）。
- 四步缺任何一步都可能「偶尔正确」：这是本主题最难复现的 bug 类型，因为缓存行对齐与执行时序会让它时好时坏。
- 编译器内建 `__builtin___clear_cache(begin, end)` 的语义是区间 `[begin, end)`；目标架构不需要刷新时它是空操作，需要时会内联上述序列或调用 libgcc 的 `__clear_cache`。
- 别自己手写这四步，除非你需要控制缓存行的粒度；内建函数已经把 `DSB`/`ISB` 的屏障语义处理正确。

### RISC-V 与 MIPS：显式指令缓存同步

- RISC-V 用 `fence.i` 同步取指与数据；它在写路径与跳转之间插入即可，不需要按地址范围失效。
- MIPS 需要用 `cache` 指令做 hit/invalidate，并注意延迟槽：跳转指令的下一条会先执行，放在延迟槽里的代码不能依赖跳转结果。
- 这两者的共同点：都没有「自动一致」的假象，所以反而更容易一次写对；x86 的隐式一致才是陷阱。

### 页权限：两段式与 W^X

- 匿名映射默认 `rw-`，执行前改 `r-x`；不要一开始就 `PROT_WRITE|PROT_EXEC`，多数发行版与沙盒会直接拒绝。
- 两段式窗口：`mprotect(addr, len, PROT_READ|PROT_WRITE)` → 写入 → `mprotect(addr, len, PROT_READ|PROT_EXEC)`。中间不存在可写且可执行的时刻。
- 对已有代码映射改可写：Linux 上 `mprotect` 允许，但 SELinux 的 `execmem`、PaX 的 `deny_write_to_text` 会拒绝；被拒时改 file-backed 映射（`memfd_create` + `mmap`）再走同样的两段式。
- `pkey_mprotect`（Linux 4.9+/glibc 2.27+）用 PKU 做更细的隔离：给页分配保护键，写时临时关闭写保护，避免改整段权限。
- Windows 对应 `VirtualProtect`：`PAGE_READWRITE` → 写 → `PAGE_EXECUTE_READ`，并调用 `FlushInstructionCache(GetCurrentProcess(), addr, len)`。

### 时效性：当前版本窗口与失效分层

- **可用**：Linux 6.12/6.18 LTS 与 7.x 上，对已有代码映射 `mprotect` 改可写仍被内核允许（man-pages 6.20 明确「Linux 上可对已有代码映射改可写」），但安全模块可能拒绝；这是「条件可用」而不是「随便用」。
- **可用**：`__builtin___clear_cache` 是 GCC/Clang 的跨架构原语，`[begin, end)` 语义清晰，目标不需要刷新时为空操作；2026 年仍是可移植写法。
- **条件可用**：`memfd_create`（3.17+）+ `fexecve`/`execveat(AT_EMPTY_PATH)` 的无文件执行。受 `noexec` 挂载、`/proc` 可用性与 seccomp 白名单限制；没有这些前提时不成立。
- **已封堵**：把 `mmap(PROT_WRITE|PROT_EXEC)` 当默认手段。主流发行版、浏览器沙盒与容器运行时普遍强制 W^X，匿名 RWX 在 2026 年默认被拒。
- **被谁取代**：JIT 场景的 `MAP_JIT` + `pthread_jit_write_protect_np`（macOS 11+，需 `com.apple.security.cs.allow-jit`）取代了裸 RWX；iOS 走 dynamic-codesigning entitlement 与 AMFI 校验；Android 走 ART JIT cache + SELinux `execmod`。
- **版本锚点**：man-pages 6.20（2026-02-11）、Linux 7.3 为当前最新稳定线、Windows 11 26H2、macOS 14+ 的 `MAP_JIT` 语义。
- **检测面**：Moneta 关注 private RX 映射与线程起始地址，PE-sieve 对 shellc/patched/hollowing 有专门判定字段；合法 JIT 与恶意 SMC 的区分点在「页来源」与「调用栈」。

## 攻击链与解题流程

### Step 1 —— 确认目标页权限与来源。

**目的**：把「写不进去」或「执行不了」归因到权限位，避免在编码层空转。

**命令**：

```bash
grep -E 'rwx|r-x' /proc/self/maps | head -20
# 或对某个进程
grep -E 'rwx|r-x' /proc/$PID/maps
```

**失败分支**：没有任何 `r-x` 段，说明目标地址落在不可执行区；先 `mmap` 一段再两段式。若 `r-x` 段是 file-backed，写入会触发 COW，需确认改的是私有副本。

### Step 2 —— 构造「写 → 刷 → 跳」最小骨架。

**目的**：用最小片段验证三段顺序，而不是一上来就叠完整解码器。

**命令**：

```c
/* 最小骨架：只演示顺序，不含任何可用载荷 */
void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
memcpy(p, src, n);                                   /* 写 */
mprotect(p, 4096, PROT_READ | PROT_EXEC);           /* 改权限 */
__builtin___clear_cache((char *)p, (char *)p + n);   /* 刷 */
((void (*)(void))p)();                              /* 跳 */
```

**失败分支**：`mprotect` 返回 -1 且 `errno == EACCES`，是安全模块拒绝；改 file-backed 映射重试。跳转后 SIGILL，说明 `n` 或起点不对齐。

### Step 3 —— 跨架构验证刷新原语。

**目的**：确认「刷」这一步在目标架构上真的发生了，而不是被优化掉。

**命令**：

```bash
gcc -O2 -S -o - skeleton.c | grep -A6 clear_cache
# AArch64 上应能看到 dc cvau / ic ivau / dsb / isb 或对 __clear_cache 的调用
```

**失败分支**：内联为空，说明该 target 判定无需刷新；若确认是 AArch64 却为空，检查是否用了 `-march` 不匹配的交叉编译器。

### Step 4 —— 两段式权限窗口验证。

**目的**：证明整个过程中不存在「同时可写且可执行」的时刻。

**命令**：

```python
import os, ctypes
libc = ctypes.CDLL(None, use_errno=True)
addr, size = 0x10000000, 4096
print("rw:", libc.mprotect(ctypes.c_void_p(addr), size, 3))   # PROT_READ|PROT_WRITE
print("rx:", libc.mprotect(ctypes.c_void_p(addr), size, 5))   # PROT_READ|PROT_EXEC
print("errno:", ctypes.get_errno())
```

**失败分支**：两次都返回 -1，先确认 `addr` 是已映射区间；映射成功但第二次失败，说明该 VMA 被标记 `VM_MAYNOTWRITE`，需要重新 `mmap`。

### Step 5 —— 检测面自检。

**目的**：确认方案在常见扫描器下的可观测特征，而不是等被拦才发现。

**命令**：

```bash
# Linux：找私有匿名 RX 段（最常见的可疑特征）
awk '$2 ~ /^r-x/ && $6 == "" {print}' /proc/self/maps
# Windows：用 VMMap 或 PE-sieve 看 private RX 与 thread start
```

**失败分支**：被判为可疑 private RX，说明匿名映射太显眼；改 file-backed（`memfd_create` + `mmap`）后重跑自检，对比两类的判定差异。

## 常见变体与绕过

1. **纯 x86 自修改**：不显式刷新，靠 `jmp` 丢弃流水线；失效条件是写线程与执行线程不在同一核。
2. **AArch64 四步序列**：`DC CVAU` → `DSB ISH` → `IC IVAU` → `ISB`；失效条件是缺少 `ISB`，表现为「多数时候对」。
3. **RISC-V `fence.i`**：写路径与跳转之间插入；失效条件是在不同 hart 上执行而未做内存同步。
4. **两段式 `mprotect`**：默认方案，兼容性最好；失效条件是 SELinux `execmem` 拒绝。
5. **`pkey_mprotect` + PKU**：只关写保护，不整段改权限；失效条件是 CPU 不支持 PKU 或内核未启用。
6. **`memfd_create` + `fexecve`**：无文件执行，规避落盘检测；失效条件是 `noexec` 挂载或 seccomp 拦截。
7. **`MAP_JIT` + `pthread_jit_write_protect_np`**：macOS 上的正路，需 `com.apple.security.cs.allow-jit` 权限；失效条件是签名不匹配。
8. **JIT 引擎的 RWX code space**：V8/SpiderMonkey 内部维护可执行页，W^X 由引擎自己管理；失效条件是引擎启用了 `--jitless`。
9. **信号处理器里改代码段**：`SIGSEGV` → `mprotect` → 写入 → 返回重试；失效条件是 `SA_SIGINFO` 未正确处理重入。
10. **多线程刷新可见性**：写线程刷新后，执行线程需要内存屏障；失效条件是依赖单核假设。

## 工具与脚本模板

| 工具/命令 | 用途 |
| --- | --- |
| `/proc/self/maps` | 页权限与来源的权威来源 |
| `gdb`（`x/i`、`maintenance info sections`） | 确认执行地址与段属性 |
| `objdump -d` | 反汇编核对，与 capstone 交叉验证 |
| `readelf -lW` | 查看段权限与对齐 |
| `strace -e trace=mprotect,mmap,memfd_create` | 观察权限改动的实际系统调用 |
| `pwntools` | 汇编/反汇编与进程交互 |
| `capstone` | 指令边界复核 |
| `qemu-aarch64` / `qemu-riscv64` | 跨架构验证刷新序列 |
| `PE-sieve` / `Moneta` | Windows 侧检测面自检 |
| `perf` / `rr` | 定位「偶尔正确」的时序问题 |
| `valgrind --smc-check=all` | 检测自修改代码的缓存一致性问题 |
| `VMMap` | Windows 私有 RX 段排查 |

可直接运行的页权限审计脚本（只读，不改任何映射）：

```python
#!/usr/bin/env python3
# maps_audit.py —— 审计 VMA 权限与来源，判断 SMC 该走哪种刷新/两段式
import os
import sys


def parse_maps(path):
    """解析 /proc/<pid>/maps 风格文件，返回区间字典列表。"""
    regions = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 5:
                continue
            lo_s, hi_s = parts[0].split("-")
            name = parts[-1] if len(parts) >= 6 else ""
            regions.append({
                "lo": int(lo_s, 16),
                "hi": int(hi_s, 16),
                "perms": parts[1],
                "name": name,
            })
    return regions


def classify(r):
    """按权限位与来源给 VMA 打标签。"""
    p, name = r["perms"], r["name"]
    if "w" in p and "x" in p:
        return "WX-FORBIDDEN"
    if "x" in p and name.startswith("/"):
        return "file-backed-RX"
    if "x" in p:
        return "anon-RX"
    if "w" in p:
        return "RW"
    return "other"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/proc/self/maps"
    if not os.path.exists(path):
        print(f"maps 不可用：{path}（Windows 请改用 VMMap / PE-sieve）")
        return 2
    for r in parse_maps(path):
        tag = classify(r)
        if tag == "other":
            continue
        print(f"{r['lo']:012x}-{r['hi']:012x} {r['perms']:4s} "
              f"{r['hi'] - r['lo']:>9d} {tag:14s} {r['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 写完执行 SIGILL，反汇编却正确 | 指令缓存未失效（ARM） | 补 `IC IVAU` + `ISB` 后重跑 |
| 首次正常、二次修改异常 | 只清了数据缓存，没失效指令缓存 | 用 `perf` 看是否命中旧指令 |
| `mprotect` 返回 EPERM | 安全模块拒绝 W^X 变通 | 查 `dmesg` 的 avc 记录，改 file-backed |
| Windows 上 `VirtualProtect` 失败 | image section 无写权限 | 先 `PAGE_READWRITE` 再 `PAGE_EXECUTE_READ` |
| 跳转后从指令中部开始解码 | 目标地址未按指令对齐 | 打印跳转目标，与反汇编起始地址比对 |
| `__clear_cache` 崩溃 | 区间 `begin > end` 或越界 | 断言 `begin <= end` 且落在同一映射内 |
| 多核下偶发读到旧字节 | 缺系统调用级刷新 | 写后 `msync`/`FlushInstructionCache`，并加屏障 |
| 匿名 RX 被判可疑 | 页来源是 anon 而非文件 | 改 `memfd_create` + `mmap` 后重跑自检 |
| 交叉编译后 `__clear_cache` 变空操作 | `-march` 与目标架构不匹配 | `gcc -S` 看内联结果，确认目标三元组 |
| 小片段能跑、完整载荷不能 | 刷新区间只覆盖了 stub 未覆盖数据 | 按实际写入长度刷新，而不是按固定 4096 |
| 页对齐后行为改变 | 刷新粒度与缓存行边界重合 | 按缓存行（通常 64 字节）对齐区间再重试 |

## 进阶方向

- 研究 `pkey_mprotect` 的 PKU 隔离：把「只关写保护」与「整段改权限」对比，前者在检测面上明显更小。
- 无文件执行链路（`memfd_create` → `fexecve`/`execveat`）的失败条件建模：`noexec`、`/proc` 缺失、seccomp 白名单三者的组合。
- 跨架构刷新序列的自动化：写一个「给定架构 + 地址区间，输出正确刷新序列」的代码生成器，用 qemu 做回归。
- JIT 引擎（V8/SpiderMonkey）的 W^X 实现细节：什么条件下会退化成 RWX，什么条件下彻底 `--jitless`。
- 检测侧特征工程：把「VMA 来源」「线程起始地址是否落在 RX」「调用栈是否有 `mprotect` 返回点」三者组合成规则。
- 与嵌套解码器合流：每层解码后是否需要刷新，取决于该层是否直接执行；把「是否可执行」做成层属性而不是全局假设。

## 参考来源

- Microsoft Learn — `FlushInstructionCache` 函数文档（访问于 2026-12-14）：https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-flushinstructioncache
- Microsoft Learn — `VirtualProtect` 函数文档（访问于 2026-12-14）：https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect
- Linux man-pages — `mprotect(2)`（含 `pkey_mprotect` 与「可对已有代码映射改可写」说明）（访问于 2026-12-14）：https://man7.org/linux/man-pages/man2/mprotect.2.html
- GCC 官方文档 — Other Built-in Functions（`__builtin___clear_cache`）（访问于 2026-12-14）：https://gcc.gnu.org/onlinedocs/gcc/Other-Builtins.html
- ARM Architecture Reference Manual（`DC CVAU` / `IC IVAU` / `DSB` / `ISB`）（访问于 2026-12-14）：https://developer.arm.com/documentation/ddi0487/latest/
- Intel 64 and IA-32 Architectures Software Developer's Manual（自修改代码与序列化要求）（访问于 2026-12-14）：https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
- RISC-V 指令集手册（`fence.i` 语义）（访问于 2026-12-14）：https://riscv.org/technical/specifications/
- pwntools 4.15.1 文档 — 汇编与反汇编接口（访问于 2026-12-14）：https://docs.pwntools.com/en/stable/asm.html
