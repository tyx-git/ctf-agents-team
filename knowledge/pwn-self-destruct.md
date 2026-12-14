---
title: "CTF Pwn - 自毁与一次执行"
categories: ["pwn"]
topics:
  - Windows 内存回收语义
  - Linux madvise 擦除
  - 映像节与删除时序
  - core dump 与取证残留
  - 一次性执行器设计
signals:
  - "VirtualFree(MEM_DECOMMIT) 后仍能读到旧数据"
  - "madvise(MADV_DONTNEED) 与 MADV_FREE 语义混淆"
  - "FILE_FLAG_DELETE_ON_CLOSE 对运行中 exe 返回 STATUS_CANNOT_DELETE"
  - "Process Ghosting / delete-pending 映像节"
  - "core_pattern 与 coredump_filter 决定内存残留"
  - "memfd_secret 或 PR_SET_MDWE 返回 EPERM/ENOSYS"
  - "Linux unlink 自身后 /proc/self/exe 仍可读"
  - "题目要求执行后擦除密钥或载荷"
load_when: "题目要求载荷执行后自毁、擦除内存或做反取证，或需要判断删除失败与残留可恢复性时加载。"
---

# CTF Pwn - 自毁与一次执行
> **适用版本**：Windows 10 1607–11 24H2 用户态；Linux 4.14–6.12（madvise、memfd_secret、PR_SET_MDWE 分支）
> **最后更新**：2026-12-14
> **覆盖**：执行后擦除时序、删除失败分支、残留取证边界与一次性执行器的最小验证
> **参考**：Process Ghosting、madvise(2)、memfd_secret(2)
> **边界**：本文只谈自毁与残留，不覆盖注入原语；线程入口劫持见 pwn-threadless-injection.md，线程池注入见 pwn-poolparty-injection.md。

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
| 题目要求“执行完不留文件”或“跑一次就消失” | 考点在删除时序，不在删除 API 本身 | 先确认进程是否已把文件映射为 image section |
| 反编译里出现 `VirtualFree` + `MEM_DECOMMIT` | 作者想“释放”但保留了 reservation | 用 `VirtualQuery` 看 State 是否降为 `MEM_RESERVE` |
| 出现 `MADV_DONTNEED` 或 `MADV_FREE` | 前者丢弃页，后者惰性回收，语义不同 | 交叉读 man page 与实测，别把 `MADV_FREE` 当擦除 |
| 文件删除返回 `STATUS_CANNOT_DELETE` / `ERROR_SHARING_VIOLATION` | 映像节仍被映射，或句柄未关 | 查 `handle.exe` 与节对象，不要盲目重试删除 |
| 二进制 unlink 自己后仍在跑 | Linux 允许已打开/已映射的 inode 继续存在 | 看 `/proc/<pid>/exe`、`/proc/<pid>/maps` 的 `(deleted)` 标记 |
| core 文件里出现明文密钥 | `coredump_filter` 没排除，或页未 `MADV_DONTDUMP` | 先看 `/proc/<pid>/coredump_filter` 与实际 core 段 |
| `memfd_secret` 返回 `ENOSYS`/`EPERM` | 内核版本低、默认关闭或 seccomp 拦截 | 读 `secretmem.enable` 与内核 config，不要硬编码成功路径 |
| `mprotect(PROT_EXEC)` 在自解密后失败 | `PR_SET_MDWE` 禁止 W+X 转换 | 检查 `PR_GET_MDWE` 返回值与 `MDWE_REFUSE_EXEC_GAIN` |
| 题目给了内存镜像或 `WinPmem` 产物 | 考点转为残留取证，而非自毁实现 | 先用 Volatility3 找 `VAD` 与私有可执行页 |

## 核心知识点

### 一次执行的三种语义：删除、擦除、不可恢复

“自毁”常被混为一谈，实际是三条独立链路：

1. **删除命名**：文件不再有目录项，但 inode/页缓存/映像节仍在，直到最后一个引用消失。
2. **擦除内容**：把承载秘密的物理页清零或丢弃，使后续读取拿不到旧值。
3. **不可恢复**：还要考虑 core、swap、休眠文件、USN 日志、EDR 内存快照与崩溃转储。

CTF 里三者经常只完成第一步。判定题目到底考哪一层，比背 API 更重要：如果 checker 只检查目录项，`unlink` 就够；如果 checker 扫 core 或内存镜像，必须做到第二、三层。

### Windows：映射中的映像为什么删不掉

Windows 的可执行文件以 image section 形式映射。只要还有 section 引用，`NtSetInformationFile(FileDispositionInformation)` 与 `FILE_FLAG_DELETE_ON_CLOSE` 都可能失败，返回 `STATUS_CANNOT_DELETE`（用户态常见 `ERROR_SHARING_VIOLATION`、`ERROR_ACCESS_DENIED`）。

Process Ghosting 给出的顺序是：先以 delete-pending 打开文件 → 写入内容 → 创建 image section → 关闭文件句柄让目录项消失 → 用该 section 调 `NtCreateProcessEx` 建进程。关键点在于“删除发生在映射之前”，映射之后就只能等最后一个 section 引用释放。注意这不是“运行中删除”的通用解，且杀软回调在首个线程创建时才触发。

`MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` 是另一条路，但它要求管理员或 LocalSystem，本质是写 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`，重启后才删——在 CTF 时限内通常不可用，只能作为“重启后无残留”的说明。

`FILE_DISPOSITION_INFORMATION_EX` 的 POSIX 语义标志（Win10 1607+）允许在仍有句柄时 unlink，但对已映射为 image 的运行中 exe 常仍失败，需要按目标 build 实测，不能当成银弹。TxF 已被微软标记为弃用、不保证未来版本可用，依赖它的 Doppelgänging 不应再写作“当前可用”。

### Linux：MADV_DONTNEED、MADV_FREE 与 core 残留

`madvise(2)` 的三个建议值语义差别很大：

- `MADV_DONTNEED`（2.4+）：对匿名私有映射丢弃页内容，下次访问触发 zero-fill。适合“擦完还要继续用这块地址”的场景。
- `MADV_FREE`（4.5+）：只是给内核一个“可回收”提示，内存压力未到时可继续读到旧值，**不能当擦除**。
- `MADV_DONTDUMP`（3.4+）：把区间排除出 core，但不改变内容，也不影响 `/proc/<pid>/mem`。

core 的残留面由 `core_pattern`、`coredump_filter`、`RLIMIT_CORE` 共同决定。`coredump_filter` 是位图，默认通常包含匿名私有页；若题目会在崩溃后取 core，必须显式排除敏感区间，或者让进程在擦除后再退出。`systemd-coredump` 只是把 core 交给用户态收集器，不改变“是否转储”的判定。

`memfd_secret(2)`（Linux 5.14+）把页从内核直接映射中移除，`get_user_pages` 拿不到，也会抑制休眠镜像；但页面不可执行，只适合放密钥。早期内核需 `secretmem.enable=1`，6.5 起默认行为随发行版配置变化，必须探测而不是假定可用。

### 自毁时序：擦除点必须晚于最后一次使用

最常见的错误是“先擦后调”。正确顺序应当是：

1. 完成所有需要明文的操作（解密、校验、发送）。
2. 把明文长度截断为 0 或覆盖为随机值，再 `madvise`/`VirtualFree` 丢弃。
3. 关闭所有指向该文件的句柄与 section。
4. 删除目录项（Windows 用 delete-pending，Linux 用 `unlink`）。
5. 如果还要防 core，最后才允许进程崩溃或退出。

任何一步提前，都会留下可恢复副本：编译器可能把密钥复制到栈上、`std::string` 可能扩容留下旧缓冲、日志与异常路径可能把明文写进临时文件。擦除必须覆盖“所有副本”，而不只是最初那块 `mmap`。

### 时效性：当前版本窗口与失效分层

| 技术/接口 | 引入或生效窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- |
| `VirtualFree(MEM_DECOMMIT)` | Windows NT 起 | 可用，但只降为 `MEM_RESERVE` | 需 `MEM_RELEASE` 才真正释放地址空间 |
| `FILE_FLAG_DELETE_ON_CLOSE` 删运行中 exe | Windows 长期行为 | 对 image section 已封堵（`STATUS_CANNOT_DELETE`） | delete-pending + section（Process Ghosting） |
| `FILE_DISPOSITION_INFORMATION_EX` POSIX 语义 | Win10 1607+ | 条件可用，对已映射 image 常失败 | 需按 build 实测，不是通用解 |
| TxF / Doppelgänging | Vista–Win10 早期 | 已弃用，不保证未来版本 | 微软弃用说明；转 section/ghost 类路径 |
| `MADV_DONTNEED` | Linux 2.4+ | 可用，匿名私有页 zero-fill | 无 |
| `MADV_FREE` | Linux 4.5+ | 可用但**不是擦除** | 惰性回收，读侧仍可能见旧值 |
| `memfd_secret` | Linux 5.14+；早期默认关闭 | 条件可用，不可执行 | `secretmem.enable`、发行版 config |
| `MFD_EXEC` / `MFD_NOEXEC_SEAL` | Linux 6.3+ | 可用；`vm.memfd_noexec` 可强制 | 新代码应直接用 `MFD_NOEXEC_SEAL` |
| `PR_SET_MDWE` | Linux 6.3+；`NO_INHERIT` 6.6+ | 可用，直接封死 W→X | 自修改/自解密需改用双映射或预映射 |
| 用户态 CET shadow stack | Win11 22H2+ / Linux 6.6+ 硬件 | 与自毁无直接冲突，但影响自修改代码 | 见 threadless 文档的 `incsspq` 讨论 |

结论：2026 年还把 `MADV_FREE` 当擦除、或把 TxF 当删除主路径，都是过期写法。Windows 侧“运行中删 exe”只有 delete-pending 与重启删除两条稳定路线；Linux 侧真正可靠的是“丢弃页 + 排除 core + 关引用”。

### 残留取证：内存镜像、core 与页缓存

自毁题的反面是取证题。拿到内存镜像后，优先看：

- **Windows**：`VAD` 树里的私有可执行页、`PAGE_EXECUTE_READWRITE` 残留、进程退出后未回收的 `EPROCESS` 与 section 对象；Volatility3 的 `windows.malfind`、`windows.vadinfo`。
- **Linux**：`/proc/<pid>/maps` 的 `(deleted)` 文件、匿名可执行段、core 里的 `NT_FILE` 注记；`Volatility3` 的 `linux.malfind`、`linux.proc.maps`。
- **文件层**：NTFS 的 `$UsnJrnl`、`$MFT` 未初始化尾簇；ext4 的 journal 与已删 inode 的间接块。

这也解释了为什么“覆盖后再删”比“直接删”更稳：先覆盖内容，减少页缓存与未初始化簇里的明文；再删目录项，缩短暴露窗口。

## 攻击链与解题流程

### Step 1：判定题目考的是删除、擦除还是不可恢复

**目的**：确定验收面，避免在不需要的层上过度设计，或在需要的层上漏做。

**命令**：

```bash
# 先看二进制是否引用删除/擦除相关符号
rabin2 -i ./chall | grep -Ei 'unlink|remove|madvise|VirtualFree|DeleteFile|MoveFile'
strings -a ./chall | grep -Ei 'core|self|delete|wipe'
```

**失败分支**：符号被静态链接或去符号，`rabin2` 看不到导入。改用 `strace -f -e trace=unlink,unlinkat,madvise,memfd_create ./chall` 观察运行期行为，或直接读反编译的 syscall 号。

### Step 2：定位擦除点与最后一次使用之间的窗口

**目的**：确认擦除发生在所有明文使用之后，而不是编译器重排后的“看起来之后”。

**命令**：

```bash
# 在关键 syscall 上打时间戳，观察顺序
strace -tt -f -e trace=openat,read,write,mmap,madvise,unlink,unlinkat ./chall 2>&1 | tail -40
```

**失败分支**：程序走的是 `io_uring` 或直接 `syscall` 内联，`strace` 抓不全。改用 `perf trace -e syscalls:sys_enter_madvise` 或 gdb 在 `madvise` 上下断点。

### Step 3：最小复现删除/擦除语义

**目的**：在目标版本上确认 API 的真实行为，而不是依赖文档推断。

**命令**：

```c
/* 只验证 MEM_DECOMMIT 的语义：地址空间保留、内容不可再读 */
void *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
memset(p, 0x41, 0x1000);
VirtualFree(p, 0x1000, MEM_DECOMMIT);
MEMORY_BASIC_INFORMATION mbi;
VirtualQuery(p, &mbi, sizeof(mbi));
printf("state=%lx protect=%lx\n", mbi.State, mbi.Protect); /* 期望 MEM_RESERVE */
VirtualFree(p, 0, MEM_RELEASE);
```

**失败分支**：`VirtualQuery` 仍显示 `MEM_COMMIT`，说明释放的是另一块地址或调用被 hook。先在干净进程里跑同一段代码，排除 EDR 的 API 拦截。

### Step 4：处理删除失败分支

**目的**：把“删不掉”变成可枚举的原因，而不是反复重试。

**命令**：

```bash
# Linux：谁还持有这个 inode
lsof +L1 | grep chall
# Windows：查节对象与句柄（需 Sysinternals）
handle.exe -a chall.exe | findstr /i "File Section"
```

**失败分支**：`lsof` 无输出但删除仍失败，可能是挂载点只读、immutable 属性或 overlayfs 上层限制。用 `mount | grep` 与 `lsattr` 复核，不要在应用层兜底。

### Step 5：取证自检并交付

**目的**：确认交付物在“崩溃后”也不泄露明文，而不只是正常退出时干净。

**命令**：

```bash
ulimit -c unlimited
./chall || true
ls -l core* 2>/dev/null && strings -a core* | grep -i 'flag\|secret' || echo "no core or no plaintext"
```

**失败分支**：系统启用了 `systemd-coredump`，core 不在当前目录。用 `coredumpctl list` 找到条目，再 `coredumpctl dump <pid> -o core` 检查；若 `core_pattern` 是管道，需直接查收集器落盘位置。

## 常见变体与绕过

1. **Linux unlink 自身 ELF**：先 `unlink(argv[0])` 再继续运行，目录项消失但 inode 由打开的 fd 与映射维持。失效条件：需要重新 `execve` 自身时路径已不存在。验证 `ls -l /proc/<pid>/exe` 显示 `(deleted)`。
2. **memfd + `MFD_EXEC` 无文件执行**：内容不落盘，但 `/proc/<pid>/fd` 仍可见，且 6.3+ 应用 `MFD_NOEXEC_SEAL` 后不再可执行。适合“无文件”而非“无残留”。
3. **memfd_secret 存放密钥**：页面不可执行、不可 `get_user_pages`，能挡内存扫描与休眠镜像；但 6.5 前常默认关闭，且 seccomp 可能直接拒绝。
4. **Windows delete-pending + image section**：Process Ghosting 的核心顺序，删除先于映射；杀软在首线程创建时才有回调。失效条件：需要签名校验或 section 创建被拦截。
5. **`NtUnmapViewOfSection` 后删除**：先解除自身映像映射再删文件，能绕过“image section 占用”这一条；但进程随后不能再用自身资源，且部分 EDR 会拦截 unmap。
6. **`MOVEFILE_DELAY_UNTIL_REBOOT`**：写 `PendingFileRenameOperations`，重启后删除；需管理员。CTF 中通常只作为“重启无残留”的说明，不能当即时删除。
7. **`MADV_DONTDUMP` + 收紧 `coredump_filter`**：让 core 缺段，而不是阻止 core 产生；需同时处理 `/proc/<pid>/mem` 与崩溃转储收集器。
8. **`PR_SET_MDWE` 下的自修改**：6.3+ 禁止 W→X 后，传统“解密到同一页再执行”失败；改用“RX 映射 + 写入另一份 RW 副本 + `mmap` 双映射”或预映射可执行段。
9. **擦除栈上密钥**：用 `explicit_bzero`/`SecureZeroMemory`，避免被优化掉；但编译器仍可能在寄存器或异常展开路径留下副本，需配合 `-fno-builtin-memset` 与检查汇编。
10. **先覆盖再删除**：对文件先写随机数据并 `fsync`，再 unlink；能减少页缓存与未初始化簇残留，但无法清除 SSD 磨损均衡留下的旧块。

## 工具与脚本模板

1. **`strace -f -tt -e trace=unlink,unlinkat,madvise,memfd_create`**：确认自毁 syscall 的真实顺序与返回值。
2. **`lsof +L1`**：列出已删除但仍被打开的文件，判断“删了但没释放”。
3. **`handle.exe -a`**（Sysinternals）：查 Windows 文件/节句柄，定位删除失败原因。
4. **`dumpbin /headers /loadconfig`**：看 PE 是否带 CFG、是否为 image section 相关异常。
5. **`WinPmem`**：在 Windows 上抓内存镜像，供 Volatility3 分析。
6. **`Volatility3`**：`windows.malfind`、`windows.vadinfo`、`linux.malfind` 找残留可执行页。
7. **`vmmap` / `smem`**：看进程地址空间中匿名私有页与文件映射的分布。
8. **`gcore` / `gdb`**：在崩溃前主动 dump，验证 `MADV_DONTDUMP` 是否真的缺段。
9. **`coredumpctl`**：systemd 环境下定位并导出 core。
10. **`seccomp-tools`**：确认 `memfd_secret`、`madvise` 是否被 seccomp 过滤。
11. **`mincore(2)`**：判断某段是否仍在 page cache，辅助验证“丢弃”是否发生。
12. **`perf trace -e syscalls:sys_enter_madvise`**：在 `strace` 抓不到时观察内核入口。

下面脚本只做只读自检：在 Linux 上验证 `MADV_DONTNEED` 与 `MADV_FREE` 的差异并打印 core 配置；在 Windows 上验证 `MEM_DECOMMIT` 后状态降级。

```python
#!/usr/bin/env python3
# 自毁语义自检：不修改任何外部文件，只探测当前进程的内存与 core 配置
import ctypes
import os
import platform
import sys

PAGE = 4096
MADV_DONTNEED, MADV_FREE, MADV_DONTDUMP = 4, 8, 13

def check_linux():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.madvise.restype = ctypes.c_int
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                           ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(PAGE)
    ctypes.memset(buf, 0x41, PAGE)
    addr = ctypes.addressof(buf)
    # DONTNEED：丢弃后应零填充
    if libc.madvise(addr, PAGE, MADV_DONTNEED) != 0:
        print("madvise(DONTNEED) 失败:", ctypes.get_errno())
    print("DONTNEED 后首字节:", buf.raw[:1])
    # FREE：惰性回收，读侧可能仍是旧值，不能当擦除
    ctypes.memset(buf, 0x42, PAGE)
    libc.madvise(addr, PAGE, MADV_FREE)
    print("FREE 后首字节(可能仍为 b'B'):", buf.raw[:1])
    for path in ("/proc/self/coredump_filter", "/proc/sys/kernel/core_pattern"):
        try:
            print(path, "=", open(path).read().strip())
        except OSError as exc:
            print(path, "不可读:", exc)
    # PR_GET_MDWE：65/66 为内核 ABI 常量
    rc = libc.prctl(66, 0, 0, 0, 0)
    print("PR_GET_MDWE:", rc, "errno:", ctypes.get_errno() if rc < 0 else 0)
    print("systemd-detect-virt 可用时请另行交叉验证容器/虚拟机")

def check_windows():
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                 ctypes.c_ulong, ctypes.c_ulong]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
    k32.VirtualQuery.restype = ctypes.c_size_t
    addr = k32.VirtualAlloc(None, PAGE, 0x3000, 0x04)  # COMMIT|RESERVE, RW
    if not addr:
        print("VirtualAlloc 失败:", k32.GetLastError())
        return
    ctypes.memset(addr, 0x41, PAGE)
    k32.VirtualFree(addr, PAGE, 0x4000)  # MEM_DECOMMIT

    class MBI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", ctypes.c_ulong), ("PartitionId", ctypes.c_ushort),
                    ("RegionSize", ctypes.c_size_t), ("State", ctypes.c_ulong),
                    ("Protect", ctypes.c_ulong), ("Type", ctypes.c_ulong)]

    mbi = MBI()
    mbi.BaseAddress = addr
    k32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.VirtualQuery(addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
    print("DECOMMIT 后 State=0x%x(期望 0x2000 RESERVE) Protect=0x%x" % (mbi.State, mbi.Protect))
    k32.VirtualFree(addr, 0, 0x8000)  # MEM_RELEASE

if __name__ == "__main__":
    print("platform:", platform.platform())
    if sys.platform.startswith("linux"):
        check_linux()
    elif sys.platform == "win32":
        check_windows()
    else:
        print("当前平台未覆盖，仅打印信息")
```

运行方式：`python3 selfcheck.py`。脚本不会删除文件、不会改保护属性，失败时只打印 errno。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `VirtualFree(MEM_DECOMMIT)` 后仍读到旧数据 | 读到的是另一份映射或缓存副本，不是被 decommit 的页 | `VirtualQuery` 看 `State` 是否降为 `MEM_RESERVE`，并确认读的是同一地址 |
| `MADV_FREE` 后立刻读仍是旧值 | 惰性回收，未到内存压力点 | 同时测 `MADV_DONTNEED` 作对照；不要用 `MADV_FREE` 做擦除验收 |
| 删除运行中的 exe 失败 `STATUS_CANNOT_DELETE` | image section 仍被映射 | `handle.exe` 查 Section，或先 `NtUnmapViewOfSection` 再删 |
| `FILE_FLAG_DELETE_ON_CLOSE` 返回成功但文件还在 | 句柄被继承或仍有其他引用 | 用 `handle.exe` 查所有进程的句柄，确认没有子进程继承 |
| `memfd_secret` 返回 `ENOSYS`/`EPERM` | 内核 < 5.14、默认关闭或 seccomp 拦截 | 读 `uname -r`、`secretmem.enable`、`seccomp-tools dump` |
| 自解密后 `mprotect` 执行失败 `EACCES` | `PR_SET_MDWE` 禁止 W→X | `prctl(PR_GET_MDWE)` 看标志，改为双映射或预映射 RX |
| core 里仍有明文 | `coredump_filter` 未排除，或擦除晚于崩溃 | 对比 `/proc/<pid>/coredump_filter` 与实际 core 段，先擦再崩 |
| `unlink` 后 `/proc/<pid>/exe` 仍可读 | 符号链接指向已删 inode，fd 仍持有 | `ls -l /proc/<pid>/exe` 看 `(deleted)`，关闭 fd 后再验证 |
| `TxF` 路径在目标机直接失败 | 微软已弃用，版本不再保证 | 查目标 build 与文档状态，改用 delete-pending/section 路径 |

## 进阶方向

- 注入原语与自毁的组合：先看 [pwn-threadless-injection.md](pwn-threadless-injection.md)，理解“执行后恢复原函数”与“执行后擦除”的时序冲突。
- 线程池路径的清理面：见 [pwn-poolparty-injection.md](pwn-poolparty-injection.md)，线程池结构本身也会留下可归因残留。
- 环境指纹会影响自毁判定：见 [pwn-sandbox-fingerprint.md](pwn-sandbox-fingerprint.md)，沙箱可能加速或拦截删除调用。
- 内存取证：Volatility3 的 `malfind`/`vadinfo` 与 Linux `proc.maps`，重点看 `(deleted)` 与私有可执行页。
- 文件系统层：NTFS `$UsnJrnl`、ext4 journal 的残留窗口，决定“覆盖后删”是否足够。

## 参考来源

1. [Process Ghosting - a new executable image tampering attack](https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack)（访问于 2026-12-14）
2. [MoveFileExW - MOVEFILE_DELAY_UNTIL_REBOOT](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)（访问于 2026-12-14）
3. [SetFileInformationByHandle - FileDispositionInfo](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)（访问于 2026-12-14）
4. [FILE_DISPOSITION_INFORMATION_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex)（访问于 2026-12-14）
5. [madvise(2) - Linux manual page](https://man7.org/linux/man-pages/man2/madvise.2.html)（访问于 2026-12-14）
6. [core(5) - core dump 与 coredump_filter](https://man7.org/linux/man-pages/man5/core.5.html)（访问于 2026-12-14）
7. [memfd_secret(2) - Linux manual page](https://man7.org/linux/man-pages/man2/memfd_secret.2.html)（访问于 2026-12-14）
8. [MFD_NOEXEC_SEAL and vm.memfd_noexec](https://docs.kernel.org/userspace-api/mfd_noexec.html)（访问于 2026-12-14）
9. [prctl(2) - PR_SET_MDWE](https://man7.org/linux/man-pages/man2/prctl.2.html)（访问于 2026-12-14）
