---
title: "CTF Pwn - PKU/pkey_mprotect 执行权限"
categories: ["pwn"]
topics:
  - "pkey_alloc/pkey_mprotect/pkey_free 的契约与失败语义"
  - "PKRU 的位序、线程局部性与生命周期"
  - "x86 只约束数据访问、arm64 POE 约束取指"
  - "按线程可见性做内存隐藏与扫描器对抗"
  - "smaps ProtectionKey 与 SEGV_PKERR 的取证面"
signals:
  - "二进制里出现 rdpkru/wrpkru 或 pkey_mprotect 调用"
  - "同进程两个线程读同一页，一个正常一个 SIGSEGV"
  - "崩溃信号是 SIGSEGV，但 si_code 为 SEGV_PKERR"
  - "/proc/<pid>/smaps 里出现 ProtectionKey: 非 0"
  - "maps 只有 rw-p，内容却读不出来"
  - "pkey_alloc 成功而 pkey_mprotect 返回 EINVAL"
  - "qemu-user 下 pkey_alloc 直接 ENOSYS"
  - "同一份程序在 AMD 机器上 pkey_alloc 失败，Intel 上成功"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - PKU/pkey_mprotect 执行权限

> **适用版本**：x86_64 Linux 4.9+（pkey_* 三个 syscall，glibc 2.27+）；Intel Skylake-SP 与 Tiger Lake 起、AMD 视型号；arm64 需 FEAT_S1POE（POR_EL0，8 个 key）
> **最后更新**：2026-12-14
> **覆盖**：PKU 能做什么与不能做什么：PKRU 位序、pkey_mprotect 契约、按线程可见性、执行权限的真实边界与取证面
> **参考**：内核 protection-keys 文档、pkey_mprotect(2)/pkeys(7)、selftests pkey-x86.h
> **边界**：与 `pwn-executable-heap.md` 分工——那篇讲把堆变可执行的整体时序，本文只讲 protection key 这一层的权限切换与它留下的痕迹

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

先分清三种「看起来像 PKU」的现象：真的是 protection key、只是普通 mprotect、以及硬件根本不支持。三者的判据完全不同。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 反汇编里成对出现 `rdpkru` / `wrpkru` | 用户态自己管 PKRU，通常伴随 `mov eax, 0x55555554` 之类的位掩码 | 找掩码常量反推被保护的 key 号 |
| `pkey_alloc` 返回负数，`errno=ENOSYS` | 内核 < 4.9，或跑在 qemu-user/WSL1 这类不支持 PKU 的环境 | 换真机内核；判定为「平台不支持」而非「代码写错」 |
| `pkey_alloc` 返回 `-1`，`errno=EINVAL` | `flags` 非 0，或 `init_access_rights` 非法 | 检查 flags 是否误传了 `PKEY_DISABLE_*` 之外的值 |
| `pkey_mprotect` 返回 `EINVAL`，但 key 是 `pkey_alloc` 拿到的 | key 已被 `pkey_free`，或 páginas 不属于可 mprotect 的映射 | 重放调用序列，确认 allocate 与 protect 的先后 |
| 崩溃是 `SIGSEGV`，`si_code` 打印出 `SEGV_PKERR` | 命中 PKRU 的 AD/WD 位，与页表权限无关 | 读当前线程的 PKRU，而不是去查页表 |
| `maps` 显示 `rw-p`，读出来却是 `SIGSEGV` | 权限来自 PKRU 而非 PTE，maps 看不到 | 直接看 `smaps` 的 `ProtectionKey:` 行 |
| `smaps` 里 `ProtectionKey:` 为 0，但程序仍在切换 PKRU | 保护的是 key 0，或根本没把页打上目标 key | 核对 `pkey_mprotect` 的 pkey 参数是否被编译器优化掉 |
| 只有被 ptrace 的进程表现异常 | ptrace/`process_vm_readv` 的内存访问走调试路径，可绕过 PKRU | 换跨进程读，确认保护是否只在「同进程」生效 |
| 程序在 `execve` 之后保护失效 | `execve` 换 mm，PKRU 归零、pkey 分配清空 | 检查目标是否在 exec 前重新建立保护 |
| 新起的线程读保护页不崩 | 新线程 PKRU 初始为 0（全允许） | 对比主线程与子线程的 PKRU，确认是否漏配 |
| 程序运行后 `pkey_alloc` 每次都能成功但隔离无效 | `pkey_mprotect` 的 pkey 参数被写死为 0，页还在默认 key 上 | 用 `smaps` 对照 `ProtectionKey` 是否真的变成非 0 |
| pkey 相关 syscall 全部 `ENOSYS`，但 `/proc/cpuinfo` 里有 `pku` | 内核裁掉了 `CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS` | 查 `/boot/config-$(uname -r)`；只能换内核，代码层无法绕过 |
| `pkey_alloc` 用了非 0 的 `init_access_rights` 后立刻崩 | 初始化权限在分配当下就写进**当前线程**的 PKRU，不是等 `pkey_mprotect` | 改成 `pkey_alloc(0,0)`，之后用 `wrpkru` 显式收紧 |

## 核心知识点

### 三个 syscall 的契约与失败语义

`pkey_alloc(unsigned long flags, unsigned long init_access_rights)` 返回一个 key（0 到 15 之间的编号，x86 上共 16 个，其中 0 保留给默认页）；`flags` 目前必须为 0，否则 `EINVAL`。`init_access_rights` 可以带 `PKEY_DISABLE_ACCESS`（同时禁读写）或 `PKEY_DISABLE_WRITE`。`pkey_mprotect(addr, len, prot, pkey)` 把页挂到某个 key 上，`pkey` 必须是已分配的值；若硬件不支持 PKU，`pkey_mprotect` 仍可用，但 `pkey` 必须传 `-1`，此时行为等价于 `mprotect`。`pkey_free` 只回收编号，不会把已挂在该 key 上的页恢复默认——那些页之后的行为由实现决定，属于典型的悬空状态。

分配上限是 CTF 里最容易撞的墙：一个进程能同时持有的 key 数量有限（x86 16 个，减去保留位与内核自用），耗尽返回 `ENOSPC`。因此「每个 buffer 一个 key」的写法在第三、四个缓冲区时就会失败。

### PKRU 的位序、线程局部性与生命周期

PKRU 是 32 位寄存器，每 2 位描述一个 key：低位（bit `2i`）是 WD（Write Disable），高位（bit `2i+1`）是 AD（Access Disable）。AD 置位后读写都触发 fault；只置 WD 则只禁写。读寄存器用 `rdpkru`，写用 `wrpkru`（需要 CPUID 报 OSPKE，且只在 64 位模式可用）。

PKRU 是**线程局部**的：内核在上下文切换时通过 XSAVE 保存/恢复它，因此同一个进程里两个线程可以有不同的 PKRU——这是整套「按线程可见性」方案的物理基础。生命周期有三个坑：`fork` 出来的子进程继承调用线程的 PKRU；`pthread_create` 起的新线程 PKRU 被初始化为 0（全允许）；`execve` 换掉 mm 后 PKRU 归零且所有 pkey 分配失效。

### 执行权限的真实边界：x86 管数据、arm64 管取指

内核文档写得非常直白：x86_64 上「这些权限只对数据访问生效，对取指没有影响」。也就是说 PKU **不能授予执行权限**，PROT_EXEC 仍由页表的 NX 位决定；反过来，把 AD 置位也无法阻止 CPU 从这一页取指执行。CTF 里真正能用的形态因此是「内容对同进程的其它线程不可读，但执行线程照样能取指」——保护的是**机密性与写路径**，不是可执行性。

arm64 的 FEAT_S1POE 是另一个模型：`POR_EL0` 里的 overlay 权限包含读、写、**执行**三项，并且内核文档明确「与 x86_64 不同，protection key 的权限也作用于取指」。所以「细粒度执行权限」这个说法在 arm64 上才接近成立——但仍然只是「取消」某个 key 的执行权，而不是授予。

### 按线程可见性：扫描器对抗与隐藏 staging

把 payload 放进 pkey 页、只让执行线程把 AD 清零，同进程内的扫描线程读这一页会直接吃 `SEGV_PKERR`，而执行线程取指不受影响。这构成一个「maps 干净、内容不可读、执行正常」的中间态：`/proc/<pid>/maps` 只显示 `rw-p`（或 `r-xp`），没有任何 `rwx` 痕迹，常规的「找 RWX 段」启发式完全失效。

限制同样硬：`ptrace`、`process_vm_readv`、核心转储、以及任何跨进程的内存采集都不受 PKRU 约束，能直接把内容读走。因此 PKU 的规避价值只存在于「扫描器与目标同进程」的场景——比如目标自带的完整性检查线程、同进程的 YARA 扫描、或 CTF 里刻意写的「会读取你 buffer 的守护线程」。

### 取证面：smaps、SEGV_PKERR 与边界副作用

`/proc/<pid>/smaps` 对每个 VMA 打印 `ProtectionKey: N`（Linux 4.9+），这是 PKU 最直接、最难清洗的痕迹——它不随 PKRU 变化，只要页挂在 key 上就一直存在。第二条痕迹是 `SIGSEGV` 的 `si_code`：PKU 违规给的是 `SEGV_PKERR`，与普通页权限违规的 `SEGV_ACCERR` 可区分，检测方只要统计 si_code 分布就能发现「有人在用 PKU 玩可见性」。

第三条是**副作用**：每次 `pkey_mprotect` 都会切分 VMA，大量调用会抬高 `/proc/sys/vm/max_map_count` 压力，`smaps` 的条目数会异常膨胀；同时 `pkey_alloc` 是进程级资源，泄漏的 key 在 `pkey_free` 缺失时会一直占着编号，检测方可以数「同一进程反复 ENOSPC」。

### 与 W^X、JIT、clone3 的组合面

- **W^X 不受 PKU 影响**：页能不能取指由 PTE 的 NX 位决定，`pkey_mprotect` 无论 `prot` 传什么都改不了取指许可；要执行就得真的调一次 `mprotect(PROT_EXEC)`。这次调用不会清掉 VMA 上已有的 pkey（pkey 存在 VMA 的标志位里，`mprotect` 只改保护位），但它会重新切分 VMA，`smaps` 的条目数随之变化。
- **JIT 场景的省 syscall 用法**：写阶段用 WD 位挡住其它线程的写，读/执行阶段放开，省掉每次 emit 的 `mprotect` 往返；代价是自己管 PKRU 的保存恢复，而 key 编号是进程级稀缺资源。
- **和 clone3/CLONE_VM 组合**：`clone3` 出来的线程共享地址空间但各自持有 PKRU，正好把「读不到」和「能执行」分到两个线程上；`vfork` 的「挂起父进程、共享栈」语义会把这段时序彻底打乱，不要混用。
- **和 shadow stack 正交**：CET/GCS 管返回地址完整性，PKU 管数据可见性；两者叠加不是互相加强，而是各自留下独立的取证痕迹——`ss` 这个 VmFlag 与 `ProtectionKey` 会同时出现在同一进程的 `smaps` 里，反而更容易被串联识别。

### 时效性：当前版本窗口与失效分层

- **x86 PKU 本体**：4.9 引入（2016-12），`pkey_alloc/pkey_free/pkey_mprotect` 三个 syscall 至今未变。状态**可用**。
- **硬件窗口**：内核文档列的是 Intel 服务器 Skylake 及以后、Intel 客户端 Tiger Lake（11 代）及以后，AMD 写的是「未来的 AMD CPU」。意思是 2025–2026 的多数 AMD 桌面/服务器型号**没有** PKU；实测看 `CPUID.(EAX=7,ECX=0):ECX[3]`（PKU）与 `[4]`（OSPKE），或直接看 `/proc/cpuinfo` 的 `pku`/`ospke` 标志。
- **arm64 POE**：需要 FEAT_S1POE，`POR_EL0` 管 8 个 key，且**作用于取指**。状态**条件可用**：硬件与内核都要支持，`pkey_mprotect` 的 `pkey` 语义与 x86 一致，但 key 数量与位宽不同（3 位索引）。
- **无 PKU 硬件的退化路径**：`pkey_mprotect(..., pkey=-1)` 等价 `mprotect`，这是唯一被文档化的兼容写法。状态**可用但无保护效果**，用它探测「目标机到底有没有 PKU」是标准手法。
- **qemu-user / WSL1**：不实现 PKU，`pkey_alloc` 返回 `ENOSYS`。状态**不可用**，别把本地模拟结果当结论。
- **CET shadow stack 与 PKU**：两者正交，互不替代。6.6 起 x86 内核给新线程默认分配 shadow stack，但 PKU 的可见性方案在 shadow stack 下照旧成立。
- **已被取代/已封堵的写法**：把 PKU 当作「可执行权限的开关」在 x86 上从来就不成立（取指不受约束）；指望用 PKU 挡住 `ptrace`/`process_vm_readv` 也不成立，这两条属于「设计上就没有覆盖」，不是被某个版本修掉。

## 攻击链与解题流程

### Step 1：探测硬件与内核窗口

**目的**：先确定「这台机器到底有没有 PKU」，否则后面所有失败都无法归因。

**命令**：

```bash
grep -o -m1 -E 'pku|ospke' /proc/cpuinfo | sort -u
python3 pku_probe.py     # 见工具章节：只做 allocate/mprotect，不切 PKRU
```

**失败分支**：`/proc/cpuinfo` 没有 `pku` 标志但 `pkey_alloc` 仍成功，说明是内核在软件层模拟（旧内核的兼容行为），此时 `pkey_mprotect` 不产生真实隔离；`ENOSYS` 则直接判定平台不支持，改用 `mprotect` 路线。

### Step 2：分配 key 并把目标页打标

**目的**：用最小代价拿到一个可用的 key，并确认页真的挂上去了。

**命令**：

```c
int key = pkey_alloc(0, 0);                 /* 先拿全权限，稍后再按线程收紧 */
void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
if (pkey_mprotect(p, 4096, PROT_READ | PROT_WRITE, key) != 0)
    perror("pkey_mprotect");
```

**失败分支**：`ENOSPC` 说明 key 泄漏或已耗尽，先 `pkey_free` 回收；`EINVAL` 且 key 看起来合法，多半是页不在同一 VMA 或 key 已被释放；`pkey_mprotect` 成功但 `smaps` 里 `ProtectionKey` 仍为 0，检查是否被后续 `mprotect` 覆盖。

### Step 3：建立 PKRU 读写原语

**目的**：能读、能改当前线程的 PKRU，并在改动前后保存/恢复，避免把自己锁死。

**命令**：

```c
static inline unsigned int rdpkru(void)
{ unsigned int eax, edx; __asm__ volatile("rdpkru" : "=a"(eax), "=d"(edx) : "c"(0)); return eax; }

static inline void wrpkru(unsigned int v)
{ __asm__ volatile("wrpkru" :: "a"(v), "d"(0), "c"(0) : "memory"); }
```

**失败分支**：`SIGILL` 说明 CPU 没报 OSPKE 或不在 64 位模式；写入后立刻 `SIGSEGV`，说明给自己所在的栈/代码页置了 AD，必须先恢复再继续；被优化掉则加 `volatile` 与 `"memory"` 屏障。

### Step 4：安排线程间的可见性差异

**目的**：让执行线程能取指、扫描线程读不到，形成「内容不可读但可执行」的窗口。

**命令**：

```c
/* 位序：bit 2i = WD，bit 2i+1 = AD */
unsigned int mask = 0;
mask |= (1u << (2 * key));        /* WD */
mask |= (1u << (2 * key + 1));    /* AD：读写都禁 */
wrpkru(rdpkru() | mask);          /* 只在扫描线程里置位 */
```

**失败分支**：扫描线程仍能读，检查是否在 `pthread_create` 之后才配置（新线程 PKRU 为 0，必须在子线程入口自己置位）；执行线程也崩，说明它和扫描线程共用 PKRU（同线程内无法既禁读又取指，必须真的分线程）；跨进程读到了，说明对方走的是 `process_vm_readv`，PKU 管不到。

### Step 5：验证取证痕迹并对照反制

**目的**：确认自己的方案在 `smaps`、`si_code`、VMA 数量三处各留下什么，避免误判「无痕」。

**命令**：

```bash
grep -n 'ProtectionKey' /proc/$PID/smaps | sort | uniq -c
cat /proc/$PID/status | grep -E 'VmFlags|Seccomp'
```

**失败分支**：`ProtectionKey` 全是 0，说明页没挂 key（只改了 PKRU 没用）；VMA 数量暴涨，说明 `pkey_mprotect` 调得太碎，需要合并区间；`si_code` 不是 `SEGV_PKERR` 而是 `SEGV_ACCERR`，说明真正拦住访问的是页表权限而不是 PKRU。

## 常见变体与绕过

1. **隐藏 staging（AD=1）**：同进程扫描线程读不到明文，执行线程取指正常。失效条件：扫描器跨进程读取，或自身就在被保护线程里。
2. **只禁写（WD=1）**：把目标页做成「可读不可写」，用于探测写路径或保护日志完整性。失效条件：攻击者改用 `mprotect` 重设权限即可解除。
3. **用 PKU 替代高频 mprotect**：JIT 场景下免去每次 emit 的 syscall。失效条件：仍要一次 `pkey_mprotect` 建立映射，且 key 数量有限。
4. **arm64 POE 的取指禁止**：`POR_EL0` 可以把某个 key 的执行权也关掉，得到线程级「不可执行」。失效条件：需要 FEAT_S1POE，且仍是取消而非授予。
5. **`pkey_mprotect` 与 `mprotect` 混用**：x86 上 `mprotect(PROT_EXEC)` 可能在 pkey 为 0 时隐式分配 key。失效条件：隐式分配会让「key 全是自己分配的」这一假设失效，`smaps` 里出现意料外的 `ProtectionKey`。
6. **`pkey=-1` 退化路径**：在无 PKU 的机器上冒充成功。失效条件：完全没有隔离效果，只是让程序不崩。
7. **fork/exec 生命周期差异**：`fork` 继承 PKRU，`execve` 归零。失效条件：目标在任何 exec 之后重建保护之前都是裸的。
8. **信号处理器里先解锁再读**：`SIGSEGV` handler 中先 `wrpkru` 清 AD，再读 `si_addr` 附近的内容。失效条件：handler 本身可能因为栈/代码页被同一 key 覆盖而再次 fault。
9. **与 `clone3`/`CLONE_VM` 组合**：给共享地址空间的子进程配独立 PKRU，做「同页不同视图」。失效条件：`CLONE_VM` 共享 mm 但不共享 PKRU，语义正确但极易漏配。
10. **反制视角**：`smaps` 的 `ProtectionKey`、`si_code` 统计、VMA 计数三者联合，可以在不使用任何内核模块的情况下识别 PKU 规避。

## 工具与脚本模板

1. `grep -o -E 'pku|ospke' /proc/cpuinfo | sort -u`：最快的硬件探测。
2. `grep ProtectionKey /proc/<pid>/smaps`：PKU 最稳的取证点。
3. `perf trace -e pkey_alloc,pkey_mprotect,pkey_free -a`：系统级调用序列。
4. `bpftrace -e 'tracepoint:syscalls:sys_enter_pkey_mprotect { printf("%d %d\n", pid, args->pkey); }'`：按 pid 归因。
5. `strace -f -e trace=pkey_alloc,pkey_mprotect,pkey_free,mmap,mprotect ./target`：单进程全序列。
6. `objdump -d ./target | grep -nE 'rdpkru|wrpkru'`：找 PKRU 原语的位置。
7. `man 7 pkeys`：位序与错误码的权威速查。
8. `qemu-x86_64 -strace ./target`：确认模拟环境下 `ENOSYS` 的具体位置。
9. `tools/testing/selftests/mm/pkey-x86.h`：内核自带的最小 `pkey_set/pkey_get` 实现，抄它比抄博客稳。
10. `cat /proc/sys/vm/max_map_count`：`pkey_mprotect` 切碎 VMA 时的上限。
11. `gdb -p <pid>` 下 `info proc mappings` 对照 `smaps`：确认 VMA 是否被切碎。
12. `python3 -m ctypes` 直接调 syscall：不依赖 libc 是否导出 `pkey_*`。

下面这段 Python 只做「能不能用」的只读探测：申请 key、给一页打标、回读 `smaps`，全程不切换 PKRU，因此不会把探测进程自己打死。

```python
#!/usr/bin/env python3
# pku_probe.py：只读探测 PKU 可用性，不修改 PKRU，因此不会触发 SIGSEGV
import ctypes, errno, mmap, os, re, sys

libc = ctypes.CDLL(None, use_errno=True)
PROT_READ, PROT_WRITE = 1, 2
MAP_PRIVATE, MAP_ANONYMOUS = 0x02, 0x20
PKEY_DISABLE_ACCESS = 0x1
PAGE = mmap.PAGESIZE

def err() -> str:
    e = ctypes.get_errno()
    return errno.errorcode.get(e, str(e))

# 1) 申请一个 key
ctypes.set_errno(0)
key = libc.pkey_alloc(ctypes.c_ulong(0), ctypes.c_ulong(0))
if key < 0:
    print("pkey_alloc 失败:", err(), "（ENOSYS=平台不支持，ENOSPC=key 耗尽）")
    sys.exit(1)
print("pkey_alloc ->", key)

# 2) 映射一页并挂到该 key 上
addr = libc.mmap(None, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
if addr in (None, -1, 0xffffffffffffffff):
    print("mmap 失败:", err()); sys.exit(1)
if libc.pkey_mprotect(addr, PAGE, PROT_READ | PROT_WRITE, key) != 0:
    print("pkey_mprotect 失败:", err(), "（硬件无 PKU 时应传 -1）")
else:
    print("pkey_mprotect OK, addr=0x%x" % addr)

# 3) 回读 smaps，确认 ProtectionKey 真的写进去了
pat = re.compile(r"^([0-9a-f]+)-([0-9a-f]+).*?(?=^ProtectionKey)", re.S | re.M)
with open("/proc/self/smaps") as f:
    blocks = f.read().split("\n")
lo = hi = None
for i, line in enumerate(blocks):
    m = re.match(r"^([0-9a-f]+)-([0-9a-f]+) ", line)
    if m and int(m.group(1), 16) <= addr < int(m.group(2), 16):
        lo = i
        break
found = None
if lo is not None:
    for line in blocks[lo:lo + 40]:
        if line.startswith("ProtectionKey:"):
            found = line.strip()
            break
print("smaps:", found or "未找到 ProtectionKey（内核 < 4.9 或非 PKU 平台）")

# 4) 清理
libc.pkey_free(key)
print("已 pkey_free；注意：页上的 key 不会自动恢复为 0")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `pkey_mprotect` 返回 `EINVAL`，key 明明分配过 | key 已被 `pkey_free`，或传入的是从没分配过的编号 | 打印 `pkey_alloc` 的返回值并在每次保护前检查 |
| 以为 PKU 能让页「不可执行」 | x86 的 PKRU 只作用于数据访问，取指由 NX 决定 | 在 AD=1 的页上取指执行，观察是否照常运行 |
| 自己写的扫描线程读到 `SIGSEGV`，但主线程读同一页正常 | PKRU 是线程局部的，两个线程的掩码不同 | 两个线程各打印 `rdpkru()` 的值对比 |
| 新 `pthread_create` 的线程保护失效 | 新线程 PKRU 初始为 0（全允许），不会继承父线程 | 在子线程入口第一行打印 `rdpkru()` |
| `execve` 之后所有保护消失 | 换 mm 后 PKRU 归零、pkey 分配清空 | 在 exec 前后各看一次 `smaps` 的 `ProtectionKey` |
| `pkey_alloc` 反复失败，`errno=ENOSPC` | key 编号泄漏（只 alloc 不 free）或一次申请太多 | 数 `pkey_alloc`/`pkey_free` 次数；用同一 key 覆盖多页 |
| `smaps` 条目暴涨、`mprotect` 变慢 | 每次 `pkey_mprotect` 都切分 VMA | 对比调用前后 `/proc/<pid>/maps` 行数；合并相邻区间 |
| 本地 qemu 里一切正常，真机反而崩 | 模拟器不实现 PKU，`pkey_alloc` 行为不同 | 看 `-strace` 里的 `ENOSYS`；真机复测 `si_code` |

## 进阶方向

- 把堆/页变可执行的整体时序：转 `pwn-executable-heap.md`，本文只覆盖 key 这一层。
- JIT 区域的复用与 W^X 切换：转 `pwn-jit-region-reuse.md`，PKU 只是其中一种降 syscall 的手段。
- 控制流缓解的对照：转 `pwn-cet-shadow-stack.md`，理解为什么 PKU 与 shadow stack 正交。
- 线程创建与 PKRU 初始值：转 `pwn-clone3-vfork.md`，`CLONE_VM` 下 PKRU 的分配策略是两者的交集。
- 跨架构同族原语：`pwn-arm64-svc-pac.md` 里 FEAT_S1POE 的 `POR_EL0` 与本文的 PKRU 对称但语义更强（含取指）。
- 绕过 PKU 的采集路径：转 `pwn-ptrace-injection.md`，`ptrace`/`process_vm_readv` 是 PKU 设计外的读取通道。

## 参考来源

1. [Memory Protection Keys — Linux 内核文档](https://docs.kernel.org/core-api/protection-keys.html)（访问于 2026-12-14）
2. [pkey_mprotect(2) / mprotect(2) man page](https://man7.org/linux/man-pages/man2/pkey_mprotect.2.html)（访问于 2026-12-14）
3. [pkey_alloc(2) man page](https://man7.org/linux/man-pages/man2/pkey_alloc.2.html)（访问于 2026-12-14）
4. [pkeys(7) man page](https://man7.org/linux/man-pages/man7/pkeys.7.html)（访问于 2026-12-14）
5. [内核 selftests：pkey-x86.h（最小 pkey_set/pkey_get 实现）](https://github.com/torvalds/linux/blob/master/tools/testing/selftests/mm/pkey-x86.h)（访问于 2026-12-14）
6. [syscall(2)：各架构 syscall 约定对照](https://man7.org/linux/man-pages/man2/syscall.2.html)（访问于 2026-12-14）
7. [Arm64 GCS 文档（同属 Arm 侧控制流保护，对照 POE 的取指语义）](https://kernel.org/doc/html/v6.13/arch/arm64/gcs.html)（访问于 2026-12-14）
