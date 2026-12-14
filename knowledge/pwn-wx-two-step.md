---
title: "CTF Pwn - RW→RX 与 mprotect/mremap"
categories: ["pwn"]
topics:
  - "两步权限翻转：mmap RW 到 mprotect RX"
  - "mremap/双映射替代单次 mprotect 的路径"
  - "MDWE 与 vm.memfd_noexec 的策略边界"
  - "PKU/pkey_mprotect 的细粒度执行位"
  - "PROT_EXEC 事件的检测面与误报"
signals:
  - "载荷落点权限为 rw-p，跳过去直接 SIGSEGV"
  - "mprotect(PROT_EXEC) 返回 EACCES 或 EPERM"
  - "prctl(PR_GET_MDWE) 显示 REFUSE_EXEC_GAIN 已启用"
  - "mmap(PROT_WRITE|PROT_EXEC) 被 seccomp 直接杀掉"
  - "maps 里出现 rwxp 段，检测侧最显眼"
  - "目标只给 mremap，不给 mprotect"
  - "pkey_alloc 可用，PKRU 可在用户态翻转"
  - "SELinux execmem 拒绝匿名可执行映射"
load_when: "目标出现可写不可执行的载荷落点、mprotect/mremap 受限、MDWE 或 PKU 相关输出，需要在不产生 RWX 段的前提下拿到执行权限时加载本文"
---

# CTF Pwn - RW→RX 与 mprotect/mremap

> **适用版本**：Linux 4.9+（`pkey_alloc`/`pkey_mprotect`）、6.3+（`PR_SET_MDWE`、`MFD_NOEXEC_SEAL`/`vm.memfd_noexec`）、6.6+（`PR_MDWE_NO_INHERIT`）；x86_64/aarch64 均适用，指令缓存维护差异单列
> **最后更新**：2026-12-14
> **覆盖**：从「载荷只可写」到「拿到可执行」的四条路径（mprotect、双映射、mremap 搬家、PKU），以及每条路径的策略边界与检测面
> **参考**：man-pages mprotect(2)/mremap(2)/pkey_mprotect(2)、内核 mfd_noexec 文档、Linux `mm/mprotect.c`
> **边界**：只处理「权限翻转」这一步；匿名文件创建与 exec 见 `pwn-memfd-fexecve.md`，堆上可执行段见 `pwn-executable-heap.md`，JIT 段复用见 `pwn-jit-region-reuse.md`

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

先回答「页现在是什么权限」「策略允许改成什么」「改完谁来执行」三件事，再选路径。

| 观察到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `/proc/self/maps` 里载荷段是 `rw-p` | 只差一次 exec 位，最经典的两步法场景 | `mprotect` 该段为 `r-xp`，注意页对齐 |
| `mprotect` 返回 `EACCES` | MDWE 生效，或目标页来自 `noexec` 挂载/无 X 位 inode | `prctl(PR_GET_MDWE)` 与 `VMA` 归属一起查 |
| `mmap(PROT_WRITE\|PROT_EXEC)` 直接触发 filter | 白名单把 W+X 组合当特征杀了 | 拆成两次调用；或先 RW 后 `mprotect` |
| `seccomp-tools dump` 里没有 `mprotect` | 翻转这条路被封，但 `mmap` 可能还在 | 改「双映射」：一次 RW 写、一次 RX 执行 |
| 只放行 `mremap` 而封 `mprotect` | 出题人知道 `mremap` 不改权限，在误导 | 用 `mremap` 搬家后就地 `mprotect`，或改双映射 |
| `pkey_alloc` 成功返回非 0 key | PKU 可用，运行期可零 syscall 切换权限 | 用 `pkey_mprotect` 把页挂到 key 上，再 `WRPKRU` |
| `maps` 里已有 `rwxp` 段 | 程序本来就有 W+X，无需翻转 | 直接把载荷写进去；但要意识到检测侧最敏感 |
| 目标进程 `Seccomp: 2` 且 `NoNewPrivs: 1` | 过滤器不可撤销，只能在其允许的 syscall 里做文章 | 先枚举白名单，再决定走哪条链 |
| `dmesg` 出现 `segfault at ... error 15` | 取指缺页（error code 含 I/D 位），说明页不可执行 | 对照 maps 确认是 NX 而非地址错 |

## 核心知识点

### 从「可写」到「可执行」的四条路径

1. **mprotect**：最直接，把已写好的段整页改成 `PROT_READ|PROT_EXEC`。要求地址页对齐、区间内无空洞，且在 MDWE/SELinux 策略下可能被拒。
2. **双映射（dual mapping）**：同一个 memfd 建两个 VMA——一个 `PROT_WRITE` 写内容，一个 `PROT_EXEC` 执行。每个 VMA 都只有单一权限，从设计上就不存在 W+X 段。
3. **mremap 搬家**：把已翻转（或已可执行）的映射搬到固定地址，便于和 gadget/返回地址配合。**它不改变保护位**，这是最常见的误解。
4. **PKU**：用 `pkey_mprotect` 把页挂到某个 protection key，运行期靠 `WRPKRU` 切换 key 的写/执行许可。翻转成本从 syscall 降为一条指令。

四条路径不是互斥的：CTF 里常见「双映射拿执行 + mremap 摆位置 + PKU 做二次开关」的组合。

### mprotect 的页粒度、COW 与失败语义

`mprotect(addr, len, prot)` 的 `addr` 必须页对齐，`len` 会向上取整到页；区间内只要有一页没映射就返回 `ENOMEM`，`prot` 含非法组合返回 `EINVAL`，被策略拒绝返回 `EACCES`/`EPERM`。

对 `MAP_PRIVATE` 的文件映射，改权限会触发 COW 语义：私有可写页在首次写入时复制，之后 `mprotect(PROT_EXEC)` 执行的是**本进程的副本**，不再与文件内容一致——这既是「改了还能跑」的原因，也是取证时「磁盘文件与内存代码不一致」的来源。对 `MAP_SHARED` 的 memfd 映射，执行权限取决于 inode 的 X 位，与映射本身的 `prot` 无关。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入 | 当前状态（2026-12） | 失效或被谁取代 |
| --- | --- | --- | --- |
| `mprotect` 改 anon 页为可执行 | 一直存在 | 可用（默认策略下） | 在 MDWE/SELinux `execmem`/PaX MPROTECT 下被拒 |
| `pkey_alloc`/`pkey_mprotect` | 4.9 | 可用，需 CPU 支持 PKU（Skylake 起） | 资料常误记为 5.2，以 man-pages 的 4.9 为准 |
| `PR_SET_MDWE`（`REFUSE_EXEC_GAIN`） | 6.3 | 可用；systemd 单元与浏览器沙箱常用 | 无取代；把「先写后执行」的经典两步法变成 `EACCES` |
| `PR_MDWE_NO_INHERIT` | 6.6 | 可用 | 让子进程可脱离父的 MDWE，跨进程链要重新判断 |
| `MFD_NOEXEC_SEAL` / `vm.memfd_noexec` | 6.3 | 可用，pidns 分档 | 封的是 inode 的 X 位，与 VMA 级 MDWE 互补 |
| `mremap(MREMAP_DONTUNMAP)` | 5.7 | 可用 | 只复制视图，不产生新的权限语义 |
| `mseal` 类 VMA 冻结 | 6.10 窗口起进入主线讨论 | 逐步落地，发行版差异大 | 冻结后 `mprotect` 直接失败，属「不可逆」类策略 |

判断窗口时要抓住粒度差异：**MDWE 管的是「单个 VMA 不能同时 W 和 X」，而 `vm.memfd_noexec` 管的是「inode 有没有 X 位」**。所以「双映射能绕 MDWE，但绕不过 `MFD_NOEXEC_SEAL`」——前者是两个各自单权限的 VMA，后者是文件本身不可执行。这也是 6.3 同时引入两套机制的原因：只做其中一个都会留下明显缺口。

另一个容易忽略的时间点：`PR_SET_MDWE` 一旦设置就**不可撤销**（只能通过 `PR_MDWE_NO_INHERIT` 影响子进程），因此 CTF 里一旦发现目标进程带 MDWE，不要尝试「先关掉再翻转」，只能改走既有可执行映射或 ROP 到 `mprotect` 之外的原语。

### 双映射与 mremap：零 mprotect 事件的做法

双映射的标准形态是「一个 fd、两次 mmap」：

```c
int fd = memfd_create("sc", MFD_CLOEXEC);          /* 需要 inode 带 X 位 */
ftruncate(fd, 0x1000);
void *w = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
memcpy(w, sc, n);                                   /* 只经可写视图写入 */
void *x = mmap(NULL, 0x1000, PROT_READ|PROT_EXEC,  MAP_SHARED, fd, 0);
((void (*)(void))x)();                              /* 从可执行视图进入 */
```

整个过程没有 `mprotect`，`maps` 里只有 `rw-s` 与 `r-xs` 两个段，没有 `rwx`。代价是需要 `memfd_create` 与 inode 的 X 位；若目标开了 `vm.memfd_noexec=2` 或用了 `MFD_NOEXEC_SEAL`，这条链直接从源头断掉。

`mremap` 的正确用法是「搬家」而非「改权限」：`mremap(old, oldsz, newsz, MREMAP_MAYMOVE|MREMAP_FIXED, target)` 可以把映射挪到指定地址，`MREMAP_DONTUNMAP`（5.7+）还能保留旧视图做双份。它保留原 `prot`，所以顺序应当是「先 mprotect 成 RX，再 mremap 到目标地址」，而不是指望 `mremap` 顺便把 RW 变成 RX。

### PKU/pkey_mprotect：把 W^X 变成寄存器操作

PKU 给每个页分配 4 位的 protection key，`PKRU` 寄存器按 key 控制「禁止写」「禁止取指」。流程是：

1. `pkey_alloc(0, 0)` 取一个 key；
2. `pkey_mprotect(addr, len, PROT_READ|PROT_WRITE, key)` 把页挂到 key 上（此时 VMA 权限仍是单权限）；
3. 写代码；
4. 用 `WRPKRU` 把该 key 的「禁止取指」位清零、「禁止写」位置一，然后跳转。

关键点是 `pkey_mprotect` 仍然是一次 syscall、仍会出现在审计里，真正「零事件」的是之后的 `WRPKRU`——它只是寄存器写。也是因此，PKU 常被用来在多线程里做「同一页、不同线程不同权限」，而线程切换不会产生任何 VMA 变更事件。

### 检测面：maps、缺页、审计与 eBPF

- **maps 快照**：`rwxp` 是最强信号，`r-xp` 且路径为匿名或 `/memfd:` 次之；采集成本极低，是主机 agent 的默认动作。
- **mprotect 事件**：`perf trace -e syscalls:sys_enter_mprotect` 或 eBPF 挂 `security_file_mprotect`，可以拿到「谁把哪段改成了可执行」。
- **缺页/取指异常**：`segfault at ... error 15` 里的 I/D 位说明是取指失败，可用于区分「地址错」与「权限错」。
- **时间相关性**：写入后极短时间内出现 exec 位变更，是「自解码 + 翻转」的典型节奏；反之，长时间 `rw-p` 段突然变 `r-xp` 更像正常 JIT。
- **反例（降误报）**：JIT 运行时（V8/CLR/JSC）本来就会周期性 `mprotect` 自己的 code space，单看 `mprotect` 事件误报极高，必须叠加「段归属模块」与「调用者栈」。

## 攻击链与解题流程

### Step 1：读出当前权限与策略

**目的**：确定载荷段现状（rw/rx/rwx）、MDWE 是否开启、seccomp 是否放行翻转类 syscall。

**命令**：
```bash
grep -E 'rw-p|rwxp|r-xp' /proc/self/maps | head -n 20
python3 - <<'PY'
import ctypes; l=ctypes.CDLL(None, use_errno=True)
print("PR_GET_MDWE ->", l.prctl(66,0,0,0,0), "errno", ctypes.get_errno())
PY
seccomp-tools dump ./chall 2>/dev/null | grep -E 'mprotect|mmap|mremap|pkey'
```

**失败分支**：`prctl` 返回 `-1/EINVAL` 说明内核 <6.3，没有 MDWE，不必考虑该策略；`seccomp-tools` 不可用时用 `strace -f -e trace=mprotect,mmap,mremap` 观察真实调用；maps 里找不到载荷段说明地址是动态算出来的，改在断点处 `info proc mappings`。

### Step 2：按策略选路径

**目的**：在四条路径里选一条当前策略允许、且痕迹最小的。

**命令**：
```bash
grep -m1 -o 'pku' /proc/cpuinfo || echo "no-pku"      # PKU 硬件前提
cat /sys/fs/selinux/enforce 2>/dev/null || echo "no-selinux"
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

**失败分支**：无 `pku` 则排除 PKU；SELinux 为 `Enforcing` 且进程域无 `execmem`，匿名可执行映射会被拒，改走「memfd 双映射 + 文件型 X 位」；`Seccomp: 2` 且白名单无 `mprotect`，直接跳到双映射或 ROP。

### Step 3：对齐与定长

**目的**：避免 `EINVAL`（未对齐）与 `ENOMEM`（区间有洞），并确保最后一条指令落在同一页内。

**命令**：
```c
size_t pg = 0x1000, len = (n + pg - 1) & ~(pg - 1);
void *p = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
memcpy(p, sc, n);
mprotect(p, len, PROT_READ|PROT_EXEC);   /* p 本身页对齐，len 已取整 */
```

**失败分支**：`EINVAL` 多为 `p` 未对齐（常见于 `p = base + offset`）；`ENOMEM` 说明 `len` 跨到了未映射区，先用 `maps` 算出可用区间；把 `n` 写成 `strlen(sc)` 会截断含 `\x00` 的载荷。

### Step 4：翻转并进入

**目的**：把权限改到位，处理指令缓存，然后以正确入口跳转。

**命令**：
```c
__builtin___clear_cache((char *)p, (char *)p + len);  /* aarch64 必需；x86 编译为空 */
((void (*)(void))p)();
```

**失败分支**：aarch64 上不清 icache 会执行到旧指令（表现为随机崩溃或旧代码），务必在 `mprotect` 之后调用；跳转即 `SIGILL` 说明入口偏移错（PIE 下要加基址）；`SIGSEGV` 且 `error 15` 说明翻转没生效，回 Step 1 复查。

### Step 5：验证与收尾

**目的**：确认没有留下 `rwx` 段，且翻转结果可复现，便于写 wp 与复盘。

**命令**：
```bash
pid=$$; grep -E 'rwx' /proc/$pid/maps || echo "no-rwx"
cat /proc/$pid/status | grep -E 'Seccomp|NoNewPrivs'
```

**失败分支**：仍见 `rwx` 说明用了 `PROT_WRITE|PROT_EXEC` 一次成型，改成两步；若目标进程已退出，用 `coredumpctl`/`gcore` 抓取当时的 maps 快照；复现失败时把 `mprotect` 返回值与 `errno` 一并打印。

## 常见变体与绕过

1. **经典两步**：`mmap RW` → 写入 → `mprotect RX` → 跳转。适用面最广，MDWE 下失效。
2. **ROP/SROP 调 mprotect**：栈可控但无任意写时，用 ROP 链调用 `mprotect(page, 0x1000, 7)` 再 `jmp rsp`；受 CET/shadow stack 约束，见 `pwn-stack-execution-pivot.md`。
3. **memfd 双映射**：一个 fd 两个视图，零 `mprotect` 事件；被 `MFD_NOEXEC_SEAL`/`vm.memfd_noexec=2` 封死。
4. **mremap 搬家**：先翻转再 `MREMAP_FIXED` 到固定地址，适合需要绝对地址的 shellcode；`mremap` 本身不改权限。
5. **`MREMAP_DONTUNMAP` 双视图**：5.7+，保留旧映射的同时在新地址拿一份，等价于「匿名版双映射」，但没有 inode X 位的约束。
6. **PKU 切换**：`pkey_mprotect` 一次到位，运行期 `WRPKRU` 翻转；需要 CPU 支持与内核 4.9+，容器里可能因 `pkey` 被过滤而不可用。
7. **借用 JIT/解释器可执行页**：把 payload 写进 V8/CLR 的 code space，跳进去执行；检测侧靠「段归属模块」识别，见 `pwn-jit-region-reuse.md`。
8. **`MAP_FIXED` 覆盖旧段**：直接覆盖一个已存在的 RX 段再翻转，省一次分配；风险是破坏了原段，进程后续逻辑可能崩。
9. **MDWE 下的退化路线**：不能 gain exec 时改用「先建 RX 映射、内容由外部进程写入」（共享 memfd），把写与执行拆到两个进程。
10. **aarch64 差异**：`mprotect` 后必须 `__clear_cache`（`DC CVAU` + `IC IVAU`），否则取指可能命中旧行；x86 无需显式维护。

## 工具与脚本模板

- `grep -E 'rwx|rw-p' /proc/<pid>/maps`：最快确认是否存在 W+X 与载荷落点。
- `pmap -x <pid>`：按段汇总 RSS/权限，适合大进程。
- `seccomp-tools dump ./chall`：确认 `mprotect`/`mmap`/`pkey_mprotect` 是否在白名单。
- `strace -f -e trace=mmap,mprotect,mremap,pkey_mprotect,prctl ./chall`：拿到每次调用的真实返回值。
- `perf trace -e syscalls:sys_enter_mprotect -p <pid>`：低开销观察翻转事件。
- `bpftrace -e 'kprobe:security_file_mprotect{printf("%d %lx\n",pid,arg1)}'`：从 LSM 钩子侧看权限变更。
- `gdb -ex 'catch syscall mprotect' -ex c`：断在翻转前检查地址与长度。
- `readelf -lW ./bin | grep -E 'GNU_STACK|LOAD'`：确认栈是否可执行、段权限基线。
- `objdump -d --start-address=0x... ./bin`：核对入口偏移，避免跳进指令中间。
- `prctl(PR_GET_MDWE)` 一行探针：判断是否为 6.3+ 且已启用 `REFUSE_EXEC_GAIN`。
- `WRPKRU` 内联汇编模板：`xor eax,eax; xor ecx,ecx; xor edx,edx; wrpkru` 用作「全放行」基线。

下面脚本只做策略与权限探测：尝试 `mmap RW → mprotect RX`、读 MDWE、试 `pkey_alloc`，不写入也不执行任何载荷。

```python
#!/usr/bin/env python3
"""wx_probe.py —— 探测当前进程的 W^X 策略面（只读/最小原语，不执行载荷）"""
import ctypes, errno, mmap, os

libc = ctypes.CDLL(None, use_errno=True)
PR_GET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, PR_MDWE_NO_INHERIT = 66, 0x1, 0x2
SYS_pkey_alloc, SYS_pkey_free = 330, 331

def err():                      # 取最近一次 errno 的符号名，便于直接写进 wp
    e = ctypes.get_errno()
    return f"{errno.errorcode.get(e, e)}({e})"

def check_mdwe():
    ctypes.set_errno(0)
    v = libc.prctl(PR_GET_MDWE, 0, 0, 0, 0)
    if v < 0:
        return f"unavailable(<6.3 or {err()})"
    flags = [n for n, bit in (("REFUSE_EXEC_GAIN", PR_MDWE_REFUSE_EXEC_GAIN),
                              ("NO_INHERIT", PR_MDWE_NO_INHERIT)) if v & bit]
    return " | ".join(flags) or "off"

def check_two_step():
    pg = mmap.PAGESIZE
    m = mmap.mmap(-1, pg, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    view = (ctypes.c_char * pg).from_buffer(m)          # 拿到映射的真实地址
    ctypes.set_errno(0)
    rc = libc.mprotect(ctypes.c_void_p(ctypes.addressof(view)), ctypes.c_size_t(pg),
                       mmap.PROT_READ | mmap.PROT_EXEC)
    res = "RW->RX ok" if rc == 0 else f"RW->RX denied {err()}"
    del view                                            # 先解除导出，否则 close 抛 BufferError
    m.close()
    return res

def check_rwx():
    try:
        mmap.mmap(-1, mmap.PAGESIZE,
                  prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC).close()
        return "RWX mapping allowed"
    except OSError as e:
        return f"RWX denied {errno.errorcode.get(e.errno, e.errno)}({e.errno})"

def check_pkey():
    ctypes.set_errno(0)
    k = libc.syscall(SYS_pkey_alloc, 0, 0)
    if k >= 0:
        libc.syscall(SYS_pkey_free, k)                 # 归还 key，别泄漏
        return f"PKU ok (key={k} freed)"
    return f"PKU unavailable {err()}"

def main():
    print("kernel :", os.uname().release)
    print("mdwe   :", check_mdwe())
    print("step   :", check_two_step())
    print("rwx    :", check_rwx())
    print("pkey   :", check_pkey())
    txt = open("/proc/self/status").read()
    for k in ("Seccomp:", "NoNewPrivs:"):
        print(k, next((l.split(":", 1)[1].strip() for l in txt.splitlines() if l.startswith(k)), "?"))

main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `mprotect` 返回 `EINVAL` | 地址未页对齐，或 `prot` 含 MDWE 下禁止的 W 与 X 组合 | 打印 `addr%0x1000` 与 `prot`；对齐后再调 |
| `mprotect` 返回 `ENOMEM` | `len` 覆盖到未映射页，区间内有空洞 | 用 maps 算出连续区间，或按页逐个翻转 |
| 翻转成功但跳转 `SIGSEGV`，`error 15` | 执行的是旧映像地址（PIE 基址未加）或翻转未生效 | 断点看 `x/i $pc` 与 `info proc mappings` |
| aarch64 上执行到旧指令/随机崩溃 | 未做 `__clear_cache`，icache 未失效 | 在 `mprotect` 后调用 `__builtin___clear_cache` |
| 用 `mremap` 想把 RW 变 RX，失败 | `mremap` 不改变保护位，只搬运/复制视图 | `man 2 mremap` 的 `prot` 段；改回 `mprotect` |
| `pkey_mprotect` 返回 `EINVAL` | key 未 `pkey_alloc`、页未对齐、或 key 已被释放 | 检查 key 生命周期与 `pkey_free` 调用 |
| 双映射执行时 `SIGBUS` | memfd 未 `ftruncate` 到足够长度，访问越过 EOF | `fstat` 看 size，`ftruncate` 后重新映射 |
| 容器内 RWX 可用而宿主不可 | MDWE/策略由父进程或运行时设置，命名空间内不同 | `PR_GET_MDWE` 在目标进程内执行，勿在宿主侧推断 |

## 进阶方向

- **PKU 深水区**：`PKRU` 跨线程继承、`pkey` 与 `mprotect` 的组合语义，本库尚未单列，需要自己按 `pkey_mprotect(2)` 与 `WRPKRU` 的位序实测；容器里常因 `pkey` 被过滤而整条路径不可用。
- **载体与执行分离**：memfd 的 X 位策略与 `fexecve`，见 `pwn-memfd-fexecve.md`。
- **JIT 复用**：把 payload 塞进引擎的 code space，绕开自己的 VMA 翻转，见 `pwn-jit-region-reuse.md`。
- **痕迹伪装**：用 `PR_SET_VMA_ANON_NAME`（5.17+）给匿名段起一个像 JIT 或 libc 的名字，削弱 maps 审计的识别率；但合入页表权限的历史仍会留在 `mprotect` 事件里，两者要一起伪装才成立。
- **跨平台对照**：WASM 引擎的 W^X 切换见 `pwn-wasm-runtime.md`；macOS 的 `MAP_JIT` + `pthread_jit_write_protect_np` 是同源机制，本库暂未单列。
- **检测工程**：用 eBPF 把 `security_file_mprotect` 与进程树、模块归属关联，压低 JIT 误报，见 `misc-linux-ebpf-evasion.md`。
- **极端约束**：缓冲区只有几十字节、连一次 `mmap` 都放不下时，改用寄存器传参的极简 syscall 载荷，见 `pwn-shellcode-syscall-only.md`。
- **内核侧延伸**：`mseal` 类不可逆冻结会把这类技巧从「策略可绕」推向「结构上不可能」，值得跟踪主线合入节奏。

## 参考来源

- [mprotect(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
- [mmap(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/mmap.2.html)（访问于 2026-12-14）
- [mremap(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/mremap.2.html)（访问于 2026-12-14）
- [pkey_mprotect(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/pkey_mprotect.2.html)（访问于 2026-12-14）
- [prctl(2) — PR_SET_MDWE 与 PR_MDWE_NO_INHERIT](https://man7.org/linux/man-pages/man2/prctl.2.html)（访问于 2026-12-14）
- [memfd_create(2) — MFD_NOEXEC_SEAL/MFD_EXEC 与 X 位](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
- [Introduction of non-executable mfd — Linux kernel docs](https://docs.kernel.org/userspace-api/mfd_noexec.html)（访问于 2026-12-14）
- [mm/mprotect.c — Linux 内核源码](https://github.com/torvalds/linux/blob/master/mm/mprotect.c)（访问于 2026-12-14）
