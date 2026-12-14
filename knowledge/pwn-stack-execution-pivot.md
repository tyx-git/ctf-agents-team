---
title: "CTF Pwn - 栈执行与 Stack Pivot"
categories: ["pwn"]
topics:
  - "栈可执行性的来源与 NX 判定"
  - "pivot gadget 分类：leave/xchg/pop rsp/setcontext"
  - "CET 影子栈对返回地址链的硬约束"
  - "极小缓冲下的两阶段栈迁移"
  - "SROP 与 longjmp 的替代路径"
signals:
  - "checksec 显示 NX disabled 或 GNU_STACK 为 RWE"
  - "缓冲区不足 32 字节，只能先迁移栈"
  - "二进制含 leave;ret / pop rsp / xchg rsp 序列"
  - "存在栈地址泄漏（environ、栈指针打印）"
  - "只能 read 一次或只能写 8 字节"
  - "ELF GNU_PROPERTY 带 SHSTK/IBT 位"
  - "seccomp 放行 rt_sigreturn 但禁止 mprotect"
load_when: "需要把执行流搬到栈或另一块可写内存时，判断 pivot 原语、影子栈约束与两阶段路线"
---

# CTF Pwn - 栈执行与 Stack Pivot

> **适用版本**：Windows 10 1607–11 25H2（CET 用户态自 Win10 20H1 支持）；Linux 5.15–6.12（glibc 2.35–2.41，影子栈自 6.6 上游）；示例在 Ubuntu 24.04 与 Win11 24H2 复核
> **最后更新**：2026-12-14
> **覆盖**：栈上直接执行、pivot gadget 选型、影子栈对 ret 的校验、极小缓冲两阶段迁移与验证
> **参考**：CET shadow stack 内核文档、MSVC /CETCOMPAT、pwntools ROP
> **边界**：CET 的硬件细节与 #CP 异常分发归 `pwn-cet-shadow-stack.md`，内核态栈迁移归 `pwn-kernel-stack-pivot.md`；本文只讨论用户态「把 rsp 换到可控内存」的选型与验证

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

栈执行与栈迁移是两个不同问题：前者问「这一页能不能跑」，后者问「rsp 能不能换到我控制的内存」。先按下面 9 条把问题归到正确的一类，再选 gadget。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| `checksec` 显示 `NX disabled`，或 `readelf -lW` 的 `GNU_STACK` 为 `RWE` | 栈页本身可执行 | 可跳过 pivot，直接 `jmp rsp` / `push reg; ret` |
| NX 开启但存在 `mprotect@plt` 或 `VirtualProtect` 调用 | 可先翻转栈页权限 | 计算栈页基址并整页翻转，注意跨页 |
| 输入长度 < 32 字节，且只调用一次 `read` | 一次写不满完整 ROP 链 | 走两阶段：先迁移 rsp 到 bss/heap，再读第二段 |
| 反汇编里出现 `leave; ret` | 最廉价的 pivot：`mov rsp,rbp; pop rbp; ret` | 只需控制 rbp 即可迁移 |
| 出现 `pop rsp` / `xchg rsp, rax` / `mov rsp, rdi` | 单指令 pivot，需要寄存器里先有目标地址 | 先泄漏目标区地址，再构造寄存器 |
| 栈地址被打印（`%p`、`environ`、`/proc/self/maps` 泄漏） | 可精确计算迁移目标 | 记录栈基址与偏移，避免猜 |
| `readelf -n` 显示 `GNU_PROPERTY_X86_FEATURE_1_AND` 含 SHSTK 位 | 二进制声明支持影子栈 | 查运行态是否真的启用（见工具脚本） |
| 运行态 `arch_prctl(ARCH_SHSTK_STATUS)` 返回 SHSTK 位 | 每次 `ret` 都会与影子栈顶比对 | 改用 `jmp`/`call` 型跳转，或先降级 |
| 进程只允许 `read/write/rt_sigreturn` | 不能 `mprotect`，但可伪造 sigframe | 走 SROP，用 `rax=15` + `syscall` |
| 目标为 Windows 且进程未 opt-in CET | 无影子栈，pivot 后 ret 不受校验 | 仍要注意 CFG 对 `call/jmp` 的拦截 |

补充判据：

- `setcontext` 在 glibc 2.29 之后偏移变化，`setcontext+61` 一类老偏移在新版本上会跳到错误位置。
- 静态链接或 musl 环境下 `__libc_system`、`environ` 符号缺失，需要改为直接 syscall。
- 若 `rsp` 目标区位于 `bss`，确认该段可写（`RELRO` 只影响 GOT，不影响 `.bss`）。

## 核心知识点

### 栈可执行性的三种来源

1. **NX 整体关闭**：`GNU_STACK` 为 `RWE`（编译时 `-z execstack`）。栈页 `rwx`，`jmp rsp` 直接执行；这是 CTF 里最省事的一类。
2. **运行期翻转**：栈页原本 `rw-`，通过 `mprotect(stack_page, 0x1000, 7)` 或 `VirtualProtect` 改成可执行。代价是必须知道页基址，且页内偏移会让翻转范围跨页。
3. **别名映射**：同一份物理页既作为栈又作为可执行映射（少见，多为双视图 section 或 JIT 场景）。此时 `maps` 里能看到两条不同权限的记录指向同一 `offset`。

Windows 上还有一条隐含路径：线程栈由 `NtCreateThread` 时指定，若栈页被 `VirtualProtect` 成 `PAGE_EXECUTE_READWRITE`，行为与 Linux 一致，但会留下 `PROTECTVM` 事件。

### Stack pivot 的 gadget 分类与约束

| 类别 | 典型序列 | 前置条件 | 失效条件 |
|---|---|---|---|
| 帧指针迁移 | `leave; ret` | `rbp` 指向可控区 | 目标区首 8 字节会被 `pop rbp` 吃掉，需要空槽 |
| 单指令换栈 | `pop rsp; ret` | 栈上能放下目标地址 | 地址含 `\x00`/`\x0a` 时被截断 |
| 寄存器换栈 | `xchg rsp, rax`、`mov rsp, rdi` | 目标地址已在寄存器 | 寄存器被后续指令覆盖 |
| 小偏移调整 | `add rsp, 0x??; ret` | 只需要越过固定长度 | 偏移必须精确匹配栈布局 |
| 直接跳栈 | `push reg; ret`、`jmp rsp` | 栈页可执行 | NX 开启即失败 |
| 上下文恢复 | `setcontext+offset`、`longjmp` | 目标结构布局正确 | glibc 版本偏移变化 |
| 信号返回 | `syscall` + `rax=15` | 能控制 `rax` 与 `syscall` | seccomp 拦 `rt_sigreturn` |

关键约束：pivot 动作本身（改 `rsp`）**不触发**影子栈校验，只有后续 `ret` 才比对影子栈。因此影子栈开启时，「换 rsp 再 `jmp` 到目标」仍可行，「换 rsp 再 `ret`」会被 `#CP` 打断。

### 影子栈下的返回地址约束

- Linux：`map_shadow_stack()`（6.6+）创建影子栈，`arch_prctl(ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK)` 启用；启用后每次 `ret` 弹出影子栈顶与真实返回地址比对，不等则 `#CP`。
- 影子栈一旦 `ARCH_SHSTK_LOCK`，进程内无法关闭；未 lock 时可 `ARCH_SHSTK_DISABLE`。
- Windows：用户态影子栈按进程 opt-in（镜像 `/CETCOMPAT` 或 `ProcessMitigationPolicy`）；未 opt-in 的进程即使硬件支持也不校验。
- 绕过面只有三类：**不产生 ret**（用 `jmp`/`call` 直接进入目标）、**让返回地址与影子栈一致**（复用合法调用点）、**在启用前完成迁移**（fork/exec 前的窗口）。
- SROP 之所以在影子栈下有讨论价值，是因为 `rt_sigreturn` 恢复上下文时由内核写 `rip`，不经过 `ret` 指令；但内核会在恢复后继续执行，是否重新建立影子栈取决于实现。

### 极小缓冲下的两阶段迁移

当输入长度不足时，第一跳只做「把 rsp 抬到可控区」，第二跳才铺完整链：

- 第一跳最小形态：`leave; ret`（若 rbp 可控）或 `pop rsp; ret`（8 字节地址）。
- 第二跳的落点优先选 `.bss`（固定地址、可写、不含 `\x00` 的概率高），其次是堆（需要泄漏）与 `mmap` 区（需要调用原语）。
- 长度不足 16 字节时，可用「部分覆盖返回地址低 2 字节」把控制流导向同页内的 gadget，再借该 gadget 完成第二次 `read`。
- 若目标区地址含 `\x00`，`pop rsp` 会被 `strcpy`/`read` 截断，改用 `leave; ret`（`rbp` 只写低字节）或先做一次泄漏再算偏移。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/生效窗口 | 当前状态（2026-12） | 取代/压制关系 |
|---|---|---|---|
| NX / DEP | Linux 2.6.8+（`-z noexecstack` 默认），Win XP SP2+ | **已封堵**：直接跳栈在默认构建上必崩 | 被 pivot + ROP 取代 |
| 影子栈（Linux） | 内核 6.6 上游（`map_shadow_stack`、`ARCH_SHSTK_*`） | **条件可用**：需硬件支持（Intel 11 代+/AMD Zen3+）且进程启用；启用后 ret 校验 | 未启用进程不受影响 |
| 影子栈（Windows 用户态） | Win10 20H1 支持，Win11 24H2 内核侧研究公开 | **条件可用**：按进程 opt-in，非全局默认 | 未 opt-in 进程 pivot 照旧 |
| SROP | Linux 2.6+ | **条件可用**：需 `rax=15` 与 `syscall`，且 seccomp 未拦 `rt_sigreturn` | 影子栈不直接拦内核恢复路径，但后续 ret 仍受检 |
| `setcontext` | glibc 2.29 起偏移变化 | **条件可用**：偏移需按目标版本重算 | 被 `setcontext+61` 之类固定偏移写法拖累 |
| CFG / XFG | Win8.1+ / Win11 22H2+ | **不影响**：`ret` 不在校验范围 | 只影响 `call/jmp` 目标 |
| ARM64 PAC | 苹果 A12+/ARMv8.3+ | **条件可用**：`ret` 前需 `autiasp`，gadget 需带签名复原 | 影响 pivot 后的返回链 |

2026 年的实际结论：栈执行在 CTF 里主要死在 NX 与影子栈两条上；前者靠 pivot 解决，后者靠「不要用 ret 进入目标」或「目标进程未启用」解决。

## 攻击链与解题流程

### Step 1：判定 NX 与影子栈状态

**目的**：确认「栈能不能直接跑」与「ret 会不会被校验」，避免白写一版 shellcode。

**命令**：

```bash
checksec --file=./chall                 # NX / PIE / Canary
readelf -lW ./chall | grep GNU_STACK    # RWE 表示栈可执行
readelf -n ./chall | grep -i -A2 property   # 看 SHSTK/IBT 位
```

**失败分支**：若 `GNU_PROPERTY` 有 SHSTK 位但运行态 `arch_prctl(ARCH_SHSTK_STATUS)` 返回 0，说明二进制只是「声明兼容」，实际未启用，pivot 后 ret 仍然安全。

### Step 2：选 pivot gadget

**目的**：找到一条在当前寄存器状态下可用的换栈指令。

**命令**：

```bash
ROPgadget --binary ./chall --only 'leave|ret|pop|rsp|xchg' | grep -E 'leave ; ret|pop rsp|xchg rsp'
ropper --file ./chall --search 'mov rsp, %'
```

**失败分支**：无任何 pivot gadget 时，不要硬找：改为「覆盖栈上的函数指针」（如 `__free_hook` 已移除，改用 `exit_funcs`/`_IO_file_jumps`），或走 SROP 直接用 `rt_sigreturn` 设置 `rsp` 与 `rip`。

### Step 3：算偏移与布局

**目的**：确定返回地址到缓冲区首的距离，以及迁移目标区的绝对地址。

**命令**：

```python
from pwn import *
p = process("./chall")
p.sendline(cyclic(0x100))
p.wait()
core = p.corefile
print(cyclic_find(core.read(core.rsp, 4)))   # 返回地址偏移
```

**失败分支**：`cyclic_find` 返回 -1 说明覆盖点不在返回地址（可能覆盖的是函数指针或 canary）。改用 `gdb` 在 `read` 返回处断下，直接看 `$rsp` 与缓冲区距离。

### Step 4：迁移并铺第二段

**目的**：把 rsp 换到可写区，再读入完整 ROP 链或 shellcode。

**命令**：

```python
rop = ROP(elf)
rop.read(0, bss, 0x400)          # 第二段读入 .bss
rop.leave_ret()                  # 或 pop_rsp_ret(bss)
p.send(flat({off: rop.chain()}))
p.send(shellcode_stage2)         # 第二段
```

**失败分支**：第二段没读到，通常是对端 `read` 的 fd 或长度参数写错；也可能是 `.bss` 被 `RELRO` 保护成只读（`readelf -lW` 看 `GNU_RELRO` 覆盖范围）。

### Step 5：验证执行与影子栈行为

**目的**：确认 pivot 生效、ret 未被拦，且链在正确对齐下执行。

**命令**：

```bash
gdb -q ./chall -ex 'b *0x4011a0' -ex 'r' \
    -ex 'x/8gx $rsp' -ex 'info registers rsp rbp' -ex 'c'
```

**失败分支**：断点命中但下一步 `SIGSEGV` 且 `si` 报 `#CP`，说明影子栈启用；此时把进入目标的方式从 `ret` 改为 `jmp reg`，或先 `ARCH_SHSTK_DISABLE`（仅未 lock 时有效）。

## 常见变体与绕过

1. **`leave; ret` 经典链**：`rbp` 指向 `bss`，`leave` 后 `rsp=bss`，`pop rbp` 吃掉首 8 字节，`ret` 进入链。要求首槽位可牺牲。
2. **`pop rsp; ret`**：需要栈上完整 8 字节目标地址；地址含 `\x00` 时改用部分覆盖或换 `leave`。
3. **`xchg rsp, rax`**：先让 `rax` 持有目标地址（常见于 `read` 返回值或泄漏），一步换栈，不需要额外空槽。
4. **`add rsp, 0x??; ret`**：只调整固定偏移，适合「缓冲区前有大量填充」的布局；偏移算错会落到未初始化区。
5. **`push reg; ret` / `jmp rsp`**：仅 NX 关闭时可用；`jmp rsp` 前要确认 `rsp` 正好指向 shellcode 首字节。
6. **`setcontext` 族**：`setcontext+offset` 一次恢复 `rsp/rip/rdi/rsi` 等，适合一次性设置多个寄存器；偏移必须按目标 glibc 版本取。
7. **SROP**：`rax=15` + `syscall`，用伪造的 `sigframe` 设置 `rip/rsp`；在只给 `read` 的题里几乎是万能钥匙，但被 seccomp 拦 `rt_sigreturn` 时失效。
8. **`longjmp`/`__longjmp_chk`**：恢复 `jmp_buf` 里的 `rsp/rip`，效果类似 `setcontext`，但 `jmp_buf` 布局随 glibc 变化。
9. **二次 read 迁移**：第一次只写「pivot + read 参数」，第二次把完整链读到 `bss`；这是极小缓冲的标准解法。
10. **pivot 到堆**：堆地址可预测（32 位/关闭 ASLR）时，`pop rsp` 指向堆喷区，链与数据都在堆上；结合 `pwn-executable-heap.md` 可进一步执行堆代码。
11. **Windows 上下文恢复**：`RtlRestoreContext` / `NtContinue` 直接改 `Rip/Rsp`，不经过 `ret`，因此在 CET 进程里也不触发影子栈校验；属于「无 ret 迁移」路线。
12. **ARM64 pivot**：`mov sp, x0` / `ldp x29, x30, [sp], #16` 风格；开启 PAC 后 `ret` 前需 `autiasp`，gadget 选型要带签名指令。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键参数 |
|---|---|---|
| `checksec` | 一次看 NX/PIE/Canary/RELRO | `--file=./chall` |
| `readelf -lW` / `-n` | 看 `GNU_STACK` 与 `GNU_PROPERTY` | 判断栈可执行与 SHSTK/IBT 声明 |
| `ROPgadget` | 搜 pivot 与 syscall gadget | `--only 'leave|ret|pop|rsp'` |
| `ropper` | 语义搜索与 gadget 过滤 | `--search 'xchg rsp'` |
| `pwntools` `ROP` | 自动构链、`leave_ret()` 等封装 | `ROP(elf)` |
| `pwntools` `SigreturnFrame` | SROP 帧构造 | `frame.rip/ rsp` 赋值 |
| `one_gadget` | 直接拿 shell 的 libc 偏移 | `one_gadget libc.so.6` |
| `gdb` + `gef`/`pwndbg` | 观察 rsp/rbp 与栈布局 | `x/8gx $rsp`、`vmmap` |
| `setarch -R` | 关闭 ASLR 复现固定地址 | `setarch -R ./chall` |
| `patchelf` / `pwninit` | 对齐 libc/ld 版本 | 复现目标环境 |
| `objdump -d` | 人工确认 pivot 前后指令 | `-M intel` |
| `qemu-aarch64` | 跨架构验证 pivot gadget | `-L /usr/aarch64-linux-gnu` |

最小可跑检查脚本（判定运行态影子栈 + ELF 属性）：

```python
#!/usr/bin/env python3
"""cet_probe.py — 判定当前进程是否启用 CET 影子栈，并解析 ELF 属性。

用法: python3 cet_probe.py [./chall]
只读：不修改任何映射，不执行目标代码。
"""
import ctypes
import struct
import sys

ARCH_SHSTK_STATUS = 0x5005      # arch_prctl(2)
ARCH_SHSTK_SHSTK = 1 << 0       # 影子栈已启用
SYS_ARCH_PRCTL = 158            # x86_64
PT_GNU_PROPERTY = 0x6474E553
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002


def runtime_shstk():
    """返回 (是否启用, errno)。内核不支持时 errno=EINVAL/EOPNOTSUPP。"""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    out = ctypes.c_ulong(0)
    rc = libc.syscall(ctypes.c_long(SYS_ARCH_PRCTL),
                      ctypes.c_int(ARCH_SHSTK_STATUS), ctypes.byref(out))
    if rc != 0:
        return None, ctypes.get_errno()
    return bool(out.value & ARCH_SHSTK_SHSTK), 0


def elf_feature1(path):
    """解析 PT_GNU_PROPERTY 里的 FEATURE_1_AND：bit0=IBT, bit1=SHSTK。"""
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    e_phoff, = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, = struct.unpack_from("<I", data, off)
        if p_type != PT_GNU_PROPERTY:
            continue
        p_offset, = struct.unpack_from("<Q", data, off + 8)
        p_filesz, = struct.unpack_from("<Q", data, off + 32)
        note = data[p_offset:p_offset + p_filesz]
        n_off = 0
        while n_off + 12 <= len(note):
            namesz, descsz, ntype = struct.unpack_from("<III", note, n_off)
            n_off += 12
            name = note[n_off:n_off + namesz].rstrip(b"\x00")
            n_off += (namesz + 3) & ~3
            desc = note[n_off:n_off + descsz]
            n_off += (descsz + 3) & ~3
            if name == b"GNU" and ntype == 5:      # NT_GNU_PROPERTY_TYPE_0
                d = 0
                while d + 8 <= len(desc):
                    ptype, psz = struct.unpack_from("<II", desc, d)
                    d += 8
                    if ptype == GNU_PROPERTY_X86_FEATURE_1_AND and psz >= 4:
                        bits, = struct.unpack_from("<I", desc, d)
                        return {"IBT": bool(bits & 1), "SHSTK": bool(bits & 2)}
                    d += (psz + 7) & ~7
    return None


if __name__ == "__main__":
    enabled, err = runtime_shstk()
    print(f"运行态影子栈: {enabled}  errno={err}")
    if len(sys.argv) > 1:
        feat = elf_feature1(sys.argv[1])
        print(f"ELF FEATURE_1_AND: {feat}")
        if feat and feat["SHSTK"] and not enabled:
            print("→ 仅声明兼容，未实际启用；ret 型 pivot 仍可用")
        if enabled:
            print("→ 已启用：禁止用 ret 进入新栈，改用 jmp/call 或先降级")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 覆盖返回地址后跳栈，`SIGSEGV` 在栈地址 | NX 生效，栈页不可执行 | `info proc mappings` 看栈页权限；先 pivot 再执行 |
| pivot 后第一条 `ret` 即崩溃，`dmesg` 有 `#CP` | 影子栈比对失败 | `cet_probe.py` 确认启用；改用 `jmp` 进入 |
| `leave; ret` 后落点偏移 8 字节 | `pop rbp` 吃掉了首槽 | 布局里预留一个 dummy 槽 |
| 链中间 `SIGSEGV`，`rsp` 已正确 | 某个 gadget 地址含 `\x00`/`\x0a` 被截断 | 用 `flat()` 后检查字节；换等价 gadget |
| `setcontext` 跳到非法地址 | glibc 版本偏移不同（2.29+ 变化） | 用目标 libc 反汇编确认偏移 |
| SROP 无反应，进程直接退出 | seccomp 拦截 `rt_sigreturn` | `seccomp-tools dump ./chall` 看白名单 |
| `movaps` 相关崩溃 | 栈未 16 字节对齐 | 在链首补一个 `ret` 调整对齐 |
| 第二段 read 读不到数据 | `.bss` 只读（RELRO）或 fd 写错 | `readelf -lW` 看 `GNU_RELRO` 范围；`strace` 看 read |

## 进阶方向

- **影子栈的完整绕过面**：`#CP` 异常分发、`fork` 前后状态继承、`ARCH_SHSTK_LOCK` 的时机，见 `pwn-cet-shadow-stack.md`。
- **内核栈迁移**：`swapgs`/`iretq` 与内核栈布局完全不同，见 `pwn-kernel-stack-pivot.md`。
- **SROP 与 ORW 结合**：在 seccomp 只放行读写时用 `rt_sigreturn` 直接设 `rax/rdi/rsi/rdx`，见 `pwn-vdso-sigreturn-orw.md`。
- **极小缓冲工程化**：<32 字节的两阶段、可打印解码器 + `jmp rsp` 的组合属于 `pwn-shellcode-printable-ascii.md` 与 `pwn-shellcode-alphanumeric-x64.md` 的范畴。
- **跨架构**：ARM32 Thumb 的 `pop {r4,pc}` 与 ARM64 的 PAC/BTI 会让「换栈 + ret」失效，见 `pwn-arm32-thumb-rop.md`、`pwn-arm64-pac-mte.md`。
- **Windows 上下文路径**：`RtlRestoreContext`/`NtContinue` 不产生 ret，天然绕开用户态影子栈，细节归 `pwn-context-redirect.md`。

## 参考来源

1. Microsoft Learn，《Hardware-enforced stack protection》——用户态与内核态影子栈的官方定位，末次更新 2026-11-17。https://learn.microsoft.com/en-us/windows/security/hardware-security/hardware-enforced-stack-protection （访问于 2026-12-14）
2. Microsoft Learn，《/CETCOMPAT (CET Shadow Stack compatible)》——镜像级 opt-in 链接选项。https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat （访问于 2026-12-14）
3. The Linux Kernel documentation，《Control-flow Enforcement Technology (CET) Shadow Stack》——`map_shadow_stack` 与用户态影子栈语义。https://docs.kernel.org/6.6/arch/x86/shstk.html （访问于 2026-12-14）
4. man7.org，《arch_prctl(2)》——`ARCH_SHSTK_ENABLE/DISABLE/LOCK/STATUS` 的返回值与 errno。https://man7.org/linux/man-pages/man2/arch_prctl.2.html （访问于 2026-12-14）
5. man7.org，《mprotect(2)》——栈页翻转的页对齐与 `EACCES` 约束。https://man7.org/linux/man-pages/man2/mprotect.2.html （访问于 2026-12-14）
6. man7.org，《sigreturn(2)》——SROP 的内核契约与 `rt_sigreturn` 语义。https://man7.org/linux/man-pages/man2/sigreturn.2.html （访问于 2026-12-14）
7. pwntools 项目，《ROP / SigreturnFrame》——自动构链与 SROP 帧的参考实现。https://github.com/Gallopsled/pwntools （访问于 2026-12-14）
8. Jonathan Salwan，《ROPgadget》——pivot gadget 搜索。https://github.com/JonathanSalwan/ROPgadget （访问于 2026-12-14）
9. Microsoft Learn，《CONTEXT structure》——`Rip/Rsp` 恢复路径与对齐要求。https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context （访问于 2026-12-14）
