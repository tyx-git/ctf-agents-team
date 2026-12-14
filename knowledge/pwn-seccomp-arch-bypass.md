---
title: "CTF Pwn - seccomp 架构绕过"
categories: ["pwn"]
topics:
  - "int 0x80/sysenter 进入 i386 编号表"
  - "x32 的 __X32_SYSCALL_BIT 与 arch 记录"
  - "modify_ldt/personality 改变执行域"
  - "过滤器 arch 分支的四类缺口"
  - "跨 ABI 调用时的指针截断与 4GB 墙"
signals:
  - "dump 里 arch 只与 AUDIT_ARCH_X86_64 比较"
  - "过滤器完全没有 arch 判断，直接比 syscall 号"
  - "白名单只覆盖 x86_64 编号，i386 表无人管"
  - "比较 nr 前没有清除 0x40000000 位"
  - "目标放行了 modify_ldt 或 personality"
  - "过滤器把未知 syscall 交给 RET_TRACE"
  - "程序多线程且过滤器装在单线程上"
  - "syscall 号看起来对，参数却全部 EFAULT"
load_when: "seccomp 过滤器带 arch 判断或白名单只覆盖单一 ABI，正常 syscall 被拦而 i386/x32/执行域切换路径仍可用时加载本文"
---

# CTF Pwn - seccomp 架构绕过

> **适用版本**：Linux 3.5+（filter 通用）；i386 兼容需 `CONFIG_IA32_EMULATION`，x32 需 `CONFIG_X86_X32_ABI`（多数发行版已关闭），`modify_ldt` 需 `CONFIG_MODIFY_LDT_SYSCALL`；x86 专有，aarch64 的 compat 面单列
> **最后更新**：2026-12-14
> **覆盖**：ABI 维度的绕过面——入口指令、编号表、x32 位、执行域切换与线程级缺口，以及过滤器写法的四类常见漏洞
> **参考**：man-pages seccomp(2)/syscall(2)/personality(2)、内核 `arch/x86` 的 `syscall_get_arch()`、seccomp_filter 文档
> **边界**：只在「允许面内部换 ABI」，不讨论过滤器本身的策略缺陷修补；白名单内的 ORW 构造见 `pwn-seccomp-orw.md`，纯 syscall 载荷的寄存器约定见 `pwn-shellcode-syscall-only.md`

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

架构绕过的前提是「过滤器信任了某个 ABI 假设，而内核还给了你别的入口」。先看 arch 分支怎么写的，再看内核允许哪些 ABI。

| 观察到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| dump 里 `ld [4]` 只与 `0xC000003E` 比较 | 只信任 x86_64，其他 arch 值多半落到 KILL | 试 x32（arch 仍记为 X86_64）而非 `int 0x80` |
| dump 里完全没有 arch 判断 | 出题人直接比 syscall 号，典型的可绕写法 | 换 i386 编号表，`read=3`/`write=4`/`open=5` |
| arch 比较之后紧跟 `jeq nr, <64 位编号>` | 编号是 64 位表，i386 表未覆盖 | 用 `int 0x80` 走 i386 表，注意 4GB 墙 |
| 比较 nr 前没有 `and 0x3fffffff` | x32 的 `0x40000000` 位没被掩掉 | `nr \| 0x40000000` 命中 x32 表 |
| 白名单对 `modify_ldt` 无限制 | 可以装自己的 LDT 段 | 需要 `CONFIG_MODIFY_LDT_SYSCALL`，容器常闭 |
| 过滤器对未知 syscall 返回 `TRACE` | 决定权交给 tracer | 自任 tracer，`PTRACE_SETREGS` 改写参数 |
| 程序起线程后才装过滤器 | 未开 `TSYNC`，兄弟线程裸奔 | 在线程里发被拦的 syscall |
| `int 0x80` 后所有指针参数 `EFAULT` | 指针被截断到 32 位，栈在高地址 | `mmap(MAP_32BIT)` 放缓冲区 |
| 目标进程真实是 32 位 ELF | arch 天然是 I386，整套 32 位表可用 | 直接按 i386 编号写载荷 |
| 过滤器把 `personality` 也放行 | 执行域可改，影响后续 exec 的 ABI | `PER_LINUX32` 后 exec 32 位 helper |

## 核心知识点

### 入口指令决定编号表，arch 字段另有来源

x86_64 上同一个进程有三条进入内核的路：

1. `syscall`：使用 x86_64 编号表，参数在 `rdi/rsi/rdx/r10/r8/r9`，号在 `rax`；
2. `int 0x80`：使用 i386 编号表，参数在 `ebx/ecx/edx/esi/edi/ebp`，号在 `eax`；
3. x32：仍用 `syscall` 指令，但 `rax` 里带 `0x40000000` 位，内核据此查 x32 表。

而过滤器看到的 `seccomp_data.arch` 由内核的 `syscall_get_arch()` 决定，**不等于**「你用了哪条指令」。x86 的实现只会返回 `AUDIT_ARCH_I386` 或 `AUDIT_ARCH_X86_64` 两个值，其中 x32 在源码注释里被明确要求「视为 X86_64」；`int 0x80` 的取值与 `TS_COMPAT` 状态相关，跨内核版本存在差异。

因此判断顺序必须是：**先看过滤器对每个 arch 值分别放行什么，再决定用哪条入口**。不要背「int 0x80 一定绕得过」这种结论——如果过滤器写的是「非 X86_64 即 KILL」，`int 0x80` 只会让你当场死掉，真正可用的反而是 arch 仍记为 X86_64 的 x32。

### i386 表：int 0x80 的寄存器契约与 4GB 墙

`int 0x80` 从 64 位代码进入后，内核按 32 位 ABI 解释寄存器：syscall 号在 `eax`，参数在 `ebx/ecx/edx/esi/edi/ebp`，返回值在 `eax`（只有低 32 位有效）。三个后果必须记住：

- **指针被截断**：`ebx` 里放的是 32 位地址，内核按 32 位用户空间看待它。缓冲区若在栈上（典型地址 `0x7fff...`），截断后必然 `EFAULT`。正解是 `mmap(NULL, n, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT, -1, 0)`，把缓冲放到 2GB 以下。
- **返回值只有 32 位**：`read` 返回长度没问题，但任何 64 位地址返回值（例如 `mmap`）在 32 位语义下本来就不该出现。
- **寄存器宽度失配**：从 64 位代码直接写字面量到 `ebx` 时，高位会被清零，写 `mov ebx, esp` 得到的是截断后的 `esp`，不是真实栈地址。

编号上，`read=3`、`write=4`、`open=5`、`close=6`、`execve=11`、`mprotect=125`、`openat=295`。这些值与 64 位表完全不重叠，正是「只比号不比 arch」的过滤器必然失效的原因。

### 时效性：当前版本窗口与失效分层

| 机制 | 引入/状态 | 当前状态（2026-12） | 失效点 |
| --- | --- | --- | --- |
| `AUDIT_ARCH_X86_64` / `_I386` 双值 | 长期存在 | 仍是 x86 的唯二取值 | x32 复用 X86_64，靠 nr 的位区分 |
| x32（`__X32_SYSCALL_BIT`） | 3.4 起 | 需 `CONFIG_X86_X32_ABI`，主流发行版默认关闭 | 关闭时 x32 调用返回 `ENOSYS` |
| i386 兼容（`CONFIG_IA32_EMULATION`） | 长期默认开启 | 多数发行版仍开启 | 纯 64 位内核/容器镜像可能关闭 |
| `modify_ldt` | 长期存在 | `CONFIG_MODIFY_LDT_SYSCALL` 可控，常见发行版开启 | 容器 seccomp 默认策略常直接拦掉 |
| `personality(PER_LINUX32)` | 长期存在 | 可用，影响 uname 与 32 位加载 | 只改执行域，不改变已运行代码的 ABI |
| `SECCOMP_RET_TRACE` | 3.5 | 可用 | 无 tracer 时调用失败（`ENOSYS`） |
| `TSYNC`（`SECCOMP_FILTER_FLAG_TSYNC`） | 3.17 | 现代库默认启用 | 老程序/手写过滤器常漏，形成线程缺口 |
| `SECCOMP_RET_USER_NOTIF` | 5.0 | 可用 | 监督进程取代 arch 判断，缺口转移到监督逻辑 |
| `AUDIT_ARCH_AARCH64=0xC00000B7` / `ARM=0x40000028` | 长期存在 | aarch64 的 compat 面同理 | 需 `CONFIG_COMPAT`，容器常关 |

「x32 是最被低估的一条」：因为 arch 检查（`== X86_64`）会通过，只有那些把 nr 与 64 位编号逐条比较、且没有掩掉 `0x40000000` 的过滤器能拦住它。反过来，如果过滤器在比较前做了 `and 0x3fffffff`，x32 就被归一化成普通 64 位调用，反而失去意义。

### x32：arch 记为 X86_64 的第三张表

x32 是 ILP32 的 x86_64 变体：指针与 `long` 是 32 位，但使用 64 位寄存器与 `syscall` 指令。对过滤器而言它的关键特征是：

- `arch` 记为 `AUDIT_ARCH_X86_64`（源码注释明确「x32 tasks should be considered AUDIT_ARCH_X86_64」）；
- `nr` 带 `0x40000000`，例如 `read` 是 `0x40000000`，`write` 是 `0x40000001`；
- 表态上大部分编号与 64 位表重合，少数专有入口集中在 512 段。

由于 `arch` 通过、`nr` 不同，一个「arch == X86_64 就放行，然后按 64 位号做白名单」的过滤器会**放行 x32 的所有调用**——这是白名单题最经典的洞。反过来，若过滤器先 `and 0x3fffffff` 再比号，x32 与 64 位就等价了，此时只剩「内核是否开启 x32」这一层差别。

实机上 x32 需要内核配置开启、且 `syscall` 号要按 x32 表的语义准备参数（指针同样必须在低 4GB）。用 `abi_audit.py` 或 `dmesg`/`/proc/config.gz` 先确认开关存在，再动手。

### modify_ldt/personality：换执行域而非换指令

`modify_ldt(2)` 允许进程写入自己的 LDT。经典用法是装一个 32 位代码段描述符，再通过 far return（`retf`/`lret`）把 `CS` 切到该段，从此在兼容模式下执行——此时 `int 0x80` 是「真的 32 位进程」，指针截断问题消失，arch 也会稳定地记成 I386。代价是：需要 `CONFIG_MODIFY_LDT_SYSCALL`、需要构造合法的段描述符（DPL=3、granularity 等）、且很多容器的默认 seccomp 策略直接拦 `modify_ldt`。

`personality(2)` 走的是另一条路：它改的是进程的「执行域」标志，`PER_LINUX32`（0x0008）会让 `uname` 报 i686 并影响后续 `execve` 的加载行为，`ADDR_LIMIT_32BIT`（0x2）影响 mmap 布局。它不是「让当前代码变成 32 位」，而是「让接下来 exec 出来的进程按 32 位语义跑」。所以正确用法是 `personality(PER_LINUX32)` 后 exec 一个 32 位 helper，由 helper 去完成被过滤的 syscall——这要求进程有 exec 权限，且 helper 文件可控。

两者都属于「换执行域」而非「换指令」，判断能不能用，看的是内核配置与容器策略，而不是过滤器里的 arch 分支。

### 过滤器写法的四类缺口

1. **无 arch 检查**：只比 `nr`，i386 表整套可用。手写 BPF 与部分教学模板最常见。
2. **单一 arch 白名单**：`arch == X86_64` 才继续，其余 KILL。此时 `int 0x80` 死，x32 活。
3. **arch 通过但 nr 未掩位**：x32 全套可用，等价于「白名单漏了一整张表」。
4. **动作层面的缺口**：`RET_TRACE` 交给 tracer、`RET_USER_NOTIF` 交给监督进程、`RET_LOG` 只记录不拦；三者都在过滤器之外留了决策点。

判断一篇 wp 里的绕过是否成立，就看它命中四类中的哪一类；命中不了，说明那题其实是「策略本身允许」，不要归因成「架构绕过」。

## 攻击链与解题流程

### Step 1：读 arch 分支与缺省动作

**目的**：确定每个 arch 值的归宿，以及不匹配时的缺省动作是 KILL 还是 ALLOW。

**命令**：
```bash
seccomp-tools dump ./chall | sed -n '1,40p'
seccomp-tools dump ./chall | grep -nE 'ld \[4\]|0xc000003e|0x40000003|ret'
python3 abi_audit.py dump.txt
```

**失败分支**：`seccomp-tools` 读不到过滤器时，用 `gdb` 在 `prctl(PR_SET_SECCOMP,...)` 之后 `x/64i` 反查内嵌 BPF；若过滤器是动态加载的（`libseccomp`），直接看 `ldd` 与 `strace` 的 `seccomp` 调用参数。

### Step 2：枚举内核支持的 ABI

**目的**：确认 i386、x32、`modify_ldt` 哪些真实可用，避免在关闭的配置上空转。

**命令**：
```bash
zgrep -E 'CONFIG_IA32_EMULATION|CONFIG_X86_X32_ABI|CONFIG_MODIFY_LDT_SYSCALL' /proc/config.gz 2>/dev/null \
  || grep -E 'IA32_EMULATION|X86_X32|MODIFY_LDT' /boot/config-$(uname -r)
python3 - <<'PY'
import os
print("runner:", os.uname().machine)
PY
```

**失败分支**：没有 `/proc/config.gz` 且 `/boot/config-*` 不可读时，用「调用一次看 errno」实测：x32 `write` 返回 `ENOSYS` 即未开启；`modify_ldt(0,NULL,0)` 返回 `ENOSYS` 同理。

### Step 3：把数据放到低 4GB

**目的**：绕开 32 位指针截断，否则所有带指针的调用都会 `EFAULT`。

**命令**：
```c
/* MAP_32BIT 把映射限制在低 2GB，x32 与 int 0x80 都能安全引用 */
void *buf = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
memcpy(buf, "/flag\0", 6);
```

**失败分支**：`MAP_32BIT` 失败多为地址空间碎片化或 `vm.mmap_min_addr` 限制，可换 `mmap(0x10000000, ...)` 显式指定低地址；若连 `mmap` 都被过滤，只能复用已存在的低地址段（`vsyscall` 附近不可写，别打主意）。

### Step 4：切入口发起调用

**目的**：用选定的 ABI 发出被过滤的那条 syscall。

**命令**：
```nasm
; int 0x80 版 read(3, buf, 0x40)：编号在 eax，参数在 ebx/ecx/edx
mov eax, 3
mov ebx, 3
mov ecx, 0x10000000        ; 必须是低 4GB 的真实地址
mov edx, 0x40
int 0x80

; x32 版 write(1, buf, 0x40)：syscall 指令 + 0x40000000 位
mov eax, 0x40000001
mov edi, 1
mov esi, 0x10000000
mov edx, 0x40
syscall
```

**失败分支**：`EFAULT` 回 Step 3 查指针；`ENOSYS` 说明该 ABI 未编入内核；进程直接消失说明过滤器对该 arch 返回了 KILL，回 Step 1 换 arch 假设。

### Step 5：验证与回退

**目的**：确认调用真的穿透了过滤器，而不是被静默改成 `ERRNO(0)`。

**命令**：
```bash
strace -f -e trace=read,write,open,openat ./chall 2>&1 | tail -n 20
dmesg | tail -n 5      # KILL 类动作会留下 seccomp 审计行
```

**失败分支**：`strace` 里看到 `= 0` 但无输出，多半是 `ERRNO(0)` 假成功；`dmesg` 出现 `audit: type=1326` 说明动作是 KILL/LOG，按 `arch` 字段与 `syscall` 号核对是哪一条被拦。

## 常见变体与绕过

1. **`int 0x80` 直调（无 arch 检查）**：最省事，i386 编号 `3/4/5` 直接可用，只需要低地址缓冲。
2. **`int 0x80` + `MAP_32BIT`**：把路径与缓冲区都放到低 2GB，解决 `EFAULT`。
3. **x32 位命中**：`nr | 0x40000000`，arch 检查通过、白名单比号落空，需要内核对 x32 的支持。
4. **`modify_ldt` + far return**：装 32 位代码段后切 CS，从此是「真 32 位」，指针不再截断。
5. **`personality(PER_LINUX32)` + exec 32 位 helper**：把 ABI 切换外包给子进程，适合有 exec 权限的场景。
6. **`RET_TRACE` 自任 tracer**：`PTRACE_SEIZE` 后接管被拦调用，`PTRACE_SETREGS` 改参数再放行。
7. **线程级缺口**：过滤器只在主线程安装且未 `TSYNC`，在兄弟线程里发被拦的 syscall。
8. **`USER_NOTIF` 监督进程逻辑缺口**：只校验第一次 `openat2`、或对 `fd` 复用不做检查，后续 `read` 全放行。
9. **编号撞车**：i386 的 `open=5` 与 64 位表里某个被放行的号相同，过滤器若按「允许号列表」实现会被撞穿。
10. **aarch64 compat**：`AUDIT_ARCH_AARCH64` 与 `AUDIT_ARCH_ARM` 并存，需 `CONFIG_COMPAT`，思路与 x86 的双 arch 完全同构。

## 工具与脚本模板

- `seccomp-tools dump ./chall`：看 arch 分支的第一手材料。
- `seccomp-tools disasm filter.bpf`：只有 BPF 二进制时反汇编。
- `abi_audit.py`（下附）：自动标出「无 arch 检查 / 单 arch / 未掩 x32 位」。
- `strace -f -e trace=read,write,open,mmap ./chall`：确认实际走的哪张表（号会不同）。
- `gdb -ex 'catch syscall' -ex 'info registers rax rbx rcx'`：核对 `int 0x80` 的寄存器契约。
- `zgrep CONFIG_X86_X32_ABI /proc/config.gz`：x32 是否编入。
- `cat /proc/sys/abi/vsyscall32`（存在时）：兼容 ABI 的旁证。
- `objdump -d --start-address` 反查 `modify_ldt` 与 `retf` 序列。
- `ausearch -m SECCOMP`：审计侧还原被拦的 `arch` 与 `syscall`。
- `bpftrace -e 'tracepoint:raw_syscalls:sys_enter{printf("%d %d\n",args->id,pid)}'`：不区分 ABI 地看号，用于确认「号变了」。
- `nasm -f bin` / `pwntools asm`：分别按 i386 与 x86_64 语法拼两条入口，避免混用寄存器名。

下面脚本读 `seccomp-tools dump` 的文本，标出 ABI 维度的缺口，不执行任何东西。

```python
#!/usr/bin/env python3
"""abi_audit.py —— 审计 seccomp dump 的 arch 分支，指出可绕的 ABI 面
用法: seccomp-tools dump ./chall > dump.txt; python3 abi_audit.py dump.txt"""
import re, sys

AUDIT = {"0xc000003e": "X86_64", "0x40000003": "I386",
         "0xc00000b7": "AARCH64", "0x40000028": "ARM"}

def main(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]

    arches = sorted({AUDIT[m] for m in re.findall(r"0x[0-9a-fA-F]{8}", text)
                     if m.lower() in AUDIT})
    has_arch_load = bool(re.search(r"ld\s+\[\s*4\s*\]", text)) or \
                    bool(re.search(r"\barch\b", text, re.I))
    masks_x32 = bool(re.search(r"0x3fffffff|0x40000000", text, re.I))
    actions = {a: text.upper().count(a) for a in ("ALLOW", "KILL", "ERRNO", "TRACE", "LOG", "USER_NOTIF")}

    print(f"[i] 指令行数: {len(lines)}")
    print(f"[i] 出现的 AUDIT_ARCH: {', '.join(arches) or '(无)'}")
    print(f"[i] 读取 arch 字段: {has_arch_load}")
    print(f"[i] 掩掉 x32 位: {masks_x32}")
    print(f"[i] 动作分布: " + ", ".join(f"{k}={v}" for k, v in actions.items() if v))

    print("\n[结论]")
    if not has_arch_load:
        print("  [!] 无 arch 检查 -> i386 编号表整套可用 (read=3/write=4/open=5)")
    elif arches == ["X86_64"] and not masks_x32:
        print("  [!] 只白名单 X86_64 且未掩 0x40000000 -> x32 可穿透 (read=0x40000000)")
    elif arches == ["X86_64"]:
        print("  [-] arch 与 x32 位都处理了，ABI 面收窄，改看参数级约束")
    else:
        print("  [?] 多 arch 分支，逐个看每个分支允许的 syscall 集合")
    if not masks_x32 and "X86_64" in arches:
        print("  [!] 未清除 0x40000000，白名单按 64 位号比较时对 x32 全放行")
    for a in ("TRACE", "USER_NOTIF"):
        if actions[a]:
            print(f"  [!] 出现 RET_{a}：决策点在过滤器之外，去找 tracer/监督进程的逻辑缺口")
    return 0

sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "dump.txt"))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `int 0x80` 后带指针的调用全 `EFAULT` | 指针被截断到 32 位，缓冲区在栈高位 | `mmap(MAP_32BIT)` 后打印地址确认 `< 0x80000000` |
| `int 0x80` 立即杀掉进程 | 过滤器对 I386 走 KILL 分支 | dump 里看 arch 比较的方向与缺省动作 |
| x32 调用返回 `ENOSYS` | 内核未开 `CONFIG_X86_X32_ABI` | 查 config 或直接看 strace 返回 |
| 以为用了 x32 其实没生效 | `rax` 未置 `0x40000000` 位，退化成普通 64 位调用 | 在 `syscall` 前断点看 `rax` |
| `modify_ldt` 返回 `EPERM/ENOSYS` | 容器默认策略拦截，或 `CONFIG_MODIFY_LDT_SYSCALL` 关闭 | 换 `personality` 或直接放弃该路径 |
| 兄弟线程直接调用成功，主线程被拦 | 过滤器未 `TSYNC`，只作用于安装线程 | `pthread_create` 后在子线程里试同一 syscall |
| `TRACE` 动作下调用返回 `ENOSYS` | 没有 tracer，内核按失败处理 | 自任 tracer 或改走 `USER_NOTIF` 缺口 |
| arch 常量写反导致误判 | `AUDIT_ARCH_I386=0x40000003` 而不是 `0xC000003E` | 用 `abi_audit.py` 的常量表核对 |

## 进阶方向

- **ABI 与策略的叠加**：白名单只给 `openat2` 时，x32 位仍要过参数级检查，见 `pwn-seccomp-orw.md`。
- **纯 syscall 载荷**：三条入口的寄存器契约不同，写法差异见 `pwn-shellcode-syscall-only.md`。
- **自写过滤器**：`pwn-seccomp-orw.md` 讨论「自己装过滤器再自破」的对偶题型。
- **tracer 视角**：`PTRACE_SECCOMP_GET_FILTER` 与 `PTRACE_SETREGS` 组合，能在不改二进制的前提下整体接管过滤决策。
- **用户态通知**：`SECCOMP_RET_USER_NOTIF` 让策略从 BPF 转移到监督进程，缺口也从「没检查 arch」变成「没检查路径与 fd 复用」。
- **跨架构对照**：aarch64 的 `AUDIT_ARCH_ARM` compat、RISC-V 的 `AUDIT_ARCH_RISCV64`，方法与 x86 双 arch 同构。
- **内核侧观测**：`audit` 的 `type=1326` 记录与 eBPF 的 `raw_syscalls` 追踪，能看到「同一号不同 arch」的异常分布。
- **策略演进**：容器运行时默认策略逐步把 `modify_ldt`、`personality` 拉黑，架构绕过的可用面在 6.x 之后明显收窄，写 wp 时应记录当时的内核与运行时版本。

## 参考来源

- [seccomp(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/seccomp.2.html)（访问于 2026-12-14）
- [syscall(2) — 各架构调用约定与编号差异](https://man7.org/linux/man-pages/man2/syscall.2.html)（访问于 2026-12-14）
- [personality(2) — PER_LINUX32 与执行域](https://man7.org/linux/man-pages/man2/personality.2.html)（访问于 2026-12-14）
- [modify_ldt(2) — 自定义 LDT 段](https://man7.org/linux/man-pages/man2/modify_ldt.2.html)（访问于 2026-12-14）
- [arch/x86/include/asm/syscall.h — syscall_get_arch()](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/syscall.h)（访问于 2026-12-14）
- [arch/x86/entry/syscalls/syscall_32.tbl — i386 编号表](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_32.tbl)（访问于 2026-12-14）
- [Seccomp BPF — Linux kernel docs](https://docs.kernel.org/userspace-api/seccomp_filter.html)（访问于 2026-12-14）
- [seccomp-tools — dump/disasm/asm](https://github.com/david942j/seccomp-tools)（访问于 2026-12-14）
