---
title: Unicorn 模拟执行：脱壳、算法提取与跑不起来的二进制
categories: ["reverse"]
topics: ["Unicorn 模拟执行", "Hook 回调", "算法提取", "脱壳"]
signals: ["unicorn", "UC_HOOK_CODE", "emu_start", "mem_map", "模拟执行"]
load_when: 需要在没有真实环境（或不想跑真实环境）时执行一小段 x86/x64/ARM 代码，用来解字符串、跑解密函数、脱壳或做算法提取时使用。
---

# Unicorn 模拟执行：脱壳、算法提取与跑不起来的二进制

> **适用版本**：Unicorn 2.x（`pip install unicorn`，Python 绑定）；对照 Unicorn 1.0.2 的 API 差异；Capstone 5.x 用于反汇编
> **最后更新**：2026-12-05
> **覆盖**：内存映射与上下文、指令/内存/中断 Hook、emu_start 语义、PE/Shellcode 装载、脱壳与算法提取、常见「跑不起来」根因
> **参考**：见文末；全文用 ✅已验证 / ⚠️需实测 / ❓仅推测 标注可信度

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

第一信号：目标只是「一段自包含的机器码 + 一个小状态」——比如 `check(flag)` 里的逐字节比较、AES 轮函数、VM 的一段 handler、壳的第一层解密循环。这时起 IDA 动态调试是杀鸡用牛刀，起 QEMU 是杀牛用牛刀，用 Unicorn 起一块内存就够了。

5 分钟命令清单（确认「值不值得模拟」）：

```bash
# 1) 目标到底是什么架构/位数
file ./chal; python3 -c "import pefile;pe=pefile.PE('chal');print(hex(pe.OPTIONAL_HEADER.ImageBase),hex(pe.FILE_HEADER.Machine))"

# 2) 这段代码是否自包含（导入表越小越好模拟）
python3 -c "import pefile;pe=pefile.PE('chal');print(len(getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])))"

# 3) 反汇编关键函数确认用了哪些"模拟器不认"的指令
objdump -d -M intel ./chal | grep -E 'syscall|cpuid|rdtsc|xgetbv|in |out ' | head

# 4) 环境就绪检查
python3 -c "import unicorn,capstone;print(unicorn.__version__, capstone.__version__)"
```

| 现象 | 推断 |
| --- | --- |
| 代码只有几十~几百条指令、无外部调用 | 直接模拟，几分钟出结果 ✅ |
| 大量 `call [iat]` 调 Win32 API | 需要 API 桩（hook 到伪地址后返回）✅ |
| 出现 `syscall` / `int 0x80` | 必须显式 hook（`UC_HOOK_INSN`），否则 `UC_ERR_INSN_INVALID` ✅ |
| 出现 `cpuid` / `rdtsc` / `xgetbv` | 需要 hook 或预先写寄存器；`rdtsc` 常被用来做反模拟 ✅ |
| 读 `fs:[0x30]`（PEB） | 需要映射 TEB 段或 hook；未映射会 `UC_ERR_READ_UNMAPPED` ✅ |
| 一跑就 `UC_ERR_FETCH_UNMAPPED` | `rip` 没指到已映射且可执行的内存，或入口地址算错 ✅ |
| ARM/Thumb 目标 | 用 `UC_ARCH_ARM` + `UC_MODE_THUMB`，注意地址最低位语义 ✅ |
| 目标是一个完整 GUI 程序 | 别模拟，回到静态/动态调试 ✅ |

## 核心知识点

### 环境与内存：Uc / mem_map / 寄存器

```python
from unicorn import *
from unicorn.x86_const import *

uc = Uc(UC_ARCH_X86, UC_MODE_64)          # 32 位用 UC_MODE_32
uc.mem_map(0x400000, 0x10000, UC_PROT_ALL) # 地址和大小都必须 4KB 对齐 ✅
uc.mem_write(0x400000, shellcode)
uc.reg_write(UC_X86_REG_RSP, 0x700000 + 0x8000)
uc.emu_start(0x400000, 0x400000 + len(shellcode))
```

- `UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC` 组合出权限；`UC_PROT_ALL` 是三者全开 ✅。
- 映射粒度 4KB：`mem_map(0x401000, 0x100)` 会报 `UC_ERR_ARG`（大小非对齐）。用 `(size + 0xFFF) & ~0xFFF` 补齐 ✅。
- 后续扩写同一块区域要用 `mem_map` 覆盖新页，或 `mem_protect` 改权限；**不能**用 `mem_write` 越界写未映射页 ✅。
- 寄存器常量在 `unicorn.x86_const`（`UC_X86_REG_RAX`/`RCX`/.../`RIP`/`RFLAGS`/`FS_BASE`/`GS_BASE`）✅。
- `uc.context_save()` / `uc.context_restore()` 可以在 `Uc` 实例间搬上下文，适合「同一函数多输入」的批量求解 ✅。

### Hook 全家桶：CODE / MEM / INTR / INSN

```python
def on_code(uc, address, size, user_data):        # Unicorn >= 1.0.2 签名（无 mu 首参）
    print(hex(address), size)

uc.hook_add(UC_HOOK_CODE, on_code, user_data=None, begin=0x400000, end=0x400100)
```

| Hook 类型 | 回调签名（2.x） | 典型用途 |
| --- | --- | --- |
| `UC_HOOK_CODE` | `(uc, address, size, user_data)` | 逐指令日志、断点式停表、跳过指令 ✅ |
| `UC_HOOK_BLOCK` | `(uc, address, size, user_data)` | 基本块级跟踪，比 CODE 快 ✅ |
| `UC_HOOK_MEM_READ` / `_WRITE` | `(uc, access, address, size, value, user_data)` | 监控解密写点、捕获明文 ✅ |
| `UC_HOOK_MEM_UNMAPPED` | `(uc, access, address, size, value, user_data)` | 惰性映射（返回 `True` 表示已处理并继续）✅ |
| `UC_HOOK_MEM_FETCH_UNMAPPED` | 同上 | 跳飞后补救/诊断 ✅ |
| `UC_HOOK_INTR` | `(uc, intno, user_data)` | `int 0x80`/`int 3` 语义自定义 ✅ |
| `UC_HOOK_INSN` | `(uc, user_data)` | 只对指定指令生效：`syscall`、`cpuid`、`in/out` ⚠️需实测（需额外传指令 id） |

`UC_HOOK_INSN` 必须带上指令 id，并且要写在 `hook_add` 的最后一个位置参数：

```python
def hook_syscall(uc, user_data):
    rax = uc.reg_read(UC_X86_REG_RAX)
    if rax == 1:                     # write
        pass
    uc.reg_write(UC_X86_REG_RAX, 0)  # 返回值

uc.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
```

（`begin=1, end=0` 表示全地址范围；`UC_X86_INS_SYSCALL` 来自 `unicorn.x86_const` ✅。）

### emu_start 语义与停止条件

```python
uc.emu_start(begin, until, timeout=0, count=0)
```

- 执行从 `begin` 开始，**`until` 处的那条指令不会被执行**——它是「栅栏」，到点即返回 ✅。这是最常被误解的一条：想让 `until` 的指令执行，就把 `until` 设成它的下一条地址。
- `timeout` 单位是微秒；`count` 是指令条数上限。两者都是「软保护」，触发后抛 `UcError(UC_ERR_TIMEOUT)` / 正常返回（依版本）⚠️需实测。
- 从 Hook 里抛出的 Python 异常会穿透 `emu_start`，是「命中即停」的常用手法：在 `UC_HOOK_CODE` 里判断到达目标地址就 `raise` 一个自定义异常，比猜 `until` 更灵活 ✅。
- 死循环兜底：`count` 设成 100 万 + `timeout` 设 10 秒，两者都设，避免单靠一个 ✅。

### 未映射内存与惰性映射

`UC_HOOK_MEM_UNMAPPED` 是「跑不起来的二进制」的头号救星：目标代码访问了没映射的栈/堆/PEB 页时，回调里按页补齐映射并返回 `True`，模拟继续 ✅。

```python
def hook_unmapped(uc, access, address, size, value, user_data):
    page = address & ~0xFFF
    try:
        uc.mem_map(page, 0x1000, UC_PROT_ALL)
    except UcError:
        return False
    return True
```

注意：无条件映射会把「真正的 bug」也吞掉，调试阶段应先在回调里打印 `access`/`address`，确认是「栈越界」「TEB 访问」还是「代码跳飞」再决定放行 ✅。

### 指令不支持：syscall / cpuid / rdtsc / xgetbv

Unicorn 只做 CPU 语义，不做系统调用语义。凡是「依赖内核或硬件状态」的指令都得自己接线：

| 指令 | 不处理的后果 | 处理方式 |
| --- | --- | --- |
| `syscall` | `UC_ERR_INSN_INVALID` ✅ | `UC_HOOK_INSN` + `UC_X86_INS_SYSCALL`，按 `rax` 分支写返回值 ✅ |
| `int 0x80` | 触发 `UC_HOOK_INTR`，未注册则报错 ✅ | `UC_HOOK_INTR` 里按 `eax` 模拟 ✅ |
| `cpuid` | 未 hook 时报错或返回全 0 ⚠️需实测 | `UC_HOOK_INSN` + `UC_X86_INS_CPUID`，填 `eax/ebx/ecx/edx` ✅ |
| `rdtsc` | 返回同一个值，可能触发反模拟分支 ✅ | hook 成递增计数器，或让两次读差值足够大 ✅ |
| `xgetbv` | 报错（部分版本直接不支持）⚠️需实测 | hook 返回 `eax=7`（SSE/AVX 启用位）✅ |
| `in`/`out` | 报错 | hook + `UC_X86_INS_IN`/`_OUT` ⚠️需实测 |

### 装载 PE / Shellcode：把镜像摆到内存里

最小装载器要做的四件事：按 `SizeOfImage` 映射、按节区 `PointerToRawData/VirtualSize` 拷贝、写入 `ImageBase` 处的头、忽略重定位（按原始 `ImageBase` 展开即可，绝大多数样本不依赖 ASLR）✅。

```python
import pefile
pe = pefile.PE(path)
base = pe.OPTIONAL_HEADER.ImageBase
size = pe.OPTIONAL_HEADER.SizeOfImage
uc.mem_map(base, (size + 0xFFF) & ~0xFFF)
uc.mem_write(base, pe.header[:0x400])                 # 头部
for s in pe.sections:                                  # 节区
    va = base + s.VirtualAddress
    uc.mem_write(va, s.get_data())
uc.reg_write(UC_X86_REG_RIP, base + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
```

IAT 的处理有两种：一是「把 IAT 里每个函数指针改写到一块自己映射的 stub 区」，在 `UC_HOOK_CODE` 里识别 stub 地址回填返回值（可控、可观测，推荐 ✅）；二是「直接映射一张写满 `ret` 的页」当所有导入函数，适合「只关心副作用前的寄存器」的场景 ⚠️需实测（`ret` 直接返回会破坏调用者期待的返回值）。

## 攻击链与解题流程

### Step 1 判定可否模拟：画出「状态-指令」边界

**目的**：确认这段代码的输入输出都能用「寄存器 + 内存」表达，没有必须在真实系统里完成的副作用（文件、图形、网络）。
**命令**：`objdump -d -M intel` 或 Capstone 反汇编目标函数；统计 `call` 目标数量与 `syscall` 数量。
**前提**：已定位到目标函数（如 `check`、`decrypt`、VM `handler`）。
**失败分支**：`call` 目标全是导入 API 且 API 返回值参与关键判断 → 需要先补 API 桩；副作用不可省（例如要读真实注册表）→ 放弃纯模拟，改混合调试。

### Step 2 摆内存：栈、数据、代码三段分开

**目的**：给每段独立权限，方便用 `UC_HOOK_MEM_WRITE` 只盯数据段。
**命令**：`mem_map(CODE, 0x10000, UC_PROT_READ|UC_PROT_EXEC)`、`mem_map(DATA, 0x10000, UC_PROT_ALL)`、`mem_map(STACK, 0x20000, UC_PROT_ALL)`，`rsp` 指到栈顶且 16 字节对齐（x64 SysV/Windows 都要求调用前 `rsp % 16 == 8` 或 0，依 ABI）✅。
**前提**：知道目标函数用的缓冲区大小（不够就给 4MB 图省事）。
**失败分支**：`UC_ERR_WRITE_UNMAPPED` → 补数据段；`UC_ERR_READ_UNMAPPED` 且地址像 `fs:[0x30]` → 走 TEB 处理（见变体）。

### Step 3 接线：给不确定的指令打 Hook

**目的**：让「模拟器不认」的指令变成可控分支。
**命令**：`hook_add(UC_HOOK_INSN, cb, None, 1, 0, UC_X86_INS_SYSCALL)`；`hook_add(UC_HOOK_MEM_UNMAPPED, cb)`；`hook_add(UC_HOOK_CODE, cb, begin=..., end=...)`。
**前提**：Step 1 已列出所有可疑指令。
**失败分支**：Hook 里改寄存器不生效 → 检查是否改错位置（`syscall` 的返回值写到 `rax`，`int 0x80` 写到 `eax`）；Hook 里再 `emu_start` → 不允许重入，会报错 ⚠️需实测。

### Step 4 跑并采样：把结果从内存里捞出来

**目的**：得到明文/密钥/中间态，而不是「跑完了」。
**命令**：`hook_add(UC_HOOK_MEM_WRITE, cb, begin=DATA, end=DATA+size)` 里记录 `(address, size, value)`；跑完后 `mem_read` 输出缓冲区。
**前提**：知道输出落在哪个段（栈上返回值、调用者缓冲区、全局变量）。
**失败分支**：缓冲区里是密文 → 说明只跑了「第一层」，把 `emu_start` 的 `begin` 后移到第二段解密入口；写出全 0 → 检查是否 `until` 提前命中（`until` 不执行本身）。

### Step 5 与真实环境对拍

**目的**：排除「模拟器能跑但语义不对」的假阳性（最常见的是 ABI 对齐、`rsp` 初值、未初始化寄存器）。
**命令**：同一输入在真实调试器（或 Frida hook）里取一次输出，与模拟结果 diff。
**前提**：样本能在本机运行。
**失败分支**：模拟结果稳定但错了 → 逐个寄存器对比入口状态；只有当「入口寄存器完全相同」时结果差异才是模拟器的问题 ✅。

## 常见变体与绕过

- **TEB/PEB 访问**：`fs:[0x30]` 指向 PEB。做法是映射一页当 TEB，`reg_write(UC_X86_REG_FS_BASE, teb_addr)`，并在 PEB 偏移处写入 `BeingDebugged=0`、`NtGlobalFlag=0` ✅。
- **反模拟的 `rdtsc`**：把两次读的差值做判断。hook 成「每次 +0x1000」，或直接在 `UC_HOOK_CODE` 里改 `rax/rdx` ✅。
- **SEH / 异常流**：模拟器不实现 SEH 派发。遇到 `int 3`/除零就当「信号」处理：`UC_HOOK_INTR` 里手工跳到 handler 地址 ⚠️需实测。
- **多架构**：`UC_ARCH_ARM` + `UC_MODE_THUMB` 时函数指针最低位为 1，`emu_start` 前要 `addr & ~1`，但 `begin` 的 thumb 语义需按版本确认 ✅。
- **VM 保护（VMProtect/Themida 一类）**：不建议整段模拟，只把「handler 分派循环」模拟出来做符号执行；真正的难点是 handler 语义表。
- **壳的解密 stub**：只模拟「从入口到第一层解密的跳跃」，得到解密后的节区数据后落盘，再交回 IDA 静态分析——这是最省时间的用法 ✅。
- **跑不起来时的兜底顺序**：先补映射（UNMAPPED）→ 再补指令（INSN）→ 再补 API 桩 → 最后才怀疑架构/位数。

## 工具与脚本模板

### 依赖与版本

| 依赖 | 版本 | 用途 | 状态 |
| --- | --- | --- | --- |
| unicorn | 2.x | 模拟执行核心 | ✅ |
| capstone | 5.x | Hook 里反汇编辅助定位 | ✅ |
| pefile | 2023+ | PE 装载（节区/基址/IAT） | ✅ |
| keystone | 0.9.2+ | 需要注入补丁指令时用（可选） | ⚠️需实测 |

### 模板 A：跑一个自包含的解密函数

```python
#!/usr/bin/env python3
"""emu_decrypt.py —— 把一段机器码摆进 Unicorn，跑到 ret 为止并抓输出
用法: python3 emu_decrypt.py blob.bin 0x401000 0x402000
"""
import sys, struct
from unicorn import *
from unicorn.x86_const import *

CODE, DATA, STACK = 0x400000, 0x500000, 0x700000
CODE_SZ, DATA_SZ, STACK_SZ = 0x10000, 0x40000, 0x40000

class Done(Exception):
    pass

def run(code_bytes, entry=CODE, ret_addr=0xDEAD0000):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(CODE, CODE_SZ, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(DATA, DATA_SZ, UC_PROT_ALL)
    uc.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
    uc.mem_write(CODE, code_bytes)
    uc.reg_write(UC_X86_REG_RSP, STACK + STACK_SZ - 0x1000)  # 16 字节对齐
    uc.mem_write(STACK + STACK_SZ - 0x1000, struct.pack('<Q', ret_addr))

    writes = []
    def on_code(uc, address, size, ud):
        if address == ret_addr:            # 回到"调用者"即视为函数返回
            raise Done()

    def on_write(uc, access, address, size, value, ud):
        writes.append((address, size, value))

    uc.hook_add(UC_HOOK_CODE, on_code, begin=ret_addr, end=ret_addr + 1)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=DATA, end=DATA + DATA_SZ)

    try:
        uc.emu_start(entry, ret_addr, timeout=5_000_000, count=20_000_000)
    except Done:
        pass
    except UcError as e:
        print('uc error:', e, 'rip=', hex(uc.reg_read(UC_X86_REG_RIP)))

    rax = uc.reg_read(UC_X86_REG_RAX)
    return rax, writes, uc

if __name__ == '__main__':
    blob = open(sys.argv[1], 'rb').read()
    rax, writes, uc = run(blob)
    print('ret=', hex(rax), 'writes=', len(writes))
    print('data:', uc.mem_read(DATA, 64).hex())
```

### 模板 B：给 syscall / 未映射内存接线的最小骨架

```python
from unicorn import *
from unicorn.x86_const import *

def make_uc(code=b''):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x400000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x800000, 0x40000, UC_PROT_ALL)   # stack
    if code:
        uc.mem_write(0x400000, code)
    uc.reg_write(UC_X86_REG_RSP, 0x800000 + 0x3F000)

    def hook_syscall(uc, ud):
        n = uc.reg_read(UC_X86_REG_RAX)
        if n == 0:        # read
            uc.reg_write(UC_X86_REG_RAX, 0)
        elif n == 1:      # write
            addr = uc.reg_read(UC_X86_REG_RSI)
            ln = uc.reg_read(UC_X86_REG_RDX)
            print('write:', uc.mem_read(addr, ln))
            uc.reg_write(UC_X86_REG_RAX, ln)
        else:
            uc.reg_write(UC_X86_REG_RAX, 0)

    def hook_unmapped(uc, access, address, size, value, ud):
        uc.mem_map(address & ~0xFFF, 0x1000, UC_PROT_ALL)
        return True

    uc.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_unmapped)
    return uc
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 以为 `until` 会执行 | 少跑最后一条指令，结果差一 | 把 `until` 设成下一条指令地址，结果应与真实一致 |
| `mem_map` 大小/地址非 4KB 对齐 | `UcError: Invalid argument` | 打印 `hex(size & 0xFFF)`，必须为 0 |
| Unicorn 1.x/2.x Hook 签名混用 | `TypeError: 回调参数个数不对` | 数回调参数：2.x 无 `mu` 首参，`UC_HOOK_CODE` 是 4 参 |
| 忘了设 `rsp` | 第一次 push 就 `UC_ERR_WRITE_UNMAPPED` | 打印 `rsp` 是否落在已映射栈区间内 |
| 栈未 16 字节对齐 | 函数里 SSE 指令 `movaps` 崩 / 数据错 | `rsp % 16` 应为 8（刚 call 进来）或 0（调用方） |
| `syscall` 未 hook | `UC_ERR_INSN_INVALID`，`rip` 停在 `0f 05` | 打印出错 `rip` 的 2 字节，是 `0f05` 就接线 |
| 无限循环 | `emu_start` 挂死 | 同时设 `count` 与 `timeout`，先小后大 |
| 读未初始化寄存器 | 结果不稳定、不可复现 | 入口把所有通用寄存器显式清零后重跑 |
| 装载 PE 忘记写头部 | 访问 `[ImageBase+0x3C]` 崩 | 检查 `mem_read(base, 0x400)` 是否非全 0 |

## 进阶方向

- 用 `UC_HOOK_CODE` + Capstone 做「执行轨迹 + 基本块覆盖」的轻量 trace，喂给符号执行（angr 的 `SimOS` 或自写 z3 编码）。
- 把「函数级模拟」升级成「模块级模拟」：装载完整 PE + API 桩表，就能跑通带 `malloc`/`strlen` 的校验函数。
- 批量求解：对 `check(flag[i])` 逐字节判断的函数，在同一个 `Uc` 上 `context_save/restore` 循环 256 次，比重复建实例快一个数量级 ✅。
- 与 Frida/Qiling 对比：Qiling 自带完整 OS 语义（syscall、文件系统），适合「跑得起来但很重」的场景；Unicorn 适合「语义自定义、只关心寄存器」的场景。
- 注意反模拟的商业工具（VMProtect 2.x/3.x）会主动检测 `cpuid`/`rdtsc` 异常，纯模拟往往在第二轮分派就失败，此时应转「真机 + 硬件断点」路线。

## 参考来源

1. Unicorn 官网 — https://www.unicorn-engine.org/（访问于 2026-12-05）
2. Unicorn 源码与 Python 绑定（`bindings/python`）— https://github.com/unicorn-engine/unicorn（访问于 2026-12-05）
3. Unicorn 官方 API 文档 — https://unicorn-engine.org/docs/（访问于 2026-12-05）
4. Unicorn 示例集（`samples/`，含 syscall 与 hook 用法）— https://github.com/unicorn-engine/unicorn/tree/master/samples（访问于 2026-12-05）
5. Capstone 反汇编引擎 — https://www.capstone-engine.org/（访问于 2026-12-05）
6. pefile 文档 — https://github.com/erocarrera/pefile（访问于 2026-12-05）
7. Microsoft PE Format 规范 — https://learn.microsoft.com/en-us/windows/win32/debug/pe-format（访问于 2026-12-05）
8. Qiling 框架（带 OS 语义的模拟对照方案）— https://github.com/qilingframework/qiling（访问于 2026-12-05）
9. angr 符号执行框架 — https://angr.io/（访问于 2026-12-05）
