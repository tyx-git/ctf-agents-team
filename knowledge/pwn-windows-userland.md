---
title: CTF Pwn - Windows 用户态漏洞利用
categories: ["pwn"]
topics:
  - windows pwn
  - PE format
  - x64 calling convention
  - SEH
  - CFG
  - LFH
  - ROP on Windows
signals:
  - ".exe"
  - PE32
  - kernel32
  - ntdll
  - VirtualProtect
  - SEH
  - stack cookie
  - CFG
  - x64dbg
load_when: 附件是 Windows PE（.exe/.dll）或 pwn 题运行在 Wine/Windows 环境，需要按 PE 加载、x64 调用约定与 Windows 缓解机制构造利用。
---

# CTF Pwn - Windows 用户态漏洞利用

> **适用版本**: Windows 10/11 x64, Server 2019+, Visual Studio 2019–2022, MinGW-w64 10+, Wine 8+
> **最后更新**: 2026-11-28
> **覆盖**: PE 结构与加载、x64 ABI、GS/ASLR/DEP/CFG/SEH 缓解、栈溢出与 ROP、LFH 堆、异常利用、Wine 调试
> **参考**: Microsoft PE/COFF 规范、x64 调用约定、CFG 文档、Corelan 教程、x64dbg、PE-bear

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [PE 结构与加载](#pe-结构与加载)
  - [x64 调用约定与栈帧](#x64-调用约定与栈帧)
  - [Windows 缓解机制](#windows-缓解机制)
  - [栈溢出与 ROP](#栈溢出与-rop)
  - [堆与 LFH](#堆与-lfh)
  - [SEH/VEH 与异常](#sehveh-与异常)
  - [常见题型拆解](#常见题型拆解)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Windows pwn 在 CTF 里占比不高，但一旦出现，工具链和 glibc 完全不同：没有 `pwntools` 的 `ELF` 语义，没有 `system("/bin/sh")`，栈上多了返回地址校验（GS），调用约定也不同。先确认“是不是 PE、跑在哪、开了什么缓解”。

五分钟内做完：

1. `file`/`xxd` 看 `MZ`/`PE\0\0`，确认 PE32/PE32+。
2. 看导入表：`kernel32.dll`、`ntdll.dll`、`msvcrt.dll`；有没有 `VirtualProtect`、`LoadLibraryA`、`WinExec`。
3. 用 `checksec`（pwntools 支持 PE）或 `winchecksec` 看 GS/ASLR/DEP/CFG/SEH。
4. 确认运行环境：原生 Windows、Wine、还是题目给了 `docker` + `wine`；远程通常走 `nc` 连一个 Windows 服务。
5. 找输入点：`recv`/`ReadFile`/`scanf` 到栈缓冲区，或文件解析。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `MZ` + `PE\0\0` | Windows PE | 用 PE 工具分析导入/节表 |
| 导入 `VirtualProtect` | 可能预期 ROP 改内存权限 | 找 gadget 调它 |
| 有 `__security_check_cookie` | GS 开启 | 先泄露 canary |
| 无重定位/固定基址 | ASLR 关闭 | 直接硬编码地址 |
| 导入 `SetUnhandledExceptionFilter` | SEH 相关 | 看异常处理链 |
| 只有 `msvcrt` 无 `kernel32` | 精简导入 | 从 PEB 找模块 |
| 运行在 Wine 下 | 行为接近 Windows 但有差异 | 本地用 Wine + winedbg 验证 |

## 核心知识点

### PE 结构与加载

PE 文件由 DOS 头、NT 头（`IMAGE_NT_HEADERS`）、节表、节数据组成。关键字段：

- `ImageBase`：首选加载基址，ASLR 开启时会被重定位。
- `AddressOfEntryPoint`：RVA，不是文件偏移。
- 导入表（`.idata`）：`IMAGE_IMPORT_DESCRIPTOR` 数组，指向 `INT`/`IAT`。
- 重定位表（`.reloc`）：ASLR 下修正绝对地址。
- 节权限：`.text` 通常是 `RX`，`.data` 是 `RW`，栈/堆 `RW` 不可执行（DEP）。

与 ELF 的差异：PE 没有 PLT/GOT 的懒绑定语义，IAT 在加载时由 loader 填好；函数地址是“基址 + RVA”。CTF 里常见“给你一个 DLL + 一个 loader”，或题目直接跑 `.exe` 服务。

### x64 调用约定与栈帧

Windows x64 使用 **Microsoft x64 calling convention**：

| 参数 | 位置 |
|---|---|
| 第 1 个 | RCX |
| 第 2 个 | RDX |
| 第 3 个 | R8 |
| 第 4 个 | R9 |
| 第 5+ 个 | 栈上（`[rsp+0x20]` 起） |

调用者负责分配 0x20 字节的 **shadow space**，并在调用后清理栈。与 System V 的关键差异：

- 没有 `rdi/rsi` 传参；
- 栈上前 0x20 字节是“影子空间”，不是返回地址；
- 返回地址紧跟在影子空间之后（进入函数时 `[rsp]` 是返回地址）；
- 栈对齐 16 字节，`call` 压入 8 字节返回地址后 `rsp % 16 == 8`。

写 ROP 时，`ret` 到 gadget 后栈布局要按这个约定摆参数，否则 `VirtualProtect` 之类调用会崩。

### Windows 缓解机制

| 机制 | 作用 | 绕过思路 |
|---|---|---|
| GS (stack cookie) | 返回地址前放 cookie，函数尾校验 | 泄露 cookie；或改异常处理路径不校验 |
| ASLR | 模块基址随机 | 泄露模块地址；用未 ASLR 的模块 |
| DEP/NX | 栈堆不可执行 | ROP 调 `VirtualProtect` 改页权限 |
| CFG | 间接调用目标校验 | 调合法函数入口；改 IAT 到已注册地址 |
| SEHOP | 异常链完整性 | 不走 SEH；或用合法 handler |
| ACG | 禁止动态代码 | 纯 ROP；不落地 shellcode |
| CET (Win11) | 影子栈 | 老系统/关闭时可用；否则只能做数据攻击 |

CTF 里最常见组合：`GS + DEP + ASLR`，无 CFG。利用路径是“泄露 canary/基址 → 覆盖返回地址 → ROP 调 `VirtualProtect` → 跳 shellcode”，或直接 ROP 调 `WinExec("cmd /c ...")`。

### 栈溢出与 ROP

典型漏洞：`strcpy`/`gets`/`ReadFile` 到固定栈缓冲区。覆盖布局：

```
[ buffer ][ canary ][ saved rbp ][ return address ][ shadow space ][ args ... ]
```

GS 开启时，canary 在 `rbp-8` 附近，`__security_check_cookie` 会比较；泄露方式：

- 格式化字符串/越界读；
- 程序自己打印栈内容；
- 部分覆盖低字节（canary 最低字节为 0，可爆破 1/256）。

ROP 要点：

1. 找 `pop rcx; ret`、`pop rdx; ret`、`pop r8; ret`、`pop r9; ret`（或 `mov` gadget）。
2. 调 `VirtualProtect(shellcode_addr, size, PAGE_EXECUTE_READWRITE=0x40, &old)`，第 4 参数需要可写地址（`.data` 或栈）。
3. 返回 shellcode 地址。
4. 若目标函数是 `WinExec(cmd, SW_SHOW)`，只需 RCX 指向命令字符串、RDX=1。

注意 `ret` 对齐：Windows 的 `ret` 后有 `int3` 填充也无所谓，但调用 API 前栈要 16 字节对齐，否则某些 API 内部 `movaps` 崩溃。

### 堆与 LFH

Windows 用户态堆有两层：NT Heap（`RtlAllocateHeap`）与 LFH（Low Fragmentation Heap）。LFH 用于小对象，按 size class 分桶，free 后不立即合并，UAF 窗口较大。

关键点：

- 堆块头（`_HEAP_ENTRY`）在用户数据之前，含 size/flags；
- LFH 的 free list 编码随版本变化（Win10 后有 `Heap->Encoding`）；
- 溢出堆块会破坏下一个块头，`RtlFreeHeap` 时可能触发 `HEAP CORRUPTION DETECTED`；
- 段堆（Segment Heap）在 Win10 1809+ 用于部分进程，结构与 NT Heap 不同。

CTF 里的堆题多数仍是“UAF + 对象虚表/函数指针”，直接改对象内容比打堆元数据稳。

### SEH/VEH 与异常

SEH 是线程栈上的异常处理链，`EXCEPTION_REGISTRATION_RECORD` 结构：

```c
struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
};
```

栈溢出覆盖 `Next`/`Handler` 后触发异常，可劫持控制流。现代 Windows 有 SafeSEH/SEHOP，仅允许已注册 handler 或校验链完整性。VEH（向量化异常处理）是进程级链表，`AddVectoredExceptionHandler` 注册，攻击面类似但校验更少。

利用条件：能触发异常（除零、非法访问）、能覆盖 handler 指针、目标模块未开 SafeSEH。绕过：跳到 `ntdll` 的合法 gadget，或改 `Handler` 为 `pop pop ret` 走 SEH 链。

### 常见题型拆解

- **栈溢出 + ROP**：给 `ReadFile` 到栈，GS 开启，需泄露 canary；最终 `VirtualProtect` + shellcode。
- **格式化字符串**：Windows 的 `printf` 在 `msvcrt`，`%n` 可用；改返回地址或 IAT。
- **DLL 劫持**：题目给 exe + 缺失 DLL，放同名恶意 DLL 被加载。
- **堆 UAF**：菜单题，对象含虚表指针，重占后劫持。
- **Wine 题**：Linux 上跑 PE，`/proc/self/maps` 可读，调试更方便。

## 攻击链与解题流程

### Step 1：确认 PE 与运行环境

```bash
file ./chall.exe
python -c "from pwn import *; e=ELF('./chall.exe') if False else None"
# 或
objdump -x ./chall.exe | head -50
```

确认是原生 Windows 还是 Wine；远程服务通常是 `nc host port`，交互协议与 Linux pwn 相同。

### Step 2：列出导入与缓解

用 `PE-bear`/`rabin2 -I`/`winchecksec` 看 GS/ASLR/DEP/CFG。用 `objdump -d` 找 `__security_check_cookie`、`VirtualProtect` 的调用点。

### Step 3：定位溢出偏移

`pattern_create`/`pattern_offset`（pwntools 的 cyclic）找返回地址偏移；注意 shadow space 与 canary 的位置。GS 开启时先确认 canary 是否可泄露。

### Step 4：泄露地址

Windows 的模块基址可通过“未初始化栈/堆读取”、格式化字符串、或程序回显获得。拿到任意一个模块地址后，用 PE 的导出表算 `kernel32`/`ntdll` 基址。

### Step 5：构造 ROP

先找 gadget，再摆参数：

```python
rop = ROP(pe)
rop.call(pe.symbols['VirtualProtect'], [shellcode_addr, 0x1000, 0x40, writable_addr])
rop.call(shellcode_addr)
```

pwntools 的 `ROP` 对 PE 支持有限，多数时候手写 gadget 链更可靠。

### Step 6：远程验证

Wine 下本地跑通后再打远程；远程可能没有 `cmd.exe` 权限，优先读 flag 文件而不是弹 shell。

## 常见变体与绕过

- **CFG 开启**：只调已注册函数，或改 IAT 到合法函数；用 `RtlVirtualUnwind` 等合法入口。
- **ACG 开启**：不能执行新代码，纯 ROP 调 `WinExec`/`CreateProcess`。
- **CET 影子栈**：`ret` 被校验，需改数据（IAT/虚表）而非返回地址。
- **x86 (32 位)**：参数走栈，`ret` 链更简单；SEH 利用更常见。
- **.NET/Java 托管**：漏洞在 IL/字节码层，见 `knowledge/reverse-dotnet-unity.md`。
- **驱动/内核**：见 `knowledge/kernel-pwn.md` 的 Windows 内核部分（若有）。

## 工具与脚本模板

```bash
# 1. PE 信息
file chall.exe
objdump -x chall.exe | grep -E "ImageBase|AddressOfEntryPoint|DLL Name"
rabin2 -I chall.exe
winchecksec chall.exe

# 2. gadget
ROPgadget --binary chall.exe --only "pop|ret"
ropper --file chall.exe --search "pop rcx"

# 3. Wine 调试
wine chall.exe
winedbg chall.exe
```

```python
# 4. 栈溢出模板（pwntools, PE）
from pwn import *
context.binary = pe = ELF('./chall.exe')
context.log_level = 'debug'

io = remote('127.0.0.1', 1337)
payload  = b'A' * 0x40          # buffer
payload += p64(canary)          # 泄露得到
payload += p64(0)               # saved rbp
payload += p64(pe.symbols['gadget_pop_rcx'])
# ... 摆 VirtualProtect 参数 ...
io.sendline(payload)
io.interactive()
```

```python
# 5. 从导出表找 kernel32 基址（示意）
from pwn import *
pe = ELF('./chall.exe')
kernel32 = pe.libs.get('kernel32.dll')  # 仅当 pwntools 解析到
```

```bash
# 6. shellcode 生成
msfvenom -p windows/x64/exec CMD="cmd.exe /c type flag.txt" -f python
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 覆盖返回地址后崩溃在 `__security_check_cookie` | GS 开启且 canary 错 | 先泄露 canary，或找不校验的路径 |
| ROP 调 API 崩溃在 `movaps` | 栈未 16 字节对齐 | 加一个 `ret` 调整 |
| `VirtualProtect` 返回 0 | 参数顺序/权限错 | 检查 RCX/RDX/R8/R9 与第 4 参数地址 |
| Wine 下成功、Windows 失败 | 堆/异常行为差异 | 用目标系统验证，别只信 Wine |
| 找不到 `system` | PE 没有该符号 | 用 `WinExec`/`CreateProcess` |
| shellcode 不执行 | DEP 未关 | 先 `VirtualProtect` 改页权限 |
| 远程无回显 | 服务只读 flag 不弹 shell | 直接构造读文件 ROP |

验证：先确认偏移与 canary，再确认 gadget 地址在目标模块内，最后本地 Wine + 远程双验证。

## 进阶方向

- Windows 内核驱动漏洞（`HEVD` 风格）与 IOCTL 模糊测试。
- CFG/CET 下的数据导向攻击（IAT、虚表、`SetUnhandledExceptionFilter`）。
- 段堆（Segment Heap）与 `RtlHeap` 内部结构。
- 浏览器/Office 解析器的 Windows 利用链。
- 用 `angr` 对 PE 做符号执行找溢出路径。

## 参考来源

- [PE Format (Microsoft)](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) — 访问于 2026-11-28
- [x64 software conventions](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions) — 访问于 2026-11-28
- [Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) — 访问于 2026-11-28
- [VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) — 访问于 2026-11-28
- [Corelan 教程 Part 3 (SEH)](https://www.corelan.be/index.php/2009/07/25/writing-buffer-overflow-exploits-a-tutorial-part-3/) — 访问于 2026-11-28
- [x64dbg](https://github.com/x64dbg/x64dbg) — 访问于 2026-11-28
- [PE-bear](https://github.com/hasherezade/pe-bear) — 访问于 2026-11-28
- [pwntools 文档](https://docs.pwntools.com/en/stable/) — 访问于 2026-11-28
