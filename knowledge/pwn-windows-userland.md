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

> **适用版本**: Windows 10/11 x64（含 24H2 的 CET 用户态影子栈）、Server 2019+、VS 2019–2022、MinGW-w64 10+、Wine 8–10
> **最后更新**: 2026-12-14
> **覆盖**: PE 加载与 IAT/重定位、x64 调用约定与 shadow space、GS cookie、CFG/RFG/CET 与 endbr64、x64 表驱动 SEH、LFH 堆与 _HEAP_ENTRY、Windows ROP 与 gadget 搜索、Wine 调试
> **参考**: Microsoft PE/COFF 规范、x64 软件约定、Control Flow Guard 文档、Corelan 教程、mona、ropper、x64dbg
> **边界**: Windows 内核驱动与池利用见 `knowledge/pwn-windows-kernel.md`；.NET 托管层逆向见 `knowledge/reverse-dotnet-unity.md`

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 附件形态

| 形态 | 判据 | 路线 |
| --- | --- | --- |
| 原生 PE exe | `file` 显示 `PE32+ executable (console) x86-64` | 直接逆向 + 利用 |
| PE + 外部 dll | 目录里有 `*.dll`、`*.lib` | 看导入表找攻击面 |
| Wine 运行 | 题目给 `run.sh` 里 `wine` | 本地复现 + winedbg |
| 带符号 pdb | 有 `.pdb` 或 `strings` 有函数名 | 直接定位函数 |
| .NET 程序 | `strings` 有 `mscorlib`/`BSJB` | 转 .NET 逆向 |
| 驱动 `.sys` | `file` 显示 `PE32+ native` | 转内核题 |

### 首轮命令

```bash
file chall.exe
strings -a chall.exe | grep -E "\.pdb|MSVCR|KERNEL32|ntdll|FLAG|Correct" | head
winchecksec chall.exe 2>/dev/null || python3 -c "from pwn import *; e=ELF('chall.exe')" 2>/dev/null
```

```powershell
# Windows 上有 Visual Studio 时
dumpbin /headers chall.exe | findstr /i "DllCharacteristics"
dumpbin /imports chall.exe | findstr /i "VirtualProtect system"
```

### 缓解机制速查

| 机制 | 检测点 | 影响 |
| --- | --- | --- |
| ASLR | `DllCharacteristics` 的 `DYNAMIC_BASE`(0x40) | 需泄露模块基址 |
| DEP | `NX_COMPAT`(0x100) | 栈不可执行，需 ROP |
| GS | 函数序言有 `__security_cookie` | 覆盖返回地址前先过 cookie |
| CFG | `GuardCFCheckFunctionPointer` 非零 | 间接调用目标受限 |
| RFG/CET | `UserShadowStack`、`endbr64` | 返回地址/间接跳转受限 |
| SEH | x64 用 `.pdata` 表 | 不能直接覆盖 handler |
| LFH | 堆块头 `_HEAP_ENTRY` | 堆溢出要考虑随机化 |

`**为什么这么排**`：这张表按「PE 头 → 数据目录 → 运行时行为」排列，前两项只看文件就能确定，第三列才是利用时的影响。实际做题时先跑 `winchecksec` 一次性拿到全部结论，再回到表里查「哪一项会让我的利用链断掉」；顺序反过来（先写 ROP 再查 CFG）通常会在最后一刻发现 gadget 全被拦。

## 核心知识点

### 1. PE 加载与 IAT/重定位

Windows 加载 PE 分三步：映射节 → 应用重定位（若基址被占）→ 解析导入表填充 IAT。

| 结构 | 位置 | 作用 |
| --- | --- | --- |
| `IMAGE_DOS_HEADER` | 0x00 | `e_lfanew` 指向 NT 头 |
| `IMAGE_NT_HEADERS64` | `e_lfanew` | 文件头 + 可选头（`ImageBase`、`DllCharacteristics`） |
| 节表 | NT 头之后 | `.text`/`.rdata`/`.data`/`.pdata` |
| 导入目录 | 数据目录第 1 项 | `IMAGE_IMPORT_DESCRIPTOR` 数组 |
| 重定位目录 | 第 5 项 | `.reloc`，基址变化时修正绝对地址 |
| 异常目录 | 第 3 项 | `.pdata`，x64 的 `RUNTIME_FUNCTION` 表 |

关键细节：

- **IAT 是「函数指针数组」**：调用 `VirtualProtect` 编译成 `call qword ptr [rip+offset]`，offset 指向 IAT 槽；槽在加载时被填成真实地址。泄露 IAT 里任意一项 = 泄露对应模块基址（`kernel32`/`ntdll` 的导出偏移固定）。
- **`DYNAMIC_BASE` 决定是否 ASLR**：置位才随机化；不置位时 `ImageBase` 就是加载地址，可以直接算 gadget 绝对地址（老题常见）。
- **`/DYNAMICBASE:NO` + `/FIXED`** 的题没有重定位表，`VirtualProtect` 的地址是常量，利用链可以写死。
- **延迟导入（delay-load）** 的 IAT 在第一次调用时才填，泄露时机要注意。
- **导出表**（数据目录第 0 项）给出 `AddressOfFunctions`/`AddressOfNames`/`AddressOfNameOrdinals`，自己解析能拿到 `ntdll` 的 `Nt*` 函数 RVA，配合基址算绝对地址。

PE 解析脚本常犯的错是按 32 位结构读 64 位文件：`IMAGE_NT_HEADERS64` 的可选头是 240 字节，`IMAGE_OPTIONAL_HEADER32` 是 224 字节，偏移全不同。用 `pefile` 库直接读 `pe.OPTIONAL_HEADER.ImageBase` 与 `pe.DIRECTORY_ENTRY_IMPORT` 最省事。

导出表的解析值得单独记：`AddressOfNames` 是 RVA 数组，按字典序排列，`AddressOfNameOrdinals` 给出对应的函数索引，`AddressOfFunctions` 才是 RVA 本身。所以「按名字找函数」要三步：在 `AddressOfNames` 里二分/线性找到名字 → 取同下标的 ordinal → 用 ordinal 索引 `AddressOfFunctions`。很多题把 API 名去掉，只剩序号导入（`IMAGE_ORDINAL_FLAG`），这时要按 `OriginalFirstThunk` 的序号直接查 `AddressOfFunctions`，没有名字可对。

「API hashing」是同类变体：程序不导入名字，而是加载模块后自己算 `djb2`/`crc32` 再比对导出名，运行时动态取函数指针。静态分析时要么还原哈希表（在 `.rdata` 里找一串 4 字节值），要么直接 hook `GetProcAddress` 看它取了什么。看到导入表只有 `LoadLibraryA` + `GetProcAddress` 两个函数，基本就是这种。

### 2. x64 调用约定与 shadow space

Windows x64 只有一种调用约定（`__fastcall` 变体）：

| 位置 | 用途 |
| --- | --- |
| RCX, RDX, R8, R9 | 第 1–4 个整数/指针参数 |
| XMM0–XMM3 | 第 1–4 个浮点参数 |
| 栈 `[rsp+0x20]` 起 | 第 5 个及以后的参数 |
| RAX | 返回值（大对象用隐藏指针 RCX） |
| RBX/RBP/RSI/RDI/R12–R15 | 非易失，被调用者保存 |

**shadow space（home space）** 是 Windows 独有：调用者在栈上预留 32 字节（`0x20`），给被调用者溢出保存 RCX/RDX/R8/R9。也就是说，第 5 个参数在 `[rsp+0x20]`，而不是紧接返回地址。

**16 字节对齐**：函数入口处 `rsp % 16 == 8`（`call` 压入 8 字节返回地址），所以调用者发 `call` 之前 `rsp % 16 == 0`。栈溢出 ROP 时若对齐错了，`movaps` 类指令会崩——这是 Windows ROP 最常见的「链看起来对但一执行就访问冲突」的原因。修法是在链里插一个 `ret`（8 字节）调整奇偶。

**叶子函数**可能不分配 shadow space（编译器优化），但任何调用其他函数的函数一定分配；反汇编里看到 `sub rsp, 0x28`（0x20 home + 8 对齐）就是典型序言。

**参数传递的实际影响**：ROP 调 `VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect)` 时，四个参数全在寄存器：`rcx`=地址、`rdx`=大小、`r8`=`0x40`（`PAGE_EXECUTE_READWRITE`）、`r9`=可写地址。所以 gadget 需求是「pop rcx; ret」「pop rdx; ret」「pop r8; ret」「pop r9; ret」，比 Linux 的 `pop rdi/rsi/rdx` 多一个寄存器，链更长。

**变参函数（`printf` 系）** 还要求 `al` 记录使用的 XMM 寄存器个数：调用前 `xor eax, eax` 是零个浮点参数。ROP 里调 `printf`/`sprintf` 时若 `al` 是垃圾值，函数会把随机数据当浮点参数搬，导致崩溃或输出错乱；链里在 `call` 前插 `xor eax, eax; ret` 能规避。

**栈对齐的实测判断**：在 x64dbg 里断在目标 `call` 前，看 `rsp` 的低 4 位；若是 `0x8`，说明当前在函数入口（返回地址已压栈），调用前应调到 `0x0`。调错时不一定立刻崩——`movaps`/`movdqa` 才触发 `EXCEPTION_ACCESS_VIOLATION`，而普通 `mov` 能容忍，这就造成「本地跑通、偶发崩溃」。

### 3. GS cookie 与栈保护

`/GS` 在函数栈帧里放一个 cookie：

```
push rbp
sub  rsp, 0x40
mov  rax, __security_cookie
xor  rax, rsp                 ; x64：cookie 与当前栈指针异或
mov  [rsp+0x30], rax          ; 存在帧内固定位置
...
mov  rcx, [rsp+0x30]
xor  rcx, rsp
call __security_check_cookie   ; 不等则 __report_gsfailure
```

要点：

- **cookie 是进程级随机值**（`__security_cookie`），但存进栈时与 `rsp` 异或，所以每个栈帧的值不同——直接读栈上 cookie 不能复用，除非同时知道当时的 `rsp`。
- **溢出到返回地址必然覆盖 cookie**，除非溢出长度刚好跳过 cookie 位置（cookie 在局部变量与返回地址之间）。
- **泄露途径**：格式化字符串读栈、越界读（OOB read）读到 cookie、`__security_check_cookie` 之前的异常输出。
- **绕过**：① 不覆盖 cookie（精确偏移）；② 泄露 cookie 与 `rsp` 后重写；③ 攻击异常处理路径（`/GS` 不保护 `__try` 里的某些结构）；④ 改 `__security_cookie` 全局变量（需要任意写）。

CTF 里最常见的是「栈溢出长度可控」：先确定 `offset_to_ret`，若 `offset_to_ret > offset_to_cookie` 就必须处理 cookie；很多题把缓冲区放在 cookie 之前且溢出长度刚好到返回地址，此时 cookie 已被覆盖，程序会走 `__report_gsfailure` 直接终止——这是「本地能打通、远端 502」的常见原因。

`/GS` 分档（`/GS`、`/GS-`、`/GS:partial`）：默认 `/GS` 只保护「有缓冲区且可能被溢出」的函数，叶子函数或没有数组的函数不加 cookie；看到函数没有 `__security_cookie` 不代表整个程序没开 `/GS`，要逐个函数看。`__report_gsfailure` 会调用 `RaiseFailFastException`（异常码 `0xC0000409` 的变体），它不会走你设置的 `SetUnhandledExceptionFilter`——所以「用异常处理接管崩溃」在 GS 失败时无效。

泄露 cookie 的另一条路是**栈上未初始化内存**：题目若把栈缓冲区原样输出（`write`/`send` 整个 buffer），cookie 与返回地址会一起泄出来；此时无需格式化字符串。判断方法是看输出长度是否等于缓冲区声明大小——若等于且末尾有 8 字节随机值，那就是 cookie。

### 4. CFG/RFG、CET 与 endbr64

**CFG（Control Flow Guard）** 在编译期给每个间接调用插入检查：

```
call _guard_check_icall      ; 检查目标是否在合法函数表
call rax                     ; 真正的间接调用
```

合法目标记录在 `IMAGE_LOAD_CONFIG_DIRECTORY` 的 `GuardCFFunctionTable`（位图 + 函数 RVA 列表）。运行时 `_guard_check_icall` 查表，不在表里直接 `__fastfail`（异常码 `0xC0000409`）。

| 字段 | 含义 |
| --- | --- |
| `GuardCFCheckFunctionPointer` | 检查函数指针（通常指向 `ntdll!LdrpValidateUserCallTarget`） |
| `GuardCFFunctionTable` / `Count` | 合法间接调用目标表 |
| `GuardFlags` | `CF_INSTRUMENTED`(0x100)、`CF_FUNCTION_TABLE_PRESENT`(0x400) 等 |
| `GuardRFFlags` | RFG（Return Flow Guard）相关 |

**绕过思路**：

1. **改写 `GuardCFCheckFunctionPointer`**：把检查函数换成 `ret`，后续间接调用不再校验（需要一次任意写，通常先用信息泄露定位）。
2. **只在表内选目标**：CFG 只校验「目标是不是函数入口」，不校验「参数对不对」，所以可以调任意已注册函数（如 `VirtualProtect`、`WinExec`）——这就是「CFG 不防 ROP，只防跳转到任意地址」。
3. **不触发间接调用**：用 `ret` 链（ROP）完全绕开 `call rax`；CFG 不管返回地址。
4. **CET 的 `endbr64`**：开 CET-IBT 后间接跳转目标必须以 `endbr64` 开头，否则 `#CP`；但 ROP 的 `ret` 不受 IBT 限制，受**影子栈（SHSTK）** 限制——Win11 24H2 起用户态可开硬件影子栈，`ret` 与影子栈不匹配会崩。CTF 里遇到 CET 的题通常关掉 SHSTK，或用 `iretq`/异常路径绕过。

**CET 与 CFG 的关系**：CFG 是软件插桩（编译器 + 运行时表），CET 是硬件特性（IBT + SHSTK）。两者可以独立开关；`winchecksec` 会把它们分开报。看到 `endbr64` 只说明编译时开了 IBT 兼容，不代表运行时有影子栈。

**RFG 的现状**：Return Flow Guard 在 Win10 1607 实验后没有大规模启用，`GuardRFFlags` 在绝大多数样本里是 0；它的设计是在每个 `ret` 前检查返回地址是否落在调用者帧的合法范围内，若启用则纯 ROP 的 `ret` 链会失败。CTF 里几乎见不到，但遇到时优先看 `GuardFlags` 的 `RF_INSTRUMENTED`(0x20000) 位。

### 5. x64 的 SEH：表驱动，不是链表

x86 的 SEH 是栈上链表（`EXCEPTION_REGISTRATION_RECORD`），可以覆盖 `handler` 劫持；**x64 没有链表**，异常处理信息在 PE 的 `.pdata` 里：

| 结构 | 位置 | 作用 |
| --- | --- | --- |
| `RUNTIME_FUNCTION` | `.pdata` | 函数起止 RVA + `UnwindInfo` RVA |
| `UNWIND_INFO` | `.xdata` | 栈帧描述、异常 handler |
| `SCOPE_TABLE` | 可选 | `__try/__except` 的过滤函数 RVA |
| `EXCEPTION_POINTERS` | 栈 | 异常码 + `CONTEXT`（寄存器快照） |

影响：

- **不能覆盖 handler**：handler RVA 在只读的 `.pdata`/`.xdata`，不在栈上。
- **可利用的是 `CONTEXT`**：`__except` 过滤器拿到 `EXCEPTION_POINTERS`，若程序把 `ContextRecord` 写回（`RtlRestoreContext`），攻击者控制 `CONTEXT.Rip/Rsp` 就能劫持——但需要先有任意写或栈溢出到 `CONTEXT` 结构。
- **`SetUnhandledExceptionFilter`** 是另一条路：进程级过滤器指针存在 PEB，覆盖它可以在崩溃时执行代码（老技术，现代 Windows 有校验但 CTF 里仍见）。
- **C++ 异常**：`_CxxThrowException` 走 `ThrowInfo`/`FuncInfo`，攻击面是栈上的异常对象与 `catch` 块指针，比 SEH 更复杂，CTF 少见。

看到题目里有 `__try`/`__except` 或 `AddVectoredExceptionHandler`，先判断是「过滤函数里有逻辑漏洞」还是「异常路径能改 CONTEXT」，不要套用 x86 的 SEH 覆盖套路——x64 上必然失败。

**异常分发的顺序**会决定能不能劫持：硬件异常 → `ntdll!KiUserExceptionDispatcher` → 向量化异常处理器（VEH，`AddVectoredExceptionHandler`）→ 栈展开找到 `RUNTIME_FUNCTION` 对应的 `__except` → 最后 `SetUnhandledExceptionFilter`。VEH 在「表驱动 SEH」之前，所以 `AddVectoredExceptionHandler` 注册的处理器能先看到 `EXCEPTION_POINTERS`；若它把 `ContextRecord->Rip` 改了并返回 `EXCEPTION_CONTINUE_EXECUTION`，程序就从新 `Rip` 继续——这正是「异常路径劫持」的入口。

x64 的栈展开依赖 `.pdata` 里的 `UNWIND_INFO`，展开器（`RtlVirtualUnwind`）会把寄存器恢复到调用者状态。如果攻击者能伪造栈帧（栈溢出写入假 `RUNTIME_FUNCTION` 指针不可能，因为表在只读节），展开器会按真实表恢复——所以「伪造异常帧」在 x64 上不可行，能利用的只有 `CONTEXT` 与 VEH 链。

`RaiseException`/C++ 的 `throw` 也走同一条路，但 C++ 的 `ThrowInfo`/`FuncInfo` 在 `.rdata`，攻击面是栈上的异常对象（`_s__ThrowInfo` 指针可被溢出覆盖），这类题通常需要构造「假异常对象 + 合法 `ThrowInfo`」，比 SEH 麻烦得多。

### 6. LFH 堆与 _HEAP_ENTRY

Windows 堆分前端（LFH）与后端（NT 堆）：

| 分配大小 | 走哪条路 | 块头 |
| --- | --- | --- |
| ≤ 16KB | LFH（默认开启） | 8 字节 `_HEAP_ENTRY` |
| > 16KB | NT 堆（`RtlAllocateHeap` 大块） | 同样有 `_HEAP_ENTRY` |

`_HEAP_ENTRY` 的字段（x64，8 字节）：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0x00 | `Size` | 以 16 字节为单位，低位含标志 |
| 0x01 | `Flags` | `ENTRY_BUSY`(0x01) 等 |
| 0x02 | `SmallTagIndex` | 校验字节（与块内容相关） |
| 0x03 | `PreviousSize` | 前一块大小 |
| 0x04 | `UnusedBytes` | 实际使用长度（用于识别溢出） |
| 0x06 | `SegmentOffset` | 子段内偏移（部分版本） |

**LFH 的随机化**：一个 LFH 子段 64KB，按 8 字节粒度分桶；块在子段内的位置随机（`HeapAlloc` 返回的指针不可预测），且子段本身从堆段随机位置分配。这使「堆溢出精确覆盖下一个块头」比 Linux 难，但不是不可能——同尺寸连续分配会落在同一子段，溢出仍能覆盖相邻块的 `_HEAP_ENTRY`。

**经典利用**：

1. **覆盖 `_HEAP_ENTRY.Size` 制造重叠块**：溢出把下一块的 `Size` 改大，`HeapFree` 时把它当大块释放，再分配得到重叠区域。
2. **`UnusedBytes` 校验**：`RtlpValidateHeapEntry` 会检查 `UnusedBytes` 与块内容的一致性，改块头时必须同步改它，否则触发堆校验失败（`STATUS_HEAP_CORRUPTION`）。
3. **`SmallTagIndex`**：是块头校验的一部分，溢出时要保持自洽；不同 Windows 版本算法不同，逆向 `ntdll!RtlpHeapHandleError` 附近能定位。
4. **大块走 NT 堆**：>16KB 的分配没有 LFH 随机化，块头相邻、更容易精确覆盖——题目里「申请 0x10000 字节」往往就是提示。

堆题在 Wine 上行为与真机不同：Wine 的堆实现是简化的（`ntdll` 的 heap 代码部分重写），LFH 随机化与校验都弱，本地打通的 exploit 到真机可能失败。判断依据是题目是否给 Windows 环境，给了就按真机调。

### 7. Windows ROP 与 gadget 搜索

Windows ROP 与 Linux 的差异：

| 维度 | Linux | Windows |
| --- | --- | --- |
| 参数寄存器 | rdi/rsi/rdx/rcx/r8/r9 | rcx/rdx/r8/r9 |
| 关键调用 | `execve`、`mprotect` | `VirtualProtect`、`WinExec`、`CreateProcessA` |
| gadget 来源 | libc（版本相关） | kernel32/ntdll/msvcrt（系统版本相关） |
| 常见终点 | `system("/bin/sh")` | `WinExec("cmd.exe", 1)` 或 `VirtualProtect`+shellcode |

**典型链**（DEP 开、ASLR 开、有泄露）：

1. 泄露 `kernel32` 基址（IAT 读或 `WriteFile` 输出）。
2. `pop rcx; ret` → 填 shellcode 地址；`pop rdx` → 长度；`pop r8` → `0x40`；`pop r9` → 可写地址。
3. `call VirtualProtect`（或其 gadget 形式 `mov rax, [rip+x]; call rax`）。
4. `jmp rsp` / `call rsp` / `push rsp; ret` 跳进 shellcode。

**gadget 搜索**：

- `ropper --file ntdll.dll --search "pop rcx; ret"`，支持 `--nocolor` 与 `--chain`。
- `ROPgadget --binary kernel32.dll --only "pop|ret"`。
- `rp++ -f ntdll.dll --search "pop rcx"`。
- mona.py（Immunity Debugger）`!mona rop -m ntdll.dll,kernel32.dll` 生成链，输出 `rop_chains.txt`。
- 注意系统 dll 的版本：Win10 19045 与 Win11 26100 的 gadget 偏移完全不同，题目一般会给目标系统的 dll 或直接给 Wine 环境。

**「无 gadget」时的替代**：`VirtualProtect` 的调用可以通过 `call qword ptr [rip+iat]` 直接完成（参数用 `pop` 填充），不需要 `mov rax` 系列；若连 `pop rcx` 都没有，可用 `xchg`/`mov` 链或 `ret2libc` 式的 `WinExec` 直调（参数少、只需两个寄存器）。

**只有 `WinExec` 时的最短链**：`WinExec("cmd.exe /c calc", SW_SHOW=5)` 只要两个参数（`rcx` 字符串指针、`rdx`=5），gadget 需求降到「pop rcx; ret」「pop rdx; ret」+ 字符串地址。字符串通常写在 `.data` 的可写段（先通过溢出把 `"cmd.exe"` 写进去）或栈上——若栈地址未知，用 `jmp rsp` 附近的短跳把字符串放在返回地址之后。

**gadget 的稳定性**：Windows dll 的 gadget 在系统更新后会变，题目一般给固定版本的 `ntdll.dll`/`kernel32.dll`；远程题若只说「Windows 10」，要准备多版本偏移表，或在泄露基址后按导出函数地址动态算 gadget（导出偏移相对稳定）。这也是为什么很多 Windows pwn 题直接在 Wine 里跑：Wine 的 `kernel32` 布局固定，gadget 可复现。

### 8. 时效性：当前版本窗口与失效分层

- **Win11 24H2（2024-10）**：用户态 CET 影子栈可通过 `ProcessMitigationPolicy` 开启，部分系统组件默认启用；CTF 题若跑在 24H2 且开了 SHSTK，纯 ROP 的 `ret` 链会触发 `#CP`，需要先关影子栈或用异常路径。老教程的「ROP 通杀」在此失效。
- **CFG 的默认开启（VS 2015+ / Win10+）**：新编译的程序普遍带 CFG，`_guard_check_icall` 存在；但 `GuardCFCheckFunctionPointer` 可被改写，且 CFG 不防 `ret` 链，所以「CFG 让 ROP 失效」是误解。
- **RFG（Return Flow Guard）** 在 Win10 1607 短暂实验后未大规模启用，看到的 `GuardRFFlags` 通常为 0；不要把它与 CET SHSTK 混为一谈。
- **LFH 默认开启（Vista+）**：≤16KB 的分配全部走 LFH；「堆风水」在 Windows 上要按 LFH 子段建模，不能套 Linux 的 tcache/fastbin。
- **`_HEAP_ENTRY` 校验增强**：Win10 1809+ 对 `UnusedBytes`/`SmallTagIndex` 的校验更严，改块头更容易触发 `STATUS_HEAP_CORRUPTION`；测试时优先用「重叠块」而非「伪造块头」。
- **x64 SEH 表驱动（XP 之后）**：覆盖 handler 的 x86 技术在 x64 上完全失效；网上大量「SEH 覆盖」教程只适用于 32 位。
- **Wine 8–10（2023–2025）**：LFH 实现简化、CET 不支持、CFG 行为与真机不同；Wine 上打通不代表真机可用，反之亦然。
- **已失效的旧结论**：①「Windows 没有 ASLR」——Win8+ 全系统 ASLR；②「DEP 可以 `ret2libc` 绕过」——Windows 没有 `system`，要 `VirtualProtect`；③「覆盖 SEH 就能控制 EIP」——x64 无链表；④「LFH 只影响性能」——它改变了堆布局与可预测性。
- **当前 CTF 主流**：Wine + 关闭 CFG 的 32/64 位题（考 ABI 与 ROP）、真机 Win10 + GS + DEP + ASLR（考泄露链）、带 CFG 的题（考改写检查指针）。

## 攻击链与解题流程

### Step 1：枚举缓解与攻击面

**前置条件**：拿到 PE，能运行 `winchecksec`/`dumpbin`。

**命令**：

```bash
winchecksec chall.exe
python3 - <<'PY'
import pefile
pe = pefile.PE("chall.exe")
print("ImageBase", hex(pe.OPTIONAL_HEADER.ImageBase))
print("DllCharacteristics", hex(pe.OPTIONAL_HEADER.DllCharacteristics))
for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    print(e.dll, [i.name for i in e.imports][:8])
PY
```

**预期输出**：`ASLR: true, DEP: true, GS: true, CFG: false` 之类；导入表里有 `VirtualProtect`、`ReadFile`、`printf`。

**失败分支**：① `winchecksec` 未安装 → 用 `pefile` 读 `DllCharacteristics` 的 0x40/0x100 位；② 导入表为空（加壳/延迟导入）→ 看 `strings` 与 `LoadLibrary`；③ 程序是 .NET → 转 .NET 路线。

### Step 2：定位漏洞与偏移

**前置条件**：有可运行的二进制；知道输入形式（argv/stdin/文件）。

**命令**：

```bash
# 生成循环模式并找偏移（pwntools 的 cyclic 在 Windows 上同样可用）
python3 -c "from pwn import *; print(cyclic(300).decode())" > in.txt
./chall.exe < in.txt
# 崩溃后看 RIP（x64dbg 的 command bar）
```

```text
x64dbg: 附加 -> 运行 -> 崩溃 -> 看 Registers 的 RIP 与 RSP
命令栏: dd rsp L20        查看栈上内容
```

**预期输出**：`RIP` 被 `cyclic` 的某 8 字节覆盖；用 `cyclic_find(hex_value)` 得到偏移。

**失败分支**：① 崩溃但 `RIP` 合法（如 `0x41414141` 被 CFG 拦下）→ 看异常码 `0xC0000409`，是 CFG 而非普通崩溃；② 完全不崩 → 输入没走到溢出点，检查 `argv` 解析；③ 崩在 `__report_gsfailure` → 覆盖了 cookie，需要精确偏移或泄露 cookie。

### Step 3：泄露地址或绕过 GS

**前置条件**：ASLR 开、有输出能力。

**命令**：

```python
# 典型格式化字符串泄露栈上的返回地址/模块指针
payload = b"%p." * 20
p = process(["./chall.exe"], stdin=PIPE, stdout=PIPE)
p.sendline(payload)
print(p.recvline())
```

**预期输出**：打印出若干 `0x7ff...` 指针，其中一个是 `kernel32` 或 `main` 附近的地址；与已知模块基址对齐后得到基址。

**失败分支**：① 输出被过滤 → 换 `%s` 或二进制泄露；② 无格式化字符串 → 用 `WriteFile`/`puts` 泄露 GOT 式 IAT；③ cookie 被覆盖且无法泄露 → 回到 Step 2 精确控制长度。

### Step 4：构造 ROP 链

**前置条件**：有模块基址、有 gadget、DEP 开。

**命令**：

```python
from pwn import *
context.arch = "amd64"
elf = ELF("chall.exe")           # 或手工指定 base
base = 0x7ff000000000            # 泄露得到的 kernel32 基址（示例）
rop = ROP(elf)
rop.raw(base + 0x1234)           # pop rcx; ret
rop.raw(shellcode_addr)
rop.raw(base + 0x5678)           # pop rdx; ret
rop.raw(len(shellcode))
rop.raw(base + 0x9abc)           # pop r8; ret
rop.raw(0x40)                    # PAGE_EXECUTE_READWRITE
rop.raw(base + 0xdef0)           # pop r9; ret
rop.raw(writable_addr)
rop.raw(elf.plt["VirtualProtect"])
rop.raw(shellcode_addr)
print(rop.dump())
```

**预期输出**：链的各步地址能对上 gadget；`VirtualProtect` 返回后跳到 shellcode。

**失败分支**：① `movaps` 崩溃 → 栈对齐错，插一个 `ret`；② CFG 报 `0xC0000409` → 改 `GuardCFCheckFunctionPointer` 或改用 `ret` 链；③ gadget 偏移不对 → dll 版本不匹配，换目标系统 dll。

### Step 5：本地验证与远程利用

**前置条件**：链构造完成；有本地/远程环境。

**命令**：

```bash
# Wine 本地
wine chall.exe < payload.bin
# 或 x64dbg 附加，断在 VirtualProtect 前后
```

```python
# 远程
p = remote("host", 1337)
p.send(payload)
p.interactive()
```

**预期输出**：本地弹出 `cmd.exe` 或打印 flag；远程拿到 shell。

**失败分支**：① 本地通、远程不通 → 系统 dll 版本/CFG 差异；② `VirtualProtect` 返回 0 → 参数错（`flNewProtect` 要用 `0x40`，不是 `0x7`）；③ shellcode 执行即崩 → 栈不可执行或 `VirtualProtect` 没生效，检查返回地址。

## 常见变体与绕过

- **无 ASLR**：直接写死地址，省掉泄露。
- **无 DEP**：栈上直接放 shellcode，覆盖返回地址即可。
- **GS 开**：精确偏移绕过 cookie，或泄露 cookie+rsp 重写。
- **CFG 开**：改写 `GuardCFCheckFunctionPointer`，或只用表内函数。
- **CET SHSTK**：关影子栈、走异常路径、或改 `CONTEXT`。
- **SafeSEH（32 位）**：覆盖 `handler` 前先看 `SafeSEH` 表。
- **LFH 堆**：按子段建模，用重叠块而非伪造块头。
- **大块分配**：>16KB 走 NT 堆，块头相邻更可控。
- **延迟导入**：IAT 未填时泄露失败，先触发一次调用。
- **加壳**：脱壳后再看导入表；UPX 用 `upx -d`。
- **Wine 环境**：堆/CET 行为与真机不同，按题目环境调。
- **远程无回显**：用 `WinExec` 起 `cmd /c` 反弹，或盲写文件。

## 工具与脚本模板

- **winchecksec**：一次列出 ASLR/DEP/GS/CFG/CET。
- **pefile**：Python 解析 PE 头、导入表、导出表。
- **x64dbg**：Windows 调试器，`xAnalyzer` 插件增强反汇编。
- **WinDbg**：内核与用户态调试，`!analyze -v` 看崩溃原因。
- **ropper**：gadget 搜索与链构造。
- **ROPgadget**：轻量 gadget 搜索。
- **rp++**：快速搜索，支持多文件。
- **mona.py**：Immunity 的 ROP/模式偏移插件。
- **pwntools**：`ROP`/`cyclic`/`remote` 在 Windows 题同样可用。
- **PE-bear / CFF Explorer**：图形化看 PE 结构。
- **Sysinternals VMMap**：看进程内存布局与模块基址。
- **Wine + winedbg**：Linux 上复现与调试。

```python
#!/usr/bin/env python3
"""只读枚举 PE 的缓解标志与关键导入，便于快速判断利用路线。
用法: python pe_mitigations.py chall.exe
"""
import sys

import pefile

FLAGS = {
    0x0040: "DYNAMIC_BASE(ASLR)",
    0x0100: "NX_COMPAT(DEP)",
    0x0400: "NO_SEH",
    0x4000: "GUARD_CF(CFG)",
    0x8000: "TERMINAL_SERVER_AWARE",
}


def main(path):
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories()
    ch = pe.OPTIONAL_HEADER.DllCharacteristics
    print("ImageBase:", hex(pe.OPTIONAL_HEADER.ImageBase))
    for bit, name in FLAGS.items():
        print(f"  {name}: {bool(ch & bit)}")
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name:
                imports.append(imp.name.decode(errors="replace"))
    interesting = [n for n in imports if any(k in n for k in ("VirtualProtect", "WinExec", "CreateProcess", "LoadLibrary", "system"))]
    print("interesting imports:", interesting)


if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 忘 shadow space | 第 5 个参数位置错 | 栈偏移从 `rsp+0x20` 起 |
| 栈未 16 字节对齐 | `movaps` 崩溃 | 链里插 `ret` 调奇偶 |
| 把 x86 SEH 套到 x64 | 覆盖 handler 无效 | x64 看 `.pdata`/`CONTEXT` |
| 误判 CFG | 崩溃码 `0xC0000409` | 改检查指针或走 `ret` 链 |
| LFH 当 tcache | 堆布局不可预测 | 按子段/块头建模 |
| 改块头不改 UnusedBytes | `STATUS_HEAP_CORRUPTION` | 同步改校验字段 |
| Wine 打通就交 | 真机失败 | 按题目环境验证 |
| `VirtualProtect` 参数错 | 返回 0 | 第三参用 `0x40` |
| dll 版本不匹配 | gadget 偏移错 | 用题目给的 dll |

## 进阶方向

- CET 影子栈下的异常路径利用（`CONTEXT` 改写）。
- CFG 的 `GuardCFCheckFunctionPointer` 改写与恢复。
- LFH 子段随机化的建模与重叠块构造。
- Windows 堆的 `Segment Heap`（Win10 1809+ 默认）差异。
- 延迟导入与 `LoadLibrary` 劫持。
- 栈 cookie 的跨帧泄露与重写。

## 参考来源

- [Microsoft PE/COFF 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) — 访问于 2026-12-14
- [x64 软件约定](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions) — 访问于 2026-12-14
- [Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) — 访问于 2026-12-14
- [CET 影子栈（Windows）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_user_shadow_stack_policy) — 访问于 2026-12-14
- [Corelan 漏洞利用教程](https://www.corelan.be/index.php/articles/) — 访问于 2026-12-14
- [mona.py](https://github.com/corelan/mona) — 访问于 2026-12-14
- [ropper](https://github.com/sashs/Ropper) — 访问于 2026-12-14
- [rp++](https://github.com/0vercl0k/rp) — 访问于 2026-12-14
- [x64dbg](https://x64dbg.com/) — 访问于 2026-12-14
