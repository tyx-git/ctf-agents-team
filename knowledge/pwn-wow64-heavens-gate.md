---
title: "CTF Pwn - WoW64 与 Heaven's Gate 跨架构利用"
categories: ["pwn"]
topics:
  - "WoW64 子系统"
  - "Heaven's Gate"
  - "32/64 位切换"
  - "PEB 与 TEB"
  - "syscall 号与 SSDT"
  - "跨架构 ROP"
signals:
  - "题目是 32 位 PE，但运行在 64 位 Windows 上，需要调用 64 位 API"
  - "存在 `syscall; ret` 或 `call qword ptr fs:[0xC0]` 类 gadget"
  - "内存里有 64 位代码段或可写可执行页，需要从 32 位跳过去执行"
  - "题面出现 WoW64、Heaven's Gate、far return、0x33 段选择子等术语"
  - "32 位进程拿不到某些 64 位 API，或需要绕过 32 位 hook"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - WoW64 与 Heaven's Gate 跨架构利用

> **适用版本**：Windows 10/11 x64 的 WoW64 子系统；Win7 与 Server 版本细节差异需实测
> **最后更新**：2026-12-09
> **覆盖**：WoW64 架构与转换层、Heaven's Gate 原理与 far return、PEB/TEB 跨架构读取、syscall 直调、跨架构 ROP 构造、CTF 题型
> **参考**：Microsoft 官方 WoW64 文档、公开的 Heaven's Gate 技术分析、Windows 内部结构资料

**与既有文章的分工**：`pwn-windows-userland.md` 讲 32/64 位通用用户态利用（栈溢出、SEH、ROP）；`pwn-windows-kernel.md` 讲内核。本文专攻"同一进程内跨架构切换"这条少见路径。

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

拿到 32 位 PE 时，先确认它是否真的跑在 WoW64 里，再确认题目是否要求跨架构。以下五个信号按出现频率排列，命中任一就进入对应分支。

**信号一：32 位 PE 运行在 64 位 Windows 上，题面要求"64 位"能力**
用 `pefile` 读 `FILE_HEADER.Machine`，0x14c 才是 i386；再确认宿主是否 x64（`IsWow64Process` 返回真，或能被 64 位调试器附加）。题面若出现"64 位内存""高地址""64 位 API"，基本可以判定出题人想让你切架构。

**信号二：反汇编里出现 `call dword ptr fs:[0xC0]`**
这是 32 位 ntdll 系统调用桩的标准形态，`fs:[0xC0]` 指向 `Wow64Transition`，也就是进 64 位的跳板。看到它就说明这条路径天然具备跨架构能力，理解它之后可以自己复刻一个。

**信号三：内存里有 64 位代码段或低位 RWX 页**
若题目给了 `VirtualAlloc` 出来的可写可执行页，或二进制里内嵌了明显的 64 位机器码（`48 89 e5`、`4c 8b d1` 之类），说明 64 位 payload 需要你自己拷贝进去再跳过去执行。

**信号四：题面术语命中**
WoW64、Heaven's Gate、far return、`retf`、段选择子 0x33/0x23、`gs:[0x60]`、`syscall` 直调，出现任意两个就按本文路线走。

**信号五：32 位侧 API 被 hook 或能力缺失**
题目自定义的 inline hook 通常只打在 32 位 ntdll 上；或者目标函数只有 64 位实现（某些只在 64 位 ntdll 导出的内部例程）。此时直调 64 位 syscall 或调用 64 位 ntdll 是唯一出路。

Triage 决策（按序命中即停）：

1. 先确认是否 WoW64：得到 32 位 PE 且宿主为 x64 才继续；纯 32 位系统直接放弃本文路线。
2. 找转换入口：`fs:[0xC0]`、`Wow64Transition`、任一 `syscall` 字节序列，至少拿到一个可用的 64 位落点。
3. 找落点内存：低位 RWX 页优先（32 位 `push` 只能压 32 位地址），没有就用 `Wow64Transition` 所在的只读页"过桥"。
4. 判断目标：只需读 64 位内存就写短 payload；要调 64 位 API 则按 x64 调用约定重排参数并留 shadow space。
5. 判断回切需求：结果要交回 32 位主逻辑就 `retf` 回 0x23，否则可直接在 64 位里 `NtTerminateProcess`。
6. 全部失败就退化为纯 32 位利用（见 `pwn-windows-userland.md`），不要硬凑跨架构链。

## 核心知识点

### 1. WoW64 的三层转换结构

32 位进程的每一次系统调用都经过同一条路径：32 位 `ntdll.dll` 的 `Nt*` 桩 → `fs:[0xC0]` 指向的 64 位跳板 → `wow64cpu.dll` 切到 64 位执行 `syscall` → 内核返回 → `wow64cpu!CpupReturnFromSimulatedCode` 把 64 位上下文转回 32 位再 `ret`。`wow64.dll` 与 `wow64win.dll` 负责 API 语义转换，真正切 CPU 模式的是 `wow64cpu.dll`。这也回答了"32 位进程为什么跑在 64 位内核上"：用户态只有一段模拟层，系统调用始终是 64 位的。

```asm
; 32 位 ntdll 里的典型桩（SSN 随 build 变化）
mov  eax, 55h
call dword ptr fs:[0C0h]   ; Wow64Transition → 64 位跳板
ret  2Ch
```

```asm
; 想复用这条路径时，先取出跳板地址
mov  eax, dword ptr fs:[0C0h]
```

失败分支：`fs:[0xC0]` 被 hook 或页面不可读时，改用 32 位 ntdll 里 `Wow64Transition` 的已知偏移，或干脆自建 far return，不要依赖被篡改的跳板。

### 2. Heaven's Gate 的第一跳：far return 到 0x33

WoW64 进程的 GDT 里，0x23 是 32 位代码段，0x33 是 64 位代码段。用一次远返回把 `CS` 换成 0x33，CPU 就从兼容模式切到 64 位模式，紧接着的字节按 64 位解码。两种触发方式等价：`retf` 直接弹栈，`call fword ptr` 从内存读 6 字节远指针。

```asm
; 方式一：retf（目标必须在 4GB 以下，因为 32 位 push 只有 32 位）
push 0x33            ; 目标 CS：64 位代码段
push 0x00401000      ; 目标 EIP
retf
```

```asm
; 方式二：call fword ptr [mem]，mem 处 6 字节 = dd target, dw 0x33
call fword ptr [ebp-8]
```

失败分支：选择子写成 0x1B/0x23 会在 32 位段里按 32 位解码，第一条 `mov rax, ...` 就 #UD 或跑飞；目标页没有执行权限则是访问违例，现象都是"刚跳过去就崩"。

### 3. 从 64 位回到 0x23

64 位 payload 做完事必须把控制权交回 32 位主逻辑，否则后续栈帧全乱。回切同样是一次 far return，只是选择子换成 0x23、地址换回 4GB 以下的 32 位地址。注意 64 位模式下 `retf` 默认按 64 位操作数弹栈，两个栈槽都要压满 8 字节。

```asm
; 64 位 → 32 位
mov  eax, 0x23
push rax                 ; 选择子占满 8 字节槽
mov  eax, 0x00401000     ; 32 位返回地址
push rax
retf
```

失败分支：若目标机上弹栈宽度不符（不同 build 的 `retf` 语义需实测），改用加 0x66 前缀的 32 位操作数形式，或改用 `jmp fword ptr`，否则 `rsp` 会错位 8 字节，回到 32 位后第一条 `ret` 就跳到垃圾地址。

### 4. 跨架构读 PEB 与 TEB

32 位侧：`fs:[0x18]` 是 TEB32，`fs:[0x30]` 是 PEB32，`PEB32+0x10` 是 `ProcessParameters`。64 位侧：`gs:[0x30]` 是 TEB64，`gs:[0x60]` 是 PEB64。两套结构各自独立，进程参数块也有 32/64 两份，内容一致但指针宽度不同。32 位 PEB 里没有公开字段直接指向 64 位 PEB，要读 `gs` 必须先切架构。

```asm
; 32 位侧
mov  eax, dword ptr fs:[30h]    ; PEB32
mov  eax, dword ptr [eax+10h]   ; ProcessParameters32
```

```asm
; 切到 64 位之后
mov  rax, qword ptr gs:[60h]    ; PEB64
mov  rax, qword ptr [rax+20h]   ; ProcessParameters64
mov  rax, qword ptr gs:[30h]    ; TEB64
```

失败分支：在 32 位模式直接读 `gs:[0x60]`，段基址与选择子都不对，通常拿到 0 或直接异常；不要试图用地址前缀绕过，先切架构再读。

### 5. 64 位 syscall 直调与 SSN 获取

32 位桩里的 `eax` 是 32 位 SSN 空间的值，和 64 位 SSN 不是一套编号；真正进内核时用的是 64 位号。自己写 64 位桩时必须用 64 位 SSN，参数按 `rcx/rdx/r8/r9` 传入、第 4 个参数放 `r10`，`syscall` 之后返回值在 `rax`。SSN 随 Windows build 变化，必须现场从 64 位 ntdll 的桩字节 `4c 8b d1 b8 <imm32>` 里读出来。

```asm
; 64 位直调（SSN 必须现场取，下面的值仅示意）
mov  r10, rcx
mov  eax, 18h
syscall
ret
```

失败分支：沿用 32 位桩里的 `eax` 值会调进完全不同的服务，常见表现是返回 `STATUS_INVALID_PARAMETER`，参数恰好合法时则静默做错事，比崩溃更难查。

### 6. 跨架构 ROP 的栈布局与 shadow space

跨架构链有两个硬约束：一是入口地址必须小于 4GB（32 位 `push`/`retf` 只能表达 32 位地址），二是进了 64 位之后调用任何函数都要满足 Microsoft x64 约定——前四个参数走寄存器、栈上预留 0x20 字节 shadow space、`rsp` 16 字节对齐。32 位栈本身在 4GB 以下，切过去后 `rsp` 值不变，可以直接当 64 位栈用，但 32 位压进去的参数不能直接给 64 位函数用。

```asm
; 64 位桩：把 32 位栈上的参数搬到 x64 寄存器约定
mov  rcx, [rsp+4]        ; 取 32 位调用者压的第一个参数
mov  rdx, [rsp+8]
sub  rsp, 28h            ; 0x20 shadow + 8 字节对齐
call rax
add  rsp, 28h
```

失败分支：漏掉 shadow space 或对齐错，被调函数内部第一条 `movaps` 就 #GP，崩溃点落在 ntdll 深处而不在你的 gadget 上，很容易误判成 gadget 找错了。

### 7. 真实场景：hook 绕过、64 位 API、高地址 shellcode

三类实战动机：其一，题目或 EDR 的 inline hook 只打在 32 位 ntdll 上，切到 64 位直调 syscall 等于绕过；其二，某些能力只在 64 位 ntdll 里有等价例程，32 位侧没有导出；其三，shellcode 被放在 4GB 以上的地址（`VirtualAlloc` 在 x64 上常给高地址），32 位代码无法直接 `jmp` 过去，只能 far return。CTF 题型基本就是这三类的变体：读 64 位内存拿 flag、给 far return gadget 让你构链、给被 hook 的函数要求直调 syscall。

```asm
; 进 64 位后把高地址的 flag 拷回低 4GB 缓冲区再回切
mov  rsi, 00007FF600000000h   ; 高地址源，需实测
mov  edi, 00406000h           ; 低地址目的
mov  ecx, 40h
rep  movsb
mov  eax, 23h
push rax
mov  eax, 00401234h
push rax
retf
```

失败分支：源地址若落在未提交页会直接访问违例；先在 64 位里用 `VirtualQuery` 确认区域可读，或改成逐页试探，不要假设整段连续可读。

### 8. 64 位 payload 的部署与自检

跨架构利用最常见的返工点是"payload 写进去了但没跳对"。部署要满足三个条件：落点在 4GB 以下、目标页可执行、切换前后寄存器现场可对齐。自检的最小闭环是先在 64 位里只做一件事——把 `gs:[0x30]`（TEB64）写进一个已知的低地址变量，回切后由 32 位逻辑打印出来；确认这条路通了，再把真正逻辑换进去。

```asm
; 自检桩：只验证架构切换是否成功
mov  rax, qword ptr gs:[30h]
mov  rbx, 00406000h
mov  qword ptr [rbx], rax
mov  eax, 23h
push rax
mov  eax, 00401200h
push rax
retf
```

失败分支：自检变量仍是旧值，说明要么没真正切到 64 位（`cs` 未变），要么回切地址错了导致后续输出没执行；先用调试器看 `cs` 与 `rip`，再怀疑 payload 本身。

## 攻击链与解题流程

### Step 1：确认架构与 WoW64 状态

**目的**：排除"其实是 64 位 PE"或"宿主是 32 位系统"这两种误判，决定是否值得走跨架构路线。
**命令**：
```python
import pefile
pe = pefile.PE("chall.exe")
print(hex(pe.FILE_HEADER.Machine))   # 0x14c = i386
print(pe.OPTIONAL_HEADER.DllCharacteristics & 0x20)  # 高位地址感知位
```
**失败分支**：`Machine` 是 0x8664 说明本来就是 64 位题，走普通 64 位利用；宿主不是 x64（`IsWow64Process` 为假且进程是 32 位）则 WoW64 层不存在，本文路线作废。

### Step 2：定位转换入口

**目的**：拿到从 32 位进 64 位的合法落点，优先复用系统已有的跳板而不是自己造。
**命令**：
```asm
; 调试器里看 fs:[0xC0]，或静态找 ntdll 桩里的 call 指令
mov eax, dword ptr fs:[0C0h]
```
**失败分支**：跳板为空或指向不可执行页（被题目刻意抹掉）时，退回到自建 far return：在自己可控的低位 RWX 页写入 `push 0x33; push target; retf` 并 `call` 过去。

### Step 3：准备 64 位代码页

**目的**：确保 `retf` 的目标地址处是可执行且有意义的 64 位机器码。
**命令**：
```python
payload = asm(shellcraft.amd64.nop(), arch="amd64")
# 目标页必须 R-X；若只能写不能用，先 VirtualProtect
```
**失败分支**：目标页只有 RW 没有 X，`retf` 后立刻访问违例；若题目禁用了 `VirtualProtect` 的 `PAGE_EXECUTE_*`，改用已有的可执行段（如 `Wow64Transition` 所在页做一跳，再 `jmp` 到堆上）。

### Step 4：构造跨架构链并接管参数

**目的**：让 64 位 payload 拿到需要的数据（地址、长度、缓冲区），并把结果放回 32 位能读的位置。
**命令**：
```asm
; 32 位栈上先压好参数，64 位桩里按 x64 约定重排
push 00406000h        ; 目的缓冲区
push 40h              ; 长度
call 00401000h        ; far return 跳板
```
**失败分支**：参数宽度搞混（32 位 `push` 4 字节、64 位函数要 8 字节）会让 `rcx/rdx` 高位残留垃圾，表现为目标函数返回 `STATUS_ACCESS_VIOLATION` 或写入错误地址。

### Step 5：回切与结果取回

**目的**：把控制权交还 32 位主逻辑，或直接在 64 位里完成输出后退出，避免进程状态错乱。
**命令**：
```asm
; 回切 0x23，返回地址必须 < 4GB
mov eax, 23h
push rax
mov eax, 00401200h
push rax
retf
```
**失败分支**：直接 `ret` 回 32 位会因 `CS` 仍是 0x33 继续按 64 位解码，栈上原有的 32 位返回地址被当成 8 字节弹出，下一跳必崩；务必用 far return 换段。

## 常见变体与绕过

**变体一：只有 `call fword ptr` 没有 `retf`**
把 6 字节远指针（`dd target; dw 0x33`）写到可读内存，用 `call fword ptr [addr]` 触发。注意它是 call 语义，64 位侧第一条指令要自己处理返回地址占位。

**变体二：只有 `syscall; ret` 没有 far return gadget**
`syscall` 在 32 位兼容模式下是非法指令（#UD），不能直接在 32 位代码里用。必须先把 `CS` 换成 0x33；没有 far return gadget 时，改用 `Wow64Transition` 做跳板，或在栈上伪造一次 `retf` 的弹栈布局。

**变体三：题目抹掉了 `fs:[0xC0]`**
`fs:[0xC0]` 只是 32 位 TEB 里的一个字段，抹掉它不影响段基址。可以从 32 位 ntdll 中 `Wow64Transition` 的已知偏移取地址，或从 `wow64cpu.dll` 的导出表里找 `CpupReturnFromSimulatedCode` 反推跳板位置（需实测各版本偏移）。

**变体四：CFG / CET 拦截**
`retf` 不走间接调用检查，通常能绕过 CFG；但 CET 的 shadow stack 会校验 `ret`，此时改用 `jmp fword ptr` 避免 `ret`，或直接在 64 位里完成全部逻辑不再回切。

**变体五：Windows 11 与 ARM64 上的 WoW64**
ARM64 上的 x86 模拟层（CHPE/xtajit）不提供 x64 跳板，Heaven's Gate 不可用；x64 主机上 Win11 的段布局与 Win10 一致但 `wow64cpu` 偏移会变，所有硬编码偏移都需实测。

**变体六：只给 32 位 shellcode 空间，要求读 64 位内存**
不必真写 64 位 payload：切到 64 位后只做 `mov rax, gs:[60h]` 之类的读，把结果塞进低地址缓冲区，立刻回切，32 位侧再正常输出。

## 工具与脚本模板

静态摸底：确认位数、子系统版本、是否有 RWX 段。

```python
import pefile
pe = pefile.PE("chall.exe")
print("machine", hex(pe.FILE_HEADER.Machine))
for s in pe.sections:
    flags = s.Characteristics
    rwx = (flags & 0x20000000) and (flags & 0x80000000)
    print(s.Name.rstrip(b"\x00").decode(), hex(s.VirtualAddress), "RWX" if rwx else "")
```

链构造：在 32 位栈上拼 far return，先跳低位 stub 再进 64 位。

```python
from pwn import *
context.arch = "i386"
stub  = asm("push 0x33; push 0x401000; retf")
chain = flat(0x401000, 0x33)      # 供 call fword ptr 使用的远指针
```

调试：WinDbg 用 `.effmach` 切换有效机器，`!wow64exts.sw` 在 32/64 上下文之间切换；x64dbg 附加 32 位进程后，切到 64 位代码时需手动确认当前视图的位数，否则反汇编全是错的。

```text
0:000> .effmach amd64
0:000> !wow64exts.sw
0:000> r rip
```

失败分支：调试器在 far return 处单步会因架构切换丢失上下文，改为在 64 位落点下断点再 `g`，不要试图跨段单步。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 段选择子写成 0x1B | 目标代码按 32 位解码，#UD 或跑飞 | 64 位代码段用 0x33，32 位用 0x23，别混 |
| 跳转目标超过 4GB | `push` 截断，跳到垃圾地址 | 32 位侧只能表达 32 位地址，先落低位 stub 再 `mov rax, imm64` |
| 忘了 shadow space | 崩溃点在 ntdll 内 `movaps` | 调 64 位函数前 `sub rsp, 0x28` 并保证 16 字节对齐 |
| 直接 `ret` 回 32 位 | 按 64 位继续解码，栈错位 | 必须 far return 换 `CS`，同时修正 `rsp` |
| 沿用 32 位 SSN | 返回 `STATUS_INVALID_PARAMETER` 或静默出错 | 从 64 位 ntdll 桩字节读 `imm32`，随 build 变化 |
| 在 32 位读 `gs:[0x60]` | 拿到 0 或异常 | 先切 64 位再读 `gs`，32 位侧只有 `fs` |
| 回切地址用了 64 位值 | 低 32 位被截断，返回错位 | 回切目标必须 < 4GB，且与 32 位栈帧匹配 |
| 目标页只有 RW | 跳过去立即访问违例 | 先 `VirtualProtect` 加执行权限，或复用可执行段 |

验证清单：切换前后各存一份 `esp/rsp` 与 `cs`，确认 `cs` 在 0x23/0x33 之间成对变化；64 位侧的写入结果在低地址缓冲区里能被 32 位读到；进程退出码为预期值而非 0xC0000005。

## 进阶方向

- 从 `wow64cpu.dll` 的 `CpupReturnFromSimulatedCode` 逆出上下文结构，做到任意时刻保存/恢复 32 位寄存器现场。
- 研究 64 位 ntdll 的 SSN 提取自动化：按导出地址排序 + 桩字节双重校验，抵抗 build 差异。
- 把跨架构链做成可复用 ROP 原语（切架构、读 `gs`、调 64 位函数、回切），沉淀成 pwntools 辅助模块。
- 观察 EDR 对 Heaven's Gate 的检测点（far return 指令序列、`gs` 异常访问、跨段调用栈），思考规避方式。
- 在 ARM64 主机的 x86 模拟层上复现同样思路，确认哪些原语在 CHPE 下依然成立（需实测）。

## 参考来源

1. https://learn.microsoft.com/windows/win32/winprog64/wow64-implementation-details —— WOW64 Implementation Details，访问于 2026-12-09
2. https://learn.microsoft.com/ —— Microsoft Learn 文档根入口，检索 PEB/TEB 与系统调用相关资料，访问于 2026-12-09
3. https://www.codeproject.com/ —— CodeProject 首页，Heaven's Gate 相关分析文章的检索入口，访问于 2026-12-09
4. https://www.geoffchappell.com/ —— Geoff Chappell 的 Windows 内部结构研究主页，访问于 2026-12-09
5. https://x64dbg.com/ —— x64dbg 官方站点，WoW64 调试相关文档入口，访问于 2026-12-09
6. https://github.com/Gallopsled/pwntools —— pwntools 仓库，跨架构汇编与链构造用法，访问于 2026-12-09
