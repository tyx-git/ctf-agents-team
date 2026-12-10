---
title: "CTF Pwn - Windows 异常处理：SEH 链、安全 cookie 与 x64 unwind"
categories: ["pwn"]
topics:
  - "x86 的 EXCEPTION_REGISTRATION_RECORD 链与 SafeSEH 校验"
  - "SEHOP 的链完整性检查与绕过条件"
  - "x64 的 unwind 信息与 .pdata/.xdata 结构"
  - "C++ 异常（MSVC EH）与 funclet、catch 分发"
  - "异常路径上的栈劫持与 context 恢复点"
signals:
  - "PE 的 Load Config 含 SEHandlerTable/SEHandlerCount（SafeSEH 开启）"
  - "存在 .pdata 与 .xdata 段，说明 x64 exception directory 已注册"
  - "崩溃转储里 ExceptionAddress 落在 ntdll!RtlpExecuteHandlerForException 附近"
  - "x86 上 FS:[0] 链尾节点的 Next 恒为 0xFFFFFFFF，链首地址落在栈区"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows 异常处理：SEH 链、安全 cookie 与 x64 unwind

> **适用版本**：Windows 7 SP1 / 10 / 11（x86 与 x64）、Visual Studio 2015–2022 工具链、Wine 8+、WinDbg Preview、x64dbg
> **最后更新**：2026-12-10
> **覆盖**：x86 SEH 链结构与派发顺序、SafeSEH 与 SEHOP 的校验条件、x64 .pdata/.xdata 展开、MSVC C++ EH 与 funclet、异常路径上的栈布局与 context 恢复点
> **参考**：Microsoft PE/COFF 规范（Exception Directory 与 Load Config 两节）、Microsoft Learn 的 x64 exception handling 与 /SAFESEH 文档、Corelan 教程 SEH 篇、ReactOS ntdll 异常派发实现、《深入解析 Windows 操作系统》第 3 章

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Windows 的异常派发在用户态 ntdll 里完成，和 Linux 的信号投递完全是两套东西，而且 32 位与 64 位的结构恰好相反：一个靠栈上链表，一个靠只读表。先按下面几条把路线锁死，再谈 gadget。

**信号：PE 的 Load Config 出现 SEHandlerTable/SEHandlerCount**——SafeSEH 开着，handler 不能再指回栈，只能落在某个未注册 SEH 表的模块里。

**信号：段表里没有 .pdata/.xdata**——32 位目标，走 FS:[0] 链；反过来只要有 .pdata，就是 x64，栈上根本不存在 handler 节点，覆盖"SEH 记录"完全无效。

**信号：崩溃码 0xC0000409 且 !analyze -v 的 fail fast 栈指向 ntdll 的链校验**——这是 SEHOP 拦下的，不是 /GS；只能保留 Next 与终端帧、单独改 handler。

**信号：崩溃地址落在 ntdll!RtlpExecuteHandlerForException 或 RtlpExecuteHandlerForUnwind 附近**——handler 已经被调起但落地地址非法，重点核对 EstablisherFrame 与栈顶偏移。

**信号：导入表里有 __CxxFrameHandler3/__CxxFrameHandler4 或 _except_handler4**——C++/SEH 混合目标，异常记录里的 ExceptionInformation[1] 可能就是可利用的伪造对象入口。

**信号：崩溃栈上出现 __security_check_cookie 或 __report_gsfailure**——溢出同时踩了 /GS cookie，异常还没派发就被提前终止，先解决 cookie 再谈 SEH。

---

## 核心知识点

六节按位数分成两条线：1–3 是 x86 的链式派发与两道闸，4–6 是 x64 的表驱动展开与 C++ 分发。

### 1. x86 SEH 链：EXCEPTION_REGISTRATION_RECORD 与 FS:[0]

每个线程的 TEB 首字段 NT_TIB.ExceptionList 就是 fs:[0]，指向栈上的单向链表，节点是 8 字节的 EXCEPTION_REGISTRATION_RECORD：

```c
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;   // 更外层节点，链尾固定 0xFFFFFFFF
    PEXCEPTION_ROUTINE Handler;                    // 派发时 call 到这里
} EXCEPTION_REGISTRATION_RECORD;                   // x86 下 sizeof == 8
```

Next 指向"更外层"的帧，地址比当前节点高，因为栈向低地址增长；链序靠压栈顺序判断，不要用指针大小关系去猜。
派发顺序固定：KiUserExceptionDispatcher → RtlDispatchException → 先跑 VEH（AddVectoredExceptionHandler）→ 再逐节点跑 SEH → 再跑 VCH → 最后才到 UnhandledExceptionFilter。

每个节点由 RtlpExecuteHandlerForException 调起，原型为 (ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)；返回 ExceptionContinueExecution(0) 表示已处理，ContinueSearch(1) 表示继续往上走。
EstablisherFrame 就是记录地址：handler 是 call 进来的，栈顶是返回地址，再往上一层正是它——这是 pop pop ret 能跳回栈上的根本原因。

返回 0 之后 KiUserExceptionDispatcher 拿 ExceptionRecord->ContextRecord 调 NtContinue，寄存器整体恢复，这就是"异常处理完还能接着跑"的来源。
x64 上 NT_TIB.ExceptionList 恒为 0，同一个符号在 64 位下没有意义，跨架构迁移最常在这里翻车。

### 2. SafeSEH：SEHandlerTable 与 RtlIsValidHandler 的四条规则

/SAFESEH 让链接器把按 RVA 升序的 handler 表写进 PE 的 Load Config 目录，字段是 SEHandlerTable 与 SEHandlerCount，只存在于 32 位。

派发前 ntdll 的 RtlIsValidHandler 会逐条判：

- handler 落在当前线程栈区间（StackLimit 到 StackBase）→ 直接拒绝，这就是"Handler 指回栈上"的经典死法；
- handler 落在已加载模块内且模块有 SEH 表 → 二分查找必须命中，否则拒；
- handler 落在模块内但模块没有表（链接时未开 /SAFESEH）→ 放行；
- handler 落在任何模块之外（堆、VirtualAlloc 私有页）→ 只有该页可执行时才可能过，DEP 开启基本必拒。

关键推论：SafeSEH 只判"handler 地址归谁管"，不判链是否完整。题目 exe 自己没开 /SAFESEH 时，.text 里任意一个 pop pop ret 都能当 handler。
同理，主模块有表就往第三方 DLL 找：老版本 CRT、静态链接库、插件式 DLL 常常整块没有表，mona 的 modules 列表就是干这个的。

判读用 dumpbin /loadconfig、winchecksec，或脚本里读 DataDirectory[10] 的 SEHandlerTable 与 SEHandlerCount。
表里存的是 RVA 不是 VA，比对前要加 ImageBase；表按升序排列，二分前先确认排序，否则会误判成"不在表内"。
想直接改表或改 Load Config 不现实：目录在只读页，要动它得先有写原语再加一次重映射，成本远高于换 gadget。

还有个坑：handler 指向模块内却落在不可执行的 .data 上时，SafeSEH 过了，执行时照样 0xC0000005，别把"没崩在 RtlIsValidHandler"当成通关。
于是实际路线只剩两条：命中合法表的 handler（几乎不可用），或未注册表的模块内 gadget（CTF 主路径）。

### 3. SEHOP：链完整性检查与"只改 handler"绕过

SEHOP 在真正遍历链之前先做一次完整性校验，逐节点检查四件事。
节点必须落在当前线程栈的 StackLimit 到 StackBase 之间；Next 必须严格指向更高地址且不回绕；链必须有限；终端节点的 handler 必须是操作系统自己压进去的默认处理器。

任一条不满足就直接 fail fast，崩溃码 STATUS_STACK_BUFFER_OVERRUN（0xC0000409），handler 根本没有机会运行。
别把它和 /GS 弄混：两者共用同一个崩溃码，得靠 !analyze -v 的 fail fast 栈来区分。

默认状态是开启的，Windows Server 2008 与 Windows 7 之后都默认启用；本地调试可改注册表 DisableExceptionChainValidation，远程题别指望这一手。

绕过条件一：SEHOP 不校验中间节点的 Handler 值，只校验链结构与终端帧——"只覆盖 Handler、Next 保持原值"的利用依然成立。
这条与 SafeSEH 是乘法关系：改 handler 过 SEHOP，落到无表模块过 SafeSEH，两个条件必须同时满足。

绕过条件二：整链伪造要落在栈内、单调递增、以合法终端帧收尾，等于把缓冲区按 8 字节节点重排，还得躲开 /GS cookie，实战极少成功。
绕过条件三：从别的入口进异常。VEH 先于 SEH 运行，改 VEH 节点不受 SEHOP 约束，只需过它自己的基本链检查。
绕过条件四：让异常走不到链遍历，例如 C++ catch 分发走 RtlUnwindEx，展开路径与链遍历不是同一段代码。

判读技巧：在 RtlDispatchException 与链校验例程上下断，单步看它在哪个节点退出，退出点就是被破坏的字段。
链校验通过但 handler 仍被拒时，问题在 SafeSEH：检查顺序是链在前、地址在后，两条日志很容易看串。
一句话：SEHOP 是结构检查而非地址检查，这正是单字段覆盖能绕过它的原因。

### 4. x64：.pdata/.xdata、RUNTIME_FUNCTION 与 UNWIND_INFO

x64 没有 FS:[0] 链，栈上不存在 handler 节点；数据目录第 3 项 IMAGE_DIRECTORY_ENTRY_EXCEPTION 指向 .pdata，元素是 12 字节、按 BeginAddress 升序的 RUNTIME_FUNCTION，由 RtlLookupFunctionEntry 二分查找。
```c
typedef struct _RUNTIME_FUNCTION {   // .pdata 项，固定 12 字节
    DWORD BeginAddress, EndAddress, UnwindData;
} RUNTIME_FUNCTION;
typedef struct _UNWIND_INFO {        // .xdata 头部，后接变长 UnwindCode[]
    UBYTE Version : 3, Flags : 5;    // Version 恒为 1；Flags 见下
    UBYTE SizeOfProlog, CountOfCodes;
    UBYTE FrameRegister : 4, FrameOffset : 4;
    UNWIND_CODE UnwindCode[1];       // CodeOffset + UnwindOp:4 / OpInfo:4，每项 2 字节
} UNWIND_INFO;
```

Flags：UNW_FLAG_EHANDLER=0x1、UNW_FLAG_UHANDLER=0x2、UNW_FLAG_CHAININFO=0x4；CHAININFO 表示码流尾部再接一个 RUNTIME_FUNCTION 继续展开，split function 常见这种写法。
UnwindOp 取值：UWOP_PUSH_NONVOL=0、UWOP_ALLOC_LARGE=1、UWOP_ALLOC_SMALL=2、UWOP_SET_FPREG=3、UWOP_SAVE_NONVOL=4、UWOP_SAVE_XMM128=8、UWOP_PUSH_MACHFRAME=10，部分 op 会额外占用 1 到 2 个 slot。
RtlVirtualUnwind 按码流把 CONTEXT 逆推到调用者：先按 UWOP_ALLOC_* 还原 RSP，再按 SAVE_NONVOL 取回非易失寄存器，最后从栈上读返回地址写 Rip。
.xdata 里的 handler RVA 紧跟码流之后（4 字节对齐），__C_specific_handler 的作用域表与 __CxxFrameHandler3 的 FuncInfo 都由它索引，全部落在只读页。
所以 x64 没有"覆盖 handler"这条路，能改的只有展开过程读到的栈内容；例外是有写原语且能覆盖到内核写的 CONTEXT（0x4D0 字节），见第 6 节。

### 5. MSVC C++ EH：FuncInfo、funclet 与 catch 分发

x64 的 C++ 异常仍挂在 .pdata 的 handler 字段：__CxxFrameHandler3（VS2015 之后常见 __CxxFrameHandler4），__try/__except 用 __C_specific_handler；x86 上是 __CxxFrameHandler3 与带 cookie 的 _except_handler4。

handler 数据指向 .xdata 里的 FuncInfo，magicNumber 是 0x19930520 / 0x19930521 / 0x19930522 三代格式；之后是 maxState、pUnwindMap、nTryBlocks 与 pTryBlockMap、pIPToStateMap。
TryBlockMapEntry 描述 [tryLow, tryHigh] 与 catchHigh，带 pHandlerArray；元素 HandlerType 含 adjectives、pType（指向 type_info）、dispCatchObj（catch 对象相对帧的偏移）、addressOfHandler（catch 代码地址）。
分发过程：用 ControlPc 查 IPToStateMap 得到当前 state，回溯 try 块、逐个用 type_info 比较做 catch 匹配，命中就调 RtlUnwindEx 展开到目标帧。

RtlUnwindEx 恢复目标帧的 CONTEXT 之后，EH 运行时以 funclet 专用约定 call addressOfHandler：RCX 是 catch 对象指针，RDX 是 ThrowInfo。
funclet 是独立编译的函数，却跑在父帧上——父帧局部变量通过已恢复的 RSP/RBP 访问，所以 funclet 里的 this 与 catch 参数都是父帧数据。

攻击面一：ExceptionInformation[1] 是抛出对象指针、[2] 是 ThrowInfo 指针；能在分发前改写异常记录，就能让 catch 拿到伪造对象，构造虚表劫持。
攻击面二：EstablisherFrame 决定 RtlUnwindEx 把上下文往哪写；把它改成可控地址，展开就会写到目标之外。
攻击面三：x86 的 _except_handler4 用 __security_cookie 异或作用域表指针，栈上伪造作用域表必须连 cookie 派生值一起伪造，难度陡增。

FuncInfo、HandlerType、type_info 全在只读段，改表这条路在开了 DEP 的目标上不成立。
判读：导入表有 _C_specific_handler 却没有 __CxxFrameHandler*，说明只有 __try/__except、没有 catch 分发，别按 C++ EH 做。
x86 与 x64 的 funclet 约定不同：x86 走栈传参并依赖 EH 全局变量链，x64 靠寄存器传参，跨架构迁移不能照搬。

### 6. 异常路径上的栈布局、context 恢复点与 cookie

x86 handler 入口处的栈是概念布局如下（真实 ntdll 存根会多压几层，偏移以 !exchain 实测为准）：

```
[esp+0x10] DispatcherContext
[esp+0x0C] ContextRecord
[esp+0x08] EstablisherFrame  → 即 SEH 记录地址
[esp+0x04] ExceptionRecord
[esp+0x00] 返回地址（pop pop ret 的第一个 pop 消掉它）
```
于是 pop 两次之后 ret 取到的正是 EstablisherFrame，控制流跳回记录首字节；把首 4 字节写成 EB 06 90 90，就跳过 4 字节 Handler 落到记录后的 shellcode。
这也解释了为什么 nSEH 里必须放"跳板指令"而不是地址：ret 的目标由栈上的 EstablisherFrame 决定，不由 Next 字段的值决定。
偏移不是常量，不同 ntdll 版本的存根压栈层数不同，EB 06 只是最常见的布局，换系统后先断点确认落点。
context 恢复点：handler 返回 ExceptionContinueExecution 后，KiUserExceptionDispatcher 用 ContextRecord 调 NtContinue 或 RtlRestoreContext，x64 的 CONTEXT 是 0x4D0 字节、x86 是 0x2CC 字节，Rip/Eip 被整体装载。
能覆盖到这块 CONTEXT 就等于拿到全寄存器控制权；异常记录本身也是目标（x64 为 0x98 字节、x86 为 0x50 字节），ExceptionAddress 与 ExceptionInformation 都在其中。
cookie 交互：/GS 的 cookie 在序言写入、尾声由 __security_check_cookie 比对（低 16 位为 0），溢出踩到它会在 ret 前就 __report_gsfailure，异常根本不会发生。
所以 SEH 利用的第一道门槛常常不是 SafeSEH，而是"溢出距离够得到记录、又不碰 cookie"，先算清栈帧布局再谈 gadget。

---

## 攻击链与解题流程

### Step 1：确认位数、异常派发实现与可利用面

**目的**：在写 payload 前确定有没有链可打、开的是 SafeSEH 还是 SEHOP、异常从哪条路径进来。
**命令**：`file ./chall.exe && winchecksec -j ./chall.exe | jq '{GS,SafeSEH,SEHOP,DEP,ASLR,CFG}'`，再 `dumpbin /headers ./chall.exe | findstr /i "pdata xdata"`，有 .pdata 即 x64。
**失败分支**：winchecksec 缺失或字段不全——退回 pefile 读 DataDirectory[10] 与 DataDirectory[3]，SEHandlerCount 大于 0 即 SafeSEH 开启。

### Step 2：用模式串定位覆盖偏移

**目的**：算出到 SEH 记录（x86）或保存的返回地址（x64）的字节距离。
**命令**：`pattern_create -l 2000 > p.txt`，喂给程序后在 WinDbg 里 `!exchain`、在 x64dbg 里开 SEH 链窗口，看 Next/Handler 变成 0x41414141 的位置。
**失败分支**：崩溃点不在预期函数，或 !exchain 显示链早已被清空——回到 Triage 重找溢出点，先确认是不是 cookie 或栈检查提前终止。

### Step 3：判定 SafeSEH 与 SEHOP 的放行条件

**目的**：决定 handler 能不能指栈、要不要保留 Next 链与终端帧。
**命令**：`!dh chall -f` 看 Load Config 的 SEHandlerTable/Count；`!analyze -v` 看崩溃码是否 0xC0000409；`reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v DisableExceptionChainValidation`。
**失败分支**：handler 指栈被拒（崩在 RtlIsValidHandler 内）——换模块内 gadget；出现 0xC0000409——只改 Handler、保留 Next 与终端帧。

### Step 4：布置 next 字段与 handler

**目的**：把 pop pop ret 与跳板字节放到派发路径必然读到的位置。
**命令**：`ROPgadget --binary chall.exe --only "pop|ret" | grep -E "pop e.. ; pop e.. ; ret"`，或 mona 的 `!mona seh -n`；payload = 填充 + p32(跳板) + p32(pop_pop_ret) + shellcode。
**失败分支**：找不到干净的 pop pop ret（编译器合并 pop 或插入 leave）——放宽到任意两个 pop 加 ret，或改用 `call [esp+8]` 一类间接跳转；主模块有表就改找无表 DLL。

### Step 5：触发异常并验证落地

**目的**：确认控制流真的进到 gadget，而不是被 cookie 或 SEHOP 提前拦下。
**命令**：`bp ntdll!RtlpExecuteHandlerForException`，命中后 `dd esp L8` 看是否是自己写的 next/handler 两格，再 `t` 单步到 ret。
**失败分支**：断点命中但 ret 落在 0x41414141——EstablisherFrame 偏移算错，重算存根压栈层数；断点不命中——异常在更早环节被吞，换触发方式（除零、int 3、非法访问）并在真机复验。

---

## 常见变体与绕过

1. **SafeSEH 关、SEHOP 关**：最原始的形态，Handler 直接指栈上 shellcode，只需 nSEH 跳板；现代题几乎不出现，出现即送分。
2. **SafeSEH 开、SEHOP 关**：Handler 换成模块内无表区域的 pop pop ret，其余不动；题目 exe 自己没开 /SAFESEH 时最省事。
3. **两道闸全开**：只覆盖 Handler 字段，Next 保持原值、终端帧仍是 ntdll 的默认处理器；handler 必须落在无表模块且是合法 gadget。
4. **整链覆盖型**：连 Next 一起写会让 SEHOP 判链坏，除非能把伪造链摆成"栈内 + 单调递增 + 终端 handler 合法"，一般只在能精确控制大段栈时用。
5. **x64 无链**：覆盖 SEH 记录完全无效，转打返回地址加 ROP，或用异常 CONTEXT 恢复点（需要写原语覆盖 0x4D0 字节的 CONTEXT）。
6. **VEH 路线**：程序自己 AddVectoredExceptionHandler 且节点在可写内存时，改 VEH 节点比改 SEH 稳，它没有 SafeSEH 表校验，只有基本的链合法性检查。
7. **C++ EH 路线**：把异常换成 throw，让 __CxxFrameHandler3 走 catch 分发；能改 ExceptionInformation[1] 就伪造 catch 对象，能改 EstablisherFrame 就让 RtlUnwindEx 写到别处。
8. **Wine 环境**：Wine 的 RtlDispatchException 实现简化，SafeSEH 与 SEHOP 往往不生效，本地通了必须回真机复验，别把 Wine 的宽松当结论。

---

## 工具与脚本模板

下列清单按"识别 → 定位 → 构造 → 验证"的顺序用，缩进只是排版约定。

    - WinDbg（`!exchain`、`!analyze -v`、`!dh`、`.exr`、`.cxr`）：看链、看崩溃码、看 Load Config 与异常记录
    - x64dbg（SEH 链窗口、异常断点）：单步派发，观察 EstablisherFrame 与栈顶偏移
    - mona.py（`!mona seh`、`!mona modules`）：筛 pop pop ret 与无 SafeSEH 表的模块
    - winchecksec：一次性打出 GS/ASLR/DEP/CFG/SafeSEH/SEHOP 六项状态
    - pefile：脚本里读 DataDirectory[10] 与 [3]，批量筛候选模块
    - dumpbin（`/headers`、`/loadconfig`）：离线确认 SEHandlerTable 与 .pdata
    - ROPgadget 与 ropper：PE 上找 gadget，只认 .text 段，注意带前缀的指令
    - pwntools（`pwnlib.rop`、`process`、`cyclic`）：本地复现与偏移计算
    - CFF Explorer / PE-bear：手工改 Load Config 做对照实验，验证判据
    - Ghidra / IDA：解析 .pdata，标注 __CxxFrameHandler3 与 funclet 边界
    - `windbg -c "sxe av; g; !exchain"`：无人值守复现，适合批量试 payload

---

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 覆盖 Handler 后进程直接 0xC0000409 | SEHOP 判链坏（Next 被改或终端帧丢失） | 只改 Handler 字段，保留 Next 与 ntdll 终端帧 |
| Handler 指栈却被拒，崩在 RtlIsValidHandler | SafeSEH 拒绝栈上地址 | 换模块内无表 gadget |
| 断在 __report_gsfailure，异常没发生 | 溢出踩到 /GS cookie | 缩短覆盖距离，或先泄露 cookie |
| x64 上改了栈上"SEH 记录"毫无反应 | x64 无 FS:[0] 链，展开靠 .pdata | 改打返回地址与 ROP，或覆盖 CONTEXT |
| ret 落在 0x41414141 而非 gadget | EstablisherFrame 与栈顶偏移算错（ntdll 版本差异） | 断点实测 pop 次数与偏移 |
| Wine 下打通、真机失败 | Wine 省略 SafeSEH/SEHOP 校验 | 在目标 Windows 版本上复验 |

验证要点：

- 断点必须命中 ntdll!RtlpExecuteHandlerForException，且命中时 `dd esp` 能看到自己写的 next/handler 两格，否则后面的偏移全部是猜的。
- SafeSEH 的判据以 Load Config 的 SEHandlerCount 为准，不以链接日志里有没有 /SAFESEH 提示为准。
- SEHOP 的判据是崩溃码 0xC0000409 加上 fail fast 栈，而不是"程序没弹异常框"这种间接现象。
- 每次换 handler 地址后重跑一次，确认 gadget 首字节是 pop 而不是带 0x66 前缀的同名指令。
- x64 目标上先确认异常目录非零，被 strip 到目录为 0 时 RtlLookupFunctionEntry 会失败，展开结果不可信。

---

## 进阶方向

- 把异常当"无副作用的控制流原语"：用 throw/catch 做栈迁移，比直接 ROP 更不容易被 CFG 拦住。
- 研究 Windows 10 之后新增的 EHCONT（Guard EH continuation table）与 XFG，异常路径上多了校验点，绕过思路要从改 handler 转向改数据。
- 对比内核态 SEH：KTHREAD 的 ExceptionList 指向内核栈上的 _EXCEPTION_REGISTRATION_RECORD，校验逻辑与用户态不同。
- ARM64 的 .pdata 采用 8 字节条目加紧凑编码，跨架构题里必须换解析器，不能照抄 x64 的 12 字节结构。
- 用 Unicorn 或自写模拟器复现 RtlVirtualUnwind，静态算出任意 PC 的展开结果，辅助构造 CONTEXT。
- 结合 ETW 的异常事件做"异常即信号"的检测与反检测，理解派发时序对利用窗口的影响。
- 栈 cookie 的派生细节（进程启动随机、低 16 位清零）与跨进程泄露面，决定了异常路径能不能被走到。

---

## 参考来源

- Microsoft PE/COFF 规范：Exception Directory 与 Load Config 结构定义
- Microsoft Learn：x64 exception handling（UNWIND_INFO、UNWIND_CODE 与 RUNTIME_FUNCTION）
- Microsoft Learn：/SAFESEH 链接器选项与 SEHOP 的默认启用说明
- Corelan 教程 Part 3：SEH 溢出、pop pop ret 与 nSEH 跳板布局
- ReactOS ntdll 源码：RtlDispatchException、RtlIsValidHandler 与链校验例程
- 《深入解析 Windows 操作系统》第 3 章：异常分发与栈展开
