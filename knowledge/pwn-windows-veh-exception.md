---
title: "CTF Pwn - Windows VEH/SEH 异常链：异常接管与利用原语"
categories: ["pwn"]
topics:
  - "VEH 链表与 AddVectoredExceptionHandler"
  - "SEH 链的栈布局与 SafeSEH"
  - "异常展开与 __except 过滤器"
  - "异常作为控制流原语"
  - "x64 的 unwind 与函数表"
signals:
  - "程序注册了异常处理或在崩溃后仍能继续执行"
  - "存在 AddVectoredExceptionHandler / SetUnhandledExceptionFilter 调用"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows VEH/SEH 异常链：异常接管与利用原语

> **适用版本**：Windows 7 SP1 / 10 / 11（x86 与 x64）、MSVC 2015–2022、MinGW-w64、Wine 8+、WinDbg Preview、x64dbg
> **最后更新**：2026-12-10
> **覆盖**：用户态异常分发顺序、VEH 节点结构与回调约定、x86 SEH 记录与 SafeSEH、x64 的 .pdata/.xdata 展开、把异常当作控制流原语的构造方法
> **参考**：Microsoft PE/COFF 规范（Exception Directory 与 Load Config）、Microsoft Learn 的 vectored exception handling 与 x64 exception handling、ReactOS ntdll 的 RtlDispatchException 实现、Corelan 教程 SEH 篇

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

异常链题的关键不是"有没有崩"，而是"崩了之后谁先拿到执行流"。先按下面几条把派发路径、位数与可写面定下来，再决定改栈、改表还是改回调。

**信号：导入表里有 AddVectoredExceptionHandler 或 SetUnhandledExceptionFilter**——程序自己会装接管点，利用方向从"改返回地址"转向"改回调指针或异常上下文"。

**信号：崩溃后进程不退出，反而继续输出或再次交互**——异常已被 VEH 或 SEH 吞掉；先找到吞异常的那一层，再决定是改它的 ContextRecord 还是换触发点。

**信号：x86 的栈回溯里反复出现同一批 handler 地址**——栈上有 EXCEPTION_REGISTRATION_RECORD，`!exchain` 能直接列出整条链，节点就在栈上、随溢出可达。

**信号：PE 有 .pdata/.xdata，或异常目录非零**——x64 目标，栈上不存在 SEH 记录；覆盖"SEH 结构"不会生效，只能打返回地址、保存寄存器或异常 CONTEXT。

**信号：崩溃码是 0xC0000094、0x80000003 或 0xE0000001**——除零、断点、RaiseException 自定义码，通常意味着异常由程序主动抛出，触发时机与参数都可控。

**信号：Load Config 的 SEHandlerTable 非零，或 DllCharacteristics 带 NO_SEH**——SafeSEH 生效；handler 只能落在白名单项或没有注册 SEH 表的模块里。

判读顺序建议：先看位数与异常目录，再看导入表与注册调用，最后看崩溃码与链内容；三者交叉能排除掉大半错误路线，剩下的才值得写脚本。

---

## 核心知识点

下面六节按"派发 → VEH → x86 SEH → x64 展开 → 原语 → 与溢出衔接"排列，前四节是机制，后两节是落地。

### 1. 分发顺序：从 KiUserExceptionDispatcher 到默认处理器

异常先在核心里过一遍，再切回用户态交给 ntdll。用户态入口固定是 KiUserExceptionDispatcher，它从栈顶取内核准备好的 EXCEPTION_RECORD 与 CONTEXT，然后调用 RtlDispatchException。

派发是一条短路链，谁先返回"已处理"谁就终止后续步骤：

1. 调试器：内核在返回用户态前通过调试端口投递第一次机会异常，调试器不处理才继续。
2. VEH：RtlpCallVectoredHandlers 遍历 LdrpVectorHandlerList，按 Type 匹配后逐个调用。
3. SEH：x86 沿 TEB->NtTib.ExceptionList 走栈上链；x64 没有链，改由 RtlLookupFunctionEntry 查表。
4. VCH：某个处理器返回 EXCEPTION_CONTINUE_EXECUTION 后，第二轮再跑 AddVectoredContinueHandler 的链。
5. 顶层过滤器：无人接管时，UnhandledExceptionFilter 读取 BasepCurrentTopLevelFilter 指向的回调。
6. 默认处理器：仍未处理则交给 WER、弹框或直接终止，行为受进程错误模式标志影响。

RtlAddVectoredExceptionHandler(First, Handler) 的 First 决定插入位置：非零为头插，新节点成为链首、最先被调用；为零为尾插，排在既有节点之后。

这条规则直接决定"抢接管"还是"补刀"：想在程序自己的 handler 之前动手就传 1，想观察它的处理结果再改上下文就传 0。

VEH 遍历没有 SafeSEH 那样的地址白名单，唯一的门槛是节点本身可读、Handler 可执行；因此它比 SEH 更适合作为"异常到手"的第一站。

### 2. VEH 节点：VECTORED_HANDLER_ITEM 与 EXCEPTION_POINTERS

VEH 节点不在栈上，而是 ntdll 在堆上分配的 VECTORED_HANDLER_ITEM，挂进 LdrpVectorHandlerList 这条双向链表：

```c
typedef struct _VECTORED_HANDLER_ITEM {
    LIST_ENTRY List;     // +0x00 Flink / Blink
    ULONG      Type;     // +0x10 1=异常链，2=继续链
    PVOID      Handler;  // +0x18 回调地址
} VECTORED_HANDLER_ITEM; // x86 为 0x10 字节，x64 为 0x20
```

回调原型是 LONG Handler(PEXCEPTION_POINTERS)，只收一个参数，返回 EXCEPTION_CONTINUE_EXECUTION(-1) 或 EXCEPTION_CONTINUE_SEARCH(0)；EXCEPTION_POINTERS 里是两个指针：ExceptionRecord 描述"发生了什么"，ContextRecord 描述"事发时的寄存器"，后者才是可写的那份。

ExceptionRecord 的字段：ExceptionCode（如 0xC0000005）、ExceptionFlags、ExceptionAddress、NumberParameters 与 ExceptionInformation[15]；访问违例时 [0] 为 0 读 1 写，[1] 是目标地址。

ContextRecord 的偏移是固定的：x64 的 Rip 在 +0xF8、Rsp 在 +0x98、Rax 在 +0x78，整块 0x4D0 字节；x86 的 Eip 在 +0xB8、Esp 在 +0xC4、Eax 在 +0xB0，整块 0x2CC 字节。

返回 -1 后 RtlpCallVectoredHandlers 报告已处理，KiUserExceptionDispatcher 随即用同一份 ContextRecord 调 NtContinue，寄存器整体装回 CPU；所以 VEH 回调天然是一个"全寄存器写入口"，Rip 决定下一跳，Rsp 决定栈，Rax 决定返回值，一次改写省掉整条 ROP 链。

### 3. x86 SEH：EXCEPTION_REGISTRATION_RECORD 与 SafeSEH

32 位的 TEB 首字段是 NT_TIB.ExceptionList（fs:[0]），指向栈上的单向链，节点 8 字节：

```c
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next; // 外层帧，链尾为 0xFFFFFFFF
    PEXCEPTION_ROUTINE Handler;                  // 派发时 call 到这里
} EXCEPTION_REGISTRATION_RECORD;
```

函数序言用 push handler、push fs:[0]、mov fs:[0], esp 三步建帧，节点就落在当时的栈顶，因此缓冲区溢出向上先踩 Handler、再踩保存的 ebp 与返回地址；派发时 RtlpExecuteHandlerForException 调 Handler(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)，EstablisherFrame 就是节点地址，返回 0 表示已处理。

SafeSEH 在调用前先过 RtlIsValidHandler：地址落在当前线程栈区间直接拒；落在模块内则查 IMAGE_LOAD_CONFIG_DIRECTORY 的 SEHandlerTable（表地址是 VA、表项是 RVA）做二分；模块没有这张表则放行；落在任何模块之外则要求页可执行且不被 DEP 拦；DllCharacteristics 带 IMAGE_DLLCHARACTERISTICS_NO_SEH 的模块一律拒绝，这条比查表更早生效。

/GS 是另一道独立的闸：序言把 __security_cookie（x86 默认 0xBB40E64E、x64 默认 0x00002B992DDFA232，运行期低 16 位清零）与帧指针异或后存到栈上，尾声 __security_check_cookie 比对失败就进 __report_gsfailure。

结尾再叠一层 _except_handler3 / _except_handler4：作用域表 ScopeTable 与 TryLevel 决定 __except 过滤器怎么选，_except_handler4 还用 cookie 编码了作用域表指针，栈上伪造必须连编码一起还原。

### 4. x64 的展开：RUNTIME_FUNCTION、UNWIND_INFO 与异常处理器

x64 没有 fs:[0] 链，NT_TIB.ExceptionList 恒为 0；函数元数据放在 PE 异常目录里，由 .pdata 与 .xdata 两张表描述。

```c
typedef struct _RUNTIME_FUNCTION {   // .pdata 项，12 字节
    DWORD BeginAddress;              // 区间起始 RVA
    DWORD EndAddress;                // 区间结束 RVA（不含）
    DWORD UnwindData;                // 指向 .xdata 的 RVA
} RUNTIME_FUNCTION;
```

RtlLookupFunctionEntry(ControlPc, &ImageBase, NULL) 二分定位函数项，RtlVirtualUnwind 再按 UNWIND_INFO 的码流把 CONTEXT 逆推到调用者；UNWIND_INFO 头 4 字节是 Version:3（恒为 1）、Flags:5、SizeOfProlog、CountOfCodes、FrameRegister:4 / FrameOffset:4，之后是每项 2 字节的 UNWIND_CODE[]。

Flags 里 UNW_FLAG_EHANDLER(0x1) 或 UNW_FLAG_UHANDLER(0x2) 置位时，码流按 4 字节对齐后跟 4 字节 ExceptionHandler RVA，这就是"x64 的 SEH handler"。

它的原型与 x86 的 EXCEPTION_ROUTINE 相同，返回 EXCEPTION_CONTINUE_EXECUTION 时同样由 NtContinue 恢复上下文，改 ContextRecord 的效果完全一致；__try/__except 则编译成 __C_specific_handler，.xdata 里存 SCOPE_TABLE（Count 加若干 BeginAddress / EndAddress / HandlerAddress / JumpTarget），派发时按 ControlPc 命中区间并调用过滤器。

过滤器返回 1 执行 __except 块，返回 0 继续搜索，返回 -1 直接恢复执行——最后一种等价于在过滤器里改上下文；这些表全在只读段（.pdata 与 .xdata），改表项必须先有写原语，再 VirtualProtect 把页改成可写，没有写原语时，x64 的异常劫持只能打栈上的返回地址或保存的寄存器。

### 5. 利用原语：触发异常、改上下文、改页属性

利用的第一步是把执行流送进派发器。可控触发方式与对应异常码：

- RaiseException(0xE0000001, 0, 0, NULL)：参数自定，异常码可辨认，适合"主动抛"的题。
- 除零：EXCEPTION_INT_DIVIDE_BY_ZERO（0xC0000094），一条 div 或 idiv 就够。
- int3 / __debugbreak：EXCEPTION_BREAKPOINT（0x80000003），注意调试器在场时先被调试器吃掉。
- 空指针或非法地址读写：EXCEPTION_ACCESS_VIOLATION（0xC0000005），ExceptionInformation 里带读写方向与地址。
- 溢出后 ret 到不可执行地址：同样落 0xC0000005，但此时栈内容已由自己控制，是最常见的衔接方式。

进 handler 后只做三件事：写 ContextRecord 的 Rip / Rsp（x86 为 Eip / Esp）、必要时先 VirtualProtect 把 shellcode 页改成 PAGE_EXECUTE_READWRITE、返回 EXCEPTION_CONTINUE_EXECUTION。

返回值必须是 LONG 的 -1；若写成 0xFFFFFFFF 又被当成 32 位无符号 0 返回，派发器会判成"继续搜索"，表现为"改了 Rip 却回到原处"。

第二条接管路径是改"注册点"本身：AddVectoredExceptionHandler 的 IAT 项、保存回调指针的全局变量、甚至 VEH 堆节点里的 Handler 字段，都可以在异常发生前被替换。

第三条是 VCH：主 VEH 返回"已处理"后，AddVectoredContinueHandler 注册的回调仍会跑一遍，适合在跳转落地前再做一次上下文修正。

### 6. 与栈溢出的关系：能覆盖什么、覆盖不到什么

x86 上溢出距离通常先够到 EXCEPTION_REGISTRATION_RECORD：缓冲区在低地址，节点在序言里压栈、位于缓冲区上方，所以 Handler 先于保存的 ebp 与返回地址被踩。

只改 Handler、保留 Next 与终端帧，就能同时过 SEHOP 的结构检查和 SafeSEH 的地址检查（handler 需落在无表模块或表内合法项）。

ScopeTable / TryLevel 是另一条支路：覆盖 TryLevel 让它索引到伪造的作用域表，过滤器函数指针就能被改写；但 _except_handler4 的作用域表指针带 cookie 编码，没有泄露就只能连着 cookie 一起伪造。

x64 上覆盖栈上的"SEH 记录"毫无意义：栈上没有记录，展开靠 .pdata，而表在只读页。能改的是返回地址、保存的非易失寄存器，以及展开过程会读到的栈槽。

要动 .pdata / .xdata 需要先有任意写加 VirtualProtect；要动 UnhandledExceptionFilter 则看 kernel32 的 BasepCurrentTopLevelFilter 这个全局指针，它在可写数据段。

SetUnhandledExceptionFilter 注册的回调只在没有调试器时被调用，调试器在场时 UnhandledExceptionFilter 会直接返回 EXCEPTION_CONTINUE_SEARCH，这一点经常让本地验证失真。

VEH 节点在这条谱系里最"软"：它由 ntdll 在堆上分配，链表节点、Handler 指针、Type 都在可写内存，拿到堆写或任意写就能改。

触发异常后，内核还会把 EXCEPTION_RECORD 与 CONTEXT 放在用户栈顶再切回用户态；如果处理路径里还有第二次栈溢出，这块 CONTEXT 就是现成的 Rip 改写点。

---

## 攻击链与解题流程

### Step 1：确认位数、异常目录与注册点

**目的**：判断目标是 x86 链式派发还是 x64 表驱动，以及程序自己有没有装 VEH 或顶层过滤器。
**命令**：`dumpbin /headers chall.exe | findstr /i "pdata xdata"`；`dumpbin /imports chall.exe | findstr /i "VectoredException UnhandledException"`；`winchecksec -j chall.exe`。
**失败分支**：导入表干净但程序明显吞了异常——回调可能是 GetProcAddress 动态取的，改查字符串与 .data 里的函数指针。

### Step 2：断在派发入口，确认谁先接管

**目的**：在改写任何东西之前，确认异常能到达用户态派发，且 VEH 链里已有节点。
**命令**：`bp ntdll!KiUserExceptionDispatcher`；`g`；命中后 `dt ntdll!LdrpVectorHandlerList` 与 `dps poi(ntdll!LdrpVectorHandlerList)` 顺着 Flink 走。
**失败分支**：断点根本不命中——异常在核心里就被吞，或进程被调试器以第二次机会直接终止；换成本地不带调试器运行，靠转储分析。

### Step 3：选触发方式并构造第一次改写

**目的**：让程序自己走到异常派发，减少对返回地址的依赖。
**命令**：喂入含除零、`int3` 或 `RaiseException` 路径的输入；在 handler 上下 `bp <handler>`，命中后 x86 用 `dt _EXCEPTION_POINTERS poi(esp+4)`、x64 用 `dt _EXCEPTION_POINTERS poi(rcx)`。
**失败分支**：异常类型被内层 `__try` 吃掉——换更靠外的触发点，或先溢出破坏内层作用域表让过滤器失效。

### Step 4：计算偏移并布置上下文

**目的**：把 Rip / Eip 稳定指向目标地址，必要时把 Rsp / Esp 一起挪到可控区。
**命令**：`msf-pattern_create -l 2000` 生成模式串，崩溃后 `!exchain`（x86）或 `dt _CONTEXT`（x64）定位；payload 末尾按 `pad + fake_ctx + target` 排列。
**失败分支**：Rip 是改了但落地即崩——检查目标页是否可执行、栈是否 16 字节对齐；对齐错时在跳转前插一条 `ret` 或 `and rsp, -16`。

### Step 5：落地验证与跨环境复验

**目的**：确认控制流真的按 ContextRecord 落地，而不是被 Cookie、CFG 或调试器状态截胡。
**命令**：`bp ntdll!NtContinue`，命中后 `r rip`、`!vprot <target>`；再在不附加调试器的情况下完整跑一遍。
**失败分支**：调试器下成功、双击失败——先排查 UnhandledExceptionFilter 在调试器下的短路行为，再排查 DEP 与页属性。

---

## 常见变体与绕过

1. **程序自己注册 VEH 且 First=1**：它排在你前面；改它的堆节点 Handler，或直接改 ContextRecord 后返回 -1，抢在它改写之前落地。
2. **只注册了 SetUnhandledExceptionFilter**：没有 VEH 时这是唯一入口；改 BasepCurrentTopLevelFilter 或在回调里改上下文，注意别挂调试器。
3. **x86 + SafeSEH + SEHOP 全开**：只覆盖 Handler，Next 与终端帧保持原样；handler 选无 SEH 表的模块内 gadget。
4. **x86 + _except_handler4**：作用域表指针被 cookie 编码，覆盖 TryLevel 前先泄露 cookie，否则解码即崩。
5. **x64 + __try/__except**：表在只读段，改不了 `__except` 过滤器；转去打 SCOPE_TABLE 之外的数据，或直接覆盖栈上返回地址。
6. **JIT / 动态代码**：程序调用 RtlAddFunctionTable 注册了运行时函数表，伪造 RUNTIME_FUNCTION 指向自己的 UNWIND_INFO 即可让展开调用任意 handler。
7. **WOW64 进程**：32 位 ntdll 与 64 位 ntdll 各有一套派发，VEH 注册在 32 位侧；跨位数注入时别在错误的一侧下断点。
8. **Wine 环境**：派发与校验被简化，SafeSEH / SEHOP 往往不生效；本地通了必须回真机复验，别把 Wine 的宽松当结论。

---

## 工具与脚本模板

下列清单按"识别 → 定位 → 构造 → 验证"的顺序使用，缩进只是排版约定。

    - WinDbg（`!exchain`、`!analyze -v`、`dt ntdll!LdrpVectorHandlerList`、`.exr`、`.cxr`）：看链、看崩溃码、看异常记录与上下文
    - x64dbg（SEH 链窗口、异常断点、内存页属性）：单步派发，观察 EstablisherFrame 与栈顶偏移
    - mona.py（`!mona seh`、`!mona modules`）：筛 pop pop ret 与无 SafeSEH 表的模块
    - winchecksec：一次打出 GS / ASLR / DEP / CFG / SafeSEH / SEHOP 六项状态
    - pefile：脚本里读 DataDirectory[3] 与 [10]，批量筛候选模块
    - dumpbin（`/headers`、`/loadconfig`、`/imports`）：离线确认 .pdata、SEHandlerTable 与注册调用
    - ROPgadget 与 ropper：PE 上找 gadget，只认 .text 段，注意带前缀的指令
    - pwntools（`cyclic`、`process`、`ROP`）：本地复现与偏移计算
    - CFF Explorer / PE-bear：手工改 Load Config 或异常目录做对照实验
    - Ghidra / IDA：解析 .pdata 与 .xdata，标注 __C_specific_handler 的作用域区间
    - Visual Studio（`cl /GS- /SAFESEH:NO`）：编译对照样本，验证某道闸是否真的生效
    - `windbg -c "sxe av; g; !exchain"`：无人值守复现，适合批量试 payload

---

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 崩溃后进程直接退出，handler 没被调用 | 异常在更内层被 `__try` 吞掉，或被调试器第一次机会截走 | 在 KiUserExceptionDispatcher 下断，确认异常是否到达用户态 |
| 改了 ContextRecord->Rip 却回到原处 | 返回值写成了 0，或 32 位截断后被判成"继续搜索" | 返回 LONG 的 -1，并在派发器返回处确认分支 |
| VEH 节点改了却不生效 | 节点已被 RtlRemoveVectoredExceptionHandler 摘除，或 Type 不匹配 | 在 RtlpCallVectoredHandlers 断点处顺着链表核对节点 |
| x86 的 Handler 指回栈上被拒 | SafeSEH 栈区间检查 | 换模块内无表 gadget，或改走 VEH |
| x64 改 .pdata 写不进去 | 表在只读页，写操作触发访问违例 | 先 VirtualProtect 改页属性，再改表项 |
| Wine 下打通、真机失败 | Wine 省略了 SafeSEH / SEHOP 校验 | 在目标 Windows 版本上复验，别用 Wine 结论交题 |

验证要点：

- 断点必须命中 KiUserExceptionDispatcher，且命中时能看到自己伪造的 ExceptionRecord 或 ContextRecord，否则后续偏移全是猜的。
- 返回值分支要实测：在 RtlpCallVectoredHandlers 返回处看 AL / EAX，确认是"已处理"而不是"继续搜索"。
- 目标页属性以 `!vprot` 或 VirtualQuery 的结果为准，不以"我调过 VirtualProtect"为准。
- 去掉调试器再跑一遍；调试器会改变 UnhandledExceptionFilter 的行为，也会改变第一次机会的归属。
- x64 上先确认异常目录非零；被裁掉目录时 RtlLookupFunctionEntry 失败，展开结果不可信。

---

## 进阶方向

- 研究 RtlAddFunctionTable 与动态函数表：JIT 场景下伪造展开信息，让 RtlVirtualUnwind 主动调用攻击者的 handler。
- 跟 EHCONT 与 XFG：异常延续目标多了校验表，绕过思路从"改 handler"转向"改被校验的数据"。
- 对比内核态异常：KTHREAD 的 ExceptionList 指向内核栈上的记录，校验与用户态不同，是驱动题的第二条路。
- 用 Unicorn 复现 RtlVirtualUnwind，静态算出任意 PC 的展开结果，辅助构造 CONTEXT。
- 研究 VCH 的时序：在主 handler 返回"已处理"到 NtContinue 之间，还有一次改写寄存器的窗口。
- 关注 WOW64 的双 ntdll：32 位与 64 位派发器的 VEH 链互不相通，注入位置决定成败。
- 结合 ETW 的异常事件做检测与反检测，理解派发时序对利用窗口的影响。

---

## 参考来源

- Microsoft PE/COFF 规范：Exception Directory 与 Load Config 结构定义
- Microsoft Learn：Vectored Exception Handling 与 x64 exception handling
- ReactOS ntdll：RtlDispatchException、RtlpCallVectoredHandlers 与 RtlIsValidHandler
- Windows Internals 第 3 章：异常分发、展开与默认处理器
- Corelan 教程 SEH 篇：栈上记录、pop pop ret 与 SafeSEH 绕过
- phnt 头文件：VECTORED_HANDLER_ITEM、RUNTIME_FUNCTION 与 UNWIND_INFO 定义
