---
title: "CTF Pwn - Windows CFG/CET：控制流保护的实际边界与绕过"
categories: ["pwn"]
topics:
  - "CFG 的间接调用校验表与 GuardCFCheckFunctionPointer"
  - "CFG 的局限：只校验目标地址是否为有效函数入口"
  - "CET 影子栈与 IBT 在 Windows 上的实施"
  - "XFG 的 call 类型哈希与失效场景"
  - "编译开关与 Load Config 目录字段"
signals:
  - "PE 的 Load Config 目录含 GuardFlags 或 GuardCFCheckFunctionPointer"
  - "被 CFG 拦截时进程 fail fast，事件日志给出 STATUS_STACK_BUFFER_OVERRUN"
  - "Windows 10 2004+ 且 /guard:cf 与 /guard:xfg 同时开启"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows CFG/CET：控制流保护的实际边界与绕过

> **适用版本**：Windows 10 2004+（build 19041，用户态影子栈起点）、Windows 11 22H2+（内核 CET）；MSVC 2019 16.4+ 的 `/guard:xfg`、VS 2022 的 `/CETCOMPAT`；Windows 8.1+ 的 CFG 仅作对照
> **最后更新**：2026-12-10
> **覆盖**：CFG 的位图校验与 PE 元数据、CFG 的真实边界、XFG 哈希与失效场景、Windows 上 CET 的实际落地范围、编译开关与检测命令
> **参考**：Microsoft PE/COFF 规范与 PE 元数据文档、Winnt.h 的 `IMAGE_LOAD_CONFIG_DIRECTORY` 与 `PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY`、OffSec 与 Quarkslab 的 XFG 分析、Windows Internals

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

CFG/CET 题最费时间的不是绕过，而是先判断"这层保护到底开着没有"：PE 里有元数据、系统支持、进程策略三件事缺一件就等于没开。

先把"编译进去了"和"运行期真开了"分开：前者看 PE，后者看策略与系统能力；任何一层缺位，后面的绕过结论都不成立。

**信号：Load Config 里有 GuardFlags**：`dumpbin /loadconfig` 会打印 `GuardFlags` 与 `Guard CF function table`；只有 `0x100`（`CF_INSTRUMENTED`）和 `0x400`（`CF_FUNCTION_TABLE_PRESENT`）同时置位，才说明这个映像真的插了检查并带了 GFIDS 表。

**信号：导入表出现 `__guard_check_icall_fptr` 或 `__guard_dispatch_icall_fptr`**：x64 上典型形态是 `mov rax, target` 紧跟 `call [__guard_dispatch_icall_fptr]`；x86 上是 `mov ecx, target`、`call [__guard_check_icall_fptr]`、再 `call eax`。

**信号：崩溃是 fail fast 而不是访问违例**：退出码 `0xC0000409`（STATUS_STACK_BUFFER_OVERRUN），第二机会异常的 `ExceptionInformation[0]` 是 10 表示 CFG 间接调用被拦、64 表示 XFG 哈希不匹配、44 表示影子栈；普通非法地址调用是 `0xC0000005`，两者混起来会把方向带偏。

**信号：CETCOMPAT 标记加 HSP 策略**：`dumpbin /headers` 的扩展 DLL 特性里出现 CET Compatible，且运行期 `GetProcessMitigationPolicy(ProcessUserShadowStackPolicy)` 的 `EnableUserShadowStack` 为 1；只看到标记不代表硬件在拦。

**信号：调用点前有 55 位立即数**：反汇编出现 `mov r10, 0F8D8BEB272D33870h` 这类值再 `call [__guard_xfg_dispatch_icall_fptr]`，就是 XFG 调用点；目标函数入口前 8 字节存着同一量级的哈希。

按序判读，命中即停：

1. 静态看 PE：`dumpbin /headers` 的 `DllCharacteristics` 是否有 `0x4000`（`IMAGE_DLLCHARACTERISTICS_GUARD_CF`）、是否有 CET Compatible；`/loadconfig` 看 GuardFlags 与 GFIDS 表是否非空。
2. 动态看崩溃：做一次可控的间接调用劫持，比对 `0xC0000005` 与 `0xC0000409`，后者再读子码区分 CFG、XFG、影子栈。
3. 查进程策略：`Get-ProcessMitigation` 或进程内 `GetProcessMitigationPolicy`，确认 CFG 与 HSP 的**运行期**开关，不要只信 PE。
4. 查系统能力：`[Environment]::OSVersion.Version.Build` 低于 19041 就没有用户态影子栈；Windows 11 22H2 起才有内核 CET。
5. 再定路线：只有 CFG 就找有效目标做参数混淆；CFG+XFG 只在哈希匹配处做文章；CET 开着就放弃 ret 链。

**判读**：三层保护互相独立，别把它们当成一个"控制流保护"开关；后面的每一条结论都必须分别落在 CFG、XFG、CET 上。

## 核心知识点

### 1. Load Config 目录：CFG 的全部元数据都在这里

CFG 不是"编译器插几条检查"这么简单，它靠 PE 里的一张目录让 loader 建位图，这张表就是 Load Config 目录（数据目录索引 10）里的 `IMAGE_LOAD_CONFIG_DIRECTORY64`。
```text
IMAGE_LOAD_CONFIG_DIRECTORY64       x64 偏移   32 位偏移
  SecurityCookie                    0x58       0x38
  GuardCFCheckFunctionPointer       0x70       0x44
  GuardCFDispatchFunctionPointer    0x78       0x48
  GuardCFFunctionTable              0x80       0x4C
  GuardCFFunctionCount              0x88       0x50
  GuardFlags                        0x90       0x54
```

- `GuardFlags` 的 `0x00000100`（`IMAGE_GUARD_CF_INSTRUMENTED`）表示按 `/guard:cf` 插了检查，`0x00000400`（`IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT`）表示 GFIDS 表存在；两个都置位才算元数据齐了。
- `0x00010000` 是 `CF_LONGJUMP_TABLE_PRESENT`，`0x00100000` 是 `RETPOLINE_PRESENT`，`0x00400000` 是 `EH_CONTINUATION_TABLE_PRESENT`；高 4 位 `0xF0000000` 是 `CF_FUNCTION_TABLE_SIZE_MASK`（右移 28 位），普通 `/guard:cf` 该值为 0，即 GFIDS 每项 4 字节 RVA。
- `GuardCFFunctionTable` 指向按 RVA 排序的 GFIDS 数组，乱序的映像**不会被加载**；`GuardCFCheckFunctionPointer` 与 `GuardCFDispatchFunctionPointer` 应落在只读页，loader 加载时会临时改保护再写回。
- 同一目录里的 `SecurityCookie` 是 `/GS` 的栈 cookie，和 CFG 无关；把"有 cookie"当成"有 CFG"是常见误判，判据始终是 `GuardFlags`。
- **易错**：`dumpbin /loadconfig` 没有输出不等于没开，老版本 dumpbin 不认这些字段，要用 `/headers` 的 `DllCharacteristics & 0x4000` 交叉确认。

### 2. 检查点长什么样：x64 走 dispatch，x86 走 check

`/guard:cf` 生成的检查点有两种形态，取决于架构与 OS 版本，先看清是哪一种，才知道攻击者能动的是寄存器、指针还是页属性。
```asm
; x64 + Windows 10：dispatch，目标在 RAX，R10/R11 留给 dispatch
mov  rax, [rbx+18h]
call qword ptr [__guard_dispatch_icall_fptr]
; x86（以及不支持 dispatch 的 Windows 8.1 x64）：check，目标在 RCX/ECX
mov  rcx, rax
call qword ptr [__guard_check_icall_fptr]
call rax
```

- dispatch 是尾调用：校验通过后 `jmp rax` 进目标，不压返回地址，所以 CFG 对 ret 完全无感；check 是"先验后调"，中间多一次返回，两步之间寄存器还可能被别的代码改。
- `__guard_check_icall_fptr` 的默认值是 `_guard_check_icall_nop`（只 `ret`）；映像没有 `CF_INSTRUMENTED` 或系统不支持时 loader 保留 nop，支持时换成 `ntdll!LdrpValidateUserCallTarget`，dispatch 换成 `ntdll!LdrpDispatchUserCallTarget`。
- 这是**进程级**策略：`ProcessControlFlowGuardPolicy` 一关，插桩就退化成"调一次 nop"，全部放行。
- 微软文档还要求映像开 ASLR（`/DYNAMICBASE`）才强制 CFG：手工 patch 过 `DllCharacteristics`、把 ASLR 关掉的附件，等于主动放弃这一层。
- **易错**：看到 `call [__guard_dispatch_icall_fptr]` 就认定"在检查"，调试器里 `dq` 一下该指针，指向 nop 就说明这一层是空的。

### 3. 位图与校验：只问"这个地址是不是函数入口"

`LdrpDispatchUserCallTarget` 的反汇编把规则写得很直白：目标必须 16 字节对齐，且它所在的 8 字节槽在位图里被标 1。
```text
target = 0x7ffb27de1ab0          ; GFIDS 里的函数入口
r10    = target >> 9             ; 选中位图里的 64 位字
r11    = *(bitmap_base + r10*8)  ; 基址来自 ntdll!LdrSystemDllInitBlock
test   al, 0Fh                   ; 低 4 位非零 -> 直接 fail fast
r10    = target >> 3
bt     r11, r10                  ; CF=0 -> fail fast；CF=1 -> jmp rax
```

- 位图 **1 bit / 8 字节**，但 `test al, 0Fh` 又要求 16 字节对齐；GFIDS 里的函数、取过地址的 IAT thunk、longjmp 目标都会把对应槽置 1。
- 只校验目标、不校验调用点：同一个有效函数可以被任何间接调用点到，参数与原型完全不看。这就是它和 CFI 的分界线，也是"有效目标 + 参数混淆"能打穿它的原因。
- 位图在进程**私有内存**里而不是映像代码页，基址挂在 `LdrSystemDllInitBlock`（x64 上实测偏移 0xb8，随版本变动）；任意写命中它把目标槽置 1，就绕过了代码页只读这道坎。
- IAT 调用按设计不插检查（否则导入解析对不上），`call qword ptr [__imp_LoadLibraryA]` 永远绕过 CFG；IAT 的防护靠页只读，不靠位图。
- 位图基址每次进程都不同（ASLR 会重定位），脚本里不要写死地址；先用 `GetModuleHandle("ntdll")` 加偏移取 `LdrSystemDllInitBlock`，再解引用拿基址。
- **易错**：以为"只能 call 函数第一条指令"——未对齐到 16 字节的函数会把整个槽标有效，槽首那个 16 字节对齐地址可调，但它不是函数入口。

### 4. CFG 的实际边界：从有效目标到数据面

把 CFG 当成"只能调合法函数"会低估它，当成"无法绕过"又会高估它。真实边界可以归成下面几类，每一类都以"可控的间接调用点"为前提。

- 有效目标里天然有大量有用的函数：`LoadLibraryA/W`、`GetProcAddress`、`WinExec`、`msvcrt!system`、COM 的 `AddRef/Release`、`VirtualAlloc`；vtable 覆盖后挑一个"参数受控且语义有用"的目标即可，不需要 ROP。
- 调用点不校验原型，所以是类型混淆：虚调用把 `this` 当第一个参数传给目标，`this` 指向攻击者可控字符串时，`LoadLibraryA(this)` 或 `system(this)` 直接成立。
- 位图可写：任意写把目标槽置 1 之后，任意地址都成了"合法入口"，后续调用不再被拦。
- 非 CFG 模块：进程里只要有一个模块没开 `/guard:cf`，它内部的间接调用就没有检查；老 DLL、第三方插件、部分系统组件常见。
- 动态代码通道：`SetProcessValidCallTargets` 是给 JIT 用的合法 API，能调用它就能把自己的可执行页注册成有效目标，等于合法开后门。
- 栈上或全局的函数指针：C++ 的 `std::function`、`atexit`/`_onexit` 表、回调注册表里存的目标也是间接调用，改这些比找虚表稳，不用先猜对象布局。
- 异常与上下文路径：SEH handler、APC 回调、线程池 worker 的起始地址都经过间接调用，目标只要求"有效函数"，天然适合当第一跳；异常分发本身用 `.pdata` 查表，不经过位图。
- `longjmp` 目标表：`GuardLongJumpTargetTable` 只约束 `longjmp` 的去向，`setjmp` 缓冲区本身可写，但 `RtlUnwindEx` 会查表，越界目标直接 `FAST_FAIL_INVALID_LONGJUMP_TARGET`(38)。

还有一条容易被忽略的旁路：老映像把 `__guard_*_fptr` 放在可写页时，改成 nop 桩就废掉整层；现代映像该页只读，要先改页属性。

**边界总结**：CFG 只回答"目标地址是否有效"，不回答"调用者是否有权调它"，所以它的天敌是类型混淆与合法目标复用，而不是 ROP。

### 5. XFG：把调用点哈希也算进来，以及它为什么仍会失效

`/guard:xfg`（VS 2019 16.4+ 起，Windows 10 1809+ 有运行期支持）在 CFG 之上加了一层"调用点类型哈希"，但它的校验对象仍是函数，不是对象身份。
```asm
mov  r10, 0F8D8BEB272D33870h    ; 调用点：按原型算出的 55 位哈希
mov  rax, [rbx+18h]
call qword ptr [__guard_xfg_dispatch_icall_fptr]
; LdrpDispatchUserCallTargetXFG: cmp r10, [rax-8] -> 不等则 fail fast
```

- 哈希按函数原型算（函数名、参数个数与类型、返回类型，C++ 还含类层次），编译期写死在调用点；目标函数入口**前 8 字节**存着自己的哈希，运行期 `cmp r10, qword ptr [rax-8]`。
- 早期 insider 实现在哈希不匹配时会**回落到 CFG 位图检查**，等于降级成 CFG；发布版改成直接 fail fast（子码 64，`FAST_FAIL_GUARD_ICALL_CHECK_FAILURE_XFG`），这是版本差异，必须实测。
- 失效场景一：老系统或未开 XFG 的模块，调用点根本没有哈希，等价于纯 CFG。
- 失效场景二：C 语言原型信息缺失（`void (*)(void)`、K&R 风格、强制转换）时哈希退化成"无类型"桶，同桶函数可以互换。
- 失效场景三：哈希只保证"同型"，不保证"同语义"，两个都收 `char*`、都返回 `int` 的函数互换依然通过；这是 XFG 下最现实的类型混淆面。
- 失效场景四：`[rax-8]` 的哈希槽本身可写，改它就能让任意目标通过类型检查，前提是先从调用点指令里读出那 55 位值。
- 失效场景五：JIT 或运行时生成的代码没有哈希槽，只能靠 `SetProcessValidCallTargets` 一类注册接口放行，注册范围之外一律 fail fast。
- **易错**：以为 XFG 管 ret——它只管间接 call/jmp，后向边归影子栈；也别把"有 XFG 调用点"当成"XFG 已生效"，策略与 OS 版本同样要查。

### 6. Windows 上的 CET：影子栈落地了，IBT 没有

Windows 的用户态 CET 只有一个可开关的子特性——影子栈，官方叫 Hardware-enforced Stack Protection（HSP），起点是 Windows 10 2004（build 19041）。

- 策略结构 `PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY` 的位：bit0 `EnableUserShadowStack`、bit1 `AuditUserShadowStack`、bit2 `SetContextIpValidation`、bit3 `AuditSetContextIpValidation`、bit4 `EnableUserShadowStackStrictMode`、bit5 `BlockNonCetBinaries`、bit6 `BlockNonCetBinariesNonEhcont`、bit7 `AuditBlockNonCetBinaries`、bit8 `CetDynamicApisOutOfProcOnly`、bit9 `SetContextIpValidationRelaxedMode`。
- `EnableUserShadowStack` 走**兼容模式**：只有发生在 CETCOMPAT 模块里的 #CP 才致命，非 CETCOMPAT 模块的 ret 覆写会被系统修复 SSP 后放行；只有 bit4 的 strict 模式才让所有违规致命，且 strict 只能升级、不能降级。
- 开关时机在进程创建（父进程的 `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` 或系统按映像的 CETCOMPAT 标记决定）；运行期 `SetProcessMitigationPolicy` 既不能打开它也不能关闭它，只能把兼容模式升到 strict。
- `AuditUserShadowStack`（bit1）与 `AuditSetContextIpValidation`（bit3）是"只记不杀"的观察档：违规放行并写事件日志，适合先在生产上摸底再转强制。
- `BlockNonCetBinaries`（bit5）与 `BlockNonCetBinariesNonEhcont`（bit6）是加载期拒绝策略，前者拒非 CETCOMPAT 模块，后者连没有 ehcont 元数据的模块一起拒；它们能在进程启动后再打开，但打开后不可关。
- IBT 在用户态**没有对应策略位**：整个 HSP 结构里全是影子栈字段，没有任何前向边开关。面向第三方用户态进程的 IBT 强制至今没有落地，前向边只在内核 CET（Windows 11 22H2 + HVCI）里才谈得上。
- `SetContextIpValidation` 是给"改上下文绕过"上的锁：`SetThreadContext`/`RtlRestoreContext` 改 RIP 时要过 IP 校验（正常模式要求 IP 在带 ehcont 元数据的映像或动态注册范围内），relaxed 模式才会放过动态代码。
- **易错**：把"打了 CETCOMPAT 标记"当成"影子栈已开"——标记只表示"可被强制"，还要看策略位与 CPU；反过来，把"策略开了"当成"所有模块都拦"，兼容模式下非 CETCOMPAT 模块照样能 ret。
- 观测方式：影子栈违规同样是 `0xC0000409`，WER 记录里通常带 `FAST_FAIL_GUARD_SS_FAILURE`(44)；调试器里断在 `ret` 上看 `rsp` 与影子栈指针是否一致，比翻事件日志快。

## 攻击链与解题流程

先把保护栈的三层分别落实，再决定打哪条边。下面五步按"静态→运行期→调用点→目标→后向边"的顺序推进。

### Step 1：静态确认保护栈

**目的**：在拿到运行环境之前，先确定 CFG、XFG、CET 三层各自的存在与强度，避免后面白做实验。
**命令**：`dumpbin /headers /loadconfig chall.exe`，再用 `winchecksec` 交叉；重点看 `DllCharacteristics & 0x4000`、`GuardFlags`、GFIDS 表地址与 CET Compatible 标记。
**失败分支**：dumpbin 版本太老不打印 GuardFlags 时，改用 Python 的 pefile 读 `DIRECTORY_ENTRY_LOAD_CONFIG`；不要把"没打印"当成"没开"。

### Step 2：拿运行期真值

**目的**：区分"编译进去了"与"策略真开了"，只有后者决定能不能打。
**命令**：进程内 `GetProcessMitigationPolicy(GetCurrentProcess(), ProcessControlFlowGuardPolicy/ProcessUserShadowStackPolicy, ...)`；外部用 `Get-ProcessMitigation -Name chall.exe`；OS 版本用 `[Environment]::OSVersion.Version.Build`。
**失败分支**：只有远程、拿不到进程内执行时，在调试器里对 `LdrpDispatchUserCallTarget` 下断看是否命中；仍不行就看 WER 记录里的 `0xC0000409` 与子码，并在结论里标注"未验证"。

### Step 3：定位可控的间接调用点

**目的**：找到"攻击者能改指针、程序会间接调用"的那一处，这是 CFG 下唯一的入口。
**命令**：在 IDA 里交叉引用 `__guard_dispatch_icall_fptr` 与 `__guard_check_icall_fptr`，再找虚表写、回调注册（`SetWindowLongPtr`、`SetTimer`、`RegisterClass`）、COM 接口与函数指针数组。
**失败分支**：只有直接调用或 IAT 调用说明根本不过 CFG，转去打数据面或 IAT 页属性；不要硬凑一个"CFG 绕过"。

### Step 4：选有效目标做参数混淆

**目的**：在不 ROP 的前提下拿到一次"参数可控的合法函数调用"。
**命令**：导出/导入表加 GFIDS 表求交集，筛"首参可控、内部会解引用或加载"的函数；`LoadLibraryA`、`WinExec`、`system`、`memcpy`、COM `AddRef` 是常用候选；有调用能力时用 `SetProcessValidCallTargets` 把自建页注册成有效。
**失败分支**：XFG 开着且哈希不匹配时，先换"同原型"的函数，再考虑改 `target-8` 的哈希（需要任意写且知道调用点的 55 位值）。

### Step 5：处理 ret 与影子栈

**目的**：CFG 只管前向边，后向边由影子栈负责，这一步决定还能不能用 ROP。
**命令**：先读 `EnableUserShadowStack` 与 `EnableUserShadowStackStrictMode`；没开就正常 ROP；兼容模式且目标模块非 CETCOMPAT 时仍可 ret；strict 模式则转 JOP/COP 或纯数据面。
**失败分支**：把所有 CETCOMPAT 模块都当成"拦"，或把兼容模式当成"全放行"，都会导致链在第一步就断；用"同模块两次 ret 覆写"的对照实验确认。

## 常见变体与绕过

- **vtable 覆盖打有效目标**（特征：对象首字段是 vftable，目标在 GFIDS 里）→ 应对：挑同参数形状的有用函数，把 `this` 当第一参数；XFG 下必须先过哈希。

- **回调与窗口过程**（特征：`SetTimer`、`EnumWindows`、`RegisterClass` 注册的函数指针）→ 应对：系统会用固定参数调用它，适合做"只触发一次"的干净原语，参数量少反而好控。

- **异常与展开路径**（特征：可控 `.pdata`、`RtlAddFunctionTable`、伪造 `EXCEPTION_RECORD`）→ 应对：异常分发不查 CFG 位图，可换 RIP；注意 x64 的 `.pdata` 范围校验与 SafeSEH 的等价物。

- **非 CFG 模块**（特征：某个已加载 DLL 的 `GuardFlags` 为 0）→ 应对：用它内部的间接调用或函数指针表，等于在进程里开了一个不受检的口子。

- **位图写入**（特征：已有任意写）→ 应对：先把目标槽置 1 再调用；先泄露 `LdrSystemDllInitBlock` 拿位图基址，注意偏移随版本变。

- **改写 `__guard_*_fptr`**（特征：指针所在页可写，多见于老映像）→ 应对：换成 nop 桩或 `jmp rax` 桩；现代映像该页只读，要先改页属性，代价更高。

- **动态代码注册**（特征：JIT、`VirtualAlloc` 后的可执行页）→ 应对：`SetProcessValidCallTargets` 与 `SetProcessDynamicEnforcedCetCompatibleRanges` 是官方降级口，能调就是合法后门。

- **CET 兼容模式**（特征：HSP 开着但没有 strict）→ 应对：找进程内非 CETCOMPAT 的模块，在它的 ret 上做文章；strict 模式下这条路封死。

## 工具与脚本模板

先静态后动态，命令都按"能直接粘"的形态给；输出为空要单独记一笔，空不等于没有。

    - dumpbin /headers /loadconfig：看 DllCharacteristics 的 0x4000、CET Compatible、GuardFlags 与 GFIDS 表地址
    - winchecksec：一条命令给 CFG/XFG/CET/GS/ASLR 结论，适合批量扫附件
    - PE-bear 或 CFF Explorer：图形化看 Load Config 目录、GFIDS 表项与函数对齐
    - IDA 或 Ghidra：交叉引用 __guard_dispatch_icall_fptr 找全部间接调用点
    - WinDbg：`x ntdll!Ldrp*CallTarget*` 定位三个校验函数，`dt ntdll!LdrSystemDllInitBlock` 取位图基址
    - WinDbg 断点：`ba w1` 盯 `__guard_dispatch_icall_fptr` 所在页，能抓到"谁在改指针"
    - Get-ProcessMitigation：PowerShell 一条命令列出 CFG/HSP/ACG 的运行期状态
    - Process Explorer 或 Process Hacker：进程属性里的 Mitigations 标签，看单个模块的 CETCOMPAT
    - 事件查看器：Microsoft-Windows-Security-Mitigations/UserMode 与 WER 1000，读 0xC0000409 的子码
    - pefile（Python）：脚本化解析 GuardFlags、GFIDS 表与 Load Config 全部字段
    - Python 加 capstone：批量反汇编 `__guard_dispatch_icall_fptr` 的交叉引用，输出调用点清单
    - x64dbg 加 ScyllaHide：本地复现 fail fast，直接读 ExceptionInformation[0]

批量解析 PE 元数据的最小脚本，字段名以 pefile 版本为准；`0x0A` 就是 Load Config 目录索引。
```python
import pefile
pe = pefile.PE("chall.exe", fast_load=True)
pe.parse_data_directories([0x0A])
cfg = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
print("GuardFlags:", hex(cfg.GuardFlags))
print("GFIDS:", hex(cfg.GuardCFFunctionTable), cfg.GuardCFFunctionCount)
print("check ptr:", hex(cfg.GuardCFCheckFunctionPointer))
print("DLL char CF:", bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 进程直接退出，退出码 -1073740791（0xC0000409），没有访问违例 | fail fast，CFG/XFG/影子栈都会走这条路径 | 读 `ExceptionInformation[0]`：10 是 CFG、64 是 XFG、44 是影子栈 |
| `dumpbin /loadconfig` 什么都没打印 | 链接没加 `/guard:cf`，或 dumpbin 太老不认字段 | 用 `/headers` 的 `DllCharacteristics & 0x4000` 交叉确认，别只看一处 |
| 有 CFG，vtable 覆盖后还是崩 | 目标不在 GFIDS 或位图里，或没对齐到 16 字节 | 从 GFIDS 表里挑地址，不要用函数中段或未对齐地址 |
| 换了有效函数，崩在 `cmp r10, [rax-8]` | XFG 哈希不匹配，调用点原型与被调函数不同 | 找同原型函数；或改 `target-8` 的哈希，但需要任意写且知道 55 位值 |
| 明明有 CETCOMPAT，ret 覆写照样通 | 兼容模式下非 CETCOMPAT 模块不致命，或策略没开 | 查 `EnableUserShadowStack` 与模块级标记，strict 模式才是全拦 |
| `SetThreadContext` 改 RIP 被拒 | `SetContextIpValidation` 生效，IP 不在 ehcont 或动态注册范围内 | 放弃改上下文，转 JOP/COP，或在合法注册范围内选目标 |

验证要点：

- 静态与运行期必须成对：`GuardFlags` 只证明"编译进去了"，`GetProcessMitigationPolicy` 才证明"真开了"。
- 用有效目标与无效目标各调一次做对照，崩溃码不同，才能证明检查点真的在跑。
- XFG 的对照是"同原型"与"不同原型"两个目标：前者通过、后者 fail fast，才说明哈希在起作用。
- CET 的对照是"主模块"与"非 CETCOMPAT 模块"各覆写一次 ret：只有后者被放行，才说明兼容模式在放水。
- 结论里标注证据等级：只读过 PE 的写"静态确认"，跑过进程内查询的写"运行期确认"，两者别混。

## 进阶方向

- 位图粒度与"未对齐函数"的真实布局，值得拿 ntdll 的 GFIDS 表做统计，验证 16 字节槽的标记规则。
- XFG 的 55 位哈希算法（Quarkslab 有逆向）与 C++ 类层次的参与方式，可做成"同型函数"搜索器。
- HVCI 下的 kCFG 与 kCET：位图与影子栈页表都由 HVCI 担保，绕过要先破 HVCI。
- ehcont（`/guard:ehcont`）与 `SetContextIpValidation` 的交互，是"异常上下文攻击"的新边界。
- ARM64 Windows 上的 CFG/CET（BTI）与 x64 的差异，尤其 dispatch 桩的形态。
- 把"PE 元数据 + 运行期策略"固化成一张检查表，接进题目的 triage 脚本。
- 把 XFG 哈希槽与 CFG 位图的可写性放在一起比较，能看出两层保护在数据面上的共同弱点。
- `SetProcessDynamicEHContinuationTargets` 在真实运行时里的调用模式，值得拿浏览器样本做统计。

## 参考来源

1. Microsoft PE/COFF 规范（Load Configuration Structure 一节）
2. Microsoft《PE 元数据》（CFG 的 GFIDS 表、GuardFlags 与导出抑制语义）
3. Winnt.h 的 `IMAGE_LOAD_CONFIG_DIRECTORY`、`PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY`、`FAST_FAIL_*` 常量
4. Microsoft《Control Flow Guard》与《Hardware-enforced Stack Protection》官方文档
5. OffSec《eXtended Flow Guard Under The Microscope》、Quarkslab《How the MSVC Compiler Generates XFG Function Prototype Hashes》
6. 《Windows Internals》第 7 版，以及 Connor McGarr 的 CFG/CET 系列分析