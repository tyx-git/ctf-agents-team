---
title: "CTF Reverse - Hook 与 Detour：识别、还原与对抗"
categories: ["reverse"]
topics:
  - "inline hook"
  - "IAT hook"
  - "syscall hook"
  - "trampoline"
  - "还原"
signals:
  - "函数开头字节为 E9 xx xx xx xx、FF 25 xx xx xx xx、68 xx xx xx xx C3 或 EB xx"
  - "函数前 5 字节与符号表中该函数的原始序言不符"
  - "内存出现 rwxp 匿名段，或 /proc/self/maps 中 .text 被标成可写"
  - "strings 命中 DetourAttach、MH_EnableHook、frida、xposed、Substrate"
  - "调用栈缺少 ntdll 帧，或 syscall 指令落在非 ntdll 模块"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Hook 与 Detour：识别、还原与对抗

> **适用版本**：x86/x64 PE 与 ELF、ARM32/ARM64；x64dbg 2024 后快照、WinDbg 10.x、Frida 16.x、Detours 4.x、MinHook 1.3.x、Capstone 5.x
> **最后更新**：2026-12-10
> **覆盖**：inline hook、IAT/EAT hook、syscall hook 的字节特征、检测路径与还原手法
> **参考**：Detours、MinHook、Frida、Scylla、Capstone 文档与 PE/COFF 规范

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

**信号一：函数入口被改写成跳转**

在 `objdump -d`、IDA 或 x64dbg 里看目标函数前 5 字节，出现 `E9` 后跟 4 字节相对偏移，就是最典型的 inline hook。x64 还会出现 6 字节 `FF 25`、12 字节 `48 B8 … FF E0`、6 字节 `68 … C3`；ARM64 是 16 字节的 `ldr x16,#8; br x16` 加 8 字节目标。判据是跳转目标落在所有已加载模块之外，或落在一块没有文件映射的匿名可执行页上。

**信号二：静态文件与内存字节不一致**

程序行为与静态反汇编对不上时，先做磁盘/内存对照：从文件读 `.text` 原始字节，再从进程内存读同一 RVA。若某函数开头 5 字节在两边不同，且内存侧是跳转指令，即确认被运行时改写。反过来，内存侧与原版完全相同却被 hook，说明 hook 发生在 IAT、EAT 或 syscall 层，不在函数体。

**信号三：导入表或导出表项越界**

PE 的 IAT 项在正常程序里必然落在目标 DLL 的映像范围内。用调试器跟随 `call [IAT项]` 落到一个陌生地址，或 IAT 项的值大于该 DLL 的 `SizeOfImage`，说明表项被改写。导出表同理：`GetProcAddress` 拿到的地址若在模块外，多半是 EAT 被改。

**信号四：框架字符串与工具指纹**

`strings` 命中 `DetourAttach`、`MH_EnableHook`、`frida`、`xposed`、`Substrate`，基本可直接判定是 hook 框架题。再配合导入表里的 `VirtualProtect`、`VirtualAlloc`、`FlushInstructionCache`，以及内存里的 `rwxp` 段，可以定位 hook 安装点。注意 `Detours` 会在每个被 hook 函数前留一段跳板，字符串往往只出现在一次初始化路径里。

## 核心知识点

### 1. inline hook：入口改写与 trampoline

inline hook 直接改函数开头的机器码，把执行流劫到自己的函数，处理完再跳回原逻辑。它不依赖导入表，因此对模块内部函数同样有效，是 CTF 里最常见的一类。

| 形态 | 字节 | 长度 | 说明 |
|---|---|---|---|
| jmp rel32 | `E9 xx xx xx xx` | 5 | 目标 = 入口 + 5 + 有符号 rel32 |
| jmp [rip+disp32] | `FF 25 xx xx xx xx` | 6 | x64，指针槽需在 ±2GB 内 |
| mov rax,imm64;jmp rax | `48 B8 … FF E0` | 12 | x64 远跳，无距离限制 |
| push imm32;ret | `68 xx xx xx xx C3` | 6 | 热补丁常用；x64 下 imm32 符号扩展 |
| ARM64 字面量 | `50 00 00 58 00 02 1F D6` + 8 字节 | 16 | `ldr x16,#8; br x16` |
| ARM32 字面量 | `04 F0 1F E5` + 4 字节 | 8 | `ldr pc,[pc,#-4]`，目标在下一字 |

`trampoline` 是配套件：把被覆盖的原始字节（按指令边界取 ≥5 字节）复制到可执行内存，末尾补一条跳回 `入口+len` 的 jmp。复制时必须修正两类相对引用：`E8/E9` 的 rel32，以及 x64 的 RIP 相对 `disp32`，否则跳板里的指令会指错地方。

**判据**：入口前 5 字节与磁盘同偏移处不同；`E9` 目标不在任何模块映像内；跳板所在页为 `PAGE_EXECUTE_READWRITE` 且无对应文件映射。

### 2. IAT/EAT hook：改指针而不是改代码

PE 导入表是 `IMAGE_IMPORT_DESCRIPTOR` 数组，每项 20 字节，关键字段为 `OriginalFirstThunk`（指向 INT，存函数名或序号 RVA）与 `FirstThunk`（指向 IAT）。加载器把解析出的地址写进 IAT，调用方通过 `call [IAT项]` 间接跳转，因此改一项即可劫持全部调用点，且 `.text` 一个字节都不动，静态检查完全干净。

- **绑定导入**：`IMAGE_BOUND_IMPORT_DESCRIPTOR` 记录绑定时的时间戳，绑过后 IAT 里直接是地址；只改一项，后续重绑定会覆盖回去。
- **延迟导入**：`IMAGE_DELAYLOAD_DESCRIPTOR` 首次调用才解析，hook 点必须放在解析之后。
- **磁盘对照**：磁盘上的 IAT 项还是 INT 的 RVA 或 0，内存里已被解析成地址，两者只能比项数与归属模块，不能直接比数值。
- **转发导出**：`AddressOfFunctions` 里的 RVA 落在导出目录范围内时表示 forwarder 字符串而非代码，别误判成 hook。
- **EAT**：导出目录的 `AddressOfFunctions` 是 RVA 数组，`AddressOfNames`/`AddressOfNameOrdinals` 负责名字到序号；改 `AddressOfFunctions[序]`，所有 `GetProcAddress` 调用者都会拿到自己的函数。

**判据**：IAT 项的值落在目标 DLL 映像之外，或等于另一模块基址加偏移；`GetProcAddress` 返回值与 IAT 项不一致；导出函数 RVA 指向模块外。

内核侧 SSDT hook 是同一思路换表：改 `KeServiceDescriptorTable` 指向的 `KiServiceTable` 表项。它需要驱动权限，与用户态 IAT hook 不同层，但检测逻辑一致——表项还原出的地址不在 ntoskrnl 映像内即异常。

### 3. syscall 层：绕过用户态 hook 的正路

x64 上 `ntdll` 的每个 `Nt*` 都是一段固定 stub，用户态 hook 通常就挂在这里——改 `mov eax,imm32` 的立即数，或把整段换成 jmp。

```asm
mov r10, rcx        ; 4C 8B D1
mov eax, 0x12       ; B8 12 00 00 00   ← SSN
syscall             ; 0F 05
ret                 ; C3
```

程序若自己内联 `syscall` 并按 SSN 直接进内核，就完全绕开这些 hook，这是"明明 hook 了却抓不到"的典型原因。

- **SSN 获取**：Hell's Gate 读 stub+4 处的 `imm32`；stub 被改时用 Halo's Gate，看相邻 `Nt*` 的 SSN 加减差值反推；x86/WoW64 另走 `int 0x80`，SSN 在 `eax`，参数经 `edx` 指向的栈块传递。
- **内核表**：`KiServiceTable` 的 x86 表项是 4 字节绝对地址；x64 是压缩偏移，`项 >> 4` 得相对表基址的有符号偏移（按 bit27 符号扩展），必须先还原地址再判断归属；`KeServiceDescriptorTableShadow` 覆盖 win32k 的 GUI 服务，`SSDTShadow` 之名由此而来。
- **InstrumentationCallback**：`NtSetInformationProcess(ProcessInstrumentationCallback)` 注册后，每次系统调用返回都先跳回调，等效全局 syscall hook；指针在 TEB/PEB 结构内（Win10 x64 常见 0x2C8 附近，随 build 变动，需按符号核对）。

**判据**：`syscall` 指令地址不在 `ntdll` 的 `.text` 内；stub 首字节不是 `4C 8B D1 B8`；`ntdll` 某段变成 `E9`；调用栈没有 `ntdll` 帧。

### 4. 检测：磁盘、内存、栈三路对照

检测核心是"找到第二份真本"。只要磁盘文件可信，就能逐字节比对；文件不可信时，靠页属性与指针归属反推。

- **磁盘 vs 内存**：用 `ReadFile` 读原始文件，按 `IMAGE_SECTION_HEADER` 的 `PointerToRawData`/`VirtualAddress` 映射 `.text`，与内存同 RVA 比较。PE 若发生重定位，`.text` 内绝对地址会变，先跳过重定位块或只比函数前 16 字节。
- **页属性**：`VirtualQuery` 读 `Protect`；`.text` 正常为 `PAGE_EXECUTE_READ`（0x20），出现 `PAGE_EXECUTE_READWRITE`（0x40）说明运行期被改过，记下调用者返回地址。
- **指针归属**：`GetProcAddress` 与 IAT 项对比；IAT 项应落在目标 DLL 映像内。
- **映像来源**：`NtQueryVirtualMemory` 的 `MappedFilename` 能看出页属于哪个文件；匿名 RWX 页没有文件名，是跳板的高危特征。
- **残留字节**：`E9` 只占 5 字节，原指令更长时，跳转后剩半条指令留在内存；从 `入口+5` 反汇编得到无意义字节，是 hook 的强指纹。
- **栈回溯**：用户态 hook 会在栈里留下 hook 模块的帧；直接 syscall 则完全没有 `ntdll` 帧。
- **PEB/TEB**：`PEB->BeingDebugged`（偏移 0x2）常被一并改写，但它只能当辅助证据。
- **符号对照**：有 PDB 时用符号服务器镜像核对 `.text` 校验和，比逐个函数比对更快定位差异。

**判据**：三路中任意两路同时异常即可确认；仅页属性异常可能是 JIT 或解壳器的正常行为。

### 5. 还原：先拿原始字节，再决定补哪层

还原 inline hook 的标准做法是"在 hook 写入前抓一份原字节"，或从跳板反推。

1. 在入口下**硬件执行断点**或 `int3`，首次命中时读入口字节；若 hook 已装，读到的就是跳转本身。
2. 从跳转目标读 trampoline：开头通常就是被偷的原始指令，末尾一条跳回 `入口+len` 的 jmp，据此反推 len 与原字节。
3. 磁盘文件仍可信时直接取磁盘字节；被加壳则先脱壳到 OEP 再 dump。
4. 写回：`VirtualProtect` 改 RWX → `memcpy` → 改回 RX → `FlushInstructionCache`。
5. 多线程进程先 `SuspendThread` 全部线程再改字节，否则可能改到一半被调度执行而崩溃。

绕开而不还原同样常见：IAT hook 就自己 `LoadLibrary` + `GetProcAddress` 重取地址；syscall hook 就自写 stub 直接 `syscall`；EAT hook 就按序号而非名字取函数。

**判据**：还原后入口字节与磁盘一致且函数能正常返回；仍崩溃多半是 stolen bytes 切断指令或没修 rel32/RIP 相对偏移。

### 6. 常见题型：hook 只是壳，flag 在数据流里

- **校验恒真**：`check` 被改成 `mov eax,1; ret`，程序继续走成功分支，flag 常在成功分支的解密逻辑里，静态跟数据流即可。
- **反调试被 hook**：`IsDebuggerPresent` 恒返回 0，但第二处用 `NtQueryInformationProcess` 或 `PEB->BeingDebugged`，要两处都过。
- **直接 syscall 取 flag**：程序自己 `syscall` 读文件或解密，用户态 hook 全失效；跟 SSN 与 `rcx`/`rdx`/`r8`/`r9` 参数。
- **trampoline 藏逻辑**：跳板里先 XOR 解密一段数据再跳回，断在跳板上单步即可见明文。
- **VEH 接管**：入口写 `0xCC` 或设 `PAGE_GUARD`，异常处理里改 `RIP`；跟 `EXCEPTION_BREAKPOINT`/`EXCEPTION_GUARD_PAGE` 分支。
- **只 hook 一个 API**：例如只改 `ReadFile` 的 IAT 项，`.text` 干净，答案在 IAT 项指向的函数里。
- **双向 hook**：进入时改参数、返回时改结果，单看一处看不到全貌，要在 `onEnter`/`onLeave` 两侧都断。
- **初始化期 hook**：在 `DllMain` 或全局构造函数里安装，主逻辑开始前就生效，断点必须下在入口点之前。

**判据**：成功分支前的常量比较被删、入口只剩一条跳转、IAT 项指向模块外，三者任一成立就按 hook 题处理，而不是去逆校验算法。

## 攻击链与解题流程

### Step 1：定位可疑入口

- **目的**：找出被改写的函数入口与跳转目标。
- **命令**：`objdump -d -M intel ./chall | grep -B1 -A3 "e9 "`；x64dbg 用 `Ctrl+G` 跳地址、`Alt+E` 看模块。
- **失败分支**：入口字节正常但行为异常 → 转 Step 2，查 IAT/EAT 与 syscall 层。

### Step 2：判定 hook 层级

- **目的**：区分 inline、IAT/EAT、syscall、VEH 四类，决定后续手法。
- **命令**：`dumpbin /imports chall.exe`；`readelf -r ./chall`；调试器里跟随 `call [IAT项]`；`!dh chall -f` 看段表。
- **失败分支**：导入导出都正常 → 看 `.text` 与匿名 RWX 段，转向 syscall stub 与 VEH 注册点。

### Step 3：建立磁盘/内存对照

- **目的**：拿到原版 `.text`，把"哪几个字节被改"变成确定集合。
- **命令**：`objdump -d ./chall > disk.asm`；脚本按节表偏移读文件并逐函数比较前 16 字节。
- **失败分支**：文件被加密或压缩（UPX 等）→ 先脱壳再对比；两边一致 → hook 是运行期才装的。

### Step 4：动态抓安装点

- **目的**：在写入瞬间截获原始字节，或直接抓跳板内容。
- **命令**：`ba r1 <入口>` 硬件断点；对 `VirtualProtect`/`VirtualAlloc` 下断；Frida 用 `Interceptor.attach` 打印 `args`。
- **失败分支**：反调试让断点失效 → 换 VEH 或硬件断点；hook 早于进程启动（注入/AppInit）→ 改走静态还原。

### Step 5：还原或绕过并验证

- **目的**：恢复原函数，或绕过 hook 直接拿到 flag。
- **命令**：写回原字节并改回页属性；或按 SSN 自写 `syscall` stub；或 patch 校验返回值。
- **失败分支**：写回后崩溃 → 检查 stolen bytes 边界与重定位；校验仍失败 → 还有第二处 hook 或完整性校验。

## 常见变体与绕过

- **热补丁 hook**：编译器在函数前留 `mov edi,edi`（`8B FF`）两字节空隙，hook 方在其上写 5 字节 jmp，入口的函数体本身保持完整，只看入口容易漏。
- **只改 IAT 一项**：函数体干净、`.text` 校验通过，异常只在调用点出现，必须查表项而不是查代码。
- **EAT hook**：改 `AddressOfFunctions` 的 RVA，只影响按名字取地址的调用者，按序号直接调的路径不受影响。
- **syscall stub 改写**：`ntdll` 的 `mov eax,imm32` 被换成 jmp，SSN 需要从相邻 stub 推算。
- **InstrumentationCallback**：每次系统调用返回都进回调，栈上看不到 `ntdll` 帧，是较新的全局 hook 形态。
- **VEH + Guard Page**：`PAGE_GUARD` 触发 `EXCEPTION_GUARD_PAGE`，handler 改 `RIP` 或 `EFLAGS` 后继续，代码字节可能完全没动。
- **int3 单字节 hook**：入口只写 `0xCC`，由调试器或 VEH 捕获，恢复原字节后单步执行，靠"入口首字节是 CC"识别。
- **双重 hook**：inline 跳板里再改 IAT，还原一层还有一层，要跟到第二跳才见真身。

## 工具与脚本模板

**x64dbg + Scylla：主力工作台**

    # Alt+E 模块窗口 → 双击目标模块，Ctrl+G 跳入口
    # 右键 Follow in Dump，与磁盘同 RVA 字节对比
    # 补丁：右键 Assemble 写 jmp，或 Binary → Edit 直接改字节
    # Scylla：IAT Autosearch → Get Imports → Trace → Fix Dump

**WinDbg：模块完整性对照**

    !dh chall -f              # 段表、导入导出目录
    !chkimg -d chall          # 内存镜像与符号服务器比对，列出差异字节
    lm m chall                # 确认模块基址与范围
    bp chall!check            # 入口断点，配合 u 反汇编

**Frida：运行时看调用与返回值**

    Interceptor.attach(Module.getExportByName(null, 'IsDebuggerPresent'), {
      onLeave(ret) { console.log('ret=', ret); ret.replace(0); }
    });
    // 需要写内存时先 Memory.protect(ptr, size, 'rwx')

**Detours / MinHook 源码要点**

    Detours：DetourTransactionBegin → DetourUpdateThread → DetourAttach → Commit
    DetourAttach 改入口 5 字节 jmp，trampoline 保存原始指令并修正相对跳转
    MinHook：MH_Initialize → MH_CreateHook → MH_EnableHook
    按指令长度决定 patch 大小，支持 5/6/12 字节入口改写

**Capstone：反汇编跳板找目标**

    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for i in md.disasm(code, base):
        print(hex(i.address), i.mnemonic, i.op_str)

**objdump / dumpbin：静态第一眼**

    objdump -d -M intel ./chall | sed -n '/<check>:/,+40p'
    objdump -h ./chall                    # 节表与文件偏移
    dumpbin /imports /exports chall.exe   # 导入导出目录

**pefile：批量核对 IAT 与节属性**

    import pefile
    pe = pefile.PE('chall.exe', fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        print(d.dll, [hex(i.address) for i in d.imports][:4])

**Cheat Engine：代码替换对照**

    Memory View → Ctrl+G 跳地址 → 右键 Assemble 写指令
    与 x64dbg patch 后的字节互相验证，确认改的是同一处

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 入口 `E9` 目标在模块外但程序正常 | 跳到 trampoline，属正常 hook 结构 | 跟到跳板读被偷字节再判断 |
| 写回原字节后崩溃 | stolen bytes 切断指令或重定位未修 | 按指令边界取 ≥5 字节并修 rel32 |
| IAT 全正常但行为仍异常 | hook 在 EAT 或 syscall 层 | 查导出表与 ntdll stub 首字节 |
| `.text` 页属性是 RWX | 运行期 `VirtualProtect` 改过 | 记录改写者返回地址并下断 |
| 断点不生效 | 反调试或硬件断点检测 | 换 VEH、硬件断点或先 patch 检测 |
| 直接 syscall 仍失败 | SSN 被改或位数不对 | 用相邻 stub 推 SSN，确认 x86/x64 |

验证顺序：先静态确认字节差异，再动态确认跳转目标，最后用还原后的程序跑通原始输出；三者不一致时以动态为准。

## 进阶方向

- 用 Unicorn 模拟执行 trampoline，自动还原被偷指令并重建可调用桩。
- 汇总多个 Windows build 的 `ntdll` stub 布局，自建 SSN 表以应对 stub 被改。
- 用 ETW/ETW-TI 监控 `NtProtectVirtualMemory`，在 hook 安装瞬间抓现场。
- 内核侧检测 `KiServiceTable` 表项归属与 `InstrumentationCallback` 注册。
- Capstone 加符号执行，自动识别 hook 链并生成还原脚本。
- 把入口跳转扫描做成 IDAPython 批量任务，出题/做题都能一键列出可疑函数。

## 参考来源

- [Microsoft Detours](https://github.com/microsoft/Detours) — 访问于 2026-12-10
- [MinHook](https://github.com/TsudaKageyu/minhook) — 访问于 2026-12-10
- [Frida](https://frida.re/docs/home/) — 访问于 2026-12-10
- [Capstone](https://github.com/capstone-engine/capstone) — 访问于 2026-12-10
- [Scylla](https://github.com/NtQuery/Scylla) — 访问于 2026-12-10
- [PE/COFF 规范](https://learn.microsoft.com/windows/win32/debug/pe-format) — 访问于 2026-12-10
