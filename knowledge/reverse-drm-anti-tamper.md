---
title: "CTF Reverse - 商业保护壳与反篡改：VMProtect、Denuvo 与 Steam DRM"
categories: ["reverse"]
topics:
  - "VMProtect/Themida 的虚拟化段识别"
  - "Denuvo 的触发与校验点"
  - "Steam Stub 的入口还原"
  - "反调试与完整性自校验"
signals:
  - "节名异常（.vmp0/.themida/.bind）或熵值极高"
  - '入口点跳到只有 push/大型 switch 的"虚拟机"代码'
  - "存在 .text 校验和与 CRC 循环"
  - "程序在调试器下直接退出或变慢"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 商业保护壳与反篡改：VMProtect、Denuvo 与 Steam DRM

> **适用版本**：VMProtect 3.x（3.5 之后的 vm_entry 布局需实测）、Themida/WinLicense 3.x、Denuvo Anti-Tamper 现役版本（闭源，行为随游戏更新）、SteamStub DRM 2.x/3.x、x64dbg 2024+、Scylla 0.9.8、Steamless 3.x
> **最后更新**：2026-12-10
> **覆盖**：保护壳分类与识别、脱壳通用流程（OEP/IAT/重定位）、VMProtect 虚拟化段与 handler 语义恢复、Denuvo 触发与判定、Steam Stub 入口还原、反调试与反虚拟机对抗、CTF 取舍
> **参考**：VMProtect 官方手册、Oreans Themida 产品页、x64dbg 文档、ScyllaHide 仓库、Steamworks Steam DRM 文档

**与既有文章的分工**：`reverse-obfuscation-vm.md` 讲通用混淆、控制流平坦化与自研 VM 的还原方法论；`reverse-anticheat-kernel.md` 从内核驱动视角讲反作弊与调试检测。本文只处理商业保护壳（VMProtect/Themida/Code Virtualizer）与反篡改（Denuvo/Steam Stub）在 CTF 里的识别、脱壳与取舍。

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

识别阶段的目标不是"认出是哪个壳"，而是判断"这层保护值不值得脱"：压缩壳十分钟能解决，虚拟化壳可能耗掉整场比赛，反篡改样本则通常已被出题人处理过。五个信号按"静态可见 → 动态可见"排列，命中两个以上再决定投入。

**信号一：节表出现壳专属名字或异常权限。** `.vmp0`/`.vmp1`（VMProtect，节名可被改）、`.themida`/`.winlice`（Themida/WinLicense）、`.bind`（Steam Stub）、`UPX0`/`UPX1`（UPX）、`.aspack`/`.adata`（ASPack）。壳节常可写可执行，而编译器产物几乎不会给代码段写权限；用 `rabin2 -S` 或 pefile 一次列出名字、大小、熵与权限，名字被抹掉时熵与权限仍在。

**信号二：入口点不落在业务代码段。** 正常 PE 的入口在 `.text`，首条指令是编译器 prologue（`push rbp; mov rbp,rsp` 或 `sub rsp,xx`）。壳样本的入口落在最后一个节，开头是 `pushad` 或连续 `push r64`/`pushfq`，紧跟 `call $+5; pop reg` 取 EIP、安装 SEH、调用 `VirtualProtect`。看到"保存全部寄存器→取自身基址→改内存权限"这三连，基本可判定是壳的 bootstrap。

**信号三：存在指向自身文件的校验和循环。** 反篡改（Denuvo、Steam DRM、Arxan）会在启动和运行期反复读自己的磁盘文件或内存映像，做 CRC/哈希比对。IDA 里表现为 `CreateFileW`/`ReadFile` 后接双层循环加 `xor`/`imul` 常量，或对 `.text` 做 `rep movs` 后逐字节比较。这类代码不是业务逻辑，patch 它通常比逆它划算。

**信号四：调试器下直接退出、变慢或行为分叉。** 附加即退出、单步后卡顿数秒、断点命中次数异常，都是反调试在生效。计时类检测（`rdtsc`/`QueryPerformanceCounter`）会让程序在单步下"变慢"，`PEB.BeingDebugged`/`NtQueryInformationProcess` 类检测则直接走退出分支。先分清是"检测到调试器"还是"检测到虚拟机"，两者对抗手段不同。

**信号五：依赖 `steam_api64.dll` 或出现 `denuvo` 字样。** 导入表有 `steam_api64.dll`/`steam_api.dll`、节名出现 `.bind`、字符串出现 `Denuvo`/`denuvo`/`steam_api`，说明样本带商业 DRM。CTF 里这类题多半给的是"已移除 Denuvo、只留 Steam Stub"或"两者都去掉"的样本，真正要分析的是保护之下的业务代码。

Triage 决策（按序命中即停）：

1. 只有 `UPX0`/`UPX1` 或 `upx -l` 能识别：直接 `upx -d`，不必进调试器。
2. 入口在壳节、有 `VirtualProtect` 与 `pushad`：按通用脱壳流程走（Step 2–3），先拿 OEP 再谈分析。
3. 节名 `.vmp0`/`.vmp1` 或入口直接进 handler 分发：按虚拟化处理（Step 4），评估是"只保护关键函数"还是"全程序虚拟化"。
4. 有 `.bind` 或 `steam_api64.dll`：先 Steamless/手动还原入口（核心知识点 5），再做静态分析。
5. 字符串/导入指向 Denuvo 且样本能正常启动：先确认题目是否已经去掉 Denuvo（核心知识点 4），不要一头扎进 trigger。

## 核心知识点

### 1. 壳的四类分法与十分钟判断

商业保护按"对代码做了什么"分四类：压缩壳（UPX、ASPack、MPRESS）只压缩不加密，解压后代码原样；加密壳（Themida、WinLicense、Enigma）逐段解密并附带反调试；虚拟化壳（VMProtect Ultra、Code Virtualizer、Themida 的 VM 引擎）把选中函数编译成自定义字节码，交给内嵌解释器执行；反篡改（Denuvo、Steam DRM、Arxan）不追求"藏代码"，而是持续校验代码与内存是否被改。

判断顺序是节名 → 节熵 → 入口指令 → 导入表：压缩壳熵高但节少、导入表完整；加密壳节多且常见 `RWX`；虚拟化壳能看到 `push imm; jmp` 组成的 handler 表；反篡改则表现为"业务代码正常但到处是校验线程和 CRC 循环"。VMProtect 官方手册把自身能力归为 mutation、virtualization 与两者结合的 Ultra，这也解释了为什么同一款壳会出现"只有代码变异"和"整段虚拟化"两种样本。

```python
import pefile
pe = pefile.PE("sample.exe")
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode(errors="replace")
    print(f"{name:10s} va={s.VirtualAddress:#010x} ent={s.get_entropy():.2f} "
          f"ch={s.Characteristics:#010x}")
print("EP", hex(ep), pe.get_data(pe.OPTIONAL_HEADER.ImageBase + ep, 16).hex())
```
失败分支：节名被抹掉、熵被填充压低时两条线索都失效——退回入口指令模式与"哪段内存被 `VirtualProtect` 改成可执行"这两条硬证据。

### 2. VMProtect 与虚拟化段的识别

虚拟化的最小结构是"取指—分发—执行—回边"：`vm_entry` 保存宿主上下文（`pushfq` 或连续 `push` 全部通用寄存器），把 VIP/VSP 指向字节码；分发器从 VIP 取 1 字节操作码，做边界检查后 `jmp [handler_table + idx*8]`；每个 handler 只做一件小事（加、异或、读栈）并更新 VIP，再跳回分发器；`vm_exit` 恢复上下文跳回原生代码。

VMProtect 早期版本的 `vm_entry` 常见字节模式是 `68 <imm32> E9 <rel32>`（`push imm32; jmp rel32`），对应的 `vm_exit` 没有稳定签名，通常表现为恢复寄存器后一条 `ret`/`jmp` 回原函数，按调用来路识别。Themida 常把下一个 handler 的索引内联在 handler 尾部，没有中央分发器；VMProtect 的 handler 表则是几百个 `push imm32; jmp` 的小块，语义等价于 C 里的 `switch(opcode)`。恢复语义的关键不是逐条读 handler 汇编，而是**记录 VIP 序列**：在分发器入口下断或插桩，把每次的 `(VIP, opcode, handler)` 记下来，就能把字节码还原成指令流；社区脚本（VMPDump 一类）走的也是这条路。

```asm
vm_dispatch:
    movzx eax, byte ptr [rsi]        ; rsi = VIP，取 1 字节操作码
    lea   rdx, [rip + vm_handlers]   ; handler 表基址
    jmp   qword ptr [rdx + rax*8]    ; 间接跳转进入对应 handler
vm_handler_add:
    add   dword ptr [rdi], ebx       ; rdi = VM 上下文，改栈顶
    inc   rsi                        ; VIP += 1
    jmp   vm_dispatch                ; 回分发器
```
失败分支：handler 被 mutation 成等价指令链、索引每版本重排时，静态特征与表地址全部失效——只能对当前样本动态 trace，按 `(opcode → 行为)` 现场建表。

### 3. 脱壳：ESP 定律、OEP 与 IAT 重建

通用脱壳分三步：**找 OEP**、**dump 内存**、**修 IAT 与重定位**。找 OEP 最稳的是 ESP 定律：壳在入口 `pushad` 后，栈顶保存着原始寄存器环境，对 `[esp]`（x64 为 `[rsp]`）下硬件访问断点，壳执行到 `popad` 恢复现场时必然命中，再单步几步就落在 OEP。

另一条路是对 `VirtualProtect`/`NtProtectVirtualMemory` 下断，等它把 `.text` 改成可执行/可写后，说明解密已完成，此时 dump 最干净。dump 用 x64dbg 的 Scylla 插件（独立版也行），IAT 用 `IAT Autosearch` + `Get Imports` 重建，再 `Fix Dump` 把新导入表写回。dump 的加载基址最好与原 `ImageBase` 一致；改过基址就要修重定位，或直接关掉 ASLR 再跑。

```text
; x64dbg 脚本：VirtualProtect + ESP 定律（x86 样本）
bp VirtualProtect
run                     ; 等壳调用 VirtualProtect 解密代码段
bph esp, r, 4           ; 对栈顶下 4 字节硬件读写断点，等 popad
run
; 命中后单步到 ret/jmp，落在 OEP，记下地址
; 再用 Scylla 插件 dump + IAT Autosearch + Fix Dump
```
失败分支：壳用异常分发（SEH/VEH）跳 OEP，`bph esp` 不命中——改在 `KiUserExceptionDispatcher` 或 `RtlDispatchException` 下断，跟异常处理链找真实落点。

### 4. Denuvo：触发点与"这题到底有没有 Denuvo"

Denuvo 不是壳，是**反篡改 + 选择性加密**：它把部分函数加密存放，运行时在触发点按需解密到内存，并在运行期周期性校验这些区域与自身代码。触发点常见于 `SteamAPI_Init` 返回成功之后、游戏主循环或关卡加载时，由初始化线程或 TLS 回调调用；校验频率很高（每帧或每几秒），所以"下断点慢慢跟"几乎不可行。

判断样本是否真带 Denuvo，看三件事：导入表是否依赖 `steam_api64.dll`、二进制或内存是否有 `denuvo`/`Denuvo` 字样、是否存在异常多的启动期线程与 TLS 回调。CTF 里更常见的是"已移除 Denuvo"的样本——保护段被抹平、导入被清理，只剩业务代码，此时按普通逆向做即可，不要硬找不存在的 trigger。

```python
import pefile
pe = pefile.PE("game.exe")
dlls = [e.dll.decode(errors="replace").lower() for e in pe.DIRECTORY_ENTRY_IMPORT]
print("steam:", [d for d in dlls if "steam_api" in d])
print("tls dir:", hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress))
for s in pe.sections:
    n = s.Name.rstrip(b"\x00").decode(errors="replace").lower()
    if any(k in n for k in (".denuvo", ".vmp", ".themida", ".bind")):
        print("suspect:", n, hex(s.VirtualAddress), f"{s.get_entropy():.2f}")
```
失败分支：样本已被去掉 Denuvo，导入表干净、字符串全无——别把"没找到 `.denuvo`"当成"没有保护"，改用 `SteamAPI_Init` 调用点、TLS 回调与启动线程数做旁证，或从题目 hint 里确认保护状态。

### 5. Steam Stub：`.bind` 段与入口还原

Steam DRM（社区称 Steam Stub）在原始 PE 上追加一个 `.bind` 段，把入口改成 stub：stub 先 `pushad`/取基址，再从 DRM 头读 AppID、flags 与原入口 RVA，逐块解密原 `.text`（滚动密钥/XOR），最后 `popad; jmp original_entry` 回到 OEP。

头部 flags 描述绑定行为（是否校验登录账号/机器，社区资料常以 `hwid` 指代这类机器绑定），具体位定义随 2.x/3.x 版本变化，需实测；Steamless 按 `steamstub_var` 之类的变体标记分支处理。CTF 里几乎不需要逆 stub 本身：用 Steamless 直接还原原始入口与节，或手动在 `.text` 下内存写断点，等解密完成后 dump，再按普通 PE 静态分析。注意 Steamless 不会移除 `steam_api64.dll` 的 API 集成，别误判成"没脱干净"。

```asm
; Steam Stub 入口 stub（x86 示意，偏移随版本变化）
pushad
call  get_delta
get_delta:
pop   ebp
sub   ebp, offset get_delta
mov   esi, [ebp + drm_header]   ; DRM 头：AppID、flags、原入口 RVA
; ... 逐块解密原 .text（滚动密钥），校验解密结果 ...
popad
jmp   original_entry            ; 回到 OEP
```
失败分支：新版 stub 用 VEH/异常分发并在解密后抹掉头部，硬件断点会被反调试清掉——改用 Steamless 离线还原，或对 `.text` 下内存写断点后直接 dump，不在 stub 里纠缠。

### 6. 反调试与反虚拟机：分层识别与对照 patch

用户态反调试分三层：API 层（`IsDebuggerPresent`、`CheckRemoteDebuggerPresent`）、原生层（`NtQueryInformationProcess` 的 `ProcessDebugPort`/`ProcessDebugFlags`/`ProcessDebugObjectHandle`）、结构层（`PEB.BeingDebugged`、`PEB.NtGlobalFlag`、堆 flags）。反虚拟机则看 `cpuid` 的 hypervisor 位（leaf 1、ECX bit 31）、`rdtsc` 计时差、注册表/设备名/进程名（`VBoxService`、`vmware`）。完整性自校验也归在这一层：把磁盘文件与内存映像分段 `memcmp`，或对 `.text` 重算 CRC，命中就走向退出分支。

对抗时先用 ScyllaHide 的 profile 把常见用户态检测一次性伪装掉，剩下仍命中的检测点用 API 断点回溯调用栈，逐个 patch 条件跳转；patch 前后要能解释"为什么这个分支翻转了"，否则只是碰巧跑通。遇到内核态检测（调试端口、时钟差分）时，用户态伪装无效，只能换无断点跟踪或 patch 检测函数本身。

```c
// 常见检测组合：任一命中就走向退出/错误分支
if (IsDebuggerPresent()) return 1;
CheckRemoteDebuggerPresent(GetCurrentProcess(), &dbg);
NtQueryInformationProcess(GetCurrentProcess(), 7, &port, 4, NULL); // DebugPort
__asm { mov eax, 1; cpuid; test ecx, 0x80000000 }  // hypervisor 位
if (__rdtsc() - t0 > 0x100000) return 1;           // 单步/断点计时
```
失败分支：检测被内联进异常处理器或分散到多个线程，ScyllaHide 覆盖不到——用 `NtQueryInformationProcess` 等 API 断点统计调用点，先补全检测清单再统一 patch。

## 攻击链与解题流程

### Step 1：静态定性，判断壳的类型

**目的**：在动手调试前确定"压缩/加密/虚拟化/反篡改"四类中的哪一类，决定后续投入。
**命令**：`rabin2 -S sample.exe` 看节名与权限；pefile 脚本算每节熵；`strings -a sample.exe | grep -iE "upx|vmp|themida|denuvo|steam"`；`dumpbin /imports` 看是否只剩 `LoadLibrary`/`GetProcAddress`。
**失败分支**：节名被抹、导入被加密时输出会"干净得可疑"——改看入口 16 字节与 `VirtualProtect` 引用，别在字符串上耗时间。

### Step 2：定位 OEP 并 dump 内存

**目的**：拿到解密后的真实代码段，后续静态分析才有意义。
**命令**：x64dbg 载入 → `bp VirtualProtect` → 命中后 `bph esp, r, 4` → 单步到 OEP → Scylla 插件 `dump`。
**失败分支**：`VirtualProtect` 被动态解析（`GetProcAddress`）导致断点不命中——改对 `kernel32` 基址 + 导出表下断，或直接对目标节下内存写断点。

### Step 3：重建 IAT 与重定位

**目的**：让 dump 出来的 PE 能被 IDA/Ghidra 正确识别导入，恢复可读的 API 名。
**命令**：Scylla → `IAT Autosearch` → `Get Imports` → 删除无效项 → `Fix Dump`；再用 pefile 检查 `DIRECTORY_ENTRY_IMPORT` 数量与重定位目录。
**失败分支**：IAT 被壳加密/重定向，Autosearch 找到的是壳的跳转表——手动在 OEP 处跟 `call [iat]` 逐项记录，或用 x64dbg 的 `Trace` 记录 `call [iat]` 目标。

### Step 4：识别虚拟化边界并恢复字节码

**目的**：区分"只有几个函数被虚拟化"和"整个程序被虚拟化"，前者只需定点还原。
**命令**：在分发器 `jmp [table+idx*8]` 下断，记录 `(VIP, handler)` 序列；用 IDAPython/x64dbg 脚本导出序列；对照 handler 语义表还原算术与内存访问。
**失败分支**：handler 表被拆成多张、索引加密时 trace 会看到目标乱跳——先定位 `vm_entry` 的上下文保存点，从 VSP 变化反推栈上的字节码。

### Step 5：对抗反调试/反篡改并验证

**目的**：让样本在调试器下稳定跑完，且 patch 后的行为与原始逻辑一致。
**命令**：ScyllaHide 勾选 PEB/NtGlobalFlag/DebugPort 伪装；对 `IsDebuggerPresent`/`NtQueryInformationProcess` 下断统计调用点；patch 后用同一输入对比输出。
**失败分支**：patch 触发完整性自校验（CRC 循环发现代码被改）——把 patch 放到校验之后，或只在内存里改而不改文件，必要时 patch 校验函数本身。

## 常见变体与绕过

- **壳中壳**：外层 UPX 压缩、内层 VMProtect 虚拟化，先 `upx -d` 拿内层，再按虚拟化流程处理；直接对最外层下断会一直停在解压循环里。
- **节名伪造与熵填充**：把 `.vmp0` 改成 `.text`、往壳节塞随机字节压低熵，识别改为看入口指令、节权限与 `VirtualProtect` 调用点。
- **TLS 回调抢先解密**：解密在 TLS callback 里完成，主入口之前代码已就绪，OEP 断点要下在 TLS 回调返回处。
- **异常驱动 OEP**：壳用 `SEH/VEH` 制造异常跳转，正常单步永远到不了 OEP，改在 `KiUserExceptionDispatcher` 下断跟异常链。
- **选择性虚拟化**：只虚拟化校验函数/关键算法，其余代码正常，先跑通业务再定位"哪段代码的指令形态突变"。
- **Denuvo + Steam 双层**：Steam Stub 在外、Denuvo 在内，先还原 Steam 入口，再判断 Denuvo 是否已被移除，顺序反了会白做。

## 工具与脚本模板

第一段用 UPX 官方命令行确认压缩壳并还原（`-l` 只列出信息，`-d` 解压，`-o` 指定输出）：

    upx -l sample.exe
    upx -d sample.exe -o sample_unpacked.exe

第二段是 x64dbg 脚本，保存为 `oep.txt` 后在 Script 面板加载；`bph esp, r, 4` 表示对 `esp` 指向的 4 字节范围下硬件读写断点（地址需 4 字节对齐，x64 改 `bph rsp, r, 8`），`run` 让目标继续跑直到命中：

    bp VirtualProtect
    run
    bph esp, r, 4
    run
    ; 命中 popad 后单步到 ret/jmp，即 OEP；再改用 Scylla dump

第三段是 dump 后的自检脚本，导入项为 0 或重定位目录为 0 都说明修复没做完（`Characteristics` 里 `0x20000000` 是可执行、`0x80000000` 是可写）：

    import pefile
    pe = pefile.PE("dumped.exe")
    print("imports:", len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])))
    print("reloc:", hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress))
    for s in pe.sections:
        print(s.Name.rstrip(b"\x00").decode(), hex(s.Characteristics))

Steam Stub 优先用 Steamless 图形版（选文件 → Unpack），命令行版参数以 `--help` 为准；它只移除包装层，不动 Steamworks API 集成，因此 `steam_api64.dll` 依赖仍在是正常现象。

脱壳阶段建议先关掉 ScyllaHide：壳的入口检测会因隐藏而走不同分支，等落在 OEP、开始分析业务代码时再开，便于对照"检测前/检测后"的行为差异。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 只凭节名判壳 | 节名被改成 `.text` 后误判为无壳 | 用入口指令、节权限、`VirtualProtect` 引用三条证据交叉确认 |
| 在壳代码里 patch 反调试 | patch 后壳自校验失败，进程直接退出 | patch 要落在解密后的 OEP 之后，或只改内存不改文件 |
| dump 后不修 IAT 就分析 | IDA 里全是 `call dword_xxx`，看不到 API 名 | Scylla `IAT Autosearch` + `Fix Dump`，再用 pefile 数导入项 |
| 把 Denuvo 当普通壳硬脱 | 触发点没到，代码仍是加密态，dump 出乱码 | 先确认样本是否已移除 Denuvo；在 trigger 之后 dump 才有意义 |
| 把 Steam Stub 入口当 OEP | 静态分析全落在 stub 上，看不到业务逻辑 | 找 `jmp original_entry` 或用 Steamless 还原后再分析 |
| 以为 ScyllaHide 万能 | 用户态检测过了，计时/内核检测仍命中 | 分层排查：先 API 断点统计检测点，再逐个 patch |

验证标准：dump 出的 PE 能在 IDA 里正常识别导入与函数边界；patch 前后同一输入的输出一致。
补充：OEP 处指令应与编译器 prologue 形态吻合；若样本带自校验，改完要至少等一个完整校验周期，确认进程不退出。

## 进阶方向

- 用 VTIL/NoVmp 思路做 VMProtect 反虚拟化，把 handler 语义提升成中间表示再优化回原生代码。
- 基于 Unicorn 的片段仿真：只仿真 handler 与字节码，不跑整个样本，绕开反调试。
- 用 Intel PT/ETW 做无断点跟踪，对抗 `rdtsc` 类时序检测。
- 研究 Steamless 源码里对 SteamStub 1/2/3 各变体的解析，理解 DRM 头布局的版本差异。
- Denuvo 的公开研究边界与合法分析场景（离线单机样本、CTF 题设），以及"移除 Denuvo"对二进制结构的实际影响。

## 参考来源

1. [VMProtect 官方用户手册](https://vmpsoft.com/vmprotect/user-manual) — 访问于 2026-12-10
2. [Oreans Themida 产品页](https://www.oreans.com/Themida.php) — 访问于 2026-12-10
3. [x64dbg 官方文档](https://help.x64dbg.com/en/latest/) — 访问于 2026-12-10
4. [ScyllaHide 仓库](https://github.com/x64dbg/ScyllaHide) — 访问于 2026-12-10
5. [Steamworks 文档：Steam DRM](https://partner.steamgames.com/doc/features/drm) — 访问于 2026-12-10
6. [Scylla（IAT 重建工具）仓库](https://github.com/NtQuery/Scylla) — 访问于 2026-12-10
