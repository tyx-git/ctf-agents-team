---
title: x64dbg 脚本自动化：条件断点、Trace 与脱壳
categories: ["reverse"]
topics: ["x64dbg 脚本", "条件断点", "Trace 跟踪", "脱壳自动化"]
signals: ["x64dbg", "SetBreakpointCommand", "bphws", "TraceInto", "脚本脱壳"]
load_when: 需要在 x64dbg 里把重复动作（下断、跳过校验、记录解密循环、跑到 OEP）写成可复现脚本而不是手点时使用。
---

# x64dbg 脚本自动化：条件断点、Trace 与脱壳

> **适用版本**：x64dbg（Sep 2023 之后的 snapshot，命令集基本稳定）；Windows 10/11 x64；Scylla 0.9.8+
> **最后更新**：2026-12-05
> **覆盖**：脚本语法与变量、软件/硬件/内存断点、条件断点与断点命令、Trace 记录与 run 跟踪、脱壳与解密循环自动化
> **参考**：见文末；全文用 ✅已验证 / ⚠️需实测 / ❓仅推测 标注可信度。命令名以命令框 `help <命令>` 为准，版本间有增删。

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

第一信号：你已经能手工在 x64dbg 里做到「断在解密循环 → 单步几万次 → 读出明文」，但换个样本又要重来；或者需要「跑到 OEP」但入口被壳改得每次都不一样。此时该写脚本，而不是把「手点」当成方法。

5 分钟命令清单（x64dbg 命令框逐行敲，确认环境可用再落成 `.txt`）：

```text
help bp                 // 确认本版本断点命令集
help SetBreakpoint      // 列出全部 SetBreakpoint* 家族（条件/命令/静默）
help bphws              // 硬件断点语法
help bpm                // 内存断点语法与粒度
bpl                     // 当前断点列表，确认没有残留断点
log "test {rip}"        // 验证格式化字符串与表达式求值
```

| 现象 | 推断 |
| --- | --- |
| 脚本报 `unknown command` | 该命令在当前版本不存在或改名，先 `help <前缀>` 确认 ⚠️需实测 |
| `bpm` 设了但永远不触发 | 内存断点有页粒度（0x1000），且只在「首次访问该页」类条件下稳定 ✅ |
| 条件断点从不命中 | 表达式写成了汇编语法（`[eax+4]` 在表达式里要写 `dword(eax+4)`）✅ |
| 条件断点每次都命中 | 条件被当成字符串恒真；用 `0`/`1` 先做恒假/恒真对照 ✅ |
| Trace 一开就卡死 | 起点选在系统库/OEP 之前的壳代码里，改用条件 Trace 或先到目标模块 ✅ |
| 硬件断点 4 个不够用 | x86 只有 4 个 DR 槽位，多了会被静默丢弃 ✅ |
| `run` 后立刻又停下 | 断点没清、单步标志还在、或异常被设置为「暂停」✅ |

## 核心知识点

### 脚本骨架：变量、表达式与日志

x64dbg 脚本是「一行一条命令」的文本文件，命令框里能跑的命令脚本里也能跑 ✅。变量用 `$` 前缀，数字变量直接参与算术，字符串变量用 `{$var}` 插值：

```text
$count = 0                    // 数字变量
$name = "dec"                 // 字符串变量
log "hit {rip} count={$count}"
$count = $count + 1
mov $x, eax                   // 把寄存器/表达式结果存入变量（命令移动语义）
```

表达式里对内存的读取必须用函数形式：`byte(addr)`、`word(addr)`、`dword(addr)`、`qword(addr)`、`ptr(addr)`，以及 `poi(addr)`（读指针宽度）；直接写 `[addr]` 只在部分字段（如条件断点的字符串）里被额外支持，别赌 ✅。寄存器名在表达式里按当前位宽解析（`eax`/`rax` 混用会得到不同结果，x64 下请用 64 位名）✅。

### 断点家族：软件 / 硬件 / 内存

| 命令 | 作用 | 关键限制 |
| --- | --- | --- |
| `bp addr[, condition]` | 软件断点（写 `0xCC`） | 只对可写可执行内存有效；对自校验代码会被发现 ✅ |
| `bc addr` / `bd` / `be` | 删除 / 禁用 / 启用 | 禁用后仍占位，数量无上限 ✅ |
| `bphws addr, "x"` | 硬件执行断点（DR 槽位） | 全进程只有 4 个；不写内存，抗自校验 ✅ |
| `bphws addr, "r"` / `"w"` | 硬件读/写断点 | 只有「字节级精度但受槽位限制」，长区域监控不现实 ✅ |
| `bphwc addr` | 清硬件断点 | 忘记清会挤掉后设的断点 ✅ |
| `bpm addr[, size[, type]]` | 内存断点，type 取 `r`/`w`/`x`/`a` | **页粒度 0x1000**：同页其它访问也会触发 ⚠️需实测 |
| `SetBreakpointSilent addr, 1` | 断点静默（不弹 GUI、不打断日志流） | 自动化必备 ✅ |
| `SetBreakpointFastResume addr, 1` | 命中后立即恢复执行（配合命令使用） | 会把「暂停」变成「事件回调」语义 ✅ |
| `SetBreakpointCommand addr, "..."` | 命中时执行一条命令（如 `log`） | 单条命令；复杂逻辑写进子脚本用 `call` 引用 ⚠️需实测 |
| `SetBreakpointCommandCondition addr, "..."` | 命令执行的条件 | 用于「只在前 N 次记录」✅ |
| `SetBreakpointCondition addr, "..."` | 断点命中条件（不满足则自动继续） | 表达式语法，不是汇编 ✅ |
| `SetBreakpointLog addr, "..."` | 命中时把格式化串写入日志 | 比 `SetBreakpointCommand "log ..."` 更直接 ⚠️需实测 |

一个典型组合：在解密循环的写入指令上下条件断点，只在「目标地址落在预期缓冲区」时命中，命中后打印源/目的并自动继续——

```text
$dst_lo = 0x004A0000
$dst_hi = 0x004A1000
bp 0x00401530, "rdi >= $dst_lo && rdi < $dst_hi"
SetBreakpointSilent 0x00401530, 1
SetBreakpointFastResume 0x00401530, 1
SetBreakpointCommand 0x00401530, "log \"{rdi} <= {al}\""
run
```

### 条件断点的表达式要点

- 比较用 `==` `!=` `<` `>` `&&` `||`，与 C 一致 ✅。
- 取内存：`dword(esp+4)`、`byte(rax)`、`qword(rbp-8)` ✅。
- 取字符串：`strcmp(addr, "abc")` 之类的字符串函数是否可用依版本，稳妥做法是比较前 4 字节的 `dword` 常量（小端）✅。
- 计数器：脚本侧 `$count` 自增，条件里写 `$count == 0x20`，用于「第 N 次命中才停」✅。
- 判断模块归属：表达式可读 `mod.party(addr)` 之类的模块函数 ⚠️需实测；退路是「比较地址落在 `[base, base+size)` 区间」。
- 取调用返回地址处参数：`dword(esp)`/`dword(rsp)`（x86/x64 栈偏移不同，x64 前 4 个参数在 `rcx/rdx/r8/r9`）✅。

### Trace：把「单步几万次」变成一次记录

x64dbg 的 Trace 有三类模式（GUI 的 Trace 对话框与脚本命令一一对应）：Trace Into（跟入）、Trace Over（步过）、以及带条件的两种变体 ✅。

| 脚本命令 | 语义 |
| --- | --- |
| `TraceInto` | 逐指令跟入，直到用户中断 |
| `TraceOver` | 逐指令步过（call 不跟入） |
| `TraceIntoConditional cond` | 条件跟入：`cond` 为真才记录/停下，其余自动跑 ⚠️需实测 |
| `TraceOverConditional cond` | 条件步过 ⚠️需实测 |
| `TraceSetLog`, `TraceSetCommand`, `TraceSetLogFile`, `TraceSetSwitch` | 设置 Trace 的记录文本/命令/日志文件/开关 ⚠️需实测，版本差异较大 |

实践上，Trace 的价值不在「跑」，而在「按条件跑并把每次命中的寄存器快照写进日志」：起点设在解密循环的第一条指令，`until` 设为循环出口，日志模板写 `"{rip} {rax} {rcx} {dword(rdi)}"`，跑完直接把日志当数据表分析 ✅。Trace 必须设上限（max count）与终止条件，否则壳里的系统库会把磁盘写满。

### 调用约定与栈辅助

x64 Windows 调用约定：前 4 个整型参数在 `rcx`、`rdx`、`r8`、`r9`，其余在栈上（`[rsp+0x28]` 起，因为 `rsp+0x00` 是返回地址、`+0x08` 是 shadow space 起点）✅。断在 `call` 指令之后（函数入口）时 `[rsp]` = 返回地址；断在 `call` 之前时 `[rsp]` 是调用者栈顶，不要混。32 位程序参数全在栈上，`[esp+4]` 起 ✅。

判断「是否在壳里」的廉价办法：看 `rip` 所属节区是否有 `IMAGE_SCN_MEM_WRITE|IMAGE_SCN_MEM_EXECUTE`（可写可执行），入口点所在节区的原始大小为 0 或熵极高，都说明还在壳代码里 ✅。

## 攻击链与解题流程

### Step 1 定位关键点：API 还是自实现

**目的**：决定断在系统 API（`VirtualProtect`、`GetProcAddress`、`CryptDecrypt`）还是自实现循环（xor 循环、AES 轮函数）。
**命令**：`bp VirtualProtect`；`bp GetProcAddress`；对自实现用「字符串引用 → 交叉引用 → 数据写入点」定位：`ref` 定位字符串，`bp` 在其使用处。
**前提**：程序已加载到入口并至少跑过一次初始化。
**失败分支**：API 断点不命中 → 导入表被抹（壳常见），改用 `bphws` 在 API 的模块内偏移上下硬件断点，或从 IAT 解析出真实地址后下断。

### Step 2 建立断点策略：一次命中 vs 反复命中

**目的**：把「命中次数」变成可控量。解密循环会命中几十万次，必须条件化。
**命令**：`bp addr, "cond"`；配合 `SetBreakpointSilent` + `SetBreakpointFastResume`。
**前提**：已知循环体地址与「目标缓冲区」地址范围。
**失败分支**：条件写错导致恒真 → 先写恒假 `0` 验证断点是否被命中过（日志里应无输出），再换成真条件。

### Step 3 Trace 采样：恢复算法而不是恢复数据

**目的**：CTF 里常需要「密钥」或「算法」而不是一份明文，Trace 日志正好给出「输入-输出对」，可以反推。
**命令**：`TraceIntoConditional "rip == 0x00401530"` + 日志模板只记录该点；或直接在写入指令下条件断点 + `SetBreakpointCommand "log ..."`。
**前提**：能确定循环的「输入点」和「输出点」两条指令地址。
**失败分支**：日志量爆炸 → 把记录点从「每条指令」收紧到「每次循环尾」，并加计数上限；Trace 卡住 → 检查是否落进了 `Sleep`/`WaitForSingleObject` 之类的等待。

### Step 4 到 OEP 并 dump

**目的**：脱壳的终点是「壳把所有节区解密并恢复导入表之后」的那一刻，之后就可以按普通 PE 处理。
**命令**：`bphws <VirtualProtect 真实地址>, "x"` → 每次命中看 `rcx`(地址)/`rdx`(大小)/`r8`(新保护)；当保护变成可执行且有写权限、且地址落在原映像范围内，继续 `run` 若干次后 `rtu`（跑到用户代码）或对 `.text` 段下 `bpm x`。
**前提**：知道原映像基址（`mod.base(模块名)` 或 `GetModuleHandle` 返回值）。
**失败分支**：`rtu` 直接跑飞 → 入口点被壳改成「先跑壳再跳回」，改用「在 OEP 候选地址上下硬件执行断点 + 单次 `run`」；dump 出来 IAT 全空 → 必须在「导入表已恢复但尚未被再次加密」的窗口内 dump，通常紧跟最后一次 `VirtualProtect`。

### Step 5 验证与固化

**目的**：确认 dump 的镜像能独立运行/能被 IDA 正常解析，且脚本可复现。
**命令**：Scylla 里 `IAT Autosearch` → `Get Imports` → `Dump` → `Fix Dump`；`pefile` 侧校验 `OptionalHeader.SizeOfImage`、节区 `VirtualAddress+VirtualSize <= SizeOfImage`。
**前提**：Step 4 拿到完整内存镜像。
**失败分支**：修完仍崩 → OEP 选点错（dump 里入口处还是壳的 stub），回 Step 4 重新选点，而不是反复重建 IAT。

## 常见变体与绕过

- **API 混淆/动态解析**：只断 `GetProcAddress`，在返回时读 `rax` 得到真实地址并立刻 `bphws rax,"x"`，比静态找导入表快 ✅。
- **反调试**：`IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/PEB 标志位。脚本里可以「在进入前把返回值改成 0」——在该 API 的 `ret` 处下断并 `mov rax, 0`（或设置 `SetBreakpointCommand` 改寄存器），但要注意 x64 下改 `rax` 后 `ret` 才返回 ✅。
- **时间/计数器反调试**：`rdtsc` 双读差值、`QueryPerformanceCounter`。断点会天然放大时间差，需要「命中后立刻改 `rax/rdx`」或改用硬件断点减少停顿 ✅。
- **自校验**：`bp` 写 `0xCC` 会被 CRC 发现。改用 `bphws`（不写内存）或内存断点（不改字节）✅。
- **异常驱动**：壳用 SEH/VEH 制造异常流。x64dbg 的异常设置里把这些异常设为「忽略/交给程序」，脚本里用 `SetExceptionBPX` 家族 ⚠️需实测。
- **多线程壳**：解密在工作线程里完成。`run` 可能停在别的线程；用「线程列表 + 条件断点里判断当前线程 id」收敛 ⚠️需实测。

## 工具与脚本模板

### 依赖与版本

| 依赖 | 版本 | 用途 | 状态 |
| --- | --- | --- | --- |
| x64dbg | snapshot ≥ 2023 | 调试器本体与脚本执行 | ✅ |
| Scylla | 0.9.8+ | dump + IAT 重建 | ✅ |
| pefile (Python) | 2023+ | 校验 dump 的 PE 结构 | ✅ |
| Detect It Easy | 3.x | 壳/编译器识别，决定断点策略 | ✅ |

### 模板 A：解密循环记录脚本（`dec_log.txt`）

```text
// dec_log.txt —— 在解密写指令处记录 (目的地址, 明文字节)，命中 N 次后停
// 用法：File -> Script file -> 选中本文件；或命令框 `scriptload dec_log.txt`
$loop_head = 0x00401520          // 循环第一条指令（观察输入）
$loop_write = 0x0040153A         // 循环内写入指令（观察输出）
$dst_lo    = 0x004A0000
$dst_hi    = 0x004A2000
$count     = 0
$max       = 0x200

bc                              // 清掉历史断点，保证可复现
bp $loop_write, "rdi >= $dst_lo && rdi < $dst_hi"
SetBreakpointSilent $loop_write, 1
SetBreakpointFastResume $loop_write, 1
SetBreakpointCommand $loop_write, "log \"{rdi} <= {al} idx={$count}\""

run
log "trace started, dst=[{$dst_lo},{$dst_hi})"
```

说明：`log` 里的 `{...}` 是表达式插值，`{$count}` 是脚本变量插值 ✅。`$count` 的自增要放在断点命令里或改用 Trace 条件，否则这里只是占位（⚠️需实测：`SetBreakpointCommand` 是否支持 `,` 串联多条命令，稳妥做法是拆成多个断点或写子脚本）。

### 模板 B：到 OEP 的壳探测脚本（`find_oep.txt`）

```text
// find_oep.txt —— 用 VirtualProtect 观察"节区被改成可执行"的时刻，逼近 OEP
$vp = 0x76xxxxxx                 // 先 `bp VirtualProtect` 命中一次，从日志抄真实地址
$img_base = 0x00400000           // `mod.base(main)` 的值
$img_end  = 0x00400000 + 0x0002A000

bphws $vp, "x"                   // 硬件断点，不写内存，抗自校验
run

// 命中后人工看 rcx/rdx/r8：rcx=地址 rdx=大小 r8=新保护
// 当 rcx 落在 [$img_base,$img_end) 且 r8 含 EXECUTE(0x20)/WRITE(0x04) 时
// 记下 rcx，等到同一区域最后一次保护变更后：
bphwc $vp
bphws $img_base, "x"             // 在映像基址上下执行断点，等壳跳回
run
```

脚本化程度说明：这一段的核心是「观察窗口」，运行时需要人判一次 `r8`；完全自动化的做法是把判断写成条件断点：`bphws $vp, "x"` 之后用 `TraceIntoConditional "rcx >= $img_base && rcx < $img_end"`（⚠️需实测条件里能否引用 `$` 变量，退路是把常量直接写死）。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 条件断点写成汇编语法 `[eax+4]==1` | 永不命中或语法报错 | 改成 `dword(eax+4) == 1`，先用恒真 `1` 跑通 |
| 忘记清历史断点 | 脚本在别人机器上行为不同 | 脚本开头 `bc`，并 `bpl` 打印确认 |
| 内存断点当字节级用 | 同页其它访问大量误触发 | 命中后检查 `cip` 与目标指令是否一致，不一致就加条件 |
| 硬件断点超过 4 个 | 后设的静默失效 | `bph` 列表核对数量 |
| Trace 无上限 | 磁盘被日志写满、调试器卡死 | 设 max count 与 `log` 文件上限，先跑 1000 条验证 |
| 在壳代码里 `rtu` | 直接跑飞或停在系统库 | 先确认 `rip` 所属节区权限，必要时用手工「断点接力」 |
| dump 在导入表恢复前做 | 修完 IAT 仍崩，`SizeOfImage` 对但节区数据全 0 | 在最后一次 `VirtualProtect` 之后再 dump |
| 用 `eax` 表达式读 x64 值 | 高位丢失，条件误判 | 统一用 `rax`/`qword()` |

## 进阶方向

- 把脚本模板参数化：外部 `.ini`/命令行注入地址，避免每次改脚本；x64dbg 支持脚本变量但无内置 argv，实践上用「生成脚本」的小 Python 包装器 ✅。
- 用条件断点 + 计数器实现「按命中序号跳过」：前 100 次自动继续、第 101 次停，等价于 IDA 的「忽略 N 次」。
- 把 Trace 日志直接喂给 Python 还原算法（xor 密钥恢复、S 盒识别），把「看日志」升级成「解日志」。
- 研究 x64dbg 插件接口（`pluginit`/`plugin_*`），把「dump + IAT 修复 + 校验」串成一条命令，比脚本可维护。

## 参考来源

1. x64dbg 官方文档首页 — https://help.x64dbg.com/en/latest/（访问于 2026-12-05）
2. x64dbg 命令参考（断点/内存/Trace 全部命令）— https://help.x64dbg.com/en/latest/commands/index.html（访问于 2026-12-05）
3. x64dbg 源码仓库 — https://github.com/x64dbg/x64dbg（访问于 2026-12-05）
4. x64dbg Wiki — https://github.com/x64dbg/x64dbg/wiki（访问于 2026-12-05）
5. Scylla（导入表重建/脱壳工具）— https://github.com/NtQuery/Scylla（访问于 2026-12-05）
6. Microsoft Docs: VirtualProtect — https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect（访问于 2026-12-05）
7. Microsoft Docs: Debugging Functions — https://learn.microsoft.com/en-us/windows/win32/debug/debugging-functions（访问于 2026-12-05）
8. PE Format 规范（节区权限与 SizeOfImage）— https://learn.microsoft.com/en-us/windows/win32/debug/pe-format（访问于 2026-12-05）
