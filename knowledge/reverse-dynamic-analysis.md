---
title: CTF Reverse - 动态调试与运行时追踪
categories:
  - reverse
topics:
  - dynamic analysis
  - gdb
  - x64dbg
  - frida
  - anti-debugging
  - memory dump
  - api hook
  - minidump
  - PEB
signals:
  - gdb
  - pwndbg
  - x64dbg
  - frida
  - strace
  - ltrace
  - breakpoint
  - ptrace
  - anti-debug
  - memory dump
  - minidump
  - Stalker
load_when: 静态分析卡在间接跳转、加解密或反调试上，需要在运行时观察参数、返回值、内存写入与系统调用，或需要 hook 库函数、抓 minidump、对抗 PEB 检测快速定位校验点。
---

# CTF Reverse - 动态调试与运行时追踪

> **适用版本**: gdb 14+, pwndbg 2024.08+, x64dbg 2024+, IDA Pro 9.x, Frida 16.x, Sysinternals ProcDump 12+, Python 3.10+
> **最后更新**: 2026-12-14
> **覆盖**: 调试器选型与启动配置、断点类型与策略、ABI 与参数读取、syscall/库调用追踪、Frida Interceptor 与 Stalker、内存 dump 与 minidump、PEB 系反调试对抗、输入输出日志点
> **参考**: ctf-wiki、pwndbg 文档、Frida JavaScript API、GDB Python API、Check Point 反调试百科、x64dbg
> **边界**: Frida 的注入细节见 `knowledge/reverse-frida-hooking.md`，Stalker 的指令级 trace 见 `knowledge/reverse-frida-stalker.md`，静态反汇编工作流见 `knowledge/reverse-ida-ghidra-automation.md`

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

动态分析开始前先确认「能不能调、用什么调、调完能不能看到关键数据」。跑一次 `strace`/`ltrace` 往往比盲下断点更快。

| 场景 | 首选工具 | 理由 |
| --- | --- | --- |
| Linux ELF 用户态 | gdb + pwndbg | 脚本化强，内存/堆视图完整 |
| Windows PE 用户态 | x64dbg / WinDbg | 图形化，SEH/PEB 可见 |
| 已有 IDA 数据库 | IDA debugger | 断点与伪代码联动，改类型即时生效 |
| 只看调用序列 | ltrace / strace | 零侵入，快速摸清 I/O 与库函数 |
| Android so / APK | frida | 免重打包，Java/native 双栈 hook |
| 内核 / 驱动 | WinDbg 双机 / QEMU gdbstub | 用户态调试器无法覆盖 |
| 反调试极强、无法下断 | Intel PT / rr | 记录控制流后离线分析 |

```bash
file ./chall; checksec --file=./chall; ldd ./chall
cat /proc/sys/kernel/yama/ptrace_scope      # 1 表示只能 attach 子进程
strace -f -e trace=read,write,openat ./chall
```

三个前置判断：是否 PIE（决定断点地址写法）、是否静态链接（决定 ltrace 是否有效）、是否多线程（决定 `scheduler-locking`）。容器里 `ptrace` 常被 seccomp 拦截（`docker run` 需 `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`），先跑一次确认，否则后面所有断点都白设。

`**为什么这么排**`：这张表按「平台 → 是否已有静态分析 → 只看调用 → 需插桩 → 需内核/硬件」的顺序，因为它对应你手里已有的东西：先由目标平台筛掉一半工具；有 IDA 库时优先用 IDA debugger（省去地址对不上的麻烦）；不确定行为时先用零侵入的 strace 定位；只有在「必须改运行时行为」时才上 Frida；用户态工具全失效才考虑 QEMU/PT。相邻两行的差别就是「侵入性」这一维度，从低到高，做题时按这个顺序试，能避免一上来就上重武器。

## 核心知识点

### 1. 调试器选型与启动配置

gdb 的优势是可脚本化。启动时加载 pwndbg 与常用设置，避免每次手敲：

```bash
gdb -q ./chall \
  -ex 'set pagination off' \
  -ex 'set disassembly-flavor intel' \
  -ex 'set follow-fork-mode child' \
  -ex 'set detach-on-fork off' \
  -ex 'b *0x401234' -ex 'run'
```

pwndbg 高频命令，比原生 gdb 直观得多：

| 命令 | 作用 |
| --- | --- |
| `context` | 寄存器、栈、反汇编、源码一屏 |
| `telescope $rsp 20` | 按指针链解析栈 |
| `vmmap` | 内存映射与权限 |
| `got` / `plt` | GOT 表项与 PLT 桩 |
| `heap` / `bins` | 堆块与分配器状态 |
| `search -t string "flag"` | 全内存搜字符串 |
| `cyclic 200` | 生成定位偏移的循环串 |
| `nearpc` / `emulate` | 反汇编窗口与指令模拟 |

x64dbg 的等价操作是 `Ctrl+G` 跳地址、`Ctrl+F` 搜内存、`Follow in Dump` 追指针、`Scylla` 重建 IAT；条件断点在右键菜单 `Set condition`（表达式如 `rcx==0x10 && [rsp+8]==0`），日志断点用 `Set log text`，命中时只打印不暂停。IDA debugger 适合「静态读完、就地验证」：在伪代码行上下断，改过的结构体类型会立刻反映到变量视图。

启动配置的两个易踩点：① `set follow-fork-mode child` 与 `detach-on-fork off` 要成对设置，否则 fork 后父进程被 detach、子进程没跟上，断点全丢；② `set disable-randomization on` 在容器/部分内核下无效，PIE 程序仍要按基址算偏移。gdb 的启动脚本可写成 `.gdbinit`，把 `set pagination off`、`set confirm off`、`set print pretty on` 固定下来。

`**为什么这么排**`：这张 pwndbg 命令表按「看全局 → 看栈 → 看映射 → 看 GOT → 看堆 → 搜内容 → 造数据」排，正好对应一次调试的推进顺序：先 `context` 建立整体感，`telescope` 解析当前栈，`vmmap` 判断地址是否可读，`got`/`plt` 定位外部调用，`heap` 处理堆题，`search` 在无符号时找字符串，`cyclic` 用来算覆盖偏移。把 `nearpc`/`emulate` 放最后，是因为它们服务于「读不懂这一段」的兜底场景。

### 2. 断点类型与策略

| 类型 | 命令 | 特点与适用 |
| --- | --- | --- |
| 软件断点 | `b *0x401234` | 写入 `0xCC`，会被 CRC/自校验发现；数量不限 |
| 硬件断点 | `hbreak *0x401234` | 用 DR0-DR3，至多 4 个，不改内存；对抗 CRC 首选 |
| 内存断点 | `watch *(long*)0x404060` | 找「谁写了目标变量」，`rwatch` 只读，`awatch` 读写 |
| 条件断点 | `b *0x401234 if $rdi==0x500000` | 过滤循环，避免手动 `continue` 上千次 |
| 捕获点 | `catch syscall read`、`catch throw` | 在 syscall/异常边界停，适合黑盒 |
| 日志点 | `commands` + `silent` + `continue` | 不停机只记录，适合采集轮次数据 |

策略上遵循「由粗到细」：先在输入读取返回处停，确认缓冲区地址与长度；再在比较函数入口停，确认比较双方；最后在加密函数内部停，抓轮密钥与中间状态。每次停都问三个问题：参数是什么、这块内存谁写的、返回值被谁用。

PIE 程序不要硬编码地址：

```gdb
starti
info proc mappings          # 找加载基址
b *0x555555554000+0x1234    # 基址 + 文件内偏移
```

多线程程序默认会在任意线程停下，容易断错：

```gdb
set scheduler-locking step   # 单步时只让当前线程跑
info threads
thread 3
```

条件断点的进阶用法：`condition 1 $rax!=0` 给 1 号断点加条件；`ignore 1 100` 跳过前 100 次；循环里的比较用「命中计数 + 条件」组合，比单步快一个数量级。x64dbg 里对应 `bpcond 0x401000, "rax==0x20"`，注意表达式里寄存器不带 `$`。

`**为什么这么排**`：这张表按「侵入性从低到高、信息量从粗到细」排：软件断点最方便但留下 `0xCC`；硬件断点绕开字节修改但只有 4 个；内存断点解决「谁改了变量」这一特定问题；条件断点解决循环噪声；捕获点在无符号/黑盒时用；日志点用于「要数据不要停」。做题时从上往下选，遇到 CRC 校验直接跳到第二行，遇到「知道地址但不知道何时写」跳到第三行。

### 3. 参数、返回值与 ABI

| ABI | 整数参数 | 返回值 | 浮点参数 |
| --- | --- | --- | --- |
| x86-64 SysV | `rdi, rsi, rdx, rcx, r8, r9` | `rax` | `xmm0-xmm7` |
| x86 cdecl | `[esp+4]` 起 | `eax` | `st0` |
| Windows x64 | `rcx, rdx, r8, r9` | `rax` | `xmm0-xmm3` |
| ARM32 AAPCS | `r0-r3` | `r0` | `s0-s15` |
| AArch64 | `x0-x7` | `x0` | `v0-v7` |
| RISC-V | `a0-a7` | `a0` | `fa0-fa7` |

```gdb
p/x $rdi
x/s $rdi                    # 当 C 字符串看
x/32xb $rdi                 # 当字节数组看
p/x $rax
```

看字符串前先确认它真是 C 字符串：`x/s` 在遇到非 NUL 结尾的缓冲区时会把后面的内存全打出来。长度已知时用 `x/16cb` 或 `dump binary memory`。结构体返回值走 hidden pointer（SysV 下 `rdi` 是返回缓冲区地址），此时第一个「参数」其实不是入参；Windows x64 的大结构体返回也是调用方传 hidden pointer（`rcx`），但此时真正的第一个参数挪到 `rdx`——这类错位是「参数看着对、逻辑怎么都对不上」的常见原因。

浮点参数只在 `xmm` 里，`p $xmm0` 在 gdb 里显示为 `v4_float`/`v2_double` 联合，取具体分量要 `p $xmm0.v4_float[0]`；`info registers xmm0` 会打印 128 位原始值。变参函数（`printf`）的 `al` 寄存器存「用了几个向量寄存器」，不关心浮点时可忽略。

调用约定还要注意：SysV 下栈在 `call` 时 16 字节对齐、被调用者入口 `rsp%16==8`；Windows x64 要求调用方预留 32 字节 shadow space，`sub rsp,0x28` 是最小序言。若在断点处手工改 `rsp` 或调用函数，对齐错会触发 `movaps` 崩溃，表现为「明明逻辑对却 SIGSEGV」。

`**为什么这么排**`：表按「Linux → Windows → ARM → RISC-V」分块，因为同一道题往往先确定架构再确定 OS；x86 的 `cdecl` 放在 32 位行是因为 CTF 里 32 位题基本都用它；浮点单独一列，是因为整数参数看寄存器就够、浮点必须知道 `xmm` 编号。相邻行的差异就是「参数寄存器名」，做题时按架构查一次即可，不要凭记忆硬套。

### 4. 系统调用与库调用追踪

```bash
strace -f -tt -s 256 -e trace=read,write,openat,ptrace,mmap ./chall
ltrace -f -s 256 -e 'strcmp+memcmp+strlen' ./chall
ltrace -f -e 'AES_*+EVP_*' ./chall
```

- `strace` 看内核边界：读了哪个文件、写了什么、有没有 `ptrace` 自附加。`-tt` 加时间戳可暴露 `rdtsc` 类计时检测；`-y` 把 fd 翻译成路径，`-k` 打印用户态栈（需内核支持）。
- `ltrace` 看库调用：`strcmp` 的两个参数直接打印，是定位校验点最快的办法。静态链接或内联后失效，此时改用 gdb 在 PLT 或函数体下断。
- 两者都基于 `ptrace`，会与目标自身的反调试冲突；一旦目标检测 `TracerPid`，先解决反调试再追踪（见第 7 节）。

`strace` 的三个高频过滤技巧：`-e trace=%file` 只看文件类、`-e trace=!futex` 排除噪声、`-e signal=SIGSEGV` 单独看崩溃信号。`ltrace -e '@libc.so.6'` 可按库过滤；`-x` 把参数按十六进制打印，适合二进制协议。

若目标静态链接、`ltrace` 无输出，有两个替代：① 在 `syscall` 指令地址下断（`catch syscall` 或 `b *syscall_addr`），从寄存器读 `rax` 系统调用号与参数；② 用 `perf trace`/`bpftrace` 走 eBPF，不依赖 `ptrace`，反调试看不到。

`**为什么这么排**`：三条命令按「内核边界 → 库边界 → 库内部」排：`strace` 回答「程序接触了哪些外部资源」，`ltrace` 回答「调了哪些库函数、参数是什么」，`AES_*` 那条回答「用了什么加密实现」。做题顺序也是如此：先 strace 判断有没有藏文件/网络，再 ltrace 直接读比较参数，最后才针对加密库做算法识别。相邻行的差别是「观察粒度」，粒度越细越依赖符号。

### 5. Frida：Interceptor 与 Stalker

Frida 把 hook 变成脚本，特别适合「函数被调用了无数次、只想看某几次」的场景：

```bash
frida-trace -i "strcmp" -i "memcmp" ./chall
frida-trace -U -f com.example.app -I libnative.so -i "open*"
frida -U -f com.example.app -l hook.js --no-pause
```

`strcmp` 的参数对与返回值是最有价值的线索：

```js
const p = Module.getExportByName(null, "strcmp");
Interceptor.attach(p, {
  onEnter(args) {
    this.a = args[0]; this.b = args[1];
    console.log("strcmp", this.a.readUtf8String(), "<->", this.b.readUtf8String());
  },
  onLeave(retval) {
    console.log("ret =", retval.toInt32());
  }
});
```

Python 侧负责 spawn、加载脚本、收消息，适合批量化：

```python
import frida, sys
session = frida.attach("chall")
script = session.create_script(open("hook.js", encoding="utf-8").read())
script.on("message", lambda msg, data: print(msg))
script.load()
sys.stdin.read()
```

关键 API：`Process.enumerateModules()` 列模块，`Module.getExportByName` 取导出地址，`Memory.readByteArray` 读内存，`hexdump` 打印，`send` 回传 Python。Android 上需要先推 `frida-server` 并以 root 启动，版本必须与本地 `frida` 客户端一致，否则 attach 直接失败。

**Interceptor 的 replace 与 attach**：`attach` 只观察，原函数照常执行；`replace` 用 JS 实现替换原逻辑（要自己调 `NativeFunction` 调原函数，否则原功能丢失）。`Interceptor.attach` 在 `onEnter` 里改 `args[i]` 只影响本次调用（参数是拷贝），改内存内容要用 `writeUtf8String`/`writeByteArray`。

**Stalker**：当目标没有明显调用点（VM、自解密、JIT）时，用 Stalker 记录每条指令：

```js
const tid = Process.getCurrentThreadId();
Stalker.follow(tid, {
  events: { call: true, ret: true, exec: false },
  onCallSummary(summary) {
    // summary 是 {target: count}，先看谁被调得最多
    send(Object.entries(summary).slice(0, 20));
  }
});
```

`Stalker.follow` 开销极大（10–50 倍），只适合短窗口；`events.block` 能拿到基本块，`transform` 可以边 trace 边改写指令（做指令级 patch）。对 Android native 线程要 `Process.enumerateThreads()` 找到目标 tid 再 follow，主线程 ID 不一定是最初的 `getCurrentThreadId()`。

`**为什么这么排**`：先是 CLI 三条（trace 模式、指定 so、加载脚本），再是 JS 的 attach 模板，再是 Python 驱动，最后才是 Stalker。这个顺序对应「先用现成工具看现象 → 再用脚本精确 hook → 再批量化 → 最后在无调用点时上指令级 trace」。Stalker 放最后，是因为它贵且容易把目标跑崩，只有在前面都失效时才值得。

### 6. 内存布局、dump 与 minidump

先看映射再决定 dump 哪一段：

```gdb
info proc mappings
vmmap
dump binary memory /tmp/dump.bin 0x400000 0x500000
gcore /tmp/core.1234
```

- `dump binary memory` 适合「解密完成后把明文区整块取出」，比逐字节读快。
- `gcore` 生成 core，可用 gdb 离线分析，也能用 `strings` 直接搜。
- x64dbg 在 Dump 窗口右键 `Follow in Dump` 追指针，`Save data to file` 落盘；Scylla 用于 dump 加壳进程并修复 IAT。
- IDA 用 `Debugger > Take memory snapshot` 保存快照，之后可脱离进程翻内存。

dump 的时机比范围重要：SMC/壳在解密后、校验前的那一瞬间才是明文，早了是密文，晚了可能被清零。把断点下在解密函数的 `ret` 上，命中后立刻 dump。

**Windows 侧 minidump**：`procdump -ma <pid> out.dmp`（Sysinternals，`-ma` 全内存）、`procdump -e -x . <exe>` 在异常时抓；免安装替代是 `rundll32 comsvcs.dll, MiniDump <pid> C:\out.dmp full`（需 SeDebugPrivilege）。dump 后用 WinDbg `!analyze -v`、`lm`、`!address` 分析，或直接 `strings -el` 搜宽字符 flag。反调试会检测 `MiniDumpWriteDump` 的调用，必要时用 Frida 在内存里直接 `Memory.readByteArray` 分段导出，不落盘。

**Linux 侧无 ptrace 的取内存**：`/proc/<pid>/mem` + `process_vm_readv`（需同用户且未被 Yama 限制），或 `gcore`（依赖 ptrace）。容器里若 `ptrace` 被禁，可先 `nsenter` 进目标命名空间再读 `/proc`。注意 `/proc/<pid>/mem` 的 `skip` 用文件偏移，直接 `dd` 读时 `bs=1` 会非常慢，大段内存改用 `process_vm_readv` 按块读（`/proc/<pid>/maps` 给出可读区间）。

`**为什么这么排**`：表与命令按「先定位（mappings/vmmap）→ 再取（dump/gcore）→ 再离线看」排；Windows 的 minidump 单独成段，是因为它的工具链与 Linux 完全不同（ProcDump/comsvcs → WinDbg），混在一起会误导。dump 时机那句放在最后，是因为范围错了还能重来，时机错了只能重跑。

### 7. 反调试与对抗

| 技术 | 检测点 | 绕过 |
| --- | --- | --- |
| `ptrace(PTRACE_TRACEME)` | 返回 -1 即认为被调 | patch 返回值、hook `ptrace`、`LD_PRELOAD` |
| `/proc/self/status` 的 `TracerPid` | 非 0 | patch 读取逻辑或 hook `fopen`/`read` 伪造 |
| `/proc/self/maps` 扫模块名 | 出现 `frida`、`gdb` | 改模块名、hook `open` 返回假内容 |
| 扫描 `0xCC` | 软件断点残留 | 改用硬件断点 |
| `rdtsc` 计时 | 单步导致时间差 | patch 比较阈值、跳过检测块 |
| `IsDebuggerPresent` / PEB | `BeingDebugged` 非 0 | x64dbg 插件隐藏 PEB，或 patch 分支 |
| `NtQueryInformationProcess` | `ProcessDebugPort`=0x07、`ProcessDebugFlags`=0x1F、`ProcessDebugObjectHandle`=0x1E | hook 返回 0 / 清 PEB 字段 |
| `NtGlobalFlag` / 堆 `Flags` | `PEB+0xBC`(x64)、`_HEAP+0x70` | 下断在读取前改值 |
| `int3`/`SIGTRAP` 异常流 | 调试器吞异常导致走错分支 | 让调试器把异常抛回进程 |
| 父进程/进程名检查 | `getppid`、`/proc/self/comm` | 换启动方式、patch 字符串比较 |
| 代码段 CRC | 断点或 patch 改变字节 | 硬件断点、内存 patch、同步修正 CRC |

对抗原则：先确认检测点，再选择「改数据」还是「改代码」。改数据（hook 返回值）侵入性最小，适合 frida；改代码（patch 分支）最稳，但要处理校验和。Check Point 的反调试百科按平台和技术分类，是查漏的好索引。

**Windows PEB 细节**：x64 下 `PEB` 由 `gs:[0x60]` 取得，`BeingDebugged` 在 `+0x02`，`NtGlobalFlag` 在 `+0xBC`（`FLG_HEAP_ENABLE_TAIL_CHECK|FLG_HEAP_ENABLE_FREE_CHECK|FLG_HEAP_VALIDATE_PARAMETERS` 同时置位即为 0x70）；`_HEAP` 的 `Flags`/`ForceFlags` 在 `+0x70`/`+0x74`（Win10 起偏移随版本微调）。`NtQueryInformationProcess` 的三个 class 是主流检测点，hook 时返回 `STATUS_SUCCESS` 且输出 0 即可；`CheckRemoteDebuggerPresent` 内部也走 `ProcessDebugPort`，一并覆盖。

**Linux 细节**：`ptrace` 自附加失败后多数样本直接 `exit(1)`，因此「程序一调就退」往往不是崩溃而是检测；`/proc/self/status` 里 `TracerPid:` 后是 tracer 的 pid，`LD_PRELOAD` 的 `.so` 里 hook `read` 把这一行替换成 `TracerPid:\t0` 最省事。`prctl(PR_SET_DUMPABLE, 0)` 会让 `ptrace` 失败，patch 掉即可。

`**为什么这么排**`：表按「Linux 常见 → Windows 常见 → 通用/结构性」排，因为做题时先确定平台再查表；`NtQueryInformationProcess` 的三个 class 合并成一行，是因为它们绕法相同（hook 一处全过）。相邻行的区别是「检测载体」：`ptrace`/`TracerPid`/`maps` 是资源检查，`0xCC`/CRC 是代码检查，`rdtsc` 是时间检查，PEB 是结构检查——按这个分类找绕过，比逐条试快。

### 8. 输入输出追踪与日志点

在输入函数返回处下断，能一次拿到原始输入：

```gdb
catch syscall read
commands
  silent
  finish
  printf "read -> %d bytes at %p\n", $rax, $rsi
  x/64bx $rsi
  continue
end
```

更通用的做法是记录「每次调用 `read`/`fgets`/`scanf` 的缓冲区与长度」，再与后续 `strcmp`/`memcmp` 的参数对齐。输出侧同理：hook `write`/`printf`，确认程序在哪一步打印 Correct/Wrong，从而把校验点夹在两次输出之间。若程序有大量格式化输出，`ltrace -e 'printf+puts'` 比逐条断点快。

**日志点优于截图**：把每次命中的寄存器、栈、关键内存写成一行文本（CSV/JSONL），后面写 solver 或喂 Z3 时直接解析。gdb 的 `commands` 块里 `silent` 必须放在第一条，否则会打印断点命中信息淹没日志；`printf` 的 `%s` 在指针无效时会报错中断，改用 `x/s` 的 `to_string()` 包一层。

**采集加密轮数据**：在轮函数入口/出口各下一个日志点，输出「轮号、输入块、输出块」，跑一次就能拿到全部轮次样本。若样本量太大（AES 十轮 × 多块），用 `gdb` 的 Python 侧直接写文件，比 `printf` 快且不阻塞。

**把日志变成可复算的数据**：日志里只记「偏移/寄存器/内存十六进制」，不要记「我以为它是什么」；写 solver 时先用日志里的第一组样本验证自己的实现，再批量跑其余样本。若日志点命中次数与预期不符（如 16 字节输入却命中 4 次），说明函数被多线程/循环复用，需要在日志里带上线程号 `$_thread` 与调用计数。

`**为什么这么排**`：先给「catch syscall + finish」的最小可用模板，再说通用做法（对齐输入与比较），最后说输出侧与日志化。顺序对应「拿到输入 → 找到比较 → 确认分支」，也就是校验点定位的三步；日志点那句放在最后，是因为它是把前面观察固化成数据的工程手段，而不是新的观察点。

### 9. 时效性：版本窗口与失效分层

- **gdb 14/15（2024–2025）**：Python API 稳定，`gdb.execute(..., to_string=True)` 与 `gdb.Breakpoint.stop()` 行为未变；15 起对 `set debuginfod enabled off` 的默认值有调整，离线环境记得显式关闭，否则启动会卡在下载符号。
- **pwndbg 2024.08+**：`vmmap`/`heap` 输出格式有变，老脚本里按列切分的解析会失效；`pwndbg.gdblib` 迁到 `pwndbg.lib`，自定义命令要改 import。
- **x64dbg 2024–2025**：脚本命令 `bpcond`/`SetBreakpointCondition` 稳定；`Scylla` 对 .NET/加壳 PE 的 IAT 修复在 2024 版有回归，必要时换 `Scylla 0.9.8`。
- **Frida 16.x**：`Module.getExportByName` 仍可用但推荐 `Module.getGlobalExportByName`；17 起 `Interceptor.attach` 的 `args` 为只读代理，改参数要 `args[i] = ptr(...)` 走新 API。`frida-server` 与客户端**必须同版本**，16 与 17 混用会 attach 失败。
- **Android 14/15**：`ptrace` 限制更严，`frida-server` 需以 root + `--enable-jit` 启动；部分厂商 ROM 会杀 `frida-server` 进程名，需改名。
- **Windows 11 24H2**：内核 `Kernel DMA Protection` 与 HVCI 影响硬件断点；`NtQueryInformationProcess` 的 `ProcessDebugObjectHandle` 在受保护进程上直接拒绝，需换用户态 hook。
- **已失效的旧结论**：①「`hbreak` 一定不会被检测」——硬件断点寄存器可被 `GetThreadContext` 读到；②「静态链接就不能 ltrace」——可对 `syscall` 指令下断替代；③「dump 越早越好」——SMC 场景下早 dump 只有密文；④「Frida 改 `args[0]` 能改实参」——16+ 需显式写回。
- **当前 CTF 主流**：Linux ELF 用 gdb+pwndbg 的 Python 日志点；Windows 用 x64dbg 条件断点 + Scylla；Android 用 Frida 16 的 Interceptor；反调试强的题上 rr/Intel PT 或 QEMU。

## 攻击链与解题流程

### Step 1：确认运行环境

**前置条件**：拿到二进制，能在本机执行。

**命令**：

```bash
file ./chall; checksec --file=./chall; ldd ./chall
cat /proc/sys/kernel/yama/ptrace_scope
./chall <<< "AAAA"        # 先看正常行为与提示语
```

**预期输出**：架构/PIE/链接方式；`ptrace_scope` 为 0 或 1；程序打印提示语或直接退出。

**失败分支**：① 程序一跑就退 → 可能检测到非预期环境（缺文件、缺参数），用 `strace` 看第一个失败的 syscall；② `ptrace_scope=3` → 无法 attach，改用 `strace` 或 `setarch -R` 关闭 ASLR 后 `gdb ./chall` 直接跑；③ 容器里 seccomp 拦截 → 加 `--cap-add=SYS_PTRACE` 或改 QEMU gdbstub。

### Step 2：定位输入与校验点

**前置条件**：程序有明确的输入（stdin/argv/文件/socket）。

**命令**：

```bash
strings -a -t x ./chall | grep -iE "flag|correct|wrong|input"
ltrace -f -s 128 -e 'strcmp+memcmp+strlen+read' ./chall <<< "AAAA"
```

**预期输出**：`strings` 给出提示语偏移；`ltrace` 直接打印 `strcmp("AAAA", "flag{...}")` 或比较双方。

**失败分支**：① 静态链接/内联导致 ltrace 无输出 → 改 `gdb` 在 `read` 返回处下断，再用 `rwatch` 盯缓冲区；② 提示语被混淆 → 在 `write`/`printf` 处下断，从参数反查调用者；③ 输入来自网络 → 用 `socat`/`nc` 模拟，或 `strace -e trace=network` 看协议。

### Step 3：用断点与日志点抓中间状态

**前置条件**：已定位校验函数或比较点。

**命令**：

```gdb
set pagination off
b *0x401234 if $rdi!=0
commands
  silent
  printf "rdi=%p rsi=%p\n", $rdi, $rsi
  x/32bx $rdi
  continue
end
run
```

**预期输出**：每次命中打印寄存器与内存，程序不中断；日志里能看到输入如何被逐块处理。

**失败分支**：① 断点不命中 → 地址是文件偏移而非运行时地址（PIE），用 `starti` + `info proc mappings` 算基址；② 命中但 `x/` 报错 → 指针未映射，先 `vmmap` 确认；③ 程序在中途退出 → 反调试触发，转 Step 5。

### Step 4：提取中间状态并离线验证

**前置条件**：拿到若干「输入 → 输出」样本。

**命令**：

```python
import gdb

class Hit(gdb.Breakpoint):
    def stop(self):
        rdi = int(gdb.parse_and_eval("$rdi"))
        buf = gdb.selected_inferior().read_memory(rdi, 32).tobytes()
        print(f"{rdi:#x}", buf.hex())
        return False

Hit("*0x401234")
gdb.execute("run")
```

**预期输出**：逐行十六进制样本；用 Python 复算后与样本一致，说明算法还原正确。

**失败分支**：① `read_memory` 越界 → 长度改小或先查 `vmmap`；② 样本对不上 → 日志点在加密前/后错位，换到 `ret` 处；③ 算法依赖随机数 → 在同一断点读 PRNG 状态，或 patch 成固定值。

### Step 5：绕过反调试与反篡改

**前置条件**：已确认存在反调试（`ptrace` 失败、`TracerPid` 非 0、CRC 报警）。

**命令**：

```bash
# Linux: 预加载 hook ptrace 返回 0
cat > noptrace.c <<'EOF'
#include <sys/ptrace.h>
long ptrace(int r, ...) { return 0; }
EOF
gcc -shared -fPIC -o noptrace.so noptrace.c
LD_PRELOAD=./noptrace.so gdb -q ./chall
```

```js
// Frida: hook NtQueryInformationProcess
const f = Module.getExportByName("ntdll.dll", "NtQueryInformationProcess");
Interceptor.attach(f, {
  onEnter(args) { this.cls = args[1].toInt32(); this.out = args[2]; },
  onLeave(ret) {
    if ([7, 0x1e, 0x1f].includes(this.cls) && this.out) this.out.writeU32(0);
  }
});
```

**预期输出**：不加绕过时程序退出/打印检测信息；加绕过后正常进入校验流程，且最终输出与「无检测版本」一致。

**失败分支**：① 仍有检测 → 有第二处检测（常见组合：`ptrace` + `TracerPid` + 时间），用 `strace` 看还剩哪些可疑 syscall；② patch 后崩溃 → 改了代码段却没修 CRC，用硬件断点或同步修正；③ hook 未生效 → Frida 版本/模块名不对，`Process.enumerateModules()` 确认导出名。

## 常见变体与绕过

- **全静态 + stripped**：ltrace 失效，改在 `syscall` 指令处下断，或用 `catch syscall` 记录参数。
- **PIE + ASLR**：断点用 `基址+偏移`；`set disable-randomization on` 只在部分环境有效，容器里常失效。
- **多线程/协程**：`set scheduler-locking on` 锁线程；Go 程序断点常落在 runtime 调度器里，改为在 `main.main` 下断。
- **fork/exec**：`set follow-fork-mode child` + `set detach-on-fork off`，否则断点跟丢。
- **Android so**：先 `frida-server` 起服务，再 spawn 挂起加载 so；JNI 逻辑用 `Java.perform` 配合 native hook。
- **Windows GUI**：x64dbg 附加后在窗口消息循环下断，或用 `bp MessageBoxA` 反推校验分支。
- **反调试组合**：多个检测串联时逐个 patch，每改一处跑一次，避免相互掩盖。
- **VM/壳内逻辑**：动态 trace 交给 Unicorn 记录 handler 执行序列，见 `knowledge/reverse-obfuscation-vm.md`。
- **JIT/自修改代码**：下断前先 `mprotect` 到可写，断点会被 recompile 冲掉，改用 Stalker 或硬件断点。
- **Rust/Go 二进制**：符号多但内联重，`finish` 常跨多个逻辑函数，优先用源码级行号断点。
- **校验在库函数里**：`strcmp` 被内联时 ltrace 看不到，改用 `memcmp` 或直接搜比较指令（`cmp`/`test` + 条件跳转）。
- **远程/容器目标**：`gdbserver :1234 ./chall` 配合 `target remote`，注意架构匹配与 ASLR。

## 工具与脚本模板

- **gdb + pwndbg**：交互调试与内存视图，`context`/`vmmap`/`telescope` 三件套。
- **gdb Python API**：日志点、批量取样本、自动 dump。
- **x64dbg**：Windows PE 的条件断点、Scylla dump、脚本命令。
- **IDA debugger**：静态与动态联动，改类型即时生效。
- **Frida / frida-trace**：库函数 hook、Android native hook、Stalker trace。
- **strace / ltrace**：syscall 与库调用序列。
- **rr**：时间旅行调试，反向单步。
- **Intel PT（perf）**：无断点的控制流记录。
- **Unicorn**：把 dump 的代码段拿来做指令级模拟。
- **ProcDump / comsvcs**：Windows minidump。
- **Ghidra debugger**：无 IDA 时的替代。
- **angr**：把动态 trace 转成约束求解。

```gdb
# 通用日志点：命中即打印 rdi/rsi/rdx 与 32 字节内存，然后继续
set pagination off
set confirm off
b *0x401234
commands
  silent
  printf "hit rdi=%p rsi=%p rdx=%p\n", $rdi, $rsi, $rdx
  x/32bx $rdi
  continue
end
run
```

```js
// Frida 同时 hook read 与 strcmp，把输入和比较串起来
const read = Module.getGlobalExportByName("read");
Interceptor.attach(read, {
  onEnter(args) { this.buf = args[1]; },
  onLeave(retval) {
    const n = retval.toInt32();
    if (n > 0) { console.log("read", n); hexdump(this.buf, { length: n }); }
  }
});

const cmp = Module.getGlobalExportByName("strcmp");
Interceptor.attach(cmp, {
  onEnter(args) { console.log("cmp", args[0].readUtf8String(), args[1].readUtf8String()); }
});
```

```bash
# 无 ptrace 时的取内存（同用户、Yama 允许）
dd if=/proc/$(pgrep -n chall)/mem bs=1 skip=$((0x400000)) count=$((0x100000)) of=/tmp/mem.bin 2>/dev/null
strings -a -t x /tmp/mem.bin | grep -iE "flag|correct"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 断点命中不了 | PIE 基址算错 / 断在未映射页 | `starti` 后按 `基址+偏移` 下断 |
| 程序一调就退出 | 反调试检测到 tracer | 先 patch `ptrace`/`TracerPid` |
| 断点被跳过 | 代码段 CRC 发现 `0xCC` | 换 `hbreak` |
| `finish` 行为异常 | 递归/尾调用/异常展开 | 用临时断点在返回地址停 |
| 变量看不到 | `-O2` 把变量优化进寄存器 | `info registers`，按汇编读 |
| 多线程断错线程 | 默认停在任意线程 | `scheduler-locking` + 指定线程 |
| frida attach 失败 | 版本不匹配 / 权限不足 | 对齐 `frida-server` 版本，root 启动 |
| dump 出来的还是密文 | 时机太早 | 断在解密函数 `ret` 处再 dump |
| `x/s` 输出过长 | 缓冲区非 NUL 结尾 | 改用 `x/长度bx` |
| `commands` 里 `printf` 报错 | 指针无效或 `%s` 越界 | 先 `p/x` 验证指针，再用 `x/` |

验证闭环：断点命中且参数符合预期 → 中间状态与静态分析一致 → 修改后程序行为按预期变化 → 用未修改的原件复跑确认结论。缺任一项，说明观察到的不是真实逻辑。

## 进阶方向

- 时间旅行调试：`rr record` / `rr replay`，反向单步定位「哪一次写入改了结果」。
- 硬件追踪：Intel PT 记录完整控制流，适合无法下断点的反调试目标。
- 全系统调试：QEMU gdbstub 调内核/固件，绕开用户态 ptrace 限制。
- 动态插桩框架：DynamoRIO、Pin、eBPF uprobe，做指令级 trace 与覆盖率统计。
- 与符号执行结合：动态 trace 喂给 angr/Unicorn，缩小探索空间，见 `knowledge/reverse-crypto-formats.md`。

## 参考来源

- [CTF Wiki - GDB 调试](https://ctf-wiki.org/reverse/tools/debug/gdb/) — 访问于 2026-12-14
- [CTF Wiki - x64dbg](https://ctf-wiki.org/reverse/tools/debug/xdbg/) — 访问于 2026-12-14
- [pwndbg Documentation](https://pwndbg.re/) — 访问于 2026-12-14
- [Frida JavaScript API](https://frida.re/docs/javascript-api/) — 访问于 2026-12-14
- [GDB Python API](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Python-API.html) — 访问于 2026-12-14
- [Check Point Anti-Debug Encyclopedia](https://research.checkpoint.com/2020/cpr-anti-debug-encyclopedia-the-check-point-anti-debug-techniques-repository/) — 访问于 2026-12-14
- [Linux Anti-Debugging Techniques](https://seblau.github.io/posts/linux-anti-debugging) — 访问于 2026-12-14
- [CTF Wiki - Linux 反调试](https://ctf-wiki.org/reverse/platform/linux/detect-dbg/) — 访问于 2026-12-14
- [strace(1) manual](https://man7.org/linux/man-pages/man1/strace.1.html) — 访问于 2026-12-14
- [x64dbg](https://x64dbg.com/) — 访问于 2026-12-14
- [Sysinternals ProcDump](https://learn.microsoft.com/sysinternals/downloads/procdump) — 访问于 2026-12-14
