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
load_when: 静态分析卡在间接跳转、加解密或反调试上，需要在运行时观察参数、返回值、内存写入与系统调用，或需要 hook 库函数快速定位校验点。
---

# CTF Reverse - 动态调试与运行时追踪

> **适用版本**: gdb 14+, pwndbg 2024.08+, x64dbg 2024+, IDA Pro 9.x, frida 16.x, Python 3.10+
> **最后更新**: 2026-11-28
> **覆盖**: gdb/pwndbg、x64dbg、IDA debugger、strace/ltrace、Frida、断点策略、反调试对抗、内存 dump、API hook、加密函数定位
> **参考**: ctf-wiki, pwndbg 文档, Frida JavaScript API, Check Point 反调试百科, x64dbg

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [调试器选型](#调试器选型)
  - [断点类型与策略](#断点类型与策略)
  - [参数与返回值读取](#参数与返回值读取)
  - [系统调用与库调用追踪](#系统调用与库调用追踪)
  - [Frida 动态插桩](#frida-动态插桩)
  - [内存布局与 dump](#内存布局与-dump)
  - [反调试与对抗](#反调试与对抗)
  - [输入输出追踪](#输入输出追踪)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：确认运行环境](#step-1确认运行环境)
  - [Step 2：定位输入与校验点](#step-2定位输入与校验点)
  - [Step 3：断点与单步验证](#step-3断点与单步验证)
  - [Step 4：提取中间状态](#step-4提取中间状态)
  - [Step 5：绕过反调试与反篡改](#step-5绕过反调试与反篡改)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

动态分析开始前先确认"能不能调、用什么调、调完能不能看到关键数据"。跑一次 strace/ltrace 往往比盲下断点更快。

| 场景 | 首选工具 | 理由 |
|------|----------|------|
| Linux ELF 用户态 | gdb + pwndbg | 脚本化强，内存/堆视图完整 |
| Windows PE | x64dbg / WinDbg | 图形化，SEH/PEB 可见 |
| 已有 IDA 数据库 | IDA debugger | 断点与伪代码联动，改类型即时生效 |
| 只看调用序列 | ltrace / strace | 零侵入，快速摸清 I/O 与库函数 |
| Android so / APK | frida | 免重打包，Java/native 双栈 hook |
| 内核/驱动 | WinDbg + 双机 / QEMU gdbstub | 用户态调试器无法覆盖 |

```bash
file ./chall; checksec --file=./chall; ldd ./chall
cat /proc/sys/kernel/yama/ptrace_scope      # 1 表示只能 attach 子进程
strace -f -e trace=read,write,openat ./chall
```

三个前置判断：是否 PIE（决定断点地址写法）、是否静态链接（决定 ltrace 是否有效）、是否有多线程（决定 `scheduler-locking`）。容器里 `ptrace` 常被 seccomp 拦截，先跑一次确认，否则后面所有断点都白设。

## 核心知识点

### 调试器选型

gdb 的优势是可脚本化。启动时加载 pwndbg 与常用设置：

```bash
gdb -q ./chall \
  -ex 'set pagination off' \
  -ex 'set disassembly-flavor intel' \
  -ex 'set follow-fork-mode child' \
  -ex 'b *0x401234' -ex 'run'
```

pwndbg 高频命令，比原生 gdb 直观得多：

| 命令 | 作用 |
|------|------|
| `context` | 寄存器、栈、反汇编、源码一屏 |
| `telescope $rsp 20` | 按指针链解析栈 |
| `vmmap` | 内存映射与权限 |
| `got` / `plt` | GOT 表项与 PLT 桩 |
| `heap` / `bins` | 堆块与分配器状态 |
| `search -t string "flag"` | 全内存搜字符串 |
| `cyclic 200` | 生成定位偏移的循环串 |

x64dbg 的等价操作是 `Ctrl+G` 跳地址、`Ctrl+F` 搜内存、`Follow in Dump` 追指针、`Scylla` 重建 IAT。IDA debugger 适合"静态读完、就地验证"：在伪代码行上下断，改过的结构体类型会立刻反映到变量视图。

### 断点类型与策略

| 类型 | 命令 | 特点与适用 |
|------|------|------------|
| 软件断点 | `b *0x401234` | 写入 `0xCC`，会被 CRC/自校验发现；数量不限 |
| 硬件断点 | `hbreak *0x401234` | 用 DR0-DR3，至多 4 个，不改内存；对抗 CRC 首选 |
| 内存断点 | `watch *(long*)0x404060` | 找"谁写了目标变量"，`rwatch` 只读，`awatch` 读写 |
| 条件断点 | `b *0x401234 if $rdi==0x500000` | 过滤循环，避免手动 `continue` 上千次 |
| 捕获点 | `catch syscall read`、`catch throw` | 在 syscall/异常边界停，适合黑盒 |

策略上遵循"由粗到细"：先在输入读取返回处停，确认缓冲区地址与长度；再在比较函数入口停，确认比较双方；最后在加密函数内部停，抓轮密钥与中间状态。每次停都问三个问题：参数是什么、这块内存谁写的、返回值被谁用。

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

### 参数与返回值读取

| ABI | 整数参数 | 返回值 | 浮点参数 |
|-----|----------|--------|----------|
| x86-64 SysV | `rdi, rsi, rdx, rcx, r8, r9` | `rax` | `xmm0-xmm7` |
| x86 cdecl | `[esp+4]` 起 | `eax` | `st0` |
| Windows x64 | `rcx, rdx, r8, r9` | `rax` | `xmm0-xmm3` |
| ARM32 AAPCS | `r0-r3` | `r0` | `s0-s15` |
| AArch64 | `x0-x7` | `x0` | `v0-v7` |

```gdb
p/x $rdi
x/s $rdi                    # 当 C 字符串看
x/32xb $rdi                 # 当字节数组看
p/x $rax
```

看字符串前先确认它真是 C 字符串：`x/s` 在遇到非 NUL 结尾的缓冲区时会把后面的内存全打出来。长度已知时用 `x/16cb` 或 `dump binary memory`。结构体返回值走 hidden pointer（SysV 下 `rdi` 是返回缓冲区地址），此时第一个"参数"其实不是入参。

### 系统调用与库调用追踪

```bash
strace -f -tt -s 256 -e trace=read,write,openat,ptrace ./chall
ltrace -f -s 256 -e 'strcmp+memcmp+strlen' ./chall
ltrace -f -e 'AES_*+EVP_*' ./chall
```

- `strace` 看内核边界：读了哪个文件、写了什么、有没有 `ptrace` 自附加。`-tt` 加时间戳可暴露 `rdtsc` 类计时检测。
- `ltrace` 看库调用：`strcmp` 的两个参数直接打印，是定位校验点最快的办法。静态链接或内联后失效，此时改用 gdb 在 PLT 或函数体下断。
- 两者都基于 `ptrace`，会与目标自身的反调试冲突；一旦目标检测 `TracerPid`，先解决反调试再追踪。

### Frida 动态插桩

Frida 把 hook 变成脚本，特别适合"函数被调用了无数次、只想看某几次"的场景：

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

### 内存布局与 dump

先看映射再决定 dump 哪一段：

```gdb
info proc mappings
vmmap
dump binary memory /tmp/dump.bin 0x400000 0x500000
gcore /tmp/core.1234
```

- `dump binary memory` 适合"解密完成后把明文区整块取出"，比逐字节读快。
- `gcore` 生成 core，可用 gdb 离线分析，也能用 `strings` 直接搜。
- x64dbg 在 Dump 窗口右键 `Follow in Dump` 追指针，`Save data to file` 落盘；Scylla 用于 dump 加壳进程并修复 IAT。
- IDA 用 `Debugger > Take memory snapshot` 保存快照，之后可脱离进程翻内存。

dump 的时机比范围重要：SMC/壳在解密后、校验前的那一瞬间才是明文，早了是密文，晚了可能被清零。把断点下在解密函数的 `ret` 上，命中后立刻 dump。

### 反调试与对抗

| 技术 | 检测点 | 绕过 |
|------|--------|------|
| `ptrace(PTRACE_TRACEME)` | 返回 -1 即认为被调 | patch 返回值、hook `ptrace`、`LD_PRELOAD` |
| `/proc/self/status` 的 `TracerPid` | 非 0 | patch 读取逻辑或 hook `fopen`/`read` 伪造 |
| `/proc/self/maps` 扫模块名 | 出现 `frida`、`gdb` | 改模块名、hook `open` 返回假内容 |
| 扫描 `0xCC` | 软件断点残留 | 改用硬件断点 |
| `rdtsc` 计时 | 单步导致时间差 | patch 比较阈值、跳过检测块 |
| `IsDebuggerPresent`/PEB | `BeingDebugged` 非 0 | x64dbg 插件隐藏 PEB，或 patch 分支 |
| `int3`/`SIGTRAP` 异常流 | 调试器吞掉异常导致走错分支 | 让调试器把异常抛回进程 |
| 父进程/进程名检查 | `getppid`、`/proc/self/comm` | 换启动方式、patch 字符串比较 |
| 代码段 CRC | 断点或 patch 改变字节 | 硬件断点、在内存中 patch、同步修正 CRC |

对抗原则：先确认检测点，再选择"改数据"还是"改代码"。改数据（hook 返回值）侵入性最小，适合 frida；改代码（patch 分支）最稳，但要处理校验和。Check Point 的反调试百科按平台和技术分类，是查漏的好索引。

### 输入输出追踪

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

更通用的做法是记录"每次调用 `read`/`fgets`/`scanf` 的缓冲区与长度"，再与后续 `strcmp`/`memcmp` 的参数对齐。输出侧同理：hook `write`/`printf`，确认程序在哪一步打印 Correct/Wrong，从而把校验点夹在两次输出之间。若程序有大量格式化输出，`ltrace -e 'printf+puts'` 比逐条断点快。

## 攻击链与解题流程

### Step 1：确认运行环境

```bash
file ./chall; checksec --file=./chall; ldd ./chall
cat /proc/sys/kernel/yama/ptrace_scope
./chall <<< "AAAA"        # 先看正常行为与提示语
```

确认架构、PIE、链接方式、权限需求（root/设备/网络），以及能否被 ptrace。若程序在容器中运行，检查 `cap-add=SYS_PTRACE` 与 seccomp；不能 attach 时改用 `strace` 或 QEMU gdbstub。

### Step 2：定位输入与校验点

1. 用 `strings` 找提示语，按 xref 找到输出分支。
2. `strace` 看读的是 stdin、文件还是 socket。
3. 在 `read`/`fgets` 返回处下断，记录缓冲区地址与长度。
4. 对缓冲区下 `rwatch`，第一条读取它的指令通常就在校验函数里。
5. 在比较函数（`strcmp`/`memcmp`/内联循环）入口下断，确认比较双方。

此步产出：输入缓冲区地址、长度上限、校验函数地址、比较发生的位置。

### Step 3：断点与单步验证

- 若程序有 CRC/自校验，直接用 `hbreak`，避免 `0xCC` 被扫到。
- 循环内比较用条件断点或 `ignore` 计数：`ignore 1 100` 跳过前 100 次。
- 用 `finish` 拿函数返回值，用 `until` 跳过大段无关注释。
- 单步遇到 `syscall` 时用 `catch syscall` 而不是 `si`，否则会陷入内核代码。

记录每次命中的寄存器、栈、关键内存，写成"执行日志"。日志比截图可靠，后面写 solver 时全靠它。

### Step 4：提取中间状态

```python
# gdb: 自动打印参数并 dump 缓冲区
import gdb

class Hit(gdb.Breakpoint):
    def stop(self):
        rdi = int(gdb.parse_and_eval("$rdi"))
        rsi = int(gdb.parse_and_eval("$rsi"))
        print(f"rdi={rdi:#x} rsi={rsi:#x}")
        print(gdb.execute(f"x/32xb {rdi}", to_string=True))
        return False          # 不停止，继续跑

Hit("*0x401234")
gdb.execute("run")
```

用 `return False` 让断点变成"日志点"，目标连续运行，适合采集加密轮的输入输出对。把每次的明文/密文对导出，后面既可直接写逆算法，也可交给 Z3 建约束。

### Step 5：绕过反调试与反篡改

- 先定位检测函数：`strace` 看到 `ptrace`、`openat("/proc/self/status")`，或 gdb 中断在 `SIGTRAP`。
- 改返回值：frida hook `ptrace` 返回 0；或 gdb `return 0` 强制返回。
- 改代码：把检测分支 NOP 或反转条件，注意同步修正 CRC。
- 改环境：用 QEMU gdbstub 或硬件调试器，完全避开 `ptrace` 检测。
- 验证：不加任何绕过能正常跑、加绕过也能跑，两条路径的输出一致才算干净。

## 常见变体与绕过

- **全静态 + stripped**：ltrace 失效，改在 `syscall` 指令处下断，或用 `catch syscall` 记录参数。
- **PIE + ASLR**：断点用 `基址+偏移`；`set disable-randomization on` 只在部分环境有效。
- **多线程/协程**：`set scheduler-locking on` 锁线程；Go 程序断点常落在 runtime 调度器里，改为在 `main.main` 下断。
- **fork/exec**：`set follow-fork-mode child` + `set detach-on-fork off`，否则断点跟丢。
- **Android so**：先 `frida-server` 起服务，再 spawn 挂起加载 so；JNI 逻辑用 `Java.perform` 配合 native hook。
- **Windows GUI**：x64dbg 附加后在窗口消息循环下断，或用 `bp MessageBoxA` 反推校验分支。
- **反调试组合**：多个检测串联时逐个 patch，每改一处跑一次，避免相互掩盖。
- **VM/壳内逻辑**：动态 trace 交给 Unicorn 记录 handler 执行序列，见 `knowledge/reverse-obfuscation-vm.md`。

## 工具与脚本模板

gdb 批处理脚本（自动记录 strcmp 参数）：

```gdb
set pagination off
set confirm off
b strcmp
commands
  silent
  printf "strcmp(%s, %s)\n", $rdi, $rsi
  finish
  printf "  -> %d\n", $rax
  continue
end
run
```

x64dbg 脚本（命中后打印并继续）：

```text
bpx 0x401234
run
log "hit rax={rax} rcx={rcx}"
StepInto
```

Frida 同时 hook `read` 与 `strcmp`，把输入和比较串起来：

```js
const read = Module.getExportByName(null, "read");
Interceptor.attach(read, {
  onEnter(args) { this.buf = args[1]; this.n = args[2].toInt32(); },
  onLeave(retval) {
    const n = retval.toInt32();
    if (n > 0) { console.log("read", n); hexdump(this.buf, { length: n }); }
  }
});

const cmp = Module.getExportByName(null, "strcmp");
Interceptor.attach(cmp, {
  onEnter(args) { console.log("cmp", args[0].readUtf8String(), args[1].readUtf8String()); }
});
```

strace/ltrace 一行流，用于快速判定行为：

```bash
strace -f -tt -s 256 -e trace=read,write,openat,ptrace ./chall 2>&1 | tail -40
ltrace -f -s 128 -e 'strcmp+memcmp+strlen+memcpy' ./chall 2>&1 | head -40
```

内存 dump 与离线检索：

```bash
gdb -q ./chall -p $(pgrep -n chall) -ex 'dump binary memory /tmp/mem.bin 0x400000 0x600000' -ex detach
strings -a -t x /tmp/mem.bin | grep -iE "flag|correct"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| 断点命中不了 | PIE 基址算错 / 断在未映射页 | `starti` 后按 `基址+偏移` 下断 |
| 程序一调就退出 | 反调试检测到 tracer | 先 patch `ptrace`/`TracerPid` |
| 断点被跳过 | 代码段 CRC 发现 `0xCC` | 换 `hbreak` |
| `finish` 行为异常 | 递归/尾调用/异常展开 | 用临时断点在返回地址停 |
| 变量看不到 | `-O2` 把变量优化进寄存器 | `info registers`，按汇编读 |
| 多线程断错线程 | 默认停在任意线程 | `scheduler-locking` + 指定线程 |
| frida attach 失败 | 版本不匹配 / 权限不足 | 对齐 `frida-server` 版本，root 启动 |
| dump 出来的还是密文 | 时机太早 | 断在解密函数 `ret` 处再 dump |
| `x/s` 输出过长 | 缓冲区非 NUL 结尾 | 改用 `x/长度bx` |

验证闭环：断点命中且参数符合预期 → 中间状态与静态分析一致 → 修改后程序行为按预期变化 → 用未修改的原件复跑确认结论。缺任一项，说明观察到的不是真实逻辑。

## 进阶方向

- 时间旅行调试：`rr record` / `rr replay`，反向单步定位"哪一次写入改了结果"。
- 硬件追踪：Intel PT 记录完整控制流，适合无法下断点的反调试目标。
- 全系统调试：QEMU gdbstub 调内核/固件，绕开用户态 ptrace 限制。
- 动态插桩框架：DynamoRIO、Pin、eBPF uprobe，做指令级 trace 与覆盖率统计。
- 与符号执行结合：动态 trace 喂给 angr/Unicorn，缩小探索空间，见 `knowledge/reverse-crypto-formats.md`。

## 参考来源

- [CTF Wiki - GDB 调试](https://ctf-wiki.org/reverse/tools/debug/gdb/) — 访问于 2026-11-28
- [CTF Wiki - x64dbg](https://ctf-wiki.org/reverse/tools/debug/xdbg/) — 访问于 2026-11-28
- [pwndbg Documentation](https://pwndbg.re/) — 访问于 2026-11-28
- [Frida JavaScript API](https://frida.re/docs/javascript-api/) — 访问于 2026-11-28
- [Check Point Anti-Debug Encyclopedia](https://research.checkpoint.com/2020/cpr-anti-debug-encyclopedia-the-check-point-anti-debug-techniques-repository/) — 访问于 2026-11-28
- [Linux Anti-Debugging Techniques](https://seblau.github.io/posts/linux-anti-debugging) — 访问于 2026-11-28
- [CTF Wiki - Linux 反调试](https://ctf-wiki.org/reverse/platform/linux/detect-dbg/) — 访问于 2026-11-28
- [CTF Wiki - 断点检测](https://ctf-wiki.org/reverse/platform/linux/detect-bp/) — 访问于 2026-11-28
- [strace(1) manual](https://man7.org/linux/man-pages/man1/strace.1.html) — 访问于 2026-11-28
- [x64dbg](https://x64dbg.com/) — 访问于 2026-11-28
