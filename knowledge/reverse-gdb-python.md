---
title: "CTF Reverse - GDB 脚本化调试：断点自动化与内存取证"
categories: ["reverse"]
topics: ["gdb Python API", "断点自动化", "内存 dump", "反调试绕过", "批量求解"]
signals: ["手动单步数万次仍未到关键比较点", "ptrace: Operation not permitted", "strcmp@plt 调用点密集", "/proc/self/status 中的 TracerPid 被检查", "gdb -q -x 批处理无输出或抛 gdb.error"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - GDB 脚本化调试：断点自动化与内存取证
> **适用版本**：GDB 12 及以上（Python 3 API）；Linux x86-64 为主，ARM64 与 Windows x64 差异在正文标注
> **最后更新**：2026-12-10
> **覆盖**：用 gdb Python 把「下断—取参—dump—爆破」沉淀成可复跑脚本，含反调试断点写法与离线取证
> **参考**：GDB 官方手册 Python API 章节、GEF/pwndbg 文档、pwntools 文档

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

**信号一：手工单步的量级已经不合理。**
程序要跑几十万次循环才进入关键比较，或在读入之后才逐字符校验，`si`/`ni` 手点无法在赛时完成。
只要出现「必须重复同一个动作 N 次」的念头，先估 N，再决定用 `ignore`、条件断点还是整段 Python。

**信号二：比较点密集且参数就是明文。**
反汇编里能看到大量 `strcmp@plt`/`strncmp@plt`/`memcmp@plt` 调用，第二个参数常指向 `.rodata` 里的常量。
这类调用往往成对出现：先比长度、再比内容，长度比较会提前返回，正好用来判断前缀对不对。

**信号三：反调试痕迹出现在字符串或系统调用里。**
`strings` 命中 `/proc/self/status`、`TracerPid`、`ptrace`，运行时直接报 `ptrace: Operation not permitted`。
这说明程序用「能否被跟踪」决定走不走正常逻辑；不先在检查点改返回值，后面所有断点都会「莫名不触发」。

**信号四：交互式二进制在逐步验证输入。**
程序按字节或按块读入，前 k 个字符正确才继续读第 k+1 个，错误时立刻退出或打印固定串。
这类题天然适合把 gdb 当 oracle 逐字节爆破；若错误提示位置随输入长度变化，则段间还有状态，需要额外记录。

## 核心知识点

### 1. gdb Python 基础：子类断点、返回值与表达式求值
`gdb` 模块由被调试进程里的 Python 解释器加载，`gdb.Breakpoint` 子类接管命中；`stop()` 返回 `True` 才是「停下」，返回 `False` 等价 `silent` + `continue`。
四个核心 API 撑起全部脚本：`gdb.Breakpoint(spec)` 建断点、`gdb.execute(cmd, to_string=True)` 拿命令文本、`gdb.parse_and_eval(expr)` 求表达式、`gdb.selected_inferior()` 读写内存。

```python
import gdb
class LogHit(gdb.Breakpoint):
    def __init__(self, spec):
        super().__init__(spec, internal=True)
    def stop(self):
        rdi = int(gdb.parse_and_eval("$rdi"))
        print(f"[hit] {self.location} rdi={rdi:#x}")
        return False

LogHit("strcmp")
gdb.execute("run")
```

判据：脚本里 `stop()` 忘写 `return` 会返回 `None`，效果等同 `False`（不停），新手常误以为断点没命中。`to_string=True` 只吞 stdout，命令本身失败仍抛 `gdb.error`，必须 `try/except`。

### 2. 自动 dump：在解密函数返回处收割内存
dump 的关键不是 `x/`，而是「时机 + 地址 + 长度」三要素；最稳的时机是解密函数的返回点，而不是调用点或循环内部。
`gdb.FinishBreakpoint` 专用于「当前栈帧返回时触发」，`stop()` 里可直接读 `self.return_value`；`read_memory` 返回 buffer，转 `bytes` 后写盘。

```python
class DumpOnReturn(gdb.FinishBreakpoint):
    def __init__(self, addr, size, path):
        super().__init__()
        self.addr, self.size, self.path = addr, size, path
    def stop(self):
        buf = gdb.selected_inferior().read_memory(self.addr, self.size).tobytes()
        open(self.path, "wb").write(buf)
        return False
```

等价的一行命令是 `dump binary memory out.bin 0xADDR 0xADDR+LEN`（左闭右开，长度不能写成末地址）。判据：dump 出来熵接近 0 且有可打印串 → 时机对了；熵接近 8 → 仍是密文，继续往后找返回点。

### 3. 参数化断点：在 strcmp/memcmp 处批量取参
x86-64 SysV 下 `strcmp(a,b)` 的两个指针在 `$rdi`/`$rsi`，Windows x64 在 `$rcx`/`$rdx`，ARM64 在 `x0`/`x1`；断点必须下在函数入口，入口处参数才有效，返回处已被覆盖。
取字符串不要靠 `x/s` 的文本解析，直接 `read_memory` 读固定上限再按 `\x00` 截断，非法字节不会打断脚本。

    seen = set()
    class StrcmpLog(gdb.Breakpoint):
        def stop(self):
            inf = gdb.selected_inferior()
            a = int(gdb.parse_and_eval("$rdi"))
            b = int(gdb.parse_and_eval("$rsi"))
            sa = bytes(inf.read_memory(a, 64)).split(b"\x00")[0]
            sb = bytes(inf.read_memory(b, 64)).split(b"\x00")[0]
            if (sa, sb) not in seen:
                seen.add((sa, sb)); print(sa, sb)
            return False

判据：命中次数远大于去重后条数，说明程序在循环里反复比较同一对串，去重后剩下的才是候选明文。若 `$rdi` 落在不可读页，先 `info proc mappings` 确认区间，不要用 `except` 一把吞掉。

### 4. 反调试绕过：把检查点改成恒真或恒假
自陷式 `ptrace(PTRACE_TRACEME)` 的返回值就是判据：已被调试时返回 -1 并置 `EPERM`，所以断在 `ptrace` 返回处把 `$rax` 改成 0 即可骗过。
`/proc/self/status` 的 `TracerPid:` 检查则发生在读取之后，要在 `read` 返回时改写缓冲区；`getppid()`、`prctl(PR_SET_DUMPABLE)` 与 `rdtsc` 时序是另外三类。

```python
class PatchPtrace(gdb.Breakpoint):
    def __init__(self):
        super().__init__("ptrace")
    def stop(self):
        gdb.execute("finish", to_string=True)  # 跑到 ptrace 返回
        gdb.execute("set $rax = 0")            # 伪造成功
        return False

PatchPtrace()
```

判据：改完 `$rax` 后程序继续走主逻辑而不是 `exit`，说明绕过了第一层。`catch syscall ptrace` 只对「程序主动发起」的调用生效，gdb 自己也用 ptrace，所以要先明确 `set follow-fork-mode` 跟的是谁。

### 5. 求解循环：把 gdb 当成逐字节 oracle
「输入序列逐步验证」的题，判定通常是「前 k 个字节正确才进入第 k+1 轮比较」，于是在第 k 轮比较处读「已匹配长度」，对 256 个候选各跑一次，取使 k 增大的那个字节。
单进程内复用会话比每次重启快一个数量级：`set args` 换输入、`run` 触发断点、`kill` 收尾；stdin 型程序把输入写成文件用 `run < in.txt`。

```python
LAST = {"matched": 0}

def probe(prefix):
    gdb.execute(f"set args {prefix}", to_string=True)
    gdb.execute("run", to_string=True)
    gdb.execute("kill", to_string=True)
    return LAST["matched"]
```

判据：正确前缀长度随字节严格单调增长 → oracle 可用；出现平台期说明该字节被归一化（大小写、编码或先哈希），要么换等价类，要么先恢复变换函数再爆破。

### 6. 与其他工具配合：pwntools、gdbserver 与 core
`pwnlib.gdb.debug(argv, gdbscript=...)` 负责起进程并注入脚本，适合「本地复现 + 远程 payload 同一套」；`gdbserver :1234 ./bin` 加 `target remote` 适合容器拿不到 ptrace 权限、或题目只给远程 shell 的场景。
崩溃点取证用 `gcore` 抓全量内存，之后 `gdb ./bin core` 离线看寄存器与栈，不需要重跑，也不需要目标还在运行。

    gdb -q -batch -ex "set pagination off" -ex "run" -ex "bt" ./bin
    gdb -q -x solve.py --args ./bin 1234
    gdbserver :1234 ./bin
    gdb -q -ex "target remote :1234" ./bin
    gcore -o crash $(pgrep -n bin)
    gdb -q ./bin crash.<pid>

判据：`gdbserver` 连上后 `info registers` 能读到目标架构寄存器即链路通；core 分析时 `bt` 的帧地址要与崩溃日志里的 `RIP` 对得上，对不上通常是 ASLR 或二进制不是同一份。

## 攻击链与解题流程

### Step 1：把「手点」翻译成批处理会话
**目的**：先确认整条链路能非交互跑通，再往里加逻辑，否则脚本出错时无法区分「脚本 bug」和「目标行为」。
**命令**：`gdb -q -batch -ex "set pagination off" -ex "set confirm off" -ex "info functions strcmp" -ex "run" ./bin`，必要时补 `set disable-randomization on`。
**失败分支**：`-batch` 下目标等 stdin 会挂死，加 `-ex "run < in.txt"` 或用 `timeout 30` 包住；命令报 `No symbol table` 说明被 strip，转 Step 2 的地址路线。

### Step 2：定位判定点与命中次数
**目的**：找到「输入被否定」的那一条比较，量出它会命中多少次，决定用 `ignore`、条件断点还是 Python 过滤。
**命令**：`b strcmp` 后 `ignore 1 1000`、`info breakpoints` 看已命中计数；函数被内联时用 `b *0x4011a0` 断在 `cmp`/`test` 之后读 `ZF`。
**失败分支**：`strcmp` 命中几十万次且都无关，用 `rbreak` 收敛到调用者，或在 `read`/`scanf` 返回处下断，先锁定输入缓冲区地址。

### Step 3：脚本化记录与 dump
**目的**：把每次命中的参数、返回值与内存窗口落盘，让后续分析在文件上做，而不是盯着滚动的终端。
**命令**：`gdb.Breakpoint` 子类 + `read_memory` + `open(..., "wb")` 写盘；整块内存用 `dump binary memory`，解密结果用 `FinishBreakpoint` 收割。
**失败分支**：dump 出来全是密文，说明时机太早，改到解密函数返回点；`read_memory` 抛 `gdb.MemoryError`，先 `info proc mappings` 确认页可读再读。

### Step 4：处理反调试后再取数
**目的**：反调试通常只在启动阶段生效，绕过一次即可让后续断点稳定命中，避免「断点全不触发」的误判。
**命令**：`catch syscall ptrace` 后在返回处 `set $rax = 0`；`TracerPid` 检查在 `read` 返回后改写缓冲区为 `TracerPid:\t0`。
**失败分支**：改完仍退出，检查 `getppid`、`prctl`、`rdtsc` 时序与 `SIGTRAP` 处理器，逐个定位而不是一次改全部，否则无法判断哪层生效。

### Step 5：求解循环与独立验证
**目的**：用 oracle 逐字节恢复输入，并在「脱离 gdb」的条件下重跑确认，防止把调试器副作用当成答案。
**命令**：外层 Python 循环候选字节，内层 `set args`/`run`/`kill` 读断点记录的匹配长度；命中且长度增长即接受该字节并进入下一位。
**失败分支**：所有候选都不增长，说明比较的是变换后的值，或不匹配时注入了随机延迟；改断在变换函数出口取明文，或先用符号执行确认比较语义。

## 常见变体与绕过

- **静态编译且无符号**：函数名不存在，改用地址或 `rbreak` 按 `.text` 范围扫 `call` 目标，再对候选地址批量下断。
- **PIE 与 ASLR**：脚本里写死的绝对地址会失效，改用 `break *main+0x41` 或 `gdb.parse_and_eval("&main")` 取基址，别在三次运行间复用地址。
- **比较被内联成指令**：`strcmp` 被展开为 `repz cmpsb`、`pcmpeqb` 或内联循环，此时断跳转指令看 `ZF`，或断 `cmp` 后读寄存器，比断函数名可靠。
- **逐字节 oracle 被归一化**：大小写折叠、URL 编码或在比较前做哈希，会让单字节试探出现平台期；先恢复变换再爆破，别硬试 256 个。
- **反调试三重奏**：`ptrace(PTRACE_TRACEME)`、`/proc/self/status` 的 `TracerPid`、`getppid` 与 `prctl`，三处都要断点改写，只处理一处会误判为「绕过失败」。
- **多进程或多线程校验**：`fork` 后校验在子进程，需 `set follow-fork-mode child`；线程用 `info threads` 配合条件断点收敛，否则断点命中在错误线程上。
- **容器内无 ptrace 权限**：本地 gdb 直接报 `Operation not permitted`，改用 `gdbserver` 远程或 `gcore` 离线，不要在宿主机反复重跑。
- **输入来源不同**：stdin、argv、文件、socket 四种入口的注入方式不同，`set args` 只管 argv，stdin 要 `run < in.txt`，socket 要给脚本先起监听。

## 工具与脚本模板

**启动与批处理**

    gdb -q -batch -ex "set pagination off" -ex "set confirm off" ./bin
    gdb -q -x solve.py --args ./bin ABCD
    gdb -q -ex "set disable-randomization on" -ex "run" ./bin

说明：较新的 GDB 会按 `.py` 后缀把 `-x` 文件当 Python 执行，旧版本按命令文件解析会报 `Undefined command`；兜底写法是 `-ex "python exec(open('solve.py').read())"`。`-batch` 一定要加，否则脚本结束后停在交互提示上，CI 里表现为挂死。

**断点模板（子类版）**

    class On(gdb.Breakpoint):
        def __init__(self, spec, quiet=True):
            super().__init__(spec, internal=quiet)
        def stop(self):
            gdb.write(f"{gdb.selected_thread().num} {gdb.parse_and_eval('$pc')}\n")
            return False

说明：`internal=True` 让断点在 `info breakpoints` 里不可见，减少列表噪音；多线程时先记线程号，再决定是否过滤。

**反调试与系统调用**

    catch syscall ptrace
    catch syscall kill
    info breakpoints
    commands 1
    silent
    set $rax = 0
    continue
    end

说明：`catch syscall` 依赖内核支持，名字不识别时用系统调用号；`commands` 块里的 `silent` 必须在第一行，否则每次命中都会打印一整段。

**dump 与快照**

    dump binary memory out.bin 0x404000 0x404000+0x2000
    dump memory heap.bin 0x555555759000 0x55555575b000
    gcore -o crash $(pgrep -n bin)
    gdb -q ./bin crash.1234

说明：`dump binary memory` 的第三个参数是末地址（左闭右开），写成 `+LEN` 更稳；`gcore` 产出的 core 可直接被同一二进制加载，注意 `ulimit -c` 与 core pattern。

**远程与 pwntools**

    gdbserver :1234 ./bin
    gdb -q -ex "target remote :1234" ./bin
    from pwn import gdb, process
    io = gdb.debug(["./bin"], gdbscript="b *main+0x40\nc")

说明：`gdbserver` 只给调试口，不给文件系统，题目需要读写文件时先在本地还原同名路径；`gdb.debug` 需要本机有 `gdb` 且 `context.terminal` 可用，headless 环境改用 `gdbscript` + `process` 手动附加。

**gef 与 pwndbg 的 Python 接口**

    gef.evaluate("$rdi")            # 求值，返回 gdb.Value
    gef.memory.read(addr, n)        # 读内存，返回 bytes
    pwndbg.aglib.regs.rdi           # 新版 pwndbg
    pwndbg.gdblib.regs.rdi          # 旧版 pwndbg

说明：两套插件的模块路径都随版本变过，脚本里先 `dir()` 或 `python print(globals().keys())` 确认，再写死调用；不要在脚本里依赖插件，插件缺失时应回退到原始 `gdb` API。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 断点设置了但一次都不命中 | PIE 与 ASLR 让绝对地址失效，或断在 `strcmp` 的 PLT 桩而非实现 | 改用 `break *main+0x41` 或 `break *$pc+0x8`，先 `info proc mappings` 核对基址 |
| `stop()` 里打印了但程序没有继续 | 忘记 `return False`，或返回了真值 | 显式 `return False`，调试时先 `print` 一次命中再确认行为 |
| dump 出来是密文或全 0 | dump 时机在解密前，或长度参数写得比真实缓冲区小 | 换到解密函数返回点，用 `FinishBreakpoint` 收割，长度按 `malloc` 参数取 |
| 脚本抛出 `gdb.error` 后整个循环中断 | `execute` 失败会抛异常，`to_string` 只影响输出不影响错误 | 每个 `execute` 包 `try/except gdb.error`，记录失败地址后继续 |
| 改 `$rax` 后程序仍退出 | 还有第二处检查（`getppid`/`TracerPid`/时序） | 用 `catch syscall` 全量看一次，列出所有检查点再逐个改写 |
| 逐字节爆破极慢 | 每次候选都重启 gdb 进程，启动开销占大头 | 单会话内 `run`/`kill` 复用，或 `gdb -batch` 并行分片 |

## 进阶方向

- 用 `gdb.events.stop` 注册全局回调，做「事件驱动」的取数，而不是给每个地址写一个子类。
- 用 `FinishBreakpoint` 串起调用链，自动记录「函数入口参数 → 返回值」，生成调用图供静态分析对照。
- 把 gdb 抓到的内存快照交给 Unicorn/Qiling 离线跑，脚本只在「必须真机」的那一步用 gdb。
- 用 `rr` 录制一次执行，之后反向单步，替代「改一个字节重跑一遍」的爆破模式。
- 用 `dprintf` 做轻量动态跟踪（`dprintf *0x4011a0, "a=%s\n", $rdi`），比整段 Python 更适合快速验证假设。
- 输出统一为 JSON（命中地址、参数、内存哈希），交给上层求解器消费，脚本只负责采集不负责判断。

## 参考来源

- GDB 官方手册：Python API 章节 — https://sourceware.org/gdb/current/onlinedocs/gdb.html（访问于 2026-12-10）
- GDB 官方手册：Breakpoints In Python — https://sourceware.org/gdb/current/onlinedocs/gdb/Breakpoints-In-Python.html（访问于 2026-12-10）
- GDB 官方手册：Set Catchpoints（`catch syscall` 的语法与系统调用名解析，同上手册）
- GEF 项目仓库与文档 — https://github.com/hugsy/gef（访问于 2026-12-10）
- pwndbg 项目仓库与文档 — https://github.com/pwndbg/pwndbg（访问于 2026-12-10）
- pwntools 文档：`pwnlib.gdb` — https://docs.pwntools.com/en/stable/gdb.html（访问于 2026-12-10）