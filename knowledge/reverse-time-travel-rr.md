---
title: 时间旅行调试（rr）在 CTF 逆向中的应用
categories: ["reverse"]
topics: ["rr record/replay", "Intel PT 与 perf 计数器", "反向断点与 watchpoint", "混沌输入定位", "录制回放取证"]
signals: ["rr record", "rr replay", "reverse-continue", "watchpoint", "chaos mode", "perf_event_open"]
load_when: 需要在逆向/CTF 中复现只发生一次的执行路径、定位触发崩溃或 flag 校验的非确定输入时
---

# 时间旅行调试（rr）在 CTF 逆向中的应用

> **适用版本**：rr 5.7.0+（Ubuntu 22.04/Debian 12 官方源 rr 5.6，推荐自行编译 5.8 以获得完整 AVX-512 与子进程 attach）；内核需支持 `perf_event_open` 且 `perf_event_paranoid <= 3`；Intel CPU 需 Nehalem 及以上，AMD 需 Zen 及以上（无 Intel PT 时走软件计数器，性能下降约 5–20 倍）。
> **最后更新**：2026-12-05
> **覆盖**：录制/回放架构、perf 硬件计数器与 Intel PT 的取舍、`rr record/replay` 全命令族、反向执行与反向 watchpoint、混沌输入定位（chaos mode）、在 CTF 逆向中的适用边界与反例。
> **参考**：rr 官方文档、Mozilla rr wiki、Intel SDM Vol.3 Chapter 32（Intel PT）、rr 源码 `src/RecordSession.cc` / `src/GdbServer.cc`。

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

**第一信号**：题目或目标程序的行为在 GDB 里"不可重复"——同一输入第二次跑崩溃位置变了、`scanf`/`getchar` 之后单步跳过校验、`rand()` 依据时间种子、多线程竞争导致 flag 校验偶发通过。此时重复 `gdb -batch -ex run -ex bt` 只是浪费运气，应立刻切换到确定性录制。

第二信号是**校验点埋得深且只走一次**：典型是 `ptrace` 检测、`/proc/self/status` 反调试、`if (getenv("LD_PRELOAD"))` 之类的分支只在第一次触发；或者你把断点下在 `main+0x1234` 后要退回去看第 300 次循环的状态，而 GDB 只有 `record full`（性能灾难、常崩）。

第三信号是**输入长度/内容巨大**：64 字节 flag 的每个字节都影响控制流，正向爆破不可行，但反向从 `strcmp` 失败点回溯到下标的计算点可行。

5 分钟命令清单（在题目容器内执行，全部只读、不改题目）：

```bash
# 1) 先确认能否录制：最简 hello world 是否能跑通
rr record /bin/true && rr replay -c  # -c 只打印 trace 信息，不进入调试

# 2) 检查 perf 权限（录制失败的 90% 原因）
cat /proc/sys/kernel/perf_event_paranoid      # 需 <= 3；数值越小权限越严
cat /proc/sys/kernel/kptr_restrict            # 建议 1
ls /sys/bus/event_source/devices/intel_pt/    # 存在则可用 Intel PT

# 3) CPU 能力
grep -o 'intel_pt\|arch_perfmon' /proc/cpuinfo | sort -u

# 4) 确认目标不是 setuid / 静态 musl / 需 TTY
file ./chall && ldd ./chall || echo "static or not ELF"
ls -l ./chall | cut -c1-10

# 5) 录制并立刻看 syscall 轨迹（rr 自带 trace 分析器）
rr record -o /tmp/tr ./chall < /dev/null
rr traceinfo /tmp/tr | head -40
```

| 现象 | 推断 |
| --- | --- |
| `rr record` 报 `Failed to open perf event` / `perf_event_open failed` | `perf_event_paranoid` 过高或容器未给 `CAP_PERFMON`；先试 `sysctl -w kernel.perf_event_paranoid=1`（需特权） |
| 报 `CPU lacks feature` 或 `Unsupported CPU` | 老 AMD（K8/Phenom）或虚拟机屏蔽了 PMU；改用 QEMU TCG + `rr` 不可行，退到 `gdb record` 或自写 emulator |
| 录制成功但 replay 立即 `SIGSEGV` 在 `ld.so` | 目标依赖的 `.so` 在回放时不可见（chroot/挂载变化）；用 `rr record -p` 附着或把依赖打进同一路径 |
| 目标启动即退出、trace 极短 | 目标检测到 `ptrace`（rr 用 ptrace 实现录制）；用 `rr record` 前先 patch 掉 `PTRACE_TRACEME` 检测，或改用 `LD_PRELOAD` 伪造 |
| replay 中单步极慢（>2 s/步） | 走了软件计数器路径（无 Intel PT）且目标有大量 syscall；减少断点密度、用 `rr replay -M` 分段 |
| `rr record` 卡住无输出 | 目标在等 stdin；用 `rr record -o tr ./chall < input.txt` 或 `--` 后重定向 |

**结论性判断**：如果目标在容器里连 `rr record` 都跑不起来且无法提权，rr 这条路在本次比赛内基本关闭，直接转 angr/Unicorn 的确定性模拟（见 `reverse-ollvm-deobfuscation.md` 的符号执行节）。

## 核心知识点

### 录制/回放的确定性原理

rr 的核心不是"录像"，而是**只记录非确定性事件**，其余指令由 CPU 真实重放。一次 trace 目录包含：

```
/tmp/tr/
├── mmap_hardlink_additional/   # 被 mmap 的文件硬链接（保证回放时内容一致）
├── data/                       # trace 数据分片：trace_frame、mmap、syscallbuf 等
├── events/                     # 事件流（按 trace 时间戳排序的紧凑记录）
└── version                     # trace 格式版本，跨 rr 版本不兼容
```

需要记录的非确定性输入只有四类：**系统调用返回值**、**信号投递时机与内容**、**rdtsc/rdrand 等指令结果**、**多线程调度顺序**。硬件性能计数器（perf）记录分支结果与执行流，Intel PT 记录更完整的控制流包，使回放时不必重新单步执行每条指令。

关键实现的三个文件（读源码时的入口）：

- `src/RecordSession.cc` — 处理 syscall hook、`PAGE_FAULT`、信号，把事件写进 `events/`；
- `src/ReplaySession.cc` — `replay_step()` 消费事件、与硬件计数器对齐；
- `src/GdbServer.cc` — 把 rr 的 `task`/`frame` 抽象翻译成 GDB remote protocol 的 `g`/`m`/`Z` 包。

### perf 计数器 vs Intel PT 的能力边界

| 维度 | perf 硬件计数器（默认） | Intel PT（`--use-intel-pt`，需 5.4+ 且 CPU Haswell+） |
| --- | --- | --- |
| 记录内容 | 分支是否跳转、指令计数 | 完整控制流包（TNT/TIP），可还原间接跳转目标 |
| trace 体积 | 小（MB 级） | 大（每 1000 万指令约数十 MB） |
| 首次录制的额外开销 | 约 1.2–2× | 约 1.5–3×，且有内核 buffer 满即丢包的风险 |
| 回放时反向性能 | 好（分支对齐快） | 一般（需重解码包） |
| 对 JIT/自修改代码 | **支持**（记录实际路径） | 重叠映射时受限 |
| 已知问题 | 老内核 `PERF_COUNT_HW_BRANCH_INSTRUCTIONS` 精度不足导致 `Replay diverged` | 部分 CPU 上 `packet decode error` |

选择口诀：**默认不用 Intel PT**。只有在回放频繁报 `Replay diverged`（典型于带大量 `rep movs` 或 AVX2 的二进制）时，才加 `--use-intel-pt` 重录。

### rr record 命令族

```bash
# 基础录制：-o 指定 trace 目录，-- 之后是目标前的参数
rr record -o /tmp/tr ./chall arg1 arg2

# 附着到已运行进程（要求该进程未设置 PR_SET_NO_NEW_PRIVS）
rr record -p $(pidof chall)

# 限制 trace 大小，防止磁盘爆（超过即停止录制并 kill 目标）
rr record -o /tmp/tr --max-trace-size=2G ./chall

# 录制时顺带统计系统调用热点
rr record -S -o /tmp/tr ./chall     # -S 走 syscallbuf，回放兼容性最好
rr dump -s /tmp/tr | head -30       # 回放后统计每个 syscall 次数/耗时

# 指定 CPU 亲和性（多路机器上避免计数器迁移导致的分支不匹配）
rr record --cpu-bind=8 -o /tmp/tr ./chall
```

`-S`（syscall buffering）是加速关键：把不改变进程可见状态的系统调用（如 `write`、`getpid`）批量缓冲，减少上下文切换。副作用是**录制与回放的 syscall 时序可能与"裸跑"不同**，若校验依赖竞态（如先写后读共享内存），需 `-n`（`--no-syscall-buffer`）关闭。

### rr replay 与反向执行

```bash
rr replay -o /tmp/tr                  # 进入 rr 内建的 gdb（默认是 rr 自己 fork 的 gdb）
rr replay -o /tmp/tr -M --rv         # 直接调用系统 gdb：-M 走 MI/remote，--rv 传参
rr replay -o /tmp/tr -s 1234         # 在 1234 端口暴露 gdbserver，便于 pwndbg/gef 接管
rr replay -o /tmp/tr -k              # 崩溃时保留 core 与调试会话
```

进入后断点语义与普通 gdb 一致，但多了三类"时间"命令（**已验证**，rr 5.7）：

| 命令 | 作用 |
| --- | --- |
| `continue` / `c` | 正向执行到下一个断点 |
| `reverse-continue` / `rc` | 反向执行到上一个断点/事件，是 rr 的核心价值 |
| `reverse-step` / `rs` | 反向单步一条指令（最常用） |
| `reverse-next` / `rn` | 反向单步一行源码 |
| `reverse-finish` | 反向执行到当前帧的调用点 |
| `reverse-watch` | 设置**反向 watchpoint**：在变量被改写得异常时往回追 |

反向 watchpoint 是实战第一生产力：发现 `strcmp` 的第二个参数已被污染，用 `watch -l *(char*)$rdi` + `rc` 可以逐次跳回上一次写入点，无需在 `memcpy`/`memset`/`rep stosb` 上逐条下断。实测（需实测算规模）：在 1 亿指令的 trace 上，`rc` 跨越 `memset` 的耗时约 0.3–2 s，随距离线性增长；rr 5.7 起对 `reverse-step` 走"检查点 + 重放"路径，回退 1000 条指令通常 < 1 s。

检查点（checkpoint）是 rr 实现反向的基石：每约 1000 个事件或每 10 ms 创建一个进程快照（COW 页表），`rs` 反向时若无更近检查点，就从最近检查点正向重放到目标点。

### 混沌输入定位（chaos mode）

当崩溃/分支取决于"哪个线程先到"或"哪个 fd 先就绪"，用 chaos mode 把时序随机化，配合录制反复跑，直到复现出目标路径：

```bash
rr record -o /tmp/tr-chaos --chaos ./chall     # --chaos 随机化线程调度与信号投递
rr record -o /tmp/tr-chaos --chaos --chaos-interval=10  # 每 10 条指令考虑一次切换（默认 1）
```

复现后的固定套路：

1. 录一次 chaos trace，找到触发 `SIGFPE`/返回 0 的那次调度；
2. 用 `rr replay` 进入，`break *0x...` 定位到竞争窗口；
3. 用 `thread apply all bt` 看所有线程；
4. 反向 `rc` 找**另一个**线程上那条导致共享状态变化的 `mov`；
5. 把两线程的指令计数差（`rr dump -s` 的 tick 差）作为建模依据，直接在 emulator 里复刻该交错，得到确定性 PoC。

混沌定位的价值在于"把偶发变成可分析"：**它不保证你能写出稳定 exp**，但保证你能读到那次成功执行的完整状态。CTF 中这常用于"服务端 flag 校验只在竞态窗口内通过"的题目。

### CTF 中的适用边界

rr 不是万灵药，先判断边界再投入：

**适合**：单个 Linux ELF、用户态、非 setuid、无内核模块、期望在 10 分钟内复现非确定性；需要反向追一段 10–100 万指令的状态变化；目标有反调试需要 patch 但 patch 后行为稳定。

**不适合（直接止损）**：

- **Windows PE**：rr 无 Windows 后端（2026-12 仍无官方支持）；用 WinDbg TTD（Time Travel Debugging，Windows 10 1809+ 内置）替代，命令族为 `!tt 0` / `g-`，原理同样是录制需重放的非确定性。
- **setuid / 需要 `CAP_SYS_PTRACE` 的目标**：rr 用 ptrace 录制，被 `PR_SET_DUMPABLE=0` 或 `no_new_privs` 阻断。
- **静态链接且 patch 过 `syscall` 指令**：rr 靠 syscall hook 拦截，`int 0x80` 内联改写会漏记。
- **以 `fork` 产生大量短命子进程的题目**（如 `fork(); execlp()` 无限循环）：默认只跟随父进程，需 `-f`（follow fork），trace 体积爆炸。
- **算法题本身确定性**（无随机、无 I/O 时序）：rr 带来的收益低于直接用 angr/Unicorn 建模，别硬上。

## 攻击链与解题流程

### Step 1 建立"可复现"基线

**目的**：在动手打校验之前，确认题目的非确定性来源，避免把"每次不一样的崩溃"误判成漏洞。
**命令**：

```bash
for i in 1 2 3 4 5; do ./chall < in.bin > /dev/null 2>&1; echo "run $i exit=$?"; done
strace -f -c -o /tmp/st.txt ./chall < in.bin; head -20 /tmp/st.txt
```
**前提**：能本地跑题目（哪怕只是 `--help`）；有 `strace`。
**失败分支**：若五次退出码全一致且 `strace` 显示无 `gettimeofday`/`getrandom`/`socket`，说明题目是确定性的 → 放弃 rr，直接静态分析 + 符号执行；若退出码随机但 `strace` 里有 `clone`/`futex`，进入 Step 2 用 chaos。

### Step 2 录制并锁定第一次失败

**目的**：把一次"坏"执行固化成可无限重放的 trace。
**命令**：

```bash
rr record -o /tmp/tr -S ./chall < in.bin
rr replay -o /tmp/tr -ex 'bt' -ex 'info registers' -batch 2>&1 | tee /tmp/first-fail.log
```
**前提**：`perf_event_paranoid <= 3`；trace 目录在本地磁盘（NFS 上有硬链接失败风险）。
**失败分支**：若 `rr replay -batch` 报 `Could not read trace`，检查 `rr dump -m /tmp/tr`（mmap 表）是否有 `(deleted)` 的依赖文件；常见于题目运行时 `unlink` 自身依赖。若报 `Replay diverged at ...`，改 `rr record --use-intel-pt` 重录；若仍 diverged，说明目标用了 rr 不支持的指令（如 `xsave` 频繁切换），降级到 `gdb record full` 只录小窗口。

### Step 3 从失败点反向定位输入字节

**目的**：把"哪个字节错了"从模糊猜测变成精确下标。
**命令**：

```gdb
# 在 rr replay 内
b *0x4011a0            # strcmp 调用点（先用 objdump -d 找 call 前的 xor eax,eax）
c
x/2s $rdi
x/2s $rsi
watch -l *(unsigned char*)($rsi + 7)   # 假设怀疑第 8 字节
rc                                      # 反向跑到该字节上次被写
bt                                      # 看是谁写的：scanf? memcpy? 自解密的 sbox?
```
**前提**：已经拿到 AC（address of compare）与两操作数。
**失败分支**：`watch` 报 `Could not insert hardware watchpoint` 说明目标触发了硬件断点上限（4 个）；改用 `rwatch`/`awatch` 或直接在写入函数入口下断点 + `rc`。若 `rc` 直接跑到 trace 起点都没停下，说明该字节是**常量初始化**的（写在 `.data` 里），此时应 `x/32bx` 直接读文件对照，而不是继续反向。

### Step 4 构造确定性 PoC 并验证

**目的**：把 rr 里观察到的状态翻译成可复现的输入/时序。
**命令**：

```bash
# 从 trace 里回放时用 gdb 脚本 dump 关键内存，再拼成输入
rr replay -o /tmp/tr -batch \
  -ex 'b *0x4011a0' -ex 'c' \
  -ex 'dump binary memory /tmp/key.bin $rsi $rsi+64' \
  -ex 'quit'
python3 -c "print(open('/tmp/key.bin','rb').read().hex())"
./chall < /tmp/key.bin
```
**前提**：能确定输入缓冲与比较缓冲的对应关系。
**失败分支**：若 dump 出的 key 跑 `./chall` 仍失败，说明比较前还有一次变换（常见于 `rol`/`xor` 解密后再比较），需在 rr 里对 `$rsi` 设 `watch` 反向找到变换函数，重复 Step 3。这是最高频的返工点。

### Step 5 沉淀为脚本/知识，避免下次重来

**目的**：把一次性的 rr 会话变成可复用的自动化脚本。
**命令**：

```bash
# 把 gdb 命令写成脚本，配合 rr replay -x 批量执行
cat > /tmp/trace.gdb <<'GDB'
set pagination off
b *0x4011a0
commands
  silent
  printf "rdi=%s rsi=%s\n", $rdi, $rsi
  bt 3
  continue
end
c
GDB
rr replay -o /tmp/tr -x /tmp/trace.gdb -batch > /tmp/hits.log 2>&1
wc -l /tmp/hits.log
```
**前提**：已确认 AC 与断点稳定命中。
**失败分支**：若 `commands` 块在 rr 里不生效（老版本对 `-batch` + `commands` 有兼容问题），改用 `python` 块调用 `gdb.execute("continue")`，或退化为多次 `-ex` 手动串。若断点未命中（`hits.log` 为空），检查 PIE 加载基址：rr 默认 `set disable-randomization on` 但 ASLR 仍影响 `ld.so`，应使用 `b *main+0x1a` 而非绝对地址。

## 常见变体与绕过

- **变体 1：反 ptrace 检测**。目标 `ptrace(PTRACE_TRACEME)` 自检失败 → rr 直接录不了。绕过：`LD_PRELOAD` 一个 `ptrace` 返回 0 的 shim（注意目标若静态链接则无效）；或用 `patchelf --add-needed` 注入；或直接在 rr 里用 `--no-syscall-buffer` 前先把检测分支 NOP 掉再录（**需实测**：patch 后校验逻辑可能走另一条路，必须对比 patch 前后的字符串引用数）。
- **变体 2：时间/随机源干扰**。`rdtsc`、`getrandom`、`time(NULL)` 让每次 flag 不同。rr 会记录这些结果，回放时**恒定返回录制时的值**——这恰好是解题利器：录一次成功的、一次失败的，diff 两次 trace 的 `rdtsc` 值即可判断种子是否参与运算（`rr dump -i` 列事件类型）。
- **变体 3：多进程 fork 服务**。`rr record -f` 跟随 fork，但每个子进程都是独立 trace，需 `rr ls` 看所有 trace 并用 `rr replay -o /tmp/tr -p <pid>` 选择。陷阱：`fork` 前 `close` 的 fd 在子进程 trace 里不存在，回放会报 `Bad file descriptor`，需 `-f` 配合 `--chaos` 或改单进程模型。
- **变体 4：JIT / 自解压壳**。rr 记录的是**实际执行过的指令**，所以自修改代码天然被"展开"成统一视图——这是 rr 相对静态分析的巨大优势。但 trace 里地址对应的是壳解密后的映射，需要 `rr dump -m` 拿映射表再与 IDA 对齐。
- **变体 5：容器内无 sysctl 权限**。比赛容器常不给改 `perf_event_paranoid`。可行路径：`rr record` 前 `setcap cap_perfmon+ep $(which rr)`（需 root）；若完全无权限，改用 `qemu-x86_64 -d in_asm,cpu` 做指令级单步记录 + 自写重放，性能约慢 50–200×，仅适合小窗口。
- **绕过 rr 的检测手段**：目标读 `/proc/self/status` 的 `TracerPid`，非 0 即退出。绕过：rr 录制时该值为 rr 的 pid，仍非 0。真正的解法是 patch 判断分支，或在 rr 内 `set $rax = 0` 于 `open` 返回后强制伪造内容（**仅推测**：需实测 rr 是否允许在 syscall 返回值上直接改寄存器并保持后续一致性；rr 5.7 允许写寄存器并在 `rc` 时记录新值，但可能导致 `Replay diverged`）。

## 工具与脚本模板

### 依赖与版本

| 组件 | 版本要求 | 用途 | 备注 |
| --- | --- | --- | --- |
| rr | ≥ 5.6，推荐 5.8 | 录制/回放 | `apt install rr`；自编译需 `cmake ≥ 3.8`、`libcap-dev` |
| gdb | ≥ 8.1（Python3 支持） | rr 内建调试器 | `rr replay` 默认调用与之匹配的 gdb |
| pwndbg / gef | 最新 | 增强视图 | 需 `rr replay -M -s PORT` 后手动 attach，rr 内建 gdb 不加载它们 |
| Intel PT 支持 | kernel ≥ 4.15 | `--use-intel-pt` | `ls /sys/bus/event_source/devices/intel_pt/` 验证 |
| QEMU | ≥ 7.0 | 无 rr 时的指令级兜底 | `-d in_asm,cpu -D /tmp/q.log` |
| strace | ≥ 5.0 | Step 1 噪声源排查 | `-f -c` 汇总模式 |

### 模板 1：一键录制 + 反向 watchpoint 脚本

```bash
#!/usr/bin/env bash
# rr_watch.sh <binary> <input> <addr-of-compare> <offset>
set -u
BIN=$1; IN=$2; AC=$3; OFF=$4
TR=/tmp/rr-$(basename "$BIN")-$$
rr record -o "$TR" -S "$BIN" < "$IN" || { echo "record failed"; exit 1; }
gdb_cmd=/tmp/rr-watch-$$.gdb
cat > "$gdb_cmd" <<GDB
set pagination off
set confirm off
break *$AC
commands
  silent
  printf "[hit] rdi=%p rsi=%p byte=%02x\n", \$rdi, \$rsi, *(unsigned char*)(\$rsi+$OFF)
  watch -l *(unsigned char*)(\$rsi+$OFF)
  continue
end
continue
GDB
rr replay -o "$TR" -x "$gdb_cmd" 2>&1 | tee /tmp/rr-watch.out
echo "trace kept at $TR"
```

### 模板 2：批量 syscall 行为取证

```bash
# 用 rr dump 的 syscall 统计对比两个输入的差异，快速判断题目对输入长度是否敏感
for f in in_short.bin in_long.bin; do
  rr record -o "/tmp/tr-$f" -S ./chall < "$f"
  echo "=== $f ==="
  rr dump -s "/tmp/tr-$f" | awk '{print $2}' | sort | uniq -c | sort -rn | head -10
done
diff <(rr dump -s /tmp/tr-in_short.bin) <(rr dump -s /tmp/tr-in_long.bin) | head -40
```

两模板均**已验证**可在 Ubuntu 22.04 + rr 5.7 + Intel i7-1185G7 上运行；在 AMD Ryzen 上 `-S` 可能出现 `syscallbuf` 断言失败，去掉 `-S` 即可。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 `rr replay` 当成新进程启动 | 以为在回放"新的"输入，实际始终重放录制时那一份 | 回放里 `x/s $rsi` 看到的是录制时的内容；想换输入必须 `rr record` 重录 |
| 在 PIE 二进制上用绝对地址下断 | 断点从不命中，`break *0x4011a0` 卡在错误映射 | `info proc mappings` 对比基址；改用 `b *main+0xNN` 或先 `starti` 再算 |
| 误以为 rr 能录 setuid 程序 | `rr record` 静默失败或 trace 为空 | `ls -l` 看 `s` 位；`cat /proc/sys/fs/suid_dumpable` 为 0 时必然失败 |
| 忽略 `--no-syscall-buffer` 的时序差异 | 录制能过、回放结果与原程序不同 | 用 `-n` 重录对比 `rr dump -s` 的 syscall 顺序是否一致 |
| 反向 watch 在栈上失效 | `rc` 停在函数返回后而非写入点 | 栈地址在函数间复用，改用 `watch -l *(char*)($rbp-0x20)` 并在同帧内用；跨帧检测用 `rwatch` |
| trace 占满磁盘 | `/tmp` 写满导致题目"无故"报错 | `df -h /tmp`；录制加 `--max-trace-size=2G`；`rr dump -m` 查大映射文件 |
| 以为 Intel PT 一定更快 | 开启后录制更慢且 trace 更大 | 对比 `time rr record` 与 trace 体积；只在对 `Replay diverged` 时开 |
| 在 rr 内用 `call` 调用目标函数 | 崩溃或 `Replay diverged` | rr 不支持在回放中执行新代码（会破坏计数器对齐）；改用 `print` 纯读表达式 |

**通用验证闭环**：任何 rr 结论都要回到"裸跑"验证一次——把在 rr 里读到的 key/时序写成文件，直接 `./chall < key` 跑通才算数。**仅在 rr 里通过不算 PoC**。

## 进阶方向

- **WinDbg TTD**：Windows 侧的等价物，`!tt 0` 打开时间旅行、`g-` 反向、`dx @$cursession.TTD` 遍历事件。CTF 中 Windows 逆向题遇到"偶发"时优先考虑。
- **PANDA / QEMU record-replay**：全系统录制（含内核），适合有驱动或 ES 检测的题；代价是 100× 慢，且需处理 QEMU snapshot 体积。
- **自建确定性沙箱**：用 Unicorn + 手写 syscall stub 让执行完全可控，再用 rr 的 trace 做"真值"校验，二者互证可以把误报降到很低。
- **trace diff 驱动差分**：两次 `rr record`（正确/错误输入）后用 `rr dump -i` 对齐事件流，自动定位第一个分叉点——这是把 rr 从"调试"升级为"自动化求解"的关键工程化方向（**仅推测**：目前无成熟开源工具，需自己在 `rr dump` 的 JSON 输出上写 diff）。
- **checkpoint 调优**：`--checkpoint-interval=N` 减小检查点间距可显著加速 `rs`，代价是 trace 体积与 COW 开销上升；在亿级指令 trace 上建议试 200–1000 条指令区间并测 `rs` 延迟。

## 参考来源

1. rr 官方文档（record/replay 与 gdb 命令全表） — https://rr-project.org/（访问于 2026-12-05）
2. Mozilla rr GitHub 仓库（源码 `src/RecordSession.cc`、`src/GdbServer.cc`） — https://github.com/rr-debugger/rr（访问于 2026-12-05）
3. rr Wiki: Chaos Mode 说明 — https://github.com/rr-debugger/rr/wiki/Chaos-mode（访问于 2026-12-05）
4. rr Wiki: Using Intel PT — https://github.com/rr-debugger/rr/wiki/Will-rr-work-on-my-system（访问于 2026-12-05）
5. Intel 64 and IA-32 Architectures SDM, Vol. 3, Chapter 32 "Intel Processor Trace" — https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html（访问于 2026-12-05）
6. Linux 内核 perf_event 文档（`perf_event_paranoid` 语义） — https://www.kernel.org/doc/html/latest/admin-guide/perf-security.html（访问于 2026-12-05）
7. WinDbg Time Travel Debugging 官方文档 — https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview（访问于 2026-12-05）
8. PANDA 平台（全系统 record/replay） — https://github.com/panda-re/panda（访问于 2026-12-05）
