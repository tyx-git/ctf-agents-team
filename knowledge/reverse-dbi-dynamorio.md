---
title: "CTF Reverse - 动态插桩：DynamoRIO 与指令级跟踪"
categories: ["reverse"]
topics:
  - "动态插桩"
  - "指令跟踪"
  - "DynamoRIO"
  - "Intel PT"
signals:
  - "附件含 *.pt / *.trace / trace.txt / perf.data 之类执行轨迹，二进制本身很薄"
  - "轨迹以 PSB 包开头，即字节 02 82 02 82 重复 8 次；perf.data 中存在 intel_pt 事件"
  - "strings 命中 dr_client_main / dr_register_bb_event / drrun / libdynamorio.so / pinsim"
  - "maps 出现匿名可执行 code cache 段，进程无法再被 ptrace 附加"
  - "二进制对 cpuid / rdtsc 敏感，静态反编译出大量 jmp 块与不可达 call"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 动态插桩：DynamoRIO 与指令级跟踪
> **适用版本**：DynamoRIO 7.x–9.x（`drrun`/`dr_api.h`）、Intel Pin 3.x、Linux 5.x–6.x 的 perf 与 libipt 2.x、angr 9.x、rr 5.x；以 x86-64 为主
> **最后更新**：2026-12-10
> **覆盖**：用 DynamoRIO/Pin 在运行时截获基本块与指令流、用 Intel PT 与 rr 还原执行轨迹，再把轨迹转成约束或直接取值求出输入
> **参考**：DynamoRIO 官方文档、Intel Pin 用户指南、Intel SDM 的 PT 章节、perf 与 libipt 文档、angr 文档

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

**信号一：附件是执行轨迹而不是完整二进制。** 题目给 `*.pt`、`trace.txt`、`perf.data` 或一个 rr 的 trace 目录，同时只给很薄的可执行文件，这属于典型的 Intel PT / DynamoRIO 指令级跟踪题：主战场是读懂轨迹，而不是反编译。先 `file` 与 `xxd` 前 32 字节确认格式（PSB 为 `02 82` 重复 8 次），再决定走 libipt 解码还是纯文本解析。

**信号二：程序自带 DBI 运行时。** `strings` 命中 `dr_client_main`、`dr_register_bb_event`、`libdynamorio.so`、`pin.exe`、`pinsim` 之一，或 `/proc/<pid>/maps` 里出现 `drrun` 加载的匿名可执行段。说明出题人自己写了客户端，重点转向找它的 `dr_fprintf` 日志与真正的插桩点。

**信号三：静态完全读不动、一跑就变。** 反编译结果大段 `jmp`，或代码要等 `VirtualProtect`/`mprotect` 之后才出现。这类样本静态意义有限，应尽早用 DBI 抓解密后的基本块，再做二次反编译。

**信号四：一挂插桩就退出。** 上 DBI 后程序立即结束、耗时异常、`cpuid` 后走另一条分支。先确认是时序检测、环境检测还是 code cache 地址扫描，再决定 patch 检测点还是换成纯静态加 Unicorn 复现。

## 核心知识点

### 1. DBI 的执行模型：code cache、bb 与 trace

DynamoRIO 在进程内接管控制流：入口被改成跳进运行时，运行时把即将执行的基本块（bb）复制、改写后放进 **code cache**，块尾再跳回原程序。原始文件不被修改，但 CPU 实际执行的是副本，因此崩溃栈里的 `eip` 落在匿名可执行段而不是 `chall` 的 `.text`。

- **bb 构建回调**：`dr_register_bb_event(bb_event)`，签名为 `void bb_event(void *drcontext, void *tag, instrlist_t *bb, bool for_trace, bool translating)`；`for_trace=true` 表示这次复制是为拼一条 trace。
- **clean call**：`dr_insert_clean_call` 在块里插入"调用客户端 C 函数"的桩，运行时负责保存/恢复应用寄存器与 flags，所以回调内可以放心用浮点、libc 和锁。
- **code cache 与 trace 的差别**：bb 是构建与失效的基本单位，trace 是把多个热 bb 串成的超块（`dr_register_trace_event` 可见）；失效粒度仍是 bb，trace 只影响布局与执行顺序。
- **JIT 与自修改代码**：应用自己生成或改写代码后，客户端必须 `dr_flush_region`（或 `dr_discard_fragments`）让旧副本失效，否则继续跑陈旧指令，表现为"明明解密成功却仍算错"。
- **为什么逆向题偏爱它**：插桩点是"编译后的真实指令"，不受源码级优化、内联、混淆影响；且能改指令流（插入判断、替换常量），比断点式调试更适合批量抓取。
- **与调试器的差别**：调试器一次只停一个进程一条线程，DBI 是每条执行路径都过一遍；因此轨迹题的循环次数、分支走向全靠 DBI 或 PT 才能完整拿到。

判据：`/proc/<pid>/maps` 出现随执行增长的 `rwxp` 匿名段，并加载了 `libdynamorio.so`，基本可断定目标跑在 DR 之下。

### 2. DynamoRIO 客户端骨架

最小客户端只有两件事：入口 `dr_client_main(client_id_t id, int argc, const char *argv[])` 里注册事件，事件回调里遍历 `instrlist_t`。编成共享库后用 `drrun -c libxxx.so -- ./chall` 注入；Linux 编译要带 `-DX86_64` 与 DR 的 include 路径。

```c
#include "dr_api.h"
static void bb_event(void *drctx, void *tag, instrlist_t *bb, bool for_trace, bool tr) {
    for (instr_t *in = instrlist_first(bb); in; in = instr_get_next(in))
        if (instr_get_opcode(in) == OP_cmp && instr_reads_memory(in))
            dr_fprintf(STDERR, "cmp@%p\n", instr_get_app_pc(in));
}
DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[]) {
    dr_register_bb_event(bb_event);
}
```
- 取操作数与地址：`instr_get_opcode` 返回 `OP_mov`、`OP_cmp`、`OP_movzx` 这类枚举，`instr_num_srcs`/`instr_get_src` 逐个取源操作数，`instr_reads_memory` 先一步筛掉纯寄存器指令；`instr_get_app_pc` 给出该指令在原程序中的地址，**所有日志都以它为准**，才能和 `objdump`/IDA 对齐。
- `inscount` 是最小范例：全局 `uint64` 计数器加 `dr_insert_clean_call(drcontext, bb, instr, (void *)count, false, 0)`，插在块首。
- `drmgr` 扩展把注册、优先级、线程清理包了一层：`drmgr_init()` → `drmgr_register_bb_instrumentation_event` → 退出时反注册。多客户端共存时用 `DRMGR_PRIORITY_*` 排定顺序。
- 判据：日志中的 `app_pc` 能与反汇编一一对应；若同一地址的重复次数与循环次数不符，说明 `for_trace` 复制导致重复记录，需按 `app_pc` 去重。

### 3. 寄存器与内存捕获

bb 回调里拿不到运行时寄存器值，必须靠 clean call 落地：回调中插入一个 `probe`，运行时在进入时把 `dr_mcontext_t` 填好，回调内即可读 `pc`、`sp` 与通用寄存器。

```c
static void probe(void *drctx) {
    dr_mcontext_t mc = {sizeof(mc), DR_MC_ALL, };
    byte buf[64]; size_t n;
    dr_get_mcontext(drctx, &mc);
    if (dr_safe_read((void *)mc.xsp, sizeof(buf), buf, &n))
        dr_fprintf(STDERR, "pc=%p sp=%p n=%zu\n", mc.pc, mc.xsp, n);
}
```

- 读值与读内存：`mc.pc`、`mc.xsp`、`mc.xcx` 取自 `dr_mcontext_t`（x86-64 下字段仍沿用 `xcx/xdx/xsi` 前缀命名）；读应用内存一律走 `dr_safe_read`（目标页可能未映射，直接解引用会让进程崩），读到的字节拷进 `dr_raw_mem_alloc` 分配的快照缓冲后再离线分析。
- 写侧判断用 `instr_writes_memory` 配 `instr_num_dsts`/`instr_get_dst`；读侧用 `instr_reads_memory` 配 `instr_num_srcs`/`instr_get_src`。
- 操作数解析：`opnd_is_base_disp` 后取 `opnd_get_base/index/scale/disp`；x86 可直接 `instr_compute_address(instr, &addr)` 算出有效地址，再 `dr_safe_read`。
- clean call 细节：`drmgr_register_insn_event` 做逐指令级日志比 bb 级更细，但事件里拿不到寄存器值，仍需 clean call；传指针或强制读应用上下文要用 `dr_insert_clean_call_ex` 加 `DR_CLEANCALL_READS_APP_CONTEXT`，否则读到的是运行时寄存器。
- 判据：日志出现 `movzx eax, byte ptr [rdi+rcx]` 且 `rcx` 从 0 递增、`rdi` 指向输入缓冲，就锁定了"逐字节读输入"的指令。

### 4. Intel PT：硬件级控制流

Intel PT 把分支结果编码成压缩包写进 AUX 缓冲：`TNT` 记录条件跳转的取/不取位，`TIP` 记录间接跳转目标，`PSB` 是 16 字节同步包（`02 82` 重复 8 次），`FUP/PIP` 带事件上下文，`MTC/CYC` 给时间戳。它只记录控制流不记录数据，体积远小于逐指令日志，但仍可能到 GB 级。

- 采集：`perf record -e intel_pt//u -o pt.data -- ./chall`，`u` 限定用户态；缓冲区不足会丢包并出现 `OVF`，看到 `OVF` 就缩短窗口或加大 AUX。
- 解码：`perf script -i pt.data --itrace=ce -F ip,brstack` 直接输出控制流事件；`--itrace=i0ns` 输出逐指令事件，体积暴涨，只对关键区间开。
- libipt 一侧：`pt_config` 建配置、`pt_insn_decoder` 产指令、`pt_packet_decoder` 产原始包；随包的 `ptxed` 能把 trace 直接反汇编成指令流，用来核对解码是否从头对齐。
- 取舍：PT 完整但要内核支持与地址滤波；`perf record -b` 或 `-F ip,brstack` 只给 LBR（最近若干分支），够看"最后一次比较走向哪边"，不够还原整段循环。
- 栈回溯：`TIP` 只给跳转目标，`ret` 的返回地址来自栈，要重建调用栈必须结合 `FUP/PIP` 上下文包与 `PSB` 边界。
- 判据：`perf report` 有 `intel_pt` 样本却解不出指令，多半是 `perf_event_paranoid`、AUX 太小或地址滤波把目标滤掉了。

### 5. 轨迹还原：从指令流到约束

轨迹的核心价值是顺序：把每条读输入字节的指令与其后的比较按程序顺序排好，`flag[i]` 往往就夹在 `cmp` 的立即数里。落地方式有五种，按题目复杂度递进选择。

- **纯解析**：客户端按 `app_pc` 打日志，脚本排序后抽出 `cmp reg, imm8`，立即数直接拼 flag；遇到 `xor/sub` 变换先做逆运算。
- **符号执行吃 trace**：angr 按地址序列逐步 `step`，与 trace 对不上即说明路径分叉；在 `cmp` 处 `add_constraints` 收窄，最后 `solver.eval` 出输入。
- **IR 级模拟**：Miasm 把指令 lift 成 IR 后手工模拟，适合带自修改或非标准指令的样本；只模拟到读输入的那几条，代价可控。
- **污点传播**：把输入字节标 taint，跟踪它流到哪个比较、经过哪些算术，能理清"第 i 字节影响第 j 个判断"。
- **rr 反查**：`rr record ./chall` 后 `rr replay`，在可疑 `cmp` 处下硬件 watchpoint，`reverse-continue` 直接退回"谁写了这个字节"，比翻日志快得多。
- **PT 的两个坑**：解码走丢时从最近的 `PSB` 重同步（间接跳转只能靠 `TIP` 定位），或改用 bb 边界而非每条指令做锚点；PT 不含内存值，"这个比较在比什么"必须由 DBI 打点的读值或 watchpoint 补。

```python
sm = proj.factory.simgr(proj.factory.entry_state())
for pc in trace_pcs:                       # trace_pcs 来自 DBI 或 PT 解码
    while sm.active and sm.active[0].addr != pc:
        sm.step(num_inst=1)
    sm.step(num_inst=1)
print(sm.active[0].solver.eval(sm.active[0].posix.dumps(0), cast_to=bytes))
```

### 6. 常见题型与判据

- **逐字节 trace 回放**：`trace.txt` 每行一条 `rip`，要求还原输入；先做 `app_pc` 直方图，同一块出现 256 次基本就是逐字节循环。
- **cmp 序列反推**：`cmp byte ptr [rbp-0x30+rcx], 0x41` 紧跟 `jne fail`，按序收集立即数即得 flag。
- **解密区捕获**：`VirtualProtect`/`mprotect` 后代码才可执行；用 `drstrace` 记下调用，在 `dr_flush_region` 时 dump 新 bb 的原始字节。
- **PT 隐藏分支**：静态只有一个 `jne`，PT 里却出现没走到的 `TIP` 目标，说明有运行时代码生成或未反编译的跳转表。
- **反 DBI 检测**：`cpuid` 读 hypervisor 位、`rdtsc` 测插桩开销、扫 `maps` 找 code cache 范围、比较指令条数。绕过优先 patch 检测点，或用 `-native_exec_list` 让该模块原生执行（选项名按版本核对）。
- **块级日志定位循环**：同一 `app_pc` 的命中次数等于循环次数，配 `inscount` 统计能直接看出"第 i 字节对应第 i 轮"。
- **插桩点被优化掉**：客户端只 `-c` 一个 so 却看不到期望指令，先确认是 `for_trace` 复制还是应用走了原生执行（`-native_exec_list` 命中）。

## 攻击链与解题流程

### Step 1：确认轨迹形态与工具链

**目的**：判断该走 PT 解码、DBI 插桩还是纯文本解析，避免在错误格式上耗时间。

**命令**：
    file chall trace.pt perf.data 2>/dev/null
    head -c 32 trace.pt | xxd            # 找 02 82 02 82 的 PSB 序列
    perf script -i perf.data --itrace=ce -F ip | head

**失败分支**：`perf script` 报无 `intel_pt` 事件说明采集时没加 `-e intel_pt//u`；`xxd` 看不到 PSB 说明 `.pt` 只是普通文本日志，直接按文本解析。

### Step 2：建立 app_pc 与反汇编的对应

**目的**：把轨迹里的地址映射回函数与指令，确定输入从哪进入程序。

**命令**：
    objdump -d --no-show-raw-insn ./chall > dis.txt
    readelf -h ./chall | grep Type        # 确认 PIE，决定是否减基址
    drrun -c libtrace.so -- ./chall 2> log.txt
    awk '{print $1}' log.txt | sort | uniq -c | sort -rn | head

**失败分支**：地址整体偏移，多半是 PIE，需要减去 `maps` 中 `chall` 的加载基址；地址落在 libc 说明轨迹已跑出目标逻辑，需扩插桩范围或加过滤。

### Step 3：定位"读取输入第 i 字节"的指令

**目的**：把 trace 与输入缓冲关联，找出逐字节校验的循环体。

**命令**：
    grep -E "movzx|movsx|mov .*\[" log.txt | head -50
    objdump -d ./chall | grep -c movzx    # 读输入的指令通常只有几条
    drrun -c libmemread.so -- ./chall    # 客户端内过滤 instr_reads_memory

**失败分支**：日志里没有内存读，说明输入先被 `memcpy` 到堆上，需跟踪拷贝目标地址；读到的地址在栈上则要沿 `rsp` 偏移反推调用帧。

### Step 4：把比较序列变成约束或直接取值

**目的**：从 `cmp/sub/xor` 序列还原每个字节的期望值。

**命令**：
    python3 parse_cmp.py log.txt          # 按 app_pc 排序抽立即数
    python3 drive_angr.py trace.txt ./chall
    xxd trace.bin | head -20              # 轨迹是原始二进制时先看包结构
    objdump -d ./chall | grep -B2 -A2 "cmp.*0x"   # 看比较点上下文

**失败分支**：混淆把分支改成 `setcc`/`cmov` 时没有 `jne`，要按数据流而非控制流收集；出现 `xor` 链则先解方程再拼字节序。

### Step 5：验证与回归

**目的**：确认候选 flag 真的走成功分支，而非仅通过第一层校验。

**命令**：
    printf '%s' "$FLAG" | ./chall
    rr record ./chall && rr replay       # 断在成功分支前反查

**失败分支**：程序仍失败说明还有第二次校验（长度、校验和、反调试），回到 Step 2 找未被覆盖的路径；只在 DBI 下成功则是环境差异，需补检测点。

## 常见变体与绕过

- **DBI 检测：cpuid hypervisor 位**：虚拟机加 DR 时 `cpuid.1:ecx[31]` 为 1，程序直接走失败分支；patch 成清零或用真机复现。
- **时序检测：rdtsc 差值**：插桩放大相邻 `rdtsc` 的差值；在客户端里把 `rdtsc` 结果改写成固定值，比 patch 目标程序更稳。
- **code cache 地址扫描**：程序遍历 `/proc/self/maps` 找匿名可执行段；用 `-code_cache_size` 收窄范围，或让敏感模块原生执行。
- **PT 丢包断裂**：出现 `OVF` 后轨迹中间缺失；缩小采集窗口、增大 AUX，或只对目标函数做地址滤波。
- **自修改代码未失效**：解密后没有 `dr_flush_region`，执行的是旧副本；在客户端监听 `mprotect` 后主动 flush。
- **多线程轨迹交错**：只有 `PIP` 能区分线程，按单线程假设解析会把两条流拼错，需按 TID 分流。
- **壳内 JIT 生成代码**：VMProtect 类壳把真逻辑放运行时；DBI 抓 `VirtualProtect` 之后的新 bb，比硬脱壳快。
- **轨迹与附件版本不一致**：trace 里的地址与手上的二进制对不上（构建选项不同或 PIE 基址不同），按函数内偏移而非绝对地址对齐，不要硬凑。

## 工具与脚本模板

DynamoRIO：

    # 编译客户端（Linux x64）
    gcc -shared -fPIC -DX86_64 -I"$DYNAMORIO_HOME/include" \
        -o libtrace.so trace.c -L"$DYNAMORIO_HOME/lib64" -ldrmgr
    # 注入运行
    drrun -c libtrace.so -- ./chall
    drrun -c libinscount.so -- ./chall        # 官方 sample，先验证链路
    drrun -c libtrace.so -- ./chall arg1 arg2 # 参数原样传给目标
    drstrace -- ./chall                      # 系统调用与参数追踪

Pin：

    pin -t source/tools/ManualExamples/obj-intel64/inscount0.so -- ./chall
    pin -t obj-intel64/mytrace.so -o out.log -- ./chall

Intel PT 与 libipt：

    perf record -e intel_pt//u -o pt.data -- ./chall
    perf script -i pt.data --itrace=ce -F ip,brstack | head -50
    perf script -i pt.data --itrace=i0ns -F ip,sym | head -50
    ptxed trace.raw            # 直接反汇编 trace，核对是否从头对齐
    ptxed trace.raw | grep -n "cmp" | head

rr：

    rr record ./chall
    rr replay            # 进去后用 reverse-continue 与 watch -l 反查

angr 与 Miasm：

    # angr 吃 trace 的骨架见核心知识点第 5 节
    python3 -c "from miasm.arch.x86.arch import mn_x86; print(mn_x86.fromstring('cmp al, 0x41', 64))"

脚本侧（把日志变成候选字节）：

    sort -u log.txt | wc -l                 # 去重后的地址数
    awk '/cmp@/ {print $2}' log.txt | sort  # 抽出立即数序列
    python3 -c "import sys;print(bytes(int(l,16) for l in sys.stdin))"
    nm ./chall | sort > syms.txt            # 导出符号，供地址还原

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 日志里 `app_pc` 大量重复且顺序乱 | 同一 bb 被 trace 复制多次，或在 bb 级打点 | 按 `app_pc` 去重，改用 `drmgr_register_insn_event` |
| DBI 下不崩但结果错 | 自修改/JIT 代码未让 code cache 失效 | `mprotect` 后调用 `dr_flush_region` |
| `perf script` 解不出指令 | 采样未开 `--itrace`，或 AUX 太小出现 `OVF` | 加 `--itrace=ce`，加大 aux 与 buffer |
| angr 在 trace 第 N 步卡住 | trace 含库函数或 `syscall`，符号执行进不去 | hook 该函数或跳过这段地址 |
| `dr_safe_read` 返回 false | 目标页未映射或权限不足 | 先查 `maps`，确认地址与长度后再读 |
| flag 长度对但内容差一位 | `cmp` 前有 `xor/add` 变换或字节序反了 | 逆运算后按字节序校正 |

## 进阶方向

- drmemtrace 离线 trace 与自带分析器，适合超大程序的分段统计。
- 基于 libipt 写自定义解码器，把 PT 流和符号表结合做可视化控制流。
- Triton 的符号执行加污点分析，直接接 DBI 采集的内存事件。
- rr 的 chaos 模式与逆向 patch，用于对比不同输入下的执行差异。
- 用 QEMU/Unicorn 复现 DBI 轨迹，绕开反插桩检测。
- eBPF uprobe 做轻量插桩，避开 code cache 特征。

## 参考来源

- DynamoRIO 官方文档与 `dr_api.h` 头文件注释（事件、clean call、code cache 失效）
- Intel Pin 用户指南与 `source/tools/ManualExamples` 示例集
- Intel 64 and IA-32 Architectures Software Developer's Manual，Intel PT 相关章节
- Linux perf 手册页与 `tools/perf` 中 intel_pt 的用法文档
- libipt 项目自带的 `ptxed` 与 `pt_insn_decoder` 示例
- angr 文档中 SimulationManager 与 trace 驱动的用法，Miasm 的 IR 与语义文档