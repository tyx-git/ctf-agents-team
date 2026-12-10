---
title: "CTF Reverse - 模拟执行与 trace 差分：黑盒逻辑还原"
categories: ["reverse"]
topics:
  - "Unicorn/Qiling 的 hook 点选择"
  - "指令/内存访问 trace 采集"
  - "差分输入与路径判定"
  - "符号执行与约束求解接入"
  - "反模拟与 trace 混淆对抗"
signals:
  - "样本逻辑被 VMProtect/自定义虚拟机包裹，静态反编译不可读"
  - "输入到输出之间存在大量位运算与查表，需要黑盒求逆"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 模拟执行与 trace 差分：黑盒逻辑还原

> **适用版本**：Unicorn 2.0+、Qiling 1.4+、angr 9.2+、Triton 1.0+、Frida 16.x，样本以 x86-64 与 ARM64 为主
> **最后更新**：2026-12-10
> **覆盖**：钩子选型、trace 格式与落盘、单比特差分与依赖矩阵、用 trace 收缩符号执行状态、反模拟桩、收口验算
> **参考**：Unicorn 与 Qiling 官方文档、angr 与 Triton 文档、Intel PT 规范章节，详见文末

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

**信号：反编译视图只剩分派器。** switch 或跳转表把控制流切成一堆同构基本块，块内只有移位、异或和查表——先按自研虚拟机处理，优先定位 dispatch 表，而不是逐个硬啃 handler。

**信号：输入到输出中间隔着一层看不见的变换。** 静态能看到读入，输出却由一大段位运算产生，且没有明显的库函数调用；这时黑盒求逆比继续读汇编便宜得多，先起模拟器。

**信号：样本在调试器里拒绝运行，换 Unicorn 后行为一致。** 说明反调试只依赖少数环境查询（`cpuid`、`rdtsc`、PEB 字段），把这几个点 stub 掉就能复现完整逻辑。

**判读：先量关键代码是否自包含。** 只有几十条指令、不调外部接口的，直接 Unicorn；一旦要读文件、起线程、走 `syscall`，就换 Qiling，而不是给 Unicorn 手写二十个桩。

**判读：先估 trace 体积。** 每条指令一行 JSONL、每行约 150 字节，百万级指令就是 150MB；先决定采样策略（只记分支、只记目标区间）再开跑，否则磁盘和解析都会拖死。

**判读：先写明要回答的问题。** 是"某个字节是否影响某次比较"，还是"整段输出的逆"，两者需要的 trace 粒度差一个数量级；问题不清时采到的 trace 大多作废。

## 核心知识点

六节的顺序就是执行顺序：选模拟器、采 trace、做差分、接符号执行、破反模拟、收口验算；跳步的代价是后面每一步都要回头补数据。

### 1. 模拟器选型：Unicorn、Qiling 与硬件 trace 的分工

- `UC_HOOK_CODE` 是唯一能稳定产出指令流的钩子，回调拿到 `address`、`size`；`UC_HOOK_MEM_READ/WRITE` 只报访问，不报"谁发起访问"，必须靠 code hook 维护当前 `rip` 才能把读写归因到指令。
- `UC_HOOK_INTR` 接 `int 0x80`/`int 3` 这类陷入，`UC_HOOK_INSN` 按指令类型接 `syscall`、`cpuid`、`rdtsc`、`in`/`out`、`rdrand`——前者是异常入口，后者是 Unicorn 不实现或语义不足的指令，两条路径别混。
- 环境三件套：`UC_ARCH_X86` 配 `UC_MODE_64`/`UC_MODE_32`（ARM32 的 Thumb 要显式 `UC_MODE_THUMB`），`mem_map` 按 4KB 对齐映射代码、栈与 TEB，栈指针必须在跑第一条指令前写好，否则首个 `push` 就报写未映射。
- Qiling 自带 loader、syscall 分发和根文件系统，`ql.run()` 可以直接跑到进程退出；`QL_HOOK_INSN` 按指令类别拦截，`ql.os.set_syscall("open", cb)` 能改系统调用返回值。
- Frida Stalker 在真实进程里改写指令流插桩，能看到 JIT 生成的代码和真实系统调用，代价是改变时序；Intel PT 是 CPU 硬件分支记录，零侵入，但只给控制流、不给数据。
- 选型口诀：纯计算逻辑用 Unicorn，依赖 OS 语义用 Qiling，反调试与真实环境共存用 Frida 或 PT，三者可以组合（PT 定路径、Unicorn 复算数据）。

```python
from unicorn import *
from unicorn.x86_const import *
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x10000, UC_PROT_ALL)
uc.hook_add(UC_HOOK_CODE, on_code)                    # address/size
uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem)
uc.hook_add(UC_HOOK_INTR, on_intr)                    # int 0x80 / int 3
uc.hook_add(UC_HOOK_INSN, on_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
uc.emu_start(0x401000, 0x402000, count=500000)
```

### 2. 指令与内存 trace 的采集格式

- `UC_HOOK_CODE` 回调里用 Capstone 即时反汇编，同时抓 `rax` 到 `r15` 与 `eflags`；只记录本次发生变化的寄存器（寄存器增量），体积通常能压掉一半以上。
- 每条事件落一行 JSONL，字段固定为 `seq`、`rip`、`size`、`disasm`、`regs_delta`；写内存事件追加 `kind`、`addr`、`size`、`value`，读事件追加 `kind`、`addr`、`size`。
- 读事件同样重要：`UC_HOOK_MEM_READ` 能指出"输入缓冲区的第几个字节被哪条指令读走"，这是影响图的第一跳；没有它，依赖关系只能靠猜。
- 影响图的建法：把"输入字节 → 首次读取它的指令 → 它写入的栈槽或全局 → 读该槽的指令"用并查集连边，几百行 trace 就能看出哪几个字节走同一条计算链。
- 区间限定：`hook_add` 的 `begin`/`end` 只覆盖目标地址段，库函数用 `UC_HOOK_BLOCK` 按块跳过，避免 trace 被 `memcpy` 和 `malloc` 淹没。
- 落盘方式：批量缓冲后每 1000 条写一次，比逐条 `flush` 快一个数量级；崩溃时靠最后一条 `seq` 定位执行点，再补跑。
- 数值统一用十六进制字符串存储，避免 JSON 大整数精度问题；时间字段只在采样分析时需要，默认不写，省下 20% 体积。
- 采样降噪：分支指令全记，非分支指令按 1/16 采样并记录采样位图，需要精确复算时再对可疑区间全量重放。
- 记 `rip` 时同时写模块内偏移，ASLR 打开后跨运行才能对齐到同一条指令。
- 给事件打 `phase` 标签（解密、校验、输出），后续按阶段切片，比全局统计好读。
- `rep movs` 与 `rep stos` 在指令级只回调一次，实际访问要按 `rcx` 展开，否则整段内存影响会被漏掉。
- 解析端流式读取，百万行 trace 不要一次 `json.load` 进内存，逐行聚合成矩阵即可。

```json
{"seq": 1041, "rip": "0x4010a3", "size": 4, "disasm": "shl rax, 5", "regs_delta": {"rax": "0x1e0"}}
{"seq": 1103, "kind": "mem_w", "addr": "0x7ffe20", "size": 8, "value": "0x9f"}
{"seq": 1104, "kind": "mem_r", "addr": "0x600040", "size": 1, "value": "0x66", "src": "input[0]"}
```

### 3. 差分法：单比特翻转与前缀探测

- 基线跑一次后，对输入的第 i 个 bit 单独翻转重跑，比对两次 trace 的分支序列与写内存集合，得到"输入位 → 受影响位置"的稀疏矩阵。
- 矩阵的秩和分块结构直接暴露算法形状：每 8 bit 只影响一个字节位置，说明是按字节独立变换；所有 bit 影响同一处，说明先做了整体混合（哈希或乘法）。
- 前缀探测：输入长度从 1 递增到目标长度，记录首次出现失败分支的位置；若首次失败点随长度线性后移，说明是逐字节校验，可以分段恢复。
- 逐字节爆破：在 trace 里直接读 `cmp` 的双方操作数，或读被调用比较函数的参数寄存器，期望值往往就在 `rdx`/`rsi` 指向的缓冲里，根本不需要猜。
- 差分要控制变量：关掉 ASLR、冻结 `rdtsc`、固定随机种子，否则每次跑的地址和时序都不同，差分结果全是噪声。
- 差分与静态互证：翻转 bit 后若"没有任何变化"，先怀疑该 bit 被掩码丢弃或参与了等价的异或对，而不是算法无关。
- 一位差分不够时做两位差分：同时翻 i、j 两位，观察是否出现单独翻转时没有的新分支，可识别乘法和 S 盒的非线性混合。
- 差分顺序影响成本：先翻转被高频分支读取的位，最快暴露强依赖，减少无效重跑。
- 每次重跑记下指令数，指令数突变说明翻转走进了另一条路径，那里就是分叉点。

```python
base = run(trace=True)
for i in range(bit_len):
    t = run(flip(i), trace=True)
    for ev_a, ev_b in zip(base.branches, t.branches):
        if ev_a.taken != ev_b.taken:
            deps[i].add(ev_a.seq)          # 该 bit 决定了这次分支
```

### 4. 符号执行：用 trace 收缩状态空间

- angr 的入口是 `SimulationManager`：`p.factory.entry_state()` 建初始状态，`sm.explore(find=…)` 用目标地址剪枝，`avoid=[…]` 排除失败分支，`sm.found[0].posix.dumps(0)` 取输入。
- `claripy` 提供符号位向量：`claripy.BVS("in", 8 * n)` 造输入，`claripy.BVV(0x9f, 8)` 造具体值；约束交给 `state.solver.add`，求解结果用 `state.solver.eval` 取出。
- 路径爆炸的对策是"把已知量钉死"：trace 里已经确定的中间值用 `state.memory.store(addr, claripy.BVV(val, size))` 与 `state.regs.rax = claripy.BVV(...)` 写成具体值，等价于免费拿到一条执行路径。
- 钉值的位置要选在"分叉之后、混合之前"：太早会限制可达路径，太晚等于没帮上忙；经验是每次内存写入后、下一次条件跳转前。
- 目标函数式校验可以直接把判定点设成 `find`，但若样本对输入做了哈希压缩，符号执行会在压缩处爆炸，此时应先用差分确认压缩边界，再对压缩后的值建符号。
- Triton 的用法不同：它对每条指令调用 `ctx.processing(inst)`，在回调里 `ctx.symbolizeRegister(reg, "sym")` 把寄存器符号化，能复用真实执行流；混合流程最稳的是 Unicorn 定路径、angr 做符号化、Triton 化简表达式后交 z3。

```python
import angr, claripy
p = angr.Project("./chal", auto_load_libs=False)
st = p.factory.entry_state()
st.memory.store(0x600000, claripy.BVV(0x9F, 8))     # trace 已确定的中间量
inp = claripy.BVS("inp", 8 * 32)
st.memory.store(0x600100, inp)
sm = p.factory.simulation_manager(st)
sm.explore(find=0x401500, avoid=[0x4014A0])
print(sm.found[0].solver.eval(inp, cast_to=bytes))
```

### 5. 反模拟对抗：把环境查询逐个 stub

- `cpuid` 是最常见的探针：查 hypervisor 位（ECX bit 31）、查厂商串、查 leaf 范围；hook 里写回一组真实机器的值即可，注意四个寄存器都要写。
- `rdtsc` 用于测"两段代码之间的周期数"：hook 返回单调递增的伪造计数，差值可控，就不会触发超时分支；`rdtscp` 同理但多写 `ecx`。
- 调试器探针包括 `IsDebuggerPresent`、`NtQueryInformationProcess` 的 `ProcessDebugPort`、PEB 的 `BeingDebugged`（`fs:[0x30]+0x2`）、`ptrace(PTRACE_TRACEME)`；在模拟器里这些要么不存在，要么返回固定值，必须显式桩掉。
- 时间探针不只 `rdtsc`：`GetTickCount`、`QueryPerformanceCounter`、`time`、`clock_gettime` 都会被用来算差值，统一接到一个假的单调时钟上最省事。
- 函数指针校验：样本读取导入表项或 `VirtualAlloc` 返回地址，检查是否落在预期模块范围；Unicorn 里没有真实模块，需要伪造一段"像模块"的内存并让返回值落在其中。
- 异常流检测：`int 3`、`int 0x2d`、非法指令触发 SEH/VEH；`UC_HOOK_INTR` 里模拟分发，别让异常直接把模拟停掉。
- 反汇编自校验：样本对自身代码段做校验和，模拟时必须保证写入的字节与原文件一致，自修改代码要在每次写入后同步更新校验值。
- `in`/`out`、`rdrand`、`xgetbv`、`sidt` 这类指令 Unicorn 直接报非法；一律 `UC_HOOK_INSN` 返回预设值，比打补丁改指令流更稳。
- 把每个探针的命中次数记下来，样本真正用到的往往只有两三个，其余留空桩即可。

```python
def on_cpuid(uc, _):                                  # 注意签名是 (uc, user_data)
    uc.reg_write(UC_X86_REG_RAX, 0x000306A9)
    uc.reg_write(UC_X86_REG_RBX, 0x756E6547)          # "Genu"
    uc.reg_write(UC_X86_REG_RDX, 0x49656E69)          # "ineI"
    uc.reg_write(UC_X86_REG_RCX, 0x6C65746E)          # "ntel"
uc.hook_add(UC_HOOK_INSN, on_cpuid, None, 1, 0, UC_X86_INS_CPUID)
```

### 6. 收口：trace 只回答敏感性，结论要回静态验算

- 差分能回答"输出对输入的哪个 bit 敏感"，但不能回答"为什么"；最终仍要回到静态结构（S 盒、常量表、状态机转移）把敏感性翻译成公式。
- 验算顺序：先用 trace 猜出算法族（异或链、查表置换、乘法混合），再用已知明文-密文对验证常量，最后才写求解器。
- 若差分矩阵呈明显的块对角，直接按块拆成独立子问题并行求解；若矩阵稠密，说明存在全局混合，优先考虑符号执行或中间相遇。
- 求出的候选输入必须回到真实二进制复跑一遍，模拟器里通过不代表真实环境通过（未模拟的 API、时序分支都可能引入差异）。
- 输出格式也是约束：flag 前缀、字符集、长度通常能从比较逻辑或输出拼接处读出来，提前加进约束能砍掉大量无效解。
- 可复现脚本要固定四件事：样本哈希、模拟器版本、trace 采样参数、随机种子；否则同一份脚本隔天跑出不同结果。
- 中间产物按样本哈希分目录（trace、依赖矩阵、候选输入、复跑日志），复现时不必从零重采。
- 收口产物是一张「输入位 → 指令 → 中间值」的对应表加一段可复跑脚本；只给结论不给路径，等于让别人重做一遍。

```python
events = [json.loads(l) for l in open("trace.jsonl")]   # 1 读 trace
deps = build_bit_matrix(events, flips=64)               # 2 建依赖矩阵
order = sort_by_dependency(deps)                        # 3 定求解顺序
for pos in order:                                       # 4 逐段求解或爆破
    cand = solve_or_brute(pos, events)
    assert verify_prefix(cand, events)                  # 5 前缀即验
print("flag{" + cand + "}")
```

## 攻击链与解题流程

五步串行推进，但 Step 2 与 Step 3 之间会来回迭代；每一步都落盘产物，失败时才不用从头再来。

### Step 1：圈定输入边界与判定点

**目的**：确定哪段内存是用户输入、哪个分支决定"正确"，避免把校验前的格式检查当成目标。
**命令**：`rabin2 -I ./chal && rabin2 -zz ./chal | head -30`
**失败分支**：若找不到明显读入点，改用 `strace`/`ltrace` 观察真实运行的 `read`、`fgets`，再回到静态定位缓冲区地址。

### Step 2：搭最小可跑环境

**目的**：让样本从入口跑到判定点，且中途不因缺页、缺 API、缺段而停住。
**命令**：`python3 emu.py --base 0x400000 --entry 0x401000 --stack 0x700000 --trace baseline.jsonl`
**失败分支**：若报未映射，按 `rip` 与访问地址补 `mem_map`；若卡在 `syscall`，补 `UC_HOOK_INSN` 并手动推进 `rip`。

### Step 3：采基线 trace 并做热点统计

**目的**：确认执行路径落在目标区间、指令规模可接受，并找出读输入与写输出的关键指令。
**命令**：`python3 trace_stat.py baseline.jsonl --top-rip --top-mem --input-range 0x600100`
**失败分支**：若 trace 全是库函数地址，收紧 `begin`/`end`；若指令数爆炸，先按块跳过循环体再定点重放。

### Step 4：单比特差分建依赖矩阵

**目的**：把"输入位到分支/内存写"的映射量化，判断算法是分块还是全局混合。
**命令**：`python3 diff.py --trace baseline.jsonl --flips 64 --out deps.json`
**失败分支**：若差异全是噪声，冻结时钟与随机源后重跑；若翻转后完全无变化，检查该位是否被掩码或被等价异或抵消。

### Step 5：求解、爆破与真实环境复核

**目的**：产出候选输入，并在真实二进制上确认输出与模拟结果一致。
**命令**：`python3 solve.py --deps deps.json --template "flag{32}" --verify ./chal`
**失败分支**：若求解超时，改用按块爆破；若模拟通过而真实失败，回到 Step 2 补桩未模拟的 API 与时序分支。

## 常见变体与绕过

先看差分矩阵的形状、再看 trace 里的指令族，多数变体在两步之内就能归类。

1. 自研虚拟机：dispatch 表加一组同构 handler——先从表里恢复操作码到语义的映射，再按 trace 里的操作码序列重建中间表示，不必逐条读 handler。
2. 分块独立校验：每 4 字节一组、组间无耦合——差分矩阵会呈块对角，直接并行爆破，复杂度从指数降到线性。
3. 输入先哈希再比较：无法逐字节爆破——先用差分定位压缩边界，对压缩后的值做符号执行，或改用中间相遇。
4. 自修改代码与运行时解密：静态字节不可信——在每次写代码段后重新反汇编，trace 里标注自修改事件，按时间线回放。
5. 环境指纹绑定：`cpuid`、MAC、用户名、机器名参与密钥派生——把 stub 值固定成一组，先用真实机器上采到的值对齐。
6. 只输出布尔结果：没有中间量可读——用 oracle 加差分定位首个失败 bit，再用二分或逐位恢复。
7. 多线程与竞态校验：结果依赖调度——用 rr 或 Qiling 的单线程调度重放，必要时手动串行化线程创建点。
8. 反 trace：检测钩子引起的时序异常或代码页属性变化——改用 Intel PT 做无插桩采集，再在离线环境复算。

## 工具与脚本模板

    - Unicorn：指令级模拟，四类钩子覆盖代码、内存、中断与特殊指令
    - Qiling：带 loader 与 syscall 的 OS 级仿真，适合依赖文件系统的样本
    - Capstone：hook 回调内即时反汇编，产出 `disasm` 字段
    - angr：符号执行与路径探索，`explore(find=…)` 一把梭
    - claripy：符号位向量与约束构造，angr 的底层表达式库
    - Triton：动态符号执行，`processing` 回调可逐指令符号化寄存器
    - Miasm：中间表示层符号执行与表达式化简，适合混淆代码
    - Frida Stalker：真实进程插桩，能覆盖 JIT 与动态生成代码
    - Intel PT 与 rr：硬件控制流记录与确定性重放，零侵入
    - z3：独立约束求解，绕过框架直接吃 SMT-LIB
    - LIEF 与 pefile：段、重定位与导入表装载，喂给模拟器
    - jq 与 pandas：trace 统计与差分矩阵的快速聚合

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 首个 `push` 就报写未映射 | 栈区没映射，或 `rsp` 仍是 0 | 先映射栈页并把 `rsp` 指到页中 |
| 执行到 `syscall` 原地打转 | 只接了 `UC_HOOK_INTR`，没接 `UC_HOOK_INSN` | 在指令钩子里伪造返回值并手动推进 `rip` |
| trace 里全是动态库地址 | code hook 没限定 `begin`/`end` | 只挂目标区间，库函数按块跳过 |
| 差分结果信噪比极低 | 路径含时间、PID、地址随机化 | 冻结 `rdtsc`、固定种子、关 ASLR |
| 翻转 bit 后分支无变化 | 逻辑先查表压缩再整体比较 | 改看 `mem_read` 依赖而非只看条件跳转 |
| angr 长时间停在探索阶段 | 每条指令都 fork，状态爆炸 | 用 trace 把已确定中间量写成具体值并剪枝 |

验证要点：

- 用已知正确输入跑基线 trace，最终输出必须与真实二进制逐字节一致。
- 翻转任一 bit 后的差异应能落在依赖矩阵覆盖的指令集合内，出现矩阵外的变化说明采样漏了。
- 求解出的候选必须在真实二进制上复跑通过，且多次运行结果稳定。
- trace 的指令规模应与静态反汇编估计的基本块数同量级，差一个数量级通常是钩子范围错了。
- stub 的环境值要记录在案并与真实机器对齐，否则换机器复现时结论会漂移。

## 进阶方向

按投入产出排序，前三条在 CTF 里最常用，后几条偏工程与研究。

- 用 Intel PT 采无插桩控制流，再与 Unicorn 逐指令对齐，定位被反模拟跳过的分支。
- 对 handler 的中间表示做哈希聚类，自动把自研虚拟机的操作码归并成语义类别。
- 由差分矩阵反推 S 盒与置换表：块对角结构对应字节置换，稠密结构对应线性层。
- 把 trace 片段编译成 SMT 约束直接喂 z3，跳过框架的状态管理开销。
- 用户态零侵入采样：eBPF 或 uprobe 取指令指针，避免 Stalker 的时序扰动。
- 时序侧信道：利用 cache 命中差异造成的时间差推断查表下标，绕过纯逻辑校验。
- 多线程样本的调度重放与确定性执行，解决竞态导致的不可复现。
- 把差分结果与反编译伪代码对齐，半自动生成带注释的算法说明。

## 参考来源

- Unicorn Engine 官方文档与 API 参考

- Qiling Framework 文档与示例仓库

- angr 文档，以及论文 SoK: (State of) The Art of War: Offensive Techniques in Binary Analysis

- Triton 动态二进制分析框架文档

- Intel 64 and IA-32 Architectures Software Developer's Manual，Intel Processor Trace 章节

- Capstone 反汇编框架文档