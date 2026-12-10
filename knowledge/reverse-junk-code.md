---
title: CTF Reverse - 垃圾代码与控制流混淆：去噪与真实路径还原
categories: ["reverse"]
topics: ["不透明谓词", "死代码注入", "控制流平坦化", "符号执行去混淆", "trace 归约"]
signals: ["mov rax, rax", "add rsp, 0", "xchg eax, eax", "state 分发变量", "x*(x+1) % 2 == 0"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 垃圾代码与控制流混淆：去噪与真实路径还原

> **适用版本**：IDA Pro 8.3+/9.x（Hex-Rays microcode）、Ghidra 10.4/11.x、angr 9.x、Triton 1.x、QEMU 7+、Python 3.10+；主要针对 x86-64 与 ARM64 的自研混淆 pass，编译器多为 GCC/Clang 加插件。
> **最后更新**：2026-12-10
> **覆盖**：垃圾指令与死代码的形态学识别、不透明谓词的判定与折叠、控制流平坦化的状态机还原、符号执行与动态 trace 驱动的去混淆，以及比赛里"只还原到比较点"的实用折中。
> **参考**：OLLVM 的 `ControlFlowFlattening`/`BogusControlFlow` pass、SATURN 与 def-obfuscation 系列去混淆思路、angr/Triton 官方文档、IDA microcode 与 Ghidra P-code 手册、deflat 与 QEMU trace 插件。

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

**信号一：无副作用指令的密度异常。** 反汇编里连续出现 `mov rax, rax`、`add rsp, 0`、`xchg eax, eax`、`lea rdi, [rdi+0]`、`xor r8, 0` 这类"写了等于没写"的指令，而且成段粘在真实逻辑之间。正常编译器只在对齐与 `nop` 填充时产生极少量此类指令，密度超过 5% 就应怀疑是垃圾代码注入。

**信号二：同一变量被反复赋同一常量。** Hex-Rays 伪代码里 `v3 = 0x20; v3 = 0x20; v3 = 0x20;` 连写三遍，或一个从未被读取的栈槽被十几个基本块各写一次。这类死存储是垃圾代码最常用的载体——注入器只要能保证语义无关，就不需要真的消掉它。

**信号三：分支条件恒真/恒假。** 形如 `if (x * (x + 1) % 2 == 0)`、`if ((a & 1) == 0 || (a & 1) == 1)` 的条件在正常源码里几乎不会出现，反编译器却照实输出。看到数学味很浓的整数恒等式夹在正常判断中间，基本可判为不透明谓词。

**信号四：单函数块数与实际功能不匹配。** 一个只做 `scanf` + 比较的 `main` 展开成三百多个基本块，图形视图里全是链状串联加少数汇合点，而导入表和字符串都正常（排除加壳）。这说明控制流被平坦化，或者被插入了大量虚假边。

    快速量化（不依赖 IDA，先估垃圾代码占比）：
    objdump -d -M intel ./chall | grep -cE "mov +(e?[abcd]x|r[0-9]+), *\1"
    objdump -d -M intel ./chall | grep -cE "(add +(rsp|esp), *0x0|xchg +e?ax, *e?ax|nop)"
    objdump -d -M intel ./chall | grep -cE "^( *[0-9a-f]+:)? *(90|6690|0f1f00) "

Triage 的产出应该是一句可执行的判断："纯垃圾代码注入，静态删即可"、"平坦化 + 恒真谓词，先折条件再还原状态表"、"平坦化且 state 加密，直接跑 trace 不走静态"。判断错方向会把时间全花在不可能收敛的静态图上。

若是 ARM64 目标，把 `objdump` 换成 `aarch64-linux-gnu-objdump`，垃圾指令的形态会变成 `mov x0, x0`、`add sp, sp, #0`、`orr x1, x1, xzr`，判据本身不变。

## 核心知识点

### 1. 垃圾代码的五种形态

垃圾代码（junk code / dead code injection）按生成方式分五类，识别时按"是否影响可观测状态"逐条排除：

```asm
mov  rax, rax          ; 48 89 C0
xchg eax, eax          ; 87 C0（32 位写零扩展，等价 nop）
lea  rdi, [rdi+0]      ; 48 8D 3F
add  rsp, 0            ; 48 83 C4 00 —— 会写 flags
xor  r8, 0             ; 49 83 F0 00
imul rsi, 1            ; 48 6B F6 01
```

- **NOP 等价指令**：自赋值、零位移、单位乘、异或零、`push/pop` 同寄存器。
- **算术恒等式**：`a + b` 写成 `(a ^ b) + 2 * (a & b)`，`a ^ b` 写成 `(a | b) - (a & b)`，`-x` 写成 `~x + 1`。
- **寄存器冲刷**：入口 `push` 全部 caller-saved 再原样 `pop`，或 `xchg` 换出去立刻换回来。
- **虚假内存读写与死存储**：写自己 `malloc` 的临时 buffer、读 `.bss` 里永不被写的全局；或同一栈槽被写多次、只有最后一次被读。

判据只有一条：目的操作数在后续 def-use 链上没有任何 use，且不写内存、不写全局、不写被 `jcc` 消费的 flags。删 `add/sub/test/and/or/xor` 前必须确认 flags 没被用，这是新手最常踩的坑。

### 2. 不透明谓词（opaque predicate）

不透明谓词是"值已知、但编译器不知道"的条件，作用是把一段真实逻辑和一个永不执行的假分支绑在一起。三种高频构造：

```c
if ((x * (x + 1)) % 2 == 0)  { real(); }   // 恒真：相邻整数积必为偶
if (x * x + 1 == 7 * y * y)  { junk(); }   // 恒假：x^2 ≡ -1 (mod 7) 无解
if (g_inited == 0)            { real(); }   // g_inited 在 .bss 且从未被写
```

- **恒真式**：`x*(x+1) % 2 == 0`、`x*x >= 0`（有符号）、`(x & 1) + (x & 1) == (x & 1) * 2`。
- **恒假式**：`x*x + 1 == 7*y*y`（模 7 二次剩余只有 0/1/2/4）、`x*x + y*y == 4*k + 3`（平方和不可能 ≡ 3 mod 4）。
- **依赖未初始化全局**：`.bss` 段变量在 `main` 之前从未被赋值，加载器保证为 0，但跨编译单元分析看不出来。
- **判定手段**：先常量折叠，再区间分析（推导 `x*(x+1)` 的奇偶性），再用 MBP（model-based projection，把谓词变量投影掉，投影结果为真则恒真），都失败才上 SMT 求解器。

判据：如果把谓词里的变量全部替换成符号，`cond == 0` 与 `cond != 0` 只有一个 SAT，就是可折叠的不透明谓词。折叠后整片假分支可以直接删掉。

### 3. 控制流平坦化（CFF）

平坦化把所有基本块塞进一个分发循环，用状态变量选择下一个块；识别特征是分发块 in-degree 极高、所有 case 尾部都写同一个栈变量。

```c
state = 0x1A2B;
while (1) {
    switch (state) {
    case 0x1A2B: v = check(buf); state = 0x3C4D; break;
    case 0x3C4D: state = v ? 0x5E6F : 0x7A8B; break;
    case 0x5E6F: puts("ok"); return 0;
    case 0x7A8B: puts("no"); return 1;
    }
}
```

- **恢复 DAG 与加密 state**：以块为节点、`(块尾写入的 state → 分发器跳到的 case)` 为边建图，从入口求可达子图，按拓扑序重排即近似原始 CFG；`case 标签集合 - 写回值集合` 非空说明有 bogus case；`state = prev ^ K` 或 `prev * 3 + 7` 时先拟合 `f` 求逆，表驱动/哈希拟合不出则退回动态 trace。

判据：还原出的块序列必须能解释"为什么这个 case 只能从那个 case 过来"，否则说明边建错了。

### 4. 去混淆的四类手段

- **符号执行**：angr 用 `explore(find=..., avoid=[...])` 直接跳到比较点；Triton 做指令级 AST 构造 + `simplify`，适合把 MBA 表达式压回可读形式。
- **SATURN 式思路**：先跑出真实 trace，把 trace 提升成中间表示，再让编译器优化（常量传播、死代码消除、复制传播）替你做去混淆——比在汇编层手写规则更彻底。
- **动态 trace 过滤**：QEMU 的 `-d in_asm,exec`、Intel PT、`rr`、Frida Stalker 都能给出真实块序列；静态可达但 trace 里从不出现的块就是垃圾。
- **静态可达性切片**：从 `strcmp`/`puts`/`write` 反向做 def-use 切片，只保留影响该点的指令，垃圾代码自然被切掉。

四类手段的取舍：路径短、约束简单优先符号执行；路径长、有系统调用优先 trace + 切片；两者都卡住时用 trace 定路径、用 SMT 解约束。

### 5. 真实逻辑提取

去混淆的终点不是"能看懂"，而是"能重放"：给任意输入，还原出的逻辑要能算出与原始二进制一致的输出。

- **trace 覆盖**：多组输入（合法、非法、边界）合并覆盖率，避免只覆盖一条路径就下结论。
- **指令归约**：`trace 实际执行集合 ∩ 静态 def-use 可达集合` 就是必须保留的最小指令集，其余全是噪声。
- **删除无副作用指令**：按第 1 节的判据批量 NOP，注意保留写内存和写 flags 的指令。
- **按依赖图重排**：用 PDG 的拓扑序恢复语句顺序，而不是按地址序；遇到环说明有真实循环，先识别归纳变量再展开。
- **重新反编译**：把归约后的指令序列交回反编译器生成伪代码，可读性通常提升一个量级，剩下的才是需要人读的部分。

判据：归约前后对同一输入输出一致，且归约后的指令数与原函数功能规模匹配。

### 6. 比赛实用折中

多数 CTF 题不需要还原全图，只需要"输入怎么变成比较结果"这一小段：

- **在关键 API 下断点**：`strcmp`/`memcmp`/`puts`/`write` 处看参数寄存器，往往直接拿到明文或期望值。
- **最短 trace 路径**：`ltrace` 看库调用序列，Frida hook `strcmp` 打印两个参数，GDB 里 `break strcmp` 后 `x/s $rdi` 与 `x/s $rsi`。
- **比较被内联时**：搜常量（`flag{` 的 `0x7B`、结尾 `0x7D`）、搜立即数比较、从输出函数反向切片。
- **只解一条可行路径**：把该路径上的分支条件收集成约束交给 z3，比还原全图快一个数量级。
- **必须还原全图的场景**：逐字节校验带反馈、PRNG 状态机、需要构造多轮交互的题。

判据：如果题目只校验一次输入，别去做平坦化还原，直接打 trace 更划算。

## 攻击链与解题流程

### Step 1：量化垃圾代码并定性

**目的**：确认垃圾代码占比、是否叠加平坦化，决定投入哪种分析路线。
**命令**：`objdump -d -M intel ./chall > dis.txt` 后统计自赋值/`nop`/零位移占比，再用 IDA 图形视图看 `main` 的块数是否异常。
**失败分支**：占比低于 1% 且块数正常 → 可能只是 `-O0` 未优化，直接 F5 读逻辑；占比高但块数少 → 纯垃圾代码，直接走 Step 5 的静态归约。

### Step 2：定位并折叠不透明谓词

**目的**：把恒真/恒假条件折成唯一分支，一次性砍掉整片死代码。
**命令**：`python3 -c "from z3 import *; x,y=Ints('x y'); s=Solver(); s.add(x*x+1==7*y*y); print(s.check())"` 期望 `unsat`；angr 里则对条件求 `claripy` 的 SAT/UNSAT。
**失败分支**：z3 超时（非线性取模）→ 退回区间分析手算值域，或先用 MBP 消变量；仍不行就保留条件，交给 Step 3 的动态 trace 绕开。

### Step 3：恢复平坦化的状态转移表

**目的**：拿到 `(块地址, 后继 state)` 映射，重建 CFG 并重排基本块。
**命令**：IDA microcode 里遍历 `m_switch`/`m_jcond`，或对每个 case 尾部的 `mov [rbp+var], imm` 建表；Ghidra 用 `decompile` 后按 `switch` 的 case 体提取。
**失败分支**：state 被加密 → 先拟合 `f`（常见单常量 `xor`/`add`/`imul`）求逆再建表；拟合不出 → 改跑动态 trace，用真实执行序列替代静态表。

### Step 4：动态 trace 过滤不可达块

**目的**：用真实执行把"静态可达但永不执行"的垃圾块与假边剔除。
**命令**：`qemu-x86_64 -d in_asm,exec -D trace.log ./chall < in.txt`，或 `rr record` 后 `rr dump`；Frida 的 Stalker 也能拿到块序列。
**失败分支**：trace 超过百万条 → 只在目标函数地址范围内开 trace；程序带反调试 → 先 patch 掉 `ptrace` 检查再跑。

### Step 5：归约、重排、验证

**目的**：把保留的指令序列还原成可读伪代码，并证明语义等价。
**命令**：脚本做死存储消除 + 复制传播 + 常量折叠，按 PDG 重排后重新反编译；再对同一输入比对原始二进制与还原版本的输出。
**失败分支**：输出不一致 → 说明删多了（多半删掉了写 flags 或写全局的"假"指令），回滚上一个归约版本，用二分法逐条定位。

## 常见变体与绕过

- **变体 1：垃圾代码带真实副作用**。少数题让"垃圾"去自增全局计数器，删掉后校验失败。对策：只删 def-use 链上无 use 且不写全局的指令，写全局的一律保留。
- **变体 2：谓词依赖未初始化栈**。`if (var_20)` 中 `var_20` 从未赋值，值取决于栈残留。对策：函数入口把栈槽分别置 0 与随机值各跑一次，行为有差异即"未定义行为陷阱"。
- **变体 3：平坦化 + 跳表加密**。`jmp [table + state*8]` 且表项被 xor。对策：不静态解表，直接 hook 分发块返回目标地址（angr 的 SimProcedure 或 Frida Interceptor）。
- **变体 4：MBA 混合恒等式**。`a + b` 展开成多层位运算，肉眼不可读。对策：msynth/SiMBA 类工具配平；或枚举小输入求值后反拟合真值表。
- **变体 5：多线程噪声**。起一个永不结束的线程跑垃圾循环，主线程逻辑被噪声覆盖。对策：先在 `pthread_create` 下断点看线程函数，静态分析只跟主线程。
- **变体 6：反调试与垃圾代码联动**。`ptrace` 失败时进入垃圾分支，动态分析全被带偏。对策：patch `ptrace` 返回 0，或 `LD_PRELOAD` 覆盖后再跑 trace。
- **变体 7：异常驱动控制流**。用 `int3`/`SIGSEGV` 的 handler 改 `rip`，静态 CFG 必然断边。对策：必须动态跑，在 handler 里断点记录 `context.rip` 再补边。
- **变体 8：垃圾代码与真实代码同址复用**。SMC 先把真指令改成垃圾跑一段，再改回来，静态反汇编看到的是假象。对策：在 `mprotect`/`VirtualProtect` 处下断点，等解密完毕再 dump 内存段。

## 工具与脚本模板

**IDA：microcode 层去垃圾**

    # 垃圾指令在 Hex-Rays microcode 里表现为"对无人引用变量的赋值"
    import ida_hexrays
    mba = ida_hexrays.mba_t()
    # 关键 API：mba.for_all_insns()、minsn_t.dstr()、mblock_t.remove_insn()
    # 实操：先 decompile 出 cfunc，再按 "lvar 的 use 计数为 0" 批量 NOP

**Ghidra：decompile + 脚本**

    from ghidra.app.decompiler import DecompInterface
    iface = DecompInterface(); iface.openProgram(currentProgram)
    res = iface.decompileFunction(func, 60, monitor)
    print(res.getDecompiledFunction().getC())
    # 再用 HighFunction.getPcodeOps() 过滤 COPY/MULTIEQUAL 垃圾

**angr：explore 到比较点**

```python
import angr
p = angr.Project('./chall', auto_load_libs=False)
sm = p.factory.simulation_manager(p.factory.entry_state(), veritesting=True)
sm.explore(find=0x401234, avoid=[0x401300])   # find 指向比较/成功块
if sm.found:
    print(sm.found[0].posix.dumps(0))
```

**Triton：指令级符号化**

    import triton
    ctx = triton.TritonContext(); ctx.setArchitecture(triton.ARCH.X86_64)
    # 逐条 processing 后用 ctx.simplify(expr) 压 MBA
    # 判定谓词：建 path constraint 后 checkSat

**QEMU trace 插件**

    qemu-x86_64 -d in_asm,exec -D trace.log ./chall < in.txt
    grep -E "^0x" trace.log | awk '{print $1}' | sort -u > blocks.txt

**deflat（Ghidra 插件）**

    # 安装后在 Script Manager 里运行 deflat，选中目标函数
    # 原理：定位 dispatcher → 收集 case 常量 → 重建块间边
    # 局限：state 加密或跳表形态需先手工预处理

**组合拳顺序**

    静态定性 → 谓词折叠 → 状态表还原 → trace 校验 → PDG 重排 → 重新反编译
    任何一步输出与原始二进制对不上，就退回上一步，不要跳步
    覆盖率不到 60% 时不要急着归约，先把输入补全，否则删掉的可能是真逻辑

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 删完垃圾后程序行为改变 | 被删指令写了 flags 或全局，被后续 `jcc`/校验依赖 | 删除前查 def-use；`add/sub/test/and` 类必查 flags 使用 |
| z3 对取模条件超时 | 非线性算术加取模，SMT 难判定 | 先做区间/奇偶性手算，再退到小值域枚举验证 |
| 平坦化还原后出现孤立块 | bogus case 或被加密的后继漏配 | 用 case 标签集合与写回值集合做差集，差值即缺口 |
| trace 只覆盖一条路径 | 输入固定，其他分支从未走到 | 多组输入（合法/非法/边界）合并覆盖率 |
| 伪代码语句顺序错乱 | 归约后按地址序而非数据依赖序排列 | 用 PDG 拓扑序重排，不要信反编译器的原始顺序 |
| 动态完全跑不起来 | `ptrace`/时序/`/proc` 自检拦截 | patch 检查点或 `LD_PRELOAD` 覆盖后再跑 trace |

## 进阶方向

- 把去混淆做成流水线：常量折叠 → 死代码消除 → 谓词消解 → 平坦化还原，顺序反了会互相破坏（先删代码会让谓词信息丢失）。
- 学 SATURN 的"trace 提升到 IR 再优化"思路，比在汇编层打补丁更稳，尤其适合 MBA 密集的目标。
- 用 Intel PT 或 `rr` 做全量 trace，配合覆盖率引导自动发现还没还原的边。
- 研究 MBA 的完备化简（多项式归一化），比手写几十条模式规则更彻底。
- 关注现代商业保护（VMProtect、Themida）的控制流伪造差异：它们的假边与真实边在时序上有可观测区别。
- 把不透明谓词的判定交给抽象解释器（Miasm、crab 一类的区间/域分析），对非线性条件的收敛性通常优于直接上 SMT。

## 参考来源

- Obfuscator-LLVM 的 `ControlFlowFlattening.cpp` 与 `BogusControlFlow.cpp` pass 源码（obfuscator-llvm 项目）
- 《Obfuscator-LLVM: Software Protection for the Masses》（Junod 等，SSP 2015）
- SATURN 与 def-obfuscation 系列的符号执行 + 编译优化去混淆思路（具体出处需核对）
- angr 官方文档：`SimulationManager` 与 `explore` 的 `find`/`avoid` 语义
- Triton 官方文档：`TritonContext`、`simplify`、`checkSat`
- Hex-Rays microcode 参考手册与 Ghidra P-code 文档；deflat（Ghidra 插件）与 QEMU trace 插件说明
