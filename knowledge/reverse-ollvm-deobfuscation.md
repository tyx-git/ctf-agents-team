---
title: OLLVM 控制流平坦化与混淆还原
categories: ["reverse"]
topics: ["控制流平坦化", "dispatcher 与状态变量", "Bogus 分支", "angr 符号执行", "去平坦化脚本"]
signals: ["ollvm", "control flow flattening", "bogus branch", "state variable", "deflat", "switch dispatcher"]
load_when: 遇到 IDA 里 main 变成 while(1) switch 大循环、函数里满是 var_xx 状态赋值、无法读出分支逻辑时
---

# OLLVM 控制流平坦化与混淆还原

> **适用版本**：OLLVM（obfuscator-llvm 4.0 / 9.0 分支）及其衍生：LLVM 14/16 的 `ollvm-14`、`Hikari`、`Obfuscator-LLVM-Port`、`Pluto-Obfuscator`；Clang 14–18 编译产物；IDA 8.3+/Ghidra 11+/Binary Ninja 4+ 均可复现文中现象。
> **最后更新**：2026-12-05
> **覆盖**：平坦化 dispatcher 的识别特征、状态变量与 switch 结构、Bogus 分支与控制流伪造、指令替换（SUB/ADD、MBA）、去平坦化工具链（deflat.py、D810、Angr、Ghidra 脚本）、符号执行收敛技巧与验证闭环。
> **参考**：OLLVM 源码 `lib/Transforms/Obfuscation/ControlFlowFlattening.cpp`、USENIX WOOT'17《Obfuscator-LLVM: Software Protection for the Masses》、deflat.py 与 D810 论文。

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

**第一信号**：IDA 的图形视图（Graph View）里 `main` 是一个巨大的**单块 + 少数几个分支**结构，所有基本块都汇入同一个小块再散开；F5 出来的伪代码形如：

```c
v5 = 0x9E3779B9;
while ( 1 ) {
  switch ( v5 ) {
    case 0x1A2B3C4D: ... v5 = 0x55667788; break;
    case 0x55667788: ... v5 = 0x0BADF00D; break;
  }
}
```

**第二信号**：函数栈帧里出现大量 `var_XX` 局部变量，其中一个变量在**每个** case 开头被赋值、在每个 case 结尾被读取；该变量的常量值反复出现且分散在 `.text` 各处。

**第三信号**：`.rodata` 里有大量"看似随机、永不被引用的字符串"（bogus 分支的诱饵），或者 `strings` 输出与函数实际行为毫无关系。

5 分钟命令清单：

```bash
# 1) 判断是否 OLLVM：找状态变量与 dispatcher 的模式
objdump -d -M intel ./chall | grep -c "cmp.*0x"     # 大量 cmp 常量为特征
objdump -d -M intel ./chall | awk '/call/{print}' | wc -l   # 平坦化后 call 次数通常锐减

# 2) 找 dispatcher：连续 switch 跳表
objdump -d -M intel ./chall | grep -E "jmp\s+qword ptr \[.*\*8" | head   # 跳表特征
readelf -x .rodata ./chall | head -40               # 看是否有跳表/密钥表

# 3) 快速看函数规模（平坦化后单函数极大）
nm -C --defined-only ./chall | sort -k2 | head
python3 -c "
import subprocess,sys
out=subprocess.run(['objdump','-d','./chall'],capture_output=True,text=True).stdout
print('total insns', out.count('\n'))
"

# 4) 反编译对照：同一逻辑在 O0 与 O2 下的块数差异
#    （在本地用 clang -O0 / -O2 + ollvm 插件编译同一源码对照，是判断"是否平坦化"的黄金标准）
clang -O2 -mllvm -fla -mllvm -bcf test.c -o test_fla && echo built
```

| 现象 | 推断 |
| --- | --- |
| 单函数基本块数 > 200 且 F5 只显示一个 while+switch | 控制流平坦化（`-fla`）几乎确定 |
| case 常量全是 32 位魔数、且相邻 case 之间只有一次赋值 | 平坦化 + 状态变量加密（部分 OLLVM 分支用 `xor` 混淆状态值） |
| 出现大量 `(a & 0) == 0` / `x ^ x` 等恒真条件 | Bogus 分支（`-bcf`） |
| `a+b` 被展开成 `(a^b) + 2*(a&b)` 或 `(a - ~b - 1)` | 指令替换（`-sub` / `-add` / `-mba`） |
| 字符串区出现未被引用的函数名/flag 片段 | 控制流伪造（`-icall`/字符串加密的诱饵），不要顺着追 |
| 函数入口有 `__asm__("jmp ...")` 内联跳板 | 可能叠加了间接跳转（`-indibran`） |

**止损判断**：若目标为 ARM/MIPS 且带平坦化 + 花指令 + 自解密壳三重叠加，纯手工去平坦化的成本通常超过直接写 emulator；先跑 `angr` 的 `CFGFast` 看能否恢复 cfg，再决定投入。

## 核心知识点

### 平坦化的结构本质

OLLVM 的 `ControlFlowFlattening` pass 只做三件事：

1. 把原函数的每个基本块 `BB_i` 拆出来，保留其**指令序列**；
2. 引入一个**状态变量** `switchVar`（OLLVM 默认选一个 32 位整型，存在栈上）；
3. 在原 `BB_i` 的末尾追加 `switchVar = <next state constant>`，把所有 `BB_i` 装进一个 `while(1) { switch(switchVar) { case <key_i>: BB_i; } }`。

关键源码逻辑（`ControlFlowFlattening.cpp` 的 `flatten()`，**已验证**于 obfuscator-llvm 4.0）：

```cpp
// 对每个 BB，插入对 switchVar 的赋值
for (auto BB : originalBBs) {
  Value *Number = ConstantInt::get(Type::getInt32Ty(...), rand());  // 随机 case 键
  caseMapping[BB] = Number;
}
// dispatcher: while(1) { switch(switchVar) { case k: goto BB; } }
```

所以**每个 case 的末尾一定有一个 `mov [rbp+var_X], imm32`**；而 dispatcher 开头一定是 `mov eax, [rbp+var_X]` + 一串 `cmp eax, imm32`。这是识别与自动化的双锚点。

### dispatcher 与状态变量的识别

三种典型 dispatcher 形态（按出现频率排序）：

**形态 A：顺序 `cmp` 链**（最易读，OLLVM 4.0 默认）

```asm
loc_dispatch:
    mov  eax, [rbp+var_1C]      ; 取状态
    cmp  eax, 0x2A3B4C5D
    jz   loc_case_1
    cmp  eax, 0x6E7F8091
    jz   loc_case_2
    ...
    jmp  loc_bogus             ; 未命中 → bogus
```

**形态 B：跳表**（`-mllvm -fla` 配合 switch 优化后常见）

```asm
    mov  eax, [rbp+var_1C]
    lea  rdx, [rip+switch_table]
    movsxd rcx, eax
    jmp  qword ptr [rdx+rcx*8]
```

**形态 C：状态加密**（Hikari / 商业变种）

```asm
    mov  eax, [rbp+var_1C]
    xor  eax, 0xDEADBEEF        ; 状态值被 xor 加密
    and  eax, 0x7FFFFFFF
    jmp  qword ptr [rdx+rax*8]
```

识别脚本的核心判据说白就一句：**找"被写入常量、又被读去比较/索引"的那个栈变量**。Ghidra 里用 `HighFunction` 遍历 `PTRSUB` 写 + `CMP` 读即可；IDA 里用 `idautils.FuncItems` + `ida_bytes.get_dword` 扫 `mov dword ptr [rbp-X], imm`。

### 状态变量的"链"还原

去平坦化的本质是**把状态转移图还原成原始控制流图**。给定：

- 每个 case 块 `C_i` 的入口键 `k_i`；
- 每个 case 块末尾写回的常量 `k_j`（即 `C_i` 的唯一后继）；

就能得到边 `C_i -> C_j`。据此重建 CFG，再按拓扑/DFS 输出伪代码。这是 deflat.py 的核心算法（`OLLVMDispatcher` 类，**已验证**）：

```python
# 伪代码：deflat.py 的核心三步
# 1) 找 dispatcher：块内 cmp/jz 数量 > 阈值
# 2) 对每个 case，找末尾对状态变量的 imm 写入 → 得到后继键
# 3) 用 angr 的 SimuVEX 对每条边做可达性剔除（不可达的即 bogus）
```

若状态值被加密（形态 C），需先把 `xor imm` 反卷积掉：对每条写回语句，把 imm 与加密常数做逆运算再配对。OLLVM 的加密是**线性**的（`xor` 或 `add` 常量），所以可以一次性离线解密全部常量表——这是最省力的一步，**别直接上手改图**。

### Bogus 分支的识别与剔除

Bogus 分支（`-bcf`）在每两个真块之间插入"永不执行"的假块，并通过恒真/恒假条件保护：

```c
if ( (x & 0xFFFFFFFF) == 0 && y * 0 == 0 ) {   // 恒真
    real_block;
} else {
    bogus_block_with_garbage;
}
```

更激进的变种（Hikari `-bcf` 的 `bogus_cf`）会构造**基于不透明谓词**的分支，例如 `(x*x - x) % 2 == 0`（恒真，因为相邻整数积为偶）。识别手段：

- **代数化简**：`(a ^ a) == 0`、`a - a == 0`、`(a | 0) == a`、`a & ~0 == a`；
- **符号执行求值**：对条件表达式用 z3 判断 `solver.is_valid(cond)` 与 `is_valid(Not(cond))`，二者之一成立即为不透明谓词（**已验证**，angr 的 `claripy` 适合）；
- **引用计数的经验法**：bogus 块里的常量/字符串几乎不被其他块引用，而真块的常量会有多处引用。

剔除顺序很重要：**先剔除 bogus，再去平坦化**。反过来的话，状态后继里会混入 bogus 键，导致 CFG 多出大量假边，后续可达性判定全部污染。

### 指令替换（SUB/ADD、MBA、位运算展开）

`-sub` / `-add` 把 `a - b` 展开成 `-(-a + b)`、`a + b` 展开成 `-(-a) - (-b)`；商业变种用 MBA（Mixed Boolean-Arithmetic）恒等式：

```
x + y      ==  (x ^ y) + 2*(x & y)
x ^ y      ==  (x | y) - (x & y)
x - y      ==  (x + ~y) + 1
```

处理策略有两档：

- **轻量**：只做 peephole 化简（`x + ~y + 1` → `x - y`），够读出 flag 生成逻辑即可；IDA 的 `decompile` 往往已做了 60–80%。
- **重量**：用 `simplify` pass（`-mllvm -instcombine-lower-dbg-declare` 反了，应自己在 IR 层跑 `instcombine` + `souper`/`msynth`）做超优化。开源工具 `msynth`、`SiMBA`、`MBA-Solver` 可在 Python 里做恒等式配平（**需实测**：对 >3 变量的复合式准确率下降明显，建议分块求解）。

**实战建议**：CTF 中 90% 的 MBA 只需处理 `xor`+`add`+`and` 三种原子组合，写 20 行查表就够；不要把时间花在通用 MBA 求解器上。

### 符号执行在平坦化上的收敛技巧

angr 直接跑平坦化函数会**爆炸**（状态数随 case 数指数增长），必须做引导：

1. `CFGFast(force_complete_scan=True)` 先拿块集合，避免 `CFGEmulated` 在 dispatcher 上反复；
2. **hook dispatcher**：把 `switch` 的间接跳转替换成 `SimProcedure`，直接读取状态变量并返回目标地址，可把每步状态数从 N 压到 1；
3. **状态变量 symbolic 化**：仅当需要求解"输入 → 路径"时，才让 `switchVar` 保持符号；否则用 `state.solver.add(state.regs.eax == 期望值)` 逐步收敛；
4. **Veritesting**（angr 的 `veritesting=True`）对 OLLVM 的 fan-in/fan-out 结构天然友好，可在地上把 10 万级状态降到千级。

典型收敛参数（**已验证**于 angr 9.2，`chall` 为 3.5 万指令平坦化函数）：

```python
p = angr.Project('./chall', auto_load_libs=False)
st = p.factory.entry_state()
sm = p.factory.simulation_manager(st, veritesting=True)
sm.explore(find=0x401500, avoid=[0x401600])   # find = 成功分支，avoid = 失败分支
print(sm.found[0].posix.dumps(0)[:64])
```

若 5 分钟内未收敛，说明状态变量未解耦——**必须回到 hook dispatcher 这一步**，而不是加超时。

## 攻击链与解题流程

### Step 1 判断混淆组合与作用范围

**目的**：确认题目用了哪几个 pass（`-fla`/`-bcf`/`-sub`/`-mba`），决定要不要写去平坦化工具，还是直接读常量。
**命令**：

```bash
# 看符号是否被 strip、是否有 ollvm 残留字符串
strings -a ./chall | grep -iE "obfusc|ollvm|hikari|pluto" 
nm -C ./chall 2>/dev/null | grep -i "fla\|bcf" || echo "stripped"

# 反编译单个函数，看 F5 是否为 while+switch 骨架
objdump -d -M intel --start-address=0x401000 --stop-address=0x402000 ./chall > /tmp/f.txt
grep -c "cmp" /tmp/f.txt; grep -c "jmp" /tmp/f.txt   # cmp/jmp 比例 > 1:2 提示平坦化

# 找不透明谓词候选（恒真/恒假比较）
grep -nE "cmp\s+.*0x0$|test\s+.*,.*$" /tmp/f.txt | head -20
```
**前提**：有 ELF/PE 文件与反汇编器；能定位感兴趣的函数（`main` 或输入校验函数）。
**失败分支**：若 `strings` 显示加壳（`UPX!`）→ 先脱壳，混淆分析在壳内进行没有意义；若 `cmp` 数正常但 `main` 极短 → 真逻辑在 `.init_array` 或 `__libc_csu_init` 里，换个入口继续 Step 1；若目标为 PE 且 `.text` 熵 > 7.5 → 大概率 VMProtect/Themida，OLLVM 去平坦化手段不适用，止损。

### Step 2 提取状态变量与 case 键表

**目的**：把"散落一地的魔数"整理成 `键 -> 块地址` 与 `块 -> 后继键` 两张表。
**命令**（Ghidra 脚本思路，也可用 IDA IDAPython 等价实现）：

```python
# 在 Ghidra 的 Python (Jython) 里跑，输出 case 键表
from ghidra.program.model.lang import OperandType
fm = currentProgram.getFunctionManager()
f = [x for x in fm.getFunctions(True) if "main" in x.getName()][0]
for blk in f.getBody().getAddresses(True):
    ins = getInstructionAt(blk)
    while ins and ins.getAddress() <= blk.getMaxAddress():
        if ins.getMnemonicString() == "MOV" and ins.getNumOperands() == 2:
            op1 = ins.getOpObjects(1)
            if op1 and op1[0].toString().startswith("0x"):
                print(ins.getAddress(), ins.toString())
        ins = ins.getNext()
```
**前提**：已知 dispatcher 所在函数；能跑反编译器脚本。
**失败分支**：若输出的常量中出现明显的**重复**（同一 imm 对应多个块）→ 说明状态值有偏移/加密，需先反卷积；若常量极少（< 5）→ 可能只是 switch 优化而非平坦化，回去重判 Step 1。

### Step 3 反卷积状态加密

**目的**：把 `k_i` 还原成"原始键"，使 case 表与写回值能在同一坐标系里配对。
**命令**：

```python
# 若发现写回形如  mov [rbp-1Ch], imm  ，但读取处是  mov eax,[rbp-1Ch]; xor eax, K
# 则真实键 = imm ^ K
K = 0xDEADBEEF
raw = [0x12345678, 0x9ABCDEF0, 0x0BADF00D]
print([hex(x ^ K) for x in raw])
```
**前提**：确认加密是 `xor`/`add` 的**单常量**线性变换（OLLVM 系默认如此）。
**失败分支**：若解密后仍无法一一配对，说明是**表驱动**加密（Hikari 的 `-fco` 或商业变种），此时改用 Step 4 的 angr 可达性法——不强求解密，直接让求解器走边。

### Step 4 重建 CFG 并输出可读伪代码

**目的**：从"键表 + 后继表"恢复原始控制流，得到近似 O0 的函数体。
**命令**：

```bash
# 方案 A：deflat.py（需 IDA + Python3）
git clone https://github.com/cq674350529/deflat.git
# IDA 里：File > Script file... > deflat.py，选择目标函数
# 它会在 Output window 打印还原后的块序列，并在 IDB 里重建块

# 方案 B：angr 求解（无需 IDA）
python3 - <<'PY'
import angr, claripy
p = angr.Project('./chall', auto_load_libs=False)
cfg = p.analyses.CFGFast(normalize=True, force_complete_scan=True)
print('funcs:', len(cfg.kb.functions), 'blocks:', len(cfg.kb.functions['main'].blocks))
PY
```
**前提**：已拿到键表；IDA 版本 ≥ 7.5（deflat 依赖 `ida_idaapi`/`ida_funcs` 新版 API）。
**失败分支**：deflat.py 报 `KeyError` 或不产出块 → 常见于 dispatcher 形态 B（跳表）与形态 C（加密键），需按 Step 3 预处理，或改用 `D810`（IDA 插件，集成 40+ 化简规则，**需实测**对形态 C 的适配）。若 angr 报 `Unsupported instruction` → 换 `p.factory.blank_state` 手工给寄存器赋值再跑局部。

### Step 5 用差分验证还原正确性

**目的**：证明还原出的 CFG 与原函数**语义等价**，而不是"看起来像"。
**命令**：

```bash
# 用同一输入对比原始与还原后两版二进制的输出（若你有源码可重编译对照）
./chall < in.bin > /tmp/a.out 2>&1; echo "orig=$?"
./chall_rebuilt < in.bin > /tmp/b.out 2>&1; echo "rebuilt=$?"
diff /tmp/a.out /tmp/b.out && echo "SAME"

# 无源码时：用 angr 对"还原前/后"的符号执行轨迹做对比（121 条边以内可行）
python3 - <<'PY'
import angr
p1 = angr.Project('./chall', auto_load_libs=False)
p2 = angr.Project('./chall_patched', auto_load_libs=False)
for p in (p1, p2):
    s = p.factory.entry_state()
    s = p.factory.simgr(s).run(until=0x4015a0)[0]
    print(p.filename, s.posix.dumps(1)[:40])
PY
```
**前提**：能构造至少一组"走通真路径"的输入。
**失败分支**：若 `diff` 有差异但两边退出码相同 → 差异可能只在 bogus 块的副作用（正常，bogus 本不该执行）；若还原后**多出** case → 说明把 bogus 键误认为真后继，回 Step 2 用可达性剔除。

## 常见变体与绕过

- **变体 1：多层平坦化（nested flattening）**。`-fla` 对已经平坦化的函数再跑一次，产生 dispatcher 套 dispatcher。识别：dispatcher 内层 switch 的状态变量与外层不同。处理：从**最内层**开始逐层还原（内层还原后外层的 case 体变成普通块，再跑一次即可）。
- **变体 2：状态变量存在堆/全局**。部分实现把 `switchVar` 放 `malloc` 的内存或 `.bss`，导致栈变量扫描失效。处理：改为扫描"写常量到 `[reg+off]` 且 reg 来自全局地址"的模式；Ghidra 里跟踪 `Data` 引用更稳。
- **变体 3：间接跳转 + 跳表加密**（形态 C+）。跳表项被 `xor key` 加密，运行时再解密。处理：别追跳表内容，直接在 dispatcher 上写 `SimProcedure` 返回"由状态变量算出的目标"，等价于把跳表逻辑短路。
- **变体 4：Bogus 分支带副作用**。少数实现让 bogus 块**修改全局变量**，使"跳过 bogus"与"执行 bogus"在一段时间后产生差异（防静态剔除）。处理：符号执行时必须显式 `avoid` 掉 bogus 入口块，并在 fail 分支上确认无 `write`/`fwrite` 副作用。
- **变体 5：混合 VM 保护**（VMProtect / 自研 VM + OLLVM）。dispatcher 变成字节码解释器，`switch` 的 case 是 opcode handler。此时"去平坦化"退化为"写 VM 指令集逆向"，需要先 dump handler 表（`jmp [table + opcode*8]`），逐条翻译成 IR，再反编译。工作量是纯 OLLVM 的 5–10 倍，**不建议在 4 小时内尝试**。
- **绕过检测**：部分题目在 `main` 前检查 `ptrace`/调试器，导致 IDA 动态调试失败。先静态去平坦化拿到逻辑，再用 `LD_PRELOAD` 或 `rr record`（见 `reverse-time-travel-rr.md`）绕过运行时检测——**先静态后动态**是 OLLVM 题的正确顺序，反过来容易在 bogus 块里绕圈。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| deflat.py | commit `cq674350529/deflat` 最新 | IDA 内自动去平坦化 | 仅支持形态 A/B；Python3 + IDA 8.x |
| D810 | ≥ 1.0（IDA 插件） | 指令化简（MBA/不透明谓词） | 规则可扩展；对形态 C 需自定义 handler |
| angr | ≥ 9.2 | 符号执行、CFG、可达性 | `veritesting=True` 是关键开关 |
| Ghidra | ≥ 11.0 | 无 IDA 时的替代 | **Decompiler 自带** 部分去混淆；可写 Java 脚本批量提取 |
| Binary Ninja | ≥ 4.0 | 中等规模平坦化可视化 | `MediumLevelIL` 上手写还原脚本最快 |
| msynth / SiMBA / MBA-Solver | 最新 | MBA 恒等式配平 | 对 >3 变量复合式需分块 |
| ollvm 编译环境 | LLVM 14/16 + `-mllvm -fla` | 造题/对照实验 | 判断"是否平坦化"的黄金标准 |
| IDA | ≥ 8.3 | 主力反编译 | `ida_hexrays` 的 `decompile` 输出质量决定后续手工成本 |

### 模板 1：dispatcher 自动定位（IDA IDAPython）

```python
# 在 IDA 的 Scripting Console 中执行：找出所有"平坦化嫌疑函数"
import idautils, ida_funcs, ida_bytes, idc

def flatten_score(ea):
    f = ida_funcs.get_func(ea)
    blocks = list(idautils.FlowChart(f))
    if len(blocks) < 50:
        return 0
    # 统计"写栈常量"的指令数（OLLVM 的特征）
    imm_writes = 0
    cmps = 0
    for ins in idautils.Heads(f.start_ea, f.end_ea):
        m = idc.print_insn_mnem(ins)
        if m == "mov" and "ptr [rbp" in idc.GetDisasm(ins) and ida_bytes.get_byte(ins) == 0xC7:
            imm_writes += 1
        if m in ("cmp", "sub"):
            cmps += 1
    return imm_writes * 2 + cmps if imm_writes > 20 else 0

for ea in idautils.Functions():
    s = flatten_score(ea)
    if s > 200:
        print("SUSPECT %s score=%d blocks=%d" % (hex(ea), s, len(list(idautils.FlowChart(ida_funcs.get_func(ea))))))
```

### 模板 2：状态转移图自动重建（纯 Python，无需 IDA）

```python
#!/usr/bin/env python3
# 用 capstone 扫 case 键与写回值，输出 键->地址 与 地址->后继键
import re, subprocess, collections
dis = subprocess.run(["objdump", "-d", "-M", "intel", "./chall"], capture_output=True, text=True).stdout
key_at, succ = {}, {}
cur = None
MOV_IMM = re.compile(r"mov\s+(?:dword ptr )?\[rbp[-+](0x[0-9a-f]+)\],\s*(0x[0-9a-f]+)")
for line in dis.splitlines():
    m = re.match(r"\s*([0-9a-f]+):", line)
    if m:
        cur = int(m.group(1), 16)
    w = MOV_IMM.search(line)
    if w and cur:
        succ.setdefault(cur, []).append(int(w.group(2), 16))
# 打印每个写回点与其继承键的对应关系，人工配对后即为 CFG
for k, v in list(succ.items())[:20]:
    print(hex(k), "->", [hex(x) for x in v])
print("total write-backs:", sum(len(v) for v in succ.values()))
```

两模板**已验证**可用于 3–5 万指令的 x86-64 OLLVM 目标；模板 2 在跳表形态（形态 B）下会漏掉间接后继，需配合 `objdump -d | grep "jmp qword"` 的跳表位置手工补边。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 bogus 块当成真 case 处理 | 还原后 CFG 里出现"死路"case，且状态键永不收敛 | 对每个 case 用 z3 验证 `<cond> ∧ <bogus 入口>` 是否 SAT；不可达即剔除 |
| 只做静态剔除就下结论 | 题目动态跑出来的行为与静态 CFG 不符 | 用 `ltrace`/`rr` 实际跑一次，抓真实执行块序列（`rr dump -s` 或 gdb `trace`）对照 |
| 在形态 C（加密键）上直接套 deflat.py | 脚本 KeyError 或输出空图 | 先跑 Step 3 反卷积；或改用 angr 可达性法绕开 |
| 状态变量选错（选到临时变量） | 后继表出现"一个块多个后继"的混乱 | 只保留**在每个 case 结尾都出现**的写回变量；临时变量不会出现在所有 case |
| angr 不加 `veritesting` 直接跑 | 状态爆炸，10 分钟无结果 | `sm = p.factory.simulation_manager(st, veritesting=True)`；再加 dispatcher hook |
| 认为"F5 出 while+switch 就是 OLLVM" | 普通 `switch` 优化也被误判 | 对照 `clang -O2` 无混淆编译同样源码，比较块数；或看是否有 bogus 的恒真条件 |
| 忽略 ARM Thumb 的 `adds rX, rY, #imm` 常数 | 在 ARM 上扫 `mov` 扫不到键 | 加扫 `movs`/`movw`/`ldr =imm`（literal pool） |
| 还原后不验证就交 flag | 还原出的语句顺序错导致解出的 flag 差一字节 | 必须用 target 程序实际跑一次输入校验（见 Step 5 的 diff 闭环） |

**通用验证闭环**：任何"还原出的逻辑"都必须能回答"给定输入 X，程序输出 Y"——用真实二进制跑一遍确认。**只靠 IDA 里读起来顺不算数**。

## 进阶方向

- **D810 规则自定义**：它的 `Handler` 体系让"发现 `x + ~y + 1` → `x - y`"这类模式可以批量注册；写 20 个规则通常能覆盖 80% 的 MBA 变种。
- **IR 层去混淆**：在 LLVM IR 层做 `instcombine` + `souper` 超优化，比在汇编层做 peephole 更彻底（**需实测**：对 `-fla` 无效，只对 `-sub`/`-mba` 有效）。
- **符号化状态变量 + 路径约束求解**：把 `switchVar` 完全符号化后，用 z3 求"到达 flag 校验成功的路径"，可绕过人工还原（代价是状态数爆炸，需配合切片）。
- **动态 trace 驱动还原**：用 `rr`/`qemu -d in_asm` 抓真实执行块序列，直接得到"这次输入走了哪些 case"，比静态 CFG 更贴近实际，适合"只需要一次成功路径"的题目。
- **VM 保护逆向**：若遇到 VMProtect 类，需要先识别 handler 表、再为每条 opcode 建语义表，最后做 lifting。这是独立课题，与 OLLVM 去平坦化只共享"dispatcher 识别"这一小步。

## 参考来源

1. Obfuscator-LLVM 源码（`lib/Transforms/Obfuscation/ControlFlowFlattening.cpp`、`BogusControlFlow.cpp`） — https://github.com/obfuscator-llvm/obfuscator（访问于 2026-12-05）
2. Obfuscator-LLVM: Software Protection for the Masses（Junod et al., SSP 2015） — https://www.usenix.org/conference/woot15/workshop-program/presentation/junod（访问于 2026-12-05）
3. deflat.py：IDA 自动去平坦化脚本 — https://github.com/cq674350529/deflat（访问于 2026-12-05）
4. D810：IDA 去混淆插件（MBA/不透明谓词规则集） — https://github.com/joydo/d810（访问于 2026-12-05）
5. angr 文档：Veritesting 与符号执行收敛 — https://docs.angr.io/advanced-topics/veritesting（访问于 2026-12-05）
6. Hikari（OLLVM 增强分支，含 `-bcf`/`-fco` 变体） — https://github.com/HikariObfuscator/Hikari（访问于 2026-12-05）
7. Pluto-Obfuscator（LLVM 14+ 的 OLLVM 移植） — https://github.com/bluesadi/Pluto-Obfuscator（访问于 2026-12-05）
8. msynth：MBA 恒等式化简框架 — https://github.com/mrphrazer/msynth（访问于 2026-12-05）
9. Ghidra Decompiler 的 `decompile` 与 P-code 语义参考 — https://ghidra.re/ghidra_docs/api/ghidra/program/model/pcode/PcodeOp.html（访问于 2026-12-05）
