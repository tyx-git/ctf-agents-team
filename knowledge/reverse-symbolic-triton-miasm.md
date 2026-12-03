---
title: 符号执行与 IR：Triton / Miasm / Z3
categories:
  - reverse
topics:
  - Triton 符号表达式与路径谓词
  - concolic 执行模型
  - Z3 约束求解与模型提取
  - Miasm IR 与基本块级符号执行
  - 混淆（不透明常量/间接跳转）复原
  - 约束爆炸与路径裁剪
signals:
  - "from triton import TritonContext"
  - "getPathPredicate() / getModel()"
  - "SymbolicExecutionEngine"
  - "from miasm.arch.x86.arch import mn_x86"
  - "IRCFG / new_ircfg()"
  - "z3.Solver() / BitVec"
  - "triton-library / tse 脚本"
load_when: 遇到需要反解输入、绕过多层校验、去除不透明常量或跟随间接跳转时加载，决定用 Triton/Miasm 建模并交给 Z3
---

# 符号执行与 IR：Triton / Miasm / Z3

> **适用版本**：Triton 1.0（doxygen build 1599，1.x API 稳定但函数名随版本微调）、Miasm 0.1.5+、z3-solver 4.12+
> **最后更新**: 2026-12-03
> **覆盖**：Triton 的符号化/路径谓词/求解 API、Miasm 的 dis_engine 与 IR/SymbolicExecutionEngine、Z3 建模细节、concolic 与纯符号的取舍、反混淆技巧
> **参考**：Triton Python API 文档、Triton/Miasm 仓库、Z3 仓库与 z3py 文档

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

**第一信号**

- 脚本里 `TritonContext(ARCH.X86_64)` / `ctx.setArchitecture(...)`——Triton 建模，后面必有 `symbolize*` 与 `getPathPredicate`。
- 出现 `SymbolicExecutionEngine`、`new_ircfg()`、`lifter_model_call`——Miasm 的 IR 级符号执行。
- 直接 `from z3 import Solver, BitVec, sat`——绕过框架手工建模，约束形式通常是"n 个字节等于常量数组"。
- 目标的校验逻辑是"读输入 → 每字节做 xor/add/rol → 与常量表比"——符号求解的标准靶子。
- 循环里带 `(x & 0xff) == 0` 之类的恒真/恒假比较——不透明常量，标准符号执行会被它耗死。

**5 分钟检查清单**

```bash
python3 -c "import triton; print(triton.__version__)"        # 1) 框架可用性
python3 -c "from z3 import *; x=BitVec('x',32); s=Solver(); s.add(x==1); print(s.check(), s.model())"
nm -an target | grep -iE 'check|verify|flag' | head          # 2) 候选函数
```

**现象 → 推断**

| 现象 | 推断 |
| --- | --- |
| 比较双方都在 `.rodata` | 纯静态可解，甚至不用符号执行，直接逆变换 |
| 分支条件依赖输入字节（`cmp [buf+i], 0x41`）| 每字节独立 → 逐字节求解，别整体求解 |
| 出现 `switch` 跳表 / `jmp [rax*8+table]` | 间接跳转，需符号化目标或改用 Miasm IR 遍历 |
| Z3 长时间 `unknown`/超时 | 含非线性（乘法/除法/取模）→ 分段或换 concretization |
| Triton `processing` 返回非 `NO_FAULT` | 指令语义未实现（新 SSE/AVX）→ 手工 hook 或跳过 |

## 核心知识点

### 2.1 Triton 对象模型（已验证，按 1.0 doxygen）

入口 `TritonContext(ARCH.X86_64)` 或 `ctx.setArchitecture(ARCH.AARCH64)`（必须先于其他调用）。上下文挂着四本账：**符号变量**（`newSymbolicVariable(size, alias)`）、**符号表达式**（`newSymbolicExpression(ast, comment)`、`getSymbolicExpressions()`）、**符号内存/寄存器映射**（`getSymbolicRegisters()`、`getSymbolicMemory(addr)`）、**路径谓词**（`getPathPredicate()`、`getPathConstraints()`）。AST 由 `ctx.getAstContext()` 构造；`getRegisterAst(reg)`/`getMemoryAst(mem)` 取某状态点的 SSA 形式 AST。

符号化三件套：`symbolizeRegister(reg, "alias")`、`symbolizeMemory(mem, "alias")`、`symbolizeExpression(symExprId, size, alias)`——都返回 `SymbolicVariable`；反向操作用 `concretizeRegister`/`concretizeMemory`/`concretizeAllMemory()`。

### 2.2 指令处理循环（已验证 API，拼装方式需实测）

`ctx.disassembly(addr)` 反汇编一个基本块，`ctx.disassembly(addr, count)` 返回 `Instruction` 列表，`ctx.processing(inst)` 执行语义并更新全部账本（返回 `EXCEPTION.NO_FAULT` 表示支持），`ctx.buildSemantics(inst)` 只建模不执行。典型 concolic 循环：

```python
from triton import TritonContext, ARCH, Instruction, EXCEPTION
ctx = TritonContext(ARCH.X86_64)
ctx.setConcreteMemoryAreaValue(BASE, code)          # 代码
ctx.setConcreteMemoryAreaValue(BUF, b"A" * N)       # 输入的具体值（concolic 起点）
ctx.symbolizeRegister(ctx.registers.rdi, "buf")     # rdi 变符号变量
pc = BASE
while pc < BASE + 0x300 and steps < LIMIT:
    inst = Instruction(pc, ctx.getConcreteMemoryAreaValue(pc, 16))  # 需实测构造签名
    if ctx.processing(inst) != EXCEPTION.NO_FAULT: break
    pc = ctx.getConcreteRegisterValue(ctx.registers.rip)           # 跟随实际路径
```
读回：`getSymbolicRegister(reg)`、`getConcreteRegisterValue(reg)`、`getConcreteMemoryAreaValue(addr, size)`、`getSymbolicMemory(addr)`。注意 `setConcrete*` 会让具体态与符号态失同步，之后要 `concretize*` 或重设。

### 2.3 路径谓词与求解（已验证）

`getPathPredicate()` 返回所有已走分支的合取 AST；`getPathConstraints()` 返回 `PathConstraint` 列表（含源地址与分支方向）；`pushPathConstraint(ast, comment)` / `popPathConstraint()` 手工切路径；`getPredicatesToReachAddress(addr)` 求到达某地址所需谓词（靶向分析关键）。求解：

```python
from triton import SOLVER
ctx.setSolver(SOLVER.Z3); ctx.setSolverTimeout(20000); ctx.setSolverMemoryLimit(2048)
node = ctx.getPathPredicate()
if ctx.isSat(node):
    model = ctx.getModel(node)                       # {symVarId: SolverModel}
    print({ctx.getSymbolicVariable(k).getName(): v.getValue() for k, v in model.items()})
models = ctx.getModels(node, 5)                      # 多解，适合枚举候选
```

`getModel` 的 `status=True` 会一并返回 `SOLVER_STATE` 与耗时；遇到 `unknown` 先看是不是超时，再考虑拆约束（逐字节求解）。

### 2.4 表达式化简与反混淆（已验证）

- `ctx.simplify(node, solver=False, llvm=False)`：跑注册的化简回调；`solver=True` 借当前求解器化简；`llvm=True` 用 LLVM instcombine（对代数混淆很有效）。
- `ctx.synthesize(node, constant=True, subexpr=True, opaque=True)`：**不透明常量合成**，把恒真式直接算成常量，专治 MBA/不透明谓词。
- `ctx.sliceExpressions(expr)`：从结果反向切片，找出参与最终比较的表达式，比读整条路径省事。
- `ctx.liftToSMT(expr, assert_=True)` / `liftToPython` / `liftToLLVM` / `liftToDot`：导出给外部求解器或人工看（`icomment=True` 带源码注释）。
- 污点：`taintRegister`/`isRegisterTainted`/`getTaintedRegisters`，快速判定"这个比较是否真的依赖输入"。

### 2.5 Miasm：IR 与基本块级符号执行（已验证，来自官方示例）

Miasm 走"手写汇编字符串 → 组件 → 反汇编块 → 提升 IR → 符号执行"路线：

```python
from miasm.arch.x86.arch import mn_x86
from miasm.core.locationdb import LocationDB
from miasm.core.bin_stream import bin_stream_str
from miasm.ir.symbexec import SymbolicExecutionEngine
loc_db = LocationDB()
machine = mn_x86                                     # Machine("x86_32") 等价
cont = Container.from_string(b"\x90", loc_db=loc_db)  # 或 bin_stream
mdis = machine.dis_engine(cont.bin_stream, loc_db=loc_db)
lifter = machine.lifter_model_call(mdis.loc_db)      # call 约定（区分 x86_16/32/64）
ir_arch = lifter.ircfg                               # 用 new_ircfg() 得空 IRCFG
symb = SymbolicExecutionEngine(lifter)
symb.run_at(ircfg, START_ADDR)                       # 沿 IR 走
symb.dump(mems=False)                                # 打印寄存器符号值
```

与 Triton 的分工：Triton 有原生执行引擎 + 求解器绑定，适合"真跑一遍再收约束"；Miasm 强在**不依赖 CPU 模拟器**地把任意基本块提升成 SSA 形式 IR（`ExprMem`/`ExprAff`），适合静态枚举 dispatcher 的 `switch` 目标、把 handler 块拼成可读表达式。`LocationDB` 保存符号名到地址的映射，所以能 `dis_block(addr)` 按名字定位。

## 攻击链与解题流程

**Step 1 圈定校验函数**（前提：有可疑字符串或长度常量）
`strings -tx` 定位 `wrong/flag` 串 → 找 xref → 确认函数边界。失败分支：无字符串 → 从 `read/fgets/scanf` 返回缓冲找 xref。

**Step 2 判"逐字节独立"还是"全局耦合"**（前提：看过校验循环）
逐字节独立（`buf[i]` 只与常量/固定表相关）→ 写逆变换或按字节用 Z3 求解；全局耦合（哈希/CRC/整体运算）→ 才需要 concolic 全路径。判据：循环体里是否跨迭代累积（`sum`、`h`）。

**Step 3 建立符号模型**（前提：确定指令集与装载基址）
Triton `setConcreteMemoryAreaValue(BASE, code)`，输入缓冲先给具体值（全 `A`），再 `symbolizeRegister`/按字节 `symbolizeMemory`。失败分支：`processing` 报错 → 换 Qiling/Unicorn 执行 + 手工收约束，或用 Miasm IR 读语义。

**Step 4 concolic 走到比较点**（前提：知道目标地址）：`getPredicatesToReachAddress(target)` 直接求和目标交界所需谓词，避免从头单步。

**Step 5 收约束并求解**（前提：约束里无无法建模的间接依赖）：`ctx.getModel(ctx.getPathPredicate())` 或 `getModels(node, 8)`。失败分支：`unknown`/超时 → 先 `simplify(node, llvm=True)`，仍不行按字节切分逐段 `isSat` 试探。

**Step 6 回灌验证**（前提：拿到候选解）：把解拼回输入缓冲，用真实二进制或 Qiling 跑一遍，输出必须是成功标志。失败分支：通了校验但没 flag → 存在第二段校验，回到 Step 1 用"通过后的新字符串"再找 xref。

## 常见变体与绕过

- **路径爆炸**：只对"依赖输入"的分支建约束（用 Triton 污点 API 判定），其余按具体值走。
- **不透明常量**：`synthesize(opaque=True)` 或 `simplify(llvm=True)` 消掉；依赖全局变量时先把全局 concretize。
- **MBA（混合布尔算术）**：`simplify` 后应回到单一变量；不行就上 LLVM `-instcombine`。
- **间接跳转/跳表**：Triton 先符号化目标再 `getPredicatesToReachAddress`；Miasm 更适合枚举 `switch` 目标静态拼接。
- **非线性（乘除、取模）**：Z3 代价高；工程量最小的是逐字节爆破 + 局部求解。
- **反符号执行**：读 `rdtsc`/`cpuid`/`getpid`，或埋依赖环境的分支；把这些 concretize 成固定值再继续。

## 工具与脚本模板

**Triton + Z3：从路径谓词解出输入（需实测：`Instruction` 构造签名随版本变化）**

```python
from triton import TritonContext, ARCH, Instruction, EXCEPTION, SOLVER
code = open("check.bin", "rb").read()                # 单独抽出的校验函数
BASE, BUF, N = 0x400000, 0x500000, 16
ctx = TritonContext(ARCH.X86_64)
ctx.setSolver(SOLVER.Z3); ctx.setSolverTimeout(30000)
ctx.setConcreteMemoryAreaValue(BASE, code)
ctx.setConcreteMemoryAreaValue(BUF, b"A" * N)
ctx.symbolizeRegister(ctx.registers.rdi, "buf")      # rdi 指向输入
pc, steps = BASE, 0
while steps < 5000 and BASE <= pc < BASE + len(code):
    inst = Instruction(pc, ctx.getConcreteMemoryAreaValue(pc, 16))
    if ctx.processing(inst) != EXCEPTION.NO_FAULT:
        print("unsupported insn @", hex(pc)); break
    pc = ctx.getConcreteRegisterValue(ctx.registers.rip); steps += 1
node = ctx.getPathPredicate()
print("constraints:", ctx.getPathPredicateSize(), "sat:", ctx.isSat(node))
if ctx.isSat(node):
    for k, v in ctx.getModel(node).items():
        print(ctx.getSymbolicVariable(k).getName(), "=", hex(v.getValue()))
```

**不透明常量 / 化简（需实测：AST 构造器名随版本）**

```python
from triton import TritonContext, ARCH
ctx = TritonContext(ARCH.X86_64)
node = ctx.getSymbolicRegister(ctx.registers.rax).getAst()   # 取真实表达式，别手工拼
print(ctx.liftToPython(ctx.simplify(node, solver=True)))     # 代数化简
print(ctx.liftToSMT(ctx.synthesize(node, constant=True, opaque=True), assert_=True))
print(len(ctx.sliceExpressions(ctx.getSymbolicRegister(ctx.registers.rax))))  # 反向切片条数
```

**Miasm：把基本块提升成 IR 并符号执行（需实测）**

```python
from miasm.arch.x86.arch import mn_x86
from miasm.core.locationdb import LocationDB
from miasm.core.bin_stream import bin_stream_str
from miasm.ir.symbexec import SymbolicExecutionEngine
mdis = mn_x86.dis_engine(bin_stream_str(b"\x31\xc0\x40\xc3"), loc_db=LocationDB())
blk = mdis.dis_block(0)                    # xor eax,eax; inc eax; ret
lifter = mn_x86.lifter_model_call(mdis.loc_db); ircfg = lifter.new_ircfg()
lifter.add_asmblock_to_ircfg(blk, ircfg)
SymbolicExecutionEngine(lifter).run_at(ircfg, 0)   # dump(mems=False) 看 eax 表达式
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 忘记 `setArchitecture` / 用错 ARCH | 语义全错或直接抛异常 | 入口第一件事设架构，打印 `ctx.getArchitecture()` |
| 把整段校验一次性符号化 | 约束爆炸，Z3 超时 | 先按字节独立性拆解；用污点判断依赖 |
| `setConcreteMemoryValue` 后继续符号推理 | 符号态与具体态失同步 | 状态混乱时 `concretizeAllMemory()` 重来 |
| 路径谓词包含未走到的分支 | 解出的输入不通 | 用 `getPathConstraints()` 核对每条来源地址 |
| 忽略调用约定（rdi 还是栈传参）| 符号化错变量，解出垃圾 | 反汇编入口看参数寄存器；x86 32 位默认栈传参 |
| 解出单解就收工 | 可能只是"能过第一层" | `getModels(node, n)` 多解 + 回灌真实程序 |

**确认假设**：把"这就是最终校验"当假设——解出的输入回灌必须输出成功标志；把"逐字节独立"当假设——用两段不同候选验证是否互相影响。Triton 结果的**唯一可信验证**是真实执行（不是 Z3 的 `sat`）。

## 进阶方向

- 用 `getPredicatesToReachAddress` 做靶向求解，跳过无关分支，把单次求解从分钟级压到秒级。
- 把 Triton 的符号 trace `liftToSMT` 交给 cvc5/Boolector，比较不同求解器在非线性上的表现。
- 用 Miasm IR + 自写 dispatcher 识别，还原 CFF（控制流平坦化）的原始块顺序。

## 参考来源

- [Triton Python API: TritonContext](https://triton-library.github.io/documentation/doxygen/py_TritonContext_page.html) — 访问于 2026-12-03
- [JonathanSalwan/Triton](https://github.com/JonathanSalwan/Triton) — 访问于 2026-12-03
- [Triton 文档站](https://triton-library.github.io/) — 访问于 2026-12-03
- [cea-sec/miasm](https://github.com/cea-sec/miasm) — 访问于 2026-12-03
- [Miasm 官方 blog（IR 与符号执行示例）](https://miasm.re/blog/) — 访问于 2026-12-03
- [Z3Prover/z3](https://github.com/Z3Prover/z3) — 访问于 2026-12-03
- [z3py API 文档](https://z3prover.github.io/api/html/namespacez3py.html) — 访问于 2026-12-03
