---
title: CTF Reverse - Hex-Rays Microcode 与反混淆自动化
categories:
  - reverse
topics:
  - ida_hexrays 接口
  - mba_t / minsn_t / mop_t 结构
  - 微码遍历与 patch
  - maturity 阶段选择
  - D810 与 gooMBA 原理
  - Ghidra P-code 对照
signals:
  - ida_hexrays
  - mba_t
  - minsn_t
  - MMAT_GLBOPT
  - d810 / goomba
  - P-code
  - 控制流平坦化
load_when: 需要批量改写 Hex-Rays 反编译结果、编写 IDA 反混淆插件，或遇到 MBA/不透明谓词/平坦化混淆时使用。
---

# CTF Reverse - Hex-Rays Microcode 与反混淆自动化

> **适用版本**: IDA 8.3–9.2（Hex-Rays SDK）、D810-ng、gooMBA、Ghidra 11.x + PyGhidra
> **最后更新**: 2026-11-29
> **覆盖**: microcode/ctree 两套 IR、mba_t/mblock_t/minsn_t/mop_t/lvar_t、maturity 与回调、patch 示例、D810/gooMBA/SATURN 原理、Ghidra P-code
> **参考**: ida_hexrays SDK 文档、D810-ng 与 gooMBA 仓库、SATURN 论文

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

### 第一信号

- 反编译结果里满是 `(a & b) + (a | b)`、`(x ^ y) - 2 * (x & y)` 这类恒等式，但源码显然不该这么写。
- 函数体是一大片 `while(1) { switch(state) {...} }`，`state` 只做常量赋值，典型控制流平坦化。
- 伪代码里有大量恒真/恒假分支（`if ((x*x - x) % 2 == 0)`），不透明谓词。
- 反编译命令窗口出现 `Decompilation failed`、`call analysis failed`，但反汇编正常。
- 你已经写好 IDA 脚本，需要的不再是"看代码"，而是"改 Hex-Rays 的输出"。
- 题目附件带 `.idb/.i64`、`d810` 配置或 `plugins/` 目录。

### 5 分钟检查清单

```python
# IDA 中：确认 microcode 可获取
import ida_hexrays, ida_funcs, ida_kernwin
f = ida_funcs.get_func(ida_kernwin.get_screen_ea())
mba = ida_hexrays.gen_microcode(ida_hexrays.mba_ranges_t(f), None, [], 0,
                                ida_hexrays.MMAT_GLBOPT3)
print(mba.qty, mba.maturity)
```

> IDA 8.x+ 需 Python 3.10+；7.x 签名不同，不能直接搬用；以 SDK 的 ida_hexrays.py 为准

判断顺序：先看是否有 `ida_hexrays` 可用 → 再看目标是否能 `gen_microcode` → 最后才选 maturity 阶段动手。

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 表达式巨大但结构清晰 | MBA 混淆 | 用 gooMBA/D810 先跑一遍 |
| 循环里只有 dispatcher | 控制流平坦化 | 找 state 变量与 switch，用 unflattener |
| 大量 `m_ijmp`/`m_icall` | 间接跳转/调用混淆 | D810 的 IndirectResolver，或手工恢复目标 |
| `mba.qty` 很大且块内指令少 | 块被切碎 | 先 BlockMerger/JumpFixer |
| patch 后 IDA 崩溃 | 微码破坏了一致性 | 回到回调、在更早 maturity 改、改完 rebuild |
| 伪代码对但反汇编不对 | 只改了 ctree | ctree 只影响输出，需改 microcode 才有语义 |

## 核心知识点

### 1. 两套 IR：microcode 与 ctree

- **microcode**：贴近指令的 IR，`mba_t` = 整函数微码，`mblock_t` = 基本块，`minsn_t` = 指令，`mop_t` = 操作数；**只有这一层影响语义**。
- **ctree**：输出的表达式树（`cfunc_t`/`cinsn_t`/`cexpr_t`），改它只改"打印的 C 代码"，不动反汇编/重打包。
- `cfunc_t.mba` 指向该函数微码；`mba_t.maturity` 是当前成熟度。

| maturity | 值 | 含义 | 适合做什么 |
| --- | --- | --- | --- |
| `MMAT_GENERATED` | 1 | 刚生成 | 极少用 |
| `MMAT_PREOPTIMIZED` | 2 | 预优化 | 局部模式匹配（易膨胀） |
| `MMAT_LOCOPT` | 3 | 局部优化后 | 大多数规则的默认点 |
| `MMAT_CALLS` | 4 | 调用分析后 | 参数/调用相关 |
| `MMAT_GLBOPT1/2/3` | 5/6/7 | 全局优化 | 平坦化、跨块常量 |
| `MMAT_LVARS` | 8 | 已分配局部变量 | 最后阶段，**不要在此改指令** |

### 2. 核心类与常用成员

`mba_t`：`qty`（块数）、`get_mblock(n)`、`natural`（块序）、`vars`（局部变量）、`maturity`、`build_graph()`、`optimize_local(blk)`、`optimize_global()`。

`mblock_t`：`head`/`tail`、`start`/`end`、`type`（`BLT_STOP`/`BLT_1WAY`/`BLT_2WAY`/`BLT_NWAY`）、`nsucc`/`npred`、`succ(n)`/`pred(n)`、`for_all_insns(visitor)`、`insert_into_block(ni, pos)`、`remove_insn(ins)`。

`minsn_t`：`opcode`（`m_mov`/`m_add`/`m_sub`/`m_mul`/`m_and`/`m_or`/`m_xor`/`m_shl`/`m_ldx`/`m_stx`/`m_call`/`m_icall`/`m_jtbl`/`m_jcnd`/`m_ret`/`m_nop` 等）、`l`/`r`/`d`（三个 `mop_t`）、`ea`、`next`/`prev`、`is_assert()`、`equal_mops()`。

`mop_t`：`t`（类型）、`size`、`r`（寄存器）、`nnn`（常量）、`g`（全局）、`s`（栈）、`l`（局部）、`is_reg()`、`is_const()`；类型常量 `mop_z`(空)/`mop_r`/`mop_n`/`mop_S`/`mop_v`/`mop_b`/`mop_f`/`mop_l`/`mop_a`/`mop_h`/`mop_str`/`mop_c`/`mop_fn`/`mop_p`/`mop_sc`。

`lvar_t`：`name`、`type`、`location`、`defea`、`width`、`is_stk_var()`、`is_reg_var()`、`set_lvar_type()`。

### 3. 生成与遍历

- `decompile(ea)` 返回 `cfuncptr_t`，最省事但不可控成熟度；`gen_microcode(ranges, hf, retlist, flags, reqmat)` 直接拿指定 maturity 的 `mba_t`，适合脚本化。
- 插件式拦截用 `install_hexrays_callback(cb)`，事件含 `hxe_maturity`/`hxe_print_func`/`hxe_func_printed`/`hxe_open_pseudocode`/`hxe_create_hint`；`hxe_maturity` 的 maturity 是 ctree 成熟度，判断微码阶段要读 `cfunc.mba.maturity`（枚举不同，需实测确认）。
- 遍历：单块 `blk.for_all_insns(visitor)`，全部块 `for i in range(mba.qty): ...`；只想改打印文本用 `ctree_visitor_t.visit_expr` + `apply_to(cfunc.body)`，不碰微码最安全。

### 4. patch 微码的规则

1. 在 `MMAT_LOCOPT` 或 `MMAT_GLBOPT1` 动手，别到 `MMAT_LVARS` 之后改结构。
2. 保持操作数 `size` 一致；改 opcode 前确认 `l`/`r` 的类型匹配。
3. 新增指令用 `insert_into_block`，删除用 `remove_insn`；改完调 `mba.build_graph()` 或 `optimize_local(blk)`。
4. 不确定时宁可"改 operand"也不"改块结构"，块结构错了极难恢复。
5. 每次改完立刻打印 `mba` 或强制重新反编译验证，别攒一批再验证。

### 5. D810 与 gooMBA

- **D810-ng**：IDA 插件，反编译时按 maturity 触发规则改微码，`Ctrl-Shift-D` 开配置 GUI；规则类别含 MBA（Add/Sub/Mul/And/Or/Xor/Bnot/Neg/Mov）、Hacker's Delight、O-LLVM、常量折叠、不透明谓词 `Pred*`、`factor`、`chain`、Z3、peephole、Hodur(PlugX)，DSL 由 Z3 验证 soundness：

```python
class X(D: VerifiableRule):
    PATTERN = (x | y) - (x & y)
    REPLACEMENT = x ^ y
```

- unflattener 家族：`Unflattener`（O-LLVM）、`UnflattenerSwitchCase`（Tigress，`m_jtbl`）、`UnflattenerTigressIndirect`（`m_ijmp`，需 goto_table_info）、`HodurUnflattener`、`BadWhileLoop`（Approov）、`UnflattenerFakeJump`、`SingleIterationLoopUnflattener`。
- flow 优化：`BlockMerger`、`JumpFixer`、`GlobalConstantInliner`、`IndirectCallResolver`（`m_icall`）、`IndirectBranchResolver`。
- 默认只跑 maturity 3/4/5；`MMAT_PREOPTIMIZED`(2) 会让表达式膨胀、IDA 卡死（只有显式声明 2 的 MBA 规则才在 2 跑）；仅 IDA 9+/Python 3.10+，LGPLv3，**规则写错会把微码改坏、IDA 直接崩**，先在副本上试。

- **gooMBA**：Hex-Rays 官方插件，专注 MBA（含不透明谓词）化简，处理符号扩展并用 z3 验证；`goomba.cfg` 配 timeout/超时行为/自动运行，非线性 MBA 用 fingerprint oracle（msynth 语法生成候选，官方提供预计算 oracle）。IDA 8.3 起内置，8.2 需单装。

### 6. Ghidra P-code / HighFunction 对照

| 概念 | Hex-Rays | Ghidra |
| --- | --- | --- |
| 函数级 IR | `mba_t` | `HighFunction` |
| 基本块 | `mblock_t` | `BlockGraph.BasicBlock` |
| 指令 | `minsn_t` | `PcodeOp` |
| 操作数 | `mop_t` | `Varnode` |
| 成熟度 | `MMAT_*` | 无直接对应，按 pass 阶段 |
| 反编译入口 | `decompile` / `gen_microcode` | `DecompInterface.decompileFunction` |

- Ghidra 里 `HighFunction.getPcodeOps()` 遍历，`PcodeOp.getOpcode()` 是 `PcodeOp.INT_ADD` 这类常量。
- Ghidra 的 pcode 是"每条指令展开"，比 Hex-Rays 微码更底层，MBA 模式匹配要自己做 def-use。
- 交叉验证：同一函数在 IDA 和 Ghidra 各化简一次，结果一致才可信。

## 攻击链与解题流程

### Step 1：定位混淆层

```text
1) 先跑一次原始反编译存档做基线；2) 统计 `&`/`|`/`^`/`+`/`-` 比例与 `while(1)+switch` 是否存在；3) 看 `m_ijmp`/`m_icall`/`m_jtbl` 数量；4) 确认混淆是编译期（O-LLVM/Tigress）还是运行期（VMP）。
```

失败分支：伪代码根本出不来 → 先解决反编译失败（栈分析、call 分析），别急着上反混淆。

### Step 2：选 maturity 与工具

- 纯 MBA：先 gooMBA（z3 保证 soundness），再用 D810 的 MBA 规则补漏。
- 平坦化：D810 的 `Unflattener` 系列，按 O-LLVM/Tigress/Hodur 选具体 unflattener。
- 间接跳转：`IndirectBranchResolver`，需先恢复跳转表。
- 自研规则：`gen_microcode(..., MMAT_GLBOPT1)` + 自定义 visitor。

### Step 3：写最小 patch 并验证

```python
import ida_hexrays, ida_funcs

def visitor(ins, blk):
    # x + 0  ->  x
    if ins.opcode == ida_hexrays.m_add and ins.r.t == ida_hexrays.mop_n:
        if ins.r.nnn.value == 0 and ins.l.size == ins.d.size:
            ins.opcode = ida_hexrays.m_mov
            ins.r.t = ida_hexrays.mop_z      # 清空右操作数
            return 1
    return 0

f = ida_funcs.get_func(here())
mba = ida_hexrays.gen_microcode(ida_hexrays.mba_ranges_t(f), None, [], 0,
                                ida_hexrays.MMAT_LOCOPT)
for i in range(mba.qty):
    blk = mba.get_mblock(i)
    ins = blk.head
    while ins:
        nxt = ins.next
        visitor(ins, blk)
        ins = nxt
mba.build_graph()
```

注意：直接赋 `ins.opcode`/`ins.r.t` 在不同 IDA 版本上可写性不同（部分字段是只读属性），**需实测**；不可写就 `insert_into_block` 新建 `minsn_t` 再 `remove_insn` 旧的。

### Step 4：插件化与批量

```python
class Hook(ida_hexrays.Hexrays_Hooks):
    def maturity(self, cfp, mat):
        mba = cfp.mba
        if mba and mba.maturity == ida_hexrays.MMAT_LOCOPT:
            self.process(mba)
Hook().hook()
```

- 用 `Hexrays_Hooks` 子类比裸 `install_hexrays_callback` 清晰；但不同版本钩子方法名不同，**以 SDK 的 `ida_hexrays.py` 为准**。
- 批量脚本建议 `idat -A -S"script.py"` 无头跑，把结果写日志，而不是在 GUI 里点。

### Step 5：验证化简正确性

- 用 z3/穷举：对小位宽（8/16 位）穷举所有输入，比较化简前后表达式。
- 用原始二进制做差分：patch 前后在同一输入下返回值必须一致。
- D810 的规则自带 Z3 验证；自研规则一定要自己验，不能"看起来对"。

## 常见变体与绕过

- **MBA 变体**：多层嵌套 `(a^b)+2*(a&b)`、混入移位/取反、带符号扩展的 32→64 位。
- **不透明谓词**：`x*(x+1)%2==0`、`(x>>31)|1`、基于指针地址的恒真条件。
- **控制流平坦化**：O-LLVM（dispatcher 用 switch）、Tigress（多态 switch/间接跳转）、Hodur（PlugX 家族）。
- **间接调用/跳转**：目标在运行时计算，静态只能恢复跳转表。
- **反 D810 检测**：检测 IDA 窗口/插件目录、检测 microcode 被改导致的异常。
- **IDA 版本差异**：7.x 的 API 与 9.x 差别大，网上脚本多数只适配 8.x+，拿到脚本先看版本。
- **Ghidra-only 环境**：没有 Hex-Rays 时，用 Ghidra 的 pcode + 自写 pass，别指望直接套 D810。

## 工具与脚本模板

### 打印函数的 microcode 结构

```python
import ida_hexrays, ida_funcs
f = ida_funcs.get_func(here())
mba = ida_hexrays.gen_microcode(ida_hexrays.mba_ranges_t(f), None, [], 0,
                                ida_hexrays.MMAT_GLBOPT1)
print("blocks=%d maturity=%d vars=%d" % (mba.qty, mba.maturity, len(mba.vars)))
for i in range(mba.qty):
    blk = mba.get_mblock(i)
    print("BLK %d type=%d start=%x" % (i, blk.type, blk.start))
    ins = blk.head
    while ins:
        print("  ea=%x op=%d" % (ins.ea, ins.opcode))
        ins = ins.next
```

### 用 ctree 改伪代码（安全）

```python
import ida_hexrays
class V(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        super().__init__(ida_hexrays.CV_FAST)
    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_add and e.y.is_const():
            if e.y.get_const() == 0:
                e.replace(e.x)      # x + 0 -> x
        return 0
cf = ida_hexrays.decompile(here())
V().apply_to(cf.body)
cf.print_func()
```

`ctree` 的 `replace`/`op` 字段同样有版本差异，**需实测**。穷举验证的思路：对 8/16 位输入遍历全部组合，`((x|y)-(x&y)) & 0xff == (x^y) & 0xff` 恒成立才认为规则 sound。

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 在 `MMAT_LVARS` 后改指令 | 崩溃/伪代码错乱 | 只改 operand，或改在 LOCOPT/GLBOPT |
| 改 opcode 但没改 size | 断言失败、IDA 崩 | 比较 `l.size`/`d.size` |
| 只改 ctree 就以为改了程序 | 重打包/反汇编不变 | 用 microcode patch 才影响语义 |
| 规则没证明就上线 | 算错结果 | 8/16 位穷举或 z3 验证 |
| 一次改很多块 | 定位不了崩点 | 一块一块改、每步重编译 |
| 混用 IDA 7/8/9 脚本 | 直接报属性错误 | 先打印 `ida_hexrays.__file__` 与版本 |
| D810 规则 maturity 写 2 | 表达式膨胀、卡死 | 按文档只在需要时用 2 |

确认假设：先在**副本** database 上改，每步 decompile 一次，能复现"改前/改后"等价性再进正式库。

## 进阶方向

- 用 z3/gooMBA oracle 做 MBA 化简流水线。
- 平坦化恢复：从 `m_jtbl`/`m_ijmp` 重建真实 CFG；符号执行（angr 导出微码）求约束。
- 自研 D810 规则适配题目私有混淆器（Hodur/PlugX 变种），结果写回 `.i64`。
- Ghidra P-code 与 Hex-Rays 微码做跨工具等价性对比。

## 参考来源

- [ida_hexrays SDK 速查（IDA Pro MCP skills 文档）](https://raw.githubusercontent.com/mrexodia/ida-pro-mcp/main/skills/idapython/docs/ida_hexrays.md) — 访问于 2026-11-29
- [D810-ng README](https://raw.githubusercontent.com/w00tzenheimer/d810-ng/main/README.md) — 访问于 2026-11-29
- [gooMBA README（HexRaysSA）](https://raw.githubusercontent.com/HexRaysSA/goomba/main/README.md) — 访问于 2026-11-29
- [SATURN 论文（基于 LLVM 的去混淆框架）](https://doi.org/10.1145/3338503.3357721) — 访问于 2026-11-29
- [Hex-Rays 反编译器](https://hex-rays.com/decompiler/) — 访问于 2026-11-29
- [Ghidra README](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/README.md) — 访问于 2026-11-29
- [O-LLVM 混淆器 README](https://raw.githubusercontent.com/obfuscator-llvm/obfuscator/master/README.md) — 访问于 2026-11-29
- [Tigress 混淆器](https://tigress.wtf/) — 访问于 2026-11-29
