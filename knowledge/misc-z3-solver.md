---
title: "CTF Misc - Z3 约束求解与逆向建模"
categories: ["misc"]
topics:
  - "位向量/整数/数组理论的选型"
  - "把校验逻辑翻译成约束"
  - "循环展开与内存建模"
  - "超时、unsat core 与多解枚举"
  - "与 angr/Triton 的分工与混合求解"
signals:
  - "反汇编里出现连续的 cmp + jne 且每支只更新一个累加器"
  - "题目附件含 .smt2 文件或脚本里 import z3 但要求输入"
  - "程序把输入逐字节做 xor/add/imul 后与常量表比较"
  - "题面要求「找到满足以下方程的输入」或 serial/license 校验"
  - "迷宫/数独/路径题只给规则不给答案"
  - "校验函数含 crc32/murmur 类移位异或循环"
  - "输入长度固定且运行时间随长度线性增长、无网络交互"
  - "IDA F5 结果里出现大量 << 8 | 与 & 0xff 的字节拼装"
load_when: "目标出现上述信号、需要把校验逻辑转成 SMT 约束或判断该用 Z3 还是 angr 时加载本文"
---

# CTF Misc - Z3 约束求解与逆向建模

> **适用版本**：z3-solver 4.8–4.13（PyPI 包名 `z3-solver`，`from z3 import *`），SMT-LIB 2.6，Python 3.8–3.13
> **最后更新**：2026-12-13
> **覆盖**：理论选型（BV/LIA/Array）、字节级校验翻译、循环展开与内存建模、unsat core 与多解枚举、与 angr/Triton 的分工
> **参考**：Z3 GitHub 仓库、Z3Py API 文档、Programming Z3、SMT-LIB 标准、angr/claripy 文档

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

### 判读信号：看到 X 说明 Y

- 看到反汇编里连续出现 `cmp` + `jne`/`jz`，且每个分支只影响一个字节的累加结果，说明这是「逐字节校验链」，可以整体翻译成位向量等式，不必爆破。
- 看到 `movzx eax, byte ptr [rbp-0x30+rcx]` 紧跟 `xor eax, 0x??` 再 `add`/`imul`，说明每个输入字节独立参与一次可逆运算，约束规模约等于输入长度，Z3 通常在毫秒级解出。
- 看到常量以 `0x12345678` 形式被比较、且该常量由 `mov`+`shl`+`or` 拼装，说明是 32 位分组校验，应把输入按 4 字节切块建成 `BitVec(32)` 而不是 4 个 `BitVec(8)`。
- 看到附件是 `.smt2`/`.smt`，或脚本 `import z3` 却把答案换成 `???`，说明出题人预期就是求解器，只需补全 `(assert ...)` 或用 Z3Py 重写。
- 看到程序把输入映射到二维数组并检查相邻格差值（`grid[i+1]-grid[i]` 在某个集合内），说明是迷宫/路径约束，建模对象是「路径上的每一步」而非输入字节本身。
- 看到 `time()`/`getpid()` 参与运算但校验结果恒定，说明这些量是干扰项，先 `simplify()` 化简把它们消掉，再建约束。
- 看到校验函数里出现两个未知量相乘（`x*y`）或未知除数取模，说明进入非线性算术，纯 `Int` 理论会卡死，应改为定宽 `BitVec` 并显式限定位宽。
- 看到程序对输入先做 SHA-256/MD5 再比较，说明不能用 SMT 反推，必须找哈希之外旁路（长度泄漏、分段比较、提前返回、`strcmp` 短路）。
- 看到 `angr`/`claripy` 已能跑通但求解超时，说明瓶颈在路径爆炸而非约束本身，应改用 Z3 手工建模或对缓冲区做切片。
- 看到校验结果被拆成多个独立输出（每 4 字节打印一次），说明约束可分段解，不必一次性求解全量输入。

### 决策：看到 X → 下一步做什么

- 线性逐字节校验 → 直接写 Z3Py，一个 `BitVec(8)` 数组 + 每条 `s.add(...)`，先不加可打印约束跑一次看是否 `sat`。
- 出现乘法/除法/取模 → 停止用 `Int`，全部换成 `BitVec` 并固定位宽（通常是 `8 * len`），再补 `s.set("timeout", ...)`。
- 循环次数依赖输入 → 先在反汇编里找长度校验点，拿固定上界，再固定展开。
- 查表校验（S-box/CRC 表） → 用 `Array` + `Select`，或把表 dump 成 Python list 在建模时直接索引。
- 一次求解返回 `unsat` → 立刻改用 `assert_and_track` 给每条约束打标签，用 `unsat_core()` 定位被写错的那条。
- 解出多个候选 → 加 `Or([v != m[v] for v in var_list])` 枚举，或用 `Optimize` 求目标函数。
- 校验含哈希/大数分解 → 放弃反推，转去 patch 二进制或找比较前的中间状态。
- 需要「最短/最大」解 → `Optimize()` + `minimize/maximize`，不要用 `Solver` 手写二分。

### 补测清单（按序执行，命中即止）

1. `file` + `checksec` + `strings -n 6`：确认架构、是否 stripped、是否残留 `flag{` 格式串或错误提示。
2. 在 `main` 上交叉引用定位校验函数；若无符号，从 `scanf`/`fgets`/`read` 的返回值使用点回溯。
3. 用 `ltrace`/`strace` 跑一次错误输入，看比较发生在 `strcmp` 还是本地循环（决定能否直接 hook）。
4. 若本地循环：把循环体抄成 Python，用一个已知错误输入单步验证表达式与原程序输出一致。
5. 若 `strcmp`：直接 patch 跳转，或用 `LD_PRELOAD` 覆盖比较函数，不必建模。
6. 若校验在服务端：抓包看是否下发 nonce/时间戳；有则把 nonce 当常量代入，无则建模网络往返。

## 核心知识点

### 理论选型与建模粒度

- SMT-LIB 常用理论：`QF_BV`（无量词位向量）、`QF_LIA`（线性整数）、`QF_NIA`（非线性整数，不可判定）、`QF_AUFBV`（数组+位向量）、`QF_FP`（浮点）。
- CTF 校验逻辑绝大多数落在 `QF_BV`，因为 C 的 `uintN_t` 运算天然是模 2^N 的位向量语义。
- `Int` 适合「计数、索引、坐标」；`BitVec` 适合「寄存器值、CRC、哈希中间态、加密轮输入」。
- 混用 `Int` 与 `BitVec` 会插入 `int2bv`/`bv2int` 转换，性能骤降；`smt.bv.enable_int2bv` 默认关闭。
- 位宽宁宽勿窄，但每加 1 位都会抬高 SAT 难度；已知输入长度时按 `8*len` 建单个大 `BitVec`，再用 `Extract` 取字节。
- 单个 `BitVec('x', 256)` 通常快于 32 个 `BitVec('b0'..'b31', 8)`，后者引入 32 个变量和 31 条 `Concat` 约束。
- 建模顺序：先还原数据流（谁算出什么），再还原控制流；依赖输入的分支要转成 `If(cond, a, b)` 或对两侧分别求解。
- 表驱动校验（AES S-box、CRC 表）用 `Array` + `Select`；表很小（<256 项）时也可在 Python 侧直接把表当常量数组索引。
- `simplify()` 能消掉 `x & 0xff | 0x100` 这类冗余，建模前先化简，再看变量/约束规模决定是否切片。
- 规模经验值：变量 < 2000、约束 < 5000 时 Z3 通常秒级；超出先做「只符号化关键缓冲区」的切片。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 逐字节累加校验 | 循环体里只有一个 8 位累加器 | 建 `BitVec(8)` 数组，逐条等式 |
| 32 位分组校验 | 常量以 4 字节对齐出现 | 建 `BitVec(32)`，`Extract` 还原字节序 |
| CRC/哈希中间态 | 存在移位异或循环 | 展开固定轮数，用 `BitVec` 精确建模 |
| 迷宫/数独 | 约束是「相邻格关系」 | 建模对象改为坐标或路径变量 |
| 非线性方程 | 两个未知量相乘 | 限定 `BitVec` 位宽 + timeout |
| 无法反推 | 出现标准哈希终值 | 转 patch / hook，不建模 |

### 位向量语义与 Python 陷阱

- Z3Py 中 `>>` 是算术右移（`bvashr`），逻辑右移必须写 `LShR(x, n)`，写错会让高位全被符号位污染。
- `==` 返回 `BoolRef` 而不是 `bool`；`if x == y:` 会抛 `Z3Exception: Symbolic expressions cannot be cast to concrete Boolean values`。
- 链式比较 `0 <= x <= 10` 会被 Python 改写成 `(0 <= x) and (x <= 10)`，`and` 对 `BoolRef` 求值同样抛异常，必须写 `And(0 <= x, x <= 10)`。
- 位向量的 `!=` 是「结构不等」，判「值不等」用 `Distinct(x, y)` 或 `Not(x == y)`。
- 除法：`UDiv`/`URem` 无符号，`SDiv`/`SRem` 有符号；SMT-LIB 规定除数为 0 时 `bvudiv x 0` 返回全 1，`bvurem x 0` 返回 x。
- 溢出是自然语义：`BitVec(32)` 在 `0xffffffff` 上 `+ 1` 回绕到 0，不需要额外建模，也不要用 Python 的 `% 2**32` 去模拟（会变成 `Int`）。
- `Extract(hi, lo, x)` 高位参数在前，`Extract(7, 0, x)` 取最低字节；`Concat(a, b)` 把 `a` 放高位。
- `ZeroExt(n, x)`/`SignExt(n, x)` 扩展 n 位；直接和更宽的位向量运算会报位宽不匹配。
- 常量写 `x == 0x41` 时 Z3 自动提升为 `BitVecVal(0x41, x.size())`，但显式写 `BitVecVal(0x41, 8)` 更不容易在位宽变化时出错。
- C 的 `%` 对负数向零截断，而 BitVec 的 `URem` 是全非负语义，移植 C 代码时要先确认 `x` 的符号。
- Z3Py 对 BitVec 的 `<`/`<=` 默认是「有符号比较」；无符号比较必须写 `ULT`/`ULE`，否则 `0x80000000 > 1` 会被判成假。

```python
from z3 import *

x = BitVec('x', 32)                 # 输入的一个 32 位分组
s = Solver()
s.set("timeout", 10000)             # 毫秒；超时返回 unknown 而非 unsat

# 逐字节：把 x 拆成 4 字节，再和常量表比
for i, t in enumerate([0x66, 0x6c, 0x61, 0x67]):
    s.add(Extract(8 * i + 7, 8 * i, x) == t)

# 有符号 / 无符号比较的区别
s.add(ULT(x, BitVecVal(0x1000, 32)))    # 无符号
print(s.check())                          # sat / unsat / unknown
if s.check() == sat:
    print(hex(s.model()[x].as_long()))
```

### 循环展开与内存建模

- 循环次数由输入决定时，先在反汇编找 `strlen`/长度比较，拿到固定上界再展开；盲目展开 256 层会直接超时。
- 展开写法：对状态变量递归赋值，形成 SSA 链，`acc = f(acc, data[i])` 每轮生成一个新表达式。
- CRC32 建模：`crc` 初值 `0xffffffff`，每字节先 `crc ^= b`，再 8 次「右移 + 条件异或多项式 `0xedb88320`」，条件用 `If(crc & 1, poly, 0)`。
- 内存建模：写操作用 `Store(arr, idx, val)`，读用 `Select`；小规模（<1KB）直接在 Python 里逐元素建独立变量更快。
- 越界读必须显式建模：`If(idx < size, Select(arr, idx), 0)`，否则 Z3 会给出物理上不存在、原程序会段错误的「解」。
- 含数组的模型用 `SolverFor("QF_AUFBV")` 让 Z3 自动挑 tactic，比手写 `Then(...)` 稳。
- 循环里的 `break`/`continue` 要扁平化成谓词：把控制流改写成「对每个可能出口分别 `If`」。
- 展开深度与超时强相关：先用小深度验证模型正确（用已知正确输入断言 `sat`），再逐步加深。
- 从 angr 导出的 `claripy` 约束可 `claripy.simplify()` 后 `str()` 得到 SMT-LIB2 文本，再 `z3.parse_smt2_string` 复用到 Z3Py。

```python
# CRC32 单字节展开（poly=0xedb88320），可直接接入 Solver
def crc_byte(crc, b):
    crc = crc ^ ZeroExt(24, b)
    for _ in range(8):
        crc = If(crc & 1 == 1, LShR(crc, 1) ^ BitVecVal(0xedb88320, 32), LShR(crc, 1))
    return crc

crc = BitVecVal(0xffffffff, 32)
for i in range(16):                       # 输入 16 字节，已知长度
    crc = crc_byte(crc, buf[i])
s.add(crc == BitVecVal(0x1a2b3c4d, 32))
```

### 求解器调优与 unsat core

- `s.set("timeout", ms)` 是软超时，返回 `unknown`；不要把它当 `unsat` 处理，两者语义完全不同。
- 纯位向量难例可以改用 tactic 组合：`Then('simplify', 'solve-eqs', 'bit-blast', 'sat')` 直接下沉到 SAT 层。
- `Tactic('qfbv')` 是位向量默认组合；`With(Tactic('smt'), timeout=5000)` 可给 tactic 单独限时。
- `set_param("smt.random_seed", k)` 换随机种子重试，对「差一点就 sat」的难例常有效。
- `s.assert_and_track(expr, "tag")` 给每条约束命名，`s.check() == unsat` 后 `s.unsat_core()` 返回互相矛盾的标签集合。
- `s.assertions()` 打印当前全部约束，用于和反汇编逐条对照。
- `s.to_smt2()` 导出后可用 `z3 -smt2 out.smt2` 命令行复现，便于对比 Python 侧是否写错。
- 先 `simplify(expr)` 再 `add`，能显著减少约束数量；对 `Extract`/`Concat` 链尤其明显。
- 大型拼接等式拆成多条独立等式通常更快，Z3 的传播器对「一变量一等式」最友好。
- 返回 `unknown` 时优先怀疑：非线性乘法、位宽过大、数组未限制索引范围。

```python
from z3 import *
s = Solver()
s.set("unsat_core", True)
a, b = BitVecs('a b', 8)
s.assert_and_track(a + b == 0x10, "sum_ok")
s.assert_and_track(a ^ b == 0x20, "xor_ok")
s.assert_and_track(a == 0x01, "prefix_f")
if s.check() == unsat:
    print(s.unsat_core())     # 打印矛盾标签，定位写错的约束
```

### 多解枚举与结果校验

- 标准 blocking clause：解出一个模型后 `s.add(Or([v != m[v] for v in var_list]))`，循环取下一解。
- 枚举时用 `m.eval(c, model_completion=True)`，否则未出现在约束里的变量取不到值。
- 结果去重：先 `Extract` 有效位再比较，否则仅高位不同的等价解会被当成新解刷屏。
- 解空间过大时加先验：`flag{` 前缀、可打印范围 `0x20..0x7e`、长度上限，能把解数从天文数字压到个位数。
- 求最短解用 `Optimize()`：`opt.minimize(Sum([If(c != 0, 1, 0) for c in buf]))`。
- 拿到的候选必须回原程序验证；Z3 只保证「满足你写的约束」，不保证「你写的约束等于程序语义」。
- 若多个候选都通过，题目通常取字典序最小或含 `flag{` 的那个，可加 `opt.minimize` 或按 `sum(bytes)` 排序。
- 枚举上限要显式设定（例如只取前 32 个解），否则在弱约束下会陷入无限枚举。
- 对比两解只看「有效载荷」部分：指针/填充/对齐字段的差异不代表真解。

### 与 angr / Triton 的分工

- angr 适合「黑盒、路径短、分支少」：给 `find`/`avoid` 地址即可，不必读汇编。
- Z3 手工建模适合「校验逻辑已知、规模大」：路径爆炸在 angr 里是致命伤，而手写约束没有路径概念。
- angr 的 `state.solver.eval(rax)` 底层就是 claripy→Z3，两者可以互换约束：能把 Z3 约束塞回 `state.solver.add()`。
- 动态 trace 工具（Triton）能把每条指令的语义直接累积成约束，适合混淆严重、静态读不动的样本。
- 混合路线：angr 跑到比较点 → `state.solver.constraints` 导出 → 简化 → Z3 求解 → 结果回灌继续执行。
- Z3 建模耗时与人工读汇编耗时往往同量级：路径简单就先用 angr 试探，再决定要不要手写。
- angr 的 `SimulationManager` 在遇到 `scanf`/`read` 时需要 `state.posix.stdin` 注入符号输入，否则 `find` 永远不可达。
- 两者共同的死穴是「不可逆终值比较」：一旦校验只有哈希/加密输出，换 patch 或 hook 才是正解。
- 反例：哈希终值、大整数分解、加密轮函数（未知密钥），任何 SMT 都无能为力，应换思路。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 理论/标准层（SMT-LIB 2.6 的 `QF_BV` 语义、`bvudiv x 0` 等边界行为、`QF_NIA` 的可判定性）｜L2 实现/库层（`z3-solver` 的 PyPI 版本与 `Solver`/`Optimize`/`SolverFor` API、claripy 与 angr 的接口）｜L3 工具/环境层（Python 3.11+ 的整数位数上限、3.13 的 `f_locals` 语义、镜像里的 z3 二进制）｜L4 题型/出题层（逐字节线性校验、CRC 展开、哈希终值三类题在 CTF 里的占比）。
- **L1｜`QF_BV` 的位向量语义**：仍然成立。`bvudiv x 0` 返回全 1、`bvurem x 0` 返回 x、`>>` 默认算术右移、无符号比较必须用 `ULT`/`ULE`，这些是 SMT-LIB 2.6 的规定，与 Z3 主版本无关；正文"位向量语义与 Python 陷阱"里每一条都能用一次 `s.check()` 单独复现。
- **L2｜`z3-solver` 的 PyPI 版本跳跃**：窗口收窄。PyPI 当前已是 5.5.0.0（正文写作时是 4.8–4.13），`Solver`/`Optimize`/`assert_and_track`/`unsat_core` 这些入口仍在，但 tactic 名称、默认 `smt.random_seed` 与 `to_smt2()` 输出细节以 5.x 发布说明为准；脚本开头先 `z3.get_version_string()` 落一行日志，免得上游 5.x 与本地 4.x 的 `unknown` 对不上。
- **L2｜`z3 -smt2` 命令行对拍**：仍然成立。`s.to_smt2()` 导出后 `z3 -smt2 out.smt2` 复跑，是排除 Python 侧写错的最快手段；5.x 解析器仍接受 2.6 语法，若导出里多了注释行，剥掉再喂给旧版 CLI，否则会报语法错并误判成模型有问题。
- **L2｜angr/claripy 与 Z3 的约束互换**：条件可用。`state.solver.constraints` 导出再 `z3.parse_smt2_string` 仍然可行，但 angr 9.2.x 对 Python 3.12/3.13 的支持要到较新的小版本，`unicorn`/`cle` 的轮子在 3.13 上要单独确认；镜像里跑不通就退回手写 Z3 建模，正文的分工判断本身不变。
- **L3｜Python 3.11+ 的 4300 位整数转换上限**：窗口收窄。`as_long()` 之后 `str()`/`print()` 一个超过 4300 位的十进制数会抛 `ValueError`，大位宽 `BitVec` 的模型打印要在开头 `sys.set_int_max_str_digits(0)`，或全程 `hex()`/`sexpr()`；这条与 Z3 无关，是 2022-10 起来的解释器层变化。
- **L3｜Python 3.13 的 `frame.f_locals` 语义（PEP 667）**：窗口收窄。3.13 起 `f_locals` 返回写通快照，靠 `locals()` 回写改变执行的技巧行为随之改变；与本文的关系是"用 trace/调试器读中间值验证模型"的脚本要按新语义改，别把语义差异当成约束写错。
- **L4｜三类题型的现状**：条件可用。逐字节线性校验仍是主力（正文模板可直接用），CRC32/murmur 展开题稳定出现，而"只给哈希终值"的题一律应转 patch 或 hook；2023 年后非线性题变多，但多为可切成 32 位分组的形式，`Int` 乘法且不设 timeout 的写法基本等于卡死。
- **验证**：`python -c "import z3;print(z3.get_version_string())"` 记版本，然后把已知正确输入代入约束应得 `sat` 且模型等于该输入，`len(s.assertions())` 与你逐条翻译的校验点数相等，最后用 `z3 -smt2` 复跑同一约束结果一致，三条都过才算模型可信。

## 攻击链与解题流程

### Step 1：定位校验点

**目的**：确定「比较发生的那一行」以及参与比较的缓冲区，避免把整个程序都符号化。
**命令**：`strings -tx ./chall | grep -iE 'flag|wrong|correct'`，再 `objdump -d -M intel ./chall | grep -n 'call.*strcmp'`；无符号时用 `gdb -batch -ex 'b *main' -ex run -ex 'info functions' ./chall`。
**失败分支**：若找不到 `strcmp`，说明是本地逐字节循环——改用 `ltrace -s 200 ./chall` 观察最后一次库调用，再从 `scanf`/`read` 的返回地址向上找循环。

### Step 2：还原算法语义

**目的**：把汇编/反编译代码抄成可执行的 Python 参考实现，且能用已知输入复现原程序输出。
**命令**：Ghidra 反编译后 `cp` 到编辑器；用 `python3 -c "print(impl(b'AAAA'))"` 与 `echo AAAA | ./chall` 的输出对比。
**失败分支**：若输出对不上，通常是字节序或符号扩展写错——用 gdb 在循环体内 `p/x $eax` 逐轮对照，先只还原 1 轮。

### Step 3：建立约束模型

**目的**：把 Python 参考实现中的关键变量替换成 Z3 表达式，其余保持常量。
**命令**：把 `impl()` 里的 `acc = (acc + b * 0x1f) & 0xff` 改写成 `acc = (acc + ZeroExt(24, buf[i]) * 0x1f) & 0xff`，末尾 `s.add(acc == T)`。
**失败分支**：若 `check()` 返回 `unsat`，立刻用 `assert_and_track` 逐条加约束二分定位；若返回 `unknown`，先把位宽翻倍或全改 `BitVec` 重试。

### Step 4：求解与多解枚举

**目的**：拿到全部满足约束的候选输入，并按可能性排序。
**命令**：`s.check()` 后 `m.eval(c, model_completion=True)` 拼字节；循环加 blocking clause 取前 8 个解。
**失败分支**：若解数过多，加 `And(c >= 0x20, c <= 0x7e)` 与前缀约束；若一个都解不出且确认模型无误，说明校验依赖外部状态（时间/环境），转 Step 2 重新确认。

### Step 5：回验与提交

**目的**：确认候选输入能真正被原程序接受，而不是只满足你写的约束。
**命令**：`printf '%s' "$SOL" | ./chall`，或 `python3 solve.py | nc host port`。
**失败分支**：若程序拒绝，检查是否有二次校验（长度、校验和、`flag{}` 包裹）；用 gdb `watch` 比较点看实际比较值与你模型的差值。

## 常见变体与绕过

- **字节级线性链**：每字节 `xor`/`add` 后与常量表比较；判据是错误输入时只有第一个不匹配字节之后的结果异常，用 Z3 一次解出。
- **32 位分组 + 轮密钥**：每 4 字节做 `x*const + const` 再异或；判据是常量以 `0x9e3779b9` 这类魔数出现，建模时按 32 位分组。
- **CRC 校验**：终值固定、初值固定；判据是循环内出现 `>> 1` 与条件异或，展开方式见上文。
- **查表 S-box**：`table[x & 0xf]` 形式；判据是 `.rodata` 里 256 字节高熵表，用 `Array` 或直接常量列表。
- **迷宫/网格**：输入被解释成方向序列；判据是程序里有 `[i][j]` 二维索引和边界检查，建模对象改为坐标。
- **数独/约束满足**：题目要求填入数字；判据是 81 元素数组 + 行列宫约束，把每个格子建成 `Int(1..9)`。
- **序列号分段校验**：每段独立校验并提前返回；判据是错误时只提示「第 N 段错误」，可分段并行求解。
- **哈希前置**：真正比较的是哈希；判据是出现 `SHA256_Init`/`MD5_Update` 调用，改走长度泄漏或分段比较。
- **反调试干扰**：`ptrace(PTRACE_TRACEME)` 让 gdb 无法附加；判据是 `strace` 显示 `ptrace` 返回 -1，先 patch 掉或 `LD_PRELOAD` 覆盖。
- **浮点比较**：约束落在 `Double`/`Float` 上；判据是 `ucomisd`/`cvtsi2sd` 指令，用 `FP` 理论或转成定点近似。

## 工具与脚本模板

- `pip install z3-solver`：唯一必需依赖，包名带连字符，`import z3` 不带连字符。
- `z3 -smt2 file.smt2`：命令行求解，`(check-sat)` / `(get-model)` 输出可直接 diff。
- `python -m z3`：交互式 REPL，适合快速试表达式化简。
- `SolverFor("QF_BV")` / `SolverFor("QF_AUFBV")`：按理论选求解器，省去手写 tactic。
- `simplify(expr)`：建模前化简，常能砍掉一半约束。
- `Tactics()`：列出全部可用 tactic，`describe_tactics()` 看参数。
- `s.to_smt2()`：导出约束，用于和 IDA 视图逐条对照或提 issue。
- `angr`：`p.factory.call_state(addr, arg)` + `simgr.explore(find=...)`，配合 `state.solver.constraints` 取约束。
- `claripy`：`claripy.BVS('x', 32)`，与 Z3 表达式可互转，angr 内部前端。
- `Triton`：`TritonContext().processing(inst)` 逐指令建符号表达式，`getPathConstraints()` 直接导出。
- `miasm`：` ira`/`symbolic` 模块做中间表示级符号执行，适合混淆样本。
- `gdb` + `pwndbg`：`p/x $eax`、`watch *(int*)0x...`，用于验证模型每一步的中间值。

```python
# deps: pip install z3-solver
# 用途：把「逐字节校验」模板直接落成可跑的求解脚本
from z3 import *

N = 32
buf = [BitVec(f"c{i}", 8) for i in range(N)]
s = Solver()
s.set("timeout", 60000)
s.add(buf[0] == ord("f"), buf[1] == ord("l"), buf[2] == ord("a"), buf[3] == ord("g"))

for c in buf:                                  # 可打印约束，压掉绝大多数无效解
    s.add(And(c >= 0x20, c <= 0x7E))

TARGET = [0x1A, 0x2B, 0x3C, 0x4D]                # 从 .rodata 抄出的常量表
acc = BitVecVal(0, 32)
for i in range(N):
    acc = (acc + ZeroExt(24, buf[i]) * BitVecVal(0x1F, 32)) & 0xFF
    if i % 8 == 7:
        s.add(acc == TARGET[(i // 8) % len(TARGET)])   # 每 8 字节落一次比较

print(s.check())
if s.check() == sat:
    m = s.model()
    print(bytes(m.eval(c, model_completion=True).as_long() for c in buf))
else:
    print("unsat_core:", s.unsat_core())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `Z3Exception: Symbolic expressions cannot be cast to concrete Boolean values` | 对 `BoolRef` 用了 `if`/`and`/`or` | 改用 `And`/`Or`/`Implies`，判 `is_true()` |
| `check()` 返回 `unknown` | 超时或理论超出可判定范围 | 加 timeout 后拆约束，或改 `BitVec` 去掉非线性 |
| `unsat` 但人工核对逻辑正确 | 位宽不匹配触发隐式截断 | 每处 `Extract`/`Concat` 对照位宽，用 `s.assertions()` 打印 |
| 解出的字节不是 ASCII | 未加可打印约束，Z3 优先给出 0 | 显式 `>= 0x20, <= 0x7E` |
| 同一个解被反复枚举 | blocking clause 只 block 了部分变量 | 对全部输入变量做 `Or([v != m[v] ...])` |
| 模型正确但程序拒绝 | 忽略了长度校验或二次校验 | 回 Step 1 找 `strlen` 比较和后续循环 |
| 求解耗时随位宽爆炸 | 单个 `BitVec` 过宽 | 切片成 32 位分组，或先固定已知前缀 |

- 验证：用错误输入跑原程序，把你 Python 参考实现的中间值与之逐轮对照，全部一致才算模型可信。
- 验证：把已知正确输入代入约束，`s.check()` 必须 `sat` 且模型等于该输入，否则模型写错。
- 验证：`s.assertions()` 的条数应与你逐条翻译的校验点数相等，少一条就是漏译。
- 验证：解出的候选跑原程序返回成功（或拿到 flag），才算求解完成，而不是只看 Z3 说 `sat`。
- 验证：同一约束用 `z3 -smt2` 复跑一遍，结果一致才排除 Python 侧副作用。

## 进阶方向

- 对同一份约束分别用 `qfbv`、`bit-blast+sat`、`smt` 三种 tactic 计时，画「变量数-耗时」曲线，确定本机可承受的规模上限。
- 把 CRC32/murmur3 的展开建模与查表建模各写一版，比较约束数与求解时间，验证哪种更适合超长输入。
- 在 angr 中 `state.solver.constraints` 导出后用 `simplify` 降维，量化「路径约束 → 手写约束」的压缩比。
- 用 Triton 对一个无符号混淆样本做全指令符号化，与手工还原的表达式做等价性检查（`Solver` 判 `Not(a == b)` 是否 `unsat`）。
- 研究 `Optimize` 与 `Solver`+二分在「最短输入」问题上的差异，测出何时二分更快。
- 对迷宫类题目尝试「坐标建模」与「方向序列建模」两种编码，比较解空间大小与求解时间。

## 参考来源

- Z3 官方仓库与源码：https://github.com/Z3Prover/z3 （访问于 2026-12-13）
- Z3Py API 参考（类与方法签名）：https://z3prover.github.io/api/html/namespacez3py.html （访问于 2026-12-13）
- Z3 Guide（官方教程，含位向量与数组章节）：https://microsoft.github.io/z3guide/ （访问于 2026-12-13）
- Programming Z3（de Moura 等，系统性讲解建模与 tactic）：https://theory.stanford.edu/~nikolaj/programmingz3.html （访问于 2026-12-13）
- SMT-LIB 标准与理论定义：https://smt-lib.org/ （访问于 2026-12-13）
- angr 官方文档（符号执行与 claripy 约束）：https://docs.angr.io/ （访问于 2026-12-13）
- claripy 仓库（约束构造与化简）：https://github.com/angr/claripy （访问于 2026-12-13）
- Triton 动态符号执行框架：https://github.com/JonathanSalwan/Triton （访问于 2026-12-13）
