---
title: 用 Z3 求解 crackme：约束建模与符号执行
categories: ["reverse"]
topics: ["Z3 BitVec 建模", "循环展开", "angr 符号执行", "注册机复原"]
signals: ["z3", "angr", "crackme", "bitvec", "symbolic execution", "keygen", "constraint"]
load_when: 遇到逐字节/逐字符校验、魔改加密算法、需要求注册码或 flag 的 crackme 时加载。
---

# 用 Z3 求解 crackme：约束建模与符号执行

> **适用版本**：z3-solver 4.13.x（Python 绑定）；angr 9.2.x + claripy；Ghidra 11.x 反编译输出。
> **最后更新**：2026-12-05
> **覆盖**：BitVec/Array 建模、循环展开与边界、超时与简化策略、angr 与 Z3 的分工、注册机复原五步法。
> **参考**：见文末「参考来源」；正文用「已验证 / 需实测 / 仅推测」标注证据强度。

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

第一信号：程序对输入做一堆算术/位运算后，只输出「Correct / Wrong」，且分支密集、没有明显可逆的哈希。这时「读算法手推」不如「把算法翻译成约束，丢给求解器」。

5 分钟命令清单：

```bash
# 1) 先确认是不是「可解的约束问题」而不是哈希
strings -n 6 ./crackme | grep -Ei 'correct|wrong|flag|invalid|key'
rabin2 -zz ./crackme 2>/dev/null | head -30

# 2) 找输入点与校验函数
objdump -d -M intel ./crackme | grep -E 'call.*(scanf|fgets|read|strlen)'
gdb -q ./crackme -ex 'b *main' -ex run -ex 'bt' -ex q 2>/dev/null | tail -20

# 3) 快速判断输入长度与字符集（动态试）
printf 'AAAA'  | ./crackme
printf 'A'     | ./crackme

# 4) angr 先跑一遍，看能不能直出
python3 -c "import angr,sys;p=angr.Project('./crackme',auto_load_libs=False);print(p.arch, p.entry)"

# 5) 环境自检：z3 与 angr 版本
python3 -c "import z3;print('z3',z3.get_version_string())"
python3 -c "import angr;print('angr',angr.__version__)"
```

| 现象 | 推断 |
| --- | --- |
| 逐字符循环比较，失败即退出 | 典型 Z3 场景，可逐字节建模或整体建模 |
| 输入长度固定为常量 N | 变量数确定，循环直接展开 N 次 |
| 长度未知，但要求「和」或「乘积」满足条件 | 变量数不定，先建模长度再建模内容 |
| 大量 `xor`/`rol`/`ror` 常数 | 魔改对称算法，照抄轮函数即可 |
| 出现 MD5/SHA 常量表 | 哈希不可逆，改走已知明文或 meet-in-the-middle |
| angr 跑几分钟没进展 | 分支爆炸，改用「动态 trace + 手工建模」 |
| 有反调试/时限检查 | 先 patch 掉，否则约束里会混入时间变量 |

## 核心知识点

### 建模三要素：变量、约束、目标

- 变量：`x = BitVec('x', 32)`；字符数组用 `[BitVec(f'c{i}', 8) for i in range(N)]`，或一个大 `BitVec('buf', 8*N)`。
- 约束：把每个分支的「成功条件」写成 `s.add(...)`；失败分支不要加（除非要枚举）。
- 目标：`s.check()` 拿 `sat`，再 `s.model()` 取具体值；多解时加约束排除已知解再 `check()`。
- 关键心法：**约束只写「必须成立」的那些**。把整个程序（包括打印、内存分配）都建模进去，只会让求解器变慢。

### BitVec 语义与常见陷阱

- `BitVec('x', 32)` 的运算是模 2^32 的；`x * y` 自动回绕，与 C 无符号乘法一致（已验证）。
- 比较要区分符号：无符号 `ULT/ULE/UGT/UGE`，有符号 `SLT/SLE/SGT/SGE`；直接写 `x < y` 在 z3py 里对 BitVec 是**有符号**比较，容易与 C 的 `unsigned` 对不上。
- 右移：`LShR(x, n)` 是逻辑右移（高位补 0），`x >> n` 对 BitVec 是算术右移（补符号位）。这是最经典的错解来源。
- 扩展：`ZeroExt(n, x)`、`SignExt(n, x)`；截断：`Extract(hi, lo, x)`。
- 除法取模：`UDiv`/`URem` 与 `SDiv`/`SRem` 必须与反编译里的操作对应（x86 的 `div` 是无符号）。
- 分支：`If(cond, a, b)`；注意 `cond` 必须是 Bool 表达式。
- 字节序：从内存读 4 字节时用 `Concat(b3, b2, b1, b0)` 还是反过来，取决于目标是小端（x86 小端，低地址是低位）。

### 数组与内存建模

- `mem = Array('mem', BitVecSort(32), BitVecSort(8))`；读 `Select(mem, addr)`，写 `Store(mem, addr, val)`。
- 初始化为全 0：`K(BitVecSort(32), BitVecSort(8).cast(0))`（已验证：`K` 是常量数组构造）。
- 栈上局部数组：地址用 `base + i` 的符号表达式，或干脆把数组建模成 N 个独立 `BitVec`，后者通常更快。
- 全局表（S-box、置换表）：如果表是常量，用 `If` 链或 Python 字典查表后在建模时直接代入具体值，比 `Array` 快得多。

### 循环展开与边界

- 固定次数循环（`for i in range(8)`）：直接在 Python 里循环，把每轮的表达式内联展开，得到纯表达式。
- 依赖前一轮的循环：用 Python 变量迭代 `acc = f(acc, c[i])`，天然就是展开。
- 次数由输入决定（如「读到 `\0` 为止」）：给定上限 N，用 `If(i < len, ...)` 守卫；或引入 `length` 变量并约束 `length <= N`。
- 展开次数过多（>几百轮）会让表达式爆炸，此时改用「分治」：先解前 4 字节，固定后再解后 4 字节。
- 已验证：8–32 轮的 TEA/XTEA 类展开在 z3 里秒级可解；256 轮以上的大状态建议先简化代数结构。

### 求解器调优

- 设置超时：`s.set("timeout", 30000)`（毫秒）；超时返回 `unknown`，此时需要简化而非硬等。
- 常用 tactic：`Then('simplify', 'solve-eqs', 'bit-blast', 'sat')`；对纯位运算问题比默认 `smt` 快。
- 预处理：`z3.simplify(expr)` 先化简常数折叠；把重复子表达式提取成新变量并 `s.add(v == sub)`。
- 多解处理：`s.model()` 后加 `s.add(Or(x != m[x], y != m[y]))` 继续枚举，直到找到「看起来像 flag」的那个。
- 模型取值：`m[x].as_long()` 拿整数，`m[x].as_long().to_bytes(4, 'little')` 转字节。

### angr 与 Z3 的分工

- angr 负责「找路径」：`find=addr_of_success`、`avoid=addr_of_fail`，自动收集路径约束；`state.solver` 是 claripy 前端，底层就是 Z3。
- 手工 Z3 负责「算具体值」：算法已还原时，直接建模比让 angr 探索快得多，且可控。
- 混合用法：angr 跑出 `state.solver.constraints` 后 `claripy` 转 z3 表达式手工加约束（需实测：版本间 API 差异）。
- angr 不适用的场景：输入极长、分支极多、有大量外部调用、有反符号执行技巧（`cpuid` 计时、`ptrace` 检测）。

## 攻击链与解题流程

### Step 1 定位校验逻辑

**目的**：找到「输入 → 比较 → 成功/失败」的闭环，确定变量个数与位宽。
**命令**：`strings | grep -i correct`；Ghidra 里对成功字符串做 xref；`gdb` 在 `strcmp`/`memcmp` 下断看参数。
**前提**：二进制可运行、能反编译。
**失败分支**：校验被内联且无字符串 → 从 `scanf`/`read` 的返回值与后续分支入手；混淆严重 → 动态 trace（`ltrace`/`frida`）记录每次比较。

### Step 2 提取算法

**目的**：把机器码翻译成「可写成表达式」的伪代码。
**命令**：Ghidra 反编译 + 手工整理成 `for/if/xor/shift` 形式；`objdump -d` 对照确认移位方向。
**前提**：算法无外部依赖（无系统调用、无随机数）。
**失败分支**：算法里有 `rand()`/时间 → 先固定种子或 patch 成常量；有查表 → 把表 dump 出来当常量。

### Step 3 建模成 Z3

**目的**：把伪代码逐行翻译为 z3py 表达式，只保留影响成功判定的部分。
**命令**：用模板 1 的结构，先写变量、再写循环、最后 `s.add(最终条件)`。
**前提**：每步都有明确的位宽与符号性。
**失败分支**：`sat` 但值是乱码 → 检查字符集约束（`c >= 32 && c < 127`）与字节序；`unsat` → 大概率是某处移位/符号搞反了。

### Step 4 求解并验证

**目的**：拿到候选输入，并且**必须**回原程序跑一遍。
**命令**：`printf '<解>' | ./crackme`；或写 `solver_check.py` 直接在 Python 里复算一遍算法，与 z3 结果比对。
**前提**：能本地执行（或题目给了校验脚本）。
**失败分支**：本地不对 → 多解里选错了，加约束（如「必须以 `flag{` 开头」）重解；程序崩溃 → 长度或终止符问题。

### Step 5 收敛：简化、分治、混合

**目的**：在超时/爆炸时把问题拆小。
**命令**：`s.set("timeout", 5000)` 分轮求解；把输入切成 4 段分别求解；对线性部分先 `solve-eqs` 消元。
**前提**：问题可分解（逐字节独立、或前后半段弱耦合）。
**失败分支**：分治后仍 `unknown` → 改用「爆破 + 局部约束」：已知前缀固定，只解剩余字节。

## 常见变体与绕过

- 变体 1：逐字节独立校验 → 每个字节单独建一个小约束，N 次秒解，不必整体建模。
- 变体 2：魔改 TEA/XTEA/RC4 → 轮数与常数照抄反编译结果，注意 delta 与移位量。
- 变体 3：S-box 置换 → 用 Python 查表把输出表达成 `If` 链，或在建模时直接代入（表是常量时）。
- 变体 4：输入长度不定 → 引入 `n = BitVec('n', 8)`，约束 `n` 范围，并在循环里用 `If(i < n, ...)`。
- 变体 5：反调试/时限 → patch `ptrace`、`rdtsc`、`alarm`，否则约束里混入不可控变量。
- 变体 6：浮点比较 → 把浮点按 IEEE754 位模式当 BitVec 处理，或用 `FP` 理论（较慢，需实测）。
- 变体 7：字符串比较被编译器优化成 8 字节块比较 → 建模成 `BitVec(64)` 整体比较，反而更快。
- 变体 8：哈希（MD5/SHA1）后比对 → 不可逆，改走已知明文攻击或从别处泄露的中间值。
- 变体 9：多阶段校验（第一阶段输出喂第二阶段）→ 分两次求解，中间值当常量传入。
- 变体 10：校验里有 VM/解释器 → 先提取字节码，再对字节码语义建模（工作量转移到 VM 还原）。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| z3-solver | 4.13.0 | 约束求解核心 |
| angr | 9.2.x | 符号执行找路径 |
| claripy | 随 angr | angr 的表达式前端 |
| Ghidra | 11.x | 反编译出伪代码 |
| gdb + pwndbg | 14.x / 2024.x | 动态确认比较点 |
| frida | 16.x | 运行时 hook 输入/比较 |

### 模板 1：逐字节校验的 Z3 骨架

```bash
python3 - <<'PY'
from z3 import BitVec, Solver, sat, If, LShR, ZeroExt, Or, And

N = 16
cs = [BitVec(f"c{i}", 8) for i in range(N)]
s = Solver()
s.set("timeout", 20000)

# 字符集约束：可打印 ASCII，排除换行
for c in cs:
    s.add(c >= 0x20, c <= 0x7e)

# 把反编译出的算法逐行翻译到这里（示例：累加 + 异或 + 比较）
acc = BitVec("acc", 32)
s.add(acc == 0)
for i, c in enumerate(cs):
    acc = acc * 31 + ZeroExt(24, c)
    acc = acc ^ (0xDEADBEEF + i)
s.add(acc == 0x1234ABCD)      # 换成目标比较值

if s.check() == sat:
    m = s.model()
    out = bytes(m[c].as_long() for c in cs)
    print("candidate:", out)
else:
    print("no solution / timeout")
PY
```

### 模板 2：angr 找路径并导出约束

```bash
python3 - <<'PY'
import angr, claripy
p = angr.Project("./crackme", auto_load_libs=False)
flag = claripy.BVS("flag", 8 * 16)
st = p.factory.entry_state(stdin=angr.SimFileStream(name="stdin", content=flag, has_end=False))
for c in flag.chop(8):
    st.solver.add(c >= 0x20, c <= 0x7e)
sm = p.factory.simulation_manager(st)
sm.explore(find=lambda s: b"Correct" in s.posix.dumps(1),
           avoid=lambda s: b"Wrong" in s.posix.dumps(1))
print("found:", len(sm.found))
if sm.found:
    f = sm.found[0]
    print("constraints:", len(f.solver.constraints))
    sol = f.solver.eval(flag, cast_to=bytes)
    print("input:", sol)
PY
```

### 模板 3：多解枚举（找像 flag 的那个）

```bash
python3 - <<'PY'
from z3 import BitVec, Solver, sat
x, y = BitVec("x", 32), BitVec("y", 32)
s = Solver()
s.add(x * 7 + y == 0x1234, x ^ y == 0x0F0F)
sols = []
while s.check() == sat and len(sols) < 8:
    m = s.model()
    sols.append((m[x].as_long(), m[y].as_long()))
    s.add((x != m[x]) | (y != m[y]))   # 排掉已找到的解
for a, b in sols:
    print(hex(a), hex(b))
PY
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 位宽声明错（8 vs 32） | `sat` 但回原程序不通过 | 在反编译里确认寄存器宽度与 `movzx/movsx` |
| 有符号/无符号比较混用 | `unsat`，或解出的值超出预期范围 | 把 `<` 换成 `ULT`，`>>` 换成 `LShR` 重试 |
| 忘了模 2^32 回绕 | 大数乘法结果与程序不一致 | 用同一输入在 Python 里手动 `& 0xffffffff` 复算 |
| 循环多展开/少展开一轮 | 差一个字节或最后一轮不对 | 数清楚反编译里的 `cmp i, N`，是 `<` 还是 `<=` |
| 字节序反了 | 解出的是可打印字符但顺序颠倒 | 用 `Extract` 重排后与 `xxd` 对比 |
| 多解取了第一个 | 程序判定失败 | 加「以 `flag{` 开头 / 全可打印」约束重新求解 |
| 把打印/内存分配也建模 | 求解极慢或 `unknown` | 只保留影响最终比较的表达式 |
| 超时后一直加约束硬等 | 永远 `unknown` | 改 `timeout` + 分治 + `solve-eqs` 消元 |

## 进阶方向

- 把 Ghidra 的反编译结果半自动翻译成 z3 表达式（常见模式匹配：`xor`、`rol`、`imul`）。
- 研究 angr 的 `veritesting` 与 `state merging`，缓解分支爆炸；对比「手工建模 vs angr 自动」的耗时。
- 用 `claripy` 的 `SimArray` 建模大块内存，处理「输入写入栈后整体被 memcmp」的模式。
- VM 保护下的求解：先把字节码反汇编成中间语言，再对中间语言统一建模（把问题从「逆向每条 handler」变成「写一个翻译器」）。
- 用 SMT 的 `Optimize` 处理带优化目标的题目（如「满足校验且字典序最小」）。
- 与爆破结合：对非线性强的段做局部暴力，对线性段用 z3，最后拼接验证。

## 参考来源

1. Z3 官方指南（z3guide） — https://microsoft.github.io/z3guide/（访问于 2026-12-05）
2. Z3 Python API 文档 — https://z3prover.github.io/api/html/namespacez3py.html（访问于 2026-12-05）
3. angr 官方文档 — https://docs.angr.io/（访问于 2026-12-05）
4. claripy 文档 — https://docs.angr.io/en/latest/api-reference/claripy.html（访问于 2026-12-05）
5. z3 GitHub 仓库 — https://github.com/Z3Prover/z3（访问于 2026-12-05）
6. angr GitHub 仓库 — https://github.com/angr/angr（访问于 2026-12-05）
7. SMT-LIB 2 标准 — https://smtlib.cs.uiowa.edu/（访问于 2026-12-05）
8. Ghidra 官方站点 — https://ghidra-sre.org/（访问于 2026-12-05）
