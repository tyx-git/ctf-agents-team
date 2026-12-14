---
title: "CTF Pwn - 解码 Stub 控制流平坦化"
categories: ["pwn"]
topics:
  - "状态机分发器结构"
  - "不透明谓词与不透明常量"
  - "MBA 表达式化简"
  - "状态编号与块顺序恢复"
  - "执行轨迹定序"
signals:
  - "解码 stub 的基本块数量远超其功能所需"
  - "出现单一循环，循环体内是一串比较-跳转，末尾把状态变量写成常量"
  - "跳转目标由一块常量表计算得到，形如 jmp [table+state*8]"
  - "出现恒真条件，例如 x*(x+1)%2==0 或 (x|1)!=0"
  - "状态变量在被比较前先做了乘加或异或变换"
  - "同一段语义在二进制里出现多份复制的基本块"
  - "动态轨迹里的状态序列可复现但看起来是乱序"
  - "反编译器给出的控制流图呈放射性，出口集中在少数块"
load_when: "遇到解码 stub 基本块数量异常膨胀、控制流由一个状态变量驱动，需要判断是否平坦化并还原执行顺序时加载本文"
---

# CTF Pwn - 解码 Stub 控制流平坦化

> **适用版本**：x86-64/i386/ARM64 汇编层，与内核版本无关；工具窗口 angr 9.2.x、Triton 1.x、Ghidra 11.x、IDA 9.x、D-810（GitLab 主线）、capstone 5.x
> **最后更新**：2026-12-14
> **覆盖**：识别分发器与状态变量、恢复状态转移图、化简 MBA 与不透明谓词、按静态/符号/轨迹三条路径重建块顺序，并给出平坦化在极小 stub 上的适用边界
> **参考**：Tigress 平坦化、Obfuscator-LLVM、MBA-Blast、D-810 微码插件
> **边界**：`pwn-stub-polymorphism.md` 严格保持 CFG 只换指令形态，本文反过来只重写 CFG 不改指令集合；stub 的输入输出契约见 `pwn-shellcode-rolling-xor.md`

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

平坦化的本质是把「顺序执行」压成「一个循环 + 一个状态变量 + 一个分发器」。所有识别特征都围绕这三件东西展开。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 基本块数远多于功能所需 | 存在块复制或死分支 | 统计入度/出度，找放射状枢纽 |
| 循环体内一串 `cmp` / `je` | 分发器本体 | 记录每个比较的右值，即候选状态号 |
| 末尾把同一变量写成常量 | 状态转移在块尾赋值 | 收集「块 → 写入常量」映射 |
| `jmp [table+state*8]` | 跳转表分发 | 解析表项，直接得到状态图 |
| 恒真条件（`x*(x+1)%2==0` 类） | 不透明谓词 | 用位向量求解器证伪/证真 |
| 状态比较前有乘加/异或 | 状态编码 | 求逆变换后再编号 |
| 同一语义多份块 | 块复制打散 | 按输出等价类合并 |
| 放射状 CFG、出口集中 | 典型 CFF 形状 | 从出口反推块顺序 |

两条经验判据：

- 若「块数 / 有效指令数」明显偏高，且每个块的末尾都在写同一个变量，基本可以判定是平坦化，而不是编译器优化产物——编译器的分派通常出现在 switch 语句上，且状态变量不会跨块复用同一槽位。
- 若一个 30 字节以内的 stub 里出现分发器，优先怀疑误判：平坦化的固定开销（循环头、比较链、状态槽）通常就要 20–40 字节，极小缓冲放不下。

## 核心知识点

### 分发器的三种形态

1. **比较链分发**：`cmp state, k` 后接条件跳转，逐项比较。块数等于状态数时，比较链长度与状态数成正比，识别最容易，也最容易被静态还原。
2. **跳转表分发**：`mov rax, [table + state*8]` 后 `jmp rax`。表项顺序即状态编号顺序，反汇编器常把它误判为数据。解析出表就能一次性拿到全部目标。
3. **二分查找分发**：按状态号区间二分，比较次数是 `log2(n)`。形态上像嵌套条件，容易被误认为业务逻辑，需要看比较的值域是否连续。

双层结构也常见：外层分发选择「阶段」，内层分发选择「阶段内的块」。还原时要先分层，再逐层做拓扑排序，否则会把跨阶段的边当成环。

### 状态编号与仿射变换

最省事的多态手段是给状态号做一次可逆变换：`state' = a*state + b (mod 2^n)`，或 `state' = state XOR k`。分发器只比较变换后的值，块尾写入的也是变换后的常量。

还原步骤固定为：收集所有写入常量 → 检查它们是否落在一个仿射像里 → 求逆 → 重新编号 → 再建图。若变换依赖运行时数据（例如上一次的解码字节），就不能纯静态求逆，必须借助符号执行或轨迹。

块复制（block splitting）是第二层麻烦：一段语义被拆成两个块，各自带不同状态号。此时图的节点数大于语义块数，拓扑排序结果不唯一，必须先做等价合并。

### 不透明谓词与不透明常量

不透明谓词是恒真或恒假的条件，用来制造永不执行的分支。常见构造依赖整数环的性质：

- `x*(x+1)` 恒为偶数 → `x*(x+1) % 2 == 0` 恒真。
- `(x | 1) != 0` 恒真（对任意位宽）。
- `x*x >= 0` 对无符号恒真，对补码有符号也恒真（但会溢出，需按位宽取模）。

判定方法：把条件翻成位向量公式，交给 z3 检查 `¬cond` 是否不可满足。注意三点：位宽必须与指令一致（32 位运算后再零扩展到 64 位）；除法与移位要按目标架构语义建模；未定义行为（如除以零）要么排除，要么显式建模。

不透明常量则更朴素：用 `x XOR 0xdead` 之类的恒等变换把常量藏起来，静态读到的立即数不是真实值。识别方式是找「写入后立刻被同一常量异或/相减」的配对。

### MBA：状态转移上的算术伪装

MBA 把算术与位运算混写，使表达式既不像常量也不像简单条件。两条最常用的恒等式是：

- `(x ^ y) + 2*(x & y) == x + y`
- `(x | y) + (x & y) == x + y`

MBA-Blast 的思路值得记住：把所有变量视为 1 位，表达式就退化为对 `{x, y, ¬x, ¬y}` 的真值表线性组合，于是「化简」变成解线性方程组。这条路径对线性 MBA 是一击致命的，但对含乘法的非线性项仍会退化。

与平坦化结合时，MBA 通常出现在状态转移条件上（例如「只有当 `(state ^ 3) + 2*(state & 3) == 7` 时才走某边」）。此时先化简 MBA 再建图，能显著减少伪边。

### 时效性：当前版本窗口与失效分层

| 技术/工具 | 公开时间 | 生效窗口 | 当前状态（2026-12） | 被谁取代或削弱 |
|---|---|---|---|---|
| Tigress CFF | 2013 起 | 源码级混淆教学 | 仍可用（CTF 常见） | MBA-Blast（2021）与轨迹引导反平坦化 |
| Obfuscator-LLVM CFF | 2014 起 | 编译产物 | 条件可用 | D-810 / gooMBA 可在反编译期直接化简 |
| 商用保护器状态机 | 2010s 起 | 静态分析 | 仍有效 | 对动态轨迹无效 |
| MBA-Blast | 2021 | 线性 MBA | 成熟 | 非线性项仍弱 |
| 项重写 + 合成（CCS 2023 方向） | 2023 | 大规模表达式 | 可用但慢 | 需人工挑选重写规则 |
| 轨迹引导组合合成（OOPSLA 2024） | 2024 | 有可信 trace 的场景 | 可用 | 依赖轨迹质量与覆盖率 |
| LLM 辅助反混淆 | 2024–2025 | 线性 CFF / 可读性 | 原型可用 | 对块复制与状态加密仍不可靠 |
| Win11 22H2+ XFG | 2022 起 | 间接跳转目标 | 限制跳转表分发 | 样本改用直接相对跳转，反而更好还原 |
| CET shadow stack（Win10 20H1+） | 2020 起 | 返回地址完整性 | 不影响 CFF | CFF 不用 `ret` 分发 |
| Linux 6.x eBPF verifier | 2023–2026 | 内核侧 stub | 强制有界循环 | 内核平坦化空间被压缩 |

结论：平坦化对抗的是**静态可读性**，不是执行语义。2024 年之后，只要拿到一条覆盖度足够的轨迹，块顺序几乎可以直接读出来；反过来，在没有轨迹、也没有可信符号执行路径时，块复制 + 状态加密仍能把还原成本推到很高。

### 还原的三条路径

- **静态**：定位分发器 → 收集「块 → 状态常量」→ 建图 → 拓扑排序，环处用「最可能后继」（状态号相邻或输出依赖）打破。适合无加密、无块复制的样本。
- **符号**：把状态变量符号化，对分发器做 symbolic execution，求出每个分支的 next-state 表达式；再用求解器判定等价类。适合状态被 MBA 包裹的样本。
- **轨迹**：Intel PT / Frida Stalker / QEMU 记录基本块序列，直接得到真实顺序，再回填到图里。适合块复制严重、静态不唯一的情况。代价是需要能安全执行样本。

### 平坦化对极小 stub 的边界

平坦化的固定成本包括：循环头（2–5 条）、状态槽初始化（2–3 条）、比较链或跳转表（每状态 3–7 字节）、块尾赋值（3–7 字节）。因此：

- 30 字节以内的 stub 不可能做完整平坦化，最多做「两层状态机的雏形」。
- 100–400 字节的解码器是平坦化的甜点区，膨胀 3–10 倍仍能塞进常见缓冲。
- 若 CTF 题给的是 <32 字节的极小缓冲，看到「分发器」应先怀疑是普通的 `rep`/循环解码，而不是 CFF。

## 攻击链与解题流程

**Step 1｜定位分发器与状态变量**

**目的**：在反汇编里找到那个「被反复读、反复比较、每块末尾被写」的变量，以及围绕它的分派结构。

**命令**：
```bash
# 先看整体形状：块数与放射状枢纽
r2 -q -c 'aaa; agCd' stub.bin | head -40
# 找比较指令密度
objdump -d -M intel --no-show-raw-insn stub.bin | grep -nE 'cmp|je|jne|jmp' | head -40
```

**失败分支**：CFG 断裂（大量 `jmp` 目标未被识别）通常意味着跳转表未被解析；改用 `r2 -c 'aaa; afbj'` 或手工读取表地址。若根本找不到重复比较，可能不是平坦化，回到 Triage 表重新分类。

**Step 2｜抽取状态转移图**

**目的**：把「每个基本块末尾写入的状态常量」抽出来，形成 `块 → 后继状态` 的边集。

**命令**：
```bash
python3 dispatch_scan.py stub.asm
# 输入 objdump -d -M intel 的文本输出，输出候选状态变量与 case 计数
```

**失败分支**：写状态用的是 `mov [rsp+8], eax` 这类寄存器间接值，静态拿不到常量。此时改用符号执行：在块尾对 `eax` 求表达式，或直接跑一条轨迹取实际值。

**Step 3｜化简 MBA 与消除不透明谓词**

**目的**：把干扰项清掉，让转移条件退化成可读的比较，减少伪边。

**命令**：
```python
import z3
x = z3.BitVec("x", 32)
cond = (x * (x + 1)) % 2 == 0          # 疑似不透明谓词
s = z3.Solver(); s.add(z3.Not(cond))
print(s.check())                        # unsat → 恒真
```

**失败分支**：求解器报 `unknown` 或与预期相反，多半是位宽或符号性建模错了（32 位运算零扩展到 64 位、有符号除法语义）。退一步用抽样执行验证：随机取 10^4 个输入，全部同向才判定恒真。

**Step 4｜重建块顺序**

**目的**：把图还原成线性或结构化顺序，供人阅读或直接改写成明文解码器。

**命令**：
```bash
# 用轨迹兜底：记录块序列后与静态图对齐
python3 - <<'PY'
import json
edges = json.load(open("edges.json"))      # {block: next_state}
order, cur, seen = [], 0, set()
while cur in edges and cur not in seen:
    order.append(cur); seen.add(cur); cur = edges[cur]
print(" -> ".join(map(str, order)), "(环)" if cur in seen else "(终端)")
PY
```

**失败分支**：出现环，说明存在真实循环（解码循环本身）或块复制造成的假环。先按输出等价合并块，再判断环是否对应「按字节迭代」的外层循环。

**Step 5｜语义验证**

**目的**：证明还原后的顺序与样本行为一致，而不是「看起来合理」。

**命令**：
```bash
python3 - <<'PY'
import hashlib, subprocess
for f in ["orig.bin", "flattened.bin"]:
    out = subprocess.run(["./run_stub", f], capture_output=True).stdout
    print(f, hashlib.sha256(out).hexdigest()[:16], len(out))
PY
```

**失败分支**：哈希不同先查长度（块复制可能改变尾部填充），再查状态初值（很多样本把初始状态编码在入口处的常量里）。若只有特定输入失败，回到 Step 3 检查被误判为恒真的谓词。

## 常见变体与绕过

1. **单层比较链**：最朴素，块数等于状态数。失效条件：状态数 >32 时比较链过长，容易被启发式识别。
2. **跳转表分发**：表项直接给出目标，还原成本最低。失效条件：XFG 下间接跳转需原型匹配，样本改用相对跳转。
3. **二分查找分发**：形态像业务逻辑。失效条件：比较值域连续时仍可被区间分析看穿。
4. **双层状态机**：外层阶段 + 内层块，需分层还原。失效条件：阶段边界不明显时容易把跨层边当环。
5. **仿射状态编码**：`state' = a*state+b`。失效条件：`a` 为偶数时映射非单射，样本自身会出 bug，可用「多状态映射到同一块」反推。
6. **状态异或密钥**：`state' = state XOR k`，`k` 由前一块派生。失效条件：需要轨迹或符号执行才能定序。
7. **块复制**：一段语义拆成多块。失效条件：输出等价类合并后会暴露真实边数。
8. **不透明谓词嵌入**：制造永不执行的分支。失效条件：位向量求解可直接证真，成本低。
9. **MBA 包裹转移条件**：线性 MBA 被 MBA-Blast 一击化简；非线性项仍难。
10. **虚假状态（dead case）**：存在永不进入的状态，干扰拓扑排序。失效条件：用轨迹覆盖一遍即可排除。
11. **分发器内联展开**：把比较链摊平进各个块，无统一枢纽。失效条件：仍可通过「状态变量唯一写点」定位。
12. **CFF + 指令替换组合**：与 `pwn-stub-polymorphism.md` 叠加。失效条件：语义验证成本翻倍，通常只在高价值样本上出现。

## 工具与脚本模板

| 工具 | 用途 | 最小命令 |
|---|---|---|
| angr | CFG 恢复与符号执行 | `proj.analyses.CFGFast()` / `SimulationManager` |
| Triton | 指令级符号执行、表达式求值 | `ctx.symbolize_register(ctx.registers.rax)` |
| Miasm | 中间表示与表达式化简 | `ir = machine.dis_engine(...)` |
| Ghidra | 反编译与脚本化 CFG 导出 | `analyzeHeadless` + `DecompilerScript` |
| IDA Pro | 交互式复查与微码 | `ida64 -A -Sscript.py` |
| D-810 | IDA 微码层 MBA/不透明谓词化简 | 载入后 `Ctrl-Shift-D` |
| gooMBA | Hex-Rays 反编译器 MBA 化简 | 插件菜单执行 |
| MBA-Blast | 命令行 MBA 化简（研究用） | `python3 mba_blast.py -e "<expr>"` |
| z3 | 谓词恒真/恒假判定 | `Solver().check()` |
| radare2 | 快速看 CFG 形状 | `r2 -c 'aaa; agCd'` |
| capstone | 自写扫描脚本的反汇编后端 | `Cs(CS_ARCH_X86, CS_MODE_64)` |
| Frida Stalker | 运行时基本块轨迹 | `Stalker.follow(Process.getCurrentThreadId())` |
| QEMU / Intel PT | 无侵入轨迹 | `perf record -e intel_pt//` |

下面的脚本只读 `objdump` 文本，统计「同一操作数被反复比较」的模式，用来快速定位分发器与状态变量。它不执行样本、不修改文件。

```python
#!/usr/bin/env python3
# dispatch_scan.py —— 从 objdump -d -M intel 的文本里找候选分发器
# 用法: objdump -d -M intel --no-show-raw-insn stub.bin > stub.asm
#       python3 dispatch_scan.py stub.asm
import re, sys, collections

CMP = re.compile(r"^\s*([0-9a-f]+):\s+cmp\s+(\S+?),\s*(\S+)\s*$")
JCC = re.compile(r"^\s*[0-9a-f]+:\s+(j\w+)\s+([0-9a-f]+)")
JMP_TBL = re.compile(r"jmp\s+(?:QWORD|DWORD)\s+PTR\s+\[([^\]]+)\]")
WRITE = re.compile(r"^\s*[0-9a-f]+:\s+mov\s+(\S+?),\s*(0x[0-9a-f]+|\d+)\s*$")

def main(path):
    cmps = collections.Counter()      # 被比较的左操作数 -> 次数
    consts = collections.defaultdict(set)
    tables = []
    writes = collections.Counter()
    for line in open(path, encoding="utf-8", errors="replace"):
        m = CMP.match(line)
        if m:
            cmps[m.group(2)] += 1
            consts[m.group(2)].add(m.group(3))
        if JMP_TBL.search(line):
            tables.append(line.strip())
        w = WRITE.match(line)
        if w:
            writes[w.group(1)] += 1
    print("== 候选状态变量（比较次数降序）")
    for op, n in cmps.most_common(6):
        if n >= 3:
            print(f"   {op:16s} 被比较 {n:3d} 次，右值集合大小 {len(consts[op])}")
    print("== 候选状态写入点（写常量降序）")
    for op, n in writes.most_common(6):
        print(f"   {op:16s} 写入 {n:3d} 次")
    print("== 跳转表分发候选")
    for t in tables[:6] or ["   （未发现）"]:
        print("  ", t)
    if not cmps:
        print("== 未发现 cmp，可能不是比较链分发，检查是否为跳转表或数据混排")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__ or "用法: python3 dispatch_scan.py stub.asm")
        sys.exit(1)
    main(sys.argv[1])
```

判读方式：某个操作数被比较 5 次以上、且右值集合大小与比较次数接近，就是状态变量；若同时存在「写常量」的高频目标，两者相同即闭合，可以直接进入 Step 2。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 把普通 `rep` 解码循环当成平坦化 | 只看形状不看状态写点 | 检查是否存在跨块复用的状态槽 |
| 跳转表被当成数据段 | 表项未标记为代码引用 | 手工把表地址反汇编，确认目标都是块首 |
| 拓扑排序给出多个结果 | 块复制导致节点数 > 语义块数 | 按输出等价合并后重排 |
| z3 判定恒真但样本仍走另一支 | 未建模溢出/未定义行为 | 抽样执行对比，或按位宽重写公式 |
| D-810 化简后反编译更短但行为变了 | 微码层化简未保留副作用 | 逐块对比轨迹，或关闭可疑规则 |
| 轨迹缺边导致顺序断裂 | 输入未覆盖某些状态 | 构造多组输入，或对未覆盖边单独符号执行 |
| XFG 环境里间接分发器崩溃 | 目标原型不匹配 | 换直接相对跳转，或关闭 CFG 原型校验 |
| 状态初值取错 | 初值被编码在入口常量里 | 从入口块的第一条写状态指令读起 |

## 进阶方向

- 与 `pwn-stub-polymorphism.md` 组合：先还原控制流再替换指令，否则形态变化会干扰「状态变量唯一写点」的判定。
- 与 `pwn-decoder-fingerprint.md` 互补：还原后的明文解码器才是做指纹比对的基准，直接对平坦化样本做字节比对没有意义。
- 轨迹引导的还原可以做成流水线：Frida 采轨迹 → 与静态图对齐 → 未覆盖边交给符号执行补全。这是 2024 年 OOPSLA 那条路线在 CTF 上的低成本复刻。
- 若目标架构是 ARM64，注意 `br xN` 分发与 PAC 签名的组合：PAuth 会让「直接跳到块中段」失败，但分发器本身仍是可读的。
- 出题时可以反向设计：把状态数与语义块数的比例控制在 1:1 附近，让「拓扑排序唯一」成为给解题者的暗示；比例偏离太远则变成纯体力活。

## 参考来源

1. Tigress 控制流平坦化与不透明谓词文档（CFF 的标准实现与语义说明）—— <https://tigress.wtf/flatten.html>（访问于 2026-12-14）
2. Obfuscator-LLVM 项目（工业界最常见的 CFF 编译期实现）—— <https://github.com/obfuscator-llvm/obfuscator>（访问于 2026-12-14）
3. MBA-Blast: Unveiling and Simplifying Mixed Boolean-Arithmetic Obfuscation，USENIX Security 2021 —— <https://www.usenix.org/conference/usenixsecurity21/presentation/liu-binbin>（访问于 2026-12-14）
4. MBA-Blast 参考实现（表达式化简命令行工具）—— <https://github.com/softsec-unh/MBA-Blast>（访问于 2026-12-14）
5. Control-Flow Deobfuscation using Trace-Informed Compositional Program Synthesis，OOPSLA 2024 —— <https://dl.acm.org/doi/full/10.1145/3689789>（访问于 2026-12-14）
6. D-810：IDA Pro 微码层去混淆插件（MBA 与不透明谓词规则集）—— <https://gitlab.com/eshard/d810>（访问于 2026-12-14）
7. gooMBA：Hex-Rays 反编译器的 MBA 化简插件 —— <https://github.com/HexRaysSA/goomba>（访问于 2026-12-14）
8. angr 官方文档（CFG 恢复与符号执行 API）—— <https://docs.angr.io/>（访问于 2026-12-14）
