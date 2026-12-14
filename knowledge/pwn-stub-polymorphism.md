---
title: "CTF Pwn - 解码 Stub 指令级多态"
categories: ["pwn"]
topics:
  - "等价指令序列替换"
  - "stub 模板库与组合空间"
  - "寄存器轮换与指令调度"
  - "字节相似度与助记符归一化"
  - "语义等价的验证方法"
signals:
  - "多个样本功能一致、长度接近，但字节差异率超过 70%"
  - "push/pop 成对出现且中间没有内存访问，疑似替换 mov"
  - "lea 被用来承担 mov+add 的工作"
  - "xor eax,eax 与 sub eax,eax、mov eax,0 在不同样本中混用"
  - "立即数宽度在 imm8 与 imm32 之间跳动，指令长度不一致"
  - "解码 stub 尾部有大量 nop 变体与等价垃圾指令"
  - "TLSH/ssdeep 距离很大，但反汇编助记符序列几乎一致"
  - "同一编码器的输出长度每次不同，偏移需要重定位"
load_when: "样本的解码逻辑功能一致但字节形态各不相同，需要构造或识别指令级多态 stub 时加载本文"
---

# CTF Pwn - 解码 Stub 指令级多态

> **适用版本**：x86-64/i386/ARM64 汇编层，与内核版本无关；工具窗口 keystone 0.9.2–0.9.3、capstone 4.0–5.x、nasm 2.15–2.16、pwntools 4.11–4.13、unicorn 2.x
> **最后更新**：2026-12-14
> **覆盖**：在不改变解码语义与控制流图的前提下，用等价指令、寄存器轮换与指令调度批量生成字节不同的 stub，并给出可量化的形态差异度量
> **参考**：Shikata Ga Nai 多态编码器、Tigress 指令替换、Obfuscator-LLVM
> **边界**：与 `pwn-shellcode-rolling-xor.md` 分工，后者定义 stub 的输入输出契约与功能骨架，本文只讨论同一契约下的指令级变体；`pwn-stub-control-flatten.md` 改的是控制流图，本文严格保持 CFG 不变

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

指令级多态最容易被误判成「另一个样本」。判定要点是：功能指标一致、形态指标分散。先看下表，再决定是做题还是出题。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 字节相似度低于 0.3 但长度接近 | 指令级替换而非重写 | 反汇编后按助记符序列比对 |
| `push`/`pop` 成对且中间无访存 | 寄存器保存被替换成 mov | 检查栈平衡与 16 字节对齐 |
| `lea` 承担原先的 `mov`+`add` | 长度缩短、flags 不再被改 | 用后续 flags 活跃性判断是否等价 |
| `xor`/`sub`/`mov 0` 三种清零混用 | 清零惯用法变体 | 检查后续是否读 CF/ZF |
| 立即数宽度在 imm8/imm32 间跳动 | 编码层多态 | 检查符号扩展是否保持数值 |
| 出现 `xchg eax,eax`、`lea esi,[esi]` | padding 变体 | 统计填充占比，判断是否为对齐 |
| 多份样本的助记符 4-gram Jaccard >0.8 | 语义同源、形态分散 | 用助记符归一化做聚类 |
| stub 与 payload 间出现对齐填充 | 长度对齐约束（16/64B） | 核对后端偏移是否需要重定位 |
| 线性反汇编失败率高 | 数据与代码混排 | 从真实入口线性扫描，不用跳转目标 |
| TLSH 距离大但字符串常量一致 | 局部替换导致局部哈希失效 | 改用块级对齐后比对 |

两条经验判据：

- 若把两份样本都反汇编成助记符序列后差异 <10%，而字节差异 >60%，则几乎可以确定是「模板库 + 随机替换」生成的，不是两次独立开发。
- 若两份样本的**长度**完全相同而字节完全不同，优先怀疑是「等长替换表」——这类实现通常预留了固定槽位，替换时用 nop 填充差额。

## 核心知识点

### 等价性的三层：语义、flags、副作用

「等价指令」是个被滥用的说法。严格的等价要分三层，任何一层不满足，替换都会在特定输入下失败：

| 层次 | 要求 | 反例 |
|---|---|---|
| 语义 | 目标寄存器/内存的最终值相同 | `lea rax,[rbx+4]` 与 `add rbx,4; mov rax,rbx` 不同（后者改 rbx） |
| flags | 后续被读取的标志位相同 | `inc` 不改 CF，`add 1` 改 CF |
| 副作用 | 栈指针、方向标志、隐式寄存器一致 | `push/pop` 改 rsp；`rep movs` 改 rsi/rdi/rcx |

解码 stub 的契约应当写成四元组：**输入寄存器集合、输出寄存器集合、clobber 列表、栈与对齐约束**。只有契约完整，替换表才有意义；否则「等价」只是局部观察下的巧合。

### 模板库与组合空间

给定 stub 的 k 条指令，若第 i 条有 `n_i` 个等价模板，理论组合数是 `∏ n_i`。实际可用数量还要乘上三个约束：

1. **坏字符**：某模板编码后引入 `0x00`/`0x0a`/`0x20` 等禁用字节，直接淘汰。
2. **长度上限**：stub 常被限制在几十字节内，替换后膨胀会挤压 payload 空间。
3. **重定位**：变长替换会改变后续指令与跳转的相对位移，必须整体重新汇编而不是字节拼接。

以最常见的三条为例，可用模板数大致是：清零 4 种、寄存器搬移 3–4 种、常量加法 3 种（`add`、`lea`、`sub 负立即数`）。一个 12 条指令的 stub 组合空间已在 10^4 量级，足够让字节哈希完全失效。

### 寄存器轮换与分配

轮换是性价比最高的多态手段：只改 ModRM/REX 的一个字段，指令长度不变、flags 不变、语义不变，但字节全变。

约束来自 ABI：`rsp` 不能动，`rbp` 若被用作帧指针也不能动，SysV 下前六个参数寄存器在 stub 入口可能仍被使用。可行的做法是先做一次活跃性分析，得到 scratch 集合，再在 scratch 内做置换。轮换后必须重算：

- RIP 相对寻址的位移（`lea rax,[rip+disp]` 的 disp 会因指令长度变化而变）。
- 栈上局部变量的偏移（若 stub 使用 `[rsp+x]`）。
- 与外部约定的寄存器（例如解码后跳转目标要求 `rdi` 指向缓冲）。

### 指令调度与反依赖

无数据依赖的相邻指令可以任意重排，这是第二类「零成本」多态。重排的边界是：

- 读写同一寄存器的指令必须保序（RAW/WAR/WAW）。
- 涉及 flags 的指令组必须整体保序，或确认中间没有读者。
- 访存指令之间若可能别名（同一地址），不能重排。

现代 CPU 乱序执行会让调度对性能几乎没有影响，所以这条纯粹是形态手段。反过来，检测方也很难从执行轨迹上区分重排版本——这使调度成为「动态也看不出差别」的少数手段之一。

### 时效性：当前版本窗口与失效分层

| 技术 | 公开时间 | 生效窗口 | 当前状态（2026-12） | 被谁取代或补足 |
|---|---|---|---|---|
| Shikata Ga Nai（SGN）多态 XOR 编码器 | 2005 起 | 单字节特征匹配 | 已封堵（对静态规则） | 2019 年 Google TI 报告其仍在野使用，但字节特征已被规则库覆盖 |
| 指令替换（OLLVM/Tigress 类） | 2014–2016 | 反编译可读性 | 条件可用 | 对大模型辅助反混淆效果下降（2024–2025） |
| 模板库 + 随机组合 | 2020s 野利用常见 | 字节哈希与相似度 | 可用 | 对助记符归一化无效 |
| 寄存器轮换 | 长期存在 | 字节级比对 | 可用 | 对「按语义聚类」的检测无效 |
| 指令调度重排 | 长期存在 | 静态与动态 | 可用 | 无已知通用检测，只能靠语义等价判定 |
| 等长槽位替换 + nop 填充 | 2020s | 长度敏感的布局 | 条件可用 | 填充比例过高会被统计特征识别 |
| Win11 22H2+ XFG | 2022 起 | 间接调用目标合法性 | 限制「跳到等价序列中段」 | 见 `pwn-windows-cfg-bypass.md` |
| Linux 6.x eBPF verifier | 2023–2026 | 内核侧 stub | 限制指令形态与循环 | 用户态 stub 不受影响 |

结论：指令级多态只提高「按字节匹配」的成本，不提高「按语义归一化」的成本。2024–2026 年检测侧的主流做法是先反汇编、再对助记符序列做 n-gram 或图哈希，因此**纯替换的有效期应按「躲过一批规则」而不是「躲过检测」来评估**。

### 相似度度量：为什么字节比对会失效

局部哈希（ssdeep、TLSH）建立在 n-gram 之上。替换一条 3 字节指令会影响 4 个 4-gram，替换 5 条就影响约 20 个，覆盖率下降足够让距离跳到「不相似」区间。

一个可复现的估算：100 字节 stub、替换 5 条 3 字节指令 → 15 字节变化 → 4-gram 集合的 Jaccard 约下降 0.15–0.25；而助记符序列的 Jaccard 仍在 0.9 以上。这就是为什么检测方要做归一化，而构造方要同时考虑「归一化后还剩多少差异」。

反过来说，如果只做寄存器轮换，字节 4-gram 的 Jaccard 可能只降 0.1，但助记符序列**完全不变**；这种多态对归一化检测毫无作用，却常被误认为「已经多态了」。

## 攻击链与解题流程

Step 1–5 的目标是把「一份 stub」变成「一族可验证等价的 stub」。出题与解题两侧流程相同，只是验收标准相反。

**Step 1｜抽取语义契约**

**目的**：把 stub 的输入、输出、clobber、栈约束写成可检查的四元组，作为后续所有替换的验收基准。

**命令**：
```bash
objdump -d -M intel --no-show-raw-insn stub.bin | sed -n '1,80p'
python3 - <<'PY'
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
code = open("stub.bin","rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_64)
for i in md.disasm(code, 0x0):
    print(f"{i.address:04x}: {i.mnemonic:8s} {i.op_str}")
PY
```

**失败分支**：反汇编在中途断裂，说明入口偏移不对或存在数据混排；改用从已知入口线性扫描并人工确认边界。若出现 `rep`/`movs` 类隐式寄存器，契约里必须显式列出 `rsi/rdi/rcx`。

**Step 2｜建立并验证替换表**

**目的**：对每条原指令给出 2–4 个候选，并用执行对比证明三层等价。

**命令**：
```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RFLAGS

def run(code, regs):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x1000, 0x1000)
    uc.mem_write(0x1000, code)
    for k, v in regs.items():
        uc.reg_write(k, v)
    uc.emu_start(0x1000, 0x1000 + len(code))
    return uc.reg_read(UC_X86_REG_RAX), uc.reg_read(UC_X86_REG_RFLAGS)
```

**失败分支**：两版 flags 不同但语义相同，说明替换只满足前两层，需要在契约里声明「不读 flags」或改选模板。若 unicorn 无法模拟某条指令（新扩展指令），退化为真机子进程对比。

**Step 3｜生成变体集合**

**目的**：在契约约束下批量产出 N 个变体，覆盖不同寄存器、不同立即数宽度与不同指令序。

**命令**：
```python
from keystone import Ks, KS_ARCH_X86, KS_MODE_64
ks = Ks(KS_ARCH_X86, KS_MODE_64)
for tpl in ["xor eax, eax", "sub eax, eax", "mov eax, 0"]:
    enc, cnt = ks.asm(tpl)
    print(tpl, bytes(enc).hex(), cnt)
```

**失败分支**：汇编结果含坏字符时不要手工改字节，改模板重汇编；若长度超出预算，优先删 padding 再考虑缩短模板，不要动有语义的指令。

**Step 4｜度量形态差异**

**目的**：确认变体在「字节」与「助记符」两个层面都达到了预期分散度，而不是只改了一个寄存器。

**命令**：
```bash
python3 variant_similarity.py base.bin var1.bin var2.bin
# 输出 byte-4gram Jaccard / difflib ratio / 可选 mnemonic Jaccard
```

**失败分支**：字节差异小但助记符差异大，通常是立即数或位移变了而指令没变；反之则是纯寄存器轮换。两种都要回到 Step 3 调整模板选择。

**Step 5｜功能回归**

**目的**：证明变体在真实输入上解码结果一致，且没有引入坏字符或越界。

**命令**：
```bash
# 在隔离进程中跑解码，只比对输出哈希，不执行解码结果
python3 - <<'PY'
import hashlib, subprocess
for f in ["base.bin","var1.bin","var2.bin"]:
    out = subprocess.run(["./decoder", f], capture_output=True).stdout
    print(f, hashlib.sha256(out).hexdigest()[:16], len(out))
PY
```

**失败分支**：哈希不一致先查长度（可能被 padding 影响），再查尾部校验；若只有部分输入失败，多半是 flags 依赖没被契约覆盖。

## 常见变体与绕过

1. **`push/pop` ↔ `mov` 成对替换**：把「保存-恢复」改写成显式搬移。失效条件是栈对齐敏感（`rsp % 16`）或中间发生异常展开。
2. **`lea` ↔ `mov`+`add`**：`lea` 不改 flags 且常更短。失效条件是后续指令依赖 `add` 产生的 CF/ZF。
3. **清零三态**：`xor eax,eax`、`sub eax,eax`、`mov eax,0`。三者在 64 位下都清零 rax，但长度分别为 2/2/5 字节，`mov` 版本还带 4 个零字节。
4. **`inc/dec` ↔ `add/sub 1`**：长度更短但 CF 语义不同。失效条件是后续存在 `adc`/`sbb` 或读取 CF 的条件跳转。
5. **立即数宽度切换**：`mov al,0x41` 与 `mov eax,0x41` 高低位不同；`add rax,-1` 与 `sub rax,1` 编码不同。失效条件是符号扩展改变了数值。
6. **寄存器轮换**：在 scratch 集合内置换。失效条件是碰到 ABI 固定寄存器或 RIP 相对寻址未重算。
7. **指令调度重排**：交换无依赖指令。失效条件是隐式依赖（字符串指令、`cdq`/`cqo` 隐含 rax/rdx）。
8. **ModRM/SIB 变体**：`[rax]`、`[rax+0]`、`[rax+0x00]` 三种编码长度不同。失效条件是引入了零字节。
9. **垃圾指令插入**：`xchg eax,eax`、`lea esi,[esi]`、多字节 nop。失效条件是填充比例过高，被统计特征识别。
10. **等长槽位替换**：预留固定长度槽位，短模板用 nop 填充。失效条件是长度方差本身成为特征。
11. **`cmov` 替代短分支**：把条件跳转改成条件传送。失效条件是分支两侧有副作用，`cmov` 会同时求值。
12. **整体重汇编而非字节拼接**：唯一能保证重定位正确的方式，代价是必须保留汇编源与链接脚本。

## 工具与脚本模板

| 工具 | 用途 | 最小命令 |
|---|---|---|
| nasm | 生成精确控制的机器码 | `nasm -f bin stub.asm -o stub.bin` |
| gcc/clang | 对照编译器输出 | `gcc -O2 -masm=intel -S stub.c` |
| keystone | 运行时把汇编串变成字节 | `Ks(KS_ARCH_X86, KS_MODE_64).asm(...)` |
| capstone | 反汇编、助记符序列提取 | `Cs(CS_ARCH_X86, CS_MODE_64).disasm(...)` |
| unicorn | 执行对比、flags 检查 | `Uc(UC_ARCH_X86, UC_MODE_64)` |
| pwntools | 汇编/反汇编与进程驱动 | `pwn.asm(...)` / `pwn.disasm(...)` |
| radare2 | 基本块与指令统计 | `r2 -q -c 'aaa; pdf' stub.bin` |
| objdump | 快速确认编码 | `objdump -d -M intel stub.bin` |
| ssdeep | 局部相似度（构造方自测） | `ssdeep -d base.bin var1.bin` |
| TLSH | 更稳的局部哈希 | `tlsh -c base.bin var1.bin` |
| bindiff | 二进制级差异可视化 | `bindiff base.i64 var.i64` |
| z3 | 证明两条序列等价（小规模） | `Solver(); s.add(a != b); s.check()` |

下面的脚本只读文件、只做统计，不生成也不执行任何代码。它同时给出字节层与助记符层的差异，用来判断「多态是否真的发生在语义层之上」。

```python
#!/usr/bin/env python3
# variant_similarity.py —— 只读度量：字节 4-gram、序列相似度、可选助记符 4-gram
# 用法: python3 variant_similarity.py base.bin var1.bin [var2.bin ...]
import sys, difflib

def rd(p):
    with open(p, "rb") as f:
        return f.read()

def grams(b, n=4):
    return {b[i:i + n] for i in range(max(0, len(b) - n + 1))}

def jaccard(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)

def mnemonics(blob):
    """有 capstone 就用助记符序列，否则退化为原始字节"""
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except ImportError:
        return blob
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    seq = []
    for ins in md.disasm(blob, 0):
        seq.extend(ins.mnemonic.encode())
        seq.append(ord(" "))
    return bytes(seq)

def report(name, base, other):
    b, o = rd(base), rd(other)
    print(f"== {other}")
    print(f"   长度 {len(o)}B（基准 {len(b)}B，差 {len(o)-len(b):+d}）")
    print(f"   字节 4-gram Jaccard : {jaccard(grams(b), grams(o)):.3f}")
    print(f"   字节序列相似度      : {difflib.SequenceMatcher(None, b, o).ratio():.3f}")
    mb, mo = mnemonics(b), mnemonics(o)
    if mb is not b:
        print(f"   助记符 4-gram Jaccard: {jaccard(grams(mb), grams(mo)):.3f}")
    else:
        print("   [提示] 未安装 capstone，跳过助记符层（pip install capstone）")

def main():
    if len(sys.argv) < 3:
        print("用法: python3 variant_similarity.py base.bin var1.bin [...]")
        return 1
    for path in sys.argv[2:]:
        report("base", sys.argv[1], path)
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

判读方式：字节层 <0.5 而助记符层 >0.85，说明多态停留在编码层；两层都低说明语义被改写了，必须回到 Step 2 重新验证等价。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 替换后偶发崩溃 | `push/pop` 改变了 `rsp`，破坏 16 字节对齐 | 在入口与出口各读一次 `rsp`，对比 `% 16` |
| 条件跳转走错分支 | `inc`/`lea` 不设置 CF，而原指令设置了 | 用 unicorn 对比 `RFLAGS`，或静态检查 flags 活跃区间 |
| 寄存器轮换后结果错位 | 碰了 ABI 固定寄存器或未重算 RIP 位移 | 对比轮换前后的操作数集合，rorg 校验重定位 |
| 立即数替换后数值不同 | `mov al,0xff` 与 `mov eax,-1` 语义不同 | 枚举边界值（0/1/0xff/0x7fffffff）逐一执行对比 |
| 重排后字符串指令失效 | `rep movs` 隐式依赖 `rsi/rdi/rcx` | 检查重排窗口内是否含隐式寄存器读写 |
| 字节相似度很高却宣称「多态完成」 | 只做了寄存器轮换，助记符未变 | 用本页脚本看助记符 Jaccard 是否仍为 1.0 |
| 不同 keystone 版本产出不同字节 | 汇编器对同一助记符选择不同编码 | 固定工具版本，或在 CI 里锁版本哈希 |
| 反汇编断裂导致统计失真 | 入口偏移错、数据混排 | 用已知入口线性扫描，人工核对首尾边界 |

## 进阶方向

- 与 `pwn-stub-control-flatten.md` 组合：先做指令级替换，再做控制流平坦化，两层叠加后字节与 CFG 同时变形，但语义验证成本翻倍——建议先固定一层再动另一层。
- 与 `pwn-decoder-fingerprint.md` 对照：本文负责生成差异，那份负责度量差异是否足以躲过规则；两侧用同一套度量脚本才能闭环。
- 等价类枚举可以借助 e-graph：把指令序列表示成项，用重写规则做饱和，再从中采样。这与 2024 年 MBA 化简工具的思路同源，可迁移到指令层。
- 若目标是「动态也看不出差别」，重点应放在调度与寄存器轮换，而不是插入垃圾指令；后者会改变执行轨迹与指令计数，反而更容易被行为检测捕获。
- 出题时可以反向设计：先固定变体数量与长度预算，再倒推模板库规模，避免「多态很花哨但 payload 放不下」。

## 参考来源

1. Google Threat Intelligence，Shikata Ga Nai Encoder Still Going Strong—— <https://cloud.google.com/blog/topics/threat-intelligence/shikata-ga-nai-encoder-still-going-strong>（访问于 2026-12-14）
2. Metasploit 框架 x86/shikata_ga_nai 编码器源码（多态 XOR 加法反馈的实现参考）—— <https://github.com/rapid7/metasploit-framework/blob/master/modules/encoders/x86/shikata_ga_nai.rb>（访问于 2026-12-14）
3. Tigress 控制流平坦化与不透明谓词文档（同源的指令级变换）—— <https://tigress.wtf/flatten.html>（访问于 2026-12-14）
4. Obfuscator-LLVM 项目（指令替换、 Bogus 控制流、平坦化的工业实现）—— <https://github.com/obfuscator-llvm/obfuscator>（访问于 2026-12-14）
5. Keystone Engine 官方仓库（汇编 API 与架构支持）—— <https://github.com/keystone-engine/keystone>（访问于 2026-12-14）
6. Capstone Engine 官方站点（反汇编与细节 API）—— <https://www.capstone-engine.org/>（访问于 2026-12-14）
7. Trend Micro TLSH（局部敏感哈希，用于构造方自测）—— <https://github.com/trendmicro/tlsh>（访问于 2026-12-14）
8. pwntools 官方仓库（`asm`/`disasm` 与编码器接口）—— <https://github.com/Gallopsled/pwntools>（访问于 2026-12-14）
