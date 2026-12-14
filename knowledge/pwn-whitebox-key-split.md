---
title: "CTF Pwn - 白盒密钥拆分"
categories: ["pwn"]
topics:
  - "白盒 AES 与 T-box 融合"
  - "秘密共享与控制流携带密钥"
  - "动态 trace 与密钥流恢复"
  - "符号执行的路径规模与切片"
  - "DCA 侧信道与内部编码"
signals:
  - "二进制中找不到 256 字节连续 S-box 或密钥表"
  - "解码循环里 cmp/setcc/cmov 密集，每字节 key 由比较结果派生"
  - "同一解码器两次运行的分支路径数与耗时明显不同"
  - "关键常量被拆成多段立即数、跨函数拼接后才参与运算"
  - "反汇编出现 switch 表与状态变量，紧跟一条 XOR 写内存"
  - "angr 在 30 秒内到不了解码完成点，但动态运行正常"
  - "出现 0x9E3779B1/0x85EBCA6B 一类哈希常量与逐字节乘法"
  - ".text 体积远大于解码逻辑所需，疑似查表被内联展开"
load_when: "样本没有明文密钥表、解码 key 由分支或查表派生，需要判断恢复路线与成本时加载本文"
---

# CTF Pwn - 白盒密钥拆分

> **适用版本**：Linux 5.15–6.14（glibc 2.31–2.41）用户态解码器；Windows 10 21H2–11 24H2（build 19044–26100）PE 载体；示例汇编为 x86-64 与 ARM64，白盒代数结论对架构无关
> **最后更新**：2026-12-14
> **覆盖**：把解码密钥拆进查表、共享份额与控制流分支后，静态为何看不到完整密钥、恢复成本如何估算，以及 CTF 中 10–30 分钟预算内的取证路线
> **参考**：TCHES 2024 内部编码与 DCA 不可能性、SCASE（USENIX Security 2025）、BGE 代数攻击（2004）
> **边界**：与 `pwn-shellcode-rolling-xor.md` 分工，后者给编码器与解码 stub 的最小功能骨架，本文只讨论密钥以何种形态被拆散与恢复；`pwn-stub-polymorphism.md` 处理同一解码逻辑的指令级变体，不涉及密钥分布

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

先回答三个问题：密钥是否存在单一存放点？密钥与解码逻辑是否同源？恢复成本是否高于「直接让程序自己解码、然后把结果 dump 出来」？下表按现象给出可执行判据。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| `.rodata`/`.data` 无 256B 高熵表 | 密钥不在单点，或表按 nibble 拆开 | 统计各节熵，找 `movzx` + 大基址索引 |
| 解码循环内 `cmp`/`setcc`/`cmov` 密集 | key 由比较结果派生 | 在写点记录比较操作数与其结果 |
| 两次运行分支数/耗时不同 | key 与状态或环境绑定 | 固定环境重复运行，做差分 |
| 常量被拆成多段立即数跨函数拼接 | 秘密共享 `k = k1 ^ k2 ^ ...` | 找 combine 点（xor/add/lea） |
| switch 表 + 状态变量紧跟 XOR 写内存 | 控制流携带 key（与平坦化交叉） | 记录状态变量取值序列 |
| angr 30s 内到不了解码完成点 | 路径爆炸成立 | 切片为逐字节子问题 |
| 出现哈希常量与逐字节乘法 | `key_i = H(seed, i)` | 提取 seed 与轮函数常量 |
| `.text` 远大于逻辑所需 | 表被内联展开成基本块 | 按函数边界切出候选表 |
| 写点前调用 `mprotect`/`VirtualProtect` | 解码完成后才给执行权 | 断在写点，而不是执行点 |
| 运行时检测 `ptrace`/`IsDebuggerPresent` | 密钥派生受调试状态影响 | 先 patch 检测分支再 trace |
| 解码只被调用一次且结果不落盘 | 密钥一次性派生，无法重复采样 | 用 `rr record` 抓单次执行后回放 |
| 同一函数里出现两套互不引用的常量池 | 双表或多表轮换 | 分别对每张表采样，标注轮次 |
| 输入长度被强制为 16 的倍数 | 分组密码式派生（按块换 key） | 按块对齐分析，逐块求 key |
| 解码前出现 `cpuid`/`rdtsc` | 环境派生或反调试 | 先记录原始返回值，再离线复算 |

补充四条快速分流：

- 若明文侧有已知样本（例如同一编码器产出的两条密文），优先用已知明文求密钥流，成本接近零，不必碰符号执行。
- 若密钥流熵接近 8.0 且无周期，且 `.text` 中分支密度极高，基本可判定为「查表 + 分支」混合形态，直接上动态 trace。
- 若静态反汇编里出现与 AES 轮常量（`0x9D`、`0x3F` 等）无关但成组的大表索引，先怀疑 T-box 而不是自定义 S-box。
- 若样本在两次运行中给出不同输出，先排除 ASLR 与时间戳，再考虑密钥与环境绑定；把 `setarch -R` 关掉随机化后重跑是最省事的一步。

## 核心知识点

### 三种拆分形态与它们的静态痕迹

白盒密码学的原始动机是把密钥融进实现，使攻击者拿到二进制也读不出 key。落到 CTF 的解码器上，可以归纳为三类：

- **查表融合（T-box）**：把 S-box 与列混合、密钥加合并成一张表。经典构造是 `y = T[x ^ k] ^ ...`，密钥字节被吸收进表的索引偏移或输出常量。静态看到的是「一堆索引 + 异或」，看不到 key。
- **秘密共享**：`k = k1 ^ k2 ^ ... ^ kn`，每个份额单独放在不同函数或不同基本块里，只有执行到使用点才组合。静态读到的是若干无意义的立即数。
- **控制流携带**：每个密钥字节由一个不透明谓词的两个分支之一产出，`if (opaque_true) k_i = a; else k_i = b;`。真正的 key 只在执行路径上出现，常量折叠无法直接算出。

三者的恢复难度不同：查表融合要靠代数或侧信道；秘密共享要靠找 combine 点；控制流携带要靠动态 trace。CTF 里最常见的是第三种的低配版：`cmp` + `cmov` 生成 key 字节。

### 密钥流与偏移的绑定关系

解码密钥通常不是固定 4 字节循环，而是位置的函数。常见形式：

```
k_i = K[(i + seed) & 0xff]        # 表驱动，周期 256
k_i = k ^ i                        # 偏移异或，退化情形
k_i = H(seed || i)                 # 哈希派生，无短周期
k_i = T[i >> 4][i & 0xf]          # 页/半字节绑定
```

判据很直接：把同一明文放在不同偏移解码，若密文随之整体变化，则密钥与偏移绑定；若仅头部变化，则是 `k ^ i` 一类弱绑定。这条判据比读代码更快，遇到混淆时优先用它。

### 时效性：当前版本窗口与失效分层

| 技术 | 公开时间 | 生效窗口 | 当前状态（2026-12） | 被谁取代或补足 |
|---|---|---|---|---|
| Chow 等人的 T-box 白盒 AES | 2002 | 单机静态分析 | 已封堵（作为保密手段） | BGE 代数攻击（2004） |
| BGE 攻击 | 2004 | 无内部编码的查表实现 | 可用 | 至今仍是查表型白盒的基准攻击 |
| DCA（差分计算分析） | 2015–2016 | 无内部编码或编码弱的实现 | 可用 | 2019 Rivain–Wang 扩展到内部编码 |
| nibble/仿射内部编码 | 2010s 起 | 抗 DCA 的一线手段 | 条件可用（编码强度决定） | TCHES 2024 证明无法完全阻止 DCA |
| 可更新白盒密码（EWEMrl、Haystack 方向） | 2025（eprint 2025/1221、2025/1635） | 研究原型，无标准 | 条件可用 | 尚无工程化实现，CTF 里基本见不到 |
| 侧信道引导的符号执行（SCASE） | USENIX Security 2025 | 通用二进制 | 可用 | 补足纯静态符号执行的路径爆炸 |
| 每轮随机化表次序 + 随机化编码 | 2023–2024 | 高价值实现 | 条件可用 | 只延长攻击成本，TCHES 2024 判定不构成阻断 |
| 掩码与内部编码组合 | 2024–2025 | 支付/DRM 场景 | 条件可用 | 仍受侧信道引导类方法影响 |
| 平台执行层限制 | Win11 22H2+ XFG、24H2 内核 shadow stack；Linux 6.x eBPF fileless | 2023–2026 | 限制的是控制流劫持与执行，不限制密钥保密 | 见 `pwn-windows-cfg-bypass.md`、`pwn-cet-shadow-stack.md` |

结论要写清楚：拆分只抬高「静态阅读」的成本，不抬高「动态与侧信道」的成本。2024–2026 的三条结论——内部编码挡不住 DCA（TCHES 2024）、符号执行需要外部侧信道引导才能收敛（SCASE 2025）、可更新白盒仍是原型——共同说明：**在 CTF 的时间预算内，拆分应当按「拖慢 10–30 分钟」来设计，而不是按「不可恢复」来设计**。超过这个量级的防护通常需要真实硬件特性，不属于纯用户态题目。

### 恢复成本：路径数与约束规模

设解码器有 `s` 个状态、每个状态派生 `b` 个候选值，盲目搜索的路径上界是 `b^s`。这个数字决定了工具选择：

- `b^s < 2^24`：直接穷举或符号执行都很快，z3 每条路径几秒内收敛。
- `2^24 < b^s < 2^40`：必须有约束剪枝，否则 angr 会在状态合并阶段耗尽内存。
- `b^s > 2^40`：静态路线基本不可行，转动态 trace 或用侧信道把未知量降到 8–16 bit。
- 注意「状态数」不等于「基本块数」：解码器常把状态存在栈槽里，`s` 应按实际取值枚举数估计，而不是按分支数猜。
- 路径合并（state merging）能把 `b^s` 压到 `b * s`，但代价是约束体积膨胀；在 2 GB 内存内通常只能合并到 10^4 量级的状态。

BGE 之所以是分水岭，是因为它用表之间的代数恒等式把密钥恢复变成了多项式时间的过程，不随轮数指数增长；这也是为什么 2004 年之后「只靠查表保密」被判为已封堵。反过来，2004 年之后的新构造都在引入非线性编码与随机化，攻击成本重新回到指数级。

### 白盒实现的侧信道：DCA 与内存访问模式

DCA 的前提很朴素：只要实现会按 `x ^ k` 去索引一张表，那么表地址的低位就泄露了 `x ^ k`。攻击者不需要功耗曲线，只需要**每次查表的地址**与已知明文。步骤是：对每个密钥字节假设 `k*`，算出中间值 `v = x ^ k*`，按 `v` 的某一位把 trace 分成两组，比较两组地址分布的差异；正确的 `k*` 会让差异显著。

在 CTF 环境里落地有三条路：

- `perf mem record -e mem:0x...` 采样，粒度粗但无需改程序。
- `valgrind --tool=lackey --trace-mem=yes` 全量记录，输出极大，需要按地址区间过滤。
- 硬件 watchpoint 打在表基址上，命中次数即为索引访问次数；配合单步可精确到每次访问。
- 缓存行粒度只能泄露索引高位：256 项 × 8 字节 = 2 KiB，跨 32 条缓存行，单次访问只暴露 5 bit；要恢复完整索引需要多轮不同对齐的采样。
- 在 CTF 里不必追求完整 DCA：先用 watchpoint 确认「索引确实由明文参与」，再退回到已知明文求 key，通常更快。

内部编码（nibble 编码、双仿射）会把地址打乱，使「按位分组」失效；TCHES 2024 的结论是这类编码只能提高样本需求，不能消除泄漏。对 CTF 而言这意味着：**只要表在内存里、索引由明文参与，就存在可利用的地址侧信道**，区别只是需要多少条 trace。

### CTF 中的可验证性

「静态看不到密钥」是个可测量命题，别用感觉判断。给出三条可复现的验收标准：

1. `strings -a` 与 `objdump -s -j .rodata` 中不存在长度 ≥16 且熵 >7.0 的连续块。
2. 在 30 秒 / 2 GB 限制下，angr 无法从入口到达「解码完成」地址（用 `simgr.explore` 的 `find` 判定并记录耗时）。
3. 程序至少保留一个可观测的 leaker：输出长度、退出码、时间差或后续行为差异——否则题目对解题者也不可解。

反例同样重要：把 key 从 CPUID 派生（见 16 号选题的环境绑定设计）会让「换机即失效」，在比赛环境里往往表现为本地能跑、远程 flag 拿不到。这类设计不是更强的拆分，而是把可解性外包给了环境。

### 一个最小 T-box 模型的逐步还原

把问题缩到 8-bit 输入、8-bit 输出的单表，假设 `y = T[x ^ k]`，其中 `T` 与 `k` 都未知。可复现的还原顺序是：

1. 准备 256 个已知 `x`，采样得到 256 个 `y`，构成观测表。
2. 对每个候选 `k*`，令 `T*[x] = y[x ^ k*]`（即按 `k*` 重排观测表）。
3. 用差分均匀度或线性度给 `T*` 打分；正确 `k*` 会让差异呈现「相邻项斜率一致」的结构，错误 `k*` 则近似随机。
4. 结合 `T` 的已知构造（S-box 与列混合融合）反推剩余常量。

这一步的意义在于说明：**只要攻击者能控制输入并观测输出，单表白盒就退化成至多 256 次查询**。真实实现靠内部编码把输入输出都编码掉，观测表变成 `T_enc[E1(x)] = E2(T[x])`，必须先剥离 `E1/E2`；剥离编码正是 DCA 与代数攻击要解决的部分，也是 2024 年之后所有构造的安全边界。

在 CTF 里很少遇到完整白盒 AES，更常见的是「一次解码 + 一张 256 项表」。此时第 2–3 步就够了，甚至不需要第 4 步。

## 攻击链与解题流程

Step 1–5 按「先找写点、再取密钥流、再判形态、再求解、最后验收」推进。每步都给了失败分支，实际比赛中大多数时间花在分支处理上。

**Step 1｜定位解码写点**

**目的**：找到把解码结果写进目标缓冲的那一条 store，确认 key 参与运算的指令位置。

**命令**：
```bash
# 先确认有没有运行时改权限，决定断点应打在哪一侧
objdump -d --no-show-raw-insn ./chal | grep -nE 'mprotect|syscall|VirtualProtect' | head
gdb -q ./chal -ex 'set pagination off' -ex 'b *0x4012ab' -ex 'run < in.bin'
```

**失败分支**：断点不命中，说明解码发生在 fork 后的子进程（`set follow-fork-mode child`）或写点由 `rep movs` 批量完成（改断在 `rep` 前并单步）。若命中后看到的是 `mprotect` 而非写内存，说明解码已结束，需回退到调用者栈帧继续找。

**Step 2｜采集密钥流**

**目的**：在写点前记录「源字节 / key 字节 / 目标字节」三元组，得到完整或部分密钥流。

**命令**：
```gdb
b *0x4012ab
commands
  silent
  printf "%02x %02x %02x\n", *(unsigned char*)$rsi, *(unsigned char*)$rdx, *(unsigned char*)$rdi
  c
end
```

**失败分支**：寄存器被优化掉时改读内存操作数（`x/bx $rsi`）；若 key 在 XMM 寄存器（AES-NI 路线），断在 `aesdec` 前读 `xmm`；若解码是 SMC（自修改），写点即代码段，需要先 `mprotect` 恢复写权限才能设断。

**Step 3｜判定拆分形态**

**目的**：决定后续用代数、符号执行还是动态重建，避免在错误路线上烧时间。

**命令**：
```bash
r2 -q -c 'aaa; s sym.decode; pdf' ./chal | sed -n '1,120p'
# 统计分支密度与状态变量引用次数
r2 -q -c 'aaa; s sym.decode; agfj' ./chal | python3 -c 'import sys,json; g=json.load(sys.stdin); print(len(g[0]["blocks"]))'
```

**失败分支**：函数被内联（无符号、无独立基本块）时按调用图回溯到 `main`；若反汇编出现大量无效指令，说明存在数据与代码混排，改用 `objdump -D -b binary` 对解码后的缓冲重新反汇编。

**Step 4｜求解密钥（静态优先，动态兜底）**

**目的**：在路径规模可控时用符号执行或 z3 求出 key；规模过大则退化为逐字节切片。

**命令**：
```python
import angr
p = angr.Project("./chal", auto_load_libs=False)
sm = p.factory.simgr(p.factory.entry_state())
sm.explore(find=0x401400, num_find=1)   # 解码函数返回点
if sm.found:
    print(sm.found[0].posix.dumps(1)[:64])
```

**失败分支**：`explore` 超时或无 found，先把 `find` 改成「目标缓冲前 4 字节等于已知 ELF 魔数」的内存约束；仍不行则按字节切片：固定其余字节为具体值，只让 `key_i` 符号化，逐字节求解。若约束里含 `%`/`idiv`，用 `z3` 显式建模无符号除法，别交给 angr 的默认近似。

**Step 5｜验收与回归**

**目的**：确认恢复出的密钥流在语义上成立，而不是「碰巧让某个分支通过」。

**命令**：
```bash
python3 - <<'PY'
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
code = open("decoded.bin","rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_64)
ok = sum(1 for _ in md.disasm(code, 0x1000))
print("有效指令条数:", ok, "覆盖率:", ok/max(1,len(code)/4))
PY
```

**失败分支**：反汇编覆盖率低说明密钥错位（差 1 字节或大小端反了）；若覆盖率正常但运行崩溃，检查是否漏掉了尾部校验（长度、校验和、magic）。验收必须同时满足：解码结果可反汇编、长度与头部自描述一致、在隔离进程中执行不触发非法指令。

**排障顺序（失败时按此顺序缩短排查面）**

1. 断点命中次数 ≠ 解码长度 → 先怀疑写点选错（`rep movs`、向量化 store、SMC）。
2. 命中次数正确但 key 恒定 → 说明取到的是外层循环变量，需进一层到字节级循环。
3. key 每次运行都不同 → 排除 ASLR 后检查 `cpuid`/`rdtsc`/环境变量，转为确定性输入。
4. 解码结果前 4 字节对但后续错 → 密钥流错位，检查是否有头部自校验或长度前缀。
5. 静态符号执行从不收敛 → 直接放弃静态路线，改用 trace 重建状态机。
6. 所有路线都失败 → 回头确认题目是否只需要「让程序自己解码」，dump 内存比重建密钥更省时间。

## 常见变体与绕过

下列 10 条按「恢复难度」从低到高排列，前 5 条在 CTF 中出现频率最高。每条都标了失效条件——出题与解题两侧都应先看失效条件，再讨论强度。

1. **T-box 融合**：把 S-box 与列混合合并，密钥吸收进表索引。失效条件是表足够大且被完整 dump——单表即可反推密钥偏移。
2. **nibble 编码 + 双仿射**：每 4 bit 一层编码，表之间用仿射变换衔接。它能提高 DCA 的样本需求，但对已知明文攻击无效。
3. **XOR 秘密共享**：`k = k1 ^ k2 ^ k3`，三个份额分放三个函数。失效条件是 combine 点过于集中，一处断点即可拿到全部份额。
4. **加法/乘法掩码**：在 `mod 2^32` 或 `GF(2^8)` 上做掩码，组合时用 `sub`/`imul`。它对按位 DCA 更稳，但会引入可识别的 `imul` 常量。
5. **控制流携带**：不透明谓词选分支产出 key。静态看是两个常量，动态看只有一个生效。失效条件是分支条件可被常量传播折叠（`-O2` 下常见）。
6. **哈希派生**：`key_i = H(seed, i)`，无短周期、无表可提。失效条件是 seed 短且轮函数已知——此时可直接复算。
7. **表拆分与内联**：一张 256 项表拆成 16 张 16 项表，或按函数内联展开。失效条件是拆分后仍共用同一基址寄存器。
8. **多表轮换**：每 16 字节换一张表（模仿 AES 轮密钥）。失效条件是轮换索引可被 trace 直接读出。
9. **环境派生**：key 由 CPUID/卷序列号/MAC 派生，换机即失效。它不是更强的保密，而是把可解性绑定到环境，远程利用时常直接失败。
10. **反调试耦合**：检测到调试器时切换到错误的 key 分支。失效条件是检测点可被 patch，patch 后密钥流恢复原状。

三条组合建议：

- 只求「拖时间」：选项 1 + 7（表拆散 + 内联），静态阅读成本最高，动态成本几乎不变。
- 只求「抗已知明文」：选项 6（哈希派生），代价是密钥流无法复用，且必须保证 seed 不可提取。
- 只求「抗 dump」：选项 9（环境派生）最有效，但它把可解性绑定到环境，比赛中容易变成不可解题目。

## 工具与脚本模板

| 工具 | 用途 | 最小命令 |
|---|---|---|
| gdb + pwndbg | 写点断点、内存观察 | `b *0x4012ab` / `watch *(char*)$rdi` |
| angr | 符号执行到解码完成点 | `p.factory.simgr(...).explore(find=0x401400)` |
| z3 | 手工建模逐字节约束 | `Solver(); s.add(k ^ x == y)` |
| capstone | 解码结果可执行性校验 | `Cs(CS_ARCH_X86, CS_MODE_64).disasm(...)` |
| radare2/rizin | 分支密度与基本块统计 | `r2 -q -c 'aaa; agfj' ./chal` |
| objdump | 段熵与常量扫描 | `objdump -s -j .rodata ./chal` |
| perf | 内存访问采样（DCA 低成本版） | `perf mem record -e mem:0x401000:rw` |
| valgrind lackey | 全量访存 trace | `--tool=lackey --trace-mem=yes` |
| unicorn | 在沙箱里单步解码器 | `Uc(UC_ARCH_X86, UC_MODE_64)` |
| Triton | 动态符号执行、指令级建模 | `TritonContext(); ctx.concretize(...)` |
| rr | 可回放的多轮 trace | `rr record ./chal` |
| pwntools | 打包输入、驱动交互 | `pwn.process('./chal')` |
| Intel PT / libipt | 指令级 trace，可回放每一次表索引 | `pttracer`/`libipt` 解码包 |
| QBDI / DynamoRIO | 细粒度动态插桩，统计访存 | `QBDI` 的 `MemoryAccess` 回调 |

安装与版本提示：`angr` 9.x 之后 `explore` 的 `find` 支持地址与 lambda 两种形式；`capstone` 5.x 起 `Cs.disasm` 的 `count` 语义有变化，脚本里显式传 `count=0` 更稳；`radare2` 5.8+ 的 `agfj` 输出字段与 5.5 不同，解析时按 `blocks` 键取。

下面这个脚本只读两个文件，输出密钥流的统计特征，用来在 30 秒内判断「定长 key / 位置相关 key / 哈希派生」三类形态。它不做解密，也不生成任何可执行内容。

```python
#!/usr/bin/env python3
# ks_probe.py —— 从（密文, 明文）对恢复 XOR 密钥流并判定其形态
# 用法: python3 ks_probe.py encoded.bin plain.bin [encoded2.bin]
# 说明: 仅处理 XOR 型编码；加法型编码把 ks() 换成 (c-p) & 0xff 即可
import sys, math, collections


def rd(path):
    with open(path, "rb") as f:
        return f.read()


def ks(cipher, plain):
    n = min(len(cipher), len(plain))
    return bytes(cipher[i] ^ plain[i] for i in range(n))


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in collections.Counter(b).values())


def same_ratio(a, b):
    n = min(len(a), len(b))
    if n == 0:
        return 0.0
    return sum(1 for i in range(n) if a[i] == b[i]) / n


def best_period(k, maxp=64):
    best = (0, 0.0)
    for p in range(1, min(maxp, len(k) // 2) + 1):
        r = same_ratio(k[:-p], k[p:])
        if r > best[1]:
            best = (p, r)
    return best


def main():
    if len(sys.argv) < 3:
        print("用法: python3 ks_probe.py encoded.bin plain.bin [encoded2.bin]")
        return 1
    enc, plain = rd(sys.argv[1]), rd(sys.argv[2])
    k = ks(enc, plain)
    print(f"[+] 密文 {len(enc)}B 明文 {len(plain)}B 密钥流 {len(k)}B")
    print(f"[+] 密钥流熵 {entropy(k):.3f} bit/byte（接近 8.0 说明无重复结构）")
    p, r = best_period(k)
    print(f"[+] 最强周期 p={p} 匹配率 {r:.2%}（>90% 基本可判定为定长表）")
    print(f"[+] 高频 key 字节 {collections.Counter(k).most_common(4)}")
    if len(sys.argv) > 3:
        k2 = ks(rd(sys.argv[3]), plain)
        n = min(len(k), len(k2))
        print(f"[+] 两样本密钥流一致率 {same_ratio(k[:n], k2[:n]):.2%}")
        print("    高 → 与明文位置绑定；低 → 与内容或运行时状态绑定")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 按 S-box 求逆得到的 key 全错 | T-box 把列混合融合进了表，单表已不是纯 S-box | 用已知明文对单字节做映射表，检查是否满足 `T[x^k]` 的异或结构 |
| 只拿到第一组密钥字节 | 断点打在循环入口而非写点 | 统计断点命中次数是否等于解码长度 |
| 密钥流被当成 4 字节循环 | 实际是逐字节或逐 nibble 派生 | 用 `ks_probe.py` 看周期与高频字节 |
| angr 长时间无 found 且内存暴涨 | 未做切片，状态数指数增长 | 设 `simgr.explore` 的 `num_find=1` 并限制内存，改逐字节 |
| `strings` 找不到 seed 就放弃 | seed 被拆成多段立即数 | 对 `.text` 做常量共现统计，找相邻 `mov` 立即数 |
| 符号执行结果与动态不一致 | 把 `sar` 当 `shr`、把有符号除法当无符号 | 在 z3 中用 `LShR`/`UDiv` 显式建模 |
| 容器里 `perf` 无输出 | `perf_event_paranoid` 限制 | 改 ptrace watchpoint 或 `valgrind lackey` |
| 本地可解、远程失败 | key 由 CPUID/主机名等环境量派生 | 对比两份环境的派生输入，确认绑定源 |
| 打分函数选错导致 `k*` 落在噪声上 | 只用一次采样，差分信号被编码掩盖 | 扩大样本到 10^3 条，检查最优与次优分差是否 >3σ |
| 把解码器当成纯 XOR 却解出乱码 | 实际是加法或 `rol` 编码 | 用 `ks_probe.py` 的加法分支交叉验证，比较两种假设下的熵 |

## 进阶方向

- 与 `pwn-stub-control-flatten.md` 组合：状态机既是控制流混淆也是密钥份额的载体，恢复顺序是先还原状态转移表、再在其中定位 key 份额。
- 与 `pwn-decoder-fingerprint.md` 联动：拆分后的解码器往往失去常见 stub 字节序列，这既是副作用也是可利用的规避手段。
- 与 `pwn-arm64-pac-mte.md` 对照：PAC/BTI 限制的是控制流完整性，不限制数据侧的解码与密钥派生，两条线要分开评估。
- 研究侧建议从 TCHES 2024 的「内部编码不能阻止 DCA」入手，把结论迁移到非密码场景：XOR 解码器的中间值假设空间只有 256，DCA 的样本需求远低于 AES。
- 若题目给出远程服务，优先找 leaker（长度、时间、错误信息），它通常比符号执行更快地把未知量压到可解范围。
- 出题侧可反向使用本文：先确定「解题者能用什么观测」，再决定拆几层；没有观测口的拆分只会让题目不可解，而不是更难。
- 想做完整白盒，建议直接在 AES-128 的 T-box 上练习 BGE 的三个步骤（求差、消元、定位），再迁移到自定义解码器；这套推导在 CTF 里几乎用不到全部，但能建立「表即密钥」的直觉。
- 阅读顺序建议：本文 → `pwn-stub-polymorphism.md`（形态）→ `pwn-decoder-fingerprint.md`（检测侧）→ 回到本文做恢复。

## 参考来源

1. Billet、Gilbert、Ech-Chatbi，Cryptanalysis of a White Box AES Implementation（SAC 2004）—— <https://link.springer.com/chapter/10.1007/978-3-540-30564-4_16>（访问于 2026-12-14）
2. Castelnovi、Houzelot，On the (Im)possibility of Preventing Differential Computation Analysis with Internal Encodings（TCHES 2024）—— <https://tches.iacr.org/index.php/TCHES/article/view/11684>（访问于 2026-12-14）
3. Rivain、Wang，Analysis and Improvement of Differential Computation Attacks against Internally-Encoded White-Box Implementations（2019）—— <https://eprint.iacr.org/2019/076>（访问于 2026-12-14）
4. Chakraborti 等，Haystack ciphers: White-box countermeasures as Symmetric encryption（2025）—— <https://eprint.iacr.org/2025/1635>（访问于 2026-12-14）
5. Chakraborti 等，EWEMrl: A White-Box Secure Cipher with Longevity（2025）—— <https://eprint.iacr.org/2025/1221>（访问于 2026-12-14）
6. Weber 等，SCASE: Automated Secret Recovery via Side-Channel-Assisted Symbolic Execution（USENIX Security 2025）—— <https://www.usenix.org/system/files/usenixsecurity25-weber.pdf>（访问于 2026-12-14）
7. A survey of research on white-box cryptography（Journal of Cybersecurity, 2024）—— <https://www.journalofcybersec.com/EN/10.20172/j.issn.2097-3136.240603>（访问于 2026-12-14）
8. angr 官方文档（符号执行、状态管理与 explore 语义）—— <https://docs.angr.io/>（访问于 2026-12-14）
