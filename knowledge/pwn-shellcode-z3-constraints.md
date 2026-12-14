---
title: "CTF Pwn - Z3 求解坏字符约束"
categories: ["pwn"]
topics:
  - "坏字符建模：字节集约束到位向量谓词"
  - "立即数承载点：xor/add/sub/rol 与等价指令链"
  - "三种求解形态：单立即数、异或链、字母表合成"
  - "求解成本：深度、位宽、超时与最小化"
  - "求解失败归因与结果验证闭环"
signals:
  - "目标过滤 \\x00 \\x0a \\x0d 等字节，直接写出的期望字节被拦"
  - "载荷长度被硬限制，需要最少指令数完成同一语义"
  - "同一语义存在多种编码，需要自动挑一种而不是手试"
  - "手工穷举立即数组合已经超过三轮回合仍无解"
  - "需要证明「该黑名单下不存在单字节解」而不是继续试"
  - "跨架构（x86-64/AArch64/RISC-V）指令编码不同，需要可参数化搜索"
  - "需要交付可复现的求解脚本，而不是一次性算出的结果"
load_when: "当坏字符过滤导致无法直接写出期望字节、需要用 SMT 求解器搜索等价指令序列、或需要证明某模板无解时加载本文"
---

# CTF Pwn - Z3 求解坏字符约束

> **适用版本**：z3-solver 4.13+ 至 5.5.0（2026-12-05 发布）；pwntools 4.15.1；capstone 6.0.0-Alpha11；keystone 0.9.2；Linux 6.12/6.18 LTS 与 7.x；x86-64 与 AArch64 双架构
> **最后更新**：2026-12-14
> **覆盖**：把坏字符集翻译成位向量约束，搜索等价指令序列，并判断无解时该换哪个模板
> **参考**：Z3、z3py、Intel SDM
> **边界**：本文只把「允许字节集」当输入做求解；该集合怎么来（URL/JSON/XML 元字符）见 `pwn-shellcode-meta-safe.md`；层数与长度自描述见 `pwn-nested-decoder.md`；解出后需要改页权限见 `pwn-smc-self-decoder.md`

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

见到「写不出想要的字节」时才该上求解器；先按现象判断是模板不对、深度不够，还是根本没有解。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 过滤 `\x00` `\x0a` `\x0d` | 典型 C 字符串与行读取约束 | 建模为逐字节 `!=`，深度 1 通常无解，直接上链式 |
| 过滤 `%` 或九个元字符 | 入口是格式化串或 Web 层 | 先固化允许集，再交给本文；集合来源见元字符那篇 |
| 可用长度 < 64 字节 | 体积是硬约束 | 用 `Optimize` 最小化链深度，而不是先求通再压缩 |
| 手工已试过 3 种编码 | 试错成本高于建模成本 | 直接写约束，别继续手拼 |
| 反汇编出现 `(bad)` 或乱码 | 字节合法但指令边界错位 | 约束里补「指令起始偏移」，或加 `jmp short` 跳过 |
| 求解返回 sat 但执行崩 | 少写了语义约束（位宽/字节序） | 用 `Extract` 拆字节后逐项断言 |
| 求解返回 unsat | 该模板在给定深度内确实无解 | 提高深度，或换模板（`sub`/`add`/`rol`） |
| 同一脚本两次结果不同 | 未固定目标或未加最优目标 | 加 `Optimize` 的 minimize，别依赖模型默认值 |
| z3 长时间不返回 | 位宽大 + 非线性（乘/除） | 降位宽、去乘除、加 `timeout` |
| 换架构后立即数变了 | 字节序与立即数编码规则不同 | 小端按 `Extract` 拆，ARM64 走 `MOVZ/MOVK` |

## 核心知识点

### 建模三件套：字节向量、坏字符谓词、语义等式

- 字节向量：把每个待求立即数声明成 `BitVec("k0", 32)`，而不是 Python int——int 无法被约束。
- 坏字符谓词：对每个 8 位切片加 `b != bad`，把黑名单展开成逐条约束；不要试图写「不在集合里」的集合成员约束，位向量没有集合语义。
- 语义等式：`acc == target` 描述「这些立即数作用后必须得到目标值」，是把指令行为翻译成代数的唯一地方。
- 三件套齐全后，`check()` 的返回值才有意义：`sat` 表示存在字节合法的解，`unsat` 表示该模板 + 该深度下不存在。

### 立即数是可解性的唯一入口

- x86-64 常见承载 1–4 字节立即数的指令族：`80/81/83` 组（算术立即数）、`6a/68`（push）、`69/6b`（imul）、`c6/c7`（mov）、`b0–bf`（mov 到寄存器）、`a8/a9`（test）。
- AArch64 的算术立即数受位掩码编码限制（`AND/ORR/EOR` 只能表示特定重复位模式），`MOVZ/MOVK` 只能一次构造 16 位块，`ADD/SUB` 立即数只有 12 位——想构造任意 32 位常量必须多指令合成。
- RISC-V 64 的 `ADDI` 是 12 位符号扩展，`LUI` 是 20 位，构造大常量同样要链式。
- 结论：x86 的立即数字节自由度高，单条指令就可能承载 4 个受约束字节；ARM 系几乎必然要「多条指令 + 合成」，因此求解器的角色从「找立即数」变成「找指令序列」。

### 三种求解形态：单立即数、异或链、字母表合成

- 单立即数形态：要求 `xor eax, imm32` 的 `imm32` 四个字节全部合法。当允许集是全部 256 个字节的子集时，这等价于「目标的每个字节都合法」，一般 unsat。
- 异或链形态：`acc = seed ^ k1 ^ k2 ^ ... ^ kn`，只要求每个 `k` 的字节合法。因为异或可自由分配，深度 3 时搜索空间巨大而约束只是逐字节排除，几乎必然 sat。
- 字母表合成形态：允许集小到无法承载立即数时（例如只剩 20 个字节），改为在「短指令序列」上做 BFS，用求解器只做最终验证。此时问题从 SMT 变成图搜索。
- 选择顺序：先跑 pwntools 内置编码器（`xor`/`delta`/`printable`），失败再上异或链，最后才写合成器。这个顺序能省掉 90% 的建模工作。

### 语义约束必须写全，否则模型是假的

- 只写 `acc == target` 不够：还要写「每条指令的编码 = 操作码字节 + 立即数字节」，否则解出来的数没法落进指令。
- 拆字节用 `Extract(8*i+7, 8*i, v)`，这是第 `i` 个小端字节；写成 `Extract(8*i, 8*i+7, v)` 会静默得到错误位宽或异常。
- 忘记 `ZeroExt`/`SignExt` 会在混合位宽时静默截断，表现为「求解通过但值不对」。
- 验证闭环：求解 → 反汇编 → 断言字节集 → 回放，四步缺一不可；求解器只保证字节合法，不保证指令边界正确。

### 时效性：当前版本窗口与失效分层

- **可用**：z3 5.5.0（2026-12-05 发布）的 z3py 公共接口 `BitVec`/`Solver`/`Optimize`/`If`/`Extract`/`model()` 在 4.x 与 5.x 上用法一致，本文脚本按此书写；若绑定版本未知，先 `pip show z3-solver` 确认再跑。
- **可用**：pwntools 4.15.1（2026-11-17）的 `pwnlib.encoders.encode(raw, avoid=..., expr=...)` 仍提供 `xor`/`delta`/`printable`/`alphanumeric` 编码器，是「先跑内置、再上求解器」的正确起点。
- **条件可用**：keystone 0.9.2 自 2017 年后未再发新版，对新扩展指令支持缺失；需要汇编新指令时改用 capstone 6.0.0-Alpha11（2026-09-21）做反汇编校验，或直接用 `as`/`nasm` 落盘。
- **已失效**：把 i386 的 `ascii_shellcode` 当通用方案。它只覆盖 32 位，且依赖 `\`、`-`、`%`、`T`、`X`、`P` 等字符，在 x86-64 与九元字符黑名单下都不可直接使用。
- **被谁取代**：SMT 求解 + 指令合成取代了手工查表；但求解器不理解指令边界，反汇编复核这一步从「可选」变成「必须」。
- **版本锚点**：z3 5.5.0（2026-12-05）、capstone 6.0.0-Alpha11（2026-09-21）、pwntools 4.15.1（2026-11-17）、Linux man-pages 6.20（2026-02-11）。

### 求解成本：深度、位宽与超时

- 深度 `n` 的异或链名义搜索空间是 `256^(4n)`，但逐字节排除约束剪枝极强，深度 3 在普通机器上通常秒级。
- 位宽 64 与 32 的最坏情况差异明显；能不写 64 就不写，只有构造地址时才需要 64 位。
- 永远加 `s.set("timeout", 5000)` 兜底：超时后降深度或换模板，比盯着卡死的进程强。
- 用 `Optimize` 最小化「链深度」或「非零字节数」时，目标函数要简单（线性），否则求解时间会反超收益。

## 攻击链与解题流程

### Step 1 —— 把黑名单变成可判定的谓词。

**目的**：把「服务端不接受这些字节」从描述变成可执行的集合，避免后续每一步都靠回忆。

**命令**：

```python
BAD = [0x00, 0x0a, 0x0d, 0x25]
print([hex(b) for b in BAD], "count =", len(BAD))
print("allowed =", 256 - len(BAD))
```

**失败分支**：若黑名单来自动态探测（不同请求返回不同状态码），先跑探测脚本固化集合，再回来建模；集合不稳定时任何求解结果都不可复用。

### Step 2 —— 先跑内置编码器，避免重复造轮子。

**目的**：确认「现成方案是否已覆盖」，把建模留给真正需要的情况。

**命令**：

```python
from pwn import encode, context
context.clear(arch="amd64")
raw = bytes([0x48, 0x31, 0xc0, 0x0f, 0x05])
try:
    print(encode(raw, avoid=bytes([0x00, 0x0a, 0x0d])))
except Exception as e:
    print("encoder failed:", type(e).__name__, e)
```

**失败分支**：抛 `EncoderError` 或产物仍含坏字节，说明该黑名单下内置编码器无解，转 Step 3；不要为了「让它过」而放宽 `avoid`。

### Step 3 —— 用 z3 求异或链。

**目的**：在给定深度内找到字节合法且语义正确的立即数序列；同时得到「深度下界」这一可复现结论。

**命令**：

```python
from z3 import BitVec, Solver, Extract, sat

def chain(seed, target, depth, bad, bits=32):
    ks = [BitVec(f"k{i}", bits) for i in range(depth)]
    s = Solver(); s.set("timeout", 5000)
    acc = seed
    for k in ks:
        acc = acc ^ k
    s.add(acc == target)
    for k in ks:
        for i in range(bits // 8):
            b = Extract(8 * i + 7, 8 * i, k)
            for x in bad:
                s.add(b != x)
    return [s.model().eval(k).as_long() for k in ks] if s.check() == sat else None

print(chain(0, 0x000a0d25, 1, [0x00, 0x0a, 0x0d, 0x25]))  # 期望 None
print(chain(0, 0x000a0d25, 2, [0x00, 0x0a, 0x0d, 0x25]))  # 期望有解
```

**失败分支**：即使提高深度仍 `unsat`，说明异或语义下无解（例如目标本身被强制出现在结果里）；换模板为 `sub`/`add`，或接受「必须多一层解码」。

### Step 4 —— 反汇编复核指令边界。

**目的**：确认解出的字节序列真的被解码成预期指令，而不是从中间某处开始线性反汇编出的假象。

**命令**：

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md = Cs(CS_ARCH_X86, CS_MODE_64)
stub = bytes.fromhex("4889c84831050a0d0025")   # 任意候选，仅作演示
for ins in md.disasm(stub, 0x1000):
    print(f"{ins.address:x}: {ins.mnemonic} {ins.op_str}")
```

**失败分支**：出现 `(bad)` 或明显错位（如把立即数当操作码），说明约束漏了指令起始偏移；在数据前插 `jmp short` 对齐，或改用定长编码的模板。

### Step 5 —— 回放与体积核算。

**目的**：确认「解出来的东西」在目标长度预算内，且经过真实入口后仍成立。

**命令**：

```python
ks = chain(0, 0x000a0d25, 2, [0x00, 0x0a, 0x0d, 0x25])
assert ks and all(((k >> (8 * i)) & 0xff) not in (0x00, 0x0a, 0x0d) for k in ks for i in range(4))
print("keys:", [hex(k) for k in ks], "bytes:", 4 * len(ks))
```

**失败分支**：字节数超预算，用 `Optimize` 最小化深度后重算；若最小深度仍超预算，说明该黑名单下必须放弃「单层」，转嵌套解码器分层。

## 常见变体与绕过

1. **单立即数模板**：最快，但只适用于目标字节恰好全都合法的情况；失效条件是目标含任一坏字节。
2. **异或链**：本文主线，深度 3 通常足够；失效条件是目标被强制出现在中间状态（例如必须等于某个立即数）。
3. **加法/减法链**：进位耦合更强，需要额外写「无符号溢出」约束，否则解出的字节与预期不符。
4. **位旋转模板**：x86 的 `c1 /0 ib` 用常数次数旋转，适合「排除大量连续字节」的场景；失效条件是坏字节集在旋转下闭合。
5. **双指令合成**：`mov` + `xor` 组合，把 4 字节拆成两次 2 字节；代价是长度翻倍。
6. **字母表 BFS 合成**：允许集小到无法承载立即数时，在短指令序列上做广度优先；此时求解器只做验证，主力是搜索。
7. **64 位地址构造**：`movabs` 一次到位 vs 多次 `mov` + `shl` + `or`；后者字节更可控但更长。
8. **AArch64 `MOVZ/MOVK` 合成**：16 位一块，需 4 条指令构造 64 位；失效条件是半字块中落的字节全被禁。
9. **RISC-V `LUI/ADDI` 合成**：20 位 + 12 位，链式构造；注意 `ADDI` 的符号扩展。
10. **带自校验的解码器**：把 checksum 写成额外约束，让解本身可验证；代价是多一条比较指令。

## 工具与脚本模板

| 工具/命令 | 用途 |
| --- | --- |
| `z3-solver`（z3py） | 位向量约束求解，本文主力 |
| `pwntools pwnlib.encoders` | 内置 xor/delta/printable 编码器，先跑 |
| `capstone` | 反汇编复核指令边界 |
| `keystone` | 汇编回字节，与 capstone 交叉验证 |
| `ROPgadget` / `ropper` | 在已有二进制里找可用短序列 |
| `objdump -d` | 与 capstone 结果对照，排除解析差异 |
| `xxd` | 逐字节核对产物 |
| `rizin` / `radare2` | 交互式反汇编与 patch |
| `qemu-x86_64` | 无目标环境时跑通最小片段 |
| `unicorn` | 指令级模拟，统计实际写入区间 |
| `angr` | 需要符号执行求路径时作为替代 |
| `python -c "import z3; print(z3.get_version_string())"` | 确认绑定版本，避免 API 差异 |

可直接运行的异或链求解器（只读求解 + 自验证，不生成武器化载荷）：

```python
#!/usr/bin/env python3
# xor_chain.py —— 坏字符约束下的最短异或链求解与验证
from z3 import BitVec, Solver, Extract, sat

BAD = [0x00, 0x0a, 0x0d, 0x25, 0x26, 0x3d]   # 坏字符集
BITS = 32
WORD = BITS // 8

def byte_slices(v, bits=BITS):
    """按小端顺序拆出每个字节切片。"""
    return [Extract(8 * i + 7, 8 * i, v) for i in range(bits // 8)]

def solve_chain(seed, target, depth, bad=BAD, timeout=5000):
    """求 k0..k(depth-1) 使 seed ^ k0 ^ ... == target 且每个字节合法。"""
    ks = [BitVec(f"k{i}", BITS) for i in range(depth)]
    s = Solver()
    s.set("timeout", timeout)
    acc = seed
    for k in ks:
        acc = acc ^ k
    s.add(acc == target)
    for k in ks:
        for b in byte_slices(k):
            for x in bad:
                s.add(b != x)
    if s.check() != sat:
        return None
    m = s.model()
    return [m.eval(k).as_long() for k in ks]

def verify(ks, seed, target, bad=BAD):
    """在 Python 侧独立复算，防止模型与语义脱节。"""
    acc = seed
    for k in ks:
        acc ^= k
    assert acc == target, "语义不成立"
    for k in ks:
        for i in range(WORD):
            assert ((k >> (8 * i)) & 0xff) not in bad, "坏字节泄漏"
    return True

def min_depth(seed, target, limit=6, bad=BAD):
    """从 1 开始枚举深度，返回第一个有解的深度与密钥。"""
    for d in range(1, limit + 1):
        ks = solve_chain(seed, target, d, bad)
        if ks:
            return d, ks
    return None, None

if __name__ == "__main__":
    target = 0x000a0d25          # 四个字节里三个是坏字符，深度 1 必然无解
    one = solve_chain(0, target, 1)
    print("depth=1 ->", one)
    d, ks = min_depth(0, target)
    print(f"min depth = {d}, keys = {[hex(k) for k in ks]}")
    print("verified:", verify(ks, 0, target))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 求解通过但执行崩 | 只约束了值，没约束指令编码 | 反汇编产物，逐条核对助记符 |
| 同一目标两次解出不同值 | 未加最优目标，模型任取 | 加 `Optimize` 最小化深度/非零字节数 |
| `Extract` 抛参数异常 | 高低位写反或越界 | 断言 `lo <= hi < bits` 后再调用 |
| 深度 1 已 sat 但字节仍非法 | 黑名单元素写成 int 而非位向量 | 打印 `s.assertions()` 确认约束真的加入 |
| z3 卡死数分钟 | 位宽 64 + 乘除 | 降位宽、去乘除、设 timeout |
| 换架构后立即数全错 | 忽略字节序 | 小端按 8 位切片，ARM 走 `MOVZ/MOVK` |
| 解出的序列长度超预算 | 未核算指令总长 | 用 `bytes` 长度与预算表对比 |
| `encode()` 的 `avoid` 被误解 | `avoid` 是「禁止出现的字节」而非「允许」 | 用 `set(产物) & set(avoid)` 断言为空 |

## 进阶方向

- 把「指令边界」也建成约束（每条指令一个起始变量），从「找立即数」升级为「指令合成」。
- 用 `Optimize` 做多目标：先最小化深度，再最小化熵，最后最小化非 ASCII 字节数——这三个目标在检测侧权重不同。
- 与元字符那篇合流：把九字符黑名单当 `avoid`，先跑内置编码器，再跑本文的链求解器，形成固定流水线。
- 研究 ARM64 的位掩码立即数编码，把「可表示常量集合」先算出来做预剪枝，能显著缩小搜索空间。
- 引入「等价指令替换表」（`xor`/`sub`/`add`/`lea` 之间），在求解前先做模板选择，避免对不可解模板浪费求解时间。
- 检测侧：异常高的「立即数字节熵」与「短序列内多次异或」是可观测特征，可作为分析维度补充。

## 参考来源

- Z3 Prover GitHub 仓库与 5.5.0 发布页（2026-12-05）（访问于 2026-12-14）：https://github.com/Z3Prover/z3
- z3py 官方 API 文档（Python 绑定）（访问于 2026-12-14）：https://z3prover.github.io/api/html/namespacez3py.html
- Z3 官方站点与 API 文档入口（访问于 2026-12-14）：https://z3prover.github.io/
- SMT-LIB 标准（位向量理论 BV）（访问于 2026-12-14）：https://smt-lib.org/theories.shtml
- pwntools 4.15.1 文档 — pwnlib.encoders（访问于 2026-12-14）：https://docs.pwntools.com/en/stable/encoders.html
- Capstone 6.0.0-Alpha11 发布页（2026-09-21）（访问于 2026-12-14）：https://github.com/capstone-engine/capstone/releases/tag/6.0.0-Alpha11
- Intel 64 and IA-32 Architectures Software Developer's Manual（指令编码与立即数格式）（访问于 2026-12-14）：https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
- ARM Architecture Reference Manual（AArch64 位掩码立即数与 `MOVZ/MOVK` 编码）（访问于 2026-12-14）：https://developer.arm.com/documentation/ddi0487/latest/
