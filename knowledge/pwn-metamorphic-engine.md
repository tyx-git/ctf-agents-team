---
title: "CTF Pwn - 变形引擎：垃圾指令与等价重写"
categories: ["pwn"]
topics:
  - "垃圾指令与不透明谓词的安全插入"
  - "基本块重排与 CFG/unwind 约束"
  - "语义保持的差分验证阶梯"
  - "字节相似度与图相似度的分层判读"
  - "编译器 pass 级实现与 CTF 收敛"
signals:
  - "同一函数两次构建的基本块数差异超过 30%"
  - "反汇编含恒真/恒假条件跳转与 x*(x+1) 恒偶式"
  - "NOP 密度高于 8%，且集中在函数入口"
  - ".text 膨胀 1.5–3 倍但功能与输出不变"
  - "BinDiff 结构相似度低于 0.3 而行为一致"
  - "变体之间字节相似度 0.4–0.7、CFG 相似度 0.85 以上"
  - "题目附件带 LLVM pass、obfuscator 或 pass 名"
load_when: "当样本体积膨胀、基本块数异常或结构相似度与行为不一致，需要判断是否变形引擎并选择差分验证或图级还原路线时加载本文"
---

# CTF Pwn - 变形引擎：垃圾指令与等价重写

> **适用版本**：Windows 10 22H2 / Windows 11 22H2–25H2（CFG 自 Win8.1、XFG 自 Win11 22H2）；Linux 6.1–6.18 LTS（`-fcf-protection` 的 IBT/endbr64）；macOS 13–26；LLVM 17–20 / GCC 13–15
> **最后更新**：2026-12-14
> **覆盖**：变形引擎在块级与指令级做等价重写的可行边界、验证阶梯，以及“字节变了但图没怎么变”的判读方法
> **参考**：OLLVM 派生混淆、BinDiff/Diaphora、angr
> **边界**：本文只处理结构层重写（加块、重排、垃圾、等价算式）；只换寄存器或等长指令的编码层见 `pwn-polymorphic-engine.md`，编码器 stub 本身见 `pwn-shellcode-rolling-xor.md`，CET/shadow stack 的绕过边界见 `pwn-cet-shadow-stack.md`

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

变形引擎改的是**结构**：块变多、边变多、指令数变多，而输入输出不变。判据要围绕“结构膨胀但语义稳定”展开。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 同一函数两次构建基本块数差 >30% | 块级重排或循环展开 | 按 CFG 哈希比对，别按字节 |
| 存在恒真/恒假条件跳转 | 不透明谓词 | 对谓词变量做区间分析或 z3 化简 |
| NOP 密度 >8% 且集中在函数入口 | 垃圾指令填充 | 量化 NOP 密度，看是否与体积膨胀同步 |
| `.text` 膨胀 1.5–3 倍而输出不变 | 变形 + 垃圾 | 比较节大小与指令数两条曲线 |
| 函数入口附近有 `jmp` 跳到下一块 | 重排后的衔接跳转 | 用 CFG 还原原始块序 |
| Diff 显示“很多小改动”而非“一处大改” | 指令级等价重写 | 按函数做行级对齐后聚类 |
| 反汇编含 `x*(x+1)`、`x^2-x` 等恒偶式 | 不透明谓词/算术重写 | z3 化简后再看剩余逻辑 |
| BinDiff 相似度 <0.3 但行为一致 | 变形程度高或换编译器 | 换图级相似度并检查库代码占比 |
| 附件带 LLVM pass 源码或 `.ll` 文件 | 直接给了引擎 | 读 pass，别逆二进制 |

两条常见误判要先排除：一是**换编译器/换优化等级**会造成同样的膨胀与块数变化，属正常差异；二是**静态链接**会把大量库代码算进相似度分母，导致指标失真。先把“非用户代码”剥离再谈变形。

三步快速定性，十分钟内能出结论：

1. 量体积：`size -A mut | grep text` 与基线比，比值 <1.2 基本不是变形引擎。
2. 量块数：`rizin -qc 'agfj'` 数块，块数只增不减且含不可达块 → bogus control flow。
3. 量行为：固定输入集跑差分，输出一致才继续；不一致说明样本被改坏或输入集不匹配。

## 核心知识点

### 变形与多态的边界

两者常被混称，但工程上必须分开，因为检测面与实现成本完全不同。

| 维度 | 多态（编码层） | 变形（结构层） |
|---|---|---|
| 改什么 | 指令编码、寄存器、等长替换 | 基本块数量、块间边、指令序列 |
| 长度 | 通常不变或小幅变化 | 通常膨胀 1.5–3 倍 |
| CFG | 不变 | 变（加块、加边、重排） |
| 主要打掉的检测 | 字节签名、YARA | 函数指纹、BinDiff 相似度 |
| 实现成本 | 低（模板 + 替换表） | 高（需等价性证明） |
| 失效点 | 模糊哈希仍聚类 | CFG/unwind/CFG bitmap 三重约束 |

真正的变形引擎必须自带等价性证明，否则只是“改坏”。反过来，只做编码层却宣称“变形”的样本，在 CTF 里很常见——按上表对号即可快速定性。

组合顺序也有讲究：先做编码层替换、再做结构层重排，等价性验证只需在结构层做一次；反过来先重排再替换，槽位坐标全部失效，模板投票要对齐两次。工程上一般固定“编码内层、结构外层”的嵌套。

### 垃圾指令的安全插入点

安全的插入点由四条不变量界定：flags 不在活跃区间、不改 `rsp`、不引入新内存访问、不破坏对齐。

- 安全垃圾：`nop` 系列（`0x90`、`66 90`、`0f 1f 00`）、成对 `push/pop`、`lea rsp,[rsp+0]`、`mov reg,reg`。
- 危险垃圾：任何写 flags 的指令（会破坏后续 `jcc`/`setcc`）、访问 `[rsp+X]` 的指令（栈上可能有返回地址）、`mfence/lfence`（改变时序与可观测性）。
- 典型事故：`test eax,eax` 之后插 `xor ebx,ebx`，ZF 被清，后面的 `jne` 直接走反。
- 不透明谓词的构造原则是“恒真但静态难判”：`x*(x+1)` 恒偶、`(x|x)==x` 恒真、`(x*x)>=0`（有符号）恒真。用 z3 一条 `solve(Not(expr))` 就能验。

插入的收益随密度递减：NOP 密度超过约 15% 后，膨胀带来的体积代价开始超过签名规避收益，且更容易被“高 NOP 密度”这类启发式直接标记。

定位插入点的流程可以固定成四步，避免漏判不变量：

1. 用 `objdump -d` 拿到线性反汇编，标出所有改动 flags 的指令。
2. 标出所有读取 flags 的指令（`jcc`、`setcc`、`adc/sbb`、`cmov`），二者之间的区间是 flags 活跃区。
3. 在活跃区之外，排除含 `[rsp`/`[rbp` 的内存访问指令，剩下的位置才是候选。
4. 对候选按“长度代价”排序，优先选 3 字节以内的填充，避免撑破跳转位移。

### 基本块重排与 CFG 保持

重排的前提是**块间只有一条入边**；多入边的块必须先加 trampoline，否则跳转目标会错。重排后有三件事必须同步：

1. 相对跳转的位移：块移动会改 `jmp rel8/rel32` 的偏移，超过 ±127 就得升位。
2. `.pdata` unwind 信息（x64）：每个函数有 unwind 记录，prolog 指令序列若被重排，`RtlVirtualUnwind` 会走错，异常展开直接崩。
3. CFG bitmap（Win8.1+）：只有“合法间接调用目标”在 bitmap 里；新块若被函数指针调用，不在表内即被拦。直接跳转不受此限。

在 Linux 上对应的是 `-fcf-protection=branch` 生成的 `endbr64`：间接调用目标必须以 `endbr64` 开头，否则 IBT 触发 #CP。CET shadow stack 则直接封死“用 `ret` 串联块”的写法。

### 语义保持的验证阶梯

四层验证，成本递增、覆盖递减，实践里按 90/9/1 分配：

1. **差分执行**：固定输入集，比较 stdout/返回码/关键内存。成本最低，能抓住绝大多数重写错误。
2. **覆盖率对比**：同一输入集下比较基本块覆盖，差集就是“新增但从未执行的块”，用来区分死代码与真逻辑。
3. **符号执行等价**：angr 对两版本同输入符号化，比较返回表达式；状态爆炸前只对关键例程做。
4. **形式化证明**：只对几十条指令的小例程可行，CTF 里基本用不到。

| 层级 | 成本量级 | 主要盲区 | 适用对象 |
|---|---|---|---|
| 差分执行 | 分钟级 | 输入集之外的行为 | 全部重写 |
| 覆盖率对比 | 分钟级 | 只看块、不看值 | 死代码识别 |
| 符号执行 | 小时级 | 状态爆炸、环境建模 | 关键例程 |
| 形式化证明 | 天级 | 规模上限极低 | 极小题程 |

第 1 层最常见的漏洞是**输入集太窄**：只测了正常值，没测 0、负数、溢出边界。经验做法是把参数空间按“0 / 1 / -1 / INT_MIN / INT_MAX / 随机 100 组”取样，再跑差分。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入/窗口 | 当前状态 | 被谁取代或压制 |
|---|---|---|---|
| 垃圾指令绕字节签名 | 长期有效 | 条件可用 | 2025 三层融合检测中，junk 是 8 类变异之一，YARA/Sigma 检出 74% |
| CFG（Win8.1+） | 间接调用目标白名单 | 条件可用 | 新块不在 bitmap 即崩溃，重排只能落在已有目标内 |
| XFG（Win11 22H2+） | 调用点按函数原型哈希校验 | 条件可用 | 重排不改调用目标原型时仍放行 |
| CET shadow stack | Win10 20H1 起支持、Win11 按硬件默认 | 已封堵（`ret` 串联块） | 24H2 内核 shadow stack 研究（2025）把边界推到内核 |
| Linux IBT/endbr64 | `-fcf-protection` 随发行版默认启用 | 条件可用 | 间接目标必须 `endbr64` 开头 |
| 调用栈检测 | Elastic 2025-06 运营化 | 压制变形 | 2025-12 Moonwalk++ 把战场移到栈与睡眠期 |
| OLLVM 派生混淆 | bogus flow / 指令替换 | 条件可用 | 已有成熟还原脚本，unreachable 块是主要指纹 |

要害在于：变形引擎改的是**代码形状**，而 2025–2026 的检测主力是**执行时形状**（调用栈、内存 provenance、线程行为）。所以变形在“过静态规则/过相似度聚类”上有效，在“过行为检测”上无效——这和多态引擎的结论一致，只是失效点更早。

### 变体相似度：从字节到图

评估变形强度要同时看两个尺度，只看一个必然误判：

- 字节尺度：difflib 比率、TLSH 距离、ssdeep 分块。变形引擎的典型输出是字节相似度 0.4–0.7。
- 图尺度：基本块数、边数、度分布、调用图匹配。变形引擎的典型输出是图相似度 0.85 以上。

解读方式很直接：**字节低 + 图高 = 变形；字节低 + 图低 = 重写或换编译器；字节高 + 图高 = 仅编码层多态**。这条判据能把三类样本一次分开，比逐条看指令快。

需要注意的是图相似度对“加一条不可达边”极其敏感，而这类边恰恰是 bogus control flow 的主要产物；测图相似度前先做一次不可达块裁剪，结果才稳定。

## 攻击链与解题流程

### Step 1 建立可执行语义基线

- **目的**：拿到“正确行为”的参照，后续一切重写都要与它对齐。
- **命令**：`gcc -O1 -w base.c -o base && printf '0\n1\n-1\n2147483647\n' | ./base | tee base.out`
- **失败分支**：若原样本已不可执行（缺依赖/被裁剪），改用 unicorn 在指定入口跑固定寄存器状态，把内存快照作为基线。

### Step 2 标注安全插入点与不变量

- **目的**：找出“插垃圾不会改变语义”的位置，避免在 flags 活跃区动手。
- **命令**：`objdump -d --no-show-raw-insn base | awk '/nop/{n++} END{print "nop:",n}'`，配合 `objdump -d base | grep -c 'j'` 估算分支密度。
- **失败分支**：若几乎找不到安全点（寄存器压力高、分支密集），改走“整函数外包一层 trampoline”，在函数边界插垃圾而不是函数内部。

### Step 3 生成重写并做差分执行

- **目的**：用最小成本筛掉不等价的重写，避免把错误带进后续步骤。
- **命令**：`python3 meta_diff.py`（脚本见工具节：编译 4 个变体、比对输出与相似度）
- **失败分支**：全部变体输出不一致时，先查是否把 `xorshift` 三步换了序（顺序敏感），再查优化等级是否把垃圾指令折叠掉了。

差分结果要按下面的顺序读，能省掉大量误判：

- 只有 `broken` 不一致、其余一致 → 检测器本身有效，进入 Step 4。
- 全部一致但 `bytesim` 接近 1.0 → 垃圾指令被编译器优化掉了，换 `-O0` 或加内联汇编屏障。
- 全部不一致 → 源码模板有误（如 `%` 格式化/宏展开），先修脚本再谈样本。

### Step 4 结构与指纹评估

- **目的**：确认“膨胀是否真的落在结构上”，以及 CFG 是否仍满足宿主约束。
- **命令**：`radiff2 -C base mut`，或 `rizin -q -c 'agfj' mut > mut.json` 后用脚本统计块数/边数。
- **失败分支**：块数没变但体积变大 → 只是编码层变化，回 `pwn-polymorphic-engine.md`；块数暴涨且含不可达块 → 典型 bogus flow，先裁剪再评估。

### Step 5 回归检测面并收敛

- **目的**：验证变形对目标检测手段的真实收益，避免自嗨。
- **命令**：`yara -s rules.yar mut ; capa -q mut | head -30`
- **失败分支**：capa 仍命中“obfuscated/anti-analysis”类规则时，收益来自规则缺失而非变形强度；此时优先删特征字符串，而不是继续加垃圾。

## 常见变体与绕过

- **NOP 填充**：`0f 1f` 多字节 NOP 最省事。失效条件是密度启发式（>15%）直接标记。
- **成对 push/pop**：语义中性但改栈，需保证 16B 对齐。失效条件是栈只读或对齐敏感。
- **`lea rsp,[rsp+0]`**：不改 flags 的“伪写栈”。失效条件是宿主对栈写入有监控。
- **不透明谓词**：`x*(x+1)` 恒偶。失效条件是被 z3 或区间分析一眼化简。
- **基本块重排 + 衔接 `jmp`**：最像“真变形”。失效条件是 unwind 信息不同步导致异常展开崩溃。
- **`mov`/`xor` 等价改写**：`mov eax,ebx` ↔ `xor eax,eax; or eax,ebx`。失效条件是依赖 flags。
- **循环展开/折叠**：改块数的经典手法。失效条件是循环体含相对跳转或 `volatile` 访问。
- **函数内联/外提**：改变调用图。失效条件是虚调用/函数指针被外部持有。
- **指令调度重排**：无依赖指令互换。失效条件是内存别名或异常时序。
- **等价算术（MBA）**：`x+y` → `(x^y)+2*(x&y)`。失效条件是溢出语义不一致。
- **死代码注入**：永不执行但结构合法。失效条件是覆盖率对比一眼看穿。
- **双份实现 + 条件选择**：两份等价代码由全局开关选。失效条件是开关本身成为指纹。

## 工具与脚本模板

1. **gcc / clang**：`gcc -O1 -w` 与 `clang -O2 -mllvm -enable-...`，先用编译选项复现膨胀，排除“引擎”误判。
2. **objdump**：`objdump -d --no-show-raw-insn base`，看分支密度与 NOP 分布。
3. **llvm-readobj**：`llvm-readobj --unwind mut.obj`，检查重排后 `.pdata` 是否仍自洽。
4. **rizin**：`rizin -q -c 'agfj' mut > g.json`，导出 CFG 做块数/边数统计。
5. **radiff2**：`radiff2 -C base mut`，图级差异，比字节 diff 更贴近变形强度。
6. **angr**：`angr.Project(mut)` + `SimulationManager`，对关键例程做符号等价比较。
7. **unicorn**：无宿主环境下跑重写片段，比较寄存器与内存轨迹。
8. **qemu-user**：`qemu-x86_64 -d in_asm ./mut`，拿指令轨迹做差分。
9. **gdb**：`b *0x...` + `record full`，对“偶发不一致”做反向执行定位。
10. **BinDiff**：`bindiff --primary base.BinExport --secondary mut.BinExport`，函数级匹配率。
11. **Diaphora**：IDA 插件，适合看“哪些函数被判为新增”。
12. **capa**：`capa -q mut`，看是否命中反分析/混淆规则。
13. **YARA**：`yara -s rules.yar mut`，命中偏移决定改哪里最划算。
14. **TLSH / ssdeep**：`python3 -c "import tlsh;print(tlsh.hash(open('mut','rb').read()))"`。
15. **size / readelf**：`size -A mut | grep text`，先确认膨胀落在哪个节，别把 `.rodata` 的膨胀算成代码变形。
16. **perf / `time`**：`perf stat -e instructions ./mut`，量化垃圾指令带来的执行代价。

```python
#!/usr/bin/env python3
"""meta_diff.py —— 变形前后差分执行与相似度对比（需要 gcc）。

只编译临时文件、只读源文件，不修改被测样本。
"""
import os
import subprocess
import tempfile
import difflib

HEAD = "#include <stdio.h>\n#include <stdint.h>\nstatic uint32_t mix(uint32_t x) {\n"
TAIL = ("\n    return x;\n}\n"
        "int main(void) {\n"
        "    uint32_t a = 0;\n"
        "    for (uint32_t i = 0; i < 64; i++) a = a * 31u + mix(i);\n"
        "    static const char *H = \"0123456789abcdef\";\n"
        "    char out[9];\n"
        "    for (int i = 0; i < 8; i++) out[i] = H[(a >> (28 - 4 * i)) & 0xf];\n"
        "    out[8] = 0;\n"
        "    puts(out);\n"
        "    return 0;\n"
        "}\n")

BASE = "    x ^= x << 13; x ^= x >> 17; x ^= x << 5;"
VARIANTS = {
    "baseline": BASE,
    "junk": "    __asm__ volatile(\"nop; nop; nop\" ::: \"memory\");\n" + BASE,
    "mba": "    x = (x + 0x9e3779b9u) - 0x9e3779b9u;\n" + BASE,
    # 故意把三步换序：差分应当报不一致，用来验证检测器有效
    "broken": "    x ^= x >> 17; x ^= x << 13; x ^= x << 5;",
}


def build(tag, body):
    d = tempfile.mkdtemp(prefix=f"meta_{tag}_")
    c, exe = os.path.join(d, "m.c"), os.path.join(d, "m")
    with open(c, "w", encoding="utf-8") as f:
        f.write(HEAD + body + TAIL)
    subprocess.run(["gcc", "-O1", "-w", c, "-o", exe], check=True)
    out = subprocess.run([exe], capture_output=True, text=True, check=True).stdout.strip()
    return out, open(exe, "rb").read()


def main():
    ref_out, ref_bin = build("baseline", VARIANTS["baseline"])
    print(f"[*] baseline = {ref_out}")
    for tag, body in VARIANTS.items():
        out, blob = build(tag, body)
        same = "OK" if out == ref_out else "MISMATCH"
        sim = difflib.SequenceMatcher(None, ref_bin, blob).ratio()
        print(f"[{same:8}] {tag:9} out={out} size={len(blob):6d} "
              f"bytesim={sim:.3f}")


if __name__ == "__main__":
    main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 差分通过但线上崩 | 输入集太窄，未覆盖 0/负数/溢出 | 加边界值与 100 组随机输入再跑 |
| 重排后异常处理失效 | `.pdata` unwind 未同步 | `llvm-readobj --unwind` 对比 prolog |
| 间接调用崩溃 | 新基本块不在 CFG bitmap | 改直接跳转或复用已有目标 |
| `ret` 串联块崩溃 | CET shadow stack 校验失败 | 改 `jmp`，或确认目标未开 CET |
| 反汇编整体错位 | 从数据段或指令中间起解 | 用符号表/入口点锚定后线性扫描 |
| 相似度虚高 | 样本含大量静态库代码 | 只比用户 `.text` 段再算比率 |
| 运行慢 10 倍 | 垃圾指令插进热循环 | 计时 + 指令数统计，热路径别插 |
| 不透明谓词消失 | 编译器常量折叠 | 用 `volatile` 变量或内联汇编屏障 |
| 图相似度全为 1.0 | 只比了库函数，用户代码未被匹配 | 限定比对范围到用户 `.text` 并手选函数 |

## 进阶方向

- 与编码层叠加：先做 `pwn-polymorphic-engine.md` 的寄存器/等长替换，再做块级重排，两层变体数相乘，但失效点也叠加。
- 与 stub 结合：把 `pwn-shellcode-rolling-xor.md` 的解码循环也做块重排，注意解码器自身的相对寻址必须重算。
- 正统实现路线：写 LLVM `MachineFunctionPass` 做重排与垃圾注入，等价性由编译器保证，比手改汇编可靠得多。
- 图级检测对抗：研究 BinDiff/Diaphora 的匹配代价函数，找出“加边最便宜”的位置，是变形收益最高的一步。
- 验证自动化：把差分执行、覆盖率对比、z3 化简串成流水线，每次重写自动跑一遍。
- ARM64 方向：BTI/PAC 下间接目标与返回地址都受约束，重排的自由度比 x86-64 小，需重新评估可用块序。
- 行为层：变形无法改变调用栈形状，想在 2026 年的检测下继续走，必须组合栈伪造思路（见 Moonwalk++）。
- 成本模型：把“块数增量 × 单块执行代价”和“检测侧聚类成本”做成二维表，找出收益拐点，避免为了过一条规则把性能打掉一半。

## 参考来源

1. Swami 等，《Adaptive Detection of Polymorphic Malware: Leveraging Mutation Engines and YARA Rules》（arXiv:2511.21764，2025-11-25）：junk code insertion 作为 8 类变异之一的检出率。https://arxiv.org/abs/2511.21764 （访问于 2026-12-14）
2. Vitale 等，《The Polymorphism Maze: Understanding Diversities and Similarities in Malware Families》（ESORICS 2025）：模糊哈希与相似度函数在族内聚类中的表现。https://www.s3.eurecom.fr/docs/esorics25_vitale.pdf （访问于 2026-12-14）
3. Elastic Security Labs，《Call Stacks: No More Free Passes For Malware》（2025-06-12）：行为与调用栈富化为何压过静态变形。https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware （访问于 2026-12-14）
4. klezVirus，《Malware Just Got Its Free Passes Back!》（2025-12-15）：Moonwalk++ 的栈伪造 + ROP 内存加密。https://klezvirus.github.io/posts/Moonwalk-plus-plus/ （访问于 2026-12-14）
5. Microsoft Learn，《Control Flow Guard》：CFG bitmap 与间接调用目标约束。https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard （访问于 2026-12-14）
6. hasherezade，PE-sieve v0.4.1.1：内存篡改与 hollowing 判定字段。https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1 （访问于 2026-12-14）
7. YARA 官方文档，《Writing YARA rules》：字符串锚点与条件语义。https://yara.readthedocs.io/en/stable/writingrules.html （访问于 2026-12-14）
8. angr 文档：符号执行与等价比较的基本用法。https://docs.angr.io/ （访问于 2026-12-14）
