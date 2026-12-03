---
title: Binary Ninja / Qiling / Unicorn：自动化分析与模拟执行
categories:
  - reverse
topics:
  - Binary Ninja Python API 与 IL 层次
  - BN 插件与 headless 批处理
  - Qiling OS 级模拟与 syscall hook
  - Unicorn 裸 CPU 模拟对比
  - 解密/校验函数的自动求解
  - 反模拟检测的识别
signals:
  - "import binaryninja / BinaryView"
  - "bv.mlil / bv.hlil 脚本片段"
  - ".bndb 数据库文件"
  - "Qiling([...], rootfs=...)"
  - "from unicorn import Uc"
  - "ql.hook_address / uc.hook_add"
  - "UC_ARCH_X86 / UC_MODE_64"
load_when: 需要用脚本批量分析二进制（BN API）、或在无真实环境时模拟执行解密与校验逻辑（Qiling/Unicorn）时加载
---

# Binary Ninja / Qiling / Unicorn：自动化分析与模拟执行

> **适用版本**：Binary Ninja 4.x–6.x（API 文档站对应 6.0.10905）、Qiling 1.4.x、Unicorn 2.x、Python 3.10+
> **最后更新**: 2026-12-03
> **覆盖**：BN 的 BinaryView/LLIL/MLIL/HLIL/SSA 用法、插件与 headless 批处理、Qiling 的 loader 与 hook 体系、Unicorn 裸模拟、三者在 CTF 自动求解中的分工
> **参考**：Binary Ninja API 文档、Qiling hook 文档、Unicorn/Qiling 仓库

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

- 目录里有 `.bndb`（BN 数据库）或脚本 `import binaryninja` / `from binaryninja import BinaryView`——分析入口是 BN 而非 IDA。
- 脚本出现 `bv.functions`、`bv.get_view_of_file`、`func.mlil`、`func.hlil`——IL 级脚本，不是反汇编文本处理。
- 出现 `Qiling([...], rootfs="examples/rootfs/x86_linux")`——OS 级模拟，需要完整 rootfs 才能过 `open`/`read`。
- 出现 `from unicorn import Uc, UC_ARCH_X86, UC_MODE_64` + `uc.mem_map`——裸 CPU 模拟，没有 loader、没有 syscall。
- 编码器/校验器实现是"读输入 → 逐字节变换 → 比较"结构，且无系统依赖——最容易被模拟求解。

**5 分钟检查清单**

```bash
python3 -c "import binaryninja as bn; print(bn.core_version())"        # BN 授权与版本
python3 -c "import qiling, unicorn; print(qiling.__version__, unicorn.__version__)"
python3 -c "import binaryninja as bn; bv=bn.load('target'); print(len(bv.functions), bv.arch)"
ls "$HOME/Library/Application Support/Binary Ninja/plugins" 2>/dev/null || ls ~/.binaryninja/plugins
```

**现象 → 推断**

| 现象 | 推断 |
| --- | --- |
| 脚本用 `bv.functions` 遍历且 `func.symbol.type` 过滤 | 已反编译过一轮，直接用 MLIL/HLIL 做语义匹配 |
| `func.hlil` 里出现 `*(a1 + 4) == 0x13` 这类表达式 | HLIL 已还原结构体访问，可做模式匹配定位校验循环 |
| Qiling 运行报 `open() failed` 且路径是 `/lib/...` | rootfs 缺库，需补 rootfs 或 hook 该 syscall |
| Unicorn 报 `UC_ERR_FETCH_UNMAPPED` | 只 map 了代码段，跳转到了 PLT/import stub |
| 模拟到 `cpuid`/`rdtsc` 后分支异常 | 存在反模拟时序检测 |
| BN 打开时报 `unsupported` / 无函数 | 架构/Loader 选错（比如把 chained fixups 的 Mach-O 当裸数据）|

## 核心知识点

### 2.1 BN 的对象模型（已验证，按 6.x 文档）

入口三选一：`binaryninja.load(path)`（自动选 loader，返回 `BinaryView`）、`BinaryViewType.get_view_of_file(path)`（可带 `options={'loader.arch': ...}`）、`binaryninja.open_view(path, update_analysis=True)`。核心成员：`bv.arch`、`bv.platform`、`bv.entry_point`、`bv.functions`、`bv.symbols`、`bv.sections`、`bv.read(addr, len)`、`bv.get_function_at(addr)`、`bv.get_strings()`。每个 `Function` 有 `start`、`name`、`basic_blocks`、`callers`、`callees` 与四层 IL：`func.llil`、`func.mlil`、`func.mlil.ssa_form`、`func.hlil`（未触发分析时可能为空）。

### 2.2 IL 层次与选型（已验证）

| 层 | 访问 | 粒度 | 典型用途 |
| --- | --- | --- | --- |
| LLIL | `func.llil` | 汇编级语义，含 flags | 精确指令替换、SMC patch 定位 |
| MLIL | `func.mlil` | 变量/表达式，去 flags | 常量传播、路径枚举 |
| MLIL SSA | `func.mlil.ssa_form` | 每个 def 独立 `SSAVariable` | 数据流、污点、符号求值 |
| HLIL | `func.hlil` | 类 C 结构（`if`/`for`/`while`） | 模式匹配"校验循环"、快速阅读 |

指令对象：`MediumLevelILInstruction`（`.operation`、`.operands`、`.address`、`.ssa_form`），基本块 `MediumLevelILBasicBlock`（`.start`、`.end`、`.incoming_edges`），变量 `MediumLevelILVar`/`MediumLevelILVarSsa`，常量指针 `MediumLevelILConstPtr`、导入 `MediumLevelILImport`、调用 `MediumLevelILCall`/`CallSsa`。SSA 化的 `SSAVariable` 带 `.var`/`.version`，便于追踪"这个比较用的是不是刚才那个字节"。

### 2.3 插件与 headless 批处理（已验证）

插件目录放 `plugin.json` + `__init__.py`，在 `__init__` 里 `PluginCommand.register("Deobf/Unflatten", "描述", run)`；UI 侧用 `UIAction`。批处理不必开 GUI：`python3 script.py` 里 `binaryninja.headless` 可用（需授权；无授权只能 `bn.load` 的免费版功能子集）。批量入口通常是 `for f in Path(dir).glob('*'): bv = bn.load(str(f)); bv.update_analysis_and_wait()`，再对 `bv.functions` 做模式匹配，结果写 JSON。`binaryninja.demangle`（如 `demangle.demangle_gnu3`、`demangle_ms`）与 `binaryninja.transform`（表达式替换）是改 IL 的两个常用工具。

### 2.4 Qiling：OS 级模拟（已验证，来自 docs.qiling.io/hook）

`Qiling([exe], rootfs="examples/rootfs/x86_linux", verbose=QL_VERBOSE.DEBUG)` 之后 `ql.run()`，或用 `ql.run(begin=ADDR, end=ADDR)` 只跑一段。它的价值在于 **loader + syscall 抽象**：ELF/PE/Mach-O 自动加载、`/proc` 与系统调用按 rootfs 实现、能 `ql.mem.read/write`、`ql.arch.regs.arch_sp` 取栈。hook 面很宽：

- `ql.hook_address(cb, addr)`：精确地址拦截（解密函数入口/校验比较点）。
- `ql.hook_code(cb, user_data=ql.arch.disassembler)`：逐指令（做 trace）。
- `ql.hook_block(cb)`、`ql.hook_insn(cb, UC_X86_INS_SYSCALL|IN|OUT)`、`ql.hook_intno(cb, 0x80)`、`ql.hook_intr(cb)`：特殊指令与中断。
- `ql.hook_mem_read/write(cb, begin, end)`，cb 签名 `(ql, access, address, size, value)`，`access` 取 `UC_MEM_READ`/`UC_MEM_WRITE`。
- `ql.hook_mem_unmapped`/`hook_mem_read_invalid`/`hook_mem_write_invalid`/`hook_mem_fetch_invalid`/`qll.hook_mem_invalid`：补映射或改行为。
- 控制：`ql.emu_stop()` 立即停；`ql.hook_del(h)`、`ql.clear_hooks()`；`ql.log.debug/info`。

### 2.5 Unicorn vs Qiling 选型（已验证 + 经验判断）

| 维度 | Unicorn 2.x | Qiling 1.4.x |
| --- | --- | --- |
| 抽象层 | 裸 CPU（无 loader、无 syscall） | Unicorn 之上加 loader + OS |
| 入口 API | `Uc(UC_ARCH_X86, UC_MODE_64)`、`uc.mem_map`、`uc.reg_write`、`uc.hook_add(UC_HOOK_CODE, cb, begin, end)`、`uc.emu_start(start, until)` | `Qiling([...], rootfs=...)`、`ql.run()`、`ql.hook_*` |
| 适用 | 纯计算函数（编码器、哈希、解密） | 依赖 `open/read/mmap`、要跑完整 main |
| 风险 | 一条 `call [rip+x]` 就崩（目标是 PLT） | 反模拟检测常伴随 syscall 行为异常 |

判据：函数参数全在寄存器/栈上且无 I/O → Unicorn 更快更稳；需要读文件、起线程、走动态库 → Qiling。

## 攻击链与解题流程

**Step 1 定位候选函数**（前提：有符号或字符串 xref）
```bash
strings -tx challenge | grep -iE 'flag|wrong|正确' | head
# 拿到串地址后，在 BN 里看 xref
```
失败分支：无字符串（输入被隐藏比较）→ 用 Step 2 做 HLIL 模式匹配找比较循环。

**Step 2 BN 脚本批量找"逐字节比较"**（前提：binja 可用）
用 `func.hlil.root` 递归遍历，匹配 `MediumLevelILIf` 里两侧一边是内存读取、一边是常量数组的模式（模板见第 5 节）。
失败分支：HLIL 为空 → 对目标函数先 `func.analysis_skipped` 检查并 `bv.update_analysis_and_wait()`。

**Step 3 求输入约束**（前提：找到比较点）
把比较两侧的地址交给下一层：若是简单变换（xor/add），直接在 Unicorn 里把变换函数当黑盒调用；若是复杂循环，转符号执行（Triton/angr）。
失败分支：变换里含未解析的全局表 → 先把 `.rodata` 一起 map 进模拟器。

**Step 4 Unicorn 单函数爆破**（前提：函数 ABI 已确定，参数寄存器可知）
```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x200000); uc.mem_write(0x400000, code)
uc.reg_write(UC_X86_REG_RDI, buf_addr)      # 参数 1
uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: None)
uc.emu_start(0x400000, 0x400000 + len(code))
```
失败分支：`UC_ERR_FETCH_UNMAPPED` → 少了 PLT/导入 stub，补 map 或用 Qiling 走 loader。

**Step 5 Qiling 跑完整逻辑**（前提：rootfs 可用）
`ql.run()` 前 `ql.hook_address(lambda ql: ql.log.info(hex(ql.arch.regs.rip)), 0x... )` 打点；在 `write`/`fwrite` 处 hook 直接抓输出。
失败分支：卡在 `open()` → 补 rootfs 或用 `ql.hook_mem_unmapped` + 手工造文件内容。

**Step 6 结果校验**（前提：拿到候选 flag）
把候选输入回灌真实程序（或 Qiling 完整跑）确认输出/退出码一致；不通过则回到 Step 3，检查是否有第二重校验（长度、字符集）。

## 常见变体与绕过

- **IL 模式被混淆打散**：CFF 后 HLIL 变成 `while(1)+switch`；改在 MLIL SSA 上做常量传播。
- **反模拟：时序**（`rdtsc` 差值阈值）：Unicorn 里用 `UC_HOOK_INSN` 伪造 `rdtsc` 返回值。
- **反模拟：环境**（`cpuid` 判 hypervisor、查 `TracerPid`）：Qiling 里 hook 对应 syscall 返回干净值。
- **反模拟：异常流**（`int3`/除零判断调试、SMC）：Unicorn 接 `UC_HOOK_INTR`；Qiling 用 `ql.hook_intr`。
- **自解密代码（SMC）**：先模拟跑一次解密循环，再 `uc.mem_read` 出来 patch 回文件。
- **架构特殊**：arm64e 的 PAC、MIPS delay slot 在模拟里都要显式处理，否则 PC 走飞。

## 工具与脚本模板

**BN headless：导出函数清单 + 调用关系（需实测：依赖授权版本）**

```python
import binaryninja as bn, json, sys
bv = bn.load(sys.argv[1]); bv.update_analysis_and_wait()
out = []
for f in bv.functions:
    calls = [c.callee.name if c.callee else "?" for c in f.calls_from_site.values()] \
        if hasattr(f, "calls_from_site") else []
    out.append({"name": f.name, "start": hex(f.start), "size": f.total_bytes,
                "blocks": len(list(f.basic_blocks)), "calls": calls[:20]})
json.dump(out, open("funcs.json", "w"), indent=1, ensure_ascii=False)
print(len(out), "functions")
```

**BN：在 HLIL 里找 `if` 比较点（需实测）**

```python
import binaryninja as bn
def walk(node, hit):
    if node is None: return
    for i in range(node.num_operands):
        op = node.get_operand(i)
        if isinstance(op, bn.highlevelil.HighLevelILIf): hit.append(op.address)
        walk(op, hit)
bv = bn.load("challenge"); bv.update_analysis_and_wait()
for f in bv.functions:
    hit = []
    try: walk(f.hlil.root, hit)
    except Exception: pass
    if len(hit) >= 3: print(f.name, [hex(a) for a in hit][:8])   # 多次分支=疑似校验循环
```

**Qiling：hook 解密函数入口抓参数（需实测）**

```python
from qiling import Qiling
from qiling.const import QL_VERBOSE
ql = Qiling(["./challenge"], "./rootfs/x86_linux", verbose=QL_VERBOSE.DEBUG)
def on_dec(ql):
    ql.log.info("rdi=%x" % ql.arch.regs.rdi)
    ql.hook_address(lambda q: q.emu_stop(), ql.arch.regs.rip + 0x40)
ql.hook_address(on_dec, 0x00401234)
ql.run()
print(ql.mem.read(0x404060, 32).hex())
```

**Unicorn：把函数当黑盒跑（参数在 rdi/rsi，返回 rax）**

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX
BASE, STK = 0x400000, 0x700000
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(BASE, 0x100000); uc.mem_map(STK, 0x10000)
uc.mem_write(BASE, open("f.bin", "rb").read())          # 单独抽出的函数体
uc.reg_write(UC_X86_REG_RDI, 0x400800)                  # 输入缓冲
uc.reg_write(UC_X86_REG_RSI, 4)                         # 长度
log = []
uc.hook_add(UC_HOOK_CODE, lambda uc, addr, size, u: log.append(addr), None, BASE, BASE + 0x200)
uc.emu_start(BASE, BASE + 0x200 - 4, 0, 10000)           # 限 1 万条防跑飞
print("ret rax =", hex(uc.reg_read(UC_X86_REG_RAX)), "insns =", len(log))
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| `bv.load` 后直接读 `func.hlil` | 分析未完成，HLIL 为空或残缺 | 先 `bv.update_analysis_and_wait()` |
| Unicorn 只 map 代码段 | `call` 到导入或 `.rodata` 就 `UNMAPPED` | 按 `readelf -l`/`otool -l` 的 vaddr 全量 map |
| 忘记布置栈 | `push` 写非法地址，`UC_ERR_WRITE_UNMAPPED` | `uc.reg_write(UC_X86_REG_RSP, STK + 0x8000)` |
| Qiling 用错 rootfs 架构 | loader 报错或 syscall 编号对不上 | rootfs 的 `lib/ld-*` 架构必须与目标一致 |
| 认为 Qiling 等于"自动脱壳" | 仅模拟执行，遇真实反调试仍会停 | 先 hook `ptrace`/`sysctl` 再跑 |
| 把 IL 地址当文件偏移 | patch 打错位置 | `bv.file.offset_from_virtual` 换算 |
| 模拟结果与真实不一致 | 未处理的 `cpuid`/`rdtsc`/未初始化内存 | 对比真实运行条数、hook 系统调用返回值 |

**确认假设**：模拟"跑通了"不算证据——用已知正确输入回灌，看输出/退出码一致；BN 的"这段是校验"要用**改字节后行为变化**验证（patch 常量后 HLIL 与模拟结果同步变化）。任何"IL 优化掉了某指令"的怀疑，用 `func.llil` 对照原始指令确认。

## 进阶方向

- 用 `func.mlil.ssa_form` + `SSAVariable` 做轻量符号执行，替代重量级框架处理小函数。
- 写 BN workflow（`binaryninja.workflow`）在分析阶段自动 patch SMC 与常量折叠。
- 把 Unicorn 的 trace 与 BN 的 IL 对齐，做"指令 → 表达式"的可视化映射。
- 用 Qiling 的多平台 rootfs 做跨架构（MIPS/ARM）CTF 题的一键复现。

## 参考来源

- [Binary Ninja MLIL 模块 API](https://api.binary.ninja/binaryninja.mediumlevelil-module.html) — 访问于 2026-12-03
- [Binary Ninja BinaryView 模块 API](https://api.binary.ninja/binaryninja.binaryview-module.html) — 访问于 2026-12-03
- [Binary Ninja 官网](https://binary.ninja/) — 访问于 2026-12-03
- [Qiling hooks 文档](https://docs.qiling.io/en/latest/hook/) — 访问于 2026-12-03
- [qilingframework/qiling](https://github.com/qilingframework/qiling) — 访问于 2026-12-03
- [unicorn-engine/unicorn](https://github.com/unicorn-engine/unicorn) — 访问于 2026-12-03
- [Unicorn 官网（API 文档）](https://www.unicorn-engine.org/docs/) — 访问于 2026-12-03
