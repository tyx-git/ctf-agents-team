---
title: CTF Reverse - IDA 与 Ghidra 自动化：idalib、Hex-Rays 与 headless 流水线
categories:
  - reverse
topics:
  - IDAPython
  - idalib
  - Ghidra headless
  - PyGhidra
  - decompiler API
  - batch analysis
signals:
  - 大量函数/样本
  - 需要批量反编译
  - 字符串解密
  - 结构体恢复
  - CI 自动化
load_when: 题目样本多、需要批量反编译/重命名/解密字符串，或要把逆向流程脚本化时使用。
---

# CTF Reverse - IDA 与 Ghidra 自动化：idalib、Hex-Rays 与 headless 流水线

> **适用版本**: IDA Pro 9.0–9.3 + idalib（9.0 起随 Pro 提供）、Ghidra 11.0–11.4（PyGhidra 11.3+）
> **最后更新**: 2026-12-14
> **覆盖**: IDAPython 分层、Hex-Rays cfunc/ctree/visitor、类型 API、idalib 批处理、Ghidra analyzeHeadless、PyGhidra 与 Jython 差异、worker 切分与超时兜底
> **参考**: Hex-Rays idalib 文档、IDAPython 文档、Ghidra 官方文档、PyGhidra
> **边界**: 本文只谈「自动化调用反编译器与批量流水线」；具体反编译语义与伪代码阅读见 `knowledge/reverse-ida-ghidra.md`，原生 ELF/PE 结构见 `knowledge/reverse-pe-header-evasion.md`，反汇编器选型见 `knowledge/reverse-tooling.md`。

## Table of Contents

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

- 样本有几百个函数、或一次给了几十个二进制：手工点不动，任何「逐函数看」的策略都不可行。
- 目标逻辑被字符串加密、控制流平坦化、间接调用包裹：需要脚本批量还原而不是人工读。
- 需要把反编译结果喂给规则引擎或 LLM 做模式匹配：要求输出稳定、可 diff 的文本。
- 想在 CI/无桌面环境里跑分析：没有 GUI，必须 headless。

### 5 分钟检查清单

```bash
# IDA 传统批处理入口
idat64 -v
ls "$IDADIR/idat64" "$IDADIR/idat"

# idalib（IDA 9.x 随 Pro 提供）
python3 -c "import idapro; print(idapro.__file__)"

# Ghidra
echo "$GHIDRA_HOME"
"$GHIDRA_HOME/support/analyzeHeadless" 2>&1 | head -5
python3 -c "import pyghidra; print(pyghidra.__file__)"
```

判读：`idat64 -v` 能出版本说明可批处理；`import idapro` 成功说明 idalib 可用；`analyzeHeadless` 无参时会打印用法（返回码非 0 是正常的）；`import pyghidra` 成功说明可以走 CPython 路线。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 有 `idat64`，无桌面 | 走 `-A -S` 或 idalib |
| `import idapro` 失败 | idalib 未安装/未授权，退回 `idat64 -A -S` |
| Ghidra 11.3+ | 可用 PyGhidra（Python 3 直连） |
| Ghidra ≤ 11.2 | 只有 Jython 2.7，脚本语法受限 |
| 需要跨工具复用 | ghidra_bridge / daenerys，或各自导出 JSON 再合并 |
| 反编译巨慢 | 大函数 + 默认超时，需要按函数切分并行 |

## 核心知识点

### 1. IDAPython 的分层与三种入口

IDAPython 不是一个包，而是三层：`ida_*` 原生模块（内核绑定）、`idautils`/`idc` 便捷封装、以及可选的 `ida_hexrays`（反编译器，需 Hex-Rays 授权）。批处理入口有三种，选错会浪费大量时间：

| 入口 | 命令 | 适用 | 限制 |
| --- | --- | --- | --- |
| GUI 内脚本 | File → Script file | 交互调试脚本 | 要人点，不能进 CI |
| 传统批处理 | `idat64 -A -S"x.py" -Llog sample` | 单样本、IDAPython 全功能 | 每样本一次进程启动，慢 |
| idalib | `import idapro; idapro.open_database(...)` | 多样本、进程内复用 | 需 Pro 授权与 `IDADIR` |

`-A` 是「自动模式」：禁用所有交互，任何模态对话框都会让进程挂死。脚本里绝对不能调用 `idaapi.ask_*`、`idc.ask_*`、`ida_kernwin.warning`，日志一律写文件或 stdout。

`-S` 的脚本在数据库加载完成后执行，此时自动分析可能还没跑完（取决于 `-A` 的组合）。要保证分析完成，用 `ida_auto.auto_wait()` 显式等待，或先跑一次 `idat64 -A -B` 生成 `.i64`，第二次再 `-S` 只读。前者简单、后者快——大样本上这个差别是分钟级。

idalib 的入口是 `idapro.open_database(path, run_auto_analysis=True)`，它在**当前进程**里加载引擎，所以一个 Python 进程可以顺序处理多个样本，省掉反复启动的十几秒。代价是状态污染：模块级全局（例如 `ida_hexrays` 的缓存、`idautils` 的迭代器）不会自动清理，连续 open 时要显式 `close_database(save=False)`。

`-S` 脚本还能接收参数：`idat64 -A -S"x.py arg1 arg2" sample` 之后，脚本里用 `idc.ARGV[1:]` 取参（`ARGV[0]` 是脚本名）。配合 `-Llog.txt` 把 IDA 自身的日志落盘，排错时先看日志再看脚本输出。脚本进程的退出码默认恒为 0，判断成功与否要在脚本里 `ida_kernwin.set_script_timeout` 之外自己写一个结果文件，外部再校验——否则批处理会把「脚本抛异常但 IDA 正常退出」当成成功。

### 2. Hex-Rays API：decompile、cfunc_t 与 ctree_visitor_t

`ida_hexrays.decompile(ea)` 返回 `cfunc_t`（成功）或 `None`（失败）。`cfunc_t` 是反编译结果的根：`body` 是 `cblock_t`（语句块），`mba` 是微码，`lvars` 是局部变量表，`get_pseudocode()` 才产出可读文本。

只导出文本是最省事的用法：

```python
import ida_hexrays, idautils, ida_funcs

def pseudo(ea: int) -> str:
    cf = ida_hexrays.decompile(ea)
    if cf is None:
        return ""
    return "\n".join(str(line.line) for line in cf.get_pseudocode())
```

要做「结构化搜索」就得用 ctree 与 visitor：`ctree_visitor_t` 是访问者基类，重写 `visit_expr`/`visit_insn` 后 `apply_to(cfunc.body, None)` 即可遍历。典型用途是「找所有字符串引用」「找所有等于某常量的比较」「统计调用图入度」。注意 visitor 默认深度优先，`visit_expr` 被调用时父节点还没访问完，若要在父节点上下文里判断（比如「这个 strcmp 的第二个参数是不是常量」），得用 `ctree_parentee_t` 并重写 `process_parent`。

`cfunc_t` 里还有 `get_lvars()` 与 `get_stkoff_delta()` 之类辅助信息。局部变量类型在 `lvars[i].ti`（`tinfo_t`），名字在 `lvars[i].name`，这比解析伪代码文本可靠得多——文本里的类型可能被省略或压缩成 `_DWORD`。

反编译失败要分类处理：`IDA_ERR_*` 里常见的是「函数太大」「有无法识别的指令」「栈不平衡」。批处理时记下失败地址，单独用 `ida_funcs.get_func(ea).end_ea` 跳过，别让一个函数拖垮整批。

`decompile` 还有重载：`decompile(ea, mbar, flags)` 可以先取 `mba_t` 再分两次做「反编译」与「优化」，`flags` 里 `DECOMP_NO_CACHE` 强制重算、`DECOMP_NO_CACHE` 以外的标志影响微码优化级别；`ida_hexrays.decompile_func(pfn, mba, flags)` 接受函数对象本身。`mba_t` 的 `mb`/`mba` 属性暴露 block 级信息，做「按基本块统计指令数」这类分析时比 ctree 更直接。反编译产物缓存由 IDA 管理，同一地址连续两次 `decompile` 返回不同对象但内容一致；要在缓存失效后重算（比如刚 apply 了类型），加 `DECOMP_NO_CACHE` 或先 `ida_hexrays.clear_cached_cfuncs()`。

### 3. 类型系统：tinfo_t、apply_type 与 apply_cdecl

结构体恢复是自动化里收益最高的一步，因为类型一旦正确，后续所有反编译文本都会变干净。IDA 的入口是 `ida_typeinf`：

- `ida_typeinf.apply_cdecl(None, ea, "struct Foo { int a; char b[16]; };", TINFO_DEFINITE)`：从 C 声明直接建类型。
- `tinfo_t` + `ida_typeinf.parse_decl()`：解析单条声明成 `tinfo_t`，再 `set_tinfo` 应用到变量/函数。
- `ida_typeinf.tinfo_t.get_struct()` / `get_udt_details()`：读已有结构体的字段布局，用于「按访问偏移反推字段」。

自动化里最常见的模式是「先按访问模式收集偏移，再生成 C 声明，最后 apply」。例如某函数对 `arg0` 反复做 `[arg0+0x10]`、`[arg0+0x18]` 的 8 字节读，就先建一个 `struct S { char pad[0x10]; long f10; long f18; }`，apply 到参数上，再重新反编译——伪代码会立刻从 `*(_QWORD *)(a1 + 16)` 变成 `a1->f10`。

`apply_cdecl` 的第二个参数是「应用位置」：给函数用 `ida_funcs.get_func(ea).start_ea`，给全局变量用其地址。返回值非 0 表示失败，常见原因是「名字已存在且类型冲突」，用 `TINFO_REPLACE` 覆盖。

函数原型也是同一套 API：`ida_typeinf.apply_tinfo(ea, ti, TINFO_DEFINITE)` 可以把 `int sub_401000(int, char**)` 改成 `int main(int argc, char **argv)`，效果等同 GUI 里的 `Y` 键。

结构体字段的修改不能直接改 `tinfo_t`，要先复制再 `set_udt_member`：`ti.get_udt_member(idx)` 取 `udm_t`，改 `udm.type`/`udm.offset` 后用 `ti.set_udt_member(idx, udm)`，最后 `ida_typeinf.set_named_type(get_idati(), "Foo", ti)` 写回。偏移调整不会自动重排字段，多个字段要改时按 offset 从大到小改，否则插入会挤乱后续偏移。批量场景里更实用的做法是「生成完整 C 声明 → `parse_decl` → 覆盖」，而不是逐字段修补。

### 4. idalib：进程内批处理与授权

idalib 是 IDA 9.0 起随 Pro 提供的 Python 绑定，核心 API 只有四个：`open_database`、`close_database`、`run_auto_analysis`（或 open 时带 `run_auto_analysis=True`）、以及 `get_database_path`。

```python
import idapro

idapro.open_database("sample.i64", run_auto_analysis=True)
import idautils
print("functions:", len(list(idautils.Functions())))
idapro.close_database(save=False)
```

三个坑。第一是授权：idalib 走的是 Pro 许可证，CI 里要有可用的 `ida.reg`/浮动许可，否则 `open_database` 直接抛异常；报错信息通常只说「license」，要在 `IDADIR` 下确认 `ida.key`。第二是 `IDADIR`：idalib 需要知道 IDA 安装目录来加载 `ida` 的二进制模块，环境变量没设时会在 import 阶段失败。第三是线程安全：idalib 不是线程安全的，多线程里同时 open 会崩，正确做法是「进程级并行」——一个 worker 进程处理一个样本，而不是一个进程开线程池。

`open_database` 还接受 `.idb`/`.i64` 与原始二进制：给原始文件时它会先跑自动分析（相当于 `idat64 -A`），给 `.i64` 时直接加载。批处理流水线通常分两段：第一段 `idat64 -A -B` 生成数据库（可并行），第二段 idalib 只读加载做导出（快且稳定）。

`open_database` 的返回值是布尔，失败时返回 `False` 而不是抛异常（版本差异：9.1 起部分错误会抛 `RuntimeError`），所以调用处要同时判返回值和 `try`。以 `run_auto_analysis=False` 打开时，可以自己调 `ida_auto.plan_and_wait(idaapi.cvar.inf.min_ea, idaapi.cvar.inf.max_ea)` 控制分析范围，只分析关键段能省掉大半时间。`idapro.enable_console_messages(False)` 能压掉 IDA 引擎往 stdout 打的横幅，保证脚本输出是纯 JSON；`idapro.get_database_path()` 用来确认当前打开的到底是哪个库。同一进程里 `open_database` 之前必须把上一步的 `ida_hexrays` 回调等注册清掉，否则第二次分析会带着旧函数的 `cfunc_t` 缓存，表现是「反编译结果对不上新样本」。

### 5. Ghidra analyzeHeadless：参数与超时

Ghidra 的批处理入口是 `support/analyzeHeadless`，它启动一个无 GUI 的 JVM，导入样本、跑分析、执行 postScript，最后可选删除项目。

```bash
"$GHIDRA_HOME/support/analyzeHeadless" /tmp/proj proj \
  -import sample.exe \
  -scriptPath /tmp/scripts \
  -postScript DumpDecomp.java \
  -analysisTimeoutPerFile 600 \
  -deleteProject
```

参数要点：`-import` 可重复；`-postScript` 后面的参数会作为脚本参数传入；`-analysisTimeoutPerFile` 是**单文件分析超时**（秒），超时后仍会执行 postScript，但函数识别可能不全；`-deleteProject` 在结束后删项目，CI 里必加，否则 `/tmp/proj` 会越滚越大；`-noanalysis` 跳过自动分析（只导入）；`-processor` 强制指定架构。

脚本可以用 Java 或 Jython（Ghidra ≤ 11.2 只有 Jython 2.7）。Java 脚本编译慢但类型安全；Jython 脚本热加载快，但语法停在 Python 2.7（`print` 是语句、没有 f-string）。Ghidra 11.3+ 推荐改用 PyGhidra 的 CPython。

反编译在 headless 里通过 `DecompInterface` 完成：`openProgram(program)` 后对每个函数 `decompileFunction(f, timeoutSecs, monitor)`，返回的 `DecompileResults` 里 `decompileCompleted()` 为真才取 `getDecompiledFunction().getC()`。超时参数是**单函数**的，不是整批的；巨大函数给 30 秒仍失败时，直接跳过并记录。

`-process` 与 `-import` 是两条不同路径：前者处理项目里**已存在**的程序（`-process sample.exe`），适合「先导入一次、反复跑不同脚本」的迭代；后者每次都重新导入，慢但干净。`-recursive` 配合目录路径可以批量导入整个目录，`-okToDelete` 让已存在同名程序时覆盖。日志用 `-log log.txt -scriptlog script.log` 分开，分析日志和脚本 stdout 混在一起时几乎无法排错。headless 的 JVM 堆默认可能不够大，`-Xmx` 要写在 `analyzeHeadless` 的 `MAXMEM` 环境变量里，而不是直接加 `-Xmx` 参数。

### 6. PyGhidra 与 Jython 的差异

PyGhidra 让 Ghidra 跑在 CPython 3 里：`pyghidra.start()` 启动 JVM 并注册 Ghidra 的 Java 包到 `jpype`，之后 `from ghidra.program.model.listing import Function` 就能直接 import Java 类。

```python
import pyghidra

pyghidra.start()
from ghidra.app.decompiler import DecompInterface

with pyghidra.open_program("/tmp/sample") as api:
    prog = api.getCurrentProgram()
    ifc = DecompInterface()
    ifc.openProgram(prog)
    for f in prog.getFunctionManager().getFunctions(True):
        res = ifc.decompileFunction(f, 30, None)
        if res.decompileCompleted():
            print(f.getName(), res.getDecompiledFunction().getC())
```

差异清单：Jython 里能用 `from ghidra.program.model.listing import *` 直接拿类，PyGhidra 也可以，但**异常类型**是 Java 异常（`jpype` 包装），`except Exception` 抓不到，要 `except java.lang.Exception`；Jython 的字符串是 `unicode`，PyGhidra 是 `str`，混用会 TypeError；Jython 没有 `pip`，PyGhidra 可以直接 `import requests`/`lief`/`capstone`，这是它最大的优势。

启动顺序也有讲究：`pyghidra.start()` 必须在任何 `from ghidra...` 之前，否则 `jpype` 找不到 JVM；`open_program` 的路径必须是绝对路径；退出时 `with` 块会关闭 program，但 JVM 不会退出，脚本结束前调 `pyghidra.shutdown()`（或让进程退出）以免挂住。

除了库模式，PyGhidra 还提供命令行启动器 `support/pyghidraRun`，它把 Ghidra GUI 跑在 CPython 里，脚本可以直接 `import` 第三方包；headless 场景用 `pyghidra.launch(headless=True, project_location=..., project_name=..., script_paths=[...], args=["script.py"])`，等价于 `analyzeHeadless` 但入口是 Python。`pyghidra.run_script(program, script_path, *args)` 可以复用 Ghidra 的脚本目录与元数据（脚本里的 `@category`/`@keybinding` 注解仍然生效）。注意 Jython 与 CPython 的脚本不能混跑：同一个 `scriptPath` 里既有 `.py`（Jython 风格 `from ghidra... import *`）又有 PyGhidra 脚本时，元数据解析会互相干扰，稳妥做法是按目录分开。

### 7. 批量架构：切分、并行与超时兜底

批处理真正的难点不是 API，而是「任务怎么切、失败怎么兜」。经验参数：单样本分析 10 秒–5 分钟，单函数反编译 50ms–10s，超 30 秒的函数基本可以放弃。

| 维度 | 做法 | 注意 |
| --- | --- | --- |
| 样本级并行 | 每样本一个进程，`concurrent.futures.ProcessPoolExecutor` | IDA/Ghidra 都非线程安全，必须进程隔离 |
| 函数级并行 | 同一数据库内不建议 | 反编译器内部有全局状态 |
| 超时 | 样本级用 `subprocess` + `timeout`，函数级用 API 参数 | 超时要能杀掉子进程，不能只 `join` |
| 重试 | 只对「瞬时失败」（IO、许可）重试 | 分析失败重试无意义 |
| 合并 | 每样本输出一个 JSON，最后按地址合并 | 避免多进程写同一文件 |
| 去重 | 以（文件名, 函数地址）为键 | 重复样本常见于题目附件 |

超时兜底要有「硬杀」：Python 的 `subprocess.run(timeout=)` 会 kill，但 `multiprocessing` 的 `join(timeout)` 不会，要用 `terminate()` 再 `join()`。Ghidra 的 headless 进程被杀后可能留下 `.lock` 文件，下次启动失败，清理逻辑要覆盖 `proj/*.lock` 与 `proj/*.rep`。

结果合并时统一 schema 能省掉后续所有麻烦：`{file, sha256, arch, funcs: [{ea, name, size, pseudo, callees, strings}]}`。有了 `callees` 与 `strings`，很多问题不用重跑反编译就能筛。

失败要分三类记录：环境类（许可、缺模型、路径）立即中止整批；样本类（分析失败、反编译超时）记 `skipped` 继续；脚本类（异常、输出格式错）记 `bug` 并保留现场。三类混在一份日志里，最后统计时根本分不清「样本难」还是「环境坏」，重跑也会重复浪费同样的时间。并发度不是越高越好：反编译器单实例内存数百 MB，机器 16G 时 `-max-cpu 4` 往往比 16 进程更快，因为换页比计算更贵。

## 攻击链与解题流程

### Step 1：判断环境与选择入口

**前置条件**：拿到样本；能执行命令行；知道机器上装了 IDA 还是 Ghidra。

**命令**：

```bash
idat64 -v 2>/dev/null | head -2
python3 -c "import idapro; print('idalib ok')" 2>/dev/null
echo "GHIDRA_HOME=$GHIDRA_HOME"
python3 -c "import pyghidra; print('pyghidra ok')" 2>/dev/null
```

**预期输出**：至少一条「ok」，以及版本号。有 idalib 走进程内批处理；只有 `idat64` 走 `-A -S`；都没有则用 Ghidra headless。

**失败分支**：

- 三条全无 → 原因：环境没装 → 下一步：用 Ghidra 免安装发行版，或先做手工静态分析。
- `import idapro` 报 license → 原因：Pro 许可缺失 → 下一步：退回 `idat64 -A -S`。

### Step 2：跑自动分析生成数据库

**前置条件**：样本可读；磁盘空间足够（`.i64` 约为原文件 3–10 倍）。

**命令**：

```bash
mkdir -p work
for f in samples/*; do
  idat64 -A -B -o"work/$(basename "$f").i64" "$f" || echo "FAIL $f"
done
```

**预期输出**：`work/` 下出现 `.i64`，每个样本用时几秒到几分钟；失败样本打印 FAIL。

**失败分支**：

- 进程挂住 → 原因：样本触发了需要交互的提示 → 下一步：加 `-A` 并确保脚本无弹窗，或先 `-p` 指定处理器。
- 输出 `.idb` 而非 `.i64` → 原因：32 位 IDA → 下一步：用 `-o` 指定 `.i64` 或改用 `idat`。

### Step 3：批量反编译并结构化导出

**前置条件**：有可用的 Hex-Rays（IDA）或 DecompInterface（Ghidra）；已生成数据库。

**命令**：

```bash
python3 dump_ida.py work/*.i64 out/    # 见文末脚本
# 或
"$GHIDRA_HOME/support/analyzeHeadless" /tmp/proj p \
  -import samples/sample.exe -scriptPath scripts \
  -postScript DumpDecomp.py -deleteProject
```

**预期输出**：每个样本一个 JSON/文本，含函数名、地址、伪代码、引用字符串；失败函数有 `error` 字段而不是静默丢弃。

**失败分支**：

- 全部函数 `error` → 原因：`ida_hexrays` 未初始化（`init_hexrays_plugin()` 返回 False）→ 下一步：确认 Hex-Rays 授权。
- 输出为空但无报错 → 原因：脚本在自动分析完成前执行 → 下一步：先 `auto_wait()` 或分两段跑。

### Step 4：定位关键逻辑

**前置条件**：已导出结构化结果；知道题目大概类型（校验、加密、协议）。

**命令**：

```bash
jq -r '.funcs[] | select(.pseudo | test("flag|correct|wrong|strcmp|memcmp")) | "\(.name) \(.ea)"' out/*.json
grep -l "memcmp" out/*.txt | head
```

**预期输出**：少量候选函数；再对这些函数看 `callees` 与引用的字符串，通常能锁定校验入口。

**失败分支**：

- 没有命中 → 原因：字符串被加密或比较被内联 → 下一步：改搜常量、长度、循环结构；或先跑字符串解密脚本。
- 命中太多 → 原因：关键词太泛 → 下一步：加约束（被 `main` 调用、含循环、引用输入缓冲）。

### Step 5：字符串/常量解密与二次反编译

**前置条件**：已定位解密函数；能模拟执行（unicorn）或能改数据库。

**命令**：

```python
# 用 unicorn 模拟：映射代码页与栈，设参数，跑解密函数，读返回值
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x200000)
uc.mem_write(0x400000, code_bytes)
uc.mem_map(0x7fff0000, 0x10000)
uc.reg_write(0x7fff0000 + 0x8000, 0)   # 简化示意
```

**预期输出**：拿到明文常量表后，把解密函数改名为 `decrypt_string`、把常量改成明文，重新反编译得到可读伪代码。

**失败分支**：

- unicorn 缺 syscall/环境 → 原因：解密函数依赖运行时 → 下一步：改用 Frida 在真实进程里 hook 返回值。
- 解密结果乱码 → 原因：参数/密钥来自全局初始化 → 下一步：先跑初始化函数或从 `.data` 读密钥。

## 常见变体与绕过

- **无 Hex-Rays 授权**：用 Ghidra 反编译，IDA 只做反汇编与交叉引用。
- **Ghidra 脚本报 Jython 语法错**：11.2 及以下只有 Python 2.7，改 Java 或升级。
- **idalib 加载失败**：先查 `IDADIR`，再查许可，最后查是否 32/64 位不匹配。
- **反编译超时**：按函数跳过，超大函数只导地址与调用关系。
- **控制流平坦化**：先跑 deobfuscator（GoReSym、de4dot、D810），再反编译。
- **字符串加密**：unicorn/Frida 批量解密后回写数据库。
- **stripped + 混淆**：先跑 FLIRT/FID 签名匹配恢复库函数。
- **多架构样本**：按 `-p` 指定 processor，避免自动识别错。
- **CI 无显示服务**：Ghidra headless 天然支持；IDA 必须 `-A`。
- **样本带反调试**：静态为主，动态只用于解密的最后一步。
- **大项目内存不足**：headless 用 `-max-cpu` 限核，或按样本分片。

## 工具与脚本模板

- **`idat64 -A -S`**：传统 IDAPython 批处理入口。
- **idalib（`import idapro`）**：进程内批量加载。
- **`ida_hexrays`**：反编译 API。
- **`ida_typeinf`**：类型与结构体应用。
- **Ghidra `analyzeHeadless`**：无 GUI 批处理。
- **PyGhidra**：CPython 直连 Ghidra。
- **`ghidra_bridge`**：CPython 通过 socket 调 Ghidra。
- **daenerys**：跨工具脚本互操作。
- **`unicorn`**：模拟执行解密函数。
- **`jq`**：合并、筛选导出的 JSON。
- **自写 Python**：见下，idalib 批量导出骨架。

```python
#!/usr/bin/env python3
"""只读流水线：逐个 .i64 用 idalib 导出函数与伪代码（不写数据库）。"""
import json
import sys
from pathlib import Path


def dump(db: Path) -> dict:
    import idapro

    idapro.open_database(str(db), run_auto_analysis=False)
    try:
        import ida_funcs
        import ida_hexrays
        import idautils

        if not ida_hexrays.init_hexrays_plugin():
            return {"file": db.name, "error": "hexrays unavailable"}

        funcs = []
        for ea in idautils.Functions():
            item = {"ea": hex(ea), "name": ida_funcs.get_func_name(ea)}
            try:
                cf = ida_hexrays.decompile(ea)
                item["pseudo"] = "\n".join(str(l.line) for l in cf.get_pseudocode()) if cf else ""
            except Exception as exc:  # noqa: BLE001
                item["error"] = str(exc)
            funcs.append(item)
        return {"file": db.name, "funcs": funcs}
    finally:
        idapro.close_database(save=False)


for path in sys.argv[1:]:
    print(json.dumps(dump(Path(path)), ensure_ascii=False))
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| `-A` 下脚本弹窗 | 进程永久挂起 | 脚本禁用 `ask_*`/`warning` |
| 脚本早于分析完成 | 函数列表为空 | `ida_auto.auto_wait()` 或分两段 |
| idalib 未设 `IDADIR` | import 阶段就失败 | 先设环境变量再 import |
| 多线程调 idalib | 随机崩溃 | 改进程级并行 |
| Ghidra 忘记 `-deleteProject` | 磁盘被项目撑满 | CI 模板里默认加 |
| 反编译超时当失败 | 结果缺函数 | 记录跳过项，别当成功 |
| Jython 用 f-string | 语法错误 | 改 `.format()` 或升级 PyGhidra |
| PyGhidra 异常抓不到 | try/except 失效 | 用 Java 异常类型或 `BaseException` |
| 输出路径不可写 | 静默无结果 | 用绝对路径并校验存在 |
| 合并时覆盖同名 | 结果互相覆盖 | 以 `sha256` 命名输出 |

## 进阶方向

- 用 LLM 对批量伪代码做语义摘要与漏洞定位。
- Ghidra P-Code 模拟执行与污点分析。
- FLIRT/FID 签名库自动化重建。
- 二进制 diff（BinDiff/Diaphora）自动定位补丁点。
- 把导出结果写进知识库做样本聚类与检索。

## 参考来源

- [idalib 入门](https://docs.hex-rays.com/core/idalib/getting-started) — 访问于 2026-12-14
- [idalib API 参考](https://docs.hex-rays.com/core/idalib/api-reference) — 访问于 2026-12-14
- [IDAPython 文档](https://hex-rays.com/products/ida/support/idapython_docs/) — 访问于 2026-12-14
- [Hex-Rays 反编译器 SDK](https://hex-rays.com/products/decompiler/manual/sdk/) — 访问于 2026-12-14
- [Ghidra 官方文档](https://ghidra-sre.org/) — 访问于 2026-12-14
- [analyzeHeadless 用法](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/Common/support/analyzeHeadless) — 访问于 2026-12-14
- [PyGhidra](https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Features/PyGhidra) — 访问于 2026-12-14
- [ghidra_bridge](https://github.com/justfoxing/ghidra_bridge) — 访问于 2026-12-14
