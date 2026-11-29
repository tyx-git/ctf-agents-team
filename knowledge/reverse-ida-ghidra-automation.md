---
title: CTF Reverse - IDA 与 Ghidra 自动化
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

# CTF Reverse - IDA 与 Ghidra 自动化

> **适用版本**: IDA Pro 9.x（含 idalib 9.4+）、Ghidra 11.x（含 PyGhidra）
> **最后更新**: 2026-11-29
> **覆盖**: IDAPython 常用 API、idalib headless、批量反编译、Ghidra analyzeHeadless、PyGhidra/DecompInterface、脚本互操作、字符串解密与结构体恢复
> **参考**: Hex-Rays idalib 文档、Ghidra 官方文档、daenerys、pyghidra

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

- 样本有几百个函数/几十个二进制，手工点不动。
- 题目逻辑被字符串加密、控制流平坦化，需要脚本批量还原。
- 需要把反编译结果喂给 LLM/规则引擎做模式匹配。
- 想在 CI 里自动跑分析（不开 GUI）。

### 5 分钟检查清单

```bash
# IDA
idat64 -v
python3 -c "import ida_pro; print(ida_pro.get_kernel_version())" 2>/dev/null

# idalib
python3 -c "import idapro; print(idapro.__file__)"

# Ghidra
$GHIDRA_HOME/support/analyzeHeadless 2>&1 | head
python3 -c "import pyghidra; print(pyghidra.__file__)"
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 有 `idat64` 无 GUI 环境 | 用 `-A -S` 或 idalib |
| Ghidra 11.3+ | 可用 PyGhidra（Python 3） |
| 旧 Ghidra | Jython 2.7 脚本，注意语法 |
| 需要跨工具复用脚本 | daenerys 或 pyghidra |

## 核心知识点

### 1. IDAPython 常用 API

```python
import idautils, idc, idaapi, ida_funcs, ida_bytes, ida_name, ida_hexrays, ida_typeinf

# 遍历函数
for ea in idautils.Functions():
    name = ida_funcs.get_func_name(ea)
    print(hex(ea), name)

# 读字节/字符串
data = ida_bytes.get_bytes(ea, 16)
s = idc.get_strlit_contents(ea, -1, idc.STRTYPE_C)

# 重命名
ida_name.set_name(ea, "my_func", ida_name.SN_NOWARN)

# 反编译
cf = ida_hexrays.decompile(ea)
print(cf)
```

批量反编译并导出：

```python
import idautils, ida_hexrays
out = open("/tmp/pseudo.c", "w")
for ea in idautils.Functions():
    try:
        cf = ida_hexrays.decompile(ea)
        if cf:
            out.write(f"// {hex(ea)} {ida_funcs.get_func_name(ea)}\n{cf}\n")
    except Exception as e:
        pass
out.close()
```

### 2. idalib（无 GUI 自动化）

IDA 9.4+ 提供 idalib：在 Python 中直接加载数据库并调用分析引擎。

```python
import idapro
idapro.open_database("sample.i64", run_auto_analysis=True)
import ida_funcs, idautils
print(len(list(idautils.Functions())))
idapro.close_database()
```

配合 `idat64 -A -Sscript.py` 的传统批处理：

```bash
idat64 -A -S"dump.py" -Llog.txt sample.exe
```

注意：

- `-A` 自动模式，遇到对话框会失败，脚本里不要弹窗。
- 首次分析大样本耗时长，可先 `-S` 只做必要分析。
- idalib 需要授权（许可证），CI 环境要配置。

### 3. Ghidra headless

```bash
$GHIDRA_HOME/support/analyzeHeadless /tmp/ghidra_proj proj \
  -import sample.exe \
  -postScript DumpDecomp.java \
  -scriptPath /tmp/scripts \
  -deleteProject
```

`DumpDecomp.java`（Ghidra 脚本，Java 或 Python）：

```java
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;

public class DumpDecomp extends GhidraScript {
    public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults res = ifc.decompileFunction(f, 60, monitor);
            if (res.decompileCompleted()) {
                println("// " + f.getName());
                println(res.getDecompiledFunction().getC());
            }
        }
    }
}
```

### 4. PyGhidra

Ghidra 11.3+ 支持 Python 3：

```python
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface

with pyghidra.open_program("/tmp/sample.exe") as flat_api:
    program = flat_api.getCurrentProgram()
    # 遍历函数、反编译
```

优点：无需 Jython 2.7，能直接用 `pip` 生态（如 `capstone`、`lief`）。

### 5. 脚本互操作

- **daenerys**：在 Ghidra 里跑 IDAPython、在 IDA 里跑 Ghidra 脚本。
- **ghidra_bridge**：CPython 通过 socket 调 Ghidra。
- **idapro + pyghidra**：分别导出 JSON，再在外部合并。

### 6. 常见自动化任务

| 任务 | 做法 |
| --- | --- |
| 批量重命名 | 按字符串引用/调用图命名 |
| 字符串解密 | 模拟执行解密函数（unicorn/pcode） |
| 结构体恢复 | 按访问模式推断字段 |
| 函数相似度 | 反编译文本 + 嵌入/哈希 |
| 补丁 diff | 两个版本函数级对比 |
| 签名匹配 | FLIRT（IDA）/ Ghidra 的 FID |

## 攻击链与解题流程

### Step 1：确定目标

- 是“批量看函数”还是“精确还原某个算法”？
- 前者用导出 + 搜索，后者用动态调试 + 反编译。

### Step 2：导出伪代码

IDA：

```python
# dump_pseudo.py
import idautils, ida_hexrays, ida_funcs
with open("/tmp/out.c", "w") as f:
    for ea in idautils.Functions():
        try:
            cf = ida_hexrays.decompile(ea)
            if cf:
                f.write(f"// {ida_funcs.get_func_name(ea)} @ {hex(ea)}\n{cf}\n\n")
        except Exception:
            pass
```

Ghidra：

```bash
analyzeHeadless /tmp/p proj -import sample -postScript DumpDecomp.java -deleteProject
```

### Step 3：定位关键逻辑

```bash
grep -nE "flag|wrong|correct|strcmp|memcmp" /tmp/out.c
```

结合交叉引用：在 IDA 里 `xrefs_to` 字符串地址，找到引用函数。

### Step 4：字符串解密

若字符串在运行时解密：

1. 找到解密函数（通常被 `main` 或初始化函数调用）。
2. 用 unicorn 模拟执行，传入密文，读返回值。
3. 批量替换伪代码中的调用。

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
# 映射代码/栈，设置寄存器，emu_start，读内存
```

### Step 5：结构体与类型恢复

IDA：

```python
# 应用 C 声明
ida_typeinf.apply_cdecl(None, ea, "struct Foo { int a; char b[16]; };", ida_typeinf.TINFO_DEFINITE)
```

Ghidra：`StructureDataType` + `createData`。

## 常见变体与绕过

- **无 Hex-Rays 授权**：用 Ghidra 反编译，或 IDA 只做反汇编。
- **Ghidra 脚本报 Jython 错**：确认 11.3+ 才用 Python 3；否则写 Java。
- **idalib 无法加载**：检查许可证与 `IDADIR`。
- **反编译超时**：设置超时、跳过巨大函数。
- **混淆代码**：先跑 deobfuscator（如 GoReSym、de4dot），再反编译。

## 工具与脚本模板

### IDA 批量导出（含反编译失败兜底）

```python
import idautils, ida_hexrays, ida_funcs, idc

def pseudocode(ea):
    try:
        cf = ida_hexrays.decompile(ea)
        return str(cf) if cf else ""
    except Exception:
        return ""

with open("/tmp/all.c", "w") as f:
    for ea in idautils.Functions():
        f.write(f"// {hex(ea)} {ida_funcs.get_func_name(ea)}\n")
        f.write(pseudocode(ea) + "\n")
```

### Ghidra Python（PyGhidra）

```python
import pyghidra
pyghidra.start()
from ghidra.app.decompiler import DecompInterface

with pyghidra.open_program("/tmp/sample") as api:
    prog = api.getCurrentProgram()
    ifc = DecompInterface()
    ifc.openProgram(prog)
    for f in prog.getFunctionManager().getFunctions(True):
        r = ifc.decompileFunction(f, 30, None)
        if r.decompileCompleted():
            print("//", f.getName())
            print(r.getDecompiledFunction().getC())
```

### Ghidra headless 批量

```bash
for f in samples/*; do
  analyzeHeadless /tmp/proj p -import "$f" -postScript Dump.java -deleteProject
done
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| `-A` 模式下弹窗 | 进程挂起 | 脚本里禁用交互 |
| idalib 未授权 | 加载失败 | 配置许可证 |
| Ghidra 脚本用 Python 3 语法 | Jython 报错 | 改 Java 或升级 PyGhidra |
| 反编译超时 | 结果为空 | 降超时/跳过 |
| 忘记 `run_auto_analysis` | 函数列表为空 | 显式开启 |
| 导出路径不可写 | 无输出 | 用绝对路径 |

## 进阶方向

- 用 LLM 对反编译代码做语义摘要与漏洞定位。
- Ghidra P-Code 模拟执行。
- FLIRT/FID 签名库自动化。
- 二进制 diff（BinDiff/Diaphora）自动找补丁点。
- 把分析结果写进知识库做样本聚类。

## 参考来源

- [idalib 入门](https://docs.hex-rays.com/core/idalib/getting-started) — 访问于 2026-11-29
- [IDA Python API 文档](https://hex-rays.com/products/ida/support/idapython_docs/) — 访问于 2026-11-29
- [Ghidra 官方文档](https://ghidra-sre.org/) — 访问于 2026-11-29
- [PyGhidra](https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Features/PyGhidra) — 访问于 2026-11-29
- [daenerys](https://github.com/binary-wizards/daenerys-sre) — 访问于 2026-11-29
- [ghidra_bridge](https://github.com/justfoxing/ghidra_bridge) — 访问于 2026-11-29
- [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) — 访问于 2026-11-29
