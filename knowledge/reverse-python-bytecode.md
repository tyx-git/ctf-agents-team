---
title: CTF Reverse - Python 字节码与打包程序
categories: ["reverse"]
topics:
  - pyc
  - marshal
  - dis
  - PyInstaller
  - Nuitka
  - pyarmor
  - py2exe
signals:
  - ".pyc"
  - marshal
  - PyInstaller
  - pyinstxtractor
  - "PYZ"
  - Nuitka
  - pyarmor
  - py2exe
  - Bytecode
load_when: 附件是 .pyc、PyInstaller/Nuitka/py2exe 打包的 exe、pyarmor 加密脚本，需要恢复源码或反汇编 CPython 字节码。
---

# CTF Reverse - Python 字节码与打包程序

> **适用版本**: CPython 3.8–3.13（pyc magic 版本差异大），PyInstaller 5–6，Nuitka 2.x，pyarmor 8.x
> **最后更新**: 2026-11-28
> **覆盖**: .pyc 结构与 marshal、反编译器选择、dis 手工分析、PyInstaller/PYZ 提取、Nuitka、pyarmor、py2exe、动态 dump
> **参考**: pycdc, decompyle3, PyInstaller, pyinstxtractor, Nuitka, Python 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [.pyc 文件结构](#pyc-文件结构)
  - [marshal 与 code object](#marshal-与-code-object)
  - [dis 与手工反汇编](#dis-与手工反汇编)
  - [反编译器选择](#反编译器选择)
  - [PyInstaller 打包](#pyinstaller-打包)
  - [Nuitka 与 C 扩展](#nuitka-与-c-扩展)
  - [pyarmor 与混淆](#pyarmor-与混淆)
  - [动态提取](#动态提取)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Python 题的“逆向”通常是三层：**字节码层**（.pyc、marshal 数据）、**打包层**（PyInstaller/Nuitka/py2exe 的容器）、**混淆层**（pyarmor、自定义 import hook）。先确定在哪一层，再选工具。

五分钟内做完：

1. `file` 看类型：`python 3.x byte-compiled`（.pyc）、`PE32+ executable`（打包 exe）、ELF + `libpython`（Nuitka）。
2. `strings` 找 `PyInstaller`、`MEIPASS`、`pyi-`、`pyarmor`、`Nuitka`、`__pycache__`。
3. 尝试 `uncompyle6`/`decompyle3`/`pycdc` 直接反编译；失败再判断魔数版本。
4. 打包程序先提取容器，拿到 .pyc 再反编译。
5. 反编译失败时，用 `dis` 手工读字节码，或动态 dump `sys.modules`。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 开头 4 字节 `\x6f\x0d\x0d\x0a` 类魔数 | .pyc | 确认 Python 版本后反编译 |
| `MEIPASS`/`PYZ-00.pyz` | PyInstaller | pyinstxtractor 提取 |
| 大量 `.so` + `libpython` | Nuitka | 按 native 逆向 |
| `pyarmor_runtime` | pyarmor | 找解密入口，dump code object |
| 只有 exe 且 strings 有 `.py` 名 | py2exe | 用 py2exe 提取工具 |
| `dis` 里全是 `LOAD_CONST` + 拼接 | 简单混淆 | 跟踪常量流 |

## 核心知识点

### .pyc 文件结构

CPython 3.x 的 .pyc（PEP 552）：

```
magic(4) + flags(4) + [mtime(4) + size(4) | hash(8)] + marshal(code object)
```

- **magic**：前 2 字节是版本标识，后 2 字节 `\r\n`；每个 Python 版本不同（3.8=3413，3.9=3425，3.10=3439，3.11=3495，3.12=3531，3.13=3571）。
- **flags**：bit0=hash-based，bit1=check_source。
- **marshal**：`marshal.dumps(code)` 的结果，含 code object 的完整结构（字节码、常量、变量名、行号表）。

版本不匹配是反编译失败的第一原因：先读 magic 确认版本，再用对应版本的工具。

### marshal 与 code object

code object 字段（3.11+ 有变化）：

| 字段 | 含义 |
|---|---|
| `co_code` | 字节码（3.11+ 有自适应缓存） |
| `co_consts` | 常量元组（含嵌套 code） |
| `co_names` | 全局名 |
| `co_varnames` | 局部变量名 |
| `co_argcount` | 参数个数 |
| `co_flags` | 标志（生成器/协程等） |
| `co_linetable` | 行号表（3.10+ 替代 lnotab） |

手工解析：

```python
import marshal, dis, types
with open('chall.pyc', 'rb') as f:
    f.read(16)              # 3.7+ 头
    code = marshal.load(f)
dis.dis(code)
print(code.co_consts)
```

嵌套 code（函数/类）在 `co_consts` 里递归。flag 校验常见模式：`for` 循环 + `ord` 比较 + 异或常量，`dis` 能完整读出。

### dis 与手工反汇编

`dis` 输出 `行号 偏移 指令 参数`。常用指令：

| 指令 | 含义 |
|---|---|
| `LOAD_CONST` | 压常量 |
| `LOAD_FAST` / `LOAD_GLOBAL` | 读局部/全局 |
| `BINARY_OP` / `BINARY_SUBSCR` | 运算/下标 |
| `COMPARE_OP` | 比较 |
| `POP_JUMP_IF_FALSE` | 条件跳转 |
| `CALL` | 调用 |

3.11+ 的字节码变化：`PRECALL` 合并、`CACHE` 项、`BINARY_OP` 带操作符参数。读反汇编时注意 `co_code` 中的 `CACHE` 槽会干扰偏移计算，用 `dis.get_instructions` 而不是手算偏移。

模式识别：

- `LOAD_CONST 'flag{'` + `LOAD_FAST` + `BINARY_OP +` → 字符串拼接；
- `LOAD_GLOBAL ord` + 循环 → 逐字符校验；
- `LOAD_CONST <bytes>` + `BINARY_OP ^` → 异或解密；
- `LOAD_GLOBAL eval/exec` → 动态执行，重点看参数来源。

### 反编译器选择

| 工具 | 支持版本 | 说明 |
|---|---|---|
| pycdc / Decompyle++ | 3.8–3.13（部分） | C++ 实现，速度快，对 3.11+ 支持较好 |
| decompyle3 | 3.7–3.8 | 较旧，稳定 |
| uncompyle6 | ≤3.8 | 老版本可用 |
| pycdas | 3.8+ | 只反汇编不反编译，适合核对 |
| IDE 内置（PyCharm） | 有限 | 辅助 |

流程：先 `pycdc`，失败看报错（`Unsupported opcode` 说明版本太新），退回 `dis` 手工读；3.11+ 的新指令 `RETURN_GENERATOR`、`SEND`、`JUMP_BACKWARD` 会让老工具直接崩。

### PyInstaller 打包

PyInstaller 生成的 exe 内嵌一个 ZIP（`PYZ-00.pyz` + 依赖）。提取：

```bash
python pyinstxtractor.py chall.exe
# 输出 chall.exe_extracted/
```

关键点：

- 入口脚本是 `<name>.pyc`（在 `_extracted` 根目录），依赖在 `PYZ-00.pyz_extracted/`。
- 入口 .pyc 可能缺少 magic 头（被 strip），需要从同级文件复制 16 字节头补上。
- 新版 PyInstaller（6.x）用 `PYZ-00.pyz` 的加密/压缩变体，pyinstxtractor 需对应版本。
- `--onefile` 的运行时解压到 `%TEMP%\_MEIxxxx`，可动态进目录拿 .pyc。

拿到 .pyc 后按上一节反编译。

### Nuitka 与 C 扩展

Nuitka 把 Python 编译成 C 再编译成 native：没有 .pyc，逻辑在 `.so`/exe 的 native 代码里，但**常量字符串、模块名、部分结构**仍可识别。

识别：`strings` 里有 `nuitka`、`__main__`、`PyInit_`；二进制有 `libpython` 静态链接；函数名可能保留（`module.func`）。

逆向策略：

1. 先找字符串常量（flag 常量的片段、输出格式），交叉引用到函数；
2. 用 Ghidra/IDA 分析 `PyObject` 操作（`PyLong_FromLong`、`PyUnicode_Compare`）；
3. 动态：`ltrace`/`gdb` 断在 `PyUnicode_Compare`/`memcmp` 附近看参数；
4. 若只是“编译加速”，逻辑与原 Python 等价，按 Python 语义还原。

C 扩展（`.pyd`/`.so`）同理，优先动态断点。

### pyarmor 与混淆

pyarmor 把字节码加密，运行时由 `pyarmor_runtime` 解密并执行。常见模式：

- `pyarmor gen` 生成 `dist/`，含 `pyarmor_runtime.pyd` 与加密脚本；
- 加密脚本头是 `# Pyarmor`，实际是 `from pyarmor_runtime import __pyarmor__`；
- RFT/BCC 模式把关键函数转成 native。

静态思路：找 `__pyarmor__` 的解密入口，hook `marshal.loads`/`exec` 拿到解密后的 code object；或直接 dump 运行时内存中的 `co_code`。动态思路：在 `exec`/`eval` 前断点，参数就是明文 code。

新版 pyarmor 有反调试与完整性校验，优先用“运行到解密后 dump”的方式，而不是硬逆 runtime。

### 动态提取

打包/混淆程序最稳的路线是“让它自己解密”：

```python
# 在目标进程里注入/用 gdb 调用：
import sys, marshal
for name, mod in sys.modules.items():
    if hasattr(mod, '__file__'):
        print(name, mod.__file__)
```

或 hook：

```python
import builtins
_orig_exec = builtins.exec
def my_exec(code, *a, **k):
    if hasattr(code, 'co_code'):
        open('/tmp/dump.pyc', 'wb').write(marshal.dumps(code))
    return _orig_exec(code, *a, **k)
builtins.exec = my_exec
```

对 Nuitka/IL2CPP 类 native 程序，用 `gdb` 在输出函数下断点，直接看比较参数。

## 攻击链与解题流程

### Step 1：识别层级

`file` + `strings` + 试运行。先确认是 .pyc、打包 exe、Nuitka 还是 pyarmor。

### Step 2：提取

- .pyc：直接拿；
- PyInstaller：`pyinstxtractor`；
- py2exe：`unpy2exe`/`py2exe` 提取器；
- pyarmor/Nuitka：动态 dump。

### Step 3：确认版本

读 magic（前 4 字节），对照版本表；不匹配就换工具或手工 `dis`。

### Step 4：反编译或反汇编

先自动工具，失败转 `dis`。重点看常量、比较、循环、`eval/exec`。

### Step 5：还原算法

把字节码翻译成伪代码，提取常量与运算，写脚本重算 flag。

### Step 6：验证

本地重跑输入，确认输出；打包程序注意入口 .pyc 的头部补齐。

## 常见变体与绕过

- **魔数篡改**：改前 4 字节让工具拒绝；按真实版本改回。
- **入口 .pyc 无头**：从同目录其他 .pyc 复制 16 字节头。
- **多段 marshal 拼接**：`co_consts` 里藏嵌套 code，递归提取。
- **自定义 import hook**：运行时从网络/资源解密模块；hook `importlib`。
- **字节码混淆**：插入 `NOP`、死代码、跳转；用 `dis` 的可读性过滤。
- **PyInstaller 加密 PYZ**：key 在 exe 里，找 `pyi-` 相关常量。
- **pyarmor BCC**：关键函数是 native，按 C 逆向。

## 工具与脚本模板

```bash
# 1. 识别与版本
file chall.pyc
xxd -l 16 chall.pyc
python -c "import sys; print(sys.version)"

# 2. 反编译
pycdc chall.pyc > chall.py
decompyle3 chall.pyc

# 3. 反汇编
pycdas chall.pyc > chall.dis
python -c "import dis,marshal; dis.dis(marshal.load(open('chall.pyc','rb').read()[16:]))"

# 4. PyInstaller 提取
python pyinstxtractor.py chall.exe
```

```python
# 5. 递归提取所有 code object
import marshal, types

def walk(code, depth=0):
    print('  ' * depth, code.co_name, code.co_consts[:3])
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            walk(c, depth + 1)

data = open('chall.pyc', 'rb').read()
walk(marshal.loads(data[16:]))
```

```python
# 6. 异或还原模板
consts = [...]          # 从 co_consts 提取
key = 0x5a
print(''.join(chr(c ^ key) for c in consts))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 反编译报 `bad magic` | 版本不匹配/头被改 | 读 magic 对照版本表 |
| `Unsupported opcode` | 工具不支持 3.11+ | 用 pycdc 新版或手工 dis |
| PyInstaller 提取后入口无头 | 入口 .pyc 被 strip | 补 16 字节头 |
| `dis` 偏移对不上 | 3.11+ `CACHE` 项 | 用 `get_instructions` |
| pyarmor 静态解不开 | runtime 加密 | 动态 dump `exec` 参数 |
| Nuitka 找不到字符串 | 被拆分/编码 | 动态断点看运行时 |
| 改了 .pyc 不生效 | 缓存/校验 | 清 `__pycache__`，改源后重编 |

验证：反编译结果要与程序行为一致；手工还原的 flag 必须本地跑通。

## 进阶方向

- CPython 字节码版本差异（3.10→3.13）与反编译器适配。
- pyarmor 新版 runtime 的静态脱壳。
- Nuitka 常量恢复与类型推断。
- 用 `bytecode` 库做字节码改写/插桩。
- PyInstaller 6 的加密 PYZ 与自定义 loader。

## 参考来源

- [pycdc (Decompyle++)](https://github.com/zrax/pycdc) — 访问于 2026-11-28
- [decompyle3](https://github.com/rocky/python-decompile3) — 访问于 2026-11-28
- [PyInstaller](https://github.com/pyinstaller/pyinstaller) — 访问于 2026-11-28
- [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor) — 访问于 2026-11-28
- [Nuitka](https://github.com/Nuitka/Nuitka) — 访问于 2026-11-28
- [Python marshal 文档](https://docs.python.org/3/library/marshal.html) — 访问于 2026-11-28
- [Python dis 文档](https://docs.python.org/3/library/dis.html) — 访问于 2026-11-28
- [pyarmor 文档](https://pyarmor.readthedocs.io/) — 访问于 2026-11-28
