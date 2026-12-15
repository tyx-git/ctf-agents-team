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

> **适用版本**: CPython 3.8–3.13（pyc magic 每个小版本都变），PyInstaller 5–6，Nuitka 2.x，pyarmor 8.x
> **最后更新**: 2026-12-14
> **覆盖**: .pyc 头与 magic 表、marshal 的 TYPE_* 与 code object、dis 手工反汇编、反编译器失效范围、PyInstaller/PYZ 提取、Nuitka 与 py2exe 的 C 特征、pyarmor 8 的 RFT 模式、3.11+ adaptive 指令
> **参考**: Python `dis`/`marshal` 文档、pycdc、xdis、PyInstaller、pyinstxtractor、Nuitka、pyarmor
> **边界**: 纯 Python 层的沙箱逃逸与 `__builtins__` 利用见 `knowledge/pyjails.md`；PyArmor 的授权文件与硬件绑定不在本文展开，只讲字节码恢复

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

### 附件形态

| 形态 | 判据 | 路线 |
| --- | --- | --- |
| 单个 `.pyc` | 文件头 4 字节是 magic，`file` 显示 `python byte-compiled` | 直接反编译/dis |
| PyInstaller exe | `strings` 有 `PyInstaller`、`PYZ-00.pyz`、`_MEIPASS` | pyinstxtractor 解包 |
| py2exe | 目录里有 `pythonXX.dll`、`library.zip` | 解 `library.zip` |
| Nuitka | `strings` 有 `Nuitka`、`__compiled__`、C 编译器痕迹 | native 逆向 + `__compiled__` 属性 |
| pyarmor | 有 `pyarmor_runtime` 扩展、`__pyarmor__` | 运行时 dump 恢复后的字节码 |
| 源码混淆 | 只有 `.py`，`exec`/`marshal.loads` 大段字节 | 先 `dis` 动态段 |

### 三条命令定位

```bash
xxd -l 16 chall.pyc            # magic + flags + mtime/size（3.7+ 共 16 字节头）
strings -a chall.exe | grep -E "PyInstaller|PYZ|_MEIPASS|Nuitka|pyarmor" | head
python3 -c "import sys; print(sys.version_info, sys.implementation.cache_tag)"
```

`xxd` 的前 4 字节与本地 Python 的 `importlib.util.MAGIC_NUMBER` 对比，能立刻判断 pyc 属于哪个版本；不一致时 `dis` 会拒绝加载或按错误的 opcode 表解析。

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `xxd` 头 4 字节像 `0d0d0a` 等 | 标准 pyc | 反编译 |
| 头部 magic 不认识 | 魔改/自定义解释器 | 按 opcode 表手工解析 |
| `strings` 有 `PYZ-00.pyz` | PyInstaller | pyinstxtractor |
| 反编译报 `Unsupported Python version` | 工具版本落后 | 换 pycdc 或手工 dis |
| `co_code` 全是 `CACHE` | 3.11+ adaptive | 用 3.11+ 的 `dis` |
| 运行时才出现明文字符串 | 字符串加密/运行时拼接 | 断在解密后 |
| 目录有 `pyarmor_runtime.pyd` | pyarmor | hook 恢复函数 |
| 全是 C 符号、无 pyc | Nuitka/Cython | native 逆向 |

`**为什么这么排**`：这张表按「文件头 → 打包特征 → 反编译反馈」三层推进。第一层只看 16 字节，成本最低且能确定版本；第二层看字符串，区分打包器；第三层才依赖工具报错反推问题。若跳过第一层直接反编译，最常见的结果是「反编译出来的代码语义全错但不报错」——pyc magic 与解释器版本不匹配时，pycdc 可能按旧 opcode 表硬解，输出看起来像代码、实际指令全错位。

## 核心知识点

### 1. pyc 头与 magic 表

3.7+ 的 pyc 头固定 16 字节：

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x00 | 4 | magic（2 字节版本号 + `\r\n`） |
| 0x04 | 4 | flags（bit0=1 表示哈希校验，否则时间戳） |
| 0x08 | 8 | flags=0 时是 mtime(4)+size(4)；flags=1 时是 SipHash(8) |

常见版本的 magic（低 2 字节，另 2 字节固定 `0d0a`）：

| 版本 | magic | 备注 |
| --- | --- | --- |
| 3.6 | 3379 | f-string 刚引入 |
| 3.7 | 3394 | 头变成 16 字节 |
| 3.8 | 3413 | `:=`、posonly 参数 |
| 3.9 | 3425 | `dict` 合并运算符 |
| 3.10 | 3439 | 结构化模式匹配 |
| 3.11 | 3495 | adaptive、`co_exceptiontable` |
| 3.12 | 3531 | comprehension inlining |
| 3.13 | 3571 | 新 REPL、JIT 实验 |

这张表只能用来「粗判」：每个小版本（如 3.11.0 到 3.11.9）magic 都可能变，精确匹配要看 `sys.implementation.cache_tag`（`cpython-311`）。如果题目给的 pyc magic 不在表里，先用 `python3 -c "import importlib.util; print(importlib.util.MAGIC_NUMBER.hex())"` 拿本机值对比，再决定是否装对应版本的 Python。

另一个细节：`co_filename` 与 `co_firstlineno` 也在头之后的 marshal 数据里，`co_filename` 常泄露原始路径（`/home/user/chall.py`），对判断题目来源与版本有用；有些题会把它改成空串来增加难度。

`flags` 字段的两种模式也值得注意：`flags=0` 时后 8 字节是「源文件 mtime + 源文件大小」，`flags=1` 时是「源文件内容的 SipHash-1-3」，后者用于 `PYTHONDONTWRITEBYTECODE` 之外的哈希校验场景（如 `py_compile.compile(..., invalidation_mode=PycInvalidationMode.CHECKED_HASH)`）。校验本身不影响反编译，但如果你要构造一个能让 CPython 接受的 pyc（补丁后回填），哈希模式必须按源文件算对，否则 `import` 时会被判为过期并重新编译（源码不存在则直接抛 `ImportError`）。

还有一类「伪 pyc」：文件头是 16 字节垃圾但后面是合法 marshal 数据，常见于从内存 dump 出来的 code object。判断方法是试 `marshal.loads(data[16:])`，能解就是头被改过；解不开再试 `data[12:]` 或 `data[0:]`。

### 2. marshal 与 code object

marshal 是 CPython 的私有序列化格式，类型用单字节 tag 表示：

| tag | 类型 | tag | 类型 |
| --- | --- | --- | --- |
| `N` | None | `s` | bytes（3.x 用 `s` 表示 bytes） |
| `T`/`F` | True/False | `u` | str |
| `i` | int32 | `t` | interned str |
| `I` | int64 | `(` | tuple |
| `l` | long（3.x 仍用于大整数） | `[` | list |
| `f`/`g` | float（文本/二进制） | `{` | dict |
| `c` | code object | `<`/`>` | set/frozenset |
| `r` | ref（引用已读对象） | `0x80` | FLAG_REF 位 |

`code` 对象（tag `c`）的字段顺序随版本变化，3.11 之后大致是：`argcount`、`posonlyargcount`、`kwonlyargcount`、`nlocals`、`stacksize`、`flags`、`code`（bytes）、`consts`、`names`、`localsplusnames`、`localspluskinds`、`filename`、`name`、`qualname`、`firstlineno`、`linetable`、`exceptiontable`。**字段顺序不能凭记忆写**，正确做法是用 `xdis` 的 `load_module` 或 `marshal.loads` 交给对应版本解释器解析。

`co_code` 是原始字节码，`co_consts` 是常量元组（嵌套 code object 也在这里），`co_names` 是全局名，`co_varnames` 是局部名。CTF 里最常看的是 `co_consts`：flag 分段、异或密钥、比较数组都在这里，用 `dis` 或直接 `types.CodeType` 递归打印即可。

嵌套函数与 lambda 会以 code object 形式出现在 `co_consts` 里，反编译时若外层函数只有 `MAKE_FUNCTION` + 调用，真正逻辑在内层 code 中，要递归展开。

字段顺序的坑值得单独强调：3.9 的 code object 还带 `co_lnotab`（行号表），3.10 改成 `co_linetable`，3.11 又拆出 `co_exceptiontable` 并把局部变量与 cell 变量合并成 `localsplus`（`co_varnames` 变成了对 `localsplus` 的切片视图）。这意味着「按固定偏移读 `co_consts`」的脚本在跨版本时必然错位，正确姿势是让目标版本解释器自己解析：`marshal.loads` 之后再访问属性。手头没有对应解释器时，用 `xdis` 的 `load_module`——它带各版本的解析器，能返回带版本标签的 code 对象，至少可以 `dis` 出指令流。

### 3. dis 与 co_code 手工分析

`dis` 是最可靠的工具，因为它随解释器版本走、不会像第三方反编译器那样错位：

```python
import dis, marshal, importlib.util

with open("chall.pyc", "rb") as f:
    f.read(16)                      # 跳过 pyc 头
    code = marshal.load(f)

dis.dis(code)
for c in code.co_consts:            # 递归打印嵌套 code
    if hasattr(c, "co_code"):
        dis.dis(c)
```

关键观察点：

- **跳转目标**：`dis` 输出里带 `>>` 的行是跳转目标，`POP_JUMP_IF_FALSE`/`POP_JUMP_FORWARD_IF_FALSE` 的目标偏移就是条件分支的落点。
- **`EXTENDED_ARG`**：操作数超过 1 字节时，`EXTENDED_ARG` 先拼高位；手工算偏移时不能只看一条指令。
- **`LOAD_CONST` 的索引**：`co_consts[i]`，配合 `LOAD_FAST`/`STORE_FAST` 的 `co_varnames[i]` 能还原大部分赋值。
- **3.11+ 的 `CACHE` 条目**：adaptive 解释器把内联缓存放在指令之间，`dis` 默认显示为 `CACHE`；这些不是真实逻辑，算跳转偏移时要跳过（`dis` 的 `get_instructions` 已处理）。
- **3.12+ 的 `RETURN_CONST`、`LOAD_FAST_CHECK`**：语义与旧版对应，遇到不认识的操作码先查该版本的 `opcode.opmap`。

手工分析的价值在「工具反编译失败」时：pycdc 对 3.12+ 的新指令经常报错，但 `dis` 永远能给出正确的指令流；只要能读懂 `LOAD_CONST`/`BINARY_OP`/`CALL` 的组合，就能重建算法。

一个具体的读法示例：异或校验在 `dis` 输出里通常是 `LOAD_FAST`（循环变量）→ `BINARY_SUBSCR`（取字符）→ `LOAD_CONST`（密钥）→ `BINARY_OP`（`^`）→ `COMPARE_OP`（`==`）→ `POP_JUMP_IF_FALSE`。看到这串就能确定「逐字符异或后与常量比」，反推时只需在 `co_consts` 里找到比较用的常量串。若中间多一层 `CALL`（如 `ord`/`chr` 或自定义 `f`），说明每字符还过了一次函数，要递归看被调用函数——它通常就在 `co_consts` 的嵌套 code 里。

3.12 起常量折叠与 `RETURN_CONST` 改变了输出形态：简单返回常量不再走 `LOAD_CONST; RETURN_VALUE`，而是单条 `RETURN_CONST`，`dis` 里看不到参数名；此时看 `co_consts` 与 `RETURN_CONST` 的索引即可。3.11 的 `PUSH_NULL`/`PRECALL`/`CALL` 三段调用也别慌：`PUSH_NULL` 只是给调用约定补位，`PRECALL` 是栈调整，真正的目标在 `CALL` 的操作数里。

### 4. 反编译器的选择与失效边界

| 工具 | 支持版本 | 现状 |
| --- | --- | --- |
| uncompyle6 | ≤3.8 | 2023 后基本停更 |
| decompyle3 | 3.7–3.8 | 停更 |
| pycdc | 3.13 大部分 | 活跃，C++ 实现，命令行 |
| xdis | 跨版本 | 只做反汇编/加载，不做反编译 |
| pylingual | 3.9–3.12 | 2024 起活跃，Web/本地 |

选择顺序：先 `pycdc`（对 3.11+ 支持最好），失败再 `uncompyle6`/`decompyle3`（3.8 以下），仍失败就 `dis` 手工。不要在同一份 pyc 上反复试多个工具：不同工具对 `EXTENDED_ARG` 与异常表的处理不同，输出不一致时以 `dis` 为准。

反编译失败的典型原因：① magic 版本不匹配（工具按错误 opcode 表解）；② `co_code` 被截断/替换（pyarmor）；③ 3.12+ 新增指令未实现；④ 代码对象被 `marshal` 嵌套多层，工具只解外层。

判断「反编译结果可不可信」有个便宜办法：把反编译出的源码用**同版本**解释器 `compile()` 一遍，比较新旧 code object 的 `co_code`。逐字节相同说明反编译忠实；不同则说明在某个分支丢了语义（常见于 `try/finally`、`with`、海象运算符）。这个自检不需要运行程序，纯静态，且能直接指出差异位置（`dis` 两边的偏移对照）。

另一种兜底是「只恢复常量与调用图，不恢复源码」：对 CTF 来说，flag 往往由「常量数组 + 简单运算」构成，拿到 `co_consts` 与每个函数的 `co_names` 就够写逆运算，不必追求可读的 Python。很多题甚至不需要完整源码，只需要知道 `check()` 里调了哪几个函数、每个函数用了哪个常量。

工具选型还有一个现实约束：pycdc 是 C++ 单文件，跨平台编译容易；pylingual 依赖较重的 Python 环境（含模型/规则集），离线环境可能装不上。比赛现场优先保证「有能跑的工具」，把 `dis` 当最后防线。

### 5. PyInstaller 与 PYZ 解包

PyInstaller 把 Python 运行时、依赖和脚本打包进一个 exe，结构是「bootloader + 归档（CArchive）」，归档里包含 `PYZ-00.pyz`（依赖的字节码 zip）与入口脚本：

| 步骤 | 命令 | 产出 |
| --- | --- | --- |
| 解包 | `python pyinstxtractor.py chall.exe` | `chall.exe_extracted/` |
| 看归档 | `python -m PyInstaller.utils.cliutils.archive_viewer -l chall.exe` | 文件名列表 |
| 解 PYZ | `unzip PYZ-00.pyz -d pyz/` 或用 `pyi-archive_viewer` | 各模块 `.pyc` |
| 修头 | 给提取出的脚本补 16 字节头 | 可被 `dis` 加载 |

提取出的入口脚本（通常是无扩展名文件，如 `chall` 或 `main`）缺少 pyc 头，需要按目标 Python 版本补 `magic + b"\0"*12`（3.7+ 的 16 字节）。PyInstaller 6.x 的归档格式与 5.x 不同（`pyi-archive_viewer` 仍可读），老版 `pyinstxtractor` 对 6.x 可能报 `Unsupported pyinstaller version`，换 `pyinstxtractor-ng`。

PYZ 里的模块名是 `module.name`，用 `unzip` 解出的 `.pyc` 头是完整的（PYZ 存的是 marshal 后的 code，不带 pyc 头；`pyi-archive_viewer` 提取时会补）。对手写脚本来说，`PYZ-00.pyz` 本质是一个 zip，成员是 `marshal.dumps(code)`，按模块名遍历、`marshal.loads` 后 `dis` 即可，不需要还原 pyc 头。

`--onefile` 的 exe 运行时会把归档解压到 `%TEMP%\_MEIxxxxxx`（Linux 是 `/tmp/_MEIxxxxxx`），`_MEIPASS` 指向该目录。这给了一条比静态解包更省事的路线：运行程序、在它退出前把 `_MEI` 目录整个拷走，里面是完整的 Python 依赖与 `.pyc`。若程序启动即退出，用 `PYINSTALLER_STRICT_UNPACK_MODE=1` 之类环境变量无效（该变量只影响安全校验），更可靠的是在 `_MEI` 目录上挂 `inotifywait` 或写一个循环 `cp -r`。

PyInstaller 6 把 CArchive 的 `pkg` 目录结构也改了：`base_library.zip` 从归档里拆出来作为独立成员，`PYZ-00.pyz` 名字不变。`pyi-archive_viewer` 的 `-l` 只列名字，`-x` 才是提取；提取出的成员若是 `pyc` 会带完整头，若是 `pyz` 则是 zip。静态分析时先 `-l` 看有没有 `pyimod` 系列（说明是 6.x），再决定用哪个解包脚本。

### 6. Nuitka 与 py2exe 的 C 特征

**Nuitka** 把 Python 编译成 C 再编译成 native，产物里没有 pyc：

- `strings` 有 `Nuitka`、`__compiled__`、`nuitka` 版本串。
- 运行时 `module.__compiled__` 是 `dict`，含 `containing_dir`、`main` 等键，可用 `python -c "import m; print(m.__compiled__)"`。
- 函数名被 mangle 成 `module_name.func_name` 形式，IDA 里能看到 `PyObject *impl_...`。
- 常量字符串仍在 `.rodata`，`strings` 能捞到 flag 片段；整数常量在指令立即数里。

**py2exe** 是「exe + library.zip + pythonXX.dll」，逻辑在 `library.zip` 里的 `.pyc`，按第 1、2 节处理；与 PyInstaller 的区别是它不打包解释器到单文件，`library.zip` 直接可解。

**Cython** 产物是 `.so`/`.pyd`，符号里有 `__pyx_` 前缀，`strings` 有 `.pyx` 文件名；反编译不可行，只能按 native 逆向读常量与分支。

Nuitka 的函数命名有规律可循：模块级函数编译成 `module_name$$$function__<n>_<name>`，类方法带 `module_name$$$class__<n>_<Class>_<m>` 前缀（`<n>` 是源码中的序号）。IDA 里按这个模式搜能快速定位主体，但 Release 优化（`--lto`、`-O2`）会把小函数内联，符号消失后只能从字符串交叉引用反推。

Nuitka 的常量布局也值得说清楚：字符串常量进 `.rodata` 并以 `PyUnicode` 对象形式在启动时构造，所以 `strings` 能看到明文；整数常量通常内联在指令里，`objdump -d` 能看到 `cmp` 的立即数；列表/字典常量在 `module_consts` 初始化函数里逐项构造，`mov` 的立即数就是元素。题目若把 flag 拆成多个整数常量，按初始化函数的 `mov` 序列还原比重读源码还快。

py2exe 与 PyInstaller 的一个差异是 `library.zip` 的目录结构直接是包路径（`module.pyc`），不需要 PYZ 那层；但它用 `pythonXX.dll` 作为解释器，若目标机器没有同版本 DLL 就跑不起来——反过来说，看到 `python311.dll` 就能确定版本，比从 magic 猜更准。

### 7. pyarmor 8 的 RFT 模式

pyarmor 8 默认「RFT/BCC」模式：`.pyc` 的字节码在磁盘上被替换成占位指令，运行时由 `pyarmor_runtime` 扩展在内存里还原。静态提取的 `co_code` 是不可执行的垃圾，直接 `dis` 会看到大量无效操作码。三条恢复路线：

1. **运行时 dump**：在 `pyarmor_runtime` 的还原函数（导出名随版本变，`pyarmor_runtime.pyd` 的 `PyInit_pyarmor_runtime` 附近）下断，dump 还原后的 code object；或用 `sys.settrace` 在目标函数首次执行时读 `frame.f_code`。
2. **hook `marshal.loads`**：pyarmor 在导入期会调用 `marshal.loads` 加载真实的 code，hook 它把入参落盘。
3. **找还原表**：RFT 模式的还原逻辑是「按索引取真实指令 + 修正操作数」，逆向 `pyarmor_runtime` 的 native 函数能拿到映射表，但工作量远大于前两条。

老版 pyarmor（7.x）是「字节码 XOR + 头部 `PYARMOR` 标记」，key 在运行时解密；这种可以直接搜 `PYARMOR` 字符串定位，或 hook `exec`。

运行时 dump 的具体落点：pyarmor 8 在导入被保护模块时，`pyarmor_runtime` 会注册一个 `import` 钩子（`sys.meta_path` 里的 loader），加载完成后 `module.__dict__` 里的函数已是真实 code。最稳的时机是「第一次调用目标函数」——用 `sys.settrace` 的 `call` 事件拿 `frame.f_code`，此时 `co_code` 已被还原，`dis` 直接可读。若目标只跑一次且没有输入通道，改用 `sys.monitoring`（3.12+）的 `PY_START` 事件，或 patchelf 掉授权校验后反复运行。

注意 pyarmor 8 会对 `co_consts` 里的字符串做二次处理：即便 dump 出 code object，`co_consts` 中的字符串仍可能是密文，需要调用它自己的 `__pyarmor__` 解密函数（在 `pyarmor_runtime` 里，符号带 `pyarmor`）或在运行时从 `frame.f_locals`/栈上读明文。这也是为什么「dump 出的 pyc 反编译后字符串全是乱码」——字节码对了，常量还没解。

### 8. 时效性：当前版本窗口与失效分层

- **3.11 的 adaptive 指令（2022-10）**：`co_code` 之外多了 `_co_code_adaptive`，`dis` 默认展示「未特化」形式，内联缓存以 `CACHE` 出现；按旧版偏移算跳转的脚本会全部错位。3.11 还引入 `co_exceptiontable`（零成本异常），异常块不再内联在字节码里。
- **3.12 的 comprehension inlining（2023-10）**：列表推导不再生成独立 code object，`co_consts` 里少一层嵌套，反编译器若假设「推导式是嵌套函数」会读错。
- **3.13 的 magic 3571（2024-10）**：`dis` 输出格式变化（列宽、`CACHE` 显示），pycdc 需 2024 年后的版本；3.13 还实验性引入 JIT（`--enable-experimental-jit`），默认关闭，CTF 里极少见。
- **pycdc 的版本依赖**：2023 年前的 pycdc 对 3.11+ 的 `RETURN_GENERATOR`/`RESUME` 支持不全，遇到 `Unsupported opcode` 就是版本落后；优先用仓库最新构建。
- **uncompyle6/decompyle3 停更**：两者最后更新在 2022–2023，对 3.9+ 的错误率快速上升，只在 3.8 以下可靠。
- **PyInstaller 6.x（2023-09 起）**：归档头与 5.x 不同，`pyinstxtractor` 需 ng 分支；6.x 默认用 `--onefile` 时仍把 PYZ 放在 CArchive 里。
- **pyarmor 8 的 RFT（2022 起）**：静态字节码不可直接执行，从 8.x 开始成为默认；pyarmor 9（2025）保持 RFT 并加了更多 native 校验。
- **已失效的旧结论**：①「uncompyle6 通杀 3.9+」——不支持；②「pyc 头是 12 字节」——3.7+ 是 16 字节；③「PyInstaller 解包后直接能反编译」——入口脚本缺头，要补；④「pyarmor 是简单 XOR」——8.x 起是运行时还原。
- **当前 CTF 主流**：3.8–3.10 的 pyc（工具链成熟）、PyInstaller 6 单文件（考解包）、pyarmor 8（考运行时 dump）、Nuitka（考 native 读常量）。

## 攻击链与解题流程

### Step 1：判定附件形态与 Python 版本

**前置条件**：拿到附件，能运行 `file`/`strings`/`xxd`。

**命令**：

```bash
file chall chall.pyc
xxd -l 16 chall.pyc 2>/dev/null
strings -a chall | grep -E "PyInstaller|PYZ-00|_MEIPASS|Nuitka|pyarmor|python3[0-9]" | head
```

**预期输出**：`.pyc` 头 4 字节是 magic、后接 4 字节 flags；exe 里出现 `PyInstaller`/`PYZ-00.pyz` 或 `Nuitka`；pyarmor 产物出现 `pyarmor_runtime`。

**失败分支**：① `xxd` 显示 magic 不在已知表 → 魔改解释器，记录 magic 并找对应 opcode 表；② `strings` 无打包特征但 exe 很大 → 可能 Cython/Nuitka，转 native；③ 附件是 `.py` 但内容被 `exec(base64...)` 包裹 → 先静态解一层，再按 pyc 处理。

### Step 2：解包/提取出 code object

**前置条件**：确定是 PyInstaller 或裸 pyc。

**命令**：

```bash
python pyinstxtractor.py chall.exe
ls chall.exe_extracted | head
python - <<'PY'
import marshal, pathlib
p = pathlib.Path("chall.exe_extracted/chall")
data = p.read_bytes()
code = marshal.loads(data[16:])   # 若有 16 字节头
print(code.co_names[:20], len(code.co_consts))
PY
```

**预期输出**：`chall.exe_extracted/` 里有入口脚本与 `PYZ-00.pyz`；`marshal.loads` 得到 code object，`co_names` 里能看到函数名。

**失败分支**：① 报 `bad marshal data` → 头长度不对，试 12/16 字节或先 `xxd` 看 magic；② `pyinstxtractor` 报版本不支持 → 换 ng 分支或 `pyi-archive_viewer`；③ 入口是 pyarmor 壳 → 转 Step 5 的运行时路线。

### Step 3：反编译或反汇编

**前置条件**：拿到可解析的 code object 或 pyc。

**命令**：

```bash
pycdc chall.pyc > chall.py 2> chall.err || true
python -c "import dis,marshal;dis.dis(marshal.load(open('chall.pyc','rb').read()[16:]))" | head -60
```

**预期输出**：`chall.py` 有可读源码；或 `dis` 输出指令流，能看到 `LOAD_CONST`、`BINARY_OP`、`COMPARE_OP`。

**失败分支**：① `pycdc` 输出空/报 `Unsupported` → 用 `dis` 手工；② 反编译出的代码语义明显不对 → magic 版本不匹配，换对应 Python 的 `dis`；③ 只有 `CACHE` 与乱码 → 3.11+ adaptive 或 pyarmor，按第 3/7 节处理。

### Step 4：还原算法并求 flag

**前置条件**：定位到校验函数（`co_names` 里有 `check`/`verify`，或 `dis` 里有比较常量）。

**命令**：

```python
import dis, marshal

code = marshal.load(open("chall.pyc", "rb").read()[16:])
for c in code.co_consts:
    if hasattr(c, "co_code"):
        print("===", c.co_name)
        dis.dis(c)
```

**预期输出**：看到 `LOAD_CONST` 的常量数组与异或/加法指令，能写出逆运算。

**失败分支**：① 常量在运行时才生成 → 断在 `COMPARE_OP` 前读栈；② 校验用 `hashlib` → 找被 hash 的原值无意义，改为 hook `hashlib.md5` 的入参；③ 逻辑在 C 扩展里 → 转 native。

### Step 5：验证与提交

**前置条件**：写出还原脚本；有输入通道。

**命令**：

```bash
python solve.py | tee out.txt
./chall "$(cat out.txt)"
```

**预期输出**：程序输出 `Correct`/flag；或本地脚本算出的字符串与程序校验一致。

**失败分支**：① 程序接受输入但无输出 → 校验可能在子进程/网络，检查 `subprocess`/`socket`；② 本地算对但远端不对 → 编码/换行差异（`\r\n`、末尾空格）；③ 输出长度不符 → flag 分段拼接顺序错，回到 `co_consts` 核对。

## 常见变体与绕过

- **magic 被改**：头 4 字节换成未知值，按 `co_code` 尝试多版本 `dis`。
- **pyc 头被删**：补 16 字节头（`magic + b"\0"*12`），或直接 `marshal.loads(data)`。
- **`marshal` 嵌套多层**：递归 `co_consts`，对每个 code 对象再 `dis`。
- **字符串运行时拼接**：`''.join`/`chr` 组合，断在拼接后读结果。
- **字符串加密**：`base64`+`xor`，找解密函数调用点。
- **PyInstaller 6.x**：用 `pyinstxtractor-ng`，或 `pyi-archive_viewer` 手工提。
- **Nuitka**：读 `.rodata` 常量与 `__compiled__`，按 native 逆向。
- **py2exe**：解 `library.zip`，按普通 pyc 处理。
- **pyarmor RFT**：运行时 dump `frame.f_code` 或 hook `marshal.loads`。
- **Cython**：`__pyx_` 符号 + `.pyx` 字符串，只能 native。
- **自定义 opcode 表**：解释器被改，按 `opcode.opmap` 重建映射。
- **多文件拆分**：PYZ 里逐个模块看，逻辑可能在 `utils`/`check` 模块。

## 工具与脚本模板

- **pycdc**：C++ 反编译器，支持 3.13 大部分指令。
- **xdis**：跨版本反汇编与加载库，写脚本时比手写 marshal 稳。
- **dis**：标准库反汇编，随版本正确。
- **uncompyle6/decompyle3**：3.8 以下的经典反编译器。
- **pylingual**：3.9–3.12 的新一代反编译器。
- **pyinstxtractor / pyinstxtractor-ng**：PyInstaller 解包。
- **pyi-archive_viewer**：PyInstaller 官方归档查看器。
- **Nuitka**：也可用来生成测试样本，观察产物特征。
- **pyarmor**：生成加密样本，理解 RFT 行为。
- **uncompyle6 的 `-o`**：批量反编译目录。
- **objdump/strings**：Nuitka/Cython 的 native 分析。
- **Python `marshal`/`types`**：手写解析脚本的基础。

```python
#!/usr/bin/env python3
"""只读递归打印 pyc 内所有 code object 的常量，便于定位 flag 分段。
用法: python dump_pyc.py chall.pyc
"""
import dis
import marshal
import sys
import types


def walk(code, depth=0):
    pad = "  " * depth
    print(f"{pad}{code.co_name}: consts={len(code.co_consts)} names={code.co_names[:6]}")
    for c in code.co_consts:
        if isinstance(c, str) and c:
            print(f"{pad}  str: {c!r}")
        elif isinstance(c, bytes):
            print(f"{pad}  bytes: {c!r}")
        elif isinstance(c, types.CodeType):
            walk(c, depth + 1)


def main(path):
    raw = open(path, "rb").read()
    for off in (16, 12, 0):
        try:
            code = marshal.loads(raw[off:])
            break
        except Exception:
            code = None
    if code is None:
        raise SystemExit("cannot unmarshal, check pyc header")
    walk(code)


if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 不检查 magic | 反编译结果语义错但无报错 | 先 `xxd` 对比 `MAGIC_NUMBER` |
| 用错版本的 dis | `Unsupported opcode` | 装对应 Python 版本 |
| 忘了 16 字节头 | `bad marshal data` | 3.7+ 是 16 字节 |
| PyInstaller 入口缺头 | 无法 `dis` | 补 `magic+12 字节` |
| 把 `CACHE` 当逻辑 | 跳转偏移全错 | 用 `dis.get_instructions` |
| 忽略嵌套 code | 只看到壳函数 | 递归 `co_consts` |
| pyarmor 静态读字节码 | 全是无效指令 | 运行时 dump |
| 对 `hashlib` 求逆 | 不可能 | hook 入参 |
| 忽略 `\r\n` | 本地对远端错 | 原样发送 |

## 进阶方向

- 3.13 JIT 与 adaptive 解释器的反汇编差异。
- pyarmor 9 的 native 校验与还原表逆向。
- 自写 opcode 表的解释器还原。
- Nuitka 产物的 `PyObject` 结构与常量恢复。
- Cython `.so` 的 `__pyx_` 符号分析。
- 通过 `sys.settrace`/`sys.monitoring`（3.12+）做无侵入 dump。

## 参考来源

- [Python `dis` 模块文档](https://docs.python.org/3/library/dis.html) — 访问于 2026-12-14
- [Python `marshal` 模块文档](https://docs.python.org/3/library/marshal.html) — 访问于 2026-12-14
- [pycdc（Decompyle++）](https://github.com/zrax/pycdc) — 访问于 2026-12-14
- [xdis](https://github.com/rocky/python-xdis) — 访问于 2026-12-14
- [PyInstaller](https://pyinstaller.org/) — 访问于 2026-12-14
- [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor) — 访问于 2026-12-14
- [Nuitka](https://nuitka.net/) — 访问于 2026-12-14
- [pyarmor 文档](https://pyarmor.readthedocs.io/) — 访问于 2026-12-14
- [pylingual](https://github.com/syssec-utd/pylingual) — 访问于 2026-12-14
