---
title: "CTF Reverse - Nuitka/Cython 编译产物还原"
categories: ["reverse"]
topics:
  - "Nuitka 生成的 C 结构与常量表"
  - "二进制中 PyObject 字符串常量的抠取"
  - "Cython 生成的 C/符号指纹与类型残留"
  - "onefile 自解包与字符串混淆"
  - "Ghidra 结构体恢复与反编译路径"
  - "与 PyInstaller/PyOxidizer 的产物区分"
signals:
  - "strings 命中 __pyx_k_ / __pyx_n_s_ / __Pyx_RefNannySetupContext，属 Cython 产物"
  - "nm -a 出现 __pyx_pf_ 前缀的本地符号，且未 strip 时能读出模块名与函数序数"
  - "导入表/动态符号含 PyUnicode_FromString、PyObject_Call、_PyObject_GetAttrId 等 CPython C-API"
  - "readelf -d 的 NEEDED 含 libpython3.x.so.1.0，或 dist 目录里平铺 libpython3.x.so"
  - "字符串出现 Nuitka / onefile_ / __compiled__ 或临时目录名 _MEI 之外的自解包路径"
  - "存在 __constants.bin、__helpers、__loader 一类文件名，属 Nuitka --standalone 目录"
  - "PE 导入表同时含 python3.dll 与 vcruntime140.dll，且无 .pyc/PYZ 归档"
load_when: "拿到一个体积数十 MB、导入 CPython C-API、却找不到 pyc 归档的原生二进制，需要判断是 Nuitka 还是 Cython 并定位校验逻辑时加载本文"
---

# CTF Reverse - Nuitka/Cython 编译产物还原

> **适用版本**：Nuitka 2.x（2.0–2.7）与 Cython 3.0.x/3.1.x；Nuitka 1.x 的 `impl_` 函数签名与 Cython 0.29 的 `__pyx_k_` 命名略有差异
> **最后更新**：2026-12-13
> **覆盖**：Nuitka C 代码与常量表、PyObject 常量抠取、Cython 符号指纹、onefile 解包、Ghidra 恢复路径、与 PyInstaller 的判据
> **参考**：Nuitka 官方手册与仓库、Cython 文档与仓库、CPython C-API 与 Unicode 对象文档、Ghidra、LIEF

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

**判据（看到 X 说明 Y）**

- 看到 `__pyx_pf_`、`__pyx_f_`、`__Pyx_RefNannySetupContext`，说明是 Cython 产物：每个 Python 函数对应一个 `__pyx_pf_<模块>_<序数>_<函数名>` 的 C 函数。
- 看到 `__pyx_k_`/`__pyx_kp_s_`/`__pyx_n_s_` 这类字符串，说明 Cython 把模块内所有字符串常量集中进了一个静态表，是全量字符串的入口。
- 看到 `nm -a` 能列出 `impl_`、`modulecode_` 前缀的函数，说明是 Nuitka：它把每个 Python 函数编译成接受 `PyThreadState*` 和 `PyObject**` 的 C 函数。
- 看到 `.so` 里同时有 `PyInit_<mod>` 与大量 `__pyx_*` 静态符号，说明是 Cython 编译的扩展模块，不是普通 C 扩展。
- 看到 `libpython3.x.so.1.0` 出现在 `NEEDED`，说明产物在运行时链接系统 libpython，源程序仍是“解释器 + 被编译的模块”结构。
- 看到 `__constants.bin` 或发行目录里平铺 `libpython`、`.so` 依赖，说明是 Nuitka `--standalone` 的 onedir 形态，常量可能被外置成独立 blob。
- 看到有 `.pyc`/`PYZ-00.pyz`/`MEI` cookie，说明是 PyInstaller 而不是本主题，转 `reverse-pyinstaller` 的归档解析路径。
- 看到 `.note.go.buildid` 或 `rust_eh_personality`，说明是 Go/Rust 产物，与本主题无关，先做符号恢复。

**决策（看到 X → 下一步）**

- 二进制里没有 pyc、但有 CPython C-API 导入 → 先跑 `strings`/`nm`，用 `__pyx_` 与 `impl_` 二选一定型。
- 定型为 Cython 且未 strip → 直接 `nm -a` 拿全部 `__pyx_pf_*`，按函数名把校验逻辑缩到 1–2 个函数。
- 定型为 Nuitka → 先在 `.data.rel.ro` 里找连续 `PyObject*` 数组（常量表），再按字符串内容反查 xref。
- 字符串全是明文 → 直接 `strings` 找 `flag`/`Correct`，本主题的难点只在“字符串与校验函数的对应关系”。
- 字符串不可读但程序运行时输出正常 → 必是运行时解密（base64/XOR），下断 `PyUnicode_FromStringAndSize` 抓明文。
- 出现 onefile 自解包 → `strace -f -e trace=openat` 抓临时目录，或把 `TMPDIR` 指到受控目录后 `inotifywait`。
- 校验函数里有 `PyObject_RichCompareBool` 且参数是常量 → 直接读常量，反解比较条件，不必符号执行。

**补测清单（按序执行，命中即止）**

1. `file ./chall; ldd ./chall` —— 确认是 ELF 还是 PE、是否链接 libpython。
2. `nm -a ./chall 2>/dev/null | grep -cE '__pyx_|impl_'` —— 有输出即命中本主题。
3. `strings -a -n 5 ./chall | grep -iE 'flag|correct|wrong|\.pyx|\.py'` —— 找字符串与源文件名残留。
4. `readelf -S ./chall | grep -E '\.rodata|\.data\.rel\.ro|\.symtab'` —— 确认符号表是否保留。
5. `python3 -c "import lief; b=lief.parse('./chall'); print(b.imported_functions[:20])"` —— 看导入了哪些 CPython API。
6. `strace -f -e trace=openat ./chall 2>&1 | grep -E 'tmp|_MEI|onefile'` —— onefile 产物会暴露解包目录。

## 核心知识点

### Nuitka 的编译模型与 C 代码结构

- Nuitka 把 Python 源码翻译成 C，再交给 gcc/clang/MSVC 编译：`python -m nuitka --standalone chall.py`，产物是 `chall.dist/` 目录。
- 每个模块生成 `<包名>.<模块名>.c`，另有 `__helpers.c`、`__loader.c`、`__constants.c`、`meta_path.c` 等支撑文件（文件名随版本略有增删）。
- 每个 Python 函数生成一个 `impl_<函数名>` 函数，签名形如 `static PyObject *impl_check(PyThreadState *tstate, PyObject **python_pars)`，参数在 `python_pars[0..]`。
- 模块级常量被提升为静态全局：`static PyObject *const_str_plain_flag;`，初始化集中在模块 init 里调用 `PyUnicode_FromStringAndSize`。
- 常量还有“聚合表”形态：`modconsts_*` 数组把大量常量按索引组织，索引直接内联在生成代码里，逆推时要靠 `mov` 的立即数下标回查。
- 生成代码严重依赖 `PyObject_*` 系列调用，因此反编译后的可读性取决于你能否把 `PyObject*` 全部标成同一类型。
- `--module` 产出 `.so`/`.pyd`（扩展模块），`--standalone` 产出带 libpython 的目录，`--onefile` 再把目录压成单文件并自解包。
- `--lto=yes` 会内联掉部分 `impl_` 边界，符号表里可能只剩少数函数，恢复难度上升一档。
- `--report=report.xml` 会在构建目录写一份 XML，列出模块、插件、依赖，是作者侧最全的“结构说明书”。
- `--noinclude-*` 会裁剪标准库模块，导致运行时 `ImportError`，也是判断“是否被裁剪过”的线索。
- strip 之后 `impl_` 名字全丢，但字符串常量仍在（Nuitka 不做字符串加密），此时只能按字符串 xref 定位。
- Nuitka 没有内置字符串加密：`--onefile` 只做打包，不解密；看到“字符串不可读”基本是作者自己加的运行时解密。

### 从二进制里抠 PyObject 字符串常量

- CPython 3.12 的字符串对象是 `PyASCIIObject`：`ob_refcnt`(8) + `ob_type`(8) + `length`(8) + `hash`(8) + `state`(4)，随后紧跟内联数据。
- 64 位下内联数据大致从对象起始 +40 开始，`length` 在 +16；小版本/平台对齐可能有 4 字节漂移，必须用本地解释器校准。
- 校准方法：在本地 Python 里对一个已知字符串取 `id()`，用 `ctypes.string_at(id(s)-64, 128)` 打出头部，就能确认本机布局的 `length` 与数据偏移。
- 非 ASCII 字符按 kind 存成 UCS2/UCS4，所以中文常量在 `strings -el`（UTF-16LE）下才可见，`strings` 默认会漏。
- 生成 C 里原始 UTF-8 字面量仍在 `.rodata`（作为 `PyUnicode_FromStringAndSize` 的入参），因此 `strings -a` 往往比抠 PyObject 更快。
- 常量表定位技巧：在 `.data.rel.ro` 里找“连续 8 字节指针，且每个指针都指向可读段”，再对每个指针读 +16 处的 `length`，长度合理的即字符串对象。
- 交叉验证：`length` 字段必须等于该指针到下一个 NUL 的字节数（ASCII kind）或 2 倍字符数（UCS2 kind）。
- 反查引用：在 Ghidra 里对候选字符串做 xref，落在 `impl_*` 内的引用就是“哪个函数用了这个常量”。
- 比较型校验的常量一定以 `const_str_plain_*` 形式出现（Nuitka）或 `__pyx_kp_s_*`（Cython），两类前缀可以直接 grep 符号表。
- 若符号被 strip，`PyUnicode_FromStringAndSize` 的调用点仍可通过 PLT/GOT 定位，参数寄存器 `rsi` 就是常量地址。

```bash
# 三条命令摸清产物形态
file ./chall; ldd ./chall | head -5
nm -a ./chall 2>/dev/null | grep -E ' (__pyx_|impl_)' | head -20
strings -a -n 5 ./chall | grep -iE 'flag|correct|wrong|invalid' | sort -u | head -20
```

### Cython 生成 C 的指纹与源码行注释

- Cython 把 `.pyx` 编译成 `module.c`（动辄几万行），再编译成 `.so`；生成 C 里每个 Python 函数都有 `__pyx_pf_<模块长度><模块名>_<序数><函数名>` 形式的 C 函数。
- `cdef`/`cpdef` 函数另有 `__pyx_f_<模块>_<函数名>` 形态，返回 C 类型的函数不带 `PyObject*`，反编译时可读性更好。
- 字符串常量集中存放：`static const char __pyx_k_flag[] = "flag";`，配套 `__pyx_string_tab[]` 数组与 `__Pyx_CreateStringTabAndInitStrings()` 初始化函数。
- `__Pyx_StringTabEntry` 结构含 `p`（目标指针）、`s`（源字节）、`encoding`、`is_unicode`、`is_bytes`、`size` 六个字段，在 Ghidra 里按 6 字段建结构体即可批量导出。
- 源文件行号注释 `/* "app.pyx":42 */` 只存在于**生成 C**，不在 `.so` 里；只有构建目录、wheel 里的 `.c` 或 sdist 保留时才可用。
- 因此“从 .so 反推 .pyx”靠的是符号名 + 字符串表 + 调用图，而不是行号：`__pyx_pf_3app_2check` 已告诉你模块名 `app`、第 2 个函数 `check`。
- 类型注解在 Cython 3 中可选择性保留到 `__annotations__`，但编译后的机器码里通常只剩参数个数与调用约定，注解本身不可见。
- 生成代码的固定样板（`__Pyx_RefNannySetupContext`、`__Pyx_XDECREF`、`__Pyx_PyObject_Call`）给出极强的函数边界特征，可用来在 stripped 二进制里切分函数。
- `__pyx_moduledef` 是 `PyModuleDef` 实例，`m_name`/`m_methods` 指向方法表，方法表里每项 `{name, func, flags, doc}` 直接给出“函数名 → 地址”映射。
- 类方法同理：`__pyx_ptype_*` 类型对象的 `tp_methods`/`tp_getset` 指向方法表，可按名字还原整个类的接口。
- Cython 3 引入模块状态结构（`__pyx_mstate_global`）后，字符串表与全局变量收拢到同一块内存，定位一次即可批量读取。
- `cython -a` 生成的 HTML 注解是作者侧工具；做题侧没有意义，别在二进制里找它。

### 反编译路径：Ghidra 结构体与调用点

- 先在 Ghidra 里 `File → Import` 载入 ELF/PE，自动分析完成后打开 `Symbol Tree`，检索 `__pyx_` 或 `impl_`。
- 手工建类型：`PyObject`（`ob_refcnt`/`ob_type`）、`PyASCIIObject`（再加 `length`/`hash`/`state`），把常量表指针数组标成 `PyObject*[]`。
- 对 `PyUnicode_FromStringAndSize(const char*, Py_ssize_t)` 建函数签名并 Apply，参数会立刻变成可读字符串，比逐字节看 hex 快 10 倍。
- 对 `PyObject_RichCompareBool(a, b, op)` 建签名后，`op == 2`（`Py_EQ`）的比较点就是校验点，两侧操作数一个是输入、一个是常量。
- Nuitka 的 `impl_*` 全是 `(PyThreadState*, PyObject**)`，把这两个参数类型设好后，`python_pars[0]` 的偏移自动解析。
- Cython 的 `__pyx_pf_*` 第一个参数是 `__pyx_obj_*`（self，可能是 NULL），后续才是 Python 参数，注意加偏移。
- 用 `References → Show References to` 反查常量，命中点即“该字符串被哪个 `impl_`/`__pyx_pf_` 使用”。
- 反编译结果只是“C 风格的 Python 语义”，最终要人工改写成 Python 伪代码；遇到 `PyObject_GetAttr` 就查字符串表确认属性名。
- `PyImport_ImportModule` 的参数给出被导入模块名，是判断“校验是否委托给 hashlib/zlib”的关键。
- 二进制入口：动态链接版从 `_start → __libc_start_main → main`，`main` 里调 `Py_BytesMain`/`PyRun_*`；Nuitka 的 `main` 由 `__main__.c` 生成。

### --onefile 自解包与字符串混淆

- `--onefile` 产物是“引导程序 + 压缩载荷”，运行时把载荷释放到临时目录（Windows 为 `%TEMP%`，Linux 为 `/tmp`）再 `exec` 自己。
- 抓解包目录：`strace -f -e trace=openat,execve ./chall 2>&1 | grep -E 'tmp|\\.[a-z0-9]{8}'`，或先把 `TMPDIR` 指到空目录再 `ls -R`。
- 目录里能看到 `.so`、`libpython3.x.so`、`__constants.bin` 等真实文件，等于直接拿到 onedir 形态。
- 作者侧可用 `--onefile-tempdir-spec={CACHE_DIR}/app/{VERSION}` 固定解包路径，看到路径里有公司名/版本号说明用了该选项。
- 自解包程序会设环境变量标记父子关系（形如 `*_ONEFILE_*`），`getenv` 交叉引用可定位引导逻辑。
- 生成后的二进制里原始字符串依然是明文，除非作者在模块顶层用 `base64`/XOR 解码后再使用。
- 识别运行时解密：`strings` 里出现长 base64 串或密文十六进制块，且初始化阶段有循环 `xor`；下断 `PyUnicode_FromStringAndSize` 抓返回前的明文。
- 另一条路是 patch：把解密函数末尾改为直接 `return` 已解密的 `PyObject*`，再用 gdb 打印。
- 混淆常见“假字符串”：把真 flag 拆成多段常量在运行时 `join`/`''.join`，此时 `strings` 看到的是碎片，需按 xref 找拼接点。
- `--onefile` 不影响反编译难度，只影响“文件在哪”；不要把时间浪费在脱壳上。

### 与 PyInstaller/PyOxidizer 的产物区分

| 场景 | 判据 | 动作 |
|---|---|---|
| PyInstaller | 文件尾有 `MEI\x0c\x0b\x0a\x0b\x0e` cookie，内含 `PYZ-00.pyz` | 走归档解包，拿到 pyc 再反编译 |
| Cython | 符号含 `__pyx_*`，有 `PyInit_<mod>` | 按 `__pyx_pf_*` 缩范围，直接逆 C |
| Nuitka standalone | 目录含 `libpython3.x.so`、`__constants.bin` | 逆 `impl_*`，从常量表读字符串 |
| Nuitka onefile | 单文件 + 运行时解包到临时目录 | strace 抓目录，转 standalone 处理 |
| PyOxidizer | Rust 主程序 + 内嵌资源，符号含 `pyembed` 相关 | 先恢复 Rust 符号，再找内嵌 Python 资源 |
| 普通 CPython exe | 有 `python3x.dll` 与 `__main__.pyc` | 直接提取 pyc，与本主题无关 |

- PyInstaller 保留字节码，反编译后接近源码；Nuitka/Cython 是机器码，反编译只能得到伪 Python。
- 判断顺序建议固定为：`strings | grep MEI` → `nm | grep __pyx_` → `nm | grep impl_` → 都没有再考虑 PyOxidizer/Go/Rust。
- 混淆作者常把三者混用（Nuitka 打包 + Cython 扩展），此时以“校验逻辑所在的那一层”为准，不必全解。
- py2exe 产物是 `exe + library.zip`，脚本以 `PYTHONSCRIPT` 资源形式存放，判据是 `.rsrc` 里能搜到该名字。
- cx_Freeze 产物是 `exe + lib/library.zip + python3x.dll`，依赖平铺在 `lib/`，与 PyInstaller 的 `_internal/` 布局不同。
- PyOxidizer 把全部资源编进 Rust 主程序，符号含 `pyembed`/`oxidized_importer`，且没有 libpython 动态依赖。
- Nuitka 的 `--onefile` 与 `--standalone` 只差“是否自解包”，判据是单文件与否、以及运行后有无 `onefile_*` 临时目录。
- PyInstaller 6.x 的 `_internal/` 是 onedir 标志，4.x/5.x 则把依赖平铺在 exe 同级，看到目录结构即可判版本。

### CTF 常见出题形态与还原目标

- 最常见：`chall.py` 里一个 `check(s)` 函数做常量比较，Nuitka 编译后这个函数就叫 `impl_check`，符号还在。
- 次常见：Cython 里 `cpdef check(s)`，对应 `__pyx_pf_5chall_2check`，字符串表里能直接读到期望的 flag 片段。
- 隐藏 flag：把 flag 拆成多段并用 `hashlib.md5` 校验，此时目标是“找常量 + 反推输入”，不是解哈希。
- 动态校验：用 `time.time()` 或 `os.urandom` 参与校验 → 符号执行会失效，必须读源码逻辑。
- 反调试：`sys.settrace`、`ctypes` 调 `ptrace`，在编译后仍是普通 C 调用，hook 即可。
- 出题人常用 `-O2` + strip，此时只能靠 `PyObject_*` 调用图与字符串 xref，工作量集中在“恢复函数边界”。
- 目标产物通常是“一段可打印 ASCII”，长度 20–64，先按长度筛常量表能省一半时间。
- 形态七：作者只做打包不改逻辑，此时按“提常量 → 反编译伪 Python → 读源码”走，别把时间花在分析引导器上。

## 攻击链与解题流程

### Step 1 产物定型

**目的**：确定是 Cython、Nuitka 还是 PyInstaller，避免用错工具链浪费一小时。
**命令**：`file ./chall; strings -a ./chall | grep -c MEI; nm -a ./chall 2>/dev/null | grep -cE '__pyx_|impl_'; ldd ./chall`
**失败分支**：若三者都没命中，改查 `readelf -d` 的 `NEEDED` 是否含 libpython；仍无线索则转 Go/Rust 符号恢复（`.note.go.buildid`/`rust_eh_personality`）。

### Step 2 抽取全部可见字符串

**目的**：拿到候选 flag 常量、报错文案、`.py`/`.pyx` 源文件名，建立“字符串 → 函数”的索引。
**命令**：`strings -a -n 5 ./chall | sort -u > s.txt; strings -el -n 4 ./chall >> s.txt; grep -nE 'flag|correct|wrong|\.pyx?' s.txt`
**失败分支**：若字符串明显是密文/碎片，转 Step 4 的运行时抓取；若是 UCS2 中文，必须加 `-el` 否则全漏。

### Step 3 定位校验函数

**目的**：把搜索范围从“整个二进制”缩到 1–3 个函数。
**命令**：`nm -a ./chall | grep -E '__pyx_pf_|impl_' | grep -iE 'check|main|verify|flag'`；Ghidra 里对 `Correct` 字符串 `Show References to`，看第一个引用它的函数。
**失败分支**：若已 strip，在 Ghidra 里对 `PyObject_RichCompareBool` 的 PLT 项做 xref，把所有调用点列出来，再按“调用了 `PyUnicode_FromStringAndSize` 常量”过滤。

### Step 4 读取常量或绕过运行时解密

**目的**：拿到明文常量，或让程序自己把明文解出来。
**命令**：`gdb -q ./chall -ex 'b PyUnicode_FromStringAndSize' -ex run -ex 'x/s $rsi' -ex c`（重复 c 直到出现目标串）；onefile 则先 `strace -f -e trace=openat ./chall 2>&1 | grep tmp`
**失败分支**：若断点打不中（静态链接 libpython），改断 `PyUnicode_DecodeUTF8` 或直接对解密循环下 `watch` 断点；若被反调试拒绝，先用 `LD_PRELOAD` 覆盖 `ptrace` 返回 0。

### Step 5 还原逻辑并验证

**目的**：把校验条件改写成 Python，算出输入并用真实程序确认。
**命令**：`printf '%s' "$CAND" | ./chall; echo $?`；Nuitka onefile 就用解包目录里的同名二进制跑，排除引导器干扰。
**失败分支**：若结果不通过，回到 Step 3 检查是否漏了第二处比较（常见于“先校验长度再校验内容”）；若通过但远程失败，检查换行与末尾填充。

## 常见变体与绕过

- **strip 后的 Nuitka**：`impl_` 名全丢；判据是 `nm -a` 只剩导入符号，此时只能靠 `PyUnicode_FromStringAndSize` 的 xref 起步。
- **`--lto=yes` 内联**：函数边界消失；判据是 `impl_*` 数量骤减且代码块巨大，改用常量 xref 反推。
- **Cython `cdef class` 封装**：校验是类方法；判据是 `tp_methods` 表存在，按名称从方法表取函数指针。
- **运行时 base64 解码**：常量是 base64 串；判据是字符串表里有长 base64 且初始化阶段调用 `PyObject_Call` 到 `base64` 模块。
- **分段拼接**：flag 被拆成多个常量 `join`；判据是多个短字符串常量被同一函数引用，需按引用顺序还原。
- **哈希校验**：只存 `md5`/`sha256` 摘要；判据是常量是 32/64 位十六进制，此时目标是找原文而非解摘要。
- **双阶段校验**：先校验长度/前缀再校验内容；判据是同一函数内有两次 `RichCompareBool`。
- **PyOxidizer 混合**：Rust 主程序内嵌 Python 资源；判据是符号含 `pyembed` 且无 libpython 依赖，先恢复 Rust 符号。
- **字符串异或（自定义）**：初始化时对常量数组逐字节 `xor`；判据是 `.data` 有高熵块 + 启动阶段有短循环，下断抓结果。
- **反调试 + 反 dump**：`ptrace` 自附着、`/proc/self/maps` 检查；判据是启动即 `syscall 101`，用 `LD_PRELOAD` 或 patch 绕过。

## 工具与脚本模板

- `strings -a -n 5` / `strings -el` —— 前者抓 ASCII/UTF-8，后者抓 UCS2/UCS4 中文常量，两者都要跑。
- `nm -a` / `nm -D` —— `-a` 含本地静态符号（`__pyx_pf_*`、`impl_*` 就在这），`-D` 只看动态符号。
- `readelf -S/-d/-s` —— 看节名、`NEEDED`、符号表是否存在，决定“能不能靠符号直接逆”。
- `objdump -d -M intel` —— 交叉验证 Ghidra 的反编译，尤其看 `lea rsi, [rip+...]` 的常量地址。
- `Ghidra` —— 建 `PyASCIIObject`/`PyObject` 结构体、给 `PyUnicode_FromStringAndSize` 签名，是主力工具。
- `rabin2 -zz` —— 带地址的字符串列表，比 `strings` 多一列 VA，方便直接跳转。
- `strace -f -e trace=openat,execve` —— onefile 解包目录的唯一可靠入口。
- `gdb` + `PyUnicode_FromStringAndSize` 断点 —— 抓运行时解密后的明文，绕过静态不可读。
- `LIEF`（`pip install lief`）—— 用 Python 批量解析导入表、节表、重定位，写自动化脚本时比手点省事。
- `Detect It Easy (DIE)` —— 识别编译器与打包器，常用于“这到底是 Nuitka 还是 py2exe”的第一判断。
- `cython -a` —— 仅在你有 `.pyx` 源码时用于对照，二进制侧不需要。
- `nuitka --report=report.xml --show-modules` —— 作者侧结构清单，若能拿到构建产物可直接读。
- `frida` —— 对运行中的进程 hook `PyUnicode_FromStringAndSize` 并 dump 全部返回值，适合批量抓常量。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。用途：按 PyASCIIObject 布局切出候选字符串常量，
# 并用本机解释器的真实对象校准“数据相对对象起点”的偏移。
import ctypes, re, struct, sys

def calib():
    s = 'flag'
    raw = ctypes.string_at(id(s) - 64, 160)   # raw[0] 对应对象起点 -64
    data_off = raw.find(b'flag') - 64        # 数据相对对象起点的偏移
    print('py=%s data_off=%d' % (sys.version.split()[0], data_off))
    return data_off

def carve(path, off):
    data = open(path, 'rb').read()
    hits = set()
    for m in re.finditer(rb'[\x20-\x7e]{4,80}\x00', data):
        obj = m.start() - off                # 由数据地址回推对象起点
        if obj < 0:
            continue
        length = struct.unpack_from('<q', data, obj + 16)[0]   # PyASCIIObject.length
        if length == len(m.group()) - 1:
            hits.add(m.group()[:-1])
    for s in sorted(hits):
        if re.search(rb'flag|correct|wrong|pyx?', s, re.I):
            print(s.decode('latin1'))

if __name__ == '__main__':
    carve(sys.argv[1], calib())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `nm -a` 一条 `__pyx_` 都没有，但代码明显是 Cython | 产物被 `strip` 或用了 `-fvisibility=hidden` | 改从 `PyInit_<mod>` 与 `PyUnicode_FromStringAndSize` 的调用图入手 |
| 按“对象起始 +40”读字符串全是乱码 | 小版本/平台对齐不同，`state` 后仍有填充 | 用 `ctypes` 在本地解释器上校准偏移后再扫 |
| `strings` 找不到中文 flag | UCS2 内联数据被 `strings` 当二进制丢弃 | 加 `strings -el -n 4`，或按 kind 字段判定后手动解码 |
| 反编译出来的 `python_pars[0]` 对不上参数 | 把 `__pyx_pf_*` 的 self 参数算漏了 | 在 Ghidra 里把 self 标成 `PyObject*` 并检查 `python_pars` 起始偏移 |
| onefile 运行后临时目录立刻被删 | 程序退出即清理 | `strace` 抓 `openat` 路径，或 `TMPDIR=./x` + `inotifywait` |
| 断点 `PyUnicode_FromStringAndSize` 永不命中 | 静态链接 libpython，符号不走 PLT | 断 `PyUnicode_DecodeUTF8`，或对解密循环下 `watch` |
| 常量是 32 位十六进制串，反解不出来 | 是哈希摘要，不可逆 | 目标是找原文（读旁边明文/爆破字典），不要硬解 |

- 验证：`nm -a` 的输出与 `strings` 的候选常量能在同一函数地址上对上，才算“常量-函数”映射成立。
- 验证：抠出的字符串长度与 `length` 字段一致，且能被本地 Python `repr` 回读，才算抠对。
- 验证：gdb 抓到的运行时明文与静态 `strings` 结果一致（不一致说明有运行时解密，必须走动态）。
- 验证：算出的输入喂给真实程序后退出码为 0 且打印成功文案，才算解出。
- 验证：在 onefile 与解包后的二进制上分别跑一次，结果一致，排除引导器带来的路径差异。

## 进阶方向

- 写一个 Ghidra 脚本自动把 `__pyx_string_tab[]` 全量导出为 `索引 → 字符串`，再与反编译里的下标引用对齐。
- 对 `PyASCIIObject` 的三种 kind（1/2/4 字节）分别做扫描器，量化各 kind 的漏检率。
- 在 stripped Nuitka 二进制上，用 `PyObject_RichCompareBool` 调用点为种子做聚类，验证能否自动切出校验函数。
- 对比 `--lto=yes` 与默认构建的符号残留，给出“内联对可逆性的影响”实验数据。
- 用 `frida` 对 onefile 产物做运行时 dump，统计“静态可见字符串”与“运行时真实字符串”的差集。
- 研究 Cython 3 的模块状态（`__pyx_mstate_global`）布局，尝试一次性导出所有全局对象。
- 对 PyOxidizer 产物做符号恢复实验，验证能否复用本主题的字符串表思路。

## 参考来源

- Nuitka 官网：https://nuitka.net/ （访问于 2026-12-13）
- Nuitka 仓库：https://github.com/Nuitka/Nuitka （访问于 2026-12-13）
- Cython 官网：https://cython.org/ （访问于 2026-12-13）
- Cython 仓库：https://github.com/cython/cython （访问于 2026-12-13）
- Cython 文档：https://cython.readthedocs.io/en/latest/ （访问于 2026-12-13）
- CPython C API：https://docs.python.org/3/c-api/ （访问于 2026-12-13）
- CPython Unicode 对象：https://docs.python.org/3/c-api/unicode.html （访问于 2026-12-13）
- Ghidra：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- LIEF：https://github.com/lief-project/LIEF （访问于 2026-12-13）
