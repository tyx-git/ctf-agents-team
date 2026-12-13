---
title: "CTF Reverse - Blender 插件与 Python 字节码"
categories: ["reverse"]
topics:
  - "addon 目录结构与 bl_info/blender_manifest.toml 版本分界"
  - "pyc 头部布局、magic 与内嵌 Python 版本对齐"
  - "uncompyle6/pycdc/pycdas 的反编译能力边界"
  - "C 扩展 .pyd/.so 的 PyInit_ 与 Python C API 定位"
  - "bpy 数据模型、.blend 的 DNA 解析与内嵌 Text"
signals:
  - "压缩包内出现 __init__.py 且含 bl_info 字典"
  - "文件头为 42 4C 45 4E 44 45 52（BLENDER）的 .blend/.blend1"
  - "目录中存在 __pycache__ 或只有 .pyc 没有同名 .py"
  - "pyc 头部第 3-4 字节为 0D 0A，紧跟 4 字节 PEP 552 flags"
  - "插件目录出现 .pyd/.so 且 nm -D 可见 PyInit_ 导出"
  - "脚本 import 了 bpy.app.handlers 或 bpy.app.timers"
  - "压缩包根目录存在 blender_manifest.toml 且含 blender_version_min"
load_when: "题目给出 Blender 插件包、.blend 工程或缺失源码的 addon 目录，需要判断字节码提取、反编译与动态重放路线时加载本文"
---

# CTF Reverse - Blender 插件与 Python 字节码

> **适用版本**：Blender 2.79–4.5（2.8x 起 bpy.ops 体系稳定，4.2 LTS 起扩展改用 blender_manifest.toml），内嵌 CPython 3.5–3.11；pyc 反编译覆盖到 3.8（uncompyle6）与 3.12/3.13（pycdc 部分语法）
> **最后更新**：2026-12-13
> **覆盖**：addon 交付形态与注册契约、pyc 版本对齐、反编译与反汇编取舍、C 扩展符号定位、bpy 数据模型取 flag、恶意插件持久化点
> **参考**：Blender Python API 文档、Blender Manual（Scripting/Extensions）、CPython importlib 文档、Decompyle++、xdis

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

- 附件是 zip 且 `unzip -l` 里同时出现 `__init__.py` 和 `bl_info`：传统 addon 包，入口就是该文件，注册逻辑在 `register()` 里。
- 压缩包根目录有 `blender_manifest.toml` 且 `schema_version = "1.0.0"`：Blender 4.2+ 扩展包，`bl_info` 被清单取代，但入口仍是 `__init__.py`。
- 附件是单个 `.blend`，头部 12 字节以 `BLENDER` 开头、第 8 字节为 `_` 或 `-`：工程文件，flag 常藏在 Text datablock、IDProperty 或启动脚本中。
- 目录中只有 `.pyc` 没有 `.py`，或存在 `__pycache__`：源码被剥离，必须走字节码路线，且要先对齐解释器版本。
- 任意文件满足「2 字节 magic + `0D 0A` + 4 字节 flags」：PEP 552 之后的 pyc，flags 的 bit0 决定是 timestamp 还是 hash 校验。
- 出现 `.pyd`/`.so` 且 `nm -D --defined-only` 能列出 `PyInit_<name>`：核心校验在 C 扩展，Python 层只是壳。
- 脚本里出现 `bpy.app.handlers`、`bpy.app.timers.register`、`socket`、`urllib.request`、`subprocess`：具备持久化或外联能力，按恶意插件取证。
- `bl_info["blender"]` 或 manifest 的 `blender_version_min` 与题目给的 Blender 版本跨大版本：先解决版本对齐，否则 pyc 必然读不出来。
- 能看到 `bpy.ops.object.<idname>()` 调用却找不到对应 Operator 类：运算符可能由 `type()` 动态构造，或用 `bpy.utils.register_class` 注册在别的模块。
- 附件是 `.blend1`/`.blend2` 备份或 `quit.blend`：这是旧版场景快照，flag 可能只在旧版本里存在。
- 压缩包内出现 `wheels/` 目录：扩展携带二进制依赖，里面被替换过的 `.so`/`.pyd` 优先级高于 Python 层逻辑。

看到上述信号后的决策：

- 看到 zip + `__init__.py`：先原样解包保留层级，再读 `bl_info`/manifest 确定最低 Blender 版本。
- 看到 pyc：先读 magic 定版本，再决定反编译还是反汇编，不要直接丢给 uncompyle6。
- 反编译报 `Unknown magic number`：换 pycdc；仍失败则退到 `pycdas`/`dis` 做人工还原。
- 看到 `.pyd`/`.so`：先 `strings` 抓格式串与错误串，再进 Ghidra 找 `PyArg_ParseTuple` 的引用点。
- 逻辑依赖场景数据（顶点、材质、帧）：必须用 headless Blender 重放，纯静态推不出 flag。
- 看到可疑 Text datablock 名（`flag`、`main`、`run`）：先导出 `as_string()` 全文，再决定静态还是动态。
- 发现有网络/文件写入：先断网沙箱跑一次记录真实副作用，再回头读代码定位触发点。

按序补测清单（命中即止）：

1. `file` 加 `xxd -l 16` 确认容器（zip/blend/pyc/PE），别假设扩展名可信。
2. `unzip -l` 列全路径，重点找 `__pycache__`、`wheels/`、`.pyd`、`blender_manifest.toml`。
3. 读 pyc magic 映射 Python 版本，找同版本解释器或容器镜像。
4. `strings -n 6` 抓 URL、flag 前缀、错误提示、可疑域名。
5. `blender --background --python-expr "import bpy;print(bpy.app.version_string)"` 确认环境可用。
6. 枚举 `bpy.data.texts` 与所有对象的 `obj.keys()`，先做一次全量 dump 再分析。
7. 若 4.2+ 扩展，读 manifest 的 `permissions` 与 `platforms`，确认是否有平台条件分支。

## 核心知识点

### addon 交付形态与注册契约

- 传统 addon 的加载单位是 Python 包：`scripts/addons/<pkg>/__init__.py`，Blender 启动时扫描 `bpy.utils.script_paths("addons")` 下的目录。
- 用户级安装路径：Linux `~/.config/blender/<ver>/scripts/addons/`，Windows `%APPDATA%\Blender Foundation\Blender\<ver>\scripts\addons\`，便携版在 `<blender>/<ver>/scripts/addons/`。
- 注册契约：模块必须提供 `register()`，Blender 在启用时调用它逐个 `bpy.utils.register_class()`；缺 `unregister()` 会在禁用时报错但不影响加载。
- `bl_info` 至少要有 `name`、`blender`、`category`，否则安装面板不显示；`version` 是三元组，与包目录名无关。
- Operator 的 `bl_idname` 必须包含 `.`（如 `object.dump_flag`），否则注册时直接抛 `ValueError`，这是改写样本时最常见的坑。
- `poll()` 返回 False 时 UI 按钮变灰，headless 里 `bpy.ops.xxx()` 抛 `RuntimeError: Operator bpy.ops.xxx.poll() failed`，这是重放失败的第一原因。
- 菜单注入点 `bpy.types.VIEW3D_MT_object.append(menu_func)` 常暴露真正入口，`menu_func` 里的 `layout.operator("...")` 字符串就是 idname。
- 4.2+ 扩展安装到 `.../extensions/<repo_module>/<pkg_id>/`，manifest 的 `id` 必须与目录名一致，否则扩展列表里显示不出来。
- `.blend` 内嵌的脚本不是 addon，而是 Text datablock，通过 `bpy.data.texts[name].as_string()` 取出，注册时机由文件里的 `register` 文本决定（需手动 Run Script）。
- 扩展的 `wheels/` 会在启用时被加入 `sys.path`，替换其中的二进制即可劫持依赖，取证时要检查 wheel 哈希。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只给 zip | 含 `__init__.py` 且出现 `bl_info` | 解包后按包名建目录，用对应版本 `addon_utils.enable()` 加载 |
| 只给 .blend | 头部 `BLENDER` 加 3 字节版本 | 用 blendfile 或自写 DNA 解析取 Text 与 IDProperty |
| 混合包 | 同时有 `.py` 与 `.pyc` | 以 `.pyc` 为准，`.py` 可能是诱饵或旧版本 |
| 4.2+ 扩展 | 有 `blender_manifest.toml` 无 `bl_info` | 按扩展安装，注意 `permissions` 与 `platforms` 条件 |

### pyc 头部布局与版本对齐

- CPython 3.7+ 的 pyc 头固定 16 字节：magic(2) + `\r\n`(2) + flags(4) + mtime(4) + source_size(4)。
- flags 的 bit0 为 1 表示 hash-based（PEP 552），此时后 8 字节是源码哈希，不再有 mtime/size，跨工具解析时会错位 4 字节。
- magic 是解释器版本指纹，同一个 3.11 的不同 patch 也可能不同，权威值取自 `importlib.util.MAGIC_NUMBER`。
- 常见参考值：3.7≈3394、3.8≈3413、3.9≈3425、3.10≈3439、3.11≈3495、3.12≈3531；小版本会漂移，用 xdis 反查而不是硬编码。
- Blender 内嵌解释器随发行版变化：2.79 是 3.5，2.9x 是 3.9，4.0/4.2/4.5 是 3.11；先 `--python-expr "import sys;print(sys.version)"` 确认。
- 只有 `.pyc` 时放在 addons 目录下仍可被 import（sourceless import），不需要伪造 `.py`，但 `__pycache__` 布局要求文件名形如 `module.cpython-311.pyc`。
- `marshal.load` 与 `marshal.loads` 只能被同版本解释器读，跨版本抛 `ValueError: bad marshal data`，这是「必须先对齐版本」的根因，不是文件损坏。
- 改写 pyc 后要同步 mtime/size（timestamp 模式）或重算哈希（hash 模式），否则 CPython 会忽略该 pyc 并回退找 `.py`。
- 3.13 起 pyc 头部仍是 16 字节，但 `co_code` 的指令编码变化很大，老反编译器会把 `CACHE` 当非法指令。

```python
# 依赖：仅标准库。读 pyc 头并判断校验模式
import struct, importlib.util, sys

raw = open("__pycache__/__init__.cpython-311.pyc", "rb").read(16)
magic = struct.unpack("<H", raw[:2])[0]
flags = struct.unpack("<I", raw[4:8])[0]
print("file magic:", magic, "hash_based:", bool(flags & 1))
print("this interpreter:", struct.unpack("<H", importlib.util.MAGIC_NUMBER[:2])[0],
      sys.version_info[:2], "match:", raw[:4] == importlib.util.MAGIC_NUMBER)
```

### 反编译工具的能力边界

- uncompyle6 覆盖 2.7–3.8，对 3.7/3.8 的推导式与 f-string 支持较好；3.9+ 会直接报 `Unknown magic number`。
- decompyle3 是 3.7–3.8 的改良分支，对 3.8 的 `CALL_FUNCTION` 变体更稳，但对 3.9 同样无能为力。
- pycdc（Decompyle++）用 C++ 重写，覆盖到 3.12/3.13 的部分语法，解不出的块打印 `# Unsupported opcode` 后继续，不会整体失败。
- pycdas 是 pycdc 附带的字节码反汇编器，输出带常量表与控制流标签，人工还原时比 `dis` 裸输出省一半时间。
- `dis.dis(code)` 只给线性指令流；先找 `COMPARE_OP`、`BINARY_OP`、`CALL` 密集区定位校验函数，再回 pycdas 看结构。
- 3.11+ 的 `RESUME`、`CACHE`、`PRECALL`/`CALL`、`BINARY_OP` 会让老反编译器误判栈深，看到这些助记符就必须换工具或手工还原。
- `co_consts` 是最快的线索源：flag 前缀、分隔符、错误提示、外联 URL 通常以明文常量存在。
- 嵌套 code object 必须递归展开，`co_consts` 里类型为 `code` 的元素就是内层函数或推导式。
- 名字混淆常见于 `co_names` 被替换成单字符，但 `co_consts` 一般保留原文；先 dump 常量再读控制流，效率最高。
- 反编译产物要能 `py_compile` 通过才算结构还原，语法通过但语义错（如把 `!=` 还原成 `==`）仍需用样例验证。

```bash
pycdas __init__.pyc > init.dis          # 反汇编，保留常量表
pycdc __init__.pyc > init.py            # 反编译，失败块有注释
rg -n "flag|CTF|http|AES|md5|seed" init.dis
python -m py_compile init.py            # 结构自检
```

### C 扩展符号与 Python C API

- 扩展模块固定导出 `PyInit_<modname>`，`nm -D --defined-only x.so | grep PyInit` 一次定位；文件名与模块名不一致时以 `PyInit_` 后缀为准。
- 模块定义 `PyModuleDef` 含 `m_name`、`m_methods` 指针；`PyMethodDef` 数组每项四个指针：`ml_name`、`ml_meth`、`ml_flags`、`ml_doc`。
- 在 Ghidra 里按「4 指针结构体数组 + 以 NULL 结尾」建类型，可批量恢复方法名与函数地址。
- 参数解析点搜 `PyArg_ParseTuple`/`PyArg_ParseTupleAndKeywords` 的格式串，`s`/`y#` 是 str/bytes，`i`/`l`/`K` 是整型，格式串直接暴露函数签名。
- 返回值构造点搜 `Py_BuildValue`、`PyLong_FromLong`、`PyUnicode_FromString`，flag 常出现在 `PyUnicode_FromString` 的入参附近。
- Cython 生成的扩展会留下 `__pyx_` 前缀符号与 `Pyx_` 调用，`__pyx_pf_<module>_<func>` 与源码函数一一对应。
- 静态链接 libpython 时不会有 Python 符号，改从 `Py_Initialize`、`PyImport_ImportModule` 的字符串引用反推初始化链。
- `.pyd` 是 PE，导入表只依赖 `python3xx.dll`；没有 PDB 时按 CPython 头文件偏移手工建类型，或直接用 `ctypes` 黑盒调用。
- 扩展若做反调试（检测 `bpy.app.background`、`sys.gettrace()`），headless 与 GUI 输出会不一致，需在同一环境复现。
- 逻辑量大时优先黑盒：`ctypes.CDLL("x.so").PyInit_x` 不可直接调，改为用同版本 Python `import x` 后对导出方法做参数扫描。

### bpy 数据模型与 .blend 解析

- ID 类型包括 `Object`、`Mesh`、`Material`、`Text`、`Scene`、`Collection`、`Image`、`NodeTree`，分别对应 `bpy.data.objects` 等集合。
- 自定义属性存在 IDProperty 中：`obj["key"]` 读、`obj.keys()` 列、`obj.id_properties_ui("key")` 取元信息，flag 常以字符串属性挂在对象上。
- Text datablock 就是内嵌源码，`bpy.data.texts["x"].as_string()` 取全文；`.blend` 里以 `DATA` 块加 SDNA 的 `Text` 结构存储。
- .blend 头是 `BLENDER`(7B) + 指针宽度 `_`(4)/`-`(8) + 端序 `v`(小端)/`V`(大端) + 版本 3 字节（如 `402`）。
- 头部之后是块序列：`code(4) + len(4) + old_ptr + sdna_idx(4) + count(4)`，`DNA1` 块里的 `SDNA` 描述所有结构体布局，是自写解析器的钥匙。
- 不解析 SDNA 就只能按已知版本硬编码偏移，跨版本必错；解析了 SDNA 才能安全遍历 `Text`、`Mesh`、`IDProperty`。
- 顶点数据在旧版是 `mvert`/`mpoly`，3.x 起转向 `CustomData` 属性域；坐标常被用来编码 flag（每个顶点 x 取整后转 ASCII）。
- 动画场景用 `bpy.context.scene.frame_set(n)` 逐帧求值，flag 可能分布在多帧或由 driver 表达式生成。
- driver 与 `frame_change_pre` handler 是隐藏逻辑的常见挂载点，`obj.animation_data.drivers[i].driver.expression` 可直接读到表达式。
- 4.x 的 `.blend` 采用压缩块（zstd）时，`blender --background` 能正常打开，但自写解析器要先解压，否则块长度错乱。

```python
# 依赖：Blender 自带 Python。headless 全量 dump
import bpy

print("version", bpy.app.version_string, "background", bpy.app.background)
for t in bpy.data.texts:
    s = t.as_string()
    print("TEXT", t.name, len(s), s[:80].replace("\n", "\\n"))
for o in bpy.data.objects:
    props = {k: o[k] for k in o.keys() if k != "_RNA_UI"}
    if props:
        print("OBJ", o.name, props)
for m in bpy.data.materials:
    if m.node_tree:
        print("MAT", m.name, [n.bl_idname for n in m.node_tree.nodes])
```

### 恶意插件行为与持久化点

- 持久化三件套：`bpy.app.handlers.load_post/save_pre/save_post`、`bpy.app.timers.register(fn, first_interval=…)`、`bpy.app.driver_namespace["x"] = fn`。
- 外联面：`urllib.request.urlopen`、`requests`、`socket.create_connection`、`http.client`；域名常在常量表或 manifest 的 `permissions` 里。
- 文件面：`open(..., "w")`、`os.remove`、`shutil.copy`、`pathlib.Path.write_text`，重点看对 `~/.config/blender` 与启动脚本目录的写入。
- 代码执行面：`exec`/`eval`/`compile`/`marshal.loads`/`importlib.import_module`，二次解包样本几乎必用其中之一。
- 环境探测：`platform.system()`、`os.environ`、`bpy.app.version`、`sys.argv` 里的 `--background`，用于条件触发不同分支。
- 取证顺序：静态抓 IOC（域名、路径、互斥名）→ 断网沙箱运行 → 比对文件时间线与新增文件。
- 判定恶意不等于判定题目逻辑，`requests` 可能只是遥测；flag 通常由解密函数生成，别把 IOC 当答案。
- 外联地址常被拆分拼接以躲 `strings`：`'.'.join(['ex','fil','.com'])` 或 base64 常量；判据是常量表里出现大量单字符与 `join`/`decode` 组合。

## 攻击链与解题流程

下面五步是严格依赖关系：版本判断错，后面反编译全废；静态还原不完整，重放就会缺参数。

### Step 1 确认产物与运行时

**目的**：确定容器格式、Blender 版本、内嵌 Python 版本，后续所有工具选择都依赖这三个值。

**命令**：

```bash
file challenge.zip && xxd -l 16 challenge.zip
unzip -l challenge.zip
blender --version
blender -b --python-expr "import sys,bpy;print(sys.version, bpy.app.version_string)"
```

**失败分支**：`blender` 不在 PATH 时，用题目附带的便携版 `<dir>/blender -b ...`；完全没有 Blender 时，直接从 pyc magic 反推 Python 版本，用同版本 CPython 镜像执行 `marshal` 与 `dis`。

### Step 2 提取字节码或内嵌脚本

**目的**：拿到可分析的代码单元（pyc、py 或 Text），并区分源码与诱饵。

**命令**：

```bash
unzip -o challenge.zip -d addon/
find addon -name '*.pyc' -o -name '*.pyd' -o -name '*.so'
blender -b base.blend --python-expr "import bpy;[print('T',t.name) for t in bpy.data.texts]"
```

**失败分支**：pyc 头部不合法（被加密或截断）时，回到 addon 里找 `exec(marshal.loads(` 的解密前置，先还原解密函数；`.blend` 里没有 Text 时，改从 IDProperty、Mesh 顶点与 driver 表达式三个方向取数据。

### Step 3 反编译或反汇编还原校验逻辑

**目的**：把字节码还原成可读控制流，定位输入比较、变换与输出点。

**命令**：

```bash
pycdas __init__.pyc > init.dis && pycdc __init__.pyc > init.py
rg -n "COMPARE_OP|BINARY_OP|flag|check|verify" init.dis
```

**失败分支**：3.11+ 且 pycdc 卡在某个块时，用同版本解释器写 `marshal` 脚本递归 `dis.dis` 每个 code object；仍不可读则上 `sys.settrace`/`sys.monitoring` 记录真实执行路径与局部变量。

### Step 4 动态重放

**目的**：让插件在 headless 环境下跑出与题目一致的行为，拿到中间值或最终输出。

**命令**：

```bash
blender -b empty.blend --python driver.py
# driver.py 内：bpy.ops.preferences.addon_enable(module="addon"); bpy.ops.object.dump_flag()
```

**失败分支**：`poll() failed` 时读 `poll` 条件并伪造上下文（设置 `bpy.context.view_layer.objects.active`），3.2+ 可用 `bpy.context.temp_override(...)`；若依赖 UI 区域，改用 `bpy.ops.wm.open_mainfile` 加载题目场景后再调。

### Step 5 离线求 flag

**目的**：把还原出的算法在纯 Python 里复现，脱离 Blender 反复求解。

**命令**：

```bash
python solver.py --input sample.bin
# 若算法在 .pyd：ctypes 载入后按格式串构造参数
python -c "import ctypes;l=ctypes.CDLL('./check.so');print(dir(l))"
```

**失败分支**：算法依赖大表时从 `.blend` 或 `co_consts` 里 dump 表再嵌入 solver；依赖随机种子时固定 seed 重放并核对样例；依赖浮点顺序时严格按原始遍历顺序（不要排序顶点）。

## 常见变体与绕过

- **源码全给但被混淆**：`co_names` 换单字符、字符串用 base64 与 `''.join` 拼接；判据是反编译结果里出现大量 `__import__('base64')` 与长 bytes 常量。
- **只有 pyc 无 py**：sourceless import；判据是目录里只有 `__pycache__` 或孤立 pyc，且没有同名 `.py`。
- **pyc 版本伪装**：magic 被改成更高版本让工具放弃；判据是 magic 与 `marshal` 报错版本矛盾，`dis` 在本地解释器下指令错位。
- **字节码藏压缩包**：`co_consts` 里有超长 bytes；判据是常量长度 > 1KB 且以 `PK` 或 `1F 8B` 开头，`binwalk` 可直接切出。
- **C 扩展做校验**：Python 层看不到 compare；判据是 `nm -D` 有 `PyInit_`，且 `strings` 出现 `PyArg_ParseTuple` 格式串。
- **4.2 扩展清单**：`blender_manifest.toml` 顶替 `bl_info`；判据是 zip 根目录有 toml 且没有 `bl_info` 字典。
- **.blend 内嵌脚本**：代码只在 Text datablock；判据是 `bpy.data.texts` 非空且 addon 目录为空。
- **driver/帧逻辑**：校验挂在 driver 表达式或逐帧 handler；判据是 `obj.animation_data.drivers` 非空、表达式含 `sin`/`sqrt` 等。
- **反调试分支**：检测 `bpy.app.background` 或 `argv` 后走假逻辑；判据是 headless 与 GUI 输出不一致。
- **双份逻辑**：`.py` 与 `.pyc` 内容不同，校验只在 pyc；判据是两者反编译结果差异且 pyc mtime 更新。

## 工具与脚本模板

- `unzip -l/-o`：列目录与解包，注意带 `__pycache__` 与 `wheels/` 的完整层级。
- `7z x`：处理 zip 套 zip、带密码或非标准压缩方法的内层包。
- `file` + `xxd -l 16`：容器与 magic 首判，扩展名不可信时优先跑。
- `strings -n 6`：抓 URL、flag 前缀、错误提示，先于反编译做一轮。
- `pycdas`：反汇编 pyc，输出含常量表与控制流标签，配合 `rg` 定位校验区。
- `pycdc`：反编译到 Python 源码，失败块保留 `# Unsupported opcode` 注释。
- `uncompyle6` / `decompyle3`：≤3.8 的成熟路线，命令 `uncompyle6 -o out addon.pyc`。
- `xdis`：反查 magic 与 opcode 表，跨版本对照时用 `python -m xdis disasm`。
- `python -m dis`：同版本解释器下的权威反汇编，用于核对 pycdas 输出。
- `blender -b --python`：headless 执行驱动脚本，`--python-expr` 适合一行探测。
- `nm -D --defined-only` / `objdump -T`：定位 `PyInit_` 与导出符号，判断逻辑是否在原生层。
- `Ghidra` + `PyMethodDef` 结构：恢复 C 扩展方法表与参数格式串。
- `blendfile`（Blender Asset Tracer 附带）：解析 .blend 的 DNA 与块结构。
- `strace` / `Procmon`：动态取证文件与网络副作用，确认持久化路径。

```python
# 依赖：与目标同版本的 CPython。递归 dump pyc 常量与函数骨架
import marshal, sys, types

def walk(code, depth=0):
    pad = "  " * depth
    print(f"{pad}== {code.co_name} args={code.co_varnames[:code.co_argcount]}")
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            walk(c, depth + 1)
        elif isinstance(c, (str, bytes)) and len(str(c)) > 3:
            print(f"{pad}  const {type(c).__name__}: {str(c)[:160]!r}")

with open(sys.argv[1], "rb") as f:
    header = f.read(16)          # 3.7+ 固定 16 字节
    print("magic", int.from_bytes(header[:2], "little"))
    code = marshal.load(f)
walk(code)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `bad marshal data` | 解释器版本与 pyc 不匹配 | 按 magic 选解释器，或只用 xdis 做无损反汇编 |
| `Unknown magic number` | uncompyle6 只支持到 3.8 | 换 pycdc，仍不行就用 dis 人工还原 |
| `Operator ... poll() failed` | 上下文缺少 active object 或 mode | 伪造 active object，或用 `temp_override` 补 context |
| 反编译源码缺函数体 | 工具静默跳过无法还原的块 | 对照 pycdas 输出补齐该块的指令序列 |
| `.blend` 打不开 | 文件版本高于本机 Blender | 装同版本，或直接按 DNA 解析取数据 |
| flag 长度对但字符错 | 依赖顶点/帧的遍历顺序 | 按原始顺序遍历，禁止排序或去重 |
| 4.2 扩展装不上 | 目录层级或 manifest `id` 不匹配 | 检查 `extensions/<repo>/<id>/` 与 toml 字段 |
| 改了 pyc 不生效 | mtime/size 或 hash 未同步 | 同步时间戳，或改 hash-based 头 |

- 验证：magic 与 `sys.version_info` 一致且 `marshal.load` 不抛异常，才算版本对齐。
- 验证：反编译产物能通过 `python -m py_compile`，且关键函数与 pycdas 指令一一对应，才算结构还原。
- 验证：headless 与 GUI 两次运行输出一致，才排除反调试分支。
- 验证：`bpy.data.texts` 与所有 IDProperty 都 dump 过且无遗漏，才算覆盖内嵌数据。
- 验证：solver 对题目给的样例输入/输出完全一致，才认为算法复现正确。

## 进阶方向

- 解析 3.12+ 的 `co_exceptiontable`，恢复 try/except 与 with 结构，弥补反编译器缺口。
- 用 3.12 的 `sys.monitoring` 替代 `settrace` 做低开销运行时追踪，绕过反调试检测。
- 研究 4.2 扩展的 `permissions` 与 `wheels` 供应链面，构造替换 wheel 的最小复现。
- 写一个支持 2.8–4.5 的 .blend DNA 解析器，处理 zstd 压缩块与指针宽度差异。
- 对 Cython 生成的 `.so` 做 `__pyx_` 符号聚类，自动切分函数边界并恢复签名。
- 用 `bpy.ops.wm.save_as_mainfile` 做运行前后快照 diff，定位隐藏写入与自修改场景。
- 把 addon 加载流程抽成最小复现环境（`addon_utils.enable`），用于批量样本的自动化扫描。

## 参考来源

- Blender Manual, Scripting & Extensions：https://docs.blender.org/manual/en/latest/advanced/scripting/addon_tutorial.html （访问于 2026-12-13）
- Blender Python API 文档：https://docs.blender.org/api/current/ （访问于 2026-12-13）
- Blender Manual 根目录（含 Extensions 章节）：https://docs.blender.org/manual/en/latest/ （访问于 2026-12-13）
- CPython importlib 文档（pyc 格式与 MAGIC_NUMBER）：https://docs.python.org/3/library/importlib.html （访问于 2026-12-13）
- CPython dis 模块文档：https://docs.python.org/3/library/dis.html （访问于 2026-12-13）
- Decompyle++（pycdc/pycdas）：https://github.com/zrax/pycdc （访问于 2026-12-13）
- xdis（跨版本字节码工具）：https://github.com/rocky/python-xdis （访问于 2026-12-13）
- uncompyle6：https://github.com/rocky/python-uncompyle6 （访问于 2026-12-13）
