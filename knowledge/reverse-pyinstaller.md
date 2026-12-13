---
title: "CTF Reverse - PyInstaller 打包程序还原"
categories: ["reverse"]
topics:
  - "CArchive 的 cookie 与 TOC 物理布局"
  - "PYZ 归档解包与 pyc 版本对齐"
  - "pyinstxtractor 与 pyi-archive_viewer 流程"
  - "onefile/onedir 的运行时解包差异"
  - "反编译工具链的适用边界"
  - "加密 PYZ 与运行时 hook"
signals:
  - "文件尾部 88 字节处能搜到魔数 4d 45 49 0c 0b 0a 0b 0e（MEI + 0c0b0a0b0e）"
  - "strings 命中 PYZ-00.pyz / pyimod00_crypto_key / _MEIPASS / Failed to execute script"
  - "PE 的 .rsrc 之外挂着一个未对齐的附加数据区，且其长度字段为大端"
  - "运行时在 /tmp 或 %TEMP% 下生成 _MEIxxxxxx 目录，退出后自动删除"
  - "二进制里出现 pyi_rth_* 运行时 hook 名与 base_library.zip 字样"
  - "解出的块以 42 0d 0d 0a、55 0d 0d 0a、61 0d 0d 0a、a7 0d 0d 0a 等 pyc magic 开头"
  - "无 libpython 依赖（ldd 不列 libpython），但导入表含 python3x.dll 或静态 CPython 符号"
load_when: "拿到单文件 exe/ELF、体积数十 MB、运行后在临时目录展开，或已提取出 pyc 但反编译报 magic 不匹配时加载本文"
---

# CTF Reverse - PyInstaller 打包程序还原

> **适用版本**：PyInstaller 5.x–6.x（6.x 起 onedir 用 `_internal/` 布局且移除 `--key`）；4.x 的 cookie 字段与 3.x 的 PYZ 布局略有差异
> **最后更新**：2026-12-13
> **覆盖**：cookie/TOC 解析、PYZ 与 pyc 版本对齐、onefile 运行时抓取、反编译边界、加密 PYZ、CTF 常见形态
> **参考**：PyInstaller 官方文档与仓库、pyinstxtractor 仓库、pycdc、CPython marshal/dis 文档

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

- 看到文件尾 88 字节内出现 `MEI\x0c\x0b\x0a\x0b\x0e`，说明这是 PyInstaller 的 CArchive，所有载荷都挂在文件尾。
- 看到 `PYZ-00.pyz`、`pyimod00_crypto_key`、`pyimod02_importers`，说明归档里有 PYZ 与运行时引导模块，是 5.x/6.x 产物。
- 看到 `_MEIPASS` 或运行时出现 `_MEIxxxxxx` 临时目录，说明是 onefile，载荷运行时才落地。
- 看到 `base_library.zip` 与 `_internal/`，说明是 6.x 的 onedir 布局，直接读目录即可，不必解包。
- 看到 `pyi_rth_*`（如 `pyi_rth_pkgutil`、`pyi_rth_multiprocessing`），说明作者用了 `--runtime-hook` 或标准 hook，运行时行为可能被改。
- 看到 `Failed to execute script`，说明入口脚本抛异常，反编译后要从入口脚本的 `main` 查起。
- 看到解出的块以 `55 0d 0d 0a`（3.8）或 `a7 0d 0d 0a`（3.11）开头，说明 pyc 头部 magic 已对齐，可直接反编译。
- 看到 pyc 只有 16 字节全零头或干脆 0 字节头，说明 pyinstxtractor 没能补 magic，需要手工按版本补 16 字节头。
- 看到 `ldd` 不列 libpython，但导入表/符号里有 `Py_*`，说明 CPython 是静态链进 bootloader 的，属正常 PyInstaller 形态。
- 看到文件里同时有 zip 中央目录（`PK\x03\x04`）与 MEI cookie，说明既有 `base_library.zip` 又有 CArchive，两层都要解。

**决策（看到 X → 下一步）**

- 有 MEI cookie → 直接跑 `pyinstxtractor`，别手工切 TOC；除非要自动化批量处理才自己写解析。
- 解出 `.pyc` 但 `uncompyle6` 报 `Unsupported Python version` → 换 `pycdc`，或先 `dis` 看字节码再手工还原。
- pyc magic 与本地解释器不符 → 用 `importlib.util.MAGIC_NUMBER` 或版本表核对，别用错版本的 magic 硬塞。
- 是 onefile 且运行即退出 → `TMPDIR=./x ./chall` + `inotifywait`，或 `strace -f -e trace=openat` 抓解包目录。
- PYZ 里模块名是 `pyimod00_crypto_key` → 说明是旧版 `--key` 加密产物，取 key 后按加密分支解。
- 入口脚本 `__main__` 的 pyc 缺失 → 它在 CArchive 里以 typecode `s` 单独存放，按 TOC 名字找而不是在 PYZ 里找。
- 反编译结果有 `exec`/`marshal.loads` 套娃 → 说明作者二次编码，先 dump 内层字节再解。

**补测清单（按序执行，命中即止）**

1. `python3 pyinstxtractor.py target.exe` —— 一条命令拿到 `target.exe_extracted/`，先看目录结构。
2. `ls target.exe_extracted | head -30` —— 找 `PYZ-00.pyz_extracted/`、`*.pyc`、入口脚本名。
3. `python3 -c "import importlib.util,sys;print(sys.version, importlib.util.MAGIC_NUMBER.hex())"` —— 确认本机 magic 与目标版本。
4. `xxd -s -96 -l 96 target.exe` —— 直接看 cookie 的 88 字节，确认 `pyvers` 与 `pylibname`。
5. `strings -a target.exe | grep -E 'pyi_rth|PYZ-00|_MEIPASS'` —— 交叉确认版本与 hook 列表。
6. `strace -f -e trace=openat ./target.exe 2>&1 | grep _MEI` —— onefile 的解包路径与真实文件清单。

## 核心知识点

### CArchive 的物理布局与 cookie

- CArchive 附加在可执行文件尾部：`[PE/ELF 主体][条目数据...][TOC][cookie 88 字节]`，cookie 固定在文件末尾 88 字节。
- cookie 结构（大端）：`magic[8]` + `lengthofPackage[4]` + `toc[4]` + `toclen[4]` + `pyvers[4]` + `pylibname[64]`。
- `magic` 是 `4d 45 49 0c 0b 0a 0b 0e`，即 `MEI` 加五个控制字符；`\x0c\x0b\x0a\x0b\x0e` 本身没有语义，只用于唯一性。
- `lengthofPackage` 是从归档起点到 cookie 起点的字节数，因此 `归档起点 = cookie 位置 - lengthofPackage`。
- `toc` 是 TOC 相对归档起点的偏移，`toclen` 是 TOC 字节数；两者都是大端 32 位，写脚本时最容易在这里用小端读错。
- `pyvers` 一般是 `主版本×100 + 次版本`（311 表示 3.11，307 表示 3.7；2.7 时代是 27），用来选 pyc magic。
- `pylibname` 是 64 字节 NUL 填充的库名（如 `python311.dll`、`libpython3.11.so.1.0`），是判断目标 Python 版本的第二证据。
- onefile 与 onedir 的 exe 都含完整 CArchive，差别只在运行时是否把条目落盘到临时目录。
- 归档条目可以是 zlib 压缩的，压缩标志在 TOC 条目里；不要先假设 `dlen == ulen`。
- 手工定位 cookie 要用 `rfind` 而不是 `find`：前面可能偶然出现同样的字节串，末尾那个才是真的。

```bash
xxd -s -88 -l 88 ./target        # 直接看 cookie
python3 - <<'PY'
import struct
d = open('./target','rb').read()
p = d.rfind(b'MEI\x0c\x0b\x0a\x0b\x0e')
magic, pkglen, tocpos, toclen, pyvers = struct.unpack('!8sIIII', d[p:p+24])
print(hex(p), pkglen, hex(tocpos), toclen, pyvers, d[p+24:p+88].rstrip(b'\0'))
PY
```

### TOC 条目与 typecode

- TOC 是一串变长条目，每条：`entrylen[4]` + `offset[4]` + `dlen[4]` + `ulen[4]` + `flag[4]` + `typecode[1]` + `name[...]`，全部大端。
- `entrylen` 是整条（含名字）的长度，步进必须用它，不能按固定 25 字节走。
- `name` 以 NUL 结尾并用填充对齐到奇数长度（老版本），解析时先截断到第一个 `\x00`。
- 常见 typecode：`m`/`M` 为 Python 模块（pyc）、`z`/`Z` 为 PYZ 归档、`b` 为二进制依赖、`x`/`s` 为数据文件与脚本。
- typecode 映射随版本变过，做题时以 pyinstxtractor 源码里的分支为准，不要凭记忆硬编码。
- 条目数据在归档内的位置由 `offset` 给出（相对归档起点），长度 `dlen` 是落盘大小，`ulen` 是解压后大小。
- `flag` 字段在不同版本里含义不同（压缩/加密/是否入口），遇到高位置位先怀疑加密而不是压缩。
- 入口脚本通常是一条独立的 `s` 条目，名字就是原 `.py` 文件名，它不在 PYZ 里，别在 PYZ 的 TOC 里找。

```python
import struct, sys

COOKIE = b'MEI\x0c\x0b\x0a\x0b\x0e'
data = open(sys.argv[1], 'rb').read()
pos = data.rfind(COOKIE)
magic, pkglen, tocpos, toclen, pyvers = struct.unpack('!8sIIII', data[pos:pos + 24])
start = pos - pkglen                      # 归档起点
print('pyvers=%d pylib=%s' % (pyvers, data[pos + 24:pos + 88].rstrip(b'\0')))

p, end = start + tocpos, start + tocpos + toclen
while p < end:
    entrylen, off, dlen, ulen, flag = struct.unpack('!IIIII', data[p:p + 20])
    tcode = chr(data[p + 20])
    name = data[p + 21:p + entrylen].split(b'\0')[0].decode('utf-8', 'replace')
    print('%-2s %-42s off=%-8d dlen=%-8d ulen=%-8d flag=%#x' %
          (tcode, name, off, dlen, ulen, flag))
    p += entrylen
```

### PYZ 归档与 pyc 版本对齐

- PYZ 头是 `PYZ\0` + 4 字节 pyc magic + 4 字节 TOC 偏移（大端），随后是 marshal 序列化的 TOC 字典。
- PYZ 的 TOC 是 `{模块名: (typecode, 位置, 长度)}`，typecode 为 `z` 表示 zlib 压缩，`s`/`m` 表示原样存放。
- 每个模块的内容是一个 marshal 过的 code object，缺的正是 pyc 的 16 字节头，所以必须补头才能交给反编译器。
- Python 3.7+ 的 pyc 头是 16 字节：magic(4) + flags(4) + mtime(4) + source_size(4)；3.3–3.6 是 12 字节；3.2 及以前是 8 字节。
- magic 与版本的对应：3.8 = `550d0d0a`、3.9 = `610d0d0a`、3.10 = `6f0d0d0a`、3.11 = `a70d0d0a`、3.12 = `cb0d0d0a`。
- 不确定版本时用 `importlib.util.MAGIC_NUMBER` 现取，或用 `importlib.util.source_hash` 判断 3.7+ 的 hash-based pyc。
- PYZ 头里的 magic 是整包统一的，因此“补头”时直接用 PYZ 头那 4 字节，不必逐模块猜。
- 若 magic 与反编译器支持范围不符，反编译器会报 `bad magic` 或直接段错误；先对齐版本再谈反编译。
- 3.7+ 的 `flags` 字段若第 0 位为 1 表示 hash-based pyc，此时 mtime/size 字段语义变化，但 PyInstaller 产物通常是 0。
- 手工解一个模块的最小流程：`marshal.loads(zlib.decompress(chunk))` 得到 code object，再 `dis.dis` 看字节码。

### onefile 与 onedir 的运行时差异

- onefile 的 bootloader 在运行时把条目释放到临时目录：Linux `/tmp/_MEIxxxxxx`，Windows `%TEMP%\_MEIxxxxxx`。
- 释放目录通过 `sys._MEIPASS` 暴露给 Python 层，反编译结果里所有资源路径都基于它。
- `--runtime-tmpdir` 可固定解包父目录；不给定时遵循 `TMPDIR`/`%TEMP%`，所以把 `TMPDIR` 指到受控目录即可稳定抓取。
- 抓取手段优先级：`strace -f -e trace=openat` > `inotifywait -m` > 直接 `ls /tmp` 轮询；进程退出会删目录，必须边跑边抓。
- onedir（6.x）把依赖放进 `_internal/`，`PYZ-00.pyz`、`base_library.zip`、`.so`/`.pyd` 都在里面，无需解包即可反编译。
- `base_library.zip` 是标准库的精简副本，里面常带 `encodings`、`codecs` 等，不属于题目逻辑。
- onefile 的父进程只负责解包与 `exec`，子进程才跑 Python；调试时挂错进程会看不到任何 Python 栈。
- 可以用 `PYINSTALLER_RESET_ENVIRONMENT` 之类的环境变量干扰引导逻辑，但 CTF 里更常用的是直接把解包目录复制走再分析。

### 反编译工具链与适用边界

- `uncompyle6` 支持到 3.8，`decompyle3` 面向 3.7–3.8，两者对 3.9+ 的新指令（`LOAD_METHOD`、`CALL_FUNCTION_EX` 变体）会失败。
- `pycdc`（C++ 实现，含 `pycdas` 反汇编器）对 3.9–3.11 覆盖较好，3.12+ 的新异常表与自适应指令常导致输出残缺。
- 3.12 起字节码带异常表（`co_exceptiontable`）与内联缓存，旧工具解析栈深度会错位，优先用 `dis` 手工读。
- 兜底方案：`dis.dis(code)` + `co_consts`/`co_names` 逐段读，虽然慢但对任意版本都成立。
- `xdis` 提供跨版本反汇编与 magic 处理，写自动化脚本时比 `dis` 更稳。
- 反编译失败不等于无解：先 `dis` 看 `co_consts` 里的常量，CTF 的 flag 校验常量往往直接躺在里面。
- 对 3.7 的 pyc，`uncompyle6` 的 `-o` 输出目录参数比 stdout 更可靠（stdout 截断时容易丢函数）。
- 反编译出的源码要做“语法修补”：`LOAD_CONST None` 的隐式 return、`try/except` 的异常表映射常被工具漏掉。

### 加密 PYZ 与运行时 hook

- 旧版 PyInstaller（≤5.x）支持 `--key`：PYZ 条目用 AES 加密，key 由 PyInstaller 生成并存在 `pyimod00_crypto_key` 模块里。
- 解密所需材料：`pyimod00_crypto_key` 的 `key` 变量（16 字节）+ 条目被加密标志；算法是 AES-CBC，细节以对应版本 `PyInstaller/archive/writers.py` 为准。
- PyInstaller 6.x 已移除 `--key`，遇到真正加密的 PYZ 基本是 4.x/5.x 产物，先 `strings` 找 `pyimod00_crypto_key` 确认。
- 另一种“加密”是作者自己的：入口脚本里 `exec(base64.b64decode(...))` 或 `marshal.loads(xor(...))`，与 PyInstaller 无关。
- 运行时 hook 顺序：bootloader → `pyimod0x_*` 引导模块 → `pyi_rth_*` → 入口脚本；`pyi_rth_*` 是作者可插手的点。
- `--runtime-hook` 注入的脚本会出现在归档里，反编译时先审它，恶意/校验逻辑常藏在这里。
- 想在不改文件的情况下观察导入：用 `PYTHONVERBOSE=1` 无效（bootloader 自己管导入），改为 hook `sys.meta_path` 或 patch `pyimod02_importers`。
- 若 PYZ 被替换成空壳，程序会在导入阶段崩溃——用 `strace` 看它读了哪个文件，反推被裁剪的模块。

### CTF 常见出题形态

- 形态一：`main.py` 里 `if flag == "..."`，反编译入口脚本即可，PYZ 都不用解。
- 形态二：校验逻辑在 `check.py` + `Crypto.Cipher`，PYZ 解出后按模块名找，注意 `pycryptodome` 也在归档里。
- 形态三：`marshal` 双层嵌套，`co_consts` 里存着第二段字节码，需递归 `marshal.loads`。
- 形态四：flag 被拆成多段常量在多个模块里拼装，反编译后按 import 关系串起来。
- 形态五：改过 magic 或加了自校验（比对文件大小/哈希），pyinstxtractor 报错时先看它打印的 TOC 是否完整。
- 形态六：onefile + 反调试（`IsDebuggerPresent`），静态解包不受影响，动态抓临时目录会被拦。
- 目标通常是“一段可打印 ASCII”，先在 `co_consts` 里搜长度 20–64 的字符串，命中率很高。
- 形态七：校验逻辑被塞进 `pyi_rth_*` 运行时 hook，入口脚本看起来很干净，必须额外反编译 hook 才能看到比较。

## 攻击链与解题流程

### Step 1 确认是 PyInstaller 并定位归档

**目的**：拿到归档起点、TOC 偏移、Python 版本三件事，后面的所有步骤都依赖它。
**命令**：`python3 -c "d=open('target','rb').read();print(hex(d.rfind(b'MEI\x0c\x0b\x0a\x0b\x0e')))"; xxd -s -88 -l 88 target`
**失败分支**：若搜不到 magic，改用 `binwalk target` 看尾部是否有非 PE 数据；若 magic 出现多次，取最靠后的一个；若长度不足 88 字节，说明文件被截断，改用 `pyi-archive_viewer` 的宽松模式。

### Step 2 解包 CArchive

**目的**：把 TOC 里的每个条目落盘，得到入口脚本、PYZ、扩展模块。
**命令**：`python3 pyinstxtractor.py target`，输出目录 `target_extracted/`；或 `pyi-archive_viewer target` 后按 `X` 逐条导出。
**失败分支**：若 pyinstxtractor 报 `Unknown pyc magic`，用自写脚本按 Step 1 的 `pyvers` 手工补 16 字节头；若条目名乱码，说明 `entrylen` 读错，改回大端并检查步进。

### Step 3 解 PYZ 并补 pyc 头

**目的**：把模块级 code object 变成可反编译的 `.pyc`。
**命令**：`cd target_extracted && python3 pyinstxtractor.py` 已在内部完成；手工路线是读 `PYZ\0` 头、取 magic、对每条 `zlib.decompress` 后写 `<magic> + b'\0'*12 + marshal_bytes`。
**失败分支**：若 zlib 解压报错，说明该条不是压缩（typecode 为 `s`），直接原样写；若反编译仍报 `bad magic`，用 `importlib.util.MAGIC_NUMBER` 对目标版本再核一次。

### Step 4 反编译并锁定校验逻辑

**目的**：得到可读 Python，找到输入点与比较点。
**命令**：`pycdc target_extracted/main.pyc > main.py`；或 `uncompyle6 -o out main.pyc`；失败时 `python3 -c "import dis,marshal;dis.dis(marshal.loads(open('main.pyc','rb').read()[16:]))"`
**失败分支**：若反编译输出残缺，直接在 `dis` 输出里搜 `COMPARE_OP` 与 `LOAD_CONST`，把常量与比较指令对上；若代码里有 `exec`，dump 其参数字节后从 Step 3 重跑。

### Step 5 构造输入并验证

**目的**：把还原出的校验条件转成输入，在真实程序上确认。
**命令**：`printf '%s' "$CAND" | ./target; echo $?`；onefile 建议用解包目录里的等价环境复跑，排除引导器干扰。
**失败分支**：若本地通过远程失败，检查换行与末尾填充、以及是否依赖 `sys._MEIPASS` 下的资源文件；若程序读文件而非 stdin，按 `co_consts` 里的文件名在解包目录里找。

## 常见变体与绕过

- **onedir 6.x 布局**：依赖在 `_internal/`；判据是目录里有 `base_library.zip` 与 `PYZ-00.pyz`，直接反编译，无需解包。
- **自定义 magic**：作者改了 pyc 头；判据是 `xxd` 前 4 字节不是已知 magic，按 PYZ 头那 4 字节覆盖回去。
- **PYZ 换名**：归档叫 `PYZ-01.pyz` 或随机名；判据是 TOC 里 typecode 为 `z` 的条目名不固定，按 typecode 找而不是按名字。
- **双层 marshal**：`co_consts` 里嵌第二段字节码；判据是常量是 `bytes` 且被 `marshal.loads` 引用，递归解。
- **base64 + exec**：入口脚本先解码再执行；判据是 `co_names` 含 `b64decode` 且有 `EXEC_STMT`/`exec`。
- **加密 PYZ（旧版 --key）**：条目是 AES 密文；判据是存在 `pyimod00_crypto_key` 且 zlib 解压失败。
- **运行时 hook 注入**：`pyi_rth_*` 里改了 `sys.path` 或做了反调试；判据是归档里多出 `pyi_rth_custom`，先反编译它。
- **裁剪标准库**：`--noinclude-*` 导致部分模块缺失；判据是导入阶段 `ImportError`，按报错模块名确认裁剪范围。
- **onefile + 反调试**：检测父进程/调试器；判据是静态解包正常、动态抓目录被拒，改用离线解包。
- **UPX 外壳套 PyInstaller**：先脱 UPX 再找 MEI；判据是节名含 `UPX0`/`UPX1` 且入口是解压桩。

## 工具与脚本模板

- `pyinstxtractor.py` —— 事实标准解包器，一条命令出目录，自动补 pyc 头；新版本 Python 需用社区维护分支。
- `pyi-archive_viewer` —— 随 PyInstaller 安装，交互式浏览/导出条目，适合只取单个文件。
- `pycdc` / `pycdas` —— 3.9–3.11 的首选反编译器与反汇编器，`pycdas` 在反编译失败时看原始字节码。
- `uncompyle6` —— 3.8 及以下最稳，`-o dir` 输出到目录避免 stdout 截断。
- `decompyle3` —— 3.7/3.8 专用分支，与 uncompyle6 互补。
- `xdis` —— 跨版本反汇编库，脚本化处理多版本 magic 时必备。
- `python -m dis` / `dis.dis` —— 任意版本兜底，直接读 `co_consts`/`co_names`。
- `xxd -s -88 -l 88` —— 看 cookie 的最快方式，比写脚本快。
- `binwalk` —— 对未知壳/附加数据做粗定位，确认尾部确实有归档。
- `strace -f -e trace=openat` —— onefile 解包目录与真实文件清单的唯一可靠来源。
- `inotifywait -m -r /tmp` —— 边跑边抓 `_MEI*` 目录，适合进程秒退的场景。
- `strings -a -n 6 | grep -E 'pyi_rth|PYZ|_MEI'` —— 版本与 hook 列表的快速判定。
- `file`/`ldd`/`readelf -h` —— 判断是否静态链 CPython、是否被 UPX 套壳。

```python
#!/usr/bin/env python3
# 依赖：标准库。用途：解析 CArchive 的 TOC，并按 PYZ 头补 16 字节 pyc 头导出模块。
import struct, sys, zlib
COOKIE = b'MEI\x0c\x0b\x0a\x0b\x0e'                  # 尾部魔数
data = open(sys.argv[1], 'rb').read()
pos = data.rfind(COOKIE)
_, pkglen, tocpos, toclen, pyvers = struct.unpack('!8sIIII', data[pos:pos+24])
start = pos - pkglen                                 # CArchive 起点
p, end, entries = start + tocpos, start + tocpos + toclen, {}
while p < end:
    entrylen, off, dlen, ulen, flag = struct.unpack('!IIIII', data[p:p+20])
    name = data[p+21:p+entrylen].split(b'\0')[0].decode('utf-8', 'replace')
    entries[name] = (chr(data[p+20]), start + off, dlen, ulen)
    p += entrylen
pyz = next(v for k, v in entries.items() if k.endswith('.pyz'))
magic = data[pyz[1]+4:pyz[1]+8]                      # PYZ\0 之后 4 字节即 magic
for name, (tcode, off, dlen, ulen) in sorted(entries.items()):
    if tcode not in 'mMs' or name.endswith('.pyz'):
        continue
    blob = data[off:off+dlen]
    blob = zlib.decompress(blob) if ulen != dlen else blob
    open(name.split('/')[-1] + '.pyc', 'wb').write(magic + b'\0'*12 + blob)
print('pyvers=%d entries=%d' % (pyvers, len(entries)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `rfind` 找不到 MEI，但文件确实能跑 | 被 UPX/自解压壳包裹，cookie 在压缩流里 | 先脱壳（`upx -d`）或动态抓解包目录 |
| pyinstxtractor 报 `Unknown magic` | 目标 Python 版本比脚本内置表新 | 用 `importlib.util.MAGIC_NUMBER` 或版本表手动补 16 字节 |
| 解出的 pyc 反编译报 `bad magic` | 补头用了错误版本，或只补了 4 字节 | 补满 16 字节（magic+flags+mtime+size），magic 取 PYZ 头 |
| 反编译输出残缺/函数丢失 | 3.12+ 异常表与新指令不被支持 | 改用 `dis` + `co_consts` 手工读，或换 pycdc 新版 |
| 运行时 `/tmp/_MEI*` 一闪过就没了 | 进程退出即清理 | `TMPDIR=./x` + `inotifywait` 或 `strace` 同步抓 |
| TOC 步进后立刻越界 | `entrylen` 用了小端，或没按条目长度步进 | 全部大端；步进用 `p += entrylen` |
| 找不到入口脚本 | 入口是 CArchive 里的 `s` 条目，不在 PYZ | 按 TOC 全表找 `.py`/无扩展名的脚本条目 |
| 解出的模块导入即崩 | 标准库被 `--noinclude-*` 裁剪 | 按报错模块名补文件，或直接静态读逻辑不运行 |

- 验证：解析出的条目数 × 平均长度与 `lengthofPackage` 数量级一致，且最后一条恰好走到 `toclen` 末尾，才算 TOC 解析正确。
- 验证：PYZ 头 4 字节 magic 与目标版本一致，且解出的 code object 能被同版本 `marshal.loads` 读入。
- 验证：入口脚本 `.pyc` 的大小与 TOC 的 `ulen` 相等（补头后应恰好差 16 字节）。
- 验证：反编译结果与 `dis` 输出的常量集合一致，否则说明反编译丢了分支。
- 验证：构造的输入在真实程序上退出码为 0 且打印成功文案，才算解题成立。

## 进阶方向

- 写一个纯 Python 的 CArchive+PYZ 递归导出器，覆盖 4.x–6.x 三种 cookie 变体，并与 pyinstxtractor 结果做逐字节比对。
- 对 3.12+ 的 `co_exceptiontable` 做手工解析，验证旧反编译器在哪些指令上开始栈错位。
- 用 `marshal` 的 code object 重建工具（`code.replace`）做“改一个常量再打包”，验证只读分析的可复现性。
- 统计 200 个样本的 typecode 分布，给出“哪些条目根本不用解”的剪枝规则。
- 研究 `--key` 时代 AES 的 padding 与 IV 生成，写一个只依赖 `pycryptodome` 的解密脚本。
- 对 onefile 的 bootloader 做 patch，让它在解包后暂停（`getchar`），得到稳定的动态分析时机。
- 把 `pyi_rth_*` 的行为做成检查清单，验证“恶意 runtime hook”的常见落点。

## 参考来源

- PyInstaller 官方文档：https://pyinstaller.org/en/stable/ （访问于 2026-12-13）
- PyInstaller 仓库：https://github.com/pyinstaller/pyinstaller （访问于 2026-12-13）
- pyinstxtractor：https://github.com/extremecoders-re/pyinstxtractor （访问于 2026-12-13）
- pycdc / pycdas：https://github.com/zrax/pycdc （访问于 2026-12-13）
- decompyle 构建集：https://github.com/extremecoders-re/decompyle-builds （访问于 2026-12-13）
- CPython marshal 文档：https://docs.python.org/3/library/marshal.html （访问于 2026-12-13）
- CPython dis 文档：https://docs.python.org/3/library/dis.html （访问于 2026-12-13）
- CPython importlib 文档：https://docs.python.org/3/library/importlib.html （访问于 2026-12-13）
- CPython code object C 结构：https://docs.python.org/3/c-api/code.html （访问于 2026-12-13）
