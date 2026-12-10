---
title: "CTF Reverse - Qt 与 QML 应用：qrc 资源、信号槽与 JS 逻辑"
categories: ["reverse"]
topics:
  - "qrc 与 rcc 资源打包"
  - "MOC 元对象与信号槽"
  - "QML/JS 逻辑还原"
  - "Qt 版本与工具链判据"
signals:
  - "二进制里出现 `qrc:/` 或 Qt 相关字符串"
  - "有 .qml/.js 被编进 exe"
  - "符号里有 `qt_metacall`/`QMetaObject`/`QQmlEngine`"
  - "题面是桌面 GUI 程序且逻辑不在主函数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Qt 与 QML 应用：qrc 资源、信号槽与 JS 逻辑

> **适用版本**：Qt 5.12–5.15 与 Qt 6.2–6.8（rcc 资源布局、MOC 修订号、QML 缓存头随大版本变化，跨版本需实测）；动态链接与静态链接形态都覆盖
> **最后更新**：2026-12-10
> **覆盖**：Qt 程序结构、qrc/rcc 三张表与反解、MOC 元对象布局、信号槽派发、QML/JS 逻辑还原、版本与工具链判据、CTF 载体与三步流程
> **参考**：Qt 官方文档（Resource System、rcc、Meta-Object System、QML Applications）、qt/qtbase 源码、Ghidra 官方站点

**与既有文章的分工**：本文只讲 Qt 框架特有的载体——qrc 资源、MOC 元对象与 QML 引擎；通用的反汇编阅读、函数与结构体恢复交给 `reverse-static-analysis.md`，需要把校验路径符号化求解时接 `reverse-symbolic-triton-miasm.md`。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Qt 题的难点通常不在算法，而在"逻辑被藏在框架的哪个容器里"。先用五个信号定位容器，再决定先解资源还是先读槽函数，能省掉大量在 `.text` 里乱翻的时间。

**信号一：`qrc:/` 与资源路径串**：`strings` 里出现 `qrc:/`、`:/prefix/` 或成片的 `.qml`/`.js`/`.png` 文件名，说明资源已被 rcc 编进二进制。此时第一优先级是找 `qt_resource_struct`，而不是读主函数。

**信号二：Qt 导入与库名**：导入表里有 `Qt5Core.dll`、`Qt6Core.dll`、`libQt5Core.so.5` 之一，或静态链接程序里出现 `QMetaObject`、`QArrayData`、`qt_version_tag` 等符号，即可确认框架与大致版本。

**信号三：MOC 元对象符号**：出现 `qt_metacall`、`qt_static_metacall`、`staticMetaObject`、`QMetaObject::activate`，说明这是带 QObject 的 C++ 侧程序，可直接用元对象当锚点做类名恢复。

**信号四：QML 引擎符号**：出现 `QQmlEngine`、`QQmlApplicationEngine`、`QQmlComponent`、`qmlRegisterType`、`.qmlc` 或 `qmldir` 串，说明主逻辑可能在 QML/JS 里，应优先抽 `main.qml` 而不是追 C++ 调用链。

**信号五：GUI 主函数是空壳**：`WinMain`/`wWinMain`/`qtmain` 里只有 `QApplication` 构造与 `exec()`，校验逻辑既不在 `main` 也不在按钮回调的浅层，说明逻辑在槽、`QValidator` 子类或 QML 里，按信号三、四分流。

Triage 决策（按序命中即停）：

1. 有 `qrc:/` 且同时有 QML 引擎符号：走 QML 主逻辑线，先解 rcc 再读 JS（见知识点 4、6）。
2. 只有 `QMetaObject`/`qt_metacall`、没有 QML 符号：纯 Widgets 程序，走元对象 + 信号槽线（见知识点 2、3）。
3. 资源节点带压缩标志：先按知识点 1 的偏移读出 zlib 流并 inflate，再谈内容。
4. 只有 `Qt5Core.dll` 导入、符号极少：可能是插件式或延迟加载，先查导出表与 `plugins/`、`qml/` 目录。
5. 静态链接且符号全被剥离：先做签名恢复（知识点 5），再回到第 1 条重新判断。

---

## 核心知识点

### 1. qrc/rcc：三张表与 `:/prefix/file` 路径编码

`.qrc` 是 XML 清单，`<file alias="...">real/path</file>` 决定资源在包内的名字，`<qresource prefix="...">` 决定目录前缀。rcc 把它编译成 C++ 数组，或加 `--binary` 生成 `.rcc`。链接后的程序里固定出现三张表：`qt_resource_data`（所有文件内容顺序拼接）、`qt_resource_name`（UTF-16 名称表）、`qt_resource_struct`（目录树，Qt5/Qt6 的前 16 字节依次是 version、tree、data、name 四个偏移，长度与层级由树节点自描述）。运行期路径写成 `:/prefix/file`，冒号是 QResource 的 scheme 而不是盘符。反解入口两条：搜 `qresource`/`qrc:` 串做侧写，或直接找 `qt_resource_struct` 符号按树走；`.rcc` 与内嵌数组同构，可先用 `rcc --binary` 复现一份做对照。

路径编码还有一个坑：`<file>` 不给 `alias` 时取文件名，`<qresource prefix>` 会层层拼接，抽出来的目录树必须按 prefix 还原，否则 QML 里的相对 `import` 会断。

```python
import struct
blob = open("app.rcc", "rb").read()
ver, tree_off, data_off, name_off = struct.unpack(">IIII", blob[:16])
print("version", ver, "tree", tree_off, "data", data_off, "name", name_off)
# 树节点自 tree_off 起：name 偏移(4) + flags(2) + 子节点数(4) + 子节点偏移(4)
# 目录节点递归下降；文件节点再按 data_off + 偏移取内容，压缩资源先 zlib.decompress
```

失败分支：只用 8-bit `strings` 搜 `qrc:/` 会一条都搜不到——Qt 路径以 UTF-16 存放，必须 `strings -el` 或直接读 `qt_resource_name`。

### 2. MOC 元对象：`d.stringdata` 与 `qt_metacall`

moc 为每个 QObject 子类生成 `staticMetaObject`（类型 `QMetaObject`），其 `d` 结构依次是 `superdata`（父类元对象指针）、`stringdata`（u32 数组）、`data`（u16 数组）、`static_metacall`、`relatedMetaObjects`、`extradata`。`stringdata` 头部是 revision 与类名偏移，随后是 classinfo、methods、properties、enums、constructors 五组的"数量 + 偏移"；`data` 里是每个方法的参数个数、参数类型索引与 flags。`qt_metacall(call, id, argv)` 是统一入口：`call=0` 按索引调用方法，`call=1..8` 读写与查询属性，`call=10` 按名字查方法索引，`call=11` 注册方法。识别价值在于 `staticMetaObject` 是天然的"类名锚点"，stripped 程序里靠它给 QWidget 子类批量命名。

实战做法：先从 `qt_metacall` 的 xref 反向找 `staticMetaObject`，再顺着 `d.superdata` 把继承链打印成树；类名恢复后，`QWidget` 子类的构造函数会自然浮现。

```python
import struct
def moc_name(blob, sd):
    rev, off = struct.unpack_from("<II", blob, sd)       # 偏移相对 stringdata 基址
    n = struct.unpack_from("<I", blob, sd + off)[0]      # 名称长度前缀，按版本核对
    name = blob[sd + off + 4: sd + off + 4 + n * 2].decode("utf-16-le")
    return rev, name      # rev 7/8 多为 Qt5，9/10 多为 Qt6；顺 superdata 串出继承链
```

失败分支：`stringdata` 里的偏移相对该数组基址而非文件偏移，直接当绝对地址解码只会得到乱码；先把 `d.stringdata` 指针换算到模块基址。

### 3. 信号槽：两种 `connect` 与 `activate` 断点

老式 `connect(btn, SIGNAL(clicked()), this, SLOT(check()))` 走字符串签名，编译后签名表留在元对象里；新式 `connect(btn, &QPushButton::clicked, this, &Widget::check)` 走成员函数指针模板，落到 `QObject::connectImpl` 与 `QtPrivate::FunctionPointer`。派发点唯一：信号触发时进入 `QMetaObject::activate(sender, m, local_signal_index, argv)`，它遍历 `sender->d_ptr` 上的连接表，直连当场调槽，跨线程则包成 `QMetaCallEvent` 投递给事件循环。断在 `activate` 入口能一次看全所有槽：`local_signal_index` 指出是哪个信号，接收者链就在连接表里，逐个取 `receiver` 的 `metaObject()->className()` 即可。注意新式 `connect` 不经过字符串，搜不到 `SIGNAL(` 不代表没有信号槽。

命中验证：连接表里应同时看到 sender 的信号索引与 receiver 的槽索引，且 `local_signal_index` 与按钮点击一一对应；只剩一条时，多半断在了没带 `argv` 的重载上。

```gdb
# SysV x64 实参：rdi=sender, rsi=&metaObject, rdx=signal_index, rcx=argv
b QMetaObject::activate
commands
  silent
  printf "signal idx=%d sender=%p\n", $rdx, $rdi
  bt 4
  continue
end
```

失败分支：优化版可能把 `activate` 内联或把槽内联进调用点，断点只命中一次甚至不命中；改用 `rbreak` 铺开，或在 `QObject::connectImpl` 上先记录 sender/receiver/信号索引对。

### 4. QML/JS：`QQmlEngine` 与 `.qmlc` 缓存

Qt Quick 程序的主逻辑常不在 C++：`QQmlApplicationEngine::load(QUrl("qrc:/main.qml"))` 或 `QQmlComponent` 从 qrc 取组件，校验函数写成 QML 里的 JS `function`。`.qmlc`/`.jsc` 是 QV4 编译单元缓存，文件头由固定魔数、编译单元版本与源文件哈希/时间戳组成；版本或哈希对不上时引擎会回退重新编译源码，因此缓存可以跳过，优先拿 `.qml` 源。单跑步骤：把 qrc 里的 `.qml`、`.js`、`qmldir` 按原目录树还原到磁盘，Qt5 用 `qmlscene main.qml`，Qt6 用 `qml main.qml`，缺模块时用 `QML2_IMPORT_PATH` 指向 Qt 安装目录下的 `qml/`。只有 `.qmlc` 时，先 `xxd -l 16` 看头部魔数，再与所查版本 `qv4compileddata_p.h` 里的 `Magic` 常量比对，决定解字节码还是另找源码。

`.qmlc` 与源码并存时不要先啃字节码：源文件哈希对得上说明缓存还在生效，直接读 `.qml` 更省事。

```bash
# 1) 已拿到 .rcc 或从二进制抠出 qt_resource_data 后，按目录树解包
python rcc_extract.py app.rcc out/
# 2) 落盘后单跑，QML 的 console.log 会直接打到终端
cd out && qmlscene main.qml        # Qt5
qml main.qml                        # Qt6
# 3) 缺 QtQuick 模块时补导入路径
export QML2_IMPORT_PATH=/opt/Qt/5.15.2/gcc_64/qml
```

失败分支：`qmlscene` 报 `module "QtQuick" is not installed` 不是脚本写错，而是运行环境缺 Qt Quick 模块；换同版本 Qt 安装，或只静态阅读 JS 而不强求跑起来。

### 5. 版本与工具链：`QT_VERSION_STR`、DLL 与编译器痕迹

版本判据分三层：`QT_VERSION_STR` 是编译期字符串常量，通常以 `5.15.2` 这类明文留在 `.rdata`；导入表里 `Qt5Core.dll`/`Qt6Core.dll` 直接给出大版本；静态链接时找 `qt_version_tag`（Qt5 用它做链接期版本唯一性检查）与成片的 `QMetaObject`、`QArrayData` 符号。编译器痕迹：MinGW 带 `libgcc_s_seh-1.dll`、`libstdc++-6.dll`、`.gcc_except_table`、`__gxx_personality_seh0`；MSVC 带 `__CxxFrameHandler3/4`、`vcruntime140`、`.pdata`/`.xdata` 异常表以及 CodeView 调试目录里的 PDB 路径串。据此选签名库：IDA 的 FLIRT 与 Ghidra 的 Function ID 都必须版本、编译器双匹配，Qt5 与 Qt6 的 `QMetaObject` 布局不同，套错会让 `qt_metacall` 系列全部标错。版本不明时按"版本串 → 导入 DLL 名 → 元对象 revision"的顺序交叉确认。

```bash
# 1) 明文版本串（QT_VERSION_STR）
strings -a -n 5 app.exe | grep -E '^(5|6)\.[0-9]+\.[0-9]+$' | sort -u
# 2) 动态链接的大版本
objdump -p app.exe | grep -i 'DLL Name:.*Qt'
# 3) 静态链接：版本锚与元对象符号
nm -C app.exe 2>/dev/null | grep -m5 -E 'qt_version_tag|QMetaObject::'
```

失败分支：版本串被裁掉时不要硬套最新签名；从任一 `staticMetaObject.d.stringdata[0]` 的 revision 反推（7/8 多为 Qt5，9/10 多为 Qt6），再决定用哪套签名。

### 6. CTF 载体：先解 rcc、再读 qml、最后跟槽

flag 校验集中在三处：QML 里的 JS 校验函数（常见 `function checkFlag(s)`）、`QValidator` 子类的 `validate()`（返回 `Acceptable`/`Intermediate`/`Invalid`）、C++ 槽 `onCheckClicked()` 里的比较。三步流程固定：先解 rcc 拿到 `main.qml` 与 `*.js`；再读 QML 里的 JS，多数题在此就能逆出算法；最后回 C++ 侧跟 `checkFlag` 槽验证边界（长度、字符集、异或密钥、编码转换）。顺序不能反：C++ 侧常常只是把输入转成 QString 再交给 JS，先读汇编会绕远路。下面是一段 rcc 解包骨架，头 16 字节固定，树节点布局逐版本微调，先打印再修正。

```python
import struct, sys
blob = open(sys.argv[1], "rb").read()
ver, tree, data, name = struct.unpack(">IIII", blob[:16])
def qstr(o):                                  # 名称区：u32 长度 + UTF-16BE 字符
    n = struct.unpack_from(">I", blob, o)[0]
    return blob[o + 4: o + 4 + n * 2].decode("utf-16-be", "replace")
print(ver, tree, data, name, qstr(name + 2) if name else "")
# 树节点：name 偏移(4)+flags(2)+子节点数(4)+子节点偏移(4)；压缩位要 inflate
```

失败分支：`.rcc` 被二次加密或换过自定义头时，16 字节头解不出合理偏移；此时回到二进制里按 `qt_resource_struct` 符号或 `qrc:/` 串定位，别在错误的头上继续解析。

---

## 攻击链与解题流程

下面五步在真实题目里通常 20–40 分钟走完。每步先给可直接执行的命令，再给命中失败时的替代路径，避免在错误分支上深挖。

### Step 1：指纹与版本

**目的**：确定 Qt 大版本、链接形态、是否带 QML，据此决定走资源线还是槽函数线。
**命令**：`file ./chall`、`objdump -p ./chall | grep -i qt`、`strings -a ./chall | grep -E 'qrc:/|QQml|qt_metacall'`。
**失败分支**：静态链接且符号剥离时三条都可能空手，改查 `QMetaObject` 特征字节与 `qt_version_tag`，或直接看 `.rdata` 里成片的 UTF-16 路径。

### Step 2：抽资源

**目的**：把 qrc 内容落盘，优先拿 `.qml`、`.js` 与 `.qrc` 清单。
**命令**：有 `.qrc` 时先 `rcc --binary app.qrc -o app.rcc` 复现布局，再用知识点 6 的骨架解析；无源码时靠 `qt_resource_struct` 符号或 `qrc:/` 串定位。
**失败分支**：资源被 `-compress` 压过时节点 flags 带压缩位，切分前先 `zlib.decompress`，否则长度字段全是乱的。

### Step 3：读 QML/JS

**目的**：还原 flag 校验算法，大部分题到此结束。
**命令**：`qmlscene main.qml` 单跑，或直接在 JS 里插 `console.log` 打印中间值；注意 `import` 的自定义模块路径。
**失败分支**：`import MyMod 1.0` 这类自定义模块缺失时单跑必失败，此时只静态读 JS，不要花时间补环境。

### Step 4：跟 C++ 侧槽

**目的**：确认 QML 传进来的字符串在 C++ 侧是否又做了变换（trim、大小写、编码）。
**命令**：断 `QMetaObject::activate` 看信号索引，再断 `checkFlag` 槽；`QString` 内容看 `d->data()` 的 UTF-16。
**失败分支**：槽被内联时断不到，改在 `QObject::connectImpl` 记录连接对，或在 `QString::compare`、`memcmp` 上下条件断点。

### Step 5：复算与验证

**目的**：用脚本重放算法得到唯一 flag，并回到 GUI 输入验证。
**命令**：把 JS 逻辑翻成 Python，对字符集与长度做约束求解；空格、中文、emoji 等边界字符单独测。
**失败分支**：脚本解出多解说明约束没抓全，回 QML 找二次校验（定时器、二次点击、`Component.onCompleted`）。

---

## 常见变体与绕过

- **老版本 rcc 布局**：Qt4 早期版本或第三方打包器生成的资源头字段顺序可能不同，16 字节头解不合理时对照对应版本 rcc 源码再调。
- **压缩资源**：`rcc -compress` 后节点带压缩位，数据是 zlib 流，先 inflate 再按长度切分。
- **QML 预编译成 `.qmlc`**：源码不随包发布时，从缓存头取编译单元版本，解 QV4 字节码或找同版本源码比对。
- **静态链接 + LTO**：`QMetaObject` 还在但函数体被内联合并，只能靠元对象字符串与信号索引定位逻辑。
- **PySide/PyQt 打包**：外层是 Python 解释器，Qt 只是渲染层，先解 PyInstaller 再回到本文流程。
- **商业壳或 VMProtect**：先脱壳再谈 qrc，壳内直接扫资源串基本无效。

---

## 工具与脚本模板

下面三段可直接复制，分别解决"运行中取资源、静态核对 qrc、抽出 qml 单跑"，路径按题目替换。

第一段：运行时从内存 dump 三张表。符号未剥离时最省事，也能绕开静态加密。

    gdb -p $(pidof app) -batch \
      -ex 'dump binary memory /tmp/rdata &qt_resource_data &qt_resource_data+0x200000' \
      -ex 'dump binary memory /tmp/rstruct &qt_resource_struct &qt_resource_struct+0x20000'

`-p` 附着进程；`dump binary memory` 的起止地址按 `p sizeof(qt_resource_data)` 的实际大小调整，多 dump 一段比截断安全。

第二段：rcc 复现与清单核对。用于确认 `<file alias>` 与真实路径的映射。

    rcc --binary app.qrc -o app.rcc   # 生成二进制资源，布局与内嵌数组一致
    rcc --list app.qrc                # 只打印清单，不做编译

`--binary` 输出 `.rcc` 而非 C++ 源码；`-o` 指定输出文件；`--list` 便于逐条核对别名。

第三段：抽 qml 并单跑。用于把 QML 从 qrc 里拎出来调试。

    strings -el app.exe | grep -E '^qrc:/|\.qml$|\.js$' | sort -u
    python rcc_extract.py app.rcc out/ && qmlscene out/main.qml

`-el` 按 UTF-16LE 解码（Qt 路径是宽字符）；`rcc_extract.py` 用知识点 6 的骨架改写；`qmlscene` 属 Qt5，Qt6 换成 `qml`。

---

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 用 8-bit `strings` 找 `qrc:/` | 一条都搜不到 | Qt 路径是 UTF-16，改用 `strings -el` 或读名字表 |
| 把 `qt_resource_struct` 前 16 字节当树节点 | 偏移全是垃圾 | 前 16 字节是 version/tree/data/name 四个偏移 |
| 断在 `activate` 返回处看信号索引 | 值已被覆盖 | 在函数入口读 `rdx`（SysV x64） |
| 直接 `qmlscene` 跑抽出的 qml | 报 module not installed | 设 `QML2_IMPORT_PATH`，或只静态读 JS |
| 版本未知就套 FLIRT 签名 | 函数名全错、`qt_metacall` 标错 | 先按版本串与元对象 revision 定版本 |
| 把 `.qmlc` 当源码读 | 全是二进制 | 它是 QV4 编译单元，先看头部魔数与版本 |

---

## 进阶方向

- **QV4 字节码还原**：`.qmlc` 的编译单元含常量表与指令流，逆出 JS 语义后可脱离 Qt 运行环境复算。
- **元对象自动重建**：写 IDA/Ghidra 插件遍历 `staticMetaObject`，批量恢复类名、方法名与信号索引，把 Widgets 程序还原到接近源码的结构。
- **自建 FLIRT 签名**：用同版本 Qt 静态库编一个样本，以 `flair`/Function ID 生成签名，专治静态链接题的符号缺失。
- **QML 反编译器**：对比 `qmlcachegen` 产物与源码，构造 `.qmlc` 到 `.qml` 的还原器。
- **混合栈**：PySide/PyQt + Qt Quick 的题要同时处理 Python 字节码与 qrc，先解 PyInstaller 再回本文。

---

## 参考来源

1. Qt 官方文档 — Qt Resource System，https://doc.qt.io/qt-6/resources.html，访问于 2026-12-10
2. Qt 官方文档 — rcc（Qt Resource Compiler），https://doc.qt.io/qt-6/rcc.html，访问于 2026-12-10
3. Qt 官方文档 — The Meta-Object System，https://doc.qt.io/qt-6/metaobjects.html，访问于 2026-12-10
4. Qt 官方文档 — QML Applications，https://doc.qt.io/qt-6/qmlapplications.html，访问于 2026-12-10
5. qt/qtbase 源码仓库，https://github.com/qt/qtbase，访问于 2026-12-10
6. Ghidra 官方站点，https://ghidra-sre.org/，访问于 2026-12-10
