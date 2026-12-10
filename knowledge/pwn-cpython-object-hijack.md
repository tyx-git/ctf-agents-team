---
title: "CTF Pwn - CPython 对象模型劫持与解释器内存破坏"
categories: ["pwn"]
topics:
  - "PyObject 布局"
  - "ob_type 伪造"
  - "refcount 破坏"
  - "pymalloc arena"
  - "C 扩展 UAF"
  - "_PyRuntime"
signals:
  - "题目运行环境是 CPython，附件包含 .so C 扩展或 Python 源码"
  - "崩溃栈里出现 PyObject_Malloc / _PyObject_GC_New / gc_collect"
  - "题面提到 refcount、INCREF、borrowed reference 等字眼"
  - "Python 版本在 3.9-3.13 之间且由题面明确给出"
  - "需要从 Python 层构造 ctypes 对象或伪造 buffer 拿到任意读写"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - CPython 对象模型劫持与解释器内存破坏

> **适用版本**：CPython 3.9-3.13（各版本 free-list 与 unicode 布局差异需实测）
> **最后更新**：2026-12-09
> **覆盖**：PyObject/PyLong/PyBytes/PyList 内存布局、pymalloc arena 行为、ob_type 伪造、refcount 下溢、C 扩展 UAF、任意读写到代码执行
> **参考**：CPython 源码 Objects/ 与 Modules/gcmodule.c、py-bt 调试脚本、相关公开分析文章

**与既有文章的分工**：`pyjails.md` 与 `misc-jails-multilang.md` 讲纯 Python 层沙箱逃逸，`pwn-php-zend-uaf.md` 讲 Zend 引擎；本文专攻 CPython 二进制层面的对象伪造、refcount 破坏与 C 扩展内存破坏。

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

**信号一：目标进程就是 CPython 解释器本体。** 题目给出 `python3.x` 二进制（或 docker 镜像里跑 `python app.py`），而不是把 Python 当胶水。典型形态：远程 nc 服务 fork 出解释器、HTTP 服务用 mod_wsgi/uWSGI 承载、题目直接给 `libpython3.12.so.1.0`。先确认二进制是否静态链接 Python（`file` 看不出就 `strings | grep "Python 3"`），再看是否有符号——带符号的 CPython 让布局类攻击难度骤降。

**信号二：附件里有 C 扩展源码或编译产物。** `.c` 源码里 `PyArg_ParseTuple` 之后跟着对 buffer 的裸指针操作；`.so` 用 `nm -D` 能看到 `PyInit_xxx` 导出；`setup.py`/`meson.build` 存在。C 扩展是最常见的注入点：它绕过解释器的类型检查，直接操作 `PyObject*`，一次错误的 `Py_DECREF` 或一次越界 memcpy 就足够。

**信号三：崩溃栈或题面词汇指向对象生命周期。** segfault 栈里出现 `PyObject_Malloc`、`_PyObject_GC_New`、`gc_collect`、`PyObject_Dealloc`、`tupledealloc` 等帧；题面文字出现 refcount、INCREF、borrowed reference、`PyMem_Free`；或者"flag 藏在内存里某处，给你一个任意读原语"。这类题目不走 libc 堆攻击路线，走的是对象伪造与生命周期破坏。

**信号四：版本明确且在 3.9-3.13。** 题面或 Dockerfile 写死版本。这不是细节而是分水岭：3.11+ 引入 immortal objects（小整数、True/None 等永生对象），对它们做 refcount 减法不再触发 dealloc，直接改写一批经典攻击；3.12 起 `ob_type` 指向只读段的类型对象增多；free-list 结构（如 float free-list 在 3.11 改为变长数组、部分内联化）也逐版本变化。

**信号五：Python 层被给了构造原语但禁了危险模块。** `import os` 被封、`eval`/`exec` 被删，但 `ctypes`、`mmap`、`struct` 或某个 C 扩展可用。这说明出题人预期你在 Python 层伪造内存结构（ctypes 直接造 buffer、cast 指针），而不是走传统 ROP。

Triage 决策（按序命中即停）：

1. 有 C 扩展且可触发内存错误（UAF/OOB/类型混淆）→ 走第 5 节 C 扩展 UAF 路线，把错误转成稳定原语，再按第 6 节收尾。
2. 纯解释器 + Python 层可造 OOB 写（如 bytearray 扩容窗口、ctypes 误配 sizeof）→ 走越界伪造 PyLong/PyBytes 路线（第 3 节）拿任意读写。
3. 已有任意读写但系统调用被过滤 → 目标切换为 `ob_type` 伪造（第 4 节）拿控制流，再走 atexit/`__run_exit_handlers`（第 6 节）。
4. 只有信息泄露（能读对象内存）→ 先用第 1 节布局知识 dump `ob_type` 指针定位二进制基址，再回到 1-3。
5. 3.11+ 且目标是 immortal 小对象 → 放弃 refcount 下溢打永生对象，改打普通堆上对象（list/dict 元素）或直接类型伪造。

## 核心知识点

### 1. PyObject 头部与三类核心对象的内存布局

一切攻击的起点都是这两个字段：`ob_refcnt`（64 位下是 `Py_ssize_t`，3.12 起小对象缓存计数有位标记，但常规计数就是整数值）与 `ob_type`（指向 PyTypeObject 的指针）。定长对象（int 的载体 PyLong、float）直接以 `PyObject` 头开始；变长对象用 `PyVarObject`，多一个 `ob_size`。

关键布局（64 位小端，需按实际版本用 gdb 校验）：

- `PyLongObject`：`ob_refcnt`(8) + `ob_type`(8) + `ob_size`(8, 绝对值= digit 数，正负号藏在 `ob_size` 符号位，3.12 之前 sign 在 ob_size、3.12 改为 `uint32 ob_size` + `lv_tag`，需实测) + `ob_digit[]`，每个 digit 30 bit（`PyLong_SHIFT=30`，64 位平台），即 digit 0 是低 30 位，digit 1 是 `[30,60)` 位。
- `PyASCIIObject`（PEP 393 compact str）：`ob_refcnt` + `ob_type` + `length`(8) + `hash`(8) + `state`(4: interned/compact/ascii/ready 共 1 个 uint32 位域) + `wstr`(8, 3.12 起部分场景置 NULL/移除，需实测) + 数据紧跟其后（ASCII compact 时 buffer 紧贴结构体，零间隔）。UAF 后改 `length` 可做 OOB 读。
- `PyBytesObject`：`ob_refcnt` + `ob_type` + `ob_size`(8, 长度) + `ob_shash`(8) + `ob_sval[1]`（内联起始，数据随后，尾带 `\0`）。伪造 `ob_size` 即得任意长度读。
- `PyListObject`：`ob_refcnt` + `ob_type` + `ob_size`(8, 实际元素数) + `ob_item`(8, 指针数组) + `allocated`(8, 容量)。改 `ob_item` 指向任意地址 = 伪造"该地址是 PyObject 指针"。

```python
# 在 Python 层直接验证 30bit/digit 与布局（64 位 CPython）
import ctypes, sys
print(sys.version)
n = 0x3FFFFFFFFF          # 两个 digit: 低 30bit 全 1 + 第二 digit
print((n >> 30) & 0x3FFFFFFF, n & 0x3FFFFFFF)

class PyLong(ctypes.Structure):
    _fields_ = [("ob_refcnt", ctypes.c_ssize_t),
                ("ob_type", ctypes.c_void_p),
                ("ob_size", ctypes.c_ssize_t),
                ("ob_digit", ctypes.c_uint32 * 4)]
L = 255
addr = id(255)             # immortal，但布局仍可读
fake = PyLong.from_address(addr)
print(hex(fake.ob_refcnt), fake.ob_size, fake.ob_digit[0])
```

失败分支：在小端/大端或 3.12+ 上 `ob_size` 编码变化导致读出 digit 错位；先用上面脚本在目标同版本环境跑一遍再下手，不要背数字。

### 2. pymalloc：arena / pool / size class 与 free-list

CPython 的 `PyMem_Malloc` 小对象（<= 512 字节）走 pymalloc：`arena` 256KB（3.9，由 mmap 分配）、`pool` 4KB、按 size class（8 字节对齐，3.9/3.10 是 16 字节对齐 `ALIGNMENT`，3.12 起改为 16 并重排 class，需实测）组织 free-list；arena 内全部 pool 空时整块 munmap 归还。这决定了两个利用特性：一是同 size class 的对象释放后在 arena 内高度复用，制造 UAF 后立刻分配同大小对象（list 元素、bytes、小 dict）大概率精确占位；二是 arena 不属于 glibc heap，`malloc` hook / fastbin attack 那套对 pymalloc 区域无效，攻击面必须回到对象语义层。

free-list 是另一层复用：`float`、`tuple`、`small ints`、`frame` 等各自维护空闲链表，`tuple` 的 free-list 按 size 分桶。UAF 一个 tuple 后，占位手段是"立刻建同样长度的 tuple"；UAF 一个 float，就用 `float()` 洗。3.11+ 多数 free-list 结构内联进线程状态或改数组实现，偏移逐版本变化，全部需实测。

```python
# 验证 pymalloc 复用：UAF 一个对象后同 class 分配会复用同一地址
# (示意，实际 UAF 需要漏洞；这里用 id 观察回收复用)
a = (1, 2, 3)
ida = id(a)
del a
b = (7, 8, 9)          # 同长度 tuple，走同一个 free-list 桶
print(ida == id(b))     # 大概率 True（受 GC 与并发影响）
```

失败分支：对象大于 512 字节直接走系统 malloc，free-list 不适用；且 GC 代的回收时机会把对象送进不同路径，构造利用时应尽量关 GC（`gc.disable()`）排除噪音。

### 3. immortal objects：3.11+ 让 refcount 攻击失效的判定

3.11 起小整数（-5..256）、`None`/`True`/`False`、空容器单例、内部 interned 字符串等成为 immortal：`ob_refcnt` 被写为特殊值 `_Py_IMMORTAL_REFCNT`（3.11 中是 `0xFFFFFFFFFFFFFFFF`，3.12+ 调整为带 sign bit 的 `0x8000000000000000` 语义，需实测），INCREF/DECREF 对它们是 no-op（有 fast-path 判断）。判定方法：读目标对象的 `ob_refcnt`，若是全 F 或最高位为 1 的模式，说明传统"减到 0 触发 dealloc"不可能发生，`Py_DECREF` 循环、借引用后 DEC 杀对象这类攻击对它无效。此时目标要换成堆上普通对象（用户创建的 list/bytes/dict/自定义类实例），它们的 refcount 语义不变。

```python
import ctypes
def refcnt(o):
    return ctypes.c_ssize_t.from_address(id(o)).value
print(hex(refcnt(None)))    # 3.11+: 0xFFFFFFFFFFFFFFFF 或 0x8000000000000000 系
print(hex(refcnt([1,2,3]))) # 普通对象，正常小整数计数
# 若 None 是 0x1000000000000000 以下普通计数，则目标 <3.11 或发行版魔改
```

失败分支：发行版（如某些 musl/stripped 构建或 PyPy 假扮 CPython）没有 immortal 行为，先跑此脚本确认版本行为，别看到 3.12 就默认永生。

### 4. 越界写伪造 PyLongObject / PyBytesObject 拿任意读写

有了越界写（例如 bytearray 附近踩踏、C 扩展 memcpy 溢出），最短路径是伪造相邻的 PyLong：把 `ob_size` 写成 1、把 `ob_digit[0]` 区域对准目标——不行，digit 只有 30 bit；正确做法是固定 `ob_size = N`，让 N 个 digit 从攻击者控制的内存读出，随后在 Python 层把它重组为整数，得到"任意地址整数读"。更实用的是伪造 PyBytes：控制一个 `PyBytesObject` 的 `ob_size`（放大）与 `ob_sval` 起点不可变，但可以把越界写用在"已存在的 bytes 对象"上改 `ob_size`，随后 `bytes(obj)` 即 OOB 读，dump 出相邻对象头与指针。任意写的落地靠 ctypes：`ctypes.c_void_p.from_address(addr).value = val`；而伪造对象（FPI，fake Python object）通过 ctypes 分配的 buffer 或复用 UAF chunk 放置，让某个槽位指向它即可。

```python
import ctypes
# 任意写原语（前提：已有 addr，通常来自 UAF 泄露或 id()）
def arb_write(addr, val):
    ctypes.c_void_p.from_address(addr).value = val
# 任意读：把已知地址按 unsigned int 重组为 int（示意）
def arb_read32(addr):
    return ctypes.c_uint32.from_address(addr).value
# 越界读更大块：伪造 bytes 的 ob_size（要求能写到 bytes 头部）
# 假设 victim 是相邻 bytes，faddr 是其 ob_size 字段地址：
# arb_write(faddr, 0x400);  victim_bytes = bytes(victim)  → 越界 dump
```

失败分支：`bytes(victim)` 这类操作会把对象内容复制，但对 compact str 改 `length` 后某些操作走缓存 hash 导致崩溃；伪造头部字段时要顺手把 `hash` 置 0（表示未计算）避免走旧 hash 路径。

### 5. ob_type 伪造：fake type object 与 tp_dealloc/tp_repr 控制流

`ob_type` 指向 `PyTypeObject`。任意写之后，把某对象的 `ob_type` 改写为指向攻击者构造的 fake type object（在 ctypes buffer 或 UAF chunk 里按 `PyTypeObject` 布局填充），随后触发该类型的槽位函数——`del obj` 走 `tp_dealloc`，`repr(obj)` / `print(obj)` 走 `tp_repr`，`obj[x]` 走 `tp_as_mapping->mp_subscript`。槽位函数指针填 system 地址或 ROP/栈迁移 gadget，触发即得执行。注意 `ob_type` 本身常被当作"类型是只读的"保护：Python 层 `obj.__class__ = X` 有检查（`__class__` 赋值要求兼容布局，且 builtins 类型禁止），绕过就是不走 `__class__` 而直接内存改 `ob_type`，或让 fake type 的 `tp_flags` 带上 `Py_TPFLAGS_HEAPTYPE` 等合适的标志骗过检查路径。3.12+ 部分类型对象被移入只读映射区，但 fake type 在你自己的可写 buffer 里，不受影响。

```python
import ctypes
# 模板：在 ctypes buffer 里伪造最小可用 type（64 位，示意布局，偏移需按版本核对）
class PyTypeHead(ctypes.Structure):
    _fields_ = [("ob_refcnt", ctypes.c_ssize_t),
                ("ob_type", ctypes.c_void_p),
                ("ob_size", ctypes.c_ssize_t),
                ("tp_name", ctypes.c_void_p),
                ("tp_basicsize", ctypes.c_ssize_t),
                ("tp_itemsize", ctypes.c_ssize_t),
                ("tp_dealloc", ctypes.c_void_p),
                # ... 其后 3.x 版本还有 tp_vectorcall_offset 等字段，需实测
               ]
buf = ctypes.create_string_buffer(0x200)
t = PyTypeHead.from_buffer(buf)
t.ob_refcnt = 0x1000          # 防止被 GC
t.tp_dealloc = 0xdeadbeef      # 实战中填 system 或 gadget
# 之后：arb_write(id(victim)+8, ctypes.addressof(buf)) 把 victim.ob_type 指过去
# 再 del victim → 调用 tp_dealloc(victim)
```

失败分支：`del victim` 传给 tp_dealloc 的第一个参数是 victim 指针，不是可控行参；要拿 system("/bin/sh") 需选"第一参数恰是可控字符串地址"的对象（如把 victim 放在 chunk 开头、内容是命令字符串的 bytes），或改用 tp_repr 配合 `tp_name`。

### 6. C 扩展 UAF：多 DEC 与 borrowed reference 的经典模式

C 扩展错误模式高度模板化，识别后利用极快。模式 A：扩展返回 borrowed reference（如 `PyTuple_GET_ITEM` 结果或自维护缓存里的指针），Python 层对它做了一次隐式 DEC（如放进临时容器再释放），随后解释器再 DEC 一次，refcount 下溢期间对象被复用 → UAF。模式 B：扩展 `Py_DECREF` 后又用指针，即"DEC-then-use"。模式 C：扩展手工管理裸内存 `PyMem_Malloc`/`PyMem_Free` 与 Python 对象生命周期脱节。利用：UAF 掉一个 `PyListObject`，用同 size class 的 `bytes` 占位（pymalloc 复用），改写 `ob_item` 或直接让占位数据成为 list 的字段，得到把伪造结构"洗白"为 Python 对象的跳板。

```c
// 模式 A 的典型缺陷扩展（节选示意）
static PyObject *cached;                 // 模块级缓存
static PyObject *ext_get(void) {
    PyObject *o = cached;                // borrowed
    Py_INCREF(o);                        // 正确写法是 INCREF
    return o;                            // 若漏 INCREF：返回 borrowed
}
static PyObject *ext_use(PyObject *self) {
    Py_DECREF(cached);                   // 再 DEC → 双杀
    return ext_get();                    // use-after-free
}
```

失败分支：UAF 对象被 GC 或线程切换打断导致复用不稳定；利用前 `gc.disable()`、单线程复现、每次分配序列写成脚本循环冲撞成功率。

### 7. 收尾：_PyRuntime / atexit / Py_Finalize / free() hook

拿到任意读写但缺执行原语时，收尾路径有三条。其一：进程退出时 CPython 调 `Py_FinalizeEx` → `call_py_exitfuncs`/`_PyRuntimeState` 里注册的退出回调（`atexit` 模块的回调链存在 `_PyRuntime.atexit` 相关结构中，3.9-3.13 偏移不同，需实测），改写回调表函数指针为 system、参数指针指向命令字符串，进程退出即触发。其二：glibc 侧 `__run_exit_handlers` / `__exit_funcs` 链（若退出走 libc），思路同 FSOP 的 exit_funcs 改写，但注意 CPython 先执行自己的清理。其三：`free()` hook 思路——malloc hook 在 glibc 2.34 后已移除，替代是攻击 `tcache`/`_IO` 或直接攻击 ld.so 的 `rtld` 结构（`_dl_fini` 在 exit_handlers 里被调用，其函数指针在 `link_map` 里，3.9 时代 `__free_hook` 仍可用的 libc 才有 hook 路线）。排序建议：atexit 回调表 > link_map/_dl_fini > tcache poisoning 造 FILE。

```python
# 定位 _PyRuntime 的思路（gdb 下）：
#   p &(_PyRuntime)           # 需符号； stripped 则从 Py_Initialize 交叉引用找
#   或在 Python 层：id() 泄露堆地址后，按版本偏移手算 interpreter 结构
# 之后在退出回调表处写：
# arb_write(atexit_callback_addr, libc_system)
# arb_write(atexit_arg_addr, cmd_string_addr)
```

失败分支：3.12+ 的 `atexit` 实现搬进 `_PyRuntime.atexit.calls` 且带解释器子结构，直接套老脚本偏移会写错地方；务必先在目标版本下用 `py-bt` 与符号定位再写。

## 攻击链与解题流程

### Step 1：确认版本、符号与保护

**目的**：确定 Python 精确版本与二进制形态，决定布局偏移表是否可信、能否用符号直接定位结构。
**命令**：
```bash
python3 --version
file python3 libpython3*.so* 2>/dev/null
nm -D libpython3.12.so.1.0 | head
strings -a libpython3.12.so.1.0 | grep "3\.1[0-3]"
# 本地复现环境先起 gdb 验证布局：
gdb -q ./python3 -ex 'b main' -ex run -ex 'p (int)sizeof(PyObject)' -ex 'p &(_PyRuntime)'
```
**失败分支**：无符号且无对应版本源码时，先 `strings` 抓版本号再从 https://github.com/python/cpython 检出 tag 对照，仍无法确认就写 gdb 脚本用小整数对象的 ob_type 反推结构，不要盲打。

### Step 2：本地复现漏洞触发点并稳定化

**目的**：把远程触发条件变成可重复的本地脚本，控制分配序列。
**命令**：
```python
# repro.py —— 关 GC、固定分配序列、循环触发
import gc, sys
gc.disable()
print("ver", sys.version)
payload = build_payload()      # 触发越界写/UAF 的输入构造
for i in range(10):
    trigger(payload)
    print("round", i)          # 观察每轮是否稳定崩在同一路径
```
**失败分支**：本地不崩远程崩（或反过来），通常是 glibc 版本、ASLR 或 stdin 缓冲差异；先在容器内对齐环境，禁止在不稳定原语上继续堆利用步骤。

### Step 3：泄露对象布局与基址

**目的**：用 OOB 读或崩溃信息 dump 对象头，拿到 `ob_type`（→libpython 基址）与堆地址，建立偏移坐标系。
**命令**：
```bash
gdb -q ./python3 -ex run -ex 'py-bt' -ex bt
# 崩溃现场常用：
p *(PyLongObject*)addr
p *(PyBytesObject*)addr
x/8gx addr          # 直接看 ob_refcnt/ob_type/ob_size
```
**失败分支**：py-bt 不可用（未带 debug 或脚本未装）时退化为 `bt` + 手工按帧偏移识别 `Py*` 函数；小对象 ob_type 指向只读区不代表基址不可算，用两个不同类型对象的 ob_type 差值交叉验证。

### Step 4：构造 fake object 与任意读写

**目的**：用 ctypes/UAF chunk 落地伪造 PyLong/PyBytes/fake type，把越界原语升级为稳定 arb_read/arb_write。
**命令**：
```python
import ctypes
def arb_write(addr, val): ctypes.c_void_p.from_address(addr).value = val
def arb_read(addr, n):
    return ctypes.string_at(addr, n)      # 读回 bytes，逐段 dump
# 用伪造 bytes 扩读：
#   找到相邻 victim bytes 头，改 ob_size=0x400 后 bytes(victim) dump
```
**失败分支**：写坏头部导致下一条 Python 指令就崩——把读写封装成"先读后写校验"，且每步写完立刻 `print` 校验值；伪造 str 时 hash 字段务必清零。

### Step 5：拿控制流（ob_type 槽位 or atexit）

**目的**：从任意读写推进到执行：改 victim 的 ob_type 指向 fake type（tp_dealloc/tp_repr 填目标），或改退出回调表。
**命令**：
```python
# 优先 atexit 表（进程退出触发，最稳）：
arb_write(exit_cb_func_ptr, libc_system)      # 触发时第一参数若不可控则换 tp_dealloc 路线
# tp_dealloc 路线：把命令字符串对象布置在 chunk 起点，使 dealloc(victim) 第一参即字符串地址
arb_write(id(victim) + 8, ctypes.addressof(fake_type_buf))
del victim
```
**失败分支**：system 第一参数不可控时改打 tp_repr 并配合 `print(victim)`；仍不行就迁移到 `__run_exit_handlers`/link_map 路线，不要死磕单一路径。

### Step 6：拉 shell 或读 flag 收尾

**目的**：执行阶段拿到 flag。优先直接 `open("/flag").read()` 走 ROP/gadget 拼参数，其次是 system("/bin/sh") 交互。
**命令**：
```python
# 若拿到的是可控执行：优先用 os._exit 前的一次性读文件而非交互 shell（远程多半是 fork 服务）
cmd = b"cat /flag*\x00"
# system 路线：确保命令字符串地址作为第一参传入；one_gadget 也备选（注意 CPython 环境寄存器残留）
```
**失败分支**：system 被禁（seccomp/无 sh）→ 改 `execve` 参数伪造或 ORW ROP；远程输出无回显 → 用带外（把 flag 写进下一次 HTTP 响应/延时侧信道）。

## 常见变体与绕过

- **bytes/str 内联数据伪造**：compact str 数据紧贴头部，UAF str 后改 `length` 做大范围读是常见变体；3.12 的 `wstr` 字段语义变化使部分老 payload 失效，需实测。
- **tuple/list 元素槽劫持**：直接改 `ob_item` 数组里的指针，让解释器把任意地址当对象，配合 fake object 是"洗白"最快的路径。
- **`__class__` 赋值被限制的绕过**：解释器检查的是 `__class__` setter，不是内存里的 ob_type；直接内存写绕过。反过来，题目若封 ctypes，则用 mmap + array/struct 的 buffer 写法落地 fake object。
- **immortal 挡路（3.11+）**：改打普通对象；或利用 immortal 对象的 ob_type 指向只读段这一特性，把它当稳定的基址锚点。
- **arena 不可控的堆风水**：pymalloc 复用精确但 free-list 顺序受 GC 干扰，`gc.disable()` + 单 size class 饱和分配（先铺 1000 个同大小对象再全释放）可以规整 arena。
- **stripped 二进制**：`_PyRuntime` 无符号时，通过 `Py_Initialize`/`_PyRuntimeState` 相关调用点交叉引用定位；`ob_type` 指向的类型对象名字符串（`tp_name`）是免费的路标。

## 工具与脚本模板

- **gdb + python-gdb 自带 py-bt**：CPython 源码 `Misc/` 与 `Tools/gdb/libpython.py` 提供 `py-bt`/`py-list`，能看 Python 层调用栈。用法：`gdb ./python3` 后 `source Tools/gdb/libpython.py`，崩时 `py-bt` 定位是哪一行 Python 代码触发。
- **pwndbg 的 CPython 视角**：pwndbg 本身不懂 PyObject，但 `heap`/`vis` 不可用于 pymalloc arena；替代做法是用 `p *(PyListObject*)addr` 系列配合 libpython.py。 arenas 可用 `pymalloc` 的 `ob` 区间手动画表。
- **ctypes fake object 脚手架**（第 4/5 节代码即模板核心）：`create_string_buffer` 放 fake type，`c_void_p.from_address` 做读写，`Structure.from_buffer` 做零拷贝视图。
- **对象布局探针脚本**：
```python
import ctypes, sys
def dump(o, n=8):
    addr = id(o)
    vals = [ctypes.c_uint64.from_address(addr + 8*i).value for i in range(n)]
    print(type(o).__name__, hex(addr), [hex(v) for v in vals])
dump(255); dump(b"A"*8); dump("compact"); dump([1,2]); dump(3.14)
```
- **本地交叉验证环境**：同版本 Docker（`docker run -it python:3.12-slim`）+ `apt install gdb`，先用探针脚本固化布局表再写利用。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 用 libc 堆攻击思路打 pymalloc 区 | fastbin/tcache attack 全部无效或崩在非预期地址 | pymalloc 走 arena/pool/free-list，攻击面回到对象语义层；>512 字节才走系统 malloc |
| 3.11+ 对 None/小整数做 DEC 期望触发 dealloc | 计数纹丝不动，对象永不释放 | 它们是 immortal（`_Py_IMMORTAL_REFCNT`），改打堆上普通对象；用 refcnt 探针先判定 |
| 伪造 str 后直接 `print` 就崩 | 崩在 `PyObject_Hash` 或 `unicode_hash` 路径 | 伪造头部时把 `hash` 字段清零表示未计算，避免走旧 hash 缓存 |
| 直接 `obj.__class__ = fake` 改类型 | TypeError/AttributeError 布局检查拦截 | 不走 setter，直接内存写 `ob_type`；fake type 的 flags 按版本填好 |
| 背布局偏移不看版本 | 3.12 的 ob_size/PyLong 结构对不上，读出天书 | 每个版本跑一遍布局探针脚本实测；3.9/3.10/3.11/3.12/3.13 之间 free-list 与 unicode 字段均有差异，一律标注"需实测" |
| UAF 复用不稳定，成功率忽高忽低 | 同一 payload 十次里成功两三次 | `gc.disable()`、单线程、固定分配序列脚本化；用同 size class 大量占位饱和再触发 |
| tp_dealloc 填 system 但参数不可控 | 触发了目标函数但参数是对象指针，非命令串 | 选对象内容起始即命令字符串的 bytes/str 做第一参，或换 tp_repr/mp_subscript 路线 |
| stripped 二进制里硬套有符号偏移 | 写到错误地址直接段错误 | 用小整数对象 ob_type 反推类型区基址，`tp_name` 字符串当路标，交叉引用定位 `_PyRuntime` |

## 进阶方向

- subinterpreters 与 per-interpreter GIL（3.12+）：`_PyRuntime` 内多解释器结构使单解释器攻击模板失效，攻击面转向解释器间共享对象（ immortal str、buffer 借用）。
- free-threading（3.13 `--disable-gil` 构建）：refcount 改为 biased/延迟计数方案，经典"减到 0 杀对象"路径要重新评估。
- PyPy/其他实现的假扮场景：布局完全不同，本文方法失效，应先做布局指纹识别再决定路线。
- JIT（3.13+ 的 `--enable-experimental-jit`）：执行原语可转向改写 JIT 代码页/trace 结构，绕开传统 slot 槽位。
- 结合 GC 模块的深度利用：伪造 GC 头部（`PyGC_Head`）操纵 `gc_collect` 遍历链，触发对可控结构的回调。

## 参考来源

1. https://github.com/python/cpython —— CPython 官方源码仓库（Objects/、Include/、Modules/gcmodule.c 是布局与生命周期的一手依据），访问于 2026-12-09。
2. https://docs.python.org/3/c-api/ —— Python C API 官方文档（PyObject、PyLongObject、引用计数与 borrowed reference 语义），访问于 2026-12-09。
3. https://docs.python.org/3/whatsnew/ —— 各版本 What's New（3.11 immortal objects、3.12 结构变化的权威入口），访问于 2026-12-09。
4. https://github.com/python/cpython/blob/main/Tools/gdb/libpython.py —— 官方 gdb 扩展 libpython.py（py-bt/py-list 实现），访问于 2026-12-09。
5. https://sourceware.org/gdb/current/onlinedocs/gdb/ —— GDB 官方文档（Python API 与断点脚本），访问于 2026-12-09。
6. https://www.python.org/dev/peps/pep-0393/ —— PEP 393：Flexible String Representation（compact unicode 布局规范），访问于 2026-12-09。
