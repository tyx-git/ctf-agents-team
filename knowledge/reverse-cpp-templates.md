---
title: CTF Reverse - C++ 模板与运行时结构
categories:
  - reverse
topics:
  - Itanium ABI
  - name mangling
  - vtable
  - RTTI
  - std::string SSO
  - STL 容器布局
signals:
  - _Z 开头符号
  - vtable
  - typeinfo
  - std::string
  - 模板实例化
load_when: 题目是 C++ 二进制，符号被剥离但仍有 RTTI/vtable，或需要恢复类布局与模板实例。
---

# CTF Reverse - C++ 模板与运行时结构

> **适用版本**: GCC/Clang（Itanium C++ ABI）、libstdc++ / libc++、MSVC 对照
> **最后更新**: 2026-11-29
> **覆盖**: 名字修饰、vtable/RTTI、std::string SSO、STL 容器内存布局、模板实例识别、类恢复
> **参考**: Itanium C++ ABI、libstdc++ 源码、C++ 逆向实践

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

- `nm -C`/`strings` 出现 `_ZN...`、`_ZTV`、`_ZTI`、`_ZTS`。
- 大量相似函数（模板实例化），如 `std::vector<int>::push_back`。
- 虚函数调用前有 `mov rax, [obj]; call [rax+off]`。
- 二进制里有 `basic_string`、`allocator`、`ostream` 等符号。

### 5 分钟检查清单

```bash
nm -C binary 2>/dev/null | head
readelf -Ws binary | grep -E "_ZTV|_ZTI|_ZTS" | head
strings -a binary | grep -E "NSt|St[0-9]" | head
c++filt _ZN3Foo3barEv
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 符号保留 | 直接看 demangle 名 |
| 只剩 `_ZTV`/`_ZTI` | RTTI 打开，可恢复类名 |
| 无符号无 RTTI | 靠 vtable 布局与调用模式 |
| MSVC 的 `?` 修饰 | 用 `undname`，布局不同 |

## 核心知识点

### 1. Itanium 名字修饰

格式：`_Z <nested-name> <type...>`。

- `_Z3fooi` → `foo(int)`
- `_ZN3Foo3barEv` → `Foo::bar()`
- `_ZTV3Foo` → `vtable for Foo`
- `_ZTI3Foo` → `typeinfo for Foo`
- `_ZTS3Foo` → `typeinfo name for Foo`

```bash
c++filt _ZN3Foo3barEv
# Foo::bar()
```

模板实例会出现在符号里：`_ZNSt6vectorIiSaIiEE9push_backERKi` → `std::vector<int>::push_back(int const&)`。

### 2. vtable 与 RTTI

对象首地址通常指向 vtable 指针（单继承、无虚基类时）：

```text
obj+0x00 -> vtable
vtable[-2] = offset-to-top
vtable[-1] = typeinfo pointer
vtable[0..] = 虚函数地址
```

`_ZTV` 符号指向 vtable 的“地址点”（即 `vtable[0]`），`_ZTI` 是 typeinfo。

- 有 RTTI：`_ZTS` 字符串给出类名，能直接恢复继承关系。
- 无 RTTI（`-fno-rtti`）：只能通过 vtable 交叉引用与构造函数推断。

### 3. std::string（libstdc++）SSO

64 位 libstdc++ 的 `std::string` 是 32 字节：

```text
+0x00  char* _M_p        // 指向数据（堆或本地缓冲）
+0x08  size_t _M_string_length
+0x10  union { char _M_local_buf[16]; size_t _M_allocated_capacity; }
```

短字符串（≤15 字节）`_M_p` 指向 `this+0x10`，即本地缓冲。判断：

- `_M_p == obj+0x10` → SSO。
- 否则堆分配。

libc++ 布局不同（24 字节，短/长标志位在最低位），需先判断标准库。

### 4. STL 容器布局

| 容器 | libstdc++ 布局 |
| --- | --- |
| `std::vector<T>` | 3 指针：begin/end/cap |
| `std::string` | 见上（32 字节） |
| `std::map` | RB-tree：header + node count（48 字节） |
| `std::unordered_map` | buckets 指针 + before_begin + size + rehash policy |
| `std::shared_ptr` | ptr + control block 两指针 |

逆向时按“三指针”识别 vector，按“颜色位 + 父子指针”识别 RB-tree。

### 5. 模板实例的识别

- 同一模板对不同类型生成多份代码，函数体相似、常量/元素大小不同。
- `std::function`、`std::bind`、lambda 会生成 `_M_invoke` 等符号。
- `std::ostream` 运算符重载常出现在输出 flag 的路径上。

技巧：按函数大小/调用图聚类，找“几乎一样”的函数组。

### 6. 类恢复流程

1. 找构造函数（写 vtable 指针的函数）。
2. 找 vtable（`_ZTV` 或构造函数里的 `lea`）。
3. 按虚函数调用偏移恢复方法表。
4. 按字段访问恢复成员偏移与类型。
5. 用 `ida_typeinf`/Ghidra 结构体落地。

## 攻击链与解题流程

### Step 1：确认 ABI 与标准库

- GCC/Clang → Itanium ABI；MSVC → `?` 修饰。
- `strings | grep -E "GLIBCXX|libc\+\+"` 判断标准库。

### Step 2：恢复符号

```bash
c++filt < symbols.txt
# 或 IDA 里按 demangle 显示
```

### Step 3：找 main 与关键类

- `main` 常调用 `std::cin`/`std::cout` 或自定义类。
- 搜字符串 xref，回溯到成员函数。

### Step 4：恢复 vtable 与类布局

在 IDA 中：

```python
import ida_bytes, ida_name
# 读取 vtable 项
for i in range(8):
    ea = vtable + i*8
    print(hex(ea), ida_name.get_name(ida_bytes.get_qword(ea)))
```

### Step 5：重写算法

- 模板逻辑本质是普通算法，按反编译伪代码重写。
- 注意有符号/无符号、溢出、迭代器失效等语义差异。

## 常见变体与绕过

- **`-fno-rtti`**：无 `_ZTI/_ZTS`，靠 vtable 与构造恢复。
- **`-fvisibility=hidden`**：符号少，靠字符串与调用图。
- **静态链接 libstdc++**：符号多但地址大，先 FLIRT。
- **LTO/优化**：模板被内联，函数边界模糊。
- **MSVC**：vtable 布局、RTTI 结构（`RTTICompleteObjectLocator`）不同。
- **Rust/C++ 混合**：注意 `rust` 符号与 `_ZN...17h...E` 哈希后缀。

## 工具与脚本模板

### demangle 批量

```bash
nm binary | awk '{print $3}' | grep '^_Z' | c++filt | sort -u > demangled.txt
```

### 找 vtable 引用

```python
# IDA: 找所有 _ZTV 符号
import idautils, ida_name
for ea, name in idautils.Names():
    if name.startswith("_ZTV"):
        print(hex(ea), name)
```

### 结构体落地

```python
import ida_typeinf
ida_typeinf.apply_cdecl(None, ea, "struct Foo { void **vptr; int x; char buf[16]; };", ida_typeinf.TINFO_DEFINITE)
```

### Ghidra 恢复类

```text
1. 找 vtable 地址
2. 创建指针数组，命名条目
3. 用 StructureDataType 建类
4. 对构造函数应用结构体
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把 SSO 指针当堆指针 | free 崩溃/逻辑错 | 判断是否指向自身 +0x10 |
| 混淆 libstdc++/libc++ | 布局全错 | 先确认标准库 |
| 忽略 this 指针 | 参数错位 | 成员函数第一个参数是 this |
| 模板实例当重复代码 | 只分析了一个 | 检查类型参数差异 |
| 虚表偏移错 | 调用错函数 | 注意 offset-to-top/typeinfo 两项 |
| MSVC 符号当 Itanium | demangle 失败 | 用 `undname` |

## 进阶方向

- 自动恢复类层次（RTTI 图）。
- 模板实例去重与签名。
- 异常表（`.eh_frame`/LSDA）辅助恢复类型。
- 与 C++ pwn 的 vtable 劫持结合。

## 参考来源

- [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html) — 访问于 2026-11-29
- [libstdc++ 源码](https://github.com/gcc-mirror/gcc/tree/master/libstdc%2B%2B-v3) — 访问于 2026-11-29
- [C++ for reversers: name mangling](https://haind03.github.io/posts/re-4-1-c-through-reversers-eyes-name-mangling/) — 访问于 2026-11-29
- [An Introduction to C++ Reversing](https://0xnubb.com/blogs/cpprev.html) — 访问于 2026-11-29
- [IDA demangle 文档](https://hex-rays.com/products/ida/support/idapython_docs/) — 访问于 2026-11-29
