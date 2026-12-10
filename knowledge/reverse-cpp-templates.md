---
title: "CTF Reverse - C++ 模板与 STL：从符号到算法还原"
categories: ["reverse"]
topics:
  - "Itanium 与 MSVC 的模板实例化符号解码"
  - "std::string/vector 的内存布局与小字符串优化"
  - "STL 算法（sort/hash/map）的图结构与常量特征"
  - "模板元编程与 constexpr 造成的编译期常量混淆"
  - "异常、RTTI 与虚表在还原中的作用"
signals:
  - "符号里出现 _ZNSt、$ 或 ?$ 开头的修饰名"
  - "二进制含大量相似但长度不同的函数（模板实例化）"
  - "题目算法明显是某种容器/排序但控制流被折叠"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - C++ 模板与 STL：从符号到算法还原

> **适用版本**：GCC 9–14 与 Clang 10–18（Itanium ABI，libstdc++ 新 ABI 与 libc++ 20 均覆盖），MSVC 2015–2022 x64（`?` 修饰名、`std::string` 32 字节布局）；`-O0` 与 `-O2`、`-fno-rtti`、LTO、静态链接的差异都要实测
> **最后更新**：2026-12-10
> **覆盖**：模板实例化符号怎么解码、`std::string` 的 SSO 与三套标准库布局、`vector`/`map`/`unordered_map` 的内存结构、`sort` 与 `hash` 的算法指纹、`constexpr` 折叠后怎么反推常量、RTTI 与虚表怎么补回类结构
> **参考**：Itanium C++ ABI、Microsoft C++ 名字修饰规范、libstdc++ 与 libc++ 源码、LLVM Demangle 实现

**定位**：模板把「同一段逻辑对不同类型各生成一份」变成默认行为，逆向时看到的往往不是算法本身，而是它在某个类型参数下的一个切片。本文只走一条链：符号 → 类型参数 → 容器布局 → 算法骨架 → 编译期常量，链条上每一步都有可验证的字节级特征。

**不覆盖**：纯 C 的结构体恢复、异常表逐字节解析、模板元编程的编译器实现细节，这三块各有专文；本文只在它们与「模板实例」交界的地方引用结论，例如用 `_ZTI` 反查虚表、用类型参数推元素宽度。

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

**信号：符号以 `_ZNSt`、`_ZNKSt` 或 `?$` 开头** 这是模板实例化最硬的特征。`_ZNSt6vectorIiSaIiEE` 解出来是 `std::vector<int, std::allocator<int>>`，末尾的 `i` 就是 `int`；MSVC 侧 `?$vector@HV?$allocator@H@std@@@std@@` 里的 `H` 同样是 `int`。读出类型参数，元素宽度和比较语义就一并到手了。

**判读：函数体高度相似、长度只差几十字节** 同一模板对 `int`/`long`/`std::string` 各实例化一份，机器码结构一致，只有元素大小与拷贝方式不同。按「函数大小 + 调用图邻域」聚类，再拿符号里的类型参数对号入座，通常能一次认出一整族函数。

**信号：循环里出现 `0xc70f6907`、`0x01000193` 或 `0x811c9dc5`** 前两个分别是 libstdc++ `_Hash_bytes` 的种子与 FNV-1a 的乘子，第三个是 32 位 FNV 的 offset basis。它们只出现在 `std::hash` 与 hash 容器里，是比任何字符串都可靠的指纹。

**判读：字符串对象满足 `*(void**)obj == obj + 0x10`** 命中即 libstdc++ 新 ABI 的 SSO；若不成立且对象里只有一个指针、写入前还要原子自增引用计数，那是老 ABI 的 COW 串，两套布局完全不能混用。

**信号：只读段里有一串 `2, 3, 5, 7, 11, 13, 17 …`** 这是 `unordered_map` 的桶数增长表。在 `.rodata` 里按连续质数扫一遍，就能定位 hash 容器，并顺带反推 `bucket_count` 的取值范围。

**信号：只读段里成片出现 `_ZTS` 指向的类名字符串** 每个多态类都有一份 typeinfo name，即使代码符号被 strip，`_ZTS7Derived` 仍以数据形式留着；顺着 `_ZTI` 的引用还能反查虚表地址，把类名、继承层次与虚函数数量一次拿全。

判读顺序（按序命中即停）：

1. 先按符号前缀分流 ABI：`_Z` 走 Itanium，`?` 走 MSVC，两者都可能被 strip 掉，所以第二步必须能脱符号工作。
2. 符号为空时改看 RTTI 字符串：`_ZTS`/`_ZTI`、`??_R0` 与 `.?AV...@@` 仍然留在只读段里，能反查虚表与类名。
3. 按容器指纹定布局：三指针是 `vector`，颜色位加三指针是红黑树，质数表是 hash 容器，`ptr == obj+0x10` 是 SSO 串。
4. 最后才读算法：在已知容器与元素宽度的前提下，`sort`/`find`/比较器展开后的控制流才有意义。
5. 名字全部丢失时以「数据形状」为准：SSO 判据、红黑树颜色位、桶数组质数表都是纯数据特征，不依赖任何符号。

## 核心知识点

### 1. Itanium 修饰名：模板实参直接写在符号里

符号以 `_Z` 开头，后面是编码。函数名用 `N ... E` 包裹嵌套名，每一层是「长度 + 标识符」的拼接，模板实参紧跟名字并用 `I ... E` 包围。`St` 是 `std` 的标准替换，`SaIiE` 即 `std::allocator<int>`，所以 `_ZNSt6vectorIiSaIiEE9push_backERKi` 能逐段拆开读。

限定符与特殊成员也有固定编码：`_ZNK` 的 `K` 表示 const 成员函数，`C1`/`C2` 是完整对象与基类构造，`D0`/`D1`/`D2` 是删除、完整、基类析构，`Dp` 是参数包展开（`DpOT_` 即按引用完美转发）。`_ZTV`/`_ZTI`/`_ZTS` 分别对应虚表、类型信息与类型名字符串，`_ZThn`/`_ZTv` 是非虚与虚 thunk。

替换表是长符号难读的根源：`S_` 是第一次出现的替换，`S0_`、`S1_` 往后按 base-36 编号，于是符号后半段全是 `S*_`。解修饰器会替你展开，但手读时要知道 `S7_` 指的就是前面第 8 个可替换实体。

```text
_ZNSt6vectorIiSaIiEE9push_backERKi
    -> std::vector<int, std::allocator<int>>::push_back(int const&)
_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv
    -> std::__cxx11::basic_string<char, ...>::size() const
_ZTVN10__cxxabiv117__class_type_infoE
    -> vtable for __cxxabiv1::__class_type_info
```

`__cxx11` 这个 ABI 标签值得单独记：GCC 5 之后 `std::string` 的真实名字是 `std::__cxx11::basic_string<char>`，符号里写作 `St7__cxx11...`；只有它才是 SSO 实现，老名字 `Ss` 是写时复制的 COW 版本。

匿名命名空间会把名字写成 `_ZN12_GLOBAL__N_1...`，其中 `_GLOBAL__N_1` 是 12 字节的伪标识符。模板实例落在匿名命名空间里时符号特别长，且链接后常被 localize 成 `.localalias`；看到这个前缀说明原文用 `namespace { }` 藏了实现，符号表里还能读出来。

### 2. MSVC 的 `?` 修饰名：`?$` 是模板，`??_7` 是虚表

MSVC 用 `?` 起始、`@` 分隔、`@@` 收尾，模板名写成 `?$name@args@`，所以符号里出现 `$` 就说明有模板实例。类型码是单字母：`X` 是 void、`D` 是 char、`H` 是 int、`I` 是 unsigned int、`J` 是 long、`M` 是 float、`N` 是 double、`_N` 是 bool、`_J` 是 `__int64`，`P`/`E`/`B`/`A` 拼出指针、`__ptr64`、const 与引用。

函数编码 `QEAA`（x64）与 `QAE`（x86）这类前缀依次给出访问权限、指针宽度与调用约定，末尾的 `X` 表示无参、`Z` 结束整个名字，返回类型写在参数表之前；`AEBH` 是「const int &」的参数。读不懂整串时可以先只抓类型码，因为元素宽度与参数个数才是还原布局真正需要的信息。

特殊符号成体系：`??0` 构造、`??1` 析构、`??4` 赋值、`??_7` 虚表、`??_R0`/`??_R4` 是 RTTI 描述符、`??_C@` 是字符串常量、`??_G`/`??_E` 是标量与向量删除析构。这几个前缀比模板名更抗优化，即使符号被裁掉一半也常能留下。

```text
?push_back@?$vector@HV?$allocator@H@std@@@std@@QEAAXAEBH@Z
    -> public: void __cdecl std::vector<int>::push_back(int const &) __ptr64
??_7Derived@@6B@      -> const Derived::`vftable'
??_R4Derived@@6B@     -> const Derived::`RTTI Complete Object Locator'
?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@
    -> std::basic_string<char, std::char_traits<char>, std::allocator<char>>
```

解 MSVC 名要用 `undname` 或 `llvm-undname`，`c++filt` 对它会原样返回。这也是 Triage 阶段最容易踩的空转：看到一个 `?` 开头的名字却拿 Itanium 工具硬解，结果是「符号没坏，工具选错」。

如果题目附了 PDB，别再从 PE 里逐个猜：`llvm-pdbutil dump -symbols -types` 或 `dia2dump` 能一次导出全部函数名、类定义与成员偏移，等价于拿到了源码级别的结构信息。PDB 与二进制不匹配时校验 GUID，不要硬套。

### 3. `std::string` 的 SSO：0x10 缓冲、15 字符、22 字符

libstdc++ 新 ABI 的 `std::string` 在 x64 下恰好 32 字节：`+0x00` 是 `_M_p` 指针，`+0x08` 是 `_M_string_length`，`+0x10` 起是 16 字节的本地缓冲 `_M_local_buf[16]`，它在长串模式下复用为 `_M_allocated_capacity`。

SSO 判据只有一条：`_M_p == this + 0x10`。此时字符串躺在对象尾部的 16 字节里，最多 15 个字符加一个 `\0`，所以门限是 0x10 字节缓冲、15 字符；溢出后 `_M_p` 指向堆，长度仍然在 `+0x08`。汇编上极好认：`lea rax, [rbx+0x10]` 紧跟 `cmp [rbx], rax`，不等就跳去长串分支。

老 ABI 的 `std::string`（符号写作 `Ss`）是另一套东西：对象里只有一个指针，指向 `_Rep` 结构（size、capacity、引用计数、柔性数组），写时复制。看到 `lock` 前缀的原子增减或与 `-1` 的比较，先怀疑 COW，别拿 SSO 的 `+0x10` 去套。

```text
libstdc++ __cxx11  32B: +0x00 ptr | +0x08 size | +0x10 buf[16] / cap   SSO <= 15
libc++             24B: +0x00 size<<1 | flag  | +0x01 buf[22]           SSO <= 22
MSVC x64           32B: +0x00 buf[16] / ptr  | +0x10 size | +0x18 res  SSO <= 15
```

libc++ 用 `__short`/`__long` 联合体，长度与短长标志挤在首字节的最低位，短串数据从 `+0x01` 开始、容量 22；MSVC 永远保留 16 字节的 `_Bx._Buf`，靠 `+0x18` 的 `_Myres` 判断，判据是 `_Myres <= 15`。三家缓冲位置与门限都不同，先定标准库再谈布局。

判断 SSO 还有一处陷阱：移动构造会把短串的 `_M_p` 重新指向新对象的 `+0x10`（它是指向自身的自引用指针），所以在寄存器或栈上跟踪裸指针会失效，必须以对象地址为基准比较，不能用上一次见到的指针值。

顺带区分两个相邻类型：`std::string_view` 只有 16 字节（指针 + 长度），没有 SSO 也没有所有权；`std::string` 的 `c_str()` 返回值恒等于 `_M_p`，两者在反汇编里长得像，但前者永远不会 `operator new`，也不会有 `+0x10` 的本地缓冲。

### 4. `vector` 三指针、`map` 红黑树、`unordered_map` 桶数组

`std::vector<T>` 是 24 字节的三个指针：`_M_start`、`_M_finish`、`_M_end_of_storage`。`size()` 被内联成指针减法，所以看到 `sub rsi, rdi` 紧跟 `sar rsi, 2`，就同时读出了元素宽度 4（`int`）与容器类型；`push_back` 的边界是 `_M_finish == _M_end_of_storage`，扩容进 `_M_realloc_insert`，新容量取 `size() + max(size(), n)`，`push_back` 即每次翻倍。

`std::map` 是红黑树：节点基类按 8 字节对齐后是 color@0x00、parent@0x08、left@0x10、right@0x18，键值对从 `+0x20` 开始；整棵树头 40 字节，加 8 字节 `_M_node_count` 共 48 字节。空树的 `_M_parent` 为 0 而左右指针指回头结点自身，这是判空最稳的特征，颜色 `red = 0`、`black = 1`。

`std::unordered_map` 是 `_Hashtable`：桶数组指针、`_M_bucket_count`、`_M_before_begin`、`_M_element_count` 再加 `_M_rehash_policy`（`_M_next_resize` 是 float，最大负载因子默认 1.0）。它的桶里存的是前驱节点而非链表头，遍历时会先取 `bucket[i]` 再沿 `next` 走；桶数取自质数表。

```text
std::vector<T>     24B: +0x00 _M_start | +0x08 _M_finish | +0x10 _M_end_of_storage
_Rb_tree_node_base     : +0x00 color(4B) | +0x08 parent | +0x10 left | +0x18 right
std::map           48B: header(40B) + _M_node_count(8B)，value @0x20
_Hashtable         56B: buckets | single_bucket | bucket_count | before_begin | element_count | policy(16B)
```

`std::set` 与 `map` 同构，只是节点里没有 value；`std::deque` 是「map 指针 + 块大小 + 两个迭代器」，块大小 512 字节。容器认错的代价很高：把 `vector` 当数组读，`size` 会算出 0 或天文数字。

还有一个特化必须记住：`std::vector<bool>` 按位存储，没有元素指针，`operator[]` 返回代理对象，`size()` 与 `capacity()` 都以位为单位。看到「数组」里出现 `bt`/`bts` 或按字节移位取位的读写，先想它而不是 `vector<char>`。

### 5. STL 算法指纹：sort 的门限 16、hash 的两个种子

`std::sort` 是 introsort：先 `__introsort_loop(first, last, 2 * log2(n))`，深度超限转堆排序兜底，最后对长度不超过 16 的区间做插入排序（`_S_threshold = 16`）。指纹是「带深度递减的递归 + 三数取中 + 结尾一段无分支插排」，三样凑齐即可定性。

`std::stable_sort` 不同：先 `operator new(n/2 * sizeof(T))` 申请一半缓冲区再归并，看到大块 `operator new` 后紧跟两段有序合并，就是它而不是 `sort`。

`std::hash<int>`/`hash<long>` 是恒等映射，直接返回键值；`std::hash<std::string>` 走 `_Hash_bytes(data, len, 0xc70f6907UL)`，所以反汇编里 `mov edx, 0xc70f6907` 几乎可以判定该函数服务于 `unordered_map<string, ...>`。FNV 变体按字长取值：32 位用 `0x811c9dc5` 与乘子 `0x01000193`，64 位用 `0xcbf29ce484222325` 与 `0x100000001b3`，libstdc++ 的 `_Fnv_hash_bytes` 两套都实现。

```text
__introsort_loop(first, last, depth = 2 * log2(n)):
    while (last - first > 16):             # _S_threshold
        cut = __unguarded_partition(first, last, median_of_3(...))
        __introsort_loop(cut, last, depth - 1)
        if depth == 0: partial_sort(...)   # 堆排序兜底
        last = cut
__final_insertion_sort(first, last)        # 尾部补插排
```

模板把比较器内联进算法，于是「算法函数」里看不到 `call`，只有展开的 `cmp`/`jcc`。反推顺序是先按 `stride` 定元素类型，再把比较表达式抄出来当排序键；`map::find` 是红黑树下降，`unordered_map::find` 是取模后单链扫描，`lower_bound` 是纯二分，三者的分支形状完全不同。

### 6. `constexpr` 与模板元编程：把算法算成常数

`constexpr` 函数在常量上下文求值，结果直接落成立即数，函数体根本不进二进制；`if constexpr` 只保留命中的分支，另一侧连代码都不生成；`consteval` 强制编译期，运行时连符号都不存在。这类目标的「算法」是被编译器提前执行掉的，静态看到的只有结果。

模板递归更彻底：`template <int N> struct fib { enum { value = ... }; }` 在 `-O2` 下折叠成一个常数，`-O0` 下却会生成 N 层实例与调用链。实例名里的模板实参有固定编码：`Li10E` 是 `int 10`、`Lm32E` 是 `unsigned long 32`、`Lb1E` 是 `true`，依次对应 int、unsigned long、bool。

```text
_ZN3fibILi10EE5valueE        -> fib<10>::value          (L i 10 E)
_ZNSt5arrayIcLm32EE...       -> std::array<char, 32>    (L m 32 E)
_ZNSt9enable_ifILb1EvE4typeE -> enable_if<true, void>   (L b 1 E)
```

可观测残留有三类：`static_assert` 的失败串被 `__assert_fail` 引用，`std::array<char, N>` 的 N 写在类型名里，`enable_if<true, T>` 出现在符号里说明某个重载被选中。反过来用它们就能白拿长度、分支与类型。

恢复手法是把立即数当约束反解：线性变换、CRC 表、哈希表都可以先假设算法族再验证。若题目同时给了 `-O0` 产物，直接对两份二进制做差分，折叠点会以「一边有函数一边只有常数」的形式暴露出来。

留意被 `#if`/`if constexpr` 裁掉的那一侧：它的字符串常量、`static_assert` 文本与类型名常常仍留在只读段里，这些孤儿数据是恢复被裁分支最便宜的线索，比猜控制流靠谱。

## 攻击链与解题流程

**流程总览**：五步是「定 ABI → 解符号 → 推布局 → 认算法 → 落地」。前两步只依赖静态数据，第三步开始需要反编译器，后两步必须回写代码对拍；任何一步的判据不成立就退回上一步，不要带着错误布局继续读。

**判据优先级**：符号 > RTTI 字符串 > 容器数据形状 > 指令模式。前两者几乎不会骗人，后两者在 LTO 与混淆下会失真，冲突时以前者为准。

### Step 1：定 ABI 与标准库

**目的**：先决定读 `_Z` 还是 `?`，以及 SSO、容器布局该套哪一套，避免整篇分析建立在错误前提上。
**命令**：`file ./chall`，`readelf -d ./chall | grep NEEDED`，`nm -D ./chall | grep -E 'GLIBCXX|CXXABI'`，再 `strings -a ./chall | grep -E 'libc\+\+|msvcp|__cxx11'`。
**失败分支**：静态链接时没有 NEEDED，改看 `.comment` 段与符号里是否存在 `_ZNSt7__cxx1112basic_string`（新 ABI）或 `Ss`（老 ABI）；两者都没有就按 MSVC 或裁剪过的 C 风格 C++ 处理。

### Step 2：批量解修饰并聚类

**目的**：把符号还原成「容器 + 类型 + 方法」的可读清单，找出同一模板的多份实例并排序。
**命令**：`nm ./chall | awk '{print $3}' | grep '^_Z' | c++filt | sort | uniq -c | sort -rn | head -50`；MSVC 用 `dumpbin /SYMBOLS chall.exe | llvm-undname`。
**失败分支**：strip 后符号为空，改用 RTTI 字符串（`_ZTS`、`??_R0`）与动态导出表做锚点；导入表里 `__cxa_throw`、`_M_realloc_insert` 一类名字即使被裁也常留着。

### Step 3：用类型参数推元素宽度与容器种类

**目的**：从 `vector<int>`、`basic_string` 这类符号直接得到 stride 与布局，省掉逐条指令猜字段的功夫。
**命令**：`c++filt _ZNSt6vectorIiSaIiEE9push_backERKi` 后按 `sizeof(T)` 对照 `sub`/`sar` 常量；对 `_M_realloc_insert` 做交叉引用定位全部扩容点，再看每处附近的 `operator new` 大小。
**失败分支**：模板被完全内联、符号消失时，改按「三指针 + 指针差右移」的模式搜函数，或找 `memmove`/`operator new` 的调用者反推容量字段。

### Step 4：识别算法骨架

**目的**：把被折叠或被内联的控制流还原成已知算法，再用算法语义反推输入输出关系。
**命令**：搜 `0xc70f6907`（string hash）、`0x01000193` 与 `0x811c9dc5`（FNV）、`__introsort_loop` 与门限 `0x10`、只读段的质数桶表；有 `-O0` 版本时先看调用图再回到 `-O2` 版本对齐。
**失败分支**：LTO 与 ICF 把 `sort` 与业务代码合并，改按「比较 + 交换 + 16 元素门限」的形状认；仍不成就在动态调试里对比较次数与规模下断点，用运行期数据反推。

### Step 5：落地类型并重写算法

**目的**：把反编译里的 `void*` 运算变成结构体字段，再写成可运行的等价实现并与原程序对拍。
**命令**：在 IDA 的 `Local Types` 里按偏移建结构体并对构造函数 `apply_cdecl`，用体积验证（string 32、vector 24、map 48）；Ghidra 侧用结构体编辑器对齐同样的偏移。
**失败分支**：字段重叠说明是 union 或空基类优化，先按虚表与基类偏移拆开；偏移对不上就回 Step 3 复核 stride，不要硬改结构体迁就反编译结果。

## 常见变体与绕过

下面每条的格式是「变体特征 → 应对」。命中哪条只做对应的验证，不要把所有变体都试一遍，那会把时间耗在互斥的假设上。

- 老 ABI 的 COW 串（`Ss`）：对象里只有一个指针，写前原子自增 → 别用 `+0x10` 判 SSO，改看 `_Rep` 的引用计数与 `lock` 前缀。
- 静态链接加 strip：符号全空但 `_ZTS`/`_ZTI` 字符串仍在只读段 → 从 typeinfo 名反查虚表，再由虚表交叉引用找构造函数。
- LTO 与 ICF：多个实例被合并成一份，符号只剩一个 → 按调用点实际类型重新实例化，或用 `-fno-lto` 的对照版本比对。
- MSVC 的 `/GL` 全程序优化：`?$` 名字被局部化 → 但 `??_R0` RTTI 与 `??_C@` 字符串常量仍在，用它们重建类层次。
- 模板元编程混淆：算法被折叠成常数或几十条立即数运算 → 先 dump 只读段，把常数当约束反解，再验证候选算法。
- `-fno-rtti`：没有 `_ZTI`，虚表里的 typeinfo 槽为 0 → 只能靠 vtable 布局、`__cxa_throw` 参数与析构调用顺序推断类型。
- 异常与虚表混用：`_ZTV`、`_ZTI` 与 landing pad 同时出现 → 先定虚表再定 catch 类型，别把 landing pad 当虚函数地址填进结构体。
- 自定义分配器：`vector` 仍是三指针，但扩容逻辑搬进 `allocate` → 追到分配器实现才能算准容量与增长曲线。

## 工具与脚本模板

下列工具按「先静态后动态」排列，前六条覆盖符号与段信息，后六条负责落地与运行期验证。

    - `c++filt`：Itanium 反修饰，`c++filt < syms.txt` 批量还原，`-n` 关掉下划线前缀处理
    - `llvm-cxxfilt`：LLVM 版反修饰，对 `St7__cxx11` 这类超长符号更稳，适配 Clang 产物
    - `undname`：MSVC 反修饰（VS 自带），`?$` 模板名与 `??_R` RTTI 名都能解
    - `llvm-undname`：跨平台替代，不必装 VS，输入 `dumpbin /SYMBOLS` 的原始输出
    - `nm -C` 与 `objdump -d -C`：解修饰后直接读函数体，`-C` 让交叉引用也用可读名
    - `readelf -Ws`：看 `_ZTV`/`_ZTI`/`_ZTS` 的大小与可见性，判断是否保留了 RTTI
    - `strings -a -t x`：带偏移捞 `_ZTS`、`__cxx11` 与标准库版本串，先定位只读段再反查
    - IDA `Local Types`：按 32/24/48 的体积门限建 string、vector、map 结构体并批量应用
    - Ghidra 的 Demangler 与类恢复：从 vtable 自动生成类与虚函数表，再人工补偏移
    - `gdb` 与 `Frida`：在 `push_back`、`_M_realloc_insert` 上下断点，直接看 stride 与容量增长
    - 自写 stride 扫描脚本：统计 `sub rax, rbx; sar rax, k` 里的 `k`，反推元素宽度并聚类
    - `-fdump-class-hierarchy`：在自己编译的样本上看真实布局，作为目标布局的参照系

## 易错点与验证

表格按「看到的现象」索引，不要按自己的猜测索引；每条的对策都是可执行的下一步命令或判据。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `c++filt` 原样输出，名字没变 | 目标是 MSVC 的 `?` 修饰，或名字被截断 | 先按 `_Z` 与 `?` 分流选工具，再看末尾 `@Z` 是否完整 |
| 按 `ptr == obj+0x10` 判 SSO 全部失败 | 目标是老 ABI 的 COW 串（`Ss`） | 改查 `_Rep` 引用计数与 `lock` 前缀，或先确认 `__cxx11` 是否出现 |
| `vector` 的 size 算出 0 或天文数字 | 把 `_M_end_of_storage` 当 `_M_finish`，三指针顺序读反 | 用 `push_back` 里的相等比较锁定 `_M_finish`，size 用指针差除以 stride |
| `map` 节点在 `+0x20` 读出垃圾 | 漏掉 4 字节颜色字段后的对齐 | 按 8 字节对齐读 color@0x00、parent@0x08、left@0x10、right@0x18、value@0x20 |
| `std::sort` 被当成手写快排 | 没注意到深度递减参数与 16 元素门限 | 数深度实参与 `0x10` 比较，结尾一段插排即 introsort |
| 循环里的 `0xc70f6907` 被当成加密常量 | 它是 libstdc++ `_Hash_bytes` 的种子 | 按 MurmurHash 变体还原，或拿候选 key 直接对拍验证 |

验证要点：

- 把符号按「容器 + 元素类型」分组，同族方法应成簇出现且函数大小接近，簇外出现同形状函数就说明有漏掉的实例。
- 对字符串写入点下断点，短串应落在对象 `+0x10`，长串在堆上且 `+0x08` 仍等于长度，两条同时成立才算认对布局。
- `std::sort` 断点观察递归深度不超过 `2*log2(n)`，且区间长度一到 16 就直接进插入排序。
- hash 容器的 `bucket_count` 应取自质数序列，且 `size / bucket_count` 不超过 1.0，越界说明把别的表当成了桶数组。
- 用 `-O0` 重编同源骨架做对照，函数数量与常量位置一致时，才能确认目标里哪部分是折叠、哪部分是内联。

## 进阶方向

- 写一个双引擎反修饰器，把 Itanium 与 MSVC 的名字统一输出成「类型参数 → 元素宽度 → 字段偏移」的结构体草稿。
- 在可控样本上用 `-fdump-class-hierarchy` 生成模板实例的真值表，再对照优化后的二进制反推识别规则。
- 把 `std::sort` 内联后的比较链用符号执行抽成表达式，自动恢复排序键与比较语义。
- 逆向 `constexpr` 生成的大表：从只读段的熵与自相关找表边界，再用候选索引函数拟合。
- 对比 libstdc++、libc++、MSVC 三套 hash 容器策略，做成脚本自动判定标准库与桶增长曲线。
- 把 vtable、RTTI 图与异常表里的 catch 类型合并，重建多继承下的子对象偏移。
- 用 PCode 或 microcode 把模板内联后的 `cmp` 链提升成高级比较表达式，减少人工抄写错误。
- 研究 GCC 的 `__cxx11` 双 ABI 共存：同一二进制里 `Ss` 与 `St7__cxx11...` 可能同时出现，写脚本按符号分流各自解析。

## 参考来源

1. Itanium C++ ABI 规范（名字修饰、类布局、异常处理三章）
2. Microsoft C++ 名字修饰规范（Decorated Names 条目）
3. libstdc++ 源码中的 `bits/basic_string.h`、`bits/stl_vector.h`、`bits/stl_tree.h`、`bits/hashtable.h`
4. libc++ 源码中的 `include/string`、`include/vector`、`include/__hash_table`
5. LLVM 的 Demangle 库与 `llvm-undname` 工具实现
6. 《Reverse Engineering for Beginners》C++ 章节与《C++ 反汇编与逆向分析技术揭秘》
