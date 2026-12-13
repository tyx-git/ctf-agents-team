---
title: "CTF Pwn - C++ shared_ptr/unique_ptr 与 UAF"
categories: ["pwn"]
topics:
  - "shared_ptr 控制块布局与引用计数"
  - "make_shared 合并分配与对象偏移"
  - "unique_ptr 生命周期误用与悬垂"
  - "虚表指针覆盖与多继承偏移"
  - "ASan 定位 UAF 与利用原语"
signals:
  - "题目源码或反汇编出现 std::shared_ptr / __shared_count / _Sp_counted_base 符号"
  - "堆块前 16 字节为引用计数（小整数 1/2）且对象指针落在块内偏移 0x10"
  - "崩溃栈包含 _M_release / _M_dispose / __shared_ptr 析构"
  - "二进制动态链接 libstdc++.so.6 或 libc++.so.1"
  - "菜单题出现 new/delete 与 virtual 函数调用（vptr 位于对象首 8 字节）"
  - "ASan 报 heap-use-after-free 并打印 freed by thread T0"
  - "符号表含 _ZTV / _ZTI / _ZdlPv 或 itanium ABI mangled 名"
load_when: "题目用 C++ 编写、堆对象带虚函数或智能指针，需要判断 UAF 可利用性与控制块布局时加载本文"
---

# CTF Pwn - C++ shared_ptr/unique_ptr 与 UAF

> **适用版本**：libstdc++（GCC 7–14，`_Sp_counted_base` 布局稳定）；libc++（LLVM 12–19，`__shared_weak_count` 三字段布局）；Itanium C++ ABI；glibc 2.27–2.41 堆实现
> **最后更新**：2026-12-13
> **覆盖**：控制块布局与引用计数、make_shared 合并分配偏移、unique_ptr 悬垂、虚表覆盖与多继承 thunk、ASan 定位、从 UAF 到任意写
> **参考**：cppreference shared_ptr/unique_ptr、Itanium C++ ABI 规范、libstdc++ 源码、AddressSanitizer 文档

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

- **看到源码里出现 `std::shared_ptr<T>`**：说明每个对象旁有一个控制块（control block），布局是「vptr + 强引用计数 + 弱引用计数」，覆写它可以劫持析构期的虚调用。
- **看到 `std::make_shared<T>()`**：控制块与对象在同一块内存中（合并分配），对象指针位于 malloc 返回地址 + 0x10，free 的却是原始指针，偏移算错必崩。
- **看到 `new T` + `std::shared_ptr<T>(ptr)`**：两次独立分配，控制块是单独一块 0x20 大小的 chunk，先释放谁取决于引用计数归零顺序。
- **看到 `std::unique_ptr<T>`**：没有控制块，`sizeof` 通常等于裸指针（8 字节），UAF 只可能来自 `release()` 后继续使用或 `reset()` 后残留裸指针。
- **看到类里有 `virtual` 函数**：对象首 8 字节是 vptr，任何 UAF 后重新占位的 chunk 都能覆盖 vptr，下一次虚调用即控制流劫持。
- **看到 `_ZTV` / `_ZTI` 符号**：说明二进制带 RTTI 与虚表，`dynamic_cast` 与 `typeid` 会读 vtable[-1]/[-2]，伪造对象时这两个槽必须自洽。
- **看到崩溃栈里 `_M_release()` → `_M_dispose()` → `operator delete`**：这是引用计数归零后的析构路径，说明 UAF 发生在「对象已释放但仍有 shared_ptr 指向」的窗口。
- **看到堆块开头是 `0x1`、`0x2` 这类小整数**：极可能是控制块的强/弱引用计数，两个 4 字节紧挨着，覆盖时注意不要顺手把 vptr 写坏。
- **看到 `std::vector<T>` 或 `std::string` 作为成员**：对象内部还持有堆指针，UAF 后可先泄露出这些指针（show 功能）再打堆布局。
- **看到 `std::string` 内容 ≤15 字节**：走 SSO，数据存在对象内部（偏移 0x10），不是堆指针；超过 15 字节才堆分配。
- **看到 ASan 输出 `heap-use-after-free ... freed by thread T0 here`**：直接给出分配栈与释放栈，比 gdb 手工回溯快得多。
- **看到 `enable_shared_from_this`**：对象内含一个 `weak_ptr` 成员，`shared_from_this()` 在对象已析构时会抛 `bad_weak_ptr`，但若控制块被重用则会返回悬垂指针。

- **看到 `operator new` / `operator delete` 被重载**：说明题目自定义了分配器，尺寸与对齐可能被改写，必须先读重载实现再算偏移。
- **看到 `std::function`/`std::map` 成员**：内部持有堆指针与 vptr 的组合，UAF 后可先从 `std::function` 的目标指针下手，它比 vptr 更容易预测。
- **看到二进制同时引用 `libstdc++.so.6` 与 `libc.so.6` 且 RELRO 为 Full**：GOT 不可写，利用点只能落在堆对象与函数指针上。

### 决策：看到 X 就做 Y

- 有 `virtual` 且有 UAF → 优先抢在释放后占位同尺寸 chunk 覆盖 vptr，收益最高。
- 只有 `unique_ptr` 且无虚函数 → 转向覆盖对象内的数据指针（如 `std::string`/`std::vector` 的 data 指针）做任意读写。
- 有 `make_shared` → 先确认对象在 chunk+0x10，构造 fake 控制块时要保留 vptr 指向合法 vtable 才能走完析构。
- 程序有 show 功能且对象含 `std::string` → 先泄露出堆地址与 libc 地址，再设计第二次分配。
- 引用计数被清零但对象仍可达 → 走「伪造控制块让 `_M_dispose` 调用任意函数指针」路线。
- 开了 ASan 的题目 → 不要试图构造真实利用，重点转为定位逻辑漏洞与报告崩溃点。

- 题目给的是 `std::map`/`std::set` 且 key 是对象 → 树节点里存的是对象副本，释放主对象不会释放节点，改从节点侧找 UAF。
- 完全没有虚函数且无智能指针 → 这不是 C++ 对象题，转回普通堆题路线（tcache/unsorted）分析。

### 补测清单（按序执行，命中即止）

1. `file ./pwn; ldd ./pwn | grep -E 'stdc++|libc\+\+'`：确认 C++ 运行时与版本。
2. `nm -C ./pwn | grep -E 'shared_ptr|unique_ptr|_Sp_counted'`：把 mangled 名还原，定位关键结构。
3. `readelf -s ./pwn | grep _ZTV`：统计虚表数量，判断有多少类可被 vptr 覆盖利用。
4. `objdump -d ./pwn | grep -c 'call.*\*'`：虚调用点数量，决定 UAF 后的可控面。
5. 运行程序，`add` 两次后 `delete` 一次，观察 `show` 是否返回旧数据：直接验证 UAF 是否存在。
6. `gdb -q ./pwn -ex 'set print demangle on'`：确认能否用 C++ 名称断点（`break T::~T`）。

## 核心知识点

### shared_ptr 的布局与控制块

- `shared_ptr<T>` 的大小是 16 字节（两个指针）：`_M_ptr`（对象地址）与 `_M_refcount._M_pi`（控制块地址），顺序在不同实现中可能相反，需按符号确认。
- libstdc++ 的控制块基类 `_Sp_counted_base` 在 64 位下是 16 字节：偏移 0 是 vptr，0x8 是 `_M_use_count`（4 字节强引用），0xc 是 `_M_weak_count`（4 字节弱引用）。
- 强弱计数是 `_Atomic_word`（int），强计数归零触发 `_M_dispose()`（虚函数，销毁对象），弱计数归零触发 `_M_destroy()`（虚函数，释放控制块）。
- 两个虚函数都在 vtable 中，因此覆写控制块 vptr 即可在析构时劫持控制流，参数是 `this`（控制块地址）。
- 拷贝 shared_ptr 只增加强计数，不复制对象；`use_count()` 读的就是 `_M_use_count`。
- `weak_ptr::lock()` 在强计数为 0 时返回空 shared_ptr，但在「强计数已减、控制块未释放」的窗口里可能竞态成功。
- libc++ 的 `__shared_weak_count` 是 24 字节布局：vptr、`__shared_owners_`、`__shared_weak_owners_`，与 libstdc++ 不通用，跨实现偏移必错。
- 引用计数递减发生在 `~shared_ptr` 中，即作用域结束或 `reset()`；这意味着「最后一个 shared_ptr 析构」的位置就是 UAF 的起点。
- 控制块有「就地删除器」与「外部删除器」两种派生：`_Sp_counted_ptr`（外部）与 `_Sp_counted_ptr_inplace`（就地），后者由 `make_shared` 使用。
- 自定义 deleter 会改变控制块大小（存 deleter 对象），但 vptr 仍在偏移 0，劫持思路不变。
- 若对象是数组（`shared_ptr<T[]>`），C++17 起支持，控制块类型不同但布局一致。
- 引用计数是原子操作，多线程下递减顺序不确定，但 CTF 单线程题里就是确定的「最后一个析构者释放」。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判断是否 make_shared | 对象地址 - malloc 返回地址 == 0x10 | 按就地控制块布局改写 |
| 找控制块 | 对象地址往前 0x10，首 8 字节指向代码段 | `x/4gx obj-0x10` 验证 |
| 判断强弱计数 | 偏移 0x8/0xc 是 1~3 的小整数 | 改强计数为 1 可延后释放 |
| 虚调用劫持点 | 控制块 vptr 被覆盖后 `_M_dispose` 跳飞 | 把 vptr 指向伪造 vtable |

```cpp
// 典型脆弱模式：释放后仍保留裸指针
struct Session { virtual void run(); char buf[0x40]; };
std::shared_ptr<Session> g;
void del() { g.reset(); }          // 强计数归零，对象被 free
void use() { Session* p = g.get(); p->run(); }  // UAF -> 虚调用
```

### make_shared 与合并分配

- `make_shared<T>(args...)` 只做一次分配：`_Sp_counted_ptr_inplace<T>` 内嵌控制块与 `T` 对象，减少一次 malloc 与一次指针跳转。
- 典型布局：`[vptr 8][use 4][weak 4][T 对象...]`，因此对象地址 = chunk 用户区 + 0x10，`T` 的对齐要求高于 16 时会再填充。
- `operator delete` 收到的是 chunk 起点（控制块地址），不是对象地址；手工 free 对象指针会触发 `free(): invalid pointer`。
- 释放顺序：强计数归零 → `_M_dispose()` 调用 `T::~T()`（就地析构，不 free）→ 弱计数归零 → `_M_destroy()` 才真正 free 整块。
- 这意味着只要还有 `weak_ptr` 存活，整块 chunk 就不会回到 allocator，UAF 窗口被拉长，是堆喷的好靶子。
- 反向利用：`weak_ptr` 全部析构后 chunk 才释放，因此在窗口内喷射同尺寸 chunk 可以稳定覆盖对象区。
- `make_shared` 的对象内存不可单独释放，`shared_ptr` 的 `get()` 与 chunk 起点差 0x10，泄露时注意换算。
- 若 `T` 含 `std::string` 成员（SSO 15 字节），对象区偏移 0x10 起就是字符串内容，覆盖它可以伪造任意内容。
- 对象区大小 = `sizeof(T)` 向上对齐到 `alignof(T)`，`sizeof` 与 chunk 大小的换算要按 `request2size` 规则走。
- 对同一个 `T`，`make_shared<T>()` 与 `shared_ptr<T>(new T)` 的 chunk 大小不同，堆喷时选哪一种取决于目标分配点。
- C++17 的 `make_shared<T[]>` 会为数组元素逐个构造，异常时逐个析构，布局仍是「控制块 + 数组」。
- 判断是否合并分配的最快方法：`gdb` 里 `p *(void**)obj` 看对象首 8 字节是否为 vptr，再 `x/4gx obj-0x10` 看计数是否为 1。

```bash
# gdb 里确认 make_shared 布局
p/x (void*)obj
x/6gx (char*)obj - 0x10
# 期望: [vtable][1][1][对象首字段...]  —— 强/弱计数各 1
```

### unique_ptr 与生命周期误用

- `unique_ptr<T>` 在默认 deleter 下大小 = 8 字节（就是裸指针），`sizeof` 与 `T*` 相同，没有控制块也没有引用计数。
- `release()` 交出所有权但不析构，返回裸指针；若调用方忘记接管，对象泄漏但不会立即 UAF。
- `reset(p)` 先销毁旧对象再接管新对象；若 `p` 恰好指向旧对象自身（`u.reset(u.get())`），就是标准 UAF。
- `std::move(u)` 后源指针置空，但若代码在 move 之后仍解引用源（误以为还有效），读到的是空指针而非 UAF。
- 容器 `std::vector<std::unique_ptr<T>>` 在 `erase` 时析构元素，若外部还存了裸指针就是悬垂。
- 自定义 deleter 会增大对象尺寸（空基类优化可让无状态 deleter 仍为 8 字节，有状态则变大）。
- `unique_ptr<T[]>` 使用 `delete[]`，与 `unique_ptr<T>` 的 `delete` 不匹配会造成堆元数据破坏。
- `unique_ptr` 不能拷贝，因此不存在「多所有者」型 UAF；它的 UAF 全部来自「原始指针逃逸」。
- 与 `shared_ptr` 混用时，`shared_ptr<T>(u.release())` 会新建控制块，若别处还持有原 `unique_ptr` 的裸指针则形成双释放。
- `make_unique` 是异常安全的推荐写法，但仍可能在构造参数求值顺序上出现「先 new 后抛异常」的泄漏，与 UAF 无关。
- 判断对象是否被 `unique_ptr` 管理：看析构点是否只有一处 `operator delete`，且没有引用计数操作。
- 若题目只给 `unique_ptr`，攻击面通常转移到对象内部的数据指针与长度字段，而不是 vptr（除非同时有虚函数）。

### 虚表指针与多继承偏移

- 有虚函数的对象，首 8 字节是 vptr，指向该类的 vtable；vtable 前两个槽是 `offset-to-top` 与 `typeinfo` 指针（Itanium ABI）。
- 虚调用编译为「加载 vptr → 加载 vtable[slot] → 间接调用」，因此只需覆盖 vptr 与目标槽，就能跳到任意地址。
- 虚析构函数占两个槽（complete 与 deleting destructor），覆盖时要注意调用的是哪一个。
- 单继承下对象指针与基类子对象指针相同；多继承下第二基类子对象有固定偏移，vtable 里存的是 thunk（先调整 `this` 再跳）。
- 因此多继承对象的 `this` 在调用前会被加上偏移，伪造对象时要让「调整后的地址」也指向可控内存。
- `dynamic_cast` 依赖 vtable[-1] 的 typeinfo，伪造 vptr 时要让 -1 槽指向一个合法 `type_info`，否则抛 `bad_cast` 或崩在 RTTI 代码里。
- 虚继承产生 virtual base 偏移表（vbtable），布局更复杂，CTF 中少见但一旦出现，偏移必须用 `pahole`/调试器实测。
- 有虚函数的类不能是 trivially copyable，`memcpy` 复制对象会共享 vptr，这本身不构成漏洞，但会掩盖真实生命周期。
- C++ 的 `delete this` 惯用法配合虚析构，会让「对象自己释放自己」成为合法路径，UAF 常出现在这之后。
- vptr 覆盖的收益是「一次写换一次调用」，比覆盖函数指针更可靠，因为虚调用点通常多于显式函数指针。
- 如果开了 CFI（`-fsanitize=cfi` 或 `-fcf-protection`），伪造 vtable 会被类型检查拦住，需要让 vtable 结构完全合法。
- 判断 vptr 是否被覆盖：`x/gx obj` 得到的地址若不在 `readelf -S` 的 `.data.rel.ro`/`.rodata` 范围内，就是被改过。

### UAF 的检测与定位

- 编译时加 `-fsanitize=address -g -O1`，ASan 会在 free 后投毒并报告 `heap-use-after-free`，附带分配与释放的完整栈。
- `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1` 让进程在首个错误处停下，便于 gdb 跟进。
- `-D_GLIBCXX_DEBUG` 会启用容器的调试模式，改变容器布局（迭代器变胖），**会破坏依赖布局的利用**，只在定位阶段用。
- `-D_GLIBCXX_ASSERTIONS` 只加边界检查，不改变布局，是更安全的折中。
- gdb 调试 C++ 时用 `set print demangle on`、`break 'T::method()'`，并用 `ptype` 看对象内存布局。
- `pahole ./pwn`（需 DWARF）可直接打印类的字段偏移与填充，比手工推快得多。
- 用 `info vtbl obj` 在 gdb 中查看对象 vtable，确认槽位与符号对应关系。
- Valgrind 的 `--tool=memcheck` 也能报 UAF，但对堆布局的干扰比 ASan 大，且不支持某些原子操作。
- 复现 UAF 的最小步骤：分配 → 释放 → 触发使用，三步之间若有 show 功能可插入泄露。
- 若程序有 canary，UAF 覆盖 vptr 通常不触碰栈，因此 canary 不构成障碍；但 PIE 仍是障碍，需要先泄露代码基址。
- `ltrace -e malloc+free+_Znwm+_ZdlPv` 能看到 C++ new/delete 的调用序列，快速画出对象生命周期。
- 崩溃若发生在 `_M_release` 内部，多半是控制块被覆盖或强计数被改坏，优先检查 `obj-0x10` 附近。

### 从 UAF 到控制流

- 第一原语通常是「UAF + show」泄露：重新占位同尺寸 chunk，写入已知标记，再用 show 读回，确认重叠成功。
- 第二原语是 vptr 覆盖：把 vptr 指向可写内存中伪造的 vtable（首槽放目标地址），触发挥发。
- 若无 show，可用「析构时的 `operator delete` 参数」做信息推断，或利用错误消息泄露指针。
- 目标函数常见选择：`system("/bin/sh")` 需要控制 `this`（rdi/x0）指向命令串；`one_gadget` 需要满足寄存器约束。
- `_M_dispose` 的调用约定是 `this` 传控制块地址，因此把控制块起始处写成命令串、vtable 槽指向 `system` 即可。
- 若目标是 `setcontext`，控制块地址会进 rdi，正好可以指向伪造的 ucontext，实现全寄存器恢复。
- 堆喷尺寸要匹配被释放的 chunk 大小（含控制块的 0x20 + `sizeof(T)`），差 0x10 就会分到别的 bin。
- tcache 下同一尺寸的 7 个 chunk 会被缓存，第 8 次分配才走 fastbin/smallbin，喷的时候要算上这个上限。
- glibc 2.32+ 的 safe-linking 会异或 chunk 地址，泄露堆地址后要还原 `fd = ptr ^ (chunk_addr >> 12)`。
- Tcache key（2.29+）会阻止 double free，需先覆写 `key` 字段或改走 fastbin。
- 若对象含 `std::string`（堆分配），改写其 data 指针与 size 可得到任意读，是比 vptr 更稳的路线。
- 最终成功率取决于 PIE/libc 泄露是否可靠；没有泄露时应先找任何能打印指针的功能（错误信息、长度回显）。

### 尺寸换算与堆喷协同

- C++ 的 `new` 最终走 `malloc`，请求尺寸 = `sizeof(T)`，实际 chunk 大小按 `request2size` 加 8 字节头并对齐到 16。
- `make_shared<T>` 请求尺寸 = `sizeof(_Sp_counted_ptr_inplace<T>)` = 0x10（控制块）+ `sizeof(T)`（对齐后），比 `shared_ptr<T>(new T)` 多一次分配但不一定更大。
- 判断箱子归属：`chunk_size - 8 >= req` 且落进对应 bin 区间；tcache 每个尺寸最多缓存 7 个，喷第 8 个才开始从 bin 取。
- 若要复用被释放的对象 chunk，喷入的请求尺寸必须落在同一 tcache 尺寸类，差 0x10 通常仍是同一类（0x30/0x40），但跨类就失败。
- glibc 2.29+ 的 tcache 有 `key` 字段，double free 会被检出；`shared_ptr` 双控制块场景要先清 `key`。
- glibc 2.32+ 的 safe-linking 对 tcache/fastbin 的 `fd` 做 `ptr ^ (pos >> 12)` 编码，泄露堆基址后才能构造。
- `std::string` 长字符串分配尺寸 = `len + 1`（含结尾 `\0`），长度可控时是最方便的尺寸调节器。
- `std::vector<T>` 的扩容按 2 倍增长，插入时会出现「旧 buffer 释放 + 新 buffer 分配」，是天然的 UAF 触发器。
- 堆喷用 `add(size, data)` 时，把 payload 写成「对象区内容 + 控制块内容」两段，分别对齐到 0x10 与 chunk 起点，避免互相踩踏。
- 若题目限制分配次数（如最多 16 个），把有限的分配全部用在「占位 + 泄露 + 覆盖」三件事上，不要浪费在试探尺寸。

## 攻击链与解题流程

### Step 1：判定 C++ 运行时与对象布局

**目的**：确认 libstdc++/libc++、是否 make_shared、对象大小与 vptr 位置，决定后续覆盖点。

**命令**：`nm -C ./pwn | grep -E 'shared_ptr|unique_ptr|_Sp_counted'`；`pahole ./pwn | head -60`；`readelf -s ./pwn | grep _ZTV`

**失败分支**：若二进制 strip 且无 DWARF，改用「运行时观察」：在 `new` 返回处下断点，`x/8gx` 打印 chunk 内容，按 vptr 与计数值反推布局。

### Step 2：确认 UAF 窗口与可观测泄露

**目的**：证明对象释放后仍可访问，并找到能把指针打印出来的功能。

**命令**：`ltrace -e 'malloc+free+_Znwm+_ZdlPv' ./pwn`，配合菜单 `add/show/delete` 手工操作；gdb 中对对象地址下 `watch *(long*)$obj`。

**失败分支**：若 `show` 在释放后返回空，说明对象被置空，改找「容器未清空」或「weak_ptr 未过期」的路径；若程序立即退出，改用 `catch syscall exit_group` 前抓取。

### Step 3：精确重叠与堆布局控制

**目的**：用同尺寸 chunk 稳定占位被释放的对象区，并验证写入落在预期偏移。

**命令**：`python3 exp.py`，脚本内用 pwntools 发送 `add(size, payload)`；gdb 中 `x/16gx $chunk` 与 payload 逐字节比对。

**失败分支**：若分配落不到目标地址，检查 tcache 上限与 `request2size` 换算；若被 safe-linking 干扰，先泄露堆地址再构造 `fd`。

### Step 4：构造劫持原语

**目的**：把 vptr 或数据指针改成目标，触发虚调用/任意读写。

**命令**：在 payload 中写入 `p64(fake_vtable)` + 参数；`fake_vtable` 放在已知可写段或堆上，首槽放 `system`/`one_gadget`。

**失败分支**：若崩在 `dynamic_cast`/RTTI，补齐 vtable[-1] 的 typeinfo；若 `this` 不指向命令串，改用 `setcontext` 或调整对象内偏移。

### Step 5：稳定化与远程落地

**目的**：把本地链适配远程 libc/编译器差异，处理 ASLR 与交互节奏。

**命令**：`remote(host, port)` + 泄露计算 `libc.address`；本地用题目自带 libc 复测同一偏移。

**失败分支**：若远程编译器不同导致对象大小变化，用泄露的 chunk 内容反推 `sizeof(T)`；若远程无 show，改用长度回显或错误信息泄露。

## 常见变体与绕过

- **make_shared 就地 UAF**：对象区在 chunk+0x10，覆盖时保住控制块 vptr；判据是 `obj-0x10` 处计数仍为小整数。
- **控制块 vptr 劫持**：强计数归零触发 `_M_dispose`；判据是崩溃栈出现 `_M_dispose` 且 rdi 指向控制块。
- **weak_ptr 延长窗口**：弱计数未归零时 chunk 不释放，可反复喷；判据是 `obj-0x8`（弱计数）大于 0。
- **虚表覆盖**：改对象首 8 字节指向伪造 vtable；判据是 `x/gx obj` 的值不在 `.data.rel.ro` 段内。
- **多继承 thunk 偏移**：第二基类调用前 `this` 被加偏移；判据是反汇编中 `lea rdi, [rdi+0xXX]` 后再 `call`。
- **std::string 数据指针改写**：SSO 之外 `string` 对象首 8 字节是堆指针；判据是改后 `show` 打印出目标地址内容。
- **vector 三指针覆盖**：`begin/end/cap` 三指针可造任意读写；判据是 `size()` 返回异常大的值。
- **double free via shared_ptr 双控制块**：同一裸指针构造两个 shared_ptr，两个控制块各自归零；判据是 free 日志同一地址出现两次。
- **`enable_shared_from_this` 悬垂**：对象析构后控制块被重用，`shared_from_this` 返回旧地址；判据是返回指针等于已释放 chunk。
- **CFI 下的合法伪造**：vtable 结构必须完全符合类型信息；判据是 `_ZTV` 附近存在可复用的合法 vtable 前缀。
- **libc++ 布局**：控制块 24 字节、计数为 8 字节；判据是 `obj-0x18` 处出现 vptr 且计数为 8 字节对齐。

- **`std::function` 目标指针覆盖**：`function` 内部存可调用对象指针；判据是覆盖后调用处 `call *0x18(%rax)` 跳到目标。
- **`std::map` 节点复用**：红黑树节点含三个指针与颜色位；判据是 `show` 遍历时按伪造的父子指针读到目标地址。
- **异常展开路径**：构造析构抛异常触发 `terminate` 前的清理链；判据是崩溃栈出现 `__cxa_throw` 与 `_M_release` 交织。

## 工具与脚本模板

- `nm -C ./pwn`：还原 mangled 名，快速定位 `shared_ptr`/`unique_ptr` 相关符号。
- `readelf -s ./pwn | grep -E '_ZTV|_ZTI|_ZdlPv|_Znwm'`：虚表、类型信息与 new/delete 入口。
- `pahole ./pwn`：按 DWARF 打印类字段偏移与填充，需 `-g` 编译。
- `objdump -d -C ./pwn`：反汇编并还原 C++ 名，定位虚调用点（`call *(%rax)` 形态）。
- `gdb` + `set print demangle on` + `info vtbl`：运行时查看对象 vtable 槽位。
- `ltrace -e 'malloc+free+_Znwm+_ZdlPv'`：跟踪 C++ 分配释放序列，画生命周期。
- `-fsanitize=address`：定位 UAF 与越界，输出分配/释放双栈。
- `valgrind --tool=memcheck --track-origins=yes`：无 ASan 时的替代，注意其对堆布局的干扰。
- `pwntools`：`ELF`、`ROP`、`process` 与 `p64` 构造 payload，配合菜单交互。
- `heapinfo`/`pwncli` 插件：gdb 内可视化 tcache/fastbin，确认重叠是否成功。
- `c++filt _ZNSt10shared_ptrI7SessionE...`：离线还原单个符号，脚本里批量处理。
- `checksec`：PIE/RELRO 判定；C++ 题通常 Full RELRO，GOT 不可写，重点转向 vptr 与堆。

- `objdump -d -C ./pwn | grep -A2 'call.*\*'`：把虚调用点连上下文一起看，确认 `this` 在调用前是否被加偏移。
- `g++ -S -fverbose-asm`：小样例编译成汇编，对照理解 make_shared 与虚调用的实际代码形态。

```gdb
# gdb 里检查 shared_ptr 对象布局（依赖 debug symbols）
set print demangle on
break Session::run
run
info vtbl this
x/6gx (char*)this - 0x10      # 控制块: vptr, use, weak, ...
p *(void**)this               # vptr 是否落在 .data.rel.ro
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| free 时 `invalid pointer` | 把对象指针（chunk+0x10）当 chunk 起点 free | 记录 malloc 返回地址，free 用原始指针 |
| 覆盖后第一次虚调用就崩 | vptr 被写坏但 vtable 槽未布置 | 先构造完整 fake vtable，再改 vptr |
| 堆喷总是分不到目标 chunk | 尺寸差 0x10（控制块未计入） | 按 `request2size(sizeof(T)+0x10)` 申请 |
| `dynamic_cast` 抛 `bad_cast` | vtable[-1] 的 typeinfo 不合法 | 复制合法 typeinfo 指针到伪造表 |
| 多继承下 `this` 指向错误 | 调用前有 thunk 加偏移 | 让伪造对象覆盖「调整后」的地址 |
| 本地成功远程崩 | 编译器/libc++ 实现差异 | 用远程泄露反推布局，勿硬编码 0x10 |
| ASan 版本能跑、远程不能 | ASan 改变分配行为与布局 | 利用阶段用非 ASan 构建验证 |
| `show` 返回乱码而非崩溃 | 覆盖了 `std::string` 的数据指针但长度字段未同步 | 同时改写 size/cap，保证读取范围落在目标地址内 |
| 第二次析构崩在 `free` | 两个控制块指向同一对象，双释放 | 只保留一个控制块，或先清 tcache key |

- **验证**：`x/4gx obj-0x10` 显示 `[vtable][1][1]` 结构，才算 make_shared 布局判断正确。
- **验证**：free 日志中地址与 `obj-0x10` 相同，才算找到了 chunk 起点。
- **验证**：改写 vptr 后 `info vtbl` 报错或指向伪造表，才算劫持生效。
- **验证**：`show` 打印出的字节等于喷入的标记，才算重叠成功而非「分到别的 chunk」。
- **验证**：远程泄露的 libc 基址低 12 位与本地库一致，才算版本匹配。
- **验证**：`p sizeof(T)` 与泄露 chunk 的 `size` 字段换算一致（`chunk_size == align(sizeof(T)+0x10, 16)` 附近），才算尺寸判断正确。
- **验证**：`info vtbl` 能列出槽位且 `x/gx` 的 vptr 指向该表，才算覆盖点定位准确。

## 进阶方向

- **控制块类型自动识别**：写脚本从 `operator new` 返回地址与对象地址差值自动判定 `_Sp_counted_ptr` / `_Sp_counted_ptr_inplace`，并输出应覆盖的偏移。
- **CFI 下的 vtable 复用**：验证「把 vptr 指向同签名的另一个合法 vtable」是否能绕过 CFI 类型检查，量化可行槽位数量。
- **libc++ 与 libstdc++ 双布局对照**：同一段源码分别用 clang/libc++ 与 gcc/libstdc++ 编译，测量控制块大小、计数宽度与对象偏移差异。
- **weak_ptr 窗口量化**：测量弱计数从 1 降到 0 的时间窗口与可喷射 chunk 数量，评估「窗口内稳定覆盖」的成功率。
- **异常路径 UAF**：构造构造函数抛异常的用例，验证 `make_shared` 的部分构造对象是否会留下半初始化控制块。
- **与 tcache 交互**：在 glibc 2.31/2.35/2.39 上分别测试 `_Sp_counted_ptr_inplace` 的复用行为，确认 safe-linking 对 `fd` 编码的影响。

- **`std::function`/异常路径的稳定性量化**：在同一目标上重复 100 次「伪造 function 目标指针」利用，统计成功率并定位抖动来源（是堆布局还是 ASLR 泄露偏差）。

## 参考来源

- cppreference: std::shared_ptr（所有权语义与 make_shared 说明）https://en.cppreference.com/w/cpp/memory/shared_ptr （访问于 2026-12-13）
- cppreference: std::unique_ptr https://en.cppreference.com/w/cpp/memory/unique_ptr （访问于 2026-12-13）
- Itanium C++ ABI（虚表布局、thunk、RTTI 规范）https://itanium-cxx-abi.github.io/cxx-abi/abi.html （访问于 2026-12-13）
- libstdc++ 源码（`_Sp_counted_base` 与 `shared_ptr_base.h`）https://gcc.gnu.org/git/?p=gcc.git （访问于 2026-12-13）
- AddressSanitizer 文档与使用说明 https://clang.llvm.org/docs/AddressSanitizer.html （访问于 2026-12-13）
- Valgrind Memcheck 手册 https://valgrind.org/docs/manual/mc-manual.html （访问于 2026-12-13）
- GNU Binutils 文档（nm/readelf/objdump 选项）https://sourceware.org/binutils/docs/binutils/ （访问于 2026-12-13）
- pwntools 文档（ELF/ROP/交互）https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
