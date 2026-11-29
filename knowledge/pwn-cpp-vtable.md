---
title: CTF Pwn - C++ 对象、vtable 与 type confusion
categories: ["pwn"]
topics:
  - cpp pwn
  - vtable
  - type confusion
  - use-after-free
  - std::string
  - shared_ptr
  - exception unwind
signals:
  - vtable
  - vptr
  - virtual
  - type confusion
  - std::string
  - SSO
  - shared_ptr
  - operator new
  - dynamic_cast
  - __cxa_throw
load_when: 题目以 C++ 编写（菜单里 new/delete 对象、崩溃栈出现 operator new、虚函数或 std::string），需要通过 vtable 劫持、type confusion 或对象 UAF 获取控制流。
---

# CTF Pwn - C++ 对象、vtable 与 type confusion

> **适用版本**: glibc 2.31–2.41, g++ 9–13 / libstdc++, clang 12+ / libc++, pwndbg 2024+
> **最后更新**: 2026-11-28
> **覆盖**: 对象布局、vtable/vptr 劫持、多继承 thunk、type confusion、对象 UAF、std::string SSO、std::vector、shared_ptr 控制块、异常展开与 RTTI、CFI/CET 约束
> **参考**: Itanium C++ ABI, libstdc++ 手册, ctf-wiki type-confusion/UAF, how2heap, Clang CFI 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [对象布局与 vptr](#对象布局与-vptr)
  - [虚调用与 vtable 劫持](#虚调用与-vtable-劫持)
  - [type confusion](#type-confusion)
  - [对象 UAF](#对象-uaf)
  - [std::string SSO 与 std::vector](#stdstring-sso-与-stdvector)
  - [shared_ptr 控制块](#shared_ptr-控制块)
  - [异常展开与 RTTI](#异常展开与-rtti)
  - [编译选项与保护差异](#编译选项与保护差异)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

C++ 题的第一信号不是源码，而是二进制里的残渣：`strings` 出现 `vtable for`、`operator new`、`basic_string`、`_M_` 前缀；崩溃栈里出现 `std::` 名字；菜单项背后是 `new`/`delete`。看到这些就按对象生命周期审，而不是按 `malloc/free` 审——两者都走 ptmalloc，但 C++ 多出来 vptr、析构、异常三条控制流。

五分钟内做完：

1. `checksec` 与 `readelf -p .comment`：确认编译器版本、是否有 `-fstack-protector`、`FORTIFY_SOURCE`、CFI/CET。
2. `nm -C`/`c++filt` 还原符号：类名、虚函数名、析构函数、`operator new` 是否被替换。
3. 找对象池：菜单题里 `create/delete/show/edit` 对应构造、`delete`、虚调用、setter。
4. 看 `delete` 后指针是否置空；不置空就是 UAF 入口，且虚调用会把 vptr 当函数表用。
5. 看输入路径有没有“选择类型”的分支（`type 1: A, type 2: B`），这是 type confusion 的温床。

| 观察到的现象 | 推断 | 下一步 |
|---|---|---|
| `strings` 有 `vtable for X` | 存在多态对象 | 找 vptr 写入点与对象释放点 |
| 崩溃在 `call *(%rax)` 且 `rax` 可控 | vptr 被覆写 | 伪造 vtable，确认可写内存 |
| `new`/`delete` 成对出现但无置空 | 对象 UAF | 同尺寸重占，覆写 vptr |
| 菜单有 “change type” | type confusion | 用大对象当小对象读写，构造越界 |
| 有 `std::string` 输入 | SSO 布局可被越界写污染 | 先算清 32 字节布局再构造 |
| 有 `shared_ptr`/`weak_ptr` 字样 | 控制块可能 UAF | 找 `_M_dispose` 虚表与引用计数 |
| 抛出异常后程序继续 | 异常路径绕过校验 | 跟踪 `.eh_frame`/personality |
| 有 CFI 报错/`endbr64` | 虚调用受限 | 换数据面目标或合法函数 |

## 核心知识点

### 对象布局与 vptr

多态对象在 Itanium ABI 下把 vptr 放在对象起始（有虚基类时可能被推到后面），vptr 指向该类的 vtable。vtable 前两项不是函数：`offset-to-top` 与 `typeinfo` 指针，函数指针从第三项开始。

```cpp
struct Base { virtual void f(); virtual ~Base(); int a; };
// 64 位布局：
// +0x00 vptr -> vtable
// +0x08 int a (+ padding)
// vtable: [-0x10] offset_to_top, [-0x08] typeinfo, [0x00] &Base::f, [0x08] &Base::~Base
```

单继承时派生类对象开头仍是基类 vptr，派生类新增虚函数追加在 vtable 尾部。多继承时第二个及以后的基类子对象有独立 vptr，vtable 里的函数项是 thunk：先调整 `this` 偏移再跳真正函数。这对利用很关键——覆写 secondary vptr 时，调用会先做 `this -= offset`，算错会让 `rdi` 偏到不可控位置。

虚析构在 vtable 里通常占两项（complete/deleting destructor），`delete p` 先调 deleting destructor 再释放内存。若能把 vptr 改成伪造表，`delete` 就是一次带 `rdi=this` 的间接调用。

### 虚调用与 vtable 劫持

一次虚调用在汇编层只有三步：取 `[obj]` 得 vptr，取 `[vptr + slot*8]` 得函数地址，`rdi = obj` 后 `call`。所以攻击目标是把 vptr 指向一块我们可写、且布局正确伪造的内存。

伪造 vtable 的硬约束：

1. 表项地址必须是可执行映射，或指向已有函数/gadget；CFI 开启时还要求目标是合法函数入口（`endbr64` + 类型签名匹配）。
2. 槽位下标由源码固定：`f()` 是第 0 项，`g()` 是第 1 项，析构函数在末尾；写错槽位调到别的虚函数。
3. 调用约定把 `this` 放 `rdi`，所以 `system` 只有在 `this` 内容可写成 `/bin/sh` 时才好用；否则用 `one_gadget` 或先 `mov rdi, [rdi+X]` 的 gadget。

```c
// 伪 vtable：heap 上可写，第 0 项放目标函数
uint64_t fake_vtable[4] = {0, 0, (uint64_t)system, 0};
*(uint64_t *)obj = (uint64_t)fake_vtable;   // 覆写 vptr
// 下一次 obj->f() 即 system(obj)
```

### type confusion

type confusion 的本质是“同一块内存在两套不兼容的解释”。常见来源：

- `union { A a; B b; }` 同时活跃；
- `reinterpret_cast`/C 风格强转绕过检查；
- `std::variant` 的 `get<T>` 在错误分支被调用；
- 反序列化按外部传入的 type 字段构造对象。

利用方式由布局差决定：小类型写入大类型再按大类型读，得到越界读；大类型写入小类型再按小类型读，读到相邻字段/指针。把“读到的指针”当字符串输出，就是信息泄露；把“写指针”当长度，就是越界写。

```cpp
struct Small { char buf[8]; };
struct Big   { char buf[0x100]; void (*cb)(); };
Big *b = new Big;
Small *s = reinterpret_cast<Small *>(b);  // 只写 8 字节，但对象实际 0x108
```

配合堆风水：先释放一个 `Big`，再让 `Small` 占同一块，`cb` 字段就落在 `Small` 的越界区域里，后续虚调用/函数指针调用即被劫持。

### 对象 UAF

C++ 的 UAF 比 C 更危险，因为 `delete` 之后对象内存还在 tcache 里，但 vptr 也一起留在里面。若程序在 `delete` 后还能调用成员函数，`call [vptr+slot]` 直接读我们重占内存时写入的假表。

标准打法：

1. 用 `show` 类功能在 `delete` 后读对象，泄露 vptr 或堆地址（vptr & 0xfff 可推 libc 基址，因为 vtable 在 libc/二进制只读段）。
2. 用同尺寸输入重占该 chunk（例如 `std::string` 输入、`new` 同尺寸对象），把 vptr 改成伪造表地址。
3. 触发任意虚调用（`show`、`edit`、析构），控制流到 `system`/gadget。

注意 tcache 的 safe-linking（glibc 2.32+）：直接写 heap 指针会被 `PROTECT_PTR` 异或，泄露/伪造时先按 `(pos >> 12) ^ ptr` 计算。

### std::string SSO 与 std::vector

`std::string` 的实现差异是 C++ pwn 的高频考点，因为“字符串输入”经常就是堆溢出的相邻缓冲区。

| 实现 | 对象大小 | SSO 容量 | 布局 |
|---|---|---|---|
| libstdc++（g++） | 32 字节 | 15 字节 | `char *ptr; size_t size; union { char buf[16]; size_t cap; }` |
| libc++（clang） | 24 字节 | 22 字节 | `char *ptr; size_t size; union { size_t cap; char buf[24]; }`，最高位标记 short |

libstdc++ 的 SSO 判据是 `ptr == &buf`；堆模式时 `ptr` 指向堆、`cap` 有效。越界写若覆盖 `size`，`cout << s` 会按超大长度读内存；覆盖 `ptr`，下一次赋值/析构会向任意地址写或释放任意指针（`free(ptr)` 原语）。

`std::vector<T>` 是三个指针：`begin`、`end`、`capacity_end`。覆写 `begin` 得到任意读写，覆写 `end` 影响 `push_back` 的写入位置，覆写 `capacity_end` 让 `resize` 直接写越界。

```cpp
std::string s = "AAAA";        // SSO：ptr = &s.buf
s.reserve(0x100);              // 堆模式：ptr 指向堆，cap = 0x100+
```

### shared_ptr 控制块

`shared_ptr<T>` 本体是两个指针：对象指针 + 控制块指针。控制块继承 `_Sp_counted_base`，含 vptr、`_M_use_count`、`_M_weak_count`；`make_shared` 把控制块和对象放在同一块分配里，对象紧随控制块之后。

利用点：

- 控制块 UAF：`weak_ptr` 延长控制块生命周期，若程序错误地释放控制块，`_M_dispose`/`_M_destroy` 是虚调用，可劫持；
- 覆写 `_M_use_count` 让对象提前析构或永不析构，制造 UAF 或泄漏；
- `make_shared` 布局下，越界写对象尾部即可碰到控制块字段（对象在前、控制块在后，或相反取决于实现；用 `pahole`/gdb 实测确认）。

### 异常展开与 RTTI

异常路径常被忽略，但它提供两条链：

1. `throw` 走 `__cxa_throw` → `_Unwind_RaiseException`，按 `.eh_frame` 的 FDE 与 `.gcc_except_table` 的 LSDA 逐层展开。若栈上返回地址被改成另一函数的地址，展开会按“新函数”的 FDE 解释栈帧，可能改写寄存器/栈指针，形成非预期的控制流。
2. `catch (T&)` 依赖 RTTI 比较 `type_info`。type confusion 若让 `type_info` 指针指向伪造结构，可让 `catch` 匹配到不该匹配的类型，进入本不可达的分支。

RTTI 的可见结构：`vtable[-1]` 是 `type_info*`，`type_info` 首项是 vptr，其后是名字指针。某些题会把“打印类型名”做成泄露点。

### 编译选项与保护差异

| 选项/保护 | 影响 | 对利用的含义 |
|---|---|---|
| `-fno-rtti` | 无 typeinfo，`dynamic_cast` 不可用 | vtable[-1] 可能为 0，少一个泄露点 |
| `-fno-exceptions` | 无 `.eh_frame` 展开表 | 异常链不可用，但代码更小 |
| `-fsanitize=cfi` | 虚调用前校验目标类型 | 伪造 vtable 需指向合法同签名函数 |
| `-fcf-protection` | 函数入口 `endbr64` | 跳到非 `endbr64` 地址会 SIGSEGV |
| `FORTIFY_SOURCE` | `std::string` 之外的 C 函数加固 | 走 C++ 接口通常不受影响 |
| Full RELRO | GOT 只读 | 改打 vtable/`__free_hook`/返回地址 |

## 攻击链与解题流程

### Step 1：确认 C++ 与保护

```bash
checksec --file=./chall
readelf -p .comment ./chall | grep -E "GCC|clang"
strings -a ./chall | grep -E "vtable for|operator new|basic_string"
nm -C ./chall | grep -E " [Tt] " | head -40
```

同时 `readelf -d` 看是否静态链接；静态 C++ 二进制里 libstdc++ 版本固定，`std::string` 布局要按二进制实际实现判断。

### Step 2：恢复类布局

Ghidra 的 “Recover Classes” 或 IDA 的 vtable 识别能给出虚函数槽位；`pahole -C 'ClassName' ./chall`（带调试信息）直接打印字段偏移。没有符号时，用动态观察：在 `new` 返回后 dump 对象，看到 `vptr`、字符串指针、长度、相邻字段，反推布局。

### Step 3：找原语

优先顺序：对象 UAF（最稳）→ 数组/索引越界选中对象 → type confusion 的越界读写 → `std::string` 覆盖 `size`/`ptr`。每个原语都要问：能读什么、能写哪里、写多大、是否受 safe-linking 影响。

### Step 4：泄露

- vptr 泄露：vtable 落在二进制或 libc 的只读段，低 12 位固定，可算基址。
- heap 泄露：`std::string` 堆模式时对象里存堆指针；`shared_ptr` 控制块也在堆上。
- libc 泄露：`std::string` 长输入会 `malloc`，配合 `unsorted bin` 的 `fd/bk` 读 libc；或直接读 vtable 指向的 libc 地址（若类在 libc 里，少见）。

### Step 5：伪造 vtable 并劫持

在可写内存（heap、`.bss`、栈）布置假表，槽位填目标地址；把对象 vptr 指过去；触发虚调用。`this` 即 `rdi`，若目标是 `system`，先让对象起始 8 字节为 `/bin/sh` 且假表指针另存（例如对象 +8 存 vptr，调用前有偏移则不可行，需换 gadget）。

### Step 6：绕过与验证

CFI 开启时换思路：改数据而不是改控制流（覆写 `std::string::ptr` 得到任意读写，再改 `__free_hook` 或返回地址）；CET 下目标必须是 `endbr64`。远程验证前，用题目给的 libc/loader 本地复现；`LD_PRELOAD=./libc.so.6 ./ld-linux.so.2 ./chall`。

## 常见变体与绕过

- **无 UAF 的相邻对象溢出**：对象数组连续分配，越界写下一个对象的 vptr；先算好对象大小与对齐。
- **菜单索引越界**：`objects[idx]` 未校验上界，直接读/写任意对象指针；可伪造对象指针指向 `.bss`。
- **虚析构 + `delete`**：析构函数槽位在表尾，注意偏移；`delete` 前会先调 deleting destructor。
- **`std::function`/`std::map` 节点**：`std::function` 的小对象优化与堆分配；`map` 节点含颜色/父指针，覆写后可任意读写。
- **异常安全**：`noexcept` 函数里抛异常会 `std::terminate`，不要指望展开链。
- **CFI/CET**：优先数据面（任意读写）而非控制流；必要时用合法函数做 “call-oriented” 链。
- **静态链接**：无 libc 可泄露时，泄露二进制基址后打 `__free_hook` 等价物或 `system` 符号（静态二进制里通常有）。

## 工具与脚本模板

```bash
# 1. 识别与符号
checksec --file=./chall
nm -C ./chall | grep -E "vtable|operator new|~"
objdump -d -C ./chall | grep -A3 "call.*\*"

# 2. 有调试信息时打印类布局
pahole -C 'Vuln' ./chall

# 3. pwndbg 里观察对象与 vtable
gdb -q ./chall
# pwndbg> vis_heap_chunks
# pwndbg> x/8gx $obj
# pwndbg> x/8gx *(void**)$obj
```

```python
from pwn import *
context(arch='amd64', os='linux', log_level='debug')
io = process('./chall')
elf = ELF('./chall')
libc = ELF('./libc.so.6')

def add(idx, size, data):
    io.sendlineafter(b'> ', b'1')
    io.sendlineafter(b'idx: ', str(idx).encode())
    io.sendlineafter(b'size: ', str(size).encode())
    io.sendafter(b'data: ', data)

def dele(idx):
    io.sendlineafter(b'> ', b'2')
    io.sendlineafter(b'idx: ', str(idx).encode())

# UAF：读 vptr 泄露 libc，再重占覆写 vptr
add(0, 0x20, b'A' * 0x20)
dele(0)
io.sendlineafter(b'> ', b'3')          # show
leak = u64(io.recv(6).ljust(8, b'\x00'))
libc.address = leak - libc.sym['__libc_start_main'] - 243
```

```c
/* 4. 构造假 vtable（本地验证布局用） */
#include <stdint.h>
#include <stdlib.h>
struct A { virtual void f(); virtual ~A(); };
void A::f() { system("id"); }
A::~A() {}
int main() {
    uint64_t *vt = (uint64_t *)malloc(0x40);
    vt[0] = 0; vt[1] = 0; vt[2] = (uint64_t)&system;
    return 0;
}
```

```python
# 5. safe-linking 计算（glibc >= 2.32）
def protect(pos, ptr):
    return (pos >> 12) ^ ptr

def unprotect(pos, val):
    return (pos >> 12) ^ val
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 虚调用崩溃在 `call *0x10(%rax)` | vptr 没对齐或假表不在可写+可读页 | 确认 vptr 指向的页可读，槽位偏移按表头 0x10 起算 |
| `system(obj)` 执行但 `obj` 内容不是命令 | `this` 指向对象头，被 vptr 占了 8 字节 | 换 gadget 或把命令放在对象内部可寻址处 |
| 覆盖 vptr 后 `delete` 正常退出 | deleting destructor 槽位写错 | 数清 vtable 项：offset/typeinfo/各虚函数/析构 |
| 泄露的 libc 地址低 12 位每次不同 | 读的是堆指针不是 vtable | 先确认字段偏移，`x/gx` 对照 |
| tcache 写指针崩溃 | safe-linking 未解码 | 用 `(pos >> 12) ^ ptr` 编码 |
| CFI 报 “invalid vcall” | 目标不是合法函数入口或签名不符 | 改数据面目标或选同签名函数 |
| 异常路径没触发 | 编译器 `-fno-exceptions` 或 `noexcept` | 改走正常返回路径 |
| 本地通远程崩 | libstdc++/libc 版本差异 | 换题目镜像或匹配 `libstdc++.so.6` |

验证顺序：静态确认布局 → 本地在 `call` 处断点看寄存器 → 单步到目标函数 → 远程复现。任何一步寄存器与预期不符，先修布局假设，不要改 payload 碰运气。

## 进阶方向

- 伪造 vtable + CFI 合法目标：把虚调用导向 `system` 同签名的合法函数，再借参数布局完成利用。
- 异常展开利用：篡改 `.eh_frame`/返回地址让 `_Unwind` 改写上下文，属于高难度题型。
- `std::coroutine`/`std::function` 的堆对象与生命周期。
- 与 tcache/unsorted bin 结合的对象级堆风水。
- 自定义 allocator（`pmr`）与对象池的元数据攻击。

## 参考来源

- [ctf-wiki Type Confusion](https://ctf-wiki.org/pwn/linux/user-mode/type-confusion/readme/) — 访问于 2026-11-28
- [ctf-wiki Use After Free](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/use-after-free/) — 访问于 2026-11-28
- [how2heap](https://github.com/shellphish/how2heap) — 访问于 2026-11-28
- [Itanium C++ ABI: Virtual Tables](https://itanium-cxx-abi.github.io/cxx-abi/abi.html) — 访问于 2026-11-28
- [libstdc++ Manual: Strings](https://gcc.gnu.org/onlinedocs/libstdc++/manual/strings.html) — 访问于 2026-11-28
- [cppreference: std::basic_string](https://en.cppreference.com/w/cpp/string/basic_string) — 访问于 2026-11-28
- [Clang Control Flow Integrity](https://clang.llvm.org/docs/ControlFlowIntegrity.html) — 访问于 2026-11-28
- [pwndbg](https://github.com/pwndbg/pwndbg) — 访问于 2026-11-28
- [pwn.college](https://pwn.college/) — 访问于 2026-11-28
