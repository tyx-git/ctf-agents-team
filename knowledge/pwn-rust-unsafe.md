---
title: "CTF Pwn - Rust 安全边界：unsafe、trait object 与 panic 展开"
categories: ["pwn"]
topics:
  - "Vec/String 的裸布局"
  - "trait object 与 vtable 伪造"
  - "drop 与 panic=abort"
  - "LLVM 优化下的 UB 现实"
signals:
  - "二进制含大量 Rust 符号（_ZN...17h<hash>E）"
  - "题目源码里出现 unsafe/unchecked/transmute"
  - "崩溃信息是 Rust panic 且带 backtrace"
  - "有 Box<dyn Trait> 或 fat pointer 交互"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Rust 安全边界：unsafe、trait object 与 panic 展开

> **适用版本**：Rust 1.70–1.84 stable 工具链，amd64 与 arm64 后端；`Vec` 内部字段名、vtable 槽位与 panic 展开符号随版本微调，凡涉及偏移与下标一律需实测。
> **最后更新**：2026-12-10
> **覆盖**：Rust 运行时表示、可被破坏的元数据、利用路线、CTF 简化工况
> **参考**：Rustonomicon、Rust Reference 的类型布局与 panic 章节、std 的 Vec/String 文档、rust-lang/rust 源码、rustfilt

**与既有文章的分工**：glibc 分配器的 tcache、fastbin 与 house of 系列布局由 `pwn-heap-glibc.md` 负责；C++ 那套"对象头加虚函数表"的利用在本文里只作为对照出现，本文谈的是 Rust 自己的两字 fat pointer 与三字容器头。全文只覆盖类型表示、被 unsafe 破坏后能拿到什么原语，以及这些原语在 CTF 简化语境下怎么落地。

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

**信号一：符号表里全是带哈希的 mangling**
`nm` 输出成片 `_ZN4core...`、`_ZN5alloc...`、`_ZN3std...`，且每个名字尾部有 `17h` 加十六个十六进制字符。这是 legacy mangling 的指纹，说明二进制未 strip 或至少保留了局部符号，`rustfilt` 一条管道就能还原成可读的模块路径与函数名，之后再按 `main::` 往下追。

**信号二：源码里出现 unsafe 家族关键字**
题目给了源码或可读片段，出现 `get_unchecked`、`from_raw_parts`、`set_len`、`transmute`、`assume_init`、`ManuallyDrop`。Rust 的安全 API 本身几乎不出内存破坏，漏洞必然落在这几个名字附近，`grep` 一遍就能把搜索空间从整个项目缩到几个函数，再看长度与指针来自哪里。

**信号三：panic 文本而不是裸段错误**
崩溃输出是 `thread 'main' panicked at src/main.rs:42:9` 附一句 `note: run with RUST_BACKTRACE=1`，而不是 SIGSEGV。panic 文本会泄露源文件名、行号、被 `{:?}` 打印的结构体字段，backtrace 则直接给出调用链；这类信息对还原输入路径的价值远高于普通 core dump，也常被出题人当作唯一泄漏点。

**信号四：dyn Trait 与 fat pointer 参与交互**
代码里有 `Box<dyn Trait>`、`&dyn Fn()`、回调注册表、`Vec<Box<dyn Handler>>`。trait object 是两个机器字，第二个字是 vtable 指针；只要堆溢出能写到这八个字节，下一次方法调用就是一次参数天然受控的间接跳转，比栈迁移省一大步。

**信号五：静态链接、无 libc 符号却仍要 ROP**
`file` 显示 statically linked，`ldd` 报 not a dynamic executable，`.text` 却非常巨大。Rust 默认静态链接 std，代码量以兆计，`syscall` 封装、`Command::spawn`、memcpy 系列全在段内，找 gadget 的难度通常低于匹配 libc 版本，但也意味着没有现成的 `system` 可以直接调。

Triage 决策（按序命中即停）：
1. 有哈希符号且未 strip → 先用 `rustfilt` 建可读符号表，定位 `main::` 与 `alloc::` 的调用点。
2. 源码可见 unsafe 原语 → 直接锁定 `set_len` / `get_unchecked` 的调用处，判断越界方向与长度来源。
3. panic 文本带行号 → 用行号反查输入路径，把触发条件收敛成最小 payload。
4. 存在 `Box<dyn Trait>` → 优先评估 vtable 伪造，比 ROP 少一次栈布局。
5. 只有静态链接加一次写原语 → 从 `.text` 找 `syscall; ret` 或间接调 `Command::spawn`，准备 ORW。

## 核心知识点

### 1. 容器布局：Vec、String 与 Box<[T]>

`Vec<T>` 在 amd64 上是三个机器字：`ptr` 指向堆缓冲，`cap` 是元素容量，`len` 是存活元素数；内部实现是 `RawVec { ptr, cap }` 加一个独立的 `len` 字段，所以裸布局恒为 (ptr, cap, len)，而不是教科书里常写的 (ptr, len, cap)。顺序记反是新手第一个偏移错误。

`String` 是 `Vec<u8>` 的 newtype，同样这三字；UTF-8 不变量只由安全 API 维护，`from_utf8_unchecked` 之后它就是可写字节。`Box<[T]>` 与 `Box<str>` 是 fat pointer，两个字 (ptr, len) 且没有 cap；`Box<T>` 是单字。区分这两类决定了溢出时要覆盖 3 个字还是 2 个字。

```c
struct Vec_layout {      /* Vec<T>: three words on amd64 */
    void   *ptr;         /* +0x00  heap buffer           */
    size_t  cap;         /* +0x08  capacity in elements  */
    size_t  len;         /* +0x10  live elements         */
};
struct FatSlice {        /* Box<[T]> / &str: two words   */
    void   *ptr;         /* +0x00                        */
    size_t  len;         /* +0x08                        */
};
```

失败分支：dump 出来是 (cap, ptr, len) 或字段间有空洞，说明命中了 nightly 的随机布局或 `repr(Rust)` 重排，偏移一律以 DWARF 与实测为准，不要照抄常量。

### 2. trait object：vtable 与 fat pointer

`&dyn Trait`、`Box<dyn Trait>`、`&dyn Fn()` 都是两个机器字：第一个是数据指针，第二个是 vtable 指针。方法调用被编译成 `call [vtable + 8*(3+i)]`，而实参第一位仍是 data，所以"方法拿到哪个 self"完全由攻击者写的那个字决定。

vtable 前三个槽依次是 `drop_in_place`、`size`、`align`，之后按方法声明顺序排列函数指针。这套布局不是稳定 ABI，但同一工具链内固定；`drop_in_place` 也正是 `Vec` 析构每个元素时调用的入口，这就是第 3 节能直接接上本节的原因。

利用时一般要两块可控区域：data 指向伪对象（放方法要读的字段），vtable 指向手写表，第 3 槽起填目标地址。能把整个 `Box<dyn Trait>` 改写成一对攻击者字节，就等于一次"任意 self 加任意函数指针"的调用，只欠一个堆地址和一个代码基址。

```c
struct DynRef { void *data; const void *vtable; };  /* 2 words */
/* vtable: compiler-internal, NOT a stable ABI            */
/* [0] drop_in_place   [1] size   [2] align               */
/* [3] method_0        [4] method_1        ...            */
/* size/align 决定 Box<dyn T> 释放时的布局，改错即崩       */
/* fake: data -> buf, vtable -> buf + 0x20 (both writable) */
```

失败分支：vtable 下标对不上，多半是方法返回 `dyn` 造成二次间接或超 trait 合并了槽位；用 `objdump -s -j .data.rel.ro` 找"(代码指针, 小整数, 8 或 16)"形状的连续表，再按实际方法数核对。只改 vtable 不改 data 时，方法拿到的仍是原对象，利用会退化成"用合法对象调任意函数"，通常要求签名兼容。

### 3. unsafe 原语：set_len 与 unchecked 家族

四个原语定了基本盘：`slice::from_raw_parts(ptr, len)` 要求指针非空、对齐、覆盖一块有效分配；`get_unchecked` 完全跳过边界检查；`transmute` 要求两边尺寸相等；`ptr::write` 只写不 drop 旧值。它们本身没有错，错在"不变量只在这里被破坏一次"，之后所有安全 API 都跑在错误前提上——`v.len()` 返回假长度，`v.iter()` 会一路走到堆外。

CTF 最高频的是 `set_len`：把 len 撑到 cap 之外，先读出界，再让 `drop` 把攻击者数据当元素逐个析构；元素是指针类型时，这就是伪造 vtable 的现成入口。另一个常见形态是把 `ptr as usize` 与长度一起从输入读入，直接 `from_raw_parts(ptr, len)`，见到源码里同时出现 `as *const` 与用户可控长度，基本可判定任意读写。`MaybeUninit::assume_init` 与 `ManuallyDrop` 的组合则负责制造双重释放或泄漏。

还有一种更省事的尺寸换算法：先用 `Vec::with_capacity` 拿一块大缓冲，再用 `transmute` 把 `&[u8]` 变成 `&mut [u64]`，长度计数不变而元素尺寸翻八倍，一块 N 字节的缓冲会被当成 N 个 u64 读出去。

注意 `set_len::<u8>` 只能泄漏，真正能劫持控制流的是元素含指针的类型：`Box<dyn T>`、`Vec<T>`，以及任何带 `Box` 或 `Arc` 字段的 struct，析构时都会二次解引用槽位里的字。

```rust
let mut v: Vec<Box<dyn Fn()>> = Vec::with_capacity(4);
unsafe { v.set_len(0x40); }   // len far past cap
// read/write: v[i] (i >= 4) now touches adjacent chunks
// drop: each slot is dropped as Box<dyn Fn()>, so the
//       (data, vtable) pair is read from attacker bytes
```

失败分支：debug 构建会在 `set_len` 后触发 `len <= cap` 断言，遇到断言先确认是 `--release`；release 下仍被拦，说明目标走的是 `get_unchecked` 或 `from_raw_parts`，不是长度伪造。

### 4. panic 与展开：personality、catch_unwind 与 abort

默认 `panic=unwind`：`rust_begin_unwind` 构造 payload 后调到 `_Unwind_RaiseException`，栈上每帧由编译出的 personality 例程（`rust_eh_personality`，链接后常表现为 `__gxx_personality_v0` 的兄弟符号）查 LSDA 决定有没有 landing pad；`catch_unwind` 只是给闭包帧加了一个 catch 分支，捕获到的 payload 是 `Box<dyn Any>`，又是一个 fat pointer，回收它照样走 `drop_in_place`。

改成 `panic=abort` 后 panic 直接 `abort`，`catch_unwind` 的签名还在但永远拿不到 `Err`，展开表被整个裁掉。`#[no_mangle] pub extern "C"` 里 panic 跨 FFI 是 UB，新工具链直接 abort，C 侧接不住；`#[panic_handler]` 只出现在 no_std 目标上。可写 `.eh_frame` / `.gcc_except_table` 的数据，就等于可改展开路径。

判断策略不用跑程序：有 `.gcc_except_table` 且 `nm` 里出现 `_Unwind_Resume`，基本就是 unwind；两者都没有、只剩 `core::panicking::panic` 与 `abort`，就是 abort。

`resume_unwind` 与 `AssertUnwindSafe` 只影响类型检查、以及是否继续往上抛，不改变 payload 的表示；真正可控的是外层容器——`Vec<Box<dyn Any>>`、回调表、`thread::spawn` 的 `JoinHandle`，能写它们，panic 恢复时那次 drop 就是触发点。

```text
$ nm -C ./chal | grep -E 'rust_eh_personality|_Unwind_RaiseException'
$ readelf -S ./chal | grep -c gcc_except_table    # 0 => panic=abort
$ objdump -h ./chal | grep -E 'eh_frame|gcc_except'
$ RUSTFLAGS="-C panic=unwind -C force-unwind-tables" cargo build --release
$ cargo rustc --release -- -C panic=abort         # 反向对照
```

失败分支：二进制里只剩 `core::panicking::panic_fmt` 与 `abort`、没有 `_Unwind_*`，就是 abort 策略；展开类原语全部作废，转去打 panic 消息里 `{:?}` 的格式化缓冲，或 `abort` 之前的清理路径。

### 5. LLVM 与 UB：noalias、dereferenceable 与被优化掉的漏洞

`&mut T`、`Box<T>` 这类独占引用在 LLVM IR 里带 `noalias`、`align`、`dereferenceable(n)` 属性。代码一旦真的制造别名（两个 `&mut` 指向同一块，或 unsafe 绕过借用检查），优化器有权假设别名不存在，于是合并重复读取、把边界检查提到循环外、复用寄存器——现象就是"源码明明越界，二进制里却打不中"。

更隐蔽的是 `unreachable_unchecked` 与 `assume`：一句"这里不可能发生"就能让整个分支被删掉，包括本该拦住攻击者的校验。`opt-level` 与 `lto` 同时决定内联深度与结构体字段是否被拆散，`-C lto=fat` 会把跨 crate 的容器方法整个吞进来，边界检查的形态随之改变。

CTF 里最常见的优化事故是把边界检查提到循环外：源码每轮都 `if i < len`，优化后只在进循环前比较一次，于是第一轮合法、后续越界全部放行。

遇到"payload 短了能打、长了反而崩"的现象，先怀疑这种形态，而不是先怀疑自己的堆布局。

```llvm
; &mut Vec<u8> 形参被标注成独占
define void @push(ptr noalias nocapture noundef align 8 dereferenceable(24) %v) {
  %len = load i64, ptr %v, align 8      ; 循环外只读一次
  ; 循环体内不再比较 i 与 len，越界写被直接放行
}
```

失败分支：release 下触发不了而 debug 下稳定崩，说明漏洞依赖 UB 的物化方式；用 `-C opt-level=1` 重编找分界点，并检查是不是 `-C lto=fat` 把校验内联后消除了。复现期固定 `-C opt-level=0 -C debuginfo=2`，把"逻辑上能不能触发"和"优化后还触不触发"分开测。

### 6. 实战：符号还原与"一次任意写"

legacy mangling 形如 `_ZN3std2io5stdio6_print17h0f0f4b6c2b4b9c1eE`，`rustfilt` 或 `c++filt` 都能还原成人可读路径；加 `-C symbol-mangling-version=v0` 编出来的是 `_RNv...`，需要较新的 rustfilt 才认。运行期用 `RUST_BACKTRACE=full` 拿完整帧，panic 文本里的 `src/main.rs:42` 是最便宜的路标。

CTF 的 Rust 题通常长这样：一个自称安全的解析器或沙箱，业务层全是 safe 代码，唯一的 unsafe 躲在某个 `from_raw_parts` 或 `set_len` 里。Rust 有边界检查，题目很少给"随便写"，而是逻辑漏洞换来一次有界越界写，再配一次泄漏，最后靠改 `Vec` 的 ptr、伪造 vtable 或让 `drop` 去析构伪造对象收尾。静态链接下没有 libc 版本问题，但也没有现成的 `system`，多数题最终落到 ORW。

若题目给了 `Cargo.toml`，先看 `[profile.release]` 里的 `panic`、`lto`、`opt-level` 三项，它们比业务源码更能解释二进制行为。

产物里的 `.comment` 与 `dep-info` 会留下编译器版本，拿它去对 std 的源码行号，比盲猜 `Vec` 字段偏移可靠得多。

一个反直觉的结论：Rust 题里真正难的不是找 gadget，而是把"一次越界"稳定地变成"一次可控写"。

```text
$ nm ./chal | rustfilt | grep ' main::' | sort -u
$ RUST_BACKTRACE=full ./chal < payload.bin
$ objdump -d --demangle=rust ./chal | grep -A20 '<main::'
```

失败分支：`rustfilt` 输出仍是 `_ZN...`，说明哈希段被截断或工具版本过老；退回 `nm -C`，再用 `grep 'h[0-9a-f]\{16\}E$'` 手工剥后缀。

## 攻击链与解题流程

### Step 1：确认语言、构建形态与 panic 策略
**目的**：区分 Rust 与 C++，并确定 panic 策略、优化级别、是否 strip，这三件事决定后面所有偏移是否可信。
**命令**：`file ./chal`、`readelf -p .comment ./chal`、`nm ./chal | head`、`strings -a ./chal | grep -m5 rustc`
**失败分支**：`.comment` 被 strip 就改读 `strings` 里的 `rustc version` 与 `library/std/src/...` 路径；两者都没有时按 `.eh_frame` 规模与符号哈希形状推断，此时结构体偏移必须实测。

### Step 2：还原符号并画出输入路径
**目的**：把 `main::` 到参数解析、再到 unsafe 原语的那条链拉直，确定攻击者能控制哪些字节。
**命令**：`nm ./chal | rustfilt | grep ' main::'`，再对可疑函数 `objdump -d --demangle=rust`（binutils 2.35 以上）
**失败分支**：符号被 strip 只剩动态符号时，退到 panic 行号与格式字符串定位；`src/main.rs:42` 这类字符串是最后的路标。

### Step 3：定位被破坏的元数据
**目的**：判断漏洞写的是 `Vec` 的 len/cap、`Box<[T]>` 的 len，还是 trait object 的 vtable 字。
**命令**：gdb 里对候选结构体 `x/3gx ADDR`，对照 (ptr, cap, len)；改长度后 `p v` 看是否被当成合法长度
**失败分支**：字段顺序与预期不符时用 `ptype`/DWARF 读真实布局；无调试信息就按"三字连续、中间字通常远大于第三字"的经验判 cap 与 len。

### Step 4：把元数据换成原语
**目的**：把越界读写升级成任意地址读写或任意调用。
**命令**：改 `Vec` 的 ptr 指向目标地址、len 给足，得到任意读写；或把 vtable 指到可控内存，调方法触发跳转
**失败分支**：改 ptr 需要先泄漏堆地址与目标地址；没有泄漏就先做"改 len 读相邻堆块"的信息泄露阶段，再回来改 ptr。

### Step 5：控制流与收尾
**目的**：在 NX + PIE + 静态链接的条件下拿到 shell 或 flag。
**命令**：从 `.text` 找 `syscall; ret` 做 ORW；或让伪造 vtable 指向能落到 `execve` 的包装函数
**失败分支**：找不到干净 gadget 时改走 `std::process::Command` 的现成调用，或覆盖展开过程中保存的 landing pad 指针。

## 常见变体与绕过

- legacy 与 v0 mangling 混用：`-C symbol-mangling-version=v0` 产生 `_RNv...`，老版 `rustfilt` 原样输出，先升级工具或退回 `c++filt`。
- `panic=abort` 构建：`catch_unwind` 不再展开，栈上不留 landing pad，展开类原语全失效，改打 `abort` 前的格式化路径或 `Vec::drop`。
- `#![forbid(unsafe_code)]` 只是 lint：编译进去的 `core`/`alloc` 仍是 unsafe，漏洞常藏在容器边界而非业务代码。
- 带 `-Z sanitizer=address` 或 `-C debug-assertions` 的调试构建：越界先被 ASan 或断言拦住，此时预期解往往不是内存破坏而是逻辑漏洞。
- 开了 `-C target-feature=+cet` 或 CFI 的构建：vtable 间接调用要走 `endbr64` 校验，伪造目标必须落在合法函数入口。
- 泛型单态化让同一逻辑有多份机器码：`set_len::<u8>` 与 `set_len::<Box<dyn Fn()>>` 是两个函数，找 gadget 时别只盯一个名字。

## 工具与脚本模板

固定调试构建的三段参数：`opt-level=0` 抑制重排与内联，`debuginfo=2` 保留 DWARF，`force-unwind-tables` 保证 panic 路径不被裁掉；最后两行分别判断 PIE 类型与从符号表里捞出 main 包：

    rustc --edition 2021 -C opt-level=0 -C debuginfo=2 -C panic=unwind chal.rs -o chal_dbg
    RUSTFLAGS="-C symbol-mangling-version=v0 -C force-unwind-tables" cargo build
    readelf -h ./chal | grep -E 'Type|Entry point'
    nm ./chal_dbg | rustfilt | grep -E ' (main|alloc)::' | head -40

在只读数据段里粗筛 vtable：三元组 (fnptr, size, align)，`size` 是对象大小（不超过 64KB），`align` 取 2 的幂；PIE 下 `fnptr` 是重定位前的相对值，需加上基址才是真实地址，命中后到 `objdump -s -j .data.rel.ro` 里复核：

    import struct
    data = open('./chal', 'rb').read()
    for off in range(0, len(data) - 24, 8):
        fn, size, align = struct.unpack_from('<QQQ', data, off)
        if 1 <= size <= 0x10000 and align in (1, 2, 4, 8, 16):
            print(hex(off), hex(fn), size, align)

gdb 侧验证容器布局：断在目标函数入口，把第一个参数当三元组 dump 出来，`cap` 应不小于 `len`，`ptr` 应指回堆上的可行地址，`bt` 用来确认这个参数确实来自外部输入：

    set pagination off
    break *0x401234          # 换成实测地址
    commands
      silent
      printf "arg0 = %p\n", $rdi
      x/3gx $rdi             # 期望 (ptr, cap, len)
      bt 3
      continue
    end
    run

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 按 (ptr, len, cap) 记 Vec 布局 | gdb 里改第二个字后长度没变 | std 是 `RawVec { ptr, cap }` 加 `len`，顺序为 (ptr, cap, len)，以 DWARF 为准 |
| 以为 String 一定合法 UTF-8 | 塞入非法字节后 `println!` 直接 panic 或产生乱码 | 校验只在安全构造器里，`from_utf8_unchecked` 之后按字节处理，别调 `chars()` |
| 把 `&dyn Trait` 当普通指针 | 只覆盖 8 字节，方法调用仍然正常 | 它是 16 字节的 (data, vtable)，必须同时改两个字才能劫持 |
| 在 `panic=abort` 上等展开 | 进程直接死，没有 landing pad 可打 | 先 `nm \| grep _Unwind` 确认策略，abort 下改打 `drop` 与 abort 前路径 |
| 拿 release 的偏移套 debug 构建 | 字段被打散、栈布局完全不同，payload 全线失效 | `opt-level` 与 `lto` 会重排，偏移只能在目标二进制上实测 |
| 用 `c++filt` 还原 v0 符号 | 输出一堆 `_RNv...` 原样不动 | v0 需要较新的 `rustfilt`，legacy 的 `_ZN...17h..E` 才是一把过 |

## 进阶方向

- 研究 `Box<dyn Any>` 与 `downcast` 的 `TypeId` 校验，构造能通过类型检查的伪 vtable，让受害对象自己交出自己的地址。
- 分析 `.gcc_except_table` 里的 LSDA 编码，直接改类型表让展开跳到任意帧，绕开返回地址覆盖。
- 研究 `repr(C)` 与默认 `repr(Rust)` 的字段重排规则，在无调试信息时预测偏移与对齐填充。
- 跟进 `strict_provenance` 与 `ptr::without_provenance`：地址与 provenance 分离后，纯数字改指针的路子会明显变窄。
- 在 `no_std` 加自写 allocator 的题里，把本文的容器布局与 `pwn-heap-glibc.md` 的分配器技巧拼起来用。

## 参考来源

1. The Rustonomicon（Unsafe Rust 语义与类型布局） — https://doc.rust-lang.org/nomicon/ — 访问于 2026-12-10
2. The Rust Reference（Type Layout 与 Panic 两章） — https://doc.rust-lang.org/reference/ — 访问于 2026-12-10
3. std::vec::Vec 官方文档 — https://doc.rust-lang.org/std/vec/struct.Vec.html — 访问于 2026-12-10
4. std::string::String 官方文档 — https://doc.rust-lang.org/std/string/struct.String.html — 访问于 2026-12-10
5. rust-lang/rust 源码仓库（library/alloc 与 library/std） — https://github.com/rust-lang/rust — 访问于 2026-12-10
6. rustfilt（Rust legacy 与 v0 符号还原） — https://github.com/luser/rustfilt — 访问于 2026-12-10