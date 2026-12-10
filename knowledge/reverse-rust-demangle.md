---
title: "CTF Reverse - Rust 符号与运行时：demangle、panic 与字符串布局"
categories: ["reverse"]
topics:
  - "Rust legacy 与 v0 两套 mangling 方案的解码"
  - "core::panicking 路径与 Location 结构"
  - "Vec/String/Option 的内存布局与 niche 优化"
  - "async 状态机与 generator 的判别式布局"
  - "Cargo 构建指纹与 crate 元数据残留"
signals:
  - "符号含 _ZN..17h<64 位十六进制>E 或 _R 前缀"
  - "二进制出现 'panicked at' 或 location 字符串"
  - "调用了 rust_begin_unwind / rust_panic"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Rust 符号与运行时：demangle、panic 与字符串布局

> **适用版本**：rustc 1.56–1.98，x86-64 ELF/PE 为主，aarch64 同构；legacy 与 v0 并存，1.9x 的 toolchain 已可把 v0 当默认。
> **最后更新**：2026-12-10
> **覆盖**：两套 mangling 的段式/树式解码、panicking 路标与 24 字节 Location、Vec/String/Option 的 niche、async 状态机判别式、构建指纹。
> **参考**：RFC 2603、rustc book 的 Symbol Mangling 章节、rustc-dev-guide、rustc-demangle 项目。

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

**信号：legacy 符号族** —— `nm` 输出成片 `_ZN...17h<16 hex>E`，且 `readelf -p .comment` 里能读到 `rustc version`；两条同时命中即可按 legacy 处理。

**信号：v0 符号族** —— 符号以 `_R` 开头，路径里带 `Cs<base62>_` 消歧与 `Nv`/`Nt` 嵌套；较新的 toolchain 不加参数也可能直接产出这一族。

**信号：panic 文案** —— 出现 `panicked at`、`index out of bounds`，以及 ``called `Option::unwrap()` on a `None` value`` 这类引导句；这些字符串本身就是校验分支的路标。

**判读：`/rustc/<40 hex>/` 路径** —— 40 位 commit 与 std 源码一一对应，比 `.comment` 精确，可直接反推工具链日期。

**判读：`rust_begin_unwind` / `rust_panic` 存在** —— 默认 `panic=unwind`；若只剩 `panic_const::*` 而没有 `rust_eh_personality`，优先怀疑 abort 或精简 std。

**判读：节区形态** —— `.eh_frame`/`.gcc_except_table` 偏大、`.data.rel.ro` 有成组 8 字节函数指针（vtable）、符号里带 `{{closure}}`；三者与 `/rustc/` 同时出现即可确诊。

```bash
file ./chall
readelf -p .comment ./chall 2>/dev/null
strings -a ./chall | grep -m3 -E '/rustc/|panicked at'
strings -a ./chall | grep -m3 -E 'library/(core|std)/src'
objdump -d ./chall | grep -c 'call.*rust_begin_unwind'
nm ./chall 2>/dev/null | grep -E ' (_ZN|_R)' | head
```

## 核心知识点

下面六节按“先符号、后运行时”排列：1–2 节解符号，3–4 节拆运行时布局，5 节看 async 状态机，6 节回收构建指纹；每节末尾都给出可直接敲的判据。

### 1. legacy mangling：段式解码

`_ZN` 后面是若干“十进制长度 + 标识符”段，末尾再挂一个 `17h<16 hex>E`；长度按字节算，不是十六进制。

```text
_ZN4bin14main17h91e1ccfe9e3885b4E
段1：4 + bin1 → crate 名
段2：4 + main → 项名
段3：17h + 16 位 hex + E → crate disambiguator
```

`17h` 里的 17 是 `h` 加 16 位十六进制的字符数，哈希本身只有 64 位；别把 `17h` 当成 17 字节哈希，也别把 16 位十六进制当版本号。

`::` 在标识符里编码成 `..`，特殊字符走转义表：`$LT$`=`<`、`$GT$`=`>`、`$RF$`=`&`、`$BP$`=`*`、`$u20$`=空格、`$u27$`=`'`、`$u7b$`/`$u7d$`=`{}`、`$C$`=`,`。闭包因此长成 `$u7b$$u7b$closure$u7d$$u7d$`，即 `{{closure}}`。

末尾的消歧哈希是 crate 级：同一 crate 的所有符号共享同一个值，随 `-C metadata`（Cargo 会绑定包版本、profile、依赖特性）变化；正确用法是当 crate 分组键，而不是版本号。

解码不需要语法树：从 `_ZN` 后循环“读十进制数 n → 原样取 n 字节”，直到 `E`。不要用正则按 `::` 切分，转义串里没有可靠分隔符；遇到 `..` 先还原成 `::` 再做可读化。

工具差异（binutils 2.44 实测）：`c++filt` 能解 legacy，但保留哈希尾巴，输出 `bin1::main::h91e1ccfe9e3885b4`；`rustfilt` 会剥掉，得到 `bin1::main`。批量脚本用 c++filt 时要再 `sed` 一次。

### 2. v0 mangling：树式解码

v0 是前缀编码的语法树：`C` 为 crate 根，`N<ns><path><ident>` 逐层追加节点，`M`/`X`/`Y` 分别表示 inherent impl、trait impl、trait 定义，`I...E` 包泛型实参，`K` 是常量实参，`B` 是 backref（复用前文节点）。

```text
_RNvCsbNSj3d24Xht_3gen5three
Nv：value 命名空间；C：crate 根
s…_：crate 消歧；3gen：crate 名；5three：项名
```

长度前缀仍在（`3gen`、`5three`），但 crate 名后紧跟 `s<base62>_` 消歧，而不是 legacy 末尾的 `17h`。命名空间字母常见 `v`（值/函数）、`t`（类型/模块）、`C`（闭包）、`M`（impl）、`X`（trait impl）、`Y`（trait 定义）。

实测 `_RNvCs6YxJCJBcKs8_4bin14main` 解出 `bin1::main`；同一 toolchain 下 `_RNvNtCsbSQC797JefK_3std2rt10lang_start` 解出 `std::rt::lang_start`，可以看出 `Nv` 是函数命名空间、`Nt` 是模块/类型命名空间。

较新的 toolchain 已能把 v0 作默认：本机 1.98 不加参数就产 `_R`，legacy 反而要 `-Z unstable-options`；只按 `_ZN` 过滤的老脚本会一条都匹配不到。

工具：`rustfilt` 对两套都完整；binutils 2.44 的 `c++filt` 也能解 v0，但输出带 `[hash]`，例如 `gen[897e65672afcefc9]::three`，脚本里要再剥一层。

async fn 的 future 类型在 v0 里就是闭包节点：实测 `_RNCNvCsbNSj3d24Xht_3gen5three0B3_` 解出 `gen::three::{closure#0}`。看到 `{closure#0}` 不要只当普通闭包，它可能是状态机。

### 3. core::panicking：入口分派与 Location

core 的 panic 入口不是单一函数，而是按语义分的一组符号（1.98 的 libcore 实测全在）：`panic`（静态 `&str`）、`panic_fmt`（格式化）、`panic_nounwind`/`panic_nounwind_fmt`、`panic_bounds_check`（切片越界）、`panic_misaligned_pointer_dereference`、`panic_null_pointer_dereference`、`panic_invalid_enum_construction`、`panic_cannot_unwind`，以及 `panic_const::*`（`add_overflow`、`div_by_zero`、`async_fn_resumed` 等编译期常量消息）。

链条：用户 `panic!` → `core::panicking::panic_fmt`（带隐藏的 `&Location`）→ std 的 `rust_begin_unwind`（`#[panic_handler]`，收 `&PanicHookInfo`）→ hook 层（不同版本叫 `rust_panic_with_hook` 或 `std::panicking::panic_with_hook`）→ `rust_panic` → `__rust_start_panic` → `_Unwind_RaiseException`；`panic=abort` 在最后两步改走 abort，文案与符号仍在。

`core::panic::Location` 固定 24 字节，实测偏移：`+0x00` 是 `file` 指针、`+0x08` 是 `file` 长度、`+0x10` 是 `line: u32`、`+0x14` 是 `column: u32`；用 `Location::caller()` 自测，line/column 与源码调用点完全一致。

`#[track_caller]` 把调用者的 Location 作为隐藏实参往下传，同一个 panic 辅助函数会引用多个不同 Location 静态量；反查“哪个函数 `lea` 了这个 24 字节块”，就能列出所有会 panic 的调用点。

文件串分两类：std 是 `/rustc/<40 hex>/library/core/src/...`，用户代码多为 `src/main.rs`（Cargo 相对路径）；出现绝对路径时还能读出构建目录。一个 Location 被多个函数引用通常是内联或 track_caller 链，不要当成同一处崩溃。

现代 panic 输出形如 `thread 'main' (41868) panicked at src/main.rs:3:15:` 再接消息；线程 id 可能缺省，匹配时只认 `panicked at` 与后面的 `文件:行:列` 即可。

`catch_unwind`、`std::panic::set_hook` 会引入 `__rust_try`、`std::panicking::try` 与 `default_hook`，程序可能吞 panic；此时断点应下在 hook 或 `panicking::panic_with_hook`，而不是 `panic_fmt`。

`panic!` 无格式参数时在优化后可被折叠成 `panic_const` 路径甚至 `ud2`；只有带格式参数才稳定落到 `panic_fmt`。反编译看到 `ud2` 别急着当反调试，它可能只是不可达分支的合法表示。

`assert!`/`assert_eq!` 走 `panic_fmt` 且带 `Location`，索引越界走 `panic_bounds_check`（参数是 index、len 与 Location），`unwrap` 走 `panic` 或 `panic_fmt`；按符号区分失败语义，比按字符串猜更快。

### 4. Vec/String/Option：布局与 niche

| 类型 | 大小（1.98/x86-64 实测） | 关键点 |
| --- | --- | --- |
| `Vec<T>` / `String` | 24 | 三个机器字；本版顺序 `cap, ptr, len`；空 Vec 的 ptr 是 dangling `0x1` |
| `Option<Vec<T>>` / `Option<String>` | 24 | 复用 ptr 非空 niche；None 把 ptr 槽置 0（本版在 `+0x08`） |
| `&[T]` / `&str` / `Box<str>` | 16 | `(ptr, len)` 胖指针，长度不在字符串里 |
| `Option<&T>` / `Option<Box<T>>` / `Option<fn()>` | 8 | 纯 null niche，没有 tag |
| `Option<bool>` / `Option<char>` | 1 / 4 | bool 的 2、char 的 `>0x10FFFF` 当 niche |
| `Option<u32>` / `Result<u64,u32>` | 8 / 16 | 无 niche 时显式 tag；实测 Result 的 tag 在 `+0`（Ok=0、Err=1） |

`Vec` 字段顺序没有语言级保证：大量资料写 `(ptr, cap, len)`，本机 1.98 实测却是 `(cap, ptr, len)`。拿到二进制先找一处已知 `Vec`，用 `as_ptr/capacity/len` 对照内存再定偏移，不要照抄博客。

空 `Vec` 的裸字是 `cap=0, ptr=0x1, len=0`；`String::new()` 同理。判空看 `cap==0 && len==0`，不能判 `ptr==0`，否则把 dangling 当空；而 `Option<Vec>` 的 None 恰恰把 ptr 槽置 0，两种 0 的语义不能混。

`String` 就是 `Vec<u8>` 的包装，布局同宽；`&str`/`&[T]` 是 16 字节胖指针，长度读第二个字，不要 `strlen`。`Box<str>` 也带长度，只有 `Box<T>` 才是单个指针。

`Result<u64,u32>` 的实测布局很能说明问题：tag 在 `+0x00`，Ok 的 u64 在 `+0x08`，Err 的 u32 在 `+0x04`；同一 union 因对齐落在不同偏移，按固定偏移读载荷必错。

在 Ghidra/IDA 里给 `Vec` 建结构体时写 `{cap, ptr, len}`（按你实测的版本），再把 `Option<Vec>` 的 `ptr==0` 分支改成 `None`；不要用 `void*` 字段名掩盖空值语义。

### 5. async 状态机与 generator：判别式

async fn、async block 与 `gen` block 都降级成状态机（generator）：每个 await/yield 是挂起点，函数体被切段，跨挂起点存活的局部量放进结构体字段。

符号形态：状态机类型名带闭包编号，1.9x 是 `{closure#0}`，更早常见 `{{closure}}` 或 `{{async block}}`；`Future::poll` 通常是对内部 `resume` 的薄封装，旧版本会经 `core::future::from_generator::GenFuture` 包一层。

状态数 = 挂起点数 + 2（初始、完成各一）；判别式宽度取能容纳状态数的最小整数，常见 `u8`，超过 255 个挂起点才升 `u32`。

判别式偏移不保证在 `+0`：捕获变量会按对齐重排到头部。实测 `async fn three(u64,u64,u64)` 带两个 await，future 为 64 字节（`-O0` 与 `-O2` 相同），三个参数落在 `+0x00/+0x08/+0x10`，说明标签不在开头。

定位方法：在 `poll`/`resume` 入口找 `movzx eax, byte ptr [rdi+X]`，随后是 `cmp eax, N` 或跳转表，`X` 就是判别式偏移；不要静态假设 `[rdi]`。

niche 折叠会让静态判断更糟：跨 await 的 `Option<Box<T>>` 等字段可能把标签挤进指针空位，此时“首字节 0 = 未开始”是错的，必须结合 `cmp` 与分支目标。

自引用：跨 await 的借用要求 future 被 `Pin`，`Pin<&mut T>` 本身只是一个 8 字节指针；`Poll<()>` 占 1 字节，`Poll<u64>` 占 16 字节（tag + 对齐填充）。

`Poll` 的变体按声明顺序是 `Ready` 在前，常见实现里 tag 0 为 `Ready`、1 为 `Pending`；但对已完成 future 再 poll，会命中 `panic_const::async_fn_resumed`，这条冷路径可反推 `Poll` 的判别值。

`Context` 是 32 字节（`&Waker` 加扩展指针），`Waker` 是 16 字节（`RawWaker` 的 data 与 vtable）；`poll` 的第二个参数常是 `&mut Context`，SysV 下走 `rsi`，断点先把寄存器里的上下文认下来。

### 6. Cargo 构建指纹与 crate 元数据残留

`.comment` 是最省事的版本源：ELF 上 `readelf -p .comment` 常读到 `rustc version 1.x.y (<hash> <date>)`；MSVC 目标实测是 `22.1.8-rust-1.98.0-stable <hash>`，同样能锁版本。

`/rustc/<40 hex>/` 比 `.comment` 更硬：40 位 commit 就是 std 源码的 commit，实测与 `rustc -vV` 的 `commit-hash` 完全一致；拿到它就能 checkout 同版本 std 对照反编译。

crate 级指纹：legacy 的 `17h<16 hex>` 与 v0 的 `Cs<base62>_` 是同一个 crate 的 disambiguator，改 `-C metadata`（Cargo 绑定包版本、profile、依赖特性）就会变。按它分组可复原 crate 清单；两个样本哈希相同，通常意味着同一次构建。

用户代码路径藏在 Location 里：Cargo 构建多为 `src/main.rs`，构建系统传绝对路径时会带出 `/home/<user>/...` 或盘符；这既是版本线索也是目录结构线索。

Cargo 清单本身不进最终二进制（只在 rlib/rmeta 里），但 `env!("CARGO_PKG_VERSION")`、`clap` 的 `about/version`、`serde` 报错文案会把包名与依赖版本带进来，组合起来可反推依赖树。

依赖指纹可以按字符串聚类：`tokio-runtime-worker` 指 tokio，`USAGE:` 与 `For more information try --help` 指 clap，`invalid type: ` 指 serde，`incorrect header check` 指 flate2；命中的 crate 名与版本号往往就在相邻字符串里。

strip 只删符号表：`/rustc/`、panic 文案、Location 静态块、vtable 都还在；`-C strip=symbols` 后仍可按字符串与 24 字节 Location 定位。未剥 DWARF 时，`DW_AT_producer` 里的 `clang LLVM (rustc version …)` 是直接答案。

注意区分平台指纹：`.note.gnu.build-id`、`.pdb`、`.pdata` 是链接器/平台产物，不是 Rust 特征；`std::rt::lang_start` 与 `17h`/`Cs` 才是 Rust 的入口与命名指纹。

`build.rs` 不单独留符号，但它生成的产物路径常进文案：看到 `/target/debug/build/<crate>-<hash>/out/` 这类串，可确认构建方式、crate 名与是否启用了生成代码。

## 攻击链与解题流程

按“静态定版本 → 符号分组 → panic 定位 → 布局恢复 → 动态验证”推进；每步证据不足就落到该步的失败分支，不要跳步硬猜。

先静态后动态：能靠符号与字符串解决的就不要起调试器；只有布局或分支被优化掉时，才进 gdb 读寄存器与内存。

### Step 1：确认 Rust 与 mangling 代际

**目的**：决定用 legacy 还是 v0 解析器，并锁定 toolchain 版本。
**命令**：`file ./chall`；`readelf -p .comment ./chall`；`strings -a ./chall | grep -m3 '/rustc/'`；`nm ./chall | head`。
**失败分支**：`.comment` 与 `/rustc/` 都没有、只剩 panic 文案 → 按文案走 Step 3；连 panic 文案都没有 → 先按 C/C++ 排除，别硬套 Rust 布局。

### Step 2：批量 demangle 并建立 crate 清单

**目的**：把 `_ZN...`/`_R...` 变成可读路径，圈出用户代码与库代码的边界。
**命令**：`nm -C --defined-only -S ./chall | rustfilt > syms.txt`；无 nm 时用 `objdump -d --demangle`；c++filt 输出需 `sed` 掉 `::h<16 hex>` 或 `[hash]`。
**失败分支**：`nm` 为空 → 转 Step 3 按字符串走；`rustfilt` 未安装 → `cargo install rustfilt`，或换 `llvm-cxxfilt`；v0 被旧 c++filt 原样吐出 → 必须换 rustfilt。

### Step 3：用 panic 路标定位校验分支

**目的**：从 `panicked at` 文案和 Location 静态表反推比较点、断言与越界检查。
**命令**：`strings -a -t x ./chall | grep -E 'panicked at|assertion|index out of bounds'`；`objdump -d --demangle ./chall | grep -B3 -E 'panic_fmt|panic_bounds_check'`。
**失败分支**：字符串被混淆或加密 → 找 `obfstr` 式逐字节解密循环；panic 被 hook 吞掉 → 断在 `rust_begin_unwind` 或 `panicking::panic_with_hook`。

### Step 4：恢复布局（Vec/Option/async）

**目的**：把 `[rax+8]` 读成字段，判断空值、变体与状态机阶段。
**命令**：`gdb` 断在读取点，配合 `x/3gx <vec>` 对照 `as_ptr/cap/len`；`Option<Vec>` 看 `cmp qword ptr [reg+8], 0`；async 在 `poll` 入口找 `movzx`/`cmp` 定 tag。
**失败分支**：布局与版本不符 → 写最小 Rust 程序用 `size_of` 与裸指针 dump 复核；async 被内联 → 按 `{closure#0}` 类型符号找，或直接从 `poll` 调用点读结构体。

### Step 5：动态验证与求解

**目的**：跑通输入→校验→输出，拿到 flag 或构造可用输入。
**命令**：`gdb` 断在 `memcmp`/`bcmp`/`core::slice::cmp`，或 patch 分支；`RUST_BACKTRACE=1 ./chall` 看调用栈与符号化帧。
**失败分支**：反调试/时间检查 → 先定位 `ptrace`、`clock_gettime`；多线程 → `set scheduler-locking on`；纯静态题 → 用 angr/Unicorn 模拟解密函数后再做 xref。

## 常见变体与绕过

- **被 strip**：符号表没了，但 `/rustc/`、panic 文案、Location 静态块与 vtable 仍在；改用字符串 xref 与 24 字节 Location 定位。
- **`panic=abort`**：`rust_eh_personality` 消失、`.eh_frame` 变薄、`__rust_start_panic` 不见；文案与 `rust_begin_unwind` 仍在，别判定“没有错误分支”。
- **新 toolchain 默认 v0**：只匹配 `_ZN` 的老脚本一条都找不到；统一交给 `rustfilt`，或在脚本里同时匹配 `_Z`/`_R`。
- **LTO + opt-level=3**：函数大量内联，符号骤减，`main` 膨胀成单体；放弃“函数级”思维，改按字符串与系统调用切块。
- **musl 静态**：没有 `__libc_start_main` 跳板，`_start` 直接调 `lang_start`；符号通常保留，gdb 需手动加载符号。
- **Windows MSVC**：unwind 走 SEH，没有 `rust_eh_personality`；看 `.pdata`/`__C_specific_handler`，入口在 `mainCRTStartup` 之后。
- **obfstr/litcrypt**：短字符串整体缺失、只剩逐字节 `xor`/算术构造；断在解密循环返回处批量 dump，再回填 xref。
- **wasm32**：符号在 `name` 自定义段、vtable 在 `elem` 段；先 `wasm2wat`，布局思路不变但工具换成 wabt。

## 工具与脚本模板

按“批量 demangle → 单条速查 → 动态验证”的顺序使用；脚本里务必处理 c++filt 的哈希尾巴。

    - rustfilt：批量 demangle legacy 与 v0，输出不带 disambiguator，首选。
    - c++filt：binutils 2.4x 两套都能解，但保留 `::h<hash>` 或 `[hash]`，适合单条速查。
    - llvm-cxxfilt：LLVM 自带，v0 支持随版本变化，可作为 rustfilt 的替代。
    - nm：`-C --defined-only -S` 出地址、大小、名字，先按 crate 前缀分组统计。
    - objdump：`-d --demangle` 看调用点，配合 `grep panic_` 找冷路径。
    - readelf：`-p .comment`、`-SW`、`--debug-dump=info` 取版本、节区与 DWARF。
    - strings：`-a -t x` 定位 `/rustc/`、`panicked at`、文件名与依赖文案。
    - rust-gdb / rust-lldb：打印 Rust 容器类型，`bt` 显示带泛型的帧名。
    - Ghidra / IDA：装 Rust demangler 脚本，按 `{closure#0}`、`lang_start` 重命名。
    - pyelftools：批量解析 `.symtab`、`.rodata` 与 24 字节 Location 静态块。
    - bloaty / cargo-bloat：有符号或源码时按 crate 归因体积，快速找用户代码。
    - Unicorn / angr：模拟 `obfstr` 解密循环与校验函数，批量还原字符串与约束。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `c++filt` 输出带 `::h91e1ccfe9e3885b4` 尾巴 | binutils 保留 crate 消歧哈希 | 换 `rustfilt`，或 `sed 's/::h[0-9a-f]\{16\}$//'` |
| 把 `17h` 后的 16 位当版本号 | 它是 crate disambiguator，不是 rustc 版本 | 按哈希分组，版本另看 `.comment` 与 `/rustc/` |
| `Option<Vec>` 按 32 字节读 | Vec 的 ptr 有非空 niche，None 直接复用 | 本版 24 字节，先确认 ptr 槽偏移再判空 |
| 用 `ptr==0` 判空 `Vec` | 空 Vec 用 dangling `0x1`，不是 null | 用 `cap==0 && len==0` |
| async 判别式硬编码在 `+0` | 捕获变量重排、niche 折叠都可能挪走 tag | 在 `poll` 里找 `movzx`/`cmp` 反推偏移 |
| `Location` 按 32 字节或乱序字段解析 | 它是 24 字节，line/col 各 4 字节 | 按 `+0/+8/+0x10/+0x14` 读，或直接看字符串 |

验证要点：

- 同一符号分别用 `rustfilt` 与 `c++filt` 解一次，差异应只在哈希后缀；若结构不同，说明版本/参数不一致。
- `nm -S` 的 size 与反编译函数体范围对齐，确认没把 thunk 或 vtable shim 当主函数。
- 在 `rust_begin_unwind` 下断，读 `Location` 指针，核对 rodata 里的文件串与行号是否落在候选校验函数上。
- `readelf -p .comment` 的版本与 `/rustc/` 的 40 位 commit 互相印证，再对照 `rustc -vV` 确认。
- 布局结论用最小 Rust 程序 `size_of` + 裸指针 dump 复核；本卡的 24/8/16 字节与偏移都是这样测出来的。

## 进阶方向

- 用 `rustc-demangle` 的语法写解码器，补上 `B` backref 与 `I...E` 泛型，输出可重排的路径树。
- 扫描 rodata 里的 24 字节 Location 三元组，自动列出全部 panic 点、源文件与行号，生成校验点地图。
- 还原 async 状态机：把状态号映射回 await 点，恢复跨挂起点的局部量生命周期与 `Pin` 自引用图。
- 写 niche 推断器：从 `test reg,reg`、`cmp [reg+8],0`、`cmp byte [reg],2` 反推 `Option` 的具体编码。
- 建 crate 指纹库：把 `17h`/`Cs..._` 哈希与包版本、profile、依赖特性、`/rustc/` commit 关联起来。
- 做跨语言对照表：Rust 的 `17h`/`{closure}` 与 Go 的 `pclntab`、C++ 的 Itanium ABI 在符号与布局上的差异。
- 用 Unicorn 批量模拟 `obfstr`/`litcrypt` 解密循环，还原字符串后回填 xref，处理静态 `strings` 全空的样本。
- 研究 `#[track_caller]` 链对内联与 Location 复用的影响，避免把多个调用点误判为同一处崩溃。

## 参考来源

1. RFC 2603：Rust symbol name mangling v0（rust-lang/rfcs）
2. The rustc book：Symbol Mangling 一章
3. rustc-dev-guide：Symbol Mangling 与 Panic 实现两节
4. rustc-demangle：rust-lang 维护的 demangler 实现
5. Rust Reference：Type Layout 一节
6. Rustonomicon：repr、niche 与 FFI 相关章节
