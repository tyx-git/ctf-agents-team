---
title: Rust 二进制逆向
categories: ["reverse"]
topics: ["符号 demangle", "monomorphization", "panic 与 unwind", "trait vtable"]
signals: ["rustfilt", "lang_start", "rust_eh_personality", "vtable", "Option"]
load_when: 识别出 Rust 编译产物（_ZN 或 _R 前缀符号、panic 路径带 /rustc/），需要恢复可读函数名、类型布局与 trait 分发时加载
---

# Rust 二进制逆向

> **适用版本**：rustc 1.50–1.8x 的 release/debug 产物，x86-64 ELF/PE 为主，aarch64 思路一致。legacy mangling 仍是多数 toolchain 的默认，`-C symbol-mangling-version=v0` 需显式开启（1.59+ 可用），两者解析路径完全不同。
> **最后更新**：2026-12-05
> **覆盖**：legacy/v0 符号 demangle、单态化膨胀、Option/Result 布局、panic 与 unwind 识别、trait 对象 vtable、crate 指纹与反编译可读性。
> **参考**：RFC 2603、rustc symbol-mangling 文档、`library/core/src/panicking.rs`、`type-layout` 参考。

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

第一信号：`nm` 输出里出现大段 `_ZN...17h<16 位十六进制>E`，或者 `readelf -p .comment` 有 `rustc`；`strings` 能搜到 `/rustc/<40 位 commit>/library/core/src/...`。这三条任意一条命中就可以按 Rust 处理——尤其第三条，它同时给出了工具链版本线索。

五分钟命令清单：

```bash
file ./chall
readelf -S ./chall | grep -Ei 'eh_frame|gcc_except|debug|comment|note'
readelf -p .comment ./chall 2>/dev/null | head
strings -a ./chall | grep -Eo '/rustc/[0-9a-f]{16,40}/library/(core|alloc|std)/[a-z_/]+\.rs' | sort -u | head
nm -C ./chall 2>/dev/null | grep -E ' (core|alloc|std)::' | head -n 20
strings -a ./chall | grep -E '_ZN[0-9]|_R[A-Za-z0-9]+' | head -n 5
readelf --debug-dump=info ./chall 2>/dev/null | grep -m1 -o 'clang LLVM (rustc version [^)]*)'
```

| 现象 | 推断 |
| --- | --- |
| 符号形如 `_ZN4core3fmt...17hABCDEF0123456789E` | legacy mangling，crate 名与模块路径全在符号里 |
| 符号形如 `_RNvNtCs<base62>_7mycrate3foo` | v0 mangling（1.59+，显式开启） |
| 大量 `{{closure}}`、`{{async block}}` | 闭包/async 被单态化，符号可读性尚可 |
| `.eh_frame` 有 `rust_eh_personality` | 默认 `panic=unwind` |
| 没有 `rust_eh_personality` 但有 `core::panicking::panic_nounwind` | `panic=abort`，无 landing pad |
| `main` 出现在 `std` 命名空间下 | 用户 main 被 `lang_start` 包装，需二级跳转 |
| 无任何 Rust 符号但字符串带 `/rustc/` | strip 过，仍需按 Rust 布局分析 |
| `.data.rel.ro` 里成组 8 字节指针，第二项是小整数 | 疑似 trait vtable |

补充判据：Rust 的 panic 字符串里固定带 `attempt to subtract with overflow`、`index out of bounds: the len is` 这类文案；出现它们几乎可以确诊，并提示这里存在整数/切片边界检查。[已验证]

## 核心知识点

### legacy mangling 与 v0 mangling

legacy 格式：`_ZN` + 若干 `<十进制长度><标识符>` 段 + `17h<16 hex>E`。最后的 `17h...` 是 crate 的 disambiguator（编译时元数据哈希），解码时直接丢弃。标识符里 `::` 被编码成 `..`，特殊字符转义表（`$LT$`=`<`、`$GT$`=`>`、`$RF$`=`&`、`$BP$`=`*`、`$u20$`=空格、`$u27$`=`'`、`$u7b$`=`{}`）。这解释了为什么符号里会看到 `..` 和 `$LT$` 混排。

v0 格式：`_R` 前缀 + 路径编码，crate 用 `C` 表示根，带 disambiguator `Cs<base62>_`；嵌套用 `Nv`/`Nt`，泛型参数带 `I`...`E` 块，常量用 `K`。v0 能无损表达泛型与常量参数，legacy 会把它们拍平进标识符，因此 legacy 反解时需要接受"类型参数被压成一段字符"的事实。

| 维度 | legacy | v0 |
| --- | --- | --- |
| 前缀 | `_ZN`…`E` | `_R` |
| 泛型参数 | 拍进标识符 | 结构化 `I...E` |
| 常量参数 | 丢失类型 | 完整保留 |
| 默认状态 | 多数版本默认 | 需 `-C symbol-mangling-version=v0` |
| 工具支持 | `rustfilt`/`c++filt` 均可 | `rustfilt`、LLVM 12+ 的 `llvm-cxxfilt` |

实践：`nm -C` 的 GNU demangler 对 legacy 支持尚可，对 v0 往往退化。统一用 `rustfilt`（底层是 `rustc-demangle`，两种都支持）过一遍，输出稳定。

### monomorphization 与代码膨胀

Rust 用单态化实现泛型：`fn check<T: AsRef<[u8]>>(x: T)` 对每个具体 `T` 生成一份独立代码。后果有三：

1. 同一逻辑出现多份机器码，符号分别是 `check::<Vec<u8>>`、`check::<&str>`…… 逆向时不要当重复代码去合并，它们的内存布局假设不同。
2. 泛型实参在符号里可读（legacy 中表现为 `$LT$alloc..string..String$GT$`），这是恢复类型的捷径：看到 `$LT$u8$GT$` 就知道按字节处理。
3. `#[inline]` 跨 crate 内联后符号消失，只剩代码块；release 下大量小函数完全被内联，你看到的"巨大函数"往往是一个 `main` 加几十个内联闭包。

闭包命名规律：`<crate>::<parent>::{{closure}}`，多个闭包按出现顺序编号进 disambiguator；async 生成 `{{async block}}` 与状态机 `{{gen block}}`，状态机结构体里保存跨 await 的局部变量，是定位异步逻辑的关键。

识别膨胀边界：同一 `FullName` 前缀、参数不同的一组符号，通常对应同一个源函数；把它们的调用点对比，能反推出泛型约束的语义。

### Option / Result 的内存布局

Rust 保证 `Option<T>` 与 `T` 同大小当且仅当 `T` 有"无效位模式"可用（niche）。实用判据：

| 类型 | 布局 | 汇编特征 |
| --- | --- | --- |
| `Option<&T>` / `Option<Box<T>>` / `Option<NonNull<T>>` | 单个指针，null = None | `test rax, rax; je <none 分支>` |
| `Option<bool>` | 1 字节，值 2 = None | 比较字节是否 > 1 |
| `Option<char>` | 4 字节，> 0x10FFFF 为 None | 与 0x110000 比较 |
| `Option<u32>` / `Option<usize>` | 无 niche，带 tag（64 位下常见 8 字节 + 对齐） | 读 tag 字节再分支 |
| `Result<T, E>` | 编译器按 niche 填充算法决定 | 常见 `Ok`=0、`Err`=1 的 tag |
| `Result<(), E>` | 若 E 有 niche，可能只剩 E | 无 tag，靠 E 的非法值判错 |

注意：`Result` 的判别值顺序由声明顺序决定（`Ok` 是变体 0），但具体 tag 落点、是否合并、是否用 niche 填充都是编译器自由，**不要在脚本里硬编码偏移**。正确做法是从 `unwrap`/`is_err` 的冷路径反推：`core::result::unwrap_failed`、`core::option::expect_failed` 的调用点前一定有一次 tag 比较。

在反编译视图里，`Option<&T>` 被显示成 `T*` 是正常的，不要试图"修回"结构体；`Result` 常被 Ghidra/IDA 猜成 `struct {int tag; union {...}}`，此时把 tag 字段改名 `is_err` 并补注释即可。

### panic 路径与 unwind 表

默认 `panic=unwind`，panic 相关符号是逆向的"路标"：

| 符号 | 含义 |
| --- | --- |
| `core::panicking::panic` | 静态消息 panic（`panic!("...")`） |
| `core::panicking::panic_fmt` | 带格式化参数的 panic |
| `core::panicking::panic_bounds_check` | 切片越界 |
| `core::panicking::panic_nounwind` | `panic=abort` 或 `#[panic_handler]` 场景 |
| `core::option::unwrap_failed` / `core::result::unwrap_failed` | `unwrap()` 失败 |
| `core::option::expect_failed` | `expect("msg")` |
| `rust_begin_unwind` / `__rust_start_panic` | unwinder 入口（版本相关） |
| `rust_eh_personality` | 每个函数的 personality 例程，`.eh_frame` 里引用 |

panic 消息里嵌 `/rustc/<40 位 commit>/library/core/src/option.rs:1234`，这个 commit 可以直接对到工具链版本；同时暴露"这个分支是 `unwrap`"，比读汇编快得多。定位方法：`strings -a -t x ./chall | grep 'called .*Option::unwrap'`，拿文件偏移换 vaddr，再查谁引用这段 rodata。

`panic=abort` 时没有 `rust_eh_personality`、`.gcc_except_table` 基本清空、`_Unwind_Resume` 消失；但这不等于"没有错误处理"，`Result` 依旧存在，只是 unwrap 失败直接 abort。判断方式：`nm | grep rust_eh_personality` 与 `.eh_frame` 是否有 LSDA 引用。

`catch_unwind`/`std::panic::set_hook` 会引入 `__rust_try`、`std::panicking::try`，见到它们说明程序会吞 panic，断点应下在 hook 里而不是 panic 上。

### trait 对象与 vtable 布局

`&dyn Trait` / `Box<dyn Trait>` 是胖指针：`(data_ptr, vtable_ptr)`。vtable 是静态数据，固定布局：

```text
+0x00  drop_in_place::<T>      函数指针
+0x08  size_of::<T>()          整数（不是函数）
+0x10  align_of::<T>()         整数（2 的幂）
+0x18  method_0                第一个 trait 方法
+0x20  method_1 ...
```

所以扫 `.data.rel.ro`（PE 是 `.rdata`）找"连续 ≥4 个 8 字节值，其中第 2 个是合理小整数、第 3 个是 2 的幂"的模式，命中率很高；再用第 1 个指针验证它落在 `.text` 内、且指向的函数体形如 `free`/`drop`。找到后按第 4 项起的顺序对应 trait 方法，通常 trait 定义在源码里是按声明顺序排的。

接口调用形态：从对象头部取出 vtable 指针（`mov rax, [rdi]`），再 `call qword ptr [rax+0x18+i*8]`。若看到 `[rax+0x8]` 被当函数调用，那是把 size 字段误读——回到上面的布局表核对。

`dyn` 的 upcasting（trait 转 supertrait）会生成 `dyn upcast` 辅助函数，符号里带 `as` 转换链；`impl Trait` 返回位置则是静态分发，无 vtable，别混。

trait 的静态分发（泛型）与动态分发（`dyn`）在汇编里是两种完全不同的形态，判断错误会导致"找不到虚表"的假结论。

### crate 指纹与可读性技巧

常见依赖的字符串指纹（release 下仍保留，[已验证] 部分）：

| crate | 指纹 |
| --- | --- |
| `tokio` | `tokio-runtime-worker`、`mio`、`failed to park` |
| `clap` | `USAGE:`、`For more information try --help`、`unexpected argument` |
| `serde`/`serde_json` | `invalid type: `、`expected value at line` |
| `regex` | `regex parse error`、`regex-syntax` |
| `flate2`/`miniz_oxide` | `invalid distance`、`incorrect header check` |
| `ring`/`rustls` | `webpki`、`unexpected EOF`、`boringSSL` |
| `rayon` | `rayon-core`、`work-stealing` |
| `anyhow`/`thiserror` | `Error: ` 前缀文案、`context` 相关字符串 |
| `obfstr`/`litcrypt` | 大量短字符串缺失 + 运行时逐字节解密循环 |

可读性技巧，按收益排序：

1. 先 demangle 全部符号，按 crate 前缀分组；用户代码通常只占 5%–20%，`core/alloc/std` 直接跳过。
2. 找用户 `main`：从 `std::rt::lang_start` 的调用点取函数指针参数，或从 `__libc_start_main` 的第一个参数回溯。
3. 字符串比较的落点：`<[u8] as PartialEq>::eq`、`core::slice::cmp::SlicePartialEq`、`memcmp`/`bcmp`。flag 校验几乎一定落在这里，把长度也读出来（`cmp rdx, 0x20`）。
4. `Vec<T>` 布局按 `(ptr, cap, len)` 读（内存顺序常见，[需实测] 随版本/优化可能重排），`String` 是 `Vec<u8>` 的包装，`&str` 是 `(ptr, len)` 双字。
5. `HashMap` 来自 hashbrown：`RawTable` 由 `ctrl_ptr`、`bucket_mask`、`growth_left`、`items` 四个机器字组成，`ctrl` 字节里 `0x80` 表示空槽、`0xFE` 表示已删除；恢复键值对时按 `h1(hash) & bucket_mask` 探测，比死读结构体快。
6. 格式化输出（`println!`）会构造 `core::fmt::Arguments` 并调用 `core::fmt::write`，把断点下在这里能直接看运行期字符串。

## 攻击链与解题流程

### Step 1 确认是 Rust 并取得版本线索

**目的**：决定用 legacy 还是 v0 解析器，并锁定工具链以减少布局误判。
**命令**：`file` + `strings | grep /rustc/` + `readelf -p .comment` + `readelf --debug-dump=info`（有 DWARF 时读 `DW_AT_producer`）。
**前提**：文件可读。
**失败分支**：什么 Rust 痕迹都没有、但代码有 `_Unwind_Resume` 与 `rust_eh_personality` → 仍可能是 Rust（strip 过头），继续 Step 2；若连 `.eh_frame` 都没有且体积很小 → 可能是 C/C++ 或 Go，先换判据。

### Step 2 demangle 并建立函数清单

**目的**：把 `_ZN...` 变成 `mycrate::check_flag`，让后续交叉引用可读。
**命令**：`nm -C --defined-only -S ./chall | rustfilt > syms.txt`；Pe/ELF 均可用；再按 crate 分组统计。
**前提**：`.symtab` 未被剥。
**失败分支**：`nm` 空 → `strip` 过，跳到 Step 3；demangle 报错 → 混入 C++ 符号，逐行过滤 `_Z` 与 `_R` 前缀。

### Step 3 在无符号情况下定位 main 与校验点

**目的**：没有名字时仍能找到用户入口与字符串比较。
**命令**：`objdump -d` 找 `__libc_start_main` 调用，回溯传入的 main 指针；对候选函数扫 `memcmp`/`bcmp` 调用与 `core::fmt` 引用；`strings -t x` 拿候选提示串再查 xref。
**前提**：能反汇编。
**失败分支**：静态链接且 LTO 后 `__libc_start_main` 参数被常量折叠 → 从 `.init_array` 或 `_start` 里手推；函数被内联成单体 → 直接在单体函数里按字符串 xref 找分支。

### Step 4 恢复类型布局与 trait 分发

**目的**：把 `[rax+0x18]` 的间接调用还原成"某个 trait 的某方法"，把结构体偏移写成字段。
**命令**：扫 `.data.rel.ro` 找 vtable（模板二），对照 trait 方法顺序；对 `Option/Result` 用 `unwrap_failed` 调用点反推 tag。
**前提**：有可读的只读数据段。
**失败分支**：vtable 被 LTO 合并或去重 → 用调用点的 `lea` 目标地址反向找表；没有 `dyn` → 全是静态分发，跳过本步。

### Step 5 还原算法并验证

**目的**：从输入读取走到比较，跑通并拿到 flag。
**命令**：动态调试（gdb/lldb + `rust-gdb` 脚本增强），在 `memcmp`/`bcmp` 与 `core::slice::cmp` 下断；或 patch 分支走通。
**前提**：能本地运行，依赖齐全（musl 静态版最省事）。
**失败分支**：反调试/时间检查 → 先定位 `clock_gettime` 与 `ptrace` 调用；输入经 `obfstr` 解密后才比较 → 断在解密函数返回处；多线程 → 断点加 `set scheduler-locking`。

## 常见变体与绕过

- **`panic=abort`**：`.eh_frame` 精简、无 personality，但 `Result` 逻辑不变。不要因为"没有 unwind"就判定"没有错误分支"。
- **`strip=symbols` / `-C strip`**：符号表被删，但 panic 字符串、`/rustc/` 路径、vtable 结构仍在，仍可按布局分析。
- **LTO + `opt-level=3`**：函数大量内联，符号数量骤减；`main` 里可能塞进整个程序。对策是放弃"函数级"思维，改按字符串与系统调用切分逻辑块。
- **musl 静态链接**：无 `__libc_start_main` 动态跳板，入口在 `_start` 里直接调 `main`；`gdb` 需要静态符号或手动 `add-symbol-file`。
- **`cargo obfuscator` / `obfstr` / `litcrypt`**：字符串加密为逐字节构造，静态 `strings` 几乎全空。定位解密循环（连续 `xor` + `mov byte`）并在返回处 dump。
- **Windows MSVC 目标**：unwind 走 SEH（`__C_specific_handler`），`rust_eh_personality` 不存在；`main` 在 `mainCRTStartup` 之后。判据换成 `_CxxFrameHandler` 与 `.pdata`。
- **`v0` mangling**：老脚本按 `_ZN` 前缀匹配会一个都匹配不到。用 `rustfilt` 统一处理。
- **`wasm32` 目标**：先 `wasm2wat`，符号在 `name` 自定义段，vtable 在 `elem` 段，思路相同但工具链换成 wabt。
- **重复单态化**：`check::<u8>` 与 `check::<u32>` 是两份代码，patch 一处不能覆盖全部，注意找齐所有实例。

## 工具与脚本模板

### 依赖与版本

| 工具 | 推荐版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| rustfilt | 0.2.x | 批量 demangle（legacy + v0） | 先装 `cargo install rustfilt` |
| binutils | 2.40+ | `nm/objdump/readelf` | `c++filt` 对 Rust 支持有限 |
| LLVM | 15+ | `llvm-cxxfilt`、`llvm-objdump` | v0 支持好 |
| gdb/lldb | 最新 | 动态调试 | 配 `rust-gdb` 打印美化 |
| IDA Pro | 8.x/9.x | 反编译与脚本 | 手动 rename 结合脚本 |
| Ghidra | 11.x | 免费替代 | 需装 Rust demangler 脚本，[需实测] |
| Python | 3.10+ | vtable 扫描、批量改名 | 只用标准库 |

### 模板一：符号分类统计（快速摸清用户代码占比）

```bash
nm -C --defined-only -S ./chall 2>/dev/null \
  | rustfilt \
  | awk '{print $4}' \
  | grep -E '::' \
  | sed -E 's/^([a-zA-Z0-9_]+)::.*/\1/' \
  | sort | uniq -c | sort -rn | head -n 30
```

输出里 `core/alloc/std` 是库代码，剩下的 crate 名就是作者自己的代码；再看某个 crate 内的函数全名，基本能读出程序结构。前提是 `.symtab` 存在；被 strip 时该脚本输出为空，直接转模板二。

### 模板二：扫描 trait vtable

```python
import struct, subprocess, sys
path = sys.argv[1]
# 用 readelf 拿 .data.rel.ro / .rdata 的地址与内容，这里演示思路
out = subprocess.check_output(['readelf','-SW',path], text=True)
sec = [l for l in out.splitlines() if '.data.rel.ro' in l or '.rdata' in l][0].split()
addr, off, size = int(sec[3],16), int(sec[4],16), int(sec[5],16)
blob = open(path,'rb').read()[off:off+size]
ptr = 8
hits = []
for i in range(0, len(blob)-4*ptr, ptr):
    v = struct.unpack_from('<4Q', blob, i)
    drop_in_place, sz, align, m0 = v
    if not (0 < sz <= 1 << 20): continue
    if align == 0 or align & (align-1): continue   # 必须是 2 的幂
    if not (0x1000 <= m0 <= 0x7fffffffffff): continue
    hits.append((addr+i, sz, align, hex(m0)))
for h in hits[:20]:
    print('vtable? @%#x size=%d align=%d method0=%s' % h)
print('total candidates:', len(hits))
```

[需实测] 真 vtable 的第一项应指向 `.text` 里的 `drop_in_place`，可再加一步"读该地址的符号名是否含 `drop_in_place`"过滤；不同优化等级下 size/align 可能被合并进常量池，候选会有噪声。

### 模板三：给 IDA 批量改名并加注释

```python
import ida_name, ida_funcs, ida_bytes
for line in open(r'syms.txt', encoding='utf-8'):
    parts = line.split()
    if len(parts) < 4: continue
    addr, name = parts[0], parts[-1]
    try: ea = int(addr, 16)
    except ValueError: continue
    nm = name.replace('::', '__')[:180]
    if ida_name.set_name(ea, nm, ida_name.SN_NOCHECK | ida_name.SN_FORCE):
        if not ida_funcs.get_func(ea): ida_funcs.add_func(ea)
```

`nm` 的列数随格式变化（带 `-S` 时多一列 size），先 `head -3 syms.txt` 对齐再跑；改名失败一般是名字含 `$` 或超长，`SN_NOCHECK` 已放宽但仍可能被拒。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 用 `c++filt` 解 Rust 符号 | 输出被截断或类型参数丢失 | 换 `rustfilt`，对比同一符号的两种输出 |
| 把 `main` 当用户入口 | 反编译出来是 `lang_start` 包装、看不到输入逻辑 | 从 `lang_start` 的实参取函数指针，那才是用户 main |
| `Option<&T>` 按带 tag 结构读 | 后续 4 字节读成垃圾 | 看 `test reg,reg; je`，无 tag 读取 |
| 硬编码 `Result` tag 偏移 | 换优化等级后全错 | 从 `unwrap_failed` 调用点反推比较指令 |
| 把 vtable 的 size/align 当函数指针 | 反编译出非法函数、崩溃 | 检查第 2、3 项是否为小整数与 2 的幂 |
| `panic=abort` 下断言"无错误处理" | 漏掉全部校验分支 | `nm | grep unwrap_failed` 仍应存在 |
| 合并重复单态化代码 | 只 patch 了一个泛型实例 | 按 `FullName` 前缀列出所有实例数量 |
| 认为字符串以 NUL 结尾 | 多读或截断 | Rust `str` 是 ptr+len，长度来自寄存器/结构体 |
| 把 `Option<Box<T>>` 按两级指针读 | 解出非法地址 | `Option<Box<T>>` 是单指针 + null niche，与 `Box<T>` 同宽 |
| 在 release 里找"函数"边界 | 找不到完整逻辑块 | LTO 后逻辑内联进 `main`，改按字符串与系统调用切分 |

## 进阶方向

1. 写"vtable → trait 签名"还原器：结合 `drop_in_place` 与 size/align 推断具体类型，再用方法调用点的参数寄存器数量推参数表，自动生成 `dyn Trait` 的伪声明。
2. 针对 hashbrown 的结构恢复：解析 `RawTable` 的 ctrl 字节组，还原 `HashMap<K,V>` 的键值对与迭代顺序，对密码学题目里的常量表特别有用。
3. 工具链版本指纹库：把 `/rustc/<commit>` 与 rustc 发布版本、默认 `opt-level`、mangling 默认值做成映射表，一条字符串直接锁定编译参数。
4. `obfstr`/`litcrypt` 自动化：识别"短字符串缺失 + 循环 xor"模式，用 angr 或 Unicorn 模拟解密函数批量还原文。
5. 跨语言对照：Rust 与 C++ 的 vtable/异常模型差异表，帮助在混合二进制里判断某段代码属于哪一侧。
6. 把 panic 消息里的 `/rustc/<commit>` 建成离线索引：用本地 rustup 安装对应 toolchain，`rustup component add rust-src` 后直接对着同版本源码看反编译。

## 参考来源

1. RFC 2603: Rust symbol name mangling v0 — https://github.com/rust-lang/rfcs/blob/master/text/2603-rust-symbol-name-mangling-v0.md（访问于 2026-12-05）
2. rustc book: Symbol Mangling — https://doc.rust-lang.org/rustc/symbol-mangling/index.html（访问于 2026-12-05）
3. rustfilt — https://github.com/luser/rustfilt（访问于 2026-12-05）
4. Rust Reference: Type layout — https://doc.rust-lang.org/reference/type-layout.html（访问于 2026-12-05）
5. The Rustonomicon（FFI 与 repr） — https://doc.rust-lang.org/nomicon/（访问于 2026-12-05）
6. core/src/panicking.rs — https://github.com/rust-lang/rust/blob/master/library/core/src/panicking.rs（访问于 2026-12-05）
7. core/src/option.rs — https://github.com/rust-lang/rust/blob/master/library/core/src/option.rs（访问于 2026-12-05）
8. hashbrown（RawTable 实现） — https://github.com/rust-lang/hashbrown（访问于 2026-12-05）
9. Ghidra — https://github.com/NationalSecurityAgency/ghidra（访问于 2026-12-05）
