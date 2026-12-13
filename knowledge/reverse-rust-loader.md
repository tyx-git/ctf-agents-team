---
title: "CTF Reverse - Rust 静态 Loader"
categories: ["reverse"]
topics:
  - "Rust 静态产物的符号与 panic 字符串特征"
  - "PE 节表、异常目录与导入表的可辨识点"
  - "strip/panic=abort/LTO 对特征的削减"
  - "与 C loader 的 API 与 syscall 序列差异"
  - "单文件加载器结构与内存权限切换"
signals:
  - "二进制含 rust_eh_personality 或 __rust_alloc 符号"
  - ".pdata/.xdata 存在且体积远大于同功能 C 程序"
  - "字符串里出现 library/std/src/panicking.rs"
  - "导入表含 bcryptprimitives.dll!ProcessPrng"
  - "导入表极小但 rodata 中有 kernel32.dll 字样"
  - "存在 called `Option::unwrap()` on a `None` value 类 panic 文案"
  - "PDB 路径里出现 .cargo\\registry 或 rustc 构建目录"
  - "最小功能程序体积超过 300KB 且 .rdata 占比高"
load_when: "当样本呈现 Rust 编译产物特征（panic 字符串、__rust_ 符号、异常目录异常膨胀）并需要判断静态 loader 的加载路径、剥离程度与检测面时加载本文"
---

# CTF Reverse - Rust 静态 Loader

> **适用版本**：Rust 1.75–1.92 stable（x86_64-pc-windows-msvc、x86_64-pc-windows-gnu、x86_64-unknown-linux-musl）；Windows 10 22H2 / 11 23H2·24H2；Ubuntu 24.04（glibc 2.39）
> **最后更新**：2026-12-14
> **覆盖**：Rust 静态编译产物的识别点（符号、panic 路径、节表、导入表）、构建参数对特征的削减效果、单文件 loader 的典型结构与内存权限时序、与 C loader 的行为差异；不覆盖 Rust 侧的内核驱动与 UEFI 目标
> **参考**：Cargo Book 的 profiles/unstable 章节、rustc codegen 选项文档、rust-lang/rust 仓库中 library/std/src/rt.rs、Microsoft PE Format 规范
> **边界**：与 `knowledge/misc-malware-analysis.md` 分工——本文只讨论「Rust 产物怎么认、loader 怎么搭、特征怎么削」；通用 PE 静态分析流程、加壳脱壳与样本家族归类留给该文件；Nim/Zig 与 Go 的同类特征分别见 `knowledge/reverse-nim-zig.md` 与 `knowledge/reverse-go-loader.md`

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

- **`strings` 里出现 `library/std/src/panicking.rs`、`library/std/src/io/stdio.rs`**：这是 Rust 标准库 panic 定位串的固定形态（早期版本是 `src/libstd/...`），带路径说明 `strip` 没开或只剥了符号表。下一步 `strings -a sample.exe | grep -c 'library/std/src'` 计数，再 `llvm-objdump -p` 看符号表是否还在。
- **导出/符号表含 `rust_eh_personality`、`__rust_alloc`、`__rust_dealloc`**：panic 展开机制与分配器 shim 的符号，C 程序不会有。**注意**：即使 `strip=true` 去掉了符号表，`.pdata` 里的展开信息与 `rust_eh_personality` 的地址引用仍可能保留，静态扫描要看异常目录而不是只看符号。
- **`.pdata`/`.xdata` 存在且明显偏大**：Rust 默认 `panic=unwind`，每个函数都可能带展开信息，`.pdata` 条目数远多于同体积 C 程序。这一步的判断方式是 `llvm-readobj --sections` 对比 `.text` 与 `.pdata` 的比例；`panic=abort` 会显著缩小。
- **导入表里有 `bcryptprimitives.dll` 的 `ProcessPrng`**：Rust 在 1.72 起把 Windows 侧随机源从 `RtlGenRandom` 换成了 `ProcessPrng`。这是一个**版本定位**信号：见到它就说明工具链不早于 1.72，且程序里有 `HashMap` 随机种子或显式 `rand` 调用。
- **导入表极小（十几个函数）但 `.rdata` 里能找到 `kernel32.dll`、`ntdll.dll`、`VirtualAlloc` 字样**：说明 loader 用 `LoadLibrary`/`GetProcAddress` 动态取 API，或者用了 `windows-sys` 的 `link!` 宏在运行时绑定。这种组合本身就是 loader 的强特征——正常业务程序很少只留这么点导入。
- **出现 `called `Option::unwrap()` on a `None` value`、`index out of bounds: the len is`**：Rust 标准库 panic 文案，UTF-8 存在 `.rdata`。写扫描规则时注意这些串**可能被拆到不同节**，也可能是 `#[cold]` 路径被 LTO 合并后的片段。
- **PDB 路径含 `.cargo\registry\src\` 或 `rustc\`**：说明没开 `-C debuginfo=0`/没剥 PDB，构建机路径与 crate 名会直接泄露。`strings | grep -i '\.pdb'` 一步到位。
- **最小功能程序体积 300KB–1MB，`.rdata` 占比异常高**：Rust 静态链接把 std 全部拉进来，格式化字符串、panic 表、`core::fmt` 的查找表都堆在 `.rdata`。体积本身不是恶意特征，但「小功能 + 大体积 + 高熵 `.rdata`」组合值得进一步看。
- **`TlsAlloc`/`TlsSetValue` 导入 + 无 `.tls` 段回调**：Rust std 的线程本地存储与 `std::thread::current` 依赖 TLS；与 C 程序里「有 TLS 回调就怀疑」的判断不同，**这里不能作为恶意指标**，只能作为「确实是 Rust」的佐证。
- **控制台输出出现 `thread 'main' panicked at`**：运行时 panic 的固定格式，抓现场时比静态分析直接。出现它说明目标没设 `panic=abort`，也说明异常没被捕获——对 loader 来说这是稳定性问题，不是隐蔽性问题。

## 核心知识点

### 静态产物形态：入口链与符号残留

Rust 的 PE 入口不是用户写的 `main`，而是 CRT 的 `mainCRTStartup` → `lang_start` → `lang_start_internal` → `main`。因此：

- `llvm-objdump -d` 在入口处看到的是 CRT 初始化，不是业务逻辑；真正的 loader 代码在 `main` 里，需要先定位 `lang_start` 的调用点（特征：调用参数里带 `argc/argv` 与 `main` 函数指针）。
- 符号表未剥时，`nm -C`（或 `rustfilt`）能把 `main` 还原成 `sample::main`；剥了之后只能靠 `lang_start_internal` 的调用图反推。
- 分配器 shim：`__rust_alloc`/`__rust_dealloc` 默认指向系统分配器（Windows 上是 `HeapAlloc`/`HeapFree`，不是 `VirtualAlloc`）。**这一点很关键**：Rust loader 的载荷缓冲区如果是 `Vec<u8>`，走的是堆，不是可执行内存；要可执行必须显式 `VirtualAlloc` + `VirtualProtect`。

```bash
# 定位入口与 main：先看入口反汇编，再找 lang_start 的调用者
llvm-objdump -d --no-show-raw-insn sample.exe | sed -n '1,60p'
nm -C sample.exe 2>/dev/null | grep -E 'lang_start|::main$|rust_eh_personality'
rustfilt < symbols.txt > demangled.txt   # 比 c++filt 准确
```

### panic 路径：字符串与展开表的检测价值

Rust 的 panic 有两条路：`panic=unwind`（默认）走 `rust_eh_personality` + `.pdata` 展开；`panic=abort` 直接 `abort()`。两条路留下的痕迹完全不同：

| 构建参数 | `.pdata` | `rust_eh_personality` | panic 字符串 | 说明 |
| --- | --- | --- | --- | --- |
| 默认（unwind） | 大量条目 | 有引用 | 有 | 最好认，体积最大 |
| `panic="abort"` | 显著减少 | 无 | 部分保留 | 仍可能留文案，但无展开表 |
| `panic="abort"` + `strip` | 少量 | 无 | 可能被 LTO 合并 | 只剩节形态与导入特征 |

panic 文案本身是**语义证据**：看到 `index out of bounds: the len is` 说明代码里有切片索引；看到 `called `Option::unwrap()` on a `None` value` 说明有 `unwrap`。这些串与恶意行为无关，但能证明「这是 Rust 写的」，并给出去符号化后的函数定位线索——在 `xref` 里找引用该字符串的地址，往往就是业务入口附近。

### 调优：strip / panic=abort / LTO 各削掉什么

`Cargo.toml` 的 profile 是最有效的特征削减手段，但每一项的副作用必须写清楚：

```toml
[profile.release]
opt-level = "z"      # 体积优先，代码密度上升，反编译可读性下降
lto = "fat"          # 跨 crate 内联，很多小函数消失，栈回溯变差
codegen-units = 1    # 更好优化，编译变慢
panic = "abort"      # 去展开表，panic 变 abort，稳定性换特征
strip = true         # 去符号表（Cargo 1.59+ 支持）
```

更激进的体积削减用 nightly 的 `build-std`：`-Z build-std=std,panic_abort -Z build-std-features=panic_immediate_abort`，能把 panic 格式化代码整段裁掉，代价是 panic 时只剩一个 abort，**调试信息几乎全丢**。这对 loader 是划算的：loader 崩溃时本来也不该留栈。

需要强调的是，**`strip` 只去符号表，不去 `.pdata` 与 panic 字符串**。所以「剥离后不可识别」是错觉，识别点会从「符号名」转移到「节结构 + 导入表 + 字符串残片」。

### 与 C loader 的 API 与 syscall 序列差异

同样是「分配 → 拷贝 → 改权限 → 调用」，Rust 与 C 的可见面不同：

- **内存分配**：C loader 常用 `VirtualAlloc`；Rust 若用 `Vec` 走 `HeapAlloc`，最后仍需 `VirtualAlloc`/`VirtualProtect` 才能执行。所以 **IAT 里有没有 `VirtualAlloc` 取决于写法，不取决于语言**——常见误区。
- **API 解析**：用 `windows-sys` 静态链接时，`VirtualAlloc`/`VirtualProtect` 直接进 IAT；用 `LoadLibraryA` + `GetProcAddress` 时 IAT 干净，但 `.rdata` 里有 API 名字符串。两种写法在 EDR 的用户态 hook 下都可见（hook 在 `ntdll`/`kernel32` 层，与调用者语言无关）。
- **字符串编码**：Rust 的 `&str` 是 UTF-8，Windows API 的 `W` 版本要 UTF-16。loader 里常见「UTF-8 常量 + 运行时转 UTF-16」，转码代码会引入 `MultiByteToWideChar` 导入——C loader 里这个导入同样常见，不构成区分点。
- **错误处理**：Rust 的 `Result` 展开会在失败路径上产生大量分支与 `core::fmt` 调用；C 的 `if (!ptr) return;` 更短。反编译时「失败路径很长」是 Rust 的一个可读特征。
- **线程**：`std::thread::spawn` 在 Windows 上最终走 `CreateThread`（std 的 pal 层），线程函数的栈回溯里能看到 `std::sys::pal::windows::thread` 相关符号（未剥时）。
- **退出**：`std::process::exit` 调 `ExitProcess`；`main` 正常返回走 CRT 清理。loader 若在调用载荷后不返回，进程会挂在 `main` 里，行为上像「无响应」。

### 单文件 loader 结构：从 crate 到可执行

一个「单文件」Rust loader 的典型结构（不含载荷，只描述层次）：

1. `include_bytes!("payload.bin")` 把载荷编进 `.rdata`，编译期确定大小，运行时零文件 IO。
2. `main` 里 `let mut buf = Vec::with_capacity(n)`，从 `include_bytes!` 拷贝或就地使用。
3. 分配可执行内存：`VirtualAlloc(null, n, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)`，拷贝后 `VirtualProtect(..., PAGE_EXECUTE_READ, &old)`。
4. 调用：`let f: extern "system" fn() = std::mem::transmute(ptr); f();`
5. 收尾：`VirtualFree` 或直接 `std::process::exit`，取决于是否需要留在内存里。

第 3、4 步是检测的核心窗口：**RW → RX 的权限切换**在任何 EDR 里都是高价值事件（`NtProtectVirtualMemory` 带 `PAGE_EXECUTE_*`），与语言无关。Rust 在这里没有天然优势，唯一的差别是调用栈上会出现 Rust 的 std 帧，反而更容易被归因。

```rust
// 结构骨架（省略载荷与错误处理），用于说明权限时序
let mut buf: Vec<u8> = include_bytes!("payload.bin").to_vec();
let size = buf.len();
let mem = unsafe { VirtualAlloc(null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
unsafe { copy_nonoverlapping(buf.as_ptr(), mem as *mut u8, size) };
let mut old = 0u32;
unsafe { VirtualProtect(mem, size, PAGE_EXECUTE_READ, &mut old) };
```

### 时效性：当前版本窗口与失效分层

- **原语仍成立**：Rust 静态 loader 在 1.75–1.92 上行为一致——能编译、能加载、能改权限；`include_bytes!` + `VirtualAlloc` + `transmute` 的组合不受语言版本影响。所谓「可用」指的是**加载原语**，不是「免检测」。
- **条件可用**：`strip=true` 需要 Cargo 1.59+；`build-std` 的 `panic_immediate_abort` 需要 nightly；`crt-static` 在 msvc 目标上要显式开 `-C target-feature=+crt-static`，否则 CRT 仍是动态链接（此时导入表会多出 `VCRUNTIME140.dll`/`ucrtbase.dll`，反而更好认）。
- **已失效的「隐蔽假设」**：过去有人把「Rust 产物体积大」当成绕过静态规则的优点，现在主流引擎对 `.pdata` 膨胀 + `ProcessPrng` 导入 + panic 字符串的组合已有规则；**体积不再是盲区，反而是指纹**。另外 `strip` 只去符号表，`.pdata` 与字符串残留使「剥离即隐身」不成立。
- **仅检测面残留的部分**：如果 loader 用 `no_std` + `panic=abort` + 手工 syscall（不经 `kernel32`），Rust 特征几乎清零，但代价是失去 `std` 的全部能力（`Vec`、`String`、`thread` 都要自己实现或引第三方），工程成本远高于特征收益。

近 24 个月（2024–2026）的变化：**`ProcessPrng` 已成为 Windows Rust 产物的稳定指纹（1.72 起）**，且短期内不会回退；**`strip` 选项从 Cargo 1.59 起普及**，使「看符号表」的旧方法失效，检测重心转向节结构与字符串；**`build-std` + `panic_immediate_abort` 的裁剪被更多 loader 采用**，导致 panic 文案这一线索在高端样本上消失；**LTO=fat 让小函数内联**，使「函数级特征码」类规则命中率下降，规则需上移到节级与调用序列级。

结论：**Rust 的价值是工程效率与静态链接，不是隐蔽性**；识别它靠节结构与字符串，绕过识别靠 `no_std` + 手工 syscall，但那条路的收益/成本比很差。

### 检测面：节、导入与字符串三件套

按性价比排序：

1. **节结构**：`.pdata` 条目数 / `.text` 大小 的比值，`.rdata` 占比，是否存在 `PAGE_EXECUTE` 的匿名私有内存（运行时，非静态）。
2. **导入表**：`bcryptprimitives!ProcessPrng`（1.72+）、少量 `api-ms-win-*`、`WS2_32`（网络能力）、`VirtualAlloc`/`VirtualProtect`（执行原语）。导入少而字符多 = 动态解析 loader。
3. **字符串**：`library/std/src/`、panic 文案、`.cargo\registry`、`rustc`、crate 名。字符串是去符号化后唯一稳定的语义线索。

## 攻击链与解题流程

### Step 1 — 判定是否 Rust 产物并定位工具链代际

**目的**：先确定语言与大致版本，决定后续用符号表还是靠节结构分析。

**命令**：

```bash
strings -a sample.exe | grep -E 'library/std/src|rustc|\.cargo\\registry' | sort -u | head
llvm-readobj --coff-imports sample.exe | grep -iE 'ProcessPrng|rust'
nm -C sample.exe 2>/dev/null | grep -c '^.*rust'
```

**失败分支**：三条都空 → 可能被 `strip` + LTO 削干净，或者根本不是 Rust，改看 `.pdata` 条目数与 `mainCRTStartup` 特征；只有 `ProcessPrng` 无符号 → 1.72+ 且已剥符号，后续只能靠节结构与反汇编。

### Step 2 — 建立节与导入的基线画像

**目的**：把「像不像 loader」量化成可比对的数字，而不是凭体积猜。

**命令**：

```bash
llvm-readobj --sections --coff-imports sample.exe | grep -E 'Name:|VirtualSize|SizeOfRawData'
python3 pe_rust_check.py sample.exe   # 见工具节的解析脚本
```

**失败分支**：`llvm-readobj` 不可用（Windows 无 LLVM）→ 用 `dumpbin /headers /imports`；脚本报「不是 PE」→ 目标是 ELF/Mach-O，改 `readelf -S`/`otool -l`，Rust 的 `.pdata` 特征换成 `.eh_frame`。

### Step 3 — 判断剥离程度与执行原语

**目的**：确认有没有符号可用，以及 loader 用哪条分配/改权限路径。

**命令**：

```bash
# 有符号：直接看 main 与 VirtualAlloc 的交叉引用
nm -C sample.exe | grep -E '::main|VirtualAlloc|VirtualProtect'
# 无符号：找 IAT 里的执行原语，再看谁引用了它
llvm-objdump -d --no-show-raw-insn sample.exe | grep -B4 -A2 'VirtualProtect'
```

**失败分支**：IAT 里没有 `VirtualAlloc`/`VirtualProtect` → 走的是动态解析，`strings` 里搜 `VirtualAlloc` 与 `GetProcAddress`，再在反汇编里找 `call rax` 前的字符串压栈；两者都没有 → 可能用了 `NtAllocateVirtualMemory` 直调，搜 `ntdll` 与 syscall stub。

### Step 4 — 还原权限时序与调用点

**目的**：确定「RW → RX」发生在哪，以及调用点是否在 Rust 的 `main` 里（影响栈回溯归因）。

**命令**：

```bash
# 伪代码：按调用序打出关键 API，不执行样本
objdump -d sample.exe | awk '/VirtualAlloc|VirtualProtect|transmute/{print}'
# 动态侧（隔离环境）：只观察，不落地
strace -f -e trace=mmap,mprotect ./sample_linux    # Linux 版 loader 对照
```

**失败分支**：调用点找不到（LTO 内联进 `lang_start_internal`）→ 从 `main` 的地址往回找 `lea` 出来的函数指针；动态侧 `mprotect` 有 PROT_EXEC 但静态侧无 `VirtualProtect` → 说明是 Linux 构建或用了 `memfd`+`fexecve`，换 `readelf -l` 看 GNU_STACK/GNU_RELRO。

### Step 5 — 输出结论与检测建议

**目的**：把分析收敛成可复用的判据，而不是一次性结论。

**命令**：

```bash
# 生成一份最小画像：节比例、导入数、字符串命中、权限原语
python3 pe_rust_check.py sample.exe --json | tee profile.json
jq '{sections, imports, rust_markers, exec_apis}' profile.json
```

**失败分支**：`--json` 输出缺字段 → 样本节表异常（加壳/损坏），先脱壳再解析；`exec_apis` 为空但样本行为可疑 → 原语在运行时才解析，改用 API Monitor/ETW 动态观察，静态结论标注「未验证」。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| msvc + 动态 CRT | 默认工具链 | 导入 `VCRUNTIME140.dll`/`ucrtbase.dll` | 导入表更好认，体积略小 |
| msvc + `crt-static` | 需要单文件分发 | CRT 静态，导入表只剩系统 DLL | 体积增大，`.rdata` 膨胀 |
| gnu 目标（mingw） | 交叉编译 | 导入 `msvcrt.dll`，节对齐不同 | `msvcrt` 是 mingw 指纹 |
| musl 静态（Linux） | 单文件 ELF | 无 `ld-linux` 依赖，`.eh_frame` 保留 | `readelf -d` 无 NEEDED，很显眼 |
| `panic=abort` | 减体积/去展开表 | `.pdata` 骤减，无 personality | panic 时直接 abort，行为可观测 |
| `strip=true` | 去符号 | 符号表空，`.pdata`/字符串仍在 | 反汇编定位变难，特征未消失 |
| `lto="fat"` + `codegen-units=1` | 追求体积/性能 | 小函数内联，特征码失效 | 编译慢；栈回溯更差 |
| `build-std` + `panic_immediate_abort` | nightly | panic 格式化整段消失 | 稳定性差，调试几乎不可能 |
| `no_std` + 手工 syscall | 极限削减 | 无 std 符号、无 panic 文案、IAT 极空 | 工程量巨大，功能受限 |
| `cdylib` 导出 DLL | 需要被宿主加载 | 有导出表，`DllMain` 路径 | 加载即执行，行为更可疑 |
| UPX 一类压缩壳 | 减体积 | 节名/熵异常，Rust 特征被压 | 壳本身是强特征，且易脱 |

## 工具与脚本模板

- **cargo**：`cargo build --release --target x86_64-pc-windows-msvc`；`cargo bloat --release -n 20` 看哪些 crate 占体积，快速判断是不是「为了 loader 拉进了整个 std」。
- **rustc**：`-C target-feature=+crt-static`、`-C debuginfo=0`、`-C strip=symbols`、`-C panic=abort`；直接调 rustc 便于做参数对照实验。
- **cargo-bloat**：`cargo bloat --crates` 按 crate 聚合体积，`--filter` 只看某个模块，判断特征来自 std 还是业务代码。
- **rustfilt**：Rust 符号 demangle，明显优于 `c++filt`；对 `nm`/`objdump` 输出做管道处理。
- **llvm-objdump / llvm-readobj**：跨平台看 PE/ELF 节表、导入、重定位；`--coff-imports`、`--sections` 是主力参数。
- **dumpbin**：Windows 原生，`/headers /imports /disasm`；无 LLVM 时的替代。
- **strings**：`-a -n 6`，重点 grep `library/std/src`、`rustc`、`.cargo`、panic 文案。
- **Detect It Easy（DIE）**：内置 Rust 编译器识别规则，能直接给出「Rust (1.7x)」判断，适合首轮分流。
- **PE-bear / CFF Explorer**：手工核对节表、异常目录、导入表；分析 `.pdata` 条目数比命令行直观。
- **API Monitor / ETW**：动态看 `VirtualAlloc`/`VirtualProtect` 的调用者栈，确认权限切换点。
- **`pefile`（Python）**：脚本化解析导入、节、资源；比手写 struct 快，但要注意它对畸形节表容错差。

下面脚本只做体检：解析 PE 节表与导入，按 Rust 特征打分，不执行样本。

```python
#!/usr/bin/env python3
# Rust loader 静态体检：节比例、导入特征、字符串标记，仅解析不执行
import json
import math
import struct
import sys

RUST_MARKS = (b"library/std/src", b"rust_eh_personality", b"__rust_alloc",
              b"ProcessPrng", b".cargo\\registry", b"panicked at")
EXEC_APIS = (b"VirtualAlloc", b"VirtualProtect", b"VirtualAllocEx",
             b"NtAllocateVirtualMemory", b"mprotect")

def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)

def parse(path):
    raw = open(path, "rb").read()
    if raw[:2] != b"MZ":
        raise SystemExit("not a PE")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe:pe + 4] != b"PE\0\0":
        raise SystemExit("bad PE signature")
    nsec = struct.unpack_from("<H", raw, pe + 6)[0]
    opt_size = struct.unpack_from("<H", raw, pe + 20)[0]
    sec_off = pe + 24 + opt_size
    out = {"sections": [], "exec_apis": [], "rust_markers": []}
    text_size = pdata_size = 0
    for i in range(nsec):
        base = sec_off + i * 40
        name = raw[base:base + 8].rstrip(b"\0").decode("latin-1")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", raw, base + 8)
        body = raw[roff:roff + min(rsize, vsize)] if rsize else b""
        out["sections"].append({"name": name, "vsize": vsize,
                                "entropy": round(entropy(body), 2)})
        if name == ".text":
            text_size = vsize
        if name == ".pdata":
            pdata_size = vsize
    whole = raw
    out["exec_apis"] = [a.decode() for a in EXEC_APIS if a in whole]
    out["rust_markers"] = [m.decode("latin-1") for m in RUST_MARKS if m in whole]
    # .pdata 条目数按 12 字节一条估算（x64 RUNTIME_FUNCTION）
    out["pdata_ratio"] = round(pdata_size / text_size, 4) if text_size else 0.0
    out["verdict"] = ("rust-likely" if len(out["rust_markers"]) >= 2
                      else "rust-weak" if out["rust_markers"] else "unknown")
    return out

if __name__ == "__main__":
    print(json.dumps(parse(sys.argv[1]), ensure_ascii=False, indent=1))
```

判读：`rust-likely` + `.pdata` 比例 > 0.15 + 同时命中 `VirtualAlloc` 与 `VirtualProtect`，基本可以定性为「Rust 写的执行型 loader」；只有 `rust_markers` 而无执行 API，可能是普通业务程序或原语在运行时解析。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `nm` 看不到任何 Rust 符号就断定不是 Rust | 开了 `strip=true`，符号表被整体移除 | `llvm-readobj --sections` 看 `.pdata` 与 `.rdata`；`strings` 找 `library/std/src` |
| 看到 `.pdata` 就认定 panic=unwind | `.pdata` 也用于 SEH，`panic=abort` 后仍可能留少量条目 | 对比 `.pdata` 条目数与 `.text` 大小；查 `rust_eh_personality` 引用 |
| IAT 没有 `VirtualAlloc` 就认为不执行载荷 | 用 `GetProcAddress` 动态解析，IAT 本来就干净 | `strings` 搜 API 名，反汇编找 `call rax` 前的名字压栈 |
| 体积大就判定为加壳 | Rust 静态链接 std，正常产物就有几百 KB | 看节熵是否均匀、节名是否正常；`cargo bloat` 对照自建样本 |
| 把 `TlsAlloc` 当恶意指标 | Rust std 的线程本地存储必然用它 | 与 C 程序对照；看是否有异常 TLS 回调地址 |
| 把 `ProcessPrng` 当通用特征 | 只有 1.72+ 的 Windows Rust 产物才有 | 结合 `.pdata` 与 panic 字符串一起判断，单条不作结论 |
| 反编译里失败路径冗长就判定混淆 | Rust 的 `Result`/`panic` 展开天然如此 | 对照同一逻辑的 C 编译产物；看是否有控制流平坦化痕迹 |
| 动态跑 loader 只看到 `HeapAlloc` 就认为没分配可执行内存 | `Vec` 走堆，可执行内存仍由 `VirtualAlloc` 分配 | 同时 hook `VirtualAlloc`/`VirtualProtect`，不要只看 `HeapAlloc` |

## 进阶方向

- **`no_std` loader 的实际特征面**：去掉 std 后 `.pdata`、panic 文案、`ProcessPrng` 全消失，剩余特征只有节布局与 syscall stub，需在 1.8x 工具链上实测（未验证）。
- **LTO=fat 对函数级特征码的削弱程度**：内联后小函数消失，规则需要上移到调用序列，具体阈值缺少公开基准（未验证）。
- **Rust 与 C 在同一条 EDR 规则下的命中率差异**：用户态 hook 看的是 API 层，理论上无差异，但栈回溯里的 std 帧可能改变启发式评分，需实测（未验证）。
- **`build-std` 产物的可识别性**：`panic_immediate_abort` 裁掉 panic 格式化后，`.rdata` 的熵与体积分布与常规产物不同，是否可作为新判据待验证（未验证）。
- **跨平台一致性**：同一份 loader 在 musl 静态 ELF 与 msvc PE 上的节特征差异，目前缺少系统性对比数据（未验证）。

## 参考来源

- [The Cargo Book — Profiles](https://doc.rust-lang.org/cargo/reference/profiles.html) （访问于 2026-12-14）
- [The Cargo Book — Unstable（build-std 等）](https://doc.rust-lang.org/cargo/reference/unstable.html) （访问于 2026-12-14）
- [rustc — Codegen Options](https://doc.rust-lang.org/rustc/codegen-options/index.html) （访问于 2026-12-14）
- [rust-lang/rust — library/std/src/rt.rs（入口链）](https://github.com/rust-lang/rust/blob/master/library/std/src/rt.rs) （访问于 2026-12-14）
- [rust-lang/rust — 仓库主页与 release notes](https://github.com/rust-lang/rust) （访问于 2026-12-14）
- [Microsoft PE Format 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [MITRE ATT&CK T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [std::panic::set_hook — panic 钩子与默认输出格式](https://doc.rust-lang.org/std/panic/fn.set_hook.html) （访问于 2026-12-14）
