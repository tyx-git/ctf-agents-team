---
title: "CTF Reverse - Nim 与 Zig 二进制逆向"
categories: ["reverse"]
topics:
  - Nim 静态二进制识别特征
  - NimMain / NimMainModule 调用链
  - Nim 字符串与 seq 长度头布局
  - Zig 无符号二进制与 panic 字符串
  - comptime 展开与安全检查分支
  - Nim/Zig 与 Rust 的指纹区分
signals:
  - strings 出现 NimMain 或 NimMainModule 符号
  - strings 出现 .nimble/pkgs 或 /lib/std/ 路径
  - panic 字符串含 reached unreachable code 或 index out of bounds
  - 静态链接且几乎无导出符号的 ELF
  - 名字修饰形如 main__module_12
load_when: "目标是静态链接、带 Nim 或 Zig 运行时痕迹的二进制，需要定位用户代码与校验逻辑时加载本文"
---

# CTF Reverse - Nim 与 Zig 二进制逆向

> **适用版本**：Nim 1.6–2.x、Zig 0.11–0.13、Ghidra 11.x、radare2 5.9+（具体版本差异需实测）
> **最后更新**：2026-12-08
> **覆盖**：Nim 运行时结构、字符串/序列内存布局、类型信息恢复；Zig 识别、panic 路标、comptime 痕迹；两者与 Rust 的区分及工具链
> **参考**：Nim 官方文档、Zig 语言参考、Ghidra 与 radare2 文档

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

Nim 与 Zig 都以静态链接、少导出符号著称，第一分钟的目标不是读懂代码，而是把「编译器」与「用户代码区间」钉死。

| 现象 | 推断 | 首试动作 |
| --- | --- | --- |
| `strings` 命中 `NimMain` / `NimMainModule` | Nim，且可精确定位用户 main | `rabin2 -zz` + `axt @ sym.imp.NimMainModule` |
| 出现 `.nimble/pkgs`、`/lib/system/`、`system.nim` | Nim 源码构建，路径泄露版本 | 记录路径中的 nim 版本号，选对应 Ghidra 插件 |
| 出现 `/lib/std/`、`*.zig`、`std.builtin` | Zig（大概率 ReleaseSafe/Debug） | `strings` 过滤 `panic:`、`error.` 前缀 |
| `reached unreachable code` / `index out of bounds` | Zig panic 路标，可反查校验失败点 | 在 panic 字符串上交叉引用，找比较分支 |
| 符号形如 `main__app_12`、`check__app_45` | Nim 的 `模块__函数_编号` 修饰 | 直接在符号表搜 `__` 前缀批量列名 |
| 全静态 + 无 `.dynsym` + 极少字符串 | Zig 或 Nim `--passC:-static` 产物 | 看 `.comment` / `.note.gnu.build-id` 附近的编译器串 |
| 大量 `core::panicking`、`/rustc/` 路径 | 不是本文对象，是 Rust | 转 Rust 逆向卡片，不要套 Nim 布局 |

首轮若 `file` 只给出 `statically linked`，不要急着全量反编译：先 `strings -n 6` 抓语言指纹，再决定是走 Nim 的 `NimMainModule` 路线还是 Zig 的 panic 路线。两者重叠的只有「静态链接」这一点，后续手法完全不同。

Triage 的产出应当是三条确定信息，写进笔记再往下走：

- 编译器家族与大致版本（Nim 1.6 / 2.x，Zig 0.11 / 0.12 / 0.13）。
- 优化档位（Nim 的 `-d:release` / `--opt:speed`，Zig 的 Debug / ReleaseSafe / ReleaseFast）。
- 用户代码的地址区间（由 `NimMainModule` 的 callee 列表或 Zig `main` 的调用图界定）。

版本判定的意义在于布局常量：`TGenericSeq` 头在 1.x 与 2.x 都是 16 字节，但 `TNimType.kind` 的枚举值与 `system.` 符号集合会变；Zig 0.11 到 0.13 之间 `std.debug.panic` 的签名与栈回溯格式也改过（具体差异需实测）。拿不准时不要硬套常量，回到「读 `data[-8]`」这一条最稳的规则上。

## 核心知识点

### 1. Nim 二进制的识别特征

Nim 编译产物（`nim c`、`nim c --gc:orc`）默认静态链接 libc 之外的运行时，符号表在 strip 前会保留大量可读名。最稳的锚点：

- `NimMain`、`NimMainModule`：运行时入口二件套，几乎不会被内联掉。
- `nimUserArgc` / `nimUserArgv`：Nim 自己接管 `argc/argv` 的全局变量，常见于 `.bss`。
- `system.` 前缀符号：`system.raiseAssert`、`system.sysFatal`、`system.rawWrite`。
- `.nimble/pkgs/<pkg>-<ver>/...`：nimble 包缓存路径，直接暴露依赖与版本。
- `raiseAssert` / `sysFatal`：断言失败与致命错误打印，CTF 里常被当作 `exit` 路标。

strip 之后符号没了，但 panic 文案还在：`Error: unhandled exception`、`index out of bounds`、`field 'x' is not accessible` 均为 Nim 运行时的固定字符串，可直接 `strings | grep` 命中。

补充几个容易被忽略的锚点：

- `nimGC_setStackBottom` / `GC_setMaxPause` 一类运行时函数名，`refc` 档位的产物几乎必有。
- `Nim` 版本串有时以 `Nim Compiler Version x.y.z` 形式残留在 `.comment` 或启动横幅里。
- `@m<module>.<n>` 形式的初始化函数名（`refc` 档位下的模块初始化器），可读性比 `init__module` 差，但仍能聚类。
- 使用 `--app:lib` 时导出表里会出现 `NimMain`、`NimMainModule` 等 `exportc` 符号，直接 `nm -D` 即可。

反过来，如果二进制里有大量 `system.` 符号却又出现 `/rustc/` 路径，多半是 Nim 程序链接了 Rust 写的 `.a`，此时两套指纹都要考虑，别急着二选一。

**内存管理三档对代码形态的影响**（这是判断编译选项最直接的一条线索）：

- `--gc:refc`：默认档，引用计数 + 延迟的循环收集。二进制里会出现 `GC_ref`、`GC_unref`、`collectCycles` 一类符号，每个 `ref` 赋值附近有成对的增减计数调用，函数体明显更臃肿。
- `--gc:arc`：纯引用计数，无循环收集器。析构点显式落在作用域结束处，表现为 `=destroy` / `=copy` 钩子的直接调用；代码量与 C 接近，容易被误判成手写 C。
- `--gc:orc`：arc 之上加循环收集（`--gc:orc` 即 `--mm:orc`），保留 `=destroy` 钩子同时存在 `nimGC_...` 类型的运行时调用，介于两者之间。

判别顺序：先看有无 `collectCycles` 类符号（有则排除 arc），再看析构钩子是「直接调用」还是「经运行时派发」。三档对逆向的实际影响是**数据生命周期边界不同**：arc/orc 下最后一个 `=destroy` 之前的读写就是有效范围，refc 下则要追引用计数归零点，后者更容易跟丢。

### 2. NimMain 到用户 main 的调用链

调用层级固定为：

1. C 的 `main`（由 Nim 生成，调用 `NimMain`）。
2. `NimMain` 做运行时初始化：堆、GC、异常框架、`nimUserArgc/Argv` 赋值。
3. `NimMain` 调 `NimMainModule`。
4. `NimMainModule` 里依次调用各模块的 `init`（`@m...` 或 `init__module`），最后调用户 `main()`。

实战用法：在 Ghidra 中 `NimMainModule` 的 x-ref 只有一处来自 `NimMain`，而它内部的调用列表就是「模块初始化顺序」。用户 `main` 通常是最后一个 callee，或者唯一带 `argc/argv` 参数转发的那个。

若二进制被 strip，可用 `nimUserArgv` 的写入点反向找 `NimMain`：对 `nimUserArgv` 的 `.bss` 地址下写断点（gdb `watch`），命中的函数即初始化链起点。

调用链的细节值得单独记一下，因为它决定了断点该往哪下：

```
__libc_start_main
  └─ main                 (Nim 生成的 C 风格 main)
      └─ NimMain
          ├─ 堆初始化 / GC 初始化 / 异常框架安装
          ├─ nimUserArgc = argc; nimUserArgv = argv;
          └─ NimMainModule
              ├─ init__stdio   (模块按依赖顺序初始化)
              ├─ init__app
              └─ main__app     (用户代码)
```

两个实用推论：

- 想在用户 `main` 第一行停下，直接对 `main__<模块>` 下断比断 `NimMain` 更省时间；后者的初始化步骤会跑几十次内存分配，容易误停。
- 若 `NimMainModule` 里最后一个调用不是用户 `main`，说明程序在模块初始化阶段就做了事（常见于 `static:` 块或 `{.global.}` 变量），此时用户逻辑要顺着 init 函数找。
- Nim 2.x 把部分初始化下沉到 `NimMain` 内部，`NimMainModule` 的 callee 数量会变少，判断「最后一个是 main」的经验在 2.x 上需实测确认。

### 3. Nim 字符串与 seq 的长度头

Nim 的 `string` 就是 `seq[char]`，64 位下布局为：

- `string` 变量本身存的是指向数据的指针。
- `data[-8]` 处为 `len`（`TGenericSeq.len`）。
- `data[-16]` / `data[-8]` 分别为 `seq[T]` 的 `len` / `cap`。

即 `TGenericSeq` 头占 16 字节：`len: int`（8 字节）+ `cap: int`（8 字节）。长度为 0 的字符串指向全局共享的空串，`len == 0` 且不做解引用。

要点：

- 打印字符串前，Nim 会先读 `data[-8]`，不会依赖 `\0` 结尾。CTF 里做 `strcmp` 时若只给 `char*`，语义是「按 len 比较」，长度不同直接短路。
- `seq[T]` 的 `cap` 可能大于 `len`，`add` 触发扩容时按 1.5 倍左右增长（版本相关，需实测），栈上临时 seq 不长这样。
- 栈上的 `seq` 是 8 字节指针；`var s: seq[int]` 的地址处存的是堆指针，不是内联数组。
- `openArray[T]` 传参是 `(ptr, len)` 二元组，在 x86-64 SysV 下走两个寄存器，别当结构体传。

`TGenericSeq` 的完整定义（语义版）值得背下来：

```
TGenericSeq = object
  len: int      # 当前元素个数，偏移 -16（相对 data）
  reserved: int # 实际为 cap，偏移 -8（相对 data）
```

也就是说 `seq[T]` 与 `string` 共用同一套头，区别仅在元素类型与是否允许 `\0`。`string` 的 `cap` 等于 `len`（多数情况下），所以反编译看到 `data[-8] == data[-16]` 时可放心按 string 处理。

长度头还有两个实操细节：

- 空 seq 的 `data` 指向一个全局常量（Nim 2.x 里是 `nimZeroMem` 附近的空块），不要对 `len == 0` 的指针做 `x/8gx`，会读到无关数据。
- `data` 指针在 `seq` 被 `setLen` 后可能变化（重新分配），因此跨函数持有 `seq` 时不能缓存 `data`，反编译里表现为每次使用前重新 load。

### 4. Nim 类型信息与 RTTI 恢复

Nim 为每个具名类型生成 `TNimType` 结构（`typeInfo`），字段大致为：

- `size`：该类型的字节大小。
- `kind`：`tyObject`、`tyString`、`tySequence`、`tyInt` 等枚举。
- `base`：基类 `TNimType*`，无继承时为 0。

恢复策略：在 `.rodata` 里扫描 `(size, kind, base)` 三元组模式，`size` 落在合理范围（1–4096）、`kind` 落在已知枚举值（Nim 1.6 与 2.x 的枚举值有偏移，需实测比对）。Ghidra 可用脚本批量建结构体，再对 `newObj` / `newSeq` 的分配点套用。

带继承的 `object` 在实例头 8 字节存 `m_type` 指针，指向 `TNimType`；因此「`*(void**)obj` 落在 `.rodata` 且其第二字段像 size」几乎可断定是 Nim 对象。`ref object` 是双指针（`ref` 变量 → 堆块 → 块首含 `m_type`）。

在 Ghidra 里落地的顺序建议如下：

1. 先在 `.rodata` 用脚本把候选三元组全部列出，人工抽 3–5 个反查引用点。
2. 引用点若出现在 `newObj` 之后的 `mov [rax], <typeInfo>` 处，则该 `typeInfo` 确实是对象类型。
3. 对确认的类型名（Ghidra 中显示为 `typeInfo_<hash>` 之类）建结构体，字段按 `size` 展开为字节数组，再由用户代码中的字段偏移命名。
4. `tyString` / `tySequence` 的 `typeInfo` 引用点通常出现在泛型实例化处，命名可跳过，价值不大。

注意 `--gc:arc` 与 `--gc:orc` 下 `typeInfo` 仍会生成，但 `ref` 的分配路径不同（`nimNewObj` 对比 `newObj`），恢复时不要只看 refc 的符号名。若二进制里完全没有 `typeInfo` 引用，多半是 `--mm:arc -d:useMalloc` 且对象未参与 `repr`/`$`，此时放弃 RTTI 路线，直接按字段偏移硬解。

### 5. Zig 二进制的识别特征

Zig 默认静态链接（`-static` 语义），`zig build-exe` 产物常见特征：

- 几乎无导出符号，`nm -D` 为空，`readelf -s` 只剩少量 `_start` 附近符号。
- 字符串里出现 `/lib/std/`、`/lib/std/start.zig`、`std.builtin`、`compiler_rt`。
- panic 文案：`reached unreachable code`、`index out of bounds`、`integer overflow`、`attempt to unwrap error`、`cast truncated bits`。
- 错误名形如 `error.InvalidCharacter`、`error.EndOfStream`，通常是静态字符串，可枚举。
- 大量 `export fn`（C ABI）时符号可读，但函数体被内联到调用点。

Zig 无 GC、无异常表，栈帧干净；`.eh_frame` 存在但异常语义与 C++ 不同。`-fno-strip` 或 Debug 构建会保留 `DWARF`，`readelf --debug-dump=info` 能拿到变量名与行号——CTF 里遇到 Debug 构建几乎等于送分。

### 6. Zig 的 panic 路标与 comptime 痕迹

`std.debug.panic` 的落地路径：`panic` → 格式化消息 → `std.debug.dumpStackTrace` → `abort`。因此任何 panic 字符串都有一条指向它的调用链，链的起点就是校验失败分支。

用法：

- 在 `strings` 偏移处下 x-ref，找到 `lea rdi, [rip+panic_msg]` 的代码块。
- 该块上游通常是一个 `jne`/`jae`，比较对象即用户输入与期望值。
- `@panic("...")` 的自定义文案更直接，几乎等于把答案位置写在脸上。

comptime 的影响：`ReleaseSafe` 下越界/溢出检查保留，`ReleaseFast` 下被删。同一逻辑在 `inline for`、`comptime` 分支展开后会重复多份，**不要只跟一处**，要找「被复制 N 次且 N 等于输入长度」的那组比较。`-fsingle-threaded`、`-fno-unwind-tables` 会进一步压缩可读性，但不影响 panic 字符串。

### 7. Nim / Zig / Rust 三者的指纹对照

| 维度 | Nim | Zig | Rust |
| --- | --- | --- | --- |
| 入口符号 | `NimMain` / `NimMainModule` | 无，`_start` 直入 `main` | `lang_start` / `std::rt::lang_start` |
| 路径串 | `.nimble/pkgs`、`system.nim` | `/lib/std/`、`*.zig` | `/rustc/<hash>/`、`library/core` |
| panic 串 | `Error: unhandled exception` | `reached unreachable code` | `panicked at '...'`、`core::panicking` |
| 符号修饰 | `main__app_12` | C ABI，原名或无名 | `_ZN...17hhash` 或 v0 mangling |
| 内存管理 | refc/arc/orc，有析构调用 | 无 GC，显式 `defer`/`errdefer` | `Drop` + `drop_in_place` |
| 字符串 | `TGenericSeq` 头，len 在 `data[-8]` | 切片 `(ptr, len)` 二元组 | `String` = `Vec<u8>`，`(ptr,cap,len)` |

最容易踩的坑是把 Zig 的 `(ptr, len)` 切片当成 Rust 的胖指针：Zig 切片只有两字段，Rust 的 `&str` 也是两字段，但 Rust 的 `String` 是三字段。看 `cap` 是否存在即可分流。

三者字符串在汇编层面的区别可以用一句话概括：

- Nim：先解引用再读 `-8`，即两条指令 `mov rax, [rbp-0x20]` / `mov rdx, [rax-8]`。
- Zig：切片直接是寄存器对 `(rdi, rsi)`，不做解引用，函数签名里成对出现。
- Rust：`String` 解引用后是 `(ptr, cap, len)` 三连，字段顺序为 cap 在 len 前，读错顺序会导致长度判断反过来。

另外注意 Zig 的 `[]const u8` 与 `[]u8` 在二进制层面无差别，区别只在编译期；不要试图从机器码判断可变性。`error` 集合同理：`error.InvalidCharacter` 是 `u16` 级常量，但打印时才转成字符串，因此「能否搜到错误名」取决于编译选项 `-femit-bin` 与是否调用 `@errorName`。

## 攻击链与解题流程

### Step 1：判定编译器与语言

- 目的：确定走 Nim 布局还是 Zig panic 路线。
- 命令：`file ./chall; strings -n 6 ./chall | grep -Ei 'nim|zig|rustc|\.nimble|/lib/std'`。
- 失败分支：全无命中时看 `.comment` 段与 `readelf -p .comment`，仍无则按 C 静态链接处理，本文不适用。

### Step 2：定位入口与用户代码

- 目的：从运行时入口跳到用户 `main`。
- 命令：Nim 用 `rabin2 -s | grep -E 'NimMain|__'`，再 `axt @ sym.NimMainModule`；Zig 用 `readelf -h` 取 entry，`gdb` 在 `_start` 后 `si` 到 `__libc_start_main` 的 `main` 参数。
- 失败分支：strip 后无符号，改用 `nimUserArgv` 写断点或 Zig 的 `main` 返回前 `exit` 调用点回溯。

### Step 3：恢复数据结构

- 目的：把 `TGenericSeq` 头与 Nim 对象 `m_type` 还原成结构体。
- 命令：Ghidra 脚本扫 `.rodata` 的 `(size, kind, base)`；对 `data[-8]` 访问点批量标注 `len`。
- 失败分支：`kind` 枚举对不上（版本差异），改用 `size` 单字段聚类，人工确认。

### Step 4：定位 flag 校验逻辑

- 目的：找到比较用户输入的那段代码。
- 命令：在 `strcmp` / `memcmp` / `==` 的 PLT 或内联展开处下断；Zig 直接在 panic 字符串 x-ref 上游找分支。
- 失败分支：校验被拆成逐字符循环且用 `xor` 混淆，改用动态 trace 记录每次比较的寄存器。

### Step 5：绕过或求逆

- 目的：拿到 flag 或让校验通过。
- 命令：约束清晰时用 `angr` 从 `main` 到 `puts("correct")` 求路径；否则 `gdb` 改 `eflags` 或 patch 跳转。
- 失败分支：`angr` 符号执行超时，退回手写逆运算（Nim 的 `len` 头常是解题关键：先解出长度再逐字节求）。

## 常见变体与绕过

| 变体 | 特征 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| Nim strip 全符号 | `nm` 为空，仅剩 panic 串 | 用 `Error: unhandled exception` 反查 `raiseAssert` 调用点 | 断言常紧邻校验失败分支 |
| Nim `--gc:arc` | 无循环收集器，析构点显式 | 析构调用前的最后一次使用即数据边界 | 代码比 refc 短，易误判为 C |
| Nim `--gc:orc` | 有 `nimGC_setStackBottom` 类调用 | 关注 `=destroy` 钩子定位对象生命周期 | 与 arc 形态接近，需看符号 |
| Nim `--app:lib` 产物 | 导出 `NimMain` 但无 `main` | 从 `NimMain` 直接进，跳过 libc 启动 | CTF 里常做成 `.so` 加载器 |
| Zig ReleaseSafe | 保留越界/溢出检查 | 检查分支即校验分支的邻居 | panic 串一定在 |
| Zig ReleaseFast | 检查被删，UB 化 | 只能靠逻辑本身，无 panic 路标 | 难度最高的一档 |
| Zig `@panic` 自定义 | 文案是出题人写的 | 直接 x-ref 文案，一步到校验 | 最省时的情形 |
| Zig comptime 展开 | 同一比较重复 N 份 | 数重复次数即输入长度 | 配合 `inline for` 识别 |
| 混合 C + Nim | 有正常 `.dynsym` 但含 `NimMain` | 用户逻辑在 C 侧，Nim 只是壳 | 别一头扎进 Nim 运行时 |
| Rust 伪装成 Zig | 有 `/rustc/` 或 `core::panicking` | 按 Rust 处理，`Drop` 链定位 | 指纹表第 7 节可对照 |

## 工具与脚本模板

| 依赖 | 版本 | 用途 |
| --- | --- | --- |
| radare2 | 5.9+ | `rabin2 -zz` 抓字符串、`aaa` 自动分析、`axt` 交叉引用 |
| Ghidra | 11.x | 反编译、批量建 `TNimType` 结构体、脚本扫 `.rodata` |
| gdb | 12+ | 断 `raise`/`panic`、watch `nimUserArgv`、改 `eflags` |
| Python | 3.10+ | 写 `angr` 脚本、解析 `TGenericSeq` 头 |
| angr | 9.x | 符号执行绕校验，需实测兼容性 |
| strings/binutils | 任意 | 语言指纹初筛，`readelf -p .comment` |

```python
# 扫描疑似 Nim TNimType 三元组：size(8) + kind(8) + base(8)
import struct, sys

data = open(sys.argv[1], "rb").read()
KNOWN_KINDS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}  # 枚举值随版本变化，需实测
hits = []
for off in range(0, len(data) - 24, 8):
    size, kind, base = struct.unpack_from("<QQQ", data, off)
    if 1 <= size <= 4096 and kind in KNOWN_KINDS and base < len(data):
        hits.append((off, size, kind, base))
for off, size, kind, base in hits[:64]:
    print(f"0x{off:x} size={size} kind={kind} base=0x{base:x}")
print(f"total={len(hits)}")
```

```bash
# Nim/Zig 指纹快筛 + 定位 NimMainModule 的调用者
set -e
BIN="$1"
file "$BIN"
strings -n 6 "$BIN" | grep -Ei 'NimMain|\.nimble|/lib/std/|reached unreachable|index out of bounds' | sort -u | head -40
rabin2 -zz "$BIN" | grep -Ei 'NimMain|panic' || true
rabin2 -s "$BIN" | grep -E 'NimMain|__.*_[0-9]+$' || true
# Zig: 找 panic 串地址并回溯 x-ref（需先 aaa）
r2 -q -c 'aaa; izz~reached unreachable; axt @@ str.*unreachable*' "$BIN" 2>/dev/null || true
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `string` 当 C 字符串 | 读到 `\0` 就截断，长度不符 | 读 `data[-8]` 的 `len`，与 `strlen` 对比 |
| 把 `seq` 变量当内联数组 | 栈上只有 8 字节，却按 24 字节读 | `ptype` 看是否为指针，`x/gx` 解引用一次 |
| 混淆 `len` 与 `cap` | `data[-8]` 被当成 cap | 两者通常相等；不等时 `len` 在 `-16`（`seq[T]`） |
| 认为 Zig 切片是三字段 | 多读一个 `cap` 导致偏移错位 | Zig 切片恒为 `(ptr, len)`，Rust `String` 才是三字段 |
| 在 ReleaseFast 找 panic 串 | 串不存在，误判为 C | 看 `.comment`、`/lib/std/` 路径串是否仍在 |
| 把 `main__app_12` 当 C++ 修饰 | 按 Itanium ABI 解析失败 | Nim 用双下划线分隔模块与函数，`_12` 是序号 |
| 只跟一处 comptime 展开 | 改了一处校验仍然失败 | 数重复比较块数量，确认与输入长度一致 |
| 认为 Nim 一定动态链接 | `file` 显示 static 就放弃 Nim 判断 | 静态是默认，符号与 panic 串才是判据 |
| 在 strip 二进制找 `NimMain` | `nm` 空，过早放弃 | 改搜 `.nimble` 路径串与 `system.` 前缀残留 |
| `angr` 直接跑 Nim 入口 | 状态爆炸、超时 | 从用户 `main` 起步，跳过 `NimMain` 初始化 |

## 进阶方向

- 写 Ghidra 脚本自动识别 `TGenericSeq` 头并把 `data[-8]` 访问批量转成 `len` 字段引用，减少手工标注。
- 收集 Nim 各版本 `TNimType.kind` 枚举值建表，解决跨版本 RTTI 恢复的偏移问题。
- 对 Zig ReleaseFast 产物做「无 panic 路标」的校验定位：靠常量比较密度与分支形状聚类。
- 研究 Zig `comptime` 展开后的代码去重：用二进制相似度把 N 份内联块折叠成一份再做符号执行。
- 把 Nim 的 `refc`/`arc`/`orc` 三档析构点差异做成特征库，用于从代码形态反推编译选项。
- 建立 Nim/Zig/Rust 三语言指纹的自动化 triage 脚本，接入 `rabin2` 与 `readelf` 输出。

## 参考来源

1. [Nim Documentation](https://nim-lang.org/docs/) — 访问于 2026-12-08
2. [Nim Manual - Memory Management](https://nim-lang.org/docs/manual.html) — 访问于 2026-12-08
3. [Nim system module](https://nim-lang.org/docs/system.html) — 访问于 2026-12-08
4. [Zig Language Reference](https://ziglang.org/documentation/master/) — 访问于 2026-12-08
5. [Zig std.debug](https://ziglang.org/documentation/master/std/#std.debug) — 访问于 2026-12-08
6. [Zig GitHub Repository](https://github.com/ziglang/zig) — 访问于 2026-12-08
7. [Nim GitHub Repository](https://github.com/nim-lang/Nim) — 访问于 2026-12-08
8. [Ghidra GitHub Repository](https://github.com/NationalSecurityAgency/ghidra) — 访问于 2026-12-08
9. [radare2 GitHub Repository](https://github.com/radareorg/radare2) — 访问于 2026-12-08
