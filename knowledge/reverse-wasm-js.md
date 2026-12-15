---
title: CTF Reverse - WebAssembly 与 JavaScript：段结构、Emscripten 与字节码
categories:
  - reverse
topics:
  - WebAssembly
  - wasm 段结构
  - Emscripten
  - WASI
  - bytenode
  - JS 混淆
signals:
  - "\0asm"
  - .wasm
  - wasm2wat
  - emscripten
  - bytenode
  - .jsc
  - obfuscator.io
load_when: 附件是 .wasm、Emscripten 产物、WASI 模块或 bytenode 的 .jsc，需要还原段结构、定位导出函数、解混淆或跨版本加载字节码时加载。
---

# CTF Reverse - WebAssembly 与 JavaScript：段结构、Emscripten 与字节码

> **适用版本**: wasm MVP + 2.0（bulk memory/SIMD/threads），WABT 1.0.36，Binaryen 118+，Emscripten 3.1.60+，Node 18–24，Chrome 120–140
> **最后更新**: 2026-12-14
> **覆盖**: 二进制段结构与 LEB128、内存模型与 Emscripten 导出、WAT 还原工具取舍、WASI 与独立运行时、bytenode 字节码版本绑、JS 混淆还原
> **参考**: WebAssembly Core Spec、WABT、Binaryen、Emscripten 文档、bytenode、obfuscator.io 文档
> **边界**: Electron 打包与 fuses 见 `knowledge/reverse-electron-js.md`；浏览器引擎 JIT 与内存破坏见 `knowledge/pwn-browser-jsc.md`；前端 XSS 与 CSP 见 `knowledge/web-client-side-xss.md`。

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

WebAssembly 有三种常见形态，处理路径完全不同：

- **独立 `.wasm` 文件**：魔数 `00 61 73 6D`（`\0asm`）开头，4 字节版本 `01 00 00 00`。
- **内嵌 base64 的 JS**：`WebAssembly.instantiateStreaming(fetch(...))` 或 `atob("AGFzbQ...")`，需要先把 base64 解出来。
- **JS 字节码 `.jsc`**：不是 wasm，是 V8 的 code cache，文件头有几个魔数字节，加载时版本不匹配会报错。

先用 `file`、`xxd`、`grep` 三件套确认形态：

```bash
file chall.wasm chall.js chall.jsc
xxd -l 16 chall.wasm
grep -o 'AGFzbQ[A-Za-z0-9+/=]\{20,\}' chall.js | head -1
grep -c 'javascript-obfuscator\|_0x[0-9a-f]\{4,\}' chall.js
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 文件以 `00 61 73 6D` 开头 | 标准 wasm | `wasm-objdump -x` 看段表 |
| JS 里有 `AGFzbQ` 长串 | wasm 以 base64 内嵌 | 先从 JS 提取再解码 |
| 文件以 `c0 de` 或异常 4 字节开头且扩展名 `.jsc` | V8 code cache | 按 Node 版本加载 |
| JS 里 `_0xabc123` 大量出现 | obfuscator.io 系 | 提取字符串数组 |
| 导入表出现 `wasi_snapshot_preview1` | WASI 模块 | 用 wasmtime 跑 |
| 导出表有 `memory` 且无 `_start` | 库形态，被 JS 调用 | 找 JS glue 的调用点 |

判读要点：wasm 的「库形态」最容易被误判成「程序入口缺失」。它没有 `_start`，所有逻辑靠导出函数与内存交互，必须结合 JS glue 才能跑起来。CTF 里这类题的核心逻辑往往在 wasm 内，但输入输出在 JS 侧。

## 核心知识点

### 1. 段结构与解析顺序

wasm 二进制是「魔数 + 版本 + 一串段」，每个段以 1 字节 id 开头、后跟 LEB128 长度：

| id | 段名 | 作用 | 逆向价值 |
| --- | --- | --- | --- |
| 1 | type | 函数签名（参数/返回值类型） | 还原函数原型 |
| 2 | import | 从宿主导入的函数/内存/表/全局 | 判断依赖与攻击面 |
| 3 | function | 函数类型索引 | 把 code 段与签名对应 |
| 4 | table | 函数表（间接调用） | 还原 `call_indirect` 目标 |
| 5 | memory | 线性内存页数 | 判断内存大小与是否导出 |
| 6 | global | 全局变量 | 找常量与状态 |
| 7 | export | 导出函数/内存 | 找入口与 `_malloc` |
| 8 | start | 启动函数索引 | 独立模块的入口 |
| 9 | element | 表初始化 | 还原跳转表 |
| 10 | code | 函数体字节码 | 反编译主体 |
| 11 | data | 数据段（初始化内存） | 提取字符串与常量表 |
| 12 | data count | bulk memory 用 | 判断是否用 `memory.copy` |
| 0 | custom | 自定义（含 name） | 名称段常有函数名 |

**为什么这么排**：前四个段描述「类型系统与外部依赖」，是理解函数签名与调用约定的前提；中间四个段是「运行时状态」（表、内存、全局、导出），决定模块怎么被驱动；后四个段是「代码与数据」，是真正要读的部分。做题顺序照此：先 `-x` 看段表与导入导出，再读 code 段，最后按需读 data 段。

长度编码是 LEB128：小端、每字节 7 位有效、最高位表示「还有下一字节」。解析器必须按 LEB128 读，不能按固定宽度——这是手写解析器最常见的错。

`name` 自定义段（id 0，名字 `"name"`）在未 strip 时保留函数名，格式是「名字子段 + 函数索引 → 字符串」。有它就能直接看到 `check_flag`、`verify` 这类名字；strip 之后只能靠导出名与调用图推断。

`start` 段只允许一个函数，通常是 `_start` 或 Emscripten 的初始化。看到 `start` 段等于确认「这是可独立运行的程序」，没有则更可能是库。

`data` 段的每个条目带「内存偏移 + 字节串」，偏移为 0 的条目往往是全局常量区，字符串就在里面。`wasm-objdump -x` 会直接打印这些内容。

### 2. 内存模型与 Emscripten 导出约定

wasm 的线性内存是一块可增长的字节数组，Emscripten 在 JS 侧用类型化数组视图访问它：

| JS 侧符号 | 类型 | 说明 |
| --- | --- | --- |
| `HEAP8`/`HEAPU8` | Int8Array/Uint8Array | 字节视图，字符串常在这里 |
| `HEAP16`/`HEAPU16` | Int16Array | 短整型 |
| `HEAP32`/`HEAPU32` | Int32Array | 32 位整数 |
| `HEAPF32` | Float32Array | 单精度 |
| `HEAPF64` | Float64Array | 双精度 |
| `_malloc`/`_free` | 导出函数 | C 风格分配器 |
| `ccall`/`cwrap` | JS 辅助函数 | 按签名调用导出 |
| `UTF8ToString`/`stringToUTF8` | JS 辅助函数 | 字符串与指针互转 |

**为什么这么排**：前五行是「同一块内存的不同视图」，偏移相同、元素宽度不同；后三行是「分配与调用约定」，决定 C 函数在 JS 侧怎么被调用。做题时先看导出表有没有 `memory`：有则 JS 能直接读写整块内存（最方便），没有则只能通过导出函数传参。

两种内存形态要分清：

- **自有内存**：`memory` 段定义并导出，JS 侧 `instance.exports.memory.buffer` 可拿。
- **导入内存**：`import` 段声明 `env.memory`，由 JS 侧 `new WebAssembly.Memory(...)` 创建后传入，`-s IMPORTED_MEMORY` 或 STANDALONE_WASM 常见。

导入内存的场景下，`HEAPU8` 指向的是 JS 创建的那块，逆向时要先看 glue 里 `memory` 的初始页数与 `maximum`。

字符串约定：Emscripten 的 `char*` 是「内存偏移」，以 `\0` 结尾。找输入比较逻辑时，先找 `_malloc` 的返回值，再在 `HEAPU8` 里读回内容。CTF 里常见的模式是「JS 读输入 → 写入 `HEAPU8` → 调导出函数 → 读 `HEAPU8` 比较结果」。

`ccall(name, ret, argTypes, args)` 与 `cwrap` 只是语法糖，真正调用的是 `instance.exports[name]`。看到 `cwrap('check', 'number', ['number'])`，就知道 `check` 接收一个指针、返回整数——签名直接给出，不用猜。

`_malloc` 的地址在每次运行可能不同（取决于分配顺序），所以不要硬编码偏移；动态调试时打印 `malloc` 返回值最稳。

### 3. WAT 还原：wasm2wat、wasm-decompile 与反编译器

拿到 wasm 后的第一件事是「变回可读文本」：

| 工具 | 输出形态 | 优点 | 局限 |
| --- | --- | --- | --- |
| `wasm2wat` | 标准 WAT | 与规范一一对应，可回编译 | 未优化，变量名多为 `local.get 0` |
| `wasm-decompile` | 类 C 伪代码 | 可读性最好，自动命名 | 不保证可回编译 |
| `wasm-objdump -d` | 指令级反汇编 | 看偏移与字节码 | 无结构 |
| `wasm2c` + gcc | C 源码 | 可交给 IDA/Ghidra | 代码膨胀、命名丑 |
| Ghidra WASM loader | 反编译视图 | 交叉引用、类型推断 | 版本敏感 |
| Binaryen `wasm-opt -O2` | 优化后 wasm | 减少冗余，便于读 | 改变结构 |

**为什么这么排**：前两行是「高层还原」，一个保真、一个可读；中间两行是「低层」，看字节与偏移；后两行是「借道成熟反编译器」，用 C 或 IR 换更好的分析体验。做题顺序：先 `wasm-decompile` 快速看逻辑，遇到看不懂的再 `wasm2wat` 对照，最后需要交叉引用时才上 Ghidra。

`wasm-decompile` 的命名规则值得记住：`f_a`、`f_b` 是按出现顺序自动命名，`b_a` 是导入，`d_a` 是数据段。它会把 `memory` 访问写成 `a[b]` 这类形式，需要自己判断元素宽度。

`wasm2wat` 的 `--generate-names` 能生成 `$var0` 这类可读名；`--enable-all` 打开 SIMD、threads 等扩展，否则新版 wasm 会解析失败。

Ghidra 的 wasm 支持从 11.x 起较完善，但要注意：它按「函数索引」而不是「导出名」组织，导入后先看 `Functions` 列表里的 `export_*` 命名。

若目标是「提取算法常量」，`wasm-objdump -x -s` 直接 dump 数据段，比反编译快得多。

还有一个常见需求是「把选定的函数单独拎出来跑」：`wasm2wat` 输出的模块可以用 `wat2wasm` 回编译，删掉无关函数、保留目标函数与内存，再在宿主里单独调用。这样能把「验证逻辑」和「输入解析」隔离开，动态观察时变量更少。

`wasm-decompile` 的伪代码里，`memory` 访问默认按 64 位字宽显示，遇到字节级比较（比如逐字符）要自己按 `i8` 解释；否则会把四个字符看成一个整数，误判比较逻辑。

反编译器的输出不保证语义等价：Binaryen 在优化时可能把 `if` 改成 `select`、把循环改成 `br_table`。看到反编译结果「结构怪异」先怀疑优化，而不是混淆。

### 4. Emscripten 产物的分层与内联

Emscripten 输出不是一个文件，而是「wasm + JS glue」，glue 里藏着调用约定与初始化逻辑：

| 产物 | 内容 | 逆向要点 |
| --- | --- | --- |
| `chall.wasm` | 编译后的模块 | 导出函数与内存 |
| `chall.js` | glue：加载、内存、导入实现 | 找 `instantiate` 与导入对象 |
| `chall.data` | 预加载文件系统 | `FS.readFile` 的路径 |
| `chall.worker.js` | 多线程 worker | pthread 入口 |
| 内联 base64 | wasm 塞进 JS | 先解码再分析 |
| 单文件 HTML | wasm 内嵌 + glue | `atob`/`fetch` 定位 |

**为什么这么排**：前两行是标准两件套，也是绝大多数题目的形态；中间两行是「额外资源」，决定运行时依赖；最后两行是「单文件分发」，要先做提取。做题时先找 glue 里的 `WebAssembly.instantiate` 调用，参数就是导入对象，能直接看出 wasm 依赖了哪些宿主函数。

导入对象常见字段：`env.memory`、`env.table`、`env.abort`、`env.emscripten_resize_heap`、`wasi_snapshot_preview1.*`。`env.abort` 的实现里常有错误信息，能反推校验失败原因。

`FS` 文件系统的预加载数据在 `.data` 文件或 glue 的 base64 里，`FS.readFile('/flag')` 这类调用说明题目把数据放进了虚拟文件系统。

内联 base64 的提取：`grep -o 'AGFzbQ[A-Za-z0-9+/=]*'`，注意 base64 可能在字符串拼接里被拆开，要按 `+` 拼接后再解码。

单文件 HTML 的定位：搜 `WebAssembly` 关键字，看是 `instantiate`（ArrayBuffer）还是 `instantiateStreaming`（fetch URL）。

`-s SINGLE_FILE=1` 会把 wasm 编码成 base64 塞进 JS，产物只有一个 `.js`，这时 `file` 看不出 wasm，必须先解码。

`-O2` 与 `-O3` 的差别在 CTF 里很直观：`-O3` 会做大量内联与循环展开，wasm 里出现重复代码块，反编译伪代码变长但结构更「平」；`-Os` 则优先体积，函数被拆得很碎。判断优化档位可以看 `wasm-objdump -x` 的函数数量与平均大小，配合代码块重复度估。

Emscripten 的 `--closure 1` 会压缩 JS 侧代码，但 wasm 不变；若题目的「校验」写在 glue 里，闭包压缩会让逻辑更难读，此时先跑 webcrack 再做对照。

`ASYNCIFY` 模式会把同步等待改写状态机，wasm 里出现 `asyncify_*` 导入，逆向时要把「暂停/恢复」理解为同一函数的两半。

### 5. WASI 与独立运行时

不是所有 wasm 都跑在浏览器里。WASI 模块面向「系统接口」，可以直接用 wasmtime/wasmer 运行：

| 导入模块 | 典型函数 | 含义 |
| --- | --- | --- |
| `wasi_snapshot_preview1` | `fd_write`、`fd_read` | 标准输入输出 |
| `wasi_snapshot_preview1` | `proc_exit` | 进程退出 |
| `wasi_snapshot_preview1` | `random_get` | 随机数 |
| `wasi_snapshot_preview1` | `clock_time_get` | 时钟 |
| `wasi_snapshot_preview1` | `path_open`、`fd_prestat_get` | 文件系统 |
| `wasi:cli/*`（preview2） | `run`、`stdin` | 组件模型接口 |

**为什么这么排**：前五行是 preview1 的高频接口，按「输出→退出→随机→时钟→文件」排，正好是 CTF 里判断「这题会不会读文件」的顺序；最后一行是 preview2（组件模型），接口名完全不同，遇到时工具链也要换。做题时先 `wasm-objdump -x` 看导入模块名，是 `wasi_snapshot_preview1` 就用 wasmtime，是 `env` 就回浏览器路径。

`wasmtime run chall.wasm` 直接执行，参数与普通程序一致；`wasmtime run --dir . chall.wasm` 挂载目录，允许文件访问。若模块需要特定 WASI 版本，用 `--wasi-modules` 或换 wasmtime 版本。

`wasmer run` 是替代方案，对 preview1 支持好，preview2 支持较新。

没有 WASI 导入、只有 `env` 导入的模块不能独立运行，必须写一个 JS 宿主或用 `wasmtime --preload` 模拟。

`_start` 与 `_initialize` 的区别：前者是命令式入口（跑完退出），后者是反应堆式初始化（供库调用）。看到 `_initialize` 说明这是库，需要宿主反复调用导出函数。

WASI 模块也可能带 `memory` 导出，调试时可在 wasmtime 里用 `--invoke` 调函数并观察返回值。

`fd_write` 的调用是「把 iovec 数组写进内存，再传指针与长度」，调试输出时先在 `HEAPU8` 里找到那段字符串，往往能直接看到「输入错误」之外的真实提示。

文件访问的判据：导入表出现 `path_open`/`fd_prestat_get` 说明模块会读文件，CTF 里常见于「读取 `/flag` 后比较」的题，此时用 `wasmtime run --dir .` 挂载目录，或直接把 flag 写进虚拟文件系统。

没有文件系统接口的 WASI 模块通常只做「stdin → 计算 → stdout」，与普通程序无异，动态跑一遍看输出即可。

preview1 与 preview2 的切换会改变导入模块名（前者 `wasi_snapshot_preview1`，后者 `wasi:cli/*`），工具链版本不匹配时先看导入名再选运行器。

### 6. bytenode 与 V8 字节码

`.jsc` 不是 wasm，是 V8 的 code cache（字节码 + 常量池），由 bytenode 生成：

| 特征 | 说明 | 影响 |
| --- | --- | --- |
| 文件头 4 字节 | V8 版本哈希魔数 | 与运行时版本强绑定 |
| 版本不匹配 | 报 `Unknown code version` 或直接崩溃 | 必须用对应 Node 版本加载 |
| `--no-lazy` | 编译时立即编译所有函数 | 影响字节码完整性与大小 |
| 反编译 | 无官方工具，需字节码反汇编器 | 还原成本高 |
| 与源码的关系 | 字节码保留常量与字符串 | 字符串表仍可提取 |

**为什么这么排**：第一行是「能不能加载」的硬门槛，第二行是失败表现，第三行是编译选项差异，最后两行是「能还原到什么程度」。做题时先确认 Node 版本（`node -p process.versions.v8`），再决定是「找对应版本运行」还是「直接反汇编字节码」。

版本绑定的本质：V8 的字节码格式随版本变化，code cache 头部记录了版本哈希，加载时比对，不匹配就拒绝。CTF 里常见做法是题目给出 Node 版本提示，或直接把 Node 二进制一起打包。

最省事的路线是「跑起来」：用 `bytenode` 的 `require('bytenode'); require('./chall.jsc')` 在匹配版本的 Node 里加载，再动态 hook 关键函数（`console.log`、`process.exit`、比较函数）。

反汇编路线：V8 的字节码可以用 `--print-bytecode` 打印（需源码或函数对象），对 `.jsc` 则要用 `v8` 的 `BytecodeArray` 解析工具，成本高但可行。

`--no-lazy` 的意义：默认 V8 惰性编译，未调用的函数没有字节码；`--no-lazy` 强制全量编译，`.jsc` 里函数更完整，反编译时不会缺函数。

字符串仍是突破口：`.jsc` 里保留常量池，`strings chall.jsc` 常能直接看到 flag 格式、错误提示、比较用的常量。

### 7. JS 混淆还原

混淆器分「源码级」与「运行时级」两类，还原策略不同：

| 混淆特征 | 所属工具 | 还原方法 |
| --- | --- | --- |
| `_0x` 前缀变量 + 字符串数组 | javascript-obfuscator | 提取数组，重放解码函数 |
| 字符串数组 + RC4/base64 解码器 | obfuscator.io | 定位解码器，批量解密 |
| `switch` + 状态变量 | 控制流平坦化 | 重建状态转移表 |
| 大量 `if (false)` 分支 | 死代码注入 | 常量折叠 + DCE |
| `debugger` 循环 | 反调试 | AST 删除或 DevTools 忽略 |
| `eval`/`Function` 包裹 | 打包器 | 动态执行并 dump 参数 |
| 自校验（函数 `toString` 检查） | 自我保护 | patch `toString` 或直接改源码 |

**为什么这么排**：前三行是「结构混淆」，输入仍是可解析 JS，可用 AST 工具处理；中间两行是「控制流与死代码」，影响可读性但不影响语义；最后两行是「运行时保护」，必须先解除才能调试。做题顺序：先跑 `webcrack` 做通用还原，再针对剩余特征手工处理。

字符串数组还原的关键是「解码函数无副作用」：它通常只做 base64/RC4 与偏移变换，不依赖 `window`。找到后把数组与解码器一起抄到 Node 里执行，输出明文映射表，再全局替换。

控制流平坦化不要逐行读：先找状态变量（`while(true){ switch(_0x1234){...} }`），把每个 `case` 的最后一次赋值抽出来，建成「状态 → 下一状态」表，就能还原原始顺序。

`debugger` 陷阱在 DevTools 里可以右键「Never pause here」；批量处理则用 AST 删除 `DebuggerStatement`。

自校验的常见形式是「函数体 `toString()` 里搜关键字」，patch `Function.prototype.toString` 返回原始字符串即可绕过。

`webcrack` 能处理大部分 obfuscator.io 输出，并支持把 bytenode 的 `.jsc` 反编译回 JS（依赖 V8 版本匹配）。它是目前性价比最高的一站式工具。

## 攻击链与解题流程

### Step 1：判定形态与提取

**前置条件**：拿到附件；有 `file`、`xxd`、`grep`。

**命令**：

```bash
file chall*
xxd -l 16 chall.wasm 2>/dev/null
grep -o 'AGFzbQ[A-Za-z0-9+/=]\{40,\}' chall.js | head -1
```

**预期输出**：确认是 `.wasm`（`\0asm`）、内嵌 base64，还是 `.jsc`；内嵌的能直接取出 base64 串。

**失败分支**：

- 只有单个 JS 且无 `AGFzbQ` → 可能是纯 JS 混淆，转 Step 5。
- 头部是 `c0 de` 类魔数 → `.jsc`，转 Step 6 的版本匹配。
- wasm 被压缩（gzip/br）→ 先解压再判定。

### Step 2：看段表与导入导出

**前置条件**：已得到 `.wasm` 文件。

**命令**：

```bash
wasm-objdump -x chall.wasm | head -80
wasm-objdump -x chall.wasm | grep -E 'Import|Export'
```

**预期输出**：段表列出 type/import/function/export 等；导入表显示 `env.*` 或 `wasi_snapshot_preview1.*`；导出表显示 `_start`、`memory`、`_malloc` 等。

**失败分支**：

- 报 `unknown section` → wasm 用了新特性，`wasm-objdump --enable-all`。
- 无导出函数 → 库形态，去 JS glue 找调用点。
- 导入全是 `env.*` 且无 memory → 宿主必须提供内存，先读 glue。
- 段表里出现 id 0 的自定义段 → 里面可能是名称段，也可能是题目藏的数据，用 `-x` 看子段名。

### Step 3：还原可读逻辑

**前置条件**：已确认是标准 wasm。

**命令**：

```bash
wasm2wat chall.wasm -o chall.wat
wasm-decompile chall.wasm -o chall.dcmp
wasm-objdump -d chall.wasm | head -60
```

**预期输出**：`chall.dcmp` 里有类 C 伪代码，能看出主循环与比较逻辑；`wasm2wat` 可用于对照指令。

**失败分支**：

- `wasm-decompile` 输出全是 `f_a` → 先跑 `wasm-opt -O2` 再反编译。
- 逻辑看不懂 → 上 Ghidra 的 WASM loader 看交叉引用。
- 需要常量 → `wasm-objdump -s -j data chall.wasm`。
- 反编译输出乱码 → 段长解析错位（LEB128 未按变长读），先修解析器。

### Step 4：动态运行与输入观察

**前置条件**：已确定运行方式（浏览器 glue 或 wasmtime）。

**命令**：

```bash
wasmtime run chall.wasm
# 浏览器形态：用 Node 加载 glue 并 hook
node -e "const m=require('./chall.js'); console.log(Object.keys(m))"
```

**预期输出**：程序打印提示并等待输入；或 Node 里能看到导出的模块对象与内存。

**失败分支**：

- wasmtime 报缺少导入 → 是浏览器形态，改用 Node + glue。
- 程序立即退出 → 看 `proc_exit` 的参数或 `env.abort` 的调用。
- 输入后无反应 → 程序在等换行或 EOF，用 `printf 'x\n' | wasmtime run chall.wasm` 喂入。
- 段错误/越界 → 输入长度超过预分配缓冲区，先看 `_malloc` 的参数上限。

### Step 5：解混淆并定位比较

**前置条件**：逻辑在 JS 侧或被混淆。

**命令**：

```bash
npx webcrack chall.js -o out/
grep -rn "flag\|check\|verify" out/ | head -20
```

**预期输出**：`out/` 里是可读 JS，关键函数名与字符串恢复，能定位比较逻辑。

**失败分支**：

- webcrack 失败 → 手工提取字符串数组，重放解码器。
- 仍是字节码 → 转 bytenode 路线，先匹配 Node 版本。
- 解出代码但函数名全丢 → 混淆器删了函数名，按调用图与字符串引用重建语义。
- 还原脚本报 `Unexpected token` → 混淆产物含 ES 新语法，换更新的解析器或先降级语法。

## 常见变体与绕过

- **wasm 内嵌 base64**：先提取再解码。
- **wasm 二次加密**：自定义段或 XOR，按熵找载荷。
- **`-s SINGLE_FILE=1`**：单 JS 文件，内嵌 wasm。
- **导入内存（IMPORTED_MEMORY）**：内存由 JS 创建。
- **WASI preview2**：接口名变为 `wasi:cli/*`。
- **`_initialize` 库形态**：无 `_start`，需宿主调用。
- **bytenode 版本绑定**：找对应 Node 版本。
- **`--no-lazy`**：全量字节码，函数更完整。
- **obfuscator.io 自校验**：patch `toString`。
- **控制流平坦化**：重建状态转移表。
- **wasm 名称段被 strip**：靠导出名与调用图推断。
- **SIMD/threads 扩展**：工具需 `--enable-all`。

## 工具与脚本模板

- **`wasm-objdump`**：段表、导入导出、反汇编。
- **`wasm2wat` / `wat2wasm`**：文本与二进制互转。
- **`wasm-decompile`**：类 C 伪代码。
- **`wasm-opt`**：优化与特征开关。
- **`wasm2c`**：转 C 再交给 IDA/Ghidra。
- **Ghidra WASM loader**：反编译与交叉引用。
- **`wasmtime` / `wasmer`**：WASI 模块运行。
- **`bytenode`**：加载 `.jsc`。
- **`webcrack`**：JS 解混淆与 `.jsc` 反编译。
- **`deobfuscator`**：obfuscator.io 专用。
- **`node --print-bytecode`**：打印 V8 字节码。
- **自写脚本**：见下，解析段表并列出导出。

```python
#!/usr/bin/env python3
"""只读解析：按 LEB128 遍历 wasm 段，打印 id、长度与导出名。"""
import sys

def uleb(data, pos):
    result = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7

def main(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\0asm", "not wasm"
    pos = 8
    while pos < len(data):
        sid = data[pos]
        pos += 1
        size, pos = uleb(data, pos)
        body = data[pos:pos + size]
        if sid == 7:
            count, p = uleb(body, 0)
            for _ in range(count):
                n, p = uleb(body, p)
                name = body[p:p + n].decode("utf-8", "replace")
                p += n
                kind = body[p]
                p += 1
                idx, p = uleb(body, p)
                print(f"export {name:30} kind={kind} index={idx}")
        else:
            print(f"section id={sid:2} size={size}")
        pos += size

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 按固定宽度读段长 | 解析立即错位 | 用 LEB128 |
| 忽略版本字节 | 新版 wasm 解析失败 | 检查前 8 字节 |
| 把库当程序 | 找不到 `_start` | 去 glue 找调用点 |
| 内存偏移硬编码 | 每次运行都不同 | 动态打印 `_malloc` |
| 用错 Node 版本 | `Unknown code version` | 对齐 V8 版本 |
| 只读 wasm 不读 glue | 漏掉导入实现 | 先看 `instantiate` 参数 |
| 混淆当加密 | 解出的仍是乱码 | 区分源码与字节码 |
| 忽略 data 段 | 找不到常量表 | `wasm-objdump -s` |

## 进阶方向

- wasm 自定义段与加密载荷。
- WASI preview2 组件模型逆向。
- V8 字节码反汇编与版本适配。
- wasm 到 C 的符号恢复与类型推断。
- 浏览器内 wasm 调试与内存快照。

## 参考来源

- [WebAssembly Core Specification](https://webassembly.github.io/spec/core/) — 访问于 2026-12-14
- [WABT](https://github.com/WebAssembly/wabt) — 访问于 2026-12-14
- [Binaryen](https://github.com/WebAssembly/binaryen) — 访问于 2026-12-14
- [Emscripten 文档](https://emscripten.org/docs/) — 访问于 2026-12-14
- [WASI 规范](https://github.com/WebAssembly/WASI) — 访问于 2026-12-14
- [bytenode](https://github.com/bytenode/bytenode) — 访问于 2026-12-14
- [webcrack](https://github.com/j4k0xb/webcrack) — 访问于 2026-12-14
- [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) — 访问于 2026-12-14
