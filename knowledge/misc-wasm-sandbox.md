---
title: "CTF Misc - WebAssembly 沙箱与 CTF 解题"
categories: ["misc"]
topics:
  - "wasm 二进制结构与 section/LEB128 解析"
  - "线性内存、表与 call_indirect 类型检查"
  - "WASI 与 Emscripten 产物的差异识别"
  - "wat 反编译与 DWARF/调试链"
  - "沙箱内的越界与影子栈覆写"
  - "混淆还原与求解脚本"
signals:
  - "文件头为 00 61 73 6d 01 00 00 00"
  - "JS 中出现 WebAssembly.instantiateStreaming 或 fetch('*.wasm')"
  - "HTML 中出现 data:application/wasm;base64 内联载荷"
  - "导入表含 wasi_snapshot_preview1.fd_write"
  - "字符串出现 __wbindgen、emscripten_memcpy_big、__wasm_call_ctors"
  - "报错原文 memory access out of bounds 或 indirect call type mismatch"
load_when: "拿到 .wasm/.wat 或页面内嵌 wasm 模块，需要反编译、动态调试或绕过校验时加载"
---

# CTF Misc - WebAssembly 沙箱与 CTF 解题

> **适用版本**：WebAssembly Core Spec 1.0/2.0（W3C 正式版 2019-12，2.0 含 bulk memory/reference types/SIMD）、WASI preview1（`wasi_snapshot_preview1`）、wabt 1.0.36+、Binaryen 116+、wasmtime 20+
> **最后更新**：2026-12-13
> **覆盖**：二进制结构与 LEB128、线性内存与表、WASI/Emscripten 差异、wat 级调试、沙箱内漏洞形态、混淆还原与 patch 求解
> **参考**：WebAssembly Core Specification、wabt、Binaryen、wasmtime、WASI、Emscripten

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

wasm 题的门槛不在算法，而在"先分清这是浏览器模块、WASI 命令行模块，还是被 JS 拼出来的畸形模块"。三种形态的工具链完全不同，选错方向会白花一小时。

- 看到文件前 4 字节 `00 61 73 6d` → 确认是 wasm 二进制；紧跟的 4 字节是版本，正常为 `01 00 00 00`，其他值说明是 component model 或自定义变体。
- 看到 `(module` 开头且可读 → 是 `.wat` 文本格式，跳过反编译直接读，`wasm2wat` 反而会绕远路。
- 看到 JS 里 `fetch('xxx.wasm')` + `instantiateStreaming` → 典型浏览器题；把响应体单独存成 `.wasm` 再离线分析最快。
- 看到 `data:application/wasm;base64,` → 载荷内联在 HTML 里，先 base64 解码落盘，别在浏览器里单步。
- 看到 import 段全是 `wasi_snapshot_preview1.*` → WASI 模块，`wasmtime run` 或 `wasmer run` 可直接跑，不需要浏览器胶水。
- 看到 import 段是 `env.*` 且配套 JS 有 `Module`、`HEAP8`、`cwrap` → Emscripten 产物，逻辑在 wasm，输出/输入靠 JS 胶水，必须同时读两边。
- 看到 `__wbindgen_describe`、`__wbindgen_throw` → Rust `wasm-bindgen` 产物，字符串与结构体都通过线性内存传递，找校验逻辑要看 string 常量区。
- 看到导出里有 `_start`、`main`、`check`、`verify` → 直接对应入口，`wasmtime run --invoke check` 可以只调一个函数。
- 看到自定义 section `.debug_info` / `.debug_line` → 带 DWARF，`wasm-objdump --dwarf` 能还原源码行号与变量名，基本是白给。
- 看到报错 `RuntimeError: unreachable` → 命中了 `unreachable` 指令，通常是断言失败分支，沿调用栈往上找比较点。
- 看到 `memory access out of bounds` → 线性内存访问越界，说明索引计算里存在可控加减，往往是漏洞点而非程序错误。
- 看到 `indirect call type mismatch` → `call_indirect` 的表项类型与调用签名不符，说明函数表被写坏或索引可控。

判据对应的下一步：

- 只有 wasm 没有 JS → 先 `wasm-objdump -x` 看导入导出，若 import 为空且导出只有 `memory`，它就是纯计算模块，直接写 harness 调导出函数。
- 有 JS 但 wasm 被切成多段拼接 → 断在 `new WebAssembly.Instance` 前，把拼好的 `Uint8Array` 落盘，比逆向拼接逻辑快得多。
- 反编译出来逻辑极短但输入很长 → 怀疑真正逻辑在数据段或二次解密的子模块里，检查 data section 里有没有新的 `\0asm`。
- 校验函数里全是位运算且没有循环 → 适合符号执行或直接手推，别急着上 angr。
- 校验函数有 32 轮以上的循环 → 优先找轮函数里的常量表（S-box），判断是否为魔改加密，再决定逆向还是爆破。
- 浏览器能跑但 wasmtime 跑挂 → 说明依赖 JS 注入的 import（如 `env.abort`、`env.emscripten_memcpy_big`），需要补一个桩模块。

按序补测，命中即止：

1. `xxd -l 16` 看 magic 与 version，确认不是 gzip 或自定义头。
2. `wasm-objdump -h` 列出所有 section，确认是否有 name/custom/DWARF。
3. `strings -n 6` 找提示串、flag 前缀、报错文案。
4. `wasm-objdump -x` 看 import/export 数量与函数签名，判断运行环境。
5. 用最小 harness 实例化一次，确认能否在本地复现成功/失败分支。
6. 若带 DWARF，`wasm-objdump --dwarf=decodedline` 直接拿到源码行映射。

## 核心知识点

### 二进制结构与 LEB128

- 固定 8 字节头：magic `00 61 73 6d` + version `01 00 00 00`；之后是连续的 section，每个 section 以 1 字节 id + varuint32 长度开头。
- section id 固定：1 Type、2 Import、3 Function、4 Table、5 Memory、6 Global、7 Export、8 Start、9 Element、10 Code、11 Data、12 DataCount，0 为 custom。
- 除 custom 外 section 必须按 id 升序出现且最多一次；顺序错乱的文件浏览器直接拒绝，但 CTF 里常见"故意错序"的变体，wabt 比浏览器宽容。
- 所有整数用 LEB128：varuint32 每字节低 7 位有效、最高位表示续读；varint 用符号扩展，`-1` 编码为 `0x7f`。
- 函数体在 Code section 里以"局部变量声明 + 表达式"存储，表达式以 `0x0b`（end）结尾；函数体长度也是 varuint32 前缀。
- 名字信息在 custom section `name` 中，去掉它不影响执行但会丢失函数名；CTF 题常故意 stripped。
- 自定义 section 可以出现在任意位置、可以重名，解析时要按 id==0 收集而不是按位置假设。
- `Data` section 的每个段有 memory index、偏移表达式和字节串，偏移表达式通常是 `i32.const` + `end` 三段。

| section id | 名称 | 关键内容 |
| --- | --- | --- |
| 1 | Type | 函数签名（参数/返回值类型序列） |
| 2 | Import | 模块名、字段名、类型索引 |
| 3 | Function | 函数到类型索引的映射 |
| 4 | Table | 函数表（funcref）与上限 |
| 5 | Memory | 页数下限/上限，1 页 = 64 KiB |
| 7 | Export | 名字到索引的映射 |
| 10 | Code | 局部变量 + 指令字节码 |
| 11 | Data | 初始化内存的常量字节 |
| 0 | Custom | name / producers / `.debug_*` |

```python
def leb_u32(buf, i):
    shift = val = 0
    while True:
        b = buf[i]; i += 1
        val |= (b & 0x7f) << shift
        if not (b & 0x80):
            return val, i
        shift += 7

def sections(data: bytes):
    i, out = 8, []
    while i < len(data):
        sid = data[i]; i += 1
        size, i = leb_u32(data, i)
        out.append((sid, i, size))
        i += size
    return out
```

### 线性内存、表与间接调用

- 线性内存是连续的 64 KiB 页数组，所有 load/store 都带运行时边界检查，越界直接 trap，不会静默踩内存。
- `memory.grow` 只能增长，页上限写在 Memory section；增长后 JS 侧的 `ArrayBuffer` 会被 detach，旧视图全部失效。
- 函数表 `Table` 存放 `funcref`，`call_indirect` 先查索引越界再查类型签名，两项都过才跳转——这是 wasm 比原生二进制安全的核心。
- 因此 wasm 内的"栈溢出"只能覆写模块自己维护的影子栈（编译器把返回地址放在线性内存里），再配合一次 `return` 完成控制流劫持。
- 典型影子栈布局：全局 `__stack_pointer` 指向线性内存高地址，向下增长；局部数组溢出会覆盖同帧的保存寄存器与返回地址槽。
- 溢出不等于逃逸：即使劫持了 wasm 内部返回地址，也只能跳到表内已有函数，除非表项本身可写。
- 表可写（Element section 或 `table.set`）时，配合可控索引可以实现任意函数调用，但目标仍限于模块内函数。
- 真正逃出沙箱需要宿主侧缺陷：JS 胶水用错误的长度读线性内存、host function 不校验指针、`WebAssembly.Table` 越界、或 Node 侧把 `memory.buffer` 当普通 Buffer 传出去。

### WASI 与 Emscripten 的差异

- WASI 模块只依赖 `wasi_snapshot_preview1`，导入函数是 `fd_write`、`fd_read`、`args_get`、`environ_get`、`proc_exit`、`random_get`、`clock_time_get`、`path_open`。
- `fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)` 是最常见的输出通道：iovs 是 `(buf_ptr, buf_len)` 数组，长度与指针都在线性内存里。
- Emscripten 的独立模式用 `wasi_snapshot_preview1` + 少量 `env.*`；浏览器模式则完全是 `env.*`，例如 `env.abort`、`env.emscripten_memcpy_big`、`env.setTempRet0`。
- Emscripten 产物必带 `__wasm_call_ctors`（或 `_initialize`）导出，构造全局对象前必须调用，否则 C++ 静态初始化没跑，行为诡异。
- Emscripten 的 `-sSTANDALONE_WASM` 才能脱离 JS 跑；默认产物在 wasmtime 里会因缺 `env` 导入而实例化失败。
- Rust `wasm-bindgen` 产物导出 `__wbindgen_malloc`/`__wbindgen_free`，字符串以 UTF-8 存在线性内存，长度与指针分两个 i32 传递。
- 判断依据最省事的一条：`wasm-objdump -x` 的 Import 表里 `wasi_snapshot_preview1` 占比超过一半就是 WASI，出现 `env.*` 且伴随 `memory` 导入就是 Emscripten 浏览器模式。

```bash
wasm-objdump -x app.wasm | sed -n '/Import\[/,/Function\[/p'
wasmtime run --dir=. app.wasm -- hello
wasmtime run --invoke check app.wasm 1234
```

### 反编译与调试链

- `wasm2wat` 输出结构化文本，适合读逻辑；`wasm-decompile` 输出类 C 的伪代码，适合快速扫整体。
- `wasm-objdump -d` 给出带偏移的指令流，patch 时按偏移改字节最可靠。
- 带 DWARF 时，`wasm-objdump --dwarf` 可列出编译单元、行号表、变量，`wasmtime` 也能在 panic 时打印源码位置。
- `wasm2c` 把模块翻成 C，再用 gcc 编译，可以拿到真正的 gdb 调试体验（需要 wasm2c 运行时 `wasm-rt-impl.c`）。
- 浏览器调试：DevTools 的 Sources 面板会把 wasm 反汇编成伪 wat，可下断点、看局部变量与线性内存。
- Node 调试：`node --inspect-brk harness.js`，在 `WebAssembly.instantiate` 之后下断点，直接操作 `instance.exports.memory.buffer`。
- 想在 Python 里跑，`pywasm` 或 `wasmer-python` 都能加载；前者纯 Python 便于插桩，后者基于 Cranelift 更快。
- 指令级 patch 的三种常用手法：改常量立即数、把条件跳转 `br_if` 改成 `br` 或 `nop`、把 `i32.eqz` 换成 `i32.const 0`。

```bash
wasm2wat challenge.wasm -o challenge.wat
wasm-decompile challenge.wasm -o challenge.dcmp
wasm-objdump -d challenge.wasm | head -80
wasm2c challenge.wasm -o challenge.c && gcc challenge.c wasm-rt-impl.c -o challenge
```

### 沙箱内的典型漏洞形态

- 索引计算溢出：`base + idx * size` 在 i32 里回绕，若代码只检查 `idx < len` 而不检查乘法，就会写到高地址的影子栈区。
- 影子栈覆写：栈上数组越界写覆盖保存的返回地址槽，函数返回时跳到攻击者指定的模块内地址。
- 表索引可控：`call_indirect` 的索引来自输入，若没有上界检查可以调用表内任意函数，绕过前面的校验分支。
- 整数截断：i64 转 i32 时高位丢失，长度检查用 i64、拷贝用 i32，出现"检查通过但拷贝超长"。
- 有符号/无符号混用：`i32.lt_s` 与 `i32.lt_u` 选错，负数索引绕过检查变成巨大偏移。
- 宿主回调不校验：JS 侧 `new Uint8Array(memory.buffer, ptr, len)` 直接用 wasm 传入的 ptr/len，越界即读到宿主进程内存。
- 双重释放/分配器元数据：模块自带的 bump allocator 若允许重复 free，会把空闲链表指针写成用户数据，后续分配返回任意地址。
- 静态数据可写：Data section 初始化的常量区若未标记只读（wasm 本身不区分），校验用的密钥表可被运行时改写。

```wat
;; 典型越界：idx 只做了无符号比较，乘法没有防护
(i32.store
  (i32.add (local.get $base) (i32.mul (local.get $idx) (i32.const 8)))
  (local.get $val))
```

### 混淆与还原

- 控制流平坦化：`wasm-opt --flatten` 或自研工具把基本块塞进 dispatcher 循环，特征是大量 `br_table` 与一个状态变量。
- 指令替换：`a + b` 变成 `a - (-b)`、`x ^ y` 变成 `(x | y) - (x & y)`，语义等价但阅读成本高。
- 不透明谓词：插入恒真/恒假分支，常在分支里放垃圾代码；用 `wasm-opt -O3` 跑一遍能消掉一部分。
- 间接调用化：所有函数调用改成 `call_indirect`，靠表索引隐藏调用关系；还原时把 Element section 的表项顺序列出来即可。
- 字符串加密：数据段里是密文，运行时用一个短循环解密到栈上；断在 `i32.store` 的循环末尾 dump 明文最快。
- 二次加载：内层 wasm 以字节数组存在 data 段，运行时 `new WebAssembly.Module` 动态实例化；搜 data 段里的 `\0asm` 即可定位。
- 自定义 VM：wasm 只实现一个解释器，真正的字节码在数据段；此时应把 opcode 分派表抽出来，写脚本反汇编字节码而不是读 wasm 本身。
- stripped 模块靠 import/export 名字与常量表定位函数，配合 `wasm-tools objdump` 的 name section 恢复辅助。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（WebAssembly Core Spec 与 WASI 接口契约是否仍成立）｜L2 实现/库层（wabt、Binaryen、wasmtime、Node 的具体版本行为）｜L3 工具/环境层（浏览器与 Node 的默认开关、CTF 容器的运行时）｜L4 题型/出题层（题面给的是裸 wasm、WASI 命令行模块还是二次加载的自定义 VM）；越靠 L1 失效越慢，越靠 L3 越容易被一次运行时升级整体带走。
- **L1｜Core Spec 1.0/2.0 的 section 模型**：仍然成立。1.0 于 2019-12 成为 W3C Recommendation，2.0 把 bulk memory、reference types、SIMD 并入核心，但 1 Type 到 12 DataCount 的 id 编号、LEB128 编码与"非 custom 段按 id 升序"的规则到 2026 年没变；正文那段手写 `leb_u32` 与 `sections()` 可直接复用，只需补上 2.0 新增 DataCount 段出现在 Code 之前时的顺序校验。
- **L1｜WASI preview1（`wasi_snapshot_preview1`）**：窗口收窄。2024 年起 WASI 0.2（preview2）以 component model 形态进入 wasmtime 主线，新工具链产物的 import 段写成 `wasi:cli/run` 这类带冒号命名空间的形式，不再有 `fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)` 的 iovec 约定；CTF 里仍以 preview1 为主，但看到冒号命名空间就别按正文的指针布局硬读。
- **L2｜wabt 的 wasm2wat / wat2wasm / wasm-objdump**：仍然成立。1.0.36+ 之后 `-o`、`--dwarf`、`-d` 的输出格式稳定，`wasm2c` 仍要求配套 `wasm-rt-impl.c` 才能链出可执行文件；2026 年各发行版仓库的 wabt 普遍在 1.0.3x，正文那套"wat 改完再 wat2wasm 回二进制"的 patch 流程没有变。
- **L2｜Binaryen 的 wasm-opt**：条件可用。116+ 的 `--flatten` 是造混淆的 pass，`-O3` 只能消掉不透明谓词与部分指令替换，对控制流平坦化基本无效——正文"逆操作不现实、改动态插桩"的判断在 2026 年依旧正确；跑优化前先用 `wasm-opt --print` 确认模块能过验证，否则会把畸形文件误判成混淆。
- **L2｜wasmtime 的 `run --invoke`**：仍然成立。20+ 起 `wasmtime run --invoke check x.wasm 1234` 仍是免写 JS 调单函数的最快路径，`--dir=.` 给 WASI 模块开目录权限的写法未变；wasmtime 已转按月发布、子命令偶有重命名，拿不准时以该版本发布说明与 `wasmtime run --help` 为准。
- **L3｜Node 22 与浏览器对 wasm 特性的默认开关**：条件可用。Node 22 起 SIMD、bulk memory、exception handling（`try_table`）默认开启，正文列的"异常处理提案"变体可以直接跑；但 `memory.grow` 后旧 `ArrayBuffer` 被 detach 的语义没变，harness 每次 grow 后必须重新 `new Uint8Array(memory.buffer)`，否则读到的永远是旧视图。
- **L3｜运行时对 section 顺序的严格度差异**：条件可用。规范要求非 custom section 按 id 升序且最多出现一次，浏览器与 `wasm-tools validate` 会直接拒绝，wabt 相对宽容——正文说的"故意错序"变体只在 wabt 分析侧成立，别指望同一文件在浏览器里能实例化，复现前先 `wasm-tools validate` 过一遍。
- **L3｜angr 对 wasm 的支持**：窗口收窄。其 wasm 架构支持长期停在实验状态，SIMD、memory64、多内存基本不可用，2023 年后只对小规模无 SIMD 的校验函数值得一试；复杂模块按正文改用动态插桩或直接爆破，别把时间花在让 angr 吃下整个模块上。
- **L4｜题型迁移**：仍然成立但重心变化。2023 年后的 wasm 题更多落在 WASI 文件系统交互、自定义 VM 解释器与"wasm 套 wasm"的二次加载上，纯"读 wat 推算法"的比例下降；判据仍是 data 段里能否搜到第二个 `\0asm`，以及 wat 里是否存在巨大的 `br_table` 分派循环。
- **验证**：`wasm-tools validate x.wasm` 返回 0 且 `wasm-objdump -h x.wasm` 能列出全部 section，再用正文 Step 4 的 Node harness 实例化一次——成功分支与失败分支都跑到、且 `wasmtime run --invoke` 对同一导出函数给出相同结果，才说明当前运行时下这条链仍成立。

## 攻击链与解题流程

### Step 1 指纹与载荷提取

**目的**：把 wasm 字节从页面、JS 或容器里完整剥出来，并确认版本与运行环境。
**命令**：
```bash
head -c 8 challenge.wasm | xxd
wasm-objdump -h challenge.wasm
grep -ao 'data:application/wasm;base64,[A-Za-z0-9+/=]*' page.html \
  | sed 's/.*base64,//' | base64 -d > inner.wasm
```
**失败分支**：`head` 不是 `00 61 73 6d` 说明外层还有 gzip/自定义头，先 `binwalk -e`；若 base64 段被 JS 拼接过，改为在浏览器里 hook `WebAssembly.instantiate` 把 `bytes` 存到 `window.__b` 再导出。

### Step 2 结构梳理与函数定位

**目的**：建立"导入-导出-函数表-数据段"的地图，锁定 entry 与校验函数。
**命令**：
```bash
wasm-objdump -x challenge.wasm | tee meta.txt
wasm2wat challenge.wasm -o challenge.wat
grep -n 'export\|call_indirect\|unreachable' challenge.wat | head -40
```
**失败分支**：wat 里函数全是 `(func $0 ...)` 无名，改用 `wasm-tools objdump --names` 或从 `call` 目标反推；若导出为空，看 Start section 指定的初始化函数，入口往往在那儿。

### Step 3 校验逻辑还原

**目的**：把输入到判定之间的数据流读平，判断是可逆算法、查表，还是需要求解的约束。
**命令**：
```bash
wasm-decompile challenge.wasm -o c.dcmp
grep -n 'i32.const' c.dcmp | sort | uniq -c | sort -rn | head
```
**失败分支**：伪代码里出现大量 `switch` 与状态变量，判定为控制流平坦化，先 `wasm-opt --flatten` 的逆操作不现实，改为动态插桩：在每个 `br_table` 前后打印状态值，按实际执行路径重排基本块。

### Step 4 本地复现与动态验证

**目的**：建立能跑通成功/失败两条分支的本地环境，为 patch 与爆破提供基线。
**命令**：
```bash
cat > h.js <<'JS'
const fs = require('fs');
const m = new WebAssembly.Module(fs.readFileSync('challenge.wasm'));
const i = new WebAssembly.Instance(m, { env: { abort() { throw new Error('abort'); } } });
console.log(i.exports);
console.log(i.exports.check ? i.exports.check('test') : 'no check export');
JS
node h.js
```
**失败分支**：实例化报 `LinkError: import object field 'x' is not a Function`，按 `wasm-objdump -x` 的 Import 表逐个补桩；若报内存不足，检查 Memory 声明的初始页数是否超过 `--max-memory`。

### Step 5 求解与 flag 提取

**目的**：用爆破、符号执行或直接 patch 拿到通过校验的输入，并从内存/输出里取出 flag。
**命令**：
```bash
# 方式一：抽出导出函数做暴力搜索
python3 - <<'PY'
import wasmer
store = wasmer.Store(); mod = wasmer.Module(store, open('challenge.wasm','rb').read())
inst = wasmer.Instance(mod)
for i in range(0, 100000):
    if inst.exports.check(str(i)):
        print('hit', i); break
PY
# 方式二：patch 掉断言后再调用
wasm2wat challenge.wasm | sed 's/(unreachable)/(nop)/g' | wat2wasm - -o patched.wasm
```
**失败分支**：爆破空间太大就改用约束建模（把每轮比较抽成等式交给 z3）；patch 后逻辑走飞（校验函数被别处依赖），改为只 patch 最终比较结果而非断言，或在 harness 里直接把 `check` 的返回值改成 1。

## 常见变体与绕过

- **纯 `.wat` 交付**：机制是不给二进制只给文本；判据是文件以 `(module` 开头且能被 `wat2wasm` 编译回二进制。
- **base64 内联**：载荷藏在 HTML 的 data URI 里；判据是页面里出现 `data:application/wasm;base64,` 长串。
- **分片加密 wasm**：JS 里 XOR/RC4 解密后再实例化；判据是 `instantiateStreaming` 的参数不是直接 `fetch` 结果而是 `decrypt(await res.arrayBuffer())`。
- **wasm 套 wasm**：内层模块以字节数组存在 data 段；判据是 `grep -c $'\x00asm'` 在内层数据里命中第二次 magic。
- **自定义 VM 解释器**：wasm 只做 opcode 分派；判据是 wat 里有巨大 `br_table` 且数据段是一大块规律字节。
- **memory64 / 多内存**：地址宽度 64 位或存在多个内存；判据是 Memory section 的 flags 字节含 0x04，且 `i64.load` 大量出现。
- **SIMD 加速校验**：用 `v128` 做批量比较；判据是 wat 里出现 `i8x16` 系列指令，反编译可读性骤降。
- **异常处理提案**：用 `try/catch` 而不是 trap 表达失败；判据是出现 `try_table`/`catch` 指令且没有 `unreachable`。
- **wasm2js 产物**：wasm 被转成纯 JS，magic 消失；判据是 JS 里有 `asmFunc`、`__wasm_call_ctors` 之类的骨架但无二进制。
- **反调试自校验**：模块对自身字节做 hash；判据是 patch 后行为变化但逻辑未变，需要同时 patch 掉 hash 比较。
- **导入内存由宿主提供**：`env.memory` 由 JS 创建；判据是 Import 表里出现 `memory`，模块自己不带 Memory section。

## 工具与脚本模板

- `wasm2wat`：反编译成 wat，`-o` 指定输出，`--fold-exprs` 让表达式更接近源码。
- `wat2wasm`：把改过的 wat 编回二进制，配合 `sed` 实现指令级 patch。
- `wasm-decompile`：输出类 C 伪代码，扫整体逻辑比 wat 快。
- `wasm-objdump -x/-d/-h`：分别看导入导出、反汇编、section 布局，patch 前必看。
- `wasm-tools print/objdump/strip`：新一代工具链，`strip` 可去 name 段做对照实验。
- `wasm-opt -O3/--flatten`：Binaryen 优化器，既能去混淆也能造混淆，用来验证"优化后语义不变"。
- `wasm2c` + `wasm-rt-impl.c`：把模块编成 C，用 gdb 调试，适合复杂影子栈题。
- `wasmtime run --invoke <func> x.wasm`：不写 JS 直接调导出函数，验证单函数行为最快。
- `wasmer run`：另一套运行时，对 WASI preview1 的兼容性与 wasmtime 略有差异，可交叉验证。
- `wasm-interp --run-all-exports`：wabt 自带解释器，输出所有导出函数的返回值。
- `node --inspect-brk` + DevTools：断在 `WebAssembly.Instance` 之后，直接读写 `memory.buffer`。
- `pywasm`：纯 Python 解释器，可插桩每条指令，适合做指令级 trace。
- `angr`：对 wasm 有实验性支持，适合小规模约束求解，复杂模块慎用。

最小可用结构解析脚本（标准库，输出每个 section 的偏移与大小）：

```python
import sys

def leb(buf, i):
    shift = val = 0
    while True:
        b = buf[i]; i += 1
        val |= (b & 0x7f) << shift
        if not (b & 0x80):
            return val, i
        shift += 7

data = open(sys.argv[1], 'rb').read()
assert data[:4] == b'\x00asm', 'not a wasm file'
print('version', data[4:8].hex())
i = 8
while i < len(data):
    sid = data[i]; i += 1
    size, i = leb(data, i)
    print(f'section id={sid} offset={i} size={size}')
    i += size
```

调试 harness（Node，带导入桩与内存 dump）：

```js
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
const stub = new Proxy({}, { get: () => () => 0 });
const inst = new WebAssembly.Instance(new WebAssembly.Module(bytes), {
  env: stub, wasi_snapshot_preview1: stub,
});
const mem = new Uint8Array(inst.exports.memory.buffer);
const dump = (p, n) => Buffer.from(mem.subarray(p, p + n)).toString('latin1');
for (const [k, v] of Object.entries(inst.exports)) {
  if (typeof v === 'function') { try { console.log(k, v(0)); } catch (e) { console.log(k, 'ERR', e.message); } }
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `wasm2wat` 报 section 顺序错误 | 文件被手工改过 section 顺序，浏览器/运行时更严格 | 用 `wasm-tools validate` 定位，必要时按 id 升序重排后再分析 |
| `wasmtime` 实例化报缺 import | Emscripten 浏览器模式产物，依赖 `env.*` 胶水 | 改用 wasm2c 或 Node harness，补齐 `env.abort` 等桩函数 |
| 反编译函数体只有几十行 | 真正的校验被拆到 data 段或二次加载的模块 | 搜 data 段里的 `\0asm`，或 hook `new WebAssembly.Module` |
| patch 后仍然失败 | 模块对自身字节做 hash，或有第二处断言 | 找 `i32.const` 常量与输入做比较的位置，一并 patch |
| `call_indirect` 总是 trap | 表索引越界或签名不匹配，索引可能被混淆过 | 打印 Element section 表项顺序，核对调用签名是否一致 |
| Node 里 `memory.buffer` 视图失效 | `memory.grow` 后旧 `ArrayBuffer` 被 detach | 每次 grow 后重新 `new Uint8Array(memory.buffer)` |
| 本地跑通但线上判错 | 线上变换了输入编码（UTF-8/UTF-16、换行） | 用同一份原始字节做端到端比对，别只比较字符串 |

验证：

- 验证：`wasm-tools validate` 对原始与 patch 后的模块都返回 0，才算改动没有破坏结构。
- 验证：harness 能在输入正确时进入成功分支、错误时进入失败分支，两条路径都跑到，才算复现成立。
- 验证：patch 后至少用两种运行时（wasmtime 与 Node）各跑一次，输出一致，才算不依赖实现细节。
- 验证：解出的输入经过原始未修改模块校验通过，才排除"只在自己 patch 版里成立"的假阳性。
- 验证：从内存 dump 出的 flag 与程序输出一致，且能在原始 data 段找到对应密文，才算提取路径正确。

## 进阶方向

- 用 `wasm-opt` 的 pass 列表做可控混淆，量化"每加一种 pass 让逆向成本上升多少"，比空谈混淆有效。
- 研究影子栈在 LLVM wasm 后端的具体布局（`__stack_pointer` 与帧结构），写一个自动定位返回地址槽的脚本。
- 对 `call_indirect` 表做污点分析，判定哪些索引真正可控，可用于自动发现表劫持点。
- 把 wasm 指令流提升到 SSA 再做常量折叠，验证能否自动还原被指令替换混淆的表达式。
- 对 WASI 的 `path_open` / `fd_write` 做能力审计，量化一个 wasm 模块实际需要的宿主权限，为最小化沙箱提供依据。
- 尝试用 component model（WASI preview2）重写一道题，观察工具链（`wasm-tools component`）在 CTF 场景下的可用性。

## 参考来源

- [WebAssembly Core Specification（W3C）](https://webassembly.github.io/spec/core/) — 二进制格式、指令语义、验证规则的权威文本（访问于 2026-12-13）
- [WebAssembly 规范仓库（GitHub）](https://github.com/WebAssembly/spec) — 提案目录与测试套件（访问于 2026-12-13）
- [wabt：WebAssembly Binary Toolkit](https://github.com/WebAssembly/wabt) — wasm2wat/wat2wasm/wasm-objdump/wasm2c 的源码与用法（访问于 2026-12-13）
- [Binaryen](https://github.com/WebAssembly/binaryen) — wasm-opt 的优化与混淆 pass（访问于 2026-12-13）
- [wasmtime](https://github.com/bytecodealliance/wasmtime) — `run --invoke` 与 WASI 实现细节（访问于 2026-12-13）
- [wasm-tools](https://github.com/bytecodealliance/wasm-tools) — print/objdump/strip/validate 子命令（访问于 2026-12-13）
- [WASI 官网](https://wasi.dev/) — preview1 接口清单与演进状态（访问于 2026-12-13）
- [Emscripten 文档](https://emscripten.org/docs/) — 产物形态、`STANDALONE_WASM` 与 JS 胶水约定（访问于 2026-12-13）
- [MDN WebAssembly 指南](https://developer.mozilla.org/en-US/docs/WebAssembly) — 浏览器侧 API 与调试入口（访问于 2026-12-13）
