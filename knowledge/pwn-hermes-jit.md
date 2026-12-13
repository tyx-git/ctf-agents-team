---
title: "CTF Pwn - Hermes/JS 引擎 JIT 漏洞"
categories: ["pwn"]
topics:
  - "HBC 字节码容器与 hbcdump 反汇编"
  - "寄存器文件与栈帧布局"
  - "HiddenClass 与属性存储类型混淆"
  - "addrof/fakeobj 到任意读写"
  - "NativeFunction 与 JSI 宿主函数劫持"
  - "Static Hermes AOT 与 typed 边界"
signals:
  - "附件含 .hbc 或 index.android.bundle，头 8 字节为 HBC magic 0x1F1903C103BC1FC6"
  - "启动命令含 hermes / hermesc / -emit-binary / -dump-bytecode"
  - "崩溃栈出现 hermes::vm:: 前缀符号或 libhermes.so 映射"
  - "JS 环境注入 read64/write64/addrof 等非标准全局函数"
  - "报错打印 Bytecode version 不匹配或 opcode 名称（GetByIdLong 等）"
  - "题目附带打过补丁的 facebook/hermes 源码树或 .patch 文件"
  - "React Native 应用 assets 目录下 bundle 为 HBC 容器"
load_when: "目标出现 HBC 容器、Hermes 符号或打过补丁的 JS 引擎时加载本文"
---

# CTF Pwn - Hermes/JS 引擎 JIT 漏洞

> **适用版本**：Hermes 0.10–0.13 主线（React Native 0.68–0.76 内置版本）；无 JIT，攻击面在 HBC 字节码与寄存器文件；Static Hermes 0.1+ 才引入 AOT 原生代码
> **最后更新**：2026-12-13
> **覆盖**：HBC 容器结构、寄存器/栈帧、HiddenClass 与元素快路径、NaN boxing 原语、NativeFunction 劫持、hbcdump+gdb 调试
> **参考**：facebook/hermes（BytecodeFormat.md、Features.md、tools/hbcdump）、React Native Hermes 文档、ELF 风格 HBC header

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

先把「这是不是 Hermes 题」判死，再决定走字节码路线还是走普通 V8 路线，两者的时间成本差一个数量级。

- **看到附件里有 .hbc 或 assets/index.android.bundle，且前 8 字节是 `c6 1f bc 03 c1 03 19 1f`**：说明这是 HBC（Hermes Bytecode）容器而不是 V8 snapshot，后续分析必须围绕 opcode 与寄存器，不要去找 TurboFan 图。
- **看到 `hermes -exec poc.js`、`hermesc -emit-binary -out a.hbc`、`hbcdump` 这些字样**：说明题目显式暴露了工具链，作者期望你从字节码层定位漏洞，源码补丁一般在 `lib/VM` 或 `lib/BCGen`。
- **崩溃栈出现 `hermes::vm::Interpreter::interpret`、`JSObject::getNamedSlotValue`、`Operations.cpp`**：说明解释器执行 JS 逻辑时踩到内存错误，优先怀疑被削掉的边界校验，而不是 GC 抖动。
- **崩溃栈出现 `hermes::vm::arrayPrototypePush` / `arrayPrototypeSlice` 一类内建符号**：说明命中了 Array 快路径，`elements_` 指针或 `length_` 的一致性检查是被删除的地方。
- **JS 层被注入 `read64`、`write64`、`addrof`、`fakeobj` 之类的全局函数**：说明出题人已经替你搭好了原语脚手架，直接进入利用阶段，不要重复造轮子。
- **进程 SIGSEGV 且 `$pc` 为 `0x414141414141` 之类受控值**：说明控制流已被劫持（伪造 vtable 或 NativeFunction 函数指针），此时要回头找「哪个对象被伪造」，而不是继续调字节码。
- **`/proc/<pid>/maps` 中 libhermes 基址固定、无 PIE 且栈可执行**：说明题目关掉了 ASLR/NX，可以直接写死 gadget 与 system 地址，节省泄密步骤。
- **题目给的是 Static Hermes 编出的 ELF 或 .so**：说明攻击面从字节码换成了 AOT 生成的机器码与类型标注，先找 typed/untyped 交界处的隐式转换。
- **`hbcdump -c` 输出里出现只出现一次的陌生 opcode**：几乎可以断定是出题人新增的指令，它的 operand 校验就是漏洞。
- **堆上出现 `SegmentedArray`、`BigStorage`、`PropStorage` 且大小可预测**：说明 GC 堆布局可被 JS 侧堆喷控制，适合做对象替换与伪造。

决策树（命中即走，不要并列尝试）：

- 看到 HBC 容器 → 先 `hbcdump -c` 出完整汇编，统计 opcode 直方图，找异常指令；同时 `hermesc -dump-bytecode` 编译自己的 PoC 做对照。
- 看到自带 read/write 全局函数 → 直接构造越界读写，不碰 GC；先把目标定在 `ArrayBuffer` 的 backing store。
- 看到崩溃但拿不到泄漏 → 先用 `MALLOC`/数组堆喷把崩溃点变成可控写，再考虑信息泄露，千万别在崩溃点直接猜地址。
- 看到符号被剥离且无源码 → 用 HBC header 的段偏移表手写解析器恢复函数头，或者用 `nm -D` 找 libhermes 导出符号反推版本。
- 看到 React Native 场景 → 先确认是否走 JSI host function，再决定目标是 NativeFunction 指针还是 JSFunction 的 CodeBlock。
- 看到 `TypedArray`/`ArrayBuffer` 相关内建被改动 → 优先走「改 backing store 指针」的任意读写，比改 hclass 稳定。
- 看到崩溃只在 GC 后复现 → 换 `-gc-sanitize-handle-root` 重跑，区分真 UAF 与悬垂 handle 的误报。

按序执行的补测清单（命中即止）：

1. `xxd -g1 -l 64 target.hbc`：确认 magic、version 字段和段偏移，版本对不上后面全是白工。
2. `hbcdump -c target.hbc | awk '{print $2}' | sort | uniq -c | sort -n | head`：找低频 opcode。
3. `nm -C ./hermes | grep -i 'hermes::vm::' | head -50`：确认符号保留，直接定位补丁函数。
4. `git diff v0.12.0..HEAD --stat -- lib/VM lib/BCGen`：在有源码树时一步定位改动面。
5. `gdb --args ./hermes -exec poc.js`，在 `Interpreter::interpret` 下断，`p/x $rdi` 看 frame 指针是否落在预期栈区。
6. 用 `-dump-bytecode` 打印自己写的等价 JS，与题目字节码做 diff，确认哪些指令是作者手写或改写的。

## 核心知识点

### HBC 容器与版本对齐

- HBC 文件头前 40 字节的稳定布局：`magic`(u64, 0x1F1903C103BC1FC6)、`version`(u32)、`sourceHash`(20 字节 SHA1)、`fileLength`(u32)；其后依次是 `globalCodeIndex`、`functionCount`、`stringKindCount`、`identifierCount` 与各段偏移表。
- 段（segment）包括 FunctionHeaders、StringKinds、IdentifierHashes、SmallStringTable、StringStorage、ArrayBuffer、ObjKeyBuffer、ObjValueBuffer、BigIntStorage、RegExpTable、CJSModules，解析顺序必须按 header 里的 offset 走，不能假设连续。
- `BYTECODE_VERSION` 与 opcode 表一一对应，版本不匹配时运行时直接拒绝加载，报 "unsupported bytecode version"；CTF 里作者常改这个宏来防止你直接换官方 hermesc。
- 指令编码是 1 字节 opcode 加变长 operand：`u8`、`u16`、`u32`、`i32`、`reg8`、`reg32`，`GetByIdLong`/`PutByIdLong` 是宽操作数变体，分析时必须按 operand 宽度逐条推进，不能按字节扫描。
- `FunctionHeader` 里含 `paramCount`、`frameSize`、`environmentSize`、`highestReadCacheIndex`、`highestWriteCacheIndex`、`offset`、`bytecodeSize`；`frameSize` 决定这个函数寄存器文件的大小。
- 函数体在 `Bytecode` 段里以 `offset` 定位，`exceptionHandlerInfo` 与 `debugInfo` 是独立段，改字节码时要同步改大小，否则加载期校验就会失败。
- `hbcdump -c` 的十六进制输出与 `-pretty` 的助记符输出要交叉看：前者给真实偏移，后者给语义。
- 版本差异：RN 0.68–0.71 多为 bytecode version 89–95 区间，RN 0.73+ 进入 96 区间；跨版本反汇编会得到错位指令流。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 拿到 .hbc 但 hbcdump 报版本错 | header `version` 与本机 hermesc 不一致 | 用题目自带 hermes 的 `-dump-bytecode`，或 patch 掉版本检查 |
| 反汇编出现非法 opcode | 该 opcode 不在官方 enum 里 | 认定是题目新增指令，按 operand 宽度手工解码 |
| 函数体大小与 header 不符 | `bytecodeSize` 与实际段长不一致 | 说明字节码被手工改过，重点看改的那几个字节 |

```bash
# 1) 容器指纹与版本
xxd -g1 -l 64 challenge.hbc
# 2) 反汇编（带源码行号需要 -g 编译）
hbcdump -c challenge.hbc > bc.hex
hbcdump -c -pretty challenge.hbc > bc.asm
# 3) 用官方工具生成对照
hermesc -O -emit-binary -out mine.hbc mine.js
hbcdump -c -pretty mine.hbc | head -40
```

### 寄存器文件与栈帧

- 解释器为每个调用建立 `StackFrame`，寄存器数组 `registers_` 位于 frame 顶部连续区域，`regs[r]` 直接用下标寻址。
- 字节码里的寄存器索引是 u8 或 u32，解释器用 `O1REG(r)` / `O2REG(r)` 宏取址，**没有**逐条指令的越界检查；这是寄存器型 VM 最典型的攻击面。
- 一个 slot 是 8 字节的 `HermesValue`，double、SMI、对象指针、字符串指针、undefined、null、bool 共用同一宽度（NaN boxing）。
- NaN boxing 约定：最高 16 位是 tag，指针只存低 48 位；因此 `addrof` 要 `& 0x0000FFFFFFFFFFFF`，`fakeobj` 要 `| 0xFFF1000000000000` 一类 tag。
- `frameSize` 由 `CodeBlock` 决定，`Call`/`CreateFunction` 时按 callee 的 frameSize 抬高 SP；伪造 `CodeBlock*` 就能让解释器按攻击者的 frameSize 分配寄存器区。
- `StackFrame` 里还保存 `savedIP`、`context`、`calleeCodeBlock` 等，越界写先打到这些字段时，表现是"返回地址莫名跳转"，而不是立即崩溃。
- 递归深度受 `stackLimit` 保护，但 `frameSize` 是攻击者可控时，单次调用就能把 SP 压进堆区。

```bash
gdb -q --args ./hermes -exec poc.js
(gdb) b hermes::vm::Interpreter::interpret
(gdb) run
(gdb) p/x $rdi            # frame 指针
(gdb) x/24gx $rdi         # 看寄存器区与前后的栈帧
(gdb) p/x ((hermes::vm::StackFrame*)$rdi)->registers_
```

### HiddenClass 与属性存储

- `JSObject` 由 `hclass_`（HiddenClass）与 `propStorage_` 两部分组成，hclass 决定"属性名 → 槽位号 + PropertyFlags"的映射。
- 属性赋值走 `PutById` 的 inline cache：缓存里存 (hclass, slot) 二元组，命中即直写 `propStorage_` 的对应槽，不再查表。
- 如果原语允许"改 hclass 但沿用旧 slot"，就会出现同一偏移在两个对象里代表不同类型字段的经典混淆：对象指针被当 double 读，或 double 被当对象指针解引用。
- `PropertyFlags` 里区分 enumerable/configurable/writable，`defineProperty` 可以把快属性降级成 accessor，降级瞬间槽位语义改变。
- 数组元素另有快路径：`PackedSMI`（全是小整数）、`PackedObject`（全是对象）、`PackedDouble`（全是 double），`fastArrayPut` 只在 `isFastArrayPut` 判定成立时直写 `elements_`。
- 元素存储是 `SegmentedArray`（小数组，内联在 `JSArray` 后）或 `BigStorage`（大数组，独立分配），跨越容量阈值时会发生一次指针替换，这个替换点常是校验缺失处。
- Hermes 的属性名是 `SymbolID`，全局字符串表在 HBC 的 StringStorage 段里，名字比较是 ID 比较，不要指望靠字符串内容做类型判别。
- `Array.prototype` 的 `push`/`pop`/`slice` 在 `Operations.cpp` 里有手写快路径，出题人最常在这里删掉 `isFastArrayPut` 或 length 校验。

```js
// 制造 PackedSMI -> PackedObject 的元素类型漂移，观察 length/elements 是否同步
let a = [1, 2, 3, 4];        // PackedSMI
a[0] = {};                    // 触发类型升级
a.length = 0x100;             // 若 length 与 elements 容量脱钩，就是漏洞点
```

### addrof / fakeobj 原语

- `addrof(obj)`：把对象写进"以为是 double 的槽"，再以 double 读回 64 位位型，去掉 NaN tag 即得地址。
- `fakeobj(addr)`：反向，把 `addr | tag` 写进"以为是对象的槽"，之后对该槽的任意属性访问都会解引用 `addr`。
- 最稳的载体是 `Float64Array` 与对象数组之间的元素类型混淆，其次是对象属性槽的 flags 混淆；后者受 hclass 布局影响，跨版本迁移成本高。
- 有了 addrof 后，先定位三类结构：`JSArray`（拿 `elements_`）、`ArrayBuffer`（拿 backing store）、`NativeFunction`（拿函数指针）。
- fakeobj 的目标地址通常要求 8 字节对齐、首 8 字节可读（否则取 hclass 时就崩），所以伪造对象一般放在可控的 `BigStorage` 或字符串数据里。
- Hermes 的 GC 是移动式的（GenGC/HadesGC），addrof 得到的地址在下次 GC 后可能失效；必须用 JS 侧强引用把目标对象钉住，或一次性在同一个微任务里完成读写。
- 若版本启用了指针压缩（`-DPACKED`/32 位构建），对象引用是 32 位偏移，需要额外泄漏 cage 基址。

```python
# NaN boxing 位型：按 Hermes 的 tag 约定拼装
MASK = (1 << 48) - 1
OBJ_TAG = 0xFFF1 << 48        # 对象 tag（以实际版本源码为准）

def addr_of_bits(bits: int) -> int:
    return bits & MASK

def fake_obj_bits(addr: int) -> int:
    return (OBJ_TAG | (addr & MASK)) & 0xFFFFFFFFFFFFFFFF
```

### 从任意读写到控制流

- 第一步用任意写改 `ArrayBuffer` 的 backing store 指针与 byteLength：之后 `DataView.getBigUint64` 就是任意读，`setBigUint64` 就是任意写。
- 第二步找可写函数指针：`NativeFunction` 对象持有函数指针与 context 指针，JSI 暴露的 host function 在堆上是普通对象，指针字段可写。
- 第三步按调用约定传参：x86-64 第一个参数在 `rdi`，aarch64 在 `x0`；要 `system("/bin/sh")` 就得让被调函数的第一参数指向可控字符串。
- 备选路线是伪造 `CodeBlock*`：让解释器把攻击者数据当字节码执行，等价于拿到一个"字节码级 ROP"。
- Static Hermes 场景下 AOT 代码页通常是 W^X 或只读，直接写代码段会崩；改为覆盖 GOT 或 AOT 生成的函数指针表。
- 若目标只是读 flag，不必拿 shell：用任意读直接扫 `/proc/self/maps` 与堆，或调用题目自带的 `read_file` 宿主函数即可。
- 收尾要恢复被改的指针，避免进程在下一次 GC 或异常展开时二次崩溃，导致拿不到输出。

### 调试与源码差分

- `hermesc -g` 保留 debug info，`hbcdump -c -g` 能把指令映射回 JS 源码行，这是定位"哪一行 JS 触发了坏指令"的最快路径。
- `hermes -O` 打开优化，`-O0` 关闭；同一段 JS 在两种优化级别下生成的字节码不同，题目留下的 PoC 往往只在其中一种下崩。
- `gdb` 里对 `hermes::vm::Interpreter::interpret` 与 `JSObject::getNamedSlotValue` 下断，配合 `p/x` 读 `HermesValue` 的 64 位位型。
- `nm -C` 看 C++ 符号是否被 demangle 成可读名；被剥离时用 `strings` 找 `Bytecode version` 之类的错误串反推版本。
- 源码差分是最高效的定位手段：`git log --oneline -- lib/VM` 看最近提交，CTF 补丁通常只有一两行。
- GC 相关问题用 `-gc-sanitize-handle-root` 重跑，它会把悬垂 handle 提前变成断言失败，便于区分 UAF 与逻辑错。
- ASAN 构建（`-DHERMES_ASAN=ON` 或 `cmake -DCMAKE_CXX_FLAGS=-fsanitize=address`）能把越界精确定位到读/写的那条指令。

| 现象 | 大概率原因 | 验证方式 |
| --- | --- | --- |
| 启动即 "unsupported bytecode version" | hermesc 与运行时版本不一致 | 用题目自带 hermes 反汇编同一文件 |
| 断在 `getNamedSlotValue` 但对象看着正常 | hclass 被改过，slot 越界 | 打印 hclass 的 propertyMap 长度与 slot 号 |
| 只在 GC 后崩 | 悬垂 handle 或移动后地址失效 | `-gc-sanitize-handle-root` 复跑 |

### 构建、优化级别与复现矩阵

- Debug 构建带断言与 `HERMES_ENABLE_DEBUGGER`，能把静默越界变成 `assert` 失败，定位效率比 release 高一个数量级。
- CMake 入口：`cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DHERMES_ENABLE_DEBUGGER=ON`，目标名是 `hermes`、`hermesc`、`hbcdump`。
- ASAN 构建：`-DCMAKE_CXX_FLAGS="-fsanitize=address -fno-omit-frame-pointer"`，越界会精确落在读写的那条指令并给出分配栈。
- `hermesc -O` 会跑 inline cache 与常量折叠，`-O0` 直接按 AST 出码；同一 PoC 只在其中一个级别复现是常态，两个都要跑。
- 32 位构建关闭 NaN boxing，`HermesValue` 变 4 字节，原语从位型退化成指针/整数双表示，迁移时整段重写。
- React Native 侧内置 Hermes 是 release 且剥符号；只有 .so 时用 `nm -D` 找导出符号，再按 commit 对齐源码。
- `hbcdump` 与运行时的 `version` 字段必须同源，否则 operand 宽度全错，别拿错版工具下结论。
- 优化还会改变寄存器分配：`-O` 下攻击者的寄存器索引可能被优化器消除，PoC 要保留副作用防止死代码删除。
- 只给字节码不给源码时，先用 `hermesc` 生成同类函数的字节码做指纹比对，反推编译器版本与优化开关。
- 复现矩阵固定 (hermes 版本 × 优化级别 × NaN boxing) 三个维度，任一不确定都会导致"本地通远程崩"。

```bash
cmake -S . -B build-rel -DCMAKE_BUILD_TYPE=Release
cmake --build build-rel --target hermes hermesc hbcdump -j"$(nproc)"
./build-rel/bin/hermes --version
./build-rel/bin/hbcdump -c -pretty challenge.hbc | head -20
./build-rel/bin/hermesc -O -emit-binary -out mine.hbc mine.js
```

## 攻击链与解题流程

### Step 1 确认容器与运行时版本

**目的**：判定这是 HBC 题还是普通 JS/Node 题，锁定可用的 opcode 表与工具链版本。

**命令**：`xxd -g1 -l 64 chal.hbc; hbcdump -c chal.hbc | head -30; ./hermes --version`

**失败分支**：若 magic 不是 HBC（例如是 V8 的 startup snapshot 或明文 JS），立刻切到普通 Node/V8 题的处理路径，不要继续在 hbcdump 上耗时间；若版本对不上，改用题目附带的 hermesc，而不是系统装的另一版本。

### Step 2 反汇编并定位可疑指令

**目的**：把崩溃点或可疑行为映射到具体 opcode，找出被削掉的校验。

**命令**：`hbcdump -c -pretty chal.hbc > bc.asm; grep -n "GetById\|PutById\|NewArray\|LoadConst" bc.asm | head -50`

**失败分支**：若符号被剥离且无反汇编输出，按 header 段偏移写最小解析器（读 functionCount 与 FunctionHeader 表）恢复指令流；若指令流明显错位，说明版本表不对，换 hermesc 重新生成对照。

### Step 3 构造可控崩溃与信息泄露

**目的**：把"能崩"变成"崩在可控地址"，并拿到一个堆或代码地址。

**命令**：`gdb -q --args ./hermes -exec poc.js`，在崩溃后 `p/x $pc`、`info registers`、`x/16gx $rsp`，同时用 `vmmap` 看 libhermes 基址。

**失败分支**：若崩溃 PC 是野指针，先用同尺寸对象堆喷（大量同长度数组或字符串）稳定布局；若完全没有泄漏，改用题目自带的打印函数或 `read64` 全局函数，先建立任意读再谈劫持。

### Step 4 建立 addrof/fakeobj 与任意读写

**目的**：把类型混淆固化成稳定原语，并验证读写确实落在目标地址上。

**命令**：在 JS 侧用 `Float64Array`/对象数组做位型读写，用 `python3 -c` 生成 tag 掩码常量，逐字节校验 `ArrayBuffer` backing store 指针。

**失败分支**：若原语只在 GC 前生效，用强引用数组钉住对象并在同一微任务内完成全部读写；若指针被压缩成 32 位，先泄漏 cage 基址再重算偏移；若 fakeobj 一取属性就崩，检查目标地址 8 字节对齐与首字段可读性。

### Step 5 劫持控制流并取 flag

**目的**：把任意写转成 PC 控制，执行 `system("/bin/sh")` 或直接读文件。

**命令**：覆写 `NativeFunction` 的函数指针为 `system`，把第一参数指向 `/bin/sh` 字符串后调用；或覆写 GOT 中 `free`/`puts` 后触发对应调用。

**失败分支**：若函数指针所在页只读，改走 `CodeBlock*` 伪造字节码；若代码页 W^X，先用任意读写改 `mprotect` 的 GOT 或走 ROP；若目标进程无 shell，直接调用题目提供的文件读取宿主函数。

## 常见变体与绕过

- **opcode 表重排**：作者打乱 enum 顺序或插入自定义指令，导致官方 hbcdump 反汇编全错；判据是用官方 hermesc 生成的同类 JS 反汇编后指令语义对不上。
- **版本号伪装**：header 的 `version` 改成官方值但 opcode 表是私货；判据是加载成功却在第一条自定义指令处跑飞。
- **校验和/长度校验**：加载前比对 `fileLength` 或 sourceHash；判据是手工改一个字节后报 "invalid bytecode"，去掉校验后同一文件正常执行。
- **NaN boxing 关闭（32 位/压缩指针构建）**：对象引用变 32 位偏移；判据是 `addrof` 结果高 32 位恒为 0 或 cage 基址常量。
- **BigInt 路径混淆**：`BigInt` 与 `String` 共用 `Primitive` 布局，改 kind 位可把字符串当 BigInt 读；判据是同一对象在两种内建下返回不同长度。
- **RegExp 回溯栈溢出**：正则编译出的字节码在回溯时压栈无上限；判据是构造灾难性回溯后 SP 落进堆区而非触发 RangeError。
- **String 外部化（external string）**：`StringPrimitive` 指向 native 缓冲区，释放后仍被 JS 引用；判据是 GC 后读该字符串得到堆元数据而非原内容。
- **JSI HostObject 属性拦截**：`get`/`set` 回调里直接操作 native 指针，参数校验缺失时可用 JS 值直接写 native 内存；判据是传 `Uint8Array` 与传数字行为不同。
- **GC 时机变体**：只在 `--gc-interval` 或大分配后触发；判据是同一 PoC 在小堆上不崩、在 64MB 堆上必崩。
- **Static Hermes typed/untyped 桥**：typed 函数被 untyped 调用时做隐式转换，转换点缺校验；判据是传 `undefined` 与传对象得到不同崩溃地址。

## 工具与脚本模板

- `hermesc -O -emit-binary -out out.hbc in.js`：编译 JS 到 HBC，`-O` 开优化，`-g` 保留 debug info。
- `hermesc -dump-bytecode in.js`：不落盘直接打印字节码，适合快速对照。
- `hbcdump -c -pretty x.hbc`：反汇编并格式化，`-c` 输出十六进制偏移，方便与崩溃 PC 对齐。
- `hdb`（Hermes Debugger）：在 JS 层下断点，配合 `-g` 编译可映射源码行。
- `gdb --args ./hermes -exec poc.js`：在 `Interpreter::interpret`、`JSObject::getNamedSlotValue` 下断看寄存器。
- `nm -C libhermes.so | grep hermes::vm`：确认符号与补丁函数，剥离时改用 `strings` 找版本串。
- `objdump -d --demangle libhermes.so`：反汇编 AOT 产物或宿主二进制，找调用约定与 gadget。
- `xxd -g1 -l 64 x.hbc`：核对 magic/version，避免版本错配白工。
- `git diff <tag>..HEAD -- lib/VM lib/BCGen`：一步定位题目补丁。
- `patchelf --set-interpreter` / `--replace-needed`：在容器里换 libc 或修 rpath。
- `qemu-aarch64 -L /usr/aarch64-linux-gnu ./hermes`：跑 Android/ARM 版 Hermes，配合 `gdb-multiarch` 远程调试。
- `python3 -m pip install pwntools`：写 payload 与位型转换，`p64/p32` 直接生成寄存器值。

```python
#!/usr/bin/env python3
# 依赖：pwntools。把 JS 侧泄漏的 8 字节按 Hermes NaN boxing 还原成对象地址。
from pwn import u64, p64

OBJ_TAG = 0xFFF1 << 48
MASK48 = (1 << 48) - 1

def leak_to_addr(leak: bytes) -> int:
    raw = u64(leak)
    tag = raw >> 48
    if tag not in (0xFFF1, 0xFFF2):        # 对象/字符串 tag，按版本核对
        raise ValueError(f"unexpected tag {tag:#x}")
    return raw & MASK48

def addr_to_bits(addr: int) -> bytes:
    return p64(OBJ_TAG | (addr & MASK48))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| hbcdump 输出的指令互相矛盾 | 用了错误版本的 opcode 表 | 换题目自带 hermesc，先对齐 version 再反汇编 |
| 明明越界写却不崩 | 写进了未使用的寄存器槽或 padding | 把索引推到 frameSize 之外，或写到相邻 frame 的 savedIP |
| addrof 结果每次不同 | 移动式 GC 搬走了对象 | 用全局数组钉住对象，在一次微任务内完成读写 |
| fakeobj 一读属性就 SIGSEGV | 目标地址首字段不是合法 hclass | 伪造对象放在可控内存，首 8 字节填一个已知 hclass 地址 |
| 改完 backing store 后 DataView 长度没变 | 只改了指针没改 byteLength | 同时覆写 `byteLength` 字段，或用超大 length 的视图 |
| 本地能打通远程崩 | 版本/编译选项不同（ASLR、优化级别） | 用同镜像的 Docker，确认 `-O` 与 `--gc-interval` 一致 |
| 拿到 PC 控制但没输出 | shell 的 stdin/stdout 未接管 | 改用 `system("cat /flag")` 或先 `dup2` 重定向 |

- 验证：`hbcdump -c` 能把崩溃 PC 对应的字节偏移反解成一条合法指令，才算真正定位到漏洞指令。
- 验证：`addrof` 连续两次（中间不触发 GC）返回同一地址，且该地址落在 `vmmap` 显示的 hermes 堆区，才算原语稳定。
- 验证：任意读能读出 `ArrayBuffer` 自身对象头里的 vtable/hclass 指针，且与 leak 一致，才算读写映射正确。
- 验证：覆写 `NativeFunction` 指针后，调用该函数时 `$pc` 等于写入值，才算控制流劫持成功。
- 验证：远程拿到的 flag 与本地复现一致，且进程退出码正常，才算整链闭环。

## 进阶方向

- 给 HBC 写一个独立解析器（只读 header 与 FunctionHeader），验证你在没有 hbcdump 的环境下仍能恢复指令流。
- 在开启指针压缩的 32 位 Hermes 构建上复现 addrof/fakeobj，量化 cage 泄漏对链长度的影响。
- 对比 GenGC 与 HadesGC 下的对象搬迁行为，测出同一 PoC 在两种 GC 下的稳定窗口。
- 研究 Static Hermes 的 typed 函数调用约定，找出 typed/untyped 边界上可被 JS 侧影响的参数类型。
- 构造一条不依赖 `NativeFunction` 的纯字节码劫持链（伪造 `CodeBlock*`），验证在函数指针不可写时是否仍能拿 PC。
- 用 ASAN 构建跑现有 CTF 题集，统计"HBC 校验缺失"与"内建快路径缺失"两类 bug 的比例。
- 把 React Native 的 JSI host function 表导出成符号清单，评估在真实 App 里定位可写函数指针的难度。

## 参考来源

- facebook/hermes 仓库（字节码格式与 VM 实现）：https://github.com/facebook/hermes （访问于 2026-12-13）
- Hermes Bytecode 格式文档：https://github.com/facebook/hermes/blob/main/doc/BytecodeFormat.md （访问于 2026-12-13）
- Hermes 特性与设计说明：https://github.com/facebook/hermes/blob/main/doc/Features.md （访问于 2026-12-13）
- hbcdump 工具源码目录：https://github.com/facebook/hermes/tree/main/tools/hbcdump （访问于 2026-12-13）
- React Native Hermes 使用文档：https://reactnative.dev/docs/hermes （访问于 2026-12-13）
- React Native 仓库（JSI 与宿主函数）：https://github.com/facebook/react-native （访问于 2026-12-13）
- GDB 官方文档（断点与内存检查）：https://sourceware.org/gdb/current/onlinedocs/gdb.html （访问于 2026-12-13）
- pwntools 文档（payload 构造）：https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
