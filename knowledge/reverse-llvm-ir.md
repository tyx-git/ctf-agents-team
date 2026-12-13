---
title: "CTF Reverse - LLVM IR 与 bitcode 逆向"
categories: ["reverse"]
topics:
  - "LLVM IR 语法、类型系统与 SSA 形式"
  - "bitcode 反序列化与工具链版本兼容"
  - "从 IR 还原源码逻辑（phi/switch/gep）"
  - "OLLVM 控制流平坦化与虚假控制流"
  - "bitcode 内嵌、LTO 与多模块链接"
  - "IR 级自动化分析与符号执行"
signals:
  - "文件前 4 字节为 42 43 C0 DE（bitcode magic BC C0 DE）"
  - "文件前 4 字节为 DE C0 17 0B（bitcode wrapper magic 0x0B17C0DE）"
  - "文本以 '; ModuleID = ' 或 'target triple = ' 开头"
  - "出现 define i32 @main(、%1 = alloca、br label %、switch i32"
  - "出现 !llvm.module.flags、!llvm.ident、source_filename ="
  - "出现 @llvm.memcpy、@llvm.smax.i32、@llvm.fshl.i32 等 intrinsic"
  - "优化后密集出现 phi i32、getelementptr inbounds、icmp eq、select i1"
  - "二进制节区含 .llvmbc 或 __LLVM，或出现 OLLVM 的 while(1)+switch 分发器"
load_when: "拿到 .bc/.ll 文件或内嵌 bitcode 的二进制，需要读懂 IR、还原被优化/混淆的逻辑时加载本文"
---

# CTF Reverse - LLVM IR 与 bitcode 逆向

> **适用版本**：LLVM 12–20 的 IR 与 bitcode；OLLVM 各分支（obfuscator-llvm 3.6/4.0/8.0 派生）；clang `-flto` 与 `-emit-llvm`；Ghidra 11.x
> **最后更新**：2026-12-13
> **覆盖**：IR 语法速读、bitcode 反序列化、版本兼容、逻辑还原、OLLVM 去混淆、内嵌 bitcode 提取
> **参考**：LLVM Language Reference、LLVM 工具链文档、obfuscator-llvm、Triton、angr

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

- 看到文件前 4 字节 `42 43 C0 DE` → 是原始 bitcode（magic `BC C0 DE`），可以直接交给 `llvm-dis`；注意它可能只是 wrapper 的负载，先看前 4 字节再决定。
- 看到文件前 4 字节 `DE C0 17 0B` → 是 bitcode wrapper（magic `0x0B17C0DE`），后面紧跟版本与偏移字段，需要跳过 wrapper 头才是真正的 bitcode。
- 看到文本开头是 `; ModuleID = 'x.c'` 并有 `target triple = "x86_64-unknown-linux-gnu"` → 已经是 `.ll` 文本 IR，跳过反序列化，直接进优化与阅读。
- 看到 `define i32 @main(i32 %0, ptr %1)` → 是 `-O0` 产出的 IR，变量以 `%0/%1` 编号、`alloca` 满天飞，可读性差但结构最接近源码。
- 看到大量 `phi i32` 与 `br i1 %cond, label %a, label %b` → 是 `-O2` 及以上的 SSA 形态，源码里的局部变量已被提升为 SSA 值，循环表现为 phi + 回边。
- 看到 `switch i32 %state, label %default [ i32 1, label %b1 ... ]` 且每个 case 末尾 `br label %dispatch` → OLLVM 的 `-fla` 控制流平坦化，所有真实基本块被塞进一个主分发器。
- 看到 `icmp` 后面跟恒真/恒假比较（如 `icmp eq i32 %x, 0` 后紧跟 `and i32 %x, -2`）→ 是 `-bcf` 虚假控制流，不透明谓词依赖的变量实际恒定。
- 看到 `@llvm.memcpy`、`@llvm.memset`、`@llvm.smax.i32` 等 `@llvm.*` 调用 → 是 intrinsic，语义固定且有官方文档，可直接当已知函数读。
- 看到 ELF/PE 的 `.llvmbc`、`.llvm.lto` 或 Mach-O 的 `__LLVM,__bitcode` 节 → 二进制里内嵌了 bitcode（通常为 LTO 准备），提取出来往往能恢复接近源码的信息。
- 看到函数名形如 `_ZN4core3fmt...` 或 `$s...` → 来自 Rust/Swift 前端，mangling 规则不同，但 IR 层与 C 完全同构，照常分析。
- 看到 `<4 x i32>`、`shufflevector`、`extractelement` → 代码被向量化（`-O3`/`-mavx2`），逐元素逻辑被折叠成 SIMD，需要按 lane 展开理解。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 纯 .bc 文件 | magic `BC C0 DE` | `llvm-dis` 转 .ll 后阅读 |
| wrapper 包装 | magic `0x0B17C0DE` | 跳过头部（通常 20 字节）再反序列化 |
| 内嵌 bitcode | 存在 `.llvmbc` 节 | `objcopy --dump-section` 导出 |
| OLLVM fla | 单一 switch 分发器 + 状态变量 | 建状态映射表后按块拼接 |
| OLLVM bcf | 恒真谓词 + 无效基本块 | `sccp`/`instcombine` 先跑一轮 |
| 版本不兼容 | `Invalid bitcode signature`/`Unknown attribute` | 换匹配大版本的 llvm-dis |

补测清单（按序，命中即停）：先 `xxd -l 16` 看 magic；再 `file` 与 `strings | head` 判断是否文本 IR；接着 `llvm-dis --version` 与文件里 `!llvm.ident` 的 clang 版本比对；然后 `opt -passes=verify` 确认 IR 合法；最后才决定是否上混淆还原。

## 核心知识点

### IR 文本骨架与 SSA

- 一个 module 由 `source_filename`、`target datalayout`、`target triple`、全局变量（`@g = global`）、函数定义（`define`）、函数声明（`declare`）、属性组（`attributes #0`）、元数据（`!0 = !{...}`）组成。
- `target datalayout` 决定指针宽度与对齐（如 `e-m:e-p270:32:32-p271:32:32`），`p270:32:32` 表示地址空间 270 的指针是 32 位；做题时按它判断 32/64 位与对齐。
- 函数体由基本块组成，块以 `label:` 开头、以终结指令（`ret`/`br`/`switch`/`unreachable`/`invoke`）结尾；块内是 SSA 赋值。
- 每个值只赋值一次，临时值编号 `%0`、`%1`…（`-O0` 时）或具名 `%name`；跨块传递靠 `phi`，它列出「来自哪个前驱块、取值是什么」。
- `alloca` 在栈上分配，`-O0` 时为每个局部变量开一个 alloca 并用 `load`/`store` 读写；`mem2reg` 之后这些全变成 SSA 值。
- 全局变量用 `@` 前缀，`@str = private unnamed_addr constant [6 x i8] c"flag\00"` 是字符串常量的典型形态，`c"..."` 里是转义字节。
- 结构体类型 `{ i32, [16 x i8] }` 与数组 `[N x T]` 不同：前者用 `getelementptr` + 字段索引访问，后者用元素索引。
- 元数据 `!llvm.module.flags` 记录 `wchar_size`、`PIC Level`、`uwtable` 等；`!llvm.ident` 里是 clang 版本串，是判断工具链版本的第一手证据。
- 属性 `noundef`、`signext`、`zeroext`、`nocapture`、`inbounds` 是优化提示，不影响语义但能反推源码里的类型与 `const`。
- 调试信息存在时会有 `!dbg !12` 与 `!DILocalVariable(name: "key"...)`，直接泄露变量名与行号，优先级最高。

```llvm
define i32 @check(i8* %0) {
entry:
  %2 = alloca i32
  store i32 0, i32* %2
  %3 = load i8, i8* %0
  %4 = icmp eq i8 %3, 102          ; 'f'
  br i1 %4, label %ok, label %bad
ok:
  store i32 1, i32* %2
  br label %bad
bad:
  %5 = load i32, i32* %2
  ret i32 %5
}
```

### 类型与指令速读

- 整数类型 `i1`/`i8`/`i16`/`i32`/`i64`/`i128`，`i1` 就是布尔；浮点 `half`/`float`/`double`/`fp128`（x86 上 `x86_fp80`）。
- 指针在 LLVM 15 之后用不透明指针 `ptr`，之前是 `i8*`/`i32*`；同一份源码在不同版本产出的 IR 文本差异主要在这里。
- `getelementptr`（gep）只做地址计算不做访存：`getelementptr inbounds %struct.S, %struct.S* %p, i32 0, i32 2` 表示「第 0 个 S 的第 2 个字段」，索引序列的第一项几乎总是 0。
- `load`/`store` 才真正访存，`volatile` 修饰表示不可优化（常见于 MMIO 与 `sig_atomic_t`）。
- `icmp` 产生 `i1`，谓词有 `eq/ne/slt/ult/sgt/ugt/sle/ule/...`；`fcmp` 用 `oeq/olt/...`，浮点比较的 `o`/`u` 前缀决定 NaN 行为。
- `select i1 %c, i32 %a, i32 %b` 是无分支的三目运算，`-O2` 会把简单 if 折成 select；逆向时要还原成 `c ? a : b`。
- `phi` 只在块首出现，必须与 `br` 的前驱一一对应；把 phi 展开成「按前驱赋值的临时变量」是反编译的第一步。
- 位运算 `shl/lshr/ashr/and/or/xor` 与常量组合常构成哈希/校验，`ashr` 是算术右移（保符号），`lshr` 是逻辑右移。
- `zext/sext/trunc/bitcast/ptrtoint/inttoptr` 是类型转换；`sext` 出现说明源码里有有符号窄类型参与宽运算。
- `call`/`invoke`/`callbr` 三种调用；`invoke` 出现在有异常处理的代码里（C++），会带 `normal`/`unwind` 两个后继。
- `switch` 的 case 列表在 IR 里是显式的 `[ i32 1, label %b1 ]`，非常适合做状态机还原。

| 源码结构 | IR 典型形态 | 还原要点 |
| --- | --- | --- |
| if/else | `icmp` + `br i1` + 两个块 + `phi` | 合并块时看 phi 的前驱 |
| 循环 | 回边 `br label %header` + `phi` 计数 | phi 的初值来自 preheader |
| switch | `switch i32 %x, label %def [ ... ]` | case 值直接可读 |
| 数组索引 | `getelementptr inbounds [N x T], ptr %a, i64 0, i64 %i` | 第二索引是元素下标 |
| 结构体字段 | `getelementptr inbounds %struct.S, ptr %p, i32 0, i32 3` | 最后一项是字段号 |
| 字符串比较 | `@str` 常量 + `@strcmp`/`memcmp` | 常量内容即期望值 |

### 工具链与版本兼容

- `llvm-dis x.bc -o x.ll` 反序列化，`llvm-as x.ll -o x.bc` 反向；两者版本必须 ≥ 生成该 bitcode 的 LLVM 版本。
- bitcode 是向后兼容而非向前兼容：新 llvm-dis 能读旧 bitcode，旧版读新 bitcode 会报 `Invalid bitcode signature` 或 `Unknown attribute kind`。
- 版本对不上时，看 `!llvm.ident` 里的 `clang version 17.0.6` 直接装对应版本，或 `pip install llvmlite`（自带匹配的 LLVM）做程序化解析。
- `opt -passes=verify` 先验证 IR 合法性；手工改过 IR 后必须跑一次，否则后续 pass 会崩。
- `opt -passes=mem2reg` 把 alloca 提升为 SSA，`-passes=instcombine` 折叠常量与代数恒等式，`-passes=simplifycfg` 删死块，三者是「读得懂」的最小流水线。
- `-passes=sccp` 做稀疏条件常量传播，能把不透明谓词里的常量分支直接折掉，是去 OLLVM 的第一步。
- `-passes=gvn` 消除重复计算，`-passes=dce` 删无用指令，`-passes=adce` 更激进（会删掉只影响死值的分支）。
- `llc x.ll -o x.s` 生成汇编，用于把 IR 与二进制对照；`llvm-objdump -d` 反汇编目标文件。
- `llvm-bcanalyzer -dump x.bc` 不反序列化就能看块结构，适合处理超大或损坏的 bitcode。
- `clang -O0 -S -emit-llvm x.c -o x.ll` 是最快的「源码→IR」对照手段，做题时可用它复现同版本的行为。

```bash
llvm-dis chall.bc -o chall.ll
opt -passes='mem2reg,instcombine,simplifycfg,sccp,dce' chall.ll -S -o clean.ll
opt -passes='print<loops>' clean.ll 2>&1 | head        # 看循环结构
llc clean.ll -o clean.s && grep -n "call" clean.s | head
```

### 从 IR 还原源码逻辑

- 先按「块 → 区域」重建控制流：`br` 的 target 决定后继，回边（后继地址小于当前块）即循环体，循环头部的 phi 就是归纳变量。
- `phi` 的每个入参对应一条前驱路径；把「前驱块 → 入参值」列成表，就能还原 `if/else` 汇合点的变量取值。
- `switch` 直接给出 case 常量与目标块，配合每个 case 末尾的 `br` 可还原状态机；这是去平坦化的核心抓手。
- `getelementptr` 的常量索引序列就是结构体偏移，配合 `load` 宽度可推出字段类型；题目若给 `struct` 定义，可直接对上。
- 字符串常量在 `@.str` 里，`c"flag{...}\00"` 就是明文；被加密的字符串会表现为「全局数组 + 循环解密 + 栈上拼接」，此时要看解密循环的密钥与运算。
- 校验函数典型形态：循环遍历输入 → 每轮 `xor`/`mul`/`add` 常量 → 与全局期望数组 `icmp` → 汇总 `and` 后 `ret`。
- 若比较发生在 `memcmp`/`strcmp`，期望值就是 `@.str` 的内容；若比较被内联，期望值会变成一连串 `icmp` + `and`。
- 浮点校验要注意 `fcmp oeq` 与 `fabs`（`@llvm.fabs`）的组合，常见于「近似相等」判题。
- 调用 `@llvm.memcpy` 且长度为常量时，等价于结构体赋值或字符串拷贝，可据此识别「把期望值搬到栈上再比较」的写法。
- 有调试信息时直接读 `!DILocalVariable` 与 `!DILocation`，变量名和行号能省掉大半推理。

### OLLVM 控制流平坦化与去混淆

- `-fla` 把函数切成真实块（relevant）、分发块（dispatcher）、返回块，用一个 `switch` 按状态变量跳转，真实块执行完写新状态再 `br` 回分发块。
- 状态变量通常是函数入口的 `alloca`，初值是一个大常量（如 `0x8F3A21C4`），每个真实块把它改成另一个常量，形成状态图。
- 去平坦化流程：① 找分发块（唯一被大量块指向、内含 switch）→ ② 建「状态常量 → 块」映射 → ③ 从入口状态沿映射串联真实块 → ④ 删掉分发逻辑重写 CFG。
- 真实块与分发块的区别很稳定：真实块里有实质运算与内存访问，分发块只有 `load` + `switch` + `br`。
- `-bcf` 插入不透明谓词：典型是 `(x*(x+1)) % 2 == 0` 恒真，或 `y = x | 1; y*y % 2 == 1`；先把谓词表达式单独抄出来验证恒定性。
- `-sub` 做指令替换，把 `a + b` 变成 `a - (-b)`、把 `xor` 拆成 `(a|b)-(a&b)` 之类，产生大量等价但冗长的表达式。
- 混合布尔算术（MBA）是 `-sub` 的强化版，反混淆可用「采样求值 + 线性回归」：对表达式在随机输入上求值，拟合出等价的简单形式。
- `sccp` 能解决一部分 bcf（当谓词依赖的变量在编译期可确定），但对运行时输入的谓词无效，需要符号执行或人工化简。
- 去混淆后一定要 `opt -passes=verify` 并回编译验证行为一致，否则可能改错语义。
- 若混淆强度很高，退一步只做「常量提取」：把每个真实块里的 `icmp` 常量与全局数组 dump 出来，往往已足够还原校验算法。

```python
# deflat.py —— 从 .ll 文本里提取 fla 的状态映射（正则版，够用即可）
# 依赖：仅标准库；输入为 llvm-dis 之后的 .ll
import re, sys
src = open(sys.argv[1]).read()
blocks = re.split(r'\n(?=[\w.$]+:\s*\n)', src)
state = {}
for b in blocks:
    m = re.match(r'([\w.$]+):', b)
    if not m:
        continue
    lbl = m.group(1)
    # 形如: store i32 123456, i32* %state
    for s in re.findall(r'store i32 (-?\d+), i32\* %[\w.]+', b):
        state.setdefault(int(s), []).append(lbl)
for k in sorted(state):
    print('%10d -> %s' % (k, ','.join(state[k])))
```

### 内嵌 bitcode、LTO 与多模块

- `clang -flto` 会把 bitcode 嵌进目标文件的 `.llvmbc` 节（ELF）或 `__LLVM,__bitcode`（Mach-O），链接时才编译成机器码。
- 提取：`objcopy --dump-section .llvmbc=out.bc app`（ELF）、`llvm-objcopy --dump-section`；Mach-O 用 `otool -l` 找 section 偏移。
- LTO 之前的 bitcode 保留了完整类型与函数名，等价于「带符号的源码级中间表示」，是逆向的最高起点。
- 多模块用 `llvm-link a.bc b.bc -o all.bc` 合并；`llvm-lto2` 可做跨模块优化，`llvm-ar` 打包的 `.a` 里可能全是 bitcode。
- fat bitcode（`-fembed-bitcode-marker` 之外的真 fat）在 wrapper 里记录多个架构的偏移，按 wrapper 头逐个取。
- ThinLTO 的索引（`.llvm.lto` 节）只含摘要，不含完整函数体，价值低于 full LTO 的 `.llvmbc`。
- ICU/WebAssembly 场景下 `.wasm` 可能带 `llvm.*` 自定义段，同样可以用 `llvm-dis` 处理其中的 bitcode。
- 用 `llvm-bcanalyzer -dump` 可以不解码就确认 bitcode 是否完整（看是否有 `MODULE_BLOCK` 与 `FUNCTION_BLOCK`）。

### IR 级自动化分析

- `llvmlite` 提供 Python 绑定的 IR 构建与解析，可在脚本里遍历指令、改 CFG、再写回 `.ll`。
- `Triton` 与 `angr` 支持从 IR 层做符号执行；把 bitcode 编成共享库后用 `angr` 的 `SimProcedure` 替换输入，能直接搜出满足校验的输入。
- `remill`/`McSema` 方向相反：把机器码提升为 LLVM IR，用于在 IR 层做统一的反混淆与符号执行。
- 静态切片：以 `icmp` 的结果为汇点，反向收集影响它的指令，能快速剥离无关的分发逻辑。
- 常量折叠脚本：把所有 `icmp` 与 `icmp` 前的算术链求值，直接得到「输入第 i 字节应等于 X」的约束表。
- 用 `opt -passes=print<...>` 系列 pass 输出分析结果（循环、支配树、别名），比肉眼读 IR 更可靠。
- 把 IR 编译回可执行文件（`clang clean.ll -o clean`）后接 `ltrace`/`gdb`，可用动态手段验证静态结论。

## 攻击链与解题流程

### Step 1 判定输入形态

**目的**：确定是原始 bitcode、wrapper、文本 IR 还是二进制里内嵌的节。
**命令**：`xxd -l 16 target; file target; readelf -S target 2>/dev/null | grep -i llvm`
**失败分支**：magic 既不是 `BC C0 DE` 也不是 `0x0B17C0DE`，但 `strings` 里出现 `!llvm.module.flags` 时，说明是文本 IR 被改了扩展名，直接按 `.ll` 处理；若在二进制里，则用 `objcopy --dump-section` 逐节尝试。

### Step 2 反序列化为可读 IR

**目的**：拿到能编辑、能跑 pass 的 `.ll`。
**命令**：`llvm-dis chall.bc -o chall.ll`（wrapper 先按头长度截断）
**失败分支**：报 `Invalid bitcode signature` 时先确认没有多读 wrapper 头；报 `Unknown attribute kind` 说明版本太旧，装对应 clang 版本的 llvm-dis，或改用 `llvmlite` 的 `parse_bitcode`。

### Step 3 规整 IR

**目的**：把 `-O0` 或混淆后的 IR 降到可读形态。
**命令**：`opt -passes='mem2reg,instcombine,simplifycfg,sccp,dce,adce' chall.ll -S -o clean.ll`
**失败分支**：跑 pass 后函数语义变化（回编译行为不一致）时，逐 pass 二分，定位是哪一个 pass 在畸形 IR 上出错；若 `sccp` 无效说明混淆依赖运行时值，转 Step 4 的手工状态图。

### Step 4 去平坦化与去虚假控制流

**目的**：恢复原始控制流，让校验循环显形。
**命令**：`python deflat.py clean.ll > states.txt`，再按状态表手工或脚本重排块；bcf 用 `opt -passes='sccp,instcombine,simplifycfg'` 先折一轮。
**失败分支**：状态变量被加密（每次写状态前先 `xor` 一个常量）时，跟踪 `store` 前的算术链还原真实常量；若分发器多层嵌套（fla + bcf 叠加），先剥 bcf 再剥 fla，顺序反了会陷入死循环。

### Step 5 还原算法并求解

**目的**：把 IR 里的校验逻辑翻译成可执行脚本或约束求解。
**命令**：写 `solve.py` 复现 `icmp`/`memcmp` 的期望值；或把 `clean.ll` 交给 angr：`p = angr.Project('clean.so'); p.factory.call_state(addr, ...)`。
**失败分支**：约束非线性（乘法、取模）导致符号执行爆炸时，改为「逐字节爆破 + 已知前缀」策略；若校验依赖全局状态（多次调用累积），则先静态还原状态机再用 SMT 手工建模。

## 常见变体与绕过

- **OLLVM fla**：单 switch 分发器 + 状态常量；判据是函数入口有一个被反复 `store` 的 `alloca`，且块数远多于源码逻辑所需。
- **OLLVM bcf**：恒真谓词分叉；判据是 `icmp` 的两个操作数来自同一变量的不同位运算，且其中一个分支不含实质代码。
- **指令替换（-sub / MBA）**：`add` 变 `sub`、`xor` 变 `or/and` 组合；判据是同一表达式在 IR 里出现大量等价但更长的形式，`instcombine` 折不动。
- **字符串加密**：全局 `[N x i8]` 数组 + 循环 XOR 解密；判据是 `@.str` 内容不可打印，且解密循环的密钥是常量。
- **间接调用**：函数指针数组 + `call` 间接；判据是 `call` 的操作数来自 `getelementptr`/`load` 而非直接函数名。
- **LTO 全内联**：所有函数被塞进 `main`；判据是 `main` 体积极大、`declare` 里几乎没有业务函数。
- **wrapper 格式**：文件头多一层元数据；判据是 magic 为 `0x0B17C0DE` 且第 8 字节起有偏移字段。
- **版本不兼容**：新 bitcode + 旧工具链；判据是 `llvm-dis` 报未知属性/记录类型，而 `!llvm.ident` 显示更高版本。
- **Rust/Swift 前端**：mangling 与 panic 路径多；判据是 `_ZN...17h...E` 或 `$s...` 符号，且大量 `panic`/`unwrap` 分支。
- **向量化**：`<4 x i32>` 与 `shufflevector`；判据是标量循环变成定长 SIMD，逐 lane 展开后与原逻辑等价。

## 工具与脚本模板

- `llvm-dis x.bc -o x.ll`：bitcode → 文本，第一步必跑。
- `llvm-as x.ll -o x.bc`：文本 → bitcode，用于回编译验证。
- `opt -passes=...`：规整与去混淆的主力，`-S` 输出文本。
- `llc x.ll -o x.s`：IR → 汇编，用于与二进制对照。
- `llvm-bcanalyzer -dump x.bc`：不解码看 bitcode 块结构，适合损坏样本。
- `llvm-link a.bc b.bc -o all.bc`：多模块合并，LTO 场景常用。
- `llvm-objcopy` / `objcopy --dump-section .llvmbc=out.bc`：从 ELF 提取内嵌 bitcode。
- `clang -O0 -S -emit-llvm`：生成对照 IR，用于确认某段源码会变成什么形态。
- `llvmlite`（Python）：程序化遍历/修改 IR，适合批量处理。
- `angr`：IR/二进制符号执行，带 `claripy` 求解。
- `Triton`：指令级符号执行，适合 hand-rolled 约束求解。
- `remill` / `McSema`：机器码提升到 LLVM IR，混合同一层分析。
- `Ghidra` / `IDA`：无 IR 时的兜底，配合 `llvm-objdump` 交叉验证。

```python
# consts.py —— 抽取所有 icmp 的常量比较，快速还原期望值（依赖 llvmlite）
# pip install llvmlite
from llvmlite import binding as llvm

llvm.initialize()
mod = llvm.parse_bitcode(open('chall.bc', 'rb').read())
for f in mod.functions:
    for bb in f.blocks:
        for ins in bb.instructions:
            if ins.opcode == 'icmp':
                ops = list(ins.operands)
                consts = [o for o in ops if getattr(o, 'is_constant', False)]
                if consts:
                    print('%-24s %s' % (f.name, ' | '.join(str(c) for c in consts)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `Invalid bitcode signature` | 读到的是 wrapper 头或截断文件 | 按 wrapper 头长度跳过，或检查文件是否被截断 |
| `Unknown attribute kind` | 工具链版本低于生成版本 | 换匹配版本，或用 llvmlite |
| `opt` 跑完行为变了 | 手工改过 IR 且未 verify | 先 `-passes=verify`，再逐 pass 二分 |
| 去平坦化后缺块 | 状态变量经加密/多次写入 | 追踪 `store` 前的算术链，按真实常量建映射 |
| phi 还原出错 | 忽略前驱块的对应关系 | 按 `br` 的 target 建立前驱表再读 phi |
| 字符串是乱码 | 代码里做了运行时解密 | 找解密循环与密钥，静态执行一遍 |
| angr 求解超时 | 乘法/取模导致路径爆炸 | 改逐字节爆破或手工建模约束 |
| 把 `select` 当分支 | select 无控制流 | 直接还原为三目表达式 |

- 验证：`llvm-dis` 输出的 `.ll` 能被 `llvm-as` 原样编回，才算反序列化无损。
- 验证：去混淆后的 IR `-passes=verify` 通过，且回编译后对同一输入输出一致，才算语义保持。
- 验证：还原出的常量表长度与校验循环次数相等，才算期望值提取正确。
- 验证：用求解结果跑原程序返回成功，才算约束建模正确。
- 验证：`objcopy` 导出的 `.llvmbc` 能被 `llvm-bcanalyzer -dump` 识别出 `MODULE_BLOCK`，才算提取完整。

## 进阶方向

- 写一个通用 fla 还原器：不依赖固定状态初值，用支配树找分发块、用「状态常量 → 目标块」建图，再在真实样本集上测准确率。
- 用 Triton 做 MBA 化简：对表达式采样求值后线性拟合，验证能否把 `-sub` 生成的冗长式还原成单个 `xor`。
- 研究不同 LLVM 大版本间 bitcode 的 record 差异，建立一个「版本 → 可解析性」矩阵，指导样本选择。
- 把 `.llvmbc` 提取 + LTO 还原做成流水线，评估「从发行二进制恢复近似源码」的信息量上限。
- 对向量化 IR 做 lane 展开：写脚本把 `<4 x i32>` 运算降为标量序列，验证与原始循环等价。
- 探索 IR 层的污点分析：从 `scanf`/`read` 的返回值出发，标记所有受影响的值，自动定位校验汇点。
- 对比 OLLVM 各分支（3.6/4.0/8.0/商用版）的 fla 实现差异，找出状态图恢复的通用不变量。

## 参考来源

- LLVM Language Reference Manual：https://llvm.org/docs/LangRef.html （访问于 2026-12-13）
- LLVM 优化 pass 列表：https://llvm.org/docs/Passes.html （访问于 2026-12-13）
- llvm-dis 命令手册：https://llvm.org/docs/CommandGuide/llvm-dis.html （访问于 2026-12-13）
- LLVM 项目仓库：https://github.com/llvm/llvm-project （访问于 2026-12-13）
- obfuscator-llvm（OLLVM 原始实现）：https://github.com/obfuscator-llvm/obfuscator （访问于 2026-12-13）
- angr：https://github.com/angr/angr （访问于 2026-12-13）
- Triton：https://github.com/JonathanSalwan/Triton （访问于 2026-12-13）
- remill（机器码提升到 LLVM IR）：https://github.com/lifting-bits/remill （访问于 2026-12-13）
