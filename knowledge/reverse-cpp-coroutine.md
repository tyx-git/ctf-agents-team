---
title: CTF Reverse - C++20 协程与模板展开
categories: ["reverse"]
topics:
  - C++20
  - 协程
  - 模板实例化
  - 编译器产物
  - 异常表
signals:
  - 符号里出现 `.resume`/`.destroy` 或 `[clone .resume]`
  - 二进制含 `coroutine_handle`、`promise_type`、`co_await` 相关符号
  - 大量形如 `operator new(unsigned long)` 的小额堆分配
  - 同一模板函数存在多份仅类型参数不同的实例
  - DWARF 中协程函数带帧指针与挂起点描述
  - "`.gcc_except_table` 中出现协程清理区间"
  - frame 首部连续存放两个函数指针与一个整数索引
load_when: "加载本文的条件：遇到 C++20 写成的 crackme 且控制流被切成多段；反编译结果里函数入口先读偏移、再间接跳转；需要区分协程帧与普通堆对象；分析模板膨胀导致的重复校验逻辑；还原异步 IO 框架（asio/cppcoro）里的业务分支；GCC/Clang/MSVC 产物对不上时排查 ABI 差异"
---
# CTF Reverse - C++20 协程与模板展开

> **适用版本**：GCC 10+、Clang 14+、MSVC 19.28+（`/std:c++20`）至 2026 年的主流版本，Ghidra 11.x，LLVM 18。
> **最后更新**：2026-12-13
> **覆盖**：协程帧布局与 resume/destroy 契约、挂起点的状态机表示、模板实例化造成的代码膨胀、协程异常表、三大编译器的实现差异，以及从状态机还原业务校验的方法。
> **参考**：cppreference 协程条目、Itanium C++ ABI、LLVM Coroutines 文档、cppcoro 源码、C++ 标准草案。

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

协程逆向的入口不是「找到 main」，而是「找到帧」：帧里有 promise、参数、局部变量与恢复索引，业务逻辑散落在 resume 的各个 case 里。

- `nm -C ./chall | grep -E '\.resume|\.destroy|\[clone \.resume\]'`：协程辅助函数通常以 `.resume`/`.destroy` 结尾，是最直接的指纹。
- `strings -a ./chall | grep -E 'coroutine|promise_type|co_await|suspend'`：标准库与框架的符号名会残留，尤其未 strip 时。
- `readelf -sW ./chall | grep -c 'operator new'`：协程帧默认堆分配，若见大量小额 `operator new` 调用点，配合调用图可定位帧创建。
- `objdump -d --demangle ./chall | grep -E 'call.*resume'`：恢复点通过函数指针调用，`call *%rax` 前常有一条从帧首部取值的 `mov`。
- `nm -C ./chall | grep -E 'coroutine_handle<|coroutine_traits'`：模板类型出现在符号里，说明用了标准库协程设施而非手写帧。
- `readelf --debug-dump=info ./chall | grep -i coroutine`：DWARF 5 起可能带协程描述，`-g` 构建时可直接读挂起点。
- Ghidra 里看「函数开头读 `[rdi+8]` 后 `call` 该值」：帧首部的 resume 指针，是识别帧结构的第一块拼图。
- `strings -a ./chall | grep -E 'cppcoro|asio|folly|coro::'`：框架指纹决定帧布局与调度方式，先判框架再读代码。
- 同一函数出现多份、仅常量或类型不同：模板实例化，不是复制粘贴，需按调用点区分实例。
- `readelf -S ./chall | grep gcc_except`：协程里 `co_await` 可能抛异常，清理区间被登记到 LSDA，表体量是旁证。
- `nm -C ./chall | grep -E 'std::__n4861|_ZNSt'`：libstdc++ 内联命名空间版本能推断 GCC 版本，进而推断协程实现细节。
- `strings -a ./chall | grep -E 'suspend_always|suspend_never'`：优化会内联掉这些类型，残留字符串说明未 strip 或用了调试构建。
- `objdump -d ./chall | grep -c 'call.*__cxa_begin_catch'`：协程异常路径密度，配合 `unhandled_exception` 判断异常是否被业务利用。

**判读要点**

- `.resume` 后缀在不同编译器下形态不同（`.resume`、`[clone .resume]`、`_resume`），匹配要宽。
- 协程函数本体通常只做「分配帧 → 填 promise → 调 resume」，真正的逻辑在 resume 的 switch 里。
- 帧首部一般是 `resume_fn`、`destroy_fn` 两个指针加一个 `index`，顺序随 ABI 与优化级别变化，需实测。
- `initial_suspend` 返回 `suspend_always` 时协程创建后不执行，调用者必须先 resume；返回 `never` 则立即跑到第一个挂起点。
- 若二进制里没有堆分配却仍有 resume 指针，说明触发 HALO（heap allocation elision），帧在调用者栈上。
- 有 `promise_type::unhandled_exception` 符号说明协程内异常被 promise 捕获，异常路径可能藏成功分支。
- 帧分配若带对齐参数（`operator new(size, align_val_t)`），说明 promise 含 16 字节对齐成员，帧偏移会跳过 padding。
- 若 `destroy` 在正常退出路径上被调用两次，说明 final_suspend 的 awaiter 与调用者都尝试释放帧，是常见 UB 点。

**决策分支**

- 符号未 strip → 先按 `.resume`/`.destroy` 配对建表，再逐个看 switch。
- 全 stripped → 从 `operator new` 的返回地址与 `call *` 目标反推帧，或从 `__cxa_throw` 的 catch 区间定位。
- 看到 `cppcoro`/`asio` → 直接对照框架源码的帧与 awaiter 结构，省去猜布局。
- 看到大量模板实例 → 先按「同一算法不同常量」归类，只逆一个代表实例，再批量套用。
- 目标是 MSVC 产物 → 注意 `/await` 旧版语法与 `_Resume` 命名差异，符号前缀是 `?`。
- 看见 `co_await` 但没有任何堆分配 → 直接按 HALO 处理，在调用者栈上找帧，不要再搜 new。
- 同一函数被多处调用且行为不同 → 先怀疑模板实例，按调用点的类型参数分组后再逆。

**补测清单**

- `gdb` 在 resume 入口下断，`x/8gx $rdi` 读帧首部，确认指针与索引的位置。
- 构造两种输入，观察 index 序列是否在某个 case 分叉。
- `llvm-dwarfdump --debug-info` 找协程函数的 `DW_AT_linkage_name` 与挂起点。
- 用 `-O0` 与 `-O2` 各编译一次同源程序，比较 resume 的 switch 是否被内联/摊平。
- `readelf -r` 查 `.data.rel.ro` 中的函数指针表，确认 resume/destroy 是否被集中登记。
- 用 `g++ -fdump-tree-coro`/`clang++ -Xclang -ast-dump` 对同源样例观察展开形态。

## 核心知识点

### 协程的 ABI 契约：frame、promise、handle

编译器把协程函数改写成「分配帧 + 调 resume」的薄壳，帧里存放 promise 对象、形参、跨挂起点的局部变量与恢复索引。

- 帧（coroutine frame）由编译器生成的 `operator new` 分配，大小 = promise + 参数 + 局部变量 + 索引 + padding。
- `coroutine_handle<promise_type>` 本质是指向帧内 promise 子对象的指针，`from_promise` 靠固定偏移换算。
- 帧首部存放 `resume` 与 `destroy` 两个函数指针，handle 的 `resume()`/`destroy()` 就是经由它们间接调用。
- promise 对象由 `coroutine_traits<...>::promise_type` 决定类型，`get_return_object` 在协程启动前被调用。
- `initial_suspend`/`final_suspend` 决定创建后与结束前的挂起行为，返回 `suspend_always` 时调用者必须手动 resume。
- `return_value`/`return_void` 由 `co_return` 触发；`yield_value` 由 `co_yield` 触发，二者都经 promise 转发。
- `unhandled_exception` 捕获协程体异常，异常路径与正常路径共用同一个 resume 入口。
- 帧的生命周期由调用者或 `final_suspend` 的 awaiter 负责，`destroy` 会调用各局部变量的析构。
- `co_await` 表达式展开为 `await_ready`/`await_suspend`/`await_resume` 三次调用，挂起点在 `await_suspend` 返回 true 时成立。
- `operator co_await` 可为类型重载，展开后表现为一次虚调用或函数指针调用，不是固定样板。
- `coroutine_traits` 允许自定义返回类型，promise 类型可能来自第三方库而非 `std::`，符号里能看到完整路径。
- `get_return_object` 在帧分配后、初始挂起前执行，常被用来构造 RAII 包装，是调用者与协程的唯一交接点。

帧首部与 handle 的关系：

```c
// 典型帧布局（Clang/Itanium，偏移随版本与优化变化）
struct coro_frame {
    void *resume_fn;      // +0x00  恢复入口
    void *destroy_fn;     // +0x08  销毁入口
    int   index;          // +0x10  当前挂起点编号
    // promise 对象紧随其后（或按 ABI 在前，需实测）
    Promise promise;
    // 形参与跨挂起点局部变量
};
```

| handle 操作 | 实际动作 | 反汇编特征 |
| --- | --- | --- |
| `resume()` | `frame->resume_fn(frame)` | 读 `[rdi]` 后 `call rax` |
| `destroy()` | `frame->destroy_fn(frame)` | 读 `[rdi+8]` 后 `call rax` |
| `done()` | 读 index 与 final 标志 | 比较 `[rdi+0x10]` 常量 |
| `promise()` | 帧地址 + 固定偏移 | `lea rdi, [rdi+off]` |

### 挂起与恢复的状态机

每个挂起点在 resume 里对应一个 case，index 记录「上次停在哪」，恢复后从该点继续执行。

- resume 入口先读 index，再跳转到对应基本块；index 的初值由 `initial_suspend` 决定。
- 挂起前必须把 index 写成「下一个恢复点」，否则 resume 会重入错误的 case。
- `await_suspend` 返回 true 时控制权交还调用者，帧保持存活；返回 false 则继续同步执行。
- `await_ready` 为 true 时跳过挂起，路径上不出现 index 写入，容易被误判为「没有挂起点」。
- `final_suspend` 的 `suspend_always` 让帧停在结束态，`done()` 为真；`suspend_never` 则自动销毁。
- 对称转移（symmetric transfer）把 resume 调用尾调优化成 `jmp`，栈上不留额外帧，调试时表现为「调用者突然变了」。
- 生成器（`co_yield`）的 resume 每次只推进到下一个 yield，index 单调递增。
- 挂起点数量 = resume 中 case 数 = 帧里可恢复的局部变量组数，可用来核对源码规模。
- 优化后相邻 case 可能被合并（同一段代码再次挂起），此时 case 数少于源码 await 数。

resume 的典型分发形态：

```cpp
// resume 入口：先读 index，再跳到对应挂起点
void resume(coro_frame *f) {
    switch (f->index) {
    case 0:  goto START;      // 首次进入
    case 1:  goto AWAIT_IO;   // 第 1 个挂起点之后
    case 2:  goto FINISH;     // 最后一个挂起点之后
    }
START:
    f->index = 1;             // 先把「恢复点」写成 1
    if (!io_ready()) return;  // 挂起，控制权交还调用者
AWAIT_IO:
    f->index = 2;
    // 继续业务代码
FINISH:
    f->index = -1;
}
```

- 分发块的 index 写入发生在「调用可能挂起的操作之前」，顺序错了会导致重入时跳错 case。
- 若 case 块末尾出现 `ret` 而调用者仍持有 handle，说明该路径只挂起不销毁，帧仍有效。
- `goto` 在 O2 下常变成跳转表，把 case 值写成连续小数便于 Ghidra 识别。

### 模板实例化与代码膨胀

模板按类型/常量实例化，每个实例一份代码；协程模板再叠加帧布局差异，二进制里会出现成组的相似函数。

- 实例符号含完整类型参数，`check<int>` 与 `check<long>` 是两份独立代码，逻辑相同、常量不同。
- 常量模板参数（NTTP）直接编进指令，是识别「同一算法不同参数」变体的最佳线索。
- `COMDAT` 段让链接器去重相同实例，但不同编译单元仍可能各自保留一份，`nm` 里看似重复。
- 协程模板的帧大小随实例变化，resume 的偏移常量也不同，不能拿一个实例的偏移套另一个。
- 重度模板库（`std::variant`、`ranges`）会生成大量辅助函数，逆向时应只看「题目自己写的类型」实例。
- 内联会把小实例摊进调用者，符号消失但常量仍在，可按立即数搜索。
- `if constexpr` 分支在实例化时被裁掉，二进制里只保留命中分支，不能据此判断源码写了哪些分支。
- 显式实例化（`template class Foo<int>;`）会强制生成全部成员，体积显著增大，是出题人常用的混淆手法。
- 模板参数的常量会进入符号（如 `Foo<42>`），是提取「每关不同密钥」的最快路径；把实例名里的数字与代码中的立即数对齐即可。
- 重载决议在编译期完成，实例之间没有运行时分发，因此不存在 vtable，逐个实例独立逆即可。

### 协程的异常表与清理路径

`co_await`/`co_yield` 可能抛异常，编译器为 resume 的每个区间登记清理动作，形成协程特有的 landing pad。

- `.gcc_except_table` 的 LSDA 记录「某段指令抛异常时跳到哪个 cleanup」，协程的挂起点附近密集出现。
- 异常从协程体抛出时，先调用 `promise.unhandled_exception`，再走 `final_suspend` 或销毁帧。
- `co_await` 子表达式抛异常会在当前挂起点之前触发清理，恢复 index 可能尚未更新，调试时要看写入顺序。
- 若协程被 `noexcept` 包裹且有异常，行为是 `std::terminate`，二进制里表现为直接调 `abort`。
- 析构函数在异常路径上被调用，`destroy_fn` 与 LSDA 的 cleanup 可能重复清理，需分清谁负责。
- MSVC 用 SEH 表（`.pdata`/`.xdata`），与 Itanium 的 LSDA 结构不同，工具链要匹配。
- 优化可能把 cleanup 合并成共享块，反编译里出现「多个 catch 指向同一段」的形态。
- `__cxa_end_catch` 与 `__cxa_rethrow` 的配对出现说明协程内做了「捕获再抛出」的错误转换，业务判定可能在这层转换里。
- 若异常表的区间覆盖整个 resume 而无 cleanup 目标，说明用了 `-fno-exceptions` 的近似构建或异常被完全消除。

### GCC、Clang、MSVC 的实现差异

三大编译器都遵循 Itanium ABI 的协程扩展，但帧布局、符号命名、调试信息差异明显。

- Clang 生成 `.<name>.resume` / `.<name>.destroy`（或 `[clone .resume]` 形式），帧首部指针顺序稳定。
- GCC 的符号形态与 Clang 接近，但帧内 promise 与参数的相对位置可能不同，且更积极做 HALO。
- MSVC 使用 `?name@@...` 修饰与 `_Resume`/`_Destroy` 辅助函数，异常用 SEH，帧布局带额外对齐。
- `-fno-exceptions` 下没有 LSDA，协程清理只靠 destroy，逆向路径更直。
- `-fsanitize=address` 会给帧加红区，堆分配大小变大，可据此判断构建选项。
- C++20 前的 MSVC `/await` 与标准协程语义不同，`co_await` 的展开顺序有差异，遇老产物先确认标准版本。
- 调试信息里 Clang 会标 `DW_AT_coroutine` 相关属性（版本相关），GCC 则更多依赖 `DW_AT_location` 描述帧内变量。
- Clang 的帧内 promise 常放在偏移 0 之后，GCC 可能把形参排在 promise 前，跨编译器迁移脚本时必须重新测偏移。
- MSVC 的协程帧由 `_Resume` 与 `_Destroy` 两个 thunk 管理，thunk 里再调用户 promise，符号形态与 Itanium 系完全不同。
- ICC 与新版 MSVC 的 `/std:c++20` 组合可能出现混合异常模型，先看 `.pdata` 是否存在再决定读哪套表。

| 维度 | GCC | Clang | MSVC |
| --- | --- | --- | --- |
| 辅助符号 | `.resume`/`.destroy` 后缀 | `[clone .resume]` 形态 | `_Resume`/`_Destroy` thunk |
| 帧首部 | resume、destroy、index | 同左，偏移常一致 | thunk 指针 + 对齐填充 |
| 异常表 | LSDA | LSDA | SEH（`.pdata`/`.xdata`） |
| 堆消除 | 较积极（HALO） | 支持，条件严格 | 支持，依赖优化级别 |
| demangle | `c++filt` 即可 | 同左 | `undname`/`llvm-undname` |

### 从状态机还原业务逻辑

把 resume 的 switch 摊平后，每个 case 是「一段直线代码 + 一次 await」，业务校验通常落在某个 case 内。

- 先按 index 排序 case，得到执行顺序；顺序与源码中 await 的先后一致。
- 跨 case 的局部变量都在帧里，反编译时表现为 `frame+偏移`，给它们起名即可重建数据流。
- 校验点若在 `await_ready` 为 true 的分支，则不会挂起，容易漏看，需把两条路径都走一遍。
- `co_return` 前的比较通常是「最终判定」，成功/失败字符串的 xref 指向这里。
- 若校验依赖多次 resume 的累积状态（如逐字符比较），需按 index 序列模拟输入消费。
- 模板实例的常量差异（如比较的密钥）是变体题的核心，横向对比多个实例即可提取。
- 优化后 case 可能被重排，不能假设 index 递增对应源码顺序，需以数据流为准。
- 帧内变量偏移稳定，先在 gdb 里对同一地址打两次断记录值，再决定字段名，比读伪代码猜更快。
- 若校验发生在 `await_resume` 而非协程体，逻辑会挂在 awaiter 的代码里，不在 resume 的 switch 内。
- 帧里若出现指向帧自身的指针，说明是自引用协程（`co_await` 传入自身字段），移动帧会崩溃。

## 攻击链与解题流程

### Step 1：识别协程并配对 resume/destroy

**目的**：确认目标用了 C++20 协程，找出每一对 resume/destroy 及其对应帧。

**命令**：

```bash
nm -C --defined-only ./chall | grep -E '\.(resume|destroy)|\[clone \.resume\]'
objdump -d --demangle ./chall | grep -B4 'call.*\*' | head -40
```

**失败分支**：若符号全无，改从 `operator new` 的调用点入手，向前找「写入两个函数指针」的初始化序列。

### Step 2：读帧首部，确认布局

**目的**：确定 resume/destroy 指针与 index 的偏移，建立帧结构图。

**命令**：

```bash
gdb -q ./chall -ex 'b *0x<resume>' -ex 'run' -ex 'x/8gx $rdi' -ex 'info registers rdi'
```

**失败分支**：若 `$rdi` 不是帧地址（thiscall/成员函数），按调用约定改用 `$rcx`（MSVC）或 `[rsp+8]`。

### Step 3：恢复挂起点表

**目的**：把 resume 的 switch 每个 case 映射到「第几个挂起点」，形成状态序列。

**命令**：

```bash
objdump -d --start-address=0x<resume> --stop-address=0x<end> ./chall > resume.asm
# Ghidra: 对 index 变量执行 Switch 分析，确认 case 目标表
```

**失败分支**：若 switch 被摊平成比较链，按「cmp index, N；je target」逐条还原，顺序仍可从比较值读出。

### Step 4：提取校验逻辑与常量

**目的**：在某个 case 内定位比较/变换，提取密钥、长度与分支条件。

**命令**：

```bash
gdb -q ./chall -ex 'b *0x<check>' -ex 'run < input.bin' \
  -ex 'x/32bx $rsi' -ex 'x/s $rdi' -ex 'c'
```

**失败分支**：若输入在进入 resume 前已被 promise 预处理，改在 `get_return_object` 或 `await_suspend` 处下断。

### Step 5：复现并验证

**目的**：按状态序列与常量复刻算法，验证正确/错误输入的分支走向。

**命令**：

```bash
python3 solve.py --key <extracted> --len <n>
./chall < candidate.bin && echo OK
```

**失败分支**：若分支走向不符，检查 index 写入时机与 `await_ready` 短路路径，必要时用 `-O0` 版本对照。

### 步骤依赖与回退点

| 当前步骤 | 依赖上一步的产出 | 失败时的回退 |
| --- | --- | --- |
| Step 2 | Step 1 配对的 resume 符号 | 无符号则从 new 调用点反推 |
| Step 3 | Step 2 的 index 偏移 | switch 被摊平则按比较链还原 |
| Step 4 | Step 3 的状态序列 | 输入被预处理则回到入口 hook |
| Step 5 | Step 4 的常量与分支条件 | 时序不符则用 O0 构建对照 |

## 常见变体与绕过

- **生成器（`co_yield`）**：状态机单调推进；判据是 index 只增不减且每次产出后挂起，常见于逐字符校验。
- **对称转移**：resume 被尾调成 `jmp`；判据是 `call *` 后紧跟 `ret` 被消除、栈帧不增长。
- **HALO 优化**：帧不堆分配；判据是无 `operator new` 却有 resume 指针，帧地址落在调用者栈上。
- **协程 + 异常**：`unhandled_exception` 里藏判定；判据是 `__cxa_begin_catch` 后直接比较输入。
- **模板协程**：多实例、帧大小不同；判据是成组相似 resume 且常量各异。
- **手写帧（汇编/宏）**：无标准符号；判据是手工初始化的帧首部与自建 dispatch。
- **MSVC `/await` 旧语法**：与标准语义不同；判据是 `?name@@` 修饰与 `_Resume` 符号。
- **协程被内联**：resume 摊进调用者；判据是单个大函数含多个类似「读 index 跳转」的块。
- **第三方框架（cppcoro/asio）**：帧结构由框架定义；判据是框架符号与 awaiter 类型。
- **`-fno-exceptions` 构建**：无 LSDA；判据是 `.gcc_except_table` 缺失或极小。
- **协程嵌协程**：子协程帧挂在父帧里；判据是 `await_suspend` 内再次分配帧、resume 层层嵌套。
- **awaiter 带虚函数**：`operator co_await` 走 vtable；判据是 `.data.rel.ro` 中的 awaiter vtable 与间接调用。
- **帧池复用**：自定义 `operator new/delete` 复用帧内存；判据是 new 调用被替换为对象池取块、帧地址重复出现。

## 工具与脚本模板

| 工具 | 用途 | 关键用法 |
| --- | --- | --- |
| `nm`/`llvm-nm` | 列符号与配对 | `nm -C -S \| grep resume` |
| `objdump` | 反汇编 switch | `objdump -d --demangle` |
| `readelf` | 段/重定位/异常表 | `readelf -S -r -wf` |
| `llvm-dwarfdump` | 读协程调试信息 | `--debug-info --name=<fn>` |
| Ghidra | 反编译与 Switch 分析 | 手工修 index 类型 |
| `gdb` | 动态读帧 | `x/8gx $rdi` |
| `lldb` | 替代调试器 | `memory read -c8 $rdi` |
| Frida | 运行时 hook resume | `Interceptor.attach` |
| Binary Ninja | MLIL 看状态机 | 批量恢复 case |
| `c++filt` | demangle | `c++filt _Z...` |
| `perf` | 采样热点 resume | `perf record -g` |
| `compiler-explorer` | 本地对照构建 | 同源多编译器比较 |
| `llvm-objdump` | 统一反汇编 | `--demangle --disassemble` |
| `undname` | MSVC 符号还原 | `undname ?name@@...` |

批量配对 resume/destroy 的脚本（依赖 `nm`）：

```python
#!/usr/bin/env python3
# 依赖：binutils 的 nm；符号可以是 demangle 后的形式
import re, subprocess, sys

path = sys.argv[1]
out = subprocess.run(["nm", "-C", "--defined-only", path],
                     capture_output=True, text=True).stdout
frames = {}
for line in out.splitlines():
    parts = line.split(None, 2)
    if len(parts) < 3:
        continue
    name = parts[2]
    for kind in ("resume", "destroy"):
        if not re.search(rf"\.{kind}(\b|$)|\[clone \.{kind}\]", name):
            continue
        base = re.sub(rf"(\.{kind}|\[clone \.{kind}\])$", "", name)
        frames.setdefault(base, {})[kind] = name
for base in sorted(frames):
    pair = frames[base]
    print(f"{base}\n  resume : {pair.get('resume', '-')}\n  destroy: {pair.get('destroy', '-')}")
```

## 易错点与验证

| 现象 | 根因 | 纠正 |
| --- | --- | --- |
| 把 resume 当普通函数 | 只看入口未看帧首部 | 先读 `[rdi]`/`[rdi+8]` 再调用即为 resume |
| 断言帧首部偏移固定 | 编译器与优化级别不同 | 动态 dump 帧，按实测偏移建结构 |
| 找不到堆分配 | HALO 把帧放栈上 | 在调用者栈帧内搜索 resume 指针 |
| 漏掉不挂起的 await | `await_ready` 短路 | 两条路径都下断，比较 index 是否写入 |
| 用 O2 偏移套 O0 | 优化改变布局与 case 合并 | 同构建选项对照，不跨版本套用 |
| 模板实例混淆 | 多实例共享源码 | 按常量/类型分组，只逆代表实例 |
| 忽略 MSVC SEH | 只按 Itanium LSDA 读 | `.pdata`/`.xdata` 单独解析 |
| 把帧当普通对象 | 忽略首部两个函数指针 | 先验证 `[frame]` 可执行再定结构 |
| 在错误偏移找 index | 编译器把 promise 放前面 | 动态写一个哨兵值定位 index |

- 验证：gdb 读到的帧首部两个指针分别指向可执行的 resume/destroy 代码，才算布局正确。
- 验证：index 序列与源码 await 顺序在两种输入下都自洽，才算状态机还原成功。
- 验证：提取的常量能通过复刻脚本产出与目标相同的比较结果，才算常量正确。
- 验证：O0 与 O2 构建的分支走向一致，才算排除优化干扰。
- 验证：模板多个实例的差异仅体现在常量与类型宽度，才算归类正确。
- 验证：MSVC 产物的 `.pdata` 覆盖 resume 区间，才算异常模型判断正确。
- 验证：把帧首部两个指针改成空操作后程序行为可预测，才算确认二者职责。

## 进阶方向

- 研究 HALO 的判定条件与帧内联后的栈布局还原。
- 分析对称转移链路，重建协程间的调度图。
- 对 cppcoro/asio 的 awaiter 做批量结构恢复。
- 建立三编译器协程帧布局对照表，覆盖对齐与异常表差异。
- 探索模板膨胀的自动去重与「同算法不同常量」的聚类方法。
- 研究协程与 sanitizer 共存时的红区与帧布局扰动。
- 分析自引用协程（帧内指针）在移动/复制后的失效条件，构造修复补丁。
- 对比 C++23/C++26 新协程设施（`generator`、`task`）的产物形态差异。

## 参考来源

- cppreference 协程：https://en.cppreference.com/w/cpp/language/coroutines （访问于 2026-12-13）
- `std::coroutine_handle`：https://en.cppreference.com/w/cpp/coroutine/coroutine_handle （访问于 2026-12-13）
- Itanium C++ ABI：https://itanium-cxx-abi.github.io/cxx-abi/abi.html （访问于 2026-12-13）
- LLVM Coroutines 文档：https://llvm.org/docs/Coroutines.html （访问于 2026-12-13）
- cppcoro 仓库：https://github.com/lewissbaker/cppcoro （访问于 2026-12-13）
- C++ 标准草案（协程定义）：https://eel.is/c++draft/dcl.fct.def.coroutine （访问于 2026-12-13）
- GCC C++ 标准支持状态：https://gcc.gnu.org/projects/cxx-status.html （访问于 2026-12-13）
- Clang 文档：https://clang.llvm.org/docs/ （访问于 2026-12-13）
