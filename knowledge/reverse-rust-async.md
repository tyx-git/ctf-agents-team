---
title: CTF Reverse - Rust 异步与 Future 状态机逆向
categories: ["reverse"]
topics:
  - Rust
  - async/Future
  - 状态机逆向
  - tokio
  - 符号还原
signals:
  - 二进制内出现 tokio/mio/futures 等运行时字符串
  - nm 输出含 `::{{closure}}` 与 `::poll` 符号
  - 符号带 rustc 哈希后缀（legacy 或 v0 mangling）
  - panic 信息里出现 `/rustc/<hash>/library/` 路径
  - Ghidra 中大量小函数经函数指针间接调用
  - "`.eh_frame` 与 `.gcc_except_table` 明显偏大"
  - 存在 `__rust_begin_short_backtrace`、`rust_begin_unwind`
load_when: "加载本文的条件：遇到 Rust 写成的 crackme 且静态字符串对不上校验逻辑；需要还原 async fn 里的校验流程与状态转移；二进制 stripped 但保留了 panic 字符串；需要判断 tokio 任务调度与线程模型；分析 wasm 或服务端 Rust 产物的异步逻辑；需要把 poll 状态机映射回源码级 if/await"
---
# CTF Reverse - Rust 异步与 Future 状态机逆向

> **适用版本**：Rust 1.39+（async/await 稳定）至 1.90，tokio 1.x，Ghidra 11.x，radare2 5.x。
> **最后更新**：2026-12-13
> **覆盖**：async fn 的状态机编译产物、poll/waker 调用契约、Pin 的自引用表示、tokio 调度器结构、panic/unwind 表、符号 demangle 与类型恢复，以及 CTF 中校验逻辑的定位与复现。
> **参考**：Rust 官方 Future/Pin 文档、Async Book、tokio 文档与源码、rustfilt、RFC 2592。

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

先确认「是不是 Rust 异步」，再决定往哪条路走。异步逆向的难点不在指令，而在把编译器生成的状态机还原成源码级控制流。

- `strings -a ./chall | grep -E 'tokio|mio|async-std|futures|smol|poll'`：命中运行时名字基本可定框架；只有 `futures` 时可能是纯库、无运行时。
- `nm -C ./chall | grep -E '::\{\{closure\}\}|::poll'`：async 块与闭包都编译成 `{{closure}}`，`::poll` 后缀则直接标出状态机入口。
- `readelf -p .comment ./chall` 或 `strings` 里的 `rustc version 1.xx`：确认工具链版本，不同版本的 mangling 与状态机布局有差异。
- `strings -a ./chall | grep '/rustc/'`：panic 位置字符串带编译器哈希，stripped 后仍可用来定位「哪个 crate 的哪个文件」。 
- `readelf -S ./chall | grep -E 'eh_frame|gcc_except'`：Rust 默认展开 unwind，异步状态机每层都可能带 landing pad，表体量偏大是旁证。
- `objdump -d --demangle ./chall | grep -c 'call.*\*'`：大量间接调用说明存在 trait 对象（`Pin<Box<dyn Future>>`）或函数指针表。
- `nm ./chall | grep -E '17h[0-9a-f]{16}E$'`：legacy mangling 的哈希后缀；若看到 `_R...` 则是 v0 mangling（Rust 1.59+ 可用 `-C symbol-mangling-version=v0`）。
- `strings -a ./chall | grep -E 'spawn_blocking|block_on|JoinHandle|Runtime::new'`：tokio 运行时的典型 API 名，能判断是「任务驱动」还是「单 future 驱动」。
- `Ghidra` 里看入口附近：若 `main` 很快转入 `tokio::runtime::Runtime::block_on`，业务逻辑在传入的 future 里，不在 `main` 本身。

**判读要点**

- `{{closure}}` 不是 async 专属：普通闭包、`map` 的 lambda 同样这样命名，必须结合 `::poll` 或返回类型判断。
- 一个 `async fn` 往往生成多个 `{{closure}}`：外层是函数体，内层是每个 `await` 的嵌套 async 块，符号名以 `::{{closure}}::{{closure}}` 层层嵌套。
- 状态机的判别字段通常是结构体首字节（或首个 usize），`match` 的每个 case 对应一个恢复点，反编译后表现为「函数开头读 self[0] 再跳转」。
- 若 `main` 直接 `call` 一个巨大的函数、内部有 jump table，那很可能就是被内联的单 future 状态机，而不是 tokio 任务。
- stripped 二进制里 `::poll` 名字消失，但 panic 消息（`index out of bounds`、`called Option::unwrap()`）与源码路径仍在 `.rodata`。
- 看到 `Pin<Box<dyn Future>>` 的字符串或 `Box::pin` 调用，说明存在动态分发的任务，需沿 vtable 追 poll。
- 看到 `JoinHandle::await` 与 `oneshot::Receiver` 组合，说明是「任务间通信」式的校验，输入可能被拆到多个任务。

**决策分支**

- 符号保留 → 先 `nm -C`/`rustfilt` 建地图，按 crate 名聚类，优先看题目名相关的 crate。
- 全 stripped → 从 `block_on`/`poll` 附近的字符串与 `readelf -r` 重定位找入口，再沿调用图上溯。
- 看见 tokio 但业务是纯同步 → 校验逻辑常在 `spawn_blocking` 的闭包里，跟随线程创建点即可。
- 只有 `futures` 无运行时 → 可能是手写 executor 或 `block_on` 轮询，状态机数量少、更易读。
- 目标是 wasm → 先 `wasm-tools print` 拿结构，状态机在 wasm 里是显式 `br_table`，比 x86 更好还原。
- 看见 `catch_unwind` → 说明错误处理走展开，成功/失败分支可能被藏在 landing pad 里。

**补测清单**

- `objdump -d --demangle` 找出 poll 函数体，确认是否存在「读判别值 → 间接跳转」的骨架。
- `gdb` 在 poll 入口下断，观察每次命中的判别值与返回的 0/1（Pending/Ready）。
- 用合法/非法输入各跑一次，比较状态转移路径是否在某个 case 分叉。
- 若开源，`cargo build --release` 复刻同版本二进制，做指令级比对。
- `readelf -r` 检查 `.data.rel.ro` 里的函数指针表，确认 waker vtable 与 trait object vtable。

## 核心知识点

### async fn 编译成状态机

`async fn f() -> T` 的返回类型是编译器生成的匿名 `impl Future<Output = T>`，函数体被改写成 `enum` 状态机，每个 `await` 是一个变体。

- 状态机枚举的判别字段记录「执行到哪一步」，poll 入口先读它再 switch。
- 首次 poll 用 `0` 表示「还没开始」，每个 `await` 完成后递增，最终态返回 `Ready`。
- 局部变量跨 `await` 存活时被搬进状态机结构体，未跨 `await` 的留在栈上。
- 状态机结构体的大小 = 所有变体字段的并集 + 判别值 + padding，可通过 `size_of_val` 推断，但在二进制里看偏移更直接。
- `await` 表达式会被展开成「poll 子 future → 若 Pending 则保存子 future 并返回」的样板代码。
- 编译器在首次 poll 前不会自动置位，源码里「先置状态再执行」的顺序是理解崩溃点的关键。
- 释放构建会把单次 await 的状态机内联进调用者，符号消失但骨架仍在。
- 多个 `await` 串行时状态机是线性的；`select!`/`join!` 会引入分支与并发子状态机。
- `await` 之后的局部变量被搬到状态机里，因此「变量在 await 后还在用」是识别 await 边界的重要信号。
- 编译器会在每个 await 点插入 `drop` 与状态写回，反编译里成对的赋值/清理即边界标记。
- 状态机大小与 await 数量正相关，`nm -S` 排序后最大的几个函数通常就是主流程。

典型骨架（反编译后常见形态）：

```c
// 伪代码：poll 入口的判别与跳转
int poll_task(void *self, void *cx) {
    switch (*(uint8_t *)self) {
    case 0: goto START;        // 首次轮询
    case 1: goto AFTER_AWAIT;  // 第一个 await 恢复
    case 2: return 1;          // Ready
    }
START:
    *(uint8_t *)self = 1;      // 先写状态，再执行
    if (sub_poll(self + 8, cx) == 0)
        return 0;              // Pending
AFTER_AWAIT:
    ...
}
```

| 判别值 | 语义 | 反汇编特征 |
| --- | --- | --- |
| 0 | 未开始 | 入口 default 分支或 case 0 |
| 1..n | 第 n 个 await 恢复点 | jump table 目标 |
| n+1 | 已完成 | 直接返回 1 |
| 越界值 | poisoned/panic | 调用 `panic` 或 `unreachable` |

### poll 与 waker 的运行时契约

`Future::poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<T>`，`Poll` 是 `Ready(T)` 或 `Pending`，用判别值区分。

- `Poll<T>` 在 ABI 上通常表示为 `(discriminant, payload)`，判别值 0/1 对应 Ready/Pending，具体顺序随版本与布局优化变化，需实测确认。
- `Context` 只含一个 `&Waker`，waker 是 `RawWaker`（数据指针 + vtable 指针）的封装。
- `RawWakerVTable` 有四个函数指针：`clone`、`wake`、`wake_by_ref`、`drop`，在 `.data.rel.ro` 里连续排列。
- 任务被唤醒依赖 waker 回调，反汇编里表现为「保存 waker → 注册到 reactor → 事件到来时调用 wake」。
- 单线程 executor（`block_on`）会忙轮询或在 park 上等待；多线程 tokio 用工作窃取队列。
- 自定义 waker 的 vtable 是识别「手写 executor」的最好锚点：四个函数都很短，且 `wake` 里常见 `AtomicBool::store`。
- 若 `cx` 参数在 poll 里从未被使用，说明该 future 不注册唤醒，永远靠外部轮询。
- 唤醒丢失会导致「卡住」类题目：断点打在下游 poll 却不再命中，检查 waker 是否被 drop。
- `wake` 的调用点多在 reactor 回调里，从 `epoll_wait`/`GetQueuedCompletionStatus` 返回处向上找注册表。
- 同一 future 被 poll 多次时，`cx` 可能每次不同，状态机不得缓存 waker 指针（否则 UB），可据此判断实现质量。
- 任务 panic 后 waker 的 drop 路径会触发 `JoinError`，该分支常被题用作「非法输入」的静默出口。

waker vtable 的识别形态：

```c
// RawWakerVTable 在 .data.rel.ro 中的布局
struct RawWakerVTable {
    void *(*clone)(const void *);
    void  (*wake)(const void *);
    void  (*wake_by_ref)(const void *);
    void  (*drop)(const void *);
};
```

### Pin 与自引用的落地形态

`Pin<P>` 保证被指向的值不被移动，async 状态机因此可以安全保存指向自身字段的指针。

- 自引用状态机的结构体里存的是「相对自身基址的指针」，`self + 偏移`，移动后即失效。
- 反汇编里看到「把 self 的某个字段地址写进另一个字段」就是自引用的建立点。
- `Pin<&mut T>` 在 ABI 上与 `&mut T` 相同，没有额外运行时开销，故不能靠参数形态识别，只能靠使用方式。
- `Unpin` 是安全标记 trait，不产生代码；`!Unpin` 的类型才需要 pin 投影。
- `pin_project`/`pin_project_lite` 宏生成 `project` 方法，符号里能看到 `project` 或 `__project` 后缀。
- `Box::pin` 把状态机放到堆上，地址稳定；栈上 pin 则依赖调用者不移动，常见于 `block_on` 的局部变量。
- `Pin::new_unchecked` 是 unsafe 入口，逆向时若见其符号（未内联）说明有手写 unsafe 代码，值得重点看。
- 自引用一旦被破坏，表现为读到垃圾指针或崩溃，这类题常把「修复自引用」作为隐式条件。
- `PhantomPinned` 是零大小标记，令类型 `!Unpin`，在反汇编里看不到，只能从「地址敏感」的行为推断。
- 栈上 pin 的状态机地址等于调用者栈帧内偏移，跨函数返回即失效，故移动它等价于破坏程序。
- 堆 pin 的释放由 `Box` 负责，drop 时先执行状态机清理再释放，清理代码里能看到各变体的析构分派。

### Tokio 运行时与任务调度

tokio 的多线程运行时把每个 `spawn` 的 future 包成 task，放进工作窃取队列，由 worker 线程 poll。

- `Runtime::new()` 创建 reactor（epoll/kqueue/IOCP）与调度器；`block_on` 在调用线程上驱动根 future。
- `tokio::spawn` 要求 `Send + 'static`，任务被装箱到 `Arc<Task>`，含 header（状态原子量、vtable、调度器指针）。
- Task header 的 vtable 指向 `poll`/`dealloc`/`schedule` 等函数，是识别任务类型的入口。
- 本地队列是 LIFO 槽位数组，全局队列是侵入式链表，窃取发生在 worker 空闲时。
- `spawn_blocking` 把闭包丢到阻塞线程池，校验逻辑若在此，线程栈上能看到闭包捕获的输入。
- `tokio::time::sleep` 注册到 timer 轮，`Instant` 计算 deadline，超时任务被重新入队。
- `#[tokio::main]` 展开成「建 runtime → block_on(async main)」，`main` 本身只剩几行。
- 单线程 `current_thread` 运行时没有窃取，所有 poll 在同一线程，断点更易命中。
- `block_on` 的根 future 若永不 Pending，程序根本不进 reactor，此时调试只需跟一条调用链。
- 运行时可被 `#[tokio::main]`、手动 `Builder` 或第三方框架创建，字符串与调用点都要看。
- 任务取消通过 drop future 实现，取消点常在 await 边界，题可用「取消后仍读共享状态」出逻辑洞。

### panic 与 unwind 表

Rust 默认 `panic = unwind`，每个可能 panic 的调用点都带 landing pad，清理路径会出现在反编译结果里。

- `.eh_frame` 的 LSDA 记录「哪段指令对应哪个 catch/cleanup」，异步状态机的每个 await 边界都可能是清理点。
- `rust_begin_unwind`、`core::panicking::panic_fmt`、`panic_bounds_check` 是 panic 路径的固定符号。
- `panic = abort` 的二进制没有 landing pad，控制流更直，反编译噪声小。
- `catch_unwind` 会生成显式的 personality routine 调用，常见于「捕获 panic 当错误处理」的代码。
- 展开过程中会调用 `drop` 清理跨 await 的局部变量，这些 drop 调用是恢复变量生命周期的线索。
- 若见 `__rust_try`/`__rust_maybe_catch_panic`，说明用了旧版 panic 捕获运行时。
- 混淆器有时 patch panic 路径来藏逻辑，检查 landing pad 是否被改成跳转到正常分支。
- panic 消息里的格式串与源码 `format!` 一一对应，可反推变量名与分支条件。
- 展开路径中的 `drop_in_place` 调用可用来枚举「哪些类型在 await 边界被清理」，进而恢复字段布局。

### 符号 demangle 与类型恢复

Rust 符号经 legacy（`_ZN...17h<hash>E`）或 v0（`_R...`）mangling，demangle 后才能按模块聚类。

- `rustfilt`、`c++filt`（部分支持）、`llvm-cxxfilt` 都能解 legacy；v0 需要较新工具链。
- Ghidra 需装 Rust demangler 扩展或用 `rustfilt` 预处理符号表再导入。
- demangle 后按 `crate::module::function` 分层，题目自写的 crate 名通常与题目同名，优先看。
- 泛型实例化的符号含具体类型参数，如 `check::<u8>` 与 `check::<String>` 各有一份代码，逻辑相同但常量不同。
- 哈希后缀只用于区分同名实例，不影响语义，聚类时应剥掉。
- `#[inline]` 与 LTO 会让符号消失，此时只能靠字符串与调用图。
- 恢复类型时可参考 panic 消息里的 `TypeId` 或 `Debug` 输出格式，间接确认字段类型。
- `nm -S` 给出每个符号大小，状态机函数通常显著大于普通函数，可作为排序依据。
- 泛型函数的多个实例共享源码，但常量与类型不同，横向比较可还原「同一算法不同参数」的题目变体。
- 符号里的模块路径可暴露内部结构：`chall::verify::inner` 比 `chall::run` 更值得优先分析。
- 若符号被 strip，`readelf -wf` 的 FDE 仍给出函数边界，按边界切分后再对照字符串 xref。

## 攻击链与解题流程

### Step 1：建立符号地图

**目的**：把 stripped/未 stripped 的二进制还原成「crate → 函数 → 地址」的清单，圈定候选状态机。

**命令**：

```bash
nm -C --defined-only -S ./chall | grep -E '::poll|::\{\{closure\}\}' | rustfilt | sort -k2 -n
readelf -p .comment ./chall; strings -a ./chall | grep '/rustc/'
```

**失败分支**：若 `nm` 无输出（全 stripped），改从 `.rodata` 的 panic 路径与 `block_on` 字符串出发，用 `objdump -d` 找引用点，再沿 xref 上溯。

### Step 2：定位 poll 入口与判别字段

**目的**：找到「读 self[0] → switch」的函数，并确认判别值含义。

**命令**：

```bash
objdump -d --demangle ./chall | grep -A40 '<.*::poll' | head -60
gdb -q ./chall -ex 'b *0x<poll_addr>' -ex 'run' -ex 'x/8bx $rdi'
```

**失败分支**：若 poll 被内联、符号不存在，则从 `block_on` 的调用参数（future 指针）反推，或在 `call` 指令的目标上批量下断观察。

### Step 3：恢复状态机跳转图

**目的**：把 jump table 的每个目标映射成源码级「第几个 await 之后」，形成状态转移图。

**命令**：

```bash
objdump -d --start-address=0x<poll> --stop-address=0x<poll_end> ./chall > poll.asm
# Ghidra: 选中 switch 变量，Edit -> Operand -> Switch，确认 case 表
```

**失败分支**：若跳转是间接且表被加密，退回动态方法：在 poll 返回处下断，记录每次的判别值与返回值，拼出执行序列。

### Step 4：还原校验逻辑

**目的**：在状态转移图里找出「与输入比较/变换」的节点，提炼算法。

**命令**：

```bash
gdb -q ./chall -ex 'b *0x<check_addr>' -ex 'run < input.txt' \
  -ex 'x/s $rdi' -ex 'x/32bx $rsi' -ex 'c'
```

**失败分支**：若输入被提前哈希/加密，先在状态机入口 hook 拿原始字节；若校验在子任务线程，改 attach 到 worker 线程。

### Step 5：复现与验证

**目的**：用脚本复刻算法，对正确/错误输入验证输出一致。

**命令**：

```bash
python3 solve.py            # 复刻变换
printf '%s' "$CANDIDATE" | ./chall    # 观察是否进入成功分支
```

**失败分支**：若结果对不上，检查状态机是否要求多次 poll（输入分片喂入），以及是否依赖全局状态（如计数器跨任务共享）。

### 步骤依赖与回退点

| 当前步骤 | 依赖上一步的产出 | 失败时的回退 |
| --- | --- | --- |
| Step 2 | Step 1 圈定的候选 poll 函数 | 无符号则从 block_on 参数反推 |
| Step 3 | Step 2 确认的判别字段偏移 | 跳转表加密则改动态记录 |
| Step 4 | Step 3 的状态转移图 | 输入被预处理则回到入口 hook |
| Step 5 | Step 4 提炼的算法与常量 | 多次 poll 则改成分片驱动脚本 |

## 常见变体与绕过

- **tokio 多线程 + 工作窃取**：任务可被任意 worker poll；判据是线程数 >1 且 poll 地址在不同线程命中，需用 `thread apply all bt` 抓全。
- **current_thread 运行时**：单线程、无窃取；判据是 `Runtime::new_current_thread` 字符串，断点稳定。
- **自研 executor**：无 tokio 字符串，waker vtable 是自己写的四个短函数；判据是 `.data.rel.ro` 里出现成组函数指针。
- **`#[async_trait]` 宏**：生成 `Pin<Box<dyn Future>>`，通过 vtable 动态分发；判据是大量间接 `call *rax` 且伴随 `Box::from_raw`。
- **`poll_fn` 手写 Future**：状态机不是编译器生成，而是显式 `match`；判据是无 `{{closure}}` 符号但仍有 poll 契约。
- **release + LTO 内联**：状态机被摊平进调用者，符号消失；判据是单个巨大函数含多个 jump table。
- **`spawn_blocking` 藏校验**：同步逻辑跑在阻塞池；判据是 `spawn_blocking` 字符串与额外线程创建。
- **wasm 目标**：`br_table` 显式状态机，无 unwind；判据是 `.wasm` 段与 `__wbindgen` 符号。
- **字符串加密/控制流平坦化**：状态机骨架被改写成统一 dispatcher；判据是 switch 变量与源码语义不符、常量被解密后才出现。
- **generator 残留**：旧 nightly 的 `#[generator]` 产物形态类似 async；判据是无 Future vtable、只有 resume/yield 对。
- **`select!` 多分支**：并发子 future 同时 poll；判据是 poll 内出现多个子状态机与位掩码记录完成情况。
- **`join!` 聚合**：多个子 future 并存于同一状态机；判据是结构体里并排的子状态机字段与「全部完成才 Ready」。
- **`async fn` 递归**：被 `Box::pin` 打破，二进制里出现递归调用自身 poll 的形态；判据是 `Box::pin` 与自递归。
- **tracing 插桩**：`#[instrument]` 生成 span 记录，符号里带 `tracing`；判据是大量 `span::enter/exit` 调用。
- **审计型异步**：校验在 `Drop` 或 `AsyncDrop` 里执行；判据是正常分支不产生输出、退出时才比较。

## 工具与脚本模板

| 工具 | 用途 | 关键用法 |
| --- | --- | --- |
| `rustfilt` | demangle 符号 | `nm chall \| rustfilt` |
| `nm`/`llvm-nm` | 列符号与大小 | `nm -C -S --defined-only` |
| `objdump` | 反汇编与跳转表 | `objdump -d --demangle` |
| `readelf` | 段/重定位/异常表 | `readelf -S -r -wf` |
| Ghidra | 反编译与类型恢复 | 装 Rust demangler，手工修 switch |
| `gdb`/`rust-gdb` | 动态验证 | `b *poll` + `x/8bx $rdi` |
| `lldb` | 替代调试器 | `br set -a 0x...` |
| Frida | 运行时 hook | `Interceptor.attach(poll, ...)` |
| Binary Ninja | 批量函数分析 | MLIL 看状态机 |
| rizin/radare2 | 快速切函数 | `aaa; pdf @ sym.chall::poll` |
| `tokio-console` | 观察任务与唤醒 | 需目标启用 tracing |
| `wasm-tools` | wasm 结构打印 | `wasm-tools print chall.wasm` |

批量聚类 poll 函数的脚本（依赖 `nm`，`rustfilt` 可选）：

```python
#!/usr/bin/env python3
import re, subprocess, sys
path = sys.argv[1]
out = subprocess.run(["nm", "--defined-only", "-S", path],
                     capture_output=True, text=True).stdout
rows = []
for line in out.splitlines():
    m = re.match(r"([0-9a-f]+)\s+([0-9a-f]+)\s+\w\s+(.+)", line.strip())
    if not m:
        continue
    addr, size, name = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
    if "{{closure}}" in name or "::poll" in name:
        rows.append((addr, size, name))
try:
    dem = subprocess.run(["rustfilt"], input="\n".join(r[2] for r in rows),
                         capture_output=True, text=True).stdout.splitlines()
except FileNotFoundError:
    dem = [r[2] for r in rows]
for (addr, size, _), name in sorted(zip(rows, dem)):
    print(f"{addr:08x} {size:6d} {name}")
```

## 易错点与验证

| 现象 | 根因 | 纠正 |
| --- | --- | --- |
| 把普通闭包当 async | `{{closure}}` 命名不区分 | 同时要求 `::poll` 或 Future vtable 证据 |
| 断言 Pending/Ready 判别值顺序 | 布局优化随版本变化 | 动态断点读返回值，不靠猜 |
| 在 poll 里找不到跳转表 | 状态机被内联或平坦化 | 改看调用者或统一 dispatcher |
| 断点永不命中下游 poll | waker 丢失/任务未唤醒 | 在 `wake` vtable 上下断 |
| stripped 后判定无法分析 | 只看符号表 | 从 panic 字符串与源码路径定位 |
| v0 mangling 解不出名 | 工具链过旧 | 用新版 `rustfilt` 或 `llvm-cxxfilt` |
| 把 `Pin<Box<dyn Future>>` 当普通数据 | 忽略 vtable 指针 | 追踪 vtable 到 poll 实现 |
| 误判 await 边界 | 把普通函数调用当恢复点 | 以状态字段写入与 drop 成对出现为准 |
| 在错误线程下断点 | 多线程运行时 poll 被窃取 | `set scheduler-locking` 或全线程下断 |
| wasm 里找不到 unwind 逻辑 | wasm 无展开表 | 按 `br_table` 与显式状态转移读 |

- 验证：同一输入下，复刻的状态转移序列与 gdb 记录的判别值序列完全一致，才算还原成功。
- 验证：改一个字节输入后，仅预期的 case 分支发生变化，才算定位到正确比较点。
- 验证：hook waker 能看到「先注册、后唤醒」的调用对，才算理解调度路径。
- 验证：`panic = abort` 与 `unwind` 两版二进制的反编译结果差异符合预期，才算排除清理路径干扰。
- 验证：wasm 产物的 `br_table` 分支数与源码 await 点数一致，才算状态机映射正确。
- 验证：hook 到的 poll 次数与输入分片数匹配，才算理解驱动的粒度。
- 验证：对同一状态机做两次「同一输入不同线程」运行，结果一致，才算排除调度时序干扰。

## 进阶方向

- 从 `Task` header 还原 tokio 的任务生命周期与调度决策。
- 逆向 `select!` 生成的位掩码与并发子状态机。
- 分析 `async_trait` 宏展开与 vtable 布局，做批量虚函数恢复。
- 研究 `#[track_caller]` 与 `Location` 结构在 panic 字符串中的编码。
- 跨版本对比同一源码的编译产物，建立状态机布局的版本差异表。
- 探索 wasm/无 unwind 目标下更干净的控制流还原方法。
- 用 `cargo llvm-lines` 与编译产物对照，量化 async 展开带来的代码膨胀。
- 研究 `#[async_recursion]` 等宏如何改写状态机，建立宏展开到二进制形态的映射。

## 参考来源

- Rust `Future` trait 文档：https://doc.rust-lang.org/std/future/trait.Future.html （访问于 2026-12-13）
- Rust `Pin` 文档：https://doc.rust-lang.org/std/pin/index.html （访问于 2026-12-13）
- Async Book：https://rust-lang.github.io/async-book/ （访问于 2026-12-13）
- tokio 教程：https://tokio.rs/tokio/tutorial （访问于 2026-12-13）
- rustfilt 仓库：https://github.com/luser/rustfilt （访问于 2026-12-13）
- RFC 2592（futures）：https://github.com/rust-lang/rfcs/blob/master/text/2592-futures.md （访问于 2026-12-13）
- tokio 源码：https://github.com/tokio-rs/tokio （访问于 2026-12-13）
- rustc 开发指南：https://rustc-dev-guide.rust-lang.org/ （访问于 2026-12-13）
