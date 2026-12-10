---
title: "CTF Pwn - QuickJS 引擎：值表示、GC 与字节码"
categories: ["pwn"]
topics:
  - "JSValue 的 NaN-boxing 与 tag 编码"
  - "JSObject/Shape 的属性存储与原型链"
  - "引用计数 + 循环 GC 的释放时机"
  - "字节码执行（quickjs.c 的 dispatch）与栈布局"
  - "常见原语：越界读写到任意地址"
signals:
  - "二进制含 'QuickJS' 版本串或 qjs 二进制名"
  - "题目给 JS 脚本接口且暴露了内存相关内建"
  - "版本号在 2021-03-27 / 2024-01-13 等发布点附近"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - QuickJS 引擎：值表示、GC 与字节码

> **适用版本**：QuickJS 2021-03-27 与 2024-01-13，x86-64 为主，32 位工程走 NaN-boxing 分支
> **最后更新**：2026-12-10
> **覆盖**：JSValue/tag 编码、JSObject/JSShape 属性布局、引用计数与循环 GC、字节码 dispatch 与调用栈、越界到任意读写原语链
> **参考**：QuickJS 官方源码包内的 quickjs.c / quickjs.h / quickjs-opcode.h / qjs.c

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

**信号：** `strings -a ./qjs | grep -i quickjs` 命中 `QuickJS version 2024-01-13` 这类版本串。这行是 qjs.c 里写死的 printf 常量，剥符号也去不掉，是最可靠的第一指纹。
同时确认二进制名是 qjs 还是 qjsc——qjsc 产物默认带 ROM 字节码，能走的路子比纯解释器少一大截。

**信号：** 题目提供 JS 脚本接口，且内建里能摸到 ArrayBuffer、DataView、SharedArrayBuffer、带越界索引的 Array，或题目自定义的 std/os 绑定。
只要脚本能分配可写内存并读回内容，就先假设存在越界原语，剩下的只是找长度与类型的检查缺口。

**判读：** checksec 先跑，不要默认 PIE。上游 Makefile 不显式带 -pie / -no-pie，由工具链决定。
dispatch_table 落在 .data.rel.ro，Full RELRO 下改派发表这条路直接断，需要换 class_array 或堆上 bytecode 路线。

**判读：** 有符号就先把 JS_CallInternal、free_object、js_trigger_gc 的地址打出来，再 ptype JSValue / JSObject / JSShape 现场对偏移。
出题人若改过结构体字段顺序，ptype 会比背源码更早发现；没有调试符号就退回纯偏移打法。

**判读：** 版本落在 2021-03-27 / 2024-01-13 附近就按本文偏移走，这两个 tag 的对象头一字节未变。
但 qjsc 预编译产物要看 read_only_bytecode 位，ROM 字节码在只读段，写字节码的路子作废。

**判读：** 题目若把脚本白名单裁剪到只剩几个内建，优先看 `std`、`os`、`JSON`、`Array.prototype` 的边界行为。
脚本层完全受限时，攻击面会移到宿主绑定函数（C 侧注册的那批），这时按「绑定函数的长度参数」而不是引擎结构去找漏洞。

## 核心知识点

### 1. JSValue 与 tag 编码

- 编译期开关决定一切：quickjs.h 里 `#if INTPTR_MAX >= INT64_MAX` 走 JS_PTR64，否则定义 JS_NAN_BOXING。同一份源码在 64 位与 32 位上是两套完全不同的值表示。
- 64 位 JSValue 是 16 字节结构体：`union {int32_t int32; double float64; void *ptr;} u` @+0x00，`int64_t tag` @+0x08，`JS_VALUE_GET_TAG(v)` 就是 `(int32_t)v.tag`。
- `JS_VALUE_GET_PTR(v)` 取 u.ptr，`JS_MKVAL(tag,val)` 造立即数，`JS_MKPTR(tag,p)` 造带指针的值；伪造对象时用 `JS_MKPTR(JS_TAG_OBJECT, fake)` 最省事。
- 32 位才 NaN-boxing：JSValue 退化成 `uint64_t`，tag 取高 32 位 `(int)(v >> 32)`，payload 在低 32 位，`JS_MKVAL(tag,val) = ((uint64_t)tag<<32)|(uint32_t)val`。
- NaN-boxing 的 double 不是原样存：`v = bits(d) - (0x7ff8000C << 32)`，`JS_FLOAT64_TAG_ADDEND = 0x7ff80000 - JS_TAG_FIRST + 1`（FIRST=-11）刚好 0x7ff8000C，NaN 统一归一化成 JS_NAN。
- 判型不能凭正负猜：`JS_TAG_IS_FLOAT64(tag)` 是 `((unsigned)(tag - FIRST) >= (FLOAT64 - FIRST))`，只有 7 这一个值落在 double 区，其余都在区外。
- tag 枚举 2021 与 2024 完全一致：FIRST=-11、BIG_DECIMAL=-11、BIG_INT=-10、BIG_FLOAT=-9、SYMBOL=-8、STRING=-7、MODULE=-3、FUNCTION_BYTECODE=-2、OBJECT=-1、INT=0、BOOL=1、NULL=2、UNDEFINED=3、UNINITIALIZED=4、CATCH_OFFSET=5、EXCEPTION=6、FLOAT64=7。
- 只有负 tag 带引用计数：`JS_VALUE_HAS_REF_COUNT(v)` 就是无符号 tag >= -11。INT/BOOL/NULL/UNDEFINED 是纯立即数，没有指针可改，拿来当伪造起点没有意义。
- 伪造只要 16 字节：清零点后写 `u = 目标指针`、`tag = -1`，这块内存就被当成 JSObject，后续全部字段从 u.ptr 开始解释。
- 伪造时把整个 16 字节清零再填，tag 高 32 位留脏数据在 dump、比较与断言里都容易误判。
- 最廉价的低半部泄漏：把对象 JSValue 的 tag 改成 0（INT），`|0` 或 `>>>0` 直接读出 u.int32，也就是那个指针的低 32 位。
- 别按 V8 的思路写 poC：64 位 V8 是 NaN-boxing（指针放高 32 位、double 原样存），QuickJS 64 位是两字段结构体，位运算那套完全不适用。
- 空值与异常是编译期常量宏：JS_UNDEFINED tag=3、JS_NULL tag=2、JS_EXCEPTION tag=6，payload 无意义，别当成归零指针使用。
- 现场核对：gdb 里 `ptype JSValue` 加 `x/2gx &v`，对照 tag 数值表；读到 0x7ff8xxxx 说明是 32 位 NaN-boxing 布局，立刻换一套偏移。
- 32 位下 JSValue 是单 qword 立即数风格，栈上不额外占位；写 gadget 链时传参寄存器约定也与 x86-64 不同，别照抄。
- 版本稳定：2021-03-27 与 2024-01-13 的 tag 值、JSValue 布局逐字节一致，跨版本可复用，差异集中在字节码与 GC 两处。

### 2. JSObject/Shape 的属性存储与原型链

- JSObject 头 24 字节：ref_count @+0x00、`gc_obj_type:4|mark:4` @+0x04、class_id @+0x06（2 字节，与 header 的填充区重合）、gc 链 link @+0x08。
- 头部之后是 shape @+0x18、prop @+0x20、first_weak_ref @+0x28、u 联合体 @+0x30；源码注释里的 16/24、24/40、28/48 就是 32 位与 64 位两套偏移。
- u 的三种解释：`u.func{function_bytecode, var_refs, home_object}`、`u.cfunc{realm, c_function, length, cproto, magic}`、`u.array{u1{size|typed_array}, u{values|ptr|uint8_ptr}, count}`。
- 数组解释的偏移：u.array.u.ptr @+0x38、u.array.count @+0x40；u1.size（普通 Array 的 length）与 typed_array 指针共用 @+0x30 这个槽位。
- JSShape：header 24B @0、is_hashed @+0x18、has_small_array_index @+0x19、hash @+0x1C、prop_hash_mask @+0x20、prop_size @+0x24、prop_count @+0x28、deleted_prop_count @+0x2C、shape_hash_next @+0x30、proto @+0x38、prop[0] @+0x40。
- 哈希桶不在结构体内部：prop_hash_end 是往前的负偏移数组，长度 prop_hash_mask+1；伪造 shape 时把 mask 设 0 就只剩一个桶，查找退化成线性扫 prop[0]。
- JSShapeProperty 8 字节：`hash_next:26|flags:6` @+0x00 加 atom @+0x04。flags 的 TMASK 是 3<<4，NORMAL=0<<4、GETSET=1<<4、VARREF=2<<4、AUTOINIT=3<<4。
- 低位 flags：CONFIGURABLE 1<<0、WRITABLE 1<<1、ENUMERABLE 1<<2、LENGTH 1<<3；写属性时先看这几位决定走 value 还是 setter。
- JSProperty 16 字节纯 union：value / `getset{getter,setter}` / var_ref / `init{realm_and_id,opaque}`，它没有 flags，别按 V8 的属性描述符结构去找。
- 第 i 个属性的值在 `obj->prop + 16*i`；一次 16 字节的越界写就能改掉相邻属性的 value 或原子，这是很多题的起点。
- 查找路径 find_own_property：`atom & prop_hash_mask` 取桶，沿 hash_next 链比较 prs->atom，命中返回 `p->prop[i].u.value`；伪造时三者必须自洽。
- 整型 atom 可精确伪造：JS_ATOM_TAG_INT = 1<<31，数组下标 n 的 atom 就是 `0x80000000|n`；字符串属性名的 atom 由运行时分配，不可预测，所以伪造对象优先用数字下标访问。
- 原型链就是 sh->proto 单指针，本对象查不到就跳到 proto 的 shape 继续查，没有隐藏类迁移那一套；伪造时 proto 填 0 就能截断委托。
- 快路径：typed array 读只判 `idx >= p->u.array.count` 就直接 `uint8_ptr[idx]`，count 与指针是两份独立字段，这对字段就是越界改任意读写的关键。
- 释放也依赖 shape：free_object 按 sh->prop_count 遍历 prop[i]，伪造的 prop_count 过大会在释放时把进程打崩；收尾前先把 count 改回合理值。
- class_id 决定 finalizer 与整套方法表，改这 2 字节等于换类；`rt->class_array` 每项 0x28 字节（class_id@0、class_name@4、finalizer@8、gc_mark@0x10、call@0x18、exotic@0x20）。

### 3. 引用计数 + 循环 GC 的释放时机

- 引用计数路径独立于 GC：JS_DupValue 对负 tag 只做 `ref_count++`，JS_FreeValue 是 `if (--p->ref_count <= 0) __JS_FreeValue(...)`，归零当场释放，不进任何延迟队列。
- 判据是 `<= 0` 而不是 `== 0`：1→0 触发一次释放，再减一次变 -1 又触发一次，引用计数下溢就是确定性的 double free，不需要任何 GC 时机配合。
- free_object 顺序：free_mark=1 → 按 prop_count 逐个 free_property → free(prop) → free_shape → 调 finalizer → class_id=0 → 从 gc_obj_list 摘除 → free(p)。
- finalizer 取自 `rt->class_array[p->class_id].finalizer`（表项 +0x08）；改 class_id 或改 class_array 表项都能换 finalizer，这是最直接的控制流入口。
- GC 触发：js_trigger_gc 只在 `malloc_size + size > malloc_gc_threshold` 时跑 JS_RunGC；默认阈值 256 KiB，跑完把阈值设成「当前用量 + 50%」。
- 阈值是滚动的：分配越多阈值越高，稳态后 GC 频率下降；想强制回收就 JS_SetGCThreshold 显式压低，用来验证环是否真的被回收。
- JS_RunGC 三阶段：gc_decref（子对象计数减一，归零者从 gc_obj_list 挪进 tmp_obj_list）→ gc_scan（有外部引用者把子对象计数加回、复活）→ gc_free_cycles（真正释放整环）。
- gc_decref_child 里带 `assert(p->ref_count > 0)`：调试构建下只要脚本先把计数压到 0 再进 GC 就会断言失败，这本身就是一个定位手段。
- GC 只吞「整圈都没有外部引用」的环；栈上 JSValue、var_refs、C 侧裸指针持有的对象不会被救回。想稳定拿 UAF 就压 ref_count，而不是等 GC。
- 弱引用 first_weak_ref @+0x28 在 free_object 时统一置空；对象已释放后再访问弱引用就是一个现成的 UAF 窗口。
- gc_obj_type 只有 4 位，区分 JS_OBJECT / FUNCTION_BYTECODE / ASYNC_FUNCTION，free_gc_object 按类型分发；改这几位能让释放走不同分支。
- 环形构造：两个对象互指即让 ref_count 永不归零，只能靠 GC 回收，正好用来测题目的阈值与时机。
- 观察手段：qjs 带 -d/--dump 退出时打印内存统计，-T/--trace 打印分配轨迹，两者配合能确认 GC 到底跑没跑。
- 32 位的 refcount 逻辑一致，但 JSValue 是立即数风格、栈上不额外占位，别套用 64 位「栈上 16 字节槽」的假设。
- 常见误判：把「对象没释放」当成泄漏、把「GC 没跑」当成 bug；先在 free_object 下断点确认命中，再谈时机。
- finalizer 执行时 prop 与 shape 已经释放，但 class_id 与 u.opaque 还没清（清理在 finalizer 之后），所以 finalizer 里仍能读出对象原本的类与 opaque 指针，是辨型与二次利用的好时机。
- JS_GC_PHASE_REMOVE_CYCLES 阶段释放的对象若 ref_count 不为 0，会被挂到 gc_zero_ref_count_list 延后 free；这段时间对象「已跑 finalizer 但仍未 free」，是读 finalizer 之后状态的窗口。

### 4. 字节码执行（quickjs.c 的 dispatch）与栈布局

- 指令格式由 quickjs-opcode.h 的 `DEF(id, size, n_pop, n_push, fmt)` 声明，size 含 1 字节 opcode：push_i32=5、call=3（2 字节 argc）、get_loc8=2、get_arg/put_arg=3（u16 序号）。
- 编译器按 n_pop/n_push 静态算 stack_size，但 OP_call 的实参个数不写进 n_pop（源码注释明说 arguments are not counted in n_pop），运行时按 argc 从栈顶取 `call_argv = sp - argc`，栈深度是动态的，手工核栈别只按 n_pop 数。
- DIRECT_DISPATCH 在 GCC/Clang 下为 1：`static const void * const dispatch_table[256]` 存 `&&case_OP_x` 标签地址，`SWITCH(pc)` 展开成 `goto *dispatch_table[opcode = *pc++]`。
- 不支持直接派发时回退成 `switch (opcode = *pc++)` 加 case 标签；同一份源码两种实现，反编译前先确认编译器走了哪个分支。
- dispatch_table 是 static const，落 .data.rel.ro：表项本身就是代码地址，既能泄 text 基址，也能在可写时改派发，等于换掉某条指令的实现。
- 每条指令末尾的 BREAK 回到 SWITCH，没有集中的解释循环体；在 case_OP_x 上下断点能精确对到脚本的某一行。
- 帧内 alloca：`alloca_size = sizeof(JSValue) * (arg_allocated_size + b->var_count + b->stack_size)`，arg_buf / var_buf / stack_buf / sp 全指向这块区。
- 实参够用时 `arg_allocated_size = 0`，`arg_buf = argv` 直接指向**调用者的操作数栈**；只有实参不足或带 JS_CALL_FLAG_COPY_ARGV 才 alloca 副本。
- OP_put_arg 写 `arg_buf[idx]`（idx 是 u16），正常编译产物里 idx < arg_count；字节码被改之后这就是往调用者栈上任意偏移写的直连原语。
- 调用约定：栈上依次 func、this、arg0..argc-1，`call_argv = sp - argc`，调用是 `JS_CallInternal(ctx, call_argv[-1], call_argv[-2], argc, call_argv, flags)`。
- 操作数栈从 stack_buf 向上长，stack_size 是编译期算死的上界；alloca 在帧的低地址端，顶穿上界就是踩保存的 rbp 与返回地址。
- JSFunctionBytecode 偏移：byte_code_buf @+0x20、byte_code_len @+0x28、func_name @+0x30、vardefs @+0x38、closure_var @+0x40、arg_count @+0x48、var_count @+0x4A、defined_arg_count @+0x4C、stack_size @+0x4E、cpool @+0x58、cpool_count @+0x60。
- read_only_bytecode 是 +0x19 起 13 个 1-bit 标志中的一个，置位说明 byte_code_buf 在只读段，qjsc 的 ROM 产物就是这种形态。
- JSStackFrame 现场：prev_frame @+0x00、cur_func @+0x08、arg_buf @+0x18、var_buf @+0x20、var_ref_list @+0x28、cur_pc @+0x38、arg_count @+0x40、js_mode @+0x44、cur_sp @+0x48，一帧 0x50 字节。
- `rt->current_stack_frame` 把所有活跃帧串成链，任意时刻能从 runtime 走回每个帧的 cur_pc，这是把栈地址算出来的最短路径。
- 闭包变量走 JSVarRef（header 24B + pvalue + union），`u.func.var_refs` 是 JSVarRef** 数组；改 var_refs 能让不同闭包共享同一块变量，是一种逻辑层混淆。
- 手工 patch 字节码要按 DISASM 的长度累积：OP 长度从 1 到 10 字节不等，凭空插字节会让后续全部错位，最好从函数入口整段替换。

### 5. 常见原语：越界读写到任意地址

- 原语 A：改 `u.array.count` @+0x40 成 0xffffffff、`u.array.u.ptr` @+0x38 成目标地址，`ta[i]` 就是任意地址读写，快路径只做 `idx >= count` 的检查。
- 原语 A 的坑：count 与 ptr 要在同一笔越界里连写，中间隔一次引擎调用可能触发 GC 把对象挪走。
- 原语 B：JSArrayBuffer.byte_length @+0x00、data @+0x08；视图对象里的 ptr 是创建时从 buffer->data 拷的副本，两处同改才稳。
- 原语 C：伪造 JSValue（tag=-1）→ 假 JSObject（shape@+0x18、prop@+0x20）→ 假 JSShape（prop_hash_mask=0、prop_count=1、prop[0].atom=`0x80000000|n`）→ 属性数组塞目标 JSValue。
- 原语 C 的约束：假 shape 的 prop_hash_mask 只能是 2^k-1（0/1/3/7……）；设 0 最简单，只有一个桶，查找到 prop[0] 就命中。
- 读是 `o[n]`，写是 `o[n] = v`：写要求 flags 里有 WRITABLE，否则会走 defineProperty 的慢路径，伪造时直接把 flags 设成 NORMAL|WRITABLE。
- 类型混淆：class_id 只有 2 字节，改成 JS_CLASS_ARRAY_BUFFER 一类，同一块内存在不同解释下被访问，方法表与 finalizer 一起换掉。
- 控制流：`class_array[id].finalizer` @+0x08 或 `.call` @+0x18 被间接调用；`byte_code_buf` @+0x20 换成 ROP 链则下一个 SWITCH 直接跳过去。
- 泄漏优先级：dispatch_table 表项（text）、class_array 项（库/堆）、JSString 的 str8 数据（堆），三样都能用原语 A 直接读。
- 低半部泄漏：把对象 JSValue 的 tag 改成 0，`|0`、`>>>0` 拿低 32 位；高半部要读 8 字节或分两次 getUint32。
- 任意写落地前先做回读自检：往自己刚分配的 ArrayBuffer.data 写魔数再读回，确认一致再打目标，避免把关键结构写坏到无法继续。
- 改 prop_count 或 count 之前先看对象后面还有没有可用空间，越界会踩到下一个对象的头部或 malloc 元数据，崩在 free 里而不是读的时候。
- 收尾顺序：先把改坏的 shape/count/class_id 修回去，再触发控制流；顺序错会让进程在 system 之前先崩掉。
- 失败信号：读到全 0 多半是页未映射或指针没对齐；读到堆地址且低 12 位恒定，多半打中的是 tcache 元数据而不是对象。
- 32 位下 payload 只有 32 位，任意读写按 4 字节粒度走，指针也常被截断；原语 A 的形状不变，但 ptr 字段只有 32 位。
- 任意读的稳定性取决于目标是否常驻：读 .data.rel.ro 与堆上的长生命周期对象最稳，读栈要先把栈地址算准，读错页会直接 SIGSEGV 结束进程。
- 开了 Atomics 与 SharedArrayBuffer 时，共享内存走独立分配器；改 data 指针后其他线程可能仍在旧地址读写，崩溃会变成非确定性的，先在单线程脚本里验证原语。

### 6. 版本差异与仍然成立的加固面

- 2021-03-27 到 2024-01-13：JSValue / JSObject / JSShape / JSProperty / JSString 的字段与偏移逐字节未变（已逐字段比对），同一套偏移跨这两个 tag 复用。
- 2024 起 qjsc 产物带 read_only_bytecode：byte_code_buf 指向只读段，改字节码路线作废；纯 qjs 解释执行时字节码在堆上，可写。
- 序列化路径 JS_ReadObject / JS_WriteObject 会重建 bytecode 与 atom，是「受控输入造对象」的入口，很多题把它当加载器用。
- 上游没有 CFI/CET，也没有解释器沙箱；dispatch_table 是间接跳转表但运行期不做完整性校验，唯一阻碍是 RELRO 把它钉死。
- 32 位与 64 位原语不通用：NaN-boxing 下 tag 与 payload 挤在同一个 qword，改 tag 必然连带改 payload，伪造要先解决指针被截断的问题。
- ASAN 只在 Makefile 的 sanitize 目标里加，正常构建不带；自己搭复现环境要分开准备 ASAN 版与非 ASAN 版，别指望一份二进制通吃。
- 官方 Makefile 不显式禁用 PIE，默认取决于工具链；checksec 先行，别按「官方默认非 PIE」写死基址。
- 默认带 -g 的构建会留下内部符号（JS_CallInternal 这类静态函数也在）；strip 之后仍能靠版本串与结构特征定位。
- 版本串位置在 qjs.c 的 `printf("QuickJS version " CONFIG_VERSION)`，字符串进 .rodata，strings 一定能找到。
- 上游 tag 稀疏，版本号就是日期 tag；写题解与 poC 都以 tag 为准，不要用「最新版」这种会漂移的说法。
- CONFIG_BIGNUM、CONFIG_ATOMICS、CONFIG_STACK_CHECK 会改结构体成员与指令集；题目自定义构建时先用 ptype 复核，别直接套本文偏移。
- CONFIG_STACK_CHECK 打开时解释器会检查 stack_size 上界，靠改字节码越界会触发得极早，反而不如走对象字段篡改。
- 新版对 exotic 对象与 typed array 的边界检查更严，但引用计数与 finalizer 的设计没变，GC 类原语仍然成立。
- 复现建议：用同一 tag 的官方源码自己编一份 -g 版，与题目二进制并排跑；偏移对不上就说明题目改过源码，立刻转 ptype。
- 记录习惯：版本串、checksec 结果、关键符号地址、偏移表一起写进题解，换版本时一眼看出哪一处失效。
- 序列化格式与 tag 相关：JS_ReadObject 的头部与 atom 表编码跨版本不通用，拿别的版本的字节流重放会在解析阶段就失败，先同版本试跑。
- quickjs-opcode.h 必须与二进制版本一致；反汇编字节码时用错版本的表，OP 长度会全错，现象是「指令流越走越乱、pc 落在半个操作数上」。

## 攻击链与解题流程

下面五步按「确认环境 → 找入口 → 稳定原语 → 泄漏基址 → 劫持控制流」推进，每一步都给出失败后的退路，避免在错误方向上加码。

### Step 1：确认引擎、版本与构建选项

**目的**：确定是不是 QuickJS、哪个 tag、有没有符号与 PIE，决定后面走堆布局还是走 .data.rel.ro。
**命令**：`strings -a ./qjs | grep -iE "quickjs version|2021-03-27|2024-01-13"`，配 `checksec --file=./qjs` 与 `nm -C ./qjs | grep -E "JS_CallInternal|free_object|js_trigger_gc"`。
**失败分支**：版本串被抹掉就看 tag 枚举特征、内建方法名、`qjs --help` 的选项集合（2024 比 2021 多）；符号全剥则退回纯偏移打法，先用堆喷把对象摆到可预测位置。

> 现场核对：把 strings 命中的版本串与 nm 出来的符号一起记进题解，后面每一步的偏移都靠它对齐；两者不一致时以符号为准。

### Step 2：找到脚本层能摸到的内存入口

**目的**：把「题目允许我做什么」翻译成一个可以反复调用、结果可观测的读写函数。
**命令**：脚本里枚举 `Object.getOwnPropertyNames(this)` 与 `Object.getOwnPropertyNames(ArrayBuffer.prototype)`，对每个可疑函数传超长、负下标、NaN、Infinity 各试一遍，用 print 打出返回值与 length。
**失败分支**：脚本被白名单裁剪时改从序列化入口或 std、os 模块下手；完全不给脚本的题，只在宿主绑定函数里找长度与类型的检查缺口。

> 现场核对：给每个可疑内建分别传 NaN、-1、超大值，看它返回 undefined、抛异常还是交出越界值，三种结果对应完全不同的后续路线。

### Step 3：把越界稳定成任意读写

**目的**：拿到「给定地址读 8 字节、给定地址写 8 字节」这一对原语，且不依赖运气与堆布局。
**命令**：先用一次可控越界改自己伪造的 TypedArray（count @+0x40 与 u.ptr @+0x38 两个字段），再用它读一块已知内容的内存自检，比如刚分配的 ArrayBuffer 的 data。
**失败分支**：改完就崩说明打偏字段或对象已被移动，回 gdb 用 `x/16gx` 逐字段核对；count 改了但指针没跟上，说明命中的是慢路径，要同时改 u.ptr。

> 现场核对：改完对象立刻用 `x/8gx` 打对象头，确认 count 与 ptr 都落在预期偏移、且对象仍可访问，再继续下一步。

### Step 4：泄漏 text 与堆基址

**目的**：把原语接到真实地址上，算出 dispatch_table、class_array、栈上 ROP 链的位置。
**命令**：用原语读 dispatch_table 第一个非空表项拿 text 基址，读 `rt->class_array` 拿库/堆基址，再用一个已知 JSObject 的地址反推堆布局；gdb 侧用 `p &dispatch_table`、`p/x rt->class_array` 交叉验证。
**失败分支**：表项只读不影响读；若 dispatch_table 被立成立即数或裁剪，就改从 JSFunctionBytecode.cpool、JSString 的 str8 数据、finalizer 指针里找代码地址。

> 现场核对：泄漏出的地址低 12 位应当稳定，抖动说明读到的不是目标块，别急着拿去算基址。

### Step 5：劫持控制流并收尾

**目的**：把任意写换成执行流，落到 system 或一段 ROP 链上，并保证收尾时进程不先崩。
**命令**：优先改 `rt->class_array[class_id].finalizer` @+0x08 或 `.call` @+0x18，再触发一次对象释放或内建调用；改不动就改 `byte_code_buf` @+0x20，让下一次 SWITCH 跳到栈上的 ROP 链。
**失败分支**：finalizer 换掉后释放路径可能提前崩，先用异常把触发点包住或换 call 入口；byte_code_buf 方案要求页可写，ROM 模式下无效，回 Step 3 换堆上的伪造对象。

> 现场核对：控制流落地前先在被改的指针上下断点，确认它确实被解引用一次，再换真实目标，避免白改一轮。

调用栈的现场布局速查（x86-64，一帧 0x50 字节）：

```
JSStackFrame: +0x00 prev_frame   +0x08 cur_func(16B)  +0x18 arg_buf
              +0x20 var_buf      +0x28 var_ref_list    +0x38 cur_pc
              +0x40 arg_count    +0x44 js_mode         +0x48 cur_sp
帧内 alloca:  [var_buf/stack_buf] 低地址 ← sp 向上增长 → 高地址 = 保存的 rbp / 返回地址
```

## 常见变体与绕过

- 只给 qjsc 编译产物、脚本不可见 → 先 `readelf -S` 找只读的 bytecode 段，改从 ROM 里的常量池与函数表下手，别浪费时间写字节码。
- 题目开了 Full RELRO 且没有可写函数指针 → 放弃 dispatch_table 与 GOT，转向堆上的 JSObject、JSFunctionBytecode 与 u.array 字段。
- 堆地址随机化强、对象位置飘 → 用 ArrayBuffer 这种自带大块可控 data 的对象做堆喷，把伪造结构固定在可预测的相对偏移上。
- 引用计数被题目刻意保护（脚本不能直接持有对象） → 改走 GC 环，构造互指环让 ref_count 永不归零，再在 finalizer 里做文章。
- 32 位目标 → 偏移按源码注释里的两套值重算（16/24、24/40、28/48），JSValue 换成 NaN-boxing，伪造成本转到 tag/payload 的位运算上。
- 给的是 libquickjs 共享库而不是可执行文件 → 符号多半还在，直接 `nm -D` 拿导出，JS_NewRuntime/JS_NewContext 的调用点就是绑定层。
- 有自定义 exotic 对象（Proxy、带 getter 的内建） → 查 get_own_property 与 define_own_property 是否都做了长度/类型校验，绕过点常在检查与使用不一致。
- 目标带 ASAN 或 hardened malloc → 先确认是不是真堆溢出，很多题其实是逻辑越界（长度算错但仍在分配块内），这类要换到字段篡改。

## 工具与脚本模板

    - qjs / qjsc：官方解释器与预编译器，复现题目行为；qjsc 产物默认带 ROM 字节码
    - checksec：先看 PIE / NX / RELRO，dispatch_table 在 .data.rel.ro，Full RELRO 下改不了
    - gdb + pwndbg：`p &JS_CallInternal`、`x/2gx $rsp`、沿 `rt->current_stack_frame` 逐帧走
    - ptype：`ptype JSValue`、`ptype JSObject`、`ptype JSShape`，现场校准偏移，别背源码
    - ropper / ROPgadget：找 `pop rdi; ret`、`leave; ret` 与栈迁移 gadget
    - pwntools：`p64(-1)` 拼 tag、`p64(addr)` 拼 u.ptr，写交互脚本与伪造结构
    - xxd / hexdump：手工排布假对象，确认 16 字节对齐与字段落点
    - strings：抓版本串与内建名，确认 tag 与是否为 qjsc 产物
    - nm / readelf：找 dispatch_table、class_array、js_trigger_gc 的符号与所在段
    - qjs -d / -T：退出时打印内存统计与分配轨迹，观察 GC 阈值是否被踩到
    - python3：写偏移表与伪造结构的小脚本，改一版结构就重算一次，不手抄常量
    - objdump -d：定位 case_OP_x 的标签地址，核对 dispatch_table 里的表项

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改了 count 读还是崩 | 快路径用的是 uint8_ptr，count 只过了边界检查，指针没跟上 | count @+0x40 与 u.ptr @+0x38 在同一笔越界里连续写两个字段 |
| 释放后立刻被打回 | JS_FreeValue 判据是 --ref_count <= 0，归零即 free，不进延迟队列 | 想留 UAF 就压计数但不触发 free，或抓 finalizer 执行中的窗口 |
| 伪造对象一读就段错误 | tag 高 32 位脏或 u.ptr 未对齐，JS_VALUE_GET_PTR 直接拿去解引用 | 先 p64(0)*2 清零再填，u @+0x00、tag @+0x08，保证 16 字节对齐 |
| 改了 data 视图内容没变 | 视图的 ptr 是创建时从 buffer->data 拷的副本 | JSArrayBuffer.data @+0x08 与视图 u.ptr @+0x38 同改 |
| GC 跑了对象却没回收 | 还有外部引用：栈上 JSValue、var_refs、C 侧裸指针 | 先清引用，或用 JS_SetGCThreshold 压低阈值反复触发验证 |
| 改 bytecode 完全无效 | 2024 的 qjsc ROM 把 byte_code_buf 放在只读段，read_only_bytecode 置位 | 先读标志位，只读就换 class_array 或 dispatch_table 路线 |

- 每改一个字段就用 `x/8gx` 回读确认落点，不要靠「看起来没崩」判断成功。
- 伪造的 JSValue 必须 16 字节对齐，tag 用 `p64(-1, signed=True)` 或 `p64(0xffffffffffffffff)`。
- 任意写落地前先做「写自己已知可读的地址再读回」的自检，避免把目标写坏到无法继续。
- 判断是否二次 free：在 free_object 下断点，看同一指针是否命中两次，命中即说明计数下溢。
- 收尾前回读一遍被改过的 shape、count、class_id，确认与原始值差多少，差值就是需要修回的地方。

## 进阶方向

- 把 ref_count 下溢做成可控的 double free，再用 tcache / fastbin dup 拿任意分配，是 QuickJS 题最稳的收尾方式。
- 研究 JS_ReadObject 反序列化：受控字节流能直接造出 bytecode 与 atom，绕过脚本层白名单。
- 盯 JSClassExoticMethods 的 get_own_property / define_own_property，检查与使用分离的 bug 多在这一层。
- quickjs-libc 的 std / os 模块把文件与进程接口直接暴露给脚本，os.exec 往往就是一条命令执行。
- 32 位 NaN-boxing 分支的原语与 64 位不通用，值得单独写一组偏移与伪造模板。
- 上游 free_object 与 mark_children 的改动是 GC 类 bug 的震中，跟进 commit 比通读整份源码更高效。
- 用 ASAN 版 qjs 做定向 fuzz，重点打 JS_ToInt32 溢出、array.length 截断、typed array 长度乘法这几处。
- 把「对象头 + shape + prop 数组」三件套写成一张偏移表，每道题先用 ptype 校准再动手，长期看比记源码省时间。

## 参考来源

- QuickJS 官方源码发布包（quickjs.c、quickjs.h、quickjs-opcode.h、qjs.c）
- QuickJS 官方使用文档 quickjs.html 与 qjs 命令行手册
- QuickJS 官方仓库的 2021-03-27 与 2024-01-13 两个发布标签
- ECMAScript 2020 语言规范（属性描述符、数组索引与 TypedArray 语义）
- JavaScript 权威指南（对象、原型链与属性特性章节）
- System V AMD64 ABI 文档（调用约定与栈帧布局，用于核对 alloca 区与 ROP 链）
