---
title: "CTF Pwn - Ruby MRI 内部结构：VALUE、RVALUE 与 C 扩展面"
categories: ["pwn"]
topics:
  - "VALUE 与 RVALUE 布局"
  - "String/Array 缓冲区"
  - "C 扩展与 rb_* API 边界"
  - "GC mark 与悬垂"
signals:
  - "题目给 Ruby 脚本或 gem，允许加载原生扩展"
  - "二进制链接 libruby 或含 rb_* 符号"
  - "题面提到 Marshal/YAML/JSON 反序列化"
  - "崩溃落在 libruby 或 .so 扩展里"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Ruby MRI 内部结构：VALUE、RVALUE 与 C 扩展面

> **适用版本**：MRI 2.7–3.3；64 位构建下 `RVALUE` 40 字节、内联字符串可用 23 字节、内联数组 3 元素这三组常量稳定，Psych 4 起 `YAML.load` 语义变化，tag 位值需以 `include/ruby/internal/special_consts.h` 实测
> **最后更新**：2026-12-10
> **覆盖**：MRI 对象模型、可控缓冲区、从脚本到原生的跳板、CTF 简化
> **参考**：ruby/ruby 源码、docs.ruby-lang.org 的 C API、ObjectSpace 文档、Psych 仓库、Ruby 安全公告

**与既有文章的分工**：本文只讲 MRI 自己的对象布局与 GC 堆，不涉及 glibc 分配器行为（见 `pwn-nonglibc-heap.md`），也不涉及指令级 JIT 编译（见 `pwn-vm-jit.md`）；行文只回答一个问题——哪一行 C 代码把可控缓冲区交给了攻击者。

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

**信号一：附件里同时有 .rb 和 .so**。题目给一份 Ruby 脚本加一个预编译扩展，说明出题人希望你在扩展里找越界，而不是在脚本层找逻辑漏洞。
此时先 `file` 与 `nm -D` 看 `.so` 是否引用 `rb_*` 符号，再决定读哪段 C；若只有 `Init_` 导出而没有 `rb_*` 未定义符号，多半是静态链接进解释器，改看主程序。
反过来，若 `.so` 自己就定义了 `rb_str_new` 之类的符号，说明 libruby 被整块链进去，GOT 劫持的落点也要从 `libruby.so` 换成主程序。

**信号二：二进制动态链接 libruby**。`ldd ./chall | grep ruby` 有输出、`readelf -d` 出现 `libruby.so.3.x` 时，漏洞通常落在宿主程序自己写的 `rb_define_method` 回调里。
这类回调拿到的是 `VALUE`，误当裸指针解引用就是最直接的崩溃点，也是最快的突破点。

**信号三：题面出现 Marshal/YAML/JSON 字样**。反序列化在 MRI 里天然等价于"任意类实例化 + 任意 `_load` 方法调用"，一旦 `unsafe_load` 或 `create_additions: true` 打开，脚本层就能直接拿到命令执行。
这条路径不需要内存破坏，优先级永远排在二进制分析之前。
官方文档也把 `Marshal.load` 的可信输入前提写得很直白——它面对不可信数据没有白名单机制，等价于任意代码执行。

**信号四：崩溃落在 libruby 内部**。`gdb` 回溯出现 `rb_gc_mark`、`rb_str_modify`、`gc_sweep` 之类的帧，说明是 GC 或写屏障被破坏，而不是普通栈溢出。
往下看 `flags` 字段与对象长度字段是否被写脏，两者同时异常时基本可以锁定对象头被覆盖。
把 `flags` 和 `len` 一起 dump 出来，对照 `RVALUE` 40 字节边界，就能判断是对象头被踩还是堆块越界。

**信号五：版本号决定一切**。`ruby -v` 拿到的 3.0、3.1、3.2 在 `YAML.load` 语义、`ObjectSpace._id2ref` 可用性、`RSTRING` 内联判定上都有差异。
同一份 exp 换版本就失效是常态，先钉版本再动手，别在 3.3 上调试 2.7 的 gadget。

Triage 决策（按序命中即停）：
1. 脚本层能调 `Marshal.load` / `YAML.unsafe_load` / `JSON.parse(create_additions: true)` → 走反序列化 RCE，不碰内存。
2. 允许 `require` 自编译扩展或 `.so` 已存在 → 直接写 `system()` 的 C 扩展，绕过一切内存对抗。
3. 二进制链接 libruby 且回调里有 `memcpy`/`RSTRING_LEN` 混用 → 走字符串越界读写。
4. 崩溃在 `gc_sweep`/`rb_gc_mark` 且对象长度可疑 → 走 mark 位破坏造悬垂。
5. 以上都不成立 → 回到 `pwn-nonglibc-heap.md` 看 MRI 自有堆页的元数据。

## 核心知识点

### 1. VALUE 与 RVALUE：带 tag 的指针与 40 字节槽位
`VALUE` 是 `uintptr_t` 的别名，不是裸指针：低 3 位是立即数标记（`RUBY_IMMEDIATE_MASK 0x07`），Fixnum 用 `(n << 1) | 1`，flonum 把双精度位模式右移后置 `RUBY_FLONUM_FLAG`，符号置 `RUBY_SYMBOL_FLAG`。
`Qfalse=0x00`、`Qnil=0x08`、`Qtrue=0x14`、`Qundef=0x34` 是 64 位 `USE_FLONUM` 构建的取值，32 位构建是 0x00/0x02/0x04/0x06，混用两套常量是新手最常见的崩溃原因。
非特殊常量才指向 `RVALUE`：`RBasic{flags, klass}` 占前 16 字节，所有 `struct R*` 都把它放在偏移 0，整个 union 在 64 位下正好 40 字节。
这个 40 同时决定 `heap_page` 的槽位数与 `flags` 里 mark 位的可预测性，所以第一条必须背下来。
布局上的另一个推论：`heap_page` 以 16KB 对齐、`RVALUE` 定长 40 字节，任意对象地址的低位都落在固定区间，这让"从泄露值反推槽位、再反推相邻对象"成为可能。

```c
#define RUBY_IMMEDIATE_MASK 0x07
#define RB_IMMEDIATE_P(x)    ((VALUE)(x) & RUBY_IMMEDIATE_MASK)
#define RB_TEST(x)           ((VALUE)(x) != RUBY_Qfalse)
#define RB_SPECIAL_CONST_P(x) (RB_IMMEDIATE_P(x) || !RB_TEST(x))
#define RB_FIXNUM_P(x)  (((VALUE)(x) & RUBY_FIXNUM_FLAG) != 0)
#define RB_NIL_P(x)     ((VALUE)(x) == RUBY_Qnil)
/* 只有特殊常量之外才是对象指针，才能安全取 RBasic */
#define RB_OBJ_FLAGS(x) (RANY(x)->basic.flags)
```

失败分支：把 `VALUE` 当裸指针解引用，命中 `Qnil=0x08` 直接 SIGSEGV——先用 `RB_SPECIAL_CONST_P` 挡掉立即数，再进 `RANY`。

### 2. String 与 Array：内联与堆分配的分界
`struct RString` 在 64 位下只有 40 字节：16 字节 `RBasic` 之外剩 24 字节内联缓冲区，长度被压进 `flags` 的高位，所以 `RSTRING_EMBED_LEN_MAX` 是 23（留 1 字节给 `\0`）。
超过 23 字节时 `as.heap.ptr` 指向 `malloc` 出来的块，`as.heap.len` 才是权威长度；`RARRAY` 同理，`RARRAY_EMBED_LEN_MAX` 为 3，第 4 个元素起才上堆。
缺陷点就在这里：`RSTRING_LEN` 与 `RSTRING_PTR` 读的是同一结构里的两个字段，只要有一条写路径改到 `len` 却没同步改 `ptr`（或反过来），后续任何 `memcpy`/`rb_str_cat` 都是越界。
CTF 里改 `len` 的常见入口是扩展先 `memcpy(RSTRING_PTR(dst), src, n)`，再手写 `RSTRING_LEN(dst) = n`，第二步那行就是漏洞本体。
还有一个容易忽略的点：对 embed 串，`RSTRING_LEN` 读的是 `flags` 里的位段，`STR_EMBED_P` 判的也是同一位段，两者一旦不同步（例如扩容后没清 embed 标记），读出的长度和真实缓冲区就不是一回事。
数组侧同样有三条分支：`ARY_EMBED_P` 走 `as.ary`，普通堆数组走 `as.heap.ptr`，共享数组（`RARRAY_SHARED_ROOT_FLAG`）的 `ptr` 指向 root 的缓冲区，写原语前必须把分支打全。

```c
static char *s_ptr(VALUE s) {
    if (STR_EMBED_P(s)) return RSTRING(s)->as.embed.ary;
    return RSTRING(s)->as.heap.ptr;
}
long n = RSTRING_LEN(s);          /* 内联串：改这里会打穿 24 字节缓冲区 */
VALUE *a = RARRAY_PTR(v);         /* ARY_EMBED_P 时指向 as.ary，长度 > 3 才上堆 */
```

失败分支：以为 `RSTRING_PTR` 一定可写——内联串的 `ary` 就在 `RVALUE` 里，写超 23 字节直接踩坏下一个堆页槽位的 `RBasic`。

### 3. C 扩展：注册表、TypedData 与 dfree
`rb_define_method(cMy, "name", fn, arity)` 只做一件事：把 C 函数指针写进该类的 method entry 表，调用时由 `rb_call` 取出并传 `VALUE self, ...`。
因此扩展里所有入参都是 `VALUE`，检查靠 `rb_check_typeddata` / `StringValuePtr` 这类宏，没有编译器帮你把关类型。
`TypedData_Wrap_Struct` 把 `void *` 与一张 `rb_data_type_t` 绑定，其中 `dfree` 回调在对象被清扫时恰好调一次——双 free、悬垂指针、`free` 后再 `TypedData_Get_Struct` 拿到旧指针，全部源于这一行注册。
`StringValuePtr` 会在非 String 时调 `to_str`，`rb_str_new(ptr, len)` 复制 `len` 字节，两者都不校验 `ptr` 指向的块是否真有 `len` 长。

```c
static void my_free(void *p) { free(p); }
static size_t my_size(const void *p) { return 64; }
static const rb_data_type_t my_type = {
    "My", { 0, my_free, my_size, 0 }, 0, 0, 0
};
static VALUE my_new(VALUE self) {
    return TypedData_Wrap_Struct(cMy, &my_type, malloc(64));
}
void Init_my(void) { cMy = rb_define_class("My", rb_cObject);
    rb_define_method(cMy, "initialize", my_new, 0); }
```

失败分支：`dfree` 里 `free` 了却把指针留在 `data` 上，下一次 `TypedData_Get_Struct` 读出悬垂地址——典型 UAF，靠 `GC.start` 或 `obj = nil` 触发。

### 4. 反序列化面：Marshal、YAML 与 JSON additions
`Marshal.load` 还原对象时会调用目标类的 `_load`（旧名 `marshal_load`），这是语言规范定义的钩子，本身不是漏洞。
但钩子调用哪个类由攻击者的字节流决定，"能控 payload"就等于"能选 gadget 类"，配上库里任意一个 `_load` 里做 `eval`/`system` 的类就是 RCE。
`YAML` 侧 Psych 4（Ruby 3.1 起）把 `YAML.load` 改成 `safe_load` 语义，只允许基本类型；`unsafe_load` 才还原任意类并走 `init_with`/`yaml_initialize`。
`JSON.parse(payload, create_additions: true)` 会读 `json_class` 键并调对应类的 `json_create`，默认 `create_additions: false` 时该键被忽略。
手工构造 Marshal 流容易在 `TYPE_LINK` 与对象图编号上翻车，实战更稳的做法是先用 `Marshal.dump` 序列化一个同构对象，再逐字节改类名并同步改长度字段。
判断目标用哪套 YAML 语义，最省事的是先跑 `ruby -e 'p Psych::VERSION'`，4.0 以上再考虑 `unsafe_load`。

```ruby
class Evil
  def _load(s) = system("id")        # Marshal 钩子
  def init_with(c) = system("id")    # Psych 钩子
end
Marshal.load(payload)                # 只要 payload 里指名 Evil 就触发
YAML.unsafe_load(File.read("x.yml")) # safe_load 不会还原任意类
JSON.parse(payload, create_additions: true)  # 读 json_class 调 json_create
```

失败分支：拿 `YAML.load` 打 3.1+ 却说"没反应"——版本早已切成 safe 语义，必须换 `unsafe_load` 或显式 `permitted_classes`。

### 5. GC 与 mark：flags 位与 page 映射
MRI 用 `heap_page` 管理对象：一个 page 通常 16KB，按 `RVALUE` 40 字节切成约 409 个槽位。
由对象地址右移 `HEAP_PAGE_ALIGN_LOG` 反查 page，再对 `HEAP_PAGE_SIZE` 取模得槽序号，这两个宏就是"从 `VALUE` 找到对象头"的全部秘密。
标记阶段 `rb_gc_mark` 只做两件事：把 `flags` 里的 mark 位置 1，并把该对象压进 `mark_stack` 等待扫描子引用；只有从 root（VM 栈、全局变量、`rb_gc_register_address`）可达的对象才会被 mark。
因此任何能写 `flags` 的越界，都能让一个"活着"的对象漏 mark：它引用的子对象在 sweep 阶段被回收，父对象还留着裸指针——这就是可稳定复现的悬垂。
mark 之后还有 `rb_gc_mark_movable` 与 `gc_mark_children`：前者在压缩模式下记录移动后的新地址，后者按 `klass` 的类型表遍历子引用，所以 `klass` 被写坏时崩溃往往发生在 mark 阶段而不是使用阶段。
`flags` 里另一位值得关注的是 `FL_WB_PROTECTED`：老年代对象被写时本应触发写屏障，位被清掉后年轻代引用不会被记录，增量 GC 直接漏扫。

```c
/* 简化映射，真实实现还要减去 page header，需以 gc.c 为准 */
#define HEAP_PAGE_ALIGN_LOG 14
#define HEAP_PAGE_SIZE      (1UL << HEAP_PAGE_ALIGN_LOG)   /* 16KB */
#define RVALUE_SIZE         40UL
#define GET_PAGE(o)   (&heap_pages[(uintptr_t)(o) >> HEAP_PAGE_ALIGN_LOG])
#define SLOT_INDEX(o) (((uintptr_t)(o) & (HEAP_PAGE_SIZE - 1)) / RVALUE_SIZE)
```

失败分支：以为 mark 是引用计数——它不是，`rb_gc_mark` 的位被清掉后对象会在下一次 `GC.start` 立刻消失，用 `ObjectSpace` 计数就能看出少了一个。

### 6. 实战路径：从脚本拿到 system()
最短两条路：其一，允许加载原生扩展时直接编译一个 `.so`，在 `Init_*` 里调 `system()`，用 `require` 或 gem 的 `extconf.rb` 触发。
其二，反序列化可用时构造 `Marshal`/`YAML` payload 选中带 `_load` 的类，全程不碰内存，成功率最高。
需要泄露时，Ruby 3.x 的 `object_id` 已改成序号而非地址，`ObjectSpace._id2ref` 也受限（具体版本需实测），更可靠的是从扩展里 `printf("%p", (void *)ptr)`，或看 `GC.stat` 的页数变化推断堆布局。
`--enable-shared` 构建的 `libruby.so` 让 `LD_PRELOAD` 与符号劫持成为可能，`RUBYOPT=-r/path/x` 则是无需改脚本的加载入口。
还有一条冷门路径：题目只给脚本执行权、不给写文件权时，用 `RUBYOPT` 注入的 `.rb` 再去 `require` 一个已存在的 `.so`，把两步拆开绕过文件写检查。
落到命令执行时，Ruby 层有 `Kernel#system`、`IO.popen`、`Process.spawn` 三个等价入口，选没被过滤的那个。

```ruby
p GC.stat(:heap_allocated_pages)          # 观察堆是否在涨
p ObjectSpace.count_objects                # 对象计数，验证悬垂
# 最短路径 A：能写文件 + 能 require
File.write("/tmp/x.rb", "system('sh')"); require "/tmp/x.rb"
# 最短路径 B：反序列化
Marshal.load(File.binread("payload.bin"))
```

失败分支：指望 `object_id` 直接给出地址——3.x 下它是递增序号，泄露要靠扩展里的 `%p` 或 `GC.stat` 差分。

## 攻击链与解题流程

### Step 1：钉版本与攻击面
**目的**：确定是 MRI 还是 mruby/JRuby，以及脚本层是否已经能执行代码。
**命令**：`ruby -v`、`strings ./chall | grep -E "^ruby [0-9]"`、`nm -D ./chall | grep -c " rb_"`
**失败分支**：`nm` 无 `rb_` 符号说明是静态链接或 mruby，改看 `mrb_*` 前缀，本文其余步骤不适用。

### Step 2：定位扩展入口
**目的**：找出 `Init_*` 注册了哪些方法，哪个回调的入参直接来自脚本。
**命令**：`nm -D ext.so | grep Init_`、`objdump -d ext.so | grep -A20 "<Init_"`、`strings ext.so | grep -E "^(get|set|read|write)"`
**失败分支**：方法全是固定 arity 的 `rb_define_method`，改看 `rb_define_singleton_method` 与 `rb_define_global_function`，后者常被忽略。

### Step 3：验证越界原语
**目的**：确认 `len` 与 `ptr` 是否可被分别改写，构造可复现的读写原语。
**命令**：`ruby -e 'require "./ext"; o=Ext.new; o.set("\x41"*64)'` 配合 `gdb --args ruby -e ...` 断在 `memcpy`
**失败分支**：内联串（≤23 字节）不触发堆越界，输入必须超过 `RSTRING_EMBED_LEN_MAX` 才走 `as.heap.ptr`。

### Step 4：泄露地址
**目的**：拿到 `libruby.so` 基址或堆地址，为改写 `dfree`/函数指针做准备。
**命令**：扩展里插 `fprintf(stderr, "%p\n", (void *)RSTRING_PTR(s))`，或用 `GC.stat` 与 `ObjectSpace.each_object` 差分
**失败分支**：ASLR 下每次地址不同，先 `setarch -R` 关随机化确认偏移可复现，再回真实环境换算基址。

### Step 5：转原生执行
**目的**：把读写原语换成 `system()` 调用，或直接走反序列化。
**命令**：`TypedData_Wrap_Struct` 的 `dfree` 覆盖为 `system`，或 `Marshal.load` 打 `_load` gadget
**失败分支**：`dfree` 触发时机不确定，先用 `GC.start` 强制一轮；对象被常量持有时永不回收，需先置 `nil`。

## 常见变体与绕过

- 内联串绕过：长度 ≤23 字节的 String 不分配堆块，越界写直接踩 `RVALUE` 邻居，偏移算法与堆版本完全不同，必须先判 `STR_EMBED_P`。
- Psych 版本分叉：Ruby 3.1+ 的 `YAML.load` 已是 safe 语义，payload 要改走 `unsafe_load` 或 `permitted_classes: [Evil]`，否则静默返回 Hash。
- 冻结字符串：`# frozen_string_literal: true` 下 `rb_str_modify` 抛 `FrozenError`，但 C 扩展里直接写 `RSTRING_PTR` 完全绕过该检查。
- 符号表不可回收：`rb_intern` 造出的 Symbol 永久驻留，用它当"稳定地址"做泄露基准，比对比堆对象可靠。
- GC 压缩：3.0 起有 `GC.compact`，被移动过的对象地址失效，写死偏移的 exp 需在压缩后重算，或先 `GC.disable`。
- 静态链接：`--disable-shared` 构建无 `libruby.so`，`LD_PRELOAD` 失效，改打 `.so` 扩展自身的 GOT 或主程序的 `rb_*` 调用点。

## 工具与脚本模板

扩展骨架，`extconf.rb` 加一个 `x.c` 即可编出能被 `require` 的 `.so`；`-I` 参数指向头文件目录，由 `ruby -e 'puts RbConfig::CONFIG["rubyhdrdir"]'` 给出：

    ruby extconf.rb && make          # 生成 Makefile 并编译
    ruby -I. -r./x -e 'p X.new'      # 直接 require 当前目录的扩展

`gdb` 挂 Ruby 进程时固定断在 GC 清扫与字符串写检查上，避免被解释器噪声淹没；`p/x` 直接读 `flags` 看 mark 位是否被改写：

    gdb --args ruby -e 'require "./x"; X.new.fuzz'
    (gdb) b gc_sweep
    (gdb) b rb_str_modify
    (gdb) p/x ((struct RBasic *)$rdi)->flags

批量对比不同版本的字段偏移，用 `ruby -e` 直接打印常量，别查文档猜；三条命令分别对应版本、堆页数、对象计数：

    ruby -e 'p RbConfig::CONFIG.values_at("ruby_version","arch")'
    ruby -e 'p GC.stat(:heap_allocated_pages)'
    ruby -e 'p ObjectSpace.count_objects'

三条输出的取舍：`ruby_version` 决定反序列化语义，`heap_allocated_pages` 决定悬垂窗口大小，`count_objects` 用来确认 mark 位是否失效。
落笔前按下面的清单逐条打勾，任何一条没过都先回去补证据，别急着写 exp：

    [ ] ruby -v 与 ldd 结果已记录，确认 MRI 版本与链接方式
    [ ] 目标方法来自 rb_define_method 还是 singleton/global 注册
    [ ] 触发路径能越过 RSTRING_EMBED_LEN_MAX 与 ARRAY_EMBED_LEN_MAX
    [ ] 泄露值经 %p 验证，且 GC.compact 已关闭或已重算偏移
    [ ] dfree 覆盖点确认会被调用（对象非常量持有）
    [ ] 反序列化分支已排除，或在 exp 里保留为备选

## 易错点与验证

验证顺序固定为三步：先用 `ruby -v` 对齐语义，再用 `GC.stat` 与 `ObjectSpace` 确认对象存活状态，最后才在 `gdb` 里下断点看字段。
下表六条覆盖实际调试中最常走错的分支，逐条对照后再回写 exp。

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `VALUE` 当裸指针 | 命中 `Qnil=0x08` 立即 SIGSEGV | 先用 `RB_SPECIAL_CONST_P` 过滤立即数 |
| 认为内联串也上堆 | 输入 16 字节时越界"没效果" | `RSTRING_EMBED_LEN_MAX` 为 23，超过才走 `as.heap.ptr` |
| 在 3.1+ 用 `YAML.load` 打 gadget | 静默返回 Hash，无副作用 | 改用 `unsafe_load` 或显式 `permitted_classes` |
| 指望 `object_id` 泄露地址 | 拿到的是递增序号 | 3.x 已改语义，用扩展内 `%p` 或 `GC.stat` 差分 |
| 认为 `dfree` 一定会跑 | 对象被常量持有，永不回收 | 先置 `nil` 再 `GC.start` 强制一轮 |
| 静态链接仍用 `LD_PRELOAD` | 无 `libruby.so`，劫持无效 | 先 `ldd` 确认链接方式，再改打扩展自身 GOT |

## 进阶方向

- 研究 `heap_page` 的 `freelist` 与 `T_NONE` 槽位复用，构造 MRI 自己的堆风水，而不是借用 glibc 经验。
- 分析 `GC.compact` 的 pinned 标记与移动表，找出压缩期间地址失效的窗口。
- 逆向 `rb_vm_exec` 的指令派发，把 `iseq` 字节码与 C 扩展回调对应起来做污点追踪。
- 跟踪 Psych 4 的 `permitted_classes` 白名单实现，寻找绕过 safe 语义的解析器边界。
- 在 `--enable-shared` 构建上做 `LD_PRELOAD` 符号劫持，验证 `rb_*` 调用点能否被整体替换。

## 参考来源

1. ruby/ruby 官方仓库（`gc.c`、`string.c`、`include/ruby/internal/special_consts.h`） — https://github.com/ruby/ruby 访问于 2026-12-10
2. Ruby C API 文档站（`VALUE`、`rb_define_method`、`TypedData`） — https://docs.ruby-lang.org/en/3.3/ 访问于 2026-12-10
3. ObjectSpace 类文档（`_id2ref`、`each_object`、`count_objects`） — https://ruby-doc.org/core-3.2.0/ObjectSpace.html 访问于 2026-12-10
4. Psych（Ruby YAML 实现）仓库 — https://github.com/ruby/psych 访问于 2026-12-10
5. Ruby 安全公告页（版本相关的反序列化与解释器问题） — https://www.ruby-lang.org/en/security/ 访问于 2026-12-10
6. 编写 C 扩展的官方说明（`extconf.rb` 与 `Init_*` 约定） — https://docs.ruby-lang.org/en/3.3/extension_rdoc.html 访问于 2026-12-10