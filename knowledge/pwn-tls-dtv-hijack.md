---
title: "CTF Pwn - TLS/DTV 劫持与静态 TLS 攻击"
categories: ["pwn"]
topics:
  - "TCB 与 DTV 结构布局"
  - "__tls_get_addr 的快慢路径"
  - "静态 TLS 分配与模块 ID 预测"
  - "link_map 与 _rtld_global 写点"
  - "House of Banana 退出链劫持"
  - "glibc 2.31–2.41 的版本差异"
signals:
  - "binary 含 TLS 段：readelf -lW 输出里出现 TLS 类型的 LOAD"
  - "源码存在 __thread/thread_local 变量，且目标可 dlopen 或 dlmopen"
  - "崩溃点在 __tls_get_addr 或 _dl_allocate_tls_init"
  - "运行时报 cannot allocate memory in static TLS block"
  - "程序中存在 pthread_create，且 TLS 变量在子线程里访问"
  - "glibc 版本 ≥2.34，__free_hook 已不可用"
  - "存在一次可控写（tcache/unsorted bin/link_map），但缺少 libc 基址"
  - "退出阶段崩溃，栈里出现 _dl_fini 或 __run_exit_handlers"
load_when: "目标含 thread_local 变量、dlopen 行为或需要在无 libc 泄漏下做任意读写时加载本文"
---

# CTF Pwn - TLS/DTV 劫持与静态 TLS 攻击

> **适用版本**：glibc 2.31–2.41（x86-64 为主，aarch64 布局对应）；2.34 移除 `__free_hook`，2.35 起 `_rtld_global` 在重定位后只读且 link_map 改为堆分配
> **最后更新**：2026-12-13
> **覆盖**：TCB/DTV 布局、静态 TLS 偏移规则、modid 预测、DTV 改写、link_map/House of Banana、版本差异
> **参考**：Drepper《ELF Handling For Thread-Local Storage》、glibc wiki TLS、MaskRay TLS 长文、binutils/glibc 源码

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

- **`readelf -lW ./chal | grep TLS` 出现 `TLS` 段**：说明程序自己持有 TLS 块，`__tls_get_addr` 会被调用，DTV 是一个真实存在的运行时结构，不是纸面概念。
- **`readelf -sW ./chal | grep TLS` 出现 `TLS` 类型的符号（如 `x@tls`）**：说明存在 `__thread` 变量，配合任意写可以把它变成"读任意地址"的窗口。
- **程序调用 `dlopen`/`dlmopen`**：说明模块 ID 在运行时动态分配，静态 TLS 的 `l_tls_offset` 与 `dtv[modid]` 都可被影响，这是本题的核心变量。
- **出现字符串 `cannot allocate memory in static TLS block`**：说明某库要求 `initial-exec` 模型但 surplus 不够；这既是 DoS 也是利用线索，说明作者刻意压过 surplus 边界。
- **程序 `pthread_create` 后子线程访问 `__thread` 变量**：说明 `_dl_allocate_tls_init` 会在新线程启动时填 DTV，改 `l_tls_offset` 或 TCB 的时机就落在这里。
- **glibc 版本 ≥2.34 且没有任何 hook 可用**：说明必须找新的写目标，`link_map`/`_rtld_global`/TLS 是主流替代路线。
- **手上只有一次堆写（tcache poisoning）但拿不到 libc 基址**：说明 TLS/DTV 路线正合适——改 TCB 里的 `dtv` 指针不需要 libc 地址，只需要堆地址。
- **退出阶段崩溃且栈里有 `_dl_fini`、`__run_exit_handlers`**：说明命中了 exit 链，可走 House of Banana 一类伪造 link_map 的路线。
- **`fs:0x28` 的值与 `readelf` 里 canary 相关逻辑对不上**：说明已经有人改过 TCB，`stack_guard` 被覆盖会直接改变 canary 校验行为。
- **`ldd` 显示 libc 有独立 TLS 段，且程序链接了 `-lpthread`**：说明多线程 + TLS 组合，`pthread_self()` 返回值就是 TCB 地址，是免费泄漏。

决策顺序（命中即走）：

- 先跑 `readelf -lW` 与 `readelf -sW`，确认 TLS 段与 TLS 符号；没有 TLS 就直接放弃本文路线。
- 有 `dlopen` → 先数模块与加载顺序，算出目标库的 modid，再决定改 `l_tls_offset` 还是改 DTV。
- 能从堆泄漏出 `pthread_self()` 的返回值 → 直接改 `fs:0x8` 的 dtv 指针，构造 fake DTV。
- 只能改 link_map → 走 `l_tls_offset` 篡改或 House of Banana，取决于 glibc 版本。
- glibc ≥2.35 且 `_rtld_global` 只读 → 放弃 House of Banana 的经典写点，改走堆上的 link_map 或 DTV。
- 目标是 exit 时执行 → 伪造 `l_info[DT_FINI_ARRAY]`，不要执着于 `__free_hook`。
- 目标只是读 flag → 用 TLS 变量做一次任意读即可，不必构造完整 ROP。

按序执行的补测清单（命中即止）：

1. `readelf -lW ./chal | grep -A1 TLS`：确认 TLS 段存在与大小。
2. `readelf -sW ./chal | grep -i tls`：列出 TLS 符号与偏移。
3. `ldd ./chal; /lib/x86_64-linux-gnu/libc.so.6`：确认 glibc 版本（≥2.34 无 hook）。
4. `LD_DEBUG=libs ./chal 2>&1 | head -40`：看加载顺序，推算模块 ID。
5. `gdb` 里 `p/x $fs_base` 与 `x/8gx $fs_base`：确认 dtv 指针与 TCB 布局。
6. 写一个最小 `dlopen` PoC，测 `__tls_get_addr` 的返回值是否等于 `dtv[modid].val + offset`。

## 核心知识点

### TCB 与 DTV 的内存布局

- x86-64 下 TLS 的根是 TCB（Thread Control Block），`fs_base` 指向它；`pthread_self()` 返回的就是 TCB 地址，常用于泄漏。
- `tcbhead_t` 前几个字段：`tcb`(0x0)、`dtv`(0x8)、`self`(0x10)、`multiple_threads`(0x18)、`gscope_flag`(0x1c)、`sysinfo`(0x20)、`stack_guard`(0x28)、`pointer_guard`(0x30)。
- `fs:0x28` 是 stack canary，`fs:0x30` 是 pointer guard（用于 mangling 函数指针与 setjmp 的 jmp_buf）；改这两个字段能直接影响保护机制。
- `dtv` 字段指向 DTV 数组，数组元素是 16 字节的 `dtv_t` 联合：`{ size_t counter; }` 或 `{ void *val; bool is_static; }`。
- `dtv[0]` 是 generation counter，glibc 在 `_dl_allocate_tls_init` 里用它判断 DTV 是否过期；伪造 DTV 时必须给它一个合理值，否则会被重新分配覆盖。
- `dtv[modid].pointer.val` 指向该模块 TLS 块的基址，`ti_offset` 是变量在块内的偏移，最终地址 = `val + ti_offset`。
- TCB 本身分配在堆上（`__libc_setup_tls` 为初始线程用静态区，其他线程走 `_dl_allocate_tls` 的 malloc），所以堆写可以摸到初始线程之外的 TCB。
- aarch64 用 `tpidr_el0` 指向 TCB，字段顺序与 x86-64 不同，跨架构迁移必须重新取偏移。

```c
/* glibc 的 dtv_t 与 tls_index（精简） */
typedef union dtv {
  size_t counter;
  struct { void *val; bool is_static; } pointer;
} dtv_t;

struct tls_index { size_t ti_module; size_t ti_offset; };
```

### __tls_get_addr 的快慢路径

- 编译器为 `global-dynamic` 模型生成对 `__tls_get_addr` 的调用，参数是指向 `tls_index` 的指针（通常在 GOT 或 .data.rel.ro 里）。
- 通用实现：取 `THREAD_DTV()`，若 `dtv[ti_module].pointer.val` 非空则直接返回 `val + ti_offset`；为空则走 `_dl_update_slotinfo` 分配并填充。
- x86-64 的 TLS GD 序列在调用前用 `lea` 把 `tls_index` 地址放进 `rdi`，因此反编译时看到 `__tls_get_addr@plt` 就能定位所有 TLS 访问点。
- `initial-exec` 与 `local-exec` 模型不走 `__tls_get_addr`，直接 `fs:offset` 访问；这类程序里改 DTV 无效，只能改 `l_tls_offset` 或 TCB。
- 静态 TLS 的 DTV 项在 `_dl_allocate_tls_init` 里被写成 `static_tls_base + l_tls_offset`，`is_static` 置 1；因此改 `l_tls_offset` 能让新线程的 DTV 指向任意地址。
- 快路径没有任何边界检查：只要 DTV 指针与 `val` 可控，`__tls_get_addr` 就是一个天然的"任意地址 + 偏移"计算器。
- `__tls_get_addr` 的 GOT 项本身也可被劫持（partial RELRO 时），但多数发行版对 libc 开了 full RELRO，这条路只在题目自编译 libc 时可用。
- 版本差异：2.31 与 2.35 的 `_dl_update_slotinfo` 在 generation 校验上略有不同，伪造 DTV 时要么绕过校验，要么让 generation 匹配。

```bash
# 观察一次真实的 __tls_get_addr 调用
gdb -q ./chal
(gdb) b __tls_get_addr
(gdb) run
(gdb) p/x *(struct tls_index*)$rdi      # 打印 ti_module / ti_offset
(gdb) finish
(gdb) p/x $rax                          # 返回的变量地址
```

### 静态 TLS 的分配与模块 ID 预测

- 静态 TLS 区在进程启动时一次性分配，大小是 `GLRO(dl_tls_static_size)`，它等于各模块静态块之和加上 `TLS_STATIC_SURPLUS`（glibc 默认 1664 字节）。
- `TLS_STATIC_SURPLUS` 是留给 `dlopen` 时仍想用 `initial-exec` 模型的库的余量；可用 tunable `glibc.rtld.optional_static_tls=<bytes>` 调整，方便本地复现边界。
- `_dl_determine_tlsoffset` 从静态区**高地址向低地址**依次给模块分配 `l_tls_offset`，所以先加载的模块偏移更大，不是从 0 往上长。
- 模块 ID 由 `_dl_next_tls_modid` 顺序分配，`dlopen` 顺序决定 modid；`dlmopen(LM_ID_NEWLM, ...)` 开新命名空间，modid 从头开始，这让预测变简单。
- `l_tls_offset` 的三个特殊值：`NO_TLS_OFFSET`(0) 表示未分配静态块，`FORCED_DYNAMIC_TLS_OFFSET`(-1) 表示强制走动态分配，其余正值才是静态偏移。
- 若某库的 TLS 块大于剩余 surplus，`dlopen` 会失败并打印 `cannot allocate memory in static TLS block`；这可以当作"surplus 已耗尽"的探针。
- 新线程创建时 `_dl_allocate_tls_init` 按 `l_tls_offset` 填充 DTV：静态项写 `static_base + offset`，动态项留给懒分配。
- 因此攻击时序有两种：改已存在线程的 DTV（需要写 TCB），或先改 `l_tls_offset` 再创建新线程（只需要写 link_map）。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| dlopen 报 static TLS 不足 | surplus 耗尽 | 缩小申请或调 tunable 复现 |
| 新线程里 TLS 变量值异常 | dtv 项被写成攻击者地址 | 直接读目标地址 |
| `initial-exec` 库 | 无 `__tls_get_addr` 调用 | 改走 `l_tls_offset` 路线 |

```python
# 静态 TLS 偏移的近似推算（仅供建模，实际以 l_tls_offset 为准）
TLS_STATIC_SURPLUS = 1664

def static_offsets(blocks, surplus=TLS_STATIC_SURPLUS):
    """blocks: [(name, size, align), ...] 按 dlopen 顺序。返回从高到低的偏移。"""
    total = sum(((s + a - 1) // a) * a for _, s, a in blocks) + surplus
    off, out = total, {}
    for name, size, align in blocks:
        size = ((size + align - 1) // align) * align
        off -= size
        out[name] = off
    return out
```

### link_map 与 _rtld_global 写点

- 每个已加载对象有一个 `struct link_map`，关键字段：`l_addr`（加载基址）、`l_name`、`l_info`（动态段指针数组）、`l_tls_modid`、`l_tls_offset`、`l_tls_blocksize`、`l_tls_initimage`、`l_next`/`l_prev`。
- `l_info[DT_FINI]`、`l_info[DT_FINI_ARRAY]`、`l_info[DT_INIT_ARRAY]` 在退出/初始化时被解引用，`D_PTR(l, info)` 等于 `l_addr + d_un.d_ptr`，所以伪造 `l_info` 就能指定任意调用目标。
- glibc 2.31–2.34：`link_map` 与 `_dl_ns` 在 `_rtld_global` 里，存在固定的可写数据段偏移；House of Banana 的经典写点就在这里。
- glibc 2.35 起：`link_map` 改为堆分配，`_rtld_global` 在重定位完成后置于只读段，原先"改 `_dl_ns[0]._ns_loaded`"的写法失效，必须改用堆上的 link_map 或别的写点。
- `l_tls_offset` 位于 link_map 内，一旦能写它，就能在不解 libc 基址的情况下让新线程的 TLS 访问落到任意地址。
- `_dl_fini` 遍历命名空间的 map 链，对每个 map 先跑 `DT_FINI_ARRAY`（逆序），再跑 `DT_FINI`；这条链是 exit 阶段唯一的"用户可控函数调用"来源之一。
- 新版 glibc 在 `_dl_fini` 里增加了对 `l_real`、`l_idx` 的检查，伪造 map 时要让这些字段自洽，否则在调用前就被 `assert` 掉。

| 版本 | link_map 位置 | House of Banana | 备注 |
| --- | --- | --- | --- |
| 2.31–2.34 | `_rtld_global` 内 | 可用 | 固定偏移，需 libc 基址 |
| 2.35+ | 堆分配 | 需改堆上 map | `_rtld_global` 只读 |

### House of Banana 与退出链劫持

- 思路：在可写内存伪造一个 `link_map`，让 `_dl_fini` 认为它是某个 namespace 的已加载对象，从而按 `l_info` 调用攻击者指定的函数。
- 触发点是 `exit()` → `__run_exit_handlers` → `_dl_fini`；不需要程序显式调用 `dlclose`，只要正常退出即可。
- 伪造要点：`l_addr` 设为 0 或已知值，`l_info[DT_FINI_ARRAY]` 指向一块受控内存，其中 `d_un.d_ptr` 是目标函数相对 `l_addr` 的偏移，`d_tag` 必须是 `DT_FINI_ARRAY`。
- `_dl_fini` 调用 `DT_FINI` 时把 `link_map*` 作为第一个参数传入，所以目标函数（或 one-gadget）的 `rdi` 是可控的指针。
- 经典版本还需要把 `_rtld_global._dl_ns[0]._ns_loaded` 改成 fake map 地址；2.35 之后改为污染堆上的 namespace 结构或直接改某个真实 map 的 `l_info`。
- 与 TLS 的组合：`l_tls_offset` 的写点也在 link_map 里，同一块伪造结构可以同时服务两条链。
- 失败模式：`l_info` 数组长度、`d_tag` 校验、`l_real` 自引用任一不对，就会在调用前崩在 `_dl_fini` 内部，看起来像"写点没生效"。

```c
/* 伪造 link_map 的最小骨架（字段偏移以目标 glibc 为准） */
struct fake_link_map {
  ElfW(Addr) l_addr;          /* 常设 0，方便直接放绝对地址 */
  char *l_name;
  ElfW(Dyn) *l_info[DT_NUM + 1];  /* 至少覆盖 DT_FINI/DT_FINI_ARRAY 槽 */
  ElfW(Addr) l_tls_offset;
  struct link_map *l_next, *l_prev, *l_real;
  unsigned int l_tls_modid;
};
```

### 与堆利用原语的衔接

- 本文所有写点都需要一次"可控写"：常见来源是 tcache poisoning、unsorted bin attack、off-by-one 改 size。
- tcache poisoning 改 `fd` 需要堆地址（safe-linking 后要异或 `chunk_addr >> 12`），而 TLS 路线恰好只需要堆地址。
- 已有任意写就不必再走 TLS；TLS 的价值在于"只有堆写、没有 libc 基址"时把堆写升级成任意读写。
- `__thread` 变量做窗口无副作用：读写它不会触发 malloc/free，也不会破坏堆元数据。
- 选窗口时优先挑 `__thread` 的指针或数组，长度 ≥8 字节，且漏洞触发后程序仍会访问它。
- 若程序只在启动阶段访问 TLS 变量，改用 `l_tls_offset` + 新建线程，让新线程首次访问落在攻击者地址。
- House of Banana 与 TLS 共用 link_map 写点：一次写 `l_tls_offset`，一次写 `l_info`，两次写的字段不能互相覆盖。
- 2.35+ 的 `link_map` 在堆上，堆写可直接改 `l_info`，但 `_dl_fini` 的校验字段要一并伪造。
- 写完 DTV 后立刻做一次读验证，再改下一个字段；TLS 攻击的失败常表现为"读到了但值不对"，早验证能省一半时间。
- 与 `setcontext`/`longjmp` 链比较：TLS 链不需要栈迁移，缺点是只能读写、不能直接跳转，通常要配 `DT_FINI_ARRAY`。
- musl 的 DTV 结构不同（内联在 `__pthread` 里），同一套偏移不可移植，换 libc 必须重测。
- 稳定优先：宁可多一次验证读，也不要把整条链压进一次调用。

## 攻击链与解题流程

### Step 1 确认 TLS 与加载模型

**目的**：判断目标是否真的会走 `__tls_get_addr`，以及静态 TLS 是否参与。

**命令**：`readelf -lW ./chal | grep -B1 -A2 TLS; readelf -sW ./chal | grep -i tls; objdump -d ./chal | grep -c __tls_get_addr`

**失败分支**：若二进制没有 TLS 段也没有 `__tls_get_addr` 调用，说明走的是 `local-exec` 或根本没有 thread_local，立刻换题；若只有 `fs:` 直接访问，改走 `l_tls_offset` 或 TCB `stack_guard` 的路线。

### Step 2 测出模块 ID 与静态偏移

**目的**：把 `dlopen` 顺序映射成 modid 与 `l_tls_offset`，为后续伪造 DTV 或改 offset 提供坐标。

**命令**：`LD_DEBUG=libs ./chal 2>&1 | grep -E "calling init|file=" | head -30`，再用 `gdb` 断在 `__tls_get_addr` 打印 `ti_module`/`ti_offset`。

**失败分支**：若 `LD_DEBUG` 被禁用（setuid 或静态链接），用 `gdb` 在 `dlopen` 返回后遍历 `_r_debug.r_map` 链，按 `l_tls_modid` 排序得到同样的信息。

### Step 3 取得一次可控写并定位 TCB

**目的**：拿到堆写或任意写，并泄漏 `pthread_self()` 或 `fs_base`，把写目标定到 `TCB+0x8`。

**命令**：先用题目给的漏洞做 tcache poisoning，写 `pthread_self()` 返回值；`gdb` 里 `p/x $fs_base`、`x/4gx $fs_base` 交叉验证。

**失败分支**：若没有堆泄漏，改用 link_map 路线（写 `l_tls_offset` 不需要 TCB 地址）；若写长度只有 1 字节，改低字节做部分覆盖，配合已知对齐把 DTV 指针挪到可控区。

### Step 4 构造 fake DTV 或伪造 link_map

**目的**：让某次 TLS 访问返回攻击者指定的地址，形成任意读，再升级为任意写。

**命令**：用 `build_fake_dtv(modid, target)` 生成 DTV 数组，写到受控堆块；或按 glibc 版本伪造 `link_map` 的 `l_info`。

**失败分支**：若 `dtv[0].counter` 校验不过，把 generation 设成与 `GL(dl_tls_generation)` 一致；若 `__tls_get_addr` 仍返回旧值，说明该模块是 `initial-exec`，改走 `l_tls_offset` 让新线程重建 DTV。

### Step 5 转成任意读写并取 flag

**目的**：用 TLS 变量当"指针窗口"读写任意地址，完成提权或直接读 flag。

**命令**：在代码里找一个 `__thread char *p;` 或 `__thread uint64_t buf[N];`，把它的 DTV 项指向目标地址，之后普通赋值/读取即任意读写。

**失败分支**：若目标地址不可写（只读段），改用读路径取 flag；若一次只能读固定长度，循环改 `ti_offset` 或改用 `DT_FINI_ARRAY` 直接调 `system`。

## 常见变体与绕过

- **只改 dtv 指针不改数组**：把 `TCB+0x8` 指向一块可控内存，整块内容是伪造 DTV；判据是 `x/gx $fs_base+8` 等于你的堆地址。
- **只改 l_tls_offset 不改 TCB**：改 link_map 后创建新线程，新线程 DTV 自动指向目标；判据是新线程里 TLS 变量读到目标地址内容。
- **dlmopen 新命名空间**：modid 从头分配，预测最简单；判据是同一库两次 `dlmopen` 得到相同 modid。
- **TLS 变量做 OOB 窗口**：`__thread` 数组紧邻 TCB 或其他 TLS 块，越界写直接进 TCB；判据是越界 8 字节后 `fs:0x28` 变化。
- **stack_guard 覆盖**：改 `fs:0x28` 让 canary 校验恒成立；判据是原本必崩的栈溢出返回后不触发 `__stack_chk_fail`。
- **pointer_guard 覆盖**：改 `fs:0x30` 让 mangled 指针可预测；判据是 `setjmp`/函数指针的 mangling 结果变成固定值。
- **House of Banana**：伪造 link_map 让 exit 阶段调用 `DT_FINI_ARRAY`；判据是正常 `return 0` 退出时 `rip` 落到受控地址。
- **__tls_get_addr GOT 劫持**：partial RELRO 下改 GOT 项；判据是下一次 TLS 访问直接跳到 `system`。
- **静态 TLS 溢出探测**：不断 `dlopen` 带大 TLS 的库直到报 surplus 不足；判据是错误串出现的位置与 `TLS_STATIC_SURPLUS` 对得上。
- **aarch64 变体**：`tpidr_el0` 取代 `fs_base`，字段顺序不同；判据是同一偏移读出的值在两种架构上语义不同。

## 工具与脚本模板

- `readelf -lW`：看 TLS 段与 LOAD 布局，确认静态 TLS 是否存在。
- `readelf -sW | grep -i tls`：列出 TLS 符号与 `st_value` 偏移。
- `objdump -d | grep -c __tls_get_addr`：统计 TLS 访问点，判断模型。
- `LD_DEBUG=libs,reloc`：打印加载顺序与重定位，推算 modid。
- `gdb` + `p/x $fs_base` / `x/8gx $fs_base`：直接看 TCB 与 dtv 指针。
- `pwndbg` 的 `tls` / `heap` 命令：快速定位 TCB 与堆块。
- `glibc-all-in-one` + `pwninit`：固定题目 libc/ld，避免本地偏移错位。
- `one_gadget`：exit 链或 fini 调用点的备选目标。
- `ropper`/`ROPgadget`：找 `pop rdi; ret` 与栈迁移 gadget。
- `patchelf --set-interpreter`：换 ld 复现不同 glibc 版本行为。
- `dlmopen` 最小 PoC：验证命名空间与 modid 预测。
- `python3 -m pip install pwntools`：拼 DTV/link_map 结构与远程交互。

```python
#!/usr/bin/env python3
# 依赖：pwntools。构造 fake DTV：dtv[0] 为 generation，dtv[modid] 指向 target。
from pwn import p64, context

context.arch = "amd64"

def build_fake_dtv(modid: int, target: int, generation: int = 1) -> bytes:
    if modid < 1:
        raise ValueError("modid starts at 1; dtv[0] is the generation counter")
    out = bytearray()
    out += p64(generation) + p64(0)          # dtv[0]: counter
    for _ in range(1, modid):
        out += p64(0) + p64(0)               # 未使用模块
    out += p64(target) + p64(1)              # pointer.val / is_static
    return bytes(out)

def tcb_dtv_ptr(heap_leak: int, tcb_off: int = 0x8) -> int:
    """heap_leak 为 pthread_self() 返回值；返回 TCB+0x8 的地址。"""
    return heap_leak + tcb_off

if __name__ == "__main__":
    import sys
    modid = int(sys.argv[1], 0)
    target = int(sys.argv[2], 0)
    sys.stdout.buffer.write(build_fake_dtv(modid, target))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改了 `fs:0x0` 却没用 | dtv 指针在 `fs:0x8` | 确认 TCB 字段偏移，别把 `tcb` 当 `dtv` |
| `__tls_get_addr` 返回旧值 | 该模块走 `initial-exec`，不查 DTV | 改 `l_tls_offset` 并新建线程 |
| fake DTV 被覆盖 | `dtv[0].counter` 与 generation 不匹配 | 设成当前 `dl_tls_generation`，或禁用生成检查 |
| 新线程读到的还是旧地址 | DTV 在 `_dl_allocate_tls_init` 时按 offset 重填 | 先改 `l_tls_offset`，再创建线程 |
| House of Banana 在 2.35 失效 | `_rtld_global` 只读、link_map 在堆上 | 改堆上 map 的 `l_info`，或改用 DTV 路线 |
| exit 前崩在 `_dl_fini` | fake map 的 `l_real`/`l_idx` 不自洽 | 补齐自引用字段，或直接改真实 map 的 `l_info` |
| 本地通远程崩 | glibc 小版本不同（2.31 vs 2.35） | 用同版本 libc + ld，`pwninit` 固定 |

- 验证：`readelf -lW` 的 TLS 段大小与 `dtv` 数组长度一致，说明模块数判断正确。
- 验证：`x/gx $fs_base+8` 指向你写入的堆地址，且 `x/4gx` 读出的结构与 `build_fake_dtv` 一致，才算 DTV 伪造成功。
- 验证：某次 `__tls_get_addr` 返回 `target + ti_offset`，才算任意地址计算生效。
- 验证：通过 TLS 变量读出的 8 字节与 `gdb` 在目标地址 `x/gx` 的结果相同，才算任意读正确。
- 验证：正常 `return 0` 退出时命中伪造的 `DT_FINI_ARRAY` 函数，且 `rdi` 等于 fake map 地址，才算 House of Banana 闭环。

## 进阶方向

- 在 glibc 2.31/2.35/2.39 三个版本上跑同一套 DTV 伪造代码，记录哪些字段从"可写"变成"只读"。
- 用 `dlmopen` 制造可控命名空间，量化 modid 预测误差为 0 的条件。
- 研究 `l_tls_firstbyte_offset` 与对齐规则，构造跨模块的 TLS 越界读写而不触发 `assert`。
- 把 `stack_guard` 与 `pointer_guard` 的覆盖组合成"绕过 canary + 伪造函数指针"的单链，测最短 gadget 数。
- 在 aarch64 上复现整条链，对比 `tpidr_el0` 与 `fs_base` 的字段差异。
- 审计 musl 的 TLS 实现，验证同一套 DTV 思路在非 glibc 环境下是否成立。

## 参考来源

- Drepper《ELF Handling For Thread-Local Storage》：https://www.akkadia.org/drepper/tls.pdf （访问于 2026-12-13）
- glibc wiki TLS 页面：https://sourceware.org/glibc/wiki/TLS （访问于 2026-12-13）
- glibc 手册线程局部存储章节：https://www.gnu.org/software/libc/manual/html_node/Thread_002dSpecific.html （访问于 2026-12-13）
- MaskRay《All about thread-local storage》：https://maskray.me/blog/2021-02-14-all-about-thread-local-storage （访问于 2026-12-13）
- glibc 源码镜像（dl-tls.c、dl-fini.c）：https://github.com/bminor/glibc （访问于 2026-12-13）
- ELF gABI 规范目录：https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html （访问于 2026-12-13）
- glibc malloc 内部结构（配合堆写原语）：https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-13）
- pwntools 文档：https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
