---
title: "CTF Pwn - FORTIFY_SOURCE 检查绕过与边界"
categories: ["pwn"]
topics:
  - "glibc 的 _chk 包装与触发条件"
  - "编译期对象大小推导"
  - "已知检查缺口的函数族"
  - "与 RELRO/栈保护的组合"
signals:
  - "二进制含 __memcpy_chk、__sprintf_chk、__printf_chk 等符号"
  - "目标是已知有 FORTIFY 但仍溢出的场景"
  - "溢出点落在被内联或未插桩的路径"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - FORTIFY_SOURCE 检查绕过与边界

> **适用版本**：glibc 2.17–2.39、gcc 8.5–14.2、clang 12–18；Ubuntu 22.04+/Debian 12+ 默认 `-D_FORTIFY_SOURCE=2`，自编 `=3` 以 gcc 12+ 为准
> **最后更新**：2026-12-10
> **覆盖**：`_chk` 包装的内联机制、`__builtin_object_size` 四种模式的取舍、已知缺口函数族、优化等级与 LTO 对检查强度的影响、与 RELRO/Canary/PIE 的组合关系、从符号到比较式的验证流程
> **参考**：GNU C Library Manual 的 Fortify 章节、GCC 手册 `-D_FORTIFY_SOURCE` 与 `__builtin_object_size` 条目、Clang 的 Fortify 实现说明、glibc 源码 `debug/` 下的 `*_chk.c`、Debian 与 Ubuntu 默认开启 FORTIFY 的发行说明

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

判读分三层：先确认目标到底有没有 FORTIFY（看导入符号），再看每个调用点的 `bos` 是常量还是 `-1`，最后判断溢出点是否落在被内联或未经插桩的路径上。
三层都做完再动手，比看到 `_chk` 就放弃要省一整个小时。

- 含 `__memcpy_chk`/`__strcpy_chk`/`__sprintf_chk` 等符号，说明编译时 `_FORTIFY_SOURCE ≥ 2` 且优化开着，但**不代表**这处溢出会被拦。
- 符号表里一个 `_chk` 都没有，也不等于没开：常量长度的 `memcpy` 在 `-O2` 下会被内联成 `movups`，调用点连同符号一起消失。
- 看到 `*** buffer overflow detected ***` 并收到 `SIGABRT`，是 `__chk_fail` 命中，不是普通段错误；此时要回头找同一个函数里没被插桩的兄弟调用。
- 判决顺序固定：`readelf -s` 定覆盖面，`objdump` 定单点 `bos`，`gdb` 或 `ltrace` 实测是否 abort。
- 看到 `__read_chk` 而非 `read`，说明该处 `nbytes` 与接收缓冲的 `bos` 被比较，下一步查缓冲是否来自 `alloca`/VLA，那里的 `bos` 会退化成 0 或 `-1`。
- 看到 `call __memcpy_chk@plt` 前没有 `cmp`，说明 `bos` 在编译期就是 `-1`，检查体被整体优化掉，下一步直接把该点当普通溢出用。
- 看到 `__sprintf_chk` 但目标缓冲来自堆，说明 `bos` 只能来自 `malloc` 参数，`=2` 下不可知，下一步确认是否用 `=3` 重编译过。
- 看到 `__printf_chk` 且格式串可控，说明 `%n` 被 `_IO_FLAGS2_FORTIFY` 拒绝，下一步改找 `%s` 越界读这类只读原语。
- 看到 `__longjmp_chk`/`__fdelt_chk`，说明确实打开了加固，但要确认真正发生拷贝的那个函数在不在覆盖名单里，别被签名吓退。
- 看到 `__chk_fail` 符号却没有任何 `_chk` 调用，说明符号来自别的路径，下一步用 `objdump -d` 找真实拷贝指令落在哪。
- 看到 `*** buffer overflow detected ***: terminated` 这一整行，说明触发点是较新 glibc 的 `__chk_fail`，下一步按版本对齐 `debug/` 源码。
- 看到同一函数里 `movups` 与 `call memcpy@plt` 并存，说明混着两种形态，下一步对两处分别判 `bos`，不要一并处理。
- 看到 `ltrace` 输出的第四参数是极小值（如 `8`），说明那是结构体成员或数组元素的 `bos`，下一步把溢出扩到相邻元素。

## 核心知识点

### 1. 机制：`__*_chk` 是编译期插入的包装，不是运行时保护

`_FORTIFY_SOURCE` 的分工是：头文件负责把名字改写成 `__builtin___memcpy_chk(...)`，编译器负责把 `__builtin_object_size(dst, flag)` 求成常量，libc 只提供 `__memcpy_chk` 这个最终函数。
因此检查发生在**调用方**，能不能触发完全取决于这一点在编译时看到了什么目标对象；把同一个指针扔进另一个翻译单元，检查就可能消失。
`__memcpy_chk(dst, src, n, destlen)` 的函数体只有一句判断：`if (destlen < n) __chk_fail();`，`__chk_fail` 打印 `*** buffer overflow detected ***` 后 `abort()`。
`__chk_fail` 是 libc 导出的普通符号，abort 前会往 stderr 写一行固定文案（2.34 之后是 `*** buffer overflow detected ***: terminated`），抓这行比看 core 快。
这些 `_chk` 函数集中编译在 glibc 的 `debug/` 编译单元里，只有被引用时才链入，符号表里出现某个名字并不等于它被调用过。
`__memcpy_chk` 与 `__memmove_chk` 的比较式相同，唯一差别是重叠区语义；`__memset_chk` 比较的是 `len` 与 `destlen`，三者不能互相替代。
`bos` 的四种模式由内建函数的第二个参数决定，bit0 管「是否接受不确定结果」，bit1 管「取整体对象还是最近子对象」：

| 模式 | 取的对象 | 意义 |
| --- | --- | --- |
| 0 | 最近子对象，不确定 | 结构体指针只算到第一个成员 |
| 1 | 最近子对象，尽量确定 | 编译期算得出就用，算不出返回 `-1` |
| 2 | 包含的整体对象，不确定 | 数组首元素能拿到整个数组长度 |
| 3 | 包含的整体对象，尽量确定 | `-D_FORTIFY_SOURCE=3` 采用 |

`-D_FORTIFY_SOURCE=2` 用 0/2 两档，`=3` 改用 `__builtin_dynamic_object_size` 与 1/3 两档，可以追踪 `malloc(n)` 里的 `n`。
两种口径的共同点是：**推导失败一律返回 `(size_t)-1`**，而无符号比较里 `-1 < n` 永远为假，检查体于是退化成空操作。
记住这句口诀：`bos` 不是「缓冲区实际有多大」，而是「编译器愿意相信它有多大」；模型越保守，绕过面越大。

### 2. 触发条件：什么时候 `__*_chk` 等于没插

第一类是 `bos` 未知：目标指针来自函数参数、外部返回值、结构体字段解引用、`extern` 全局的间接访问，编译器一律给 `(size_t)-1`，检查被跳过。
第二类是 `bos` 为 0：VLA 与 `alloca` 在模式 0/2 下常退化成 0，此时 `0 < n` 对任何正长度成立，反而**一定** `__chk_fail`；同一段代码在 `=2` 与 `=3` 下行为可能相反，必须实测。
第三类是优化丢失：`_FORTIFY_SOURCE` 依赖内联与常量传播，`-O0` 下 `bos` 基本恒为 `-1`，大量 `_chk` 退化成「带着 `-1` 参数调用普通实现」的形态。
第四类是符号改道：目标自己定义了 `memcpy`，或链接了带同名 `__memcpy_chk` 的静态库，调用会落到别人的实现，检查逻辑由对方决定。
还有一类只在构建系统里出现：`-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` 的组合会让同一工程里混着两种调用形态，符号表看着有、实际路径没有。
补充两条硬约束：glibc 头文件用 `__USE_FORTIFY_LEVEL` 守卫这些宏，而它只在定义了 `__OPTIMIZE__`（`-O1` 及以上）时才被置位，`-O0` 下宏根本不会展开成 `_chk` 调用。
`-Og` 是例外：它定义 `__OPTIMIZE__`，但常量传播很弱，`bos` 依旧多为 `-1`，看到 `-Og` 编出来的目标可以直接按「无检查」估。
`bos` 的推导依赖「对象」而不是「地址」：`char buf[64]` 是对象，`char *p = buf` 之后 `p` 只是指针，只有 `-O2` 能在同一函数内被内联时把两者重新关联上。
`-O2` 的常量折叠会把 `n > sizeof(buf)` 直接折成真，于是 `__chk_fail` 变成无条件调用，反汇编里看不到 `cmp`，只有一条跳向 abort 的 `jmp`。
结构体数组的下标运算会把 `bos` 收缩到单个元素：`arr[i]` 传入 `memcpy` 时 `bos == sizeof(arr[0])`，模式 0/2 都是这个结论。
`extern char buf[]` 是不完整类型，`bos` 恒为 `-1`，这是跨翻译单元最常见的失守点，比函数传参还好用。
实际排查按下面的顺序收敛：

- 先看 `-O` 级别：`objdump` 里出现成组 `movups`/`rep movs` 且没有对应 `call`，说明长度常量已被内联。
- 再看指针来源：循环下标算出的地址、`*(p + off)` 形式，`bos` 只保留到 `p` 的静态类型大小。
- 最后看长度来源：长度若来自 `read`/`recv` 的返回值而非常量，编译器不会替你把它和 `bos` 比一遍。

### 3. 已知缺口函数族：检查的是「声明长度」，不是「实际写入」

`__memcpy_chk`/`__memmove_chk`/`__memset_chk` 的检查式统一是 `destlen < n`，`destlen` 为 `-1` 时永不报警，这是最常见的绕过面。
`__strcpy_chk` 先算 `strlen(src) + 1` 再与 `destlen` 比较，源串没有 NUL 结尾时**读**先越界，表现为 `SIGSEGV` 而不是 fortify abort，容易被误判成「检查没生效」。
`__strcat_chk` 同理会先 `strlen(dest)`，目标未初始化时会读到脏数据，长度结论可能比真实可用空间还小。
`__sprintf_chk` 只把目标 `bos` 当上限传进去，格式化结果的真实长度要到 vfprintf 引擎里才统计；`slen` 为 `-1` 时它退化成普通 `vsprintf`，等于完全不设防。
`__vsnprintf_chk` 的检查式是 `if (slen < maxlen) __chk_fail();`，即「声明的可用长度小于你请求的上限」就直接炸，所以 `snprintf(buf, 4096, ...)` 配小缓冲会立刻 abort，`n` 传小反而安全。
`__read_chk`/`__recv_chk` 比较的是**请求的** `nbytes` 与缓冲 `bos`，而 `recv` 实际可能只写入几个字节，检查偏严；反过来把 `read` 的返回值当长度再做一次拷贝，就绕开了。
`__printf_chk` 通过 `_IO_FLAGS2_FORTIFY` 在引擎内部拒绝 `%n`，但 `%s` 的越界读、超宽字段导致的输出异常仍然存在。
`__fdelt_chk`/`__longjmp_chk` 属于防御性补充，真实二进制里出现频率低；看到它们说明编译选项比较激进，但别推断其余函数都有对应包装。
`__memcpy_chk` 在 `destlen == 0` 时同样会 `__chk_fail`，所以不要把「0 表示未知」和标准库的其他约定混用。
`__getcwd_chk`/`__readlink_chk` 比较的是输出缓冲的 `bos`，结果被截断时不会 abort，只清空内容并置 `errno`。
`__snprintf_chk` 与 `__vsnprintf_chk` 是同一逻辑的两个入口，`n` 的语义一致，导入哪个取决于调用是否展开 `va_list`。
各函数的检查式可以归纳成一张小表，遇到陌生 `_chk` 先按这张表反推它信谁：

| 函数 | 比较式 | 被信任的量 |
| --- | --- | --- |
| `__memcpy_chk` | `destlen < n` | 目标 `bos` |
| `__strcpy_chk` | `strlen(src)+1 > destlen` | 源串终止符 + 目标 `bos` |
| `__vsnprintf_chk` | `slen < maxlen` | 调用方给的 `n` |
| `__read_chk` | `nbytes > buflen` | 请求长度 vs 缓冲 `bos` |

### 4. 内联、LTO 与编译器版本：检查强度随优化等级漂移

常量长度最容易被吃掉：`memcpy(buf, src, 16)` 在 `-O2` 下直接展开成两条 `movups`，`__memcpy_chk` 调用与符号一起消失，「有没有 `_chk`」这种判断在这里失灵。
变量长度只有在编译器能证明 `bos >= n` 时才保留 `cmp`；证明不了就保留调用、把比较让给 libc，而 libc 拿到的 `destlen` 是常量。
LTO 会扩大可见范围：同一个 `static` 函数经 `-flto` 后在调用点可见，`bos` 从 `-1` 变成精确值，检查反而**更严**；遇到「本地能过、线上必炸」先怀疑这一点。
`-fno-builtin` 不像看上去那么有用：`-fno-builtin-memcpy` 会让 `memcpy` 不再被识别成内建函数，`_chk` 包装不再展开，但同时内联优化也一起消失，栈布局会变。
`-D_FORTIFY_SOURCE=3` 需要 gcc 12+/clang 14+，它用 `__builtin_dynamic_object_size` 追踪 `malloc(n)`/`calloc(n)` 的 `n`，堆缓冲也能拿到 `bos`；`=2` 对堆指针一律 `-1`。
clang 的实现有差异：clang 13 起在 `-O1` 以上默认启用 fortify，且对 `strcpy` 系的插桩点比 gcc 更积极，同一份源码两边符号表可能不同。
常量折叠还有副作用：源码里 `if (len > sizeof(buf)) __chk_fail();` 一旦 `len` 是宏常量，整个分支会被折成无条件 abort，看着像检查，其实是 `jmp`。
`-O3` 的向量化让拷贝彻底消失：逐字节循环先被识别成 `memcpy`，再被内联成 `movups`，两层优化各过一遍，符号自然不见。
`-ffreestanding` 或工程内自带的 `string.h` 会让 `__USE_FORTIFY_LEVEL` 相关分支整体不编译，只剩裸函数声明。
gcc 的 `-Wstringop-overflow` 与 fortify 是两条独立机制，前者只在编译期告警，编译通过不代表运行时会拦。
验证当前目标属于哪一档，最省事的办法是本地重编两次（`=2` 与 `=3`），核对同一个函数里 `cmp` 的立即数是否从 `-1` 变成具体值。
三个可操作的观察点：

- 观察点一：`call __memcpy_chk@plt` 之前有没有 `mov edx, <len>` 与 `cmp edx, <bos>` 这一对。
- 观察点二：`movups`/`movdqu` 成组出现且没有 `rep movs`，基本可判定常量长度已被内联，绕开了包装。
- 观察点三：`strings` 里仍留着 `*** buffer overflow detected ***` 只说明链了哪版 libc，不说明这个二进制用过它。

### 5. 组合与绕过：FORTIFY 与 RELRO/Canary 是三条独立防线

FORTIFY 只决定「拷贝类函数有没有被拦」，与 RELRO、NX、PIE、Canary 无直接关系；`Partial RELRO` 下 GOT 仍可写，利用链不因 fortify 存在而改变。
最稳的绕过是让指针「失去身份」：把栈缓冲地址存进堆结构再取出来用，或经 `void *` 参数跨函数传递，`bos` 立刻变 `-1`。
其次是长度可控而目标不可知：`memcpy(dst, src, n)` 里 `dst` 来自 `malloc(atoi(argv[1]))`，`=2` 看不到这块堆的大小，`=3` 才看得到，`=2` 编的目标在这里天然放行。
`alloca`/VLA 的 `bos` 在 0 与 `-1` 之间摇摆，不要假设「一定不检查」或「一定检查」，用 `ltrace` 打一次参数最省时间。
`__printf_chk` 禁掉了 `%n`，但格式串可控依旧能打：`%s` 越界读泄露、超宽字段造成截断或异常写入，都要回到具体 libc 版本确认。
真正「零检查」的路径常常不在 `_chk` 里：手写 `for` 循环拷贝、`strncpy` 后手动补 NUL、`read` 后自己写 `buf[len] = 0`，这些代码根本不受 fortify 覆盖。
把三条防线拆开看，组合关系如下：

| 组合 | 实际影响 |
| --- | --- |
| FORTIFY + 无 Canary | 溢出照常覆盖返回地址，只是拷贝函数可能先 abort |
| FORTIFY + Full RELRO | GOT 只读，改走 hook 或栈上 ROP |
| FORTIFY + PIE | 先泄露基址，再按无检查路径打 |

栈可执行（NX 关闭）时根本不必绕过任何检查，直接 ret2shellcode；fortify 只影响「能不能写溢出」，不影响「溢出之后执行什么」。
`__chk_fail` 会先 `fflush` 再 `SIGABRT`，目标若设了 `SIGABRT` 处理函数或 fork 了子进程，可能看不到崩溃现场，别据此判断「没触发」。
与栈保护组合时，`__stack_chk_fail` 要等函数返回才炸，fortify 在拷贝瞬间就炸，这个时序差是判断触发源的直接依据。
一条实用判据：只要溢出点的长度参数不是编译期常量，且目标指针经过一次外部函数，基本可以按「无检查」处理，把精力放回栈布局和泄露点上。

### 6. 验证方法：从符号到比较式，三步定位

第一步看覆盖面：`readelf -sW ./pwn | grep _chk` 列出所有导入的 `_chk`，同时用 `strings -a` 找 `buffer overflow` 文案，确认 `__chk_fail` 那条路径是否被链入（被 LTO 裁掉时会空）。
第二步看单点：`objdump -d -M intel ./pwn` 找到溢出函数，在 `call __memcpy_chk@plt` 之前找长度装载与 `cmp`；立即数是 `0xffffffff` 就直接判「无检查」。
第三步看运行时：`gdb` 下 `b __chk_fail` 配 `commands` 打回溯，或用 `LD_PRELOAD` 覆盖 `__memcpy_chk` 本体打参数——二进制经 PLT 调用，覆盖本体最可靠。
`__chk_fail` 不要指望用 `LD_PRELOAD` 拦：它由 libc 内部直接调用，不走二进制的 PLT，覆盖通常无效，还会让人误判「检查没触发」。
参数打出来是 `bos = 18446744073709551615`（即 `-1`）就确认放行；是具体值就回到源码确认这个值对应的是不是真正的缓冲区。
最后拿 glibc 源码对表：`debug/memcpy_chk.c`、`debug/strcpy_chk.c`、`debug/vsnprintf_chk.c`、`debug/printf_chk.c` 里的 `if` 就是全部逻辑，没有隐藏分支。

`objdump` 加 `--no-show-raw-insn` 能让 `cmp` 的立即数更清楚，加 `-M intel` 则避免 AT&T 的 `$` 前缀干扰阅读。
`pwntools` 的 `ELF('./pwn').plt` 能直接确认 `_chk` 是否在 PLT 里；不在就说明该调用被内联或被裁掉了。
交叉验证：`ltrace` 打不到 `_chk`、`readelf` 却有符号，多半是调用点被优化掉，符号只是别的函数留下的。
需要看具体比较式时，`grep -n 'chk_fail' debug/` 一次能定位 glibc 全部检查点，每个文件都只有十几行。
- 符号被裁：`__memcpy_chk` 不在 `.dynsym` 而 `objdump` 里有 `movups`，按常量长度内联处理。
- 打不到调用：`ltrace -e '*_chk*'` 一条都抓不到但仍 abort，先确认 abort 是不是来自 `__stack_chk_fail`，别把两个保护混为一谈。
- 版本对齐：`ldd --version` 与 `strings ./pwn | grep GLIBC_` 对不上时，以目标机 libc 为准，本地结论只作参考。

## 攻击链与解题流程

### Step 1：确认是否真的启用 FORTIFY，以及是哪一档

**目的**：先判定检查存在性与覆盖面，避免把 `SIGABRT` 误判成普通崩溃、或把「没有符号」误判成「没有加固」。
**命令**：`readelf -sW ./pwn | grep -E '__(mem|str|sprintf|printf|read|recv).*_chk' ; strings -a ./pwn | grep 'buffer overflow'`
**失败分支**：符号表为空时不要下结论，改查 `objdump -d | grep -c movups` 与 `.comment` 段的编译器版本，确认是不是常量长度被内联。

### Step 2：逐个标出调用点的 `bos` 常量

**目的**：区分「带 `cmp` 的真检查」与「`bos = -1` 的空检查」，把可利用点收缩到一两个。
**命令**：`objdump -d -M intel --no-show-raw-insn ./pwn | grep -B8 '__memcpy_chk@plt'`
**失败分支**：反汇编里没有 `cmp`、长度又装在寄存器时，用 `gdb` 在该 `call` 上下断点，`info registers rcx` 直接读第四参数。

### Step 3：把溢出点赶到 `bos` 丢失的路径上

**目的**：让目标指针经过一次外部函数或堆结构再回到拷贝点，使检查彻底失效。
**命令**：`gdb -q ./pwn -ex 'b __memcpy_chk' -ex 'run < payload' -ex 'p (size_t)$rcx' -ex 'p (size_t)$rcx' -ex 'c'`
**失败分支**：`bos` 仍是具体值时改走长度来源，让 `n` 由 `read` 返回值决定，或把目标放进堆结构体字段（模式 0/2 只算到成员）。

### Step 4：落地利用原语

**目的**：把「无检查的越界写」换成控制流，按目标保护选路线。
**命令**：`checksec --file=./pwn ; readelf -lW ./pwn | grep GNU_RELRO`
**失败分支**：Full RELRO 时放弃 GOT，改打返回地址（无 Canary）、`__free_hook` 一类 libc 钩子，或改走栈上 ROP 链。

### Step 5：验证并固化 exp

**目的**：确认绕过稳定、本地与远程行为一致，再写进解题记录。
**命令**：`python3 -c "from pwn import *; p=process('./pwn'); p.sendline(payload); print(p.recvall(timeout=2)[:200])"`
**失败分支**：本地过远程炸，先比对两边 libc 与编译选项，再怀疑 LTO 让远程的 `bos` 变精确，把 payload 里依赖「无检查」的偏移换掉。

## 常见变体与绕过

- **指针过栈转存**：缓冲地址先写进局部结构体再取出，`bos` 从数组长度退回 `-1`；判据是反汇编里该 `call` 前只有 `mov` 没有 `cmp`。
- **常量长度内联**：`memcpy(buf, src, 16)` 展开成 `movups` 直接落地，符号表里连 `_chk` 都没有；判据是 `.dynsym` 缺失而拷贝指令仍在。
- **堆指针绕过**：`dst` 来自 `malloc(n)` 且 `n` 是运行期值，`=2` 下 `bos` 恒为 `-1`；判据是 `readelf -p .comment` 里没有 `=3` 的痕迹。
- **`strcpy` 先读后炸**：源串无终止符时先越界读，表现为 `SIGSEGV` 而非 abort；判据是崩溃地址落在源串一侧的映射边界。
- **结构体字段截断**：模式 0/2 只看最近子对象，结构体里相邻字段的写入被认为「在对象内」；判据是 `bos` 等于单个成员大小而非整块。
- **`recv` 长度偏严**：检查比较的是请求长度而非实际写入，`nbytes` 传小就能过；判据是 `__recv_chk` 的第四参数等于缓冲 `bos`。
- **自建同名符号**：目标自带 `memcpy`/`memset` 静态实现，链接后包装不再生效；判据是 `nm` 里同地址出现本地定义。
- **`-O0` 编译**：`__USE_FORTIFY_LEVEL` 未被置位，宏压根没展开；判据是 `objdump` 里全是普通 `call memcpy@plt`。

## 工具与脚本模板

先按「定性 → 定量 → 运行时」三步走，命令可整段粘进 shell；缺某个工具时用等价手工法替代，不要跳过定性步骤。

    - `readelf -sW ./pwn | grep _chk`：列出导入的 `_chk` 符号，先判断插桩覆盖面。
    - `objdump -d -M intel --no-show-raw-insn ./pwn`：在 `call` 前找长度装载与 `cmp`，确认 `bos` 是常量还是 `-1`。
    - `gdb -q ./pwn` + `b __chk_fail`：直接观察是否 abort，配合 `bt` 定位是哪个拷贝点触发。
    - `ltrace -e '*_chk*' ./pwn`：打印四个参数，`bos` 为 `-1` 时输出 `18446744073709551615`。
    - `LD_PRELOAD` 覆盖 `__memcpy_chk`：最可靠的运行时探针，二进制经 PLT 调用，覆盖本体必然生效。
    - `strings -a ./pwn | grep 'buffer overflow'`：确认 `__chk_fail` 文案是否被链入，顺带看 libc 版本。
    - `gcc -O2 -D_FORTIFY_SOURCE=2` 与 `=3` 各编一次：差分 `cmp` 的立即数，确证当前档位。
    - `checksec --file=./pwn`：FORTIFY 不在它的输出里，但 RELRO/Canary/PIE 的结论决定了绕过后的落点。
    - `nm -C ./pwn | grep -E ' (memcpy|memset|strcpy)$'`：查本地定义的同名符号，识别「检查被自家实现顶掉」的情况。
    - `readelf -p .comment ./pwn`：读编译器与版本，对上 LTO 与 fortify 档位的推断。
    - `objdump -d --disassemble=<函数名> ./pwn`：单函数视角，避免在几千行反汇编里翻找 `cmp` 与长度装载。
    - `python3 -c "from pwn import *; print(ELF('./pwn').plt)"`：确认 `_chk` 是否真在 PLT，顺带看清导入表与符号名。

覆盖 `__memcpy_chk` 的最小探针：

```c
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stddef.h>
void *__memcpy_chk(void *d, const void *s, size_t n, size_t dl) {
    fprintf(stderr, "[chk] len=%zu bos=%zd\n", n, (ssize_t)dl);
    if (dl != (size_t)-1 && n > dl) fprintf(stderr, "[chk] would abort\n");
    return memcpy(d, s, n);
}
```

编译后用 `LD_PRELOAD` 挂上再跑目标，每个拷贝点的 `len` 与 `bos` 都会打到 stderr，比反复下断点快得多。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 程序直接 abort 并打印 `*** buffer overflow detected ***` | `__chk_fail` 命中，长度确实超过 `bos` | 换溢出点，不要在原地调 payload |
| 崩溃是 `SIGSEGV` 而不是 abort | `__strcpy_chk` 先 `strlen` 后比较，源串无终止符 | 按越界读处理，别当成检查失效 |
| `readelf` 里有 `__memcpy_chk` 但下断点从不命中 | 该调用被常量长度内联，符号是别的调用点留下的 | 用 `objdump` 定位实际拷贝指令 |
| `bos` 打印为 `-1` 却仍然 abort | abort 来自 `__stack_chk_fail`，不是 fortify | 看 `bt` 与触发信号，区分两条路径 |
| 本地能过远程 abort | 远程用 `=3` 或 LTO 编译，`bos` 变精确 | 重编对照，或把目标指针降级为堆上未知指针 |
| `snprintf` 反而更容易炸 | `__vsnprintf_chk` 在 `slen < maxlen` 时直接 `__chk_fail` | 把 `n` 调到不超过真实缓冲大小 |

- 验证：`gdb` 下 `b __chk_fail` 能逐次命中，且每次 `bt` 指向的都是你预期的拷贝点，才算真正理解这条链。
- 验证：`LD_PRELOAD` 探针输出的 `bos` 与 `objdump` 里 `cmp` 的立即数一致，说明静态推断与运行时行为对得上。
- 验证：把 payload 长度从 `bos` 之下逐步加到之上，abort 与否的分界应恰好落在 `bos`，不落在别处。
- 验证：本地 `=2` 与 `=3` 两版各跑一遍，行为差异与源码里的指针来源能一一对应。
- 验证：对同一溢出点下 `b __chk_fail`，两版的命中次数之差应能解释为「堆指针由未知变已知」，解释不通就说明判错了。

## 进阶方向

- 追踪 `__builtin_dynamic_object_size` 在 gcc 12 之后对 `realloc`/`calloc` 的推导边界，哪些写法会让它退回保守结果。
- 研究 LTO 跨翻译单元把 `bos` 从 `-1` 精化为常量后，如何通过 `-fno-lto` 的第三方静态库仍保留绕过面。
- 对比 musl 与 glibc 的 fortify 实现差异，musl 侧哪些 `_chk` 只是空壳。
- 分析 `_IO_FLAGS2_FORTIFY` 在 vfprintf 里的具体拦截点，确认 `%n` 之外还有哪些转换被禁用。
- 收集真实分发版（Ubuntu/Debian/Fedora）默认编译选项差异，建立「哪些符号一定出现」的基线。
- 研究 `_FORTIFY_SOURCE=3` 与 `-fsanitize=address` 共存时的行为，以及 sanitizer 是否会掩盖 fortify 的 abort。
- 追一遍 `__chk_fail` 到 `abort` 的完整路径，确认哪些 hook 能在 abort 之前拿到执行权。

## 参考来源

- GNU C Library Manual，Fortify 相关章节
- GCC 手册，`-D_FORTIFY_SOURCE` 与 `__builtin_object_size` 条目
- Clang 文档中的 Fortify 实现说明
- glibc 源码 `debug/` 目录下的 `*_chk.c` 实现
- Debian 与 Ubuntu 关于默认启用 FORTIFY 的发行说明
- Gentoo 与 Fedora 的加固编译选项基线文档
