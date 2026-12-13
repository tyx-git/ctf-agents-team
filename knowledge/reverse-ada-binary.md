---
title: "CTF Reverse - Ada 程序与 GNAT 运行时逆向"
categories: ["reverse"]
topics:
  - "GNAT 运行时与 elaboration"
  - "Ada 类型/子类型检查与异常"
  - "任务与 rendezvous 结构"
  - "符号与调试信息还原"
signals:
  - "二进制含 adainit/adafinal 或 GNAT/Ada 相关字符串"
  - "符号名带 __gnat_ 前缀或 .ada 源文件引用"
  - "启动即调用 elaboration 检查并打印约束错误"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Ada 程序与 GNAT 运行时逆向

> **适用版本**：GNAT 4.9–14.x（FSF GCC 的 Ada 前端与 GNAT Pro 同源）、libgnat/libgnarl 静态或动态链接、GNAT 7.x 之后的 `-gnato` 默认行为
> **最后更新**：2026-12-10
> **覆盖**：adainit/adafinal 与 elaboration 顺序、约束检查与异常展开、fat pointer 与判别式记录、任务/保护对象/rendezvous、DWARF 类型还原、check 调用点定位路线
> **参考**：Ada Reference Manual、GNAT User's Guide、GNAT Reference Manual、GNAT 运行库源码、GDB 手册 Ada 章节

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

- `main` 的前三个 `call` 若是 `__gnat_initialize` → `adainit` → Ada 主过程，业务逻辑一定在第三段之后。
- 大量 `call __gnat_rcheck_CE_*` 且紧跟比较/跳转，说明每个 check 点都是一条输入约束，不是错误处理。
- 形如 `(ptr, len)` 的双参数加逐字节循环，多半是 `String` 比较，flag 常在这里被逐位验证。
- 只读段出现 `raised CONSTRAINT_ERROR : xxx.adb:42`，说明异常信息可被拿来定位，甚至直接当泄漏点。
- `pthread_create` 配合"owner 比较 + mutex lock"的形状，说明是任务/保护对象题，flag 可能藏在竞争顺序里。

**信号一：符号表出现 `adainit`/`adafinal`/`_ada_<unit>`**
看到 `adainit` 与 `adafinal` 成对出现、中间夹着一串 `_ada_*` 或 `___elabb`，说明这是 GNAT 绑定器生成的 main，下一步查 `adainit` 里的 `call` 顺序还原单元依赖。

**信号二：`__gnat_` 前缀符号**
看到 `__gnat_rcheck_CE_Range_Check`、`__gnat_raise_exception`、`__gnat_elaboration_check` 这类符号，说明链接了 libgnat/libgnarl 且检查没有被关闭，下一步按 check 调用点反推输入约束。

**信号三：`.adb`/`.ads` 源文件名与行号字符串**
看到只读段里有 `foo.adb` 并跟着行号（常见于 `Exception_Information` 与 check 的参数），说明是带调试信息的构建，下一步用文件名加行号对回异常与 check。

**信号四：动态依赖里出现 `libgnat-<版本>` 或 `libgnarl`**
看到 `DT_NEEDED` 里有 `libgnat-13` 之类，说明运行时是动态链接，`__gnat_*` 全走 PLT，下一步在 `readelf -r` 的重定位表里找被调用的运行时入口。

**信号五：程序主动打印 `raised CONSTRAINT_ERROR`**
看到它对任意输入回一句 `raised CONSTRAINT_ERROR : ...`，说明它自己接了异常并打印，下一步把异常消息当 oracle，逐个 check 试探哪个先失败。

| 观察 | 结论 |
| --- | --- |
| `adainit` 与 `___elabb` 成串出现 | GNAT 编译，先还原 elaboration 顺序 |
| `libgnat-*.so` 出现在 `DT_NEEDED` | 动态链接，符号走 PLT，可用 `LD_PRELOAD` 替换 |
| 只有 `.adb` 字符串、没有 `__gnat_rcheck` | `-gnatp`/Suppress，改走纯数据流分析 |
| 多个 `pthread_create` 加保护对象符号 | 任务题，先 `info tasks` 再定断点 |

    strings -a -n 5 ./chall | grep -E '__gnat|\.adb|raised|GNAT'
    readelf -sW ./chall | grep -E 'adainit|adafinal|___elabb|_ada_'
    readelf -d ./chall | grep NEEDED
    objdump -d --disassemble=adainit -M intel ./chall | head -60

## 核心知识点

### 1. 程序结构与 elaboration

GNAT 把程序拆成三层：绑定器生成的外壳、每个库单元自己的 elaboration 例程、libgnat 里的运行时入口；业务代码夹在第三层之后。

- 规格（spec）与主体（body）各生成一个 elaboration 例程：`<unit>___elabb` 初始化规格里的声明，`_ada_<unit>` 执行主体里的语句。
- `gnatbind` 生成绑定文件（`b~main.adb`），其中的 `procedure main` 依次调用 `adainit`、`_ada_main`、`adafinal`。
- 用户写的 main 通常不是 ld 看到的入口：`__libc_start_main` 拿到的是绑定器那个 main，二者只差一层跳转。
- `adainit` 按依赖顺序串起所有单元例程，`adafinal` 逆序 finalize 并等任务退出，二者都是每次构建都变的样板代码。
- `__gnat_initialize` 在 `adainit` 之前初始化运行时（异常表、任务、堆），是最先被调用的外部符号。
- `__gnat_rcheck_*` 做检查、`__gnat_raise_exception` 抛异常、`__gnat_elaboration_check` 管初始化顺序。
- 静态链接时这些符号都进 symtab；strip 之后只剩"初始化 → 一串无返回值调用 → 业务函数"的形状可认。
- C 主程序链接 Ada 库时，C 侧要显式调 `adainit()`/`adafinal()`，Ada 侧用 `pragma Export` 导出 C 名。
- `adainit` 里 `call` 的先后就是单元依赖顺序，抄成列表等于拿到程序结构图。
- GNAT 版本可从 `.comment` 段或 GNAT 字样读出，它决定 `-gnato` 默认值和 `rcheck` 的命名风格。
- `gnatbind -v`（或 `gnatmake -bargs -v`）能让绑定器打印初始化顺序，能重编译时最省事。
- 绑定器给每个单元生成的例程名固定为 `<unit>___elabb`（规格）与 `_ada_<unit>`（主体），符号名本身就是线索。
- 库级 `task` 与 `protected` 对象的创建代码也在 elaboration 里，`adainit` 常常直接触发 `pthread_create`。
- 大工程的 `adainit` 有几百行，按 `call` 目标是否 `__gnat_*` 切成两段更好读。
- 判据：`adainit` 的函数体基本就是"一串 call + ret"，真正的逻辑全在被调用的那些 `_ada_*` 里。

### 2. 类型、子类型与检查

Ada 只在编译期保证能静态证明的部分，剩下的约束全部变成运行时 CHECK，检查失败一律抛 `Constraint_Error`。

| 检查 | 运行时符号 | 触发条件 |
| --- | --- | --- |
| 范围 | `__gnat_rcheck_CE_Range_Check` | 子类型越界 |
| 下标 | `__gnat_rcheck_CE_Index_Check` | 数组下标越界 |
| 溢出 | `__gnat_rcheck_CE_Overflow_Check` | `-gnato` 下整数溢出 |
| 除零 | `__gnat_rcheck_CE_Divide_By_Zero` | 除数为 0 |

- 检查点编译成"比较 + 条件跳转 + `call __gnat_rcheck_CE_*`"；老版本 GRAT 用编号形式 `__gnat_rcheck_1` 到 `__gnat_rcheck_19`。
- `-gnato` 决定整数溢出是否检查：现代 GNAT 默认打开，`-gnato0` 关闭后溢出静默回绕；`add` 后跟不跟 `jo` 就是判据。
- `subtype` 只在赋值/传参/返回这类边界插 `Range_Check`，函数内部中间值不受子类型约束，除非显式转换。
- `'First`/`'Last`/`'Length`/`'Range` 是属性：静态子类型折叠成立即数，数组则从边界描述符读取或由调用者传入。
- 数组是 fat pointer：`(数据地址, 边界描述符)` 两个机器字起步；`String` 特化成 `(ptr, len)`（下界恒 1），其他无约束数组传 `{Lb, Ub}`。
- 判别式记录（discriminant record）大小随判别式变化：按最大分支在栈上分配或整体动态分配，字段偏移要运行时才算得出。
- 给判别式赋值、`'Constrained` 相关操作会插 `Discriminant_Check`，常被题目用来做"输入类型决定结构"的分支。
- `Character` 是 Latin-1 单字节，`Wide_Character` 16 位，`Wide_Wide_Character` 32 位；`String` 就是 `Character` 的数组。
- `-gnatp` 或 `pragma Suppress (All_Checks)` 能整体关掉检查，此时反汇编与 C 几乎不可区分。
- 判据：连续 `cmp` 加 `jbe`/`jae` 紧跟 `__gnat_rcheck_CE_Range_Check` 的是范围检查；两个寄存器成对出现在比较和循环里的是 `(ptr, len)`。

### 3. 异常模型

`raise` 不是语言关键字层面的"信号"，而是对运行时的一次普通调用，参数就是异常对象地址与消息指针。

- `raise` 编译成调用 `__gnat_raise_exception`：第一参数是异常对象的静态地址（每个异常名一个），第二参数是 `with` 消息指针。
- 异常对象里带 `Exception_Name`（小写名如 `constraint_error`）和 `Exception_Information`（`foo.adb:12` 形式的位置串），都在只读数据里。
- `Exception_Information` 的字符串明文可见，等于把源码文件名、行号交给逆向者；`-g` 构建还能反查到具体语句。
- `raise X with "msg"` 的 msg 走 `__gnat_raise_nodefer_with_msg` 或 `__gnat_raise_with_msg`，字符串常量在只读段，交叉引用直达 raise 点。
- handler 展开：`__gnat_begin_handler` 压入 handler 记录，再链式比较当前异常 id 与各 handler 的 id。
- 匹配后 `__gnat_end_handler` 并跳到 handler 体；`when others =>` 是链尾无条件分支。
- `when E1 | E2 =>` 展开成两次比较共用同一个 handler 体；`when E : T =>` 额外把 occurrence 存进 `E`。
- handler 结束不重新 raise，运行时把异常标记为已处理；漏掉 `__gnat_end_handler` 会出现"异常被吞"的怪现象。
- `Ada.Exceptions.Exception_Name`/`Exception_Information` 可在运行时打印当前异常，题目常拿它泄漏内部状态。
- elaboration 阶段异常走 `__gnat_elaboration_check`：库级对象未初始化就被使用会抛 `Program_Error`。
- `pragma Elaborate_All`/`Elaborate` 决定静态能否证明顺序，证明不了就退化成运行时检查；`-gnatE` 让这种退化变多。
- 动态调试断 `__gnat_raise_exception` 或 `catch exception`，`bt` 给出 Ada 栈，`info args` 能看到异常名与消息指针。
- 判据：同一处理块里对多个异常 id 的 `cmp` 链是 case 风格 handler；只有 `__gnat_raise_exception` 而无 `begin_handler` 的是直接抛出。

### 4. 任务、保护对象与 rendezvous

GNAT 的任务不是新的调度实体，只是把 pthread 包了一层，再加自己的入口队列与保护对象状态。

- `task`/`task type` 创建走 `system__tasking__stages__create_task`，底层 `pthread_create`；任务体是普通函数，参数装在激活记录里。
- `accept E do ... end E;` 展开成 `system__tasking__rendezvous__accept_call`：调用者排队、被调用者阻塞在条件变量上。
- 每个 entry 有一条 `Entry_Call_Record` 队列，`accept` 取队首；`requeue` 只把记录挪到另一条队列，不唤醒任何人。
- 参数经 entry 的 `Uninterpreted_Data` 交换，`in out` 参数在 rendezvous 时复制，任务里改的是副本再写回。
- `select` 由 `Timed_Selective_Wait` 轮询实现：定时醒来逐个检查 alternative，反汇编是"循环 + 时间计算 + 条件测试"。
- `protected` 用 `system__tasking__protected_objects__entries__*`：`lock_entries`、`protected_entry_call`、`unlock_entries`。
- PO 的同步状态（mutex、owner、entry 计数）在对象用户数据之前的隐藏区，按负偏移访问，静态表现为 `obj-0x40` 一带的读写。
- `delay`/`delay until` 落到 `s-taprop` 的 `Timed_Delay`（`nanosleep` 或 `pthread_cond_timedwait`）；`delay 0.0` 是让出 CPU。
- `adafinal` 会等所有任务结束；`abort` 用异步异常打断，运行时投递 `Abort_Signal`。
- `Ada.Task_Identification`/`Ada.Task_Attributes` 走 `system__tasking__*` 的查询函数，就是读 TCB 字段，没有系统调用。
- GDB 的 `info tasks` 列出所有任务、`task N` 切到某个任务栈，rendezvous 题几乎必用。
- 常见误判：把 PO 的 owner 检查当成业务逻辑，把 entry 队列当成普通链表遍历。
- entry 的 barrier 是一个函数指针，条件不满足时调用者留在队列里等下一次评估。
- 判据：`pthread_create` 加"owner 比较 → mutex lock"是保护对象；固定间隔读时间的是 `select` 轮询。

### 5. 代码生成惯用法

Ada 的调用约定比 C 多两类隐藏参数（返回缓冲与大对象地址），识别它们是读懂参数列表的前提。

- 小标量 `in` 传值；记录、数组、`in out`/`out` 一律传地址，所以"看起来传了指针"的参数可能仍是值语义对象。
- 返回大对象走隐藏参数（GNAT 的 `NRETURN` 约定）：调用者分配返回缓冲，地址作为额外参数传入。
- `access` 类型与 `'Access`：解引用前仍有可访问性检查，`__gnat_rcheck_PE_Accessibility_Check` 或 `_Before_Elaboration` 会出现。
- `String` 参数是 `(ptr, len)`，全程显式长度、不靠 `\0`；先取长度是读 Ada 字符串的第一步。
- 记录按声明顺序布局并插 padding；写了 `record representation clause`/`Component_Size` 时偏移完全由源码决定。
- 枚举就是整数：`'Pos` 恒等，`'Val` 是 bounds check 加转换，`'Image` 走 `s-imgint`/`s-imguns` 的格式化表。
- `-O2` 会合并或提升 check 但不会删除；只有 `-gnatp` 或 `Suppress` 才能真正去掉。
- 静态子类型上的 `'First`/`'Last` 直接变立即数，别指望在数据段里找到边界表。
- 任务参数走激活记录复制：`in out` 在启动时拷贝，同步回写的时机由 rendezvous 决定。
- `Unchecked_Conversion`/`Address` 绕过类型检查，某段里 `__gnat_rcheck` 突然消失多半就是它。
- `for ... loop` 的边界来自 `'Range`；`while`/`exit when` 编译成普通条件跳转。
- 布尔与字符比较常被编译成 `sete`/`seta` 加 `movzx`，不要误读成逻辑运算。
- 判据：`lea rax,[rbp-0x30]` 配 `mov edx,0x10` 是传字符串；单个指针参数是传记录或定长数组。

### 6. 逆向路线

先静态定结构，再动态抓现场，最后把 check 翻译成约束——三步都不要跳过，Ada 的样板代码会淹没真正的判断。

- 第一遍做指纹：`strings -a -n 5` 找 `__gnat`、`.adb`、`raised`、GNAT 版本串，`readelf -d` 看有没有 `libgnat`。
- 符号未 strip 时，`readelf -sW` 按 `adainit`/`adafinal`/`___elabb`/`_ada_`/`__gnat_` 分组，直接得到单元清单。
- strip 后从 `__libc_start_main` 的 main 参数追：形状是"初始化 → 一串无返回值调用 → 业务函数 → 收尾"。
- `objdump -d --disassemble=adainit -M intel` 的输出就是单元依赖顺序，记下来按序找各单元的全局状态。
- 能重编译时用 `-gnatG` 看展开代码（check 变 `[constraint_error]` 标记），`-gnatD` 保留展开文件。
- 无源码时用 DWARF：`-g` 构建里 Ada 类型、数组边界、判别式都在，GDB 的 `ptype`/`info types` 可读，Ghidra 可导入。
- IDA 没有 Ada 类型库，只能手工把 `(ptr,len)` 与判别式记录建成结构体；建之前先从 `ptype` 抄，别凭偏移猜。
- 动态定位：`break __gnat_raise_exception` 抓第一次约束失败，`catch exception` 按异常名过滤。
- `LD_PRELOAD` 覆盖 `__gnat_rcheck_CE_*`：函数带源文件名、长度、行号参数，打印出来就是"哪一行 check 失败"。
- `gdb` 的 `info tasks` 加 `task N` 看每个任务栈，任务题的 flag 常藏在某个任务栈的局部变量里。
- `-gnatp` 构建没有 `__gnat_rcheck`，改走"输入 → 比较 → 输出"的数据流分析，并看显式 raise 点。
- 有 `.ali` 文件时可用 `gnatxref`/`gnatls` 还原单元与交叉引用，比盲扫反汇编快。
- 把 `__gnat_rcheck_*` 调用点按函数聚簇，同一函数里出现三个以上 check 的地方通常就是输入校验入口。
- 判据：check 调用点的比较常量就是合法性条件，按顺序抄 `cmp` 立即数等于拿到约束。

## 攻击链与解题流程

### Step 1：确认 Ada/GNAT 与链接方式

**目的**：确认是不是 GNAT 编译的 Ada，运行时是静态还是动态链接，决定后面查符号还是查字符串。
**命令**：`file ./chall; readelf -d ./chall | grep NEEDED; strings -a -n 5 ./chall | grep -E '__gnat|\.adb|GNAT' | head -30`
**失败分支**：一个 `__gnat` 都没有却仍有 `adainit`，说明运行时被 strip 或 LTO 内联，改从 `.adb` 字符串与 `main` 形状下手。

### Step 2：还原 elaboration 顺序

**目的**：把单元初始化顺序列出来，知道哪段代码在业务逻辑之前跑、哪些全局对象被构造。
**命令**：`nm -C ./chall | grep -E 'adainit|adafinal|___elabb|_ada_' | sort -k1`
**失败分支**：`nm` 报 no symbols，就 `objdump -d --disassemble=adainit` 按 `call` 序列抄；连 `adainit` 都找不到，用 `gdb -batch -ex 'info files'` 定位入口后手工分段。

### Step 3：定位检查点与输入处理

**目的**：把 `__gnat_rcheck_*` 调用点和字符串比较找出来，圈定输入校验函数与第一条约束。
**命令**：`objdump -d -M intel ./chall | grep -nE '__gnat_rcheck_CE_(Range|Index|Overflow)_Check|cmp.*0x' | head -40`
**失败分支**：check 极少却仍有失败提示，说明 build 用了 `-gnatp` 或 `pragma Suppress`，改按只读段里提示串的交叉引用找比较循环。

### Step 4：动态抓约束失败现场

**目的**：给一个试探输入让第一个 check 失败，拿到栈、寄存器与被检查的值。
**命令**：`gdb -q ./chall -ex 'break __gnat_raise_exception' -ex 'run' -ex 'bt' -ex 'info registers rdi rsi'`
**失败分支**：断不下来（动态链接要走 PLT），改断 `__gnat_rcheck_CE_Range_Check`，或 `set breakpoint pending on`；也可以用 `LD_PRELOAD` 包装同名函数打印参数。

### Step 5：翻译约束并求解

**目的**：把 check 的立即数与比较方向翻成约束，和 `(ptr,len)` 字符串比较一起解出输入。
**命令**：`python3 -c "from z3 import *; s=Solver(); [s.add(c) for c in constraints]; print(s.check(), s.model())"`
**失败分支**：z3 返回 unsat 说明约束抄错了方向或漏了符号扩展，回到反汇编逐条核对 `jbe/jae/jl/jg` 与操作数宽度。

## 常见变体与绕过

- **纯 C 主程序 + Ada 库**：C 里显式调 `adainit()`，Ada 单元用 `pragma Export` 导出；判据是 `adainit` 的调用者符号是 C 名而不是绑定器生成的 `main`。
- **动态链接 libgnat**：`DT_NEEDED` 里出现 `libgnat-<版本>`/`libgnarl`，`__gnat_*` 全走 PLT；判据是重定位表里有一串 `__gnat` 符号。
- **strip + `-O2` 静态链接**：符号全没、check 被合并；判据是只读段里仍有 `.adb` 字符串与异常名，而 `__gnat` 只在立即数偏移里出现。
- **`-gnatp`/`pragma Suppress (All_Checks)`**：完全无 check，反汇编接近 C；判据是找不到 `__gnat_rcheck`，但仍有 `__gnat_raise_exception` 的显式 raise。
- **老式编号 check**：`__gnat_rcheck_1` … `__gnat_rcheck_19`；判据是符号带纯数字后缀，含义要按 GNAT 版本查编号表。
- **多任务竞争题**：`pthread_create` 加保护对象，flag 藏在竞争顺序或 rendezvous 传参里；判据是 `info tasks` 的任务数大于一。
- **ZFP/Ravenscar 裸机**：不链 libgnarl、无 `__libc_start_main`、check 桩化成空函数；判据是入口在低地址且没有动态依赖。
- **`Wide_String`/UTF-32 常量**：比较常量按 4 字节字排列；判据是只读段里常量 4 字节对齐且高 16 位多为 0。

## 工具与脚本模板

- **指纹与符号**：先确认 Ada/GNAT，再决定用符号还是字符串恢复结构。
    - `strings -a -n 5 ./chall`：抓 `__gnat`、`.adb`、`raised `、GNAT 版本串。
    - `readelf -sW ./chall`：按 `adainit`/`adafinal`/`___elabb`/`_ada_`/`__gnat_` 过滤，得到单元清单。
    - `readelf -d ./chall`：看 `DT_NEEDED` 里是 `libgnat` 还是静态链接。
    - `objdump -s -j .comment ./chall`：读 GCC/GNAT 版本串，决定 rcheck 命名风格与 `-gnato` 默认值。
- **反汇编与类型**：先拿调用图，再把 Ada 类型建回来。
    - `objdump -d -M intel --disassemble=adainit ./chall`：只看初始化序列，输出短、顺序清。
    - `gdb -q ./chall -ex 'info types' -ex 'ptype <type>'`：有 DWARF 时直接读数组边界与判别式。
    - Ghidra：用 DWARF 分析器导入 `-g` 类型；没有 DWARF 时手工建 `(ptr,len)` 与变体记录。
- **动态与插桩**：让运行时自己把失败点报出来。
    - `gdb -q ./chall -ex 'catch exception CONSTRAINT_ERROR'`：按异常名过滤，命中后 `bt` 看 Ada 栈。
    - `LD_PRELOAD=./hook.so`：包装 `__gnat_rcheck_CE_*`，打印文件名、行号后 `dlsym` 转发。
    - `strace -f -e trace=clone,futex,nanosleep`：任务题看线程创建与 `select` 轮询间隔。
- **源码侧**：能重编译就不要硬猜。
    - `gnatmake -g -gnatG`：编译并输出展开代码，`[constraint_error]` 标出每个检查点。
    - `gnatxref`/`gnatls -v`：交叉引用与单元清单，用来对回反汇编里的 `_ada_` 顺序。

注意：`-gnatG` 输出的是 GNAT 展开后的源码，行号与原文件不同，对回异常位置时要以 `Exception_Information` 里的行号为准。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 把 `adainit` 当业务入口分析 | 它是绑定器生成的初始化序列 | 找 `__libc_start_main` 之后的第三个调用，或断 `_ada_main` |
| 在 check 之后继续建模执行流 | `__gnat_rcheck_*` 抛异常且不返回 | 把 check 点当分支条件：不满足则此路不通 |
| 把 `String` 当 C 字符串 | Ada 字符串是 `(ptr,len)`，没有 `\0` | 从第二参数或相邻栈槽取长度 |
| 换了函数栈偏移就对不上 | 判别式记录大小随判别式变化 | 按分支分别建结构体，或动态跟一次调用 |
| 溢出算法算不出原值 | `-gnato0` 下溢出静默回绕 | 看 `add`/`imul` 后有没有 `jo`，据此决定建模 |
| 把 libgnat 的 `__gnat_*` 当题目逻辑 | 静态链接把整个运行时链进来 | 按调用者过滤，业务代码只调用少数几个入口 |

- 验证：`readelf -sW ./chall | grep -c '___elabb'` 应接近 `adainit` 里的 `call` 数，差太多说明有 LTO 或部分单元被内联。
- 验证：重编译时 `-gnatG` 展开代码里 `[constraint_error]` 的处数，应与反汇编里 `__gnat_rcheck_CE_*` 调用点数一致。
- 验证：给一个必然越界的输入，`catch exception CONSTRAINT_ERROR` 应命中，且 `bt` 顶层帧能对回源文件名与行号。
- 验证：`readelf --debug-dump=info` 里数组类型的 `DW_AT_upper_bound` 是表达式而非常量，说明走 fat pointer。
- 验证：任务题里 `info tasks` 的任务数应与 `pthread_create` 调用点数量一致，否则有任务被静态创建或提前结束。

## 进阶方向

- 写出 GNAT 保护对象的完整内存布局（负偏移状态区），做成 IDA/Ghidra 结构体模板，遇到 PO 题直接套。
- 把 `__gnat_rcheck_*` 建模成 angr 的剪枝钩子：调用即判不可满足，让符号执行自动绕开失败路径。
- 逆向绑定器的 elaboration 顺序表，研究 `Elaborate_All` 与 `-gnatE` 在大型工程里退化成运行时检查的边界。
- 用 GDB Python 脚本 hook `system__tasking__rendezvous__*`，重建任务间消息时间线，找可利用的竞争窗口。
- 研究 `select` 的轮询实现，量出轮询间隔，试探时序侧信道（比较耗时差）能否逐字节还原 flag。
- 对比 x86-64 与 AArch64 的 GNAT 代码生成：边界检查在 ARM 上常被 `csel/csinc` 化，识别特征与 x86 完全不同。
- 跟踪 Ada 2022 新特性（`declare` 表达式、`parallel for`、`'Image` 新语义）在汇编层引入的额外运行时调用。
- 自建最小 GNAT 工程，逐开关（`-gnato`、`-gnatp`、`-gnatE`、`-O0` 到 `-O3`）编译同一段代码，建立"开关 → 汇编指纹"对照表。

## 参考来源

- ISO/IEC 8652《Ada Reference Manual》（Ada 2012/2022），约束、检查与异常语义的权威定义。
- AdaCore《GNAT User's Guide》，`gnatbind`/`gnatmake`、`-gnato`/`-gnatG`/`-gnatD` 等开关的官方说明。
- AdaCore《GNAT Reference Manual》，实现定义行为、运行库结构与检查的默认值。
- GNAT 运行库源码（`libgnat`/`libgnarl`：`a-except`、`raise.c`、`s-taprop`、`s-tassta`、`s-tpoben`）。
- GNU GDB 手册的 Ada 支持章节，`catch exception`、`info tasks`、`ptype` 的用法与限制。
- Ghidra 的 DWARF 分析器文档，说明在无 Ada 类型库时如何导入类型信息。
