---
title: "CTF Pwn - LuaJIT 与 JIT 编译器攻击面"
categories: ["pwn"]
topics:
  - "LuaJIT 的对象模型与 TValue"
  - "JIT trace 的生成与退出"
  - "内存破坏原语在解释器侧"
  - "从 Lua 脚本到任意代码执行"
signals:
  - "题目提供 luajit 二进制或 libluajit 且接受脚本输入"
  - "存在 `ffi`、`setfenv`、`string.dump` 等关键字"
  - "崩溃点落在 `lj_*` 符号附近"
  - "题目要求执行 shell 或读 flag 文件而非直接给 shell"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - LuaJIT 与 JIT 编译器攻击面

> **适用版本**：LuaJIT 2.0.5 与 2.1（x86-64；非 GC64 与 GC64 构建的偏移差异需实测），Lua 5.1 语义
> **最后更新**：2026-12-10
> **覆盖**：`TValue`/`GCobj`/`GCstr`/`GCtab`/`GCfunc` 布局、脚本侧可达的破坏点、trace 录制与退出、类型混淆与 UAF、从脚本到 RCE、调试环境
> **参考**：luajit.org 官方站与 FFI 文档、Lua 5.1 手册、LuaJIT 源码仓库、Project Zero 博客、lua-users wiki

**与既有文章的分工**：`pwn-vm-jit.md` 讲通用字节码虚拟机与自研 JIT 的识别和逃逸套路；本文不重复那套形态识别，只处理 LuaJIT 这一个具体运行时的对象布局、Lua 脚本可达的破坏点，以及 trace 拼接细节。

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

LuaJIT 题的外部特征比自研 VM 明显得多：二进制里带 `LuaJIT` 版本串、符号以 `lj_` 开头、题面给的是 `.lua` 而不是字节码文件。真正的分流点是"脚本还能用哪些库"和"漏洞在解释器还是 JIT"——这两点决定了后面是十分钟收工，还是半小时啃结构体。

**信号一：附件是 `luajit` 可执行文件或 `libluajit`，且服务端接受一段脚本。** 题面给 `.lua` 附件、远程先让你 `paste your script`、或者服务本身就是 `luajit -e` 包一层，这三种形态都说明攻击面在运行时而不是业务逻辑。`nm -D ./luajit | grep -c lj_` 有几十个符号就基本可以确认，没有符号也可以看 `.rodata` 里的 `LuaJIT 2.1.0-beta3` 版本串。

**信号二：脚本白名单里出现 `ffi` / `setfenv` / `string.dump`。** 这三个词分别代表三条路：`ffi` 是脚本层的任意读写与调用，`setfenv` 是环境表伪造，`string.dump` + `loadstring` 是字节码信任边界。出题人把哪个留在白名单里，基本就指定了预期解法；三个都在的话优先走 `ffi`，因为最短。

**信号三：崩溃点落在 `lj_*` 符号附近。** 栈顶是 `lj_str_new`、`lj_tab_get`、`lj_meta_index`、`lj_trace_exit` 这类帧，说明越界发生在对象解释路径上，而不是你的 payload 拼错了。此时看 `info registers` 里那个"像指针又不是指针"的值：若它等于 `0xfffffffb` 一类取反后的 tag，说明某个 `TValue.it` 被当成指针解引用了。

**信号四：`luajit -joff poc.lua` 与默认行为不同。** 同一份输入，关掉 JIT 就不崩（或反过来），说明 bug 在 trace 侧——快照恢复、寄存器分配、mcode 写入，三者之一。这是最省时间的分流实验，比读代码快得多，任何 LuaJIT 题都该先做一次。

**信号五：题目要的是回显而不是交互 shell。** 题面写"输出 flag"、容器里没有 `/bin/sh`、或者服务端只把 stdout 回传，目标就从 `system("/bin/sh")` 变成"读文件 / 带参数 `execve`"。这会影响收尾阶段选哪个函数指针，也决定了要不要在 ROP 里拼 `open/read/write`。

Triage 决策（按序命中即停）：

1. 先跑 `luajit -e 'print(jit.version, jit.arch, jit.os, jit.status())'`，确认版本、架构与 JIT 是否开启。
2. `require("ffi")` 可用 → 直接构造任意读写，跳过漏洞挖掘，把精力全放在地址泄漏上。
3. 有不受控的 `loadstring`/`string.dump` → 走 `lj_bcread` 信任边界，伪造 Proto 头拿帧外写。
4. 崩溃在 `lj_*` 且 `-joff` 下稳定复现 → 解释器侧对象破坏，按 `GCstr` → `GCtab` → `GCfunc` 顺序找可改字段。
5. 只有开 JIT 才崩 → 转 trace 退出路径，用 `-jdump` 的 trace 号定位是哪条 trace 的快照对不上。

## 核心知识点

### 1. `TValue`、`GCobj` 与 `lua_State` 的位置关系

x86-64 非 GC64 构建里，`TValue` 是 16 字节：8 字节 payload（`GCobj*` 或 `double`）+ 4 字节 `it` 类型标记 + 4 字节对齐填充。`it` 不是 Lua 5.1 手册里 0–9 的 tag，而是取反后的 `LJ_T*` 值（字符串是 `~4u` 即 `0xfffffffb`，数字是 `~13u`），十六进制里看到 `fffffffb` 就该想到"这是个字符串对象"。类型判定完全看 `it`，payload 只是被解释的那 8 字节；两者不一致就是类型混淆，这是本文所有原语的源头。

每个 GC 对象都以 4 字节 `GCHeader.gct` 开头（GC 类型 + mark/固定位），其后才是自己的字段。`GCstr` 是 `[gct][len][hash][data]`，`len` 是 32 位 `MSize`，`#s`、`string.sub`/`find` 的边界、`lj_str_new` 建对象时写入的都是它；`GCtab` 有 `array/asize/node/hmask`，哈希槽的 `next` 是 32 位自相对偏移而不是指针；`GCfunc` 用 `ffid` 区分 C 函数与 Lua 函数，`GCfuncC.f` 是真正的 C 函数指针，`GCfuncL.pc` 指向 `GCproto`（字节码）。这三类对象各有一个"改了就出事"的字段，也是第 4、5 节的落点。

`lua_State`、`global_State`、`jit_State` 在 LuaJIT 里被放进同一块 `GG_State` 连续分配：`G(L)` 就是顺着 `L` 里的链接取到 `g`，`g` 后面紧跟 `J`（`trace[]`、`mcode`、热计数都在里面）。所以只要泄漏一个 `lua_State*`，`g` 与 `J` 都落在固定偏移上，不用另外找锚点。

```c
/* 64 位、非 GC64 构建的骨架；字段顺序固定，具体偏移随构建变化 */
typedef struct TValue { union { void *ptr; double n; } u; uint32_t it; } TValue;
typedef struct GCHeader { uint32_t gct; } GCHeader;      /* 类型位 + mark 位 */
typedef struct GCstr  { GCHeader; MSize len; uint32_t hash; } GCstr;   /* data 紧跟其后 */
typedef struct GCtab  { GCHeader; TValue *array; MSize asize; Node *node; MSize hmask; } GCtab;
typedef struct GCfuncC { GCHeader; uint8_t ffid, nupvalues; lua_CFunction f; void *upvalue; } GCfuncC;  /* GCfunc 的 C 变体 */
typedef struct GCfuncL { GCHeader; uint8_t ffid, nupvalues; GCRef pc, env; TValue uv[1]; } GCfuncL;     /* GCfunc 的 Lua 变体 */
```

失败分支：`p/x` 读出来的 `it` 是 0–9 的小整数，说明目标是 PUC Lua 5.1 而不是 LuaJIT（后者的 tag 是取反值），先 `strings ./luajit | grep -i lua` 确认实现再套本文布局。

### 2. 解释器侧原语：长度、容量、字节码与 `ffi`

解释器侧的破坏点几乎都来自"长度"和"容量"这两个数字。`string.rep(s, n)` 与 `table.concat(t)` 都在 32 位 `MSize` 上做乘法与累加，边界只跟 `LJ_MAX_STR`（`0x7fffffff`）比较；检查顺序与回绕位置就是历史 bug 的老窝，CTF 里常见的改法是让长度算小、随后按真实长度拷贝。`table.new(narray, nhash)` 是 LuaJIT 的扩展，让脚本直接指定数组段与哈希段容量，等于自己选 `lj_tab_resize`/rehash 的时机——想把 `GCtab` 搬到某个位置、想腾出特定大小的空洞都靠它（`table.resize` 只在部分分支存在，先 `print(table.resize)` 实测）。

`loadstring(string.dump(f))` 是另一条信任边界：`lj_bcread` 解析 Proto 头时信任 `framesize`、`sizebc`、`sizekgc`、`sizekn`、`sizeuv` 这些自描述字段，没有校验器。手工拼一个 `framesize` 小于实际槽位数的 Proto，函数一被调用，解释器就往帧外写。题目只要把"可加载字节码"暴露出来，这条路通常比挖内存破坏短。

`ffi` 则是把上面这些全部降级成送分题：`ffi.new("char[?]", n)` 分配、`ffi.cast("T*", addr)` 定向、`ffi.string(p, n)` 读、`ffi.cast("void(*)(void)", addr)()` 执行，四条就够在脚本层做任意读写。反过来，`ffi.cdef` 里签名写错会让 `lj_ccall` 从错误的寄存器/栈位置取参数——这既是漏洞，也是一种绕过检查的手段。

```lua
local n = 0x100000
local s = string.rep("A", n)              -- 长度在 32 位 MSize 上算，超 LJ_MAX_STR 直接抛错
local c = table.concat({s, s, s})         -- 累加同样在 MSize 上，溢出点就是老 bug 的窝
local d = string.dump(function() end)     -- 5.1 字节码，头部魔数 "\27LJ"
loadstring(d)                             -- lj_bcread 信任 framesize/sizebc/sizekgc，不校验
require("ffi").cast("int *", addr)[0] = 0x41414141   -- ffi 在 = 任意读写
```

失败分支：`string.rep` 只抛 `not enough memory` 而不崩，说明长度这条路被检查住了，转去看自定义 C 模块、`lj_tab` 的 rehash 路径，或直接审它导出的 `luaopen_*`。

### 3. JIT 侧：录制条件、IR 与 trace 退出

trace 从循环回边开始录制：回边经过次数累加到 `hotcount` 阈值（默认 `hotloop=56`，`jit.opt.start("hotloop=1")` 可降到 1 方便观察），录制入口是 `IR_LOOP`。录制期间副作用不立刻写回内存，而是收进 `IR_SINK` 段——trace 走到一半失败时由 sink 段把 store 补回；比较类 IR 以 guard 形式出现，每个 guard 挂一份 `SnapShot`，记录失败时如何把寄存器与槽位还原成解释器状态。

trace 退出走 `lj_trace_exit` → `lj_snap_restore`：用快照把 `L->base`/`L->top`、当前帧与各槽位的类型写回去，再交还解释器。攻击点就在这——快照里的类型信息是录制时算出来的，如果退出前对象被换成了别的类型，恢复出来的 `TValue` 就是类型混淆，而且这个混淆发生在 JIT 信任的路径上，比手工伪造更"合法"。

录制中断有两类原因：NYI（未实现的字节码或库函数，`lj_trace_err` 会打 `NYI: ...`）和 ABI/架构不支持的操作。FFI 调用的传参由 `lj_ccall` 按 ctype 选 ABI，`cdef` 写错就是参数错位；此时 trace 可能照样生成，只是行为不符预期，这类问题在 `-jdump` 里表现为 trace 正常结束但结果错。

```lua
jit.opt.start("hotloop=1", "hotexit=1")   -- 把录制门槛降到 1，方便观察
local t, s = {1, 2, 3}, 0
for i = 1, 3 do s = s + t[i] end          -- 回边到阈值，从 IR_LOOP 开始录制
print(jit.status())                        -- JIT 是否在工作
jit.flush()                                -- 丢掉所有 trace，回到解释器
-- 等价命令行：luajit -jdump -jv poc.lua  看 TRACE 号 / IR / 生成的机器码
```

失败分支：`-jdump` 里始终是 `TRACE n abort`，说明热循环永远进不了 JIT（NYI 或循环体太复杂），把循环体换成纯算术与表访问再试，仍不行就放弃 JIT 路线。

### 4. 三个可利用点：类型混淆、`GCstr` 长度、upvalue UAF

类型混淆最直接：保留一个 `it` 为字符串的 `TValue`，把 payload 换成 `GCtab*`，随后 `string.sub`/`#` 就按字符串布局去读表对象，泄露出 `array`/`node` 指针；反过来把 `it` 改成表类型、payload 指字符串，则 `t[k]` 会按 `Node` 布局解释字符串数据。判据始终是"`it` 与 payload 指向的真实类型不符"，构造手段则看题目给的原语：越界写改相邻 `TValue`、`ffi` 直接写、或伪造整个对象。

`GCstr.len` 篡改是最便宜的原语：字符串对象语义只读，内存可写，改大 `len` 立刻得到越界**读**（`#s`、`ffi.string(p, #s)`、`s:sub` 都跟着变长），改小则制造"读不满"的假象。写原语不能靠改 `len` 得到（数据缓冲还是原大小），要么靠相邻对象踩踏，要么直接 `ffi` 定向写。upvalue 这条线更隐蔽：作用域退出时 `luaF_close`（LuaJIT 里的实际符号是 `lj_func_closeuv`）把栈上的值拷进 `GCupval` 并把 `uv->v` 改指向自己；若 JIT trace 或闭包还握着旧的栈地址，就是 UAF 读；伪造 `GCupval.v` 指向任意 `TValue`，再配合 `getfenv`/`setfenv` 就能把任意内存当环境表用。

```lua
local ffi = require("ffi")
jit.off()                                  -- 关 JIT，避免 #s 被常量折叠
local s = ("A"):rep(0x40)                  -- GCstr: [gct 4][len 4][hash 4][data...]
local p = ffi.cast("uint8_t *", ffi.cast("const char *", s))
p[-8], p[-7] = 0xb0, 0x0f                 -- 把 len 改成 0x0fb0（小端 32 位）
print(#s)                                  -- 长度立刻变大
print(ffi.string(p, #s):sub(0x41, 0x50))   -- 读出相邻 GC 对象的内容
```

失败分支：改完 `len` 而 `#s` 不变，先怀疑 `sizeof(GCstr)` 不是 12（构建差异会把 `len` 放在 `-4` 或 `-12`），再怀疑对象被 JIT 常量折叠——`jit.off()` 后用运行时 `string.rep` 生成的对象重试。

### 5. 从脚本到 RCE：函数指针、伪造 `TValue` 与 mcode

最短路径是改 `GCfuncC.f`：Lua 侧拿到某个 C 函数闭包的地址后，把它的 `f` 换成 `system` 或 `one_gadget`，再调用这个 Lua 函数，`lua_CFunction` 的签名恰好是"一个 `lua_State*` 参数"，所以要么把命令字符串布置成 `lua_State` 指针附近可控的地址，要么换成第一个参数就是字符串的包装函数。改 `ffid` 是同一招的轻量版：把 C 函数标成 Lua 函数（或反过来），VM 会按另一套布局去读 `pc`/`f`，控制流就落到攻击者布置的字段上。另一条是伪造 `TValue`：把 `it` 设成 `LJ_TLIGHTUD`、payload 设成目标地址，让 Lua 侧把它当成 `lightuserdata` 传给 `ffi.cast`，等于用一个合法对象包装任意地址，绕过所有类型检查。

第三条是 mcode。`jit_State` 的 `mcode`/`mcbot` 指向 JIT 生成的机器码区，默认 `sizemcode=32` KB、`maxmcode=512` KB；Linux 上的默认构建用 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` 分配，页表里就是 `rwx`。把 shellcode 写进 mcode 空隙，再把某条 trace 的 `mcode` 入口或某个 `GCfuncC.f` 指过去即可。硬化构建会在写入后 `mprotect` 成 `rx`，这时看 `/proc/<pid>/maps` 里那块是 `rwx` 还是 `r-x`，是 `r-x` 就先 `ffi.C.mprotect` 放开再写。

还有一条更"解释器"的路线：改 `GCfuncL.pc` 指向攻击者拼出来的 `GCproto`，让 VM 把任意内存当字节码执行。运行时伪造的 `GCproto` 只会被按字段直接取用，没有任何一致性检查，`bc` 指针能指向自己的缓冲区；这条路线不依赖 RWX 页，代价是得先拼出一个字段自洽的 `Proto`，适合 mcode 已被硬化时使用。

```lua
local ffi = require("ffi")
-- 前置：越界读写已建立，leak 出某个 C 函数闭包的 GCfuncC 地址 g 与 system 地址 sys
local OFF_F = 0x10            -- GCfunc -> c.f 的偏移，随构建变化，需实测
ffi.cast("uintptr_t *", g + OFF_F)[0] = sys
-- 之后调用 g 对应的那个 Lua 函数，行为等价于 system(第一个参数)
```

失败分支：改完函数指针一调用就 SIGSEGV，且目标页在 maps 里是 `r-x`，说明打到只读的 mcode 或 PLT；先 `mprotect`，或改走 `GCfuncL.pc` 伪造 Proto 的解释器路线。

### 6. 环境：`-joff` 对比、`lj_` 符号与 `jit.dump`

`-joff` 是所有 LuaJIT 题的第一个开关：同一份输入在 `luajit -joff poc.lua` 下不崩，就说明问题在 trace 侧，别再去翻对象布局。`-jdump`（加载 `jit.dump`）打印 trace 号、IR、生成的机器码与退出记录，`-jv` 只打印 trace 号与退出，两者配合能定位到"第几条 trace 的第几个退出点"。gdb 里符号是 `lj_` 前缀：`lj_err_run` 抓解释器抛错、`lj_trace_exit` 抓 trace 退出、`lj_str_new`/`lj_tab_get` 抓对象访问。

CTF 里经常只给一段 Lua 源码加一个 `luajit`，漏洞藏在自定义 C 模块或某个被注释掉的调用里。此时先用 `nm -D` 看导出的 `luaopen_*`，再用 `strings` 找 `ffi.cdef` 用的类型名，最后用 `-jdump` 判断走到哪条 trace——三步做完通常就能确定触发点。

把编译结果落到磁盘同样有用：`luajit -b poc.lua out.bc` 生成字节码，`luajit -bl poc.lua` 直接打印反汇编，两条命令对照就能看清 `string.dump` 产物的 `Proto` 头里到底有什么；`-O0`、`-O3` 与 `-joff` 三组对比，则能确认某段代码是被哪一级处理掉的。

```sh
luajit -e 'print(jit.version, jit.arch, jit.os, jit.status())'
luajit -joff poc.lua            # 解释器侧复现：还崩 = 对象被改坏
luajit -jdump -jv poc.lua       # trace 号 / IR / mcode，NYI 与 abort 都在这里
gdb -q --args ./luajit poc.lua  # 符号带 lj_ 前缀，可断 lj_err_run / lj_trace_exit
```

失败分支：`-jdump` 报 `unknown luaJIT command or jit.* modules not installed`，说明打包时裁掉了 `jit` 模块，只能退回 gdb 断点与 `/proc/<pid>/maps` 观察。

## 攻击链与解题流程

五步的顺序不能颠倒：先确认能力边界，再分流到解释器或 JIT，然后把"能崩"变成"能读写"，最后才谈泄漏与收尾。跳步最常见的结果，是拿一个还不稳定的原语去做地址推算，越算越偏。

### Step 1：确认运行时与可用能力

**目的**：摸清版本、JIT 状态与库白名单，决定走解释器侧还是 JIT 侧。
**命令**：`luajit -e 'print(jit.version, jit.arch, jit.os, jit.status())'`，再 `luajit -e 'print(pcall(require,"ffi"), type(string.dump), type(table.new))'`
**失败分支**：`require("ffi")` 返回 false，说明构建带 `LUAJIT_DISABLE_FFI`，所有 `ffi.*` 路线作废，改走字节码信任边界。

### Step 2：稳定复现并分流

**目的**：把"远程偶发崩"变成"本地每次崩在同一帧"，并判断 bug 在哪一侧。
**命令**：`gdb -q --args ./luajit poc.lua`，崩后 `bt`、`info registers`、`x/4gx $rdx`；再 `luajit -joff poc.lua` 对照。
**失败分支**：`-joff` 后不崩，立刻转 trace 退出路径，不要再往 `GCstr`/`GCtab` 布局上花时间。

### Step 3：把 bug 升级成可重复的读写原语

**目的**：从"能崩"走到"能指定地址读写某一小块"。
**命令**：`x/16gx` 扫堆，认 `0xfffffffb` 结尾的 `it` 当路标，再用 `ffi.cast("uint8_t *", ffi.cast("const char *", s))` 定位相邻对象。
**失败分支**：越界读全 0 或立刻段错误，说明 `len` 改得越过映射边界，先按 0x100 级别小步试，找到"最多能读到哪"。

### Step 4：泄漏基址与目标结构地址

**目的**：拿到 LuaJIT 自身基址与 libc 基址，才能填函数指针。
**命令**：`cat /proc/<pid>/maps` 对照；从 `GCfuncC.f`（指向 libc 或 libluajit 的指针）反推基址；`p (global_State *)((char *)L + sizeof(lua_State))` 验证 `G(L)` 偏移。
**失败分支**：只有堆地址没有代码地址，转去找栈上的残留返回地址，或读 `jit_State.trace[].mcode` 指向的匿名可执行映射。

### Step 5：控制流与收尾

**目的**：把任意写换成"执行我指定的函数"，并按题目要求回显 flag。
**命令**：改 `GCfuncC.f` 为 `system`；或写 mcode 页再跳过去；或伪造 `TValue` 成 `LIGHTUD` 交给 `ffi.cast("void(*)(void)", p)()`。
**失败分支**：目标函数第一参数不可控，换成"第一个参数就是命令字符串"的闭包，或直接 `ffi.cast("void(*)(char *)", sys)(cmd)` 绕开对象层。

## 常见变体与绕过

- **`ffi` 被裁掉的构建**：只剩 `string.dump`/`loadstring` 的字节码信任边界，或纯 Lua 的 `table`/`string` 越界；先确认再选路线，别把时间花在 `require("ffi")` 上。
- **JIT 永远不触发**：循环体里有 NYI（`setfenv`、部分 `ffi` 变参调用、cdata 元方法）导致 trace 一直 abort，把热循环改成纯算术与表访问，或干脆放弃 JIT 路线。
- **GC64 构建**：`TValue` 变 8 字节、tag 塞进指针高位，所有手算偏移失效；先 `p sizeof(TValue)` 与版本串确认，再重算一遍布局。
- **沙箱把 `jit.off` 写死**：bug 若在 trace 侧就完全不可触发，转去审自定义 C 模块导出的 Lua API，那里往往有更直接的 memcpy 长度问题。
- **只给 `.lua` 源码与一个自定义 `.so`**：漏洞在该模块里，Lua 侧只是用来控制堆布局与触发时序，`nm -D` 找 `luaopen_*`，再 grep `luaL_check`/`memcpy`。
- **硬化的 mcode**：代码页被 `mprotect` 成 `rx`，直接写会崩；先 `ffi.C.mprotect` 放开，或改走伪造 `GCfunc`/`GCproto` 的解释器路线。

## 工具与脚本模板

**探针脚本**（放到题目同版本的 `luajit` 里跑，先确定能玩什么）：

    -- probe.lua
    print("ver", jit.version, jit.arch, jit.os)
    print("jit", jit.status())
    print("ffi", pcall(require, "ffi"))
    print("dump", type(string.dump), "load", type(loadstring))
    print("tab", type(table.new), type(table.resize))
    print("dbg", type(debug), type(getfenv))

**gdb 批处理**（`gdb -q -x gdb.cmd --args ./luajit poc.lua`）：

    set pagination off
    set confirm off
    b lj_err_run
    b lj_trace_exit
    run
    bt
    p (global_State *)((char *)L + sizeof(lua_State))          # L 在 lj_err_run 里是首参
    set $J = (jit_State *)((char *)L + sizeof(lua_State) + sizeof(global_State))
    x/8gx $J->trace

**trace 与映射过滤**（确认 NYI 原因与 mcode 页权限）：

    luajit -jdump -e 'dofile("poc.lua")' 2>&1 | grep -E "TRACE|NYI|abort"
    grep -E "rwx|r-x" /proc/$(pgrep -n luajit)/maps

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `it` 当 0–9 的正数 tag | 判类型分支全错，读出垃圾 | LuaJIT 的 tag 是取反值（`LJ_TSTR = ~4u`），先 `p/x` 看清再写条件 |
| 照搬网上非 GC64 的偏移 | 换到 GC64 构建上必崩 | 先 `print(jit.version)` 与 `p sizeof(TValue)` 实测，偏移一律现算 |
| 开着 JIT 测 `#s` | 改了 `len` 但 `#s` 纹丝不动 | 字符串长度会被常量折叠，`jit.off()` 后再用运行时生成的对象测 |
| 拿 `luaF_close` 去 grep 符号 | 一个都搜不到 | LuaJIT 里是 `lj_func_closeuv`，`luaF_close` 是 PUC Lua 的名字 |
| 以为默认 mcode 页一定可写 | 写完执行 SIGSEGV，映射是 `r-x` | 先看 `/proc/<pid>/maps`，必要时 `ffi.C.mprotect` 放开再写 |
| `ffi.string` 一次读很长 | 段错误，误判成"原语不稳" | `len` 要小于实际可读区间，先 0x100 级小步读，摸清堆再放大 |

## 进阶方向

- 从 `lj_snap_restore` 逆推退出时的寄存器分配，构造"trace 退出瞬间的类型混淆"，比手工伪造对象更难被检测。
- `lj_bcread` 的 Proto 头语义：`framesize` 与 `numparams`/`sizeuv` 的组合能造出哪些帧外写，值得单独做一张表。
- GC64 下的 tagged pointer：高位 tag 与 47 位地址约束如何影响伪造 `TValue` 的可行性。
- 用 `jit.util` 遍历 IR，写脚本自动找"常量池里指向 GC 对象的 `IR`"，评估 trace 持有已释放对象的窗口。
- ARM64 上的 LuaJIT：mcode 的 `mprotect` 策略、PAC/BTI 对函数指针伪造的影响，与 x86-64 结论未必一致。

## 参考来源

1. LuaJIT 官方站（版本、设计文档与各扩展入口）—— https://luajit.org/，访问于 2026-12-10。
2. LuaJIT FFI 教程（`ffi.cdef`/`ffi.cast`/`ffi.new` 的语义与限制）—— https://luajit.org/ext_ffi_tutorial.html，访问于 2026-12-10。
3. Lua 5.1 参考手册（字节码与 `string.dump`/`loadstring` 的语义基线）—— https://www.lua.org/manual/5.1/，访问于 2026-12-10。
4. LuaJIT 源码仓库（`lj_obj.h`、`lj_trace.c`、`lj_snap.c`、`lj_bcread.c` 是布局与 trace 的一手依据）—— https://github.com/LuaJIT/LuaJIT，访问于 2026-12-10。
5. Project Zero 博客（JIT 编译器攻击面的系列文章入口）—— https://googleprojectzero.blogspot.com/，访问于 2026-12-10。
6. lua-users wiki（Lua 内部结构、字节码格式与社区笔记）—— http://lua-users.org/wiki/，访问于 2026-12-10。
