---
title: "CTF Pwn - Lua C API 误用与类型混淆"
categories: ["pwn"]
topics:
  - "lua_State 栈索引与伪索引"
  - "luaL_check 家族缺失导致的越界"
  - "userdata 元表与 __gc 生命周期"
  - "light userdata 伪造与字符串驻留"
  - "Lua 沙箱逃逸与内存破坏链"
signals:
  - "题目给出 .lua 脚本与 liblua5.1/5.3/5.4 动态库"
  - "二进制符号含 luaL_newmetatable / luaL_checkudata / lua_setfield"
  - "程序启动参数接受 Lua 脚本路径，或用 luaL_loadstring 解析输入"
  - "堆块中出现 16 字节 TValue（值 8 字节 + 类型 tag）"
  - "崩溃栈经过 luaD_call / luaV_execute / lua_pcall"
  - "输入被限制为 Lua 表达式或 table/string 操作"
  - "程序暴露自定义 C 模块（如 luaopen_*）给脚本调用"
load_when: "题目涉及 Lua 脚本沙箱、自定义 C 模块或 userdata 交互，需要判断类型混淆与越界点时加载本文"
---

# CTF Pwn - Lua C API 误用与类型混淆

> **适用版本**：Lua 5.1.5、5.2.4、5.3.6、5.4.x（5.4 起 userdata 带 uservalue 数组，GC 改为分代）；LuaJIT 2.0/2.1 结构不同，另行处理
> **最后更新**：2026-12-13
> **覆盖**：栈索引与伪索引、luaL_check 缺失的越界、userdata 元表与 __gc、light userdata 伪造、字符串驻留、沙箱逃逸链与版本布局差异
> **参考**：Lua 5.4 参考手册、Lua 源码（lapi.c/lobject.h）、Programming in Lua、LuaJIT 文档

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

- **看到题目附带 `liblua5.4.so` 或静态编译进二进制的 `luaV_execute`**：确认宿主是标准 Lua 解释器，脚本层逻辑会走字节码虚拟机，C 模块是唯一能触达内存的边界。
- **看到符号 `luaL_checkudata` / `luaL_checkinteger` / `luaL_checklstring`**：说明 C 模块用「检查后使用」模式，漏掉任一检查就是类型混淆入口。
- **看到 `lua_touserdata` 后直接强转结构体指针**：典型的 userdata 布局假设，若脚本能传入 light userdata 或错误类型的 full userdata，指针就不可信。
- **看到 `lua_newuserdata` / `lua_newuserdatauv`**：5.1–5.3 是 `lua_newuserdata`，5.4 改为 `lua_newuserdatauv(L, size, nuv)`，参数个数不同，跨版本复用代码会错位。
- **看到 `luaL_newmetatable` + `lua_setmetatable`**：userdata 带元表，`__gc`/`__index`/`__tostring` 都可能被脚本侧影响，尤其是元表被替换时。
- **看到 `lua_pushlightuserdata(L, ptr)`**：light userdata 没有元表也没有 `__gc`，脚本拿到的是一个裸指针值，C 侧若不做类型区分就会误当结构体用。
- **看到程序把用户输入交给 `luaL_loadstring` / `luaL_dostring`**：等于把脚本执行权交给攻击者，接下来只需找沙箱里未移除的库或 C 模块漏洞。
- **看到 `lua_settop(L, -1)` 或负数索引**：负索引从栈顶倒数，`-1` 是栈顶，`lua_settop` 用负数会截断，配合 `lua_gettop` 误判会读到栈外。
- **看到 `lua_pcall` 的 nargs 是变量而非常量**：调用参数个数由脚本控制时，若 C 侧没有 `luaL_checkstack`，会栈溢出写坏相邻 TValue。
- **看到崩溃地址落在 `TValue` 的 8 字节 value 字段附近**：说明脚本把整数当指针用（或反之），是类型混淆的直接证据。
- **看到 `collectgarbage("count")` 或 `__gc` 被频繁触发**：GC 会在任意分配点运行，`__gc` 里再分配对象可能造成 UAF。
- **看到 LuaJIT 的 `lj_` 前缀符号**：不是 PUC-Lua，`TValue` 是 8 字节 NaN-boxing，布局完全不同，本文的偏移不适用。

- **看到 `lua_setfenv` / `getfenv`（5.1）或 `_ENV` upvalue（5.2+）**：沙箱用环境隔离而非移除库，环境可被脚本侧替换，逃逸难度低于预期。
- **看到 C 模块里出现 `memcpy(dst, src, n)` 且 `n` 来自 `luaL_checkinteger`**：整数符号未校验时负数会变成巨大 `size_t`，直接堆溢出。
- **看到程序用 `luaL_ref`/`luaL_unref` 管理引用**：registry 里的引用槽可被复用，若 unref 后仍使用旧 ref，就是悬垂引用的读。

### 决策：看到 X 就做 Y

- 有 `luaL_loadstring` 且库未裁剪 → 先试 `os.execute`/`io.open`，沙箱题常忘记移除 `os` 或 `package`。
- 有自定义 C 模块且参数未检查 → 直接构造类型混淆（传整数给期望 userdata 的接口），看是否崩在解引用。
- 只有 userdata 且带 `__gc` → 重点查「元表替换」与「重复 `__gc`」，这是最易得的 UAF。
- 版本是 5.4 → `lua_newuserdatauv` 的 uservalue 数量会影响对象尺寸，偏移需按 5.4 头文件重算。
- 脚本被限制（无 `os`/`io`/`debug`）→ 转向 `string.rep`/`table.concat` 造成的整数溢出，或 C 模块的越界读写。
- 目标是 LuaJIT → 放弃 TValue 布局假设，改走 FFI 或 JIT 喷射路线。

- 脚本输入被长度限制且无 C 模块 → 转向字节码层：手工构造带异常 upvalue 的 chunk，看解释器是否越界读常量表。
- 程序开了 `LUA_USE_APICHECK` → 越界会被断言拦住，改用「合法但语义错误」的调用序列（如重复 close）绕开。

### 补测清单（按序执行，命中即止）

1. `ldd ./pwn | grep -i lua` 与 `strings ./pwn | grep -i 'Lua 5\.'`：确认版本。
2. `nm -D ./pwn | grep -E 'luaL_|lua_'`：列出可被脚本触达的 C API 面。
3. 运行程序输入 `print(_VERSION)`：直接问解释器版本。
4. 输入 `print(type(os), type(io), type(debug))`：确认沙箱裁剪了哪些库。
5. `lua -e 'print(collectgarbage("count"))'`：确认可用于评估堆行为（需同版本 lua 可执行文件）。
6. 对 C 模块函数逐个传入错误类型（`nil`/整数/字符串），观察是否报错而非崩溃。

## 核心知识点

### lua_State 与栈索引

- Lua 栈是 `TValue` 数组，每个 `TValue` 在 5.3/5.4 是 16 字节：8 字节 value 联合体 + 1 字节类型 tag + 填充；5.1 是 8 字节 value + 4 字节 `tt`，同样按 8 对齐到 16。
- 正索引 1 是栈底第一个元素，负索引 -1 是栈顶；`lua_gettop` 返回元素个数，等价于「栈顶正索引」。
- 伪索引（pseudo-index）不在栈上：`LUA_REGISTRYINDEX`（5.1 为 -10000，5.2+ 为 -1001000）、`LUA_GLOBALSINDEX`（仅 5.1，-10002）、upvalue 索引 `lua_upvalueindex(i)`。
- 5.2 起全局表改为从 registry 取 `LUA_RIDX_GLOBALS`，`LUA_GLOBALSINDEX` 被移除，跨版本代码会直接编译失败或读到错误槽位。
- `lua_settop(L, n)` 在 n 为负时表示「保留 top+n+1 个元素」，`lua_settop(L, -2)` 弹掉一个；误用会静默截断导致后面读到脏数据。
- `lua_pushvalue(L, idx)` 复制指定索引的值到栈顶，`lua_rotate`/`lua_copy`（5.3+）可原地移动，5.1 只能用 `lua_insert`/`lua_replace`。
- 栈空间由 `luaD_growstack` 动态扩容，C 函数内默认保证 `LUA_MINSTACK`（20）个空位；一次压入超过 20 个且未调用 `luaL_checkstack` 会触发扩容失败或越界。
- `lua_checkstack(L, n)` 返回 0 表示无法扩容，正确写法是检查返回值；漏检查就是 C 模块最常见的栈溢出源。
- `lua_absindex(L, idx)`（5.2+）把负索引转正，避免在压栈后索引漂移；5.1 无此函数，需手算 `lua_gettop(L) + idx + 1`。
- 栈上元素的类型由 tag 决定，`lua_type` 返回 `LUA_TNUMBER`/`LUA_TSTRING`/`LUA_TUSERDATA`/`LUA_TLIGHTUSERDATA` 等；light userdata 与 full userdata 是两个不同 tag。
- `lua_tolstring` 对数字会「原地转换」：把栈上的 number 改成 string，这会让后续 `lua_type` 变成 `LUA_TSTRING`，是隐蔽的类型突变。
- `lua_touserdata` 对 light userdata 返回其指针值，对 full userdata 返回数据区地址，对其它类型返回 NULL；若代码不判空就解引用，脚本传个整数即可造成任意地址读。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判定栈溢出点 | C 函数内连续 `lua_push*` 超过 20 次 | 检查是否调用 `luaL_checkstack` |
| 索引漂移 | 压栈后仍用旧负索引 | 先 `lua_absindex` 固化索引 |
| 类型突变 | 同一槽位 `lua_type` 前后不同 | 查是否调用过 `lua_tolstring`/`lua_tostring` |
| 伪索引误用 | 索引 ≤ -10000 被当普通栈位 | 按版本确认 registry 伪索引常量 |

```c
/* 正确姿势：先检查栈空间，再压入可变数量参数 */
int n = (int)luaL_checkinteger(L, 1);
if (!lua_checkstack(L, n + 2)) return luaL_error(L, "stack overflow");
for (int i = 0; i < n; i++) lua_pushinteger(L, i);
```

### luaL_check 家族与类型校验缺失

- `luaL_check*` 系列在类型不符时调用 `luaL_error` 抛 Lua 错误（longjmp），不会返回；因此「检查后使用」是安全的，漏检查才危险。
- `luaL_checkinteger`/`luaL_checknumber` 会做字符串到数字的隐式转换（5.3 起严格些），传入 `"0x10"` 可能得到 16 而非报错。
- `luaL_checklstring(L, idx, &len)` 返回指针与长度；若代码忽略 `len` 而用 `strlen`，遇到内嵌 `\0` 会截断，造成逻辑绕过。
- `luaL_checkudata(L, idx, tname)` 校验元表名，失败时抛错并返回 NULL；正确用法是 `T *p = luaL_checkudata(...)` 后直接用，因为失败已 longjmp。
- 但若代码用 `lua_touserdata` 替代 `luaL_checkudata`，就绕过了元表校验：脚本可传入任意 full userdata 或 light userdata，C 侧按自己的结构体解释内存。
- `luaL_checktype(L, idx, LUA_TTABLE)` 只查 tag，不查内容；表内字段仍可能缺失，`lua_getfield` 后得到 nil 再解引用就崩。
- `luaL_optinteger(L, idx, def)` 在参数缺失或 nil 时返回默认值，但传 `false` 会走类型错误分支，边界行为与「缺失」不同。
- `luaL_argcheck(L, cond, arg, msg)` 是通用断言，返回前必须确保 cond 为真，否则抛错；常用于范围检查（如 `size <= MAX`）。
- 整数溢出常发生在 `luaL_checkinteger` 之后：返回 `lua_Integer` 是 64 位，C 侧若截断成 `int` 再用于 `malloc`，负数会变成巨大 `size_t`。
- `luaL_checkstack` 与 `lua_checkstack` 的区别：前者失败即抛错，后者返回布尔；C 模块里用前者更省事。
- 5.4 新增 `luaL_checkinteger` 的严格模式变化：`"10"` 仍可转，`"10.5"` 在 5.3 报错、5.4 也报错，但浮点到整数的截断规则不同。
- 若 C 模块用 `lua_tonumber` 而非 `luaL_checknumber`，类型错误时返回 0，脚本传 `nil` 就得到 0，可能触发除零或零长度分配。

```c
/* 漏洞模式：用 touserdata 绕过元表校验 */
static int vuln_read(lua_State *L) {
    /* 缺少 luaL_checkudata(L, 1, "buf") */
    Buf *b = (Buf *)lua_touserdata(L, 1);   /* 脚本可传整数/light userdata */
    lua_pushlstring(L, b->data, b->len);    /* 任意地址读 */
    return 1;
}
```

### userdata、元表与 __gc

- full userdata 是「带 GC 头的堆对象」：头部是 `CommonHeader`（next/tt/marked），后接数据区；`lua_touserdata` 返回的是数据区地址，不是对象起点。
- 5.4 的 userdata 结构多了 `nuvalue` 与 uservalue 数组，`lua_newuserdatauv(L, size, nuv)` 会按 `nuv` 追加槽位，对象尺寸 = 头 + size + nuv * sizeof(TValue)。
- `luaL_newmetatable(L, "name")` 在 registry 里建表并设置 `__name`；`luaL_setmetatable` 把它挂到 userdata 上，`luaL_getmetatable` 取回。
- 元表可被脚本通过 `getmetatable` 读到（若未设 `__metatable` 保护），也可能被 `debug.setmetatable` 整个替换（若 `debug` 库存在）。
- `__gc` 在对象被 GC 回收时调用一次；Lua 5.2+ 保证「先标记再调用」，若 `__gc` 里让对象重新可达（resurrect），对象不会被二次回收，但 `__gc` 也不会再跑。
- 重复设置 `__gc`（在元表创建后再 `lua_setfield(mt, "__gc")`）在 5.1 里会导致「元表已有 `__gc` 标记但函数被替换」的行为差异，是经典坑。
- `__index`/`__newindex` 可以指向函数或表；若指向 C 函数且未做类型检查，脚本可借它触发任意 C 路径。
- `__tostring` 返回值会被 `luaL_tolstring` 使用，若 C 侧返回非字符串会抛错；若返回了悬垂指针（指向已释放内存）则造成读越界。
- userdata 的数据区大小由创建时决定，C 侧若按更大结构体访问就越界读写到相邻堆块，是「结构体大小不一致」型漏洞。
- `luaL_testudata`（5.2+）与 `luaL_checkudata` 行为一致但不抛错，返回 NULL 表示不匹配；用它做分支时别忘了判空。
- GC 是增量/分代（5.4 引入分代模式），在任意分配点可能触发；`__gc` 中的分配可能递归触发 GC，形成重入。
- 若对象在 `__gc` 中被 `free` 但脚本仍持有引用（resurrect），下一次访问就是 UAF，且 Lua 不会报错。

### light userdata 与字符串驻留

- light userdata 只是把 `void *` 塞进 `TValue` 的 value 字段，tag 为 `LUA_TLIGHTUSERDATA`，没有元表、没有 `__gc`、不参与 GC。
- 它的大小与指针相同，脚本侧表现为一个不可索引的值；但 C 侧 `lua_touserdata` 对它与 full userdata 返回的都是指针，类型区分只能靠 `lua_type`。
- 因此「用 `lua_touserdata` 取值但不检查 tag」= 允许脚本直接指定任意指针，等价于任意读写原语。
- `lua_pushlightuserdata(L, (void*)0xdeadbeef)` 在脚本里完全合法，攻击者可通过 C 模块的参数把它送进解引用路径。
- 短字符串（长度 < `LUAI_MAXSHORTLEN`，5.3/5.4 为 40）会被驻留（intern）：相同内容的短字符串共享同一个 `TString`，比较指针即可判等。
- 长字符串不驻留，每次构造都是新对象；`lua_pushlstring` 会复制内容，`lua_pushstring` 依赖 `strlen`。
- `TString` 结构含 `extra`（预留）、`shrlen`/`hash`、`contents`；5.4 用 `luaS_newlstr` 统一入口，短串走 `strt` 哈希表。
- 字符串驻留意味着「伪造字符串对象」需要同时骗过哈希表，难度高于伪造 userdata；因此利用链优先选 userdata 而非 string。
- `lua_pushfstring`/`lua_pushvfstring` 用格式化串构造字符串，若格式化串来自脚本且含 `%s`，会读栈上任意值，是信息泄露点。
- `lua_concat` 拼接大量字符串会触发多次分配，可用于堆喷控制布局。
- 5.4 的字符串对象带 `shrlen` 与 `hash` 两个字段，5.3 只有 `extra` 与 `hash`，偏移不同，跨版本伪造必错。
- 若题目允许 `string.dump`，可导出函数字节码再 `load` 回来，是沙箱里少见但有效的「代码重定位」手段。

### 沙箱逃逸路径

- 标准沙箱做法是只开 `base`/`string`/`table`/`math`，移除 `os`、`io`、`package`、`debug`；但 `load`/`loadstring` 常被遗漏，能加载任意字节码。
- `loadstring`（5.1）与 `load`（5.2+）在无 `_ENV` 控制时会以全局环境执行，配合 `setfenv`（5.1）或 `_ENV` upvalue（5.2+）可越权。
- `debug.getregistry()` 能拿到 registry 表，进而访问 `_LOADED`、`_PRELOAD` 等内部表，是逃逸的常见起点。
- `package.loadlib`（若 `package` 未移除）可加载任意 `.so` 并调用 `luaopen_*`，等价于任意代码执行。
- `string.dump` + `load` 可绕过源码层的关键字过滤（如果过滤器只看源码）。
- `collectgarbage("setpause", ...)` 可操纵 GC 节奏，把 `__gc` 触发点移到攻击者希望的时刻。
- `coroutine` 库若存在，`coroutine.wrap` 可制造「执行到一半挂起」的状态，配合 C 模块的栈操作造成栈错位。
- `os.execute`/`io.popen` 只要任一存在即可直接命令执行，是最优先尝试的路径。
- `load` 的 mode 参数（`"b"`/`"t"`/`"bt"`）若为 `"b"` 只接受字节码，可绕过只检查源码的过滤器。
- `debug.sethook` 可在每条指令前插入回调，是沙箱内做「指令级插桩」的手段，也常被用来做侧信道。
- 若沙箱用 `setfenv(0, sandbox)`（5.1）隔离全局表，`getfenv`/`setfenv` 仍可跨函数改环境，需一并移除。
- 逃逸失败时不要急着放弃：先枚举 `_G` 的所有 key，很多题只移除了 `os.execute` 而保留了 `os`。

### 版本差异与内存布局

- 5.1：`TValue` 是 `{Value value; int tt;}`；`GCObject` 头为 `next/tt/marked`；全局表在 `LUA_GLOBALSINDEX`。
- 5.2：引入 `_ENV` upvalue 与 `lua_absindex`；`LUA_GLOBALSINDEX` 移除，registry 伪索引改为 -1001000。
- 5.3：整数/浮点子类型分离（`LUA_TNUMINT`/`LUA_TNUMFLT`），`TValue` 的 tag 扩展；`lua_newuserdata` 仍存在。
- 5.4：userdata 带 uservalue 数组、`lua_newuserdatauv`；GC 增加分代模式；`TString` 字段调整。
- 布局差异直接影响「伪造对象」的偏移，跨版本复用的 exp 必须重算 `TValue` 大小与 `CommonHeader` 偏移。
- 官方源码是唯一权威：`lobject.h` 的 `TValue`/`TString`/`Udata`，`lstate.h` 的 `lua_State`/`global_State`。
- `lua_State` 首字段是 `CommonHeader`（指向下一个 GC 对象的 `next`），篡改它会破坏 GC 链表，通常在崩溃栈里表现为 `luaC_` 前缀。
- `global_State` 里的 `strt`（字符串表）、`mt`（元表数组）、`tmudata`（待终结 userdata 链）都是可利用的全局结构。
- 5.4 的 `lua_newuserdatauv` 若 `nuv` 为 0，对象尾部无 uservalue，尺寸比 5.3 略小，堆喷时尺寸类可能不同。
- 编译选项 `LUA_USE_APICHECK` 打开后 API 会做大量断言，题目若开启，很多「静默越界」会变成 `assert` 失败，需换路线。
- `LUA_INT_TYPE`/`LUA_FLOAT_TYPE` 可被改成 32 位或 float，改变 `TValue` 大小，出题人若自定义编译需从头算布局。
- LuaJIT 用 NaN-boxing，`TValue` 是 8 字节且类型编码在 double 的 NaN 空间里，本文所有 16 字节假设都不成立。

### 字节码、upvalue 与常量表

- 每个 Lua 函数编译后是 `Proto`：含 `code`（指令数组）、`k`（常量表）、`upvalues`（upvalue 描述）、`p`（子函数）、`lineinfo`。
- 常量表 `k` 是 `TValue` 数组，指令用 8 位或 24 位索引寻址；索引越界会读到相邻内存，手工构造字节码可制造越界读。
- `load`/`loadstring` 接受的字节码以 `\x1bLua` 开头（5.1–5.4 头字节随版本变），加载时会校验版本号，改版本号可绕过某些过滤器但会加载失败。
- upvalue 在闭包中是 `UpVal` 结构：`v` 指向栈或堆上的 `TValue`，`open` 表示是否仍指向栈；闭包逃逸时会把值复制到堆（`luaF_findupval`）。
- 5.2+ 的 `_ENV` 就是第一个 upvalue，字节码里 `GETTABUP` 从它取全局变量；替换 `_ENV` 即可整体换环境。
- 5.1 没有 `_ENV`，全局访问走 `GETGLOBAL` + `LUA_GLOBALSINDEX`，因此 `setfenv` 才是环境替换手段。
- `string.dump(f)` 会丢掉 upvalue 的「当前值」但保留槽位，`load` 回来时 upvalue 全为 nil，这个差异可用来绕过依赖闭包状态的检查。
- 常量表中的长字符串是 `TString*`，短字符串驻留；伪造常量表时必须让 `tt` 与指针自洽，否则 GC 扫描时崩。
- `JMP`/`FORLOOP` 的目标是相对偏移，构造畸形跳转可让执行流跳到非指令边界，是「字节码层类型混淆」的常见来源。
- 调试字节码：`luac -l -l` 输出的每行含 `OP`、操作数与常量注释，对照 `lopcodes.h` 的 opcode 列表即可人工核对。

## 攻击链与解题流程

### Step 1：确认 Lua 版本与暴露的 API 面

**目的**：确定 `TValue` 与 userdata 的布局基准，并列出脚本能触达的所有 C 函数。

**命令**：`strings ./pwn | grep -E 'Lua 5\.[0-9]'`；`nm -D ./pwn | grep -E 'luaL_|lua_' | head -50`；输入 `print(_VERSION, type(debug), type(os))`

**失败分支**：若二进制静态链接且 strip，改用特征字符串（错误信息 `attempt to index`）判断版本；若版本无法确定，按 5.4 与 5.1 各写一份偏移假设，用崩溃行为区分。

### Step 2：枚举 C 模块的参数校验缺口

**目的**：找到「不检查类型就用 `lua_touserdata`」的函数，把它变成任意地址读写。

**命令**：对每个导出函数传 `nil`、整数 `0x41414141`、`"AAAA"`、`{}`，观察返回与崩溃；`objdump -d ./pwn | grep -B3 lua_touserdata`

**失败分支**：若所有函数都正确调用 `luaL_checkudata`，转向元表替换（`debug.setmetatable`）或 `__gc` 重入路线；若 `debug` 被移除，检查 `getmetatable` 是否返回真实元表。

### Step 3：构造可控的 userdata 或伪造指针

**目的**：让 C 侧把一个攻击者可控的地址当成合法结构体，读出/写入任意内存。

**命令**：脚本侧 `local p = ...`（由 C 模块接口传入 light userdata），或在堆上喷出结构体后把其地址当 light userdata 传入。

**失败分支**：若无法传入 light userdata（接口只接受 full userdata），改用「尺寸不一致」：创建小 userdata，让 C 侧按大结构体访问，越界到相邻堆块。

### Step 4：泄露与任意写

**目的**：通过越界读拿到 libc/堆地址，再通过越界写覆盖 `__gc` 函数指针或 GOT。

**命令**：`lua_pushlstring(L, b->data, b->len)` 类接口读内存；写则依据 C 模块的写接口（如 `memcpy(b->data, src, n)`）。

**失败分支**：若只有读没有写，转 FSOP/`__gc` 链：先在堆上伪造 userdata，再让 GC 回收触发伪造的 `__gc` 指针；若连读都没有，只能靠崩溃信息侧信道。

### Step 5：稳定化与远程适配

**目的**：处理 ASLR、Lua 版本差异与 GC 时机不确定性，得到稳定 shell。

**命令**：`python3 exp.py`，用 pwntools 起本地进程；远程 `remote(host, port)` 前先 `print(_VERSION)` 复验版本。

**失败分支**：若 GC 时机导致成功率低，用 `collectgarbage("stop")` 暂停 GC 再手工 `collectgarbage("collect")` 定点触发；若远程 libc 不同，改用不依赖 libc 基址的 `__gc` 伪造链。

## 常见变体与绕过

- **touserdata 未校验**：脚本直接传 light userdata 当结构体；判据是 `lua_type` 返回 `LUA_TLIGHTUSERDATA` 而 C 侧未判断。
- **元表替换**：`debug.setmetatable` 换掉 userdata 元表；判据是 `getmetatable(u).__name` 与预期不符。
- **`__gc` 重入 UAF**：`__gc` 中释放并复活对象；判据是同一对象 `__gc` 执行两次或释放后仍可访问。
- **尺寸不一致越界**：创建小 userdata 按大结构体读写；判据是读写偏移超出 `lua_rawlen` 返回值。
- **`lua_tolstring` 类型突变**：数字被转成字符串后 tag 变化；判据是同一索引前后 `lua_type` 不同。
- **格式化串泄露**：`lua_pushfstring` 的 `%s` 读到栈上任意值；判据是输出中出现未预期的地址或长串。
- **字节码加载绕过**：`load(..., "b")` 跳过源码过滤器；判据是传入非文本字节仍被执行。
- **registry 逃逸**：`debug.getregistry()._LOADED` 拿到内部模块表；判据是能枚举出 `package`/`io` 等被移除的库。
- **coroutine 栈错位**：挂起的协程与 C 调用栈交错；判据是 `lua_gettop` 在恢复后与挂起前不一致。
- **GC 节奏操纵**：`collectgarbage("setpause")` 把回收点移到利用窗口；判据是同一输入在不同 GC 参数下成功率不同。
- **LuaJIT FFI**：`ffi.cast` 直接构造指针；判据是二进制含 `lj_ffi` 符号且脚本可 `require("ffi")`。

- **`luaL_ref` 悬垂引用**：unref 后仍用旧 ref 取 registry 槽；判据是取回的值与 ref 分配时的类型不一致。
- **整数截断分配**：`luaL_checkinteger` 得到 64 位值截断成 `int` 后 `malloc`；判据是传入负数却分配出巨大块或直接失败。
- **`load` 版本头伪造**：改字节码头骗过版本检查；判据是 `load` 返回函数而非 nil 错误串。

## 工具与脚本模板

- `lua -v` / `luajit -v`：确认本地解释器版本，与题目版本对齐后再做本地复现。
- `luac -l -l script.lua`：列出字节码与常量表，分析过滤器的实际执行路径。
- `nm -D ./pwn | grep lua`：列出导出 API，判断攻击面。
- `objdump -d ./pwn | grep -B2 -A6 lua_touserdata`：定位未校验的取值点。
- `gdb` + Lua 源码自带的调试辅助脚本：打印 `TValue` 的 tag 与 value，验证类型混淆。
- `ltrace -e 'malloc+free+realloc'`：观察 Lua 分配器行为，判断堆喷尺寸。
- `python3 -c "print('A'*100)" | ./pwn`：最简输入通道测试，确认脚本从 stdin 读入。
- `pwntools`：`process`/`remote` + `sendline` 构造 Lua 脚本 payload。
- `lua-gdb.py`（Lua 源码仓库提供的 gdb 扩展，部分版本附带）：`lua_printvalue` 类命令直接看栈。
- `checksec`：确认 PIE/NX；Lua 题的利用多在堆上，NX 通常不是障碍。
- `valgrind --tool=memcheck ./pwn`：定位 userdata 越界与 UAF（对 GC 有干扰，仅用于定位）。
- `lua-5.x.x/src/lobject.h`：布局的最终依据，伪造结构体前必须对照阅读。

- `strings -a ./pwn | grep -i 'attempt to'`：Lua 错误信息是版本指纹，能反推编译时版本与本地化情况。
- `gcc -E -dM -I lua-5.4.6/src lua.h | grep LUA_`：从源码直接读出编译期常量（`LUAI_MAXSHORTLEN`、`LUA_MINSTACK`）。

```bash
#!/bin/bash
# 依赖: lua5.4, luac5.4；快速验证沙箱裁剪情况
cat > /tmp/probe.lua <<'EOF'
print(_VERSION)
for _, k in ipairs({"os","io","package","debug","load","loadstring","require"}) do
  print(k, type(_G[k]))
end
print("registry", type(debug and debug.getregistry))
EOF
lua5.4 /tmp/probe.lua
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 传整数给接口直接 SIGSEGV | `lua_touserdata` 返回了该整数当指针 | 先用 `lua_type` 区分 light/full userdata |
| 计算的偏移总是差 0x8 | 用了 `lua_touserdata` 的返回值当对象起点 | 对象头在数据区之前，按 `CommonHeader` 大小回退 |
| 5.3 的 exp 在 5.4 崩 | userdata 增加 uservalue 字段 | 按 5.4 头文件重算尺寸与偏移 |
| `__gc` 不触发 | 对象仍被引用或 GC 被 stop | `collectgarbage("collect")` 显式触发并确认不可达 |
| 栈操作后读到脏值 | 负索引在压栈后漂移 | 用 `lua_absindex` 固化索引 |
| 字符串比较失效 | 长字符串不驻留，指针不同 | 用 `lua_rawequal` 或比较内容而非指针 |
| 崩溃在 `luaC_` 函数 | 篡改了 GC 链表的 `next` 指针 | 伪造对象时保持 GC 头自洽或先停 GC |

- **验证**：`lua_type(L, idx)` 在取值前返回预期类型，才算校验完整。
- **验证**：`lua_rawlen` 返回的 userdata 大小与 C 侧结构体 `sizeof` 一致，才算无越界。
- **验证**：`collectgarbage("count")` 在操作前后变化符合预期，才算堆布局可控。
- **验证**：同一 payload 在暂停 GC 与正常 GC 下都能打通，才算不依赖 GC 时机。
- **验证**：远程 `print(_VERSION)` 与本地一致，才算偏移假设成立。

- **验证**：`x/2gx` 打印 userdata 数据区时，前 8 字节是数据而非 GC 头，才算指针基准正确。
- **验证**：对同一接口分别传 `nil`、整数、字符串、表时都返回 Lua 错误而非崩溃，才算校验分支完备。

## 进阶方向

- **跨版本布局自动提取**：写脚本解析各版本 `lobject.h`，自动生成 `TValue`/`Udata`/`TString` 的字段偏移表，用于 exp 参数化。
- **GC 重入建模**：构造 `__gc` 内再分配的用例，测量分代模式下「对象何时真正释放」，找出稳定的 UAF 窗口。
- **元表污染面统计**：枚举所有可通过脚本修改的元表槽（`__index`/`__gc`/`__close`），评估各槽被替换后的可控性。
- **`lua_pushfstring` 信息泄露**：在受控栈布局下测试 `%s`/`%p` 的实际输出，量化可泄露的地址范围。
- **5.4 分代 GC 与堆喷**：对比 incremental 与 generational 模式下同一堆喷脚本的幸存率，给出模式判别方法。
- **LuaJIT FFI 边界**：验证 `ffi.cast` 在受限沙箱中的可达性，以及 `jit.off` 对利用稳定性的影响。

- **upvalue 逃逸实验**：构造闭包在栈帧退出后仍被引用，验证 `UpVal` 何时从栈切到堆，并测量此时能否读到旧栈内容。
- **字节码畸形跳转**：手工改 `JMP` 偏移使执行流落到常量表区，观察解释器是断言失败还是执行垃圾指令，形成可复现的畸形样本集。

## 参考来源

- Lua 5.4 Reference Manual（C API 与栈索引、伪索引定义）https://www.lua.org/manual/5.4/ （访问于 2026-12-13）
- Lua 5.3 Reference Manual https://www.lua.org/manual/5.3/ （访问于 2026-12-13）
- Lua 5.1 Reference Manual（`LUA_GLOBALSINDEX` 与旧 API）https://www.lua.org/manual/5.1/ （访问于 2026-12-13）
- Lua 源码仓库（`lobject.h`、`lapi.c`、`lstate.h` 布局依据）https://github.com/lua/lua （访问于 2026-12-13）
- Programming in Lua（第四版，C API 章节）https://www.lua.org/pil/ （访问于 2026-12-13）
- LuaJIT 文档（FFI 与 NaN-boxing 说明）https://luajit.org/ext_ffi.html （访问于 2026-12-13）
- Lua 官方源码下载与版本历史 https://www.lua.org/download.html （访问于 2026-12-13）
- pwntools 文档（进程交互与 payload 构造）https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
