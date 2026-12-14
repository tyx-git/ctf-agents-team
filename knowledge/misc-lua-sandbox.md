---
title: "CTF Misc - Lua 沙箱逃逸与字节码分析"
categories: ["misc"]
topics:
  - "setfenv/_ENV 白名单沙箱的构造方式"
  - "loadstring/load 的环境语义与原语利用"
  - "debug 库与 package.loaded 的后门路径"
  - "LuaJIT FFI 逃逸"
  - "luac 字节码格式与反编译"
  - "5.1/5.2/5.3/5.4 行为差异"
signals:
  - "源码中出现 setfenv / getfenv / loadstring / load(_ENV) 组合"
  - "报错原文 attempt to index a nil value (global 'os')"
  - "文件头为 1B 4C 75 61 后跟 51/52/53/54"
  - "资源目录出现 .luac / .lub / .lua.bytecode 文件"
  - "出现 jit、ffi、jit.util 或 require('ffi')"
  - "出现 debug.getregistry / debug.setupvalue / newproxy"
load_when: "遇到 Lua 沙箱解题环境或需要还原 luac/字节码校验逻辑时加载"
---

# CTF Misc - Lua 沙箱逃逸与字节码分析

> **适用版本**：Lua 5.1.5 / 5.2.4 / 5.3.6 / 5.4.7，LuaJIT 2.1（5.1 兼容 + 5.2 扩展）、Luau（Roblox 分支）、Redis 7.x 内嵌 Lua 5.1
> **最后更新**：2026-12-13
> **覆盖**：沙箱构造与逃逸原语、LuaJIT FFI 利用、luac 头部与常量表、反编译工具链、版本差异陷阱
> **参考**：Lua 5.1/5.4 参考手册、LuaJIT FFI 文档、unluac、luadec、Redis 脚本手册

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

Lua 题只有两个入口：给源码的沙箱逃逸，和给字节码的逆向。前者看"哪些全局被留下"，后者看"头部 version 字节"。两边都判断错，后面的时间全部作废。

- 看到 `setfenv(1, sandbox)` 或 `local _ENV = {...}` → 白名单沙箱；逃逸面取决于真实 `_G` 是否被清空，而不是取决于白名单有多长。
- 看到 `os`、`io`、`package`、`debug`、`loadstring` 被赋 nil → 删除式沙箱，注意 nil 赋值只影响当前环境表，其他线程/注册表里可能仍有引用。
- 看到 `getmetatable(_G).__index = function(_, k) ... end` → 代理式沙箱，重点找 `__index` 里漏掉的键（`rawget`、`_G`、`string`、`table`）。
- 看到报错 `attempt to index a nil value (global 'os')` → 确认是环境级屏蔽；下一步是试 `getfenv(0).os` 与 `loadstring("return os")()`。
- 看到文件头 `1B 4C 75 61` → Lua 字节码；紧跟的 version 字节 `51/52/53/54` 决定用哪套反编译器和指令编码。
- 看到 `.luac`/`.lub`/`.lua.bytecode` 或 ELF/APK 资源里出现 `\x1bLua` → 先把字节码抽出来，再决定是否上反编译器。
- 看到 `require('ffi')` 或 `ffi.cdef` → LuaJIT；此时沙箱基本无意义，`ffi.load('libc.so.6').system('id')` 一行结束。
- 看到 `jit.version`、`jit.arch`、`jit.os` → 确认 LuaJIT，注意其字节码格式与 PUC Lua 不兼容，`luac` 反过来也用不了。
- 看到 `debug.getregistry`、`debug.getupvalue`、`debug.setupvalue` 未被移除 → 高危，注册表里有 `_LOADED` 与线程栈，可直接取回被删库。
- 看到 `newproxy(true)` 或带 `__gc` 的表 → 存在 GC 时执行代码的延迟逃逸面，沙箱收紧后仍可能触发。
- 看到 Redis 的 `EVAL`/`EVALSHA` 上下文 → 关注 `redis.call`、`cjson`、`struct` 与 5.1 的 `string.dump` 组合。
- 看到 Luau（`--!strict`、`typeof`、`task.wait`）→ 没有 `loadstring`、`debug` 受限，方向转为逻辑绕过而非原生逃逸。

判据对应的下一步：

- 沙箱里 `loadstring` 还在 → 先试 `loadstring("return os")()`，而不是费劲找 gadget，环境语义决定它能直取真实全局。
- `loadstring` 没了但 `load` 还在 → 5.2+ 的 `load(chunk, name, "t", env)` 第三参数给 `"t"` 可只允许文本，逃逸写法同上。
- 只有 `debug` 还在 → 用 `debug.getregistry()._LOADED` 直接取 `os`/`io`，这条路与白名单无关。
- `getfenv` 在但 `setfenv` 没了 → 先 `getfenv(0)` 拿到全局表，再通过表访问 `os.execute`，不需要 setfenv。
- 两个 env 函数都被删 → 转向 `string` 元表、`coroutine`、`error` 的二级对象里找遗留引用。
- 拿到字节码但没有反编译器 → 先 `luac -l -l` 出常量表，很多题的 flag 校验常量就明晃晃在常量池里。

按序补测，命中即止：

1. `lua -e 'print(_VERSION)'` 或 `luajit -v` 确认解释器与版本。
2. `for k,v in pairs(_G) do print(k, type(v)) end` 枚举当前环境可达全局。
3. `print(getfenv and getfenv(0) or _ENV)` 看真实全局表是否可达。
4. `print(package and package.loaded and package.loaded.os)` 检查模块缓存后门。
5. `xxd -l 16 x.luac` 确认 version 字节与 endianness。
6. `luac -l -l x.luac | head -50` 看常量池与函数原型数量。

## 核心知识点

### 四种沙箱构造方式与其盲区

- **删全局式**：`os = nil; io = nil; package = nil` 直接改真实全局表。盲区是已缓存的引用（闭包 upvalue、`package.loaded`）依然有效。
- **换环境式（5.1）**：`setfenv(func, env)` 只改函数的环境表，真实 `_G` 原封不动。盲区极大：`loadstring`、`getfenv(0)`、C 函数都按真实全局解析。
- **换环境式（5.2+）**：`local _ENV = {...}` 是语法级 upvalue，更彻底，但 `load` 仍会把新 chunk 的首个 upvalue 设为全局环境。
- **代理式**：`setmetatable(env, {__index = whitelist})`，读走白名单、写落回 env。盲区是 `rawget`/`rawset` 与 `getmetatable`，以及 `__index` 没覆盖的键（如 `_G`、`_VERSION`）。
- **独立 state 式**：C 侧 `luaL_newstate()` 新建状态，只注册白名单库。这是唯一真正隔离的做法，但 CTF 很少这么写，因为题目需要在同进程里检查答案。
- **子进程/沙箱库式**：`lua_sandbox`、Luau、Redis 的 `EVAL` 都属于"库级限制"，限制的是 API 而非内存，一旦库实现有洞就整体失效。
- 判定沙箱强度只需一条实验：能否拿到 `getfenv(0)` 或 `_ENV` 的上一级；拿得到就说明环境替换没有封死。
- 另一个实验：`print(string.dump)` 是否存在。存在 `string.dump` 且存在 `load`，就能把任意函数序列化再反序列化，绕过大部分"禁用某些全局"的检查。

| 构造方式 | 典型代码 | 主要盲区 |
| --- | --- | --- |
| 删全局 | `os=nil; io=nil` | 闭包已捕获的引用、`package.loaded` |
| setfenv | `setfenv(1, env)` | `getfenv(0)`、`loadstring` 用真实全局 |
| _ENV 重绑定 | `local _ENV = safe` | `load` 的默认 env、`debug.setupvalue` |
| 代理 metatable | `__index = white` | `rawget`、`getmetatable`、漏键 |
| 独立 state | `luaL_newstate` | 几乎无，但 C 侧回调仍可能越权 |

```lua
-- 5.1：换环境不等于隔离
local env = { print = print }
local f = loadstring("return type(os)")
setfenv(f, env)
print(pcall(f))          --> false, attempt to index ... 'os'
print(getfenv(0).os)     --> table: 真全局仍然可达
```

### 逃逸原语清单

- `loadstring("return os")()`（5.1）与 `load("return os")()`（5.2+）：新 chunk 的首个 upvalue/环境是全局表，与调用者的沙箱环境无关。
- `getfenv(0)`：返回线程的全局表，即使 `_G` 被置 nil，这条路依旧通；配合 `getfenv(0).os.execute` 直接命令执行。
- `setfenv(1, getfenv(0))`（5.1）：把自己的环境换回全局，一行完成逃逸。
- `debug.getregistry()`：返回注册表，`_LOADED` 子表里是 `require` 加载过的全部模块，含 `os`、`io`、`string`。
- `debug.getupvalue(f, i)` / `debug.setupvalue`：5.2+ 里 `_ENV` 是第一个 upvalue，能读能写。
- `package.loaded.os` / `package.loaded.io`：只要 `package` 表还没被删，模块缓存就是现成的后门。
- `string.dump(f)` + `load`：把函数序列化成字节码再加载，可绕过对源码字符串的过滤。
- `newproxy(true)`（5.1）：创建带元表的 userdata，`__gc` 在 GC 时执行，可用于延迟逃逸或清理痕迹。
- `("").rep` 之类的字符串元表访问：`getmetatable("").__index` 是 string 库表，本身不含危险函数，但可作为跳板访问其 `_G`。
- `coroutine.create` + `debug.sethook`：在 hook 里执行代码，部分沙箱只过滤了主线程的 hook。
- `error(msg, 2)` / `xpcall` 的 handler：异常路径常被沙箱忽略，handler 里可能仍持有未过滤的全局。
- `tostring(function() end)`：泄露函数地址，为字节码级利用提供 ASLR 参考。

```lua
-- 三条最短路径，按可用性排序
local p1 = loadstring("return os")().execute("id")        -- 5.1，loadstring 在
local p2 = getfenv(0).os.execute("id")                    -- 5.1，getfenv 在
local p3 = debug.getregistry()._LOADED.os.execute("id")   -- debug 在，最通用
```

### LuaJIT 与 FFI 逃逸

- LuaJIT 2.1 兼容 5.1 语法，额外提供 `jit`、`ffi`、`bit`、`table.new` 等扩展。
- `require('ffi')` 成功后，`ffi.cdef` 声明、`ffi.load('libc.so.6')` 加载、`lib.system("id")` 调用，三步到 shell。
- `ffi.C` 是默认命名空间，等价于 `ffi.load(nil)`，能直接调 `ffi.C.system`。
- 没有 `require` 时，`package.loaded.ffi` 与 `package.preload.ffi` 仍可能命中；再退一步用 `jit.util` 找已注册的 C 函数。
- `ffi.cast("void*", addr)` 可以读写任意地址，配合 `tostring` 泄露的地址做任意内存访问。
- `ffi.new("char[?]", n)` 在 C 堆上分配，不受 Lua 的 GC 约束，适合放置 payload。
- LuaJIT 默认开启 JIT，部分沙箱通过 `jit.off()` 关闭，但 FFI 不受影响。
- `jit.security` 只有在编译期 `-DLUAJIT_ENABLE_SECURITY` 时才存在，标准发行版没有，别指望用它做判据。
- 编译时 `-DLUAJIT_DISABLE_FFI` 会移除 FFI，此时 `require('ffi')` 返回错误，需要另找路径。
- `string.dump` 在 LuaJIT 下产出 LuaJIT 专属字节码（头部 `1B 4C 4A`），PUC Lua 的 `luac` 无法加载。

```lua
local ffi = require("ffi")
ffi.cdef[[ int system(const char *cmd); ]]
ffi.load("libc.so.6").system("id")
```

### luac 字节码格式

- 5.1 头部 12 字节：`1B 4C 75 61` + version(`0x51`) + format(`0`) + endianness(1=小端) + int/size_t/Instruction/number 四字节宽度 + integral 标志。
- 5.2 起在 format 后插入 6 字节 `LUAC_DATA`（`19 93 0D 0A 1A 0A`），随后是五个宽度、`LUAC_INT`（0x5678）与 `LUAC_NUM`（370.5）校验值。
- 5.3 的 version 是 `0x53`，5.4 是 `0x54`；解释器对 version 不匹配直接拒绝，不会"尽力而为"。
- 函数块顺序：源名、起止行号、参数个数、是否变参、最大栈深、指令数组、常量数组、upvalue 描述、子原型、调试信息。
- 常量表是 CTF 的高价值区：字符串常量里有提示语、密钥、flag 片段，数字常量往往是校验参数。
- 指令是 32 位定长；5.1/5.2/5.3 是 6 位 opcode + A/B/C 或 A/Bx 布局，5.4 改成 7 位 opcode + 8/8/8/1 位。
- 5.1 没有字节码校验器，手工构造一个 chunk 就能让 `GETGLOBAL` 读到任意全局；5.4 才加入基础校验，但仍不完整。
- `luac -l -l` 会同时打印常量表与局部变量名，是最省事的静态入口。

```
00000000  1b 4c 75 61 51 00 01 04  04 04 08 00              |.LuaQ.......|
                     ^^ version 5.1        ^^ 8 字节 number
```

### 版本行为差异

- 5.1 有 `setfenv`/`getfenv`/`module`/`newproxy`；5.2 全部移除，改用 `_ENV` upvalue。
- 5.2 引入 `goto`、`bit32`、`load` 的字符串/函数双形态；5.3 移除 `bit32`、引入整数子类型与 `//`、`utf8`。
- 5.4 引入 `<const>`/`<close>` 属性、分代 GC、`math.random` 新实现；`<close>` 的 `__close` 元方法在异常路径也会执行，是可利用的"必达"回调。
- 5.1 的 `loadstring` 与 5.2+ 的 `load` 在环境语义上等价（都取全局环境），这是跨版本通用的逃逸依据。
- 5.3+ 的整数除法与位运算会改变浮点行为，逆向时把 `//` 误判成 `/` 会导致校验条件永远不成立。
- 5.4 的 `math.random` 与 5.1 的 `math.random` 序列不同，涉及随机数的题必须先确认版本。
- Luau 没有 `loadstring`、`debug` 严重受限、`setfenv` 不存在，逃逸面基本只剩逻辑漏洞。
- Redis 内嵌的是 5.1，但移除了 `os`、`io`、`package`、`debug`，且 `redis.call` 是唯一的外部交互通道。

```bash
lua5.1 -e 'print(_VERSION, type(loadstring), type(setfenv))'
lua5.4 -e 'print(_VERSION, type(load), type(setfenv))'
luajit -e 'print(jit.version, jit.arch, type(require("ffi")))'
```

### 反编译与字节码 patch

- `unluac` 支持 5.0-5.4 的大部分指令，输出接近源码，是首选。
- `luadec` 对 5.1 支持最好，5.3/5.4 需要对应分支，遇到复杂 `goto` 容易崩。
- `luajit-decompiler` 专治 LuaJIT 字节码，与 PUC 工具链不通用。
- 反编译失败时的兜底：只用 `luac -l -l` 读常量与调用顺序，很多校验逻辑靠常量表就能猜出来。
- 字节码 patch 的最小改动是改常量池里的数字或字符串，长度不变就不必重算任何偏移。
- 改指令时要同步维护行号信息（debug 段），否则某些解释器在校验阶段直接报错。
- `string.dump` 出来的 chunk 可以再 `load` 回去，这给"运行时改自己"提供了正规接口。
- 混淆过的字节码常见手法：插入 `OP_JMP` 死循环块、把常量拆成多段拼接、把函数拆成大量一次性原型。

```bash
luac5.1 -l -l -p challenge.luac
unluac challenge.luac > challenge.lua
luajit-decompiler challenge.luac
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Lua 5.1 与 5.2+ 的环境语义是否还成立）｜L2 实现/库层（Lua 5.4.7、LuaJIT 2.1、Luau、Redis 内嵌 5.1 的具体行为）｜L3 工具/环境层（发行版解释器版本、FFI 编译开关、字节码版本字节、反编译器覆盖）｜L4 题型/出题层（给源码逃逸还是给 luac 逆向）；`setfenv` 那条线属于 L1 且已经死透，`debug` 与 FFI 属于 L2/L3，才是今天还能打的部分。
- **L1｜`setfenv` 与 `getfenv` 的环境语义**：已失效。5.2（2011）移除了 `setfenv`、`getfenv` 与 `loadstring`，改用 `_ENV` upvalue 与 `load(chunk, name, mode, env)`；在 5.4.7（2024-06）上 `getfenv(0)` 直接报 `attempt to call a nil value`，所以本文 5.1 那三条最短路径只在 Redis 与 LuaJIT 的 5.1 兼容层里成立，先 `print(_VERSION)` 再选路径。
- **L1｜删全局式沙箱的盲区**：仍然成立。`os=nil; io=nil` 只改当前环境表，闭包已捕获的引用与 `package.loaded` 仍在，`debug.getregistry()._LOADED` 在 5.4.7 上照样把 `os` 取回来；判据是 `debug` 有没有被删，只要它还在，白名单多长都没有意义。
- **L2｜LuaJIT 2.1 的 FFI 逃逸**：仍然成立。`require("ffi")`、`ffi.cdef` 声明 `system`、`ffi.load("libc.so.6").system("id")` 三步到 shell，LuaJIT 2.1 至今仍是滚动分支、没有 2.2 发布；但发行版常以 `-DLUAJIT_DISABLE_FFI` 编译，`require("ffi")` 报模块找不到时就该退回 `package.loaded.ffi`、`package.preload.ffi` 或 `jit.util`。
- **L2｜Luau 的沙箱语义**：窗口收窄。Roblox 的 Luau 默认没有 `loadstring`，`debug` 只保留 `info`、`traceback` 一类，本文的 `debug.getregistry` 与 `string.dump` 组合在 Luau 上完全不通；方向要转成逻辑绕过与类型检查绕过，而不是找原生逃逸原语，具体保留项以 Luau 文档为准。
- **L2｜Redis 内嵌 Lua**：条件可用。Redis 7.4（2024）与之后的 Redis 8 内嵌的仍是 Lua 5.1.5 语义，`EVAL`/`EVALSHA` 里 `redis.call`、`cjson`、`struct` 可用而 `os`、`io` 被禁，`_VERSION` 一行就能确认；许可证在 2024 年后换过，但脚本沙箱的 API 面没有跟着变。
- **L2｜unluac 与 luadec 的版本覆盖**：条件可用。unluac 对 5.4（version 字节 `0x54`）支持有限、luadec 主攻 5.1–5.3，拿到 5.4.7 的 `.luac` 先 `luac -l -l` 把常量池与函数原型打出来，多数 flag 校验常量直接可见；只有控制流必须还原时才上反编译器，别一上来就赌工具能吃下新版本。
- **L3｜字节码路径：luac 头部与 `string.dump`**：仍然成立。`1B 4C 75 61` 之后紧跟 version 字节，5.1 是 `0x51`、5.2 是 `0x52`、5.3 是 `0x53`、5.4 是 `0x54`，5.2 起还插入 6 字节 `LUAC_DATA` 与两个校验值，解释器对 version 不匹配直接拒绝；同一版本上 `string.dump` 仍产出标准字节码、`load` 仍能加载它，可绕过源码关键字过滤，但 LuaJIT 的 `1B 4C 4A` 头与 PUC Lua 双向不兼容。
- **L3｜`newproxy` 的 `__gc` 延迟逃逸**：已失效。`newproxy` 是 5.1 专有、5.2 起移除，5.3/5.4 上调用只会得到 nil；新版本里等价物是给表设 `__gc`，但要求该表先被标记为可终结，写法与老 payload 完全不同，直接搬运会静默失败。
- **L3｜`debug.sethook` 与协程**：条件可用。`coroutine.create` 配合 `debug.sethook` 在 5.4 上仍可用，但宿主若用 `lua_sethook` 覆盖或干脆跑独立 state，这条就归零；判据是 `debug.gethook()` 能否拿到非空返回值，拿到才说明钩子面还在。
- **L4｜题型主线**：仍然成立。2023 年后 Lua 题仍是两条主线（源码沙箱逃逸与 luac 逆向），新增的只是 Luau 与 WASM 里的 Lua 子集；纯 5.1 `setfenv` 题已属老题，遇到先 `print(_VERSION)` 判版本，再决定走 `debug` 还是走字节码。
- **验证**：`lua -e 'print(_VERSION, type(getfenv), type(loadstring))'` 一次分清 5.1 与 5.2+，`luajit -v` 看是否 LuaJIT，`xxd -l 16 x.luac` 对 `1b 4c 75 61` 之后的 version 字节，`luac -l -l x.luac` 看常量池，四步齐了再决定是打 `debug` 还是直接读常量。

## 攻击链与解题流程

### Step 1 判定解释器与沙箱形态

**目的**：确定版本、可用库、以及沙箱是"删全局"还是"换环境"，这决定后面所有原语的选择。
**命令**：
```bash
lua -v; luajit -v
lua -e 'print(_VERSION); for k,v in pairs(_G) do print(k, type(v)) end' | sort
```
**失败分支**：环境里根本没有 lua 二进制，说明题目在服务端跑；改为把探测载荷当输入提交，用回显（或错误信息）反推——错误文案 `attempt to index a nil value (global 'x')` 会直接暴露哪个全局被删。

### Step 2 枚举逃逸面

**目的**：把"可能通向真实全局"的入口列全，按代价从低到高排序。
**命令**：
```lua
print(loadstring, load, getfenv, setfenv, debug, package, string.dump, newproxy)
print(package and package.loaded and next(package.loaded))
print(debug and debug.getregistry and next(debug.getregistry()))
```
**失败分支**：`debug` 为 nil 时不要放弃，改查 `package.loaded` 与已加载模块的闭包 upvalue；若两者都空，说明沙箱连 `package` 一起删了，转向 `string` 元表与协程。

### Step 3 构造逃逸链

**目的**：用最少依赖拿到命令执行或任意文件读，先确认"逃逸成立"再谈取 flag。
**命令**：
```lua
-- 三选一，按 Step 2 的结果
loadstring("return os.execute('id')")()
getfenv(0).os.execute("id")
debug.getregistry()._LOADED.os.execute("id")
```
**失败分支**：三条全被拦说明是独立 state 或 LuaJIT 关闭了对应库，改走 FFI（`require('ffi').C.system`）；FFI 也没有则退回"逻辑逃逸"——利用题目自身的读写接口读 `/flag`，而不是执行命令。

### Step 4 字节码题：抽取与反编译

**目的**：把 `.luac` 或内嵌字节码还原成可读逻辑，定位校验函数与常量。
**命令**：
```bash
xxd -l 32 target.luac
luac5.1 -l -l -p target.luac | head -60
unluac target.luac > target.lua || luadec target.luac > target.lua
```
**失败分支**：`unluac` 报 `bad header` 是版本不匹配，换对应分支或直接用 `luajit-decompiler`；全部失败就用 `strings` + 常量表人工还原，通常足够。

### Step 5 求解与落盘

**目的**：把还原出的校验条件变成可执行求解，拿到 flag 并验证是唯一解。
**命令**：
```bash
python3 - <<'PY'
# 把 luac 常量表里出现的可疑字符串批量试算
cands = ["flag{", "ctf", "key"]
import itertools, hashlib
for c in cands:
    for n in range(4, 9):
        for t in itertools.product("ab12", repeat=2):
            s = c + "".join(t)
            if hashlib.md5(s.encode()).hexdigest().startswith("00"):
                print(s)
PY
```
**失败分支**：校验是逐字符循环比较时，改为逐位爆破（每一位独立判定），把复杂度从指数降到线性；若校验依赖时间或随机数，先固定 `math.randomseed` 再复算。

## 常见变体与绕过

- **删全局但保留 loadstring**：机制是清空 `_G` 里的危险项却留下加载器；判据是 `loadstring` 非 nil 而 `os` 为 nil，此时 `loadstring("return os")()` 直接回取。
- **代理 metatable 白名单**：机制是 `__index` 只放行少数键；判据是访问白名单外的键返回 nil 但 `rawget(env, k)` 有值。
- **双环境嵌套**：机制是用户代码在外层沙箱里再开一层 `_ENV`；判据是 `debug.getupvalue` 能看到多个 `_ENV`。
- **debug 半残**：机制是只保留 `debug.traceback`；判据是 `debug.getregistry` 为 nil 而 `debug.traceback` 可用，需转向 `package.loaded`。
- **LuaJIT 无 FFI**：机制是编译期关闭 FFI；判据是 `require('ffi')` 抛 `module 'ffi' not found`，改用 `jit.util` 或纯逻辑。
- **字节码加密**：机制是 `.luac` 被 XOR 后再加载；判据是文件头不是 `1B 4C 75 61` 但长度与常量分布像字节码，试单字节 XOR。
- **源码被 strip 掉调试段**：机制是 `luac -s`；判据是 `luac -l` 能出指令但局部变量名全空。
- **跨版本字节码**：机制是 5.1 解释器加载 5.3 字节码；判据是 version 字节与解释器 `_VERSION` 不一致，直接报 `version mismatch`。
- **Luau 只做逻辑限制**：机制是 Roblox 分支移除危险库；判据是 `typeof` 存在而 `loadstring` 不存在，改找业务逻辑漏洞。
- **Redis 脚本上下文**：机制是 5.1 去掉 `os/io/package`；判据是 `redis.call` 存在而 `require` 为 nil，方向转为 `redis.call` 的文件/配置读写。
- **`__gc` 延迟执行**：机制是沙箱收紧后才触发 GC；判据是 `newproxy` 可用或表可设 `__gc`，可把逃逸代码推迟到检查之后。

## 工具与脚本模板

- `lua5.1` / `lua5.4` / `luajit`：三个解释器都装，版本差异题必须交叉验证。
- `luac5.1 -l -l -p x.luac`：不执行只反汇编，`-l` 一次给指令，两次给常量与局部变量。
- `luajit -bl x.luac`：列出 LuaJIT 字节码，与 PUC 的 `luac -l` 输出格式不同。
- `unluac`：主力反编译器，支持 5.0-5.4，遇到 `goto` 密集的 5.4 代码最稳。
- `luadec`：5.1 反编译质量高，5.3+ 需换分支。
- `luajit-decompiler`：只吃 LuaJIT 字节码，处理 `1B 4C 4A` 头部。
- `xxd` / `binwalk -e`：定位头部与从容器里抽 `.luac`。
- `strings -n 5`：快速捞常量池里的提示与 flag 片段。
- `lua -e 'print(string.dump(function() end))'`：现场生成字节码样本，用来对照格式。
- `gdb` + `lua` 符号：调试 C 侧沙箱实现，看 `lua_setfenv` 到底设到了哪张表。
- `python3` + `struct`：手写头部解析，处理加密/魔改字节码。
- `ltrace -e 'lua_*'`：观察宿主调用了哪些 C API，判断是独立 state 还是同 state 换环境。

最小解包脚本（识别头部、拆 XOR、抽出全部常量字符串）：

```python
import sys, struct

data = open(sys.argv[1], 'rb').read()
if data[:4] != b'\x1bLua':
    for k in range(256):                      # 单字节 XOR 还原
        cand = bytes(b ^ k for b in data)
        if cand[:4] == b'\x1bLua':
            data = cand
            print('xor key =', hex(k))
            break
print('version', hex(data[4]), 'format', data[5], 'endian', data[6])
# 粗提取：可打印串与疑似数字常量
cur = bytearray()
for b in data:
    if 32 <= b < 127:
        cur.append(b)
    else:
        if len(cur) >= 5:
            print('str:', cur.decode())
        cur = bytearray()
```

运行时枚举脚本（直接贴进沙箱，观察可达面）：

```lua
local names = {"loadstring","load","getfenv","setfenv","debug","package",
               "string","coroutine","newproxy","os","io","require"}
for _, n in ipairs(names) do
  local ok, v = pcall(function() return _G[n] end)
  print(n, ok, type(v))
end
print("dump", type(string.dump), "registry", debug and type(debug.getregistry))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `setfenv` 调用报 attempt to call nil | 5.2+ 已移除该函数 | 改用 `local _ENV` 或 `debug.setupvalue` 改写 upvalue |
| `loadstring` 返回 nil 并给出错误 | 5.4 只允许文本模式，或 chunk 含二进制头 | 传 `"t"` 模式；二进制改用 `load(io.open(...):read("a"))` |
| 字节码加载报 version mismatch | 用 5.4 解释器加载 5.1 字节码 | 按头部 version 字节换解释器，不要试图转换 |
| `unluac` 输出乱序 goto | 反编译器对 5.4 `goto` 支持不完整 | 回退到 `luac -l` 人工读，或换 `luadec` 分支 |
| `debug.getregistry` 为 nil 但 `debug` 存在 | 沙箱只保留部分 debug 函数 | 逐个枚举 `debug` 的键，找 `traceback`/`getinfo` 旁路 |
| FFI 调用段错误 | `cdef` 声明与实际 ABI 不符（参数类型写错） | 用 `ffi.istype` 校验，先跑 `ffi.C.printf` 确认调用链通 |
| 改了字节码常量后加载失败 | 常量长度变化导致后续偏移全错 | 只做等长替换；变长必须重写整个函数块并更新长度前缀 |

验证：

- 验证：逃逸 payload 在原始沙箱（未改任何代码）里执行成功并回显 `id`，才算逃逸成立。
- 验证：三条独立路径（loadstring / getfenv / registry）至少两条可用，才排除"偶然可用"的假象。
- 验证：反编译产物重新 `luac` 编译后能跑出与原字节码相同输出，才算反编译正确。
- 验证：字节码 patch 前后函数原型数量一致、`luac -l` 无报错，才算没有破坏结构。
- 验证：解出的 flag 用题目自身的校验函数复核通过，才算答案正确而非爆破巧合。

## 进阶方向

- 研究 5.4 字节码校验器覆盖不到的模式（跳转目标落在指令中间、upvalue 索引越界），构造可复现的最小样本。
- 对 LuaJIT 的 trace 编译器做指令级对照，观察 `jit.off()` 前后同一函数的执行差异，评估沙箱关 JIT 的实际效果。
- 把 `string.dump` 产物做差量对比，量化"哪些源码改动会改变常量表布局"，用于自动化 patch。
- 在 Redis 7 里实测 `EVAL` 的可达 API 清单，验证 `redis.call` 能否间接读写任意文件。
- 对 Luau 的类型系统做绕过实验（`typeof` 伪造、metatable 逃逸），判断"无 loadstring"是否等于安全。
- 收集真实游戏/嵌入式设备里的 `.lub` 变体，建立头部指纹库，提升自动化识别率。

## 参考来源

- [Lua 5.1 参考手册](https://www.lua.org/manual/5.1/) — `setfenv`/`getfenv`/`loadstring` 的精确语义（访问于 2026-12-13）
- [Lua 5.4 参考手册](https://www.lua.org/manual/5.4/) — `_ENV`、`load` 模式参数、`<close>` 属性（访问于 2026-12-13）
- [LuaJIT FFI 文档](https://luajit.org/ext_ffi.html) — `ffi.cdef`/`ffi.load`/`ffi.C` 用法（访问于 2026-12-13）
- [LuaJIT FFI 语义说明](https://luajit.org/ext_ffi_semantics.html) — 类型转换与 ABI 细节（访问于 2026-12-13）
- [unluac：Lua 反编译器](https://github.com/HansWessels/unluac) — 5.0-5.4 字节码支持范围（访问于 2026-12-13）
- [luadec：Lua 5.1 反编译器](https://github.com/viruscamp/luadec) — 5.1 指令覆盖与局限（访问于 2026-12-13）
- [luajit-decompiler](https://github.com/bobsayshilol/luajit-decompiler) — LuaJIT 字节码专用反编译（访问于 2026-12-13）
- [Lua 源码浏览：lundump.c](https://www.lua.org/source/5.4/lundump.c.html) — 字节码头部与函数块读取顺序（访问于 2026-12-13）
- [Redis 文档：脚本与 EVAL](https://redis.io/docs/) — 5.1 沙箱的库裁剪情况（访问于 2026-12-13）
