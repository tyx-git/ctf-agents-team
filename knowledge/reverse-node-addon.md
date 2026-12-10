---
title: "CTF Reverse - Node.js 原生模块：.node 与 V8 API"
categories: ["reverse"]
topics:
  - "Node addon 与 .node 加载链"
  - "N-API 与 nan（V8 绑定）"
  - "binding.gyp 构建与 ABI"
  - "导出函数与调用链还原"
signals:
  - "目录里有 binding.gyp、*.node 与 node_modules/<pkg>/build/Release/，JS 侧 require('./build/Release/xxx.node') 或 process.dlopen(module, path)"
  - "file 报 ELF 64-bit LSB shared object 或 PE32+ DLL，nm -D 里出现 napi_register_module_v1、napi_create_function、node_module_register"
  - "strings 命中 NODE_MODULE、napi_create_function、napi_get_value_string_utf8、v8::FunctionCallbackInfo、Nan::SetMethod"
  - "加载时报 was compiled against a different Node.js version using NODE_MODULE_VERSION"
  - "readelf -d 的 NEEDED 只有 libc/libstdc++ 而没有 libnode，.init_array 里有指向 node_module_register 的构造函数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Node.js 原生模块：.node 与 V8 API

> **适用版本**：Node.js 18/20/22 LTS 与 N-API 稳定 ABI，nan 2.17+、node-addon-api 8.x，Ghidra 11.x、Frida 16.x、LIEF 0.14+；ABI 号以 `process.versions.modules` 为准
> **最后更新**：2026-12-10
> **覆盖**：从 `.node` 的加载链与注册宏出发定位导出函数与校验逻辑，覆盖静态符号回溯、Frida/gdb 动态追踪、Buffer 内存布局与常见题型还原
> **参考**：Node.js C++ addons 与 Node-API 文档、node-api-headers、nan、node-addon-api、Frida、LIEF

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

**信号一：目录里同时出现 `binding.gyp`、`*.node` 与 `build/Release/`**
`binding.gyp` 是 node-gyp 的构建描述，`build/Release/<name>.node` 是编译产物，`prebuilds/<platform>-<arch>/` 是预编译分发包；`.node` 的物理形态就是动态库——Linux 下是 ELF shared object，Windows 下是 PE DLL，扩展名只改变 Node 的加载分支。看到这三件套，逆向重心应立刻从 JS 转到这个二进制，JS 只用来确认调用约定与参数顺序。

**信号二：JS 里 `require('./build/Release/xxx.node')` 或自己包了 `process.dlopen`**
CJS 加载器把 `.node` 后缀交给 `Module._extensions['.node']`，其实现只有一句 `process.dlopen(module, path.toNamespacedPath(filename))`，因此 `require` 的返回值来自 addon 注册时写入的 `exports`，不是文件内容。题目常把路径拼成 `path.join(__dirname, 'build', 'Release', name + '.node')`，搜 `.node`、`dlopen`、`bindings(` 就能定位入口；有题为了藏路径会再包一层字符串拼接。

**信号三：`nm` 里出现 `napi_*`、`_register_*`、`node_module_register`**
`nm addon.node` 能看到 `napi_register_module_v1`、`napi_create_function` 的未定义引用（标记为 `U`），或 `_register_<modname>` 这样的构造函数，说明是标准 addon；若同时满屏 `_ZN2v8...`、`_ZN3Nan...`，则是 nan/V8 路线，Init 的定位方式与 N-API 不同。两者都没有而 `.init_array` 非空，要考虑"伪装成 `.node` 的普通 ELF"，真正的逻辑写在构造函数里。

**信号四：加载即报 `NODE_MODULE_VERSION` 不匹配**
原文形如 `was compiled against a different Node.js version using NODE_MODULE_VERSION 93. This version of Node.js requires NODE_MODULE_VERSION 108.`（数字随环境变，以本机 `process.versions.modules` 为准）。这句只出现在直接依赖 V8 ABI 的 addon 上，N-API 模块通常不触发；报错同时给出编译时与运行时两个 ABI 号，可反推题目要求的 Node 大版本。

    file addon.node; readelf -h addon.node | sed -n '1,12p'
    nm addon.node | grep -E 'napi_register_module_v1|_register_|node_module_register'
    nm -D -u addon.node | grep -E 'napi_|_ZN2v8|_ZN3Nan' | head
    strings -a -n 4 addon.node | grep -E 'NODE_MODULE|napi_|v8::|check|verify'
    node -p "process.versions.modules + ' ' + process.version"   # 对齐 ABI 号

按序命中即停的分流：

1. 有 `napi_register_module_v1` 或成片 `napi_*` → N-API 路线，去 `.init_array` 找 `napi_module_register`。
2. 有 `_register_*` 加 `_ZN2v8`/`_ZN3Nan` → nan/V8 路线，去 `node_module` 结构里读注册函数指针。
3. 没有注册符号但 `.init_array` 非空、`strings` 又有可疑常量 → 构造函数路线（伪装 ELF）。
4. `.node` 都找不到、只有一个大二进制 → pkg/nexe 打包，转运行时 hook 取释放路径。

## 核心知识点

### 1. 加载机制：require → process.dlopen → 注册函数

`require('./x.node')` 并不会读入 JS，Node 的 CJS 加载器为 `.node` 注册了专用分支：`Module._extensions['.node'] = (module, filename) => process.dlopen(module, path.toNamespacedPath(filename))`。所以 `process.dlopen` 才是唯一的装载入口，`require` 返回的 `module.exports` 是 addon 注册函数写入的对象——这也是为什么 `Object.keys(mod)` 能直接列出原生导出。

C++ 侧的 `DLOpen` 先 `dlopen` 载入共享库；动态库的静态构造函数（ELF 的 `.init_array`、PE 的 `DllMain`/TLS 回调）在此时执行，注册函数把自己挂进进程的模块链表；随后 Node 取出该注册项并调用 `nm_register_func(exports, module, context)` 完成导出。顺序很关键：**构造函数先跑，注册函数后跑**，所以"只在构造函数里干活"的题能完全绕开导出表。

`NODE_MODULE(name, Init)` 展开成一个 `static node::node_module _module` 结构体加一个 `NODE_C_CTOR(_register_name)` 构造函数，构造函数里调 `node_module_register(&_module)`；`NODE_MODULE_INIT()` 是上下文感知版本，展开成 `NODE_MODULE_CONTEXT_AWARE`，注册函数多一个 `v8::Local<v8::Context>` 参数。N-API 的 `NAPI_MODULE_INIT()` 把初始化函数固定命名为 `napi_register_module_v1`，构造函数调 `napi_module_register(&_module)`，后者再把 `napi_module` 包装成 `node_module` 走同一套注册。

```text
require('./addon.node')
  -> Module._extensions['.node'](module, filename)
     process.dlopen(module, path.toNamespacedPath(filename))
  -> C++ DLOpen: dlopen(filename)        // 静态构造函数在此执行
       _register_<modname>() { node_module_register(&_module); }
       _register_<modname>() { napi_module_register(&_module); }
  -> 取出 nm_register_func 并调用, module.exports = 注册函数写入的 exports
```

判据：`nm -D` 有 `napi_register_module_v1` → N-API；只看到 `_register_*` 与 `_ZN2v8*` → nan。`_module` 的第一个字段是 `NODE_MODULE_VERSION`，`DLOpen` 会与 `process.versions.modules` 比对，不匹配直接抛错、连 Init 都不会执行。

### 2. 两套 API：nan 的 V8 绑定与 N-API 的稳定 ABI

nan 是 V8 C++ API 的薄封装：`NAN_METHOD(Check)` 展开为 `void Check(const Nan::FunctionCallbackInfo<v8::Value>& info)`，参数用 `info[0]`/`info.Length()`，返回用 `info.GetReturnValue().Set(...)`，注册用 `NAN_MODULE_INIT(Init)` 加 `Nan::SetMethod(target, "check", Check)`，内部落到 `v8::FunctionTemplate::New` 与 `Object::Set`。因为它直接暴露 `v8::` 类型，addon 与 V8 ABI 绑定，换 Node 大版本必须重编译。

```cpp
// nan：NAN_METHOD 展开为 void Check(const Nan::FunctionCallbackInfo<v8::Value>&)
NAN_METHOD(Check) {
  v8::String::Utf8Value s(info.GetIsolate(), info[0]);
  info.GetReturnValue().Set(!std::strcmp(*s, "flag{...}"));
}
NAN_MODULE_INIT(Init) { Nan::SetMethod(target, "check", Check); }
NODE_MODULE(addon, Init)   // 展开 _register_addon 与 node_module_register
```

N-API 则是纯 C ABI：`napi_value` 是不透明句柄（实现上仍指向 V8 值，但调用方不碰布局），导出全走 `napi_*`：注册用 `napi_create_function(env, "check", NAPI_AUTO_LENGTH, Check, NULL, &fn)` 加 `napi_set_named_property(env, exports, "check", fn)`，批量注册用 `napi_define_properties` 的描述符数组；回调里 `napi_get_cb_info` 取参数，`napi_get_value_string_utf8` 取字符串（先传 `NULL, 0` 拿长度，再按长度分配），返回值用 `napi_get_boolean` 或 `napi_create_int32`。

ABI 差异是判据核心：nan 模块换 Node 版本会报 `NODE_MODULE_VERSION` 错，N-API 模块在 `NAPI_VERSION` 覆盖范围内可直接复用同一份 `.node`（题里给多平台 `prebuilds/` 就是这个原因）。node-addon-api 是 C++ 封装层，`exports.Set("check", Function::New(...))` 编译后仍是 `napi_create_function` 调用，额外留下 `_ZN4Napi*` 的 mangled 名。

### 3. 静态定位：符号、`.rodata` 字符串与 Ghidra 回溯

`file` 与 `readelf -h` 先确认是 `DYN` 的共享库；`nm -D --defined-only` 看 addon 自己导出了什么，`nm -D -u`（或 `objdump -T`）看它向 node 借了哪些符号——`napi_*` 与 `_ZN2v8*` 都是未定义的，实现不在这个文件里。

    nm -D --defined-only addon.node | sort
    nm -D -u addon.node | grep -E 'napi_|_ZN2v8|_ZN3Nan'
    readelf -d addon.node | grep NEEDED
    readelf -x .init_array addon.node
    objdump -T addon.node | grep -E 'napi_|register'
    strings -a -n 4 addon.node | grep -E '^(check|verify|flag|enc)'

N-API 的 JS 函数名必须以 UTF-8 字符串形式躺在 `.rodata`：`napi_create_function` 的 `utf8name` 参数、`napi_define_properties` 的 `napi_property_descriptor.utf8name` 字段都是指向它的指针。先 `strings` 列出候选名，再在反编译里找交叉引用，就能把"名字 → 回调地址"的映射补全；名字被改成 `_0x1a2b` 也不影响，字符串本身还是明文。

Ghidra 的最短路径：`readelf -x .init_array` 给出构造函数指针 → 构造函数里 `lea rdi, [&_module]` 之后的 `call node_module_register`（或 `napi_module_register`）→ 读 `_module` 结构。x86-64 下 `node_module` 的布局是 0x00 ABI 号、0x04 标志位、0x08 dso_handle、0x10 源文件名、**0x18 `nm_register_func`**、0x20 `nm_context_register_func`、0x28 模块名、0x30 priv；跟到 0x18（上下文感知模块跟 0x20）就是 `Init`。`napi_module` 的布局则是 0x00 版本、0x08 文件名、0x10 注册函数、0x18 模块名。

在 Init 里找 `napi_create_function` 的调用点，紧随 `env`、名字、长度之后传入的指针就是校验回调；C 原型是 `(env, utf8name, length, cb, data, result)`，回调是第 4 个参数，部分反编译视图会把 `env` 省略显示成"第三个有效实参"，认参数类型比数序号可靠。`napi_define_properties` 的描述符数组按结构体步长遍历，数组长度乘步长即导出总数，可一次列全。注意 PLT：`napi_create_function` 在 `.node` 里是未定义符号，Ghidra 显示为 `napi_create_function@plt`，双击只会跳到 thunk；要按"引用该 thunk 的调用点"反查，别把 thunk 当成实现。

常量扫描能提前锁定算法：AES S-box 起始 `63 7c 77 7b f2 6b 6f c5`、TEA/XTEA 的 `0x9E3779B9`、MD5 初始值 `0x67452301`、Base64 的 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef` 表。看到表就确定算法，密钥通常紧邻数组或来自 `napi_get_value_string_utf8` 的第二个参数。

### 4. 动态定位：dlopen 钩子、Frida 与 gdb

先对齐环境：`node -p "process.version + ' ' + process.versions.modules"` 与 `npm ls` 确认版本；`node --inspect-brk app.js` 后用 `chrome://inspect` 连上，在 `require('./x.node')` 处断下，`Object.keys(mod)` 列出导出，`mod.check.toString()` 只会显示 `[native code]`，说明源码不在 JS 层。

    const orig = process.dlopen;
    process.dlopen = function (m, p, ...rest) {
      console.log("[dlopen]", p);          // pkg/nexe 会释放到临时目录
      const r = orig.call(this, m, p, ...rest);
      console.log("[exports]", Object.keys(m.exports));
      return r;
    };

`frida-trace -p <pid> -I "*.node" -i "napi_*"` 用 `-I` 做模块过滤，只打 `.node` 内的调用（`-i` 是函数名过滤，写反会一个都打不到），能直接看到每次 `napi_create_function` 的名字与回调地址；要自定义逻辑时用 `frida -p <pid> -l hook.js`，在 `Interceptor.attach` 的 `onEnter` 读 `args[1]`（名字，`readUtf8String`）与 `args[3]`（回调，`DebugSymbol.fromAddress`）。钩 `napi_get_value_string_utf8` 时在 `onLeave` 读 `args[2]` 指向的缓冲，就是原生侧拿到的明文输入。

gdb 侧 `gdb -p $(pgrep -f "node app.js")` 后 `info sharedlibrary` 找 `.node` 基址，`catch syscall openat` 看实际加载路径；strip 过的文件按 `readelf -s` 的导出偏移在"基址 + 偏移"下断，带 `-g` 的样本可以直接 `break napi_register_module_v1`。`strace -f -e trace=openat node app.js` 是最省事的加载路径确认手段。

顺带纠正一个常见误解：`process.binding` 只能触到 core 的 legacy 内部 binding，拿不到第三方 addon；addon 的边界就是 `process.dlopen` 与 `module.exports`，要枚举导出就在钩子里打印。

### 5. 常见用法：原生侧到底在干什么

- **校验在原生侧**：`napi_get_value_string_utf8` 取输入 → `strcmp`/`memcmp` 与常量比 → `napi_get_boolean` 返回。逐字符循环比较会把 flag 拆成多条提前返回分支，必须读完整循环，别在第一个不等处下结论。
- **加密/解密在 C++**：AES 查表、TEA/XTEA（delta `0x9E3779B9`）、RC4 的 256 字节 S 盒初始化、Base64 表都在 `.rodata`；密钥常紧邻表或由 `napi_get_value_string_utf8` 的第二参数传入。
- **flag 拆成多个导出**：`part1()`、`part2()`、`combine()` 各校验一段，或每个函数返回一个字符；`napi_define_properties` 的数组长度就是导出总数，先数清楚再逐个看，JS 里的调用顺序就是拼接顺序。
- **Buffer 与 TypedArray**：`napi_get_buffer_info(env, value, &data, &len)` 拿裸指针与长度；JS 侧小于 `Buffer.poolSize >>> 1`（默认 4 KiB）的 Buffer 从 8 KiB 池里切，`buf.byteOffset` 非 0、`buf.buffer.byteLength` 是 8192。dump 时必须按 `byteOffset` 与 `length` 切片，否则会读到池里别人的数据。
- **编码与返回值语义**：`napi_get_value_string_utf8` 与 nan 的 `v8::String::Utf8Value` 都按 UTF-8 取字节，非 ASCII 输入会变多字节，比较长度要对齐；返回 `napi_create_int32` 的题可能在编码"第几位正确"，可逐位爆破。
- **类与实例**：`napi_define_class` 注册构造函数后方法挂在原型上，校验常在 `napi_property_descriptor` 数组里，别只盯着导出对象本身。

### 6. 常见题型

- **JS 只做壳**：`main.js` 读输入、调 `addon.check(input)`、打印 `yes/no`，常量与算法全在 `.node`；JS 只看调用约定（参数顺序、返回类型、是否检查 `argc`），主体交给二进制。
- **取输入再比较**：`napi_get_value_string_utf8` 加 `strcmp`，没加密时 `strings` 里能直接看到 flag 明文；加密时看紧邻的表与循环，按算法逆推。
- **导出名混淆**：`napi_define_properties` 的 `utf8name` 改成 `_0x1a2b`，但名字仍是 `.rodata` 里的明文字符串，`strings` 加交叉引用就能还原映射；`utf8name` 为 `NULL` 而用 `napi_value` 动态建名时静态失效，只能动态钩。
- **伪装成 `.node` 的 ELF**：`file` 说是 shared object，却没有 `napi_*` 符号也没有 `napi_register_module_v1`，真正的逻辑在 `.init_array` 的构造函数里，dlopen 时就执行（读 `/flag`、反调试、甚至直接 `exit`）。这类题不要找 Init，直接看构造函数。
- **多段组合**：一个 `.node` 导出 `getKey`、`decrypt`、`verify` 三个函数，JS 里串起来；按调用顺序读，孤立看某个函数会漏掉密钥来源。
- **打包题**：pkg/nexe 把 JS 与 `.node` 塞进单个可执行文件，pkg 运行时会把 `.node` 释放到临时目录再 dlopen；钩 `process.dlopen` 打印路径即可拿到原始二进制，不必手工拆包。
- **反调试**：原生侧读 `/proc/self/status` 的 `TracerPid`、检查 `process.execArgv` 是否含 `--inspect`、或 `getenv("NODE_OPTIONS")`；patch 分支或直接把 `TracerPid` 改成 0。

## 攻击链与解题流程

### Step 1：确认是 addon 而不是纯 JS

**目的**：把"读 JS"与"读二进制"分开，避免在打包或混淆的 JS 里空转。

**命令**：`file *.node; nm addon.node | head -40; strings -a -n 4 addon.node | grep -E 'napi_|NODE_MODULE'`

**失败分支**：`file` 报 `data` → 查是否被压缩或加密（`binwalk`、看文件头是否为自定义壳）；没有 `napi_*` 但 `.init_array` 非空 → 转构造函数路线。

### Step 2：定 API 与入口

**目的**：判断 nan/V8 还是 N-API，并找到注册入口。

**命令**：`readelf -d addon.node | grep NEEDED; readelf -x .init_array addon.node; nm -D -u addon.node | grep -E 'napi_|_ZN2v8|_ZN3Nan'`

**失败分支**：符号被 strip → 用 `strings` 找 `napi_create_function`/`node_module_register` 的导入名，再按 PLT 引用回溯；`.init_array` 为空 → 直接找导出符号 `napi_register_module_v1`。

### Step 3：列导出并定位校验函数

**目的**：拿到"JS 可调用的函数名 → 原生地址"的完整映射。

**命令**：Ghidra 里从 `napi_define_properties` 的描述符数组按步长遍历，或在各 `napi_create_function` 调用点读名字与回调；`strings` 的候选名逐个交叉引用核对。

**失败分支**：描述符在栈上动态构造 → 转动态，钩 `napi_create_function` 与 `napi_set_named_property` 打名字；名字与静态对不上 → 可能运行时解密，继续跟名字生成处。

### Step 4：读算法或动态取中间值

**目的**：把比较常量、密钥、算法表拿到手，确定输入到输出的变换。

**命令**：`objdump -s -j .rodata addon.node | head -120`；gdb 在 `strcmp`/`memcmp` 处 `x/s $rsi`、`x/s $rdx`；Frida 在 `napi_get_value_string_utf8` 的 `onLeave` 读 `args[2]`。

**失败分支**：常量运行时解密 → 在比较函数下断拿两侧明文；算法看不清 → 把反编译结果抄成 Python 重算，用原程序对拍。

### Step 5：还原并验证

**目的**：证明重算逻辑与原生一致，输出 flag。

**命令**：`node -e "const a=require('./build/Release/x.node'); console.log(Object.keys(a), a.check('flag{test}'))"`；再写 Python 复现算法，对同一输入比对结果。

**失败分支**：原程序因 ABI 不匹配起不来 → 按报错的 `NODE_MODULE_VERSION` 换对应 Node 版本（nvm/docker），不要硬改二进制；结果对不上 → 检查 UTF-8 长度、有符号/无符号、大小端与 `byteOffset`。

## 常见变体与绕过

- **扩展名伪装**：`.node` 实为普通 PIE 或共享库，`readelf -h` 的 `e_type` 与 `.init_array` 才是判据，注册符号可以一个都没有。
- **名字运行时生成**：`utf8name` 传 `NULL`，用 `napi_create_string_utf8` 拼名字再 `napi_set_named_property`，静态无字符串可查，只能钩注册函数。
- **符号剥离与内联**：`strip` 后 `_register_*` 可能被内联进 `.init_array`，只剩 `node_module_register` 的 PLT 引用；按该引用反查调用者即可。
- **C++ 封装层噪音**：node-addon-api 的 `Napi::Function::New` 内联出大量 `std::` 与 `Napi::` 模板代码，反编译很脏；只跟 `napi_*` 的参数，忽略框架代码。
- **反调试**：`TracerPid`、`NODE_OPTIONS`、`--inspect` 检测；patch 分支或静态读常量绕过。
- **多次 dlopen 与换路径**：`process.dlopen` 被包一层改路径，或先解密到临时文件再 dlopen；钩子打真实路径，必要时 dump 临时文件。
- **pkg/nexe 打包**：`.node` 藏在宿主二进制尾部，运行时释放到临时目录；钩 `process.dlopen`，或 `strings -a` 搜 `napi_register_module_v1` 定位内嵌偏移。
- **多平台 prebuilds**：`prebuilds/linux-x64/`、`prebuilds/win32-x64/` 各一份，按目标平台与架构选对文件，逆错架构会白读。

## 工具与脚本模板

段一：静态 triage，先定 API 再定入口。

    file addon.node; readelf -h addon.node | sed -n '1,12p'
    nm addon.node | grep -E 'napi_register_module_v1|_register_|node_module_register'
    nm -D -u addon.node | grep -E 'napi_|_ZN2v8|_ZN3Nan'
    readelf -d addon.node | grep NEEDED
    readelf -x .init_array addon.node
    objdump -T addon.node | grep -E 'napi_|register'
    strings -a -n 4 addon.node | grep -E '^(check|verify|flag|enc|dec)'

Windows 对应 `dumpbin /exports addon.node` 与 `dumpbin /imports addon.node`；macOS 用 `nm -gU`，`nm -D` 在那边不被支持。

段二：LIEF 解析导出与导入，批量跑多个 `.node` 时比 nm 稳。

    import lief
    b = lief.parse("addon.node")
    print(b.header.file_type, b.header.machine_type)
    for s in b.exported_symbols:          # PE 用 b.exported_functions
        print("EXP", hex(s.value), s.name)
    for s in b.imported_symbols:
        if "napi" in s.name or s.name.startswith("_ZN2v8"):
            print("IMP", s.name)

段三：`process.dlopen` 钩子，用 `node -r ./preload.js app.js` 预加载。

    const orig = process.dlopen;
    process.dlopen = function (m, p, ...rest) {
      console.log("[dlopen]", p);          // pkg/nexe 会释放到临时目录
      const r = orig.call(this, m, p, ...rest);
      console.log("[exports]", Object.keys(m.exports));
      return r;
    };

段四：Frida 钩注册与取参，`frida -p <pid> -l hook.js`。

    const f = Module.findExportByName(null, "napi_create_function");
    Interceptor.attach(f, {
      onEnter(args) {
        const n = args[1].isNull() ? "<null>" : args[1].readUtf8String();
        console.log("create_function", n, args[2].toInt32(), args[3]);
      },
    });

参数说明：`frida-trace` 的 `-I` 是模块包含过滤、`-i` 是函数过滤，写反会一个都打不到；`process.dlopen` 第三参是 `flags`，包装时用 `...rest` 原样透传，别吞掉；`nm` 在 stripped 文件上仍有动态符号时优先看 `nm -D`。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `require` 直接抛 `NODE_MODULE_VERSION` 不匹配 | nan/V8 addon 与当前 Node ABI 不同 | 按报错的两个号切换 Node（nvm/docker），或 `npm rebuild` |
| `Object.keys(mod)` 为空数组 | 注册函数只塞了空对象，或逻辑全在构造函数 | 在 `process.dlopen` 返回处打印 `module.exports`，并检查 `.init_array` |
| `strings` 里找不到导出名 | 名字由 `napi_create_string_utf8` 运行时构造，或 `.rodata` 被加密 | 转 Frida 钩 `napi_create_function` 与 `napi_set_named_property` |
| 反编译全是 `std::`/`Napi::` 模板符号 | node-addon-api 与 C++ 封装层内联 | 只跟 `napi_*` 的参数，忽略 C++ 框架代码 |
| dump 出的 Buffer 开头是脏数据 | 小 Buffer 来自 8 KiB 池，`byteOffset` 非 0 | 按 `byteOffset` 与 `length` 切片，别读整个 `.buffer` |
| gdb 在导出函数下断点打不中 | `.node` 为 PIE，地址随 ASLR 变 | `info sharedlibrary` 取基址，再加符号偏移 |

提交前逐条验证：`file` 与 `nm` 的结论是否指向同一条 API 路线；所有导出名是否都映射到了原生地址；`strings` 里的常量是否都在反编译中被引用；`byteOffset` 是否处理；换用报错要求的 Node 版本后原程序是否给出同样结果。

## 进阶方向

- 把 `napi_define_class` 与 `v8::FunctionTemplate` 还原成 JS 原型图，处理"类方法即校验入口"的题。
- SEA（single executable application）与 `--build-snapshot` 产物里的 addon 提取。
- 用 Frida Stalker 记录 `.node` 的 `napi_*` 调用序列，自动生成"输入 → 校验 → 返回"的调用链。
- 对不含 napi 调用的纯计算函数，抠到 Unicorn 里跑，配合符号执行反求输入。
- nan 与 N-API 混合模块的符号归属判定：同一文件里两套注册如何共存。
- 检测视角：用 `.init_array` 的 `node_module_register` 引用与 `.rodata` 里的导出名构造 YARA 规则。

## 参考来源

- Node.js 官方文档《C++ addons》（`.node` 加载、`NODE_MODULE` 与 addon 注册） https://nodejs.org/api/addons.html 访问于 2026-12-10
- Node.js 官方文档《Node-API》（`napi_value`、生命周期与线程安全函数） https://nodejs.org/api/n-api.html 访问于 2026-12-10
- node-api-headers（`NAPI_MODULE_INIT`、`napi_register_module_v1` 等宏的权威定义） https://github.com/nodejs/node-api-headers 访问于 2026-12-10
- nan（V8 封装与 `Nan::SetMethod`，含各版本兼容代码） https://github.com/nodejs/nan 访问于 2026-12-10
- node-addon-api（C++ 封装层，`Napi::Function` 到 `napi_create_function` 的映射） https://github.com/nodejs/node-addon-api 访问于 2026-12-10
- Frida 文档（`Interceptor`、`frida-trace` 的模块与函数过滤） https://frida.re/docs/home/ 访问于 2026-12-10
