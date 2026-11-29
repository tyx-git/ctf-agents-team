---
title: CTF Reverse - WebAssembly 与 JavaScript 逆向
categories: ["reverse"]
topics:
  - WebAssembly
  - wasm
  - JavaScript
  - obfuscator.io
  - bytenode
  - Emscripten
  - deobfuscation
signals:
  - "\0asm"
  - ".wasm"
  - wasm2wat
  - obfuscator.io
  - javascript-obfuscator
  - bytenode
  - ".jsc"
  - emscripten
load_when: 附件是 .wasm、obfuscator.io 混淆的 JS、bytenode 的 .jsc，或网页题核心逻辑在前端，需要还原 WebAssembly/JavaScript 逻辑。
---

# CTF Reverse - WebAssembly 与 JavaScript 逆向

> **适用版本**: wasm MVP + 2.0（bulk memory/SIMD），WABT 1.0.36，Binaryen 118，Node 18–22，Chrome 120+
> **最后更新**: 2026-11-28
> **覆盖**: wasm 段结构与指令、wabt/Binaryen 工具链、Emscripten 运行时、JS 混淆（obfuscator.io/控制流平坦化）、bytenode、动态调试
> **参考**: WebAssembly 规范, WABT, Binaryen, javascript-obfuscator, obfuscator-io-deobfuscator

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [wasm 二进制结构](#wasm-二进制结构)
  - [wasm 指令与栈机](#wasm-指令与栈机)
  - [工具链](#工具链)
  - [Emscripten 与胶水代码](#emscripten-与胶水代码)
  - [JavaScript 混淆](#javascript-混淆)
  - [bytenode 与 V8 字节码](#bytenode-与-v8-字节码)
  - [动态调试](#动态调试)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

前端题的“逆向”分三类：**纯 JS**（可读或混淆）、**wasm**（编译后的栈机字节码）、**V8 字节码**（bytenode 的 .jsc）。它们都跑在浏览器/Node 里，动态调试成本低，优先“跑起来看”。

五分钟内做完：

1. `file` + `xxd -l 8`：`\0asm` 是 wasm；`.jsc`/`v8` 魔数可能是 bytenode。
2. `strings` 找 `emscripten`、`wasm-`、`obfuscator`、`_0x`。
3. wasm 用 `wasm2wat` 转文本，找 `export` 的函数（校验入口）。
4. JS 混淆看特征：字符串数组 + 旋转函数、`while(true)` 状态机、`atob`/`eval`。
5. 浏览器里断点：`debugger`、XHR/fetch、`WebAssembly.instantiate`。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `\0asm` | wasm | wasm2wat/wasm-decompile |
| `_0x` 变量 + 字符串数组 | obfuscator.io | AST 去混淆 |
| `while(true){switch(...)}` | 控制流平坦化 | 还原状态机 |
| `.jsc` 文件 | bytenode | 找 V8 版本，反编译/动态 |
| `emscripten` 字符串 | Emscripten | 看胶水 JS 的导出 |
| `WebAssembly.instantiate` | 动态加载 wasm | 抓 ArrayBuffer dump |

## 核心知识点

### wasm 二进制结构

```
magic(4)=\0asm + version(4)=1 + sections[]
```

段（section）按 id 排列：`type(1)`、`import(2)`、`function(3)`、`table(4)`、`memory(5)`、`global(6)`、`export(7)`、`start(8)`、`element(9)`、`code(10)`、`data(11)`、`custom(0)`。

- **type**：函数签名（参数/返回值）。
- **import/export**：与 JS 交互的边界；`export` 的函数就是可调用入口。
- **memory**：线性内存，JS 通过 `Uint8Array` 读写。
- **code**：函数体，局部变量声明 + 指令序列。

CTF 里常见“wasm 里做 flag 校验，JS 只负责读输入/输出”。

### wasm 指令与栈机

wasm 是栈式虚拟机，指令如：

| 指令 | 含义 |
|---|---|
| `local.get` / `local.set` | 读/写局部变量 |
| `i32.const` / `i32.load` | 常量/内存读 |
| `i32.add` / `i32.xor` | 算术/位运算 |
| `call` / `call_indirect` | 直接/间接调用 |
| `br` / `br_if` | 跳转 |
| `return` | 返回 |

`wasm2wat` 输出可读文本；`wasm-decompile` 输出类 C 伪代码，更适合读逻辑。注意 wasm 的整数默认 32 位、除法有符号/无符号之分，还原时别搞混。

### 工具链

| 工具 | 用途 |
|---|---|
| wabt（wasm2wat/wat2wasm/wasm-objdump） | 文本↔二进制、段查看 |
| Binaryen（wasm-dis/wasm-opt） | 反汇编、优化/简化 |
| wasm-decompile | 类 C 反编译 |
| Ghidra wasm 插件 | 图形化反编译 |
| wasmtime/wasmer | 命令行运行 |
| Chrome DevTools | 动态调试 |

流程：`wasm-objdump -x` 看导入导出 → `wasm2wat` 读逻辑 → 需要时 `wasm-decompile`。

### Emscripten 与胶水代码

Emscripten 生成 `<name>.js` + `<name>.wasm`。JS 胶水负责：加载 wasm、分配内存、调用导出函数、处理 `ccall/cwrap`。

关键点：

- 导出函数名可能是 `_check_flag`（带下划线）；
- 字符串通过 `allocateUTF8` 写入 wasm 内存，校验函数读 `HEAP8`；
- `Module.ccall('check', ...)` 是入口；
- 可以不用浏览器，用 Node 直接跑胶水 JS。

### JavaScript 混淆

**obfuscator.io**（javascript-obfuscator）常见选项：

- 字符串数组 + 旋转（`_0xabc[0x1]`），运行时 `while` 移位；
- 字符串加密（base64/RC4）；
- 控制流平坦化（switch 状态机）；
- 死代码注入；
- 标识符重命名（`_0x` 前缀）；
- 自我防御（`debugger`、`Function.prototype.toString` 检测）。

去混淆路线：

1. **静态**：用 Babel 解析 AST，折叠字符串数组、还原 `atob`、简化常量；
2. **工具**：`obfuscator-io-deobfuscator`、`deobfuscator`（web）；
3. **动态**：在 Node 里跑，hook `eval`/`Function`，或直接打印解密后的字符串；
4. **人工**：找到主校验函数，忽略死代码。

### bytenode 与 V8 字节码

bytenode 把 JS 编译成 V8 字节码（`.jsc`），加载时用 `vm.runThisContext` 执行。逆向难点：字节码无官方反编译器，且与 V8 版本强绑定。

思路：

1. 找 V8 版本（`process.versions.v8` 或文件头）；
2. 用对应版本的 `v8` 工具/`bytenode` 反编译（社区脚本）；
3. 动态：`require` 前 hook `vm`，或直接在 `Module._compile` 处 dump 源码（如果还能拿到）；
4. 纯字节码题通常靠动态断点 + 字符串定位。

### 动态调试

- **Chrome DevTools**：Sources 面板给 wasm 打断点（需开启 “WebAssembly debugging”），可看栈与局部变量。
- **Node**：`node --inspect-brk`，Chrome 连接；或 `console.log` 插桩。
- **wabt 插桩**：把 wasm 转 wat，加 `print` 导入再编译，输出中间值。
- **内存 dump**：`WebAssembly.Memory` 的 `buffer` 直接读，找 flag 缓冲区。

## 攻击链与解题流程

### Step 1：判定载体

`file`/`xxd` 区分 wasm、JS、.jsc；看 HTML 引用了哪些脚本。

### Step 2：抓核心逻辑

wasm：`wasm-objdump -x` 看导出；JS：搜 `check`/`flag`/`verify`；bytenode：找 `require('.jsc')`。

### Step 3：反编译

wasm → wat/decompile；JS → 去混淆；.jsc → 动态/版本匹配。

### Step 4：读算法

定位输入读取（`prompt`/`input`/`HEAP`）、比较、常量。wasm 的常量在 `i32.const`，JS 在字符串/数组。

### Step 5：还原

写 Python/JS 重算；wasm 可用 `wasm2c` 编译成 C 再跑。

### Step 6：验证

浏览器/Node 里跑原程序确认；注意大小端与有符号/无符号。

## 常见变体与绕过

- **wasm 动态加载**：`fetch('x.wasm')` 后 `instantiate`，抓网络/改 `instantiate` 参数。
- **wasm 加密**：运行时解密，断在 `instantiate` 前 dump。
- **JS 反调试**：`debugger` 循环、`toString` 检测；禁用断点或 patch。
- **多段 wasm**：一个 wasm 调另一个，按导入表追。
- **WASI**：Node 的 WASI 接口，按系统调用看输出。
- **Web Worker**：逻辑在 worker 里，DevTools 切线程。

## 工具与脚本模板

```bash
# 1. 识别与段信息
xxd -l 8 chall.wasm
wasm-objdump -x chall.wasm

# 2. 转文本/伪代码
wasm2wat chall.wasm -o chall.wat
wasm-decompile chall.wasm -o chall.dcmp

# 3. 运行
wasmtime chall.wasm
node glue.js
```

```javascript
// 4. hook WebAssembly.instantiate 抓模块
const orig = WebAssembly.instantiate;
WebAssembly.instantiate = async function (buf, imports) {
  require('fs').writeFileSync('dump.wasm', Buffer.from(buf));
  return orig.call(this, buf, imports);
};
```

```javascript
// 5. Node 里 hook eval/Function 看动态代码
const vm = require('vm');
const origRun = vm.runInThisContext;
vm.runInThisContext = function (code, ...a) {
  console.log('RUN:', code.toString().slice(0, 200));
  return origRun.call(this, code, ...a);
};
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| wasm2wat 失败 | 版本/自定义段 | 用 wasm-objdump 先看 |
| 导出函数找不到 | 名字被压缩/无导出 | 看 start/间接调用 |
| 反编译结果对不上 | 有符号/无符号混淆 | 按 wasm 语义核对 |
| JS 去混淆后逻辑缺失 | 死代码/动态拼接 | 动态跑，hook eval |
| .jsc 无法反编译 | V8 版本不匹配 | 用运行时版本 |
| 浏览器断点不生效 | 没开 wasm 调试 | 勾选调试选项 |

验证：原程序行为与还原逻辑一致；wasm 用 wasm2c 交叉验证。

## 进阶方向

- wasm 2.0（SIMD/GC）的反编译支持。
- V8 字节码反编译器与版本适配。
- obfuscator.io 控制流还原的自动化。
- WASI 程序的系统调用追踪。
- 浏览器 JIT 漏洞（与 pwn 交叉）。

## 参考来源

- [WebAssembly 规范](https://webassembly.github.io/spec/core/) — 访问于 2026-11-28
- [WABT](https://github.com/WebAssembly/wabt) — 访问于 2026-11-28
- [Binaryen](https://github.com/WebAssembly/binaryen) — 访问于 2026-11-28
- [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) — 访问于 2026-11-28
- [obfuscator-io-deobfuscator](https://github.com/ben-sb/obfuscator-io-deobfuscator) — 访问于 2026-11-28
- [bytenode](https://github.com/bytenode/bytenode) — 访问于 2026-11-28
- [Node.js vm 文档](https://nodejs.org/api/vm.html) — 访问于 2026-11-28
- [Emscripten 文档](https://emscripten.org/docs/) — 访问于 2026-11-28
