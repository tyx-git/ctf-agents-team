---
title: CTF Pwn - JavaScriptCore 浏览器漏洞利用
categories:
  - pwn
  - browser
topics:
  - JavaScriptCore
  - JSC
  - addrof
  - fakeobj
  - butterfly
  - DFG
  - wasm
signals:
  - 附件 .js + jsc
  - WebKit
  - Safari
  - "%DebugPrint 不可用"
  - 类型混淆
  - JIT
load_when: 题目给出 jsc/JavaScriptCore 二进制与 JS 脚本，要求通过引擎漏洞实现任意读写并执行命令。
---

# CTF Pwn - JavaScriptCore 浏览器漏洞利用

> **适用版本**: WebKit JavaScriptCore（Safari 15 – 26 / jsc 2021 – 2026）
> **最后更新**: 2026-11-29
> **覆盖**: JSC 对象模型、NaN-boxing、Butterfly、addrof/fakeobj、DFG/FTL 类型混淆、Wasm 代码页、CVE-2025-43529 类 UAF 的利用思路
> **参考**: JSC 源码、CVE-2025-43529 分析、HackTricks WebKit 利用笔记

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 附件是 `poc.js` + `jsc`（或 `JavaScriptCore`、`MiniBrowser`、Safari 的 WebContent）。
- 题目要求用 JS 实现 `read64`/`write64`/`system`，最终弹计算器或读 flag。
- 补丁 diff 给了 `Source/JavaScriptCore/...` 的修改，需要从 diff 找漏洞点。

### 5 分钟检查清单

```bash
# 1. 确认引擎
./jsc --version
strings ./jsc | grep -m1 "JavaScriptCore"

# 2. 确认可用内建
./jsc -e 'print(typeof $vm, typeof readFile, typeof describe)'

# 3. 确认 JIT
./jsc -e 'print(typeof $vm === "object" ? $vm.ftlTrue() : "no-vm")'

# 4. 看补丁
diff -ru JavaScriptCore.orig JavaScriptCore | head -100
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `jsc` 有 `$vm` | 测试构建，可用 `$vm` 辅助调试 |
| 无 `%DebugPrint` | JSC 没有 V8 的 natives syntax，改用 addrof 原语 |
| diff 改了 `DFGStoreBarrierInsertionPhase.cpp` | 写屏障缺失 → UAF，见 CVE-2025-43529 |
| diff 改了 `ArrayPrototype` / `SpeciesConstructor` | 类型混淆，先构造 addrof/fakeobj |
| 只能执行 JS，无 shell | 需要 wasm/JIT 写代码页后调用 `system` |

## 核心知识点

### 1. JSC 的 JSValue 表示

64 位下 JSC 用 NaN-boxing：

- `double` 直接存 64 位 IEEE754。
- 非 double（int32、指针、布尔等）用高位标记，对象指针放在低 48 位。
- `JSValue::encode(obj)` / `decode` 是理解 addrof/fakeobj 的钥匙。

因此，只要能把“对象指针”当成 double 读出来，就得到 `addrof`；能把任意 64 位当成对象指针用，就得到 `fakeobj`。

### 2. JSCell 与 Butterfly

`JSCell` 头 8 字节：

```text
uint32_t m_structureID;      // StructureID，随机化
uint8_t  m_indexingTypeAndMisc;
uint8_t  m_type;
uint8_t  m_flags;
uint8_t  m_cellState;
```

`JSObject` 紧随其后是 `Butterfly*`。`Butterfly` 对数组的布局：

```text
[ publicLength (4) ][ vectorLength (4) ][ indexed slots ... ]   <- 正向
                                    ... [ out-of-line properties ] <- 负向
```

- `butterfly + 8` 是 `array[0]`。
- 属性存储在 butterfly 负偏移处。
- 越界读写通常表现为 `vectorLength` 被改大，或 structureID/indexingType 混淆。

### 3. StructureID 随机化

现代 JSC 对 `StructureID` 做随机化（低位编码 + 每进程随机种子），直接伪造 `JSCell` 的 structureID 不可行。常见绕过：

- 不伪造 structureID，改为“类型混淆”：让引擎把同一块内存按两种类型解释（例如 `Float64Array` 与对象数组）。
- 利用已有对象的 structureID（复制合法头）。
- 通过 DFG 的 speculation 失败/OSR exit 触发类型混淆。

### 4. 经典利用原语

```js
// addrof：把对象地址当 double 读出来（示意，具体 bug 不同实现不同）
function addrof(obj) {
    let a = [1.1, 2.2, 3.3];
    let b = {x: obj};
    // 通过类型混淆让 a[0] 读到 b 的 butterfly 中的对象指针
    return ftoi(a[0]);
}

// fakeobj：把任意地址当对象用
function fakeobj(addr) {
    let a = [1.1, 2.2, 3.3];
    a[0] = itof(addr);
    // 让引擎把 a[0] 的位模式解释为对象指针
    return b;
}
```

有了 addrof/fakeobj 后，标准做法是伪造一个 `Float64Array`/`ArrayBuffer`：

```js
let fake = {
    structureID: 0x...,
    butterfly: 0x...,
    // 指向一块可控内存，改成 Float64Array 的 structure
};
```

更稳的路线（不依赖精确 structureID）：

- 用 `ArrayBuffer` + `DataView` 做读写。
- 用 `WebAssembly.Instance` 的 `exports` 函数对象，改其代码入口。
- 用 `Function.prototype` 的 JIT 代码页。

### 5. DFG/FTL 漏洞类型

| 类型 | 典型位置 | 利用 |
| --- | --- | --- |
| 类型混淆 | `SpeculativeJIT`、`OSRExit` | 让 double 与对象混用 |
| UAF | GC 写屏障缺失（CVE-2025-43529） | 释放后复用同一块内存 |
| 越界 | `Array.prototype` 内置函数长度计算 | 改 vectorLength |
| 未初始化 | `JSValue` 未初始化读 | 泄露指针 |

CVE-2025-43529 的根因：`DFGStoreBarrierInsertionPhase.cpp` 中 Phi 节点被标记为 escaped，但其 Upsilon 输入没有，导致后续 store 没有插入写屏障；GC 压力下对象被提前回收，形成 UAF。

### 6. Wasm 与代码执行

JSC 的 wasm 代码页通常是可执行内存（受平台 W^X 策略影响）。拿到任意读写后：

1. 创建 `WebAssembly.Instance`，拿一个导出函数。
2. 通过任意读找到该函数的 `JSFunction`/`Wasm` 入口指针。
3. 把 shellcode 写进 wasm 代码页，或把入口改成 `system`。
4. 调用导出函数触发。

iOS 上还要考虑 JIT 硬化、PAC、沙箱；CTF 一般只要求 `jsc` 进程内执行。

### 7. 触发方式

- `jsc poc.js` 直接跑。
- 通过 `readFile`/`load` 读入 payload。
- 远程题可能把 `jsc` 包在服务里，stdin 传 JS；用 `print` 输出结果。

## 攻击链与解题流程

### Step 1：读补丁，定位漏洞

- 看 diff 改了哪个文件：`DFGStoreBarrierInsertionPhase`、`ArrayPrototype`、`RegExp`、`Wasm`。
- 对照 JSC 源码理解“正常路径”与“补丁后路径”的差异。
- 找触发条件：哪个内置函数、什么参数、是否需要 GC。

### Step 2：构造稳定 PoC

- 先让 bug 稳定触发（崩溃/断言）。
- 用 `$vm`（若有）观察 GC、DFG、结构。
- 减少依赖：固定随机种子、避免依赖堆布局。

### Step 3：建立 addrof/fakeobj

- 用类型混淆把对象地址读成 double。
- 用 `DataView` 验证读写原语：读 `ArrayBuffer` 的 backing store 指针，写一个字节再检查。

### Step 4：任意读写

```js
let ab = new ArrayBuffer(0x100);
let dv = new DataView(ab);
// 伪造一个 ArrayBuffer，使其 backingStore 指向目标地址
function read64(addr) { /* 设置 fake backing store = addr; return dv.getBigUint64(0, true); */ }
function write64(addr, val) { /* 同理写入 */ }
```

### Step 5：代码执行

- 找 `system` 地址：通过 `dlsym` 不可用，通常从 libc 泄露或 `jsc` 的 GOT 读。
- 把 wasm 代码页改成 shellcode，或伪造函数对象让调用跳到 `system`。
- 参数用 JS 字符串指针或 ROP。

### Step 6：收尾

- 远程只给输出时，用 `print` 打印 flag。
- 注意 JSC 的 GC 可能在利用过程中移动/回收对象，关键对象要保活。

## 常见变体与绕过

- **StructureID 随机化**：不伪造头，改用“复制合法对象头 + 改 butterfly”。
- **Gigacage**：部分构建对 `ArrayBuffer` 数据做 cage，先确认 `$vm` 或读指针范围。
- **JIT 关闭**：`--useJIT=false` 时只能走解释器漏洞，利用更慢但更稳。
- **W^X**：wasm 代码页不可写时，改 JIT 代码页或走 ROP。
- **沙箱**：iOS 上需要额外的沙箱逃逸，CTF 通常不要求。

## 工具与脚本模板

### 基础转换

```js
let _f = new Float64Array(1);
let _u = new BigUint64Array(_f.buffer);

function itof(x) { _u[0] = BigInt(x); return _f[0]; }
function ftoi(x) { _f[0] = x; return _u[0]; }
function hex(x) { return "0x" + x.toString(16); }
```

### 验证读写

```js
let victim = new ArrayBuffer(0x100);
let view = new DataView(victim);
let addr = addrof(victim);          // 先拿到对象地址
print("ArrayBuffer addr = " + hex(addr));
write64(addr + 0x10, 0x41414141n);   // 改 backing store 指针（偏移按版本核对）
print(view.getUint32(0, true).toString(16));
```

### jsc 运行

```bash
./jsc --useDollarVM=1 poc.js
./jsc -e 'print("hello")'
```

### gdb 调试

```gdb
set pagination off
run poc.js
b JSC::Heap::collectSync
b JSC::DFG::SpeculativeJIT::compile
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把 JSC 当 V8 | `%DebugPrint` 未定义 | 用 JSC 的 `$vm`/`describe` |
| structureID 写死 | 崩溃在 `JSCell::structure` | 复制合法对象头 |
| 没保活对象 | 随机崩溃 | 把关键对象挂到全局数组 |
| GC 时机不稳 | 有时成功有时失败 | 主动 `gc()`（若有）或加大分配压力 |
| 偏移按教程写死 | 换版本失效 | 从目标 `jsc`/lib 取偏移 |
| wasm 页不可执行 | 跳过去 SIGSEGV | 确认平台 W^X，改走 JIT/ROP |

## 进阶方向

- DFG/FTL 的 speculation 与 OSR exit 细节。
- StructureID 随机化的信息泄露与绕过。
- JSC 沙箱（GPU/WebContent 进程）与 IPC 攻击面。
- Wasm 编译器漏洞（Liftoff/Turboshaft）。
- 结合 PAC 的 JOP 链（iOS 真机）。

## 参考来源

- [CVE-2025-43529 PoC 仓库](https://github.com/jir4vv1t/CVE-2025-43529) — 访问于 2026-11-29
- [WebKit DFG Store Barrier UAF 分析](https://hacktricks.wiki/en/binary-exploitation/ios-exploiting/webkit-dfg-store-barrier-uaf-angle-oob.html) — 访问于 2026-11-29
- [WebKit 源码](https://github.com/WebKit/WebKit) — 访问于 2026-11-29
- [JSC 的 JSValue 与 NaN-boxing](https://github.com/WebKit/WebKit/blob/main/Source/JavaScriptCore/runtime/JSCJSValue.h) — 访问于 2026-11-29
- [JSC Butterfly 布局](https://github.com/WebKit/WebKit/blob/main/Source/JavaScriptCore/runtime/Butterfly.h) — 访问于 2026-11-29
- [CVE-2025-43529 公告](https://support.apple.com/en-us/125693) — 访问于 2026-11-29
- [JavaScriptCore 文档](https://docs.webkit.org/) — 访问于 2026-11-29
