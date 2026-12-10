---
title: "CTF Pwn - SpiderMonkey 与 Firefox：内置对象与 IDB 的利用面"
categories: ["pwn"]
topics:
  - "SpiderMonkey 对象模型"
  - "JSArrayBuffer 与 DataView"
  - "JIT 与 IC 的不在路径"
  - "沙箱与内容进程边界"
signals:
  - "目标进程是 firefox 或 js shell"
  - "题面给了 JS 文件与 wasm/asm.js 入口"
  - "崩溃栈里有 `js::` 前缀符号"
  - "有 `--enable-ctypes` 或 `js -d` 类启动参数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - SpiderMonkey 与 Firefox：内置对象与 IDB 的利用面

> **适用版本**：SpiderMonkey 102–128（Firefox ESR 与同期的独立 `js` shell 构建）；slot 偏移、JIT 分层与 detach 语义随版本变化，一律以题目二进制的 `js --version` 为准（关键偏移需实测）
> **最后更新**：2026-12-10
> **覆盖**：SpiderMonkey 堆对象与 `JS::Value` 表示、内置对象洞型（Array / TypedArray / ArrayBuffer）、JIT 与 IC 路径、内容进程与 IndexedDB 暴露面、addrof/fakeobj 打法、CTF 定位与验证流程
> **参考**：Firefox Source Docs 的 JS 引擎文档与 js shell 构建页、gecko-dev 源码、MDN 的 JavaScript 与 IndexedDB 参考、Mozilla 安全公告总页

**与既有文章的分工**：本文只覆盖 SpiderMonkey/Firefox 这一侧的对象模型与利用面；V8 的 map、指针压缩与沙箱体系见 `pwn-browser-v8.md`，JavaScriptCore 的 butterfly/structureID 体系见 `pwn-browser-jsc.md`，只关心 JIT 编译器本身（Ion/Warp、Turbofan 一类）的漏洞时先读 `pwn-vm-jit.md`。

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

**信号一：拿到的是一个 `js` shell 而不是浏览器**：独立构建的 shell 有 `print`、`read`、`load`、`os` 等非标准全局，`--version` 会打印引擎版本与源码 changeset。没有 DOM 意味着所有漏洞都必须落在引擎对象上，因此它的打法与浏览器题差一个数量级，不要照搬 DOM 侧的思路。

**信号二：崩溃栈出现 `js::` 前缀符号**：`js::ArrayBufferObject`、`js::NativeObject::setSlot`、`JSObject::getClass` 这一类符号说明崩在引擎内部，而不是 harness 或 wasm 运行时。取 `bt` 里第一个 `js::` 帧，就能反推是哪个内置对象的哪条路径在越界。

**信号三：题面给了 patch diff**：diff 通常只动 `js/src/vm/*.cpp` 或 `js/src/builtin/*.cpp` 的几行，删掉一个边界检查或一个 `isDetached()` 判断。先把 diff 反向应用回同版本源码，再搜这个检查原本在防什么，比自己盯着汇编猜快得多。

**信号四：JS 文件里密集出现 `ArrayBuffer`/`DataView`/`WebAssembly`**：说明出题人期望你在 buffer 布局上做文章，而不是找一个纯逻辑洞。先数清楚有几个 buffer、几个 view、谁先被 detach，堆布局就完成了一半。

**信号五：进程跑在 Firefox 而不是 shell 里**：此时要先区分 parent 与 content 进程（`ps` 里带 `-contentproc` 的那个）。flag 若在 parent 侧，content 里的 RCE 只是上半场，边界问题见核心知识点第 4 节。

Triage 决策（按序命中即停）：

1. `js --version` 与题目给的源码 tag 对不上 —— 先对齐版本，此时任何偏移与 diff 结论都不可信。
2. `bt` 的首个 `js::` 帧落在 Array / TypedArray / ArrayBuffer —— 走第 1、2 节，优先怀疑 length 与 detach 不变量。
3. diff 动的是 `IonMonkey`/`Baseline`，或 `--no-ion` 能改变崩溃行为 —— 走第 3 节，先确定是解释器洞还是 JIT 洞。
4. 已有稳定 crash 且寄存器里出现可控值 —— 走第 5 节，立刻做 addrof/fakeobj，不要再堆触发样本。
5. 只在 Firefox content 进程里崩 —— 走第 4 节，先确认目标是进程内执行还是沙箱逃逸。

## 核心知识点

### 1. 对象模型：Shape、slots 与 NaN-boxing

`JSObject` 在 64 位下先是一个 `Shape*`（hidden class，旧文献里的 shape/baseShape），它把属性名映射到槽位下标；`NativeObject` 再持有 `slots_`（固定槽，私有 slot 也从这里取）与 `elements_`（动态元素，`ObjectElements` 头里存 length 与 capacity）。`JS::Value` 是 8 字节 NaN-boxing：double 原样存放，非 double 值借用 NaN 空间，高位放 tag、低 47 位放 payload，对象指针就落在 payload 里。

`JSArrayBufferObject` 把 `data_` 指针与 `byteLength_` 放在 slot 中；`DataViewObject` 则缓存自己解析好的 `data_`（已加上 byteOffset）与 `length_`。所以"任意读写原语"最常见的来源不是完整伪造一个对象，而是改掉某个 buffer 的 `data_`/`byteLength_`，再借现成的 `DataView` 去读写目标地址。

```cpp
// 64 位 NativeObject 的关键字段，偏移按版本核对，勿写死
class NativeObject {
  Shape* shape_;              // hidden class：属性名 -> 槽位下标
  HeapSlot* slots_;           // 固定槽，私有 slot 也从这里取
  ObjectElements* elements_;  // 动态元素，头部含 length/capacity
};
// ArrayBuffer 的可读写区 = slot 里的 data 指针 + byteLength
void*  data = ab->dataPointerUnshared();
size_t len  = ab->byteLength();
```

失败分支：只改 `byteLength_` 而不管 `DataView` 缓存的 `length_`，读写仍按旧边界裁剪，表现为"改了但完全没效果"。

### 2. 内置对象洞型：length 不变量与 detached view

`Array` 的 `elements_` 有两条不变量：`ObjectElements::length` 不得大于 capacity，且它必须与 `Array.prototype.length` 读到的值一致。只破坏其中一条，就能让 `arr[i]` 越过分配边界写到相邻对象，这是最省事的越界来源。

`TypedArray` 与 `DataView` 额外持有一份"已解析"的 `data_` 与 `length_`。`ArrayBuffer.prototype.transfer()`、`structuredClone()` 或显式 detach 之后，buffer 侧的 `data_` 被置空、`byteLength` 归零，但已经加载进寄存器或 JIT 常量的旧指针不会自动失效 —— "detach 后二次使用"就是经典 UAF。

- 症状对照：`length` 改小但 capacity 未动时索引仍全部在界内；反过来长度改大而容量没变，下一次写入就压到相邻对象的头部。

```js
let ab = new ArrayBuffer(0x100);
let ta = new Uint8Array(ab);
let dv = new DataView(ab);
ta[0] = 0x41;
// transfer 之后 ab.byteLength === 0，两个 view 都进入 detached 态
let moved = ab.transfer ? ab.transfer() : null;  // 老版本无此 API 时改用 postMessage
// 若此处仍能经 ta/dv 读到 0x41、或写到已释放页，即为 stale pointer
```

失败分支：现代构建在 detach 后访问会抛 `TypeError`，只有 JIT 把 `data` 提升成常量、跳过了重新检查的路径才可能不抛 —— 先确认代码是否真的进了编译版本，别在解释器里空等。

### 3. JIT 与 IC：可执行页与"关掉它"的口径

SpiderMonkey 分两层：Baseline 做快速编译并生成 IC（inline cache，按 shape 缓存属性偏移与调用目标），IonMonkey 做优化编译（新版本的 Warp 是它的新前端）。两层产出的机器码都放在 `JitCode` 的可执行页上，由 `ExecutableAllocator` 管理；页面受 W^X 约束，要写之前先得把它标成可写。

CTF 里"关 JIT 走解释器"是常见要求：解释器路径语义最干净，崩溃点与源码行能对上。口径是同时关两层 —— 只关 Ion 而留 Baseline，IC 里缓存的旧 shape 照样会触发同一处 bug，两次行为一致就会误判成"不是 JIT 洞"。

- 判读信号：同一份 JS 在 `--no-baseline --no-ion` 下不崩、开 JIT 就崩，且崩点落在 `js::jit::` 帧上。
- IC 按 shape 索引缓存偏移，shape 不变就不重走慢路径 —— 这是"解释器正确、JIT 错误"的常见来源。
- 分层由启动参数决定：`--no-ion` 只挡住优化层，Baseline 与 IC 照样在跑，别把两者混为一谈。
- `JitCode` 页受 W^X 约束，写之前先走一次 `mprotect`，或直接改函数对象的入口指针绕开页面。

```bash
js --version                          # 先对齐版本，再看后面所有开关
js -e 'print(typeof getBuildConfiguration)'  # 确认是带自省接口的构建
js --no-baseline --no-ion poc.js      # 两层 JIT 全关，只走解释器
js -d poc.js                          # 打开调试与断言，便于在 js:: 帧下断
gdb -q --args js --no-ion poc.js      # 单步配合 -ex run -ex bt
```

失败分支：以为 `--no-ion` 就等于关掉了 JIT，结果崩溃照旧 —— 把 `--no-baseline` 一起加上再试，两次行为不同才说明洞在 JIT 侧。

### 4. 沙箱与内容进程：RCE 之后的边界

Firefox 把页面放进 content process，parent 只做 IPC 与权限决策；`MOZ_SANDBOX` 构建开关会进一步用 seccomp-bpf（Linux）或系统 broker（macOS/Windows）收紧 content 进程能发的系统调用。页面侧暴露面由 `dom/bindings` 生成的 webidl 绑定决定，`ArrayBuffer`/`SharedArrayBuffer`/`WebAssembly`/`IndexedDB` 的跨进程传输都要过 IPC 序列化。

IndexedDB 是这条边界上最"厚"的接口：结构化克隆要搬运 buffer、blob 与文件描述符，消息走 `PBackgroundIDB` 一族，序列化/反序列化里任何长度或类型假设出错，都会在 content 侧换成一个半合法对象。若题目只要求读文件，通常在 content 内就够；若 flag 在 parent 侧，还得补一步沙箱逃逸。

- webidl 暴露面看 `dom/webidl/` 下的接口定义，`[Pref]`/`[Func]` 标记决定它在什么条件下才可用。
- 跨进程传输看崩溃栈里有没有 `PBackgroundIDB`/`PContent` 帧：出现即说明已过 IPC 边界，原语要按跨进程重做。
- IndexedDB 搬运 blob 与文件描述符用的是独立消息类，处理的是"可转移资源"，长度假设出错时后果比普通 buffer 更大。
- 独立 shell 没有 content process，`MOZ_SANDBOX` 相关判断只在 Firefox 目标上成立。
- 逃逸本身通常还要另一个洞（IPC 或驱动侧），这里只提醒别把"进程内执行"和"逃出沙箱"合成一步。

```text
# 排查时看什么（具体表现按目标版本实测）
about:support            # Sandbox 与 Multiprocess Windows 两栏
dom.ipc.processCount     # content 进程数，>1 时定位明显更难
MOZ_SANDBOX              # 构建期开关，可从 buildconfig 或二进制字符串确认
```

失败分支：在 content 进程里拿到 shell 就宣布完成，实际读不到 parent 侧文件 —— 先确认 flag 的属主与进程边界，再决定要不要做逃逸。

### 5. 打法：从 ArrayBuffer 布局异常到 addrof/fakeobj

`addrof` 的本质是把"对象指针所在这 8 字节"当成 double 读出来；`fakeobj` 反过来，把任意 8 字节当成对象指针交还给引擎。在 SpiderMonkey 上这两件事都靠同一类布局异常：让 `Array` 的 `elements_` 与 `ArrayBuffer`/`TypedArray` 的 slot 区重叠，于是同一个槽既能按 double 读、又能按对象写。

地址拼接一律用 `BigUint64Array`，不要用 `Number`（53 位精度会把高位 tag 截断成 NaN）。验证时把 `addrof(ab)` 的结果和 gdb 里 `js::ArrayBufferObject` 的地址逐字节比对，能对上再往任意读写走；对不上说明读的不是同一块槽。

- 保活是硬要求：把 `ab`、`ta` 与伪造出来的对象都挂到全局数组上，否则一次 GC 就能让刚验证通过的原语失效。

```js
let f64 = new Float64Array(1), u64 = new BigUint64Array(f64.buffer);
const itof = x => { u64[0] = BigInt(x); return f64[0]; };
const ftoi = x => { f64[0] = x; return u64[0]; };
// 前提：confuseRead/confuseWrite 由具体漏洞提供，负责跨类型读写同一槽
function addrof(o) { return ftoi(confuseRead(o)); }
function fakeobj(a) { return confuseWrite(itof(a)); }
let ab = new ArrayBuffer(0x100);
print("ab = 0x" + addrof(ab).toString(16));  // 与 gdb 里的对象地址比对
```

失败分支：直接 `ftoi(对象)` 拿到的是 NaN 规范化后的值而不是地址 —— 必须先经混淆路径读出原始位模式，且读之前保证对象没有被 GC 移动。

### 6. CTF 实战：diff → 触发 → 原语 → 代码执行

典型题面是"一个 `poc.js` + 一个 patch diff + 一个 `js` 二进制"。流程固定：反向应用 diff 找到被删的检查、写出最小触发、把触发升级成 addrof/fakeobj、做任意读写、最后改 JIT code 或往可执行页写 shellcode。每一步都要能单独复现，否则后一步失败时无法归因。

最短验证只有三步：版本对齐、稳定复现崩溃、确认崩溃地址来自 JS 可控数据。三步都过之前不要写 ROP，也不要把希望寄托在堆风水上 —— 那是在用一个未验证的原语去修另一个未验证的问题。

- 每步留一个可回退的 checkpoint（脚本 + 崩溃日志），换版本重跑时才能立刻分辨"洞没了"还是"偏移错了"。

```bash
js --version                     # 1) 版本与源码 tag 必须一致
js poc.js                        # 2) 追求必崩，不追求利用
gdb -q --args js poc.js \
  -ex run -ex "info registers rip rdi rsi" -ex bt
# 3) 看寄存器/栈上是否出现 0x41414141 或你自己的 BigInt 常量
```

失败分支：版本对不上还硬调偏移，所有结论都是噪声 —— 先用 changeset 对齐再重跑，不要在一个不确定的二进制上研究堆布局。

## 攻击链与解题流程

### Step 1：对齐版本与构建配置

**目的**：确认二进制、源码 tag 与 JIT/沙箱开关三者一致，避免后面用错偏移。
**命令**：`js --version`，再 `strings js | grep -m1 -i mozilla` 取构建路径，与题目给的 changeset 比对。
**失败分支**：只给了版本号没有 changeset —— 退回 `js -e 'print(version(1))'`，或从二进制里的构建目录名倒推。

### Step 2：读 diff，定位被删的检查

**目的**：把"少了一行判断"翻译成"哪个内置对象的哪条不变量被破坏"。
**命令**：`diff -u a/js/src b/js/src | head -80`，再 `grep -rn "isDetached\|byteLength" js/src/vm/ArrayBufferObject.cpp`。
**失败分支**：diff 太大读不完 —— 只挑 `vm/`、`builtin/`、`jit/` 三个目录，其余按目录名整块排除。

### Step 3：写最小触发并稳定复现

**目的**：先在解释器下崩，排除 JIT 与堆布局的干扰，得到一个可重复的基线。
**命令**：`js --no-baseline --no-ion poc.js`，构建支持时加 `--fuzzing-safe` 减少环境差异。
**失败分支**：只有开 JIT 才崩 —— 洞在 IC 或编译路径，回第 3 节确认是 shape 缓存还是内联缓存失效。

### Step 4：升级为 addrof/fakeobj

**目的**：把一次越界或一次 UAF 变成可复用的地址读写原语。
**命令**：套用第 5 节的骨架，`print(addrof(ab).toString(16))`，与 gdb 里 `p/x` 出的对象地址比对。
**失败分支**：读出的值每次运行都变且对不上 —— 对象被 GC 移动或地址被混淆，先挂全局数组保活再读。

### Step 5：任意读写到代码执行

**目的**：把 `data_` 指针改到目标地址，或直接改 JIT 可执行页里的指令。
**命令**：伪造 buffer 后 `write64(addr, val)`；写 JIT 页前先 `mprotect`，或改 `JitCode` 的入口指针而不动页面。
**失败分支**：页面不可写 —— 走 W^X 的绕法（改函数对象入口而非改页），或退回 ROP 用现成 gadget。

## 常见变体与绕过

- **detach 的三条路径**：`ArrayBuffer.prototype.transfer()`、`structuredClone()`、`postMessage` 都能让 view 进入 detached 态；老版本只有后者可用，按 `js --version` 选。
- **SharedArrayBuffer 与跨 agent**：`SAB` 的内容不随 detach 失效，越界后会变成稳定的跨线程读写，比普通 AB 更好用，但浏览器里需要跨源隔离类前置条件（shell 内无此限制）。
- **wasm 与 asm.js 入口**：题面给 wasm 时优先查 `WebAssembly.Instance` 的导出函数与 `wasm::Instance` 的代码入口，比漫无目的地找 JIT 页更直接。
- **IDB 与结构化克隆**：IndexedDB 的读写会把对象搬过 IPC 边界，序列化里的长度或类型假设出错时，content 侧拿到的是"半合法"对象，适合当类型混淆的起点。
- **`--enable-ctypes` 构建**：ctypes 直接暴露 C 函数调用，若题目构建带这个开关，利用链会短很多 —— 先确认再设计，别在没开的构建上空转。
- **沙箱外的 parent 目标**：只拿到 content 进程时，先看 `/proc/<pid>/status` 与 `about:support`，确认 flag 到底在谁的命名空间里，再决定要不要做逃逸。

## 工具与脚本模板

构建一个与题目同版本的 shell。参数逐条解释：`--enable-debug` 保留断言（崩溃更早、更好定位），`--disable-optimize` 保住可读栈，`--disable-jemalloc` 让 gdb 里的堆更好读，`--enable-ctypes` 只在题目需要时开：

    cd js/src && mkdir -p build_DBG.OBJ && cd build_DBG.OBJ
    ../configure --enable-debug --disable-optimize --disable-jemalloc \
                 --enable-ctypes --without-intl-api
    make -j"$(nproc)"
    ./js --version
    # 现代树也可以走 mach：./mach build --debug js/src
    # 产物在 obj-*/dist/bin/js，与题目二进制对齐后再谈偏移

运行与调试。`-d` 打开调试支持（断言与自省接口），`--no-ion`/`--no-baseline` 关掉两层 JIT，`--ion-eager`/`--baseline-eager` 反过来强制早编译，用来对比 JIT 行为差异：

    ./js -d --no-baseline --no-ion poc.js
    ./js --ion-eager --baseline-eager poc.js
    gdb -q --args ./js --no-ion poc.js
    # gdb 内：b js::ArrayBufferObject::create
    # 看堆：set pagination off / b js::gc::GCRuntime::collect

JS 侧的基础转换与验证。`itof`/`ftoi` 用来在 double 与位模式之间来回，`addrof`/`fakeobj` 由具体漏洞提供，这里只用它们对齐地址：

    let f64 = new Float64Array(1), u64 = new BigUint64Array(f64.buffer);
    const itof = x => { u64[0] = BigInt(x); return f64[0]; };
    const ftoi = x => { f64[0] = x; return u64[0]; };
    let ab = new ArrayBuffer(0x100);
    print("target = 0x" + addrof(ab).toString(16));
    // 在 gdb 里 p/x 出对应对象地址，一致才继续写任意读写
    // 不一致说明读的不是同一槽，先回核心知识点第 5 节对布局

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 版本与源码对不上 | 偏移全错、diff 应用失败 | 用 `js --version` 的 changeset 对齐后再调 |
| 只改 byteLength | 原语"有效"但越界 0 字节 | 同时核对 `DataView` 缓存的 `length_`/`data_` |
| 在解释器里等 detach 后的 UAF | 一直抛 `TypeError` | 先确认是否真的进了 JIT 编译路径 |
| 用 `Number` 拼地址 | 高位被截断、指针变成 NaN | 一律走 `BigUint64Array` |
| 把 content 当 parent | 能执行但读不到 flag | 先确认 flag 所在进程与命名空间 |
| 忘了保活对象 | 换一次运行就失败 | 关键对象挂全局数组，`gc()` 前后对比 |

## 进阶方向

- `Warp`/`IonMonkey` 的 speculation 与 bailout：类型混淆如何从 IC 失效点走到可控对象。
- `Shape` 迁移（shape teleporting）与 `ObjectElements` 扩容策略，以及它们对越界稳定性的影响。
- IndexedDB 与 `PBackground` 的序列化攻击面：从 content 侧构造畸形请求，打到 parent 侧的反序列化。
- 内容进程的 syscall 白名单（seccomp-bpf 与 broker 两套实现）与逃逸所需的原语组合。
- ctypes 与 wasm 两条"短链"在真实构建里的可用性差异，以及对 W^X 策略的依赖。

## 参考来源

1. [SpiderMonkey 文档总入口](https://firefox-source-docs.mozilla.org/js/)，访问于 2026-12-10
2. [gecko-dev 源码镜像](https://github.com/mozilla/gecko-dev)，访问于 2026-12-10
3. [MDN JavaScript 参考](https://developer.mozilla.org/zh-CN/docs/Web/JavaScript/Reference)，访问于 2026-12-10
4. [MDN IndexedDB API](https://developer.mozilla.org/zh-CN/docs/Web/API/IndexedDB_API)，访问于 2026-12-10
5. [Mozilla 安全公告总页](https://www.mozilla.org/en-US/security/advisories/)，访问于 2026-12-10
6. [LLVM 官网](https://llvm.org/)，访问于 2026-12-10
