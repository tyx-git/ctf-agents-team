---
title: CTF Pwn - JavaScriptCore 漏洞利用：对象模型与利用原语
categories:
  - pwn
  - browser
topics:
  - JavaScriptCore
  - JSC
  - StructureID
  - Butterfly
  - addrof
  - fakeobj
  - DFG
  - JIT
signals:
  - jsc
  - JavaScriptCore
  - WebKit
  - Safari
  - butterfly
  - addrof
  - 类型混淆
load_when: 题目给出 jsc（JavaScriptCore）二进制、WebKit 构建或 Safari 漏洞环境，要求从 JS 层构造 addrof/fakeobj、任意读写或代码执行时加载。
---

# CTF Pwn - JavaScriptCore 漏洞利用：对象模型与利用原语

> **适用版本**: WebKit JavaScriptCore（Safari 16–26，jsc 2022–2026 构建），含 StructureID 混淆版本；ARM64e 与 x86-64 双平台
> **最后更新**: 2026-12-14
> **覆盖**: JSValue 编码、StructureID 与混淆、Butterfly 布局、boxed/unboxed 的 addrof/fakeobj、DFG 投机与 OSR、wasm 代码页与 W^X、ARM64e PAC
> **参考**: WebKit 源码 `Source/JavaScriptCore`、saelo《Attacking JavaScript Engines》、WebKit 安全公告、LiveOverflow JSC 系列
> **边界**: V8 侧利用见 `knowledge/pwn-v8-*.md`；浏览器沙箱逃逸见 `knowledge/pwn-browser-sandbox-escape.md`；JIT 区域复用见 `knowledge/pwn-jit-region-reuse.md`。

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

JSC 题的形态与 V8 题不同：附件通常是 `jsc` 二进制 + 一个 `poc.js`，或者只给「WebKit 版本 + 漏洞描述」让你写利用。三条判据：

- 二进制里出现 `JavaScriptCore`、`JSC::`、`StructureID`、`Butterfly` 字符串。
- 运行方式 `./jsc poc.js`，而不是 `d8`。
- 题面提到 Safari、WebKit、`$vm`、`noDFG` 等选项。

```bash
file jsc
strings -a jsc | grep -m5 -E 'JavaScriptCore|Butterfly|StructureID'
./jsc --help 2>&1 | head -20
```

### 环境与开关

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 有 `jsc` 且有 `--useConcurrentJIT` | 完整 JIT 构建 | 可利用 DFG/FTL 投机 |
| `--useJIT=false` 可用 | 解释器模式 | 只能走 baseline 漏洞 |
| 有 `$vm` 全局对象 | debug 构建（`--debug`） | 可用 `$vm.print`、`$vm.address` |
| 无 `$vm` | release 构建 | 只能靠纯 JS 原语 |
| 二进制带 arm64e 标记 | PAC 生效 | 需先泄露签名指针 |
| 有 `Gigacage` 字样 | WebKit 隔离堆 | 任意读写后仍需定位目标 |

判读要点：有 `$vm` 的题难度骤降——`$vm.address(obj)` 直接给地址，省掉 addrof。看到 `$vm` 先确认它是不是被 `--useDollarVM=1` 打开，很多构建默认关闭。

## 核心知识点

### 1. JSValue 编码与 JSCell 头

JSC 的 `JSValue` 是 64 位，用 NaN-boxing 区分「double」与「带标签的指针」：

| 值类型 | 编码方式 | 判据 |
| --- | --- | --- |
| double | 直接存 IEEE754 位模式 | 指数位非全 1，或 NaN 的特殊模式 |
| Cell（对象） | 指针 + 高位标签 | 高 16 位为标签值 |
| Int32 | 标签 + 32 位整数 | 高 32 位固定 |
| 布尔/null/undefined | 纯标签 | 无指针部分 |
| 空值 | 0 | 全零 |

**为什么这么排**：第一行是「无标签」，因为 double 要保住全部 64 位精度；第二行是「带标签的指针」，后续 addrof 与 fakeobj 全部围绕它；第三、四行是「立即数」，不进堆；最后一行是边界值。做题时先确定「这个 JSValue 是 double 还是指针」，判错会把地址当成浮点数，addrof 输出全错。

`JSCell` 的头部是 8 字节：`StructureID`（32 位）+ `indexingType`（8 位）+ `type`（8 位）+ `typeInfo`（16 位，具体位宽随版本调整）。`StructureID` 决定「这个对象长什么样」（属性布局、是否数组、是否可内联），`indexingType` 决定「数组元素怎么存」（`Int32Shape`、`DoubleShape`、`ContiguousShape` 等）。

对利用的意义：只要能让「对象的 `StructureID` 与实际内存布局不匹配」，就有类型混淆。多数 JSC 漏洞的根因都在这里——`Structure` 被错误地复用、或 `indexingType` 被错误地更新。

`JSValue` 的标签常量随版本微调，写利用时不要硬编码，先在目标二进制里搜 `0x0000FFFF`、`0xFFFF0000` 这类掩码，再用 `$vm` 或 addrof 实测。

一个实用的校准法：创建 `[1.1, 2.2]` 与 `[{}, {}]` 两个数组，分别读第一个元素并打印十六进制。double 数组读出的是 8 字节浮点（形如 `0x3FF199999999999A`），boxed 数组读出的是带标签的指针（高位非零）。两者的差就是「标签值」，后续 addrof 直接减去它即可。

`JSCell` 头的 `indexingType` 还有个细节：低 4 位是「索引类型」，高位是「是否 copy-on-write」。看到 `0x8` 之类的高位说明对象是 COW（写时复制），此时写入会先复制，地址变化，不要用它做稳定原语。

### 2. StructureID 与混淆

`StructureID` 在旧版本是「32 位索引」，直接指向 `Structure` 表；新版本引入了混淆：

| 版本特征 | StructureID 形态 | 利用影响 |
| --- | --- | --- |
| 旧版（≤ Safari 16） | 32 位索引，直接可查 | 伪造对象只需写对索引 |
| 新版（2023 之后） | 32 位 = 16 位索引 + 16 位随机盐 | 需掩码 `0x0000FFFF` |
| 混淆开启 | 高低位分离，索引在低位 | 读结构要 `id & 0xFFFF` |
| 混淆关闭 | 高位为 0 | 与旧版接近 |
| 调试构建 | 可能带额外校验位 | `$vm` 可直接读结构 |

**为什么这么排**：前三行是「版本演进」，从「直接索引」到「带盐索引」，盐的作用是让攻击者无法凭猜测伪造 `StructureID`；后两行是「构建差异」，调试版可能暴露更多信息。做题时先确认目标属于哪一行，再决定「伪造对象」时要不要补高位。

掩码 `0x0000FFFF` 的用法：从内存里读出的 `StructureID` 是 32 位，其中低 16 位才是真正索引（用于查 `Structure` 表），高 16 位是随机值，必须保留原样写回——只改低位会让高位置零，触发断言或崩溃。

实现细节：`StructureID` 的随机盐在进程启动时生成，每个进程不同，所以「跨进程硬编码」无效；同一进程内多次运行也不保证一致。CTF 里通常在同一进程内完成「读结构 → 伪造 → 使用」。

若题目给了「任意读 4 字节」但没给「写」，可以用「读 `StructureID` + 构造同布局对象」的方式绕过伪造：找到与目标对象布局相同（同 `indexingType`、同属性数）的合法对象，直接复用它的 `StructureID`。

混淆带来的额外收益是「防伪造」，但也给了攻击者一个「指纹」：读某个已知对象的 `StructureID`，高 16 位就是本进程的盐，后续伪造可直接沿用。

### 3. Butterfly 布局

`Butterfly` 是 JSC 对象的「堆外存储」，同时承载「命名属性」与「数组元素」：

| 相对位置 | 内容 | 说明 |
| --- | --- | --- |
| `butterfly - 8` | `indexingHeader` | `publicLength` 与 `vectorLength` |
| `butterfly - 16 …` | out-of-line 属性 | 命名属性的槽位，负向增长 |
| `butterfly + 0 …` | 数组元素 | 按 `indexingType` 决定宽度 |
| `butterfly + vectorLength*8` | 末尾 | 越界检查的边界 |

**为什么这么排**：`indexingHeader` 紧贴 butterfly 之前，是因为运行时要用「butterfly 指针 - 8」快速拿到长度；命名属性放在负向，是因为属性数量在编译期未知、可以向下扩展；数组元素放在正向，因为下标访问最常见、需要最少指令；末尾即边界。做题时记住这个方向：**负向是属性、正向是元素、往前 8 字节是长度**。

`publicLength` 是「JS 可见长度」（`arr.length`），`vectorLength` 是「实际分配容量」。越界漏洞的典型形态是「`publicLength` 被改大但 `vectorLength` 没变」，于是 `arr[big]` 能读到相邻内存。

`indexingType` 决定元素宽度：`Int32Shape` 每元素 4 字节，`DoubleShape` 每元素 8 字节，`ContiguousShape` 是指针。把「double 数组」误当「对象数组」读，就能把 8 字节浮点解释成指针——这是 addrof 的基础。

`butterfly` 指针本身存在 `JSCell` 头之后的第一个字段（`m_butterfly`），偏移随版本与是否 `inline` 变化；用 `$vm` 或「相邻对象差值」校准最稳。

一个常见的构造技巧：让两个数组「共享」同一块 butterfly，方法是通过越界写把 `a.m_butterfly = b.m_butterfly`。此后对 `a` 的写入会直接改到 `b` 的存储，`a` 与 `b` 的 `indexingType` 不同就会产生「同一块内存、两种解释」，这是最廉价的双视图原语。

反过来也要小心：JSC 对 `butterfly` 有「是否可内联（inline）」的区分，小数组的属性可能直接存在 `JSCell` 之后而非 butterfly；此时 `butterfly` 为 null，越界写会落到对象头，破坏 `StructureID`。

### 4. addrof 与 fakeobj：boxed/unboxed 差异

addrof 的目标是「把对象地址变成 JS 数字」，fakeobj 是反向：

| 数组形态 | 元素存储 | addrof 手法 | 注意事项 |
| --- | --- | --- | --- |
| unboxed double | 8 字节 IEEE754 | 把对象写入 double 数组再读 | 需要类型混淆或越界写 |
| boxed（Contiguous） | 指针 | 读元素即得指针 | 需先转成 double 视图 |
| Int32 | 4 字节 | 只能读到低 32 位 | 泄露不完整 |
| 混合数组 | 带标签的 JSValue | 读 8 字节含标签 | 要去标签 |
| TypedArray | 连续缓冲 | 配合越界读写 | 常用于二次原语 |

**为什么这么排**：前两行是「最常用的两种数组」，double 数组读出的是「无标签的 8 字节」，正好当指针；boxed 数组读出的是「带标签的 JSValue」，要去标签；后三行是「受限形态」，分别给出「只能读一半」「要处理标签」「可作二次原语」的约束。做题时优先找 double 数组，因为它把「指针 → 浮点」的转换成本降到零。

经典 addrof：

```js
function addrof(obj) {
  let a = [1.1, 2.2, 3.3, 4.4];   // DoubleShape
  let b = [obj, obj, obj, obj];   // ContiguousShape
  // 通过漏洞让 a 的 butterfly 指向 b 的 butterfly，或反之
  return ftoi(a[0]);              // 读出对象的 8 字节
}
```

`ftoi`/`itof` 用 `Float64Array` 与 `BigUint64Array` 共享 `ArrayBuffer` 实现，是纯 JS 的位转换，不依赖引擎特性。

fakeobj 是反向：把「想要的对象地址」写成 double，放进 double 数组，再让引擎把它当对象读。成功的关键是「标签位」——多数 JSC 版本要求高位带上 Cell 标签，否则 `instanceof`/属性访问会崩。

boxed 与 unboxed 的判据：用 `Object.isFrozen` 之外的手段观察 `indexingType`——最直接的是「写入一个对象后读回，看是不是同一个引用」。若数组自动转成 boxed，读回的是指针；若仍是 double，说明写入被拒绝或转换失败。

在实际利用中，addrof/fakeobj 往往成对出现：先用 addrof 泄露「目标对象」与「可控缓冲区」的地址，再用 fakeobj 构造「伪造的 JSObject」，把 `butterfly` 指向可控内存，从而获得任意读写。

### 5. DFG 投机与 OSR

JSC 的分层执行是「LLInt → Baseline → DFG → FTL」，漏洞常出在 DFG 的投机优化：

| 层 | 触发条件 | 利用价值 |
| --- | --- | --- |
| LLInt | 首次执行 | 慢，但行为最接近语义 |
| Baseline | 热点函数（数十次调用） | 有 JIT 代码，优化少 |
| DFG | 更热（数百次） | 投机类型，类型混淆高发 |
| FTL | 极热 + 循环 | 最深优化，最难触发 |
| OSR | 循环中途进入 JIT | 可在循环内切换执行层 |

**为什么这么排**：前三行是「热度递增」，每一层都会基于「之前观察到的类型」做假设；第四行是「最激进」，出 bug 的概率最高但触发条件最苛刻；最后一行是「进入方式」，OSR 让「已经在跑的循环」中途切到 JIT，是构造时序的关键。做题时先让目标函数「热起来」（循环调用几百次），再触发漏洞，否则根本走不到 DFG。

DFG 的投机来源是 profiling：它记录「这个加法两边都是 int」「这个数组是 double 数组」，然后生成「无检查」的快路径。当实际类型不符时走 OSR exit 回退。漏洞就是「让 profiling 与实际不一致，且 exit 检查缺失」。

构造要点：先用「合法输入」让 DFG 编译出快路径（例如一直传 int），再传「异常输入」（对象或 double）触发混淆。顺序反了会被 exit 拦住。

`--useConcurrentJIT=false` 可以关掉并发编译，让时序更可控；`--thresholdForDFG` 可调低阈值加速触发（debug 构建支持）。

OSR 的用法：把「触发漏洞的代码」放在循环里，循环跑够次数后 OSR 进入 DFG，此时循环体内的代码已是优化版本，可以执行「只在优化版里存在」的越界访问。

验证是否进了 DFG：`--dumpDFGDisassembly=true` 打印 IR 与汇编；或在代码里插 `%OptimizeFunctionOnNextCall`（仅 V8 有，JSC 用热度）。

### 6. wasm 代码页与 W^X

拿到任意读写后，最后一步是「执行代码」。JSC 的 wasm 实现提供了一条捷径：

| 目标 | 权限 | 利用方式 |
| --- | --- | --- |
| wasm 实例的 jump table | 旧版 RWX | 直接写 shellcode |
| wasm 代码页（新版） | RX + 可写别名 | 先写别名再切执行 |
| JIT 代码页 | 受 W^X 保护 | 需 `pthread_jit_write_protect_np` |
| Gigacage 内缓冲区 | RW | 只能放数据 |
| JS 对象堆 | RW | 放伪造对象 |

**为什么这么排**：第一行是「历史捷径」，旧版 WebKit 的 wasm 跳转表同时可写可执行，任意写后直接跳；第二行是「新版的替代」，用「可写别名 + 切执行」绕过 W^X；第三行是「通用 JIT 路径」，需要调系统 API 解锁；后两行是「数据区」，不能直接执行。做题时先确认版本：能写 RWX 就是最简单的路。

W^X 的两种实现：macOS 上 `MAP_JIT` + `pthread_jit_write_protect_np`（线程级开关），Linux 上 `mprotect` 切换。利用时需要「调用引擎已有的解锁函数」或「用 ROP 调 `mprotect`」。

ARM64e 上还有一层：JIT 代码页的指针被 PAC 签名，直接改写指针会触发 PAC 校验。绕过方式通常是「复用已签名的指针」或「泄露签名后重签」。

wasm 的 jump table 在旧版是「函数指针数组」，把某一项改成 shellcode 地址即可；新版改成「相对偏移 + 内存保护」，需要先改代码页内容。

若题目禁用 wasm（`--useWebAssembly=false`），退回到 JIT 代码页写入或 ROP。

判断页面权限的实测法：任意读后打印目标页的「已知代码字节」，若与 `wasm-objdump` 的字节一致，说明这是 RX 页，不能直接写；再用「同一地址是否有第二个映射」判断可写别名是否存在。

W^X 的实现还和平台有关：macOS 的 `MAP_JIT` 需要 `com.apple.security.cs.allow-jit` 权限，JSC 自己持有这个权限，利用时只能借它的 API 切换；Linux 上则可以直接 `mprotect`，若无任意调用能力，可用 `--jitless` 之外的模式绕过。

另一个常被忽略的点：wasm 的跳转表项在较新版本不再是「绝对地址」，而是「相对代码基址的偏移」；写 shellcode 地址时要先减去基址，否则跳转会落在代码段中间。

### 7. ARM64e PAC

在 Apple Silicon 上，函数指针受 PAC 保护：

| 指令 | 作用 | 利用含义 |
| --- | --- | --- |
| `pacia` | 用 A 寄存器作密钥签名 | 数据指针签名 |
| `pacib` | 用 B 寄存器作密钥签名 | 代码指针签名 |
| `autia`/`autib` | 验证并还原 | 使用前必须验证 |
| `retab` | 返回地址验证 | ROP 链需重签 |
| `blraa`/`blraaz` | 带验证的间接调用 | 覆盖函数指针无效 |

**为什么这么排**：前两行是「签名」，密钥不同（A 用于数据、B 用于代码）；中间两行是「验证」，失败会触发异常；最后一行是「间接调用」，等价于「签名 + 跳转」的原子操作。做题时先确认「目标指针是否被签名」——被签的指针直接覆盖会崩，必须先泄露原签名或找到未签名的槽位。

PAC 的绕过思路：泄露一个已签名的指针（如通过越界读拿到 `JIT` 函数指针），再用它作为「合法跳板」；或找「签名-使用」之间的类型混淆，让同一个签名被用到不同对象上。

在 JSC 里，`CodePtr` 与 `JSFunction` 的入口都可能被签名；`fakeobj` 构造的伪造对象若带函数指针字段，访问时会触发 PAC 校验。

调试 PAC 崩溃：异常地址形如 `0x0000000...` 或高位被清除，说明验证失败；用 lldb 看 `far` 寄存器可定位。

CTF 里若目标是 arm64e，通常会给「已泄露的签名指针」作为起点，或允许通过 `$vm` 读内存。

PAC 的调试判据：崩溃时 `pc` 落在合法代码段但 `blraa` 目标为 0，说明签名密钥不匹配；`lldb` 里 `register read x16 x17` 能看到被清零的高位。

还有一个工程细节：PAC 只在 arm64e 上启用，x86-64 的 JSC 没有这一层；同一份利用脚本跨平台时要分支处理，别把「指针高位」当成固定值。

## 攻击链与解题流程

### Step 1：确认环境与可用原语

**前置条件**：拿到 jsc 二进制与 poc.js；能本地运行。

**命令**：

```bash
./jsc --help 2>&1 | grep -E 'useJIT|useDollarVM|useWebAssembly'
./jsc -e 'print(typeof $vm)' 2>&1
./jsc poc.js
```

**预期输出**：确认 JIT 是否开启、`$vm` 是否可用、poc 是否崩溃（崩溃说明漏洞存在）。

**失败分支**：

- `$vm` 为 undefined → release 构建，纯 JS 原语。
- poc 不崩 → 版本不匹配或漏洞已修，换二进制。
- jsc 起不来 → 缺依赖库，`ldd` 检查。
- 崩溃在启动阶段 → 是环境问题而非漏洞，先跑空脚本验证。

### Step 2：构造 addrof

**前置条件**：已有一个可控的类型混淆或越界读。

**命令**：

```js
function ftoi(f) { let b = new ArrayBuffer(8); new Float64Array(b)[0] = f; return new BigUint64Array(b)[0]; }
function itof(i) { let b = new ArrayBuffer(8); new BigUint64Array(b)[0] = i; return new Float64Array(b)[0]; }
// 用漏洞把 [obj] 读成 double
```

**预期输出**：得到对象的 8 字节地址（可能带标签），与 `$vm.address` 对照可验证。

**失败分支**：

- 读出的是 NaN → 数组不是 DoubleShape，换 unboxed 数组。
- 地址高位异常 → 标签未去，按版本掩码。
- 每次运行地址变化 → ASLR，正常，需在同进程内用。

### Step 3：构造 fakeobj 与任意读

**前置条件**：addrof 可用；能找到可控缓冲区地址。

**命令**：

```js
// 伪造 JSObject：structureID 抄自合法对象，butterfly 指向可控内存
let fake = itof(addr_of_buffer);
// 用漏洞把 fake 当对象使用，读写其属性
```

**预期输出**：能读写「伪造对象」指向的内存，形成任意读。

**失败分支**：

- 访问即崩 → StructureID 不对，抄同布局对象的值。
- 读写偏移不对 → 属性槽位与 inline 属性数不匹配。
- 读到 0 → butterfly 指向了只读页或未映射区。
- 写后 GC 崩溃 → 伪造对象被回收，加全局引用钉住。

### Step 4：任意写与代码执行

**前置条件**：任意读可用；已定位 wasm 实例或 JIT 代码页。

**命令**：

```js
// 旧版：写 wasm jump table
let wasm = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes));
// 通过任意写把 shellcode 写入跳转表项
```

**预期输出**：调用 wasm 导出函数时跳到 shellcode，执行 `execve` 或反弹 shell。

**失败分支**：

- 写后崩 → 页面 RX 不可写，改走「可写别名」。
- PAC 校验失败 → 指针被签名，换未签名目标。
- wasm 被禁 → 改 JIT 代码页或 ROP。
- 执行后无 shell → shellcode 依赖寄存器/栈，改用 ROP 链更稳。
- 跳转地址被截断 → 新版跳转表存的是相对偏移，记得减基址。

### Step 5：稳定化与验证

**前置条件**：已拿到代码执行。

**命令**：

```bash
# 多次运行确认稳定性
for i in $(seq 1 5); do ./jsc exploit.js; done
```

**预期输出**：每次都能拿到 shell 或读出 flag，无随机崩溃。

**失败分支**：

- 偶发崩溃 → ASLR 或 GC 时序，先 `gc()` 固定堆布局。
- 只在首次运行成功 → 缓存/JIT 状态污染，改每次新进程。
- flag 读不到 → 沙箱限制，需先逃逸。
- 有 shell 但命令不回显 → 换反向连接或写文件再读。

稳定化的关键是「把随机性关掉」：JSC 的 JIT 编译是异步的，`--useConcurrentJIT=false` 让编译在确定时机发生；GC 的时机也影响堆布局，可在构造原语前后各调一次 `gc()`。若题目允许改启动参数，`--thresholdForDFG=0` 能让 DFG 立即编译，省去「跑热」的不确定性。

## 常见变体与绕过

- **StructureID 混淆**：低 16 位索引 + 高位盐。
- **`$vm` 可用**：直接用 `$vm.address`，跳过 addrof。
- **无 wasm**：改走 JIT 代码页。
- **W^X**：可写别名 + 切执行。
- **ARM64e PAC**：泄露签名指针或找未签名槽。
- **Gigacage**：隔离堆，需先泄露 cage 基址。
- **并发 JIT**：`--useConcurrentJIT=false` 稳定时序。
- **DFG 不触发**：加循环与热度，或调低阈值。
- **数组被转 boxed**：改用 TypedArray 或强制 DoubleShape。
- **GC 干扰**：`gc()` 前后固定对象地址。
- **iOS 沙箱**：代码执行后仍需逃逸。
- **Spectre 缓解**：部分版本加屏障，影响时序原语。

## 工具与脚本模板

- **`jsc`**：官方 shell，支持 `--useDollarVM`。
- **`lldb`**：调试崩溃与 PAC 验证。
- **`jtool2`/`otool`**：Mach-O 分析。
- **`nm`/`strings`**：找符号与标签常量。
- **`WebKit 源码`**：对照 `StructureID`、`Butterfly` 定义。
- **`poc.js` 模板**：addrof/fakeobj 骨架。
- **`ftoi/itof`**：ArrayBuffer 位转换。
- **`--dumpDFGDisassembly`**：看 DFG 生成的汇编。
- **`--useConcurrentJIT=false`**：稳定触发。
- **`idevice` 工具链**：真机调试。
- **`frida`**：注入 jsc 进程观察内存。
- **自写脚本**：见下，验证 StructureID 掩码。

```python
#!/usr/bin/env python3
"""只读演算：演示 StructureID 高低位拆分与掩码，不接触目标进程。"""
import sys

def split(sid: int) -> tuple[int, int]:
    return sid & 0x0000FFFF, (sid >> 16) & 0xFFFF

def merge(index: int, salt: int) -> int:
    return ((salt & 0xFFFF) << 16) | (index & 0xFFFF)

if __name__ == "__main__":
    raw = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x1234ABCD
    idx, salt = split(raw)
    print(f"raw={raw:#010x} index={idx:#06x} salt={salt:#06x} merge={merge(idx, salt):#010x}")
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 忽略 StructureID 高位 | 伪造即崩 | 保留盐，只改低 16 位 |
| 数组非 DoubleShape | addrof 读出 NaN | 强制 unboxed |
| DFG 未触发 | 漏洞不生效 | 加循环与热度 |
| 写 RX 页 | 段错误 | 走可写别名 |
| 忽略 PAC | 覆盖指针即崩 | 先泄露签名 |
| GC 移动对象 | 地址失效 | `gc()` 固定或加引用 |
| 标签未去 | 地址差 0xFFFF... | 按版本掩码 |
| 假设 wasm RWX | 新版不可写 | 查版本与保护 |

## 进阶方向

- StructureID 混淆下的堆风水。
- DFG 投机与 OSR exit 的时序构造。
- JIT 代码页的 W^X 绕过。
- ARM64e PAC 重签与指针认证绕过。
- Gigacage 隔离堆的跨 cage 原语。

## 参考来源

- [WebKit 源码 JavaScriptCore](https://github.com/WebKit/WebKit/tree/main/Source/JavaScriptCore) — 访问于 2026-12-14
- [saelo: Attacking JavaScript Engines](https://saelo.github.io/papers/attacking_javascript_engines.pdf) — 访问于 2026-12-14
- [WebKit 安全公告](https://webkit.org/security/) — 访问于 2026-12-14
- [JSC StructureID 混淆提交](https://github.com/WebKit/WebKit) — 访问于 2026-12-14
- [LiveOverflow JSC 系列](https://liveoverflow.com/) — 访问于 2026-12-14
- [Apple PAC 文档](https://developer.apple.com/documentation/security/preparing-your-app-to-work-with-pointer-authentication) — 访问于 2026-12-14
- [WebKit Gigacage](https://github.com/WebKit/WebKit/tree/main/Source/bmalloc) — 访问于 2026-12-14
- [JSC wasm 实现](https://github.com/WebKit/WebKit/tree/main/Source/JavaScriptCore/wasm) — 访问于 2026-12-14
