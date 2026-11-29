---
title: CTF Pwn - 浏览器引擎与 V8 漏洞利用
categories: ["pwn"]
topics:
  - v8
  - browser pwn
  - addrof
  - fakeobj
  - arraybuffer
  - wasm rwx
  - pointer compression
  - v8 sandbox
  - turbofan
  - maglev
  - jit type confusion
signals:
  - d8
  - v8
  - "*.js"
  - wasm
  - JIT
  - addrof
  - fakeobj
  - natives-syntax
  - libc++
  - snapshot_blob
  - DebugPrint
  - WebAssembly.Instance
load_when: 附件是 d8/chrome 构建、.js 解题脚本、wasm 模块或带 patch 的 V8 源码，需要从类型混淆做到 addrof/fakeobj、任意读写再到 wasm 代码页执行。
---

# CTF Pwn - 浏览器引擎与 V8 漏洞利用

> **适用版本**: V8 11.x–13.x（2023–2025 构建）, d8 + snapshot, Ubuntu 22.04 宿主, pwntools 4.x
> **最后更新**: 2026-11-29
> **覆盖**: V8 对象模型与 Map、指针压缩、V8 Sandbox、d8 调试、addrof/fakeobj、JSArray 长度破坏、ArrayBuffer/wasm 任意读写、TurboFan/Maglev 类型混淆、补丁 diff、稳定化
> **参考**: v8.dev sandbox 设计文档、ZDI CVE-2024-2887 分析、ASIS Finals 2025 Singleton 题解、V8 源码 src/objects/

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [V8 对象模型](#v8-对象模型)
  - [指针压缩与 V8 Sandbox](#指针压缩与-v8-sandbox)
  - [d8 调试环境](#d8-调试环境)
  - [addrof 与 fakeobj](#addrof-与-fakeobj)
  - [JSArray 长度破坏做 OOB](#jsarray-长度破坏做-oob)
  - [任意读写原语](#任意读写原语)
  - [wasm 代码页与 JIT](#wasm-代码页与-jit)
  - [题目补丁 diff](#题目补丁-diff)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

浏览器题的第一信号是附件里出现 `d8`、`v8` 目录、`snapshot_blob.bin`、`icudtl.dat`，或者一个 `.js` 文件加 `run.sh`。题目几乎不会说“这是 V8 题”，而是给你一个能跑 JS 的二进制。

五分钟内做完：

1. `file d8` + `./d8 --version`，确认 V8 大版本；版本决定 Map 布局、wasm 代码页权限和 sandbox 是否开启。
2. 看 `run.sh`：是否带 `--allow-natives-syntax`、`--shell`、`--jitless`、`--no-expose-wasm`，这些直接决定能不能用 `%DebugPrint` 和 wasm。
3. 找 patch：目录里有没有 `*.patch`、`diff`、`git log`，或与官方 revision 的差异（题目常给一句话“we made a small change”）。
4. `strings d8 | grep -i sandbox` 与 `./d8 -e "print(%IsBeingDebugged())"` 之类，确认 sandbox/JIT 状态。
5. 明确目标：大多数题要 `read('/flag')` 或执行 `/flag_reader`，即需要**进程内任意代码执行**或**任意文件读**（`os.system` 在 d8 的 `--shell` 下可用）。

| 观察到的现象 | 推断 | 下一步 |
|---|---|---|
| 有 `d8` + `.js`，题目要求读 flag | 纯 V8 exploit | 先拿 addrof/fakeobj，再任意读写 |
| 给了 `v8/` 源码 + 一行 diff | 类型混淆/CVE 复现 | 定位被改函数，找可达路径 |
| `--allow-natives-syntax` 开启 | 可用 `%DebugPrint`/`%SystemBreak` | 直接观察 map、elements |
| 出现 `WebAssembly.Instance` | 可打 wasm RWX 代码页 | 泄露 instance → code page |
| `v8_enable_sandbox=true` | 沙箱内任意读写不够 | 需要 sandbox bypass 或走外部指针表 |
| 崩在 `CheckObjectType` / `UNREACHABLE` | 类型混淆成功但布局错 | 用 `%DebugPrint` 对齐字段偏移 |
| 只给 `chrome` 不给 d8 | 需要 renderer exploit | 走 Blink/embedder field，成本高，优先找 d8 |

## 核心知识点

### V8 对象模型

所有堆对象都以 `Map`（隐藏类）开头。Map 描述实例类型、字段偏移、原型、elements kind。读内存时，`[obj+0]` 就是 map 指针（压缩指针下 4 字节）。

```text
压缩指针下的 JSArray（V8 11.x，字段宽度 4 字节）：
+0x00  map            ← 决定 elements kind（PACKED_DOUBLE / PACKED_ELEMENTS ...）
+0x04  properties
+0x08  elements       ← 指向 FixedDoubleArray / FixedArray
+0x0c  length         ← Smi，或破坏后变成超大整数
+0x10  elements[0]
```

关键概念：

- **Smi**：`value << 1`，最低位 0；堆对象指针最低位 1。所以 `addrof` 拿到的是 `addr | 1`，要 `-1`。
- **elements kind**：`PACKED_SMI_ELEMENTS`、`PACKED_DOUBLE_ELEMENTS`、`PACKED_ELEMENTS`。把 double 数组的 map 换成对象数组的 map，就得到“把 8 字节当指针”的 fakeobj。
- **instance type**：Map 内的枚举（`JS_ARRAY_TYPE`、`JS_ARRAY_BUFFER_TYPE`、`WASM_INSTANCE_TYPE`），越界伪造对象时要挑一个字段布局已知的类型。
- **in-object properties**：对象内联属性，偏移由 Map 的 `instance_size` 决定，跨版本会变，必须用 `%DebugPrint` 现场确认。

### 指针压缩与 V8 Sandbox

开启 pointer compression 后，堆内指针是 32 位**偏移**，加上 cage base（通常 4GB 对齐）才是真实地址。这带来两个后果：`addrof` 只能泄露低 32 位；伪造对象时高 32 位必须复用已知的 cage base。

V8 Sandbox（Ubercage）把整个 V8 堆关进 1TB 保留区，指针换成 40 位 sandbox 偏移，外部指针走 `ExternalPointerTable` 间接索引，大小类型 `sandbox_size_t` 上限 32GB。启用后，堆内任意读写**读不到** libc、栈、JIT 代码页。

- 判断方式：`--sandbox-testing` 可加载，或 `nm -C d8 | grep -i sandbox`；CTF 构建常见 `v8_enable_sandbox = false`，此时省掉整条 bypass。
- 需要 bypass 时，思路是找沙箱外的间接层：`ExternalPointerTable` 表项、`CodePointerTable`、TrustedSpace 对象、Blink 的 `embedder field`。沙箱内任意读写能改这些索引/表项，就能把指针指向沙箱外。
- 注意：`ArrayBuffer` 的 backing store 在 sandbox 内时是偏移，在 sandbox 外时是表索引，**两种布局的利用写法完全不同**，先看 build flag 再写代码。

### d8 调试环境

```bash
./d8 --allow-natives-syntax --shell exp.js      # 常用
./d8 --allow-natives-syntax -e '%DebugPrint([1.1,2.2])'
./d8 --allow-natives-syntax --trace-turbo exp.js   # 看 TurboFan 图
./d8 --allow-natives-syntax --print-opt-code exp.js # 看生成的机器码
gdb --args ./d8 --allow-natives-syntax exp.js
```

必备 natives：

| 调用 | 作用 |
|---|---|
| `%DebugPrint(obj)` | 打印 map 地址、instance type、elements、length |
| `%SystemBreak()` | 触发 `int3`，gdb 里下断点的最稳方式 |
| `%HaveSameMap(a,b)` | 判断两对象是否同 map |
| `%OptimizeFunctionOnNextCall(f)` | 强制 TurboFan 优化，触发类型混淆 |
| `%PrepareFunctionForOptimization(f)` | 配合上面预热 |
| `%ArrayBufferDetach(ab)` | 制造 detached buffer，配合 UAF |

调试技巧：在 `%SystemBreak()` 处 `x/8gx` 看对象头；用 `p/x (void*)v8::internal::...` 不可靠，直接按地址 dump 更实际。带 sandbox 的构建里地址是 cage 内偏移，gdb 里要加 `--sandbox-testing` 或读 `%DebugPrint` 打印的真实地址。

### addrof 与 fakeobj

两条路线，按题目给的漏洞选：

1. **类型混淆路线**（map 可控）：把一个对象塞进 double 数组，读出它的指针位就是 addrof；把伪造的 8 字节写进 double 数组，再把该数组的 map 换成对象数组，读出来就是 fakeobj。
2. **wasm/struct 路线**（如 ASIS 2025 Singleton）：用 wasm GC struct 把 `externref` 与 `i64` 混淆。`struct_ref(ref_holder(obj))` 强转成 `struct_i64(i64_holder(...))`，再 `struct.get` 就拿到对象地址；反向操作得到 fakeobj。

```js
// 经典 double array 版
let o = {a: 1};
let a = [1.1, 2.2, 3.3];
let f64 = new Float64Array(8), u64 = new BigUint64Array(f64.buffer);
function addrof(x) { a[0] = x; return u64[0] & 0xffffffffn; }   // 需先破坏 elements kind
```

注意：直接 `a[0] = x` 会让数组退化成 `PACKED_ELEMENTS`，所以必须先有“能改 map”或“能改 length”的原语，否则拿不到地址。这也是为什么 addrof 永远是漏洞的第一个产出物。

### JSArray 长度破坏做 OOB

拿到任意 4 字节写之后，最省事的 OOB 是改 `length`：

```text
arr = [1.1, 2.2, 3.3]        // elements 在 +0x08，length 在 +0x0c
write32(addrof(arr) + 0xc, 0x1000)   // length = 0x1000/2? Smi 需 <<1
```

长度是 Smi，写入时要 `0x1000 << 1`（低位移入 0）。之后 `arr[i]` 就能读写 elements 之后一大片内存，包括相邻对象的 map 和 elements 指针。稳定的做法是先把两个数组紧挨着分配（同 size class），再用 OOB 改邻居的 elements 指针，得到“指针数组”，从而做任意地址读写。

### 任意读写原语

三种常见载体，优先级从高到低：

1. **ArrayBuffer/DataView 的 backing store**：改 `backing_store` 指针 + `byte_length`，然后用 `DataView.getBigUint64` 读写任意地址。压缩指针构建里 backing store 可能是 sandbox 偏移，要按上面的规则加 base。
2. **wasm instance**：`WebAssembly.Instance` 里有指向 `WasmInstanceObject` 的字段，再从中取 `jump_table_start` / `code` 指针，直接改代码页。
3. **TypedArray**：改 `base_pointer` + `external_pointer`，效果同 1，但字段布局随版本变动更大。

```js
// 改 ArrayBuffer 后读写 8 字节的骨架
function write64(addr, val) { dv.setBigUint64(0, addr, true); dv2.setBigUint64(0, val, true); }
```

### wasm 代码页与 JIT

wasm 的编译结果放在 `CodeSpace`（RWX 或 RW→RX）。CTF 构建里常见仍是 RWX，拿到地址后直接写 shellcode 再调用导出的 wasm 函数即可。

| 目标 | 取法（示意，偏移随版本变，未验证） | 说明 |
|---|---|---|
| wasm instance 地址 | `addrof(instance) - 1` | 对象头 map 在前 |
| 代码页指针 | `read64(instance + 0xc8)` 再解引用 | 不同大版本偏移不同，必须现场 dump |
| 写 shellcode | 用被改过的 ArrayBuffer 覆盖该页 | 页通常 0x1000，可执行 |
| 触发 | `instance.exports.func()` | 调用即执行 |

JIT 侧的另一个入口是 TurboFan/Maglev 的类型混淆：让编译器相信 `x` 是 Smi 而实际是对象，生成的机器码会省掉检查，直接产生越界或错误解引用。`--print-opt-code` 看是否真的优化成功，`%OptimizeFunctionOnNextCall` 只是“请求”，不保证成功。

代码页权限收紧后（W^X、CodePointerTable），wasm 页变成 RW 后 `mprotect` 成 RX，需要先调用一次触发编译的导出函数，或改 CodePointerTable 表项。

### 题目补丁 diff

给源码的题按这个顺序走：

1. `git log --oneline -20`，找可疑 commit message；没有 git 就用 `diff -ru v8-orig v8-given`。
2. 只关注 `src/` 下与“检查”“类型”“边界”相关的改动，通常是一行 `return false` → `return true`。
3. 从改动函数反推可达路径：`grep -rn "FunctionName" src/`，找 JS 可达的 builtin 或 wasm opcode。
4. 在 d8 里用最小样例触发：先只让 `%DebugPrint` 显示异常类型，不要一上来写完整链。
5. 若改动在 wasm 类型系统（如 `TypeCanonicalizer`），注意相等性检查只在**哈希碰撞**时发生，需要构造碰撞对（生日攻击，2^32 量级，见 ASIS Singleton 题解），不是写两个结构体就能混淆。

## 攻击链与解题流程

1. **侦察**：确认 V8 版本、sandbox 开关、wasm 可用性、有没有 `os.system`/`read` 之类宿主函数（d8 的 `--shell` 提供 `read()`、`os.system`）。
2. **定位漏洞**：diff 源码或按题面提示的类型混淆点，写最小 PoC 让 `%DebugPrint` 显示出“不该相等却相等”的对象。
3. **拿 addrof**：`obj → double` 读出 32 位偏移，必要时补 cage base。
4. **拿 fakeobj**：`double → obj`，先伪造一个 `JSArray`，map 用真实数组的 map 地址（`%DebugPrint` 里直接抄）。
5. **OOB**：改伪造数组的 length/elements，得到任意地址读写；务必先验证读写稳定（读一个已知值再写回）。
6. **泄露**：读 wasm instance → 代码页；或读 ArrayBuffer backing store → 直接读写进程内存。需要 libc 时读 GOT 或 `d8` 的 `malloc` 指针。
7. **控制流**：覆盖 wasm 代码页写 shellcode，或改 `os.system` 相关函数指针；沙箱开启时先做 sandbox bypass。
8. **取 flag**：shellcode 里 `open("/flag")`+`read`+`write`，或用 d8 自带文件 API；远程时注意题目可能是 `socat` 起 d8，stdin/stdout 就是通道。

## 常见变体与绕过

- **只给 chrome/chromium**：需要 renderer exploit，链更长（V8 → Blink → sandbox）。CTF 里少见，遇到先确认是否其实有 d8。
- **禁用 wasm**（`--no-expose-wasm`）：改打 JIT 代码页或 `WebAssembly` 之外的 RWX 区域，或直接 ROP（需要栈地址，难度上升）。
- **`--jitless`**：没有 JIT 代码页，只能靠 ArrayBuffer 任意读写 + 数据段函数指针。
- **sandbox 开启**：先找 `ExternalPointerTable` 索引可控点；`ArrayBuffer` backing store 改成表索引，指向沙箱外目标。
- **长度被 `& 0xffff` 截断**：不要用超大 length，改用 elements 指针偏移做小范围 OOB，再逐级扩大。
- **GC 干扰**：所有原始地址在 `gc()` 后可能失效，利用期间避免分配大对象，或用 `%DebugPrint` 前先固定对象引用。
- **远程版本差异**：本地 d8 与远程必须是同一构建；`./d8 --version` 与 `strings` 里的 revision 要对上，否则偏移全错。

## 工具与脚本模板

```bash
# 版本与构建信息
./d8 --version; strings d8 | grep -E "^[0-9]+\.[0-9]+\.[0-9]+" | head
# 反汇编 d8 找 gadget / 确认编译选项
nm -C d8 | grep -i -E "sandbox|wasm" | head
# gdb 附加
gdb -q --args ./d8 --allow-natives-syntax exp.js -ex "b *0x0" -ex run
```

```python
# pwntools 交互骨架（远程给的是 d8 时）
from pwn import *
context.log_level = 'debug'
io = remote('host', 1337)
io.sendline(open('exp.js','rb').read())
io.interactive()
```

```js
// 稳定性自检：读写已知值
let probe = [1.1, 2.2, 3.3, 4.4];
let addr = addrof(probe);
assert(read64(addr + 0x10) === ftoi(1.1));   // elements[0]
```

调试顺序：本地 d8（gdb）→ 同构建本地 `socat` → 远程。每一步保留 `%DebugPrint` 输出，偏移对不上时以它为准，不要相信博客里的常数。

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `addrof` 返回值末位是 1 | 压缩指针 tagged，最低位标记 | `& ~1n` 或 `-1n`，别把 1 当地址 |
| fakeobj 后立刻段错误 | 伪造对象缺 map 或 map 不在 cage 内 | 抄真实对象的 map 地址，别自己拼 |
| 改 length 无效 | 写的是 Smi，忘了 `<<1` | 写成 `len << 1`，或直接写 `length` 字段的 4 字节 |
| `%DebugPrint` 报 undefined | 没加 `--allow-natives-syntax` | 启动参数补上；远程同理 |
| wasm 偏移本地对、远程错 | V8 小版本改了 `WasmInstanceObject` 布局 | 用 `%DebugPrint` + gdb 现场 dump，别硬编码 |
| 优化没触发 | 参数类型不稳定，函数被去优化 | 预热 1e4 次 + `%OptimizeFunctionOnNextCall`，看 `--trace-deopt` |
| 沙箱内读到 0 | 指针是 sandbox 偏移，不是绝对地址 | 加 cage base，或走 `ExternalPointerTable` |
| 远程崩在 GC | 原始地址跨 GC 失效 | 全程持有引用，必要时 `--no-concurrent-recompilation` |

验证标准：同一份 exp 连跑 20 次全部拿到 flag，才算稳定；只成功一次的多半是堆布局运气。

## 进阶方向

- 系统学习：V8 官方 blog 的 pointer compression / sandbox 系列，`src/objects/*.tq` 里的对象定义。
- 真实漏洞：ZDI、Google Project Zero 的 Chrome 系列文章，重点看“类型混淆 → addrof → 任意读写”的通用段。
- 沙箱绕过：`src/sandbox/README.md`、`ExternalPointerTable` 实现、CodePointerTable。
- 相关文档：非 V8 的 VM/JIT 题见 [pwn-vm-jit.md](pwn-vm-jit.md)；wasm 侧信道与 Spectre 见 [pwn-side-channel.md](pwn-side-channel.md)；需要 ROP 时见 [pwn-stack-rop.md](pwn-stack-rop.md)。
- 练习：从 ASIS/UTCTF/SECCON 的 d8 题开始，先做 `v8_enable_sandbox=false` 的，再做带 sandbox 的。

## 参考来源

- [The V8 Sandbox (v8.dev)](https://v8.dev/blog/sandbox) — 访问于 2026-11-29
- [Pointer Compression in V8 (v8.dev)](https://v8.dev/blog/pointer-compression) — 访问于 2026-11-29
- [CVE-2024-2887: A Pwn2Own Winning Bug in Google Chrome (ZDI)](https://www.thezdi.com/blog/2024/5/2/cve-2024-2887-a-pwn2own-winning-bug-in-google-chrome) — 访问于 2026-11-29
- [Singleton - ASIS CTF Finals 2025 (kqx.io)](https://kqx.io/writeups/singleton/) — 访问于 2026-11-29
- [UTCTF 2025 writeups (samuzora)](https://samuzora.com/posts/utctf-2025/) — 访问于 2026-11-29
- [From object transition to RCE in the Chrome renderer (GitHub Blog)](https://github.blog/security/vulnerability-research/from-object-transition-to-rce-in-the-chrome-renderer/) — 访问于 2026-11-29
- [V8 source: src/sandbox/README.md](https://chromium.googlesource.com/v8/v8.git/+/refs/heads/main/src/sandbox/README.md) — 访问于 2026-11-29
- [wasm-module-builder.js (V8 test)](https://github.com/v8/v8/blob/main/test/mjsunit/wasm/wasm-module-builder.js) — 访问于 2026-11-29
