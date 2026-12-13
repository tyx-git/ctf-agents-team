---
title: "CTF Pwn - Node.js 原生插件与内存破坏"
categories: ["pwn"]
topics:
  - "N-API 对象模型与 finalizer 生命周期"
  - "Buffer/ArrayBuffer 外部内存所有权"
  - "node-addon-api ObjectWrap 析构陷阱"
  - "原生堆与 V8 堆的交叉利用"
  - "指针压缩与 V8 sandbox 下的原语"
  - "GOT 劫持与 wasm 代码页路线"
signals:
  - "附件含 addon.node / binding.gyp / *.cc，require 后调用原生导出函数"
  - "崩溃栈出现 napi_ 前缀函数或 node::Buffer::Data"
  - "题目给出 node 版本与 Dockerfile，或要求 npm rebuild"
  - "源码里出现 napi_create_external_buffer / napi_wrap / napi_add_finalizer"
  - "process.versions.napi 与 process.config.variables.v8_enable_pointer_compression 在题面被打印"
  - "崩溃地址形如 0x0000XXXX 的堆内偏移（指针压缩特征）"
  - "addon 只链接 libc/libstdc++，ldd 输出里没有 libnode"
  - "题目允许 --allow-natives-syntax 并预置 %DebugPrint"
load_when: "目标包含 .node 原生插件、N-API 源码或 JS 与原生边界的内存破坏时加载本文"
---

# CTF Pwn - Node.js 原生插件与内存破坏

> **适用版本**：Node.js 16–24（N-API 8–10，`process.versions.napi` 可查）；V8 指针压缩自 Node 16 起在 64 位默认开启；V8 sandbox 依构建参数而定
> **最后更新**：2026-12-13
> **覆盖**：N-API 生命周期、外部内存所有权、ObjectWrap/finalizer、原生堆与 V8 堆交叉、指针压缩原语、GOT 劫持
> **参考**：Node.js N-API 文档、node-addon-api、node-gyp、V8 pointer compression/sandbox 博客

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

- **看到 `.node` 文件或 `binding.gyp`、`addon.cc`**：说明攻击面在 JS 与 C/C++ 的边界，先读源码找 `napi_*` 调用，而不是去翻 V8 的 JIT bug。
- **`file addon.node` 显示 ELF shared object，`ldd` 只有 libc/libstdc++**：说明 Node 符号在运行时由主程序解析（`-undefined dynamic_lookup` 或 `node.lib`），addon 自身没有独立堆，崩溃会落在主进程地址空间。
- **崩溃栈出现 `napi_create_external_buffer`、`node::Buffer::Data`、`node::Buffer::Length`**：说明题目把原生指针直接暴露给 JS，优先怀疑外部内存的生命周期（谁 free、何时 free）。
- **源码里出现 `napi_add_finalizer` / `napi_wrap` 且 hint 是裸指针**：说明 GC 时会对该指针做 delete/free，只要对象提前释放就是 UAF，且触发时机由 GC 决定。
- **JS 侧能拿到 `Buffer` 且 `buf.length` 与真实分配长度不一致**：说明长度字段与 backing store 脱钩，直接用 `buf.readBigUInt64LE(offset)` 就能读堆外。
- **`process.config.variables.v8_enable_pointer_compression` 为 true**：说明 V8 堆对象引用是 32 位偏移，addrof 结果需要加 cage 基址，写 payload 时不能直接塞 64 位指针。
- **崩溃地址高 32 位恒为 `0x0000` 或形如 `0x08xxxxxxxx`**：指针压缩特征，先找 cage 基址再谈伪造对象。
- **题目打印 `process.versions` 或要求特定 Node 小版本**：说明利用了版本相关的 N-API 行为差异（detach 语义、finalizer 顺序），必须用同版本复现。
- **`readelf -d addon.node` 显示无 `BIND_NOW`（partial RELRO）**：说明 `.got.plt` 可写，GOT 劫持是最短路径之一。
- **题目给了 `--allow-natives-syntax`**：说明可以直接 `%DebugPrint` 看对象地址与 map，省掉自建 addrof 的步骤。

决策顺序（命中即走）：

- 先读 `binding.gyp` 与 `addon.cc`，把每个导出函数映射到它调用的 `napi_*`，标记所有"把指针交给 JS"和"从 JS 取指针"的位置。
- 若存在 `napi_create_external_buffer` + 提前 `free`，直接做 UAF 读写，目标定在 V8 的 `ArrayBuffer` backing store。
- 若只有长度/边界算错，先测是原生堆溢出还是 V8 堆溢出：看崩溃地址落在 `malloc` 区还是 `v8::internal` 的 cage 内。
- 若存量原语只有读没有写，优先找 `napi_get_value_string_utf8` 的 `bufsize` 误用或 `memcpy` 长度取反。
- 若目标版本开启 V8 sandbox，放弃"直接改 ArrayBuffer 指针"，改走 addon 自身 GOT 或 libc 数据。
- 若 addon 用 `node-addon-api` 的 `ObjectWrap`，先看析构函数是否 `delete this` 两次（`Unwrap` 后再 `delete`）。
- 若没有任何泄漏，先用 `Buffer.allocUnsafe` 的 8KB slab 做堆喷，把相邻 chunk 变成可控内容再触发越界。

按序执行的补测清单（命中即止）：

1. `node -p "process.versions.node + ' napi=' + process.versions.napi"`：锁定版本与 N-API 号。
2. `node -p "JSON.stringify(process.config.variables, null, 1)" | grep -E "pointer_compression|sandbox"`：确认原语形态。
3. `readelf -d addon.node | grep -E "RELRO|BIND_NOW"`：判断 GOT 是否可写。
4. `objdump -R addon.node | grep -E "free|malloc|system|memcpy"`：列出可劫持的重定位项。
5. `node --expose-gc -e "global.gc(); console.log(process.memoryUsage())"`：确认能主动触发 finalizer。
6. `gdb -p $(pgrep -n node)` 后 `info proc mappings`：区分 libc 堆、V8 cage、addon 代码段三段地址。

## 核心知识点

### N-API 对象模型与生命周期

- `napi_env` 是线程局部的运行时句柄，只能在创建它的线程、且在打开的 handle scope 内使用；跨线程调用会直接崩在 `napi_*` 入口。
- `napi_value` 是 handle（指向 V8 局部句柄槽），不是对象本身；`napi_open_handle_scope`/`napi_close_handle_scope` 决定其有效期，超出作用域的 `napi_value` 是悬垂句柄。
- 需要跨调用保存对象时必须 `napi_create_reference`（带 refcount），用完 `napi_delete_reference`；直接存 `napi_value` 是最常见的自造 UAF。
- `napi_add_finalizer(env, js_object, finalize_data, finalize_cb, finalize_hint, &result)` 把回调绑到 JS 对象的 GC 生命周期上，`finalize_data`/`hint` 是裸指针，GC 时机不确定。
- finalizer 在 GC 线程/事件循环的特定阶段执行，执行时 `napi_env` 可能已进入 teardown；在 finalizer 里调 JS 会触发 "Cannot call into JS from finalizer"。
- `napi_wrap` 把 native 指针挂到 JS 对象上，`napi_unwrap` 取出；wrap 的指针若在 unwrap 之前被 free，后续任何方法调用都是 UAF。
- `napi_create_external` 创建一个包装裸指针的值，没有自动释放语义，完全靠 finalizer，误用即泄漏或 double free。
- 版本差异：N-API 8（Node 16+）引入 `napi_type_tag_object`；9（Node 18.17+/20.3+）与 10（更新版本）继续扩接口，具体以 `node_api.h` 的 `NAPI_VERSION` 为准。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| JS 侧调用导出函数后进程随机崩 | 崩溃点在 `napi_*` 入口或 handle 解引用 | 检查是否跨线程/跨 scope 用了 `napi_value` |
| GC 后崩溃且栈里有 finalizer | hint 指针指向已释放内存 | 把 hint 改成带引用计数的结构体，或延后释放 |
| 同一对象第二次调用方法崩 | `napi_unwrap` 拿到了已 delete 的指针 | 在 delete 前置空并加 magic 校验 |

```c
// 危险写法：把栈/heap 指针直接交给 JS，函数返回后即悬垂
static napi_value MakeBuf(napi_env env, napi_callback_info info) {
  char *p = (char *)malloc(0x100);
  napi_value buf;
  napi_create_external_buffer(env, 0x100, p, NULL, NULL, &buf); // 无 finalizer
  free(p);                                                      // JS 仍持有 buf
  return buf;
}
```

### Buffer / ArrayBuffer 的三类所有权

- 第一类：V8 自己分配（`napi_create_arraybuffer`、`Buffer.alloc`），backing store 由 V8 的 `ArrayBuffer::Allocator` 分配，默认实现就是 malloc/free，因此它落在**原生堆**，可被原生堆溢出命中。
- 第二类：外部内存（`napi_create_external_buffer`、`napi_create_external_arraybuffer`），V8 只存指针与长度，不负责释放；释放责任在调用方，时序错误即 UAF。
- 第三类：拷贝（`napi_create_buffer_copy`），最安全但多一次 memcpy，CTF 里常被用来掩盖真实 bug。
- `napi_get_arraybuffer_info` 返回 data 与 length 的快照；调用 `napi_detach_arraybuffer` 后 data 变 NULL、length 变 0，但之前保存的指针仍被使用就是 UAF。
- `napi_get_typedarray_info` 同时给出 `data`、`length`（元素数）、`byte_offset`、`arraybuffer`；用 `length` 当字节数是最常见的长度混淆。
- `Buffer` 是 `Uint8Array` 的子类，`Buffer.poolSize` 默认 8192，`Buffer.allocUnsafe(n)` 从共享 slab 切分，连续分配的小 Buffer 在内存上相邻，适合堆喷与相邻覆盖。
- `SharedArrayBuffer` 的 backing store 走另一套分配路径，且可被多线程访问，用于 race 变体。
- Node 20+ 对 `ArrayBuffer` 的 resizable/growable 支持引入了 `maxByteLength`，改 length 字段的旧套路在新版本上表现不同。

```js
// 用堆喷把可控内容铺到越界写目标附近：小 Buffer 共享 8KB slab
const spray = [];
for (let i = 0; i < 0x400; i++) {
  const b = Buffer.allocUnsafe(0x40);
  b.fill(0x41);
  spray.push(b);
}
```

### node-addon-api 与 ObjectWrap 析构陷阱

- `Napi::ObjectWrap<T>` 在构造时 `napi_wrap` 自身，`Unwrap` 取回 `T*`；析构由 `delete this` 触发，通常发生在 finalizer 里。
- 若类里还有 `Napi::Reference` 成员，析构顺序错误会让 `napi_delete_reference` 作用在已销毁的 env 上。
- `Napi::Buffer<T>::New(env, data, length, finalizer)` 的 finalizer 会在 GC 时调用，若 `data` 是 `new[]` 分配的数组而 finalizer 用 `free`，就是堆破坏。
- `Napi::External<T>` 只存指针，`Value()` 取回时没有任何类型校验；JS 侧随便传一个同类型标签的对象就能拿到任意指针解释。
- `Napi::TypedArrayOf<T>` 与 `Napi::ArrayBuffer` 的 `Data()` 返回裸指针，长度由 JS 侧的 `Length()` 决定，二者不同步即越界。
- `Env::RunScript` 可在原生代码里执行 JS，若把用户输入拼进脚本就是 addon 层面的注入（少见但真实）。
- 常见错误：在 `Finalize` 回调里 `delete this`，但对象此前已因异常路径被 `delete` 一次 → double free，直接可控 tcache。

### 类型混淆：从 JS 值到原生结构体

- addon 常把 JS 的 `ArrayBuffer`/`Buffer` 当作自定义结构体的载体：`napi_get_buffer_info` 拿到 data 后直接 `(struct hdr*)data`，长度校验缺失就能读到结构体之外的字段。
- 反向：把原生结构体地址包成 `Buffer` 返回给 JS，JS 就能用 `readUInt32LE` 任意偏移读写该结构体。
- `napi_instanceof` / `napi_type_tag_object` 是仅有的类型校验手段；只用 `napi_typeof` 判 `object` 无法区分 `Uint8Array`、`ArrayBuffer` 与普通对象。
- `napi_is_buffer` / `napi_is_typedarray` 只判类别不判元素类型，把 `Float64Array` 当 `Uint8Array` 用就能得到位型读写。
- 指针压缩下，`ArrayBuffer` 的内部字段是 32 位压缩指针，伪造对象时字段宽度必须按压缩后的布局填。
- 若 addon 导出"设置字段"的函数且不校验索引，等价于给 JS 一个任意偏移写的原生结构体编辑器。

```c
// 典型漏洞：只判 object，不判是不是目标类型
napi_valuetype t; napi_typeof(env, argv[0], &t);
if (t != napi_object) return nullptr;
void *data; size_t len;
napi_get_buffer_info(env, argv[0], &data, &len);   // 传普通对象时 data 可能是垃圾
memcpy(dst, data, len);                            // 长度来自攻击者
```

### V8 堆与指针压缩下的原语

- `%DebugPrint(obj)` 打印 map 与地址；指针压缩下地址是 cage 内偏移，真实地址 = cage_base + 偏移（cage 通常 4GB 对齐）。
- `addrof` 的做法：用类型混淆把对象指针塞进 `Float64Array` 元素，读回 64 位；压缩构建里读到的是带 tag 的 32 位偏移。
- `fakeobj` 需要把目标地址写成压缩指针；若目标在 cage 外（如 addon 的 .data 段或 libc），常规 fakeobj 不可用，必须走原生堆路线。
- 改 `JSArray.length` 造 OOB 元素访问比改 `ArrayBuffer` 指针更稳，因为 length 是 32 位 Smi，容易定位。
- `ArrayBuffer` 的 backing store 在原生堆，所以"原生堆任意写"可以直接改 backing store 内容，但改不了指针字段本身（指针字段在 V8 堆/cage 内）。
- V8 sandbox 开启后，`ArrayBuffer` 的 backing store 指针被移进 pointer table，外部内存与 V8 堆被隔离；此时传统"改指针"链路失效，需要 sandbox 内原语或 addon GOT。
- Node 24 一类新版本对 wasm 代码页默认 W^X，老的"写 wasm RWX 页"路线在多数题目里已不可用。

| 版本特征 | 判据 | 影响 |
| --- | --- | --- |
| 指针压缩 | V8 对象地址高 32 位恒定 | addrof 需加 cage 基址 |
| V8 sandbox | `ArrayBuffer` 指针不在对象体内 | 改指针链失效，转 GOT |
| W^X wasm | `/proc/self/maps` 无 RWX 段 | 放弃直接写代码页 |

### 从任意读写到控制流

- 最短路径是 GOT：partial RELRO 的 `.node` 把 `free`/`memcpy`/`puts` 的解析结果放在 `.got.plt`，任意写改成 `system` 后触发对应调用即可。
- 需要 libc 基址时，用任意读读某个 GOT 项（它指向 libc 内的真实实现），减去符号偏移得到基址。
- 若 addon 静态链接或 full RELRO，转向 libc 的 `__exit_funcs`/`_IO_list_all` 一类可写目标（glibc 2.34+ 已移除 `__free_hook`）。
- Node 进程里还有 `v8::FunctionTemplate` 的回调指针数组，位于可写堆，覆盖它并调用对应 JS 函数即可拿 PC。
- 传参：x86-64 下 `system` 的第一参数在 `rdi`，所以要么让被覆盖的函数原样把攻击者字符串传给 `free`，要么先做一次栈迁移。
- 若只求读 flag，可以覆盖 `read`/`open` 相关 GOT 或直接调 `system("cat /flag")`，避免构造完整 ROP。
- 收尾时恢复 GOT 与堆元数据，否则 Node 在退出阶段（atexit、GC teardown）会二次崩溃吞掉输出。

### GC、事件循环与 finalizer 时序

- V8 的 GC 在分配压力下触发，`--expose-gc` 的 `global.gc()` 能强制同步回收；finalizer 可能排到后续任务，不保证立即执行。
- `napi_add_finalizer` 的回调可能在对象不可达后一到两轮事件循环才跑，UAF 窗口比想象中长，触发点要放进 `setImmediate` 里试。
- `process.nextTick` 先于 `setImmediate`，把"释放"与"使用"放进同一个同步块，时序才确定。
- `--max-old-space-size` 与 `--max-semi-space-size` 改变新生代大小，决定对象死在 Scavenge 还是 Mark-Compact，成功率能差一个数量级。
- `--trace-gc` 打印每次回收的类型与耗时，把崩溃时间戳与 GC 日志对齐，就能判断崩在回收中还是回收后。
- `worker_threads` 每个 worker 有独立 isolate 与堆，但共享进程地址空间，`SharedArrayBuffer` 是跨 isolate 传数据的常规通道。
- worker 退出会销毁自己的 `napi_env`，主线程若还持有该 env 的 `napi_ref`，finalizer 会在已销毁的 env 上执行，表现为"退出时崩"。
- `Buffer.allocUnsafe` 的 8KB slab 在 GC 后被复用，堆喷必须在触发前一刻完成，提前布局的内容会被后续分配覆盖。
- `process.on('exit')` 里不能做异步操作，finalizer 也来不及跑；要在退出阶段观察 UAF，应在 `beforeExit` 里主动 `gc()`。
- `--no-opt` 只关闭 JS 层 TurboFan，不影响 addon 的 C++ 路径，调试 addon 时它只会让复现变慢。
- `v8.setFlagsFromString('--expose-gc')` 可在运行时补开 GC 接口，题目不给启动参数时用这招。
- 大于 512KB 的对象直接进 large object space，不参与新生代复制，用大 `ArrayBuffer` 布局比小 Buffer 更稳定。

```bash
node --expose-gc --trace-gc --max-old-space-size=64 harness.js 2>&1 | head -40
node --expose-gc -e '
  const big = [];
  for (let i = 0; i < 64; i++) big.push(Buffer.allocUnsafe(0x10000));
  global.gc();
  console.log(process.memoryUsage());
'
```

## 攻击链与解题流程

### Step 1 还原 addon 接口与版本环境

**目的**：列出所有导出函数、参数类型与它触碰的原生内存，确定漏洞类别（UAF / 溢出 / 类型混淆）。

**命令**：`node -p "process.versions.node + ' napi=' + process.versions.napi"; grep -n "napi_\|Napi::" addon.cc; readelf -d addon.node | grep RELRO`

**失败分支**：若只有二进制没有源码，用 `nm -D addon.node` 列出导出符号并用 `objdump -d` 反汇编，按 `napi_get_cb_info` 的参数个数与顺序还原签名。

### Step 2 复现崩溃并判定内存区域

**目的**：确认越界落在 libc 堆、V8 cage 还是 addon 数据段，这决定后续所有原语的选择。

**命令**：`gdb -q --args node harness.js`，崩后 `info proc mappings`、`p/x $pc`、`x/8gx $rsp`；同时 print `process.memoryUsage()`。

**失败分支**：若崩溃点不稳定（每次不同），先用同尺寸 `Buffer.allocUnsafe` 堆喷稳定布局；若根本不崩，改用 `--expose-gc` 主动触发 finalizer，或把长度加大到跨页。

### Step 3 把 bug 变成稳定读写原语

**目的**：得到"给定地址读 8 字节 / 写 8 字节"的能力，并验证落在预期区域。

**命令**：用 JS 侧 `DataView` 包住被改坏的 `ArrayBuffer`，配合 `python3` 生成偏移表；用 `%DebugPrint` 校验对象地址。

**失败分支**：若只有读没有写，找第二个 bug（常见是 `napi_get_value_string_utf8` 的 bufsize 误用）组合；若写只能写固定值，改用堆喷布局让固定值恰好是想要的指针低字节。

### Step 4 泄漏 libc 与堆基址

**目的**：拿到 libc 基址（用于 `system`）与堆基址（用于 safe-linking 与 fake chunk）。

**命令**：任意读 GOT 中的 `free`/`memcpy` 项；`python3 -c "from pwn import *; print(hex(u64(leak)-0x...))"`；用 `/proc/self/maps` 交叉验证。

**失败分支**：若 GOT 不可读（full RELRO + 只读映射），改从堆上的 `vtable`/`FunctionTemplate` 指针泄露 libc；若完全无泄漏，尝试部分覆盖（partial overwrite）只改低 2 字节。

### Step 5 劫持控制流并取 flag

**目的**：把 `free`/`memcpy` 的 GOT 改成 `system`，用一个内容为 `cat /flag` 的 Buffer 触发。

**命令**：任意写 GOT 项 → `buf.free()` 等价调用 → 或覆盖 `v8::FunctionTemplate` 回调后调用对应 JS 函数。

**失败分支**：若 `system` 需要的 `rdi` 不可控，改覆盖 `memcpy`（第二参数常是攻击者数据）；若目标无 shell，覆盖 `open/read/write` 链或直接调用 addon 里的文件读取导出函数。

## 常见变体与绕过

- **外部 Buffer UAF**：`napi_create_external_buffer` 后立即 `free`；判据是 GC 前后同一 `buf[0]` 从原值变成堆元数据。
- **finalizer 二次释放**：异常路径与 GC 各 delete 一次；判据是 `tcache` 里出现同一地址两次，随后 `malloc` 返回重复指针。
- **字符串长度误用**：`napi_get_value_string_utf8` 的 `bufsize` 传成 `len+1` 而 buffer 只有 `len`；判据是超长输入后相邻 chunk 的首字节被写成 0x00。
- **TypedArray 长度混淆**：用元素个数当字节数；判据是同一 `Float64Array` 在 `byteLength` 与 `length*8` 上不一致。
- **detach 后使用**：`napi_detach_arraybuffer` 后仍用旧 data 指针；判据是 detach 后 `data` 为 NULL 但读到的仍是旧内容。
- **ObjectWrap 类型混淆**：`Unwrap` 不校验 magic，传入同类但不同子类的对象；判据是调用虚函数时跳到错误实现。
- **Buffer slab 相邻覆盖**：8KB slab 内小 Buffer 连续排布；判据是越界写 0x40 字节后相邻 Buffer 内容变化。
- **SharedArrayBuffer + Worker 竞态**：主线程与 worker 同时改长度字段；判据是单线程稳定、双线程概率崩。
- **指针压缩绕过**：只改低 32 位偏移，配合 cage 内已有对象；判据是伪造地址高 32 位与 `%DebugPrint` 的 cage 基址一致。
- **V8 sandbox 绕过**：不碰 backing store 指针，改 addon GOT 或 `ExternalPointerTable` 之外的宿主数据；判据是 sandbox 开启后旧 PoC 失效而 GOT 路线仍通。

## 工具与脚本模板

- `node -p "process.versions"`：一次性拿到 node/napi/v8 版本，决定原语形态。
- `node --expose-gc --allow-natives-syntax harness.js`：主动 GC 并允许 `%DebugPrint`。
- `node-gyp rebuild --debug`：带调试符号重建 addon，`gdb` 里能直接看源码行。
- `readelf -dW addon.node`：看 RELRO/BIND_NOW/NEEDED，判断 GOT 是否可写。
- `objdump -R addon.node`：列出重定位项，挑 `free`/`memcpy` 作为劫持目标。
- `nm -D --defined-only addon.node`：还原导出函数名，无源码时用它猜接口。
- `gdb -p $(pgrep -n node)`：附加运行中的 Node，配合 `info proc mappings` 分区。
- `ltrace -e malloc+free -p <pid>`：观察 addon 的分配释放节奏，定位 UAF 窗口。
- `valgrind --tool=memcheck node harness.js`：慢但能直接给出 invalid read/write 的栈。
- `patchelf --replace-needed libc.so.6 ./libc.so.6 addon.node`：把题目 libc 固定下来，避免本地偏移错位。
- `python3 -m pip install pwntools`：算偏移、拼 payload、远程交互。
- `checksec --file=addon.node`：一次看 NX/PIE/RELRO/Canary，决定路线。

```bash
#!/usr/bin/env bash
# 依赖：node、gdb、binutils。用途：一次性收集版本、保护与 GOT 信息。
set -euo pipefail
NODE_BIN=${NODE_BIN:-node}
ADDON=${1:-./build/Release/addon.node}

echo "[*] node: $($NODE_BIN -p 'process.versions.node')  napi: $($NODE_BIN -p 'process.versions.napi')"
echo "[*] v8 flags:"
$NODE_BIN -p 'JSON.stringify(process.config.variables)' \
  | tr ',' '\n' | grep -E 'pointer_compression|sandbox|debug' || true

echo "[*] protections:"
readelf -dW "$ADDON" | grep -E 'RELRO|BIND_NOW|NEEDED' || true
readelf -hW "$ADDON" | grep Type

echo "[*] relocations of interest:"
objdump -R "$ADDON" | grep -E 'free|malloc|memcpy|system|puts' || true
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 栈回溯里全是 `??` | addon 用 `-O3` 且 strip 过 | `node-gyp rebuild --debug`，或用 `addr2line -e addon.node` 手工解析 |
| 同一个 PoC 本地稳定远程崩 | 远程 libc/Node 小版本不同 | 用题目 Dockerfile 起同镜像，`patchelf` 固定 libc |
| GC 后行为突变 | finalizer 顺序或对象搬迁 | `--expose-gc` 手动控制时机，读写放在同一 tick 内完成 |
| 任意写改 GOT 后进程立刻死 | 覆盖的项在写之前已被调用过 | 选 `free`/`memcpy` 这类后续仍会被调用的项，或改完立即触发 |
| `%DebugPrint` 报未定义 | 没开 `--allow-natives-syntax` | 启动参数补上，或用 `process.binding` 替代方案 |
| 指针压缩下 fakeobj 必崩 | 填了 64 位真实地址 | 只填 32 位 cage 内偏移，并保证对齐 |
| 覆盖 `ArrayBuffer` 指针后读崩 | length 未同步或指针落在未映射页 | 同时改 length，并用 `DataView` 而非 `TypedArray` 读 |

- 验证：`napi_env` 跨线程使用会被断言捕获，说明线程边界判断正确，才算排除了"假 UAF"。
- 验证：任意读读出的 GOT 项减去 libc 符号偏移后，与 `/proc/<pid>/maps` 的 libc 基址一致，才算泄漏正确。
- 验证：`free` GOT 改成 `system` 后，传入内容为 `id` 的 Buffer 能在 stdout 看到 uid，才算控制流生效。
- 验证：GC 前后 `buf.readBigUInt64LE(0)` 的值不变，说明该 Buffer 是稳定外部内存，而非悬垂指针。
- 验证：远程与本地在同一偏移上崩溃，且偏移差等于 libc 版本差，才算环境对齐。

## 进阶方向

- 在开启 V8 sandbox 的 Node 24 上复现经典"改 backing store 指针"链，量化 sandbox 让哪些步骤失效。
- 给 addon 写一个 fuzz harness（libFuzzer + `napi_env` 桩），测 `napi_get_value_string_utf8` 一类长度 API 的边界。
- 研究 `ExternalPointerTable` 的分配与回收，寻找 sandbox 内伪造 external pointer 的可行路径。
- 对比 glibc 2.31/2.35/2.39 下原生堆溢出的利用差异（safe-linking、tcache key、`__free_hook` 移除）。
- 构造不依赖 libc 的纯 V8 堆链（改 `JSArray.length` + `wasm` 实例），验证在 musl 或静态 Node 上是否可行。
- 把 Node 的 inspector 协议接进 gdb 脚本，实现"JS 层断点 + 原生层断点"联动调试。

## 参考来源

- Node.js N-API 参考文档：https://nodejs.org/api/n-api.html （访问于 2026-12-13）
- Node.js C++ addons 指南：https://nodejs.org/api/addons.html （访问于 2026-12-13）
- node-addon-api 仓库（ObjectWrap/Reference 语义）：https://github.com/nodejs/node-addon-api （访问于 2026-12-13）
- node-gyp 构建工具：https://github.com/nodejs/node-gyp （访问于 2026-12-13）
- V8 指针压缩设计：https://v8.dev/blog/pointer-compression （访问于 2026-12-13）
- V8 sandbox 设计：https://v8.dev/blog/sandbox （访问于 2026-12-13）
- Node.js Buffer 文档（slab 与 allocUnsafe 语义）：https://nodejs.org/api/buffer.html （访问于 2026-12-13）
- glibc malloc 内部结构：https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-13）
