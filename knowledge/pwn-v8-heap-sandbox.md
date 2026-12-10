---
title: "CTF Pwn - V8 堆沙箱：指针压缩与外部指针表"
categories: ["pwn"]
topics:
  - "指针压缩与 cage 基址（isolate root）语义"
  - "ExternalPointerTable 与间接指针访问"
  - "CodePointerTable 与 JIT 代码指针"
  - "Trusted Space 隔离的对象与越界后果"
  - "沙箱逃逸的典型原语：任意读写 → 外部指针改写"
signals:
  - "目标为 Chrome/V8 且启用了 pointer compression cage"
  - "漏洞给出的原语只覆盖 4GB 范围"
  - "版本号含 sandbox 字段或 --sandbox-testing 开关"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - V8 堆沙箱：指针压缩与外部指针表

> **适用版本**：V8 13.x–14.x（2025–2026 构建）、`v8_enable_sandbox=true` 的 64 位 d8 与 Chrome renderer
> **最后更新**：2026-12-10
> **覆盖**：1TB Sandbox 地址空间、4GB pointer compression cage、ExternalPointerTable / TrustedPointerTable / JSDispatchTable（含过渡期的 CodePointerTable）、Trusted Space 隔离、沙箱逃逸原语与验证手法
> **参考**：V8 官方博客 “The V8 Sandbox”、V8 仓库 `src/sandbox/` 下的设计文档与 README、源码 `include/v8-internal.h`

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

**信号：地址只有 32 位有效** — 脚本里的任意读写落在 `0x00000000_xxxxxxxx` 区间，写高 32 位后指针不变或崩溃，`%DebugPrint` 输出带 `cage base` 行，说明目标开了 pointer compression。

**判读：沙箱地址空间** — `Sandbox::base()` 到 `base()+size()` 是约 1TB 的保留区，`info proc mappings` 里能看到与之对应的大段映射（内核不显示名字时看 4GB 对齐的巨块），所有堆对象地址都落在其前 4GB。

**信号：字段里只有 4 字节间接指针** — `%DebugPrint` 对 `Foreign`、`AccessorInfo`、`JSArrayBuffer` 打印 `external pointer handle`，字段宽度 4，说明该指针走 ExternalPointerTable 而不是裸指针。

**判读：测试 API 可用性** — `d8 --sandbox-testing` 下 `typeof Sandbox === "object"` 且 `Sandbox.getAddressOf({})` 返回数字；没有该对象不代表没开沙箱，只代表没开测试模式。

**信号：Code 对象在 cage 外** — `Code` / `InstructionStream` 的地址落在沙箱保留区之外，`JSFunction` 里存的是 32 位 `dispatch_handle_`，调用入口要从 JSDispatchTable（过渡期是 CodePointerTable）里取。

**判读：版本与开关** — `d8 --version`、`gn args out/<dir>` 中 `v8_enable_sandbox` 与 `v8_enable_pointer_compression` 两个开关决定本文是否适用；Chromium 的 `--no-sandbox` 是进程沙箱，与 V8 内存沙箱无关。

## 核心知识点

### 1. 指针压缩与 cage 基址（isolate root）语义

沙箱开启后 V8 预留约 1TB 虚拟地址（`Sandbox::base()`/`size()`），最前面 4GB 是 pointer compression cage，堆对象、Map、elements 都在其中；cage 前后各 32GB guard region，部分平台还会把地址空间首个 4GB 保留为不可访问的 zero segment，用来缓解 Smi 与堆对象混淆。

堆内引用全部压缩成 32 位偏移：`full = cage_base + (compressed & ~1)`。x64 生成代码用 `r13` 持有 isolate root（roots 数组起点），取对象形如 `[r13 + compressed - kRootRegisterBias]`，`kRootRegisterBias` 是 roots 头文件里的编译期常量，随版本变化，不能抄死。

必须区分三个基址：`Isolate::cage_base()` 是 4GB cage 起点（4GB 对齐），`isolate_root()` 是 roots table 起点，`Sandbox::base()` 又是 1TB 保留区起点。三者混用是最常见的一类偏移错误。

Smi 的低位是 1、堆对象是 0，读写前先 `& ~1`；对 Smi 做 addrof 会得到 `value << 1` 的假地址，别当成对象去解引用。

```text
// x64 + pointer compression 下的解压
cage_base = addr & ~0xffffffffULL;   // 4GB 对齐
offset    = *(uint32_t*)field & ~1u; // 去掉低位 tag
full      = cage_base + offset;
```

只有压缩指针、没有 sandbox 的构建（早期版本或 `v8_enable_sandbox=false`），字段里仍是 32 位偏移但没有表间接，利用回到裸指针路线；`--no-pointer-compression` 构建则本文所有 handle 分析直接作废。

实用判据：拿两个对象的 `%DebugPrint` 地址做差，差值应与两个压缩指针的差一致；若差了一个固定常量，说明其中一个落在只读区或 trusted 区，不能按普通堆对象处理。

### 2. ExternalPointerTable 与间接指针访问

`ExternalPointerTable`（EPT）是 per-Isolate、位于沙箱之外的指针表，每个 entry 8 字节；沙箱里只保留 32 位 `ExternalPointerHandle`，本身不含地址。

entry 位域：bit47..0 是原生指针低 48 位，bit48 是 GC mark 位，bit55..49 是 7 位 `ExternalPointerTag`，bit63..56 留给硬件特性与指针高位。对应常量 `kExternalPointerTagShift = 49`、`kExternalPointerMarkBit = 1 << 48`、payload mask `0xff00ffffffffffff`。

handle 到索引必须先移位：`index = handle >> kExternalPointerIndexShift`。桌面默认 shift 6（26 位索引、512MB 预留、最多 64M 项），Android 7，iOS 8；照搬常见博客里的 8 会直接越界，读到别的表或空页。

加载路径 `Get(handle, tag_range)` 取出 tag 后做范围包含检查 `tag_range.Contains(tag)`，不匹配时要么返回空指针，要么触发 `SBXCHECK` 直接 abort，不会把错 tag 的原生指针交给调用方。

走 EPT 的典型字段：`Foreign::foreign_address`、`AccessorInfo` 的 getter/setter、`FunctionTemplateInfo` 回调、embedder data slot、部分 `ExternalString` 资源。判断方法就是看 `%DebugPrint` 是否把它打印成 handle。

注意 ArrayBuffer：新构建里 backing store 常用 sandboxed pointer（相对沙箱基址的偏移）表示，数据缓冲区本身就在 1TB 沙箱内，不一定经过 EPT；先看字段形态，再决定打 handle 还是打长度。而 handle 重定向之所以值钱，是因为 cage 内任意写能把任意 4 字节 handle 改成另一个表项索引，只要 tag 匹配，就能读出该表项里的原生指针，这是从 4GB 走到进程地址空间最省事的一步。

```c
uint64_t e = *(uint64_t *)(ept_base + (handle >> 6) * 8);
uint64_t tag  = (e >> 49) & 0x7f;   // 7 位类型 tag
uint64_t mark = (e >> 48) & 1;      // GC 标记位
uintptr_t ptr = e & 0xff00ffffffffffffULL; // 高 8 位 + 低 48 位
```

### 3. CodePointerTable 与 JIT 代码指针

沙箱开启后 `Code` 对象不再在字段里放裸入口地址：过渡期用 CodePointerTable（CPT），entry 同时保存 Code 对象指针与 entrypoint，调用方直接从表里取入口，省掉一次对 Code 对象的加载。

CPT 在源码注释里被明确为 TPT 的特化，并标注要并入 TPT。2024 前后的构建看 CPT，2025 之后先确认是否已切成 TPT/JDT，两代布局的偏移完全不同，混用必然崩。

现行主线是 JSDispatchTable（JDT）：`JSFunction::dispatch_handle_` 是 32 位，桌面 `kJSDispatchHandleShift = 8`（24 位索引、256MB 预留、16 字节一项），`V8_LOWER_LIMITS_MODE` 下 shift 为 12，32 位目标为 0。

JDT 每个 entry 两个 8 字节：offset 0 是 `entrypoint_`（原始机器码地址，调用时直接跳），offset 8 是 `encoded_word_`——bit63..17 存 Code 堆对象指针（47 位），bit16 是 mark，bit15..0 是 `parameter_count`。

被释放的表项会把 `entrypoint_` 高 16 位置 1（`kFreeEntryTag = 0xffff000000000000`）并塞入 freelist 索引，解引用落在非规范地址，进程直接崩。

由此可知：只改 `dispatch_handle_` 最多把一次 JS 调用重定向到另一个合法函数入口，并不产生原生代码执行；要拿 RIP 必须改 `entrypoint_`，或改 TPT 中 Code 对象的指令流，两者都需要沙箱外写能力。

CPT 的 entry 里同时有 Code 对象指针与 entrypoint，且不带 `parameter_count`：入口校验比 JDT 少一项，但表本身正在被 JDT 取代，多版本题目里先确认表存在再写偏移。

取指位置要说清楚：`entrypoint_` 才是真正被 `call` 的地址，`%DebugPrint` 打出的 Code 对象只提供元数据与去优化信息；想确认某个 handle 对应哪段代码，把 `entrypoint_` 反汇编或与 `objdump` 的符号表比对。

定位手法：gdb 里用调试符号取 `JSFunction` 的 `dispatch_handle_` 字段偏移，再顺着 `JSDispatchTable` 读 entry；脚本侧用两个不同函数的 `%DebugPrint` handle 差值确认索引步长与 shift。

### 4. Trusted Space 隔离的对象与越界后果

Trusted Space 是沙箱之外的一块堆空间，只放“被信任”的对象：字节码容器 `BytecodeArray`、JIT 代码元数据 `Code`/`InstructionStream`、`ScopeInfo`、`SharedFunctionInfo` 等。这些对象一旦被改，上层所有校验都形同虚设，所以必须搬出沙箱。

沙箱内对象用 32 位 `TrustedPointerHandle` 引用它们，经 TrustedPointerTable（TPT）间接。TPT entry 的 tag 位比 EPT 宽：bit63..49 是 tag（最多 15 位，实际用到约 8 位）、bit48 是 mark、bit47..0 是 48 位指针。

发布机制：`kUnpublishedIndirectPointerTag = 0xfc` 标记尚未初始化完成的对象，普通加载因 tag 不在允许区间而失败；初始化成功后才 Publish，失败则整组 Unpublish，避免半初始化对象暴露给沙箱内代码。

设计目的很直接：即使攻击者能在 4GB cage 里任意读写，也不能篡改字节码或指令流，否则改几条 bytecode 就等于任意执行，沙箱形同虚设。

越界后果：在 cage 内读到 trusted handle 只能改索引，读不到目标内容；`%DebugPrint` 如果打出 `[Trusted Space]`，或地址落在沙箱保留区之外，就说明这个对象不是 4GB 读写能碰的。

位置约束：trusted 对象必须分配在沙箱保留区之外，V8 用 `OutsideSandbox(addr)` 断言把这条规则钉死；debug 构建里分配落进沙箱会直接 CHECK，所以别指望在 cage 里伪造一个 trusted 对象。

空间关系：`Sandbox::Contains` 只认保留区，trusted space 的地址永远过不了这个判断；任何把 trusted 对象地址塞进 32 位沙箱指针的尝试，都会在解码或校验阶段失败。

真正的后果链：如果确实拿到了沙箱外写并改掉 `BytecodeArray` 的字节码或 `InstructionStream` 的指令，进程会在下一次解释/JIT 执行时跑攻击者字节码；这条路的门槛不在构造字节码，而在先获得沙箱外写。

题目侧线索：若补丁把某个 trusted 对象改用普通 `AllocationType` 分配，或把 `TrustedPointer` 字段改回 `Tagged`，等于直接给逃逸开口子；diff 时优先看 space 选择和 tag 参数。

### 5. 沙箱逃逸的典型原语：任意读写 → 外部指针改写

出发点固定：cage 内任意读写（最多 4GB）加 addrof。此后所有工作只有一个主题——把“沙箱内写”换成“沙箱外写”或“控制流”。

路线 A 是句柄重定向：找 4 字节 handle 字段，改成同 tag 的另一个表项；若目标表项内容可控（自己分配的大缓冲区、embedder 传入的指针），立刻得到沙箱外读写。

路线 B 是视图放大：改 `JSTypedArray` / `JSArrayBuffer` 的 byte_length、byte_offset，把视图扩到整个 1TB 沙箱内（backing store 本身就在沙箱里），能读遍沙箱内所有缓冲区与堆，但仍不算逃逸。

路线 C 是代码指针：改 `dispatch_handle_` 只在函数之间跳；要真正改执行流，需要写 JDT 的 `entrypoint_`、CPT entry 或 TPT 里的 Code 对象，前提是已经具备沙箱外写。

路线 D 是 native 对象：通过 EPT 拿到 C++ 对象指针后打 vtable、回调指针、引用计数，典型目标是 `AccessorInfo` 的 getter、`FunctionTemplateInfo` 的 callback、`ExternalString` 的资源指针。

把原语排个序：沙箱外只读 < 沙箱外读写 < 控制流。多数题只认最后一级，所以在“能读遍整个 cage”就收工，等于停在路线 B 的终点。

常见组合拳：先用路线 B 在 cage 内定位所有 backing store 与 wasm 实例，再用路线 A 把某个 handle 指向 `Foreign`，两步叠加就从“沙箱内全读”过渡到“进程内读写”。

判定逃逸成功：`info proc mappings` 中目标地址不在 1TB 沙箱区间，或 `Sandbox.Contains(addr)` 返回 false；只改到沙箱内地址一律不算。

现实约束：tag 检查是范围检查，跨 tag 重定向会返回空或 abort，优先在同类型对象之间搬运表项；坚持先读后写、写前备份表项 8 字节。

### 6. 构建开关、版本差异与现场核对

构建参数：`v8_enable_sandbox = true`（支持的 64 位配置默认开）、`v8_enable_pointer_compression = true`；要做测试再加 `v8_enable_memory_corruption_api = true`，然后 `autoninja -C out/x64.release d8`。

运行时开关：`--sandbox-testing` 在任何沙箱构建都能开；`--sandbox-fuzzing` 要求把 memory corruption API 编进去；沙箱崩溃过滤器目前只有 Linux 可用。

测试 API 形态：`Sandbox.getAddressOf(obj)` 返回对象在沙箱内的偏移，`new Sandbox.MemoryView(offset, size)` 可包成 `DataView`，于是 `new DataView(new Sandbox.MemoryView(0, 0x100000000))` 就能直接读写整个 4GB cage。

版本差异清单：EPT shift 桌面 6 / Android 7 / iOS 8；JDT shift 8 / lower-limits 12 / 32 位 0；CPT 正在并入 TPT。“Code 里能读到裸 entrypoint”和“只能经表访问”是两代布局，别用一套偏移打两个版本。

取偏移的推荐顺序：先用调试符号（`p &v8::internal::JSFunction::dispatch_handle_`）拿字段偏移，再用 `%DebugPrint` 验证，最后才写死在脚本里；release 构建没有符号时，用相邻字段的已知偏移做锚点反推。

测试模式的两个坑：`--sandbox-testing` 会安装崩溃过滤器，把沙箱内崩溃判成无害并以 0 退出，脚本看似成功其实什么都没做；另外它只负责把越界访问判成违规，不保证你的写真的落到了目标地址。

现场核对顺序：`d8 --version` 与 `%DebugPrint` 确认沙箱 → `gn args` 或 `strings d8` 确认表版本 → 用调试符号和源码头文件取偏移，最后才写脚本。

常见误判：把 Chromium 的 `--no-sandbox` 当成 V8 内存沙箱开关；把 `--no-pointer-compression` 的构建按本文分析；把 sandboxed pointer 当成 EPT handle。

## 攻击链与解题流程

### Step 1：确认沙箱形态与地址空间边界

**目的**：判断目标是否同时开启 pointer compression 与 sandbox、测试 API 是否可用，并取到 cage 与 sandbox 的边界。
**命令**：`d8 --allow-natives-syntax --sandbox-testing -e 'print(Sandbox.getAddressOf({}))'`；`%DebugPrint({})` 看 cage base；`gdb -p <pid> -ex "info proc mappings"` 找 4GB 对齐的 cage 与 1TB 级保留区。
**失败分支**：报 `Sandbox is not defined` 说明没开测试模式或没编 memory corruption API，退回 `%DebugPrint` 加自建 addrof；地址只有 32 位却没有沙箱段，说明是纯压缩指针构建，转常规 V8 卡。

### Step 2：在 cage 内建立稳定的任意读写

**目的**：拿到 4GB 内的读写与对象地址，作为后续定位表项、校准偏移的底座。
**命令**：用题目漏洞做 addrof/fakeobj，或直接 `let m = new DataView(new Sandbox.MemoryView(0, 0x100000000))`；校验读回的 `obj` map 指针低 32 位等于 `%DebugPrint` 打印的 map 地址。
**失败分支**：读写偏移差一个固定值说明 cage base 估错，用两个对象地址差校准；访问立刻 `Check failed` 说明目标在 Trusted Space，换对象再试。

### Step 3：枚举可重定向的 handle 与表项

**目的**：找出能跨出沙箱的 4 字节间接指针字段，并确认对应表的 entry 布局。
**命令**：`%DebugPrint` 抓 `external pointer handle` 与 `dispatch handle`；批量分配 `ArrayBuffer`、`Foreign`、`WebAssembly.Instance` 观察 handle 增长；gdb 里 `x/8gx <table_base + idx*8>` 核对 tag、mark、payload 三段。
**失败分支**：handle 低位非 0 且移位后越界说明 shift 猜错（桌面是 6）；改完 handle 首次使用即 abort 说明 tag 不匹配，改指向同 tag 表项。

### Step 4：用重定向换取沙箱外读写

**目的**：从 4GB 沙箱内升级到进程地址空间，拿到稳定的原生读（再谈写）。
**命令**：把目标字段的 handle 指向内容已知的表项（例如自己分配的大缓冲区对应的 `Foreign`），再用 `DataView` 读回其中的指针值；逐页扩大读取范围确认可读性。
**失败分支**：表项里是 sandboxed pointer 而非原生指针，改用真正走 EPT 的字段；读回全 0 说明该 tag 的加载路径返回了空，检查 tag 位与 tag_range。

### Step 5：改写代码指针或 native 回调拿控制流

**目的**：覆盖 JDT 的 `entrypoint_`、TPT 中的 Code 指针或 native 回调，跳到 shellcode 或 ROP。
**命令**：先泄露出表基址（从 `Isolate` 结构偏移或调试符号 `JSDispatchTable` 取），再写 `entrypoint_`；或把 shellcode 放进可写 wasm 内存后改指针指向它。
**失败分支**：W^X 拒绝写代码页就改打数据指针或 vtable；写入后 `CHECK failed` 说明 mark 位或 `parameter_count` 被校验，保留原值只改入口再试。

## 常见变体与绕过

同一份源码在不同构建下形态差别很大，先按下面几条判断自己面对的是哪一种，再决定值不值得动表操作。

1. 只开指针压缩、不开沙箱 → 字段里是裸指针加 32 位偏移，没有 EPT/TPT/JDT。
    应对：按常规 V8 路线打，先用 `gn args` 确认 `v8_enable_sandbox` 为 false，别浪费时间找 handle。
2. 沙箱开但没编测试 API → `Sandbox` 未定义、`%DebugPrint` 仍在。
    应对：用自建 addrof/fakeobj 配合 `%DebugPrint`，不要把“没有 Sandbox”当成环境坏了。
3. 只泄露到 32 位地址 → 高 32 位未知，handle 与普通偏移容易混。
    应对：用两个对象的差值反推 cage base，再谈 handle 重定向与跨表搬运。
4. EPT 的 tag 是范围检查 → 跨 tag 重定向得到空指针或直接 abort。
    应对：只在同 tag 表项之间搬运，动手前先读出 tag 位确认类型。
5. 已切 JDT 的构建 → `dispatch_handle_` 取代了 `code_entry_point` 一类旧字段。
    应对：按 JDT entry 的两个 8 字节解析，先找 `entrypoint_` 再找 `encoded_word_`。
6. Android 或 32 位目标 → shift 全部不同（EPT 为 7，32 位 JDT 为 0）。
    应对：先从构建宏或源码常量确认 shift，再换算索引与表大小。
7. 题目补丁落在表操作上 → 被放宽的 tag 检查与 `SBXCHECK` 就是逃逸口。
    应对：diff `Get`/`Set` 的 tag 参数与发布/取消发布逻辑，优先找被删掉的检查。
8. 浏览器多进程场景 → renderer 内逃逸之后还有 Chromium 的进程沙箱。
    应对：把 IPC 与系统调用面单独排一张图，别把 V8 逃逸当成终点。

## 工具与脚本模板

先按环境、地址、表布局三类把现场钉死，每条输出都存盘；换版本时偏移对照全靠这些记录。

- 环境与构建
    - `d8 --sandbox-testing --allow-natives-syntax`：开启测试 API 与 `%` 内建，最省事的入口，任何沙箱构建都能用。
    - `gn args out/x64.release`：核对 `v8_enable_sandbox`、`v8_enable_pointer_compression`、`v8_enable_memory_corruption_api` 三个开关。
    - `autoninja -C out/x64.release d8`：重建带符号的 d8，方便用调试符号取字段偏移。
- 地址与表布局
    - `%DebugPrint` / `%SystemBreak`：打印对象地址、space 归属与 handle 字段，配 gdb 断点用。
    - `Sandbox.getAddressOf`：取对象在沙箱内的偏移，用来校准自建 addrof。
    - `Sandbox.MemoryView` + `DataView`：直接读写 4GB cage，适合验证表项布局与扫描 handle。
    - `gdb` + `info proc mappings`：确认 4GB cage、1TB 保留区与两侧 guard region。
    - `nm -C d8 | grep -i -E "Sandbox|PointerTable"`：定位 Sandbox 与各表的符号，取表基址。
    - `x/8gx <table_base>`：手工解析 EPT/JDT entry 的 tag、mark、payload 三段。
- 验证与对照
    - `objdump -d --start-address=<entrypoint>`：核对 JDT entrypoint 指向的真实代码。
    - pwntools 的 `p32/p64` 小脚本：封装 handle 读写与偏移扫描，避免手算移位。
    - `--sandbox-fuzzing` 加崩溃过滤器：批量跑越界访问，确认哪些写被判成违规。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 写入 handle 后首次访问 abort | tag 不在期望范围，触发 `SBXCHECK` | 改指向同 tag 表项，先读 tag 位确认类型 |
| 地址算到 4GB 外却读不到 | 压缩指针只存低 32 位，解引用被基址钳制 | 先求 cage base，再区分 sandboxed pointer 与原生指针 |
| 两对象地址差恒定但绝对值错 | cage base 未知或 root bias 抄错 | 用对象差值校准，不硬编码常量 |
| 读 Code 或 BytecodeArray 直接崩 | 对象在 Trusted Space，只能经 TPT 访问 | 先拿沙箱外读，或改打 trusted handle |
| 换版本后偏移全错 | EPT/JDT shift 与表布局随版本变化 | 用 `%DebugPrint` 加源码头文件现场核对 |
| 覆盖后进程 CHECK 退出 | mark 位或 `parameter_count` 不一致 | 保留原值，只改 entrypoint 或指针负载 |

验证要点：同一个对象用 `Sandbox.getAddressOf` 与 `%DebugPrint` 双通道取值，必须一致。

验证要点：每次 handle 重定向前后 dump 表项 8 字节，确认 tag、mark、payload 三段没有意外改动。

验证要点：写沙箱外地址前先只读探测并备份原值，写后立刻回读校验。

验证要点：用 `info proc mappings` 确认目标地址不在 1TB 沙箱区间内，才算真正逃逸。

验证要点：跨版本复现前先记录 `d8 --version` 与三个 GN 开关的取值，本文的偏移只对同一组构建有效。

## 进阶方向

- 从 EPT 同 tag 重定向升级到 TPT/JDT 的 tag 混淆与句柄复用。
- 研究 sandboxed pointer 的编码位数、空值表示与越界判定，寻找绕过 `Contains` 的路径。
- 结合 wasm memory cage 与可写代码页，做 shellcode 落点与入口改写。
- 用 `--sandbox-fuzzing` 与沙箱崩溃过滤器搭建自动化验证流程。
- 跟踪 CPT 并入 TPT 的过渡期差异，整理两代构建的偏移对照表。
- 研究沙箱之外的消费者：浏览器进程如何信任来自沙箱的数据，把边界推到 IPC。
- 复现公开的沙箱逃逸题，从补丁 diff 反推被放宽的表检查。
- 在 TPT 发布/取消发布的时间窗内构造竞态，看能否拿到未初始化对象的有效句柄。

## 参考来源

- V8 官方博客 “The V8 Sandbox”：威胁模型、设计目标与可测试性。
- V8 仓库 `src/sandbox/` 下的 README 与设计文档：Sandbox 地址空间、Sandboxed Pointers、External Pointer Table、Code Pointer Sandboxing、Trusted Space。
- V8 源码 `include/v8-internal.h`：句柄移位、tag 与 mark 位常量。
- V8 源码 `src/sandbox/` 中的表实现：ExternalPointerTable、TrustedPointerTable、JSDispatchTable、TaggedPayload。
- V8 源码 `src/objects/` 中的对象定义（JSArrayBuffer、JSFunction、BytecodeArray）：确认哪些字段是 handle、哪些是 sandboxed pointer。
- Chrome 安全团队关于 V8 内存沙箱的公开设计说明与版本发布记录。
