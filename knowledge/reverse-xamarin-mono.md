---
title: "CTF Reverse - Xamarin/Mono：AOT 镜像与托管的混合分析"
categories: ["reverse"]
topics:
  - "APK/IPA 里 assemblies.blob 与 libmonodroid.so 的分工"
  - "托管 DLL 的提取、加密与运行时解密"
  - "Mono AOT（libaot-*.so）与 JIT trampoline"
  - "IL 与机器码的对应：如何找回方法边界"
  - "dllstore、typemap 与注册的 native 方法"
signals:
  - "lib 目录含 libmonodroid.so / libmonosgen-2.0.so"
  - "APK 含 assemblies.blob 或 Unknown/ 下的 .dll"
  - "字符串出现 'mono_' 或 'Xamarin'"
  - "assemblies.blob 首 4 字节为 58 41 42 41（0x41424158，XABA）"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Xamarin/Mono：AOT 镜像与托管的混合分析

> **适用版本**：Xamarin.Android 8–13（Mono 6.x）、.NET for Android 8–10（MonoVM 与 CoreCLR 两套存储）、Mono AOT 文件格式 3–4、pyxamstore 0.x、Frida 16–17
> **最后更新**：2026-12-10
> **覆盖**：装配体容器与 native 库的分工、blob 与 XALZ 提取、libaot 镜像布局、PLT/GOT 与 JIT trampoline、IL 与机器码的方法边界、typemap 与 native 注册、混合调试与验证
> **参考**：dotnet/android 的 Assembly Stores 与 Apk Shared Libraries 两篇 project-docs、Mono AOT 编译文档、pyxamstore 与 xamarout、frida-mono-api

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

先分层再动手：托管代码在哪、有没有 AOT、运行时是 MonoVM 还是 CoreCLR。三件事里判错两件，后面的提取与 hook 全是白工。

**信号：`lib/<abi>/libmonodroid.so` 与 `libmonosgen-2.0.so` 并存。**
前者是 Xamarin.Android 的胶水层（JNI 桥、装配体加载、AOT 模块注册、typemap 初始化），后者是 Mono 运行时本体（SGen 分代 GC）；只有后者往往意味着别的 Mono 嵌入方案或残留库。

**判读：`assemblies.blob` 与 `assemblies.manifest` 成对出现，位置在 `assemblies/` 或 `unknown/assemblies/`。**
这是打包后的装配体容器，一个 blob 里躺着几十上百个 DLL，别再去找散落的 .dll，也别把 blob 当单个程序集直接喂给 dnSpy。

**信号：`lib/<abi>/libaot-<程序集名>.dll.so`，例如 `libaot-mscorlib.dll.so`。**
出现即说明部分方法已 AOT 编译；此时只改托管 IL 常常不生效，必须回到 native 代码或运行时 hook。

**判读：`libcoreclr.so`、`libassembly-store.so`、`libassemblies.<abi>.blob.so`。**
这是 .NET 9/10 的 CoreCLR 打包：装配体塞在 ELF 的 `payload` 段，导出 `_assembly_store`，store 版本是 4 而不是 MonoVM 的 3。

**信号：`strings -a` 命中 `mono_`、`monodroid_`、`Xamarin`、`typemap`。**
命中即可套 frida-mono-api 的 `Mono.enumerateLoadedImages()` / `Mono.intercept()`，比盲猜 JNI 调用快得多。

**判读：`libxamarin-app.so` 里能捞出大量以 `Lcom/` 开头的字符串。**
说明是新模板，typemap 已从 `libmonodroid.so` 迁到这个库；先反查 Java 类名，比从托管代码倒推快一个数量级。

**判读：blob 头第 2 个 uint32 的低位是 3 还是 4。**
3 是 MonoVM 布局，4 是 CoreCLR 布局；该字段的高位还夹着 ABI 编码（bit31 表示 64 位），解析前先按位掩掉再当版本用。

## 核心知识点

### 1. 分工：assemblies.blob 是数据，libmonodroid.so 是入口

托管代码不按 DLL 落地，而是压成一个装配体容器；native 侧只负责把容器交给 Mono。两边分开看，路线才定得下来。

- `assemblies/assemblies.blob`：装配体容器，头 20 字节是 5 个 uint32（magic `0x41424158`、版本、条目数、索引条目数、索引字节数）。
- `assemblies/assemblies.manifest`：旧版配套清单，pyxamstore 用它对条目名做校验。
- `lib/<abi>/libmonodroid.so`：JNI 桥（ACW/MCW）、装配体加载、AOT 注册、typemap 初始化，导出符号带 `monodroid_` 前缀。
- `lib/<abi>/libmonosgen-2.0.so`：Mono 运行时（SGen 分代 GC），`mono_image_open_from_data_with_name`、`mono_aot_get_method`、`mono_compile_method` 都在这里。
- `libaot-<程序集>.dll.so`：按程序集切分的 AOT 镜像，注册符号为 `mono_aot_module_<程序集名>_info`。
- 启动链：Java 侧 `MonoRuntimeProvider` 拉起 runtime → dlopen `libmonosgen-2.0.so` → 挂上 store → 逐个 dlopen AOT 镜像并 `mono_aot_register_module` → 首次调用走 PLT 落到本机代码。
- 版本分水岭：Xamarin.Android 8–12 是 Mono 6.x + store v3；.NET 9 起 CoreCLR 走 store v4，包在 ELF 的 loadable `payload` 段，运行时用 `dlopen` + `dlsym("_assembly_store")` 取。
- 加载入口在 `JNI_OnLoad`：`libmonodroid.so` 由此初始化 Mono 与 store，早于任何 Java 业务类，Frida 必须晚于它注入。
- iOS 侧没有 `lib/` 这层：装配体在 `assemblies/` 或 `resources/assemblies`，AOT 数据是 `*.aotdata.*`，托管 DLL 的方法体常是空壳。

判据：有 `libmonodroid.so` 却无 `libmonosgen-2.0.so`，多半只剩胶水层的壳；反过来则可能是 Unity 的 Mono 后端，容器名不一定叫 assemblies.blob。

### 2. 托管 DLL 的提取：先认容器，再认压缩

提取失败九成是把“按字节切 PE”当成了通用解。正确顺序是解容器 → 逐条判 PE/XALZ → 再反编译。

- store 布局：`[HEADER 20B]` → `[INDEX index_entry_count × 9B]` → `[DESCRIPTORS entry_count × 28B]` → `[NAMES]` → `[DATA]`，小端、紧密排列。
- 索引项 9 字节：CRC32(name) + descriptor_index + ignore 标志；descriptor 是 7 个 uint32：mapping_index、data_offset/data_size、debug 与 config 各一对。
- 按 `data_offset`/`data_size` 切出条目，先 `file` 一遍：正常结果是 `PE32 executable`、开头 `MZ`，再交给 ILSpy 或 dnSpyEx。
- 前 4 字节为 `XALZ` 说明仍被压缩：偏移 8–12 是解压后大小（小端 uint32），12 起是 LZ4 block 流，`lz4.block.decompress` 一把过。
- 运行时解密点：`mono_image_open_from_data_with_name(data, len, need_copy, status, refonly, name)` 拿到的已是明文镜像，hook 它比逆解压器省事。
- Fast Deployment 调试包：APK 里根本没有 blob，DLL 被同步到设备 `/data/data/<pkg>/files/.__override__/`，直接 adb pull 该目录。
- 名字来源：NAMES 段是 `uint32 长度 + UTF-8 字节`，想要可读文件名就自己按顺序拼，别指望 blob 里有目录结构。
- `name_hash` 是程序集文件名的 CRC32（含 `.dll` 后缀），改包后必须重算，否则运行期按名查找直接落空。
- `data_offset` 以文件头为基准而不是数据区起点；`data_size=0` 表示该条目被裁剪（trim），对应类型在运行期才会被加载。
- 手工重建顺序是「先写 NAMES → 回填 descriptor → 重算索引 hash」，顺序反了偏移会整体错位，表现为解出一堆乱码 PE。

改包前先做一次完整性检查：同一 APK 里 store 的 `entry_count` 应与 `assemblies.manifest` 的条目数一致，不一致说明有 split APK 或自定义打包。

### 3. AOT 镜像：每个程序集一个 libaot-*.so

AOT 不是把整个 APK 转成 native，而是“每个程序集生成一个 ELF 镜像”，托管 DLL 仍在 store 里——两边并存是理解一切的前提。

- 命名：`libaot-<程序集文件名>.so`；Mono.Android 是 `libaot-Mono.Android.dll.so`，系统库是 `libaot-mscorlib.dll.so`。
- 每个镜像导出一个注册符号 `mono_aot_module_<程序集名>_info`，指向 `MonoAotFileInfo`；同时导出 `mono_aot_file_info` 便于嵌入方按名字取。
- `MonoAotFileInfo` 可作锚点：`version`（AOT 格式版本）、`assembly_guid`（必须与 DLL 的 GUID 一致才加载）、`methods`（代码数组）、`blob`（数据大块）、`class_info`、`plt`、`image_table`。
- 数据不散落：blob 内靠 `method_info_offsets`、`ex_info_offsets`、`got_info_offsets`、`class_name_table` 这类偏移表定位，编译期用差分编码压过。
- 方法两类：普通方法按 MethodDef 行号索引；泛型实例化、wrapper、trampoline 属于 extra methods，索引由编译器自编。
- 代码是 PIC，靠 GOT 间接访问运行时结构，所以反汇编里大量 `ldr xN, [xM, #off]` 后接 `blr` 的形态，不要误判成虚函数表。

```bash
readelf -sW lib/arm64-v8a/libaot-Mono.Android.dll.so | grep -E 'mono_aot_module|mono_aot_file_info'
readelf -x .data lib/arm64-v8a/libaot-Mono.Android.dll.so | head -n 8
```

strip 过的镜像符号会消失，此时用 `strings -a libaot-*.so | grep -F 'Mono.Android'` 找程序集名，再从 `.data` 里按 `MonoAotFileInfo` 的前几个字段回溯。

### 4. JIT trampoline 与 PLT/GOT：AOT 与 JIT 的接缝

Android 允许 JIT，所以 AOT 常是“能编的编、编不了的 JIT”，接缝处的 trampoline 是动态分析的富矿。

- PLT 条目只做一件事：跳一次对应的 GOT 槽；槽初值指向 trampoline，runtime 解析后把槽改写成目标本机地址。
- 跨程序集调用、同程序集但带 GOT 依赖的调用走 PLT；其余情况直接 `bl` 到目标代码，没有跳板。
- AOT 可用时调用 `mono_aot_get_method` 取码；未 AOT 的方法走 `mono_compile_method` 现场 JIT 后回填。
- hook 这两个函数即可列出“哪些方法实际被 JIT 了”，这批方法的 IL 一定还在起作用，改 IL 会生效。
- 泛型与虚调用另有 rgctx lazy fetch 一类 trampoline，反汇编里表现为短跳板紧跟数据字，容易被当成垃圾代码。
- 全 AOT 平台（iOS 强制无 JIT）上 IL 方法体是空壳，逻辑只在 native；此时 hook trampoline 收益极低，直接读 AOT 代码。
- 判断某方法是否有 AOT 代码：`nm -D libaot-*.so` 有镜像只是必要条件，还要过 `assembly_guid` 与 `version` 两道校验。
- 懒解析：GOT 槽首次调用前仍指向 trampoline，别一见跳板就断定“这个方法没 AOT”。
- `mono_aot_get_method` 返回非空不代表成功：err 非空时拿到的是抛 `ExecutionEngineException` 的桩代码，不看 err 会一路逆到死胡同。
- ARM64 的 PLT 常见 16 字节三指令 `adrp` + `ldr` + `br`；x86_64 是 `jmp *GOT(%rip)`，识别形态比记地址可靠。

接缝的实用价值：在 trampoline 上断点，能一次抓到“首次被调用的方法”，比在业务函数上盲猜断点快。

### 5. 找回方法边界：从 IL token 到 native 地址

目标是把反编译出来的 C# 方法和 libaot 里的一段机器码对上号；对不上就只能盲逆几十万行。

- 正向：`MonoMethod*` 传给 `mono_aot_get_method(domain, method, &err)`，返回值就是入口地址；hook 时配合 `mono_method_get_name` 建表。
- 静态：从 `mono_aot_module_*_info` 出发读 `MonoAotFileInfo`，按 MethodDef 行号索引 `methods` 数组取入口；相邻两个入口的差值就是方法体长度上界。
- 对齐 IL：`ex_info` 存着 IL offset ↔ native offset 的映射与 try/catch 区间，用它能确认“这段 native 对应 CheckFlag 的哪个分支”。
- 起止点校验：方法入口必是 `stp x29, x30, [sp, #-N]!` 一类的序言，结尾常见 `ldp x29, x30, [sp], #N` + `ret`；夹杂 tail call 时以 `ex_info` 为准。
- 名字：`class_name_table` 与 `class_info` 保留类型名，`strings -a libaot-*.so | grep 'CheckFlag'` 常能直接命中。
- 工具化：XamarinDumper 这类工具做的就是“托管方法 → native 地址”映射表；没有工具时用下面的 hook 十分钟也能建出同样一张表。

```javascript
const mono = require('frida-mono-api');
Mono.ensureInitialized();
const fn = Module.getExportByName('libmonosgen-2.0.so', 'mono_aot_get_method');
Interceptor.attach(fn, {
  onLeave(ret) { if (ret && !ret.isNull()) console.log('AOT code ->', ret); }
});
```

### 6. dllstore、typemap 与注册的 native 方法

三个常被混为一谈的东西：装配体怎么存（dllstore / store）、类型怎么对（typemap）、Java 怎么调到 C#（注册）。

- dllstore：运行期把 store mmap 进来，按 CRC32(name) 在索引里查，命中后按 descriptor 切镜像交给 `mono_image_open_from_data_with_name`；hash 冲突要逐个比名字。
- 改包必重建索引：手工改 DLL 后若不重算 hash 与偏移（pyxamstore 的 pack 步骤），运行时会查不到程序集，表现为启动即崩而不是校验失败。
- typemap：Java 类型名（`Lcom/foo/Bar;`）与托管类型（`Namespace.Foo.Bar`）的双向表，表项形如 from/to 字符串指针加 from_len；`TypeManager` 靠它把 `FindClass` 结果翻成 managed Type。
- 落地位置：新版在应用侧原生库 `libxamarin-app.so`（typemap 与预生成的 marshal methods 都在里面），旧版编进 `libmonodroid.so`。
- 反查套路：`strings -a lib/<abi>/libxamarin-app.so | grep -F 'Lcom/'` 拿到原始类名，混淆过的托管名再靠 typemap 配对回去。
- native 注册：Java 侧 `native` 声明经 `[Register("com/foo/Bar","Lcom/foo/Bar;","...")]` 绑到托管方法，运行期由 `RegisterNativeMembers`（新版是 marshal methods 表）交给 ART 的 `RegisterNatives`。
- 另一条链路是 `DllImport`（P/Invoke、`mono_add_internal_call`），别把 JNI 注册和它混着找，符号与调用约定完全不同。
- typemap 缺项时运行时不崩，而是退回复射解析 `[Register]` 特性：结果一致但更慢，日志里会出现 typemap 未命中的告警。
- marshal methods 表按 (类型, 方法) 预生成 JNI 签名，跳过运行期 `GetMethodID`；表在 `libxamarin-app.so` 的只读段，改签名的补丁要连它一起改。
- `mono_add_internal_call` 的注册名是 `Namespace.Type::Method` 字符串，`strings` 搜 `::` 比搜方法名更快命中。

取证时先盯 typemap：它保留了混淆器不会改的原始类名，是恢复调用图的起点。

## 攻击链与解题流程

顺序不可跳：先静态分层，再静动结合定位，最后动态验证。每步都留产物（切出的 DLL、方法地址表、dump 的明文镜像），后一步卡住时能立刻回退，而不是从零重做。

### Step 1：分层与指纹

**目的**：确定运行时（MonoVM 还是 CoreCLR）、托管容器位置、AOT 覆盖范围，避免选错工具链。
**命令**：`unzip -l app.apk | grep -E 'assemblies|libaot-|libmono|libcoreclr|libxamarin-app|payload'`
**失败分支**：只有 `classes.dex` 没有 `lib/`，不是 Xamarin 目标；有 `libcoreclr.so` 无 blob，改走 `llvm-objcopy --dump-section=payload=payload.bin`。

### Step 2：拆出托管程序集

**目的**：把 store 变成可反编译的 DLL，并确认是否被 XALZ 二次压缩。
**命令**：`pyxamstore unpack -d app/assemblies/`，逐条 `file` 后对 XALZ 条目跑 `lz4.block.decompress`。
**失败分支**：unpack 报 hash 或版本不符，换 `pymauistore` / `mauidll`；切出文件不是 MZ，先判前 4 字节再判压缩头。

### Step 3：托管层定位校验逻辑

**目的**：在 IL 层找到 flag 校验、字符串解密、比较函数的调用点。
**命令**：`ilspycmd out/*.dll -o src/` 或 dnSpyEx 打开，配合 `strings -a out/*.dll | grep -i 'flag|ctf'`。
**失败分支**：方法体只剩 `throw null` 或空壳，说明已被 AOT 或裁剪，直接转 Step 4。

### Step 4：AOT 对齐与 native 定位

**目的**：确认目标方法在 libaot 里有真实代码，并拿到 native 入口。
**命令**：`readelf -sW lib/arm64-v8a/libaot-<asm>.dll.so | grep mono_aot_module`，再用 Frida attach `mono_aot_get_method` 打印返回值。
**失败分支**：符号被 strip，改用 `strings` 找程序集名再从 `.data` 回溯；无任何 AOT 镜像，转 hook `mono_compile_method` 抓 JIT。

### Step 5：动态验证与取 flag

**目的**：在运行时确认分支走向，拿到明文或直接绕过校验。
**命令**：`frida -U -f <pkg> -l hook.js --no-pause`，hook `mono_image_open_from_data_with_name` 与目标方法入口。
**失败分支**：early spawn 抓不到 Mono 模块，改 attach 已启动进程或用 `Mono.ensureInitialized()` 延迟；遇反调试先跑 xamarin-antiroot 一类脚本。

## 常见变体与绕过

1. **`libassemblies.<abi>.blob.so` 包 payload**：新版不再有裸 blob → 先 `llvm-objcopy --dump-section=payload=payload.bin`，且不要对这类 .so 跑 strip。
2. **CoreCLR store v4**：`_assembly_store` 是导出符号 → 用 `dlsym` 定位，别硬扫 ZIP 或按 v3 字段解析。
3. **XALZ 全量压缩**：切出来打不开 → 判前 4 字节，用 8–12 偏移的大小做 LZ4 解压。
4. **iOS 全 AOT**：DLL 里方法体为空、只有 `*.aotdata.*` → 改 DLL 无效，转 native patch 或 hook 空壳入口。
5. **NativeAOT / 混合新模板**：没有 mono 库 → 按纯 native 逆向，别套 frida-mono-api。
6. **Fast Deployment 调试包**：APK 里没有 blob → 去 `/data/data/<pkg>/files/.__override__/` 拉 DLL。
7. **自定义或加密 store**：魔数不是 XABA → 在 `mono_image_open_from_data_with_name` 断点 dump 明文镜像。
8. **Split APK / AAB**：base.apk 里找不到 store → 从同组 `config.<abi>.apk` 里取完整 ABI 分片。
9. **store 加密 + AOT 双层**：切出的条目全是密文 → 先在 `mono_image_open_from_data_with_name` 落盘明文，再拿明文去对齐 libaot。
10. **多进程应用**：业务逻辑在 `:remote` 进程 → `frida -U -f <pkg>` 后用 `Process.enumerateThreads()` 确认 pid，别 hook 到主进程空转。

## 工具与脚本模板

    - `pyxamstore`：解析并重建旧版 AssemblyStore blob，`unpack` / `pack` 双向。
    - `pymauistore` / `mauidll`：MAUI 9+ 的 ELF payload 提取、XABA 解析、XALZ 解压一条龙。
    - `xamarout`：PyPI 包，XALZ 压缩程序集的批量解压。
    - `ILSpy` / `dnSpyEx` / `ilspycmd`：托管 DLL 反编译、IL 编辑、改完重签。
    - `llvm-objcopy` / `llvm-readelf`：dump `payload` 段、看节表与动态符号。
    - `readelf` / `nm`：确认 `mono_aot_module_*_info` 与镜像导出。
    - `frida-mono-api`：`Mono.enumerateLoadedImages()`、`Mono.classFromName()`、`Mono.intercept()`。
    - `Fridax` / `frida-xamarin-unpin`：运行时改托管字节码、绕 SSL pinning 与 root 检测。
    - `XamAsmUnZ` / `xamarin-decompress`：APK 内压缩程序集还原。
    - `XamarinDumper`：静态建立“托管方法 → native 地址”映射表。
    - `apktool` / `zip`：拆包回包，改完必须重签；回包时保持 store 原始字节不变，别让它被二次压缩。

```python
import struct, lz4.block
d = open('assemblies.blob', 'rb').read()
magic, ver, n, idx_n, idx_sz = struct.unpack_from('<5I', d, 0)
assert magic == 0x41424158, 'not XABA'
off = 20 + idx_sz
for i in range(n):
    m, doff, dsz = struct.unpack_from('<3I', d, off + i * 28)
    raw = d[doff:doff + dsz]
    if raw[:4] == b'XALZ':
        raw = lz4.block.decompress(raw[12:], uncompressed_size=struct.unpack_from('<I', raw, 8)[0])
    open('out/%05d.dll' % i, 'wb').write(raw)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| APK 里找不到任何 .dll | 装配体进了 ELF payload 段，或用了 Fast Deployment | 看 `lib/` 下有无 `libassemblies*.blob.so`；调试包去设备 `.__override__` 拉 |
| blob 解析出 0 条 | 魔数不是 XABA，可能是自定义或加密 store | 在 `mono_image_open_from_data_with_name` 断点 dump 明文 |
| 切出的文件 ILSpy 打不开 | 仍是 XALZ 压缩流 | 判前 4 字节，按 8–12 偏移的大小解 LZ4 |
| 改了 DLL 逻辑没变化 | 目标方法已被 AOT 编译 | 转 native patch 或 hook，改 IL 只影响未 AOT 的部分 |
| Frida 找不到 mono 模块 | early spawn 时 runtime 尚未加载 | attach 已启动进程，或延迟到 `Mono.ensureInitialized()` |
| AOT 镜像被拒加载 | `assembly_guid` 与 DLL 不一致 | 重打包时保持程序集字节一致，或 patch GUID 校验 |

验证要点：

- 每个提取物都用 `file` 与 `readelf` 交叉验证，PE 头必须是 `MZ`，否则回到解容器那一步。
- AOT 是否生效以运行时为准：hook `mono_aot_get_method`，看目标方法是否命中。
- 改包后必须重建 store 索引并重签名，否则失败点在加载而不是校验。
- 记录 blob 偏移、方法 RVA、GUID 等中间产物，便于复现与二次对齐。
- iOS 全 AOT 目标改 DLL 后，务必确认对应的 `*.aotdata.*` 是否同步更新。

## 进阶方向

- 用 `class_info` 与 `class_name_table` 复原类型布局，做成 IDA/Ghidra 的类型库。
- 基于 `ex_info` 的 IL↔native 映射做半自动反混淆与符号回填。
- 解析 marshal methods 表，直接生成 Java → 托管的调用图。
- 研究 CoreCLR store v4 的 payload 布局与 `_assembly_store` 解析细节。
- 总结 extra methods 的编号规律，覆盖泛型实例化与 wrapper。
- 托管层 anti-tamper：GUID、store 哈希、程序集完整性校验的绕过手法。
- 与 IL2CPP 对比：IL 是否保留决定了改包策略，混课题时先判这条。
- 用 AOT 镜像里的 `image_table` 反查程序集依赖，画出真实的加载顺序图。
- 收集不同版本样本，按 magic 与 version 组合做 store 格式指纹库。

## 参考来源

- dotnet/android 仓库文档：Assembly Stores，store 头、索引、descriptor 的权威定义
- dotnet/android 仓库文档：Shared libraries in .NET for Android applications，payload 段与 `_assembly_store`
- Mono 官方文档：Ahead of Time Compilation，AOT File Format、GOT 与 PLT 章节
- pyxamstore 项目：旧版 AssemblyStore blob 的解析与重建
- xamarout 与 pymauistore：XALZ 解压、MAUI 9+ payload 提取
- HackTricks 移动端手册的 Xamarin Apps 章节；frida-mono-api 与 Fridax 项目
- Mono 源码 `aot-runtime.c` 与 `aot-compiler.c`：模块注册符号与 trampoline 的实际实现
- Frida 官方文档的 early instrumentation 一节：spawn 时机与模块定位
