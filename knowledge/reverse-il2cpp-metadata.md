---
title: "CTF Reverse - Unity IL2CPP 与 global-metadata"
categories: ["reverse"]
topics:
  - "global-metadata.dat 头部与类型/方法表"
  - "CodeRegistration 与方法地址映射"
  - "Il2CppDumper 流程与符号恢复"
  - "加密 metadata 的运行时 dump"
  - "Unity 版本差异与对象布局陷阱"
signals:
  - "`global-metadata.dat` 前 4 字节为 `AF 1B B1 FA`（小端 `0xFAB11BAF`）"
  - "目录中存在 `GameAssembly.dll`（Windows）或 `lib/arm64-v8a/libil2cpp.so`（Android）"
  - "`strings` 命中 `il2cpp`、`global-metadata.dat`、`il2cpp_init`、`MetadataLoader`"
  - "APK 内路径 `assets/bin/Data/Managed/Metadata/global-metadata.dat`；PC 路径 `*_Data/il2cpp_data/Metadata/global-metadata.dat`"
  - "`libil2cpp.so` 导出 `il2cpp_init`、`il2cpp_domain_get`、`il2cpp_class_from_name`"
  - "`dump.cs` 中出现 `// RVA: 0x... Offset: 0x...` 形式的方法注释"
  - "`strings` 命中 `Assembly-CSharp.dll`、`UnityEngine.CoreModule`、`mscorlib.dll`"
  - "资源目录同时存在 `globalgamemanagers`、`data.unity3d`、`unity default resources`"
load_when: "样本是 Unity 游戏或应用、存在 `libil2cpp.so`/`GameAssembly.dll` 与 metadata 文件，需要恢复类型与方法、定位 flag 校验逻辑、或 metadata 被加密需要运行时 dump 时加载本文"
---

# CTF Reverse - Unity IL2CPP 与 global-metadata

> **适用版本**：Unity 2018.4–Unity 6（metadata v24.x/v27.x/v29.x/v31.x）；Il2CppDumper 2.x 对 v24 最稳，v29+ 建议配 Cpp2IL
> **最后更新**：2026-12-13
> **覆盖**：metadata 结构、CodeRegistration 映射、Il2CppDumper 输出解读、Ghidra 符号恢复、加密 metadata 绕过
> **参考**：Perfare/Il2CppDumper、djkaty/Il2CppInspector、SamboyCoding/Cpp2IL、Unity IL2CPP 文档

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

Unity 的托管层被 IL2CPP 转成 C++ 再编译成原生库，所以"找 DLL 反编译"这条路彻底断了，但 Unity 把类型、方法、字符串全留在 `global-metadata.dat` 里。判别目标是：**确认是 IL2CPP、确认 metadata 是否可读、确认平台与位数**，然后才有资格谈逻辑。

- 看到 metadata 文件开头是 `AF 1B B1 FA` → 标准 IL2CPP 元数据，直接上 Il2CppDumper，不要先开 Ghidra。
- 看到同一目录有 `GameAssembly.dll` 且 exe 旁边有 `*_Data/il2cpp_data/Metadata/` → Windows IL2CPP 构建，符号在 `GameAssembly.dll` 的导出里。
- 看到 APK 里 `lib/arm64-v8a/libil2cpp.so` 与 `assets/bin/Data/Managed/Metadata/global-metadata.dat` → Android IL2CPP，注意 split APK 可能把 so 分到另一个包。
- 看到 `libil2cpp.so` 导出 `il2cpp_init`、`il2cpp_class_from_name`、`il2cpp_domain_get` → 运行时 API 可用，能写 harness 或 Frida 脚本直接枚举，比静态逆快得多。
- 看到 metadata 只有几 MB 且 `strings` 里没有 `Assembly-CSharp.dll` → 头部被抹或整包加密，先别 dump，走"加密 metadata"路线。
- 看到 `dump.cs` 里的 `// RVA:` 注释 → 附件可能已经被人用 Il2CppDumper 处理过，直接读它比重做一遍更快。
- 看到 metadata 版本字段（偏移 4）为 24/27/29/31 → 决定结构体表与工具版本；版本对不上会出现"类型数 400 万"这种荒谬解析。
- 看到 `Data/Managed` 下没有托管 DLL、只有 `Metadata/` → IL2CPP 已剥离托管程序集，确认不是 Mono 构建（Mono 会有 `Managed/*.dll` 且导出 `mono_*`）。
- 看到 `.so` 被 strip 且无 `.symtab` → 方法名只能靠 metadata 恢复，这正是 Il2CppDumper 存在的意义。
- 看到 `libil2cpp.so` 里出现 `MetadataLoader`、`sanity` 相关字符串 → 说明校验分支可被定位，加密方案通常就在附近。

决策（看到 X → 下一步）：

- 魔数正确 → 先跑 Il2CppDumper 拿 `dump.cs` + `script.json` + `DummyDll`，在 C# 层找逻辑，最后才回 Ghidra 对地址。
- 魔数错误但文件熵不高 → 先试"只抹了头"：补 `AF 1B B1 FA`，version 依次试 24/27/29/31，看表偏移是否合理。
- 魔数错误且熵高 → 判定整包加密，走 Frida hook / 内存扫描 dump，不要试图爆破密钥。
- 有 `il2cpp_*` 导出 → 优先写运行时脚本枚举 `il2cpp_class_from_name("Assembly-CSharp", "FlagChecker")`，直接拿方法地址。
- `dump.cs` 里某方法 RVA 为 0 → 泛型/抽象方法，地址在 `genericMethodPointers` 或虚表，不要在 0 上浪费时间。
- 方法名全为空/乱码 → metadata 混淆，靠字符串字面量与调用关系定位，别指望名字。
- 版本未知且 Il2CppDumper 报不支持 → 换 Cpp2IL 或 Il2CppInspector，先确认版本再谈脚本。

补测清单（按序执行，命中即止）：

1. `xxd -l 32 global-metadata.dat`，确认魔数与版本。
2. `file libil2cpp.so && readelf -d libil2cpp.so | grep NEEDED`。
3. `nm -D libil2cpp.so | grep -c '^.* il2cpp_'`，确认运行时 API 是否导出。
4. `strings -n 6 libil2cpp.so | grep -iE 'il2cpp|metadata' | head`。
5. `ls -R .. | grep -iE 'metadata|il2cpp'`，确认配套文件齐全。
6. `unzip -l app.apk | grep -iE 'il2cpp|metadata'`，确认 split/路径。

## 核心知识点

### global-metadata.dat 的头部与表布局

- 头部是 `Il2CppGlobalMetadataHeader`：`uint32 sanity`（`0xFAB11BAF`）、`int32 version`，之后是成对的 `(offset, size)`，每对指向一张表。
- 核心表：`stringLiteral`（`Il2CppStringLiteral{uint32 length; int32 dataIndex;}` 数组）、`stringLiteralData`（UTF-8 拼接的字符数据）、`string`（标识符池，UTF-8）、`methods`、`parameters`、`fields`、`typeDefinitions`、`images`、`assemblies`、`genericContainers`/`genericParameters`、`attributeData`。
- `stringLiteral` 与 `stringLiteralData` 分离，是"看得到明文却不知道属于哪个方法"的根源：表里只有长度和偏移，没有归属信息。
- `Il2CppTypeDefinition` 关键字段：`nameIndex`、`namespaceIndex`、`parentIndex`、`fieldStart`/`methodStart`（指向 `fields`/`methods` 的下标）、`method_count`/`field_count`、`vtableStart`、`interfacesStart`、`nestedTypesStart`、`token`。
- `Il2CppMethodDefinition` 关键字段：`nameIndex`、`declaringType`、`returnType`、`parameterStart`、`genericContainerIndex`、`token`（形如 `0x06000001`）、`flags`、`slot`、`parameterCount`。
- `Il2CppImageDefinition` 关键字段：`nameIndex`、`assemblyIndex`、`typeStart`、`typeCount`、`entryPointIndex`、`token`；一个 image 对应一个托管程序集，`Assembly-CSharp.dll` 就是最常见的一个。
- 表内偏移都是相对文件起点的小端整数；`fieldStart`/`methodStart` 是**数组下标**，不是字节偏移，乘结构体大小才是位置。
- 头部字段顺序随版本变化：v24.x 与 v27/v29/v31 在尾部字段上有增删，解析前先按 `version` 选结构体表，否则后面的表全部错位。
- `sanity` 校验失败时 il2cpp 会直接报 metadata 损坏并退出；这也给加密方案留了"绕过分支"的 patch 点。
- metadata 里只有"声明"，没有方法体；方法体在 `libil2cpp.so` 里，靠 `CodeRegistration` 的指针数组关联。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 标准 metadata | 头 4 字节 `AF 1B B1 FA`，version ∈ {24,27,29,31} | 按版本选表，跑 Il2CppDumper |
| 头被抹 | 魔数错但后续 `(offset,size)` 合理 | 补魔数 + 猜版本，逐档验证 |
| 整包加密 | 熵高、`strings` 无 `Assembly-CSharp.dll` | 运行时 dump，静态放弃 |
| metadata 内嵌 | 目录无 metadata 文件但 so 里有魔数 | 从 so 中定位并切出 blob |
| 版本不匹配 | 解析出类型数异常巨大或为 0 | 换版本重试，换 Cpp2IL |

```python
import struct

MAGIC = 0xFAB11BAF
data = open('global-metadata.dat', 'rb').read()
sanity, version = struct.unpack_from('<Ii', data, 0)
print(hex(sanity), version, 'ok' if sanity == MAGIC else 'BAD MAGIC')
for i in range(8):  # 前 8 对 (offset, size) 对应的表名按版本不同，这里只看数值合理性
    off, size = struct.unpack_from('<ii', data, 8 + i * 8)
    print(i, hex(off), hex(size), 'plausible' if 0 < off < len(data) and size < len(data) else 'suspect')
```

### CodeRegistration / CodeGenModule 与方法地址

- `Il2CppCodeRegistration`（v24.2+）字段：`reversePInvokeWrapperCount`、`genericMethodPointersCount`/`genericMethodPointers`、`genericAdjustorThunks`、`invokerPointersCount`/`invokerPointers`、`interopDataCount`、`codeGenModulesCount`/`codeGenModules`。
- `Il2CppCodeGenModule` 首字段是 `moduleName`（`const char*`，如 `"Assembly-CSharp.dll"`），随后 `methodPointerCount`、`methodPointers`、`adjustorThunks`、`invokerIndices`、`reversePInvokeWrapperIndices`、`rgctxRanges`、`rgctxs`、`debuggerMetadata`。
- 映射规则：某 image 的 `MethodDef` 按 token 升序排列，顺序与方法指针数组一致；`methodPointerCount` 应与该模块方法总数相等，这个等式就是 Il2CppDumper 的自检依据。
- 泛型方法不在 `methodPointers` 里，而在 `genericMethodPointers`，需要 `Il2CppGenericMethod`（方法定义下标 + 类型实参）才能定位；`dump.cs` 里表现为 `RVA: 0x0`。
- 虚方法/接口方法通过 `invokerIndices`/vtable 间接调用，静态 xref 找不到直接 `call`，要在调用点看表项加载。
- `adjustorThunks` 用于值类型与泛型共享代码的 this 指针调整，出现在这里的方法地址不是"业务入口"。
- `moduleInitializer` 是该模块的静态构造聚合入口，找初始化逻辑时优先看它。
- 定位 `CodeRegistration` 的实用技巧：在 `.rodata` 找 `"Assembly-CSharp.dll"` 字符串地址，再到 `.data`/`.bss` 搜该地址的 8 字节形式，命中的结构体就是 `Il2CppCodeGenModule` 起点（`moduleName` 是首字段）。
- 交叉验证：`dump.cs` 里任一方法的 RVA 必须能在对应模块的 `methodPointers` 数组里命中，命中不了说明版本/结构解析错了。
- 静态构造与 IL2CPP 的 `Il2CppClass` 初始化在运行时完成，`class->methods` 的地址即 `methodPointers`，两者可互相校验。

### Il2CppDumper 流程与输出解读

- 基本用法：`Il2CppDumper libil2cpp.so global-metadata.dat <outdir>`；`--metadata` 显式指定 metadata，`--select-index` 在多个候选注册结构里选一个，`--no-dummy-dll`/`--no-script` 可跳过部分输出。
- 输出：`dump.cs`（伪 C#，每个方法带 `// RVA: 0x... Offset: 0x...`）、`script.json`（Ghidra/IDA 符号映射）、`il2cpp.h`（结构体定义）、`DummyDll/*.dll`（只有签名，供 dnSpy/ILSpy 浏览类型树）、`stringliteral.json`。
- `dump.cs` 的 RVA 是相对 `libil2cpp.so` 的虚拟地址；Android 的 `.so` 通常按 0 基址映射，Ghidra 里直接 `imageBase + RVA` 跳转即可。
- Ghidra：先 `File > Parse C Source` 导入 `il2cpp.h`，再跑输出目录里的 Ghidra 脚本（不同版本叫 `ghidra_with_struct.py` 或 `ghidra.py`）批量命名函数。
- IDA：`ida_with_struct.py` + `script.json`，效果同上；脚本会把 `sub_XXXX` 改成 `ClassName__MethodName`。
- `DummyDll` 只含签名不含 IL，反编译出来是 `throw null` 或空方法体；它的用途是"看类型结构与方法签名"，不是找逻辑。
- `dump.cs` 里 `[Address(RVA = "...", Offset = "...", VA = "...")]` 是脚本恢复的锚点，把 VA 抄进 Ghidra 的跳转框最省事。
- 版本兼容：Il2CppDumper 2.x 对 v24 支持最好；v29/v31 常需较新版本或 Cpp2IL；报 "not supported" 就换工具，不要硬改结构体。
- 若自动搜索到多个 `CodeRegistration` 候选，工具会要求选序号；选错的表现是方法全部落在非法地址，重跑换一个即可。

### 符号恢复与静态定位

- stripped `.so` 没有 `.symtab`，但 `.dynsym` 保留 `il2cpp_*` 导出；从 `il2cpp_init` 进去能看到运行时初始化，但它不是业务逻辑入口。
- 运行时内部的 `CodeRegistration` 指针通常是文件级 static，不导出；要么按 `moduleName` 反查，要么运行时从 `il2cpp_domain_get`/`il2cpp_class_from_name` 走 API。
- 扫描法步骤：`readelf -S` 找 `.rodata` 里 `Assembly-CSharp.dll` 的地址 → 在 `.data`/`.bss` 搜该地址 → 得到 `Il2CppCodeGenModule` → 读 `methodPointerCount`/`methodPointers` → 得到方法地址表。
- 用 `dump.cs` 的 RVA 与扫描结果对齐，两者一致就说明恢复成功；不一致优先怀疑 image 选错（`Assembly-CSharp-firstpass`、`UnityEngine.*` 各是一个模块）。
- 大工程里先排除引擎模块：`UnityEngine.CoreModule.dll`、`mscorlib.dll` 的方法海量且与 flag 无关，集中在 `Assembly-CSharp.dll`。
- ARM64 指针 8 字节、无 thumb 位；ARMv7 指针 4 字节且函数地址可能带 bit0，读到后要 `& ~1`。
- 某些构建把方法指针放在只读段（`.data.rel.ro`），扫描范围要覆盖全部 `PT_LOAD`，别只盯 `.data`。
- 若 `methodPointers` 里出现重复地址（共享代码/泛型共享），说明有方法被折叠，靠 `dump.cs` 的顺序仍能对上。

### 加密 metadata 与运行时 dump

- 现象：头 4 字节不是 `AF 1B B1 FA`；或整文件熵接近随机、`strings` 看不到 `Assembly-CSharp.dll`。
- 只抹头的情况最常见：补回魔数，version 依次试 24/27/29/31，只要表偏移落在文件内且 `typeDefinitions` 数量在几千到几万，就基本对了。
- 整包加密时解密发生在 `il2cpp::vm::MetadataLoader::LoadMetadataFile`，它返回指向已解密 `Il2CppGlobalMetadataHeader` 的指针；hook 返回点或直接在内存里找魔数都能拿到明文。
- 内存扫描法最省事：初始化完成后在可写内存里搜 `af 1b b1 fa`，命中处通常就是解密后的 metadata 起始。
- dump 长度可由头部推算：从偏移 8 开始每 8 字节取一对 `(offset, size)`，取 `max(offset+size)`，即 metadata 的总长度（上限设个 64MB 保护）。
- 若运行时把 metadata 拆块压缩后按需解压，头部可能不完整：此时按 `sanity` 命中点向后读若干 MB，再用解析器验证表合法性。
- Android 上 `frida-server` 需要与 ABI 匹配（arm64/armv7），x86 模拟器的地址空间与真机不同，偏移不能照搬。
- 有的加固会在 `sanity` 校验失败时直接 `abort`，patch 掉校验分支或用 Frida 在比较处改返回值，能让后续逻辑继续跑。
- iOS 上可用 `lldb` 断 `il2cpp_init` 后扫描，思路与 Frida 相同。
- 拿到明文后保存为文件，直接喂 Il2CppDumper，后续流程与没加密的情况完全一致。

```javascript
// frida -U -f <package> -l dump-metadata.js
const MAGIC = 'af 1b b1 fa';

function dumpAt(base) {
  let total = 0;
  for (let i = 0; i < 48; i++) {
    const off = base.add(8 + i * 8).readS32();
    const size = base.add(12 + i * 8).readS32();
    if (off > 0 && size > 0 && off + size < 0x4000000) total = Math.max(total, off + size);
  }
  if (total < 0x1000) return;
  const f = new File('/data/local/tmp/global-metadata.dat', 'wb');
  f.write(Memory.readByteArray(base, total));
  f.flush(); f.close();
  send({ base: base.toString(), size: total });
}

for (const r of Process.enumerateRanges('rw-')) {
  const hit = Memory.scanSync(r.base, r.size, MAGIC);
  if (hit.length) { dumpAt(hit[0].address); break; }
}
```

### Unity 版本差异与对象布局陷阱

- metadata version 与 Unity 版本大致对应：24.x（2018.4–2020.x）、27.x（2021.2+）、29.x（2022.x）、31.x（2022.3/Unity 6 前后）；以 `version` 字段实测为准。
- 版本差异体现在头部字段增删与结构体大小；用错版本最典型的症状是 `typeDefinitions` 数量离谱或为 0。
- `Il2CppObject` 是 `{ Il2CppClass* klass; void* monitor; }`，64 位下 16 字节；`Il2CppString` 在其后加 `int32_t length`（偏移 `0x10`）与 `Il2CppChar chars[]`（`0x14`）。
- metadata 里的字面量是 UTF-8，运行时字符串是 UTF-16；所以"文件里搜不到、内存里能搜到"是正常现象，反之亦然。
- 字段内存偏移不在 metadata 的 `fields` 表里，而在 `Il2CppMetadataRegistration.fieldOffsets`；`dump.cs` 的字段顺序 ≠ 内存顺序（IL2CPP 会重排字段以省 padding）。
- `Il2CppMetadataRegistration` 还含 `types`（`Il2CppType**`）、`methodSpecs`、`genericInsts`，是"类型下标 → 运行时类型"的桥。
- v24.2+ 新增 `metadataUsages` 表，缓存 `TypeInfo*`/`MethodInfo*` 引用，适合做 xref 的中间层。
- 静态字段在 `Il2CppClass` 的 static_fields 里，类型初始化后才可读；找全局状态要等 `il2cpp_class_init` 之后。
- 方法参数是值类型时会走 `adjustorThunk`，断点打在 thunk 上看到的 `this` 偏移与业务方法不同。

## 攻击链与解题流程

### Step 1 拆包与平台判定

**目的**：拿到 `libil2cpp.so`、`global-metadata.dat`、位数与架构，确认 metadata 是否可读。

**命令**：

```bash
unzip -o game.apk -d apk
ls -l apk/lib/*/libil2cpp.so apk/assets/bin/Data/Managed/Metadata/global-metadata.dat
xxd -l 32 apk/assets/bin/Data/Managed/Metadata/global-metadata.dat
file apk/lib/arm64-v8a/libil2cpp.so
```

**失败分支**：APK 里没有 metadata → 检查 split APK（`config.arm64_v8a.apk`）或 so 内嵌；`xxd` 魔数不对 → 记下"疑似加密"，先继续 Step 2，若工具报错直接跳 Step 4。

### Step 2 跑 Il2CppDumper 出 dump.cs

**目的**：把 metadata 与 so 关联起来，得到"方法名 ↔ RVA"清单与类型骨架。

**命令**：

```bash
dotnet Il2CppDumper.dll libil2cpp.so global-metadata.dat out
ls out
grep -n 'Assembly-CSharp' out/dump.cs | head
grep -n -iE 'flag|check|verify|pass' out/dump.cs | head -30
```

**失败分支**：报 metadata 版本不支持 → 换 Cpp2IL 或更新 Il2CppDumper；报找不到 CodeRegistration → 用 `--select-index` 试其它候选；so 被加壳导致指针无效 → 先脱壳，再回到本步。

### Step 3 定位并对照校验逻辑

**目的**：从 C# 伪代码找到 flag 校验方法，再在 Ghidra 里按 RVA 看真实机器码。

**命令**：

```bash
grep -n -A 20 'class FlagChecker' out/dump.cs | head -40
python3 -c "print(hex(0x1a2b3c))"   # 这里换成从 dump.cs 抄到的 RVA
```

Ghidra 里 `Goto` 到 `imageBase + RVA`（`libil2cpp.so` 的基址通常是 0），按 `F` 建函数，对照 `dump.cs` 的参数与返回值。

**失败分支**：`dump.cs` 里方法体为空/只有签名 → 正常，逻辑在 native；RVA 为 0 → 泛型或抽象方法，去 `genericMethodPointers` 或调用点找；函数边界错乱 → 用 `script.json` 的符号先批量命名，再手工修正。

### Step 4 绕过加密 metadata / 反调试

**目的**：在拿不到明文 metadata 时，从运行进程里把解密后的数据 dump 出来。

**命令**：

```bash
frida-ps -U | grep -i game
frida -U -f com.example.game -l dump-metadata.js --no-pause
xxd -l 16 /data/local/tmp/global-metadata.dat
```

**失败分支**：内存扫描扫不到魔数 → 说明解密后立刻被再次加密/分块，改为 hook `MetadataLoader::LoadMetadataFile`（先按特征串定位函数）；进程有反调试 → 换 `frida-gadget` 注入或 patch 反调试分支；ABI 不匹配 → 换对应架构的 `frida-server`。

### Step 5 动态验证与求解

**目的**：确认校验点，恢复输入或直接构造出 flag。

**命令**：

```bash
gdb -q ./GameAssembly.so -ex 'set pagination off' -ex 'b *0x1a2b3c' \
  -ex 'run' -ex 'x/16bx $x1' -ex 'p $x0'
```

或在 Frida 里 hook：
`frida-trace -U -f com.example.game -i 'il2cpp_class_from_name'`

**失败分支**：断点不命中 → 检查基址（ASLR 下要加 `libil2cpp.so` 的加载基址，用 `/proc/<pid>/maps` 或 `Process.findModuleByName`）；参数读错 → ARM64 前 8 个参数在 `x0–x7`，`Il2CppString*` 要按 `0x10` 长度 + `0x14` 数据读；补丁后崩溃 → 说明改到了共享 thunk，换回具体方法。

## 常见变体与绕过

- **metadata v24**：结构最规整、工具支持最好；判据是 `version` 字段为 24，`dump.cs` 解析顺畅。
- **metadata v27/v29/v31**：头部字段有增删，老工具解析错位；判据是类型数异常或工具报不支持。
- **头被抹**：只有前 4–8 字节被改；判据是文件其余部分偏移合理、`typeDefinitions` 数量正常。
- **整包加密**：熵高、`strings` 无程序集名；判据是 `xxd` 看头部随机、扫描内存才见魔数。
- **metadata 内嵌 so**：目录里没有 `global-metadata.dat`；判据是 `libil2cpp.so` 内搜到 `AF 1B B1 FA`。
- **方法名混淆**：类型/方法名为空或不可见字符；判据是 `dump.cs` 里出现 `// Namespace: ` 空值、方法名重复。
- **泛型方法**：`RVA: 0x0`；判据是 `dump.cs` 中带 `<T>` 的方法，需查 `genericMethodPointers`。
- **虚方法/接口**：无直接调用点；判据是 `dump.cs` 里 `virtual` 且 `slot` 非 0，走 vtable 间接调用。
- **IL2CPP + 加固壳**：`libil2cpp.so` 被整体加密，运行时解密映射；判据是 `readelf -S` 节区异常、`.text` 熵高。
- **split APK**：so 与 metadata 分属不同 APK；判据是 base APK 里 only `assets`，so 在 `config.*.apk`。
- **WebGL/WASM 构建**：产物是 `.wasm` + `global-metadata.dat`；判据是 `file *.wasm`，分析工具换成 wasm 反编译器。
- **Mono 构建（非 IL2CPP）**：`Managed/*.dll` 仍在且导出 `mono_*`；判据是能看到 `mscorlib.dll` 实体文件，直接 dnSpy 即可。

## 工具与脚本模板

- `Il2CppDumper`：主力工具，输入 so + metadata，输出 `dump.cs`/`script.json`/`DummyDll`/`il2cpp.h`。
- `Il2CppInspector`：另一套解析器，带插件模型，可导出 C# 项目与 IDA/Ghidra 脚本。
- `Cpp2IL`：对 v27+ 支持较好，能把 IL2CPP 还原成近似 IL，再交给 ILSpy。
- `Zygisk-Il2CppDumper`：Magisk 模块形式，在真机上运行时 dump，免去静态解密的麻烦。
- `frida-il2cpp-bridge`：TypeScript/JS 侧封装 il2cpp API，可按类名枚举方法、hook、调用。
- `frida` / `frida-trace`：内存扫描、函数 hook、参数打印，是加密 metadata 与动态验证的通用底座。
- Ghidra + `ghidra_with_struct.py`：导入 `il2cpp.h` 后批量重命名函数。
- IDA + `ida_with_struct.py` + `script.json`：与 Ghidra 等价的符号恢复。
- `radare2` / `rizin`：快速跳 RVA、看反汇编、打一字节补丁。
- `xxd` / `unzip` / `apktool`：拆包与头部查看。
- `strings -e l`：在 so 或内存 dump 里找 UTF-16 字符串。
- `readelf -sDW`：看导出、节区，确认 strip 状态。
- `dnSpy` / `ILSpy`：打开 `DummyDll` 浏览类型结构（注意没有方法体）。
- `AssetRipper`：需要看资源与场景时使用（与 IL2CPP 逻辑分析互补）。

下面的脚本只依赖标准库，按"头 + 表偏移"把 `stringLiteral` 表里的字面量全部倒出来，用于快速 grep 提示语：

```python
import struct
import sys

MAGIC = 0xFAB11BAF
FIELDS = ["stringLiteral", "stringLiteralData", "string", "events", "properties",
          "methods", "parameterDefaultValues", "fieldDefaultValues",
          "fieldAndParameterDefaultValueData", "fieldMarshaledSizes", "parameters",
          "fields", "genericParameters", "genericParameterConstraints",
          "genericContainers", "nestedTypes", "interfaces", "vtableMethods",
          "interfaceOffsets", "typeDefinitions", "images", "assemblies", "fieldRefs",
          "referencedAssemblies", "attributeData", "attributeDataRange",
          "unresolvedVirtualCallParameterTypes", "unresolvedVirtualCallParameterRanges",
          "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions"]

data = open(sys.argv[1], 'rb').read()
sanity, version = struct.unpack_from('<Ii', data, 0)
assert sanity == MAGIC, f'bad magic {sanity:#x}'
tables = {}
for i, name in enumerate(FIELDS):
    if 8 + i * 8 + 8 > len(data):
        break
    off, size = struct.unpack_from('<ii', data, 8 + i * 8)
    tables[name] = (off, size)

lit_off, lit_size = tables['stringLiteral']
dat_off, _ = tables['stringLiteralData']
print(f'version {version}, literals {lit_size // 8}')
for i in range(0, lit_size, 8):
    length, index = struct.unpack_from('<Ii', data, lit_off + i)
    if length <= 0 or length > 4096:
        continue
    raw = data[dat_off + index: dat_off + index + length]
    print(raw.decode('utf-8', 'replace'))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `dump.cs` 里类型数上百万 | metadata 版本猜错，表偏移错位 | 用 `version` 字段选表，或换 Cpp2IL |
| 方法体全是 `throw null` | `DummyDll` 只有签名没有 IL | 逻辑在 native，按 RVA 去 Ghidra 看 |
| `dump.cs` 字段顺序当成内存布局 | IL2CPP 会重排字段 | 查 `fieldOffsets`，别用声明顺序算偏移 |
| `RVA: 0x0` 当作无效 | 泛型/抽象方法不在 `methodPointers` | 查 `genericMethodPointers` 或 vtable |
| 文件里搜不到字符串 | metadata 存 UTF-8、运行时是 UTF-16 | 文件用 `strings`，内存用 `strings -e l` |
| Ghidra 跳转后指令对不上 | so 有加载基址，RVA 不能当绝对地址 | `imageBase + RVA`，或按模块基址 `Module.findBaseAddress` |
| ARMv7 断点错位一位 | 函数指针带 thumb bit | 地址 `& ~1` 再下断 |
| 内存扫描找不到魔数 | metadata 分块/二次加密，或扫错权限段 | hook `MetadataLoader`，或扫 `rw-` 全段 |

验证（满足才算完成）：

- 验证：`dump.cs` 里任一方法 RVA 能在 `methodPointers` 数组里命中，映射才算成功。
- 验证：Ghidra 中 `imageBase + RVA` 处的函数参数个数与 `dump.cs` 签名一致，地址才算对。
- 验证：hook 到的 `Il2CppString*` 按 `0x10` 长度、`0x14` 数据读出，内容与输入一致，参数解析才算正确。
- 验证：经 Step 4 dump 出的 metadata 能被 Il2CppDumper 无错解析，解密流程才算闭环。
- 验证：补丁后错误输入也走"正确"分支且进程不崩，绕过才算成功。
- 验证：字符串字面量在 `stringliteral.json` 与内存 dump 中都出现同一份，解析才算无遗漏。

## 进阶方向

- 写一个按 `IL2CPP version` 自动选择头结构的解析库，覆盖 24/27/29/31，替代对单工具的依赖。
- 研究 `metadataUsages` 表，把 `TypeInfo*`/`MethodInfo*` 的引用恢复成静态 xref，弥补 stripped 无符号的缺陷。
- 研究 `genericMethodPointers` 与 `Il2CppGenericMethod` 的配对规则，自动为泛型方法补地址。
- 研究 `moduleInitializer` 与静态构造的执行顺序，定位"flag 在类初始化时算出"的场景。
- 研究加固壳对 `libil2cpp.so` 的映射方式，做内存镜像重建（dump 后修 ELF 头与节表）。
- 研究无 metadata 时的纯静态恢复：用 `CodeGenModule` 的 `methodPointerCount` 与类型表互推方法数与顺序。
- 研究 WebGL/WASM 版本的 IL2CPP 分析方法，评估 wasm 反编译与控制流还原的可行性。

## 参考来源

- Perfare/Il2CppDumper（结构体定义与解析实现）：https://github.com/Perfare/Il2CppDumper （访问于 2026-12-13）
- djkaty/Il2CppInspector（另一套解析器与插件）：https://github.com/djkaty/Il2CppInspector （访问于 2026-12-13）
- SamboyCoding/Cpp2IL（新版 metadata 支持）：https://github.com/SamboyCoding/Cpp2IL （访问于 2026-12-13）
- frida（内存扫描与 hook）：https://github.com/frida/frida （访问于 2026-12-13）
- frida-il2cpp-bridge（il2cpp API 封装）：https://github.com/vfsfitvnm/frida-il2cpp-bridge （访问于 2026-12-13）
- Zygisk-Il2CppDumper（真机运行时 dump）：https://github.com/Perfare/Zygisk-Il2CppDumper （访问于 2026-12-13）
- Ghidra（反汇编与脚本接口）：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- Unity IL2CPP 官方文档：https://docs.unity3d.com/Manual/IL2CPP.html （访问于 2026-12-13）
