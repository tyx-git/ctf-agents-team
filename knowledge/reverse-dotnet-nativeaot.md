---
title: "CTF Reverse - .NET NativeAOT 与 R2R 逆向"
categories: ["reverse"]
topics:
  - "NativeAOT 运行时与 EEType 类型系统"
  - "ReadyToRun 头部与 IL 保留"
  - "PE/CLI 元数据与 BSJB 解析"
  - "dotnet-dump / ClrMD 的适用边界"
  - "ConfuserEx 在两条管线上的差异"
signals:
  - "PE 中存在 `BSJB` 元数据根签名，且 Optional Header 数据目录第 14 项（CLI Header）非零"
  - "可执行文件不导入 `mscoree.dll`，但 `objdump`/`nm` 能看到 `RhpNewFast`、`RhpThrowEx`、`__EEType_*`"
  - "文件偏移处出现 `RTR` 加 `\\0` 的 4 字节（`0x00525452`）ReadyToRun 头签名"
  - "字符串含 `System.Private.CoreLib`、`.NETCoreApp,Version=v8.0`、`ILCompiler`"
  - "发布目录中存在与可执行文件同名的 `.dbg` 或 `.pdb` 文件"
  - "`strings` 命中 `DOTNET_BUNDLE_EXTRACT_BASE_DIR` 或 `singlefilehost`"
  - "元数据流名 `#~`、`#Strings`、`#US`、`#Blob` 出现在二进制里"
  - "运行时辅助函数名成片出现 `Rhp` 前缀（`RhpAssignRef`、`RhpCheckedAssignRef`、`RhpNewArray`）"
load_when: "样本是 Windows PE 或 ELF 的 .NET 产物，需要判断走 IL 反编译（R2R/托管）还是原生逆向（NativeAOT），或需要在 AOT 产物里定位托管方法时加载本文"
---

# CTF Reverse - .NET NativeAOT 与 R2R 逆向

> **适用版本**：.NET 6/7/8/9/10 的 NativeAOT（ILC）与 ReadyToRun（crossgen2）；.NET Framework 4.x 的 NGen/R2R 仅作对照
> **最后更新**：2026-12-13
> **覆盖**：AOT 与 R2R 判别、EEType/对象头、PE 元数据解析、方法定位与 patch、ClrMD 边界、混淆差异
> **参考**：Microsoft Learn Native AOT 文档、dotnet/runtime 仓库、ECMA-335、ILSpy/dnSpyEx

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

.NET 题的第一分叉不是"怎么逆"，而是"IL 还在不在"。R2R 与普通托管程序集保留 IL，十几秒就能出 C#；NativeAOT 把 IL 编译掉，只剩原生代码与裁剪后的元数据，路线完全不同。先做判别，再谈分析。

- 看到 `objdump -p app.exe | grep -i mscoree` 命中 `_CorExeMain` → 托管入口，IL 可反编译，直接走 ILSpy/dnSpy，不必做原生分析。
- 看到 CLI Header（数据目录第 14 项）非零且 `BSJB` 出现在文件里 → 是 ECMA-335 元数据；但"有元数据"不等于"有 IL"，还要看方法 RVA 指向什么。
- 看到 `0x00525452`（ASCII `RTR` + `\0`）→ ReadyToRun 映像：native 代码与 IL 并存，ILSpy 仍能出 C#，是最省力的一类。
- 看到 `RhpNewFast`、`RhpAssignRef`、`RhpThrowEx`、`__EEType_` → NativeAOT（ILC 产物），IL 已消失，只能按原生逆向做。
- 看到 `mscorlib, Version=4.0.0.0`、`CLR 4.0.30319` 且导入 `mscoree.dll` → .NET Framework，工具链是老一套（dnSpy + ILSpy），没有 NativeAOT 的坑。
- 看到 `System.Private.CoreLib` + `.NETCoreApp,Version=v8.0` → .NET Core/5+；版本串能直接对上目标框架，决定用哪个版本的 ILSpy/工具。
- 看到同名 `.dbg`（Linux）或 `.pdb`（Windows）→ 有符号与行号，NativeAOT 也能靠它恢复方法名，优先级最高。
- 看到 `singlefilehost`、`DOTNET_BUNDLE_EXTRACT_BASE_DIR` → 单文件 bundle（不是 AOT），先用运行时自解包或提取脚本拿出 DLL，再走 IL 路线。
- 看到 `libcoreclr.so`/`coreclr.dll` 依赖、目录里有 `Microsoft.NETCore.App` → 依赖共享运行时的框架依赖发布，IL 仍在。
- 看到文件 1–10MB、无 `coreclr.dll`、导入表只有 libc/ucrtbase/KERNEL32 → AOT 自包含，且很可能做了裁剪。

决策（看到 X → 下一步）：

- 有 `_CorExeMain` 或 R2R 签名 → 先用 ILSpy/dnSpyEx 出 C#，只有在需要改 native 代码或 IL 回退失效时才下探汇编。
- 有 `Rhp`/`__EEType_` → 走 NativeAOT 路线：先找 `.dbg`/`.pdb`，再按"字符串 → 引用 → 函数"定位，别对着入口硬啃。
- `MethodDef.RVA` 为 0 且无 IL 体 → AOT 裁剪后的方法，元数据里没有地址，只能靠调用点/字符串反推。
- 字符串搜不到 → .NET 字符串字面量是 UTF-16，用 `strings -e l`；仍无则可能被混淆器加密，找解密函数。
- 有 `#US` 流且能解析 → 直接把用户字符串表 dump 出来，里面有提示语、格式串、flag 前缀等。
- 有 ConfuserEx 特征（`ConfusedByAttribute`、类型名全是不可见控制字符）→ 先 de4dot 再谈逻辑；若已 AOT，混淆只剩"效果"，要在 native 里找常量解密。
- 目标跑起来就崩、错误信息里有 `RhpThrowEx` → 先把异常消息串找出来，异常构造点往往紧邻校验逻辑。

补测清单（按序执行，命中即止）：

1. `file app && objdump -p app | grep -i 'DLL Name'`，看是否导入 `mscoree.dll`。
2. `python3 -c "d=open('app','rb').read();print(d.find(b'BSJB'), d.find(b'RTR\\x00'))"`。
3. `strings -a -e l -n 5 app | grep -iE 'corelib|ILCompiler|nativeaot' | head`。
4. `nm app 2>/dev/null | grep -cE '__EEType|Rhp'`（ELF 才有效）。
5. `ls -l app.dbg app.pdb 2>/dev/null`，确认符号文件是否存在。
6. `objdump -h app | head -40`，看 `.text/.rdata/.data` 布局与是否有 `.pdata`（异常表）。

## 核心知识点

### NativeAOT 的 AOT 管线与最小运行时

- 发布命令是 `dotnet publish -c Release -r linux-x64 -p:PublishAot=true`；ILC（ILCompiler）用 RyuJIT 把 IL 编成原生代码，静态链接裁剪后的运行时与 GC（默认工作站 GC）。
- 产物是单个原生可执行文件，外加（未 strip 时）同名 `.dbg`；Windows 上是 `.pdb`。`StripSymbols=false` 保留符号，`StackTraceSupport=false` 可显著减体积同时删掉方法名信息。
- 运行时没有 CoreCLR、没有 JIT、没有 DAC、没有 `coreclr.dll`；`dotnet-dump analyze` 打不开 NativeAOT 转储，只能拿到 OS 级线程栈。
- 运行时辅助函数统一 `Rhp` 前缀：`RhpNewFast`/`RhpNewArray`（分配）、`RhpAssignRef`/`RhpCheckedAssignRef`（写屏障）、`RhpThrowEx`/`RhpRethrow`（异常）、`RhpStackProbe`（栈探测）。这些是识别 AOT 与定位关键路径的最好锚。
- 类型由 `EEType` 描述（CoreCLR 的 `MethodTable` 在 AOT 侧的等价物），符号名形如 `__EEType_System_Private_CoreLib_System_String`。
- 对象头是单字：首字段就是 `EEType*`，没有 CoreCLR 的 syncblock 前置字；因此对象扫描时第一个 8 字节指向 `__EEType_*` 即可判定类型。
- 静态区符号：`__GCStaticRegionStart`/`__GCStaticRegionEnd`、线程静态 `__ThreadStaticGCDescRegionStart`；字符串字面量常落在冻结段（`__FrozenSegmentStart`）。
- 入口链：宿主 `main` → 运行时初始化 → 托管 `Main`；`main` 里看不到业务逻辑，别在入口纠缠。
- 反射能力由构建开关决定：`IlcTrimMetadata`（false 保留全部元数据）、`IlcGenerateCompleteTypeMetadata`、`StackTraceSupport`、`EventSourceSupport`；默认是激进裁剪，只有被反射/序列化用到的类型才留元数据。
- P/Invoke 与源生成：`DllImport`/`LibraryImport` 会生成 P/Invoke 桩；`NativeLib=Shared` 时 `[UnmanagedCallersOnly]` 方法成为 `.so` 的导出符号，可直接被外部调用（对纯算法题是捷径）。
- `PublishTrimmed` 不等于 AOT：裁剪后仍是 IL，`ilspycmd` 照样能读，只是很多成员被删。

一次完整发布与符号检查的最小命令集如下，`-p:StripSymbols=false` 是保留 `.dbg` 的关键：

```bash
dotnet publish -c Release -r linux-x64 -p:PublishAot=true -p:StripSymbols=false
nm ./bin/Release/net8.0/linux-x64/publish/app | grep -E '__EEType_|__GCStaticRegion' | head
readelf -S ./bin/Release/net8.0/linux-x64/publish/app | grep -E 'debug_info|symtab'
```

### ReadyToRun：IL 与 native 并存的形态

- crossgen2 预编译 IL 得到 R2R 映像，但 IL、元数据全部保留；运行时在版本不匹配或代码被修改时会回退 JIT，这正是它比 NativeAOT 好逆的原因。
- R2R 头结构：`READYTORUN_HEADER { Signature=0x00525452, MajorVersion, MinorVersion, Flags, NumberOfSections, Sections[] }`，每个 `READYTORUN_SECTION { Type, Offset, Size }` 指向 `MethodDefEntryPoints`、`ExceptionInfo`、`PgoData`、`DebugInfo` 等子表。
- 头一般位于 `.text` 节起始或紧随 CLI Header；直接在文件里搜 4 字节 `52 54 52 00` 即可定位。
- 方法入口表（`MethodDefEntryPoints`）把 `MethodDef` 的 row id 映射到 native 代码 RVA；这就是 "IL 方法 ↔ native 地址" 的官方映射，比 NativeAOT 友好得多。
- `--composite` 把多个程序集编译成一个 composite R2R 映像（共享泛型与 `System.Private.CoreLib` 的代码），单程序集元数据仍在，但方法入口可能指向共享映像。
- patch 注意：改了 R2R native 代码后，若映像版本/校验不匹配，运行时会静默回退 IL，等于没改；调试期可用 `DOTNET_ReadyToRun=0` 强制走 JIT 来确认逻辑是否真被执行。
- 修改 IL（dnSpyEx/Cecil）比改机器码稳：R2R 只是缓存，IL 才是事实源。
- `crossgen2` 可以本地重跑（`dotnet crossgen2.dll ...`），做"同源码不同版本"的对照实验。

R2R 头的字段可以直接按结构体读出来，下面的脚本顺便列出各子表的类型与大小：

```python
import struct

data = open('app.dll', 'rb').read()
i = data.find(b'RTR\x00')
print('RTR header @', hex(i), 'signature', hex(struct.unpack_from('<I', data, i)[0]))
major, minor = struct.unpack_from('<HH', data, i + 4)
flags, nsec = struct.unpack_from('<II', data, i + 8)
print(f'v{major}.{minor} flags={flags:#x} sections={nsec}')
for k in range(min(nsec, 12)):
    typ, off, size = struct.unpack_from('<III', data, i + 16 + k * 12)
    print(f'  type={typ:#x} off={off:#x} size={size:#x}')
```

### PE/CLI 元数据：两条管线共用的解析面

- 定位链：DOS Header → PE Header → Optional Header `DataDirectory[14]`（CLI Header RVA）→ `IMAGE_COR20_HEADER`（`cb` 通常 0x48）→ `MetaData` RVA/Size → 元数据根。
- 元数据根以 `BSJB`（`0x424A5342`）开头，随后是 `MajorVersion`/`MinorVersion`、`VersionLength`、版本串（通常 `v4.0.30319`）、`Flags`、流数量，再是流头数组（`Offset`/`Size`/`Name`，名对齐到 4 字节）。
- 流：`#~`（压缩表流）或 `#-`（未压缩）、`#Strings`（类型/方法/字段名，UTF-8）、`#US`（用户字符串字面量，UTF-16）、`#Blob`（签名/常量）、`#GUID`。
- 关键表号：`Module(0x00)`、`TypeRef(0x01)`、`TypeDef(0x02)`、`Field(0x04)`、`MethodDef(0x06)`、`Param(0x08)`、`MemberRef(0x0A)`、`CustomAttribute(0x0C)`、`StandAloneSig(0x11)`、`TypeSpec(0x1B)`、`MethodSpec(0x2B)`。
- `MethodDef.RVA` 在托管/R2R 映像里指向 IL 体：tiny 头 1 字节（低 2 位为 `0x2`，高 6 位是代码长度），fat 头 12 字节（低 2 位为 `0x3`，含 `MaxStack`、`CodeSize`、`LocalVarSigTok`）。
- NativeAOT 里 `MethodDef.RVA` 不再指向 IL 体（多为 0 或指向元数据内部结构），"按 RVA 反汇编方法"这条最常用的技巧直接失效——这是两条管线的分水岭。
- `#US` 里的字符串是 UTF-16 且带压缩长度前缀，`strings -e l` 能看到大部分，但要精确枚举还是解析流。
- 元数据可以手写解析，也可以交给 `dnfile`（Python）或 `System.Reflection.Metadata`（C#），后者对 NativeAOT 的裁剪元数据同样适用。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 普通托管程序集 | 有 `_CorExeMain`，`MethodDef.RVA` 指向 IL 体 | ILSpy 直接出 C#，必要时 dnSpy 动态调试 |
| R2R 映像 | 命中 `0x00525452`，IL 仍可读 | 先读 C#，再按 `MethodDefEntryPoints` 对 native 地址 |
| NativeAOT | 有 `Rhp*`/`__EEType_*`，无 `_CorExeMain` | 走字符串 → 引用 → 函数，配合 `.dbg` |
| 单文件 bundle | 命中 `singlefilehost`/`DOTNET_BUNDLE_EXTRACT_BASE_DIR` | 先解包取 DLL，再回到上两行 |
| 裁剪后的托管程序 | 有 CLI 头但类型少、`MethodDef.RVA` 多为 0 | 仍按托管处理，缺失成员靠反射字符串补 |

### 元数据裁剪与符号恢复

- NativeAOT 的元数据是"按需保留"：反射、序列化、`Type.GetType`、`Activator.CreateInstance` 用到的类型/成员才会进 metadata blob；不配置就不存在。
- 符号名 mangling 规则：`__EEType_` + 命名空间/类型用下划线连接；方法符号在 `.dbg` 里形如 `Namespace_Type__Method`（`__` 分隔类型与方法）。
- `.dbg` 是带 DWARF 的 ELF（Windows 用 `.pdb`），`readelf --debug-dump=info app.dbg | grep DW_AT_name` 能拿到方法名与声明文件/行号。
- `StackTraceSupport=true` 时异常栈里带托管方法名，`IlcGenerateStackTraceData` 控制是否生成栈数据；两者都会让符号更丰富。
- 即使符号被 strip，`__EEType_*` 与 `Rhp*` 往往还在，因为它们是"数据符号"或运行时必需导出；`nm | grep -c __EEType` 是快速的 AOT 判定。
- 字符串还原靠 `#US` 或内存里的 UTF-16；C# 的 `string` 字面量编进冻结段，长度前缀在对象头之外，用堆扫描更可靠。
- 自定义特性（`CustomAttribute`）若被保留，其中的字符串（如路由、正则、格式化模板）是绝好的语义线索。
- 验证裁剪边界有个便宜办法：给目标传一个它可能反射用到的类型名/成员名，若运行期抛 `MissingMetadataException` 或 `TypeLoadException`，就说明该元数据被裁掉了，相关分支是死路。

### dotnet-dump / ClrMD 的适用边界

- `dotnet-dump collect -p <pid>` + `dotnet-dump analyze <dump>`，SOS 命令 `clrstack`、`dumpheap -stat`、`dumpobj` 只对 CoreCLR（含 R2R）有效。
- NativeAOT 没有 DAC/EE 结构，`dotnet-dump analyze` 打开 AOT 转储拿不到托管堆；能用的只有 `bt`、`thread apply all`、`info registers` 这类原生调试能力。
- `ClrMD`（`Microsoft.Diagnostics.Runtime`）同样面向 CoreCLR；它通过 DAC 读托管结构，NativeAOT 不提供对应接口，堆枚举会返回空或抛错。
- AOT 场景的替代：`gdb`/`lldb` + `.dbg` 符号 + `x/` 查看 `EEType` 与静态区；`EventPipe`/`dotnet-trace` 需目标启用 `EventSourceSupport`。
- P/Invoke 断点比托管断点可靠：`RhpPInvoke` 或直接断 `write`/`memcmp`，再回溯调用者。
- 静态字段读取：先 `nm` 找 `__GCStaticRegionStart`，按 `EEType` 校验后解引用；这是"无 DAC 情况下读全局状态"的通用办法。
- 结论：AOT 题不要指望调试器给托管视图，把 `.dbg` + 反汇编 + 字符串三条线做好，比找工具更实际。
- 对 R2R 程序集则相反：`dotnet-dump` 的托管视图可用，但转储里的方法地址是 JIT 后的地址，对照 native 代码时仍以 R2R 入口表为准。

### 混淆差异：ConfuserEx 在 IL 与 AOT 上的表现

- ConfuserEx 只改写 IL：常量加密、控制流混淆、引用代理、反调试、反篡改都在 IL 层生效。
- 对托管/R2R：混淆后的 IL 仍是事实源，`ilspycmd`/dnSpy 看到的是混淆结果；先用 de4dot 或对应 unpacker 处理，再读逻辑。
- 对 NativeAOT：混淆后的 IL 被 ILC 编成原生代码，控制流平坦化变成真实的分发循环（可读性变差但结构真实），常量解密函数仍在 native 里执行——需要在原生侧找解密循环或用动态 dump。
- 典型残留：`ConfusedByAttribute`、`ConfuserEx`、`KoiVM`、`Babel` 等字符串；类型/方法名被替换为不可见控制字符，`#Strings` 里能直接看到。
- 反混淆顺序：先在 IL 层还原（能跑通再 AOT），不要在机器码层硬解常量加密。
- 若目标已是 AOT，最实用的破法是运行期 dump：在解密函数返回处下断点，直接读明文缓冲区，而不是静态还原算法。
- `de4dot` 对 ConfuserEx 1.x 的部分保护有效，KoiVM 需要专用工具；工具失效时优先动态。
- 反调试类保护（`Debugger.IsAttached` 检测、`CheckRemoteDebuggerPresent` P/Invoke）在 AOT 后是真实的 native 调用，下断点前先用 `gdb` 把这些检测点 NOP 掉，否则进程会提前退出。

## 攻击链与解题流程

### Step 1 判定管线（托管 / R2R / NativeAOT / bundle）

**目的**：确定 IL 是否可用，决定后续是"反编译 C#"还是"原生逆向"，避免在错误路线上耗时间。

**命令**：

```bash
file app.exe; objdump -p app.exe | grep -iE 'DLL Name|Subsystem'
python3 - <<'PY'
d = open('app.exe', 'rb').read()
print('BSJB', d.find(b'BSJB'), 'RTR', d.find(b'RTR\x00'))
print('bundle', d.find(b'DOTNET_BUNDLE_EXTRACT_BASE_DIR'))
PY
strings -a -e l -n 5 app.exe | grep -iE 'corelib|ilcompiler|singlefilehost' | head
```

**失败分支**：`file` 说不是 PE 而是 ELF → Linux 发布，改用 `readelf -h` 与 `nm`；`BSJB` 找不到 → 可能是 bundle 或加壳，先按 `DOTNET_BUNDLE_EXTRACT_BASE_DIR`/`singlefilehost` 判断；两者都无 → 考虑是 native 启动器（C++/Go）包了托管 DLL，去找目录里的 `.dll`。

### Step 2 提取元数据、IL 或符号

**目的**：把"能读的东西"全部读出来：托管走 IL，R2R 走 IL+入口表，AOT 走 `.dbg` 与字符串。

**命令**：

```bash
ilspycmd -o out ./app.dll
readelf --debug-dump=info ./app.dbg 2>/dev/null | grep -m20 DW_AT_name
python3 - <<'PY'
import dnfile
pe = dnfile.dnPE('app.exe')
for t in pe.net.mdtables.TypeDef.rows:
    print(t.TypeNamespace, t.TypeName)
PY
```

**失败分支**：`ilspycmd` 报无法解析 → 可能是 R2R 复合映像或损坏的元数据，改用 `dnSpyEx` 打开看；`.dbg` 不存在 → 只能靠 `__EEType_*` 与字符串；`dnfile` 报错 → 元数据被裁剪/加密，退回字符串路线。

### Step 3 定位校验逻辑

**目的**：找到"读输入—变换—比较—分支"的那一小段，建立 IL/机器码与语义的对应。

**命令**：

```bash
ilspycmd -o out ./app.dll 2>/dev/null && grep -rn -iE 'flag|check|verify|password' out/ | head -30
strings -a -e l -n 6 ./app.exe | grep -iE 'flag|wrong|correct|denied' | head -20
nm ./app 2>/dev/null | grep -E '__EEType_(System_String|System_Byte)' | head
```

**失败分支**：C# 里找不到明显校验 → 逻辑在 native 库（P/Invoke）或被反射调用，转 Ghidra 按提示串 xref；字符串被加密 → 先找解密函数（常见 `Convert.FromBase64String` + XOR），在解密返回处下断点。

### Step 4 patch 或 hook

**目的**：改变判定结果或抽出中间值，验证对逻辑的理解是否成立。

**命令**：

```bash
gdb -q ./app \
  -ex 'set pagination off' \
  -ex 'b RhpThrowEx' \
  -ex 'run < /tmp/in' \
  -ex 'bt 8' -ex 'x/8gx $rsp'
```

**失败分支**：断点不命中（符号被剥）→ 用 `b *0x...` 按 Step 3 的候选地址打断；托管/R2R 场景优先改 IL（dnSpyEx 保存后运行，必要时 `DOTNET_ReadyToRun=0`）而不是改机器码；AOT 上若 patch 后崩溃，说明改到了共享桩（如 `RhpNewFast`），换回具体调用点。

### Step 5 验证与还原输入

**目的**：证明断点/补丁点就是判定点，并给出可复现的输入或绕过方式。

**命令**：

```bash
echo 'AAAA' | ./app; echo "exit=$?"
strings -a -e l -n 4 ./app | grep -iE 'correct|wrong' 
gdb -q ./app -ex 'b *0x401234' -ex 'run < /tmp/good' -ex 'x/32bx $rdi'
```

**失败分支**：改输入不影响分支 → 命中的是输出构造而非判定，回 Step 3 换 xref；补丁后所有输入都"正确"但输出异常 → 判定的副作用被跳过（如计算摘要后再比较），改为在比较前 dump 期望值，用期望值反推输入。

## 常见变体与绕过

- **R2R 单模块**：IL 与 native 同在一个 DLL；判据是命中 `RTR\0` 且 `ilspycmd` 能出 C#。
- **composite R2R**：多程序集共享一份 R2R 代码；判据是目录里有 `Microsoft.*.dll` 且入口表指向共享映像、单 DLL 体积异常小。
- **NativeAOT 自包含 exe**：无 `coreclr.dll`、有 `__EEType_*`；判据是 `objdump -p` 只导入系统库。
- **NativeAOT 共享库（`NativeLib=Shared`）**：产出 `.so`，`[UnmanagedCallersOnly]` 方法被导出；判据是 `nm -D` 里出现业务命名的导出符号。
- **单文件 bundle（非 AOT）**：IL 在 bundle 里；判据是 `strings` 命中 `singlefilehost`/`DOTNET_BUNDLE_EXTRACT_BASE_DIR`。
- **框架依赖发布**：依赖共享运行时，IL 完整；判据是 `libcoreclr.so`/`coreclr.dll` 存在。
- **`PublishTrimmed` 未 AOT**：IL 仍在但成员被裁剪；判据是 `ilspycmd` 能读、反射成员缺失导致运行时报 `MissingMethodException`。
- **.NET Framework 4.x**：`mscorlib 4.0.0.0` + `mscoree.dll`；判据是导入 `_CorExeMain`，工具用 dnSpy 而非 ILSpy 新版。
- **ConfuserEx 混淆的 R2R**：IL 被混淆后再 R2R；判据是 `#Strings` 中出现不可见字符类型名与 `ConfusedByAttribute`。
- **AOT + 混淆**：native 里跑解密循环；判据是字符串区熵高、有固定 XOR 循环。
- **Mono/Xamarin AOT**：`libmonosgen-2.0.so`、`mono_aot_module_*` 符号；判据是这些符号存在，走 Mono 的 AOT 体系而非 ILC。
- **Unity IL2CPP**：`GameAssembly.dll`/`libil2cpp.so` + `global-metadata.dat`；判据是 metadata 魔数 `0xFAB11BAF`，见另一篇。

## 工具与脚本模板

- `file` / `objdump -p` / `objdump -h`：判定 PE/ELF、导入表、节布局，是 Step 1 的全部输入。
- `ilspycmd`：命令行版 ILSpy，`-o out` 输出反编译结果，托管与 R2R 都能用。
- `dnSpyEx`：可视化反编译 + IL 编辑 + 调试，改 IL 后直接运行验证。
- `dotnet-ildasm`：把程序集导成 IL 文本，便于 grep 方法体。
- `r2rdump`（dotnet/runtime `src/coreclr/tools/r2rdump`）：解析 R2R 头、节表与方法入口映射，验证 `MethodDefEntryPoints`。
- `crossgen2`：重跑 R2R 编译，做版本/参数对照。
- `nm` / `readelf --debug-dump=info`：解析 `.dbg` 的 DWARF，导出 `Namespace_Type__Method` 形式的方法名。
- Ghidra / IDA：NativeAOT 的主力反编译环境，配合 `.dbg` 或 `__EEType_*` 重建类型。
- `gdb` / `lldb` / `WinDbg`：AOT 场景的原生调试，断 `RhpThrowEx`、`memcmp`、`write`。
- `dotnet-dump` / `ClrMD`：仅对 CoreCLR/R2R 有效，用于托管堆与线程栈。
- `pefile` / `dnfile`：Python 侧 PE 与元数据解析，写批量分析脚本。
- `Mono.Cecil`：程序化改写 IL，适合批量 patch 或去混淆。
- `de4dot` / ConfuserEx-Unpacker：IL 层去混淆，处理完再谈 AOT。

下面脚本依赖 `pip install pefile dnfile`，一次输出"管线判定 + 类型清单 + 方法 RVA 分布"，用来快速决定下一步：

```python
import sys
import pefile
import dnfile

path = sys.argv[1]
data = open(path, 'rb').read()
for sig, name in ((b'BSJB', 'metadata'), (b'RTR\x00', 'ReadyToRun'),
                  (b'DOTNET_BUNDLE_EXTRACT_BASE_DIR', 'bundle')):
    print(f'{name:9s} @ {data.find(sig):#x}')

pe = pefile.PE(path)
dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
print('CLI header rva', hex(dd.VirtualAddress), 'size', hex(dd.Size))
print('sections', [s.Name.rstrip(b'\x00').decode() for s in pe.sections])

dn = dnfile.dnPE(path)
types = list(dn.net.mdtables.TypeDef.rows)
methods = list(dn.net.mdtables.MethodDef.rows)
print('types', len(types), 'methods', len(methods))
zero = sum(1 for m in methods if m.Rva == 0)
print('methods with RVA==0:', zero, '=> AOT/trimmed' if zero > len(methods) // 2 else '=> IL present')
for t in types[:20]:
    print(f'  {t.TypeNamespace}.{t.TypeName}')
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 明明有 `BSJB`，ILSpy 却说没有 IL | 是 NativeAOT 裁剪后的元数据，方法 RVA 不指向 IL | 按 AOT 处理，改走原生逆向 |
| `dotnet-dump analyze` 打开 AOT 转储报错 | 没有 DAC/EE，AOT 不支持托管堆视图 | 换 `gdb` + `.dbg`，只做原生分析 |
| 改了 R2R 机器码却没生效 | 运行时回退 IL 或版本校验失效后重 JIT | 改 IL；调试期用 `DOTNET_ReadyToRun=0` 确认路径 |
| `strings` 搜不到提示语 | .NET 字符串是 UTF-16 | `strings -e l`，或解析 `#US` 流 |
| `nm` 里没有方法名 | 被 strip，AOT 只留 `__EEType_*` | 解析 `.dbg`/`.pdb`，或靠字符串 xref |
| bundle 里找不到 DLL | 单文件未解包，IL 在 bundle 末尾 | 设 `DOTNET_BUNDLE_EXTRACT_BASE_DIR` 运行一次取解包目录，或写提取脚本 |
| patch 后崩溃 | 改到了 `Rhp*` 共享桩或被内联的调用点 | 回到具体调用点，逐条指令确认边界 |
| 把 ConfuserEx 的不可见字符名当乱码 | 混淆器用零宽/控制字符重命名 | 用 `#Strings` 原始字节或十六进制视图查看 |

验证（满足才算完成）：

- 验证：`RTR\0` 命中且 `ilspycmd` 输出 C#，才认定是 R2R；否则不要声称"IL 还在"。
- 验证：`nm | grep -c __EEType` 显著大于 0 且无 `_CorExeMain`，才认定是 NativeAOT。
- 验证：断点命中且改变输入会改变比较处的寄存器值，才算定位到判定点。
- 验证：补丁后"错误输入"与"正确输入"走同一分支且程序正常退出，才算绕过成功。
- 验证：`.dbg` 中 `DW_AT_name` 与 Ghidra 里函数地址一一对应，符号恢复才算成功。
- 验证：`#US` 流 dump 出的字符串在程序输出中原样出现，元数据解析才算无误。

## 进阶方向

- 写 NativeAOT 的 `EEType` 遍历器：从 `__EEType_*` 出发恢复类型名、基类、字段布局，给 Ghidra 批量建结构体。
- 研究 `MethodDef` 剥离后如何用 `MethodDefEntryPoints`（R2R）与调用图反推方法边界，形成自动化符号恢复脚本。
- 研究 composite R2R 的共享代码与单程序集元数据的对应关系，解决"入口指向别处"的定位问题。
- 研究 `IlcTrimMetadata`/`IlcGenerateCompleteTypeMetadata` 的裁剪边界，量化不同开关下元数据保留量，做构建参数指纹。
- 研究 `[UnmanagedCallersOnly]` 导出在 AOT 共享库中的调用约定，写 harness 直接复用业务函数（算法题捷径）。
- 研究 ConfuserEx 各保护在 AOT 后的可观测形态（常量解密循环、分发器形状），建立"混淆→native 模式"映射表。
- 研究 Windows 上 `.pdb` 与 NativeAOT 的对应关系，验证 Portable PDB 能否恢复源码行号。

## 参考来源

- Microsoft Learn：Native AOT deployment（发布参数与产物说明）：https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/ （访问于 2026-12-13）
- dotnet/runtime 仓库（ILCompiler、crossgen2、R2RDump 源码）：https://github.com/dotnet/runtime （访问于 2026-12-13）
- dotnet/runtime：ReadyToRun 设计文档（BOTR）：https://github.com/dotnet/runtime/blob/main/docs/design/coreclr/botr/ready-to-run.md （访问于 2026-12-13）
- ECMA-335（CLI 与元数据表规范）：https://ecma-international.org/publications-and-standards/standards/ecma-335/ （访问于 2026-12-13）
- ILSpy（含 `ilspycmd`）：https://github.com/icsharpcode/ILSpy （访问于 2026-12-13）
- dnSpyEx（反编译 + IL 编辑 + 调试）：https://github.com/dnSpyEx/dnSpy （访问于 2026-12-13）
- ClrMD（托管运行时数据访问，仅 CoreCLR）：https://github.com/microsoft/clrmd （访问于 2026-12-13）
- dotnet-dump 文档：https://learn.microsoft.com/en-us/dotnet/core/diagnostics/dotnet-dump （访问于 2026-12-13）
- ConfuserEx（mkaring 维护分支）：https://github.com/mkaring/ConfuserEx （访问于 2026-12-13）
