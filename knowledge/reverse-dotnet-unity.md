---
title: CTF Reverse - .NET 与 Unity 逆向
categories: ["reverse"]
topics:
  - .NET
  - CLR
  - CIL
  - dnSpy
  - ILSpy
  - ConfuserEx
  - de4dot
  - Unity
  - IL2CPP
signals:
  - ".NET"
  - mscorlib
  - Assembly-CSharp.dll
  - global-metadata.dat
  - IL2CPP
  - dnSpy
  - ConfuserEx
  - mono
  - CIL
load_when: 附件是 .NET 程序/Unity 游戏（Assembly-CSharp.dll、global-metadata.dat、il2cpp 二进制），需要还原 IL、反混淆或从 IL2CPP 元数据恢复符号。
---

# CTF Reverse - .NET 与 Unity 逆向

> **适用版本**: .NET Framework 4.x、.NET 6–9、Mono 6.x、Unity 2019–2023（IL2CPP metadata 24–31）、dnSpyEx 6.x、ILSpy 8–9
> **最后更新**: 2026-12-14
> **覆盖**: CLR 元数据与 CIL、dnSpy 的 IL 补丁与调试、ConfuserEx 控制流/常量还原、Unity Mono 直读、IL2CPP metadata 恢复与 native 对位、dnlib 脚本化改写
> **参考**: ECMA-335、dnSpyEx、ILSpy、de4dot、ConfuserEx、Il2CppDumper、dnlib
> **边界**: ConfuserEx 各保护开关的逐项还原脚本见 `knowledge/reverse-dotnet-confuserex.md`；CLR 运行时内存结构与托管对象利用见 `knowledge/pwn-clr-dotnet.md`；Unity 引擎资源与 IL2CPP 之外的 native 逆向见 `knowledge/reverse-unity-il2cpp-native.md` 邻近主题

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

- `file` 显示 `PE32 .NET assembly`；`strings` 里有 `mscorlib`、`BSJB`（元数据根签名）、`#~`、`#Strings`。
- 目录里有 `UnityPlayer.dll`、`<游戏名>_Data/Managed/Assembly-CSharp.dll`、`il2cpp_data/`、`GameAssembly.dll`。
- 只有 `global-metadata.dat` 与 `GameAssembly.dll`（或 `libil2cpp.so`）：IL2CPP，托管 dll 是壳。
- 类名是 `A`/`B`/`c` 或乱码、方法体全是 `switch`：混淆，先跑 de4dot 再人工修。
- 反编译结果满屏 `throw null`：方法体被 AntiTamper 加密，需要运行时 dump。

### 5 分钟检查清单

```bash
file chall.exe
strings -a chall.exe | grep -E "BSJB|mscorlib|global-metadata|UnityPlayer|GameAssembly" | head
# 列出程序集与类型（monodis 需要 mono 工具链）
monodis --assembly chall.exe
monodis --typedef chall.exe | head -30
```

```csharp
// 如果手头有 Windows + dnSpy，直接打开看入口
// dnSpy: File -> Open -> 选中 exe/dll -> 左侧 Assembly Explorer 找 <Module>::.cctor 与 Main
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `BSJB` / `#~` / `mscorlib` | .NET 程序集 | dnSpy/ILSpy 反编译 |
| `Assembly-CSharp.dll` 可独立打开 | Unity Mono | 直接读游戏逻辑 |
| `GameAssembly.dll` + `global-metadata.dat` | Unity IL2CPP | Il2CppDumper 恢复符号 |
| 类名 `A`/`B`、命名空间全空 | 重命名混淆 | de4dot 先跑一遍 |
| `ConfusedByAttribute` 或 `ConfuserEx` 字符串 | ConfuserEx | 去混淆脚本 + 动态 dump |
| 方法体是 `switch` 状态机 | 控制流平坦化 | 还原 dispatcher 映射 |
| 字符串只在运行时出现 | 常量加密 | 断在解密函数返回处 |
| `Assembly.Load(byte[])` | 动态加载 | 断在 `Load` 之后 dump 模块 |

`**为什么这么排**`：排序依据是「识别成本从低到高、处理动作从通用到专用」。前两行只看字符串就能定运行时类型，是零成本判断；第三行开始需要工具介入；第五、六行才需要理解混淆器的实现；最后两行属于「程序自己解密」的路线，必须动态调试。按这个顺序走，绝大多数题在前三步就能确定路线，不会一上来就陷进 IL 指令细节。

## 核心知识点

### 1. .NET 程序集与元数据结构

一个 .NET 程序集是「标准 PE + CLR 头 + 元数据 + IL」四层：

| 层 | 关键结构 | 定位方式 |
| --- | --- | --- |
| PE | DOS/NT 头、节表 | `file`、PE 工具 |
| CLR 头 | `IMAGE_COR20_HEADER`（`MetaData` RVA/size、`Flags`、`EntryPointToken`） | 数据目录第 14 项（COM descriptor） |
| 元数据 | `BSJB` 签名 + `#~`/`#Strings`/`#US`/`#Blob`/`#GUID` 流 | CLR 头里的 `MetaData` 指针 |
| IL | 方法体字节码 + 异常处理表 | `MethodDef` 表的 `RVA` 字段 |

关键细节：

- **Token 是 4 字节**：高 1 字节是表号（`0x02` TypeDef、`0x04` Field、`0x06` MethodDef、`0x0A` MemberRef、`0x70` UserString），低 3 字节是行号（RID）。IL 里的 `call`/`ldstr` 操作数就是 token。
- **`#~` 是压缩表流**，`#-` 是未压缩的 edit-and-continue 流；两者同时存在时以 `#~` 为准。
- **`#US` 存用户字符串**（UTF-16），`ldstr` 的 token 指向它；`#Strings` 存元数据名字（ASCII/UTF-8），两者不要混。
- **`Flags` 的 `ILONLY`（0x1）**：置位说明只有 IL、没有 native 代码；不置位可能是 C++/CLI 混合程序集，反编译会看到 `native` 方法。
- **强名称签名**只保证完整性，不影响反编译；改完 IL 后签名失效，要么去掉强名称，要么用 `sn -R` 重签。

CTF 里最常见的是「单个 exe + 一个资源 dll」或 Unity 的 `Managed/` 目录。拿到程序集先看 `monodis --assembly` 的版本与引用，能判断是 .NET Framework 还是 .NET Core（`System.Private.CoreLib` 引用是 Core 的标志）。

验证元数据是否可读，最快的办法是看 `#US` 流：它的偏移不是普通字符串偏移，每个条目前面有一个压缩整数长度前缀，末尾还有一个 `0x01` 终止字节，`ldstr` 的 token 低 24 位是「字节偏移」而不是「第几个字符串」。如果 `strings` 能看到 `#US` 附近的 UTF-16 明文，说明元数据没加密、只是被判为混淆；如果 `#US` 里全是随机字节而运行时又能显示明文，那就是常量加密（`ldstr` 在运行时被替换），静态读不到，必须动态。

还有一个容易忽略的点：`#~` 流里的表行数是压缩整数，且每张表的列宽取决于堆大小（`#Strings`/`#GUID`/`#Blob` 的堆大小超过 64KB 时列宽从 2 字节变 4 字节）。手工解析元数据时若列宽算错，后面所有表都会错位——这正是很多自写脚本「读到一半全是乱码」的原因。用 `dnfile`/`dnlib` 这类库比手写安全，除非题目刻意破坏表头（此时要按 CLR 头的 `MetaData` size 逐流扫描找 `#~`）。

### 2. CIL 指令与栈语义

CIL 是栈式虚拟机：每条指令从求值栈取操作数、压结果。常用指令与反编译对应关系：

| 指令 | 栈效果 | 反编译形态 |
| --- | --- | --- |
| `ldarg.0`/`ldloc.0` | push 参数/局部变量 | `this` / 局部变量 |
| `ldc.i4.5`/`ldstr` | push 常量 | `5` / `"..."` |
| `call`/`callvirt` | 弹参数、push 返回值 | 静态调用 / 虚调用 |
| `newobj` | 弹参数、push 新对象 | `new T(...)` |
| `ldfld`/`stfld` | 弹对象、push/写字段 | `obj.f` |
| `brtrue`/`beq`/`bne.un` | 弹操作数、跳转 | `if`/`while` 条件 |
| `ret` | 返回 | `return` |

理解 IL 的三个要点：

1. **类型信息在元数据里，不在指令里**——`ldloc.0` 不知道自己是 `int` 还是 `string`，要看 `MethodDef` 的签名与局部变量表（`StandAloneSig`）。
2. **`callvirt` 隐含空检查**：对 `null` 调虚方法抛 `NullReferenceException`，这也是为什么反编译常看到 `obj?.Method()`。
3. **异常块单独存**：`try/catch/finally` 不在指令流里，而在方法体的 `EHClause` 表中，字段是 `Flags`/`TryOffset`/`HandlerOffset`。混淆器改控制流时经常把异常块挪位置，导致反编译失败。

CTF 里读 IL 主要为了三件事：找常量（flag 分段、密钥）、找比较点（`String.op_Equality`、`SequenceEqual`）、找加密调用（`MD5.Create`、`Rijndael.Create`）。这三类在 IL 里都是 `call` + 立即数，比读 C# 反编译结果更可靠——混淆器可以让 C# 看起来面目全非，但 IL 的调用关系改不掉。

读 IL 还要注意「短形式」与「长形式」共存：`ldc.i4.0`–`ldc.i4.8` 是 1 字节编码，`ldc.i4.s` 带 1 字节立即数，`ldc.i4` 带 4 字节；分支同理，`br.s` 只有 1 字节相对偏移（范围 −128..127），超出就必须用 4 字节的 `br`。补丁时如果往方法体里插指令，原本的 `br.s` 可能越界，dnSpy 会自动改写成长形式；手工用 `ildasm`/`ilasm` 往返时若只改了文本没让汇编器重算偏移，`ilasm` 会报「分支目标超出范围」。同样地，`conv.i8`/`conv.r8` 这类显式转换在 C# 里看不见，但在 IL 里决定了运算宽度——比较两个 32 位整数时若看到 `conv.i8`，说明源码用的是 `long`，反编译成 `int` 就会算错溢出边界。

异常块的位置也会影响栈分析：`leave` 指令离开 `try` 时会把栈清空，`endfinally` 之后不能有返回值；手工重排基本块时若把 `leave` 删了，校验器会在 `try` 末尾报「栈不平衡」。用 `ilasm` 做一次往返汇编，是验证 IL 补丁是否合法的最快手段。

### 3. dnSpy 工作流与 IL 补丁

dnSpyEx 是 .NET 逆向的主力，工作流分四步：

1. **打开与定位**：`File → Open`，在 Assembly Explorer 里展开 `<Module>`，找 `.cctor`（静态构造，常在解密字符串）与入口方法（`Main`、Unity 的 `Start`/`Update`）。
2. **读反编译**：右键方法 → `Edit Method (C#)` 看可编辑的 C#；`Edit IL Instructions` 看原始 IL。两者是同一方法体的两种视图，改哪个都写回同一份 IL。
3. **打补丁**：常见三种改法——把 `brfalse` 改成 `brtrue`（反转校验）、把返回常量改成 `ldc.i4.1; ret`（强制通过）、把 `ldstr` 的 token 换成自己的字符串（需要先在 `#US` 里加项，dnSpy 会自动处理）。
4. **保存与重签**：`File → Save Module` 写回磁盘；若程序集有强名称，保存后签名失效，用 dnlib 去掉 `PublicKey` 或 `sn -R` 重签。

补丁的判据不是「改完能打开」，而是「改完行为可观测」：在 `Main` 里加 `Console.WriteLine` 打印中间值，或用 dnSpy 的调试器下断点看局部变量。IL 补丁最常见的事故是**栈不平衡**——删掉一条 `call` 却没处理它弹出的参数，`ilasm` 能过但运行时抛 `InvalidProgramException`。

dnSpy 调试适合 Mono/.NET：`Debug → Start` 附加进程，断点、局部变量、调用栈都可用。IL2CPP 的 Unity 游戏不能用它调试，只能走 native（见第 6 节）。

定位方法时不要只靠展开树：`Ctrl+Shift+K`（Search Assemblies）可以按名字、按字符串、按 token 全局搜，搜「flag」「Correct」「Wrong」能直接跳到比较点；`Analyzer` 窗口列出某个方法的所有调用者与被调用者，找校验入口比读 `Main` 快。搜索字符串时注意 `ldstr` 的字符串在 `#US` 里是 UTF-16，dnSpy 已解码，但若字符串是运行时拼接的（`string.Concat` 或 `StringBuilder`），静态搜索不会有结果，要断在拼接之后。

另一个常见事故是「边调试边改」：dnSpy 允许在暂停时编辑方法体，但保存模块会重写文件、当前调试会话失效；正确顺序是停止调试 → 改 → 保存 → 重新启动。还有 `Assembly Explorer` 里看到的 `[CompilerGenerated]` 类型（lambda、`async` 状态机）不要直接改，它们的方法名带 `<` 前缀，改了会让调用点找不到目标。

### 4. ConfuserEx 的保护与还原

ConfuserEx 的保护是「组合开关」，按还原难度从低到高：

| 保护 | 机制 | 还原手段 |
| --- | --- | --- |
| Rename | 类/方法/字段改名为不可读 | de4dot 恢复可读名（按签名匹配） |
| Constants | 常量（字符串/数字）加密，运行时解密 | 断在解密函数返回处 dump，或写脚本调用解密器 |
| Ref Proxy | `call` 改走代理方法，代理再转发 | 跟踪代理的 `call` 目标，批量还原 |
| Control Flow | 方法体拆基本块，`switch` + 状态变量调度 | 还原 dispatcher 映射后重排基本块 |
| Anti Debug | `Debugger.IsAttached`、`CheckRemoteDebuggerPresent`、`IsDebuggerPresent` | patch 检测点或 hook |
| Anti Tamper | 方法体加密，运行时在内存解密 | dump 内存中的模块，或 patch 解密入口 |
| Resources | 资源加密（`Assembly.Load` 前解密） | 断在资源解密后 dump |

**控制流平坦化的还原**（用户最常问的一项）：

1. 找 dispatcher：方法体开头会有一串 `stloc`（初始化状态变量），随后是 `switch`（或 `brtable` 序列），每个分支改状态变量再跳回 dispatcher。
2. 建映射：把 `switch` 的每个 case 目标地址与它设置的状态值记下来，得到「状态值 → 基本块」表。
3. 重排：按原始执行顺序把基本块串起来，删掉状态变量赋值与回跳。dnSpy 的 `Edit IL Instructions` 可以手工做小方法；大方法写 dnlib/Mono.Cecil 脚本自动做。
4. 验证：重排后必须能通过 `ilasm` 汇编并运行，`InvalidProgramException` 通常意味着漏了栈平衡或异常块。

**常量加密的还原**：ConfuserEx 的常量解密器通常是一个静态方法（`<Module>::cx` 或随机名），签名是 `static T Get<T>(int id)`。两种打法：① 在 dnSpy 里对解密方法下断点，逐个读返回值；② 反射调用解密器批量解（写一个宿主程序加载目标程序集，调用解密方法），比手工快得多。

**AntiTamper 的本质**：模块的 `.text` 在磁盘上是加密的，运行时由 `cctor` 解密到内存。静态反编译只能看到壳，必须 `dump` 进程内存里的模块（`ProcessModule` 的 `BaseAddress` + `Size`），再用 dnSpy 打开 dump 出来的 PE。

### 5. Unity Mono：Assembly-CSharp.dll

Unity 用 Mono 后端时，C# 脚本编译成 `Managed/Assembly-CSharp.dll`，dnSpy 可直接打开：

| 文件 | 内容 |
| --- | --- |
| `Assembly-CSharp.dll` | 用户脚本（游戏逻辑） |
| `Assembly-CSharp-firstpass.dll` | `Plugins/` 下的脚本 |
| `UnityEngine*.dll` | 引擎 API（`MonoBehaviour`、`Transform`） |
| `mscorlib.dll` | 基础库 |

读逻辑的顺序：先找继承 `MonoBehaviour` 且方法名是 `Start`/`Update`/`OnGUI` 的类，再看 `GameManager`、`Player`、`FlagChecker` 这类命名。flag 常见的三种藏法：

1. **直接比较**：`Update` 里读输入，逐字符异或后与常量数组比。
2. **资源里**：`Resources.Load<TextAsset>("flag")`，对应 `*_Data/resources.assets`，用 AssetStudio/AssetRipper 解开。
3. **分段拼接**：多个 `const string` 在 `Awake` 里拼起来，反编译时会被内联，注意看 `string.Concat`。

`PlayerPrefs` 存在注册表（Windows）或 `~/Library/Preferences`（macOS），改分数/进度不需要改 dll。Unity 的 `Resources` 资源打包在 `.assets` 文件里，不在 dll 中——这是新手最常见的误判：在 dll 里找不到 flag，是因为它根本不在 dll 里。

把脚本接到场景上，靠的是 GUID 而不是类名：每个 `.cs.meta` 里有一个 `guid`，场景 `.unity` 的 YAML 中 `MonoBehaviour` 的 `m_Script` 写成 `{fileID: 11500000, guid: <该 guid>, type: 3}`。所以「某个脚本在哪个 GameObject 上」要从场景文件反查 GUID，而「这个字段的值是多少」要从 `.unity` 里同 `fileID` 的字段读。只读 dll 时看不到序列化后的初值，这是静态分析 Unity Mono 题的一个盲区：很多题目把 flag 或密钥放在 Inspector 里序列化，dll 里对应的字段是空的。

`Resources.Load` 的字符串参数是资源名（不含扩展名），资源在 `resources.assets` 里以 `TextAsset`/`TextAsset` 的子类型存放，AssetStudio 的 `Asset List → Filter Type → TextAsset` 能直接看到内容；`AssetBundle` 则要先在 `AssetBundle.LoadFromMemory` 之后 dump，磁盘上的 bundle 可能是 LZ4/LZMA 压缩的。`PlayerPrefs` 的键名在 dll 里是字符串常量，值在注册表 `HKCU\Software\<Company>\<Product>` 下，跨平台题（Windows 产物跑在 Wine 里）要注意路径是 `~/.wine/drive_c/users/<user>/...`。

### 6. Unity IL2CPP：元数据恢复

IL2CPP 把 C# 转成 C++ 再编译成 native，托管 dll 只剩「元数据壳」，真实逻辑在 `GameAssembly.dll`（Windows）或 `libil2cpp.so`（Android）。关键文件：

- `global-metadata.dat`：类型、方法、字符串字面量。
- `GameAssembly.dll` / `libil2cpp.so`：native 代码。
- `<游戏>_Data/il2cpp_data/Metadata/global-metadata.dat`：同上（目录随平台不同）。

**metadata 文件头**（前 8 字节）：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0x00 | `sanity` | 固定 `0xFAB11BAF`（小端字节序列 `AF 1B B1 FA`） |
| 0x04 | `version` | 24（Unity 2019）、27（2020–2021）、29（2021.2–2022）、31（2022.2+/2023） |

**恢复流程**：

1. `Il2CppDumper GameAssembly.dll global-metadata.dat out/`，输出 `dump.cs`、`il2cpp.h`、`script.py`（IDA/Ghidra 用）、`stringliteral.json`。
2. 在 `dump.cs` 里按类名/方法名找目标，拿 `RVA: 0x...`。
3. IDA 里 `Edit → Segments → Rebase` 到 `GameAssembly.dll` 的加载基址，跳 RVA；用 `script.py` 导入符号后，函数名直接可读。
4. 字符串在 `global-metadata.dat` 的字符串表里，`stringliteral.json` 已按 `index → value` 导出；native 里 `il2cpp_codegen_string_new` 的入参就是 index。

**两套注册表**（Il2CppDumper 解析的核心）：

- `Il2CppCodeRegistration`：`methodPointers`（方法指针数组）、`genericMethodPointers`、`invokerPointers`、`reversePInvokeWrappers` 四张表；`dump.cs` 里的 RVA 就是从 `methodPointers[i]` 读出来的。
- `Il2CppMetadataRegistration`：`types`、`typeDefinitionsSizes`、`genericInsts`、`genericMethodTable`、`methodSpecs`、`fieldOffsets`、`metadataUsages`；负责「类型 → native 结构」的映射。

**常见坑**：Unity 版本与 Il2CppDumper 版本不匹配（metadata version 报错）；`global-metadata.dat` 被加密（头部不是 `0xFAB11BAF`，需要先 dump 解密后的内存版本）；方法被 stripping（只有 `link.xml` 保留的才在，找不到就换 `dump.cs` 里的同类方法）。

### 7. 时效性：当前版本窗口与失效分层

- **dnSpyEx（活跃分支）**：原 dnSpy 在 2020 年停更，社区分支 dnSpyEx 持续更新到 6.4/6.5（2024–2025），支持 .NET 8/9 程序集；老教程里的「dnSpy 6.1.8」对 .NET 8 的 `#~` 表会解析失败。
- **ILSpy 8–9（2023–2025）**：对 C# 12/13 语法、`required` 成员、`ref readonly` 的反编译更完整；8.0 起支持 .NET 8 的 `[InlineArray]`。
- **de4dot 已归档（2023）**：仓库 `de4dot/de4dot` 不再维护，社区 fork（`ViRb3/de4dot` 等）支持新版 ConfuserEx；对 ConfuserEx 2.x 的控制流平坦化，de4dot 只还原部分模式，不能指望一键。
- **ConfuserEx 2（2020 起）**：控制流保护从「简单 switch」升级为「多 dispatcher + 状态加密」，老脚本的「找单个 switch」在 2.x 上常常失效；常量保护改为泛型 `Get<T>`，需要按签名识别。
- **Unity 2019–2023 的 metadata**：24/27/29/31 四档，2022.2 之后普遍 31；Il2CppDumper 6.7+ 支持 31，老版本会在 header 解析处直接退出。
- **Unity 2023+ 的 IL2CPP 变化**：`global-metadata.dat` 默认不再包含全部字符串字面量（部分进 `metadata.usages`），`stringliteral.json` 可能为空，需要从 `il2cpp_string_new` 的调用点反推。
- **.NET 6–9 NativeAOT**：没有 IL，dnSpy 打不开；只能按 native 逆向（`dotnet publish -r win-x64 -p:PublishAot=true` 的产物），这是「.NET 题」与「native 题」的分界。
- **.NET 8 的 ReadyToRun**：仍是 IL + 预编译代码，元数据完整，dnSpy 可读；但方法体可能显示为 `[MethodImpl]` stub，需要关掉 R2R（用 `COMPlus_ReadyToRun=0` 运行）再看。
- **已失效的旧结论**：①「de4dot 通杀 ConfuserEx」——2.x 起仅部分；②「改 IL 后直接运行」——强名称签名会失效，必须先处理；③「IL2CPP 的 dll 里还有逻辑」——只有元数据壳，逻辑全在 native；④「Unity 资源都在 .assets」——IL2CPP 平台部分资源在 `.bundle`/`resources.assets` 分片里。
- **当前 CTF 主流**：Mono + ConfuserEx（考去混淆）、IL2CPP + 自定义 metadata 加密（考 dump 与 native 对位）、NativeAOT（考 native 逆向）。看到 `GameAssembly.dll` 就直接走 IL2CPP 路线，不要在 dll 上浪费时间。

### 8. 动态调试与 Hook

- **dnSpy 调试**：附加 Mono/.NET 进程，断点、局部变量、调用栈；改 IL 后可直接在调试器里重载。
- **IL2CPP 调试**：只能 native，x64dbg/IDA 配合 Il2CppDumper 的 `script.py`；在 `il2cpp_codegen_string_new` 与目标方法上下断。
- **Frida（Mono）**：`Interceptor.attach(Module.findBaseAddress("Assembly-CSharp.dll").add(offset), ...)`，或直接用 `frida-mono` 的 `Mono.Api` 枚举类与方法。
- **Frida（IL2CPP）**：`il2cpp` 导出函数（`il2cpp_class_from_name`、`il2cpp_method_get_name`）可枚举方法，按名字 hook。
- **Cheat Engine**：改内存里的分数/flag 缓冲区；适合 Unity 的 `PlayerPrefs` 与简单校验。
- **x64dbg 的 .NET 插件**：`ScyllaHide` 过反调试，`stealth` 模式隐藏调试器。

动态调试的价值是「让程序自己解密」：断在 `Console.WriteLine` 或比较函数前看参数，比静态还原快；但要注意 AntiDebug 会在附加时改变行为，先 patch 检测点再下断。

Mono 的 hook 有两条路：一是 `frida-mono` 把 `Mono.Api` 注进进程，`Mono.Api.Classes()` 拿到全部类，`Mono.Api.MethodFromName("Namespace", "Class", "Method")` 拿方法指针，再 `Interceptor.attach`；这条路依赖 `mono-2.0.dll` 的导出，Unity 2019 后部分平台 strip 了符号，需要 `Module.enumerateExports` 先确认 `mono_jit_*` 是否还在。二是直接算 RVA：`Assembly-CSharp.dll` 在 Mono 里被 JIT 编译，方法入口不是文件里的 RVA，要先用 `Mono.Api.ClassGetMethodFromName` + `Mono.Api.CompileMethod` 触发编译，再读 `method->imethod` 的 `native_start`——比 attach 名字麻烦，但不受符号 strip 影响。

IL2CPP 的 hook 取决于有没有 `il2cpp_*` 导出：`GameAssembly.dll` 通常导出 `il2cpp_class_from_name`、`il2cpp_method_get_name`、`il2cpp_string_new`，Frida 里可以 `Module.findExportByName` 找到后做 `Interceptor.attach` 记录字符串创建；若目标被 strip，就用 Il2CppDumper 给的 `methodPointers` 偏移直接算地址（注意 `GameAssembly.dll` 的加载基址每次随机，`Process.getModuleByName` 取基址再加上 RVA）。

x64dbg 的断点策略是「断表不断函数」：`methodPointers` 是一个连续数组，把硬件断点下在目标方法对应的表项上，能观察到第一次被调用；若方法被内联（IL2CPP 的 `always_inline`），表项仍然存在但不会命中，此时改断在调用点。IDA 的 `script.py` 导入的是类型与方法名，配合 `il2cpp_codegen_string_new` 的交叉引用，能从字符串反推逻辑，这是「只有 native、没有调试器」时的主路线。

## 攻击链与解题流程

### Step 1：判定运行时与路线

**前置条件**：拿到附件，能执行 `file`/`strings`/`monodis`。

**命令**：

```bash
file chall.exe
strings -a chall.exe | grep -E "BSJB|mscorlib|Assembly-CSharp|GameAssembly|global-metadata" | head
ls -la
```

**预期输出**：`PE32 .NET assembly` 且 `strings` 命中 `BSJB` → 纯 .NET；出现 `Assembly-CSharp.dll` → Unity Mono；出现 `GameAssembly.dll`/`global-metadata.dat` → IL2CPP。

**失败分支**：① `file` 说 `PE32+` 但无 `BSJB`，`strings` 也无 `mscorlib` → 可能是 NativeAOT 或 C++ 程序，转 native 逆向；② 有 `BSJB` 但 dnSpy 打不开 → 元数据被破坏/加密，先看 `#~` 流是否可读；③ 只有 `UnityPlayer.dll` 与 `_Data`，没有 `Managed` → IL2CPP 的 Mono 壳，走第 6 节。

### Step 2：定位入口与校验点

**前置条件**：能反编译；知道程序类型（控制台/Unity/服务）。

**命令**：

```bash
monodis --method chall.exe | grep -iE "main|start|update|check|verify" | head -20
monodis --typedef chall.exe | wc -l
```

```csharp
// dnSpy 里：Assembly Explorer -> 入口类 -> Main
// Unity：搜索 MonoBehaviour 子类中的 Start/Update
```

**预期输出**：找到 `Main` 或 Unity 的 `Start`/`Update`，以及名字带 `Check`/`Verify`/`Flag` 的方法；`monodis --typedef` 的类型数量能反映混淆程度（几百个 `A`/`B` 就是重命名混淆）。

**失败分支**：① 找不到 `Main` → 可能是库或 Unity 的 `Assembly-CSharp.dll`，改从 `GameManager` 入手；② 方法体全是 `throw null` → AntiTamper，走动态 dump；③ 类型数量异常多且无命名规律 → 重命名混淆，先 de4dot。

### Step 3：读校验逻辑或还原混淆

**前置条件**：定位到校验方法；判断是否混淆。

**命令**：

```bash
de4dot chall.exe -o chall_clean.exe
monodis --output=clean.il chall_clean.exe
grep -nE "ldstr|ldc.i4" clean.il | head
```

**预期输出**：`de4dot` 输出「Detected ... obfuscator」并生成 clean 程序集；`clean.il` 里能看到明文字符串与常量数组。

**失败分支**：① de4dot 报「Unknown obfuscator」→ 手工：断在 `<Module>::.cctor` 看解密器；② 控制流仍是 `switch` → 按第 4 节的 dispatcher 映射还原；③ 字符串仍是乱码 → 常量加密没解，写 dnlib 脚本调用解密器。

### Step 4：IL2CPP 恢复符号与对位

**前置条件**：确认 IL2CPP；有 `GameAssembly.dll` 与未加密的 `global-metadata.dat`。

**命令**：

```bash
Il2CppDumper.exe GameAssembly.dll global-metadata.dat out/
head -40 out/dump.cs
grep -n "class FlagChecker" -A 20 out/dump.cs
```

**预期输出**：`dump.cs` 里出现类型与方法，每个方法带 `// RVA: 0x1A2B3C Offset: 0x1A2B3C VA: 0x...`；`stringliteral.json` 里能看到明文字符串。

**失败分支**：① 报 `metadata version mismatch` → 换 Il2CppDumper 版本（6.7+ 支持 31）；② 头部不是 `0xFAB11BAF` → metadata 被加密，先从进程内存 dump；③ 目标类不在 `dump.cs` → 被 stripping，换同类方法或从字符串交叉引用找。

### Step 5：补丁/重算并验证

**前置条件**：拿到校验算法或 IL2CPP 的 RVA；有可运行的输入通道。

**命令**：

```bash
# 纯 .NET：dnSpy 改 IL -> Save Module -> 运行
# 或写脚本重算
python3 solve.py
```

```python
target = bytes([0x3b, 0x2c, 0x11, 0x0f])
print(''.join(chr(b ^ 0x5a) for b in target))
```

**预期输出**：程序接受输入并打印 `Correct`/flag；或脚本输出与程序校验一致的字符串。

**失败分支**：① 改完 IL 运行报 `InvalidProgramException` → 栈不平衡，用 dnSpy 的 IL 视图逐条核对；② 强名称校验失败 → 去签名或重签；③ Unity 题输入后无反应 → flag 可能在资源里，转 AssetStudio。

## 常见变体与绕过

- **重命名混淆**：de4dot 恢复后仍有 `A.B.C`，按调用关系手工重命名。
- **控制流平坦化**：找 dispatcher → 建状态映射 → 重排基本块。
- **常量加密**：断在解密器返回处 dump，或写宿主反射调用解密器。
- **AntiTamper**：dump 进程内存中的模块，再静态反编译。
- **AntiDebug**：patch `Debugger.IsAttached`、`IsDebuggerPresent`，或 hook `NtQueryInformationProcess`。
- **动态加载**：`Assembly.Load(byte[])`，断在 `Load` 后 dump 模块。
- **NativeAOT**：没有 IL，按 PE + native 逆向（`startup` 符号、`System.Private.CoreLib` 的内联）。
- **ReadyToRun**：`COMPlus_ReadyToRun=0` 运行，强制走 IL。
- **IL2CPP metadata 加密**：从进程内存 dump 解密后的 `global-metadata.dat`。
- **Unity 资源加密**：在 `AssetBundle.LoadFromMemory` 后 dump 解密后的 bundle。
- **多程序集拆分**：逻辑分散在多个 dll，用 `monodis --assemblyref` 找依赖，逐个看。
- **方法内联**：Release 下小方法被内联，反编译看不到独立方法，改看调用点。

## 工具与脚本模板

- **dnSpyEx**：反编译、IL 编辑、调试、保存模块。
- **ILSpy**：反编译与导出工程（`ilspycmd` 可命令行批量）。
- **monodis**：命令行反汇编，`--method`/`--typedef`/`--assembly` 查元数据。
- **ildasm/ilasm**：反汇编与回汇编，验证 IL 补丁是否正确。
- **de4dot**：通用去混淆（重命名/字符串/代理）。
- **ConfuserEx**：混淆器本体，也可用来生成测试样本。
- **Il2CppDumper**：IL2CPP 元数据恢复，输出 `dump.cs`/`il2cpp.h`/`script.py`。
- **dnlib**：.NET 程序集读写库，脚本化批量改写。
- **Mono.Cecil**：另一套程序集读写库，适合与 ILSpy 配合。
- **AssetStudio/AssetRipper**：Unity 资源解包。
- **Frida**：Mono 与 IL2CPP 的运行时 hook。
- **x64dbg + ScyllaHide**：IL2CPP 的 native 调试与反反调试。

```python
#!/usr/bin/env python3
"""用 dnlib 的 Python 等价物（dnfile）只读列出类型与方法，便于快速定位。
依赖：pip install dnfile
"""
import sys
from pathlib import Path

import dnfile


def walk(path: Path):
    pe = dnfile.dnPE(str(path))
    tables = pe.net.mdtables
    if not tables or not tables.TypeDef:
        print("不是 .NET 程序集或元数据不可读")
        return
    for row in tables.TypeDef.rows:
        ns = row.TypeNamespace or ""
        name = row.TypeName or ""
        methods = [m.row.Name for m in (row.MethodList or []) if m.row]
        print(f"{ns}.{name}: {len(methods)} methods")
        for m in methods[:5]:
            print(f"    {m}")


if __name__ == "__main__":
    walk(Path(sys.argv[1] if len(sys.argv) > 1 else "chall.exe"))
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把 IL2CPP 的 dll 当逻辑 | dll 里只有空方法 | 逻辑在 `GameAssembly.dll`，走 native |
| de4dot 后直接信结果 | 仍有乱码/异常方法 | 2.x 控制流要人工还原 |
| 改 IL 后不验证 | 运行时报 `InvalidProgramException` | 检查栈平衡与异常块 |
| 忽略强名称签名 | 改完无法加载 | 去签名或 `sn -R` 重签 |
| metadata 版本不匹配 | Il2CppDumper 直接退出 | 换 6.7+ 或按 version 字段选工具 |
| 找不到 flag | 资源在 `.assets` 里 | AssetStudio 解包 |
| 反调试未处理 | 附加后行为改变 | 先 patch 检测点 |
| 用老版 dnSpy | .NET 8 程序集解析失败 | 换 dnSpyEx 6.4+ |
| 忽略 R2R | 方法体显示为 stub | `COMPlus_ReadyToRun=0` 运行 |

## 进阶方向

- ConfuserEx 2.x 多 dispatcher 的自动还原。
- `dnlib`/`Mono.Cecil` 写批量去混淆与重打包脚本。
- IL2CPP 的自定义 metadata 加密与运行时 dump。
- NativeAOT 的符号恢复与 `System.Private.CoreLib` 内联识别。
- Unity 资源加密（AssetBundle 的 AES/XOR）与解密点定位。
- 托管代码的 JIT 层 hook（`MethodDesc` 替换）。

## 参考来源

- [ECMA-335（CLI 标准，元数据与 IL 定义）](https://ecma-international.org/publications-and-standards/standards/ecma-335/) — 访问于 2026-12-14
- [dnSpyEx](https://github.com/dnSpyEx/dnSpy) — 访问于 2026-12-14
- [ILSpy](https://github.com/icsharpcode/ILSpy) — 访问于 2026-12-14
- [de4dot](https://github.com/de4dot/de4dot) — 访问于 2026-12-14
- [ConfuserEx](https://github.com/mkaring/ConfuserEx) — 访问于 2026-12-14
- [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) — 访问于 2026-12-14
- [dnlib](https://github.com/0xd4d/dnlib) — 访问于 2026-12-14
- [Unity IL2CPP 文档](https://docs.unity3d.com/Manual/IL2CPP.html) — 访问于 2026-12-14
- [.NET 托管执行过程](https://learn.microsoft.com/en-us/dotnet/standard/managed-execution-process) — 访问于 2026-12-14
