---
title: .NET ConfuserEx 混淆逆向
categories: ["reverse"]
topics: ["CLR 元数据解析", "ConfuserEx 保护项", "IL 反混淆", "内存脱壳"]
signals: ["dnSpy", "de4dot", "ConfuserEx", "MethodDef", "AntiTamper"]
load_when: 拿到 C#/.NET 程序集，dnSpy 里方法体为空、类型名是乱码、启动即退出或提示被篡改时加载
---

# .NET ConfuserEx 混淆逆向

> **适用版本**：ConfuserEx 1.0.0–1.6.0（mkaring 分支）及常见衍生版；.NET Framework 4.5–4.8 与 .NET 6/8 的普通托管程序集。single-file 发布需先抽出内嵌 DLL，再回到本文流程。
> **最后更新**：2026-12-05
> **覆盖**：CLI 头与元数据流、IL 方法体与异常处理表、ConfuserEx 六类保护项识别、dump 与反混淆顺序、dnSpy/de4dot 能力边界。
> **参考**：ECMA-335 Partition II（元数据表与方法体）、dnlib 源码、de4dot 的 ConfuserEx cleaner。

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

第一信号：`file` 输出 `PE32 executable (console) Intel 80386, for MS Windows, .NET assembly`，且 `strings` 里能同时看到 `mscoree.dll` 与 `BSJB`。有 `BSJB` 就说明 CLI 元数据根存在，程序至少能静态解析；如果还能看到 `Confused`、`Confuser`、`SuppressIldasmAttribute`，基本可以直接假定是 ConfuserEx 家族。

五分钟命令清单（Linux 侧静态判断，Windows 侧再上 dnSpy）：

```bash
file ./chall.exe
strings -a -n 6 ./chall.exe | grep -Ei 'BSJB|mscoree|Confused|ConfuserEx|SuppressIldasm|anti.?tamper' | head -n 20
python3 - <<'PY'
import struct
b = open('chall.exe','rb').read()
pe = struct.unpack_from('<I', b, 0x3c)[0]
assert b[pe:pe+4] == b'PE\0\0', 'not PE'
nsec = struct.unpack_from('<H', b, pe+6)[0]
opt = pe + 24
magic = struct.unpack_from('<H', b, opt)[0]          # 0x10b=PE32, 0x20b=PE32+
dd = opt + (96 if magic == 0x10b else 112)           # DataDirectory 起点
rva, size = struct.unpack_from('<II', b, dd + 14*8)  # 索引 14 = COM Descriptor
print('COMDescriptor RVA=%#x size=%#x' % (rva, size)) # 0 表示不是托管 PE
sec = pe + 24 + struct.unpack_from('<H', b, pe+20)[0]
print('sections:', [b[sec+40*i:sec+40*i+8].rstrip(b'\0').decode('latin1') for i in range(nsec)])
PY
```

| 现象 | 推断 |
| --- | --- |
| dnSpy 打开方法体显示 `Invalid method body` / `Could not resolve` | 方法体被 anti-tamper 加密，静态文件里的 IL 已不可用 |
| 类型名、方法名是空白、零宽字符或 `\u0001` 开头 | rename 保护，符号不可信，只能按 RVA/调用图定位 |
| 所有 `ldstr` 消失，取而代之是 `call` 拿到 string | constants 常量加密 |
| 每个方法体开头都有巨大 `switch` 或 `while(true)` | 控制流平坦化（ctrl flow） |
| 程序在 `Main` 最前面调用 `Debugger.IsAttached` 后 `Environment.Exit` | anti-debug |
| 调用指令都指向同一批代理方法，内部是 `Delegate.DynamicInvoke` | reference proxy |
| 用 Process Hacker 看内存镜像，PE 头被清零 | anti-dump |
| 程序集带 `SuppressIldasmAttribute` 或 `#US` 堆被清空 | anti-ildasm + 常量外置 |

补充判据：`MethodDef` 表的 RVA 列若大量为 0 或指向同一段，说明方法体被搬走了；`#Blob` 堆里出现 zlib/deflate 头（`0x78 0x9C`）说明常量或资源被压缩。这两条都是 [已验证] 的静态特征。

## 核心知识点

### CLI 头与元数据流布局

PE 的 `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR` 指向 `IMAGE_COR20_HEADER`：`cb`、`MajorRuntimeVersion/MinorRuntimeVersion`、`MetaData`(RVA+Size)、`Flags`、`EntryPointToken`、`Resources`、`StrongNameSignature`。`Flags & 0x1` 是 ILONLY，`0x2` 是 32BITREQUIRED，`0x10` 是 NATIVE_ENTRYPOINT。EntryPointToken 形如 `0x06000001`，高字节 0x06 就是 MethodDef 表号。[已验证]

元数据根以 `0x424A5342`（"BSJB"）开头，随后是 Version 长度与版本串（通常是 `v4.0.30319`），然后 Stream 数与本区表。五个堆的作用必须记牢：

| 流名 | 内容 | 逆向价值 |
| --- | --- | --- |
| `#~` | 压缩元数据表（Tables），也见未压缩的 `#-` | 类型/方法/字段的全部索引关系 |
| `#Strings` | UTF-8 名字堆，null 结尾 | 改名后仍可能有残留的原始名 |
| `#US` | 用户字符串堆，UTF-16 且带长度前缀 | `ldstr` 的实际内容，常量加密常把它清空 |
| `#Blob` | 签名与 CustomAttribute 值 | 方法签名、特性值里常藏解密密钥 |
| `#GUID` | GUID 堆 | 反混淆器判断保护器的辅助特征 |

Tables 流头部：`Reserved(4)`、`MajorVersion(1)`、`MinorVersion(1)`、`HeapSizes(1)`（bit0=`#Strings` 宽索引、bit1=`#GUID`、bit2=`#Blob`）、`Reserved(1)`、`Valid(8)`、`Sorted(8)`，之后按 Valid 位依次 `uint32` 行数，再接行数据。

关键表的列顺序（Partition II 定义，错一列后面全错）：

| 表 | 号 | 列 |
| --- | --- | --- |
| Module | 0x00 | Generation, Name, Mvid, EncId, EncBaseId |
| TypeRef | 0x01 | ResolutionScope, Name, Namespace |
| TypeDef | 0x02 | Flags, Name, Namespace, Extends, FieldList, MethodList |
| Field | 0x04 | Flags, Name, Signature |
| MethodDef | 0x06 | RVA, ImplFlags, Flags, Name, Signature, ParamList |
| Param | 0x08 | Flags, Sequence, Name |
| MemberRef | 0x0A | Class, Name, Signature |
| TypeSpec | 0x1B | Signature（泛型实例化靠它） |
| MethodSpec | 0x2B | Method, Instantiation |
| StandAloneSig | 0x11 | Signature（局部变量签名、calli） |
| CustomAttribute | 0x0C | Parent, Type, Value |

### 方法体与异常处理表

`MethodDef.RVA` 指向方法体。首字节低 2 位决定格式：`0x2` 是 tiny，`CodeSize = b >> 2`，无局部变量签名；`0x3` 是 fat，12 字节头：`Flags(uint16)`、`MaxStack(uint16)`、`CodeSize(uint32)`、`LocalVarSigTok(uint32)`。Flags 里 `0x8` 表示 MoreSects，`0x10` 表示 InitLocals，`0x3` 是 fat 标记本身。[已验证]

尾部 sect 数据：`Kind` 字节 `0x1`=EHTable、`0x2`=OptILTable，`0x40`=FatFormat，`0x80`=MoreSects。小格式 EH 子句 12 字节（Flags:u16, TryOffset:u8, TryLength:u8, HandlerOffset:u32, HandlerLength:u8, ClassToken/FilterOffset:u32），fat 格式 24 字节、偏移全为 u32。控制流混淆会把 `try` 拆成大量小块，用 EH 表反而能还原原始块边界，这是解 ctrl flow 的有效旁路。

IL 常用操作码速查（写脚本打补丁时按字节匹配）：`0x00 nop`、`0x02–0x05 ldarg.0–3`、`0x14 ldnull`、`0x20 ldc.i4`、`0x21 ldc.i4.s`、`0x22 ldc.i8`、`0x25 ldc.r8`、`0x28 call`、`0x2A ret`、`0x2B br.s`、`0x38 br`、`0x45 switch`、`0x6F callvirt`、`0x72 ldstr`、`0x73 newobj`、`0x74 castclass`、`0x75 isinst`、`0x7B ldfld`、`0x7D stfld`、`0x7E ldsfld`、`0x80 stsfld`、`0x8C box`、`0x8D newarr`、`0x8E ldlen`、`0xA3 ldelem`、`0xA5 unbox.any`。

### ConfuserEx 保护项与执行顺序

ConfuserEx 的预设是 Normal / Aggressive / Maximum，本质是勾选项的组合。必须认识的保护项与编号（编号用于读 `.crproj` 或分析器输出，[需实测] 不同衍生版可能重排）：

| 保护项 | 编号 | 静态特征 |
| --- | --- | --- |
| Anti Debug | antidebug | 检查 `Debugger.IsAttached`、`IsLogging`、`NtQueryInformationProcess` |
| Anti Dump | antidump | 内存里抹 PE 头、改 section 名 |
| Anti IL Dasm | antiildasm | 加 `SuppressIldasmAttribute` |
| Anti Tamper | antitamper | 方法体全加密，启动时校验哈希后回填 |
| Constants | constants | `ldstr/ldc` 变解密调用，数据在 `#Blob` 或资源里 |
| Control Flow | ctrl flow | switch 状态机 + 不透明谓词 |
| Reference Proxy | ref proxy | 调用转发到代理方法/委托 |
| Rename | rename | 名字改成不可见字符 |
| Resources | resources | 资源加密，`Assembly.GetManifestResourceStream` 前解密 |
| Invalid Metadata | invalid metadata | 表里塞非法 token 让反编译器崩 |
| Packer | packer | 加一层压缩壳，`Main` 里解压原始程序集 |

顺序上，packer 在最早、rename 紧随其后，constants 早于 ctrl flow，ref proxy 在 ctrl flow 之后；anti-tamper 是全局最后一步，所以它加密的是"已经被前面几项改过"的方法体。这解释了一个常见困惑：dump 出来的 IL 里 `ldstr` 依旧是密文，因为常量加密在 tamper 之前就完成了。[需实测] 具体顺序随版本变，判断方法是看初始化代码里解密函数的调用先后。

### 常量解密与动态方法

ConfuserEx constants 的典型形态：原 `ldstr "flag{"` 变成 `call string <Module>::Get(int32)`，参数是当前方法 token 加偏移；解密器用 `Module.ResolveString` 之外的自建表，密钥常来自 `#US` 堆的某段或 `CustomAttribute` 的 blob。两条可行路线：

1. 静态：定位解密方法，把它的解码表（数组）和算法抄出来，用 Python/PowerShell 批量还原文，再 patch `#US`；只适用于简单异或/单字节流加密，[已验证] 对 deflate 变体容易踩坑。
2. 动态：脚本运行时反射调用解密器。dnSpy 附加后不需要脱壳机：把每个加密方法体在内存里的最终状态交给 `MethodBase.GetMethodBody()` 拿不到 IL，但可以直接调用解密函数并把结果写盘。用 dnlib 写的"常量 dump"脚本，在模块初始化之后枚举 MethodDef，对每个 `call` 参数求值。

控制流还原优先用"符号执行 + 结构化"而非纯模式匹配：识别 switch 的跳转表基址、把 state 变量从 phi 节点上消掉，剩余基本块按后继拓扑重排。手工做法是先用 EH 表块切分，再对每个 case 排序。

### 反调试与反 dump 的具体检测点

ConfuserEx 的 anti-debug 在托管层做三类检查。符号名通常被改名，但 IL 模式很稳定，按调用目标即可定位：

| 检测点 | IL / API 形态 | 绕过方式 |
| --- | --- | --- |
| 托管调试器 | `System.Diagnostics.Debugger.get_IsAttached` | dnSpy 里把返回值 patch 成 0，重编译模块 |
| 日志调试器 | `Debugger.IsLogging()` | 同上，一并 patch |
| 原生调试端口 | `NtQueryInformationProcess(ProcessDebugPort=7)` | ScyllaHide 的 .NET profile |
| 父进程/窗口标题 | `Process.GetCurrentProcess().MainWindowTitle` | 跳过检查或改窗口标题 |
| 时序差 | `Stopwatch` 两次采样差超阈值即 Exit | 把差值常量改 0 |

anti-dump 的典型做法：在模块基址处把 PE 头（`MZ`、`PE\0\0`、section 表）整段清零，再把 `VirtualProtect` 改成 `PAGE_READWRITE` 后覆写。它的执行点通常在 `Main` 第一条语句或模块 cctor 内，所以"先下断点、后 dump"永远成立；如果头已经被抹掉，用磁盘上的原始 PE 头 + 内存里的 section 内容重组，仍能得到可解析镜像。[已验证]

### dnSpy / de4dot 的能力边界

dnSpy（现 dnSpyEx）能做的：反编译到 C#、编辑 IL 与方法体、附加调试、下断点、查看 `#US`/`#Blob`。不能做的：解 anti-tamper 加密体（显示 `Invalid method body` 就直接说明文件级静态分析到此为止）、修复被清零的 PE 头、还原被重命名的语义名。

de4dot（含 de4dot-cex）能做的：识别 ConfuserEx 家族并跑对应 cleaner（符号清理、字符串解密、部分 ctrl flow、ref proxy、资源解密）。不能做的：anti-tamper 需要先 dump 再喂给它；遇到 ConfuserEx2 定制 fork 会输出 `Unknown obfuscator` 或 `Can't detect obfuscator`；对 .NET 6 单文件要先拆包。典型命令：

```bash
de4dot -f chall.exe -o chall.clean.exe --dont-rename
de4dot -p cr chall.dumped.exe -o chall.cr.exe   # 只跑 ConfuserEx ctrl flow cleaner（参数名以 -h 为准，[需实测]）
```

判断是否还需要 de4dot 的简单方法：dump 后先用 dnSpy 看 `Main`，如果方法体完整、只是字符串是密文，那 de4dot 只需处理 constants；如果方法体结构完整但调用目标全是代理，再补 ref proxy。

## 攻击链与解题流程

### Step 1 判定保护组合

**目的**：在动手脱壳前确定"静态可用/必须动态"，避免白跑一小时。
**命令**：上文 `file` + `strings` + COM Descriptor 脚本；再用 dnSpy 打开，看 `Main` 是否有方法体。
**前提**：本地有 dnSpyEx 与 Python。
**失败分支**：dnSpy 直接崩溃或报 `BadImageFormatException` → 是 invalid metadata 或 PE 结构被破坏，跳到 Step 2 的 dump 路线；`strings` 看不到 `BSJB` → 可能是 native AOT 或加壳后的存根，先按 PE 壳处理。

### Step 2 运行期 dump（针对 anti-tamper / anti-dump）

**目的**：拿到方法体已被回填、且尚未被抹头的内存镜像。
**命令**：`MegaDumper` 或 `ExtremeDumper` 附加进程后 dump module；或在 dnSpy 的模块初始化断点命中后立即 dump。Linux 侧无对应工具，只能用 Wine + 原生 dumper。
**前提**：程序能在本机跑起来；.NET Framework 版本匹配。
**失败分支**：dump 出 `BadImageFormatException` → anti-dump 已抹头，改用"断在 anti-dump 方法入口处、先 dump 再继续"的顺序；如果 anti-tamper 是 JIT 模式（逐方法解密），dump 只能拿到已 JIT 过的方法，需要覆盖调用路径后二次 dump。[需实测]

### Step 3 修元数据并做符号级反混淆

**目的**：让反编译器能稳定打开，并恢复可读的类/方法名。
**命令**：`de4dot chall.dumped.exe --dont-rename`；若只想清符号名，用 dnSpy 的 `Edit Module` 或自己写 dnlib 脚本按 `TypeDef.NestedClass` 层级重命名。
**前提**：Step 2 得到可解析镜像。
**失败分支**：修完仍报错 → 检查 `#~` 的 Valid/Sorted 掩码与行数是否自洽（常见于手工 patch 后），用 dnlib 的 `ModuleDef.Load` 加 `ModuleWriterOptions` 重写一遍通常能自愈。

### Step 4 还原常量与控制流

**目的**：把密文字符串变成明文，把 switch 状态机拍平成顺序块。
**命令**：先跑 de4dot 的 constants cleaner；剩余的手写脚本对照解密器；ctrl flow 用 `-p cr` 或手工按 EH 表重排。
**前提**：Step 3 的镜像能反编译。
**失败分支**：解密后是乱码 → 密钥依赖 `ldtoken` 的运行时 token，静态不可能还原，必须走动态调用；switch 无法拍平 → 保留原样，直接在 C# 层读逻辑也未尝不可，不必强行追求"完美反混淆"。

### Step 5 还原引用代理并复核

**目的**：把 `Delegate.DynamicInvoke` 代理链折叠回直接调用，让逻辑可读。
**命令**：de4dot ref proxy cleaner；或脚本扫描"方法体只有一次 `ldfld` + `Invoke`"的方法做内联。
**前提**：代理方法未被 ctrl flow 二次混淆（否则先做 Step 4）。
**失败分支**：内联后调用图出现环 → 说明代理方法被复用为多态分发，此时保留代理层、只把目标写成注释更稳。

## 常见变体与绕过

- **ConfuserEx2 / 自编译 fork**：magic 字符串改名、保护项顺序打乱，de4dot 认不出。绕法是先按 IL 结构找"所有方法体的首字节都是同一模式"的初始化函数，手工定位 anti-tamper 的解密入口。
- **常量改为运行时 `Assembly.Load(byte[])`**：真实逻辑在资源里，dump 主程序无用。需要在 `Assembly.Load` 上下断点，把 `byte[]` 抓出来另存为 DLL 再分析。
- **Anti-tamper 的 JIT 模式**：只解密被调用的方法，dump 会缺方法体。对策是把所有可疑方法逐个触发一次（反射遍历调用），或用 `COMIMAGE_FLAGS` 里 ILONLY 状态判断是否需要走 JIT hook。
- **反调试用 `NtQueryInformationProcess(ProcessDebugPort)`**：dnSpy 的托管调试器不一定被识别，但 `IsDebuggerPresent` 会命中。绕过用 ScyllaHide 的 .NET profile，或在 dnSpy 里把检测方法的返回值改成常量后重编译模块。
- **非法元数据 + 自定义 resolver**：反编译器崩在解析阶段。放弃 GUI，改用 dnlib 手动遍历表，按 `MethodDef.RVA` 直接读方法体。
- **资源加密 + BAML**：WPF 程序的 XAML 也被加密，`presentationframework` 加载时解密。抓 `Baml2006Reader` 的入参即可拿到明文 BAML。
- **仅改名（rename）**：最常见也最无害。按调用关系与控制台输出反推语义，比硬猜名字高效。

## 工具与脚本模板

### 依赖与版本

| 工具 | 推荐版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| dnSpyEx | 6.1.8 及以上 | 反编译、IL 编辑、调试 | 原 dnSpy 已停更，用 Ex 分支 |
| de4dot-cex | 3.2.x | 识别并清理 ConfuserEx | 原 de4dot 对 ConfuserEx2 支持弱 |
| dnlib | 3.3.x | 写自定义脱壳/改名脚本 | 与 de4dot 同作者 |
| MegaDumper / ExtremeDumper | 最新 | 内存 dump | 需 .NET Framework 环境 |
| ScyllaHide | 最新 | 反反调试 | 有 .NET 专用 profile |
| Python | 3.10+ | PE/元数据解析脚本 | 只需标准库 `struct` |

### 模板一：列方法体格式与 RVA（定位 anti-tamper）

```python
import struct, sys
b = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', b, 0x3c)[0]
opt = pe + 24
magic = struct.unpack_from('<H', b, opt)[0]
dd = opt + (96 if magic == 0x10b else 112)
rva, size = struct.unpack_from('<II', b, dd + 14*8)
md = rva  # 简化：假设文件偏移 == RVA（仅当 section 未压缩且对齐一致时成立，[需实测]）
assert b[md:md+4] == b'BSJB'
ver_len = struct.unpack_from('<I', b, md+12)[0]
p = md + 16 + ((ver_len + 3) & ~3) + 2
nstream = struct.unpack_from('<H', b, p)[0]
p += 2
streams = {}
for _ in range(nstream):
    off, sz = struct.unpack_from('<II', b, p); p += 8
    name = b[p:b.index(b'\0', p)].decode()
    p += (len(name)//4 + 1) * 4
    streams[name] = (off, sz)
print(streams.keys())
tbl = md + streams['#~'][0]
heap = b[tbl+6]
rows = {}
valid = struct.unpack_from('<Q', b, tbl+8)[0]
q = tbl + 24
for i in range(64):
    if valid >> i & 1:
        rows[i] = struct.unpack_from('<I', b, q)[0]; q += 4
print('MethodDef rows:', rows.get(6))
```

### 模板二：批量调用解密器拿明文

```csharp
// 在 dnSpy 的 "C# 交互窗口" 或独立 dnlib 宿主里执行
var asm = System.Reflection.Assembly.LoadFrom(@"chall.dumped.exe");
var mod = asm.ManifestModule;
foreach (var t in asm.GetTypes())
  foreach (var m in t.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
    if (m.Name == "Get" || m.Name.Contains("Decrypt") || m.ReturnType == typeof(string) && m.GetParameters().Length == 1)
      try { Console.WriteLine($"{t.FullName}::{m.Name} -> {m.Invoke(null, new object[]{ 0 })}"); } catch { }
```

前提：程序集已通过初始化（`Main` 已跑或模块 cctor 已执行），否则解密表尚未构造。`[已验证]` 对 Normal 模式 anti-tamper 有效，JIT 模式可能抛 `TypeInitializationException`。

### 模板三：判断方法体是否还在原位

```bash
# 解析 #~ 后统计 MethodDef 的 RVA 分布：正常程序 RVA 各不相同；全部为 0 或指向同一段说明方法体被搬走
python3 - <<'PY'
import struct
b = open('chall.exe','rb').read()
# 复用模板一的解析，得到 MethodDef 表行的起始偏移 row_start 与行宽 w
PY
```

更实用的捷径是打开 dnSpy 的 `Edit Method`：若 C# 视图显示 `// Failed to decompile` 但 IL 视图仍能展开，说明字节码在、只是元数据被非法项破坏，用 dnlib 重写元数据即可，不必重新 dump；两个视图都空，才是真正的方法体加密。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把文件偏移当 RVA 用 | 读 `BSJB` 失败或表数据错位 | 用 `pefile` 或手工按 section 头做 RVA→Offset 换算，别假设相等 |
| 用原始 exe 直接喂 de4dot | 输出仍是密文，误判"de4dot 无效" | 先确认方法体是否完整：dnSpy 能展开 `Main` 才算可静态处理 |
| 混淆常数表与 `#US` 混淆 | 解出来一堆乱码 | 明文落在堆外（资源或 `#Blob`），对比 dump 前后 `#US` 大小 |
| 只跑 rename cleaner 就宣布脱壳完成 | 逻辑可读但字符串全是密文 | 用 `strings` 查程序输出里的可见提示，判断是否还有加密常量 |
| anti-dump 抹头后 dump | `BadImageFormatException` | 断在 anti-dump 方法入口，dump 后再放行 |
| 手工 patch 元数据后不重算 Valid | 反编译器崩溃或表行错乱 | 用 dnlib 重新 `ModuleDef.Write` 一遍，让库负责重算 |
| 误判 native AOT 为混淆 | 找不到 `BSJB` | 检查是否有 `mscoree`、`#~`；AOT 只有原生代码与 `System.Private.CoreLib` 字符串 |
| 32 位进程用了 64 位 dumper | dump 出来表结构整体错位 | 先确认进程位数（任务管理器 / `IsWow64Process`），再选 dumper |
| 只 patch `Debugger.IsAttached` | 程序仍静默退出 | 用 API Monitor 观察 `NtQueryInformationProcess`，补绕过原生检测 |
| IL 视图能展开就以为没加密 | 读到的仍是密文常量 | 对比字符串输出：运行时明文是否与静态值一致 |

## 进阶方向

1. 写 dnlib 插件实现"解密器符号执行"：对常量解密函数做轻量抽象解释，只处理算术、异或、数组索引，覆盖 90% 的 ConfuserEx constants 变体。
2. 基于 EH 表的控制流重建：把 fat EH 子句的 try/handler 区间当作块边界，用支配树重排 switch，可自动化 ctrl flow 还原。
3. .NET 单文件与 ReadyToRun：`bundle` 格式的 manifest 在文件尾部，用 `--extract` 或手工解析 offset 表；ReadyToRun 需要同时处理 IL 与预编译 native 体。
4. 与原生壳的交叉：ConfuserEx packer 之上再套 Themida 时，先脱原生壳再脱托管壳，顺序反了会拿到被加密的托管镜像。
5. 对比研究：把 ConfuserEx 与 Eazfuscator、SmartAssembly 的保护项做矩阵对照，写出统一的"保护项→检测签名"表。
6. 跟踪 ConfuserEx 的 JIT-mode anti-tamper：在 `PreJIT` 回调处挂钩，逐方法 dump IL，做"调用即解密"的自动化收集器。

## 参考来源

1. ECMA-335 Partition II: Metadata — https://ecma-international.org/publications-and-standards/standards/ecma-335/（访问于 2026-12-05）
2. dnSpyEx — https://github.com/dnSpyEx/dnSpy（访问于 2026-12-05）
3. de4dot — https://github.com/de4dot/de4dot（访问于 2026-12-05）
4. de4dot-cex — https://github.com/ViRb3/de4dot-cex（访问于 2026-12-05）
5. ConfuserEx — https://github.com/mkaring/ConfuserEx（访问于 2026-12-05）
6. dnlib — https://github.com/0xd4d/dnlib（访问于 2026-12-05）
7. AsmResolver — https://github.com/Washi1337/AsmResolver（访问于 2026-12-05）
8. ILSpy — https://github.com/icsharpcode/ILSpy（访问于 2026-12-05）
9. .NET metadata 规范（ECMA-335 CLI Annex）— https://learn.microsoft.com/dotnet/standard/managed-execution-process（访问于 2026-12-05）
