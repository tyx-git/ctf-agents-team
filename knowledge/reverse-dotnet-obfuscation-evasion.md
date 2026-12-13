---
title: "CTF Reverse - .NET 混淆免杀（ConfuserEx 之后）"
categories: ["reverse"]
topics:
  - "CLR 元数据表与堆布局"
  - "#US 堆字符串加密"
  - "ConfuserEx 保护项失效点"
  - "单文件打包与 trimming"
  - "NativeAOT 检测差异"
  - "Assembly.Load 行为检测"
signals:
  - "导入表出现 mscoree.dll!_CorExeMain 或 DataDirectory[14]（CLR 头）非零"
  - "dnSpy 打开后方法体只剩 ldstr + 一次静态解密调用"
  - "#US 堆中出现高熵 base64/hex 片段而非可读英文短语"
  - "进程加载 clr.dll 后调用 Assembly.Load(byte[]) 且无对应磁盘文件"
  - '磁盘残留 %TEMP%\.net\<AppName>\<hash>\ 解包目录'
  - "方法体 header 为 fat format（0x3003）且 MaxStack 恒为 8"
  - "CorFlags 的 ILONLY(0x1) 为 0 但文件仍含 CLR 头"
  - "ReadyToRun 镜像带 crossgen2 生成的 native 段且 .rdata 有 R2R 头"
load_when: "目标为 .NET 程序集、dnSpy/ILSpy 打不开或方法体被加密，需要判断用的是哪一档保护（ConfuserEx 系、商业混淆、单文件打包、NativeAOT）、当前 .NET 6/8 运行时下哪条还原路径可走时加载"
---

# CTF Reverse - .NET 混淆免杀（ConfuserEx 之后）

> **适用版本**：.NET Framework 4.8（Win10 22H2 内置）、.NET 6.0 LTS / 8.0 LTS（Windows 11 23H2/24H2 常见）、.NET 9（2024-11 起）；ConfuserEx 1.6.0（2018-07，末版官方）；ConfuserEx 2.x fork；de4dot 3.1.41592；dnlib 1.6.0；dnSpyEx 6.1.8；ILSpy 8.x。
> **最后更新**：2026-12-13
> **覆盖**：元数据表/堆的定位、ConfuserEx 各保护项的实现层与失效点、字符串解密钩子、单文件/trimming/R2R/NativeAOT 四种形态的检测差异、CLR ETW 取证。不含通用 IL 逆向教学。
> **参考**：ECMA-335 第 II/III 部分、ConfuserEx 文档与源码、.NET 官方部署文档、Microsoft.Diagnostics.Runtime API。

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

.NET 样本的 triage 比原生 PE 简单：先确认"是不是托管程序集"，再确认"毁到哪一层"。下面每一行都能在 1 分钟内得到答案，且顺序不要颠倒——先做静态判定，再开调试器。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `DataDirectory[14]`（CLR Runtime Header）RVA/Size 非零 | 是托管程序集 | 读 COR20 头拿 metadata RVA |
| 导入表里有 `mscoree.dll` 的 `_CorExeMain`/`_CorDllMain` | 经典 .NET Framework 入口 | 直接上 dnSpy |
| PE 里没有 `mscoree` 导入但有 CLR 头 | .NET Core/5+ 由 `apphost` 承载 | 找同名 `.dll` 与 `*.runtimeconfig.json` |
| `CorFlags` 的 `ILONLY(0x1)=0` | 混合模式（C++/CLI）或 NativeAOT 残留 | 判断是否还有托管元数据 |
| `#US` 堆条目全是 base64/hex，无可读英文 | 字符串加密（ConfuserEx constants / Eazfuscator） | 找解密方法，动态取明文 |
| 方法体 `CodeSize=2` 且只有 `ldstr`+`call` | 常量/字符串代理 | 定位解密函数再批量还原 |
| fat header `Flags=0x3003`、`MaxStack=8` 遍布全程序集 | 控制流混淆的模板化产物 | 走控制流还原或直接动态跟踪 |
| 存在 `ConfusedByAttribute` 或 `ObfuscatedByGoliath` 等自定义 attribute | 保护器自报家门（常被改名，但字符串残留） | 用 `strings` 找 `Confuser`/`Reactor` 关键字 |
| 磁盘出现 `%TEMP%\.net\<AppName>\<hash>\` | `PublishSingleFile` 解包 | 直接从该目录取原始托管 DLL |
| `EntryPointToken`（COR20+0x14）指向 `nop`+`ret` 桩 | 入口点被改成加载器桩，真正逻辑在 `<Module>::.cctor` | 看 cctor 是否反射调用 `Assembly.Load` |
| `StrongNameSignature` RVA 非零但 `sn -vf` 失败 | 强名签名被剥离或伪造 | `sn -vf sample.dll` 与 +0x20/+0x24 字段对照 |

一个容易漏的点：.NET 6+ 的单文件程序默认把**托管程序集留在 bundle 里内存映射**，只把**原生库**解到 `%TEMP%\.net\`；所以"没看到解包目录"不等于"不是单文件"，要看 `DOTNET_BUNDLE_EXTRACT_BASE_DIR` 是否被设置、以及进程模块列表里是否出现 `\<app>.dll` 的匿名映射。

## 核心知识点

### 三层结构：PE → COR20 → Metadata

定位任何东西都从这三层往下走，偏移是固定的：

| 层 | 字段 | 偏移/取值 |
| --- | --- | --- |
| PE | `DataDirectory[14]` | OptionalHeader+0x70+14×8（PE32+）/ +0x60+14×8（PE32） |
| COR20 | `cb` / `MajorRuntimeVersion` | +0x00 / +0x04 |
| COR20 | `MetaData` RVA / Size | +0x08 / +0x0C |
| COR20 | `Flags`（COMIMAGE_FLAGS_ILONLY=0x1） | +0x10 |
| COR20 | `EntryPointToken` | +0x14（`0x06000000` 开头是 MethodDef） |
| COR20 | `Resources` RVA / Size | +0x18 / +0x1C |
| COR20 | `StrongNameSignature` RVA / Size | +0x20 / +0x24 |
| Metadata | 签名 `BSJB` | 0x424A5342，其后是 `v4.0.30319` 版本串 |
| Metadata | 流头 | `#~`（压缩表）、`#Strings`、`#US`、`#GUID`、`#Blob` |

`#US`（User Strings）的条目是 UTF-16LE，前缀是压缩整数长度；方法里的 `ldstr` 操作数是 `0x70000000 | offset`。字符串加密后，`#US` 里仍是合法条目，但内容是密文——这就是为什么"字符串看起来还在"却读不出明文。表流 `#~` 的每张表有 4 字节 row count，`MethodDef`（0x06）的 RVA 列指向方法体。

方法体头部只有两种：tiny 格式 1 字节 `(codeSize << 2) | 0x02`（`codeSize < 64`）；fat 格式 12 字节，首两字节是 `Flags`，低 2 位 `0x3` 表示 fat、高 4 位 `0x3` 是头部长度（3 个 DWORD），合起来就是常见的 `0x3003`，随后是 `MaxStack`(2)、`CodeSize`(4)、`LocalVarSigTok`(4)。全程序集 `MaxStack=8`、`Flags=0x3003` 基本可确认被混淆器批量重写过。

### ConfuserEx 的保护项与失效点

ConfuserEx 1.6.0（2018-07 发布，官方仓库随后归档）仍是 CTF 里出现频率最高的保护器，因为它的 preset（`minimum`/`normal`/`aggressive`）被大量二次封装。逐项看实现层与现状：

| 保护项 | 实现层 | 当前状态 | 失效点 |
| --- | --- | --- | --- |
| `rename` | 元数据表重命名 | 可用 | 反射/序列化依赖的公开名被改坏，反而暴露 |
| `ctrl flow` | 方法体 IL 重排 + switch 派发 | 可用 | `switch` 块模式固定，de4dot 的 cflow 还原可解 |
| `constants` | 常量折叠 + 数字/字符串加密 | 条件可用 | 解密函数集中，动态调用一次即可批量还原 |
| `resources` | 资源压缩 + 加密 | 可用 | 运行时 `Assembly.GetManifestResourceStream` 处下断 |
| `ref proxy` | 调用转发到代理方法 | 可用 | 代理方法体形态单一（`ldarg`+`call`+`ret`） |
| `anti debug` | `Debugger.IsAttached`/`IsLogging` + `IsDebuggerPresent` | 条件可用 | 全部是托管 API，patch 返回值或挂 `DebuggerHidden` 即可 |
| `anti dump` | 运行时改写方法体、JIT 前恢复 | 可用 | 用 ClrMD 在 JIT 后 dump 方法，绕开磁盘态 |
| `anti tamper` | 方法体加密 + JIT hook 解密 | 条件可用 | 依赖 `RuntimeHelpers.PrepareMethod`，hook 点明确 |
| `invalid metadata` | 写坏堆/表让反编译器崩 | 条件可用 | dnlib 宽容模式 + 手工修表可过 |

关键限制：1.6.0 的 anti-tamper 对 .NET 5+ 的 R2R/单文件镜像支持不完整，实测在 .NET 8 上常直接抛 `BadImageFormatException`；这时样本要么是 .NET Framework 4.8 编译的，要么用了 fork。判断依据是 `TargetFrameworkAttribute` 字符串里写的是 `.NETFramework,Version=v4.8` 还是 `.NETCoreApp,Version=v8.0`。

`anti debug` 那一档之所以只是"条件可用"，是因为 ConfuserEx 的检测全在托管层：`Debugger.IsAttached`、`Debugger.IsLogging()`，加上 P/Invoke 的 `IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess(ProcessDebugPort=7)`。前三个 patch 返回值或挂 `DebuggerHidden` 即可，`ProcessDebugPort` 那条要在 inline hook 里改写返回槽。这些检测不碰内核，所以对走 ETW/内核回调的 EDR 没有对抗力。

### 商业混淆器：差异不在强度，在可恢复性

| 产品 | 代表版本 | 核心手法 | 静态特征 | 可恢复性 |
| --- | --- | --- | --- | --- |
| .NET Reactor | 6.9.x | Necrobit 把 IL 转 native stub | 方法体变成 `jmp` 到 native 段，RVA 落在 `.text` | 需动态 dump JIT 后的代码，静态几乎无解 |
| Eazfuscator.NET | 2024.x | 字符串加密 + 常量折叠 + 控制流 | 解密方法名被随机化，`#US` 高熵 | 中等，解密函数可定位 |
| ConfuserEx 系 | 1.6.0 / 2.x | 见表 | `ConfusedByAttribute` 常被改名 | 高，社区工具覆盖全 |
| Themida .NET | 3.x | 原生壳 + IL 虚拟化 | 原生节高熵 + CLR 头保留 | 低，需脱壳后重建 |
| Agile.NET | 6.x | IL 虚拟化 + 方法加密 | 大量 `call` 到 native | 低 |

判据上有一个好用的交叉点：Necrobit 之后的程序集，`MethodDef.RVA` 仍非零但指向的字节不是合法方法体头（首字节低 2 位不是 `0x02`/`0x03`），`dnlib` 会抛 `BadImageFormatException`；而 ConfuserEx 的 anti-tamper 是把 RVA 指向的字节整体替换成加密块，异常类型一样但**方法体长度字段仍合理**。两者可以用"`CodeSize` 是否与节内剩余空间自洽"区分。

### 字符串解密的钩子位置

字符串加密的运行时形态高度一致：一个静态方法 `string X(int id)` 或 `byte[] Y(byte[] data, int key)`，内部走 `Convert.FromBase64String` + 对称解密 + `Encoding.UTF8.GetString`。可下钩的点按稳定性排序：

1. `System.String::Concat` 之前的调用点——太散，不推荐。
2. 解密方法本身——最稳，但方法名被改名，要靠"参数是 `int`/`byte[]`、返回 `string`、方法体里出现 `System.Security.Cryptography` 引用"来定位。
3. `System.Text.Encoding::UTF8.GetString`——覆盖面广，会混入正常调用。
4. `System.Reflection.Module::ResolveString`——只对 `ldstr` 走元数据的情况有效，加密后基本不走这里。

动态做法：在解密方法入口下断点，把 `id → 明文` 落成字典，再离线批量替换 IL 中的 `ldstr`/`call`。静态做法：如果加密是"每个方法一个 key"（ConfuserEx `constants` 的 aggressive 模式），key 常由 `MethodDef` token 派生，可以直接枚举 token 复算，不必跑起来。

### 四种打包形态的检测差异

| 形态 | 产物 | 运行期特征 | 检测/取样本口 |
| --- | --- | --- | --- |
| 普通托管 exe | `.exe` + `.dll` | `mscoree` 承载，CLR 头正常 | 直接反编译 |
| `PublishSingleFile` | 单 exe（bundle） | 托管程序集内存映射，原生库解到 `%TEMP%\.net\` | 从 `%TEMP%\.net\<App>\<hash>\` 取 DLL；或 `--self-extract` 重打包对照 |
| `PublishTrimmed` | 裁剪后程序集 | 大量元数据被删，反射失败 | `ilspycmd` 会缺类型；看 `ILLink` 的 `TrimMode` |
| `PublishReadyToRun` | IL + 预编译 native 代码 | 首次 JIT 命中 R2R 代码，IL 仍在 | IL 可读性不变，只是多了 native 段 |
| `PublishAot` | 纯原生 PE | 无 CLR 头、无元数据、`RhpNewFast` 等符号 | 当原生逆向处理，符号表是金矿 |

单文件解包的目录名是 bundle id 的哈希，目录权限是当前用户；`DOTNET_BUNDLE_EXTRACT_BASE_DIR` 环境变量可以改基址，这一点在沙箱里常被用来把解包引到可写目录。TrimMode 在 .NET 8 默认 `partial`（对库）与 `full`（对 app）行为不同，裁剪掉的方法在反射时会抛 `MissingMethodException`，这本身就是一个"被裁剪过"的信号。

### 检测侧：CLR ETW、静态特征、内存取证

| 层 | 判据 | 复现方式 |
| --- | --- | --- |
| 静态 | `dnlib` 解析失败/表计数异常 | `dnlib` 读 `ModuleDef`，捕获 `BadImageFormatException` |
| 静态 | `#US` 熵 > 5.5 且条目数远大于字符串使用数 | 脚本统计 `#US` 条目 |
| 静态 | `MethodDef` 中 `CodeSize=2` 的占比 > 40% | dnlib 遍历方法体 |
| 运行 | `Assembly.Load(byte[])` 后无对应文件 | ETW Loader 事件 + 文件系统审计 |
| 运行 | JIT 事件暴增且集中在少数方法 | `Microsoft-Windows-DotNETRuntime`，JitKeyword `0x10` |
| 运行 | 进程加载 `clrjit.dll` 后出现 `VirtualProtect` 改代码页 | Sysmon EID 7 + ETW `Kernel-Process` |
| 内存 | 托管方法体在 JIT 后被改写 | ClrMD 枚举 `MethodDesc` 对比磁盘 IL |

`Microsoft-Windows-DotNETRuntime` 的 provider GUID 是 `e13c0d23-ccbc-4e12-931b-d9cc2eee27e4`，keyword 位：GC `0x1`、Loader `0x8`、JIT `0x10`、Exception `0x8000`。注意事件 ID 随 runtime 版本变化（.NET Framework 4.8 与 .NET 8 不同），**不要硬编码 ID**，按 provider + 事件名解析。

## 攻击链与解题流程

### Step 1 判定托管属性与目标框架

**目的**：确定是不是 .NET、跑在哪个运行时上，这决定了后面能不能用 ConfuserEx 专用工具。

**命令**：

```bash
python3 - <<'PY'
import dnfile
pe = dnfile.dnPE("sample.exe")
print("is_dotnet:", pe.net is not None)
if pe.net:
    print("runtime:", pe.net.struct.MajorRuntimeVersion, pe.net.struct.MinorRuntimeVersion)
    print("flags=0x%x ilonly=%s" % (pe.net.struct.Flags, bool(pe.net.struct.Flags & 1)))
    print("metadata rva=%#x size=%#x" % (pe.net.struct.MetaDataRva, pe.net.struct.MetaDataSize))
print("resources:", len(pe.net.resources) if pe.net else 0)
PY
```

**失败分支**：`dnfile.dnPE` 抛 `dnfile.base.MalformedError` 且 `pe.net is None`，说明 CLR 头被抹或这是 NativeAOT；用 `dumpbin /headers` 确认有无 `CLR Runtime Header` 段，再 `strings -el` 找 `System.Private.CoreLib`（NativeAOT 仍有类型名字符串）。若打印出 `runtime: 2 5` 且 `metadata rva=0`，这是被手工改坏的镜像，直接按"无效元数据"处理。

### Step 2 反编译与去混淆初筛

**目的**：用最快路径判断保护档次——能不能直接读出方法体，决定了后面是"静态还原"还是"动态 dump"。

**命令**：

```powershell
# ILSpy 命令行反编译整个程序集
ilspycmd -p -o .\decomp .\sample.dll
# de4dot 先跑一遍通用去混淆（会就地写出 sample-cleaned.dll）
.\de4dot.exe -f .\sample.dll -o .\cleaned
# 看有多少方法反编译失败
Get-ChildItem .\decomp -Recurse *.cs | Select-String "Invalid method body|not supported" | Measure-Object
```

**失败分支**：`ilspycmd` 报 `ICSharpCode.Decompiler.DecompilerException: Invalid method body` 且 de4dot 输出 `WARNING: Could not find ...`，说明是 anti-tamper 或 Necrobit，静态路线放弃，转 Step 3 动态 dump；如果 de4dot 卡在 `Detecting obfuscator...`，用 `-p un` 指定 ConfuserEx 预设强制尝试，仍失败则直接上手 ClrMD。

### Step 3 运行期方法体 dump

**目的**：拿到 JIT 之后、解密之后的方法体，绕开磁盘态加密。

**命令**：

```powershell
# 1) 抓进程快照
dotnet-dump collect -p (Get-Process sample).Id -o .\snap.dmp
# 2) 在 dump 里列出托管堆与方法
dotnet-dump analyze .\snap.dmp -c "dumpheap -stat" -c "dumpmd -n Sample.Program::Main" -c "exit"
```

**失败分支**：`dotnet-dump` 报 `Process is not a .NET process` 或 `The specified process is not running a compatible runtime`，说明是 .NET Framework 4.8 进程，改用 `procdump -ma` + `windbg` 的 `!sos` 扩展；`dumpmd` 返回 `Failed to find method` 是名字被 rename 过，改用 `dumpheap -type System.String` 从字符串往回调。

### Step 4 还原字符串与控制流

**目的**：把加密常量还原成明文，并把 `switch` 派发的控制流压回线性，得到可读的伪代码。

**命令**：

```powershell
# 用反编译产物 + 运行期字典批量替换：先用 dnlib 写回 ldstr
python .\strings_restore.py --asm .\cleaned\sample.dll --map .\strings.json --out .\restored.dll
# 控制流：de4dot 的 cflow 模块单独跑
.\de4dot.exe -f .\restored.dll --cflow --no-rename -o .\cflow.dll
```

**失败分支**：`strings_restore.py` 报 `dnlib.DotNet.Writer.ModuleWriterException: Failed to write module`，多半是强名签名过的程序集，先 `sn -R` 移除强名或加 `--strip-sn`；替换后运行时抛 `TypeLoadException`，说明改到了被 `ref proxy` 引用的方法签名，回退到"只替换 `ldstr`、不动 `call`"的最小改动策略。

### Step 5 重打包与行为验证

**目的**：确认还原后的程序集能跑、语义没变，并留下可复现证据。

**命令**：

```powershell
# 用 ILAsm 重编译（若走的是 IL 文本路线），或直接跑 dnlib 写出的 restored.dll
ilasm .\restored.il /dll /output=.\restored.dll
# 去掉强名验证以便本地加载
sn -Vr *,*
# 行为对比：原样本与还原版的输出/网络请求
.\sample.exe --selftest
```

**失败分支**：`Unhandled exception. System.IO.FileLoadException: Could not load file or assembly ... Strong name signature could not be verified`，是强名没绕过，`sn -Vr *` 只对 .NET Framework 有效，.NET Core 用 `DOTNET_` 环境变量或直接去掉签名；`ilasm` 报 `error: syntax error at token`，是 IL 文本里残留了混淆器的非法指令，改用 dnlib 二进制改写而非 IL 往返。

## 常见变体与绕过

1. **仅字符串加密（Eazfuscator 风格）** → 适用：方法体能正常反编译；差异：不需要去控制流，只要跑一次拿到解密字典。
2. **控制流 + 常量（ConfuserEx normal）** → 适用：de4dot 能识别；差异：先 cflow 再常量，顺序反了会把解密调用一起抹掉。
3. **anti-tamper（JIT hook）** → 适用：.NET Framework 4.x；差异：磁盘态方法体不可读，必须先跑起来再 dump。
4. **Necrobit（.NET Reactor）** → 适用：有 native stub；差异：IL 已不存在，只能逆 native 或动态跟踪 JIT 输出。
5. **IL 虚拟化（KoiVM/EazVM）** → 适用：出现 VM 解释器循环；差异：需要先识别 VM 指令表，再写反汇编器，工作量按周计。
6. **单文件打包 + 裁剪** → 适用：`%TEMP%\.net\` 有解包；差异：取到的是裁剪后的程序集，反射路径可能缺失。
7. **ReadyToRun** → 适用：IL 与 native 并存；差异：动态调试会跳到 native 代码，断点要下在 IL 层。
8. **NativeAOT** → 适用：无 CLR 头；差异：按原生逆向做，`Rhp*` 符号与异常表是突破口。
9. **资源内嵌 + 反射加载** → 适用：`GetManifestResourceStream` 后 `Assembly.Load`；差异：主程序集是干净的加载器，载荷全在资源里。
10. **混合模式（C++/CLI）** → 适用：`ILONLY=0`；差异：托管与原生交错，需同时用 IDA 与 dnSpy。

## 工具与脚本模板

| 工具 | 版本 | 用途与关键参数 |
| --- | --- | --- |
| dnSpyEx | 6.1.8 | 反编译 + 调试 + 编辑方法体，`Debug → Start` 附加 |
| ILSpy / ilspycmd | 8.x | 批量反编译，`ilspycmd -p -o <dir>` |
| de4dot | 3.1.41592 | 通用去混淆，`-f` 强制、`-p un` 指定 ConfuserEx |
| dnlib | 1.6.0 | 读写元数据，`ModuleDefMD.Load` + `ModuleWriter` |
| ConfuserEx | 1.6.0 | 复现保护，`-proj` 工程文件选 preset |
| .NET Reactor | 6.9.x | 商业保护对照，Necrobit 开关 |
| dotnet-dump | 8.0.x | 抓托管 dump，`collect -p <pid>` |
| dotnet-trace | 8.0.x | ETW 采集，`--providers Microsoft-Windows-DotNETRuntime:0x10:5` |
| ClrMD | 3.x | 编程枚举方法/堆，`DataTarget.AttachToProcess` |
| ILAsm/ILDasm | .NET SDK | IL 往返，`ilasm /dll` |

下面脚本用 dnlib 统计"哪些方法体不可读、`#US` 熵多高、方法体头部是否模板化"，输出一份可用于判断保护档次的 JSON。输入是程序集路径，输出到 stdout 或 `--out`。

```python
# dotnet_triage.py —— 托管程序集保护档次初筛（只读）
# 用法: python dotnet_triage.py --asm sample.dll [--out report.json]
# 依赖: pip install dnfile  （纯 Python 读 PE + 元数据，不执行样本）
# 输出: 方法体可读率 / #US 熵 / fat header 统计 / 资源数量
import argparse
import collections
import json
import math

import dnfile

def shannon(data):
    """对字节序列算 8 位香农熵，空输入返回 0。"""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(data).values())

def us_entropy(pe):
    """#US 堆整体熵：字符串被加密后会显著高于 4.5。"""
    heap = pe.net.metadata.streams.get(b"#US")
    if heap is None:
        return 0.0, 0
    raw = heap.__data__ if hasattr(heap, "__data__") else b""
    # 按 UTF-16 长度前缀切条目，统计条目数与整体熵
    count, off = 0, 1
    while off < len(raw):
        b = raw[off]
        if b & 0x80 == 0:
            size, off = b, off + 1
        elif b & 0xC0 == 0x80:
            size, off = ((b & 0x3F) << 8) | raw[off + 1], off + 2
        else:
            break
        off += size
        count += 1
    return shannon(raw), count

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asm", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()

    pe = dnfile.dnPE(a.asm)
    report = {"file": a.asm, "is_dotnet": pe.net is not None}
    if pe.net is None:
        report["verdict"] = "not-managed (NativeAOT 或原生 PE)"
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    us_h, us_n = us_entropy(pe)
    report.update({
        "runtime": "%d.%d" % (pe.net.struct.MajorRuntimeVersion,
                              pe.net.struct.MinorRuntimeVersion),
        "ilonly": bool(pe.net.struct.Flags & 0x1),
        "us_entropy": round(us_h, 3),
        "us_entries": us_n,
        "resources": len(pe.net.resources),
    })

    # 遍历 MethodDef：RVA 为 0 或首字节不是合法方法体头，说明被加密/被裁
    bad, fat, tiny, total = 0, 0, 0, 0
    for row in pe.net.mdtables.MethodDef.rows:
        total += 1
        rva = row.Rva
        if not rva:
            bad += 1
            continue
        try:
            head = pe.get_data(rva, 1)[0]
        except Exception:
            bad += 1
            continue
        fmt = head & 0x3
        if fmt == 0x2:
            tiny += 1
        elif fmt == 0x3:
            fat += 1
        else:
            bad += 1
    report.update({"methods": total, "tiny": tiny, "fat": fat, "unreadable": bad})

    if total:
        report["unreadable_ratio"] = round(bad / total, 3)
        report["fat_ratio"] = round(fat / total, 3)
    report["verdict"] = (
        "anti-tamper / Necrobit" if total and bad / total > 0.3 else
        "constants+cflow (ConfuserEx 系)" if us_h > 5.5 else
        "轻量或未加保护"
    )
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)

if __name__ == "__main__":
    main()
```

脚本只做"读"，不执行样本、不写回程序集；`unreadable_ratio > 0.3` 与 `us_entropy > 5.5` 这两个阈值是经验值，不同编译器的正常程序集 `fat_ratio` 通常在 0.1–0.3，明显偏离就说明被批量重写过。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 NativeAOT 当混淆过的托管程序集 | dnSpy 打不开、无元数据但能跑 | `dumpbin /headers sample.exe \| findstr CLR` 无输出即非托管 |
| 用 de4dot 处理 anti-tamper | 输出仍是加密方法体，运行时崩 | 先跑样本抓 JIT 后的方法体，再谈还原 |
| 认为 `sn -Vr *` 对 .NET Core 有效 | `FileLoadException: Strong name signature could not be verified` | .NET Core 不校验强名，报错说明是 .NET Framework 宿主 |
| 忽略单文件解包目录 | 找不到 DLL 就以为不是托管程序 | 设 `DOTNET_BUNDLE_EXTRACT_BASE_DIR` 重跑，看目录是否生成 |
| 直接改 `#US` 明文长度前缀 | 反编译正常但运行崩（堆偏移错乱） | 用 dnlib 重建堆，别手改偏移 |
| 用旧版 `ilspycmd` 读 .NET 8 程序集 | `Unsupported metadata version` | 升级 ILSpy 到 8.x 以上 |

## 进阶方向

- **读 ECMA-335 第 II/III 部分**：元数据表定义与 IL 指令集是唯一权威，混淆器的"非法态"都是相对这份规范定义的。
- **拆 ConfuserEx 源码的 `Protections/` 目录**：每个保护项一个子目录，anti-tamper 的 JIT hook 实现是理解"运行期解密"最好的样本。
- **ClrMD 深入**：`ClrRuntime.EnumerateMethods()` + `MethodDesc` 能拿到 JIT 后的代码地址，是动态取方法体的正路，比断点稳定。

## 参考来源

- [ECMA-335 CLI 规范](https://ecma-international.org/publications-and-standards/standards/ecma-335/) （访问于 2026-12-13）
- [ConfuserEx 官方仓库（含各保护项源码）](https://github.com/mkaring/ConfuserEx) （访问于 2026-12-13）
- [dnSpyEx 调试器](https://github.com/dnSpyEx/dnSpy) （访问于 2026-12-13）
- [ILSpy](https://github.com/icsharpcode/ILSpy) （访问于 2026-12-13）
- [de4dot 去混淆工具](https://github.com/de4dot/de4dot) （访问于 2026-12-13）
- [dnlib 元数据读写库](https://github.com/0xd4d/dnlib) （访问于 2026-12-13）
- [.NET 单文件发布文档](https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview) （访问于 2026-12-13）
- [.NET Native AOT 文档](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/) （访问于 2026-12-13）
- [Microsoft.Diagnostics.Runtime (ClrMD)](https://github.com/microsoft/clrmd) （访问于 2026-12-13）
