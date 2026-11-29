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

> **适用版本**: .NET Framework 4.x, .NET 6–9, Mono 6.x, Unity 2019–2023 (IL2CPP 24–31), dnSpyEx 6.x, ILSpy 8–9
> **最后更新**: 2026-11-28
> **覆盖**: CLR/IL 元数据、dnSpy/ILSpy 工作流、ConfuserEx/de4dot、Unity Mono 与 IL2CPP、global-metadata 恢复、动态调试
> **参考**: dnSpyEx, ILSpy, de4dot, ConfuserEx, Unity IL2CPP 文档, Il2CppDumper

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [.NET 程序结构](#net-程序结构)
  - [CLR 与 CIL 基础](#clr-与-cil-基础)
  - [工具链与工作流](#工具链与工作流)
  - [混淆与反混淆](#混淆与反混淆)
  - [Unity Mono 游戏](#unity-mono-游戏)
  - [Unity IL2CPP](#unity-il2cpp)
  - [动态调试与 Hook](#动态调试与-hook)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

.NET 程序不是“机器码 + 头”，而是“元数据 + CIL 字节码 + 运行时”。识别对了，逆向成本能降一个数量级：IL 是带类型信息的栈式指令，dnSpy 反编译后接近 C# 源码。

五分钟内做完：

1. `file`/`strings` 看 `mscorlib`、`.NET Framework`、`BSJB`（元数据签名）、`#~` 流。
2. 用 `dnSpy`/`ILSpy` 打开，能直接出 C# 就是 .NET；只有 `global-metadata.dat` 与 `GameAssembly.dll` 则是 IL2CPP。
3. 看是否 Unity：目录里有 `UnityPlayer.dll`、`*_Data/Managed/Assembly-CSharp.dll`、`il2cpp_data`。
4. 判断混淆：类名乱码、控制流平坦化、字符串加密、`ConfusedByAttribute`。
5. 决定路线：Mono/纯 .NET → 反编译 IL；IL2CPP → dump 元数据 + 逆向 native。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `BSJB` / `#~` / `mscorlib` | .NET 程序集 | dnSpy 反编译 |
| `Assembly-CSharp.dll` | Unity Mono | 直接反编译游戏逻辑 |
| `GameAssembly.dll` + `global-metadata.dat` | Unity IL2CPP | Il2CppDumper 恢复符号 |
| 类名 `A`/`B`/乱码 | 混淆 | de4dot 先跑一遍 |
| `ConfusedByAttribute` | ConfuserEx | 用 de4dot + 手工修 |
| 方法体是 `switch` 状态机 | 控制流平坦化 | 动态跟踪或符号执行 |
| 字符串在运行时才出现 | 字符串加密 | 断在解密函数 dump |

## 核心知识点

### .NET 程序结构

一个 .NET 程序集（PE 文件）包含：

- **PE 头**：普通 Windows PE，入口是 `_CorExeMain`（.NET Framework）或 `apphost`（.NET Core）。
- **CLR 头**：`IMAGE_COR20_HEADER`，指向元数据与 IL。
- **元数据**：`#~`（表流）、`#Strings`、`#US`（用户字符串）、`#Blob`、`#GUID`。
- **IL 代码**：每个方法体的字节码，配合 `MethodDef` 表定位。

关键概念：

- **Token**：4 字节，高 1 字节是表类型，低 3 字节是行号；IL 指令用 token 引用方法/字段/类型。
- **Assembly / Module / Type / Method**：元数据表层级。
- **强名称签名**：`snk`，只影响完整性，不影响反编译。

CTF 里常见“单文件 exe + 几个 dll”，或“Unity 游戏的 Managed 目录”。

### CLR 与 CIL 基础

CIL 是栈式虚拟机指令集。常见指令：

| 指令 | 含义 |
|---|---|
| `ldarg.0` / `ldloc.0` | 加载参数/局部变量 |
| `ldc.i4.5` / `ldstr` | 加载常量/字符串 |
| `call` / `callvirt` | 调用静态/虚方法 |
| `newobj` | 创建对象 |
| `stfld` / `ldfld` | 写/读字段 |
| `brtrue` / `beq` | 条件跳转 |
| `ret` | 返回 |

栈式语义让反编译很直观：`ldstr "flag{"` + `call Console.WriteLine` 就是打印。混淆器会插入 `nop`、`br` 跳转、无意义栈操作，但类型信息仍在。

对 CTF 来说，IL 层能直接看到：比较逻辑、常量、加密算法调用、P/Invoke 目标。

### 工具链与工作流

| 工具 | 用途 |
|---|---|
| dnSpyEx | 反编译 + 调试 + 编辑 IL |
| ILSpy | 反编译，导出工程 |
| dotPeek | JetBrains 反编译器 |
| monodis / ildasm | 命令行 IL 反汇编 |
| ilasm | IL 汇编回程序集 |
| de4dot | 通用反混淆 |
| ConfuserEx | 混淆器（也用于研究） |
| Frida / ScyllaHide | 动态 hook/反反调试 |

标准流程：

1. `dnSpy` 打开，找 `Main` 或入口类。
2. 读逻辑，定位校验函数；必要时右键“编辑方法”改 IL 直接绕过。
3. 若混淆，先 `de4dot` 处理，再人工修控制流。
4. 若 IL2CPP，转 `Il2CppDumper` 路线。

dnSpy 的“编辑 IL 指令”可以直接把 `brfalse` 改成 `brtrue`、把返回值改成 1，适合快速验证逻辑假设。

### 混淆与反混淆

**ConfuserEx** 常见保护：

- 重命名（`A.B.C`）；
- 控制流平坦化（switch + 状态变量）；
- 常量加密（字符串/数字在运行时解密）；
- 引用代理（`call` 经过代理方法）；
- 反调试/反篡改（`AntiDebug`、`AntiTamper`）；
- 资源加密。

**de4dot** 能自动处理大部分旧版 ConfuserEx/Agile.NET/.NET Reactor 的字符串与代理，但对新版控制流平坦化效果有限。手工思路：

1. 断在解密函数返回处，dump 解密后的字符串/方法体；
2. 用 dnSpy 的“分析”看调用图，跳过代理层；
3. 对平坦化，找状态变量与 `switch` 的映射，写脚本还原基本块顺序；
4. 对 AntiTamper，直接 patch 校验函数或 hook `Module.cctor`。

**其他混淆器**：Obfuscar（轻量重命名）、SmartAssembly（字符串加密 + 资源）、Babel、Eazfuscator。识别特征是自定义 attribute 或异常的表结构。

### Unity Mono 游戏

Unity 用 Mono 时，游戏逻辑编译到 `Managed/Assembly-CSharp.dll`，可直接用 dnSpy 打开。常见结构：

- `Assembly-CSharp.dll`：用户脚本；
- `Assembly-CSharp-firstpass.dll`：插件；
- `UnityEngine*.dll`：引擎 API；
- `*_Data/Managed/`：全部托管程序集。

CTF 里常见题型：

- flag 校验在 `Update`/`Start` 里，直接读 C# 逻辑；
- flag 被拆成多段存在 `Resources`/`ScriptableObject`；
- 用 `PlayerPrefs` 存进度，改注册表/文件即可；
- 加密的资源用 `AssetStudio`/`AssetRipper` 解包。

注意 Unity 的 `Resources.Load` 资源打包在 `.assets` 里，不在 dll 中。

### Unity IL2CPP

IL2CPP 把 C# 转成 C++ 再编译成 native，托管 dll 只剩“元数据壳”，真实逻辑在 `GameAssembly.dll`（或 `libil2cpp.so`）。关键文件：

- `global-metadata.dat`：类型/方法/字符串元数据；
- `GameAssembly.dll` / `libil2cpp.so`：native 代码；
- `*_Data/il2cpp_data/Metadata/`：同上（平台差异）。

恢复流程：

1. `Il2CppDumper` 输入 `GameAssembly.dll` + `global-metadata.dat`，输出 `dump.cs`、`il2cpp.h`、符号脚本；
2. 用 `dump.cs` 找到目标方法，拿 RVA；
3. 在 IDA/Ghidra 里按 RVA 定位函数，结合 `il2cpp.h` 的结构体还原；
4. 字符串在 `global-metadata.dat` 里，可用 `strings` 或 Il2CppDumper 的 stringliteral 输出。

常见坑：Unity 版本与 Il2CppDumper 不匹配导致元数据解析失败；`global-metadata.dat` 被加密（需要先 dump 解密后的版本）；方法被 stripping（`link.xml` 保留的才在）。

### 动态调试与 Hook

- **dnSpy 调试**：附加到进程，断点、看局部变量、改 IL；适合 Mono/.NET。
- **Unity 调试**：Mono 可用 `dnSpy` 附加；IL2CPP 只能 native 调试（x64dbg/IDA），配合 Il2CppDumper 的符号。
- **Frida**：hook `Assembly-CSharp.dll` 的方法（Mono）或 native 函数（IL2CPP）；适合绕过校验。
- **CE (Cheat Engine)**：改内存中的分数/flag 缓冲区。

动态调试的最大价值是“让程序自己解密”：断在 `Console.WriteLine` 或比较函数前，直接看参数。

## 攻击链与解题流程

### Step 1：判定类型

```bash
file chall.exe
strings -a chall.exe | grep -E "mscorlib|BSJB|global-metadata|Unity"
```

有 `BSJB` → .NET；有 `Assembly-CSharp.dll` → Unity Mono；有 `GameAssembly.dll` → IL2CPP。

### Step 2：反编译入口

dnSpy 打开，找 `Main`/`Start`/`Update`；Unity 游戏从 `Assembly-CSharp.dll` 的 `GameManager`/`Player` 类入手。

### Step 3：读校验逻辑

找字符串比较、`MD5`/`SHA` 调用、字符数组异或。IL 层能直接看到常量和循环。

### Step 4：处理混淆

先 `de4dot`，再人工修；对字符串加密，断在解密函数返回处批量 dump。

### Step 5：IL2CPP 恢复

`Il2CppDumper` → `dump.cs` → 找方法 RVA → IDA 定位 → 还原算法。

### Step 6：验证与输出

在 dnSpy 里改 IL 绕过校验，或写脚本重算 flag；Unity 题注意 flag 可能由多段拼接。

## 常见变体与绕过

- **反调试**：`Debugger.IsAttached`、`CheckRemoteDebuggerPresent`；patch 或 hook。
- **AntiTamper**：方法体加密，运行时解密；dump 解密后的模块。
- **动态加载**：`Assembly.Load(byte[])` 从资源加载；断在 `Load` 后 dump。
- **AOT/ReadyToRun**：.NET 6+ 的预编译，仍有 IL 元数据，可反编译。
- **NativeAOT**：无 IL，按 native 逆向处理。
- **Unity 资源加密**：`AssetBundle` 加密，先找解密 key（常在 dll 里）。

## 工具与脚本模板

```bash
# 1. 识别
file chall.exe
strings -a chall.exe | grep -E "BSJB|mscorlib|global-metadata"

# 2. 命令行反汇编
monodis --output=chall.il chall.exe
ildasm /out=chall.il chall.exe

# 3. 反混淆
de4dot chall.exe -o chall_clean.exe

# 4. IL2CPP dump
Il2CppDumper.exe GameAssembly.dll global-metadata.dat out/
```

```csharp
// 5. dnSpy 里常见的校验模式（反编译结果）
static bool Check(string s) {
    if (s.Length != 32) return false;
    for (int i = 0; i < 32; i++)
        if ((s[i] ^ 0x5a) != target[i]) return false;
    return true;
}
```

```python
# 6. 从 IL 常量还原 flag（示例）
target = [0x3b, 0x2c, ...]
print(''.join(chr(c ^ 0x5a) for c in target))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| dnSpy 打不开/报错 | 不是 .NET 或元数据损坏 | 先 `file`/`strings` 确认 |
| 反编译只有 `throw null` | 方法被混淆/剥离 | de4dot 或动态 dump |
| IL2CPP dump 失败 | 版本不匹配/元数据加密 | 换 Il2CppDumper 版本，先解密 |
| 改了 IL 保存后无法运行 | 强名称/签名校验 | 关闭签名验证或重签名 |
| Unity 逻辑找不到 | 在 IL2CPP 里 | 走 native 路线 |
| 字符串是乱码 | 字符串加密 | 断在解密函数 |
| 调试器被检测 | 反调试 | patch `Debugger.IsAttached` |

验证：先确认运行时类型，再确认反编译结果能对得上程序行为；改 IL 后必须实际运行验证。

## 进阶方向

- ConfuserEx 控制流平坦化的自动化还原。
- .NET AOT/NativeAOT 的逆向。
- Unity IL2CPP 的 `global-metadata` 加密与自定义混淆。
- 用 `dnlib`/`Mono.Cecil` 写批量反混淆脚本。
- 游戏外挂/反作弊视角的 Unity 内存修改。

## 参考来源

- [dnSpyEx](https://github.com/dnSpyEx/dnSpy) — 访问于 2026-11-28
- [ILSpy](https://github.com/icsharpcode/ILSpy) — 访问于 2026-11-28
- [de4dot](https://github.com/de4dot/de4dot) — 访问于 2026-11-28
- [ConfuserEx](https://github.com/mkaring/ConfuserEx) — 访问于 2026-11-28
- [Unity IL2CPP 文档](https://docs.unity3d.com/Manual/IL2CPP.html) — 访问于 2026-11-28
- [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) — 访问于 2026-11-28
- [.NET Managed Execution Process](https://learn.microsoft.com/en-us/dotnet/standard/managed-execution-process) — 访问于 2026-11-28
- [Frida](https://github.com/frida/frida) — 访问于 2026-11-28
