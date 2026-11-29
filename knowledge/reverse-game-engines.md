---
title: CTF Reverse - 游戏引擎逆向（Unity / Unreal / Godot / Cocos）
categories:
  - reverse
topics:
  - Unity IL2CPP
  - global-metadata
  - Unreal pak
  - FModel
  - Godot pck
  - Cocos jsc
  - Ren'Py
signals:
  - Assembly-CSharp.dll
  - libil2cpp.so
  - global-metadata.dat
  - .pak
  - .pck
  - assets
load_when: 题目是游戏、含 Unity/Unreal/Godot/Cocos 资源包，或需要从 il2cpp/pak/pck 中恢复逻辑与 flag。
---

# CTF Reverse - 游戏引擎逆向（Unity / Unreal / Godot / Cocos）

> **适用版本**: Unity 2019 – 6.x（IL2CPP）、Unreal Engine 4.27 – 5.6、Godot 3.x – 4.x、Cocos2d-x 3.x – 4.x
> **最后更新**: 2026-11-29
> **覆盖**: Unity Mono/IL2CPP、global-metadata 加密、Unreal pak/AES、Blueprint、Godot pck、Cocos jsc、Ren'Py rpyc
> **参考**: Il2CppDumper、Cpp2IL、FModel、UE4SS、gdsdecomp、blutter（Flutter 见另一篇）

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

- 目录含 `UnityPlayer.dll`、`GameAssembly.dll`、`global-metadata.dat`、`*_Data/`。
- 含 `.pak`、`*.uasset`、`*.uexp`、`Engine/`、`Content/`。
- 含 `.pck`、`project.godot`、`*.gdc`。
- 含 `libcocos2djs.so`、`assets/`、`*.jsc`。
- 含 `game/`、`*.rpyc`、`renpy/`。

### 5 分钟检查清单

```bash
find . -maxdepth 3 -type f | sed 's/.*\.//' | sort | uniq -c | sort -rn | head
strings -a GameAssembly.dll | grep -m5 -i "unity\|il2cpp"
xxd -l 16 game.pak
xxd -l 16 game.pck
file libil2cpp.so global-metadata.dat
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `Assembly-CSharp.dll` | Unity Mono，直接 dnSpy/ILSpy |
| `GameAssembly.dll` + `global-metadata.dat` | Unity IL2CPP，先 dump |
| `.pak` 头 `E1 12 6F 5A` | Unreal pak，找 AES key |
| `.pck` 头 `GDPC` | Godot，用 gdsdecomp |
| `.jsc` + `libcocos2djs.so` | Cocos，XXTEA 解密 |
| `.rpyc` | Ren'Py，unrpyc |

## 核心知识点

### 1. Unity Mono

`Managed/Assembly-CSharp.dll` 是 .NET 程序集，用 dnSpy、ILSpy、dotPeek 直接反编译。题目常做：

- 方法名混淆：按字符串/常量定位。
- 反射调用：搜 `GetMethod`、`Invoke`。
- 资源里的 flag：`Resources/`、`StreamingAssets/`。

### 2. Unity IL2CPP

IL2CPP 把 C# 编译成 C++ 再编译成原生代码，逻辑在 `libil2cpp.so`/`GameAssembly.dll`，符号与元数据在 `global-metadata.dat`。

标准流程：

```bash
# 1. 准备同版本 Unity 的 il2cpp 头（Il2CppDumper 自带）
Il2CppDumper global-metadata.dat libil2cpp.so out/
# 输出：dump.cs、script.json、il2cpp.h、stringliteral.json

# 2. IDA 导入 script.json（或 Ghidra 用脚本）
# 3. 按 dump.cs 的函数偏移在 so 中定位
```

替代工具：

- **Cpp2IL**：支持较新 Unity 版本，输出伪 C#。
- **Il2CppInspector**：生成 IL2CPP 类型与 C# 桩。
- **Zygisk/il2cppdumper**（Android 动态 dump）。

`global-metadata.dat` 头部 magic 为 `0xFAB11BAF`；若被加密，头部会变。常见加密：

- 整体 XOR / AES，密钥在 `libil2cpp.so` 的 `MetadataLoader` 附近。
- 只加密 header，按已知明文恢复密钥流。
- 自定义段表偏移。

恢复后必须校验 `Il2CppDumper` 能正常解析版本号（header 中的 `version`）。

### 3. Unreal Engine

`.pak` 文件头：

```text
magic 0x5A6F12E1 (小端 E1 12 6F 5A)
version, index offset, index size, index hash, ...
```

若 pak 加密，需要 AES-256 key。来源：

- `Crypto.json`（打包时生成，常随包泄漏）。
- 可执行文件中的 `-AES=` 参数、`FAES::Key` 字符串。
- UE4SS 的 `AESKey` 配置。
- 题目注释/启动脚本。

工具：

- **FModel**：GUI，支持 pak 解密、uasset 预览、导出。
- **repak**：Rust CLI，`repak unpack`。
- **unpak**：Python/C++ 解包。
- **UE4SS**：注入游戏，Lua 脚本 hook Blueprint 函数。

Blueprint 逆向：

- `.uasset` 中有 Kismet 字节码，FModel 可反编译成伪代码（部分版本）。
- UE4SS 的 `BPModLoader` 可 dump Blueprint 函数名。
- 关键逻辑常写在 C++ 或 Blueprint 中，先找 `Flag`、`Check`、`Validate` 字符串。

### 4. Godot

`.pck` 头 `GDPC`，后跟版本、文件表。工具 **gdsdecomp / GDRE Tools**：

```bash
gdre_tools --headless --recover=game.pck --output=out
```

- `.gdc` 是 GDScript 字节码，gdsdecomp 可反编译为 `.gd`。
- Godot 4.x 的 `.pck` 可能加密，密钥在可执行文件中。
- 资源 `.tscn`/`.tres` 可直接读，flag 可能在场景文本里。

### 5. Cocos2d-x

`assets/` 下常见：

- `*.js`：明文逻辑。
- `*.jsc`：XXTEA 加密的 JS 字节码/源码，密钥在 `libcocos2djs.so` 的 `jsb_set_xxtea_key` 附近。
- `project.json`、`src/settings.js`。

解密脚本（示意）：

```python
import xxtea  # pip install xxtea-py
key = bytes.fromhex("...")   # 从 so 中提取
data = open("main.jsc", "rb").read()
js = xxtea.decrypt(data, key)
open("main.js", "wb").write(js)
```

### 6. Ren'Py 与其他

- `game/*.rpyc`：Ren'Py 编译后的脚本，用 **unrpyc** 反编译。
- RPG Maker：`Game.rgss3a`/`data/*.rvdata2`，用相应解包器。
- 自定义引擎：先 `binwalk`/`strings`，找资源格式与加载函数。

## 攻击链与解题流程

### Step 1：识别引擎

按文件特征判断，不要一上来就 IDA 整个游戏。

### Step 2：解包/恢复符号

- Unity IL2CPP：先 dump.cs，再在 IDA 里按偏移看关键函数。
- Unreal：先解 pak，找 `Flag` 相关资源/蓝图。
- Godot：gdsdecomp 一把梭。
- Cocos：先找 `.js`，没有就解 `.jsc`。

### Step 3：定位校验逻辑

```bash
grep -RIn --include=*.cs -E "flag|check|verify|license" dump.cs
strings -a libil2cpp.so | grep -iE "flag|wrong|correct"
```

### Step 4：动态验证

- Unity：用 dnSpy 附加/修改，或 Frida hook `il2cpp` 函数。
- Unreal：UE4SS Lua hook。
- Godot：改 `.gd` 后重打包，或用 debugger。

### Step 5：恢复 flag

- 静态解密常量/资源。
- 动态跑校验函数，打印中间值。
- 若逻辑在 native，用 IDA + Frida 结合。

## 常见变体与绕过

- **IL2CPP metadata 加密**：找 `MetadataLoader`/`il2cpp_codegen` 初始化解密。
- **Unity 资源加密**：AssetBundle 加密，找 `AssetBundle.LoadFromMemory` 的解密函数。
- **Unreal pak 加密**：AES key 在 `Crypto.json` 或可执行文件。
- **Godot 4 pck 加密**：key 在可执行文件，需逆向 `PackedData::open`。
- **Cocos jsc 变种**：XXTEA key 被混淆，或改成 AES，跟 `jsb_set_xxtea_key` 交叉引用。
- **反调试**：Unity 的 `AntiCheat`、Unreal 的 EAC/BattlEye，CTF 少见。

## 工具与脚本模板

### Il2CppDumper

```bash
Il2CppDumper global-metadata.dat libil2cpp.so out
head -50 out/dump.cs
```

### FModel 解 pak

```text
1. 打开 FModel，设置 UE 版本
2. 添加 pak 目录
3. 输入 AES key（如已知）
4. 右键 Export
```

### gdsdecomp

```bash
gdre_tools --headless --recover=game.pck --output=recovered
find recovered -name "*.gd" | head
```

### Frida hook il2cpp

```js
const base = Module.findBaseAddress("libil2cpp.so");
const off = 0x123456;  // dump.cs 中函数偏移
Interceptor.attach(base.add(off), {
  onEnter(args) { console.log("called", args[0]); },
  onLeave(ret) { console.log("ret", ret); },
});
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 版本不匹配 | Il2CppDumper 解析失败 | 用同版本 Unity 或换 Cpp2IL |
| metadata 加密未处理 | magic 不对 | 先解密再 dump |
| pak AES key 错 | 解包乱码 | 从 Crypto.json/可执行文件找 |
| 只看资源不看代码 | flag 是动态生成 | 逆校验函数 |
| Godot 版本混用 | gdsdecomp 报错 | 用对应 3.x/4.x 版本 |
| 忽略 native 层 | C# 只是壳 | 看 `libil2cpp.so`/`*.so` |

## 进阶方向

- IL2CPP 运行时 dump（Zygisk、Frida）。
- Unreal Blueprint 字节码反编译。
- Godot GDScript 字节码 VM 逆向。
- 游戏协议逆向（配合抓包）。
- 反作弊/加壳游戏的脱壳。

## 参考来源

- [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) — 访问于 2026-11-29
- [Cpp2IL](https://github.com/SamboyCoding/Cpp2IL) — 访问于 2026-11-29
- [FModel](https://github.com/4sval/FModel) — 访问于 2026-11-29
- [repak](https://github.com/trumank/repak) — 访问于 2026-11-29
- [UE4SS](https://github.com/UE4SS-RE/RE-UE4SS) — 访问于 2026-11-29
- [gdsdecomp](https://github.com/GDRETools/gdsdecomp) — 访问于 2026-11-29
- [unrpyc](https://github.com/CensoredUsername/unrpyc) — 访问于 2026-11-29
- [AssetRipper](https://github.com/AssetRipper/AssetRipper) — 访问于 2026-11-29
