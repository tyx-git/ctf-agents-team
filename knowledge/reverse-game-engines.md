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

> **适用版本**: Unity 2019–6.x（IL2CPP）、Unreal Engine 4.27–5.6、Godot 3.x–4.x、Cocos2d-x 3.x–4.x、Ren'Py 7–8
> **最后更新**: 2026-12-14
> **覆盖**: Unity Mono/IL2CPP 与 metadata 加密、Unreal pak/iostore/AES、Blueprint、Godot pck、Cocos jsc、Ren'Py rpyc
> **参考**: Il2CppDumper、Cpp2IL、FModel、UE4SS、gdsdecomp、unrpa
> **边界**: 本文只讲「引擎容器与脚本层怎么拆」；原生代码层反编译见 `knowledge/reverse-ida-ghidra.md`，Flutter/Dart 见 `knowledge/reverse-dart-flutter.md`，.NET 程序集混淆见 `knowledge/reverse-dotnet-obfuscation.md`。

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

- 目录里有 `Assembly-CSharp.dll`、`GameAssembly.dll`、`libil2cpp.so`、`global-metadata.dat` → Unity。
- 有 `x.upak` 或 `p.pak`+`p.utoc`/`p.ucas`，或文件夹 `Engine/`、`Project/` → Unreal。
- 有 `*.pck`、`*.import`、`project.binary` → Godot。
- 有 `assets/`、`src/`、`*.jsc`、`libcocos2djs.so` → Cocos2d-x/Creator。
- 有 `*.rpyc`、`game/`、`renpy/` → Ren'Py。
- 有 `*.love` → LÖVE/LuaJIT。

### 5 分钟检查清单

```bash
file * | head -30
find . -maxdepth 3 -iname '*.dll' -o -iname '*.so' -o -iname '*.pak' \
  -o -iname '*.pck' -o -iname '*.jsc' -o -iname '*.rpyc' | head -40
strings -a game.exe | grep -iE 'unity|il2cpp|unreal|godot|cocos' | head
strings -a global-metadata.dat 2>/dev/null | head -5
xxd -l 32 p.pak; xxd -l 32 data.pck
```

判读：`global-metadata.dat` 前 4 字节应为 `AF 1B B1 FA`（小端 0xFAB11BAF），不符说明被加密；`p.pak` 魔数为 `E1 12 6F 5A`（UE4）；`pck` 魔数为 `GDPC`（Godot 3）或 `GDPC` + 版本（Godot 4）。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 只有 `Assembly-CSharp.dll` | Unity Mono，直接 dnSpy 反编译 |
| 有 `libil2cpp.so` 无 dll | Unity IL2CPP，需 dump metadata |
| `global-metadata.dat` 头不对 | metadata 被加密/魔改 |
| `.pak` 但 FModel 打不开 | AES 加密或 iostore（utoc/ucas） |
| `.pck` 有 `GDPC` | Godot，用 gdsdecomp |
| `.jsc` 但 xxd 是乱码 | XXTEA 或自定义加密 |

## 核心知识点

### 1. Unity：Mono 与 IL2CPP 的分叉判断

Unity 有两种脚本后端。Mono 时代逻辑在 `Assembly-CSharp.dll`（.NET 程序集，可用 dnSpy/ILSpy 直接反编译、甚至直接改 IL 重打包）。IL2CPP 时代逻辑被 AOT 编译进 `GameAssembly.dll`（Windows）或 `libil2cpp.so`（Android），C# 只是元数据：方法名、类型、字符串都在 `global-metadata.dat` 里，真正的机器码在原生库里。

判断方法：看有没有 `Data/Managed/Assembly-CSharp.dll`。有 → Mono；只有 `GameAssembly.dll` + `Data/Managed/Metadata/global-metadata.dat` → IL2CPP。

Mono 路线简单到不值得展开：dnSpy 打开、找 `Flag`/`Check`/`Main`、必要时用 `SimpleAssemblyExplorer` 改 IL。真正的难点是「dll 被混淆」——ObsCure、ConfuserEx、.NET Reactor 都会改控制流，见 .NET 混淆那一篇。

IL2CPP 路线要三步：**dump 元数据**（拿到类/方法/字段的结构与 RVA）、**反编译原生库**（IDA/Ghidra，按 dump 出的地址定位函数）、**对齐字符串**（C# 字符串在 metadata 里是 UTF-8 索引，dump 后能恢复）。IL2CPP 的核心概念是：

- `Il2CppCodeRegistration`：全局函数指针表，含 `methodPointers`、`invokerPointers`。
- `Il2CppMetadataRegistration`：类型/字段/方法描述符表，含 `types`、`methodSpecs`。
- `Il2CppImage`/`Il2CppAssembly`：程序集入口，`global-metadata.dat` 的头部指向这些表的偏移。

Il2CppDumper 做的就是「解析这四张表 → 输出 `dump.cs` + `script.py`（给 IDA 批量重命名）」。版本匹配是第一道坎：metadata 头里的 `version` 字段（24–31）决定结构布局，2019.4 与 2021.3 的 `Il2CppGlobalMetadataHeader` 长度不同，用错版本的 dumper 会偏移错位、输出垃圾。

除了版本，还要看「脚本后端是否真的 IL2CPP」：Unity 6 之后部分平台走 `libil2cpp.so` + 符号表剥离，但 `methodPointer` 仍能被 dump 出来；而 IL2CPP 的「剥离（strip）级别」会决定 dump.cs 里还剩多少方法。`Managed Stripping Level = High` 时，大量 getter/setter 被内联或删除，dump.cs 里看不到它们，但原生库里仍有对应代码——这时要靠 `Il2CppMethodDefinition.token` 与 RVA 反查，而不是只看名字。

### 2. IL2CPP 元数据：加密、魔改与 dump 失败处理

`global-metadata.dat` 的默认魔数是 `0xFAB11BAF`（文件头小端 `AF 1B B1 FA`）。若不符，通常是厂商做了加密：常见手法有整文件 XOR、头 0x100 字节换表、把 metadata 藏进 `libil2cpp.so` 的资源节（`il2cpp` 自定义段）、或运行时解密后 `mmap`。

处理顺序：

1. `xxd -l 64` 看头，`binwalk` 看是否有压缩/加密容器。
2. 搜 `FAB11BAF` 的字节序变体（`AF 1B B1 FA`、`FA B1 1B AF`）在全文件出现的位置。
3. 若是运行时解密，dump 进程内存：Android 用 `frida` 在 `il2cpp_init` 之后 dump `libil2cpp.so` 的 `rw-` 段与 metadata 映射区。
4. 拿到明文后用 Il2CppDumper 的 `--metadata` 指定文件、`--unity-version` 指定版本。

dump 后缺少 method pointer（全 0）说明 `Il2CppCodeRegistration` 被抹掉或指针被重定位；这时改用 Cpp2IL 的 `--analysis-level` 走「从 metadata 反推 + 与原生库交叉」的路径，或者手工在 IDA 里按 `Il2CppMethodDefinition.methodIndex` 找 `methodPointers` 数组。

还有一种「strings 加密」变体：metadata 完整，但字符串字面量在运行时才解密（`metadata->stringLiteral` 指向密文，首次访问时解密）。表现是 dump 出的字符串是乱码，但函数名正常。解法是在 `frida` 里 hook `il2cpp_string_new` 或直接在解密函数返回处下断，批量导出。

Cpp2IL 的优势在于「不需要准确的版本」：它把 metadata 与原生库一起做启发式对齐，输出 `cpp2il_out/` 里的 `.cs` 与 `.il`。参数上，`--game-path` 指游戏目录、`--exe-name` 指定主程序、`--analysis-level` 从 `None` 到 `InstructionSubstrate`（越高越慢越准），`--output-to` 指定目录。遇到 Il2CppDumper 崩溃的样本，先换 Cpp2IL；反之 Cpp2IL 卡在 `Il2Cpp` 版本识别时，用 Il2CppDumper 的 `--force-version` 硬指版本。两条路都不通时，说明样本对 metadata 做了「结构级魔改」，只能手工在 IDA 里按字符串交叉引用硬找。

### 3. Unreal：pak、iostore 与 AES

UE4/UE5 的资源打包格式有两条线：

- **传统 `.pak`**：魔数 `0x5A6F12E1`（小端 `E1 12 6F 5A`），头里有 `Magic`、`Version`、`IndexOffset`、`IndexSize`。版本 8（UE4.21+）之后索引是「加密+压缩」的，`IndexOffset` 指向的块可能是 AES 加密。
- **iostore（UE5 默认）**：`.utoc`（table of contents）+ `.ucas`（data），逻辑上等价 pak，但索引结构完全不同，需要 FModel 或 ZenTools。

AES 加密的判据：`.pak` 头正常但索引解不开、FModel 报「AES key invalid」。Key 通常硬编码在游戏主程序里（`-aes=` 参数、`FAES` 结构、`AES_KEY` 字符串附近），搜索思路：在主 exe 里找 32 字节高熵常量（`findcrypt`/`binwalk -E`），或在 `strings` 里找 `0x[0-9A-F]{64}`。

拿到 key 后 FModel 的配置是 `AES Key = <64 hex>`；`.utoc` 还需要 `Mapping File`（`Mappings.usmap`），否则属性名全是 `None`。USMAP 可以从游戏版本对应的社区映射库拿，或用 `UnrealMappingsDumper` 从运行时 dump。

pak 的版本差异也要留意：UE4.27 的 pak 默认 `Version=11`，UE5 起压缩块改用 Oodle，`repak` 支持 `V5`–`V11`；用错版本重打包会让游戏读不出索引。验证方法不是「能解开」而是「解开后文件数与索引里的 record 数一致」，`repak list | wc -l` 与导出文件数对不上就说明读错了段。

AES key 的常见藏法还有三种：主程序里以 `FAES::FAESKey` 结构存在（32 字节紧跟 4 字节长度）、`CryptoKeys` 表内嵌在 `DefaultEngine.ini`、或从服务器下发后写进注册表。前两种静态可搜，第三种必须在启动后 dump —— 用 `frida` hook `FAES::DecryptData` 直接读入参。

`.pak` 的解包顺序：`repak list` 看条目 → `repak unpack` 导出；iostore 用 `FModel` 批量导出。若 pak 里有 `.uasset`（蓝图/资源），FModel 能把它转成 JSON 看属性；真正的逻辑（蓝图字节码）需要 UE4SS 或 `Kismet` 反编译。

### 4. Unreal 逻辑：蓝图、UE4SS 与 uasset 里的 flag

蓝图的「编译产物」是 `UBlueprintGeneratedClass` + 字节码（`ScriptBytecode`），存在 `.uasset` 的 `Function` 里。反编译路径有两条：

- **UE4SS**：注入游戏进程，dump 蓝图、Lua 脚本、调用 `UObject` 反射系统，能直接看到函数体。
- **离线解析**：`FModel` 导出 JSON 后按 `ScriptBytecode` 解析（操作码表随 UE 版本变化），或用 `UAssetAPI` 读属性。

CTF 题里最常见的形态是「flag 由蓝图拼装」：`AppendString` 节点串起来，离线看 JSON 的 `Default__...` 就能拼出 flag；或者「蓝图调用 C++ 函数」做校验，逻辑在 exe 里。

`usmap` 的作用是把 `FName`（属性名）映射回字符串。没有它，反编译结果里全是 `FName(0x1A2B)`，只能靠属性值猜。`Mappings.usmap` 与引擎版本强绑定，UE5.3 的映射不能用在 5.4 上——版本混用会读出错误类型，表现为「属性存在但值是垃圾」。

`iostore` 还有一个坑：`.ucas` 里存的是压缩块，`.utoc` 记录每个 chunk 的偏移与压缩方式（Oodle/Zstd）。Oodle 是私有算法，社区工具只能调官方 DLL；没有 DLL 时 FModel 会跳过这些块，导出结果是缺文件的——遇到「导出目录里少一半文件」先怀疑压缩。

uasset 里真正能「看到逻辑」的字段是 `UFunction.ScriptBytecode`（蓝图节点编译后的字节码）与 `UStruct.Children`（属性布局）。UAssetAPI 的读法是 `new UAsset(path, engineVersion, mappings)`，其中 `engineVersion` 用 `UE4Version.VER_UE4_27` 之类枚举，`mappings` 传 `.usmap` 的 `Usmap` 对象；缺 mappings 时属性名只能是索引，读出来的对象结构对但名字全错。拿到 `ScriptBytecode` 后，按 UE 的 `EExprToken` 表解析（`EX_AppendString`、`EX_CallMath`、`EX_JumpIfNot`），一条条还原成伪代码，flag 常在 `EX_AppendString` 的参数里。若 `.uasset` 是 UE5 的 `cooked` 格式，还要先过 `Zen` 解压，否则 UAssetAPI 会报「unknown tag」。

### 5. Godot：pck、gdsdecomp 与脚本恢复

Godot 的资源包是单个 `.pck`（或 Android 的 `assets/*.pck`）。文件头是：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | `GDPC` | 魔数（Godot 3/4 相同） |
| 4 | `pack_version` | 1（3.x）、2（4.0+） |
| 8 | `ver_major/minor/patch` | 引擎版本 |
| 16 | `flags` | 是否加密、是否相对路径 |
| 20 | `file_base` | 4.x 中为 0 |

pck 可能加密（`flags & 1`），Godot 3 用 `key`（32 字节）做 AES-256-CBC 的「目录加密」，Godot 4 换成 `AES-256-CTR` + 每个文件独立 nonce。加密 key 在导出的可执行文件里（`GODOT_ENCRYPTION_KEY` 或 `--key`），搜 32 字节高熵常量。

工具首选 **gdsdecomp**（GDRE Tools）：它内置「从 exe 提取 key」、解密、导出 `.tscn`/`.gd`/资源。导出后 `.gd` 是 GDScript 源码。若脚本被编译成字节码（导出时勾了「二进制 token」），gdsdecomp 也能反编译回接近源码的形式。

Godot 4 的 `.godot` 目录在 pck 里也有一份，`global_script_class_cache.cfg` 能看到所有脚本路径——比盲搜 `.gd` 快。Android APK 里 pck 通常在 `assets/` 下，包名目录里还可能有一份 `data.pck`。

Godot 4 的资源是 `.res`/`.tscn`/`.tres`，二进制 `.res` 的前 4 字节是 `RSRC`，文本 `.tscn` 是 `[gd_scene ...]`。gdsdecomp 的 `--recover` 既能解 pck 也能把 `.res` 转成 `.tscn`，还能把字节码 `.gd` 反编译成源码；`--headless` 适合 CI。加密 pck 需要 `--key`，key 是 64 位 hex 字符串（32 字节），在导出模板的 `godot.console.exe` 里以明文常量形式出现，搜 `strings | grep -E '^[0-9a-f]{64}$'` 能直接命中。Godot 3 的 pck 加密是「只加密目录表」，即使 key 错也可能导出一部分文件——这类半成功最容易骗人，务必要用 `.gd` 内容能否读通作为判据。

### 6. Cocos：jsc、XXTEA 与 Lua

Cocos2d-x 项目的脚本是 `.js`，发布时编译成 `.jsc`（字节码）。判断是否加密：`.jsc` 前 4 字节若为 `0x1B 0x4C 0x75 0x61`（`\x1bLua`）是 LuaJIT 字节码；若是 `XXTEA`、`Cocos` 之类明文头，说明是自定义封装；完全高熵则是 XXTEA 加密。

Cocos2d-x 的默认加密是 XXTEA，key 是 16 字节，通常放在 `libcocos2djs.so` 的 `xxteaKey` 或 `AppDelegate.cpp` 的 `setXXTEAKey` 附近。找到 key 后用 `xxtea-decrypt` 解出 `.jsc`，再用 `cocos-jsc` 工具反编译成 `.js`。

Cocos Creator（不是 2d-x）的项目结构是 `assets/` + `src/`，脚本是 `.js` 明文（可能被 `uglify` 混淆），资源是 `.json`/`.bin`。加密的 Creator 项目用 `settings.js` 里的 `encrypt` 配置与自定义 key，这类题多数靠「找 key + 官方解密函数」解决，而不是硬逆字节码。

Lua 系（`xlua`、`tolua`）的 `.luac` 头是 `\x1bLua` 加版本字节（5.1/5.3/5.4 不同），反编译用 `unluac`（5.1）或 `luadec`。若 `.luac` 被 `opcode` 混淆（网易的 `xlua` 常见），先找 `luaU_undump` 的 `opcode` 重映射表，再反编译。

Cocos Creator 3.x 之后脚本是 TS 编译的 `.js`，放在 `assets/main/index.js` 之类路径；加密版本会用 `cc.assetManager` 的自定义 `pipeline` 在加载时解密，key 同样在原生库里。这一步的判断技巧：直接 `strings` 搜项目类名（`cc.`、`Game`、`Player`），如果明文搜不到再看加密配置。

`.jsc` 反编译不完整时（比如用了 cocos 的 `jsb` 绑定），退回「动态」：`frida` hook `spidermonkey` 的 `evaluate` 或 `JS_ExecuteScript`，在脚本加载后 dump 已解析的函数源码（V8/SM 里通常保留 `toString`）。

另一个常见结构是 `project.json` + `assets/` 的「散装」发布：`.json` 里的 `uuids` 与 `.bin` 资源一一对应，改 JSON 就能改资源映射。CTF 里如果 flag 藏在资源里，只需要按 `project.json` 的 `paths` 反查 uuid，再拿 `import` 目录下的对应文件，不必解全部资源。

### 7. Ren'Py 与其他：rpyc、rpa、love

Ren'Py 的脚本 `.rpy` 编译成 `.rpyc`（Python 字节码 + 少量元信息）。反编译工具 `unrpyc` 支持 7.x/8.x，输出接近原始 `.rpy`；资源在 `.rpa` 里（`RPA-3.0` 头），`unrpa` 解包。Ren'Py 的 flag 常藏在 `game/script.rpyc` 的字符串里，直接 `strings` 也能捞到。

LÖVE 的 `.love` 是 zip，改名为 `.zip` 解开即得 `main.lua` + 资源；若 `.lua` 被 `luac` 编译，同上用 `unluac`。

通用兜底：几乎所有引擎的「字符串常量」都留在二进制或资源里，`strings -e l`（UTF-16）与 `strings -n 6` 常能直接捞到 flag；资源里的图片可以 `binwalk`/`steghide` 再挖一层。

RPG Maker（MV/MZ）的 `.rpgmvp`/`.png_` 是「PNG 头被替换 + 尾部异或」的简单加密，key 在 `www/data/System.json` 的 `encryptionKey`（32 位 hex），解密脚本到处都有；XP/VX 的 `.rgssad` 是固定 XOR key 的包，`rgssad-extractor` 直接解。Wolf RPG 的 `.wolf` 包同理。

自研引擎的判据是「没有引擎指纹，但有 zlib/自定义头」：先用 `binwalk -e` 看内嵌压缩流，再对无扩展名文件做 `xxd` 头比较，找「同一位置相同 4 字节、后续内容高熵」的文件——那 4 字节就是魔数；把魔数当锚点用 `grep -c` 统计出现次数，能快速判断包内条目结构。

Ren'Py 8 的 `.rpyc` 是 Python 3.9 字节码，`unrpyc` 的 `decompile.py` 要指定 `--try-harder` 才能处理被混淆的跳转；`.rpa` 的 `RPA-3.0` 头后面是「key 与 offset 的异或表」，`unrpa` 支持 `-l` 列表与 `-x` 解包。Ren'Py 的存档（`.save`）是 zlib 压缩的 pickle，里面可能存着运行时跑出的 flag。

最后一条通用经验：游戏题的 flag 九成在「最后一步校验」附近，而不是深藏在引擎里。先 `strings` 全集搜 `flag{`、`CTF{`、`FLAG=`，再按引擎拆容器，通常比先拆引擎再找快一个数量级。

## 攻击链与解题流程

### Step 1：识别引擎与打包形态

**前置条件**：拿到游戏目录或 APK/IPA。

**命令**：

```bash
find . -maxdepth 3 \( -iname '*.dll' -o -iname '*.so' -o -iname '*.pak' \
  -o -iname '*.utoc' -o -iname '*.pck' -o -iname '*.jsc' -o -iname '*.rpyc' \) -print
strings -a "$(find . -name '*.exe' | head -1)" | grep -iE 'unity|unreal|godot|cocos|renpy' | head
```

**预期输出**：明确的引擎指纹与包路径。

**失败分支**：

- 没有任何特征文件 → 可能是自研引擎，回到 `knowledge/reverse-ida-ghidra.md` 走原生逆向。
- 只有 `.pak` 没有 `.exe` → 服务器端资源，直接解包即可。

### Step 2：解包与解密

**前置条件**：已知引擎；已知是否加密。

**命令**：

```bash
# Unity IL2CPP
Il2CppDumper libil2cpp.so global-metadata.dat out/
# Unreal
repak list p.pak && repak unpack p.pak out/
# 或 FModel（AES key: 64 hex）
# Godot
gdsdecomp --recover out/ data.pck
# Cocos
xxtea-decrypt key.bin src/assets/main.jsc main.js
```

**预期输出**：`dump.cs`、导出的 `.uasset`/JSON、`.gd` 源码、`.js` 源码。

**失败分支**：

- IL2CPP 报 metadata 版本不符 → 换 dumper 版本或用 Cpp2IL。
- pak 报 AES → 在主程序找 32 字节 key。
- pck 打不开 → 提取 key 后重试。

解包结果要「对账」：导出文件数、目录结构与引擎内清单（`repak list`、pck 的 `file_count`）逐项比对，缺条目通常是加密块被跳过或路径大小写不一致。

### Step 3：定位校验逻辑

**前置条件**：已导出可读脚本/资源。

**命令**：

```bash
grep -rn "flag\|correct\|wrong\|check" out/ | head -30
jq -r '.Exports[]? | select(.ObjectName | test("Flag|Check";"i"))' out/*.json 2>/dev/null | head
```

**预期输出**：候选函数/蓝图/脚本文件。

**失败分支**：

- 全是混淆名 → 按字符串交叉引用（x64dbg 断在 `MessageBox`/`printf`）。
- 逻辑在原生库里 → 用 dump 出的 RVA 回 IDA 定位。

定位时优先看「数据流末尾」：`strcmp`/`memcmp` 的第二个参数、`MessageBox` 的文本、`File.WriteAllText` 的内容。这三处几乎是所有 flag 题的必经之路，比猜函数名快。

### Step 4：恢复算法与数据

**前置条件**：已定位校验函数；已知输入输出形态。

**命令**：

```bash
# 动态验证：在关键比较处下断，读寄存器/内存
frida -U -f com.game.app -l hook.js   # hook strcmp / memcmp
```

**预期输出**：输入与期望值的对应关系，或直接拿到明文 flag。

**失败分支**：

- 反调试拦住 frida → 换静态：把比较逻辑抠出来用 Python 重写。
- 逻辑依赖资源表 → 回到 Step 2 补齐解包。

恢复算法时先「单点验证」：构造一个已知输入，看服务端/客户端返回是否与预期一致；确认输入输出关系后再批量求解，否则容易把「校验顺序」误当成「算法错误」，白写几百行脚本。

### Step 5：打包验证与提交

**前置条件**：已恢复 flag 或需提交修改后的包。

**命令**：

```bash
# 需要重打包时
repak pack out/ new.pak --version V11
gdsdecomp --pck out/ new.pck
```

**预期输出**：新包能被游戏加载、flag 校验通过。

**失败分支**：

- 重打包后游戏崩溃 → 版本/对齐/signature 不匹配，回到原包对比头字段。
- 校验还看文件 hash → 需要同步改校验逻辑或找 hook 点。

多数 CTF 题到 Step 4 就结束，Step 5 只在「需要替换资源/改关卡」时出现。真要重打包，先备份原包、只改一个文件、确认能被加载，再批量改——一次改十个文件出问题的概率是单文件的好几倍，而且难定位。

## 常见变体与绕过

- **IL2CPP metadata 加密**：整文件 XOR、头换表、藏进 `.so` 资源节。
- **Unity 字符串运行时解密**：dump 出乱码但函数名正常。
- **Unreal iostore + Oodle**：`.utoc`/`.ucas`，需要官方 DLL。
- **Unreal AES + usmap**：没有映射文件时属性名全是 `None`。
- **Godot 4 分块加密**：CTR + 每文件 nonce。
- **Cocos XXTEA**：key 在 `.so` 的 `xxteaKey`。
- **Cocos opcode 混淆**：`luaU_undump` 表被重映射。
- **Ren'Py 8 的 `.rpyc`**：Python 3.9 字节码，需新版 unrpyc。
- **自研引擎**：资源头自定义，靠 `binwalk` + `xxd` 猜结构。
- **Web 游戏（WebGL）**：`.wasm` + `.data`，见 wasm 篇。
- **Android 分包**：`split_*.apk` 里才有主资源。

## 工具与脚本模板

- **Il2CppDumper**：IL2CPP metadata dump。
- **Cpp2IL**：另一条 IL2CPP 路线，支持加密 metadata。
- **dnSpy / ILSpy**：Mono 程序集反编译。
- **frida**：运行时 dump、hook。
- **FModel**：Unreal 资源浏览与导出。
- **repak**：`.pak` 解包/重打包。
- **UE4SS**：蓝图与 Lua dump。
- **UAssetAPI**：离线解析 `.uasset`。
- **UnrealMappingsDumper**：生成 `.usmap`。
- **gdsdecomp（GDRE）**：Godot pck 解密与导出。
- **xxtea-decrypt**：Cocos 解密。
- **cocos-jsc**：`.jsc` 反编译。
- **unrpyc / unrpa**：Ren'Py 脚本与资源。
- **unluac / luadec**：Lua 字节码。
- **自写 Python**：见下，引擎指纹扫描。

```python
#!/usr/bin/env python3
"""只读扫描：按魔数/文件名给目录里的引擎产物分类。"""
import sys
from pathlib import Path

MAGIC = {
    b"\xaf\x1b\xb1\xfa": "unity-metadata",
    b"\xe1\x12\x6f\x5a": "unreal-pak",
    b"GDPC": "godot-pck",
    b"\x1bLua": "lua-bytecode",
    b"RPA-3.0": "renpy-rpa",
}

for p in Path(sys.argv[1]).rglob("*"):
    if not p.is_file():
        continue
    try:
        head = p.open("rb").read(8)
    except OSError:
        continue
    for magic, name in MAGIC.items():
        if head.startswith(magic):
            print(f"{name:16} {p}")
            break
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| dumper 版本不匹配 | 输出乱码/偏移错 | 按 metadata `version` 字段选版本 |
| 把 iostore 当 pak | FModel 打不开 | 用 `.utoc` 流程 |
| pak AES 当未加密 | 索引解析失败 | 找 32 字节 key，填 FModel |
| 缺 usmap | 属性名全 `None` | 生成/下载对应版本映射 |
| pck 直接解压 | 全是乱码 | 先提 key 再 gdsdecomp |
| jsc 当明文 JS | 语法错误 | 先 XXTEA 解密 |
| rpyc 用旧 unrpyc | 反编译失败 | 换 8.x 分支 |
| 只搜 ASCII | 漏 UTF-16 字符串 | `strings -e l` |
| 忘记分包 APK | 主资源缺失 | 合并 `split_*.apk` |
| 重打包后崩溃 | 头字段不一致 | 对比原包头逐字段修 |

## 进阶方向

- IL2CPP 的 `Il2CppCodeGenModule` 与 trampoline 结构。
- Unreal 蓝图的 Kismet 字节码完整反编译。
- Godot 4 的 `ResourceLoader` 加密自定义。
- 反作弊（EAC/BattlEye）对 dump 的影响。
- 用符号执行跑通游戏内校验函数。

## 参考来源

- [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) — 访问于 2026-12-14
- [Cpp2IL](https://github.com/SamboyCoding/Cpp2IL) — 访问于 2026-12-14
- [FModel](https://fmodel.app/) — 访问于 2026-12-14
- [repak](https://github.com/trumank/repak) — 访问于 2026-12-14
- [UE4SS](https://github.com/UE4SS-RE/RE-UE4SS) — 访问于 2026-12-14
- [gdsdecomp](https://github.com/GDRETools/gdsdecomp) — 访问于 2026-12-14
- [unrpyc](https://github.com/CensoredUsername/unrpyc) — 访问于 2026-12-14
- [Unreal pak 格式说明](https://github.com/panzi/rust-u4pak) — 访问于 2026-12-14
