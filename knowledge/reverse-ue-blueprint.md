---
title: "CTF Reverse - Unreal Engine Blueprint：.uasset 与字节码还原"
categories: ["reverse"]
topics:
  - "pak/ucas/utoc 容器与 IoStore"
  - ".uasset 头部与名字表"
  - "Kismet 字节码与 Blueprint 图"
  - "属性序列化与 UObject 布局"
  - "在引擎外反编译蓝图"
signals:
  - "样本含 .pak/.utoc/.uasset 或 Content/ 目录、Shipping.exe"
  - "字符串里出现 BlueprintGeneratedClass / Kismet / /Game/"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Unreal Engine Blueprint：.uasset 与字节码还原

> **适用版本**：UE4.18–4.27、UE5.0–5.4 的 Shipping 打包产物；UE3/UDK 只有容器部分结论可复用
> **最后更新**：2026-12-10
> **覆盖**：容器解包 → uasset 头解析 → Kismet 字节码反汇编 → 校验逻辑与常量还原
> **参考**：Epic 引擎源码、CUE4Parse、UAssetAPI、UEViewer、UELib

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

**信号：目录形态。** 出现 `Content/Paks/*.pak`、`*.utoc` 与 `*.ucas` 成对、散落的 `*.uasset`/`*.uexp`/`*.ubulk`，或根目录有 `Shipping.exe` 加 `Engine/`，基本可判定为 UE 打包产物。

**信号：文件头尾。** `.uasset` 前 4 字节是 `C1 83 2A 9E`（小端即 tag `0x9E2A83C1`）；`.pak` 尾部一段内能搜到 `E1 12 6F 5A`；`.utoc` 开头是 ASCII 串 `-==--==--==--==-`。三个特征命中任一个就能定路线。

**信号：字符串。** 二进制里能翻出 `/Game/`、`BlueprintGeneratedClass`、`Kismet`、`ExecuteUbergraph_`、`Function /Game/...`，说明蓝图逻辑还留在资产里；如果只剩 `K2_` 前缀或纯 C++ 符号，则可能已被 nativize。

**判读：先定版本。** `LegacyFileVersion`（-4/-5/-6/-7）与 `FileVersionUE4`（如 522 对应 4.27）、`FileVersionUE5`（1007 起逐版递增）决定后面所有字段布局；版本判错会让整条解析链逐字段错位，表现为"名字表乱码"。

**判读：是否加密。** pak 索引解不出条目、字节熵接近 8.0、`FPakInfo` 前面是成片随机数据，多为 AES-256 索引加密或数据加密。此时先解决密钥问题，硬啃解析器没有意义。

**判读：是否分离导出。** cooked 包常把单个资产拆成 `.uasset`（头）+`.uexp`（导出数据）+`.ubulk`（大块数据）。`.uasset` 只有几百字节时不要以为资产是空的，`SerialOffset` 指向的是 `.uexp` 内的偏移。

## 核心知识点

### 1. 容器：.pak 与 IoStore（.utoc/.ucas）

UE4 的 `.pak` 是尾部索引结构：`FPakInfo` 贴着文件末尾（有 footer 时再向前偏移），依次是 magic `0x5A6F12E1`、`Version`（1–11）、`IndexOffset`、`IndexSize`、`IndexHash`（20 字节 SHA1）。Version ≥ 7 追加 16 字节 `EncryptionKeyGuid`，Version ≥ 8 追加 4 组 32 字节压缩方法名（`Zlib`、`Oodle` 等）。

```
FPakInfo (尾部)
  uint32 Magic      = 0x5A6F12E1
  int32  Version    = 1..11
  int64  IndexOffset, IndexSize
  uint8  IndexHash[20]
  uint8  EncryptionKeyGuid[16]     // Version >= 7
  char   CompressionMethods[4][32] // Version >= 8
```

索引主体是 `FString MountPoint` + 条目数 + 每条 `FString 文件名` + `FPakEntry{Offset, Size, UncompressedSize, MethodIndex, Hash(20B), 压缩块表}`。`MountPoint` 形如 `../../../`，包内完整路径 = MountPoint + 条目名；压缩块表逐块记录起止与压缩后长度，说明单个文件可能是多块独立压缩，不能整段解压。

Version ≥ 10 改用 `PathHashIndex` + `FullDirectoryIndex`，文件名以 Fnv64 哈希索引，按字符串扫路径会全部落空，必须遍历哈希桶再回表取 entries。这一点是"明明有文件却搜不到"的最常见原因。

UE5 的 IoStore 把表和数据拆成 `.utoc` 与 `.ucas`。`FIoStoreTocHeader` 以 16 字节 magic `-==--==--==--==-` 开头，随后 `Version`、`TocEntryCount`、`TocCompressedBlockEntryCount`、`CompressionBlockSize`、`ContainerId`、`EncryptionKeyGuid`、`ContainerFlags`。

每个 `FIoStoreTocEntryMeta` 是 `ChunkHash`（20 字节 FIoHash）+`Flags`（1 字节）+`ChunkOffsetLengths`（打包的 uint32 偏移与长度）。两者共存时先看 `Content/Paks` 下有没有 `.utoc`：有则资产由 chunk 拼回，文件偏移不再等于数据偏移，必须先建 chunk→路径映射（DirectoryIndex），否则拿到的每个偏移都是错的。

### 2. .uasset 结构：头部与名字表

资产头以 tag `0x9E2A83C1` 开头，紧跟 `LegacyFileVersion`（负数是 UE4 标准，正数代表 UE3 时代）与 `LegacyUE3Version`，然后才是 `FileVersionUE4`、`FileVersionUE5`、`FileVersionLicenseeUE4` 和自定义版本数组。这套"三段式版本"是判断布局的唯一依据。

```
FPackageFileSummary
  uint32 Tag = 0x9E2A83C1
  int32  LegacyFileVersion, LegacyUE3Version
  int32  FileVersionUE4, FileVersionUE5
  int32  TotalHeaderSize
  FString FolderName
  uint32 PackageFlags
  int32  NameCount, NameOffset
  int32  ExportCount, ExportOffset, ImportCount, ImportOffset
```

`TotalHeaderSize` 是"头 + 名字表"的总长，`NameOffset` 相对文件起点，`NameCount` 是条目数。名字表是连续的 `FString`：先 int32 长度（含结尾 0；负数表示 UTF-16，此时取绝对值并按 2 字节字符读），再是字符数据，最后一个 0 字节。

名字表里混着属性名、类名、函数名与路径片段，是后面一切解析的字典。`ExportOffset`/`ImportOffset` 指向导出表与导入表的起始，两者通常位于名字表之后、且被 `TotalHeaderSize` 覆盖不到，需要按计数单独读。

读取顺序不能想当然：先按版本分支读 summary，再用 `NameOffset` 定位名字表，最后用 `ExportOffset`/`ImportOffset` 定位两张表。任何一步用了错的版本号，后续全部偏移都会飘。

### 3. 对象模型：Import 与 Export 表

`FObjectImport` 描述"本包引用的外部对象"，字段顺序是 `ClassPackage`（FName）、`ClassName`（FName）、`OuterIndex`（int32 包索引）、`ObjectName`（FName）。`OuterIndex` 为负表示指向导入表，为正指向导出表。

```
FObjectExport
  int32 ClassIndex, SuperIndex, TemplateIndex
  int32 OuterIndex
  FName ObjectName
  uint32 ObjectFlags
  int64 SerialSize
  int64 SerialOffset
```

`FObjectExport` 依次是 `ClassIndex`、`SuperIndex`、`TemplateIndex`、`OuterIndex`、`ObjectName`、`ObjectFlags`、`SerialSize`、`SerialOffset`。UE4 早期 `SerialSize` 是 int32，较新版本改成 int64，判错会让后面所有导出整体错位 4 字节。

`SuperIndex` 是还原继承链的关键：一个 `BlueprintGeneratedClass` 导出通常指向父类（多为 `Actor`/`Object` 的导入），顺着它能拼出"这个蓝图继承自谁、覆写了哪些函数"。`ClassIndex` 反过来告诉你它是类、函数还是属性——蓝图的 `ClassIndex` 通常指向导入的 `Class`。

包索引 `FPackageIndex` 的编码是：正值指向导出表第 (index-1) 项，负值指向导入表第 (-index-1) 项，0 表示空。所有"指向另一个对象"的字段都走这套编码，反解时要先判符号再减一。

`SerialOffset` + `SerialSize` 圈出该导出对象的数据区间。取到区间后不要直接当属性流解析：UE4 会先写 `UObject` 自身字段，`UFunction` 则先写 `Script` 相关长度；不同类的头布局由 `ClassIndex` 决定，需要按类名分支。

### 4. Blueprint 字节码：UFunction 的 Script 流

蓝图编译后每个事件图/函数图变成一个 `UFunction`，其 `Script` 属性就是 `EExprToken` 操作码流。cooked 包里该属性以带 tag 的方式出现，载荷先读两个 int32：`ScriptBytecodeSize`（字节码长度）与 `ScriptStorageSize`（含 native 占位与对齐的存储长度），之后才是字节本体。

```
Script 载荷
  int32 ScriptBytecodeSize
  int32 ScriptStorageSize
  uint8 Bytecode[ScriptBytecodeSize]
  ...   // 尾部到 StorageSize 之间是填充
```

常用操作码（UE4.27 编号）：`EX_Let`=0x0F 赋值、`EX_Context`=0x13 取成员上下文、`EX_JumpIfNot`=0x07 条件跳转、`EX_Jump`=0x06 无条件跳转、`EX_CallMath`=0x48 调纯函数、`EX_FinalFunction`=0x1C 直调、`EX_VirtualFunction`=0x1B 虚调、`EX_Return`=0x04 返回、`EX_Nothing`=0x0B 空语句、`EX_EndFunctionParms`=0x16 参数结束。

调用是前缀式编码：逐个压参数表达式，再 `EX_EndFunctionParms` 收尾；字符串是 `EX_StringConst` 加 0 结尾 ASCII，浮点是 `EX_FloatConst` 加 4 字节，对象引用是 `EX_ObjectConst` 加包索引。`EX_JumpIfNot` 后跟 int16 相对跳转偏移，按"下一条指令地址 + 偏移"落点。

变量访问走 `EX_LocalVariable`/`EX_InstanceVariable`，操作数是属性在包内的索引，必须回查导出表才能得到属性名——这意味着忽略名字表就几乎读不出语义。`EX_Self` 则是当前对象，蓝图里的 `self` 调用都从这里起头。

操作码枚举随版本变化，UE5 调整了编号并新增容器类操作码。拿 4.27 的表硬解 5.x 会得到"看着像代码、实际全错位"的结果；正确做法是从目标引擎的 `ScriptOpcodes.h` 取枚举，或先用 `ExecuteUbergraph_*` 这类已知函数试解对齐。

### 5. 属性序列化：FPropertyTag 与对象三元组

`UStruct::SerializeTaggedProperties` 是蓝图对象数据的通用格式：逐个属性写 `FPropertyTag{Name, Type, Size, ArrayIndex}`，布尔值特殊——`Size` 写 0，真实值放在 `BoolVal` 字节。整个流以 `FName "None"` 结束，读到这里必须停。

```
FPropertyTag
  FName Name, Type
  int32 Size, ArrayIndex
  uint8 BoolVal            // BoolProperty: Size = 0
  FName StructName         // StructProperty
  uint8 StructGuid[16]
```

带 tag 的路径用于"不知道目标类布局"的场合（蓝图类、热重载资产），这也是它能被泛型 dump 的原因：属性名直接从名字表取，不需要类定义。不带 tag 的路径用于布局已知的原生结构体与数组内元素，数据突然变成裸值而不是 "Name + Type" 时就是进了这条分支。

数组与映射在 tag 之后还会写内层类型名：`ArrayProperty` 跟一个 `InnerType` FName，`MapProperty` 跟键值两个，`SetProperty` 跟一个；随后是 int32 元素个数与逐元素数据。内层若是结构体，元素本身又回到带 tag 的属性流。

带 tag 的属性还会附带结构体名与 `StructGuid`（16 字节），较新版本增加 `HasPropertyGuid` 标志与属性 GUID。漏读这个可选的 16 字节，后面整段属性会整体偏移，症状是"属性名读成了乱码字符串"。

`UObject` 在属性流之外由三元组定位：`Class`（由包索引导出）、`Name`（FName 索引）、`Outer`（包索引）。反查一个对象的完整路径就是把 `Outer` 链一路向上拼到包名，得到 `/Game/Blueprints/BP_XXX.BP_XXX_C` 这类全名。

### 6. 在引擎外反编译：工具能力边界

解包层：FModel（基于 CUE4Parse）能浏览 pak/IoStore、查看 uasset 属性树，适合快速定性；`repak`/`retoc` 做 pak 与 utoc 的解包重打包；`UnrealPak -extract` 是引擎自带的正统解包器，对版本最宽容但要求配套引擎。

结构层：UAssetAPI/UAssetGUI 能逐字段读写 uasset，是做"精确解析 + 回写验证"的首选；UEViewer（umodel）的 `-list` 只列内容、`-export` 导出网格贴图，对蓝图逻辑几乎无帮助，别把时间花在它身上。

逻辑层：没有官方开源的反编译器。可用的只有 UELib（老版本 UDK/UE3 带 decompiler）、`KismetKompiler` 这类把 `EX_` 流转成伪代码的新工具，以及 UE4SS 在运行时 dump `UFunction`/`UClass`。实战里多数情况要自己写解释器，按 `EX_` 流做栈式求值。

```
repak list game.pak --aes-key <hex>   # 先确认能列条目
repak unpack game.pak -o out          # 解包到目录
retoc to-legacy game.utoc out         # IoStore 转回 legacy 资产
```

加密 pak：AES-256 密钥通常硬编码在 `Shipping.exe` 里或运行时才拼出来。思路是在二进制中搜 32 字节高熵常量、搜 `Crypto.json` 残留、或在运行时从内存扫 key 结构体；索引加密与数据加密可能用同一把 key，先试索引。

工具链版本要与目标引擎对齐：新版 FModel 解 4.27 的包通常没问题，反过来用旧版解 UE5 的 IoStore 往往直接失败；UAssetAPI 同样要按 `FileVersionUE4/UE5` 切换字段分支，否则解析器自己就先错位了。

小样本的最快路径往往不是 GUI：`strings` 找蓝图名 → 按名字表定位 export → 取 `Script` 反汇编，三步就能出结论；只有资产上千、需要批量对比时才值得写完整解析器。

## 攻击链与解题流程

### Step 1：判定容器与目标入口

**目的**：确定是 pak、IoStore 还是裸 uasset，并锁定主程序与资源根目录。
**命令**：`Get-ChildItem -Recurse -Include *.pak,*.utoc,*.uasset,*.uexp | Select FullName,Length`，再用十六进制看头尾 64 字节。
**失败分支**：若只有 `.exe` 没有资源目录，考虑资源内嵌或自定义打包，转到主程序字符串与导入表分析。

### Step 2：解包并还原目录结构

**目的**：拿到可读的 `.uasset`/`.uexp` 与目录层级，建立资产清单。
**命令**：`repak unpack game.pak -o out`；IoStore 用 `retoc to-legacy game.utoc out`；有 AES 时追加 `--aes-key <hex>`。
**失败分支**：报 magic 不匹配先扫尾部找 `E1 12 6F 5A` 的真实偏移；报索引解密失败则转为找 key，不要盲目换工具。

### Step 3：解析 uasset 头与名字表

**目的**：拿到版本号、导出/导入表，定位所有 `BlueprintGeneratedClass` 与 `Function` 导出。
**命令**：用 UAssetAPI 写脚本遍历，打印每个 export 的 `ObjectName`/`ClassIndex`/`SerialOffset`/`SerialSize`。
**失败分支**：字段错位时检查 `LegacyFileVersion` 与 `FileVersionUE4/UE5`；名字乱码先确认 FString 长度是否为负（UTF-16）。

### Step 4：抽取并反汇编 Script 字节码

**目的**：把每个 `UFunction` 的 `Script` 转成可读控制流，找出比较、校验与常量。
**命令**：定位 `Script` 属性 tag，读两个 int32 长度后取字节，按 `EX_` 表递归下降反汇编并标注跳转目标。
**失败分支**：字节码长度对不上时交叉验证 `ScriptBytecodeSize` 与 `ScriptStorageSize`；若 `Script` 为空，说明该函数是 native 或已 nativize。

### Step 5：还原校验逻辑并构造输入

**目的**：把反汇编出的分支树化简成"输入 → 变换 → 比较"的判定式，反推合法输入或 patch 点。
**命令**：对 `EX_CallMath`/`EX_FinalFunction` 逐个查 import 表还原函数名，对字符串常量做交叉引用定位提示文案。
**失败分支**：逻辑分散在多个蓝图时，从 `ExecuteUbergraph_*` 入手顺调用图；若关键函数缺失，改在运行时用 UE4SS hook 打印参数。

## 常见变体与绕过

1. **索引加密的 pak**（`FPakInfo` 后直接随机数据）→ 先解索引再谈数据；key 找不到就转运行时内存 dump，不要在解析器上加解密分支。
2. **pak v11 + IoStore 混合**（同时存在 `.pak` 与 `.utoc`）→ 以 `.utoc` 为准，`.pak` 里可能只有非 IoStore 的杂项，别把两套偏移混用。
3. **资产分离导出**（`.uasset` 极小、数据在 `.uexp`/`.ubulk`）→ `SerialOffset` 是相对 `.uexp` 的偏移，拼接后再解析。
4. **自定义/魔改操作码**（反汇编出大量未知 token）→ 从 `Shipping.exe` 里搜操作码分发表或 switch 表，重建版本枚举。
5. **蓝图已 nativize**（`Script` 为空、只剩 C++ 符号）→ 放弃字节码路线，转主程序反汇编，按字符串与虚表定位。
6. **包级压缩（Oodle/Zlib）**（`SerialSize` 明显小于解压后）→ 先按压缩块表解压再解析，Oodle 需要目标版本对应的运行库。
7. **完整性校验/反调试**（改包后启动即崩）→ 在内存中改而非改文件，或先定位校验函数再 patch。
8. **版本伪装**（头部版本号与实际布局不符）→ 用已知字段做交叉验证，例如 `TotalHeaderSize` 必须等于头+名字表长度。

## 工具与脚本模板

按"解包 → 结构 → 逻辑 → 运行时"四层准备，全部离线可跑：

    - repak：Rust 实现的 pak 解包/重打包，支持 UE4/UE5、AES 与索引加密，命令行最省事
    - retoc：IoStore 工具，`.utoc`/`.ucas` 与 legacy 资产互转，UE5 项目必备
    - UnrealPak：引擎自带，`-extract` 解包最正统，版本匹配时兼容性最好
    - FModel：GUI 浏览 pak/IoStore 与 uasset 属性树，适合第一轮定性
    - UAssetAPI：C# 库，逐字段读写 uasset，写批量解析脚本的首选底座
    - UAssetGUI：UAssetAPI 的图形前端，改单个属性、对比两次导出差异很快
    - UEViewer（umodel）：`-list` 列内容、`-export` 导模型贴图，逻辑层不要指望它
    - UELib：老版本 Unreal 包解析库，附带的 decompiler 对 UE3/UDK 仍有效
    - KismetKompiler：把 `EX_` 字节流转成伪代码，新项目可作起点但要人工校对
    - UE4SS：运行时 dump `UClass`/`UFunction`，可 hook 蓝图函数打印实参
    - 自写解释器：按 `EX_` 表做栈式求值，20 余个常用操作码即可覆盖多数校验逻辑
    - 十六进制/字符串工具：定位 magic、比对改包前后差异，先于任何解析器使用

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 打开即报 magic 不匹配 | pak 尾部还有自定义 footer，`FPakInfo` 不在最后 44 字节 | 全文件搜 `E1 12 6F 5A`，逐个候选位置试读版本号 |
| summary 读到一半字段全乱 | `FileVersionUE4`/`FileVersionUE5` 判错，走了错误分支 | 用 `TotalHeaderSize` 与名字表长度反推正确版本 |
| 名字表全是乱码字符 | `FString` 长度为负，实际是 UTF-16 | 取绝对值按 2 字节宽字符解码，跳过多余 0 字节 |
| 导出数据解析越界 | 资产分离导出，偏移相对 `.uexp` 而非 `.uasset` | 拼接 `.uexp` 后再按 `SerialOffset` 定位 |
| `Script` 属性为空 | 函数是 native 实现，或蓝图已被 nativize | 转主程序反汇编，按导出名与字符串定位 |
| 反汇编末尾停不下来 | 字节码长度取错，把 `ScriptStorageSize` 当成了字节数 | 用 `EX_Return`+`EX_Nothing` 收尾做交叉校验 |

**验证要点一**：名字表首尾应能读出 `None` 或合法标识符，出现不可打印字符说明 `NameOffset` 或长度字段错了。

**验证要点二**：每个 export 的 `SerialOffset + SerialSize` 必须落在对应数据文件长度内，越界即版本或分离导出判断有误。

**验证要点三**：反汇编结果必须以 `EX_Return`（0x04）后接 `EX_Nothing`（0x0B）结束，否则说明 token 表不匹配。

**验证要点四**：反汇编里出现的每个 `EX_FinalFunction`/`EX_VirtualFunction` 的操作数索引，都应能在 import/export 表里找到对应名字，找不到就是解析错位。

**验证要点五**：改包后能被游戏正常加载（round-trip 通过），才算真正读懂了布局，否则只是"看起来对"。

## 进阶方向

- 写一个最小 uasset 解析器：只支持 summary、名字表、import/export 与 `Script` 属性，覆盖八成 CTF 题。
- 把 `EX_` 反汇编器改造成栈式求值器，直接算出校验函数的期望值，省去手工推分支。
- 建立"引擎版本 → 操作码表"的映射，从 `Shipping.exe` 的 switch 表自动提取枚举。
- 研究 nativize 后的识别特征：`Script` 为空但导出名保留 `ExecuteUbergraph_` 的类仍可定位。
- 掌握 IoStore 的 chunk 映射与 DirectoryIndex，处理 UE5 项目时比 pak 路线更稳。
- 用 UE4SS 在运行时枚举 `UClass` 与 `UFunction`，动态验证静态分析结论。
- 分析 Oodle 压缩块与包级压缩的边界，避免把"压缩后的长度"当成资产真实长度。
- 关注蓝图资产在编辑器版与 cooked 版的差异，编辑器版保留 `UEdGraph`，可直接读出节点图。

## 参考来源

- Epic Games 官方文档：Packaging and Cooking（打包产物结构与版本说明）
- Unreal Engine 源码：`ScriptOpcodes.h`、`PackageFileSummary.h`、`UnrealPackage.h`
- CUE4Parse 项目（FModel 使用的资产解析库）
- UAssetAPI 与 UAssetGUI 项目
- UEViewer（umodel）项目与 UELib（Unreal-Library）项目
- repak、retoc、KismetKompiler、UE4SS 项目