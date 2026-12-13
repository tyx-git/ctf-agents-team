---
title: "CTF Reverse - Unreal Engine .uasset 解析"
categories: ["reverse"]
topics:
  - ".uasset 包结构与 FLinker 序列化顺序"
  - "名字表、导入表与导出表的定位与还原"
  - "UE4 与 UE5 包版本字段差异"
  - "蓝图 Kismet 字节码与 CDO 默认值提取"
  - "pak / IoStore 解包与 AES 加密资产"
  - "资产内 flag 的常见藏点与批量筛选"
signals:
  - "文件前 4 字节为 C1 83 2A 9E（ARK magic 0x9E2A83C1 小端）"
  - "偏移 0x04 的 int32 为负数（-4/-5/-6/-7/-8）"
  - "同目录存在同名 .uasset .uexp .ubulk 三件套"
  - "字符串中出现 /Script/Engine、/Game/、BlueprintGeneratedClass"
  - "pak 文件尾部或头部出现 0x5A6F12E1 的 FPakInfo magic"
  - "存在 Content/Paks/*.pak 与 *.sig 组合，或 *.utoc + *.ucas"
  - "报错 LogLinker: Bad name index 或 Failed to load package"
  - "资产树里出现 .locres、DataTable、Kismet 等关键字"
load_when: "拿到含 .uasset/.umap/.pak 的 UE 游戏或题目附件，需要提取蓝图逻辑、字符串或解密资产时加载本文"
---

# CTF Reverse - Unreal Engine .uasset 解析

> **适用版本**：UE4.18–UE4.27 与 UE5.0–UE5.5 的 cooked 资产格式；UE5 起引入 FileVersionUE5 与 IoStore（.utoc/.ucas），UE4.20 之后 cooked 包拆分为 .uasset+.uexp
> **最后更新**：2026-12-13
> **覆盖**：包结构字段顺序、名字表/导入导出表、版本判定、蓝图字节码、pak 与 IoStore 解包、flag 藏点
> **参考**：Epic Games 官方文档、CUE4Parse、FModel、UAssetGUI、repak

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

- 看到文件前 4 字节 `C1 83 2A 9E` → 这是 Unreal 的 ARK magic（`0x9E2A83C1` 小端），扩展名被改成 `.bin/.dat/.pak_0` 也照样能认，按 .uasset 处理。
- 看到 0x04 处 int32 为负数（-4/-5/-6/-7/-8）→ 说明是「新版头」（UE4.12 之后），后面紧跟 FileVersionUE4 / FileVersionUE5 / CustomVersion 数组，不要再按 LegacyUE3Version 的旧布局往下数。
- 看到 LegacyUE3Version 字段不等于 864 → 大概率不是正常 UE4 包（UE3 资产或厂商魔改），改用 UE3 的 name/property 布局重试，别在 UE4 解析器上死磕。
- 看到同名 `.uexp` → 是分离式 cooked 包：`.uasset` 只放 header 与 Export 元数据，真正的属性流（蓝图 CDO 默认值、字符串常量）在 `.uexp`，只读主包会得到空属性。
- 看到 `.ubulk` → 大块数据（纹理 mip、音频）外置，Export 里的 FByteBulkData 头记录 offset/size，需要按 `.ubulk` 单独切片读取。
- 看到 `/Script/Engine`、`/Game/ThirdPerson/BP_...` 这类路径字符串 → 名字表完好，直接 dump 全部名字就能列出资产引用与类名，这一步通常已经足够缩小到 1–2 个候选蓝图。
- 看到类名以 `_C` 结尾（如 `BP_FlagCheck_C`）→ 是 BlueprintGeneratedClass，逻辑在该类 UFunction 的 `Script` 字节码里，属于 Kismet 栈式 VM，要反汇编而不是反编译 C++。
- 看到 `Content/Paks/*.pak` 并有 `.sig` 或索引区 `bEncryptedIndex=1` → pak 索引加密，需要 32 个 hex 字符（16 字节）的 AES key；`.sig` 只影响游戏加载校验，不影响离线解包。
- 看到 `0x5A6F12E1`（小端 `E1 12 6F 5A`）→ 是 FPakInfo magic；v10 之前索引在文件头，v10 及以后索引在文件尾，先定位版本号再决定从哪读。
- 看到 `.utoc` + `.ucas` 成对出现 → UE5 IoStore 容器，`.pak` 里可能只有壳或根本没有，真实资产在 `.ucas` 数据区，需要解析 TOC 的 chunk 表。
- 看到解析器报 `Bad name index` / `Serialized hash mismatch` → 版本号猜错（FileVersionUE4/UE5 填了 incompatible 值）或 CustomVersion 数量读偏，按枚举重新校准而不是往前硬凑。
- 看到资产里出现 `DataTable`、`.locres`、`StringTable` → 换思路：这些是纯数据资产，无需字节码反编译，直接按 RowStruct 或字符串表顺序 dump 往往直接出 flag。
- 看到 `NameCount` 很大但字符串区几乎没有 `/Game/` → 名字表被裁剪过（包体优化常见），别以为资产是空的，改用 Import/Export 表逐项恢复。
- 看到 Export 的 `ObjectFlags` 含 `0x10`（`RF_ClassDefaultObject`）→ 这个对象就是 CDO，类的默认属性值全在里面，优先读它而不是找实例。
- 看到某个 UFunction 的 `Script` 长度超过 4 KB → 基本是 `ExecuteUbergraph_*` 事件图，整个关卡的业务逻辑都塞在同一个函数里，反汇编时要按块切分。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只有裸 .uasset | 有 magic、无 .pak | 直接按 header+name/import/export 解析 |
| 分离式 cooked | 同名 .uexp 存在 | 属性流换成读 .uexp，Export 的 SerialOffset 相对 .uexp |
| 资产被打包 | 有 .pak 且版本可读 | 先 `repak list/unpack`，再解析内部资产 |
| UE5 IoStore | 有 .utoc/.ucas | 用 FModel 或 CUE4Parse 的 IoStore 后端 |
| 索引加密 | `bEncryptedIndex=1` 或解包时报 AES | 从 exe 内找 32 位 hex key，再解包 |
| 版本未知 | 解析偏移全错 | 用 FModel 自动嗅探 FileVersion，或按枚举二分 |

补测清单（命中即停止，按序执行）：先用 `xxd -l 64` 确认 magic 与 LegacyFileVersion；再用 `strings -n 4` 粗看是否含 `/Game/` 与 `flag`；接着 `ls` 看是否有 .uexp/.ubulk/.pak/.utoc；然后 `binwalk` 扫容器嵌套；最后才上 FModel/CUE4Parse 做全量解析。

## 核心知识点

### 包文件头与字段顺序

- 固定开头：`uint32 Magic(0x9E2A83C1)` + `int32 LegacyFileVersion`；LegacyFileVersion 为 -4 表示 UE3 时代、-8 表示 UE4.12 之后的自定义版本体系。
- LegacyFileVersion ≠ -4 时紧跟 `int32 LegacyUE3Version`；UE4 正常值为 864，它只是兼容占位，不参与后续计算。
- 新体系下依次是 `int32 FileVersionUE4`、`int32 FileVersionUE5`（UE4 包没有该字段，会被读成 Licensee 版本）、`int32 FileVersionLicenseeUE4`。
- 之后是 CustomVersion 数组：`int32 count` + count 个 `{GUID(16 字节), int32 version}`；读错 count 会让后面全部偏移，这是解析失败的第一大原因。
- 然后是 `int32 TotalHeaderSize`、`FString FolderName`、`uint32 PackageFlags`、`int32 NameCount`、`int32 NameOffset`。
- 继续是 SoftObjectPaths、GatherableTextData、Export 表、Import 表、DependsOffset、SoftPackageReferences、SearchableNames、ThumbnailTable、AssetRegistryData 等块的计数/偏移对，顺序随版本有增删，必须按 FileVersion 做条件分支。
- 所有整数小端；`FString` = `int32 len` + 字节（len>0 为 ANSI 且含结尾 NUL，len<0 为 UTF-16LE，`-len` 个字符）。
- `FName` = `int32 NameIndex` + `int32 Number`；NameIndex 指向名字表条目，Number 只在同名多实例时非 0。
- Export 表项关键字段：`ClassIndex`（负数为 Import 引用）、`SuperIndex`、`TemplateIndex`、`OuterIndex`、`ObjectName`、`ObjectFlags`、`SerialSize`、`SerialOffset`。
- Import 表项关键字段：`ClassPackage`、`ClassName`、`OuterIndex`、`ObjectName`；把 Import 链拼起来就能还原 `/Script/Engine.BlueprintGeneratedClass` 这种完整路径。
- cooked 包已剥离编辑器专有数据，但 UFunction 的 `Script` 字节码、CDO 的默认属性、DataTable 行数据都保留。
- 判断版本不要背数字，直接查 CUE4Parse 里 `EUnrealEngineObjectUE4Version` / `EUnrealEngineObjectUE5Version` 的枚举名，再回填到解析器。

```python
import struct, sys

def i32(f):
    return struct.unpack('<i', f.read(4))[0]

def fstr(f):
    n = i32(f)
    if n == 0:
        return ''
    if n < 0:
        return f.read(-n * 2).decode('utf-16-le').rstrip('\x00')
    return f.read(n).decode('latin-1').rstrip('\x00')

with open(sys.argv[1], 'rb') as f:
    magic, legacy = struct.unpack('<Ii', f.read(8))
    assert magic == 0x9E2A83C1, hex(magic)
    ue3 = ue4 = ue5 = None
    if legacy != -4:
        ue3 = i32(f)
    if legacy <= -8:
        ue4 = i32(f)
        ue5 = i32(f)          # UE4 包会把它读成 Licensee 版本，仅作参考
    cnt = i32(f)              # CustomVersion 数量
    for _ in range(cnt):
        f.read(20)            # GUID + version
    print(dict(legacy=legacy, ue3=ue3, ue4=ue4, ue5=ue5,
               custom=cnt, total_header=i32(f), folder=fstr(f)))
```

### 名字表与字符串粗筛

- 名字表位于 `NameOffset`，共 `NameCount` 条，每条是 `FNameEntrySerialized`：`FString Value`，在支持哈希的版本后追加两个 `uint16` 哈希，因此不能简单用「长度+字符串」逐条跳。
- 名字表几乎总是 4 字节对齐、条目前后常有 NUL 填充，所以 `strings -n 4` 能捞到绝大多数类名、函数名、资产路径，足以做第一轮筛选。
- 名字表里的 `/Script/<Module>` 是原生类，`/Game/` 是项目资产，`/Engine/` 是引擎内置；三者混排但前缀稳定，可用来判断逻辑是 C++ 还是蓝图。
- 名字表的索引号就是 Import/Export 里 ObjectName 的 NameIndex；解析导出表项时别把 NameIndex 当成文件偏移。
- UTF-16 名字（len 为负）在中文项目里常见，`strings` 默认抓不到，需要 `strings -e l`。
- 名字表只给「名字」，不给内容；要拿字符串常量的值，必须进 `.uexp` 的属性流或蓝图字节码。
- 同名条目靠 Number 区分（如两个 `Flag` 变成 `Flag` 与 `Flag_1`），反查时要保留 Number。
- 名字表本身可以被 cook 压缩重排，但不会加密；加密的是 pak 层或厂商自定义头，不是名字表。
- 用名字表统计 `Blueprint`、`DataTable`、`Locres` 出现次数，可以快速判断题目走的是逻辑题还是数据题。

```bash
strings -n 4 -t x challenge.uasset | grep -E "/Script/|/Game/|Blueprint|DataTable|flag"
strings -e l -n 4 challenge.uasset | head -50     # UTF-16 名字
xxd -s 0x30 -l 128 challenge.uasset                # 看 header 尾部与名字表起点
```

### 导出表与属性流：CDO 默认值

- 蓝图类的默认值存在 CDO（`Default__BP_X_C`）里，它是 Export 表中的一个对象，属性流就是 `FPropertyTag` 序列。
- `FPropertyTag` 结构：`FName Name` + `FName Type` + `int32 Size` + `int32 ArrayIndex` + 类型相关负载（如 `StructName`、`BoolVal`、`EnumName`），最后以 `None` 结束。
- 属性流里最值得搜的是 `StrProperty`（FString）与 `ArrayProperty<StrProperty>`，flag 常以明文躺在 CDO 默认值或数组元素中。
- `StructProperty` 会嵌套一层 tag 与内部属性，`DataTable` 的行也是「行名 FName + 行结构体属性流」，两者格式同源。
- 直接对 `.uexp` 做 `strings` 往往比写完整解析器更快出结果，尤其当 flag 是 ASCII 时；只有加密/异或过的字符串才需要按属性名定位。
- 属性名本身也在名字表里，所以可以先 `grep SecretKey` 找到属性名，再回头在 `.uexp` 中定位它的 tag，取紧随其后的长度与字节。
- `ByteProperty` 带枚举名时会多一个 `FName EnumName`，读错会让后续整体错位，这是属性流最常见的偏移错误。
- 数组的 `Size` 字段是「元素个数」还是「字节数」随版本不同，务必以实际解析器实现为准，不要凭直觉。
- 对象结束后通常有 `int32 None`（NameIndex=0）哨兵；找不到哨兵说明版本或起始偏移错了。

| 藏点 | 观测特征 | 提取方式 |
| --- | --- | --- |
| 蓝图 CDO 默认值 | `Default__*_C` 导出项后跟 `StrProperty` | 属性流按 tag 顺序走，取 StrProperty 值 |
| DataTable 行 | 行名 FName + 结构体属性流 | 按 RowStruct 列顺序逐行 dump |
| 蓝图字节码常量 | `EX_StringConst` 后跟 FString | Kismet 反汇编后看字符串操作数 |
| 本地化表 | `.locres` 文件、`SourceString` 数组 | 用 locres 解析器按 namespace/key 导出 |
| 纹理/音频注释 | 导出项的 `ObjectName` 或 metadata | 只读 header 里的名字与 tag |

### 蓝图 Kismet 字节码

- `UFunction` 的 `Script` 是一个 `TArray<uint8>`，由 UE 的 Kismet 虚拟机执行，栈式求值：操作数入栈，token 出栈计算。
- 反汇编不要记 token 数值，记住 token 名即可：`EX_LocalVariable`、`EX_InstanceVariable`、`EX_DefaultVariable`、`EX_Context`、`EX_Context_FailSilent`、`EX_Jump`、`EX_JumpIfNot`、`EX_Return`、`EX_EndOfScript`。
- 常量类：`EX_IntConst`、`EX_FloatConst`、`EX_StringConst`、`EX_UnicodeStringConst`、`EX_True`、`EX_False`、`EX_NoObject`。
- 运算类：`EX_Add`/`EX_Subtract`/`EX_Multiply`/`EX_Divide`、`EX_BitXor`、`EX_And`/`EX_Or`/`EX_Not`、比较类 `EX_EqualEqual_*`/`EX_Less_*`。
- `EX_StringConst` 后面直接跟 `FString` 内容，flag 明文比较几乎必然出现「字符串常量 + `EX_EqualEqual_StrStr` + `EX_JumpIfNot`」这一组合。
- `EX_Context` 是访问对象成员的前缀（读 UObject 属性/调用函数），配合 `EX_InstanceVariable` 就构成 `obj->Field`，反汇编器要把它渲染成成员访问才可读。
- `EX_VirtualFunction` / `EX_FinalFunction` 后面跟 `FName` 与参数列表，直到 `EX_EndFunctionParms`；参数是从栈上倒序取的。
- 蓝图的流程控制全靠 `EX_Jump`/`EX_JumpIfNot` 的绝对偏移，所以反汇编第一步是把所有跳转目标标成 block 边界。
- native 化（Blueprint Nativization）会把蓝图翻译成 C++ 编进 exe，此时资产里不再有可读 `Script`，逻辑要回 IDA 里找 `ProcessEvent` 附近的生成函数。
- CUE4Parse 的 Kismet 反编译器可以直接输出伪代码；FModel 的 Blueprint 视图本质是同一套实现，二者结果应互相印证。

### pak 与 IoStore 容器

- FPakInfo 尾部结构：`uint32 Magic(0x5A6F12E1)` + `int32 Version` + `int64 IndexOffset`（v10 之前为 `int64`，v7 之前还有 `int64 IndexSize` 与 `SHA1`）。
- v10 之前索引写在文件头，v10 及以后写在文件尾；`IndexOffset` 指向序列化的 `FString MountPoint` + `int32 EntryCount` + 条目数组。
- 每个条目：`FString Filename` + `FPakEntry{int64 Offset, int64 Size, int64 UncompressedSize, uint32 CompressionMethod, uint8[] Hash, FPakCompressedBlock[] Blocks, bool bEncrypted}`。
- `CompressionMethod`：0=None、1=Zlib、2=Gzip、3=Custom（UE4.27/UE5 上基本都是 Oodle），Oodle 解压需要 `oo2core` 动态库，纯 Python 实现不可行。
- AES 为 256 位 ECB，单块 16 字节对齐；key 是 32 字节二进制，游戏里通常写成 32 个 hex 字符的 FString，搜索 `FAES`、`EncryptData`、`AES_KEY` 附近的常量即可。
- 索引加密（`bEncryptedIndex`）只加密索引串，条目名仍可按 key 解出；签名 `.sig` 用 RSA，与解包无关。
- UE5 的 IoStore 用 `.utoc` 存 TOC（chunk ID、offset、压缩块表）+ `.ucas` 存数据，chunk 以 `FIoChunkId` 标识，无法用 pak 工具直接读。
- pak 的 `MountPoint` 是虚拟路径（如 `../../../Game/Content/`），解包后要按它还原目录，否则资产互引关系会断。
- 只读 pak 索引也能拿到完整文件名清单，这一步常常比解密资产更快锁定目标。

### 资产间引用与依赖链

- Import 表与 Export 表的 `OuterIndex` 共同构成对象树，`-1` 表示根（Package 本身），负数的 `ClassIndex` 表示「该对象的类定义在 Import 表里」。
- 从 `BP_FlagCheck_C` 的 Export 出发，顺 `OuterIndex` 向上能走到 Package，向下能列出它包含的全部子对象（函数、默认子对象、组件）。
- `SuperIndex` 指向父类；蓝图的继承链决定了「本类没实现的函数在哪一层」，追到 `Script` 为空时先看父类再看祖父类。
- `TemplateIndex` 指向该对象的模板（CDO 的模板是其类），还原默认值时容易与 `SuperIndex` 混淆，二者语义完全不同。
- Import 的 `ClassPackage` + `ClassName` 拼出完整类路径（如 `/Script/Engine.BlueprintGeneratedClass`），这是判断对象类型的权威依据。
- 蓝图的 UFunction 在 Export 表里大量存在，名字形如 `ExecuteUbergraph_BP_FlagCheck`、`UserConstructionScript`、`InpActEvt_...`，最后一个直接暴露输入绑定。
- `InpActEvt_<Key>_<Event>` 表示按键事件，是「程序接受玩家输入」的最强信号，从它出发能直达校验入口。
- 软引用（SoftObjectPath）以「`int32` 数量 + 字符串数组」形式独立存放，可单独 dump 并用来还原资源树。
- 关卡 `.umap` 会引用 Actor 蓝图；`LevelSequence`、`ActorLabel` 在编辑器包里保留，cooked 包被剥离但名字表仍可能残留痕迹。
- 名字表里出现 `WidgetTree`、`TextBlock` 时说明有 UMG 界面，flag 可能藏在控件默认 `Text` 属性里，直接读控件 CDO 即可。
- 引用是树不是图：同一资产被多处使用时 `OuterIndex` 仍只有一个，别指望借它还原多继承或多重挂载。
- 依赖链的真正价值是「缩小搜索面」：从可疑资产只追一层引用，通常就能把候选函数压到个位数。

```python
# resolve_import.py —— 由 Import 表项还原完整类路径
# 假设已按前面脚本解析出 imports 列表：(class_package_idx, class_name_idx, outer, name)
def resolve(imports, names, idx, depth=0):
    if idx < 0 or depth > 8:
        return ''
    cp, cn, outer, nm = imports[-idx - 1]
    head = resolve(imports, names, outer, depth + 1)
    path = '%s.%s' % (names[cp], names[cn])
    return (head + ':' if head else '') + path + '.' + names[nm]
```

### flag 的常见藏点分布

- 蓝图 CDO 的 `StrProperty` 默认值，最直白，`strings` 有时就能撞到。
- DataTable 的某一行某一列，尤其是 `Quest`、`Flag`、`Secret` 这类行名。
- `.locres` 本地化字符串，按 namespace/key 组织，题面若提到「多语言」优先查。
- 蓝图字节码里的 `EX_StringConst`，通常紧邻比较逻辑。
- 纹理的 `ObjectName`、资产的 `AssetRegistry` tag（编辑器包才有），cooked 包里基本没有。
- 音频/视频资产的文件名与 metadata（如 `.wav` 的 `LIST/INFO` 块）。
- UMG 控件蓝图里的 TextBlock 默认文本（在 widget 树的 CDO 里）。

## 攻击链与解题流程

### Step 1 确认容器层次

**目的**：判断手上是裸资产、pak 还是 IoStore，避免在错误的层写解析器。
**命令**：`xxd -l 32 -g 1 target.bin; binwalk target.bin; ls -l Content/Paks/ 2>/dev/null`
**失败分支**：magic 不匹配且 binwalk 无输出时，改用 `QuickBMS` 的通用扫描脚本，或对文件头做熵分析判断是否被厂商异或；仍然失败则按「未知二进制」走通用逆向，不强行套 UE 格式。

### Step 2 解出资产树

**目的**：把容器解开，得到可解析的 `.uasset` 与 `.uexp`。
**命令**：`repak --aes-key <32hex> unpack game.pak -o out/` 或 `python UnrealPakTool.py list game.pak`
**失败分支**：报 AES key 无效时，改从游戏 exe 的字符串与 `.rdata` 里搜 32 位 hex；若索引整体加密且拿不到 key，退化为「内存 dump」路线：运行游戏后用进程内存扫描定位已解密的 pak 索引。IoStore 场景直接换 FModel。

### Step 3 锁定候选资产

**目的**：从几万个资产中筛出与 flag 相关的少量文件。
**命令**：`grep -ril --include='*.uasset' -e 'flag' -e 'secret' -e 'check' out/ | head -50`
**失败分支**：资产名被混淆（全为 `a1b2c3`）时，改用名字表内容筛选：批量 dump 每个包的 name table，grep `StrProperty` 常量的可疑名字（如 `Key`、`Pass`、`Input`），再按引用关系回溯调用方。

### Step 4 解析资产内容

**目的**：拿到蓝图字节码或数据资产的明文值。
**命令**：`FModel`（GUI 直接预览 Blueprint/DataTable）或 `python uasset_dump.py --file BP_FlagCheck.uasset --names --exports`
**失败分支**：解析偏移错乱时报 `Bad name index`，改用 CUE4Parse 的 Auto 版本嗅探；如果 Export 的 `SerialSize` 为 0 而数据明显存在，说明是分离式包，改读 `.uexp`。

### Step 5 还原算法并求解

**目的**：把字节码/数据里的校验逻辑变成可执行脚本，算出 flag。
**命令**：`llvm` 无关，直接写 `python solve.py`，把 Kismet 反汇编出的常量与运算照抄成 Python。
**失败分支**：逻辑落在 native 代码（`ProcessEvent` 调用的 C++ UFunction）时，回 IDA 分析 exe，按 `FName` 字符串交叉引用定位函数；若逻辑依赖运行时状态（存档、时间），改用调试器在 `ProcessEvent` 下断点动态取值。

## 常见变体与绕过

- **UE3 旧包**：magic 相同但 header 是 LegacyUE3Version 场景；判据是偏移 0x04 为 -4 且后续无 FileVersionUE4，按 UE3 的 compact index 布局解析。
- **单文件 cooked 包（4.20 之前）**：无 `.uexp`，属性流内嵌在 `.uasset`；判据是同名 `.uexp` 不存在且 Export 的 SerialOffset 落在主包内。
- **UE5 IoStore**：`.utoc/.ucas` 替代 pak；判据是目录里没有 `.pak` 但有成对 utoc/ucas，且 `.ucas` 体积远大于 utoc。
- **AES 加密 pak + 索引不加密**：可以直接列文件名，只有数据块加密；判据是 `repak list` 成功但 `unpack` 后文件头为随机字节。
- **Oodle 压缩**：解包时报 `Oodle` 或 `compression method 3`；判据是条目头 `CompressionMethod=3`，需要放置对应 `oo2core` 库。
- **名字表被裁剪**：cooked 时有工具会剔除未引用的名字；判据是 `/Game/` 路径残缺、`grep` 命中的类名少于预期，此时按导入导出表逐项恢复而非依赖名字表全量。
- **资产整体自定义加密**：厂商在 pak 条目上再做一层异或/XXTEA；判据是解包后 magic 不是 `0x9E2A83C1` 而是稳定重复的 4 字节。
- **Blueprint Nativization**：资产里 `Script` 为空；判据是 UFunction 的 `Script` 数组长度为 0 但类仍存在，逻辑回 exe。
- **版本伪装**：把 FileVersion 改小骗过旧工具；判据是解析到某处字段明显越界（FolderName 出现非 ASCII），此时按实际结构反推版本。
- **DataTable 使用自定义 RowStruct**：列布局不在标准名字表里；判据是行数据长度与已知列数不匹配，需要从 UScriptStruct 的属性表反推列宽。

## 工具与脚本模板

- `FModel`：GUI 浏览与导出，自动嗅探 UE 版本，支持 pak 与 IoStore，最省事的入口，先跑它。
- `CUE4Parse`：FModel 的底层库，可写 C# 脚本批量解析，`Package`/`Export`/`Blueprint` API 齐全。
- `UAssetGUI`：单文件资产的结构化编辑器，能直接看到 name/import/export 表与属性树，适合手工核对偏移。
- `repak`：Rust 实现的 pak 读写，`repak list`、`repak unpack --aes-key`，速度快且对 v11 支持好。
- `UnrealPak`（引擎自带）：`UnrealPak.exe game.pak -Extract out/`，只能处理未加密 pak，但兼容性最权威。
- `QuickBMS` + `unreal_tournament_4.bms`：非标准 pak 或旧版本时的兜底解包器。
- `umodel`（UE Viewer）：偏重模型/纹理导出，遇到纯图形资产可用。
- `binwalk`：识别固件/封包内的嵌套 pak 与压缩流，配合 `-e` 自动提取。
- `strings -n 4` / `strings -e l`：名字表与 UTF-16 字符串的零成本粗筛。
- `xxd` / `010 Editor` + UE4 模板：逐字段核对 header，模板能高亮 FName/FString。
- `Ghidra` / `IDA`：分析 native 化后的逻辑与 `ProcessEvent` 绑定。
- `Unreal Engine` 源码：`UnrealPak.cpp`、`LinkerLoad.cpp`、`PackageFileSummary.cpp` 是格式的最终裁判。

```python
# uasset_dump.py —— 最小可用的名字表/导出表 dump（依赖：仅标准库）
# 用法: python uasset_dump.py BP_FlagCheck.uasset
import struct, sys

def rd(f, fmt):
    return struct.unpack(fmt, f.read(struct.calcsize(fmt)))

def fstr(f):
    n = rd(f, '<i')[0]
    if n == 0:
        return ''
    if n < 0:
        return f.read(-n * 2).decode('utf-16-le').rstrip('\x00')
    return f.read(n).decode('latin-1').rstrip('\x00')

with open(sys.argv[1], 'rb') as f:
    magic, legacy = rd(f, '<Ii')
    assert magic == 0x9E2A83C1
    if legacy != -4:
        rd(f, '<i')                      # LegacyUE3Version
    if legacy <= -8:
        rd(f, '<i'), rd(f, '<i')         # FileVersionUE4 / UE5
    for _ in range(rd(f, '<i')[0]):      # CustomVersion 数组
        f.read(20)
    rd(f, '<i')                          # TotalHeaderSize
    print('folder =', fstr(f))
    flags = rd(f, '<I')[0]
    name_count, name_off = rd(f, '<ii')
    print('flags = 0x%08x names = %d @ 0x%x' % (flags, name_count, name_off))
    f.seek(name_off)
    for i in range(min(name_count, 40)):
        print('%5d %s' % (i, fstr(f)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析出 `folder` 是乱码 | CustomVersion 的 count 读错或版本分支选错 | 打印 count 与每个 GUID，对照 CUE4Parse 枚举 |
| Export 的 SerialSize 全为 0 | 读的是分离式包的 header，数据在 .uexp | 打开 `.uexp`，把 SerialOffset 相对它解释 |
| 属性流第一条就是乱码 | 起始偏移没跳过 Export 的 `SerialSize` 前导或没对齐 | 用 UAssetGUI 对照真实偏移，先校验第一个 PropertyTag 的 Name 是否在名字表内 |
| 蓝图 Script 为空 | 走了 Nativization，或读的是父类 | 检查 `SuperIndex` 链，逻辑可能在父类；否则回 exe |
| pak 解包后文件头随机 | 条目级 AES 加密 | 确认 `bEncrypted` 并找 32 位 hex key |
| Oodle 解压直接崩 | 缺 `oo2core` 库或架构不匹配 | 放对应位数动态库，或用 FModel 内置实现 |
| `strings` 找到的 flag 是假的 | 命中示例文本/调试串 | 交叉验证是否被比较逻辑（`EX_EqualEqual_StrStr`）引用 |
| 改了版本号仍解析失败 | CustomVersion 数组长度随版本变化 | 逐版本枚举，别只改 FileVersionUE4 |

- 验证：dump 出的名字表里 `/Script/` 条目数 > 0 且能对上 Import 表的 `ClassPackage`，才算名字表解析正确。
- 验证：第一个 `FPropertyTag` 的 Name 能在名字表里索引到且 Type 是已知类型（`StrProperty` 等），才算属性流起点正确。
- 验证：`EX_StringConst` 解出的字符串长度与字节数一致且可打印，才算字节码对齐。
- 验证：解包后的 `.uasset` 前 4 字节为 `C1 83 2A 9E`，才算 pak 层全部正确。
- 验证：`repak list` 的条目数与 pak 索引 `EntryCount` 相等，才算没漏读索引。

## 进阶方向

- 复现 `PackageFileSummary` 的完整字段表：拿 UE4.27 与 UE5.3 各一个样本，逐字节标注，验证「版本号→字段存在性」的条件表。
- 自写 Kismet 反汇编器：以 `EX_Context` 与 `EX_JumpIfNot` 为核心，目标是输出可读的 if/else 伪代码，用 FModel 的结果做差分验证。
- 研究 IoStore 的 chunk 映射：`FIoChunkId` 与 package ID 的换算关系决定了能否按名字随机访问 `.ucas`。
- 分析 Oodle 之外的压缩路径：部分厂商自定义 LZ4/Zstd 封装，统计块头能区分。
- 探索 UE5 的 Zen loader 与 `.utoc` 分段：大项目会拆多个 utoc，需要按 mount point 聚合。
- 研究蓝图字节码的版本漂移：同名 token 在不同引擎版本语义变化，构造跨版本样本集比对。
- 用符号执行（angr/Triton）跑 Kismet VM：把字节码翻译成 IR 后求解 flag，适用于带循环校验的题。

## 参考来源

- Epic Games 官方文档：https://dev.epicgames.com/documentation/en-us/unreal-engine/ （访问于 2026-12-13）
- CUE4Parse（FModel 底层解析库）：https://github.com/FabianFG/CUE4Parse （访问于 2026-12-13）
- FModel：https://github.com/4sval/FModel （访问于 2026-12-13）
- UAssetGUI：https://github.com/atenfyr/UAssetGUI （访问于 2026-12-13）
- repak（pak 读写工具）：https://github.com/trumank/repak （访问于 2026-12-13）
- Unreal Engine 源码仓库：https://github.com/EpicGames/UnrealEngine （访问于 2026-12-13）
- QuickBMS：http://aluigi.altervista.org/quickbms.htm （访问于 2026-12-13）
