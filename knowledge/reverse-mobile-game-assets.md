---
title: "CTF Reverse - 移动游戏资源包：AssetBundle 与 Cocos 加密"
categories: ["reverse"]
topics:
  - "AssetBundle"
  - "Cocos 资源"
  - "加密资源"
  - "提取"
signals:
  - "APK 的 assets/ 下出现 bin/Data/、*.assets、*.unity3d、*.ab、*.bundle"
  - "资源头是 ASCII UnityFS，磁盘字节 55 6E 69 74 79 46 53"
  - "存在 libcocos2djs.so、libil2cpp.so 或 libmonobdwgc-2.0.so"
  - "Cocos 布局：assets/ 加 src/ 加 jsb-link，或成片的 *.jsc"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 移动游戏资源包：AssetBundle 与 Cocos 加密

> **适用版本**：Unity 2018–2022（SerializedFile v17–v22、UnityFS v6–v8）、Cocos Creator 2.x–3.x、常规 Android APK 打包；字段随小版本漂移，偏移以实测为准
> **最后更新**：2026-12-10
> **覆盖**：APK 内 Unity/Cocos 资源的识别、解密、提取，以及 IL2CPP 符号还原与 Cocos 脚本反编译
> **参考**：UnityPy、AssetStudio、AssetRipper、Il2CppDumper、Cocos Creator 官方文档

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

**信号一：`assets/bin/Data/` 下躺着 `global-metadata.dat`**

APK 解包后出现 `assets/bin/Data/Managed/Metadata/global-metadata.dat`，同时 `lib/arm64-v8a/libil2cpp.so` 存在，基本可判定 IL2CPP 后端：C# 逻辑已 AOT 成 native，方法名只活在元数据里。若同目录还有 `level0`、`sharedassets0.assets`、`resources.assets`，说明是 Unity 的裸 SerializedFile；`Data/StreamingAssets/` 里则常放热更包、配置表和视频。

**信号二：文件头是 `UnityFS`**

`xxd -l 32` 看到 `55 6E 69 74 79 46 53 00`，紧接着大端 int32 的版本号（6/7/8）与 `5.x.x`、`2019.4.x` 一类引擎版本串，就是标准 AssetBundle。反过来，文件大小与熵都像压缩包、`file` 却只报 `data`，`binwalk` 也切不出结构时，先怀疑头部被 XOR 或整包加密，按知识点 4 处理，不要急着换工具。

**信号三：`libcocos2djs.so` 与成片 `.jsc` 同框**

`lib/arm64-v8a/libcocos2djs.so` 存在，`assets/` 下却是 `src/`、`jsb-adapter/`、`main.js`、`settings.js` 这一套，脚本目录里全是 `.jsc`，这就是 Cocos2d-js / Creator 2.x 的布局。`.jsc` 的熵接近随机、`strings` 捞不到 `function` 关键字，说明脚本被 XXTEA 加密；能直接读出可读源码的，要么没加密，要么是别的引擎。

**信号四：工具能开但对象全是空的**

AssetStudio 拖进去报 `Invalid bundle file`，或 UnityPy 抛 `ValueError: not a valid unity file`，而文件开头确实是 `UnityFS`，常见两类原因：bundle 在 `LoadFromMemory` 前被自定义算法处理过，或块信息区被截断、二次打包。此时优先做内存 dump 或 hook 解密函数，而不是在残缺文件上反复调参数。

## 核心知识点

### 1. Unity 资源体系：IL2CPP 双文件与 SerializedFile

Unity 玩家包的资源分两层：容器层是 `UnityFS` 打包的 AssetBundle，或 `assets/bin/Data/` 下的裸 SerializedFile（`level0`、`level1`、`sharedassets0.assets`、`resources.assets`，大块数据另存 `.resS`）；对象层是带 `PathID` 的序列化对象。容器头是 8 字节魔数 + 大端 uint32 版本 + 引擎版本串 + 引擎修订串（都以 `\0` 结尾）+ int64 文件总长 + 块信息压缩长度 + 块信息原始长度 + uint32 flags。`flags & 0x3F` 是压缩算法（0 无、1 LZMA、2 LZ4、3 LZ4HC），`0x40` 表示块信息与目录信息合并，`0x80` 表示块信息压在文件末尾——这几位决定从哪里开始解压，读错一个就整体错位。

IL2CPP 后端把 C# AOT 成 native：逻辑在 `libil2cpp.so`，符号在 `global-metadata.dat`（`assets/bin/Data/Managed/Metadata/`），后者固定魔数 `0xFAB11BAF`（磁盘小端 `AF 1B B1 FA`），后跟 metadata 版本（常见 24/27/29/31）。只有 so 没有元数据，函数名全丢；只有元数据没有 so，方法体拿不到。判据是 `Managed/` 下没有 `Assembly-CSharp.dll` 而只有 metadata，就是 IL2CPP；若 `libmonobdwgc-2.0.so` 与 `Managed/*.dll` 同时存在，是 Mono 后端，直接 ILSpy/dnSpy 反编译 dll 更快。

```python
import struct
d = open("level0.ab", "rb").read()
assert d[:8] == b"UnityFS\0"                  # 55 6E 69 74 79 46 53 00
ver, = struct.unpack_from(">I", d, 8)          # 6 / 7 / 8
p = 12
while d[p]: p += 1                             # unityVersion 以 \0 收尾
p += 1
while d[p]: p += 1                             # unityRevision 同构
p += 1
size, csize, usize, flags = struct.unpack_from(">qIII", d, p)
print(ver, size, csize, usize, "comp", flags & 0x3F, "at_end", bool(flags & 0x80))
```

### 2. Unity 提取工具链：AssetStudio、AssetRipper、UnityPy、Il2CppDumper

AssetStudio 直接开 bundle 或 SerializedFile，按类型导出 Texture2D、TextAsset、MonoBehaviour，适合肉眼翻目录；AssetRipper 把整套资源还原成可读工程（含材质、场景引用与脚本结构），适合还原逻辑而不是抠单个文件；UnityPy 把同样的解析做成 Python 库，能进脚本批量跑。bundle 里的对象名常带 `CAB-` 前缀，那是内部 SerializedFile 的名字，不是资源名；`PathID` 只在同一 SerializedFile 内唯一，跨文件比对要先带上容器名。

Il2CppDumper 吃 `libil2cpp.so` + `global-metadata.dat`，靠 metadata 里的 `CodeRegistration`/`MetadataRegistration` 定位方法表，产出 `dump.cs`（类、方法、字段与 RVA）、`script.json`（地址到名字的映射）、`il2cpp.h`（结构体布局）、`DummyDll/`（给 dnSpy 看的空壳程序集）和 `stringliteral.json`（字符串字面量与地址）。IDA 先加载 so，再跑配套的 `ida_with_struct_py3.py` 选 `script.json`，函数窗口就从 `sub_xxxx` 变成 `类名__方法名`。判据：`dump.cs` 里方法体是空的、只有 `// RVA: 0x... Offset: 0x...` 属正常，DummyDll 只有签名不能执行，真逻辑在 so 对应 RVA 上。

```python
import UnityPy
env = UnityPy.load("level0.ab")
for obj in env.objects:
    if obj.type.name == "TextAsset":
        a = obj.read()
        print(a.m_Name, len(a.m_Script))
        open(a.m_Name.replace("/", "_"), "wb").write(bytes(a.m_Script))
```

### 3. Cocos 资源：jsc、import/native、manifest 与 XXTEA

Cocos Creator 2.x 的 Android 产物是：`assets/`（`import/` 放 json 与 bin，`native/` 放 png、mp3、ttf，均按资源 uuid 前两位分目录）、`src/`（`settings.js`、`project.js`）、`jsb-adapter/`、`main.js`，热更清单是 `project.manifest` 与 `version.manifest`；3.x 改成 `assets/<bundle>/config.json` + `index.js`，外加 `src/settings.json` 与 `cocos-js/`。`.jsc` 是构建时对脚本加密的产物，Creator 2.x 多数是 XXTEA 加密后的 JS 源码，解密即得可读 JS；少数构建换成 SpiderMonkey 字节码。判据就是解密结果开头是 `function`、`(function`、`var` 之类还是二进制乱码。

`project.manifest` 是 JSON，含 `version`、`packageUrl`、`remoteManifestUrl`、`remoteVersionUrl` 和 `assets` 表（资源路径 → `md5`、`compressed`）；`version.manifest` 只有版本号，用来先比对再决定要不要拉完整清单。XXTEA 是 16 字节 key、delta `0x9E3779B9`、轮数 `6 + 52/n`、按 uint32 小端分组的块密码；Cocos 的 `xxtea.c` 实现常在密文前带 4 字节原文长度，不同分支有差异，先试无头再试剥 4 字节。key 由构建配置写死进 `libcocos2djs.so`，`jsb-adapter` 只是调度方，别在 adapter 里找 key。

```python
import struct; D = 0x9E3779B9
def xxtea_dec(ct, k):                          # k = 16 字节 key 切成 4 个 uint32
    v = list(struct.unpack("<%dI" % (len(ct) // 4), ct)); n = len(v)
    s = (6 + 52 // n) * D & 0xFFFFFFFF; y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, -1, -1):
            z = v[p - 1] if p else v[n - 1]
            y = v[p] = (v[p] - (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z)))) & 0xFFFFFFFF
        s = (s - D) & 0xFFFFFFFF
    return struct.pack("<%dI" % n, *v)
```

### 4. 加密处理：XXTEA key、自定义 XOR 头与 AssetBundle 解密 hook

XXTEA 的 key 是 16 字节常量，构建时写进 so 的常量池（`setXXTEAKeyAndSign` 的实参），也可能以明文留在 `main.js`、`settings.js` 的变量里；key 被拆成两段拼接、base64 编码或与 sign 混排都见过。定位法是 `strings -n 16 libcocos2djs.so` 过滤 16 位可打印串，再看哪个被 `xxtea_decrypt` 附近的代码引用——只有被引用的那一个才是真 key。

自定义 XOR 头：拿已知明文 `UnityFS\0` 与前 8 字节逐位异或就得到滚动 key；key 长度 1、4、8 都可能，若解出来的第二段又变乱，说明是变长或按块换 key。整文件熵均匀、任何偏移都解不出 `UnityFS` 时，考虑 AES 或 RSA 包 key，而不是继续试 XOR。判据：解出的明文以 `55 6E 69 74 79 46 53` 开头，且头里的文件总长与实际长度一致。

Unity 侧的解密 hook：Mono 后端用 dnSpy 打开 `Assembly-CSharp.dll`，断在 `AssetBundle.LoadFromMemory(byte[])` 或它前面的自定义 `Decrypt`；IL2CPP 后端在 `dump.cs` 找同名方法的 RVA，Frida 在函数入口打印 `args[0]` 指向的 byte 数组，拿到的就是解密后的明文 bundle。比静态追算法省事得多，也是 CTF 里最稳的一招。

```python
d = open("weird.bin", "rb").read()
want = b"UnityFS\0"
k = bytes(a ^ b for a, b in zip(d[:8], want))
print(k.hex())                                  # 4 字节滚动 key 会周期重复
print(bytes(b ^ k[i % len(k)] for i, b in enumerate(d[:64])).hex())
```

### 5. 网络资源：热更 manifest、CDN 与 proto/flatbuffer

热更链路是"清单 → CDN → 差分包"：客户端读 `project.manifest` 的 `remoteManifestUrl` 判断版本，按 `assets` 表的相对路径拼 `packageUrl` 去 CDN 拉文件或 `hot-update` zip，落地前用 `md5` 校验。CTF 里 CDN 通常不可达，但清单本身会暴露真实目录结构、文件命名与版本号，把 `assets` 表当目录树用比硬逆 jsc 划算。Unity 侧对应 Addressables：`StreamingAssets/aa/` 下 `settings.json` 加 `catalog.json`，bundle 名带 CRC，热更包常是 `*.obb` 或 `hot-update.zip`，先 `unzip -l` 看目录再决定解哪层。

协议文件看 `assets/` 里有没有 `*.proto`、`*.fbs`：protobuf 线上格式是 `(field_number << 3) | wire_type` 的 varint tag，`protoc --decode_raw` 能把抓到的包直接解成字段树，不用 schema；flatbuffer 开头是根表偏移，字段靠 vtable 里的 `voffset` 定位，没有 schema 也能按偏移硬读。判据：`.proto` 里出现 `string flag = 1;`、`bytes data = 2;` 这种定义，基本就是出题人留的门。

### 6. 常见题型：flag 藏点与还原路径

- **TextAsset 藏 flag**：`resources.assets` 或某个 bundle 里有个叫 `flag`、`readme`、`config` 的 TextAsset，`m_Script` 就是原始字节；UnityPy 的 `obj.read().m_Script` 或 AssetStudio 的 Export 直接拿。
- **MonoBehaviour 字段藏 flag**：值不在字符串表里，而在脚本对象的序列化字段中，必须靠 type tree 才能按字段名读；type tree 被裁掉时只能按裸字节猜布局，或回到 dll/so 里看字段顺序。
- **Cocos jsc 反编译**：拿到 key 后整目录批量解密，`js-beautify` 一下就能搜 `flag`、`md5`、`xxtea`；逻辑常写成 `if (input === flag)`，直接在源码里。
- **IL2CPP 缺 DummyDll**：没有可读程序集时，方法名靠 `script.json` 回填，字符串常量靠 `stringliteral.json`，两者对上就能在 IDA 里还原出校验函数；元数据被混淆时先修头再 dump。
- **加密 key 定位**：XXTEA 看 so 常量池与 `xxtea` 符号引用，XOR 看已知明文反推，AES 看 `key`/`iv` 常量或 `LoadFromMemory` 前的内存；三者都指向"先找解密边界，再谈格式解析"。

## 攻击链与解题流程

### Step 1：确认引擎与包结构

**目的**：先分清 Unity、Cocos、还是自研打包，避免在错误的层次上耗时间。

**命令**：`apktool d game.apk -o out`，再 `Get-ChildItem out\assets -Recurse -Depth 2 | Select-Object FullName,Length`。

**失败分支**：`assets/` 下只有一两个大文件和 `lib/` 里的自研 so，说明资源被塞进自定义容器，改看 so 的字符串与 JNI 入口。

### Step 2：判定运行时后端

**目的**：决定走 dll 反编译、IL2CPP dump 还是 Cocos 脚本解密。

**命令**：`Get-ChildItem out\lib -Recurse -Include libil2cpp.so,libmonobdwgc-2.0.so,libcocos2djs.so | Select-Object FullName`。

**失败分支**：三个 so 都没有、`Managed/` 里却有 `Assembly-CSharp.dll`，是旧版 Mono 或裁剪过的包，直接 dnSpy 开 dll。

### Step 3：解开容器或解密

**目的**：把 `UnityFS`、`.jsc`、加密 bundle 还原成可解析的明文。

**命令**：`UnityPy.load()` 或 AssetStudio 打开；头部异常时按知识点 4 反推 XOR key；Cocos 用知识点 3 的脚本解 `.jsc`。

**失败分支**：解出的明文仍不是 `UnityFS`，说明中间还有一层压缩（gzip/zlib）或分块加密，先按块边界切开再逐块试。

### Step 4：还原逻辑

**目的**：把资源对象、脚本常量与 native 逻辑对上，找到校验点。

**命令**：`Il2CppDumper.exe libil2cpp.so global-metadata.dat dump`，IDA 加载 so 后跑 `script.json` 对应的脚本；Cocos 则 `js-beautify` 解出的 JS 后全局搜关键词。

**失败分支**：dump 报 metadata 魔数不符，先修 `0xFAB11BAF` 头；IDA 里函数仍全是 `sub_`，检查脚本是否加载到了正确的 `script.json`。

### Step 5：提取与验证

**目的**：把 flag 从 TextAsset、配置、字符串常量里取出来并验证格式。

**命令**：`Select-String -Path dump\stringliteral.json -Pattern 'flag|ctf|key' -CaseSensitive:$false`，再回资源里逐个导出候选对象。

**失败分支**：只有密文没有明文，说明 flag 由输入算出，回 Step 4 跟校验函数的分支条件，别在资源里死找。

## 常见变体与绕过

- **头部 XOR 但只加密前 N 字节**：`UnityFS` 解出来后块信息区仍是乱的，说明 key 只作用在文件头，按偏移分段处理，别整文件异或。
- **整包 AES + `LoadFromMemory`**：静态看不到任何魔数，直接在 C# 层或 Frida 断 `LoadFromMemory`，dump 入参比逆算法快。
- **bundle 外再套 gzip/zlib**：`binwalk` 能看到两层压缩头，先解外层，内层才是 `UnityFS`；注意内层长度字段仍是原始长度。
- **jsc 换成 SpiderMonkey 字节码**：XXTEA 解不出可读源码，但字节码里有常量池，`strings` 能捞到明文字符串与部分标识符。
- **资源目录改名**：`assets/` 变成 `res/`、`data/` 或纯 hash 目录，靠 `settings.js`、`config.json` 里的路径字段反查真实结构。
- **il2cpp 元数据头被改**：`global-metadata.dat` 前 4 字节不是 `AF 1B B1 FA`，先按已知明文修头再用 Il2CppDumper，别直接判成加密。
- **Addressables + CRC 校验**：bundle 能解开但加载报 CRC 错，此时改 catalog 里的 CRC 或绕过校验，而不是重打包资源。
- **资源放 OBB 分包**：`main.1.com.xxx.obb` 是 zip，`unzip -l` 能看到 `assets/bin/Data/`，先合包再按 Unity 流程走。

## 工具与脚本模板

APK 与 IL2CPP 一条龙：

    apktool d game.apk -o out
    Get-ChildItem out\assets -Recurse -Include *.ab,*.bundle,*.assets,*.unity3d |
        Select-Object FullName,Length
    Il2CppDumper.exe libil2cpp.so global-metadata.dat dump
    # 产物：dump.cs、script.json、il2cpp.h、DummyDll/、stringliteral.json
    Select-String -Path dump\stringliteral.json -Pattern 'flag|key|pass'

UnityPy 批量过一遍对象名（先看清单，再决定导出谁）：

    import UnityPy, os
    for root, _, files in os.walk("out"):
        for f in files:
            if not f.endswith((".ab", ".bundle", ".assets")):
                continue
            env = UnityPy.load(os.path.join(root, f))
            for obj in env.objects:
                d = obj.read()
                print(f, obj.type.name, getattr(d, "m_Name", "?"))

Cocos 侧：先找 key，再批量解 jsc。

    strings -n 16 libcocos2djs.so | Select-String '^[A-Za-z0-9]{16}$'
    binwalk -e game.apk                    # 只看外层结构，别一上来就全解
    python xxtea_dec.py assets\src\project.jsc
    npx js-beautify project.js -o project.pretty.js
    # manifest：直接请求 remoteManifestUrl，拿 CDN 上的原始资源清单

动态侧（IL2CPP 的 `LoadFromMemory`）：

    frida -U -f com.example.game -l hook.js
    // hook.js 里 base = Module.getBaseAddress("libil2cpp.so")
    // Interceptor.attach(base.add(0x12345)) 打印 args[0] 的 byte[] 数据与长度

GUI 侧（AssetStudio / AssetRipper）：

    AssetStudio：Load File(s) 选 *.ab 或整个 assets/bin/Data，Export 勾 TextAsset
    AssetRipper：直接导入 APK 或 Data 目录，产出可读工程与脚本骨架
    # 两者都先看对象名再决定导出范围，否则几千张贴图会把流程拖死

协议与分包速查：

    unzip -l main.1.com.example.obb | Select-String 'assets|jsc|bundle'
    protoc --decode_raw < body.bin            # 有 .proto 时再去掉 --decode_raw

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `file` 只报 data，binwalk 无结构 | 头部被 XOR 或整包加密 | 用 `UnityFS\0` 反推前 8 字节 key，再判断固定还是滚动 |
| UnityPy 报 not a valid unity file | 文件不是 UnityFS，或块信息被截断 | 先修头并核对总长字段，再 `UnityPy.load` |
| 对象全 unknown、字段读不出 | 构建时裁掉 type tree | 指定 `unity_version` 让 UnityPy 查内置 typetree，或换 AssetStudio |
| TextAsset 读出空字节 | 内容在 `.resS` 外部流里 | 用 AssetStudio 导出，或按 PathID 去 resS 里截取 |
| Il2CppDumper 报魔数不符 | metadata 头被改或加密 | 修前 4 字节为 `AF 1B B1 FA`，并核对 metadata 版本 |
| jsc 解出仍是乱码 | key 错，或不是 XXTEA | 回到 so 里找被引用的 16 字节常量，换 XXTEA 参数重试 |

## 进阶方向

- 用 Frida 的 il2cpp bridge 直接在运行时列出类与方法，跳过静态 dump 的版本兼容问题。
- 给自研 bundle 加密写 IDA 脚本，按已知明文定位解密函数并导出算法参数。
- 把 UnityPy 与 YARA 结合，对成百上千个 bundle 做批量对象扫描与关键词命中。
- 复现 Addressables 的 catalog 解析，直接从 CDN 清单重建资源树。
- 对 proto/flatbuffer 协议做流量侧还原，配合 hook 拿到加密前的业务字段。
- 用 Ghidra 的 IL2CPP 脚本链替代 IDA，在无 IDA 授权时也能回填方法名与结构体布局。

## 参考来源

- [UnityPy：Unity 资源读写库（bundle 与 SerializedFile 解析）](https://github.com/K0lb3/UnityPy) — 访问于 2026-12-10
- [AssetStudio：AssetBundle 浏览与导出工具](https://github.com/Perfare/AssetStudio) — 访问于 2026-12-10
- [AssetRipper：Unity 资源还原为工程](https://github.com/AssetRipper/AssetRipper) — 访问于 2026-12-10
- [Il2CppDumper：IL2CPP 符号还原与 IDA 脚本生成](https://github.com/Perfare/Il2CppDumper) — 访问于 2026-12-10
- [Cocos Creator 官方文档（资源管理、构建与热更新）](https://docs.cocos.com/creator/manual/zh/) — 访问于 2026-12-10
- [Apktool：APK 反编译与重打包](https://github.com/iBotPeaches/Apktool) — 访问于 2026-12-10
