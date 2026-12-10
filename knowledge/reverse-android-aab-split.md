---
title: "CTF Reverse - Android AAB 与 Split APK：分发形态逆向"
categories: ["reverse"]
topics: ["App Bundle 结构", "split APK 命名与装载", "bundletool 分发形态", "动态特性按需下发", "多包合并分析"]
signals: ["目标是 .aab，unzip -l 里同时出现 BundleConfig.pb 与 base/manifest/AndroidManifest.xml", "样本是 base.apk 加 split_config.arm64_v8a.apk、split_feature_x.apk 的多文件安装包", "AndroidManifest.xml 的 <manifest> 上带 split、android:isFeatureSplit 或 configForSplit 属性", "strings 命中 SplitInstallManager、com.google.android.play.core 或 com.android.dynamic_feature", "代码里出现 splitSourceDirs、splitNames、InMemoryDexClassLoader 等分包相关调用"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Android AAB 与 Split APK：分发形态逆向

> **适用版本**：Android 5.0–16（API 21–36）的 split 安装与装载、bundletool 1.18.x（命令以 1.18.3 实测）、apktool 2.9.x、jadx 1.5.x、build-tools 34.0.0–35.0.0
> **最后更新**：2026-12-10
> **覆盖**：AAB 的 zip 内布局与 protobuf 清单/资源表、bundletool 生成的 .apks 分发形态、split 命名与运行时装载语义、多包合并逆向流程与常见题型
> **参考**：Android 官方 App Bundle 格式与 bundletool 文档、AOSP PackageInstallerSession 与 LoadedApk 源码、Play Feature Delivery 文档、aapt2 proto-format 说明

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

**信号一：`.aab` 是 zip，但没有能直接安装的 APK**
`unzip -l` 的头几行固定是 `BundleConfig.pb` 加 `base/`、`<feature>/` 目录，`base/manifest/AndroidManifest.xml` 是 protobuf 编码而不是 APK 里的 AXML，`base/resources.pb` 顶替了 `resources.arsc`。`adb install` 碰到 `.aab` 会直接拒绝并报 `filename doesn't end .apk or .apex`，所以任何"能装上"的样本都不是原始 bundle。

**信号二：安装包是多文件**
`pm path <包名>` 一次返回多行，典型是 `base.apk` 加 `split_config.arm64_v8a.apk`、`split_config.zh.apk`，带功能模块时还有 `split_<feature>.apk`。拿到的是目录而不是单包，说明它经过 bundletool 处理或从设备 pull 过，只分析 `base.apk` 必然缺代码或缺资源。

**信号三：清单带 split 相关属性**
`aapt2 dump xmltree base.apk --file AndroidManifest.xml` 能看到 `split="config.arm64_v8a"`、`android:isFeatureSplit="true"`、`configForSplit`、`android:isSplitRequired`、`android:splitTypes`。这些属性是安装期校验分包集合的依据，缺必需项会直接 `INSTALL_FAILED_MISSING_SPLIT`。

**信号四：字符串指向 Play Core 与分包 API**
`strings` 命中 `SplitInstallManager`、`com.google.android.play.core`、`SplitInstallRequest`，说明功能模块按需下发；命中 `splitSourceDirs`、`splitNames` 一类名字，说明代码会去数装了哪些包。两种都指向判定条件或 flag 不在 base 里。

5 分钟 triage：

    file x.aab x.apks base.apk
    unzip -l x.aab | head -20
    unzip -l x.apks | grep -E 'toc.pb|universal|splits/' | head
    adb shell pm path com.target.app
    aapt2 dump badging base.apk | head -4

## 核心知识点

### 1. AAB 的 zip 布局：模块目录加 protobuf 元数据

AAB 只是 zip，根下按模块切目录，除 `BundleConfig.pb` 外没有共享文件：

```
x.aab
├── BundleConfig.pb       protobuf：构建器版本、压缩白名单
├── base/                 基础模块，必选
│   ├── manifest/AndroidManifest.xml   protobuf XML
│   ├── dex/classes.dex               模块自己的 dex
│   ├── res/ + resources.pb           资源与 ResourceTable
│   ├── assets/ + assets.pb
│   ├── lib/<abi>/*.so + native.pb
│   └── root/                         文件进 APK 根目录
└── <feature>/            动态特性模块，结构同 base
```

`BundleConfig.pb` 是 `BundleConfig` 消息：`bundletool.version` 记录产出它的 bundletool 版本，`compression.uncompressed_glob` 决定哪些后缀在分发 APK 里保持 STORED（`.so`、`.arsc` 常见），`optimizations.splits_config` 记录按哪些维度切包。字段缺失不算异常，AGP 直出的 bundle 常只留最简配置；要逐字段核对就按 bundletool 仓库里的 `BundleConfig.proto` 解。`root/` 容易被忽略，里面的相对路径在生成 APK 时落到包根，跟 `assets/` 不是一回事。

### 2. 与原 APK 的差异：清单换编码、资源表换格式、dex 分散

四处结构性差异，决定了不能拿 APK 的现成脚本硬套：

- **清单**：AAB 里是 protobuf XML（`aapt2 link --proto-format` 的产物），APK 里是二进制 AXML。`aapt2 dump` 只认后者，前者要用 `bundletool dump manifest`。
- **资源表**：`resources.pb` 是 `ResourceTable` 消息，内含 `source_pool`、`value_pool` 与 `package → type → entry → config` 四层；APK 的 `resources.arsc` 是同一信息的二进制变体。
- **资源文件**：`res/` 是原始路径平铺，不再是压缩进 arsc 的紧凑布局，所以 `unzip` 就能直接看到名字。
- **dex**：各模块在 `dex/classes.dex`、`dex/classes2.dex` 下自带 dex，不再有单包 `classesN.dex` 那种全局顺序，"第几个 dex"没有意义，按模块归属才准。

判据：`unzip -l x.aab | grep -E 'manifest/|resources.pb|\.dex'` 能同时看到三类文件，就是标准 AAB；只有 `manifest/` 而 dex 在别处，说明模块被切成 feature。

### 3. 分发形态：`.apks` 容器、universal 合并与按设备抽包

`bundletool build-apks` 产出的是 `.apks`，它本身也是一个 zip，`toc.pb` 记录 targeting，APK 都放在 `splits/` 下：

```
x.apks
├── toc.pb                                  BuildApksResult，分包清单
├── splits/base-master.apk                  代码与默认资源
├── splits/base-arm64_v8a.apk               ABI split
├── splits/base-de.apk                      语言 split
├── splits/base-master_2.apk                SDK 变体，_2/_3 是不同 targeting
├── splits/feature_x-master.apk             feature split
└── standalones/standalone-arm64_v8a.apk    仅 default 模式，给不支持 split 的老设备
```

`--mode=universal` 只留 `toc.pb` 加 `universal.apk`，把全 ABI、全语言合进一个包，最适合一次性丢给 jadx；但只有声明了 `<dist:fusing dist:include="true"/>` 的模块才会被融合，on-demand 模块不在里面。不带 `--mode` 时同一 split 会有 `_2`、`_3` 多份，那是按 `sdkVersion` 等维度做的变体，不要手动挑，交给 `extract-apks --device-spec` 选。装到设备用 `install-apks` 或 `adb install-multiple`；`adb install-multi-package` 面向多个独立包，不是同一包的 split 集，混用只会装上一个或报包无效。不传 `--ks` 时 bundletool 用 `~/.android/debug.keystore` 签名，能装能跑，足够做静态分析。

### 4. split 语义：config 与 feature 两类，命名即契约

split 名写在清单的 `split` 属性里，安装后由 `ApkLiteParseUtils.splitNameToFileName()` 统一改名成 `split_<名字>.apk`：

- **base**：`split` 属性缺省，落盘为 `base.apk`。
- **config split**：`split="config.arm64_v8a"`、`config.xxhdpi`、`config.zh`，落盘为 `split_config.arm64_v8a.apk` 等；只带资源和 `.so`，通常 `android:hasCode="false"`。
- **feature split**：`split="feature_x"` 加 `android:isFeatureSplit="true"`，落盘为 `split_feature_x.apk`，自带 dex 与组件；依赖别的 feature 时用 `<uses-split android:name="...">` 声明，父链决定 ClassLoader 层级。
- **feature 的 config**：`split="feature_x.config.xxhdpi"` 加 `configForSplit="feature_x"`，是依赖树的叶子。

校验契约在三个属性上：base 声明 `android:isSplitRequired`、`android:requiredSplitTypes`，每个 config split 声明 `android:splitTypes`，安装器比对不一致就 `INSTALL_FAILED_MISSING_SPLIT`。运行时读 `ApplicationInfo.splitSourceDirs`（顺序与 `splitNames` 对齐）拿每个 split 的路径，`splitPublicSourceDirs`、`splitDependencies` 也在这套字段里；`PackageManager` 公开 API 没有独立的 `getSplitApkPaths`，工具或自研封装里的同名方法最终读的都是 `splitSourceDirs`，搜不到就回到 `pm path` 与 `dumpsys package`。默认情况下所有 split 的 dex 挂在同一个 `PathClassLoader` 上；`android:isolatedSplits="true"` 时每个 split 一个 ClassLoader，父链按 `<uses-split>` 构造，`Context.createContextForSplit` 才有实际作用。

### 5. 逆向流程：先合并成可分析单元，再谈交叉引用

顺序错了会白做一遍：单开 `base.apk` 时，feature 里的类全是未解析类型，jadx 只能给一堆空洞的调用。

1. 还原分发形态：`.aab` 走 `build-apks`，`.apks` 走 `extract-apks`，设备上装的走 `pm path` 加 `pull`。
2. 合并或并联：`--mode=universal` 得到单包；或把 `extract-apks` 出来的多个 APK 一起喂 jadx（多输入即多 dex 源）。
3. 交叉引用：在合并结果里搜 `splitSourceDirs`、`splitNames`、`SplitInstallManager`、`InMemoryDexClassLoader`，先定位"按分包做判断"的位置。
4. 资源与 native：`apktool d` 解被切走的资源 split，`unzip` 取 `lib/<abi>` 后用 Ghidra 看 `.so`，`strings` 先扫 flag 线索。
5. 运行时收口：`install-multiple` 装全量，看 `logcat` 里是否 `ClassNotFoundException` / 资源 id 错乱，再决定 hook 哪个 split 入口。

判据：`aapt2 dump badging` 显示的包名与 versionCode 必须和每个 split 一致，否则安装器直接判 `INSTALL_FAILED_INVALID_APK`，这类样本往往是被手工拼过的。

### 6. 常见题型：flag 与判定都藏在"非 base"的位置

- **feature 的 assets 藏 flag**：flag 文件在 `split_feature_x.apk` 的 `assets/` 里，universal 里没有就是该模块没开 fusing。
- **数分包做门禁**：`splitSourceDirs.length` 达到某个值、或 `splitNames` 含 `config.zh` 才走解密分支。
- **动态加载 dex**：feature 下发后用 `InMemoryDexClassLoader(ByteBuffer, parent)`（API 26+）或 `DexClassLoader` 加载，包内静态搜不到类。
- **SplitInstallManager 按需装**：`SplitInstallRequest.newBuilder().addModule("x")` 装完才解密，需要 hook `SplitInstallStateUpdatedListener`。
- **abi 分支差异**：`lib/arm64-v8a` 与 `lib/x86_64` 的校验强度不同，flag 只在其中一个里成立。
- **双形态对照**：同时给 AAB 与设备 pull 的 APK，要求指出哪个模块被改过，比的是模块内容而非整包哈希。

判据：`dexdump -f` 看每个 dex 的 `class_defs_size`，feature 的 dex 往往只有几百个类，别在 base 里死磕。

## 攻击链与解题流程

### Step 1：判定分发形态

**目的**：分清手里是 `.aab`、`.apks`、已安装的多包目录，还是被第三方商店封过的单文件，决定走哪条还原路径。
**命令**：

    file x.aab x.apks base.apk
    unzip -l x.aab | head -20
    unzip -l x.apks | grep -E 'toc.pb|universal|splits/' | head
    adb shell pm path com.target.app

**失败分支**：`unzip -l` 里有 `manifest.json` 或 `info.json` 而不是 `toc.pb`，说明是 XAPK/APKM 这类商店封装，base 与 split 混在同一层，先按文件名挑出 `base.apk` 再回到 APK 流程。

### Step 2：还原成可分析的单包或多包集

**目的**：拿到包含全部 dex、资源、`lib/` 的载体，让 jadx 与 apktool 能完整看逻辑。
**命令**：

    java -jar bundletool-all-1.18.3.jar build-apks --bundle=x.aab --output=x.apks --overwrite
    java -jar bundletool-all-1.18.3.jar build-apks --bundle=x.aab --output=u.apks --mode=universal --overwrite
    unzip -o u.apks universal.apk -d out
    jadx -d jadx_out out/universal.apk

**失败分支**：报 `File 'x.apks' already exists` 是漏了 `--overwrite`；universal 里缺 feature，先确认模块有没有 `<dist:fusing dist:include="true"/>`，没有就改走默认模式的 `splits/` 或直接读 AAB 的模块目录。

### Step 3：按设备抽全量 split 并合并分析

**目的**：拿到这台设备真会装的 split 组合，避免只装 base 导致缺资源、缺类。
**命令**：

    java -jar bundletool-all-1.18.3.jar get-device-spec --output=spec.json
    java -jar bundletool-all-1.18.3.jar extract-apks --apks=x.apks --output-dir=dev --device-spec=spec.json
    ls dev
    jadx -d jadx_dev dev/*.apk

**失败分支**：`extract-apks` 报找不到匹配 split，多半是 spec 里的 abi、density、locale 与 bundle 支持的维度对不上；手动写一个只含 `supportedAbis`、`supportedLocales`、`screenDensity`、`sdkVersion` 的 JSON 往往能过。

### Step 4：定位分包相关的判定与数据

**目的**：把"哪些代码/资源在哪个 split"变成一张表，找到门禁分支与 flag 所在。
**命令**：

    grep -rn "splitSourceDirs\|splitNames\|getSplitApkPaths\|SplitInstallManager" jadx_dev/sources | head -20
    aapt2 dump xmltree dev/base-master.apk --file AndroidManifest.xml | head -30
    unzip -o x.aab '*/assets/*' '*/lib/*' -d aab_raw
    strings -n 6 aab_raw/*/assets/* 2>/dev/null | grep -iE 'flag|ctf'

**失败分支**：base 里完全搜不到相关调用，说明判定在 feature 或被下发；先看 `splits/` 里有哪些 `feature_*`，再对 feature 的 dex 重复上面的搜索。

### Step 5：运行时验证分包装载

**目的**：确认补全 split 后行为变化，找到只在完整分包下才成立的解密路径。
**命令**：

    adb install-multiple -r dev/base-master_3.apk dev/base-arm64_v8a_3.apk dev/base-fr_3.apk
    adb shell pm path com.example.app
    adb logcat -d | grep -iE 'split|ClassNotFound|Resources'
    frida -U -f com.example.app -l hook_split.js --no-pause

**失败分支**：装完仍缺资源，检查 `isSplitRequired` 与 `requiredSplitTypes` 是否要求某个语言 split；频繁闪退且栈里有 `InMemoryDexClassLoader`，转去 hook 该构造函数拿 dex 的 `ByteBuffer`。

## 常见变体与绕过

- **只有 `.apks` 没有 `.aab`**：Play 分发产物，`toc.pb` 记录 targeting，按 `extract-apks --device-spec` 抽；没有 spec 就把 `splits/` 全解出来逐个看。
- **universal 缺 feature**：模块没开 fusing 或本身就是 on-demand，改从 AAB 的模块目录直读，或用默认模式取 `splits/`。
- **on-demand 下发**：包内根本没有 feature，靠 `SplitInstallManager` 现拉，只能抓包复现下发接口或 hook 安装回调。
- **XAPK/APKM 伪装**：第三方商店把 split 集封成单文件，靠 `manifest.json`/`info.json` 与 `toc.pb` 区分，别按 bundletool 的布局找文件。
- **资源 split 藏 flag**：`split_config.zh.apk` 的字符串与 drawable 只在特定语言或密度下加载，base 里搜不到。
- **按 split 集合做门禁**：`splitSourceDirs.length`、`splitNames` 含某个 `config.*` 才解密，补装或删 split 都会破坏条件。
- **isolatedSplits 加自定义 ClassLoader**：每个 split 独立 ClassLoader，`Class.forName` 的父链变了，hook 点要跟着换。
- **多 ABI 对照**：`lib/arm64-v8a` 与 `lib/x86_64` 的 `.so` 逻辑可能不一致，校验只在其中一个里成立。

## 工具与脚本模板

| 工具 | 用途 | 边界 |
| --- | --- | --- |
| `bundletool` | 解 AAB、产 .apks、dump 清单与资源表、按设备抽包 | 不反编译 dex；签名默认用 debug keystore |
| `jadx` | 反编译 base 与各 feature 的 dex | 只喂单包会缺交叉引用 |
| `apktool` | 二进制 XML 与资源解码、回编译 | 不认识 AAB 的 protobuf 清单 |
| `aapt2` | `dump badging/xmltree/resources/files` | 只能吃已生成的 APK |
| `unzip` | 拆 `.aab`、`.apks`、APK 三层容器 | 大小写冲突的名字会互相覆盖 |
| `dexdump` | 看 dex 头与 map_list | 输出冗长，配合 `grep` 用 |
| `adb` | `install-multiple`、`pm path`、`pull` | 单装一个 split 必失败 |
| `Ghidra` | 分析 `lib/<abi>/*.so` | 需要先 unzip 出对应 ABI |

一条命令出通用包再解包：

    java -jar bundletool-all-1.18.3.jar build-apks --bundle=x.aab --output=u.apks --mode=universal --overwrite
    unzip -o u.apks universal.apk -d out
    unzip -l out/universal.apk | head -30
    jadx -d jadx_out out/universal.apk

不转换，直接读 AAB：

    java -jar bundletool-all-1.18.3.jar dump manifest --bundle=x.aab
    java -jar bundletool-all-1.18.3.jar dump manifest --bundle=x.aab --xpath=/manifest/@android:versionCode
    java -jar bundletool-all-1.18.3.jar dump resources --bundle=x.aab | head -40
    unzip -o x.aab 'base/assets/*' -d aab_assets

按设备抽全量 split：

    java -jar bundletool-all-1.18.3.jar get-device-spec --output=spec.json
    java -jar bundletool-all-1.18.3.jar extract-apks --apks=x.apks --output-dir=dev --device-spec=spec.json
    ls -1 dev

装到设备并核对：

    adb install-multiple -r dev/base-master_3.apk dev/base-arm64_v8a_3.apk
    adb shell pm path com.example.app
    adb shell dumpsys package com.example.app | grep -iE 'split|codePath'
    adb logcat -d | grep -iE 'ClassNotFound|Resources'

拆 config split 的资源与库：

    unzip -o dev/split_config.zh.apk 'res/*' 'resources.arsc' -d cfg_zh
    unzip -o dev/split_config.arm64_v8a.apk 'lib/*' -d cfg_abi
    aapt2 dump resources dev/split_config.zh.apk | head -40

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `adb install x.aab` 报 `filename doesn't end .apk or .apex` | AAB 不是安装包，只是分发源 | 先 `build-apks`，纯静态则直接 `unzip` 读模块目录 |
| universal.apk 里找不到某 feature 的类 | 该模块没声明 `<dist:fusing dist:include="true"/>`，或本就是 on-demand | 用默认模式的 `splits/`，或从 AAB 的模块目录直读 |
| jadx 打开 base.apk 大量未解析类型 | 交叉引用的类在 feature 的 dex 里 | 把各 split 的 dex 一起给 jadx，或先做 universal 合并 |
| `aapt2 dump xmltree x.aab` 直接报错 | AAB 清单是 protobuf XML，aapt2 只认 AXML | 改用 `bundletool dump manifest` |
| 只装 base 后启动闪退、资源 id 错乱 | 缺 config split，且 base 声明了 `isSplitRequired` | `install-multiple` 装全量，或 `install-apks` 一次装完 |
| `split_config.arm64_v8a.apk` 里找不到 dex | config split 只带资源与 `.so`，代码在 base 与 feature | 别在 config split 里找逻辑，回到 base/feature 的 dex |

## 进阶方向

- 解析 `toc.pb`（`BuildApksResult`），把 splits 与 targeting 画成表，写脚本按 ABI、密度、语言一次性枚举。
- 研究 `BundleConfig.pb` 的 `compression.uncompressed_glob` 对 `.so` 是否 STORED 的影响，它关系到内存映射加载与页对齐检查。
- 盯 `android:isolatedSplits` 与 `android:classLoader`：自定义 ClassLoader 把校验摊到每个 split 的父链上，hook 面要跟着扩。
- 追 Play Asset Delivery 的 asset pack（install-time、fast-follow、on-demand）如何变成额外 split，与 feature 的区别在资源而非代码。
- 从 `PackageInstallerSession.validateApkInstallLocked()` 与 `LoadedApk.SplitDependencyLoaderImpl` 反读分包语义，比只看 bundletool 输出更接近实现真相。
- 用 `bundletool build-bundle` 把改过的模块重打包成 AAB 做差分，验证"改哪一层会破坏 targeting"。

## 参考来源

- Android Developers《About the app bundle format》：模块目录、protobuf 清单与 `resources.pb` 的官方定义。
- bundletool 官方文档与 GitHub releases：`build-apks`、`extract-apks`、`install-apks`、`dump` 的完整参数与产物布局。
- Android Developers《Play Feature Delivery》与 on-demand delivery 指南：feature 模块、fusing、`SplitInstallManager` 的语义。
- AOSP `ApkLiteParseUtils`、`PackageInstallerSession`、`LoadedApk`、`ContextImpl.createContextForSplit`：分包命名、安装校验与运行时装载。
- aapt2 文档的 `--proto-format` 与 `--split` 两节：AAB 清单与资源表的来源、资源切分实现。
- OWASP MASTG 的 Android 逆向章节与 apktool 文档：多包场景下的静态分析取舍与回编译限制。
