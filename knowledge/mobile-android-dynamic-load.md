---
title: "CTF Mobile - Android 动态加载与插件化"
categories: ["mobile"]
topics:
  - "DexClassLoader/PathClassLoader/InMemoryDexClassLoader 差异"
  - "ClassLoader 替换与双亲委派"
  - "so 从私有目录加载与 linker namespace"
  - "加固壳的解密点与内存 dex dump"
  - "Android 10/14 对动态代码的执行限制"
  - "插件化框架的宿主与插件边界"
signals:
  - "smali 中出现 Ldalvik/system/DexClassLoader;-><init> 或 Ldalvik/system/InMemoryDexClassLoader;"
  - "Application 类继承自 StubApplication/ProxyApplication，attachBaseContext 中做反射"
  - "lib/arm64-v8a 下存在 libjiagu.so、libDexHelper.so、libshella-*.so 等壳 so"
  - "APK 的 classes.dex 极小（<100KB）但 assets/ 下有体积异常的 .bin/.dat 文件"
  - "运行时 maps 中出现 /data/data/<pkg>/files/*.dex 或 memfd: 映射"
  - "Logcat 出现 ClassNotFoundException 且堆栈落在自定义 ClassLoader 的 findClass"
  - "assets/ 或 files/ 下存在以 dex\\n035 或 dex\\n039 magic 开头的加密文件"
load_when: "目标 APK 的 dex 明显不完整、存在壳 so、或运行期从网络/资源中加载代码，需要脱壳取真实 dex 并还原插件逻辑时加载本文"
---

# CTF Mobile - Android 动态加载与插件化

> **适用版本**：Android 4.4–16（Dalvik/ART 双运行时边界在 5.0）；重点覆盖 API 26 的 InMemoryDexClassLoader、API 27 的 DelegateLastClassLoader、API 29 的 home 目录执行限制、API 34 的动态加载只读要求；Frida 16.x、frida-dexdump 2.x
> **最后更新**：2026-12-13
> **覆盖**：三类 ClassLoader 的构造与查找顺序、so 加载路径与 namespace 限制、壳的解密点定位与内存 dump、插件化宿主边界、Android 14 动态加载合规
> **参考**：Android DexClassLoader/BaseDexClassLoader 参考文档、AOSP dex-format、Android 14 行为变更、Frida 文档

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

- 看到 `classes.dex` 只有几十 KB 而 APK 体积数 MB → 判定为壳把真实 dex 加密后塞进 `assets/`，需脱壳而不是继续静态分析。
- 看到 Application 类名可疑（`StubApp`、`ProxyApplication`、`AppSafe`）且 `attachBaseContext` 里全是反射 → 判定为壳的入口点，真实 Application 由壳动态加载。
- 看到 `lib/arm64-v8a/` 下有 `libjiagu.so`、`libDexHelper.so`、`libshella-*.so`、`libexec.so` → 判定为商业加固，解密逻辑在 so 里，静态脱壳基本不可行。
- 看到 smali 中出现 `DexClassLoader` 且 `dexPath` 指向 `getFilesDir()` 或 `getCacheDir()` → 判定为「落盘后在加载」，可在文件系统里直接找密文与明文。
- 看到 `InMemoryDexClassLoader` 且参数是 `ByteBuffer` → 判定为纯内存加载，磁盘上不会有 dex，必须内存 dump。
- 看到 `System.load(".../libxxx.so")` 使用绝对路径而非 `loadLibrary` → 判定 so 从私有目录加载，Android 10+ 会被 SELinux 拒绝，需注意是否用了 `memfd`。
- 看到 `classLoader` 被写入 `ActivityThread` 的 `LoadedApk` 字段 → 判定为插件化或壳的 ClassLoader 替换，插件类与宿主类可能同名。
- 看到 `assets/` 下有 `*.plugin`、`*.apk`、`*.jar` 且被 `DexClassLoader` 加载 → 判定为插件化架构，需要同时分析宿主与插件。
- 看到 `resources.arsc` 极小但界面资源正常 → 判定资源也被动态加载/替换，`Resources` 对象被反射改写。
- 看到运行时 `maps` 中出现 `memfd:jit-cache` 或匿名可执行映射 → 判定存在 JIT 或内存 so 加载，磁盘脱壳无效。
- 看到 `ClassNotFoundException: com.xxx.RealApp` 且堆栈在自定义 `findClass` → 判定真实类由自定义 ClassLoader 提供，dump 该 loader 的 `dexElements` 即得明文。
- 看到 `targetSdkVersion=34` 且动态加载报 `SecurityException: Dynamic loading of ... is not allowed` → 判定命中 Android 14 的只读要求，需 `setReadOnly()` 后再加载。

决策分支（每条对应一个可执行动作）：

- dex 在磁盘上（`files/`、`cache/`、`assets/`）→ 先 `adb pull` 取文件，`file` 与 `xxd` 判 magic，再决定解密还是直接 `jadx`。
- dex 只在内存 → `frida-dexdump -U -f <pkg> -d 0x10000` 暴力扫内存，或 hook `defineClass` 按类名 dump。
- 有壳 so → 先 `frida -U -f <pkg> -l hook_dlopen.js` 记录 `dlopen`/`android_dlopen_ext` 的路径与返回值。
- ClassLoader 被替换 → hook `ClassLoader.loadClass` 打印 `loader.toString()`，找到真正持有 dex 的那个实例。
- 资源被替换 → hook `AssetManager.addAssetPath` 拿插件 APK 路径。
- Android 14 拒绝加载 → 先 `File.setReadOnly()` 再构造 `DexClassLoader`，或在 `frida` 里 patch 掉校验。
- 只有 so 逻辑 → 直接上 Ghidra/IDA 反编译 `JNI_OnLoad`，不必执着于 dex。
- 插件化双 APK → 分别 dump 宿主与插件的 ClassLoader，按 `dexElements` 顺序还原合并后的类空间。

按序补测清单（命中即止）：

1. `unzip -l app.apk | sort -k1 -n -r | head -20` 看体积分布，定位异常大文件。
2. `apkanalyzer dex packages app.apk | head -40` 看 dex 里到底有多少类。
3. `strings lib/arm64-v8a/*.so | grep -i -E "dex|decrypt|aes|jiagu"` 判断壳的加密实现。
4. 运行应用后 `adb shell cat /proc/<pid>/maps | grep -E "dex|memfd|\.so"` 看加载来源。
5. `frida -U -f <pkg> -l hook_loader.js` 打印所有 `DexClassLoader` 构造参数。
6. `adb shell ls -lR /data/data/<pkg>/files /data/data/<pkg>/cache` 找落盘产物。
7. 对 dump 出的每个 dex 做 `xxd -l 8` 校验 magic，剔除无效块。

## 核心知识点

### 三类 ClassLoader 的构造与查找顺序

- `PathClassLoader(String dexPath, ClassLoader parent)` 用于已安装应用的 dex，`parent` 一般是 `BootClassLoader`，不可指定 `optimizedDirectory`。
- `DexClassLoader(String dexPath, String optimizedDirectory, String librarySearchPath, ClassLoader parent)` 可加载任意路径的 dex/jar/apk，API 26 起 `optimizedDirectory` 参数被忽略（传 null 即可）。
- `InMemoryDexClassLoader(ByteBuffer dexBuffer, ClassLoader parent)` 于 API 26 引入，直接把内存中的 dex 交给 ART，磁盘上不留痕，是「无文件加载」的首选。
- API 27 增加 `DelegateLastClassLoader`，把双亲委派反转为「先自己后 parent」，用于插件覆盖宿主同名类。
- 查找顺序固定为 `findLoadedClass` → `parent.loadClass` → `findClass`，所以插件里的同名类默认被宿主版本遮蔽。
- `BaseDexClassLoader.findClass` 委托给 `DexPathList`，后者持有 `Element[] dexElements`，每个 `Element` 对应一个 `DexFile`。
- 反射拿 `dexElements` 是脱壳与「热修复」的通用手法：`Field f = BaseDexClassLoader.class.getDeclaredField("pathList")`。
- `Class.forName(name, true, loader)` 会触发静态初始化，dump 时容易触发反调试，建议 `initialize=false`。
- `DexFile.loadDex` 在 API 26 已废弃，线上代码见到基本是老壳。

```java
// 反射读取任意 ClassLoader 持有的 DexFile 路径（脱壳定位第一步）
Class<?> bdc = Class.forName("dalvik.system.BaseDexClassLoader");
Field pathList = bdc.getDeclaredField("pathList");
pathList.setAccessible(true);
Object pl = pathList.get(loader);
Field elements = pl.getClass().getDeclaredField("dexElements");
elements.setAccessible(true);
for (Object e : (Object[]) elements.get(pl)) {
    Field file = e.getClass().getDeclaredField("dexFile");
    file.setAccessible(true);
    Object dex = file.get(e);
    System.out.println(dex); // DexFile 的 path 或内存标识
}
```

### so 加载与 linker namespace

- `System.loadLibrary("foo")` 按 `nativeLibraryDir`、`LD_LIBRARY_PATH`、系统库目录顺序搜索，Android 的 linker 会做 namespace 隔离。
- `System.load("/data/data/<pkg>/files/libfoo.so")` 走 `dlopen` 绝对路径，需要该路径对应用可读且可执行。
- Android 7.0 起 linker namespace 默认只允许访问 `/system/lib*`、`/vendor/lib*` 与应用自己的 `nativeLibraryDir`，私有目录的 so 需 `android_dlopen_ext` 配合。
- Android 10（API 29）起，targetSdk 29+ 的应用不能再执行 home 目录下的文件，`dlopen` 私有目录 so 会失败并返回 `Permission denied`。
- 绕过该限制的两条路：把 so 放进 `nativeLibraryDir`（需 `extractNativeLibs=true`），或用 `memfd_create` + `/proc/self/fd/<fd>` 让 linker 从匿名内存映射加载。
- `android:extractNativeLibs="false"` 时 so 直接从 APK 内 mmap，`nativeLibraryDir` 目录可能为空，此时 `System.loadLibrary` 仍能工作但磁盘上找不到文件。
- `dlopen` 的 `RTLD_NOW` 会在加载时解析全部符号，壳常借此在 `JNI_OnLoad` 之前完成自解密。
- `JNI_OnLoad` 是壳 so 的最常见入口，`RegisterNatives` 之后真实方法才可见。

### 壳的解密点定位

- 商业壳的通用流程：`attachBaseContext` → 读 `assets/` 密文 → 解密到内存或 `files/` → 构造 `DexClassLoader` → 反射替换 `LoadedApk.mClassLoader` → 加载真实 Application。
- 关键 hook 点：`DexClassLoader.<init>`、`BaseDexClassLoader.<init>`、`InMemoryDexClassLoader.<init>`、`DexFile` 的 native `openDexFile`、`ClassLoader.defineClass`。
- `defineClass` 的入参是 `(String name, byte[] b, int off, int len)`，在 ART 上由 `ClassLinker` 调用，hook 它可按类名精确 dump 单个类的字节码。
- 依赖 so 的壳会在 `JNI_OnLoad` 里做反调试（`ptrace` 自检、`/proc/self/status` 的 `TracerPid`、`frida` 端口扫描），需先过反调试再 hook。
- 常见壳 so 命名：`libjiagu.so`（360）、`libDexHelper.so`（腾讯乐固）、`libshella-*.so`（梆梆）、`libexec.so`/`libmobisec.so`（爱加密）。
- 壳可能把 dex 拆成多段存放在 `assets/` 的多个文件中，解密后按偏移拼接，dump 时需合并。
- 二次加壳（壳中壳）表现为 dump 出的 dex 仍然只有几十 KB 且类名全是 `a.a.a`，需要重复 dump。

### 内存 dex dump 的三种粒度

- 全内存扫描：按 `dex\n035`/`dex\n039` magic 遍历可读内存段，`frida-dexdump` 的做法，优点是通用，缺点是会产生大量碎片。
- 按 ClassLoader dump：拿到 `dexElements` 里的 `DexFile`，用其 `getBytes()`（部分版本可用）或 native 指针读取，准确但依赖实现细节。
- 按类 dump：hook `defineClass`，只导出目标类的字节码，适合「只需要一个校验函数」的场景。
- 全内存扫描时必须校验 dex 头部 `file_size`、`header_size`、`endian_tag`（`0x12345678`），否则会把随机数据误判为 dex。
- dump 出的 dex 常缺 `checksum` 与 `signature`，`jadx` 能容忍，但 `dex2jar` 需要先修头。
- ART 的 `vdex`/`oat` 里也含 dex 字节码，`vdexExtractor` 可从 `/data/app/.../oat/arm64/*.vdex` 还原。
- 纯内存加载（`InMemoryDexClassLoader`）时进程退出即消失，必须在应用运行期 dump，不能「先跑一遍再取文件」。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 密文落盘 | `files/`、`cache/` 下有非标准扩展名大文件 | 先 `file`/`xxd`，再静态找解密函数 |
| 纯内存加载 | 磁盘无 dex，`maps` 有匿名可执行段 | `frida-dexdump` 全内存扫描 |
| 壳 so 解密 | `maps` 中壳 so 常驻且 `JNI_OnLoad` 被调 | hook `dlopen` + `defineClass` |
| 插件化 | 存在第二个 APK 被 `addAssetPath` 加载 | 分别 dump 两个 ClassLoader |
| 二次壳 | dump 出的 dex 类名仍为短混淆名 | 对 dump 结果再次 dump |

### 插件化的宿主与插件边界

- 插件化框架（RePlugin、VirtualApp、DroidPlugin、Shadow、Atlas）核心动作一致：替换 `ClassLoader`、替换 `Resources`、hook `Instrumentation`。
- 宿主通过 `AssetManager.addAssetPath(pluginPath)` 把插件 APK 的资源并入，`Resources` 构造函数需反射调用（Android 9+ 的 `Resources` 构造签名变化）。
- 插件里的 `Activity` 不能直接注册在宿主 manifest 中，框架用「占坑 Activity」+ `Instrumentation.newActivity` 替换 `mClassLoader` 实现启动。
- `ActivityThread.mH` 的 `Handler.Callback` 被替换后，可以拦截 `LAUNCH_ACTIVITY` 消息并篡改 `ActivityClientRecord`。
- 插件与宿主的类冲突由 ClassLoader 决定，`DelegateLastClassLoader` 让插件优先，`PathClassLoader` 让宿主优先。
- 插件化应用的 manifest 往往只声明少量组件，真实页面全在插件 APK 中，静态分析宿主收益很低。
- 插件 APK 可能从服务端下发且不落盘，此时只能在 `addAssetPath` 或 `DexClassLoader` 构造点 dump。

### Android 10/14 对动态代码的限制

- Android 10（API 29）起，targetSdk 29+ 应用不能执行 home 目录文件，`Runtime.exec` 与 `dlopen` 都受影响，但 `DexClassLoader` 加载 home 目录的 dex 仍允许。
- Android 14（API 34）起，动态加载的代码文件必须是只读的：加载前需 `File.setReadOnly()`，否则 `DexClassLoader` 构造抛异常。
- 该限制只针对「文件形式」的 dex，`InMemoryDexClassLoader` 不受影响，因此新版壳大量转向内存加载。
- 同时 Android 14 加强了对 `memfd` 可执行映射的检测，`PROT_EXEC` 的匿名映射会被 SELinux 策略审计。
- 合规的替代方案是把 dex 放到 `code_cache/` 并设只读，或直接用 `InMemoryDexClassLoader`。
- 分析时遇到 `SecurityException` 先看 `targetSdkVersion`，再决定是 patch 校验还是改走内存 dump。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（ClassLoader 语义与 dex 文件格式是否仍成立）｜L2 实现/库层（`DexClassLoader`、linker namespace、壳 so 的版本行为）｜L3 工具/环境层（Frida、`frida-dexdump`、jadx、Android 10/14/15 的平台限制）｜L4 题型/出题层（静态读 dex 还是必须动态 dump）；L1 最稳，L3 被 targetSdk 逐版收紧。
- **L1｜三类 ClassLoader 的构造语义**：仍然成立。`DexClassLoader` 的 `optimizedDirectory` 自 API 26 起被忽略、`InMemoryDexClassLoader` 自 API 26 引入、`DelegateLastClassLoader` 自 API 27 引入，这些在 Android 16（API 36）未变；脱壳脚本仍可按 `pathList.dexElements` 反射取 `DexFile`。
- **L1｜dex 格式与 magic 校验**：仍然成立。`dex\n035`/`dex\n039`、`header_size=0x70`、`endian_tag=0x12345678` 在 Android 14/15/16 未变，全内存扫描仍按这两个 magic 起手，扫到后必须核 `file_size` 才不是假块。
- **L2｜Android 14 的动态加载只读要求**：条件可用。API 34（2023-10）起 targetSdk 34 的应用用 `DexClassLoader` 加载文件 dex 必须只读，否则构造即抛异常；`InMemoryDexClassLoader` 不受限，这正是 2024 年后壳集体转内存加载的直接原因。
- **L2｜Android 10 的 home 目录执行限制**：仍然成立。API 29 起 targetSdk 29+ 不能执行 home 目录文件，`System.load("/data/data/<pkg>/files/x.so")` 在 Android 14/15/16 上仍失败；替代是 `nativeLibraryDir`，或 `memfd_create` 加 `/proc/self/fd/<fd>` 让 linker 走匿名映射。
- **L2｜壳 so 与 `JNI_OnLoad` 解密点**：仍然成立。`libjiagu.so`、`libDexHelper.so`、`libshella-*.so` 一类命名与"在 `JNI_OnLoad` 完成自解密"的路径没变；但 2024 年后样本普遍加 ptrace、端口、maps 反调试，先过反调试再 hook 是硬前提。
- **L3｜Frida 与 `frida-dexdump`**：条件可用。Frida 16 到 17（2024–2026）的 Java bridge 与 `Java.enumerateLoadedClasses` 接口基本稳定，`frida-dexdump` 2.x 仍是全内存扫描首选；注入即崩的壳要改名 frida-server 并延迟 attach，别用 `-f` 硬起。
- **L3｜Android 15 的 16 KB page size**：窗口收窄。API 35（2024-10）起出现 16 KB 页设备，按 4 KB 对齐的壳 so 或自编译 so 在这些设备上可能 `dlopen` 失败；2025-11 起 Play 对新提交要求支持 16 KB，dump 出来的 so 也要按此复核。
- **L3｜`jadx` 对 dump 产物的容错**：仍然成立。jadx 1.5.x（2023–2025）仍能读缺 checksum 的 dex，`dex2jar` 不能；dump 后先 `xxd -l 8` 核 magic、再看 `file_size` 与实际大小，决定修头还是重扫。
- **L3｜`memfd` 与匿名可执行映射审计**：窗口收窄。Android 14（API 34）起对 `PROT_EXEC` 匿名映射的审计加强，Android 15/16 的部分厂商内核直接拒绝 `memfd_create` 加 `android_dlopen_ext`；遇到就退回 `nativeLibraryDir` 路线。
- **L4｜题型**：仍然成立且更难。2023–2026 的 mobile 题普遍上商业壳或二次壳，"静态读 dex 直接出 flag"基本绝迹；主流解法是 dump、修头、对单类 hook，纯 `jadx` 打全包的做法已不适用。
- **验证**：`unzip -l app.apk | sort -k1 -nr | head` 看到 `classes.dex` 与 APK 体积严重不匹配，且 `adb shell cat /proc/<pid>/maps | grep -E 'dex|memfd'` 出现 `files/` 或匿名映射，才算本文的"动态加载"前提成立；dump 后用 `xxd -l 8` 确认输出 `6465 780a 3033 35`。

## 攻击链与解题流程

### Step 1 判定是否动态加载及其形态

**目的**：区分「没壳只是混淆」「落盘型壳」「纯内存型壳」「插件化」四种形态，决定后续是静态、dump 还是 hook。

**命令**：

```bash
unzip -l app.apk | sort -k1 -nr | head -15
apkanalyzer dex packages app.apk | head -30
apkanalyzer manifest print app.apk | grep -E "application|targetSdk|extractNativeLibs"
grep -rn "DexClassLoader\|InMemoryDexClassLoader\|System.load\|loadLibrary" src/smali*/ 2>/dev/null | head
```

**失败分支**：`apkanalyzer` 报 dex 损坏说明 dex 头被破坏，改用 `unzip -p app.apk classes.dex | xxd -l 16` 直看；`smali` 目录不存在则先 `apktool d`；manifest 里 `application` 指向的类在 dex 中找不到，基本可确认是壳。

### Step 2 定位解密与加载点

**目的**：找到密文来源、解密函数与最终加载调用，建立「密文 → 明文 dex」的映射。

**命令**：

```bash
frida -U -f com.target -l hook_loader.js --no-pause
# hook_loader.js 内打印 DexClassLoader/InMemoryDexClassLoader 的构造参数与调用栈
adb shell "cat /proc/$(adb shell pidof com.target)/maps" | grep -E "\.so|memfd|dex"
adb shell ls -lR /data/data/com.target/files /data/data/com.target/cache
```

**失败分支**：Frida 注入即崩溃说明有反调试，先 `frida-server` 改名 + 延迟注入，或用 `objection patchapk` 重打包；`maps` 里没有 dex 说明是内存加载，直接进 Step 3；文件系统不可读（非 debuggable）则 `run-as` 或先 `pm dump` 取路径再考虑提权。

### Step 3 dump 明文 dex

**目的**：把运行期的真实字节码取到磁盘，供反编译。

**命令**：

```bash
frida-dexdump -U -f com.target -d 0x10000 -o dump/
# 或 hook defineClass 按类名导出
frida -U -f com.target -l dump_class.js
ls -l dump/ && for f in dump/*.dex; do xxd -l 8 "$f"; done
```

**失败分支**：dump 出来全是碎片（头部 `file_size` 与实际不符）则改用 `vdexExtractor` 从 `/data/app/.../oat/arm64/` 还原；完全扫不到 magic 说明 dex 被逐类解密，需 hook `defineClass`；进程频繁重启则在 `attachBaseContext` 之后立刻 attach，用 `frida -U -n <pkg>` 附加而非 `-f` 启动。

### Step 4 修复并反编译

**目的**：把 dump 产物变成可读源码，重点是找到 flag 校验与密钥派生逻辑。

**命令**：

```bash
for f in dump/*.dex; do jadx -d "out/$(basename $f .dex)" "$f"; done
grep -rn "flag\|check\|verify\|AES\|decrypt" out/ | head -30
# 若 dex 头损坏，先修 checksum/signature
python3 fix_dex_header.py dump/0x1234.dex
```

**失败分支**：`jadx` 报 `Invalid dex magic` 说明块起点偏移错了，用 `xxd -s <off> -l 112` 手工核对 `header_size=0x70`；类名全为 `a/b/c` 且方法体为空则是二次壳，回到 Step 3 对 dump 结果再 dump；代码在 so 中则转 Ghidra 分析 `JNI_OnLoad`。

### Step 5 还原业务逻辑并取 flag

**目的**：把脱壳后的代码与输入输出对上，找到可复现的求解路径。

**命令**：

```bash
grep -rn "System.out\|Log.d\|Toast" out/ | grep -i "flag\|success\|wrong"
frida -U -f com.target -l trace_check.js
# 动态调用校验函数，直接喂输入看返回
```

**失败分支**：校验在 native 层则 hook `RegisterNatives` 找函数地址，用 Frida `NativeFunction` 直接调用；校验依赖服务端则抓包（参见 mitm-capture 篇）；逻辑被 VMP 化则只能动态 trace 指令，退化为「输入 → 观察输出」的黑盒。

## 常见变体与绕过

- **整体加密壳**：`classes.dex` 只剩壳代码，真实 dex 加密在 `assets/`；判据是 `apkanalyzer dex packages` 只列出几十个类且都带壳特征名。
- **落盘型加载**：解密后写入 `files/`/`code_cache/` 再 `DexClassLoader`；判据是 `ls -lR` 出现新增的 `.dex`/`.jar` 且 mtime 为启动时刻。
- **纯内存加载**：`InMemoryDexClassLoader` + `ByteBuffer`；判据是磁盘无 dex、`maps` 有匿名可执行段、`frida-dexdump` 能扫到 magic。
- **网络下发 dex**：启动后从服务端拉取；判据是首次启动无壳特征，联网后才出现新类，抓包可见 `application/octet-stream` 响应体含 `dex\n`。
- **双 ClassLoader 覆盖**：插件与宿主同名类，靠 `DelegateLastClassLoader` 决定优先级；判据是 `loadClass` 返回的 `loader` 与预期不符。
- **so 内存加载**：`memfd_create` 后 `android_dlopen_ext`；判据是 `maps` 出现 `/memfd:xxx (deleted)` 的可执行映射。
- **资源动态替换**：`addAssetPath` 注入插件资源；判据是 `resources.arsc` 很小但界面文案完整，hook 可见 `addAssetPath` 参数。
- **二次壳/壳中壳**：dump 出的 dex 仍为短混淆名；判据是反编译后方法体几乎为空且类数量骤减。
- **VMP 化**：方法体被抽成自定义字节码，解释器在 so 里；判据是 smali 中方法只有 `native` 声明或空实现。
- **JIT/解释执行规避**：关键方法不进 `dexElements`；判据是 hook `defineClass` 拿不到目标类但 `Class.forName` 能成功。
- **反 dump 填充**：内存中伪造大量假 dex 头；判据是 dump 出上百个 `file_size` 相同的碎片，需按 `checksum` 与类数量筛选。

## 工具与脚本模板

- `apktool d -f app.apk -o src`：解包取 manifest、smali、assets，是判断壳类型的第一步。
- `apkanalyzer dex packages app.apk`：统计 dex 中真实类数量，快速识别空壳。
- `jadx -d out app.apk`：直接反编译，壳未脱时用于读壳的分发逻辑。
- `frida-dexdump -U -f <pkg> -d 0x10000 -o dump/`：全内存扫描 dex magic 并导出。
- `frida -U -f <pkg> -l hook.js --no-pause`：注入 hook 脚本，打印 ClassLoader 与 dlopen 调用。
- `objection -g <pkg> explore` 后 `memory search --string "dex\n035"`：手工确认内存中 dex 存在。
- `vdexExtractor -i <file.vdex> -o out/ --deps`：从 ART 的 vdex 还原 dex，绕过内存扫描。
- `oatdump --oat-file=<file.oat> --output=out.txt`：查看 oat 中的类与方法表，定位真实实现。
- `dexdump -d dump/classes.dex`：不依赖 jadx 的指令级查看，用于核对方法体是否被抽空。
- `ghidra` / `ida` 打开 `libjiagu.so`：分析 `JNI_OnLoad` 与解密函数，确定密文布局。
- `unidbg`：在 PC 上模拟执行 so 的 `JNI_OnLoad` 与解密函数，免真机。
- `LIEF`（python）：解析 so 的 segment 与导出表，定位 `android_dlopen_ext` 引用。
- `strings -a lib/arm64-v8a/*.so | grep -i -E "aes|decrypt|dex"`：壳 so 的快速指纹。
- `adb shell cat /proc/<pid>/maps`：确认 dex/so 的真实加载来源（文件、memfd、匿名段）。

最小可用脚本：枚举进程内所有 ClassLoader 并打印其 dexElements 对应的 DexFile 路径。

```javascript
// 依赖: frida（frida -U -f <pkg> -l enum_loaders.js）
Java.perform(function () {
  var BaseDex = Java.use("dalvik.system.BaseDexClassLoader");
  var DexFile = Java.use("dalvik.system.DexFile");
  var seen = {};

  function dumpLoader(loader) {
    if (!loader || seen[loader.toString()]) return;
    seen[loader.toString()] = true;
    try {
      var pathList = Java.cast(loader, BaseDex).pathList.value;
      var elements = pathList.dexElements.value;
      for (var i = 0; i < elements.length; i++) {
        var e = elements[i];
        var df = e.dexFile.value;
        if (df === null) continue;
        var name = df.getName ? df.getName() : df.toString();
        console.log("[loader] " + loader + "\n  dex: " + name);
      }
    } catch (err) {
      console.log("[!] " + loader + " -> " + err);
    }
  }

  // 从已加载类反查所有 ClassLoader
  Java.enumerateLoadedClasses({
    onMatch: function (name) {
      try {
        var c = Java.use(name).class;
        dumpLoader(c.getClassLoader());
      } catch (e) {}
    },
    onComplete: function () { console.log("[*] done, loaders=" + Object.keys(seen).length); }
  });
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `apkanalyzer` 看不到真实类 | dex 被整体加密，只留壳 | 转动态 dump，不要继续静态猜 |
| Frida 一附加进程就退出 | 壳 so 做了 `ptrace`/端口/`maps` 反调试 | 改名 frida-server、延迟注入、先过反调试 |
| dump 出的 dex 无法反编译 | 内存块起点偏移错或头部被改 | 按 `header_size=0x70` 与 `endian_tag=0x12345678` 校验 |
| `DexClassLoader` 抛 `SecurityException` | targetSdk 34 的动态加载只读要求 | 加载前 `File.setReadOnly()` 或用内存加载 |
| `System.load` 私有目录失败 | Android 10+ home 目录不可执行 | 放 `nativeLibraryDir` 或用 `memfd` |
| 插件类找不到 | 双亲委派让宿主版本遮蔽 | 用 `DelegateLastClassLoader` 或反射调整顺序 |
| dump 到大量假 dex | 内存中有刻意填充的假头 | 按 `file_size` 与 cls 数量交叉过滤 |
| 脱壳后逻辑仍不可读 | 二次壳或 VMP | 对 dump 结果再 dump，或转 native 分析 |

验证清单（每条都可证伪）：

- 验证：`xxd -l 8 dump/x.dex` 输出 `6465 780a 3033 35` 且 `file_size` 字段与实际文件大小一致，才算拿到完整 dex。
- 验证：`jadx` 反编译后目标类的方法体非空（有实际指令），才算不是二次壳产物。
- 验证：hook `DexClassLoader.<init>` 打印的 `dexPath` 在文件系统中真实存在且 `mtime` 为应用启动时间，才算落盘型加载。
- 验证：`maps` 中目标 so 的路径与 `System.load` 实参一致，才算加载来源判断正确。
- 验证：用 dump 出的代码重新实现校验函数，对同一输入得到与真机一致的输出，才算逻辑还原成功。
- 验证：删掉壳 so 后应用无法启动、恢复后正常，才算确认壳的核心作用点。

## 进阶方向

- 对同一 APK 在 API 28/30/34 三档设备上分别执行 `DexClassLoader`，量化 home 目录执行限制与只读要求的具体报错差异。
- 研究 `memfd_create` + `android_dlopen_ext` 的完整链路，验证 `maps` 中 `/memfd:` 条目与 `JNI_OnLoad` 执行时序的关系。
- 用 `unidbg` 在 PC 上跑壳 so 的解密函数，构造「不依赖真机」的静态脱壳流水线，并对比与内存 dump 的产物差异。
- 分析 `DelegateLastClassLoader` 下同名类的解析结果，验证插件覆盖宿主的确切条件（是否要求宿主类未被提前加载）。
- 研究 Android 14 对动态加载只读要求的实现位置（ART 还是 framework），构造 patch 点绕过并评估稳定性。
- 对比 `vdexExtractor` 与全内存扫描在「纯内存加载」场景下的覆盖率，给出适用边界。
- 研究 `Resources` 替换在 Android 9+ 的构造签名变化，构造可在新系统上工作的插件资源注入 PoC。

## 参考来源

- Android Developers, DexClassLoader: https://developer.android.com/reference/dalvik/system/DexClassLoader （访问于 2026-12-13）
- Android Developers, InMemoryDexClassLoader: https://developer.android.com/reference/dalvik/system/InMemoryDexClassLoader （访问于 2026-12-13）
- Android Developers, BaseDexClassLoader: https://developer.android.com/reference/dalvik/system/BaseDexClassLoader （访问于 2026-12-13）
- Android Developers, Android 14 behavior changes: https://developer.android.com/about/versions/14/behavior-changes-14 （访问于 2026-12-13）
- AOSP, Dex format: https://source.android.com/docs/core/runtime/dex-format （访问于 2026-12-13）
- Java Platform SE, ClassLoader: https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/lang/ClassLoader.html （访问于 2026-12-13）
- Frida JavaScript API: https://frida.re/docs/javascript-api/ （访问于 2026-12-13）
- Frida: https://github.com/frida/frida （访问于 2026-12-13）
- LIEF: https://github.com/lief-project/LIEF （访问于 2026-12-13）
