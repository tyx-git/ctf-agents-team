---
title: "CTF Reverse - Android 原生层：JNI 注册与 .so 逆向"
categories: ["reverse"]
topics:
  - "JNI 静态注册与动态 RegisterNatives"
  - "System.loadLibrary 与 so 加载链"
  - "JNIEnv 函数表与参数传递 ABI"
  - "字符串与常量在 native 层的还原"
  - "Frida/IDA 对 so 的动静结合"
signals:
  - "APK 内有 lib/*/*.so，或反编译只看到 native 方法"
  - "字符串出现 JNI_OnLoad / RegisterNatives / Java_ 前缀"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Android 原生层：JNI 注册与 .so 逆向

> **适用版本**：Android NDK r21–r27、Android 8.0–15、Frida 16.x、IDA Pro 8.x/9.x
> **最后更新**：2026-12-10
> **覆盖**：JNI 静态/动态注册、so 加载链、JNIEnv 函数表与 ABI、native 字符串还原、Frida 与 IDA 动静结合
> **参考**：JNI Specification、Android NDK 文档、Frida 文档、IDA 手册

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

**信号：Java 层方法全被声明为 `native`，方法体消失。**
jadx 打开后大量 `public static native` 声明、类名高度混淆但修饰符保留。先数 `lib/` 下有几个 ABI 目录，优先分析 `arm64-v8a`，其余多半是同逻辑的兼容副本，只在需要交叉验证时看。

**信号：`lib/` 下出现非标准命名的 so。**
正常工程只有 `libfoo.so`，出现 `libcore.so`、`libjnihelper.so`、文件名带时间戳或单字母时，大概率是自研保护层。对每个 so 跑 `readelf -d` 看 `NEEDED`，一张加载依赖图就能分出"入口 so"与"被加载 so"。

**信号：字符串表命中 `JNI_OnLoad` / `RegisterNatives` / `Java_`。**
`strings -a libfoo.so | grep -E 'JNI_OnLoad|RegisterNatives|^Java_'` 一击定路线：有 `Java_` 导出走静态注册，有 `RegisterNatives` 走动态注册，两者并存说明做了双份入口，任选其一即可拿到算法。

**信号：`System.loadLibrary` 的参数是密文或拼接串。**
Java 层看不到明文库名，但 `Runtime.loadLibrary0(Class, String, ClassLoader)` 运行期一定收到明文。直接 hook 这个方法比静态解字符串快一个数量级，且不受字符串混淆强度影响。

**判读：so 的 `.text` 区段 entropy 接近 7.9。**
`readelf -S` 后算熵，正常代码 5.5–6.5；接近上限说明整段加密，入口在 `.init_array` 的解密 stub 里。静态分析到此为止，必须动态 dump 解密后的内存镜像再喂 IDA。

**判读：进程能跑但 `maps` 里出现 `frida` 或 `gum-` 字样。**
说明反调试只查端口/进程名而没查 maps，属于弱检测，Frida 改个端口名即可通过；若注入后目标秒退，则是强检测（`ptrace` 反调或 inotify），必须先过反调再谈分析。

## 核心知识点

### 1. 加载与注册：从 loadLibrary 到 JNI_OnLoad

`System.loadLibrary("foo")` 在 Java 层只是拼出 `libfoo.so`，真正落地要经过 `Runtime.loadLibrary0` → `ClassLoader.findLibrary` → `nativeLoad` → `dlopen`。这条链给了两个可利用点：库名可被 hook 改写以观察真实加载路径，`dlopen` 的返回句柄可用于枚举 so 基址。

so 被 `dlopen` 之后，linker 会调用 `JNI_OnLoad(JavaVM *vm, void *reserved)`。这是 native 层第一个可控回调，绝大多数加固、反调试与延迟注册都塞在这里，也是 Frida `Interceptor.attach` 的首选地址。

注册方式只有两种：

- **静态注册**：函数以 `Java_<包名>_<类名>_<方法名>` 导出，包名的 `.` 转成 `_`，名字里原有的 `_` 转义成 `_1`。例如 `com.ctf.Native.checkFlag` 对应 `Java_com_ctf_Native_checkFlag`；带下划线的方法名 `check_flag` 会变成 `Java_com_ctf_Native_check_1flag`。
- **动态注册**：`JNI_OnLoad` 里构造 `JNINativeMethod` 数组，调用 `env->RegisterNatives(clazz, methods, n)`。数组元素是 `{const char *name; const char *signature; void *fnPtr;}` 三元组，连续排布，`arm64` 上每项 24 字节（三个 8 字节指针），遍历时按 `i * 24` 取址。

静态注册还有一个便利：导出表活着时，`nm -D --defined-only libfoo.so | grep ' T Java_'` 一次就能列出全部入口，是 Triage 阶段最快的清单来源，连 IDA 都不用开。反过来，这条命令只给出零星几个 `Java_`，说明绝大部分逻辑藏在动态注册里。

静态注册的优点是导出表可见、`nm -D` 一眼看全；缺点是方法名泄漏语义。动态注册反过来：导出表干净，但 `RegisterNatives` 的调用点与方法表就是全部答案，拿到它等于拿到"方法名 → 签名 → 函数地址"的完整映射。

实战里优先找动态注册：定位一处 `RegisterNatives` 能一次拿到几十个方法，比逐个追 `Java_` 导出省时得多。

`JNI_OnLoad` 必须以 `JNI_VERSION_1_6`（`0x10006`）一类的版本号返回，返回 `0` 或负数会让 `dlopen` 直接失败并抛 `UnsatisfiedLinkError`。所以逆向时看到函数尾部是 `mov w0, #0x10006; ret`，基本可以立刻确认这就是 `JNI_OnLoad`，哪怕符号已经被 strip。

另两条加载入口值得一起记：`System.load("/data/local/tmp/libx.so")` 走绝对路径，常见于二次加载与热修复；`android_dlopen_ext` 带 `ANDROID_DLEXT_USE_LIBRARY_FD` 时直接从文件描述符加载，常见于内存加载型壳。把 `dlopen`、`android_dlopen_ext`、`System.load` 三个点都 hook 上，绝大多数加载场景就跑不掉了。

### 2. 签名：JNINativeMethod 的 signature 是类型说明书

方法表第二项 `signature` 是标准 JVM 描述符，语法与 Java 反射的描述符完全一致：`(参数列表)返回值`。读懂它就能在 IDA 里给 `fnPtr` 建出正确原型，把一堆 `__int64 a3` 变成 `jbyteArray input`，伪代码可读性直接翻倍。

| 描述符 | 对应 Java 类型 | 取值方式 |
| --- | --- | --- |
| `I` `J` `Z` `B` `C` `S` `F` `D` | 基本类型（int/long/boolean/byte/char/short/float/double） | 按 AAPCS64 直传，无需再解释 |
| `Ljava/lang/String;` | String | 不透明 `jstring`，须 `GetStringUTFChars` 取 UTF-8 |
| `[B` `[I` `[J` | byte[]/int[]/long[] | 须 `GetByteArrayElements` + `GetArrayLength` |
| `Lcom/ctf/Foo;` | 自定义对象 | 只能 `GetObjectClass` + `GetMethodID` 逐层下钻 |

典型签名 `(ILjava/lang/String;[B)Z` 表示"int + String + byte[] 入参，boolean 返回"，对应 native 原型 `jboolean f(JNIEnv*, jclass, jint, jstring, jbyteArray)`：数一下括号里的项就知道后面跟着几个寄存器参数，看返回值就知道该读 `w0` 还是 `x0`。

第二个强锚点是字符串常量。`FindClass("com/ctf/Foo")` 给出被注册类名，`GetMethodID(clazz, "decrypt", "([B)[B")` 直接给出挂钩的 Java 方法名与签名，`GetStaticFieldID` 给出字段名。这些串通常不能被加密（加密了也要在调用前解密），因此在 IDA 字符串窗口里搜 `Ljava/`、`([B)`、`(I` 这类描述符碎片，往往比搜业务关键字命中率高。

锚点若还不够用，退一步拿 `GetMethodID` 的字符串对做替代：每个被 hook 的 Java 方法在 native 里至少要过一次 `GetMethodID` 或 `GetStaticMethodID`，把这类调用点全列出来，等价于拿到一份 Java 与 native 的交叉引用表，按它倒查 `fnPtr` 也很快。

### 3. ABI 与调用：JNIEnv 是函数表指针的指针

`JNIEnv*` 在 C 里就是 `const JNINativeInterface *`，在 C++ 里是 `struct JNIEnv { const JNINativeInterface *functions; }`。两种视角等价于同一件事：`env` 指向一块内存，这块内存的**第一个指针**指向真正的函数表。所以 `env->GetStringUTFChars(...)` 编出来是"取 `[x0]`，再加槽位偏移，再间接调用"的双重解引用。

`JNINativeInterface` 的槽位顺序由 `jni.h` 固定：前四个是保留槽 `reserved0..3`，之后才是 `GetVersion`、`DefineClass`、`FindClass`……不同 NDK 版本的槽位总数有增减，但前缀顺序不变，所以拿到本地 `jni.h` 就能给 IDA 导入一份完整结构体。

因此反汇编里看到 `(**a1 + 0x30)` 就是 `FindClass`，`(**a1 + 0x6a8)` 一类的就是 `RegisterNatives`（前面四个保留槽使偏移整体后移）。具体数值随 NDK 变化，别背数字，数槽位或用结构体导入来确定。

参数传递遵循 AAPCS64：

- `x0` = `JNIEnv*`；`x1` = `jclass`（静态注册/静态方法）或 `jobject`（实例方法）
- 之后按声明顺序 `x2, x3, x4, x5, x6, x7`，第 9 个及以后走栈
- `jlong`/`jdouble` 各占一个 64 位寄存器，但仍按单槽推进
- 返回值：`jboolean`/`jint` 在 `w0`，`jobject`/`jstring` 在 `x0`

`jstring`、`jarray` 都是不透明句柄，里面不是 C 字符串。读内容必须走 API：`GetStringUTFChars`（返回 `const char*`，modified UTF-8）、`GetStringChars`（返回 `const jchar*`，UTF-16）、`GetByteArrayElements` + `GetArrayLength`。Frida 里更省事的写法是 `Java.vm.getEnv().getStringUtfChars(p, null).readUtf8String()`。

`armeabi-v7a` 上另有两个坑要记住：`R_ARM_THM_CALL` 使函数指针最低位带 Thumb 标志，hook 前要 `& ~1` 再去比较；`jboolean` 只占一字节，返回值只保证低 8 位有效，把 `r0` 整个读进来会带进脏高位导致判断恒真。

### 4. 常见混淆：注册点藏起来，表本身也被动过

`RegisterNatives` 很少老实写在 `JNI_OnLoad` 里。常见藏法有四类：

1. **放进 `.init_array`**：构造函数在 `dlopen` 返回前就执行，早于 `JNI_OnLoad`。IDA 里打开 `.init_array` 段的函数指针数组，逐个跟进去即可。
2. **延迟到首次调用**：Java 先调一个无害 native 方法，里面顺手完成注册，制造"注册发生在业务函数里"的错觉，只盯 `JNI_OnLoad` 会漏。
3. **只做反调、注册交给子线程**：`JNI_OnLoad` 里 `pthread_create` 起线程慢慢注册，静态调用图上看不到边。
4. **方法表加密**：`.data` 里的 `JNINativeMethod` 数组是密文，使用前异或/减常数还原；`fnPtr` 也可能是相对偏移，需要加 so 基址。

反调试同样集中在 `JNI_OnLoad`，典型组合是：

- `ptrace(PTRACE_TRACEME, 0, 0, 0)` 反调，返回值非 0 就退出；对策是 hook `ptrace` 直接返回 0
- 扫 `/proc/self/maps` 找 `frida`、`gum`、`xposed`、`magisk` 字样
- 扫 `/proc/self/task/*/status` 的 `TracerPid` 字段是否非 0
- 探测 `27042`/`27043` 是否在 listen
- `inotify` 监控自身 so 文件是否被外部读取

对抗的总原则是"先让目标跑起来再谈分析"：`frida -U -f pkg --no-pause -l hook.js` 让脚本在 `JNI_OnLoad` 之前就位；若反调发生在更早的 `DT_INIT`，改用 `lldb-server` 断在 `dlopen` 内部、直接跳过检测分支。

### 5. 动静结合：IDA 看骨架，Frida 拿真值

纯静态只能看到"注册了什么"，看不到"注册时的实际参数"——类名、方法表地址很多是运行期算出来的，被混淆后静态根本串不起来；纯动态能拿到真值，但容易在平坦化代码里迷路。所以标准姿势是两边互补：**静态侧**用 IDA 的 `AArch64` 处理器加载 so，`Options → Compiler` 选 GCC，导入由本地 `jni.h` 生成的 `JNINativeInterface` 结构体，把 `JNI_OnLoad` 首参声明为 `JNIEnv*`，之后所有 `(**a1 + off)` 都会自动变成 `(*env)->XxxMethod`，交叉引用可读性立刻不同。

**动态侧**：直接 hook `RegisterNatives`，把方法表整张打出来，再对每个 `fnPtr` 下 `Interceptor.attach` 看参数：

```javascript
var m = Process.getModuleByName("libfoo.so");
Interceptor.attach(m.base.add(0x1a2c), function () {   // RegisterNatives 调用点
  var table = this.context.x2, n = this.context.x3.toInt32();
  for (var i = 0; i < n; i++) {
    var e = table.add(i * 24);
    console.log(e.readPointer().readCString(),      // name
                e.add(8).readPointer().readCString(), // signature
                e.add(16).readPointer().sub(m.base));  // fnPtr 的 RVA
  }
});
```

`frida-trace -U -f pkg -i "Java_*" -i "RegisterNatives" -i "JNI_OnLoad"` 能一次覆盖全部入口，适合在还不清楚走哪条路线时先跑一遍。不想动 Frida 时，替代方案是 `lldb` 断在 `JNI_OnLoad` 读 `x1`（`reserved` 常被用作结构体指针）与 `x0` 的 `JavaVM*`，再手工遍历注册表。

### 6. 还原路线：从注册表倒推整个算法

拿到"方法名 → 签名 → 函数地址"的映射后，按下面的顺序还原，不要一上来就啃伪代码：

1. **定边界**：对每个 `fnPtr` 在 IDA 里按 `p` 建函数。被注册的函数通常只有注册表一处引用，边界干净，容易确认起止。
2. **补原型**：按 signature 把 `jstring`/`jbyteArray`/`jint` 填进原型，让伪代码自己把参数语义标出来。
3. **抓字符串**：`strings -a` 抓 ASCII，`strings -e l` 抓 UTF-16LE（Java 常量池里的中文与长串常以 UTF-16 形态落到 native），两路都跑再取并集。
4. **找比较点**：常见模式是"输入变换后与 `.rodata` 里的常量数组 `memcmp`"。定位 `memcmp`/手写逐字节比较循环，反推变换方向。
5. **批量解常量**：对解密函数用 IDA `Emulating` 或 Frida `NativeFunction` 调到原函数上，一次性解出整张表，别手工逐个推。
6. **正向验证**：把解出的明文代回算法正向算一遍，与 `memcmp` 的常量逐字节对齐；不一致说明还差一层索引置换或字节序处理。
7. **交叉取数**：同一份输入在 Frida 里打一轮中间值、在 IDA 里断点读一轮，两边对齐后再动笔写脚本；只信一边等于把误读直接固化进脚本。
8. **固化成可复现脚本**：常量表、变换序列、边界条件全部写进一个独立脚本，输入密文即可反解；复现失败时优先怀疑字节序，其次才是算法方向搞反。

还原顺序上有个经验：先把 `JNI_OnLoad` → `RegisterNatives` → `fnPtr` 这条链跑通，再回头啃算法。链条断掉时（例如方法表是密文）优先修链条，别硬读被混淆过的伪代码——那部分信息量最低、误导性最高。

## 攻击链与解题流程

### Step 1：摸清加载链，确认 native 入口
**目的**：判断静态注册还是动态注册，把分析面收缩到一两个 so。
**命令**：`unzip -o app.apk 'lib/*' -d out && for f in out/lib/arm64-v8a/*.so; do echo "== $f"; readelf -d "$f" | grep NEEDED; nm -D "$f" | grep -E 'JNI_OnLoad|Java_'; done`
**失败分支**：`nm -D` 无输出说明 so 被 strip 且无导出 `Java_` 符号，转 `RegisterNatives` 路线，用 `strings` 搜方法名回 IDA 找引用。

### Step 2：定位注册点
**目的**：找到 `RegisterNatives` 的调用指令或 `JNI_OnLoad` 本体。
**命令**：IDA 里搜对 `JNINativeInterface` 槽位的间接调用（形如 `BLR Xn` 且 `Xn = [(*env)+0x6a8]`）；Frida 侧先跑 `frida-trace -U -f <pkg> -i "RegisterNatives"`。
**失败分支**：找不到调用，多半是仅在特定条件下注册（校验了 `Build.TAGS`、设备指纹或签名），hook 条件函数强制返回真值再观察。

### Step 3：打印方法表
**目的**：拿到 `name`/`signature`/`fnPtr` 三元组完整清单与调用约定。
**命令**：用第 5 节的 Interceptor 脚本在 `onEnter` 里按 `i*24` 遍历；无 Frida 时直接读 IDA 里 `.data` 上的那张表。
**失败分支**：表为密文时先 dump 原始 `24*n` 字节再找解密函数；`fnPtr` 落在模块区间外说明是运行期 `mmap` 出来的，用 `Process.enumerateRanges('r-x')` 定位。

### Step 4：按签名还原并解常量
**目的**：把 native 算法翻成可独立复现的脚本。
**命令**：IDA 补原型读伪代码；常量表用 emulate 或 Frida 调原函数批量解，落成 `bytes` 后交给本地脚本复算。
**失败分支**：伪代码大量不可达跳转即控制流平坦化，先上 D810/gooMBA 去混淆，或改用 Unicorn 只模拟关键片段。

### Step 5：正向验证与提交
**目的**：确认算法对任意输入成立，而不是只对样例成立。
**命令**：用还原出的算法对 flag 明文正向计算，与 `memcmp` 常量逐字节比对；再自造两三个输入验证长度与填充逻辑。
**失败分支**：只有样例对得上说明常量里混了运行期随机量（时间、设备 ID、随机盐），回 Step 3 查是否有 `GetStaticFieldID` 读到的动态值参与运算。

## 常见变体与绕过

1. **变体：`JNI_OnLoad` 里直接 `exit(0)` 或 `abort()`**
   特征：`dlopen` 未返回进程就消失、`logcat` 无 Java 异常。应对：hook `exit`/`_exit`/`abort` 并打调用栈，定位检测函数后强制改返回值。
2. **变体：静态注册但导出表被抹掉**
   特征：`.dynsym` 里没有任何 `Java_`，然而代码里存在方法名字符串。应对：从 `.rodata` 的方法名反查 `RegisterNatives`，或按 `JNI_OnLoad` 的调用图往下走。
3. **变体：方法表项数 `n` 与实际有效项不符**
   特征：按 `i < n` 遍历会读到野指针或空 `name`。应对：以"`name` 指针可读且非空"为终止条件，不迷信 `n`。
4. **变体：`fnPtr` 存的是 RVA 而非绝对地址**
   特征：指针值小得可疑（如 `0x5a10`）。应对：判断是否落在 `[base, base+size)` 内，不在就加 `lib.base` 再验证。
5. **变体：so 整体加密，静态看不到任何代码**
   特征：`.text` 熵接近 7.9、入口只有一段 stub。应对：在 `JNI_OnLoad` 首行下断，Frida `Memory.readByteArray` dump 解密后的 `.text` 再喂 IDA。
6. **变体：多层 so 嵌套加载**
   特征：外层 so 只做 `dlopen` 与转发。应对：hook `dlopen`/`android_dlopen_ext` 打印路径与返回值，按加载顺序 dump，内层先于外层。
7. **变体：关键字符串在 native 层被拆片拼接**
   特征：`.rodata` 里只有零散片段，栈上才成形。应对：搜 `GetStringUTFChars` 调用点，Frida 里逐次 `readCString` 按序拼接，比静态还原栈拼装快得多。
8. **变体：校验发生在 Frida 注入之前**
   特征：`--no-pause` 也来不及。应对：spawn 模式注入（发生在 zygote fork 之后），仍不够则改用内核态/模块级方案预置 hook。

## 工具与脚本模板

- **静态侧：拆包、定位、读结构**
    - jadx / jadx-gui：读 Java 层与 `native` 声明，`--show-bad-code` 应对混淆后反编译失败
    - IDA Pro 8.x/9.x：`AArch64` 处理器模块 + 由 `jni.h` 导入 `JNINativeInterface` 结构体
    - Ghidra 11：Android 处理器模块与脚本化反编译，适合批量处理多个 so
    - D810 / gooMBA / ollvm-deobfuscator：处理控制流平坦化与 MBA 混淆
    - `readelf -dS`、`nm -D`、`objdump -d`、`strings -a` / `strings -e l`：段信息、导出表、UTF-16 常量
- **动态侧：注入、打印、dump**
    - Frida 16.x：spawn 模式 `frida -U -f <pkg> --no-pause -l hook.js`，保证早于 `JNI_OnLoad`
    - `frida-trace -U -f <pkg> -i "Java_*" -i "RegisterNatives"`：一次覆盖全部入口
    - `Process.getModuleByName` + `readByteArray`：按 base/size dump 解密后的镜像
    - `lldb-server` / `gdb-multiarch` + `android_server`：断 `JNI_OnLoad` 与 `dlopen`，读寄存器取方法表
- **辅助与判读**
    - Unicorn Engine：跑 `arm64` 片段绕过反调，IDA `Emulating` 插件批量解常量
    - apkid / packerid / DetectItEasy：识别加固厂商与壳类型，决定先脱壳还是先动态
    - `netstat -tlnp | grep 2704`：确认 `frida-server` 端口干扰已消除

dump 解密后镜像的最小骨架：

```javascript
var m = Process.getModuleByName("libfoo.so");
var buf = m.base.readByteArray(m.size);
var f = new File("/data/local/tmp/libfoo.dump", "wb");
f.write(buf); f.flush(); f.close();
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `nm -D` 看不到任何 `Java_` 符号 | so 被 strip 且走动态注册 | 转搜 `RegisterNatives` 调用点与 `.data` 方法表 |
| 反汇编里全是 `(**a1 + off)` 无法阅读 | 未导入 `JNINativeInterface` 结构体 | 用本地 `jni.h` 生成结构体并把首参设为 `JNIEnv*` |
| 把 `jstring` 当 `char*` 读全是乱码 | 句柄不是 C 字符串，只是不透明指针 | 改走 `GetStringUTFChars` 或 Frida `getStringUtfChars` |
| 遍历方法表越界读到野指针 | `n` 不可信或表被部分加密 | 以 `name` 可读且非空为终止条件，先 dump 原始字节 |
| Frida 脚本一 spawn 就崩 | 检测在 `JNI_OnLoad` 内、早于注入 | 用 `--no-pause` spawn 模式，或 lldb 断点跳过检测 |
| 还原的算法只对样例成立 | 常量里混入运行期随机量 | 检查 `GetStaticFieldID` 读到的动态值是否参与运算 |

- **验证要点 1**：dump 出的 `.text` 应能反汇编出合法 `AArch64` 指令；出现成片 `udf #0` 说明 dump 太早或解密未完成。
- **验证要点 2**：对 `fnPtr` 下断，多次 Java 调用中 `x0` 若变化，说明存在多线程或多个 `JavaVM`，需分别取 `JNIEnv`。
- **验证要点 3**：正向复算的中间值与断点读到的寄存器值至少逐字节对齐一个分组，否则是字节序或补位问题。
- **验证要点 4**：`strings -a` 与 `strings -e l` 的结果取交集，交集外的串多为误报，别据此编造算法。
- **验证要点 5**：换 `armeabi-v7a` 复跑一遍，只在 `arm64` 成立的结论大概率是寄存器使用差异导致的误判。

## 进阶方向

1. **自定义字节码 VMP**
   关键算法编译成私有指令集，native 只留解释器。入手点是 dispatch 循环（跳转表或二分比较），先还原 opcode 语义再写反汇编器。
2. **OLLVM 控制流平坦化**
   分发器 + 状态变量结构，先上 D810 做 unflatten，再做 MBA 化简，伪代码可读性会有量级提升。
3. **ARM64 PAC/BTI**
   新版 NDK 默认开启指针认证，`fnPtr` 可能带 PAC 签名，间接调用处出现 `blraa`/`autia`，dump 后需修正或绕过验证。
4. **JNI 局部引用表耗尽**
   默认上限 512 项，`NewLocalRef` 与 `DeleteLocalRef` 不平衡会被构造输入打爆，是 native 层内存破坏类题目的入口。
5. **`ArtMethod` 级替换**
   直接改 `entry_point_from_quick_compiled_code` 实现无痕 hook，可绕过多数 Frida 检测，也用于还原加固后的真实调用。
6. **so 自校验与反 dump**
   `.text` 的 CRC/哈希与内置值比对，改动即失效；对策是在校验函数返回处强制返回 0，或在校验前完成 dump。
7. **多进程与 zygote 注入**
   校验跑在 `:remote` 独立进程时需 `frida -U -f <pkg>:remote`，或 hook `fork` 后跟到子进程再加载脚本。
8. **Unicorn 全片段模拟**
   把 `JNI_OnLoad` 到 `RegisterNatives` 之间的指令连同依赖内存搬进 Unicorn，可绕反调并直接拿到解密后的方法表。

## 参考来源

- JNI Specification（Oracle/OpenJDK 官方规范，`jni.h` 与 `JNINativeInterface` 槽位定义的唯一权威）
- Android NDK 官方文档（`<jni.h>` 使用、ABI 指南、`RegisterNatives` 与 `JNI_OnLoad` 说明）
- Android Runtime 源码中的 `java_vm_ext.cc` 与 `jni_internal.cc`（`RegisterNatives` 的真实实现与校验逻辑）
- Frida 官方文档（`Java.perform`、`Interceptor`、`frida-trace`、`Process.getModuleByName` 用法）
- IDA Pro 官方手册（`AArch64` 处理器模块、结构体导入与 `Emulating` 插件）
- 《Android 软件安全权威指南》（丰生强等，native 逆向与加固对抗章节）
