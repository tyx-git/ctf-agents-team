---
title: "CTF Reverse - 移动端动态分析：Frida/Objection 与运行时插桩"
categories: ["reverse"]
topics:
  - "注入通道（frida-server / gadget / ptrace spawn）与反调试对抗"
  - "Java 层 hook（Java.perform/overload/implementation）与 native 层 Interceptor"
  - "Objection 常用动作与 iOS/Android 差异"
  - "SSL Pinning 与 root 检测绕过"
  - "内存搜索与 dump（Memory.scan / dump 已解密 dex）；Frida 脚本工程化与在 CTF 中的最小可用套路"
signals:
  - "libmsaoaidsec.so 或 libfrida-gadget.so 出现在 /proc/self/maps 的映射列表里"
  - "应用启动即闪退，logcat 或 dmesg 出现 ptrace: Operation not permitted"
  - "存在 /data/local/tmp/frida-server，或 27042 端口处于监听状态"
  - "assets 里有 libjiagu.so 等加固特征，classes.dex 不足 1 KB 且搜不到 64 65 78 0a 魔数"
  - "logcat 报 SSLHandshakeException，且 Java 层找不到自定义 TrustManager"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 移动端动态分析：Frida/Objection 与运行时插桩

> **适用版本**：Android 8–15（API 26–35）、iOS 14–18，Frida 16.5.x 与 17.x，objection 1.11.x，jadx 1.5.x
> **最后更新**：2026-12-10
> **覆盖**：frida-server 与 gadget 注入、Java 层与 native 层 hook、Objection 常用动作、SSL Pinning 与 root 检测绕过、内存搜索与 dex dump、CTF 最小可用套路
> **参考**：Frida 官方文档、objection 项目仓库、OWASP MASTG、jadx 与 frida-dexdump

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

移动端题的第一步不是读代码，而是确认"能不能把代码跑起来并插进去"。动态工具的失败几乎都能归到下面几类信号，先对号再动手。

**信号：attach 即重启。** `frida-ps -Uai` 能看到包名，但 `frida -U -f 包名` 一挂上应用就退出，说明启动路径埋了反调试，先查 `ptrace(PTRACE_TRACEME)` 与 `/proc/self/status` 里的 `TracerPid`。

**信号：tracer 打架。** logcat 出现 `Fatal signal 5 (SIGTRAP)` 或 `ptrace: Operation not permitted`，一个进程同时只能有一个 tracer，先拆掉目标自己那一路再注入。

**信号：只有 gadget 能连。** `frida -U -n Gadget` 通、`frida-ps -U` 却列不出应用，因为 gadget 只在自己进程里监听，不是全局 server，脚本要按 `Gadget` 这个名字挂。

**判读：有没有壳。** `assets` 里出现 `libjiagu.so`、`libmobisec.so` 一类，且 `classes.dex` 只有几百字节，说明静态侧没有内容，必须运行时 dump。

**判读：校验在哪一层。** 反编译能看到 `nativeCheck` 之类声明且方法体为空，直接走 native 插桩，别在 Java 层翻算法；有完整 Java 实现就先从 Java 层 hook。

```bash
adb devices
adb shell getprop ro.product.cpu.abi
frida-ps -Uai | grep -i ctf
frida -U -f com.example.ctf -l probe.js --no-pause
```

---

## 核心知识点

六个知识点按"注入 → Java hook → native hook → 平台差异 → 绕过 → 取证"排列，前三个必会，后三个按题目防护强度取舍。

### 1. 三种注入通道与反调试的正面冲突

差别只在"谁把 agent 放进目标进程"：有 root 用 frida-server，无 root 重打包塞 gadget，两者的反调试暴露面完全不同。

- frida-server：`adb push` 到 `/data/local/tmp/`，`chmod 755` 后启动，默认监听 `127.0.0.1:27042`，用 `frida-ps -Uai` 验证连通。
- spawn 模式：`frida -U -f 包名 -l hook.js`，先挂起子进程、注入脚本、`%resume`；这条路径就是"点开就崩"的常见来源。
- 冲突点：spawn 由外部 tracer 挂目标，目标自己再 `ptrace(PTRACE_TRACEME)` 必然拿到 `EPERM`，一个进程同时只能有一个 tracer。
- gadget：`frida-gadget.so` 改名成 `libfrida-gadget.so` 塞进 `lib/arm64-v8a/`，在 `onCreate` 之前插一句 `System.loadLibrary`。
- gadget 由进程自己加载，不产生外部 tracer，`TracerPid` 与 TRACEME 检测天然看不到它；监听地址靠同目录的 gadget config 指定。
- 连接方式随之改变：`frida -H 127.0.0.1:27042 -n Gadget`，不能再用 `-U` 直接 attach 应用包名。

```bash
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server -l 0.0.0.0:27042 &"
adb forward tcp:27042 tcp:27042
frida-ps -Uai
frida -U -f com.example.ctf -l hook.js --no-pause
```

### 2. Java 层：Java.perform、overload 与 implementation

Java 逻辑是大多数 App 的外壳，校验函数能在这里直接看到入参与返回值。Frida 的 Java 桥要求 ART 已就绪，所以入口永远是 `Java.perform`。

- `Java.perform(fn)` 在 VM 可用后回调；要抢在 `Application.onCreate` 之前就用 `Java.performNow`，这是绕启动检测的少数窗口之一。
- 取类用 `Java.use("com.example.ctf.Checker")`，改实现写 `Checker.check.overload("java.lang.String").implementation`。
- 重载必须精确：不确定就先 `console.log(C.check.overloads.length)` 并打印每个 `argumentTypes`，再按 `java.lang.String`、`[B`、`int` 去匹配。
- 在 implementation 内调 `this.check(s)` 会执行原实现，返回值照常返回；`this` 指实例，字段读作 `this.flag.value`。
- 构造用 `$new(...)`，拦构造写 `$init.overload(...).implementation`，适合抓解密密钥生成的那一刻。
- 类被多个 loader 加载时 `Java.use` 抛 `ClassNotFoundException`：`Java.enumerateClassLoadersSync()` 找到含目标包的 loader，赋给 `Java.classFactory.loader` 再重试。
- 批量定位：`Java.enumerateMethods("*Checker*!*check*")` 一次列出类与方法，比逐个包名翻源码快。

```javascript
Java.performNow(function () {
  var C = Java.use("com.example.ctf.Checker");
  C.check.overload("java.lang.String").implementation = function (s) {
    console.log("arg=" + s);
    var r = this.check(s);
    console.log("ret=" + r);
    return true;
  };
});
```

### 3. native 层：Interceptor.attach 与寄存器

当 Java 层只剩一句 `nativeCheck` 声明，真正的比较在 so 里。Interceptor 在函数首尾回调，有符号用导出名，没符号用基址加偏移。

- 定位：`Module.findExportByName("libnative.so", "Java_com_example_ctf_Checker_nativeCheck")`；静态里拿到的是文件偏移，要加 `Module.findBaseAddress` 才等于运行地址。
- 挂载：`Interceptor.attach(addr, { onEnter(args){}, onLeave(retval){} })`，`args[0]` 是 `JNIEnv*`，`args[1]` 是 `jobject`，业务参数从 `args[2]` 起。
- 读寄存器：ARM64 看 `this.context.x0` 到 `x28`、`sp`、`pc`；x86_64 看 `rax`/`rdi`/`rsi`，`this.context` 只在 onEnter 阶段有效。
- 读内存：`Memory.readUtf8String(ptr)`、`Memory.readByteArray(ptr, n)` 配合 `hexdump()`，既看字符串也看结构。
- 调用栈：`Thread.backtrace(this.context, Backtracer.ACCURATE)` 再 `map(DebugSymbol.fromAddress)`，用于回答"谁调了它"，对 `RegisterNatives` 藏的入口尤其有用。
- 改返回值：`retval.replace(ptr(1))`；jboolean 只有 1 字节，写 8 字节会把上层寄存器写脏。
- 没符号时：`Module.enumerateSymbolsSync` 也拿不到，就去静态里找字符串引用，再按 `base + offset` 挂；加固 so 的导出表可能被清空。

```javascript
var p = Module.findExportByName("libnative.so", "check");
Interceptor.attach(p, {
  onEnter: function (a) {
    console.log("x0=" + this.context.x0 + " x1=" + this.context.x1);
    console.log(hexdump(Memory.readByteArray(a[2], 32)));
  },
  onLeave: function (r) { console.log("ret=" + r); }
});
```

### 4. Objection 常用动作与 iOS/Android 差异

Objection 把常用操作封装成一条命令，适合在 CTF 里花两分钟排除防护，而不是从零写脚本。

- 启动：`objection -g com.example.ctf explore`，`-g` 按包名 attach，spawn 用 `-f`；连不上先确认 frida-tools 版本与服务端一致。
- 列类：`android hooking list classes`，按关键字过滤时把输出交给 grep，比逐个包名猜快。
- 挂方法：`android hooking watch class_method com.example.ctf.Checker.check --dump-args --dump-return --dump-backtrace`，三个开关决定输出粒度。
- 过 pinning：`android sslpinning disable`，内部批量 hook `TrustManagerImpl` 与 OkHttp 的 `CertificatePinner`。
- 过 root：`android root disable`，覆盖 `File.exists`、`Runtime.exec`、`RootBeer` 等常见检测点。
- 堆与内存：`android heap search instances com.example.ctf.Checker`，再加 `memory search --string "flag{" --read-only`。
- iOS 侧命令以 `ios` 开头：`ios sslpinning disable`、`ios jailbreak disable`、`ios hooking watch method "-[Checker check:]" --dump-args`。
- 平台差异的核心：Android 按"类名 + 方法名 + 参数类型"定位，iOS 按 Objective-C 选择器 `-[类 方法:]` 定位，两条路的类名格式不通用。
- 取舍：能一条命令过掉的防护就用它；需要读寄存器、改 native 返回值、或目标自写实现时，回到手写 Frida 脚本。

### 5. SSL Pinning 与 root 检测绕过

pinning 的含义是"只信任内置证书"，root 检测的含义是"环境不干净就退出"。两者在 CTF 里通常是干扰项，但不过就会卡住后面所有步骤。

- Java 层三条主线：`SSLContext.init` 传入的 `X509TrustManager`、Conscrypt 的 `TrustManagerImpl.checkTrustedRecursive`、OkHttp 的 `CertificatePinner.check`。
- `X509TrustManager` 是接口，`Java.use` 它拿不到具体实现；应 hook `TrustManagerImpl.verifyChain`，或枚举 `SSLContext` 实例再取其 `getSocketFactory`。
- 一条通用写法：把 `TrustManagerImpl.checkTrustedRecursive` 的返回值改成空 List，让证书链直接通过，比逐个改 `checkServerTrusted` 稳。
- native pinning：hook `libssl.so` 的 `SSL_CTX_set_verify`，把 `verify_mode` 覆写成 `SSL_VERIFY_NONE`（值为 0）。
- 走 Conscrypt 的实现还会经过 `ssl_verify_cert_chain`，直接 `retval.replace(0)` 更彻底；纯 BoringSSL 的 App 要找握手中的校验点。
- iOS：hook `SecTrustEvaluate` 与 `SecTrustEvaluateWithError`，分别返回 `kSecTrustResultUnspecified` 与 true。
- root 检测常见落点：`RootBeer.isRooted`、`File.exists("/system/xbin/su")`、`Runtime.exec("su")`、`Build.TAGS` 里的 `test-keys`、`ro.debuggable`。
- 处理顺序：先 `android root disable`，不生效再手写 hook 让检测函数返回假值，最后才考虑重打包 patch 掉检测代码。
- 验证是否真绕过：用 mitmproxy 或 Burp 看能否拿到明文请求，只看脚本打印"已 hook"没有意义。

### 6. 内存搜索、dex dump 与脚本工程化

加固把真实 dex 加密到运行时才解密，静态打开只剩壳；flag 也可能只在内存里拼出来。两类取证都要求进程已经跑过解密点。

- `Process.enumerateRanges("r--")` 取可读段，`Memory.scan(base, size, "66 6c 61 67 7b", { onMatch, onComplete })` 按字节找 `flag{`。
- 命中后看上下文：`Memory.readUtf8String(match.address)`，再 `Memory.readByteArray(ptr(match.address - 64), 128)` 看前缀与结构。
- `Memory.scanSync` 是同步版，适合脚本里立刻拿结果；大范围扫描要分段，否则容易把脚本卡住。
- dump dex 的实用路径是 `frida-dexdump -U -f com.example.ctf`，它按 dex 魔数 `64 65 78 0a 30 33 35 00` 在内存里扫完整文件。
- 手工思路：hook `BaseDexClassLoader` 的构造或 `DexFile` 的打开点，在解密完成后把 `byte[]` 或文件头写盘。
- 时机比工具重要：在 `attachBaseContext` 之后立刻 dump 常常还是密文，要等壳自己的解密线程跑完再抓。
- 工程化：多个 hook 拆文件后用 `frida-compile` 打包成单脚本，`--runtime=v8` 才能用 `const`、箭头函数这类较新的语法。
- 每段 hook 外面包 `try/catch` 并打日志，一处 `Java.use` 抛异常不该让后面的 native hook 全部不执行。
- CTF 最小可用套路：先只 hook 一个校验入口打印入参与返回值，方向确认后再加 dump 与绕过，别一上来铺全套框架。

---

## 攻击链与解题流程

五步是移动题的最小闭环：先证明能插桩，再定位判定点，最后拿 flag 并用行为变化确认，而不是只看控制台输出。

### Step 1：建立可插桩的基线

**目的**：确认注入通道可用，拿到架构、包名与 Frida 版本这三个基本事实。
**命令**：`frida-ps -Uai` 找包名，`frida -U -f 包名 -l probe.js --no-pause` 里只打印 `Frida.version`、`Process.arch`、`Process.id`。
**失败分支**：报连接失败说明 server 未起或主版本不匹配；报 `unable to find process` 说明包名错或启动即退出，直接转 gadget 重打包。

### Step 2：定位校验点

**目的**：在 Java 层找到从输入到判定的那条调用链，确定 hook 目标。
**命令**：`objection -g 包名 explore` 后 `android hooking watch class_method 类名.方法名 --dump-args --dump-return`；或 `Java.enumerateMethods("*!*check*")` 批量列。
**失败分支**：类名被混淆或字符串加密时按包前缀遍历已加载类；全无结果说明逻辑在 native 层，跳到 Step 3。

### Step 3：在 native 层插桩

**目的**：抓 native 校验的真实入参、返回值与调用者。
**命令**：`Interceptor.attach(Module.findExportByName("libx.so", "check"), {...})`，onEnter 里打印 `this.context.x1` 与 `args[2]`，onLeave 里 `Thread.backtrace` 打栈。
**失败分支**：导出为空说明被 `RegisterNatives` 动态注册或 so 被加固，改用静态偏移加基址挂；挂上就崩说明命中了检测函数，退回上层 Java 调用点。

### Step 4：绕过防护

**目的**：让 pinning、root、反调试等检测不再阻断后续步骤。
**命令**：`objection -g 包名 explore` 里执行 `android sslpinning disable` 与 `android root disable`；native pinning 另行 hook `SSL_CTX_set_verify`。
**失败分支**：disable 后仍握手失败，说明目标自写 TrustManager 或走 native，需要手写 hook；root 检测在 so 里则 hook `access`、`stat`、`fopen` 改结果。

### Step 5：提取 flag 并验证

**目的**：从内存或返回值拿到明文，并确认它是真校验通过而不是巧合。
**命令**：`memory search --string "flag{" --read-only`；或 hook 后 `Memory.readByteArray` 落盘；再把输入改一位重跑对比输出。
**失败分支**：搜不到说明 flag 由运行时拼装或在服务端比对，改 hook `StringBuilder.toString`、`MessageDigest.digest` 的返回值。

---

## 常见变体与绕过

- 变体：壳把真实 dex 加密，`onCreate` 阶段还没解密完。应对：在 `attachBaseContext` 之后延时 dump，或 hook 壳自己的解密函数拿到明文 `byte[]`。
- 变体：字符串全加密加反射调用，反编译看不到直接调用关系。应对：hook `Method.invoke`，打印 `getDeclaringClass().getName()` 与 `getName()`，一次跑全。
- 变体：`RegisterNatives` 动态注册，导出表里没有 `Java_` 前缀符号。应对：在 `JNI_OnLoad` 返回前 hook `RegisterNatives`，或读 `JNINativeMethod` 数组拿函数指针。
- 变体：反 Frida 扫 27042 端口、maps 里的 `frida`、线程名 `gum-js-loop`、`gmain`。应对：gadget 改名并改端口，或 hook `strstr`、`strcmp` 让检测失明。
- 变体：读 `/proc/self/status` 的 `TracerPid` 判断是否被调试。应对：gadget 模式不产生 tracer，天然通过；server 模式则 hook `fopen`、`fgets` 替换内容。
- 变体：签名与完整性校验，重打包后 `getPackageInfo` 的 `signatures` 对不上。应对：hook `getPackageInfo` 返回原始签名对象，或直接让哈希比较返回 true。
- 变体：校验藏在 `DexClassLoader` 动态加载的插件里，主 dex 里只有调度代码。应对：遍历 `Java.enumerateClassLoadersSync()`，对每个 loader 调 `loadClass` 并设 `Java.classFactory.loader`。
- 变体：`Debug.isDebuggerConnected` 与时间差检测。应对：hook 返回 false 或固定值，同时冻结系统时间相关的检测点。

---

## 工具与脚本模板

环境按四类用途准备：注入、观察、反编译、取证，其余按题目补。清单如下：

    - frida-tools：提供 `frida-ps`、`frida`、`frida-trace`，主版本必须与服务端一致
    - frida-server：root 或模拟器上的注入端，按 `ro.product.cpu.abi` 选 arm64 包
    - frida-gadget：无 root 时重打包用，改名为 `libfrida-gadget.so` 通过 `System.loadLibrary` 加载
    - objection：一条命令过 pinning、root、列类、搜内存，适合先排除防护
    - frida-dexdump：按 dex 魔数扫内存并落盘，加固题的主力取证工具
    - jadx：反编译 dex 与 smali 定位，`--deobf` 能还原部分混淆名
    - apktool：解包与重打包 smali，配合签名工具生成可安装的 gadget 版本
    - Ghidra / IDA：静态看 so，把文件偏移换算成 `base + offset` 给 Interceptor
    - frida-trace：按通配符批量生成 hook 桩，`-j` 匹配 Java 方法，`-a` 匹配 native 导出
    - adb：`adb shell ps`、`adb forward`、`adb logcat` 三件套，崩因基本都在 logcat 里
    - mitmproxy / Burp：验证 pinning 是否真被绕过，只有看懂明文才算过

---

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `frida-ps -Uai` 列不出目标，或 attach 报连接被拒 | frida-server 未启动，或 frida-tools 与服务端主版本不一致 | 对齐两者版本后重启 server，必要时 `adb forward tcp:27042 tcp:27042` |
| spawn 挂上瞬间进程退出，logcat 无 Java 异常 | 目标启动时 `PTRACE_TRACEME` 或读 `TracerPid`，与外部 tracer 冲突 | 改 gadget 重打包，或 hook 检测函数返回 0 后再 resume |
| `Java.perform` 里 `Java.use` 抛 `ClassNotFoundException` | 类在动态加载的 dex 中，默认 loader 里没有 | `Java.enumerateClassLoadersSync()` 逐个 `loadClass`，设 `Java.classFactory.loader` 后重试 |
| `overload` 报参数类型不匹配 | 方法有多个重载，或参数是数组、内部类、基本类型 | 遍历 `overloads` 打印每个 `argumentTypes`，按 `[B`、`java.lang.String`、`int` 精确匹配 |
| hook 已生效但应用仍走原逻辑 | 校验在 native 层，或被 `RegisterNatives` 直接注册、被内联 | 改 `Interceptor.attach` 按导出名或 `base + offset` 挂，并核对返回值替换宽度 |
| dump 出的 dex 里方法体仍是空壳或异常 | dump 时机在解密之前，或内存中存在多份 dex 覆盖 | 等解密线程跑完再 dump，多次采样比对各份文件头与大小 |

验证要点：

- 先证明通道可用：`frida-ps -U` 能看到目标、脚本能打印 `Frida.version`，再谈 hook。
- hook 前后各打印一次同样的入参，用 `--dump-args --dump-return` 的输出对照，确认命中的是同一个方法。
- 改返回值后必须看到应用行为改变（按钮变可用、校验通过），只有控制台输出不算验证。
- dump 出来的文件要用反编译器打开看方法体完整性，文件头正确不代表内容已解密。
- 换一台设备或重启应用后重跑一遍脚本，排除"上一次残留 hook 让结果看起来对"的假象。

---

## 进阶方向

- 无 root 与免重打包：用 `frida-gadget` 配合 LSPosed 模块，或 patch `libc` 的 init 段自行加载 agent。
- 反检测对抗：改端口、改 gadget 文件名、清 `maps` 中的特征字符串，并 hook 常见的检测函数族。
- iOS 侧：越狱设备上的 `frida-ios-dump`、`class-dump`、objection 的 `ios` 子命令组合，重点是 Mach-O 与 Objective-C runtime。
- 加固与抽取：FART、youpk 一类主动调用方案，配合 `frida-dexdump` 覆盖被抽取方法体的场景。
- 协议与算法还原：把 hook 到的入参与输出导出，用 Python 复现算法，再用真实输入校验结果。
- 与静态分析衔接：把 `base + offset` 反查回 Ghidra 的函数边界，形成"动态定位、静态理解"的闭环。
- 自定义注入：自写 `.so` 通过 `dlopen` 注入，或用 `ptrace` 手写注入器理解 spawn 的真实过程。

---

## 参考来源

- Frida 官方文档：JavaScript API、Interceptor、Memory 与 Java 桥章节
- objection 项目仓库（sensepost/objection）与内置命令帮助
- OWASP MASTG：移动应用安全测试指南中的 Resilience 与 Anti-Reversing 章节
- jadx 与 frida-dexdump 项目仓库的使用说明
- 《Android Hacker's Handbook》与 HackTricks 移动端章节
