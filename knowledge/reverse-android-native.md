---
title: CTF Reverse - Android Native (.so/JNI) 逆向
categories: ["reverse"]
topics:
  - Android native
  - JNI
  - JNI_OnLoad
  - RegisterNatives
  - arm64 calling convention
  - Frida
  - unidbg
  - OLLVM
  - string encryption
  - anti-debug
signals:
  - ".so"
  - "libnative.so"
  - "JNI"
  - "JNI_OnLoad"
  - "Java_"
  - "RegisterNatives"
  - "arm64-v8a"
  - "armeabi-v7a"
  - "JNIEnv"
  - "unidbg"
  - "Frida"
  - "System.loadLibrary"
load_when: 题目以 APK 或 lib/<abi>/*.so 形式给出，Java 层只是壳，校验逻辑在 JNI 里，需要恢复 native 入口、跨层追踪参数或模拟执行 so。
---

# CTF Reverse - Android Native (.so/JNI) 逆向

> **适用版本**: Android 8–15（API 26–35），NDK r21–r27，arm64-v8a 为主，Ghidra 11.x / IDA 9.x，Frida 16.x，unidbg 0.9.x
> **最后更新**: 2026-11-29
> **覆盖**: APK 与 ABI、JNI 注册与调用约定、JNIEnv 函数表、ARM64 汇编模式、静态符号恢复、Frida/unidbg/qemu 动态分析、OLLVM 与加固
> **参考**: Android NDK JNI 文档、AOSP art 源码、Frida 文档、unidbg、OWASP MASTG

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [APK 结构与 ABI](#apk-结构与-abi)
  - [JNI 入口与注册](#jni-入口与注册)
  - [JNIEnv 与 Java 类型](#jnienv-与-java-类型)
  - [ARM64 调用约定](#arm64-调用约定)
  - [静态分析与符号恢复](#静态分析与符号恢复)
  - [动态分析：Frida 与 unidbg](#动态分析frida-与-unidbg)
  - [加固、混淆与反调试](#加固混淆与反调试)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

先确定 native 层是否存在、有几个 ABI、入口是静态注册还是动态注册。APK 只是 zip，直接解包即可，不需要装到设备上。

```bash
unzip -l app.apk | grep -E "lib/|classes.*dex"
unzip -o app.apk 'lib/*' -d apk_out
file apk_out/lib/arm64-v8a/*.so
readelf -h apk_out/lib/arm64-v8a/libnative.so | head -20
readelf -d apk_out/lib/arm64-v8a/libnative.so | grep NEEDED
nm -D apk_out/lib/arm64-v8a/libnative.so | grep -E "Java_|JNI_OnLoad"
strings -n 6 apk_out/lib/arm64-v8a/libnative.so | grep -iE "flag|check|jni"
```

| 观察点 | 命令 | 结论 |
|---|---|---|
| `lib/arm64-v8a/*.so` | `unzip -l` | 主分析目标，优先 64 位 |
| 多个 ABI 目录 | `unzip -l` | 逻辑可能只在某一个 ABI 里 |
| 导出 `Java_*` | `nm -D` | 静态注册，符号即入口 |
| 只有 `JNI_OnLoad` | `nm -D` | 动态注册，需解 `RegisterNatives` |
| `libc++_shared.so` 等依赖 | `readelf -d` | 校验逻辑可能在自研库 |
| `classes.dex` 调 `System.loadLibrary` | `jadx` | 确认加载的库名与调用点 |
| `libjiagu`/`libDexHelper` | `unzip -l` | 加固壳，先脱壳再分析 |

ABI 选择原则：优先 `arm64-v8a`（CTF 与真机主流），`armeabi-v7a` 用 Thumb/ARM 两套指令，反汇编前必须确认 `T` 位；`x86_64` 多为模拟器兼容层，逻辑常被裁剪。多个 ABI 都存在时逐个比对字符串与函数大小，校验逻辑通常只在一份里。

## 核心知识点

### APK 结构与 ABI

APK 是普通 zip：`classes*.dex` 是 Java/Kotlin 代码，`lib/<abi>/` 是 native 库，`assets/` 常藏加密数据或二次加载的 dex/so，`AndroidManifest.xml` 是二进制 XML（`apkanalyzer`/`jadx` 可读）。`extractNativeLibs=false` 时 so 以未压缩形式存放，`unzip` 直接可用；为 true 时被压缩，解包后仍是完整 ELF。

so 是标准 ELF 共享库：`e_type=ET_DYN`、`e_machine=0xB7`（AArch64）或 `0x28`（ARM）。`readelf -l` 看 `LOAD` 段与 `GNU_RELRO`，`readelf -d` 看 `DT_NEEDED`、`DT_INIT`/`DT_INIT_ARRAY`（constructor 常放反调试）、`DT_SONAME`。strip 后 `.symtab` 消失，`.dynsym` 仍保留导出符号，`nm -D` 只能看到导出的 `Java_*`/`JNI_OnLoad`。

### JNI 入口与注册

两种注册方式，决定你从哪里开始：

**静态注册**：函数名由 Java 包名/类名/方法名拼接，`Java_` + 全限定名（`.`→`_`），下划线转义为 `_1`，分号 `_2`，`[` 为 `_3`。例如 `com.example.MainActivity.check` → `Java_com_example_MainActivity_check`。重载方法带签名后缀 `__Ljava_lang_String_2`。`nm -D` 有符号，Ghidra 直接能按名字找到。

**动态注册**：so 只导出 `JNI_OnLoad`，在里面对 `JNIEnv*` 调 `RegisterNatives(clazz, methods, n)`。`JNINativeMethod` 是 3 个指针、24 字节：

```c
typedef struct {
    const char* name;      // "check"
    const char* signature; // "(Ljava/lang/String;)Z"
    void*       fnPtr;     // 实际实现地址
} JNINativeMethod;
```

`JNI_OnLoad` 返回版本号，`JNI_VERSION_1_6 = 0x00010006`（1.4 为 `0x00010004`）；返回 0 或错误版本会让 `System.loadLibrary` 直接失败。CTF 常在这里做三件事：注册隐藏方法、解出字符串、启动反调试线程。静态找 `RegisterNatives` 的调用点：在 `.text` 里搜函数指针表（连续 3 个指针，第 3 个落在 `.text` 范围），或找 `JNI_OnLoad` 里对 `JNIEnv` 偏移 `0x6B8`（215×8）的间接调用。

### JNIEnv 与 Java 类型

`JNIEnv*` 是指向函数表指针的指针：`env` → `*env` = `JNINativeInterface*`，函数按索引排列，64 位上第 i 项地址 = `*env + i*8`。常用索引：

| 索引 | 函数 | 用途 |
|---|---|---|
| 6 | `FindClass` | 取 jclass，动态注册前必用 |
| 33 | `GetMethodID` | 取 Java 方法 ID |
| 167 | `NewStringUTF` | 构造 Java 字符串 |
| 169 | `GetStringUTFChars` | 取 Java 字符串内容（最常断点） |
| 170 | `ReleaseStringUTFChars` | 释放 |
| 171 | `GetArrayLength` | 数组长度 |
| 215 | `RegisterNatives` | 动态注册 |
| 219 | `GetJavaVM` | 取 JavaVM* |

类型映射：`jstring`/`jobject`/`jclass` 都是指针；`jboolean` 是 `uint8_t`，`jint` 是 `int32_t`，`jlong` 是 `int64_t`。Java 的 `String` 在 native 侧不是 C 字符串，必须经 `GetStringUTFChars`（modified UTF-8）或 `GetStringChars`（UTF-16）读取，直接 `strlen` 会崩。native 返回 `jstring` 时用 `NewStringUTF` 构造，注意返回值是局部引用，不能跨线程。

### ARM64 调用约定

AAPCS64：参数依次放 `x0`–`x7`，浮点/向量用 `v0`–`v7`，返回值 `x0`（`w0` 为低 32 位），超过 8 个参数走栈。JNI 函数实际签名是 `(JNIEnv* env, jobject thiz, ...)`，所以 **Java 第一个参数在 `x2`**，`x0` 是 `env`、`x1` 是 `this`/`clazz`。这是跨层追踪最常见的错位来源。

常见汇编模式：

- 字符串常量：`adrp x0, page; add x0, x0, #off` 或 `adr x0, label`，随后 `bl` 到比较/哈希函数。
- 结构体访问：`ldr w8, [x0, #0x10]`，偏移与 Java 字段布局无直接关系，需结合 `GetFieldID` 还原。
- 字符串比较：`bl strcmp`/`bl memcmp`，或内联逐字节 `ldrb w8, [x0], #1; cmp w8, w9; b.ne`。
- 循环：`cmp w8, w9; b.ge` 为有符号，`b.hs` 为无符号；`cbnz`/`cbz` 常做空指针检查。
- 返回值：`mov w0, #1` 表示 true，`mov w0, wzr` 表示 false。

### 静态分析与符号恢复

strip 后靠三样东西恢复：导出符号（`Java_*`、`JNI_OnLoad`）、字符串交叉引用、JNI 函数表调用模式。

1. `readelf -sW` 与 `nm -D` 列出全部导出函数，JNI 入口优先。
2. `strings -tx` 拿到偏移，Ghidra 里 `Search → For Strings` 找 "flag"/"Wrong"/"Correct"，再 `References` 回溯到函数。
3. 动态注册的函数没有名字，从 `JNI_OnLoad` 的结构体数组里读 `fnPtr`，在 Ghidra 里对这些地址 `Create Function` 并重命名。
4. `GetStringUTFChars`（表偏移 0x548）与 `strcmp`/`memcmp` 的调用点就是校验核心；`.init_array` 里的函数先看，常是解密/反调试。
5. 若 `JNI_OnLoad` 里出现大量 `FindClass`/`GetMethodID`，说明会回调 Java 层，继续跟 `CallObjectMethod`。

Ghidra 加载时选 AARCH64，基址按 `readelf -l` 的 `p_vaddr` 设为 0（PIE 默认）；IDA 直接把 so 当 ELF 打开，`__aeabi_*` 与 `JNI_*` 类型库能显著改善可读性。OLLVM 混淆过的函数先跑 `D-810`/`deflat` 脚本还原控制流，再读逻辑。

### 动态分析：Frida 与 unidbg

**Frida**（需 root 或可注入的调试版 App）：hook 导出函数、`RegisterNatives`、`JNIEnv` 表项。native 函数参数可按 `args[n]` 取，jstring 用 `Java.vm.getEnv().getStringUtfChars(args[2], null)` 读。hook `RegisterNatives` 能一次打印所有动态注册的方法名、签名与地址，是最快的入口发现手段。

**unidbg**：纯 Java 模拟执行，不需要设备/root，适合 CTF 离线跑 so。核心步骤是创建 `AndroidEmulator`、`loadLibrary`、再按地址或符号 `callFunction`。缺 JNI 环境时先 `createDalvikVM` 并调 `JNI_OnLoad`；遇到 `ptrace`/`syscall` 直接 hook 掉。unidbg 自带 `-D` 调试与 MCP 接口（新版本，未逐一验证），能单步 trace 指令与内存。

**qemu-user**：`qemu-aarch64 -L /usr/aarch64-linux-gnu ./prog` 只适合纯 ELF，so 依赖 Android bionic，直接跑会缺符号；可在容器里用 Android 模拟器或 `redroid` 代替。CTF 里优先 unidbg。

### 加固、混淆与反调试

- **OLLVM**：控制流平坦化（一个 `switch` 分发块 + 状态变量）、虚假控制流（不透明谓词 `x*(x+1)%2==0`）、指令替换（`a^b` → `(a|b)-(a&b)`）。先 `deflat` 还原分发结构，再按状态变量常量还原真实块顺序。
- **字符串加密**：`.rodata` 里只有密文，运行时逐字符解密。找 `adrp` 指向密文 + 循环异或的模式，或 hook 解密函数返回处 dump。
- **反调试**：`ptrace(PTRACE_TRACEME)` 自陷、读 `/proc/self/status` 的 `TracerPid`、`pthread_create` 起看门狗线程轮询、`getppid` 判父进程、检测 `frida-server` 端口/线程名/maps。静态 patch 掉检测分支，或 Frida 里 `Interceptor.replace` 让检测函数返回“未调试”。
- **壳**：`libjiagu.so`、`libDexHelper.so`、`libmobisec.so` 等为加固特征；先脱壳拿到真实 dex/so，再走上面的流程。CTF 附件若已脱壳，直接分析 `lib/` 下的 so。

## 攻击链与解题流程

### Step 1：解包并锁定 so

`unzip -l` 找 `lib/`，按 ABI 优先级选库；`file`/`readelf -h` 确认 AArch64，`readelf -d` 看依赖，`nm -D` 找 `Java_*` 与 `JNI_OnLoad`。记录库名与 Java 层 `loadLibrary` 的对应关系。

### Step 2：Java 层定位调用点

`jadx` 打开 APK，搜 `native` 方法声明与 `System.loadLibrary`，确认方法签名与返回值类型；`RegisterNatives` 场景下 Java 层只有 `native` 声明，native 层才有实现。

### Step 3：确定 native 入口

有 `Java_*` 直接用；只有 `JNI_OnLoad` 就解析 `RegisterNatives` 的 `JNINativeMethod` 数组，或在 Frida 里 hook `RegisterNatives` 打印 `(name, sig, fn)`。

### Step 4：静态还原校验

从 `GetStringUTFChars`（env 偏移 0x548）与比较函数入手，读常量、循环与分支；字符串加密先跑解密函数；OLLVM 先 deflat。目标是写出“输入 → 判断”的伪代码。

### Step 5：动态验证与取参

Frida 断入口函数，打印 `x2` 指向的字符串与返回值；或 unidbg 按地址调用，喂候选输入观察分支。反调试导致崩溃时先 patch/hook 检测点。

### Step 6：写求解脚本

按伪代码逆推输入：逐字节异或、查表、CRC、分片拼接。flag 常被拆成多段在不同 so/函数里校验，先汇总各段约束再联立。

### Step 7：验证

在原 App 或 unidbg 中跑通，确认返回 true；多 ABI 时用目标 ABI 再验一次，避免只对 arm64 成立的偏移。

## 常见变体与绕过

- **多 ABI 差异**：逻辑只在 `armeabi-v7a` 或 `x86_64` 里，arm64 是空壳，先比对函数大小与字符串。
- **JNI 方法名混淆**：`Java_` 后跟随机串或 `_1` 转义，按 `JNI_OnLoad` 的注册表反查真实方法名。
- **校验拆分**：Java 层做一段、native 做一段，甚至回调 Java 再回 native，需跨层 trace。
- **字符串分段解密**：每段用不同 key，按调用顺序 dump。
- **反调试线程**：`pthread_create` 的看门狗在检测到调试后改输出而非崩溃，注意“成功提示但 flag 错”的陷阱。
- **so 二次加载**：`assets/` 里加密 so，运行时解密到内存 `dlopen`，需 dump 内存而非磁盘文件。
- **VMP/自定义解释器**：so 里再套一层字节码解释器，按解释器循环的 opcode 表还原。

## 工具与脚本模板

```bash
unzip -o app.apk 'lib/*' 'classes*.dex' -d apk_out
jadx -d java_out app.apk
readelf -sW apk_out/lib/arm64-v8a/libnative.so | grep -E "Java_|JNI_OnLoad"
readelf -d apk_out/lib/arm64-v8a/libnative.so | grep NEEDED
strings -tx apk_out/lib/arm64-v8a/libnative.so | grep -iE "flag|wrong|correct"
```

```javascript
// Frida：打印动态注册表 + hook 校验函数
Java.perform(function () {
  var lib = Process.getModuleByName("libnative.so");
  var rn = Module.findExportByName(null, "RegisterNatives");
  Interceptor.attach(rn, {
    onEnter: function (args) {
      var n = args[3].toInt32();
      for (var i = 0; i < n; i++) {
        var m = args[2].add(i * 24);
        console.log(m.readPointer().readCString(),
                    m.add(8).readPointer().readCString(),
                    m.add(16).readPointer());
      }
    }
  });
  var fn = lib.findExportByName("Java_com_example_MainActivity_check");
  Interceptor.attach(fn, {
    onEnter: function (args) {
      this.s = Java.vm.getEnv().getStringUtfChars(args[2], null).readCString();
      console.log("input:", this.s);
    },
    onLeave: function (ret) { console.log("ret:", ret.toInt32()); }
  });
});
```

```java
// unidbg：加载 so 并调用 JNI_OnLoad / 指定地址
AndroidEmulator emulator = new AndroidEmulator(
        new File("unidbg-android/src/test/resources/rootfs"), null, new File("."), false);
VM vm = emulator.createDalvikVM(new File("app.apk"));
Module module = emulator.loadLibrary(new File("libnative.so"), true);
emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
// 动态注册场景：先跑 JNI_OnLoad
module.callFunction(emulator, "JNI_OnLoad", vm.getJNIEnv(), vm.getJavaVM());
Number ret = module.callFunction(emulator, 0x12345, new Object[]{"flag{test}"});
System.out.println("ret=" + ret);
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `nm -D` 只有 `JNI_OnLoad` | 动态注册 | 解 `RegisterNatives` 表或 Frida hook |
| 参数错位 | 忘记 `env`/`thiz` 占 x0/x1 | Java 参数从 `x2` 起 |
| 读 jstring 崩溃 | 直接当 C 字符串 | 用 `GetStringUTFChars` |
| 反汇编全是 Thumb 乱码 | 只看 ARM/Thumb 标志 | `readelf -s` 看函数地址最低位 |
| unidbg 卡死 | 缺 JNI 环境/反调试 | 先 `createDalvikVM` + `JNI_OnLoad`，hook `ptrace` |
| Frida 附加即退出 | 反调试线程/`TracerPid` | hook 检测函数或 patch 分支 |
| 校验通过但 flag 错 | 成功提示是假分支 | 跟真正调用的比较函数 |
| 多 ABI 结果不一致 | 逻辑只在某一 ABI | 用 `strings`/函数大小比对后选对库 |

验证标准：Frida/unidbg 打印的入参与预期一致；patch 前后返回值翻转；用求解脚本算出的输入在原始 App 中触发成功分支。

## 进阶方向

- OLLVM 平坦化的自动还原（符号执行 + 状态机重建）。
- unidbg 的 syscall/JNI 补全，跑通带复杂 Java 回调的 so。
- ARM64 PAC/BTI 对 so 的影响（Android 14+ 部分启用，未逐一验证）。
- 壳的通用脱壳：内存 dump + 修复 ELF 头与重定位。
- 把 native 校验函数抽成独立 ELF，用 angr 符号执行求输入。

## 参考来源

- [Android NDK JNI 指南](https://developer.android.com/ndk/guides/jni) — 访问于 2026-11-29
- [AOSP ART 源码（JNI 表定义）](https://android.googlesource.com/platform/art/) — 访问于 2026-11-29
- [Frida 文档](https://frida.re/docs/home/) — 访问于 2026-11-29
- [unidbg](https://github.com/zhkl0228/unidbg) — 访问于 2026-11-29
- [OWASP MASTG](https://mas.owasp.org/MASTG/) — 访问于 2026-11-29
- [jadx](https://github.com/skylot/jadx) — 访问于 2026-11-29
- [Ghidra](https://ghidra-sre.org/) — 访问于 2026-11-29
