---
title: "CTF Reverse - Android 原生层：JNI 注册与 SO 加固"
categories: ["reverse"]
topics:
  - "JNI 动态注册与静态注册的符号结构"
  - "armeabi-v7a / arm64-v8a / x86_64 调用约定"
  - "OLLVM 控制流平坦化与指令替换"
  - "init_array、DT_INIT 等 SO 初始化结构"
signals:
  - "APK 内 lib/arm64-v8a/*.so 体积远大于 Java 层逻辑"
  - "System.loadLibrary 之后 Java 侧没有可疑校验代码"
  - "JNI_OnLoad 或 .init_array 中出现 RegisterNatives"
  - ".text 段熵高、函数尾部密集 b/cbz 跳转（OLLVM 平坦化）"
  - "strings 看不到 flag 常量，运行时内存才出现明文"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Android 原生层：JNI 注册与 SO 加固

> **适用版本**：Android 5.0–15 的 JNI 产物（JNI_VERSION_1_6，NDK r10–r27）；IDA 7.x+、Ghidra 10+、Frida 12+、unidbg 0.9+、LIEF 0.11+，具体结构偏移按 ABI 实测
> **最后更新**：2026-12-10
> **覆盖**：只看 `.so` 原生层——JNI 注册链、ABI 传参、OLLVM 混淆、初始化结构与动静态落点；DEX 多 dex 与 OAT/VDEX 不在本文范围
> **参考**：Oracle JNI 规范、Android ABI 文档、AOSP ART 源码、Obfuscator-LLVM 文档、Frida/unidbg/LIEF 文档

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

**信号一：APK 体量与 Java 层逻辑严重不匹配**
`unzip -l app.apk | grep 'lib/'` 看到 `lib/arm64-v8a/libnative.so` 有 1–5 MB，而 `classes.dex` 只有几百 KB；`jadx` 打开后 Java 侧只有几个类，核心校验全是 `native` 声明。此时不要继续在 Java 层找算法，直接转 `.so`。

**信号二：`System.loadLibrary` 之后再无 Java 逻辑**
搜索 `loadLibrary`、`System.load`、`ReLinker`，如果加载点之后只弹 Toast 或拼字符串，说明 flag 比较、签名校验都在 `JNI_OnLoad` 之后的原生代码里。注意有的壳把加载点藏在 `attachBaseContext` 或静态初始化块中。

**信号三：初始化段里出现 `RegisterNatives`**
`readelf -d libnative.so | grep -E 'INIT|NEEDED'` 能看到 `DT_INIT_ARRAY`；`nm -D` 只有 `JNI_OnLoad` 没有 `Java_*`；反汇编 `JNI_OnLoad` 里出现对 `env` 函数表 `0x6b8`（arm64）槽位的间接调用——这就是动态注册的指纹。

**信号四：静态字符串与真实行为对不上**
`strings -a` 找不到 flag、`correct`、`Wrong` 等常量，`.text` 熵接近 7.9，函数末尾大量 `b`/`cbz` 回跳同一小段，说明有 OLLVM 平坦化和字符串加密。此时以动态 dump 为主，静态只用来定位分发器和解密函数。

## 核心知识点

### 1. JNI 调用链：loadLibrary → dlopen → JNI_OnLoad → RegisterNatives

`System.loadLibrary("native")` 最终走 `Runtime.loadLibrary0` → `ClassLoader.findLibrary` → `dlopen("libnative.so")`。linker 先执行 `.init_array` 里的构造函数，再由 ART 的 `JavaVMExt::LoadNativeLibrary` 用 `dlsym` 取 `JNI_OnLoad` 并以 `(JavaVM*, void*)` 调用。

`JNI_OnLoad` 返回版本号，正常是 `JNI_VERSION_1_6 = 0x00010006`；返回 `JNI_ERR`（-1）会让 `loadLibrary` 直接失败。动态注册就在这个函数里调 `RegisterNatives`，把 Java 方法名、签名和函数指针绑定起来。

静态注册靠导出符号名：`Java_com_example_Foo_bar`，包分隔符 `.`/`/` 变 `_`，名字里的 `_` 转义成 `_1`，`$` 转义成 `_00024`；重载再拼 `__` 加参数签名（如 `__Ljava_lang_String_2`）。

```c
typedef struct {
    const char *name;        /* Java 方法名 */
    const char *signature;   /* 如 "(Ljava/lang/String;)Z" */
    void       *fnPtr;       /* 实际实现地址 */
} JNINativeMethod;           /* arm64: 24B, +0/+8/+16；armv7: 12B, +0/+4/+8 */
jint RegisterNatives(JNIEnv *env, jclass clazz, const JNINativeMethod *m, jint n);
/* JNIEnv 表下标：FindClass=6, RegisterNatives=215, GetJavaVM=219 */
```

**判据**：`.dynsym` 里有一串 `Java_*` 是静态注册；只有 `JNI_OnLoad`、且字符串里带 `()Ljava/lang/String;`、`(I)Z` 这类签名，是动态注册。

### 2. ABI 与调用约定

`armeabi-v7a` 走 AAPCS：前四个整数/指针参数放 `r0–r3`，返回值在 `r0`，栈 8 字节对齐；Thumb 函数指针最低位为 1，跨状态调用用 `blx`。NDK 默认是 softfp，`float` 仍占 `r0–r3`、`double` 用对齐的寄存器对；只有 hardfp 变体（`Tag_ABI_VFP_args=1`）才把浮点放进 `s0–s15`/`d0–d7`，照抄“浮点一定在 s0”很容易错。

`arm64-v8a` 走 AAPCS64：`x0–x7` 传参、`x0` 返回，SP 必须 16 字节对齐；浮点/向量走 `v0–v7`（`s0`/`d0` 只是别名），写 `wN` 会清零 `xN` 的高 32 位。

`x86_64` 走 System V：`rdi,rsi,rdx,rcx,r8,r9` 传参，返回值 `rax`，`call` 前栈 16 字节对齐（函数入口 `rsp % 16 == 8`），变参还要在 `al` 放向量寄存器个数；`x86` 则是 cdecl，参数压栈、调用者清栈。指针宽度直接改结构布局：`JNINativeMethod` 在 arm64 是 24 字节、armv7 是 12 字节；`long` 在 LP64 下 8 字节、ILP32 下 4 字节，而 `jlong` 恒为 8 字节，按 32 位布局去读 64 位 so 必然错位。

```asm
ldr x8, [x0]            ; JNIEnv* -> JNINativeInterface*
ldr x8, [x8, #0x30]     ; [6]  FindClass
blr x8                  ; FindClass(env, "com/example/Foo")
ldr x9, [x0]
ldr x9, [x9, #0x6b8]    ; [215] RegisterNatives
blr x9
```

**判据**：`readelf -h` 看 `e_machine`（AArch64=183、ARM=40、x86-64=62）；传参寄存器决定 Frida 里读 `context.x0` 还是 `context.r0`。

### 3. OLLVM 三件套

控制流平坦化把函数拆成真实块，塞进一个 `while(1) { switch(state) { ... } }` 分发器；真实块顺序被打散，每块结尾只改 `state` 再跳回分发器。汇编特征是一个很小的循环头反复比较 `state`，后面跟跳转表（`adrp/add` 取表、`ldr w9,[x8,w9,uxtw #2]`、`br x9`）或一长串 `cmp/b.eq`。

指令替换把简单运算换成语义等价但更长的形式：`a+b` → `a-(-b)`，`a^b` → `(a|b)-(a&b)`，`a|b` → `a+b-(a&b)`，`a&b` → `a+b-(a|b)`，还能多层嵌套，还原靠模式匹配加常量折叠。字符串加密通常把密文留在 `.rodata`，解密函数挂在 `.init_array` 或首次调用时执行，明文只写进 `.data`/堆；因此 `strings` 看不到 flag 相关常量，断在解密函数返回处或 `JNI_OnLoad` 入口再 dump 内存才拿得到。

```c
while (1) {
  switch (state) {
    case 0x1a3f: x ^= 0x5a; state = 0x77c1; break;   /* 真实块 */
    case 0x77c1: state = (x & 1) ? 0x2b : 0x9d0; break;
    case 0x2b:   x = (x << 3) - x; state = 0x1a3f; break;
    default:     return x;
  }
}
```

**判据**：`.text` 熵接近 7.9、函数尾部大量 `b`/`cbz` 回到同一小段、没有天然循环却出现多层 `while`，基本可判 OLLVM；先定位分发器和 `state` 初值，再按常量重建 CFG。

### 4. 关键结构

- **`.init_array`**：函数指针数组，节类型 `SHT_INIT_ARRAY`(14)，linker 在 `JNI_OnLoad` 之前按顺序调用。PIE 的 `.so` 在磁盘上这些槽位常是 0，真实地址在 `.rela.dyn` 的 `R_AARCH64_RELATIVE` 加数里，`readelf -x` 直接看会误判为空。
- **`.dynamic`**：`DT_INIT`(12)、`DT_FINI`(13)、`DT_INIT_ARRAY`(25)、`DT_FINI_ARRAY`(26)、`DT_INIT_ARRAYSZ`(27)、`DT_NEEDED`(1)、`DT_SONAME`(14)；`readelf -d` 能一眼看出有没有构造器、依赖了哪些库。
- **`JNI_OnLoad`**：返回 `JNI_VERSION_1_6`(0x00010006)，返回 `JNI_ERR`(-1) 则加载失败；它同时是动态注册和反调试检查最常见的落点。
- **`.note.android.ident`**：note 名为 `Android`、type 1，desc 前 4 字节是构建时的 API level；`readelf -n` 可读，用来判断可用的 libc/ART 符号与加固手法。
- **`__cxa_atexit`**：`(func, arg, dso_handle)` 注册析构回调，C++ 静态对象的析构、部分壳的自毁逻辑都挂在这里；只断主流程会漏掉 exit/dlclose 时才跑的校验。
- **导出表**：静态注册符号被 strip 后仍要留在 `.dynsym` 才能被 ART 找到；`nm -D --defined-only` 是判断“有没有 `Java_*`”的最快方式。

**判据**：有 `DT_INIT_ARRAY` 且 `JNI_OnLoad` 里出现 `[env]+0x6b8` 的间接调用，就按动态注册处理；`.init_array` 非空则先把构造器全部过一遍。

### 5. 逆向落点

- **JADX**：搜 `native `、`loadLibrary` 与 `()L`/`(I)Z` 签名串，拿到类名/方法名/signature 三元组；`native` 方法没有方法体就是入口线索。
- **IDA/Ghidra**：导入 NDK 的 `jni.h` 类型库，把首参设成 `JNIEnv *`，`(*env)->FindClass` 才能恢复成符号调用；对 `RegisterNatives` 的 `x2` 按 `JNINativeMethod[]` 建数组，每项 24 字节。
- **断点**：`b RegisterNatives` 在 release 版 `libart.so` 上通常没有符号；可靠做法是 Frida 改 `env->functions[215]`，或断 `JNI_OnLoad` 后单步跟 `blr`。
- **Frida**：`Java.perform` 里用 `Module.findExportByName` 找 `JNI_OnLoad`，`Interceptor.attach` 拿 `JavaVM*`，再 `GetEnv` 取 `JNIEnv*` 改表；也可 hook `android_dlopen_ext` 抓加载时机。
- **unidbg**：不需要设备，直接 `vm.loadLibrary` + `callJNI_OnLoad`，缺什么 JNI 槽就补什么；反调试、检测 Frida 的题优先走这条路。
- **LIEF/readelf**：LIEF 读 `.init_array` 与重定位，`readelf -d/-r/-n`、`nm -D`、`objdump -d` 做静态交叉验证。

**判据**：能在 `methods` 数组里稳定读出 `name`/`signature`/`fnPtr` 三元组，并且 `fnPtr` 落在 `.text` 可执行段，注册链就打通了。

### 6. 常见题型

- **flag 由 native 返回**：Java 只负责把 native 返回值弹出来，比较逻辑全在 `.so`，追 `JNIEXPORT jstring` 的返回路径。
- **`RegisterNatives` 藏入口**：静态看只有 `JNI_OnLoad`，没有 `Java_*`，真实函数地址只在运行时数组里，必须动态抓。
- **OLLVM 平坦化**：需要还原 switch 分发器，或动态记录 `state` 序列把真实块按执行顺序重排。
- **`.init_array` 解密**：flag 或校验串在构造器里解密，断在 `JNI_OnLoad` 入口 dump `.data`/堆。
- **unidbg 补环境**：题目检测模拟器/反调试，跑不起真机，补 `FindClass`、`GetMethodID`、`GetStringUTFChars` 后直接调校验函数。
- **符号表被抽**：LIEF 去掉 `.symtab` 后仍能靠 `JNI_OnLoad` + `.init_array` + 字符串签名定位真实入口。

## 攻击链与解题流程

### Step 1：确认原生层与 ABI

**目的**：确认 `.so` 是否为主逻辑、哪个 ABI 是主路径，避免在错误的架构上耗时间。
**命令**：`unzip -l app.apk | grep 'lib/'`；`readelf -h lib/arm64-v8a/libfoo.so | grep -E 'Class|Machine'`；`jadx -d out app.apk && grep -rn "native " out/sources`。
**失败分支**：只有 `armeabi-v7a` 就换 32 位库与 rootfs；完全没有 `.so` 说明逻辑在 DEX 或壳里，换方向。

### Step 2：判定注册方式

**目的**：区分静态注册与动态注册，锁定真实入口。
**命令**：`nm -D --defined-only libfoo.so | grep -E 'JNI_OnLoad|Java_'`；`readelf -d libfoo.so | grep -E 'INIT|NEEDED|SONAME'`；`strings -a libfoo.so | grep -E '^\(.*\)'`。
**失败分支**：符号被 strip 就转向 `JNI_OnLoad` 的 `x2/x3` 或 Frida 表槽 215；`strings` 全空则先做动态 dump。

### Step 3：静态恢复 JNI 调用与参数

**目的**：在 IDA/Ghidra 里恢复 JNIEnv 间接调用与 `JNINativeMethod` 数组。
**命令**：IDA `File > Load file > Parse C header file` 选 NDK 的 `jni.h`；Ghidra `File > Parse C Source`；对 `x2` 建 24 字节结构体数组，逐项读 `+0/+8/+16`。
**失败分支**：类型库加载失败就手工按偏移重命名；数组项数 `x3` 为 0 说明走的是静态注册。

### Step 4：动态抓 RegisterNatives 与解密内存

**目的**：拿到真实 `fnPtr`，并在解密完成后 dump 明文。
**命令**：`frida -U -f com.example.app -l hook.js --no-pause`；或 `frida-trace -U -f com.example.app -i 'JNI_OnLoad'`。
**失败分支**：一附加就崩说明有反调试，改 spawn 早注入、patch 检测点，或直接 unidbg。

### Step 5：还原算法或补环境跑通

**目的**：得到 flag，或写出与 `.so` 等价的校验脚本。
**命令**：unidbg 里 `vm.loadLibrary(new File("libfoo.so"), true)` 后 `dm.callJNI_OnLoad(emulator)`，再按 Java 签名调 `callStaticJniMethod`；静态路线用 Triton/angr 对校验函数做符号执行。
**失败分支**：`FindClass` 返回 null 就补类注册或用 `vm.resolveClass`；JNI 异常先核对 signature 是否与 Java 声明逐字一致。

## 常见变体与绕过

- **动态注册 + 字符串加密**：`JNI_OnLoad` 里先解密方法名/签名再 `RegisterNatives`，静态数组里全是密文；断在 `RegisterNatives` 入参处直接读明文。
- **静态注册 + 符号伪造**：导出 `Java_*` 但函数体只做转发，真正逻辑在 `.init_array` 注册的回调里；别看到符号就以为找到入口。
- **平坦化叠加指令替换**：分发器每个 case 又是 `(a|b)-(a&b)` 的展开，人工读几乎不可行，先跑 D810 或写脚本做常量折叠。
- **构造器反调试**：`ptrace(PTRACE_TRACEME)`、`/proc/self/status` 的 `TracerPid`、`frida-server` 端口扫描放在 `.init_array`，在 `JNI_OnLoad` 之前就把调试器踢掉。
- **SO 加壳/段加密**：自定义 linker 或内存解密后 `mprotect`，磁盘上的 `.text` 只是壳；要 dump 解密后的内存再重建 ELF。
- **多 ABI 陷阱**：`arm64-v8a` 的 so 是幌子，真逻辑在 `armeabi-v7a` 或 `x86_64`；按 `unzip -l` 的体积和 `DT_NEEDED` 逐个确认。
- **JNI 回调 Java 层**：native 通过 `CallStaticVoidMethod` 把中间结果传回 Java，比较其实在 Java 侧；只盯 `.so` 会漏掉跨层数据流。

## 工具与脚本模板

以下命令默认在解包目录执行，`libfoo.so` 代指目标库；按 `readelf -h` 的结果替换 ABI 路径。

    unzip -l app.apk | grep -E 'lib/.*\.so'
    apktool d app.apk -o apk_out
    jadx -d jadx_out app.apk
    grep -rn "native \|loadLibrary" jadx_out/sources | head -40

    readelf -h libfoo.so | grep -E 'Class|Machine|Type'
    readelf -d libfoo.so | grep -E 'INIT|FINI|NEEDED|SONAME'
    readelf -n libfoo.so | sed -n '/Android/,+3p'
    readelf -r libfoo.so | grep -i relative | head
    nm -D --defined-only libfoo.so | grep -E 'JNI_OnLoad|Java_'
    objdump -d --no-show-raw-insn libfoo.so | sed -n '/<JNI_OnLoad>:/,+60p'

IDA/Ghidra 里用 `File > Load file > Parse C header file`（IDA）或 `File > Parse C Source`（Ghidra）导入 NDK 的 `jni.h`，再把 `RegisterNatives` 的 `x2` 按 24 字节数组展开。

Frida 骨架：在 `JNI_OnLoad` 返回前取 `JNIEnv*`，覆写函数表第 215 槽，打印每次注册的三元组。

    Java.perform(function () {
      var ps = Process.pointerSize, vm = null;
      var onLoad = Module.findExportByName("libfoo.so", "JNI_OnLoad");
      Interceptor.attach(onLoad, {
        onEnter: function (a) { vm = a[0]; },           // JavaVM*
        onLeave: function () {
          var ep = Memory.alloc(ps);
          new NativeFunction(vm.readPointer().add(6 * ps).readPointer(),
            "int", ["pointer", "pointer", "int"])(vm, ep, 0x00010006);
          var tbl = ep.readPointer().readPointer();     // env->functions
          var slot = tbl.add(215 * ps);                 // RegisterNatives
          var orig = slot.readPointer();
          slot.writePointer(new NativeCallback(function (e, c, m, n) {
            for (var i = 0; i < n; i++) console.log(m.add(i * 3 * ps).readUtf8String());
            return new NativeFunction(orig, "int",
              ["pointer", "pointer", "pointer", "int"])(e, c, m, n);
          }, "int", ["pointer", "pointer", "pointer", "int"]));
        }
      });
    });

unidbg 骨架（缺 JNI 槽时按 0x30/0x6b8 自补）：

    AndroidEmulator emu = new AndroidEmulator(new File("rootfs"), null, new File("."));
    VM vm = emu.createDalvikVM(new File("app.apk"));
    DalvikModule dm = vm.loadLibrary(new File("libfoo.so"), true);
    dm.callJNI_OnLoad(emu);              // 构造器 + 动态注册在这里跑
    Object r = vm.callStaticJniMethod(emu,
        "com/example/Foo->check(Ljava/lang/String;)Z", "flag{test}");

LIEF 读 `.init_array`（PIE 下需结合重定位）：

    import lief
    so = lief.parse("libfoo.so")
    sec = so.get_section(".init_array")
    for i in range(0, len(sec.content), 8):
        raw = int.from_bytes(sec.content[i:i + 8], "little")
        print(hex(so.imagebase + raw))  # raw 常为 0，真实值在 .rela.dyn addend

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `nm -D` 没有 `Java_*` 但 App 能跑 | 动态注册，符号只在运行时数组 | 断 `JNI_OnLoad` 读 `x2/x3`，或改表槽 215 |
| `.init_array` 读出来全是 0 | PIE 重定位未落盘 | 从 `.rela.dyn` 的 `R_AARCH64_RELATIVE` 取 addend，或运行时 dump |
| Frida 一附加进程就退出 | 构造器里的反调试先于 hook 执行 | spawn 模式早注入、patch 检测点，或改用 unidbg |
| 按 24 字节读数组越界 | 目标其实是 32 位 so | `readelf -h` 确认 ABI，armv7 用 12 字节步长 |
| unidbg 里 `FindClass` 返回 null | 类没进 VM 或路径不对 | `vm.resolveClass` 注册，检查 `Ljava/lang/String;` 拼写 |
| 静态找到的校验函数从不被调用 | 那只是壳的转发桩 | 跟 `RegisterNatives` 的 `fnPtr`，或看 `.init_array` 回调 |

## 进阶方向

- 用 D810、ollvm-deobfuscation 这类 IDA 插件做平坦化还原，配合 Triton 符号执行求 `state` 序列。
- unidbg 补环境工程化：把 `JNIEnv` 槽、`libc`、`liblog`、`pthread` 的缺失调用逐层补齐，形成可复用的 board。
- ARM64 PAC/BTI 对 hook 与 ROP 的影响：`bti c` 要求跳转目标合法，inline hook 需要处理签名与落地页。
- 自定义 linker / 内存加载壳：跟踪 `android_dlopen_ext`、`mprotect`，在解密完成后 dump 并重建 ELF。
- JNI 临界区（`GetPrimitiveArrayCritical`）与直接缓冲区（`NewDirectByteBuffer`）常被用来藏明文，hook 这些调用可直接拿 buffer。
- 商用 VMP/加固壳与 OLLVM 的组合，通常要结合 trace 与内存比对，单靠静态不够。

## 参考来源

- Oracle《Java Native Interface Specification》——JNI 函数表顺序、`JNINativeMethod` 与 `RegisterNatives` 的权威定义
- Android Developers《Android ABIs》与 NDK `jni.h`——各 ABI 的调用约定、对齐要求与符号修饰
- AOSP `art/runtime/jni/` 源码——`JNI_OnLoad` 调用时机、`JavaVMExt::LoadNativeLibrary` 与函数表实现
- Obfuscator-LLVM 项目及其 `-fla/-sub/-bcf` pass 文档——平坦化、指令替换、虚假控制流的原始实现
- Frida 官方文档与 `frida-trace` 用法——`Interceptor`、`NativeFunction`、`Module.findExportByName`
- unidbg 与 LIEF 项目文档——`AndroidEmulator`、`DalvikModule`、`.init_array` 与重定位解析
