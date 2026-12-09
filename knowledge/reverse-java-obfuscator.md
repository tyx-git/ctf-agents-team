---
title: CTF Reverse - Java 混淆器逆向
categories: ["reverse"]
topics:
  - ProGuard / R8 名称混淆与 Mapping.txt 还原
  - Allatori 字符串加密与控制流打平
  - Stringer / Zelix KlassMaster / DashO 特征识别
  - Java Agent + ClassFileTransformer 动态 dump
  - CFR / Procyon / Fernflower 反编译对比
signals:
  - 类名方法名全是 a / b / a()，但字符串常量完整保留
  - 常量池里字符串是乱码，<clinit> 里出现统一解密调用
  - 方法体被 switch 打平、局部变量表被清空
  - 类中出现 Class.forName + getMethod().invoke() 反射链
  - 附件附带 Mapping.txt / mapping.txt / proguard.map
  - 出现 com.allatori / com.preemptive / Stringer 等包名残留
load_when: 拿到 .jar/.apk 反编译后发现符号被重命名、字符串加密或控制流被 flatten，需要还原可读逻辑时。
---

# CTF Reverse - Java 混淆器逆向

> **适用版本**：ProGuard 7.x / R8 8.x+、Allatori 7.x–8.x、Stringer 5.x–9.x、Zelix KlassMaster 21+、DashO 11–12、JDK 8/11/17/21
> **最后更新**：2026-12-08
> **覆盖**：名称混淆、字符串加密、控制流混淆、反射调用、类加密、动态 dump 与反编译对比
> **参考**：Guardsquare 官方文档、Allatori 官网、ZKM 文档、PreEmptive DashO 文档、CFR/Procyon 仓库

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

拿到 Java 逆向题先做三件事：判断是纯名称混淆还是带加密、判断是否有运行时解密（决定要不要上 agent）、判断有没有泄露的映射文件。名称混淆只影响可读性，逻辑还在；字符串加密和控制流打平才需要写解混淆代码。用 `javap -p -c` 看常量池和 `<clinit>` 是最快的入口——加密器的解密调用几乎一定出现在 `<clinit>` 或静态工具类里。

APK 场景先看 `classes.dex` 里的字符串是否可读：R8 默认保留字符串字面量（除非开了 `-obfuscate-strings` 或 `-keepclassmembers` 外的激进选项），所以「符号全乱、字符串可读」基本就是 ProGuard/R8；反之「符号尚可、字符串全乱」就要怀疑 Allatori/ZKM/Stringer。

| 题目特征 | 推断 |
|---|---|
| 类名 `a.a.a()`、`SourceFile` 为 `SourceFile`（真实文件名被抹）、无 `LineNumberTable` | ProGuard / R8 名称混淆，重点找残留字符串与入口 |
| 目录里附带 `Mapping.txt`、`mapping.txt`、`proguard.map`、`configuration.txt` | 直接逆映射还原，先跑 `retrace` 再谈逆向 |
| 常量池字符串全是 `\u00xx` 乱码，`<clinit>` 里循环调用同一个静态方法 | 字符串加密（Allatori / Stringer / ZKM 都可能） |
| 方法体只有 `switch` + 状态变量跳转，真实逻辑被打散到多个 `case` | 控制流打平（Allatori 的 flow obfuscation、ZKM 的 control flow） |
| 出现 `com.allatori`、`Allatori`、`Stringer`、`com.preemptive`、`ZKM` 字样 | 对应厂商特征串，直接对号入座 |
| 大量 `Class.forName("...")` + `getMethod("...").invoke(...)` + `new Object[]{...}` | ZKM 反射混淆，字符串同时被加密 |
| 类文件 `Major version` 异常、`ClassLoader` 自定义、`defineClass` 调用 | DashO 类加密，需在 `defineClass` 处 dump |
| APK 中 `assets/` 有 `.dat`/`.bin` 且 `Application` 类自定义 `ClassLoader` | 壳或类加密，先脱壳再谈混淆 |
| 反编译出现 `// This method has been removed by ProGuard` 或空方法体 | `-assumenosideeffects` / 方法被删，逻辑可能在调用方内联 |

## 核心知识点

### ProGuard / R8：名称混淆与 Mapping 还原

ProGuard 的默认策略是把类、方法、字段重命名为 `a`、`b`、`a()`、`a`，但**字符串常量默认保留**，`-keep` 规则命中的类（入口、`Activity`、`Serializable`、注解、反射目标）保持原名。所以典型产物是「`Main` 还在、其余全是 `a.a.a()`」。`SourceFile` 属性会被重写为 `SourceFile`（字面值），`LineNumberTable` 默认删除（`-keepattributes SourceFile,LineNumberTable` 可保留）。

R8 比 ProGuard 更激进：默认开启 **内联（inlining）**、**类合并（class merging）**、**成员裁剪**，因此方法可能整体消失、多个类被合并成一个 `a`，栈帧里的方法名和源码对不上。R8 的 `Mapping.txt` 是唯一可靠还原依据，格式为：

```
com.example.Main -> a.a:
    void main(java.lang.String[]) -> a
    int check(java.lang.String) -> b
```

行内 `原始名 -> 混淆名:` 表示类映射，缩进行表示成员映射。拿到 `Mapping.txt` 后不需要逆向：用 `retrace`（R8 自带 `retrace.jar`）或 ProGuard 的 `retrace` 把崩溃栈/日志还原成原名；若只有 jar 没有 map，就用「字符串引用 + 调用图」反推——入口类通常保留 `Main`/`Activity`/`onCreate`，从那里顺着 `getstatic`/`invoke` 走。

APK 中 R8 全模式（`android.enableR8.fullMode=true`）还会移除 `-dontoptimize` 语义、做 API modeling，导致某些反射调用被替换为直接调用，这是 R8 与 ProGuard 行为差异的主要坑。

### Allatori：字符串加密 + 控制流打平

Allatori 的默认配置做四件事：重命名、**字符串加密**、**控制流混淆（flow obfuscation）**、**水印**。字符串加密后，所有 `ldc "..."` 变成 `ldc <密文>` + 调用一个静态解密方法（常见签名 `private static String a(String s)` 或 `String a(String, int)`）。解密通常在 `<clinit>` 或首次使用时触发，密文形态是 `\u00e9\u00b1...` 之类的不可读 Unicode。

控制流打平表现为：方法被改写成 `int i = <常数>; while (true) { switch (i) { case 0: ...; i = 3; break; case 3: ... } }`，原本顺序执行的语句被切成 case 块，`goto` 用状态变量模拟。`javap -c` 会看到大量 `tableswitch`/`lookupswitch` 和重复的 `goto`。这种打平不影响语义，但让反编译器的结构还原失效，需要手工重建或跑 de-flatten 脚本。

识别残留：老版本会在常量池留下 `com/allatori/...` 或 `Allatori` 字符串，新版本可能已清除；水印藏在 `String` 常量或 `SourceFile` 里。破解顺序是「先解字符串（为了看逻辑）→ 再处理打平（为了看结构）」。

### Stringer：每个字符串一个类，逐字符解密

Stringer（Javatool）的产物特征是**每个被加密的字符串生成一个独立的 `C`/`B`/`C_<n>` 类**，类里有一个 `decrypt(String, int)` 或 `decrypt(int, int)` 方法，用 `charAt(i)` 逐字符做 XOR/加减。形式大致是：

```java
// 反编译后
public static String decrypt(String s, int key) {
    char[] c = s.toCharArray();
    for (int i = 0; i < c.length; i++) {
        c[i] = (char)(c[i] ^ key ^ (i % 3));
    }
    return new String(c);
}
```

调用点形如 `C.decrypt("\u00a3\u00b1...", 42)`。因为每个字符串一个类，`classes.dex`/jar 里会有成百上千个只有几行的类，这是最直观的信号。破解不需要重写算法：在 `decrypt` 的 `return` 处下断点（IDE 远程调试或 `jdb`），或直接用 ASM 生成一个 runner 调用这些静态方法批量打印。批量解密时注意 `decrypt` 可能是 `private`，用反射 `setAccessible(true)`。

### Zelix KlassMaster：反射调用 + 数组化字符串

ZKM 的强项是**字符串加密 + 控制流混淆 + 反射调用**。典型形态：字符串不直接在 `ldc`，而是先构建一个 `String[]`（或 `Object[]`），在 `<clinit>` 里整体解密后存成静态字段，用 `getstatic` + 数组下标取；方法调用被改成 `Class.forName("a.b.c").getMethod("d", new Class[]{String.class}).invoke(null, new Object[]{arg})`。

`javap` 里会看到 `anewarray java/lang/String`、`aastore`、以及 `invokevirtual java/lang/reflect/Method.invoke`。反射链的另一半（类名、方法名）本身也是加密的，所以要先解字符串才能拼出完整调用。ZKM 还有 **exception obfuscation**：插入假的 `try/catch` 和 `throw` 扰乱控制流，`-c` 输出里会出现不可能到达的 `athrow`。

破解思路：字符串用「`<clinit>` 后 `getstatic` 拿数组」的方式取；反射调用可以直接在运行时用 `-verbose:class` 观察加载的类名，或在 `Method.invoke` 处下断点打印 `this.getName()`。

### DashO：`com.preemptive` 与类加密

DashO（PreEmptive）的字符串加密会生成一个解密类，包名常残留 `com/preemptive/...`（旧版）或自定义的 `StringDecryptor`。更强的模式是 **class encryption**：类被加密后以资源形式存放，运行时由自定义 `ClassLoader`（`EncryptedClassLoader`）在 `defineClass` 前解密。特征：`ClassLoader` 子类里出现 `defineClass(String, byte[], int, int)` 调用，且 `byte[]` 来自读取资源/文件而非网络。

处理这类必须动态 dump：在 `defineClass` 前后 dump 字节码。若是纯字符串加密，仍可用「`<clinit>` 后取静态字段」的静态法。DashO 还有 **control flow**（`if` 重写为等价但不可读的形式）和 **overload induction**（多个方法共用同一名字不同签名），后者会让反编译器输出 `a()`、`a(int)`、`a(String)` 混淆。

## 攻击链与解题流程

### Step 1：确认混淆器与是否有映射泄露

> **目的**：决定是「直接还原」还是「写解混淆」，避免一上来就硬啃。
> **命令**：`unzip -l target.jar`；`find . -iname "*mapping*" -o -iname "*.map"`；`javap -p -c -v -cp target.jar a.a | head -80`
> **失败分支**：`javap` 报 `Illegal class name` 或版本不支持 → 换 JDK 版本（class 版本 61=17、55=11、52=8）；jar 被加密/壳化 → 先走脱壳（见变体表）。

### Step 2：静态提取常量池与 `<clinit>`

> **目的**：定位字符串解密入口和反射链，判断加密类型。
> **命令**：`javap -v -p -cp target.jar <Class> | grep -A200 "Constant pool"`；重点看 `String` 项是否可读、`Methodref` 是否指向 `decrypt`。
> **失败分支**：常量池字符串全是 `\uXXXX` 且找不到解密方法 → 解密逻辑被内联到每个调用点，改用动态断点法。

### Step 3：反编译对比（CFR / Procyon / Fernflower）

> **目的**：不同反编译器对同一字节码的结构还原能力不同，交叉验证能省大量时间。
> **命令**：`java -jar cfr.jar target.jar --outputdir out_cfr`；`java -jar procyon-decompiler.jar -o out_procyon target.jar`；IDEA 内置 Fernflower 直接拖入。
> **失败分支**：三者输出都乱 → 说明是控制流打平，先做 de-flatten 或走动态。

### Step 4：写 Java Agent dump 解密后的字节码

> **目的**：在 `defineClass` 之前拿到明文 class（对付类加密、运行时解密、动态生成类）。
> **命令**：`java -javaagent:dump.jar -jar target.jar`，agent 内用 `ClassFileTransformer` 把 `classfileBuffer` 落盘。
> **失败分支**：agent 未生效 → 检查 `MANIFEST.MF` 的 `Premain-Class`、`Can-Retransform-Classes: true`；目标用了自己的 `ClassLoader` 且不走 `defineClass`（如 `Unsafe.defineAnonymousClass`）→ 改 hook `ClassLoader.findClass` 或 `Unsafe`。

### Step 5：批量解密字符串并回填

> **目的**：把乱码常量还原成可读文本，恢复逻辑语义。
> **命令**：用 ASM/反射调用解密方法批量输出（见脚本模板），生成 `decrypted.txt` 后与反编译结果对照。
> **失败分支**：解密依赖运行时状态（如 `System.currentTimeMillis()`、资源文件）→ 必须在真实进程中跑，不能离线调用。

### Step 6：重建控制流并定位校验逻辑

> **目的**：从打平的 `switch` 中还原真实的 if/for 结构，找到 flag 校验点。
> **命令**：手工梳理 `switch` 状态转移表，或用 `deflat`（KouroshRostami/deflat）自动处理；关注 `String.equals`、`MessageDigest`、`Base64`、`Random` 种子。
> **失败分支**：状态机有反调试（`Thread.currentThread().getStackTrace()` 检查调用方）→ 先 patch 掉检查或改用动态调试绕过。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| Mapping.txt 泄露 | APK/题目附件带 `mapping.txt` | `retrace` 或手工逆映射 | 最快路径，先找再逆 |
| R8 full mode 内联 | `android.enableR8.fullMode=true` | 从调用方找被内联的逻辑 | 方法消失不等于逻辑消失 |
| Allatori 字符串加密 | `<clinit>` 统一调用解密 | 断点 / 反射批量解密 | 密文常见 `\u00e9` 类字符 |
| Allatori 控制流打平 | 方法体只剩 `switch` | `deflat` 或手工状态表 | 语义不变，只是结构丢失 |
| Stringer 一类一字符串 | 大量 3–10 行的小类 | 反射调用 `decrypt` | 类名多为 `C`/`B`/`C_n` |
| ZKM 反射调用 | `Class.forName` + `invoke` | 解字符串后拼调用 / hook `Method.invoke` | 注意 `new Object[]{}` 参数数组 |
| ZKM 异常混淆 | 假 `try/catch`、不可达 `athrow` | 忽略异常边，只看正常边 | 反编译器可能报错 |
| DashO 类加密 | 自定义 `ClassLoader` + `defineClass` | Agent 在 `defineClass` 前 dump | 必须动态 |
| DashO 方法重载归纳 | 同名不同签名大量出现 | 按签名区分，看调用点参数 | 反编译输出同名易混 |
| 壳（360/梆梆/爱加密） | `Application` 替换、`attachBaseContext` 加载 dex | 脱壳（FRIDA-DEXDump / youpk） | 脱壳后再看混淆 |
| 字符串在资源文件 | `assets/*.dat`、`res/raw` | 找读取资源的 `InputStream` | 常与自定义解密配合 |
| 反射 + 动态代理 | `Proxy.newProxyInstance` | hook `InvocationHandler.invoke` | 逻辑藏在 handler 里 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| JDK `javap` | 17/21 | 看常量池、字节码、属性表 |
| CFR | 0.152 | 反编译，结构还原能力强 |
| Procyon | 0.6.0 | 反编译，对泛型/枚举友好 |
| Fernflower / IDEA | IDEA 2023+ | 内置反编译器，日常首选 |
| jadx | 1.4.7+ | APK/DEX 反编译，自带 deobf 开关 |
| ASM | 9.6 | 字节码读写、批量解密 runner |
| `retrace.jar` | R8 8.x | Mapping.txt 栈还原 |
| `deflat` | 0.3 | 控制流打平自动还原 |
| `jclasslib` | 6.x | GUI 查看常量池/属性 |

**Java Agent：dump 解密后的 class（完整可编译）**

```java
// DumpAgent.java
import java.io.*;
import java.lang.instrument.*;
import java.security.ProtectionDomain;

public class DumpAgent {
    public static void premain(String args, Instrumentation inst) {
        final String outDir = args == null ? "dump" : args;
        new File(outDir).mkdirs();
        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String className,
                                    Class<?> classBeingRedefined,
                                    ProtectionDomain pd, byte[] buf) {
                if (className == null) return null; // 跳过 lambda/匿名
                try {
                    File f = new File(outDir, className.replace('/', '.') + ".class");
                    f.getParentFile().mkdirs();
                    try (FileOutputStream fos = new FileOutputStream(f)) {
                        fos.write(buf);
                    }
                } catch (IOException e) {
                    System.err.println("[dump] " + className + " -> " + e);
                }
                return null; // 不修改字节码
            }
        });
    }
}
```

```text
# MANIFEST.MF（必须含 Premain-Class，否则 agent 静默不生效）
Manifest-Version: 1.0
Premain-Class: DumpAgent
Can-Retransform-Classes: true
Can-Redefine-Classes: true
```

```bash
# 编译与打包（agent 的 jar 不能带依赖，保持最小）
javac -d . DumpAgent.java
jar cfm dump.jar MANIFEST.MF DumpAgent.class
# 运行目标：注意 -javaagent 必须在 -jar 之前
java -javaagent:dump.jar=dump_out -jar target.jar
# APK 场景没有 premain，改用 frida hook ClassLoader / dex  dump
```

**Python：批量调用静态解密方法（离线，适用于 Stringer/Allatori）**

```python
# 依赖：pip install jpype1，且本机有 JVM
import jpype, jpype.imports
jpype.startJVM(classpath=["target.jar"])
from java.lang import Class
from java.lang.reflect import Modifier

def decrypt_class(cls_name, method_name, cipher, key=None):
    c = Class.forName(cls_name)
    m = c.getDeclaredMethod(method_name, Class.forName("java.lang.String"))
    m.setAccessible(True)
    inst = None
    if not Modifier.isStatic(m.getModifiers()):
        inst = c.getDeclaredConstructor().newInstance()
    return str(m.invoke(inst, cipher) if key is None else m.invoke(inst, cipher, key))

# 示例：枚举 jar 内所有类的 decrypt 方法并批量解密常量
# 生产用法建议用 ASM 扫常量池，再按 (类,方法,密文) 三元组调用
```

**PowerShell：快速批量反编译 + 关键字过滤（Windows 取证/比赛机）**

```powershell
param([string]$Jar, [string]$Out = ".\decompiled")
New-Item -ItemType Directory -Force -Path $Out | Out-Null
# CFR 反编译
java -jar .\cfr.jar $Jar --outputdir $Out 2>$null
# 找可疑字符串/调用
Get-ChildItem $Out -Recurse -Filter *.java |
  Select-String -Pattern 'forName|getMethod|invoke\(|decrypt|Base64|MessageDigest|equals\(' |
  Select-Object Path, LineNumber, Line |
  Export-Csv .\hits.csv -NoTypeInformation -Encoding UTF8
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 用了错误 JDK 版本 | `javap` 报 `Unsupported class file major version` | `javap -v` 看 major：52=8/55=11/61=17/65=21，换对应 JDK |
| 把 R8 内联当成方法丢失 | 反编译里找不到校验函数 | 在调用方搜 `equals`/`MessageDigest`，或看 Mapping 是否有该方法 |
| Agent 未生效 | 无 dump 输出、无报错 | 检查 `Premain-Class`、`-javaagent` 位置在 `-jar` 前、`Can-Retransform-Classes` |
| dump 到的是加密前字节码 | dump 文件仍是乱码 | 改为 hook 自定义 `ClassLoader.defineClass` 或在 `<clinit>` 后取字段 |
| 反射调用参数类型写错 | `NoSuchMethodException` | 用 `getDeclaredMethods()` 打印全部签名，注意基本类型 `int.class` 与 `Integer.class` 不同 |
| 离线调用解密失败 | 抛 `NullPointerException` 或返回 null | 解密依赖静态初始化/资源，改在真实进程内调用 |
| 混淆器版本误判 | 按 Allatori 处理但实际是 ZKM | 对比 `decrypt` 签名、是否有反射链、是否有 `com.*` 残留 |
| 忽略 `SourceFile` 与行号 | 栈还原对不上源码 | `javap -v` 看 `SourceFile` 属性，Mapping 还原时按方法签名而非行号 |
| APK 多层 dex 未全看 | 只分析了 `classes.dex` | `unzip -l` 看 `classes2.dex`…，jadx 会全部加载 |
| 反编译器差异导致误判 | CFR 能编译、Procyon 报错 | 三家交叉对比，以字节码 `javap -c` 为准 |

## 进阶方向

- **自动化 deobfuscation 流水线**：把「常量池扫描 → 反射调用解密 → 常量回填 → de-flatten」串成脚本，参考 `deflat`、`simplify`（java-deobfuscator）的插件式架构。
- **符号执行去混淆**：用 angr/Triton 思路对 Java 字节码做符号执行，自动求 `switch` 状态机的可达路径与字符串解密结果。
- **APK 壳与 VMP**：从 DexClassLoader 到抽取壳（方法体 `nop` + 运行时回填），需要 FRIDA hook `OpenDexFile`/`DefineClass`。
- **Kotlin/Compose 编译产物**：R8 对 Kotlin inline/metadata 的处理会产生 `$$serializer` 之类符号，逆向时需结合 `kotlin.Metadata` 注解还原。
- **水印与反逆向对抗**：Allatori 水印提取、ZKM 的 anti-tamper 检测（校验 class 哈希）绕过思路。

## 参考来源

1. [ProGuard Manual — Guardsquare](https://www.guardsquare.com/manual/home) — 访问于 2026-12-08
2. [Shrinking, Optimizing and Obfuscating with R8 — Android Developers](https://developer.android.com/build/shrink-code) — 访问于 2026-12-08
3. [Retrace — Guardsquare](https://www.guardsquare.com/manual/tools/retrace) — 访问于 2026-12-08
4. [Allatori Java Obfuscator — 官方文档](https://allatori.com/doc.html) — 访问于 2026-12-08
5. [Zelix KlassMaster — 官方文档](https://www.zelix.com/klassmaster/docs/) — 访问于 2026-12-08
6. [PreEmptive DashO — 官方文档](https://www.preemptive.com/products/dasho/documentation/) — 访问于 2026-12-08
7. [CFR — Another Java Decompiler](https://www.benf.org/other/cfr/) — 访问于 2026-12-08
8. [Procyon — Java Decompiler](https://github.com/mstrobel/procyon) — 访问于 2026-12-08
