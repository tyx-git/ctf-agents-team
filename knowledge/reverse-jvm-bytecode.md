---
title: CTF Reverse - JVM 字节码：class 结构、反编译与 Spring Boot 分层
categories:
  - reverse
topics:
  - Java
  - class 文件
  - 常量池
  - StackMapTable
  - jadx
  - CFR
  - Spring Boot
  - JNI
signals:
  - CAFEBABE
  - .class
  - .jar
  - BOOT-INF
  - 常量池
  - javap
  - jadx
load_when: 附件是 .class/.jar/.war、Spring Boot fat jar，或需要核对字节码版本、常量池、反编译失败原因、JNI 调用与重打包时加载。
---

# CTF Reverse - JVM 字节码：class 结构、反编译与 Spring Boot 分层

> **适用版本**: Java 8–25（class 52–69），jadx 1.5.x，CFR 0.152，Procyon 0.6，Spring Boot 2.7–3.4，ASM 9.7
> **最后更新**: 2026-12-14
> **覆盖**: class 文件布局与版本、常量池标签、StackMapTable 与校验失败、反编译工具取舍、Spring Boot fat jar 分层、Java 17+ 新结构、JNI 注册表
> **参考**: JVM 规范第 4 章、ASM 文档、jadx、CFR、Spring Boot 文档、ProGuard 手册
> **边界**: Android dex 与 APK 见 `knowledge/mobile-android-reverse.md`；Kotlin/Compose 混淆见 `knowledge/reverse-kotlin-*.md`；JNI 原生层逆向见 `knowledge/reverse-native-*.md`。

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

JVM 题的附件形态很固定，先看容器再看内容：

- `.class`：单文件，前 4 字节 `CA FE BA BE`。
- `.jar`：zip，内含 `META-INF/MANIFEST.MF` 与类文件。
- `.war`：zip，`WEB-INF/classes` 与 `WEB-INF/lib`。
- Spring Boot fat jar：zip，`BOOT-INF/classes`、`BOOT-INF/lib`、`org/springframework/boot/loader`。
- dex/apk：不是 JVM 字节码，走 Android 工具链。

```bash
file chall.class chall.jar
xxd -l 8 chall.class
unzip -l chall.jar | head -30
unzip -l chall.jar | grep -E 'BOOT-INF|MANIFEST' | head
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 头部 `CAFEBABE` 且版本 `00 34` | Java 8（52） | 用 Java 8 工具链 |
| 版本 `00 3D` | Java 17（61） | 反编译器需支持 records/sealed |
| jar 里有 `BOOT-INF/` | Spring Boot fat jar | 先解 `BOOT-INF/classes` |
| 类名形如 `a/b/c` 且方法名 `a`、`b` | ProGuard 混淆 | 先看反射与字符串 |
| 类里有大量 `invokedynamic` | Java 8+ 字符串拼接/lambda | 反编译器要支持 indy |
| 出现 `VerifyError` | 字节码被改坏或版本不符 | 用 `javap -v` 定位 |

判读要点：`VerifyError` 大多是「改了 class 但没同步更新 StackMapTable」，不是工具问题。先 `javap -v` 看方法属性，再决定是改字节码还是换反编译器。

## 核心知识点

### 1. class 文件布局与版本

class 文件是「严格顺序 + 变长表」的二进制：

| 区段 | 内容 | 逆向价值 |
| --- | --- | --- |
| magic | `CAFEBABE` | 快速判型 |
| minor/major version | 主版本号 | 决定可用特性与工具 |
| constant_pool | 常量表（变长） | 字符串、类名、方法名都在这里 |
| access_flags | 类/接口/可见性 | 判断是否接口、是否 final |
| this_class/super_class | 类索引 | 继承关系 |
| interfaces | 接口索引表 | 类型约束 |
| fields | 字段表（含属性） | 成员布局 |
| methods | 方法表（含 Code 属性） | 逻辑主体 |
| attributes | 类级属性 | 注解、内部类、签名 |

**为什么这么排**：前两行是「文件身份」，决定用什么工具；常量池紧跟其后，因为后续所有索引都指向它；中间四行是「类型结构」，描述类长什么样；最后两行是「代码与元数据」，逻辑与注解在这里。做题顺序：先读版本，再 `javap -v` 看常量池与方法，最后才逐条读 Code。

版本号对照（主版本 = Java 版本 + 44）：Java 8=52、11=55、17=61、21=65、25=69。高版本 class 在低版本 JVM 上会抛 `UnsupportedClassVersionError`，这是「跑不起来」最常见的原因。

`-target` 与 `-source` 可以不一致：源码用新语法、目标版本设低，编译会失败或生成警告。CTF 里偶见「版本号被手工改低」的题，改回正确值才能加载。

`Code` 属性里包含 `max_stack`、`max_locals`、字节码数组、异常表与属性表。改字节码后必须同步 `max_stack`，否则校验器会拒绝。

`access_flags` 的每一位都有含义：`0x0001` public、`0x0010` final、`0x0200` interface、`0x0400` abstract、`0x1000` synthetic。`synthetic` 位常见于编译器生成的桥接方法与 lambda 体，看到它就要怀疑「源码里没有这段」。

类级属性里最值得看的是 `InnerClasses`（内部类映射）、`EnclosingMethod`（局部/匿名类的宿主）、`Signature`（泛型擦除前的类型）、`RuntimeVisibleAnnotations`（注解，常藏提示）与 `BootstrapMethods`（indy 的引导方法）。属性顺序不固定，解析时按 `attribute_name_index + length` 跳过，不能假设固定偏移。

字段与方法的「描述符」是类型信息：`I` int、`Z` boolean、`[B` byte 数组、`Ljava/lang/String;` 对象、`(ILjava/lang/String;)V` 方法签名。读 `javap -v` 时先翻译描述符，再理解逻辑，能少走很多弯路。

### 2. 常量池：14 种标签与动态常量

常量池是「索引 → 常量」的表，第一项是「池大小 + 1」，索引从 1 开始：

| 标签 | 名称 | 内容 |
| --- | --- | --- |
| 1 | Utf8 | 字符串（类名、方法名、描述符） |
| 3 | Integer | 32 位整数 |
| 4 | Float | 32 位浮点 |
| 5 | Long | 64 位整数（占两个槽） |
| 6 | Double | 64 位浮点（占两个槽） |
| 7 | Class | 指向 Utf8 的类名索引 |
| 8 | String | 指向 Utf8 的字符串 |
| 9 | Fieldref | 字段引用 |
| 10 | Methodref | 方法引用 |
| 11 | InterfaceMethodref | 接口方法引用 |
| 12 | NameAndType | 名字 + 描述符 |
| 15 | MethodHandle | 方法句柄 |
| 16 | MethodType | 方法类型 |
| 17 | Dynamic | 动态常量（condy） |
| 18 | InvokeDynamic | 动态调用点 |
| 19 | Module | 模块（Java 9+） |
| 20 | Package | 包（Java 9+） |

**为什么这么排**：前六行是「字面量与字符串」，是提取 flag 与提示语的主要来源；中间六行是「引用」，构成调用图；后六行是「动态与模块」，Java 7+ 才出现，反编译器支持程度不一。做题时先扫 Utf8 与 String，往往直接看到加密后的字符串或提示。

`Long`/`Double` 占两个槽位，索引会跳号——解析器必须处理，否则后续全部错位。

`Dynamic`（标签 17）是常量层面的 invokedynamic，常用于「常量折叠 + 工厂方法」；`InvokeDynamic`（18）是调用点，Java 8 的 lambda 与字符串拼接都走它。

`Module`/`Package`（19/20）只在 module-info.class 出现，普通类不会有。

字符串混淆（Allatori、Zelix）常把字符串拆成「常量池里的字符 + 运行期解码」，`javap -v` 能看到解码方法名，顺着它找还原逻辑。

`MethodHandle`（15）与 `MethodType`（16）是 Java 7 引入的，用于把方法当值传递；它们的 `reference_kind` 有 9 种（`getField`/`getStatic`/`invokeVirtual`/`newInvokeSpecial` 等），逆向时看到它就知道「这里有反射式调用」。

常量池的数量由 `constant_pool_count` 决定，索引范围是 `1 .. count-1`。解析时注意两点：`Utf8` 用「u2 长度 + 字节」，不是 null 结尾；`Long`/`Double` 之后的一个索引是「保留槽」，值为 0，不占实际条目。

字符串去混淆的实操路径：先在 `javap -v` 里找到「静态初始化 `<clinit>` 中调用 decode 的循环」，再定位 decode 方法，最后用 Python/Java 复刻解码；若 decode 本身被混淆（如 `char ^ key`），直接跑一遍原程序 dump 出字符串更快。

### 3. 字节码、栈帧与 StackMapTable

JVM 字节码是「操作数栈 + 局部变量表」的栈式指令：

| 指令族 | 示例 | 用途 |
| --- | --- | --- |
| 加载/存储 | `aload_0`、`istore_1` | 局部变量与栈之间搬运 |
| 常量 | `ldc`、`bipush`、`sipush` | 压入常量 |
| 运算 | `iadd`、`lxor` | 算术与位运算 |
| 调用 | `invokevirtual`、`invokestatic`、`invokedynamic` | 方法调用 |
| 跳转 | `ifeq`、`goto`、`tableswitch` | 控制流 |
| 对象 | `new`、`checkcast`、`instanceof` | 对象与类型 |
| 返回 | `ireturn`、`areturn`、`return` | 方法返回 |

**为什么这么排**：前四行是「数据搬运与计算」，构成表达式主体；后三行是「控制流与对象」，构成分支与调用。做题时先看 `invoke*` 找调用关系，再看跳转找校验分支，最后才读运算细节。

`StackMapTable` 是 Java 6+ 引入的「类型校验表」，记录每个跳转点的栈与局部变量类型。改字节码后没更新它，加载时抛 `VerifyError: Expecting a stackmap frame at branch target`。

绕过校验的几种方式：用 `-noverify` 启动（Java 8 后基本无效）、用 ASM 重新生成 `StackMapTable`、或直接把版本号降到 50（Java 6）以下让校验器跳过——最后一招在 CTF 里很常见，但会失去新特性。

`tableswitch`/`lookupswitch` 是「状态机型校验」的典型结构，`javap -c` 能看到跳转表；配合 CFR 的 `--decodestringswitch` 能把字符串 switch 还原得更可读。

`invokedynamic` 的引导方法（bootstrap method）在常量池里，`javap -v` 会打印 `BootstrapMethods` 属性，lambda 与字符串拼接都能从这里还原。

局部变量表（`LocalVariableTable`）是调试属性，strip 后就没有；变量名会变成 `var1`、`var2`。

异常表（`ExceptionTable`）的每一项是 `{start_pc, end_pc, handler_pc, catch_type}`，语义是「`[start_pc, end_pc)` 内抛出的指定类型跳到 `handler_pc`」。try/catch/finally 在字节码里就是这张表加若干 `athrow`；`finally` 通常被复制成多份 handler，读反编译结果时别被重复代码迷惑。

`wide` 指令用于扩展局部变量索引到 16 位；`tableswitch`/`lookupswitch` 用于密集与稀疏的 switch，两者的字节对齐规则不同（`lookupswitch` 有 4 字节对齐填充），手工改字节码时最容易在这两个指令上把偏移算错。

`StackMapTable` 的 frame 类型有 `same_frame`、`append_frame`、`full_frame` 等，`full_frame` 显式列出全部 locals 与 stack。ASM 的 `COMPUTE_FRAMES` 会自动重算它，是最省事的补救方式；手工改一个跳转点，通常要连带改它之后所有 frame。

### 4. 反编译工具：jadx、CFR、Procyon 与 Fernflower

反编译器的输出质量差异很大，按「目标语言特性」选：

| 工具 | 优势 | 短板 |
| --- | --- | --- |
| jadx | 一站式（class/dex/jar），GUI 友好 | 复杂控制流会生成 `goto` |
| CFR | 对 Java 8+ 特性支持好，命令行稳定 | 输出较冗长 |
| Procyon | lambda/indy 还原好 | 更新慢 |
| Fernflower（IDEA） | 与 IDE 集成，可读性高 | 不单独发布 |
| `javap -c -v` | 权威字节码视图 | 无高级结构 |
| ASM/Byte Buddy | 可编程读写 | 需自己写逻辑 |

**为什么这么排**：前三行是「通用反编译器」，覆盖大多数题；第四行是「IDE 内置」，质量高但不易脚本化；后两行是「字节码层」，用于反编译器失败时兜底。做题顺序：jadx 或 CFR 先跑一遍，遇到 `goto` 地狱换 Procyon，仍不行就退回 `javap` 读字节码。

jadx 的常用参数：`--deobf` 还原混淆名、`--show-bad-code` 显示反编译失败的代码、`-d out` 指定输出目录。`--show-bad-code` 很有用——它会把「反编译失败」的地方以伪代码形式保留，而不是直接跳过。

CFR 的 `--decodestringswitch` 把字符串 switch 还原成 `switch` 语句，`--sugarboxing` 还原装箱，`--comments false` 去掉注释。

反编译失败常见原因：`StackMapTable` 缺失、字节码被自定义 ClassLoader 加密、方法体被裁剪。第一种补表，第二种找解密逻辑，第三种只能读字节码。

`javap -v` 的 `Code` 段是「唯一权威」，反编译器的输出都可能失真；关键判断（比如常量值、比较顺序）以 `javap` 为准。

jadx 的批处理模式适合脚本化：`jadx -d out --deobf --show-bad-code input.jar`，`--no-res` 跳过资源、`--no-imports` 去掉 import、`--threads-count 4` 提速。对单个 class，`jadx -d out file.class` 也能直接出源码。

CFR 的 `--sugarboxing` 还原自动装箱、`--comments false` 去注释、`--hideutf` 处理非 ASCII；Procyon 用 `-o out -j`（反汇编）在反编译失败时给字节码级视图。三者对同一类可能给出不同结论，交叉比对是判断「哪份可信」的有效手段。

反编译器「看起来成功但语义错」的典型信号：方法体里出现凭空多出的 `synchronized`、`for(;;)` 与 `goto` 混杂、`switch` 被还原成 if-else 链、lambda 被还原成匿名内部类。出现这些信号时，回到 `javap -c` 逐条核对跳转与栈深度。

### 5. Spring Boot fat jar 分层

Spring Boot 的可执行 jar 不是标准布局：

| 路径 | 内容 | 处理方式 |
| --- | --- | --- |
| `BOOT-INF/classes/` | 应用类与资源 | 直接反编译 |
| `BOOT-INF/lib/` | 依赖 jar（嵌套） | 逐个解包 |
| `org/springframework/boot/loader/` | 启动器 | 看 `JarLauncher` 逻辑 |
| `META-INF/MANIFEST.MF` | `Main-Class`/`Start-Class` | 定位入口 |
| `BOOT-INF/classpath.idx` | 类路径顺序 | 判断依赖优先级 |

**为什么这么排**：前两行是「应用代码与依赖」，是逆向主体；第三行是「加载器」，决定嵌套 jar 怎么被读；第四行是「入口声明」，`Start-Class` 才是真正的 main；最后一行是「顺序」，影响同名类覆盖。做题时先读 `MANIFEST.MF` 找 `Start-Class`，再解 `BOOT-INF/classes` 反编译。

嵌套 jar 不能直接 `unzip` 展开：Spring Boot 用自己的 `LaunchedURLClassLoader` 读 `BOOT-INF/lib/*.jar`，标准工具看到的是「jar 里的 jar」。解包要逐层：先解外层，再对每个依赖 jar 单独解。

`Start-Class` 与 `Main-Class` 的区别：`Main-Class` 是 `JarLauncher`，`Start-Class` 是应用自己的入口。CTF 里校验逻辑通常在 `Start-Class` 指向的类里。

`BOOT-INF/classes` 里的资源文件（`application.properties`、模板、静态资源）也常藏 flag 或密钥。

Spring Boot 3.x 的 loader 结构与 2.x 略有不同（`loader/` 包内类名变化），但 `BOOT-INF` 布局一致。

解包命令组合：`unzip -q chall.jar -d outer && unzip -q outer/BOOT-INF/lib/<dep>.jar -d dep`；依赖多时用 `for j in outer/BOOT-INF/lib/*.jar; do unzip -q -o "$j" -d "lib/$(basename "$j" .jar)"; done`，再统一 `grep -r` 找目标类。

`classpath.idx` 记录依赖的加载顺序，同一类名在多个 jar 出现时，先命中的生效。CTF 里「打补丁的库」常放在靠前位置覆盖原库，核对 `classpath.idx` 能发现这种替换。

`application.properties`/`application.yml` 在 `BOOT-INF/classes` 里，常含 `spring.datasource.password`、自定义 flag 前缀；`META-INF/spring.factories` 与 `spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports` 决定自动配置，也是「隐藏初始化逻辑」的落脚点。

### 6. Java 17+ 的新结构：nestmates、records 与 sealed

新版本引入了新的 class 属性，反编译器支持程度不一：

| 特性 | 属性/结构 | 逆向影响 |
| --- | --- | --- |
| nestmates | `NestHost`/`NestMembers` | 内部类可互相访问私有成员，反编译可能显示「非法访问」 |
| records | `Record` 属性 + `invokedynamic` | 字段与访问器由编译器生成 |
| sealed | `PermittedSubclasses` | 继承关系受限，反编译可能丢子类 |
| 字符串拼接 | `invokedynamic` + `StringConcatFactory` | 反编译为 `+`，但字节码是 indy |
| switch 模式匹配 | `invokedynamic` + `SwitchBootstraps` | 反编译可能退化为 if-else |
| 模块系统 | `module-info.class` | 需要 `--module-path` 才能跑 |

**为什么这么排**：前两行是「访问控制与数据类」，影响反编译可读性；中间两行是「语法糖」，字节码与源码差异大；后两行是「运行方式」，决定能不能直接 `java -jar`。做题时先看版本号，17+ 的题要预期「反编译输出比源码丑」。

nestmates 的意义：Java 11 起，嵌套类访问私有成员不再生成 synthetic 桥接方法，而是用 `NestHost`/`NestMembers` 声明「同巢」。反编译器若不支持，会把私有访问显示成编译错误。

records 的字段是 `final`，访问器是 `record` 组件自动生成；反编译出来常是「构造器 + 一堆 getter」，与源码的 `record Point(int x, int y)` 差异大。

sealed 的 `PermittedSubclasses` 列出允许的子类，绕过「类型检查」的题要注意它。

`invokedynamic` 的字符串拼接在 `javap` 里是 `invokedynamic #x, 0 // InvokeDynamic #0:makeConcatWithConstants`，反编译器会还原成 `+`，但实际执行的是 `StringConcatFactory`。

nestmates 的判定规则：一个类若没有 `NestHost` 也没有 `NestMembers`，它自成「一巢」；`NestHost` 指向宿主，`NestMembers` 列出全部成员。反编译器不支持时，内部类访问外部类私有字段会被显示成「错误」，此时不要怀疑字节码，先换 jadx 1.5+ 或 CFR 0.152+。

records 的 `Record` 属性列出组件名与描述符，访问器方法名与字段同名；`equals/hashCode/toString` 是编译器生成的，反编译出来是一大段模板代码，读的时候直接跳过，重点看构造器与校验。

sealed 接口/类的 `PermittedSubclasses` 在类级属性里；若题目要求「只能某几个子类」，绕过点通常是「运行期用反射/Unsafe 造实例」，而不是改字节码。

### 7. JNI 与原生层衔接

Java 逻辑下沉到 `.so` 时，入口在 `JNINativeMethod` 表：

| 结构 | 内容 | 逆向价值 |
| --- | --- | --- |
| `JNINativeMethod` | `{name, signature, fnPtr}` 三元组 | 名字 → 函数地址映射 |
| `RegisterNatives` | 动态注册入口 | 找注册表即可拿到全部 native |
| `Java_*` 导出名 | 静态注册命名 | `nm -D` 直接可见 |
| `JNIEnv*` | 函数表指针 | 调 Java 方法的桥 |
| `jclass`/`jobject` | 引用类型 | 参数语义 |

**为什么这么排**：前两行是「注册方式」，静态注册靠命名约定、动态注册靠表；后三行是「运行时接口」，决定 native 怎么回调 Java。做题时先 `nm -D libfoo.so | grep Java_`，没有就搜 `RegisterNatives` 调用点。

静态注册的名字规则：`Java_包名_类名_方法名`，下划线转义为 `_1`，非 ASCII 用 `_0xxxx`。名字被混淆后仍可从 `RegisterNatives` 的表里恢复。

`JNINativeMethod` 的结构是「指针 + 指针 + 指针」连续数组，以 `name == nullptr` 结尾；在 IDA 里按指针数组解析即可。

native 方法常承担「解密字符串」「校验 license」的职责，Java 侧只留一个 `native boolean check(String)`。此时重点在 `.so`，Java 只是壳。

`JNIEnv` 的函数表在 `JNIEnv*` 指向的结构里，`GetStringUTFChars`、`NewStringUTF` 等函数的偏移固定，可用于识别字符串处理。

`JNINativeMethod` 的 `signature` 是描述符，例如 `(Ljava/lang/String;)Z`；`RegisterNatives` 的四个参数是 `JNIEnv*`、`jclass`、方法数组、数组长度。在 IDA 里，找 `RegisterNatives` 的调用点，把第三个参数当 `JNINativeMethod[]` 解析，就能一键拿到「Java 名 → 地址」的全表。

静态注册的 `Java_` 导出名会被 `javac -h` 生成的头文件固定；若 `nm -D` 只有 `JNI_OnLoad` 而没有任何 `Java_` 导出，几乎可以断定是动态注册，直接去 `JNI_OnLoad` 里找 `RegisterNatives`。

native 层常见反调试：`ptrace(PTRACE_TRACEME)`、读 `/proc/self/status` 的 `TracerPid`、检查 `frida` 端口。这些点也是绕过入口——patch 返回值或 hook 调用即可。

## 攻击链与解题流程

### Step 1：判定容器与版本

**前置条件**：拿到附件；有 `file`、`unzip`、`xxd`。

**命令**：

```bash
file chall.jar
unzip -l chall.jar | head -20
unzip -p chall.jar META-INF/MANIFEST.MF
xxd -l 8 chall.class 2>/dev/null
```

**预期输出**：确认是 jar/fat jar/单 class；版本号与 `Start-Class`/`Main-Class` 可见。

**失败分支**：

- 不是 zip → 可能是加密 jar 或自定义容器，看熵与魔数。
- jar 内类全在 `BOOT-INF` → fat jar，按第 5 节解包。
- 版本过高跑不起来 → 装对应 JDK，或降版本重打包。
- `file` 说是 zip 但 `unzip` 打不开 → 检查是不是「zip 里再套一层」的伪装，或用 `binwalk` 看偏移。

读 `MANIFEST.MF` 时注意换行折叠：每行 72 字节，续行以单个空格开头，`Start-Class` 可能被折成两行。手工拼回来时去掉续行首空格，否则类名会被拼错。

### Step 2：解包并定位入口

**前置条件**：已确认是 fat jar 或普通 jar。

**命令**：

```bash
mkdir -p out && cd out && unzip -q ../chall.jar
find . -name '*.class' | head -20
javap -p -c BOOT-INF/classes/com/example/Main.class | head -80
```

**预期输出**：类列表与入口方法的字节码，能看到 `main` 与校验调用。

**失败分支**：

- `javap` 报版本不支持 → 换 JDK 或 `javap` 版本。
- 类被加密 → 找 `ClassLoader` 子类或 `defineClass` 调用。
- 找不到 main → 看 `MANIFEST.MF` 的 `Start-Class`。
- `find` 结果为空 → 类可能在 `BOOT-INF/lib` 的依赖里，或是 dex/加密容器。

`javap -p` 会显示私有成员，`-c` 反汇编，`-v` 附加常量池与属性。先 `-p -c` 看方法签名与调用，再对可疑方法单独 `-v`，避免一次输出几千行淹没关键信息。

### Step 3：反编译并去混淆

**前置条件**：已解出 class；有 jadx/CFR。

**命令**：

```bash
jadx --deobf --show-bad-code -d src out/BOOT-INF/classes
java -jar cfr.jar out/BOOT-INF/classes/com/example/Main.class --decodestringswitch
```

**预期输出**：可读 Java 源码，混淆名被还原，字符串 switch 展开。

**失败分支**：

- 输出大量 `goto` → 换 Procyon 或读字节码。
- 反编译失败 → `--show-bad-code` 看伪代码，或 `javap -v` 硬读。
- 字符串仍是密文 → 找解码方法，运行期还原。
- 反编译输出为空 → 类被 strip 或加密，退回 `javap -c` 读字节码。

去混淆的核心不是「改名字」，而是「找回被删除的语义」：ProGuard 只改名字，方法体仍在；Allatori 会把字符串与流程都打乱，需要运行期辅助。遇到后者，优先想「能不能让程序自己解密」，而不是静态还原。

### Step 4：还原算法并重打包

**前置条件**：已定位校验逻辑；有 JDK 与 ASM。

**命令**：

```bash
javac -cp out/BOOT-INF/classes -d out/BOOT-INF/classes Patch.java
jar --update --file chall.jar -C out .
java -jar chall.jar
```

**预期输出**：改后的逻辑生效，校验通过或输出 flag。

**失败分支**：

- `VerifyError` → 同步更新 `StackMapTable` 或用 ASM 重写。
- 签名校验失败 → jar 被签名，先删 `META-INF/*.SF`。
- 重打包后启动失败 → 检查 `MANIFEST.MF` 与嵌套 jar 结构。
- `jar --update` 报重复条目 → 先删旧条目再加，或用 `zip -d` 清理。

改字节码最稳的路径是 ASM：`ClassReader` 读入、`ClassWriter(COMPUTE_FRAMES)` 写出、`ClassVisitor` 在目标方法里插指令，这样 `StackMapTable` 自动重算。直接手改字节码数组只适合「改一个常量或 switch case」这种小改动。

### Step 5：验证与记录

**前置条件**：已改包或写出解题脚本。

**命令**：

```bash
java -jar chall.jar
javap -v out/BOOT-INF/classes/com/example/Main.class | grep -A3 StackMapTable
```

**预期输出**：程序正常运行并输出 flag；字节码校验属性完整。

**失败分支**：

- 运行报 `UnsupportedClassVersionError` → 版本号与 JDK 不匹配。
- 偶发失败 → 静态初始化顺序问题，看 `<clinit>`。
- flag 格式不对 → 可能还有一层编码，检查输出处理。
- 程序不输出 → 走 stdout/日志，`java -jar` 加 `-Dspring.main.banner-mode=off` 减少噪声。

验证阶段做三件事：跑通原程序确认预期输出、跑通改后程序确认差异只来自补丁、用 `javap -v` 确认 `max_stack` 与 `StackMapTable` 都合法。三件事都过，才能确定补丁「本身正确」，而不是碰巧被 JIT 容忍。

## 常见变体与绕过

- **ProGuard 混淆**：类名变 `a`，先看反射与字符串。
- **Allatori 字符串加密**：运行期解码，hook 解码方法。
- **自定义 ClassLoader**：类在内存中解密，dump `defineClass` 参数。
- **fat jar 嵌套依赖**：逐层解包。
- **签名 jar**：删 `META-INF/*.SF` 后重打包。
- **模块化（module-info）**：用 `--module-path` 运行。
- **JNI 下沉**：native 方法承载校验。
- **字节码加密（ClassFinal 等）**：找 agent 或解密器。
- **records/sealed**：反编译输出与源码差异大。
- **Kotlin 编译产物**：看 `Metadata` 注解。
- **GraalVM native-image**：不再是 class，按原生二进制处理。
- **Java Agent 注入**：`-javaagent` 做运行期改写。

## 工具与脚本模板

- **jadx**：一站式反编译（class/dex/jar）。
- **CFR**：命令行反编译，Java 8+ 支持好。
- **Procyon**：lambda/indy 还原。
- **`javap -v`**：权威字节码视图。
- **`unzip`/`jar`**：解包与重打包。
- **ASM**：编程读写字节码。
- **Byte Buddy**：运行期改写。
- **JD-GUI**：图形化查看。
- **`nm -D`**：JNI 导出名。
- **`strings`**：常量池字符串快速提取。
- **`javac`/`java`**：编译与运行验证。
- **自写脚本**：见下，解析 class 常量池并打印字符串。

```python
#!/usr/bin/env python3
"""只读解析：打印 class 文件版本与常量池中的 Utf8 字符串。"""
import struct
import sys

def parse(path: str) -> None:
    data = open(path, "rb").read()
    assert data[:4] == b"\xca\xfe\xba\xbe", "not a class file"
    minor, major = struct.unpack(">HH", data[4:8])
    print(f"version {major}.{minor} (Java {major - 44})")
    pos = 8
    count = struct.unpack(">H", data[pos:pos + 2])[0]
    pos += 2
    i = 1
    while i < count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            n = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            s = data[pos:pos + n].decode("utf-8", "replace")
            pos += n
            if len(s) > 3:
                print(f"#{i:<4} utf8 {s}")
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            pos += 4
            if tag in (17, 18):
                pos += 2
        elif tag in (5, 6):
            pos += 8
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag == 15:
            pos += 3
        else:
            raise SystemExit(f"unknown tag {tag} at {pos}")
        i += 1

if __name__ == "__main__":
    parse(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 版本号与 JDK 不符 | `UnsupportedClassVersionError` | 换 JDK 或改版本 |
| 改字节码不更新 StackMapTable | `VerifyError` | 用 ASM 重生成 |
| Long/Double 占两槽 | 常量池解析错位 | 索引跳过一格 |
| fat jar 直接解 | 嵌套 jar 打不开 | 逐层解包 |
| 忽略 `Start-Class` | 找到的是 loader | 读 MANIFEST |
| 反编译当权威 | 逻辑误判 | 关键处看 `javap` |
| 签名 jar 直接改 | 启动校验失败 | 删 `META-INF/*.SF` |
| 忽略 native 方法 | 校验逻辑在 `.so` | `nm -D` 查导出 |

## 进阶方向

- 自定义 ClassLoader 的加密类提取。
- Java Agent 运行期改写与 hook。
- GraalVM native-image 的元数据恢复。
- Kotlin 元数据与协程状态机。
- JNI 注册表的自动化解析。

## 参考来源

- [JVM 规范第 4 章：class 文件格式](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html) — 访问于 2026-12-14
- [ASM 文档](https://asm.ow2.io/asm4-guide.pdf) — 访问于 2026-12-14
- [jadx](https://github.com/skylot/jadx) — 访问于 2026-12-14
- [CFR](https://www.benf.org/other/cfr/) — 访问于 2026-12-14
- [Procyon](https://github.com/mstrobel/procyon) — 访问于 2026-12-14
- [Spring Boot 可执行 jar 文档](https://docs.spring.io/spring-boot/reference/executable-jar/index.html) — 访问于 2026-12-14
- [JNI 规范](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/index.html) — 访问于 2026-12-14
- [ProGuard 手册](https://www.guardsquare.com/manual/home) — 访问于 2026-12-14
