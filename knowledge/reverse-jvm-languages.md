---
title: "CTF Reverse - JVM 多语言字节码：Scala、Kotlin、Groovy、Clojure 逆向特征"
categories: ["reverse"]
topics:
  - "Scala 伴生对象与 lambda 降级"
  - "Kotlin 顶层函数与命名混淆"
  - "Groovy 动态调用点"
  - "Clojure/ClojureScript 编译产物"
signals:
  - "jar/class 中出现 scala/、kotlin/、groovy/、clojure/ 包名"
  - "大量 invokedynamic 与 LambdaMetafactory 引导方法"
  - "类名形如 Main$$anonfun$1、MainKt、Main$Companion"
  - "常量池出现 PersistentVector、IPersistentMap 等 Clojure 类型"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - JVM 多语言字节码：Scala、Kotlin、Groovy、Clojure 逆向特征

> **适用版本**：class 文件 major 52–65（Java 8–21）、Scala 2.11–3.3、Kotlin 1.6–2.1、Groovy 2.5–4.0、Clojure 1.10–1.12；CFR 0.152 及以上、Fernflower（IDEA 内置 / forge 分支）、Procyon 0.6.x，旧版反编译器行为差异需实测
> **最后更新**：2026-12-10
> **覆盖**：四种语言的字节码特征、反编译工具选择、混淆后的恢复套路、Clojure 字节码读法
> **参考**：CFR 项目页、JetBrains Fernflower、Kotlin 官方文档、Scala 官方文档、Clojure 官方参考、javap 手册页

**与既有文章的分工**：本文只处理“非 Java 语言编译到 JVM 字节码”的识别与还原；纯 Java 的 class 结构、指令语义与 Java 混淆器对抗见 `reverse-jvm-bytecode.md`，Android 侧 dex/APK 见 `reverse-android-dex-multidex.md`。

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

JVM 上的多语言产物共用 `CAFEBABE` 容器，语言差异全部藏在条目名、常量池、注解与引导方法里；先判语言再选工具，比直接扔给反编译器省一小时。

**信号一：jar 条目露出运行时包名**
`unzip -Z1` 输出的条目名就是内部类名，前缀 `scala/`、`kotlin/`、`groovy/`、`clojure/` 直接暴露语言栈；`META-INF/*.kotlin_module`（Kotlin 多文件 facade 清单）、jar 内的 `*.tasty`（Scala 3）是比包名更硬的证据。

**信号二：类名带合成后缀**
`Main$$anonfun$1`（Scala 2.11 及更早的 lambda lifting 合成类）、`Main$anonfun$body$1`（Scala 2.12+ 的合成方法）、`MainKt`（Kotlin 顶层函数 facade）、`Main$Companion`、`MainKt$whenMappings`、`core$my_fn`（Clojure munge）——看到这些后缀就不必再猜。

**信号三：引导方法扎堆**
`BootstrapMethods` 里出现 `LambdaMetafactory.metafactory/altMetafactory`，是 Scala 2.12+、Kotlin 1.5+ 的 lambda 实现；`IndyInterface.bootstrap` 是 Groovy 的 indy 路径。注意 `StringConcatFactory` 是 Java 9+ 的语言无关特征，不能当语言证据。

**信号四：常量池有语言专属类型**
`scala/Option`、`scala/Tuple2`、`scala/runtime/AbstractFunction1`；`kotlin/jvm/internal/Intrinsics`；`groovy/lang/Script`、`org/codehaus/groovy/runtime/callsite/CallSiteArray`；`clojure/lang/AFn`、`PersistentVector`、`IPersistentMap`、`Keyword`。

**信号五：类级注解**
`ScalaSignature` / `ScalaLongSignature` 只在 Scala 里出现；`Lkotlin/Metadata;` 是 Kotlin 的身份证；Groovy 会留下 `Lgroovy/transform/*`；Clojure 没有注解，但 `LineNumberTable` 会指向 `.clj` 源行。

判语言的收益很直接：同一段校验逻辑，Kotlin 的 `when` 会变成 `MainKt$whenMappings` 数组查表，Scala 的 `match` 变成 `unapply` 加 `TupleN` 解构，Groovy 变成 callsite 名数组，Clojure 变成 `const__N` 的 `Var` 链——认错语言，读法全错。

Triage 决策（按序命中即停）：

1. 先读魔数与 major：`CAFEBABE` + `00 00 00 34` 一类，确认是 class 而不是 dex/嵌套包。
2. 有 `@Metadata` → 走 Kotlin 流程，用 `kotlin-metadata-jvm` 解 `d1/d2`。
3. 有 `ScalaSignature` → 走 scalap，别指望反编译器把 pickle 全解对。
4. 有 `CallSiteArray` → 走 Groovy 调用点名字 dump，再回填语义。
5. 有 `clojure/lang` 类型 → 走 Var 与常量池还原，不要按 Java 方法调用去读。

## 核心知识点

### 1. 三分钟判型：容器、魔数与 major 版本

class 文件头 4 字节固定 `CAFEBABE`，紧接 2 字节 minor、2 字节 major；major 52 = Java 8、55 = Java 11、61 = Java 17、65 = Java 21。zip 条目名即内部类名，`$` 分隔嵌套类与合成类。语言判型不靠 major，靠条目名、注解和常量池字符串三件套。

minor 版本只有 `0xFFFF`（预览特性）才有意义，正常都是 0；`javap -l` 出 LineNumberTable 与 LocalVariableTable，`javap -sysinfo` 只打版本摘要，快速判型时先用后者。

一个 jar 里混多种语言很常见（Kotlin 业务层 + Java 底层 + Groovy 测试脚本），按类逐个判，不要给整包贴同一个标签。

```bash
unzip -Z1 chall.jar | sed -n '1,25p'
unzip -Z1 chall.jar | grep -E 'kotlin_module|\.tasty$|MANIFEST.MF'
unzip -p chall.jar Main.class | head -c 8 | xxd
javap -p -v -cp chall.jar Main | sed -n '/Constant pool/,+25p'
strings chall.jar | grep -aoE 'scala/|kotlin/|groovy/|clojure/|LambdaMetafactory' | sort -u
```

失败分支：`unzip -p` 报 `not a zip` 说明附件其实是 dex、apk 或二次打包的容器，先 `file` 与 `binwalk -e` 拆层，别在错误容器上继续判语言。

### 2. Scala：伴生对象、case class 与 ScalaSignature

同一个 `Foo` 会产出两个 class：`Foo`（实例侧）与 `Foo$`（模块侧，含 `public static final Foo$ MODULE$`）；Scala 2.12+ 还会在 `Foo` 上补静态转发器，所以 `Foo$.MODULE$.apply(...)` 在反编译里常被折叠成 `Foo.apply(...)`。case class 的 `apply/unapply` 落在 `Foo$`，`unapply` 返回 `scala.Option<scala.TupleN>`，另有 `copy`、`productArity`、`productElement`。

lambda 在 2.11 及更早是合成类：`Foo$$anonfun$1 extends AbstractFunction1`；2.12+ 改为 `invokedynamic` + `LambdaMetafactory.altMetafactory`（可序列化），方法名保留 `$anonfun$body$1`。`ScalaSignature` 注解里是编译器 pickle 的签名串（自定义编码，不是标准 base64），超过 64KB 时拆成 `ScalaLongSignature`；严格解码用 scalap，CFR 只能部分利用。Scala 3 的 jar 里还会带 `*.tasty`（TASTy 结构化 IR，比 pickle 完整）。

`lazy val` 会在 `Foo$` 里生成 `bitmap$0` 标志位与 `synchronized` 包裹的初始化方法；`implicit` 参数在字节码里就是额外形参列表，反编译不会给任何标注。

“类文件里有没有 `Foo$$anonfun$1.class`”本身就是版本指纹：2.11 有独立合成类，2.12+ 只剩 `$anonfun$` 方法加一条 indy。

```bash
javap -p -cp app.jar com.demo.Foo | head -20
javap -p -cp app.jar 'com.demo.Foo$' | grep -E 'MODULE$|apply|unapply|copy'
javap -v -cp app.jar 'com.demo.Foo$' | grep -B1 -A2 ScalaSignature
scalap -classpath app.jar:scala-library.jar com.demo.Foo
```

失败分支：scalap 报 `bad Scala signature` 多半是 scala-library 版本与编译期不一致，换对应版本再跑，不要自己手写 pickle 解码器。

### 3. Kotlin：MainKt、Intrinsics 与 @Metadata

顶层函数和扩展函数收进 facade 类 `<文件名>Kt`（`Main.kt` → `MainKt`，`@JvmName` 可改名，多文件 facade 记在 `META-INF/*.kotlin_module`）。每个公开函数的非空参数入口都有 `Intrinsics.checkNotNullParameter(x, "name")`，默认参数生成 `$default` 合成方法。`@kotlin.Metadata` 是主线索：`k` 表示类别（1 类、2 文件 facade、3 合成类、4 多文件片段、5 多文件 facade），`mv` 是元数据版本，`d1/d2` 是 protobuf 与字符串池，原始签名、属性名、挂起标记都藏在里面。

`suspend` 函数编译成状态机：类实现 `Function1` / `SuspendLambda`，`invokeSuspend(Object)` 里 `switch(label)` 分片，局部变量提升为 `L$0` 字段，返回前与 `COROUTINE_SUSPENDED` 比较。inline 函数把函数体内联到调用点，callee 里仍留一份供 Java/反射调用，别指望在 callee 看到完整调用链。

`sealed class` 的 `when` 分支生成 `MainKt$whenMappings` 静态数组，`object` 生成 `INSTANCE` 静态字段，`@JvmStatic` 才额外产出静态方法，`@JvmOverloads` 生成多个重载。

Kotlin 1.5+ 默认 JVM target 是 1.8（major 52）；看到 major 61 说明是显式配置，别拿 major 反推元数据版本。

```bash
javap -p -c -cp app.jar MainKt | head -40
javap -v -cp app.jar MainKt | sed -n '/kotlin.Metadata/,+6p'
javap -p -cp app.jar 'MainKt$load$1' | grep -E 'label|L\$0|invokeSuspend'
```

失败分支：`mv` 比反编译器支持的元数据版本新时，Kotlin 语义会静默降级成 Java 视角（名字变 `p1/p2`、挂起点错乱），换 Jadx 新版或手工解 `d2` 对照。

### 4. Groovy：CallSite、Script 基类与 AST 变换

脚本类继承 `groovy.lang.Script`，生成 `run()` 与 `main(String[])`（内部调 `run()`）；普通类实现 `GroovyObject`，带 `getMetaClass/setMetaClass/invokeMethod`。callsite 路径下，类里有 `$callSiteArray` 静态字段与 `$getStaticMetaClass`，每次动态调用经 `CallSiteArray.createCallSiteArray(class, String[])` 里的名字数组，再交给 `ScriptBytecodeAdapter.invokeMethodN/getProperty/setProperty` 转发——名字数组就是恢复语义的钥匙。indy 路径（`--indy` 或较新版本默认，需实测）改为 `invokedynamic` + `org.codehaus.groovy.vmplugin.v8.IndyInterface.bootstrap`。

AST 变换会留下固定痕迹：`@ToString`/`@EqualsAndHashCode` 生成三件套，trait 生成 `$init$` 与 `Trait$Helper`，`@Memoized` 生成 `$memoized` 缓存字段，`@CompileStatic` 把动态调用固化成普通 `invokevirtual`，反编译质量立刻接近 Java。

`@Delegate` 生成整组转发方法、方法体只有一行 `delegate.<方法名>`；Spock 的 `Specification` 子类带 `$spock_*` 字段与 `$spock_feature_*` 方法。这两类是最容易被误读成业务逻辑的噪音。

Groovy 4 下动态调用是否默认走 indy 与编译参数相关（需实测）；先看 `BootstrapMethods` 里有没有 `IndyInterface`，再决定是找 callsite 数组还是直接读 indy 名字。

```bash
javap -p -c -cp app.jar chall.Script1 | grep -E 'CallSiteArray|ScriptBytecodeAdapter'
javap -p -v -cp app.jar chall.Script1 | grep -oE '"[A-Za-z_$][A-Za-z0-9_$]*"' | sort -u | head -40
javap -p -v -cp app.jar chall.Script1 | sed -n '/BootstrapMethods/,+10p'
```

失败分支：Fernflower 面对 callsite 链只会输出层层嵌套的 `getProperty/invokeMethod`，读出全是噪音；先把字符串数组完整 dump，再按 `CallSite.getIndex` 的整数常量对齐位置。

### 5. Clojure：AFn/RestFn、常量池符号与 Var 查找

AOT 后每个 `defn` 是一个类：`chall.core$my_fn` 继承 `clojure.lang.AFn`（变参用 `RestFn` 并实现 `getRequiredArity`），按参数个数重载 `invoke(...)`；命名空间点号保留为包前缀，`-` munge 成 `_`、`?` 成 `_QMARK_`、`!` 成 `_BANG_`。`chall.core__init` 负责装载：`RT.var("chall.core", "my-fn").bindRoot(...)`，函数体内的调用先 `const__N.getRawRoot()` 再 `invoke`，`const__N` 的编号顺序就是符号在源码里首次出现的顺序。

关键字与符号落在常量池：`Keyword.intern("k")`、`RT.keyword(null, "k")`、`Symbol.intern("ns", "name")`；数据结构是 `PersistentVector`/`PersistentArrayMap`/`PersistentHashMap` 的 `create` 调用。`javap -v` 的 `SourceFile` 与 `LineNumberTable` 多数情况下仍指向原始 `.clj` 文件与行号（是否保留取决于 AOT 参数，需实测），这是把类映射回源码的最快路径。还原骨架的顺序：解出全部 `const__N` → 还原 `(defn name [args] (call ...))` 调用树 → 宏展开后的形态只能靠 `clojure.core` 符号名反推。

ClojureScript 是另一条链路：产物是 JavaScript（Google Closure 优化），符号 munge 成 `cljs$core$keyword` 这种名字，分析要换到 JS 工具链，不在 class 文件范畴。

`defrecord` 生成独立类并实现 `IPersistentMap`、`ILookup`、`IKeywordLookup` 等接口，`deftype` 只实现显式声明的协议；看到这组接口就知道源码用的是 record，而不是普通 map。

```bash
unzip -Z1 app.jar | grep -E '\.clj$|__init\.class$|core\$'
javap -p -v -cp app.jar chall.core__init | grep -E 'SourceFile|RT\.var|Keyword'
javap -p -c -cp app.jar 'chall.core$my_fn' | sed -n '/invoke/,/areturn/p' | head -30
```

失败分支：类被裁剪后只剩 `__init`，说明源码以资源形式进了 jar；先 `unzip -Z1 | grep .clj`，有源码就直接读，不必硬啃字节码。

### 6. 混淆与工具链：ProGuard/R8 与反编译器取舍

ProGuard/R8 之后类名退化为 `a/a/a`，但四类残留能救命：字符串常量、注解（`@Metadata`、`ScalaSignature`）、`Signature` 泛型属性、`InnerClasses`/`EnclosingMethod` 里的原名。有 `mapping.txt` 就直接 retrace，没有就靠这几类残留交叉比对。

工具取舍：CFR 对 indy/lambda、Kotlin、record 覆盖较全且单 jar 可跑；Fernflower 是 IDEA 内置，Kotlin 与 switch 表达式好，命令行要 `-dgs=1` 保住泛型签名；Procyon 对复杂内部类和泛型稳，但遇到新 major 版本会直接拒收；Jadx 同时吃 dex 与 Kotlin metadata，跨 Android 首选。Kotlin 元数据修复靠 `kotlin-metadata-jvm` 读写 `d1/d2`，ProGuard 需 `-keep class kotlin.Metadata`，否则语义全丢；R8 默认重写元数据，恢复必须配 mapping。Scala 侧若 `ScalaSignature` 被裁，退到 `$anonfun$` 命名与 `AbstractFunctionN` 子类结构。

ProGuard 的 `-keepattributes Signature,InnerClasses,EnclosingMethod` 决定还剩多少名字线索；R8 全模式下这些属性默认被裁，拿到混淆包先翻 `mapping.txt`。

Kotlin 项目常带 `kotlin-reflect` 依赖，`KClass` 相关调用会把原始类名字符串留在常量池，混淆后仍是硬线索，值得全量 grep 一遍。

```bash
java -jar cfr.jar chall.jar --outputdir out --hideutf false
java -jar fernflower.jar -dgs=1 -hdc=0 chall.jar out/
procyon-decompiler --jar chall.jar -o out/
retrace mapping.txt crash.txt
```

失败分支：反编译器抛 `Unsupported class file major version` 说明版本超限，换 CFR 最新版，或先用 `javap -v` 直读字节码，不要靠调参数硬试。

## 攻击链与解题流程

下面五步是固定顺序：判型 → 出骨架 → 修语义 → 验证 → 求解；任何一步证据不足就退回上一步，不要在反编译产物里瞎猜。

### Step 1：判容器与语言

**目的**：确认附件是 jar/class/dex/嵌套包，锁定语言与 major 版本，决定后续工具链。
**命令**：`unzip -Z1 chall.jar | head`、`unzip -p chall.jar META-INF/MANIFEST.MF`、`javap -v -cp chall.jar <类名>`。
**失败分支**：条目名全是 `a.class`、`b.class`，说明已混淆或重打包，直接跳 Step 3。

### Step 2：批量反编译建立骨架

**目的**：用 CFR/Fernflower 全量出源码，先画出类图与调用关系，再谈细节。
**命令**：`java -jar cfr.jar chall.jar --outputdir out --comments false --hideutf false`。
**失败分支**：产出大量未解析的 `invokedynamic` 或空方法体，换 Jadx，或退回 `javap -c` 手读。

### Step 3：用语言元数据修复语义

**目的**：靠 `@Metadata`、`ScalaSignature`、`CallSiteArray`、`const__N` 把丢掉的名字与结构补回来。
**命令**：`scalap -classpath ...`、`javap -v ... | sed -n '/BootstrapMethods/,+10p'`、`unzip -Z1 | grep kotlin_module`。
**失败分支**：元数据被裁剪（编译时没 keep），只能退到字符串常量与结构指纹，并在报告里标注推断置信度。

### Step 4：定位校验逻辑并交叉验证

**目的**：在骨架里找输入、变换、比较三处，用 `javap -c` 的指令序列核对反编译结果是否失真。
**命令**：`javap -p -c -cp chall.jar Main | sed -n '/verify/,+40p'`；动态侧 `java -agentlib:jdwp=transport=dt_socket,server=y,suspend=y,address=*:5005 -jar chall.jar`。
**失败分支**：反编译与字节码不一致（Kotlin 挂起函数、Groovy callsite 最常见），一律以字节码为准。

### Step 5：还原算法并产出解

**目的**：把校验逻辑翻译成求解脚本，或对分支做字节码级 patch。
**命令**：`python3 solve.py`；patch 用 javassist/ASM 改写或直接改 class 后 `jar cfm out.jar META-INF/MANIFEST.MF .`。
**失败分支**：算法依赖 JVM 语义（`String.hashCode`、`String.intern`、`BigDecimal` 舍入）时，用原语言运行时复算，别用 Python 近似。

## 常见变体与绕过

变体集中在两处：编译选项（indy 开关、target 版本、AOT 参数）与二次混淆。下面几条按命中概率排序。

- 多版本 jar：`MANIFEST.MF` 含 `Multi-Release: true` 时，运行期实际加载的是 `META-INF/versions/17/` 下的类，`javap` 必须加 `--multi-release 17`。
- Scala 2.11 与 2.12+ 混编：看 `$anonfun$` 是合成类还是合成方法、`BootstrapMethods` 里有没有 altMetafactory，就能分别走上世纪的类路径或 indy 路径。
- Kotlin 2.x 元数据升级：`mv` 变新后旧反编译器静默降级，表现为名字变 `a/b`、挂起点抽取错乱，换 Jadx 或新版 CFR；value class 被擦成底层类型、构造函数改名 `constructor-impl`，元数据缺失时会误读成静态工具方法。
- Groovy `@CompileStatic` / `@TypeChecked`：动态调用被静态化，反编译接近 Java，此时 callsite 线索反而消失。
- Clojure AOT 打包带源码：优先解出 `.clj` 资源，只把字节码用于校验宏展开结果。
- 二次混淆器（Allatori、ZKM）：`ScalaSignature`、`@Metadata` 常被删或字符串加密，恢复退回字符串与结构指纹，属 `reverse-jvm-bytecode.md` 的对抗范畴。

## 工具与脚本模板

三条命令覆盖“判语言 → 读单个类 → 批量回捞”的节奏，路径与 jar 名按附件替换。

**模板一：语言指纹一键扫描**

`python3 -c "import zipfile,collections;z=zipfile.ZipFile('chall.jar');print(collections.Counter(n.split('/')[0] for n in z.namelist()))"`

首参换成附件路径；按条目顶层包名计数，`scala/kotlin/groovy/clojure` 任一出现即锁定语言。

**模板二：单类常量池速览**

`javap -p -v -cp chall.jar com.demo.Main | sed -n '/Constant pool/,/^}/p' | grep -E 'Utf8|Methodref' | head -60`

`-p` 带上私有成员，`-v` 出常量池与注解，`sed` 截到常量池结束，`grep` 只留字符串与符号引用。

**模板三：反编译后按语言特征回捞**

`java -jar cfr.jar chall.jar --outputdir out --hideutf false && grep -rnE 'Intrinsics|ScriptBytecodeAdapter|MODULE\$|PersistentVector' out | head -30`

先把整包出成源码，再用语言专属符号定位承载逻辑的类，避免逐文件翻。

## 易错点与验证

下表六条按踩坑频率排序，每条都能用一条命令当场验证。

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 见到 `CAFEBABE` 就按 Java 分析 | 反编译出一堆 `Object a(...)`、语义全丢 | 先看 `unzip -Z1` 条目名与常量池字符串，判语言再选工具 |
| 把 `Foo$` 当成普通内部类 | 反编译出重复类，伴生体被拆散 | `Foo$` 是同名类的模块侧，`javap` 分开读再对照 `MODULE$` |
| Kotlin 元数据版本不匹配 | 名字变 `p1/p2`，挂起函数 `label` 错乱 | 换 Jadx 新版，或手工解 `d2` 字符串池 |
| 直接反编译 Groovy callsite | 满屏 `getProperty/invokeMethod`，方法名全丢 | 先 dump `String[]` 调用点名字，再按索引对齐 |
| 把 Clojure `const__0` 当普通字段 | 找不到函数之间的调用关系 | 它是 `Var`，用 `RT.var("ns","name")` 还原符号再建调用图 |
| 混淆后按类名搜关键字 | 一条都搜不到 | 改搜字符串常量、注解、`SourceFile`、`InnerClasses` 残留 |

## 进阶方向

- Scala 3 的 TASTy 解析：jar 内 `*.tasty` 是结构化 IR，比 `ScalaSignature` 完整得多。
- Kotlin IR 级还原与 `kotlin-metadata-jvm` 全量重写，对抗控制流平坦化后的 `when` 状态机。
- Groovy AST 变换逆向：从 `$init$`、`Trait$Helper`、`$memoized` 字段反推原始注解与 trait 结构。
- Clojure 宏展开痕迹分析：结合 `*compile-files*` 与 `defmacro` 命名习惯还原被宏吃掉的分支。
- 用 ASM 或 JDK 24 的 `java.lang.classfile` API 写自定义恢复器，替代人工逐类读常量池。

## 参考来源

1. CFR 项目页 — https://www.benf.org/other/cfr/ ，访问于 2026-12-10
2. Fernflower（JetBrains）仓库 — https://github.com/JetBrains/fernflower ，访问于 2026-12-10
3. Kotlin 官方文档（字节码、元数据与工具入口） — https://kotlinlang.org/docs/home.html ，访问于 2026-12-10
4. Scala 官方文档站（语言规范、scalap 与 TASTy 入口） — https://docs.scala-lang.org/ ，访问于 2026-12-10
5. Clojure 官方参考（编译器与运行时） — https://clojure.org/reference/compiler ，访问于 2026-12-10
6. javap 官方手册页 — https://docs.oracle.com/en/java/javase/21/docs/specs/man/javap.html ，访问于 2026-12-10
