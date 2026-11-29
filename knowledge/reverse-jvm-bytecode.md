---
title: CTF Reverse - JVM 字节码与 Java 程序
categories: ["reverse"]
topics:
  - Java
  - class file
  - CAFEBABE
  - JVM bytecode
  - jadx
  - CFR
  - ProGuard
  - Spring Boot
  - JNI
signals:
  - CAFEBABE
  - ".class"
  - ".jar"
  - ".war"
  - BOOT-INF
  - jadx
  - ProGuard
  - javap
load_when: 附件是 .class/.jar/.war、Spring Boot fat jar 或 Android dex，需要反编译 JVM 字节码、去混淆或分析 JNI 调用。
---

# CTF Reverse - JVM 字节码与 Java 程序

> **适用版本**: Java 8–21（class 52–65），jadx 1.5，CFR 0.152，ProGuard 7，Spring Boot 2–3
> **最后更新**: 2026-11-28
> **覆盖**: class 文件结构、常量池、javap/CFR/jadx、ProGuard/Allatori、Spring Boot 分层、JNI、动态调试
> **参考**: JVM 规范, jadx, CFR, ProGuard, Arthas

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [class 文件结构](#class-文件结构)
  - [常量池与指令](#常量池与指令)
  - [反编译工具链](#反编译工具链)
  - [JAR/WAR/Spring Boot](#jarwarspring-boot)
  - [Java 混淆](#java-混淆)
  - [JNI 与 native 层](#jni-与-native-层)
  - [动态调试](#动态调试)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Java 逆向的“送分点”在于：class 文件保留完整符号与类型（除非显式混淆），反编译后接近源码。难点在于**多层打包**（jar in jar、Spring Boot、甚至 classloader 加密）与**混淆**（ProGuard 重命名、Allatori 字符串加密、控制流混淆）。

五分钟内做完：

1. `file` + `xxd -l 8` 看 `CAFEBABE`（.class）或 `PK\x03\x04`（jar/war）。
2. `unzip -l` 看目录：`BOOT-INF/classes`、`WEB-INF/classes`、`META-INF/MANIFEST.MF`。
3. `javap -p -c` 对单 class 反汇编；`jadx`/`CFR` 反编译整个 jar。
4. 看混淆迹象：类名 `a/b/c`、字符串在 `<clinit>` 里拼接、方法体塞满 `goto`。
5. 有 native 方法就转 JNI/so 逆向。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `CAFEBABE` | .class | javap 反汇编 |
| `PK..` + `META-INF/` | jar | CFR/jadx 全量反编译 |
| `BOOT-INF/classes` | Spring Boot | 解压后反编译 |
| 类名全是 `a`~`z` | ProGuard/Allatori | 反混淆 + 读逻辑 |
| 字符串在 `<clinit>` 解密 | 字符串加密 | 动态跑/模拟解密 |
| 方法体只有 `throw new` | 被裁剪/委托 | 看父类/接口与反射 |
| `native` 方法 | JNI | 提取 so，按 native 逆向 |

## 核心知识点

### class 文件结构

```
magic(4)=CAFEBABE + minor(2) + major(2) + cp_count(2) + constant_pool[] +
access_flags(2) + this_class(2) + super_class(2) + interfaces[] +
fields[] + methods[] + attributes[]
```

- **major** 对应 Java 版本：52=8，55=11，61=17，65=21。
- **constant_pool**：字符串、类名、方法引用、数值常量，索引从 1 开始。
- **method_info**：`access_flags`、`name_index`、`descriptor_index`、`attributes`（`Code` 属性里是字节码）。

`javap -v` 能完整打印常量池与 `Code`，是手工分析的基础。

### 常量池与指令

JVM 是栈式虚拟机。常见指令：

| 指令 | 含义 |
|---|---|
| `aload_0` / `iload_1` | 加载局部变量 |
| `ldc` / `ldc_w` | 加载常量池项 |
| `invokevirtual` / `invokestatic` | 调用方法 |
| `invokedynamic` | lambda/字符串拼接 |
| `if_icmpeq` / `ifne` | 条件跳转 |
| `getfield` / `putfield` | 字段读写 |
| `new` / `anewarray` | 创建对象/数组 |
| `athrow` | 抛异常 |

`invokedynamic` 在字符串拼接（Java 9+）和 lambda 里常见，反编译器会还原成 `+` 或 lambda，注意其 bootstrap 方法。

### 反编译工具链

| 工具 | 场景 | 说明 |
|---|---|---|
| javap | 单 class 反汇编 | JDK 自带，最可靠 |
| CFR | jar/war | 单 jar，命令行友好 |
| Procyon | jar | 对现代语法支持好 |
| jadx | APK/dex/jar | GUI + 命令行，Android 首选 |
| JD-GUI | 快速浏览 | 老旧，遇到新语法易崩 |
| Fernflower | IDEA 内置 | 质量高 |
| JBE | 字节码编辑 | 改指令/常量 |

流程：`jadx -d out chall.jar` 或 `java -jar cfr.jar chall.jar --outputdir out`；单类用 `javap -p -c` 核对。

### JAR/WAR/Spring Boot

- **普通 jar**：`META-INF/MANIFEST.MF` 的 `Main-Class` 是入口。
- **Spring Boot fat jar**：`BOOT-INF/classes/` 是应用类，`BOOT-INF/lib/` 是依赖；入口是 `org.springframework.boot.loader.JarLauncher`。
- **war**：`WEB-INF/classes/` + `WEB-INF/lib/`。
- **嵌套 jar**：Spring Boot 的 `lib/*.jar` 是未压缩存储，解压后仍是 jar，可继续反编译。

CTF 里常见“flag 校验在某个 Controller/Service”，从 `BOOT-INF/classes` 里找 `*Controller.class`。

### Java 混淆

| 混淆器 | 特征 | 处理 |
|---|---|---|
| ProGuard | 类/方法重命名，删除未用 | 读调用图，按行为还原 |
| Allatori | 字符串加密 + 控制流 + 水印 | 找解密方法，动态 dump |
| Zelix KlassMaster | 强字符串加密、异常混淆 | 动态解密 |
| DashO | 商业混淆 | 动态为主 |
| 自定义 ClassLoader | 运行时解密 class | hook `defineClass` |

字符串加密的通用破法：找到解密函数（通常在 `<clinit>` 或静态方法），用 jshell/Java 反射调用它批量解密；或直接运行程序，在 `String` 构造处断点。

### JNI 与 native 层

`native` 方法没有字节码，实现 `System.loadLibrary("foo")` 加载的 `libfoo.so`/`foo.dll`。定位：

1. `javap -p` 找 native 方法签名；
2. `nm -D libfoo.so | grep Java_` 找 `Java_包名_类名_方法名`；
3. 按 native 逆向（Ghidra/IDA），注意 JNIEnv 参数与 `jstring` 转换。

CTF 里常见“Java 层做格式校验，native 层做核心算法”，两边都要看。

### 动态调试

- **jdb**：命令行调试，断点、看变量。
- **Arthas**：线上诊断，`watch`/`trace`/`jad` 反编译运行中的类。
- **IDEA 远程调试**：`-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005`。
- **javaagent**：`-javaagent:agent.jar` 做字节码插桩，hook 目标方法打印参数。
- **Frida**：hook JNI/native。

对“运行时才解密”的题，动态是最短路径。

## 攻击链与解题流程

### Step 1：判定容器

`file` + `unzip -l`。区分单 class、jar、Spring Boot、war、dex。

### Step 2：解包

jar 就是 zip；Spring Boot 先解 `BOOT-INF/classes`，依赖按需再解。

### Step 3：找入口与校验

从 `Main-Class`/`Controller`/`main` 入手，搜索 `flag`、`equals`、`check`、`verify` 字符串。

### Step 4：反编译

先 CFR/jadx 全量，失败的单类用 `javap -c` 手工读。

### Step 5：处理混淆

重命名不影响逻辑，重点破字符串加密与控制流；动态调用解密函数。

### Step 6：还原与验证

写 Java/Python 脚本重算，或改 class 绕过；注意 `invokedynamic` 与异常分支。

## 常见变体与绕过

- **多层 jar**：`jar` 里再套 `jar`，递归解。
- **加密 classloader**：hook `ClassLoader.defineClass` dump 字节码。
- **反射调用**：字符串方法名在运行时拼接，按常量池还原。
- **Spring Boot 加密配置**：Jasypt，找密钥。
- **Kotlin/Scala**：字节码仍是 JVM，反编译工具对 Kotlin 支持稍弱。
- **GraalVM native-image**：无字节码，按 native 逆向。

## 工具与脚本模板

```bash
# 1. 识别
file chall.jar && unzip -l chall.jar | head
xxd -l 8 chall.class

# 2. 反编译
jadx -d out chall.jar
java -jar cfr.jar chall.jar --outputdir out

# 3. 单类反汇编
javap -p -c -constants chall.class

# 4. Spring Boot 解包
unzip -o chall.jar -d boot && ls boot/BOOT-INF/classes
```

```bash
# 5. 搜关键字符串
grep -r "flag" out/ --include=*.java
strings chall.jar | grep -i "flag\|check\|verify"
```

```java
// 6. 反射调用解密函数（示意）
Class<?> c = Class.forName("a.b.c");
Method m = c.getDeclaredMethod("d", String.class);
m.setAccessible(true);
System.out.println(m.invoke(null, "密文"));
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| CFR 报错退出 | 版本/语法不支持 | 换 Procyon/jadx 或 javap |
| 反编译结果乱码 | 字符串加密 | 动态解密 |
| 找不到 Main-Class | fat jar 分层 | 看 `JarLauncher` |
| `javap` 无方法体 | 抽象/native | 找实现类/so |
| 改 class 后校验失败 | 签名/完整性 | 跳过校验或重打包 |
| `invokedynamic` 读不懂 | lambda/拼接 | 看 bootstrap 方法 |
| Kotlin 反编译缺逻辑 | 内联/协程 | 用 jadx 或看字节码 |

验证：反编译代码要能解释程序行为；动态断点确认关键比较。

## 进阶方向

- Allatori/Zelix 字符串解密自动化。
- Spring Boot 内存马与反序列化（Web 方向交叉）。
- GraalVM native-image 逆向。
- JVM 字节码插桩（ASM/ByteBuddy）做批量分析。
- Android dex 与 JNI（见 `knowledge/mobile-android-ios.md`）。

## 参考来源

- [JVM 规范 (SE 17)](https://docs.oracle.com/javase/specs/jvms/se17/html/index.html) — 访问于 2026-11-28
- [jadx](https://github.com/skylot/jadx) — 访问于 2026-11-28
- [CFR](https://github.com/leibnitz27/cfr) — 访问于 2026-11-28
- [ProGuard](https://github.com/Guardsquare/proguard) — 访问于 2026-11-28
- [Allatori](https://www.allatori.com/) — 访问于 2026-11-28
- [Arthas](https://github.com/alibaba/arthas) — 访问于 2026-11-28
- [dex2jar](https://github.com/pxb1988/dex2jar) — 访问于 2026-11-28
- [JD-GUI](https://github.com/java-decompiler/jd-gui) — 访问于 2026-11-28
