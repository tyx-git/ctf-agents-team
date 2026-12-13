---
title: "CTF Reverse - Java Applet / JNLP / JavaFX 打包分析"
categories: ["reverse"]
topics:
  - "Applet 生命周期与 jar 结构"
  - "JNLP 描述符与资源下载"
  - "签名与权限模型"
  - "字节码还原与反编译链"
signals:
  - "目标含 .jar、.jnlp、.jpi 或页面 embed/object 引用 java 插件"
  - "manifest 含 Permissions/Codebase/Main-Class"
  - "存在签名 jar 与证书链文件"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Java Applet / JNLP / JavaFX 打包分析

> **适用版本**：JDK 1.4–8（Applet/Web Start 可用期）、JDK 9–17（Applet API 移除、JNLP 退场）、JavaFX 8–21
> **最后更新**：2026-12-10
> **覆盖**：jar/manifest 结构、Applet 生命周期与沙箱、JNLP 描述符、签名与权限模型、反编译与字节码还原、JDWP 动态调试、native 库提取
> **参考**：JAR File Specification、Java Security Architecture、JNLP Specification、JVM Specification、jarsigner 工具文档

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

先说判读：Java 侧题目九成不是"逆向一整门语言"，而是"找到一个入口 + 定位一段校验逻辑"，容器结构比算法更重要。

- 有 `.jar` 就先当 zip 拆，不要急着反编译：`unzip -l` 的条目列表直接暴露包名、依赖 jar、资源与签名目录。
- 有 `.jnlp` 说明真正的入口在 XML 里，jar 只是被下载的资源，`codebase` 才是相对路径的基准。
- 有 `META-INF/*.SF` 说明签名链路完整，改代码必须先解决签名而不是先解决算法。
- JavaFX 与 Kotlin/Scala 产物会让类名膨胀（`$1`、`lambda$`、`Companion`），别把它们误当混淆。
- 判读核心是三条线：入口（谁调用校验）、权限（沙箱还是全权限）、实现（纯 Java 还是带 native）。

看到 `.jar`/`.jpi`/`.jfx` 说明是 Java 容器题，下一步先 `unzip -l` 数条目并读 `META-INF/MANIFEST.MF`。

看到 manifest 里 `Permissions: all-permissions` 说明作者预期代码要越出沙箱，下一步查是否有 `Runtime.exec`、文件读写、`System.loadLibrary`。

看到 `Codebase` 或 `Application-Library-Allowable-Codebase` 说明权限做了来源绑定，下一步确认题目环境里 jar 的实际加载域名。

看到 `.jnlp` 说明走 Web Start 路线，下一步递归解析 `resources/jar` 与 `application-desc`，把 `main-class` 和全部 `argument` 记下来。

看到签名文件与证书链说明完整性可被验证，下一步用 `jarsigner -verify -verbose -certs` 看证书主题是否自签、条目摘要是否全 OK。

看到页面 `embed`/`object` 带 `type="application/x-java-applet"` 说明是内嵌 Applet，下一步抓 `<param>` 列表与归档名，参数往往就是输入或密钥。

## 核心知识点

### 1. 容器结构：jar / jpi / jfx 与 MANIFEST 关键键

`.jar` 本质就是 zip，`unzip -l` 看条目、`unzip -p x.jar META-INF/MANIFEST.MF` 读清单，不需要 JDK。

`META-INF/MANIFEST.MF` 是唯一必读文件，`Main-Class` 决定 `java -jar` 的入口类，缺它就只能靠 `-cp` 猜主类。

`Permissions: all-permissions` 表示申请全权限；缺省（或显式 `sandbox`）只能在沙箱内运行，能力边界完全不同。

`Codebase` 限定"只对来自这些来源的 jar 授予权限"，`Application-Name` 则用于授权对话框展示，二者与签名共同构成权限授予凭据。

`Class-Path` 引用外部 jar，解析基准是 jar 自身所在目录（JNLP 场景是 `codebase`），这是"拆包藏类"的常见手法。

签名产物是三件套：`META-INF/*.SF`（逐条目摘要）、`*.RSA`/`*.DSA`（签名块）、较新的 `*.EC`（椭圆曲线签名）。

`META-INF/maven/**/pom.properties` 一出现就是构建产物，能直接反查 groupId、artifactId、version，进而找同类公开源码。

`.jpi` 是 Jenkins 插件，内容等价于带 `META-INF/maven` 与 `WEB-INF/lib` 的 jar；`.hpi` 只是旧扩展名。

JavaFX 产物可能是 `.jfx` 自解压包、`jlink` 运行时镜像，或普通 jar 里带一个 `javafx.application.Application` 子类。

| 键 | 典型值 | 判读 |
| --- | --- | --- |
| `Main-Class` | `com.x.Main` | `java -jar` 的入口类 |
| `Permissions` | `all-permissions` | 申请全权限，越出沙箱 |
| `Codebase` | `*.example.com` | 权限绑定来源域 |
| `Class-Path` | `lib/a.jar b.jar` | 外部依赖，基准是 jar 目录 |

### 2. Applet 生命周期与沙箱边界

生命周期五步：`init()` 加载时一次、`start()` 每次进页面、`paint(Graphics)` 重绘、`stop()` 离开页面、`destroy()` 卸载。

CTF 常把校验埋在 `start()` 或 `paint()` 而不是 `init()`，只补 `init()` 的调用会漏逻辑。

参数来自 HTML 的 `<param name="x" value="y">`，Java 侧用 `getParameter("x")` 读，缺失时返回 `null`，题目里常作为"输入"或"口令"。

`getCodeBase()` 返回 jar 的 URL，`getDocumentBase()` 返回宿主页面 URL，二者可能不同域，这是历史来源检查漏洞的经典来源。

沙箱 Applet 的能力边界很硬：只能连回 `codebase` 所在主机、不能读本地文件、不能起进程、不能改系统属性、不能访问剪贴板以外资源。

`all-permissions` Applet 需要签名且用户在对话框点"允许"，之后等价于本地应用，可以 `Runtime.exec`、任意读写文件、加载 native 库。

完全没有 `main` 方法不要慌，Applet 由容器驱动；本地复现时自己补一个 `main` 依次调 `init()` 与 `start()` 即可跑起来。

`paint()` 里的校验常是"把 flag 画到离屏 `BufferedImage` 再逐像素比对"，读 `drawString` 的坐标与颜色参数，别只看返回值。

出现 `netscape.javascript.JSObject` 说明 Applet 与页面 JS 互调，真正的输入可能从 DOM 里取，需要一并看页面的 `param` 与 `<script>`。

JDK 11 起 `java.applet` 虽仍在但插件早已移除，实战按"静态分析 + 本地手补 main"处理，不要指望浏览器能跑。

沙箱与全权限的分水岭是"策略文件是否授予 `AllPermission` 给该 `CodeSource`"，所以同一条代码在两个环境里行为可能完全不同。

### 3. JNLP 描述符结构与资源解析

根元素是 `jnlp`，属性 `codebase` 是所有相对路径的基准，缺席时以描述符自身位置为准。

`information` 放元数据：`title`、`vendor`、`homepage`、`offline-allowed`；`offline-allowed` 一旦出现，本机缓存里能翻到全部 jar。

`security` 只有两种取值：`all-permissions` 与 `j2ee-application-client-permissions`，前者是全权限开关。

`resources` 是资源清单：`j2se`（版本要求）、`jar`（`href`/`main`/`size`/`download`）、`nativelib`（本地库）、`property`（向 `System` 注入属性）。

`jar` 元素的 `main="true"` 标记哪个 jar 带入口类，与 MANIFEST 的 `Main-Class` 冲突时以 JNLP 为准。

`application-desc` 是桌面应用形态：`main-class` 属性加若干 `argument` 子元素，等价于命令行参数。

`applet-desc` 是浏览器内嵌形态：`main-class`、`documentbase`、`width`、`height` 加 `param` 子元素，等价于 `embed` 的 `param`。

`update` 元素（`check="always|timeout|background"`、`policy`）控制版本检查，CTF 常把它改成不检查以固定资源版本。

`extension` 元素引用外部描述符做组件复用，解析时必须递归，否则会漏掉真正带校验代码的 jar。

`property` 注入的键值会直接影响运行行为（如 `java.security.policy`、`sun.java2d.headless`），是隐藏参数的高发处。

Web Start 会把资源缓存到用户目录下的 `deployment` 缓存区，题目环境里直接去那里捞 jar 比重新请求更快。

### 4. 签名与权限模型

`jarsigner -verify -verbose -certs x.jar` 打印每个条目的摘要状态与证书链，是签名题的第一条命令。

输出 `jar verified` 只说明签名完整，不说明证书可信；自签证书同样会显示 verified，容易被误判为"没法改"。

签名是双层保护：`*.SF` 保护 manifest 中每个条目的摘要，签名块保护 `*.SF`，所以改任一 class 字节都会摘要不匹配。

典型报错是 `SecurityException: invalid signature file digest for Manifest main attributes` 或 `SHA-256 digest error`。

改代码的两条路：一是解包改完用 `jarsigner -keystore my.jks -signedjar out.jar in.jar alias` 整包重签；二是直接删 `META-INF` 下的签名文件。

删签名会让 `all-permissions` 失效，因为权限来自"受信证书 + Codebase"的组合，此时要么改 manifest 降级预期，要么用本地策略授权。

本地策略比改 jar 更快：写一个 `java.security.policy` 给对应 `CodeSource` 授 `AllPermission`，再用 `-Djava.security.policy=` 加载。

`AccessController.doPrivileged` 只有在调用栈里存在受限帧时才有意义，逆向看到它通常意味着"这里有提权点"。

`SecurityManager` 在 JDK 17 弃用、21 之后需显式 `-Djava.security.manager=allow` 才可设置，老题要按版本处理。

权限模型的关键对象是 `CodeSource`（URL + 证书数组）与 `ProtectionDomain`，断点打在这两处能看到真实授予结果。

`keytool -list -v -keystore` 可以列出证书主体、有效期与签名算法，判断是否自签只需看 `Issuer` 与 `Subject` 是否相同。

### 5. 反编译链与字节码还原

`javap -p -c -constants Foo.class` 看私有成员、常量池与字节码，是最不会失真的"地基"工具。

`javap -v` 额外给出 `BootstrapMethods`、`StackMapTable`、`InnerClasses`，排查 `invokedynamic` 与内部类时必须开。

三家反编译器互补：CFR 对新语法最稳、Procyon 对泛型与 lambda 更友好、Fernflower 对控制流还原最自然。

`jadx` 主攻 Android，但对混淆 jar 的自动改名、资源提取与字符串搜索更强，dex 场景先 `dex2jar` 再进上述工具。

字符串常量是最快入口：`strings -n 4 x.jar`、`grep -a "flag"`、`javap -v` 的 `ldc` 三路并行，往往几分钟就能定位校验点。

混淆名 `a`/`b`/`aa` 不要硬读，按调用关系恢复：从 `equals`、`compare`、`exec` 等敏感 API 反推调用者，再自底向上重命名。

`Outer$1`、`lambda$main$0`、`access$000` 都不是噪声，它们指向真实逻辑或合成桥接，反编译器偶尔会把它们吞掉，需回看字节码。

字符串拼接与反射会让静态交叉引用断链，`Class.forName("a"+"b")` 要自己算常量折叠结果，或用动态调试直接看加载的类名。

带 `native` 修饰的方法只有声明没有实现，逻辑在 `.so`/`.dll`/`.dylib` 里，反编译到此为止，转 native 逆向。

`-parameters` 编译的 class 会保留参数名，`LocalVariableTable` 会保留局部变量名，这两个属性是混淆题的"送分项"。

遇到 `StackOverflowError` 式的超大方法，先把方法切块用 `javap` 反汇编读，不要指望反编译器一次成功。

### 6. 动态运行与 JDWP 调试

本地起：`java -jar target.jar`；缺依赖时 `java -cp "target.jar;lib/a.jar" com.x.Main`（Linux 用 `:` 分隔）。

放宽安全：`-Djava.security.manager=allow` 允许设置安全管理器，配 `-Djava.security.policy=my.policy` 精确授权。

JDWP 挂调试：`-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005`，再用 `jdb -attach localhost:5005` 打断点。

`suspend=y` 会让 JVM 停在启动处等调试器连入，适合"程序一跑就崩"的场景；`address=*:5005` 在 JDK 9 之后才允许带星号。

`-verbose:class` 看类加载顺序与来源 jar，能快速确认某个类到底是从哪个包加载的，判断有无重复类劫持。

字节码插桩比改逻辑快：`javaagent` 加 ASM/ByteBuddy 在 `ClassFileTransformer` 里把 `check()` 直接改成 `return true`。

`System.loadLibrary("x")` 说明有 native 库，`unzip -l x.jar` 找 `.so`/`.dll`/`.dylib`，解出来后交给 IDA/Ghidra。

反射调用在字节码里统一是 `Method.invoke`，断点下在 `invoke` 上看 `getName()` 与参数，比追调用链省事。

条件断点配合 `-D` 注入的开关变量，可以在不重启的情况下反复试不同输入，适合逐字节校验的爆破。

如果题目只给了 class 文件没有 jar，`java -cp . com.x.Main` 也能跑；缺 `META-INF` 只影响签名与清单入口。

## 攻击链与解题流程

### Step 1：确认容器类型与入口类

**目的**：把"一个二进制附件"拆成可读的文件树，锁定入口类与依赖关系，避免一上来就反编译整包。
**命令**：`unzip -l target.jar`，然后 `unzip -p target.jar META-INF/MANIFEST.MF | tr -d '\r'`，再 `unzip -o target.jar -d out/`
**失败分支**：若报"not a zip"，改试 `file`、`7z l`，或按 `.jpi`/`.jfx` 处理；若条目里只有 `.class` 且无 MANIFEST，按类路径手工拼 `-cp`。
再补一步：`unzip -l` 输出里专门找 `META-INF/maven`、`lib/`、`*.so`、`*.properties` 四类条目，它们分别对应构建元数据、外部依赖、native 实现与配置。

### Step 2：解析权限与描述符

**目的**：判断代码运行在沙箱还是全权限，并确定 JNLP/HTML 里到底注入了哪些参数。
**命令**：`unzip -p target.jar META-INF/MANIFEST.MF`；有 `.jnlp` 时 `xmllint --format app.jnlp` 逐节点读 `security`、`resources`、`application-desc`
**失败分支**：manifest 无 `Permissions` 说明默认沙箱，先按沙箱能力推演；JNLP 里 `jar` 的 `href` 是相对 `codebase` 的，直接当文件名会找不到。
参数要全部列成表：`param` 名、默认值、在代码里被 `getParameter` 读取的位置，三者对齐后往往就能看出"输入在哪"。

### Step 3：反编译并定位校验逻辑

**目的**：把字节码还原成可读代码，找到读取输入与做比较的那一段。
**命令**：`cfr --outputdir src target.jar`，配合 `grep -rn "getParameter\|equals\|doPrivileged\|Runtime" src/`
**失败分支**：反编译报 `failed to decompile` 时换 `procyon` 或 `fernflower`，仍失败则回退 `javap -p -c` 逐方法读字节码。
优先看 `ldc` 常量与字符串比较点；若校验在 native 方法里，Step 3 只产出方法签名，实现留给 Step 5。

### Step 4：动态跑起来验证假设

**目的**：用实际输入验证静态分析结论，避免在反编译失真处浪费时间。
**命令**：`java -Djava.security.manager=allow -jar target.jar`；需要断点时加 `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005` 后 `jdb -attach localhost:5005`
**失败分支**：`UnsupportedClassVersionError` 换匹配 JDK；`ClassNotFoundException` 按 `Class-Path` 补 `-cp`；无 main 时自写启动类调 `init()`/`start()`。
逐字节校验的题可以先用 `javaagent` 插桩把比较函数改成打印两侧参数，一次运行拿到全部期望值，比爆破快得多。

### Step 5：处理签名、native 与最终落地

**目的**：在改动代码或提取隐藏逻辑之后，仍然能让程序跑通并拿到 flag。
**命令**：改完 class 后 `jarsigner -keystore my.jks -signedjar out.jar in.jar alias`；或 `zip -d x.jar "META-INF/*.SF" "META-INF/*.RSA"` 去签名；native 库用 `unzip -o x.jar "*.so"` 抽出
**失败分支**：重签后仍被拒，检查 `Codebase` 与实际来源是否匹配；去签名后权限下降，用本地策略文件补授权；native 逻辑走 Ghidra 反编译。
最后统一复核：flag 格式、程序输出路径（可能是 Applet 画在画布上、或写进 `System.out`、或回传到远端），三者都要覆盖到。

## 常见变体与绕过

- **页面内嵌 Applet**：`<embed type="application/x-java-applet" archive="a.jar" code="X.class">` 加一串 `param`，机制是参数即输入；判据是 HTML 里出现 `x-java-applet` 与 `archive` 属性。
- **JNLP 二次下载**：描述符只给一个薄启动 jar，真实逻辑靠 `jar` 列表或 `extension` 递归拉取；判据是第一个 jar 里没有校验代码，且 `resources` 有多个 `jar`。
- **Class-Path 拆包**：逻辑分散在 manifest 声明的外部 jar 里；判据是 `Class-Path` 非空且目录下有未被打包的同名 jar。
- **整包重签绕过**：作者预期你改不了签名，实际可以自签覆盖；判据是 `jarsigner -verify` 显示自签且程序仅校验"签名是否存在"。
- **JavaFX 自解压包**：`.jfx` 双击释放出 jar 与运行时；判据是文件头不是 zip 而是自解压 stub，用 `binwalk`/`7z` 能剥出 jar。
- **Kotlin/Scala 产物**：类名带 `$`、`Companion`、`lambda$`，`invokedynamic` 大量出现；判据是存在 `kotlin/` 或 `scala/` 包前缀。
- **native 校验下沉**：`check()` 声明为 `native`，逻辑在 jar 内的 `.so`；判据是 `javap` 只有方法签名，`unzip -l` 有 `lib*.so`。
- **自定义 ClassLoader 加密加载**：类被异或/AES 后藏在资源里，运行时解密 `defineClass`；判据是 `resources` 里有非 class 后缀的大二进制块且代码中出现 `defineClass`。

## 工具与脚本模板

- 拆包与清单：
    - `unzip -l x.jar` / `unzip -p x.jar META-INF/MANIFEST.MF`：先看条目与入口，必要时 `tr -d '\r'` 清洗 CRLF。
    - `7z l` / `binwalk`：文件头不是 zip 时判容器，`.jfx` 自解压包靠它们剥壳。
- 签名与证书：
    - `jarsigner -verify -verbose -certs x.jar`：逐条目摘要加证书链，注意自签同样显示 verified。
    - `keytool -list -v -keystore my.jks`：看 Subject/Issuer、有效期与签名算法，判断是否自签。
- 反编译与字节码：
    - `cfr --outputdir src x.jar`：主力反编译，对新语法最稳，`--extraclasspath` 补依赖。
    - `procyon` / `fernflower`：CFR 失败时换，泛型与控制流还原各有优势。
    - `javap -p -c -constants Foo.class`：反编译失败时的唯一可信来源，先读常量池。
    - `jadx` / `dex2jar`：Android 侧或重混淆 jar 的自动改名与资源提取。
- 动态与改写：
    - `java -Djava.security.manager=allow -jar x.jar`：本地起服务，补沙箱能力。
    - `jdb -attach localhost:5005`：配 `-agentlib:jdwp=` 断点下在比较与反射处。
    - `javaagent` + ByteBuddy：在 `ClassFileTransformer` 里把校验方法改成返回真。
    - `strings -n 4 x.jar | grep -a "flag"`：最快的常量入口，先于反编译。

```powershell
# 一键拆包 + 读清单 + 列签名（PowerShell，输出到 out 目录）
$out = "out"; Copy-Item target.jar "$out.zip" -Force
Expand-Archive -Path "$out.zip" -DestinationPath $out -Force
Get-Content "$out/META-INF/MANIFEST.MF" | ForEach-Object { $_.TrimEnd("`r") }
Get-ChildItem "$out/META-INF" | Where-Object { $_.Extension -in ".SF",".RSA",".DSA" }
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `SecurityException: invalid signature file digest` | 改了 class 但没重签 | 整包 `jarsigner` 重签，或删除 `META-INF` 下签名文件 |
| `ClassNotFoundException` 找不到主类 | `Class-Path` 基准是 jar 所在目录 | 按 jar 实际位置补 `-cp`，或用绝对路径重试 |
| 反编译输出大段 stub 或报失败 | 字节码版本过新或混淆器改造过 | 换 CFR/Procyon，或直接 `javap -p -c` 读字节码 |
| Applet 所有 `getParameter` 返回 null | 直接 `java -jar` 跑，没有容器注入 | 自写 main 手动设参数，或用 `applet-desc` 还原调用 |
| `UnsupportedClassVersionError` | class 版本高于本机 JDK | 换匹配版本 JDK，或纯静态分析不运行 |
| `jar verified` 但运行仍要求授权 | 证书自签、未被信任，权限未授予 | 本地策略文件授权，或改 manifest 降为沙箱需求 |

- 验证：`unzip -l` 的条目数与 `META-INF` 内容是否和解压目录一致，确认没有隐藏条目或重复条目。
- 验证：`jarsigner -verify -verbose` 的逐条目摘要必须全为 OK，出现 "unsigned" 行说明还有未覆盖条目。
- 验证：反编译结果里每个 `native` 方法都应有对应实现文件，否则说明还有一层没拆。
- 验证：动态跑一遍时 `-verbose:class` 的类加载来源与预期 jar 一致，防止被同名类劫持。
- 验证：最终的 flag 提取方式（标准输出、画布像素、网络回传、文件写出）至少两种可复现。

## 进阶方向

- 研究 JDK 9 之后模块化对类加载的影响，为什么同一份代码在 JPMS 下会因包分裂而失败。
- 深入 `CodeSource` 与 `ProtectionDomain` 的授予流程，搞清策略文件与签名如何联合决定权限。
- 分析常见 Java 混淆器（ProGuard、Allatori、Zelix）对控制流与字符串的改造手法，建立识别特征表。
- 学习 JVM 字节码层面的人工还原：把 `goto`/`tableswitch` 还原成 `if`/`switch` 的判定规则。
- 掌握 javaagent + ASM 的插桩与反插桩对抗，理解为什么"删校验"有时比"改校验"更容易被检测。
- 研究 JNI 边界：`JNIEnv` 表结构与 `RegisterNatives` 动态注册如何隐藏函数名。
- 探索 JavaFX/Android 双端复用代码的题，如何从一处校验推到另一处。
- 复盘历史 CTF 中"签名校验 + 参数注入"的组合题，总结最小改动路径。

## 参考来源

- JAR File Specification（Oracle Java 文档）
- Java Security Architecture（JDK 安全指南）
- JNLP Specification（JSR-56，Java Web Start 描述符规范）
- JVM Specification（字节码与类文件格式）
- jarsigner 与 keytool 工具官方文档
- CFR、Procyon、Fernflower 反编译器项目文档
