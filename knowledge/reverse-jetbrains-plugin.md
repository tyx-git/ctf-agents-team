---
title: "CTF Reverse - JetBrains 插件逆向"
categories: ["reverse"]
topics:
  - "JetBrains 插件包结构与 plugin.xml"
  - "扩展点、Action 与启动活动"
  - "Kotlin/JVM 字节码反编译"
  - "插件权限模型与运行时观测"
  - "Marketplace 元数据与签名校验"
signals:
  - "样本为 .jar 或 .zip 且含 META-INF/plugin.xml"
  - "plugin.xml 中出现 idea-version since-build"
  - "清单声明 depends com.intellij.modules.platform"
  - "lib 目录下为 Kotlin 编译的 jar"
  - "代码引用 ApplicationManager 或 invokeLater"
  - "解包后出现 messages/*.properties 本地化文件"
  - "安装路径为 AppData/Roaming/JetBrains/<产品>/plugins"
load_when: "目标出现上述信号、需要还原插件逻辑、判断扩展点行为或调试 IDE 插件时加载本文"
---

# CTF Reverse - JetBrains 插件逆向

> **适用版本**：IntelliJ Platform 2021.3–2024.3 插件模型，内容模块（content modules）与 IntelliJ Platform Gradle Plugin 2.x，Vineflower 1.10 与 CFR 0.152
> **最后更新**：2026-12-13
> **覆盖**：插件包布局、plugin.xml 与扩展点、Action 与启动活动、字节码反编译、权限与运行时观测、Marketplace 元数据
> **参考**：IntelliJ Platform SDK 文档、Marketplace 文档、Vineflower、CFR、ASM 与 Kotlin metadata 文档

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

### 判据：看到 X 说明 Y

- 看到 `.jar`/`.zip` 内含 `META-INF/plugin.xml`：JetBrains 平台插件，`plugin.xml` 是唯一的权威清单。
- 看到 `<idea-version since-build="223" until-build="233.*"/>`：插件声明兼容区间，数字是产品构建号（223≈2022.3）。
- 看到 `<depends>com.intellij.modules.platform</depends>`：依赖平台核心；出现 `modules.java`、`modules.python` 说明绑定具体语言能力。
- 看到 `<extensions defaultExtensionNs="com.intellij">`：扩展点注册区，插件的真实行为几乎都在这里挂载。
- 看到 `lib/*.jar` 与 `classes/`：经典布局；`classes/` 是编译产物，`lib/` 是依赖与插件自身可分发的 jar。
- 看到 `<content module-name="...">`：2022.3+ 的内容模块布局，清单与代码被拆分到子目录。
- 看到 `messages/*.properties`：本地化字符串，常含未在代码中硬编码的提示与密钥线索。
- 看到常量池里大量 `ApplicationManager`、`invokeLater`、`ReadAction`：典型 IntelliJ 线程模型代码，反编译后仍可读。
- 看到类名被改成 `a/b/c` 且字符串被加密：经过 ProGuard/R8 或 Allatori 类混淆，需要先还原字符串。
- 看到 `plugin.xml` 中 `postStartupActivity` 或 `applicationService`：无需用户操作即可加载，动态观察要趁早。
- 看到安装目录 `%APPDATA%\JetBrains\<产品><版本>\plugins`：已安装实例；bundled 插件在 IDE 安装目录的 `plugins/` 下。
- 看到 Marketplace 的 `xmlId` 与插件目录名不一致：样本可能来自第三方渠道或被改名重打包。

### 决策：看到 X → 下一步做什么

- 清单可读 → 先枚举 `depends`、`idea-version`、`extensions`，再决定反编译入口类。
- 内容模块布局 → 先读根 `plugin.xml` 的 `<content>`，再进各模块目录找代码。
- 代码被混淆 → 先定位字符串解密函数，或直接用动态调试绕过静态困境。
- 只想要 flag → 全包 `grep -a`、`unzip -p` 逐个 jar 扫字符串，再考虑反编译。
- 需要真实行为 → 用对应版本 IDE 以 `Install Plugin from Disk` 安装，抓 `idea.log` 与网络。
- 逻辑在服务端 → 反编译客户端只拿到协议，重点转向请求构造与响应校验。
- 原生库存在 → `file` 看架构，JNA/JNI 调用点要单独审。
- 插件装不上 → 对比 `since-build` 与本机构建号，必要时改清单重打包。
- 需要复现校验 → 建最小 Gradle 工程，`runIde` 加载插件并下断点。

### 补测清单（命中即止）

1. `file sample.jar; unzip -l sample.jar | head -40`：确认是 jar/zip 及其布局。
2. `unzip -p sample.jar META-INF/plugin.xml | head -80`：直接读清单，不必先全解。
3. `jar tf sample.jar | grep -E '\\.class$' | head`：看包名与类规模。
4. `grep -a -n -E 'Runtime|ProcessBuilder|URLClassLoader|Socket' -r extracted`：定位危险 API。
5. `find extracted -name '*.properties' -o -name '*.xml' | head`：资源与本地化文件清单。
6. `javap -p -c -classpath sample.jar com.example.Entry`：不反编译也能看字节码骨架。
7. `strings -a sample.jar | grep -i 'http\\|token\\|license'`：快速找外联与授权线索。
8. `unzip -p sample.jar META-INF/plugin.xml | grep -E 'since-build|until-build|depends'`：确认兼容性。
9. `jarsigner -verify -verbose sample.jar`：看是否签名、签名者是谁。

## 核心知识点

六个子节按「包布局 → 清单与扩展点 → 线程与服务模型 → 反编译 → 动态观测 → 供应链」展开，先建立「谁在什么时候执行」，再解决「代码怎么读、行为怎么验」。

### 插件包布局与 classloader

- 传统布局：根目录 `META-INF/plugin.xml`，代码在 `classes/`，依赖与自身 jar 在 `lib/`。
- 插件 classloader 会把 `classes/` 与 `lib/*.jar` 一起加入 classpath，jar 之间可互相引用。
- 不支持任意层级的 jar-in-jar：嵌套 jar 只有放在 `lib/` 才会被加载，fat jar 需自行展开。
- 2022.3 起支持内容模块：根清单用 `<content module-name="x">` 指向子目录，子目录各自带 `lib/` 与代码。
- `plugin.xml` 可通过 `<xi:include href="..."/>` 拆分，根清单可能只有身份信息与 include 指令。
- `META-INF/pluginIcon.svg`、`pluginIcon_dark.svg` 是图标约定，缺失不影响加载。
- `messages/` 下的 properties 按 bundle 名加载，`Bundle.message("key")` 在运行期取字符串。
- 资源文件（ inspections 描述、fileTemplates、liveTemplates）以 XML/JSON 形式随包分发，可含模板变量。
- 插件 jar 的 `MANIFEST.MF` 常带 `Implementation-Version`，与 `plugin.xml` 版本可能不一致。
- `plugin.xml` 内 `<vendor url="...">` 与 `<change-notes>` 是溯源线索，但可被随意伪造。
- 插件目录名通常为 `<id>-<version>` 或 `<name>-<version>`，与清单 id 不总相同。

| 条目 | 作用 | 逆向关注点 |
| --- | --- | --- |
| `META-INF/plugin.xml` | 权威清单 | id、依赖、扩展点 |
| `classes/` | 编译产物 | 入口类、混淆程度 |
| `lib/*.jar` | 依赖与自身代码 | 第三方库、原生库 |
| `messages/*.properties` | 本地化 | 隐藏提示、密钥 |
| `META-INF/*.xml` | 可选描述符 | 条件加载配置 |
| `<content>` 子目录 | 内容模块 | 拆分后的真实清单 |

### plugin.xml、扩展点与加载时机

- `<id>` 是插件唯一标识，`<name>` 是显示名，二者不一致时以 id 判断身份。
- `<depends>` 决定平台模块可用性；`optional="true"` 的依赖缺失时不阻止加载，但相关扩展点失效。
- `<idea-version since-build/until-build>` 用构建号表达兼容区间，越界即拒绝安装。
- `<extensions defaultExtensionNs="com.intellij">` 下每个子元素对应一个扩展点，如 `postStartupActivity`、`applicationService`、`annotator`。
- `<actions>` 注册 Action，`<add-to-group>` 决定菜单位置，`<keyboard-shortcut>` 决定快捷键。
- `postStartupActivity` 在项目打开后于 EDT 运行，是最常见的无交互执行入口。
- `applicationService`/`projectService` 通过 `@Service` 注解或清单注册，首次 `getService` 时实例化。
- `<applicationConfigurable>` 提供设置页，`Configurable.apply()` 是配置生效点，常夹带副作用。
- `<fileType>`、`<lang.parserDefinition>`、`<completion.contributor>` 等语言扩展点在编辑时高频触发。
- `<extensionPoints>` 允许插件对外暴露自己的扩展点，形成二次扩展链。
- 条件加载：`<depends optional="true" config-file="x.xml">` 让相关注册只在依赖存在时生效。
- `idea-version` 缺失时插件对所有版本可见，但实际 API 可能不兼容，表现为加载异常。

### 线程模型、服务与持久化

- IntelliJ 使用 EDT + 后台线程池模型，`invokeLater` 投递到 EDT，`executeOnPooledThread` 投递到后台。
- `ReadAction`/`WriteAction` 包裹对 PSI、VFS 的访问，误用会抛 `AssertionError`，反编译时要结合包装判断真实副作用。
- `ApplicationManager.getApplication()`、`ProjectManager.getInstance()` 是全局入口，恶意代码常在此后立刻执行逻辑。
- `@Service` 轻量服务按需创建，`PersistentStateComponent` 负责把状态写进 `*.xml` 配置。
- 持久化文件位于 IDE 配置目录，取证时可从 `options/*.xml` 反推插件写入的敏感值。
- `StartupActivity` 与 `postStartupActivity` 的执行早于用户操作，网络请求常在此发起。
- `ActionUpdateThread` 决定 Action 的更新线程，`update()` 被高频调用，也可作为隐蔽触发点。
- 反射与 `Class.forName` 在插件中很常见（兼容多版本），不要一见反射就判恶意。
- `Runtime.exec`、`ProcessBuilder`、`URLClassLoader`、`Socket`、`HttpClient` 是危险面，需结合参数来源判断。
- `sun.misc.Unsafe`、`Instrumentation`、`javaagent` 在插件中用得少，出现即高优先级。
- Kotlin 协程与 `suspend` 活动在 2023+ 常见，反编译后可能变成状态机，阅读时先找 `invokeSuspend`。
- `Disposer.register` 只影响资源释放，不改变执行时序。

### 字节码反编译：Kotlin、混淆与还原

- JVM 插件最终是 class 文件，`javap -p -c` 可给出无歧义的字节码，是反编译结果的校验基准。
- Vineflower/Fernflower 对 Java 还原质量最好，CFR 对复杂控制流更稳，两者交叉使用。
- Kotlin 编译产物带 `@Metadata` 注解，反编译器常丢失空安全与默认参数语义，需要对照 `kotlinx-metadata` 解析。
- `kotlin.Metadata` 的 `d1`/`d2` 数组可还原函数签名与属性名，是重命名的关键依据。
- ProGuard/R8 混淆只改类名与方法名，字符串常量与调用关系仍在，可据 API 调用反推功能。
- Allatori、Zelix KlassMaster 会加密字符串并插入控制流，需先定位解密例程。
- 字符串解密常见形态：静态方法接收 `int` 索引查表、按字节异或、AES 常量密钥；先用 `javap` 找到方法签名再还原。
- 注解、泛型签名与 `Signature` 属性在混淆后仍保留，可用于恢复类型。
- `META-INF/*.kotlin_module` 记录 Kotlin 文件到类的映射，有助于还原顶层函数。
- 动态代理与 `MethodHandle` 让调用目标在运行期才确定，静态只能看到引导代码。
- 反编译失败时退到 `javap` + `ASM` 文本化，逐方法读栈帧变化。
- 反编译结果必须与 `plugin.xml` 注册的类名、扩展点交叉核对，避免读到未被加载的死代码。

```bash
# 解包、清单与反编译一条龙
mkdir -p ext && unzip -o sample.jar -d ext
sed -n '1,120p' ext/META-INF/plugin.xml
find ext -name '*.jar' -o -name '*.class' | head
java -jar vineflower.jar -dgs=1 ext/classes out-src
# 对单个类只取字节码骨架
javap -p -c -classpath ext/classes com.example.MyAction | head -80
# 扫危险 API 的常量池引用
grep -a -n -E 'java/lang/Runtime|java/net/Socket|URLClassLoader' -r ext/classes | head
```

### 动态调试与运行时观测

- 最稳的路线：用与 `since-build` 匹配的 IDE 版本，`Settings > Plugins > Install Plugin from Disk` 安装后重启。
- `idea.log` 位于用户配置目录的 `log/` 下，记录插件加载、异常与版本拒绝原因。
- `Help > Diagnostic Tools > Debug Log Settings` 可临时打开指定类别的调试日志。
- 需要断点时用 Gradle 的 `runIde` 启动沙箱 IDE，`--args` 传入 `-Didea.log.debug.categories=#com.example`。
- 也可直接给生产 IDE 加 `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005`，再用 IDE 远程附加。
- 网络侧用 `Wireshark`/`mitmproxy`，JVM 默认信任系统证书，必要时用 `-Djavax.net.ssl.trustStore` 指定。
- 文件侧观察配置目录 `options/`、`plugins/` 与临时目录的写入。
- 插件卸载不会清理 `options/` 中的持久化状态，取证要保留整个配置目录。
- `Help > Show Log in Explorer/Finder` 能直接打开日志所在目录，避免猜路径。
- 插件加载失败时 IDE 会禁用并提示，日志里有 `PluginException` 与缺失类名。
- `-Didea.plugins.path` 可指定插件目录，便于隔离实验。
- 断点优先下在 `plugin.xml` 注册的入口类构造器与 `actionPerformed`。

```bash
# 启动带 JDWP 的沙箱 IDE（Linux/macOS 写法，Windows 用 idea64.exe）
IDEA_BIN=/opt/idea/bin/idea.sh
"$IDEA_BIN" -Didea.plugins.path=/tmp/plugtest \
  -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005 &
tail -f ~/.cache/JetBrains/IntelliJIdea2024.1/log/idea.log | grep -i -E 'plugin|exception'
```

### 权限模型与 Marketplace 供应链

- 插件与 IDE 同进程运行，拥有当前用户的完整文件与网络权限，没有沙箱。
- IDE 在启动时加载插件，恶意代码可在项目打开前执行，用户难以察觉。
- Marketplace 提供插件元数据与历史版本，投毒常发生在账号被盗后的一次更新。
- 官方 REST 接口按数字 `pluginId` 查询详情与更新列表，返回 JSON 含版本、下载地址与兼容区间。
- 下载地址通常指向 `downloads.marketplace.jetbrains.com`，第三方镜像可能被替换。
- IDE 对市场来源插件有校验机制，但 `Install Plugin from Disk` 不做发布者身份绑定，本地包可任意构造。
- `plugin.xml` 中的 `<vendor>` 与签名者不必一致，身份判断应以签名与来源为准。
- `depends` 可指向付费插件模块，缺失时相关功能静默失效，也被用来做环境探测。
- 插件更新在后台下载并替换目录，旧版本可能被删除，取证要及时复制。
- 企业可通过 `idea.properties` 与私有市场限制来源，但本地安装路径仍可绕过。
- 报告里记录 `id`、`version`、`since-build`、下载 URL 与 SHA-256，便于复现。

## 攻击链与解题流程

### Step 1：解包与清单勘察

**目的**：确认包布局、版本区间、依赖与注册的入口类。
**命令**：`unzip -o sample.jar -d ext; sed -n '1,160p' ext/META-INF/plugin.xml`
**失败分支**：`plugin.xml` 被 `<xi:include>` 拆分时顺着 href 找齐；缺少清单说明不是标准插件，按普通 jar 反编译并 grep 关键字。

### Step 2：定位入口与扩展点

**目的**：把 `postStartupActivity`、Action、Service 映射到具体类，确定执行顺序。
**命令**：`grep -n -E 'class=|serviceInterface|implementation=' ext/META-INF/plugin.xml | head -40`
**失败分支**：类名被混淆时用 `jar tf` 找实现 `AnAction`/`StartupActivity` 的类，或在字节码里搜 `actionPerformed` 的调用者。

### Step 3：反编译并还原关键逻辑

**目的**：读懂校验、解密、外联与载荷释放的完整链路。
**命令**：`java -jar vineflower.jar ext/classes out-src; grep -rn 'ProcessBuilder\|HttpClient\|Base64' out-src | head`
**失败分支**：Kotlin 语义丢失时用 `kotlinx-metadata` 补签名；字符串加密时先还原解密函数，再批量调用求值。

### Step 4：动态安装与观测

**目的**：确认扩展点确实触发、外联目标与落盘位置，验证静态推断。
**命令**：`idea.sh -Didea.plugins.path=/tmp/plugtest -agentlib:jdwp=...`，同时 `tail -f idea.log`
**失败分支**：插件被版本拒绝时改 `since-build` 重打包；仍不激活则检查 `depends`、可选依赖与内容模块清单。

### Step 5：复现与交叉验证

**目的**：用最小复现证明关键分支，排除「死代码」误判。
**命令**：建 Gradle 工程 `runIde`，或在 `actionPerformed` 下断点后手工触发 Action。
**失败分支**：IDE 版本与插件不匹配导致 API 缺失时，用 `javap` 确认调用的方法签名是否存在于目标平台 jar。

## 常见变体与绕过

- **经典布局型**：`classes/` + `lib/`；判据是 `plugin.xml` 直接列出类名且类文件可解。
- **内容模块型**：根清单含 `<content module-name>`；判据是根目录几乎无代码，逻辑在子目录。
- **拆分清单型**：`plugin.xml` 只有身份与 `<xi:include>`；判据是 include 指向多个 xml。
- **Kotlin 协程型**：入口是 `suspend` 或 `invokeSuspend` 状态机；判据是类中出现 `Continuation` 参数。
- **强混淆型**：类名 `a/b/c` 且字符串加密；判据是大量 `String decrypt(int)` 与异常控制流。
- **反射兼容型**：按 IDE 版本反射调用不同 API；判据是版本字符串比较与 `Class.forName` 组合。
- **静默网络型**：`postStartupActivity` 直接发请求；判据是启动即出现外联而用户未操作。
- **原生库型**：`lib` 内含 `.so`/`.dll`；判据是 `file` 显示共享库且有 JNI 导出。
- **动态加载型**：运行期下载 jar 并 `URLClassLoader` 加载；判据是临时目录出现新 jar。
- **IDE 破解型**：篡改授权校验或重置试用状态；判据是引用 `LicenseManager`、`com.intellij.ide.license`。
- **更新劫持型**：自带检查更新并下载替换自身；判据是代码中出现自身插件 id 与下载地址。
- **资源藏匿型**：flag 在 `messages`、模板或图标中；判据是代码无明显逻辑但资源异常。
- **双清单型**：`plugin.xml` 与 `META-INF/*.xml` 注册冲突；判据是同一扩展点被注册两次。
- **沙箱探测型**：检测 `idea.plugins.path`、调试端口后走良性分支；判据是启动参数与环境变量分支。
- **插件内嵌插件型**：释放并安装第二个插件；判据是写 `plugins/` 目录并触发重启。
- **假插件型**：只有清单与空实现，真正逻辑在 `lib` 的第三方同名类；判据是类加载顺序与重复类名。

## 工具与脚本模板

- `unzip` / `jar`：解包并列出清单与类文件。
- `Vineflower`：主力 Java 反编译器，支持泛型与调试信息。
- `CFR`：复杂控制流与新版字节码的补充反编译器。
- `javap -p -c`：字节码基准，校验反编译结果。
- `JD-GUI`：快速浏览 jar 内类结构。
- `ASM` / `javap` 文本化：处理反编译失败的类。
- `kotlinx-metadata-jvm`：解析 `@Metadata` 还原 Kotlin 签名。
- `jadx`：遇到 Android 侧 JetBrains 组件时使用。
- `strings` / `grep -a`：对 jar 与 class 做原始字符串扫描。
- `jarsigner -verify`：检查签名与签名者。
- `jdeps`：看类依赖与缺失模块。
- `IntelliJ Platform Gradle Plugin`：`runIde` 沙箱启动与 `verifyPlugin` 校验。
- `idea.log` + Debug Log Settings：运行时日志与分类调试。
- `JDWP` / 远程调试：给生产 IDE 挂调试器。
- `Wireshark` / `mitmproxy`：外联与协议分析。
- `zipinfo` / `7z l`：核对条目与压缩方式。
- `sha256sum`：样本与解包结果留痕。
- `git diff --no-index`：版本间差异比对。
- `ClassGraph`：批量扫描类路径与注解。

```python
# plugin_scan.py —— 读 plugin.xml，列出依赖/扩展点，并扫描 class 中的危险 API
import sys, zipfile, re, xml.etree.ElementTree as ET

path = sys.argv[1]
z = zipfile.ZipFile(path)
xml = z.read("META-INF/plugin.xml").decode("utf-8", "replace")
root = ET.fromstring(xml)
print("id:", (root.findtext("id") or "").strip())
print("version:", (root.findtext("version") or "").strip())
iv = root.find("idea-version")
print("since/until:", iv.get("since-build") if iv is not None else None,
      iv.get("until-build") if iv is not None else None)
for dep in root.findall("depends"):
    print("depends:", (dep.text or "").strip(), "optional" if dep.get("optional") else "")
risky = re.compile(rb"java/lang/Runtime|java/lang/ProcessBuilder|java/net/Socket|"
                   rb"URLClassLoader|java/lang/instrument|ObjectInputStream")
for name in z.namelist():
    if name.endswith(".class") and risky.search(z.read(name)):
        print("risky:", name)
```

依赖：Python 3.8+ 标准库；只做静态扫描，不执行插件代码。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 插件装不上并提示版本不兼容 | `since-build` 高于本机构建号 | 改清单重打包或换 IDE 版本 |
| 反编译结果与方法签名不符 | Kotlin 默认参数与空安全被折叠 | 对照 `javap` 与 metadata |
| 混淆类完全读不懂 | 字符串被加密，控制流被平坦化 | 先还原解密函数再读 |
| 断点不命中 | 类未被加载或走了另一份 jar | 用 `-verbose:class` 确认来源 |
| 代码明明存在却不执行 | 扩展点未注册或依赖缺失 | 核对 `plugin.xml` 与 `depends` |
| 安装后 IDE 变慢但无异常 | `postStartupActivity` 做重活 | 看启动活动与线程 dump |
| 卸载后配置仍被读取 | `options/*.xml` 残留 | 连同配置目录一起清理取证 |

- 验证：`plugin.xml` 中注册的每个类都能在 classpath 中找到，才算入口判断完整。
- 验证：反编译出的关键方法在 `javap` 中有对应指令，才算没有读错版本。
- 验证：断点停在自己关心的类且调用栈来自扩展点，才算动态路线成立。
- 验证：`idea.log` 出现该插件的加载记录与预期异常，才能解释「无反应」现象。
- 验证：外联目标与代码中的 URL 常量一致，才算网络结论可靠。
- 验证：`jarsigner -verify` 结果与来源一致，才能排除重打包。

## 进阶方向

- 研究内容模块与拆分清单的解析顺序，定位清单与代码不一致的隐藏注册。
- 对 Kotlin 协程状态机做还原规则，输出原始 `suspend` 调用链。
- 建立危险 API 到扩展点的映射，自动判定插件的风险类别。
- 分析 Allatori/Zelix 的字符串加密模板，写通用解密器。
- 研究 IDE 的插件签名与更新校验流程，构造可复现的供应链实验。
- 对 Marketplace 历史版本做 diff，量化投毒前后的行为差异。
- 用 ClassGraph 构建插件类依赖图，找出动态加载与反射桥接点。
- 把清单解析、反编译、`runIde` 动态验证串成流水线，批量输出插件画像。

## 参考来源

- IntelliJ Platform 插件配置文件 — https://plugins.jetbrains.com/docs/intellij/plugin-configuration-file.html （访问于 2026-12-13）
- IntelliJ Platform 插件结构 — https://plugins.jetbrains.com/docs/intellij/plugin-structure.html （访问于 2026-12-13）
- 扩展点列表 — https://plugins.jetbrains.com/docs/intellij/extension-point-list.html （访问于 2026-12-13）
- Kotlin Metadata 说明 — https://kotlinlang.org/docs/metadata-jvm.html （访问于 2026-12-13）
- Vineflower 反编译器 — https://github.com/Vineflower/vineflower （访问于 2026-12-13）
- CFR 反编译器 — https://www.benf.org/other/cfr/ （访问于 2026-12-13）
- ASM 字节码库 — https://asm.ow2.io/ （访问于 2026-12-13）
- JetBrains Marketplace — https://plugins.jetbrains.com/ （访问于 2026-12-13）
- IntelliJ Platform Gradle 插件 — https://github.com/JetBrains/intellij-platform-gradle-plugin （访问于 2026-12-13）
