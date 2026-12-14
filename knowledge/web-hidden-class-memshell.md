---
title: CTF Web - 隐藏类承载内存马
categories: ["web"]
topics:
  - Java 隐藏类
  - defineHiddenClass
  - 无文件内存马
  - JEP 371
  - 堆取证
signals:
  - heap dump 中 Class 对象的名称带 /0x 十六进制后缀
  - Class.forName 查不到但进程存在未知类行为
  - ClassLoader 的已加载类列表无法反查该类
  - jcmd GC.class_histogram 出现 /0x 后缀条目
  - -Xlog:class+load 没有对应的加载记录
  - jstack 栈帧出现 pkg.Class/0x 形式的方法名
  - JFR jdk.ClassLoad 无事件但执行采样出现未知类
load_when: 在 JDK 15 以上的 Java Web 容器里遇到无法用 Class.forName 解释的驻留行为，需要在堆转储、类直方图与栈帧中辨认隐藏类承载的内存马时加载。
---

# CTF Web - 隐藏类承载内存马

> **适用版本**：JDK 15–25（JEP 371 起提供 `defineHiddenClass`），宿主可为 Tomcat 9–11、Spring Boot 2.7–4.x 等 Java Web 容器；JDK 21 起 JEP 451 对动态 attach 发出警告，版本细节以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：`MethodHandles.Lookup.defineHiddenClass(bytes, true, NESTMATE)` 定义隐藏类、`/0x...` 类名后缀、无 ClassLoader 登记归属、`MethodHandle` 调用路径；与 `defineClass`、`Unsafe.defineAnonymousClass` 的差异；堆、JFR、类直方图、栈帧四类证据。
> **参考**：JEP 371、JEP 451、`MethodHandles.Lookup` Javadoc 与隐藏类实践文章，完整链接见文末。
> **边界**：与 `knowledge/web-java-memory-shell.md` 的分工：该文的 Agent 型讲 attach 落 Filter，本文讲 JEP 451 收紧后「不注册、不落类名」的隐藏类承载路径。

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

1. **heap dump 中出现 `java.lang.Class` 对象，`getName()` 形如 `com.example.Payload/0x00007f3a1c2d0000`** → 名称带 `/0x` 后缀是隐藏类的强特征，普通类不会这样命名。
2. **`Class.forName("com.example.Payload")` 抛 `ClassNotFoundException`，但进程里明确有该类的方法在跑** → 隐藏类不注册到任何 `ClassLoader` 的命名表，按名字查不到是设计使然。
3. **`ClassLoader.loadClass`/`findLoadedClass` 均找不到，而 heap 中该 `Class` 对象仍被 `MethodHandle` 或 `Lookup` 持有** → 说明类对象通过引用链存活，不是通过类加载器存活，符合隐藏类的弱引用语义。
4. **`jcmd GC.class_histogram` 出现 `/0x` 后缀条目，且数量随请求增长** → 运行期反复定义隐藏类；不同 JDK 的直方图呈现有差异，需用 heap dump 交叉确认。
5. **`-Xlog:class+load` 或 `-XX:+TraceClassLoading` 没有对应加载记录，但第一次请求后出现新的执行栈** → 隐藏类不经过常规类加载日志，日志缺口本身是线索。
6. **`jstack` 某线程栈帧显示 `com.example.Payload/0x00007f3a.run(...)`** → 栈帧使用 `Class.getName()`，隐藏类后缀会直接出现在异常栈与线程栈里。
7. **JFR 的 `jdk.ClassLoad` 事件没有新增，但 `jdk.ExecutionSample` 采样到未知类方法** → 执行侧有类、加载侧无事件，是隐藏类或 lambda 生成类的典型组合。
8. **同一份代码在重启后行为消失，heap 中 `/0x` 条目清空** → 隐藏类只存在于当前进程，重启即失效，和磁盘 webshell 的持久化特征相反。
9. **`arthas sc` 按类名搜不到，但 `vmtool getInstances` 能按接口/父类捞到实例** → 类名不可见但实例可达，常见于隐藏类实现的 `Filter`/`Servlet` 或 `Runnable`。
10. **`jcmd VM.class_hierarchy` 里找不到该类，但 `jmap -histo` 的总实例数对不上** → 隐藏类可能不进入部分类层级视图，需以 heap dump 的 `Class` 对象为准。

> **残留证据/检测点**：heap dump 中 `java.lang.Class` 的 `name` 字段（含 `/0x` 后缀）、`ClassLoader` 的 `classes` 列表缺口、`jstack`/异常栈里的 `类名/0x...` 帧，是三条最直接的证据。

## 核心知识点

### 隐藏类的三条性质

JEP 371 在 JDK 15 引入隐藏类，目标读者是运行期生成类的框架。它与普通类、匿名类的关键差别有三条：**不可发现**，`Class.forName`、`ClassLoader.loadClass`、`Lookup.findClass` 都找不到它；**不可按名引用**，其他类的字节码无法直接引用它，只能通过 `Class` 对象或 `MethodHandle` 间接使用；**可被回收**，隐藏类不阻止其定义它的类加载器被回收，未加 `STRONG` 选项时自身也可能在无人引用后被卸载。

「无 ClassLoader 归属」是口语化的说法：隐藏类仍由某个 lookup 所在 loader 定义，但它不会登记到该 loader 的已加载类命名表中，因此从 `ClassLoader` 侧反查不到。heap dump 工具可能把这种对象显示成 `classLoader=null` 或「无 loader」，实际 `Class.getClassLoader()` 的返回值取决于定义它的 lookup 所在 loader，bootstrap 场景才一定为 null。判断时不要把「显示为空」当成绝对结论，要看「能否从 loader 的类列表反查」。

### defineHiddenClass 的参数语义

`MethodHandles.Lookup.defineHiddenClass(byte[] bytes, boolean initialize, ClassOption... options)` 返回一个 `Lookup`，其 `lookupClass()` 就是新定义的隐藏类。`bytes` 必须是合法的 class 文件；`initialize=true` 会立即执行 `<clinit>`，适合把初始化逻辑塞进类定义阶段；`ClassOption.NESTMATE` 让隐藏类成为 lookup 类的 nestmate，从而访问私有成员；`ClassOption.STRONG` 让隐藏类与定义它的 loader 强引用，避免被提前回收。

两个容易混淆的 API：`Lookup.defineClass(byte[])` 定义的是普通命名类，会登记到 loader，能被 `Class.forName` 找到；`Lookup.defineHiddenClassWithClassData(...)` 在定义时附带一个 class data 对象，隐藏类可通过 `MethodHandles.classData(...)` 取回，适合把配置或密钥与类一起传递。JDK 15 之前常见的 `sun.misc.Unsafe.defineAnonymousClass` 已废弃并在新版本移除，老 exp 里的调用在新 JDK 上会直接失败，具体移除版本以 JDK release notes 为准。

### 调用路径：从 Lookup 到 MethodHandle

定义隐藏类后，最自然的调用方式是使用返回的 `Lookup`：`Lookup hiddenLookup = lookup.defineHiddenClass(bytes, true, NESTMATE); Class<?> hidden = hiddenLookup.lookupClass(); MethodHandle mh = hiddenLookup.findStatic(hidden, "run", MethodType.methodType(void.class, Object.class)); mh.invokeExact(ctx);`。`invokeExact` 要求参数与返回类型严格匹配，`invoke` 会做类型转换但更慢；两者都在 `MethodHandle` 层执行，栈帧里显示的是 `invoke`/`invokeExact` 与隐藏类方法名。

如果隐藏类实现的是 `Filter`、`Servlet`、`Runnable` 等接口，可以直接把实例注册到既有容器组件里，让容器在后续请求中回调。这样既不需要保留 `Class` 引用，也不需要在每次请求时重新定义；只要容器持有实例，隐藏类就不会被回收。代价是容器侧的组件列表会多出一项，反而比纯隐藏类更容易被对账发现。

### 与 Agent/Filter 型内存马的差异

Agent 型内存马依赖 `Instrumentation` 的 `retransformClasses` 或 `appendToBootstrapClassLoaderSearch`，会在 `-javaagent`、`/proc/<pid>/maps`、`premain` 日志里留下明显痕迹；Filter 型内存马需要向 `FilterDefs`/`FilterMaps` 注册，容器管理台或 JMX 能看到新增 filter。隐藏类的优势是「不注册、不落类名」：它既不改已有类的字节码，也不往容器组件表里加条目，静态扫描与类名黑名单都失效。

代价也很明显：隐藏类本身不能直接处理 HTTP 请求，必须通过某个已有入口调用；定义隐藏类需要一次代码执行原语；`NESTMATE` 要求 lookup 有 nest 访问权限，跨包定义会失败。因此隐藏类通常作为「第二阶段载荷」，先拿到一次执行机会，再把真正的逻辑藏进隐藏类，降低后续请求被查杀的概率。

**残留证据/检测点**：`Class.getName()` 的 `/0x` 后缀、`ClassLoader.classes` 的反查缺口、`MethodHandle` 持有的 `LambdaForm` 引用链；`jcmd GC.class_histogram` 只能作为线索，最终以 heap dump 为准。

### 检测面：堆、JFR、类直方图与栈

堆是隐藏类最可靠的证据面。用 `jcmd <pid> GC.heap_dump` 导出 hprof，在 MAT 里用 OQL `SELECT * FROM java.lang.Class WHERE name.toString().contains("/0x")` 即可列出所有隐藏类；再沿 `Class` 的 `classLoader`、`protectionDomain`、`reflectionData` 追引用链，通常能落到定义它的 `Lookup` 或 `MethodHandle`。如果没有 MAT，`jhsdb jmap --heap --pid` 或 `jcmd GC.class_histogram` 可以先做粗筛。

JFR 适合看「执行侧有、加载侧无」的矛盾：开启 `jdk.ClassLoad` 与 `jdk.ExecutionSample`，正常类会在加载事件里出现，隐藏类不会；如果采样栈里出现 `/0x` 类名而加载事件没有对应记录，基本可以确认。栈帧证据最便宜：让目标抛一次异常，异常栈里的类名会带 `/0x` 后缀；或多次 `jstack` 采样，搜索 `/0x` 字符串。

### 与反射、Unsafe 的边界

`defineHiddenClass` 不是唯一入口：拿到 `MethodHandles.Lookup` 后还可以 `defineClass`，或用 `privateLookupIn` 获取目标类的私有 lookup 再定义隐藏类；后者受模块系统约束，跨模块需要 `--add-opens`。JDK 15 之后 `sun.misc.Unsafe.defineAnonymousClass` 被移除，老 exp 依赖它会直接 `NoSuchMethodError`。

检测上，反射调用 `defineHiddenClass` 会在栈里留下 `MethodHandles.Lookup` 与 `Method.invoke` 帧；RASP 若插桩该方法，能在类定义前拦截。反过来，如果隐藏类是通过 `LambdaMetafactory` 或框架内部路径生成，栈里只有 `invoke` 帧，单靠栈无法区分，必须回到 heap 的 `/0x` 类名与引用链。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `Lookup.defineHiddenClass` | JDK 15（JEP 371） | 有合法 class 字节与一次执行原语 | 可用；JDK 15–25 均提供，字段与选项稳定 |
| `ClassOption.NESTMATE` | JDK 15 | lookup 与目标类同 nest | 可用；跨包/跨模块需 `--add-opens` |
| `ClassOption.STRONG` | JDK 15 | 需要隐藏类与 loader 同生命周期 | 可用；不加则可能被 GC，行为不稳定 |
| `defineHiddenClassWithClassData` | JDK 15 | 需要随类携带数据 | 可用；适合把配置与类绑定 |
| `Lookup.defineClass` | JDK 9 | 需要普通命名类 | 可用，但会登记到 loader，隐蔽性差 |
| `Unsafe.defineAnonymousClass` | JDK 8–14 | 仅老 JDK | 已失效；JDK 15 起废弃，新版本移除 |
| 动态 attach Agent | JDK 5+ | JDK 21 起 JEP 451 警告 | 条件可用；需 `-XX:+EnableDynamicAgentLoading`，未来版本可能默认禁止 |

## 攻击链与解题流程

### Step 1：确认 JDK 版本与可用 API

**目的**：隐藏类只在 JDK 15+ 可用，先确认目标 JVM 版本，避免在 JDK 8/11 上白费力气。

**命令**：

```bash
# 容器内可直接执行
java -version 2>&1
jcmd <pid> VM.version

# 只有 Web 入口时，从错误页/Actuator/响应头推断 JDK 与框架版本
curl -sS http://target/actuator/env | grep -iE 'java.version|spring.boot.version'
```

**失败分支**：`java -version` 显示 1.8/11，`defineHiddenClass` 不存在；退回 `Lookup.defineClass`（JDK 9+）或传统 Filter 型内存马。Actuator 关闭时只能从类名、错误页与依赖版本推断，结论标注「以版本窗口为准」。

### Step 2：建立类加载基线

**目的**：记录正常类的加载日志与直方图，后续才能判断「多出来的 `/0x` 条目」是不是异常。

**命令**：

```bash
# 启动参数里加类加载日志（需要重启，CTF 中通常只在可控环境做）
java -Xlog:class+load=info -XX:+TraceClassLoading -jar app.jar

# 运行期基线
jcmd <pid> GC.class_histogram > hist.before.txt
grep -c '/0x' hist.before.txt || true
```

**失败分支**：不能重启时改用 JFR 的 `jdk.ClassLoad` 事件做基线；若目标已关闭所有诊断端口，只能依赖 heap dump 的 `Class` 对象列表。

### Step 3：定义隐藏类的最小骨架

**目的**：验证 `defineHiddenClass` 在当前 JDK 与模块配置下可用，只定义一个打印固定标记的类，不承载任何业务逻辑。

**命令**：

```java
// 示意：bytes 来自合法的 class 文件，不含任何武器化逻辑
byte[] bytes = Files.readAllBytes(Path.of("Probe.class"));
MethodHandles.Lookup lookup = MethodHandles.lookup();
MethodHandles.Lookup hiddenLookup = lookup.defineHiddenClass(
        bytes, true, MethodHandles.Lookup.ClassOption.NESTMATE);
Class<?> hidden = hiddenLookup.lookupClass();
System.out.println(hidden.getName()); // 形如 com.example.Probe/0x00007f...
```

**失败分支**：抛 `IllegalAccessException`，说明 lookup 没有定义权限或模块未开放，需 `--add-opens`；抛 `ClassFormatError`，class 文件版本高于当前 JDK；抛 `NoClassDefFoundError`，隐藏类依赖的类不在可见范围，需要把依赖一起打包或改用 `defineHiddenClassWithClassData`。

### Step 4：通过 MethodHandle 调用隐藏类

**目的**：确认隐藏类可以被调用，并且调用栈里能看到 `/0x` 类名；这一步只调用固定方法，不注册任何组件。

**命令**：

```java
// 继续 Step 3 的 hiddenLookup
MethodHandle mh = hiddenLookup.findStatic(
        hiddenLookup.lookupClass(), "run",
        MethodType.methodType(void.class, Object.class));
mh.invokeExact((Object) context); // 参数类型必须严格匹配
```

```bash
# 触发后抓一次线程栈，搜索隐藏类后缀
jstack <pid> | grep -E '/0x[0-9a-f]+' | head
```

**失败分支**：`invokeExact` 抛 `WrongMethodTypeException`，参数或返回类型不匹配，改用 `invoke` 做转换；`findStatic` 抛 `NoSuchMethodException`，方法名/签名写错或方法不是 static，改为 `findVirtual` 并传实例。

### Step 5：驻留验证与痕迹核查

**目的**：确认隐藏类在多次请求后仍存活，并从 heap、JFR、栈三侧核对残留证据，区分「一次性探测」与「长期驻留」。

**命令**：

```bash
# 连续触发后导出堆
for i in 1 2 3; do curl -sS -o /dev/null http://target/probe; done
jcmd <pid> GC.heap_dump /tmp/hidden.hprof
jcmd <pid> GC.class_histogram | grep -E '/0x|LambdaForm' | head -50
```

```text
-- MAT OQL：列出名称含 /0x 的 Class 对象
SELECT * FROM java.lang.Class c
WHERE c.name.toString().contains("/0x")
```

```python
# 只读：从 jcmd 直方图文本中筛出带 /0x 后缀的隐藏类条目
import re
import sys

suffix = re.compile(r"/0x[0-9a-fA-F]+")
with open(sys.argv[1], encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        if suffix.search(line):
            print(line.rstrip())
```

**失败分支**：heap dump 里没有 `/0x`，可能是隐藏类已被 GC（未加 `STRONG`），或类名被工具截断；改用 `jcmd GC.class_histogram -all` 并检查 `MethodHandle` 引用链。若 JFR 没有记录，确认启动时已开启 `jdk.ClassLoad` 与 `jdk.ExecutionSample`。

## 常见变体与绕过

1. **`NESTMATE` 隐藏类**：最常见的形态，能访问 lookup 类的私有成员，适合把载荷拆成「外部入口 + 隐藏类实现」两段。
2. **不加 `NESTMATE` 的隐藏类**：只能通过公开 API 调用，隐蔽性略低但兼容性更好；跨模块场景下比 `NESTMATE` 更容易成功。
3. **`STRONG` 选项**：让隐藏类与 loader 强绑定，避免被 GC；代价是类会一直存活到容器重启，heap 证据更稳定。
4. **`defineHiddenClassWithClassData`**：把配置、密钥或回调对象作为 class data 随类携带，隐藏类通过 `MethodHandles.classData` 取回，减少外部引用。
5. **`Lookup.defineClass` 命名类**：不是隐藏类，会登记到 loader，能被 `Class.forName` 找到；适合作为隐藏类不可用时的降级路径。
6. **`Unsafe.defineAnonymousClass` 老手法**：JDK 8–14 可用，JDK 15 起废弃、新版本移除；老 exp 在新 JDK 上会直接报错。
7. **LambdaMetafactory 生成的隐藏类**：框架自身大量使用，可作为「合法噪声」掩盖自定义隐藏类；检测时必须做基线差分，不能见 `/0x` 就判恶意。
8. **每次请求重新定义隐藏类**：类生命周期极短，堆里只短暂出现；适合一次性执行，代价是反复定义带来 CPU 与 Metaspace 抖动。
9. **Agent `premain` 中定义隐藏类**：在容器启动阶段就完成定义，运行期无加载动作；但 `premain` 本身会在启动日志与 `-javaagent` 参数里留下痕迹。
10. **隐藏类实现容器接口**：让隐藏类实现 `Filter`/`Servlet`/`Runnable` 并注册实例，容器回调时执行；容器组件表会多一项，需与「不注册」的纯隐藏类区分。

## 工具与脚本模板

| 工具/模板 | 用途 | 读写属性 | 关键点 |
| --- | --- | --- | --- |
| `jcmd GC.class_histogram` | 粗筛 `/0x` 条目 | 只读 | 不同 JDK 显示不一致，需 heap dump 复核 |
| `jcmd GC.heap_dump` | 导出 hprof | 写文件 | 大堆会暂停应用，先评估影响 |
| `jhsdb jmap` | 无 MAT 时看堆 | 只读 | 需要与目标进程匹配的 JDK |
| Eclipse MAT | OQL 查隐藏类 | 只读 | 用 `name.toString().contains("/0x")` |
| `jstack` | 栈帧里的 `/0x` 类名 | 只读 | 多采样几次，避免只看到空闲线程 |
| JFR | `jdk.ClassLoad`/`jdk.ExecutionSample` | 只读/写记录 | 启动参数或 `jcmd JFR.start` 开启 |
| `arthas vmtool` | 按类型取实例 | 只读 | `getInstances` 可按接口/父类捞 |
| `javap -v` | 校验 class 文件版本与常量池 | 只读 | 确认 `major version` 与 JDK 匹配 |
| `xxd`/`file` | 看 class 魔数 `CAFEBABE` | 只读 | 防止把非 class 字节传给 define |
| `jcmd VM.class_hierarchy` | 看类层级 | 只读 | 隐藏类可能不出现，不能单独作为否定证据 |
| 下方 Python 脚本 | 从直方图筛 `/0x` | 只读 | 适合重启前后对比 |

```python
#!/usr/bin/env python3
# 只读脚本：统计 jcmd GC.class_histogram 输出中的隐藏类条目。
# 用法：python3 hidden_hist.py hist.txt
import re
import sys
from collections import Counter

SUFFIX = re.compile(r"(?P<cls>[\w.$]+)/0x[0-9a-fA-F]+")

def main(path: str) -> int:
    counter = Counter()
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            m = SUFFIX.search(line)
            if m:
                counter[m.group("cls")] += 1
    if not counter:
        print("未发现 /0x 后缀条目；注意不同 JDK 的 histogram 可能不显示隐藏类")
        return 1
    for cls, count in counter.most_common():
        print(f"{count:6d}  {cls}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
```

**残留证据/检测点**：`GC.class_histogram` 的 `/0x` 条目、JFR `jdk.ExecutionSample` 采样栈、heap 中 `MethodHandle` 的 `LambdaForm` 引用链，三者交叉可区分框架自身的 lambda 与攻击者定义的隐藏类。

## 易错点与验证

| 现象 | 常见误判 | 验证方法 | 结论 |
| --- | --- | --- | --- |
| heap 里 `classLoader` 显示为空 | 认为一定是隐藏类 | 看 `Class.getName()` 是否带 `/0x`，并查 loader 的类列表 | bootstrap 类也会显示 null，必须结合类名 |
| `Class.forName` 找不到 | 认为类不存在 | 在 heap 中按 `Class` 对象搜索，而不是按名字 | 隐藏类本来就不支持按名查找 |
| 直方图没有 `/0x` | 认为没有隐藏类 | 用 heap dump 与 JFR 交叉验证 | 部分 JDK/工具的直方图不显示隐藏类 |
| 看到 `/0x` 就判恶意 | 误伤框架 lambda | 与基线对比，看类名前缀与调用栈 | LambdaForm 也是隐藏类，必须做差分 |
| 隐藏类定义后行为时有时无 | 认为代码写错 | 检查是否加了 `STRONG`，是否被 GC | 未加 `STRONG` 的隐藏类可被回收，生命周期不稳定 |
| `NESTMATE` 抛 `IllegalAccessException` | 认为 JDK 不支持 | 检查模块是否 `--add-opens`、lookup 是否同 nest | 跨模块访问私有成员需要显式开放 |
| JFR 没有 `jdk.ClassLoad` 事件 | 认为 JFR 没开 | 看其他事件是否有记录，确认事件配置 | 隐藏类本就不产生常规加载事件 |
| 重启后类消失 | 认为已修复 | 检查磁盘与启动脚本是否仍有入口 | 隐藏类只存活于进程内，重启清除不等于入口修复 |

## 进阶方向

1. **隐藏类与 `ClassValue` 的组合**：用 `ClassValue` 给隐藏类缓存状态，观察 heap 中 `ClassValue` 的 `values` 表是否成为新的检测点。
2. **JEP 451 之后的 attach 路径**：JDK 21+ 对动态 agent 的警告与未来默认禁止，会迫使隐藏类载荷寻找非 agent 的注入入口，值得梳理各版本开关差异。
3. **Metaspace 与隐藏类卸载**：隐藏类未加 `STRONG` 时的卸载时机与 Metaspace 回收关系，可作为「短生命周期载荷」的检测窗口。
4. **JFR 自定义事件**：能否用 `jdk.ClassLoad` 之外的事件（如 `jdk.ExecutionSample` 的栈帧符号化）稳定识别隐藏类，是检测工程的下一步。
5. **GraalVM Native Image 下的隐藏类**：native image 不支持运行期定义类，隐藏类手法失效，可作为蓝队加固方向。
6. **RASP 对 `defineHiddenClass` 的拦截点**：不同 RASP 对 `MethodHandles.Lookup` 的插桩粒度不同，决定隐藏类是否能落地。

## 参考来源

1. [JEP 371: Hidden Classes](https://openjdk.org/jeps/371)（访问于 2026-12-14）
2. [JEP 451: Prepare to Disallow the Dynamic Loading of Agents](https://openjdk.org/jeps/451)（访问于 2026-12-14）
3. [MethodHandles.Lookup Javadoc](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/MethodHandles.Lookup.html)（访问于 2026-12-14）
4. [Baeldung: Hidden Classes in Java](https://www.baeldung.com/java-hidden-classes)（访问于 2026-12-14）
5. [Java 15 Hidden Classes Explained](https://javabrahman.com/java-12-17/java-15-hidden-classes-explained)（访问于 2026-12-14）
6. [Stack Overflow: MethodHandles.Lookup defineClass retention](https://stackoverflow.com/questions/52710966/methodhandles-lookup-defineclass-retention)（访问于 2026-12-14）
7. [Instrumentation Javadoc](https://docs.oracle.com/en/java/javase/21/docs/api/java.instrument/java/lang/instrument/Instrumentation.html)（访问于 2026-12-14）
