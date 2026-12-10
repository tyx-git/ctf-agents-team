---
title: CTF Reverse - Java Agent/JVMTI/插桩对抗
categories: ["reverse"]
topics: ["java", "agent", "jvmti", "instrumentation", "crackme", "anti-instrumentation"]
signals: ["MANIFEST 出现 Premain-Class/Agent-Class", "jar 作为 -javaagent 启动参数", "进程被 attach 后 stderr 出现动态加载警告", "运行时才出现的解密类或解密方法体", "crackme 检测 sun.java.command 或遍历类加载器"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Java Agent/JVMTI/插桩对抗

> **适用版本**：JDK 8 – JDK 21（JVMTI 与 java.lang.instrument 机制稳定；JDK 21 起 JEP 451 引入动态 agent 告警，行为差异见正文）
> **最后更新**：2026-12-09
> **覆盖**：Java Agent 双入口、ClassFileTransformer dump、JVMTI native agent、frida 互操作、crackme 侧反插桩检测与对抗
> **参考**：java.lang.instrument / JVMTI 官方规范、JEP 451、jattach 与 Frida 文档

**与既有文章的分工**：`reverse-jvm-bytecode.md` 讲静态字节码分析，`reverse-java-obfuscator.md` 讲混淆；本文专攻"用 Agent/JVMTI 动态还原与对抗"这一插桩战场，包括 crackme 里的反插桩检测。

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

**信号一：jar 的 MANIFEST.MF 含 agent 属性。** 用 `unzip -p` 查看 `META-INF/MANIFEST.MF`，出现 `Premain-Class:`、`Agent-Class:`、`Can-Redefine-Classes:`、`Can-Retransform-Classes:`、`Boot-Class-Path:` 中任意一个，说明这个 jar 不是普通库而是插桩工具。CTF 中题目附带的"辅助 jar"若是 agent，往往就是出题人期望的解题路径，也可能是干扰项（真 agent 常以 `.so`/`.dll` 提供而 Java 层只做胶水）。Cyclone、无壳场景下的 `Launcher-Agent-Class` 属性也属此类信号。

**信号二：命令行或进程环境暴露 agent。** 启动脚本带 `-javaagent:xxx.jar` 或 `-agentlib:yyy` / `-agentpath:yyy.so`；`ps -ef | grep java` 能直接看到。若 crackme 检测这些痕迹（读 `/proc/self/cmdline` 或 Windows 下 `GetCommandLineW`），会在静态分析时误导你——你以为是业务参数，其实是检测向量。

**信号三：类在运行时被"替换"。** dump 出的 class 与磁盘上 `unzip -p app.jar` 提取的字节码不一致（方法体不同、方法数量不同、出现静态文件中不存在的类）；或反编译某方法全是 `goto` 垃圾但程序行为正常。说明有 transformer 在类加载时改写了字节码，或者类在加载后才被解密生成。这是"运行时解密型混淆"的直接证据，`reverse-java-obfuscator.md` 讲的静态脱壳思路在此失效，必须转向运行时 dump。

**信号四：出现 attach 或 Instrumentation 调用痕迹。** 代码引用 `com.sun.tools.attach.VirtualMachine`、`java.lang.instrument.Instrumentation`、`ManagementFactory.getRuntimeMXBean().getInputArguments()`、`sun.java.command`、`Class.getProtectionDomain`、遍历 `ClassLoader` 栈，或捕获到含 agent 注入线程名（`Attach Listener`、`frida-gum`、`agent`）的检测逻辑。这些是反插桩检测（也可能被你用来反制 crackme 的检测）。

**信号五：JNI 与 Java 双栈。** jar 之外附带 `libcheck.so` / `check.dll`，Java 层 `native` 方法把校验逻辑交给 native。类静态里有 `System.loadLibrary` 调用。这类题 Java 层插桩工具只够定位"谁调用了 native"，真正 hook 校验需要 JVMTI 或 frida（见核心知识点第 3、4 节）。

Triage 决策（按序命中即停）：

1. 有 agent 属性的 jar 且目标可控制启动命令：走 -javaagent + premain 路线（核心知识点第 1 节），在加载期拦截最干净。
2. 目标已在运行且不可重启，或检测 `-javaagent` 命令行：走 attach 路线（核心知识点第 2 节），用 `VirtualMachine.loadAgent` 或 jattach。
3. 类加载后才出现解密类、静态字节码与运行时不一致：写 dump transformer（攻击链 Step 2），把运行时 class 全量落盘再静态分析。
4. 校验在 native 层：用 frida 的 `Java.use` + `Interceptor` 双层 hook，或上 native JVMTI agent（核心知识点第 4 节）。
5. crackme 有反插桩检测：先按"常见变体与绕过"逐项对抗，再回到主路线。
6. 上述都不适用（纯静态可解）：本文不用，转 `reverse-jvm-bytecode.md`。

## 核心知识点

### 1. Java Agent 的双入口与 MANIFEST 属性

Agent jar 通过 MANIFEST.MF 声明入口。`Premain-Class` 对应 JVM 启动期 `-javaagent:jar=path` 时调用的 `premain`（main 之前执行，签名 `premain(String, Instrumentation)` 或 `premain(String)`）；`Agent-Class` 对应运行期 attach 时调用的 `agentmain`。`Can-Redefine-Classes: true` 开启重定义能力（丢弃原字节码直接换新），`Can-Retransform-Classes: true` 开启重变换能力（保留原字节码重走 transformer 链）。布尔属性只有字面 `true` 才生效，其余一律视为 false。premain 失败会直接中止 JVM 启动，agentmain 失败仅被忽略。

```
// src/main/resources/MANIFEST.MF —— 两个字段都写，一个 jar 通吃两种启动方式
Premain-Class: demo.Agent
Agent-Class: demo.Agent
Can-Redefine-Classes: true
Can-Retransform-Classes: true
Boot-Class-Path: assist.jar
```
失败分支：premain 抛异常会中止 JVM 启动；路径写错（`Boot-Class-Path` 相对路径基准是 agent jar 所在目录）导致辅助类 `NoClassDefFoundError`。

### 2. Instrumentation 与 ClassFileTransformer

`Instrumentation.addTransformer` 注册的字节码转换器在类加载（或重变换）时被调用，`transform(..., byte[] classfileBuffer, ...)` 返回 null 表示不改，返回新字节数组则替换该类。`retransformClasses(Class...)` 对已加载的类把原始字节码重过一遍 transformer 链（应用后的版本不保留，永远从原始字节码出发）；`redefineClasses` 则直接丢弃旧字节码换入新的（类结构不能变，仅方法体可变）。CTF 里做 dump 时一个 transformer 同时承担两件事：一是把 `classfileBuffer` 原样落盘（先写后判改，别让"我要不要改"影响"我要不要存"）；二是触发 `retransformClasses` 强制把已加载的目标类再送进 transformer 一次。

```java
public class Agent {
    public static void agentmain(String args, Instrumentation inst) throws Exception {
        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String cn, Class<?> c,
                    ProtectionDomain pd, byte[] buf) {
                try {
                    Path out = Paths.get("dump", cn.replace('/', '_') + ".class");
                    Files.createDirectories(out.getParent());
                    Files.write(out, buf);            // dump 原始字节码，无论是否修改
                } catch (IOException e) { /* 记日志，别让 dump 失败炸掉目标 */ }
                return null;                          // 本例只 dump 不修改
            }
        }, true);                                     // true = 支持 retransform
        // 对已加载的类补一次 transformer 回放
        for (Class<?> c : inst.getAllLoadedClasses()) {
            if (c.getName().startsWith("ctf.")) inst.retransformClasses(c);
        }
    }
}
```
失败分支：MANIFEST 没写 `Can-Retransform-Classes: true` 时 `addTransformer(..., true)` 调用 `retransformClasses` 会抛 `UnsupportedOperationException`；transform 抛异常会中断目标类加载。

### 3. attach 机制：VirtualMachine 与 jattach

JVM 内置 attach 机制：目标进程的 Attach Listener 线程（默认懒启动，首次 attach 时创建）接收来自客户端进程的命令（Sun/Oracle HotSpot 上走 Unix domain socket 或 Windows 上的等价机制，socket 路径在 `hsperfdata` 目录）。客户端用 `com.sun.tools.attach.VirtualMachine.attach("pid")` 拿到句柄后 `loadAgent("agent.jar", "options")` 触发 agentmain；native 侧则用 `loadAgentLibrary`/`loadAgentPath` 触发 `Agent_OnAttach`。命令行工具 jattach 把同样的机制封装成一条命令，避免现场写 Java。

```java
// Attach.java —— 现场编译运行
import com.sun.tools.attach.*;
public class Attach {
    public static void main(String[] a) throws Exception {
        VirtualMachine vm = VirtualMachine.attach(a[0]);      // 目标 pid
        vm.loadAgent("agent.jar", "dump");                     // 触发 agentmain
        vm.detach();
    }
}
```
失败分支：attach 被目标 `Runtime.exec("whoami")` 或权限模型拒绝时 `AttachOperationFailedException`/`AgentLoadException`；agentmain 抛异常只记录不中止 JVM，需靠日志确认实际是否生效。

### 4. JVMTI native agent：Agent_OnLoad 与 MethodEntry

JVMTI 是 JVM 的原生接口层，native agent 以动态库提供两个导出入口：`Agent_OnLoad(JavaVM*, char* options, void* reserved)` 在 JVM 启动期（`-agentlib:`/`-agentpath:`）被调，返回非零直接终止 JVM；`Agent_OnAttach` 在运行期 attach 时被调，返回非零只记录错误。能力获取（capabilities）在 OnLoad 阶段最全，live 阶段才 attach 会丢掉部分能力，这决定了"想全量 hook 必须走启动参数"的取舍。`SetEventNotificationMode` 开事件、`SetEventCallbacks` 注册回调，回调内用 JNIenv 走 Java 互操作。

```c
// min_agent.c —— 最小 JVMTI 事件骨架（编译为 min_agent.so / .dll）
#include <jni.h>
#include <jvmti.h>

static void JNICALL onMethodEntry(jvmtiEnv *jvmti, JNIEnv *jni, jthread t,
                                  jmethodID mid) {
    // 生产环境应先判断目标类再处理；全量打印会拖垮目标 JVM
    jvmtiError err;
    jclass cls; jvmti->GetMethodDeclaringClass(mid, &cls);
    char *sig; jvmti->GetMethodSignature(mid, &sig);
    fprintf(stderr, "[entry] method@%p sig=%s\n", (void*)mid, sig);
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options, void *res) {
    jvmtiEnv *jvmti; jvmtiEventCallbacks cb;
    vm->GetEnv((void**)&jvmti, JVMTI_VERSION_1_2);
    jvmtiCapabilities caps = {0};
    caps.can_generate_method_entry_events = 1;
    jvmti->AddCapabilities(&caps);
    memset(&cb, 0, sizeof(cb));
    cb.MethodEntry = &onMethodEntry;
    jvmti->SetEventCallbacks(&cb, sizeof(cb));
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_METHOD_ENTRY, NULL);
    return 0;
}
```
失败分支：`can_generate_method_entry_events` 能力没拿到（live 阶段才 attach 或 JVM 拒绝）导致 `SetEventNotificationMode` 返回错误码；OnLoad 阶段返回非零会直接杀掉 JVM。

与 Java 层 agent 的能力差异：Java 层 agent 依赖目标 JVM 已知的类加载行为，transformer 只在加载/重变换时机介入，对 JNI 直接进 native 的部分无能为力；JVMTI 是 native 层接口，可按事件逐方法观察，但一切能力都要走 capabilities 申请且受版本限制，代码量也大。CTF 常用折中是 Java 层做类字节码处理（javassist/ASM）、native 逻辑交给 frida（`reverse-frida-hooking.md` 讲通用 hook，本文只覆盖 Java 互操作部分）。

### 5. 对抗面：crackme 的反插桩检测与 JEP 451

出题人常见的检测向量与应对：

- **命令行检测**：`ManagementFactory.getRuntimeMXBean().getInputArguments()` 列出 JVM 参数，匹配 `-javaagent`、`-agentlib`、`-agentpath`。应对：attach 路线的注入发生在启动后，不会出现在该列表（JDK 21 上动态加载时 `-XX:+EnableDynamicAgentLoading` 也不会写入 inputArguments），检测扑空。
- **系统属性检测**：读 `sun.java.command`、`java.class.path`、`java.library.path`。应对：改 agent jar 名为无害字符串，注入后清理痕迹。
- **已加载类检测**：遍历 `Class.forName("javassist.ClassPool")` / `org.apache.bcel...` / `me.xxx.agent...` 探测注入痕迹类名是否可加载。应对：改 agent 包名，把依赖类重打包进不显眼的包名，或走 native 层（frida/JVMTI）不引入可探测的 Java 类。
- **签名一致性检测**：反射读 `Class.getProtectionDomain().getCodeSource()` 判断类来源，或重算方法体哈希校验自身完整性。应对：Java 9+ 模块系统封锁了 JDK 内部 API 的深度反射（需实测确认具体受影响 API），部分检测本身会失效；真正生效的校验可通过改写 transformer 在其校验方法被调用前返回伪造值，或直接 patch 校验函数。
- **JEP 451 告警（JDK 21）**：JDK 21 起通过 attach 启动 agent 会向 stderr 打印警告（提示文本包含 `-XX:+EnableDynamicAgentLoading`），且未来版本将默认禁止。CTF 对策：目标进程 JVM 参数不可控时忽略告警（不影响注入），或题设 JDK 早期版本（9 之前无此机制）。需实测目标 JDK 具体行为。
- **attach 端口检测**：目标枚举 `hsperfdata` 目录、Attach Listener socket 或注册表下的 `JavaPipe`（Windows）判断是否有 attach 连接。应对：一次性快速注入（用 jattach 一条命令完成）减少暴露窗口，或关闭目标对 `/proc` 或系统目录的枚举能力。

```java
// crackme 视角：检测命令行参数（解题时反向用它确认检测点）
import java.lang.management.ManagementFactory;
public class DetectAttach {
    public static void main(String[] a) {
        for (String arg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            if (arg.startsWith("-javaagent") || arg.startsWith("-agentlib")
                    || arg.startsWith("-agentpath")) {
                System.out.println("[!] agent detected: " + arg);
            }
        }
        // 可探测的注入痕迹类名（会被重命名的 agent 绕过）
        for (String n : new String[]{"javassist.ClassPool",
                "me.sct.DumpTransformer", "org.apache.bcel.classfile.ClassParser"}) {
            try { Class.forName(n); System.out.println("[!] loaded: " + n); }
            catch (ClassNotFoundException ignored) { }
        }
    }
}
```
失败分支：目标用 `-XX:-EnableDynamicAgentLoading`（或未来默认禁用）时 attach 直接失败，需换启动参数路线或 native 注入。

## 攻击链与解题流程

### Step 1：确认插桩战场

**目的**：先判断是否真的需要动态插桩——磁盘上的 class 与实际行为差距是否存在，能否纯静态解决。
**命令**：
```bash
unzip -p target.jar META-INF/MANIFEST.MF
# 提取全部 class 反编译，与运行行为比对
jadx -d out/ target.jar
# 不一致（类缺失/方法体对不上）→ 进入插桩路线
```
**失败分支**：反编译结果与静态 jar 完全一致且逻辑可读，说明不需要本文路线，转 `reverse-jvm-bytecode.md`。

### Step 2：写 dump transformer 拿到运行时真实字节码

**目的**：把类加载/解密完成后、真正被 JVM 使用的字节码全量落盘，之后回到静态分析。
**命令**：
```bash
mvn -q package                # 打 agent.jar（含上节 MANIFEST 与 transformer）
# 启动期注入
java -javaagent:agent.jar=dump -jar crackme.jar
# 或运行期注入（目标已启动）
jattach <pid> load instrument false "path"="agent.jar"   # 具体参数形式需实测确认
```
**失败分支**：attach 无响应（Attach Listener 未启动，目标用 `-XX:+DisableAttachMechanism` 或 JDK 早期版本参数不同）时换启动期注入；dump 目录无文件则 transformer 未被触发，检查 `addTransformer` 的 canRetransform 参数与 `retransformClasses` 是否抛 `UnsupportedOperationException`。

### Step 3：静态分析 dump 出的 class 定位关键方法

**目的**：拿真实字节码找校验函数、解密入口、flag 比较点。
**命令**：
```bash
jadx -d dumped/ dump/         # 反编译 dump 目录
grep -rn "checkPassword\|decrypt\|flag" dumped/
```
**失败分支**：反编译报错说明 dump 时机不对（拿到的是加密态字节码，transformer 在解密前被调用），需要把 dump 挂到解密完成之后的类加载时机，或用 retransform 反复触发并保存多份样本。

### Step 4：插桩 hook / 改写校验逻辑

**目的**：跳过校验或观察调用参数，拿到 flag 逻辑。
**命令**：
```java
// 用 javassist 修改方法体（agent jar 内 transformer 逻辑示例）
ClassPool pool = ClassPool.getDefault();
CtClass cc = pool.get("ctf.Check");
CtMethod m = cc.getDeclaredMethod("verify");
m.setBody("{ return true; }");                    // 直接短路校验
return cc.toBytecode();                            // transformer 返回新字节码
```
**失败分支**：类被 `redefineClasses` 前已加载且无 retransform 能力，需要重新触发类加载；`can_generate_method_entry_events` 等能力在 attach 后期被拒绝时换启动期注入。

### Step 5：对抗反插桩检测（如触发 Step 4 前的检测告警）

**目的**：绕过命令行/类名/签名检测，让注入不被发现。
**命令**：
```bash
# 先摸清检测点（见核心知识点第 5 节代码），然后：
# 1. 换 attach 注入避开 -javaagent 参数检测
# 2. agent jar 改名、依赖包重命名避开类名探测
# 3. 高强度校验（哈希/签名）场景改走 native：frida -U -p <pid> -l hook.js
```
**失败分支**：目标检测对象是你必须引用的 JDK 类（如 `ManagementFactory` 自身），改名无效，需在 transformer 层改写其检测方法的返回值或换 native 路线。

### Step 6：native 侧 hook（校验在 .so/.dll 内）

**目的**：校验逻辑由 JNI 进 native 时，Java 层只够定位调用点，native 返回值/参数要靠 frida 或 JVMTI 改。
**命令**：
```bash
# hook.js：同时挂 Java 层方法与 native 导出函数
cat > hook.js <<'EOF'
Java.perform(function () {
    var Check = Java.use("ctf.Check");
    Check.verify.implementation = function (s) {
        console.log("[*] verify(" + s + ")");
        var r = this.verify(s);
        console.log("[*] -> " + r);
        return r;
    };
});
Interceptor.attach(Module.getExportByName("libcheck.so", "check"), {
    onEnter: function (args) { console.log("[native] arg0=" + args[0].readUtf8String()); },
    onLeave: function (rv) { rv.replace(1); }
});
EOF
frida -p <pid> -l hook.js
```
**失败分支**：`Module.getExportByName` 报错说明函数名被 strip，需要先用 Frida 的 `Process.enumerateModules`/Ghidra 定位符号，或在 JNI 注册函数（`RegisterNatives`）调用处动态获取地址（需实测目标 JNI 绑定方式）。

### Step 7：验证与收尾

**目的**：确认 hook 生效且能稳定复现，避免在目标检测下"看起来成功"的假象。
**命令**：
```bash
# 对比 hook 前后行为差异；确认 flag 输出后还原 agent（避免环境残留）
jattach <pid> detach 2>/dev/null || vm.detach()
```
**失败分支**：hook 后行为没变化，大概率是同名方法被混淆器复制/内联，`Java.use` 挂到了不被调用的副本，需要枚举重载（`Check.verify.overloads`）逐个确认。

## 常见变体与绕过

- **变体：运行时生成 + 立即调用**。类通过 `ClassLoader.defineClass` 动态定义，定义后立刻调用后卸载或丢弃，静态 jar 里找不到对应 class 文件。绕过：transformer hook `defineClass` 时机 dump，或用 Instrumentation 的 `getAllLoadedClasses` 轮询对比。
- **变体：方法体运行时解密**。类结构完整但方法体是密文，首次调用时 JVMTI 触发解密再替换。绕过：`retransformClasses` 在解密前后各触发一次 dump，对比拿到明文方法体；或 hook 解密函数（`rt.jar` 内部替换逻辑需实测）。
- **变体：变换链叠加**。crackme 自己注册 transformer 打乱字节码（伪装成"另一个 agent"），你的 transformer 看到的是被污染的输入。绕过：MANIFEST 声明 `Can-Retransform-Classes: true` 并强制 retransform，从原始字节码重放，避开其他 transformer 的输出。
- **变体：attach 窗口极短**。crackme 主逻辑跑完就退出，来不及 attach。绕过：让 JVM 挂起（hook 一个阻塞调用如 `System.in.read`）再注入；或反其道，检测到目标等待输入时立刻 attach。
- **变体：检测 hook 痕迹本身**。目标扫描方法体首字节是否被 inline-hook 改写（Java 层 hook 通常不改机器码，但 native hook 会留 `jmp` 痕迹）。绕过：frida 的 `Interceptor` 走 trampoline 落在远端，对原代码只留小改动，仍可能被检测；换 JVMTI 事件观察（不改代码字节）可规避此类检测。

## 工具与脚本模板

```xml
<!-- pom.xml 片段：最小 agent jar 打包（含 manifest 合并） -->
<build><plugins><plugin>
  <groupId>org.apache.maven.plugins</groupId>
  <artifactId>maven-shade-plugin</artifactId>
  <configuration>
    <archive>
      <manifestEntries>
        <Premain-Class>demo.Agent</Premain-Class>
        <Agent-Class>demo.Agent</Agent-Class>
        <Can-Redefine-Classes>true</Can-Redefine-Classes>
        <Can-Retransform-Classes>true</Can-Retransform-Classes>
      </manifestEntries>
    </archive>
  </configuration>
</plugin></plugins></build>
```

```java
// javassist transformer 骨架：改方法体 + dump 双用
public byte[] transform(ClassLoader ld, String cn, Class<?> c, ProtectionDomain pd, byte[] buf) {
    if (!cn.equals("ctf/Check")) return null;
    try {
        ClassPool pool = ClassPool.getDefault();
        CtClass cc = pool.makeClass(new ByteArrayInputStream(buf));
        cc.getDeclaredMethod("verify").setBody("{ return $1.equals(\"sctflag\"); }");
        byte[] out = cc.toBytecode();
        Files.write(Paths.get("dump", cn + ".class"), buf);  // 存改写前
        Files.write(Paths.get("dump", cn + ".patched.class"), out); // 存改写后
        return out;
    } catch (Exception e) { return null; }
}
```

```bash
# jattach：不写 Java 代码的注入方式
jattach <pid> load instrument false "path"=/abs/path/agent.jar "options"=dump
# 具体参数顺序以 jattach 版本为准，需实测

# -javaagent 启动期注入（无 JDK 版本告警问题）
java -javaagent:agent.jar=dump -jar crackme.jar

# 常用诊断
jcmd <pid> VM.command_line        # 查看目标 JVM 参数（确认是否被检测项命中）
jcmd <pid> Thread.print           # 确认 Attach Listener 线程存在
```

```js
// frida hook.js：Java.use 挂 Java 方法 + Interceptor 挂 native（双栈联动）
Java.perform(function () {
    var Check = Java.use("ctf.Check");
    Check.verify.overloads.forEach(function (m) {
        m.implementation = function () {
            var r = m.apply(this, arguments);
            console.log("[verify] args=" + JSON.stringify(arguments) + " -> " + r);
            return r;
        };
    });
});
```

对比：transformer 改字节码（javassist/ASM）一次性改写、不留运行时痕迹，但受加载时机限制；frida `Java.use` 动态灵活可交互（REPL 试错快），但会驻留一个 JS 运行时线程，更易被检测到。CTF 时间压力下优先 frida 交互定位，确认逻辑后再固化成 agent jar。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| MANIFEST 布尔属性写 `yes`/`1` | transformer 注册成功但 `retransformClasses` 抛 `UnsupportedOperationException` | 只写 `true`，其余值一律视为 false |
| 用 `premain` 类名接 attach | 注入后毫无反应 | attach 走 `Agent-Class` + `agentmain`，两个入口分开声明 |
| transform 里抛异常未捕获 | 目标类加载失败，程序直接崩 | transformer 内 try/catch 全包，异常时返回 null（不改） |
| dump 的是加密态字节码 | 反编译 dump 结果报错或方法体是乱码 | 解密完成后触发 `retransformClasses` 再 dump，比对多份样本 |
| attach 不生效 | 目标 JVM 无 Attach Listener | 用 `jcmd Thread.print` 确认线程，必要时换 `-javaagent` 启动期注入 |
| JDK 21 注入打印告警 | stderr 出现动态 agent 加载警告 | 告警不影响功能，可忽略；目标禁用时需换路线 |
| `Java.use` hook 无输出 | 目标走混淆器的内联/复制方法 | 用 `overloads` 枚举所有重载逐个确认实际调用者 |
| native 导出符号找不到 | `getExportByName` 抛 `Error` | 函数被 strip，改用 Ghidra 定位偏移或挂 `RegisterNatives` 调用点 |

验证标准：同一份 dump 的 class 反编译后无语法报错；hook 前后目标行为有明确差异（校验通过/失败翻转）；对被检测的 crackme，注入过程全程无检测告警输出。

## 进阶方向

- ASM Core API 级别的精细改写（比起 javassist 更可控、不依赖编译期语法），覆盖异常表与栈帧行为的复杂修改。
- JVMTI ClassFileLoadHook 事件（native 层类加载 hook），在 Java agent 完全不可用时兜底。
- frida-java-bridge 源码级理解（`Java.use` 的 ART/JVM 适配差异），扩展到 Android crackme 场景。
- JEP 451 之后的安全演进：`EnableDynamicAgentLoading` 的最终态与 AOT（CRaC/提前加载）场景下的 agent 兼容性，需实测。
- 出题人视角：把检测埋进自定义 ClassLoader 的 `loadClass` 覆写里，对抗"遍历类加载器"这类通用 dump 思路。
- 结合 `reverse-windows-driver-ioctl.md` 的驱动题思路，理解"插桩检测也是一类驱动攻击面"的跨题迁移。

## 参考来源

1. [java.lang.instrument 包官方文档（Java SE 21）](https://docs.oracle.com/en/java/javase/21/docs/api/java.instrument/java/lang/instrument/package-summary.html) — 访问于 2026-12-09
2. [JDK Attach API：VirtualMachine 官方文档](https://docs.oracle.com/en/java/javase/21/docs/api/jdk.attach/com/sun/tools/attach/VirtualMachine.html) — 访问于 2026-12-09
3. [JVMTI 官方规范（Java SE 21）](https://docs.oracle.com/en/java/javase/21/docs/specs/jvmti.html) — 访问于 2026-12-09
4. [JEP 451: Prepare to Disallow the Dynamic Loading of Agents](https://openjdk.org/jeps/451) — 访问于 2026-12-09
5. [jattach：JVM Dynamic Attach 命令行工具（GitHub）](https://github.com/jattach/jattach) — 访问于 2026-12-09
6. [Frida JavaScript API 文档](https://frida.re/docs/javascript-api/) — 访问于 2026-12-09
7. [JDK 诊断工具 jcmd 官方文档](https://docs.oracle.com/en/java/javase/21/docs/specs/man/jcmd.html) — 访问于 2026-12-09
