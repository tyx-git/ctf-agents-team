---
title: CTF Web - 云 RASP/内存马检测绕过
categories: ["web"]
topics:
  - RASP agent
  - Java 内存马
  - Instrumentation
  - 类加载器
  - 检测可见性
signals:
  - JVM 启动参数含 -javaagent、-agentlib 或 -Xbootclasspath/a
  - /proc/<pid>/maps 出现非 JDK 自带路径的 agent .so 或 jar 映射
  - 进程命令行含 rasp、security、defender、safeline 等厂商关键字
  - jcmd VM.command_line 输出与 ps 看到的参数不一致（参数被追加）
  - 首个恶意请求与 agent 加载时间存在秒级到分钟级间隔
  - RASP 拦截日志出现 java.lang.ProcessImpl、defineClass、Instrumentation 调用栈
  - jcmd GC.class_histogram 中出现无包名的异常类或 /0x 后缀类名
  - 同一容器内 java 进程数、attach 端口与正常基线不符
load_when: 当需要判断目标 JVM 是否部署 RASP、评估内存马在各检测面的可见性、分析 agent 加载与注入时序，或在 CTF 中复现 RASP 拦截日志与绕过代价时加载。
---

# CTF Web - 云 RASP/内存马检测绕过
> **适用版本**：JDK 8–24（重点 JDK 11/17/21）；RASP 产品以阿里云、OpenRASP 类 agent 为代表，具体版本与拦截策略以厂商窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：RASP 插桩层次、内存马可见面、四类绕过主线、JEP 451 收紧、进程与日志检测点。
> **参考**：OpenJDK JEP 451/JEP 371、Instrumentation API、公开 RASP 绕过研究。
> **边界**：与 `knowledge/web-java-memory-shell.md` 的分工：该文讲 Filter/Servlet/Listener/Agent 等内存马的注入方式，本文把 RASP 当作检测面，讲各类注入在 agent、类加载器、堆与日志上的可见性及绕过代价。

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

1. **启动参数含 agent**：`ps -ef | grep java` 看到 `-javaagent:/opt/.../rasp-agent.jar`、`-agentlib:...` 或 `-Xbootclasspath/a` → 指向 RASP/APM agent 已加载。
2. **maps 出现非 JDK 原生库**：`grep -E '\.so$' /proc/<pid>/maps` 中出现 `/opt/.../libRasp.so`、`/usr/local/.../agent.so` → 指向 native 层插桩。
3. **命令行关键字**：`tr '\0' ' ' < /proc/<pid>/cmdline` 含 `rasp`、`safeline`、`defender`、`cloudsec` → 指向云厂商 RASP。
4. **jcmd 与 ps 不一致**：`jcmd <pid> VM.command_line` 显示的参数比 `ps` 多出 `-javaagent`，说明 agent 在启动后被追加 → 指向延迟加载或容器注入。
5. **加载时间差**：agent jar 的 mtime 早于 JVM 启动时间，或首个可疑请求晚于 agent 加载数分钟 → 指向「先起服务、后挂 agent」的部署方式。
6. **拦截日志特征**：`grep -Ei 'ProcessImpl|defineClass|Instrumentation|Runtime.exec'` 命中 RASP 日志 → 指向对执行/注入点的 hook。
7. **堆内异常类名**：`jcmd <pid> GC.class_histogram` 出现 `com.sun.proxy.$Proxy*` 异常增多、无包名类、`/0x` 后缀类名 → 指向动态代理或隐藏类。
8. **attach 面开放**：`jcmd -l` 能列出目标 JVM 且 `jinfo` 可读，说明动态 attach 未被禁用 → 指向后续注入可行性高。
9. **容器内进程基线**：单容器出现两个 java 进程、或 `/tmp/.java_pid*` 套接字存在 → 指向 attach/agent 注入痕迹。

残留证据/检测点：`/proc/<pid>/cmdline` 的完整参数、`/proc/<pid>/maps` 的 agent 映射路径、`jcmd VM.command_line` 的差异、RASP 日志中的拦截类名与时间戳。

## 核心知识点

### RASP 的插桩层次：premain、agentmain 与字节码改写

Java agent 有两种入口：

- `premain(String, Instrumentation)`：JVM 启动时通过 `-javaagent` 加载，早于 `main`，可对几乎所有类做 `retransform`。
- `agentmain(String, Instrumentation)`：运行期通过 attach 加载，依赖 `jdk.attach`，受 `-XX:+EnableDynamicAgentLoading` 等开关影响。

RASP 通常在 `ClassFileTransformer` 里改写敏感类：`java.lang.Runtime`、`java.lang.ProcessImpl`、`java.lang.reflect.Method`、`javax.script.*`、JDBC 驱动、反序列化入口。改写点越多，性能开销越大，也越容易在 `jcmd VM.native_memory`/JFR 中留下特征。

残留证据/检测点：`jcmd <pid> VM.class_hierarchy` 中敏感类的实现类变化；`jcmd <pid> VM.system_properties` 里的 `java.class.path` 是否包含 agent jar。

### 内存马在 RASP 眼里的可见面

| 注入形态 | RASP 可见信号 | 绕过难点 |
| --- | --- | --- |
| Filter/Servlet 注册 | 容器内部映射表新增条目、`FilterChain` 类加载 | 需改容器内部结构，易被一致性校验发现 |
| Listener/Valve | 生命周期回调新增、`StandardContext` 字段变化 | 触发时机早，RASP 常在此埋点 |
| Agent 型 | `Instrumentation` 调用、`retransform` 事件 | agent 自身被监控，加载即留痕 |
| 隐藏类 | `ClassLoader=null`、类名带 `/0x` 后缀 | 堆 dump 可枚举，`Class.forName` 找不到 |
| 资源层注入 | `WebResourceRoot` 资源列表变化、JSP 编译源与磁盘不符 | 编译产物与源文件矛盾 |
| WebSocket Endpoint | `ServerContainer` 映射表新增 | 不走 Filter 链，但容器 MBean 可见 |

RASP 的检测能力取决于它 hook 了哪一层：只 hook `Runtime.exec` 的产品，对 `Unsafe`/native/子进程基本无效；hook 了 `defineClass` 的产品，对自定义类加载器更敏感。

### 绕过思路的四条主线

1. **改类加载器**：绕过容器默认的 `WebappClassLoader`，用自定义 `ClassLoader.defineClass` 直接定义字节码，避开「类必须来自 WEB-INF/classes」的校验。代价是类加载器层级异常，堆里能看到孤立的 Loader 实例。
2. **延迟注入**：等 RASP 初始化完成、首个正常请求之后再注入，避开启动期的全量扫描。代价是注入窗口变窄，且「首个恶意请求」与「agent 加载」的时间差本身成为检测点。
3. **拆分注入点**：把注册逻辑拆到多个组件（先注册 Listener，再由 Listener 注册 Filter），让单一 hook 点看不到完整链路。代价是组件间引用关系异常，堆分析可还原。
4. **隐藏 class**：JDK 15+ 的 `MethodHandles.Lookup.defineHiddenClass` 定义无 ClassLoader 归属的类，`Class.forName` 不可见。代价是堆 dump 仍能枚举，且调用需持有 `MethodHandle`。

这四条不是互斥的：真实对抗常是「延迟 + 隐藏 + 拆分」组合，代价叠加，稳定性下降。

### JEP 451 与动态 attach 的收紧

JDK 21 的 JEP 451 对「动态加载 agent」发出警告：运行期 attach agent 会打印 warning，提示未来版本可能默认禁止。JDK 21 可用 `-XX:+EnableDynamicAgentLoading` 显式放行，`-XX:-EnableDynamicAgentLoading` 则完全禁止。对攻防双方的影响：

- 攻击方：运行期 attach 的成功率取决于目标 JVM 参数与 JDK 版本，JDK 21+ 默认会留 warning 日志。
- 防御方：把 `-XX:-EnableDynamicAgentLoading` 作为基线，可直接掐断 `agentmain` 路径；但 `premain` 不受影响。

具体默认值随 JDK 版本演进，落地前以目标版本窗口为准，不要假设「JDK 21 一定禁止」。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `premain` 启动期插桩 | JDK 1.5+ | 启动参数含 `-javaagent` | 可用（最稳定，但启动即留痕） |
| `agentmain` 动态 attach | JDK 6+ | attach API 可用、未被禁用 | 条件可用（JDK 21+ 有 warning，可被 `-XX:-EnableDynamicAgentLoading` 禁止） |
| 自定义 ClassLoader defineClass | JDK 1.2+ | 能拿到字节码且绕过包密封 | 条件可用（类加载器层级异常可被堆分析发现） |
| `Unsafe.defineAnonymousClass` | JDK 8–16 | 反射拿到 `Unsafe` | 已失效（JDK 17 移除） |
| `defineHiddenClass` | JDK 15+（JEP 371） | 持有 Lookup、NESTMATE 权限 | 条件可用（堆 dump 可枚举，调用需 MethodHandle） |
| 反射改写 RASP hook 字段 | 依产品实现 | 字段可访问、无模块封装限制 | 条件可用（JDK 17 强封装后难度上升） |
| native/JNI 执行 | 长期 | 能加载 native 库 | 条件可用（RASP 若不 hook native 层则盲区） |
| 子进程执行 | 长期 | 有进程创建权限 | 条件可用（RASP 若只盯 JVM 内则漏报，但 EDR 会补位） |

### 检测反制：进程、参数与 RASP 自身日志

RASP 不是隐形的，它自己就是最大的证据源：

- **进程层**：`/proc/<pid>/maps` 的 agent 映射、`/proc/<pid>/cmdline` 的 `-javaagent`、`/tmp/.java_pid*` attach 套接字。
- **JVM 层**：`jcmd VM.command_line`、`VM.system_properties`、`VM.classloader_stats`、JFR 的 `jdk.JavaAgent` 事件。
- **日志层**：RASP 的拦截日志通常记录「命中规则、类名、方法名、堆栈、请求 URI」，即使拦截被绕过，日志也可能留下尝试记录。

残留证据/检测点：`jcmd <pid> VM.system_properties | grep -i agent` 能直接看到 agent 路径；`/proc/<pid>/maps` 的 `r-xp` 段若指向非 JDK 目录的 jar/so，基本可判定第三方 agent。

## 攻击链与解题流程

### Step 1 确认 RASP 是否存在

**目的**：先证明目标 JVM 有 agent，再谈绕过；没有 RASP 时所有「绕过」都是空转。

**命令**：

```bash
pid=$(pgrep -f 'java.*-jar' | head -1)
tr '\0' ' ' < /proc/$pid/cmdline; echo
grep -E '\.(so|jar)$' /proc/$pid/maps | awk '{print $6}' | sort -u
jcmd $pid VM.command_line
```

**失败分支**：`pgrep` 为空说明进程名不含 `java.*-jar`，改用 `jps -lv` 或 `ps -eo pid,comm,args | grep [j]ava`；`/proc/$pid/maps` 无权限时退回 `jcmd`/`jinfo`，不要直接放弃判定。

### Step 2 枚举类加载器与 attach 能力

**目的**：判断能否动态 attach、容器使用哪种 ClassLoader，为选择注入面做准备。

**命令**：

```bash
jcmd $pid VM.classloader_stats | head -30
jcmd $pid VM.system_properties | grep -Ei 'java.class.path|javaagent|jdk.attach'
ls -l /tmp/.java_pid* 2>/dev/null
```

**失败分支**：`jcmd` 报 `AttachNotSupportedException` 或 `No such process`，说明 attach 被禁用或进程已退出；检查 `-XX:-EnableDynamicAgentLoading` 与容器 PID 命名空间，必要时进入容器 `nsenter` 后再试。

### Step 3 观察请求链组件的实际注册面

**目的**：确认 Filter/Servlet/Listener/Endpoint 的真实注册表，区分「容器正常组件」与「运行期新增组件」。

**命令**：

```bash
jcmd $pid GC.class_histogram | grep -Ei 'Filter|Servlet|Listener|Valve|Endpoint' | head -30
java -jar arthas-boot.jar $pid --batch-mode -c 'sc -d *Filter*' 2>/dev/null | head -60
```

**失败分支**：Arthas 无法 attach（版本不匹配/端口占用）时，改用 `jcmd VM.class_hierarchy` 或直接 `jmap -dump:format=b,file=/tmp/heap.hprof $pid`，离线用 MAT 分析；不要在目标上用未经验证的工具反复 attach，attach 本身会留痕。

### Step 4 评估隐藏类与堆内可见性

**目的**：验证「类名消失」是否真的让检测面消失，量化隐藏类的可发现性。

**命令**：

```bash
jcmd $pid GC.class_histogram | grep -E '/0x|HiddenClass|lambda' | head -20
jmap -dump:live,format=b,file=/tmp/heap-$(date +%s).hprof $pid
```

**失败分支**：`jmap` 触发 Full GC 导致业务抖动，生产环境应改用 `jcmd GC.heap_dump` 的低开销参数或直接分析已有 dump；dump 过大时先 `jcmd GC.class_histogram` 粗筛，不要盲目全量导出。

### Step 5 验证拦截日志与时间线

**目的**：把「注入时刻、首个请求、RASP 拦截记录」对齐，判断绕过是否真的成功，而不是只看请求返回 200。

**命令**：

```bash
grep -Ei 'rasp|block|deny|ProcessImpl|defineClass' /var/log/*rasp* /opt/*/logs/*.log 2>/dev/null | tail -50
stat -c '%n %y' /opt/*/rasp-agent.jar 2>/dev/null
date -u +%FT%TZ
```

**失败分支**：日志路径未知时用 `lsof -p $pid | grep -Ei 'log|rasp'` 找打开的文件句柄；日志被清空时以 JFR/`jcmd` 输出与网络侧请求时间戳为准，不要假设「没日志=没拦截」。

残留证据/检测点：`jcmd VM.command_line` 的 agent 参数、`/tmp/.java_pid*` 的创建时间、RASP 日志中同一 URI 的多次尝试、heap dump 中 `ClassLoader=null` 的类实例，四者构成完整时间线。

## 常见变体与绕过

1. **自定义 ClassLoader 直定义**：跳过容器类加载器，直接 `defineClass`。差异是类加载器层级多一层，`jcmd VM.classloader_stats` 可见异常 Loader。
2. **延迟注入**：等 RASP 完成初始化后再挂载，避开启动扫描。差异是注入时间晚于首个正常请求，时间差本身可被关联分析。
3. **拆分注入点**：Listener 先注册，再由 Listener 注册 Filter。差异是组件间引用关系异常，堆分析可还原调用链。
4. **隐藏类承载**：`defineHiddenClass` 生成无 ClassLoader 类。差异是 `Class.forName` 找不到、堆 dump 可见、调用依赖 `MethodHandle`。
5. **反射改写 hook 字段**：直接清空 RASP 的 transformer 列表或拦截开关。差异是 RASP 自身类被修改，`jcmd` 的类直方图可能突变。
6. **Unsafe 路径**：用 `Unsafe` 绕过构造器守卫或直接调用 native 方法。差异是 JDK 17+ 强封装后需 `--add-opens`，失败率高。
7. **native/JNI 执行**：把执行放到 native 库，避开 Java 层 hook。差异是 `/proc/<pid>/maps` 出现新 `.so`，EDR 可捕获。
8. **子进程执行**：JVM 内只做参数拼接，真正执行交给外部进程。差异是进程树出现 `java → sh → cmd`，RASP 若不 hook 进程创建则漏报。
9. **资源层注入**：改 `WebResourceRoot` 让 JSP 源来自内存。差异是 `work/Catalina` 下编译产物与磁盘源文件矛盾。
10. **Agent 白利用**：借合法 APM agent 的 `premain` 入口加载自定义 transformer。差异是 agent jar 签名合法但行为异常，需行为基线发现。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `jps` | 列出 JVM 与主类 | `-lv` 显示启动参数 |
| `jcmd` | 命令入口：VM 参数、类直方图、heap dump | 低开销，优先于 jmap |
| `jmap` | 堆 dump 与直方图 | `-dump:live` 会触发 GC，慎用 |
| `jstack` | 线程栈 | 看 attach/agent 线程与阻塞点 |
| `jinfo` | 查看/修改 VM 参数 | `-flag` 可读 `EnableDynamicAgentLoading` |
| `arthas` | 类检索、反编译、调用观测 | `sc`/`jad`/`watch`，attach 会留痕 |
| `async-profiler` | CPU/分配采样 | 识别 agent 带来的额外开销 |
| `JFR` | 飞行记录 | `jdk.JavaAgent` 事件直接记录 agent 加载 |
| `Eclipse MAT` | 堆 dump 分析 | 按 ClassLoader 查隐藏类与孤立 Loader |
| `jattach` | 轻量 attach 工具 | 容器内常用，需宿主 PID 命名空间 |
| `javap` | 字节码反汇编 | 确认方法是否被改写 |
| `jdeps` | 依赖分析 | 找非预期 jar 依赖 |

只读巡检脚本（解析 `/proc` 下的 JVM 参数与 agent 映射，不做任何注入）：

```python
#!/usr/bin/env python3
# 用法: sudo python rasp_inventory.py <pid>
# 只读：读取 /proc/<pid>/cmdline、maps、environ，识别第三方 agent
import re
import sys
from pathlib import Path

AGENT_HINT = re.compile(r"(javaagent|agentlib|rasp|safeline|defender|cloudsec)", re.I)


def read_nul(path: Path) -> list[str]:
    try:
        return path.read_bytes().split(b"\0")
    except OSError:
        return []


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("用法: sudo python rasp_inventory.py <pid>")
        return 2
    pid = sys.argv[1]
    base = Path("/proc") / pid
    args = [a.decode("utf-8", "replace") for a in read_nul(base / "cmdline") if a]
    print("== cmdline ==")
    for a in args:
        print(("  [!] " if AGENT_HINT.search(a) else "      ") + a)
    print("== agent-like mappings ==")
    try:
        for line in (base / "maps").read_text(errors="replace").splitlines():
            if re.search(r"\.(so|jar)$", line):
                path = line.split()[-1]
                if not path.startswith(("/usr/lib/jvm", "/opt/java", "/usr/local/openjdk")):
                    print("  " + path)
    except OSError as exc:
        print(f"  maps 不可读: {exc}")
    print("== attach sockets ==")
    for sock in Path("/tmp").glob(".java_pid*"):
        print("  " + str(sock))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

脚本输出的是「可复核的进程事实」，不是「有没有 RASP」的最终结论；agent 可能被改名或打包进启动脚本，需要结合 `jcmd VM.command_line` 与日志一起判断。

残留证据/检测点：脚本打印的 `cmdline` 中 `-javaagent` 路径、`maps` 中非 JDK 目录的 jar/so、`/tmp/.java_pid*` 套接字时间戳，三项都能在事后取证中独立复核。

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 看到 `-javaagent` 就认定是 RASP | APM/监控/热部署也用 agent | 结合 agent jar 名称、日志关键字、拦截行为判断 |
| 认为 JDK 21 一定禁止动态 attach | JEP 451 只是警告，默认仍可加载 | `jinfo -flag EnableDynamicAgentLoading <pid>` 实测 |
| 只测 `Runtime.exec` 就下结论 | RASP 可能只 hook 部分执行原语 | 分别测 `ProcessBuilder`、反射、native、子进程 |
| 把隐藏类当完全不可见 | 堆 dump 仍可枚举 `ClassLoader=null` 的类 | `jmap` + MAT 按 ClassLoader 过滤 |
| 忽略 attach 自身留痕 | `jcmd`/Arthas 会在 `/tmp` 建套接字并写日志 | 检查 `/tmp/.java_pid*` 与 agent 日志时间 |
| 在生产直接 `jmap -dump:live` | 触发 Full GC，业务抖动 | 先 `GC.class_histogram` 粗筛，或低峰期执行 |
| 把「请求 200」当绕过成功 | 可能只是 RASP 放行/日志未开 | 对照拦截日志与响应体差异 |
| 用旧版漏洞结论套新 JDK | 模块封装/强封装改变可行性 | 在目标 JDK 版本上做最小验证 |

## 进阶方向

1. **RASP hook 点测绘**：用无害探针类逐一触发敏感 API，记录哪些调用被拦截，反推 hook 覆盖面。
2. **隐藏类的堆取证**：研究 `defineHiddenClass` 产物在 MAT/Volatility 中的表示，建立可复现的枚举方法。
3. **attach 收紧的版本矩阵**：在 JDK 17/21/24 上测 `EnableDynamicAgentLoading` 默认值与 warning 行为，形成版本对照表。
4. **native 层盲区**：分析 RASP 对 JNI/子进程的覆盖，评估「Java 层干净、系统层暴露」的检测缺口。
5. **日志关联分析**：把 RASP 拦截日志、容器审计日志、JFR 事件对齐，构造注入时间线。

## 参考来源

1. [OpenJDK JEP 451 Prepare to Disallow the Dynamic Loading of Agents](https://openjdk.org/jeps/451)（访问于 2026-12-14）
2. [OpenJDK JEP 371 Hidden Classes](https://openjdk.org/jeps/371)（访问于 2026-12-14）
3. [Java Instrumentation API（JDK 21）](https://docs.oracle.com/en/java/javase/21/docs/api/java.instrument/java/lang/instrument/Instrumentation.html)（访问于 2026-12-14）
4. [Smashing Runtime Application Self-Protection (RASP)](https://deep-kondah.com/smashing-runtime-application-self-protection-rasp)（访问于 2026-12-14）
5. [Insomnihack 2024 RASP bypass PoC 仓库](https://github.com/mouadk/Insomnihack2024)（访问于 2026-12-14）
6. [OpenRASP 官方仓库](https://github.com/baidu/openrasp)（访问于 2026-12-14）
7. [Arthas 官方文档](https://arthas.aliyun.com/doc/)（访问于 2026-12-14）
8. [MITRE ATT&CK T1055 Process Injection](https://attack.mitre.org/techniques/T1055/)（访问于 2026-12-14）
