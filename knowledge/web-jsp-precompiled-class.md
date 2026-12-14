---
title: CTF Web - JSP 预编译与 .class 直投
categories: ["web"]
topics:
  - JSP 预编译
  - Jasper
  - Tomcat
  - WEB-INF/classes
  - 编译痕迹
signals:
  - WEB-INF/classes 下新增 .class 且同目录没有对应 .java 源文件
  - class 文件 mtime 聚集成簇且晚于 war 包部署时间
  - 类名位于 com.<org>.util.* 但 web.xml 与注解中均无引用
  - work/Catalina 下存在编译产物但对应 JSP 源文件不存在
  - jcmd GC.class_histogram 出现业务代码未使用的类
  - Tomcat 启动日志的注解扫描加载了未在 web.xml 声明的 Servlet
  - WEB-INF/lib 无对应 jar 但类已被 WebappClassLoader 加载
  - 反编译常量池出现 Runtime.exec/ProcessBuilder 而源码无调用链
load_when: 当目标为 Tomcat/Jasper 站点、发现 WEB-INF/classes 出现无源码 class、需要判断 JSP 预编译产物直投与编译痕迹时加载本文。
---

# CTF Web - JSP 预编译与 .class 直投

> **适用版本**：Tomcat 8.5/9（`javax.servlet`）与 Tomcat 10/11（`jakarta.servlet`），JDK 8–21，JSP 2.3/3.x；具体注解扫描行为以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：Jasper/jspc 预编译产物布局、`.class` 直投的加载路径、注解扫描、work 目录编译痕迹与只读核对脚本。
> **参考**：Apache Tomcat Jasper HOW-TO、Context 配置文档、JspC API 与 Jakarta Servlet 规范。
> **边界**：与 `knowledge/web-webshell-jsp-aspx-av-bypass.md` 的分工：该文讲 JSP/ASPX 载荷内容层的 AV 绕过与执行原语，本文讲「预编译产物直投、源码不出现在磁盘」的部署面与编译痕迹。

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

1. `WEB-INF/classes` 下出现新的 `.class` 文件，而同名 `.java` 源文件不存在 → 典型的「只投产物不投源码」部署面。
2. 多个 `.class` 的 mtime 落在同一分钟、且晚于 war 包或 `WEB-INF/web.xml` 的 mtime → 指向一次性批量投放，而非构建系统正常产出。
3. 类名是 `com.<org>.util.*`、`com.<org>.common.*` 这类工具包命名，但 `web.xml`、`@WebServlet`、Spring 扫描配置里都找不到引用 → 命名伪装，需反编译确认。
4. `work/Catalina/localhost/<app>/org/apache/jsp/` 下出现编译产物，而对应 JSP 源文件已被删除 → Jasper 编译缓存与源文件时间线矛盾，是典型残留证据/检测点。
5. `jcmd <pid> GC.class_histogram` 中出现站点业务未使用的类名，且类加载器为 `WebappClassLoaderBase` → 类确实被应用类加载器加载，而非仅存在于磁盘。
6. Tomcat 启动日志出现 `Deploying web application` 后的注解扫描记录，加载了未在 `web.xml` 声明的 Servlet → `metadata-complete="false"` 下 `WEB-INF/classes` 被扫描。
7. `WEB-INF/lib` 没有对应 jar，但 `Class.forName` 或注解扫描能加载到该类 → 类来自 `WEB-INF/classes` 直投或共享类路径。
8. `javap -p -c -constants` 在常量池看到 `java/lang/Runtime`、`java/lang/ProcessBuilder`，而方法体没有业务语义 → 执行原语残留。
9. `WEB-INF/classes` 目录的 inode/ctime 与 war 解压时间不一致，且 `.class` 文件属主不是部署用户 → 运行期手工投放的旁证。
10. `localhost_access_log` 在类文件出现后开始出现固定 URI 的规律请求 → 新 Servlet 的映射被实际使用，可反推 `@WebServlet` 的 value。
11. `WEB-INF/classes` 的目录 mtime 晚于其中所有 class 的 mtime → 目录被整体替换或删除重建，常见于「先清空再投放」。
12. 同一包路径下 class 的 `major version` 与站点其他 class 不一致 → 编译工具链不同，可能是外部带入的产物。

若同时命中「无源码 + mtime 聚簇 + 注解注册」三项，基本可以确认是直投降落；若只有 mtime 异常而注解未注册，则更可能是构建产物或未完成部署，应继续查 `web.xml` 与启动日志，不要过早定性。

## 核心知识点

### JSP 的真实生命周期：源码到 work 目录

Jasper 处理一个 JSP 时，会先把源码翻译成 `.java`，再编译成 `.class`，默认输出到 `work/Catalina/localhost/<app>/org/apache/jsp/` 下，包名与路径由 JSP 路径映射而来。`keepgenerated` 默认 `true` 时中间 `.java` 会保留，便于排查；生产环境常设为 `false`，此时 work 目录只剩 `.class`。

这条链路意味着：**看到 work 下的 `.class` 并不等于有 shell 源文件**，因为源文件可以在编译后被删除；反过来，看到 `.jsp` 也不一定走 Jasper，可能被 UrlRewrite 或静态资源处理器拦截。CTF 里要同时核对源文件、work 产物与访问日志三者的时间线。

### 预编译的两条落点：jspc 映射与 .class 直投

Tomcat 官方推荐用 Ant 的 `jasper` 任务做 JSP 预编译：`uriroot` 指向 webapp，`outputDir` 输出生成的 `.java`，再 `javac` 到 `WEB-INF/classes`，最后把 `generated_web.xml` 合并进 `web.xml`。产物是标准 Servlet 映射，容器启动时按 `web.xml` 加载，源码可以完全不存在。

另一条路是 `.class` 直投：把编译好的类放进 `WEB-INF/classes`，依靠 Servlet 3.0+ 的注解扫描（`@WebServlet`、`@WebFilter`）自动注册，或者依靠框架的类路径扫描（Spring 组件扫描、ServiceLoader）。两条路的差别在于**是否需要 `web.xml` 变更**：前者要改描述符，后者只依赖注解与扫描开关，隐蔽性更高。

### WEB-INF/classes 的类加载与注解发现

`WEB-INF/classes` 由 `WebappClassLoaderBase` 加载，优先级高于父加载器（除 Java SE 类外）。Tomcat 的 `ContextConfig` 在部署时处理 `WEB-INF/classes` 的注解：前提是 `web.xml` 的 `metadata-complete` 不为 `true`，且 `@WebServlet` 等注解在类上。扫描按 class 文件逐个读取，类名与注解值都会进入容器内部映射表。

这条机制解释了为什么「只投 class、不改 web.xml」可以生效：容器启动时把类当成普通 Web 组件注册。反过来，如果 `metadata-complete="true"` 或 `metadata-complete` 缺省但容器版本有差异，注解可能被跳过，需要回退到 `web.xml` 或 `ServletContainerInitializer`。

### 命名空间断层：javax 与 jakarta

Tomcat 9 及更早实现 Java EE 的 `javax.servlet`，Tomcat 10 起改用 Jakarta EE 的 `jakarta.servlet`。一个针对 `javax.servlet.http.HttpServlet` 编译的 class 放进 Tomcat 10 的 `WEB-INF/classes`，会在加载时抛 `NoClassDefFoundError` 或 `ClassNotFoundException`，日志里能看到 `javax/servlet` 找不到。

CTF 中必须先用 `bin/version.sh` 或响应头 `Server: Apache-Coyote/1.1` 判断版本，再决定编译目标。若题目只给了一个 class 文件，反编译看它继承的是 `javax` 还是 `jakarta`，可以反推目标容器代际。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| JSP 预编译（jspc/jasper） | Tomcat 4+ | Ant `jasper` 任务或 JspC 命令行 | 可用（生产部署常规做法） |
| `@WebServlet` 注解扫描 | Servlet 3.0 / Tomcat 7+ | `metadata-complete=false`、类在 `WEB-INF/classes` | 可用（Tomcat 9/10/11 均支持） |
| `.class` 直投 `WEB-INF/classes` | Servlet 2.4+ | 容器可写、类加载器扫描该目录 | 可用（需匹配 javax/jakarta） |
| `ServletContainerInitializer` | Servlet 3.0 | jar 在 `WEB-INF/lib`、`META-INF/services` 声明 | 条件可用（需能写 lib 目录） |
| JSP 脚本片段 `<%@ page %>` | JSP 1.2+ | 容器允许脚本、未被 `web.xml` 禁用 | 条件可用（Tomcat 默认允许，但静态检测覆盖强） |
| `javax.servlet` 类在 Tomcat 10+ 运行 | — | — | 已失效（命名空间改为 jakarta） |
| JSP 编译缓存复用旧 class | Tomcat 7+ | work 目录可写、源文件 mtime 未变 | 条件可用（可被 `development=false` 放大） |

版本判断要落到「字节码目标」而不是只看 Tomcat 大版本：同一台机器可能同时跑 9 和 10 两个实例，类加载失败往往是因为把 javax 产物投进了 10 的 `WEB-INF/classes`。先看 `javap -verbose` 的 major version 与父类包名，再看容器版本，顺序反过来容易误判。

### 残留证据/检测点：源码、产物、加载器三线核对

JSP 预编译型驻留的证据分布在三处，必须交叉验证：

- 文件线：`WEB-INF/classes` 下 class 的 mtime、ctime、属主；同目录是否有 `.java`；`WEB-INF/web.xml` 是否被改过；`work/Catalina` 下是否有「无源」编译产物。
- 加载线：`jcmd <pid> GC.class_histogram` 的类名与实例数；`-XX:+TraceClassLoading` 或 `-verbose:class` 的加载记录；Tomcat 日志里的注解扫描与 Servlet 注册。
- 访问线：`localhost_access_log` 中新 URI 的首次出现时间、UA、响应码；若 URI 与 class 的 `@WebServlet` 值一致，可确认映射生效。

三者时间线对齐时，基本可以还原「何时投递、何时加载、何时被使用」；只有文件线而加载线缺失，说明类还没被容器扫描到，可能只差一次重启。

## 攻击链与解题流程

### Step 1：判定容器代际与类加载命名空间

**目的**：确定编译目标应该是 `javax.servlet` 还是 `jakarta.servlet`，避免产物无法加载。

**命令**：

```bash
curl -sI http://target/ | grep -i '^Server'; $CATALINA_HOME/bin/version.sh 2>/dev/null | head -20
```

```bash
unzip -l /opt/tomcat/webapps/ROOT.war | grep -E 'WEB-INF/(classes|lib)' | head
```

**失败分支**：若无法读取版本，反编译任一现有 class 看父类包名；若目标是 Tomcat 10+ 而手头只有 javax 产物，需要重新编译，不能靠改文件名绕过。

### Step 2：确认 WEB-INF/classes 可写且部署模式为 exploded

**目的**：判断是「热投放」还是必须重新打包 war，以及是否需要触发重新部署。

**命令**：

```bash
ls -ld /opt/tomcat/webapps/ROOT/WEB-INF/classes; find /opt/tomcat/webapps/ROOT/WEB-INF/classes -maxdepth 2 -name '*.class' -printf '%TY-%Tm-%Td %TH:%TM %u %p\n' | sort | tail
```

**失败分支**：若目录只读或应用以 packed war 运行，直接写 classes 不会生效；应改为在构建链或解压目录投放，或评估 `WEB-INF/lib` 的 jar 路径。

### Step 3：编译一个最小无害 Servlet 作为验证产物

**目的**：用只返回版本字符串的类验证「注解扫描 + 类加载 + 映射注册」链路，不引入命令执行。

**命令**：

```java
// ProbeServlet.java：仅用于验证部署面，无危险调用
package com.example.util;
import java.io.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;
@WebServlet("/__probe")
public class ProbeServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("text/plain");
        resp.getWriter().print("probe-ok:" + System.getProperty("java.version"));
    }
}
```

```bash
javac -cp "$CATALINA_HOME/lib/servlet-api.jar" -d /tmp/classes ProbeServlet.java
```

**失败分支**：若编译报 `package jakarta.servlet does not exist`，说明容器是 Tomcat 9 及更早，改用 `javax.servlet`；若 `javac` 版本高于目标 JDK，加 `--release 8` 或对应版本参数。

### Step 4：投放并触发容器扫描

**目的**：确认 class 被 `WebappClassLoaderBase` 加载且注解映射生效。

**命令**：

```bash
install -m 0644 /tmp/classes/com/example/util/ProbeServlet.class /opt/tomcat/webapps/ROOT/WEB-INF/classes/com/example/util/
touch /opt/tomcat/webapps/ROOT/WEB-INF/web.xml   # 触发 Context 重新扫描（以部署模式为准）
```

**失败分支**：若 `touch` 未触发重载，检查 `Host` 的 `autoDeploy`/`reloadable`；若仍不生效，需重启 Tomcat 或改用 `web.xml` 显式声明，不能假设注解一定被扫描。

### Step 5：核对类加载、映射与编译残留

**目的**：把「文件存在」升级为「类已加载且可访问」的证据，并记录残留。

**命令**：

```bash
pid=$(pgrep -f 'org.apache.catalina.startup.Bootstrap' | head -1); jcmd "$pid" GC.class_histogram | grep -i ProbeServlet
```

```bash
find /opt/tomcat/work/Catalina -name '*.class' -printf '%T@ %p\n' | sort -n | tail -20
```

**失败分支**：若 histogram 无该类，说明扫描未触发或类加载失败；查看 `catalina.out` 的 `ClassNotFoundException`/`NoClassDefFoundError`，按命名空间与依赖修复。

## 常见变体与绕过

1. **jspc 全量预编译型**：用 Ant `jasper` + `javac` 生成完整站点，`web.xml` 合并 `generated_web.xml`；差异是描述符有变更，但产物与正常发布完全一致。
2. **`@WebServlet` 直投型**：只放 class，不改描述符；差异是依赖注解扫描，`metadata-complete=true` 时失效。
3. **工具类伪装型**：类名放在 `com.<org>.util.*`，方法名做成 `encode`/`parse` 一类；差异是常量池仍有执行原语，需反编译确认。
4. **`WEB-INF/lib` jar 型**：把 class 打进 jar 并附 `META-INF/services`，走 `ServletContainerInitializer`；差异是 jar 的 mtime 与 `pom.xml`/`build.gradle` 记录不符。
5. **work 缓存覆盖型**：直接替换 `work/Catalina` 下已编译的 JSP class；差异是源 JSP 与 class 内容不一致，`development=false` 时容器不重编译。
6. **JSP 源删除型**：先正常编译 JSP，再删除源文件，只留 work 产物；差异是 `org/apache/jsp` 路径下有 class 无 jsp，且访问日志仍有该 URI。
7. **Tomcat 10 迁移型**：把 javax 字节码改写成 jakarta 命名空间后投放；差异是常量池包名整体替换，需核对依赖是否齐全。
8. **框架扫描型**：利用 Spring 的 `@Component`/`@Controller` 扫描，把类放进已扫描包；差异是类上有框架注解，但无对应业务 Bean 引用。
9. **编译期生成型**：在构建阶段用注解处理器或字节码插件生成 class，源码库中不留痕迹；差异是构建日志与产物哈希可对账。
10. **热部署监听型**：利用 `autoDeploy` 监听 `webapps` 目录，投放后自动部署；差异是 `localhost.<date>.log` 出现新的 deploy 记录与时间戳。
11. **JDK 版本错配型**：用高版本 `javac` 生成 class 投到低版本 JRE；差异是 `UnsupportedClassVersionError`，需按 `major version` 重编译。
12. **目录整体替换型**：先清空 `WEB-INF/classes` 再成批投放，目录 mtime 会晚于全部 class；差异是原业务类同时消失，访问日志出现大面积 500。
13. **多实例混部型**：同一主机多个 Tomcat 实例共享 webapps，投放只命中其中一个；差异是只有特定端口/vhost 行为变化，需按 `catalina.base` 定位。

变体之间的核心差异同样落在"容器是否会重新生成产物"：`work/` 下的编译产物在 JSP 变更后会被重建，`WEB-INF/classes` 里的 class 只在重启或重部署时被扫描，而打进 `WEB-INF/lib` 的 jar 需要 restart 才能加载——三者对"下一次重启"的耐受度依次升高。

## 工具与脚本模板

1. `$CATALINA_HOME/bin/version.sh`：确认 Tomcat 与 Servlet/JSP 规范版本。
2. `unzip -l app.war`：查看 war 内 `WEB-INF/classes`、`WEB-INF/lib` 的原始布局。
3. `find WEB-INF/classes -name '*.class' -newermt '<deploy_time>' -printf '%T@ %u %p\n'`：定位部署后新增的类。
4. `javap -p -c -constants <class>`：反编译常量池与方法体，查执行原语。
5. `jcmd <pid> GC.class_histogram | grep <ClassName>`：确认类是否被加载及实例数。
6. `jcmd <pid> VM.classloaders`：查看类加载器层级，确认 `WebappClassLoaderBase`。
7. `grep -R "metadata-complete" WEB-INF/web.xml`：确认注解扫描是否被关闭。
8. `stat -c '%y %z %U %n' <class>`：对比 mtime/ctime/属主，识别手工投放。
9. `find work/Catalina -name '*.class' | sed 's#work/.*/##'`：列出编译产物，按路径反推 JSP 源。
10. `strings <class> | grep -E 'WebServlet|Runtime|ProcessBuilder'`：快速筛注解值与原语字符串。
11. `catalina.out` 关键字：`ClassNotFoundException`、`NoClassDefFoundError`、`annotation`、`Deploying web application`。
12. `find WEB-INF/classes -name '*.class' -exec file {} +`：批量看 class 的 major version，筛出工具链不一致的产物。
13. `jar tf WEB-INF/lib/*.jar | grep -E 'META-INF/services|\.class$'`：核对 jar 内容与构建记录。
14. 只读 Python 脚本 `triage_jsp_classes.py`：扫描 work 目录，列出「有 class 无 jsp 源」的条目与 mtime 聚类。

```python
#!/usr/bin/env python3
# triage_jsp_classes.py：只读扫描 Tomcat work 目录，找无源编译产物
import os
import sys
import time
from collections import defaultdict

def main(work_dir: str) -> int:
    rows = []
    for root, _dirs, files in os.walk(work_dir):
        for name in files:
            if not name.endswith(".class"):
                continue
            cls = os.path.join(root, name)
            # work 下的 class 对应源 JSP 路径：org/apache/jsp/xxx_jsp.class -> xxx.jsp
            rel = os.path.relpath(cls, work_dir).replace(os.sep, "/")
            if "/org/apache/jsp/" not in rel:
                continue
            jsp = rel.split("/org/apache/jsp/", 1)[1].replace("_jsp.class", ".jsp")
            rows.append((os.path.getmtime(cls), cls, jsp))
    print(f"[*] work 下 JSP 编译产物 {len(rows)} 个")
    by_minute = defaultdict(int)
    for mtime, cls, jsp in sorted(rows):
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))
        by_minute[stamp] += 1
        print(f"    {stamp}  {cls}  -> 源 {jsp}")
    print("[*] 按分钟聚类的产物数量（>3 提示批量编译/投放）：")
    for stamp, count in sorted(by_minute.items()):
        if count > 3:
            print(f"    {stamp}: {count}")
    return 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python triage_jsp_classes.py <work/Catalina 目录>")
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 结论 |
| --- | --- | --- | --- |
| 把 javax class 投到 Tomcat 10 | `NoClassDefFoundError: javax/servlet/...` | `javap` 看父类包名 | 必须用 jakarta 重新编译 |
| 只投 class 不改 web.xml，但注解扫描关闭 | 类在磁盘、未注册 | 查 `metadata-complete` 与启动日志 | 需改描述符或走 SCI |
| 以为 work 下 class 一定对应现存 JSP | 源文件已删、访问仍可用 | 对比 URI 与源路径 | 预编译缓存可脱离源文件 |
| 用 `touch web.xml` 触发重载 | 有时不生效 | 查 `autoDeploy`/`reloadable` | 触达方式随部署模式而异 |
| 忽略 class 文件属主 | 误判为构建产物 | `stat` 看 UID/GID | 运行期手工投放常属主不同 |
| 只 grep 文件内容找危险函数 | 漏掉反射/动态调用 | `javap -c` 看常量池与方法体 | 字节码层才是最终判据 |
| 把 `WEB-INF/lib` 正常 jar 当异常 | 误报 | 对账 `pom.xml`/`build.gradle` 依赖 | 需结合构建记录 |
| 认为 JSP 预编译必须保留源码 | 找不到 `.java` 就排除 | 查 `keepgenerated` 与 work 产物 | 生产常关闭中间文件保留 |
| 用文件名字符串判断包名 | 误判命名空间 | `javap -verbose` 看 `this_class` | 包名以字节码为准，不以路径为准 |
| 忽略 `WEB-INF/classes` 目录本身被替换 | 只盯新增文件，漏掉删除 | 看目录 mtime 与业务类是否齐全 | 目录级替换会同时改变基线 |

## 进阶方向

1. 研究 Tomcat 各版本 `ContextConfig` 对 `WEB-INF/classes` 注解扫描的实现差异，建立「哪些注解会被发现」的版本矩阵。
2. 对比 jspc 生成的 `web.xml` 与手写描述符的加载顺序，分析同名 Servlet 映射覆盖的优先级。
3. 分析 `work/Catalina` 编译缓存的哈希与源文件映射算法，尝试从 class 反推原始 JSP 路径。
4. 研究 Tomcat 10/11 的 `jakarta` 字节码迁移工具与手工改写差异，识别迁移产物的特征常量。
5. 结合 JVM `-verbose:class` 与 `jcmd` 做类加载时间线，区分启动期加载与运行期动态加载。
6. 分析 Tomcat `JarScanner` 对 `WEB-INF/classes` 与 `WEB-INF/lib` 的扫描顺序，评估同名类覆盖与注解重复注册的边界。

## 参考来源

1. [Apache Tomcat 9 - Jasper 2 JSP Engine How To](https://tomcat.apache.org/tomcat-9.0-doc/jasper-howto.html)（访问于 2026-12-14）
2. [Apache Tomcat 10.1 - Jasper 2 JSP Engine How To](https://tomcat.apache.org/tomcat-10.1-doc/jasper-howto.html)（访问于 2026-12-14）
3. [Apache Tomcat 9 - The Context Container](https://tomcat.apache.org/tomcat-9.0-doc/config/context.html)（访问于 2026-12-14）
4. [Apache Tomcat 10.1 - JspC API](https://tomcat.apache.org/tomcat-10.1-doc/api/org/apache/jasper/JspC.html)（访问于 2026-12-14）
5. [Jakarta Servlet Specification 6.0](https://jakarta.ee/specifications/servlet/6.0/)（访问于 2026-12-14）
6. [Java SE 21 - ClassLoader API](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/ClassLoader.html)（访问于 2026-12-14）
7. [Apache Tomcat 9 - Security Considerations](https://tomcat.apache.org/tomcat-9.0-doc/security-howto.html)（访问于 2026-12-14）
