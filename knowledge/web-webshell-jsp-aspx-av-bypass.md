---
title: "CTF Web - JSP/ASPX Webshell 免杀"
categories: ["web"]
topics:
  - "Tomcat 与 Jetty 的 JSP 编译生命周期"
  - "javax 与 jakarta 命名空间断层"
  - "Runtime.exec 与 ProcessBuilder 参数语义"
  - "EL/OGNL/SpEL 表达式原语"
  - "ASPX 运行期编译与 Assembly.Load"
  - "容器日志与进程链检测"
signals:
  - "响应头包含 X-Powered-By: Servlet/3.1 JSP/2.3 (Tomcat/8.5.83 Java/1.8.0_362)"
  - "报错文本为 jakarta.servlet.ServletException: java.lang.ClassNotFoundException"
  - "JSP 编译错误包含 The import javax.servlet cannot be resolved"
  - "响应头包含 Server: Microsoft-IIS/10.0 与 X-AspNet-Version: 4.0.30319"
  - "错误页出现 Error 404--Not Found 与 From RFC 2068 字样（WebLogic 默认页）"
  - "请求 .jsp 返回 404 而 .jspx 返回 200"
  - "响应头包含 Server: Jetty(11.0.15)"
load_when: "目标为 Java 或 .NET 容器、需要写落盘执行入口并判断扫描器与容器日志的命中面时加载"
---

# CTF Web - JSP/ASPX Webshell 免杀

> **适用版本**：Tomcat 9.0.x（Servlet 4.0/javax）与 10.1/11（Servlet 6.x/jakarta）、Jetty 10/11/12、WebLogic 12.2.1.4/14.1.1；.NET Framework 4.8、.NET 6/8（无 .aspx 运行期）；JDK 17/21
> **最后更新**：2026-12-13
> **覆盖**：容器指纹与 JSP 编译时机、命名空间断层导致的落地失败、执行原语参数语义、表达式层原语窗口、ASPX 编译与内存加载、容器/ETW/进程链检测证据
> **参考**：Tomcat 官方配置文档、Jakarta Servlet 规范、Struts2 与 Spring 的安全公告、.NET ETW provider 文档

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

Java/.NET 容器的判据集中在“版本头 + 报错类名 + 扩展名映射”三处，比 PHP 更容易一次定位。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `X-Powered-By: Servlet/3.1 JSP/2.3 (Tomcat/8.5.83 Java/1.8.0_362)` | Tomcat 8.5 + JDK 8，`javax.servlet` 世代，JSP 2.3 | 按 `javax` 写 import；`Runtime.exec(String)` 无 shell 语义 |
| 同头但显示 `Servlet/6.0 JSP/3.1 (Tomcat/10.1.16 Java/17.0.9)` | Tomcat 10.1 + JDK 17，`jakarta.*` 世代 | 所有 servlet import 必须 `jakarta.servlet.*`，否则编译即失败 |
| 报错 `The import javax.servlet cannot be resolved` | 容器是 Tomcat 10+，源码按旧世代写 | 把 `javax.` 全替换为 `jakarta.`，并检查第三方 jar 是否已迁移 |
| 404 于 `.jsp` 但 `.jspx` 200 | `*.jsp` 的 `JspServlet` 映射被裁剪，`.jspx` 仍走同一 servlet | 直接改扩展名尝试，或改走 `.jspf` 被静态包含 |
| `Server: Jetty(11.0.15)` | Jetty 11 已全面 `jakarta`，且默认不带 JSP 支持 | 若 `.jsp` 返回 404/500，说明未装 `apache-jsp`，转 servlet/表达式面 |
| `Error 404--Not Found` + `From RFC 2068` | WebLogic 默认错误页，说明不是 Tomcat | 关注 `console` 路径与 T3/IIOP 端口，JSP 编译走自有机制 |
| `Server: Microsoft-IIS/10.0` + `X-AspNet-Version: 4.0.30319` | IIS 10 + .NET Framework 4.x，`.aspx` 可用 | `Process.Start` 默认 `UseShellExecute=false`（4.8 中显式设） |
| `X-AspNet-Version` 缺失且 `Server: Kestrel` | ASP.NET Core，`.aspx`/`.ashx` 根本不会被编译 | 放弃 .aspx 路线，转 Razor 运行期编译或反序列化 |
| 响应 500 且含 `org.apache.jasper.JasperException` | JSP 编译期异常，页面把编译日志吐了出来 | 说明 `development=true`，可直接用报错做语法探测 |
| 访问 `/.jsp.java` 或 `work/` 路径返回 200 | 中间产物目录被映射进 docroot（罕见但真实） | 直接读编译产物，绕过源码扫描 |

一个高价值的旁证：Tomcat 的 `X-Powered-By` 头由 `JspServlet` 的 `xpoweredBy` 初始化参数控制（默认 `false`），能在响应里看到它，说明有人显式打开或用了旧配置模板，通常也意味着 `development` 未关。

## 核心知识点

### 容器指纹与 JSP 的编译生命周期

JSP 不是脚本解释执行，而是“首次请求编译成 servlet 类再加载”，这条链决定了所有落地证据的位置。

- 编译时机：`JspServlet` 的 `development` 默认 `true`（Tomcat），每次请求比较 `.jsp` 的 mtime，变化即重编译；生产环境常设 `false`，只有 `compileOnDemand` 首次触发。`checkInterval` 在 `development=false` 时决定后台重编译轮询间隔（默认 300 秒）。
- 编译产物路径：`$CATALINA_BASE/work/Catalina/localhost/<context>/org/apache/jsp/<path>_jsp.java` 与同名 `.class`。中间 `.java` 是纯文本，扫描器一旦能读到 work 目录，等价于拿到源码。
- 编译器：Tomcat 自带 Eclipse JDT 编译器（`lib/ecj-*.jar`），**不需要 JDK**，所以“目标只有 JRE”不构成阻断。检测侧对应的是 JVM 里加载了 `org.eclipse.jdt.internal.compiler.*` 类。
- 类名规则：`index.jsp` → `org.apache.jsp.index_jsp`；带路径的 `a/b.jsp` → `org.apache.jsp.a.b_jsp`。内存马常把恶意类塞进 `org.apache.jsp` 包名伪装。

三个数字要记住：Tomcat 9.0 对应 Servlet 4.0/JSP 2.3，10.0 对应 Servlet 5.0/JSP 3.0，10.1 对应 Servlet 6.0/JSP 3.1；11.0 要求 JDK 17 起。版本对不上时会得到 `Unsupported major.minor version` 而不是语法错误。

### `javax` 与 `jakarta` 的命名空间断层

这是 2020 年之后最常导致“本地能跑、目标 500”的原因，且报错文本具有唯一性。

| 容器版本 | Servlet 规范 | 包名 | JSP 版本 | 典型错误 |
| --- | --- | --- | --- | --- |
| Tomcat 9.0.x | 4.0 | `javax.servlet` | 2.3 | 用 `jakarta` 写 → `package jakarta.servlet does not exist` |
| Tomcat 10.0.x | 5.0 | `jakarta.servlet` | 3.0 | 用 `javax` 写 → `The import javax.servlet cannot be resolved` |
| Tomcat 10.1.x | 6.0 | `jakarta.servlet` | 3.1 | 同上，且 `javax.servlet-api` jar 与容器冲突 |
| Tomcat 11.0.x | 6.1 | `jakarta.servlet` | 4.0 | 需 JDK 17+，旧字节码 `Unsupported major.minor` |

绕过这条断层并不需要“免杀技巧”，只需要判断准确：把 `HttpServletRequest`、`ServletContext`、`Filter`、`HttpSession` 的 import 全部按容器世代改写。真正的坑在第三方库——`commons-fileupload` 1.x 是 `javax`，1.5 起才提供 `jakarta` 变体；混用会在 `ClassNotFoundException: javax.servlet.http.HttpServletRequest` 处炸掉，而这条报错常被误判成“类被裁掉了”。

检测侧的意义在于：编译失败会在容器日志里留下完整源码行号与 import 列表，`catalina.out` 的 `SEVERE` 段落就是攻击者试错的直接记录。

### 执行原语：`Runtime.exec` 与 `ProcessBuilder` 的参数语义

Java 侧最容易被写错的一点：`Runtime.exec(String)` **不经过 shell**，它用 `StringTokenizer` 按空白切分，直接把第一个 token 当可执行文件。

- `exec("id; whoami")` → 尝试执行名为 `id;` 的程序，抛 `IOException: Cannot run program "id;": error=2, No such file or directory`；元字符 `|`、`>`、`$()`、反引号全部无效。
- `exec("cmd /c whoami")` 在 Windows 上可用，因为切分后恰好是 `cmd`、`/c`、`whoami`，而 `cmd` 自己会解释 `/c` 后面的一切。
- 要拿到 shell 语义必须显式走数组形式：`exec(new String[]{"/bin/sh","-c","..."})`，或在 `ProcessBuilder` 里给 `new ProcessBuilder("/bin/sh","-c",cmd)`。`ProcessBuilder` 的列表构造器不做任何切分，参数原样传给 `execve`。
- `redirectErrorStream(true)` 决定 stderr 是否并进 stdout；不设时读 `getInputStream()` 会漏掉错误信息，表现为“命令好像没输出”。
- JDK 17 起 `SecurityManager` 标记为废弃（JEP 411），JDK 18 起运行时 `System.setSecurityManager` 默认抛 `UnsupportedOperationException`，除非加 `-Djava.security.manager=allow`。所以“容器用 SecurityManager 挡住 exec”在现代 JDK 上基本不成立，别把它当成防线。

检测侧：`exec` 最终都落到一次 `execve`（Linux）或 `CreateProcess`（Windows）。Linux 上 `Runtime.exec` 产生的新进程**父进程是 JVM**，命令行里能看到 `/bin/sh -c`；Windows 上 `w3wp.exe` 或 `java.exe` 直接子进程是 `cmd.exe`，这一步在 Sysmon EventID 1 与 4688 里非常显眼。真实攻防里“JVM 进程 fork 出 sh”本身就是高危信号，与 payload 内容无关。

### 表达式层原语：EL 3.0 / OGNL / SpEL 的版本窗口

当写文件被完全封死时，表达式注入是唯一不落地的执行面，但每个引擎的可用语法与版本窗口差别很大。

| 引擎 | 语法入口 | 可用版本窗口 | 当前状态 |
| --- | --- | --- | --- |
| JSP EL 3.0 | `${T(java.lang.Runtime).getRuntime()...}` 静态方法访问 | Servlet 3.1 / Tomcat 8.0+ 起支持 `T()` 静态访问 | 条件可用：EL 默认不禁止静态访问，但 Tomcat 的 `ELResolver` 可被 `javax.el` 实现替换 |
| OGNL（Struts2） | `%{...}`、`Content-Type` 头内的 OGNL | 2.3.32 / 2.5.10.1 之前受 CVE-2017-5638 影响 | 已失效于上述版本之后；新版本需另找入口 |
| SpEL（Spring） | `#{...}`、`T(java.lang.Runtime)` | Spring Cloud Gateway Actuator 3.0.7 / 3.1.1 之前（CVE-2022-22947） | 已失效；`StandardEvaluationContext` 才是根因面 |
| SpEL + 数据绑定 | `class.module.classLoader...` | Spring MVC + JDK 9+ + Tomcat WAR（CVE-2022-22965） | 已失效于 5.3.18 / 5.2.20 |

一个必须说清的边界：EL 表达式注入是否可达，取决于**模板是否把用户输入当表达式求值**，而不是取决于容器版本。JSP 页面上写 `${param.x}` 只是取值，不会二次求值；只有 `ExpressionFactory.createExpression(userInput)` 这类代码才会把输入当 EL 解析。CTF 里看到 `T(` 能用的题，通常前面已经有一个显式的表达式求值点。

### ASPX 的编译期与运行期：`<%@ Page %>`、`Assembly.Load`、ashx

.NET 侧的落地证据比 Java 更集中，因为 IIS 把编译产物写在一个固定目录里。

- `<%@ Page Language="C#" %>` 是运行期编译指令：IIS 收到首次请求时调用 `csc.exe`（.NET Framework）或 Roslyn，产物落在 `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\<app>\<hash>\<hash>\App_Web_*.dll`。这三个 hash 目录是取证锚点。
- `<%@ WebHandler Language="C#" Class="X" %>`（`.ashx`）走 `IHttpHandler`，同样运行期编译，但很多扫描器只匹配 `<%@ Page`，这是它的“盲点”来源；盲点不是免杀，是规则覆盖不足。
- `Assembly.Load(byte[])` 是纯内存加载：字节数组来自请求体或资源，不落盘，因此文件扫描完全看不到。检测只能靠 CLR 的 ETW：provider `Microsoft-Windows-DotNETRuntime`（GUID `e13c0d23-ccbc-4e12-931b-d9cc2eee27e4`）的 Loader 关键字事件会记录程序集加载，`Microsoft-Windows-DotNETRuntimeRundown` 可在事后 dump 已加载模块列表。
- `ProcessStartInfo` 在 .NET Framework 4.8 中 `UseShellExecute` 默认 `true`（可借 `cmd.exe` 解释），在 .NET Core / .NET 5+ 中默认 `false`，必须显式 `FileName` + `Arguments`。这条默认值差异会让同一段代码在两个运行时上表现不同。
- ASP.NET Core 没有 `.aspx` 管线：`Kestrel` 下请求 `.aspx` 只会 404。若看到 `Server: Kestrel`，整条 ASPX 路线作废，转而考虑 Razor 运行期编译（需 `Microsoft.AspNetCore.Mvc.Razor.RuntimeCompilation` 包）或反序列化。

检测侧的三个硬指标：`w3wp.exe` 的子进程出现 `csc.exe`（编译）、`cmd.exe`/`powershell.exe`（执行）、`Temporary ASP.NET Files` 目录的写入事件；IIS 日志 `cs-uri-stem` 出现 `.ashx`/`.asmx` 且 `cs-method=POST`、`sc-status=200`、`time-taken` 偏大。

### 检测侧：容器日志、中间产物与内存马

三类证据分别对应“落盘”“编译”“纯内存”，覆盖顺序应为：文件系统 → 容器 work 目录 → JVM/CLR 运行时。

- Tomcat：`logs/localhost_access_log.YYYY-MM-DD.txt`（默认 `common` 格式，含状态码与字节数）、`logs/catalina.out`（`SEVERE` 含编译错误与堆栈）。`JspServlet` 编译失败会在 `catalina.out` 打印源码上下文。
- 中间产物：`work/Catalina/localhost/<ctx>/org/apache/jsp/**.java` 的 mtime 与 docroot 里 `.jsp` 的 mtime 不一致，说明有人在别的路径写了 JSP 后被包含。
- 内存马：Filter/Servlet/Listener 型通过 `ServletContext.addFilter` 等在运行期注册，磁盘上没有任何文件。检测靠 `jcmd <pid> GC.class_histogram | grep -i -E 'Filter|Listener'`、`jcmd <pid> VM.classloader_stats`，或 attach 后列已注册组件；`arthas` 的 `sc`/`sm` 能直接列出 `javax.servlet.Filter` 的实现类。
- IIS：`C:\inetpub\logs\LogFiles\W3SVC1\u_exYYMMDD.log`（W3C 扩展格式）记录 `cs-uri-stem`、`sc-status`、`cs(User-Agent)`；Sysmon EventID 11 记录 `Temporary ASP.NET Files` 下的文件创建。
- 容器配置变更也是证据：`web.xml` 的 mtime 变化、`conf/server.xml` 新增 `Valve`、`WEB-INF/classes` 下多出的 `.class`。
- JVM 层：`jcmd <pid> VM.system_properties` 可读出 `catalina.base` 与 `java.class.path`；若 `class.path` 里出现 docroot 路径，说明有类被直接从 web 目录加载，而不是从 `WEB-INF/classes`。
- 审计层：`auditctl -w /opt/tomcat/webapps -p wa -k tomcat_deploy` 把写入与属性变更落到 auditd，比读 access log 更早发现落地动作。

顺序上有个容易说反的细节：`work/` 下的 `.java` 与 `.class` 是在 `.jsp` 落地后的**第一次请求**时才生成，所以按 mtime 排序时编译产物晚于源文件；反过来若看到 `.class` 早于 `.jsp`，说明源文件是覆盖写入（保留了原 mtime），这本身就是伪装痕迹。

## 攻击链与解题流程

### Step 1 判定容器世代与扩展名映射
**目的**：确定是 `javax` 还是 `jakarta` 世代、JSP 是否可用、`.aspx` 管线是否存在，避免写完才发现编译不了。

**命令**：

```bash
# 头 + 报错 + 扩展名三路并行，一次拿全
curl -sSI "http://target/" | grep -Ei 'server|x-powered-by|x-aspnet-version'
for e in jsp jspx jspf ashx aspx asmx; do
  printf '%-6s %s\n' "$e" "$(curl -s -o /dev/null -w '%{http_code}' "http://target/index.$e")"
done
```

**失败分支**：全部 404 说明扩展名映射被裁，改探 `/examples/servlets/`（Tomcat 默认示例）或 `/manager/html`；`.aspx` 全 404 且 `Server: Kestrel` 说明是 Core，整条 ASPX 路线放弃；500 且含 `JasperException` 说明能编译，直接进 Step 2。

### Step 2 选执行原语并验证 shell 语义
**目的**：确认目标上的 `exec` 是“直启”还是“过 shell”，以及 JDK 版本是否让 SecurityManager 失效。

**命令**：

```bash
# 从报错判断 JDK；Tomcat 的 JSP 编译错误会带字节码版本信息
curl -sS "http://target/x.jsp" | grep -Eo 'Unsupported major.minor version [0-9]+'
# 本地对照：JDK 17/21 的 SecurityManager 行为
java -version 2>&1 | head -1
java -Djava.security.manager=allow -version 2>&1 | head -1
```

**失败分支**：`No such file or directory` 指向的命令名里带 `;` 或 `|`，说明是 `exec(String)` 直启语义，必须改数组形式；`Unsupported major.minor version 55` 说明目标 JRE 是 11，落地类必须按 11 编译；若 JSP 编译被 `development=false` 卡住，第一次请求返回 500 而第二次成功，说明是懒编译。

### Step 3 选择落地位置与形态
**目的**：在“能写”的前提下，选一个既被执行、又不被扫描器覆盖的位置。

**命令**：

```bash
# 优先写进已部署上下文的可执行目录；其次 WEB-INF/classes（只被类加载器读）
curl -sS -F "file=@a.jsp;filename=a.jsp" "http://target/upload"
# 若无上传点，用已有的写文件原语（日志注入、临时目录）落到 webapps 下
curl -sS "http://target/vuln?path=../../webapps/ROOT/a.jsp&data=..."
```

**失败分支**：上传返回 200 但访问 404，说明落在了 docroot 外或上下文未热部署，等 `autoDeploy` 轮询或直接写 `work/` 下的编译产物路径；返回 403 说明 `WEB-INF` 被保护，改 `META-INF` 或静态目录；写入被截断说明有长度限制，改分片拼接。

### Step 4 触发编译并确认执行
**目的**：区分“文件在”与“类被加载”，这两件事在 JVM 上是分开的。

**命令**：

```bash
# 首次请求触发 Jasper 编译；两次请求对比可判断懒编译
curl -sS -o /dev/null -w 'first=%{http_code}\n' "http://target/a.jsp"
curl -sS -o /dev/null -w 'second=%{http_code}\n' "http://target/a.jsp"
curl -sSI "http://target/a.jsp" | grep -i x-powered-by   # xpoweredBy=true 时会带 JSP 版本
```

**失败分支**：两次都 500 且 `catalina.out` 有 `Unable to compile class for JSP`，按报错行修语法（多半是 import 世代错）；两次都 404 说明文件没落到上下文目录；200 但无输出说明 `out` 被缓冲或异常被吞，改写到响应头/状态码回显。

### Step 5 清痕与检测侧对照
**目的**：确认落盘文件、编译产物、访问日志三处留下了什么，判断是否需要清理以及清理后是否仍可访问。

**命令**：

```bash
# 攻击侧自检：work 目录里的中间 .java 是否还在（它比 .jsp 更早暴露）
ls -l --time-style=+%F_%T "$CATALINA_BASE"/work/Catalina/localhost/*/org/apache/jsp/ 2>/dev/null | tail
# 删除源文件后类仍在内存，直到容器 reload
rm -f webapps/ROOT/a.jsp
curl -sS -o /dev/null -w '%{http_code}\n' "http://target/a.jsp"
```

**失败分支**：删除后仍 200 → 已编译类驻留，容器 reload 前不会消失，取证上等于“源文件已删、后门仍在”；删除后 500 且报 `FileNotFoundException` → 说明每次请求都从源文件读，没有编译缓存，清理是彻底的。

## 常见变体与绕过

1. **`.jspx`/`.jspf` 替代 `.jsp`**：适用于 `*.jsp` 的 servlet 映射被裁而 `*.jspx` 保留；差异是 `.jspx` 是 XML 语法，`<% %>` 脚本块不可用，必须用 `<jsp:scriptlet>` 或 EL。
2. **`WEB-INF/classes` 直接放 `.class`**：适用于有任意写文件但无 JSP 解析时；差异是不经过 Jasper，容器重启即被类加载器读取，扫描器也不扫 `.class` 内容。
3. **`Filter` 型内存马**：适用于已有一个可执行点、需要持久化；差异是完全不落盘，`web.xml` 不改，检测只能靠运行时类列表。
4. **`Agent` 型（`Instrumentation`）**：适用于能改 JVM 启动参数或 attach；差异是需要 `-javaagent` 或 `VirtualMachine.attach`，在容器里通常被 `jdk.attach.allowAttachSelf=false` 与权限挡住。
5. **`ashx` 替代 `aspx`**：适用于 IIS 扫描器只匹配 `<%@ Page`；差异是 `.ashx` 走 `IHttpHandler`，编译产物同样落在 `Temporary ASP.NET Files`。
6. **`Assembly.Load` 纯内存**：适用于 .NET 且文件监控严格；差异是无文件证据，但 CLR ETW 的 Loader 事件与后续 JIT 事件仍可见。
7. **表达式注入不落地**：适用于写权限全封死，且存在 `ExpressionFactory`/OGNL/SpEL 求值点；差异是 payload 在参数里，日志可见但无文件。
8. **`javax`↔`jakarta` 双版本 jar**：适用于不确定目标世代时；差异是必须同时准备两份字节码，落地体积翻倍且容易带错。
9. **JSP 里只放 `include`**：主文件极短，真实逻辑在另一个 `.jspf` 或 `WEB-INF` 下的文件；差异是扫描器按“单文件危险函数密度”打分时会漏，但包含链在访问日志里留下两次请求。
10. **利用容器自带示例/管理端**：`/examples/servlets/servlet/`、`/manager/html` 的默认部署；差异是完全不写文件，但需要默认口令或已部署的 war。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `curl -I` | 取容器版本头，判世代 | `curl -sSI http://t/ \| grep -i powered` |
| `jspc`（Tomcat JspC） | 离线预编译 JSP，验证语法与世代 | `jspc -uriroot webapp -d out -compile` |
| `javap -c -p` | 反编译 `.class`，看真实调用链 | `javap -c -p -cp WEB-INF/classes com.x.Y` |
| `jar tf` | 列 war/jar 内容，找可写的部署点 | `jar tf app.war \| grep -E 'WEB-INF/(classes\|lib)'` |
| `jcmd` | 运行时取证：类直方图、classloader | `jcmd <pid> GC.class_histogram` |
| `jmap` | 堆直方图，找异常类 | `jmap -histo:live <pid> \| head -30` |
| `arthas` | attach 后列已注册 Filter/Servlet | `sc -d *Filter` / `sm -d javax.servlet.Filter` |
| `unzip` | 展开 war 检查 `web.xml` 与 lib | `unzip -o app.war -d app/` |
| `ildasm` | 反汇编 .NET 程序集 | `ildasm /text app.dll` |
| `dnSpy`/`ilspycmd` | 反编译 .NET，定位 `Assembly.Load` | `ilspycmd -o out app.dll` |
| `Sysmon` | 进程链与文件创建事件 | `sysmon -c` 查配置，关注 EventID 1/11 |
| `ffuf` | 扩展名与路径映射枚举 | `ffuf -u http://t/FUZZ -w exts.txt -mc 200,500` |

可复制的取证脚本（本地跑，输入是一个上下文目录，输出“源文件与编译产物不一致”的清单）：

```bash
#!/usr/bin/env bash
# jsp_orphan_check.sh —— 找出 work 目录里存在、docroot 里却不存在的 JSP 编译产物
# 输入：$1 = CATALINA_BASE（默认 /opt/tomcat），$2 = 上下文名（默认 ROOT）
# 输出：每行 "<class 路径> <- <推断的源路径>"，退出码 0=无异常 1=有异常
set -u
BASE="${1:-/opt/tomcat}"
CTX="${2:-ROOT}"
WORK="$BASE/work/Catalina/localhost/$CTX/org/apache/jsp"
DOCROOT="$BASE/webapps/$CTX"
[ -d "$WORK" ] || { echo "no work dir: $WORK"; exit 0; }
found=0
# 遍历编译出的 .class，按 Jasper 的命名规则反推源文件名
while IFS= read -r cls; do
  rel="${cls#"$WORK"/}"
  src="${rel%_jsp.class}.jsp"
  src="${src//./\/}"
  if [ ! -f "$DOCROOT/$src" ]; then
    echo "$rel <- $DOCROOT/$src (missing)"
    found=1
  fi
done < <(find "$WORK" -name '*_jsp.class')
[ "$found" -eq 0 ] && echo "clean: all compiled jsp have source"
exit "$found"
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 在 Tomcat 10 上按 `javax` 写 | 编译报 `The import javax.servlet cannot be resolved` | 看 `X-Powered-By` 里的 `Servlet/6.0`，或 `jar tf lib/servlet-api.jar \| head` 看包名 |
| 以为 `exec("id; whoami")` 能过 shell | `IOException: Cannot run program "id;"` | `java -e` 不可用，改 `new String[]{"/bin/sh","-c","id"}` 后验证 |
| 以为 JDK 17 还能设 SecurityManager | `UnsupportedOperationException`，以为是被拦 | `java -XshowSettings:properties -version 2>&1 \| grep security`，或看 `-Djava.security.manager` 是否在启动参数里 |
| 上传成功但访问 404 | 文件落在 docroot 外或上下文未热部署 | `find $CATALINA_BASE/webapps -name 'a.jsp'`，再等 `autoDeploy` 轮询 |
| 忽略 JSP 懒编译 | 首次 500、二次 200，误判为不稳定 | 连续两次 `curl` 对比状态码与耗时 |
| IIS 上把 `.aspx` 当唯一入口 | Core 环境下全 404 | `curl -sSI \| grep Server`，Kestrel 即作废 |
| 以为删掉 `.jsp` 就干净 | 删除后仍 200 | 删前删后各 `curl` 一次，配合 `jcmd <pid> GC.class_histogram \| grep <类名>` |
| 忽略 `Temporary ASP.NET Files` 的 hash 目录 | 找不到编译产物，误判“没编译” | `dir /s /b "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"` |

## 进阶方向

1. **JSP 编译器的可利用面**：Jasper 把 JSP 转成 Java 源码时对表达式、脚本块的处理存在注入点（历史上有 `JspRuntimeContext` 相关问题），读 `org.apache.jasper.compiler.Generator` 的字符串拼接逻辑。
2. **内存马的注册面与检测**：`ServletContext.addFilter/addServlet` 在规范里的动态注册能力，与 Tomcat 的 `ApplicationFilterChain` 内部结构；对照 `arthas` 的 `sc`/`sm` 输出设计检测规则。
3. **.NET CLR 的 ETW 事件全集**：`Microsoft-Windows-DotNETRuntime` 的 Loader/JIT/Exception 关键字与事件号，配合 `Microsoft-Windows-DotNETRuntimeRundown` 做离线取证。
4. **容器热部署与类加载隔离**：Tomcat 的 `WebappClassLoader` 与 `delegate` 属性决定了 `WEB-INF/classes` 的优先级，读 `conf/catalina.properties` 的 `tomcat.util.scan` 配置。
5. **Jakarta 迁移的第三方库断层**：统计常见库的 `javax`→`jakarta` 版本分界，作为“目标能否跑起来”的快速判据。

## 参考来源

- [Apache Tomcat 10.1 - JSP Configuration（JspServlet 参数）](https://tomcat.apache.org/tomcat-10.1-doc/jspapi.html) （访问于 2026-12-13）
- [Apache Tomcat 10.1 - Class Loader HOW-TO（work 目录与编译）](https://tomcat.apache.org/tomcat-10.1-doc/class-loader-howto.html) （访问于 2026-12-13）
- [Jakarta Servlet Specification 6.0](https://jakarta.ee/specifications/servlet/6.0/) （访问于 2026-12-13）
- [Apache Tomcat 10 Migration Guide（javax → jakarta）](https://tomcat.apache.org/migration-10.html) （访问于 2026-12-13）
- [Apache Struts CVE-2017-5638 安全公告](https://struts.apache.org/announce-2017.html) （访问于 2026-12-13）
- [Spring Framework CVE-2022-22947 公告](https://spring.io/security/cve-2022-22947) （访问于 2026-12-13）
- [JEP 411: Deprecate the Security Manager for Removal](https://openjdk.org/jeps/411) （访问于 2026-12-13）
- [.NET Runtime ETW Provider 文档](https://learn.microsoft.com/en-us/dotnet/framework/performance/clr-etw-providers) （访问于 2026-12-13）
- [ASP.NET Web Forms 运行期编译（Temporary ASP.NET Files）](https://learn.microsoft.com/en-us/aspnet/web-forms/) （访问于 2026-12-13）
