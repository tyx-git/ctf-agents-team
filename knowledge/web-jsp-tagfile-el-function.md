---
title: CTF Web - JSP 标签文件与 EL 函数
categories: ["web"]
topics:
  - JSP 标签文件 .tag/.tagx 的按需编译
  - TLD 自定义 EL 函数注册
  - Jasper 编译产物与 work 目录取证
  - WEB-INF 受保护目录的写入面
signals:
  - WEB-INF/tags 下出现 mtime 聚类的 .tag/.tagx，且内容含 <% 或 <jsp:scriptlet>
  - WEB-INF/tlds/*.tld 的 <function-class> 指向 WEB-INF/classes 内非依赖 jar 的类
  - work/Catalina/localhost/<app>/org/apache/jsp/tag/web/ 新增 .java/.class 且无对应 .tag 源
  - localhost.log 出现 Unable to compile class for JSP 且报错行号指向 tag 文件
  - 响应中出现仅由自定义 EL 函数产生的输出（如 ${f:...} 被求值）
  - jcmd GC.class_histogram 出现 org.apache.jsp.tag.web.* 类
  - 应用启动后 WEB-INF 目录 mtime 变化但部署包哈希未变
  - 请求 .tag 路径返回 404 但包含它的页面行为异常
load_when: 当目标为 Tomcat/Jasper 的 JSP 应用、上传或写入面可触及 WEB-INF，且需要判断标签文件或 TLD 函数能否作为非 .jsp 落地件时加载。
---

# CTF Web - JSP 标签文件与 EL 函数
> **适用版本**：JSP 2.0–2.3 / Jakarta Pages 3.0–3.1；Tomcat 7–9（javax）与 Tomcat 10.1–11（jakarta）；以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：`.tag`/`.tagx` 标签文件的按需编译链、`WEB-INF/tlds/*.tld` 的 `<function>` 注册、Jasper 生成的 Java/class 产物，以及两条路径的写入面与残留证据。
> **参考**：Jakarta Pages/Tags/EL 规范、Tomcat Jasper How-To、OWASP EL 注入条目（详见文末）。
> **边界**：与 `knowledge/web-webshell-jsp-aspx-av-bypass.md` 的分工：该文讲 JSP 脚本片段与表达式原语的内容层绕过，本文讲标签文件/TLD 这条「非 .jsp 扩展名」的编译与注册面。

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

- 看到 `WEB-INF/tags/` 下出现 **新建的 `.tag`/`.tagx`**，且与部署包里的文件列表对不上 → 指向运行期向受保护目录写入标签文件，优先核对 mtime 聚类与文件属主。
- 看到 `*.tld` 中出现 `<function-class>` 且值为 `WEB-INF/classes` 下的自研类，而不是 `META-INF` 依赖里的库类 → 指向自定义 EL 函数注册，函数体即执行原语。
- 看到 `work/Catalina/localhost/<app>/org/apache/jsp/tag/web/` 下新增 `.java`/`.class`，但同一路径没有可读的 `.tag` 源 → 指向「源已删、编译产物仍在」的清理不彻底，是典型残留证据/检测点。
- 看到 `localhost.<date>.log` 出现 `Unable to compile class for JSP`，堆栈行号指向 `*.tag` 第 N 行 → 指向标签文件语法或类路径错误，说明编译链已被触发过。
- 看到页面输出 `${f:upper('abc')}` 被求值为 `ABC` 而非原样字符串 → 指向该前缀的 EL 函数已注册，可替换为任意同签名静态方法。
- 看到 `jcmd <pid> GC.class_histogram` 出现 `org.apache.jsp.tag.web.*` 条目，而应用源码中并无 tag 文件 → 指向内存中仍加载着已删除的标签处理类。
- 看到 `WEB-INF/`、`WEB-INF/tags/`、`WEB-INF/tlds/` 的目录 mtime 晚于 WAR 部署时间，且 `jar tf` 清单没有新增条目 → 指向容器运行期写盘，而非重新部署。
- 看到 `GET /WEB-INF/tags/x.tag` 返回 404/403，但引用该 tagdir 的业务页面出现异常回显 → 指向 tag 被当编译单元而非静态资源处理，直接访问必然不可见。
- 看到 `web.xml` 的 `<jsp-config><taglib>` 中出现 `taglib-location` 指向非常规路径（如 `/WEB-INF/../tags`）→ 指向绕过固定目录约定的映射面。
- 看到响应头 `Server: Apache-Coyote/1.1` 或错误页含 `org.apache.jasper`，同时 `X-Powered-By` 缺失 → 先按 Tomcat + Jasper 处理，再决定是 tag 面还是 TLD 面。

## 核心知识点

### 标签文件的编译单元：从 .tag 到 SimpleTagSupport

`WEB-INF/tags` 是 JSP 规范的 tagdir 约定目录：`<%@ taglib prefix="x" tagdir="/WEB-INF/tags" %>` 声明后，`<x:probe/>` 会按文件名映射到 `probe.tag`。容器（Tomcat 的 Jasper）在首次引用时把 `.tag` 编译为一个继承 `javax.servlet.jsp.tagext.SimpleTagSupport`（Jakarta 为 `jakarta.servlet.jsp.tagext.SimpleTagSupport`）的类，类名形如 `org.apache.jsp.tag.web.probe_tag`，然后走 `doTag()` 执行。

关键点在于「首次引用触发编译」：文件写完不会自动执行，必须有 JSP 页面通过 tagdir 或 TLD 的 `<tag-file>` 引用它。编译发生在请求线程内，失败会以 500 返回并把错误写进容器日志。`.tagx` 是同一机制下的 XML 语法变体，脚本片段必须写成 `<jsp:scriptlet>`，因此按 `<%` 做内容匹配的规则会漏。

标签文件支持 `<%@ attribute %>`、`<%@ variable %>`、`<jsp:doBody/>` 等指令，隐式对象只有 `request`、`response`、`session`、`application`、`config`、`out`、`pageContext`，没有 `page`。这意味着它可以独立完成请求上下文读取与输出，不依赖宿主 JSP 的脚本变量。

### TLD 与 EL 函数：静态方法的反射桥

`WEB-INF/tlds/*.tld` 里的 `<function>` 元素由三个字段决定行为：`<name>` 是 EL 中 `${prefix:name(...)}` 的调用名，`<function-class>` 是提供静态方法的全限定类名，`<function-signature>` 是「返回类型 方法名(参数类型列表)」的全限定签名。容器在首次解析 TLD 时把 `Method` 对象缓存进 `FunctionMapper`，EL 求值时反射调用。

因此注册面本身就是一条「把任意 public static 方法暴露成表达式函数」的桥。函数签名必须逐字匹配，`String upper(String)` 这种简写会直接抛 `NoSuchMethodException` 或 `PropertyNotFoundException`；参数类型、返回类型都要写 `java.lang.String` 这类全限定名。函数类必须可被 WebappClassLoader 加载，放在 `WEB-INF/classes` 下最省事。

TLD 的发现时机是另一个关键：Tomcat 在应用启动时由 `TldScanner` 扫描 `WEB-INF`、`WEB-INF/lib/*.jar` 的 `META-INF` 以及容器级 TLD，扫描结果缓存。运行期新增 `.tld` 通常不会立即生效，需要 context reload 或重启；这也是这条路径最主要的时间代价。

### 两条注册路径的生效条件与代价

| 路径 | 落地位置 | 生效触发 | 主要代价 |
| --- | --- | --- | --- |
| tagdir 标签文件 | `WEB-INF/tags/*.tag` | 被 JSP 首次引用时编译 | 必须存在引用点，编译失败即 500 |
| TLD `<tag-file>` | 任意 `taglib-location` | TLD 扫描 + 首次引用 | 需要改 TLD 且通常需要 reload |
| TLD `<function>` | `WEB-INF/tlds/*.tld` + 函数类 | TLD 扫描后 EL 求值 | 需要现有 EL 求值点或可控表达式 |
| TLD 打包进 jar | `WEB-INF/lib/*.jar` 的 `META-INF` | 容器扫描 jar 内 TLD | 新增 jar 可能触发 reloadable 重载 |
| `web.xml` 显式映射 | `<jsp-config><taglib>` | 应用启动解析 web.xml | 需要写 web.xml，动作最大 |

选择顺序上，TLD `<function>` 最适合「只有一个 EL 注入点」的场景，因为不需要新增 JSP；tagdir 标签文件适合「已有模板 include 链」的场景，因为不需要重启。两者共同的硬前提都是能写进 `WEB-INF`，而 `WEB-INF` 的写入口通常来自上传重命名、ZIP 解压路径穿越、日志写文件或备份恢复功能。

### Jasper 的产物布局与时间线

Jasper 默认把编译产物放在 `work/Catalina/localhost/<context>/` 下：JSP 生成 `org/apache/jsp/*.java`，标签文件生成 `org/apache/jsp/tag/web/*.java`，类文件与源文件同目录（`keepGenerated` 默认开启时保留 `.java`）。这是最直接的残留证据/检测点：源码目录没有 `.tag`，work 目录却有 `*_tag.java`，说明文件被删但类已编译。

时间线要对三处：`WEB-INF/tags` 文件的 mtime、work 下生成 `.java` 的 mtime、`localhost.log` 里首次编译记录的时间。三者通常落在同一分钟级窗口内；若 tag 文件 mtime 晚于生成类，说明是覆盖写而非首次编译，属于二次投放。

另一个细节是 context 路径编码：`work/Catalina/localhost/ROOT/` 对应根应用，`work/Catalina/localhost/app##1.0/` 对应带版本号的 context。清点时要按 `server.xml` 或 `META-INF/context.xml` 的 `docBase` 反推，否则会在错误的 work 子目录里找产物。

### 写入面：WEB-INF 为何仍是可达目标

`WEB-INF` 对 HTTP 客户端不可直接访问，但对「应用自身的文件写功能」完全可见。常见触达方式包括：上传接口把原始文件名拼进保存路径、解压功能未校验 ZIP entry 的 `../`、模板/主题导入允许指定相对路径、日志组件可配置输出文件、以及备份还原把归档直接展开到 docBase。

判断写入面是否真的可用的最小验证是「写一个无害文件再读回」：例如让上传功能把 `probe.txt` 写到 `WEB-INF/tags/`，再用任意文件读取或报错信息确认存在性。不要用 `.jsp` 做第一步验证，因为多数上传策略恰恰只拦 `.jsp`，而 `.tag` 往往不在黑名单里——这正是本卡的核心不对称。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| tagdir 标签文件 | JSP 2.0（Servlet 2.4） | Jasper 编译 + JSP 引用点 | 可用（条件可用，取决于写入面） |
| `.tagx` XML 语法 | JSP 2.0 | 同上，脚本用 `<jsp:scriptlet>` | 条件可用 |
| TLD `<function>` | JSP 2.0 / EL 2.2 | TLD 扫描 + EL 求值点 | 条件可用，需 reload |
| TLD 打包进 jar | Servlet 3.0+ | 容器扫描 `META-INF/*.tld` | 条件可用，新增 jar 可能触发重载 |
| `web.xml` taglib 映射 | JSP 1.2+ | 可写 web.xml + 重启 | 已弱化，动作大且易被配置比对发现 |
| EL 3.0 静态方法/ Lambda | EL 3.0 / Servlet 3.1+ | 容器实现支持，无需 TLD | 条件可用，受 `isELIgnored` 与实现差异限制 |

所有条目都以版本窗口为准：Tomcat 10 起命名空间从 `javax.*` 切到 `jakarta.*`，为 Tomcat 9 编译的 tag 处理类在 Tomcat 10 上会因 `NoClassDefFoundError` 直接编译失败，这不是「免杀失效」而是命名空间断层。

## 攻击链与解题流程

### Step 1 指纹与版本定位

**目的**：确认容器是 Tomcat + Jasper、JSP 版本与命名空间，决定后续用 `.tag` 还是 `.tld`。

**命令**：

```bash
# 看默认错误页与响应头，确认 Coyote/Jasper 与 JSP 版本线索
curl -sS -D - http://target/ -o /dev/null | sed -n '1,20p'
curl -sS http://target/__not_exist__.jsp | grep -iE 'tomcat|jasper|exception|jsp' | head -n 20
```

**失败分支**：若错误页被统一 404 吞掉，改用静态资源 404 的 body 指纹、`/WEB-INF/web.xml` 的 403 文案、或 `Server` 头与 `X-Powered-By` 组合判断；若确认是 Jetty/Undertow 的 JSP 实现，先查其 tag 支持情况再继续。

### Step 2 确认 WEB-INF 写入面

**目的**：找到一个能把任意内容落到 `WEB-INF/tags/` 或 `WEB-INF/tlds/` 的写入口，并确认文件名可控。

**命令**：

```bash
# 无害探针：只写文本，不写可执行内容，用于确认路径穿越与扩展名策略
printf 'probe' > probe.txt
curl -sS -F 'file=@probe.txt;filename=../../WEB-INF/tags/probe.txt' http://target/upload
curl -sS http://target/download?file=../../WEB-INF/tags/probe.txt
```

**失败分支**：若 `../` 被规范化，尝试双重编码 `%2e%2e%2f`、反斜杠 `..\\`、或先写同目录再借重命名接口；若上传只允许图片，改用 ZIP 解压入口构造 entry 名；若完全没有写面，这条链不成立，转 JSP 注入或反序列化。

### Step 3 落地注册件与函数类

**目的**：放入一个无害的验证用函数类与 TLD，先证明「注册 → 求值」链路通，再替换函数体。

**命令**：

```bash
# 编译一个只做字符串转换的类，验证类路径与签名，不包含任何执行逻辑
mkdir -p /tmp/classes/com/example/util
cat > /tmp/StrUtil.java <<'EOF'
package com.example.util;
public final class StrUtil {
    public static String upper(String s) { return s == null ? null : s.toUpperCase(); }
}
EOF
javac -d /tmp/classes /tmp/StrUtil.java && jar cf probe-fn.jar -C /tmp/classes .
```

```xml
<!-- WEB-INF/tlds/probe.tld：只注册无害函数，用于确认 TLD 扫描与 EL 求值 -->
<taglib xmlns="https://jakarta.ee/xml/ns/jakartaee" version="3.0">
  <tlib-version>1.0</tlib-version>
  <short-name>f</short-name>
  <uri>http://example.local/f</uri>
  <function>
    <name>upper</name>
    <function-class>com.example.util.StrUtil</function-class>
    <function-signature>java.lang.String upper(java.lang.String)</function-signature>
  </function>
</taglib>
```

**失败分支**：若类加载报 `ClassNotFoundException`，核对包路径与 `WEB-INF/classes` 目录层级；若 TLD 解析报 `SAXParseException`，核对命名空间版本（Tomcat 9 用 `http://xmlns.jcp.org/xml/ns/javaee`，Tomcat 10+ 用 `https://jakarta.ee/xml/ns/jakartaee`）与 `version` 属性。

### Step 4 触发扫描与编译

**目的**：让容器重新扫描 TLD 或首次编译 tag 文件；前者通常要 reload，后者只需一次引用请求。

**命令**：

```bash
# 触发 tag 首次编译：请求一个使用 tagdir 的页面（路径按实际业务替换）
curl -sS -b 'JSESSIONID=<sid>' 'http://target/console/render?tpl=probe'
# 触发 TLD 重新扫描：通过应用自带的重载/重启入口，或等待容器 reload
curl -sS -X POST -b 'JSESSIONID=<sid>' 'http://target/admin/reload'
```

```jsp
<%-- WEB-INF/tags/probe.tag：只输出时间与属性值，用于确认编译链 --%>
<%@ tag pageEncoding="UTF-8" %>
<%@ attribute name="msg" required="true" %>
<div class="probe"><%= new java.util.Date() %>: ${msg}</div>
```

**失败分支**：若请求返回 500 且日志报 `Unable to compile class for JSP`，按报错行修语法；若 TLD 未生效，检查是否被 `web.xml` 的 `metadata-complete="true"` 或 `jsp-config` 显式列表挡住，必要时改为写 `WEB-INF/lib` 内的 jar。

### Step 5 验证、清理与残留核对

**目的**：确认执行链可用，并在清理后核对 work 目录、类加载与日志三处残留。

**命令**：

```bash
# 验证 EL 函数已注册：应返回 ABC；若原样回显说明未注册
curl -sS 'http://target/search?q=%24%7Bf%3Aupper%28%27abc%27%29%7D'
# 核对已加载的标签处理类
jcmd <pid> GC.class_histogram | grep -E 'org\.apache\.jsp\.tag' | head
# 盘点编译产物与源文件是否成对
find "$CATALINA_HOME/work/Catalina/localhost" -name '*_tag.java' -newermt '2026-12-14 00:00' -print
```

**失败分支**：若 EL 原样回显，先确认 `${...}` 求值本身未被 `isELIgnored` 关闭；若类已加载但调用报 `PropertyNotFoundException`，重新核对 `<name>` 与签名；清理后若 work 目录仍有 `*_tag.java`，说明只删了源文件，属于残留证据/检测点未清。

## 常见变体与绕过

1. **`.tagx` XML 语法变体**：同一 tagdir 机制，脚本片段写成 `<jsp:scriptlet>`，属性用 `<jsp:attribute>`；按 `<%` 匹配的内容规则会漏，代价是 XML 转义更啰嗦。
2. **TLD 放进依赖 jar**：把 `probe.tld` 与函数类打进 `WEB-INF/lib/probe.jar` 的 `META-INF/`，容器扫描 jar 内 TLD；`reloadable=true` 时新增 jar 可能自动 reload，反而省掉手动重启。
3. **`web.xml` 显式 taglib 映射**：`<taglib><taglib-uri>/f</taglib-uri><taglib-location>/WEB-INF/tlds/probe.tld</taglib-location></taglib>`，适合 TLD 不在默认扫描目录的场景，但要改 web.xml。
4. **`<tag-file>` 注册**：在 TLD 中用 `<tag-file><name>probe</name><path>/WEB-INF/tags/probe.tag</path></tag-file>`，把 tag 文件放到非 tagdir 路径，绕开「只查 `WEB-INF/tags`」的目录规则。
5. **拆分投放**：`.tag` 只保留 `<%@ include file="probe.inc" %>`，执行内容藏在 `.inc`；单文件扫描只看到 include 指令，代价是多一个文件要落。
6. **大小写与后缀变体**：Windows 文件系统大小写不敏感，`Probe.TAG` 在部分路径解析下仍被当作 `probe.tag`；Linux 下则依赖容器是否按精确后缀匹配，需实测，以版本窗口为准。
7. **编码变体**：`pageEncoding="UTF-16"` 或带 BOM 的 UTF-8 让按字节匹配的规则失效，Jasper 仍按声明解码；代价是文件体积翻倍、易被编码检测发现。
8. **EL 3.0 免 TLD 路径**：若容器支持 EL 3.0 的静态方法引用或 Lambda，可直接在表达式里构造调用，不必注册 TLD；受 `isELIgnored`、容器实现与安全策略限制。
9. **Spring Boot 可执行 jar**：tag 文件放在 `META-INF/resources/WEB-INF/tags/`，内嵌 Tomcat 的 docBase 指向该资源根时可见；需要应用以 jar 方式打包并启用 JSP 支持。
10. **`taglib-location` 路径穿越**：`/WEB-INF/../tags/probe.tld` 之类写法在部分解析器上仍被规范化到目标目录，用于绕过「只允许 `/WEB-INF/tlds/`」的配置检查。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| `curl` | 指纹、触发编译、验证 EL | `-D -` 看头，`-b` 带会话，`--path-as-is` 保留 `../` |
| `ffuf` | 探测 tag 引用点与上传入口 | `-e .jsp,.tag,.tagx`，`-mc all` 看 403/404 差异 |
| `jar` | 查看/构造 WAR、jar 内 TLD | `jar tf app.war`、`jar cf probe.jar -C classes .` |
| `unzip` | 检查 `META-INF/*.tld` 与目录布局 | `unzip -l`、`unzip -p app.war WEB-INF/web.xml` |
| `javac`/`javap` | 编译验证类、核对签名 | `javap -p -c com.example.util.StrUtil` |
| `xmllint` | 校验 TLD/web.xml 结构 | `xmllint --noout --schema` 或 `--format` |
| `grep -R` | 扫 `<function-class>` 与 `tagdir` | `grep -RIn --include='*.tld' '<function-class>'` |
| `jcmd` | 类直方图、堆转储 | `GC.class_histogram`、`GC.heap_dump /tmp/h.hprof` |
| `arthas` | 运行时类与实例检索 | `sc -d *Tag*`、`vmtool --action getInstances` |
| `MAT`/`jhat` | 堆内 TLD/FunctionMapper 分析 | 按 `ClassLoader` 过滤 webapp 类加载器 |
| `find -newermt` | mtime 聚类 | `-newermt '2026-12-14 00:00' -printf '%TY-%Tm-%Td %TH:%TM %p\n'` |
| `inotifywait` | 监控 WEB-INF 写入 | `-m -r -e create,modify,moved_to WEB-INF` |

只读审计脚本：扫描一个已解包的 webapp 目录，列出 tag 文件、TLD 函数与 work 目录里的编译产物，只读不写。

```python
#!/usr/bin/env python3
# tag_audit.py：只读清点 JSP tag/TLD 注册面与编译残留，不做任何修改
import os
import re
import sys
import xml.etree.ElementTree as ET

def walk(root, suffixes):
    for base, _, files in os.walk(root):
        for name in files:
            if name.lower().endswith(suffixes):
                yield os.path.join(base, name)

def main(webapp):
    web_inf = os.path.join(webapp, "WEB-INF")
    print("[tags]")
    for p in walk(os.path.join(web_inf, "tags"), (".tag", ".tagx")):
        print(f"  {p}  mtime={os.path.getmtime(p):.0f}")
    print("[tld functions]")
    for p in walk(os.path.join(web_inf, "tlds"), (".tld",)):
        try:
            tree = ET.parse(p)
        except ET.ParseError as exc:
            print(f"  {p}  parse-error={exc}")
            continue
        for fn in tree.iter():
            if fn.tag.endswith("function"):
                name = cls = sig = ""
                for child in fn:
                    tag = child.tag.split("}")[-1]
                    if tag == "name":
                        name = (child.text or "").strip()
                    elif tag == "function-class":
                        cls = (child.text or "").strip()
                    elif tag == "function-signature":
                        sig = (child.text or "").strip()
                print(f"  {p}  {name} -> {cls} :: {sig}")
    print("[generated tag classes]")
    work = os.path.join(webapp, "work")
    pattern = re.compile(r".*_tag\.(java|class)$")
    for p in walk(work, (".java", ".class")):
        if pattern.match(p):
            print(f"  {p}")
    print("[hint] 对比部署包清单：work 有产物而源目录无 .tag 即为残留")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
```

## 易错点与验证

| 误区 | 实际行为 | 验证方法 |
| --- | --- | --- |
| 写入 `.tag` 就会执行 | 必须被 JSP 以 tagdir/TLD 引用并首次编译才执行 | 请求引用页面看是否 500；直接访问 `.tag` 必 404 |
| 运行期新增 TLD 立即生效 | `TldScanner` 结果有缓存，通常需 reload/重启 | `curl` 调函数，未生效则触发 reload 再试 |
| `function-signature` 可写简写 | 必须全限定返回类型与参数类型 | 用 `javap` 对照，报错即签名不匹配 |
| `.tagx` 里可写 `<%` | XML 语法要求 `<jsp:scriptlet>` | 编译日志报 `SAXParseException` 即语法错 |
| tag 文件可用 `page` 隐式对象 | 只有 request/response/session/application/config/out/pageContext | 编译报 `page cannot be resolved` |
| `development=false` 后改 tag 不重编译 | 首次仍编译，之后不检查源变化 | 观察 work 产物 mtime 是否随源更新 |
| `WEB-INF` 一定不可写 | 应用自身写功能可触达，HTTP 直读才被禁 | 无害文本探针写入后用读取接口确认 |
| 类名与包路径可不一致 | 必须与目录层级一致，否则 `NoClassDefFoundError` | `jar tf` 对照 `WEB-INF/classes` 路径 |

## 进阶方向

- **Jakarta 命名空间迁移**：Tomcat 10+ 的 `jakarta.*` 与 Tomcat 9 的 `javax.*` 不能混用，研究 `jakarta-transformer` 的字节码改写边界，可解释大量「老 tag 在 新容器上失效」的现场。
- **EL 3.0 免 TLD 调用**：静态方法引用、Lambda、`MethodExpression` 的容器实现差异，决定了「没有 TLD 写权限」时还能不能走表达式层。
- **容器实现差异**：Jetty 的 apache-jsp、Undertow 的 jastow 对 tagdir/TLD 的扫描时机不同，同一份落地件在不同容器上的生效条件要分别实测。
- **类加载取证**：用 JFR 的 `jdk.ClassLoad` 事件或 `-Xlog:class+load` 复现「tag 类何时被加载」，比只看 work 目录更接近真实时间线。
- **依赖树伪装**：把 TLD 与函数类藏进与业务同名的 vendor jar，配合伪造的依赖清单，可把「新增 TLD」变成「依赖版本升级」的叙事，检测需对 jar 哈希与 `META-INF` 做完整性对账。

## 参考来源

- [Jakarta Pages 3.1 Specification](https://jakarta.ee/specifications/pages/3.1/)（访问于 2026-12-14）
- [Jakarta Tags 3.0 Specification](https://jakarta.ee/specifications/tags/3.0/)（访问于 2026-12-14）
- [Jakarta Expression Language 5.0](https://jakarta.ee/specifications/expression-language/5.0/)（访问于 2026-12-14）
- [Apache Tomcat 9 - Jasper How-To](https://tomcat.apache.org/tomcat-9.0-doc/jasper-howto.html)（访问于 2026-12-14）
- [Apache Tomcat 10.1 - Jasper How-To](https://tomcat.apache.org/tomcat-10.1-doc/jasper-howto.html)（访问于 2026-12-14）
- [OWASP - Expression Language Injection](https://owasp.org/www-community/vulnerabilities/Expression_Language_Injection)（访问于 2026-12-14）
- [Apache Tomcat Source Repository](https://github.com/apache/tomcat)（访问于 2026-12-14）
- [Apache Tomcat 9 - The Context Container](https://tomcat.apache.org/tomcat-9.0-doc/config/context.html)（访问于 2026-12-14）
