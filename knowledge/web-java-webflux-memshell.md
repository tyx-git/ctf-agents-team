---
title: CTF Web - Java WebFlux/Reactor 内存马
categories: ["web"]
topics:
  - WebFlux 内存马
  - FilteringWebHandler 过滤器链
  - RouterFunction 动态路由
  - Reactor Netty 请求处理
  - Java 无文件驻留
signals:
  - DispatcherHandler.handlerMappings 数量高于启动基线
  - FilteringWebHandler.filters 末尾出现匿名 WebFilter
  - Actuator mappings 中新增无注解函数式路由
  - RouterFunctionMapping 的 route 列表含随机路径
  - 请求未命中 @Controller 却返回业务 JSON
  - heap dump 中 FilteringWebHandler 持有异常过滤器链
  - jcmd GC.class_histogram 出现新增 LambdaForm 条目
load_when: 在 Spring WebFlux 或 Spring Cloud Gateway 站点上发现无文件驻留、路由表与代码不一致、过滤器链被追加，需要定位运行时注册面与堆证据时加载。
---

# CTF Web - Java WebFlux/Reactor 内存马

> **适用版本**：Spring WebFlux 5.0–7.x（Spring Boot 2.0–4.x）、Reactor 3.4–3.8、Reactor Netty 1.0–1.2；纯 Servlet 栈不适用，版本细节以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：运行时向 `FilteringWebHandler.filters` 追加 `WebFilter`、向 `RouterFunctionMapping` 注入 `RouterFunction`、替换 `DispatcherHandler.handlerMappings` 与 `HttpWebHandlerAdapter` 委托链；函数式端点的无注解特征与堆、Actuator、JFR 侧证据。
> **参考**：Spring WebFlux 参考文档、`FilteringWebHandler`/`RouterFunctionMapping` Javadoc、Reactor 参考文档，完整链接见文末。
> **边界**：与 `knowledge/web-springboot-webflux-netty.md` 的分工：该文讲 base-path 错配与 RouterFunction 鉴权盲区（攻击既有端点），本文讲运行时注册新过滤器/路由的驻留面。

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

1. **`DispatcherHandler.handlerMappings` 长度比启动基线多 1–2 项** → 说明运行期往 `HandlerMapping` 列表里插入了对象，优先怀疑 `RouterFunctionMapping` 被追加或整个列表被替换。
2. **`FilteringWebHandler.filters` 尾部出现 `$$Lambda$` 命名的 `WebFilter`，而配置文件里没有对应 bean** → 指向反射改写 `filters` 字段；`getFilters()` 返回只读视图，正常业务不会在运行期变长。
3. **Actuator `/actuator/mappings` 里出现没有 `@Controller` 类名的函数式路由，路径带随机段或特殊 `Accept` 条件** → 指向 `RouterFunction` 注入，函数式端点本来就不产生注解元数据。
4. **请求命中一个路由但 `RequestMappingHandlerMapping` 的映射表里查不到该路径** → 请求被更靠前的 `HandlerMapping` 抢先处理，常见于把自定义 `RouterFunctionMapping` 插到列表头部。
5. **响应体是业务 JSON，但 `ServerWebExchange.getAttributes()` 多出陌生 key，且该 key 在源码中不存在** → 指向自定义 `WebFilter` 在链上写入状态或做隐蔽路由判定。
6. **heap dump 中 `FilteringWebHandler` 的 retained size 明显大于同版本基线，`filters` 数组最后一项是匿名类** → 直接证据；配合 `jmap -histo:live` 看 `java.util.ArrayList` 与 LambdaForm 数量抬升。
7. **`jcmd GC.class_histogram` 出现新增的 `java.lang.invoke.LambdaForm$*` 或 `$$Lambda` 条目，但 `-Xlog:class+load` 没有对应业务类加载** → 说明新增的是运行期生成的 lambda/隐藏类，不是新部署的 jar。
8. **同一路径在重启后 404，运行一段时间后突然 200** → 典型的运行期注册，重启清空内存马；对比重启前后 `handlerMappings` 数量即可确认。
9. **`RouterFunctionMapping` 的 `route` 列表中出现 `RequestPredicates` 组合条件（header/query 组合）** → 攻击者常用非常规 header 值做隐蔽入口，正常业务路由很少这样写。
10. **`HttpWebHandlerAdapter.delegate` 与 Spring 容器里的 `WebHandler` bean 不是同一实例** → 指向整条处理链被替换，属于比单点 filter 注入更重的驻留方式。

> **残留证据/检测点**：`DispatcherHandler.handlerMappings` 的实际长度、`FilteringWebHandler.filters` 的类名与数量、`/actuator/mappings` 的 JSON 条目数，是最低成本的三项运行期对账指标。

## 核心知识点

### WebFlux 请求链与三个可替换对象

WebFlux 的请求入口不是 Servlet 的 `FilterChain`，而是 Reactor Netty 把请求交给 `ReactorHttpHandlerAdapter`，再进入 `HttpWebHandlerAdapter` → `WebHandlerDecorator`（通常是 `ExceptionHandlingWebHandler`、`FilteringWebHandler`）→ `DispatcherHandler`。`DispatcherHandler` 自身不处理业务，它按顺序遍历 `handlerMappings` 找 `HandlerAdapter`，再由 `HandlerResultHandler` 写响应。这条链上有三个高价值替换点：`HttpWebHandlerAdapter.delegate`、`DispatcherHandler.handlerMappings`、`FilteringWebHandler.filters`。

三个点的差别在于「谁能看见」：替换 delegate 等于换掉整个 `WebHandler`，最彻底但最容易在启动日志和 bean 对账中暴露；改 `handlerMappings` 只影响路由解析，原有 controller 照常工作；改 `filters` 只影响过滤链，代价最小、最隐蔽。CTF 里常见的是后两者组合：一个 filter 做入口判定，一个函数式路由做实际执行。

```text
Reactor Netty HttpServer
  └─ ReactorHttpHandlerAdapter
      └─ HttpWebHandlerAdapter (delegate 可替换)
          └─ ExceptionHandlingWebHandler
              └─ FilteringWebHandler (filters 可追加)
                  └─ DispatcherHandler (handlerMappings 可替换)
                      ├─ RequestMappingHandlerMapping
                      └─ RouterFunctionMapping (routerFunction 可注入)
```

### FilteringWebHandler 与 WebFilter 链

`FilteringWebHandler` 在 Spring Framework 5.0 引入，构造器接收 `WebHandler` 与 `List<WebFilter>`，`getFilters()` 返回只读列表，真正的字段是私有 final 的 `filters`。每次请求到来时，`handle(exchange)` 会用当前列表构造 `DefaultWebFilterChain`，依次调用 `filter.filter(exchange, chain)`。因此只要在运行期拿到这个对象并替换字段内容，后续请求就会走新的链，不需要重启，也不需要新类。

顺序决定成败：列表索引 0 是最外层过滤器，先于 Spring Security 的 `SecurityWebFilterChain` 执行；追加到尾部则位于最内层，鉴权已经发生，只能做事后记录。想绕过鉴权应插到头部；想隐藏回显应插到尾部并自行判断路径。`WebFilter` 是函数式接口，用 lambda 实现时类名是 `$$Lambda$...`，堆里只表现为 `FilteringWebHandler` 持有更多元素，静态文件扫描完全看不到。

还需要注意 `FilteringWebHandler` 的过滤器只在 `Mono` 被订阅时执行，且 `chain.filter(exchange)` 返回的 `Mono` 可以延迟、缓存或替换。攻击者若把逻辑放在 `filter` 方法返回的 `Mono.defer` 里，栈上看到的只是 Reactor 的 `FluxSubscribe` 帧，`jstack` 很难直接指到具体业务包；检测时应结合 `ServerWebExchange` 的属性 key 与响应头差异，而不是只看线程栈。

**残留证据/检测点**：`FilteringWebHandler.filters` 的元素个数与每个元素的 `getClass().getName()`；heap dump 中该字段的 `ArrayList` 容量；`DefaultWebFilterChain` 在请求线程栈中的调用位置。

### RouterFunctionMapping 与函数式端点

`RouterFunctionMapping` 实现 `HandlerMapping`，内部持有 `RouterFunction<?>`，通过 `setRouterFunction` 注入；`RouterFunctions.route()` 构建的 route 由 `RequestPredicate` 与 `HandlerFunction` 组成，没有注解、没有 controller 类名，`RequestMappingHandlerMapping` 的映射表里也不会出现。运行时把一个新的 `RouterFunctionMapping` 插到 `DispatcherHandler.handlerMappings` 头部，就能让自定义路径优先命中，而且 `RouterFunctionMapping` 默认 order 与 `RequestMappingHandlerMapping` 相同，谁在前谁先匹配。

函数式端点的另一个特点是「判定条件可以非常规」：`RequestPredicates.headers()`、`queryParam()`、`accept()` 可以组合出只在特定 header 或参数存在时才命中的路由。正常业务几乎不会用这种组合，因此路由表里出现 `Accept: application/x-www-form-urlencoded` 之类的怪条件时值得重点看。`RouterFunctionMapping` 还支持 `setMessageReaders`/`setMessageWriters`，注入者可以完全控制请求体反序列化与响应序列化。

`RouterFunction.toString()` 会递归打印 `RequestPredicate` 与 `HandlerFunction`，是运行时取证的便利入口：把 `DispatcherHandler.handlerMappings` 里的每个 `RouterFunctionMapping` 取出来打印，正常业务的路由树与配置文档应当一一对应，出现无法解释的 `PathPattern` 或 header 条件即可定位。堆里 `RouterFunctionMapping` 自身很小，真正占空间的是 `RouterFunction` 的嵌套 lambda，OQL 查询时要从 mapping 的 `routerFunction` 字段往下追。

### DispatcherHandler.handlerMappings 的顺序博弈

`DispatcherHandler` 的 `handlerMappings` 是 `List<HandlerMapping>`，启动时由 `WebFluxConfigurationSupport` 按 bean 顺序注入。运行期替换这个列表有两种做法：整体替换为一个新 `ArrayList`，或往原列表头部插入自定义 mapping。前者会让原有 mapping 全部丢失，业务立刻 404，容易被发现；后者保留原有 mapping，只让新增项抢在前面，隐蔽性更好。

顺序对 CTF 很关键：如果目标站点有全局鉴权 filter，插到 `handlerMappings` 头部仍然要经过 filter 链；如果鉴权是在 controller 方法上的注解拦截（如 `@PreAuthorize`），函数式端点没有注解，天然绕过方法级鉴权。因此「函数式端点 + 头部 mapping」是常见组合。验证时不要只看 200，还要看响应头是否经过原有全局 filter 添加的安全头。

### Reactor Netty 与 HttpHandler 层

再往下是 Reactor Netty 的 `HttpServer`。WebFlux 通过 `HttpServer.handle(ReactorHttpHandlerAdapter)` 把请求交给 Spring，`HttpServerRoutes` 只在直接用 Reactor Netty 写服务时出现。运行期替换 Netty `ChannelPipeline` 里的 handler，或者在 `HttpServer` 的 `doOnChannelInit` 回调里插 handler，可以做到「Spring 完全不知情」；但 TLS 站点上 pipeline 里还有 `SslHandler`，顺序和事件类型容易出错，代价明显高于改 Spring 层对象。

Netty 层的优势是能在 Spring 的 `WebFilter` 之前拿到原始请求，甚至绕过 `HttpWebHandlerAdapter` 的异常处理；劣势是堆里多出 `ChannelHandler` 实例、`ChannelPipeline` 的 name 列表变化，`jcmd` 与 Netty 的 `InternalLogger` 都可能留下痕迹。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 反射追加 `FilteringWebHandler.filters` | WebFlux 5.0 | 能拿到 `WebHandler` 引用且有反射权限 | 可用；Spring Framework 7.x 字段仍是私有 final，需 `setAccessible` |
| 注入 `RouterFunctionMapping` | WebFlux 5.0 | 能改 `handlerMappings` 或替换 bean | 可用；函数式端点无注解，检测依赖路由表对账 |
| 替换 `DispatcherHandler.handlerMappings` | WebFlux 5.0 | 能拿到 `DispatcherHandler` 实例 | 可用；整体替换易导致业务 404，暴露快 |
| Spring Cloud Gateway 动态路由 | Hoxton 起 | Actuator gateway 端点暴露且有写权限 | 条件可用；默认只读或关闭，需显式开启 |
| Reactor Netty `ChannelPipeline` 插 handler | Reactor Netty 0.9+ | 能拿到 `Channel` 且熟悉 pipeline 顺序 | 条件可用；TLS 下事件顺序难处理 |
| Servlet `Filter` 型内存马 | Servlet 3.0 | 仅 Servlet 栈 | 已失效；WebFlux 没有 `javax.servlet.Filter` 链 |
| `Instrumentation` 动态 attach | JDK 5+ | JDK 21 起 JEP 451 警告，需显式开关 | 条件可用；`-XX:+EnableDynamicAgentLoading` 可压制警告，版本窗口以 JDK 发布说明为准 |

## 攻击链与解题流程

### Step 1：确认站点是 WebFlux 而非 Servlet

**目的**：先判定技术栈，避免把 Servlet 内存马的手法套到 WebFlux 上；同时拿到 Spring Boot 版本与 Actuator 暴露面。

**命令**：

```bash
# 只看响应头与常见指纹，不做任何写入
curl -sS -D - -o /dev/null http://target/actuator/health
curl -sS http://target/actuator/info | head -c 500
curl -sS -D - -o /dev/null http://target/ | grep -iE 'server|x-application-context'
```

**失败分支**：`/actuator/*` 全部 404 或 401，说明 Actuator 未暴露或加了鉴权；改用错误页、`Server` 头、静态资源路径和 `X-Powered-By` 推断。若响应头出现 `Servlet` 容器特征（如 `JSESSIONID`、`X-Application-Context` 以外的 Tomcat 错误页），先回到 Servlet 内存马路线。

### Step 2：建立运行期基线

**目的**：在动手前记录 `handlerMappings` 与 `filters` 的正常数量，后续才能判断「多了什么」。

**命令**：

```bash
# 若能访问 Actuator mappings，保存为基线文件
curl -sS http://target/actuator/mappings -o mappings.baseline.json
python3 - <<'PY'
import json
d = json.load(open('mappings.baseline.json'))
ctxs = d.get('contexts', {})
for name, ctx in ctxs.items():
    print(name, 'mappings=', len(ctx.get('mappings', {})))
PY

# 本机有权限时，直接从 JVM 侧取类直方图基线
jcmd <pid> GC.class_histogram > hist.baseline.txt
grep -E 'FilteringWebHandler|RouterFunctionMapping|LambdaForm' hist.baseline.txt
```

**失败分支**：Actuator 返回 401/403，改用 heap dump 或 `jcmd` 本地基线；没有 shell/attach 权限时只能靠外部行为对账（重启前后路由差异），并接受较高误判率。

### Step 3：拿到可执行原语并定位 `FilteringWebHandler`

**目的**：确认当前进程里存在 `FilteringWebHandler` 实例，并找到可反射修改的 `filters` 字段；这一步只做定位，不落 payload。

**命令**：

```java
// 示意：通过 Spring 上下文取 WebHandler 链，打印过滤器数量与类名
WebHandler handler = ctx.getBean(WebHandler.class);
while (handler instanceof WebHandlerDecorator decorator) {
    System.out.println(decorator.getClass().getName());
    handler = decorator.getDelegate();
}
// 真实利用需要反射读取 FilteringWebHandler.filters 并替换列表
// 字段名与修饰符随版本可能变化，先打印 declaredFields 再决定
```

**失败分支**：`ctx.getBean(WebHandler.class)` 抛 `NoSuchBeanDefinitionException`，说明容器没有暴露该 bean；改从 `HttpWebHandlerAdapter` 或 `DispatcherHandler` 入手，或退回到 Netty pipeline 层。若 `filters` 字段被安全框架包装成不可变集合，替换会抛 `UnsupportedOperationException`，需要新建 `ArrayList` 再整体赋值。

### Step 4：注册函数式路由并验证命中

**目的**：用最小代价验证「运行期新增路由」是否生效，先不接任何执行逻辑，只返回固定标记。

**命令**：

```java
// 示意：构造一个仅回显固定标记的 RouterFunction，挂到 mapping 列表头部
RouterFunction<ServerResponse> probe = RouterFunctions.route()
    .GET("/__probe_7f3a", request -> ServerResponse.ok().bodyValue("probe-ok"))
    .build();
RouterFunctionMapping mapping = new RouterFunctionMapping(probe);
// 将 mapping 插入 DispatcherHandler.handlerMappings 的索引 0
```

```bash
# 触发探测路由，确认优先级高于原有 controller
curl -sS -i http://target/__probe_7f3a
curl -sS -i http://target/actuator/mappings | grep -c '__probe_7f3a'
```

**失败分支**：请求返回 404，说明插入位置不在 `DispatcherHandler` 实际使用的列表上（可能被 `WebFluxConfigurationSupport` 重新排序），或者路由被全局 filter 拦截；先检查响应头是否带全局安全头，再尝试替换整个 `handlerMappings`。若返回 500，检查 `RouterFunctionMapping` 的 `MessageReaders` 是否为空。

### Step 5：驻留验证与痕迹核查

**目的**：确认新增对象在多次请求后仍存在，并从堆、Actuator、日志三侧核对残留证据，避免只验证一次就下结论。

**命令**：

```bash
# 连续请求后看路由是否仍在
for i in 1 2 3; do curl -sS -o /dev/null -w '%{http_code}\n' http://target/__probe_7f3a; done

# 抓 heap dump，后续用 MAT 查 FilteringWebHandler.filters
jcmd <pid> GC.heap_dump /tmp/webflux.hprof
jcmd <pid> GC.class_histogram | grep -E 'FilteringWebHandler|RouterFunctionMapping|LambdaForm' 
```

```python
# 只读：从 jcmd 直方图文本中挑出与 WebFlux 注入相关的条目
import re, sys
pat = re.compile(r'(FilteringWebHandler|RouterFunctionMapping|DispatcherHandler|LambdaForm)')
for line in open(sys.argv[1], encoding='utf-8', errors='ignore'):
    if pat.search(line):
        print(line.rstrip())
```

**失败分支**：heap dump 里找不到 `FilteringWebHandler`，可能是站点跑在 Servlet 栈或用了自定义 `WebHandler` 包装；改查 `HttpWebHandlerAdapter` 的 `delegate` 链。若 `jcmd` 附加被拒绝（容器无权限、JDK 21 动态 attach 限制），改用 `-XX:+HeapDumpOnOutOfMemoryError` 的既有 dump 或容器侧 `jattach`。

## 常见变体与绕过

1. **只改 `FilteringWebHandler.filters`**：最小改动，适合已有执行入口、只需要一个隐蔽判定点的场景；缺点是过滤器链长度变化会被 Actuator 或堆对账发现。
2. **只注入 `RouterFunctionMapping`**：不碰过滤器，业务请求完全正常，只有特定 header/query 组合才命中；适合长期驻留，缺点是路由表多一项。
3. **同时改 `filters` 与 `handlerMappings`**：filter 做入口识别，mapping 做实际处理；两处都改会放大堆特征，建议只保留一个长期项。
4. **替换 `HttpWebHandlerAdapter.delegate`**：把整个 `WebHandler` 换成自定义实现，原有 filter/mapping 全部失效；最彻底也最容易导致业务异常，通常只用于短时操作。
5. **Spring Cloud Gateway 的 `RouteDefinitionLocator` 动态路由**：通过 Actuator 的 gateway 端点写入 route，落到 `RouteDefinition` 缓存；需要端点暴露且可写，属于「配置面」而非纯反射面。
6. **`RouterFunctions.route().nest()` 嵌套路由**：把恶意路径挂在正常业务前缀下，路径看起来像业务子路由；检测时要看 route 树而不是只看顶层路径。
7. **用 `RequestPredicates.headers()` 做触发条件**：只有带特定 `X-Request-Id`/`Accept` 的请求才命中，普通扫描器拿不到 200；缺点是触发条件会留在 route 的 `toString()` 里。
8. **Netty `ChannelPipeline` 插 handler**：绕过整个 Spring 链，在 TLS 解密后第一时间处理请求；需要精确处理 `HttpRequest`/`HttpContent` 的引用计数，容易造成内存泄漏。
9. **替换 `WebFilter` 为 `Ordered` 实现并指定 order**：不插列表也能借助 Spring 的排序机制排到前面；需要能注册 bean 或改 `WebFilter` 列表的排序结果。
10. **利用 `WebSession`/`ServerWebExchange` 属性做状态**：不新增路由，只把指令藏在 session 属性里，由已有业务端点触发；隐蔽性最高，但需要先控制一个业务端点。

## 工具与脚本模板

| 工具/模板 | 用途 | 读写属性 | 关键点 |
| --- | --- | --- | --- |
| `curl` | 探测 Actuator、路由与响应头 | 只读（GET） | 先 `-D -` 看头，再决定是否深入 |
| `jcmd GC.class_histogram` | 看 `FilteringWebHandler`/LambdaForm 计数 | 只读 | 需要与 pid 同用户或 attach 权限 |
| `jcmd GC.heap_dump` | 导出堆供 MAT 分析 | 写文件 | 大堆会暂停应用，CTF 环境先评估 |
| Eclipse MAT | OQL 查 `FilteringWebHandler.filters` | 只读 | 用 `SELECT * FROM org.springframework.web.server.handler.FilteringWebHandler` |
| `jmap -histo:live` | 快速类直方图 | 只读 | 会触发一次 Full GC，谨慎 |
| `arthas` `sc`/`vmtool` | 查类、取实例 | 只读/可写 | `vmtool --action getInstances` 可按类名取对象 |
| Actuator `/actuator/mappings` | 路由表对账 | 只读 | 需要 `management.endpoints.web.exposure.include` |
| Actuator `/actuator/gateway/routes` | Spring Cloud Gateway 路由 | 只读 | 只对 Gateway 生效 |
| `jstack` | 看请求线程栈里的 filter 调用 | 只读 | 采样多次，避免只看一帧 |
| JFR | 记录类加载与执行采样 | 只读/可写 | `jcmd JFR.start` 会产生记录文件 |
| `spring-boot-actuator` 的 `beans` 端点 | 看 `WebHandler` bean 关系 | 只读 | 可能暴露大量内部 bean |
| 下方 Python 脚本 | 从直方图文本筛 WebFlux 相关类 | 只读 | 适合批量对比重启前后 |

```python
#!/usr/bin/env python3
# 只读脚本：读取 jcmd GC.class_histogram 的文本输出，筛出 WebFlux 驻留相关类。
# 用法：python3 webflux_hist.py hist.txt
import re
import sys

PATTERN = re.compile(
    r"(FilteringWebHandler|RouterFunctionMapping|DispatcherHandler|"
    r"HttpWebHandlerAdapter|LambdaForm\$|DefaultWebFilterChain)"
)

def main(path: str) -> int:
    hits = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if PATTERN.search(line):
                hits.append(line.rstrip())
    if not hits:
        print("未发现 WebFlux 相关条目；确认目标不是 Servlet 栈或直方图不完整")
        return 1
    print(f"命中 {len(hits)} 条：")
    for line in hits:
        print("  " + line)
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
```

**残留证据/检测点**：`/actuator/mappings` 中新增的函数式路由条目、heap 中 `FilteringWebHandler.filters` 的容量变化、Netty 工作线程栈里多出的 `RouterFunction` 调用帧，三者任意两项同时出现即可确认运行期路由注入。

## 易错点与验证

| 现象 | 常见误判 | 验证方法 | 结论 |
| --- | --- | --- | --- |
| Actuator mappings 比代码多一条 | 认为是框架自动生成 | 对比重启前后同一端点的 JSON，条目数与路径是否稳定 | 稳定多出才是注入；临时多出可能是动态注册的合法路由 |
| `filters` 数量变多 | 直接判定内存马 | 打印每个 filter 的类名与 bean 名，核对 `@Order` | 业务新增 filter 也会变多，必须结合类名与部署记录 |
| 请求 200 但路径查不到 | 认为路由不存在 | 用 `RouterFunctionMapping` 的 `toString()` 或 Actuator 路由表核对 | 可能是函数式端点，不是传统 controller |
| heap dump 里没有 `FilteringWebHandler` | 认为没有注入 | 查 `HttpWebHandlerAdapter.delegate` 链与 Netty pipeline | 可能被自定义 `WebHandler` 包装或走 Netty 层 |
| `jcmd` attach 失败 | 认为进程有问题 | 检查 JDK 版本、`/proc/sys/kernel/yama/ptrace_scope`、容器权限 | JDK 21 起动态 attach 有警告，不等于不可用 |
| Lambda 类名大量出现 | 当成恶意特征 | 与基线对比数量，看是否集中在请求路径 | 框架自身也生成 lambda，必须做差分 |
| 重启后路由消失 | 认为漏洞修好了 | 看是否只是内存马被清除，磁盘与配置是否仍有入口 | 重启清除是内存马特征，不等于入口修复 |
| 响应头缺少安全头 | 认为绕过了全局 filter | 对比正常业务请求的响应头集合 | 可能是路由优先级导致 filter 未执行，也可能是 filter 本身被替换 |

## 进阶方向

1. **Spring Cloud Gateway 的 `RouteDefinition` 持久化面**：研究 Actuator 写接口、配置中心刷新与本地缓存的三角关系，判断动态路由能否在重启后存活。
2. **Spring Framework 7 的 `WebHandler` 装饰链变化**：新版本对 `WebFilter` 排序与 `HttpWebHandlerAdapter` 的构造方式有调整，需按版本重新核对字段。
3. **Reactor 上下文与 `Hooks.onOperatorDebug`**：开启调试模式后，`Mono` 栈会带上装配点，可作为检测隐藏 filter 的辅助证据，也可被攻击者用来判断是否被调试。
4. **Netty `ChannelPipeline` 的引用计数与内存泄漏**：自定义 handler 若未正确 `release`，会在 `ByteBuf` 泄漏检测里留下记录，是防守方少见的强证据。
5. **虚拟线程与 WebFlux 混合部署**：Spring Boot 4 时代部分应用同时引入虚拟线程与 Reactor，线程栈形态变化会影响 `jstack` 判读。
6. **RASP 对 `FilteringWebHandler` 字段改写的可见性**：不同 RASP 对反射 `setAccessible` 的拦截粒度不同，可作为下一步对抗与检测的分界。

## 参考来源

1. [Spring WebFlux 参考文档](https://docs.spring.io/spring-framework/reference/web/webflux.html)（访问于 2026-12-14）
2. [FilteringWebHandler Javadoc](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/server/handler/FilteringWebHandler.html)（访问于 2026-12-14）
3. [RouterFunctionMapping Javadoc](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/reactive/function/server/RouterFunctionMapping.html)（访问于 2026-12-14）
4. [DispatcherHandler Javadoc](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/reactive/DispatcherHandler.html)（访问于 2026-12-14）
5. [Reactor Core 参考文档](https://projectreactor.io/docs/core/release/reference/)（访问于 2026-12-14）
6. [Spring Boot Actuator 端点文档](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)（访问于 2026-12-14）
7. [Baeldung: Spring WebFlux Filters](https://www.baeldung.com/spring-webflux-filters)（访问于 2026-12-14）
