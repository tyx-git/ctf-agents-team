---
title: CTF Web - Java WebSocket Endpoint 内存马
categories: ["web"]
topics:
  - Jakarta/javax WebSocket 端点注册模型
  - ServerContainer.addEndpoint 运行期注册
  - ServerEndpointConfig.Configurator 与实例工厂
  - WsServerContainer 堆取证与握手流量识别
signals:
  - 握手请求返回 101 但该路径不在 web.xml 或 Servlet 注册表中
  - WsServerContainer 的 endpoint 配置映射出现业务代码未声明的路径
  - 同一路径的 Sec-WebSocket-Protocol 响应随请求变化
  - Tomcat 线程栈中频繁出现 WsFrameServer 且无对应前端连接
  - Session.getUserProperties() 中存在业务代码未写入的处理器对象
  - jcmd 类直方图中 WsServerContainer 或自定义 Endpoint 实例异常偏多
  - 反向代理日志里 Upgrade 请求体长度与正常聊天流量不符
  - 应用重启后端点消失、仅内存驻留
load_when: 当目标为 Tomcat/Jetty/Undertow 上的 Java WebSocket 应用，且已取得任意代码执行或可调用容器 API，需要判断能否用 Endpoint 注册面做无文件驻留时加载。
---

# CTF Web - Java WebSocket Endpoint 内存马
> **适用版本**：Jakarta WebSocket 2.0–2.2（Tomcat 10.1/11、Jetty 11/12、Undertow 2.x）；javax.websocket 1.1（Tomcat 9）为遗留分支；以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：`@ServerEndpoint`/`Endpoint` 两种端点形态、`ServerContainer.addEndpoint` 运行期注册、`Configurator` 实例工厂、`Session.getUserProperties()` 处理器挂载，以及 `jcmd`/堆转储取证。
> **参考**：RFC 6455、Jakarta WebSocket 规范、Tomcat WebSocket How-To、Spring WebSocket 文档、OWASP WebSocket 安全备忘（详见文末）。
> **边界**：与 `knowledge/web-java-memory-shell.md` 的分工：该文覆盖 Filter/Servlet/Listener/Interceptor 四类经典内存马，本文只讲 WebSocket 端点这一条独立注册链，不重复 servlet 容器机制。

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

- 看到某路径 `curl` 返回 `101 Switching Protocols`，但 `web.xml`、`ServletRegistration`、Spring 的 `RequestMappingHandlerMapping` 里都找不到它 → 指向运行期注册的 WebSocket 端点，这是最直接的残留证据/检测点。
- 看到 `WsServerContainer` 的 path→config 映射里出现业务未声明的路径 → 指向 `addEndpoint` 被调用，需要对照启动时的端点清单。
- 看到同一路径在不同请求下返回不同的 `Sec-WebSocket-Protocol` → 指向自定义 `Configurator` 或子协议分发逻辑，可能是按协议名选处理器。
- 看到 Tomcat 线程栈里 `WsFrameServer` 长期占用线程而前端没有对应连接 → 指向端点被用作隐蔽命令通道，属于行为侧检测点。
- 看到 `Session.getUserProperties()` 里存在业务代码从未写入的 `Runnable`/`Handler` 对象 → 指向把执行逻辑挂在会话属性上，而不是端点类字段。
- 看到 `jcmd <pid> GC.class_histogram` 中自定义 `Endpoint` 子类或 `ServerEndpointConfig` 实例数远大于并发连接数 → 指向端点实例被缓存或按连接复制异常。
- 看到反向代理日志中 `Upgrade: websocket` 的请求体远大于正常聊天帧、且方向单一 → 指向把命令与结果塞进 WebSocket 帧。
- 看到应用重启后异常端点消失、进程 uptime 与容器一致 → 先排除落盘型 webshell，再确认是否为纯内存注册。
- 看到 `Server: Apache-Coyote/1.1` 或 Tomcat 错误页，同时 `javax.websocket` 类加载失败 → 指向命名空间不匹配，需先判定 Tomcat 9 还是 10+。

## 核心知识点

### WebSocket 握手与容器升级链

WebSocket 复用一个 HTTP/1.1 请求完成升级：客户端发 `GET`，带 `Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Key`（16 字节随机数的 base64）与 `Sec-WebSocket-Version: 13`；服务端校验后返回 `101`，并用 `base64(sha1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` 作为 `Sec-WebSocket-Accept`。

容器侧，Tomcat 的 `WsFilter` 拦截请求，从 `ServletContext` 取出 `ServerContainer`，再按请求路径查端点配置，交给 `UpgradeUtil.doUpgrade` 完成协议切换。关键点是：端点查找发生在请求期，而不是启动期编译进 Servlet 映射，所以「运行期往容器里加一个 path→endpoint 配置」就能立刻多出一个可握手的入口。

### ServerContainer 与 addEndpoint

`jakarta.websocket.server.ServerContainer` 是规范公开接口，`addEndpoint(ServerEndpointConfig)` 与 `addEndpoint(Class<?>)` 都是公开方法。Tomcat 的 `WsServerContainer` 实现会在内部注册 path→config 映射并维护会话集合；Jetty 的 `ServerContainer`、Undertow 的 `ServerWebSocketContainer` 也提供对应方法。

这是 Java 内存马里少见的「官方 API 就允许运行期扩容」的面：不需要反射改私有字段，不需要重启，端点注册后下一次握手即可用。代价是它只存在于当前 `ServletContext`，容器 reload/应用重启即清空；且 `addEndpoint` 对重复 path 抛 `DeploymentException`，所以路径要先探测。

### 两种端点形态与实例生命周期

POJO 形态用 `@ServerEndpoint("/path")` 标注，容器为每个连接创建一个端点实例（默认），生命周期回调是 `@OnOpen`/`@OnMessage`/`@OnClose`/`@OnError`。编程式形态继承 `Endpoint`，通过 `ServerEndpointConfig.Builder.create(Class, path)` 构造配置，可指定 `Configurator` 控制实例创建、握手前修改响应头、校验 Origin。

实例生命周期决定了「状态放哪」：放端点字段只对单连接可见；放 `Session.getUserProperties()` 可跨同一会话的多次消息；放静态字段或单例 Bean 才能跨连接。内存马通常把真正的执行器放静态持有或容器属性里，端点只做协议适配。

### Configurator 的三条可劫持路径

`ServerEndpointConfig.Configurator` 有三个可覆写点：`getEndpointInstance(Class)` 决定每次连接拿到哪个实例，`modifyHandshake(...)` 可在握手响应里加头或改子协议，`checkOrigin(...)` 决定是否放行跨域。自定义 Configurator 一旦注册，就等于拿到了「连接建立前」的执行时机。

在 CTF 里这条链常被用来做两件事：一是返回一个带参构造的端点实例，把依赖注入进去；二是无条件放行 Origin，绕过浏览器侧的同源限制。注意 `modifyHandshake` 发生在 101 响应写出前，改错头会直接导致握手失败。

### 会话属性与子协议分发

`Session.getUserProperties()` 返回每个会话可写的 `Map<String, Object>`，规范允许应用存放任意对象。把处理器对象放进去，端点收到文本帧时按属性查表分发，可以让端点类本身保持「干净」——静态扫描只看到 `onMessage` 里一次 `get` 和一次 `invoke`，看不到具体逻辑。

会话属性里的处理器对象是最难静态发现、也最值得优先核对的残留证据/检测点。子协议（`Sec-WebSocket-Protocol`）是另一个分发维度：客户端可在握手时声明多个协议名，服务端选一个回写。自定义 Configurator 或端点里按协议名选择处理器，能把同一条路径拆成多条逻辑通道，也方便把探测流量和真实流量分开。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `@ServerEndpoint` + `ServerEndpointExporter` | Spring 4.0+/Boot 1.x+ | 内嵌容器，Bean 在启动时注册 | 可用（启动期，非内存） |
| `ServerContainer.addEndpoint` | Jakarta WebSocket 1.0+ | 能拿到 `ServerContainer` 且 path 不冲突 | 可用（真正的运行期注册） |
| `Configurator.getEndpointInstance` | Jakarta WebSocket 1.0+ | 自定义 Configurator 被采用 | 可用（需先能注册配置） |
| `Session.getUserProperties()` 挂处理器 | Jakarta WebSocket 1.0+ | 已有端点且能执行代码 | 可用（逻辑隐藏，不新增端点） |
| Tomcat 9 `javax.websocket` 分支 | Servlet 3.1/Tomcat 8–9 | 类与容器命名空间一致 | 条件可用（Tomcat 9 维护尾期，逐步被 jakarta 取代） |
| Tomcat 10.1/11 `jakarta.websocket` | Jakarta EE 9/10 | Java 11/17+ | 可用（当前主线） |
| 外部 Tomcat 下 `ServerEndpointExporter` | Spring Boot 2.x+ | 仅内嵌容器适用 | 已失效（外部 Tomcat 下不生效，误用会启动失败） |

## 攻击链与解题流程

### Step 1 探测握手面与容器类型

**目的**：确认目标是否暴露 WebSocket、用的哪个容器与命名空间，缩小端点注册的可行路径。

**命令**：

```bash
# RFC 6455 示例 key，仅用于探测握手，不构成攻击载荷
KEY='dGhlIHNhbXBsZSBub25jZQ=='
for p in /ws /websocket /chat /socket /api/ws; do
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H "Sec-WebSocket-Key: $KEY" \
    "http://target$p")
  echo "$p -> $code"
done
curl -sS -D - http://target/ -o /dev/null | grep -iE 'server|x-powered-by'
```

**失败分支**：全部返回 404 时，先看前端 JS 里的 `new WebSocket(` 字面量与代理配置；返回 400 说明路径存在但握手头不合法；返回 502/504 说明反向代理没放行 `Upgrade`，需要换直连端口或换协议头。

### Step 2 判定命名空间与注册 API 可用性

**目的**：确认是 `javax.websocket` 还是 `jakarta.websocket`，并找到 `ServerContainer` 的获取方式。

**命令**：

```bash
# 有命令执行时：看已加载的 websocket 包名与容器版本
jcmd <pid> VM.system_properties | grep -iE 'catalina.base|java.version|server'
jcmd <pid> GC.class_histogram | grep -iE 'WsServerContainer|ServerWebSocketContainer|ServerContainer' | head
jar tf /path/to/app.war | grep -iE 'websocket|WsServerContainer' | head
```

**失败分支**：若 `jcmd` 无法 attach（容器内无工具或用户不一致），改用 `/proc/<pid>/maps` 找 `tomcat-embed-websocket*.jar`；若只看到 `javax.websocket`，后续代码必须按 Tomcat 9 的命名空间编译，否则 `NoClassDefFoundError`。

### Step 3 运行期注册探测端点

**目的**：用规范公开 API 注册一个只回显固定文本的端点，验证「不重启即可新增握手入口」。

**命令**：

```java
// ProbeEndpoint.java：只回显固定文本，便于确认注册成功
import jakarta.websocket.*;
import jakarta.websocket.server.ServerEndpoint;

@ServerEndpoint("/probe-ws")
public class ProbeEndpoint {
    @OnMessage
    public String onMessage(String msg) {
        return "probe:" + msg.length();
    }
}
```

```java
// 注册：从 ServletContext 取 ServerContainer（Tomcat 10+ 的属性名）
import jakarta.websocket.server.ServerContainer;
import jakarta.websocket.server.ServerEndpointConfig;
import jakarta.servlet.ServletContext;

ServletContext ctx = request.getServletContext();
ServerContainer sc = (ServerContainer) ctx.getAttribute(ServerContainer.class.getName());
if (sc == null) throw new IllegalStateException("no websocket container");
sc.addEndpoint(ServerEndpointConfig.Builder.create(ProbeEndpoint.class, "/probe-ws").build());
```

**失败分支**：抛 `DeploymentException: duplicate path` 说明该路径已被占用，换一个随机路径；`getAttribute` 返回 null 说明当前 `ServletContext` 不是 WebSocket 容器（或属性名按 javax 版本取值）；`ClassNotFoundException` 说明命名空间不匹配。

### Step 4 握手验证与帧交互

**目的**：确认 101 响应、`Sec-WebSocket-Accept` 正确，并能完成一次文本帧往返。

**命令**：

```python
#!/usr/bin/env python3
# ws_probe.py：最小握手 + 单帧发送，只验证连通性
import base64, hashlib, os, socket, struct

def handshake(host, port, path):
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(req.encode())
    head = s.recv(4096).decode("latin-1")
    assert "101" in head.split("\r\n")[0], head
    payload = b"ping"
    masked = bytes(b ^ 0x5A for b in payload)  # 客户端帧必须掩码
    s.sendall(bytes([0x81, 0x80 | len(payload)]) + b"\x5a\x5a\x5a\x5a" + masked)
    print(s.recv(4096))
    s.close()

handshake("127.0.0.1", 8080, "/probe-ws")
```

**失败分支**：101 后立刻断开，检查服务端是否要求子协议或 Origin；`Sec-WebSocket-Accept` 不匹配说明中间有代理改写了 key；客户端帧未掩码会被以 1002 关闭，这是 RFC 6455 §5.3 的硬性要求。

### Step 5 残留核对与取证

**目的**：从容器配置、类直方图、线程栈三处确认端点仍在且非启动期注册。

**命令**：

```bash
# 端点配置与会话：类直方图里看 WsServerContainer 及自定义 Endpoint
jcmd <pid> GC.class_histogram | grep -iE 'Endpoint|WsServerContainer|ServerEndpointConfig'
# 线程栈：确认 WsFrameServer 的读线程存在
jcmd <pid> Thread.print | grep -iE 'WsFrameServer|websocket' | head
# 连接侧：确认握手连接的对端与数量
ss -tnp | grep ':8080' | head
```

**失败分支**：若类直方图看不到自定义 Endpoint，可能是类被卸载或端点实例已回收，改用 `jcmd <pid> VM.class_hierarchy` 查加载器；若线程栈无 `WsFrameServer`，说明连接已断，但配置映射仍可能存在，需抓堆转储按 `ServerEndpointConfig` 追引用。配置映射与类直方图的差值是最直接的残留证据/检测点。

## 常见变体与绕过

1. **`@ServerEndpoint` POJO 变体**：注解式端点，容器为每连接创建实例；注册后立即生效，适合快速验证。
2. **`Endpoint` 子类变体**：继承 `Endpoint` 并实现 `onOpen`/`onMessage`，用 `ServerEndpointConfig.Builder` 构造；可绕过只扫描注解的静态检测。
3. **`Configurator.getEndpointInstance` 变体**：自定义 Configurator 返回带依赖的实例，把执行器注入端点；注册配置时一并生效。
4. **`modifyHandshake` 变体**：握手响应中追加自定义头或改写子协议，用于标记通道或绕过前端校验。
5. **`checkOrigin` 放行变体**：无条件返回 true，绕过浏览器同源限制；常与子协议分发组合。
6. **`Session.getUserProperties()` 变体**：端点只做帧解析，处理器对象放会话属性，静态扫描看不到具体逻辑。
7. **子协议分发变体**：按 `Sec-WebSocket-Protocol` 选择处理器，同路径多通道，探测流量与真实流量分离。
8. **Spring `ServerEndpointExporter` 变体**：仅内嵌容器可用，启动时扫描 `@ServerEndpoint` Bean；属于启动期注册，重启即失效。
9. **Jetty `ServerContainer.addEndpoint` 变体**：Jetty 11/12 的 JSR-356 实现同样公开 `addEndpoint`，API 形态与 Tomcat 接近。
10. **Undertow `ServerWebSocketContainer.addEndpoint` 变体**：WildFly/Undertow 栈的对应入口，需注意类名与包名差异。
11. **外部 Tomcat + `WsSci` 变体**：通过 `ServletContainerInitializer` 在部署时注册，需落盘 `META-INF/services`，不是纯内存。
12. **帧分片/续帧变体**：把逻辑拆到多个 continuation 帧里，规避按单帧文本匹配的检测；解析侧仍需按 RFC 6455 重组。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| `curl` | 握手探测 | `-H 'Upgrade: websocket'`、`-H 'Connection: Upgrade'` |
| `websocat` | 命令行 WebSocket 客户端 | `websocat ws://host/path`，支持子协议 |
| `wscat` | Node 侧调试 | `wscat -c ws://host/path` |
| Python `socket` | 自定义握手/帧 | 控制掩码与分片，适合非常规路径 |
| `jcmd` | 运行时诊断 | `GC.class_histogram`、`Thread.print`、`VM.system_properties` |
| `jmap` | 堆转储 | `-dump:live,format=b,file=/tmp/h.hprof <pid>` |
| `jstack` | 线程快照 | 看 `WsFrameServer` 读线程 |
| `arthas` | 在线诊断/热替换 | `watch`、`jad`、`redefine`（需授权） |
| `CFR`/`JD-GUI` | 反编译 | 核对端点类与 Configurator |
| Burp Suite | WebSocket 历史 | 查看握手与帧序列 |
| `ss`/`lsof` | 连接与端口 | 确认 101 连接的对端 |
| `grep`/`strings` | 堆转储字符串筛查 | 找端点路径与类名 |

只读脚本：批量探测候选路径的握手状态，不发送任何业务帧。

```python
#!/usr/bin/env python3
# ws_path_scan.py：只读握手探测，输出状态码与 Server 头
import base64, os, socket, sys

PATHS = ["/ws", "/websocket", "/chat", "/socket", "/api/ws", "/probe-ws"]

def probe(host, port, path):
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
    try:
        s = socket.create_connection((host, port), timeout=4)
        s.sendall(req.encode())
        head = s.recv(2048).decode("latin-1", "ignore")
        s.close()
        first = head.split("\r\n")[0]
        server = next((l for l in head.split("\r\n") if l.lower().startswith("server:")), "")
        return f"{path:14} {first:30} {server}"
    except OSError as exc:
        return f"{path:14} ERROR {exc}"

if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    for p in PATHS:
        print(probe(host, port, p))
```

## 易错点与验证

| 误区 | 实际行为 | 验证方法 |
| --- | --- | --- |
| `javax` 代码可直接跑在 Tomcat 10+ | 容器只提供 `jakarta.websocket` | 启动日志 `NoClassDefFoundError: javax/websocket` |
| `addEndpoint` 可重复注册同一路径 | 抛 `DeploymentException: duplicate path` | 连续注册两次观察异常 |
| `ServerContainer` 属性名固定 | javax/jakarta 两个属性名不同 | `ctx.getAttribute` 返回 null 即命名空间错 |
| 端点实例是单例 | 默认每连接一个新实例 | 在字段里计数，跨连接不共享 |
| 注册后永久存在 | 仅当前 `ServletContext` 生命周期 | 重启或 reload 后端点消失 |
| 外部 Tomcat 也用 `ServerEndpointExporter` | 该 Bean 只面向内嵌容器 | 启动报容器已初始化相关错误 |
| 客户端帧可以不掩码 | RFC 6455 要求客户端掩码 | 服务端以 1002 关闭连接 |
| 代理默认放行 Upgrade | 多数反代需显式配置 | 直连 101、经代理 502 即此因 |

## 进阶方向

- **`WsFilter` 与 `UpgradeUtil` 源码**：读 Tomcat 的升级链，能解释「为什么端点注册在请求期生效」以及路径匹配的优先级。
- **`Configurator` 与容器生命周期**：研究 `ServletContextListener` 与 `WsSci` 的初始化顺序，判断端点注册在什么时机会被覆盖。
- **跨容器差异**：Tomcat、Jetty、Undertow 的 `ServerContainer` 实现对 path 规范化、通配路径、子协议的处理不同，值得建对照表。
- **帧层检测**：基于 RFC 6455 的分片、掩码、控制帧规则做流量基线，比按关键字匹配更能发现隐蔽通道。
- **堆取证自动化**：用 `jcmd` + OQL 或 MAT 的 `ServerEndpointConfig` 查询，把「端点清单」从运行时导出，与部署描述符做差集。

## 参考来源

- [RFC 6455 - The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455)（访问于 2026-12-14）
- [Jakarta WebSocket 2.1 Specification](https://jakarta.ee/specifications/websocket/2.1/)（访问于 2026-12-14）
- [Apache Tomcat WebSocket How-To](https://tomcat.apache.org/tomcat-10.1-doc/web-socket-howto.html)（访问于 2026-12-14）
- [Spring Framework WebSocket Support](https://docs.spring.io/spring-framework/reference/web/websocket/server.html)（访问于 2026-12-14）
- [MDN WebSockets API](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API)（访问于 2026-12-14）
- [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)（访问于 2026-12-14）
- [PortSwigger WebSocket Attacks](https://portswigger.net/web-security/websockets)（访问于 2026-12-14）
- [reajason/memshellparty](https://github.com/reajason/memshellparty)（访问于 2026-12-14）
