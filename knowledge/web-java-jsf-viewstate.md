---
title: "CTF Web - JavaServer Faces ViewState 攻击面"
categories: ["web"]
topics:
  - "JSF 生命周期与 ViewState 编码"
  - "Mojarra/MyFaces 反序列化"
  - "client vs server 状态保存"
  - "视图参数与 EL 注入"
signals:
  - "表单里含 javax.faces.ViewState 隐藏域"
  - "URL 带 .jsf/.xhtml 且响应含 JSF 资源路径"
  - "报错提到 Mojarra、MyFaces 或 com.sun.faces"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - JavaServer Faces ViewState 攻击面

> **适用版本**：Mojarra 2.0–2.3（`com.sun.faces`）、MyFaces 2.0–2.3（`org.apache.myfaces`）、JSF 1.2 遗留实现
> **最后更新**：2026-12-10
> **覆盖**：六阶段生命周期、client 与 server 状态保存、编码与分片、反序列化入口、视图参数与 EL 求值、加密与 MAC 限制
> **参考**：Jakarta Faces 规范、Mojarra 实现文档、MyFaces 实现文档、OWASP Deserialization Cheat Sheet、ysoserial 项目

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

先做四条判读，任何一条命中都值得继续往下走：

- 响应体里出现 `name="javax.faces.ViewState"` 的隐藏域，说明组件树正在客户端与服务端之间往返。
- URL 以 `.jsf`、`.xhtml`、`.faces` 结尾，且页面引用了 `/javax.faces.resource/` 下的脚本或样式，说明 FacesServlet 已挂载。
- 500 页面栈里出现 `com.sun.faces`（Mojarra）或 `org.apache.myfaces`（MyFaces），实现名直接决定可利用面。
- 报错里出现 `ViewExpiredException`、`Could not restore view`、`Unable to restore ViewState`，说明状态恢复路径确实被走到过。

然后按信号逐个确认：

- **隐藏域 `javax.faces.ViewState`**：看到它说明会话状态正在往返，下一步把值先 URL 解码再 base64 解码，看前两个字节。
- **URL 带 `.jsf`/`.xhtml` 且响应含 JSF 资源路径**：看到它说明 FacesServlet 前缀映射生效，下一步试探 view id 是否固定、能否直接 GET 任意视图。
- **报错提到 Mojarra、MyFaces 或 com.sun.faces**：看到它说明能确定实现与大致版本区间，下一步查该版本 client 状态是否加密、是否带 MAC。

Triage 的结论只允许三种：可反序列化（client 状态且未加密）、只能打 EL 与视图参数（client 状态加密或 server 状态）、完全不可打（有 MAC 且拿不到密钥）。先定性再动手，能省掉一大半无效尝试。

| 判据 | 结论 | 下一步 |
| --- | --- | --- |
| 隐藏域解码后 `1f 8b` 且能 gunzip | client + gzip，多半未加密 | ysoserial 选链直接打 |
| 解码后 `ac ed 00 05` | client + 裸序列化流 | 同上，甚至不用解压 |
| 解码后无魔数、长度是 16 的倍数 | client + AES 或 MAC | 找密钥，否则转 EL 注入 |
| 解码后是短随机串（< 64 字节） | server 模式，只有 view id | view id 枚举与越权 |
| 改一位后抛 `ViewExpiredException` | server 模式 | 同上，不要死磕序列化 |
| 参数里 `#{7*7}` 回显 `49` | EL 注入成立 | 先打表达式注入，成本最低 |

## 核心知识点

### 1. 生命周期与状态保存

- JSF 的请求处理固定为六个阶段：Restore View → Apply Request Values → Process Validations → Update Model Values → Invoke Application → Render Response。
- Restore View 阶段按请求里的 view id 找到或重建 `UIViewRoot`，这棵组件树就是所谓"视图状态"。
- 无状态 HTTP 下，组件树必须在每次请求后保存、下次请求前恢复，保存位置由 `javax.faces.STATE_SAVING_METHOD` 决定。
- `server`（默认）：隐藏域里只放一个不透明 id，组件树留在 `HttpSession` 的 view map 里，值长度通常几十字节。
- `client`：整个组件树被序列化后塞进隐藏域，服务端不保存任何东西，值长度动辄上千字节。
- client 模式的动机是省内存、支持浏览器后退与多标签页，代价是把"可被篡改的字节流"交给了客户端。
- `server` 模式下攻击面转移到 view id 猜解：知道 id 就能复用别人的视图状态，做越权与 CSRF。
- 两种模式的隐藏域名字完全一样，都叫 `javax.faces.ViewState`，只能靠长度与解码结果区分。
- 状态恢复失败会抛 `ViewExpiredException`，容器通常回 500 或重定向到错误页，这也是最可靠的判据。
- 该参数可在 `web.xml` 的 `context-param` 里配置，也能被 `WEB-INF/faces-config.xml` 与环境变量覆盖。
- 视图状态里保存的是 `UIViewRoot` 及其全部子组件、事件监听器、校验器与局部值，所以体积和页面复杂度成正比。
- 每个会话允许保留的视图数量有限，超出后旧视图被回收，这正是"多标签页返回后报视图过期"的根源。
- 部分部署会用 `javax.faces.PARTIAL_STATE_SAVING` 只保存"改过的"组件，恢复时按模板重建，这会改变你构造 payload 的最小结构。
- 恢复阶段一旦决定接受客户端字节流，后续几个阶段的输入都建立在这棵树上，所以篡改点必须落在恢复之前。
- `FULL_STATE_SAVING` 与 `PARTIAL_STATE_SAVING` 的取舍决定序列化体的完整度，前者更大更易利用，后者需要补齐模板组件。
- 状态里还包含 `f:ajax` 注册的 `AjaxBehavior`、转换器与校验器实例，这些对象同样参与反序列化。
- `ViewHandler.restoreView` 是唯一入口，实现类名（`StateHelper` 或 `ClientSideStateHelper`）直接决定载荷结构。
- 视图作用域的 `UIViewRoot` 在会话里按 view id 索引，id 冲突时会覆盖，这也是状态投毒的理论基础。

### 2. ViewState 编码格式

- Mojarra 的 client 状态默认是 `base64(gzip(java 序列化))`，解码后先见 `1F 8B`，再解压才是序列化流。
- `rO0AB` 是 `AC ED 00 05`（Java 序列化魔数）的 base64 前缀，出现在隐藏域开头就说明几乎没做额外封装。
- 隐藏域在 HTML 里还会被 URL 编码一次，`+`、`/`、`=` 会变形，解码顺序必须是先 URL 解码再 base64 解码。
- MyFaces 用 `javax.faces.ViewState` 加 `_` 前缀与后缀区分分片，并维护一份 view map 记录分片顺序。
- 状态超过阈值时实现会把一个字段切成多个同名隐藏域，重放时必须按顺序拼回，缺一片就解压失败。
- Mojarra 的分片与超时行为由 `com.sun.faces.numberOfLogicalViews`、`com.sun.faces.clientStateTimeout` 一类参数间接影响。
- 一个快速的头部判读顺序：先 URL 解码，再 base64 解码，最后只看前 8 个字节决定后续动作。
- 前两字节 `1f 8b` 是 gzip 压缩的序列化流，继续 gunzip 后应再看到 `aced`。
- 前两字节 `ac ed` 说明没有 gzip 层，可以直接当 Java 序列化流处理。
- 既不是 gzip 也不是序列化魔数、长度又是 16 的整数倍时，大概率是 AES 密文。
- 长度小于 64 字节且内容高熵，基本都是 server 模式的 view id，不要再试图解压。
- 判断 client 还是 server 还有一招：把值改一个字节后重放，报 `ViewExpiredException` 的是 server，报解压或反序列化异常的是 client。
- 分片状态下只改最后一片常被放过，因为部分实现对首片做了长度与签名校验，对后续分片只做拼接。
- base64 的填充符 `=` 在 HTML 里会变成 `%3D`，手工粘贴时漏解一层就会得到"数据损坏"的假象。
- 有些部署用 URL-safe base64（`-` 与 `_` 替换 `+` 与 `/`），直接交给标准解码器会报 `binascii.Error`。
- 隐藏域 value 里出现 `\r\n` 折行时，服务端通常先做空白清理，所以换行不是数据损坏。
- 判断压缩层的顺序不能反：先 base64 再看 gzip，先 gzip 只会得到一段无意义的二进制。

### 3. client 状态的反序列化

- client 模式下隐藏域的字节流最终交给 `ObjectInputStream` 还原组件树，入口是 Mojarra 的 `StateHelper` 与 `ClientSideStateHelper`。
- 只要没有配置 `ObjectInputFilter` 白名单，任何在 classpath 上的 gadget 链都能直接打，与常规 Java 反序列化没有区别。
- 最常见的链路是 CommonsCollections、CommonsBeanutils、C3P0 一类，取决于目标 `WEB-INF/lib` 里实际有什么。
- 如果目标同时有 Shiro 或 fastjson，可以借它们的 gadget 反向补一条链，思路与普通反序列化一致。
- 判据是 base64 解码后能看到 `AC ED 00 05`，且 gunzip 之后仍是同样的魔数。
- 若解出来是 AES 密文（长度是 16 的整数倍、无魔数），说明 `ClientSideStateHelper` 的加密没有被关掉。
- 加密与 MAC 由 `com.sun.faces.clientStateWriteTime`、`secret` 一类初始化参数控制，密钥通常派生自会话或配置项。
- 拿到密钥的路径是读 `WEB-INF/web.xml`、`META-INF/context.xml` 或调试接口，没有密钥就只能转去别的攻击面。
- 老版本 MyFaces 或显式关掉加密的部署会退化成裸序列化，这类目标在 CTF 里出现频率最高。
- 反序列化发生在 Restore View 阶段，早于认证之外的大部分业务校验，因此往往不需要登录态即可触发。
- 组件树里包含 `ValueExpression` 与 `MethodExpression`，所以也存在"不靠 gadget、靠 EL 求值"的第二条路。
- 部分实现会在反序列化后立刻调用 `markInitialState`，此时任何被序列化的监听器对象都会被实例化并可能触发其 `readObject`。
- `serialVersionUID` 不匹配会抛 `InvalidClassException`，错误信息里带着本地与流里的版本号，可直接反推目标 jar 版本。
- 容器若设置了 `jdk.serialFilter` 系统属性，会先于业务代码生效，此时要换成更"朴素"的链或找放行的类前缀。
- 老 JDK 上 `TemplatesImpl` 与 `Jdk7u21` 可用，高版本需要这些类被显式放行，选链前先确认 JDK 大版本。
- 自己拼接 payload 时要重算长度前缀与对象引用索引，改一个字段往往要整体重排，别手工改字节。

### 4. 视图参数与 EL 注入

- `<f:viewParam>` 把请求参数绑定到模型属性，`value="#{bean.id}"` 会触发 setter，`IncludeViewParams=true` 的导航再把参数回填到目标视图。
- `<h:outputText value="#{param.x}">`、`<h:inputText value="#{param.x}">` 这类写法会直接对请求参数做 EL 求值，是最常见的注入点。
- EL 2.2 起支持方法调用，`#{request.getAttribute("x")}`、`#{''.getClass()}` 可以调用任意 getter 与无参方法。
- 典型利用链是 `#{''.getClass().forName('java.lang.Runtime')}` 配合 `getRuntime()` 与 `exec()`，或借 `ELProcessor` 触达 Runtime。
- 视图参数还能与状态联动：先让服务端把参数写进模型，再在后续请求里用 EL 读出来，形成盲注回显。
- 判据是参数被原样回显，或参数里放 `${7*7}`、`#{7*7}` 后页面出现 `49`。
- 若 EL 被 `isValidExpression` 一类校验拦住，可试 `\#{...}`、Unicode 变体或双层求值绕过。
- EL 注入通常不需要 ViewState 参与，只要找到会求值的属性绑定即可，优先级应排在反序列化之前验证。
- `<f:viewParam>` 的 `name` 与 `value` 都可控时，甚至能把任意请求参数写进任意 bean 属性，形成批量属性覆盖。
- 视图作用域与请求作用域混用时，参数会残留在后续视图里，可以利用它做跨请求的数据注入。
- 若目标用了 `c:forEach` 与 EL 组合，表达式会在构建期求值，报错栈里能直接看到被求值的字符串。
- 报错页回显是 EL 注入最省事的判据：一个非法表达式的异常信息里往往带着完整表达式与解析位置。
- `#{}` 与 `${}` 在不同实现里求值时机不同，前者延迟求值、后者即时求值，注入时两种都要试。
- `<f:viewParam>` 的 `converter` 如果允许 `converterId` 可控，还能借转换器类做二次利用。
- 视图作用域 bean 在 `@PostConstruct` 里常会读取参数，即使页面不回显，副作用也可能已经发生。
- 参数名与 bean 属性同名时会被直接覆盖，批量提交同名参数是属性污染的常用手法。

### 5. 绕过与限制

- `ViewState` 被 AES 加密时不能直接改字节，任何一位变化都会在解密或 MAC 校验阶段失败。
- `server` 模式下隐藏域只是 id，改它只会得到 `ViewExpiredException`，能做的只有猜 view id 做越权。
- 常见的 view id 是 `/main.xhtml`、`/index.jsf`、`/faces/index.xhtml`，先用字典跑一遍再谈利用。
- `javax.faces.PARTIAL_VIEW_STATE` 是 AJAX 请求带的额外状态，某些实现只校验它而不校验主 ViewState，形成校验绕过。
- 部分实现允许通过同名分片注入，服务端按顺序拼接时可能只校验第一片，后续分片是天然的可控区。
- 有 WAF 时优先用 URL 编码、大小写变换、分片拆分来绕过特征匹配，而不是正面硬打。
- 加密状态下若同时存在 EL 注入，应放弃反序列化路线，直接用 EL 拿命令执行，成本低得多。
- 反序列化成功后仍要面对回显问题，常见做法是把结果写进响应头、错误页，或走带外通道。
- 会话固定能让攻击者先拿到一个合法会话，再把自己的 ViewState 与服务端 view map 对齐，绕过 id 校验。
- `javax.faces.ViewState` 出现在 query 参数而非表单时，部分容器会优先取 query 值，形成参数污染。
- 若目标启用了 CSRF token 又只校验 token 不校验状态，可以把两者分开处理：token 合法、状态伪造。
- 部分实现允许在 `ViewState` 前后追加垃圾字节，因为截断点由内部长度字段决定，可用于绕过特征匹配。
- MAC 比较若用了非恒定时间实现，理论上可做时序侧信道，但 CTF 里通常直接找密钥更划算。
- 升级到 Jakarta 命名空间后参数名仍是 `javax.faces.ViewState`，看到 `jakarta` 字样不代表隐藏域改名。
- 若 `STATE_SAVING_METHOD` 在 `web.xml` 里是 `server` 但 `faces-config` 覆盖成 `client`，以实际行为为准，别只看配置。

### 6. 检测与利用顺序

- 第一步永远是确认隐藏域存在，没有 `javax.faces.ViewState` 就没有本文的攻击面，应该换方向。
- 第二步做 base64 解码看头部：`1F 8B` 走 gunzip，`AC ED` 直接进反序列化，其他按密文处理。
- 第三步用"改一位重放"区分 client 与 server，报错信息会直接暴露实现类名。
- 第四步在 client 且未加密时用 ysoserial 生成链，把结果 base64 后放进隐藏域重放。
- 第五步处理签名：`ViewState` 常带 MAC，需要把生成后的字节重新签名，或找到关掉校验的入口。
- 判据要双向确认：既要有"能解出组件树"的正向证据，也要有"改字节后行为变化"的负向证据。
- server 模式下把精力转向 view id 枚举、EL 注入与越权，不要死磕反序列化。
- 顺序建议是 EL 注入 → view id 越权 → 反序列化，按成本从低到高排，先拿到低垂果实。
- 每一轮尝试都要保留原始隐藏域的值，否则会话被踢或视图过期后无法复现。
- 若目标有多个 `.jsf` 入口，优先挑登录页与搜索页，它们的状态最可能未加密且无需认证。
- 记录每次失败的具体异常类型，它比"打不通"三个字有用得多，能直接指出卡在解码、解密还是类加载。
- 用 `curl -i` 保留完整响应头，有些实现把状态回写到 `Set-Cookie` 或自定义头里，不只看 HTML。
- 在解码出的字节流里搜已知类名（`java.util.HashMap`、`TemplatesImpl`）能快速判断用了哪条链。
- 每次改动只动一个变量：先换编码，再换链，最后换入口，否则失败时无法归因。
- 最后把成功请求固化成脚本并记录原始隐藏域，比赛结束前别人复现全靠这份记录。

## 攻击链与解题流程

### Step 1：确认 FacesServlet 与状态保存方式

**目的**：确认目标跑的是 JSF、实现是 Mojarra 还是 MyFaces、状态保存在 client 还是 server。
**命令**：`curl -s "$BASE/index.jsf" | grep -o 'name="javax.faces.ViewState" value="[^"]*"'`
**失败分支**：抓不到隐藏域时依次换 `.xhtml`、`.faces`、`/faces/` 前缀重试；仍无则不是 JSF，回到 Triage 换方向。

### Step 2：解码隐藏域判断编码

**目的**：确认值是 `base64(gzip(序列化流))` 还是密文，决定能否直接构造反序列化载荷。
**命令**：`echo "$VS" | python3 -c "import sys,base64;print(base64.b64decode(sys.stdin.read())[:8].hex())"`
**失败分支**：头部既不是 `1f8b` 也不是 `aced` 时按密文处理，检查 `secret` 配置或转去 EL 注入路线。

### Step 3：构造并注入载荷

**目的**：用 ysoserial 生成与目标 classpath 匹配的 gadget 链，压缩编码后替换隐藏域重放。
**命令**：`java -jar ysoserial.jar CommonsCollections6 'id' | gzip | base64 -w0`
**失败分支**：回显 `ClassNotFoundException` 说明缺该链，换链重试；回显解压或解密错误说明编码层级判断错了，回 Step 2。

### Step 4：处理签名与分片

**目的**：让篡改后的状态通过 MAC 校验，或把超长载荷拆成合法分片。
**命令**：`grep -r "clientStateWriteTime\|secret" "$WEB_INF" 2>/dev/null | head`
**失败分支**：找不到密钥且 MAC 无法绕过时，放弃反序列化，转 Step 5 打 EL 与越权。

### Step 5：验证影响面

**目的**：确认命令执行或越权读取成立，并留下可复现的最小请求。
**命令**：`curl -s -X POST "$BASE/index.jsf" --data-urlencode "javax.faces.ViewState=$PAYLOAD" -o resp.html`
**失败分支**：被 WAF 拦截时改用分片提交或 URL 编码绕过；仍失败则记为不可利用并回到 Triage。

## 常见变体与绕过

- **Mojarra client 状态未加密**：隐藏域解出 `AC ED` 魔数即命中，判据是改字节后报反序列化异常而非 `ViewExpiredException`。
- **MyFaces 分片状态**：状态被拆成 `javax.faces.ViewState` 加后缀的多个字段，判据是出现同名多字段且每片长度都不大。
- **server 状态 id 猜解**：隐藏域只是几十字节随机串，判据是修改后必定抛 `ViewExpiredException`，可打越权与 CSRF。
- **`IncludeViewParams` 参数回填**：导航时把请求参数写进目标视图模型，判据是改参数后目标页出现对应值。
- **EL 方法调用注入**：EL 2.2 以上允许 `#{bean.method()}`，判据是参数里放 `#{7*7}` 页面出现 `49`。
- **AJAX partial 状态绕过**：`Faces-Request: partial/ajax` 请求只校验 `javax.faces.PARTIAL_VIEW_STATE`，判据是改主状态后 AJAX 仍返 200。
- **加密状态加密钥泄漏**：`web.xml` 或配置中心里能读到 `secret`，判据是能本地复现出同样的密文。
- **视图 ID 枚举越权**：直接 GET 其他用户的 `.xhtml` 视图，判据是返回他人数据且无需状态。

## 工具与脚本模板

- **探测与解码**：
    - `curl -s`：抓取页面与隐藏域，配 `-b`、`-c` 保持会话，`--data-urlencode` 提交状态。
    - `grep -o 'javax.faces.ViewState[^>]*'`：从响应里精确抠出隐藏域，避免整页噪音。
    - `base64 -d` 与 `base64 -w0`：编解码隐藏域，注意先做 URL 解码。
    - `xxd` 或 `hexdump -C`：看解码后的头部字节，确认是序列化流还是密文。
    - `gunzip` 或 `python3 -m gzip`：处理 gzip 层，只有魔数 `1f8b` 才需要这一步。
- **构造与验证**：
    - `ysoserial`：生成 gadget 链，关键是 `-jar ysoserial.jar <Chain> '<cmd>'`。
    - `javac` 加自定义 `ObjectInputStream` 子类：本地复现反序列化，确认载荷结构正确。
    - `Burp Intruder`：枚举 view id、fuzz EL 表达式，配 grep match 提取回显。
    - `dirsearch`：枚举 `.jsf`、`.xhtml` 路径，找未授权可访问的视图。
    - `nuclei`：跑 JSF 指纹模板，快速确认实现与版本区间。

```text
# 本地验证：把隐藏域解出来，确认是不是序列化流
import base64, gzip
raw = base64.b64decode(vs)
if raw[:2] == b'\x1f\x8b':
    raw = gzip.decompress(raw)
print(raw[:4].hex())        # aced0005 即 Java 序列化
print(len(raw), raw[:32])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解码后全是乱码 | 少了 URL 解码，`+` 被当成空格 | 先 `unquote` 再 base64 |
| gunzip 报 `Not a gzipped file` | 值其实是 AES 密文不是压缩流 | 看长度是否 16 的倍数，转加密路线 |
| 改一位就 `ViewExpiredException` | server 模式，隐藏域只是 view id | 放弃反序列化，转 view id 枚举 |
| 载荷注入后 500 但无回显 | 反序列化成功但异常被容器吞掉 | 用带外通道或写文件确认执行 |
| 分片隐藏域只提交一片 | 实现要求按顺序拼回完整状态 | 按 `_0`、`_1` 顺序全部提交 |
| EL 表达式被原样回显 | 该属性未做求值或已被转义 | 换 `<f:viewParam>` 绑定的属性再试 |

- 验证：把隐藏域改成任意字节，若报反序列化或解压异常而非 `ViewExpiredException`，说明 client 状态可控。
- 验证：在参数里放 `#{7*7}`，页面出现 `49` 即为 EL 注入成立。
- 验证：本地用同一份载荷跑 `ObjectInputStream`，能还原对象说明编码层级正确。
- 验证：枚举到的 view id 直接 GET 能返 200 且带他人数据，说明越权成立。
- 验证：命令执行后用带外请求与写文件双通道确认，避免只看到 500 就误判。

## 进阶方向

- Mojarra 各小版本的 `ClientSideStateHelper` 加密默认值差异，哪些版本会退化成裸序列化。
- MyFaces 分片拼接是否存在顺序校验缺口，能否只替换其中一片而保持其余合法。
- `ObjectInputFilter` 在 JSF 容器里的默认配置，是否存在可利用的放行规则。
- EL 2.2 与 EL 3.0 在方法调用与静态字段访问上的能力差异，直接决定注入链长度。
- `ViewExpiredException` 错误页是否泄漏 view id 或堆栈，能否当作信息源。
- 与 Shiro、Spring Security 共存时，ViewState 反序列化是否在认证过滤器之前触发。
- 状态写进 session 的 view map 后，能否通过会话固定做状态投毒。
- 容器级 `ObjectInputFilter` 与 JSF 自身过滤器的优先级，是否存在绕过窗口。

## 参考来源

- Jakarta Faces 规范：请求处理生命周期与状态管理章节
- Mojarra 实现文档：`ClientSideStateHelper` 与状态保存配置项
- Apache MyFaces 实现文档：视图状态与分片机制
- OWASP Deserialization Cheat Sheet：Java 反序列化防御与检测
- ysoserial 项目：gadget 链生成与利用
- 主流漏洞库中 Java 反序列化与视图状态相关条目的机制综述
