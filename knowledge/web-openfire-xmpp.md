---
title: "CTF Web - Openfire 与 XMPP 服务攻击面"
categories: ["web"]
topics:
  - "XMPP 协议栈与 Jabber 标识"
  - "Openfire 管理台与插件机制"
  - "MUC/MAM 与文件上传"
  - "SASL 与匿名认证"
signals:
  - "端口 5222/5269/9090 开放且 9090 返回 Openfire 登录页"
  - "响应或日志含 XMPP、Jabber、XEP 字样"
  - "存在 /plugins/、/setup/ 或 openfire 的 XML 错误"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Openfire 与 XMPP 服务攻击面

> **适用版本**：Openfire 3.10–4.8（含 Ignite Realtime 发行版），ejabberd/Prosody 作为协议对照；协议侧覆盖 RFC 6120/6121 的客户端—服务器流与服务器间流
> **最后更新**：2026-12-10
> **覆盖**：XML 流与 STARTTLS、SASL 机制与资源绑定、Jabber ID 语义、9090 管理台与 setup 接管、插件 JAR 上传与热加载、MUC/MAM 归档、匿名与 dialback 认证缺陷、检测顺序与脚本模板
> **参考**：RFC 6120、RFC 6121、XEP-0045、XEP-0313、XEP-0175、Openfire 管理文档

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

判读句先看这五条，再按信号落到具体入口：

- 9090 返回带 Openfire 标题的登录页 → Web 管理面存在，优先查 `/setup/` 与 `/plugins/`，而不是先啃 5222 的 XML。
- 5222 接受首包并回 `<stream:stream` → 客户端入口，先读 `<stream:features>` 里的 `<mechanisms>` 与 `<starttls>`，据此决定爆破、匿名还是走证书。
- 5269 回 `<db:result>` 或 `<db:verify>` → 服务器间链路，弱点在 dialback 只靠 DNS 与回调校验，重点测伪造来源域。
- 7070 或 7443 开放 → BOSH/WebSocket 绑定，XMPP 流量能走 `/http-bind/`、`/xmpp-websocket/`，绕开只封 5222 的网络策略。
- 页面或日志出现 `urn:xmpp:`、`XEP-`、`jabber:client` → 确认协议栈为 XMPP，避免误判成普通 XML-RPC 或 SOAP 端点。

三条信号的处置：

- 看到 9090 返回 Openfire 登录页 → 说明管理台是主攻面，下一步 `curl -i -s T:9090/setup/index.jsp` 与 `/plugins/`，看实例是否未初始化、插件是否可枚举。
- 看到响应或日志含 XMPP、Jabber、XEP → 说明 5222 是协议入口，下一步用裸 socket 发流头读 features，不要先用现成客户端库把错误吞掉。
- 看到 `/plugins/`、`/setup/` 报 500 或 XML 错误 → 说明 servlet 路径存在但内部异常，下一步从错误页取版本与组件类名，回推可上传点。
- 决策树：9090 能进 setup 就先接管；进不去再看 5222 是否匿名；匿名也被关就回到口令与插件端点，最后才考虑 S2S 与证书。

## 核心知识点

以下六节按"协议 → 管理台 → 插件 → 消息 → 认证 → 顺序"排列，前四节决定能不能进，后两节决定进去以后拿什么。

### 1. 协议栈：流、STARTTLS、SASL 与资源绑定

XMPP 是一条长命 TCP 上的双向 XML 流：两端各发一个 `<stream:stream>` 开启标签，之后所有 stanza 都活在这条流里——`<iq>` 做请求响应、`<message>` 传消息、`<presence>` 播在线状态。CTF 里只要能手工发出第一段字节，就能直接读服务器能力，不必依赖客户端库。

- 开启流：客户端发 `<stream:stream to='target' xmlns='jabber:client' version='1.0'>`，服务器回同名标签并附 `<stream:features>`；回包里的 `id` 是会话标识，后续 `<auth>` 可无视它。
- TLS 前明文：在 `<starttls><required/>` 生效之前整条流是明文，`<auth>` 里的口令只是 base64；这意味着纯 socket 交互可行，也意味着同网段抓包能直接拿凭据。
- STARTTLS：服务器要求加密时回 `<proceed/>` 再走 TLS 握手；回 `<failure/>` 说明策略拒绝，应改连 5223（隐式 TLS）或 5269 的 S2S 流。
- SASL 协商：`PLAIN` 是 `\0user\0pass` 的 base64；`SCRAM-SHA-1` 是 challenge-response，不能直接重放；`EXTERNAL` 用 TLS 客户端证书当身份；`ANONYMOUS` 发空 `<auth/>` 即得随机 JID（XEP-0175）。
- 资源绑定：认证成功后必须 `<iq type='set'><bind><resource>r</resource></bind></iq>`，服务器回 `<jid>user@domain/r</jid>`；resource 可任意指定，同名冲突时服务器可能踢掉旧连接。
- 会话建立：老流程还要 `<iq type='set'><session/></iq>`，新版本可省略；多数实现上不发 session 直接发 `<presence/>` 也能用。
- Jabber ID 三段：`localpart@domain/resource`，domain 是虚拟主机名（`xmpp.domain` 属性），resource 标识同一账号的并发端。
- bare JID 是 `user@domain`，full JID 带 resource；发往 bare JID 的消息按服务器策略投递到某个或全部在线资源。
- 同一 bare JID 多资源：匿名账号可起多个 resource 占位，也可从 `<presence>` 里同一 bare JID 的多个 full JID 判断受害者在线端数量。
- 流错误：`<stream:error>` 里的 `<host-unknown/>`、`<not-authorized/>`、`<see-other-host/>` 直接给出下一步；`see-other-host` 会把目标域指向真正的虚拟主机，跟着走即可。

```xml
<stream:stream to='target' xmlns='jabber:client' version='1.0'>
<stream:features>
  <starttls><required/></starttls>
  <mechanisms><mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-1</mechanism></mechanisms>
</stream:features>
```

（为省版面省略各元素的 xmlns 声明；真实回包的 `<mechanisms>` 带 `urn:ietf:params:xml:ns:xmpp-sasl`。）

### 2. 管理台：9090、setup 向导与默认口令

Openfire 管理台默认 9090（HTTP）、9091（HTTPS），页面标题与 footer 直接印版本号；`/login.jsp` 是登录口，`/setup/index.jsp` 是初始化向导。CTF 里这条 Web 面通常比 XMPP 协议面更快出分。

- 版本指纹：`curl -s T:9090/login.jsp | grep -i openfire`，footer 的 `Openfire 4.7.x` 决定后续插件与 setup 路径的差异。
- 默认口令：镜像、容器与教学环境常预置 `admin/admin`；登录成功回 `Set-Cookie: JSESSIONID` 并 302 到 `/index.jsp`，面板右上角显示用户名。
- `/setup/index.jsp`：已初始化的实例 302 到 `/login.jsp`；未初始化时向导可用，首页就暴露数据库连接与管理员创建步骤。
- `/setup/setup-admin-profile.jsp`：向导第二步，直接 POST 用户名、口令、email 即创建管理员，提交者成为首个管理员，全程不需要任何既有凭据。
- 权限判读：能否访问 `/setup/` 是"实例是否初始化"的强信号；能访问即接管，不能访问再回到口令、插件端点与数据库。
- 插件列表：登录后 `/plugin-admin.jsp` 列出已装插件与版本，可上传、删除、重载；未登录时 `/plugins/<name>/` 常仍留 servlet 端点。
- 反射 XSS：`/plugins/search/search?search=<script>` 把关键字回显到结果页，管理员点链接触发，配合 CSRF 可加管理账号或改 `xmpp.domain`。
- 错误页情报：`/setup/` 报 500 且栈里含 `org.jivesoftware.openfire` 与版本号，可对照公开的插件与 setup 缺陷挑路径。
- 端口改动：9090 只回 404 不代表没有管理面，`adminConsole.port` 可改，应对 9090/9091 与相近端口做区间扫描并试 `/login.jsp`。
- HTTPS 侧：9091 多为自签证书，`curl -k` 可用；证书 SAN 往往直接给出虚拟主机名，正好补上流头里 `to` 的取值。
- 目录列举：部分版本或反代配置下 `/plugins/` 直接列出 JAR 名与版本，为后续"同名覆盖上传"提供目标名。
- 判读补充：管理台能读 `/index.jsp` 的"服务器信息"页时，会话列表、组件列表与在线用户会一次性泄露，优先级高于继续打协议。

### 3. 插件与文件：JAR 热加载、servlet 路径与上传面

Openfire 的插件是放在 `plugins/` 下的 JAR，管理台上传后热加载，无需重启；插件自带的 JSP/servlet 挂在 `/plugins/<插件名>/` 下。这条链把"管理台权限"直接换成"文件读写或命令执行"。

- 上传入口：管理台插件页的 multipart 上传，字段名与 CSRF token 随版本变化；先 GET 页面抓表单，再按抓到的字段构造 POST。
- 热加载：JAR 落盘后由插件管理器解包并注册 servlet，日志出现 `Successfully loaded plugin` 即生效；失败会在管理台回显异常栈。
- servlet 路径：以 JAR 内 `plugin.xml` 的 `<servlet>` 声明为准，常见形如 `/plugins/<name>/<servlet>`；路径猜错会 404 而不是 500。
- 自带 JSP 无鉴权：搜索、用户导入导出、监控类插件的页面常只校验会话存在，不校验管理员角色，普通匿名会话即可访问。
- 文件传输代理：`/filetransfer/`（代理服务，另有 7777 端口）与 HTTP File Upload 插件把上传落到服务器磁盘，文件名与路径校验弱时可写 JSP 或覆盖配置。
- 上传落地：能写进 Web 根或插件目录就等于拿到执行；不能执行时先写 `openfire.xml` 备份或 `security/` 下的信任配置，改认证行为再登录。
- 插件名与库表：插件常建自己的表（如监控插件的归档表），读库时按插件名找表比盲翻 `ofProperty` 快。
- 覆盖安装：同名 JAR 上传即替换，旧版本残留的 JSP 不会被清理，历史漏洞页可能仍然可访问。
- 版本兼容：4.x 的插件页要求登录会话与 CSRF token，3.x 只校验会话；版本决定上传脚本要不要先 GET 表单抓字段。
- 回读路径：上传后先访问 `/plugins/<name>/` 根路径，回 200 即 servlet 已注册，再按 `plugin.xml` 逐级找具体映射。
- 判读：上传成功但访问 404，优先查 `plugin.xml` 的 servlet 映射与大小写，而不是重复上传。

### 4. 消息与归档：MUC、MAM 与 vCard

拿到任意可用会话（匿名也行）后，消息面是 flag 与凭据的主要来源：公开 MUC 房间的历史、MAM 归档、vCard 与 disco 结果都会把"谁在什么时候说了什么"交出来。

- 服务发现：对服务器发 `disco#items`，回包里 `conference.<domain>` 是 MUC 服务，`pubsub.<domain>`、`proxy.<domain>` 是其它组件。
- 房间枚举：对 MUC 服务再发一次 `disco#items` 拿公开房间列表；列表关闭时按 `general`、`ctf`、`flag`、`lobby` 等常见名猜。
- presence 探测：加入房间发 `<presence to='room@conference.domain/nick'><x/></presence>`，回包带成员列表与角色；`type='unavailable'` 表示离线。
- 历史回放：加入时带 `<history maxstanzas='50'/>` 可让服务器补发最近消息，很多实现不校验加入者是否为历史成员。
- MAM（XEP-0313）：`urn:xmpp:mam:2` 查询按时间或数量拉归档，结果包在 `<result><forwarded><message>` 里，含原始发件人与时间戳。
- 归档字段：消息体、`<delay>` 时间、`stanza-id` 都是取证点；flag 常在某个房间的主题、公告或私聊里。
- vCard：`<iq type='get'><vCard xmlns='vcard-temp'/></iq>` 可取真实姓名、email、电话与头像 URL，是社工与撞库的原料。
- 离线消息：用户离线时消息落库，登录后补发；数据库里对应归档表，直连库时按时间排序即可。
- 组件枚举：`disco#info` 回包里的 identity 与 feature 能区分 MUC、PubSub、文件代理与外部组件，外部组件常是边界最松的一环。
- 私聊归档：MAM 查询不带 `with` 过滤时拉的是全量归档，带 `with='user@domain'` 才限定对话；CTF 里先拉全量再收敛。
- 判读：MAM 回 `<feature-not-implemented/>` 说明归档关闭，转 MUC 历史与 vCard，不要在同一查询上反复重试。

```xml
<iq type='set' id='m1'>
  <query xmlns='urn:xmpp:mam:2'>
    <x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field></x>
  </query>
</iq>
```

### 5. 认证面：匿名、EXTERNAL 与 dialback

XMPP 的认证设计假设"服务器可信"，一旦开放匿名或放宽证书校验，身份就从"证明我是谁"退化成"声明我是谁"。

- 匿名登录：`<auth mechanism='ANONYMOUS'/>` 成功后拿到 `随机串@domain/随机资源`，可加入允许匿名的 MUC、发消息、读公开归档。
- 匿名后的冒充：MUC 里昵称可任意取，与真实用户同名即可在聊天记录里制造迷惑；部分客户端还会按昵称做权限判断。
- SASL EXTERNAL：客户端在 TLS 里出示证书，服务器把证书 CN 当 JID；`<auth mechanism='EXTERNAL'>base64(authzid)</auth>` 可显式声明授权身份，服务端不校验声明与证书是否一致时即任意冒充。
- 证书信任错配：自签 CA、`truststore` 里塞了通配证书、或校验开关被关，都会让任意证书通过，等价于免密登录。
- S2S dialback（XEP-0220）：源服务器声明 `<db:result from='evil' to='target'>key</db:result>`，目标回连源域校验；只靠 DNS 与回调，DNS 可控或校验关闭时即可伪造整个域。
- 伪造要点：`from` 用目标信任的域、`key` 用 HMAC-SHA256（secret 为流 ID 与域名的拼接）算对，或直接利用不校验回连的实现。
- 口令存储：`ofUser` 表的 `password` 列视版本与加密配置可能是明文、SHA-1 或加盐哈希；先看 `ofProperty` 里的认证配置再决定离线爆破还是直接改。
- `users.xml`：旧版或导入导出插件留下的用户文件可能含明文口令与 JID 清单，拿到即批量登录。
- 数据库直连：setup 页泄露的 JDBC 串与口令可直接连库，改 `ofUser` 口令或用 `ofProperty` 改域名与匿名开关。
- 匿名转注册：XEP-0077 与匿名同时开启时，匿名会话可直接注册正式账号，凭据落库后再走管理台口令路径。
- 判读：匿名 `<auth>` 回 `<failure><not-authorized/>` 说明匿名被关，转 in-band registration（XEP-0077）与默认口令，不要死磕协议。

### 6. 检测与利用顺序

顺序错了会在错误面上耗光时间：先确认端口与版本，再决定是打协议还是打管理台，最后才谈消息面。

- 第一步端口：5222（客户端）、5223（隐式 TLS）、5269（S2S）、7070/7443（HTTP 绑定）、7777（文件代理）、9090/9091（管理台）一次扫全。
- 第二步指纹：9090 的 title/footer、5222 的 `<stream:features>`、5269 的 `<db:result>`，三处任一就能定版本区间。
- 第三步认证：先试匿名（成本最低），再试 `admin/admin` 与 setup 接管，最后才考虑证书与 dialback 这类重活。
- 第四步落地：管理台进得去就传插件或写文件；进不去就用匿名会话读 MUC/MAM 找凭据，回头再进管理台。
- 第五步取证：flag 可能在房间历史、vCard、离线消息、插件日志或数据库里，按"消息面 → 文件面 → 库"的顺序翻。
- 失败回退：全部不通时回到 7070/7443 的 BOSH 与 WebSocket，很多只封 5222 的环境在这条路上是敞开的。
- 时间盒：每个面给 10 分钟，超时换面；CTF 里 Openfire 的 setup 与匿名登录命中率远高于协议层漏洞。
- 证据留存：每步把原始回包存成文件（如 `> step2.xml`），流会话 ID 与 features 是后续复现与写 WP 的依据。
- 版本映射：把 footer 版本、features 机制列表、插件清单三者对齐，判断哪些公开缺陷适用，避免盲试。

## 攻击链与解题流程

五步按"端口 → 流 → 认证 → 管理台 → 取证"推进，每步都给了失败分支，命中即跳下一步。

### Step 1：端口与服务指纹

**目的**：确认哪些 XMPP/管理端口开放，拿到版本区间与协议入口，避免在 filtered 端口上反复超时。
**命令**：`nmap -sV -Pn -p 5222,5223,5269,7070,7443,7777,9090,9091 --script xmpp-info TARGET`
**失败分支**：端口全 filtered 时改测 443 上的 `/http-bind/` 与 `/xmpp-websocket/`；9090 关闭则试 9091 与相邻端口，管理台端口可改。

### Step 2：手写 XML 流读 features

**目的**：拿到 `<stream:features>`，确认是否强制 STARTTLS、开放哪些 SASL 机制、是否允许匿名。
**命令**：`printf "<stream:stream to='T' xmlns='jabber:client' version='1.0'>" | nc -w 3 T 5222`
**失败分支**：回 `<stream:error>` 且 condition 为 `host-unknown` 说明 `to` 的域名不对，改从 9090 页面标题、证书 SAN 或 `xmpp.domain` 取值重试。

### Step 3：认证面试探

**目的**：判断 PLAIN 可爆破、ANONYMOUS 开放，还是 EXTERNAL 可伪造，选定一条最省时的登录路径。
**命令**：`printf "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='ANONYMOUS'/>" | nc -w 3 T 5222`
**失败分支**：回 `<failure><not-authorized/>` 说明禁匿名，改试 `admin/admin`、in-band registration（XEP-0077），或先打 9090 拿管理会话。

### Step 4：管理台接管与插件上传

**目的**：用未初始化的 setup 向导或默认口令进管理台，上传 JAR 插件或写文件，把 Web 权限换成执行权限。
**命令**：`curl -i -s T:9090/setup/setup-admin-profile.jsp`，确认可写后 `curl -b jar.txt -F 'plugin=@evil.jar' T:9090/plugin-admin.jsp`
**失败分支**：`/setup/` 302 到 `/login.jsp` 说明已初始化，改走口令爆破与 `/plugins/` 已有端点；上传回 403 时补 CSRF token 与正确字段名。

### Step 5：消息归档与文件落地取证

**目的**：用匿名或盗取的会话读 MUC 历史、MAM 归档、vCard 与离线消息，找 flag、凭据和内网地址；必要时用上传面落地结果。
**命令**：`curl -s -b jar.txt "T:9090/plugins/search/search?search=flag"`，配合客户端发 MAM 查询拉全量归档。
**失败分支**：MAM 回 `<feature-not-implemented/>` 或空结果时，改读房间 `<history>`、vCard、disco#items，或直连数据库查归档表。

## 常见变体与绕过

同一套服务在不同版本、不同部署下会露不同的面，下面八条覆盖 CTF 里最常见的分叉。

先看不需要版本的通用面（管理台、匿名、上传），再按 footer 版本收敛到具体路径，能少走一半弯路。

- **版本指纹先行**：footer、`<stream:features>`、错误栈任取其一就能定版本，机制是不同版本的 setup 路径与插件清单不同，判据是页面或回包里出现 `Openfire x.y.z`。
- **匿名登录 + MUC 冒充**：匿名账号加入开放房间后改昵称与真实用户同名，机制是 MUC 只认昵称不认 JID，判据是 `<presence>` 回包里的成员列表能被自己伪造。
- **SASL EXTERNAL 信任错配**：服务端把证书 CN 当 JID 且不校验 authorization identity，机制是任意受信证书都能声明任意身份，判据是 `<auth mechanism='EXTERNAL'>` 后直接回 `<success/>`。
- **dialback 伪造**：目标关闭回连校验或 DNS 可被影响时，直接发 `<db:result type='valid'>` 声明来源域，判据是 5269 上伪造域的消息能投递到本地用户。
- **setup 未初始化接管**：向导未走完的实例对首个访问者开放管理员创建，机制是 setup 阶段没有鉴权上下文，判据是 `/setup/setup-admin-profile.jsp` 返回 200 且含表单。
- **插件 JAR 上传拿执行**：管理台插件页接受 multipart 上传并热加载，机制是插件即代码，判据是上传后 `/plugins/<name>/` 的 servlet 有回显。
- **搜索插件反射 XSS 打管理员**：`/plugins/search/search?search=` 把关键字原样回显，机制是后台无 CSP 且管理员会点开告警链接，判据是响应体里出现未转义的 `<script>`。
- **文件上传面写文件**：文件代理与 HTTP File Upload 插件把内容落到磁盘，机制是路径与扩展名校验缺失，判据是上传后能按可预测路径取回或触发解析。

## 工具与脚本模板

工具按"扫 → 连 → 读 → 拿"排序；只列命令骨架，参数按目标替换。

- `nmap`：端口与指纹，关键参数 `-sV -Pn -p 5222,5269,7070,7443,9090 --script xmpp-info`，一次拿全协议入口。
- `nc` / `socat`：手发流头，`printf "<stream:stream ...>" | nc -w 3 T 5222`，比客户端库更早暴露 XML 错误。
- `python3` socket：读 features 与试探认证，见下方模板，改 `to` 与机制即可复用。
- `curl`：管理台探测，`-i -s -b jar.txt`，重点看 `/setup/`、`/login.jsp`、`/plugin-admin.jsp` 的状态码与 Set-Cookie。
- `openssl s_client`：5223 隐式 TLS 与 5269 S2S，`-connect T:5223 -xmpphost T` 可直接发 XML 流。
- `xmpppy` / `slixmpp`：需要完整会话时用，`slixmpp` 支持匿名、MAM 与 MUC，适合批量拉归档。
- `Gajim` / `Pidgin`：图形客户端，用来肉眼验证房间历史与 vCard，避免脚本把 XML 拼错。
- `burp` / `mitmproxy`：拦 BOSH 与 `/xmpp-websocket/` 的 POST 体，BOSH 的 `<body>` 包裹层常被脚本忽略。
- `jadx` / `unzip`：拆插件 JAR 看 `plugin.xml` 的 servlet 映射与 web 目录，决定上传后访问哪个路径。
- `hashcat`：拿到口令哈希后离线跑，模式按 SHA-1/bcrypt 选，先看 `ofProperty` 的加密配置。
- `xmllint` / `xmlstarlet`：把回包格式化成可读 XML，按节点取 `<mechanism>` 与 `<condition>`，避免肉眼数标签数错。

```python
import socket

s = socket.create_connection(("T", 5222), 5)
s.send(b"<stream:stream to='T' xmlns='jabber:client' version='1.0'>")
print(s.recv(8192).decode("utf-8", "replace"))
```

- 模板用法：把 `to` 换成虚拟主机名，读到 `<stream:features>` 后再发 `<auth>`；TLS 强制时先发 `<starttls/>` 并 `ssl.wrap_socket`。

## 易错点与验证

下表是实测里最常踩的六个坑，先对照再动手。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 5222 连上但无回包 | 服务器等客户端先发流头，或前置代理只放行 TLS | 先发 `<stream:stream>` 再读；仍无响应改试 5223 隐式 TLS |
| 发流头回 `host-unknown` | `to` 的域名不是虚拟主机名 | 从 9090 标题、证书 SAN、`xmpp.domain` 取值重试 |
| STARTTLS 后读不到 features | 加密完成后要重发流头，明文流不能复用 | TLS 握手后重新发 `<stream:stream>`，再读 features |
| 匿名 `<auth>` 回 `not-authorized` | 匿名登录被关或只对特定子域开放 | 换子域与组件地址重试，或转注册接口与默认口令 |
| `/setup/` 302 到 `/login.jsp` | 实例已初始化，向导关闭 | 改走口令爆破、插件端点与数据库，别在 setup 上耗时 |
| 上传 JAR 后 `/plugins/<name>/` 404 | 插件加载失败，或 servlet 路径与 `plugin.xml` 不一致 | 读管理台插件报错栈，按 `<servlet>` 声明访问 |

表外补充：所有 XML 回包先落盘再解析，`nc` 截断会吃掉 features 的后半段。

- 验证：流头里的 `to` 分别用 IP 与域名各试一次，能回 features 的那个才是虚拟主机名，别拿 IP 硬套。
- 验证：匿名登录成功后发 `disco#items` 确认返回组件列表，只看到 `<success/>` 不足以证明会话可用。
- 验证：setup 接管先 GET 抓表单字段，再 POST 最小集合；成功后登录 `/index.jsp` 能看到新用户名即闭环。
- 验证：插件上传后访问 `/plugins/<name>/` 的 servlet 并带一个已知参数，回显或异常栈能证明类已加载。
- 验证：MAM 结果里的 `<forwarded>` 时间戳与房间在线人数、`<delay>` 对得上，排除缓存或伪造历史。

## 进阶方向

- 虚拟主机枚举：从证书 SAN、`<stream:features>` 的 `<required/>`、9090 的 `xmpp.domain` 三处交叉，能否构造出完整子域清单？
- 插件攻击面：除搜索插件外，监控、用户导入导出、REST API 插件的默认路由与鉴权边界分别是什么？
- S2S 深度：dialback 的 HMAC 输入与流 ID 关系如何精确复现？目标关闭回连校验时还有哪些信任假设可打？
- 归档取证：MAM 的 `stanza-id` 与 `ofMessageArchive` 表如何对应？能否据时间线还原一次完整对话？
- 匿名与注册联动：XEP-0077 注册与匿名登录同时开启时，能否批量造号再撞 MUC 权限？
- 文件面：HTTP File Upload 的 slot 申请与 `PUT` 校验差异在哪，能否写进可解析目录？
- 加固反推：`truststore`、`sasl.mechs`、`adminConsole.port` 的默认值如何被部署脚本改坏，从而打开哪条链？
- 时间线重建：`<delay>` 与 `stanza-id` 在多资源场景下是否一致？不一致时以哪个为准做证据链？

## 参考来源

- RFC 6120：XMPP 核心，流、STARTTLS、SASL 与资源绑定
- RFC 6121：XMPP 即时消息与 presence
- XEP-0045：多用户聊天（MUC）房间与历史
- XEP-0313：消息归档管理（MAM）
- XEP-0175：SASL ANONYMOUS 的最佳实践
- Openfire 官方管理文档与插件开发指南
