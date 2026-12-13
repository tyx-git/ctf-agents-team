---
title: "CTF Web - 泛微 e-cology OA：未授权接口、SQL 注入与文件上传链"
categories: ["web"]
topics:
  - "泛微 e-cology 的 Web 层路由与未授权 Servlet"
  - "WorkflowService/移动端接口的 SQL 注入"
  - "文件上传与 Zip 解压到 Web 目录"
  - "OA 与企业内网的身份信任链"
signals:
  - "页面出现 e-cology、/wui/index.html、/spa/ 或 /mobile/plugin/ 路径"
  - "存在 /weaver/ 静态资源目录与 /services/ 前缀"
  - "响应头 Server 为 Resin 或页面含 ecology 版权信息"
  - "登录页 /login/Login.jsp 返回 LWPCookieSessionID"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 泛微 e-cology OA：未授权接口、SQL 注入与文件上传链

> **适用版本**：e-cology 8.0–10.x，Resin 3/4 与 Tomcat 9 部署形态，JDK 8 为主
> **最后更新**：2026-12-10
> **覆盖**：四类入口与 weaver 类包、未授权 Servlet 面、WorkflowService 注入族、上传与 Zip 解压、反序列化组件、OA 到内网的身份信任链
> **参考**：泛微 e-cology 部署与升级手册、Resin 容器配置文档、Java Servlet 与 JSP 规范、XStream 反序列化安全公告、OWASP Web Security Testing Guide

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

e-cology 是国内 OA 里出现频率最高的目标之一，企业内部横向时又常是"一圈系统中唯一被暴露到公网"的那台。下面三句判读结论优先于任何工具输出：

- URL 里出现 `/wui/`、`/spa/`、`/mobile/`、`/services/` 任一前缀，即可判定为 e-cology，不必再找版权页。
- 前端能打开但点任何功能都跳登录页，说明攻击面不在登录口，而在"没挂 filter 的 Servlet"。
- 404 与 500 的差异就是枚举地图：404 是路径不存在，500 是文件在且被编译、只是参数或依赖失败，302 才是被鉴权拦下。

逐条信号的处置路径：

- 看到 `e-cology` 字样或 `/wui/index.html`，说明是 9.0+ 的 wui 体系；下一步查 `/spa/portal/` 与 `/api/ec/dev/` 是否同源开放。
- 看到 `/weaver/` 下能直接取到 `.js`、`.css`、`.jsp`，说明上下文根就是 `/weaver/`；下一步确认同目录 JSP 是否真能执行，而不是被静态化。
- 看到响应头 `Server: Resin/4.0.x` 或 `X-Powered-By: JSP/2.3`，说明容器是 Resin；下一步用 Resin 的 URL 解析宽容性（分号、编码）测 filter 绕过。
- 看到 `/login/Login.jsp` 返回 `Set-Cookie: LWPCookieSessionID=...`，说明会话由 e-cology 自行管理；下一步拿该 cookie 去请求 `/mobile/plugin/*`，验证是否同一会话空间。
- 看到 `/services/` 返回 SOAP 描述页或 `?wsdl` 可读，说明 Axis 暴露；下一步枚举 `WorkflowService`、`WorkflowServiceXml` 的方法名与参数名。
- 看到 `/mobile/plugin/` 某路径 200 但响应体为空，说明 Servlet 走通、缺参数；下一步补 `type`、`id`、`fileid`、`nodeid` 逐个试。
- 看到页面标题是"泛微协同管理应用平台"但路径全是拼音目录，说明是被改过名的二开版本；下一步从 JS 里搜 `$.ajax` 的 url 拿真实接口表。

这七条覆盖 9/10 两代的主要形态。真正的判断顺序只有一步：先定上下文根，再定哪个前缀没被 filter 覆盖，最后才谈注入与上传；顺序反了就会把时间全花在给登录页喂 payload 上。

另外两个容易被忽略的观察点：`/wui/` 返回的 HTML 里 `ecology` 与 `weaver` 两个词出现的位置能区分官方版与二开版；`/spa/` 静态资源若带构建时间戳，说明版本较新，未授权面要按新目录结构调整，不能照搬 8.0 的字典。

## 核心知识点

### 1. 产品结构与路径：四类入口与 weaver 类包

e-cology 9/10 的 Web 层按"谁在用"切成四类入口，越往后鉴权越松：

| 入口 | 典型路径 | 用途 | 鉴权强度 |
| --- | --- | --- | --- |
| wui | `/wui/index.html`、`/wui/theme/` | PC 端工作流界面 | 有 filter，框架可匿名读 |
| spa | `/spa/portal/`、`/spa/static/` | 10.0 单页应用 | 前端路由，后端接口另算 |
| mobile | `/mobile/plugin/*` | 移动端 Servlet | 最弱，历史问题集中地 |
| services | `/services/*` | Axis WebService | 按 method 逐个决定 |

Java 包名与路径强对应：`weaver.general` 是工具类，`weaver.hrm` 是人力资源，`weaver.workflow` 是流程引擎，`weaver.file` 是附件。拿到一个报错栈，包名就能反推该走哪条利用链，比盲扫字典快得多。

容器差异是绕过材料：Resin 下上下文根常直接是 `/weaver/`，`WEB-INF` 与静态文件混在一层，`;`、`%2e`、`..` 的解析都比 Tomcat 宽松；Tomcat 下是 `ecology/` 目录加标准 `WEB-INF/web.xml`，filter 顺序严格。

`/weaver/` 下静态资源与 JSP 混放是本文多数链的落脚点：只要能往该目录写文件，写进去的 JSP 默认就处于可执行上下文，不需要额外映射或重启。

版本演进带来的路径变化值得单独记：8.0 只有 `/weaver/` 与 `/services/`；9.0 引入 `/wui/` 与 `/mobile/`；10.0 再叠一层 `/spa/`。看到 `/wui/` 就能排除 8.0 的字典，看到 `/spa/` 就该去找新版 API 前缀；`/weaver/` 下的子目录名（如 `fileupload`、`getfile`）比根路径更能反映真实版本。

容器还能从错误页直接读出：Resin 的默认 500 页带 `Resin` 字样与完整栈，Tomcat 的带 `Apache Tomcat/9.x`。两者栈格式不同，读第一行就能确定后续按哪套路径规则构造 payload。

### 2. 未授权面：mobile/plugin 与 services 的鉴权缺口

未授权面的本质不是"没写鉴权"，而是"web.xml 里 filter 的 url-pattern 没覆盖到"。历史包袱让 `/mobile/` 与 `/services/` 长期在 filter 之外，这就是主战场。

优先枚举三类：

- `/mobile/plugin/*`：如 `verifylogin.jsp`、`1/`、`getdate` 一类，参数名固定，通常只需 GET。
- `/services/WorkflowService`、`/services/WorkflowServiceXml`：SOAP，参数以 XML 节点传，注入面在节点值里。
- `/api/ec/dev/*`：开放接口族，鉴权靠固定 appid 或直接裸奔。

区分"存在且未授权"的三态判据：200 且响应体有业务字段即通；302 且 `Location` 指向 `/login/Login.jsp` 是被 filter 拦；500 且回显栈说明进到了实现层，只是参数不合法，这一态最有价值——补对参数就能通。

枚举依据不要只靠字典：`web.xml` 若可通过任意文件读拿到就直接照抄 `servlet-mapping`；前端 JS 里的 `url:` 字面量是第二手来源；目录 403 而非 404 的父路径说明存在但禁止列举。

还有一个反向用法：部分 Servlet 在 `web.xml` 里显式声明了 `security-constraint`，访问会返回 401 而不是 302。401 与 302 的差别能直接区分"被 filter 拦"和"被容器拦"，后者说明该路径在部署时被特别保护过，反而应当往后排。

枚举还要带方法：同一路径 GET 返 404、POST 返 500 的情况很常见，因为不少 Servlet 只在 `doPost` 里写业务，`doGet` 直接 404。字典跑完一轮后，对 500 的路径补 POST 与 `Content-Type: application/x-www-form-urlencoded` 再跑一轮，命中率通常翻倍。

还有一类不是"没鉴权"而是"鉴权只看参数"：接口要求传 `appid`、`token` 或 `userid`，但服务端只校验格式与存在性，不校验归属。这类接口不看 filter 而看参数语义，往往比裸奔接口更值钱，因为它能直接读到别人的数据。

- `appid` / `secret` 硬编码在 App 或前端 JS 里，服务端只判断"是否等于某常量"，抓包即得，等于谁都能调。
- `userid` / `hrmid` 由请求决定，服务端信任前端传入的身份，越权与未授权在这里重合。

### 3. SQL 注入族：WorkflowServiceXml 与 getHrmUserInfo

e-cology 的注入几乎都来自"字符串拼 SQL 再交给 JDBC"，集中在 `weaver.workflow` 与 `weaver.hrm` 两处，入口是 XML 节点值或 `order by` 片段。

典型注入点：

- `WorkflowServiceXml`：请求体里 `<workflowid>`、`<requestid>`、`<nodeid>` 等节点直接进 `where`，节点值为数字时也未必做类型转换。
- `getHrmUserInfo`：`hrm` 模块按工号/部门查人，参数进 `where` 的 `like` 与等值比较。
- 排序参数：列表接口的 `order by` 后接字段名，无法参数化，只能白名单，是黑盒里最容易被忽略的一处。

判定上下文：`and 1=1` 与 `and 1=2` 结果不同是布尔位；报错里出现 `ORA-` 或 `Incorrect syntax near` 是后端库指纹；两者都没有就走延时。

后端方言差异直接决定 payload 写法：

- Oracle：`--` 注释、`||` 拼接、`rownum` 分页、`dual` 占位；JDBC 默认不支持分号多语句，别浪费请求。延时用 `dbms_pipe.receive_message` 或重查询。
- SQL Server：`--` 注释、`+` 拼接、`waitfor delay '0:0:5'` 延时；部分驱动允许 `;` 多语句，可尝试堆叠。

盲注优先布尔而非时间：Resin 线程池小，`waitfor delay` 容易把工作线程打满，反而让整站 502，靶场里会直接打断后续步骤。

还有一个隐蔽点：`order by` 的参数常被前端拼成 `order by ${field} ${dir}`，字段名有白名单而 `dir` 往往只判断是否等于 `asc`/`desc`，用 `desc, (select ...)` 就能把子查询塞进排序表达式，走报错或布尔都可行。

若布尔位有差异但工具判不出，检查参数是否在进入 SQL 前被拼进 `like '%...%'`：这种上下文要先闭合 `%'` 再写 `and`，否则条件恒真。`hrm` 的姓名与部门检索是最典型的一处。

### 4. 文件上传与 Zip 解压：落到 /weaver/ 下

上传链的核心不是"能传"，而是"能落到可解析目录"。e-cology 的附件组件默认把文件写进 `weaver` 目录树下的 `upload` 一类子目录，参数里带的路径片段决定了最终落点。

关键入口：

- `/weaver/weaver.file.FileUpload`：Servlet 直连，`filePath`、`filename`、`type` 参与目标路径拼接。
- `UploadAction`：`filePath` 可控时用 `../` 退到 Web 根，再写 `.jsp`。
- 压缩包解压接口：接受 zip 并按条目名落盘，条目名里的 `../` 不校验就是 Zip Slip，一条请求写任意路径。

判据：上传成功返回的 JSON 里若带 `fileid` 或 `path`，先按它回读一次确认落点；回读 200 且 `Content-Type: text/html` 才算真落地，404 说明路径被规范化掉了。

落地后还有两道坎：Resin 对 JSP 有编译缓存，同名文件可能走旧 class，换文件名比覆盖可靠；部分部署开了文件监控或杀软，会删掉含敏感调用的 JSP，此时改用纯回显的最小马，或改走解压链写 `.jspx`、`.jspf` 这类少被拦的扩展。

另一个常见入口是"头像 / 签名 / 附件预览"这类业务功能：它们为了让图片直接可访问，会把文件写到 Web 根下的 `upload` 目录，而不是 `WEB-INF` 之外的安全目录。判断方法是先传一个 `.txt`，再用浏览器路径直接访问，能读到内容就说明该目录对外可读，此时换后缀即可。

Zip Slip 的成功率取决于解压实现：JDK 原生 `ZipInputStream` 不做路径校验；`commons-compress` 的 `ZipArchiveEntry` 要手动 `getCanonicalPath` 比对才算安全；Ant 的 `Expand` 默认会拦。判据是条目名带 `../` 时接口返回 200 还是 500，200 基本等于写成功。

真正可用的链要同时满足三点：落点路径可预测（返回里有 `path` 或按固定规则拼接）、目录对外可访问（GET 能取到原文件）、容器把该后缀当 JSP 编译（而不是被 `DefaultServlet` 当静态文件吐出来）。缺任何一条都只能算"写进去了"，不算 getshell。

- 可预测：接口返回 `fileid`，回显路径形如 `/weaver/upload/<fileid>.<ext>`，这类拼接规则一看就能复现。
- 可执行：请求 `.jsp` 返回 200 且 body 是自己写的输出；返回源码说明该目录被静态化，必须换落点。

### 5. 反序列化与组件面：xmlrpc、XStream、Jackson

e-cology 把大量第三方组件塞进同一个 WAR，组件版本长期落后，这条线是"已知入口 + 已知链"的组合题。

可关注的三处：

- `xmlrpc`：Axis 侧的 XML-RPC 端点，请求体反序列化后按方法分发，历史链多从这里起。
- `XStream`：老版本默认无白名单，XML 里的 `class` 属性直接决定实例化类型；判据是请求体被当作 XML 解析且回显栈里出现 `com.thoughtworks.xstream`。
- `Jackson`：开了 default typing 的接口，用 `@class` 指定类型即可触发；判据是 JSON 里能塞进额外字段而不报错。

组件探测靠版本串而非猜：响应头、静态资源文件名（如 `xstream-1.4.x.jar` 出现在目录列举里）、报错栈的包路径，三者任一都能定版本，定了版本才好选链。

这条线在 CTF 里通常只到"能打通一条链"为止，不要为了凑 gadget 去堆依赖；先把第 2、3、4 节的三条链走完，反序列化往往只是绕 WAF 或换权限的补充手段。

可利用性还取决于 JDK 小版本：高版本 JDK 对 `TemplatesImpl`、`JNDI` 的限制会让一批老链直接失效，而 e-cology 大量部署在 JDK 8u191 之前。拿到疑似链之后先确认 `java.version`，比反复换 gadget 有效。

纯黑盒时不要从组件版本倒推链，而要从"哪个接口把请求体当对象读"正推：找一个 `Content-Type: text/xml` 且响应里回显了请求字段的接口，它大概率走 XStream 或 XMLDecoder，那才是链的起点。

判断"是否反序列化"有个低成本办法：往 JSON 或 XML 里塞一个不存在的字段、再把某个值的类型改错，若返回的是业务错误（如"参数为空"）而不是解析错误（如 `Unexpected character`），说明它先解析成对象再校验业务，这条链路值得往下试。

- 解析错误与业务错误的差别比报错内容更有信息量：前者说明入口在框架层，后者说明已经进到业务层。
- 若响应回显了实例的 `toString`，直接塞一个已知会抛异常的类，用异常栈定位可用 gadget 与真实依赖版本。

### 6. 内网横向：OA 到 AD/LDAP 的身份信任链

OA 在企业网里是"身份中枢"：它同步 AD 账号、持有员工全量信息、还常是 SSO 的签发方。拿下 OA 基本等于拿到内网的人员图谱与一批可复用凭据。

四条可挖的线：

- 账号同步：`hrm` 模块与 AD/LDAP 的同步配置里存着域账号与同步用的服务账号，后者常是高权限。
- 员工信息：`hrm` 表里有手机号、邮箱、部门、上级，直接支撑社工与钓鱼。
- SSO token：`LWPCookieSessionID`、`loginidweaver` 一类 cookie 若被同一父域下的其他系统信任，可直接横向。
- 配置凭据：`WEB-INF/prop` 下的属性文件含数据库连接串与邮件服务器账号密码，是"从 Web 到 DB 与邮件"的跳板。

读配置优先于提权：一台 OA 机器上的明文数据库口令，价值通常高于在 Web 层再挖一个 RCE；而邮件凭据能直接做内部钓鱼，绕过边界防护。

横向时注意会话隔离：不同节点、不同上下文根的 cookie 不通用，拿到 token 后先确认目标系统的会话校验是"验签"还是"查库"，前者可离线伪造，后者需要同库。

凭据复用的边界要提前想清楚：域服务账号通常有登录次数限制与锁定策略，试错可能锁掉整个同步任务并留下明显日志。优先用只读查询验证有效性（LDAP 的 bind 加一次 base 搜索），确认后再谈利用。

还要区分同步方向：若 OA 与 AD 之间是单向同步（AD → OA），OA 侧的口令只是副本，改它不影响域；反之 OA 若是主账号源，OA 里的重置能力就等于域内重置能力，这条差别直接决定横向的价值排序。

## 攻击链与解题流程

五个步骤是一条单向流水线，每一步的产物就是下一步的输入：指纹给出上下文根，枚举给出可达 Servlet，注入与上传给出数据面与代码执行，最后由配置与人员信息决定横向方向。中途失败不要回头重跑同一步，先看失败分支指向哪一步，直接跳过去，这是黑盒里最省时间的走法。

每步固定成"目的 / 命令 / 失败分支"三段，是为了复现和写 WP 时不必重新推理；失败分支写的是"下一步去哪"，而不是"为什么失败"——原因留到复盘时再补。

### Step 1：指纹与入口测绘

**目的**：确认是 e-cology、确认上下文根、列出四类入口的可达性。
**命令**：`curl -i -s /wui/index.html`、`curl -i -s /login/Login.jsp`、`curl -i -s /services/`，三条对比状态码与 `Set-Cookie`。
**失败分支**：都 404 说明上下文根不是 `/`，改用 `/weaver/`、`/ecology/`、`/oa/` 前缀重测；全 302 到统一登录页说明有反代前置，转去看反代是否放行了 `/mobile/`。

### Step 2：未授权接口枚举

**目的**：找出没挂 filter 的 Servlet，拿到第一个无需凭据的 200。
**命令**：`ffuf -u /mobile/plugin/FUZZ -w mobile.txt -mc 200,500 -fr "login"`，字典取 `web.xml` 的 `url-pattern` 与 JS 里的 url 字面量。
**失败分支**：全 302 说明该前缀有 filter，换 `/services/` 与 `/api/ec/dev/`；全 404 说明 `plugin` 目录被改名，从 `/mobile/` 一级开始逐层探。

### Step 3：注入点验证

**目的**：在 XML 节点值或排序参数上确认可注入，并定后端方言。
**命令**：`sqlmap -r req.txt -p workflowid --dbms=Oracle --technique=BT --level=5`，先手工用 `and 1=1` / `and 1=2` 确认布尔位再上工具。
**失败分支**：布尔无差异但报错有 `ORA-` 说明是类型转换失败而非注入，换 `order by` 参数；两处都干净则回 Step 2 换接口，不要在原参数上死磕。

### Step 4：上传或解压 getshell

**目的**：把可执行文件写到 `/weaver/` 下的可解析目录并回读确认。
**命令**：`curl -F "filePath=../" -F "filename=x.jsp" -F "file=@x.jsp" /weaver/weaver.file.FileUpload`，随后 `curl -i /weaver/x.jsp`。
**失败分支**：回读 404 说明路径被规范化，改试 `..%2f`、双写 `....//`、或改走 zip 条目名；回读 200 但输出源码说明该目录被静态化，换到 `WEB-INF` 同级可执行目录。

### Step 5：信息收集与横向

**目的**：从配置与 `hrm` 拿凭据和人员信息，评估内网可达面。
**命令**：`grep -ri "jdbc\|smtp\|ldap" WEB-INF/prop/`、查 `hrm` 表的部门与邮箱字段、验证 SSO cookie 在兄弟域是否有效。
**失败分支**：配置被加密说明存在配置解密类，从 `weaver.general` 里找解密方法；cookie 在兄弟域无效说明各系统独立会话，转去用数据库凭据直连内网。

## 常见变体与绕过

- **Resin 分号截断**：`/mobile/plugin/x;.jsp` 在 Resin 下按 `x` 匹配 Servlet，filter 却按后缀判 `jsp`；判据是加 `;` 后 302 变 200。
- **上下文根伪装**：反代把 `/oa/` 映射到 `/weaver/`，指纹路径要跟着加前缀；判据是 `/oa/wui/index.html` 与 `/wui/index.html` 一真一假。
- **编码型穿越**：`..%2f`、`%252e%252e%2f`、`....//` 对不同层（容器 / 框架 / 业务）解码次数不同；判据是同一 payload 在回读路径里被还原成哪一级。
- **大小写与后缀白名单**：`x.JSP`、`x.jspx`、`x.jsp%00.jpg` 绕过只比对小写后缀的校验；判据是上传后回读的 `Content-Type` 是否被当成页面。
- **XML 体关键字拆分**：WAF 只查请求体字面量，用 CDATA、实体、节点拆分拼出关键字；判据是原 payload 403 而拆分后 200。
- **前端接口表泄露**：`/spa/static/js/` 下的打包文件里含全部 `url:` 与参数名，比字典准；判据是能从 JS 里搜到未在页面出现的接口。
- **多节点会话不一致**：集群里上传落到 A 节点、回读打到 B 节点，表现为"上传成功但 404"；判据是重复请求命中率波动。
- **文件监控删除**：落地 JSP 秒被删，表现为"回读时有时无"；判据是同名文件两次请求结果不同，改用解压链或不落盘的日志包含。

## 工具与脚本模板

- `curl -i`：看状态码与 `Location`、`Set-Cookie`，是区分 200/302/500 三态的主力，别用会跟随跳转的默认参数。
- `ffuf`：目录与参数枚举，`-mc 200,500 -fr` 过滤登录页回声，字典优先来自 `web.xml` 与前端 JS。
- `httpx`：批量指纹，`-title -tech-detect -sc` 一次拉出标题、技术栈与状态码，用来在一批 IP 里筛 e-cology。
- `sqlmap`：`-r` 读原始请求、`-p` 指定节点参数、`--dbms=Oracle` 锁方言、`--technique=BT` 只留布尔与时间，减少无效请求。
- `Burp Intruder`：Sniper 模式跑 `mobile/plugin` 路径字典，按响应长度排序找异常。
- `ysoserial`：在确认组件版本后生成对应链的 payload，先本地起靶验证再打目标。
- `zip 构造脚本`：条目名写 `../../weaver/x.jsp`，用 Python 的 `zipfile` 逐条写入，避免本地工具自动规范化。
- `grep -ri`：在拿到的源码或备份里搜 `jdbc:`、`smtp`、`ldap`、`password`，配置凭据比提权更快出成果。
- `nuclei`：用社区模板做初筛，只当线索不当结论，命中后必须手工复现。
- `jq`：从批量响应里抽 `fileid`、`path`、`msg`，快速定位"上传成功但路径异常"的那一条。
- `nmap -p 8080,8443 --script http-title`：先确认 OA 端口与容器特征，避免在错误端口上白跑字典。
- `mitmproxy`：抓移动端 App 的真实流量，`/mobile/plugin` 的参数名多数只能从这里看到。

```bash
# 未授权 Servlet 三态筛选：只留 200 与 500，302 单独记录
for p in $(cat mobile_paths.txt); do
  code=$(curl -s -o /tmp/b -w "%{http_code}" "/mobile/plugin/$p")
  case "$code" in
    200) echo "[HIT ] $p $(wc -c </tmp/b)" ;;
    500) echo "[IMPL] $p" ;;
    302) echo "[AUTH] $p" ;;
  esac
done
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 指纹全 404，但页面确实是 OA | 上下文根被改或反代加了前缀 | 用 `/weaver/`、`/oa/`、`/ecology/` 逐个前缀重测 |
| 上传返回成功但回读 404 | `filePath` 被后端规范化，`../` 被吃掉 | 改编码变体或改走 zip 条目名，回读必须实测 |
| 布尔注入无差异 | 参数被强制转成整数，或走了缓存 | 换到 `order by` 与 `like` 参数，或换接口 |
| 时间盲注打到站点 502 | Resin 工作线程被 `waitfor delay` 占满 | 降延迟到 2 秒以内，或改布尔盲注 |
| 命令执行无回显 | 出网被禁且无回显通道 | 走 DNS 外带或写文件到可读目录，别死等回显 |
| 登录后仍 302 | 会话绑定了 IP 或 UA | 保持同一 UA 与源 IP，或用登录接口拿到的原始 cookie |

- 验证：任何"上传成功"都必须以回读 200 且响应体为自写内容为准，返回 JSON 的 `success` 字段不可信。
- 验证：注入结论要用两种方法交叉确认（布尔 + 报错，或布尔 + 延时），单次差异可能来自缓存或分页。
- 验证：反序列化链先在本地同版本组件上跑通，再对目标发，避免把 500 当成"链不通"。
- 验证：横向用的凭据要先在低价值系统验证有效，再用于高价值目标，避免触发锁定策略。
- 验证：横向前在隔离环境确认账号的锁定阈值与登录审计，避免一次试探锁死域账号。

## 进阶方向

- Resin 与 Tomcat 对 `;`、`%2e`、多重编码的解析差异具体差在哪一层，能否构造出"容器认为是静态、框架认为是 Servlet"的路径。
- `web.xml` 里 filter 的 `url-pattern` 与 `servlet-mapping` 的交集，能否从任意文件读直接推导出完整的未授权面清单。
- `WorkflowServiceXml` 的 XML 解析器是否开了外部实体，若开了，XXE 与注入能否串成一条链。
- 配置文件的加密方式与解密类，能否在拿到 `WEB-INF` 后离线解出数据库与邮件口令。
- SSO cookie 的签发校验是验签还是查库，若是验签且密钥硬编码，能否离线伪造跨系统身份。
- `hrm` 数据模型与 AD 同步任务的调度关系，能否通过改同步配置把域内账号批量导向可控目标。
- 10.0 的 `/spa/` 打包产物里的接口清单与 9.0 的 `web.xml` 差异有多大，能否据此判断哪些老接口在升级后被保留。
- Zip Slip 在各解压实现（JDK 原生、commons-compress、ant）里的规范化差异，哪种实现只校验前缀不校验真实路径。

## 参考来源

- 泛微 e-cology 官方部署与升级手册（容器选型、目录结构、上下文根约定）
- Resin 容器配置文档（URL 解析、虚拟主机、JSP 编译缓存）
- Java Servlet 规范与 JSP 规范（filter 映射顺序、JSP 生命周期）
- XStream 反序列化安全公告与白名单机制说明
- OWASP Web Security Testing Guide（注入、文件上传、认证测试章节）
- OWASP Top 10（未授权访问与身份认证失效的风险描述）
