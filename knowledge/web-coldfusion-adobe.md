---
title: "CTF Web - ColdFusion 与 Adobe 中间件攻击面"
categories: ["web"]
topics:
  - "CFML 引擎与 Administrator 面"
  - "CFC/WDDX 反序列化与表达式注入"
  - "FCKeditor 与 CKFinder 残留"
  - "Neo4j/Lucee 与补丁绕过"
signals:
  - "响应里出现 CFID/CFTOKEN cookie 或 .cfm/.cfc 路径"
  - "端口 8500 可访问 CFIDE/administrator"
  - "错误页含 ColdFusion、Lucee 或 Railo 版本号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - ColdFusion 与 Adobe 中间件攻击面

> **适用版本**：ColdFusion 8–2025、Lucee 4.5/5.x/6.x、Railo 4.x、内置 Tomcat 7–10 与 JRun 容器
> **最后更新**：2026-12-13
> **覆盖**：引擎指纹与版本、Administrator 登录与部署面、表达式与模板注入、WDDX/AMF 反序列化、CKFinder/FCKeditor 上传、CFIDE 移除后的未授权 API 绕过
> **参考**：Adobe ColdFusion 安全公告、CFML 语言参考、Lucee 官方文档、WDDX 规范 1.0、OWASP 反序列化备忘单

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

- **判读一**：`CFID` 与 `CFTOKEN` 成对下发只证明这是 CFML 引擎，不区分 Adobe、Lucee、Railo，发行版要靠目录与堆栈包名分流。
- **判读二**：`.cfm` 能执行而 `.cfc` 报错，说明组件解析或 `access` 声明有问题，不代表代码执行面不存在。
- **判读三**：`/CFIDE/administrator/` 返回 200 只说明管理入口在，能否登录取决于 `password.properties` 与前置代理。
- **判读四**：错误页回显堆栈是 CF 的默认行为（`Debugging Settings` 里的 `Enable Robust Exception Information`），堆栈会同时给出绝对路径与版本。
- **判读五**：上传目录返回 200 不等于能执行，要分清"文件写进去了"与"容器把该目录当 CFML 模板解析"这两件事。
- **判读六**：报错页里 `#` 是否被替换、堆栈是否给出模板绝对路径，决定先走表达式注入还是先做 LFI 读源码。

- 看到 `Set-Cookie` 同时下发 `CFID`/`CFTOKEN`，说明引擎在维护 CF 会话，下一步分别打 `/CFIDE/administrator/`、`/lucee/`、`/railo-context/` 三条路径判发行版。
- 看到 URL 形如 `/index.cfm?fuseaction=xxx`，说明是老式 fusebox 路由，下一步枚举 `fuseaction` 取值找未授权的 admin action。
- 看到 `Server: Apache-Coyote/1.1` 或 `JRun` 而不含 CF 版本，说明版本被应用层吞掉，下一步用错误页与 `/CFIDE/scripts/` 下静态文件的注释判定。
- 看到 500 页出现 `coldfusion.runtime.TemplateProxy` 或 `lucee.runtime` 包名，说明堆栈可读，下一步按行号定位被拼接的变量。
- 看到 `/CFIDE/scripts/` 目录可列或返回 `wddx.js`，说明 CFIDE 未被裁剪，下一步试 `enter.cfm` 的 `locale` 参数与 WDDX 面。
- 看到 `/flex2gateway/` 或 `/messagebroker/amf` 返回 `Content-Type: application/x-amf`，说明 BlazeDS/LCDS 在跑，下一步做 AMF 反序列化。
- 看到 `;jsessionid=` 出现在 `.cfm` 前后，说明前面是 Tomcat 容器，下一步用 `;` 与大小写变形绕 WAF 的扩展名规则。

一轮最小探测，逐条留输出作为证据：

```
for p in /CFIDE/administrator/ /lucee/ /railo-context/ /CFIDE/scripts/ /flex2gateway/ /messagebroker/amf; do
  curl -s -o /dev/null -w "%{http_code} %{size_download} $p\n" "$T$p"
done
curl -s -D - -o /dev/null "$T/" | grep -i 'set-cookie\|x-powered-by'
```

## 核心知识点

### 1. 识别与版本：cookie、扩展名与管理入口

- `CFID` 是自增整数、`CFTOKEN` 是随机整数，由 `clientmanagement`/`sessionmanagement` 下发；只出现 `CFID` 而无 `CFTOKEN` 常见于显式 `<cfcookie>` 或仅 session 配置。
- `CFGLOBALS` 与 `CFCLIENT_*` 是另外两个 CF 保留 cookie，出现即说明应用用了 client 作用域，反序列化面随之出现。
- `.cfm` 是模板、`.cfc` 是组件；部分发行版也解析 `.cfr` 与 `.cfml`。URL 里出现 `/admin/login.cfm/` 这种尾斜杠形态，说明请求交给了 Tomcat 的 path-parameter 解析。
- `/CFIDE/administrator/` 是 Adobe 的管理器入口，200 时页面标题含 `ColdFusion Administrator`，未登录会重定向到 `index.cfm` 或 `enter.cfm`。
- `/CFIDE/scripts/` 是无鉴权静态目录，其下 `wddx.js`、`CF_RunContent.js` 的注释里带版本；即便目录 403，也说明 CFIDE 结构还在。
- `/CFIDE/scripts/CF_RunContent.js` 的首行注释带产品名与 build 号，早于任何登录动作就能取到版本，是最省事的指纹来源。
- `Server` 头通常只有 `Apache-Coyote/1.1`、`JRun`、`nginx`，不含 CF 版本；版本从错误页的 `ColdFusion 2021,0,10,3247` 或登录页底部取得，第四段是 build 号。
- 部分镜像保留 `X-Powered-By: ColdFusion`，与 `Server` 头并列出现时可直接确认发行方，不必再猜。
- Lucee 的入口是 `/lucee/`，管理页在 `/lucee/admin/web.cfm` 与 `/lucee/admin/server.cfm`，另有 `/lucee/tests/`、`/lucee/express/` 等诊断页。
- Railo 的入口是 `/railo-context/`，管理页在 `/railo-context/admin/web.cfm`，指纹还包括错误页里的 `Railo` 字样与 `railo_` 前缀 cookie。
- 8500 是 CF 独立安装的默认 HTTP 端口、8501 是 HTTPS，走 JRun 内置容器；端口只是提示，CTF 常映射到 80 或 8080，必须实测。
- `/CFIDE/administrator/logging/` 的页面直接给出日志目录与文件名，是路径信息的第一来源，也常被留作健康检查。
- `/CFIDE/main/`、`/CFIDE/wizards/` 与 `/CFIDE/componentutils/` 是 CF Studio 时代遗留，装完不删，是 CFIDE 裁剪后的主要残余面。
- 有些镜像删了 `/CFIDE/` 根目录却保留 `CFIDE/scripts/ajax/`，因为 FCKeditor 引用它；于是上传面在管理面消失后依然存活。
- 大小写本身就是指纹：Linux 上 `/cfide/` 返回 404 而 `/CFIDE/` 返回 200，Windows 上两者同响应，可据此推断部署系统。
- 版本决定利用路线：2021 与 2023 的 `Update` 级别决定 WDDX 与 `cfobject` 是否启用类白名单，老版本则基本不设防，先看 build 号再选 payload。
- 判定纪律：cookie 只用来确认"是 CFML"，目录用来确认"哪个发行版"，错误页用来确认"哪个 build"，三者缺一不要直接下结论。

### 2. Administrator 与部署：口令、LFI 与计划任务

- `/CFIDE/administrator/` 的登录表单提交到 `enter.cfm`，字段是 `password`、`requestedURL` 与 `locale`；老靶机常见组合是空口令或 `admin`。
- 隐藏字段 `requestedURL` 的值会拼进登录后的跳转，未做白名单时可作开放重定向，老版本还能借它跳到未授权页面。
- 凭据落盘在 `cfusion/lib/password.properties`（Windows 为 `C:\ColdFusion2021\cfusion\lib\`），内容形如 `password={DES}<hex>`、`salt=<hex>`、`encrypted=true`。
- `{DES}` 的算法是 salt 参与的 DES/ECB 加密后再十六进制，可离线爆破，百万级字典通常秒级出结果；老格式 `{SHA}` 则是对 `password + salt` 直接做 SHA1。
- `enter.cfm?locale=../../../../../../../../etc/passwd` 是经典 LFI：`locale` 未校验就被拼进资源包路径；老版本接受 `%00` 截断，新版本对含 `..` 的值直接拒绝。
- 登录成功后会话 cookie 前缀是 `CFAUTHORIZATION_<应用名>`，只带 `CFID` 会被判为未登录，这是脚本登录失败最常见的原因。
- `password.properties` 被删或权限置零时，入口回 `Administrator access is disabled`，此时在线爆破完全无效，应立刻转未授权 API。
- 登录后 `Scheduled Tasks` 是最快的写文件原语：新建任务，`File` 指向已上传的 `.cfm` 绝对路径或 `URL` 指向自控 HTTP，`Interval` 设一分钟再点 `Run`。
- 任务的执行目录是 `cfusion/bin`，相对路径的 `File` 会以它为基准，写文件或引用脚本时必须写绝对路径。
- `Run now` 只对已保存的任务生效；`URL` 不可达时任务停在 `Not Run`，结果页会给出失败原因，可当 SSRF 的盲区回显。
- 任务本身也能直接执行可执行文件，`Command` 填 `cmd.exe /c ...` 或 `Executable` 填 `/bin/sh`，从而绕过 CFML 沙箱对 `cfexecute` 的限制。
- `CFIDE/administrator/logging/` 的 `Logging Settings` 可改 `Log Directory`，指到 webroot 后错误日志可被直接下载，日志名形如 `exception-<yyyymmdd>.log`，内含模板路径与行号。
- `Debugging & Logging` → `Debugging Settings` 打开 `Enable Robust Exception Information` 后，任何 500 页都回显绝对路径、SQL 与变量 dump。
- `Data & Services` → `Data Sources` 可让 CF 连任意 JDBC URL，MySQL 驱动带上 `allowLoadLocalInfile`、`autoDeserialize` 之类的参数即为反序列化入口。
- `Security` → `Sandbox Security`（2021 起称 `Administrator Sandbox`）限制 `cfexecute`、`cffile` 的可写目录，落盘失败时先查这一项。
- `password.properties` 也能被 LFI 直接读走，拿到 `{DES}` 与 `salt` 后离线爆破比在线爆破可靠得多。
- 管理员被显式关闭时 `CFIDE/administrator/` 会返回 `Administrator access is disabled`，此时转 `/CFIDE/adminapi/` 的未授权方法。
- 部署形态决定路径：独立安装是 `cfusion/`，J2EE 部署是 `CFIDE/` 下的 war 展开目录，写文件前先确认是哪种。

### 3. 表达式与模板注入

- CFML 用 `#...#` 作插值定界符，`<cfoutput>#var#</cfoutput>` 在渲染阶段求值；用户输入若被拼进模板再渲染一次，就等价于模板注入。
- `evaluate("...")` 把字符串当表达式求值，`evaluate("createObject('java','java.lang.Runtime').exec('id')")` 直接执行；凡把用户输入拼进 `evaluate` 的点都是 RCE。
- `iif(condition, "trueExpr", "falseExpr")` 与 `de()` 也是延迟求值：字符串要到条件命中时才解析，属于同一类风险。
- `<cfinclude template="#url.page#">` 与 `<cfmodule template="#request.tpl#">` 的模板路径可控时是 LFI/RFI；`template` 支持绝对路径与 `file://`，也能指向 CFIDE 下的内置模板去触发别的 gadget。
- `template` 里的 `..` 由 CF 自己解析而容器不参与规整，所以经过容器层的路径 WAF 未必能拦到，这是它比普通 LFI 更凶的地方。
- `cfinclude` 指向不存在的文件时抛 `TemplateNotFoundException` 并回显完整路径，可当目录探测原语。
- `<cfquery>` 里 `#` 同样是插值：`##` 是字面量 `#`，`#var#` 是变量。开发者写 `WHERE name='#name#'` 时，`name` 中的 `#` 会被再解析，构成二次注入。
- `cfquery` 的 `datasource` 属性可控即可连任意数据库；配 `dbtype=ODBC` 与 `drivername` 还能加载任意 JDBC 驱动。
- `<cfset>` 中直接写 `#expr#` 与调用 `evaluate` 等价；`<cfset x="#url.a#">` 只是赋值，但 `x` 若随后进入求值就仍是二次求值。
- `<cfif url.a is "x">` 的比较值不执行，而 `<cfif evaluate(url.a)>` 会执行；两者语法相近，审计时不能混为一谈。
- `cfparam` 的 `default` 不执行代码，但它会做类型转换，类型错配时的异常信息会带出变量名与值，是定位注入点的快照。
- `cfargument` 与 `cfproperty` 的 `type` 校验只在 CFC 调用路径生效，直接请求 `.cfm` 传参可绕过校验。
- `encodeForHTML`、`encodeForJavaScript` 只做输出编码，不阻止 `#` 进入模板编译阶段；判断注入要找 `#` 被编译的位置，而不是输出位置。
- `cfthread` 里的求值在独立线程执行，报错不进当前响应；用它做 blind 型命令执行要靠写文件或回连取结果。
- `application.cfm` 与 `Application.cfc` 在每个请求前执行，能写其中任一文件即全站持久化，优先于一次性的 shell。
- 模板编译产物缓存在 `cfusion/wwwroot/WEB-INF/cfclasses/`，文件名为 `cf_<hash>_class`；能读目录时可据 mtime 判断哪些模板被访问过。
- 引擎差异：Adobe 的报错前缀是 `coldfusion.runtime`，Lucee 是 `lucee.runtime`，Railo 是 `railo.*`，从堆栈包名可直接判定发行版。
- 判定顺序：先证明 `#` 被求值（算术回显），再证明能调函数（时间戳/`now()`），最后才上 `Runtime.exec`，一次到位容易把沙箱拒绝误判成注入失败。

### 4. 反序列化与 WDDX

- WDDX 是 XML 结构化数据格式，报文为 `<wddxPacket version="1.0"><header/><data>...</data></wddxPacket>`；`wddx2cfml`、`cfwddx action="wddx2cfml"` 与 `<cfwddx>` 都会反序列化。
- `<var name="...">` 决定结构体键名，`<struct>`、`<array>`、`<recordset>`、`<binary>` 是复合类型；`<binary>` 走 Base64 解码，`<recordset>` 会按列类型反射实例化对象。
- `<recordset>` 需要 `fieldnames` 与 `fieldtypes` 两个属性，类型串里的类名同样参与反射，是类名注入的第二个入口。
- 反序列化时引擎按包内类型名解析 Java 类并调用 setter，classpath 上的第三方库（commons-collections、xalan）与 JDK 内置链都能成为 gadget 源。
- 判据：把 `<string>` 换成 `<binary>`，或把键名改成一个不存在的类名，看错误页是否抛 `ClassNotFoundException`、`InstantiationException`；能抛就说明类名确实进了反射。
- 入口侧过滤常只匹配字符串 `<wddxPacket`，用注释节点或调整属性顺序把报文打散即可绕过。
- `deserializeJSON` 不做类实例化，`deserializeCFML` 与 `wddx2cfml` 才做；别把前者当反序列化面去测，会白费时间。
- `cfwddx action="cfml2wddx"` 能把服务端对象序列化回来，先看目标引擎的字段命名与类型编码，再照着构造 payload。
- `cfobject type="java" class="..."` 与 `createObject("java", ...)` 能加载任意类并调静态方法；`class` 来自用户输入时，任意类加载直接成立。
- `cfobject type="webservice" webservice="..."` 会拉取 WSDL 并生成代理，既是 SSRF，也是 WSDL 中 `xsd:anyType` 的反序列化面。
- CFC 的 `access="remote"` 方法可被 HTTP 直接调用：`/x.cfc?method=foo&arg=1`，GET 与 POST 均可，参数按 `ArgumentCollection` 绑定。
- 同一批 `remote` 方法还会以 SOAP 形式暴露，`?wsdl` 能枚举全部方法签名；`/CFIDE/services/` 是另一条等价入口，常被用来绕过对 `?wsdl` 的过滤。
- AMF（Action Message Format）端点 `/flex2gateway/` 与 `/messagebroker/amf` 接受 AMF0/AMF3 二进制，其中 `TypedObject` 可携带任意远端类名，属于客户端反序列化入口。
- AMF 响应的 `Content-Type` 是 `application/x-amf`；用 AMF3 的 `ByteArray` 可内嵌任意字节，绕过只检查 XML 的 WAF。
- `TypedObject` 不带 `traits` 时，部分实现会回退到 Java 原生序列化，正好绕开类白名单，构造时优先试这种残缺形态。
- `_cf_client` cookie 承载 client 作用域的序列化数据，凡能从 cookie 恢复对象的作用域都值得试写恶意序列化串。
- 反序列化成立的最低证据是对象进了 session/client/application 作用域且能被页面 dump 出来，仅触发异常不算打通。
- 引擎实现不同：Adobe 用自家 WDDX 解析器，Lucee 用 `lucee.runtime.wddx`，Railo 用 `railo` 包，类名白名单的宽松度也因此不同。

### 5. 组件与上传：CKFinder 与 FCKeditor

- CKFinder 的 connector 是 `/cfide/ckfinder/connector?command=FileUpload&type=Images&currentFolder=/`，文件字段名 `upload`，受 `config.cfm` 里的 `ResourceType` 白名单约束。
- `type` 参数决定用哪套白名单，把它改成 `Files`、`Flash` 或服务端未定义的 type 时，部分版本会回落到"无扩展名限制"分支。
- `command=GetFolders` 与 `GetFiles` 是未授权列举原语，先用它们摸清 `currentFolder` 的真实取值，再谈穿越。
- `currentFolder` 必须以 `/` 开头，缺斜杠直接报参数错误，这一点常被误判成"目录不可写"。
- 白名单按后缀比较，`x.cfm;.jpg`、`x.cfm.jpg`、`x.jpg.cfm%00.png` 三种顺序在版本间命中不同分支，需要逐个试。
- 若 `resourceType` 配置允许 `.cfm`（为了"在线预览模板"），上传即 RCE；判据是上传后 `GET /userfiles/files/x.cfm` 返回自己写的输出。
- FCKeditor 的上传端点是 `/cfide/scripts/ajax/FCKeditor/editor/filemanager/connectors/cfm/upload.cfm?Type=File`，`Type` 取 `File`、`Image`、`Flash`、`Media`。
- `Type` 不在配置列表时返回 `Invalid type`；上传成功时返回的 `OnUploadCompleted` 回调里带随机数前缀，可与失败响应区分。
- 返回体 JSON 里 `uploaded` 与 `error` 字段同时存在，只有 `uploaded=1` 且 `error` 为空才算成功，别只看 HTTP 200。
- 文件名清洗只替换 `../` 与空字节时，`..%2f`、`..\`、`....//` 仍能穿越 `currentFolder` 到 webroot。
- Windows 上文件名保留原始大小写但比对不敏感，`.CFM` 可绕开只匹配小写的黑名单；Linux 上则要换 `;` 与 `%2e` 形态。
- `<cffile action="upload" destination="...">` 的 `destination` 可控即任意目录写；`accept` 属性只比对客户端提交的文件名后缀，不检查内容。
- `<cffile action="write" file="...">` 在沙箱关闭时可写任意绝对路径，配 `.cfm` 扩展名直接落地；`nameconflict="Overwrite"` 还能覆盖既有模板，比新建更隐蔽。
- `<cfcontent action="upload">` 的文件落在 `cfusion/tmp`，可用 `<cfdump>` 的 `output` 属性或 `cfdirectory` 把它读回。
- `cfdocument` 与 `cfpdf` 的 `source` 可控时能读服务器本地文件，因为渲染器会解析 `file://` 与本地路径。
- 上传目录能否执行取决于容器映射：`/CFIDE/` 大小写不敏感，`/userfiles/` 默认不禁止 `.cfm` 执行，两者都是落地首选。
- 落地判定要连做两次：先 `HEAD` 看 `Content-Type`，再 `GET` 看是否为自己写入的标记，避免把自定义 404 页当成成功。

### 6. 补丁绕过与横向移动

- 补丁删掉 `/CFIDE/administrator/` 后，`/CFIDE/componentutils/`（组件浏览器）仍能列目录并读组件源码，是源码泄露的第一入口。
- 组件浏览器按 `?path=` 取模块名，路径未规范化即可读 webroot 之外的任意 `.cfc`，泄露业务方法名与参数表。
- `/CFIDE/adminapi/` 暴露 `administrator.cfc`、`accessmanager.cfc` 等 `access="remote"` 接口，部分方法不校验登录态即可改配置，例如关沙箱、加数据源。
- 这些 `adminapi` 调用不走登录页，某些版本只校验 `CFAUTHORIZATION` cookie 是否存在、不校验其有效性，伪造空值即可。
- 只读方法（取版本、取系统信息）常被留作健康检查，正好当版本探针，且返回 JSON 可解析。
- `/CFIDE/main/` 与 `/CFIDE/wizards/` 在旧版是文件管理器与安装向导，向导未走完会留下可写的配置文件。
- `/CFIDE/scripts/` 虽是静态目录，但其下 `ajax/` 的 JS 会带出内部 API 名与路径，是测绘清单的现成来源。
- `_cf_client` 与 `_cf_` 前缀是 CF 的保留命名空间，值被反序列化恢复时即触发 gadget，写入前要确认作用域的序列化格式。
- 版本比对要看 build 号而非主版本：同一主版本里往往只有某几个 build 修了 WDDX 白名单，主版本相同不代表同类。
- Tomcat 对 `*.cfm` 的 servlet 映射在 `/x.CFM`、`/x.cfm/`、`/x.cfm;.jpg`、`/x.cfm%00.jpg` 上各版本行为不一致，这组变形是测解析差异的标准样本。
- `;` 之后被当作 path parameter，Tomcat 会剥掉再匹配扩展名，而前置 WAF 常按原始 URI 判后缀，两者差异就是绕过点。
- `%2e%2e%2f` 在容器 `normalize` 阶段才解码，WAF 只解一次时可用 `%252e` 双写穿过。
- `CFIDE` 路径大小写：Windows 部署不敏感、Linux 敏感；在 Linux 上打 `cFiDe` 会 404 却仍能确认文件系统语义，反过来可用来判断目标 OS。
- 沙箱禁用 `cffile` 后，`cfdirectory`、`cfhttp`、`cfftp` 常未被一并禁掉，横向读取与 SSRF 依然成立。
- 横向优先看 `cfusion/lib/neo-datasource.xml`，里面存着数据库账号与密码，能读即拿到下游库。
- `neo-*.xml` 系列（`neo-security.xml`、`neo-cron.xml`、`neo-logging.xml`）集中在 `cfusion/lib/`，是配置面与凭据面的汇聚点。
- 再往横向是 Tomcat manager，账号在 `cfusion/runtime/conf/tomcat-users.xml`，路径随安装方式在 `cfusion/` 与 `CFIDE/` 之间摆动，两边都要试。

## 攻击链与解题流程

### Step 1：确认引擎与发行版

**目的**：确定是 Adobe、Lucee 还是 Railo，并拿到可对应补丁的版本号。
**命令**：`curl -s -D - -o /dev/null "$T/"` 看 `Set-Cookie`，再逐个打 `/CFIDE/administrator/`、`/lucee/`、`/railo-context/`、`/CFIDE/scripts/`。
**失败分支**：全部 404 而 `.cfm` 仍能执行，说明 CFIDE 被裁剪，转 `componentutils`、`adminapi` 与错误页堆栈。

### Step 2：取版本与配置路径

**目的**：拿到具体 build 号与 `password.properties`、`neo-*.xml` 的位置，为爆破和 LFI 做准备。
**命令**：用错类型参数触发 500 读堆栈：`curl -s "$T/x.cfm?n[]=1"`，再打 `/CFIDE/adminapi/administrator.cfc?method=getVersion`。
**失败分支**：堆栈被关，改从 `/CFIDE/administrator/logging/` 的日志页与静态 JS 注释推断版本。

### Step 3：进 Administrator 或走未授权 API

**目的**：拿到管理员会话，用计划任务把权限换成一个稳定的写文件原语。
**命令**：`curl -s -c j -d 'password=admin&locale=en' "$T/CFIDE/administrator/enter.cfm"`，成功应返回 302 且 `j` 里有 `CFAUTHORIZATION_*`。
**失败分支**：回 `Invalid password` 就转 `password.properties` 的 `{DES}` 离线爆破；入口 404 就转 `adminapi` 的未授权方法。

### Step 4：换执行原语

**目的**：绕过沙箱，把 CFML 层能力落成系统命令执行。
**命令**：`curl -s "$T/x.cfm?p=%23evaluate(%22createObject('java','java.lang.Runtime').exec('id')%22)%23"`。
**失败分支**：`evaluate` 被沙箱拦，改 `cfexecute` 的 `name="/bin/sh"`；再不行走 CKFinder 或 FCKeditor 上传。

### Step 5：落地与横向

**目的**：把一次性执行变成可复用回连，并横向到数据库与内网。
**命令**：写 `shell.cfm` 到 `/CFIDE/scripts/` 或上传目录，用 `cfexecute` 起回连，再读 `neo-datasource.xml` 取库凭据。
**失败分支**：目录不可写则用 `cfhttp` 打内网管理面与元数据地址，把 SSRF 当横向跳板。

## 常见变体与绕过

- **CFIDE 目录被删**：管理面消失但 `componentutils` 与 `adminapi` 仍在；判据是这两条路径不返回 404。
- **Lucee 无 CFIDE**：管理面搬到 `/lucee/admin/`，且默认允许 `createObject("java")`；判据是 `/lucee/` 返回 200 且带 admin 跳转。
- **Railo 兼容层**：`/railo-context/admin/` 与旧 CF 标签共存；判据是错误页出现 `railo` 包名。
- **WAF 只拦小写扩展名**：用 `.CFM`、`.cfm;`、`.cfm%20` 变形进 CF servlet；判据是变形请求 200 且真被执行。
- **上传只许静态类型**：改 `ResourceType` 或穿越目录比硬塞 `.cfm` 更有效；判据是响应里的 `currentFolder` 被改写。
- **沙箱禁了 cffile**：`cfdirectory`、`cfhttp`、`cfftp` 未同步禁用，用 HTTP 打内网与读 UNC 路径；判据是 `cfhttp` 带回响应体。
- **AMF 端点仍开**：`/flex2gateway/` 未鉴权就收 AMF 载荷；判据是响应 `Content-Type: application/x-amf` 而非 HTML 错误页。
- **堆栈被关**：自建探针页用 `cfcatch` 输出 `cftrace` 与 `cfdump`；判据是探针能反射出版本字符串。

## 工具与脚本模板

    - `curl -s -D - "$T/"`：首包读 `Set-Cookie` 的 `CFID`/`CFTOKEN`，确认 CFML 会话管理。
    - `nmap -p8500,8501 -sV`：CF 独立安装的默认 HTTP/HTTPS 端口与 JRun 指纹。
    - `nuclei` 的 coldfusion 模板集：覆盖 CFIDE 探测、`enter.cfm` LFI、WDDX 面，适合首轮跑。
    - `ffuf -w cfide.txt -u "$T/FUZZ"`：字典用官方目录结构（`componentutils`、`adminapi`、`ckfinder`、`wizards`）。
    - 口令解密脚本：输入 `{DES}` 值与 `salt` 做离线破解，字典优先 `admin`、`password`、`coldfusion`。
    - `ysoserial` 类工具：生成 commons-collections 链，配合 WDDX 或 AMF 的类名注入使用。
    - `amf3py` 或手写 AMF0：构造 `TypedObject` 携带远端类名，打 `/flex2gateway/`。
    - `Burp Suite`：把 `;`、大小写、`%2e` 变形放一组，一次测完扩展名规则的差异。
    - `cfr` 或 `javap`：反编译下载到的 `.cfc` 与 CFIDE jar，找未授权的 `remote` 方法。
    - `grep -r 'access="remote"' .`：源码泄露后批量列出可远程调用的方法名与参数表。
    - `tcpdump -i any -A port 8500`：抓 CF 明文流量，确认 `;jsessionid` 与真实模板路径。
    - 自检脚本模板（判 `enter.cfm` 与 LFI）：

```
import requests
BASE = "SCHEME://target"
r = requests.get(BASE + "/CFIDE/administrator/enter.cfm",
                 params={"locale": "../../../../../../../../etc/passwd"}, timeout=5)
print(r.status_code, r.text[:200])
r = requests.post(BASE + "/CFIDE/administrator/enter.cfm",
                  data={"password": "admin", "locale": "en"}, timeout=5, allow_redirects=False)
print(r.status_code, r.headers.get("Location"), r.cookies.get_dict())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `/CFIDE/administrator/` 返回 404 就判无 CF | 补丁删了 CFIDE，或反代拦了该前缀 | 打 `.cfm` 与 `componentutils`、`adminapi` 确认引擎仍在 |
| `enter.cfm` 返回 302 但后续请求未登录 | 会话 cookie 名不是 `CFID`，或没跟 `CFAUTHORIZATION_*` | 抓两条 cookie，用 `-b` 显式带上再请求管理页 |
| WDDX 或 AMF 载荷只回 500 | 类名不在 classpath，或沙箱拦了 `createObject` | 换 JDK 内置链，或改走 `cfobject type="java"` |
| 上传返回 200 但访问不到文件 | `currentFolder` 被规整，文件落到 webroot 之外 | 读响应里的 `currentFolder`，用 `..%2f` 穿越或改 `cffile` 绝对路径 |
| `cfexecute` 无输出 | 沙箱只放行绝对路径，`name` 未写全 | 用 `/bin/sh -c` 包装，或改 `cffile` 写脚本由计划任务触发 |
| 大小写变形请求全 404 | 目标是 Linux 文件系统，路径区分大小写 | 只在 Windows 上试 `cFiDe`，Linux 改测 `;` 与 `%2e` 编码差异 |

- 验证：`.cfm` 执行能力要用自写输出证明（`<cfoutput>#1+1#</cfoutput>` 回 `2`），不能只看 200。
- 验证：管理员会话必须能打开 `logging/` 或 `debugging/` 页，否则只是拿到一个无效 cookie 壳。
- 验证：反序列化成功要看到对象进作用域并 `cfdump` 出键名，仅抛异常属失败。
- 验证：上传落地后连发两次 `GET`，第二次仍回自己写的标记才算稳定，避免命中静态缓存。
- 验证：补丁绕过要在同一目标上同时给出原路径 404 与变形路径 200，单次 200 不算证据。

## 进阶方向

- `neo-cron.xml` 与 `neo-datasource.xml` 里 `{AES}` 加密字段在拿到 seed 后如何解密，seed 存在哪里。
- Lucee 5/6 的 `LUCEE_ADMIN_PASSWORD` 与 `lucee-server.xml` 口令格式与 Adobe 的 `{DES}` 差异。
- AMF3 的 `Externalizable` 与 `ByteArray` 组合在 BlazeDS 与 LCDS 上的 gadget 差异。
- Tomcat 9/10 的 `RemoteIpValve` 与 CF servlet 映射表在 `;` 参数上的解析先后顺序。
- CF 2021/2023 的 `Administrator Sandbox` 默认白名单变化，哪些标签仍能越过沙箱限制。
- `_cf_client` cookie 的序列化格式在 Adobe 与 Lucee 上是否兼容，能否跨引擎互打。
- JDK 17 强封装之后 WDDX 反序列化还剩哪些可用链，`--add-opens` 如何影响 CF 启动参数。
- 从 `cfclasses` 编译产物反推模板源码的可行性，行号表与常量池能还原到什么粒度。

## 参考来源

- Adobe ColdFusion 官方安全公告与加固指南
- CFML 语言参考（标签、函数与表达式求值语义）
- Lucee 官方文档（Administrator、扩展与运行时结构）
- WDDX 规范 1.0（数据类型与 XML 映射）
- OWASP 反序列化与文件上传备忘单
- Tomcat 配置参考（servlet 映射与 URI 归一化）
