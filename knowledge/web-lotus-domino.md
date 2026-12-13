---
title: "CTF Web - Lotus Domino 与协作平台攻击面"
categories: ["web"]
topics:
  - "Domino 的 URL 与数据库访问模型"
  - "NSF/NSFDB 与视图解析"
  - "iNotes/WebMail 认证链"
  - "已泄露口令与 ID 文件"
signals:
  - "响应头含 Lotus-Domino 或路径以 .nsf/.ntf 结尾"
  - "存在 /names.nsf、/webadmin.nsf、/mail/*.nsf 等入口"
  - "登录页出现 iNotes、Domino Web Access 字样"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Lotus Domino 与协作平台攻击面

> **适用版本**：Domino/Notes 6.5 – 12.0.2（含 HCL Domino 11/12），iNotes 与 Domino Web Access 组件
> **最后更新**：2026-12-10
> **覆盖**：URL 调度与 `?Open` 命令、NSF 容器与视图公式、iNotes 认证链与 cookie、`?OpenAgent` 代理面、ID 文件与 `HTTPPassword`、默认库枚举与 ACL 判读
> **参考**：HCL Domino Designer Help、Domino Administrator Guide、LotusScript Language Reference、iNotes Web Access 部署指南、OWASP Web Security Testing Guide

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

- `Server: Lotus-Domino` 一出现，后续所有动作都按「数据库 → 视图 → 文档 → 代理」四级定位组织，不再按文件路径思考。
- `.nsf` 不是磁盘文件而是 HTTP 任务的数据库选择器，用错命令（例如对它用 `?OpenFile`）会得到 500 而不是 404。
- 协作平台的默认库在安装时就落地，`names.nsf` 匿名可读几乎等价于全站账号泄露，优先级高于任何目录爆破。
- Domino 的库 ACL 与视图 ACL 是两层，库能读不代表 `($Users)` 能读，判读时必须分开测。
- 报错页措辞比状态码更能区分「不存在」与「无权限」：`Database not found` 是不存在，`You are not authorized` 是 ACL 拒绝。
- 版本决定攻击面：6/7 有 `/servlet/`，8/9 有 iNotes 与 `webadmin.nsf`，10 以后 `?OpenAgent` 默认收紧但仍受应用配置影响。

- 看到 `Server: Lotus-Domino` 或 `X-Powered-By: Domino`，说明前端是 Domino 的 HTTP 任务，下一步抓 `/` 与一个不存在的库看 404 页签名，确认大版本。
- 看到 URL 以 `.nsf` / `.ntf` 结尾，说明请求被 NSF 处理器接管，下一步用 `?OpenDatabase` 取库标题并观察 ACL 行为。
- 看到 `/names.nsf`、`/webadmin.nsf`、`/mail/<user>.nsf` 任一返回 200，说明默认库未加固，下一步试 `?OpenView&Start=1&Count=100`。
- 看到登录页出现 `iNotes`、`Domino Web Access` 字样，说明 WebMail 组件在跑，下一步抓 `/names.nsf?Login` 的表单字段与 `action` 目标。
- 看到 `Set-Cookie: DomAuthSessId=` 或 `LtpaToken=`，说明匿名会话已建立，下一步带该 cookie 直接请求 `/mail/<user>.nsf`。
- 看到 404 页里出现 `?Open` 或 `/$defaultview` 提示，说明存在默认视图回退，下一步用视图名探测配合 `$Default` 排除假阳性。

## 核心知识点

### 1. URL 模型与请求调度

- Domino 的 URL 是 `/<数据库>/<视图>/<文档>?<命令>` 三段式，`.nsf`（数据库）与 `.ntf`（模板）后缀只是命名习惯，真正分派在 HTTP 任务的 URL 解析器里。
- `?OpenDatabase` 打开库并返回标题页，`?OpenView` 打开视图，`?OpenDocument` 取单篇文档，`?OpenForm` / `?OpenFrameSet` 拿表单与框架集。
- `?OpenAgent` 调服务端代理（LotusScript 或 Java），`?OpenElement&ElementType=` 按类型取设计元素，`?OpenAbout` 返回关于页。
- 读写动词成对出现：`?ReadForm` 渲染可编辑表单，`?SaveDocument` 提交新文档，`?EditDocument` 进入编辑态，`?DeleteDocument` 删文档。
- `/$defaultview` 表示未指定视图时用库的默认视图，是匿名枚举的起点；`?OpenView&Start=1&Count=N` 分页，`&ExpandView` 展开分类。
- `/!!/` 前缀进入 Domino 的命令调度器，`/!!/` 之后接 `?Open` 命令，这一段常被只匹配 `/<库>.nsf` 形态的 WAF 规则放过。
- 静态资源路径固定：`/icons/`（主题图标）、`/domjava/`（Java 支撑类与 applet）、`/download/`（附件下载）、`/domcfg.nsf`（登录配置库）。
- 查询串的键大小写不敏感，`?openview` 与 `?OpenView` 等价；`&` 与 `;` 在多数版本上都当参数分隔符。
- 同一文档有三种寻址：`/<视图>/<UNID>?OpenDocument`、`?OpenDocument&UNID=`、`?OpenElement&ElementType=0`，最后一种最常被鉴权漏掉。
- 缺参数的 `?Open` 会回退到默认动作并返回 200，看到「200 但内容为空」不要判成功，先对比带全参数的响应。
- `?OpenFile`、`?OpenImageResource`、`?OpenTemplate` 读的是设计元素与模板文件，历史上是任意文件读的高发点。
- 版本指纹优先看 404 页措辞与 `/icons/` 下的文件名，`Server` 头只能给出「Domino」而给不出大版本。
- `Accept-Language` 与 URL 里的 locale 段会改变错误页语言，多语言包是否安装也能反推版本区间。
- 表单提交的 `action` 一律带 `?OpenForm&Seq=`，从 HTML 里提取 `action` 就能还原「库 — 表单 — 视图」的映射。
- 用 `OPTIONS` 或 `HEAD` 探 `.nsf`，Domino 对这两类方法常返回与 `GET` 不同的 ACL 判定，可用来交叉验证权限。
- 同一台服务器上的 `catalog.nsf` 有 `$Servers` 视图，能列出集群内全部 Domino 域名与版本，是横向入口。

### 2. NSF 数据库与视图解析

- NSF 是 OLE 复合文档式容器：文档、设计元素（视图/表单/代理）、ACL 与全文索引全在同一个文件里。
- `$View` 是视图的设计元素，内含选择公式（如 `SELECT @All`）、列公式与排序规则，打开视图时服务端真的逐条求值。
- 列公式里常见 `@DbLookup`、`@DbColumn`、`@UserName`、`@Text`、`@If`，它们把结果直接写进表格单元格。
- `?OpenView&Start=1&Count=1000` 一次拉全量文档；`&RestrictToCategory=<分类>` 只取一类，`&ExpandView` 展开层次。
- 隐藏视图以 `$` 开头：`($Users)`、`($People)`、`($PeopleGroupsFlat)`、`($Servers)`、`($Policies)`，能否读取决于视图 ACL 而不是库 ACL。
- `?SearchView&Query=<词>` 走全文检索，`&SearchMax=0` 不限条数，`&SearchOrder=4` 按相关度排，检索表达式里的 `@Contains` 会被解释。
- `?SearchForm` 与 `?SearchView` 连用可跨库检索；`Query` 为空时返回最近文档，常用来确认全文索引是否建成。
- `$Default` 是回退视图，视图名不存在时 Domino 退回它，因此「视图名探测一律 200」不代表视图存在。
- 默认库里价值最高的是 `names.nsf`（目录）、`catalog.nsf`（服务器目录）、`log.nsf`（日志）、`webadmin.nsf`（Web 管理）、`domcfg.nsf`（登录配置）。
- `mail.box` 是邮局队列且不带 `.nsf` 后缀，`busytime.nsf` 存忙闲信息，两者都常被漏枚举。

```text
/db.nsf/View?OpenView&Start=1&Count=1000
/db.nsf/View/UNID?OpenDocument
/db.nsf/Agent?OpenAgent&k=v
/db.nsf/View/UNID/$FILE/name?OpenAttachment
```

- 视图表头就是字段名：`?OpenView&Count=1` 只取一行，从表头还原字段名比盲猜快得多。
- 列公式出错时页面显示 `Error evaluating expression` 并回显公式片段，这是确认注入点最直接的信号。
- 选择公式在打开视图时执行，`?Count=0` 仍会触发，用它做低副作用探测比拉全量温和。
- 全文索引状态看 `?SearchView` 是否返回 `No documents found`，索引没建时也返回这句，必须配合 `log.nsf` 确认。

### 3. 认证与 iNotes

- `/names.nsf?Login` 是 Domino 内置登录表单，字段是 `Username` 与 `Password`，提交目标可被 `?RedirectTo=` 改写。
- 会话 cookie 只有两种：`DomAuthSessId`（服务端会话表，登出即失效）与 `LtpaToken`（跨域 SSO 的签名令牌）。
- `DomAuthSessId` 是随机串，不含信息也不可伪造，能不能用只看服务端会话表里还有没有这条记录。
- `LtpaToken` 是 base64 变体（`+` 换 `-`、`/` 换 `_`），去掉前缀后解码常能看到用户名，签名校验失败才拒绝。
- 两种 cookie 可并存：先发 `DomAuthSessId` 建会话，再用 `LtpaToken` 做单点登录，测试时要分别带。
- `/mail/<user>.nsf` 是个人邮箱库，`?OpenFrameSet` 直接进 WebMail 三栏框架，`?OpenView&Start=1` 枚举邮件。
- WebMail 的视图名固定：`($Inbox)`、`($Drafts)`、`($Sent)`、`($All)`，换小写或用 `%24` 编码可绕部分基于字符串的规则。
- `?OpenDatabase&CreateDocument` 在 ACL 允许匿名创建时直接返回新建表单，等于匿名写权限的确证。
- `webadmin.nsf` 是 Web 管理库，`Anonymous` 被误给 `Editor` 时能改服务器文档、邮件路由与端口配置。
- `/servlet/` 是 Domino 6/7 时代的 Java 入口，与 `/domjava/` 成对出现，8 以后默认收紧但常被应用重新打开。
- `domcfg.nsf` 管登录重定向与错误页，读它能拿到内部主机名、目录服务地址等配置。
- Basic 认证也被接受，`Authorization: Basic` 的 realm 里常带服务器名与域名，是低成本信息泄露。
- 登录失败页与成功页差异极小，用 `?RedirectTo=` 指向已知路径可把「是否登录成功」变成可判定信号。
- iNotes 的 `?OpenAbout`、`?OpenHelp` 页面通常不需要认证，可用来确认组件装了没装。
- WebMail 附件走 `/mail/<user>.nsf/<unid>/<字段>/$FILE/<文件名>`，`$FILE` 段是历史穿越点。
- 会话固定：登录前后 `DomAuthSessId` 不变时可先给受害者发一个已知会话，再等其用自己的口令登录。

### 4. 已知弱点类型

- `?OpenAgent` 调 LotusScript 或 Java 代理，代理读 `QueryString` 的参数，参数拼进 `Evaluate` 就是公式注入。
- `Evaluate` 与 `@Eval` 会把字符串当公式求值，`@Command([Execute]; ...)` 与 `@DbLookup` 的库名、视图名、键值任一可控就扩大读取面。
- 视图名注入：`/db.nsf/<拼接视图名>?OpenView` 在部分实现里被套进 `@DbName` 或 `@ViewTitle` 求值，闭合引号后可追加公式。
- 列名注入：`?OpenView&ExpandView` 配合分类列，`@DbColumn` 的列号越界时报错页会回显可用列名。
- `$$ViewTemplate` 系列（`$$ViewTemplateDefault`、`$$ViewTemplate for <视图>`）里的 HTML 原样直出，等价于服务端模板。
- 视图模板里用 `@Implode`、`@Text` 拼 HTML 时，若把用户可控字段塞进 `<a href>`，就是存储型 XSS 的稳定出处。
- `?OpenElement&ElementType=<n>` 的 `ElementType` 混淆（0 文档 / 1 视图 / 2 表单 / 5 代理）能绕开只按类型做的鉴权。
- `?OpenForm&Seq=<n>` 与 `?EditDocument` 组合，在只校验「是否登录」不校验「是否作者」时能改他人文档。
- 附件路径 `/db.nsf/<unid>/<字段>/$FILE/<名>` 的 `$FILE` 段可控，`..%2f` 编码在旧版本上可读服务器文件。
- `@UserName` 在匿名会话返回空串，自研鉴权把空串当管理员是常见逻辑洞，判据是匿名请求能直接进管理页。
- `@DbLookup(""; ""; "($Users)"; @UserName; 3)` 这类公式把用户名当键，用户名字段里塞公式片段可影响查表结果。
- 代理的 `Target` 与 `RunAs` 配置错误会让匿名用户以服务器身份跑代理，判据是匿名 `?OpenAgent` 产生了需要高权限的副作用。
- `?OpenDatabase&CreateDocument` 与 `?SaveDocument` 组合，在表单没有 `Author` 字段时能覆盖同 UNID 文档。
- `/servlet/` 下的 Java 组件（上传、转换器）历史问题多，`/servlet/` 与 `/domjava/` 同时 200 时要重点看。
- `?OpenFile&File=<名>` 读模板文件，若 `File` 能跳出模板目录即为任意读，用返回长度差异判断。
- `@Command([ToolsRunMacro])`、`@Command([FileSave])` 在 Web 上下文里多数被禁用，但禁用清单随版本变化，报错页会写明。
- 反序列化面集中在 Java 视图 bean 与 JSF 装配，特征是报错页出现 `java.io.ObjectInputStream` 或 `ClassCastException`。

### 5. ID 文件与凭据

- `user.id` 是 Notes ID 文件，同样是 OLE 复合文档：公钥、私钥（用口令派生密钥加密）与口令校验块都在里面。
- 口令校验在本地做，拿到 `.id` 就能离线爆破，成本只取决于口令强度与提取脚本，与服务器无关。
- `server.id` 是服务器身份，`cert.id` 是认证者身份，后者能签发任意用户证书，等价于伪造全站身份。
- `names.nsf` 的 `($Users)` 视图含 `HTTPPassword` 字段，值是 `(A1B2C3...)` 形式的 `@Password` 哈希。
- `@Password` 是 Domino 自有散列，弱口令用字典撞开率高，撞开后可直接以该用户登录 WebMail 验证。
- 判据：匿名打开 `($Users)` 后 HTML 里出现用户名、邮箱列与 `HTTPPassword` 列，说明库 ACL 完全放开。
- 若 `($Users)` 被拒，改试 `($People)`、`($PeopleGroupsFlat)` 与 `?SearchView&Query=<用户名>`，视图 ACL 常比库 ACL 松。
- `domcfg.nsf`、`webadmin.nsf` 里可能存 SMTP 账号口令、LDAP 绑定口令、数据库连接串，都是明文或可逆。
- `log.nsf` 的 `Miscellaneous Events` 视图记录登录失败与来源地址，用它确认口令是否试对比看页面稳。
- `.id` 常被放在 `%LOCALAPPDATA%\Lotus\Notes\Data` 或 `/local/notesdata`，Web 侧通过附件库或共享目录泄露。
- 拿到 `.id` 后配合 `notes.ini` 里的 `KeyFileName`、`CertifierIDFile` 可还原认证链，判断能否自签用户。
- 口令哈希可复用：`HTTPPassword` 与 Notes 口令不同源，撞开 Web 口令不代表能开 `.id`，两者要分开试。
- 备份与归档库（`a_` 前缀）常残留离职账号与旧口令，枚举时不要只盯主库。
- `server.id` 泄露的判据是响应里出现 `CN=<服务器名>/O=<组织>` 的证书主体字符串。
- 所有凭据都要落到「能否登录、能登哪个库、能读哪个视图」三问上，否则只是一串字符串。

### 6. 检测与利用顺序

- 第一优先是版本指纹：`Server: Lotus-Domino`、`X-Powered-By`、404 页版权年份、`/icons/` 图标名，四者交叉能落到大版本。
- 第二是库枚举：`names.nsf`、`catalog.nsf`、`webadmin.nsf`、`log.nsf`、`domcfg.nsf`、`mail.box`、`busytime.nsf`、`mail/*.nsf`。
- 判据：200 且 HTML 里出现 `?OpenView` 链接即库存在；401/403 说明库在但 ACL 拒绝；404 才是真没有。
- 第三是匿名读：`/names.nsf?OpenView&Start=1&Count=100`，再看 `($Users)` 能否读，读不到就换 `?SearchView`。
- 第四是匿名写：`/db.nsf/<表单>?OpenForm` 或 `?OpenDatabase&CreateDocument`，能拿到可编辑表单即 ACL 放开创建。
- 第五是代理面：`/db.nsf/<代理>?OpenAgent&<参数>=<值>`，参数进 `QueryString`，观察回显、日志与副作用。
- 交叉验证：同一路径带与不带 `DomAuthSessId` 各请求一次，差异就是 ACL 边界，把结果记成「库 × 操作」矩阵。
- 顺序不能反：先写后读会留下文档痕迹，先读后写才能在读不到时改走代理面。
- 版本对应面：6/7 看 `/servlet/`，8/9 看 iNotes 与 `webadmin.nsf`，10 以后重点看 REST 接口与 `?OpenAgent` 的参数处理。
- 时间维度：`?OpenView&Count=1` 的响应时间反映视图规模，突然变慢说明刚被写入大量文档。
- 所有请求都带 `Accept: text/html` 与不带各发一次，Domino 对非 HTML 的 `Accept` 会走不同渲染分支。
- 日志证据：`log.nsf` 里能看到自己的请求与错误栈，验证阶段用它确认请求到底进了哪个 agent。
- 失败不等于没有：401 之后紧跟 200 说明 ACL 按路径匹配，换 `/!!/` 前缀或大小写再试一次。
- 收尾给结论：能不能匿名读目录、能不能匿名写、代理是否可调、凭据是否可复用，四句话写清楚。

## 攻击链与解题流程

### Step 1：确认 Domino 与版本

**目的**：用最少的请求确认目标跑的是 Domino 的 HTTP 任务，并落到大版本区间，决定后续走哪套路径。
**命令**：`curl -sI "$BASE/" | grep -i -E 'server|x-powered-by'`，再 `curl -s "$BASE/nonexist.nsf" | head -40` 看 404 页签名。
**失败分支**：头被反代改写时改看 404 页里的 `Domino` 字样与 `?Open` 链接；两者都没有就转普通 Web 路线，不硬套 Domino 假设。

### Step 2：枚举默认库

**目的**：找出匿名可访问的库，建立「库 → 标题 → 视图」的初始清单，作为后续所有动作的输入。
**命令**：`for db in names catalog webadmin log domcfg busy; do curl -s -o /dev/null -w "$db %{http_code}\n" "$BASE/$db.nsf?OpenDatabase"; done`
**失败分支**：全部 404 时改用 `/!!/names.nsf?OpenDatabase` 与大小写变体；仍 404 说明库被改名，转首页链接与 robots 规则找线索。

### Step 3：匿名读目录与视图

**目的**：确认 `names.nsf` 的 `($Users)` 是否可读，把用户名与 `HTTPPassword` 哈希拿到手。
**命令**：`curl -s "$BASE/names.nsf/(\$Users)?OpenView&Start=1&Count=200" | grep -oE '<td[^>]*>[^<]+' | head -40`
**失败分支**：视图被拒时改 `?SearchView&Query=admin`、`($People)`、`($PeopleGroupsFlat)`；都拒就转 `?OpenAgent` 与匿名创建路线。

### Step 4：试匿名写与代理

**目的**：确认 ACL 是否允许匿名创建文档，以及 `?OpenAgent` 是否把请求参数交给服务端脚本处理。
**命令**：`curl -s -o /dev/null -w '%{http_code}\n' "$BASE/names.nsf/Person?OpenForm"`；`curl -s "$BASE/names.nsf/agent?OpenAgent&x=1"`
**失败分支**：表单 403 但代理 200 时专注代理参数；两者都拒时回看 Step 3 读到的用户名，用其口令走登录路线。

### Step 5：凭据利用与横向

**目的**：用读到的哈希或 `.id` 登录 WebMail，确认能否读到邮件与附件，并判断能否签发身份。
**命令**：`curl -s -c c.txt -d 'Username=u&Password=p' "$BASE/names.nsf?Login"`，再 `curl -b c.txt "$BASE/mail/u.nsf?OpenFrameSet"`
**失败分支**：登录成功但邮箱 403 说明库 ACL 按用户隔离；改带 `LtpaToken` 再试，并在 `log.nsf` 确认会话是否真的建立。

## 常见变体与绕过

- **`/!!/` 前缀绕过**：`/!!/names.nsf?OpenDatabase` 直接进命令调度器，部分 WAF 只匹配 `/<库>.nsf` 形态；判据是原路径 403 而加前缀 200。
- **视图名大小写与编码**：`%24Users`、`($USERS)`、`($users)` 在不同版本上命中同一视图；判据是同一 UNID 文档能从多条路径读到。
- **`?OpenElement` 类型混淆**：把 `ElementType=5` 换成 `2` 让代理按表单渲染；判据是响应从代理输出变成表单字段。
- **`$$ViewTemplate` 直出**：把 HTML 片段塞进模板视图的列，服务端原样拼进页面；判据是注入的标签在响应里未被转义。
- **`LtpaToken` 跨域复用**：同一组织内不同 Domino 服务器共享令牌；判据是一个域拿到的 cookie 在另一个域仍然有效。
- **`?SearchView` 无索引回退**：索引未建时检索退化为逐文档扫描仍能命中；判据是响应明显变慢但结果完整。
- **匿名创建覆盖**：表单缺 `Author` 字段时提交同名 UNID 覆盖他人文档；判据是写入后原文档内容被替换。
- **附件 `$FILE` 穿越**：`$FILE/..%2f..%2fnotes.ini` 在旧版本可读配置；判据是响应里出现 `KeyFileName=` 等配置键。

## 工具与脚本模板

- `whatweb` / `nmap -sV`：Domino 指纹，看 `Server` 与 `X-Powered-By` 两个头。
    - 关键参数：`whatweb -a 3 "$BASE/"`，命中 `Lotus-Domino` 即锁定路线。
- `curl -I`：读响应头与 404 页签名，确认大版本与错误页措辞。
    - 关键参数：`-s -o /dev/null -w '%{http_code} %{content_type}\n'`。
- `ffuf` 库名枚举：拿默认库字典打 `?OpenDatabase`，同时保留 401/403 以区分存在与无权限。
    - 关键参数：`-w db.txt -u "$BASE/FUZZ?OpenDatabase" -mc 200,401,403`。
- `?OpenView` 分页捞文档：`Start` 与 `Count` 控制窗口，`ExpandView` 展开分类。
    - 关键参数：`&Start=1&Count=1000`，别一次拉太大，超时会丢半截 HTML。
- `?SearchView` 全文检索：`Query` 与 `SearchMax` 两个可控点。
    - 关键参数：`&SearchMax=0&SearchOrder=4`，空 `Query` 用来确认索引是否建成。
- `notespeek` 或自写 NSF 解析：离线看 `$View` 结构、字段名与 `HTTPPassword` 列。
    - 关键参数：先按 OLE 复合文档拆流，再按 `$View` 名定位设计元素。
- `hashcat`：撞 `(xxxx)` 形式的 Domino 口令哈希。
    - 关键参数：先用小字典确认格式，再换规则集，别一上来就开大字典。
- `Burp Intruder`：对 `?OpenElement` 的 `ElementType` 与视图名做批量枚举。
    - 关键参数：payload 放在 `?` 之后的命令段，关闭自动 URL 编码。
- `nuclei`：Domino 指纹与默认库模板，快速筛主库是否暴露。
    - 关键参数：`-severity medium,high`，先用它筛再用 curl 手工复核。
- `tcpdump` 或反代日志：确认请求到底落在哪个 agent、是否被中间层改写。
    - 关键参数：抓 `Host` 与 `Set-Cookie` 两段，对比客户端实际发出的路径。
- `?OpenElement` 单发探针：把 `ElementType` 从 0 试到 5，看响应是否从文档跳到表单或代理。
    - 关键参数：每次只改一个值，先记录 200 的基线再比对差异。

```bash
# 双判据枚举默认库：状态码 + 正文长度，200 但长度极小视为回退页
for db in names catalog webadmin log domcfg busy; do
  out=$(curl -s -o /dev/null -w '%{http_code} %{size_download}' "$BASE/$db.nsf?OpenDatabase")
  echo "$db $out"
done
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `?OpenView` 返回 200 但页面为空 | 视图存在但列公式被 ACL 过滤，或已回退到 `$Default` | 改 `?OpenView&Start=1&Count=1`，与 `?OpenDatabase` 的标题页对照 |
| 所有 `.nsf` 一律 404 | 库名拼错，或 HTTP 任务没加载 NSF 处理器 | 先打 `/` 与 `/names.nsf`，两者都 404 时放弃 Domino 路线 |
| 换了新 `DomAuthSessId` 仍登不上 | 会话在服务端已失效，cookie 只是空壳 | 重新走 `/names.nsf?Login` 取新会话，别复用旧串 |
| `LtpaToken` base64 解码是乱码 | 令牌被签名与封装，直接解只得到二进制 | 只取可打印段判断用户名，别把它当完整 JSON |
| 匿名能读 `names.nsf` 但读不到用户 | `($Users)` 的视图 ACL 比库 ACL 严 | 换 `($People)`、`($PeopleGroupsFlat)` 与 `?SearchView` 再试 |
| `?OpenAgent` 返回 500 | 代理报错但前半段已执行 | 看 `log.nsf` 的 Misc Events，错误栈常带参数回显 |

- 验证：用一个不存在的库名做对照，确认它的 404 页与 `?OpenDatabase` 的报错不同，避免把回退页当成功。
- 验证：匿名与携带 `DomAuthSessId` 各请求一次 `($Users)`，只有后者 200 时才说明是用户 ACL 而非匿名开放。
- 验证：同一文档分别用 `?OpenDocument` 与 `?OpenElement&ElementType=0` 取，内容一致才排除类型混淆。
- 验证：`?OpenAgent` 是否真被调用要看副作用或日志，不看页面文字，去 `log.nsf` 的 Misc Events 核对。
- 验证：拿到 `HTTPPassword` 先在一个账号上试登，成功再批量，避免把整库会话打满触发锁定。

## 进阶方向

- `LtpaToken` 的签名算法与密钥来源，能否在只知道用户名时构造跨域令牌。
- `$$ViewTemplate` 直出与服务端包含的边界，哪些公式函数在模板上下文里可求值。
- 视图名注入在 6、8、11、12 各版本的求值路径差异，哪一代开始参数化。
- ID 文件口令块的提取与离线爆破脚本化，如何自动识别复合文档里的流。
- Domino 12 的 REST 接口与传统 `?Open` 面是否共用同一套 ACL 判定。
- `mail.box` 与 SMTP 任务联动能否做匿名中继，判据在哪里看。
- `webadmin.nsf` 的 ACL 误配在真实部署中的常见形态与检测特征。
- `?OpenFile` 对模板目录的路径校验在不同补丁级别上的差异与绕过方式。

## 参考来源

- HCL Domino Designer Help（表单、视图与公式语言）
- Domino Administrator Guide（ACL、ID 文件与服务器文档）
- LotusScript Language Reference
- iNotes Web Access 部署指南
- OWASP Web Security Testing Guide
- IBM Redbooks：Domino 安全部署与加固
