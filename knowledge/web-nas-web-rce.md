---
title: "CTF Web - NAS 管理面：认证绕过、命令注入与预置账号链"
categories: ["web"]
topics:
  - "群晖 DSM/威联通 QTS/TrueNAS 的管理面入口"
  - "CGI 与 cgi-bin 命令注入"
  - "预置服务账号与 API token 泄露"
  - "NAS 的备份/同步服务攻击面"
signals:
  - "响应头出现 X-Synology 或页面含 DSM/QTS 登录框"
  - "端口 5000/5001/8080/443 返回 nas 管理页"
  - "存在 /webapi/entry.cgi、/cgi-bin/ 或 /api/v2.0/system/info"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - NAS 管理面：认证绕过、命令注入与预置账号链

> **适用版本**：DSM 6.2/7.0–7.2、QTS 4.4–5.1、TrueNAS SCALE 22.02–24.10，以及任何带 `/webapi/` 或 `/cgi-bin/` 的 SOHO 存储固件
> **最后更新**：2026-12-10
> **覆盖**：DSM 的 webapi 底座、QTS 的 cgi-bin 体系、命令注入参数面、认证绕过模式、凭据与横向、备份同步服务、TrueNAS 变体、计划任务持久化
> **参考**：Synology DiskStation Manager API 开发者指南、QNAP QTS 应用开发说明、TrueNAS SCALE API 参考、OWASP OS Command Injection 防御指南、MITRE ATT&CK 的 Valid Accounts 与 Scheduled Task 条目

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

NAS 题与普通 Web 题的分水岭不在漏洞类型，而在**管理面的两层结构**：一层是给浏览器用的 HTML 壳，另一层是壳调用的 CGI/JSON API。壳往往没洞，洞在第二层，所以第一步永远是找到"壳背后真正处理请求的那个路径"，而不是在登录页上死磕。

另一个判据是**权限模型的错位**：NAS 管理面天生假设"能打到这个端口的人都在内网"，于是大量接口把"来自 localhost 或 RFC1918 源地址"当成隐式授权。CTF 里你能控制源地址判定所依赖的头（`X-Forwarded-For`、`X-Real-IP`、`Forwarded`），这类"信任本地"的分支就是最省力的入口。

还有一个容易被忽略的判据是**身份**：同样是命令注入，落到 QTS 的 `/cgi-bin/` 上往往是 root（httpd 由 root 启动，CGI 继承该身份），落到 DSM 的 `/webapi/entry.cgi` 上则是 `httpd`/`nobody`，还得再走一步提权。先确认品牌再决定投入方向，能省掉一半时间。

最后是**版本即攻击面**。NAS 固件常年不升级，题目给的版本号几乎必然对应某个已被公开讨论过的实现缺陷；拿到 `build` 号后不要急着打，先去核对该版本的管理面结构与当前版本差在哪，差异处通常就是出题人埋的点。

- 看到 `X-Synology` 响应头或登录页出现 `DSM` 字样，说明是群晖系；下一步先打 `/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query` 拿全量接口清单，不要急着猜密码。
- 看到端口 5000/5001 直接返回管理页，说明 HTTP/HTTPS 双栈都开着；下一步分别探 5000 与 5001，很多题目只在其中一个上挂了反代规则或调试路由。
- 看到 `/cgi-bin/` 下有 `authLogin.cgi`、`sysinfo.cgi`，说明是 QTS 系；下一步读 `sysinfo.cgi` 的未授权分支拿固件版本，再对照该版本还有哪些 CGI 没做鉴权。
- 看到 `/api/v2.0/system/info` 返回 401 且响应含 `Bearer`，说明是 TrueNAS SCALE；下一步去翻 WebSocket 通道与 `/legacy` 前缀，老接口常与新接口共用同一套 token 但不校验 scope。
- 看到登录框带"二次验证/OTP"提示但 `auth.cgi` 仍接受 `version=1`，说明版本降级没被拦；下一步用低版本 login 拿 `sid`，看能否直接跳过 OTP 进后续接口。
- 看到目录列表里出现 `@eaDir`、`#recycle`、`.@__thumb`，说明目标上真的躺着用户数据；下一步去文件类 API 找路径穿越，而不是继续在认证上耗。

## 核心知识点

### 1. 群晖 DSM 的 /webapi/ 底座与双凭据

DSM 把管理功能拆成上百个逻辑 API，统一挂在 `/webapi/` 下。老接口是独立的 `<name>.cgi`，新接口统一收敛成 `/webapi/entry.cgi?api=SYNO.Xxx.Yyy&version=N&method=zzz`。也就是说 **URL 里的路径与后端真正执行的代码是分离的**，`entry.cgi` 只是一个分发器，靠 `api` 与 `method` 两个参数路由到不同模块。在 CTF 里这意味着：只盯着 URL 做目录爆破几乎没有收益，必须先把 API 名枚举出来。

枚举的正门是 `SYNO.API.Info`。`/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query` 会返回一个 `data` 对象，键是 API 名，值是 `{path, minVersion, maxVersion}` 三元组。这一条请求通常不需要认证，是标准的第一步侦察。拿到清单后要做的第一件事不是逐个去试，而是按 `maxVersion` 排序——版本号越高的接口越新，越可能是题目故意留的未授权入口。

`path` 字段本身也是情报。它给出该 API 的真实实现文件（多数是 `entry.cgi`，少数是 `SYNO.Xxx.Yyy.cgi`），把这些值去重后就是一份"后端真实入口"列表；顺着它去要在磁盘上找对应的 `.cgi` 二进制或脚本，比猜路径靠谱。

认证是双凭据模型。第一次调 `SYNO.API.Auth` 的 `login` 方法，`account` 与 `passwd` 正确后返回 `sid`；`sid` 既可以放在 Cookie（`id=`）里，也可以作为 `_sid` 查询参数传递。第二次，如果登录时带上 `enable_syno_token=yes`，响应里还会给一个 `SynoToken`，之后所有写操作（改配置、删文件、装包）都要求在请求头里带 `X-SYNO-TOKEN`，或者用旧的 `SynoToken` 查询参数。**很多接口只校验 `_sid` 不校验 `SynoToken`**，这就是最经典的缺口：拿到一个只读会话后，直接对未做 token 校验的写接口发请求，权限边界就被绕过了。

`session` 参数容易被忽略。`login` 时要指定会话名（`Core`、`FileStation`、`DSM`），不同会话签发的 `sid` 权限域不同：`FileStation` 会话能读写文件但进不了系统设置，`Core` 会话能做管理操作。题目里如果只泄露了一个 `FileStation` 会话，优先去文件侧找路径穿越与写文件，而不是硬撞系统接口。

`format` 参数决定返回形态。`format=cookie` 会在响应里下发 `Set-Cookie: id=<sid>`，后续只要浏览器带上 Cookie 就行；`format=sid` 则把 `sid` 放进 JSON。CTF 脚本里用 `format=sid` 更好控制，但构造 CSRF 或让管理员浏览器代替你执行时，`format=cookie` 才是关键。

`SYNO.API.Auth` 的 `version` 是个金矿。v1/v3 只认账号密码；v6 起加入设备名绑定、OTP、`enable_syno_token`，还会把会话与 IP/UA 做弱绑定。把 `version` 手动降回 1 或 3 再登录，常常能跳过 OTP 校验与 token 强制，服务器不会因为"客户端太老"就拒绝你。反过来，有些题目故意只实现高版本方法，低版本会返回 `103`（方法不存在），这时再往上加版本号试。

命名空间按域划分，记住几个高频域能大幅提速。`SYNO.Core.*` 管系统本身（`SYNO.Core.System` 看状态、`SYNO.Core.Package` 装套件、`SYNO.Core.User` 管账号、`SYNO.Core.Network` 改网络），`SYNO.FileStation.*` 管文件（`List`/`Download`/`Upload`/`Delete`/`Search`/`Thumb`），`SYNO.Backup.*` 管备份任务，`SYNO.Docker.*` 管容器。权限模型是"域 + 方法"粒度：某个低权账号可能完全没有 `SYNO.Core.Package` 域，但 `SYNO.FileStation.Thumb` 的某个版本却把他当匿名用户放行。找到这种"域存在、方法在白名单里"的组合就是突破口。

`/webman/` 是另一条线索。`/webman/index.cgi` 只是外壳，真正的静态资源在 `/webman/` 与 `/webman/3rdparty/<pkg>/` 下，第三方套件（Photo、Note、Audio）自带前端页面，页面里的 JS 常常把内部 API 名、参数名、甚至硬编码的路径直接写死。对 CTF 而言，读前端 JS 比盲猜 API 名高效得多，尤其是套件类题目。

参数解析层也值得单独试。`entry.cgi` 同时接受 GET 与 POST，POST 体可以是 `application/x-www-form-urlencoded`，也可以是 multipart；multipart 分支的参数收集顺序与 form 分支不同，某些只对 form 生效的白名单或过滤器在 multipart 下根本不执行。同一请求分别用两种编码发一次，返回体不一致就说明两条代码路径。

错误码本身也是信息。`100` 未知 API、`101` 参数缺失、`102` 指定 API 不存在、`103` 方法不存在、`105` 无权限、`106` 会话超时、`107` 会话重复登录、`119` 需要二次认证。把返回码当成探针：`102`/`103` 说明名字拼错了，`105` 说明接口存在而权限不够（值得继续绕），`106`/`107` 说明凭据本身有问题（去找新的 `sid`）。这套反馈让 DSM 的接口探测几乎可以无损进行。

`method` 的粒度比 `api` 更细，同一个 API 下的 `list`/`get` 往往免鉴权或只要求只读会话，`set`/`create`/`delete` 才检查权限与 token。这套不对称给了标准的"只读探测 + 定向写入"路径：先用 `get` 把目标资源的名字、ID、路径探清楚，再挑一个漏检 token 的 `set` 直接把值改掉。

### 2. 威联通 QTS 的 /cgi-bin/ 体系

QTS 的管理面更老派：功能直接编译成 CGI 二进制，放在 `/cgi-bin/` 下，请求参数走查询串或 `application/x-www-form-urlencoded`，响应体多是手写的 XML 片段而不是 JSON。这个结构和 2000 年代的嵌入式 Web 管理台一脉相承，也继承了那一代的所有毛病——参数解析用固定大小的栈缓冲区、拼接命令时不过滤、错误处理直接把 `stderr` 回显给客户端。

登录入口是 `authLogin.cgi`。它接受 `user` 与 `pwd` 两个参数，早期版本还支持把 `pwd` 做一次 Base64 再传（`pwd=base64:...` 的变体也出现过），返回的 XML 里有 `<authPassed><authSid>` 两段，`authSid` 就是后续所有请求要带的 `sid`。会话管理不依赖 Cookie，而是把 `sid` 拼在 URL 上，这种"URL 里带凭据"的设计导致 `sid` 极易通过 Referer、访问日志、截图泄露，题目里也常常直接把 `sid` 放在附件或源码注释里。

`sysinfo.cgi` 是第二个必打点。它的设计初衷是给未登录用户看设备型号与固件版本，所以**不需要 `sid`**，返回内容里直接有 `version`、`build`、`model`。这条信息价值极高：拿到确切版本后就能去查该版本还有哪些 CGI 没做鉴权、哪些参数有拼接。CTF 里如果 `sysinfo.cgi` 被删了，退而求其次去看 `login.html` 里引用的 JS 文件名，文件名里常带 build 号。

`/cgi-bin/` 的常用清单值得背下来：`authLogin.cgi`、`authLogout.cgi`、`sysinfo.cgi`、`sysRequest.cgi`、`filemanager/utilRequest.cgi`、`filemanager/download.cgi`、`backupStation.cgi`、`network.cgi`、`users.cgi`、`share.cgi`。名字里带 `util`、`request`、`apply` 的最值得试，它们是"什么都能干"的万能入口，参数多、分支多、鉴权检查最容易漏一个 `func`。

文件管理器相关的 CGI 是注入重灾区。`filemanager` 系列接收 `path`、`filename`、`source`、`dest` 这类参数，内部把它们直接拼进 `system()` 调用的 `cp`、`mv`、`tar`、`rm` 命令行里。**关键在于这些 CGI 以 root 身份运行**——QTS 的 httpd 由 root 启动，CGI 子进程默认继承这个身份，所以一次成功的命令注入直接就是 root shell，不需要任何提权。

第二层放大效应来自"参数既进 shell 又进文件系统"。比如 `filename` 既要被 `tar czf` 拼进命令行，又要被用来在磁盘上创建文件；前者给你命令执行，后者给你写文件落地。题目里常见的组合是：先用注入把 webshell 或反弹命令写进 `/home/httpd/` 或 `/tmp`，再用另一个 CGI 的路径遍历把它读出来执行。

QTS 还有一批 `apply.cgi` 风格的"配置应用"接口，它们接收表单、写进 `/etc/config/` 下的配置、再调用 `sh` 去 reload 服务。这类接口的危险点是"写配置"这一步本身不受控——即使命令拼接被过滤了，能写 `autorun.sh` 或某个 `*.sh` 也等于能执行。

`func` 参数是 QTS 的真正分派键。同一个 `utilRequest.cgi`，`func=delete` 走删除分支、`func=rename` 走重命名分支、`func=upload` 走上传分支，每条分支各自做参数检查，严格程度参差不齐。注入打不进去时，先把 `func` 的全部取值枚举一遍（从 JS 里抄，或按 `add/del/rename/copy/move/list/get/set` 猜），再挑检查最松的那条。

QTS 5 之后前端换成了 nginx 反向代理，`/cgi-bin/` 被转到后端的 CGI 进程池，但**接口约定没变**。这意味着你能用 HTTP/2、能带更长的头、能利用反代与后端在路径规范化上的差异（`/cgi-bin/./x.cgi`、`/%2e/cgi-bin/`）去摸后端的真实路由。

老版本 QTS 的 `/cgi-bin/` 甚至允许直接列目录（返回一个带文件名的 HTML 列表）。遇到这种目标不要急着找洞，先把整个目录爬下来，里面往往有备份脚本、编译残留的 `.c`、甚至测试用的 `flag.txt`。

`sid` 的生命周期由 `authLogin.cgi` 下发、`authLogout.cgi?sid=` 回收。有些版本登出只清了 Cookie 没清服务端会话表，登出后拿旧 `sid` 仍能访问，属于会话失效不彻底。测试方法很直接：登录、登出、再用同一个 `sid` 打一次需要鉴权的接口，200 就说明失效逻辑有洞。

响应是 XML 意味着解析器选择会影响结果。前端用 `DOMParser` 解析服务端回的裸片段；如果某个 CGI 把用户输入直接拼进 XML 而不做实体转义，就能注入标签改变前端行为（伪造 `authPassed`、插入脚本），这类问题在登录页尤其常见，也是 QTS 上少数不依赖命令注入的拿分点。

### 3. 命令注入族：参数面与 shell 语义

找注入点的核心问题是"哪个参数最终落进了 `system()`/`popen()`/`exec()`"。在 NAS 上，高频参数名有几个共同特征：`filename`、`file`、`path`、`dir`、`source`、`dest`、`user`、`group`、`share`、`volume`、`host`、`url`。这些名字对应的功能都要调外部命令（`tar`、`rsync`、`mount`、`smbclient`、`wget`），而外部命令只能通过 shell 字符串拼接调用，天然就是注入面。

判断注入是否成立，先看**回显型还是盲型**。回显型最舒服：命令标准输出直接进 HTTP 响应体，`;id` 就能看到 `uid=0(root)`。盲型则要靠副作用确认：写文件到可访问目录（`;/bin/echo pwned>/home/httpd/p.txt`）、触发带外 DNS/HTTP 回连、或者用 sleep 制造可测量的时延差。

shell 元字符的可用性取决于目标用的哪个 shell。QTS 与 DSM 上的 `/bin/sh` 多数是 busybox ash 或 dash，`;`、`|`、`&`、`$()`、反引号、换行都可用；但有些 CGI 会在拼接前过滤 `;` 与 `|`，这时 `$()` 和反引号往往还活着，因为过滤清单里没有它们。换行（`%0a`）是另一个常被漏掉的字符，很多过滤器只处理同一行内的分隔符。

空格过滤是最常见的第二道墙。绕过手段按可靠性排序：`${IFS}`（ash 与 bash 都展开）、`$IFS`（无花括号，边界靠相邻字符天然分隔）、tab（`%09`）、重定向拼接（`cat</etc/passwd`）、以及把参数塞进环境变量再用 `$VAR` 引用。注意 `${IFS}` 在双引号内不生效，遇到代码用双引号包参数时要换 tab。

参数进入的是"命令行中的一个词"还是"整条命令"决定利用方式。如果代码是 `system("tar czf /tmp/x.tar " + filename)`，那么 `filename` 前必须先用 `;` 或 `$(...)` 断开；如果代码是 `system("cp " + path + " /tmp/")`，`path` 里带空格就会把后续参数挤开，可以用空格做参数注入（比如往 `cp` 里塞 `--preserve` 之类）。后者常常被忽视，但在过滤严格时是唯一出路。

编码层也是绕过面。参数在进入 shell 前可能经历一次或两次 URL 解码、`+` 到空格的替换、`%00` 截断。出现"浏览器里能看到注入效果，脚本里打不通"的情况，九成是编码次数不一致——用 `--data-urlencode` 手工控制，一次只改一层。

同名参数污染值得单列。PHP 的 `$_GET` 取最后一个同名参数，某些 C 写的解析器取第一个；如果鉴权读第一个、执行读最后一个，就出现了"检查 A 执行 B"的分离。构造 `?path=/safe&path=/tmp;id` 这类请求，返回体里出现命令输出即成立。

命令注入的"半成功"状态很常见：命令执行了但看不到回显。这时不要以为没打中，先用最弱的副作用验证——`touch` 一个文件、`mkdir` 一个目录、往可控路径写一个字节——再通过文件类接口把结果读回来。NAS 的特殊优势是**它本来就提供文件下载接口**，写文件与读文件两条腿都在，盲注的落地成本比普通 Web 题低得多。

落点要挑。`/home/httpd/`（QTS 与 DSM 的 Web 根之一）写进去的文件能直接被 HTTP 访问，是最优解；`/tmp` 永恒可写但可能被清理；`/var/services/web` 在 DSM 上是共享目录的软链；`/usr/syno/synoman/webman/` 需要在可写分区上。先用 `mount` 与 `df` 确认哪些路径可写且能被 Web 服务读到，再决定写哪。

反弹 shell 要按目标上有什么来选。NAS 上 `nc` 常常没有或功能残缺（busybox 版不支持 `-e`），优先用 `/dev/tcp`（bash 编译时开了才有）、`python -c`（套件自带 Python 的概率不低）、`perl`（几乎必有）、或者干脆用 `mkfifo` 组合。实在都不行就退回"写文件 + 下载"的单向通道，够拿 flag 了。

身份与环境也要提前想清楚。CGI 进程的 `PATH` 常常很短（`/bin:/usr/bin:/sbin:/usr/sbin`），`bash` 可能不在里面；工作目录不一定是 `/`；`$HOME` 可能是 `/root` 或 `/tmp`。写 payload 时优先用绝对路径（`/bin/sh`、`/usr/bin/id`），不要依赖 `PATH`。另外，`system()` 会继承 CGI 进程的 `SIGCHLD`、`SIGPIPE` 处理方式，导致 `sleep` 类的时延测量偶发失败——多跑几次取中位数。

时间盲注的判据要稳：`sleep` 在部分 busybox 上不接受小数秒，`sleep 5` 与 `sleep 0.5` 的行为差异会让基线失真；更稳的做法是让命令做一次网络回连（有出网时）或写一个带时间戳的文件（有文件接口时），用"副作用是否存在"代替"耗时是否变长"。

### 4. 认证绕过模式

NAS 管理面最普遍的问题是"隐式信任本地"。DSM 与 QTS 都有大量接口在代码里判断"请求是否来自本机"来决定是否跳过鉴权，判断依据通常是 `HTTP_X_FORWARDED_FOR`、`HTTP_X_REAL_IP`、`REMOTE_ADDR` 三者之一。如果代码读的是前两个头，而反向代理又原样透传用户可控的头，攻击者只要发 `X-Forwarded-For: 127.0.0.1` 就成了"本机"。判据很直接：对同一个接口分别带与不带这个头，看返回码是否从 `105` 变成 `200`。

第二条是**未授权白名单**。登录页本身必须可访问，所以 `SYNO.API.Auth`、`SYNO.API.Info`、`SYNO.Core.System`（只读状态）这些一定在免鉴权清单里。问题在于清单是按 API 名匹配的，而 `entry.cgi` 的路由是按 `api` 参数匹配的；如果路由在解析时允许大小写变体、允许多个 `api` 参数（取第一个做校验、取最后一个做执行）、或者允许 `api` 后接空字节，就可能用一个白名单内的名字通过检查，实际执行另一个接口。

第三条是 `SynoToken` 校验缺口。DSM 的 token 校验是逐接口显式调用的，不是全局中间件。开发新接口时忘了加一句 `CHECK_TOKEN`，这个接口就没有 CSRF 防护；而 `sid` 又是可跨站携带的 Cookie，于是可以构造一个页面让管理员浏览器自动发请求。CTF 里没人管你的 CSRF 受害者，但"缺 token 校验的接口一律可被任何人调用"这条结论同样成立——只要你有 `sid`。

第四条是文件层越权。`/etc/shadow`、`/etc/passwd`、`/usr/syno/etc/` 下的配置，如果能通过文件类 API（`SYNO.FileStation.Download` 的 `path` 参数、缩略图接口的 `size`/`path`）读到，就等于拿到了全量账号的哈希。DSM 的密码哈希是 `$6$`（SHA-512 crypt），QTS 较老版本用 `$1$`（MD5 crypt）甚至明文存于配置。拿到哈希后离线爆破，命中率取决于题目给的字典，但 `admin` 与设备序列号派生的默认口令往往很好猜。

第五条是"预置服务账号"。NAS 出厂会创建一批服务账号：`admin`、`guest`、`httpd`、`nobody`，以及套件自己的账号（`syncthing`、`pgsql`、`mysql`）。这些账号的初始口令常常写在固件里、写在安装脚本里、或者在首次初始化时由序列号/时间戳派生。题目如果给了固件镜像，优先去 `strings` 搜 `admin`、`password`、`passwd` 附近的常量。

会话层的细节也能用。`107`（会话重复登录）说明同一个 `sid` 被另一处使用，或是题目把"单点登录"做成了强制踢出；`106`（会话超时）说明服务端会话有 TTL，脚本要控制请求间隔。反过来，如果某个接口对"已认证"的判断只查 `sid` 是否非空而不查会话是否真的存在于服务端表里，随便伪造一个 `sid` 就能过——用 `--cookie "id=AAAAAAAA"` 打一轮所有已知接口，看哪个返回 `200`。

登录字段也可能有变体。部分固件把 `passwd` 做 base64 或十六进制后再提交，或者要求带一个由前端 JS 算出的 `nonce`/`rlt`。遇到"密码明明对但一直失败"，去看登录页 JS 里对 `passwd` 做了什么变换，照着复现，而不是怀疑密码错了。

限速与锁定要提前规避。DSM 有"账号保护"（连续失败 N 次锁定），QTS 有 IP 封禁。CTF 里一旦被锁就得等或换 IP，非常浪费。正确做法是拿到哈希后离线破，或者用 `x-forwarded-for` 换源 IP 绕过按 IP 的计数（如果计数逻辑读的是这个头）。

二次认证的错误码是 `119`。它和 `105` 的区别是"认证通过但还需要一步"，遇到 `119` 不要放弃：继续调 `SYNO.API.Auth` 的 `method=login` 并带上 `otp_code`，或者去试 `method=logout` 之后的 `method=login` 是否绕开了 SPA 状态机。

最后是"凭据在 URL 里"带来的旁路。`sid` 出现在 URL 上就会被写进访问日志、被 Referer 带到第三方、被浏览器历史记录保存。题目里如果给了日志文件或一个能读日志的接口，去 grep `sid=`，往往能捞到一个有效会话。

还有一类是"认证成功但会话落不下"。NAS 的会话有时绑在 `REMOTE_ADDR` 上，反代之后所有请求的 `REMOTE_ADDR` 都是反代地址，于是任何人拿到的 `sid` 都能在任意客户端复用。遇到反代前置的目标，先确认会话是否与源 IP 绑定：换一个 `X-Forwarded-For` 再打同一会话，200 就说明没绑。

凭据复用是最后一块拼图。Web 管理密码、SMB 密码、SSH 密码、套件数据库密码在 NAS 上经常是同一个，用户图省事，所以一次爆破成功往往等于全部打通。反过来，如果题目给的是一个"只能读文件"的低权账号，先用它去试 SMB 与 SSH，命中率通常比继续在 Web 上找洞高。

### 5. 凭据、配置与横向

拿到 shell 之后，第一件事不是找 flag，而是找**配置里的其他凭据**——NAS 的核心价值就是"它知道所有其他系统的密码"。 `/etc/config/` 是 DSM 的配置根（备份出来是 `.dss` 格式的归档），`/usr/syno/etc/` 放系统级配置，`/var/packages/<pkg>/etc/` 放套件配置，`/usr/local/etc/` 在 QTS 上是同类角色。这些目录里高频出现明文或弱编码的密码：SMB 共享的挂载凭据、FTP 账号、邮件通知的 SMTP 密码、DDNS 的 API key。

`/etc/config/` 的取证价值最高。它是按子系统分文件存的（`samba/`、`ftp/`、`network/`、`backup/`），很多值是明文 XML 或 `.conf`；部分字段做了一次 base64 或简单的异或，`strings` 之后肉眼能看出结构。整个目录可以打包成 `.dss` 带走，离线用 tar 解开（本质是 tar.gz 加自定义头）。

备份任务是凭据密度最高的地方。`SYNO.Backup.Task` 的配置里存着目标 NAS 的地址、账号、密码（用于 rsync/SMB 推送），Hyper Backup 的仓库还存着加密密钥。QTS 的 `Backup Station` 与 `Hybrid Backup Sync` 同理，任务配置在 `/etc/config/` 或套件目录下的 XML/JSON 里。读到这些，横向到第二台机器的路径就通了。

`/var/packages/*/etc` 里还藏着套件的数据库口令。Photo Station、Video Station、Note Station 各自有 PostgreSQL/MySQL 实例，`config.php`、`settings.ini` 里写着库的账号密码；用这些凭据连库，往往能直接读到用户表里的哈希，甚至找到题目埋的 flag。这是"从 Web 到数据"最短的一条路。

邮件与通知配置常被当成"无关紧要"跳过，但里面的 SMTP 账号密码、Telegram/Slack 的 bot token、DDNS 服务商的 API key 都是可复用的凭据；尤其是 bot token，拿到就能读历史消息，题目偶尔把 flag 藏在那里。

Docker 与虚拟化管理面是另一个横向支点。DSM 的 `SYNO.Docker.*`、QTS 的 Container Station 都在管理特权容器，如果 `/var/run/docker.sock` 的权限配置不当（`0666` 或属于 `administrators` 组），任何能执行命令的账号都可以 `docker run -v /:/host` 把宿主根挂进容器，一步到 root。题目里如果给了低权 shell，优先检查这个 socket。

"账号组"是更柔和的横向。DSM 的 `administrators` 组等价于 root，只要能把一个账号加进这个组（`SYNO.Core.Group` 的 `add_member` 方法），下次登录就是管理员。这条路径比直接提权温和，常被用来绕过"只允许管理员改配置"的限制。

SSH 侧也别放过。`/root/.ssh/authorized_keys`、`/etc/ssh/sshd_config` 里 `PermitRootLogin`/`PasswordAuthentication` 的取值决定了"读到的密码能不能直接登 SSH"；很多固件默认开 root 登录且密码与 Web 管理密码相同。能登 SSH 就意味着有稳定的交互式 shell，比 CGI 注入稳得多。

进程环境变量是最后一层。`/proc/<pid>/environ` 里常有启动参数带的数据库口令、`LD_PRELOAD` 指向的路径、以及备份进程的临时凭据；`ps auxww` 能看到完整命令行，`/proc/self/cmdline` 同理。读到这些往往比翻配置文件更快。

套件的配置路径值得背下来：Photo Station 在 `/var/packages/PhotoStation/etc/`，Video Station 在 `/var/packages/VideoStation/etc/`，Docker 的守护进程配置在 `/var/packages/Docker/etc/dockerd.json`（里面常带镜像仓库的登录凭据）。按包名去 `find /var/packages -maxdepth 3 -name "*.conf" -o -name "*.json"` 扫一遍，比逐个目录翻快得多。

网络配置里藏着拓扑。`/etc/config/network` 与 `/etc/hosts` 给出内网其他主机的名字与地址，`/etc/resolv.conf` 给出 DNS 服务器，`/etc/config/samba` 给出共享目录的真实挂载点。拿到这些，横向的目标清单就自动生成了，不用再盲扫网段。

日志是最好的凭据池。`/var/log/` 下的认证日志与 httpd 访问日志里常有带 `sid=` 的 URL、能推断用户名是否存在的失败登录、以及内网其他服务的调用记录。题目若给了日志读取权限，先 grep 再动手，往往比在配置里翻更快出结果。

### 6. TrueNAS 与备份/同步服务的变体

TrueNAS SCALE 是另一种形状：前端是 React，后端是 FastAPI，REST 在 `/api/v2.0/` 下，认证用 `Authorization: Bearer <api_key>`。API key 在 Web UI 的"凭证"页生成，格式是长串 base64，**一旦泄露就等于全权**——它不绑定 IP、不绑定来源、没有 scope 细分。题目里如果给了配置文件、备份、或者一个能读文件的漏洞，优先去 `/root/.truenas_api_key`、`/etc/middleware/` 下找 key。

API key 的存放位置值得记住：数据库 `freenas-v1.db` 的 `api_key` 表里存的是加密后的值，但 Web UI 创建时会在响应里明文回显一次；某些部署脚本会把 key 写进 `/etc/profile.d/` 或 `~/.truenas_api_key`。题目里如果给了镜像，`strings freenas-v1.db | grep -i key` 也值得一试。

TrueNAS 还有两条旁路。一条是 `/legacy` 前缀，老版 FreeNAS 的 REST 接口在这里继续可用，鉴权走同一套 key 但部分端点忘了校验；另一条是 WebSocket（`/websocket`），它是 UI 真正使用的通道，协议是 JSON-RPC 风格的 `{msg: "method", method: "...", params: [...]}`，很多新功能只在 WebSocket 上暴露，REST 里没有对应端点。

WebSocket 通道的手工调试要点：连上后先发 `{"msg":"connect","version":"1","support":["1"]}` 完成握手，再发 `{"msg":"method","method":"auth.login","params":["<key>"]}`；如果认证失败会回 `error` 帧而不是断连接，用这个特征判断 key 是否有效。注意 `auth.login_with_api_key` 与 `auth.login_ex` 是两套接口。

`rsync` 与 `NFS` 是 NAS 最经典的"忘了关"的服务。`rsync` 的模块配置在 `/etc/rsyncd.conf`，如果某个模块写了 `read only = no` 且 `auth users` 为空，匿名就能写；写进去的文件如果落在 Web 根或被计划任务扫描的目录，就是 RCE。`NFS` 导出在 `/etc/exports`，`no_root_squash` 加上导出整个 `/`，挂载后直接是 root 文件系统。

`rsync` 的判据要精确：`rsync rsync://T/` 能列出模块名是第一步，`rsync --list-only rsync://T/mod/` 能列文件是第二步，`rsync -av /tmp/x rsync://T/mod/x` 成功才是可写。只做到第一步就下结论"能匿名访问"是常见的错误。

持久化在 NAS 上有专门的位置。DSM 的计划任务存在 `/usr/syno/etc/esynoscheduler/`：`scripts/` 下是每个任务的 shell 脚本，`config` 与 `task.conf` 记录触发时间与命令。**只要往 `scripts/` 写一个 `.sh` 并在配置里登记，重启后就会以 root 执行**。这对"必须活过重启"的题目是标准答案。QTS 的对应物是 `/etc/config/crontab` 与 `autorun.sh`（后者在部分机型上从 USB 或 DOM 读取）。

SMB 侧同样能出题。`smbclient -L //T -N` 匿名列共享，`-U guest%` 试空密码 guest，`--option='client min protocol=NT1'` 能救活一批老固件。SMB 与 Web 账号体系通常同源，Web 上爆破失败不代表 SMB 上失败——两者的锁定策略与限速是分开的。

固件提取是兜底手段。拿到 `pat`/`bin` 后缀的固件包后，用 `binwalk -e` 拆出文件系统，再 `grep -r "admin"` 找默认口令、`find -name "*.cgi"` 找二进制、`strings` 找硬编码路径与命令模板。**有固件就不要盲打**，静态分析出的注入点直接拿去验证，命中率远高于黑盒。

`rsync` 之外还有 `WebDAV` 与 `FTP`。DSM 的 WebDAV 默认走 5006，认证复用同一套账号；如果开了"匿名只读"，`davfs2` 挂载后能直接列目录。FTP 的匿名访问在 `/etc/config/ftp` 里由 `anonymous` 开关控制，老固件默认是开的。

iSCSI 也值得看一眼。`/etc/config/iscsi` 里的 target 配置如果没设 CHAP，任何能连到 3260 端口的主机都能挂载一个块设备；挂载后它就是一个裸文件系统，里面的数据与 NAS 本机同权，绕过所有目录级 ACL。

还有"备份恢复"这条路。Hyper Backup 的仓库可以在另一台 DSM 上还原，还原过程会把文件写到指定目录；如果能把一个构造过的仓库喂给还原流程，就等于让目标自己把文件写到你能读到的地方。这条路出现得少，但一旦出现就是绕过所有前端校验的直通车。

## 攻击链与解题流程

### Step 1：指纹与入口确认

**目的**：确定品牌、版本、暴露的端口与路径，避免在错误的技术栈上浪费时间。
**命令**：`curl -sI T:5000/ | head -20`（`T` 指目标主机与端口，省略协议前缀，curl 默认按明文协议解析），再看 `X-Synology`、`Server: nginx` + `/webman/` 的组合；QTS 看 `/cgi-bin/authLogin.cgi` 是否存在。
**失败分支**：若 5000/5001 都超时，改探 8080/443/80 与 9000 段；若返回统一 404 页，说明有前置反代，改用 `Host` 头碰撞与 `X-Forwarded-*` 试探虚拟主机。

### Step 2：接口枚举

**目的**：拿到全部可调用 API 及其版本区间，把"盲猜"变成"按清单打"。
**命令**：`curl -s "T:5000/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query"`，QTS 则读 `/cgi-bin/sysinfo.cgi` 的 XML 取 `version`/`build`。
**失败分支**：`query.cgi` 被禁时，去 `/webman/` 下抓 JS 反查 API 名；仍不行就用字典对 `entry.cgi` 做 `api=` 爆破，按返回码 `102` 与 `105` 区分"不存在"与"存在但无权"。

### Step 3：鉴权面试探

**目的**：找出免鉴权接口、版本降级点与本地信任判断，拿到一个可用会话。
**命令**：`curl -s "T:5000/webapi/auth.cgi?api=SYNO.API.Auth&version=1&method=login&account=admin&passwd=x&session=Core&format=sid"`，同时带与不带 `-H "X-Forwarded-For: 127.0.0.1"` 各打一次目标接口对比返回码。
**失败分支**：全返回 `105` 时改用 `SYNO.API.Auth` 的 `version=6` 配 `enable_syno_token=yes` 走完整流程；若连 `sid` 都拿不到，转去文件类接口找路径穿越读 `/etc/shadow`。

### Step 4：注入点定位与利用

**目的**：把可控参数落到 `system()` 上，先确认执行，再拿稳定 shell。
**命令**：`curl -s "T/cgi-bin/filemanager/utilRequest.cgi?func=delete&path=/tmp;/usr/bin/id>/home/httpd/o.txt"`，然后 `curl T/o.txt` 读回显。
**失败分支**：`;` 被过滤时换 `$()`、反引号、`%0a`；回显被吃时改用写文件 + 下载接口；连写文件都不行时用 `sleep 5` 测时延，确认后再上带外通道。

### Step 5：凭据收集与持久化

**目的**：从配置里捞出横向凭据，并在重启后仍能回来。
**命令**：`grep -ril "passwd\|password" /etc/config/ /usr/syno/etc/ /var/packages/*/etc 2>/dev/null`，落地则写 `/usr/syno/etc/esynoscheduler/scripts/<id>.sh` 并登记触发时间。
**失败分支**：`esynoscheduler` 不可写时退到 `/etc/rc.local`、`/etc/config/crontab`、用户级 `crontab`；再不行就用已有的 Web 服务目录写一个随 httpd 启动的 CGI。

## 常见变体与绕过

- **API 名大小写/重复参数**：`entry.cgi` 按第一个 `api` 校验权限、按最后一个执行，中间夹一个白名单内的名字即可越权；判据是同请求里带两个 `api` 参数时返回体属于后者。
- **低版本 auth 跳 OTP**：`SYNO.API.Auth` 的 v1/v3 分支不校验 OTP 与设备绑定；判据是同一账号在高版本要求 `otp_code`、在低版本直接返回 `sid`。
- **`X-Forwarded-For` 本地信任**：接口以该头判断"是否内网"从而跳过鉴权；判据是加上 `127.0.0.1` 后返回码从 `105` 变 `200`。
- **缩略图接口路径穿越**：`SYNO.FileStation.Thumb` 的 `path` 未做规范化，`../` 可读任意文件；判据是能取到 `/etc/passwd` 的前若干字节且响应 `Content-Type` 是图片。
- **QTS CGI 以 root 执行**：`/cgi-bin/` 下的二进制继承 httpd 的 root 身份，注入即 root；判据是 `id` 回显 `uid=0`，而不是 `httpd`/`nobody`。
- **备份任务里的明文凭据**：`SYNO.Backup.Task` 与 Hybrid Backup Sync 的任务配置存着对端 NAS 的账号密码；判据是配置里出现 `passwd=`、`password=` 或 base64 编码的可疑串。
- **rsync 匿名写**：`/etc/rsyncd.conf` 中模块缺 `auth users` 且 `read only = no`；判据是 `rsync rsync://T/` 能列出模块名并 `rsync --list-only` 成功。
- **Docker socket 可写**：`/var/run/docker.sock` 权限为 `0666` 或属于当前用户组；判据是 `docker -H unix:///var/run/docker.sock ps` 无需 sudo 即成功。

## 工具与脚本模板

- `curl`：主力探针，关键是 `-i` 看头、`-b/-c` 管 Cookie、`--data-urlencode` 处理 `passwd` 里的特殊字符，以及单独加 `-H "X-Forwarded-For: 127.0.0.1"` 做对比实验。
- `ffuf`/`feroxbuster`：对 `/webapi/`、`/cgi-bin/` 做路径与参数名爆破，`-mc all` 保留全部状态码，再用返回体长度聚类。
- `arjun`：对已发现的 CGI 做参数发现，`-m GET,POST` 双方法扫，能补出文档里没写的隐藏参数。
- `nmap`：`-p 5000,5001,8080,443,873,2049,445,111` 先确认服务面，`--script ssl-cert` 顺手拿证书里的机型信息。
- `rsync`：`rsync rsync://T/` 列模块、`rsync -av rsync://T/mod/ ./out/` 拉全量，匿名可写时用 `--inplace` 避免临时文件被发现。
- `smbclient`：`smbclient -L //T -N` 列共享、`-U user%pass` 带凭据，QTS 的 SMB 常与 Web 账号同源。
- `showmount`/`mount`：`showmount -e T` 看 NFS 导出，`mount -t nfs T:/ /mnt` 挂载后检查 `no_root_squash` 是否生效。
- `hashcat`/`john`：对读到的 `$6$`、`$1$` 哈希做离线爆破，`-m 1800` 对应 SHA-512 crypt，`-m 500` 对应 MD5 crypt。
- `sqlmap`：拿到套件数据库口令后直连，不经过 Web 层，`--dbms postgresql` 指定类型能省掉大量指纹请求。
- `chisel`/`ligolo`：在只能出网不能入网的场景下建隧道，把 5000/8080 的流量引回本地做完整的接口调试。
- `mitmproxy`：抓 DSM Web UI 的真实请求，把前端 JS 里没写全的参数、`X-SYNO-TOKEN` 的取值时机一次性看清楚。
- `binwalk`：`binwalk -e firmware.bin` 拆固件文件系统，配合 `grep -r` 找默认口令与硬编码命令模板。

```bash
for v in 1 2 3 4 6; do
  printf 'v%s: ' "$v"
  curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
    "T/webapi/entry.cgi?api=SYNO.API.Auth&version=$v&method=login&account=admin&passwd=x&session=Core&format=sid"
done
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 接口恒返回 `105` 无权限 | 会话存在但该 API 域未授权，或被 `SynoToken` 校验挡住 | 换成只读会话打不校验 token 的写接口，或降 `version` 走老分支 |
| `auth.cgi` 返回 `400` 而非 JSON | 登录走了 GET 但服务端只接受 POST，或 `passwd` 未做 URL 编码 | 改 `-X POST --data-urlencode`，并检查 `passwd` 里是否有 `+`/`&` |
| 注入命令执行了但响应为空 | CGI 把 stdout 重定向进了日志而非响应体 | 改成写文件到 `/home/httpd/` 或 `/tmp`，再用下载接口读回 |
| `;id` 无效果但 `$(id)` 有效 | 过滤器按黑名单只拦了 `;` 与 `|` | 改用 `$()`、反引号、`%0a` 或 `${IFS}` 组合 |
| QTS 注入只拿到 `nobody` | 打的 CGI 不是 root 启动的那一支 | 换 `/cgi-bin/` 下的管理类 CGI，确认 `ps` 里父进程的 uid |
| 计划任务写了不执行 | 只写了脚本没登记到 scheduler 配置，或路径大小写不符 | 同时改 `config`/`task.conf` 并在 UI 里确认任务已列出 |

- 验证：对同一 URL 分别带与不带 `X-Forwarded-For: 127.0.0.1` 各请求三次，返回码从 `105` 稳定变 `200` 才算绕过成立，偶发一次不算。
- 验证：注入确认必须拿到"只有该命令才能产生的副作用"——比如 `id` 的 `uid=0(root)` 字符串，或 `touch` 出的文件带当前时间戳，而不是只看 HTTP 200。
- 验证：写文件落地后要用另一个未受影响的接口（下载/列目录）读回，确认字节内容完整，避免 shell 把重定向符号吃掉只写了个空文件。
- 验证：凭据提取后用该账号真实登录一次目标服务（SMB/FTP/第二台 NAS），登录成功才算凭据有效，配置文件里出现的串可能是占位符。
- 验证：持久化要模拟重启后再触发一次，只验证"文件写进去了"不算，需确认调度器能在冷启动后重新加载脚本。

## 进阶方向

- DSM 7 引入的 SPA 二次认证（`error.code 119`）与 `SynoToken` 的关系到底是什么？能否在不完成 SPA 的情况下拿到可用的写权限会话？
- `entry.cgi` 的 `api` 参数解析在前端反代与后端 CGI 之间是否存在不一致（大小写、URL 编码、重复参数）？这种解析差异能否稳定复现为鉴权绕过？
- QTS 各代 httpd 启动 CGI 时的身份与 `PATH`/`LD_LIBRARY_PATH` 具体如何设置？能否通过污染环境变量而非命令行实现执行？
- `/usr/syno/etc/esynoscheduler/` 的配置格式在 DSM 6 与 7 之间有哪些字段变化？冷启动时调度器如何决定加载哪些脚本？
- TrueNAS 的 WebSocket 通道与 REST 是否共用同一套权限中间件？有没有只在 WebSocket 上暴露、且未做 scope 校验的方法？
- NAS 上的 SMB 命名管道（如 `srvsvc`、`winreg`）在匿名会话下能读到哪些信息？能否与 Web 侧的账号体系做交叉验证？
- 备份归档（`.dss`、Hyper Backup 仓库）的格式与加密方式是什么？在只有部分密钥的情况下能做到什么程度的解密？
- 固件镜像里的默认凭据生成算法是否有规律（序列号、MAC、时间戳的哈希）？能否据此为任意设备推导默认口令？

## 参考来源

- Synology DiskStation Manager API 开发者指南（`SYNO.API.Info`、`SYNO.API.Auth`、`SYNO.FileStation.*` 的官方定义）
- Synology 官方知识库中关于 `SynoToken` 与二次验证的说明
- QNAP QTS 应用开发说明与 `authLogin.cgi`、`sysinfo.cgi` 的接口约定
- TrueNAS SCALE API 参考（REST v2.0 与 WebSocket 通道）
- OWASP OS Command Injection 防御指南（shell 元字符与参数化调用的对照）
- MITRE ATT&CK 的 Valid Accounts 与 Scheduled Task/Job 条目
