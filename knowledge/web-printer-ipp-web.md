---
title: "CTF Web - 网络打印：IPP/CUPS 与嵌入式 Web 管理面"
categories: ["web"]
topics:
  - "IPP 协议与 CUPS 的 /printers 路由"
  - "打印机 Web 管理面的认证绕过"
  - "PJL/PS 注入与文件落地"
  - "设备固件与耗材接口的信息泄露"
signals:
  - "端口 631 返回 CUPS 页面或 IPP 响应头"
  - "端口 80/443 返回打印机型号页（HP、Brother、Epson、Kyocera）"
  - "存在 /ppd/、/printers/、/admin/ 或 /cgi-bin/ 路径"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 网络打印：IPP/CUPS 与嵌入式 Web 管理面

> **适用版本**：CUPS 1.6–2.4.x（2.2 起 `Allow` 语法统一；各发行版默认 `cupsd.conf` 对 `/admin` 的放宽程度差异极大，判断一律以实机响应为准）、IPP/1.1–2.2、HP FutureSmart 3–5、Brother 与 Epson 的嵌入式 Web 管理面
> **最后更新**：2026-12-13
> **覆盖**：IPP 报文结构与 operation-id、CUPS 的 `/printers` 与 `/admin` 双路由、`cupsd.conf` 三层鉴权与 UI/API 缺口、PJL 与 PostScript 的落盘原语、厂商 Web 管理面与 SNMP 信息面、spool 与 `printers.conf` 的凭据回收、打印机作为内网跳板的收尾
> **参考**：RFC 8010、RFC 8011、CUPS Software Administrators Manual、PJL Technical Reference、PostScript Language Reference、Printer Exploitation Toolkit 的研究文档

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

先读完这五条判读句再动手，能省掉一半的无效探测：

- 631 上有 CUPS 不等于能打：先看 `Server: CUPS/x.y` 响应头与 `/` 的 HTML 版本号，再决定走 IPP 语义攻击还是 Web UI 弱口令。
- 只开 9100 的设备没有 Web 面照样能打：9100 是原始打印流，PJL 按行解释，不需要握手、不需要认证、不需要凭据。
- `hp/device/`、`general/status.html`、`PRESENTATION/HTML/` 三类前缀是厂商判据，比型号字符串更可靠，直接决定下一跳路径表。
- 一旦能读到 `/etc/cups/` 或 `/var/spool/cups/`，基本等于拿到明文凭据，优先翻 `printers.conf` 的 `DeviceURI`，而不是继续在 Web 面上磨登录框。
- 打印机的价值通常不在"能打印"，而在它是内网少见的、同时持有域凭据与写权限、且几乎没有 EDR 的资产。

逐信号（看到 X 说明 Y，下一步查 Z）：

- 看到 631 返回 200 且带 `Content-Type: application/ipp`，说明是 CUPS 本体，下一步用 `ipptool` 发 `Get-Printer-Attributes`（0x000B）确认真实 printer-uri 与它支持的操作集。
- 看到 `/printers/<name>` 回 200 而 `/admin/` 回 401，说明认证只挂在管理 UI 上，下一步直接向 `/printers/<name>` POST 一个 `CUPS-Add-Modify-Printer`（0x4002）。
- 看到 80/443 首页含 `HP`、`Brother`、`EPSON`、`KYOCERA`、`RICOH` 字样或上述三类路径前缀，说明是厂商管理面，下一步按厂商路径表逐个取未授权页，重点抄序列号与固件版本。
- 看到 9100 可连且 2 秒内不断开，说明是裸打印端口，下一步发 `@PJL INFO ID` 取型号，再试 `@PJL INFO CONFIG` 与 `@PJL FSDIRLIST`。
- 看到任意 `.ppd` 下载链接，说明 PPD 与 printer-uri 强绑定，下一步读 PPD 里的 `cupsFilter`、`cupsCommands` 找过滤器注入点。
- 看到 `/cgi-bin/` 且带查询串，说明是老式嵌入式 CGI，下一步测命令注入与 `%2e%2e%2f` 穿越，多数设备对二次编码的 `..` 不做规范化。

## 核心知识点

### 1. IPP 报文结构与 CUPS 的 /printers 路由

IPP 是二进制协议，不是 HTTP 表单。请求体头 8 字节固定：

- 版本号：1 字节主版本 + 1 字节次版本，如 `0x02 0x00` 即 IPP/2.0，`0x01 0x01` 即 IPP/1.1。
- operation-id：2 字节大端，决定这次请求是打印、查询还是改配置。
- request-id：4 字节非零，服务端原样回填，用于匹配请求与响应。
- 之后才是属性组序列，一直到 `0x03` 为止；Print-Job 时 `0x03` 之后紧跟文档数据。

属性组用 1 字节 delimiter tag 分隔，五个值必须记住：

- `0x01` operation-attributes-tag：目标 URI、请求者、必需属性都在这里。
- `0x02` job-attributes-tag：job-name、document-format、copies 等作业参数。
- `0x03` end-of-attributes-tag：组序列结束，其后是文档体。
- `0x04` printer-attributes-tag：Get-Printer-Attributes 的响应体。
- `0x05` unsupported-attributes-tag：被拒属性回显在这里，是探测服务端白名单的捷径。

每个属性 = value-tag（1 字节）+ name-length（2 字节）+ name + value-length（2 字节）+ value；同名后续值用 `name-length = 0` 表示复用上一个名字。常用 value-tag：`0x21` integer、`0x22` boolean、`0x34` rangeOfInteger、`0x36` resolution、`0x41` textWithoutLanguage、`0x42` nameWithoutLanguage、`0x44` keyword、`0x45` uri、`0x47` charset、`0x48` naturalLanguage。

任何操作都必须先带两个属性，缺一个立刻回 `0x0400 client-error-bad-request`：`attributes-charset`（tag `0x47`，CUPS 只认 `utf-8`，其它值回 `0x040D client-error-charset-not-supported`）与 `attributes-natural-language`（tag `0x48`，如 `en`、`zh-cn`）。`printer-uri`（tag `0x45`）是绝大多数操作的必备属性，形如 `ipp://host:631/printers/<name>`。

CUPS 把 IPP 操作直接映射成 HTTP 请求：POST 到 `/printers/<name>` 且带 `Content-Type: application/ipp`，就等价于对该 printer-uri 发操作；POST 到 `/` 则走默认 printer-uri 或 `CUPS-Get-Printers`（0x4001）。高频 operation-id：0x0002 Print-Job、0x0006 Send-Document、0x000B Get-Printer-Attributes、0x4001 CUPS-Get-Printers、0x4002 CUPS-Add-Modify-Printer、0x4027 CUPS-Get-Document。

出错时先读 status-code，它决定下一步是爆破还是换面：`0x0000` successful-ok、`0x0401` client-error-forbidden、`0x0402` client-error-not-authenticated、`0x0403` client-error-not-authorized、`0x0407` client-error-not-found。401 与 403 的语义差别就是"没给凭据"和"给了但不在组里"。

真正决定攻击面的是路由语义：`/printers` 下的同一路径既服务 HTML 页面（GET），又服务 IPP（POST），而 `cupsd.conf` 里这两件事的鉴权是分开写的 —— 这正是下一节绕过的根因。

### 2. CUPS 认证模型与"只校验 UI 不校验 API"的绕过

`cupsd.conf` 的鉴权是三层叠加的，绕过基本都发生在层与层之间的缝隙里：

- 第一层 `<Location /path>`：定义路径的 HTTP 准入，`AuthType` 取 `None`、`Basic`、`BasicDigest`、`Negotiate`、`Default`，配 `Require valid-user`、`Require user @SYSTEM` 或 `Require user @OWNER`。
- 第二层 `<Limit OPERATION>`：把某个 IPP 操作单独设条件，例如 `<Limit CUPS-Add-Modify-Printer CUPS-Delete-Printer> Require user @SYSTEM`。不在任何 `Limit` 里的操作默认放行。
- 第三层 `<Policy name>`：作业级策略，用 `JobPrivateAccess`、`JobPrivateValues` 控制谁能读 job 的用户名、文件名与文档名。
- 用户组由 `SystemGroup` 指令给出（典型值 `lpadmin`，也常见 `sys root lpadmin`），`@SYSTEM` 就是它的别名；`AuthType Basic` 校验的是 `/etc/cups/` 下由 `lppasswd` 维护的 CUPS 自有口令文件，不是系统 shadow，所以系统账号字典在这里基本无效。

典型缺口按命中率排序：

1. 只写了 `<Location /admin>` 却没在 `/printers` 上写 `<Limit CUPS-Add-Modify-Printer>` —— 于是向 `/printers/foo` POST 0x4002 完全免认证，能把 `DeviceURI` 改成 `file:///` 或 `ipp://attacker/`。
2. `<Location />` 里写 `Allow all` 且 `AuthType None`，等于把 631 开成匿名 IPP 服务；收紧写法是 `Order allow,deny` + `Allow from 127.0.0.1`，2.2 起统一成 `Allow from all` 与 `Allow from localhost`。
3. 反向代理只对 HTML 路径加了 basic auth，未把 `Content-Type: application/ipp` 的 POST 纳入校验范围，于是绕过发生在代理层而非 CUPS 层。
4. Web UI 的登录框是前端摆样子，真正的接口走 `/admin/` 的 `cupsAdminSetServerSettings`，且未校验会话，直接构造表单即可。
5. `AuthType Negotiate` 配了 Kerberos 却把 `Require` 写成 `valid-user`，任意有效域账号（哪怕是最低权限）都能改配置。

补一条容易误读的：`AuthType Default` 的含义是"没有显式配置时取编译期默认"，多数发行版默认成 `Basic`，审计时把它当成 `None` 会做出完全相反的判断 —— 先发一个无凭据请求看回 401 还是 200 再下结论。

判据很简单：`/admin/` 回 401 后不要放弃，直接对 `/printers/<name>` 发一次无认证的 0x000B；回 200 说明 IPP 面是开的，回 401/403 才说明真挂了 `AuthType`。同理，某个操作被拦时立刻换 operation 再试一次 —— 缺口往往只在没被 `Limit` 覆盖的那几个操作上。

### 3. PJL / PostScript 注入与文件落到设备存储

两条独立管道，都能写文件，且都不经过 Web 认证。

PJL（Printer Job Language）走 9100 原始流，或走 IPP 的 `document-format: application/vnd.hp-pjl`。它以 UEL（`\x1b%-12345X`）开头、结尾，中间每条指令一行，大小写不敏感：

- `@PJL INFO ID` / `@PJL INFO CONFIG` / `@PJL INFO STATUS`：取型号、固件版本、内存、错误码，是最轻的指纹。
- `@PJL SET ...`：改运行时参数，如 `@PJL SET RESOLUTION=600`、`@PJL SET SERVICEMODE=HPBOOTROM`。
- `@PJL FSDOWNLOAD FORMAT:BINARY SIZE=<n> NAME="0:/../../etc/cron.d/x"`：把随后 n 字节原样写入设备文件系统，`0:` 是 flash 卷，部分机型允许 `../` 穿越出沙箱。
- `@PJL FSUPLOAD NAME="0:/../../etc/passwd" OFFSET=0 SIZE=4096`：读回文件，响应带 `SIZE=` 与二进制体，是最稳的读原语。
- `@PJL FSDIRLIST NAME="0:/"` / `@PJL FSQUERY` / `@PJL FSDELETE`：枚举、查询、删除，落地前先用它们确认真实卷名与可写目录。

PostScript 走 9100 或 `document-format: application/postscript`，首行必须是 `%!PS-Adobe-3.0`。危险面在 `setpagedevice` 的 `OutputFile` 与 Ghostscript 的管道设备：

```postscript
%!PS-Adobe-3.0
/out (%pipe%id > /tmp/p.sh) def
<< /OutputFile out >> setpagedevice
showpage
```

Ghostscript 从 9.50 起默认 `-dSAFER`，`%pipe%` 会被拦；但设备侧的 RIP 多为老版本 Ghostscript 或自研解释器，`(filename) (w) file` 直接落盘仍然常见。判据是发一个只含 `%!PS` 头与 `showpage` 的作业，若 spool 目录多出一个 data 文件且作业转 completed，说明 PS 通道通。

一个常被忽略的细节：PJL 的 `FS*` 命令要求作业以 UEL 包裹且以 `@PJL ENTER LANGUAGE=PCL` 之类切换，缺了尾部 UEL 设备会一直等数据，看起来像"无回显"。

### 4. 设备 Web 管理面：厂商路径、SNMP 与扫描凭据

嵌入式 Web 面几乎都长在同一套模板上：一个免认证的"状态页"泄露型号、固件、序列号，一个要口令的"配置页"存着 SMB、FTP、LDAP 的凭据。路径前缀是最快的厂商判据：

| 厂商 | 未授权入口 | 常泄露内容 |
| --- | --- | --- |
| HP（FutureSmart） | `hp/device/DeviceStatus/Index`、`hp/device/this.LCDispatcher` | 型号、固件、地址簿、`DevMgmt/DiscoveryTree.xml` |
| Brother | `general/status.html`、`general/information.html?kind=item` | 计数器、耗材余量、部分机型 `/admin/` 默认口令 |
| Epson | `PRESENTATION/HTML/TOP/PRTINFO.HTML`、`PRESENTATION/HTML/INDEX.HTM` | 序列号、网络配置；Web Config 初始口令常为序列号 |
| Kyocera | `startwlm/Start_Wlm.htm`、`/wlm/` | 机型、Command Center 入口、固件上传页 |
| Ricoh | `web/guest/en/websys/webArch/mainFrame.cgi`、`/web/entry/en/` | 计数器、固件、部分路径免认证 |
| Lexmark | `cgi-bin/dynamic/printer/config/reports/deviceStatistics.html` | 页数、耗材、序列号、部分 SNMP 配置 |

SNMP 是并行的信息面，团体字 `public` 命中率极高：`1.3.6.1.2.1.43` 是 Printer MIB（`prtGeneralPrinterName` 给设备名、`prtMarkerSuppliesDescription` 给耗材型号），`1.3.6.1.2.1.25.3.5.1.1` 的 `hrDeviceDescr` 直接回型号字符串；厂商私有 MIB 下还能读到地址簿与 SMTP 配置。

可写团体字（`private`）配合 `1.3.6.1.2.1.43.5.1.1.1` 能改设备描述，部分老机型可用 SNMP set 触发配置重载，这条路的杀伤力取决于 MIB 实现的粗糙程度。

凭据回收的重点对象是"扫描到 SMB / FTP / 邮件"：设备必须以某个域账号挂载共享，于是配置页里存着 `smb://DOMAIN/user:pass@server/share` 形态的明文或可逆密文；LDAP 绑定口令、SMTP 认证口令同理。拿到之后直接 `smbclient -L` 验证，往往一步到位置换出域内第一跳。

默认口令的规律值得单独记：Epson 的 Web Config 初始口令是序列号，Brother 部分机型是 `initpass`，Kyocera 常见 `Admin` 配 `admin00`，HP 早期机型为空或与序列号后几位相关。这三个先试再爆破，能省掉大量请求。

一个常被忽略的入口是 WSD 的 `DevMgmt/DiscoveryTree.xml`：它把设备的服务端点全列一遍，包括那些首页上没有链接的配置页与上传接口。

### 5. 打印后台文件：spool、control 与 printers.conf

一旦有任意文件读（LFI、目录穿越、`@PJL FSUPLOAD`、容器挂载），按这个顺序翻：

- `/etc/cups/printers.conf`：每个 `<Printer name>` 段落里的 `DeviceURI` 直接决定凭据形态 —— `ipp://user:pass@host/printers/x`、`socket://host:9100`、`lpd://host/queue`、`smb://DOMAIN/user:pass@server/printer`、`dnssd://...`。`smb://` 的口令是最常见的 flag 载体。
- `/etc/cups/cupsd.conf`：`SystemGroup`、`Listen` 绑定地址、各 `<Location>` 的 `Allow`/`Require`。它解释了为什么某个路径能匿名访问，是写利用脚本前必读的一页。
- `/etc/cups/cups-files.conf`：`SystemGroup`、`RequestRoot`、`TempDir`、`ServerBin` 的真实位置，路径被改过的发行版（如容器镜像）只看默认值会找错地方。
- `/var/spool/cups/c000NN`：control 文件，纯文本键值对，含 `Job-originating-user-name`、`Job-originating-host-name`、`job-name`、`document-format`、`job-id`。`job-name` 常被题目用来塞提示。
- `/var/spool/cups/d000NN-001`：对应的文档数据流。`application/postscript` 直接可读；`application/vnd.cups-raw` 可能是 PJL 或厂商私有格式，`strings` 一遍再判断。
- `/var/spool/cups/tmp/`：过滤器临时文件，Ghostscript 崩溃后常留中间产物，比正式 spool 更好读。
- `/var/log/cups/access_log` 与 `error_log`：前者给出谁在何时打了什么，后者泄露 PPD 路径、过滤器命令行与认证失败原因，是复现链路的地图。
- `/etc/cups/ppd/<name>.ppd`：除 `cupsFilter` 外还含 `*cupsCommands`、`*cupsManualCopies`、`*DefaultRemoteHost`，后几项常常直接给出上游 CUPS 的内网地址。
- `/etc/cups/subscriptions.conf`：订阅（push notification）配置，`Notify-Recipient-Uri` 是回调地址，既能当 SSRF 用，也能反查内网有哪些同构服务。

只有写权限时反向利用同样成立：往 `/etc/cups/printers.conf` 注入 `DeviceURI file:///tmp/x`，或用 `lpadmin -p p -v 'file:///etc/cron.d/x'` 让 CUPS 以 root 身份把作业写到任意路径 —— `cupsd` 以 root 运行过滤器，落到 `file:` 后端时的经典提权面。判据是 `lpstat -v` 能看到新队列，且重启后 `/etc/cron.d/` 出现文件。

另外注意 `/var/cache/cups/` 下的 `job.cache` 与 `ipp.cache`：前者保留最近作业的属性快照，作业已删除但属性还在，是找回 `job-name` 的后门。

选择顺序也有讲究：只能读一个文件时选 `/etc/cups/printers.conf`；能目录遍历时先 `ls /var/spool/cups/` 找未完成的 `d*`，那里的内容常常就是上一道题的输出，或者下一次要投递的 payload。

### 6. 收尾：从打印机到域凭据与内网跳板

打印服务的真正价值在于它是域内少见的、同时持有凭据与写权限、且监控极薄的一类资产。收尾按三条路走：

- 凭据路：`printers.conf` 或 Web 配置页里的 `smb://DOMAIN/user:pass@` → `smbclient -L //dc -U 'DOMAIN/user%pass'` 枚举共享 → `netexec smb` 看是否本地管理员 → 决定是 `secretsdump` 还是找可写的脚本目录。扫描到 SMB 的口令通常是服务账号，权限比预期大。
- 跳板路：能改 `DeviceURI` 或 `cupsFilter`，就能让 CUPS 在"服务端"执行命令 —— 在 `cupsFilter` 里塞 `sh -c`，等于从一个 Web 面直接拿到跑 cupsd 的主机 shell，再以它为源访问只有打印网段可达的内部服务。
- 固件路：管理面通常带固件升级上传口（HP 的解决方案安装页、Brother 的 `/admin/` 固件页、Kyocera 的 `/wlm/`）。多数设备的签名校验只覆盖下载渠道而非上传体，把厂商 `.bin` 换成自定义包即可；判据是上传后回 `OK` 且设备重启、状态页版本号变化。
- 耗材接口路：耗材页与计数器页往往走同一套 CGI，未做权限区分，改动耗材阈值或重置计数器的接口常常顺带暴露写文件与命令执行参数。
- 拒绝服务路：`@PJL FSDELETE`、超长 `job-name`、畸形 IPP 属性长度都能把 cupsd 或设备打挂。只用于确认"输入真的被执行"，不要当主攻，也不要留在最终 exp 里。
- 持久化路：`file://` 后端的落盘路径加 cron、udev、systemd 触发器，是把"打印"升级成"持久化"的最短路径；落盘目录要选 CUPS 有写权限且会被自动加载的位置。

三条路的成本差异很大：凭据路几乎零成本，跳板路要能改配置，固件路要能上传镜像，所以顺序永远是凭据 → 跳板 → 固件，不要一上来就拆固件。

还有两个最容易漏的落点：一是管理面的"地址簿导出"与"设备配置备份"，通常是一键下载的加密包，包内的 SMB 口令用固定密钥加密，逆出密钥就能离线解密同型号的全部备份；二是设备日志里会记录最近登录的域账号名，和 `printers.conf` 里的口令拼起来常能凑出可用的凭据对。

判据统一成一句：任何一步能读到 `printers.conf` 里的 `smb://...@`，就直接切去凭据验证，不要在 Web 面上继续磨。

处置建议：拿到设备后先把 `printers.conf`、地址簿、设备配置备份各 dump 一份固化到本地再动手改 —— 题目环境通常只给一次重启机会，改坏队列后原来的凭据就再也读不到了。

CTF 里 flag 的高频落点依次是：`printers.conf` 里 `DeviceURI` 的口令字段、`/var/spool/cups/d*` 的数据流、设备状态页的序列号、以及固件包里的硬编码密钥。按这个顺序找，命中率最高。

## 攻击链与解题流程

### Step 1：端口与厂商指纹

**目的**：在 60 秒内确定目标属于"CUPS 主机"还是"嵌入式设备"，两条路的打法完全不同。
**命令**：`nmap -sV -p 80,443,161,515,631,9100,8080 --script=snmp-info,pjl-ready-message <ip>`
**失败分支**：631 回 `Connection refused` 但 9100 开着说明只有裸打印口，直接跳 Step 3 的 PJL；80/443 只回 CDN 默认页则可能是反代后置，改试 Host 头与 `/printers/` 路径。

### Step 2：IPP 语义探测

**目的**：确认 printer-uri 的真实名字与目标支持的操作集，避免后续操作全打在 `client-error-not-found` 上。
**命令**：`ipptool -tv ipp://<ip>:631/printers/<name> get-printer-attributes.test`，或用下面的 Python 片段手搓一个 0x000B 请求。
**失败分支**：回 `0x0407 not-found` 说明队列名不对，先发 0x4001 `CUPS-Get-Printers` 列表；回 `0x0400 bad-request` 说明属性缺 `attributes-charset` 或版本号写错。

### Step 3：认证面判断与绕过

**目的**：区分"真的挂了 AuthType"与"只保护了 UI"，后者能免认证改队列。
**命令**：`curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/ipp' --data-binary @add.ipp '<ip>:631/printers/<name>'`
**失败分支**：回 401 时不要停，把 operation 从 0x4002 换成 0x000B、0x0002、0x4027 各试一次，缺口常出现在没被 `Limit` 覆盖的那几个；全 401 再转 631 的 Web UI 弱口令或 `cups-browsed` 侧路。

### Step 4：落盘与读文件

**目的**：把"能发作业"变成"能读写设备或主机文件系统"。
**命令**：`printf '\033%%-12345X@PJL INFO ID\r\n@PJL FSDIRLIST NAME="0:/"\r\n\033%%-12345X' | nc -w3 <ip> 9100`
**失败分支**：9100 无回显时改用 IPP 投递 `document-format: application/vnd.hp-pjl` 的作业，再从 `/var/spool/cups/d*` 取响应；设备不支持 `FS*` 时退回 PostScript 的 `setpagedevice` 落盘或 `cupsFilter` 注入。

### Step 5：凭据回收与横向

**目的**：把设备侧信息换成域内可用的身份，完成题目要求的内网跳板。
**命令**：`smbclient -L //<dc> -U 'DOMAIN/scanuser%pass' -m SMB3`，再 `netexec smb <c段> -u scanuser -p pass --shares`
**失败分支**：`NT_STATUS_LOGON_FAILURE` 说明口令是设备侧加密后的密文，回 Web 配置页用"测试连接"按钮回显明文；账号被锁时改用 SNMP 读到的设备名去撞同名本地账号。

## 常见变体与绕过

- **只保护 UI 不保护 API**：`<Location /admin>` 上了 `AuthType Basic` 而 `/printers` 没有对应 `<Limit>`，IPP 操作直接免认证通过；判据是 `/admin/` 401 但 POST `/printers/x` 回 200。
- **反代只校验 GET**：Nginx 前置把 basic auth 写在 `location /` 且只对 `GET` 生效，`Content-Type: application/ipp` 的 POST 直接穿透；判据是带同一个 Cookie 的 POST 不被挑战。
- **9100 裸端口无认证**：设备只暴露原始打印流，Web 面关闭；判据是 `nc` 连上后 2 秒不 RST，且 `@PJL INFO ID` 有回包。
- **PPD 过滤器注入**：`cupsFilter` 里带 `sh -c` 或相对路径，作业触发时以 root 执行；判据是 `error_log` 里出现过滤器命令行且路径可控。
- **IPPS 与证书缺口**：631 上跑 TLS 但用自签证书且不校验客户端，`ipptool` 加 `-E` 即可；判据是 `openssl s_client` 能拿到设备自签证书的 CN 等于型号。
- **固件上传未验签**：管理面接受自定义 `.bin`，只校验头部魔数；判据是上传后版本号变化且设备重启一次。
- **SNMP 可写**：团体字为 `private` 且 `1.3.6.1.2.1.43.5.1.1.1` 可 set；判据是 `snmpset` 改设备名后 Web 状态页同步变化。
- **扫描到 SMB 的凭据复用**：设备用域服务账号挂载共享，配置页存明文；判据是 `smbclient -L` 用该账号能列出域控共享。

## 工具与脚本模板

- `ipptool`：CUPS 自带 IPP 客户端，`-tv` 逐属性打印 tag 与长度，配 `.test` 文件可对任意 operation 做批量断言。
- `ippfind`：`ippfind -T 5 -s . _ipp._tcp` 在广播域枚举所有 IPP 服务，比扫 631 更快拿到真实 printer-uri 与队列名。
- `nmap`：`-p 80,443,161,515,631,9100 --script=snmp-info,pjl-ready-message`，一条命令同时摸 Web 面、LPD、IPP、裸打印口与 SNMP。
- `curl`：`--data-binary @req.ipp -H 'Content-Type: application/ipp'` 是手搓 IPP 的唯一正确载体，务必用 `--data-binary`，`-d` 会破坏 `\x00`。
- `PRET`：`pret.py <ip> ps` / `pret.py <ip> pjl` 封装了 9100 上的 PS 与 PJL 交互，先用 `info` 子命令取型号再做读写。
- `snmpwalk`：`-v2c -c public 1.3.6.1.2.1.43` 取 Printer MIB，`1.3.6.1.2.1.25.3.5.1.1` 取 `hrDeviceDescr`，两条命令即可完成厂商判定。
- `smbclient` / `netexec`：验证 `printers.conf` 里的 `smb://` 凭据，先 `-L` 列共享再 `--shares` 判读写权限。
- `lpadmin` / `lpstat -v`：在拿到 cupsd 主机 shell 后改 `DeviceURI` 造 `file://` 队列，是 CUPS 侧最直接的提权原语。
- `cupsfilter`：本地复现 PPD 过滤器行为，把可疑 `cupsFilter` 抽出来单独跑，确认是否落到 `sh -c`。
- `binwalk` + `strings`：固件 `.bin` 解包与符号回收，找硬编码口令、私钥、调试串口参数与签名校验函数。
- `tcpdump`：抓 9100 与 631 的原始流，确认 UEL 包裹与属性字节序列是否与预期一致。
- `openssl s_client`：`-connect <ip>:631 -servername <name>` 看 IPPS 的自签证书，CN 与 O 字段常直接泄露型号与厂商标识。

最小 IPP 请求构造（Python，改 operation-id 即可复用）：

```python
def attr(tag, name, val):
    return bytes([tag]) + len(name).to_bytes(2, 'big') + name + len(val).to_bytes(2, 'big') + val
body = b'\x02\x00' + (0x000b).to_bytes(2, 'big') + (1).to_bytes(4, 'big')
body += b'\x01' + attr(0x47, b'attributes-charset', b'utf-8')
body += attr(0x48, b'attributes-natural-language', b'en')
body += attr(0x45, b'printer-uri', b'ipp://127.0.0.1:631/printers/hp')
body += b'\x03'
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 回 `0x0400 client-error-bad-request` | 缺 `attributes-charset` 或 `attributes-natural-language`，或版本号只写了 1 字节 | 补齐两个必需属性，版本用 `0x01 0x01` 或 `0x02 0x00` |
| GET `/printers/x` 200 但 POST 401 | 该路径的 `<Limit>` 覆盖了目标操作，或 `AuthType` 只挂在 POST 上 | 换 operation（0x4002 → 0x000B → 0x4027）逐个试免认证面 |
| 9100 发了 PJL 无任何回显 | 作业未用 UEL 包裹，或尾部缺 UEL 导致设备一直等数据 | 首尾都补 `\x1b%-12345X`，并先用 `@PJL INFO ID` 做最小回读 |
| `@PJL FSUPLOAD` 回 `FILEERROR` | 路径不在设备认可的 `0:`/`1:` 卷，或 SIZE 超过单次上限 | 先 `@PJL FSDIRLIST NAME="0:/"` 枚举真实卷名，再按 4 KB 分段读 |
| 读到 `smb://` 但 `smbclient` 报登录失败 | 存的是设备侧加密密文，或域前缀没带 | 用 Web 配置页的"测试连接"回显明文，或补成 `DOMAIN\user` |
| `cupsFilter` 改了却不执行 | 过滤器只在作业真正进入 RIP 时调用，且按名在 `ServerBin/filter` 下查找 | 先 `lp -d q /etc/hostname` 走完整链路，再看 `error_log` 的过滤器命令行 |

- 验证：`ipptool -tv ipp://h:631/printers/x get-printer-attributes.test` 必须回 `status-code = successful-ok`，否则属性字节都没解析对，后续全部结论都不可信。
- 验证：`@PJL INFO ID` 回包里出现 `HP`、`Brother`、`KYOCERA` 之一，才算真打通 PJL；只连上端口不算。
- 验证：`printers.conf` 里每条 `DeviceURI` 都要单独验一次，别只验第一条 —— 题目常把 flag 放在第二条的 `smb://` 里。
- 验证：写文件是否成功要用 `@PJL FSUPLOAD` 或 `lpstat -o` 二次确认，不能以 HTTP 200 或作业 submitted 当成功。
- 验证：固件上传后必须回读版本号（状态页或 `@PJL INFO CONFIG` 的 `FWVER`）确认变化，否则可能只是排队未生效。

## 进阶方向

- **IPP 属性模糊测试**：对 `job-attributes-tag` 下的 `job-name`、`document-format`、`attributes-natural-language` 做超长与畸形长度填充，观察 cupsd 的崩溃点与是否落到 C 层内存错误，这条线在 CTF 里常被当作 pwn 的上游。
- **`cups-browsed` 与 DNS-SD 投毒**：伪造 `_ipp._tcp` 广播让主机自动添加一个指向攻击者的队列，再借 `printer-uri` 反打回本地，是"无认证"链条里最容易复现的一环。
- **PPD 的 `cupsFilter` 语义边界**：过滤器名是否允许绝对路径、`argv` 如何被 `cupsd` 拼接、`CUPS_SERVERBIN` 是否可被环境覆盖，这三点决定了注入能否稳定 RCE。
- **PJL 文件系统映射差异**：HP 的 `0:`/`1:`/`2:` 卷与 Brother、Ricoh 的私有卷号完全不同，做一套卷名到真实挂载点的映射表，能显著提高 `FSUPLOAD` 的命中率。
- **设备固件签名校验的绕过面**：升级包的清单文件是否单独验签、压缩包内是否允许路径穿越、版本号回滚是否被拒，三点决定了自定义包能否落地。
- **扫描到 SMB 的凭据加密方式**：不同厂商对配置页里的 SMB 口令分别用明文、固定密钥异或、可逆 AES 存储，逆出固定密钥即可离线解密任意同型号设备的配置备份。
- **打印协议与容器逃逸的交点**：容器里跑的 CUPS 常挂载宿主的 `/dev` 与 spool 目录，`file://` 后端加挂载点穿越是把容器内权限打到宿主的常见路径。
- **LPD（RFC 1179）队列名注入**：515 端口上的队列名不过滤 `..`，`lpd` 会把它拼进 spool 路径，这条老路在只开 515 关 631 的设备上仍然是唯一的入口。

## 参考来源

- RFC 8010：Internet Printing Protocol/1.1 — Encoding and Transport（属性组、value-tag 与长度字段的权威定义）
- RFC 8011：Internet Printing Protocol/1.1 — Model and Semantics（operation-id、status-code 与必需属性）
- CUPS Software Administrators Manual（`cupsd.conf` 的 `<Location>`、`<Limit>`、`<Policy>` 三层鉴权语义）
- HP Printer Job Language Technical Reference Manual（`@PJL FS*` 与 UEL 的命令语法）
- Adobe PostScript Language Reference, Third Edition（`setpagedevice` 与 `OutputFile` 设备参数）
- Printer Exploitation Toolkit 及其配套的打印机安全研究（9100、PJL 与 PS 的实战原语整理）
