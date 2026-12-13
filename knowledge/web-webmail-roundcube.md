---
title: "CTF Web - Webmail 与 Roundcube：存储型 XSS、附件处理与 IMAP 注入"
categories: ["web"]
topics:
  - "Roundcube 版本指纹与插件/皮肤入口"
  - "邮件正文 HTML 净化绕过与存储型 XSS 链"
  - "附件、rcmail-upload 与会话文件落点（temp/ 与 session）"
  - "IMAP/SMTP 参数注入与身份冒充"
signals:
  - "页面出现 roundcube 目录、rcversion= 或 _task=mail 参数，默认皮肤 larry/elastic"
  - "cookie 里 roundcube_sessauth 与 roundcube_sessid 成对出现，或 URL 带 _mbox=INBOX"
  - "发送邮件时能看到 _from/_to 隐藏字段，附件上传接口是 _action=upload"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Webmail 与 Roundcube：存储型 XSS、附件处理与 IMAP 注入

> **适用版本**：Roundcube 1.3.x / 1.4.x / 1.5.x / 1.6.x，PHP 7.4–8.2，MySQL/MariaDB 或 SQLite 后端
> **最后更新**：2026-12-10
> **覆盖**：版本指纹、HTML 净化绕过、附件与会话落点、IMAP/SMTP 参数注入、凭据与配置泄漏、身份冒充与后利用
> **参考**：Roundcube 官方文档、RFC 3501、RFC 5321、HTML Sanitizer API、PHP 会话文档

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

- 判读句：先分清「真 Roundcube 还是仿站」，仿站只抄登录页，`?_task=mail`、`?_task=settings`、`_action=upload` 会 404 或返回同一段 HTML。
- 判读句：再分清「拿到凭据前」还是「拿到凭据后」，前者走指纹 + 净化绕过 + 参数注入，后者走会话复用、identity 投毒与 SMTP 中继。
- 判读句：CTF 里只有两种触发模型，「邮件机器人定时收信」和「管理员用 webmail 看举报」，前者靠外部投递，后者靠站内互投。
- 判读句：`roundcube_sessid` 与 `roundcube_sessauth` 成对出现时，优先做会话复用而不是爆破密码，爆破了也不一定能过验证码。
- 判读句：URL 出现 `_mbox=INBOX&_uid=` 说明前端直接透传 IMAP 参数，注入面基本锁定在这两个字段上。
- 判读句：`temp/`、`logs/` 能直接 GET 到内容时，这条链就从 XSS 退化成「读配置 + 写文件」的常规 web 题，先拿信息再谈绕过。
- 看到 `/roundcube/` 目录或页脚 `Roundcube Webmail` 字样，说明是原生部署，下一步读 `CHANGELOG` 与 `program/js/app.js` 里的 `rcversion` 字符串。
- 看到 `?rcversion=` 或 `installer/` 目录还在，说明升级向导没删干净，下一步试 `_step=` 与 `_mode=rc` 组合，直接拿数据库账号。
- 看到 `roundcube_sessauth` 与 `roundcube_sessid` 同时下发，说明会话走 PHP 原生 session，下一步确认 `session_storage` 是 `db` 还是 `files`，以决定落点在数据库还是 `temp/`。
- 看到 `_task=mail&_action=upload` 返回带 `id` 的 JSON，说明附件走 `temp/` 暂存，下一步测该目录能否列目录或被直接 GET。
- 看到写信页隐藏字段 `_from`、`_to`、`_cc`、`_bcc`，说明收件人由前端提交，下一步只在本地抓包改包，做 CRLF 与额外 RCPT 试探。
- 看到 `logs/errors.log` 可读，说明目录权限失误，下一步从里面的 SQL 片段拿表结构与安装绝对路径。
- 看到皮肤目录同时存在 `larry` 与 `elastic`，说明版本落在 1.4–1.5 区间，`javascript:` 多已被过滤，要转向 SVG、CSS 与 `cid:` 方向。
- 看到正文在 iframe 里渲染且 `sandbox` 缺 `allow-same-origin`，说明脚本跑在唯一源里，存储型 XSS 打不到父页面，要改走 `target=_top` 或表单递交。
- 看到登录页带未校验的 `_url=` 跳转参数，说明存在开放重定向，可配合 SSO/密码重置场景做凭据钓鱼，而不是硬啃 XSS。

## 核心知识点

### 1. 指纹：先把 1.3 与 1.5 的净化差异钉死

- 目录级：`/roundcube/` 是默认 `INSTALL_PATH`；也常见 `/mail/`、`/webmail/`，用 `?_task=login` 做路径无关探测。
- 配置文件：`config/config.inc.php` 是主配置；面板安装时真实路径常是 `rcmail/config/config.inc.php`，两个都要试。
- 版本串：`program/js/app.js` 顶部有 `rcmail.env.rcversion`；`program/include/iniset.php` 的 `RCMAIL_VERSION` 常量是精确版本。
- `CHANGELOG` 是纯文本可直接 GET，1.3 条目以 `1.3.17` 起头，1.4 之后改成 `## 1.4.x` 小标题，措辞差异本身就是判据。
- 安装器残留：`installer/` 未删时 `_step=` 与 `_mode=` 会进入配置向导，`?rcversion=` 只在升级模式下出现。
- 插件枚举：`plugins/managesieve/`、`plugins/password/`、`plugins/zipdownload/`、`plugins/archive/`、`plugins/markasjunk/` 逐个 GET，403 与 404 的差别说明目录存在性。
- 皮肤差异：`skins/larry/` 是 1.3–1.4 默认，1.4 引入 `skins/elastic/` 并在 1.5 改为默认，`skins/classic/` 在 1.4 被移除，三个目录的存活组合能压缩版本区间。
- 静态资源：`skins/larry/styles.css`、`skins/elastic/styles/elastic.css` 的内容与官方 release 差异极小，可拿缓存戳 `?s=` 做二次确认。
- 依赖痕迹：`vendor/`、`composer.json`（部分发行版带）能看出用了哪版 `Net_SMTP`、`Mail_mime`，直接影响 SMTP 注入的可行性。
- 数据库脚本：`SQL/` 或 `sql/` 下的初始化脚本可读时，直接拿到 `users`、`identities`、`session` 三张表的完整列名。
- 错误页差异：未捕获异常会带出 `program/lib/Roundcube/` 下的文件路径，`X-Powered-By` 与 `Server` 头能确认 PHP 版本区间。
- 登录页文案：`_task=login` 的 `title` 与语言包文件名（`program/localization/`）能反推打包时间。
- 组合判据：`elastic` 存在 + `app.js` 含 `rcversion` + `installer/` 404 ⇒ 大概率 1.5.x，优先找 `cid:` 与 SVG 处理差异。
- 反例：反向代理把 `/roundcube/` 剥成 `/`、或整站静态化时，指纹会全部失效，此时改用 cookie 名与 `_task=` 参数做事后确认。
- 演示探测：
```
    curl -s "T:8080/roundcube/?_task=login" -o /dev/null -w "%{http_code} %{size_download}\n"
    curl -s "T:8080/roundcube/CHANGELOG" | sed -n '1,12p'
    curl -s "T:8080/roundcube/program/js/app.js" | grep -o "rcversion[^,]*"
```

### 2. HTML 净化：washtml 白名单与浏览器二次解析的缝隙

- 分工要清楚：`rcube_utils::html2text()` 只做纯文本降级，真正决定邮件正文能否执行的是净化器 `rcube_washtml`。
- 白名单来源：`rcmail` 把 `html_elements`、`html_attribs` 数组交给 `rcube_washtml`（视版本），白名单外的标签被解包或丢弃，`script`/`iframe`/`object` 整体删除。
- 链接检查：`wash_uri` 只放行 `http`、`https`、`mailto`、`cid`，`javascript:`、`data:`、`vbscript:` 被替换成 `#`，`target` 保留但会补 `rel`。
- `base` 与 `meta`：`<base>`、`<base target>`、`<meta http-equiv=refresh>` 在删除列表里，想靠 `<base>` 劫持相对链接基本走不通。
- CSS：`style` 属性走 `wash_css`，`expression()`、`behavior`、`-moz-binding` 被剥；`url()` 只留 `cid:`，`@import` 与外部 `background-image` 一般被删。
- SVG 面：`<use href="#x">`、`<animate>`、`<set>` 属于同一文档内引用，白名单如果只按标签名放行，动画改属性就可能把 `href` 换成 `javascript:`。
- 二次解析：服务端只净化一次，客户端若把正文塞进 `contenteditable`、引用回复、打印预览或 `innerHTML`，被替换成 `#` 的链接会以原文复活。
- 预览容器：`messagecontframe` 的 `sandbox` 组合随版本变化，`allow-scripts` 与 `allow-same-origin` 同时出现等于无沙箱，只出现前者则只能打自己。
- `cid:` 回填：正文里的 `cid:` 由 `_action=get` 按 `Content-ID` 查附件，若后端按 id 查但不校验归属，就能把别人的附件当图片拉进正文。
- 编码层：正文以 `text/html; charset=UTF-8` 返回，邮件头声明 `UTF-7` 或 `ISO-2022-JP` 时转码顺序出错，`<` 可能在某个解码器里复活。
- 属性白名单的坑：按属性名放行 `on*` 之外的 `style`、`class` 时，`style` 里的 `url()` 与 CSS 变量拼接需要单独过滤，历史绕过多出在这里。
- 文本分支：`text/plain` 邮件被 `html2text` 反向包裹成 `<pre>`，转义一旦漏掉 `&`，`&lt;script&gt;` 会被浏览器二次实体解码。
- 判据：把候选 HTML 喂给本地同版本 `rcube_washtml`，比对输出里 `href` 与 `style` 的残留形态，比盲猜浏览器行为可靠。
- 快速对照：
```
    <a href="javascript:alert(1)">x</a>   → href 被替换成 #
    <svg><use href="#p"/></svg><p id="p"> → use 常被保留
    <div style="background-image:url(cid:a)"> → 仅 cid 通过
```
- 记住顺序：先服务端净化，再浏览器解析；任何「净化后被拼接」的环节都是绕过点，优先找拼接而不是找新标签。

### 3. 会话与落点：temp/、logs/ 与 session 表

- `temp_dir` 默认相对安装根，附件暂存、模板缓存、部分日志都落在 `temp/`；`log_dir` 落 `errors.log`、`logins.log`、`sendmail.log`。
- `roundcube_sessid` 是 PHP 原生 session 的改名结果（`session_name`），服务端 `session.save_path` 常见 `/var/lib/php/sessions`，文件名 `sess_<id>`。
- `session_storage` 为 `db` 时会话进 `session` 表，列是 `sess_id` 与 `vars`，`vars` 就是 `session_encode` 的 `键|序列化值` 串。
- `session_storage` 为 `files` 时走 PHP 原生文件，CTF 里常因 `temp/` 可写而被直接读走，注意 `sess_` 前缀与 32 位十六进制 id。
- `roundcube_sessauth` 是登录后由服务端下发的独立认证 cookie，与会话 id 解耦，部分接口只认它，两个都缺一个就可能 401。
- 上传入口：写信页 `_action=upload` 接收 `_file[]`，返回 `{"action":"upload","add":[{"id":"...","name":"..."}]}`，`id` 就是后续 `_attachments[]` 的引用键。
- 临时文件：旧版命名如 `rcmAttmnt<uniqid>`，新版走 `rcube_uploads` 的哈希 id，落点仍在 `temp/`，发送成功后才随 MIME 组装进 IMAP `APPEND`。
- 可写目录：CTF 部署常把 `temp/`、`logs/` 设成 777；`temp/` 若在 web 根下且允许列目录，别人上传的附件就能直接下载。
- 反序列化面：`session` 表的 `vars` 与 `temp/` 缓存文件在部分版本用 `unserialize()`，可控键包括 `user_id`、`identity`、`search`、`list_mods`。
- 反序列化门槛：PHP 反序列化要求类已加载，Roundcube 自带 `rcube_*` 类多但 `__destruct`/`__wakeup` 可控面窄，往往要借 `vendor/` 里的组件凑 gadget。
- 会话固定：登录前后 `roundcube_sessid` 若不变，可先给管理员种一个已知 id，等其登录后直接复用。
- 权限位：`config/`、`temp/`、`logs/` 三者中任意一个可写，都能升级成写文件；`config.inc.php` 可写时直接加 `auto_include` 或改 `db_dsnw`。
- 缓存文件：`temp/<hash>.html` 之类是消息渲染缓存，读它能拿到已登录用户看过的正文，绕开 IMAP 直接泄内容。
- 判据：`GET /roundcube/temp/` 返回 200 且列目录 ⇒ 附件直读；`GET /roundcube/logs/errors.log` 返回 200 ⇒ 配置与 SQL 泄漏。
- 清理：会话文件与上传文件都带时间戳，CTF 里按修改时间排序能快速找到对手/机器人的痕迹。
- 版本差异：1.5 之后 `temp/` 下多了 `upload/` 子目录与更长的随机名，枚举思路要从「猜名字」转成「列目录 + 读索引」。
- 上传大小限制：`upload_max_filesize`、`post_max_size` 不一致时，大文件会被 PHP 静默截断，返回 200 但 `add` 为空。
- 会话 GC：`session.gc_maxlifetime` 很短时，拿到的 cookie 可能几分钟就失效，复用时先打一次 `_task=mail` 探活。
- 写文件组合：`temp/` 可写 + 无 `open_basedir` + 上传文件名可控扩展名，是 webmail 题最常见的 getshell 路线。
- 兜底：以上都不通时，回到 `errors.log` 找绝对路径与 `db_dsnw`，从数据库侧拿 `session` 表里的全部活动会话。

### 4. IMAP/SMTP 注入：换行截断与信封伪造

- 前端把 `_mbox`、`_uid`、`_page`、`_sort` 直接拼进请求，`_mbox` 进 `SELECT`/`EXAMINE`，`_uid` 进 `UID FETCH`。
- 转义函数 `rcube_imap_generic::escape()` 处理 `"` 与 `\`，对 `\r`、`\n` 的处理随版本不同，这是整条注入链的唯一分叉点。
- 命中形态：`_mbox=INBOX%0d%0aa3%20DELETE%20%22INBOX%22` 若被原样下发，就是标准 IMAP 命令注入，能删信、改标志、读别的邮箱。
- 参数化程度：1.4 之后 `_mbox` 先经 `rcube_utils::get_input_value` 与 IMAP UTF-7 转换，换行变成可打印字符，注入面显著收窄。
- `_uid` 一般被 `intval`，但 `_page`、`_search`、`_sort` 里的 `_sort=date` 之类若进 `SORT` 命令，同样是拼接点。
- `imap_open("{host:port/service}...")` 的 `imap_host` 来自配置，若能被注入 `}` 或追加 `/norsh`、`/notls`、`/novalidate-cert`，可改变连接行为甚至做 SSRF。
- 连接串里的 `%u`、`%p` 占位符由用户输入替换，若 `imap_user` 写成固定账号，登录任意邮箱都会落到同一 IMAP 账号，等于万能读信。
- `_to` 进 `Mail_mime` 的 `addTo`，正常路径有 `check_email()`；异常路径在 `rcmail_sendmail` 或 SMTP 驱动的信封生成，`\r\n` 可多加一个 `RCPT TO`。
- SMTP 层：`MAIL FROM:<...>`、`RCPT TO:<...>` 由 `Net_SMTP` 拼接，`_from` 若绕过校验进入信封，就能追加 `RCPT TO:<attacker>` 做收件人注入。
- 头部注入：`_subject`、显示名进 MIME 头，`\r\n` 可加 `Bcc:`；`mime_header_encode` 只处理编码，不负责剥离换行。
- 命令注入判据：带 `%0d%0a` 的 `_mbox` 返回 `BAD` 说明被转义，返回 `OK` 或异常超时说明命令被执行了。
- 信封注入判据：改 `_to` 为 `a@b%0d%0aRCPT%20TO:<c@d>`，看本地 MTA 日志或多出的投递回执，只有日志能确认。
- 时间盲注：删信、改标志这类操作会把 `_mbox` 状态改掉，刷新列表看到「邮件消失」就是成功，不需要回显。
- 只读利用：即使不能执行写命令，`SELECT` 拼出来的路径也能用来枚举其他用户邮箱名，配合 `%` 通配做目录探测。
- 对照报文：
```
    a1 SELECT "INBOX"
    a2 UID FETCH 1 (BODY.PEEK[])
    # 注入目标：_mbox=INBOX%0d%0aa3 DELETE "INBOX"
```

### 5. 密码与凭据：配置、日志与数据库三处漏水

- `config.inc.php` 的 `db_dsnw` 形如 `mysql://roundcube:pass@localhost/roundcube`，`db_dsnr` 是只读副本，两者可读即数据库失守。
- `imap_host`（如 `localhost:143` 或 `ssl://mail:993`）、`imap_user`、`imap_pass`（`%u`/`%p` 占位符）决定后端凭据形态。
- `smtp_host`、`smtp_user`、`smtp_pass`、`smtp_port`、`smtp_conn_options` 决定能否把 webmail 当发信跳板，重点看 `smtp_user` 是否固定。
- `des_key` 是 IMAP 密码的加密密钥，`users` 表 `password` 列必须拿它与算法一起才能解出明文。
- `logs/errors.log` 泄 SQL：`DB Error: ... SELECT ... FROM identities WHERE user_id=...` 直接给出表结构与注入点位置。
- `logs/logins.log`（`log_logins=true`）每行形如 `[时间] <sessid> Successful login for user@dom (ip)`，可枚举有效邮箱与来源 IP。
- `logs/sendmail.log` 记录发信参数，能看到 `MAIL FROM`、`RCPT TO` 的真实信封，用来验证注入是否生效。
- `identities` 表有 `email`、`name`、`signature`、`html_signature`、`standard`，`_task=settings&_action=edit-identity` 可改 `name` 与签名。
- 签名注入：`html_signature=1` 时签名按 HTML 存，若服务端不净化而客户端直接渲染，签名就是持久化 XSS 的入口。
- `users` 表存 `username`、`mail_host`、`password`、`language`、`preferences`，`preferences` 是序列化串，同样可能成为反序列化入口。
- 数据库里 `session` 表存全部活动会话，拿到读权限就能直接抢管理员会话，不必再走 XSS。
- 配置里的 `enable_installer`、`debug_level` 若为真，错误页会回显完整堆栈与 SQL，等于半个注入点。
- 环境变量：容器部署时 `ROUNDCUBEMAIL_DB_PASSWORD`、`ROUNDCUBEMAIL_DEFAULT_HOST` 一类变量会覆盖配置，读 `/proc/1/environ` 或 `.env` 更快。
- 默认口令：安装器生成的 `config.inc.php` 常带弱口令，`rcmail` 的安装文档示例值在 CTF 里被直接沿用。
- 加密细节：`des_key` 长度不足时 Roundcube 会回退到明文或弱加密，直接 base64 解码即可读出 IMAP 密码。
- 横向线索：`imap_host` 指向内网 IP 时，webmail 就是一个带凭据的内网跳板，可从它打 143/993/25/587。
- 判据优先级：`config.inc.php` 可读 > `errors.log` 可读 > `session` 表可读，三条任意一条通都不用继续死磕 XSS。
- 只读文件路径：`config/`、`logs/`、`temp/`、`SQL/`、`vendor/` 五个目录是 CTF 部署里最常被漏配权限的地方。

### 6. 后利用：从一封邮件到全站接管

- 会话复用：拿到 `roundcube_sessid` 后直接带 cookie 访问 `_task=mail`，服务端不绑 IP/UA 时就能读该用户全部邮件。
- 批量取信：`_task=mail&_action=show&_mbox=INBOX&_uid=N&_part=1` 按 uid 遍历，脚本化拉正文与附件，注意节流避免触发日志告警。
- 附件下载：`_action=get&_mbox=INBOX&_uid=N&_part=M` 直接拿原始附件，比 `show` 更适合批量导出。
- identity 投毒：改管理员 identity 的 `name` 或签名，等其发信、预览签名或改设置时触发，不经过收件箱所以更隐蔽。
- 触发面：`_task=settings` 的保存动作、`_task=mail&_action=compose` 的自动签名插入，都是「看一眼就中」的位置。
- `managesieve` 插件：`_task=settings&_action=plugin.managesieve` 可写 Sieve 规则，把目标邮件自动转发到外部地址，等于持久化窃听。
- `password` 插件：`_task=settings&_action=plugin.password` 改邮箱密码，若后端是同一套 LDAP/IMAP 口令，直接扩到域内其他服务。
- `zipdownload` 插件：`_ids` 参数拼接多个 uid，越界或类型混淆时可能把不在列表里的附件打进压缩包。
- SMTP 中继：登录后写信到任意外部域，`smtp_host` 允许开放中继时，webmail 就是现成的发信跳板，可用于钓鱼或横向投递。
- 数据库横向：`users`、`identities`、`session`、`contacts` 同库时，一次 SQL 注入或配置泄漏就能读全站账号与会话。
- 写模板持久化：`skins/larry/templates/` 或 `plugins/` 可写时植入模板片段，比 `temp/` 更隐蔽，且随页面渲染长期生效。
- 改配置持久化：`config.inc.php` 可写时加 `auto_include` 或改 `db_dsnw`，下次请求即加载，不依赖文件落地。
- 密码解密：拿到 `des_key` 与 `users.password` 后可还原 IMAP 明文，用于直连 IMAP 或撞其他服务。
- 出网受限时：用 `managesieve` 转发或 `smtp` 中继把数据带出去，比直接反弹 shell 更容易过 egress 策略。
- 盲打场景：管理员 bot 只访问站内页面时，XSS 只负责读 `_task=settings` 的 CSRF token 与 identity id，再用表单自动提交改签名。
- 判据：能读到别人 INBOX 说明越权成立；能改到 `user_id=1` 的 identity 说明已到管理员面。
- 痕迹：`errors.log`、`logins.log` 都会记录访问，真实场景要评估留存，CTF 里通常只需确认没把会话打挂。
- 收尾：先备份原始 `config.inc.php` 与目标 identity 再改，避免一改就把站点打挂、丢掉已拿到的访问。

## 攻击链与解题流程

### Step 1：确认真身与版本区间

**目的**：把目标从「任意 webmail」收敛到具体 Roundcube 版本，决定后面按 1.3 还是 1.5 的净化逻辑走。
**命令**：`curl -s "T:8080/roundcube/?_task=login" -D - | head -20` 与 `curl -s "T:8080/roundcube/CHANGELOG" | head -20`
**失败分支**：目录 404 但页面像 webmail，改试 `/mail/`、`/webmail/`、`/?_task=login`；全站静态化则改用 cookie 名与 `_action=upload` 探活。

### Step 2：拿入口，先试配置与日志再试爆破

**目的**：用最低成本拿到凭据或会话，避免在登录框上耗时间。
**命令**：`curl -s -o /dev/null -w "%{http_code}\n" "T:8080/roundcube/config/config.inc.php"`，同法试 `logs/errors.log`、`temp/`、`installer/`
**失败分支**：全部 403 时回退到 `?rcversion=` 的安装器路径与弱口令；仍不行就转 Step 3，用 XSS 打管理员。

### Step 3：构造净化绕过载荷并投递

**目的**：在收件人预览正文时执行脚本，拿到其会话或替其发信。
**命令**：`python3 -c "import base64;print(base64.b64encode(open('p.html','rb').read()).decode())"` 生成正文，再走 SMTP 或站内写信投递
**失败分支**：`script` 与 `onerror` 都被剥时，改试 SVG `<use>`、CSS `url(cid:)`、`<a target>` 组合；预览 iframe 沙箱太严则改打 identity 签名。

### Step 4：用已登录会话读信或改身份

**目的**：验证越权是否成立，并把一次性 XSS 变成持久化控制。
**命令**：`curl -b "roundcube_sessid=S; roundcube_sessauth=A" "T:8080/roundcube/?_task=mail&_action=show&_mbox=INBOX&_uid=1"`
**失败分支**：401 说明绑了 UA/IP 或 `sessauth` 不匹配，补齐两个 cookie 与 UA；仍失败则会话已轮换，回 Step 3 重打。

### Step 5：扩大战果并落地

**目的**：把 webmail 权限转成数据库、内网或 shell。
**命令**：`curl -b "roundcube_sessid=S" "T:8080/roundcube/?_task=settings&_action=edit-identity&_iid=1"` 观察表单字段，再决定改签名还是走插件
**失败分支**：设置页被禁用就转 `managesieve`/`password` 插件；插件全关则回到 IMAP 注入与 SMTP 中继，用邮件外带数据。

## 常见变体与绕过

- **安装器残留**：`installer/` 未删且可写，直接改配置拿到数据库与 IMAP 凭据；判据是 `_step=` 返回向导页面而非 404。
- **`_mbox` 换行截断**：旧版未剥 `\r\n`，`_mbox` 可追加任意 IMAP 命令；判据是 `%0d%0a` 后返回 `OK` 或邮箱状态被改。
- **SVG `<use>` 二次解析**：白名单放行 `use` 与 `animate`，动画把 `href` 改成 `javascript:`；判据是本地净化输出里 `use` 仍在。
- **`cid:` 跨用户引用**：正文 `cid:` 由 `_action=get` 按 id 查附件且不校验归属；判据是换 uid 后仍能取到图片。
- **identity 签名持久化**：`html_signature=1` 且服务端不净化，管理员每次发信都触发；判据是设置页保存后回显未转义。
- **`session` 表反序列化**：`vars` 走 `unserialize()`，可控键配合 `vendor/` gadget 打 RCE；判据是能写入 `session` 表或 `temp/` 缓存。
- **SMTP 信封 RCPT 注入**：`_to` 里的 CRLF 进信封，多加一个收件人；判据是 MTA 日志出现额外 `RCPT TO`。
- **`temp/` 直读附件**：目录可列且文件名可猜，绕过 IMAP 直接拿别人上传的附件；判据是 `GET /roundcube/temp/` 返回 200。

## 工具与脚本模板

    - `curl -sI "T:8080/roundcube/?_task=login"`：确认入口与 `Set-Cookie`，看 `roundcube_sessid`/`roundcube_sessauth` 是否成对
    - `curl -s "T:8080/roundcube/CHANGELOG" | head`：版本区间，比对 `## 1.5` 与 `1.3.` 前缀措辞
    - 目录枚举（gobuster/feroxbuster）：跑 `plugins/`、`skins/`、`installer/`、`logs/`、`temp/`，用 403/404 差异判存在
    - 代理改包（Burp）：只改 `_mbox`、`_uid`、`_to` 中一个字段，逐字段定位注入点
    - 本地净化测试页：把同版本 `rcube_washtml` 输出塞进不同 `sandbox` 的 iframe，观察链接是否复活
    - `python3 -c "import base64;..."`：把 HTML 正文编成 base64，按 `Content-Type: text/html` 组装 MIME 投递
    - `curl -b "roundcube_sessid=...; roundcube_sessauth=..."`：带双 cookie 走 `_task=mail&_action=show` 复现会话
    - `phpggc`：找 PHP 反序列化 gadget，目标对准 `session` 表 `vars` 或 `temp/` 缓存文件
    - `curl "T:8080/roundcube/logs/errors.log"`：读泄漏日志，拿绝对路径与 `db_dsnw` 片段
    - `swaks --to a@b --data mail.txt`：本地 SMTP 对照，判断注入发生在 webmail 层还是 MTA 层
    - `openssl s_client` 或裸 IMAP 客户端：手发 `SELECT "INBOX"`，验证换行截断是否真被执行

```python
import requests
s = requests.Session()
s.cookies.update({"roundcube_sessid": "S", "roundcube_sessauth": "A"})
for uid in range(1, 30):
    r = s.get("T:8080/roundcube/", params={
        "_task": "mail", "_action": "show", "_mbox": "INBOX", "_uid": uid})
    open("mail_%d.html" % uid, "wb").write(r.content)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `_mbox` 注入返回 `BAD` | 换行被 UTF-7 转换或转义函数剥掉 | 先确认版本与转义实现，再换 `_page`/`_sort`/`_search` 找别的拼接点 |
| `<script>` 被删但 `onerror` 保留 | 白名单按属性名放行，未校验事件属性 | 本地跑同版本净化器，枚举真正被保留的属性名 |
| 上传返回 `add` 为空 | `post_max_size` 与 `upload_max_filesize` 不一致，或文件名被拦 | 缩小文件重试，并核对 `_file[]` 字段名与分隔符 |
| 上传成功但附件 404 | `temp/` 不在 web 根，或 `upload_id` 已过期 | 看响应里的 `id` 形态，改走 `_action=get` 按 uid 取 |
| cookie 有效但接口 401 | 服务端绑 UA/IP，或 `sessauth` 与 `sessid` 不匹配 | 两个 cookie 成对带上并复现 UA，必要时重新登录取新对 |
| 反序列化不触发 | 类未加载，或 `session_decode` 先校验键与值的分隔格式 | 用真实会话串做模板，只替换目标键的值 |

- 验证：净化是否生效，看返回 HTML 里 `href` 是否被替换成 `#`，而不是看有没有弹窗。
- 验证：注入是否执行，看 `_mbox` 指向的邮箱状态（未读数、邮件是否消失）是否变化。
- 验证：会话是否越权，用 `_task=mail` 列出 INBOX 头，确认 uid 与目标用户一致。
- 验证：写文件是否成功，读回自己写的内容并确认时间戳，避免缓存命中造成假阳性。
- 验证：所有结论至少在两个入口复现一次（`show` 与 `get`、`CHANGELOG` 与 `app.js`），单点观测容易被反代或缓存骗。

## 进阶方向

- 1.4 与 1.5 的 `rcube_washtml` 在 SVG 与 CSS 上的具体差异：哪些标签从白名单移除、`url()` 的过滤正则怎么改的。
- `rcube_imap_generic::escape()` 各版本对 `\r`、`\n` 的处理，找出最后一个未剥离换行的版本，做成版本-载荷对照表。
- PHP 反序列化 gadget：`rcube_session` 与 `vendor/` 组件拼链，构造能只靠 `session` 表写入就触发的路径。
- `cid:` 引用与 `_action=get` 的归属校验逻辑：是否存在按 `Content-ID` 全局查找的实现，能否跨用户。
- 预览 iframe 的 `sandbox` 演进：`allow-same-origin`/`allow-scripts`/`allow-popups` 组合与浏览器行为对照。
- SMTP 信封在 `Net_SMTP` 不同版本里的换行处理，以及对 `MAIL FROM` 注入的实际影响面。
- 部署侧差异：Docker 环境变量、`installer/` 残留、`temp/` 权限三类误配在真实目标上的占比与利用顺序。
- 检测视角：`logs/logins.log` 与 `sendmail.log` 里哪些字段能区分正常用信与自动化越权拉取。

## 参考来源

- Roundcube Webmail 官方文档（安装、配置项、皮肤与插件）
- RFC 3501 IMAP4rev1
- RFC 5321 简单邮件传输协议
- HTML Sanitizer API 规范（W3C 草案）
- PHP 会话处理文档（session.save_path 与序列化处理器）
- OWASP Mail Header Injection 备忘
