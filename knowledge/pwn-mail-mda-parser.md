---
title: "CTF Pwn - 邮件解析器与 MTA/MDA 攻击面"
categories: ["pwn"]
topics:
  - "MIME 结构与头部解析边界"
  - "编码传输与解码长度失配"
  - "附件与压缩包递归"
  - "反病毒与投递链路"
signals:
  - "目标运行 SMTP/IMAP/POP3 或邮件网关组件"
  - "存在可控的 .eml、附件上传或 MIME 解析入口"
  - "崩溃点出现在 base64/quoted-printable 解码或头部折叠处"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 邮件解析器与 MTA/MDA 攻击面

> **适用版本**：Postfix 3.x、Exim 4.x、dovecot 2.3+、procmail 3.22、mutt/claws-mail 等常见 MUA 解析器
> **最后更新**：2026-12-10
> **覆盖**：MIME 边界与嵌套、编码传输长度失配、地址与头部状态机、附件路径穿越与压缩递归、MTA/MDA/Maildir 投递链路、畸形邮件构造与 ASAN 调优
> **参考**：RFC 5322、RFC 2045/2046、RFC 2231、RFC 6531、Postfix Architecture Overview、procmailrc 手册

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

- 一封"看起来很正常"的邮件就能打崩服务，先怀疑解码长度与声明不符，而不是真实协议漏洞。
- 崩溃点落在 `Content-Type` 分发或边界扫描里，往结构解析方向查；落在 `base64_decode`/`qp_decode` 里，往长度计算方向查。
- 收件后转投给本地 MDA 才崩，说明入口在投递链路而非 SMTP 对话层，payload 的落点与权限要重新估。
- 同一封邮件网页客户端显示正常、命令行客户端崩，说明两者用的解析库不同，取更宽松的那个当基线。
- 附件能落地但目录不对，先按路径穿越处理，不要一上来就当溢出。

- 看到 25/587 端口且 `EHLO` 回显 `8BITMIME`、`SMTPUTF8`、`SIZE`，说明是完整 MTA，下一步查 `MAIL FROM` 的 `BODY=` 与 `SIZE=` 参数是否被回显。
- 看到可控的 `.eml` 上传或 `message/rfc822` 转发入口，说明解析器跑在应用进程内，下一步用 `rb` 抓原始字节与两套库对照。
- 看到崩溃栈里有 `base64`、`qp`、`rfc822`、`mime` 之类符号，说明解码或头部状态机是入口，下一步量"输入长度"与"分配长度"的关系。
- 看到 `filename=` 或 `name=` 参数可控，说明附件落地路径是可控点，下一步测 `..`、绝对路径、盘符与 UTF-16 名。
- 看到进程树里有 procmail、dovecot-lda，说明二次解析在本地用户态，下一步查 `.procmailrc` 与索引文件的权限与竞态。
- 看到上传字段或查询串里出现 `Content-Type:` 字样，说明邮件被当普通表单塞进 HTTP，解析器在应用侧而非 MTA 侧。
- 看到 `550 5.7.1`、`554 5.6.0` 这类策略拒绝，说明前面还有内容过滤层，真正该打的是拒绝理由上游的那个解析器。

## 核心知识点

### 1. MIME 结构：边界、嵌套与头部折叠

- `Content-Type` 的 `boundary` 是 ≤70 字符的分隔符，在体里表现为行首 `--<boundary>`，结束边界是 `--<boundary>--`；只做前缀比较的实现会把 `--boundaryX` 也当边界。
- 合法边界必须独占一行（前面只有 CRLF），宽松实现直接 `find()` 全局搜索，于是正文里任意 `--boundary` 都能切出新 part。
- 边界可以带引号（`boundary="a b"`），引号内允许空格与特殊字符；先去引号还是先按分号切参数，结果不同。
- 嵌套 `multipart/*`（`mixed` 套 `alternative` 套 `related`）在多数实现里递归解析，深度计数常常缺省或上限设得极大。
- `Content-Transfer-Encoding` 五种取值：`base64`、`quoted-printable`、`7bit`、`8bit`、`binary`；后三种不解码，按原始字节交给下游。
- 声明与实际不符时（写 `7bit` 实际塞二进制），解码分支与透传分支拿到的长度不同，下游按谁分配就是分歧点。
- 头部折叠：CRLF 后紧跟 SP 或 HTAB 表示续行，展开时应删除这对 CRLF+WSP 并保留一个空格。
- 只识别 `\n` 的实现遇到 `\r\n ` 的续行，会把 `\r` 留在值尾，把续行当成一个新头。
- 头部行长度上限各家不同（规范建议 998，实现里常见 8192 或 64KB），超限时的截断/拒绝策略是差异源。
- `Received` 链由每个经手 MTA 在顶部追加一条 `from A by B; 时间戳`，条数不设限，解析器常按固定数组存。
- `Message-ID`、`References`、`In-Reply-To` 没有长度上限，索引器按定长缓冲拷贝时是经典溢出点。
- 同一头重复出现（两个 `Content-Type`、两个 `boundary=` 参数）时取第一个还是最后一个因实现而异，形成解析分歧。
- 空行是头/体分界，缺失空行时整封邮件被当成头，头里的 `\r\n\r\n` 变成第二次切分点。
- `multipart/digest` 里子 part 的默认类型是 `message/rfc822` 而非 `text/plain`，按默认值处理的实现会走另一条递归路径。
- `Content-Type` 参数分隔用 `;`，参数值里的 `;` 必须加引号，否则 `boundary=a;b` 会被拆成 `boundary=a` 与一个无名参数。
- 报文可以省略 `MIME-Version`，老客户端把 `multipart` 当纯文本整体显示，同一个体在两处解析出完全不同的结果。
- 结构判据：按 part 递归展开，每层都重走"找空行 → 拆头/体 → 找边界"，任何一层报错的位置都可能是入口。

### 2. 解码失配：预估长度与实际长度

- base64 常见写法 `malloc(len(in) * 3 / 4 + 4)`，按 4/3 反比预估；输入含 CRLF、空格、非法字符时实际输出更短。
- 问题不在分配多少，而在随后按"解码成功字节数"回写或按输入长度补 `\0`，两者混用就会越界。
- 补齐规则：一个 `=` 少 1 字节、两个 `=` 少 2 字节；中间出现 `=` 时多数解码器停止，停止位置与预估位置不一致。
- 无填充、URL-safe（`-`/`_`）、行宽 76 折行、行尾多余 `\r`，都会让流式解码器多吃或少吃一个 quantum。
- quoted-printable：行尾 `=` 加 CRLF 是软换行，解码时整对删除；`=` 后接非十六进制应原样保留，宽松实现会吞掉两个字符。
- QP 的 `=\r\n` 与 `=\n`、行尾空格（应删）、硬换行（必须保留 `\r\n`）三者混用，长度差可以累积到 KB 级。
- `Content-Length` 与实际体长不一致时，读多少由实现决定：按头读、读到 EOF、或按 `\r\n.\r\n` 结束。
- `Transfer-Encoding: chunked` 与 `Content-Length` 并存，规范要求忽略 CL 或直接拒绝，实现常先按 CL 分配再按 chunk 解析。
- 走私同构：前端按 CL 放行、后端按 chunk 读，多出的字节被当成下一个请求；邮件侧则被当成下一个 part。

| 编码声明 | 长度预估依据 | 常见实际差异 |
| --- | --- | --- |
| base64 | `len(in) * 3 / 4` | 换行、空格、非法字符使输出更短 |
| quoted-printable | 按 `=` 序列估算 | `=XX` 合并使输出更短，软换行整对删除 |
| 7bit/8bit/binary | 直接等于体长 | 声明与实际字符集不符时下游按 UTF-8 重算 |

- 方向性：可以是"分配大、写到实际长度"（安全），也可以是"分配按声明、写入按第三方长度"（越界），只有后者能打。
- 一次解码后再编码（转发、归档、重签名）会二次改变长度，第二次解析拿到的是被处理过的体。
- 实现常用 `strlen` 取输入长度，但 base64 体里可以有 NUL（二进制附件），`strlen` 提前截断，实际解码远短于预估。
- 解码器对 `\r\n` 与 `\n` 的计数方式不同会改变"有效输入长度"，预估公式用的却是含换行的原始长度，两个长度天然不等。
- 差分判据：同一封邮件用两套库解出 `(part 数, 每 part 解码长度, 总长)` 三元组，不一致处即歧义点。

### 3. 头部与地址解析：状态机与长度

- `From:`/`To:` 的地址列表长度无上限，一个头塞几千个地址就能把按固定数组存的解析器写穿。
- `display-name` 可以是 quoted-string（`"a, b"`）或一串 atom，引号内允许 `\"` 与 `\\` 转义，`split(',')` 必然切错。
- 未加引号的 display-name 里出现 `,` 会被当列表分隔符，这是"看着一个地址、实际两个"的常用伎俩。
- `@` 可以出现多段：老式 route-addr 形如 `<@relay1,@relay2:user@example>`，冒号前是路由、冒号后是真实地址。
- group 语法：`组名: addr1, addr2;`，以分号结束，组内列表允许为空；末尾分号丢了会把后面所有头吞进去。
- 注释 `(comment)` 可以嵌套，也可以出现在地址任意位置，配对失败时简化解析器会丢掉后半段。
- 折行地址：`To: a@b,\r\n c@d` 是合法续行，展开前按 `\r\n` 切分只能得到半个地址。
- SMTP 信封与头部分离：`MAIL FROM:<a@b> SIZE=1234 BODY=8BITMIME`、`RCPT TO:<c@d> NOTIFY=NEVER`，`<>` 空返回路径合法。
- 信封里的 `SIZE` 只是声明，多数实现不强制校验，实际体可以远超它。
- `8BITMIME`/`SMTPUTF8` 协商后允许 UTF-8 本地部分与 8bit 体；未协商时按 ASCII 截断，截断点可能落在多字节字符中间。
- `Received` 的 `;` 后是自由文本时间戳，`;` 也可能出现在注释里，取最后一个分号才是时间戳起点。
- 地址重写（别名、`virtusertable`、`+detail` 剥离、`%` 展开）是第二次解析，规范化结果可能比原文更长。
- 头字段名大小写不敏感（`Content-type` 与 `Content-Type` 等价），但按精确匹配分发的实现会静默走默认分支。
- 解析失败后的回退路径常直接 `sprintf` 原始串，回退分支的缓冲往往按 256 字节写死，比正常分支更容易打断。
- 判据：信封发件人与头部 `From:` 不同源，认证与过滤走的是哪一个，决定了伪造与注入的落点。

### 4. 附件与压缩：路径穿越与递归

- `Content-Disposition: attachment; filename=` 的值可以是 token 或 quoted-string，解引号与解 RFC 2231 的先后顺序影响最终文件名。
- 路径穿越：`../`、`..\`、`....//`、绝对路径、盘符 `C:`、NTFS 备用数据流 `a.txt:evil`，逐层过滤的写法容易被 `..\` 漏过。
- `%2f`、`%5c` 只在部分链路里被解码，解码发生在检查之前还是之后，决定能不能穿越。
- RFC 2231 续行：`filename*0*=utf-8''%E4%B8%AD`、`filename*1*=%E6%96%87`，必须按 `*N*` 序号拼接，乱序或漏项会得到截断名。
- 编码字 `=?utf-16?B?...?=` 解码后可能含 `\x00`，C 字符串在 NUL 处截断，写文件却按长度写，于是"检查的名字"与"落盘的名字"不同。
- 嵌套压缩：zip 里套 zip，按 `PK\x03\x04` 头递归；解压器没有深度上限时，几十层就能把栈打穿。
- zip bomb 用高压缩比（deflate 的 `0x0402` 头）在解压阶段撑爆内存或磁盘，反病毒扫描器往往就是被撑爆的那一个。
- `TNEF`（`winmail.dat`）是私有容器，内部是 `MAPI` 属性流，变长属性与类型标记的解析是历史溢出区。
- `message/rfc822` 内嵌整封邮件，递归层数由 part 嵌套决定，深度限制缺失时是递归栈溢出而非堆溢出。
- `name=`（老式 `Content-Type` 参数）与 `filename=`（新式 `Content-Disposition` 参数）冲突时取谁因实现而异。
- 解压后的子文件名要再过一遍第 2 条的检查，很多实现只检查第一层。
- 压缩包内的文件名可能不是 UTF-8（zip 的 CP437 标志位），按 UTF-8 解码失败后的回退分支缓冲长度常被忽略。
- 附件落地前会被反病毒模块读一遍，扫描用的解析器与落盘用的解析器不一致时，两边看到的是不同文件。
- `filename` 为空串、只有点、或只有分隔符（`/`、`\`）时，路径拼接结果可能就是目录本身，写盘退化成覆盖目录项。
- 多层转发后附件名被反复编码（`=?utf-8?B?` 套 `=?gb2312?B?`），每解一层都要重做长度校验，只校验最外层必然漏。
- 判据：让附件真正写盘，打印落盘路径的 `realpath`，跳出收件目录就是穿越，跳不出再谈溢出。

### 5. 投递链路：MTA → MDA → 存储

- 链路：MTA（Postfix/Exim/Sendmail）→ MDA/LDA（procmail、maildrop、dovecot-lda）→ 存储（Maildir、mbox、cyrus）。
- 每一跳都可能重新解析一次：MTA 解信封与头，MDA 解规则与体，LDA 解附件与索引；解析次数越多，分歧面越大。
- mbox：每封信以行首 `From ` 开头，正文里的 `From ` 必须转义成 `>From `；只转义 `From` 不转义已有的 `>From`，往返一次就多一个 `>`。
- mbox 的 `Content-Length:` 变体与 `From ` 分隔行并存时，先按长度读还是先扫分隔符，决定一封信能不能"吃掉"下一封。
- Maildir：`tmp/` 写入、`new/` 落位、`cur/` 归档，靠原子 rename 保证不半写；跨文件系统 rename 退化成拷贝时没有原子性。
- Maildir 文件名后缀 `:2,` 后是标志位（`S` 已读、`F` 已标、`T` 已删），改标志位要 rename，竞态下会丢信。
- procmail：`.procmailrc` 按顺序匹配 `* 条件`，动作可以是投递、转发或 `| 命令`；规则文件可控等于任意命令执行。
- `:0` 后跟 `c`（拷贝）、`w`（等待）、`|`（管道）等标志，标志解析错误会把"投递"变成"执行"。
- dovecot 索引文件缓存了邮件的 offset 与大小，邮件被原地改写而索引未失效时，读到的是旧位置上的新字节。

| 环节 | 典型进程 | 主要可控输入 |
| --- | --- | --- |
| SMTP 会话 | smtpd | 命令动词、信封地址、体 |
| 本地投递 | procmail / dovecot-lda | 头、体、附件名 |
| 存储落盘 | Maildir / mbox | 文件名、分隔行、索引 |

- 别名与转发（`aliases`、`.forward`、`virtual_alias_maps`）在投递时二次解析地址，`|command` 形式直接执行。
- 权限面：MTA 常以 `postfix`/`mail` 用户跑，MDA 以收件人用户跑，溢出点在哪一跳决定拿到谁的权限。
- Postfix 的 `header_checks`/`body_checks` 用正则改写头体，改写会改变长度，改写后的内容再进 MDA 就是新输入。
- Exim 的 `$message_size` 与 `message_size_limit` 只在接收时校验一次，本地二次展开（别名、转发）后的体可以继续变大。
- 判据：崩溃进程的 `uid` 与 `argv[0]` 一眼定链路位置，比通读代码快得多。

### 6. 测试方法：从畸形邮件到控制流

- 手写畸形 MIME 比改现成邮件可控：混用 `\r\n` 与 `\n`、边界重复、边界缺失、结束边界写成 `--b--extra`、超长头（>64KB）。
- 用 Python 的 `email` 模块当对照基线，`policy=default` 与 `compat32` 各跑一次，打印 part 树与每 part 的解码长度。
- 不要用文本模式读写邮件，任何 `open(..., 'r')` 都会把 `\r\n` 改成 `\n`；构造与投递全程 `rb`/`wb`。
- 本地接收端用 `smtp-sink`、`aiosmtpd` 或 Postfix 测试模式，直接投原始字节，绕过发件端规范化。
- ASAN 下跑解析器本体（`mutt`、`claws-mail`、`dovecot`、`bogofilter`），设 `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`。
- 溢出定位看 `WRITE of size N`，把它与解码器里的长度变量、头里的声明值逐一对照，找"预估 vs 实际"。
- 差分 fuzz：种子取真实邮件，变异点集中在边界串、编码头、长度头、`filename`，其余字段保持不动。
- 利用顺序：信息泄露（正文回显、堆地址）→ 长度失配写 → 覆盖函数指针（编码分发表、回调）→ 再考虑返回地址。
- 有 canary 就先找泄露路径，有 PIE 就先找解析器自身的函数指针表，比找 gadget 稳。
- 解析器崩溃常因 `ulimit -c 0` 不落核心转储，先在容器里 `ulimit -c unlimited` 并确认 `core_pattern` 指向可写路径。
- 用 `strace -f -e trace=openat,rename,write` 跟一封信的完整生命周期，落盘路径与解析顺序一次看清。
- 复现时把邮件放进内存盘（`/dev/shm`）再投递，避免文件系统层改写换行干扰判定。
- 判据：崩溃可复现且载荷长度与某个头部值线性相关，基本可判长度失配；与 part 数相关则是递归问题。

## 攻击链与解题流程

### Step 1：确认入口与组件身份

**目的**：判断目标是不是邮件解析链路，以及解析器属于哪个实现。
**命令**：`nc -nv <host> 25` 后手敲 `EHLO probe`，读 `250-` 行里的扩展列表（`8BITMIME`、`SMTPUTF8`、`SIZE`、`PIPELINING`）。
**失败分支**：25 不通就试 587/465/143/993/110；仍不通说明入口在上传接口，转去翻 `.eml` 上传点或附件预览。

### Step 2：抓原始邮件字节

**目的**：拿到未经 MUA 规范化的 `\r\n` 原样数据，文本模式转码会抹掉关键细节。
**命令**：`sudo tcpdump -i any -s0 -A 'tcp port 25' -w mail.pcap`，再用 `tcpflow -r mail.pcap` 还原成每方向一个文件。
**失败分支**：抓不到就本地 `smtp-sink` 自收，或在 Web 上传点用 `--data-binary` 提交原始 `.eml`，务必保留换行。

### Step 3：拆 part 树找歧义

**目的**：比较两种解析器的 part 数量与解码长度，定位结构歧义点。
**命令**：`python -c "import email,sys;m=email.message_from_binary_file(open(sys.argv[1],'rb'),policy=email.policy.default);print([(p.get_content_type(),len(p.get_payload(decode=True) or b'')) for p in m.walk()])" mail.eml`
**失败分支**：两库结果一致就换手工 `split(b'\r\n--'+boundary)` 对照，差异通常出在边界前缀重叠或 CRLF/LF 混用。

### Step 4：构造最小复现

**目的**：把歧义收敛成一段可重复的字节，确认是越界写而不是逻辑异常。
**命令**：拼 `Content-Type: multipart/mixed; boundary=AAAA` 加两个 part，把第二个边界写成 `--AAAAx--` 触发前缀误判，ASAN 下重跑。
**失败分支**：不复现就逐字段二分（边界长度、编码名大小写、`=` 数量），直到崩溃与单个头部值线性相关。

### Step 5：从失配到控制流

**目的**：把溢出转成可控写，拿到地址或 canary 泄露后劫持函数指针/返回地址。
**命令**：`gdb -q --args <parser> poc.eml`，`p/x $rsp`、`info proc mappings` 定位映射，`cyclic(offset)` 求覆盖偏移。
**失败分支**：只有读溢出就先做信息泄露再从头部回注；全保护开启就找解析器自身的分发表做目标，别硬刚 gadget。

## 常见变体与绕过

- **边界前缀重叠**：`boundary=AAA` 而体里出现 `--AAAA`，前缀匹配实现会多吃一段；判据是 part 数比手数多 1。
- **头部折叠注入**：`Subject: a\r\n b` 展开后与下一头拼接；只认 `\n` 的实现不把 `\r\n ` 当续行，凭空多出一个头。
- **重复头覆盖**：两个 `Content-Type`，解析器取第一个、下游取最后一个，形成解析分歧（HTTP 侧同构）。
- **编码名变体**：`Base64`、尾部带空格的 `base64 `、`x-base64` 未识别时按 7bit 透传，解码长度与声明对不上。
- **RFC 2231 续行错序**：`filename*1*` 出现在 `filename*0*` 之前，未按序号排序拼接，得到截断或乱码文件名。
- **NUL 截断文件名**：UTF-16 解码带 `\x00`，`strlen` 在 NUL 处截断，写盘按长度写，检查与落地路径不一致。
- **chunked 与 CL 并存**：同时给 `Transfer-Encoding: chunked` 和 `Content-Length`，前端按 CL 放行、后端按 chunk 读。
- **深度递归**：`multipart/*` 套几百层触发栈溢出；判据是输入体积不变而栈深度随 part 数线性增长。

## 工具与脚本模板

    - `tcpdump -s0 -A` + `tcpflow`：抓取并还原 SMTP 双向原始字节，`-A` 看可打印内容，`tcpflow` 出每流向文件。
    - `smtp-sink -d %Y%m%d%H%M%S -u 2500 ./out 100`：Postfix 自带测试接收端，直接落原始邮件，不改写换行。
    - `aiosmtpd -n -l 0.0.0.0:2525 -c aiosmtpd.handlers.Debugging`：纯 Python 接收端，方便挂断点看字节。
    - `python -m email`（`policy=default` 与 `compat32`）：两套解析策略对照，打印 part 树与解码长度。
    - `swaks --to a@b --server <host> --data poc.eml`：投递任意原始邮件，`--data` 直接吃文件。
    - `mutt -f poc.eml`、`claws-mail --compose`：MUA 解析器实测，配 ASAN 版本可直接看崩溃栈。
    - `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1`：跑解析器时的标准环境变量组合。
    - `rspamadm mime`、`spamassassin -t < poc.eml`：邮件网关与反病毒前置模块的解析路径，常是第一个崩的。
    - `zip -r inner.zip *` 循环十次 + `unzip -o`：构造嵌套压缩，观察解压器深度上限与递归栈。
    - `afl-fuzz -i seeds -o out -m none -- <parser> @@`：把解析器当纯函数 fuzz，种子用真实邮件语料。
    - `swaks --attach-type application/zip --attach inner.zip`：快速造带附件邮件，再改 `filename` 测穿越。
    - `notmuch new` / `doveadm index`：触发索引器重新解析整批邮件，适合打索引侧的定长缓冲。

```python
# 最小畸形 MIME：边界前缀重叠 + 结尾多余字符
body = (
    b"Content-Type: multipart/mixed; boundary=AAAA\r\n"
    b"\r\n"
    b"--AAAA\r\n"
    b"Content-Type: text/plain\r\n"
    b"\r\n"
    b"hello\r\n"
    b"--AAAAx--\r\n"
)
msg = b"From: a@b\r\nTo: c@d\r\n" + body
open("poc.eml", "wb").write(msg)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地复现正常、目标必崩 | 本地 `open(..., 'r')` 把 `\r\n` 转成了 `\n` | 全程 `rb`/`wb`，构造后用 `xxd` 核对 `0d 0a` |
| 解码缓冲越界但输入很短 | 按 `len(in)*3/4` 预估分配，回写时用了别的长度 | 只在 `decode=True` 后按实际长度切片 |
| part 数与自己数的不一致 | 边界匹配是前缀比较，不是整行精确比较 | 先 `split(b'\r\n--'+boundary)` 再逐段解析 |
| 附件落到收件目录之外 | `filename` 未做 basename 归一化 | 落盘前取 basename，拒绝绝对路径与盘符 |
| ASAN 没报告但进程崩 | 溢出发生在 fork 出的 MDA 子进程，ASAN 没继承 | MDA 单独编译 ASAN，或设 `abort_on_error=1` |
| 改了某个头长度后崩溃消失 | 真实触发点是体总长而非单个头 | 差分 fuzz，固定其余字段只变一个 |

- 验证：同一封邮件用 `policy=default` 与 `compat32` 解析，part 数与每 part 解码长度必须打印成对照表。
- 验证：`xxd` 检查发出的字节里 `0d 0a` 未被改写，行尾没有多余 `0x0a`。
- 验证：附件落盘后打印 `realpath`，必须仍位于收件目录之内。
- 验证：ASAN 报告里的 `WRITE of size N` 与某个头部长度字段成线性关系。
- 验证：修复后原 PoC 上崩溃消失，且 part 树与预期结构一致。

## 进阶方向

- 对比不同实现的边界扫描状态机（逐字节 vs 逐行），量化 CRLF/LF 混用下的误判面。
- 深挖 `message/rfc822` 嵌套与 `multipart` 深度限制在各实现里的真实阈值。
- 观察 Postfix `BDAT` 与 Exim `DATA` 的边界处理差异，看能否在 SMTP 层做请求走私。
- 研究 Maildir 与 dovecot 索引在邮件被原地改写后的缓存一致性问题。
- 分析 TNEF 私有属性流的类型混淆，重点是 `MAPI` 变长属性的长度字段。
- 把解析器抽成纯函数做 coverage-guided fuzz，种子集取真实邮件语料而非合成样本。
- 观察反病毒网关"解码→解密→再扫描"的流水线，找扫描前与扫描后两次解析的不一致。
- 研究 `SMTPUTF8` 下 UTF-8 地址的规范化与本地部分截断在多字节边界上的行为。

## 参考来源

- RFC 5322 Internet Message Format
- RFC 2045 / 2046 MIME Part One and Two
- RFC 2231 MIME Parameter Value and Encoded Word Extensions
- RFC 6531 SMTPUTF8 Extension
- RFC 5321 Simple Mail Transfer Protocol
- Postfix Architecture Overview 与 procmailrc 手册
