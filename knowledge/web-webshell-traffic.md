---
title: "CTF Web - Webshell 流量特征与检测绕过"
categories: ["web"]
topics:
  - "一句话与菜刀/蚁剑的明文报文结构"
  - "冰蝎/哥斯拉的加密流量与密钥推导"
  - "WAF 的关键字、长度、熵与频率规则"
  - "分块传输、multipart 与协议层绕过"
  - "DNS/ICMP 隐蔽信道与日志侧检测"
signals:
  - "同一 URI 高频 POST、无 Referer、UA 恒为 `Mozilla/4.0 (compatible; MSIE 6.0)`"
  - "请求体是纯 Base64 且长度恰为 4 的倍数，响应体同构"
  - "POST 参数名为 `z0`/`z1`/`ant`/`pass` 或随机两字符"
  - "响应以 `->|` 开头、以 `|<-` 结尾（菜刀系分块标记）"
  - "请求体含 `@ini_set(\"display_errors\"` 或 `chr(98).chr(97)` 拼接"
  - "DNS 查询子域名为 40+ 字符的 base32/base64 随机串且高频重复"
  - "`Content-Type: application/x-www-form-urlencoded` 但体为二进制或高熵文本"
  - "同一会话响应长度固定为 16 的倍数（AES 分组对齐）"
load_when: "需要从 pcap/日志中识别 webshell 家族、还原攻击者命令，或需要绕 WAF 上传与通信时加载本文"
---

# CTF Web - Webshell 流量特征与检测绕过

> **适用版本**：菜刀/蚁剑/冰蝎 3.0–4.0/哥斯拉 4.x；PHP 5.3–8.3、JSP/Servlet 3.0+、ASP.NET 4.x
> **最后更新**：2026-12-13
> **覆盖**：明文与加密报文结构、密钥推导、熵与长度规则、chunked/multipart 绕过、DNS 外带、pcap 取证
> **参考**：MITRE ATT&CK T1505.003、AntSword、Behinder、Godzilla、OWASP CRS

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

流量题的入口永远是「找异常会话」，而不是「找关键字」。加密型 shell 一个关键字都没有，但它的统计特征比明文更扎眼。

- 同一 URI 在短时间内出现几十次 POST、无 Referer、无 Cookie 变化，说明是工具在轮询，不是人。
- 请求体只含 `A-Za-z0-9+/=` 且长度为 4 的倍数，说明是 Base64；若解码后仍是高熵二进制，说明外面还套了一层加密。
- 响应体长度稳定在 16 或 32 的倍数、且与请求长度接近，说明 AES 分组加密，且回显被整体加密。
- 响应以 `->|` 开头、`|<-` 结尾，或按 `\t` 分列，是菜刀（Chopper）系的输出协议标记，几乎可以定家族。
- 参数名为 `z0`、`z1`，请求体以 `@ini_set("display_errors", "0");@set_time_limit(0);` 开头，是菜刀的 PHP 模板。
- 参数名为 `ant`、体里出现 `chr(98).chr(97).chr(115).chr(101)` 这类逐字符拼接，是蚁剑的默认编码器。
- URL 带 `?pass=xxx` 且 POST 体是十六进制或 Base64 的短串，UA 正常、Referer 正常，是冰蝎 4.0 的 XOR 模式。
- 请求头 `Content-Type: application/x-www-form-urlencoded` 但体里有不可打印字节，说明工具把二进制直接塞进了表单类型，是包装器实现偷懒的指纹。
- 上传目录出现 `shell.php`、`1.php`、`x.jsp` 且大小在 30–200 字节，说明是一句话马，内容往往只有一行 `eval`。
- 日志里同一 IP 先大量 404 探测（`.php.bak`、`www.zip`、`/.git/config`），随后出现单点 200 POST，说明是「找点→落马→连接」三段式。
- DNS 日志出现 `base32(payload).evil.com` 形式的长子域，且请求频率与业务无关，说明走 DNS 隧道外带。
- 响应 `Content-Length` 与请求 `Content-Length` 之比长期恒定（如 1.33、1.78），说明是固定填充的加密协议。

决策树（看到 X → 立刻做什么）：

1. 看到 `->|` 标记 → 直接按菜刀协议解：`->|` 与 `|<-` 之间是 `base64` 分块，先切块再 base64 解码。
2. 看到纯 Base64 且解出乱码 → 按冰蝎处理：取密码 `md5` 前 16 字节做 AES-128 密钥，IV 取密文前 16 字节。
3. 看到 `pass=` 参数在 URL、体是短十六进制 → 按冰蝎 4.0 XOR 模式，密钥来自 `md5(pass)`，先 XOR 再解 Base64。
4. 看到参数随机、体是 Base64、响应也是 Base64 → 按哥斯拉处理，密钥由 `pass` 与 `key` 派生，注意 PHP/Java 版本载荷不同。
5. 看到体是明文 `cmd=whoami` → 直接 tshark 导出 `http.file_data`，按时间排序就是操作时间线。
6. 看到 DNS 长域名 → 提取子域标签，按 base32 解码，注意去掉末尾的序号与分隔符。
7. 看到 chunked 且块大小异常（1 字节块）→ 这是绕 WAF 的分块传输，重组时要按 RFC 7230 而非按行读。

按序补测（命中即止）：

1. `tshark -r x.pcap -Y 'http.request.method=="POST"' -T fields -e http.request.uri -e http.file_data | head`
2. 统计每个 URI 的请求数、平均体长、响应体长，找「高频 + 定长」的那一条。
3. 对候选体做 `base64 -d`，看解码后是否可打印；不可打印则进第 4 步。
4. 检查是否 AES：长度是 16 的倍数、前 16 字节像随机 IV。
5. 用默认密码字典（`rebeyond`、`admin`、`pass`、`key`）逐个试解，命中即定家族。

## 核心知识点

### 明文家族：一句话、菜刀、蚁剑

- 一句话马最小形态是 `<?php @eval($_POST['x']);?>`，报文里只有参数名和一段 PHP 代码，没有任何工具指纹。
- 菜刀的 PHP 马通常带 `@ini_set("display_errors","0");@set_time_limit(0);`，并固定用 `z0`（命令）/`z1`（参数）两个字段。
- 菜刀每次请求还会带 `=&` 形式的分隔，响应用 `->|` 包裹结果、`|<-` 结束，多字段用 `\t` 分隔，这是它的「协议」而非加密。
- 菜刀的 UA 常年是 `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)`，在 2020 年后的流量里出现即高危。
- 蚁剑默认参数名 `ant`，请求体形如 `ant=@ini_set("display_errors","0");...&<随机名>=<base64>`，随机名与 `ant` 成对出现。
- 蚁剑的默认编码器把 payload 拆成 `chr(97).chr(115)...` 拼接，或整体 `base64_decode`，所以体里常见 `chr(` 高频出现。
- 蚁剑会随机化 UA（从内置 UA 池抽取），所以 UA 正常不代表安全；要靠「参数名随机 + 体是编码后的 PHP」判。
- JSP 马多为 `<%@ page import="java.util.*,java.io.*"%><% ... Runtime.getRuntime().exec(request.getParameter("cmd")) %>`，报文里 `cmd` 明文可见。
- ASP/ASPX 马用 `eval(Request.Item["cmd"])` 或 `Page.ParseControl`，参数名常为 `cmd`/`shell`。
- 明文马的检测几乎全靠关键字：`eval`、`assert`、`system`、`passthru`、`shell_exec`、`popen`、`proc_open`、`create_function`。
- 一旦攻击者加了 `@` 抑制符与 `preg_replace('/.*/e')`，关键字规则就会漏，需要叠加语法结构检测（`$_POST[` 与函数名同现）。

```bash
# 从 pcap 里直接拉出所有 POST 体，按出现频次排序找可疑点
tshark -r shell.pcap -Y 'http.request.method=="POST"' \
  -T fields -e http.request.uri -e http.file_data 2>/dev/null \
  | sort | uniq -c | sort -rn | head -20
```

### 加密家族：冰蝎与哥斯拉

- 冰蝎的核心是「把 PHP 代码当数据加密传输」，服务端用 `openssl_decrypt` 解出后 `eval`，因此流量里没有 `eval` 字样。
- 冰蝎 3.0 默认 AES-128，密钥取密码的 `md5` 前 16 字节，IV 随机并前置拼接，整体再 Base64；因此体长 = 16 的倍数且首段随机。
- 冰蝎 PHP 马的特征代码含 `base64_decode`、`openssl_decrypt`、`substr($payload,0,16)`、`eval($out)`，可在文件侧落地检测。
- 冰蝎 2.0 用 XOR + Base64，密钥是密码本身，解密后是明文 PHP；报文熵明显低于 3.0。
- 冰蝎 4.0 增加 XOR 模式与自定义请求头，`?pass=` 走 URL、体走十六进制，规避「体必须是 Base64」的规则。
- 哥斯拉默认参数名由 `pass` 决定，PHP 版用 AES + Base64，密钥由 `pass` 与内置 `key` 经 `md5` 派生，与冰蝎不通用。
- 哥斯拉的 Java 版载荷是 `defineClass` 字节码，响应是序列化对象，长度特征与 PHP 版完全不同，需要分开建模。
- 哥斯拉会在请求里带一个由 `pass` 派生的固定 `Cookie`，用作会话标识，跨请求值不变，是比体积更稳的特征。
- 加密马的共同点：`$_POST` 只有一个字段、值为编码串、服务端回显也被整体编码，因此「请求体与响应体同构」是最强的家族判据。
- 解密顺序永远是「先 Base64 去壳，再看长度是否 16 对齐，最后按 AES/XOR 试密钥」，顺序错了会得到一堆乱码。

```python
# 冰蝎 3.0 解密：密钥 = md5(pass)[:16]，IV = 密文前 16 字节
import base64, hashlib
from Crypto.Cipher import AES
def decrypt(raw: bytes, password: str) -> bytes:
    data = base64.b64decode(raw)
    key = hashlib.md5(password.encode()).hexdigest()[:16].encode()
    iv, ct = data[:16], data[16:]
    return AES.new(key, AES.MODE_CBC, iv).decrypt(ct)[:-ct[-1]]
print(decrypt(b"<base64-body>", "rebeyond"))
```

### WAF 侧规则：关键字、长度、熵、频率

- 关键字规则匹配 `eval(`、`assert(`、`base64_decode(`、`$_POST[`、`system(`，对明文马有效，对加密马几乎无效。
- 长度规则按 `Content-Length` 分桶：一句话马通常 < 200 字节，冰蝎请求常在 200–2000 字节且为 16 的倍数。
- 熵规则用 Shannon 熵：Base64 文本约 6 bit/char，AES 密文（Base64 后）接近 6，明文 PHP 约 4.2；阈值取 5.5 能分开大部分。
- 频率规则用「同 URI 单位时间请求数」与「请求间隔方差」，工具轮询方差极小，人手工操作方差大。
- 响应侧规则更稳：状态码恒 200、响应体恒长、`Content-Length` 与请求长度线性相关，这三条同时成立基本可判。
- CRS 的规则段可按编号定位：930xxx 是 LFI、932xxx 是 RCE、933xxx 是 PHP 注入、942xxx 是 SQLi，看命中编号就知道被拦在哪一层。
- 只做 URL 解码不做 Body 解码的 WAF 会被 `application/x-www-form-urlencoded` 里的二次编码绕过。
- 只检查 `Content-Type` 的 WAF 会被 `multipart/form-data` + 文件名注入绕过（`filename="x.php"`）。
- 只做一次正则的 WAF 会被大小写混写（`EvAl`）、注释插入（`ev/*x*/al`）、空白（`eval ($_POST[1])`）绕过。
- 基于机器学习的 WAF 对「一段正常 PHP + 少量恶意」的混合体误判率高，这是绕过的主要方向。

| 工具 | 请求特征 | 响应特征 |
| --- | --- | --- |
| 一句话 | `x=system('id');` 明文 | 命令输出明文 |
| 菜刀 | `z0=...&z1=...`，UA IE6 | `->|...|<-` 包裹 |
| 蚁剑 | `ant=` + `chr(` 拼接 | Base64 或明文 |
| 冰蝎 3.0 | 体为 Base64，16 对齐 | 同构 Base64 |
| 哥斯拉 | 单参数、体 Base64、固定 Cookie | 同构 Base64 |

### 编码与混淆层

- Base64 是最外层，注意 URL-safe 变体（`-`/`_`）与去填充，`base64 -d` 报 `invalid input` 时先补 `=`。
- gzip/deflate 常套在 Base64 里：`gzinflate(base64_decode($x))` 是 PHP 侧最常见的两层，Python 用 `zlib.decompress(data, -15)` 解 raw deflate。
- `str_rot13` 与 `strrev` 只改字节序不改长度，熵不变，靠字符分布（rot13 后仍是字母）识别。
- `chr(97).chr(115)` 拼接在解码后是普通字符串，脚本要先把 `chr(NN)` 序列还原再匹配关键字。
- `pack('H*', $hex)` 与 `\x65\x76\x61\x6c` 是十六进制层，注意 PHP 双引号里才解析 `\x`。
- `convert_uuencode`/`convert_uudecode` 产生 `M` 开头的行块，长度固定 61/65，容易与 Base64 混淆。
- JavaScript 侧用 `String.fromCharCode`、`unescape('%65%76%61%6c')`、`atob`，浏览器马常三层叠加。
- 压缩 + 加密叠加时，顺序是「解密 → 解压 → 执行」，反过来做会得到 `invalid stored block lengths`。
- 分块传输的 chunk 大小可以非标准（1 字节、奇数），重组要按 chunk 解析，不能按 `\r\n` 切。
- multipart 的 `boundary` 可伪造、可嵌套，WAF 与后端对「第一个 boundary」的取法不一致时即产生解析差异。

### 分块与协议层绕过

- `Transfer-Encoding: chunked` 让 WAF 无法预知长度，若 WAF 只缓冲前 N 字节，把 payload 放在后面的 chunk 即可绕过。
- CL.TE 与 TE.CL 走私的本质是前后端对 `Content-Length` / `Transfer-Encoding` 优先级判断不同，可把恶意请求「夹带」进下一个请求。
- `Transfer-Encoding: chunked` 与 `Content-Length` 同时出现时，RFC 7230 要求忽略 CL，但不少反代仍按 CL 读。
- HTTP/2 降级到 HTTP/1.1 时，`content-length` 与 `:authority` 的处理差异是 H2.CL/H2.TE 走私的来源。
- 分块扩展（`5;ext=1\r\n`）多数 WAF 不解析，后端忽略扩展，可用来塞垃圾字符干扰规则。
- 请求头名大小写与重复（两个 `Content-Type`）在部分栈上取第一个、部分取最后一个，构造「WAF 看 A、后端看 B」。
- `multipart/form-data` 的 `filename` 支持 `filename*=UTF-8''` 编码形式，WAF 解析失败时直接放行。
- 上传绕过的经典组合：`.php` → `.phtml`/`.php5`/`.phar`，配合 `.htaccess` 的 `AddType application/x-httpd-php .jpg`。
- 双扩展名（`x.php.jpg`）在不同 Apache 配置下执行结果不同，取决于 `AddHandler` 与 `SetHandler` 的顺序。
- 若目标用 Nginx + PHP-FPM，`/x.jpg/x.php` 的 `cgi.fix_pathinfo=1` 会让 jpg 被当 PHP 执行。

### 隐蔽信道与日志侧检测

- DNS 隧道把数据编码进子域标签，单标签上限 63 字节，实际常用 40–50，字符集多为 base32（无 `+`/`/`）。
- 检测点：子域长度分布、每单位时间查询数、NXDOMAIN 比例、同一父域下的随机标签数。
- ICMP 隧道看 payload 长度恒为 32/64 且内容非回环模式，`ping -s 1000` 的固定大小是常见特征。
- HTTP 侧隐蔽信道包括：Cookie 里塞 Base64、`X-Forwarded-For` 带数据、图片 EXIF 注释、`Referer` 路径、WebSocket 帧。
- 日志侧检测三件套：访问日志（URI/UA/长度）、错误日志（PHP warning 里的路径）、审计日志（文件创建）。
- 访问日志里「POST 比例异常高 + 响应 200 + 无静态资源请求」的 IP，是 webshell 会话的典型画像。
- 时间维度做基线：正常业务 9–18 点有峰谷，工具 24 小时均匀，夜间占比 > 40% 即异常。
- 内存取证可补流量盲区：`volatility` 的 `netscan`/`malfind` 能找到进程内的马与连接。
- CTF 里若给的是日志而非 pcap，优先按「同一 URI 的响应长度序列」还原命令输出，长度变化即命令输出变化。

## 攻击链与解题流程

### Step 1 切分会话并做端点聚类

**目的**：从成千上万条请求里缩小到「一组可疑会话」，而不是逐包看。

**命令**：
```bash
tshark -r a.pcap -q -z conv,tcp | sort -k3 -rn | head -20
tshark -r a.pcap -Y 'http.request' -T fields -e http.host -e http.request.uri | sort | uniq -c | sort -rn | head
```

**失败分支**：流量被 TLS 包裹时改用 `sslkeylogfile` 解密；无密钥则退化为「按包长与方向做聚类」，只看 `(c2s_len, s2c_len)` 序列。

### Step 2 判定家族（明文/菜刀/蚁剑/冰蝎/哥斯拉）

**目的**：家族决定后续是关键字匹配还是密钥推导，走错方向会白干。

**命令**：
```bash
tshark -r a.pcap -Y 'http.request.method=="POST"' -T fields -e http.file_data | head -5
# 看是否纯 base64：只保留 [A-Za-z0-9+/=] 后长度是否不变
```

**失败分支**：体既非 Base64 也非明文时，检查是否被 gzip（`1f 8b`）或 protobuf 包裹；仍不明则按「高熵 + 定长 + 固定 Cookie」三条件硬判为加密马。

### Step 3 解密与解码到可读 PHP/命令

**目的**：把载荷还原成 `system('whoami')` 这一层，拿到明文指令。

**命令**：
```bash
# 冰蝎：默认密码 rebeyond
python3 -c "import base64,hashlib;from Crypto.Cipher import AES;d=base64.b64decode(open('b.txt','rb').read().strip());k=hashlib.md5(b'rebeyond').hexdigest()[:16].encode();print(AES.new(k,AES.MODE_CBC,d[:16]).decrypt(d[16:]))"
```

**失败分支**：默认密码不中时，用小型字典（`admin`、`pass`、`123456`、`key`）批量试；AES 模式不对（CBC/ECB）时用「前 16 字节是否随机」区分，ECB 无 IV。

### Step 4 提取命令与回显，重建时间线

**目的**：把「谁在什么时候执行了什么、看到了什么」按时间排出来，flag 往往在某一跳的命令输出里。

**命令**：
```bash
tshark -r a.pcap -Y 'http.request.method=="POST"' -T fields -e frame.time -e http.request.uri -e http.file_data > tl.tsv
```

**失败分支**：回显被加密且无密钥时，改用长度侧信道：同一命令的响应长度与输出长度线性相关，先测 `id`、`whoami` 的基线长度再推断。

### Step 5 取 flag 并验证闭环

**目的**：确认 flag 是从流量里读出来的，而不是猜的；同时给出可复现的解密链。

**命令**：
```bash
grep -aE 'flag\{[^}]+\}' tl.tsv
python3 -c "print(open('tl.tsv','rb').read().decode('utf-8','ignore'))" | grep -i flag
```

**失败分支**：明文里没有 flag 时，回头解 Step 3 中失败的那几条（可能是另一套密钥），或检查 DNS/ICMP 通道是否携带了最终外带。

## 常见变体与绕过

- **菜刀改参数名**：把 `z0/z1` 改成随机名；判据是响应里仍保留 `->|`/`|<-` 标记，标记比参数名更难改。
- **蚁剑自定义编码器**：改 Base64 为 `rot13` 或 `chr` 链；判据是体里出现 `chr(` 密度异常但关键字消失。
- **冰蝎 4.0 XOR 模式**：`?pass=` + 十六进制体；判据是体为偶数长度 hex 且解码后熵高但非 16 对齐。
- **哥斯拉流量伪装**：把 `Content-Type` 改成 `application/json`、体塞进 `{"a":"..."}`；判据是 JSON 只有一个键且值为长 Base64。
- **分块传输绕 WAF**：1 字节 chunk；判据是 WAF 放行、后端日志里 URI 正常但体完整。
- **multipart 嵌套绕 WAF**：`boundary` 中出现第二个 `boundary`；判据是不同组件解析出不同文件名。
- **双扩展名 + .htaccess**：`x.jpg` 配 `AddType`；判据是请求 `x.jpg` 返回 PHP 输出头。
- **DNS 隧道**：`data.evil.com` 的 TXT/A 查询；判据是子域字符集为 base32 且无重复业务含义。
- **ICMP 外带**：固定 64 字节 payload 的 echo request；判据是 `ping` 数据段非递增序列且目的地址固定。
- **WebSocket 信道**：`Upgrade: websocket` 后全是二进制帧；判据是握手后无 HTTP 方法但持续双向流量。
- **图片马 + 文件包含**：`x.jpg` 里嵌 `<?php`，靠 LFI 包含执行；判据是 jpg 的 EXIF 段含 PHP 标签。

## 工具与脚本模板

1. `tshark -r a.pcap -Y 'http.request' -T fields -e http.request.uri -e http.file_data` —— 按字段导出，避免打开图形界面。
2. `tshark -q -z follow,tcp,ascii,0` —— 跟踪单条流，看完整请求响应。
3. `tcpdump -i eth0 -A -s0 port 80` —— 线上抓明文，`-A` 直接看 ASCII。
4. `wireshark` 的「导出对象 → HTTP」—— 一次性把上传文件与响应体落盘。
5. `zeek -r a.pcap` —— 生成 `http.log`、`dns.log`、`files.log`，适合批量统计。
6. `suricata -r a.pcap -S rules.rules` —— 用规则回放，验证检测规则是否命中。
7. `openssl enc -d -aes-128-cbc -K <hex> -iv <hex>` —— 手工验证 AES 解密结果。
8. `base64 -d` / `xxd -r -p` —— 去 Base64 与 hex 外壳。
9. `python3 -c "import zlib;print(zlib.decompress(d,-15))"` —— 解 raw deflate。
10. `yara -r rules.yar /var/www` —— 按字节特征扫落地马（`eval($_POST`、`openssl_decrypt`）。
11. `grep -aoE 'flag\{[^}]{1,80}\}' dump.bin` —— 从任意二进制里捞 flag。
12. `volatility3 -f mem.raw windows.netscan` —— 内存镜像里找 shell 的连接与进程。
13. `curl --data-binary @payload.bin -H 'Transfer-Encoding: chunked'` —— 复现分块绕过。

```python
# pcap_shell.py：按 URI 聚类、按长度/熵排序，输出最可疑的 10 组会话
# 依赖：pyshark（需 tshark）
import pyshark, math, collections
cap = pyshark.FileCapture("a.pcap", display_filter="http.request.method==\"POST\"")
stat = collections.defaultdict(lambda: {"n": 0, "lens": [], "ent": []})
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v/n*math.log2(v/n) for v in c.values())
for p in cap:
    try:
        uri, body = p.http.request_uri, bytes(p.http.file_data or "", "utf8")
    except AttributeError:
        continue
    s = stat[uri]; s["n"] += 1; s["lens"].append(len(body)); s["ent"].append(ent(body))
for uri, s in sorted(stat.items(), key=lambda kv: -kv[1]["n"])[:10]:
    print(f"{uri:40} n={s['n']:4} avg_len={sum(s['lens'])/s['n']:7.1f} "
          f"mod16={s['lens'][0] % 16} avg_ent={sum(s['ent'])/len(s['ent']):.2f}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `base64 -d` 报 `invalid input` | URL-safe 变体或缺填充 | 先替换 `-_` 为 `+/` 再补 `=` 到 4 的倍数 |
| AES 解出乱码 | 模式错（CBC 当 ECB）或密钥取错段 | 看前 16 字节是否随机判断 IV，密钥试 `md5 hex[:16]` 与 `md5 raw[:16]` |
| 解密成功但无 `eval` | 还有一层 gzip 未解 | 用 `zlib.decompress(d, -15)` 再试 |
| 以为 UA 正常就安全 | 蚁剑随机 UA | 改看参数名随机性与体编码 |
| chunked 重组后 body 多出字节 | 把 chunk 大小行算进了 body | 严格按 `<hex>\r\n<data>\r\n` 解析 |
| 把 `->|` 当普通文本 | 不知道菜刀协议 | 它是分块标记，取两标记之间的内容 |
| 响应长度恒定误判为无回显 | 加密后长度对齐 | 比较「不同命令」的密文长度差异，而非绝对值 |

验证：只有当用同一密钥解出的连续 5 条请求都是可读 PHP，才能断定密码正确，单条成功可能是巧合。

验证：只有当解密结果的结尾是 PKCS#7 合法填充（末字节值等于填充长度），才能确认 AES-CBC 参数正确。

验证：只有当同一 URI 的请求间隔标准差小于均值的 20%，才能判定为工具轮询，人工操作不满足。

验证：只有当 chunked 重组后的体长等于所有 chunk 数据段之和，才能确认重组实现正确。

验证：只有当 DNS 子域 base32 解码结果可打印且含攻击者语义，才能确认隧道成立，随机标签不算。

## 进阶方向

1. 用 `scapy` 重放一段冰蝎流量并在本地 PHP 环境验证解密结果，确认「同一密码跨版本是否可解」。
2. 对 CRS 的 933xxx 规则做差分测试：逐条构造最小 payload，统计哪条规则先命中，得到绕过优先级。
3. 测量不同编码器的熵分布（`chr` 链、Base64、hex、压缩后再 Base64），拟合可分阈值，替代经验值 5.5。
4. 在 HTTP/2 环境下重做 CL/TE 实验，验证降级到 HTTP/1.1 时 `content-length` 的取用顺序。
5. 构造 1 字节 chunk 的极限分块请求，测主流反代（Nginx/Envoy/HAProxy）的缓冲上限与截断行为。
6. 用 DNS 隧道做完整 shell（非仅外带），评估在 `NXDOMAIN` 限速下的可用带宽。
7. 研究哥斯拉 Java 载荷的 `defineClass` 特征，在内存层用 `volatility` 定位被加载的类，替代流量侧解密。

## 参考来源

- MITRE ATT&CK：T1505.003 Web Shell —— https://attack.mitre.org/techniques/T1505/003/（访问于 2026-12-13）
- AntSword 项目仓库（默认编码器与参数名） —— https://github.com/AntSwordProject/antSword（访问于 2026-12-13）
- Behinder 项目仓库（AES/XOR 传输实现） —— https://github.com/rebeyond/Behinder（访问于 2026-12-13）
- Godzilla 项目仓库（加密与载荷结构） —— https://github.com/BeichenDream/Godzilla（访问于 2026-12-13）
- OWASP ModSecurity Core Rule Set（932xxx/933xxx 规则段） —— https://github.com/coreruleset/coreruleset（访问于 2026-12-13）
- Wireshark 用户指南（导出对象与流跟踪） —— https://www.wireshark.org/docs/wsug_html_chunked/（访问于 2026-12-13）
- Zeek 文档（http.log/dns.log 字段定义） —— https://docs.zeek.org/en/master/（访问于 2026-12-13）
- Suricata 文档（规则语法与离线回放） —— https://docs.suricata.io/en/latest/（访问于 2026-12-13）
- OWASP 文件上传防护备忘 —— https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html（访问于 2026-12-13）
