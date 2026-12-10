---
title: "CTF Reverse - 自定义协议：从流量到字段语义"
categories: ["reverse"]
topics: ["协议逆向", "流量分析", "字段推断", "加密层"]
signals: ["给了 .pcap/.pcapng 抓包，或一对 client/server 二进制", "报文长度固定，或首部有明显长度前缀（1/2/4 字节）", "strings 命中 LOGIN / OK / ERR / GET 等命令名与错误串", "首字节为同一常数，或按 1 递增的序列号", "payload 高熵（ent 7.9+）但前 4–16 字节明文可读"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 自定义协议：从流量到字段语义
> **适用版本**：Wireshark/tshark 4.2+、scapy 2.5+、pyshark 0.6+、Frida 16+、CyberChef 10.x；协议本身无版本概念，以题目给的抓包与二进制为准
> **最后更新**：2026-12-10
> **覆盖**：从 pcap 或 client/server 双端二进制还原自定义协议的分帧、字段语义、加密压缩层剥离与重放验证
> **参考**：Wireshark User's Guide、scapy 与 pyshark 文档、Frida 文档、RFC 1950/1951、CTF 公开题解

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

**信号一：题目给的是流量而不是单个可执行文件。** 附件是 `.pcap`/`.pcapng`，或一对 client/server 二进制，甚至只有一份"协议说明不完整"的服务端源码。先用 Wireshark 打开看 `Protocol` 列，若全是 TCP/UDP 而 payload 显示为 `Data`，基本可判定为自定义应用层协议；`Follow TCP Stream` 里若能看到成段的 ASCII 命令词，说明协议只做了轻量封装。这类题的核心产物不是"破解某个算法"，而是一张"帧格式 + 字段表 + 状态机"；如果同时给了 pcap 和服务端，先对齐同一操作在两端的字节，往往比只看一边更快。

**信号二：报文长度高度规整。** 每个请求固定 32/64/128/256 字节，或所有报文都在同一位置出现一个与剩余长度吻合的字段（`00 1A`、`1A 00 00 00`）。长度规整意味着分帧是定长或长度前缀，先在 `Statistics → Conversations` 里看包长分布，再挑一条流按偏移切片；如果包长呈"两段式"（小包命令 + 大包数据），通常是 TLV 或"头 + 变长体"；包长分布里的 0 字节 keepalive 先剔除再统计，否则均值会被拉偏。

**信号三：`strings` 直接泄漏命令词表。** 对 client/server 跑 `strings -a`，命中 `LOGIN`、`AUTH`、`OK`、`ERR`、`GET`、`PUT`、`HELLO`、`QUIT` 等大写词，或 `bad magic`、`invalid length`、`unknown command` 这类错误串，等于免费拿到命令枚举和校验点。错误串还能反推校验顺序：先报 `bad magic` 再报 `bad length`，说明魔数在长度之前被检查。

**信号四：首字节像序号，偏移固定。** 同一命令的所有请求首字节相同（`0x01`），或从头到尾按 1 递增；把报文按时间排序后首字节呈等差数列，基本可判定为序号/会话号。若首字节固定而第 2–4 字节递增，则可能是"版本 + 序号"或"命令 + 序号"，用 diff 一列列排除；序号也可能是 2/4 字节大端，别只按单字节切。

**信号五：明文头 + 高熵体。** 头部 4–16 字节可读（魔数、版本、命令、长度），从某个偏移开始熵突然升到 7.9+，且长度是 16 的倍数，说明只有 payload 被加密/压缩。用 `ent` 分段测熵，熵跃变的位置就是加密层起点；`78 9C`、`1F 8B`、`AC ED` 这类魔术直接指明压缩或序列化格式；若整包都高熵，说明加密覆盖了头部，先找 hook 点而不是硬猜。

Triage 顺序：先定分帧，再定字段，最后剥加密层——顺序反了会在错误偏移上做统计。有服务端二进制就先在本地起服务主动造样本；协议复刻题则先把"能发一个合法包"跑通，再谈漏洞。每定下一层就固化一个解析脚本，后续样本全部走脚本，避免手工 hexdump 漏帧。

## 核心知识点

### 1. 分帧与边界：先确定一个 PDU 从哪到哪

自定义协议逆向的第一性问题不是字段含义，而是边界。常见分帧只有五类：定长帧（32/64/256 字节，按 `recv` 返回次数对齐）、长度前缀（1/2/4 字节，注意大端 `00 00 00 12` 与小端 `12 00 00 00`）、TLV（type-length-value，长度通常只覆盖 value）、分隔符（`\r\n`、`\n`、`0x00`，文本协议多见）、魔数重同步（帧头固定 `AA 55`/`CA FE`，丢包后向后扫描魔数）。判据是"按该假设切完整条流后 residual 为 0"：所有帧长度累加恰好等于 payload 总长，且每帧内部字段自洽；只要剩一个字节对不上，就说明长度口径（含不含头、含不含 CRC）或端序错了。

```text
12 00 00 00 | 01 00 | 07 00 00 00 | 4c 4f 47 49 4e 00 00
^ len=0x12  ^ cmd   ^ seq=7       ^ "LOGIN" + 2 字节填充
```

Wireshark 里 `tcp.stream eq N` 保留逐包边界、时间戳和重传标记，适合做长度/间隔统计；`Follow TCP Stream` 把双向数据按到达顺序拼成一整块，适合第一眼认命令词，但它抹掉 PDU 边界、会把多个帧粘在一起。稳妥做法是先用 Follow 建立假设，再用 `tcp.stream eq N` 逐包导出并在脚本里按长度字段重切；`tshark -z follow,tcp,raw,N` 则给出可编程的原始字节。

TCP 是字节流，一个 `recv` 可能拿到半帧，也可能拿到两帧半；抓包里的"包"只是传输层分段，不等于协议帧。Wireshark 的 `tcp.segments`/`tcp.reassembled.data` 只在它认为需要重组时才有值，最稳的是自己按 stream 拼字节再切；UDP 则天然保留消息边界，但仍要防一个 datagram 里塞多个 PDU。另一个常见开局错误是把 TLS record 或 HTTP chunk size 当成应用层长度前缀，先用 `Protocol` 列排除这两种封装再谈分帧。

### 2. 字段推断：对齐、统计、扰动

单包看不出语义，必须制造"控制变量"的样本。第一步按命令字分组，把同一命令的多次请求按字节对齐做 diff：固定不变的字节是魔数/版本/命令，逐包变化的字节是序号/时间戳/长度/nonce，只有个别请求不同的是参数。第二步对未知字段做值域统计：单调递增且步长稳定 → 序号或时间戳（Unix 秒/毫秒、Windows FILETIME、单调时钟微秒都试）；取值只有 0/1/2/3 → 枚举或状态；高基数且每包都变 → nonce/随机数/哈希；恒等于"剩余字节数" → 长度。第三步用已知字段反推偏移：长度字段应满足 `len == frame_len - header_len`，时间戳应落在抓包时间附近，序号应从 0/1 开始且连续。第四步做单字节扰动：改一个字节重放，服务端"拒绝/接受/回显/崩溃"四种反应分别对应校验字段、无关字段、回显字段、危险字段（长度或指针）。

```text
req#1 01 00 1a 00 00 00 00 00 00 00 6c 6f 67 69 6e ...
req#2 01 00 1a 00 01 00 00 00 00 00 6c 6f 67 69 6e ...
                    ^^ 递增 → 序号低字节
```

字段值还会暴露实现习惯：随输入长度线性增长的多半是长度，重放不变、换会话才变的多半是 session id，每包 +1 但服务端不校验的就是可利用的重放点。把这三条与 diff、值域统计交叉验证，比盯着单个字段猜语义可靠得多。

不要用"看起来像"下结论：一个 4 字节字段既可能是时间戳也可能是随机 nonce，区分方法是看它是否与抓包时间线性相关。字段表至少记录偏移、宽度、端序、候选语义、置信度和验证方式，后面写解析器和构造包都靠这张表。

### 3. 加密与压缩层：先认魔术，再谈密钥

- **XOR**：单字节密钥用已知明文（`LOGIN`、`GET /`、JSON 的 `{"`）直接异或求出；多字节密钥看周期性，重复明文段会产生重复密钥流，用 crib-dragging 逐位拖拽。
- **RC4**：流密码、无 IV，同一密钥下两段密文异或即消掉密钥流；二进制里找 256 字节 S 盒初始化和 `j = (j + S[i] + key[i % len]) & 0xff` 交换循环。
- **AES-CBC**：密文长度是 16 的倍数，IV 可能在密文最前 16 字节、可能固定、也可能由 seq 派生；PKCS#7 末字节是 `01`–`10`，ECB 模式下相同明文块会产生相同密文块。
- **zlib/gzip**：`78 9C` 默认压缩、`78 01` 最快、`78 DA` 最大、`78 5E` 中间档；raw deflate 无头，需 `wbits=-15`；gzip 是 `1F 8B`。解密后先看头两字节，再决定 inflate 参数。
- **protobuf**：varint 每字节 7 位、最高位为续位；tag = `(field_number << 3) | wire_type`，wire type 0=varint、1=64 位、2=LEN、5=32 位。字段号跳变不代表加密，可能只是预留字段。
- **msgpack**：`0x80–0x8F` fixmap、`0x90–0x9F` fixarray、`0xA0–0xBF` fixstr、`0xCC` uint8、`0xCD` uint16、`0xCE` uint32，首字节就能定容器类型。
- **套娃顺序**：base64 → 压缩 → 加密 是最常见的三层；先解 base64 再看 `78 9C`，不要一上来就 XOR。
- **长度判据**：AES 密文长度是 16 的倍数；RC4/XOR 密文长度与明文完全相等，长度差本身就是线索。

判据：解密/解压成功的标志是输出出现已知魔数、`{`/`[`、可打印文本或合法 protobuf 结构；若输出仍高熵，说明层数或顺序不对（先压缩后加密 vs 先加密后压缩）。

### 4. 还原手段：从抓到能编程解析

- **scapy 自定义层**：用 `fields_desc` 描述字段、`bind_layers` 绑定端口，`TCPSession` 做 TCP 重组；适合把"假设"快速变成可迭代的解析器（骨架见工具节）。
- **pyshark 批量导出**：`FileCapture(display_filter=...)` 直接复用 Wireshark 解析器，把 `tcp.payload` 转成 bytes 落盘，适合先导出再离线统计。
- **binwalk / ent**：`binwalk -E` 画熵曲线定位压缩/加密段，`ent` 给整体熵值；熵接近 8.0 基本可判压缩或加密，7.2–7.8 可能是 base64 或简单混淆。
- **CyberChef**：`Magic` 自动识别、`From Hex`、`XOR Brute Force`、`Zlib Inflate`、`AES Decrypt` 串成配方，适合手工试层数，验证后再固化成脚本。
- **动态 hook**：`frida-trace -i "recv*" -i "send*"` 抓 socket 明文，`SSL_read`/`SSL_write` 抓 TLS 明文，Java 层抓 `ObjectOutputStream`；比静态逆推密钥快得多。
- **strace/LD_PRELOAD**：`strace -f -e trace=sendto,recvfrom,write,read` 或预加载 shim 拦截 `send`/`recv`，不依赖 Frida 注入。
- **导出对象**：Wireshark `File → Export Objects → TCP` 可把整条流落盘，先把样本固定下来再离线分析。
- **pcapng 多接口**：`capinfos` 先看接口与 snaplen，别把回环/镜像流量混进统计。

还原顺序建议"自外向内"：先确认传输层封装（TLS/WS/HTTP chunked），再确认应用层分帧，最后才处理 payload 加密；每剥一层都用同一批样本回归，防止把上一层的长度字段误当成本层内容。

### 5. 协议实现位置：在二进制里找"协议栈"

- **序列化库符号**：`google::protobuf::MessageLite::ParseFromArray`、`flatbuffers::GetRoot`、`FlatBufferBuilder::Finish`、`msgpack::unpack`；看到这些就直接按对应格式解析，不要在字节层面硬猜。
- **网络框架回调**：`boost::asio::async_read`/`async_read_some` 的 handler、`libevent` 的 `bufferevent_read`、`read_cb`、`uv_read_cb`；回调参数里的 buffer 就是单帧或半帧数据，顺着回调找上层 `switch(cmd)` 最快。
- **TLS 明文点**：`SSL_read`/`SSL_write` 的参数已是明文；`SSL_CTX_set_keylog_callback` 或环境变量 `SSLKEYLOGFILE` 可让 Wireshark 直接解密。静态分析时找 `SSL_CTX_new`、`EVP_DecryptUpdate` 附近的常量与密钥表。
- **Java 序列化**：流首 `AC ED 00 05` 是 `ObjectOutputStream` 魔术，`0x73` 是 TC_OBJECT、`0x72` 是 TC_CLASSDESC；用 SerializationDumper 一类工具直接转结构。
- **长度字段线索**：`htons`/`htonl`、`struct.pack(">H")`、`ByteBuffer.putShort`、`BinaryWriter.Write((ushort))`、Go 的 `binary.BigEndian.PutUint32`；反查这些调用点能定位帧头构造处。
- **命令分发**：对命令字做 `switch`/跳表/函数指针数组，字符串比较 `strcmp(cmd, "LOGIN")` 附近通常就是状态机入口。
- **运行时线索**：Python `struct.unpack`、Node `Buffer.readUInt16BE`、Go `encoding/binary`、Rust `byteorder`；符号被 strip 时按 `0x0000ffff` 掩码与移位组合反查。
- **flatbuffers 与 protobuf 区分**：flatbuffers 是 uoffset 表指针 + vtable 偏移，protobuf 是连续 tag-length-value，别混着解。

### 6. 常见题型：出题人把 flag 藏在哪

- **登录口令加密还原**：抓登录包 + 给 client，要求还原口令加密算法或解出管理员口令。常见组合是 XOR/RC4/AES + base64，密钥硬编码在二进制或由机器码派生；先 hook `SSL_write` 拿明文对照，再静态找密钥。
- **命令注入/越界读**：命令参数直接拼进 `system`/`popen`，或 `GET <name>` 用 `%s` 读越界；构造含 `;`、`|`、超长 name 的包即可。
- **序号重放**：服务端只校验登录态不校验 seq/时间窗，抓到管理员包后改 seq 重放；若带 CRC/HMAC，需先逆出校验算法。
- **flag 分片**：flag 被拆进多个响应或同一响应的多个字段，按 seq/offset 重组；缺片时构造重传请求。
- **长度字段堆溢出**：声明长度大于实际分配，`memcpy` 时溢出；用 pwntools 按协议封装 payload，注意长度字段自身口径与对齐。
- **协议复刻**：只给服务端地址和抓包，要求写客户端完成 challenge-response 拿 flag；本质是把字段表和状态机完整实现一遍。
- **校验和逆向**：CRC16/CRC32 先试标准多项式 `0x1021`/`0xEDB88320`，再试初值、异或值、反射。
- **多轮状态机**：`HELLO→AUTH→DATA→FLAG` 少一步就 `ERR`，按错误串补状态迁移。

## 攻击链与解题流程

### Step 1：分离流与会话

**目的**：确认哪条 TCP/UDP 流承载目标协议、有多少会话、是否存在"登录连接 + 数据连接"的协作。
**命令**：`tshark -r cap.pcapng -q -z conv,tcp` 看会话；`tshark -r cap.pcapng -q -z follow,tcp,raw,0` 导出 0 号流原始字节。
**失败分支**：只有一条流但 payload 像多路复用 → 检查 HTTP/2 stream id、WebSocket opcode 或自定义 channel id；UDP 则先按五元组分流。

### Step 2：建立分帧假设

**目的**：为整条流产出唯一 `frames[]`，让后续所有统计都在帧内进行。
**命令**：`tshark -r cap.pcapng -Y 'tcp.stream==0 && tcp.len>0' -T fields -e frame.number -e tcp.payload`，管道进 Python 按候选长度字段切分并打印 residual。
**失败分支**：TCP 分段导致单包不是单帧 → 用 `tcp.reassembled.data` 或 `-z follow,tcp,raw` 先重组；若 residual 始终差固定值，改长度口径（含头/含尾/含 CRC）。

### Step 3：字段对齐与统计

**目的**：把每条命令的偏移、宽度、端序、语义列成可验证的字段表。
**命令**：按命令字分组做 hexdump diff，统计每列取值集合与时间相关性；样本少时用重放或改包主动制造。
**失败分支**：同类样本少于 3 个 → 本地起 server 二进制批量发；服务端有速率限制 → 降低频率或直接静态读解析代码。

### Step 4：剥离加密与压缩层

**目的**：把 payload 还原成明文或结构化数据（JSON/protobuf/msgpack）。
**命令**：`ent payload.bin`、`binwalk -E payload.bin`，CyberChef 依次试 `From Hex → XOR Brute Force → Zlib Inflate`。
**失败分支**：密钥硬编码 → 在二进制里 xref `AES_set_encrypt_key`/`EVP_DecryptInit` 附近常量；密钥动态协商 → hook `SSL_read`/`EVP_DecryptUpdate` 直接取明文。

### Step 5：构造与验证

**目的**：用构造包证明字段语义，拿到 flag 或打通利用链。
**命令**：scapy `send()`/`sr1()` 或 pwntools `remote()` 重放改包，对照服务端 `OK`/`ERR` 修正字段。
**失败分支**：有 HMAC/CRC/时间窗 → 回 Step 3 找校验字段并本地复算；仍失败 → 逐字节 diff"已知好包"与"构造包"，先让两者完全一致再改一个字段。

## 常见变体与绕过

同一张字段表在不同封装下会变形，下面八种最常见；两种叠加时按"由外向内"逐层剥。

- **长度口径陷阱**：长度字段含不含头部、含不含 CRC、含不含自身，四种口径都试一遍，用 residual=0 判定。
- **varint 长度前缀**：长度不是定宽 4 字节，而是 protobuf 风格 varint；先按 varint 解出长度再切。
- **压/加顺序颠倒**：先压缩后加密时，解密后应看到 `78 9C`；先加密后压缩时，解压后才是密文。两种顺序都试。
- **每包前置随机 IV**：前 16 字节每包都变且高熵，CBC 的 IV 不加密；跳过前 16 字节再解密。
- **序列号参与密钥派生**：密钥流 = f(key, seq)，重放旧包解不出；必须同步 seq 或从包内取派生参数。
- **心跳/填充帧干扰**：零长度或全随机填充帧会污染统计；先按命令字过滤，再算长度分布。
- **WebSocket/HTTP chunked 封装**：协议藏在 WS frame 或 chunked body 里；先剥 WS opcode/chunk size，再按应用层分帧。
- **TLS 终结在客户端**：pcap 里只有 TLS 记录；用 `SSLKEYLOGFILE` 或 hook `SSL_read` 拿明文，别在密文上做字段推断。

## 工具与脚本模板

Wireshark 过滤与跟随：

    tcp.stream eq 0
    tcp.len > 0 && tcp.stream eq 0
    tcp.analysis.retransmission || tcp.analysis.out_of_order
    frame contains 4c:4f:47:49:4e
    # 右键包 → Follow → TCP Stream；Show data as Raw → Save as

tshark 批量导出（`tcp.payload` 是冒号分隔十六进制，脚本里先去掉冒号）：

    tshark -r cap.pcapng -q -z conv,tcp
    tshark -r cap.pcapng -Y "tcp.stream==0 && tcp.len>0" -T fields -e frame.number -e frame.time_epoch -e tcp.srcport -e tcp.payload
    tshark -r cap.pcapng -q -z follow,tcp,raw,0

scapy 自定义层骨架（默认大端；小端换 `LEIntField`/`LEShortField`；多帧需在 `body` 后自行循环切）：

    from scapy.all import *
    class GamePkt(Packet):
        name = "GamePkt"
        fields_desc = [IntField("length", None), ShortField("cmd", 0),
                       IntField("seq", 0),
                       StrLenField("body", b"", length_from=lambda p: p.length - 10)]
    bind_layers(TCP, GamePkt, dport=9000)
    for p in rdpcap("cap.pcapng"):
        if GamePkt in p:
            print(p[GamePkt].cmd, p[GamePkt].seq, p[GamePkt].body.hex())

pyshark 批量导出：

    import pyshark
    cap = pyshark.FileCapture("cap.pcapng", display_filter="tcp.stream==0 && tcp.len>0")
    raws = [bytes.fromhex(p.tcp.payload.replace(":", "")) for p in cap if hasattr(p, "tcp")]

frida-trace 抓明文与加解密边界：

    frida-trace -f ./client -i "recv*" -i "send*" -i "SSL_read" -i "SSL_write"
    frida-trace -f ./client -i "EVP_DecryptUpdate" -i "inflate"

初探 fuzz（先本地复刻 server，再加 sanitizer）：

    boofuzz: s_initialize("login"); s_static(b"LOGIN"); s_size("body", length=2)
    libFuzzer: 把解析器抽成 LLVMFuzzerTestOneInput，语料用 pcap 里导出的 payload
    AFL++: afl-fuzz -i corpus/ -o out/ ./parser @@

CyberChef 配方（按顺序试，命中即停）：

    From Hex → XOR Brute Force (1 byte) → Zlib Inflate
    From Hex → AES Decrypt (CBC, 已知 key/iv) → From JSON
    Magic（自动识别 base64/gzip/protobuf/msgpack）

其他常用一行（按需）：

    capinfos cap.pcapng
    editcap -A "2026-01-01 00:00:00" -B "2026-01-01 01:00:00" in.pcapng out.pcapng
    tshark -r cap.pcapng -T fields -e tcp.stream | sort -u

时间线与统计（找心跳/分块）：

    tshark -r cap.pcapng -Y "tcp.stream==0" -T fields -e frame.time_relative -e tcp.len
    # 时间差恒定 → 心跳；长度呈 2 的幂 → 分块传输

二进制侧快筛（找命令词与疑似密钥常量）：

    strings -a client | grep -Ei "login|auth|command|invalid|version"
    strings -a client | grep -E "^[0-9a-fA-F]{16,}$"

字段表模板（填不满的写"未验证"，别留空）：

    offset  width  endian  candidate       evidence
    0       2      BE      magic 0xAA55    constant in 200/200 samples
    2       2      BE      length          len == frame_len - 6, residual 0
    4       1      -       cmd             8 values, matches strings
    5       4      LE      seq             +1 per packet, wraps at 2^32

收工前逐项核对：

    [ ] 整条流 residual == 0，没有半帧或粘帧
    [ ] 每个字段至少两个独立证据（diff + 值域/时间相关性）
    [ ] 加密层剥离后首字节是已知魔术
    [ ] 构造包能被接受，错误包能被拒绝
    [ ] 重放/改包可重复，不依赖一次性随机数

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| Follow TCP Stream 里看着完整，脚本解析却错位 | 多帧被拼成一块，或丢包/重传导致重复 | 用 `tcp.stream eq N` 逐包取 `tcp.payload` 重切 |
| 长度字段算出的帧总长总差 4/8 字节 | 长度口径含头/含 CRC/含自身 | 四种口径各试，取 residual=0 的那个 |
| 解密后仍是乱码且熵不低 | 层序错了，或还有一层 base64 | 依次试 inflate、xor、base64，观察首字节魔术 |
| 重放成功一次后全部失效 | 服务端校验 seq/时间窗/nonce | 同步递增 seq，重算 CRC/HMAC |
| AES 首块乱、后续块正常 | IV 位置或派生方式错 | 试密文前 16 字节、全零、seq 派生三种 |
| frida/strace 抓不到 send/recv | 走了 TLS，或被协程/io_uring 封装 | hook `SSL_read`/`SSL_write` 或框架层回调 |

## 进阶方向

- **协议状态机主动学习**：用 LearnLib/Mealy 推断把服务端当黑盒，自动学出状态迁移图，适合多阶段 challenge-response。
- **字段级 fuzzing**：boofuzz/AFL++ 配合 ASan 定位长度字段、指针字段的边界，先本地复刻再打远程。
- **符号执行定位校验**：对解析函数用 angr/Triton 约束求解魔数、CRC、HMAC 的输入输出关系。
- **密钥提取**：内存 dump 搜 AES S 盒/RC4 S 盒特征，或 hook `EVP_DecryptInit` 记录 key/iv。
- **协议仿真与中间人**：mitmproxy 自定义 addon 或 scapy 中间人改包，用于重放、降级和字段变异。
- **隧道协议识别**：DNS/ICMP/HTTP header 里的隐蔽信道，重点看长度异常与高频小包。

## 参考来源

- Wireshark User's Guide：Follow TCP Stream、display filter、`tshark -T fields` 与 `-z follow`
  重点读 "Following a TCP Stream" 与 "tshark fields" 两节。
- scapy 官方文档：自定义层 `fields_desc`、`bind_layers`、`TCPSession` 重组
  注意字段默认大端，小端要显式换 `LE*Field`。
- pyshark 文档：`FileCapture` 与 `display_filter`
- Frida 文档：`frida-trace`、Interceptor、SSL 明文 hook
  `-i` 支持通配，`Interceptor.attach` 用于自定义参数解析。
- RFC 1950/1951：zlib 与 DEFLATE 格式
- protobuf Encoding 官方文档与 MessagePack spec；《Wireshark Network Analysis》及 CTF 公开题解
