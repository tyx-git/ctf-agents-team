---
title: CTF Reverse - Protobuf 与 gRPC 接口逆向
categories:
  - reverse
topics:
  - protobuf wire format 与 varint
  - protoc --decode_raw 与 schema 推断
  - blackboxprotobuf / protobuf-inspector
  - gRPC over HTTP/2 帧结构
  - grpcurl 与抓包重放
  - .proto 恢复与自定义加密
signals:
  - application/grpc
  - grpc-status
  - 0a 开头的小体积二进制 body
  - .proto / .pb / descriptor
  - --decode_raw
  - HTTP/2 DATA 帧
load_when: 抓到无法用 JSON 解释的二进制请求体、content-type 是 application/grpc，或 APK 里出现 protobuf 类库时使用。
---

# CTF Reverse - Protobuf 与 gRPC 接口逆向

> **适用版本**: protobuf 3.x/EDI 2023、grpc-go/grpc-java/grpc-python 1.5x–1.7x、protoc 25+、Wireshark 4.x、mitmproxy 10+
> **最后更新**: 2026-11-29
> **覆盖**: wire type 与 varint/zigzag、`--decode_raw` 解读、bbpb 推断、gRPC 帧与 trailers、抓包重放、`.proto` 恢复、CTF 出题套路
> **参考**: protobuf 官方 encoding 文档、gRPC PROTOCOL-HTTP2 规范、blackboxprotobuf/protobuf-inspector 仓库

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

### 第一信号

- HTTP body 是几十字节的二进制，开头常是 `0a`/`12`/`08`，`Content-Type` 为 `application/grpc`、`application/grpc+proto` 或 `application/x-protobuf`。
- 抓包里同一连接反复出现 HEADERS → DATA → HEADERS（末尾那组是 trailers）。
- APK/JAR 里有 `com/google/protobuf`、`protobuf-lite`、`GeneratedMessageLite`、`CodedInputStream`。
- 目录里有 `.proto`、`.pb`、`descriptor.pb`，或 `protoc` 生成代码的 `*_pb2.py`。
- body 用通用文本工具解不开，但长度在 16–200 字节内、结构像"标签+长度+内容"。

### 5 分钟检查清单

```bash
xxd -l 64 body.bin                     # 看前几个 tag
protoc --decode_raw < body.bin         # 最快的字段骨架
python3 -m protobuf_inspector < body.bin
grep -rE "protobuf|grpc|GeneratedMessage" app/ | head
curl -s -X POST https://host/Service/Method -H 'content-type: application/grpc' --http2-prior-knowledge -o out.bin -D -
```

`--decode_raw` 能出结构但字段名全是数字，不要把它当成最终答案。

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `--decode_raw` 报 `Failed to parse` | 不是裸 protobuf（有前缀/压缩/加密） | 试去头、gunzip、base64 |
| 解析出的字段号跳变很大 | 用了预留/自定义字段号 | 保留原字段号做重放 |
| 同字段出现多次且都是 LEN | repeated 或拼接的消息 | 按数组或 MergeFrom 处理 |
| 出现 `1: 1`、`2: 2` 这类小整数 | 枚举/状态码 | 对照业务猜语义 |
| HEADERS 里 `:path` 是 `/pkg.Svc/Method` | gRPC，方法名即路由 | 用 grpcurl 探测 |
| 响应 `:status: 200` 但请求失败 | 错误在 trailers 的 grpc-status | 解 HPACK 看 trailers |

## 核心知识点

### 1. wire format 与 varint

每条字段 = `tag(varint) + payload`，`tag = (field_number << 3) | wire_type`。

| wire_type | 含义 | 典型类型 |
| --- | --- | --- |
| 0 | VARINT | int32/int64/uint32/uint64/bool/enum/sint32/sint64 |
| 1 | I64 | fixed64/sfixed64/double |
| 2 | LEN | string/bytes/子消息/packed repeated |
| 3 | SGROUP | 旧式 group 开始（已废弃） |
| 4 | EGROUP | group 结束 |
| 5 | I32 | fixed32/sfixed32/float |

- varint：每字节低 7 位有效、最高位是续位，多个字节按小端拼接；`150` = `96 01`。
- `int32/int64` 的负数按补码编码，要占满 10 字节（`-1` 是 `ff ff ff ff ff ff ff ff ff 01`）。
- `sint32/sint64` 用 ZigZag：`(n << 1) ^ (n >> 31)`，`-1→1`、`1→2`、`-2→3`。
- LEN 记录 = `tag + 长度varint + payload`，例：`12 07 "testing"`。
- 单条消息理论上限 2 GiB；字段号合法范围 1–536870911（19000–19999 保留）。

### 2. 字段语义推断

- 字段号本身不携带类型，同一个字节流可以按多种 schema 解释，**必须用多组样本交叉验证**。
- 常用启发：
  - 小整数 + 取值范围小 → 枚举/布尔/状态。
  - LEN 且内容是可打印 ASCII → string；含 `\x00` 或高熵 → bytes。
  - LEN 且内部又能 `--decode_raw` 出字段 → 嵌套消息。
  - 同 tag 连续出现且元素是 4/8 字节定长 → packed fixed。
- 负数/大数：先用 `--decode_raw` 看原始 varint，再判断是 int64 还是 zigzag。
- `map<K,V>` 在 wire 上就是 repeated 的子消息，只有 `key=1, value=2` 两个字段。

### 3. blackboxprotobuf 与 protobuf-inspector

- `blackboxprotobuf`（bbpb）：无需 `.proto` 即可解码，输出 `(dict, typedef)`，typedef 可手工修正后重新编码。
- `protobuf-inspector`：命令行友好，直接打印树状结构与猜测类型，适合快速看嵌套。
- 两者都做"猜类型"，遇到 packed、group、超长 varint 时需要人工修正；修正后的 typedef 才是重放的基础。
- 关键用法：先 decode 一份"成功响应"，再改 dict 里的字段重编码，用于构造请求或绕过校验。

### 4. gRPC over HTTP/2

- 请求 = HEADERS + DATA；HEADERS 必备伪头 `:method POST`、`:path /pkg.Service/Method`、`:scheme`、`:authority`、`te: trailers`、`content-type: application/grpc[+proto]`，可带 `grpc-timeout`（如 `10S`）。
- Length-Prefixed-Message：`Compressed-Flag(1字节,0/1) + Message-Length(4字节大端) + Message`。
- 一个 DATA 帧里可以有多条消息，一条消息也可以跨多个 DATA 帧；**帧边界 ≠ 消息边界**。
- 响应 = HEADERS(`:status 200`, content-type) + DATA + HEADERS(END_STREAM, `grpc-status`/`grpc-message`/`grpc-status-details-bin`)。
- 立即失败用 Trailers-Only：一组 HEADERS 同时带 `:status` 与 `grpc-status`。
- `grpc-status` 必须在 trailers；`content-type` 不是 `application/grpc*` 时应回 415。
- 二进制 metadata 头以 `-bin` 结尾，值用 base64。
- 明文 h2c 可 `--http2-prior-knowledge` 直连；TLS 需要 ALPN `h2`，HTTP/2 要求 TLS 1.2+。

| grpc-status | 含义 | 常见成因 |
| --- | --- | --- |
| 0 | OK | 成功 |
| 3 | INVALID_ARGUMENT | 参数校验失败 |
| 7 | PERMISSION_DENIED | 权限/签名错 |
| 12 | UNIMPLEMENTED | 方法不存在或没实现 |
| 13 | INTERNAL | 服务端异常 |
| 14 | UNAVAILABLE | 连接/后端不可用 |
| 16 | UNAUTHENTICATED | 缺 token |

### 5. 抓包与重放

- Wireshark 能解 HTTP/2 与 gRPC，但 TLS 流量要先给 `(Pre)-Master-Secret` 或 RSA key；明文 h2c 直接解。
- mitmproxy 可看 HTTP/2 头，但 body 仍是二进制 protobuf，需要另存后用 bbpb/`--decode_raw`。
- grpcurl 是首选探测工具：`list`、`describe` 依赖服务端开启 reflection；没有 reflection 就喂 `.proto`。
- 重放时保留原始 head（含 `-bin` 头 base64）与 `te: trailers`，很多服务缺 `te` 会直接 415。

### 6. .proto 恢复与自定义加密

- 从二进制推断：字段号 + wire type + 值域，多组样本确定 repeated/optional。
- 从代码推断：Java/Kotlin 的 `GeneratedMessageLite` 里有字段号常量与 `writeTo`；native 层常见 `protobuf-lite` 的 `CodedOutputStream`。
- 从 descriptor 推断：`FileDescriptorProto` 本身是 protobuf，`protoc --decode_raw` 可读，再用 `protoc --decode=google.protobuf.FileDescriptorProto` 精确还原。
- 自定义加密常在 protobuf 外层：整体 AES/XOR、字段值 base64 后再套一层 protobuf、或对 bytes 字段做压缩。
- 出题套路：flag 藏在某个 string 字段里，但需要先算对校验字段（如 CRC/签名）服务端才返回。

## 攻击链与解题流程

### Step 1：确认是 protobuf

```bash
file body.bin; xxd -l 32 body.bin
protoc --decode_raw < body.bin > raw.txt 2>&1; head -30 raw.txt
```

失败分支：报错就按"去头/解压/解 base64"逐个试；`0x1f 0x8b` 是 gzip，`0x78 0x9c` 是 zlib。

### Step 2：找外层封装

- 若 body 前 5 字节是 `00 00 00 00 xx`，很可能已是 gRPC length-prefixed message，去掉 5 字节再解。
- 若是 `application/grpc-web`，body 可能 base64，先解 base64。
- 若有固定 magic（如 `MY`、`\x01\x02`），先剥掉。

### Step 3：建立字段表

```text
字段号 | wire type | 观察到的值 | 猜测语义 | 证据
1      | 0         | 1/2/3      | 版本/类型 | 多样本稳定
2      | 2         | ASCII      | 用户名/路径 | 长度可变
3      | 2         | 高熵        | 签名/token | 每次请求变化
```

把"每次请求都变"的字段标成 nonce/时间戳/签名，它们是重放的主要障碍。

### Step 4：构造重放

```bash
grpcurl -plaintext -d '{"name":"admin"}' 127.0.0.1:50051 pkg.Svc/Method
grpcurl -plaintext -proto recovered.proto -d @ host:port pkg.Svc/Method < req.json
```

没有 reflection 且没有 `.proto` 时，用 bbpb 的 typedef 在 Python 里编码后直接发原始 h2 请求。

### Step 5：处理签名/加密

- 先定位签名算法：常见是 `md5(拼接字段+secret)`、HMAC-SHA256、RSA。
- 若签名在客户端 native 层，转 Android/iOS 逆向；若在 JS，转小程序/前端逆向。
- 时间戳参与签名时，重放要同步改时间；服务端允许窗口通常 60–300 秒。

### Step 6：取 flag

1. 响应里逐字段扫，string 字段先 base64 解码再 `--decode_raw`（可能嵌套 protobuf）。
2. 关注 `grpc-status-details-bin`：错误详情里常带调试信息。
3. 若 flag 由服务端按条件返回，构造满足条件的请求而不是爆破。

## 常见变体与绕过

- **packed vs 非 packed**：同一 repeated 字段两种编码都要能解；Edition 2023 起标量 repeated 默认 packed。
- **gRPC-Web**：`application/grpc-web+proto`，trailers 被塞进 body（`0x80` 开头的帧），浏览器端还要 CORS 头。
- **JSON 转码**：gRPC-JSON transcoder 让同一后端同时暴露 REST，字段名是 lowerCamelCase。
- **压缩标志**：Length-Prefixed-Message 的 Compressed-Flag=1 时，message 用 `grpc-encoding` 指定的算法压缩（常见 gzip）。
- **group 编码**：老 proto2 的 SGROUP/EGROUP，现代解析器多不支持，遇到要手工跳。
- **字段号乱序/重复**：解析器按最后值或合并处理，**不要假设字节顺序稳定**。
- **protobuf 外套一层自定义头**：先做长度/魔数对齐，再解。
- **HTTP/3**：QUIC 上的 gRPC，抓包需 SSLKEYLOG 或服务端导出密钥。

## 工具与脚本模板

### 裸解析器（无依赖，先看骨架）

```python
import sys
def varint(b, i):
    v = 0; s = 0
    while True:
        x = b[i]; i += 1
        v |= (x & 0x7f) << s
        if not x & 0x80:
            return v, i
        s += 7

def walk(b, base=0, depth=0, end=None):
    i = base
    end = len(b) if end is None else end
    while i < end:
        tag, i = varint(b, i)
        f, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = varint(b, i)
            print("  " * depth + f"{f}: varint {v}")
        elif wt == 2:
            ln, i = varint(b, i)
            payload = b[i:i+ln]
            txt = payload.decode("utf-8", "replace")
            print("  " * depth + f"{f}: len {ln} {txt[:40]!r}")
            try:
                walk(b, i, depth + 1, i + ln)
            except Exception:
                pass
            i += ln
        elif wt == 5:
            print("  " * depth + f"{f}: i32 {b[i:i+4].hex()}"); i += 4
        elif wt == 1:
            print("  " * depth + f"{f}: i64 {b[i:i+8].hex()}"); i += 8
        else:
            print("  " * depth + f"{f}: unknown wt {wt}"); return

walk(sys.stdin.buffer.read())
```

### blackboxprotobuf 往返

```python
import blackboxprotobuf as bb
data = open("body.bin", "rb").read()
msg, typedef = bb.decode_message(data)
print(bb.protobuf_to_json(msg, typedef))
# 手工修 typedef（比如把 bytes 改 string）后重编码
out = bb.encode_message(msg, typedef)
```

### grpcurl 常用命令

```bash
grpcurl -plaintext host:port list
grpcurl -plaintext host:port describe pkg.Svc
grpcurl -plaintext -d '{"id":1}' host:port pkg.Svc/Get
grpcurl -plaintext -import-path . -proto svc.proto host:port pkg.Svc/Get
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| `0a` 就当 string | 嵌套消息被当乱码 | 对 payload 再跑一次 `--decode_raw` |
| 忽略 varint 多字节 | 字段号解析全错 | 手写 varint 解码对比 protoc |
| 把 packed 当普通 LEN 子消息 | 元素数算错 | 看 payload 长度能否被元素尺寸整除 |
| 用 HTTP/1.1 发 gRPC | 直接 415/连接失败 | 用 `--http2-prior-knowledge` 或 grpcurl |
| 只看 response headers | 漏掉 grpc-status 与错误详情 | 解 HPACK 看 trailers |
| 认为序列化字节确定 | 重放签名对不上 | 用固定字段构造，别依赖原字节 |
| 直接改 body 里某个字节 | 长度前缀不匹配 | 改完重算 4 字节 Message-Length |

确认假设：同一请求发两次，比较字段差异；差异字段就是服务端校验点。再用 bbpb 只改一个字段做差分，能定位哪个字段参与签名。

## 进阶方向

- gRPC reflection 与 descriptor 泄露面。
- 对 CodedInputStream 做 fuzz（非法 wire type、超长 varint）。
- 自研 protobuf 变体（字段号加密、自定义 wire type）的识别。
- 结合 eBPF/Frida 在客户端 hook 序列化前的明文，绕过 native 加密。
- HTTP/3 + QUIC 的密钥导出与解密。

## 参考来源

- [Protocol Buffers Encoding](https://protobuf.dev/programming-guides/encoding/) — 访问于 2026-11-29
- [gRPC HTTP/2 协议规范](https://raw.githubusercontent.com/grpc/grpc/master/doc/PROTOCOL-HTTP2.md) — 访问于 2026-11-29
- [blackboxprotobuf](https://github.com/nccgroup/blackboxprotobuf) — 访问于 2026-11-29
- [protobuf-inspector](https://github.com/mildsunrise/protobuf-inspector) — 访问于 2026-11-29
- [grpcurl](https://github.com/fullstorydev/grpcurl) — 访问于 2026-11-29
- [protocolbuffers/protobuf 仓库](https://raw.githubusercontent.com/protocolbuffers/protobuf/main/README.md) — 访问于 2026-11-29
- [mitmproxy 文档](https://docs.mitmproxy.org/stable/) — 访问于 2026-11-29
- [Protoscope](https://raw.githubusercontent.com/protocolbuffers/protoscope/main/README.md) — 访问于 2026-11-29
