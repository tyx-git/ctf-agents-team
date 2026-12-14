---
title: CTF Misc - 非 JSON 序列化格式：MessagePack、CBOR、BSON、Protobuf 与 Avro 手工解码
categories: ["misc"]
topics:
  - MessagePack type 字节与 fixint/fixstr/fixmap
  - CBOR major type、tag 与 indefinite length
  - BSON 元素类型与长度前缀
  - Protobuf wire type 快速手解
  - Avro schema 与 ZigZag varint
signals:
  - messagepack
  - cbor
  - bson
  - protobuf
  - avro
  - varint
  - msgpack
load_when: 附件是 .msgpack/.cbor/.bson/.pb/.avro 二进制、流量里出现 application/cbor 或 grpc，或题目要求从无 schema 的二进制里恢复结构。
---

# CTF Misc - 非 JSON 序列化格式：MessagePack、CBOR、BSON、Protobuf 与 Avro 手工解码

> **适用版本**: MessagePack spec 2.0，CBOR RFC 8949（STD 94），BSON 1.1，Protobuf proto2/proto3，Avro 1.11
> **最后更新**: 2026-12-04
> **覆盖**: 五种格式的字节布局与位宽、fixint/fixstr 族、CBOR major type/tag/不定长、BSON 元素表、Protobuf wire type 手解、Avro ZigZag varint、互转脚本与畸形数据构造
> **参考**: msgpack.org 规范、RFC 8949、bsonspec.org、protobuf.dev 编码文档、avro.apache.org 规范

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [MessagePack type 字节](#messagepack-type-字节)
  - [CBOR major type 与 tag](#cbor-major-type-与-tag)
  - [BSON 元素与长度前缀](#bson-元素与长度前缀)
  - [Protobuf wire type](#protobuf-wire-type)
  - [Avro schema 与 ZigZag varint](#avro-schema-与-zigzag-varint)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

序列化题先**数首字节**：这些格式都以"1 字节类型标记"或"4 字节长度前缀"开头，`xxd | head -2` 就能定性。定错则 decode 全乱码，且常误判成"压缩/加密"走进死路。

第一信号：

- 起手 `\x93\xa4name...` 或 `0x80-0x9f`/`0xa0-0xbf` → MessagePack。
- 起手 `0x82 0xa1`（奇数高 3 位 + 文本），且出现 `0x9f`/`0xbf`/`0xff` → 更像 CBOR（与 MessagePack 极像）。
- 4 字节小端长度 + `\x02name\x00` + 结尾 `\x00` → BSON（MongoDB dump）。
- 起手 `0x0a`/`0x12`/`0x08` 后跟小 tag 号与小整数 → Protobuf。
- `Obj\x01` 是 Avro 容器魔数；纯 Avro datum 无魔数，只能靠 schema 侧信息。
- HTTP 头出现 `application/cbor`、`application/msgpack`、`application/grpc`（gRPC 帧 = `压缩标志(1) + 大端长度(4) + PB 体`）。

五分钟检查清单（可直接复制）：

```bash
xxd -l 64 target.bin                          # 先看前 64 字节
msgpack2json -dbase64 "$(base64 -w0 target.bin)" 2>/dev/null | head -20
python3 -c "import cbor2;print(cbor2.loads(open('target.bin','rb').read()))" 2>/dev/null
protoc --decode_raw < target.bin 2>/dev/null | head -30
bsondump target.bson 2>/dev/null | head -20 || python3 -c "import bson;print(bson.loads(open('target.bson','rb').read()))"
```

现象 → 推断：

| 现象 | 推断 | 下一步 |
|---|---|---|
| 首字节 `0x93`，紧跟 `0xa4` 与 ASCII | MsgPack 3 元素数组 | `msgpack.unpackb` 直接解 |
| 首字节 `0x82`，value 里出现 `0xf6`/`0xf5` | CBOR map | `cbor2.loads`，注意 tag |
| 4 字节长度后跟 `\x10`/`\x02` 类型字节 | BSON document | 按元素表遍历 |
| 数字多、无长度前缀、tag 号递增 | Protobuf | `protoc --decode_raw` |
| 有 `Obj\x01` 且元数据含 schema | Avro 容器 | `fastavro.reader` |

## 核心知识点

### MessagePack type 字节

高 3 位定家族，低 5 位直接编码小值（fix 族）。首字节按无符号读：

```
0x00-0x7f positive fixint（值就是首字节）      0xe0-0xff negative fixint（int8 补码）
0x80-0x8f fixmap（低 4 位 = 元素对数）          0x90-0x9f fixarray（低 4 位 = 元素数）
0xa0-0xbf fixstr（低 5 位 = 字符串字节长）
0xc0 nil   0xc1 never used   0xc2 false   0xc3 true
0xc4/0xc5/0xc6 bin8/16/32（后接长度）           0xc7/0xc8/0xc9 ext8/16/32（长度+1 字节 type）
0xca float32   0xcb float64
0xcc uint8  0xcd uint16  0xce uint32  0xcf uint64
0xd0 int8   0xd1 int16   0xd2 int32   0xd3 int64
0xd4-0xd8 fixext1/2/4/8/16（1 字节 type + 定长数据）
0xd9 str8   0xda str16   0xdb str32
0xdc array16 0xdd array32   0xde map16  0xdf map32
```

整数与浮点全部**大端**（网络序），长度前缀同样是"类型字节后的 2/4 字节大端"。时间戳扩展 type = `-1`：`0xd6`(32 位秒)、`0xd7`(64 位：高 34 位纳秒 + 低 30 位秒)、`0xc7`+len12(96 位：纳秒 4 字节 + 秒 8 字节)。

CTF 里畸形数据常靠 `0xc1`（规范保留、合法实现必须拒绝）做反序列化差异；另有实现接受超长 fixstr 声明导致越界读（**需实测**：不同语言库容忍度差异极大）。

### CBOR major type 与 tag

首字节高 3 位 = major type，低 5 位 = 附加信息（0-23 即值本身；24/25/26/27 表示后跟 1/2/4/8 字节大端值；31 表示不定长）：

```
0 unsigned int   1 negative int（编码的是 -1-n）   2 byte string   3 text string
4 array          5 map                            6 tag（后接 1 个被标记的 item）
7 简单值与浮点：20 false 21 true 22 null 23 undefined 25 half 26 float 27 double 31 break
```

不定长（`0x5f` bytes、`0x7f` text、`0x9f` array、`0xbf` map）由 `0xff` 的 break 结束，中间是若干定长分块——这是与 MessagePack 最容易混淆处：MsgPack 没有 `0xff` 结束符语义。

常用 tag：`0` 标准时间（text 日期串）、`1` epoch 时间（int/float）、`2/3` 大正/负整数（bignum bytes）、`24` 嵌入 CBOR、`32` URI、`33` base64url、`55799` 自描述魔数（`0xd9 0xd9 0xf7` 即文件头）。CTF 中 tag 2/3 的 bignum 常藏 RSA 参数，tag 24 可做多层嵌套载荷。

### BSON 元素与长度前缀

BSON document = `int32 total_len(含自身 4 字节与末尾 0x00) ‖ elements ‖ 0x00`。每个元素：`type(1) + cstring key(以 0 结尾) + value`。

关键类型：`0x01` double(8) `0x02` string(int32 长度含结尾 0 + UTF-8 + 0) `0x03` embedded document `0x04` array（本质是 key 为 "0","1"… 的 document）`0x05` binary(int32 长 + subtype 1 + 数据) `0x07` ObjectId(12) `0x08` bool(1) `0x09` UTC datetime(int64 毫秒) `0x0a` null(0) `0x10` int32 `0x11` timestamp(uint64) `0x12` int64 `0x13` decimal128(16)。

长度前缀全为**小端 int32** 且含自身——手写解析最易多算或少算 1 字节（string 长度把结尾 `0x00` 也算进去）。CTF 常见考点是篡改 `total_len` 制造解析器差异（长度与实际不符导致越界读）。

### Protobuf wire type

每个字段 = `key varint + value`，`key = (field_number << 3) | wire_type`：

```
0 Varint（int32/int64/uint/bool/enum）   1 64-bit（fixed64/double，小端 8 字节）
2 Length-delimited（string/bytes/嵌套 message/packed repeated）
5 32-bit（fixed32/float，小端 4 字节）   3/4 已废弃的 group start/end
```

Varint 是 7 位一组、最低位组在前，最高位 1 表示继续。手解口诀：把 key 的 varint 解出来，右移 3 位得字段号，低 3 位得 wire type；wire type 2 时紧跟 varint 长度再切片。

负数是 10 字节 varint（int32 负数被符号扩展到 64 位），这是新手最常见的"后面全乱"原因。`sint32/sint64` 用 ZigZag：`n < 0 ? (-n<<1)-1 : n<<1`，解码 `(v>>>1) ^ -(v&1)`。

### Avro schema 与 ZigZag varint

Avro datum 完全依赖 schema、无自描述性：`string = varint 长度 + UTF-8`，`int/long` 用 **ZigZag + varint**，`float/double` 小端 4/8 字节，`bytes` 同 string，`array = 块数(long) + 元素… + 0`（块数为负表示块后跟块字节长），`map` 同 array 但每项是 `string key + value`，`union` 前加 long 类型索引，`enum` 存 int 索引，`record` 按字段声明顺序写。

容器文件头：`Obj\x01` + metadata map（含 `avro.schema` 与 `avro.codec`）+ 16 字节 sync marker + 若干 block（`count(long) + size(long) + 数据 + sync`）。codec 常见 `null`/`deflate`/`snappy`。

CTF 里 schema 常需要从题面/元数据反推：拿到 `avro.schema` JSON 就能用 `fastavro.schemaless_reader` 逐条解；拿不到时按字段顺序试长整型最可能的组合（**仅推测**：无 schema 时只能穷举）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 格式规范层（MessagePack spec 2.0、CBOR 的 RFC 8949、BSON 1.1、Protobuf 编码规则、Avro 规范）｜L2 实现/库层（msgpack-python、cbor2、pymongo 的 bson、protobuf 运行时、fastavro）｜L3 工具/环境层（`protoc` 与 `--decode_raw`、`bsondump`、镜像里装没装这些库）｜L4 题型层（给无 schema 二进制硬解 vs 给服务端构造畸形包打差异）；规范层几乎不动，L3 的"工具没装、版本不匹配"才是昨天能解今天报错的来源。
- **L1｜Protobuf 的 wire type 与 varint**：仍然成立。`key = (field_number << 3) | wire_type`、7 位一组低位在前、负数是 10 字节符号扩展，这三条是编码层不变量，`protoc --decode_raw` 到今天仍按同一规则输出；"后面全乱"的第一嫌疑永远是负数 varint 被当成 1 字节长度。
- **L1｜CBOR 的 major type 与不定长**：仍然成立。首字节高 3 位定 major type、低 5 位的 24/25/26/27 表示后跟 1/2/4/8 字节大端、31 表示不定长，RFC 8949（STD 94，2020-12 定稿）之后没有修订版；与 MessagePack 的判别仍看 `0xff` 结束符与 `0xf6`/`0xc1` 这几个字节。
- **L1｜MessagePack 的 `0xc1` 与超长 fixstr**：条件可用。规范把 `0xc1` 标为 never used、合法实现必须拒绝，靠"非法字节"做反序列化差异题仍成立，但前提是题目给的是自实现解析器；换成标准库只会得到一致的异常，本文 Triage 的判据要结合"服务端用什么写的"一起看。
- **L2｜Protobuf Editions 与运行时大版本**：窗口收窄。2023 年后 Protobuf 引入 Editions 作为 proto2/proto3 之后的第三代语法，Python 运行时的主版本线也在 2024–2025 间连续上调（具体以发布说明为准）；`protoc` 与运行时版本错配时报错信息很绕，现场先对齐两者再看数据。
- **L2｜msgpack 与 cbor2 的流式接口**：仍然成立。`msgpack.Unpacker(raw=False)` 与 `cbor2.CBORDecoder` 逐条读多记录拼接的能力没变，`ExtraData` 依旧是"多记录或前置自定义头"的判据；但纯 Python 实现与 C 扩展在异常类上不完全一致，脚本按 `Exception` 兜而不是按具体类名。
- **L2｜BSON 的长度前缀与 `bsondump`**：条件可用。`total_len` 含自身 4 字节与末尾 `0x00` 的语义在 BSON 1.1 未变，但 `bsondump` 随 MongoDB 发行版走、版本差异大且常在比赛镜像里缺位；稳的路径是按元素表手写遍历，并用 `struct.unpack_from("<i", d, 0)` 与实际长度对拍判断是否被篡改。
- **L3｜`protoc` 在比赛环境里的可获得性**：窗口收窄。pip 装的 `protobuf` 包不含编译器，官方预编译包又要单独下载，很多离线镜像里只有运行时没有 `protoc`；本文工具段那段 varint 与 wire type 遍历脚本因此仍是主力，`--decode_raw` 只当交叉验证。
- **L3｜Avro 容器与 codec**：条件可用。`Obj\x01` 魔数加 metadata map 加 16 字节 sync marker 的布局稳定，`avro.codec` 为 deflate 时是裸 deflate（`zlib.decompressobj(-15)`）、snappy 还需额外库；无 schema 的纯 datum 题只能穷举字段组合，2023 年后这类题明显变少，见到多半是容器格式。
- **L4｜题型从"识别格式"迁到"构造畸形包"**：仍然成立。早期多是给一段二进制让你认格式，2023 年后更多是给一个用某格式通信的服务，让你造 CBOR 不确定编码、BSON 长度不一致、packed repeated 边界去打实现差异；此时本文 Step 6 比 Step 2 更关键。
- **验证**：先用 `xxd -l 32 target.bin` 数首字节，再让 `msgpack.unpackb` 与 `cbor2.loads` 各解一次，只有一边成功才说明格式判对；随后 `python -c "import google.protobuf; print(google.protobuf.__version__)"` 与 `protoc --version` 对齐版本，两者能跑通同一份数据才算环境可用。

## 攻击链与解题流程

### Step 1 定型

前提：拿到二进制附件或 HTTP body。

```bash
xxd -l 48 target.bin
file target.bin
python3 -c "d=open('target.bin','rb').read(); print(len(d), d[:4].hex(), d[-4:].hex())"
```

失败分支：前几字节是 `1f 8b`/`78 9c`/`42 5a` → 先解压（`gzip -d`/`zlib-flate`/`bzip2 -d`）再回 Step 1；`89 50 4e 47` 说明其实是图片，走隐写方向。

### Step 2 用库直接解（首选）

```bash
python3 - <<'EOF'
import msgpack, cbor2, json
d = open("target.bin", "rb").read()
for n, fn in (("msgpack", msgpack.unpackb), ("cbor", cbor2.loads)):
    try:
        print(n, json.dumps(fn(d), ensure_ascii=False, default=str)[:400])
    except Exception as e:
        print(n, "FAIL", type(e).__name__, e)
EOF
```

失败分支：两个库都报 `ExtraData`/trailing → 数据是"多条记录拼接"或前面有自定义头，改用 `msgpack.Unpacker(raw=False)` / `cbor2.CBORDecoder` 流式迭代，或先跳过 N 字节。

### Step 3 Protobuf 无 schema 还原

```bash
protoc --decode_raw < target.bin | head -40
protoc --decode=Msg msg.proto < target.bin     # 有 .proto 时
```

失败分支：`Failed to parse input` → 可能是 gRPC 帧（跳过前 5 字节再试），或 packed repeated 边界被误判，用脚本按 wire type 递归切。

### Step 4 BSON 遍历与字段定位

```bash
python3 - <<'EOF'
import struct
d = open("target.bson", "rb").read()
print("declared", struct.unpack_from("<i", d, 0)[0], "actual", len(d))
i, out = 4, []
while i < len(d) - 1:
    t = d[i]; i += 1
    j = d.index(b"\x00", i); key = d[i:j].decode(); i = j + 1
    if t == 0x02:
        n = struct.unpack_from("<i", d, i)[0]; out.append((key, d[i+4:i+3+n])); i += 4 + n
    elif t in (0x10, 0x12, 0x01):
        fmt, w = {0x10: ("<i", 4), 0x12: ("<q", 8), 0x01: ("<d", 8)}[t]
        out.append((key, struct.unpack_from(fmt, d, i)[0])); i += w
    else:
        out.append((key, f"<type {t:#x} unhandled>")); break
print(out)
EOF
```

失败分支：`declared != actual` → 长度字段被篡改，按实际长度遍历；遇到未处理类型就打印剩余偏移人工接续。

### Step 5 取出隐藏/畸形载荷

```bash
strings -n 4 target.bin | grep -Ei 'flag|ctf|key'
python3 -c "
import cbor2
d=open('target.bin','rb').read()
cbor2.loads(d, tag_hook=lambda t,v: print('TAG',t.type,repr(v)[:80]) or v)"
```

失败分支：`strings` 全空 → 载荷在 CBOR tag 2/3 的 bignum、MsgPack ext type、或 Protobuf 未知字段，按位宽手工抽。

### Step 6 构造畸形数据反打

```bash
python3 - <<'EOF'
import msgpack, cbor2
print(msgpack.packb({"role": "guest"}).replace(b"guest", b"admin"))
print(cbor2.dumps({"role": "admin"}).hex())
EOF
```

失败分支：服务端校验签名/长度 → 改长度会 MAC 失败，需同时重算；MsgPack 改串长时 fixstr 低 5 位也要同步改。

## 常见变体与绕过

- **MsgPack 与 CBOR 混合**：两者前几字节高度相似，`0xff`（CBOR break）、`0xf6`（CBOR null）在 MsgPack 里是非法/保留字节，可作判别器。
- **double-serialization**：JSON 字符串里又套一层 MsgPack base64，常见于 Web 会话 cookie。
- **gRPC over HTTP/2**：5 字节前缀（压缩标志 + 4 字节大端长度）后才是 PB 体，直接 `--decode_raw` 会失败。
- **BSON 长度字段篡改**：长度比实际短会导致"只解析到前半段"，flag 藏在被忽略的尾部。
- **Protobuf packed repeated**：wire type 2 的数值数组，需按元素宽度反复切，误当 string 会解出乱码。
- **Avro codec=deflate**：block 数据是裸 deflate（`zlib.decompressobj(-15)`），直接 `zlib.decompress` 会报错。
- **自描述 CBOR**：`d9 d9 f7` 前缀的 tag 55799 只是标识，不影响内容解析。

## 工具与脚本模板

```bash
#!/bin/bash
# 一键：检测格式 → 逐库尝试解码
set -e
f=${1:-target.bin}
xxd -l 48 "$f"
python3 - "$f" <<'EOF'
import sys, json
d = open(sys.argv[1], "rb").read()
def show(n, v): print(n, json.dumps(v, ensure_ascii=False, default=str)[:400])
for n, mod in (("msgpack", "msgpack"), ("cbor2", "cbor2"), ("bson", "bson")):
    try:
        m = __import__(mod)
        show(n, m.loads(d))
    except Exception as e:
        print(n, "FAIL", type(e).__name__)
EOF
protoc --decode_raw < "$f" 2>/dev/null | head -20 || true
```

```python
#!/usr/bin/env python3
# 通用 varint 与 Protobuf 字段扫描（无 schema 时用）
import sys

def varint(buf, i):
    shift, out = 0, 0
    while True:
        b = buf[i]; i += 1
        out |= (b & 0x7F) << shift
        if not b & 0x80:
            return out, i
        shift += 7

def walk(buf, i=0, end=None):
    end = len(buf) if end is None else end
    while i < end:
        key, i = varint(buf, i)
        fnum, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(buf, i); print(f"#{fnum} varint {v}")
        elif wt == 1:
            print(f"#{fnum} fixed64 {buf[i:i+8][::-1].hex()}"); i += 8
        elif wt == 5:
            print(f"#{fnum} fixed32 {buf[i:i+4][::-1].hex()}"); i += 4
        elif wt == 2:
            n, i = varint(buf, i); body = buf[i:i + n]; i += n
            txt = body.decode("utf-8", "replace")
            print(f"#{fnum} str {txt!r}" if txt.isprintable() and n < 200 else f"#{fnum} bytes[{n}]")
            if not (txt.isprintable() and n < 200):
                walk(body)          # 非文本则当嵌套 message 递归
        else:
            print(f"#{fnum} wire_type {wt} 不支持"); break

walk(open(sys.argv[1], "rb").read())
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| MsgPack 解出 `ExtraData` | 多记录拼接或前置自定义头 | 用 `msgpack.Unpacker(raw=False)` 流式读，计数应为 1 |
| 中文与 emoji 乱码 | 把 CBOR text 当 byte string 解 | 看首字节高 3 位是 3 还是 2，text 必须 UTF-8 解码 |
| CBOR 解到一半报错 | 不定长未遇 `0xff` 或 tag 未 hook | 打印 `tag_hook`，检查 `0x9f/0xbf/0x5f/0x7f` |
| BSON 少解最后几个字段 | `total_len` 被篡改偏小 | 比对 `struct.unpack_from("<i", d, 0)` 与 `len(d)` |
| Protobuf 后面全乱码 | 负数 varint 被当 1 字节长度 | 确认是否 10 字节符号扩展，或改用 `sint` 视角 |
| Avro 读取出错 | codec 是 deflate/snappy | `fastavro.reader` 自动处理，手写需 `-15` 裸 deflate |
| 改包后服务端拒绝 | 长度/MAC 未同步 | 重算长度与签名，或改不校验的字段 |

确认假设：解出的字段名与题面业务一致 = 格式判对；`protoc --decode_raw` 的 tag 递增且连续 = 确是 Protobuf。

## 进阶方向

- CBOR 确定性编码（RFC 8949 §4.2）与多编码同语义导致的签名绕过。
- proto3 未知字段透传引起的字段注入。
- BSON decimal128 与时间戳精度陷阱。
- Avro schema evolution（读写 schema 不同时的字段重排）。
- 各语言库对畸形输入的行为差异（fuzz 对比 msgpack/CBOR）。

## 参考来源

- [MessagePack 官方规范与 type 表](https://msgpack.org/)（访问于 2026-12-04）
- [msgpack/spec.md（GitHub）](https://github.com/msgpack/msgpack/blob/master/spec.md)（访问于 2026-12-04）
- [RFC 8949: Concise Binary Object Representation (CBOR)](https://www.rfc-editor.org/rfc/rfc8949.txt)（访问于 2026-12-04）
- [cbor.io（CBOR 规范与实现索引）](https://cbor.io/)（访问于 2026-12-04）
- [BSON 官方规范](https://bsonspec.org/spec.html)（访问于 2026-12-04）
- [Protocol Buffers 编码文档](https://protobuf.dev/programming-guides/encoding/)（访问于 2026-12-04）
- [Apache Avro 规范](https://avro.apache.org/docs/1.11.1/specification/)（访问于 2026-12-04）
- [Wireshark Display Filter Reference: MQTT](https://www.wireshark.org/docs/dfref/m/mqtt.html)（访问于 2026-12-04）