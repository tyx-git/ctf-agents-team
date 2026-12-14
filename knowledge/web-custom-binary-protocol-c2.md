---
title: CTF Web - 自定义二进制协议回显
categories: ["web"]
topics: ["自定义二进制协议", "AES-GCM", "zlib 压缩", "C2 流量检测", "熵与长度相关"]
signals: ["请求体近似随机且 Content-Type 为 application/octet-stream", "请求前若干字节为固定魔数", "请求体熵值长期高于 7.9", "请求与响应大小呈强相关", "响应体为二进制且长度稳定", "同一客户端请求间隔高度规律", "TLS 内层出现非标准 ALPN 或自定义协议", "同一 nonce 或 IV 前缀重复出现"]
load_when: "遇到自定义二进制协议、加密回显信道、冰蝎/哥斯拉之外的 C2 形态或流量统计检测时读取"
---

# CTF Web - 自定义二进制协议回显
> **适用版本**：HTTP/1.1 与 HTTP/2；AES-GCM（RFC 5116）、HKDF（RFC 5869）、zlib（RFC 1950）、TLS 1.3（RFC 8446）；检测侧以 Zeek 5+/Wireshark 4.x 的字段能力为准。
> **最后更新**：2026-12-14
> **覆盖**：自定义帧格式、AEAD 与密钥派生、压缩与填充、请求-响应统计相关性，以及检测与取证口径。
> **参考**：RFC 5116、RFC 5869、RFC 1950、RFC 8446、NIST SP 800-38D、MITRE ATT&CK T1071/T1573（详见文末）。
> **边界**：与 `knowledge/web-webshell-traffic.md` 的分工：该文讲冰蝎/哥斯拉等成熟家族的识别与解密，本文讲自研二进制协议如何摆脱固定特征、以及还剩哪些统计相关性，不重复已知家族的密钥与流量格式。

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

自定义协议的目标是「没有固定字符串可匹配」，因此 Triage 要从结构、统计、时序三个层面找残留。

- 请求体开头 4–8 字节在多次请求中保持不变、后续字节随机 → 固定魔数 + 密文，典型自定义帧。
- 请求体熵值长期 >7.9（接近均匀分布）且长度是 16 的倍数 → 加密或压缩后的二进制，不是普通表单。
- 请求长度与响应长度呈强线性相关（Pearson >0.8）→ 回显型协议，响应携带与请求等量的数据。
- 响应 `Content-Type` 为 `application/octet-stream`、`application/x-protobuf` 或空，且响应体不可打印 → 二进制回显。
- 同一客户端的请求间隔标准差很小（如 5s ± 50ms）→ 心跳节律固定，自动化信道特征。
- TLS 握手出现非浏览器 ALPN（自定义字符串）或 JA4 与 UA 不匹配 → 内层自定义协议。
- 请求体长度集中在固定桶（512/1024/2048 字节）→ 填充到桶边界，掩盖真实长度。
- 同一路径的响应状态码恒为 200、响应长度方差极小 → 业务页面不会有这种稳定性，像协议回显。
- 同一路径的请求体长度集中在固定桶、响应长度方差极小 → 协议填充与回显的残留证据/检测点。
- 请求头 `Content-Type` 与实际字节不符（声明 JSON 但 body 是二进制）→ 规避内容检查的常见手法。
- 多次请求中 nonce/IV 前缀重复 → 加密实现缺陷，可被检测规则直接命中。

## 核心知识点

### 帧结构与魔数/长度字段

自定义协议的第一层是帧边界；没有边界就无法解析，也最容易留下签名。设计者要在「解析简单」与「特征明显」之间取舍。

- 常见布局：`magic(4) | version(1) | flags(1) | seq(2) | length(4) | nonce(12) | ciphertext(N) | tag(16)`；长度字段覆盖 nonce+ciphertext+tag 或仅 ciphertext，必须固定语义。
- 魔数：固定 4 字节最容易被 YARA/Suricata 规则命中；可改为每构建随机生成、随会话协商，或放在帧尾/头部字段的异或掩码里。
- 长度字段：大端/小端、是否包含头部、是否压缩后长度，都会影响解析；检测方常用「偏移固定、值约等于总长」来识别。
- 序列号：单调递增便于匹配请求响应，但会让流量呈现规律；随机化 seq 可降低相关性，代价是丢包重排复杂。
- 对齐与填充：把帧填充到固定桶可隐藏真实长度，但填充本身也形成「长度总是 2 的幂」的统计特征。
- 判据：对同一客户端采集 20 条请求，检查固定偏移的字节是否恒定、长度字段是否等于总长减去固定头长。

### AEAD 与密钥派生

加密层的选择决定「密文是否可区分于随机」。AES-GCM 是常见选择，但 nonce 管理与密钥派生常出错。

- AES-256-GCM：12 字节 nonce、16 字节 tag；同一密钥下 nonce 绝不能重复，否则可恢复明文并伪造 tag。
- 密钥派生：预共享 secret 经 HKDF-SHA256 派生 enc key 与 mac key；salt 可公开，info 绑定协议版本与用途，避免密钥复用。
- Nonce 构造：随机 12 字节最简单；计数器型 nonce 更省随机数但要求严格持久化，重启回退会复用。
- AAD：把 magic、version、seq、length 作为附加认证数据，可防篡改；检测方看不到 AAD，但能通过「改长度后 tag 失败」推断。
- 错误处理：解密失败应返回统一错误，不能把 padding/tag 错误详情回显，否则形成 padding oracle。
- 判据：抓取同一会话的多个帧，检查 nonce 是否唯一、tag 是否随明文变化、长度字段是否被认证覆盖。

### 压缩、填充与熵

压缩和填充的目的是让密文更像随机、长度更均匀；它们同时制造了新的统计特征。

- 压缩前置：zlib deflate 后再加密，密文熵接近 8.0；压缩率与明文结构相关，长文本压缩率高、短命令压缩率低。
- 压缩后置：先加密再压缩几乎不可压缩，密文长度约等于明文长度 + 开销，暴露真实长度。
- 填充策略：PKCS#7 只补到块边界；自定义填充可补到 512/1024 桶，但「长度总是桶大小」本身就是特征。
- 随机填充：在帧尾附加随机字节并用长度字段区分，可让长度分布更平滑；代价是带宽与解析复杂度。
- 压缩炸弹风险：服务端解压前必须限制解压后大小，否则自定义协议会引入 DoS 面；检测方也可用「压缩率异常」反推。
- 判据：统计 100 条请求的压缩率（密文长度/明文长度不可直接得，需已知明文测试向量），以及长度分布的峰度。

### 流量统计特征

去掉固定字符串后，剩下的可检测面是统计量：熵、长度相关、时序、字节分布、TLS 指纹。

- 熵：加密/压缩后的字节近似均匀，Shannon 熵接近 8.0；普通 JSON/表单通常 4–6。阈值 7.9 是常用经验值，需按样本校准。
- 长度相关：回显型协议中响应长度 ≈ 请求长度 + 固定开销，Pearson 相关系数显著；单向 beacon 则不明显。
- 时序：固定心跳、固定重试间隔、固定请求大小，三者组合足以把「像人」变成「像程序」。
- 字节分布：即使熵高，固定魔数、固定长度字段、固定 tag 位置仍会在某些偏移上形成低熵列；按偏移统计可定位帧头。
- TLS 指纹：JA3/JA4、ALPN、cipher 顺序、extension 顺序；自定义客户端常与浏览器基线不一致。
- 请求-响应字节相关：这是自定义协议最难消除的特征——只要服务端回显，请求与响应在长度和字节分布上就存在相关性。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 固定魔数帧 | 自定义协议通用 | 魔数在多次构建中复用 | 条件可用：签名检测仍有效，需随机化或掩码 |
| AES-GCM 回显 | RFC 5116 | nonce 唯一、密钥安全 | 当前可用：标准原语，检测看统计而非算法 |
| zlib 前置压缩 | RFC 1950 | 明文可压缩、解压限制到位 | 当前可用：熵接近 8，但压缩率仍可被统计 |
| 随机填充到固定桶 | 自定义 | 带宽允许、长度字段可区分 | 条件可用：桶边界本身是可检测特征 |
| Base64 包装 | 通用 | 需要穿过只允许文本的通道 | 条件可用：长度膨胀 33%，熵约 6，反而更显眼 |
| TLS 1.3 外层 | RFC 8446 | 客户端可控制握手参数 | 当前可用：外层加密，检测转向 JA3/JA4 与流量统计 |
| 固定心跳节律 | 自定义 | 长连接保活 | 条件可用：易被时序规则命中，需抖动 |
| 已知家族特征匹配 | 冰蝎/哥斯拉时代 | 使用公开家族默认配置 | 已失效为主：默认密钥/固定字段被广泛覆盖，自研协议才有意义 |

### 残留证据/检测点

- 帧头：固定偏移的 magic、version、length 字段；即使加密，这些字段通常明文，是最直接的残留证据/检测点。
- 密文：熵值、长度分布、nonce 唯一性、tag 位置；`tshark -e data.data` 导出后按字节偏移统计。
- HTTP 层：`Content-Type`、`Content-Length`、响应长度方差、状态码恒定性；与业务基线对比。
- TLS 层：JA3/JA4、ALPN、SNI、证书链；自定义客户端常出现非浏览器指纹。
- 时序：请求间隔、会话时长、重连频率；固定节律是强检测点。
- 主机侧：进程打开的文件描述符、定时器、内存中的密钥材料；CTF 中可通过 `/proc/<pid>/maps` 与 `strings` 辅助确认。

## 攻击链与解题流程

### Step 1 定义帧格式与测试向量

**目的**：先把帧布局、字节序、长度语义固定下来，用固定测试向量验证解析器，避免后续加密层掩盖结构错误。

**命令**：

```python
# frame_spec.py：打印一个不含密文的测试帧布局，验证长度字段语义
import struct

MAGIC = b"CTF0"
VERSION = 1
FLAGS = 0
SEQ = 7
payload = b"HELLO-FRAME"
frame = struct.pack(">4sBBHI", MAGIC, VERSION, FLAGS, SEQ, len(payload)) + payload
print("hex:", frame.hex())
print("total:", len(frame), "header:", struct.calcsize(">4sBBHI"))
```

```bash
# 十六进制核对：前 4 字节应为 magic，随后 version/flags/seq/length
python3 frame_spec.py | sed 's/hex: //' | xxd -r -p | xxd -g1
```

**失败分支**：若 `xxd` 显示的 length 与 payload 长度不符，先检查 `struct` 的字节序与字段对齐；若使用变长整数（varint），改用逐字节解析并写单测，不要直接进入加密步骤。

### Step 2 验证 AEAD 与密钥派生

**目的**：用固定密钥与固定 nonce 做一次加密/解密回环，确认 tag 校验、AAD 绑定与错误处理符合预期；这是协议正确性的最小验证。

**命令**：

```python
# aead_roundtrip.py：标准原语回环，仅用于验证，不包含任何命令执行
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

secret = b"test-only-pre-shared-secret"
salt = b"CTF0-salt"
info = b"frame-v1-enc"
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)
nonce = os.urandom(12)
aad = b"CTF0\x01\x00\x00\x07"
plaintext = b"HELLO-FRAME"
ct = AESGCM(key).encrypt(nonce, plaintext, aad)
print("nonce:", nonce.hex(), "ct+tag:", ct.hex())
print("roundtrip:", AESGCM(key).decrypt(nonce, ct, aad))
```

**失败分支**：若解密抛 `InvalidTag`，检查 AAD 是否与加密时完全一致、nonce 是否被复用、tag 是否被截断。若 HKDF 派生结果与对端不一致，检查 salt/info 是否一致、长度是否为 32 字节。

### Step 3 封装到 HTTP 并验证回显

**目的**：确认二进制帧能穿过 HTTP 层（Content-Type、长度、代理），并验证服务端按原样回显或按协议响应。

**命令**：

```bash
# 生成一个二进制帧文件，再用 curl 原样发送到本地测试端点
python3 - <<'PY'
import struct
payload = b"HELLO-FRAME"
open("/tmp/frame.bin", "wb").write(struct.pack(">4sBBHI", b"CTF0", 1, 0, 7, len(payload)) + payload)
PY
curl -sS -D /tmp/frame.headers -o /tmp/frame.resp \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @/tmp/frame.bin http://127.0.0.1:8080/echo
xxd -g1 /tmp/frame.resp | head -5
```

**失败分支**：若响应为空或 400，检查代理是否拒绝 `application/octet-stream`、是否要求 `Content-Length`、是否把 body 当表单解析。若响应被截断，检查 `Content-Length` 与实际字节数，以及服务端是否按帧长度读取。

### Step 4 测量统计特征

**目的**：量化熵、长度相关与固定偏移的字节分布，判断该协议在检测侧还剩多少可识别特征。

**命令**：

```python
# traffic_stats.py：读取 CSV（req_len,resp_len,req_hex），计算熵与相关系数
import csv
import math
import sys


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def pearson(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    return num / (dx * dy) if dx and dy else 0.0


rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
req = [bytes.fromhex(r["req_hex"]) for r in rows]
xs = [len(b) for b in req]
ys = [int(r["resp_len"]) for r in rows]
print("样本数:", len(rows))
print("平均请求熵:", round(sum(entropy(b) for b in req) / len(req), 3))
print("请求/响应长度相关:", round(pearson(xs, ys), 3))
print("固定首字节:", {b[0] for b in req if b})
```

```bash
# 从 pcap 导出请求体十六进制与响应长度（示例字段，按实际协议调整）
tshark -r c2.pcap -Y 'http.request' -T fields -e http.content_length -e data.data > /tmp/req.tsv
```

**失败分支**：若熵值低于 7.9，说明压缩/加密未覆盖全部字段，或存在明文头部；若相关系数低于 0.5，说明响应不是等量回显，需按单向 beacon 建模。若 `data.data` 为空，改用 `tcp.payload` 并按端口过滤。

### Step 5 复核检测面并收敛

**目的**：把协议特征映射到检测规则（YARA/Suricata/Zeek），确认哪些特征必须消除、哪些可以接受，形成取舍记录。

**命令**：

```bash
# 用 Suricata 规则语法检查「固定魔数 + 长度字段」会被怎样命中（仅本地规则文件）
cat > /tmp/c2.rules <<'EOF'
alert http any any -> any any (msg:"CTF custom frame magic"; \
  content:"|43 54 46 30|"; depth:4; sid:1000001; rev:1;)
EOF
suricata -T -S /tmp/c2.rules -c /etc/suricata/suricata.yaml 2>&1 | tail -5
```

**失败分支**：若规则测试环境不可用，改用 `yara` 对导出的帧文件做本地匹配；若魔数已随机化但仍被命中，说明长度字段或 TLS 指纹仍在提供关联，需要继续收敛。若所有规则都不命中，仍要保留「请求-响应长度相关」作为统计检测点，不能宣称完全不可检测。

## 常见变体与绕过

1. **魔数放帧尾**：把 magic 放在最后一帧或 tag 前，检测方按偏移 0 匹配会失效；条件是解析器从尾部读取。
2. **长度字段变长编码**：用 varint 或异或掩码表示长度，避免固定 4 字节大端特征；差异是解析复杂度上升。
3. **AES-CBC + HMAC**：老式组合，密文长度按块对齐，tag 单独计算；检测方仍可按块大小与 MAC 位置识别。
4. **先加密后压缩**：几乎不可压缩，长度暴露真实明文；与「先压缩后加密」的统计特征相反。
5. **Base64 文本包装**：把二进制塞进 JSON 字段，熵降到约 6、长度膨胀 33%；适合穿过只允许文本的 WAF，但更像编码数据。
6. **multipart 文件段**：把帧放进 `multipart/form-data` 的文件内容，利用上传接口；差异是边界字符串与文件名成为新特征。
7. **WebSocket 二进制帧**：升级后直接用 binary opcode 传输，绕过 HTTP body 检查；条件是 WAF 不解析 WS 帧。
8. **gRPC/Protobuf**：用标准 protobuf 编码与 HTTP/2，流量看起来像正常微服务；差异是 `content-type: application/grpc` 与 HTTP/2 指纹。
9. **TLS 内层自定义 ALPN**：在 TLS 之上再跑自定义协议，HTTP 只是载体；检测转向 JA3/JA4 与 ALPN。
10. **随机填充桶**：帧填充到 512/1024 字节，隐藏真实长度；代价是「长度总是桶大小」的新特征。
11. **Nonce 计数器型**：用单调计数器代替随机 nonce，减少随机数依赖；风险是重启回退导致复用。
12. **请求头伪装**：`Content-Type: application/json` 但 body 为二进制，或使用 `X-Request-Id` 递增伪装业务；差异是头体不一致。

## 工具与脚本模板

| 工具/模板 | 用途 | 关键参数或注意点 |
| --- | --- | --- |
| Python `cryptography` | AES-GCM/HKDF 验证 | 只做测试向量，不保存真实密钥 |
| `struct` | 帧打包/解析 | 明确字节序 `>`/`<`，避免平台差异 |
| `xxd` | 十六进制核对 | `-g1` 逐字节查看 magic/length |
| `tshark` | 导出 body/长度 | `-e data.data`、`-e http.content_length` |
| Wireshark | 二进制流跟踪 | Follow TCP Stream 切 Raw |
| Zeek | 连接级统计 | `conn.log` 的 `orig_bytes`/`resp_bytes` |
| `ent` | 熵计算 | 对导出文件计算 Shannon 熵 |
| CyberChef | 快速解码/解压 | 本地离线使用，避免样本外传 |
| YARA | 魔数/结构匹配 | 按偏移与长度写规则 |
| Suricata | 流量规则验证 | `-T` 只做配置测试 |
| JA3/JA4 工具 | TLS 指纹 | 与浏览器基线对比 |
| `jq` | 统计结果整理 | 聚合多会话的熵与长度 |

下面是一个只读脚本：解析十六进制帧，校验 magic/length 并计算载荷熵，不发起网络请求。

```python
#!/usr/bin/env python3
# frame_audit.py —— 只读审计自定义帧结构
# 用法: python3 frame_audit.py 43544630 01 00 0007 48454c4c4f2d4652414d45
import math
import sys


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def main(hexstr: str) -> None:
    raw = bytes.fromhex(hexstr.replace(" ", ""))
    if len(raw) < 12:
        raise SystemExit("帧长度不足 12 字节")
    magic = raw[:4]
    version, flags = raw[4], raw[5]
    seq = int.from_bytes(raw[6:8], "big")
    declared = int.from_bytes(raw[8:12], "big")
    payload = raw[12:]
    print(f"magic={magic!r} version={version} flags={flags} seq={seq}")
    print(f"declared_len={declared} actual_payload={len(payload)} match={declared == len(payload)}")
    print(f"payload_entropy={entropy(payload):.3f} bits/byte")
    if declared != len(payload):
        print("警告: 长度字段与实际载荷不一致，可能存在填充或截断")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python3 frame_audit.py <hex>")
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 把熵高当加密 | 压缩后的明文熵也接近 8 | 结合压缩率、长度相关与固定偏移综合判断 |
| 忽略 nonce 复用 | 随机数质量差或重启回退 | 记录 nonce 集合，检查是否唯一 |
| 长度字段语义不一致 | 解析器读到的长度与发送端不同 | 用固定测试向量核对头部长度与总长 |
| 只测单帧 | 多帧会话下序列号/心跳暴露规律 | 采集至少 20 帧做统计 |
| 忽略 TLS 指纹 | 应用层再随机，JA3/JA4 仍与浏览器不同 | 同时评估传输层指纹 |
| 把 Base64 当加密 | Base64 只是编码，熵约 6 | 需要机密性时用 AEAD，不要用编码代替 |
| 压缩炸弹 | 解压后内存暴涨 | 解压前限制输出大小与帧长度 |
| 错误回显过细 | tag/padding 错误信息泄露 | 统一错误码，不返回解密细节 |

验证顺序：先验证帧结构（magic/length/tag 位置），再验证加密回环（nonce/AAD/tag），最后验证统计特征（熵、长度相关、时序）。三项都通过，才能说明协议「结构正确且特征可控」；只通过结构验证时，不应把它当作可用的隐蔽信道。

## 进阶方向

1. **流量伪装**：把二进制帧嵌入 WebSocket、gRPC 或 HTTP/2 DATA，研究各层 WAF 的解析深度与盲区。
2. **统计对抗**：通过填充、分片、随机延迟降低长度相关与时序规律，量化每种手段的带宽代价。
3. **密钥工程**：HKDF 的分层派生、密钥轮换与 nonce 持久化，避免复用与重启回退。
4. **检测工程**：用 Zeek 脚本提取「固定偏移字节 + 长度相关」特征，评估误报率与逃逸率。
5. **TLS 指纹**：JA3/JA4 与 ALPN 的自定义组合，研究云 WAF 在传输层的识别权重。
6. **协议逆向**：从 pcap 自动推断帧边界、长度字段与 tag 位置，形成通用的二进制协议解析器。

## 参考来源

- [RFC 5116 An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116.html)（访问于 2026-12-14）
- [RFC 5869 HKDF HMAC-based Extract-and-Expand Key Derivation Function](https://www.rfc-editor.org/rfc/rfc5869.html)（访问于 2026-12-14）
- [RFC 1950 ZLIB Compressed Data Format Specification](https://www.rfc-editor.org/rfc/rfc1950.html)（访问于 2026-12-14）
- [RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)（访问于 2026-12-14）
- [NIST SP 800-38D Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)（访问于 2026-12-14）
- [MITRE ATT&CK T1071 Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)（访问于 2026-12-14）
- [MITRE ATT&CK T1573 Encrypted Channel](https://attack.mitre.org/techniques/T1573/)（访问于 2026-12-14）
- [Salesforce JA3 项目](https://github.com/salesforce/ja3)（访问于 2026-12-14）
- [Zeek 官方文档](https://docs.zeek.org/en/master/)（访问于 2026-12-14）
