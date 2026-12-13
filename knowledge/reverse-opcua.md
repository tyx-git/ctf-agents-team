---
title: "CTF Reverse - OPC UA 协议与二进制编码"
categories: ["reverse"]
topics:
  - "UA-TCP 消息头与 SecureChannel 建立"
  - "NodeId/Variant/ExtensionObject 二进制编码"
  - "Read/Write/Browse/Call 服务集与请求头"
  - "安全策略、证书与匿名/用户名令牌"
  - "会话、订阅与抓包工具链"
signals:
  - "TCP 4840 端口且首包以 48 45 4C（HEL）开头"
  - "消息头形如 OPN/ MSG/ CLO 加块类型 F/C/A 与 4 字节小端长度"
  - "载荷中出现 6F 70 63 2E 74 63 70 3A 2F 2F（opc.tcp://）"
  - "二进制里出现 0x01 00 BE 01（OpenSecureChannelRequest 类型 id）"
  - "Wireshark 显示 OPC UA 并列出 ServiceId/NodeId 字段"
  - "程序字符串含 open62541、asyncua、UA-.NETStandard 等实现名"
  - "配置中出现 SecurityPolicy Basic256Sha256 或 pki/trusted 目录"
load_when: "题目给出 OPC UA 服务端、工控抓包或 PLC 模拟器，需要判断二进制编码、匿名会话与变量读取路线时加载本文"
---

# CTF Reverse - OPC UA 协议与二进制编码

> **适用版本**：OPC UA 1.04/1.05 规范（Part 4 服务、Part 6 映射）；UA-TCP 与二进制编码自 1.00 起稳定；安全策略 Basic256Sha256 为 1.04 起的默认强策略，Basic128Rsa15/Basic256 已弃用；open62541 1.x、asyncua 1.x、UA-.NETStandard 1.5 为常见实现
> **最后更新**：2026-12-13
> **覆盖**：UA-TCP 分块与 SecureChannel、二进制编码类型、服务集与请求头、匿名/证书认证、会话订阅与抓包
> **参考**：OPC UA Part 4/Part 6、OPC UA Online Reference、open62541、opcua-asyncio、UA-.NETStandard、Wireshark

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

- TCP 4840 端口且首包前 3 字节为 ASCII `HEL`：OPC UA 二进制传输的握手，第 4 字节是块类型 `F`，5–8 字节是小端总长。
- 首包为 `ACK` 并且长度固定 28：服务端接受连接，后面紧跟 `OPN` 建立安全通道。
- 消息类型只可能是 `HEL`、`ACK`、`ERR`、`RHE`、`OPN`、`MSG`、`CLO`：出现其它三字节组合说明不是 UA-TCP 或已加密。
- 载荷里出现 `opc.tcp://` 字符串：HEL 的 endpointUrl，可直接拿到服务端声明的地址与端口。
- `OPN` 体里紧跟 4 字节安全通道 id，然后是 SecurityPolicy URI 字符串（如 `http://opcfoundation.org/UA/SecurityPolicy#None`）。
- 出现 `0x01 0x00 0xBE 0x01`：OpenSecureChannelRequest 的四字节 NodeId 编码（ns=0, i=446），是小端下的固定指纹。
- 出现 `0x01 0x00 0x77 0x02`：ReadRequest（i=631）的编码，说明已进入业务请求阶段。
- 明文 MSG 中能看到 UTF-8 的 BrowseName 或变量名：未加密的 None 策略，直接按 Part 6 解即可。
- 若 MSG 体呈高熵且长度规整：SignAndEncrypt 或 Sign 策略，需证书与密钥才能解。
- Wireshark 把流标为 OPC UA 且能展开 ServiceId：dissector 已识别，可对照字段偏移验证手写解析器。
- 二进制里出现 `open62541`、`asyncua`、`Opc.Ua` 字符串：实现已确定，默认配置路径与端口行为可直接查文档。
- 目录里出现 `pki/trusted`、`pki/rejected`、`*.der`：证书信任链，安全策略题的核心素材。

看到上述信号后的决策：

- 看到 `HEL`：先读 endpointUrl 与缓冲区大小，后者决定单块最大长度与分块策略。
- 看到 `SecurityPolicy#None`：直接按明文解，不用碰证书。
- 看到非 None 策略：先找客户端证书与私钥，再决定是解密还是降级攻击。
- 看到 `OPN` 但无后续 `MSG`：多半是证书不受信被拒，检查 `ERR` 消息或服务端日志。
- 看到多个 `MSG` 且块类型为 `C`：分块消息，必须按块拼接后再解，不能逐块解。
- 看到 `Bad_UserAccessDenied`：匿名被禁，改用户名令牌或证书认证。
- 看到 NodeId 编码字节不是 0x00：不能假设 namespace 为 0，按编码字节分支解。
- 看到 `RHE`（ReverseHello）：服务端反向连接客户端，方向与常规相反，抓包端口要反过来看。

按序补测清单（命中即止）：

1. `nc -v host 4840` 或 `tshark -r x.pcap -Y "opcua"` 确认协议与端口。
2. 用 UaExpert 或 asyncua 连一次，确认匿名是否可用与端点列表。
3. `GetEndpoints` 拿 SecurityPolicy 列表与 UserTokenPolicy，确定可用的认证方式。
4. Browse `Objects` 子树，导出 BrowseName 与 NodeId，找可疑变量名。
5. Read 目标变量，注意 DataValue 的编码掩码与时间戳字段。
6. 若 Read 被拒，试 Call 方法或订阅（订阅有时不受读权限限制）。
7. 若全加密，抓 `OPN` 的证书与策略 URI，评估降级或密钥提取。

## 核心知识点

### UA-TCP 消息头与分块

- 消息头 8 字节：类型(3，ASCII) + 块类型(1) + 总长(4，小端，含头)。
- 块类型：`F` 最终块、`C` 中间块、`A` 中止块；一条逻辑消息可由多个块组成，每块都有独立消息头。
- `HEL` 体：协议版本(4) + 接收缓冲大小(4) + 发送缓冲大小(4) + 最大消息大小(4) + 最大块数(4) + endpointUrl(字符串)。
- `ACK` 体与 HEL 相同但无 URL，长度固定 28 字节；服务端用它回填自己的缓冲区参数。
- `ERR` 体：错误码(4) + 原因(字符串)，连接被拒时先看这里。
- `OPN` 体：安全通道 id(4) + SecurityPolicy URI(字符串) + 发送方证书(字节串) + 接收方证书指纹(字节串) + 序列头(8) + 编码后的 OpenSecureChannelRequest。
- `MSG` 体：安全通道 id(4) + 序列头(8) + 编码后的服务请求/响应；安全模式下这一段整体被签名或加密。
- `CLO` 关闭通道，`RHE` 为反向连接（服务端主动连客户端），两者在 CTF 里少见但会打乱方向假设。
- 序列头是序列号(4) + 请求 id(4)，每个块都要有；分块时序列号递增而请求 id 不变。
- 缓冲区大小决定单块上限，超过就要分块；手写客户端时必须遵守，否则服务端直接断链。
- 4 字节长度是整块长度（含 8 字节头），不是载荷长度，这是偏移计算最常见的错误来源。

```python
# 依赖：仅标准库。切分 UA-TCP 块并打印类型
import struct

def chunks(stream):
    off = 0
    while off + 8 <= len(stream):
        mtype = stream[off:off + 3].decode("ascii", "replace")
        ctype = chr(stream[off + 3])
        size = struct.unpack_from("<I", stream, off + 4)[0]
        if size < 8 or off + size > len(stream):
            raise ValueError(f"bad chunk {mtype} size={size}")
        yield mtype, ctype, stream[off + 8:off + size]
        off += size

for t, c, body in chunks(open("ua.bin", "rb").read()):
    print(t, c, len(body), body[:32].hex())
```

### 二进制编码：NodeId 与常用类型

- NodeId 首字节是编码字节：0x00 两字节（ns=0，id 为 uint8）、0x01 四字节（ns 为 uint8，id 为 uint16）、0x02 数值（ns 为 uint16，id 为 uint32）、0x03 字符串、0x04 GUID、0x05 字节串。
- 0x00/0x01 是压缩形式，服务端回包常用；手写解析器若一律按 0x02 解会整体错位。
- ExpandedNodeId 在 NodeId 基础上加标志位：0x80 表示带 namespaceUri，0x40 表示带 serverIndex。
- QualifiedName：namespaceIndex(uint16) + name(字符串)；BrowseName 就是 QualifiedName。
- LocalizedText：编码掩码(1) + 可选 locale(字符串) + 可选 text(字符串)，掩码 0x01/0x02 分别对应两者。
- ExtensionObject：TypeId(NodeId) + 编码(1，0x00 无体/0x01 字节串/0x02 XML) + 体长度(int32) + 体。
- Variant：编码掩码(1)，低 6 位是内建类型 id，0x80 表示数组，0x40 表示带维度；数组先读长度(int32)再读元素。
- DataValue：编码掩码(1)，0x01 值、0x02 状态码、0x04 源时间戳、0x08 服务端时间戳、0x10/0x20 为 picoseconds。
- 字符串是 int32 长度（-1 表示 null）+ UTF-8 字节，长度不含结尾 0；字节串同样格式。
- DateTime 是 int64，单位 100ns，自 1601-01-01 起算；转 Unix 时间要减去 11644473600 秒。
- 内建类型 id：Boolean=1、SByte=2、Byte=3、Int16=4、UInt16=5、Int32=6、UInt32=7、Int64=8、UInt64=9、Float=10、Double=11、String=12、DateTime=13、Guid=14、ByteString=15、XmlElement=16、NodeId=17、ExpandedNodeId=18、StatusCode=19、QualifiedName=20、LocalizedText=21、ExtensionObject=22、DataValue=23、Variant=24、DiagnosticInfo=25。

```python
# 依赖：仅标准库。OPC UA 二进制读取器（含 NodeId 分支）
import struct

class UaReader:
    def __init__(self, buf, off=0):
        self.b, self.o = buf, off

    def u8(self): v = self.b[self.o]; self.o += 1; return v
    def u16(self): v = struct.unpack_from("<H", self.b, self.o)[0]; self.o += 2; return v
    def u32(self): v = struct.unpack_from("<I", self.b, self.o)[0]; self.o += 4; return v
    def i32(self): v = struct.unpack_from("<i", self.b, self.o)[0]; self.o += 4; return v

    def string(self):
        n = self.i32()
        if n < 0:
            return None
        s = self.b[self.o:self.o + n].decode("utf-8", "replace"); self.o += n
        return s

    def nodeid(self):
        enc = self.u8()
        if enc == 0x00: return (0, self.u8())
        if enc == 0x01: return (self.u8(), self.u16())
        if enc == 0x02: return (self.u16(), self.u32())
        if enc == 0x03: return (self.u16(), self.string())
        raise ValueError(f"unsupported nodeid encoding {enc:#x}")
```

### 服务集与请求/响应头

- 每个服务消息以 TypeId(NodeId) 开头，随后是 RequestHeader；响应以 TypeId + ResponseHeader 开头。
- RequestHeader：authenticationToken(NodeId) + timestamp(DateTime) + requestHandle(uint32) + returnDiagnostics(uint32) + auditEntryId(字符串) + timeoutHint(uint32) + additionalHeader(ExtensionObject)。
- ResponseHeader：timestamp + requestHandle + serviceResult(StatusCode) + serviceDiagnostics + stringTable(字符串数组) + additionalHeader。
- 常用服务 TypeId（ns=0）：GetEndpoints 428、OpenSecureChannel 446、CloseSecureChannel 452、CreateSession 461、ActivateSession 467、CloseSession 473、Browse 527、BrowseNext 533、TranslateBrowsePathsToNodeIds 554、Read 631、Write 673、Call 712、CreateMonitoredItems 751、DeleteMonitoredItems 781、CreateSubscription 787、Publish 826、DeleteSubscriptions 847。
- StatusCode 是高 16 位为分组、低 16 位为具体码的 uint32；Good 为 0x00000000，Bad_NodeIdUnknown 0x80340000，Bad_AttributeIdInvalid 0x80350000，Bad_UserAccessDenied 0x801F0000，Bad_SecurityChecksFailed 0x80130000，Bad_IdentityTokenInvalid 0x80200000，Bad_ServiceUnsupported 0x800B0000。
- 标准节点：RootFolder i=84、ObjectsFolder i=85、Server i=2253、Server_NamespaceArray i=2255、Server_Status i=2256、Server_Status_State i=2259。
- Read 请求：maxAge(double) + timestampsToReturn(枚举) + nodesToRead 数组（每项 NodeId + attributeId + indexRange + dataEncoding）。
- Write 请求：nodesToWrite 数组（NodeId + attributeId + indexRange + DataValue）。
- Call 请求：methodsToCall 数组（objectId + methodId + inputArguments 的 Variant 数组）。
- Browse 请求：view + requestedMaxReferencesPerNode + nodesToBrowse（NodeId + browseDirection + referenceTypeId + includeSubtypes + nodeClassMask + resultMask）。

| 阶段 | 消息类型 | 典型 TypeId | 关键字段 |
| --- | --- | --- | --- |
| 握手 | HEL/ACK | 无 | 缓冲区大小、endpointUrl |
| 建链 | OPN | 446 | 通道 id、策略 URI、证书 |
| 建会话 | MSG | 461 / 467 | 会话 id、用户令牌 |
| 浏览 | MSG | 527 | 起始 NodeId、方向 |
| 读值 | MSG | 631 | NodeId、attributeId=13 |
| 调用 | MSG | 712 | objectId、methodId、参数 |

### 安全策略、证书与认证

- SecurityPolicy URI 决定算法：`#None` 明文、`#Basic256Sha256`（RSA-SHA256 + AES-256-CBC）、`#Aes128_Sha256_RsaOaep`、`#Aes256_Sha256_RsaPss`；`#Basic128Rsa15`/`#Basic256` 已弃用但仍出现在老设备。
- SecurityMode 三档：None（不签名不加密）、Sign（签名）、SignAndEncrypt（签名加密）；与策略组合决定 OPN/MSG 体的处理方式。
- 证书链：客户端证书、服务端证书、信任列表（`pki/trusted/certs`）、吊销列表（`pki/trusted/crl`）、拒绝目录（`pki/rejected`）。
- 匿名认证：CreateSession 里 userIdentityToken 为 AnonymousIdentityToken，服务端可用配置关闭。
- 用户名令牌：UserNameIdentityToken（policyId + 用户名 + 密码），在非 None 策略下密码用服务端证书加密。
- X509 令牌：X509IdentityToken（policyId + 证书字节串），需要私钥签名证明持有。
- CreateSession 的 nonce 与服务端证书参与派生对称密钥；重放旧 OPN 会因 nonce 不同而失败。
- `GetEndpoints` 不需要会话，常被用作未认证探测；它返回的策略列表直接暴露可用认证方式。
- 安全失败一般回 `Bad_SecurityChecksFailed` 或直接断开，抓包上表现为 OPN 后无 MSG。

### 会话、订阅与 PubSub

- CreateSession 返回 sessionId(NodeId) + authenticationToken(NodeId) + revisedSessionTimeout(double)；后续请求都要带 authenticationToken。
- ActivateSession 才真正激活身份，之前只能做有限操作；不少实现要求先读 EndpointDescription 再激活。
- 会话超时（revisedSessionTimeout，常见 60s）内无请求会被服务端关闭，长任务要发 Publish 或 Read 保活。
- 订阅：CreateSubscription（publishingInterval、lifetimeCount、maxKeepAliveCount）→ CreateMonitoredItems（NodeId + attributeId + samplingInterval）→ Publish 拉取通知。
- Publish 是长轮询：客户端发 Publish，服务端有通知或 keep-alive 才回；抓包里能看到周期性的空响应。
- 订阅有时能绕过读权限限制（服务端只校验 MonitoredItem 创建权限），是 CTF 里常见的权限差。
- PubSub 是另一套：UDP 组播 + 自定义编码（UADP），不经过会话与 SecureChannel，抓包工具支持有限。
- 事件（Event）通过 MonitoredItem 的 selectFields 订阅，字段顺序由事件类型定义。

## 攻击链与解题流程

五步递进：先确认明文与端点，再建链建会话，然后浏览定位，最后读值或换路径。

### Step 1 协议与安全策略判定

**目的**：确认是 UA-TCP、拿到了 endpointUrl 与可用安全策略。

**命令**：

```bash
tshark -r ua.pcap -Y "opcua" -V | head -80
nc -v 10.0.0.5 4840
python3 - <<'PY'
import socket, struct
url = b"opc.tcp://10.0.0.5:4840"
body = struct.pack("<IIIII", 0, 65535, 65535, 0, 0) + struct.pack("<i", len(url)) + url
pkt = b"HELF" + struct.pack("<I", 8 + len(body)) + body
s = socket.create_connection(("10.0.0.5", 4840), 3)
s.sendall(pkt)
print(s.recv(256).hex())      # 期望回 ACK，读 endpointUrl 与缓冲区大小
PY
```

**失败分支**：连不上时确认端口是否被改成 4841/53530；`ERR` 回包时读错误码与原因；HEL 无响应但 TCP 通，可能服务端要求 TLS 终止或走 HTTPS 网关。

### Step 2 建立安全通道与会话

**目的**：拿到 authenticationToken，进入可发业务请求的状态。

**命令**：

```python
# 依赖 asyncua；默认走 SecurityPolicy#None + 匿名
import asyncio
from asyncua import Client

async def main():
    async with Client("opc.tcp://10.0.0.5:4840") as c:
        print(await c.get_root_node().read_browse_name())

asyncio.run(main())
```

**失败分支**：`Bad_SecurityChecksFailed` 时降级到 None 策略重试（若服务端允许）；`Bad_IdentityTokenInvalid` 时换用户名/证书；`Bad_Timeout` 时检查 endpointUrl 是否与证书 SAN 匹配。

### Step 3 浏览命名空间与节点

**目的**：把地址空间导出成可搜索的列表，定位可疑变量与方法。

**命令**：

```bash
python3 - <<'PY' > nodes.txt
import asyncio
from asyncua import Client

async def walk(node, depth=0):
    if depth > 4:
        return
    for ch in await node.get_children():
        print("  " * depth, await ch.read_browse_name(), ch.nodeid)
        await walk(ch, depth + 1)

async def main():
    async with Client("opc.tcp://10.0.0.5:4840") as c:
        await walk(c.get_objects_node())

asyncio.run(main())
PY
rg -i "flag|secret|admin|debug|key" nodes.txt
```

**失败分支**：Browse 被拒时改从 `Server_NamespaceArray`（i=2255）拿命名空间，再按已知 NodeId 猜；节点太多时按 nodeClass 过滤（Variable=2、Method=4）；仍不行就用 Read 暴力扫 i=1000–3000 的常见段。

### Step 4 读取或调用

**目的**：从变量拿到 flag，或调用方法触发它生成。

**命令**：

```bash
python3 - <<'PY'
import asyncio
from asyncua import Client

async def main():
    async with Client("opc.tcp://10.0.0.5:4840") as c:
        node = c.get_node("ns=2;i=1001")
        print((await node.read_data_value()).Value.Value)      # 读变量
        obj = c.get_node("ns=2;i=1000")
        print(await obj.call_method("ns=2;i=1002", "admin"))   # 调方法

asyncio.run(main())
PY
```

**失败分支**：`Bad_UserAccessDenied` 时先试订阅同一节点（权限差），再试 Write 触发；`Bad_NodeIdUnknown` 时核对命名空间索引与编码形式；读到空值时看 DataValue 掩码是否只带时间戳。

### Step 5 加密场景的取证与绕过

**目的**：在非 None 策略下拿到明文或等价效果。

**命令**：

```bash
openssl x509 -in client.der -inform DER -text -noout
python3 ua_derive.py --client client.der --server server.der --nonce nonce.bin
```

**失败分支**：无私钥时找实现里的调试开关（部分栈支持 `SecurityPolicy#None` 回退）；证书校验宽松时用自签证书替换；都不行则转去分析服务端二进制里的密钥加载逻辑。

## 常见变体与绕过

- **None 策略明文**：最常见；判据是 OPN 的 URI 含 `SecurityPolicy#None` 且 MSG 体可读。
- **Sign 不加密**：体可读但尾部有签名；判据是 MSG 体明文但长度比预期多出签名块。
- **SignAndEncrypt**：体高熵；判据是 OPN 后 MSG 无任何 UTF-8 片段。
- **用户名令牌**：需要 policyId 与加密后的密码；判据是 CreateSession 请求里出现 `UserNameIdentityToken` 结构。
- **证书认证**：X509 令牌 + 私钥签名；判据是 ActivateSession 里带证书字节串。
- **分块消息**：块类型 `C` 后跟 `F`；判据是同一请求 id 出现多个 MSG 块。
- **反向连接**：服务端发 `RHE` 连客户端；判据是 4840 端口方向相反。
- **会话超时**：60s 无请求被踢；判据是长任务中途回 `Bad_Timeout` 或断链。
- **订阅绕过读权限**：Read 被拒但 MonitoredItem 可建；判据是 CreateMonitoredItems 成功而 Read 返回 0x801F0000。
- **PubSub 旁路**：UADP over UDP，不经会话；判据是组播端口上出现非 UA-TCP 的二进制流。

## 工具与脚本模板

- `UaExpert`：图形化客户端，可浏览地址空间、读变量、看证书，调试首选。
- `asyncua`（opcua-asyncio）：纯 Python 客户端/服务端，脚本化最快。
- `open62541`：C 实现，自带 `ua_client` 示例与 XML 节点集加载。
- `UA-.NETStandard`：微软参考栈，`Opc.Ua.Client` 可脚本化。
- `Wireshark opcua`：解析 UA-TCP 与二进制服务，支持 `opcua.servicenodeid` 过滤。
- `tshark -Y "opcua"`：命令行导出字段，适合批量统计。
- `openssl x509/rsa`：查看/转换 DER 证书与私钥。
- `nc`/`socat`：手发 HEL 验证端口与响应。
- `Ghidra`：逆服务端二进制里的权限校验与密钥加载。
- `strings -n 6`：从二进制/抓包捞 endpointUrl、策略 URI、节点名。
- `python-OPCUA` 时代的 `opcua` 包：老脚本兼容用，新项目优先 asyncua。
- `UaModeler`/`UA-Nodeset`：节点集 XML，用于对照命名空间与 NodeId 定义。

```python
# 依赖：opcua-asyncio（pip install asyncua）。浏览 + 读值
import asyncio
from asyncua import Client

URL = "opc.tcp://127.0.0.1:4840"

async def main():
    async with Client(URL) as c:
        print("endpoints done, root:", await c.get_root_node().read_browse_name())
        objs = c.get_objects_node()
        for child in await objs.get_children():
            bn = await child.read_browse_name()
            print(bn.NamespaceIndex, bn.Name, child.nodeid)
        # 读变量：节点 id 形如 ns=2;i=1001
        node = c.get_node("ns=2;i=1001")
        print("value:", await node.read_value())
        print("datatype:", await node.read_data_type_as_variant_type())

asyncio.run(main())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析整体错位 | NodeId 编码字节非 0x00 却按两字节解 | 按 0x00/0x01/0x02/0x03 分支处理 |
| 消息长度对不上 | 把 4 字节长度当成载荷长度 | 长度含 8 字节头，按整块切分 |
| 分块消息解出半截 | 未拼接 `C` 块 | 按请求 id 聚合，块类型 `F` 才算完整 |
| 连接被拒无提示 | 证书不在 trusted | 把客户端证书放入服务端 trusted 目录 |
| 会话突然失效 | 超过 revisedSessionTimeout | 周期发 Read/Publish 保活 |
| 读变量返回空 | DataValue 掩码只含时间戳 | 检查掩码 0x01 位是否存在值 |
| 浏览不到子节点 | nodeClassMask 或方向参数错 | 用 BrowseDirection.Both 且掩码置 0 |
| 时间和证书校验失败 | 主机时间偏差大 | 校时后再建链，证书有效期敏感 |

- 验证：按块循环切分后偏移恰好等于流长度，才算 UA-TCP 解析正确。
- 验证：NodeId 解出的 ns 与 `Server_NamespaceArray` 索引对应，才算编码分支正确。
- 验证：GetEndpoints 返回的策略列表与 OPN 里实际使用的 URI 一致，才算安全策略判定正确。
- 验证：Read 返回的 DataValue 掩码与实际存在的字段一一对应，才算 Variant/DataValue 解析正确。
- 验证：订阅收到的值与 Read 到的值一致，才算会话与权限路径均正确。

## 进阶方向

- 实现完整的 OPN/MSG 加解密（Basic256Sha256 + Aes256_Sha256_RsaPss），验证 P-SHA256 派生与 nonce 复用防护。
- 逆服务端的权限模型，找出 Read 与 MonitoredItem 权限校验不一致的实现缺陷。
- 分析 PubSub/UADP 的编码与安全模式，补全非会话路径的抓包解析。
- 构造分块边界用例（恰好等于缓冲区、超一字节），观察不同实现的重组行为。
- 研究 ReverseHello 场景下的连接方向与证书校验差异。
- 对地址空间做语义聚类，从 BrowseName 自动发现隐藏变量与方法。
- 用 open62541 搭最小服务端，做跨实现（.NET/Java/Python）互通矩阵与差异记录。

## 参考来源

- OPC UA Online Reference：https://reference.opcfoundation.org/ （访问于 2026-12-13）
- OPC Foundation 统一架构规范下载：https://opcfoundation.org/developer-tools/specifications-unified-architecture/ （访问于 2026-12-13）
- opcua-asyncio（asyncua）：https://github.com/FreeOpcUa/opcua-asyncio （访问于 2026-12-13）
- open62541：https://github.com/open62541/open62541 （访问于 2026-12-13）
- OPC Foundation UA-.NETStandard：https://github.com/OPCFoundation/UA-.NETStandard （访问于 2026-12-13）
- Wireshark opcua 显示过滤器：https://www.wireshark.org/docs/dfref/o/opcua.html （访问于 2026-12-13）
- OPC Foundation 安全页面：https://opcfoundation.org/security/ （访问于 2026-12-13）
- OPC Foundation UA-Nodeset：https://github.com/OPCFoundation/UA-Nodeset （访问于 2026-12-13）
