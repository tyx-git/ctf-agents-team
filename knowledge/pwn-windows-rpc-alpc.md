---
title: Windows RPC 与 ALPC 攻击面
categories: ["pwn"]
topics:
  - RPC 运行时与 ncacn_np/ncacn_ip_tcp
  - MIDL/NDR 编组与 stub 逆向
  - 接口枚举与 RpcView/rpcdump
  - ALPC 端口与消息结构
  - 命名管道与 impersonation
  - PetitPotam 与 PrintNightmare 机制
  - Impacket/NtObjectManager 工具链
signals:
  - 目标为 Windows 服务，导入 RPCRT4.dll 或 NdrClientCall
  - 出现接口 UUID、ncacn_np、\\pipe\\ 路径
  - 题目给 .exe/.dll 要求打服务端，或给客户端要求伪造服务端
  - 附件含 midl 生成的 _c.c/_s.c 或 IDL 片段
load_when: 遇到 Windows RPC/ALPC 题（接口逆向、NDR 畸形包、命名管道提权或域内认证强制）时加载，用于决定枚举与构造路径。
---

# Windows RPC 与 ALPC 攻击面

> **适用版本**: Windows 10/11、Server 2016–2025；RPC 运行时 rpcrt4.dll、ALPC（NtAlpc* 系统调用）
> **最后更新**: 2026-12-03
> **覆盖**: DCE/RPC 绑定与传输序列、MIDL/NDR 编组与类型歧义、接口枚举、ALPC 端口与消息结构、命名管道与 impersonation、PetitPotam/PrintNightmare 机制、Impacket 与 NtObjectManager、服务端与客户端双向利用
> **参考**: 见文末「参考来源」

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

- PE 导入 `RPCRT4.dll`/`rpcrt4` 且字符串出现 `ncacn_np`、`\pipe\`、`ncalrpc`：RPC 服务端或客户端。
- 二进制里有 16 字节 UUID 常量 + 两个 `uint16` 版本号：接口标识，配 `RpcServerRegisterIf2/3` 或 `RpcStringBindingCompose`。
- 出现 `midl_user_allocate`、`NdrClientCall3`、`NdrServerCall2` 或 `*_v1_0_c.c` 文件名残留：MIDL 生成代码，可倒推 IDL。
- 服务以 SYSTEM 运行且调用 `RpcImpersonateClient`：客户端身份可被借用，配合文件/注册表操作提权。
- 题目只给客户端二进制 + 让你当服务端：需要实现 stub server，用畸形响应打客户端解析。

### 5 分钟检查清单

```bash
file ./svc.exe && strings -a ./svc.exe | grep -iE "ncacn_|\\\\pipe\\\\|ncalrpc" | head
python3 - <<'EOF'
import re;d=open('svc.exe','rb').read()
for m in re.finditer(rb'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', d):
    print(m.group().decode())
EOF
python3 -c "import impacket; print(impacket.__file__)"   # 确认工具链可用
impacket-rpcdump @10.0.0.5 -port 445 | head -n 40        # 远程枚举（需目标开放）
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| UUID + `\pipe\svc` 字符串 | 服务端用 ncacn_np 绑定 | 查 EPM 或直接连该管道发 bind |
| 导入 `NdrClientCall3` 且无 `RpcServerRegisterIf` | 这是客户端 | 当服务端，构造 `[out]` 畸形响应 |
| 服务端调用 `RpcImpersonateClient` 后 `CreateFile` | 借用客户端身份做文件操作 | 用低权限句柄打路径穿越/符号链接 |
| 目录里有 `midl_user_allocate` 与 `[size_is]` | NDR 数组长度由报文决定 | 伪造 `size_is` 触发堆溢出 |
| 目标开放 135 且可 RPC over SMB | EPM 可用 | 枚举接口→拿动态端口/管道名 |

## 核心知识点

### 1. RPC 运行时与传输序列

- 传输前缀：`ncacn_np`（SMB 管道 `\pipe\<name>`）、`ncacn_ip_tcp`（135 查动态端口）、`ncacn_http`、`ncalrpc`（本机 ALPC）；绑定串如 `ncacn_np:target[\pipe\svc]`。
- PDU 序列：`bind`（UUID+版本、transfer syntax、auth）→ `bind_ack`（协商 `max_xmit_frag`）→ `request`/`response`，认证时插 `auth3`。
- transfer syntax：NDR32 `8a885d04-1ceb-11c9-9fe8-08002b104860`，NDR64 `71710533-beba-4937-8319-b5dbef9ccc36`（8 字节对齐）；服务端两种都收时会混用出错位（需实测）。
- 认证：`auth_type` 常见 `WINNT=10`、`GSS_NEGOTIATE=9`；`auth_level` 从 `NONE(1)` 到 `PKT_PRIVACY(6)`；只要 `NONE` 时可直接构造裸包。
- EPM（135）接口 `e1af8308-5d1f-11c9-91a4-08002b14a0fa`，`ept_map` 查 UUID 对应端口或管道名。

### 2. MIDL/NDR 编组与 stub 逆向

- IDL 关键属性：`[uuid(...), version(1.0), pointer_default(unique)]`；方法参数上的 `[in]/[out]/[in,out]`、`[size_is(n)]`、`[length_is(n)]`、`[string]`、`[ref]` 决定报文结构。
- 数组编组 = `max_count` + 偏移 + `actual_count` + 数据；服务端按 `max_count` 分配却按 `actual_count` 拷贝（或反之）即经典 NDR 堆溢出/信息泄露。
- 对齐：`hyper`/`double` 8 字节，`long` 4 字节，`short` 2 字节；conformant 字段在前时偏移易错，交给 Impacket `NDRSTRUCT`。
- 字符串：`[string]` 带 `max_count` 与 NUL 结尾；`[unique]` 指针带 referent ID（0=NULL），伪造 referent 可让服务端解引用攻击者控制的偏移。
- 逆向入口：客户端看 `NdrClientCall3(handle, opnum, ...)` 的 opnum 与栈布局；服务端看 `NdrServerCall2` 分发表与 `RpcServerRegisterIf` 的 `MIDL_SERVER_INFO`。

### 3. 接口枚举与工具

- `RpcView`：枚举进程内接口、反编译 IDL，直接给 UUID/版本/opnum 与参数类型。
- `impacket-rpcdump`：远程枚举 EPM 注册的接口与绑定串，网络可达时定位管道名/端口。
- `NtObjectManager`：枚举 ALPC 端口/服务与 RPC 端点，命令名以 `Get-Command -Module NtObjectManager` 为准（需实测）。
- 静态侧：搜 `RpcServerRegisterIf` 调用点附近的 UUID 与 `RPC_DISPATCH_TABLE`；`MIDL_SERVER_INFO.DispatchTable` 即 opnum→函数映射。

### 4. ALPC 端口与消息结构

ALPC 是内核本地 IPC 设施，`ncalrpc` 与 `ncacn_np` 最终都落到它上面。报文头（`ntapi` 公开定义）：

```c
typedef struct _PORT_MESSAGE {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    union { CLIENT_ID ClientId; double DoNotUseThisField; };
    ULONG MessageId;
    union { ULONG_PTR ClientViewSize; ULONG CallbackId; };
} PORT_MESSAGE;

typedef struct _ALPC_MESSAGE {
    PORT_MESSAGE PortMessage;             // 0x00，0x18/0x20 字节
    ALPC_MESSAGE_ATTRIBUTES MessageAttributes;  // AllocatedAttributes/ValidAttributes + 变长项
    /* 数据紧随其后 */
} ALPC_MESSAGE;
```

- 关键系统调用：`NtAlpcCreatePort`、`NtAlpcConnectPort`、`NtAlpcSendWaitReceivePort`、`NtAlpcAcceptConnectPort`、`NtAlpcCreatePortSection`、`NtAlpcOpenSenderProcess`。
- `MessageAttributes` 可带安全上下文（impersonation）、`DataView`（共享段）、`SecurityContext`；`ValidAttributes` 置位却不给合法长度是客户端侧常见崩溃点。
- `u2.s2.Type` 区分 `LPC_REQUEST`/`LPC_REPLY`/`LPC_DATAGRAM`/`LPC_PORT_CLOSED`；`u1.TotalLength` 与实际长度不符且服务端不校验时会被用作 `memcpy` 长度。
- 端口分连接端口（`ALPC_CONNECTION`）与通信端口；连接请求在 `PORT_MESSAGE` 后可跟 `ALPC_PORT_ATTRIBUTES`，其中 `MaxMessageLength` 决定可发多大。

### 5. 命名管道与 impersonation

- 服务端 `CreateNamedPipe` 的 `SECURITY_ATTRIBUTES` 决定谁能连；默认放行 `Everyone` 是提权链第一步。
- `ImpersonateNamedPipeClient`/`RpcImpersonateClient` 把线程切到客户端身份；若随后按该身份写文件/注册表且路径可控，即“命名管道符号链接”式任意写。
- 反向：客户端用 `RpcServerUseProtseqEp` 抢占管道名（pipe squatting），诱高权限客户端连到攻击者服务端并窃取 NTLM 认证。
- 认证强制（coerce）：`PetitPotam` 用 MS-EFSRPC `EfsRpcOpenFileRaw`（`lsarpc` 上的 `c681d488-d850-11d0-8c52-00c04fd90f7e`）让目标回连攻击者做 SMB 认证，再中继到 ADCS。`PrintNightmare`（CVE-2021-1675/34527）则向 spooler 的 `RpcAddPrinterDriverEx` 提交指向 UNC 的 `DRIVER_CONTAINER`，由 SYSTEM 加载远程 DLL。

### 6. 攻击类型判定表

| 场景 | 前提 | 典型结果 |
|---|---|---|
| 服务端 NDR 解析缺陷 | 能发任意 RPC 包 | 堆溢出/越界读，RCE 或信息泄露 |
| 客户端解析缺陷 | 能当服务端回包 | 客户端崩溃/可控写，常用于打管理员工具 |
| impersonation 误用 | 服务端以 SYSTEM 且按客户端身份写文件 | 任意文件写 → 提权 |
| 认证强制 + 中继 | 域内目标可出站 SMB | 拿到高权限票据/ADCS 证书 |
| ALPC 消息长度未校验 | 本机可达端口 | 内核或服务进程内存破坏 |

## 攻击链与解题流程

### Step 1：判定题型（服务端还是客户端）

```bash
file ./target.exe
strings -a ./target.exe | grep -iE "RpcServerRegisterIf|NdrClientCall|midl_user_allocate|\\\\pipe\\\\"
```

前提：有二进制。失败分支：只有 pcap 按 PDU 序列判方向；只有 IP 先跑 `impacket-rpcdump`。

### Step 2：提取接口标识与 opnum

```bash
python3 - <<'EOF'
import re, struct, uuid
d = open('target.exe','rb').read()
for m in re.finditer(rb'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', d):
    print(uuid.UUID(m.group().decode()))
EOF
```

前提：UUID 以 ASCII 或 16 字节小端存储；失败分支：搜 `RpcServerRegisterIf` 的 xref，从 `RPC_SERVER_INTERFACE` 取原始 UUID（前 3 段小端）。

### Step 3：建立客户端连接

```python
from impacket.dcerpc.v5 import transport
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_NONE
rpctransport = transport.SMBTransport('10.0.0.5', 445, r'\svc',
                                      '', '', '', '', doKerberos=False)
dce = rpctransport.get_dce_rpc()
dce.set_auth_level(RPC_C_AUTHN_LEVEL_NONE)
dce.connect(); dce.bind(<uuid_string>)
```

前提：管道名与 UUID 已知。失败分支：`bind` 报 `nca_s_proto_error`/`abstract_syntax_not_supported` 说明版本或 transfer syntax 不对，改 `(major, minor)` 或强制 NDR64。

### Step 4：构造畸形请求

- 长度类：`[size_is]` 的 `max_count` 报大、数据给少 → 按大长度拷贝读越界；报小给多 → 堆溢出。
- 指针类：`[unique]` referent 非 0 但数据缺失，触发解引用空/野指针。
- 类型混淆：同一 opnum 在 NDR32/NDR64 下宽度不同，混用可让服务端按 8 字节读 4 字节字段。

```python
class Req(NDRCALL):
    opnum = 3
    structure = (('path', NDRUniConformantArray),)
# 手工把 max_count 改大、actual_count 改小（需实测字段名）
```

前提：已能 bind 且 opnum 有效。失败分支：`rpc_s_access_denied` 说明要认证，改用 `RPC_C_AUTHN_WINNT` + 凭据；`nca_s_fault_ndr` 说明编组已不合法，先回退到合法包再逐字段改。

### Step 5：服务端侧（当客户端）实现

- 用 `RpcServerUseProtseqEp`/`RpcServerRegisterIf` 自建服务端，或 Linux 侧用 Impacket `DCERPCServer` 骨架回自定义 PDU。
- 打客户端 `[out]` 解析：返回超长 `max_count` + 少量数据，看它是否按长度拷贝；失败分支是客户端校验 `max_xmit_frag`，需在 `bind_ack` 里调大。

### Step 6：提权/横向落地

- impersonation：连高权限服务 → 触发 `RpcImpersonateClient` 后按你的身份写文件 → 用 junction 重定向到 `System32`。
- 认证强制：`PetitPotam` 让 DC 向你 responder 认证 → 中继 ADCS（ESC8）→ 证书 → `PKINIT` 换 TGT。
- 验证：`whoami /priv`、`klist`、`impacket-secretsdump`。

## 常见变体与绕过

- **版本爆破**：`(1.0)` 失败试 `(0.0)`/`(2.0)`，旧版本校验常更弱。
- **NDR64 混用**：客户端发 NDR64、服务端按 NDR32 解，字段错位（需实测）。
- **认证降级**：服务端支持 `PKT_PRIVACY` 却接受 `NONE` 时，裸包绕过签名。
- **管道抢占**：占住可写管道名，等 SYSTEM 客户端连上后 `ImpersonateNamedPipeClient` 拿 token。
- **打印驱动**：`AddPrinterDriver` 指向本地可写目录里的 DLL，复制+加载（需目录可写）。

## 工具与脚本模板

### Impacket 自定义接口骨架

```python
from impacket.dcerpc.v5.ndr import NDRCALL
from impacket.dcerpc.v5.dtypes import ULONG, LPWSTR
from impacket.dcerpc.v5 import transport
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_NONE

class ReqOpen(NDRCALL):
    opnum = 0
    structure = (('FileName', LPWSTR), ('Flags', ULONG))

dce = transport.SMBTransport('10.0.0.5', 445, r'\svc', '', '', '', '').get_dce_rpc()
dce.set_auth_level(RPC_C_AUTHN_LEVEL_NONE)
dce.connect(); dce.bind('c681d488-d850-11d0-8c52-00c04fd90f7e', (1, 0))
print(dce.request(ReqOpen(), checkError=False)['Status'])
```

说明：`opnum`/参数名/UUID 版本取自目标二进制；失败用 `checkError=False` 看原始错误码。

### 远程枚举

```bash
impacket-rpcdump @10.0.0.5 | grep -iE "pipe|ncacn" | head -n 30
impacket-rpcdump @10.0.0.5 -uuid c681d488-d850-11d0-8c52-00c04fd90f7e
```

抓包对照：`tcpdump -i eth0 -w rpc.pcap 'tcp port 445'`，用 Wireshark 看 opnum 与 NDR 树。

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 把 UUID 当 ASCII 直接发 | bind 返回 `abstract_syntax_not_supported` | 用 16 字节原始 GUID 序（前三段小端） |
| 版本号写错 | bind 失败但管道可连 | 从二进制 `RPC_SERVER_INTERFACE` 读 major/minor |
| 忽略 NDR 对齐 | 字段全错位 | 用 Impacket NDR 类打合法包，再逐字段改 |
| 发完畸形包拿不到回显 | 服务崩溃重启 | 看服务日志/事件 1000，或降低畸形程度二分定位 |
| 当服务端时端口被占 | `RpcServerUseProtseqEp` 失败 | 换自定义管道名，或先 pipe squatting |

## 进阶方向

- 研究 `NdrServerCall2` 的 `[in,out]`：`out` 缓冲由服务端分配、`in` 数据由客户端决定，长度不一致处最易出洞。
- ALPC `MessageAttributes` 的安全上下文路径（`SecurityContext` 伪造）是内核态提权面。
- 把 RPC 接口逆向自动化：从 PDB 或 `MIDL_SERVER_INFO` 重建 IDL，生成 fuzz harness。

## 参考来源

- [Microsoft Learn: Remote procedure call (RPC)](https://learn.microsoft.com/en-us/windows/win32/rpc/rpc-start-page) — 访问于 2026-12-03
- [Microsoft Learn: RPC NDR engine](https://learn.microsoft.com/en-us/windows/win32/rpc/rpc-ndr-engine) — 访问于 2026-12-03
- [Microsoft Learn: Named Pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) — 访问于 2026-12-03
- [Microsoft Learn: Impersonating a Named Pipe Client](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client) — 访问于 2026-12-03
- [silverf0x/RpcView](https://github.com/silverf0x/RpcView) — 访问于 2026-12-03
- [fortra/impacket: dcerpc/v5/nrpc.py](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/nrpc.py) — 访问于 2026-12-03
- [googleprojectzero/sandbox-attacksurface-analysis-tools](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools) — 访问于 2026-12-03
- [topotam/PetitPotam](https://github.com/topotam/PetitPotam) — 访问于 2026-12-03
- [cube0x0/CVE-2021-1675（PrintNightmare）](https://github.com/cube0x0/CVE-2021-1675) — 访问于 2026-12-03
