---
title: "CTF Forensics - SMB2 与 Kerberos 流量取证"
categories: ["forensics"]
topics:
  - "SMB2 报文封装、NEGOTIATE 方言与命令码"
  - "NTLMSSP 三种消息与 NetNTLMv2 哈希导出"
  - "Kerberos AS/TGS 交互、PAC 结构与解密前提"
  - "kirbi/ccache 票据导出与离线破解"
  - "SMB3 加密流量与签名消息的可见字段"
  - "横向移动链路（PsExec/WMI/WinRM）判据"
signals:
  - "TCP 445 上出现 SMB2 头 FE 53 4D 42，前置 4 字节 NBSS 长度"
  - "SESSION_SETUP 的 SecurityBuffer 内含 NTLMSSP\\0 签名"
  - "SPNEGO OID 1.3.6.1.5.5.2 且 88 端口有 AS-REQ/AS-REP 交互"
  - "TREE_CONNECT 的 Path 为 \\\\host\\IPC$ 且随后出现 svcctl 管道"
  - "WRITE 请求向 ADMIN$ 写入 8 字符随机名 .exe 文件"
  - "SMB2 报文以 FD 53 4D 42（TRANSFORM_HEADER）开头"
  - "Kerberos AS-REP 的 etype 为 23（RC4-HMAC）"
  - "多个 SESSION_SETUP 响应状态为 0xC000006D（STATUS_LOGON_FAILURE）"
load_when: "pcap 中出现 445/139 端口 SMB 会话与 88 端口 Kerberos 票据交互，需要导出哈希、还原文件操作或判定横向移动时加载本文"
---

# CTF Forensics - SMB2 与 Kerberos 流量取证

> **适用版本**：SMB 3.1.1（Windows Server 2016–2025、Samba 4.11–4.21）、Kerberos 5（RFC 4120）、Wireshark 4.0–4.6、Impacket 0.11–0.13、hashcat 6.2+
> **最后更新**：2026-12-13
> **覆盖**：SMB2 头与命令码、NTLMSSP 三消息、Kerberos 票据与 PAC、kirbi/ccache 导出、SMB3 加密、横向移动判据
> **参考**：MS-SMB2、MS-NLMP、RFC 4120、Wireshark SMB2/Kerberos Wiki、Impacket、hashcat 示例哈希页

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

SMB 与 Kerberos 通常成对出现：先有 88/tcp 的 AS-REQ 拿 TGT，再用 AP-REQ 去 445 做会话。看到 445 却完全没有 88 的流量，本身就是一条有价值的判据（本地账户或 Pass-the-Hash）。

**判读（看到 X 说明 Y）**

- `fe 53 4d 42` 出现在 TCP 负载开头（前有 4 字节 NBSS 头 `00 xx xx xx`），说明是 SMB2/SMB3，不是 SMB1。
- `ff 53 4d 42` 说明是 SMB1；同一会话里 SMB1 与 SMB2 混现通常是 NEGOTIATE 降级或老工具。
- `fd 53 4d 42` 说明是 SMB2_TRANSFORM_HEADER，即 SMB3 加密消息，内层命令与文件名全部不可见。
- SESSION_SETUP 请求的 SecurityBuffer 里出现 `NTLMSSP\0` 且 MessageType=1，说明走 NTLM 认证而非 Kerberos。
- SecurityBuffer 是 SPNEGO（OID `2b 06 01 05 05 02` = 1.3.6.1.5.5.2）且没有 NTLMSSP，说明协商到了 Kerberos（或未协商出结果）。
- 88/tcp 上出现 `6a` (AS-REQ) / `6b` (AS-REP)，说明是初始票据交换；`6c`/`6d` 是 TGS-REQ/TGS-REP。
- AS-REP 的 enc-part 里 etype 为 23，说明可用 RC4-HMAC，能直接跑 hashcat 7500；etype 17/18 则只能靠口令或 keytab。
- TGS-REP 中 service ticket 的 etype 为 23 且 SPN 属于普通用户，说明 Kerberoasting 成功，可跑 13100。
- TREE_CONNECT 的 Path 为 `\\host\IPC$`，说明在访问命名管道；紧接 `svcctl`/`winreg`/`atsvc` 则是远程管理操作。
- CREATE 的文件名是 8 位随机字符 + `.exe` 且写在 `ADMIN$`，说明是 PsExec 落地。
- 同一源 IP 在短时间内对多个用户名发 SESSION_SETUP 且响应 `0xC000006D`，说明是密码喷洒。
- Kerberos 报文里出现 `KRB-ERROR`（0x1e）且 error-code 为 6（PRINCIPAL_UNKNOWN）连续出现，说明是用户枚举。

**决策（看到 X → 下一步做什么）**

- 看到 NTLMSSP Type 3 → 立刻按 `user::domain:challenge:proof:blob` 拼 NetNTLMv2，去 hashcat -m 5600。
- 看到 AS-REP 且无 preauth（AS-REQ 里没有 PA-ENC-TIMESTAMP）→ AS-REP roasting，hashcat -m 7500。
- 看到 TGS-REP 且 etype 23 → Kerberoasting，从 ticket 里取 SPN 与密文，hashcat -m 13100。
- 给了 keytab 或域口令 → 配 Wireshark 的 KRB5 keytab，能解 AP-REQ 的 authenticator 与 PAC。
- 看到 `fd 53 4d 42` → 放弃解密，转去看 transform header 的 Nonce/算法/OriginalMessageSize 和五元组时间线。
- 看到 IPC$ + svcctl + ADMIN$ 三段式 → 按 PsExec 链路重建横向移动步骤与落地文件。

**补测清单（按序执行，命中即停）**

1. `tshark -r cap.pcap -Y "smb2.cmd==1" -T fields -e ip.src -e smb2.session_id` —— 列出所有会话建立。
2. `tshark -r cap.pcap -Y "ntlmssp" -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domainname` —— 判断认证协议。
3. `tshark -r cap.pcap -Y "kerberos.msg_type" -T fields -e kerberos.msg_type -e kerberos.CNameString` —— 梳理票据请求。
4. `tshark -r cap.pcap -Y "smb2.cmd==3" -T fields -e smb2.tree` —— 查看访问了哪些共享。
5. `tshark -r cap.pcap -Y "smb2.cmd==5 && smb2.filename" -T fields -e smb2.filename` —— 落地文件名清单。
6. `tshark -r cap.pcap -Y "smb2.nt_status != 0x00000000"` —— 失败尝试与状态码分布。

## 核心知识点

### SMB2 报文封装与 NEGOTIATE

- 传输层封装：4 字节 NBSS 头（第 1 字节 `0x00` 表示 session message，后 3 字节大端长度）+ SMB2 报文；单条 TCP 可承载多个 SMB2 消息，靠头部 NextCommand 串联。
- SMB2 头固定 64 字节：ProtocolId(4)=`FE 53 4D 42`、StructureSize(2)=64、CreditCharge(2)、Status(4)、Command(2)、Credit(2)、Flags(4)、NextCommand(4)、MessageId(8)、ProcessId(4)、TreeId(4)、SessionId(8)、Signature(16)。
- Flags 关键位：`0x00000001` SERVER_TO_REDIR（判请求/响应最快的字段）、`0x00000002` ASYNC、`0x00000004` RELATED、`0x00000008` SIGNED、`0x10000000` DFS_OPERATIONS。
- 常用命令码：0 NEGOTIATE、1 SESSION_SETUP、3 TREE_CONNECT、5 CREATE、6 CLOSE、8 READ、9 WRITE、11 IOCTL、14 QUERY_DIRECTORY、16 QUERY_INFO、17 SET_INFO。
- NEGOTIATE 请求列出 DialectCount 个方言：`0x0202`(2.0.2)、`0x0210`(2.1)、`0x0300`(3.0)、`0x0302`(3.0.2)、`0x0311`(3.1.1)，服务端选一个回填。
- NEGOTIATE 响应 SecurityMode：`0x01` SIGNING_ENABLED、`0x02` SIGNING_REQUIRED；Capabilities：`0x40` ENCRYPTION、`0x08` MULTI_CHANNEL、`0x02` LEASING。
- 3.1.1 的 NegotiateContext：`0x0001` PREAUTH_INTEGRITY、`0x0002` ENCRYPTION_CAPABILITIES、`0x0003` COMPRESSION_CAPABILITIES；加密算法 `0x0001` AES-128-CCM、`0x0002` AES-128-GCM、`0x0003` AES-256-CCM、`0x0004` AES-256-GCM。
- 会话内多路复用靠 SessionId + TreeId + MessageId 三元组，同一个 TCP 流里可以同时有多个用户的会话。
- 判据：`smb2.dialect == 0x0311` 且响应 Capabilities 含 0x40，说明后续很可能出现加密报文。
- 判据：`smb2.flags.signed == 1` 说明该消息带签名，签名可校验但不能反推内容。

### SESSION_SETUP 与 NTLMSSP 三种消息

- SESSION_SETUP 请求固定部分 25 字节：Flags（`0x01` BINDING）、SecurityMode、Capabilities、Channel、SecurityBufferOffset、SecurityBufferLength、PreviousSessionId；真正的认证数据在 SecurityBuffer 里。
- 一次 NTLM 认证需要两个 SESSION_SETUP 往返：第一个带 Type1 拿到 `STATUS_MORE_PROCESSING_REQUIRED`（0xC0000016），第二个带 Type3。
- NTLMSSP 消息以 `4E 54 4C 4D 53 53 50 00`（`NTLMSSP\0`）开头，第 9–12 字节是 MessageType：1 NEGOTIATE、2 CHALLENGE、3 AUTHENTICATE。
- Type2 CHALLENGE 的关键字段：ServerChallenge 8 字节（偏移 24）、TargetInfo AV_PAIR 列表；AV_PAIR 里 `0x0007` Timestamp、`0x0001` NbComputerName、`0x0002` NbDomainName 最有用。
- Type3 AUTHENTICATE 的关键字段：LM/NT ChallengeResponse、DomainName、UserName、Workstation、EncryptedRandomSessionKey、NegotiateFlags、MIC(16)。
- NetNTLMv2 的构造：`user::domain:ServerChallenge(hex):NTProofStr(hex):blob(hex)`，其中 NTProofStr 是 NTChallengeResponse 的前 16 字节，blob 是其余部分。
- hashcat 模式：`5600` = NetNTLMv2，`5500` = NetNTLMv1；v1 的 NTChallengeResponse 固定 24 字节，v2 通常 100–300 字节，长度本身就是判据。
- NegotiateFlags 里 `0x00080000` EXTENDED_SESSIONSECURITY 置位才有 v2 语义；`0x00000001` UNICODE 决定字符串编码。
- NTLM 走的是 challenge-response，抓包拿不到口令明文，但可离线爆破；`0x00000010` SIGN / `0x00000020` SEAL 置位说明后续消息会签名/加密。
- 判据：同一个 SessionId 下出现两次 SESSION_SETUP 且第二次 SecurityBuffer 含 Type3，说明 NTLM 认证成功往返。

```bash
# 取 Type2 的 8 字节挑战值
tshark -r cap.pcap -Y "ntlmssp.messagetype==2" -T fields -e ntlmssp.ntlmserverchallenge
# 取 Type3 的用户/域/响应，拼成 hashcat -m 5600 的 5 段格式
tshark -r cap.pcap -Y "ntlmssp.messagetype==3" -T fields \
  -e ntlmssp.auth.username -e ntlmssp.auth.domainname -e ntlmssp.auth.ntresponse
# 统计「需要继续处理」的往返次数，判断 NTLM 还是 Kerberos 协商失败
tshark -r cap.pcap -Y "smb2.cmd==1 && smb2.nt_status==0xc0000016" | wc -l
```

### TREE_CONNECT、CREATE 与文件读写

- TREE_CONNECT 请求的 Path 是 UNC 形式 `\\server\share`（UTF-16LE），响应给出 ShareType（`0x01` disk、`0x02` pipe、`0x03` print）与 ShareFlags。
- CREATE 请求字段：DesiredAccess、FileAttributes、ShareAccess、CreateDisposition、CreateOptions、Name；CreateDisposition `1`=FILE_OPEN、`2`=FILE_CREATE、`5`=FILE_OVERWRITE_IF。
- 文件句柄（FileId，16 字节）在 CREATE 响应里返回，后续 READ/WRITE/CLOSE 只带这个 GUID，不再带文件名——**文件名只在 CREATE 出现一次**。
- READ 响应里 DataOffset 固定 80（0x50），DataLength 才是真实字节数；WRITE 请求 DataOffset 112（0x70）。
- 命名管道访问表现为 `TREE_CONNECT \\host\IPC$` + `CREATE <管道名>`：`svcctl`（服务控制）、`winreg`（注册表）、`atsvc`（计划任务）、`lsarpc`（LSA）、`samr`（账户）。
- 判断写文件：WRITE 请求的 DataLength 累计值等于 CREATE 时 DesiredAccess 里带 `0x40000000`（GENERIC_WRITE）的文件大小。
- 判断读文件：READ 响应返回 `STATUS_END_OF_FILE`（0x80000005）说明读完；被截断的抓包往往缺最后一次 READ。
- QUERY_INFO 用来读文件属性/大小，SET_INFO 用来改时间戳——篡改时间线的操作会在这里留下痕迹。
- 判据：CREATE 的 Name 以 `.exe`/`.dll`/`.bat` 结尾且目录是 `ADMIN$`/`C$`，说明是可执行文件落地。

```
# 典型 PsExec 链路的 SMB2 命令序列（按 MessageId 递增）
TREE_CONNECT  \\host\IPC$        -> CREATE svcctl
IOCTL         (Svcctl 控制码)     -> CREATE 服务（服务名随机 4 字符）
TREE_CONNECT  \\host\ADMIN$      -> CREATE <8字符随机>.exe
WRITE × N     (约 100–200 KB)     -> CLOSE
TREE_CONNECT  \\host\IPC$        -> CREATE svcctl -> start 服务
TREE_CONNECT  \\host\C$          -> CREATE <同名>.exe -> SET_INFO 删除
```

### Kerberos 消息、票据与 PAC

- 消息类型：10 AS-REQ、11 AS-REP、12 TGS-REQ、13 TGS-REP、14 AP-REQ、15 AP-REP、22 KRB-CRED、30 KRB-ERROR；TCP 承载时前置 4 字节长度。
- AS-REQ 里的 PA-DATA：`2` PA-ENC-TIMESTAMP（有预认证）、`128` PA-PAC-REQUEST、`167` PA-PAC-OPTIONS；**没有** PA-ENC-TIMESTAMP 就是 AS-REP roasting 的目标账户。
- 加密类型：23=RC4-HMAC（可直接爆破）、17=AES128-CTS-HMAC-SHA1-96、18=AES256-CTS-HMAC-SHA1-96、16=des3-cbc-sha1。
- AS-REP 的 enc-part 用用户口令派生的密钥加密；etype 23 时 NT hash 即密钥，hashcat 7500；etype 17/18 用 PBKDF2 派生，hashcat 18200/19800 系。
- TGS-REP 的 ticket 用服务账户密钥加密；etype 23 时就是 Kerberoasting，hashcat 13100，口令即服务账户口令。
- PAC 位于 ticket 的 AuthorizationData 里，外层是 AD-IF-RELEVANT(1)，内层是 AD-WIN2K-PAC(128)，再按 PAC_INFO_BUFFER 分块。
- PAC_INFO_BUFFER 常见类型：1 LOGON_INFO、2 CREDENTIAL_INFO、6 SERVER_CHECKSUM、7 KDC_CHECKSUM、10 CLIENT_INFO、11 S4U_DELEGATION_INFO、12 UPN_DNS_INFO。
- PAC 的 LogonInfo 含 LogonTime/LogoffTime/KickOffTime/PasswordLastSet/PasswordCanChange，是重建时间线的高价值字段。
- CLIENT_INFO 里有客户端 NetBIOS 名与登录名，可与 SMB 的 Workstation 字段交叉验证。
- 解密前提只有两种：知道账户口令（派生 key）或拿到 keytab（`ktutil` 导出）；没有它们，票体是不可读的密文。
- 判据：AP-REQ 的 ticket 与之前 TGS-REP 返回的 ticket 字节相同，说明是票据复用而非新申请。

### 票据导出与格式（kirbi / ccache）

- kirbi 是 KRB-CRED(22) 的 DER 编码，首字节 `0x76 0x82`，Base64 后通常以 `doIF` 开头，mimikatz 直接吃这种格式。
- ccache 是 MIT 格式：magic `0x0504`（2 字节）+ 版本 4 + 头（principal、realm）+ 若干 credential 条目，Linux 下 `KRB5CCNAME` 指向它。
- 两者互转用 Impacket `ticketConverter.py`：`ticketConverter.py in.kirbi out.ccache` 与反向。
- 从 pcap 提取票据最稳的方式是 `Export Packet Bytes` 拿到 KRB-CRED 或 TGS-REP 的 ticket 原始字节，再补成 kirbi 外壳。
- Wireshark 对 Kerberos 有专门解析，`kerberos.ticket` 字段可导；但解不开的加密部分只能整块导出。
- 导出后先用 `klist -c out.ccache` 验证格式合法，再拿去 `psexec.py -k -no-pass` 之类复用。
- 时间有效性：ccache 里带 starttime/endtime，过期票据无法直接用于拿 flag 的场景，需要重新申请。
- 判据：文件头 `76 82` 且 ASN.1 能解出 KRB-CRED 即 kirbi；文件头 `05 04` 即 ccache。

### SMB3 加密与签名的可见字段

- Transform header 共 52 字节：ProtocolId(4)=`FD 53 4D 42`、Signature(16)、Nonce(16)、OriginalMessageSize(4)、Reserved(2)、Flags(2)、SessionId(8)。
- Flags 字段的低 16 位是加密算法 id：`0x0001` AES-128-CCM、`0x0002` AES-128-GCM、`0x0003` AES-256-CCM、`0x0004` AES-256-GCM。
- 加密后内层 Command、TreeId、文件名、内容全部不可见；能看到的只有五元组、Nonce、OriginalMessageSize、SessionId 与时间。
- 因此 SMB3 加密流量的取证价值退化为：谁在什么时候和谁通信、传了多大、会话持续多久。
- 判据：`smb2.cmd` 为空但帧里有 `fd 53 4d 42` 且长度合理，就是加密消息；Wireshark 会显示 `SMB2 Transform Header`。
- 签名（未加密）消息有 16 字节 Signature，可用会话密钥验证完整性，但密钥来自 SESSION_SETUP 的派生，抓包同样拿不到。
- AES-GCM 的 Nonce 在同一会话内必须唯一，若出现 Nonce 复用则是实现缺陷，可作为出题点。
- 判据：同一 SessionId 的加密消息 OriginalMessageSize 之和等于某次明文 WRITE 的总量，可反推传输规模。

### 横向移动与 PsExec 判据

- PsExec 三段式：IPC$ 上 svcctl 建服务 → ADMIN$ 写二进制 → 启动服务；抓包里表现为三次 TREE_CONNECT 与一次大 WRITE。
- 判据：CREATE 的文件名是 8 位随机串（如 `a1b2c3d4.exe`），服务名是 4 位随机串，这是 PsExec 的固定命名习惯。
- 服务启动后通常伴随 `svcctl` 的 StartService IOCTL 与服务状态查询，紧接着目标机上出现新的 SMB 回连或 RPC 流量。
- WMI 横向：TCP 135 的 DCE/RPC 端点映射 + 高位动态端口（49152–65535）的 `IWbemServices::ExecMethod`，与 445 无关。
- WinRM 横向：5985/5986 上 `POST /wsman`，Body 里含 `wmic` 或 PowerShell 脚本，Base64 编码的 `-EncodedCommand` 是强判据。
- Pass-the-Hash 判据：有 445 的 NTLM 认证成功，但整段抓包里没有对应账户的 88 端口 AS-REQ，说明没走域认证。
- 密码喷洒判据：同一源对多账户 SESSION_SETUP，大量 `0xC000006D`，偶发 `0xC0000234`（ACCOUNT_LOCKED_OUT）。
- 判据：`STATUS_ACCESS_DENIED`（0xC0000022）集中在 IPC$ 的 winreg 上，说明在做注册表探测但权限不足。

| 场景 | 判据（抓包可见） | 动作 |
| --- | --- | --- |
| NTLM 认证 | SESSION_SETUP 含 `NTLMSSP\0` | 导 NetNTLMv2，hashcat 5600 |
| Kerberos 认证 | SPNEGO OID + 88 端口票据 | 找 keytab 或做 roasting |
| PsExec | IPC$/ADMIN$ + 随机名 exe | 重建三段式链路 |
| SMB3 加密 | `fd 53 4d 42` 头 | 只看元数据与规模 |
| 域内提权失败 | 大量 0xC000006D | 判定喷洒，统计目标账户 |

## 攻击链与解题流程

### Step 1：协议分层与角色判定

**目的**：确定谁在认证、用了哪种协议、有没有可离线破解的材料，避免在不可解方向耗时。
**命令**：

```bash
tshark -r cap.pcap -q -z io,phs
tshark -r cap.pcap -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -Y "smb2 || kerberos" | sort | uniq -c | sort -rn | head
```

**失败分支**：若 445 上只有 `data`，说明流量走的是 SMB1 或 NetBIOS 139 封装；用 `-d tcp.port==139,smb` 强制解码，或直接看 `nbss` 层。若完全没有 88 端口，先按本地账户 / PTH 假设推进。

### Step 2：提取认证材料

**目的**：把 NetNTLMv2、AS-REP、TGS-REP 三类可爆破材料落到文件，且格式能被 hashcat 直接吃。
**命令**：

```bash
# NTLM 字段（字段名以 tshark -G fields | grep ntlmssp 为准）
tshark -r cap.pcap -Y "ntlmssp.messagetype==3" -T fields \
  -e ntlmssp.auth.username -e ntlmssp.auth.domainname \
  -e ntlmssp.ntlmserverchallenge -e ntlmssp.auth.ntresponse
# Kerberos 票据请求
tshark -r cap.pcap -Y "kerberos.msg_type==11 || kerberos.msg_type==13" \
  -T fields -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype
```

**失败分支**：若 `ntlmssp.auth.ntresponse` 为空，说明是 SMB3 加密或签名后不可读，改用 `Export Packet Bytes` 手工取 Type3 整段；若 AS-REP 是 etype 18，直接放弃爆破，转去找 keytab（题目常给 `.keytab` 或 `krb5.keytab`）。

### Step 3：离线破解或解密

**目的**：把材料变成口令或明文，这是整条链上唯一需要算力的环节。
**命令**：

```bash
hashcat -m 5600 ntlmv2.txt /usr/share/wordlists/rockyou.txt --force
hashcat -m 7500 asrep.txt  /usr/share/wordlists/rockyou.txt --force
hashcat -m 13100 tgs.txt   /usr/share/wordlists/rockyou.txt --force
# 有 keytab 时直接解流量
tshark -r cap.pcap -o krb5.keytab:/path/krb5.keytab -Y "kerberos" | head -n 20
```

**失败分支**：破解无果时先确认 hash 行格式（v2 必须有 5 段，少一段就是拼错）；若题目是纯流量题，改走「票据复用 + 文件操作」的证据链，不追求拿口令。

### Step 4：还原文件操作与横向链路

**目的**：把 CREATE/READ/WRITE 拼成「谁把什么文件放到哪台机器、内容是什么」。
**命令**：

```bash
tshark -r cap.pcap -Y "smb2.cmd==5" -T fields \
  -e frame.time -e ip.dst -e smb2.tree -e smb2.filename -e smb2.create.disposition
tshark -r cap.pcap --export-objects smb,./smb_out
tshark -r cap.pcap -Y "smb2.cmd==9" -T fields -e smb2.fid -e smb2.data_length
```

**失败分支**：`--export-objects` 为空时，说明是命名管道或加密流量；管道内容用 `Follow > TCP Stream` 看，加密段只能统计 OriginalMessageSize 反推写入量。若文件名缺失，用 FileId 反查同流内最近的 CREATE 响应。

### Step 5：时间线与判据固化

**目的**：把零散证据压成可复述的结论（攻击者、时间、主机、动作），供写 wp 与回答题目问题。
**命令**：

```bash
tshark -r cap.pcap -T fields -e frame.time_epoch -e ip.src -e ip.dst \
  -e smb2.cmd -e smb2.nt_status -Y "smb2.cmd==1 || smb2.cmd==5" | sort -n | head -n 30
tshark -r cap.pcap -Y "kerberos.msg_type==14" -T fields -e frame.time -e kerberos.CNameString
```

**失败分支**：若时间戳互相矛盾（SMB 早于 Kerberos 认证），先核对 pcap 时间基准（UTC vs 本地）与各主机时钟偏移，再下结论；不能拿错位时间当「攻击顺序」。

## 常见变体与绕过

- **SMB1 混用**：老工具先协商 SMB1 再升级；判据是同一端口出现 `ff 53 4d 42` 与 `fe 53 4d 42` 两种头，Wireshark 会分别显示 SMB/SMB2。
- **NetBIOS 139 封装**：判据是 TCP 139 且 NBSS 头 type 为 `0x00`，需要用 `-d tcp.port==139,smb` 才能解析。
- **NTLMv1**：判据是 NTChallengeResponse 恰为 24 字节，hashcat 模式要换成 5500，破解速度与成功率都更高。
- **无预认证账户**：判据是 AS-REQ 里没有 PA-ENC-TIMESTAMP(2)，服务端仍返回 AS-REP，可直接 roasting。
- **跨域 referral**：判据是 TGS-REP 返回 KRB-ERROR(30) 且 error-code 为 36（KDC_ERR_WRONG_REALM），随后出现对新 realm 的 AS-REQ。
- **Kerberos over TCP**：判据是 88 端口上每条消息前置 4 字节长度，Wireshark 显示 `Kerberos` 而非 `KRB5` 的 UDP 变体。
- **票据复用**：判据是 AP-REQ 的 ticket 字节与更早的 TGS-REP 完全一致，说明攻击者缓存了票据而非重新申请。
- **SMB3 加密 + 签名**：判据是 `fd 53 4d 42` 头且 `smb2.flags.signed` 不可见，只能靠 transform header 的 Nonce 与大小做区分。
- **DFS referral**：判据是 TREE_CONNECT 响应返回 `STATUS_PATH_NOT_COVERED`（0xC0000257），随后客户端去连另一台服务器。
- **管道碎片化**：一次 svcctl 操作被拆成多次 READ/WRITE；判据是同一 FileId 的多次 IOCTL 与 READ 交替出现，需按 FileId 重组。
- **WMI 走 DCOM 而非 445**：判据是 135 端口 + 动态高位端口，看不到 SMB 会话却发生了远程执行。

## 工具与脚本模板

- `tshark -Y "smb2.cmd==5" -T fields -e smb2.filename`：列出所有 CREATE 的文件名，最快定位落地文件。
- `tshark --export-objects smb,./out`：把 SMB 传输的文件直接导出（未加密时有效）。
- `tshark -o krb5.keytab:/path/krb5.keytab`：注入 keytab，解密 Kerberos 的 authenticator 与 PAC。
- `tshark -Y "ntlmssp" -T fields -e ntlmssp.auth.username`：快速判断是否 NTLM 认证。
- Impacket `smbclient.py domain/user:pass@host`：交互式浏览共享，复现抓包中的文件操作。
- Impacket `psexec.py` / `wmiexec.py`：生成可对照的 PsExec/WMI 流量，用于验证判据。
- Impacket `GetNPUsers.py -no-pass -dc-ip <ip> <domain>/`：AS-REP roasting，产出 hashcat 7500 格式。
- Impacket `GetUserSPNs.py -request -dc-ip <ip> <domain>/user:pass`：Kerberoasting，产出 13100 格式。
- Impacket `ticketConverter.py in.kirbi out.ccache`：kirbi 与 ccache 互转。
- `hashcat -m 5600/7500/13100`：三种材料的对应模式，别混用。
- `netexec smb <ip> -u users.txt -p pass --continue-on-success`：验证喷洒结果，理解抓包中的状态码分布。
- `klist -c ticket.ccache` / `ktutil`：验证票据与 keytab 是否可读。
- `pypykatz` / `mimikatz`：从内存或注册表取票据，产出 kirbi，再与抓包对照。

```python
#!/usr/bin/env python3
# 依赖：tshark 可执行文件；用途：从 pcap 拼 NetNTLMv2 行，直接喂 hashcat -m 5600
import subprocess, sys

pcap = sys.argv[1]
fields = ["ntlmssp.auth.username", "ntlmssp.auth.domainname",
          "ntlmssp.ntlmserverchallenge", "ntlmssp.auth.ntresponse"]
out = subprocess.run(
    ["tshark", "-r", pcap, "-Y", "ntlmssp.messagetype==3",
     "-T", "fields", "-E", "separator=|"] + sum([["-e", f] for f in fields], []),
    capture_output=True, text=True, check=True).stdout

for line in out.splitlines():
    parts = line.split("|")
    if len(parts) < 4:
        continue
    user, domain, challenge, ntresp = parts[:4]
    ntresp = ntresp.replace(":", "")
    if len(ntresp) < 48:
        continue                      # v1 或空响应，跳过
    proof, blob = ntresp[:32], ntresp[32:]
    print(f"{user}::{domain}:{challenge.replace(':','')}:{proof}:{blob}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| NetNTLMv2 拼出来 hashcat 报格式错 | blob 里混入了冒号或大小写不规范 | 统一去掉冒号、转小写，确保 5 段结构 |
| AS-REP 拿到却破不开 | etype 是 18（AES256）而非 23 | 换 18200/19800 系模式，或改找 keytab |
| Kerberos 显示为 `data` | 端口非 88 或走了 TCP 但被当 UDS | `-d tcp.port==88,kerberos` 强制解码 |
| 文件名全空，只有 FileId | CREATE 被加密或抓包从中间开始 | 按 FileId 在流内向前找 CREATE 响应 |
| PsExec 链路缺一段 | 抓包只覆盖了部分 TCP 流 | 用 `-z conv,tcp` 确认是否有其它 445 流未合并 |
| 时间线顺序怪异 | 各主机时钟不同步或时区混用 | 统一用 `frame.time_epoch`，先做时钟偏移估计 |
| 票据导入报错 | kirbi 缺 KRB-CRED 外壳，只有 ticket 裸字节 | 用 ASN.1 补 `76 82` 外壳，或改用 ccache |
| 加密流量统计对不上 | OriginalMessageSize 含头部填充 | 以 Nonce 计数 + 大小分布定性，不追求精确字节 |

- 验证：hashcat 输出 `Recovered` 且口令能在题目其它地方自洽（如解压密码），才算破解成功。
- 验证：NetNTLMv2 行的 ServerChallenge 与 pcap 中 Type2 的 8 字节完全一致，才算对应同一次认证。
- 验证：`--export-objects` 导出的文件能被 `file` 识别且哈希与题目一致，才算还原成功。
- 验证：横向移动结论必须同时具备「认证（SESSION_SETUP/TGS）+ 落地（CREATE/WRITE）+ 执行（服务启动或回连）」三类证据。
- 验证：keytab 解密后能读出 AP-REQ 里的 PAC_CLIENT_INFO 用户名，才算真的用对了 key。

## 进阶方向

- 复现 SMB3 加密的密钥派生（SP800-108 KDF），验证在拿到 SessionKey 时能否解出 transform 内容，量化「抓包不可解」的边界。
- 用自建 Samba + 域控抓取完整链路，测量 PsExec 与 wmiexec 在 445/135 上的流量指纹差异。
- 研究 PAC 签名的校验路径，构造 KDC_CHECKSUM/SERVER_CHECKSUM 不一致的样本，验证取证工具会否误判。
- 对比 Kerberos over UDP 与 TCP 的重传行为，找出「票据请求被截断」时的可从证据。
- 把 NTLM 与 Kerberos 的认证时间线合并成单一视图，量化「先有 TGT 还是先有 SMB」的正常/异常模式。
- 分析 SMB2 Credit 机制对抓包重组的影响：Credit 耗尽时消息如何排队，是否会造成文件名与 FileId 错配。

## 参考来源

- MS-SMB2: Server Message Block (SMB) Protocol Versions 2 and 3 — https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ （访问于 2026-12-13）
- MS-NLMP: NT LAN Manager (NTLM) Authentication Protocol — https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/ （访问于 2026-12-13）
- RFC 4120: The Kerberos Network Authentication Service (V5) — https://www.rfc-editor.org/rfc/rfc4120.html （访问于 2026-12-13）
- MIT Kerberos Documentation: ccache format — https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html （访问于 2026-12-13）
- Wireshark Wiki: SMB2 — https://wiki.wireshark.org/SMB2 （访问于 2026-12-13）
- Wireshark Wiki: Kerberos — https://wiki.wireshark.org/Kerberos （访问于 2026-12-13）
- Impacket 项目仓库 — https://github.com/fortra/impacket （访问于 2026-12-13）
- hashcat 示例哈希（Example Hashes）— https://hashcat.net/wiki/doku.php?id=example_hashes （访问于 2026-12-13）
- MS-PAC: Privilege Attribute Certificate Data Structure — https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/ （访问于 2026-12-13）
