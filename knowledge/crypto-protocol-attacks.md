---
title: CTF Crypto - 协议攻击（TLS/SSH/WPA/Kerberos）
categories: ["crypto"]
topics:
  - TLS
  - Bleichenbacher
  - Padding oracle
  - SSH
  - WPA2
  - Kerberos
  - NTLM relay
  - downgrade attack
signals:
  - TLS
  - Bleichenbacher
  - ROBOT
  - POODLE
  - Heartbleed
  - WPA2
  - PMKID
  - EAPOL
  - Kerberos
  - AS-REP
  - Kerberoasting
  - NTLM relay
load_when: 题目给出 pcap、握手记录、票据/ticket、EAPOL 帧、证书链或“padding 是否正确”的 oracle 服务时加载。
---

# CTF Crypto - 协议攻击（TLS/SSH/WPA/Kerberos）

> **适用版本**: OpenSSL 3.x / Wireshark 4.x / hashcat 6.2 / impacket 0.11
> **最后更新**: 2026-11-29
> **覆盖**: TLS 握手与记录层、Bleichenbacher/ROBOT、POODLE、Heartbleed、FREAK/Logjam、PKI 陷阱、SSH、WPA2/PMKID/KRACK、Kerberos 与 NTLM relay
> **参考**: ROBOT 2018、Bleichenbacher 1998、POODLE、hashcat WPA 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [TLS 握手与记录层](#tls-握手与记录层)
  - [Bleichenbacher 与 ROBOT](#bleichenbacher-与-robot)
  - [POODLE 与 CBC padding oracle](#poodle-与-cbc-padding-oracle)
  - [Heartbleed、FREAK、Logjam 与降级](#heartbleedfreaklogjam-与降级)
  - [证书与 PKI 陷阱](#证书与-pki-陷阱)
  - [SSH 协议与弱密钥](#ssh-协议与弱密钥)
  - [WPA2 四次握手与 PMKID](#wpa2-四次握手与-pmkid)
  - [KRACK 与密钥重装](#krack-与密钥重装)
  - [Kerberos 攻击面](#kerberos-攻击面)
  - [NTLM 与 relay](#ntlm-与-relay)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

五分钟内做完：

1. 看输入形态：`pcap/pcapng` → 抓包题；`.txt` 密文 + 服务 → oracle 题；`.kirbi/.ccache` → 票据题；`.hc22000` → 口令题。
2. 定协议版本：TLS 1.0/1.1 才可能 POODLE/BEAST；`TLS_RSA_WITH_*` 才可能 Bleichenbacher；WPA2-PSK 才有 EAPOL 爆破。
3. 找“谁加密了谁”：TLS 记录层、Kerberos 票据加密部分、EAPOL MIC、NTLM challenge-response——每处都是离线爆破点。
4. 找密钥材料：`SSLKEYLOGFILE`、premaster、私钥、PMK、krbtgt hash。有了就能直接解，不必打协议。
5. 找 oracle：服务返回“padding error / timeout / alert 类型不同”就可能 Bleichenbacher；先手动发 20 个请求看行为。

| 现象 | 推断 | 下一步 |
|---|---|---|
| pcap 里有 ClientHello/ServerHello | TLS | 找密钥或攻 kex |
| 服务随机密文 + 二元响应 | padding oracle | 跑 Bleichenbacher |
| pcap 含 4 条 EAPOL | WPA2 握手 | `hcxpcapngtool` 转 hash |
| 只有一条 EAPOL + RSN IE | PMKID 攻击 | 提取 PMKID 爆破 |
| `.kirbi` 或 AS-REP 段 | Kerberos | 判 AS-REP/kerberoast |
| NTLMSSP 三条消息 | NTLM | 爆破或 relay |

## 核心知识点

### TLS 握手与记录层

TLS 1.2 握手（RSA kex，最易受攻击的形态）：

```
C→S ClientHello: version, random(32), cipher_suites, extensions
S→C ServerHello: version, random(32), cipher_suite
S→C Certificate, [ServerKeyExchange], ServerHelloDone
C→S ClientKeyExchange: Enc(master 前置的 premaster, RSA-PKCS1v1.5)
C→S CCS(1), Finished(12)
S→C CCS(1), Finished(12)
```

密钥派生：`master = PRF(premaster, "master secret", C_random‖S_random)[0:48]`，`key_block = PRF(master, "key expansion", S_random‖C_random)`，再切成 MAC key / enc key / IV。

记录层格式 `type(1)‖version(2)‖length(2)‖payload`，单条明文上限 `2^14`。TLS 1.0–1.2 的 CBC 模式是 **MAC-then-Encrypt**：先加 MAC、再填充、再加密——这正是 POODLE/Lucky13 的土壤；GCM/ChaCha20 是 AEAD，没有 padding oracle。

TLS 1.3 用 HKDF、只允许 AEAD、删掉 RSA kex、证书加密，`ChangeCipherSpec` 仅为兼容保留。遇到 1.3 就别找 padding oracle。

### Bleichenbacher 与 ROBOT

RSA PKCS#1 v1.5 加密块格式：`00 02 ‖ PS(≥8 字节非零) ‖ 00 ‖ M`。解密方只要“格式不对就报错/超时/断开”，就是 oracle。

核心算法（乘性调整 + 区间收缩）：

1. 取密文 `c`，令 `m = c^d mod n`，初始区间 `[2B, 3B)`（`B = 2^{8(k-2)}`）。
2. 找小 `s` 使 `c·s^e mod n` 解密后仍“格式合法”。
3. 由 `m·s ∈ [2B+…, 3B+…)` 收缩区间；每轮把区间长度降到约 `1/s`。
4. 区间窄到只剩一个值时，`m` 唯一确定，得明文。

查询量级：普通实现几千到几万次；ROBOT 论文实测部分产品约 `2^17` 次量级（具体数字**未验证**）。

ROBOT 2018 的贡献是“回归”：用更宽松的侧信号做 oracle——

- 超时差异、连接重置、重复 alert、alert 类型不同；
- **缩短流程**：只发 `ClientKeyExchange`，不等 `CCS/Finished`，直接看是否 alert；
- 多种错误分支（版本错、长度错、填充错）。

只影响 `TLS_RSA_WITH_*`（静态 RSA kex）套件。工具：`testssl.sh --robot`、`sslyze --robot`、`TLS-Attacker`、`robot-detect`。

### POODLE 与 CBC padding oracle

SSLv3 的 CBC 填充只要求最后一个字节等于填充长度，其余填充字节不校验；加上 MAC-then-Encrypt，攻击者可以把目标字节“挪”到填充位置。

1. 截获记录 `C = C_1‖…‖C_n`，改写 `C_{n-1}` 使 `D(C_n) ⊕ C_{n-1}` 的最后一字节变成 `x`。
2. 服务器返回 MAC 错 vs 填充错的差异就是 oracle。
3. 平均 256 次请求解一个字节；TLS 的等价攻击需处理 MAC 校验，通常表现为 Lucky13 类时序攻击。

CTF 里更常见的是**服务端 oracle**：给 `encrypt/decrypt` 接口，出错返回不同字符串，直接套 padding oracle 脚本逐块解密。

### Heartbleed、FREAK、Logjam 与降级

| 攻击 | 根因 | 特征 |
|---|---|---|
| Heartbleed | heartbeat 扩展不回校验 `payload_length` | 读越界 64 KB 内存，可能含私钥/会话 |
| FREAK | 出口级 512-bit RSA 被接受 | 强制 `RSA_EXPORT` 后分解 512 位模数 |
| Logjam | `DHE_EXPORT` 使用 512-bit 群 | 预计算离散对数（数小时级，**未验证**） |
| 降级 | 服务端接受低版本、忽略 `supported_versions` | 强制 TLS 1.0 + 弱套件 |

降级的判定点：`ClientHello` 里最高版本 vs `ServerHello` 选中的版本；以及服务端在客户端声明 `signature_algorithms` 后是否仍接受 `md5+rsa`。

### 证书与 PKI 陷阱

- `CN` 与 `SAN` 不一致时看校验器用哪个；现代实现只看 SAN。
- 通配符 `*.example.com` 不匹配 `a.b.example.com`，但某些实现匹配。
- `nameConstraints`、`basicConstraints: CA=false`、`pathLen` 常被漏验。
- 自签根直接信任、跳过链验证、`verify=False`、pinning 关闭。
- NUL 截断（`evil.com\0.example.com`）、Unicode 同形、IDN punycode 混淆。
- 证书链顺序错误导致的“信任任意根”。

CTF 常给“自建 CA + 中间证书 + 目标域名”，要求签一张能过校验的证书：注意 `SAN`、`EKU`、有效期、序列号唯一性。

### SSH 协议与弱密钥

流程：banner 交换 → `KEXINIT`（算法列表）→ DH/ECDH 协商出共享密钥 → 服务器签名（host key）→ `NEWKEYS` → 用户认证（password / publickey / keyboard-interactive）。

可攻击点：

- **弱 DH 群**：`diffie-hellman-group1-sha1`（768 位）可预计算/解 DL。
- **共享素数**：批量 `gcd` 找相同 `p` 的主机（"Mining Your Ps and Qs"）；Debian OpenSSL 2006–2008 的缺陷密钥只有 32 位熵，可枚举。
- **用户枚举**：不同 auth 方法返回不同报文/时序。
- **host key 复用**：同一 host key 出现在多台机器 → 中间人。

CTF 形态：给 pcap + 私钥/口令 → 解密会话；给 `authorized_keys` 与签名 → 验证是否被篡改。

### WPA2 四次握手与 PMKID

`PMK = PBKDF2(HMAC-SHA1, passphrase, SSID, 4096, 256)`。四次握手：

```
AP→STA  M1: ANonce
STA→AP  M2: SNonce + MIC
AP→STA  M3: GTK + MIC
STA→AP  M4: ACK
```

`PTK = PRF(PMK, "Pairwise key expansion", min(AP,STA)‖max(AP,STA)‖min(ANonce,SNonce)‖max(ANonce,SNonce))[0:64]`，其中 `KCK = PTK[0:16]`、`KEK = PTK[16:32]`、`TK = PTK[32:48]`。

离线爆破：猜 passphrase → PMK → PTK → 用 KCK 算 M2 的 MIC，比对即验证。

**PMKID 攻击**（2018）：从 M1 的 RSN IE 直接取 `PMKID = HMAC-SHA1-128(PMK, "PMK Name"‖AP_MAC‖STA_MAC)`，无需完整握手、无需客户端在线，单帧即可离线爆破，速度快得多。

hashcat 22000 行格式：

```
WPA*01*PMKID*MAC_AP*MAC_CLIENT*ESSID***MESSAGEPAIR
WPA*02*MIC*MAC_AP*MAC_CLIENT*ESSID*NONCE_AP*EAPOL_CLIENT*MESSAGEPAIR
```

`MESSAGEPAIR` 低 3 位：`000`=M1+M2、`001`=M1+M4、`010`=M2+M3、`101`=M3+M4；bit4 表示 ap-less，bit7 表示未校验 replaycount。

流程：`hcxdumptool -i IF -w dump.pcapng --rds=1 -F` → `hcxpcapngtool -o hash.hc22000 dump.pcapng` → `hashcat -m 22000 hash.hc22000 rockyou.txt`。

### KRACK 与密钥重装

KRACK 利用四次握手的**状态机**：重放 M3 让客户端重装已用过的 nonce/key，从而在已知 key 的情况下解密、重放、注入。属于实现缺陷（2017），不是协议数学问题。

CTF 形态：给一段握手报文序列，要求指出“哪一帧可重放”、或伪造 retransmission 触发重装。判定点是 `replay counter` 是否被校验。

### Kerberos 攻击面

| 攻击 | 前提 | 产物 |
|---|---|---|
| AS-REP roasting | 用户关闭预认证 | AS-REP 中 `enc-part` 用用户 key 加密，可离线爆破 |
| Kerberoasting | 任意域用户可请求 SPN 票据 | TGS-REP 用服务账户 key 加密，可离线爆破 |
| Golden ticket | 拿到 `krbtgt` NTLM hash | 伪造任意用户/组的 TGT，有效期可任意长 |
| Silver ticket | 拿到服务账户 hash | 伪造针对某 SPN 的 TGS，绕过 KDC |
| PAC 伪造 | PAC 校验缺失（MS14-068） | 提权到域管 |

hashcat 模式：`18200`（AS-REP etype 23）、`13100`（TGS-REP etype 23）、`19600/19700`（AES128/256 TGS）、`7500`（AS-REQ pre-auth）。RC4 票据破解快，AES 票据慢一个量级。

PAC 关键：`PAC_CREDENTIAL_INFO` 与两个校验和（KDC checksum 用 krbtgt key、server checksum 用服务 key）。MS14-068 允许低权限用户伪造 PAC 并把 `PAC_CREDENTIAL_INFO` 的校验和算对，从而拿到高权限 TGT。

### NTLM 与 relay

`NTLMSSP` 三步：`NEGOTIATE` → `CHALLENGE(8 字节 server challenge)` → `AUTHENTICATE(response)`。

- NetNTLMv2 = `HMAC-MD5(NTProofKey, server_challenge‖blob)`，可离线爆破（hashcat `5600`）。
- **Relay**：不需要破解，直接把受害者的认证转发到另一台机器；前提是目标未启用 SMB signing / LDAP signing，且协议允许（SMB→LDAP、HTTP→LDAP）。
- 典型链：Responder 收 NTLM → `ntlmrelayx.py` 转发到 ADCS（ESC8）申请证书 → 拿域管。

CTF 形态：给一段 NTLM 报文或要求“无签名目标上提权”，重点是**判 signing 是否开启**（`smb2` negotiate 的 `SecurityMode` 位）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Bleichenbacher 与 POODLE 的密码学性质）｜L2 实现/库层（OpenSSL 3.x 的协议开关与 SECLEVEL、hashcat 的 mode）｜L3 工具/环境层（tshark、hcxpcapngtool、发行版默认策略）｜L4 题型/出题层（真实协议栈还是自写的精简服务）。
- **L1｜Bleichenbacher 的 PKCS#1 v1.5 填充 oracle**：仍然成立。密码学性质不变，收窄的是载体：TLS 1.3（RFC 8446，2018-08）删掉 RSA 密钥交换，TLS 1.2 的 TLS_RSA_WITH 套件在 2023 年后主流客户端已默认禁用，能打的基本只剩自建服务与题目给的 oracle。
- **L1｜POODLE 与 SSL 3.0 的 CBC**：已失效。RFC 7568（2015-06）禁止 SSLv3，OpenSSL 3.0（2021-09）起不再编译 SSLv3，s_client -ssl3 直接报未知选项；给 SSLv3 抓包的题属历史题，解法仍是末字节填充加 1/256 猜中。
- **L2｜Heartbleed 的可复现性**：仅历史题。只影响 OpenSSL 1.0.1 到 1.0.1f，1.0.1g（2014-04）修复，1.1.1 与 3.x 不复现；现代等价面是应用层越界读，不再由 TLS 库承担。
- **L2｜OpenSSL 3.x 的协议与安全级别默认值**：窗口收窄。3.0 起 SSLv3 移除、TLS 1.0 与 1.1 需显式开启，Debian、Ubuntu 与 RHEL 9 默认 SECLEVEL=2 会拒掉 1024 位 RSA 与 SHA-1 证书；复现老握手要显式写 DEFAULT@SECLEVEL=1，否则本地连不上会误判成题目环境问题。
- **L2｜ROBOT 的 oracle 分类**：仍然成立。强 oracle 与弱 oracle 的判据（超时差异、alert 类型、连接重置）与 2018 年一致，仍是打自建 TLS 服务的第一手段，配合 tlsfuzzer 一类的脚本化探测比手搓有效得多。
- **L3｜WPA2 四次握手与 PMKID**：条件可用。hc22000 格式与 hashcat 6.2 的 -m 22000 仍有效，但 WPA3-SAE（2018 起）与 802.11w 让被动抓 PMKID 的成功率下降，2023 年后家用路由多是 WPA2 与 WPA3 混用；判据是 RSN IE 里 AKM suite 是 PSK 还是 SAE。
- **L3｜Kerberos 的 RC4 与 roasting**：窗口收窄。-m 18200 的 AS-REP etype 23 与 -m 13100 的 TGS-REP etype 23 仍然可用，但微软已把 Kerberos RC4 列入弃用路线，Windows 11 24H2 与 Server 2025 之后纯 RC4 票据会变少；AES 的 etype 17 与 18 要换对应 mode，不能沿用 13100 与 18200。
- **L3｜NTLM relay 的前提**：条件可用。微软 2023-10 起把 NTLM 列入弃用计划、Windows 11 24H2 关闭部分 NTLM 功能（具体阶段以微软公告为准），但企业内网与靶场仍在用；relay 的两个前提没变，SMB signing 关闭、LDAP signing 未强制开启，先确认这两项再谈利用。
- **L4｜题型迁移**：仍然成立。2020 年前的协议题多是给 pcap 求明文，2023 年后更多是给精简协议栈源码加一个 oracle；SSLKEYLOGFILE 泄漏仍是 pcap 题最快的解法，先找密钥材料再考虑打协议本身。
- **验证**：openssl ciphers -v 'DEFAULT' 看 TLS_RSA 套件是否还默认启用，tshark -r x.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.extensions.supported_version 看实际协商版本，hcxpcapngtool -o out.hc22000 x.pcapng 确认 WPA 题能转成 hash，三条都过才说明本文的入口判据仍然成立。

## 攻击链与解题流程

### Step 1：定协议与版本

用 `tshark -r x.pcap -Y "tls.handshake"`、`-Y "eapol"`、`-Y "kerberos"` 先分类；版本决定可选攻击集合。

### Step 2：找密钥材料

TLS：`SSLKEYLOGFILE`、`RSA` 私钥（`tls.keys_list`）、premaster；WPA：PMK/PSK 已知则直接算 PTK；Kerberos：`krbtgt` hash 或服务账户口令。

### Step 3：无密钥时找 oracle

Bleichenbacher（padding）、POODLE（CBC）、SSH 用户枚举（时序）。先测 20 次确认可区分，再写自动化。

### Step 4：离线爆破

WPA：`hashcat -m 22000`；Kerberos：`18200/13100`；NTLM：`5600`。字典优先于暴力，先跑 `rockyou` 再上规则。

### Step 5：伪造与提权

Golden/Silver ticket 用 `ticketer.py -nthash … -domain-sid … -domain …`；PAC 伪造看 MS14-068 补丁是否打。

### Step 6：验证

解密出的明文要有结构（HTTP 头、SMB2、Kerberos ASN.1）；爆破出的口令要能复算出同样的 MIC/checksum，否则是假阳性。

## 常见变体与绕过

- **TLS 1.3 + 0-RTT**：重放 early data，不涉及 padding oracle。
- **QUIC**：TLS 1.3 over UDP，抓包需 `--enable-quic` 或按密钥解。
- **STARTTLS 降级**：SMTP/IMAP 的 `STARTTLS` 可被剥离，退化成明文。
- **WPA3 SAE**：抗离线爆破，但 Dragonblood 侧信道可做分区攻击（成本高）。
- **WPA-Enterprise**：转 802.1X/EAP，MSCHAPv2 可爆破（`5500`），也可能中继到 RADIUS。
- **Kerberos 无预认证**：`GetNPUsers.py` 直接拿 AS-REP。
- **NTLM 中继到 ADCS**：ESC8 的 HTTP 端点，需 `Web Enrollment` 开启。
- **证书校验用了 `CN` 而非 `SAN`**：可签同名 `CN` 的任意域证书。

## 工具与脚本模板

```bash
# 1. TLS 抓包解密（有私钥）
tshark -r tls.pcap -o tls.keys_list:"1.2.3.4,443,http,/path/key.pem" \
       -Y "http.request" -T fields -e http.request.uri

# 2. ROBOT 探测
testssl.sh --robot --quiet https://target:443
sslyze --robot target:443

# 3. WPA 转换与爆破
hcxpcapngtool -o hash.hc22000 dump.pcapng
hashcat -m 22000 hash.hc22000 /usr/share/wordlists/rockyou.txt -r rules/best64.rule

# 4. Kerberos 离线爆破
GetNPUsers.py corp.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt
hashcat -m 18200 asrep.txt rockyou.txt
GetUserSPNs.py corp.local/user:pass -request -outputfile tgs.txt
hashcat -m 13100 tgs.txt rockyou.txt
```

```python
# 5. Bleichenbacher 区间收缩骨架（需 oracle(c) -> bool）
def attack(oracle, c, e, n, k):
    B = 1 << (8 * (k - 2))
    lo, hi = 2 * B, 3 * B
    s = 1
    while True:
        s += 1
        if oracle(pow(c, 1, n) * pow(s, e, n) % n):
            lo = max(lo, (2 * B + s - 1) // s)
            hi = min(hi, (3 * B) // s)
            if lo == hi:
                return lo
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| hashcat 报 `Token length exception` | 22000 行格式被编辑器改行 | 用 `--hex-wordlist` 前先验行尾 |
| 爆破出的口令复算 MIC 不对 | SSID/大小写/非 ASCII | 用原始 SSID 字节 |
| Kerberos AS-REP 解不开 | etype 是 AES 不是 RC4 | 换 `19600/19700` |
| TLS 解不出 | 套件是 ECDHE | 需要私钥或 keylog，不能只靠 RSA 私钥 |
| relay 失败 | 目标开了 signing | 换目标或先降级 |
| Bleichenbacher oracle 噪声大 | 网络超时 | 用更多样本、离线复现 oracle |

验证方式：解出的 TLS 明文必须能被 Wireshark 完整重组；爆破口令必须让 `PMK→PTK→MIC` 全链复现；伪造票据必须能被目标 KDC/服务接受（本地搭 DC 验证），只看脚本输出不算。

## 进阶方向

- Lucky13 与 TLS CBC 的精细时序。
- TLS 1.3 的 PSK/0-RTT 重放与抗重放窗口。
- WPA3 SAE 的 Dragonblood 与过渡模式降级。
- ADCS 的 ESC1–ESC8 证书模板滥用。
- 与 web 侧的边界：JWT/OAuth 的算法混淆、`kid` 注入，转 [web-auth-jwt.md](web-auth-jwt.md)。

## 参考来源

- [ROBOT Attack — Return Of Bleichenbacher's Oracle Threat](https://robotattack.org/) — 访问于 2026-11-29
- [Chosen Ciphertext Attacks Against Protocols Based on RSA (Bleichenbacher, 1998)](https://link.springer.com/chapter/10.1007/BFb0055716) — 访问于 2026-11-29
- [This POODLE Bites (Möller-Bodo, 2014)](https://www.openssl.org/~bodo/ssl-poodle.pdf) — 访问于 2026-11-29
- [Heartbleed 官方说明](https://heartbleed.com/) — 访问于 2026-11-29
- [hashcat — Cracking WPA/WPA2](https://hashcat.net/wiki/doku.php?id=cracking_wpawpa2) — 访问于 2026-11-29
- [KRACK Attacks — Breaking WPA2](https://www.krackattacks.com/) — 访问于 2026-11-29
- [MS14-068: Kerberos 权限提升漏洞](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-068) — 访问于 2026-11-29
- [impacket — 协议工具集](https://github.com/fortra/impacket) — 访问于 2026-11-29
