---
title: "CTF Misc - 电信信令与核心网攻防（SS7/Diameter/GTP）"
categories: ["misc"]
topics:
  - "SS7 信令"
  - "Diameter"
  - "GTP/GTP-C 与 GTP-U"
  - "核心网节点与漫游"
  - "IMSI/TMSI 与用户隐私"
  - "SDR 嗅探"
signals:
  - "附件是 pcap，包含 TCAP/SCCP/MSU 或 SCTP Diameter、GTP 协议"
  - "题面出现 HSS/HLR/MME/SGSN 等核心网节点名词"
  - "流量中出现 IMSI、TMSI、IMEI 明文或弱编码"
  - "需要还原注册/漫游/短信下发流程或定位用户"
  - "出现 baseband/GSM 空口参数（LAC、CID、定时提前）"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - 电信信令与核心网攻防（SS7/Diameter/GTP）

> **适用版本**：4G/5G 核心网规范 TS 29.xxx 系列；具体运营商部署差异极大，实战细节需实测
> **最后更新**：2026-12-09
> **覆盖**：SS7 协议栈与攻击面、Diameter 与 IMS、GTP 隧道、身份标识隐私、空口嗅探思路、CTF 流量分析打法
> **参考**：3GPP 规范、GSMA 与 3GPP 安全报告、公开的 SS7/核心网安全研究

**与既有文章的分工**：`misc-network-pentest.md` 讲通用 pcap 分析，`misc-zigbee-lora.md` 讲无线物理层；本文专攻电信核心网信令协议（SS7/Diameter/GTP）这一层。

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

CTF 里的电信题几乎都从"这段流量属于哪一层"开始。先判断承载：传统 SS7 走 E1/TDM 或 SIGTRAN（M3UA/SCTP），Diameter 走 SCTP 38412 或 TCP/TLS，GTP 走 UDP 2123（控制面）与 2152（用户面）。协议层一旦确定，题目问的通常就只剩三件事：这个人是谁（IMSI/IMEI）、他在哪（LAC/CID/漫游网络）、他收到了什么（短信/位置请求）。

**信号一：pcap 里出现 MTP3/SCCP/TCAP 三层**
Wireshark 协议列会看到 `MTP3` → `SCCP` → `TCAP` → `GSM MAP` 的嵌套。这说明是 2G/3G 核心网信令，题目多半围绕 MAP 操作（位置更新、路由查询、短信投递）展开。注意 SIGTRAN 场景下最底层是 `SCTP` + `M3UA`，不是 MTP2，别被"没有 MTP2"误导。

**信号二：SCTP 承载的 Diameter**
端口 3868（或运营商自定义）、应用层出现 `Diameter` 与大量 `AVP`。4G 的 S6a（MME↔HSS）、Cx（I-CSCF/S-CSCF↔HSS）、Gy（计费）都是这一族。题目若给 HSS 与 MME 的交互，通常要你还原一次附着（Attach）或位置更新。

**信号三：UDP 2123/2152 的 GTP**
UDP 2123 是 GTP-C（Create Session、Modify Bearer），UDP 2152 是 GTP-U（真正承载用户 IP 包）。看到内层是 IPv4/IPv6 且外层有 TEID，就是隧道封装，题目常要求解封装后取内层明文或统计流量。

**信号四：明文身份标识**
`IMSI`、`TMSI`、`IMEI`、`MSISDN` 以字符串、BCD 编码或 15 位数字出现。CTF 里最常见的坑：BCD 半字节序（nibble swap）与 TBCD 编码，直接 `strings` 会得到形如 `460001234567890` 或 `64100032547698` 的错位串。

**信号五：空口参数与 SDR 采样**
出现 `LAC`、`CID`/`CI`、`TA`（定时提前）、`ARFCN`、`PCI`，说明题目触及基站侧。若附件是 `.cfile`/`.raw`/`.wav` 而不是 pcap，那要走 SDR 路线（gr-gsm、srsRAN），而不是 Wireshark 解析。

Triage 决策（按序命中即停）：
1. 有 SCTP + Diameter AVP → 走 Diameter 路线，先锁定 Application-Id 判断是 S6a 还是 Cx。
2. 有 M3UA/MTP3 + SCCP + TCAP → 走 SS7/MAP 路线，先看 TCAP 的 opcode 区分操作类型。
3. 有 UDP 2123/2152 → 走 GTP 路线，先分控制面/用户面，再抓 TEID 配对。
4. 有明文或 BCD 的 15 位串 → 先做编码还原，再反查 MCC/MNC 归属。
5. 附件是 IQ/raw 采样且题面提基站 → 走 SDR 路线，先找 FCCH/SCH 同步信道。
6. 上述都不中，但题面出现核心网节点名词 → 回读题面找"谁向谁发了什么"，按节点对推断协议族。

## 核心知识点

### 1. SS7 协议栈分层：MTP1/2/3 → SCCP → TCAP → MAP

SS7 是 2G/3G 的电话网信令骨架。自下而上是：MTP1（物理，E1/T1）、MTP2（帧定界与差错控制）、MTP3（寻址与路由，携带 OPC/DPC）、SCCP（提供面向连接/无连接的分组传输与全局码寻址）、TCAP（事务能力，负责请求/响应与会话关联）、MAP（移动应用部分，真正的业务语义）。理解这条链的关键是：**MTP3 只管把消息送到某个信令点，SCCP 才负责"送到某个号码的某个业务"**，SSN（子系统号）决定落到 MAP 的哪个应用（如 6=HLR、7=VLR、8=MSC）。

在 Wireshark 里逐层展开就能读出一次位置更新的完整因果链。CTF 常给一段 SIGTRAN 抓包，要求你按 OPC/DPC 画出信令点拓扑。

```bash
# 逐跳信令点与子系统号
tshark -r ss7.pcap -Y "mtp3 || m3ua" \
  -T fields -e frame.number -e mtp3.opc -e mtp3.dpc -e sccp.called.ssn -e sccp.calling.ssn

# 只看 TCAP 事务与 MAP 操作码
tshark -r ss7.pcap -Y "gsm_map" \
  -T fields -e frame.number -e tcap.otid -e tcap.tid -e gsm_map.opcode -e gsm_map.imsi
```

失败分支：若 `-Y "mtp3"` 无命中但确有 SCTP，说明是 SIGTRAN，改用 `m3ua` 或 `sua` 过滤；若连 SCTP 都没有，则可能是纯 IP 承载的 Diameter，属于第 4 节。

### 2. Global Title 与 GT 翻译：寻址不靠 IP

SS7 的寻址核心是 Global Title（GT），本质是一个 E.164 号码（如 `8613800000000`），由 SCCP 的 GT 字段承载，配合翻译类型（TT）、编号计划（NP）、性质指示（NAI）。信令转接点（STP）做 **GT 翻译**：拿 GT 查表得出下一跳的 DPC + SSN。这就是 SS7 攻击面的根源——**只要能把 GT 写进消息，网络就会替你路由到目标 HLR**，无需知道对方 IP，也无需与目标建立任何认证关系。

CTF 里常让你从抓包中还原"攻击者用了哪个 GT"。GT 一般是 TBCD 编码，数字两两交换半字节，需要还原。

```python
def tbcd_decode(b: bytes) -> str:
    out = []
    for byte in b:
        lo, hi = byte & 0x0F, (byte >> 4) & 0x0F
        if lo != 0x0F:
            out.append(str(lo))
        if hi != 0x0F:
            out.append(str(hi))
    return "".join(out)

# 例：b"\x68\x31\x08\x00\x00\x00\x00" -> "8613800000000"
print(tbcd_decode(bytes.fromhex("68310800000000")))
```

失败分支：解出来是 14 位或 16 位，通常是结尾填充 `0xF` 处理错了，检查是否把 `0xF` 当成数字输出；若解出的 MCC 不存在，可能是抓包方向反了（calling/called 互换）。

### 3. MAP 关键消息：SendRoutingInfo / UpdateLocation / ProvideSubscriberInfo

MAP 是 CTF 电信题的主战场，三条消息几乎覆盖所有题型：

- **SendRoutingInfo（SRI，opcode 22）**：GMSC 问 HLR "这个 MSISDN 现在在哪个 VLR"。回答里带 IMSI 与 MSC 地址。滥用方式：拿手机号换 IMSI，再换位置。
- **UpdateLocation（UL，opcode 2）**：VLR 向 HLR 注册"用户在我这"。滥用方式：伪造 VLR 发 UL，把用户"搬"到攻击者控制的 MSC，从而劫持后续呼叫与短信。
- **ProvideSubscriberInfo（PSI，opcode 70）**：向 VLR 直接索取用户当前的位置信息（LAC/CID、甚至经纬度）。这是"定位用户"类题目的核心消息。

CTF 题面若说"还原用户被跟踪的过程"，就是按 SRI → UL → PSI 的顺序读；若说"短信被劫持"，则看 SRI-SM（SendRoutingInfoForSM，opcode 45）。

```bash
tshark -r map.pcap -Y "gsm_map.opcode == 22 || gsm_map.opcode == 70" \
  -T fields -e frame.time -e ip.src -e ip.dst -e gsm_map.opcode \
  -e gsm_map.msisdn -e gsm_map.imsi -e gsm_map.lac -e gsm_map.cell_id
```

失败分支：字段为空说明 Wireshark 没解到 MAP 层（可能被压缩或分片），退回 `-Y "tcap"` 看 TCAP 是否成对；若是 ANSI 网络（北美），opcode 编号与 ETSI 不同，需换 `ansi_map` 解析器。

### 4. Diameter：SCTP 上的 AVP 与 IMS 节点

4G 用 Diameter 取代了大部分 MAP。承载是 SCTP（部分场景 TCP/TLS），每条消息由 Command Code + Application-Id 标识业务，参数以 AVP（Attribute-Value Pair）树状嵌套，最关键的是 `Session-Id`、`Origin-Host`、`Destination-Realm`、`User-Name`（通常填 IMSI）。

节点角色：MME↔HSS 走 **S6a**（认证向量、位置更新）、I-CSCF/S-CSCF↔HSS 走 **Cx**（IMS 注册与鉴权）、PCRF 相关走 Gx。与 SS7 的等价关系要记牢：ULR/ULA ≈ UpdateLocation，AIR/AIA ≈ SendAuthInfo，IDR/IDA ≈ InsertSubscriberData。

Diameter 的信任模型是**静态对等体（peer）**：双方靠 IP + 配置建立 SCTP 关联，没有应用层证书校验，因此"能连上"就意味着"被信任"。

```bash
# 按 Command Code 区分业务：316=ULR, 318=AIR, 317=UL
tshark -r dia.pcap -Y "diameter.cmd.code == 316" \
  -T fields -e frame.number -e diameter.avp.origin_host \
  -e diameter.avp.destination_realm -e diameter.avp.user_name
```

失败分支：SCTP 多流（multi-streaming）时消息可能被拆分到不同 stream，Wireshark 默认能重组，若显示 `DATA chunk` 未解析，需开启 Diameter 的 SCTP 重组或检查是否走了 TLS（此时只能看握手与长度侧信道）。

### 5. GTP-C 与 GTP-U：APN/GGSN/PDN 与 TEID

GTP 是移动分组网的数据通道。控制面 **GTP-C**（UDP 2123）负责建会话：`Create Session Request` 里携带 IMSI、MSISDN、APN、RAT Type、TEID；用户面 **GTP-U**（UDP 2152）负责搬运真正的用户 IP 包，外层 GTP 头里只有一个 32 位 TEID。

概念串联：UE 通过 APN（接入点名称，如 `cmnet`、`internet`）请求 PDN 连接，GGSN/PGW 分配 IP 并回传 TEID，此后上下行各用一个 TEID 索引隧道。**TEID 是每方向独立的**，配错方向就解不出内层包——这是 CTF 里最常见的卡点。

```bash
# 找控制面会话建立
tshark -r gtp.pcap -Y "gtp.message == 16" \
  -T fields -e ip.src -e ip.dst -e gtp.teid -e gtp.imsi -e gtp.apn

# 解用户面：先取上行 TEID，再按 TEID 过滤
tshark -r gtp.pcap -Y "gtp.teid == 0x0000abcd" -T fields -e ip.src -e data.data
```

失败分支：按 TEID 过滤无结果，多半把上下行 TEID 搞混了（请求里的 TEID 是对方要用的，响应里的才是本端要用的）；若是 GTPv2 且带 `Sequence Number` 重组失败，改用 `-o gtp.reassemble:TRUE`。

### 6. 身份标识：IMSI/MCC-MNC/MSIN、TMSI、IMEI(SV)、Ki/OPc

IMSI 最多 15 位：前 3 位 MCC（国家码，中国 460）、随后 2-3 位 MNC（运营商，如 00/02/07）、剩余 MSIN。CTF 里 IMSI 常以 BCD 出现，且**第一个字节低半字节是长度**（在部分 MAP 编码中），直接按字符串读会多一位。

TMSI 是 VLR 分配的临时标识，4 字节，用于空口寻呼，避免明文广播 IMSI。TMSI 与 IMSI 的映射只存在于 VLR，所以"抓到 TMSI 反推 IMSI"在没有 VLR 数据时不可能——除非流量里有 TMSI Reallocation Command 或附着流程中的明文对照。

IMEI 是设备标识（15 位，含 TAC 与校验位），IMEISV 额外带软件版本（16 位）。Ki/OPc 是 SIM 侧的长期密钥，只存在于 SIM 与 AuC/HSS，空口与核心网流量里**永远不会出现**；CTF 若给你 Ki，通常是让你复现 Milenage 算法算认证向量，而不是从流量里"提取"。

```python
def imsi_mcc_mnc(imsi: str):
    mcc, mnc, msin = imsi[:3], imsi[3:5], imsi[5:]
    return {"MCC": mcc, "MNC": mnc, "MSIN": msin, "len": len(imsi)}

print(imsi_mcc_mnc("460001234567890"))
# {'MCC': '460', 'MNC': '00', 'MSIN': '1234567890', 'len': 15}
```

失败分支：长度为 14 或 16 时，先确认首位是否是 BCD 长度字节或末尾填充；MNC 为三位（如 460015）时不能固定切 2 位，需要按 MCC 查表确定 MNC 长度。

### 7. 空口与加密：Um、RRC、A5/x 系列

GSM 空口称 **Um**，逻辑信道分 BCCH（广播系统信息）、CCCH（寻呼/接入）、SDCCH（信令）、TCH（语音）。SDR 嗅探的第一步永远是**读 BCCH 上的系统信息**：MCC/MNC/LAC/CID 全在这里，拿到它才能判断"这是哪个网络、哪个小区"。LTE 侧对应 RRC 的 SIB1（PLMN、TAC、Cell ID）与 SIB2（接入参数）。

加密算法：GSM 的 A5/0（明文）、A5/1（弱，已被彩虹表攻破）、A5/2（更弱，可实时破）、A5/3/4（基于 KASUMI，较强）；LTE 用 EEA1（SNOW 3G）、EEA2（AES-CTR）、EEA3（ZUC）。CTF 里给一段 A5/1 加密的突发，通常是让你用已知明文（如固定填充）反推密钥流。

```bash
# gr-gsm 侧：先锁定广播信道频率与小区参数
grgsm_livemon_headless -f 935.2M -g 30
# 抓到的 cfile 再用 grgsm_decode 解 BCCH
grgsm_decode -c capture.cfile -f 935.2M -m BCCH -t 0
```

失败分支：解不出 BCCH 多半是频偏或增益不对，先看 `grgsm_livemon` 的星座图；若基站用了跳频（FH），需先解出 MAIO/HSN 才能跟踪，静态频率解码一定失败。

### 8. CTF 场景映射：从 pcap 到结论

把上面拼起来，典型题型就四类：

1. **提取身份**：从 MAP 或 Diameter 中取 IMSI/IMEI，注意 BCD 与 TBCD。
2. **还原流程**：按时间序排 MAP/Diameter 消息，画出"附着/位置更新/短信投递"的时序图。
3. **识别伪基站/拦截**：同一 LAC 下出现异常多的 IMSI 请求、或 Cipher Mode Command 被拒（A5/0 降级），是 GSM 拦截的典型特征。
4. **重建漫游拓扑**：按 MCC/MNC 与信令点地址聚合，画出"用户在哪些网络间迁移"。

```bash
# 一次性把身份与位置字段拉平，便于后续聚合
tshark -r mixed.pcap -Y "gsm_map || diameter" -T fields -E header=y \
  -e frame.time -e ip.src -e ip.dst -e gsm_map.imsi -e gsm_map.lac \
  -e gsm_map.cell_id -e diameter.avp.user_name > flat.tsv
```

失败分支：混合抓包里 MAP 与 Diameter 字段互斥，`-e` 会输出空列，别误判为"没抓到"；先分别过滤验证再合并。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/协议层（MTP3/SCCP/TCAP/MAP 的分层语义、Diameter 的 AVP 与 Command Code、GTP 的 TEID 隧道、TBCD 编码是否仍成立）｜L2 实现/解析层（Wireshark/tshark 字段名、Scapy 的 SCTP 支持、gr-gsm 与 srsRAN 的维护状态）｜L3 工具/环境层（SCTP 重组开关、TLS 加密承载、SDR 硬件与 GNU Radio 版本、仿真网默认 PLMN）｜L4 题型/出题层（CTF 几乎都是「给 pcap 还原身份与流程」，真实攻击需要信令网接入）；L1 由 3GPP 冻结流程保护，L3 决定你能不能把包解开。
- **L1｜SS7 分层与 MAP 三条关键消息**：仍然成立。MTP3 负责送到信令点、SCCP 的 GT 与 SSN 决定落到哪个应用、TCAP 管事务配对、MAP 承载业务语义，这条链在 2G/3G 现网里仍在跑；SendRoutingInfo（opcode 22）、UpdateLocation（opcode 2）、ProvideSubscriberInfo（opcode 70）的语义在 TS 29.002 的 Rel-18（2024-06 冻结）里没有变化，本文按 opcode 读流程的方法可直接套用。
- **L1｜Global Title 与 TBCD 编码**：仍然成立。GT 本质是 E.164 号码，由 SCCP 承载、STP 做 GT 翻译得出下一跳 DPC+SSN，所以「能把 GT 写进消息就被网络送到目标 HLR」这个攻击面根源不变；TBCD 半字节交换与 `0xF` 填充的规则也没变，本文的 `tbcd_decode` 仍是最短路径，解出 14/16 位基本就是填充位算错或 calling/called 反了。
- **L1｜Diameter 的静态对等体信任模型**：条件可用。S6a（MME↔HSS）与 Cx（I-CSCF/S-CSCF↔HSS）仍用 Command Code + Application-Id + AVP 树描述业务，ULR=316、AIR=318、UL=317 这些编号在 TS 29.272 的 Rel-18 里未变；但 2023 年后新建的 5G SA 网络把这块换成了基于 HTTP/2 与 JSON 的 SBA（TS 29.500/29.502 系列），Diameter 只在 4G 与互通场景保留，题目给「5G 核心网」时先找 HTTP/2。
- **L1｜GTP-U 的 TEID 与 5G 的沿用**：仍然成立。GTP-C 走 UDP 2123、GTP-U 走 UDP 2152，外层 GTP 头里 32 位 TEID 每方向独立，请求里的 TEID 是给对方用的、响应里的才是本端用，这条判据在 GTPv2（TS 29.274）与 5G 的 N3 接口（TS 29.281）上都成立；CTF 里按 TEID 过滤解不出内层包，九成仍是上下行搞混。
- **L2｜tshark 的 telecom 字段名**：条件可用。`gsm_map.opcode`、`gsm_map.imsi`、`diameter.cmd.code`、`diameter.avp.user_name`、`gtp.teid`、`gtp.message` 这些字段在 Wireshark 4.6.x（2026）里仍在，但字段树随版本增删（如 AVP 子字段的命名），写脚本前用 `tshark -G fields | grep -E 'gsm_map|diameter|gtp'` 现场核对一次；本文所有 `-e` 列表都应以实测为准，硬编码字段名的脚本换个镜像就全空。
- **L2｜Scapy 对 SCTP/Diameter 的支持**：窗口收窄。Scapy 至今没有完整的 Diameter 层，只能把 SCTP chunk 的 payload 当字节切 AVP，本文示例里靠 `\x00\x00\x01\x1c` 粗略找 ULR 就是这种妥协；2023 年后的 Scapy 2.5/2.6 对 SCTP 的 `chunks` 解析更稳，但多流重组仍不如 Wireshark，生产性脚本建议先 `tshark -T fields` 导出再处理。
- **L3｜gr-gsm 与 srsRAN 的维护状态**：窗口收窄。gr-gsm 长期低维护，GNU Radio 3.10（2022）之后 OOT 模块要重编译，2023 年后不少镜像里 `grgsm_decode` 直接缺失；它只解 GSM，LTE/5G 要走 srsRAN Project 或 QCSuper。题目若给 `.cfile`/IQ 采样，先确认工具链能不能跑，再谈 FCCH/SCH 同步，否则整条 SDR 路线是空的。
- **L3｜SCTP 重组与 TLS 承载**：条件可用。DiamTeter 与 MAP-over-SIGTRAN 经常跨 chunk 分片，Wireshark 默认能重组，但 `-T fields` 导出时若显示 `DATA chunk` 未展开就要手动开重组，或改用 `-2` 两遍解析；2023 年后运营商侧越来越多把 Diameter 放到 TLS 上，此时只剩握手与长度侧信道，本文的 AVP 路线直接失效，报告里应明确写「信令加密，只能做元数据分析」。
- **L3｜仿真网默认 PLMN**：仍然成立。Osmocom、srsRAN 生成的流量里 PLMN 常是 `00101`（3GPP 测试网），LAC/CID 也常是默认值；拿它去查真实运营商归属会得到空结果，本文「把测试 PLMN 当真实运营商」这条易错点在 2024 年后的实验网镜像里依旧高频，判据是 MCC/MNC 查表无归属且所有小区参数完全相同。
- **L4｜题型从「还原流程」扩展到「隐私机制」**：仍然成立但重心变化。2019 年前后题目多是「按 SRI→UL→PSI 还原跟踪过程」，2023 年后开始出现 5G 的 SUCI/SUPI 公钥封装（ECIES）与 Milenage 认证向量计算，考的是「为什么 IMSI 不再明文」；遇到给 Ki/OPc 的题，正确路线是按 Milenage 复现向量，而不是在流量里找密钥，因为 Ki 永远不会出现在空口与核心网流量里。
- **验证**：`tshark -G protocols | grep -Eic 'gsm_map|diameter|gtp'` 应返回非零，确认三套解析器都在；再对样本 pcap 跑 `tshark -r x.pcap -Y "gsm_map.opcode == 22 || diameter.cmd.code == 316 || gtp.message == 16" -T fields -e frame.number -e ip.src -e ip.dst` 能出非空行，且 `tshark -r x.pcap -q -z io,phs` 里出现对应协议层，才说明本文的字段路径在当前 Wireshark 版本上成立。

## 攻击链与解题流程

### Step 1：识别承载与协议族

**目的**：确定是 SS7（MTP3/M3UA）、Diameter（SCTP）还是 GTP（UDP），决定后续用哪套字段。

**命令**：

```bash
tshark -r target.pcap -q -z io,phs
capinfos target.pcap
```

**失败分支**：`io,phs` 里没有预期协议，检查是否封装在 GRE/VXLAN 里；若是加密的 SCTP/TLS，转到"只能做元数据分析"的分支（时间、长度、方向）。

### Step 2：抽取身份标识并做编码还原

**目的**：拿到 IMSI/IMEI/MSISDN，纠正 BCD/TBCD 错位。

**命令**：

```bash
tshark -r target.pcap -Y "gsm_map.imsi || diameter.avp.user_name" \
  -T fields -e frame.number -e gsm_map.imsi -e diameter.avp.user_name | sort -u
```

**失败分支**：字段为空但流量里明明有 15 位数字串，用 `strings -n 12` 兜底，再人工判断是 IMSI 还是时间戳。

### Step 3：还原业务时序

**目的**：按 TCAP 事务 ID 或 Diameter Session-Id 配对请求/响应，排出完整流程。

**命令**：

```bash
tshark -r target.pcap -Y "tcap || diameter" -T fields \
  -e frame.time -e tcap.otid -e tcap.tid -e diameter.avp.session_id \
  -e diameter.cmd.code -e gsm_map.opcode | sort -k2
```

**失败分支**：otid/tid 不成对，说明抓包不完整（只抓到单方向），此时只能靠时间邻近性推断配对，并在结论里标注"配对不确定"。

### Step 4：定位用户与重建拓扑

**目的**：把 LAC/CID 与 MCC/MNC 聚合，得出"用户在哪个网络、哪个小区"。

**命令**：

```bash
tshark -r target.pcap -Y "gsm_map.lac || gsm_map.cell_id" -T fields \
  -e frame.time -e gsm_map.imsi -e gsm_map.lac -e gsm_map.cell_id \
  | awk -F'\t' '{print $2"\t"$3"\t"$4}' | sort | uniq -c | sort -rn
```

**失败分支**：LAC/CID 为 0 或全同，可能是实验室仿真环境（如 Osmocom 默认值），此时拓扑结论无意义，需在题解里说明。

### Step 5：得出 CTF 结论并交叉验证

**目的**：把前面的事实收敛成 flag 或答案，做一次反向验证。

**命令**：

```bash
# 用独立过滤器复核关键事实，避免单一解析器误导
tshark -r target.pcap -Y "frame.number == 128" -V | head -80
```

**失败分支**：复核结果与前面矛盾，优先信 `-V` 的逐字节展开；若仍矛盾，说明前面用了错误的解码偏好（如把 TBCD 当 ASCII），回 Step 2。

## 常见变体与绕过

- **编码变体**：IMSI 可能是 TBCD、BCD、甚至 ASCII 十进制字符串；同一题目里三种混用很常见，别假设全局统一。
- **承载变体**：SS7 可能走 M2PA/M3UA/SUA 三种 SIGTRAN 适配层，过滤器要相应换成 `m2pa`/`m3ua`/`sua`。
- **分片与重组**：SCTP 多流 + Diameter 大 AVP 会导致单帧不完整，必须先开启重组再读字段。
- **仿真环境**：Osmocom、srsRAN 生成的流量里 PLMN 常是 `00101`（测试网），不要当成真实运营商去查归属。
- **加密降级**：伪基站题会给 A5/0 或 A5/2 的 Cipher Mode Command，看到"算法字段为 0"就是明示。
- **时间戳陷阱**：抓包时间可能是本地时区，跨时区漫游题要注意 UTC 与本地时间差。
- **NEA/EEA 混淆**：5G 的 NEA 与 4G 的 EEA 编号相近但算法不同（NEA3 = ZUC），别直接套用。

## 工具与脚本模板

**Wireshark 解析开关**：确保 `ss7`、`diameter`、`gtp`、`sctp` 解析器启用；SCTP 需在 Preferences 里勾选 "Reassemble SCTP fragments"。

**tshark 常用过滤器模板**：

```bash
# SS7/MAP：位置更新（opcode 2）
tshark -r x.pcap -Y "gsm_map.opcode == 2"

# Diameter：S6a 的 ULR（316）
tshark -r x.pcap -Y "diameter.cmd.code == 316"

# GTP：用户面内层 HTTP
tshark -r x.pcap -Y "gtp && ip.proto == 6"
```

**Python + Scapy 处理 SCTP/Diameter**（Scapy 对 Diameter 支持有限，常需手工切 AVP）：

```python
from scapy.all import rdpcap, SCTP, IP

pkts = rdpcap("dia.pcap")
for p in pkts:
    if SCTP in p:
        for chunk in p[SCTP].chunks:
            payload = bytes(chunk)
            if b"\x00\x00\x01\x1c" in payload[:8]:  # 粗略找 ULR
                print(p[IP].src, p[IP].dst, payload[:32].hex())
```

**gr-gsm 路径**：`grgsm_livemon_headless` 收 IQ → `.cfile` → `grgsm_decode -m BCCH` 解系统信息 → `grgsm_decode -m SDCCH8` 解信令。注意 gr-gsm 对 4G/5G 无效，LTE 侧要用 srsRAN 或 QCSuper。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 TBCD 当 ASCII 读 | IMSI 形如 `64100032547698` | 每字节半字节交换后再拼接，去掉 `0xF` 填充 |
| 混淆上下行 TEID | 按 TEID 过滤解不出内层包 | 请求里的 TEID 是给对方用的，响应里的才是本端 |
| 认为 SCTP 一定解析 | 显示 `DATA chunk` 未展开 | 开启 SCTP 重组，或确认是否 TLS 加密 |
| 把测试 PLMN 当真实运营商 | MCC/MNC 查不到归属 | `00101` 是 3GPP 测试网，仿真环境默认值 |
| 用 gr-gsm 解 LTE | 完全无输出 | gr-gsm 仅 GSM，LTE 用 srsRAN/QCSuper |
| 认为能从流量取 Ki | 找不到 Ki/OPc 字段 | Ki 只在 SIM 与 AuC，需用 Milenage 复现 |
| 忽略抓包方向 | 只有请求没有响应 | 检查是否单方向镜像，结论需标注不完整 |
| MAP 与 Diameter 混读 | 合并后字段大量为空 | 先分别过滤验证，再按时间合并 |

## 进阶方向

- 研究 5G SBA（基于服务的架构）下的 N11/N12 接口，HTTP/2 + JSON 取代了 Diameter，攻击面从 SCTP 转向 API 网关与 OAuth2。
- 深入 SUCI/SUPI 的隐私保护机制，理解为什么 5G 用公钥加密 IMSI（ECIES），以及归属链路可被运营商反解。
- 学习 Osmocom 全家桶自建实验网（OsmoBTS/OsmoMSC/OsmoHLR），在本地复现 MAP 全流程，比读抓包快得多。
- 研究 GTP 的已知漏洞族（如 TEID 可预测、GTP-U 反射放大），理解运营商边界防火墙为何要过滤 2152。
- 关注 GSMA 的 FS.11 / FS.19 等基线规范，它们定义了运营商侧应部署的 SS7/Diameter 防火墙规则集，是判断"哪些攻击在现实中可行"的依据。

## 参考来源

1. 3GPP 官方规范站点（TS 29.002 MAP、TS 29.272 S6a、TS 29.274 GTPv2）— https://www.3gpp.org/ — 访问于 2026-12-09
2. Wikipedia: Signalling System No. 7 — https://en.wikipedia.org/wiki/Signalling_System_No._7 — 访问于 2026-12-09
3. GSMA 官方站点（安全基线 FS.11/FS.19 等文档入口）— https://www.gsma.com/ — 访问于 2026-12-09
4. Wireshark 官方站点（SS7/Diameter/GTP 解析器文档）— https://www.wireshark.org/ — 访问于 2026-12-09
5. Osmocom 项目（开源 GSM 核心网与 gr-gsm 工具链）— https://osmocom.org/ — 访问于 2026-12-09
6. Scapy 官方文档（SCTP/GTP 层构造与解析）— https://scapy.readthedocs.io/ — 访问于 2026-12-09
