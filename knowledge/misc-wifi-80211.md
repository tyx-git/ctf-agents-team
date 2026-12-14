---
title: CTF Misc - Wi-Fi/802.11 取证与攻击：帧结构、WPA2 握手与解密
categories: ["misc"]
topics:
  - 802.11 MAC 头与三类帧（管理/控制/数据）
  - Beacon/Probe 与信息元素解析
  - WPA2 四步握手 EAPOL 与 PMKID
  - PMK/PTK 推导与 hashcat 22000
  - monitor 模式抓包与解密回放
signals:
  - pcap
  - "802.11"
  - wlan
  - eapol
  - wpa
  - handshake
  - aircrack
  - pmkid
load_when: 题目给出 Wi-Fi 抓包（pcap/pcapng，radiotap 或 802.11 链路）、提示 SSID/密码/隐藏网络，或要求从加密流量里恢复 flag。
---

# CTF Misc - Wi-Fi/802.11 取证与攻击：帧结构、WPA2 握手与解密

> **适用版本**: IEEE 802.11-2020/ax，Wireshark 4.2+，aircrack-ng 1.7，hcxdumptool 6.3，hashcat 6.2+，Linux 5.15+ mac80211
> **最后更新**: 2026-12-04
> **覆盖**: 802.11 帧类型与子类型、Beacon/Probe 信息元素、WPA2 四步握手与 PMKID、PMK/PTK/GTK 推导、monitor 抓包、解密与隐藏载荷
> **参考**: IEEE 802.11 标准、Wireshark wlan/eapol 字段参考、hashcat 示例哈希、aircrack-ng 文档

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [MAC 头与帧分类](#mac-头与帧分类)
  - [管理帧与信息元素](#管理帧与信息元素)
  - [WPA2 四步握手与 EAPOL-Key](#wpa2-四步握手与-eapol-key)
  - [PMK/PTK/GTK 推导](#pmkptkgtk-推导)
  - [PMKID 与无握手攻击](#pmkid-与无握手攻击)
  - [monitor 模式与信道](#monitor-模式与信道)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Wi-Fi 题的入口是**先判层**：radiotap+802.11（monitor 原始空口）、Ethernet 伪头、还是裸帧带 4 字节 FCS。层判错则所有过滤器失效。其次是判**加密状态**：明文、WEP、WPA2-PSK、WPA3-SAE，四条路完全不同。

第一信号：

- `capinfos` 显示链路类型 `DLT_IEEE802_11`(105)、`DLT_IEEE802_11_RADIO`(127) 或 `_RADIO_AVS`(163)。
- Wireshark 协议列出现 `802.11`/`802.11 radiotap`/`EAPOL`/`WPA Key Data`。
- `wlan.fc.type_subtype == 0x08` 能出大量 Beacon，说明有完整空口环境。
- 附件名含 `wpa`、`handshake`、`mon0`、`airodump`，或伴随 `.hccapx`/`.22000`。
- 题干提到 SSID、BSSID、隐藏网络、WPS PIN、企业认证、Portal 登录。
- `eapol` 帧数 ≥ 4 且成对出现 = 有可破解的四步握手。

五分钟检查清单（可直接复制）：

```bash
capinfos -t cap.pcap | head -5                 # 链路类型 105/127 才是空口
tshark -r cap.pcap -Y 'wlan.fc.type_subtype==0x08' -c 1 -V | head -40
tshark -r cap.pcap -Y 'wlan.ssid' -T fields -e wlan.bssid -e wlan.ssid | sort -u
tshark -r cap.pcap -Y 'eapol' -T fields -e frame.number -e wlan_rsna_eapol.keydes.msgnr
aircrack-ng cap.pcap                            # 是否识别出握手
hcxpcapngtool -o out.22000 cap.pcapng           # 转 hashcat 格式
```

现象 → 推断：

| 现象 | 推断 | 下一步 |
|---|---|---|
| 只有 Beacon/Probe，无数据帧 | 被动扫描抓包 | 找 SSID/隐藏网络/vendor IE 隐藏串 |
| 有 4 条 EAPOL 且 msg 1-4 | 完整握手 | 字典爆破 PSK，再解密 |
| 只有 msg 1 且有 RSN PMKID | PMKID 攻击可用 | 直接 22000 爆破，无需握手 |
| 数据帧 `protected=1` 全随机 | CCMP 加密 | 必须先拿 PSK 才能看明文 |
| EAPOL 出现 `WPA Key Data` | 组播密钥分发 | 解出 GTK 才能解广播帧 |
| 出现 SAE Commit/Confirm | WPA3 | 无法离线爆破，转找旁路 |

## 核心知识点

### MAC 头与帧分类

802.11 MAC 头（管理/数据帧）24 字节起，小端序：

```
+0 FC(2)  +2 Duration(2)  +4 A1(6,RA)  +10 A2(6,TA)  +16 A3(6,BSSID/DA)  +22 SeqCtl(2)
+24 A4(6)          仅 ToDS=1 && FromDS=1（WDS）
+30 QoS Control(2) Subtype 高位为 1 的数据帧（0x28/0x2c）
+32 HT Control(4)  FC 的 Order(bit15)=1 时
```

FC 位域：bit0-1 协议版本、bit2-3 Type、bit4-7 Subtype、bit8 ToDS、bit9 FromDS、bit10 MoreFrag、bit11 Retry、bit12 PwrMgmt、bit13 MoreData、bit14 Protected、bit15 Order；SeqCtl 的 bit0-3 为分片号、bit4-15 为序号。

Type/Subtype 关键值（`wlan.fc.type_subtype` = (Type<<2)|Subtype）：

- 管理（Type=0）：`0x00` AssocReq、`0x01` AssocResp、`0x04` ProbeReq、`0x05` ProbeResp、`0x08` Beacon、`0x0a` Disassoc、`0x0b` Auth、`0x0c` Deauth、`0x0d` Action。
- 控制（Type=1）：`0x1b` RTS、`0x1c` CTS、`0x1d` ACK、`0x18/0x19` BlockAckReq/Ack、`0x1a` PS-Poll。
- 数据（Type=2）：`0x20` Data、`0x24` Null、`0x28` QoS Data、`0x2c` QoS Null；Type=3 起为 DMG/EHT 扩展帧。

控制帧仅 10 字节（FC+Duration+RA），除末尾 FCS 外无载荷。空口帧末 4 字节是 FCS（CRC-32），tshark 记为 `wlan.fcs`；伪造帧需重算，或置坏后用 `wlan.fcs_bad` 区分。

### 管理帧与信息元素

Beacon/ProbeResp 帧体：TSF 8 字节（微秒）、Beacon Interval 2 字节（单位 TU=1024 µs，常见 100）、Capability 2 字节（bit0 ESS、bit4 Privacy=加密标志、bit5 Short Preamble），随后是**信息元素链** `Tag(1)+Length(1)+Value(Length)`。

CTF 里最常读的 IE：

- `0` SSID：长度 0 = 隐藏网络（SSID 会出现在 ProbeReq/AssocReq）。
- `3` DS Parameter Set：值 1 字节即信道号（2.4G）。
- `48`(0x30) RSN：组播/单播套件、AKM、RSN Capabilities、PMKID 列表。
- `221`(0xDD) Vendor Specific：`OUI(3)+类型(1)+数据`；WPS 为 `00:50:F2:04`，厂商隐藏串常塞这里。
- `191`(0xBF) VHT、`255`(0xFF) Extension（HE/EHT Capabilities）。

Privacy 位是"这网加密没"的最快判据；WPA2/WPA3 过渡模式会同时出现 AKM `00:0F:AC:2`（PSK）与 `00:0F:AC:8`（SAE）。

### WPA2 四步握手与 EAPOL-Key

EAPOL 帧：Ethertype `0x888E`，EAPOL 头 `Version(1) + Type(1) + Length(2)`，Type=3 即 EAPOL-Key。EAPOL-Key 体（RSN Key Descriptor v2）字段偏移：

```
+0 Descriptor Type(1)  2=RSN, 254=WPA1    +1 Key Information(2)   +3 Key Length(2)
+5 Replay Counter(8)    +13 Key Nonce(32) +45 Key IV(16)  +61 Key RSC(8)
+69 Key ID(8)           +77 Key MIC(16)   +93 Key Data Len(2)  +95 Key Data(n)
```

Key Information 位：bit3 Key Type（1 成对/0 组播）、bit6 Install、bit7 ACK、bit8 MIC、bit9 Secure、bit10 Error、bit11 Request、bit12 Encrypted Key Data、bit13 SMK。Key Data 里的 KDE 为 `dd` + len + OUI `00:0f:ac` + 类型（4=GTK）。

四次消息语义（`wlan_rsna_eapol.keydes.msgnr`）：msg1 AP→STA 只带 ANonce；msg2 STA→AP 带 SNonce+MIC；msg3 AP→STA 带 ANonce+MIC+加密 GTK；msg4 STA→AP 带 MIC 无 Key Data。**字典破解只需 msg1 的 ANonce + msg2 的 SNonce/MIC + SSID**。

### PMK/PTK/GTK 推导

```
PMK  = PBKDF2-HMAC-SHA1(passphrase, SSID_raw, 4096, 32)      # SSID 按原始字节，不做 UTF-8 归一化
PTK  = PRF-512(PMK, "Pairwise key expansion",
               Min(AA,SPA)‖Max(AA,SPA)‖Min(ANonce,SNonce)‖Max(ANonce,SNonce))   # HMAC-SHA1 迭代
CCMP-128：KCK=PTK[0:16]  KEK=PTK[16:32]  TK=PTK[32:48]
PMKID = HMAC-SHA1-128(PMK, "PMK Name"‖AA‖SPA)[:16]
```

AES-256（AKM 9）改用 SHA-384 PRF、PTK 长 64 字节、TK 48 字节（**需实测**：厂商对 TK 位宽处理有差异，先拿一帧已知明文验证）。GTK 由 AP 随机生成、用 KEK 按 NIST AES Key Wrap（RFC 3394）包裹后放进 msg3 的 Key Data 下发，**不要自己推导**（**仅推测**：部分实现走 KDF 派生 GTK，解不开时先怀疑这点）。

### PMKID 与无握手攻击

AP 在 msg1（或 AssocReq 的 RSN IE）可能携带 PMKID，只依赖 PMK 与两个 MAC，**不抓到任何 EAPOL 就能离线爆破**。hashcat 22000 一行两种形态：

```
WPA*01*PMKID*MAC_AP*MAC_STA*ESSID_HEX***            # PMKID
WPA*02*MIC*MAC_AP*MAC_STA*ESSID_HEX*NONCE_AP*EAPOL_CLIENT*MESSAGEPAIR
```

`MESSAGEPAIR` 低 4 位标明用 msg1+2 还是 msg3+4 组合，`0x80` 位表示 AP 侧 nonce 取自 Beacon/ProbeResp。旧 `2500`(.hccapx)、`16800`(PMKID) 已被 22000 统一取代。

### monitor 模式与信道

```bash
sudo iw dev wlan0 interface add mon0 type monitor
sudo ip link set mon0 up
sudo iw dev mon0 set channel 6         # 2.4G：1-13，2412+5*(ch-1)
sudo iw dev mon0 set freq 5180 HT20    # 5G 需同时给带宽
```

抓包必须锁在被测 BSS 主信道，否则只收到 Beacon 收不到数据帧；hop 1/6/11 多信道会丢帧、拼不出握手。radiotap 的 `radiotap.channel.freq` 是判断"抓包机究竟在哪个信道"的唯一凭据。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（802.11 帧格式与 WPA2 密钥推导是否还成立）｜L2 实现/库层（hashcat、aircrack-ng、hcxdumptool、Wireshark 的具体版本行为）｜L3 工具/环境层（Linux mac80211、监管域、网卡驱动、CTF 容器是否给无线设备）｜L4 题型/出题层（题面给的是离线 pcap 还是要求现场抓包）；越靠 L1 越稳，越靠 L3 越容易被驱动与内核版本整体带走。
- **L1｜MAC 头与三类帧**：仍然成立。24 字节基础头、FC 位域、`(Type<<2)|Subtype` 的 `wlan.fc.type_subtype` 取值在 802.11-2020/ax 之后未变，`0x08` Beacon、`0x28` QoS Data、`0x1c` CTS 这些过滤常客到 2026 年仍可直接用；EHT 只新增 Type=3 的扩展帧，不影响正文的判据表。
- **L1｜WPA2 四步握手与 PMK/PTK 推导**：仍然成立。PBKDF2-HMAC-SHA1(passphrase, SSID_raw, 4096, 32) 与 PRF-512 的 `Min(AA,SPA)‖Max(AA,SPA)‖Min(ANonce,SNonce)‖Max(ANonce,SNonce)` 输入顺序没变，只要 msg1 的 ANonce 与 msg2 的 SNonce/MIC 成对就能离线验证；正文强调的"SSID 按原始字节、不做 UTF-8 归一化"仍是字典不命中的头号原因。
- **L1｜PMKID 无握手攻击**：仍然成立。`PMKID = HMAC-SHA1-128(PMK, "PMK Name"‖AA‖SPA)[:16]` 自 2018 公开以来没有变化，AP 在 msg1 或 RSN IE 里带出即可离线爆破；WPA3 过渡模式同时广播 PSK 与 SAE AKM 的 AP 往往仍带 PMKID，这是 2023 年后少数还能出成题的口子。
- **L1｜WPA3-SAE 与 802.11w PMF**：已失效（对本文的抓握手路线）。Wi-Fi 6/6E 认证要求 PMF，`aireplay-ng --deauth` 赶不下客户端，正文 Step 4 的"deauth 补抓"在启用了 PMF 的网络上直接不成立；SAE 的 Dragonfly 握手不能离线验证，字典爆破对纯 WPA3 无效，只能转找降级或 PSK 泄露。
- **L2｜hashcat 的 22000 模式**：仍然成立。6.0 起引入 `WPA*01/02` 单行格式，6.2+ 成为唯一推荐入口，旧的 2500（.hccapx）与 16800（PMKID）仅保留作兼容；正文 `hashcat -m 22000 hs.22000 rockyou.txt -O -w 3` 的命令到 2026 年仍可直接用，具体模式增删以 hashcat 示例哈希页为准。
- **L2｜hcxdumptool / hcxpcapngtool 6.3**：条件可用。6.x 把大量命令行选项改过一轮，老脚本里的 `--enable_status=1` 在新版可能被判为未知参数而静默产出空 pcapng；抓包前先跑 `hcxdumptool --help` 对齐选项，转格式时再确认 `hcxpcapngtool -o` 的反向参数名是否仍为 `-E`。
- **L2｜aircrack-ng 1.7**：条件可用。1.7（2022）仍是各发行版主仓库版本，`-w` 字典路线与握手识别可用，但对 802.11ax 的 radiotap 扩展字段与 6GHz 信道解析不完整；遇到 HE/EHT 抓包优先用 hcxtools 转 22000，不要指望 aircrack 报出正确的握手状态。
- **L2｜Wireshark 4.2+ 的 wlan 解密 UAT**：仍然成立。`uat:80211_keys:"wpa-pwd","密码:SSID"` 的字符串格式与 `wlan.enable_decryption` 偏好名未变，命令行 `-o` 覆盖仍有效；4.4 之后只是新增 802.11be 字段，正文 Step 5 的 `tshark -o ... -Y 'http.request'` 写法不用改。
- **L3｜Linux mac80211 的 monitor 接口与监管域**：条件可用。`iw dev wlan0 interface add mon0 type monitor` 在 5.15–6.x 内核上仍有效，但 NetworkManager 会抢回接口、部分驱动把名字改成 `wlan0mon`；5GHz/6GHz 的可用信道受 `iw reg set` 与网卡固件限制，6GHz 还绑定 WPA3 与 PMF，正文的 `set freq 5180 HT20` 在部分新驱动上需要显式给 `HT20/HE20` 带宽参数，实际范围以 `iw phy` 的信道表为准；容器里通常没有 `CAP_NET_ADMIN` 与无线设备，现场抓包基本只能在裸机或 USB 网卡直通下做。
- **L4｜题型**：仍然成立但重心转向取证。2023 年后的 Wi-Fi 题多是"给 pcap 加弱口令字典，解密后从 HTTP 请求里取 flag"，现场攻击类基本退出 CTF；判据是有完整 4 条 EAPOL 且 msg1 与 msg2 成对，而不是手里有没有无线网卡。
- **验证**：`tshark -r cap.pcap -Y 'eapol' -T fields -e wlan_rsna_eapol.keydes.msgnr` 应输出 1/2/3/4 四条，`hcxpcapngtool -o out.22000 cap.pcapng` 能产出非空文件，`hashcat -m 22000 out.22000 --show` 命中后再用 `-o wlan.enable_decryption:TRUE` 解出明文——三段都过才算当前工具链下这条链仍成立。

## 攻击链与解题流程

### Step 1 定层与清点

前提：pcap/pcapng 可读。

```bash
capinfos -t -c cap.pcap
tshark -r cap.pcap -q -z io,phs | head -20
```

失败分支：链路类型显示 Ethernet(1) 但字节流明显是空口 → `editcap -T ieee802_11` 重封；裸帧无 radiotap 时用 `-T ieee802_11_radio` 会整体错位，必须用 `-T ieee802_11`。

### Step 2 提取 SSID/BSSID/信道

```bash
tshark -r cap.pcap -Y 'wlan.fc.type_subtype==0x08' -T fields \
  -e wlan.bssid -e wlan.ssid -e wlan.ds.current_channel -e wlan.fixed.capabilities.privacy | sort -u
tshark -r cap.pcap -Y 'wlan.fc.type_subtype==0x04 && wlan.ssid' \
  -T fields -e wlan.ta -e wlan.ssid | sort -u     # 隐藏 SSID 从 ProbeReq 捞
```

失败分支：SSID 为空但确有流量 → 隐藏网络，改看 AssocReq(`0x00`) 的 SSID；连 AssocReq 都没有就按 tag0 长度 0 结合题干猜字典。

### Step 3 导出手握并破解

```bash
hcxpcapngtool -o hs.22000 -E essid_list.txt cap.pcapng
aircrack-ng -w rockyou.txt -e "MySSID" cap.pcap     # 传统路线
hashcat -m 22000 hs.22000 rockyou.txt -O -w 3
hashcat -m 22000 hs.22000 -a 3 '?d?d?d?d?d?d?d?d'   # 纯数字 PIN 场景
```

前提：msg1+msg2 或 msg2+msg3 成对。失败分支：`no hashes found` 说明只有 msg3+msg4（缺 ANonce/SNonce），回 Step 4 补抓；握手齐但爆破不出 → 加 `-r best64.rule`，或用 `xxd` 核对 SSID 原始字节是否有不可见字符。

### Step 4 现场重放补抓（有无线网卡时）

```bash
sudo airmon-ng start wlan0
sudo airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w cap mon0
sudo aireplay-ng --deauth 5 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 mon0
sudo hcxdumptool -i mon0 -o dump.pcapng --enable_status=1   # PMKID 优先
```

失败分支：802.11w PMF 让 deauth 无效 → 被动等重连，或 `--deauth 0` 只监听；`mon0` 报 `Operation not permitted` 表示网卡驱动不支持 monitor。

### Step 5 解密与取明文

Wireshark GUI：Preferences → Protocols → IEEE 802.11 → Edit → `wpa-pwd`，值 `密码:SSID`。命令行等价（`wpa-pmk` 形态填 PMK 十六进制可省 PBKDF2）：

```bash
tshark -r cap.pcap -o wlan.enable_decryption:TRUE \
  -o 'uat:80211_keys:"wpa-pwd","Passw0rd:MySSID"' \
  -Y 'http.request || ftp || data' -T fields -e frame.number -e _ws.col.Info
```

失败分支：解出全是 `Malformed` → 多因只给 PMK 未给 SSID，或 TKIP/CCMP 混用；广播/组播帧解不出 → GTK 未解，查 msg3 Key Data 是否被正确解包。

### Step 6 隐藏载荷与旁路

```bash
tshark -r cap.pcap -Y 'wlan.fc.type_subtype==0x08' -T fields -e wlan.tag.number -e wlan.tag.length | sort | uniq -c
tshark -r cap.pcap -Y 'wlan.tag.number==221' -T fields -e wlan.tag.oui -e data.data
strings -n 6 cap.pcap | grep -Ei 'flag\{|ctf|key='
```

失败分支：strings 全空 → 载荷按位藏在 Seq Control 或 Duration 字段（**仅推测**：这类隐写需按题干提示的位宽手工抽），写脚本按 `wlan.seq` 低位重组字节。

## 常见变体与绕过

- **WEP**：`aircrack-ng -n 64/128`，IV 抓够（>2 万）即可，或 ARP 重放加速。
- **WPA3-SAE**：Dragonfly 握手不可离线验证，字典无效 → 走降级（广播 WPA2 过渡 AP）或找 PSK 泄露。
- **企业 802.1X**：EAP 里常有明文 identity，PEAP/MSCHAPv2 可离线爆破（`asleap`/hashcat 5500）。
- **WPS**：`reaver -i mon0 -b BSSID -vv` 或 `bully`；锁 PIN 后走 `--pixie-dust`（离线秒级）。
- **隐藏 SSID**：Beacon 的 tag 0 长度为 0，但 ProbeResp/AssocReq 会明文带出。
- **karma/伪造 AP**：同一 BSSID 的 Beacon 出现矛盾 IE 即疑似伪造，flag 常在 Portal 页面。
- **塞非 802.11 数据**：`wlan.fc.type==3` 扩展帧或 `data.data` 尾部附加 payload。

## 工具与脚本模板

```bash
#!/bin/bash
# 一键：清点 → 握手 → 转 hashcat → 爆破
set -e
cap=${1:-cap.pcapng}
capinfos -t "$cap" | head -3
tshark -r "$cap" -Y 'eapol' -T fields -e frame.number -e wlan_rsna_eapol.keydes.msgnr
hcxpcapngtool -o "${cap%.*}.22000" -E "${cap%.*}.essid" "$cap" || true
aircrack-ng -w /usr/share/wordlists/rockyou.txt "$cap" | tail -20
```

```python
#!/usr/bin/env python3
# 由 SSID+候选口令算 PTK，对照 Wireshark 解出的 TK 是否一致
import hashlib, hmac, sys

def prf512(pmk, label, data):
    out, i = b"", 0
    while len(out) < 64:
        out += hmac.new(pmk, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]

def ptk(pwd, ssid, aa, spa, an, sn):
    key = hashlib.pbkdf2_hmac("sha1", pwd.encode(), ssid, 4096, 32)
    d = min(aa, spa) + max(aa, spa) + min(an, sn) + max(an, sn)
    return prf512(key, b"Pairwise key expansion", d).hex()

ssid = sys.argv[1].encode()
aa, spa, an, sn = (bytes.fromhex(x) for x in sys.argv[2:6])
for p in open(sys.argv[6], encoding="utf-8", errors="ignore"):
    print(p.strip(), ptk(p.strip(), ssid, aa, spa, an, sn))
```

脚本只算 PTK、不校验 MIC；判口令命中需对整帧 EAPOL-Key（MIC 置零）做 `hmac.new(ptk[:16], frame, sha1).digest()[:16]` 比对（**需实测**：WPA1 与 RSN v2 对 MIC 覆盖起点的界定不同）。

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| `hcxpcapngtool` 无输出 | 缺成对 EAPOL 或链路类型不识别 | `tshark -Y eapol -T fields -e keydes.msgnr` 看 1&2/2&3 是否齐 |
| aircrack 报字典未命中但密码在表里 | SSID 大小写/不可见字节不一致 | `xxd` 看 Beacon tag0 原始字节，别信终端显示 |
| 解密后仍 Malformed | 只填 PMK 未填 SSID，或 TKIP/CCMP 选错 | 换 `wpa-pwd` 重试，比对 RSN IE 的组播套件 |
| msg1 无 ANonce | 抓包开始太晚 | 补抓，或改看 PMKID |
| 广播帧解不出、单播正常 | GTK 未解 | 查 msg3 Key Data 的 `dd` KDE，用 KEK 做 RFC3394 解包 |
| `set channel` 报 Device busy | 接口未 down 或仍 managed | `ip link set mon0 down` 后重设 |
| FCS 校验失败 | radiotap 标志与实际不符 | `tshark -T fields -e wlan.fcs.status`，必要时 `editcap --discard-fcs` |

确认假设：解出的 HTTP 请求行与目标一致（如 `GET /flag`）= 密钥正确；msg1 与 msg3 的 ANonce 相同 = 同一会话。

## 进阶方向

- WPA3 SAE Dragonfly 握手与降级攻击（H2E vs hunting-and-pecking）。
- 802.11w PMF/BIP 对 deauth 与伪造管理帧的影响。
- 802.11ax OFDMA 与 6GHz（WPA3 强制）下的抓包信道差异。
- 空口侧信道：CSI 提取、beacon 时间戳隐写。
- WIDS 检测规则：用 `wlan.fc.retry==1` 高频帧判定泛洪。

## 参考来源

- [Wireshark Display Filter Reference: IEEE 802.11 wireless LAN](https://www.wireshark.org/docs/dfref/w/wlan.html)（访问于 2026-12-04）
- [Wireshark Display Filter Reference: EAPOL](https://www.wireshark.org/docs/dfref/e/eapol.html)（访问于 2026-12-04）
- [hashcat example hashes（22000/2500/16800 格式说明）](https://hashcat.net/wiki/doku.php?id=example_hashes)（访问于 2026-12-04）
- [hashcat 官方示例哈希库](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-example-hashes.md)（访问于 2026-12-04）
- [aircrack-ng 官方文档](https://www.aircrack-ng.org/doku.php?id=cracking_wpa)（访问于 2026-12-04）
- [aircrack-ng 源码仓库](https://github.com/aircrack-ng/aircrack-ng)（访问于 2026-12-04）
- [hcxdumptool 仓库（PMKID 抓取）](https://github.com/ZerBea/hcxdumptool)（访问于 2026-12-04）
- [IEEE 802.11 标准（Wikipedia 概述）](https://en.wikipedia.org/wiki/IEEE_802.11)（访问于 2026-12-04）
- [RFC 3394 AES Key Wrap（GTK 解包用）](https://www.rfc-editor.org/rfc/rfc3394.txt)（访问于 2026-12-04）