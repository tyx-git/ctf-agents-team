---
title: CTF Misc - Zigbee 与 LoRa 无线协议分析：802.15.4 帧、链路密钥与私有载荷
categories: ["misc"]
topics:
  - 802.15.4 PHY/MAC 帧结构与 FCS
  - Zigbee NWK/APS 层与 ZCL 命令
  - Trust Center Link Key 与 install code
  - LoRa PHY chirp 与 LoRaWAN Join 流程
  - gr-ieee802-15-4 / killerbee / URH / rtl_433 工具链
signals:
  - zigbee
  - 802.15.4
  - lorawan
  - chirp
  - killerbee
  - urh
  - subghz
load_when: 题目给出 .pcap/.pcapng 里含 802.15.4 或 LoRa 帧、附件是 .sub/.cu8/.wav 无线采样，或提示插座/传感器/网关固件。
---

# CTF Misc - Zigbee 与 LoRa 无线协议分析：802.15.4 帧、链路密钥与私有载荷

> **适用版本**: IEEE 802.15.4-2015/2020，Zigbee PRO 2017(R22)，LoRaWAN 1.0.4/1.1，Wireshark 4.2+，killerbee 2.x，Universal Radio Hacker 2.x
> **最后更新**: 2026-12-04
> **覆盖**: 802.15.4 MAC 帧与 FCS、Zigbee NWK/APS/ZCL、TC Link Key 与 install code、LoRa chirp 与 Join/AppSKey 派生、抓包信道与 PAN ID、四个工具链的私有载荷提取
> **参考**: IEEE 802.15.4 标准、Zigbee 联盟规范、LoRaWAN 1.0.4 规范、Wireshark zbee_nwk 字段参考

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [802.15.4 帧结构与 FCS](#802154-帧结构与-fcs)
  - [Zigbee NWK 与 APS 层](#zigbee-nwk-与-aps-层)
  - [ZCL 命令与属性](#zcl-命令与属性)
  - [Trust Center Link Key 与 install code](#trust-center-link-key-与-install-code)
  - [LoRa PHY 与 LoRaWAN Join](#lora-phy-与-lorawan-join)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

无线题先判**协议家族**：802.15.4（Zigbee/Thread/6LoWPAN）走"抓包 + 密钥解密"，LoRa 走"采样 + 解调 + 私有封装"，两条工具链不通用，判错即白做。

第一信号：

- `capinfos` 链路类型为 `DLT_IEEE802_15_4`(195)、`_WITHFCS`(195)、`DLT_IEEE802_15_4_NONASK_PHY`(230) 或 `DLT_LORATAP`(270)。
- Wireshark 协议列出现 `802.15.4`/`ZigBee NWK`/`ZigBee APS`/`ZigBee ZCL`/`LoRaTap`/`LoRaWAN`。
- 附件是 `.sub`/`.cu8`/`.complex16s`/`.wav` 采样，或 `.txt` 里 `URH` 导出的位流笔记。
- 题干出现 PAN ID、channel、Trust Center、install code、AppEUI/DevEUI/AppKey、SF7/SF12、spreading factor。
- USB dongle 型号线索：CC2531、CC2530、nRF52840（Zigbee）；RTL-SDR、HackRF、SX1276（LoRa）。

五分钟检查清单（可直接复制）：

```bash
capinfos -t cap.pcap | head -3   # 195=15.4，230=nonask PHY，270=LoRaTap
tshark -r cap.pcap -Y 'zbee_nwk' -c 5 -V | head -60
tshark -r cap.pcap -Y 'wpan' -T fields -e wpan.dst_pan -e wpan.src16 -e wpan.dst16 | sort -u | head
tshark -r cap.pcap -Y 'zbee_sec.encrypted_payload' -c 3   # 有输出即有加密，需密钥
sox -t raw -r 1000000 -e signed -b 16 -c 2 sig.cu8 -n stat  # LoRa 采样先看幅度
```

现象 → 推断：

| 现象 | 推断 | 下一步 |
|---|---|---|
| 有 Beacon Request/Beacon 且 dst_pan=0xFFFF | 入网搜索阶段 | 记录 PAN ID 与 channel |
| `zbee_sec.encrypted_payload` 大量出现 | NWK 层加密 | 需 TC Link Key 或 install code |
| 只有 APS 层的 ZDO 命令 | 明文 ZDO（密钥派生完成前） | 找 Node Descriptor/Simple Descriptor |
| 采样文件里能量突发间隔规律 | LoRa 或 OOK 调制 | 用 URH 做自动解调 |
| 频率中心约 868/915MHz 且带宽 125kHz | LoRa SF7-12 | 解 chirp 反扩频 |

## 核心知识点

### 802.15.4 帧结构与 FCS

802.15.4 MAC 帧（MPDU）小端序，布局如下：

```
+0 Frame Control(2)  +2 Seq Number(1)  +3 Addressing(0/4/10/16/20)
   FC bit0-2 Frame Type(0 Beacon,1 Data,2 ACK,3 Cmd)  bit3 Security Enabled
   bit4 Frame Pending  bit5 AR  bit6 PAN ID Compression
   bit10-11 Dest Addr Mode  bit12-13 Frame Version  bit14-15 Src Addr Mode
   地址模式 0=无, 2=16bit 短地址, 3=64bit EUI64
   最大地址字段：dstPAN(2)+dst(8)+srcPAN(2)+src(8) = 20 字节
之后：Auxiliary Security Header（仅 FC.security=1 存在）
末尾：FCS 2 字节 = CRC-16/CCITT，多项式 0x1021，初值 0xFFFF，按位反射
```

Auxiliary Security Header：Security Control(1) + Frame Counter(4) + Key Identifier(0/1/4/9)。Security Control bit0-2 是 Security Level（`0x01` MIC-32、`0x02` MIC-64、`0x03` MIC-128、`0x04` ENC、`0x05` ENC-MIC-32、`0x06` ENC-MIC-64、`0x07` ENC-MIC-128），bit3 Key ID Mode（0 隐式、1 Key Index、2 Key Source×4、3 Key Source×8）。

CCM* 的 nonce 13 字节 = `Source Extended Address(8) ‖ Frame Counter(4) ‖ Security Level(1)`；无 EUI64 时补短地址到 8 字节（**需实测**：设备与抓包器对 nonce 的 source 字段取法不一致，解不开时先试 EUI64 再试短地址填充）。

`Malformed` 多半是 FCS 已剥离而 pcap 仍声明 `WITHFCS`，或反之；`editcap -T ieee802_15_4` 可重设封装。

### Zigbee NWK 与 APS 层

NWK 帧（MAC 载荷内）小端序：

```
NWK FC(2) + Dest Short(2) + Src Short(2) + Radius(1) + Seq(1)
FC bit0-1 Frame Type(0 Data,1 Cmd)  bit2-5 Proto Ver  bit6 Discover Route
   bit8 Multicast  bit9 Security  bit10 Source Route  bit13-14 Dest IEEE(0/16/64)
Source Route 时追加 Relay Count(1)+Relay List(2*n)+Relay Index(1)；Security 时追加 Aux Header
```

NWK 命令（`zbee_nwk.cmd.id`）：`0x01` Route Request、`0x02` Route Reply、`0x03` Network Status、`0x04` Leave、`0x05` Route Record、`0x06` Rejoin Request、`0x07` Rejoin Response、`0x08` Link Status。

APS 帧：`APS FC(1) + Counter(1) + [dst EP(1)] + [group(2)] + [cluster(2)] + [profile(2)] + [src EP(1)] + Payload`；FC bit0-1 Frame Type（0 Data、1 Cmd、2 ACK、3 Inter-PAN），bit2-3 Delivery Mode（0 单播、2 广播、3 组播）。

Cluster 是语义分水岭：`0x0000` ZDO、`0x0006` OnOff、`0x0008` Level、`0x0300` Color、`0x0402` Temperature、`0x0500` IAS Zone、`0x0B05` Diagnostics。

### ZCL 命令与属性

ZCL 头：`FC(1) + [Manufacturer Code(2)] + [Seq(1)] + Command ID(1)`；FC bit0-1 Frame Type（0 通用、1 簇特定）、bit2 Manufacturer Specific、bit3 Direction（0→server/1→client）、bit4 Disable Default Response。

- 通用命令：`0x00` Read Attributes、`0x01` Read Attributes Response、`0x0A` Report Attributes、`0x0B` Default Response、`0x11` Discover Attributes。
- 属性 ID：`0x0000` ZCLVersion、`0x0004` ManufacturerName、`0x0005` ModelIdentifier、`0x0402` 的 MeasuredValue（int16，单位 ×100，`0x8000` = 未支持）。

CTF 的"私有载荷"最常落在 ManufacturerName/ModelIdentifier 字符串，或 Report Attributes 的 MeasuredValue 低位被当字节流（**仅推测**：需按题干核对位宽）。

### Trust Center Link Key 与 install code

Zigbee 3.0 之前默认 TC Link Key 是众所周知的常量 `5A 69 67 42 65 65 41 6C 6C 69 61 6E 63 65 30 39`（ASCII "ZigBeeAlliance09"），全网相同、抓包即可解——这是判"能不能解"的第一分水岭。

Zigbee 3.0 改用 install code：贴纸上 16 位十六进制 install code 先接 CRC-16（初值 0xFFFF、多项式 0x1021、小端追加），再做 Matyas-Meyer-Oseas（`H_i = E(H_{i-1}, M_i) ⊕ M_i`，初值 0，AES-128 为压缩函数）派生 Link Key（**需实测**：部分厂商换用 MD5，解不开先怀疑这点）。

密钥层级：TC Link Key → 解 Key Transport（`zbee_sec.key_id==1`）得 NWK Key → NWK Key 保护常规报文。Wireshark 在 Preferences → Protocols → ZigBee → Pre-configured keys 添加，或 `uat:zigbee_keys` 填 `Label,Byte Array,Key`。

### LoRa PHY 与 LoRaWAN Join

LoRa 是 chirp spread spectrum：SF 7-12 定符号长度，`符号时长 = 2^SF/BW` 秒，码片率 = BW。上行 PHY：前导 8 符号 + Sync Word `0x34`（上行）/`0x12`（下行）+ 显式头（CR 4/5-4/8、CRC 开关）+ 载荷。

LoRaWAN 1.0.x MAC：`MHDR(1) + MACPayload + MIC(4)`；MHDR 高 3 位 MType：`0` JoinRequest、`1` JoinAccept、`2/3` Unconfirmed Data Up/Down、`4/5` Confirmed Data Up/Down。

JoinRequest：`AppEUI(8,LE) ‖ DevEUI(8,LE) ‖ DevNonce(2)`。JoinAccept 是服务器发给设备的密文，设备用 AppKey 做 AES-128 **解密**：`AppNonce(3) ‖ NetID(3) ‖ DevAddr(4) ‖ DLSettings(1) ‖ RxDelay(1) ‖ [CFList]`。

密钥派生（1.0.x，AES-128 ECB）：

```
NwkSKey = aes128(AppKey, 0x01 ‖ AppNonce(3) ‖ NetID(3) ‖ DevNonce(2) ‖ pad 到 16)
AppSKey = aes128(AppKey, 0x02 ‖ AppNonce(3) ‖ NetID(3) ‖ DevNonce(2) ‖ pad 到 16)
```

1.1 起由 JoinServer 分发 NwkSKey/AppSKey，字段序与 1.0 不同（**需实测**：先确认规范版本，混用必失败）。数据帧 MIC = `AES-CMAC(NwkSKey, B0 ‖ MHDR ‖ FHDR ‖ FPort ‖ FRMPayload)` 前 4 字节。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 标准层（IEEE 802.15.4-2015/2020 的 MAC 与 FCS、Zigbee PRO 2017 的 TC Link Key 与 install code、LoRaWAN 1.0.4/1.1 的密钥派生字段序）｜L2 实现/库层（Wireshark 4.x（2023–2025 年的 4.0–4.4 各版本）的 `zbee_*` 字段与 UAT、killerbee 2.x、URH 2.10 的解调实现）｜L3 工具/环境层（GNU Radio 3.10 的 OOT 兼容、Python 版本下限、SDR 采样率与重采样）｜L4 题型/出题层（给 pcap 的分析题与"给采样自己解调"题的分布）。
- **L1｜802.15.4 MAC 帧与 FCS（CRC-16/CCITT，多项式 0x1021）**：仍然成立。2020 版标准未改 FCS 算法与帧控制字段布局，正文"`Malformed` 多半是 pcap 声明的 FCS 与实际不符"的判据仍成立；先 `capinfos -t` 看 DLT 是 195 还是 230，再决定 `editcap -T ieee802_15_4` 怎么重封。
- **L1｜默认 TC Link Key `ZigBeeAlliance09`**：条件可用。这个常量对 Zigbee 3.0 之前（2017 前）的设备与部分兼容设备仍能直接解密，正文 Step 3 的 `-o uat:zigbee_keys:...` 一行命令也仍有效；但 3.0 起默认走 install code，先在 `zbee_sec.key_id` 上确认，再决定要不要算 MMO。
- **L2｜install code → Link Key 的 MMO 派生**：仍然成立。CRC-16（初值 0xFFFF、多项式 0x1021、小端追加）加 Matyas-Meyer-Oseas 两步在规范里没变，`crcmod` 的 `xmodem` 预设仍可用；坑在厂商换 MD5 或换 CRC 字节序，解不开时先怀疑这两点，而不是怀疑公式。
- **L2｜LoRaWAN 1.0.x 与 1.1 的密钥派生字段序**：条件可用。1.0.4（2020）的 `0x01/0x02 ‖ AppNonce ‖ NetID ‖ DevNonce` 与 1.1 的 JoinServer 分发并存，混用必然 MIC 不过；先按 MHDR/MType 与 JoinAccept 结构确认规范版本，再算 NwkSKey/AppSKey。
- **L2｜Wireshark 4.x 的 Zigbee 解密入口**：窗口收窄。4.x 的密钥入口统一是 `uat:zigbee_keys`（Preferences 里的 Pre-configured keys 面板编辑的也是这张 UAT 表），旧 writeup 里手改字段的做法已不适用；脚本化就统一写 `-o 'uat:zigbee_keys:"Label,Byte Array,Key"'`，界面行为以 4.x 发布说明为准。
- **L3｜GNU Radio 3.10 与 gr-lora/gr-ieee802-15-4**：已失效（部分场景）。这两个 OOT 模块是 3.7/3.8 时代的产物，在 3.10 上重编可能失败或运行时崩；能跑 URH 2.10（PyPI，要求 Python ≥3.9）就先走 URH 自动解调，非要用 GNU Radio 就把镜像固定在旧版本。
- **L3｜SDR 采样率与重采样**：仍然成立。`gr-lora` 一类实现要求 1 MSps 且中心频率对准，`sox` 重采样会破坏 chirp 相位，这是信号层事实、不随软件版本变；拿不到原始采样率时先看文件名与题目描述，再用符号时长反推 SF/BW。
- **L4｜题型分布**：条件可用。给 pcap 的 Zigbee 题仍多于真实硬件题，LoRa 侧多是"给 `.cu8`/`.complex16s` 采样 + 私有 FPort"；题面出现 PAN ID、install code、SF7/SF12 时按正文 Triage 表走，别把 802.15.4 与 LoRa 两条链混用。
- **验证**：`capinfos -t cap.pcap` 确认链路类型 195/230/270，`tshark -r cap.pcap -Y 'zbee_sec.encrypted_payload' -c 3` 判断是否加密，用默认 TC Link Key 试解后 `tshark -Y 'zbee_zcl'` 能读出可读的 ManufacturerName/ModelIdentifier 才算密钥正确；LoRa 侧以数据帧 MIC 通过为唯一判据。

## 攻击链与解题流程

### Step 1 定协议与封装

前提：拿到 pcap 或采样文件。

```bash
capinfos -t cap.pcap
tshark -r cap.pcap -Y 'wpan || zbee_nwk || loratap' -c 10 -T fields -e frame.number -e _ws.col.Protocol
```

失败分支：链路类型是 `DLT_USER0` 等自定义值 → `text2pcap -l 195` 重封；无 LoRaTap 头 → 走采样解调路线（Step 5）。

### Step 2 定 PAN ID 与信道

```bash
tshark -r cap.pcap -Y 'wpan.dst_pan' -T fields -e wpan.dst_pan -e wpan.src16 | sort | uniq -c | sort -rn | head
tshark -r cap.pcap -Y 'zbee_nwk' -T fields -e zbee_nwk.panid -e zbee_nwk.src -e zbee_nwk.dst | sort -u
```

Channel 11-26 = 2405+5*(ch-11) MHz，抓包信道必须与设备一致。失败分支：多个 PAN → 按 EUI64 前缀的 OUI 反查厂商择一。

### Step 3 用默认 TC Link Key 试解

前提：`zbee_sec.encrypted_payload` 非空。

```bash
tshark -r cap.pcap -o 'uat:zigbee_keys:"TC Link Key","5a:69:67:42:65:65:41:6c:6c:69:61:6e:63:65:30:39"' \
  -Y 'zbee_zcl || zbee_aps' -T fields -e zbee_nwk.src -e zbee_aps.cluster -e data.data
```

失败分支：仍显示 `encrypted_payload` → 走 Zigbee 3.0 install code，回 Step 4；只有部分帧解不开 → 那是 NWK Key 保护的报文，需先解 Key Transport。

### Step 4 install code 派生 Link Key

```bash
python3 - <<'EOF'
import crcmod.predefined, binascii
ic = bytes.fromhex("83FED3407A939723A5C639B26916D505C3B5")
crc = crcmod.predefined.Crc("xmodem"); crc.update(ic)
print(binascii.hexlify(ic + crc.digest()).decode())   # 得 MMO 输入，再按规范算 H_i
EOF
```

MMO 需自行实现 `H_i = E(H_{i-1}, M_i) ⊕ M_i`（初值 0，AES-128 为 E，输出末 128 bit）；直接拿 SHA256 截断是错的（**需实测**）。失败分支：key 解不开 → 查厂商是否换了 CRC 字节序，或设备其实用随机 Link Key（只能抓 Key Transport）。

### Step 5 采样文件的 LoRa 解调

```bash
urh_cli -decodes "sig.complex16s" 2>/dev/null || urh   # GUI：Autodetect → Decoding
gnuradio-companion lora_receive_file_nogui.py            # 需 rpp0/gr-lora
```

失败分支：URH 判成 OOK → 采样来自 433MHz 遥控器，改 `rtl_433 -r sig.cu8 -f 433920000`；gr-lora 采样率不匹配 → 必须 1MSps 且中心频率对准，`sox` 重采样会破坏 chirp 相位（**需实测**）。

### Step 6 解出私有载荷

```bash
tshark -r cap.pcap -Y 'zbee_zcl' -T fields -e zbee_zcl.cmd.id -e zbee_zcl.seqno -e data.data
```

LoRa 私有封装多在非标准 FPort 的 FRMPayload。失败分支：ZCL 只有标准属性 → 载荷可能在 Inter-PAN 帧（APS Frame Type=3）或 MAC Payload IE，改看 `wpan.payload_ie`。

## 常见变体与绕过

- **Thread/6LoWPAN**：同为 802.15.4，但用 MLE + 6LoWPAN 压缩头，密钥来自 Thread 网络凭据（PSKc 派生），Wireshark 需填 Master Key。
- **Zigbee 3.0 随机 TC Link Key**：只能抓入网瞬间的 Key Transport（`zbee_sec.key_id==1`），或用已知 install code 反推。
- **Touchlink/ZLL**：Inter-PAN 帧不经 NWK 层，通常明文，是快速拿数据的旁路。
- **LoRa 私有（非 LoRaWAN）**：裸 LoRa PHY + 自定义前导/Sync Word，需按 chirp 自行解调（**仅推测**：高 SF 更易解）。
- **FSK/OOK 伪装**：题干说 LoRa 但采样是 2-FSK，`rtl_433 -A` 看脉冲间隔即可判。
- **FCS 藏数据**：2 字节 FCS 被当载荷容器（真实 CRC 在别处），需重算校验。

## 工具与脚本模板

```bash
#!/bin/bash
# 一键：判封装 → 试默认 TC Link Key → 导出 ZCL 明文
set -e
cap=${1:-cap.pcapng}
capinfos -t "$cap" | head -3
tshark -r "$cap" -Y 'zbee_sec.encrypted_payload' -c 3 -T fields -e frame.number || echo "no encrypted frames"
tshark -r "$cap" \
  -o 'uat:zigbee_keys:"TC Link Key","5a:69:67:42:65:65:41:6c:6c:69:61:6e:63:65:30:39"' \
  -Y 'zbee_zcl' -T fields -e zbee_nwk.src -e zbee_aps.cluster -e zbee_zcl.cmd.id -e data.data
```

```python
#!/usr/bin/env python3
# 手解 802.15.4 MAC 头（无 Wireshark 时的兜底），stdin 每行一个 hex 帧
import sys, struct

def parse(f: bytes) -> dict:
    fcf, seq = struct.unpack_from("<HB", f, 0)
    pan_comp = (fcf >> 6) & 1
    out = {"fcf": hex(fcf), "seq": seq, "type": fcf & 0x7, "sec": (fcf >> 3) & 1}
    off = 3
    for name, mode in (("dst", (fcf >> 10) & 3), ("src", (fcf >> 14) & 3)):
        if mode == 3:
            if not (name == "src" and pan_comp):
                out[name + "_pan"] = hex(struct.unpack_from("<H", f, off)[0]); off += 2
            out[name] = f[off:off + 8][::-1].hex(); off += 8
        elif mode == 2:
            if not (name == "src" and pan_comp):
                out[name + "_pan"] = hex(struct.unpack_from("<H", f, off)[0]); off += 2
            out[name] = hex(struct.unpack_from("<H", f, off)[0]); off += 2
    out["payload_off"], out["fcs"] = off, f[-2:].hex()
    return out

for ln in sys.stdin:
    ln = ln.strip().replace(":", "").replace(" ", "")
    if ln:
        print(parse(bytes.fromhex(ln)))
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| 帧全 `Malformed` | pcap 声明的 FCS 与实际不符 | `capinfos -t` 看 195 是否带 FCS，`editcap -T ieee802_15_4` 切换 |
| 默认 TC Link Key 解不开 | 设备是 Zigbee 3.0 install code | 看 `zbee_sec.key_id`，找 Key Transport 帧 |
| 只有部分帧能解 | NWK Key 保护，Link Key 只管传输层 | 先解 `key_id==1` 的 NWK Key 帧再回填 |
| LoRa 解出乱码 | SF/BW/CR 参数猜错 | 用 URH 看 chirp 斜率反推 SF，BW 由符号时长算 |
| JoinAccept 解出乱码 | AppKey 方向反了或用了 1.1 字段序 | 确认是"服务器发设备"的密文，核对规范版本 |
| Mic 校验不过 | DevNonce/AppNonce 字节序颠倒 | 全部按小端重排后重算 AES-CMAC |
| rtl_433 无输出 | 频率或采样率不匹配 | `rtl_433 -f 433.92M -s 250k -A` 先看自动分析 |

确认假设：ZCL Read Attributes Response 的 ManufacturerName 可读且符合厂商名 = 链路密钥正确；LoRa 数据帧 MIC 通过 = NwkSKey 正确。

## 进阶方向

- Zigbee 密钥分发全过程（TC Link Key → NWK Key → APS Link Key）与 Key Transport 报文重放。
- Thread 的 PSKc 派生、MeshCoP 与 Commissioner 攻击面。
- LoRaWAN 1.1 的 JoinServer/AppKey 分离与 DevAddr 重分配。
- 用 SDR 做 LoRa 侧信道：包长泄露、SF 指纹识别设备类型。
- 802.15.4 的 TSCH 时隙与跳频表逆向。

## 参考来源

- [Wireshark Display Filter Reference: ZigBee Network Layer](https://www.wireshark.org/docs/dfref/z/zbee_nwk.html)（访问于 2026-12-04）
- [Wireshark Display Filter Reference: IEEE 802.15.4](https://www.wireshark.org/docs/dfref/w/wpan.html)（访问于 2026-12-04）
- [IEEE 802.15.4-2020 标准（IEEE Xplore）](https://ieeexplore.ieee.org/document/9144691)（访问于 2026-12-04）
- [Zigbee 联盟规范下载页](https://csa-iot.org/all-solutions/zigbee/)（访问于 2026-12-04）
- [killerbee 源码仓库](https://github.com/riverloopsec/killerbee)（访问于 2026-12-04）
- [gr-ieee802-15-4（GNU Radio 802.15.4 收发）](https://github.com/bastibl/gr-ieee802-15-4)（访问于 2026-12-04）
- [gr-lora（LoRa 解调 GNU Radio 模块）](https://github.com/rpp0/gr-lora)（访问于 2026-12-04）
- [Universal Radio Hacker 仓库](https://github.com/jopohl/urh)（访问于 2026-12-04）
- [rtl_433（433/868MHz 通用解调）](https://github.com/merbanan/rtl_433)（访问于 2026-12-04）