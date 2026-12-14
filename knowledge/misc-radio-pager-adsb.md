---
title: CTF Misc - 无线电信号协议解析：POCSAG/FLEX/ADS-B/AIS/ACARS
categories: ["misc"]
topics:
  - POCSAG 同步字与 BCH(31,21) 纠错
  - ADS-B 1090ES 与 CPR 奇偶帧定位
  - AIS NMEA 载荷 armoring 与位布局
  - ACARS 与 VDL Mode 2 报文
  - NOAA APT 气象传真
signals:
  - pocsag
  - flex
  - ads-b
  - 1090es
  - aivdm
  - acars
  - apt
load_when: 题目给出 iq/wav/raw 采样或 137MHz/1090MHz 抓包，需要解出短信内容、飞行器坐标或船舶 MMSI。
---

# CTF Misc - 无线电信号协议解析：POCSAG/FLEX/ADS-B/AIS/ACARS

> **适用版本**: rtl-sdr 0.6.x，rtl_adsb，dump1090-fa 9.x，multimon-ng 1.1.9+，noaa-apt 1.4.x，dumpvdl2 2.3+，Dire Wolf 1.7
> **最后更新**: 2026-12-04
> **覆盖**: POCSAG/FLEX 帧结构、ADS-B 1090ES 与 CPR 解算、AIS `!AIVDM` 载荷解码、ACARS/VDL2 文本还原、NOAA APT 重建
> **参考**: rtl-sdr.com POCSAG 教程、multimon-ng、dump1090、gpsd AIVDM 文档、noaa-apt、Dire Wolf

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [POCSAG 帧结构与 BCH 纠错](#pocsag-帧结构与-bch-纠错)
  - [FLEX 与同频段寻呼变体](#flex-与同频段寻呼变体)
  - [ADS-B 1090ES 扩展应答](#ads-b-1090es-扩展应答)
  - [CPR 奇偶帧定位解算](#cpr-奇偶帧定位解算)
  - [AIS NMEA 载荷解码](#ais-nmea-载荷解码)
  - [ACARS/VDL2 与 NOAA APT](#acarsvdl2-与-noaa-apt)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

这一层给 `.iq`/`.wav`/`.raw`/`.cu8` 或 `radiotap` 抓包。与 `rf-sdr.md` 分工：那边管**信号层**（调制、增益、频谱），这边管**协议层**（比特切字段）；难点在帧解析。

第一信号：

- 扩展名 `.cu8`/`.cs16`/`.u8`/`.iq`/`.raw`/`.wav`；题干写 "2.4 Msps"、"center 1090MHz"。
- 频率线索：137.1/137.9125（NOAA APT）、144.39（APRS）、153.35（寻呼）、161.975/162.025（AIS）、131.55（ACARS）、136.975（VDL2）、1090（ADS-B）。
- `file` 输出 `RIFF ... WAVE audio ... 16 bit, mono 22050 Hz` —— 典型 `rtl_fm` 输出。
- `xxd` 见到可打印 7 位 ASCII 混排 —— ACARS；见到 `!AIVDM,` —— AIS 文本。
- 二进制里有 `0x7CD215D8`（POCSAG 同步字）或大量 `0x8D` 开头的 14 字节块（ADS-B）。
- 题干提到"寻呼机"、"pager"、"飞机坐标"、"船舶 MMSI"、"气象云图"。

五分钟检查清单：

```bash
file challenge.raw; soxi challenge.wav 2>/dev/null; xxd -l 256 challenge.raw
grep -aoE '!AI(VDM|VDO),[^*]*\*[0-9A-F]{2}' challenge.txt | head
python3 -c "d=open('challenge.raw','rb').read(); print(d.count(b'\x7c\xd2\x15\xd8'), len(d))"
tshark -r challenge.pcap -T fields -e frame.len -e radiotap.datarate | sort -u | head
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| wav 22050Hz 单声道，频谱多突发 | 窄带 FM 解调的 12.5kHz 信道 | multimon-ng 遍历模式 |
| 2.4 Msps、无 wav 头 | 裸 IQ（cu8，I/Q 交错无符号） | dump1090 `--ifile` |
| 长前导 `1010…` + `0x7CD215D8` | POCSAG | 按 512/1200/2400 试 |
| `0x8D` 开头、总长 112 bit | ADS-B DF17 | 取 ICAO + ME + 校验 |
| 文本 `!AIVDM` 多句同 seq | AIS 多片报文 | 先拼装再 6-bit 解码 |
| 137.1MHz、2400Hz 副载波 | NOAA APT | noaa-apt 重建图像 |
| `0x01 … 0x03` 的 ASCII 流 | ACARS | 剥奇校验位后取 label |

## 核心知识点

### POCSAG 帧结构与 BCH 纠错

2-FSK 寻呼协议，速率 512/1200/2400bps，常用 137–160MHz、450 与 900MHz。开头**前导**为连续 `1010…` 至少 576bit，锁时钟与极性（收成 `0101…` 说明反相）。随后 32bit **同步字** `0x7CD215D8`。**批次** = 同步字 + 8 帧×2 码字。

```text
bit 31      flag  0=地址码字，1=消息码字
bit 30..11  data(20)
bit 10..1   BCH check(10)
bit 0       parity  偶校验（整个 32bit 中 1 的个数为偶数）
```

- **地址码字**：data 高 18bit 是 RIC 高 18 位、低 2bit 是功能位；RIC 低 3 位由所在**帧号**决定，故完整 RIC 为 21 位：`RIC = (addr18 << 3) | frame_no`。
- **消息码字**：20bit 全是内容。数值寻呼按 4bit 一组 BCD，**低位先发、组内逆序**，`[::-1]` 后映射 `0-9 * U SP - ) (`。
- **空闲码字** `0x7A89C197` 无信息，跳过。
- **BCH(31,21)**：`g(x)=x^10+x^9+x^8+x^6+x^5+x^3+1`（`0x769`），纠 2bit；对 `cw & 0x7FFFFC00` 模 2 除，余 0 即无错，偶校验位单独核对。

### FLEX 与同频段寻呼变体

FLEX 是 Motorola 后续协议，1600/3200/6400bps、2/4 电平 FSK，128 帧一 cycle、每帧 90ms，两级同步块；CTF 中少见，`multimon-ng -a FLEX` 多能直出。判据：无固定同步字，而是周期性出现两种同步块。

| 协议 | 速率 | 特征 | 工具 |
|---|---|---|---|
| POCSAG | 512/1200/2400 | `0x7CD215D8` | multimon-ng、PDW、gr-pager |
| FLEX | 1600/3200/6400 | 两级同步块，4-FSK | multimon-ng、PDW |
| GOLAY/Mobitex | 1200/8000 | 固定帧长 | multimon-ng `-a GOLAY` |
| APRS/AX.25 | 1200 AFSK / 9600 GFSK | `0x7E` 定界 + HDLC 位填充 | Dire Wolf、`-a AFSK1200` |

### ADS-B 1090ES 扩展应答

1090MHz 上 Mode S 应答分短（56bit）与长（112bit），ADS-B 走**长应答 + DF17**：14 字节，首字节 `0x8D`（高 5bit=DF17）。布局 `byte0` DF/CA、`byte1..3` ICAO 地址、`byte4..10` ME 字段、`byte11..13` PI 校验（= 前 88bit CRC 异或 ICAO）。

ME 首 5bit 是 **Type Code**：1–4 呼号、5–8 地面位置、9–18/20–22 空中位置、19 速度、28 飞行状态。空中位置：bit1-5 TC、bit6-7 SS、bit8 SAF、bit9-20 ALT、bit21 T（0 奇 1 偶）、bit22 F、bit23-39 LAT-CPR、bit40-56 LON-CPR。高度剥 Q 位得 11bit N，`alt=N*25-1000` 英尺。

### CPR 奇偶帧定位解算

CPR 把位置压成 17bit，必须配对奇偶两帧才全球唯一。`NZ=15`，分辨率 `2^17=131072`，偶帧 `dlat=360/60=6°`，奇帧 `360/59≈6.10169°`。步骤：

1. 归一化 `latX = cpr/131072`、`lonX = cpr/131072`。
2. `j = floor(59*lat_even - 60*lat_odd + 0.5)`。
3. 偶帧 `lat = 6*(mod(j,60)+lat_even)`；奇帧 `lat = (360/59)*(mod(j,59)+lat_odd)`。
4. `lat >= 270` 则减 360（南半球修正）。
5. 校验 `NL(lat_even) == NL(lat_odd)`，不等说明跨 zone，等下一对。
6. 经度以**较新帧**奇偶性为准：偶帧 `ni=max(NL,1)`、奇帧 `ni=max(NL-1,1)`，`dlon=360/ni`；`m=floor(lon_even*(NL-1)-lon_odd*NL+0.5)`；`lon=dlon*(mod(m,ni)+lon_chosen)`，`>180` 减 360。

`NL(lat)` 是纬圈上经度 zone 个数，闭式：

```python
import math
def cpr_nl(lat, nz=15):
    if abs(lat) >= 87.0: return 1
    a = 1 - math.cos(math.pi / (2*nz))
    return int(math.floor(2*math.pi / math.acos(1 - a / math.cos(math.pi*abs(lat)/180)**2)))
```

"较新帧"靠接收时间或 T 位判定。**只有一帧无法全球定位**，只能做相对参考点的局部解算（题面常给机场坐标）。

### AIS NMEA 载荷解码

AIS 在 VHF 87B（161.975MHz，信道 A）与 88B（162.025MHz，信道 B）广播，链路层 NRZI + GMSK 9600bps，应用层是 NMEA 0183 文本：

```text
!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C
  └总片数 └片号(1起) └序列ID └信道A/B └armoring载荷 └填充位 └XOR校验
```

`*` 后校验是对 `!` 之后、`*` 之前全部字符逐字节 XOR。**armoring**：字符减 48，大于 40 再减 8 得 6bit；合法字符 `0`(48)…`w`(119)，`X`–`_` 不用。多片示例（Type 5 共 424bit，两句）：

```text
!AIVDM,2,1,3,B,55P5TL01VIaAL@7WKO@mBplU@<PDhh000000001S;AJ::4A80?4i@E53,0*3E
!AIVDM,2,2,3,B,1@0000000000000,2*55
```

按 `(总片数, 序列ID)` 分组，片号排序后拼接，再按第二句填充位砍尾部。Type 1/2/3：0–5 类型、8–37 MMSI、38–41 航行状态、50–59 SOG(0.1节)、61–88 经度、89–115 纬度、116–127 COG、137–142 UTC 秒。

经纬度单位是 1/10000 **分**（不是度！）要除 `600000.0`，有符号补码；`181`/`91` 表示不可用。6-bit ASCII 文本（船名、呼号）：0–31 → `@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`，32–63 → ` !"#$%&'()*+,-./0123456789:;<=>?`。

### ACARS/VDL2 与 NOAA APT

**ACARS** 走 VHF 航空信道（131.55/131.725/131.825MHz），2400bps MSK，字符为 7bit ASCII + 1bit 奇校验。帧含 `SOH(0x01)`、模式、注册号、TAK、label(2)、块ID、序号、航班号、正文、后缀（`0x03`=ETX / `0x7F`=DEL）、2 字节 CRC（**需实测**）。手搓前先 `ch & 0x7F` 剥奇校验。

**VDL Mode 2** 是 ACARS 后续，136.975MHz、D8PSK 31500bps，用 `dumpvdl2` 解，输出含 `.label`/`.reg`/`.flight`。

**NOAA APT** 是模拟气象传真：NOAA-15/18/19 在 137.1/137.9125MHz 播 AM，副载波 2400Hz，约 2 行/秒、每行 2080 像素；靠 7 行 1040Hz Sync A 与 7 行 832Hz Sync B 交替同步。重采样到 20800Hz 后交 `noaa-apt`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议/规范层（POCSAG 帧结构、ADS-B 1090ES、AIS armoring 这些帧格式本身）｜L2 解码器实现层（multimon-ng、dump1090-fa/readsb、noaa-apt 的具体版本行为）｜L3 工具/环境层（rtl-sdr 驱动、内核对 DVB 驱动的抢占、在轨卫星状态）｜L4 题型层（现场 SDR 抓包还是离线 IQ/wav）。L1 冻结三十年不动，L3 换个内核或一颗卫星退役就能让整条链路归零。
- **L1｜POCSAG 帧结构与 BCH(31,21)**：仍然成立。协议锁定在 ITU-R M.584，同步字 `0x7CD215D8`、生成多项式 `0x769`、空闲码字 `0x7A89C197` 从未改动；只要按 32bit 码字对齐，正文 Step 3 的手搓位流在任何年份都成立。
- **L1｜ADS-B 1090ES 与 CPR**：仍然成立。DF17 的 112bit 布局与 CPR 的 NZ=15、偶帧 6°／奇帧 360/59 来自 ICAO Annex 10 与 DO-260B；2020 年全球 ADS-B Out 强制后空口流量只增不减，真实抓包素材比 2019 年更容易找，`0x8D` 开头的判据依旧。
- **L1｜AIS 的 NMEA armoring**：仍然成立。ITU-R M.1371 的"减 48、大于 40 再减 8"规则与 Type 1/2/3 的位偏移未变；经纬度单位是 1/10000 分、要除 600000 这一点仍是最常见的错，和正文 §易错点 表里那行完全对应。
- **L2｜multimon-ng 的版本**：条件可用。正文标的 1.1.9 是 2021 年的包，2024 年后已到 1.3.x；`-t wav -a POCSAG1200 -a FLEX -a AIS` 的参数兼容，变化主要在 CMake 构建与对 16bit 单声道 WAV 的硬要求，喂 cu8 之前仍要先过 rtl_fm 或 sox。
- **L2｜dump1090-fa 与 readsb 的分叉**：窗口收窄。FlightAware 的 dump1090-fa 在 2023 年后维护明显放缓，社区主力转向 wiedehopf 的 readsb；`--ifile` 两边都有，但 readsb 要求显式 `--iformat` 且只认 2.4 Msps 的无符号 8bit IQ，格式猜错就是全零输出。
- **L3｜rtl-sdr 驱动与内核抢占**：条件可用。osmocom 的 librtlsdr 最后一个 tag 停在 0.6.0（2018），2023 年后的实机多用 rtlsdrblog 分支；Linux 6.x 的 `dvb_usb_rtl28xxu` 会先抢走设备，必须先 blacklist，否则 `rtl_test` 直接报 device busy，这与解码器版本无关。
- **L3｜NOAA APT 的在轨卫星**：窗口收窄。NOAA-15/18/19 都已进入寿命末期，具体可用状态以 NOAA 官方状态页为准；NOAA-20/21 不播 APT，替代的 Meteor-M LRPT 是 137.9MHz 的 OQPSK，noaa-apt 解不了，所以 CTF 里基本都直接给 20800Hz 的 wav。
- **L2｜noaa-apt 1.4.x**：仍然成立。1.4 是 2023 年的版本，仍能读 20800Hz／16bit／单声道 WAV，`-o out.png` 的参数未变；弱信号下 sync 检测失败要靠手动调对比度而非升级版本，正文那条 `sox ... && noaa-apt` 流水线照旧可用。
- **L4｜题型**：窗口收窄。需要现场 SDR 的题在线上赛几乎绝迹，2023 年后主流是"给离线 IQ/wav + 明确采样率"；正文 Step 1/2 的极性反转、512、1200、2400 三种波特率全试，仍是最省时间的起手式。
- **验证**：先 `multimon-ng -t wav -a POCSAG1200 -a FLEX -a AIS target.wav` 看是否出帧，再 `python3 -c "d=open('x.raw','rb').read();print(d.count(b'\x7c\xd2\x15\xd8'))"` 计数大于 0 证明同步字对齐假设成立；ADS-B 则用前 88bit CRC 异或末 24bit 是否等于 ICAO 做校验，AIS 用 `*` 后的 XOR 校验比对。

## 攻击链与解题流程

### Step 1 定型输入并扫解码器

```bash
file target.bin; soxi target.wav 2>/dev/null
multimon-ng -t wav -a POCSAG512 -a POCSAG1200 -a POCSAG2400 \
            -a FLEX -a AFSK1200 -a GOLAY -a EAS -a AIS target.wav
```

前提：wav 是已解调基带音频。失败分支：无 wav 头且长度恰为样本数×2（cs16）是裸 IQ；全乱码则极性反或采样率不符，`sox target.wav -r 22050 fixed.wav` 后重扫。

### Step 2 从 IQ 重新解调或直接取文本

```bash
rtl_fm -f 153.350M -M fm -s 22050 -g 40 -l 0 -p 0 | multimon-ng -t raw -a POCSAG1200 -f alpha -
rtl_adsb -f 1090000000 -g 48 -p 0          # 或离线：dump1090-fa --ifile capture.bin --net
dump1090-fa --ifile capture.bin --net-ro-port 30002 --quiet & timeout 30 nc 127.0.0.1 30002
rtl_fm -f 161.975M -M fm -s 48000 -g 45 -l 0 - | multimon-ng -t raw -a AIS -
acarsdec -r 0 131.550 131.725 131.825 ; dumpvdl2 --rtlsdr 136975000 --gain 30 --output decoded:text
```

前提：有 SDR 或离线 IQ；`dump1090 --ifile` 只吃 2.4 Msps 无符号 8bit IQ。失败分支：其他格式先 `csdr convert_s16_f < in.cs16 > out.cf32`；POCSAG 只出地址说明是数值型，走 Step 3。

### Step 3 手搓 POCSAG 位流

```python
def bch_check(cw):                      # 31bit 部分模 g(x) 余数，0 表示无错
    v = cw & 0x7FFFFC00
    for sh in range(20, -1, -1):
        if v & (1 << (sh + 10)): v ^= 0x769 << sh
    return v

def poc_addr(cw, frame):                # 地址码字 -> (RIC, 功能位)
    return (((cw >> 13) & 0x3FFFF) << 3) | frame, (cw >> 11) & 0x3

BCD = "0123456789*U -)("
def poc_numeric(bits20):                # 组内逆序、低位先发
    out = ""
    for i in range(0, 20, 4):
        out = BCD[int(bits20[i:i+4][::-1], 2)] + out
    return out
```

前提：已按同步字对齐到 32bit 码字序列。失败分支：`bch_check` 非 0 先试整段取反，再按 2bit 纠错暴力翻位。

### Step 4 CPR 解坐标并出 flag

```python
def decode_cpr(lat_e, lon_e, lat_o, lon_o, use_even=True):
    j = math.floor(59*lat_e - 60*lat_o + 0.5)
    lat = (360/60)*((j % 60) + lat_e) if use_even else (360/59)*((j % 59) + lat_o)
    if lat >= 270: lat -= 360
    nl = cpr_nl(lat); ni = max(nl - (0 if use_even else 1), 1)
    m = math.floor(lon_e*(nl-1) - lon_o*nl + 0.5)
    lon = (360/ni)*((m % ni) + (lon_e if use_even else lon_o))
    return lat, (lon - 360 if lon > 180 else lon)
```

```bash
sox capture.raw -t wav -r 20800 -c 1 -e signed -b 16 apt.wav && noaa-apt apt.wav -o out.png
strings -n 4 decoded.txt | grep -iE 'flag|ctf|secret'
```

前提：奇偶两帧齐全且已除以 131072。失败分支：两帧 `cpr_nl` 不等说明跨 zone，滑到下一对；落在海里则切 `use_even`；图像斜切则微调 `-r`。

## 常见变体与绕过

- **极性反转**：整段 bit 取反再解，POCSAG/ADS-B 都可能被故意反相。
- **波特率错配**：512 的信号用 1200 解会出零星乱码，三种全试是标准动作。
- **只有偶帧或只有奇帧的 ADS-B**：仅能本地解算，必须用题面参考位置修正。
- **AIS 校验故意错 / Type 5 缺第二片**：解码器会跳过需手工 armoring；船名在第二片，缺了只剩 MMSI 与吃水。
- **帧头是 `0x5D`/`0x9D`**：DF11/DF21 而非 DF17，字段偏移全变，先看高 5bit。
- **IQ 格式陷阱**：`cs16` 是 2×2 字节有符号，`cu8` 无符号要先减 127.5，误判会得镜像频谱。
- **NOAA 采样率非整数倍**：`rtl_fm -s 60k` 再重采样到 20800 比直接 `-s 20800` 失真小。

## 工具与脚本模板

```python
# AIS 6-bit armoring + 位提取
def armor(p):
    bits = ""
    for ch in p:
        v = ord(ch) - 48
        bits += format((v - 8 if v > 40 else v) & 0x3F, "06b")
    return bits
def fld(b, s, n, sg=False):
    v = int(b[s:s+n], 2)
    return v - (1 << n) if sg and v & (1 << (n-1)) else v
# Type1/2/3: mmsi=fld(b,8,30) sog=fld(b,50,10)/10 lon=fld(b,61,28,1)/6e5 lat=fld(b,89,27,1)/6e5

# ADS-B 单帧字段抽取（DF17，不做 CPR 配对）
def adsb_me(hx):
    r = bytes.fromhex(hx.strip("*;"))
    assert r[0] >> 3 == 17, "不是 DF17"
    me = int.from_bytes(r[4:11], "big")
    return dict(icao=r[1:4].hex().upper(), tc=(me >> 51) & 0x1F,
                lat_cpr=(me >> 17) & 0x1FFFF, lon_cpr=me & 0x1FFFF)
```

```bash
# 一条命令扫全部寻呼/AIS/APRS/按键音
multimon-ng -t wav -a POCSAG512 -a POCSAG1200 -a POCSAG2400 -a FLEX -a AFSK1200 -a GOLAY -a AIS -a DTMF target.wav
# ADS-B 离线 IQ 时长换算（cu8@2.4Msps 每样本 2 字节）
python3 -c "import os;print('%.2fs'%(os.path.getsize('capture.bin')/2/2.4e6))"; dump1090-fa --ifile capture.bin --net --quiet
# NOAA APT 一键
rtl_fm -f 137.1M -M fm -s 60k -g 45 -l 0 - | sox -t raw -r 60k -e s -b 16 -c 1 - -t wav -r 20800 apt.wav && noaa-apt apt.wav -o weather.png
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| POCSAG 一条不出 | 极性反 / 波特率错 | 取反 bit 流，三种 bps 全试 |
| 出地址但文本乱码 | 数值型寻呼按 BCD 而非 ASCII | 用 `BCD[4bit 逆序]` 表 |
| BCH 永远非 0 | 码字未按 32bit 对齐 | 按 `0x7CD215D8` 重定位 |
| ADS-B 帧头不是 0x8D | 是 DF11/DF21 | 先看高 5bit 判 DF |
| 高度差 25 倍 | 忘了 Q 位 | 剥 Q 位后 `N*25-1000` |
| CPR 坐标离谱 | 用了旧帧的奇偶性 | 切 `use_even` 并核对 NL 相等 |
| 经纬度差 600000 倍 | AIS 忘记 1/10000 分 | 除以 600000.0 |
| AIS 多片拼不上 | 只按总片数分组 | 用 `(片数, 序列ID)` 双键 |
| APT 图像斜切 | 重采样率与 20800 不符 | 微调 ±50Hz |
| ACARS 出怪物字符 | 奇校验位没剥 | `ch & 0x7F` |
| cu8 频谱镜像 | 无符号当有符号 | 每字节减 127.5 |

如何确认假设：POCSAG 看**空闲码字**——对齐正确时批次里大量出现 `0x7A89C197`；ADS-B 用 **PI 校验**（前 88bit CRC 异或末 24bit 应等于 ICAO）；AIS 用 **XOR 校验**比对。

## 进阶方向

- 用 GNU Radio 自建 POCSAG 解调流图，处理低 SNR/多径实采信号。
- ACARS 的 label 表与 OOOI 语义提取；LRPT（Meteor-M 137.9MHz）解码链。
- AIS Type 21/24 补齐船舶档案，或做多站 TDOA/MLAT 定位。
- ADS-B 的 TC19 速度帧与 TC28 飞行状态帧做轨迹一致性分析。

## 参考来源

- [rtl-sdr.com：POCSAG 寻呼解码教程](https://www.rtl-sdr.com/rtl-sdr-tutorial-pocsag-pager-decoding/) — 访问于 2026-12-04
- [EliasOenal/multimon-ng（POCSAG/FLEX/AIS 解码器）](https://github.com/EliasOenal/multimon-ng) — 访问于 2026-12-04
- [flightaware/dump1090（ADS-B/Mode S 解码）](https://github.com/flightaware/dump1090) — 访问于 2026-12-04
- [gpsd：AIVDM/AIVDO 协议解码](https://gpsd.gitlab.io/gpsd/AIVDM.html) — 访问于 2026-12-04
- [martinber/noaa-apt（NOAA APT 解码）](https://github.com/martinber/noaa-apt) — 访问于 2026-12-04
- [wb2osz/direwolf（AX.25/APRS 调制解调器）](https://github.com/wb2osz/direwolf) — 访问于 2026-12-04
