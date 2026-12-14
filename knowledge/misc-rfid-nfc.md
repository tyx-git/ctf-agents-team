---
title: CTF Misc - RFID/NFC：Mifare、防碰撞与密钥恢复
categories: ["misc"]
topics:
  - ISO14443-A 卡族识别
  - Mifare Classic 存储与访问位
  - CRYPTO1 与密钥恢复
  - PN532/Proxmark3 工具链
  - Desfire 与 Ultralight 差异
  - 卡克隆与模拟
signals:
  - rfid
  - nfc
  - mifare
  - proxmark
  - pn532
  - iso14443
  - uid
load_when: 题目给出卡片 dump（.mfd/.bin）、UID 十六进制串、NFC 抓包或要求克隆/模拟一张门禁卡。
---

# CTF Misc - RFID/NFC：Mifare、防碰撞与密钥恢复

> **适用版本**: Proxmark3 Iceman v4.18x，libnfc 1.8.0，mfoc 0.10.7，Mifare Classic 1K/4K，Mifare DESFire EV1/EV2，ISO/IEC 14443-3:2018
> **最后更新**: 2026-12-03
> **覆盖**: ISO14443-A 命令与防碰撞、Mifare Classic 扇区/尾块/访问位、CRYPTO1 darkside 与 nested 攻击、Proxmark3 与 PN532 命令、Ultralight/NTAG 与 Desfire 读法、克隆与模拟
> **参考**: Proxmark3 Wiki Mifare Tag Ops、Proxmark3 仓库、libnfc、NXP PN53x 资料、PN532 指南

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [卡族识别：ATQA 与 SAK](#卡族识别atqa-与-sak)
  - [Mifare Classic 存储与访问位](#mifare-classic-存储与访问位)
  - [ISO14443-A 命令与防碰撞](#iso14443-a-命令与防碰撞)
  - [CRYPTO1 与密钥恢复](#crypto1-与密钥恢复)
  - [Ultralight/NTAG 与 Desfire](#ultralightntag-与-desfire)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

RFID 题的输入无非三种：**原始 dump 文件**（最常见，`.mfd`/`.bin`/`.eml`）、**抓到的空口流量**（Proxmark3 `hf 14a list` 输出、Saleae 逻辑分析仪采样）、**要连的实体卡**（远程题通常给一张可写卡或模拟器）。dump 题不需要硬件，密钥题需要 Proxmark3 或 PN532。

第一信号：

- 附件为 1024 字节（Mifare 1K）或 4096 字节（4K）的二进制 blob，或 `.mfd`/`.eml`/`.json` 的 Proxmark3 dump。
- 出现 `D6 BE 89 8E`（不是 BLE！）之外的 16 进制串，或题干直接给 `UID: 11 22 33 44`。
- 文件里每 16 字节一组出现 `FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF` 这类**扇区尾块**特征。
- 日志里有 `ATQA`、`SAK`、`ATS`、`Select`、`Auth`、`Nested`、`Darkside`。
- 题目要求"复制门禁卡"、"读余额"、"伪造 UID"。
- 附件含 `.pcap` 且协议是 PN532 HSU / USB（`00 00 FF` 帧头）。

五分钟检查清单：

```bash
xxd -l 64 card.mfd                          # 厂商块 + 第一个扇区
stat -c '%s' card.mfd                       # 1024 = 1K；4096 = 4K；64 = Ultralight
grep -abo $'\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x07\x80\x69' card.mfd | head   # 找尾块
nfc-list 2>/dev/null                        # 有读卡器时直接看 UID/ATQA/SAK
proxmark3 /dev/ttyACM0 -c 'hf search'       # 有 Proxmark3 时
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 1024 字节且第 7 字节起 `FF 07 80 69` | Mifare 1K 已解 dump | 直接解析扇区，找明文 flag |
| 尾块 KeyA/KeyB 未知，数据区全 0 | 只给了密文结构 | 需要跑密钥恢复 |
| SAK=0x20 + ATQA 0344 | Desfire/Plus | 走 APDU，不是 Classic |
| SAK=0x00 + ATQA 0044 | Ultralight/NTAG | 4 字节页结构 |
| 64 字节文件 | Ultralight 前 16 页 | 按页解析 |
| 日志有 `Darkside` 但无 key | 恢复未完成 | 换 nested 或字典 |

## 核心知识点

### 卡族识别：ATQA 与 SAK

上电后先 REQA/WUPA，卡回 ATQA（2 字节），选中（SELECT）后回 SAK（1 字节）。**ATQA+SAK 是最快的卡型指纹**：

| 卡型 | ATQA | SAK | 结构 |
|---|---|---|---|
| Mifare Classic 1K | `04 00` | `08` | 16 扇区 × 4 块 × 16B |
| Mifare Classic 4K | `02 00` | `18` | 32 扇区（前 32 块、后 16 块）|
| Mifare Ultralight | `44 00` | `00` | 16 页 × 4B |
| NTAG213/215/216 | `44 00` | `00` | 页结构 + 密码保护 |
| Mifare DESFire | `44 03` | `20` | 文件/应用结构，APDU |
| Mifare Plus | `42 01` / `02 00` | `20`/`08` | 可跌落 SL1/SL3 |

厂商与固件版本会改变个别位，**必须以实读为准**；题里给的 ATQA 也可能是抓包的一部分而非卡片事实。

### Mifare Classic 存储与访问位

1K 卡 = 16 个扇区，每扇区 4 块，每块 16 字节；扇区尾块（块 3/7/11/...）布局固定：

```
[KeyA 6B][AccessBits 4B][GPB 1B][KeyB 6B]
```

默认出厂尾块：`FF FF FF FF FF FF` `FF 07 80 69` `FF` `FF FF FF FF FF FF`。

- 块 0 是**厂商块**：UID(4) + BCC(1) + SAK(1) + ATQA(2) + 厂商数据(8)，出厂只读。
- 访问位 4 字节里，前 3 字节是 C1/C2/C3 掩码，第 4 字节是前 3 字节的反码（`~b1 & ~b2 & ~b3`），解析时**必须先验证反码**，否则说明访问位被改过。
- 数据块读权限判定表（C1C2C3）：

| C1C2C3 | 读 | 写 | 说明 |
|---|---|---|---|
| 000 | A/B | A/B | 传输配置，全开放 |
| 010 | A/B | 禁 | 只读 |
| 100 | A/B | B | 值块常用 |
| 110 | A/B | B | 值块 |
| 001 | A/B | 禁 | 只读 |
| 011 | B | B | KeyA 隐藏 |
| 101 | B | 禁 | 只读且 KeyA 隐藏 |
| 111 | 禁 | 禁 | 不可访问 |

读 dump 时遇到"能认证但读不出"的扇区，通常是 101/011，需要用 KeyB 或直接看尾块推断。4K 卡最后 8 个扇区是 16 块/扇区，尾块在块 15。

### ISO14443-A 命令与防碰撞

| 命令 | 码 | 说明 |
|---|---|---|
| REQA | `26` | 7-bit 短帧，唤醒空闲卡 |
| WUPA | `52` | 唤醒含 HALT 状态的卡 |
| ANTICOLLISION CL1/2/3 | `93 20` / `95 20` / `97 20` | 逐级取 UID 片段 |
| SELECT CL1/2/3 | `93 70 <UID+BCC>` / `95 70` / `97 70` | 选中并回 SAK |
| HALT | `50 00` | 挂起 |
| AUTH 1A / 1B | `60 <blk>` / `61 <blk>` | CRYPTO1 认证 |
| READ | `30 <blk>` | 读 16 字节 |
| WRITE | `A0 <blk>` | 写 16 字节（需先认证）|
| RATS | `E0 80` | 进入 ISO14443-4（Desfire 用）|
| DESELECT | `C2 E0 B4` | 去激活 |

防碰撞过程：`93 20` 回 5 字节（4B UID + 1B BCC），BCC = UID 四字节 XOR；冲突位用位级帧处理。单卡场景命令序列固定，逻辑分析仪抓到的波形可以直接按字节比对。

### CRYPTO1 与密钥恢复

CRYPTO1 是 48 位 LFSR 流密码，认证 3 轮交换 nonce，之后通信全部加密。密钥恢复的三条路：

- **Darkside（`hf mf mifare` / mfcuk）**：利用弱随机数 nonce 反推 KeyA，需要卡对特定认证序列有响应；对部分固件无效，成功率看卡。
- **Nested（`hf mf nested` / mfoc）**：已知**某一个**扇区密钥，用它认证后攻击其他扇区，通过 nested nonce 恢复密钥；这是首选。
- **字典/硬编码（`hf mf chk`）**：先试常见默认键（`FF FF FF FF FF FF`、`A0A1A2A3A4A5`、`D3F7D3F7D3F7`、`000000000000`），一次最多 8 个键。

Proxmark3 关键命令（Iceman 固件语法）：

```bash
hf search                                  # 自动识别卡型
hf 14a reader                              # 读 UID/ATQA/SAK
hf 14a list                                # 列出最近抓到的 14a 帧
hf mf chk --1k -f keys.dic                 # 字典测键
hf mf nested 1 o a FFFFFFFFFFFF a           # 用扇区1 KeyA 攻击全卡，输出到 a
hf mf rdbl 0 a FFFFFFFFFFFF                # 读块 0
hf mf dump                                 # 全卡 dump 到 .bin/.eml/.json
```

语法要点：`nested <blk> o <keytype> <key> <outkeytype>` 中 `o` 表示"在线"（卡在场）。

### Ultralight/NTAG 与 Desfire

**Ultralight/NTAG** 是页结构：页 0–1 = UID(7B)+BCC，页 2 = 内部/锁位，页 3 = CC（能力容器，`E1 10 xx 00`），页 4 起用户区。命令 `30 <page>` 读 4 页 16 字节，`A2 <page>` 写 4 字节，NTAG 有 `1B <pwd 4B>` 密码认证、`3A` 快速读。dump 通常 64/144/888 字节。

**Desfire** 走 ISO14443-4 + ISO7816 APDU，结构是"应用 → 文件"：

```
90 <INS> 00 00 <Lc> <data> 00        # 包装后的 APDU
```

常用原生命令：`5A` SelectApplication、`60` GetVersion、`6A` GetApplicationIDs、`AF`/`BD` ReadData（版本差异，**需实测**）、`3D` WriteData、`45` GetCardUID、`AA` AuthenticateISO（3DES/AES）。没有密钥时只能做**信息收集**：GetVersion 会泄露硬件/软件版本与 UID，本身就是题点。不同 DESFire 版本的读命令码不一致，先 `60` 看版本再选。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 标准/算法层（ISO14443-3 的命令集、CRYPTO1 的 LFSR、防碰撞的 BCC）｜L2 硬件与固件层（Proxmark3 Iceman 构建、libnfc/mfoc、读卡器型号）｜L3 系统/环境层（Linux udev、magic 卡的代次、手机 NFC 与 HCE 的厂商限制）｜L4 题型层（离线 dump 解析还是需要实卡的密钥恢复）。算法层自 2008 年被攻破后就不再变化，环境层则是每年换一批可买到的读卡器。
- **L1｜ISO14443-A 命令与防碰撞**：仍然成立。ISO/IEC 14443-3:2018 仍是现行版，REQA `26`、WUPA `52`、ANTICOLL `93 20`、SELECT `93 70`、RATS `E0 80` 的字节与 BCC（UID 四字节异或）规则没动；正文 §命令表 可直接拿去和逻辑分析仪波形逐字节对。
- **L1｜MIFARE Classic 的 CRYPTO1**：仍然成立（作为已破算法）。48 位 LFSR 在 2008 年被 Nohl 与 Plötz 攻破后 NXP 没有修，只是用 Plus/DESFire 替代；所以 dump 题里 Classic 仍是绝对主力，正文的三条路里"已知一个扇区密钥"的 nested 仍是首选。
- **L2｜Proxmark3 Iceman 固件**：窗口收窄。正文标的 v4.18x 只是 2024 年的构建号，2025 年已推进到 v4.19xx；`hf search`、`hf mf autopwn` 仍在，但 `hf mf chk` 现在要求显式 `--1k/--2k/--4k`，照抄老 wiki 会报参数错。
- **L2｜mfoc 0.10.7 与 libnfc 1.8.0**：窗口收窄。两者最后发布都在 2019 年前后，对新内核要手写 udev 规则、对 ACR122U 的克隆固件兼容性也差；能拿到 Proxmark3 时优先用它，`mfoc -O` 只当没有 Proxmark 时的离线兜底。
- **L2｜ACR122U 的可得性**：已失效（采购路径）。ACS 已把 ACR122U 归入 legacy 并主推 ACR1252U，市面新货多为克隆固件，`nfc-mfclassic w` 写块 0 的失败率明显上升；要复现写 UID 得先确认手里是 gen1a 或 gen2 的 magic 卡。
- **L3｜访问位反码校验**：仍然成立。扇区尾块第 4 字节必须等于 `~b1 & ~b2 & ~b3`，不匹配就说明尾块被改过或块定位错了；正文那行 Python 仍是五秒内判断"这个扇区被动手了没有"的最快办法。
- **L3｜手机 NFC 与 HCE 模拟**：窗口收窄。Android 15（API 35）与 iOS 18 的 CoreNFC 仍以读 NDEF 为主，钱包类应用受厂商白名单限制；拿手机当门禁卡交题的路线在 2023 年后基本走不通，老实上 Proxmark3 或 Flipper。
- **L3｜Ultralight/NTAG 的密码保护**：条件可用。`1B` 认证后 `3A` 快速读的流程未变，密码常是 4 字节 ASCII；但 NTAG 213/215/216 的页数与 CC 布局各不相同，正文 §Ultralight 那段给的 64/144/888 字节三个尺寸要以实读的 CC 为准。
- **L4｜题型**：仍然成立。给 1024/4096 字节 `.mfd` 的离线 dump 题仍是主流（不需要硬件），需要邮寄读卡器的实体题在线上赛已很少；难点从"解密钥"转成"读访问位后判断哪块能读"。
- **验证**：`stat -c %s card.mfd` 应为 1024 或 4096，`xxd -l 32` 看块 0 的 UID 与 BCC 是否自洽，尾块用 `b4 == (~b1 & ~b2 & ~b3) & 0xFF` 校验；有卡时 `hf 14a reader` 返回的 ATQA/SAK 要与文件里的厂商块一致，否则说明 dump 与手上的卡不是同一张。

## 攻击链与解题流程

### Step 1 判定输入类型

```bash
file card.mfd; stat -c '%s' card.mfd
xxd -l 32 card.mfd
```

前提：能读附件。失败分支：文件是文本 dump（Proxmark3 `.eml` 每行 `block: hex`），用 `awk` 转二进制；是 `hf 14a list` 日志则先按帧切分。

### Step 2 解析扇区（无密钥也能看结构）

```python
data = open("card.mfd", "rb").read()
for sec in range(len(data) // 64):
    for blk in range(4):
        off = sec * 64 + blk * 16
        b = data[off:off + 16]
        tag = "TRAILER" if blk == 3 else ("MFR" if sec == 0 and blk == 0 else "DATA")
        print(f"S{sec} B{blk} {tag} {b.hex(' ')}")
```

前提：1K 卡按 64 字节/扇区切分。失败分支：4K 卡后 8 扇区是 16 块，须按块边界重切；Ultralight 是 4 字节页，别用这个脚本。

### Step 3 提取明文线索

```bash
strings -n 4 card.mfd                      # flag 常直接躺着
xxd -c 16 card.mfd | grep -Ei 'flag|ctf|pass|key'
python3 -c "d=open('card.mfd','rb').read(); print(d[64:80])"
```

前提：数据区未加密（Mifare 只加密空口，dump 若已解则明文）。失败分支：dump 全是 `00`/`FF` 且尾块 Key 未知 → 说明只抓到结构，需要 Step 4。

### Step 4 密钥恢复

```bash
# 有 Proxmark3
hf mf chk --1k -f /usr/share/proxmark3/dictionaries/keys.lst
hf mf nested 1 o a FFFFFFFFFFFF a
hf mf autopwn
# 有 ACR122U/libnfc
mfoc -O card_full.mfd
mfcuk -C -R 0:A0A1A2A3A4A5 -s 250 -v 3
```

前提：卡必须在场且可交互。失败分支：`mfoc` 报 "No sector" 说明一个已知键都没有，先跑字典 `mfcuk` 全打；全失败则卡可能是 Plus/Desfire 或密钥非标准。

### Step 5 克隆或模拟

```bash
hf mf cload card_full.mfd                  # 写回 UID 可写的 magic 卡
hf mf sim --1k -u 11223344                 # 模拟（需要 UID 匹配）
```

前提：目标卡是 UID 可写卡（gen1a 需 `40` 后门，gen2 直接写块 0）。失败分支：写块 0 报错 = 普通卡，UID 不可改，只能改数据区；模拟时读卡器校验 UID 就用真卡。

### Step 6 校验

```bash
hf mf dump --1k && hf mf rdbl 0 a FFFFFFFFFFFF
nfc-mfclassic R a u verify.bin             # 回读比对
```

前提：写后卡仍在场。失败分支：回读校验失败通常是写保护位（访问位 111）或 magic 卡不是真 UID 可写。

## 常见变体与绕过

- **4K 卡**：扇区数 40（32+8），后 8 扇区 16 块，脚本必须按块表而非固定 64 字节步进。
- **嵌套扇区**：某些扇区 KeyA 不可读（访问位 011/101），只能靠同一密钥复用或 darkside。
- **Desfire 无密钥**：只有 GetVersion/GetApplicationIDs/GetCardUID 可用，题点常在版本号或 UID 派生。
- **Ultralight 密码保护**：`1B` 认证后 `3A` 快速读，密码常是 4 字节 ASCII（`PWD!`）。
- **逻辑分析仪波形**：13.56 MHz 载波，106 kbit/s OOK，按 9 位帧（起始位+8 数据）解，先找 `26`/`52` 短帧同步。
- **PN532 抓包**：`00 00 FF` 帧头 HSU 协议，`D4` 命令 / `D5` 响应，`4A` InListPassiveTarget、`42` InCommunicateThru 最常见；Flipper Zero 的 `.nfc` 是文本，直接读 `UID`/`Data` 字段。

## 工具与脚本模板

```bash
# 纯软件解析 dump：找扇区尾块与非默认访问位
python3 - <<'PY'
d = open("card.mfd", "rb").read()
for i in range(0, len(d), 16):
    b = d[i:i+16]
    if i % 64 == 48:
        if b[6:9] != b"\xff\x07\x80":
            print(f"非默认尾块 @{i:#06x}: {b.hex(' ')}")
PY
```

```python
# 访问位反码校验（判断尾块是否被篡改）
def access_bits(trailer):
    b1, b2, b3, b4 = trailer[6:10]
    return b4 == (~b1 & ~b2 & ~b3) & 0xFF, (b1, b2, b3)
```

```bash
# libnfc 全流程
nfc-list
mfoc -O full.mfd
nfc-mfclassic r a u full.mfd               # r=读, a=用 A 键, u=UID 卡
nfc-mfclassic w a u full.mfd               # 写回
```

```bash
# Proxmark3：先识别再动手
hf search
hf 14a reader
hf mf autopwn
hf mf dump --1k
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| dump 1024B 但只有前 4 块有数据 | 只 dump 了块 0–3 | 全卡 dump，或按扇区补 |
| 尾块 `FF 07 80 69` 看不出 KeyB | 出厂 KeyB 就是 FF×6 | 直接用 `FF FF FF FF FF FF` 试 |
| 访问位反码不匹配 | 尾块被改写或读错块 | 重新定位尾块偏移 |
| `hf mf rdbl` 报 auth 失败 | 密钥类型/扇区错 | 换 A/B 键与扇区号 |
| mfoc 卡住 | 卡离开场或 nested 不可用 | 用 darkside，或换 Proxmark3 |
| 写 UID 失败 | 普通卡 UID 只读 | 换 magic gen1a/gen2 |
| Desfire 读不出 | 命令码与版本不符 | 先 `60` GetVersion |
| 抓包 CRC/校验错 | 采样率或阈值错 | 用 2 MS/s 以上重采 |

如何确认假设：卡型判定靠 ATQA+SAK 与实际读块长度一致；密钥是否正确，看 `hf mf rdbl` 是否返回 16 字节而非 NAK；克隆是否成功，回读块 0 的 UID 与原卡逐字节相同。

## 进阶方向

- MIFARE Plus SL3 的 AES 认证与降级。
- DESFire EV2 的 Secure Messaging（CMAC 加密）逆向。
- 空口侧信道：时序差做密钥枚举。
- NFC 中继攻击（relay）与距离绕过。
- 手机 HCE 与 EMV 交易流程。

## 参考来源

- [Proxmark3 Wiki: Mifare Tag Operations（rdbl/nested/darkside 语法）](https://github.com/Proxmark/proxmark3/wiki/Mifare-Tag-Ops) — 访问于 2026-12-03
- [Proxmark3 仓库（Iceman 固件与命令文档）](https://github.com/Proxmark/proxmark3) — 访问于 2026-12-03
- [PN53x 芯片资料汇总（nfc-tools）](https://nfc-tools.github.io/resources/chips/pn53x/) — 访问于 2026-12-03
- [PN532 使用指南（nfc fyi）](https://nfcfyi.com/guide/pn532-guide/) — 访问于 2026-12-03
- [libnfc 项目（nfc-list/nfc-mfclassic 工具集）](https://github.com/nfc-tools/libnfc) — 访问于 2026-12-03
- [mfoc（Mifare Classic 离线密钥恢复）](https://github.com/nfc-tools/mfoc) — 访问于 2026-12-03
- [ISO/IEC 14443-3 标准概览（Wikipedia，含防碰撞流程）](https://en.wikipedia.org/wiki/ISO/IEC_14443) — 访问于 2026-12-03
