---
title: "CTF Misc - 银行卡与 EMV/ICCD 交易数据攻防"
categories: ["misc"]
topics:
  - "EMV TLV"
  - "ARQC"
  - "CAPK 校验"
  - "PBOC 与 ICCD"
  - "磁条与降级交易"
  - "ISO 8583 报文"
signals:
  - "附件是 ICCD 数据文件，或 .emv/.tlv 二进制块"
  - "题面出现 AID、PAN、ARQC、ATC、IAD、TVR 等 EMV 字段名"
  - "给出卡片交易日志、USSD/OTA 短信或银联 8583 报文"
  - "要求验证卡片真伪、还原被篡改的金额或伪造交易凭证"
  - "仅有磁条轨道数据（Track1/Track2）而无芯片数据"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - 银行卡与 EMV/ICCD 交易数据攻防

> **适用版本**：EMV Book 1-4（4.3/4.4）、PBOC 3.0、ISO 8583 与 ISO 7813 磁条规范；具体收单机构参数需实测
> **最后更新**：2026-12-09
> **覆盖**：TLV/BER-TLV 解析、ICCD 卡数据破坏、ARQC 与应用密文、CAPK 与 SDA/DDA 校验、磁条与降级交易、8583 报文还原
> **参考**：EMVCo 官方规范 Book 1-4、PBOC 3.0 规范、ISO 8583 资料、公开的 EMV 安全研究

**与既有文章的分工**：`misc-rfid-nfc.md` 讲 Mifare/NFC 层协议，`crypto-mac-forgery.md` 讲通用 MAC 伪造；本文专攻金融卡交易层的 EMV/ICCD 数据与报文结构。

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

**信号一：附件是 ICCD 数据文件，或 .emv/.tlv 二进制块**

ICCD 是 PBOC/EMV 的"卡片个人化数据文件"，本质是一串 BER-TLV。用十六进制视图看到 `6F`（FCI 模板）、`84`（DF Name，即 AID）、`A5`（FCI 专有模板）、`9F38`（PDOL）即可确认。文件里通常还能看到 `50`（应用标签）、`5F2D`（语言）、`87`（应用优先指示符）。

优先动作：`xxd` 全量 dump → 递归展开 TLV → 把每个标签与长度对齐成表格，先看有没有 `9F4B`（SDAD）、`9F26`（AC）、`9F36`（ATC）这类"会被校验"的字段。

**信号二：题面出现 AID、PAN、ARQC、ATC、IAD、TVR 等字段名**

字段名本身就是路线图。出现 ARQC/AC 且在问"能不能通过"，走密码学校验线；出现 TVR/CVM/9F34 且在问"为什么离线批准了"，走终端行为与降级线；只出现 AID/PAN 多是解析题，考 TLV 与格式还原。

**信号三：给出卡片交易日志、USSD/OTA 短信或银联 8583 报文**

8583 报文先看前 4 字节 MTI（如 `0200`、`0800`、`0100`），再按位图取域。日志/短信里的"交易金额 000000001000"是 BCD 压缩数字，除以 100 才是元；不要当十进制字符串读。

**信号四：要求验证卡片真伪、还原被篡改的金额或伪造交易凭证**

这类题几乎必须落到签名或 MAC：SDA 用 CAPK 解 SSAD，DDA 用 ICC 公钥做动态签名，ARQC 由卡片用派生会话密钥对交易数据做 MAC。凡是"改了数据还要过校验"的，先确认密钥是否在题面泄露，否则要先攻密钥派生或降级到磁条。

**信号五：仅有磁条轨道数据（Track1/Track2）而无芯片数据**

磁条无密码学保护，`%B` 与 `;` 开头的两段就是 Track1/Track2。题目若给出"芯片卡但终端走了磁条"，考的是 fallback 降级条件；若给出服务码（service code）第三位为 `2`/`6`，说明该卡"支持芯片"，此时降级本身就是漏洞点。

Triage 决策（按序命中即停）：

1. 有二进制附件且首字节落在 `6F/70/77/80/9F` → 先做 TLV 递归解析，产出标签表。
2. 有 ARQC/SDAD/签名且问"是否合法" → 走 CAPK/SDA/DDA 校验链，找密钥来源。
3. 有金额、日期、ATC 且要求"改后仍通过" → 判断校验覆盖范围（ARQC 覆盖哪些标签）。
4. 只有磁条 → 直接做 Track 解析 + Luhn + 服务码语义，不要浪费时间找芯片数据。
5. 有 8583 报文 → 先解位图与域 4/11/12/13/37/39/55，域 55 内再套一层 TLV。
6. 以上都不成立但出现"离线批准/降级/两次交易不一致" → 走 ICCD 篡改与终端参数线。

## 核心知识点

### 1. EMV 数据对象与 BER-TLV 编码

EMV 用 BER-TLV：`Tag | Length | Value`。标签首字节低 5 位为 `11111` 时是双字节标签（如 `9F26`、`5F2D`）；首字节 bit6 为构造位（`0x20`），表示 Value 内还有 TLV 嵌套（`6F`、`70`、`77`、`A5`、`BF0C` 都是构造型）。长度字节最高位为 1 时是长形式：`0x81 LL` 表示后跟 1 字节长度，`0x82 LL LL` 表示后跟 2 字节长度，最大到 `0x84`。

```python
def parse_tlv(buf, pos=0):
    items = []
    while pos < len(buf):
        tag = buf[pos]; pos += 1
        if (tag & 0x1F) == 0x1F:                 # 双字节标签
            tag = (tag << 8) | buf[pos]; pos += 1
        ln = buf[pos]; pos += 1
        if ln == 0x81:
            ln = buf[pos]; pos += 1
        elif ln == 0x82:
            ln = (buf[pos] << 8) | buf[pos + 1]; pos += 2
        elif ln > 0x84:
            raise ValueError("非法长度字节 %02X" % ln)
        val = buf[pos:pos + ln]; pos += ln
        items.append((tag, val))
    return items
```

失败分支：解析在中途对不齐（`pos` 越界或长度非法），说明输入被截断或含非 TLV 前缀——先定位第一条错位标签前的最大合法偏移，从该偏移重新同步，不要硬加容错跳过。

### 2. 关键标签的语义与互相覆盖关系

`9F26` 应用密文（AC，8 字节，ARQC/TC/AAC 共用此标签）、`9F27` CID（密文信息数据，高 2 位决定 `80`=ARQC、`40`=TC、`00`=AAC）、`9F36` ATC（应用交易计数器，2 字节）、`9F10` IAD（发卡行应用数据，含 CVN 与派生信息）、`95` TVR（终端验证结果 5 字节）、`9F34` CVM 结果（3 字节）、`9F37` 不可预测数、`9F02` 授权金额（n12，BCD，含小数位）、`9F03` 其他金额、`9A` 交易日期（YYMMDD BCD）、`9F21` 交易时间、`9F33` 终端性能、`9F35` 终端类型、`9F1E` IFD 序列号。

```python
TAGS = {
    0x9F26: "AC", 0x9F27: "CID", 0x9F36: "ATC", 0x9F10: "IAD",
    0x95: "TVR", 0x9F34: "CVM", 0x9F37: "UN", 0x9F02: "Amount",
    0x9A: "Date", 0x9F21: "Time", 0x9F33: "TermCap", 0x9F35: "TermType",
    0x82: "AIP", 0x94: "AFL", 0x84: "DFName", 0x5A: "PAN",
}
def bcd(v):                                   # 金额/日期类均为 BCD
    return int(v.hex())
cid = 0x80
print({0x80: "ARQC", 0x40: "TC", 0x00: "AAC"}[cid & 0xC0])
```

失败分支：`95` 的 TVR 与 `9F34` CVM 结果对不上（例如 TVR 报"在线 PIN 失败"但 CVM 结果写"脱机 PIN 成功"），说明两份数据来自不同交易或被人为拼装，优先按交易时间/ATC 分组而不是按字段名配对。

### 3. ICCD 卡数据文件与"可改写即离线批准"

ICCD 文件按记录组织：`70` 模板包住若干条记录，记录内再嵌 `57`（Track2 等价数据）、`5F24`（有效期）、`8E`（CVM 列表）、`9F07`（应用用途控制）、`9F08`（应用版本号）、`9F0D`（IAC 默认）、`9F0E`（IAC 拒绝）、`9F0F`（IAC 联机）等。关键点：**IAC 三兄弟决定"什么情况必须联机/拒绝"**，而它们就在卡片数据里。

改写 `9F0E`/`9F0F` 把"金额超限必须联机"变成"允许脱机"，或把 `9F07` 的用途位放宽、把 `5F24` 有效期延后，就可能让终端在离线状态下用 TC 而不是 ARQC 结账——这是 ICCD 类题的核心机理。注意：真卡上这些字段被 SDA/DDA 签名覆盖，改了就过不了校验；CTF 里通常题面直接给"校验被禁用/终端不校验"的前提，需实测确认。

```python
def find_tags(buf, pos=0, want=(), path=()):
    hits = []
    for tag, val in parse_tlv(buf[pos:]):
        path2 = path + (tag,)
        if tag in want:
            hits.append((path2, val))
        if tag in (0x6F, 0x70, 0x77, 0xA5, 0x61, 0xBF0C):
            hits += find_tags(val, 0, want, path2)
    return hits
for p, v in find_tags(fcidata, want={0x9F0E, 0x9F0F, 0x9F07, 0x5F24}):
    print([hex(x) for x in p], v.hex())
```

失败分支：改完 ICCD 后终端返回 `6985`（使用条件不满足）或直接拒绝应用，说明该字段属于 AFL 覆盖区且被签名保护——退回去找"是否提供了 CAPK 或终端跳过校验的开关"，而不是继续调字节。

### 4. 交易流程：GPO → READ RECORD → GENERATE AC

标准流程四步：① SELECT PPSE/AID 拿 FCI；② GPO（GET PROCESSING OPTIONS）携带 PDOL 数据，卡片回 AIP + AFL；③ 按 AFL 逐条 READ RECORD 取记录；④ 交易结束时 GENERATE AC 带 CDOL 数据，卡片回 CID + AC + ATC + IAD。AIP（标签 `82`）的 bit 决定支持 SDA/DDA/卡holder 验证/静态数据认证；AFL（`94`）是"短格式"的 TLV，每 4 字节一组：SFI、起始记录、结束记录、参与认证的记录数。

```python
pdol = bytes.fromhex("9F37049F02069F03069A03")     # 仅示意标签序列
# 真实 PDOL 是"标签+长度"的拼接，长度写在标签后
def build_gpo_data(pdol_bytes, values):
    out, i = b"", 0
    while i < len(pdol_bytes):
        tag = pdol_bytes[i:i+2] if pdol_bytes[i] == 0x9F else pdol_bytes[i:i+1]
        i += len(tag); ln = pdol_bytes[i]; i += 1
        out += values[tag.hex().upper()][:ln]
    return bytes([0x83, len(out)]) + out
# APDU: 80 AE 50 00 <Lc> <GPO数据> 00
```

失败分支：GPO 返回 `6A81`（功能不支持）或 `6700`（长度错），八成是 PDOL 长度拼错——PDOL 里标签后的那个字节是**该标签要提供的字节数**，不是标签数量；按 `9F02`→6、`9A`→3、`9F37`→4 逐项裁齐。

### 5. ARQC 与密钥体系（MDK/IMK、CVN）

ARQC 是卡片用"派生会话密钥"对一段交易数据做的 MAC。数据源主要是 CDOL 指定的那些标签（金额、日期、ATC、UN、TVR、货币码等），派生链大致是：发卡行主密钥 MDK → 按 PAN/序列号派生 IMK-AC → 按 ATC 派生每笔会话密钥 → 对交易数据做 MAC。IAD（`9F10`）里带着 CVN（密文版本号）与派生参数，`9F36` ATC 决定用哪一把会话密钥。因此**同一张卡改金额就必须改 ATC 或重算 MAC**，这就是"改金额题"的墙。

```python
# 仅示意：ARQC 输入数据的组装顺序由 CDOL 决定，不可凭直觉排序
cdol_tags = ["9F02", "9F03", "9F1A", "95", "5F2A", "9A", "9F37", "9F36"]
def ac_input(tlv_map, order):
    return b"".join(tlv_map[t] for t in order if t in tlv_map)
# 之后是 <session_key> 上的 MAC（ISO 9797-1 Alg3 / DES-CBC 后 8 字节）
# 会话密钥 = 派生(IMK-AC, ATC || ...)，密钥不可得则本步必然失败
print(ac_input({"9F02": b"\x00\x00\x00\x00\x10\x00",
                "9F36": b"\x00\x2A"}, ["9F02", "9F36"]).hex())
```

失败分支：算出 MAC 与 `9F26` 不符，先排除三类常见偏差——CDOL 顺序取错（用 PDSE 而非真实 CDOL）、填充方式不同（`80 00..` 与 `00..`）、以及 ATC 是否把"当前交易"还是"下一笔"计入；三者任一错都必然全错，需实测对齐。

### 6. CAPK 与 SDA/DDA/CDA 校验链

SDA：卡片静态数据 + 发卡行私钥签名 → 卡片里存 SSAD（`93`）；终端用对应 CAPK（RID + 索引 + 模数 + 指数 + 有效期 + 哈希算法）验证。CAPK 列表通常由 `BF0C`/`9F2A` 之外的终端参数给出，或题目直接给一份 CAPK 表。DDA：卡片用 ICC 私钥对终端给出的 UN 动态签名（`9F4B` SDAD），终端用 ICC 公钥验签，ICC 公钥证书又由 CAPK 签发。CDA 把签名绑进 GENERATE AC 的响应里。

```python
def rsa_verify(sig, msg_hash, n, e, hash_id="01"):
    # 恢复签名后应形如 6A || 填充FF || 04 || hash_id || hash
    from hashlib import sha1
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes((n.bit_length() + 7) // 8, "big")
    return m.startswith(b"\x6a") and m[-20:] == sha1(msg_hash).digest()
# 实际应校验完整 PKCS#1 v1.5 结构、哈希算法标识与填充长度
```

失败分支：验签失败但字段都对，先查 CAPK 索引是否被替换（`9F2A`/终端表索引不一致会让终端取到另一把公钥），再查哈希算法标识（EMV 用 `01`=SHA-1、`02`=SHA-256）与模数末尾填充是否被去掉；CTF 里常见"换公钥"把戏。

### 7. 磁条数据与 fallback 降级

Track2 形如 `PAN=YYMM<服务码><自由域>=`，`=` 是分隔符（部分系统用 `D`），服务码 3 位：第一位 interchange、第二位授权处理、第三位 `2`/`6` 表示"支持芯片"。Track1 形如 `%B<PAN>^<姓名>^<附加数据>?`。PAN 必须过 Luhn（模 10），末位是校验位，前 6-8 位是 BIN。降级（fallback）触发条件：芯片读失败、终端不支持、或应用被阻塞，终端退回磁条并置 TVR 相应位——攻击者伪造"芯片不可用"即可让交易走无密码学保护的磁条。

```python
def luhn_ok(pan: str) -> bool:
    s, alt = 0, False
    for ch in reversed(pan):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9: d -= 9
        s += d; alt = not alt
    return s % 10 == 0

def parse_track2(t2: str):
    pan, rest = t2.strip(";").split("=")
    return {"pan": pan, "exp": rest[0:4], "svc": rest[4:7], "discretionary": rest[7:]}
print(parse_track2(";4111111111111111=25121011234567890?"))
```

失败分支：Luhn 不过但题面坚称数据有效，检查是否把 `=` 后的自由域也算进了 PAN，或数据用了 `D` 作分隔符；若 Track2 与 ICCD 里的 `57` 不一致，说明是拼接伪造，比对有效期与服务码即可定位。

### 8. ISO 8583 报文与 EMV 字段映射

结构：MTI（4 位 BCD，如 `0200` 消费、`0210` 响应、`0800` 网络管理）+ 1 或 2 组位图（每组 8 字节，bit1 置位表示有第二组）+ 按域号升序排列的域值。常用域：2 主账号、3 处理码、4 交易金额（n12，分）、7 传输时间（MMDDhhmmss）、11 系统跟踪号、12 本地时间、13 本地日期、14 有效期、22 输入方式（`051`=芯片、`021`=磁条）、35 Track2、37 检索参考号、39 响应码、41 终端号、42 商户号、49 货币码、55 芯片数据（内嵌 TLV）。判"是否芯片交易"看域 22 与域 55 是否同时存在。

```python
def parse_bitmap(bm: bytes):
    bits = []
    for i, byte in enumerate(bm):
        for b in range(8):
            if byte & (0x80 >> b):
                bits.append(i * 8 + b + 1)
    return bits
def mti_kind(mti: str):
    return {"0200": "消费请求", "0210": "消费响应", "0800": "网络管理"}.get(mti, "未知")
print(parse_bitmap(bytes.fromhex("F23000000000C000"))[:8], mti_kind("0200"))
```

失败分支：解出的域号对不上（出现明显越界的域 128 或长度溢出），通常是位图取错了偏移——8583 前 4 字节是 MTI 的 ASCII 还是 BCD 需按实际报文确认，若是 ASCII 则位图从第 4 字节开始，且长度域可能额外存在 2 字节。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（EMV Book 1-4 与 ISO 8583/7813 的编码是否还这样规定）｜L2 实现层（CAPK 哈希标识、pycryptodome 与 cryptography 的 DES/MAC 行为）｜L3 工具/环境层（emv-tools、pyscard、离线解析链路能否跑起来）｜L4 题型层（解析题、复算题、降级题各还剩多少）；真卡在 2023 年后大面积 token 化，但题面给的是构造数据，L1 这一层仍然管用。
- **L1｜BER-TLV 编码**：仍然成立。双字节标签判据（首字节低 5 位为 `11111`）、构造位 `0x20` 与 `81`/`82` 长长度形式自 EMV 4.x 未改，EMVCo 2023 年后的规范维护仍兼容这套编码；本文的 `parse_tlv` 递归与「构造型必须展开」仍是解析第一步。
- **L1｜ARQC 派生链（MDK→IMK-AC→会话密钥）**：仍然成立。ISO 9797-1 Alg3 的 DES-CBC 取后 8 字节作 MAC、按 ATC 派生会话密钥的做法没有换算法，所以「改金额必须改 ATC 或重算 MAC」这条结论继续成立；变的只是真实卡片多用 token 替代 PAN，题面里的 PAN 是构造的。
- **L2｜CAPK 与 SDA/DDA 验签**：窗口收窄。新发 CAPK 正从哈希标识 `01`（SHA-1）转向 `02`（SHA-256），拿 2023 年之后的卡组织参数去验旧题签名会整体失败；验签前先读 `9F2A` 与终端 CAPK 表里的哈希标识，不要默认 SHA-1，具体以各卡组织参数公告为准。
- **L2｜`cryptography` 的 `TripleDES`**：窗口收窄。43.0（2024）把 `TripleDES` 与 `ARC4` 挪进 `hazmat.decrepit`，并计划在 48.0.0 从主模块移除；ARQC 的 DES 三密钥 MAC 直接用 pycryptodome 的 `DES3` 更稳，仍从旧路径导入的脚本会在下次升级时报 ImportError。
- **L2｜标准库手写 TLV 与 BCD**：仍然成立。Python 3.12/3.13 的 `int.from_bytes`、`bytes.hex()` 语义未变，BCD 金额仍需按半字节手工拼，别指望 `int(hexstr, 16)` 自动处理 n12 的小数位；这类只依赖标准库的脚本十年内不会因环境升级失效。
- **L3｜`emv-tools`**：仅历史题。该项目 2010 年代初停更，在 GCC 13（2023-04）、14（2024-05）与新版 PCSC-lite 下 autotools 构建经常失败，发行版包也在逐步下架；CTF 实际只需要本文的 `parse_tlv` 与 `walk` 两个函数，不必为编译环境耗时间。
- **L3｜`pyscard` 读卡链路**：条件可用。真实读卡依赖 PCSC 守护进程与 udev 权限，容器里没有 `/dev/bus/usb` 时 `readers()` 直接返回空列表；题目给的是离线 ICCD 文件时不要引入读卡依赖，只有需要「模拟一张卡」时才值得配。
- **L4｜纯解析题**：仍然成立。2023 年后主流出题形态仍是「给一段 ICCD 或 8583 报文，问 PAN、有效期、是否芯片卡、金额」，考的是本文的 TLV 展开与域 55 二次解包；这类题不需要密钥，答多反而扣分。
- **L4｜复算与降级题**：条件可用。要求复算 ARQC 或伪造 TC 的题必须在题面给 MDK/IMK 或明确「终端不校验」，否则设计上无解；2023 年后的新题更常把坑放在 CDOL 顺序与填充方式上，而不是让你爆破密钥。
- **验证**：跑 `python3 -c "import Crypto,cryptography;print(Crypto.__version__,cryptography.__version__)"` 对照脚本里的 `DES3` 与 `CMAC` 调用，再用 `openssl version` 确认主版本、用 `openssl list -cipher-algorithms` 确认输出里有 `DES-EDE3-CBC`，即三密钥 DES 仍在默认 provider 里；三者都通过，本文的 MAC 与验签链路才算在当前环境可跑。

## 攻击链与解题流程

### Step 1：盘点输入，确定这是"解析题"还是"密码题"

**目的**：避免在无密钥的题里死磕 ARQC 复算，或在纯解析题里过度联想。

**命令**：

```python
import pathlib
raw = pathlib.Path("card.iccd").read_bytes()
print(len(raw), raw[:16].hex())
print("疑似 TLV 起点:", [hex(b) for b in raw[:4]])
# 命中 6F/70/77/80/9F 即可按 TLV 走
```

**失败分支**：首字节不是标签而是 ASCII（如 `{"data":`、`BEGIN`），说明外面还包了一层编码——先 base64/hex 解一次，再回到本步。

### Step 2：递归展开 TLV，产出标签-偏移-长度表

**目的**：把所有可校验字段（AC、SDAD、ATC、IAD、有效期、金额）标出来，形成后续改动的边界。

**命令**：

```python
def walk(buf, base=0, depth=0, out=None):
    out = out if out is not None else []
    pos = 0
    while pos < len(buf):
        start = pos
        tag = buf[pos]; pos += 1
        if (tag & 0x1F) == 0x1F:
            tag = (tag << 8) | buf[pos]; pos += 1
        ln = buf[pos]; pos += 1
        if ln == 0x81: ln = buf[pos]; pos += 1
        elif ln == 0x82: ln = (buf[pos] << 8) | buf[pos+1]; pos += 2
        out.append((depth, hex(tag), base + start, ln, buf[pos:pos+ln].hex()))
        pos += ln
    return out
for r in walk(raw[:200]):
    print(*r[:4], r[4][:24])
```

**失败分支**：出现长度为 0 或标签 `00` 的项，多半是把填充字节当 TLV 了——遇到 `00` 直接跳到下一个非零字节并记录偏移，继续解析。

### Step 3：判定校验覆盖面，找出"改了不用重算"的字段

**目的**：确认金额、有效期、卡号是否被 SDA/DDA 签名或 ARQC 覆盖，锁定可自由改写的空隙。

**命令**：

```python
signed = {0x93, 0x9F4B, 0x9F26}            # SSAD / SDAD / AC
mutable_like = {0x5F24, 0x9F07, 0x9F0E, 0x9F0F, 0x8E, 0x9F34}
def classify(tags):
    return {hex(t): ("受签名保护" if t in signed else
                     "疑似可改" if t in mutable_like else "中性")
            for t in tags}
print(classify({0x93: 1, 0x5F24: 1, 0x9F26: 1}))
```

**失败分支**：所有字段都被标成"受签名保护"且题面不给密钥，说明路线错了——转 Step 5 的降级/磁条路线，而不是继续找空隙。

### Step 4：按需重算 MAC 或签名，或构造降级证据

**目的**：让篡改后的数据通过校验，或论证"终端本应拒绝却批准了"。

**命令**：

```python
# 若能拿到派生密钥，复算 AC；否则至少验证"改金额后 ATC/AC 不变"这一矛盾
before = {"amt": "000000001000", "atc": "002A", "ac": "A1B2C3D4E5F60718"}
after = {"amt": "000000009999", "atc": "002A", "ac": "A1B2C3D4E5F60718"}
assert before["ac"] == after["ac"]
print("金额变了而 AC 未变 -> 该 AC 不是本笔交易的合法 ARQC")
```

**失败分支**：AC 随金额变化却仍验证通过，说明密钥被泄露或题面用了简化算法——回去找题面是否给了 MDK/IMK 或固定密钥，别再假设"不可能"。

### Step 5：还原并交叉验证最终结论

**目的**：把解析结果落到具体答案（金额、PAN、有效期、批准原因），并用第二条独立证据自证。

**命令**：

```python
amount = int("000000001000")      # BCD n12，单位分
print("金额 = %.2f 元" % (amount / 100))
pan = "4111111111111111"
print("Luhn:", luhn_ok(pan), "BIN:", pan[:6])
print("有效期:", "20" + "2512"[2:4], "-" + "2512"[0:2])
```

**失败分支**：两条证据矛盾（如 Track2 有效期与 ICCD `5F24` 不同），优先信芯片数据并检查是否被降级；若题面要求"哪个是真的"，按交易发生时的实际走线（域 22）判定。

## 常见变体与绕过

- **改金额不重算 AC**：终端若只看域 4 与域 55 的一致性、不校验 AC 覆盖范围，直接改域 4 即可；解题时先看终端 TVR 是否置了"AC 校验失败"位。
- **替换 CAPK 索引**：把 `9F2A` 或终端 CAPK 表指向另一把公钥，让伪造的 SSAD 通过；特征是 RID 相同而索引位数变化。
- **降级到磁条**：伪造"芯片读失败"让终端置 TVR 的 fallback 位，之后磁条数据无签名，随便改有效期。
- **IAC 放宽**：改 `9F0E`/`9F0F` 让本该联机的交易脱机批准，产出 TC 而非 ARQC。
- **ATC 回滚**：把 `9F36` 改小以复用旧会话密钥，需配合日志里"ATC 不单调"的异常。
- **8583 域 55 与域 4 打架**：一个报文里两处金额不一致，考的是"以哪个为准"及终端/主机各自的校验点。
- **纯解析变体**：只给一串 TLV 要求列出"有效期+卡号+是否芯片卡"，此时不要引入密码学推理，答多反而扣分。

## 工具与脚本模板

EMV 相关工具链以 Python 为主，离线解析用 `emv-tools`/`pyemv`，读卡用 `pyscard`，在线验证仅用于确认 TLV 结构。

```python
# 1) TLV 一键展开（无依赖，最稳）
import sys
buf = open(sys.argv[1], "rb").read()
for d, tag, off, ln, val in walk(buf):        # walk 见 Step 2
    print("  " * d + f"{tag} @{off:04X} len={ln} {val[:32]}")
```

```python
# 2) pyscard 读 ATS/AID（需读卡器，CTF 一般用不上，作对照）
from smartcard.System import readers
r = readers()[0].createConnection()
r.connect()
apdu = [0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10]
data, sw1, sw2 = r.transmit(apdu)
print(bytes(data).hex(), hex(sw1), hex(sw2))   # 9000 才算选中
```

```python
# 3) 8583 域 55 二次解包
f55 = bytes.fromhex("9F2608A1B2C3D4E5F607189F3602 002A".replace(" ", ""))
for tag, val in parse_tlv(f55):
    print(hex(tag), val.hex())
```

失败分支：`emv-tools` 编译失败或缺 PCSC 依赖时不要纠缠环境，直接用上面的纯 Python 解析器——CTF 环境里 90% 的题只需要 `parse_tlv` 与 `walk` 两个函数。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 BCD 当十进制读 | 金额 `000000001000` 读成 1000 元 | n12 是压缩 BCD，单位分，应为 10.00 元 |
| 忽略长长度形式 | 解析到 `81`/`82` 后错位 | `81` 后 1 字节长度，`82` 后 2 字节大端长度 |
| 把构造型当叶子 | `6F`/`70`/`77` 的 Value 被当普通数据打印 | 构造型需递归，判断首字节 bit6（`& 0x20`） |
| ARQC 与 TC 混淆 | `9F27` 高位 `0x80` 却按 TC 处理 | CID 高 2 位：`80`=ARQC、`40`=TC、`00`=AAC |
| 用 PDSE 代替 CDOL | MAC 输入顺序错，怎么算都不对 | 必须用卡片返回的真实 CDOL（`8C`/`8D`） |
| 位图偏移取错 | 域号越界或长度溢出 | 确认 MTI 是 BCD 还是 ASCII，位图起点随之变化 |
| 把 `9F10` 当纯随机 | 找不到 CVN 与派生信息 | IAD 内按 CVN 解析，前若干字节含密钥指示与派生数据 |
| 磁条数据未去分隔符 | Luhn 校验失败 | 先按 `=` 或 `D` 切分，PAN 只取分隔符前部分 |

验证建议：每个结论至少两条独立证据（如有效期同时来自 Track2 与 `5F24`，金额同时来自域 4 与 `9F02`）；若两者冲突，记录冲突本身作为结论的一部分。

## 进阶方向

- 研读 EMV Book 3 的 CDOL/IAC 章节，弄清"终端在什么条件下必须联机"的完整判定树。
- 复现 ISO 9797-1 的 MAC 算法族（Alg1/Alg3），理解 ARQC 填充与截断细节。
- 研究 PBOC 与 EMV 在 `9F10`（IAD 结构）与 qPBOC 上的差异，这是国内题的高频坑。
- 尝试从公开的 CAPK 列表反推 RID/索引规则，理解 SDA 证书链验证路径。
- 关注非接触 qPBOC 的"快速交易"分支：不读记录、只走 GPO + GENERATE AC，字段覆盖完全不同。

## 参考来源

1. [EMVCo Specifications](https://www.emvco.com/specifications/) - EMVCo 官方规范入口，Book 1-4 与相关公告，访问于 2026-12-09
2. [EMVCo 官网](https://www.emvco.com/) - 规范变更与 CAPK 相关通告，访问于 2026-12-09
3. [ISO 8583 标准概览](https://www.iso.org/standard/79451.html) - 金融交易卡报文规范条目（具体版本需实测），访问于 2026-12-09
4. [PC/SC 与 pyscard](https://pyscard.sourceforge.io/) - 智能卡访问库文档，用于读卡与 APDU 调试，访问于 2026-12-09
5. [emv-tools 项目主页](https://github.com/vamosloco/emv-tools) - 开源 EMV 解析工具集，访问于 2026-12-09
6. [ISO/IEC 7813 磁条规范条目](https://www.iso.org/standard/34174.html) - Track1/Track2 结构与字符集（版本需实测），访问于 2026-12-09
