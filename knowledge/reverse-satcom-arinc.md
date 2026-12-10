---
title: "CTF Reverse - 航电与卫星总线：ARINC 429 与 CCSDS 报文还原"
categories: ["reverse"]
topics:
  - "ARINC 429 字格式"
  - "CCSDS 空间包与 TM/TC"
  - "位域与标签解码"
  - "载荷/固件里的协议表"
signals:
  - "附件含 .bin 抓包或串行日志"
  - "题面出现 ARINC/CCSDS/1553/A429 字样"
  - "数据是 32 位字或定长包、有明显同步头"
  - "固件里有字段表和位运算表"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 航电与卫星总线：ARINC 429 与 CCSDS 报文还原

> **适用版本**：ARINC 429-18、MIL-STD-1553B、CCSDS 133.0-B（空间包）与 131.0-B（TM 空间数据链路）口径；位宽与字段序最终以题面给出的 ICD 为准（需实测）
> **最后更新**：2026-12-10
> **覆盖**：ARINC 429 32 位字与奇校验，1553 三种字与消息格式，CCSDS 空间包主头/副头/APID 分流，TM 传输帧同步头与 CADU，固件字段表与掩码反推，遥测流还原到 ASCII
> **参考**：CCSDS 蓝皮书总页、NASA 技术报告库的 CCSDS 文档入口、ARINC 官网、Wikipedia 的 ARINC 429 与 MIL-STD-1553 条目

**与既有文章的分工**：本文只讲航电/航天总线的字与包结构、以及从一段裸比特/字节流还原语义；固件镜像怎么切、怎么解包到"能搜常量"的阶段由 `reverse-firmware-extraction.md` 覆盖，本文从已经拿到比特流或一份字段表开始。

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

**信号一：附件是长度规整的二进制流**：文件不大（几 KB 到几 MB），长度是 4、20 或 6 字节周期的整数倍，用十六进制查看器看开头几十个字，高位区段重复出现相同的几位。这类文件基本没有文件头魔数，`file` 只会说 "data"，正确入口是统计周期而不是找格式。

**信号二：题面直接点名总线**：出现 ARINC、A429、429、1553、CCSDS、APID、遥测、TM/TC、卫星 这类字样时，出题人已经告诉你协议族了，剩下的工作是把手册里的位表抄成代码，不需要去逆向协议本身。

**信号三：比特层面有可辨的同步或校验特征**：`0x1ACFFC1D` 这个 32 位同步标记、或"32 位字里 1 的个数恒为奇数"的统计特征，是这两类协议最硬的身份指纹，比任何字符串搜索都可靠。

**信号四：存在 6 字节头且长度字段自洽**：随便取一个候选起点，读出 6 字节头里的包长字段，按它算下一包起点，若能连续对上三四个包，几乎可以确定是 CCSDS 空间包，而不是任意对齐的巧合。

**信号五：固件里有成对的浮点常量与掩码**：反编译出的数据段里出现 `0x1FFFF`、`0x7FFFF`、`0xFFF` 这类掩码常量，紧邻着一片 float/double 常量与下标访问，基本就是遥测参数表，掩码给位置、浮点给量纲。

Triage 决策（按序命中即停）：

1. 命中 32 位周期 + 奇校验恒定 → 走 ARINC 429，先按第 1 节切流。
2. 命中 20 位周期 + 5 位地址在 1–31 间跳动 → 走 1553，按第 2 节三字模型解消息。
3. 命中 `1ACFFC1D` 或帧长众数稳定 → 走 CCSDS 链路层，按第 4 节对齐 CADU。
4. 命中 6 字节头长度自洽 → 走 CCSDS 空间包，按第 3 节 APID 分流。
5. 只有固件和字段表、没有抓包 → 按第 5 节从掩码反推字段位置，用量纲猜物理量。

## 核心知识点

### 1. ARINC 429 的 32 位字与倒序 label

每字 32 位，单工串行发送，字间隔至少 4 个比特时间。按"先发 label"的物理顺序编号时：bit1–8 为 label、bit9–10 为 SDI（源/目标标识）、bit11–29 为 19 位数据、bit30–31 为 SSM（符号/状态矩阵）、bit32 为奇校验位。label 用八进制书写（如 203 即 0o203 = 0x83），且线上先发 label 的最低位，所以工具里看到的常常是"倒序 label"——把 8 位反向后再读八进制才与手册对得上。

第一步永远是按 4 字节对齐切流并逐字算奇校验：`bin(w).count("1") % 2 == 1` 的通过率高于 90%，才说明端序、边界和字间隔填充都选对了；通过率接近 50% 说明只是在噪声上碰运气。

```
def a429_words(stream, lsb_first=True):                 # 按 32 位对齐切流
    return [int.from_bytes(stream[i:i+4], "little" if lsb_first else "big")
            for i in range(0, len(stream) - 3, 4)]

def a429_decode(w):
    label, sdi = w & 0xFF, (w >> 8) & 0x3            # bit1..8 / bit9..10
    data, ssm = (w >> 10) & 0x7FFFF, (w >> 29) & 0x3  # bit11..29 / bit30..31
    return dict(label=label, sdi=sdi, data=data, ssm=ssm,
                parity_ok=bin(w).count("1") % 2 == 1)   # 奇校验：1 的个数为奇
```

失败分支：大端切完校验全挂时，先怀疑每字只存了 3 字节（有的地面站把 32 位字压掉恒为 0 的高位），补回 bit32 再算；仍不行就查字间是否有 4 位以上的空闲填充。

### 2. 1553 与 ARINC 429 的结构差异

1553B 是命令/响应式总线，字长 20 位：3 位同步头 + 16 位数据 + 1 位奇校验。命令字的 16 位里是 5 位 RT 地址、1 位 T/R、5 位子地址、5 位字数或模式码；数据字同步头为 `100`，状态字同为 `100` 但 16 位被拆成消息差错、服务请求、忙、子系统标志、终端标志等单比特。一条消息 = 命令字（+ 若干数据字）+ 状态字，字间没有分隔符，只能靠同步头切。

识别口径很直接：看到每字 20 位、且命令字里那 5 位地址在 1–31 之间跳动、同一地址反复出现，就是 1553；反过来 32 位周期、带 8 位 label 与奇校验的才是 429。两者都可能出现在同一道题里（总线网关的固件会同时解析两条总线），别急着二选一。

```
def m1553_words(bits):              # bits 为 "0/1" 串，按 20 位一字
    out = []
    for i in range(0, len(bits) - 19, 20):
        w20 = int(bits[i:i + 20], 2)
        sync, body, par = w20 >> 17, (w20 >> 1) & 0xFFFF, w20 & 1
        kind = "cmd" if sync == 0b001 else ("data/status" if sync == 0b100 else "?")
        out.append((kind, body, par))
    return out                  # cmd 的 body 再拆 5 位地址 / 1 位 T/R / 5 位子地址 / 5 位字数
```

失败分支：把 20 位分组切出来的同步头三种值都大量出现时，说明起点偏了 1–3 位，按同步头的三个合法值做互相关搜索，取命中率最高的偏移。

### 3. CCSDS 空间包：主头、副头与 APID 分流

主头 6 字节：3 位版本、1 位类型（0 = TM，1 = TC）、1 位副头标志、11 位 APID、2 位序列标志、14 位序列计数、16 位包长。包长字段等于数据域字节数减 1，数据域含副头与用户数据，所以整包长度是 `6 + 包长字段 + 1`，少算这个 1 会让包边界一路漂移。

序列标志 `0b11` 是独立包、`0b01` 首包、`0b00` 续包、`0b10` 末包，拼包全靠这四个值加序列计数。副头最常见的是时间码：CCSDS 时间（32 位 coarse 秒 + 可选 fine 秒）或 ASCII 时间串；TC 的副头还常带服务类型与子服务类型。APID 是第一分流键，先按 APID 分组、再按序列计数排序拼接，最后才谈字段语义。

```
import struct
def spp(buf, off=0):                       # 顺序扫出所有空间包，不做重同步
    while off + 6 <= len(buf):
        h = struct.unpack(">H", buf[off:off + 2])[0]
        ver, typ, shf, apid = h >> 13, (h >> 12) & 1, (h >> 11) & 1, h & 0x7FF
        seq = struct.unpack(">H", buf[off + 2:off + 4])[0]
        flags, cnt = seq >> 14, seq & 0x3FFF
        L = struct.unpack(">H", buf[off + 4:off + 6])[0] + 1   # 数据域字节数
        yield dict(apid=apid, tm=typ == 0, flags=flags, cnt=cnt,
                   body=buf[off + 6:off + 6 + L])             # body 头部即副头
        off += 6 + L
```

失败分支：扫出来的包长字段经常为 0 或远超剩余长度时，说明起点错了或流里被插了帧头，改用"包长自洽"打分：对每个候选起点试接三个包，全对才认。

### 4. CCSDS 链路层：同步头、RS 与 CADU

TM 传输帧前面是 32 位同步标记 `0x1ACFFC1D`，同步标记 + 传输帧 + RS 校验合称一个 CADU。经典配置是 RS(255,223) 加交织深度 4：892 字节数据 + 128 字节校验 + 4 字节同步 = 1024 字节一帧，所以看到 1024 或 1279 这类帧长时不要再按"包"来切，先按帧切。

帧头里还有航天器 ID、虚拟信道 ID、主帧计数与虚拟信道帧计数，虚拟信道是 APID 之外的第二级分流键。做法是搜出同步标记的全部偏移、算相邻差值、取差值的众数作为帧长；帧长对不上时优先怀疑 CADU 在 RS 编码前做了伪随机化（解扰后再找同步头，或先按帧长硬切再解扰）。

```
SYNC = b"\x1a\xcf\xfc\x1d"
def cadus(buf, flen=1024):
    marks = [i for i in range(len(buf) - 3) if buf[i:i + 4] == SYNC]
    if len(marks) > 1:
        flen = max(set(b - a for a, b in zip(marks, marks[1:])),
                   key=[b - a for a, b in zip(marks, marks[1:])].count)
    for i in marks:                 # flen 由数据自己给出，别照抄 1024
        yield buf[i:i + flen]
```

失败分支：相邻偏移的差值毫无众数（全不相等）时，说明有帧丢同步或被截断，改用固定帧长滑动、以帧头字段合法性（版本位、航天器 ID 范围）打分选最佳相位。

### 5. 从掩码常量反推字段位置

固件里的遥测参数表通常由三类常量构成：掩码（`0x1FFFF`、`0x7FFFF`、`0xFFF`、`0x3FF`）、移位量（10、29 这类恰好等于低位的位数）、以及成对出现的浮点常量。掩码的 `bit_length()` 直接给出字段宽度，`(mask & -mask).bit_length() - 1` 给出低位偏移；宽度 19 加偏移 10 就精确对应 429 的 data 域，宽度 5 加偏移 0 则更像 1553 命令字里的地址。

量纲表一般是 `{参数 ID: (scale, offset)}` 的定长数组，物理量 = raw × scale + offset；符号处理要在 scale 之前——429 看 SSM 两位是否为 `0b11`（负值），1553 与整型参数看最高数据位是否为 1（补码）。表里若出现 `1e-3`、`0.1`、`-273.15` 这类常量，基本可以断定是工程单位换算。

```
MASK_HINTS = [0x1, 0x3, 0xF, 0x3F, 0xFF, 0x3FF, 0xFFF,
              0x1FFF, 0x7FFF, 0xFFFF, 0x1FFFF, 0x3FFFF, 0x7FFFF]
def field_of(mask):
    width = mask.bit_length()                  # 字段宽度
    shift = (mask & -mask).bit_length() - 1    # 低位偏移
    return width, shift
# 命中 (19, 10) → 429 的 data 域；(16, 1) → 1553 数据字；(11, 0) → 包 APID
```

失败分支：掩码是运行时算出来的（`(1 << n) - 1`）而不是常量时，去追 n 的来源函数；组装掩码再右移的代码，位移量就在紧邻的指令里，别去猜。

### 6. CTF 实战：三步还原到 ASCII

题面通常是"给一段遥测流，还原某个字段序列，序列解码即 flag"。三步固定：对齐帧（同步头、32 位对齐、20 位对齐三选一，先用校验通过率或包长自洽性判定）→ 按 APID 或 label 取字段（用序列计数或帧计数排序，不连续的段直接丢）→ 按 scale/offset 还原成物理量，取整后转 ASCII。

最短验证是直方图：温度、电压这类模拟量应在窄带内抖动，计数器应单调递增，状态量只有几个离散值；若还原出的序列在 0–255 上均匀分布，说明字段截取或量纲错了。flag 一定是连续可打印 ASCII 片段，拿 `string.printable` 过滤一遍往往就能直接看到。

```
def restore(words, label, scale, offset):
    xs = [scale * w["data"] + offset for w in words if w["label"] == label]
    return "".join(chr(int(v)) for v in xs if 32 <= int(v) < 127)

ok = [w for w in map(a429_decode, a429_words(blob)) if w["parity_ok"]]
print(restore(ok, 0o203, 1.0, 0.0))    # scale/offset 从固件参数表里取
```

失败分支：转出的字符全落在 0x80 以上时，先试 `chr(int(v) % 128)` 排除符号位污染；仍不成句则回到第 5 节确认 scale 是否该乘 0.1 而不是 1。

## 攻击链与解题流程

### Step 1：确认边界与端序

**目的**：在写解析器前先定死"一个单元多少位、从哪一位开始"。
**命令**：`python -c "d=open('x.bin','rb').read();print(len(d), len(d)%4, len(d)%20, len(d)%6)"`，再 `xxd -l 96 x.bin` 看前几个字的最高位是否恒定。
**失败分支**：长度对不上任何周期时，流里可能有帧头或填充，先切掉头部再算周期；对不上就退一步按 1024 这类 CADU 帧长试。

### Step 2：判定总线族

**目的**：在 429 / 1553 / CCSDS 之间选对解析器，避免把 20 位字当 32 位字解。
**命令**：搜 `1ACFFC1D`；按 32 位切后算奇校验通过率；按 20 位切后统计前 3 位是否只出现 `001` 与 `100`。
**失败分支**：三种特征都不明显时，按 1024/1279 帧长做滑动窗口找"帧头字段合法"的相位，比逐位搜索省时间。

### Step 3：实现解析器并对帧

**目的**：让每一帧、每一包都能闭合，而不是流式地猜字段。
**命令**：套用第 1、3、4 节的函数，统计 `parity_ok` 比例、包长自洽率、帧长众数。
**失败分支**：校验通过率低于 90% 时不要继续解字段，先回头核对端序、字间隔填充、是否做过伪随机化解扰。

### Step 4：按 APID / label 分流

**目的**：把混合流拆成单参数序列，才能按时间顺序看物理量。
**命令**：`Counter(p["apid"] for p in pkts)` 或 `Counter(w["label"] for w in words)`，再按序列计数排序。
**失败分支**：分流后每类只有一两个包，说明 APID 位宽取错（11 位还是 8 位以题面 ICD 为准），或虚拟信道字段也要参与分组。

### Step 5：物理量还原与 ASCII

**目的**：把 raw 值变成可读序列，命中 flag。
**命令**：查固件里的 (scale, offset) 表，套第 6 节函数；无表时先假设 scale=1、offset=0 看直方图形状。
**失败分支**：出现负数或远超量程的值时，检查补码与 SSM 是否未处理，或数据域宽度多取了一位。

## 常见变体与绕过

- 字序反转：线上先发低位、文件按大端存，两种都可能；用奇校验通过率在 little/big 之间做一次二选一，别用肉眼判断。
- 32 位字压成 3 字节：地面站为省带宽丢掉恒为 0 的 bit32（校验位），先补位恢复奇偶关系再对齐。
- 无副头或 ASCII 时间码：副头标志为 0 时数据域直接从用户数据开始，把"副头长度"当常量 0 处理，不要强行跳过固定字节。
- CADU 伪随机化/加扰：RS 编码前的扰码会让同步头也变样，先按帧长硬切、用帧头字段合法性反向确认相位，再做解扰。
- 多通道交织：429 用 SDI、1553 用 RT 地址、CCSDS 用虚拟信道区分通道，忽略这一级会把两条独立序列混成一条。
- 厂商私有头：帧内再套一层自定义头（常见 4–8 字节的时间戳 + 参数 ID），要以题面给的 ICD 为准，别按标准帧头长度照切。

## 工具与脚本模板

模板一，看结构与同步标记（参数为原始 blob 路径）：

    import sys
    d = open(sys.argv[1], "rb").read()
    print("len", len(d), "mod4", len(d) % 4)
    sync = [i for i in range(len(d) - 3) if d[i:i + 4] == b"\x1a\xcf\xfc\x1d"]
    print("sync", sync[:6], "deltas", [b - a for a, b in zip(sync, sync[1:])][:6])
    for off in range(0, min(len(d), 128), 4):
        w = int.from_bytes(d[off:off + 4], "little")
        print(f"{off:04x} {w:08x} ones={bin(w).count('1')}")

`mod4` 为 0、`deltas` 出现恒定众数，就优先走 CCSDS 链路层；`ones` 全为奇数说明 429 的端序选对了。

模板二，429 校验筛选后按 label 出直方图：

    from collections import Counter
    words = [w for w in map(a429_decode, a429_words(blob)) if w["parity_ok"]]
    print("pass rate", len(words) / max(1, len(blob) // 4))
    for label, n in Counter(w["label"] for w in words).most_common(8):
        print(oct(label), n)

通过率低于 0.9 时换端序重跑；出现次数最多的 label 通常是周期性导航量（高度、空速、航向），先从这里找 flag 字段最省事。

模板三，CCSDS 按 APID 分流并拼包：

    pkts = list(spp(blob))
    for apid, n in Counter(p["apid"] for p in pkts).most_common():
        print(hex(apid), n)
    target = sorted((p for p in pkts if p["apid"] == 0x1A2), key=lambda p: p["cnt"])
    body = b"".join(p["body"] for p in target)

apid 从直方图里挑包数最多且序列连续的那一档；拼出的 body 前几字节可能是副头，按 ICD 跳过后再解字段。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| label 按正序读 | 同一 label 反复出现但对应不到手册参数 | 8 位反向后再转八进制，或直接对比"倒序 label"惯例 |
| 把校验位当数据位 | data 域宽度差 1，最大值为 2^20 而非 2^19 | 数据掩码用 0x7FFFF，最高位留给 SSM，bit32 单独校验 |
| 包长字段少加 1 | 包边界逐包漂移，几十包后彻底错位 | 整包长度 = 6 + 包长字段 + 1，数据域含副头 |
| 未解交织就做 RS 译码 | RS 全报错，或只纠出零星符号 | 先按交织深度（4 或 5）还原码字矩阵，再逐码字译码 |
| 端序与量纲同时错 | 数值量级离谱且分布均匀 | 先用直方图判断是否像物理量，再回头改端序，一次只动一个变量 |
| 把 TM 当 TC 解析 | 副头字段全乱、时间码读成服务类型 | 主头类型位 0 才是 TM；TC 的副头结构不同，需按 ICD 分开实现 |

## 进阶方向

- 实现 1553 的消息级状态机：把命令字、数据字、状态字按 RT 地址与子地址配成事务，才能还原总线上的读写语义。
- 补上 RS(255,223) 译码与交织解算：用 `reedsolo` 这类库验证帧级纠错，能显著提高弱信号抓包的可用率。
- 研究 CCSDS 时间码与航天器时钟的相关性：用包内时间戳给序列重排，比序列计数更抗丢包。
- 把掩码反推做成 IDA/Ghidra 插件：自动识别 `(1<<n)-1` 与相邻移位，批量标注参数表。
- 尝试从固件里恢复整张 ICD：把参数 ID、掩码、scale/offset、单位串成表，直接驱动解析器生成。

## 参考来源

1. CCSDS 蓝皮书（Blue Books）总页，CCSDS 官方出版物入口：https://ccsds.org/publications/ ，访问于 2026-12-10
2. NASA 技术报告库（NTRS），CCSDS 标准与遥测文档的检索入口：https://ntrs.nasa.gov/ ，访问于 2026-12-10
3. ARINC 官方网站，ARINC 429 等航空电子总线标准的产品与文档入口：https://www.arinc.com/ ，访问于 2026-12-10
4. Wikipedia，ARINC 429 条目（字格式、label 与校验说明）：https://en.wikipedia.org/wiki/ARINC_429 ，访问于 2026-12-10
5. Wikipedia，MIL-STD-1553 条目（命令/数据/状态字与消息格式）：https://en.wikipedia.org/wiki/MIL-STD-1553 ，访问于 2026-12-10
6. NASA 软件目录（Software Catalog），航天软件与工具入口：https://software.nasa.gov/ ，访问于 2026-12-10
