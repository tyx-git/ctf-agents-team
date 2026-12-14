---
title: "CTF Misc - MIDI 文件与音频事件隐写"
categories: ["misc"]
topics:
  - "SMF 的 chunk 结构与变长数量"
  - "事件类型与 running status"
  - "delta time 与 tempo 换算"
  - "音高/力度/时值/文本通道隐写"
  - "事件流与音频波形的区分"
signals:
  - "文件头 4 字节为 4d 54 68 64（MThd）"
  - "十六进制中出现 4d 54 72 6b（MTrk）"
  - "附件扩展名为 .mid / .midi / .rmi"
  - "字节流中出现 FF 51 03（tempo 元事件）"
  - "note on 的音高序列呈非音乐化规律"
  - "题目要求把旋律还原成文本或 base64"
  - "meta 文本块里出现长串可打印字符"
load_when: "题目给出 .mid/.rmi 文件、要求还原旋律、或怀疑事件字段承载数据时加载"
---

# CTF Misc - MIDI 文件与音频事件隐写

> **适用版本**：Standard MIDI File 1.0（SMF format 0/1/2）；MIDI 1.0 通道消息；解析库 mido 1.2+、pretty_midi 0.2.x、music21 8.x 行为一致；MIDI 2.0/UMP 仅作区分
> **最后更新**：2026-12-13
> **覆盖**：MThd/MTrk 结构、VLQ 解码、running status、meta 事件与 tempo 换算、四类隐写通道、解析脚本
> **参考**：MIDI Association 规范、SMF 1.0 规范、mido 文档、pretty_midi 仓库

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

### 判据

1. 文件前 4 字节是 `4d 54 68 64`（ASCII `MThd`），说明这是标准 MIDI 文件，而不是 WAV/MP3。
2. 紧随其后 4 字节是大端长度，正常值恒为 `00 00 00 06`；若不是 6，说明是变体或损坏文件，需按长度跳过。
3. 出现 `4d 54 72 6b`（`MTrk`）+ 4 字节大端长度，说明开始一个音轨块，长度是后续事件的精确字节数。
4. `MThd` 后第 3、4 字节是 format（`00 00`/`00 01`/`00 02`），第 5、6 字节是 ntrks，最后 2 字节是 division。
5. division 高字节为 0 且低字节非 0，说明是"每四分音符 tick 数"（常见 480、96、384）；高字节最高位为 1 则是 SMPTE 时间码。
6. 字节流中出现 `FF 51 03`，说明是 tempo 元事件，后 3 字节是每四分音符微秒数（500000 = 120 BPM）。
7. 出现 `FF 2F 00`，说明轨道结束；一个 `MTrk` 里没有它通常是文件被截断。
8. 出现 `FF 01 <len> ...` 说明是文本元事件，隐写最爱把 base64 塞这里。
9. 音高集中在 60–72（C4–C5）且节奏规整，是正常音乐；音高跳跃无规律、时值只有两三种，说明是编码数据。
10. 用 `file` 识别为 `RIFF (little-endian) data, MIDI`，说明是 `.rmi` 包装，需要先剥 12 字节 RIFF 头再找 `MThd`。

### 决策

- 有 `MThd` 但解析器报错 → 先看 `MTrk` 长度是否越界，多半是被追加了数据或 chunk 长度被改。
- 音轨解析正常但"没声音" → 检查 tempo 与 division，可能是 SMPTE 或 tempo 被改成极小值。
- 事件流正常但内容无意义 → 转向隐写通道：音高、力度、delta、文本四选一。
- 出现大量 `FF 01` 文本块 → 直接拼接所有文本再解码，这是最低成本路线。
- 音高全在 0–127 但呈 8 位二进制分布 → 按 note 序列转 ASCII，注意 note on 与 off 去重。
- 出现 SysEx（`F0`）且长度很大 → 大概率是嵌入的二进制载荷，导出后 `binwalk`。
- 文件很短但事件极多 → 检查是否用 delta time 承载数据（VLQ 多字节本身就编码信息）。

### 补测清单（按序执行，命中即止）

1. `xxd file.mid | head -4` 确认 `MThd` 与长度字段。
2. `binwalk file.mid` 看尾部是否追加了 zip/png。
3. `mido.MidiFile(f)` 打印 `type`、`ticks_per_beat`、`len(tracks)`。
4. 导出全部 meta 文本（`msg.type == 'text'`）拼接。
5. 导出 note 序列的 pitch 与 velocity，各存一列。
6. 若都无结果，导出 delta time 序列做二进制观察。

## 核心知识点

### 1. 容器结构：MThd 与 MTrk

- SMF 是纯 chunk 容器：`MThd` 头块 + 若干 `MTrk` 音轨块，块之间无填充。
- 头块固定 `MThd` + 4 字节长度 + 6 字节数据，数据是 `format(2) / ntrks(2) / division(2)`，全大端。
- format 0：单轨，所有通道混在一条 `MTrk`；format 1：多轨同步，第 0 轨通常是 tempo 轨；format 2：多轨独立序列（少见）。
- `MTrk` 后 4 字节是轨道数据长度，解析必须按此长度截断，不能靠"读到文件尾"。
- 轨道数据是 `(delta_time, event)` 的重复序列，最后以 `FF 2F 00` 结束。
- 有工具会在 `MTrk` 后再追加数据（图片、zip），标准解析器会忽略，`binwalk` 能发现。
- `.rmi` 是 RIFF 包装：`RIFF<len>RMIDdata<len>MThd...`，剥掉前 20 字节即是标准 SMF。
- MIDI 2.0 的 UMP 是 32 位字对齐格式，与 SMF 不兼容；看到首字节不是 `MThd` 就要考虑这个分支。

| 结构 | 偏移 | 长度 | 含义 |
| --- | --- | --- | --- |
| `MThd` | 0 | 4 | 头块标识 |
| header len | 4 | 4 | 恒为 6（大端） |
| format | 8 | 2 | 0/1/2 |
| ntrks | 10 | 2 | 轨道数 |
| division | 12 | 2 | ticks/beat 或 SMPTE |
| `MTrk` | 14 | 4 | 轨道块标识 |
| track len | 18 | 4 | 轨道数据字节数 |

### 2. 变长数量（VLQ）

- delta time 用 VLQ 编码：每字节低 7 位是数据，最高位是"还有后续"标志。
- 最长 4 字节，可表示 0–0x0FFFFFFF；编码时高位组在前（big-endian 7-bit groups）。
- `0x00` 表示零延时（同一时刻多个事件），不是结束。
- 解析函数要按位累积：`v = (v << 7) | (b & 0x7F)`，遇到 `b < 0x80` 停止。
- 隐写视角：VLQ 的"用了几个字节"本身就是可观测的侧信道（1/2/3/4 字节 → 2 bit）。
- `MTrk` 的长度字段不是 VLQ，是固定 4 字节大端，两者别混。
- 若 delta 解出巨大值（> 1e7），基本可判定解析错位，回退到上一个事件边界重启。

```python
def read_vlq(buf: bytes, i: int):
    v = 0
    while True:
        b = buf[i]; i += 1
        v = (v << 7) | (b & 0x7F)
        if b < 0x80:
            return v, i
```

### 3. 事件编码与 running status

- 状态字节最高位为 1；`0x80–0xEF` 是通道消息，高 4 位是类型、低 4 位是通道号 0–15。
- 通道消息：`0x8n` note off（2 数据字节）、`0x9n` note on（2）、`0xAn` 触后（2）、`0xBn` 控制变更（2）、`0xCn` 音色切换（1）、`0xDn` 通道触后（1）、`0xEn` 弯音（2）。
- `0x9n` 且 velocity=0 等价于 note off，这是最常见的"多算一次 note"陷阱。
- running status：若下一字节 < `0x80`，复用上一个状态字节，不重复出现；解析器必须保存 `last_status`。
- `0xF0`/`0xF7` 是 SysEx，后接 VLQ 长度再跟数据，数据里可以出现任意字节（包括看起来像状态字节的）。
- `0xFF` 是 meta 事件：`FF <type> <VLQ len> <data>`，不参与 running status。
- 通道号影响乐器与音色，隐写时同一音高在不同通道可能代表不同符号。

### 4. Meta 事件与 tempo 换算

- `FF 51 03 tttttt`：tempo，3 字节大端，单位微秒/四分音符；`BPM = 60_000_000 / tempo`。
- `FF 58 04 nn dd cc bb`：拍号；`FF 59 02 sf mi`：调号；`FF 2F 00`：轨道结束。
- `FF 01/02/03/04/05/06/07`：文本/版权/曲名/乐器/歌词/标记/提示点，都是"可打印字符串"通道。
- `FF 20 01 cc`：通道前缀；`FF 21 01 pp`：端口；`FF 7F`：厂商私有。
- 时间换算：`seconds = ticks * tempo / (division * 1e6)`，tempo 可随事件变化，需分段累加。
- 若 division 是 SMPTE（高字节为负），`ticks_per_second = -((division>>8) as int8) * (division & 0xFF)`，与 tempo 无关。
- 多段 tempo 会让"按 tick 数均匀采样"的解码错误，必须先建 tempo map 再逐段映射。

### 5. 四类隐写通道

- 音高通道：把字节映射到 note number（如 `60 + (b & 0x3F)`），提取时按出现顺序取 `note % 12` 或 `note - 60`。
- 力度通道：velocity 是 0–127，正好容纳 7 bit；常见做法是每个 note 的 velocity 直接就是 ASCII 码。
- 时值通道：delta time 的奇偶、大小、或"是否为零"承载比特；VLQ 字节数（1–4）可承载 2 bit。
- 文本通道：`FF 01` 等 meta 事件里塞 base64/hex，最省事也最容易被 `strings` 抓到。
- 通道号/音色号（program change）也能编码，0–15 与 0–127 都是合法载体。
- 组合方案：前 8 个 note 的 velocity 拼字节，之后用 pitch 拼下一段，靠 meta 标记分段。
- 提取顺序必须与生成顺序一致：同一 tick 多事件时按"文件出现顺序"，不是按音高排序。

### 6. 解析与提取工具链

- `mido` 是最稳的纯 Python 解析器：`MidiFile(path)` → `for msg in MidiFile` 自动合并轨道并给出绝对时间。
- `mido` 的 `msg.time` 在迭代中是 delta，在 `MidiFile.__iter__` 合并模式下是绝对 tick（取决于调用方式），必须实测确认。
- `pretty_midi` 提供 `get_pitch_class_histogram()`、`instruments[0].notes`，适合按音高/时长做统计。
- `midicsv`（命令行）把 SMF 转 CSV，`-c` 控制输出，适合快速看事件表。
- `music21` 能解析并转 MusicXML，适合"还原旋律"类题目，但会丢弃部分 meta。
- `fluidsynth`/`timidity` 把 MIDI 渲染成 WAV，用于"听出旋律"或对比渲染结果差异。
- 手工解析用 `struct` + 上面的 VLQ 函数，最可控，隐写题几乎都需要自己写。

```python
import struct

def parse_smf(data: bytes):
    assert data[:4] == b"MThd"
    hlen = struct.unpack(">I", data[4:8])[0]
    fmt, ntrks, div = struct.unpack(">HHH", data[8:14])
    i, tracks = 14 + (hlen - 6), []
    while i + 8 <= len(data) and data[i:i+4] == b"MTrk":
        tlen = struct.unpack(">I", data[i+4:i+8])[0]
        tracks.append(data[i+8:i+8+tlen])
        i += 8 + tlen
    return {"format": fmt, "ntrks": ntrks, "division": div, "tracks": tracks}
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（SMF 1.0 的 MThd/MTrk 布局、VLQ、running status 这些是否还成立）｜L2 实现/库层（mido、pretty_midi、music21、fluidsynth 的具体版本行为）｜L3 工具/环境层（Python 3.12/3.13、无音频设备的容器、文件关联）｜L4 题型/出题层（MIDI 隐写题还出不出现、以什么形态出现）；格式层是死的，库层才是判断"这篇还能不能照抄"的地方。
- **L1｜SMF 1.0 容器与 VLQ**：仍然成立。MThd 六字节头、MTrk 四字节大端长度、delta time 的 7 位变长编码从 1990 年代定稿至今没改过，MIDI 2.0 的 UMP 是 32 位字对齐的另一套传输格式，不替代 SMF；看到首字节不是 MThd 时先怀疑 RIFF 的 RMID 包装而不是"新格式"。
- **L1｜running status 与 note-on velocity=0**：仍然成立。状态字节 0x80–0xEF、复用一个 last_status、0x9n 配 velocity 0 等于 note off，这三条与解析库版本完全无关；隐写提取"多算一次 note"的坑也不会因为换库消失，手工解析仍是唯一可控路径。
- **L2｜mido 1.3**：仍然成立。纯 Python 实现、1.3（2024）起要求 Python 3.7 以上，MidiFile 迭代出来的 msg.time 仍是 delta，只有合并轨道迭代才是绝对 tick，这一点必须实测确认；它是所有隐写题默认的第一步解析器，没有替代品。
- **L2｜pretty_midi 0.2.10**：条件可用。0.2.10（2023）补上了对新版 numpy 的兼容，get_pitch_class_histogram 与 instruments[0].notes 仍适合做音高/时值统计；但仓库更新缓慢，遇到畸形或超长 SMF 会抛异常而不是跳过，隐写题里只能当统计工具、不能当唯一解析器。
- **L2｜music21 9.x**：条件可用。它能解析并转 MusicXML，适合"还原旋律"类题，但会丢弃部分 meta 事件与 SysEx，正好是隐写最爱藏数据的地方；2024 年的 9.x 仍是这个定位，提取通道数据必须回到 mido 或裸 struct。
- **L2｜midicsv**：仅历史题。这个 2005 年前后的命令行工具能把 SMF 转 CSV 快速看事件表，但在现代发行版里要么没打包、要么需要自己编译；同样的事用 mido 十行代码就能做，正文把它当首选只适用于老镜像。
- **L3｜fluidsynth 2.3/2.4 与无声卡环境**：仍然成立但要看输出方式。渲染成 WAV 再听的思路没变，但容器与 CI 里没有声卡，必须走 -F 文件输出或 -o audio.driver=file；2.4 起默认音频后端仍会在无设备时报错退出，脚本里要显式指定 driver。
- **L3｜Python 3.13 上的依赖**：窗口收窄。mido 是纯 Python 不受影响，pretty_midi 依赖 numpy 的二进制轮子、music21 依赖一批科学计算包，3.13 刚发布那年常出现"装不上"；题目环境给 3.12 时优先按 3.12 的轮子写，别在 3.13 上赌。
- **L4｜题型形态**：仍然成立但组合化。单考"提取 FF 01 文本"的题已很少，2023 年后更多是 MIDI 与图片、音频双载体的复合隐写，或者要求先按 tempo map 还原时间轴再对齐第二段数据；四类通道（音高/力度/时值/文本）的判据没变，提取顺序更依赖事件时间线。
- **验证**：python -c "import mido;print(mido.__version__)" 确认解析器版本，再 xxd 取前 16 字节确认 MThd 与长度 6，然后 mido.MidiFile 打印 type/ticks_per_beat/tracks 三个值并与文件尾 FF 2F 00 的计数对照，三者自洽才说明本文的解析路径在当前环境成立。

## 攻击链与解题流程

### Step 1

**目的**：确认容器真实类型，排除 RIFF 包装、尾部追加数据与"假 MIDI"。

**命令**：
```bash
file challenge.mid
xxd challenge.mid | head -3
binwalk challenge.mid
python3 -c "
d=open('challenge.mid','rb').read()
print(d[:4], d[4:8].hex(), len(d))
print('MTrk count', d.count(b'MTrk'))
"
```

**失败分支**：若首 4 字节是 `RIFF`，按 `data` chunk 偏移 20 取后续内容重新解析；若 `MTrk` 计数为 0，说明 chunk 名被改（如 `MTrX`），用 `strings -n 4` 找附近标识；若长度字段与实际不符，按"读到 `FF 2F 00`"兜底切分。

### Step 2

**目的**：把事件流完整解析成 `(绝对tick, 类型, 参数)` 表，这是后续所有提取的基础。

**命令**：
```bash
python3 - <<'PY'
import mido
m = mido.MidiFile("challenge.mid")
print("type", m.type, "tpb", m.ticks_per_beat, "tracks", len(m.tracks))
for i, tr in enumerate(m.tracks):
    print(i, tr.name, len(tr))
    for msg in list(tr)[:5]:
        print("   ", msg)
PY
```

**失败分支**：若 `mido` 抛 `EOFError`/`KeySignatureError`，说明文件被截断或事件错位，改用手写解析器从头扫，遇到非法状态字节就回退 1 字节重新对齐；若 `running status` 处理错，表现为大量"未知状态字节"，检查是否把 meta 的 `FF` 也当成了 running status。

### Step 3

**目的**：重建时间线，判断"是音乐还是编码"，并定位可疑字段。

**命令**：
```bash
python3 - <<'PY'
import mido
m = mido.MidiFile("challenge.mid")
for tr in m.tracks:
    t = 0
    for msg in tr:
        t += msg.time
        if msg.type in ("note_on", "note_off"):
            print(t, msg.type, msg.note, msg.velocity, msg.channel)
PY
```

**失败分支**：若输出里 note 数量异常多（>10000）且 tick 密集，说明可能是"数据流伪装成音符"，直接按顺序取 `note` 值转字节；若几乎没有 note 只有 meta，转 Step 4 走文本通道。

### Step 4

**目的**：并行试四条提取通道（pitch / velocity / delta / text），用可读性做筛选。

**命令**：
```bash
python3 - <<'PY'
import mido, collections
m = mido.MidiFile("challenge.mid")
notes, vels, deltas, texts = [], [], [], []
for tr in m.tracks:
    for msg in tr:
        deltas.append(msg.time)
        if msg.type == "note_on" and msg.velocity > 0:
            notes.append(msg.note); vels.append(msg.velocity)
        if msg.type == "text":
            texts.append(msg.text)
for name, seq in [("pitch", notes), ("vel", vels), ("delta", deltas)]:
    b = bytes([x & 0xFF for x in seq])
    print(name, b[:40])
print("text", "".join(texts)[:200])
PY
```

**失败分支**：若四路都是乱码，改试"差值/模 12/奇偶"变换：`pitch % 12 → 0-11` 映射字母、`delta % 2` 拼比特、`velocity - 64` 取符号位；若仍无，检查是否只有某一轨承载数据（逐轨单独试）。

### Step 5

**目的**：把候选字节流解码成 flag，并处理压缩/加密包装。

**命令**：
```bash
python3 - <<'PY'
import base64, zlib
raw = open("candidate.bin","rb").read()
for name, fn in [("b64", base64.b64decode), ("zlib", zlib.decompress),
                 ("hex", bytes.fromhex)]:
    try:
        print(name, fn(raw)[:80])
    except Exception as e:
        print(name, "fail", type(e).__name__)
PY
# 若像自定义编码，先看熵
python3 -c "
import math,collections
d=open('candidate.bin','rb').read()
c=collections.Counter(d); n=len(d)
print('entropy', -sum(v/n*math.log2(v/n) for v in c.values()))
"
```

**失败分支**：若熵接近 8 且 base64 失败，说明是压缩或加密，先 `binwalk -e` 找嵌入文件头；若熵低但不可读，换单字节 XOR 爆破（0–255 全试，用可打印比例筛选）。

## 常见变体与绕过

- **format 1 多轨**：tempo 在第 0 轨、音符在第 1 轨；判据是 `ntrks > 1` 且第 0 轨几乎只有 meta，必须按时间合并而不是顺序拼接。
- **SMPTE division**：高字节最高位为 1；判据是 division 解出的 ticks/beat 为负或 >32767，此时时间与 tempo 无关。
- **running status 密集**：大量事件省略状态字节；判据是解析时"连续数据字节"比例高，漏处理会整体错位。
- **note off 用 velocity=0**：`0x9n` 而非 `0x8n`；判据是 note_off 计数为 0 但 note_on 数量翻倍。
- **delta 全为 0**：所有事件同一时刻；判据是时间线平坦，说明数据在"事件顺序"而非时间。
- **tempo 频繁变化**：每几 tick 一个 `FF 51`；判据是 tempo 事件数 >10，可能本身在编码（3 字节可存 24 bit）。
- **文本分片**：base64 被切成多段放在多个 `FF 01`；判据是每段长度相近且都以 `=` 结尾，需按顺序拼接后再解。
- **SysEx 藏载荷**：`F0 <len> ... F7`；判据是轨道里出现大段非通道消息，长度可达数 KB。
- **尾部追加数据**：`FF 2F 00` 之后还有字节；判据是 `MTrk` 长度之和小于文件长度，`binwalk` 可见新文件头。
- **RMI 包装**：`RIFF....RMIDdata`；判据是 `file` 输出含 RIFF，需剥 20 字节。
- **音高取模映射**：`note % 12` 映射 0–11 → 字母/十六进制；判据是音高分布恰好在 12 个值上均匀。
- **双通道交替**：奇偶 note 分别走 pitch 与 velocity；判据是两路各自单独解码都是乱码，交替拼接后才可读。

## 工具与脚本模板

1. `xxd` / `hexdump -C` — 看 `MThd`/`MTrk` 与 chunk 长度，第一步必备。
2. `binwalk -e` — 找尾部追加的 zip/png，MIDI 隐写高频手法。
3. `mido` — 纯 Python 解析/生成，`MidiFile`、`MidiTrack`、`Message` 三件套。
4. `midicsv` — 把 SMF 转 CSV 事件表，`midicsv in.mid out.csv`。
5. `pretty_midi` — 按乐器/音符聚合，适合统计音高分布。
6. `music21` — 解析成符号谱，适合"还原旋律"类题目。
7. `fluidsynth` / `timidity` — 渲染成 WAV 听旋律，`timidity in.mid -Ow -o out.wav`。
8. `python3 -c` + `struct` — 手写解析器，隐写题几乎必需。
9. `sox` / `ffmpeg` — 处理渲染后的音频，做频谱图看是否有额外信号。
10. `strings -n 4` — 快速抓 meta 文本与 base64 片段。
11. `zlib`/`base64` 模块 — 解码常见包装层。

```python
#!/usr/bin/env python3
# 依赖: pip install mido
"""MIDI 隐写四通道提取器：pitch / velocity / delta / text"""
import sys, base64, zlib
import mido

def extract(path):
    m = mido.MidiFile(path)
    pitches, vels, deltas, texts = [], [], [], []
    for tr in m.tracks:
        for msg in tr:
            deltas.append(msg.time)
            if msg.type == "note_on" and msg.velocity > 0:
                pitches.append(msg.note)
                vels.append(msg.velocity)
            elif msg.type == "text":
                texts.append(msg.text)
    return {"pitch": pitches, "velocity": vels, "delta": deltas, "text": texts}

def try_decode(seq, name):
    b = bytes(x & 0xFF for x in seq)
    out = [f"--- {name} len={len(b)} head={b[:24].hex()}"]
    for label, fn in (("raw", lambda x: x),
                      ("b64", base64.b64decode),
                      ("zlib", zlib.decompress)):
        try:
            r = fn(b)
            printable = sum(32 <= c < 127 for c in r) / max(len(r), 1)
            out.append(f"  {label}: printable={printable:.2f} {r[:48]!r}")
        except Exception as e:
            out.append(f"  {label}: fail {type(e).__name__}")
    print("\n".join(out))

if __name__ == "__main__":
    d = extract(sys.argv[1])
    for k in ("pitch", "velocity"):
        try_decode(d[k], k)
    print("--- text:", "".join(d["text"])[:200])
    print("--- delta parity:", "".join(str(x & 1) for x in d["delta"])[:80])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析在几十字节后错位 | running status 未处理 | 保存 `last_status`，数据字节 <0x80 时复用 |
| note 数量是预期两倍 | velocity=0 的 note_on 未当 note off | 过滤 `velocity == 0` |
| 时间轴整体偏移 | delta 累加起点用了第一个事件的 time | 从 0 开始累加，`t += msg.time` |
| 文本拼接后 base64 解失败 | 分片顺序错/漏了尾部 `=` | 按轨道与出现顺序拼接，补齐 padding |
| 提取的字节高位异常 | 用 `note` 而非 `note % 12` 或未减基准 | 先统计取值域，再定映射 |
| tempo 变化后时间错 | 全曲用单一 tempo | 建 tempo map 分段换算 |
| `MTrk` 之后数据被忽略 | 解析器只按首块读 | 循环读所有 chunk，末尾残字节单独看 |
| 渲染无声音 | 无 program change/通道全 0 | 指定 bank/通道，或直接看事件不渲染 |

### 验证

- 验证：所有 `MTrk` 长度之和 + 14 等于文件长度（或剩余字节被 `binwalk` 解释为已知文件头），才算没有漏数据。
- 验证：手写解析器与 `mido` 对同一文件产出的 `(tick, note, velocity)` 三元组完全一致，才算解析正确。
- 验证：提取出的字节流可打印比例 > 0.9，或 base64/zlib 解码成功，才算找对通道。
- 验证：把提取得出的旋律用 `timidity` 渲染，听感是否与题目描述一致（"旋律"类题目可作为旁证）。
- 验证：flag 格式匹配 `flag{...}`/`CTF{...}`，且字符集与题干提示一致，才算解码终点。

## 进阶方向

1. 用信息论量化四条通道的容量：pitch 7 bit/note、velocity 7 bit/note、delta VLQ 2 bit/event，算出同一段音乐的隐写带宽上限。
2. 复现"VLQ 字节数编码"的完整链路：设计编码器把 2 bit/事件 嵌入，测量提取误码率。
3. 对比 `mido` 与自写解析器在畸形文件上的鲁棒性差异，统计各自失败位置。
4. 研究多段 tempo 下的"按秒采样"与"按 tick 采样"两种提取顺序差异，找出会导致误码的边界条件。
5. 构造一个把 zip 藏在 SysEx 里的样本，验证 `binwalk` 能否识别、以及标准播放器是否仍能播放。
6. 分析 MIDI 2.0/UMP 与 SMF 的字段差异，写出一个能区分两者的探测函数。
7. 用 `pretty_midi` 的 piano-roll 把隐写数据可视化，验证"数据段"在图上呈规则条纹。

## 参考来源

1. [MIDI Association - Specifications](https://midi.org/specifications)（访问于 2026-12-13）
2. [Standard MIDI Files 1.0 规范（CMU 镜像）](https://www.cs.cmu.edu/~music/cmsip/readings/davids-midi-spec.htm)（访问于 2026-12-13）
3. [mido 文档](https://mido.readthedocs.io/)（访问于 2026-12-13）
4. [pretty_midi 项目仓库](https://github.com/craffel/pretty-midi)（访问于 2026-12-13）
5. [Wikipedia - MIDI](https://en.wikipedia.org/wiki/MIDI)（访问于 2026-12-13）
6. [music21 文档](https://www.music21.org/music21docs/)（访问于 2026-12-13）
7. [Wikipedia - Variable-length quantity](https://en.wikipedia.org/wiki/Variable-length_quantity)（访问于 2026-12-13）
8. [midicsv 工具说明](https://www.fourmilab.ch/webtools/midicsv/)（访问于 2026-12-13）
