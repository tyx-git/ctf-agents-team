---
title: CTF Misc - 音频与视频取证
categories: ["misc"]
topics:
  - 频谱图分析
  - SSTV 解码
  - DTMF 与 FSK
  - 音频 LSB 与回声隐藏
  - 视频抽帧与 VFR
  - H.264 NAL 与 SEI
  - 容器元数据与字幕
  - ffmpeg 与 sox
signals:
  - wav flac mp3 音频附件
  - mp4 mkv avi 视频附件
  - 频谱图里出现条纹或图像
  - 音频含规律哔声
  - 视频帧率异常
  - ffprobe 报 avg_frame_rate 与 r_frame_rate 不一致
load_when: 附件是音频/视频或频谱图，需要从声音解出图像、从多帧拼出数据、检查容器元数据与隐藏流。
---

# CTF Misc - 音频与视频取证

> **适用版本**: sox 14.4.2、Sonic Visualiser 4.1、multimon-ng 1.3、minimodem 0.24、ffmpeg 7.1、zxing-cpp 2.3
> **最后更新**: 2026-11-29
> **覆盖**: 频谱图/SSTV/DTMF/FSK/minimodem、音频 LSB 与回声、ffmpeg 抽帧与 VFR、H.264 NAL/SEI、MP4/MKV 元数据与字幕
> **参考**: SSTV.org.uk 模式表、multimon-ng 与 minimodem 手册、ffprobe 文档、Sonic Visualiser

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [频谱图的读法与参数](#频谱图的读法与参数)
  - [SSTV 图像传输](#sstv-图像传输)
  - [DTMF 与 AFSK 调制解调](#dtmf-与-afsk-调制解调)
  - [音频 LSB 回声与相位](#音频-lsb-回声与相位)
  - [视频抽帧与可变帧率](#视频抽帧与可变帧率)
  - [容器元数据与隐藏流](#容器元数据与隐藏流)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

音频题的最大误区是**先听而不是先看**：人耳只能听出"怪声"，频谱图一眼就能看出是 SSTV 图像、DTMF 还是 FSK 调制。

第一信号：

- 音频里有规律的"嘀——嗒"或一段 30 秒左右的连续啸叫（SSTV 常见 36 秒）。
- 频谱图上 1500–2300 Hz 之间出现斜向锯齿或整幅灰度图（SSTV 视频段）。
- 双音组合、按键音，或每段 40–80 ms 的突变（DTMF）。
- 音频文件采样率/pcm 位深异常（8-bit、11025 Hz），或只有单声道低采样。
- 视频帧率"看起来正常但抽帧数量不对"，`avg_frame_rate` 与 `r_frame_rate` 不一致（VFR）。
- `ffprobe` 显示附件、字幕、额外音轨，或 metadata 里有可疑 tag。

五分钟检查清单：

```bash
file in.wav; soxi in.wav 2>/dev/null || python3 -c "import soundfile as sf;print(sf.info('in.wav'))"
sox in.wav -n spectrogram -X 1600 -Y 900 -z 70 -o spec.png
ffmpeg -i in.mp4 -map 0 -c copy -f null - 2>&1 | tail -5   # 看有几个流
```

| 现象 | 推断 | 首试动作 |
|---|---|---|
| 频谱图有图像轮廓 | SSTV | 按模式解码或猜 VIS |
| 频谱是平行竖线 | 多频/DTMF | multimon-ng `-a DTMF` |
| 频谱一条水平亮线 | 单音载波/摩斯 | 降采样后包络检视 |
| 波形振幅均匀但听不出 | LSB/相位隐藏 | 统计最低位、看差分 |
| 视频每帧只差一点 | 帧间隐藏/慢动画 | 逐帧抽图后批量比对 |
| 有字幕/附件流 | 直接泄题 | `mkvextract` 导出先看 |

## 核心知识点

### 频谱图的读法与参数

频谱图 = 时间（横）×频率（纵）×幅度（亮度）。参数决定"看不看得见"：

- `sox ... -n spectrogram` 的 `-X/-Y` 是像素宽高，`-z` 是动态范围（dB），`-w` 是窗函数，`-t` 是标题。
- 关键折中：FFT 窗越大频率分辨率越高、时间分辨率越低。看 SSTV 图像用 2048–4096 点窗；看 DTMF 双音用 1024 点即可。
- 若信号很弱，用 `-z 120` 扩大动态范围，或先 `sox in.wav norm -3` 归一化。
- 采样率不够时高频会被混叠：先确认 `soxi` 的 sample rate 与原始信号带宽（SSTV 带宽约 3 kHz）。
- Sonic Visualiser：`Layer → Add Spectrogram` 可交互量测，切 `Colour: Peak Frequency` 看瞬时频率，比 sox 更适合逐点核对。

### SSTV 图像传输

SSTV 把图像逐行用音频频率调制：同步脉冲 1200 Hz，像素亮度 1500 Hz（黑）到 2300 Hz（白），通常以 1900 Hz 为中心、±400 Hz 偏移。

- 标准 VIS 头：300 Hz 引导 → 1900 Hz break → 每 30 ms 一位的 7 位模式码（1200=0、1900=1）+ 奇偶校验 + 停止位。**VIS 码决定模式**（如 Robot 36 = 0x08）。
- 模式家族：Robot（36/72，YCrCb 快速彩色）、Martin（M1/M2，RGB 顺序扫描）、Scottie（S1/S2/DX）、PD 系列、Wraase SC2。
- Robot 36 实测参数（SSTV.org.uk 模式页）：36.002 s、320×240、240 行、YCrCb（Y-RY-BY）、每行 9 ms 同步 + 3 ms 同步门 + 88 ms 亮度 + 交替 1500/2300 Hz 分隔 + 1.5 ms 门 + 44 ms 色差。**行序与色差交替是 Robot 特有**，按 Martin 参数硬解会得到错色/错位的图。
- 解码器：`sstv -d audio.wav -o out.png`（colaclanth，支持 Martin 1/2、Scottie 1/2/DX、Robot 36/72）、QSSTV（Linux 图形）、RX-SSTV（Windows）、robot36（Android）。模式猜错时输出是斜条纹——换模式重解比修图快。

### DTMF 与 AFSK 调制解调

DTMF 是 8 个频率的两两组合：行 697/770/852/941 Hz，列 1209/1336/1477/1633 Hz。解码：

```bash
sox in.wav -r 22050 -esigned-integer -b16 dtmf.raw
multimon-ng -t raw -a DTMF dtmf.raw
multimon-ng -t wav -a DTMF in.wav      # 也可直接吃 wav
```

AFSK/FSK 是"用两个频率表示 0/1"的调制，CTF 常见 Bell202（1200 baud，mark 1200 Hz / space 2200 Hz）、RTTY（45.45 baud，Baudot 码）、NOAA SAME（520.83 bps）。工具分工：

| 工具 | 用途 | 命令要点 |
|---|---|---|
| multimon-ng | 广播/遥测/DTMF/摩斯 | `-a AFSK1200 -a DTMF -t raw` |
| minimodem | 通用 FSK 软 modem | `--rx 1200 -f in.wav`（Bell202） |
| minimodem 模式 | RTTY/TDD/SAME | `--rx rtty`、`--rx same` |
| direwolf | AX.25/APRS 帧 | 需 KISS/AGW 接口，minimodem 明确不支持 AX.25 |

minimodem 的调参很关键：`-i` 反相 mark/space（极性接反时全解成乱码）、`-a` 自动找载频、`--binary-raw 10` 直接看原始位流、`-c` 提高置信度阈值压噪声。**先看位流再谈解码**，位流都不对就是调制参数错。

### 音频 LSB 回声与相位

- **LSB**：16-bit PCM 的最低 1–2 位被替换成数据。检测：取每个样本的低位，统计 0/1 比例应接近 50%；正常音频的低位近似随机，被嵌入后会出现规律（如每 N 位重复的帧头）。提取时按"低位流"重排，先找同步字。
- **回声隐藏**：把数据编成两种延迟（如 1 ms 与 1.5 ms）的弱回声，人耳听不出；检测用倒谱（cepstrum）看峰值位置，或对自相关做差分。
- **相位编码**：把 STFT 某些频段的相位量化到固定网格，改动小、听觉透明；需要按帧做相位展开再判决。
- **扩频**：用伪随机序列调制，检测靠相关峰；CTF 少见但音频水印题会用。
- 辅助判断：`sox in.wav -n stats` 看 RMS 与峰度；重编码后 LSB 会变，仍可提取说明是更深层嵌入。

### 视频抽帧与可变帧率

- 抽帧：`ffmpeg -i in.mp4 -map 0:v:0 frames/%06d.png`；要保原始时间戳必须 `-fps_mode passthrough`（旧版 `-vsync 0`），否则 ffmpeg 会按恒定帧率补/丢帧。
- VFR 识别：`r_frame_rate` 是"标称最小帧率"，`avg_frame_rate` 是平均；两者不等且 `nb_frames` 与时长对不上时，帧的显示时长本身就是数据（时间轴藏 bit）。
- 逐帧比对：先算相邻帧差分（`ffmpeg -i in.mp4 -vf "select='gt(scene,0.2)'" -f null -` 看突变点），再对可疑帧做二值化/放大。
- 帧内隐藏：单帧里藏二维码/文字 → 批量 `zbarimg` 或 OCR；帧序藏数据 → 按帧号重排。
- 方法选择：内容型隐藏先在全部帧上跑扫描器；时序型隐藏先导出 `ffprobe -show_packets` 的 pts/dts 表。

### 容器元数据与隐藏流

- MP4 是 box 结构：`ftyp`、`moov`（内含 `trak/mdia/minf/stbl`）、`udta`、`free`。flag 常藏在 `udta` 自定义 tag、chapter 名或 `free` 填充里；`exiftool in.mp4` 与 `strings -n 6` 都能捞。
- MKV 是 EBML：`Segment/Info/Tags/Attachments`。附件（字体、图片）用 `mkvextract attachments in.mkv`；字幕用 `mkvextract tracks in.mkv 2:subs.srt`。
- 字幕本身可藏信息：ASS 的颜色/位置/极短显示时间；`ffmpeg -i in.mkv -map 0:s:0 subs.srt` 导出后检查样式行。
- 音轨要单独抽：`ffmpeg -i in.mp4 -vn -c:a pcm_s16le audio.wav`；多音轨时 `-map 0:a:1`。
- H.264 码流：NAL 单元以 `00 00 01`/`00 00 00 01` 起始，type 1 非 IDR 片、5 IDR、6 SEI、7 SPS、8 PPS；SEI 的 user_data_unregistered（payload type 5）常被 x264 写入编码器版本字符串，也是藏 flag 的常见位置。用 `ffmpeg -c:v copy -bsf:v h264_mp4toannexb -f h264 out.264` 抽出裸流再解析。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/制式层（SSTV 的 VIS 与行时序、DTMF 频点、H.264 的 NAL 类型是否仍成立）｜L2 实现/库层（sstv、multimon-ng、minimodem、ffmpeg、zxing-cpp 的版本行为）｜L3 工具/环境层（Pillow 与 Python 版本、ffmpeg 参数弃用、无显示环境后端）｜L4 题型/出题层（频谱识图还是多模式时序拼接）。
- **L1｜SSTV 的 VIS 头与 Robot 36 行时序**：仍然成立。1200 Hz 同步、1500 到 2300 Hz 的亮度映射、1900 Hz 中心与 VIS 的 7 位模式码，都是模拟制式，冻在上世纪；Robot 36 的 36 秒、320×240、YCrCb 交替行序也不会变，按 Martin 参数硬解仍会得到错色错位。
- **L1｜DTMF 与 Bell202 的参数**：仍然成立。697 到 1633 Hz 的行列频点、每段 40 到 80 ms 的突发、Bell202 的 1200 baud 与其 1200/2200 Hz 的 mark 与 space，都是标准值；解码只是 DSP 问题，不随工具升级变化，极性反了用 `-i` 反相即可。
- **L1｜H.264 的 NAL 与 SEI**：仍然成立。`00 00 01` 与 `00 00 00 01` 起始码、type 1 非 IDR、5 IDR、6 SEI、7 SPS、8 PPS 的表没变，SEI 里 payload type 5 的 user_data_unregistered 仍是 x264 写版本串与藏 flag 的常见位置；换 H.265 则是另一套 type 表。
- **L2｜colaclanth 的 sstv 解码器**：窗口收窄。这个 Python 实现多年停更，在 Python 3.12 及以后配 Pillow 10 或 11 时常因图像 API 变动报错；能跑就固定环境，跑不通转 QSSTV 9.x 或 Windows 上的 RX-SSTV，别在依赖上死磕。
- **L2｜multimon-ng 1.3 与 minimodem 0.24**：仍然成立。`-a DTMF`、`-a AFSK1200`、`-t raw` 与 `--rx 1200`、`--rx rtty` 的参数名未变，先看位流再谈解码的流程也照旧；minimodem 仍不支持 AX.25，APRS 要走 direwolf，这一点没变。
- **L2｜ffmpeg 7.x 与 -vsync 弃用**：窗口收窄。7.1（2024-09）仍接受 `-vsync 0` 但会告警，替代是 5.x 起引入的 `-fps_mode passthrough`；正文抽帧命令在 7.x 上仍能用，但继续沿用旧参数在后续主版本有失效风险，新脚本直接用新参数。
- **L3｜音频 LSB 与有损重编码**：条件可用。16-bit PCM 最低位替换数据、重编码后低位趋于随机，这条判据没变；但仅对无损容器成立，一旦题面给的是 mp3 或 aac，先排掉 LSB 路线转查频谱与时序。
- **L3｜VFR 与两个帧率字段**：仍然成立。`r_frame_rate` 是标称最小帧率、`avg_frame_rate` 是平均值，两者不等且 `nb_frames` 与时长对不上即 VFR；抽帧仍必须 `-fps_mode passthrough`，否则 ffmpeg 会按恒定帧率补帧或丢帧，时序数据直接毁掉。
- **L3｜MP4 的 box 与 MKV 的 EBML**：仍然成立。`udta`、`free`、MKV 的 `Attachments` 仍是主要藏点，`exiftool` 与 `mkvextract` 仍是第一动作；注意用 ffmpeg 重封装会重建 moov 并丢掉 `free` 与 `udta` 里的原始字节，先取元数据再转码。
- **L4｜题型重心**：窗口收窄。2023 年后单纯"拖频谱图找字"的题减少，更多是"SSTV 多模式猜加频谱拼图加视频时序"的复合题；8-bit、11025 Hz 的单声道低采样仍是最强信号，见到就先怀疑隐藏数据而不是先降噪。
- **验证**：`soxi in.wav` 看采样率与位深，`ffprobe -v error -show_entries stream=avg_frame_rate,r_frame_rate,nb_frames -of default=nw=1 in.mp4` 判 VFR，`multimon-ng -t wav -a DTMF in.wav` 验调制识别，最后 `sox in.wav -n spectrogram -X 1600 -Y 900 -o spec.png` 出图对照本文的频率判据。

## 攻击链与解题流程

### Step 1 先做"无声体检"

```bash
ffprobe -v error -show_streams -show_format in.mp4 | grep -Ei 'codec_name|duration|nb_frames|TAG'
soxi in.wav; sox in.wav -n spectrogram -X 1600 -Y 900 -o spec.png
```

目的：确认流数量、编码、时长与采样率。失败分支：`soxi` 报不支持的容器 → 先 `ffmpeg -i in -c copy out.wav` 转封装。

### Step 2 频谱图定位调制类型

打开 spec.png，按形态分流：图像 → SSTV；平行竖线 → DTMF/多频；水平线 → 载波/摩斯；宽带噪声 → 扩频或 LSB。若一次看不清，换参数重画（`-z 100`、`-X 3000`）。

### Step 3 按调制类型解码

```bash
sstv -d in.wav -o sstv.png                 # 先猜模式，错就换
multimon-ng -t wav -a DTMF -a AFSK1200 in.wav
minimodem --rx 1200 -f in.wav              # Bell202；极性反了加 -i
minimodem --rx -a rtty -f in.wav
```

失败分支：SSTV 输出斜条纹 → 模式不对，改用 QSSTV 手动选模式并微调同步偏移；minimodem 全乱码 → 试 `-i`、`-a`、改 `--mark/--space`。

### Step 4 看待解内容决定下一步

解出的是图像 → 回到二维码/图像题流程；解出的是文本 → 检查是否 base 编码；解出的是乱码位流 → 用 `--binary-raw` 逐位对齐找同步头。

### Step 5 视频与容器兜底

```bash
ffmpeg -i in.mp4 -map 0:v:0 -fps_mode passthrough frames/%06d.png
ffprobe -v error -show_packets -select_streams v:0 -of csv in.mp4 > pts.csv
mkvextract attachments in.mkv; exiftool in.mp4 | head -40
```

失败分支：抽出的帧数远少于时长*帧率 → 是 VFR，按 pts 表重排后再比对；`mkvextract` 报错 → 用 `ffmpeg -i in.mkv -map 0 -c copy dump.mkv` 重封装。

## 常见变体与绕过

- **SSTV 藏在音乐里**：先高通/降采样再解码；背景音乐会让 VIS 头丢失，需手工按行同步。
- **DTMF 速度极快**：缩短窗长（multimon-ng 无法调时改采样率或分段），并对每段单独解码。
- **FSK 极性反接**：`-i` 反相；RTTY 还要注意 Baudot 位移（letters/figures）。
- **LSB 只在部分声道**：分声道提取；立体声两路可互为校验。
- **视频 VFR + 丢帧**：必须用 passthrough 抽帧，否则时间信息被抹平。
- **帧被缩放/压缩**：二维码题先在原始分辨率抽帧，别用转码后的视频。
- **多音轨/隐藏字幕**：`-map 0` 全流导出，逐流检查。
- **H.264 SEI 被重封装丢弃**：用 `-c copy` 或裸流抽取，转码会丢 SEI。

## 工具与脚本模板

```bash
# 1. 音频体检 + 频谱 + 多解码器一次跑
soxi in.wav
sox in.wav -n spectrogram -X 1600 -Y 900 -z 80 -o spec.png
for m in DTMF AFSK1200 AFSK2400 MORSE_CW; do echo "== $m"; multimon-ng -q -t wav -a $m in.wav; done
```

```python
# 2. 16-bit PCM LSB 提取（找同步头后按帧取位）
import wave, numpy as np
w = wave.open("in.wav", "rb")
n, sw = w.getnframes(), w.getsampwidth()
raw = np.frombuffer(w.readframes(n), dtype="<i2" if sw == 2 else "<i4")
bits = (raw & 1).astype(np.uint8)              # 最低位流
idx = np.where(np.convolve(bits, np.ones(16), "valid") == 0)[0]  # 连续 0 的候选同步
print("samples", raw.size, "lsb_ratio", bits.mean(), "sync_candidates", idx[:5])
```

```python
# 3. 抽帧 + 逐帧扫码（需先装 zxing-cpp / opencv）
import cv2, glob, zxingcpp
for f in sorted(glob.glob("frames/*.png")):
    img = cv2.imread(f, cv2.IMREAD_GRAYSCALE)
    for b in zxingcpp.read_barcodes(img):
        print(f, b.format, b.text)
```

```python
# 4. H.264 裸流 NAL 类型速查（找 SEI/SPS）
import re, sys
data = open(sys.argv[1], "rb").read()
i = 0
while True:
    j = data.find(b"\x00\x00\x01", i)
    if j < 0: break
    t = data[j + 3] & 0x1F
    if t in (6, 7, 8, 5): print(hex(j), "nal_type", t, "len?", len(data) - j)
    i = j + 3
```

```bash
# 5. 视频/容器
ffmpeg -i in.mp4 -map 0:v:0 -fps_mode passthrough frames/%06d.png
ffmpeg -i in.mp4 -vn -c:a pcm_s16le audio.wav
mkvextract attachments in.mkv 2>/dev/null; exiftool in.mp4 | head -30
```

## 易错点与验证

| 易错点 | 后果 | 如何确认假设 |
|---|---|---|
| 先入为主按 Martin 解 Robot | 图错位/错色 | 数 VIS 码或看行时长（R36 为 88ms 亮度） |
| 频谱动态范围太小 | 弱信号看不见 | `-z 100` 重画，或先归一化 |
| 忽略 FSK 极性 | 全乱码 | 加 `-i` 对比输出 |
| 用转码后音频提 LSB | 数据被破坏 | 始终用原始文件，别重采样 |
| 抽帧用默认 vsync | VFR 帧序错 | `-fps_mode passthrough` 后数帧数 |
| 只扫一帧二维码 | 漏掉分帧题 | 全帧批量扫，记录命中帧号 |
| MKV 附件没导出 | 直接漏题 | `mkvextract attachments` 先跑 |
| 转码丢 SEI | 元数据题无解 | `-c:v copy` 抽裸流再解析 |

验证准则：解码结果必须能"反向生成"——SSTV 图像清晰且行对齐、LSB 提取出的文本能过编码校验、视频帧序与 pts 表一致。只凭一次猜测解出的内容标"仅推测"。

## 进阶方向

- FSK 相干/非相干解调的误码率分析，自动搜 mark/space 频率。
- 音频 LSB 之外的 DCT/小波域水印检测。
- MP4 box 解析器与 MKV EBML 树的完整遍历。

## 参考来源

- [SSTV.org.uk - Robot 36 模式参数](https://sstv.org.uk/docs/modes/detail/robot-r36/) — 访问于 2026-11-29
- [Signal Identification Wiki - SSTV](https://www.sigidwiki.com/wiki/SSTV) — 访问于 2026-11-29
- [colaclanth/sstv - 命令行 SSTV 解码器](https://github.com/colaclanth/sstv) — 访问于 2026-11-29
- [multimon-ng](https://github.com/EliasOenal/multimon-ng) — 访问于 2026-11-29
- [minimodem 手册页](https://manpages.debian.org/testing/minimodem/minimodem.1.en.html) — 访问于 2026-11-29
- [Sonic Visualiser](https://www.sonicvisualiser.org/) — 访问于 2026-11-29
- [ffprobe Documentation](https://ffmpeg.org/ffprobe.html) — 访问于 2026-11-29
