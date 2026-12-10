---
title: "CTF Reverse - SDR 信号：IQ 采样与帧还原"
categories: ["reverse"]
topics: ["软件无线电", "IQ 采样", "调制识别", "帧同步"]
signals: ["附件是 .wav / .iq / .cu8 / .cs16 / .complex 裸采样，或 hackrf_transfer / rtl_sdr 直接抓下来的原始数据", "WAV 头前 4 字节为 52 49 46 46（RIFF），fmt 块 channels=2、bits=16，左右声道分别对应 I 与 Q", "文件大小恰为每样本字节数的整数倍，cu8 的字节直方图峰值落在 127 附近，cs16 落在 0 附近", "strings 命中 433 / 315 / 868 / 2400 / 1090 等频点，或出现 gnuradio-companion 的 .grc 流程图与 rtl_433 设备名", "频谱里一根明显载波叠加周期性突发，瀑布图呈等间隔竖条，包络有稳定节拍"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - SDR 信号：IQ 采样与帧还原
> **适用版本**：GNU Radio 3.10+、inspectrum 0.2+、Universal Radio Hacker 2.9+、rtl_433 22.x、Python 3.10+（numpy/scipy/matplotlib）；采样格式以题目附件为准
> **最后更新**：2026-12-10
> **覆盖**：从裸 IQ 采样或 WAV 封装出发，完成采样格式判定、载波与符号率估计、调制识别、解调判决、同步字搜索与 CRC 校验，最终还原帧字段与 flag
> **参考**：GNU Radio 官方文档与 Guided Tutorials、inspectrum 与 URH 项目文档、rtl_433 设备库、PySDR 教程、ICAO Annex 10 与 AX.25 规范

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

**信号一：附件是裸 IQ 采样，不是音频也不是普通二进制。** 题目给 `.wav`、`.iq`、`.cu8`、`.cs16`、`.complex`，或说明"用 hackrf_transfer / rtl_sdr 抓的"，基本就是软件无线电题：文件里存的是按时间排列的复数基带样本 `I + jQ`，不是可直接播放的声音。先算样本数与时长（`size / (2 × 每分量字节数) / fs`），若时长只有几十毫秒到几秒、且波形在示波器视图里呈连续振荡，即可确认是射频录制而非音频；这类题的目标产物永远是"比特流 → 帧 → 字段"，而不是某个算法。

**信号二：文件尺寸与字节分布暴露采样格式。** `cu8` 每复数样本 2 字节、`cs16` 每样本 4 字节、`cs8` 也是 2 字节，文件大小必须能被整除；用 `np.bincount` 看字节直方图，峰值在 127 附近说明是 `uint8` 有符号偏移格式，峰值在 0 附近且高半区几乎为空说明是 `int8`。WAV 封装则先读 RIFF 头：`channels=2`、`bits=16` 时左声道是 I、右声道是 Q，采样率写在 fmt 块里，不要凭文件名猜。

**信号三：频谱与瀑布图上有明显载波、突发和时钟。** 对前 2^20 个样本做 FFT，若在偏离 0 Hz 处有一根窄峰，说明存在载波频偏；瀑布图上等间隔的竖条就是突发周期，竖条宽度对应帧长，条内更细的明暗节拍对应符号率。反过来，若整段频谱是连续的一片、没有突发结构，通常是连续调制（FM 语音、AFSK），应改用瞬时频率而不是包络来找信息。

**信号四：题面或字符串里出现频点与设备名。** `strings` 命中 `433`、`315`、`868`、`2400`、`1090`，或出现 `rtl_433`、`gnuradio`、`grc`、`hackrf` 字样，直接锁定"遥控/传感器/ADS-B"这条线；再看是否附带 `.grc` 流程图，`.grc` 是 XML，读出里面的 File Source、Quadrature Demod、Binary Slicer、Correlate Access Code 就能反推出题人用的整条链路。

## 核心知识点

### 1. IQ 基础与采样格式

- 复基带写作 `z[n] = I[n] + jQ[n]`，对应实信号 `s(t) = I·cos(2πf_c t) − Q·sin(2πf_c t)`；I 与 Q 正交，所以一个复数样本同时携带幅度与相位。
- 复采样率 `fs` 覆盖 `[−fs/2, +fs/2]` 共 `fs` 宽的双边带宽；只有实采样才需要 `fs ≥ 2B`。下变频后必须先低通再抽取，否则混叠会把邻道折进来。
- `cu8`（rtl_sdr 默认）：`uint8` 交错，直流中心 127.5，归一化 `(v − 127.5) / 127.5`；`cs8`（hackrf_transfer 默认）：`int8`，除以 128；`cs16`：小端 `int16`，除以 32768。
- 样本数 `N = size / (2 × bytes_per_component)`，时长 `N / fs`；把 `cu8` 当单通道算会得到双倍时长，这是最常见的自欺。
- 0 Hz 处的尖峰是 DC 偏移与本振泄漏，负频侧的镜像来自 I/Q 不平衡；解调前减均值或加 1 kHz 高通，能显著改善星座图。
- 采样率与带宽不是一回事：rtl_sdr 常设 2048000 或 2400000，实际平坦带宽只有标称的七八成，信号别贴着频谱边缘放，否则滚降会吃掉边带。
- 不知道 `fs` 时，先用突发周期与符号率反推，再对包络做自相关验证；两个估计对不上，说明切分位置或调制判错了。

```
raw = np.fromfile("cap.cu8", np.uint8).astype(np.float32)
iq  = (raw[0::2] - 127.5 + 1j * (raw[1::2] - 127.5)) / 127.5
s16 = np.fromfile("cap.cs16", "<i2").astype(np.float32) / 32768
iq2 = s16[0::2] + 1j * s16[1::2]
print(len(iq), len(iq) / fs)          # 样本数、秒数
```

### 2. 调制识别

- 三个可观测量就够分大多数题：幅度包络 `|x|`、瞬时频率 `angle(x[n]·conj(x[n−1]))`、以及去频偏后的相位聚类。
- ASK/OOK：包络直方图双峰，OOK 还带静默段；阈值取两峰中点（或 Otsu），判决后得到的是"有/无载波"，不是比特。
- FSK：瞬时频率呈双簇或多簇，调制指数 `h = 2Δf / R`；`h < 1` 时频谱重叠、包络起伏，别误判成 ASK。GFSK 只是频率脉冲过了高斯滤波，边沿变圆滑，判据不变。
- PSK：恒模、相位落在 M 个簇上；必须先做载波恢复（去旋转），否则簇会绕圈。BPSK 用平方环，QPSK 用四次方：`arg(Σ x⁴)/4`。
- QAM：幅度多电平 + 相位网格，星座图是方格；16QAM 有 3 个幅度环、12 个相位点，和 8PSK 的"恒模 8 簇"很好区分。
- 判据速记：幅度方差大 → ASK；频率方差大 → FSK；恒模且相位成簇 → PSK；多环多格 → QAM；占空比恒定但符号率是位率两倍 → Manchester。
- 先看直方图再看星座图：包络直方图的分簇数决定 ASK/FSK 的阶数，相位直方图的分簇数决定 PSK 阶数；两张图都糊成一团，先怀疑频偏没去干净。
- 符号率估计：对包络或 `|f_inst|` 做自相关，第一个非零峰的位置就是符号周期，再与 `sps` 交叉验证。

```
env   = np.abs(iq)
d     = iq[1:] * np.conj(iq[:-1])
f_inst = np.angle(d) * fs / (2 * np.pi)   # 瞬时频率，Hz
print(np.percentile(env, [5, 50, 95]), np.percentile(f_inst, [5, 50, 95]))
```

### 3. 帧还原

- 前导码/同步字：OOK 遥控常见 `0xAA`/`0x55` 交替（1010…）用于 AGC 与定时；ADS-B 是 8 µs 固定前导；APRS 用 HDLC 标志 `0x7E`；有些协议用 `0x2DD4` 这类 16 bit 相关字。
- 位同步：过采样后每个符号取中点最稳；边沿抖动大时用过零检测 + 锁相，或 Gardner/Mueller-Muller 误差反馈；先扫 `sps` 与采样相位，别假定整数 `sps`。
- 位序：UART 与大量 MCU 编码是 LSB-first，PT2262/EV1527 按发送顺序 MSB-first；两种都生成，用 CRC 通过与否裁决，比肉眼猜可靠。
- 校验：CRC-16/CCITT-FALSE（poly `0x1021`、init `0xFFFF`）、CRC-16/IBM（反射 `0xA001`）、CRC-8（`0x07`）、X.25（APRS 用，init/xorout 均为 `0xFFFF`）；先用 `reveng` 或 `crcmod` 枚举参数再手写。
- 线路码：Manchester（`0=01,1=10` 或反相）、NRZI（USB、APRS，1 不变 0 翻转）、PWM（PT2262 用高低电平宽度比表示 0/1/f）；解错线路码时 CRC 永远不过。
- 字段顺序通常是"长度/类型 → 地址 → 按键或序号 → 负载 → CRC"，长度字段可能只算负载、也可能含头，两种都试。

```
def to_bytes(bits, lsb_first=True):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        b = bits[i:i + 8]
        if lsb_first:
            b = b[::-1]
        out.append(int("".join(map(str, b)), 2))
    return bytes(out)
```

### 4. 工具链

- inspectrum：直接打开 `cu8/cs16`，设采样率后看频谱图，拖两条 cursor 量符号周期与突发长度，是"先看清楚再写代码"的首选。
- Universal Radio Hacker（URH）：导入 raw，选 ASK/FSK/PSK，自动估参数并解出比特；内置协议解析器可把比特切成字段，适合快速验证假设，但自动结果要用 CRC 复核。
- gnuradio-companion：`.grc` 是 XML，读 block 名就能还原链路；自己搭链时 `File Source → Frequency Xlating FIR Filter → Quadrature Demod → Binary Slicer → Correlate Access Code` 是最短路径。
- rtl_433：已知设备协议库，`-r` 直接读录制文件，`-A` 分析全部设备；命中即说明是成熟协议（EV1527、Bresser、TPMS 等），可对照源码里的脉宽常数。
- scipy.signal：`firwin/lfilter` 做低通、`resample_poly` 做有理重采样、`spectrogram` 画瀑布、`hilbert` 把实采样变成复信号。
- 采集侧：`rtl_sdr -f <Hz> -s <fs> -n <N> out.cu8`（无符号 8 bit）、`hackrf_transfer -r out.cs8 -f <Hz> -s <fs> -n <N>`（有符号 8 bit），两者的格式别混。
- SigMF：`core:sample_rate` 与 `core:datatype` 直接写在元数据里，遇到 `.sigmf-meta` 就不用再猜格式。
- `sox`/`ffmpeg` 只认 WAV 封装，别拿它们转裸 IQ，会按音频重采样把 I/Q 交错彻底打乱。

### 5. 常见信号类型

- 315/433.92/868 MHz 遥控与门禁：PT2262 是 12 位三态（0/1/悬空），每位用两个脉冲，`0` 为窄高+宽低、`1` 为宽高+窄低、`f` 为窄+窄，同步头是 `1:31` 的宽低；EV1527 是 24 位（20 位地址 + 4 位按键），同样 `1:3`/`3:1` 脉宽、`1:31` 同步。两者都是 OOK，不是 FSK——看到"遥控"就先按包络判，别拿瞬时频率硬套。
- FSK 传感器：气象站、TPMS、部分门磁，常见 2-FSK、`h` 在 0.5–2 之间，曼彻斯特或差分编码很普遍。
- LoRa：chirp 扩频，`BW` 125/250/500 kHz、`SF7–SF12`，前导 8 个 up-chirp，sync word `0x12`（私有）/`0x34`（公共）；解调是乘共轭 chirp 去斜后做 FFT，峰值 bin 即符号。
- ADS-B：1090 MHz、1 Mbps、PPM，112 bit 的 Mode S 扩展 squitter（DF17），前 8 µs 是固定前导，CRC-24 的校验字段被 24 位 ICAO 地址覆盖，所以"校验不过"是正常的，要用地址异或还原。
- AFSK/APRS：Bell 202，1200 baud，mark 1200 Hz、space 2200 Hz，NRZI + HDLC，帧首尾 `0x7E`，FCS 是 CRC-16/X.25。
- 其他：POCSAG/FLEX 寻呼（FSK、批量突发）、Zigbee/BLE（GFSK，`h≈0.5`）、RFID/NFC（负载调制，看包络凹陷而不是频偏）。
- FSK 参数反推：Carson 带宽约 `2(Δf + R)`，用频谱宽度估 `Δf`，再和瞬时频率两簇的间距对照，能验证 `h` 是否合理。
- POCSAG 寻呼：512/1200/2400 bps 的 2-FSK，批同步字 `0x7CD215D8`，地址码 18 bit 加 2 bit 功能位，适合练"同步字 + 定长帧"。

### 6. 常见题型

- 直接读比特：解调判决后按 8 位一组转 ASCII，flag 常常就在负载开头。
- 未知调制解调：只给一个 `.complex`，要求先判 ASK/FSK/PSK 再解，评分看是否解出可读串。
- 找同步字：给出长录音，flag 藏在某帧里，必须先搜 `0xAA`/`0x2DD4`/`0x7E` 定位。
- PT2262/EV1527 三态解码：按脉宽比还原 12/24 位，再按地址与按键拼出 flag。
- ADS-B 呼号：解 DF17 的 identification 报文，6 bit 字符表拼出航班号。
- 后处理型：解出的比特做位翻转、逆序、差分后再 base64，考的是"敢不敢试第二种位序"。
- 隐蔽信道：flag 被扩频到噪声之下，需要乘已知 PN 序列解扩再积分，直接看频谱只有一片噪底。
- 多帧拼接：单帧只带一部分，flag 散在多个突发里，要按时间排序后再拼负载。

## 攻击链与解题流程

### Step 1：判定容器、格式与采样率

**目的**：确定字节序、每分量位宽、`fs` 与时长，排除"其实是 WAV 音频"的误判。
**命令**：`python -c "import numpy as np;d=np.fromfile('cap.cu8',np.uint8);print(d.size,np.bincount(d).argmax())"`；WAV 用 `soxi in.wav` 或 `ffprobe -show_streams` 读声道与采样率。
**失败分支**：直方图峰值不在 127 附近 → 换 `int8`/`int16` 各试一次；WAV 是双声道就取左 I 右 Q，别把整段当单通道。

### Step 2：频谱定位与突发切分

**目的**：找出载波频偏 `f0`、突发起止、帧周期与符号率，决定后续解调方式。
**命令**：`python -c "import numpy as np;x=np.fromfile('cap.cu8',np.uint8).astype(np.float32);x=(x-127.5)/127.5;z=x[0::2]+1j*x[1::2];import matplotlib.pyplot as plt;plt.plot(np.abs(np.fft.fftshift(np.fft.fft(z[:2**20]))));plt.show()"`，再用 inspectrum 交叉验证。
**失败分支**：整段无突发、频谱连续 → 改看瞬时频率直方图，按连续调制处理；突发太密导致重叠 → 先做包络门限切分再逐段解。

### Step 3：下变频、滤波与解调

**目的**：把载波搬到 0 Hz，按调制类型取包络、瞬时频率或相位，得到符号波形。
**命令**：`bb = iq * np.exp(-2j*np.pi*f0*np.arange(len(iq))/fs)`，低通后 `f = np.angle(bb[1:]*np.conj(bb[:-1]))*fs/(2*np.pi)`；ASK 用 `np.abs(bb)`。
**失败分支**：星座绕圈 → 残余频偏，用四次方或决策导向再估一次；幅度忽大忽小 → 先做 AGC 或按段归一化；频谱仍偏移 → 检查 `f0` 符号是否写反。

### Step 4：符号同步与比特判决

**目的**：把过采样波形压成 0/1 位流，确定 `sps`、采样相位与阈值。
**命令**：`resample_poly` 重采样到整数 `sps`，在每个符号中点取样，阈值取包络两峰中点；对 `sps` 与相位做二维扫描，取 CRC 通过率最高者。
**失败分支**：误码率始终偏高 → 试过零判决、Gardner 定时恢复；比特成对反转 → 多半是 Manchester 极性搞反，交换 0/1 映射再试。

### Step 5：成帧、校验与语义还原

**目的**：搜同步字、按长度字段切片、验 CRC，最后按协议字段还原 flag。
**命令**：`bits.tobytes()` 后 `frame.find(bytes.fromhex("aa"))`；CRC 用 `crcmod.predefined.mkCrcFun("crc-16")` 枚举参数；PT2262 按脉宽 1:3 / 3:1 / 1:1 分类。
**失败分支**：CRC 全不过 → 依次试位反序、位取反、NRZI 差分、±1 位滑动；仍不过则回 Step 2 重新确认符号率，别在错误的采样率上死磕。

## 常见变体与绕过

- **变体一：WAV 封装的 IQ。** RIFF 头里 `channels=2`、`bits=16`，用 `scipy.io.wavfile.read` 读出后 `iq = left + 1j*right`；注意 WAV 是 `int16`，除以 32768，别当成 `cu8`。
- **变体二：中心不是 127.5 的 8 bit 数据。** 某些设备用 0x80 偏移或叠加了直流，先减中位数再归一化；判据是直方图是否对称，不对称就说明有 DC。
- **变体三：实采样而不是复采样。** 文件只有一路，频谱关于 0 Hz 对称；用 `scipy.signal.hilbert` 造出解析信号再当复基带处理，或直接按实信号解调后放弃负频。
- **变体四：Manchester 与差分编码。** 位率是符号率的一半，先按符号率解出符号再两两合并；两种极性都试，CRC 会告诉你哪个对。
- **变体五：脉宽编码冒充电平编码。** PT2262/EV1527 的 0/1 不是高低电平，而是高电平宽度与低电平宽度的比值；按采样点直接切片必然全错，要先测每个脉冲的宽度。
- **变体六：LoRa 的去斜解调。** 先把信号乘上共轭 up-chirp，再做 FFT，峰值 bin 对应符号值；`SF`、`BW`、`fs` 三者不匹配时峰会被抹平，需先估带宽。
- **变体七：ADS-B 的 PPM 与覆盖 CRC。** 每个比特在 1 µs 内看脉冲落在前半还是后半；校验字段是 CRC 与 ICAO 地址异或，直接比对必然失败。
- **变体八：题目在比特层做手脚。** 解出的流先试整体取反、8 位内逆序、奇偶位分离，再 base64；这类"最后一公里"最容易被忽略。

## 工具与脚本模板

**环境准备**

    sudo apt install gnuradio inspectrum rtl-433
    pip install numpy scipy matplotlib crcmod
    # URH 用官方 AppImage 或 pip install urh（GUI 依赖较重）
    # reveng 用于反推 CRC 参数，源码编译即可

**读取与归一化**

    import numpy as np
    fs = 2_000_000
    u8 = np.fromfile("cap.cu8", np.uint8).astype(np.float32)
    iq = (u8[0::2] - 127.5 + 1j * (u8[1::2] - 127.5)) / 127.5
    s16 = np.fromfile("cap.cs16", "<i2").astype(np.float32) / 32768
    iq = s16[0::2] + 1j * s16[1::2]
    iq = iq - iq.mean()                     # 去 DC 尖峰

**频谱与瀑布**

    from scipy import signal
    import matplotlib.pyplot as plt
    f, t, S = signal.spectrogram(iq, fs, nperseg=1024, noverlap=768, return_onesided=False)
    plt.pcolormesh(t, np.fft.fftshift(f), np.fft.fftshift(20*np.log10(np.abs(S)+1e-12), axes=0))
    plt.xlabel("t/s"); plt.ylabel("f/Hz"); plt.show()

**解调骨架（FSK/ASK 通用）**

    n = np.arange(len(iq)); f0 = 12_345.0
    bb = iq * np.exp(-2j*np.pi*f0*n/fs)          # 搬到 0 Hz
    h  = signal.firwin(101, 60_000, fs=fs)
    bb = signal.lfilter(h, 1.0, bb)
    bb = signal.resample_poly(bb, 1, 8); fs //= 8
    f_inst = np.angle(bb[1:] * np.conj(bb[:-1])) * fs / (2*np.pi)
    env    = np.abs(bb)                          # ASK 用这个

**判决与成帧**

    sps = int(round(fs / baud))
    mid = (env.max() + env.min()) / 2
    bits = (env[sps//2::sps] > mid).astype(np.uint8)
    import crcmod.predefined
    crc16 = crcmod.predefined.mkCrcFun("crc-16")
    ok = crc16(frame[:-2]) == int.from_bytes(frame[-2:], "big")

**星座图与直方图**

    plt.scatter(bb.real[::7], bb.imag[::7], s=1)
    plt.axis("equal"); plt.show()                  # 星座图
    plt.hist(env, bins=100); plt.show()            # 包络直方图
    plt.hist(np.angle(bb), bins=100); plt.show()   # 相位直方图

**位序与 CRC 枚举**

    for lsb in (True, False):
        for inv in (False, True):
            b = 1 - bits if inv else bits
            f = to_bytes(b, lsb)
            if crc16(f[:-2]) == int.from_bytes(f[-2:], "big"):
                print(lsb, inv, f[:16])

**现成工具**

    inspectrum cap.cu8 -r 2048000
    rtl_433 -r cap.cu8 -f 433.92M -s 250k -A
    urh_cli -h                                  # 参数随版本变化，以 -h 为准
    rtl_sdr -f 433920000 -s 2048000 -n 4096000 cap.cu8
    hackrf_transfer -r cap.cs8 -f 433920000 -s 2000000 -n 4000000

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 算出的时长是实际的两倍 | 把复数样本按单通道计数 | 用 `size / (2 × 每分量字节数) / fs` |
| 频谱整体镜像、解调全乱 | I/Q 接反或 conj 约定相反 | 先取 `np.conj(iq)` 试一次，用前导码验证 |
| 0 Hz 一根大尖峰压住信号 | DC 偏移与本振泄漏 | 减去均值，或加 1 kHz 以上高通 |
| 星座图持续绕圈 | 残余载波频偏未校正 | 四次方/决策导向估频偏后重乘 |
| 比特出现规律性 0101 交替 | 采样点落在符号边沿 | 扫描 `0..sps-1` 的相位偏移 |
| CRC 始终校验不过 | 位序、线路码或 CRC 参数错 | 依序试 LSB-first、Manchester、NRZI、CRC 反射 |

## 进阶方向

- 用 gr-lora、gr-satellites 这类现成 Out-of-Tree 模块对照已知协议，把"手搓解调"和"标准实现"的中间结果逐步对齐。
- 调制自动分类：从 `C40/C42` 高阶累积量到小波特征，再到 CNN 分类器，适合大批量未知信号的初筛。
- 定时与载波恢复：把 Gardner、Mueller-Muller、Costas 环写成可复用函数，替代"扫相位"这种暴力做法。
- 突发检测与频谱监测：双窗能量检测、频域 CFAR，用于从长录音里自动切出所有帧。
- 与固件逆向联动：从固件里搜脉宽常数、同步字与 CRC 表，反推协议参数，比盲扫快一个量级。
- 硬件闭环：用 HackRF/RTL-SDR 现场抓包并重放，验证解出的帧能被真实设备接受。

## 参考来源

- GNU Radio 官方文档与 Guided Tutorials（流图、块参数、OFDM/PSK 示例）
- inspectrum 项目文档与源码（频谱图交互、cursor 测量）
- Universal Radio Hacker 项目文档及其 USENIX WOOT 论文（自动解调与协议推断）
- rtl_433 项目 README 与设备解码源码（EV1527、PT2262、TPMS 等脉宽常数）
- PySDR: A Guide to SDR and DSP using Python（IQ、采样、滤波与解调的入门教材）
- ICAO Annex 10 Volume IV 与 AX.25 Link Layer Protocol 规范（Mode S / APRS 帧格式）
