---
title: CTF Misc - 物理侧信道与故障注入
categories: ["misc"]
topics:
  - power analysis
  - CPA
  - DPA
  - SPA
  - leakage model
  - trace alignment
  - EM side channel
  - timing attack
  - fault injection
  - glitch
  - ChipWhisperer
signals:
  - power trace
  - CPA
  - DPA
  - ChipWhisperer
  - oscilloscope
  - fault injection
  - glitch
  - EM
  - trace
  - Hamming weight
  - .trs
  - SPA
load_when: 题目给一串功耗/电磁/时序轨迹加目标程序或设备，需要恢复密钥、判定逐字节泄漏或利用毛刺跳过校验。
---

# CTF Misc - 物理侧信道与故障注入

> **适用版本**: ChipWhisperer 5.7+（Husky/Lite/CW305/CW308）、numpy 1.26/2.x、scipy 1.11+、PyWavelets 1.5+、Python 3.11+
> **最后更新**: 2026-11-29
> **覆盖**: 轨迹数据格式与对齐、SPA/DPA/CPA、泄漏模型、EM 近场、时序侧信道、电压/时钟毛刺、RSA-CRT Bellcore、AES DFA、flag 逐字节泄漏判定
> **参考**: ChipWhisperer Wiki（CPA/教程 B6）、NewAE 硬件文档、Bellcore/DFA 经典结论

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [轨迹数据的形态与读入](#轨迹数据的形态与读入)
  - [泄漏模型与选择函数](#泄漏模型与选择函数)
  - [SPA/DPA/CPA](#spadpacpa)
  - [轨迹对齐与预处理](#轨迹对齐与预处理)
  - [ChipWhisperer 生态](#chipwhisperer-生态)
  - [EM 与近场探头](#em-与近场探头)
  - [时序侧信道](#时序侧信道)
  - [故障注入](#故障注入)
  - [flag 逐字节泄漏的判定](#flag-逐字节泄漏的判定)
  - [与软件侧信道的边界](#与软件侧信道的边界)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

侧信道题的入口只有三类：**一堆数字**（轨迹）、**一台设备/固件**、**一个"看起来恒定时间"的服务**。先分类再动手，选错方向会白算几小时。

| 到手材料 | 典型命名 | 第一判断 | 第一动作 |
|---|---|---|---|
| `.trs` / `.npy` / `.mat` / `.csv` 二维数组 | traces.npy、capture.trs | 有 N 条 × S 采样点 | `np.load`，画均值曲线找操作区间 |
| 数组 + 明文/密文列表 | textin.npy、pt.txt | 有输入输出配对 | 做 CPA，先 AES 首轮 Sbox |
| 数组 + 只有密钥相关说明 | key.bin、secret.txt | 无配对，可能 SPA | 看单条轨迹的重复结构 |
| 串口/网络 + 固件 | fw.bin、run.sh | 有可交互目标 | 时序测量或毛刺 |
| 波形图/截图 + 参数 | scope.png | 只能读图 | 从图上量周期、占空比、峰位置 |
| 服务端源码 + 远程 | server.py + nc | 软件侧信道 | 转 [pwn-race-condition.md](pwn-race-condition.md) 思路 |

五分钟内必须回答：轨迹条数够不够（CPA 单字节通常 ≥ 500 条，SNR 差时要几千）；采样率与目标时钟是否已知；有没有 `textin`/`textout`；目标是 AES/RSA/ECC 哪一种；题目给的是"恢复密钥"还是"恢复 flag 比特"。

```python
import numpy as np
tr = np.load("traces.npy")            # (N, S)
print(tr.shape, tr.dtype, tr.min(), tr.max())
print("mean peak-to-peak:", np.ptp(tr.mean(axis=0)))
np.save("mean.npy", tr.mean(axis=0))  # 用 matplotlib 看操作区间
```

## 核心知识点

### 轨迹数据的形态与读入

物理侧信道的输入永远是"矩阵 + 辅助数据"：

| 格式 | 读法 | 备注 |
|---|---|---|
| `.npy` / `.npz` | `np.load(..., allow_pickle=False)` | 最常见，二维 float/int16 |
| `.mat` | `scipy.io.loadmat` | 注意 MATLAB 列优先，取 `arr.T` |
| `.csv` | `np.loadtxt(delimiter=",")` | 小样本题，注意首行表头 |
| `.trs` | ChipWhisperer `Trace/TraceSet` | 头部含样本数/轨迹数，勿手写解析 |
| 原始二进制 | `np.fromfile(dtype="<i2").reshape(N, S)` | 需先确认位宽与字节序 |
| 示波器导出 | LeCroy/Tek `.wfm`、`.bin` | 先转 CSV，再统一成 (N,S) |

统一约定：`traces.shape == (N, S)`，`textin`/`textout` 为 `(N, 16)` 的 AES 输入输出，`key` 为 16 字节。位宽一律转 `float64` 再算相关，int16 直接减均值会溢出。

`.trs` 只在使用 ChipWhisperer 工具链时可靠：`cw.common.traces.read_trs()` 或项目里的 `TraceSet`；跨版本解析字段布局属于未验证区域，遇到读不出就先转成 `.npy` 再分析。

### 泄漏模型与选择函数

CPA 的核心是"猜一个密钥字节 → 预测中间值 → 预测功耗 → 与真实轨迹求相关"。

| 模型 | 公式 | 适用 |
|---|---|---|
| 汉明重量 HW | `HW(v)` = popcount(v) | 数据总线、寄存器写入，最常用 |
| 汉明距离 HD | `HW(v_prev ^ v_new)` | 状态寄存器翻转，需知道前一状态 |
| 恒等/比特 | 直接用 `v` 或某一位 | 强线性泄漏、单比特探针 |
| 零值模型 | `1 if v == 0` | 某些比较/分支实现 |
| 地址模型 | `HW(addr)` | 查表访问（缓存/T 表） |

AES-128 首轮选择函数（最常用）：

```python
SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76" ... )  # 完整 256 字节
def leak_model(guess, pt_byte, model="hw"):
    v = SBOX[pt_byte ^ guess]
    return bin(v).count("1") if model == "hw" else v
```

最后一轮用法不同：`SBOX^-1(ct_byte ^ guess)`，或用 `HW(SBOX[...])`。DES 用 `HW(SBOX_OUT)`；RSA 用 `HW(m)` 或乘法的操作数。

### SPA/DPA/CPA

**SPA（简单功耗分析）**：单条或少量轨迹上肉眼可见的结构。平方乘的"乘法块 vs 平方块"直接读出指数比特；AES 的 10 轮在轨迹上是 10 组峰。判断标志：均值轨迹呈明显周期性平台。

**DPA（差分功耗分析）**：按猜测比特把轨迹分成两组，求两组均值之差。经典 Kocher 形式：

```
Δ = mean(T | bit=1) - mean(T | bit=0)
```

噪声大时需要成千上万条，但对比特级泄漏稳健。

**CPA（相关功耗分析）**：对每个字节的 256 个猜测，逐采样点算 Pearson 相关，取峰值最大者：

```python
def cpa(traces, texts, byte_idx, model="hw"):
    n, s = traces.shape
    traces = traces.astype(np.float64)
    traces -= traces.mean(axis=0)
    std = traces.std(axis=0) + 1e-12
    best = np.zeros(256)
    for g in range(256):
        pred = np.array([bin(SBOX[t[byte_idx] ^ g]).count("1") for t in texts], float)
        pred -= pred.mean()
        pstd = pred.std() + 1e-12
        corr = (pred @ traces) / (n * pstd * std)   # 等价于逐点相关
        best[g] = np.abs(corr).max()
    return int(best.argmax()), best
```

复杂度 `256 × N × S`，`N=5000, S=5000` 时用 `float32` 与矩阵乘（上式）比双重循环快两个数量级。

判据不是"峰值最高"而是"峰值显著高于次优"：正确猜测的峰值通常比第二名高 20% 以上；若前几名挤在一起，说明对齐差、模型错或轨迹太少。

### 轨迹对齐与预处理

真实采集一定有抖动，未对齐的轨迹做 CPA 峰值会被抹平。

| 手段 | 做法 | 何时用 |
|---|---|---|
| 硬件触发 | `scope.trigger`、目标 IO 上升沿 | 首选，采集时就对齐 |
| 固定偏移 | `scope.adc.offset` 调到操作前 | 目标稳定、抖动小 |
| 互相关重同步 | 选一条参考轨迹，`scipy.signal.correlate` 求位移 | 抖动 < 几十点 |
| SAD 重同步 | `chipwhisperer.analyzer` 的 `resync_sad` | 批量、模板稳定 |
| DTW | 动态时间规整 | 非线性漂移，慢 |
| 滤波 | Butterworth 低通 / `pywt` 小波去噪 | 高频噪声大 |
| 降采样 | 每 k 点取均值 | S 过大、操作区间已知 |

```python
from scipy.signal import butter, sosfiltfilt
sos = butter(4, 0.25, btype="low", output="sos")
tr_f = sosfiltfilt(sos, traces, axis=1)          # 零相位，别用 lfilter
```

注意 `sosfiltfilt` 会改变峰形但保持峰位置，适合 CPA；不要在有直流偏置的数据上直接高通，会把慢变的泄漏特征滤掉。

### ChipWhisperer 生态

CTF 里给设备时基本是 NewAE 栈：

| 组件 | 作用 | 关键属性 |
|---|---|---|
| CW1173/CW1180 Lite | 低成本采集 + 毛刺 | `scope.adc.samples`、`scope.glitch.*` |
| CW308 UFO | 可换目标板（STM32F4/XMEGA/nRF） | 目标板跳线、`scope.io` |
| CW305 | Artix-7 FPGA，AES 核 | 通过寄存器接口灌明文/读密文 |
| Husky | 新一代，高采样率、双毛刺 | `scope.clock`、`scope.ads` |

最小采集循环：

```python
import chipwhisperer as cw
scope = cw.scope()
target = cw.target(scope)
scope.default_setup()
scope.adc.samples = 24400
scope.adc.offset = 0
scope.gain.db = 25
trace = cw.capture_trace(scope, target, text, key)
trace.wave          # 一维波形
trace.textin        # 明文
```

写入 `.trs` 用 `cw.common.traces.Trace`/`TraceSet`，一次采集一条就追加，避免内存爆掉。CW305 走 `cw.target(scope, cw.targets.CW305)` 后按寄存器地址写明文、触发、读回，具体寄存器映射以固件仓库为准（未验证具体偏移）。

毛刺（glitch）参数语义：

```python
scope.glitch.clk_src = "clkgen"
scope.glitch.output = "glitch_only"     # 或 enable_only
scope.glitch.trigger_src = "ext_single"
scope.glitch.width = 10                 # 占时钟周期百分比（部分平台为 ns）
scope.glitch.offset = 40
scope.glitch.ext_offset = 200           # 第几个时钟后触发
scope.io.glitch_hp = True
```

`width`/`offset` 的单位随固件与平台变化，遇到"怎么调都没反应"先确认单位，再扫 `ext_offset`。

### EM 与近场探头

EM 侧信道与功耗同源但空间选择性强：探头贴在芯片特定区域，能把"一片噪声"变成"一条干净轨迹"。

- 硬件：近场 H 场探头（如 Langer/LF 系列）、低噪放大器、示波器带宽 ≥ 500 MHz。
- 采集：与功耗相同的触发与对齐流程，只是信号源换成探头。
- 优势：能定位到具体模块（AES 核、存储器总线），绕过片上稳压/滤波。
- CTF 形态：多数直接给已采好的 EM 轨迹，与功耗轨迹处理完全一致，仅在题面注明"EM"。

若题目只给"电磁轨迹 + 探头位置图"，按功耗流程做 CPA 即可，不要额外建模。

### 时序侧信道

软件层面最容易出题的一类：比较函数提前返回、平方乘分支、Montgomery 归约。

```python
import time
def measure(fn, *a, n=2000):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter_ns(); fn(*a); ts.append(time.perf_counter_ns() - t0)
    return np.array(ts)
```

| 目标 | 泄漏点 | 判定 |
|---|---|---|
| `memcmp`/`strcmp` 提前退出 | 比较长度越长耗时越久 | 前缀猜对时耗时台阶上升 |
| 平方乘 RSA | 指数位 1 多一次乘法 | 轨迹/耗时双峰 |
| Montgomery 归约 | 条件减分支 | 末位统计偏斜 |
| 表查找 | cache 命中差异 | 需同机、噪声可控 |

CTF 远程题噪声大，单次测量不可靠：取每组 ≥ 1000 次的中位数，做 Welch t 检验或 Mann-Whitney U，显著性 `p < 1e-3` 才认。远程网络抖动会淹没 ns 级差异，此时题目通常改成了"比较次数"或"返回值"侧信道。

### 故障注入

| 类型 | 手段 | 典型目标 |
|---|---|---|
| 电压毛刺 | crowbar 短接 VCC、可编程电源 | 跳过指令、破坏读 Flash |
| 时钟毛刺 | 插入额外/缺失时钟沿 | 跳过一条指令、错拍 |
| 电磁毛刺 | 脉冲线圈 | 局部翻转寄存器 |
| 激光 | 芯片开盖 | 精确翻位（CTF 少见） |
| 温度/欠压 | 低压运行 | 稳定制造计算错误 |

**RSA-CRT Bellcore**：CRT 签名时若 `mod p` 分支出错，得到错误签名 `s'`，则 `gcd(s'^e - m, n) = p`，直接分解 n。

```python
from math import gcd
p = gcd(pow(s_fault, e, n) - m, n)
q = n // p
```

**AES DFA**：在倒数第二轮 MixColumns 前注入单字节故障，密文会在某一列出现 4 个字节差异。收集若干对（正确/错误密文），用 PhoenixAES 之类工具反推最后一轮密钥，再逆 key schedule。

```python
# 判定一对密文是否属于"单列 4 字节"故障
diff = bytes(a ^ b for a, b in zip(ct_ok, ct_bad))
cols = {i % 4 for i, d in enumerate(diff) if d}
assert len(cols) == 1 and sum(1 for d in diff if d) == 4
```

CTF 里的故障注入题通常已经给"故障密文集合"，不需要真的操作设备；若给的是设备与固件，用 `ext_offset` 扫时钟周期，命中率靠统计（同一偏移重复 50 次看是否稳定出错）。

### flag 逐字节泄漏的判定

"flag 逐字节泄漏"本质是把密钥恢复换成逐字节判决。三个必要条件：

1. 目标在每个字节上都有可测的依赖（比较、查表、分支）；
2. 每个字节的猜测能被独立统计（不依赖前面字节的正确性）；
3. 正确猜测的统计量在多次重采样下稳定。

实操判据：

- **稳定性**：把轨迹随机分两半各自做 CPA，两次的 argmax 相同 → 该字节可信；不同 → 加轨迹或改模型。
- **领先度**：`best[g*] / sorted(best)[-2] > 1.2`，否则标记"未验证"。
- **PGE**：对每个字节取排名，全部为 1 才算整钥恢复；PGE 曲线在 N 增大时单调下降是健康信号。
- **交叉验证**：用恢复的密钥解一条密文，与已知 `textout` 对比，这是唯一硬证据。

### 与软件侧信道的边界

| 主题 | 归属 | 判据 |
|---|---|---|
| 缓存时序、Spectre、分支预测 | pwn / 体系结构 | 同机、无外部设备 |
| 功耗、EM、毛刺、探针 | 本文 | 需要示波器/探头/电源控制 |
| 常量时间实现审计 | crypto / code review | 只读源码 |
| 远程计时攻击 | web / pwn | 只有网络往返 |
| 故障注入后的密码分析 | 本文 + [crypto-rsa.md](crypto-rsa.md) | 需要错误签名/密文 |

题目同时给"源码 + 轨迹"时，源码用来确定选择函数与操作顺序，轨迹用来恢复密钥，两者缺一不可。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 数学/模型层（汉明重量与汉明距离泄漏模型、CPA 的 Pearson 相关、Bellcore 的 gcd 分解、DFA 的单列 4 字节扩散）｜L2 库层（numpy 1.26/2.x、scipy 1.11+、ChipWhisperer 5.x 的 API）｜L3 工具/环境层（Husky 与 Lite 固件、示波器采样率与触发、`scope.glitch` 的单位）｜L4 题型层（给现成轨迹文件 vs 给设备现场采）；数学层最稳，毛刺参数单位这类 L3 细节最容易"换个固件就全废"。
- **L1｜CPA 的选择函数与相关判据**：仍然成立。`HW(SBOX[p^k])` 加逐采样点 Pearson 相关这套方法不依赖任何库版本，AES-128 首轮逐字节恢复仍是标准动作；真正的判据是"峰值显著高于次优"（领先度大于 1.2）而不是"峰值最高"，轨迹数不足时后者会骗人。
- **L1｜RSA-CRT Bellcore 与 AES DFA**：仍然成立。错误签名满足 `gcd(s'^e - m, n) = p`、倒数第二轮注入单字节故障会让密文某一列出现 4 字节差异，两条结论只依赖算法结构；题面直接给"故障密文集合"时不需要真设备，按列差异筛对再逆推最后一轮密钥即可。
- **L2｜ChipWhisperer 5.7 的参数语义**：窗口收窄。`cw.scope()`、`cw.target()`、`cw.capture_trace()` 这套入口在 5.x 内相对稳定，但 `scope.glitch.width` 与 `offset` 的单位在"时钟周期百分比"与 ns 之间随固件和平台切换，Husky 又加了专有参数；照抄 2020 年前教程的数值大概率打不中。
- **L2｜`.trs` 的跨版本解析**：条件可用。`.trs` 头部含样本数与轨迹数，用 `cw.common.traces.read_trs()` 或 `TraceSet` 读最稳；手写偏移解析在不同版本间字段布局有差异（本文明确标为未验证区域），读不出就先转成 `.npy` 再分析，别在解析器上耗时间。
- **L3｜numpy 2.x 对老 CPA 脚本的冲击**：窗口收窄。numpy 2.0（2024）改了类型提升规则并删掉 `np.float_`、`np.NaN` 这类别名，2020 年前后的 CPA 脚本常在导入阶段就直接抛错；`astype(np.float64)` 之前先确认 dtype，而 `fromfile(dtype="<i2")` 这类写法本身没问题。
- **L3｜scipy 的滤波与重同步**：仍然成立。`scipy.signal.butter` 配 `sosfiltfilt` 的零相位滤波仍是 CPA 前处理首选（`lfilter` 会移相导致峰位偏移），`scipy.signal.correlate` 做互相关重同步也没变；注意别在有直流偏置的数据上直接高通，会把慢变的泄漏特征一起滤掉。
- **L3｜时序侧信道的统计门槛**：条件可用。公网抖动会淹没 ns 级差异，`time.perf_counter_ns` 单次测量不可靠，必须取每组不少于 1000 次的中位数再做 Mann-Whitney U（p 小于 1e-3 才认）；2023 年后这类题多半已改成"比较次数"或"返回值"侧信道，纯计时题在远程条件下基本不可解。
- **L4｜题型从"设备题"迁到"轨迹题"**：仍然成立。2023 年后主流是给一条 `.npy` 或 `.trs` 轨迹加明文列表，纯软件可解；真给 ChipWhisperer 的题集中在硬件赛道，现场先 `scope.default_setup()` 把采样率与增益跑通再谈 `glitch` 扫描，别一上来就调毛刺。
- **验证**：`python -c "import numpy, scipy; print(numpy.__version__, scipy.__version__)"` 确认环境后，把同一份轨迹随机分两半各跑一次 CPA，两次 argmax 相同且 `best[g*] / sorted(best)[-2] > 1.2` 才算该字节可信；最后用恢复出的密钥解一条密文与 `textout` 比对，不等就回去查《轨迹对齐与预处理》与 Sbox 方向。

## 攻击链与解题流程

**Step 1：确认数据形状与语义。** 读入矩阵，打印 shape/dtype/极值；确认是否有 `textin`、`textout`、`key`、采样率、目标时钟。缺 `textin` 时先尝试从轨迹反推（SPA），不要直接上 CPA。

**Step 2：画图定位操作区间。** 均值轨迹上找重复结构（AES 10 轮、RSA 平方乘的块）。把分析窗口裁到目标操作，能显著提高 SNR。

**Step 3：对齐。** 先试固定 offset；残余抖动用互相关或 SAD 重同步；对齐后再次画均值，峰应更尖。

**Step 4：选模型跑 CPA。** AES 首轮用 `HW(SBOX[p^k])`；不确定就先跑 4 种模型看哪种峰值最高。逐字节独立跑，记录每字节的 argmax 与领先度。

**Step 5：验证。** 拼出 16 字节密钥，解一条已知明文，与 `textout` 比较；不等就回到 Step 3/4 检查对齐与字节序。

**Step 6：分支处理。** 若目标是故障注入：先定位"校验点"对应的时钟周期，扫 `ext_offset`，统计出错率，再按 Bellcore/DFA 做密码分析。

## 常见变体与绕过

| 变体 | 现象 | 对策 |
|---|---|---|
| 一阶掩码 | CPA 峰值消失 | 二阶 CPA（中心化乘积）、多变量联合 |
| 随机延迟/抖动插入 | 轨迹错位 | 重同步 + 按触发对齐；或对 S 做窗内最大相关 |
| 双轨/恒定功耗逻辑 | 功耗与数据无关 | 改 EM 或改时序/故障路线 |
| 降采样/低通滤波 | 高频细节丢失 | 用互相关峰而非幅度；改用 EM |
| 只有单字节轨迹 | 无法统计 | SPA 或模板攻击（需 profiling 集） |
| 密钥更新/每会话随机 | 无法跨会话聚合 | 逐会话 SPA，或找固定实现缺陷 |
| 故障注入被检测复位 | 拿不到错误输出 | 缩短毛刺、加触发延时、看复位行为 |
| 目标是 ECC | 标量乘分支 | 用条件分支/点加差异做模板 |

## 工具与脚本模板

**模板 A：批量 CPA + 领先度报告**

```python
import numpy as np

def cpa_all(traces, texts, model="hw"):
    traces = traces.astype(np.float32)
    traces -= traces.mean(0)
    tstd = traces.std(0) + 1e-9
    key, report = [], []
    for b in range(16):
        scores = np.zeros((256, traces.shape[1]), np.float32)
        col = texts[:, b]
        for g in range(256):
            v = np.array([SBOX[x ^ g] for x in col], np.float32)
            pred = np.array([bin(int(y)).count("1") for y in v], np.float32) if model == "hw" else v
            pred -= pred.mean()
            pstd = pred.std() + 1e-9
            scores[g] = np.abs((pred[:, None] * traces).mean(0) / (pstd * tstd))
        peak = scores.max(1)
        order = np.argsort(peak)[::-1]
        key.append(int(order[0]))
        report.append((b, int(order[0]), float(peak[order[0]]), float(peak[order[1]])))
    return bytes(key), report
```

**模板 B：时序差分**

```python
from scipy.stats import mannwhitneyu
def diff(a, b):
    u, p = mannwhitneyu(a, b, alternative="two-sided")
    return u, p     # p < 1e-3 且中位数差 > 3*MAD 才认为有泄漏
```

没有窗口裁剪时，把 `start:end` 之外的点置零即可；降采样用 `reshape(N, -1, k).mean(2)`。

## 易错点与验证

- **字节序**：AES 状态按列优先，`texts[:, b]` 的第 b 字节对应 `state[b % 4][b // 4]`，算错列不会报错只是峰值低。
- **Sbox 方向**：加密用 `SBOX[p^k]`，解密用 `INV_SBOX[c^k]`；两者混用 CPA 恒失败。
- **int16 溢出**：先转 float 再减均值。
- **对齐把信号抹平**：重同步后必须重画均值，峰变宽说明同步错了。
- **轨迹数不足**：500 条是下限不是保证；领先度不达标就加轨迹，不要改判据。
- **毛刺参数单位**：`width`/`offset` 在部分平台是百分比，在另一些是 ns，看固件文档。
- **验证缺失**：任何"恢复出的密钥"都必须解一条密文验证，否则视为未验证。
- **夹具/探针接地不良**：噪声底噪高，先看空采轨迹的方差。

## 进阶方向

- 模板攻击与线性判别分析（LDA）降维，少轨迹高精度。
- 二阶/高阶 CPA 对付掩码；互信息分析（MIA）对付非汉明模型。
- 泄漏检测（TVLA）：固定 vs 随机输入的 Welch t 检验，判断实现是否泄漏。
- 故障注入的仿真：用 `gwpy`/Verilator 在 RTL 层模拟毛刺，配合真实设备校准。
- 与 [hardware-embedded.md](hardware-embedded.md) 联动：UART/JTAG 提取固件后，定位加密函数再设计选择函数。
- RSA/ECC 的物理攻击与 [crypto-rsa.md](crypto-rsa.md)、[crypto-ecc.md](crypto-ecc.md) 的数学部分拼接。

## 参考来源

- [ChipWhisperer Wiki: Correlation Power Analysis](https://wiki.newae.com/Correlation_Power_Analysis) — 访问于 2026-11-29
- [ChipWhisperer Wiki: Tutorial B6 Breaking AES (Manual CPA)](https://wiki.newae.com/Tutorial_B6_Breaking_AES_%28Manual_CPA_Attack%29) — 访问于 2026-11-29
- [newaetech/chipwhisperer (GitHub)](https://github.com/newaetech/chipwhisperer) — 访问于 2026-11-29
- [newaetech/chipwhisperer-jupyter (GitHub)](https://github.com/newaetech/chipwhisperer-jupyter) — 访问于 2026-11-29
- [numpy.corrcoef 文档](https://numpy.org/doc/stable/reference/generated/numpy.corrcoef.html) — 访问于 2026-11-29
- [PyWavelets 文档](https://pywavelets.readthedocs.io/en/latest/) — 访问于 2026-11-29
- [Wikipedia: Power analysis](https://en.wikipedia.org/wiki/Power_analysis) — 访问于 2026-11-29
- [Wikipedia: Fault attack](https://en.wikipedia.org/wiki/Fault_attack) — 访问于 2026-11-29