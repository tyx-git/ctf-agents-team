---
title: CTF Crypto - AES 侧信道：功耗模型、CPA 与对齐
categories: ["crypto"]
topics:
  - 相关性功耗分析 CPA
  - 汉明重量与汉明距离模型
  - AES-128 第一轮 SubBytes
  - 轨迹对齐与噪声底
  - 掩码乱序隐藏防护
signals:
  - cpa
  - side channel
  - power trace
  - hamming weight
  - aes sbox
  - trace alignment
  - masking
load_when: 题目给出大量轨迹（.trc/.npy/int16 数组）加对应明文、要求恢复 AES 密钥字节，或需要判断这批侧信道数据能否被一阶 CPA 攻破。
---

# CTF Crypto - AES 侧信道：功耗模型、CPA 与对齐

> **适用版本**: AES-128（FIPS-197，10 轮，16 字节密钥）、8 位 MCU 功耗模型；轨迹用 Python 3.12 标准库合成与攻击，真实采集工具见依赖表
> **最后更新** 2026-12-04
> **覆盖**: S 盒与第一轮 SubBytes 泄漏点、HW/HD 功耗模型、Pearson 相关系数 CPA、轨迹条数与噪声底的定量关系、对齐与模型选错两条失败分支、掩码/乱序/隐藏判据
> **参考**: FIPS-197、Brier 2004 的 CPA 原始论文、Mangard 等侧信道专著、ChipWhisperer 文档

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

第一信号是**成对数据**：一边 $N$ 条一维数组（几百到几万点），一边 $N$ 组明文（或密文）。第二信号是文件名 `trace*.npy`、`capture.trc` 与 `.textin/.textout`。第三信号是“已知明文、未知密钥、逐字节恢复”——这是 CPA 的标准姿势。

```bash
file capture.trc traces.npy 2>/dev/null; ls -l | head
python3 -c "import numpy as np; a=np.load('traces.npy',mmap_mode='r'); print('shape:',a.shape,'dtype:',a.dtype,'min/max:',a.min(),a.max())"
python3 -c "d=open('traces.trc','rb').read();print('前 64 字节:',d[:64].hex(),'长度:',len(d))"
python3 -c "print('明文行数:',sum(1 for _ in open('plaintext.txt')),'首行:',open('plaintext.txt').readline().strip())"
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 轨迹 $\ge 500$ 条、噪声小 | 一阶 CPA 直接可用 | 逐采样点算相关系数取峰值 |
| 只有 20–50 条 | 单字节也未必打得动 | 先算噪声底，再上二阶/模板 |
| 峰值每 16 点重复出现 | 每点对应一个 S 盒输出 | 按字节分组分别恢复 |
| 所有采样点都无峰 | 泄漏模型错或轨迹错位 | 两种模型各跑一遍再做互相关对齐 |
| 峰值 $0.2$、次峰 $0.19$ | 轨迹不足，差值落在噪声底内 | 加轨迹或做峰均比检验 |
| 一阶 CPA 全平但方差有结构 | 掩码或恒功耗 | 转二阶/高阶，或先做方差检验 |

## 核心知识点

### AES-128 与泄漏点

状态是 $4\times4$ 字节矩阵，密钥 16 字节，10 轮，每轮 4 个变换；第一轮为 $\text{AddRoundKey}\to\text{SubBytes}\to\text{ShiftRows}\to\text{MixColumns}$，其中 $\text{SubBytes}(s)=S(s)$，$S(a)=A(a^{-1})$（GF$(2^8)$ 上的逆元加仿射，常量 `0x63`）。自检值 $S(0x00)=0x63$、$S(0x53)=0xed$、$S(0xff)=0x16$；轮密钥共 11 个、176 字节，每轮 16 个 S 盒，全流程 160 次查表。

**泄漏点选第一个** S 盒最省事：输入是 $p_0\oplus k_0$，只依赖明文首字节与密钥首字节，攻击者拥有明文即可预测。攻最后一个 S 盒（输入 $c_{10}\oplus k_{10}$）要先逆 ShiftRows 定位，容易错一个字节。

### 功耗模型：HW 与 HD

汉明重量模型（数据相关）$P_{\text{HW}}(v)=w(v)=\text{popcount}(v)\in\{0,\dots,8\}$，均匀输入下 $\mathbb{E}[w]=4$、$\operatorname{Var}[w]=2$；汉明距离模型（跳变相关）$P_{\text{HD}}(v)=w(S(v)\oplus v)$，描述寄存器从 $v$ 跳到 $S(v)$ 的翻转位数。CMOS 开关功耗本质是跳变，所以物理上 HD 更贴近；但 $v$ 均匀时两者只差常数，相关系数几乎一样。只有在“单字节变化、其余保持”的合成场景里才会分化——模拟器按 HD 生成而用 HW 去打，本机实测 $\rho$ 从 $0.52$ 量级掉到 $0.1875$，与噪声底持平。

### CPA：相关系数

对每个猜测 $g\in\{0,\dots,255\}$ 与每个采样点 $t$，

$$\rho_{g,t}=\frac{\sum_i\big(w_i^{(g)}-\bar w^{(g)}\big)\big(T_i[t]-\bar T[t]\big)}{\sqrt{\sum_i\big(w_i^{(g)}-\bar w^{(g)}\big)^2}\sqrt{\sum_i\big(T_i[t]-\bar T[t]\big)^2}},\qquad w_i^{(g)}=w\big(S(p_i[0]\oplus g)\big).$$

取 $\arg\max_g|\rho_{g,t}|$ 即猜测。8 位密钥有 256 个假设，**必须看次峰**：判定量是正确峰与次峰的差 $\Delta\rho$，而不是峰值本身。信号与噪声独立时的理论上限

$$\rho_{\max}=\frac{\sigma_{\text{sig}}}{\sqrt{\sigma_{\text{sig}}^2+\sigma_{\text{noise}}^2}} .$$

以 $\sigma_{\text{sig}}^2=2$、$\sigma_{\text{noise}}=2.0$ 代入得 $\rho_{\max}=1.414/\sqrt{6}=0.577$；本机实测 $0.5829$，差异来自有限样本。这就是判断“轨迹够不够”的第一把尺子。

### 轨迹条数与噪声底

错误猜测的 $|\rho|$ 近似为均值 0、标准差 $1/\sqrt{N}$ 的分布，在 255 个错误猜测上取最大，故噪声底

$$\rho_{\text{floor}}\approx\frac{\sqrt{2\ln 255}}{\sqrt{N}}=\frac{3.33}{\sqrt{N}} .$$

| $N$ | 理论 $\rho_{\text{floor}}$ | 实测次峰 | 结果 |
|---|---|---|---|
| 20 | 0.745 | 0.5549（假峰） | 失败，恢复成 0x41 |
| 50 | 0.471 | — | 成功 0x2b |
| 100 | 0.333 | — | 成功 0x2b |
| 200 | 0.236 | 0.2179 | 成功 0x2b，$\Delta\rho=0.365$ |

判据：$\rho_{\max}\sqrt{N}>3.33$，且正确峰高出次峰至少 2 倍噪声底。$\rho_{\max}=0.577$ 时需 $N\gtrsim 34$；实测 $N=50$ 首次成功、$N=20$ 失败，与推导一致。

### 对齐与噪声

轨迹错位（jitter）对 CPA 是致命的：若第 $i$ 条的泄漏点落在 $t+\delta_i$，固定采样点 $t$ 上的信号被不同时刻的功耗抹平。本机实测整体错位 1 个采样点，$\rho$ 从 $0.5829$ 掉到 $0.1777$，恢复失败。工程上三种处理：**互相关对齐**（取参考轨迹，按最大相关性平移）、**DTW**、**上采样 + 重采样**（采样率提高 4–10 倍再按峰插值）。噪声三来源：电子白噪声（可平均降）、量化噪声（12 bit ADC 约 $-74$ dBFS）、与数据相关的噪声（掩码的雏形）。

### 三类防护的判据

| 防护 | 原理 | 一阶 CPA 表现 | 正确判据 |
|---|---|---|---|
| 掩码 | 中间值拆成 $v\oplus m$ 两份各存一个寄存器 | 一阶 $\rho$ 平坦 | 二阶：相邻点乘积中心化 $(T_t-\bar T)(T_{t'}-\bar T')$ 后再 CPA |
| 乱序 | 每轮 S 盒执行顺序随机 | 峰变宽、$\rho$ 降到 $1/\sqrt{L}$（$L$ 为乱序层数） | 统计峰位置分布或按时间聚类 |
| 隐藏 | 加噪、双轨逻辑、恒功耗电路 | 峰还在但 $\rho$ 大降 | 比较轨迹方差与 SNR，估算所需条数 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FIPS 197 的 AES-128 结构与 CPA 的统计判据是否仍成立）｜L2 实现/库层（numpy 2.x、ChipWhisperer 5.x、pycryptodome 的接口行为）｜L3 工具/环境层（ADC 位宽、采样率、内存与平台时限）｜L4 题型/出题层（真实采集题与 numpy 合成轨迹题的比例）；越靠 L1 越稳，越靠 L3 越随采集设备换代而变。
- **L1｜一阶 CPA 的相关系数判据**：仍然成立。Brier 2004 的 Pearson 相关与 `ρ_floor ≈ 3.33/√N` 的噪声底推导没有版本依赖，`N ≥ 34` 这条线在 2026 年仍是"轨迹够不够"的第一把尺子；变的是采集设备与噪声结构，不是统计量本身。
- **L1｜AES-128 的 10 轮与首轮 SubBytes 泄漏点**：仍然成立。FIPS 197 未修订，`S(0x00)=0x63` 自检值照用；但"攻第一个 S 盒"依赖实现是朴素 8 位查表，2023 年后 T 表、位切片或硬件 AES 指令的实现会让峰位整体移位，1 节"峰值每 16 点重复"要重新标定。
- **L2｜numpy 2.x 的 API 断裂**：已失效（老脚本）。numpy 2.0（2024-06）移除了 `np.float_`、`np.unicode_` 等 1.x 别名，`np.load(..., mmap_mode='r')` 仍可用，但轨迹预处理里用 `np.float`、`np.int` 的老代码在 2.x 上直接 `AttributeError`，要改成 `np.float64` 并显式检查 `a.dtype` 是否为 `int16`。
- **L2｜ChipWhisperer 5.x 的采集格式**：条件可用。CW5 把工程文件换成 `.cwp` 加每段轨迹单独 `.npy`，老的 `capture.trc` 读取代码要改成先 `cw.open_project` 再取 `project.traces`；CTF 题给的多是裸 numpy 数组，这条只在你真要复现采集时才会踩到。
- **L2｜HW 与 HD 模型的分化**：仍然成立。`E[w] = 4`、`Var[w] = 2` 的均匀假设没变，物理上是跳变功耗所以 HD 更贴近；但"`v` 均匀时两者只差常数"只在合成数据里严格成立，模型选错会让 `ρ` 从 0.5 量级掉到 0.18 左右，这条到 2026 年仍是失败分支的第一条。
- **L3｜12 bit ADC 与噪声底**：窗口收窄。现代采集板（CW-Husky 及之后的型号）位宽与采样率上去了，白噪声可平均掉的假设更强，`N` 的下限被压低；但数据相关噪声（掩码的雏形）不会随设备变好而消失，2 节三类防护里仍然只有掩码需要二阶。
- **L3｜轨迹条数与内存**：条件可用。`N=50` 首次成功、`N=20` 失败是合成数据上的实测结论，真实题若给 5000 条 × 20000 点，`mmap_mode='r'` 加逐点相关会吃满 16 GB；先降采样到峰值附近 200 点再跑 CPA，是 2023 年后更常见的工程做法。
- **L4｜侧信道题的合成化**：仍然成立但明显合成化。2021 年后真实采集题减少，2023–2026 的题多是 numpy 生成的"理想 HW 轨迹 + 可控噪声"，考的是 3 节的对齐与 4 节的多字节筛选；给 `.trc` 的题先用 1 节的 `file` 与 `hex` 判断是不是 CW 原始格式。
- **L4｜掩码/乱序题的占比**：窗口收窄。一阶 CPA 打不动就该转二阶，但二阶的轨迹条数需求是一阶的平方级，出题人更愿意用"乱序层数 `L` 小"或"加噪"来控制难度；看到峰变宽而不是消失，先怀疑乱序（`ρ ∝ 1/√L`）再上二阶。
- **验证**：`python -c "import numpy, sys; print(numpy.__version__, sys.version)"` 确认 numpy 2.x 与 Python 3.12 以上，再用本文 Step 3 只攻首字节跑一次 CPA，观察正确峰与次峰的 `Δρ` 是否大于两倍噪声底；`Δρ` 达标说明 L1/L2 路径仍成立，全场无峰则先换 HD 模型与对齐，而不是盲目加轨迹。

## 攻击链与解题流程

### Step 1 - 把轨迹与明文对齐成矩阵

轨迹应是 $N\times M$ 数组、明文 $N$ 条 16 字节；第 $i$ 条轨迹必须对应第 $i$ 条明文，顺序错位会让 CPA 彻底失效。

```bash
python3 -c "import numpy as np;tr=np.load('traces.npy');pt=[l for l in open('plaintext.txt') if l.strip()];print(tr.shape,len(pt),'条数一致:',tr.shape[0]==len(pt))"
```

**前提**：明文与轨迹同序。**失败分支**：条数不等（采集丢包）→ 按时间戳重排，或改用密文列做最后一轮攻击，绕开明文顺序问题。

### Step 2 - 自建 S 盒与 HW 表并自检

别照抄网上表格：现场生成才能在题目换了域多项式时救你。

```bash
python3 -c "print((lambda f:hex(f(0x53)))(lambda a:functools.reduce(lambda x,_:gm(x,a),range(253),a)))" 2>/dev/null || echo '用下方最小示例里的 gpow/affine 生成, 断言 S[0x53]==0xed'
```

**前提**：标准多项式 `0x11b`。**失败分支**：若题目用 `0x11d`（Reed-Solomon 常用域）则 S 盒不同，需按题目给的生成多项式重算，判据是 `gmul(0x02,0x80)` 为 `0x1b` 还是 `0x1d`。

### Step 3 - 单字节 CPA 并检查峰均比

先只攻一个字节、一个采样点，确认 $\Delta\rho$ 足够大再扩展；16 字节一起跑容易在错误采样点拿到假峰。

```bash
python3 cpa_one_byte.py --trace traces.npy --plain plaintext.txt --byte 0 --round 1
```

**前提**：$N\ge 34$（上一节噪声底）。**失败分支**：只得到 $\rho\approx 0.2$ 的峰 → 先换 HD 模型重跑，再做对齐，最后考虑轨迹不足。

### Step 4 - 扩展 16 字节并处理轮密钥关系

第一轮 16 个 S 盒输入是 $p_j\oplus k_j$，逐字节独立恢复；攻最后一轮时恢复的是 $k_{10}$ 的部分字节，要用密钥扩展逆推

$$k^{(r+1)}=\text{KeyExpansion}(k^{(r)}),\qquad k_{10}\Rightarrow k_0\ \text{由 176 字节密钥表反推}.$$

**前提**：已知轮次与 ShiftRows 后的字节映射。**失败分支**：16 字节里错 1–2 个（峰相近）→ 用完整加密比对密文定位错字节，只对该字节加大 $N$。

### Step 5 - 用完整加密验签

把恢复的 16 字节密钥加密明文并与题目密文比对，这是唯一能证明全部字节正确的判据；“CP 值很高”不算。**前提**：题目给密文对。**失败分支**：无密文时用密钥扩展的自洽性（逆推后的轮密钥与原轮密钥一致）自校验。

## 常见变体与绕过

1. **一阶 → 二阶 CPA**：掩码开启后取同一轨迹两采样点乘积并中心化，再与 $w(S(p\oplus g))$ 相关；点数 $M$ 时复杂度 $O(M^2)$，先按互信息剪枝。
2. **MIA（互信息分析）**：用互信息替代线性相关，对非线性泄漏更敏感，代价是分箱与更多轨迹。
3. **模板攻击**：用同型号已知密钥设备建高斯模板，再对目标做最大似然，几十条轨迹即可。
4. **DPA 而非 CPA**：按 $w$ 最高位分两组求均值差 $\Delta=\bar T_1-\bar T_0$，对噪声更鲁棒但需要更多轨迹。
5. **碰撞攻击**：不建模功耗，只找“两明文字节导致同一中间值”的碰撞，适合 S 盒被掩码但地址/缓存仍泄漏的实现。
6. **乱序与隐藏**：一阶峰被摊成 $1/L$ 或压到噪声底；判据是“加大 $N$ 峰值不涨”，此时转二阶或故障注入。
7. **故障 + 侧信道联合**：单字节故障注入后用 DFA 直接定位密钥，轨迹只需个位数。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 | 说明 |
|---|---|---|---|
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` | 示例只用 `math`/`random` |
| numpy | 2.5.2（本机已装，示例不依赖） | `pip install numpy==2.5.2` | 载入 `.npy`、向量化 CPA |
| chipwhisperer | 5.7.0 | `pip install chipwhisperer==5.7.0` | 采集与 `.trc` 解析，本机未实测 |
| pycryptodome | 3.20.0 | `pip install pycryptodome==3.20.0` | 用 `Crypto.Cipher.AES` 验签，本机未装 |
| SageMath | 10.4 | `conda install -c conda-forge sage` | 解 GF 方程时用，本机未安装 |

### 最小可复现示例

纯标准库：现场生成 S 盒，按 HW 模型合成 200 条 16 点轨迹，做 256 猜测的完整 CPA，并复现“轨迹不足 / 模型错 / 错位”三条失败分支。

```python
import math, random

def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
        b >>= 1
    return r

def gpow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

def affine(x):
    out = 0
    for i in range(8):
        v = (x >> i) ^ (x >> ((i + 4) % 8)) ^ (x >> ((i + 5) % 8)) ^ (x >> ((i + 6) % 8)) ^ (x >> ((i + 7) % 8)) ^ (0x63 >> i)
        out |= (v & 1) << i
    return out

SBOX = [affine(0 if a == 0 else gpow(a, 254)) for a in range(256)]
HW = [bin(v).count("1") for v in range(256)]
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
print(f"S 盒自检: S[0x00]=0x{SBOX[0]:02x}  S[0x53]=0x{SBOX[0x53]:02x}  S[0xff]=0x{SBOX[0xFF]:02x}")

def pearson(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    return num / (dx * dy) if dx and dy else 0.0

def make_traces(n, sigma, rng, shift=0, leak="hw"):
    pts = [rng.randbytes(16) for _ in range(n)]
    tr = []
    for p in pts:
        row = []
        for j in range(16):
            v = p[j] ^ KEY[j]
            row.append((HW[SBOX[v]] if leak == "hw" else HW[SBOX[v] ^ v]) + rng.gauss(0, sigma))
        tr.append(row)
    if shift:
        tr = [t[shift:] + [0.0] * shift for t in tr]
    return pts, tr

def cpa(pts, tr, model="hw", sample=0):
    xs = [t[sample] for t in tr]
    scores = []
    for g in range(256):
        if model == "hw":
            pred = [HW[SBOX[p[sample] ^ g]] for p in pts]
        else:
            pred = [HW[SBOX[p[sample] ^ g] ^ (p[sample] ^ g)] for p in pts]
        scores.append((pearson(pred, xs), g))
    return sorted(scores, reverse=True)

pts, tr = make_traces(200, 2.0, random.Random(2026))
sc = cpa(pts, tr)
k0 = KEY[0]
print(f"轨迹矩阵: {len(tr)} 条 x {len(tr[0])} 采样(每采样=1 个 S 盒), 噪声 sigma=2.0, k[0]=0x{k0:02x}")
print("200 条轨迹对采样 0 做 CPA, 前 5 名 (rho, 猜测):")
for rho, g in sc[:5]:
    print(f"  rho={rho:+.4f}  guess=0x{g:02x}  {'<- 正确' if g == k0 else ''}")
print(f"恢复 k[0] = 0x{sc[0][1]:02x}  成功 = {sc[0][1] == k0}  rho_correct={dict((g, r) for r, g in sc)[k0]:+.4f}  rho_best_wrong={max(r for r, g in sc if g != k0):+.4f}")

for n in (20, 50, 100):
    p2, t2 = make_traces(n, 2.0, random.Random(2026))
    s2 = cpa(p2, t2)
    print(f"{n:3d} 条: 恢复 = 0x{s2[0][1]:02x}  成功 = {s2[0][1] == k0}  rho_top={s2[0][0]:+.4f}")

p3, t3 = make_traces(200, 2.0, random.Random(7), leak="hd")
s3 = cpa(p3, t3, model="hw")
print(f"真实泄漏为 HD, 用 HW 模型: 恢复 = 0x{s3[0][1]:02x}  成功 = {s3[0][1] == k0}  rho_top={s3[0][0]:+.4f}")
s3b = cpa(p3, t3, model="hd")
print(f"真实泄漏为 HD, 用 HD 模型: 恢复 = 0x{s3b[0][1]:02x}  成功 = {s3b[0][1] == k0}  rho_top={s3b[0][0]:+.4f}")

p4, t4 = make_traces(200, 2.0, random.Random(2026), shift=1)
s4 = cpa(p4, t4)
print(f"整体错位 1 个采样: 恢复 = 0x{s4[0][1]:02x}  成功 = {s4[0][1] == k0}  rho_top={s4[0][0]:+.4f}")
```

```text
# 期望输出（本机 Python 3.12.6 实跑，全确定性）
S 盒自检: S[0x00]=0x63  S[0x53]=0xed  S[0xff]=0x16
轨迹矩阵: 200 条 x 16 采样(每采样=1 个 S 盒), 噪声 sigma=2.0, k[0]=0x2b
200 条轨迹对采样 0 做 CPA, 前 5 名 (rho, 猜测):
  rho=+0.5829  guess=0x2b  <- 正确
  rho=+0.2179  guess=0x25
  rho=+0.1897  guess=0xff
  rho=+0.1870  guess=0xb9
  rho=+0.1697  guess=0x4f
恢复 k[0] = 0x2b  成功 = True  rho_correct=+0.5829  rho_best_wrong=+0.2179
 20 条: 恢复 = 0x41  成功 = False  rho_top=+0.5549
 50 条: 恢复 = 0x2b  成功 = True  rho_top=+0.6700
100 条: 恢复 = 0x2b  成功 = True  rho_top=+0.5719
真实泄漏为 HD, 用 HW 模型: 恢复 = 0x74  成功 = False  rho_top=+0.1875
真实泄漏为 HD, 用 HD 模型: 恢复 = 0x2b  成功 = True  rho_top=+0.5154
整体错位 1 个采样: 恢复 = 0x4f  成功 = False  rho_top=+0.1777
```

读法：(a) $N=200$ 时正确猜测 $\rho=0.5829$ 与理论 $0.577$ 吻合，次峰 $0.2179$ 与 $3.33/\sqrt{200}=0.236$ 同量级；(b) $N=20$ 时错误猜测被噪声抬到 $0.5549$，正是“轨迹不足”分支；(c) HD 泄漏用 HW 模型只得到 $0.1875$，换 HD 模型立刻回到 $0.5154$。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 16 字节里错 1–2 个 | 该字节峰被次峰挤掉 | 完整 AES 加密比对密文，只对错字节加大 $N$ |
| CPA 全平、方差也平 | 掩码或恒功耗 | 方差是否与数据相关；相关则有残余泄漏 |
| 正确密钥 $\rho$ 为负 | 模型符号相反（充放电方向） | 取 $\lvert\rho\rvert$ 或把 $w$ 换成 $8-w$ |
| 峰值时刻随轨迹漂移 | jitter 未对齐 | 互相关对齐后再算，看 $\rho$ 是否回升 |
| 恢复的密钥对不上 $k_0$ | 用了 $k_{10}$ 未逆推 | 用 176 字节密钥表反推，或直接报告 $k_{10}$ |
| $N$ 增大 $\rho$ 不涨 | 噪声与信号相关 | 换二阶统计量，或按峰位置聚类 |
| 域多项式写错 | `0x11b` 与 `0x11d` 混淆 | `gmul(0x02,0x80)` 应为 `0x1b` |

## 进阶方向

- **二阶 CPA 的复杂度控制**：$M$ 点对是 $O(M^2)$，实战按互信息最高的前 $k$ 个点剪枝。
- **CPA 与 DPA 的等价性**：Brier 2004 证明特定条件下统计量同构，解释“CPA 为什么更省轨迹”。
- **模板攻击与机器学习**：高斯模板、SVM、CNN 对掩码实现的攻破能力是近年主战场。
- **对齐的现代做法**：峰值互相关、DTW、把对齐当隐变量的 EM 迭代。
- **常数时间实现审计**：从 `memcmp`/查表缓存行泄漏反推密钥，与功耗侧信道同源。

## 参考来源

- [FIPS-197: Advanced Encryption Standard (AES)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) — 访问于 2026-12-04
- [Correlation Power Analysis with a Leakage Model (Brier 等, 2004)](https://link.springer.com/chapter/10.1007/978-3-540-28632-5_2) — 访问于 2026-12-04
- [Power Analysis Attacks: Revealing the Secrets of Smart Cards (Mangard 等)](https://link.springer.com/book/10.1007/978-0-387-38162-6) — 访问于 2026-12-04
- [Differential Power Analysis (Kocher, Jaffe, Jun, 1999)](https://link.springer.com/chapter/10.1007/3-540-48405-1_25) — 访问于 2026-12-04
- [ChipWhisperer 文档与教程](https://chipwhisperer.readthedocs.io/) — 访问于 2026-12-04
- [Mutual Information Analysis (Gierlichs 等, 2008)](https://link.springer.com/chapter/10.1007/978-3-540-85053-3_27) — 访问于 2026-12-04
- [NIST 密码标准与指南总览](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines) — 访问于 2026-12-04
