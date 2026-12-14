---
title: CTF Misc - 量子计算与量子密码
categories: ["misc"]
topics:
  - qubit
  - quantum gate
  - Qiskit
  - OpenQASM
  - BB84
  - QKD
  - Shor
  - Grover
  - teleportation
  - Bloch sphere
  - quantum error correction
signals:
  - qiskit
  - quantum
  - BB84
  - Shor
  - Grover
  - .qasm
  - qubit
  - circuit
  - Bloch sphere
  - measurement
  - Aer
  - transpile
  - hadamard
  - bell state
load_when: 题目给出 .qasm 电路、qubit 测量统计、BB84 交换记录或"用量子算法分解/搜索"的描述时。
---

# CTF Misc - 量子计算与量子密码

> **适用版本**: Qiskit 1.x/2.x、OpenQASM 2.0 与 3.0、Aer 0.15+
> **最后更新**: 2026-11-29
> **覆盖**: 态矢量与测量、门与电路手算、Qiskit/QASM、BB84 与 QKD 变体、简化 Shor/Grover、Bloch 球还原、模拟器差异
> **参考**: Qiskit 文档、OpenQASM 规范、Bennett & Brassard 1984、DEF CON Quantum CTF 2025

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [态矢量、测量与相位](#态矢量测量与相位)
  - [常见门与电路手算](#常见门与电路手算)
  - [Qiskit 基础](#qiskit-基础)
  - [OpenQASM 文件](#openqasm-文件)
  - [BB84 与量子密钥分发](#bb84-与量子密钥分发)
  - [简化 Shor](#简化-shor)
  - [Grover 搜索](#grover-搜索)
  - [纠缠与隐形传态](#纠缠与隐形传态)
  - [Bloch 球与态层析](#bloch-球与态层析)
  - [量子纠错与模拟器差异](#量子纠错与模拟器差异)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

量子题的第一分钟只做一件事：**这份数据是"要模拟"还是"要解析"**。

| 观察 | 第一判断 | 第一动作 |
|---|---|---|
| `.qasm` 文本、`OPENQASM` 头 | 电路题 | `QuantumCircuit.from_qasm_str` 加载后跑态矢量 |
| CSV 里有 `basis`/`bit`/`qubit` 列 | BB84 交换记录 | 找 sifting 规则与泄漏通道 |
| `.npy`/`.csv` 里是模拟量（charge、timing） | 侧信道/物理层 | 先画直方图找双峰 |

```bash
file challenge.*; head -5 *.qasm 2>/dev/null
python3 -c "import numpy as np; a=np.load('x.npy'); print(a.shape, a.dtype, a[:8])"
```

**五分钟内必须回答**：qubit 数？shot 数？结果串的位序？flag 是编码进测量结果的比特串，还是编码进电路结构本身？这四条决定是写 20 行还是 200 行。

---

## 核心知识点

### 态矢量、测量与相位

单 qubit 态写作 $|\psi\rangle = \alpha|0\rangle + \beta|1\rangle$，$|\alpha|^2+|\beta|^2=1$。计算基下测量得 0 的概率 $|\alpha|^2$、得 1 的概率 $|\beta|^2$。

四个常用态：

| 态 | 向量 | 测量 Z | 测量 X |
|---|---|---|---|
| $\|0\rangle$ | (1, 0) | 0 必得 | 50/50 |
| $\|1\rangle$ | (0, 1) | 1 必得 | 50/50 |
| $\|+\rangle$ | (1,1)/√2 | 50/50 | 0 必得 |
| $\|-\rangle$ | (1,−1)/√2 | 50/50 | 1 必得 |

**全局相位不可观测**：$|\psi\rangle$ 与 $e^{i\theta}|\psi\rangle$ 是同一个物理态。但**相对相位**可观测——$|+\rangle$ 与 $|-\rangle$ 只差一个负号，却在 X 基下给出确定结果。这是 H 门与相位门组合题的核心。

`qiskit.quantum_info.Statevector` 给出的复向量里出现 `-0.707+0j` 之类的负号，说明相对相位存在，不要当成数值误差丢掉。

### 常见门与电路手算

$$H=\frac{1}{\sqrt2}\begin{pmatrix}1&1\\1&-1\end{pmatrix},\quad
X=\begin{pmatrix}0&1\\1&0\end{pmatrix},\quad
Z=\begin{pmatrix}1&0\\0&-1\end{pmatrix},\quad
T=\begin{pmatrix}1&0\\0&e^{i\pi/4}\end{pmatrix}$$

```text
CNOT = |0><0|⊗I + |1><1|⊗X     # 控制位在前，目标位在后
```

手算三条铁律：

1. **作用顺序**：电路里先出现的门，在矩阵乘里靠右（$U_n\cdots U_1|\psi\rangle$）。
2. **张量积顺序**：Qiskit 中 `q[0]` 是张量积的最左因子（$q_0\otimes q_1$），但测量结果的 bitstring **最右位是 $q_0$**，这是最容易翻车的一处。
3. **恒等式**：$HXH=Z$、$HZH=X$、$S=T^2$、$XZ=-ZX$、$HH=I$。看到一串 H 与 Z 交替，先化成 X 再看。

Bell 电路：`h q[0]; cx q[0],q[1]` → $(|00\rangle+|11\rangle)/\sqrt2$，测量只会得到 `00` 或 `11` 各约 50%。

### Qiskit 基础

Qiskit 1.x 起 `execute()` 已移除，标准流程是「构造 → transpile → 后端 run」，或用 primitives：

```python
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator
from qiskit.quantum_info import Statevector

qc = QuantumCircuit(2)
qc.h(0); qc.cx(0, 1)
print(Statevector(qc).data)            # 直接拿态矢量，最省事的验证手段

sim = AerSimulator()
res = sim.run(transpile(qc, sim), shots=4096).result()
print(res.get_counts())                # {'00': 2048, '11': 2048} 左右
```

常用 API 对照：

| 需求 | API |
|---|---|
| 取精确态 | `Statevector(qc)` / `Statevector.from_label("+-")` |
| 取密度矩阵 | `DensityMatrix(qc)` |
| 采样计数 | `AerSimulator().run(...).result().get_counts()` |
| 只测某几个 bit | `qc.measure([0],[0])` 后跑，或 `Statevector.probabilities_dict(qargs)` |
| 求期望值 | `Statevector(qc).expectation_value(Pauli("ZZ"))` |
| 电路等价性 | `Operator(qc1) == Operator(qc2)` |

写题解时优先用 `Statevector` 验算：它没有采样噪声，能直接暴露「概率 0.499 还是 0.5」这类设计意图。

### OpenQASM 文件

两种版本共存，先看第一行：

```qasm
// OpenQASM 2.0
OPENQASM 2.0;
include "qelib1.inc";
qreg q[3];
creg c[3];
h q[0];
cx q[0],q[1];
measure q -> c;
```

```qasm
// OpenQASM 3.0
OPENQASM 3.0;
include "stdgates.inc";
qubit[3] q;
bit[3] c;
h q[0];
cx q[0], q[1];
c = measure q;
```

差异点：3.0 用 `qubit`/`bit` 声明、`measure` 返回赋值、支持 `for`/`if`/`box`；2.0 用 `qreg`/`creg` 与 `->`，不支持经典控制流（除 `if(c==1)`）。遇到 3.0 文件而 Qiskit 版本低，先做文本替换再加载。

```python
from qiskit import QuantumCircuit
qc = QuantumCircuit.from_qasm_file("challenge.qasm")
print(qc.draw("text"))     # 先确认门的数量与作用位对不对
```

**只给 QASM 不给输出**时，题目几乎一定是在问「这个电路实现的是什么」（如把经典比特编码成相位），此时用 `Statevector.evolve` 逐步跟踪，比直接看最终态更容易发现编码规律。

### BB84 与量子密钥分发

标准 BB84 流程：

1. Alice 随机选基（Z 或 X），编码随机比特，发一个 qubit。
2. Bob 随机选基测量。
3. 公开比对基（不公开值），保留基相同的比特 → sifted key。
4. 抽样估计误码率（QBER），过高说明有窃听；再做纠错与隐私放大。

Z 基：`|0>`、`|1>`；X 基：`|+>`、`|->`。

CTF 里几乎不会给完整协议，而是**故意省掉某一环**。三种高频漏法：

| 漏掉的环节 | 结果 | 利用方式 |
|---|---|---|
| 没做隐私放大 | Eve 的部分信息留在密钥里 | 直接用泄漏比特当 flag |
| 没做基比对（sifting） | 服务器把全部基都发回来 | 全部用同一基发送，使 key 恒为 1 |
| 没有诱骗态（decoy） | 多光子脉冲可被 PNS 攻击 | 用模拟量筛出多光子脉冲的比特 |

Google CTF 2019 Quals "Quantum Key Distribution" 属于第二种：服务器收 512 组 qubit 与基，返回 `basis` 与 `announcement`，而 flag 是 announcement 与「基相同位置的前 128 比特」异或。既然密钥由自己选基决定，全部用 `+`/Z 基发送即可让 key 全为 1，flag 直接等于 announcement 取反。

DEF CON Quantum CTF 2025 的 "The Shapiro Incident" 属于第三种：`charge_histogram.npy` 给每个脉冲的模拟电荷，`charge > 0.9` 的脉冲是双光子，攻击者保留一个光子等基公布后再测，于是这一部分比特无需引入扰动即可获知：

```python
mask = (charge > 0.9) & (df["bA"] == df["bB"])
bits = df.loc[mask, "vA"].to_numpy()[: len(mask) // 8 * 8]
print(np.packbits(bits, bitorder="big").tobytes())
```

注意 `bitorder="big"`：flag 的 ASCII 从最高位开始写，用默认小端会得到乱序字节。

### 简化 Shor

完整 Shor 需要量子傅里叶变换做周期查找，CTF 里通常把「周期 $r$」直接给你，剩下的经典部分才是要做的：

1. 已知 $N$ 与 $a$（$a$ 与 $N$ 互素），且已知 $a^r \equiv 1 \pmod N$。
2. 若 $r$ 为奇数，或 $a^{r/2} \equiv -1 \pmod N$，换个 $a$。
3. 否则 $\gcd(a^{r/2}\pm 1, N)$ 给出一个非平凡因子。

```python
from math import gcd
def shor_classic(N, a, r):
    if r % 2: return None
    x = pow(a, r // 2, N)
    if x == 1 or x == N - 1: return None
    return gcd(x - 1, N), gcd(x + 1, N)
```

若题目只给测量得到的寄存器值（形如 `c`），用连分数恢复 $s/r$：

```python
from fractions import Fraction
Fraction(c, 2**n).limit_denominator(N).denominator   # 得到 r 的候选
```

判断候选对不对：$a^r \bmod N == 1$。不满足就换下一个收敛项。

### Grover 搜索

Grover 的迭代次数 $k \approx \frac{\pi}{4}\sqrt{N}$（$N=2^n$）。一次迭代 = oracle（翻转目标态相位）+ 扩散算子（关于均值翻转）。

```python
from qiskit import QuantumCircuit
def grover_oracle(qc, target, n):        # 目标态相位翻转
    for i, b in enumerate(reversed(bin(target)[2:].zfill(n))):
        if b == "0": qc.x(i)
    qc.h(n-1); qc.mcx(list(range(n-1)), n-1); qc.h(n-1)
    for i, b in enumerate(reversed(bin(target)[2:].zfill(n))):
        if b == "0": qc.x(i)
```

CTF 变体：oracle 里藏了加密校验（如「状态满足 `f(x)==c`」），此时不要手推，直接对全部 $2^n$ 个基态跑 `Statevector` 求幅度，找出被放大的那个：

```python
sv = Statevector(qc)                       # 已含 oracle + 扩散
p = sv.probabilities_dict()
print(max(p, key=p.get))                   # 最可能的测量结果
```

小规模（n ≤ 10）时穷举 `Operator(qc)` 的列向量比构造 oracle 更省时间。

### 纠缠与隐形传态

Bell 态 $|\Phi^+\rangle=(|00\rangle+|11\rangle)/\sqrt2$ 是最大纠缠态。隐形传态三步：

1. Alice 与 Bob 共享 Bell 对；Alice 对「待传态 + 自己那半」做 CNOT + H 并测量，得 2 比特经典信息。
2. 把 2 比特发给 Bob。
3. Bob 按信息施加 $X^{m_1}Z^{m_0}$，恢复原态。

CTF 常给一段电路问「Bob 最终得到什么态」，手算时记住：**测量结果决定修正门，但整体等价于恒等传输**——只要电路完整，Bob 的态必然等于 Alice 的初态，直接读 `Statevector` 的最后两三位即可。

### Bloch 球与态层析

单 qubit 态对应 Bloch 向量 $\vec r=(x,y,z)$，其中 $x=\langle X\rangle$、$y=\langle Y\rangle$、$z=\langle Z\rangle$。给概率表反推：

$$x = 2P(X{=}0)-1 = 1-2P(X{=}1),\quad z=2P(Z{=}0)-1$$

再转球坐标：

$$\theta=\arccos z,\qquad \phi=\operatorname{atan2}(y,x)\bmod 2\pi$$

DEF CON Quantum CTF 2025 的 "Navigation Log Extract" 就是这条路：每块给出 X/Y/Z 部分结果，求出 $(\theta,\phi)$ 后按「罗盘 32 向 = 5 bit、舵轮 8 向 = 3 bit」量化成一个字节：

```python
theta_idx = int(math.floor(theta / math.pi * 32))      # 0..31
phi_idx   = int(round(phi / (2*math.pi) * 8)) % 8      # 0..7
byte = (theta_idx << 3) | phi_idx
```

两处坑：概率只给了一侧时用 $2p-1$ 或 $1-2p$ 补全；测量带噪时先归一化向量再取角度，否则 `acos` 会因 $|z|>1$ 抛错。

### 量子纠错与模拟器差异

- 3-qubit 比特翻转码：$|0\rangle\to|000\rangle$、$|1\rangle\to|111\rangle$，多数表决纠一位错；相位翻转码把 H 换基。
- Shor 9-qubit 码 = 相位码套比特码，可纠任意单比特错。

模拟器 vs 真机：

| 维度 | Aer 模拟器 | 真机 |
|---|---|---|
| 噪声 | 默认无（可加载 noise model） | 必有，需 `transpile(optimization_level=3)` |
| 门集 | 任意门 | 需映射到 basis gates |
| 结果 | 概率精确 | shot 有限，需置信区间 |
| 幅度 | 可读复数 | 不可读，只能统计 |

CTF 基本都在模拟器上，出现「shots 很小导致答案不稳」时把 shots 提到 8192 或直接用 `Statevector` 求精确概率。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 物理/协议层（态矢量、BB84 安全性与 Shor/Grover 的数学）｜L2 库与 SDK 层（Qiskit 1.x/2.x、qiskit-aer 的具体 API 行为）｜L3 运行时与平台层（OpenQASM 解析器、numpy ABI、IBM Quantum 平台迁移）｜L4 题型层（.qasm 电路题、协议记录题还是模拟量物理层题）。L1 永不过期，L3 一次大版本升级就能让整份 writeup 跑不起来。
- **L1｜BB84 与"被省掉的环节"**：仍然成立。安全性来自测量不可克隆，1984 年原文之后没有变化，CTF 的三种高频漏法（无 sifting、无隐私放大、无诱骗态）仍是九成题目的突破口；正文 §BB84 里"全部用 Z 基发送使 key 恒为 1"的套路对任何自实现协议都成立。
- **L1｜简化 Shor 的经典后处理**：仍然成立。给周期 r 后求 `gcd(a^(r/2)±1, N)` 是纯数论，与量子硬件进度无关；真实 RSA-2048 的分解仍远超当前纠错规模，所以"周期直接给你、剩下的经典部分才是题"这种出法会长期存在。
- **L2｜Qiskit 1.0 移除 `execute()`**：已失效（针对老教程）。2024-02 的 1.0 起 `qiskit.execute` 与 `QuantumCircuit.qasm()` 一起删除，抄 2022 年 writeup 的 `execute(qc, backend, shots=...)` 直接 ImportError；改成 `backend.run(transpile(qc, backend), shots=...)`，导出 QASM 改走 `qiskit.qasm2.dumps()`。
- **L2｜Qiskit 2.0 与 primitives 签名**：窗口收窄。2025-04 的 2.0 继续清理 1.x 的弃用项并调整了部分 primitives 参数，`Statevector`、`AerSimulator`、`transpile` 主路径未变；跑任何 2023 年前的脚本前，先看 `qiskit.__version__` 再用 `qiskit.utils` 的迁移指南逐条对。
- **L2｜qiskit-aer 0.15+ 的入口**：条件可用。模拟器早已从 terra 拆到独立的 `qiskit_aer` 包，`Aer.get_backend("qasm_simulator")` 的老写法在 1.x 仍能跑但已不推荐；正文模板 B 用的 `AerSimulator().run(transpile(qc, sim), shots=8192)` 是 0.15（2024）之后稳定的入口。
- **L3｜OpenQASM 3.0 的加载**：窗口收窄。`QuantumCircuit.from_qasm_str` 只认 2.0，3.0 要靠独立的 qiskit-qasm3-import，它已不是 Qiskit 默认依赖、节奏也跟不上主版本；遇到 3.0 文件先把 `qubit/bit` 手改回 `qreg/creg` 更省时间。
- **L3｜IBM Quantum 平台迁移**：已失效（云端路径）。2024 年年中旧平台退役后 `IBMQ.load_account()` 与 hub/group/project 三段式实例不可用，换成 `QiskitRuntimeService`；CTF 全在本地 Aer 上跑，这条只影响想上真机复核的人，以 IBM 迁移公告为准。
- **L3｜numpy 2.x 与位序**：仍然成立。`np.packbits(..., bitorder="big")` 的默认值与 Qiskit counts "最右位是 q[0]"+仍是两套位序，numpy 2.0（2024-06）没改这个行为；但 numpy 2 与 Qiskit 1.0 之前的 ABI 不兼容，老环境混装会直接崩在 import。
- **L4｜题型迁移**：窗口收窄。纯 .qasm 电路题仍常见，但 2025 年 DEF CON Quantum CTF 出现更多"给模拟量（charge、timing）判光子数"的物理层题；正文里 §诱骗态与 PNS、直方图阈值那两段比 §Grover 更贴近新题。
- **验证**：`python3 -c "import qiskit;print(qiskit.__version__)"` 应在 1.0 以上，再跑 Bell 电路取 `Statevector` 概率应为 0.5/0.5、`from qiskit import execute` 应抛 ImportError；两条同时满足才说明环境与正文口径一致，不满足就按版本回退读迁移指南。

## 攻击链与解题流程

**Step 1：定性。** 是电路（`.qasm`/代码）、协议记录（CSV）、物理量（`.npy`）还是纯数学描述？四条路完全不同。

**Step 2：还原结构。** 电路题先 `qc.draw()` 数门、看作用位；协议题先统计基的分布与相同率；数值题先画直方图找双峰。

**Step 3：找"被省掉的环节"。** BB84 题 90% 的突破口在这里：没有 sifting、没有隐私放大、没有诱骗态、没有误码检查。

**Step 4：写最小复现。** 用 Qiskit 把题目电路抄一遍，`Statevector` 对照题目给的概率/结果，确认理解无偏差再动手解。

**Step 5：提取比特。** 位序统一后再 `packbits`；每 8 bit 检查是否可打印，flag 通常以 `flag{`/`CTF{` 开头，找不到就试 `bitorder="little"` 与整体反转。

**Step 6：验证。** 用另一条路径（手算/另一个模拟器/直接读电路）复现同一串比特；只有一条路径支持的结论要标注不确定。

---

## 常见变体与绕过

| 变体 | 现象 | 对策 |
|---|---|---|
| 电路混了噪声门 | 概率不是 0/0.5/1 | 取 shots=8192 或直接读态矢量 |
| `.qasm` 是 3.0 格式 | Qiskit 解析报错 | 手改成 `qreg/creg` 或升级 Qiskit |
| Grover 迭代次数错 | 目标幅度反而下降 | 用 $\lfloor\pi/4\sqrt N\rfloor$，或多跑几次取峰 |

---

## 工具与脚本模板

**模板 A：BB84 记录 → 密钥/flag**

```python
import numpy as np, pandas as pd, re
df = pd.read_csv("exchange.csv")          # 需含 bA,vA,bB,vB
same = df["bA"] == df["bB"]
key = df.loc[same, "vA"].to_numpy(np.uint8)
data = np.packbits(key[: len(key)//8*8], bitorder="big").tobytes()
print(data)
print(re.findall(rb"[A-Za-z0-9_]*\{[^}]+\}", data))
```

**模板 B：QASM 加载 + 精确概率 + 采样对照**

```python
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector
from qiskit_aer import AerSimulator

qc = QuantumCircuit.from_qasm_file("challenge.qasm")
sv = Statevector(qc)
print({k: round(abs(v)**2, 4) for k, v in sv.probabilities_dict().items() if abs(v)**2 > 1e-6})

sim = AerSimulator()
res = sim.run(transpile(qc, sim), shots=8192).result()
print(res.get_counts())
```

**模板 C：概率表 → Bloch 向量 → 字节**

```python
import math, re
from pathlib import Path

def exp_val(p0, p1):
    est = []
    if p0 is not None: est.append(2*p0 - 1)
    if p1 is not None: est.append(1 - 2*p1)
    return sum(est)/len(est)

out = []
for block in re.split(r"Block\s+\d+", Path("log.txt").read_text())[1:]:
    v = {(a, int(b)): float(p) for a, b, p in
         re.findall(r"([XYZ]):\s*([01])\s*->\s*([0-9.]+)", block)}
    x, y, z = (exp_val(v.get((a,0)), v.get((a,1))) for a in "XYZ")
    n = math.sqrt(x*x + y*y + z*z) or 1.0
    x, y, z = x/n, y/n, z/n
    theta = math.acos(max(-1.0, min(1.0, z)))
    phi = math.atan2(y, x) % (2*math.pi)
    out.append((int(theta/math.pi*32) << 3) | (int(round(phi/(2*math.pi)*8)) % 8))
print(bytes(out).decode(errors="replace"))
```

---

## 易错点与验证

- **位序**：Qiskit 的 `counts` 键里最右字符是 `q[0]`；手写 `packbits` 前先把位序钉死并打印前 8 位对照。
- **全局相位**：看到负号别急着改符号，先换成测量概率看是否可观测。
- **`Statevector` 与测量混用**：电路里已有 `measure` 时 `Statevector` 会报错或给出坍缩态，先去掉测量再取态。
- **`packbits` 默认 `bitorder="big"`**：这与 Qiskit 的 `counts` 位序不同，两个方向都要试。
- **阈值拍脑袋**：PNS/侧信道题的阈值必须从数据分布来，直方图谷底才是分界。
- **`acos` 域错误**：带噪概率算出的 $|z|$ 可能略大于 1，必须 `clip`。
- **Qiskit 版本 API**：`execute`、`qiskit.IBMQ` 在 1.x 已移除，抄到老教程会直接报错。

---

## 进阶方向

- 与 [crypto-rsa.md](crypto-rsa.md) 联动：Shor 只给周期时的经典后处理。
- 阅读 BB84 原文与诱骗态论文，理解 CTF 里"省掉的那一步"在真实协议中防的是什么。

---

## 参考来源

- [Qiskit 官方文档](https://docs.quantum.ibm.com/) — 访问于 2026-11-29
- [OpenQASM 规范（openqasm.com）](https://openqasm.com/) — 访问于 2026-11-29
- [IBM Learning: Bloch sphere 与密度矩阵](https://quantum.cloud.ibm.com/learning/courses/general-formulation-of-quantum-information/density-matrices/bloch-sphere) — 访问于 2026-11-29
- [Shor, Polynomial-Time Algorithms for Prime Factorization (arXiv:quant-ph/9508027)](https://arxiv.org/abs/quant-ph/9508027) — 访问于 2026-11-29
- [Grover, A fast quantum mechanical algorithm for database search (arXiv:quant-ph/9605043)](https://arxiv.org/abs/quant-ph/9605043) — 访问于 2026-11-29
- [Google CTF 2019 Quals: Quantum Key Distribution writeup](https://ctftime.org/writeup/18212) — 访问于 2026-11-29
- [CharonV: DEF CON Quantum CTF 2025 Challenge Walkthroughs](https://charonv.net/Quantum-CTF-2025/) — 访问于 2026-11-29
- [Lo, Ma, Chen: Decoy State Quantum Key Distribution (arXiv:quant-ph/0411004)](https://arxiv.org/abs/quant-ph/0411004) — 访问于 2026-11-29