---
title: "CTF Misc - 控制系统仿真题（PID/状态空间）"
categories: ["misc"]
topics:
  - "传递函数与状态空间互换"
  - "连续系统离散化（Euler/ZOH/Tustin）"
  - "能控性与输入序列求解"
  - "PID 离散实现与抗积分饱和"
  - "稳定性判据与数值容差"
signals:
  - "题目给出 A/B/C/D 四个矩阵或 .mat/.npz 附件"
  - "题干出现 ẋ = Ax + Bu 或 tf2ss / ss2tf 字样"
  - "要求给定目标输出反求输入序列 u[k]"
  - "代码里出现 cont2discrete / lsim / expm"
  - "出现 Kp / Ki / Kd 参数或 PID 控制器"
  - "出现 controllability / 能控 / rank 等词"
  - "题目给定采样周期 dt 与超时限制"
load_when: "题目给出状态方程、传递函数、PID 参数或要求反解输入序列时加载"
---

# CTF Misc - 控制系统仿真题（PID/状态空间）

> **适用版本**：Python 3.9+；SciPy 1.7+（`scipy.signal`、`scipy.linalg.expm`）；python-control 0.9–0.10；MATLAB/Octave 的 `c2d` 行为差异点在 `method` 默认值
> **最后更新**：2026-12-13
> **覆盖**：tf/ss 互换、离散化三种方法、可达性与输入反解、PID 离散化与抗饱和、稳定性判据、数值容差对齐
> **参考**：SciPy `scipy.signal` 文档、python-control 文档、Wikipedia（State-space representation / Controllability / PID controller）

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

1. 附件是 `.mat` / `.npz` / `.npy`，且里面是 4 个二维数组，说明几乎必然是 `A/B/C/D` 状态空间模型。
2. 题干出现 `ẋ = Ax + Bu, y = Cx + Du`，说明是连续时间状态方程，先确认是否需要离散化。
3. 出现 `G(s) = 1/(s^2+2s+1)` 这类有理分式，说明是传递函数，需先 `tf2ss` 再谈输入反解。
4. 出现 `dt = 0.1`、`T = 0.01`、`N = 200` 三个数，说明题目已经给了离散化步长与步数，照着用即可，别自创。
5. 出现 `Kp/Ki/Kd` 或 `PID`，说明是参数整定或控制器复现题，重点在离散化后的差分方程形式。
6. 出现 `rank`、`能控`、`能观`，说明在考线性系统理论，答案往往是"是否满秩"而不是数值。
7. 出现 `u[k] ∈ {-1, 0, 1}` 或"控制量有界"，说明是约束优化/搜索题，不是纯线性代数。
8. 出现"提交的输入序列代入后 y[N] 与目标误差 < 1e-6"，说明这是精确数值题，容差与离散化方式必须与出题人一致。
9. 出现 `.py` 校验脚本里 `np.allclose(..., atol=1e-8)`，说明浮点误差必须压到 1e-8 以下，float32 会直接失败。
10. 出现"deadline 3 秒"且状态维度大于 50，说明不能用搜索，必须走解析解或最小二乘。

### 决策

- 有 `A/B/C/D` 且要求 `u` → 直接构造可控性矩阵与卷积矩阵，一次线性求解，不要迭代试错。
- 只给传递函数 → 先 `tf2ss` 转状态空间；若阶数 >10，用 `scipy.signal.tf2ss` 并检查条件数。
- 题目说"按 ZOH 离散" → 必须用 `cont2discrete(method='zoh')`，用 Euler 会差 `O(dt)`。
- 题目没说离散化方式 → 先跑 Euler 与 ZOH 两版，用题目给的中间状态样本判定哪版匹配。
- 目标是最小能量 → 用伪逆/最小范数解 `lstsq`，不要用方阵求解。
- 输入有界 → 转成 QP/搜索；维度小直接枚举，维度大用 `scipy.optimize.minimize` + 约束。
- 结果差一点点 → 先查 `float32/float64` 与矩阵条件数，再查索引偏移（k 从 0 还是 1）。

### 补测清单（按序执行，命中即止）

1. `python -c "import scipy; print(scipy.__version__)"` 确认环境，版本差异会影响 `cont2discrete` 默认行为。
2. 打印 `A` 的特征值与 `cond(可控性矩阵)`，判断是否病态。
3. 用 `scipy.signal.cont2discrete` 生成 `Ad/Bd`，与题目给的（若有）逐元素比对。
4. 构造卷积矩阵 `S_u`，用 `np.linalg.solve` 解一次，看残差。
5. 把解代回 `lsim`/手写循环，与目标轨迹比对最大绝对误差。
6. 若误差 > 容差，二分排查：离散化方式 → 索引偏移 → 精度类型。

## 核心知识点

### 1. 模型表示与互换

- 传递函数 `G(s) = C(sI-A)^{-1}B + D`，`ss2tf` 与 `tf2ss` 是同一对象的两种写法，阶数不变。
- `scipy.signal.tf2ss(num, den)` 返回 `(A, B, C, D)`，注意 `num/den` 需按降幂系数给全，缺项补 0。
- `scipy.signal.ss2tf(A,B,C,D, input=i)` 一次只能对一个输入通道做变换。
- `zpk`（零极点增益）形式在数值上更稳，`tf2zpk` 后再 `zpk2ss` 可避免高次多项式系数病态。
- 状态空间不唯一：任意可逆 `T` 给出 `(TAT⁻¹, TB, CT⁻¹, D)` 描述同一系统，所以"矩阵不同但行为相同"是正常的。
- `D ≠ 0` 表示直通项，输入会立刻影响输出，反解时 `y[0]` 就含 `u[0]`。
- 维度约定：`A: n×n`、`B: n×m`、`C: p×n`、`D: p×m`，搞错转置是最常见的 shape 错误。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 给矩阵 | 附件是 4 个数组 | 直接 `ss`，跳过 tf |
| 给多项式 | 分母系数降幂 | `tf2ss`，缺项补 0 |
| 高阶病态 | `cond(tf2ss(...))` 很大 | 走 `zpk` 中转 |
| 直通项 | `D` 非零 | 反解时把 `D·u[0]` 计入 |

### 2. 离散化：Euler / ZOH / Tustin

- 前向 Euler：`Ad = I + A·dt`、`Bd = B·dt`，一阶精度，`dt` 大时可能不稳定。
- 后向 Euler：`Ad = (I - A·dt)⁻¹`、`Bd = (I - A·dt)⁻¹·B·dt`，无条件稳定但精度仍是一阶。
- 零阶保持（ZOH）：`Ad = e^{A·dt}`、`Bd = ∫₀^{dt} e^{Aτ}dτ·B`，与"输入在一周期内恒定"的物理假设一致，是仿真题默认。
- Tustin（双线性）：`s ≈ 2(z-1)/(dt(z+1))`，保稳定性映射，频域畸变但无混叠，控制题常用。
- `scipy.signal.cont2discrete((A,B,C,D), dt, method='zoh')` 返回 `(Ad, Bd, Cd, Dd, dt)` 五元组，别只解包四个。
- ZOH 的 `Bd` 用 `expm` 的增广矩阵法计算：`expm([[A, B],[0, 0]]·dt)` 的右上块即 `Bd`。
- 三种方法在 `dt→0` 时一致，`dt=0.1` 时差异可达百分级，足以让校验失败。

```python
import numpy as np
from scipy.linalg import expm
from scipy.signal import cont2discrete

A = np.array([[0., 1.], [-2., -3.]])
B = np.array([[0.], [1.]])

Ad_z, Bd_z, _, _, _ = cont2discrete((A, B, np.eye(2), np.zeros((2,1))), 0.1, method="zoh")
Ad_e = np.eye(2) + A * 0.1                 # 前向 Euler
M = expm(np.block([[A, B], [np.zeros((1,3))]]) * 0.1)
Ad_x, Bd_x = M[:2, :2], M[:2, 2:]          # 增广矩阵法
print(np.allclose(Ad_z, Ad_x), np.allclose(Bd_z, Bd_x))
```

### 3. 可达性与输入序列求解

- 离散系统 `x[k+1] = Ad·x[k] + Bd·u[k]`，展开得 `x[N] = Ad^N·x[0] + Σ Ad^{N-1-i}·Bd·u[i]`。
- 定义可控性矩阵 `Ctrb = [Bd, Ad·Bd, ..., Ad^{n-1}·Bd]`，`rank(Ctrb) = n` 才"完全能控"。
- 反解输入：把上式写成 `Y = S_u·U + S_x·x0`，`S_u` 是 `(p·N) × (m·N)` 的分块下三角（Toeplitz）矩阵，元素为 `C·Ad^{k-i-1}·Bd`。
- 方阵情形直接 `np.linalg.solve(S_u, Y - S_x@x0)`；超定/欠定用 `np.linalg.lstsq` 取最小范数解。
- 最小能量解用伪逆 `pinv(S_u)`，等价于 `lstsq`，但显式 `pinv` 便于观察奇异值。
- 病态时先做缩放（把 `S_u` 按列归一化），再求解，最后把解缩放回去。
- 若 `rank(S_u) < 行数`，说明目标不可达，需要放宽步数 `N` 或改目标。
- 有界输入是 QP 问题：`min ||S_u U - b||² s.t. -1 ≤ U ≤ 1`，用 `scipy.optimize.lsq_linear` 直接支持 bounds。

```python
import numpy as np

def build_Su(Ad, Bd, C, N):
    n, m = Bd.shape
    p = C.shape[0]
    Su = np.zeros((p * N, m * N))
    for k in range(N):
        for i in range(k + 1):
            Su[k*p:(k+1)*p, i*m:(i+1)*m] = C @ np.linalg.matrix_power(Ad, k - i) @ Bd
    return Su

def solve_inputs(Ad, Bd, C, x0, y_target, N):
    Su = build_Su(Ad, Bd, C, N)
    free = np.array([C @ np.linalg.matrix_power(Ad, k) @ x0 for k in range(N)]).reshape(-1)
    U, *_ = np.linalg.lstsq(Su, np.asarray(y_target).reshape(-1) - free, rcond=None)
    return U.reshape(N, -1)
```

### 4. PID 离散实现与抗饱和

- 位置式：`u[k] = Kp·e[k] + Ki·dt·Σe + (Kd/dt)·(e[k]-e[k-1])`，积分项累加，易饱和。
- 增量式：`Δu[k] = Kp(e[k]-e[k-1]) + Ki·dt·e[k] + (Kd/dt)(e[k]-2e[k-1]+e[k-2])`，天然抗饱和，适合限幅执行器。
- 微分项对噪声敏感，实际用一阶滤波：`D[k] = (Kd/(Kd+N·dt))·(D[k-1] + N·(e[k]-e[k-1]))`，`N` 常取 5–20。
- 积分饱和（windup）：输出被限幅时停止积分累加（conditional integration）或反算（back-calculation）。
- 采样周期与 PID 参数耦合：同一组 `Kp/Ki/Kd` 在 `dt` 变化后必须重新整定，否则行为完全不同。
- Ziegler-Nichols 临界比例法：增大 `Kp` 到等幅振荡，记 `Ku` 与 `Tu`，PID 取 `0.6Ku / 1.2Ku/Tu / 0.075Ku·Tu`。
- 仿真题里"给定 Kp/Ki/Kd 求输出"更常见，重点是差分方程与积分初值，而不是整定。

### 5. 稳定性判据

- 连续系统：全部极点实部 < 0；离散系统：全部极点模 < 1（单位圆内）。
- `np.linalg.eigvals(Ad)` 直接给极点，`max(abs(...))` 即谱半径，是判断稳定最快的一行。
- Routh-Hurwitz 判据用于符号化分析（含参数 `K` 时求稳定域），需要构造 Routh 表。
- Jury 判据是离散版 Routh，用于 `z` 多项式；工程上更常用"极点模"直接数值验证。
- 奈奎斯特/伯德图适合判断闭环稳定裕度，CTF 里少用，但"给定开环求临界增益"会考。
- 数值陷阱：`eigvals` 对病态矩阵可能给出发散的错误极点，用 `scipy.linalg.eig` 并对结果做残差校验。
- `dt` 过大时 ZOH 离散化会把稳定系统变成不稳定（采样保持近似失效），这是"仿真题对不上"的常见根因。

### 6. 数值精度与容差

- 默认 `float64`；若附件是 `float32`（`.npy` 的 dtype），先 `astype(np.float64)` 再算，否则误差会被放大。
- 矩阵条件数 `cond(S_u)` 超过 1e10 时，直接求解的解不可信，用 `lstsq` + 正则化或提高精度（`mpmath`）。
- `np.allclose` 默认 `rtol=1e-5`，题目要求 `1e-8` 时必须显式传参。
- 索引偏移：Python 从 0 开始，控制教材常从 1 开始，"第 k 步"要确认是 `x[k]` 还是 `x[k+1]`。
- 时间步对齐：`y[k] = C·x[k] + D·u[k]`，`x[0]` 是初始状态，第一步输出用的是 `u[0]`。
- 大量累加（积分项）用 `math.fsum` 或 Kahan 求和，普通 `+=` 在 1e6 步后会漂移。
- 若题目用固定随机种子生成噪声，噪声必须原样复现，不能用"统计等价"替代。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（状态空间、ZOH/Tustin 离散化、能控性与可达性这些数学）｜L2 实现/库层（SciPy 的 `cont2discrete`/`lstsq`/`lsq_linear`、python-control 的 `c2d`、MATLAB 的 `c2d`）｜L3 工具/环境层（NumPy/SciPy 版本、浮点精度、比赛时限）｜L4 题型/出题层（纯数值反解、带输入约束的优化、还是 PID 复现）。
- **L1｜状态空间与 tf/ss 互换**：仍然成立。`G(s)=C(sI−A)⁻¹B+D` 与 `tf2ss`/`ss2tf` 的等价关系是线性系统理论，任何版本都成立；真正会变的是数值：在 MATLAB R2024a（2024-03）与 SciPy 1.13 上，高阶多项式系数在 double 下条件数极差，`tf2ss` 之后 `cond(Ctrb)` 常到 1e12 以上，改用 `tf2zpk` 中转能救。
- **L1｜三种离散化方法**：仍然成立。前向/后向 Euler 与 ZOH、Tustin 的公式没变，`Ad=e^{A·dt}`、`Bd=∫e^{Aτ}dτ·B` 仍是仿真题默认，2023 年后的题也没有改动；判据是题目给的中间状态样本能否与某一版逐点对上，`dt=0.1` 时 Euler 与 ZOH 的差异可达百分级，选错必挂。
- **L2｜scipy.signal.cont2discrete**：条件可用。它返回五元组 `(Ad,Bd,Cd,Dd,dt)`，`method='zoh'` 仍是默认，接口从 SciPy 1.7 到 1.13（2024）没变；坑在只解包四个变量会静默截断，以及 `dt` 传 `True`/`None` 的语义差异，脚本里一律显式写 method 与 dt。
- **L2｜NumPy 2.0 的破坏性变更**：已失效。NumPy 1.24（2022-12）移除了 `np.float`/`np.int` 别名，2.0（2024-06）又移除了 `np.float_`/`np.alltrue`，照抄 2019 年前后教程的仿真脚本第一步就 AttributeError；改成 `np.float64`/`np.all` 即可，别在这上面浪费时间。
- **L2｜有界输入的求解路线**：窗口收窄。输入有界时本质是 QP，`lsq_linear` 直接支持 bounds；`linprog` 的 `simplex` 与 `interior-point` 方法从 SciPy 1.11（2023-06）起标为弃用、默认走 highs，照抄旧教程会拿 DeprecationWarning，显式用 `lsq_linear` 或 `method='highs'`。
- **L2｜病态矩阵的解法选择**：条件可用。方阵 `np.linalg.solve`、超定 `lstsq` 的分工不变，NumPy 2.0（2024-06）下 `rcond=None` 仍要显式写以避开不同 NumPy 版本对秩判定的差异；`S_u` 病态时先按列归一化再解、解完缩放回去，直接 `pinv` 会把 1e-12 的奇异值放大成噪声。
- **L3｜浮点精度与容差**：条件可用。校验脚本常用 `np.allclose(..., atol=1e-8)`，float32 累加 200 步后误差轻松到 1e-5，直接失败；整条链路在 Python 3.12（2023-10）下统一 float64，并注意 `np.allclose` 默认 `rtol=1e-5`，题目只给 atol 时绝对与相对判据会打架，代回后按题给的 atol 单独比。
- **L3｜MATLAB 与 Octave 的 c2d 默认值**：条件可用。MATLAB R2024a（2024-03）里 `c2d(sys,Ts)` 默认仍是 `'zoh'`，与 SciPy 一致；Octave 的 control 包同名函数默认也是 zoh，但对 `Ts` 的推断更松，容易把已离散的系统再离散一次，先 `sys.Ts` 确认。
- **L4｜题型迁移**：窗口收窄。2023 年后的题更多给"带输入约束加时限"的反解（本质 QP），纯方阵 `np.linalg.solve` 的题变少；看到 `u[k] ∈ {-1,0,1}` 或 3 秒 deadline 就转 `lsq_linear`/枚举，别在解析解上死磕。
- **L4｜PID 离散实现**：仍然成立。位置式与增量式的差分公式没变，增量式天然抗饱和仍是限幅执行器的首选，2024 年后的题也没改公式；坑在工业界用 `Kp/Ti/Td` 而题面用 `Kp/Ki/Kd`，`Ki=Kp/Ti`、`Kd=Kp·Td` 换算错会让整条曲线对不上。
- **验证**：`python -c "import numpy,scipy;print(numpy.__version__,scipy.__version__)"` 先确认不会踩 2.0 之前的别名坑，再用增广矩阵 `expm` 与 `cont2discrete(method='zoh')` 对同一 `(A,B)` 各算一遍，两者 allclose 才说明离散化路径一致；最后把解代回 `lsim` 与题给轨迹比最大绝对误差，是否小于题目 atol 就是唯一判据。

## 攻击链与解题流程

### Step 1

**目的**：把题目资料还原成一个明确的模型对象（A/B/C/D 或 num/den），并确定维度与直通项。

**命令**：
```bash
file challenge/*; python3 -c "
import numpy as np, scipy.io as sio
d = sio.loadmat('model.mat')
print({k: v.shape for k, v in d.items() if not k.startswith('__')})
"
python3 -c "
import numpy as np
z = np.load('model.npz')
print({k: (z[k].shape, z[k].dtype) for k in z.files})
"
```

**失败分支**：若附件不是标准格式（自定义二进制/文本矩阵），先 `xxd | head` 判断是 ASCII 还是 float32 裸流，再按 `n, m` 手工 `fromfile` 重塑；若维度对不上，检查是否转置存储。

### Step 2

**目的**：确定离散化方式与步长。这一步错了，后面所有线性代数都白算。

**命令**：
```bash
python3 - <<'PY'
import numpy as np
from scipy.signal import cont2discrete
from scipy.linalg import expm
A = np.load("A.npy"); B = np.load("B.npy"); dt = 0.1
Ad_z, Bd_z, *_ = cont2discrete((A, B, np.eye(A.shape[0]), np.zeros((A.shape[0],1))), dt, "zoh")
Ad_e, Bd_e = np.eye(A.shape[0]) + A*dt, B*dt
print("zoh pole radius", max(abs(np.linalg.eigvals(Ad_z))))
print("euler pole radius", max(abs(np.linalg.eigvals(Ad_e))))
PY
```

**失败分支**：若两版极点半径都 >1 而题目称系统稳定，说明 `dt` 抄错或 `A` 被转置；若有题目给的中间状态样本，直接对两版各算一步，选误差小的那版，不要继续猜。

### Step 3

**目的**：构造 `S_u` 并求输入序列，先求"最小范数解"跑通，再考虑约束。

**命令**：
```bash
python3 - <<'PY'
import numpy as np
Ad, Bd, C, x0, ytar, N = (np.load(f) for f in ["Ad.npy","Bd.npy","C.npy","x0.npy","ytar.npy","N.npy"])
def Su_build(Ad, Bd, C, N):
    n, m = Bd.shape; p = C.shape[0]
    S = np.zeros((p*N, m*N))
    for k in range(N):
        for i in range(k+1):
            S[k*p:(k+1)*p, i*m:(i+1)*m] = C @ np.linalg.matrix_power(Ad, k-i) @ Bd
    return S
S = Su_build(Ad, Bd, C, N)
free = np.concatenate([C @ np.linalg.matrix_power(Ad, k) @ x0 for k in range(N)])
U = np.linalg.lstsq(S, ytar.ravel() - free, rcond=None)[0]
print("residual", np.linalg.norm(S@U - (ytar.ravel()-free)), "cond", np.linalg.cond(S))
np.save("U.npy", U)
PY
```

**失败分支**：若 `cond` 过大导致残差高，先按列缩放再解；若维度不匹配，检查 `ytar` 是否被压平错位；若残差为 0 但代入仿真对不上，问题在 Step 4 的索引/直通项。

### Step 4

**目的**：把解代回仿真，验证轨迹与目标一致，并排查索引偏移与直通项。

**命令**：
```bash
python3 - <<'PY'
import numpy as np
Ad, Bd, C, D, x0, U = (np.load(f) for f in ["Ad.npy","Bd.npy","C.npy","D.npy","x0.npy","U.npy"])
x, ys = x0.copy(), []
for k in range(len(U)):
    ys.append((C @ x + D @ U[k]).ravel())
    x = Ad @ x + Bd @ U[k]
ys = np.array(ys)
print("max err", np.max(np.abs(ys - np.load("ytar.npy"))))
print("first 3 rows", ys[:3])
PY
```

**失败分支**：若误差恰好是常数偏移，检查 `D≠0` 时 `y[0]` 是否漏了 `D·u[0]`；若误差随时间线性增长，检查积分/累加是否用了 `x[k+1]` 而非 `x[k]`；若只有最后几步偏大，检查 `S_u` 的最后一块是否少了一阶。

### Step 5

**目的**：满足题目的额外约束（有界、量化、最少步数）并提交，最后做一次独立复算。

**命令**：
```bash
python3 - <<'PY'
import numpy as np
from scipy.optimize import lsq_linear
S, b = np.load("S.npy"), np.load("b.npy")
r = lsq_linear(S, b, bounds=(-1.0, 1.0), method="trf")
print("ok", r.success, "cost", r.cost, "maxabs", np.max(np.abs(r.x)))
np.save("U_bounded.npy", r.x)
PY
# 提交前独立复算一次（不同实现路径）
python3 -c "import numpy as np; print(np.allclose(np.load('check.npy'), np.load('ytar.npy'), atol=1e-9))"
```

**失败分支**：若 `lsq_linear` 无可行解，放宽为软约束（加正则项）；若约束下无法达标，说明目标不可达，需向题目要更多步数或改用搜索；若提交被判错但本地复算一致，检查量化/取整与提交格式（小数点位数、JSON 浮点）。

## 常见变体与绕过

- **前向 Euler 而非 ZOH**：出题人用最简单的一阶近似；判据是 `Ad ≈ I + A·dt` 逐元素成立，且 `dt` 很小时差异不显著。
- **后向 Euler**：`Ad = (I - A·dt)⁻¹`；判据是 `Ad·(I - A·dt) ≈ I`，可用于反推。
- **Tustin 双线性**：`Ad = (I - A·dt/2)⁻¹(I + A·dt/2)`；判据是 `Ad` 的特征值映射关系与 ZOH 不同但稳定域一致。
- **采样率与题目不一致**：题目 `dt=0.01` 而你用 0.1；判据是误差随 `dt` 成比例放大，且轨迹形状相似。
- **直通项 D≠0**：输入立刻影响输出；判据是第一步输出就对 `u[0]` 敏感，`S_u` 的第一块为 `D` 而非 0。
- **初始状态非零**：`x0` 参与 `S_x`；判据是"零输入时输出不为零"，忽略它会得到整体偏移解。
- **输入饱和/量化**：`u ∈ {-1,0,1}` 或保留两位小数；判据是目标不可达但放宽约束后可达，用 QP 或枚举。
- **轨迹跟踪而非终值**：目标是一整条 `y[0..N]`；判据是 `ytar` 是长度 `N` 的向量而非标量，`S_u` 要全块而非只取末块。
- **最小能量解**：题目要求 `Σu²` 最小；判据是提示里出现 energy/minimum norm，必须用 `pinv` 而非任意可行解。
- **多输入耦合**：`m>1`；判据是 `B` 有多列，`S_u` 的块宽为 `m`，单输入解法会得到错误维度。
- **非线性项**：`ẋ = Ax + Bu + f(x)`；判据是校验脚本里有 `sin/exp/平方` 项，线性反解只能做初值，需迭代。
- **时延系统**：`y[k] = C·x[k-d]`；判据是输出对输入的响应滞后固定步数，需在 `S_u` 里整体下移 `d` 行。

## 工具与脚本模板

1. `numpy.linalg.matrix_power` / `expm` — 构造 `Ad^k` 与 `e^{A·dt}`，后者用 `scipy.linalg.expm`。
2. `scipy.signal.cont2discrete` — 连续转离散，`method` 可选 `zoh/forward_diff/backward_diff/bilinear`。
3. `scipy.signal.tf2ss` / `ss2tf` / `tf2zpk` — 三种表示互换，高阶时优先走 zpk。
4. `scipy.signal.lsim` — 连续/离散系统的时域仿真，`T` 与 `X0` 参数要显式给。
5. `scipy.optimize.lsq_linear` — 带 bounds 的最小二乘，直接解有界输入问题。
6. `scipy.linalg.solve_continuous_are` — 解 Riccati 方程，LQR 增益 `K = R⁻¹BᵀP`。
7. `python-control`（`import control`）— `control.c2d`、`control.forced_response`，语义比 SciPy 更贴近教材。
8. `sympy` — 符号化推导传递函数与 Routh 表，适合含参数 `K` 的稳定域求解。
9. `octave --no-gui -q` — 无 MATLAB 时验证 `c2d`/`ss` 行为，注意 `c2d` 默认 method 是 `'zoh'`。
10. `mpmath` — 高精度矩阵运算，条件数极差时替代 `float64`。
11. `matplotlib` — 画 `y` 与 `y_target` 叠图，肉眼定位"前几步对、后面漂"的索引问题。

```python
#!/usr/bin/env python3
# 依赖: numpy scipy  ——  无控制工具箱的最小反解骨架
import numpy as np
from scipy.signal import cont2discrete

def discretize(A, B, C, D, dt, method="zoh"):
    Ad, Bd, Cd, Dd, _ = cont2discrete((A, B, C, D), dt, method=method)
    return np.asarray(Ad), np.asarray(Bd), np.asarray(Cd), np.asarray(Dd)

def convolution_matrix(Ad, Bd, C, D, N):
    n, m = Bd.shape
    p = C.shape[0]
    S = np.zeros((p * N, m * N))
    for k in range(N):
        for i in range(k + 1):
            blk = C @ np.linalg.matrix_power(Ad, k - i) @ Bd
            if k == i:
                blk = blk + D
            S[k*p:(k+1)*p, i*m:(i+1)*m] = blk
    return S

def free_response(Ad, C, x0, N):
    return np.concatenate([(C @ np.linalg.matrix_power(Ad, k) @ x0).ravel() for k in range(N)])

if __name__ == "__main__":
    A = np.array([[0., 1.], [-2., -3.]])
    B = np.array([[0.], [1.]])
    C = np.array([[1., 0.]])
    D = np.zeros((1, 1))
    Ad, Bd, Cd, Dd = discretize(A, B, C, D, dt=0.05)
    N = 50
    S = convolution_matrix(Ad, Bd, Cd, Dd, N)
    x0 = np.zeros(2)
    ytar = np.ones(N)
    U, *_ = np.linalg.lstsq(S, ytar - free_response(Ad, Cd, x0, N), rcond=None)
    print("cond=%.3e  residual=%.3e" % (np.linalg.cond(S), np.linalg.norm(S @ U - ytar)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 残差为 0 但仿真对不上 | `D` 直通项未计入第一块 | 第一块改成 `C·B·? + D`，见模板 |
| 误差随时间线性增长 | `x[k]` 与 `x[k+1]` 索引错位 | 明确"第一步用 u[0]"，统一循环顺序 |
| 解出巨大数值 | 系统病态/不可控 | 先看 `rank(Ctrb)` 与 `cond`，再决定是否正则化 |
| 结果整体偏移常数 | 忽略 `x0` 的自由响应 | 减去 `S_x·x0` 后再解 |
| ZOH 与出题人对不上 | 出题人用 Euler | 用中间状态样本反选离散化方法 |
| `cont2discrete` 解包报错 | 返回五元组只解了四个 | 加 `_` 吸收 `dt` |
| float32 附件误差过大 | dtype 未提升 | `astype(np.float64)` 后再运算 |
| 有界约束下无解 | 目标不可达 | 放宽步数/转软约束，并报告不可行 |

### 验证

- 验证：`np.allclose(Ad_zoh, Ad_expm, atol=1e-12)` 成立，才算 ZOH 实现正确。
- 验证：`rank(Ctrb) == n` 且 `cond(Ctrb) < 1e10`，才算"能控且数值可用"。
- 验证：解代回后 `max|y - y_target| < 题目容差`（通常 1e-6），才算反解成功。
- 验证：用另一条实现路径（`lsim` 或手写循环）复算得到同样轨迹，才算排除单点 bug。
- 验证：提交格式的数值精度（小数位数/字符串化）与原解一致，才算通过校验脚本。

## 进阶方向

1. 对比三种离散化在同一 `dt` 下对临界稳定系统的影响，测量"哪种方法先发散"。
2. 构造一个能控但 `cond(S_u) > 1e12` 的系统，实测 `lstsq` 与 `pinv` 的解差异与残差。
3. 把有界输入问题从 `lsq_linear` 换成自写 QP，验证两者在边界点上的解是否一致。
4. 研究 LQR 权重 `Q/R` 对输入序列能量与超调的影响，画出帕累托前沿。
5. 用 `mpmath` 把同一问题算到 50 位精度，量化 `float64` 在病态系统上的有效位数损失。
6. 复现"采样率与 PID 参数耦合"：固定 `Kp/Ki/Kd`，扫 `dt`，找系统由稳定转为振荡的临界步长。
7. 对带时延的系统，验证 `S_u` 下移行数 `d` 与直接仿真的一致性，找出 d 的估计误差界。

## 参考来源

1. [SciPy 文档 - scipy.signal（cont2discrete / lsim / tf2ss）](https://docs.scipy.org/doc/scipy/reference/signal.html)（访问于 2026-12-13）
2. [python-control 文档](https://python-control.readthedocs.io/)（访问于 2026-12-13）
3. [Wikipedia - State-space representation](https://en.wikipedia.org/wiki/State-space_representation)（访问于 2026-12-13）
4. [Wikipedia - Controllability](https://en.wikipedia.org/wiki/Controllability)（访问于 2026-12-13）
5. [Wikipedia - PID controller](https://en.wikipedia.org/wiki/PID_controller)（访问于 2026-12-13）
6. [Wikipedia - Discretization](https://en.wikipedia.org/wiki/Discretization)（访问于 2026-12-13）
7. [MathWorks 文档 - c2d（连续转离散）](https://www.mathworks.com/help/control/ref/c2d.html)（访问于 2026-12-13）
8. [SciPy 文档 - scipy.optimize.lsq_linear](https://docs.scipy.org/doc/scipy/reference/generated/scipy.optimize.lsq_linear.html)（访问于 2026-12-13）
