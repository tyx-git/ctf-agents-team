---
title: CTF Crypto - 图像混沌加密：置乱-扩散结构与密钥恢复
categories:
  - crypto
topics:
  - 混沌图像加密
  - Arnold cat map
  - logistic/tent/Hénon 映射
  - 置乱-扩散结构
  - 已知明文与选择明文攻击
  - 像素置换恢复
  - NPCR/UACI 指标
signals:
  - encrypt.py 与图片附件同时出现
  - cat_map / arnold / T^k 迭代
  - logistic / tent / henon
  - permutation / shuffle / argsort
  - mu / x0 / 迭代次数
  - NPCR / UACI
load_when: 题目给出 PNG/BMP 图像加自写加密脚本，脚本含像素置乱、混沌序列生成或逐像素扩散，需要从明密文对恢复置换、密钥流或映射参数。
---

# CTF Crypto - 图像混沌加密：置乱-扩散结构与密钥恢复

> **适用版本**: Python 3.8+, NumPy 1.24+, Pillow 10.x+；SageMath 片段标注"需实测"
> **最后更新**: 2026-11-29
> **覆盖**: Fridrich 置乱-扩散范式、Arnold cat map/Hénon/logistic/tent、纯置换判定与恢复、密钥流差分、参数与初值恢复、NPCR/UACI、位平面与块置乱变体
> **参考**: Li 等对 logistic 图像加密的密码分析、CTF Wiki 图片分析/PNG、Pillow 与 NumPy 官方文档

目录
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**第一信号**
- 附件同时含 `enc.png` 与 `encrypt.py`，脚本 `from PIL import Image`、`import cv2`，且出现 `np.array(img)`。
- 代码出现 `cat_map`、`arnold`、`logistic`、`tent`、`henon`、`perm`、`shuffle`、`argsort`、`reshape`。
- 浮点参数 `mu=3.99`、`x0=0.5`、`a=1.4, b=0.3`，迭代次数与 `H*W` 相关。
- 题目给出明文图 + 密文图两张 PNG，尺寸、通道完全一致；密文仍能辨认轮廓或直方图异常平坦。

**5 分钟检查清单**
```python
import numpy as np
from PIL import Image
P = np.array(Image.open('plain.png').convert('RGB')).astype(np.int64)
C = np.array(Image.open('enc.png').convert('RGB')).astype(np.int64)
for ch in range(3):
    hp = np.bincount(P[..., ch].ravel(), minlength=256)
    hc = np.bincount(C[..., ch].ravel(), minlength=256)
    print(ch, np.array_equal(hp, hc), len(np.unique(C[..., ch])))
```
```bash
grep -nE "mu|x0|arnold|logistic|shuffle|argsort|seed|round" encrypt.py
python -c "from PIL import Image; im=Image.open('enc.png'); print(im.mode, im.size)"
```

**现象与推断**

| 观察 | 推断 | 下一步 |
| --- | --- | --- |
| 明/密文直方图逐通道完全相同 | 纯像素置换，无值扩散 | 直接恢复双射映射 |
| 直方图相同但尺寸/通道改变 | 通道拆分或位平面重排 | 先还原通道布局 |
| 直方图平坦、统计均匀 | 有扩散或加性密钥流 | 用已知明文差分出密钥流 |
| 全零图加密后仍全零 | 扩散是加法/异或型且无常数项 | 置换 + keystream 可分离 |
| 单点图密文只在一点非零 | 置换型，映射与像素值无关 | 位置映射可探针恢复 |
| 改 1 字节，密文只变其后连续像素 | 单向 CBC 式扩散 `c_i=f(p_i,c_{i-1})` | 逐字节逆推，可分段 |
| 两图异或后呈现结构 | 同一 keystream 复用 | 异或消密钥直接看图 |

## 核心知识点

### 1. 结构范式：置乱 + 扩散

Fridrich 范式把图像加密拆成两级：**置乱**对像素位置做双射 `P`（不改值，直方图与颜色多重集不变）；**扩散**把值与密钥流/邻居耦合，`c_i = (p_i + k_i + c_{i-1}) mod 256` 或 `c_i = p_i XOR k_i`。CTF 实现基本落入四类：

| 结构 | 直方图 | 恢复方式 | 代码痕迹 |
| --- | --- | --- | --- |
| 纯位置置换 | 完全不变 | 已知一对即得双射；颜色碰撞需多对 | `dst[idx]=src[i]`, `argsort` |
| 置换 + 逐像素 XOR | 平坦 | `k = C_p XOR P` | `p ^ s` |
| 置换 + CBC 型加法 | 平坦 | 逐字节递推 `k_i=(c_i-c_{i-1}-p_i)` | `prev`, `carry` |
| 无置换 + 全局 keystream | 平坦 | 两图异或直接消 `k` | 同一密钥加密两图 |

判据：纯置换不改变任何值域统计；"值变了"的操作必然破坏直方图（除非 keystream 恒为常值）。

### 2. 混沌映射、参数与密钥空间

| 映射 | 递推 | 混沌参数区 | 密钥 | 痕迹 |
| --- | --- | --- | --- | --- |
| logistic | `x=μx(1-x)` | `μ∈(3.569946,4]` | `μ, x0` | `x*(1-x)` |
| tent | `x=μ min(x,1-x)` | `μ∈(1,2]` | `μ, x0` | `abs`, `min` |
| Hénon | `x=1-a x²+y; y=b x` | `a=1.4, b=0.3` | `a,b,x0,y0` | 双状态变量 |
| Lorenz | RK4 离散 ODE | `σ=10,ρ=28,β=8/3` | 初值+步长 | `dx=σ(y-x)` |
| Arnold cat | `(x,y)→(x+py, qx+(pq+1)y) mod N` | 任意 `p,q` | `p,q,k` | `T^k`, `% N` |

- logistic 混沌区不连续，`μ≈3.8284`、`3.8415`、`3.9057` 附近有周期窗口；`μ=3.99`/`3.9999` 属于真混沌区。
- 双精度浮点对初值极敏感，但**同一实现**（同 NumPy 版本、同运算顺序）可逐位复现——这是参数重放的前提。
- 密钥空间由参数精度决定：`μ`、`x0` 各留 4 位小数时只有 `~10^8` 级；留 15 位有效数字时不可暴力，需种子/时间戳泄漏。
- 常见错误：用 `np.random.seed(seed)` 生成参数，而 `seed` 来自 `time.time()` 或题目常量。

### 3. Arnold cat map 的可逆代数

在 `Z_N × Z_N` 上：`A = [[1,p],[q,pq+1]]`，`det(A)=1`，`A^{-1} = [[pq+1,-p],[-q,1]] (mod N)`。

- `det=1` 保证在 `Z_N` 上可逆；解密即迭代逆矩阵，或逐次应用 `T^{-1}`。
- `N=256` 时周期通常只有几十到几百，**k 未知可直接枚举**；也可由角落像素直接测出 k。
- 实现约定差异会引入转置：`(x,y)` 按 `array[row][col]` 取时，等效于作用 `A^T`；两种候选都试一遍，用"解密图是否自然"筛选。
- 对 24-bit 打包整数做 Arnold（`v=r<<16|g<<8|b`，再 `% N`）会让通道串扰，直方图不再保持，需按通道重解。

### 4. 纯置换恢复：从一对到映射表

做法：对每个密文位置 `j`，在明文里找值相同的唯一位置 `i`，即得 `perm[j]=i`。颜色碰撞按三级处理：

1. **多对取交集**：置换与明文无关，多张明密文对逐位置取候选交集，通常 2–3 对即可唯一。
2. **通道联合键**：用 `(r,g,b)` 三元组而非单通道，碰撞率降到 `HW²/2^25`。
3. **选择明文 oracle**：能提交明文拿密文时，用分层探针图直接测得每个位置的来源。

若映射按 `argsort` 生成，逆置换是 `argsort` 两次；若按 `dst[idx]=src[i]` 循环，逆是 `dst[i]=src[idx]`，方向别搞反。

### 5. 扩散层、keystream 与指标

拿到映射后把密文"摆正"为 `C_p`，再逐像素差分：

| 扩散形式 | 恢复公式 |
| --- | --- |
| XOR | `k_i = C_i XOR P_i` |
| 加法逐像素 | `k_i = (C_i - P_i) mod 256` |
| CBC 加法 | `k_i = (C_i - P_i - C_{i-1}) mod 256` |
| CBC XOR | `k_i = C_i XOR P_i XOR C_{i-1}` |

混沌 keystream 的恢复分两条路：有泄漏则照抄迭代顺序重放（注意丢多少暂态项、`int(x*256)` 还是 `floor(x*10^k) mod 256`）；无泄漏时用 `μ = x_{i+1}/(x_i(1-x_i))`，但 `int` 截断只有区间信息，实际用 `(μ,x0)` 粗网格 + 前 4–8 字节过滤，`μ` 只有 4 位小数时两层循环即可。

指标：`NPCR = #{C1_i≠C2_i}/HW ×100%`，理想 `≈99.6094%`；`UACI = Σ|C1_i−C2_i|/(255·HW)×100%`，理想 `≈33.4635%`。NPCR 远低于理想说明扩散只覆盖局部，单像素差分即可定位影响范围。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Fridrich 置乱-扩散范式、混沌映射的参数区这些性质是否仍成立）｜L2 实现/库层（NumPy 的 NEP 50 与 dtype、Pillow 的常量与像素接口、OpenCV 的通道序）｜L3 工具/环境层（浮点实现的可复现性、直接读取的 PNG 模式、NPCR/UACI 的可信度）｜L4 题型/出题层（`enc.png` + `encrypt.py` 成对附件是否还常见）；L1 的数学几乎不动，但「同一实现可逐位复现」这个前提正被数组库升级整体打破。
- **L1｜置乱-扩散范式与纯置换判据**：仍然成立。置乱是值域不变的像素双射、扩散把值与邻居或密钥流耦合，这个两层结构自 1998 年起没变；「逐通道直方图完全相同即纯置换」仍是最快判据，2023–2026 的题只是在扩散层把加法换成异或或 S 盒，判据本身不需要改。
- **L1｜混沌映射参数区**：仍然成立。logistic 的真混沌区仍是 `μ ∈ (3.569946, 4]` 且内部有周期窗口，tent 的 `μ ∈ (1, 2]`、Hénon 的 `a=1.4, b=0.3` 都是映射本身的属性；正文把 `μ=3.99` 归入真混沌区、把 3.8284/3.8415 视为周期窗口的判断在 2023–2026 依然准确，与库版本无关。
- **L2｜NumPy 2.0（2024-06）的提升规则**：窗口收窄。NEP 50 让 Python 标量变成「弱类型」，`float32` 数组与 Python float 相乘不再提升到 `float64`，默认整数类型在 Windows 上也从 `int32` 变 `int64`；这意味着同一 encrypt.py 在 1.26 与 2.0 上生成的 keystream 会逐位不同，「同实现可复现」必须锁死 `np.float64` 与版本号。
- **L2｜NumPy 2.0（2024-06）的别名清理**：窗口收窄。2.0 删除了 `np.float_`、`np.NaN`、`np.string_` 等旧别名，正文示例里的 `np.array(...).astype(np.int64)` 不受影响，但老题解里用 `np.float_` 声明 dtype 会直接 AttributeError；`np.random.seed` 背后的 RandomState 仍是 MT19937，状态恢复类攻击继续有效。
- **L2｜Pillow 11（2024-10）与已移除常量**：窗口收窄。Pillow 10.0（2023-07）移除了 `Image.ANTIALIAS` 等常量、11.0 又抬高了最低 Python 版本，老脚本里 `Image.open(...).resize(..., Image.ANTIALIAS)` 会 AttributeError，改 `Image.LANCZOS` 即可；16-bit PNG 与调色板图的读取行为与 9.x 一致，真正的坑仍在 `convert('RGB')` 丢 alpha。
- **L2｜OpenCV 4.10（2024-06）的 BGR 约定**：条件可用。`cv2.imread` 默认返回 BGR、Pillow 返回 RGB，正文的逐通道直方图比对必须先统一通道序；4.10 起 `IMREAD_UNCHANGED` 行为未变，彩色 PNG 的 alpha 通道处理仍是「直方图对不上」的最常见来源，读同一张图用两条库各取一次索引 0 就能定位。
- **L3｜Arnold cat map 的周期与枚举**：仍然成立。N=256 时周期只有几十到几百，k 未知直接枚举仍是秒级；2023 年后的题更爱把 Arnold 作用在 `r<<16|g<<8|b` 的打包整数上，此时 `% N` 会让通道互相串扰、直方图不再保持，正文「按通道重解」仍是唯一正路。
- **L3｜NPCR/UACI 作为安全性证据**：仅历史题。这两个指标只衡量单像素改动在密文上的差分扩散，2023–2026 的图像密码分析文献普遍认为它们不构成安全性证明；CTF 里它们只出现在题面自述或 writeup 的结尾，不构成攻击面的任何提示，别顺着它找弱点。
- **L3｜像素置换的碰撞处理**：仍然成立。纯置换题里颜色碰撞是唯一障碍，`(r,g,b)` 三元组做键把碰撞率压到 `HW²/2^25` 量级，两到三对明密文取交集基本唯一；2023–2026 的题若只给一对，就退化成「用大面积同色区域求映射」加「部分映射试探」，正文的三级处理顺序仍然实用。
- **L4｜题型**：仍然成立。`enc.png` + `encrypt.py` 的成对附件仍是 Crypto/Misc 的常见形态，但 2023 年后更倾向「只给密文 + 参数范围」迫使你爆破 `μ`/`x0`，正文 5 分钟清单里那三行直方图比较仍是最快的分诊手段，先判「纯置换 / 置换+keystream / 纯扩散」再谈恢复。
- **验证**：`python -c "import numpy, PIL, cv2; print(numpy.__version__, PIL.__version__, cv2.__version__)"` 记下三个版本，再对同一张 PNG 用 Pillow 与 OpenCV 各取一次像素直方图（注意 BGR 顺序），最后重跑题目脚本两次确认 keystream 逐位相同，三者一致才说明复现前提在当前环境成立。

## 攻击链与解题流程

### Step 1：归类结构

前提：拿到明文图、密文图与脚本。先跑识别节直方图脚本，再读 `encrypt.py` 循环体。失败分支：直方图不同又被 `argsort` 打乱 → 按"置换 + 扩散"处理，别卡在纯置换假设。

### Step 2：恢复位置置换

```python
def perm_from_pairs(pairs):
    """pairs: [(P, C), ...]；返回 perm 与未唯一化位置数"""
    cand = None
    for P, C in pairs:
        src = {}
        for i, px in enumerate(P.reshape(-1, 3)):
            src.setdefault(tuple(px.tolist()), []).append(i)
        cur = [set(src.get(tuple(px.tolist()), [])) for px in C.reshape(-1, 3)]
        cand = cur if cand is None else [a & b for a, b in zip(cand, cur)]
    return [next(iter(s), -1) for s in cand], sum(len(s) != 1 for s in cand)
```

只能拿密文时的选择明文探针：提交全零图确认扩散是否恒等；把位置集合对半切开，一半填 255 一半填 0，看哪些密文位置变亮 → 来源落在"亮"的一半；递归 `log2(HW)` 次即可定位每个来源，代价 `O(log HW)` 次查询。

### Step 3：逆置换 + 差分出 keystream

```python
H, W = P.shape[:2]
Cp = np.empty_like(P).reshape(-1, 3)
Cp[perm] = C.reshape(-1, 3)
for ch in range(3):
    k = (Cp[:, ch].astype(np.int64) - P.reshape(-1, 3)[:, ch]) % 256
    print(ch, k[:16].tolist())
```

若 `k` 呈递推（相邻差恒定或周期重复），换成 CBC 公式再试；若跨图一致且随机，说明是全局 keystream，可拿去解另一张图。

### Step 4：参数/初值恢复

```python
target = np.array(k[:8])
for mu in np.arange(3.57, 4.0, 1e-4):
    x = 0.5
    for _ in range(64):              # 丢弃暂态，次数须与脚本一致
        x = mu * x * (1 - x)
    ks = []
    for _ in range(8):
        x = mu * x * (1 - x)
        ks.append(int(x * 256) & 0xFF)
    if np.array_equal(np.array(ks), target):
        print('hit', mu)
```

失败分支：`μ` 精度过高或 keystream 由 `SHA256(seed||i)` 生成时放弃参数搜索，回源码找 `seed`/`time`/`random` 调用点；32-bit 种子可本地爆破并用第一张图验证。

### Step 5：还原明文

`Image.fromarray(out).save('out.png')` 后肉眼、OCR、`exiftool` 三路并行；flag 也可能在文件名、PNG `tEXt` 块或解密图即二维码。验证：用原脚本对解出的图重加密，应与密文逐字节一致。

## 常见变体与绕过

| 变体 | 判定特征 | 处理 |
| --- | --- | --- |
| 位平面置乱 | 8 层 bit 各自直方图不同，脚本有 `&(1<<b)` | 拆 8 层，逐层判置换/扩散 |
| 行列可分离置换 | 只改行号或只改列号 | 先解一维行置换，再解列置换 |
| 块置乱（8×8/16×16） | 块内像素连续、边界清晰 | 先恢复块序，再恢复块内 |
| DNA/碱基编码 | `A/T/C/G` 映射表 + 碱基运算 | 先解码成 2-bit，再归约到置换 |
| 多图共享 keystream | 两图异或后出现明文轮廓 | `C1 XOR C2 = P1 XOR P2`，用已知图求另一张 |
| JPEG DCT 域加密 | 解出后是频域块 | 逆 DCT/量化表，或把系数当"像素"解置换 |

## 工具与脚本模板

**Arnold cat map 正逆（可直接跑）**

```python
def arnold(img, p, q, k, inverse=False):
    N, M = img.shape[:2]
    out = np.empty_like(img)
    y, x = np.mgrid[0:N, 0:M]
    if not inverse:
        nx, ny = (x + p * y) % N, (q * x + (p * q + 1) * y) % N
    else:
        nx, ny = ((p * q + 1) * x - p * y) % N, (-q * x + y) % N
    out[nx, ny] = img[y, x]          # 以 (row=y, col=x) 约定
    return out
```

**指标验证**

```python
def npcr_uaci(a, b):
    a, b = a.astype(np.int64), b.astype(np.int64)
    return (a != b).mean() * 100, np.abs(a - b).mean() / 255 * 100

def corr(a, axis=1):
    x = a.astype(np.float64)
    return np.corrcoef(np.roll(x, -1, axis=axis).ravel(), x.ravel())[0, 1]
```

多数题目脚本可直接 import：把 `encrypt(img)` 抽出改造成 `check(img)`，比手写快得多（需实测：脚本可能含 `input()`/读文件，需加 `if __name__` 保护）。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| NumPy 与 PIL 坐标颠倒 | 解出的图旋转/镜像 | `np.array` 是 `[row, col]`，PIL 是 `(x, y)` |
| OpenCV 默认 BGR | 红蓝互换、直方图对不上 | `cv2.cvtColor(..., cv2.COLOR_BGR2RGB)` |
| dtype 溢出 | mod 256 运算回绕错误 | 全程 `astype(np.int64)`，最后转 `uint8` |
| `float32` vs `float64` | 复现几百步后轨迹偏离 | 与源码同 dtype、同运算顺序 |
| 置换方向搞反 | 图是乱码但直方图正确 | 坐标编码图自测，或两个方向都试 |
| 直方图相同就断定纯置换 | 忽略了常值 keystream | 补单点/全零图与相邻差分 |

**如何确认假设**

1. 用解出的参数/置换重新加密已知明文，与题目密文逐字节相等 → 结构判定正确。
2. 解出的图相邻像素相关性回到明文水平（>0.9）；对两张不同明文，NPCR 应≈99.6%。
3. 即使 flag 可读也重加密交叉验证，排除"碰巧可读"。

## 进阶方向

- **分布攻击**：利用混沌轨道在密文中的"稳定分布"统计，不依赖参数泄漏即可恢复密钥流（arXiv:1301.4089 的核心思路），是"无泄漏题"的首选。
- **有限精度退化**：双精度轨迹会落入短周期，把参数搜索转成"找周期 + 对齐相位"。
- **SMT/区间求解**：把 `int(x·256)` 的区间约束编码成整数约束，用 z3 求 `(μ, x0)`，适合 keystream 长而精度高的题。
- **联动 PRNG 章**：若脚本用 `random`/`np.random` 而非混沌递推，转 `knowledge/crypto-prng.md` 的状态恢复方法。

## 参考来源

- [Cryptanalyzing image encryption using chaotic logistic map (arXiv:1301.4089)](https://arxiv.org/abs/1301.4089) — 访问于 2026-11-29
- [CTF Wiki - 图片分析简介（元数据与像素值转化）](https://ctf-wiki.org/misc/picture/introduction/) — 访问于 2026-11-29
- [CTF Wiki - PNG 格式与 CRC 校验](https://ctf-wiki.org/misc/picture/png/) — 访问于 2026-11-29
- [Pillow 官方文档（Image 模块与像素访问）](https://pillow.readthedocs.io/en/stable/) — 访问于 2026-11-29
- [NumPy bincount 文档（直方图统计）](https://numpy.org/doc/stable/reference/generated/numpy.bincount.html) — 访问于 2026-11-29
- [CTF Wiki - 密码学简介（攻击者能力模型）](https://ctf-wiki.org/crypto/introduction/) — 访问于 2026-11-29
