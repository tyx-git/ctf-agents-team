---
title: CTF Crypto - 自定义分组密码构造与差分分析
categories:
  - crypto
topics:
  - Feistel/ARX/SPN 结构
  - 自定义 key schedule
  - 差分与线性分析
  - 积分与不可能差分
  - 滑动攻击与不变子空间
  - MITM 与 Z3 建模
  - 魔改 AES/SM4
signals:
  - encrypt.py 自定义轮函数
  - rounds 很小（2–8 轮）
  - sbox 常量数组 / 魔改 AES
  - RotWord / SubWord / Rcon
  - 多组明密文对
  - 少轮 SM4 / Feistel
load_when: 题目给出非标准分组密码实现（少轮 AES/SM4、Feistel、ARX），要求从若干明密文对恢复密钥或解密目标密文。
---

# CTF Crypto - 自定义分组密码构造与差分分析

> **适用版本**: Python 3.8+, z3-solver 4.12+, SageMath 9.x+（Sage 片段标注"需实测"）
> **最后更新**: 2026-11-29
> **覆盖**: Feistel/ARX/SPN、key schedule 逆推、DDT/LAT、差分与线性特征、Square 积分、不可能差分、滑动攻击、不变子空间、MITM、Z3 位向量建模
> **参考**: FIPS 197、CTF Wiki AES/ARX/MITM、Z3 Guide、Pwn2Win 2021 A2S writeup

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
- 自写 `encrypt.py`，不调用标准库 cipher；`rounds` 参数很小（1–8）或注释写"简化版 AES/SM4"。
- 出现 S 盒常量数组：`0x63,0x7c,0x77,0x7b...` 是 AES 的 S 盒，`0xd6,0x90,0xe9,0xfe...` 是 SM4 的 S 盒；也可能是随机生成但随题目给出的表。
- 轮函数形如 `L, R = R, L ^ F(R, k)`（Feistel）、`state = sbox[state]` 后再 `shift/mix`（SPN）、或只有 `add/rot/xor`（ARX）。
- 给出若干组 `(m, c)` 对（常见 2–10 组），要求"恢复主密钥"或"解密目标密文"。
- 题面强调"只剩 n 轮""改了 S 盒""加密比标准快"，或附件里有 `encrypt.py` + `output.txt`。

**5 分钟检查清单**
```python
import re
src = open('enc.py').read()
print('sbox bytes:', len(re.findall(r'0x[0-9a-fA-F]{2}', src)))
print('rounds mentions:', src.count('round'), '| mix:', src.count('mix'), '| ksa:', src.count('key'))
print('first sbox value:', re.findall(r'0x[0-9a-fA-F]{2}', src)[0])
```
```bash
grep -nE "def |rounds|sbox|shift|mix|key" enc.py
python -c "print(open('output.txt').read()[:200])"
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 轮数 ≤2，状态 16 字节以内 | 约束规模小 | Z3 位向量 / 暴力 |
| 轮数 3–4 的 SPN | 积分/Square 区分器 | 4 轮积分 + 末轮猜键 |
| Feistel 3 轮 | Luby-Rackoff 的 PRP 边界 | MITM / 差分 |
| 轮数 ≥5 但 key schedule 有周期 | 滑动攻击可降维 | slide pair |
| 每轮子密钥独立随机、不可回推 | 只能打数据路径 | 强差分/线性特征 |
| 明密文对上百组 | 统计攻击可行 | 差分/线性计数 |
| key schedule 每轮重复同一常量 | 等价密钥 | 相关密钥/固定点 |

## 核心知识点

### 1. 三种结构：Feistel / SPN / ARX

| 结构 | 一轮 | 解密 | 代表 | CTF 特征 |
| --- | --- | --- | --- | --- |
| Feistel | `L,R = R, L ⊕ F(R,k)` | 逆序用同一 `F` | DES, GOST | 只加密一半，`F` 可任意 |
| SPN | `S` 盒代换 + 线性层 + 轮密钥 | 逆 S 盒 + 逆线性层 | AES, SM4, PRESENT | 状态矩阵、ShiftRows |
| ARX | `x = (x + k) ⊕ rot(x, r)` | 逆序减/逆旋转 | Speck, Salsa20 | 无 S 盒，只有加/旋/异或 |

Luby-Rackoff：3 轮 Feistel 是 PRP（对抗 CPA），4 轮才是强 PRP（对抗 CCA）。因此"3 轮 Feistel + 给加密 oracle"在理论上已安全，CTF 里必须依赖实现 bug（密钥复用、轮数写错、`F` 退化）而非通用区分器。

### 2. 差分分析：DDT 与特征概率

对 S 盒 `S` 定义差分分布表 `DDT[a][b] = #{x : S(x) ⊕ S(x⊕a) = b}`。一轮的输入差分 `a` 以概率 `DDT[a][b]/2^n` 变成输出差分 `b`；整条 `r` 轮特征的概率是各轮概率之积（马尔可夫近似，密钥独立时成立）。

- 数据复杂度约 `c / p`（`p` 为特征概率），密钥恢复阶段对末轮候选密钥计数，取计数最高的候选。
- 对 AES：4 轮最优差分特征概率约 `2^-150`，已不可用；所以 CTF 只会给 2–3 轮。
- 对"魔改 S 盒"：必须自己算 DDT，别假设 AES 的 `2^-6` 最大差分概率；S 盒若有高概率差分（如 `DDT[a][b] = 2^7`），一两轮就能打穿。

```python
def ddt(sbox, n=8):
    size = 1 << n
    D = [[0]*size for _ in range(size)]
    for a in range(size):
        for x in range(size):
            D[a][sbox[x] ^ sbox[x ^ a]] += 1
    return D

def best_diff(sbox, n=8):
    D = ddt(sbox, n)
    return max(((a, b, D[a][b]) for a in range(1, 1<<n) for b in range(1<<n)),
               key=lambda t: t[2])
```

### 3. 线性与积分：Square 区分器

线性分析用 Walsh 谱 `LAT[a][b] = Σ_x (-1)^{a·x ⊕ b·S(x)}`，偏差 `ε = LAT/2^n`，Matsui 算法 1 用多条线性逼近堆叠。

Square/积分攻击（Daemen-Knudsen）：AES 的 4 轮区分器——取 256 个明文，某个字节取遍 0..255、其余固定，经过 3 轮后该"活跃字节"扩散到全部 16 字节且异或和为 0（平衡性）。第 4 轮末再猜一个字节的轮密钥，用"逆 S 盒后异或和是否为 0"筛选，256 个候选通常只剩 1–2 个。CTF 里 4 轮 AES 的标准解法就是它。

### 4. 不可能差分、滑动与不变子空间

- **不可能差分**：miss-in-the-middle，正向某差分概率为 1、反向另一差分为 1，两者矛盾 → 中间那条差分概率为 0。用"绝不出现"的差分对候选密钥做排除，数据量小。
- **滑动攻击**：若 key schedule 周期为 `p`，则存在 `F^{p}` 使 `E_k = F^p` 滑动；找 slid pair `(P, P')` 满足 `P' = F(P)`，把 `n` 轮降成 `n/p` 轮。判据：key schedule 每轮用同一子密钥或轮常量循环。
- **不变子空间**：AES 的 4 个 coset 在 `MixColumns` 下封闭，导致约 `2^32` 个弱密钥类；若题目密钥生成受限（如所有字节相等），直接测固定点/短环。
- **等价密钥**：key schedule 有碰撞时，两把不同主密钥产生同一轮密钥序列，可用来构造"另一把能解密"的密钥。

### 5. MITM、Z3 与 key schedule 逆推

- **MITM**：`C = E_{k2}(E_{k1}(P))`，先枚举 `k1` 把 `E_{k1}(P)` 排序，再枚举 `k2` 算 `D_{k2}(C)` 查表，复杂度 `O(2^n)` 而非 `O(2^{2n})`；对部分匹配（只比若干字节）还能降内存。
- **Z3**：把每轮编码成位向量运算，S 盒用嵌套 `If` 或 `Array`。1–2 轮通常秒解；3 轮以上、状态 128 bit 时几乎必然超时，**不要把它当通用解法**。
- **key schedule 逆推**：AES-128 只要拿到任意一个 4 字节轮密钥字 `w[i]`，就能用 `w[i-4] = w[i] ⊕ SubWord(RotWord(w[i-1])) ⊕ Rcon[i/4]` 反推整条链直到主密钥；SM4 的 `rk[i] = K[i+4] = K[i] ⊕ T'(K[i+1]⊕K[i+2]⊕K[i+3]⊕CK[i])` 同样可逆。很多题的"少轮"只是幌子，真正入口是泄漏了一段轮密钥。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FIPS 197 的轮函数与差分/线性分析的概率模型是否仍成立）｜L2 实现/库层（z3-solver、pycryptodome、Sage 的 DDT 与线性代数接口）｜L3 工具/环境层（Python 解释器、z3 的 wheel 与 timeout、平台时限）｜L4 题型/出题层（少轮 AES、魔改 SM4、Feistel 的出题比例）；越靠 L4 变化越快，越靠 L1 越稳定。
- **L1｜DDT/LAT 与特征概率连乘**：仍然成立。差分分布表与"各轮概率相乘"是 S 盒的代数性质，与库和语言无关；收窄的是可用轮数——AES 4 轮最优差分特征概率约 `2^-150`，所以 1.2 节"CTF 只给 2–3 轮"这句在 2026 年仍是判据。
- **L1｜AES-128 的 S 盒与 10 轮结构**：仍然成立。FIPS 197 自 2001 年发布以来没有换过 S 盒与轮常量，`S(0x00)=0x63`、`S(0x53)=0xed` 仍是最好的自检值；但 2023 年后"魔改 S 盒"题占比上升，必须现场算 DDT，不能套用 AES 的 `2^-6` 最大差分概率。
- **L2｜z3 位向量建模的适用轮数**：窗口收窄。z3-solver 在 2026 年初还是 4.15/4.16 线，随后主线走到 5.x（5.5 于 2026-12 发布），但求解能力没有数量级变化：1–2 轮 16 字节状态秒解，3 轮以上 128 bit 仍几乎必然超时，5 节"不要把它当通用解法"依然成立。
- **L2｜用 pycryptodome 做对照加密**：仍然成立。3.20（2024-05）之后 `AES.new(key, AES.MODE_ECB)` 与 `pad`/`unpad` 接口未变，用来验证自己写的 `sub_bytes`/`shift_rows`/`mix_columns` 是否与标准一致仍是最快路径；它不接受自定义 S 盒，魔改题只能自己实现轮函数，只用它校验标准分支。
- **L3｜z3 的 pip wheel 与求解时限**：条件可用。4.15/5.x 的 manylinux 与 Windows wheel 都带原生 libz3，`pip install z3-solver` 不需要编译；但 `solver.set("timeout", n)` 的单位是毫秒且默认无限等待，脚本不设上限就会挂死，5 节"3 轮必超时"很多时候是没设 timeout 的表现。
- **L3｜CPython 3.12/3.13 上的暴力与积分开销**：窗口收窄。解释器开销没有质变，1.2 节的纯 Python DDT 仍够快，但 3 节 4 轮 Square 攻击里对 256 个候选逐字节筛 16 次，未向量化的实现在限时 60 秒的平台上会超时；用 numpy 向量化是 2023 年后更稳的写法。
- **L4｜少轮 AES / 魔改 SM4 仍是主力**：仍然成立。2021 年 Pwn2Win A2S 之后这类题没有消失，2023–2026 的变体是把轮数压到 2–3 并随机化 key schedule，让差分与积分都得先 dump 中间状态；1 节的"5 分钟检查清单"仍是第一步。
- **L4｜不变子空间与弱密钥类**：仅历史题。AES 的 4 个 coset 弱密钥（约 `2^32` 个）在真实密钥生成下构造不出来，2023 年后 CTF 基本不再单独出，只在"密钥字节全相等"这类受限生成里才有意义；遇到先读密钥生成代码，而不是找通用攻击。
- **L4｜key schedule 逆推作为真正的入口**：仍然成立。AES-128 拿到一个 4 字节轮密钥字就能逆推整条链、SM4 的 `rk[i]` 链同样可逆，这条与轮数和版本无关；2023 年后很多"少轮"只是幌子，先确认题面有没有泄漏 `w[i]` 或 `rk[i]` 比写差分脚本更快。
- **验证**：`python -c "import z3, Crypto; print(z3.get_version_string(), Crypto.__version__)"` 确认 z3 主版本与 pycryptodome ≥3.20，再用题目 `encrypt()` 与 pycryptodome 对同一分组各加密一次，密文一致说明轮函数复现正确；随后只攻首字节跑一次 4 轮积分，看 256 个候选是否收敛到 1–2 个。

## 攻击链与解题流程

### Step 1：复现并逐轮 dump

```python
# 用题目 encrypt() 改造：每轮打印中间状态，确认轮数、字节序、轮密钥注入位置
def trace(state, rk):
    for r in range(len(rk)):
        state = sub_bytes(state)
        state = shift_rows(state)
        if r != len(rk) - 1:          # 末轮常省 MixColumns，必须确认
            state = mix_columns(state)
        state = add_round_key(state, rk[r])
        print(r, state.hex())
    return state
```

前提：能从源码或附件恢复 `sub_bytes`/`shift_rows`/`mix_columns` 的具体实现。失败分支：函数名混淆/内联 → 逆向字节码或用 `exec` 后 monkeypatch。

### Step 2：判断可用攻击并算复杂度

- 2 轮：直接 Z3 或按列独立求解（每列只涉及少量 S 盒）。
- 3 轮：差分/积分 + 末轮猜 1 字节，约 `2^8`–`2^16` 次验证。
- 4 轮 SPN：Square 积分，`256` 组明文 + `2^8` 猜键。
- 多轮 Feistel：先看 key schedule 是否周期，再决定 MITM 还是滑动。
- 失败分支：轮数 6+ 且无密钥泄漏 → 放弃通用攻击，找实现 bug（固定 IV、复用 nonce、调试后门、`random` 密钥）。

### Step 3：实现区分器/特征

2 轮 AES 的实战手法（A2S 类题）：把 `shift_rows` 与 `sub_bytes` 交换次序，末尾 `mix_columns` 是仿射可前移；按列独立做差分，用 `2^16` 位图枚举两组 `(S1⊕S2, S1⊕S3)`，每列约 256 个可能值，误报率 `2^-32`，3 组明密文对足够。

### Step 4：密钥恢复与验证

```python
def recover_last_byte(pairs, guess_byte, inv_sbox):
    cnt = [0] * 256
    for m, c in pairs:
        # 取经过 3 轮后为"平衡"的那个字节位置，逆末轮 S 盒与轮密钥
        v = c[guess_byte]
        cnt[inv_sbox[v]] += 1
    return max(range(256), key=lambda k: cnt[k])
```

得到候选后用完整加密验证：`encrypt(m, key) == c`。多解时用第二组明密文消歧。

### Step 5：解密目标密文

恢复主密钥后按标准流程解密；若只能恢复末轮子密钥，注意 AES-128 逆推需要 `w[4]` 这类完整 4 字节字，半截信息不足以回推，需要再补一组数据或利用另一条攻击。

## 常见变体与绕过

| 变体 | 关键差异 | 处理 |
| --- | --- | --- |
| 魔改 AES（换 S 盒） | DDT 概率不同 | 重算 DDT，重新选特征 |
| 省 MixColumns | 列间不扩散，等价 4 个独立小 cipher | 分列攻击，猜键量骤降 |
| ShiftRows 与 SubBytes 换序 | 线性层位置变化 | 交换可换序时先规范化 |
| 少轮 SM4 | 32 轮截断到 4–8 轮 | 差分/积分同 AES 思路 |
| Feistel 类型 2/3 | 轮函数输入不同 | 按定义区分，别套 DES 公式 |
| Speck/Simon 少轮 | ARX，无 S 盒 | 差分 + 旋转对齐，或 Z3 |
| 白盒 AES | 查表被编码 | 提取编码表，做 DFA/代数 |
| key schedule 退化 | 轮密钥相等/周期 | 滑动、固定点、等价密钥 |
| 加解密不一致 | 解密函数有 bug | 直接利用解密 oracle |

## 工具与脚本模板

**按列独立的 2 轮求解（模板）**

```python
S = [...]                       # 题目 S 盒
def enc2(m, k0, k1):
    s = bytes(S[b] for b in m)
    s = bytes(s[i] ^ k0[i] for i in range(16))
    s = bytes(S[b] for b in s)
    return bytes(s[i] ^ k1[i] for i in range(16))

# 已知 3 组 (m, c)：对每列枚举 k0 的 2 个字节，正向建表；再枚举 k1 反向匹配
```

**Z3 位向量模板（≤2 轮可跑）**

```python
from z3 import *

S = [...]                        # 题目 256 项 S 盒
A = Array('S', BitVecSort(8), BitVecSort(8))
s = Solver()
for i in range(256):
    s.add(Select(A, BitVecVal(i, 8)) == BitVecVal(S[i], 8))
def sbox(x):
    return Select(A, x)

m = BitVec('m', 8)               # 已知明文的一个字节
k = BitVec('k', 8)               # 待求轮密钥
s.add(sbox(m) ^ k == BitVecVal(c_byte, 8))
print(s.check(), s.model())      # sat + k 的值；多解时加第二组约束
```

**差分特征搜索**：Sage 的 `SBox`/`differential_branch_number` 或 MILP 工具（Gurobi/CryptoMiniSat）可自动找最优特征，需实测，题目通常数据量不够支撑 5 轮以上。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 末轮是否省 MixColumns | 解密全错 | 对照 FIPS 197：AES 末轮无 MixColumns |
| 轮密钥顺序/白化 | 差一位全崩 | 明确 `add_round_key` 在轮首还是轮尾 |
| 状态字节序 | 列优先 vs 行优先 | AES 状态按列存，输出常按行展平 |
| 差分概率当确定值 | 特征对不上 | 概率 <1 时需多组数据，不能单对断言 |
| Z3 超时当攻击失败 | `unknown` 而非 `unsat` | 先缩小轮数/字节数，或改 MITM |
| 只验证一组 | 假阳性 | 至少 2–3 组独立明密文交叉验证 |
| 把 S 盒当标准 AES | DDT 算错 | 先 `S[0]==0x63` 判定，否则重算 |

**如何确认假设**

1. 自写 `encrypt` 对题目给的 `(m, c)` 全部复现 → 实现理解正确。
2. 恢复的密钥能解密"目标密文"且明文有语义（flag 格式）。
3. 差分/积分路径可打印中间状态验证平衡性，而不是只看最终计数。

## 进阶方向

- MILP/SAT 自动搜索差分与线性特征（Sun 等的工作），把"手算 4 轮"变成工具化流程。
- Division property / 混合整数规划求积分区分器，适用于非 AES 结构。
- 代数攻击与 Gröbner 基：低轮、少未知量时可能比 Z3 更快。
- 白盒密码的 DFA/DFA-like 攻击与编码表提取。
- 侧信道 + 少轮密码：功耗/时序泄漏可直接给末轮密钥，省去统计攻击。

## 参考来源

- [FIPS 197: Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final) — 访问于 2026-11-29
- [CTF Wiki - AES（结构与等价解密变换）](https://ctf-wiki.org/crypto/blockcipher/aes/) — 访问于 2026-11-29
- [CTF Wiki - ARX: Add-Rotate-Xor](https://ctf-wiki.org/crypto/blockcipher/arx-operations/) — 访问于 2026-11-29
- [CTF Wiki - 中间相遇攻击 MITM](https://ctf-wiki.org/crypto/attack-summary/meet-in-the-middle/) — 访问于 2026-11-29
- [Microsoft Online Z3 Guide](https://microsoft.github.io/z3guide/) — 访问于 2026-11-29
- [Pwn2Win CTF 2021 A2S writeup（2 轮 AES 密钥恢复）](https://ctftime.org/writeup/28618) — 访问于 2026-11-29
