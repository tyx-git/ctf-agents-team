---
title: CTF Crypto - 白盒 AES：Chow 构造、BGE 攻击与 DCA 密钥提取
categories:
  - crypto
topics:
  - 白盒密码模型与安全目标
  - Chow 白盒 AES 构造
  - T-box 与混合双射 MB
  - BGE 攻击四阶段
  - 仿射等价与 Xiao-Lai 构造
  - DCA/DFA 侧信道提取
signals:
  - whitebox / wbaes
  - 256 项 T-box 表
  - MixColumns 查表
  - BGE / 仿射等价
  - DCA / 差分计算分析
  - 外部编码
load_when: 题目给出大量查表实现、找不到密钥常量、或明确标注 white-box/白盒 AES，需要从表结构中恢复密钥或直接解密。
---

# CTF Crypto - 白盒 AES：Chow 构造、BGE 攻击与 DCA 密钥提取

> **适用版本**: Python 3.8+、numpy、SageMath 9.x+（仿射等价片段）、Deadpool/Tracer（DCA 片段，Linux）
> **最后更新**: 2026-12-03
> **覆盖**: 白盒模型、Chow 的 T-box+MB+编码网络、BGE 与复杂度演进、仿射等价与 Xiao-Lai 类 SM4 白盒、DCA/DFA 提取、简化白盒速通
> **参考**: Chow et al. 2002、BGE 2004、Muir 教程、Lepoint–Rivain 2013、DCA (CHES 2016)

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
- 二进制或脚本里有连续的 `256×4` 字节表（每项 32-bit），且通常是 4 张或 16 张；索引范围恰好 `0..255`。
- 反汇编里出现密集 `movzx`/`mov` + 表基址 + `xor`，无 `aesenc` 指令、无 `Td` 常量，但循环 9 或 10 次。
- 存在 S-box 数组，但取值**不是**标准 AES S-box（被输入/输出编码包裹），或其差分分布与 AES 相似而绝对值不同。
- 符号/字符串含 `whitebox`、`wbaes`、`Tbox`、`Ty`、`MB`、`ShiftRows`、`enc_aes`。
- 输入或输出与标准 AES 对不上（外部编码），但相同明文两次加密结果稳定、雪崩效应正常。
- Python 题里出现 `t0..t3`、`Ty`、`sbox` 与 `mix` 的查表组合。

**5 分钟检查清单**
```bash
strings -a wb.bin | grep -iE "whitebox|wb|aes|Tbox|sbox" | head
objdump -d --no-show-raw-insn wb.bin 2>/dev/null | grep -c "movzx"
python3 -c "d=open('wb.bin','rb').read(); print(len(d), d.count(bytes(range(256))))"
```
```python
# 表提取的最小验证：256 项、覆盖整个 0..255 输入域
import struct
tbl = struct.unpack('>256I', raw[:1024])
print(len(set(tbl)), hex(tbl[0]), hex(tbl[1]))
print(sorted(set(b & 0xFF for b in tbl))[:8])     # 低字节是否铺满
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 4 张 32-bit 表 + 每轮 4 组 | Chow 型 T-box（含 MixColumns） | BGE 或差分对齐 |
| 表项只有 8-bit | 单字节 T-box（S∘XOR 编码） | 差分匹配直接反推 `k_i` |
| 输入先查表再异或，末尾再查表 | 外部输入/输出编码 | 先剥外部编码再攻击 |
| 有 `Ty` 表且最后一轮不同 | 第 10 轮无 MixColumns | 只攻最后一轮 key |
| 表值随 key 变化但结构固定 | 密钥嵌入表内 | 用 `S` 差分指纹搜索 key |
| 运行时表被重写/加掩码乱序 | 动态白盒、抗 DCA | 二阶 DCA，或直接回到 BGE |

## 核心知识点

### 1. 白盒模型与安全目标

白盒攻击者拥有实现的可执行体，可静态读表、可动态读内存与执行轨迹，唯一不知道的是密钥。安全目标有两条：**密钥提取困难**（unbreakability）与**不可压缩性**（无法把实现压缩成更小的等价程序）。CTF 里绝大多数"白盒题"只做到第一条的表层——密钥以编码形式散布在表中，一旦编码被剥离就全线崩溃。

### 2. Chow 白盒 AES 构造

Chow、Eisen、Knudsen、van Oorschot（2002）把 AES-128 改造成纯查表网络：

1. **T-box**：把 `AddRoundKey`+`SubBytes` 融成 `T_i[x] = S[x ⊕ k_i]`，再把输出按 MixColumns 系数 `(2,3,1,1)` 扩展成 32-bit 字（`T0..T3` 轮转），使一列 4 个字节的贡献可直接异或。
2. **MB（mixing bijection）**：每个 32-bit 列再乘一个 `32×32` 二元可逆矩阵 `MB_i`，把 MixColumns 的扩散"藏"进线性层，同时打散字节边界。
3. **编码网络**：轮间插入 4-bit 的 nibble 编码（非线性双射）与 8-bit 仿射编码，使相邻表的输入/输出域互不兼容；表的边界被编码绑定，拆开单表得不到明文相关量。
4. **外部编码**：首尾再套一对编码 `F_in`/`F_out`，使整体函数不等于 AES，只有配套解码器才能用。

实现规模约 770KB 表（`~54KB/轮`）。关键洞察：**MB 与 nibble 编码都是（近似）线性的，挡不住差分分析**。

### 3. BGE 攻击：四阶段与复杂度

Billet、Gilbert、Ech-Chatbi（2004）针对 Chow 实现给出完整密钥提取：

- **Phase 1**：对同一列内的 4 个 T-box，利用 `MB` 是线性映射这一事实，从输入输出差分中解出各 T-box 输出端的仿射编码（8×8 线性部分 + 常数）。原复杂度 `~2^30`。
- **Phase 2**：得到仿射编码后即可逐字节恢复轮密钥（对每个 T-box 反查 `S`），复杂度远低于 Phase 1。
- **Phase 3/4**：迭代得到 `K_10`，再反推 `K_0`；若目标只是解密，外部编码可直接复用而不必消除。

复杂度演进：Tolhuizen 的改进把 Phase 1 降到 `~2^22`；Lepoint–Rivain（2013）进一步把整体降到 `~2^22` 并给出对"改进版 Chow"的攻击。**结论：任何"只靠线性 MB + 仿射编码"的白盒都不可靠**。

### 4. 仿射等价与 Xiao-Lai 类构造

对 8×8 双射 `T`，若存在仿射双射 `A,B` 使 `T = B∘S∘A`，则称 `T` 与 `S` 仿射等价。Xiao–Lai 提出的 SM4 白盒正是用"表格 = 已知 S-box 的仿射变换"来构造与攻击（原始论文出处需核实）：

- 构造侧：随机选 `A,B`，生成大量"看起来全新"的 8×8 表，密钥藏在 `A` 里。
- 攻击侧：用 Biryukov 等人的线性/仿射等价算法（EUROCRYPT 2003 工具箱）判定并求出 `A,B`，从而剥掉编码。对单个 8×8 双射，判定成本约为 `2^17`（需实测，视实现而定）。
- 与 BGE 的关系：BGE 的 Phase 1 本质就是"在 32×32 线性层约束下求 8×8 仿射等价"，两者是同一数学问题的不同规模。

### 5. DCA 与 DFA：把白盒当黑盒打

**DCA（Differential Computation Analysis，Bos et al. 2016）**：不看表的语义，只采集执行轨迹（查表地址/数据），对每个采样点做 CPA：猜一个 key byte，用 `S[x⊕k]` 的 Hamming weight 或恒等模型与轨迹做相关排序。编码只表现为地址混淆，**地址与中间值仍强相关**，故能被 CPA 打穿。

**DFA（差分故障分析）**：在白盒实现中人为注入故障（改内存/改表项/跳指令），利用 AES 的差分传播恢复最后一轮密钥。经典做法：在第 8 轮 MixColumns 之后翻转某一字节，密文在一列内出现 4 字节差异，用 `InvS(c_i⊕k_i) ⊕ InvS(c'_i⊕k'_i)` 的比例约束（`2:3:1:1`）暴力 4 字节密钥。

### 6. 判定表

| 表结构 | 可攻击性 | 方法 |
| --- | --- | --- |
| 8-bit 表，输出仅异或常数 | 完全可破，秒级 | 差分指纹匹配 `k_i` |
| 32-bit T-box，无 MB | 可破 | 异或消去其余三项，反查 `S` |
| 32-bit T-box + MB + 仿射 | 可破 | BGE / Lepoint 改进 |
| 加非线性 nibble 编码 | 需先剥离 | BGE Phase 1 + 局部搜索 |
| 加外部编码 | 只影响首尾 | 复用外部编码做等价解密 |
| 动态生成表 / 掩码 / 乱序 | 静态失效 | DCA（需真实轨迹） |
| 表被完全随机化且无结构 | 可能无解 | 检查是否其实只是查表加密 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Chow 构造的可破性与仿射等价问题）｜L2 实现/库层（表结构、numpy、DCA 工具链）｜L3 工具/环境层（反汇编、Pin/Valgrind、Sage 的线性代数）｜L4 题型/出题层（完整 Chow 白盒还是表驱动 AES 的简化版）。
- **L1｜Chow 白盒的可破性**：仍然成立。T-box 加线性 MB 加仿射/nibble 编码的组合挡不住差分，BGE（2004）的 2^30 与 Lepoint–Rivain（2013）的 2^22 工作量结论没变；2023 年后新出的"改进版 Chow"也只是把常数抬高，正文第 3 节的结论依然成立。
- **L1｜仿射等价攻击**：仍然成立。对 8×8 双射判定 `T = B∘S∘A` 的线性/仿射等价在单个表上仍是 2^17 量级，Sage 的 `GF(2)` 线性代数足够；SM4 白盒这类"表等于 S 的仿射变换"的构造，2024 年后的题仍按这条剥。
- **L2｜8-bit T-box 加 XOR 编码的速通**：仍然成立。`T_i[x] = S[x ⊕ k_i] ⊕ c_i` 时差分只含 `k_i`，256 次遍历就能反查，正文 Step 2 的 `key_of` 是最常见的一击通关路径；2023 年后多数 CTF 白盒题仍停在这一层。
- **L2｜DCA 与 Deadpool**：条件可用。技术上仍成立——编码只改地址不改相关性；但 Deadpool 的 Tracer 依赖 Pin/Valgrind，在 ARM64 与新版内核上要重新编译，`ptrace_scope` 也要放开，2023 年后的比赛镜像里直接跑通的概率不高，先试静态 BGE 更稳。
- **L2｜AES-NI 与 `aesenc` 指令**：窗口收窄。x86-64 上编译器一旦把 AES 编成 AES-NI 指令，就没有 256 项表可提，DCA 也失去采样点；反汇编里看到 `aesenc` 就说明这题不是白盒路线，正文的表提取步骤应当整段跳过。
- **L2｜NumPy 2.0（2024-06）**：窗口收窄。2.0 移除了 `np.float_`、`np.int0` 等别名，正文 DCA 片段里 `import numpy` 后的老式 dtype 写法会报 `AttributeError`；`np.corrcoef` 与 `np.argsort` 本身没变，改别名即可。
- **L3｜Sage 10.4 的线性代数**：仍然成立。求 32×8 差分张成、判断 MB 列空间只用 `matrix(GF(2), ...)` 与 `rank()`，Sage 10.4（2024）没改这些接口；BGE Phase 1 的矩阵规模只有几十维，单机秒级，真正的开销在表的解析与对齐。
- **L3｜Python 3.13 镜像与 `struct.unpack('>256I')`**：仍然成立。表提取只用标准库，3.13 上行为一致；坑在字节序——32 位表先按大端试、再按小端试，正文易错点表第一条在 2024 年后的题里仍是最高频的失败原因。
- **L4｜题型分布**：窗口收窄。完整 Chow 白盒要 770KB 表、构造成本高，2023 年后的 CTF 更多是"表驱动 AES 加 XOR 编码"的简化版；遇到标称 whitebox 但表只有十六张 256 字节的题，先按 Step 2 速通，别直接上 BGE。
- **验证**：先做表自检——每张 8-bit 表必须是 0..255 的双射，且差分分布最大值不超过 4，否则不是 AES 系；再用恢复的 16 字节密钥对题面给的已知明密文对做一次标准 AES 加密，结果与白盒输出（剥掉外部编码后）逐字节相同才算恢复正确。

## 攻击链与解题流程

### Step 1：静态提取并归类表

先数表、看表宽、看是否有 `Ty`（最后一轮）。失败分支：表在运行时才解密生成 → 转 Step 5 的动态路线。

```python
import struct
raw = open('wb.bin','rb').read()
tabs = [struct.unpack('>256I', raw[o:o+1024]) for o in range(0, min(len(raw), 40*1024), 1024)]
print(len(tabs), [hex(t[0]) for t in tabs[:4]])
# 判定表宽：8-bit 表则每项 1 字节
t8 = [raw[o:o+256] for o in range(0, 4096, 256)]
print([len(set(t)) for t in t8][:8])       # 全 256 才可能是双射
```

### Step 2：8-bit T-box + XOR 编码的速通

若 `T_i[x] = S[x ⊕ k_i] ⊕ c_i`，则差分 `T_i[x]⊕T_i[x⊕e]` 只含 `k_i`：

```python
S = AES_SBOX          # 256 项
def key_of(t, e=1):
    target = [t[x] ^ t[x ^ e] for x in range(256)]
    for k in range(256):
        if all((S[x ^ k] ^ S[(x ^ e) ^ k]) == target[x] for x in range(256)):
            return k
    return None
print([key_of(t) for t in t8[:8]])        # 期望直接得到 8 个密钥字节
```
失败分支：找不到 `k` → 输出端不是纯 XOR 编码（含线性混合或非线性编码），改用 Step 3。

### Step 3：BGE Phase 1 骨架（Sage，需实测）

核心是"固定其余三个 T-box 的输入，只变第 `i` 个"，观察 32-bit 输出的差分落在 `MB` 的第 `i` 个 8 维子空间里，从而解出该 T-box 输出端的仿射映射。

```python
# 设 col = [T0,T1,T2,T3]，取值均为 32-bit；固定 x1,x2,x3，遍历 x0
diffs = set()
for x0 in range(1, 256):
    diffs.add(col[0][x0] ^ col[0][0])
print(len(diffs))          # 应当是 255 个点的 8 维子空间（含 0 共 256）
# 求这组差分的 GF(2) 张成，得到 32x8 矩阵 span0；四个列的 span 合起来即 MB
```
得到四个 `span_i` 后，`MB` 的列空间被确定到"右乘一个未知 8×8 仿射"的自由度，再与 AES 的 MixColumns 结构比对即可固定。失败分支：`len(diffs)` 远小于 255 → 该列被非线性编码包裹，需对 nibble 编码做 16 值穷举。

### Step 4：DCA（Deadpool + Tracer，Linux）

```bash
git clone https://github.com/SideChannelMarvels/Deadpool.git && pip install numpy
# TracerPIN/TracerGrind 采集轨迹（每输入一份 trace），再：
python3 deadpool_dca.py CPU --input=traces/ --output=res --guess=0 --bit-length=8
python3 postprocess_dca.py res          # 得分最高的候选即 key byte
```
前提：有可控的输入接口与可运行环境。失败分支：轨迹对不齐 → 改按"表索引序列"对齐；无特权执行 → 用 `LD_PRELOAD` 钩住表访问或用 Frida 插桩。

### Step 5：DFA 或直接复用外部编码

- **DFA**：对同一明文注入同一位置的单字节故障两次，比较密文定位故障列；对该列 4 个密钥字节做 `2^32` 剪枝（用 `2:3:1:1` 比例约束），几个故障即可定 `K_10`。
- **等价解密**：若题目只要求解出密文，不必恢复原始 AES 密钥——把提取到的表按原顺序跑一遍，再套用题目自带的外部解码即可。

```python
def wb_encrypt(x, rounds_tables):        # 伪代码：表顺序即实现顺序
    s = x
    for r, tabs in enumerate(rounds_tables):
        s = b''.join(bytes([tabs[i][s[i]] & 0xFF]) for i in range(16))
    return s
```

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| 原始 Chow 白盒 | `T-box + MB + nibble 编码 + 外部编码`，BGE 标准靶 |
| 改进版 Chow | 强化编码，BGE 仍需 `2^22` 级工作量（Lepoint–Rivain） |
| Xiao-Lai 类 SM4 白盒 | 表 = `B∘S_SM4∘A`，用仿射等价剥编码；S-box 换成 SM4 的 |
| 商用 DRM 白盒 | 加动态表、线程绑定、完整性校验；先 patch 校验 |
| 教学/CTF 简化白盒 | 往往只有 XOR 编码或干脆只是"表驱动 AES"，Step 2 即可 |
| 抗 DCA 设计 | 掩码、乱序、随机化地址；需二阶 DCA 或回到 BGE |
| 白盒 + 大端/小端混排 | 表项字节序与索引取反，先做一致性自检 |

## 工具与脚本模板

**表自检：是否仍是 AES 结构**

```python
def is_aes_like(t):
    # AES S-box 的差分均匀度为 4：任意 (a,b) 的差分计数 ∈ {0,2,4}
    from collections import Counter
    for a in (1, 2, 0x10):
        c = Counter(t[x] ^ t[x ^ a] for x in range(256))
        if max(c.values()) > 4:
            return False, a, max(c.values())
    return True, None, None
print(is_aes_like(t8[0]))
```

**从密钥到表（验证构造理解）**

```python
S = AES_SBOX
def tbox(k, mult=1):
    out = []
    for x in range(256):
        v = S[x ^ k]
        out.append(gf_mul(v, mult))       # mult ∈ {1,2,3}，对应 MixColumns 系数
    return out
print(tbox(0x2b)[:4])
```

**需实测**：`AES_SBOX`/`gf_mul` 需自备；Deadpool 的参数名随版本变化（`--guess`、`--window`、`--bit-length`）；BGE 的 `span` 维度在带非线性编码的实现里不成立。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 表项字节序搞反 | 差分全乱 | 32-bit 表先试大端，再试小端 |
| 索引与输出方向混淆 | 找不到 `k` | 明确 `T[x]` 的 `x` 是明文侧还是密文侧 |
| 忘记最后一轮无 MixColumns | 末轮 key 解错 | 第 10 轮用 `Ty`/纯 S-box 表 |
| 把 `MB` 当 MixColumns | 维度错 | `MB` 是 32×32 二元矩阵，不是 `GF(2^8)` 上的 4×4 |
| 用 AES S-box 解 SM4 白盒 | 匹配失败 | 先确认是 SM4 的 S-box |
| 外部编码未剥 | 得到的"密钥"对不上 | 用同一套外部编码做等价加解密 |
| 迹未对齐就做 CPA | 相关系数全低 | 按表访问序号对齐，或做窗口搜索 |
| 以为 BGE 需要原论文代码 | 卡住 | 只需 `2^22` 级搜索，可自行实现 |

**如何确认假设**

1. 提取的 16 个字节能重算出题目给出的某个已知明密文对。
2. 若恢复出 AES 密钥，用标准 AES 加密同一明文，结果应等于"白盒输出再经外部编码解码"。
3. 表结构自检（差分均匀度 4、双射性）通过，才说明是 AES 系而非随机表。

## 进阶方向

- 二阶/高阶 DCA：对掩码白盒用组合函数 `HW(S[x⊕k]⊕S[x'⊕k])` 去掩码。
- 代数与 SAT 攻击：把查表编码成布尔约束，用 SAT/SMT 直接求解密钥位。
- 白盒的"不可压缩性"度量：为什么 Chow 的表能被压缩成等价小电路。
- 动态白盒与自修改代码：在 TEE/混淆器下的可攻击面。

## 参考来源

- [White-Box Cryptography and an AES Implementation（Chow et al., SAC 2002）](https://doi.org/10.1007/3-540-36492-7_17) — 访问于 2026-12-03
- [Cryptanalysis of a White Box AES Implementation（BGE, SAC 2004）](https://doi.org/10.1007/978-3-540-30564-4_16) — 访问于 2026-12-03
- [A Tutorial on White-box AES（Muir, eprint 2013/104）](https://eprint.iacr.org/2013/104.pdf) — 访问于 2026-12-03
- [Another Nail in the Coffin of White-Box AES Implementations（eprint 2013/455）](https://eprint.iacr.org/2013/455) — 访问于 2026-12-03
- [Differential Computation Analysis: Hiding your White-Box Designs is Not Enough（eprint 2015/753）](https://eprint.iacr.org/2015/753) — 访问于 2026-12-03
- [SideChannelMarvels/Deadpool：白盒 DCA 工具链](https://github.com/SideChannelMarvels/Deadpool) — 访问于 2026-12-03
- [Deadpool Wiki：白盒 AES 文献清单](https://github.com/SideChannelMarvels/Deadpool/wiki/White-box-AES-literature) — 访问于 2026-12-03
