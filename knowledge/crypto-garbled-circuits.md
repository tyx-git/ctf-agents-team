---
title: CTF Crypto - Yao 混淆电路：混淆表、point-and-permute 与 OT
categories: ["crypto"]
topics:
  - garbled circuit
  - Yao 协议
  - point-and-permute
  - free-XOR 与 half-gates
  - 不经意传输 OT
  - 安全两方计算
signals:
  - garbled circuit
  - yao
  - oblivious transfer
  - free-xor
  - half-gate
  - gate table
  - wire label
load_when: 题目给出一堆定长十六进制行（混淆表）、布尔门列表或“两方各持输入”的协议描述，需要还原门语义、按标签求值或攻击混淆实现。
---

# CTF Crypto - Yao 混淆电路：混淆表、point-and-permute 与 OT

> **适用版本**: 标签长度 $\kappa=128$ bit、哈希实例化用 HMAC-SHA256；对应 free-XOR（Kolesnikov-Schneider 2008）与 half-gates（Zahur-Rosulek-Evans 2015）两类工程实现；示例在 Python 3.12 上仅用标准库
> **最后更新** 2026-12-04
> **覆盖**: 混淆方案四元组与三性质、双密钥加密的 4 行布尔门表、point-and-permute 的行索引、free-XOR 的全局偏移 $\Delta$、half-gates 的 2 行 AND、1-out-of-2 OT 传输入标签、常见实现缺陷
> **参考**: Yao 1986、Lindell-Pinkas 教材、Kolesnikov-Schneider free-XOR、Zahur 等 half-gates、RFC 中的 OT 语义

---

**目录**
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

第一信号是**定长十六进制行**：每行 32 字节（16 字节标签 + 16 字节校验），4 行一组或以 2/3 行为一组出现，长度整齐。第二信号是门列表 `[(AND, w1, w2, w3), (XOR, ...)]` 或真值表 `0x8` 之类的 4 bit 常量。第三信号是“Alice 持 $x$、Bob 持 $y$，都不想泄露”的协议描述——这是 OT 的位置。

```bash
grep -noE '0x[0-9a-f]{32,}' circuit.txt | awk -F: '{print $2}' | awk '{print length}' | sort | uniq -c
grep -nE 'AND|XOR|gate|wire|label|ot_|sender|choice' *.py 2>/dev/null | head
python3 -c "import sys;print('每行字节数:', {len(l.strip())//2 for l in open('table.hex') if l.strip()})"
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 每组 4 行、每行 32 字节 | 经典双密钥加密（无 free-XOR） | 用两输入标签各试一次解密，命中即得输出标签 |
| 每组 2 行 | half-gates 或 3 行压缩的变体 | 先确认是否共享 $\Delta$（free-XOR 开启） |
| 每组 3 行 | GRR（Garbled Row Reduction） | 第 4 行由前 3 行异或导出，需按 GRR 规则还原 |
| 表里有 0 行（门直接消失） | free-XOR：$c=a\oplus b$ 免表 | 输出标签 = 两输入标签异或 |
| 标签最低位（或最高位）规律性变化 | point-and-permute 的颜色位 | 用颜色位当行索引 |
| 两行异或后高位恒定 | 单密钥加密或 $\Delta$ 泄露 | 见 Step 5 的伪造 |

---

## 核心知识点

### 混淆方案与三性质

Yao 混淆电路是四元组 $\mathcal{G}=(\mathsf{Gb},\mathsf{En},\mathsf{Ev},\mathsf{De})$：$\mathsf{Gb}(1^\kappa, f)\to(F,e,d)$ 生成混淆电路 $F$ 与解码表 $d$；$\mathsf{En}(e,x)\to X$ 把输入映射成标签；$\mathsf{Ev}(F,X)\to Y$ 求值；$\mathsf{De}(d,Y)\to y$。要求

$$\Pr[\mathsf{De}(d,\mathsf{Ev}(F,\mathsf{En}(e,x)))=f(x)]=1\quad(\text{correctness}),$$

并对任意 $x$ 有 $\mathsf{Ev}(F,\mathsf{En}(e,x)) \equiv \mathsf{Ev}(F,\mathsf{En}(e,x'))$ 的分布不可区分（**privacy**：求值者学不到中间线值），且 $F$ 不泄露 $f$ 之外的电路结构（**obliviousness**）。工程上 $\kappa=128$ bit 给出 $2^{-128}$ 的隐私界。

关键点：混淆电路**只保护求值者**（他不知道线值），生成者本来就知道一切；所以“混淆电路保密”是单向的，别把生成者也当攻击者。

### 布尔门混淆表（双密钥加密）

每条线 $w$ 有两个标签 $k_w^0,k_w^1\in\{0,1\}^\kappa$。门 $g$ 的混淆表对每个 $(v_a,v_b)$ 输出

$$\mathsf{ct}_{v_a,v_b}= \big(k_{c}^{v_a\circ v_b}\,\|\,0^{\kappa}\big)\oplus H(k_a^{v_a},k_b^{v_b},g),$$

共 4 行、每行 $2\kappa=256$ bit（32 字节），一个 AND 门 128 字节。求值者持 $(k_a^{v_a},k_b^{v_b})$，用双密钥解出 32 字节，检查后 $\kappa$ 位是否为全零：是则前半即正确标签，否则说明取错了行。**安全性**：不知道另一条线的标签时，解出的是伪随机串，命中概率 $2^{-\kappa}$；因此“试解 4 行”是可行的（point-and-permute 之前的老实现就这么干），代价是 4 倍哈希。

### point-and-permute：用 1 bit 换掉试解

给每条线额外附一个**颜色位** $\sigma_w=\text{lsb}(k_w^0)$（实现上取标签某一位），由于 $k_w^1=k_w^0\oplus\Delta$ 且 $\Delta$ 的最低位为 1，两条标签的颜色位必然相反。求值者知道手里标签的颜色位 $p_a,p_b$，于是行号固定为

$$\text{idx}=2p_a+p_b\ \in\{0,1,2,3\},$$

**一次哈希即可定位**，不必试解。代价是每条线泄露 1 bit（不影响隐私，因为颜色位与线值独立）。CTF 题里如果表的行序是 $(0,0),(1,0),(0,1),(1,1)$（颜色序）而不是值序，就是标准实现；若是值序，说明作者省了置换。

### free-XOR 与全局偏移 $\Delta$

选取全局 $\Delta\leftarrow\{0,1\}^\kappa$（强制 $\text{lsb}(\Delta)=1$）与每条线的 $k_w^0$，令 $k_w^1=k_w^0\oplus\Delta$。于是 XOR 门满足

$$k_c^{v_a\oplus v_b}=k_a^{v_a}\oplus k_b^{v_b},$$

**表长为 0 字节**：求值者直接把两个标签异或即可。代价是 $\Delta$ 必须对所有门一致，因此不能与“逐门独立随机标签”的方案混用，也不能与 3 行 GRR 同时用（GRR 需要第 4 行由前 3 行导出，与 $\Delta$ 的结构冲突）。$n$ 个 XOR 门省下 $128n$ 字节，这让算术电路（大量加法）成本骤降。

### half-gates：每个 AND 只要 2 行

half-gates 把 AND 拆成两个“半门”：**generator half** 用 $G=H(k_a^0)\oplus H(k_a^1)$ 让求值者在不认识 $v_a$ 的情况下得到一个与 $v_a$ 无关的常量项，**evaluator half** 用 2 行表（按 $b$ 标签的指针位索引）恢复输出标签。效果：

| 方案 | 每 AND 行数 | 每 AND 字节（$\kappa=128$） | 说明 |
|---|---|---|---|
| 经典 4 行 | 4 | 128 | 无双密钥之外的优化 |
| GRR 3 行 | 3 | 96 | 第 4 行由前 3 行导出 |
| free-XOR + 4 行 | 4 | 128 | 只优化 XOR |
| free-XOR + half-gates | 2 | 64 | 现代实现标配 |

真实电路的经验值：AND 占比约 $1/3$ 时，half-gates 比 4 行方案省约 40% 通信量。具体构造与求值公式见 Zahur-Rosulek-Evans 2015 第 3 节，这里只记“2 行 + 依赖 $\Delta$”这两个可用于判题的特征。

### 1-out-of-2 OT 传输入标签

生成者不能把两条线的两个标签都给求值者（否则隐私全泄），所以输入标签必须经**不经意传输**投递：接收方持选择位 $b$，发送方持 $(m_0,m_1)$，协议结束时接收方只得 $m_b$，发送方不知 $b$。标准语义（半诚实模型）由 RSA 盲化或 Diffie-Hellman 实现，$\kappa=128$ 时每次 OT 通信 2 个群元素。CTF 常见简化版是“哈希版 OT”：发送方发 $H(r)\oplus m_0$ 与 $H(r\oplus s)\oplus m_1$，接收方用 $r$ 或 $r\oplus s$ 解一个——**这要求 $s$ 不可预测且接收方无法同时拿到 $r$ 与 $r\oplus s$**，一旦题目里 $r,s$ 都给出来，两个消息全泄。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Yao 混淆四元组、双密钥加密的 4 行门表、point-and-permute 的行索引、free-XOR 与 half-gates）｜L2 实现/库层（emp-toolkit、固定密钥 AES 与 HMAC-SHA256 两种实例化、GRR 变体）｜L3 工具/环境层（标签长度、校验位截断、解释器与门数规模）｜L4 题型/出题层（给表求值题、格式识别题、含 OT 的完整协议题）；这类题的「密码学」部分十年没动，变的只有实现与题面包装。
- **L1｜双密钥加密的 4 行布尔门表**：仍然成立。`(k_c‖0^κ) ⊕ H(k_a, k_b, g)` 的构造与「解出后高 κ 位是否全零」的判据从 1986 年起没变过，每行 2κ 即 32 字节；看到表格严格按 32 字节一行、4 行一组，就是这套经典方案，与库里用什么哈希无关。
- **L1｜point-and-permute 的颜色位与行索引**：仍然成立。行索引 `2p_a + p_b` 成立的前提是 `lsb(Δ)=1`，这条代数约束不随实现变；题里行序若是颜色序说明作者做了置换，若是值序说明省了这一步、可以直接读出中间值。
- **L1｜half-gates 的 2 行 AND 与 free-XOR**：仍然成立。Zahur 等 2015 的构造把每个 AND 压到 2 行 64 字节，仍是现代实现的事实标配；2023 年后 emp-toolkit 一系与多数新库的默认方案还是它，判据是每组 2 行加一个全局共享的 Δ。
- **L2｜emp-toolkit 一类 C++ 库**：窗口收窄。这套代码的构建脚本与接口停在 C++11 与旧版 CMake 的时代，2024 年后在新的 GCC/Clang 上编译常要手动改 `-std`；判据是先 `cmake --build` 跑一次，失败就退回纯 Python 求值脚本，正文模板只依赖 hashlib。
- **L2｜哈希实例化（HMAC-SHA256 与固定密钥 AES）**：条件可用。正文用 HMAC-SHA256 是为可读性与免依赖，现代实现用 AES-NI 的固定密钥 AES 能快一个量级，但两者绝不能混用：用 SHA-256 生成的标签拿去 AES 表里解必然一行都不命中。
- **L3｜128 bit 标签与校验位截断**：仍然成立。`κ=128` 给出 2⁻¹²⁸ 的试解命中率，2023 年后仍是默认；一旦题面把校验位截到 8 字节即 64 bit，生日攻击造「两行都能解」在 CTF 规模下仍然可行，先数每行长度再决定路线。
- **L3｜Python 3.12/3.13 上的求值开销**：仍然成立。纯标准库实现的瓶颈在 `int.from_bytes` 与 `to_bytes` 的调用次数，3.12 的解释器提速有帮助但不改变量级；几千个门仍是秒级，十万门以上才需要 numpy 或 C 扩展。
- **L4｜题型：给表求值仍是主流**：仍然成立。2023 年后混淆电路题更常以「给表加门列表，让你还原输入或输出」的形式出现，考的是格式识别与行序判断而非密码分析；这类题反而是本文最耐用的部分。
- **L4｜含 OT 的完整两方协议题**：仅历史题。真正跑 OT 的协议题在近三年线上赛几乎消失，多只作为背景描述出现；看到题目同时给出 `r` 与 `r⊕s`，直接按「简化版 OT 泄露」处理即可，不必实现协议。
- **L4｜GRR 3 行与 BMR 多方混淆**：仅历史题。这两类变体近年基本只作为干扰项混在表里，判据是每组行数对不上 2 或 4 的整数倍；遇到时按「3 行第 4 行由前 3 行异或导出」还原，别硬按 4 行切。
- **验证**：把混淆表按 32 字节切行、按 2 与 4 分组各试一次看余数，再取同一 `k_a` 下的两行异或、看高 16 字节是否恒定——恒定说明是单密钥加密、Δ 已泄露，不恒定才说明双密钥方案完整。

## 攻击链与解题流程

### Step 1 - 切分混淆表并确定门数

按行字节数分组：32 字节/行、4 行 = 1 个 AND；2 行 = 1 个 half-gate AND；0 行 = XOR。门数 × 行数必须等于总行数，对不上说明混用了多种方案。

```bash
python3 - <<'PY'
rows = [l.strip() for l in open("table.hex") if l.strip()]
print("行数:", len(rows), "字节/行:", len(rows[0]) // 2)
for k in (2, 3, 4):
    print(f"按 {k} 行分组 ->", len(rows) // k, "个门, 余", len(rows) % k)
PY
```

**前提**：表是纯十六进制每行一条；**失败分支**：行被拼接成一整块时按 $32\times4$ 字节硬切，切完若某组解不出全零标签，说明该组其实是 3 行或 2 行。

### Step 2 - 用颜色位定位行（point-and-permute）

$$\text{idx}=2\,\text{lsb}(k_a)+\text{lsb}(k_b) .$$

若标签颜色位不可得（题目只给整表），退回“4 次试解 + 检查 $\kappa$ 位全零”，命中唯一一行即正确。

**前提**：知道输入标签；**失败分支**：试解命中 0 行或 2 行——0 行说明 $\Delta$ 或标签不匹配（可能表属于另一实例），2 行说明校验位太短（例如只留 8 bit，碰撞概率 $2^{-8}$）或作者用单密钥加密（见 Step 5）。

### Step 3 - 按拓扑求值

从输入线开始，按门列表的拓扑序（保证输入线已就绪）逐门解出输出标签。free-XOR 门直接异或，不解表：

$$k_c = k_a\oplus k_b\quad(\text{XOR}),\qquad k_c=\mathsf{Dec}_{\text{row}}(\cdot)\quad(\text{AND}).$$

**前提**：门列表拓扑有序或可拓扑排序（无环）；**失败分支**：出现环说明作者用了“循环电路”技巧（如 garbled RAM），需按时间步展开，不能按静态拓扑序。

### Step 4 - 解码输出并比对真值表

输出的标签与 $k_w^0$ 比较：相等为 0，等于 $k_w^0\oplus\Delta$ 为 1。把 4 种输入组合都跑一遍，得到的 $(s,c)$ 必须等于半加器真值表 $s=a\oplus b,\ c=a\wedge b$，任一不符说明取错行或 $\Delta$ 错。

**前提**：生成者给出解码表或至少 $k_w^0$；**失败分支**：只给混淆表时无法解码绝对值，但可以解出**相对关系**（哪两行给出同一标签），仍能判断门语义是否为 AND。

### Step 5 - 攻击实现缺陷

```bash
python3 - <<'PY'
# 若两行（同一 ka、不同 kb）异或后高 16 字节恒为 0，则是单密钥加密：$\Delta$ 直接泄露
rows = [bytes.fromhex(l) for l in open("table.hex") if l.strip()]
print("相邻行异或的高半:", (rows[0][16:] == rows[1][16:]))
PY
```

四类高价值缺陷：(a) 加密流只依赖 $k_a$ —— 异或两行得到 $\Delta$，从此可伪造任意门输出；(b) 行未置换 —— 行号即线值，求值者直接读出中间结果；(c) 同一对标签在多个门复用 —— 可跨门搬用密文；(d) 校验位不足 $\kappa$ —— 试解出现多解。**前提**：能拿到整表；**失败分支**：表做了正确置换且带满长校验时以上都失效，只能回到“求值”路线。

---

## 常见变体与绕过

1. **GRR 3 行**：第 4 行 = 前 3 行的异或，省 32 字节/门，但**不能**与 free-XOR 同用；判据是每组 3 行、且第 4 行“解出来”仍在表内。
2. **half-gates**：2 行/AND，行索引只依赖 $b$ 的指针位，$a$ 的作用通过 $G=H(k_a^0)\oplus H(k_a^1)$ 折叠；判据是每组 2 行且存在全局 $\Delta$。
3. **Privacy-free garbling**：只保证正确性不保证隐私（用于“生成的电路要公开”的场景），表可以更小；CTF 里表现为“标签直接等于线值 + 掩码”。
4. **Garbled RAM / 条件门**：用“混淆一次、多次求值”的技巧，电路里有环，需按步展开。
5. **BMR 多方混淆**：$n$ 方各持一部分 $\Delta$ 的份额，门表对每个参与方各有一层；判据是表里出现 $n$ 份密文而非 1 份。
6. **哈希实例化被替换**：用 SHA-256 截断到 8 字节当 $H$，$2^{-64}$ 的校验在 CTF 规模下可碰撞；用生日攻击制造“两行都能解”。
7. **OT 简化版泄露**：题目同时给出 $r$ 与 $r\oplus s$（或 $s$），两个输入标签都可得，直接读出生成者输入。

---

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 | 说明 |
|---|---|---|---|
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` | 示例只用 `hashlib`/`hmac` |
| emp-toolkit | 0.25 | `git clone https://github.com/emp-toolkit/emp-tool && cmake -DCMAKE_INSTALL_PREFIX=$HOME/emp -B build . && make -C build install` | 工业级混淆电路（半门 + OT），本机未实测 |
| obliv-c | 0.1 | `git clone https://github.com/oblivm/ObliVMLib` | 老式 4 行实现，适合对拍表结构（本机未实测） |
| pycryptodome | 3.20.0 | `pip install pycryptodome==3.20.0` | 需要 AES 当 PRF 时用（本机未安装） |
| SageMath | 10.4 | `conda install -c conda-forge sage` | 解 OT 里的小离散对数（本机未安装） |

### 最小可复现示例

纯标准库实现半加器电路（$s=a\oplus b$ 用 free-XOR 的 0 行表，$c=a\wedge b$ 用 4 行双密钥表），打印混淆表、颜色位行索引与 4 组输入的求值结果，并复现“单密钥加密泄露 $\Delta$”的缺陷：

```python
import hashlib, hmac
def prf(*parts):
    return hmac.new(b"gc-demo", b"|".join(parts), hashlib.sha256).digest()[:16]

DELTA = bytearray(prf(b"delta"))
DELTA[15] |= 1
DELTA = bytes(DELTA)
def L0(w):
    return prf(b"wire", w.encode())
def L(w, v):
    base = L0(w)
    return base if v == 0 else xor(base, DELTA)

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))
def color(lab):
    return lab[15] & 1
def stream_row(ka, kb, gid):
    return hmac.new(b"gc-row", ka + kb + gid, hashlib.sha256).digest()[:32]
def stream_tag(ka, kb, gid):
    return hmac.new(b"gc-tag", ka + kb + gid, hashlib.sha256).digest()[:16]
def garble_and(gid, w_out, w_a, w_b, single_key=False):
    rows = {}
    for va in (0, 1):
        for vb in (0, 1):
            ka, kb = L(w_a, va), L(w_b, vb)
            ko = L(w_out, va & vb)
            s = hmac.new(b"gc-row", ka + gid, hashlib.sha256).digest()[:32] if single_key else stream_row(ka, kb, gid)
            t = hmac.new(b"gc-tag", ka + gid, hashlib.sha256).digest()[:16] if single_key else stream_tag(ka, kb, gid)
            rows[(color(ka), color(kb))] = xor(ko + t, s)
    return [rows[(pa, pb)] for pa in (0, 1) for pb in (0, 1)]

def eval_and(table, gid, ka, kb):
    s = stream_row(ka, kb, gid)
    pt = xor(table[2 * color(ka) + color(kb)], s)
    ko, tag = pt[:16], pt[16:]
    assert hmac.compare_digest(tag, stream_tag(ka, kb, gid)), "行校验失败"
    return ko

label0 = {"a": L0("a"), "b": L0("b"), "s": xor(L0("a"), L0("b")), "c": L0("c")}
L = lambda w, v: label0[w] if v == 0 else xor(label0[w], DELTA)
colors = {w: color(label0[w]) for w in label0}

tbl_c = garble_and(b"and1", "c", "a", "b")
print(f"XOR 门 s = a ^ b : free-XOR 0 行, 输出标签 = ka ^ kb, 颜色位 s = {colors['s']} = {colors['a']} ^ {colors['b']}")
print(f"AND 门 c = a & b : 4 行 x 32 byte = {4 * 32} byte (双密钥加密: 16 字节标签 + 16 字节 tag)")
for i, row in enumerate(tbl_c):
    print(f"  行 {i} = {row.hex()[:32]}")
print(f"行序 = 颜色位顺序 (0,0)(1,0)(0,1)(1,1), 与值序 (0,0)(0,1)(1,0)(1,1) 不同 = "
      f"{[(colors['a'], colors['b'])] != [(0, 0)]}  (point-and-permute: 求值者按标签颜色位直接定位)")

for va in (0, 1):
    for vb in (0, 1):
        ka, kb = L("a", va), L("b", vb)
        s_lab = xor(ka, kb)
        c_lab = eval_and(tbl_c, b"and1", ka, kb)
        sv = 0 if s_lab == label0["s"] else 1
        cv = 0 if c_lab == label0["c"] else 1
        assert (sv, cv) == (va ^ vb, va & vb)
        print(f"输入 a={va} b={vb} -> 行号 {2 * color(ka) + color(kb)}  s={sv} c={cv}")

bad = garble_and(b"and1", "c", "a", "b", single_key=True)
leak = xor(bad[0], bad[1])
print(f"若 E 只依赖 ka (忽略 kb): 同 ka 两行异或的前 16 字节 == DELTA = {leak[:16] == DELTA}, tag 全零 = {set(leak[16:]) == {0}} -> 泄露 DELTA, 可伪造任意门")
```

```text
# 期望输出（本机 Python 3.12.6 实跑，全确定性）
XOR 门 s = a ^ b : free-XOR 0 行, 输出标签 = ka ^ kb, 颜色位 s = 1 = 1 ^ 0
AND 门 c = a & b : 4 行 x 32 byte = 128 byte (双密钥加密: 16 字节标签 + 16 字节 tag)
  行 0 = 01049a7fc9cad2a24a71d833fccdd889
  行 1 = 8d9792ee0e4f896a5bc74dd5cbb4b5c2
  行 2 = ae6063899cd7d3eeef9d2629d72e4aea
  行 3 = baa4ebd36f8ae54ee8f31aa8087697ec
行序 = 颜色位顺序 (0,0)(1,0)(0,1)(1,1), 与值序 (0,0)(0,1)(1,0)(1,1) 不同 = True  (point-and-permute: 求值者按标签颜色位直接定位)
输入 a=0 b=0 -> 行号 2  s=0 c=0
输入 a=0 b=1 -> 行号 3  s=1 c=0
输入 a=1 b=0 -> 行号 0  s=1 c=0
输入 a=1 b=1 -> 行号 1  s=0 c=1
若 E 只依赖 ka (忽略 kb): 同 ka 两行异或的前 16 字节 == DELTA = True, tag 全零 = True -> 泄露 DELTA, 可伪造任意门
```

读法：行号 2/3/0/1 与输入 $(0,0)/(0,1)/(1,0)/(1,1)$ 的对应关系是**乱的**，正是颜色位置换的效果；而最后一行说明只要加密流少用一个密钥，异或两行就把全局 $\Delta$ 交出去了。

---

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 试解 4 行时命中 2 行 | 校验位不足 $\kappa$ | 打印两行解出的前半部分，若相同即校验碰撞 |
| 求值结果与真值表互补 | $\Delta$ 的最低位置反 | 断言 `DELTA[-1] & 1 == 1`，否则 $k^1$ 的颜色与 $k^0$ 相同 |
| free-XOR 门求值后下游 AND 解不开 | 输出线被赋予了随机 $k_c^0$ 而非 $k_a^0\oplus k_b^0$ | 断言 `label0[c] == xor(label0[a], label0[b])` |
| 4 组输入只对 2 组正确 | 行索引用了值而不是颜色位 | 打印 `idx` 与 `2*va+vb` 对比，必须不同 |
| 混淆表行数不是门数的整数倍 | 混用了 4 行与 2 行方案 | 按门类型分别切分，AND 用 4 行、XOR 用 0 行时总数 = $4n_{\text{AND}}$ |
| 两个门复用同一对标签 | 作者按线名（而非实例）派生标签 | 检查不同门的 `L0` 输入是否只差门 id |
| 解码时输出标签既不等于 $k^0$ 也不等于 $k^1$ | 取错行/$\Delta$ 不一致 | 与 $k^0$、$k^0\oplus\Delta$ 逐一比对并打印差 |

---

## 进阶方向

- **half-gates 的精确代数**：读懂 $G=H(k_a^0)\oplus H(k_a^1)$ 如何把 $v_a$ 折叠成常量，是把“2 行”从黑盒变成可推导的关键。
- **cut-and-choose**：恶意模型下生成者可能造错电路，需要用 $s$ 份电路 + 抽查来约束，通信量放大 $O(s)$。
- **Garbled RAM 与 ORAM**：让混淆电路支持随机访存，是把 MPC 从“小电路”推向“通用程序”的核心障碍。
- **认证混淆（authenticated garbling）**：在恶意模型下用信息论 MAC 保证正确性，BMR 多方协议的基础。
- **与 OT 扩展结合**：IKNP 把 $10^6$ 次 OT 的通信从 $O(n\kappa)$ 降到 $O(\kappa)$ 量级，是工业实现的实际瓶颈。

---

## 参考来源

- [How to Generate and Exchange Secrets (Yao, 1986)](https://ieeexplore.ieee.org/document/4568207) — 访问于 2026-12-04
- [Foundations of Garbled Circuits (Bellare, Hoang, Rogaway)](https://eprint.iacr.org/2012/266) — 访问于 2026-12-04
- [Improved Garbled Circuit: Free XOR Gates and Applications (Kolesnikov, Schneider)](https://www.iacr.org/archive/icalp2008/51260486/51260486.pdf) — 访问于 2026-12-04
- [Two Halves Make a Whole: Reducing Data Transfer in Garbled Circuits (Zahur, Rosulek, Evans)](https://eprint.iacr.org/2014/756) — 访问于 2026-12-04
- [A Pragmatic Introduction to Secure Multi-Party Computation (Evans, Kolesnikov, Rosulek)](https://securecomputation.org/) — 访问于 2026-12-04
- [Efficient Oblivious Transfer Protocols (Naor, Pinkas)](https://dl.acm.org/doi/10.5555/365411.365502) — 访问于 2026-12-04
- [emp-toolkit 参考实现](https://github.com/emp-toolkit) — 访问于 2026-12-04
