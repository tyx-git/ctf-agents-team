---
title: CTF Crypto - 国密实战：SM9 标识密码、ZUC 流密码与 SM2/SM3/SM4 互操作
categories:
  - crypto
topics:
  - SM9 IBE 与签名结构
  - SM9 主密钥与用户私钥
  - 双线性对与 BN 曲线
  - ZUC 结构与初始化
  - EIA3/EEA3 完整性算法
  - SM2/SM3/SM4 参数与互操作
signals:
  - SM9 / hid / Ppub
  - 标识密码 IBE
  - ZUC / EEA3 / EIA3
  - 31 位 LFSR
  - SM3 IV 7380166f
  - SM4 FK CK
  - 双线性对 BN 曲线
load_when: 题目出现 SM9 主密钥/用户私钥/签名对、ZUC 密钥流或 EEA3/EIA3、SM2/SM3/SM4 常量，需要恢复密钥、伪造签名或复现国密算法。
---

# CTF Crypto - 国密实战：SM9 标识密码、ZUC 流密码与 SM2/SM3/SM4 互操作

> **适用版本**: Python 3.8+、GmSSL 3.x（`gmssl` CLI/库）、SageMath 9.x+（配对片段，需实测）
> **最后更新**: 2026-12-03
> **覆盖**: SM9 密钥体系与签名/加密代数式、配对与 BN 曲线、hid 与 KDF 细节、ZUC 结构与初始化、EEA3/EIA3、SM2/SM3/SM4 参数速查与互操作
> **参考**: GM/T 0044（SM9）、GB/T 32918（SM2）、GB/T 32905（SM3）、GB/T 32907（SM4）、3GPP TS 35.221（EEA3/EIA3）、RFC 8998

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
- 出现 `SM9`、`Ppub`、`hid`、`ds_A`、`g = e(P1, Ppub)`、`H1(ID||hid, N)`，或"标识/ID 即公钥"的密钥派生。
- 代码里有双线性对：`pairing`、`e(P, Q)`、`GT`、`F_p^12`、`BN`、`R-ate`，域特征为 256-bit 素数。
- 出现 `SM4` 的 32 轮 + `FK/CK` 常量，或 `SM3` 的 IV `7380166f 4914b2b9`。
- 16 个 31-bit 状态单元、`& 0x7FFFFFFF`、轮转、两张 256 项 S 表（`S0`/`S1`）→ ZUC；输出 4 字节 tag → EIA3。
- 题目给"主密钥 + 用户 ID"或"签名 (h, S)"三元组，要求伪造/解出明文。

**5 分钟检查清单**
```bash
grep -rnE "SM9|Ppub|hid|pairing|ZUC|EEA3|EIA3" . 2>/dev/null | head -30
gmssl version 2>/dev/null; xxd -l 64 -g 1 cipher.bin
```
```python
data = open('cipher.bin','rb').read()
print(len(data), len(data) % 16, data[:40].hex())
# SM9 密文 = C1(65B) ‖ C3(32B) ‖ C2；SM4-CBC 长度是 16 的倍数
print(len(data) == 65 + 32 + (len(data)-97))
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 密文前 65 字节以 `04` 开头 | SM9 密文 `C1`（未压缩点） | 按 `C1‖C3‖C2` 切分 |
| 公钥是 G2 上的点、签名 65 或 33 字节 | SM9 签名 `(h, S)` | `h` 为 32 字节标量，`S` 为 G1 点 |
| `hid` 为 `0x01/0x02/0x03` | 签名/交换/加密 | 用错会私钥不匹配 |
| `ks` 很小或被复用 | 私钥可预测 | 直接算 `ds = ks/(h1+ks)·P1` |
| 出现 `7380166f` | SM3 | 查 `T_j`、`P0/P1` 实现错误 |
| 32 轮 + 4 个 `CK` 常量 | SM4 | 检查 `L'` 与 `CK` 生成 |
| 16 个 31-bit 单元 | ZUC | 先核对初始化 32 拍 |
| EIA3 tag 不对但密钥流对 | MAC 层比特序错误 | 检查 COUNT/BEARER/LENGTH 打包 |

## 核心知识点

### 1. SM2/SM3/SM4 参数速查

**SM2 曲线**（256-bit，`y²=x³+ax+b`）：

| 参数 | 值 |
| --- | --- |
| `p` | `FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF` |
| `a` | `p-3` |
| `b` | `28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93` |
| `n` | `FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123` |
| `Gx` | `32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7` |
| `Gy` | `BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0` |

**SM3**：256-bit 输出，IV `7380166f 4914b2b9 172442d7 da8a0600 a96f30bc 163138aa e38dee4d b0fb0e4e`；常量 `T_j = 79cc4519`（`0≤j≤15`）、`7a879d8a`（`16≤j≤63`）；`P0(x)=x⊕(x<<<9)⊕(x<<<17)`、`P1(x)=x⊕(x<<<15)⊕(x<<<23)`；压缩后 `V_{i+1}=ABCDEFGH ⊕ V_i`。

**SM4**：128-bit 分组、32 轮；`FK = A3B1BAC6 56AA3350 677D9197 B27022DC`；`CK` 由 `ck_{i,j} = (4i+j)·7 mod 256` 逐字节生成；轮函数 `T(x)=L(τ(x))`，`L(B)=B⊕(B<<<2)⊕(B<<<10)⊕(B<<<18)⊕(B<<<24)`，密钥扩展用 `L'(B)=B⊕(B<<<13)⊕(B<<<23)`。

**互操作**：RFC 8998 把三者装进 TLS 1.3（`TLS_SM4_GCM_SM3`/`TLS_SM4_CCM_SM3`），握手用 SM2 签名。

### 2. SM9 密钥体系

`G1`、`G2`、`GT` 为素数阶 `N` 的群，`e: G1×G2→GT` 为双线性对，`P1∈G1`、`P2∈G2` 为生成元。曲线是 BN 型（`p = 36t⁴+36t³+24t²+6t+1`，嵌入次数 12，`GT ⊂ F_p^12`）。

| 用途 | 主密钥 | 主公钥 | `hid` |
| --- | --- | --- | --- |
| 签名 | `ks` | `Ppub-s = ks·P2`（G2） | `0x01` |
| 密钥交换 | `ke` | `Ppub-e = ke·P2` | `0x02` |
| 加密 | `ke` | `Ppub-e = ke·P1`（G1） | `0x03` |

用户私钥：`h1 = H1(ID ‖ hid, N)`，`ds_A = ks/(h1+ks)·P1`（G1 上）。哈希到标量：`H1/H2` 均输出 `[1, N-1]` 内的值。

### 3. SM9 签名与验签

签名（`M`、`ds_A`）：

1. `g = e(P1, Ppub-s)`；`r ← [1,N-1]`；`w = g^r`
2. `h = H2(M ‖ w, N)`；`l = (r - h) mod N`（`l=0` 重来）
3. `S = l·ds_A`；输出 `(h, S)`

验签：

1. `g = e(P1, Ppub-s)`；`t = g^h`
2. `h1 = H1(ID ‖ hid, N)`；`P = h1·P2 + Ppub-s`
3. `u = e(S, P)`；`w' = u·t`；检查 `H2(M ‖ w') == h`

正确性来自 `e(S,P) = e(l·ds, h1P2+Ppub-s) = e(P1,P2)^{l}`，与 `t = g^h` 相乘后恰好还原 `g^r`。**注意 `g` 里的 `P1` 必须与 `S` 同群（G1）**，把 `e(P1, ·)` 写成 `e(P2, ·)` 是最常见的实现错误。

### 4. SM9 加密

加密（`M`、`ID_B`）：

1. `h1 = H1(ID_B ‖ hid, N)`；`Q_B = h1·P1 + Ppub-e`；`g = e(Ppub-e, P2)`
2. `r ← [1,N-1]`；`C1 = r·Q_B`；`w = g^r`
3. `K = KDF(C1 ‖ w ‖ ID_B, klen)`，拆成 `K1`（加密密钥）与 `K2`（MAC 密钥）
4. `C2 = M ⊕ K1`；`C3` 为绑定 `(C1, C2)` 的哈希；输出 `C = C1 ‖ C3 ‖ C2`

解密：`w' = e(C1, ds_B)`，重算 `K` 与 `M = C2 ⊕ K1` 并校验 `C3`。**`KDF` 输入顺序与 `C3` 拼接在不同实现间有差异，落地前对照 GM/T 0044.4 或 GmSSL（需核实）**。

### 5. ZUC 结构

三层：**LFSR**（16 个 31-bit 单元，模 `2^31-1`）→ **比特重组 BR**（拼出 4 个 32-bit 字 `X0..X3`）→ **非线性函数 F**（两个 32-bit 记忆 `R1,R2` + 两张 8×8 S 盒 `S0,S1`）。

- 反馈：`s16 = (2^15·s15 + 2^17·s13 + 2^21·s10 + 2^20·s4 + (1+2^8)·s0) mod (2^31-1)`，再左旋 1 位。
- `F`：`W = X0⊕R1⊕R2`；`W1 = R1+X1`；`W2 = R2⊕X2`；`R1 = S(L1(W1l‖W2h))`，`R2 = S(L2(W2l‖W1h))`；`L1(x)=x⊕(x<<<2)⊕(x<<<10)⊕(x<<<18)⊕(x<<<24)`，`L2(x)=x⊕(x<<<8)⊕(x<<<14)⊕(x<<<22)⊕(x<<<30)`。
- 每拍输出 `X3 ⊕ W` 作为 32-bit 密钥流字。
- 初始化：`s_i = k_i<<23 | D<<8 | iv_i`（`k_i`/`iv_i` 8-bit，`D` 为 15-bit 常数，取值见 TS 35.221 §4.2），装入后跑 32 拍并丢弃 F 输出。
- ZUC-256：256-bit key、最长 184-bit IV，`d_i` 改为 7-bit 常数，S 盒与初始化流程也有调整。

### 6. EEA3/EIA3 与判定表

- **EEA3**：ZUC 密钥流与明文逐位异或，加解密同一操作。
- **EIA3**：32-bit MAC。把 `COUNT(32) ‖ BEARER(5) ‖ DIRECTION(1) ‖ LENGTH(bit)` 打包为首块，逐 32-bit 块与密钥流异或/累加，末块按比特长度截断并做 `mod 2^32` 加法；**比特序（MSB-first、1-indexed）与末块处理是最大坑**。

| 已知 | 未知 | 攻法 |
| --- | --- | --- |
| SM9 主密钥 `ks` | 用户私钥 | 直接按公式算 `ds_A` |
| 明文/密文对 + 密钥流前若干字 | ZUC key | 逆推 LFSR 状态（需 ≥ 若干拍输出） |
| 同一 IV、不同消息的两条 EIA3 tag | `K2`/密钥流 | 消去公共项，恢复首块掩码 |
| SM4 单比特故障密文 | 最后一轮密钥 | DFA 按列暴力 4 字节 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（GM/T 0044 的 SM9、GM/T 0001 与 3GPP TS 35.221 的 ZUC 是否仍现行）｜L2 实现/库层（GmSSL 3.x、SageMath 配对、Python 绑定覆盖到哪）｜L3 工具/环境层（TLCP 与 RFC 8998 双轨、OpenSSL 缺 SM9、解析工具缺解析器）｜L4 题型/出题层（完整复现算法还是只给一段 CLI 输出加部分参数）。
- **L1｜SM9（GM/T 0044）的密钥体系与签名式**：仍然成立。`hid` 取 `0x01`/`0x02`/`0x03` 的分工、`h1 = H1(ID||hid, N)`、`ds_A = ks/(h1+ks)·P1`、`g = e(P1, Ppub)` 全是标准固定式，2016 年后未修订；OpenSSL 主线至今不含 SM9，所以真实栈侧没有实现，只剩 GmSSL 与题目自写配对。
- **L1｜SM9 主密钥过小或复用**：仍然成立。`ks` 取值小、或被多套会话复用属于密钥生成缺陷，不是算法问题，`h1` 一算就能反解用户私钥；这条与库版本完全无关，2023 年后的题仍按同一建模出。
- **L2｜GmSSL 3.x**：条件可用。GmSSL 的 CLI 与 libgmssl 提供 SM9 的签名/加密以及 ZUC 的 EEA3/EIA3，是复现国密的默认工具；但它是 C 库，Python 侧要走绑定包，本批标注的 gmssl-python 3.2.x 覆盖 SM2/SM3/SM4/ZUC，SM9 是否可用要以包内实际模块与版本说明为准。
- **L2｜SageMath 做 SM9 配对**：窗口收窄。Sage 10.7（2025-08）仍不内置 SM9 的 BN 参数与 R-ate 配对，手搓 `F_p^12` 与 Miller 循环在 256 位 `p` 下非常慢；实战要么用题目给好的配对片段，要么直接调 GmSSL，不要在 Sage 里从零实现。
- **L1｜ZUC（GM/T 0001 与 3GPP TS 35.221）**：仍然成立。16 个 31-bit 状态单元的三层结构自 2011 年冻结，5G 继续沿用 128-NEA3/128-NIA3，标准侧没有替换计划；本文的 32 拍初始化与比特打包顺序仍是唯一高频易错点。
- **L2｜ZUC 实现的比特序差异**：条件可用。同一密钥流在不同实现里常因 COUNT/BEARER/DIRECTION/LENGTH 的打包顺序不同而对不上，EIA3 的 tag 更依赖比特序；判据是先只跑纯密钥流的官方测试向量，对上了再查 MAC 层，不要一上来就调 MAC。
- **L3｜SM3 的库支持**：仍然成立。OpenSSL 1.1.1 起有 `EVP_sm3`，3.x 在 default provider，`openssl dgst -sm3` 可直接算；与 GB/T 32905 对表时看 IV `7380166f 4914b2b9` 即可，`T_j` 与 `P0`/`P1` 的常数自标准发布以来未变。
- **L3｜TLCP 与 RFC 8998 的双轨**：窗口收窄。GM/T 0024 的 TLCP 是双证书加类 TLS 1.2 流程，RFC 8998（2019-08）是 TLS 1.3 单证书加 SM2 签名与 SM4-GCM，2023 年后新流量多走后者；解析前先看 record 层版本号，决定按哪套解，混着解只会得到乱码。
- **L3｜OpenSSL 侧缺 SM9 旁路**：已失效。`openssl` 的 3.x 与 4.0 系列都没有 SM9 的公开接口，想在 OpenSSL 里验 SM9 签名这条路不存在；要么 GmSSL，要么自己按标准实现，本题的识别清单里“看到 pairing/GT/F_p^12”就应立刻换工具链。
- **L4｜题型迁移**：仍然成立但更稀缺。SM9 与 ZUC 在国赛与强网杯里约占国密题的两成，2023 年后更多以“给一段 CLI 输出加部分参数”出现，考的是先复现标准再找实现缺陷，而不是完整实现一遍算法。
- **验证**：先 `gmssl version` 与 `python -c "import gmssl; print(gmssl.__version__)"` 对齐工具，再对同一段数据分别跑 `gmssl sm3` 与 `openssl dgst -sm3`，两个摘要一致说明系统侧 SM3 可用；SM9 则用官方测试向量跑一次签名与验签，通过才说明配对参数没抄错。

## 攻击链与解题流程

### Step 1：判定算法族与数据布局

先看长度与常量：`65+32+n` 像 SM9 密文；`32+65` 像 SM9 签名；`16 的倍数` 像 SM4；纯密钥流题看是否 128-bit key + IV 的 ZUC。失败分支：长度对不上 → 可能带 ASN.1/DER 封装（转 `crypto-asn1-der-parsing.md`）。

```python
def guess(b):
    n = len(b)
    if n >= 97 and b[0] == 0x04:
        return 'SM9 ciphertext (C1 65B)'
    if n in (65, 33):
        return 'SM2/SM9 point or (h,S) chunk'
    if n % 16 == 0:
        return 'SM4 block mode'
    return f'key stream? len={n}'
print(guess(open('cipher.bin','rb').read()))
```

### Step 2：SM9 用户私钥直算

只要拿到 `ks` 与 `ID`，用户私钥是确定性的，不需要任何攻击：

```python
# 伪代码：h1 = H1(ID||hid) in [1,N-1]
h1 = H1(ID + bytes([0x01]), N)
ds = (ks * pow((h1 + ks) % N, -1, N)) % N      # 标量部分
dsA = ds * P1                                   # G1 上的点
print(dsA.xy()[0])
```
失败分支：`(h1+ks) % N == 0` 时该 ID 不可用；若 `Ppub` 在 G2 却配 `hid=0x03`，说明群与 `hid` 用错。

### Step 3：用私钥伪造签名

```python
# 拿到 dsA 后：任选 r，算 w = g^r，h = H2(M||w)，S = (r-h)·dsA
g = pairing(P1, Ppub_s)
r = randint(1, N-1)
w = g ** r
h = int.from_bytes(sm3(M + gt_bytes(w)), 'big') % N
S = ((r - h) % N) * dsA
sig = h.to_bytes(32, 'big') + encode_g1(S)
print(sig.hex()[:64])
```
关键：`H2` 的输入是 `M ‖ w` 的**比特串**，`w` 的编码（`GT` 元素的 12×32 字节或压缩形式）必须与题目一致，否则 `h` 对不上。

### Step 4：ZUC 密钥流复现与状态恢复

```python
# 结构骨架（S0/S1、常量 D 需按标准填）
def zuc_init(key, iv):
    s = [(key[i] << 23 | (D << 8) | iv[i]) & 0x7FFFFFFF for i in range(16)]
    for _ in range(32):
        s = lfsr_step(s); x = bit_reorg(s); w = F(x)   # F 输出丢弃
    return s

def zuc_stream(s, n):
    out = []
    for _ in range(n):
        x = bit_reorg(s); out.append((x[3] ^ F(x)) & 0xFFFFFFFF); s = lfsr_step(s)
    return out
print([hex(v) for v in zuc_stream(zuc_init(k, iv), 4)])
```
已知密钥流片段时的恢复：每个 32-bit 字给出 `X3 ⊕ W` 的约束，配合 `R1,R2` 的状态方程可建关于 16 个 31-bit 单元的方程组；变量远多于单字约束，通常要几十拍输出才可唯一解（需实测）。

### Step 5：EIA3 的比特序对齐

末尾不足 32 bit 的块要**左对齐补零**（`0b1011` 长度 4 → `0xB0000000`），按 `LENGTH` 截断后再 `mod 2^32` 累加。若密钥流正确而 tag 不对，90% 是 `COUNT/BEARER/DIRECTION/LENGTH` 的位宽或首块比特序错了。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| SM9 密钥交换（`hid=0x02`） | 双方用 `g^{rA·rB}` 类式子，注意 `Ppub-e` 所在群 |
| SM9 与其他 IBE 混用 | 若签名式是 `H(ID)` 直接当公钥，可能只是简化 IBE，不是 SM9 |
| SM2 签名 `(r,s)` | 与 SM9 完全不同，别把 64 字节当 `(h,S)` |
| SM4 白盒/查表实现 | 转 `crypto-whitebox.md` |
| ZUC-128 vs ZUC-256 | `d_i` 位宽、S 盒、初始化拍数不同 |
| EEA3 只加密不完整性 | 可做比特翻转/重放 |
| 题目自造"国密变体" | 常量对但轮数/字节序被改，先用已知向量自检 |

## 工具与脚本模板

**SM3 最小实现骨架**

```python
IV = [0x7380166f,0x4914b2b9,0x172442d7,0xda8a0600,
      0xa96f30bc,0x163138aa,0xe38dee4d,0xb0fb0e4e]
def rotl(x, n): return ((x << n) | (x >> (32-n))) & 0xFFFFFFFF
def p0(x): return x ^ rotl(x,9) ^ rotl(x,17)
def p1(x): return x ^ rotl(x,15) ^ rotl(x,23)
def ff(j,x,y,z): return (x^y^z) if j < 16 else ((x&y)|(x&z)|(y&z))
def gg(j,x,y,z): return (x^y^z) if j < 16 else ((x&y)|(~x&z)&0xFFFFFFFF)
print(hex(p0(0x12345678)), hex(p1(0x12345678)))
```

**SM4 单轮（验证 `L` 与 `L'`）**

```python
def sm4_T(b, sbox):
    t = (sbox[b>>24]<<24)|(sbox[(b>>16)&0xFF]<<16)|(sbox[(b>>8)&0xFF]<<8)|sbox[b&0xFF]
    return t ^ rotl(t,2) ^ rotl(t,10) ^ rotl(t,18) ^ rotl(t,24)
def sm4_Tp(b, sbox):
    t = (sbox[b>>24]<<24)|(sbox[(b>>16)&0xFF]<<16)|(sbox[(b>>8)&0xFF]<<8)|sbox[b&0xFF]
    return t ^ rotl(t,13) ^ rotl(t,23)
```

**GmSSL 交叉验证**

```bash
gmssl sm3 -in msg.bin            # SM3 摘要
gmssl sm4 -cbc -key 0123... -iv ... -in pt.bin -out ct.bin
gmssl sm9 -sign -id alice -master_key ... -in msg.bin   # 参数名随版本，需实测
```

**需实测**：`gmssl` 子命令与参数名随版本变化；SM9 的 `GT` 编码（12×32 字节）与 `H2` 输入必须与题目逐字节一致。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| SM9 签名与加密的 `Ppub` 群搞混 | 验签恒失败 | 签名用 G2 的 `Ppub-s`，加密用 G1 的 `Ppub-e` |
| `hid` 用错 | 私钥对不上 | 签名 `0x01`、交换 `0x02`、加密 `0x03` |
| `H1/H2` 输出含 0 | 运算退化 | 输出域是 `[1, N-1]`，不是 `[0, N-1]` |
| `C1` 未压缩点解析错 | `e(C1, ds)` 报错 | 65 字节以 `04` 开头，先取 `x‖y` |
| `w` 的编码不一致 | `h` 对不上 | 用题目同一套 `GT` 序列化 |
| ZUC 初始化少跑拍 | 密钥流全错 | 装填后跑满 32 拍且丢弃输出 |
| LFSR 用普通模加 | 状态越界 | 模 `2^31-1` 且左旋 1 |
| EIA3 末块右对齐 | tag 错 | 左对齐补零后按 LENGTH 截断 |
| SM4 `CK` 手抄错 | 中间轮发散 | 用 `(4i+j)*7 mod 256` 生成 |

**如何确认假设**

1. 用标准测试向量自检：SM3("abc")、SM4 单块加密、ZUC 的官方测试例（TS 35.221 附录）。
2. SM9 自检用"自己生成主密钥→派生私钥→签名→验签"闭环，先跑通再攻题目。
3. 伪造签名必须通过题目自带的验签函数，而不是自己重写的近似版。

## 进阶方向

- SM9 配对实现：`R-ate`、`F_p^12` 塔式扩张、`GT` 压缩编码。
- SM9 的 CCA 安全性依赖与 `C3`/`KDF` 的绑定强度（历史上有过实现层绕过）。
- ZUC 的猜测-确定攻击与状态恢复复杂度（对标准参数不现实，对缩参题目可行）。
- SM2 的 `k` 复用与 `r/s` 相关性（与 ECDSA 同构，转 `crypto-ecc.md`）。

## 参考来源

- [RFC 8998: ShangMi (SM) Cipher Suites for TLS 1.3](https://www.rfc-editor.org/info/rfc8998) — 访问于 2026-12-03
- [The SM9 Cryptographic Schemes（eprint 2017/117）](https://eprint.iacr.org/2017/117.pdf) — 访问于 2026-12-03
- [GM/T 0044.1 SM9 标识密码算法 第 1 部分：总则（英文版 PDF）](http://www.gmbz.org.cn/upload/2025-01-23/1737625691994053970.pdf) — 访问于 2026-12-03
- [密码行业标准化技术委员会：GM/T 0044-2016 英文文本发布公告](http://www.gmbz.org.cn/main/postDetail.html?id=20250123174859) — 访问于 2026-12-03
- [3GPP TS 35.221: EEA3 & EIA3 规范（ETS/ETSI 发布版）](https://www.etsi.org/deliver/etsi_TS/135200_135299/135221/19.00.00_60/ts_135221v190000p.pdf) — 访问于 2026-12-03
- [Specification of the 3GPP Confidentiality and Integrity Algorithms EEA3/EIA3（ZUC v1.6）](https://www.gsma.com/solutions-and-impact/technologies/security/wp-content/uploads/2019/05/eea3eia3zucv16.pdf) — 访问于 2026-12-03
- [The ZUC-256 Stream Cipher（eprint 2020/1046）](https://eprint.iacr.org/2020/1046.pdf) — 访问于 2026-12-03
- [guanzhi/GmSSL：SM2/SM3/SM4/SM9 开源实现](https://github.com/guanzhi/GmSSL) — 访问于 2026-12-03
