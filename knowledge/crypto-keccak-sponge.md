---
title: "CTF Crypto - Keccak 海绵结构与长度扩展替代"
categories: ["crypto"]
topics:
  - "1600 位状态与 θ/ρ/π/χ/ι 五步置换"
  - "rate/capacity 与 absorbing/squeezing 范式"
  - "pad10*1 与 0x06/0x1F 域分隔差异"
  - "海绵结构为何没有经典长度扩展，何时又能扩展"
  - "容量、原像与碰撞的复杂度边界"
signals:
  - "题目要求对 Keccak/SHA-3 做「长度扩展」或给出可拼接的哈希"
  - "代码里出现自定义 rate/capacity，如 rate=8 或 capacity=32"
  - "哈希实现暴露内部 1600 位状态或允许设置轮数"
  - "同一输入在 sha3_256 与 keccak256 下结果不同但长度相同"
  - "padding 字节出现 0x06 / 0x1F / 0x01 差异，或有自定义 pad 函数"
  - "题目基于 Keccak-f[200]/[400] 等窄状态做原像或碰撞"
  - "Ethereum 场景需要 keccak256 而非 NIST SHA3-256"
load_when: "目标使用 SHA-3/SHAKE/Keccak 或自称海绵结构，需要判断能否扩展、碰撞或在弱参数下求原像时加载"
---

# CTF Crypto - Keccak 海绵结构与长度扩展替代

> **适用版本**：Keccak-f[1600] 原始提交（2008–2012）与 FIPS 202 定稿（2015）差异；SHA-3/SHAKE 全系列；Ethereum keccak256（0x01 padding）；窄状态 Keccak-f[200]/[400] 自定义实现
> **最后更新**：2026-12-13
> **覆盖**：五步置换细节、rate/capacity 参数表、padding 与域分隔、长度扩展的适用性分析、弱容量攻击、可复用实现骨架
> **参考**：FIPS 202、Keccak 官方参考实现、XKCP、NIST SP 800-185、hashlib 文档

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

海绵结构与 Merkle–Damgård 的根本差别在于：**内部状态比输出宽，输出只取 rate 部分**。这决定了长度扩展能不能做。

### 判据：看到 X 说明 Y（10 条）

1. 题目要求"给定 H(secret||msg) 求 H(secret||msg||pad||ext)" → 先确认是不是 SHA-3：若是 MD5/SHA-1/SHA-256 直接 hashpumpy，若是 SHA-3 基本不成立。
2. 代码里 `rate` 与 `capacity` 可配置，且 `capacity` 很小（如 32、64 位）→ 碰撞可用生日攻击，复杂度 `2^(c/2)` 而非 `2^(n/2)`。
3. 实现中出现 `state[0:rate]` 被直接输出、或函数返回整个 `state` → 内部状态泄露，可逆推并继续吸收，等价于长度扩展。
4. 同一字符串在 `sha3_256` 与 `keccak256` 下结果不同 → 域分隔字节差异（`0x06` vs `0x01`），题目若混用即可能构造"同串不同哈希"绕过比对。
5. 出现 `Keccak-f[200]`、`Keccak-p[400]` 或"轮数 = 12"之类字样 → 窄状态/削减轮数，原像与碰撞均有可行攻击。
6. padding 函数手写且允许消息以 `0x80` 结尾 → 需检查是否与 pad10*1 冲突，可能构造双 padding 碰撞。
7. 输出被截断到 < rate 字节（如 SHAKE 只取 16 字节）→ 属于正常 XOF 用法，不构成弱点；但若题目把截断输出当 MAC，安全强度受限于输出长度。
8. 题目把 `hashlib.shake_128(msg).digest(32)` 当"加密" → XOF 无密钥，任何人可重算，属于误用而非密码分析。
9. 存在 `for i in range(rounds)` 且 `rounds` 从输入派生 → 轮数可被压到 1–2 轮，此时线性化/代数攻击可行。
10. 密文/摘要长度是 32 字节且题面提 Ethereum、Solidity、`abi.encodePacked` → 十有八九是 keccak256（0x01），不是 NIST SHA3-256。

### 决策：看到 X → 下一步做什么（6 条）

- 标准 SHA3-256 + 长度扩展需求 → 判定不可行，转而找"隐藏状态泄露"或"MAC 用了 H(key||msg) 且容量不足"。
- 自定义小 capacity → 直接算 `2^(c/2)` 碰撞成本，若 < 2^32 用生日脚本硬打。
- 状态可读 → 直接 dump state，按 padding 规则继续吸收后缀，重算摘要。
- 轮数可配 → 把轮数降到 1，把输出写成状态的线性/低次方程组，用 z3 或手算求逆。
- 域分隔可疑 → 分别用 0x01 与 0x06 计算，看哪个能通过服务端校验。
- 出现 SHAKE → 检查是否被当 KDF/PRF；若是，转为"输出长度是否足够、是否能预测后续输出块"。

### 补测清单（按序执行，命中即止）

1. 用官方测试向量核对实现：`SHA3-256("")` 应为 `a7ffc6f8...f8434a`，`keccak256("")` 应为 `c5d24601...5a470`。
2. 检查 `rate` 字节数是否等于 `(1600 - capacity)/8`，以及是否按 rate 分块吸收。
3. 打印第一块吸收后的 state，确认吸收是 XOR 到前 rate 字节而非整体替换。
4. 检查 padding 末字节是否 `|= 0x80`，首字节是否为 `0x06`（SHA-3）或 `0x1F`（SHAKE）。
5. 若题目给了中间状态或多次调用，验证 `state ⊕ block` 后再置换是否与实现一致。
6. 对削减轮数版本，构造 1 轮逆置换并验证能否从输出还原输入。

## 核心知识点

### 1. 状态布局与五个变换

- 状态是 5×5×64 = 1600 位的三维数组，记 `A[x][y][z]`，`x,y ∈ [0,5)`，`z ∈ [0,64)`。
- 一个 lane 是 64 位（固定 z），一个 plane 是 5×5 个 lane 的切片（固定 y），一个 slice 是 5 个 lane（固定 z 的 5×5 平面）。
- θ 步：`C[x] = A[x,0] ⊕ A[x,1] ⊕ ... ⊕ A[x,4]`，再 `D[x] = C[x-1] ⊕ ROT(C[x+1], 1)`，最后 `A[x,y] ^= D[x]`。
- ρ 步：对每个 lane 做循环左移，偏移由固定表给出：`(x,y)=(0,0)=0, (1,0)=1, (2,0)=62, (3,0)=28, (4,0)=27, (0,1)=36, (1,1)=44, (2,1)=6`。
- π 步：`B[y][2x+3y] = A[x][y]`，只换位置不改值，是全置换中的"洗牌"。
- χ 步：`A[x,y] = B[x,y] ⊕ ((NOT B[x+1,y]) AND B[x+2,y])`，这是唯一的非线性来源。
- ι 步：`A[0,0] ^= RC[round]`，24 个轮常数，首三个为 `0x0000000000000001`、`0x0000000000008082`、`0x800000000000808A`。
- Keccak-f[b] 的轮数公式：`nr = 12 + 2*log2(b/25)`；b=1600 时 `12 + 2*6 = 24` 轮。
- 五步中只有 χ 提供非线性，其余全为 GF(2) 上的线性运算，因此削减到 1–2 轮时可用线性代数直接求逆。
- lane 的字节序是小端：lane 内 `z=0` 对应最低位，序列化时按 little-endian 输出。
- 状态可视为 25 个 64 位字，C 实现常用 `uint64_t A[25]`，索引 `A[x + 5*y]`。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 拿到完整 state | 25 个 64 位字可读 | 按 padding 续吸收 |
| 只有 rate 输出 | 输出长度 = rate | 不可扩展，转碰撞 |
| 轮数可配 | `rounds < 24` | 线性化求逆 |
| capacity ≤ 64 | 参数表可见 | 生日攻击碰撞 |
| padding 自定义 | 末字节非 0x80 | 检查双 padding |

```python
# 依赖：无。最小 Keccak-f[1600] 轮函数，便于在题解中验证置换方向
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
      0x8000000080008000, 0x000000000000808B, 0x0000000080000001]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M = (1 << 64) - 1

def rotl(v, n):
    return ((v << n) | (v >> (64 - n))) & M if n else v

def keccak_round(A, rc):
    C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
    D = [C[(x - 1) % 5] ^ rotl(C[(x + 1) % 5], 1) for x in range(5)]
    A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
    B = [[0] * 5 for _ in range(5)]
    for x in range(5):
        for y in range(5):
            B[y][(2 * x + 3 * y) % 5] = rotl(A[x][y], ROT[x][y])
    A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)]
         for x in range(5)]
    A[0][0] ^= rc
    return A
```

### 2. rate/capacity 与吸收/挤出

- 参数关系恒为 `r + c = 1600`（b=1600 时），`r` 以比特计，字节数 `r/8`。
- 标准参数：SHA3-224 `r=1152,c=448`；SHA3-256 `r=1088,c=512`；SHA3-384 `r=832,c=768`；SHA3-512 `r=576,c=1024`。
- XOF 参数：SHAKE128 `r=1344,c=256`；SHAKE256 `r=1088,c=512`；后者的容量与 SHA3-256 相同。
- 吸收：明文按 `r/8` 字节分块，每块 XOR 进 state 的前 `r/8` 字节，然后整体 `Keccak-f`。
- 挤出：输出 `r/8` 字节后若还需要，再跑一次 `Keccak-f` 继续输出，不重置状态。
- 因此 SHAKE 的多次 `digest` 调用必须"续着状态挤"，重新 `shake_128(msg)` 才是从头开始。
- 安全性上界：碰撞 `2^(c/2)`，原像 `2^min(c/2, n)`（n 为输出长度），这是海绵结构的一般界。
- SHA3-256 的 `c=512` 意味着碰撞界 2^256，与输出长度一致；而 SHAKE128 的 `c=256` 只有 128 位碰撞安全。
- 容量决定"隐藏状态"的熵：攻击者最多看到 `r` 位输出，剩下 `c` 位不可见，这是长度扩展失效的根本原因。
- rate 越大吞吐越高但容量越小，CTF 中刻意把 rate 调到 8 字节、capacity 调到 1592 位的实现，安全性并未提升（仍受 `2^(c/2)` 上界约束但实际实现可能有 bug）。
- 若 `c=0`（rate=1600），每次输出就是完整状态，任何人可逆置换回上一状态，长度扩展立即成立。
- 若 `r` 不是 8 的倍数（例如 `r=1084`），实现必须按位吸收，这类"非字节对齐 rate"极易写出错位的吸收代码。
- 输出长度不是 `r` 的整数倍时，最后一个输出块只取前缀，其余字节丢弃且不影响状态。

```python
# 依赖：hashlib。确认 SHAKE 的挤出语义与长度
import hashlib
h = hashlib.shake_128(b"abc")
print(h.hexdigest(16))          # 前 16 字节
h2 = hashlib.shake_128(b"abc")
print(h2.hexdigest(32)[:32])    # 与上一行前 16 字节一致：XOF 前缀性质
print(hashlib.sha3_256(b"").hexdigest())
# a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
```

### 3. padding 与域分隔：0x06 / 0x1F / 0x01

- 海绵的填充是 `pad10*1`：先补一个 `1` 位，补若干 `0`，最后补一个 `1` 位，使总长成为 rate 的整数倍。
- 字节层面表现为：首字节 `|= 0x06`（SHA-3，域分隔后缀 `01`），最后字节 `|= 0x80`。
- SHAKE 的域分隔后缀是 `1111`，首字节为 `0x1F`；cSHAKE/KMAC 用 `0x04` 派生。
- 原始 Keccak 提交版本（Ethereum 的 keccak256）后缀为 `0x01`，这就是与 NIST SHA3 唯一的实质差异。
- 因此 `keccak256("")` = `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`，而 `SHA3-256("")` 是 `a7ffc6f8...f8434a`。
- 边界情形：当消息长度恰好使 `len % r == r-1` 时，`0x06` 与 `0x80` 落在同一字节，变成 `0x86`，这是实现最常见的手写 bug。
- 另一边界：消息长度 `len % r == 0` 时仍需额外一整块 padding，不能跳过。
- 双 padding 碰撞的前提是"padding 可分辨性"被破坏，例如实现允许消息自带 `0x80` 结尾又不做转义。
- 域分隔的意义：同一置换在不同后缀下是不同函数，混用即产生"同串不同哈希"，可用于绕过相等性检查。
- `0x06` 的位序要按 LSB-first 理解：`0x06 = 0b00000110`，最低两位是 `10`，即"补 1 再补 0"之后接后缀 `01`。

### 4. 为什么长度扩展不适用，何时又适用

- Merkle–Damgård 可扩展的前提是"输出就是下一次的链值"；海绵只输出 rate 部分，capacity 部分永远隐藏。
- 攻击者若想续算，必须知道完整 1600 位状态；仅凭 `r` 位输出无法补出 `c` 位。
- 即使强行猜 capacity，成本是 `2^c`，对 SHA3-256 是 `2^512`，不可行。
- 但海绵有另一种"扩展"：若把 `H(key||msg)` 当 MAC，伪造复杂度约为 `2^(c/2)`（长度扩展的替代攻击）。
- 这就是为什么 SHA3 系 MAC 必须用 HMAC 构造或 KMAC，而不能直接前缀密钥。
- 真正的长度扩展出现在三类降级实现：`c=0`、状态泄露、以及"只用了置换的前 r 位且把 r 位当链值"的自定义协议。
- 若协议自己实现 `new_state = state[:r] || zeros` 再吸收下一块，等于把容量清零，长度扩展重新成立。
- 若能读到中间 state（例如服务端返回调试信息、或题目给了 `state` 变量），直接按 padding 续吸收即可，无需猜。
- 对 XOF 而言，"扩展"是设计特性：任何人都能要更多输出字节，所以 XOF 输出不能当认证标签。
- 判定口诀：**看得到 c 位就能扩展，看不到就只能碰撞/原像**。
- 若实现把 capacity 写死为 0 却又保留标准 padding，扩展成本从 `2^512` 直接降到 0。

### 5. 容量、原像与碰撞的可达边界

- 通用碰撞界 `2^(c/2)`：c=512 → 2^256；c=256 → 2^128；c=64 → 2^32（可打）；c=32 → 2^16（秒破）。
- 通用原像界 `2^min(c/2, n)`；截断输出到 n 位时，原像难度不会超过 `2^n`。
- 多目标原像（many-target）把成本除以目标数，CTF 中若服务端有大量已知哈希，可降难度。
- 若轮数削减到 1 轮，χ 的非线性被削弱为单轮，可用 GF(2) 高斯消元求逆（约 1600 个未知量）。
- 2 轮时仍可用代数方法（Gröbner / 线性化），3 轮以上基本只能暴力。
- 窄状态 Keccak-f[200]（b=200，lane 8 位，5×5×8）在 CTF 中常用于"手算友好"的原像题，状态仅 25 字节。
- 窄状态下输出常取全部 25 字节，此时 capacity 依赖参数；若 r=200、c=0，逆置换即可还原。
- 若实现把"摘要"定义为 `state[:8]`，则实际安全强度只有 64 位碰撞，题目往往期望生日攻击。
- 存在"差分碰撞"路线：对 2 轮 Keccak 构造确定性差分，成本远低于通用生日界。
- 实践中先算清 `2^(c/2)` 与题目给的时间预算，再决定是写碰撞脚本还是找实现 bug。
- 输出被截断到 16 字节时，碰撞界仍是 `2^(c/2)`，但原像界降到 `2^128`，题目常借此降低暴力成本。

### 6. 实现差异与参数化 Keccak

- `hashlib` 只提供 NIST SHA-3 与 SHAKE，不提供原始 Keccak；算 keccak256 必须用 pycryptodome 或 eth-hash。
- pycryptodome：`Crypto.Hash.keccak.new(digest_bits=256)`，对应 0x01 padding。
- `pysha3` 已停止维护，Python 3.11+ 上安装常失败，优先用 pycryptodome 或 `eth_hash.auto.keccak`。
- OpenSSL 3.x 提供 `openssl dgst -sha3-256`、`-shake128`，不提供 keccak256。
- XKCP 提供 `KeccakSponge` 与 `KeccakP-1600` 参考实现，可编译成 CLI 做交叉验证。
- `keccak-tiny` 是单文件 C 实现，常被嵌入合约/固件，读它可确认 padding 与 lane 序。
- Solidity 的 `keccak256(abi.encodePacked(a, b))` 存在"打包歧义"，两个不同参数组合可能拼出同一字节串，这是应用层漏洞而非哈希漏洞。
- JavaScript 的 `ethers.utils.keccak256` 与 Node `crypto.createHash('sha3-256')` 结果不同，混用即 bug。
- 小端 lane 序在跨语言复现时最容易错：C 的 `uint64_t` 直接 memcpy 到字节数组就是 little-endian，Python 的 `int.to_bytes(8,'little')` 才一致。
- 轮常数表若少写一位，24 轮里只有 `ι` 出错，表现为"大部分测试向量对、少数不对"，很难查。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FIPS 202 的置换、rate/capacity 与域分隔是否变动）｜L2 实现/库层（hashlib、pycryptodome、OpenSSL 是否提供 0x01 变体）｜L3 工具/环境层（Python 版本、第三方 sha3 包、Ethereum 工具链）｜L4 题型/出题层（长度扩展、窄状态、削减轮数题还出不出现）；越靠 L1 越稳定，越靠 L3 越容易被一次依赖升级带走。
- **L1｜海绵结构对经典长度扩展的免疫**：仍然成立。SHA3-256 的 capacity 为 512 位，攻击者只看得到 rate 的 1088 位输出，续算必须补出 512 位隐藏状态；FIPS 202（2015 定稿）至今未改参数，正文第 4 节的“不可扩展”判定可直接照用，遇到 hashpumpy 思路应停手转去找状态泄露或弱 capacity。
- **L1｜0x06/0x1F/0x01 三种域分隔**：仍然成立。SHA-3 的 `0x06`、SHAKE 的 `0x1F`、Ethereum keccak256 的 `0x01` 在 2023–2026 的主流实现中都没有变化，`sha3_256` 与 `keccak256` 对同一输入仍输出不同摘要；题面混用两者时，按正文第 3 节分别试算是成本最低的判据。
- **L2｜hashlib 的 SHA3/SHAKE 接口**：仍然成立。Python 3.13（2024-10）的 `hashlib.sha3_256` 与 `shake_128().hexdigest(n)` 语义未变，XOF 仍按“续着状态挤”工作，正文用前缀性质验证 SHAKE 的脚本无需修改；`hashlib.new("keccak256")` 从来不存在，需要 0x01 时退到 pycryptodome。
- **L2｜pycryptodome 的 Crypto.Hash.keccak**：仍然成立。3.20（2024-05）与 3.21 仍同时提供 `Crypto.Hash.SHA3_256`（0x06）与 `Crypto.Hash.keccak`（0x01），Ethereum 场景必须用后者；从 pycrypto 迁来的老脚本若把 `keccak` 换成 `sha3_256`，摘要会整体错位。
- **L2｜pysha3 与旧 sha3 包**：已失效。pysha3 1.0.2 自 2017 年后停更，Python 3.11 起在多数平台上无法直接编译安装，2023 年后新建环境应直接用 hashlib 或 pycryptodome；正文里 `import sha3` 的骨架只适用于旧镜像。
- **L3｜OpenSSL 命令行只有 FIPS 202 变体**：条件可用。OpenSSL 3.4（2024-10）的 `openssl dgst -sha3-256` 走 0x06 填充，没有 keccak256；做 Ethereum 题要用 pycryptodome 或 eth 工具链复算，拿 openssl 的输出比对只会得到“永远不一致”的结论。
- **L3｜窄状态与削减轮数的自定义实现**：条件可用。Keccak-f[200]/[400] 与 `rounds` 可配的实现不在任何标准库里，仍要按正文的轮常数与 ρ 偏移表手写；b=200 时 lane 只有 8 位、轮数为 18，照抄 64 位版本会直接算错，先按 `12+2·log2(b/25)` 核对轮数。
- **L4｜“对 SHA3 做长度扩展”类题**：仅历史题。把 SHA3 当 Merkle–Damgård 结构、套 hashpumpy 的题早已不是主流，2023 年后同类题面真正考的是状态泄露、弱 capacity 或域分隔混用；看到 `sha3` 与 `hashpumpy` 同时出现，先怀疑题目实际用的是 SHA-256。
- **L4｜Ethereum keccak256 题型**：仍然成立。Solidity 与 `abi.encodePacked` 场景固定使用 0x01 版本，2024-03 的 Dencun 升级只改 blob 与预编译，没有动 keccak256 本身；题面给 32 字节摘要且提到合约时，优先按 keccak256 复算而不是 SHA3-256。
- **验证**：先跑 `python -c "import hashlib;print(hashlib.sha3_256(b'').hexdigest())"` 应得 `a7ffc6f8…f8434a`，再用 pycryptodome 对空串算 keccak256 应得 `c5d24601…5a470`；两条都过说明环境同时具备 0x06 与 0x01 两条路径，最后用 `openssl dgst -sha3-256` 对同一文件比对，确认命令行没有被包装成 Keccak。

## 攻击链与解题流程

### Step 1：确定算法身份与参数

**目的**：先分清是 NIST SHA-3、原始 Keccak、SHAKE 还是自定义海绵，避免在错误的 padding 上做无用功。
**命令**：`python -c "import hashlib;print(hashlib.sha3_256(b'').hexdigest())"` 与 `python -c "from Crypto.Hash import keccak;print(keccak.new(digest_bits=256,data=b'').hexdigest())"` 对比空串结果。
**失败分支**：两者都算不出题面给的值时，说明是自定义实现——去读源码里的 `rate`、`capacity`、`rounds`、`pad` 四个变量，而不是继续猜。

### Step 2：还原 rate/capacity 与分块方式

**目的**：确定每块多少字节、XOR 到哪些字节、置换在哪一步调用。
**命令**：`grep -n "rate\|capacity\|for i in range(0, len" src.py`，再手工对一块数据复算 state。
**失败分支**：源码不可得时，用长度扫描法：喂 0 到 2r 字节的输入，观察输出在哪个长度突变（padding 边界），由此推断 r。

### Step 3：判定攻击类型（扩展 / 碰撞 / 原像 / 误用）

**目的**：把"能不能打"量化成具体复杂度，决定是否值得写脚本。
**命令**：`python -c "print(2**(c/2))"` 估算碰撞成本；对照题目时间预算与内存预算。
**失败分支**：`2^(c/2)` 远超预算时，转为找实现 bug（状态泄露、padding 冲突、域分隔混用），或检查是否存在"哈希前截断/拼接"逻辑错误。

### Step 4：实现攻击并本地自测

**目的**：先在本地复现目标实现的同一函数，确保攻击在已知输入上成立，再打远程。
**命令**：写 `mykeccak.py` 复用上文 `keccak_round`，与 pycryptodome 对拍 100 组随机输入：`assert mine(x) == ref(x)`。
**失败分支**：对拍失败时逐字节比对第一块吸收后的 state，90% 的错误来自 lane 端序或 `0x06` 与 `0x80` 的合并字节。

### Step 5：交付并验证

**目的**：确认恢复出的明文/伪造摘要能被服务端接受，而不是自洽的错误结果。
**命令**：`python solve.py --remote host:port` 后 `grep -o 'flag{[^}]*}'`；离线题则用题目给的校验函数反算。
**失败分支**：服务端拒绝时，检查是否还需满足长度约束或 JSON 编码；若摘要长度不符，回到 Step 2 确认是否被截断输出。

## 常见变体与绕过

- **c=0 海绵**：rate 等于状态宽度；判据是输出长度等于 25 字节（窄状态）或 200 字节，此时逆置换即可扩展。
- **状态泄露型**：题目返回中间 state 或调试信息；判据是返回值长度 > rate 且高位呈现非随机结构，可直接续吸收。
- **削减轮数**：`rounds=1/2`；判据是雪崩效应极弱（改 1 比特输出只变少数位），用线性代数求逆。
- **窄状态 Keccak-f[200]**：lane 仅 8 位；判据是状态 25 字节、轮数 18，手算可行，适合原像题。
- **域分隔混用**：keccak256 与 sha3_256 混用；判据是同串两哈希都出现且被比较，可构造"双身份"绕过。
- **padding 冲突**：消息自带 `0x80` 结尾且实现不转义；判据是两条不同消息摘要相同，构造双 padding 碰撞。
- **截断输出当 MAC**：只取 8 字节做认证；判据是标签长度 8，伪造成本 2^64 但多目标可降到 2^32。
- **XOF 当加密**：`shake_128(key).digest(len)` 当流密码；判据是同一 key 下输出可重算，属密钥流复用，转 OTP 重用攻击。
- **HMAC-SHA3 误写成 H(key||msg)**：判据是代码里没有 ipad/opad，改用长度扩展替代攻击（2^(c/2)）。
- **Solidity 打包歧义**：`abi.encodePacked` 拼接变长参数；判据是两组合法参数产生同一字节串，构造哈希碰撞绕过白名单。
- **非字节对齐 rate**：`r` 非 8 的倍数；判据是吸收按位而非按字节，异或位置需用位偏移计算而非字节下标。

## 工具与脚本模板

- `hashlib.sha3_256 / sha3_512 / shake_128 / shake_256`：NIST 标准实现，注意 `shake.digest(n)` 的 n 是字节数。
- `Crypto.Hash.keccak.new(digest_bits=256, data=...)`：pycryptodome 的原始 Keccak（0x01 padding）。
- `eth_hash.auto.keccak`：Ethereum 生态的 keccak256，与 Solidity 完全一致。
- `openssl dgst -sha3-256 file`：命令行快速校验，不支持 keccak256。
- XKCP 的 `KeccakSpongeWidth1600`：官方参考实现，可编译为 CLI 对拍。
- `keccak-tiny`：单文件 C 实现，适合审计嵌入式/合约场景。
- `hashpumpy`：仅支持 MD5/SHA-1/SHA-256 的长度扩展，用于**排除** SHA-3 场景。
- `hash_extender`：同上，MD 族专用；对 SHA-3 会给出错误结果，可作为反例验证。
- `z3`：把 1–2 轮 Keccak 写成位向量约束，求原像或状态。
- `sage`：GF(2) 线性系统求解，用于削减轮数的逆置换。
- `CyberChef`：`SHA3`/`Keccak` 两个操作并列，可直观看到 0x01 与 0x06 的差异。
- `xxd -g 1`：核对 lane 端序与 padding 末字节。

```python
#!/usr/bin/env python3
# 依赖：pycryptodome（pip install pycryptodome）
# 用途：区分 keccak256 与 sha3_256，并对拍自实现
import hashlib
from Crypto.Hash import keccak

def k256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()

def s256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()

if __name__ == "__main__":
    print("keccak256('') =", k256(b"").hex())
    print("sha3_256('')  =", s256(b"").hex())
    for msg in (b"", b"abc", b"a" * 135, b"a" * 136, b"a" * 137):
        print(len(msg), k256(msg).hex()[:16], s256(msg).hex()[:16])
    # 关键断言：两者必须不同（padding 0x01 vs 0x06）
    assert k256(b"abc") != s256(b"abc")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 自实现与库结果不一致但长度正确 | lane 端序写反（大端 vs 小端） | 用 `int.to_bytes(8,'little')` 逐 lane 序列化 |
| 只有部分测试向量错误 | 轮常数表缺项或 ρ 偏移表抄错 | 用官方 24 个 RC 全表逐项核对 |
| 长度 135/136 字节时结果异常 | padding 合并字节 `0x86` 未处理 | 单独测试 `len % r == r-1` 的边界 |
| 长度扩展脚本"成功"但服务端拒绝 | SHA-3 不存在经典扩展，结果自洽但错误 | 改判为状态泄露或 MAC 误用 |
| keccak256 与 sha3_256 混用 | 只差 padding 首字节 0x01/0x06 | 用空串测试向量区分 |
| SHAKE 多次调用结果不一致 | 每次重新创建对象，未续状态 | 同一对象连续 `digest` |
| 窄状态实现轮数算错 | `12 + 2*log2(b/25)` 记成固定 24 | 按 b 重算，b=200 时为 18 轮 |
| 碰撞脚本跑不出来 | 按 `2^(n/2)` 估成本，实际应按 `2^(c/2)` | 先读 capacity 再估复杂度 |
| 非字节对齐 rate 下结果错位 | 吸收按字节处理，忽略位偏移 | 改用位数组，或先补齐到字节边界再吸收 |

验证：自实现与 pycryptodome 在 100 组随机输入上逐字节一致，才算"置换正确"。
验证：`keccak256("")` 等于 `c5d24601...5a470`，才算"padding 是 0x01"。
验证：对 `len % r == r-1` 的输入单独跑通，才算"padding 边界正确"。
验证：碰撞脚本产出的两条消息在目标实现上摘要相同且在本地复算相同，才算"碰撞有效"。
验证：恢复的 state 经过一次 `Keccak-f` 后与目标输出一致，才算"状态还原正确"。
验证：削减轮数攻击在本地 1 轮实现上 100% 成功率，才可外推到远程。

## 进阶方向

- 实现 Keccak-f[200] 的完整 18 轮并测量 1/2 轮代数攻击的实际 Groebner 基规模与耗时。
- 构造 c=32 的碰撞脚本，量化生日攻击的内存-时间权衡，并给出可跑通的 C 实现。
- 研究"海绵 MAC 伪造界 `2^(c/2)`"的具体攻击，验证在 c=256 时能否用多目标把成本降到 2^64。
- 复现 Solidity `abi.encodePacked` 歧义导致的白名单绕过，给出最小合约与 PoC。
- 分析 LCM/Keccak 类"轻量海绵"在 CTF 中的参数弱化（rate 过小、轮数过少）与实际攻击成本。
- 对比 cSHAKE/KMAC 的域分隔编码，构造"同密钥不同用途"的交叉协议攻击实验。
- 研究 XOF 输出前缀性质在"承诺方案"中的误用（先泄露前 16 字节再要求隐藏）。
- 构造非字节对齐 rate 的参考实现并与 XKCP 对拍，量化位偏移 bug 的检出率。
- 对比 c=0、c=32、c=256 三档在相同轮数下的实际攻击耗时，画出"参数-成本"曲线。

## 参考来源

- NIST FIPS 202：SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions，https://csrc.nist.gov/pubs/fips/202/final （访问于 2026-12-13）
- Keccak 官方主页：海绵结构、Keccak-f 族与参考文档索引，https://keccak.team/keccak.html （访问于 2026-12-13）
- NIST SP 800-185：cSHAKE、KMAC、TupleHash、ParallelHash 规范，https://csrc.nist.gov/pubs/sp/800/185/final （访问于 2026-12-13）
- XKCP：eXtended Keccak Code Package 参考实现，https://github.com/XKCP/XKCP （访问于 2026-12-13）
- Python 标准库 hashlib：sha3_* 与 shake_* 接口说明，https://docs.python.org/3/library/hashlib.html （访问于 2026-12-13）
- PyCryptodome 文档：keccak 与 SHA3 模块的差异，https://www.pycryptodome.org/ （访问于 2026-12-13）
- Wikipedia：SHA-3，标准化历程与 Keccak 原始提交的差异，https://en.wikipedia.org/wiki/SHA-3 （访问于 2026-12-13）
- Wikipedia：Sponge function，吸收/挤出范式与安全性界，https://en.wikipedia.org/wiki/Sponge_function （访问于 2026-12-13）
