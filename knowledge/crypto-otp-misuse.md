---
title: "CTF Crypto - 一次性密码本重用与 crib dragging"
categories: ["crypto"]
topics:
  - "many-time pad：同一密钥流复用后的异或消元"
  - "crib dragging 的手工推导与自动评分搜索"
  - "空格推断与大小写翻转（0x20 判别法）"
  - "多密文逐列密钥流恢复与多数表决"
  - "密钥流偏移、截断复用与流密码 nonce 复用"
signals:
  - "题目给出 2 条以上长度相近的十六进制或 base64 密文，且无 IV/nonce 字段"
  - "密文两两异或后大量字节等于 0x20 或 0x00"
  - "题面出现 many-time pad / two-time pad / 同一密钥加密多次"
  - "加密脚本中 XOR 循环使用同一 key，且 key 长度等于明文长度"
  - "RC4 / ChaCha20 / AES-CTR 在循环内重置计数器或固定 nonce"
  - "已知明文头（flag{、PNG magic、HTTP/1.1）可直接异或出密钥流片段"
  - "密文长度均为同一 key 长度的整数倍且各段首字节分布异常"
load_when: "出现多条密文或同密钥重复加密特征，需要判定是 OTP 重用还是流密码 nonce 复用并恢复明文时加载"
---

# CTF Crypto - 一次性密码本重用与 crib dragging

> **适用版本**：与算法版本无关；适用于手写 XOR 循环、AES-CTR/CFB/OFB、RC4、ChaCha20-Poly1305（固定 nonce）以及 Python `Crypto.Util.strxor` 风格实现
> **最后更新**：2026-12-13
> **覆盖**：异或重用的代数结构、crib dragging 评分、逐列多数表决、密钥流偏移与截断、流密码 nonce 复用、自动化脚本模板
> **参考**：Cryptopals Set 1、xortool、cribdrag、RFC 4086、Wikipedia One-time pad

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

OTP 重用的全部攻击面来自一个恒等式：`C1 ⊕ C2 = P1 ⊕ P2`，密钥流 K 被完全消去。判读顺序固定为「先证明重用 → 再确定偏移 → 最后恢复明文」，不要一拿到密文就开始拖 crib。

### 判据：看到 X 说明 Y（10 条）

1. 两条及以上密文长度接近且题面没有 IV / nonce / counter 字段 → 大概率同一条密钥流被复用，先做两两异或。
2. 两两异或结果中 `0x20` 占比超过 15% → 两侧明文都是英文 ASCII，大量位置是"字母 ⊕ 空格"，可直接定位词边界。
3. 两两异或结果中 `0x00` 占比超过 5% → 两侧明文存在大量相同片段（同一模板、同一 flag 前缀），可肉眼直读明文。
4. 密文长度恰为常数 L 的整数倍 → 不是真 OTP，而是 key 长度 L 的 repeating-key XOR，应走频率分析而非 crib dragging。
5. 每条密文异或后首字节高频为 `0x20` → 各行明文首字符多为空格，说明明文是分行文本（诗、歌词、CSV）。
6. 加密脚本写 `key = os.urandom(len(m))` 且在循环外只生成一次 → 典型 many-time pad；若在循环内生成则是真 OTP，攻击面转为伪随机源可预测。
7. 加密脚本写 `AES.new(key, AES.MODE_CTR, nonce=b'...')` 固定 nonce，或计数器每次从 0 开始 → 流密码 nonce 复用，等价于 OTP 重用。
8. base64 解码后字节全部落在可打印区 → 明文很可能是 base64/hex 文本，频率评分需换成字符集白名单而非字母频率。
9. 题面给出已知明文头（`flag{`、`P K\x03\x04`、`%PDF`、`HTTP/1.1`）→ 直接异或得到密钥流切片，不必拖 crib。
10. 密文条数 ≥ 5 且长度一致 → 用逐列多数表决恢复密钥流，比 crib dragging 稳定一个数量级。

### 决策：看到 X → 下一步做什么（6 条）

- 只有 1 条密文 → 不是重用问题，转 repeating-key XOR 猜长度或 PRNG 种子恢复，本文不适用。
- 2–4 条等长密文 → 两两异或 + crib dragging，优先拖 `flag{`、` the `、` and `。
- ≥ 5 条等长密文 → 直接逐列统计恢复密钥流，再用已知明文回填校验。
- 长度不同但疑似公共前缀 → 对齐到最短长度；偏移未知时枚举 `0..maxlen`，用可打印率挑最优。
- 明文疑似非英文（中文 UTF-8、压缩数据）→ 放弃 `0x20` 判别，改用 UTF-8 合法性与字符集打分。
- 拿到已知明文头 → 先算密钥流切片，再对其它密文批量异或，最后人工补全剩余空缺。

### 补测清单（按序执行，命中即止）

1. 用 `xxd` 确认编码与真实字节长度，排除尾部换行、空格填充造成的长度错位。
2. 所有密文两两异或，统计 `0x20` / `0x00` 占比，选出得分最高的一对。
3. 用这一对做 crib dragging，crib 顺序：`flag{` → ` the ` → ` and ` → 题目主题词。
4. 若 `0x20` 占比高但拖不出，改为逐列多数表决（见核心知识点 3）。
5. 恢复出可读明文后，用已知明文回推密钥流，异或验证其余密文是否全部可打印。
6. 仍失败则检查是否 base64 二次编码、是否每段密文起点有偏移、是否密文尾部被截断。

## 核心知识点

### 1. 异或重用的代数结构

- 加密只有一个式子：`C_i = P_i ⊕ K`，同一 K 复用两次以上即 many-time pad。
- 两两异或：`C_i ⊕ C_j = P_i ⊕ P_j`，与 K 无关，这是全部统计攻击的起点。
- 若两条明文都只含 ASCII 可打印字符，`P_i ⊕ P_j = 0x20` 当且仅当一侧是空格、另一侧是字母。
- 空格与字母异或结果的另一位规律：`ord('a') ⊕ 0x20 = ord('A')`，即非空格侧字符会大小写翻转，可作为"此处必有一空格"的强判据。
- `C_i ⊕ C_j = 0x00` 表示两明文该位置字符完全相同，模板化明文会大量出现这种位置。
- 单条密文无法恢复任何信息，这是 OTP 的信息论安全性；攻击完全来自"同一 K 用两次"。
- 明文若做过压缩或 base64，长度会膨胀且不再满足"空格-字母"配对，统计法失效。
- 判断"是否真 OTP"的唯一方法是看密钥流长度：真 OTP 要求 `len(K) = len(P)` 且每段独立。
- 若 `len(K) < len(P)` 且循环使用，退化为 repeating-key XOR，`C1⊕C2` 中会出现周期结构。
- 异或满足结合律与自反性，故`C ⊕ C = 0`，可用"同密钥不同密文异或"检验复用假设。
- 复用次数越多逐列统计越准：第 `n` 条密文把每列样本数提高到 `n`，错判概率随 `n` 指数下降。
- 密文长度相差超过 16 字节时，短的那条通常被截断，列统计只在前 `min(len)` 字节上有定义。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 两条等长密文 | 异或后 `0x20` 多 | crib dragging 定位空格 |
| 五条以上等长 | 每列可用字符多数 | 逐列恢复密钥流 |
| 密文长度成倍数 | 周期可见 | 转 repeating-key XOR |
| 含已知文件头 | 首字节异或出可读 | 直接取密钥流切片 |
| 明文非 ASCII | 可打印率低 | 换 UTF-8 / 二进制校验 |

```python
# 最小验证：两两异或并统计"空格-字母"证据
from itertools import combinations

def pair_stats(cts):
    for i, j in combinations(range(len(cts)), 2):
        x = bytes(a ^ b for a, b in zip(cts[i], cts[j]))
        zero = x.count(0x00) / len(x)
        space = sum(1 for b in x if b in (0x20,)) / len(x)
        # 空格 xor 字母 的结果本身仍是字母（大小写翻转）
        letters = sum(1 for b in x if chr(b).isalpha()) / len(x)
        print(i, j, f"zero={zero:.2%} space20={space:.2%} alpha={letters:.2%}")
```

### 2. crib dragging 的判读与评分

- 原理：假设明文 1 在偏移 `p` 处出现 crib 片段 `w`，则 `K[p:p+len(w)] = C1[p:p+len(w)] ⊕ w`。
- 用该密钥流片段异或密文 2，若偏移正确，`P2[p:p+len(w)]` 应呈现可读英文。
- 手工拖 crib 的判据是"出现真实单词 + 上下文语法成立"，单看片段可打印率高会误判。
- 自动评分不应只看可打印率（所有错位置的可打印率约 95%，因为异或结果近似随机但落在 0x20–0x7e 的比例约 0.38）。
- 正确评分函数：四元组/五元组对数概率（quadgram log-prob），错位置得分显著低于正确位置。
- crib 长度建议 ≥ 5 字节，低于 4 字节时假阳性爆炸。
- 拖完后立即固定：把已确认的密钥流片段补进 K 的稀疏数组，剩余空洞再用其它密文互拖。
- 当密文只有 2 条时，crib dragging 是唯一可行手段，需要人工反复迭代。
- crib 可以先从"高频功能词"开始：` the `、` and `、`ing `、`tion`、` of `。
- 评分窗口要滑动累加，单点峰值不等于正确，需看整段连续性。

```bash
# 单条密文重复密钥：先猜长度再做频率分析（xortool）
xortool -b -c 20 -l 8 cipher.bin      # -b 二进制模式, -c 20 空格为最常见字符, -l 固定长度
xortool -x -c 20 cipher.bin           # -x 十六进制输入
```

### 3. 多密文列的密钥流恢复与多数表决

- 前提：所有密文等长、同一密钥流、明文同字符集（英文 + 空格）。
- 对每一列 `pos`，把 `{C_0[pos] ⊕ k}` 作为候选明文集合，选使"可打印且属英文字母表"的 k。
- 更稳的做法：把候选 k 代入全部密文，统计该列落在 `[a-zA-Z0-9 ,.]` 的数量，取最大值。
- 5 条以上密文时多数表决准确率极高，偶发错列可由相邻词边界人工修正。
- 明文含数字/标点时，字符集白名单要包含 `0-9` 与常用标点，否则密钥字节会被算错。
- 恢复出的 K 若在某些位置有歧义，用"该位置在其它密文中对应字符是否成词"来消歧。
- 逐列法本质上是对 `P_i[pos]` 的先验分布做最大似然，等价于单字符频率攻击。
- 得到 K 后必须逐条回代验证：`C_i ⊕ K` 全部可打印才算成功，否则说明长度或偏移有误。
- 若某些列始终无法定值，把这些列标为未知，用词典/语言模型补全，而不是硬猜。
- 该方法对大写开头的专有名词、引号内的非英文同样会出错，需要人工复核。

```python
# 逐列多数表决恢复密钥流（明文限定英文+空格）
CHARSET = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ,.'\"!?-")

def recover_keystream(cts):
    n = min(map(len, cts))
    key = bytearray()
    for pos in range(n):
        best_k, best_score = 0, -1
        for k in range(256):
            score = sum(1 for c in cts if (c[pos] ^ k) in CHARSET)
            if score > best_score:
                best_k, best_score = k, score
        key.append(best_k)
    return bytes(key)
```

### 4. 密钥流偏移、截断与长度不齐

- 常见出题手法：每条密文的密钥流起点不同（`K[i:]` 或 `K[offset:]`），直接异或会得到乱码。
- 判定：两两异或后出现"分段可读、段间跳变"，说明存在相对偏移。
- 处理：枚举偏移 `d ∈ [-maxlen, maxlen]`，对 `C2[d:]` 与 `C1` 做异或，选可打印率/评分最高者。
- 若密文被截断（最后一条较短），只能恢复公共长度内的明文，不影响 flag 提取。
- 若密钥流被"重复使用 + 偏移半周期"，等价于带偏移的 repeating-key XOR，需要同时求周期与偏移。
- 若密文含 IV 前缀（前 16 字节为随机 IV），必须先剥离，否则整体错位 16 字节。
- 块模式（CBC 而非 CTR）不适用 OTP 重用，因为同一明文块会得到同一密文块，攻击变为 ECB 模式识别。
- 长度不齐时以最短为基准做列统计，恢复出的密钥流只在前 `min(len)` 字节有效。
- 存在偏移时逐列法会失效，必须先对齐再统计，这是最常见的顺序错误。

### 5. 与流密码 nonce 复用的统一视角

- AES-CTR 的密钥流是 `E_K(counter)`，nonce/counter 复用即密钥流复用，攻击与 OTP 完全相同。
- RC4 无 nonce 概念，WEP 的 IV 复用导致 RC4 密钥流复用，是该攻击的历史原型。
- ChaCha20 的 nonce 是 96 位、counter 从 0 起；若每次加密都从 counter=0 且 nonce 固定，即重用。
- OFB/CFB 模式若 IV 固定也会复用密钥流；CBC 不会（但会泄露相同前缀）。
- 更严重的是 GCM：nonce 复用不仅泄露明文异或，还能恢复 GHASH 密钥 H 并伪造标签。
- 判定脚本复用点：搜索 `nonce =`、`iv =`、`counter =`、`MODE_CTR`、`new(key` 的调用位置是否在循环内。
- 若密钥流来自 `random.getrandbits` / `Math.random` / 时间种子 PRNG，攻击转为预测种子而非统计。
- 已知明文攻击在流密码上等价于"取密钥流切片"，因此协议固定头部（HTTP、TLS 记录头）极其危险。
- 统一结论：任何"密钥流 + 异或"结构，只要密钥流复用一次，就等于 OTP 重用。
- 判定口径：只要能由 `C1 ⊕ C2` 拼出部分可读文本，就证明共享密钥流，无需先知道密钥流本身。

### 6. 伪随机源与密钥流可预测性

- Python `random` 是 Mersenne Twister，624 个 32 位输出可完全恢复内部状态。
- 若密钥流由 `random.randbytes(len(m))` 生成且种子是时间戳，直接爆破 `time.time()` 附近窗口。
- C 语言 `srand(time(NULL)); rand()` 同理，输出可预测，甚至无需 624 个样本。
- `os.urandom` / `secrets` 是真 CSPRNG，此路不通，必须回到重用统计。
- 若密钥流由哈希链生成（`K = H(seed)[:n]`），种子空间小则直接字典爆破，验证方式是"解出明文可打印"。
- 若密钥流是 `hashlib.md5(str(i)).digest()` 拼接，注意块对齐，否则偏移错位。
- 反向验证：真 CSPRNG 生成的密钥流，任意切片的字节分布应均匀，卡方检验不显著。
- 若密钥流由 `H(seed)` 迭代生成（`seed = H(seed)`），泄露一块即可推出全部后续块。
- 若 AES-CTR 的 key 固定但 counter 每次从 0 起，等价于 OTP 重用，直接套本文统计法。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（异或消元与 GCM 认证密钥恢复是否仍成立）｜L2 实现/库层（pycryptodome、cryptography、OpenSSL 的模式默认值）｜L3 工具/环境层（xortool、xxd、Python 编码处理）｜L4 题型/出题层（英文散文还是 base64 与 UTF-8 双层）；本文的 L1 是信息论结论，真正会过期的是「题目还给不给英文可打印明文」。
- **L1｜many-time pad 的 `C1 ⊕ C2 = P1 ⊕ P2`**：仍然成立。密钥流被完全消去是恒等式，与算法、库、平台都无关；只要同一 K 用两次以上攻击面就存在，唯一会变的是后续统计手段而非原理。
- **L1｜`0x20` 判别与大小写翻转**：条件可用。`P_i ⊕ P_j = 0x20` 当且仅当一侧是空格、另一侧是字母，这条只在 ASCII 英文散文上成立；2023 年后题目常给 UTF-8 中文、base64 二次编码或压缩数据，此时要看可打印率与字符集白名单，直接套 `0x20` 占比会得出反向结论。
- **L1｜GCM nonce 复用恢复 GHASH 密钥 `H`**：仍然成立。数学结论不变，拿到 `H` 就能伪造标签；但 OpenSSL 3.x 与 cryptography 的 AEAD 接口不允许复用 nonce，所以这条只在题目自己拼 GHASH、或给固定 nonce 的自实现 AEAD 上成立。
- **L2｜pycryptodome 3.20–3.21（2024）的 `Crypto.Util.strxor`**：仍然成立。`strxor` 与 `strxor_c` 接口未变，仍是两段等长密文异或的最短写法；但两段不等长会直接抛异常，循环异或仍建议用 `bytes(a^b for a,b in zip(...))`。
- **L2｜OpenSSL 3.x 的 legacy provider 与 RC4**：窗口收窄。3.0（2021-09）起 ARC4 移入 legacy provider，`openssl enc -rc4` 在默认配置下报 `unknown cipher`；想复现 WEP 类「RC4 密钥流复用」老题必须显式 `-provider legacy -provider default`，更省事的做法是改用 pycryptodome 的 `ARC4`。
- **L2｜AES-GCM-SIV（RFC 8452）与 OpenSSL 3.2**：条件可用。2023-11 的 OpenSSL 3.2 起支持 AES-GCM-SIV，它抗 nonce 误用，是真实系统对本文攻击的正面修复；CTF 里题目若真用 GCM-SIV，nonce 复用只泄露「明文相同」这一比特，正文的密钥流复用路线失效。
- **L3｜Python 3.13（2024-10）移除 `crypt` 模块**：已失效。`import crypt` 直接 `ModuleNotFoundError`，任何靠 `crypt.crypt()` 做老式散列校验的脚本都要换 `passlib`；纯异或题不受影响，但说明一次环境升级就能整条支线带走。
- **L3｜`xortool` 与 `xxd` 的取证链**：条件可用。`xortool -b -c 20 -l 8` 仍是单密文 repeating-key 的首选，但它假设明文是英文且空格最多；遇到 base64 文本或 UTF-8 要先用 `xxd` 确认真实字节长度与尾部换行，否则长度差一字节就让整条 crib 错位。
- **L4｜题型：从英文散文到多层编码**：窗口收窄。2015–2019 年的题爱给多段英文歌词做 crib dragging，2023 年后更多给 base64 双层、中文 UTF-8、或与 AES-CTR 结构混合的密文；判据仍是先证明重用（两两异或看 `0x00` 与 `0x20` 占比），再决定用 crib 还是逐列统计。
- **L4｜crib dragging 的自动化形态**：仍然成立。手工拖 crib 仍是只有两条密文时的唯一手段，但评分早从可打印率换成四元组对数概率；错位置的可打印率约 0.38，只看可打印率必然假阳性。
- **验证**：`python -c "import Crypto; print(Crypto.__version__)"` 与 `openssl version -a` 对版本，再把所有密文两两异或统计 `0x00` 与 `0x20` 占比，`0x20` 明显高于随机（超过 15%）即本文主路径成立；最后用恢复出的 K 回代，全部密文可打印才算成功。

## 攻击链与解题流程

### Step 1：归一化输入并确认"同密钥流"假设

**目的**：把题面所有密文解成原始字节，确认长度关系与编码层次，避免在错误的输入上做统计。
**命令**：`python -c "import base64,sys;print(base64.b64decode(open('c.txt').read()).hex())"` 或 `xxd -r -p hex.txt > c.bin`；随后 `wc -c` 对比各密文长度。
**失败分支**：长度差异巨大且无公共前缀时，放弃本文方法，改查 PRNG 种子或 repeating-key XOR 周期；若解码报错，先试 hex → base64 → latin-1 三种编码顺序。

### Step 2：两两异或并量化统计证据

**目的**：用 `0x20` / `0x00` 占比判断明文类型与是否真的重用，决定后续走 crib dragging 还是逐列表决。
**命令**：`python pair_stats.py`（上文字节统计脚本），或用 `python -c "from pwn import xor;print(xor(a,b).hex())"` 快速目视。
**失败分支**：若所有组合的 `0x20` 占比都低于 5%，说明明文不是英文文本——改做 UTF-8 合法性检验，或怀疑密钥流起点有偏移，进入 Step 4 的偏移枚举。

### Step 3：用已知明文头或 crib 拿到第一段密钥流

**目的**：把"统计问题"降级为"已知密钥流切片"，这是后续所有解密的杠杆。
**命令**：`python -c "c=bytes.fromhex('...');m=b'flag{';print(bytes(x^y for x,y in zip(c,m)).hex())"`，或 `python cribdrag.py -c c1 c2` 交互式拖动。
**失败分支**：拖不出可读文本时，先确认 crib 语言（可能是中文拼音/西语），再缩短 crib 到 4 字节并改为遍历所有偏移看评分峰值；仍无峰值则回到 Step 2 怀疑偏移。

### Step 4：对齐偏移并批量恢复

**目的**：把密钥流切片推广到全部密文，处理不同起点与截断。
**命令**：`python align.py --ref 0 --offsets 0..64`（枚举偏移，按可打印率排序）；确认偏移后用 `bytes(c[i] ^ k[i])` 逐条解密。
**失败分支**：偏移枚举出现多个等分候选时，用"解密结果是否包含完整单词"裁决；若都不行，检查是否密文前 16 字节是 IV 需剥离。

### Step 5：回代验证并提取 flag

**目的**：证明恢复的密钥流正确，而不是"看起来像英文"的过拟合结果。
**命令**：`python -c "for c in cts: print(bytes(x^y for x,y in zip(c,k)))"`，再 `grep -o 'flag{[^}]*}'`。
**失败分支**：个别位置为乱码时，说明该列有歧义，用相邻词边界修正单字节后重跑；若整段仍乱，回到 Step 3 换 crib 重新锚定。

## 常见变体与绕过

- **真 OTP 但密钥流被截断**：K 只覆盖前 n 字节，后段用同一 K 循环；判据是密文第 n 字节后重新出现可读文本，需按周期切分。
- **repeating-key XOR**：key 短于明文并循环；判据是两两异或结果呈固定周期，改用卡方/汉明距离求 key 长度。
- **密钥流偏移复用**：各密文起点不同；判据是异或结果"前半段可读、后半段跳变"，需枚举偏移。
- **base64 后异或**：明文先 base64 再异或；判据是解密结果只含 `A-Za-z0-9+/=`，且长度是 4 的倍数。
- **UTF-8 中文明文**：`0x20` 判别失效；判据是解密字节序列满足 UTF-8 首字节/续字节规则（`0xE4-0xE9` + `0x80-0xBF`×2）。
- **OTP + 置换**：异或后再按固定置换打乱；判据是列统计全失败但两两异或仍有结构，需先求置换。
- **CTR 计数器重置**：每次加密 counter 从 0 开始；判据是多条密文长度相同且异或后高频可读，等价 many-time pad。
- **PRNG 密钥流**：K 来自 `random` 或 `rand()`；判据是密钥流切片呈明显非随机（周期、低位规律），转状态恢复或种子爆破。
- **密文含 IV/盐前缀**：前 8/16 字节为随机数；判据是首段异或恒乱、从固定偏移起才可读，需剥离。
- **明文分块填充**：每块尾部补齐到固定长度；判据是异或结果按固定步长出现 `0x00` 段，先剔除填充再统计。
- **哈希链密钥流**：`K_i = H(seed || i)` 逐块生成；判据是解密结果按 32/64 字节成段可读，需按块长拼接密钥流后再解。
- **先压缩再异或**：明文经 zlib/gzip 压缩；判据是解密结果高熵且以 `\x1f\x8b` 或 `x\x9c` 开头，直接解压而非套语言模型。

## 工具与脚本模板

- `xortool -b -c 20 -l 8 file`：单密文 repeating-key XOR，`-l` 指定 key 长度，`-b` 二进制模式，`-c` 指定最常见字符（空格=32）。
- `xortool -x file`：输入是十六进制字符串时使用，避免手工 `xxd -r -p`。
- `python cribdrag.py -c c1 c2`：cribdrag 仓库的交互脚本，按提示输入 crib 与偏移，实时显示两侧明文。
- `python cribdrag_xor.py`：同一仓库中最简单的两密文异或拖动版本。
- `python -c "from pwn import xor; print(xor(a,b))"`：pwntools 的异或，支持 bytes/str 混合，快速目视。
- `Crypto.Util.strxor.strxor(a, b)`：pycryptodome 的实现，长度不等时需自己截断。
- `quipqiup`（在线替换密码求解器）：用于判定拖出的片段是否构成真实英文句子。
- `CyberChef → XOR Brute Force`：单字节/多字节密钥暴力，配合 "Magic" 自动识别明文。
- `hashcat -m 14500`：Kerberos 5 的 RC4 复用场景，属于流密码重用的真实世界案例。
- `z3`：把"每列明文属于字符集"写成约束，适合密文少、歧义多的场景。
- `xxd -r -p` / `hexdump -C`：编码转换与字节级核对，排除换行污染。
- `python -m pytest` 风格的自检脚本：把"解密后全部可打印"写成断言，防止过拟合。

```python
#!/usr/bin/env python3
# 依赖：无第三方库（可选 quadgrams.txt 提升准确率）
# 用法：python cribdrag.py c1.bin c2.bin "flag{" 0
import sys

def drag(c1, c2, crib, start=0, span=None):
    span = span or len(c1)
    crib = crib.encode() if isinstance(crib, str) else crib
    hits = []
    for p in range(start, min(span, len(c1) - len(crib) + 1)):
        ks = bytes(a ^ b for a, b in zip(c1[p:p + len(crib)], crib))
        guess = bytes(a ^ b for a, b in zip(ks, c2[p:p + len(crib)]))
        printable = sum(32 <= b < 127 for b in guess) / len(guess)
        if printable > 0.9:
            hits.append((p, printable, guess))
    for p, s, g in sorted(hits, key=lambda t: -t[1]):
        print(f"offset={p} printable={s:.0%} -> {g!r}")
    return hits

if __name__ == "__main__":
    a = open(sys.argv[1], "rb").read()
    b = open(sys.argv[2], "rb").read()
    drag(a, b, sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 0)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 两两异或全是乱码 | 密文起点有偏移或含 IV 前缀 | 枚举 0..64 偏移，按可打印率排序 |
| 解密文本"像英文但不成词" | 只用了可打印率评分，过拟合 | 换 quadgram 对数概率评分 |
| 列统计出现大面积错位 | 密文长度不齐仍按最长统计 | 以最短长度为基准，先对齐 |
| 恢复的 K 有零星错字节 | 明文含数字/标点未进白名单 | 扩充 CHARSET 后重跑该列 |
| 密文长度成倍数却按 OTP 处理 | 实际是 repeating-key XOR | 先求周期，再按列分析 |
| base64 密文解码失败 | 混入了换行/空格或 URL-safe 字符 | 先 `strip()` 并替换 `-_` 为 `+/` |
| 中文明文全部判为乱码 | 用 ASCII 可打印率做判据 | 改 UTF-8 结构校验 |
| CTR 解密结果正确但 tag 校验失败 | 只恢复了明文，未恢复 GHASH 密钥 | 转 GCM nonce 重用攻击 |
| 每 32 字节重复同一段乱码 | 密钥流按块生成但块序错位 | 按块大小重排后再异或 |
| 同一明文两次加密结果不同 | 真的是每次新密钥的 OTP | 停止统计攻击，转 PRNG 或密钥管理漏洞 |
| 恢复的密钥流在列尾突然失真 | 某条密文尾部被填充或截断 | 取公共长度，忽略尾部若干列 |

验证：两两异或中 `0x20` 占比 ≥ 15% 才算"确认是英文 many-time pad"，否则换假设。
验证：恢复的密钥流长度为 `min(len(cts))` 且每字节来自独立列统计，才算"逐列法收敛"。
验证：全部密文回代后可打印率 ≥ 99%，且出现至少一个完整英文单词，才算"密钥流正确"。
验证：`flag{` 匹配位置的左右各 8 字节均为可打印字符，才算"不是巧合命中"。
验证：对同一份数据换一种 crib 起点重跑，结果一致，才算"锚点稳定"。
验证：偏移枚举的最优解与次优解可打印率差距 ≥ 10%，才算"偏移唯一"。

## 进阶方向

- 用字符级 n-gram 语言模型（kenlm / 自建 quadgram 表）替代可打印率，量化 crib 拖动的假阳性率。
- 研究 `0x20` 判别在 UTF-8 中文下的替代统计量：UTF-8 首字节高 4 位分布（`0xE` 占比）。
- 把逐列表决形式化为带约束的最大似然，用动态规划在"词典可分词"约束下求解整句。
- 复现 WEP RC4 IV 复用攻击，验证"密钥流复用 + 已知 802.11 头部"能在多少帧内恢复明文。
- 构造 GCM nonce 重用的完整链路：从明文异或到恢复 H，再到伪造任意密文的 tag。
- 测试 `random.randbytes` 种子爆破的搜索空间与时间成本，给出可复用的爆破脚本骨架。
- 研究"部分密钥流泄露 + 明文语言模型"的联合解码（类似维吉尼亚的 EM 算法）。
- 用自动语言模型替代人工 crib 做多密文联合解码，量化"最少几条密文才能唯一确定明文"。

## 参考来源

- Cryptopals Set 1 Challenge 6：repeating-key XOR 与汉明距离求 key 长度，https://cryptopals.com/sets/1/challenges/6 （访问于 2026-12-13）
- xortool：单字节/多字节 XOR 分析工具，https://github.com/hellman/xortool （访问于 2026-12-13）
- cribdrag：两密文 crib 拖动脚本，https://github.com/SpiderLabs/cribdrag （访问于 2026-12-13）
- Wikipedia：One-time pad，密钥复用导致完全破解的经典论述，https://en.wikipedia.org/wiki/One-time_pad （访问于 2026-12-13）
- Wikipedia：XOR cipher，异或密码的代数性质，https://en.wikipedia.org/wiki/XOR_cipher （访问于 2026-12-13）
- Wikipedia：Keystream，流密码密钥流与 nonce 的关系，https://en.wikipedia.org/wiki/Keystream （访问于 2026-12-13）
- RFC 4086：Randomness Requirements for Security，密钥流来源的可预测性要求，https://www.rfc-editor.org/rfc/rfc4086 （访问于 2026-12-13）
