---
title: BIP39/32/44 助记词与 HD 钱包：熵校验、种子派生与爆破面
categories: ["crypto"]
topics:
  - BIP39 熵/校验位分配与 2048 词表
  - PBKDF2-HMAC-SHA512 助记词到种子
  - BIP32 主密钥 HMAC "Bitcoin seed" 与 CKD
  - 硬化派生、xprv/xpub 序列化与路径
  - secp256k1 公钥、地址与私钥恢复
  - 弱随机、重复 nonce、助记词部分泄漏的爆破面
signals:
  - bip39
  - bip32
  - hd wallet
  - mnemonic
  - xprv
  - secp256k1
  - derivation path
  - weak entropy
load_when: 题目给出助记词、xprv/xpub、派生路径、部分单词缺损，或地址对应私钥需从弱随机/重复 nonce 爆破恢复时加载。
---

# BIP39/32/44 助记词与 HD 钱包：熵校验、种子派生与爆破面

> **适用版本**: BIP39/BIP32/BIP44 现行规范、python-mnemonic、eth-account v0.11+、web3.py 7.x、Node 20
> **最后更新**: 2026-12-04
> **覆盖**: 熵与校验位分配、2048 词表、PBKDF2 参数、BIP32 主密钥与 CKD 公式、硬化派生、xprv/xpub 78 字节结构、路径语义、四类爆破面、纯 python 复现
> **参考**: 见文末「参考来源」，核心为 bitcoin/bips 仓库的 BIP-0039 与 BIP-0032 原文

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

**第一信号**：

- 题面出现 12/15/18/21/24 个英文单词，或给出 `abandon abandon ... about` 这类词表片段。
- 出现 `xprv...`、`xpub...`、`tprv...`、`zprv...` 这类 111 字符 Base58 串。
- 出现路径写法 `m/44'/60'/0'/0/0`、`m/84'/0'/0'`，或 `44H`、`60H` 硬化标记。
- 给出 `0x` + 40 位十六进制地址，或 secp256k1 压缩公钥 `02...` / `03...`。
- 提到 metamask、trust wallet、keystore v3、`web3.eth.accounts.privateKeyToAccount`。

5 分钟检查清单：

```bash
grep -rnoE '\b([a-z]{3,8} ){11,23}[a-z]{3,8}\b' . | head        # 找助记词
grep -rnoE '(xprv|xpub|tprv|tpub|zprv|zpub)[1-9A-HJ-NP-Za-km-z]{100,}' . | head
grep -rnoE "m(/[0-9]+'?)+" . | head                            # 派生路径
grep -rnoE '0x[0-9a-fA-F]{40}' . | head                         # 地址
grep -rniE 'mnemonic|pbkdf2|bip32|bip39|secp256k1|keccak' . | head -20
```

现象 → 推断表：

| 现象 | 推断 |
| --- | --- |
| 12 词但最后一个词校验不过 | 校验位被改过，按 4 bit 校验枚举末词即可 |
| 缺 1–2 个词 | 词表 2048 项，补全空间 2048^k，可暴力 |
| 给了 xpub 且路径全非硬化 | 可派生所有子公钥，配合泄漏的子私钥反推父私钥 |
| 地址有但无私钥 | 弱随机 / nonce 复用 / 私钥空间被人为缩小 |
| 多条签名共享同一 r | ECDSA nonce 复用，直接解出私钥 |
| 出现 passphrase 但未知 | passphrase 不影响校验位，只能爆破 PBKDF2 |
| keystore JSON 且 `kdf: scrypt` | 弱密码，走离线字典 |

## 核心知识点

### 1. BIP39 熵、校验位与词表

初始熵 `ENT ∈ {128,160,192,224,256}` bit，校验位 `CS = ENT/32`，助记词数 `MS = (ENT+CS)/11`：

| ENT | CS | ENT+CS | MS |
| --- | --- | --- | --- |
| 128 | 4 | 132 | 12 |
| 160 | 5 | 165 | 15 |
| 192 | 6 | 198 | 18 |
| 224 | 7 | 231 | 21 |
| 256 | 8 | 264 | 24 |

流程：`entropy → SHA256(entropy) 取前 CS bit 拼到末尾 → 每 11 bit 取 0..2047 索引 → 查 2048 词表`。词表按字典序排列、前 4 字母唯一，可用二分或 trie 反查；必须是 UTF-8 NFKD。

关键性质：**校验位只有 4–8 bit**，1/256 的随机错误会被漏过且无法纠错。这决定了「末词枚举」在 CTF 里几乎总能秒杀 12 词题 —— 128 bit 熵下 2048 个候选里约 1/16 能通过校验。

### 2. 助记词到种子

```text
seed = PBKDF2-HMAC-SHA512(password = NFKD(mnemonic),
                          salt = NFKD("mnemonic" + passphrase),
                          iterations = 2048, dkLen = 64)
```

盐前缀是字面量 `"mnemonic"`；passphrase 为空时必须传 `""` 而不是省略；**整个派生不校验助记词合法性**，任何字符串都能派生出种子（plausible deniability）。实测量（`abandon×11 + about`，passphrase `TREZOR`）：

```text
seed = c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553
       1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04
```

### 3. BIP32 主密钥与子密钥派生

主密钥：`I = HMAC-SHA512(Key = "Bitcoin seed", Data = seed)`，`k = parse256(I[:32])`、`c = I[32:]`；若 `k = 0` 或 `k ≥ n` 则非法。实测量（seed = `000102...0f`，即 BIP32 test vector 1）：

```text
k = e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35
c = 873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508
```

CKDpriv：硬化（`i ≥ 2^31`）用 `HMAC-SHA512(c_par, 0x00 || ser256(k_par) || ser32(i))`；非硬化用 `HMAC-SHA512(c_par, serP(point(k_par)) || ser32(i))`。子密钥 `k_i = parse256(I[:32]) + k_par (mod n)`，链码 `c_i = I[32:]`。CKDpub 仅非硬化：`K_i = point(parse256(I[:32])) + K_par`。**硬化派生不可由 xpub 完成**，这是它存在的全部理由。

secp256k1：`p = 2^256 − 2^32 − 977`，`n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`，`G = (0x79BE667E..., 0x483ADA77...)`。

### 4. xprv / xpub 序列化与路径

78 字节：`4 版本 || 1 depth || 4 父指纹 || 4 子编号 || 32 链码 || 33 密钥`，加 4 字节双 SHA256 校验后 Base58，恰好 111 字符。父指纹 = `Hash160(pub)[:4]`，主节点全 0。

| 版本字节 | 前缀 | 含义 | 版本字节 | 前缀 | 含义 |
| --- | --- | --- | --- | --- | --- |
| `0x0488B21E` | xpub | 主网扩展公钥 | `0x0488ADE4` | xprv | 主网扩展私钥 |
| `0x043587CF` | tpub | 测试网扩展公钥 | `0x04358394` | tprv | 测试网扩展私钥 |

BIP44 路径 `m / purpose' / coin_type' / account' / change / address_index`：`purpose'` 取 44（BIP44）、49（P2SH-P2WPKH）、84（P2WPKH）、86（Taproot）；`coin_type'` 0=BTC、60=ETH。前三层硬化、后两层非硬化 —— 泄漏 `m/44'/60'/0'/0` 的 xpub 等于泄漏该账户全部 ETH 地址。

实测量（`abandon×11 + about`，passphrase `""`）：`m/44'/60'/0'/0/0` 私钥 `1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727`，地址 `0x9858EfFD232B4033E47d90003D41EC34EcaEda94`。换 passphrase `TREZOR` 后私钥变 `62f1d86b246c81bdd8f6c166d56896a4a5e1eddbcaebe06480e5c0bc74c28224`、地址变 `0x9c32f71d4db8fb9e1a58b0a80df79935e7256fa6` —— **passphrase 一变全变，但助记词校验位不受影响**。

### 5. 地址派生差异

| 链 | 公钥 → 地址 |
| --- | --- |
| Bitcoin P2PKH | `Base58Check(0x00 \|\| RIPEMD160(SHA256(pub)))` |
| Ethereum | `"0x" + Keccak256(uncompressed64)[-20:]` |
| Tron | `"41" + Keccak256(uncompressed64)[-20:]` 再 Base58Check |

ETH 用 **Keccak-256**（原始 padding `0x01`，不是 NIST SHA3 的 `0x06`），且取**未压缩**公钥去掉 `0x04` 的 64 字节。混用这两点是最常见的"地址对不上"来源；`hashlib.sha3_256` 结果错误，必须自己实现或装 `pycryptodome`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（BIP39/BIP32 的派生公式与 secp256k1 本身是否仍成立）｜L2 实现/库层（eth-account、web3.py、ethers、bitcoinjs-lib 的具体版本行为）｜L3 工具/环境层（Node 与 Python 运行时、keystore 的 scrypt 参数、GPU 爆破成本）｜L4 题型/出题层（缺词补全、xpub 反推、重复 nonce 是否还常见）；规范层十年未动，失效全部发生在 JavaScript 生态的 SDK 重写和 Python 包的导入路径上。
- **L1｜BIP39 熵、校验位与 2048 词表**：仍然成立。`ENT ∈ {128..256}` bit、`CS = ENT/32`、每 11 bit 查词表的映射自 2013 年提案以来没改，`abandon×11 + about` 仍是最稳的自检向量；128 bit 熵下末词枚举约 1/16 通过校验这条性质也没变，所以「末词暴力」在 2023–2026 的 12 词题上依然近乎秒杀。
- **L1｜BIP32 主密钥与 CKD**：仍然成立。`HMAC-SHA512(Key="Bitcoin seed", Data=seed)`、CKDpriv 的两种输入形式、`k_i = parse256(I[:32]) + k_par mod n` 全部保持原样；「硬化派生不能由 xpub 完成」这条判据仍然一票决定 xpub 题能不能做，BIP44/49/84/86 只是路径约定不同，2023–2026 的 xpub 题仍按这条判据一票分流。
- **L1｜PBKDF2 参数与 passphrase 语义**：仍然成立。盐仍是字面量 `"mnemonic" + NFKD(passphrase)`、迭代 2048、dkLen 64，且派生过程不校验助记词合法性；这意味着未知 passphrase 的题只能爆破 PBKDF2，而 passphrase 是否为空对公式毫无影响，2023–2026 的题仍按正文那套「先补词、再补 passphrase」的顺序排优先级。
- **L2｜`eth-account` 0.11+ 与 `web3.py` 7.x（2024 年起）**：窗口收窄。正文点名的 `enable_unaudited_hdwallet_features()` 仍然必须显式调用，否则从助记词建账户直接抛异常；但 7.x 对 provider 与 middleware 的导入路径做过重整，老脚本里的 `web3.providers.rpc` 一类导入和 camelCase 别名需要按 7.x 文档改写，赛时抄 2021 年的题解大概率第一行就 ImportError。
- **L2｜ethers v6（2023-02）**：已失效（对 v5 脚本）。v6 把 `ethers.utils.*` 全部上提到顶层，`ethers.utils.HDNode.fromMnemonic` 与 `Wallet.fromMnemonic` 在 v6 里分别换成 `HDNodeWallet.fromPhrase` 与 `Wallet.fromPhrase`；Node 20/22 上装到 v6 后跑 2021 年的题解脚本会得到 undefined 而不是报错，排查成本比直接重写还高。
- **L2｜bitcoinjs-lib v6（2023）**：窗口收窄。v6 移除了 `bitcoin.HDNode` 与 `ECPair` 的旧式构造，派生交给独立的 `bip32` / `@scure` 系依赖，`fromSeed` 的返回类型也从 Buffer 改成对象；Node 22（2024-04 LTS）下 ESM/CJS 双入口更严格，`require('bitcoinjs-lib')` 仍可用但老教程的调用链基本全断。
- **L3｜keystore v3 与 scrypt 爆破成本**：仍然成立。MetaMask 默认的 `scrypt(N=262144, r=8, p=1)` 让单次尝试落在毫秒到十毫秒级，hashcat 6.2.x 的以太坊钱包模式仍只能做每秒百到千次的量级，所以弱口令仍可离线破、「强口令 + 默认参数」仍不可破；2023–2026 的题给 keystore JSON 时基本都按弱口令设计。
- **L3｜派生路径的语义漂移**：条件可用。BIP44 的 `m/44'/60'/0'/0/0` 仍是 EVM 默认，但 Taproot（2021-11 激活）带来 `m/86'/0'/0'/0/0` 这类新路径，同一助记词在不同路径下地址完全不同；2023 年后的题更爱在这里埋坑，判断路径是否含 `'`（硬化）比背路径更能定位问题。
- **L4｜题型**：仍然成立。缺 1–2 个词补全、给 xpub 反推父私钥、多条签名共享 r 恢复私钥三类在 2023–2026 仍是主流，且都能在正文的「现象 → 推断」表里三行定位；新出现的形态是把弱随机换成有偏的 `os.urandom` 截断，这时仍按「私钥空间被缩小」而不是「nonce 复用」处理。
- **验证**：`python -c "from mnemonic import Mnemonic; m=Mnemonic('english'); print(m.to_seed('abandon '*11+'about','TREZOR').hex()[:8])"` 应输出 `c55257c3`，再用 `node -e "console.log(require('ethers').version)"` 确认 SDK 主版本并按 v6 的 `fromPhrase` 重放一条派生路径，两者都对得上才说明本文主链路在当前环境成立。

## 攻击链与解题流程

### Step 1 校验并补全助记词

先确认词表、词数、校验位是否自洽，再决定爆破面。

**前提**：拿到 12–24 个词，可能缺词或末词可疑。

```bash
python3 - <<'PY'
import hashlib
W=[w.strip() for w in open("/usr/share/dict/bip39-english.txt")]; I={w:i for i,w in enumerate(W)}
def ok(ws):
    b="".join(f"{I[w]:011b}" for w in ws); n=len(b); ent,cs=b[:n*32//33],b[n*32//33:]
    h=hashlib.sha256(int(ent,2).to_bytes(len(ent)//8,"big")).digest()
    return f"{h[0]:08b}"[:len(cs)]==cs
print("size:",len(W),"valid:",ok(["abandon"]*11+["about"]))
PY
```

**失败分支**：若某个词不在词表内，说明是别的语言词表（日语/西语）或被改过；先确认 `len(W) == 2048`。

### Step 2 爆破缺失词

12 词缺 1 词是 2048 次；缺 2 词 4M 次，`hashlib` 秒级可跑完。

**前提**：缺失位置已知，其余词完整。

```bash
python3 - <<'PY'
import hashlib
W=[w.strip() for w in open("/usr/share/dict/bip39-english.txt")]; I={w:i for i,w in enumerate(W)}
base=["abandon"]*11+[None]
def ok(ws):
    b="".join(f"{I[w]:011b}" for w in ws)
    return f"{hashlib.sha256(int(b[:128],2).to_bytes(16,'big')).digest()[0]:08b}"[:4]==b[128:]
for w in W:
    base[-1]=w
    if ok(base): print("candidate:"," ".join(base))
PY
```

**失败分支**：一个都不通过说明不止一个词被改；若已知目标地址，改用地址筛选（比校验位强得多），直接爆破派生结果。

### Step 3 派生种子与主密钥

按 BIP39 + BIP32 逐层派生，每步打印中间量比对。

**前提**：助记词自洽，passphrase 已知或为空。

```bash
python3 - <<'PY'
import hashlib, hmac, unicodedata
mn=" ".join(["abandon"]*11+["about"])
sd=hashlib.pbkdf2_hmac("sha512",unicodedata.normalize("NFKD",mn).encode(),
    unicodedata.normalize("NFKD","mnemonic"+"").encode(),2048,64)
I=hmac.new(b"Bitcoin seed",sd,hashlib.sha512).digest()
print("seed=",sd.hex()); print("k=",I[:32].hex()); print("chain=",I[32:].hex())
PY
```

**失败分支**：种子与已知向量不符，检查 passphrase 是否漏传、是否少做 NFKD、是否把 `"mnemonic"` 拼成了 `"mnemonic "`。

### Step 4 沿路径派生并比对地址

硬化层必须用私钥派生，非硬化层可用 xpub 交叉验证。

**前提**：路径已知（ETH 默认 `m/44'/60'/0'/0/0`）。

```bash
python3 -c "
from eth_account import Account
Account.enable_unaudited_hdwallet_features()
a=Account.from_mnemonic(' '.join(['abandon']*11+['about']), account_path=\"m/44'/60'/0'/0/0\")
print(a.address, a.key.hex())"
```

**失败分支**：地址对不上先换路径（`m/44'/60'/0'/0/0` vs `m/44'/60'/0'/0` vs `m/44'/0'/0'/0/0`），再换 passphrase，最后才怀疑 secp256k1/Keccak 实现。

### Step 5 从签名反推私钥

无助记词时，攻击面只剩随机数质量与签名数据。

**前提**：两条签名共享同一 `r`，或私钥空间被人为缩小。

```bash
python3 - <<'PY'
n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
r,s1,s2,z1,z2=1,2,3,4,5                     # 换成题目给出的值
inv=lambda a: pow(a,n-2,n)
k=(z1-z2)*inv(s1-s2)%n
print("k=",hex(k),"d=",hex((s1*k-z1)*inv(r)%n))
PY
```

**失败分支**：`r` 不同则此路不通，改走弱随机（时间戳、Mersenne Twister、`Math.random`）或已知前缀字典；必须 `r1 == r2` 且 `s1 != s2` 才是复用。

### Step 6 用子私钥 + xpub 反推父私钥

非硬化派生下 `k_i = IL + k_par`，已知 `k_i`、`c_par`、`K_par` 即可算 `IL` 再减出 `k_par`。

**前提**：拿到父 xpub 与任一非硬化子私钥。

```bash
python3 - <<'PY'
import hashlib, hmac
n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
K_par,c_par,i,k_i=b"\x02"+b"\x00"*32,b"\x00"*32,0,1   # 换成真实值
IL=hmac.new(c_par,K_par+i.to_bytes(4,"big"),hashlib.sha512).digest()[:32]
print("k_par=",hex((k_i-int.from_bytes(IL,"big"))%n))
PY
```

**失败分支**：该层若是硬化派生，公式不成立（数据里含私钥，xpub 无从构造），先确认路径上的 `'` 标记。

## 常见变体与绕过

- **末词替换**：只改最后一个词，4 bit 校验下 2048 词里约 128 个通过，必须用目标地址筛。
- **passphrase 未知**：空串、`"TREZOR"`、`"password"` 是最常见三档，先试这三个。
- **非标准词表**：日语词表含全角字符，NFKD 后与显示形态不同；西语/中文词表同理。
- **BIP49/84/86 路径**：同一助记词在不同 purpose 下地址完全不同；地址格式（`1...`/`3...`/`bc1q`/`bc1p`）能定位 purpose。
- **keystore v3**：`kdf: pbkdf2` 比 `scrypt` 快几百倍，弱密码字典效率极高。
- **私钥空间缩小**：题目给"私钥只有 32 bit 随机"或"高 128 bit 固定"，直接区间爆破。
- **BIP39 未校验**：实现跳过校验位检查时，任意词序列都能生成钱包，可用于碰撞等价助记词。

## 工具与脚本模板

```python
#!/usr/bin/env python3
# hd.py —— 纯标准库 BIP39→种子→BIP32 派生→ETH 地址（含真 Keccak-256，已本地实测）
import hashlib, hmac, unicodedata
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
HARDENED = 0x80000000
M64 = (1 << 64) - 1
RC = [1,0x8082,0x800000000000808A,0x8000000080008000,0x808B,0x80000001,0x8000000080008081,
      0x8000000000008009,0x8A,0x88,0x80008009,0x8000000A,0x8000808B,0x800000000000008B,
      0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,
      0x800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]
RR = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]

def rol(x, n): return ((x << n) | (x >> (64 - n))) & M64 if n else x

def keccak256(data):
    d = bytearray(data) + b"\x01"                 # Keccak 原始 padding，不是 SHA3 的 0x06
    while len(d) % 136: d += b"\x00"
    d[-1] ^= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(d), 136):
        for i in range(17):
            A[i % 5][i // 5] ^= int.from_bytes(d[off + 8 * i:off + 8 * i + 8], "little")
        for rnd in range(24):
            C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5): B[y][(2 * x + 3 * y) % 5] = rol(A[x][y] ^ D[x], RR[x][y])
            A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & M64 & B[(x + 2) % 5][y]) for y in range(5)]
                 for x in range(5)]
            A[0][0] ^= RC[rnd]
    return b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))[:32]

def ec_add(a, b):
    if a is None or b is None: return b or a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    lam = (3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) if a == b
           else (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P)) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)

def ec_mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = ec_add(r, pt)
        pt = ec_add(pt, pt); k >>= 1
    return r

def ser_p(k):
    x, y = ec_mul(k)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

def mnemonic_to_seed(mnemonic, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", mnemonic).encode(),
        unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode(), 2048, 64)

def ckd_priv(k, c, i):
    data = (b"\x00" + k.to_bytes(32, "big") if i >= HARDENED else ser_p(k)) + i.to_bytes(4, "big")
    I = hmac.new(c, data, hashlib.sha512).digest()
    return (int.from_bytes(I[:32], "big") + k) % N, I[32:]

def derive(mnemonic, path="m/44'/60'/0'/0/0", passphrase=""):
    I = hmac.new(b"Bitcoin seed", mnemonic_to_seed(mnemonic, passphrase), hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], "big"), I[32:]
    for seg in path.split("/")[1:]:
        k, c = ckd_priv(k, c, int(seg.rstrip("'hH")) + (HARDENED if seg[-1] in "'hH" else 0))
    return k

def eth_address(k):
    x, y = ec_mul(k)
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()

if __name__ == "__main__":
    print("keccak('') =", keccak256(b"").hex())      # c5d24601...5d85a470
    k = derive(" ".join(["abandon"] * 11 + ["about"]))
    print("priv:", k.to_bytes(32, "big").hex(), "\naddr:", eth_address(k))
```

```python
#!/usr/bin/env python3
# eth.py —— 官方库交叉验证（推荐，不必手写 Keccak）
from eth_account import Account
Account.enable_unaudited_hdwallet_features()
mn = " ".join(["abandon"] * 11 + ["about"])
for path in ("m/44'/60'/0'/0/0", "m/44'/60'/0'/0/1", "m/44'/60'/0'"):
    acct = Account.from_mnemonic(mn, account_path=path)
    print(path, acct.address, acct.key.hex())
```

```bash
# 结构自检：词数 ↔ 熵 ↔ 校验位（离线可跑）
python3 -c "
for n in (128,160,192,224,256):
    cs=n//32; print(n,'bit ->',(n+cs)//11,'words, checksum',cs,'bit')"
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 种子与官方向量不符 | passphrase 漏传（应显式传 `""`） | `abandon×11+about` 配 `TREZOR`，比对 `c55257c3...` |
| ETH 地址对不上但私钥对 | 用了 SHA3-256 而非 Keccak-256 | 跑 `keccak256(b"")`，应得 `c5d24601...5d85a470` |
| 地址与私钥都不对 | 路径 purpose/coin_type 错 | 依次试 44/49/84/86 与 0/60，比对目标地址 |
| xpub 派生子公钥失败 | 该层是硬化派生 | 路径含 `'` 时 xpub 不可派生，改用 xprv |
| 助记词校验通过但地址空 | 词表语言不对 | 确认词都在英文 2048 表内，注意 NFKD |
| 派生出的 xprv 前缀是 tprv | 用了测试网版本字节 | 主网 `0x0488ADE4`，测试网 `0x04358394` |
| 签名恢复私钥得 0 | `s1 == s2` 时并非 nonce 复用 | 必须先确认 `r1 == r2` 且 `s1 != s2` |

## 进阶方向

- **SLIP-0039 分片**：BIP39 的容错升级，CTF 常以"给 2 of 3 分片"出现。
- **Taproot / BIP86**：`m/86'/0'/0'` 下用 tweak 调整输出键，路径对但地址"看起来不对"。
- **ECDSA nonce 偏差格攻击**：nonce 只有高位泄漏（Hidden Number Problem），用 LLL 恢复私钥。
- **确定性钱包指纹**：`Hash160(pub)[:4]` 是父指纹，可在大量 xpub 中反查父子关系。
- **多链地址复用**：同一 secp256k1 私钥在 BTC/ETH/TRON 上是不同地址，题目常混用制造歧义。

## 参考来源

- [BIP-0039: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)（访问于 2026-12-04）
- [BIP-0032: Hierarchical Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)（访问于 2026-12-04）
- [BIP-0044: Multi-Account Hierarchy for Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)（访问于 2026-12-04）
- [BIP-0086: Derivation Scheme for P2TR Based Accounts](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki)（访问于 2026-12-04）
- [trezor/python-mnemonic: BIP39 参考实现与测试向量](https://github.com/trezor/python-mnemonic)（访问于 2026-12-04）
- [SLIP-0039: Shamir's Secret-Sharing for Mnemonic Codes](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)（访问于 2026-12-04）
- [SLIP-0044: Registered coin types for BIP-0044](https://github.com/satoshilabs/slips/blob/master/slip-0044.md)（访问于 2026-12-04）
- [ethereum/eth-account: 签名与 HD 钱包派生](https://github.com/ethereum/eth-account)（访问于 2026-12-04）
- [SEC 2: Recommended Elliptic Curve Domain Parameters (secp256k1)](https://www.secg.org/sec2-v2.pdf)（访问于 2026-12-04）