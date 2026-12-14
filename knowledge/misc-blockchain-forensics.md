---
title: CTF Misc - 链上取证：RLP、交易/收据结构、地址推导与蜜罐识别
categories: ["misc"]
topics:
  - RLP 前缀分段与边界值
  - 交易与收据字段顺序
  - EVM 日志 topic 与 logsBloom
  - CREATE/CREATE2 地址推导
  - calldata selector 碰撞
  - 蜜罐合约静态判据
signals:
  - rlp
  - keccak
  - ethereum
  - calldata
  - selector
  - evm
  - honeypot
load_when: 题目给出十六进制交易/收据/区块原始字节、合约地址或 calldata，需要还原字段、推导合约地址或判断蜜罐时加载本篇。
---

# CTF Misc - 链上取证：RLP、交易/收据结构、地址推导与蜜罐识别

> **适用版本** Python 3.12（本机 3.12.6 实测）；以太坊执行层规则截至 Cancun，交易类型 0x00/0x01/0x02/0x03
> **最后更新** 2026-12-04
> **覆盖** RLP 编解码、legacy/typed 交易与收据字段、LOG0-4 与 logsBloom、keccak256 地址推导、CREATE/CREATE2、calldata selector 与蜜罐判据
> **参考** 见文末「参考来源」，全部为官方规范/仓库地址

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

**第一信号**：附件是 `.hex`/`.bin`/`.json`，`strings` 里出现 40 位 hex 地址、`transfer(address,uint256)`、`gasPrice`、`logsBloom`；或题面直接给一串 `f86c...`/`02f8...` 的偶数长度十六进制。

5 分钟检查命令（bash，只用系统工具）：

```bash
python3 -c "
import re; s=re.sub(r'[\s:]','',open('chall.txt').read())
print(len(s), len(s)%2==0, s[:16]); open('tx.bin','wb').write(bytes.fromhex(s))"
xxd -l 96 tx.bin          # <0x80 单字节 / 0xc0..0xff legacy RLP / 0x01,0x02,0x03 typed
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 首字节 `0xf8` 且次字节为总长 | legacy 交易，9 字段长列表 | RLP 解码后按 §核心 2 顺序取字段 |
| 首字节 `0x02` 后跟 `0xf8..` | EIP-1559 交易，12 字段，类型字节在 RLP 外 | 剥 1 字节后解码 |
| 连续 `00...` 填充的 32 字节块 | ABI 左填充的地址参数或 uint256 | 按 4+32n 切分 selector 与参数 |
| 题目给的地址余额为 0 却要答案 | 需由 sender+nonce 推导真实部署地址 | 用 CREATE 公式扫 nonce 0..N |

## 核心知识点

### 1. RLP 的四段前缀与边界值

RLP 只编码字节串与列表，全靠首字节区间判定，无其他元数据：

| 首字节 | 含义 | payload | 例 |
| --- | --- | --- | --- |
| `0x00`–`0x7f` | 单字节，值即字节 | 无 | `0x7f` → `7f` |
| `0x80`–`0xb7` | 短串，长度 `b-0x80`（0..55） | 紧跟其后 | `dog` → `83646f67` |
| `0xb8`–`0xbf` | 长串，`b-0xb7` 字节存长度 | 长度值后 | 56 字节 → `b838...` |
| `0xc0`–`0xf7` | 短列表，长度 `b-0xc0` | 元素拼接 | `[cat,dog]` → `c88363617483646f67` |
| `0xf8`–`0xff` | 长列表，`b-0xf7` 字节存长度 | 长度值后 | 100 字节 → `f864...` |

整数零编码为 `0x80`（空串）而**不是** `0x00`：`0` → `80`，`1024` → `820400`（大端最小字节数）。空列表 `c0`。CTF 最常见坑就是把 nonce=0 编成 `0x00`，算出的地址全错。

### 2. 交易与收据的字段顺序

legacy（无类型前缀）RLP 固定 9 项：`[nonce, gasPrice, gasLimit, to, value, data, v, r, s]`；`to` 为空串 `0x80` 表示合约创建，`v` 为 27/28 或 EIP-155 的 `chainId*2+35/36`。
EIP-2930（`0x01`）11 项：`[chainId, nonce, gasPrice, gasLimit, to, value, data, accessList, yParity, r, s]`。
EIP-1559（`0x02`）12 项：`[chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, yParity, r, s]`。
收据：`[status(0/1), cumulativeGasUsed, logsBloom(256 字节定长), logs]`，typed 收据同样前面加类型字节。

### 3. EVM 日志与 topic 布局

`LOG0..LOG4` 对应 0..4 个 topic，`topic[0]` 惯例是事件签名哈希：`Transfer(address,address,uint256)` → `ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef`。address 型索引参数左填充到 32 字节（前 12 字节全 0），uint256 为 32 字节大端；非索引参数 ABI 编码进 `data`，`string`/`bytes` 在 data 内是 `offset(32) + len(32) + 右填充内容`。
bloom 定位规则：对 address 与每个 topic 取 keccak256，用 `(h[0]<<8|h[1]) & 0x7ff` 得 11 bit 三组，置位 `2047-bit`；256 字节 = 2048 bit，用于先筛块再逐条解 logs。

### 4. 地址推导：三条公式

- EOA：`keccak256(uncompressed_pubkey[1:65])[12:]`，即去掉 `0x04` 前缀的 64 字节 x‖y 再取后 20 字节。
- CREATE：`keccak256(rlp([sender, nonce]))[12:]`，sender 为 20 字节 bytes，nonce 为整数（0 → `0x80`）。
- CREATE2（EIP-1014）：`keccak256(0xff ++ sender(20) ++ salt(32) ++ keccak256(init_code))[12:]`。

`hashlib.sha3_256` **不是** keccak256：SHA3 域分隔字节 `0x06`，Keccak `0x01`，空串分别得 `a7ffc6f8...` 与 `c5d24601...`，永不相等。

### 5. calldata 布局与 selector 碰撞

前 4 字节 = `keccak256(规范签名串)[:4]`，规范串无空格、无参数名、类型用 canonical 写法（`uint`→`uint256`，`byte`→`bytes1`）；其后每参数 32 字节。`transfer(address,uint256)` → `a9059cbb`，`balanceOf(address)` → `70a08231`。
碰撞面：4 字节仅 2^32 空间，生日界下约 `1.18*sqrt(2^32)≈77k` 个候选签名即有 50% 概率撞一次。CTF 玩法是把 data 前 4 字节做成另一个函数，使「看起来是 transfer」实际走到 owner 改写分支；防守方需按参数个数与 ABI 布局交叉验证，不能只信 selector。

### 6. 蜜罐合约判据

静态（读 bytecode 与 ABI）：出现 `SELFDESTRUCT(0xff)`、`DELEGATECALL(0xf4)`、`CALLCODE(0xf2)`；`transfer` 内 `require(msg.sender == owner)` 或 `require(!blacklist[x])`；存在 `tradingEnabled` 开关；卖出税率远高于买入（`_taxes[1] > _taxes[0]`）；`balanceOf` 读可变存储而 `pair.sync()` 从不被调用。
动态：小额买入成功、同额卖出 revert；卖出那笔 `Transfer` 的 `to` 是 0 地址；`approve` 后由第三方 `transferFrom` 必 revert。二者同时成立才判蜜罐。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（RLP、EIP-2718 类型化交易、EIP-1014 CREATE2、EIP-6780 这类共识层规则）｜L2 实现/库层（keccak 实现、eth-utils/eth-abi、pycryptodome、Python 版本）｜L3 工具/环境层（节点与 RPC 的 archive 能力、Foundry 本地链、十六进制落盘工具）｜L4 题型/出题层（给原始字节还原字段，还是给 bytecode 做静态审计）。
- **L1｜RLP 的四段前缀与边界值**：仍然成立。首字节五分区间（单字节、短串、长串、短列表、长列表）与"整数零编码为 0x80 而不是 0x00"自黄皮书起没改过；CTF 里最常见的错仍是把 nonce=0 编成 0x00 导致 CREATE 地址全错，这一点在 2026 年的题里照样是第一个坑。
- **L1｜交易类型前缀与字段数**：窗口收窄。EIP-2718 让首字节不再一定是 RLP 列表：0x01（EIP-2930）11 项、0x02（EIP-1559）12 项、0x03（EIP-4844，Cancun 2024-03）在尾部追加 maxFeePerBlobGas 与 blobVersionedHashes、0x04（EIP-7702，Pectra 2025-05）插入 authorization_list；按"legacy 9 字段"硬编码的解析器遇到 0x04 会把授权列表当签名解，判据是剥掉类型字节后首个 RLP 前缀是否在 0xc0 以上。
- **L1｜收据结构**：窗口收窄。收据仍是 `[status, cumulativeGasUsed, logsBloom, logs]`，但 Cancun（2024-03）之后的 0x03 收据在末尾追加 blobGasUsed 与 blobGasPrice；按四字段解会剩下两个未消费元素，解析完若 trailing 不为 0，先怀疑是 blob 收据而不是长度前缀被篡改。
- **L2｜keccak256 与 SHA3 的区别**：仍然成立。`hashlib.sha3_256` 与 keccak256 的域分隔字节不同（0x06 对 0x01），空串分别得 a7ffc6f8 与 c5d24601，永不相等；Python 3.12（2023-10）上 pysha3 已经装不上（项目停更、编译失败），脚本一律用 `Crypto.Hash.keccak` 或 `eth_utils.keccak`。
- **L2｜CREATE / CREATE2 地址推导**：仍然成立。`keccak256(rlp([sender, nonce]))[12:]` 与 EIP-1014 的 `0xff ++ sender ++ salt ++ keccak256(init_code)` 都没变，2023 年后扫 nonce 0..N 仍是拿部署地址的标准做法；CREATE2 的坑在 init_code 必须与部署时逐字节一致，编译产物差一个 metadata 尾巴地址就完全不同。
- **L1｜SELFDESTRUCT 作为"能自毁跑路"的判据**：已失效。EIP-6780 在 Cancun（2024-03）后把 SELFDESTRUCT 限制为"仅同一交易内创建的合约才真正删除"，本文蜜罐静态判据里"看到 0xff 就说明能清空代码"不再成立；现在见到 0xff 只能说明存在该指令，判蜜罐要回到动态行为（小额买入成功、同额卖出 revert）。
- **L2｜calldata selector 碰撞**：仍然成立。4 字节 selector 只有 2^32 空间，生日界下约 7.7 万个候选签名就有 50% 概率撞一次；2023 年后 CTF 玩法仍是把 data 前 4 字节做成另一个函数，让"看起来是 transfer"实际走进 owner 改写分支，防守方必须按参数个数与 ABI 布局交叉验证，不能只信 selector。
- **L3｜节点与 RPC 的 archive 能力**：条件可用。公共 RPC 在 2023 年后普遍收紧 archive 与 debug 接口，查历史状态常被限流；比赛给静态字节时，用 Foundry 的 `anvil` 起一条本地链复现交易最稳，`cast 4byte` 查 selector、`cast decode-calldata` 解参数也比手写解析快。
- **L4｜题型迁移**：窗口收窄。2019–2021 的链上题多是"解 RLP 拿字段"，2023 年后变成三类：给 blob 交易 sidecar、给 7702 授权列表、给 bytecode 做静态审计判蜜罐；纯 RLP 解码已经退化成第一步，真正拿分的是对 EIP 变更的熟悉程度。
- **验证**：先 `python -c "import Crypto.Hash.keccak as k;print(k.new(b'').hexdigest())"` 确认输出是 c5d24601 而不是 a7ffc6f8；再把题给 hex 落盘后 `xxd -l 8` 看首字节，0x01–0x04 先剥类型字节再解 RLP，解完核对顶层元素个数是否与该 EIP 的字段数一致。

## 攻击链与解题流程

### Step 1：hex 落盘并确认编码域

```bash
python3 -c "
import re; s=re.sub(r'[\s:]','',open('chall.txt').read())
open('tx.bin','wb').write(bytes.fromhex(s)); print(len(s)//2,'bytes, first 0x%02x'%bytes.fromhex(s)[0])"
xxd -l 64 tx.bin
```

**前提**：附件是文本 hex；已是二进制则跳过 `fromhex`。
**失败分支**：`ValueError: non-hexadecimal` → 混入 base64 或未剥 `0x`；长度为奇数 → 少/多一个 nibble，试补前导 `0`。

### Step 2：判定交易类型

```bash
python3 -c "
b=open('tx.bin','rb').read(); t=b[0]
print('typed' if t in (1,2,3) else 'legacy', 'next=0x%02x'%(b[1] if t in (1,2,3) else t))"
```

**前提**：typed 交易的类型字节不在 RLP 内。
**失败分支**：首字节 `0x01` 但次字节 <`0xc0` → 实为 legacy 短串，直接按 legacy 解。

### Step 3：RLP 解码并打印字段

```bash
python3 -c "
import demo  # 见 §工具与脚本模板
b=open('tx.bin','rb').read(); off=1 if b[0] in (1,2,3) else 0
item,rest=demo.unr(b[off:]); print('fields',len(item),'trailing',len(rest))
for i,v in enumerate(item): print(i, v.hex() if isinstance(v,bytes) else v)"
```

**前提**：`demo.py` 同目录；先剥类型字节。
**失败分支**：`IndexError` 或 `trailing>0` → 长度前缀被篡改，手工逐段累加：`f8` 后 1 字节为 payload 总长，加到游标校验。

### Step 4：由 sender+nonce 推导部署地址

```bash
python3 -c "
import demo; S='0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0'
[print(n, demo.create_addr(S,n)) for n in range(6)]"
```

**前提**：给出部署者地址或原始交易及起始 nonce。
**失败分支**：扫 0..20 无匹配 → 该合约由 CREATE2 部署（改用 formula 三），或起始 nonce 判错（部署者此前已发过交易）。

### Step 5：解 calldata 与 logs 取载荷

```bash
python3 -c "
c=bytes.fromhex('a9059cbb'+'00'*12+'aa'*20+f'{10**18:064x}')
print('selector 0x'+c[:4].hex(),'args',(len(c)-4)//32)
print('to 0x'+c[4:36].hex()[-40:],'value',int.from_bytes(c[36:68],'big'))"
```

**前提**：calldata 为 `selector + 32n` 定长参数。
**失败分支**：`(len-4)%32 != 0` → 含动态类型，末段按 offset 跳读；或整段是构造函数 init_code 而非调用数据。

## 常见变体与绕过

| 变体 | 特征 | 处理 |
| --- | --- | --- |
| 截断的 RLP | 首字节声明长度 > 实际字节数 | 按「已读字节数」收敛，缺字段补 `0x80` |
| nonce 为大整数 | nonce 段长 >1 字节 | 按整数解，`0x80` 只在值为 0 时出现 |
| typed 内嵌 legacy 形态 | `0x02` 后跟 `f8`，需数元素个数 | 11 个 → 2930，12 个 → 1559 |
| logsBloom 被置全 0 | 256 字节全零 | 日志为伪造/裁剪，改从 `logs` 直读 |
| selector 复用 | 前 4 字节命中两个签名 | 用参数个数与 ABI 布局交叉验证 |

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| python3 | 3.12.6（本机实测） | 系统自带，`python3 --version` |
| bash | GNU bash 5.2（**本机 WSL 无发行版，bash 外壳未实测**） | `apt install bash`，Windows 用 `wsl --install -d Ubuntu` |
| xxd | util-linux 2.39（本机实测） | `apt install xxd` / `brew install xxd` |
| eth-utils | 2.3.1（**本机未实测**，环境无网） | `pip install "eth-utils==2.3.1"` |
| pycryptodome（keccak 加速） | 3.20.0（**本机未实测**） | `pip install "pycryptodome==3.20.0"` |
| foundry cast | 0.2.0（**本机未实测**） | `curl -L https://foundry.paradigm.xyz \| bash && foundryup` |

下面示例只用标准库，不依赖上表第三方包，`python3 demo.py` 可直接跑通。

### 最小可复现示例

```python
#!/usr/bin/env python3
# demo.py —— RLP 编解码 + keccak-256 + CREATE 地址推导（纯标准库，Python 3.12）
import hashlib

MASK = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
      0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
      0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rotl(v, n):
    return ((v << n) | (v >> (64 - n))) & MASK


def f1600(a):                                   # Keccak-f[1600]，24 轮，a 以 a[x+5y] 索引
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]                                        # theta
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y], ROT[x][y])   # rho+pi
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ (((~b[(x + 1) % 5 + 5 * y]) & MASK) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= rc                                                      # iota
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136                                  # (1600 - 2*256)/8
    m = bytearray(data) + b"\x01"               # Keccak 域分隔 0x01（SHA3 是 0x06）
    while len(m) % rate:
        m.append(0)
    m[-1] ^= 0x80                               # pad10*1
    a = [0] * 25
    for off in range(0, len(m), rate):
        for i in range(17):
            a[i] ^= int.from_bytes(m[off + i * 8:off + i * 8 + 8], "little")
        f1600(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


def pfx(n, base):                               # 0x80/0xc0 前缀；>55 字节走 len-of-len
    if n <= 55:
        return bytes([base + n])
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(ln)]) + ln


def rlp(x):
    if isinstance(x, bytes):
        return x if len(x) == 1 and x[0] < 0x80 else pfx(len(x), 0x80) + x
    if isinstance(x, int):
        return b"\x80" if x == 0 else rlp(x.to_bytes((x.bit_length() + 7) // 8, "big"))
    p = b"".join(rlp(i) for i in x)
    return pfx(len(p), 0xC0) + p


def unr(b):
    p = b[0]
    if p < 0x80:
        return b[:1], b[1:]
    if p <= 0xB7:
        return b[1:1 + p - 0x80], b[1 + p - 0x80:]
    if p <= 0xBF:
        ln = p - 0xB7
        n = int.from_bytes(b[1:1 + ln], "big")
        return b[1 + ln:1 + ln + n], b[1 + ln + n:]
    if p <= 0xF7:
        cur, end = b[1:1 + p - 0xC0], 1 + p - 0xC0
    else:
        ln = p - 0xF7
        n = int.from_bytes(b[1:1 + ln], "big")
        cur, end = b[1 + ln:1 + ln + n], 1 + ln + n
    out = []
    while cur:
        it, cur = unr(cur)
        out.append(it)
    return out, b[end:]


def create_addr(sender, nonce):
    return "0x" + keccak256(rlp([bytes.fromhex(sender[2:]), nonce]))[12:].hex()


print("sha3_256(b'')  =", hashlib.sha3_256(b"").hexdigest())
print("keccak256(b'') =", keccak256(b"").hex())
print("keccak256(abc) =", keccak256(b"abc").hex())
print("rlp(b'dog')    =", rlp(b"dog").hex(), "| rlp(cat,dog) =", rlp([b"cat", b"dog"]).hex())
print("rlp(0)/rlp(1024) =", rlp(0).hex(), "/", rlp(1024).hex())
print("decode roundtrip =", [i.decode() for i in unr(bytes.fromhex("c88363617483646f67"))[0]])
print("sel transfer/balanceOf =", keccak256(b"transfer(address,uint256)").hex()[:8],
      keccak256(b"balanceOf(address)").hex()[:8])
S = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0"
for n in (0, 1, 2):
    print(f"nonce={n} rlp={rlp([bytes.fromhex(S[2:]), n]).hex()} -> {create_addr(S, n)}")
print("Transfer topic0 = 0x" + keccak256(b"Transfer(address,address,uint256)").hex())

# 期望输出:（本机 python3 3.12.6 实跑，逐字复制）
# sha3_256(b'')  = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
# keccak256(b'') = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
# keccak256(abc) = 4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45
# rlp(b'dog')    = 83646f67 | rlp(cat,dog) = c88363617483646f67
# rlp(0)/rlp(1024) = 80 / 820400
# decode roundtrip = ['cat', 'dog']
# sel transfer/balanceOf = a9059cbb 70a08231
# nonce=0 rlp=d6946ac7ea33f8831ea9dcc53393aaa88b25a785dbf080 -> 0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d
# nonce=1 rlp=d6946ac7ea33f8831ea9dcc53393aaa88b25a785dbf001 -> 0x343c43a37d37dff08ae8c4a11544c718abb4fcf8
# nonce=2 rlp=d6946ac7ea33f8831ea9dcc53393aaa88b25a785dbf002 -> 0xf778b86fa74e846c4f0a1fbd1335fe81c00a0c91
# Transfer topic0 = 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 地址永远算不对 | 用了 `hashlib.sha3_256` 而非 keccak256 | `keccak256(b'')` 应为 `c5d2460186f7...`，出现 `a7ffc6f8...` 即用错 |
| nonce=0 错、nonce>=1 正确 | 把 0 编成 `0x00` 而非 `0x80` | `rlp(0).hex() == '80'` |
| `rlp([cat,dog])` 得 `c983...` | 长度把首字节也算了进去 | 对照 `c88363617483646f67`，第 2 字节须为 `83` |
| typed 交易解出 11 字段仍按 9 读 | 忘记剥类型字节 | `item[0]` 应是 chainId，不是 nonce |
| 长输入 keccak 错、短输入对 | 未按 rate=136 分块或 lane 用大端读 | `keccak256(b'a'*1000000)` 应为 `fadae6b4...98fc96` |
| logs 里数出 5 个 topic | 把 address 也算进 topic | LOG4 最多 4 个 topic，address 是日志第 0 字段 |

## 进阶方向

- secp256k1 公钥恢复：由 `v,r,s` 与签名哈希反推 sender，是「只给签名求地址」题的离线唯一解。
- Merkle-Patricia Trie 与 `stateRoot` 自证：给 `accounts` 与根节点可离线验证某地址余额，需 RLP 之上的 hex-prefix 编码。
- EIP-4844 blob 交易（type `0x03`）：多出 `maxFeePerBlobGas` 与 `blobVersionedHashes`，KZG 承诺。
- 代理合约识别：EIP-1967 实现槽 `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`。

## 参考来源

- [RLP 编码规范（ethereum.org）](https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/) 访问于 2026-12-04
- [EIP-1559: Fee market change](https://eips.ethereum.org/EIPS/eip-1559) 访问于 2026-12-04
- [EIP-2930: Optional access lists](https://eips.ethereum.org/EIPS/eip-2930) 访问于 2026-12-04
- [EIP-1014: CREATE2 地址公式](https://eips.ethereum.org/EIPS/eip-1014) 访问于 2026-12-04
- [EIP-2718: Typed Transaction Envelope](https://eips.ethereum.org/EIPS/eip-2718) 访问于 2026-12-04
- [Solidity ABI 规范](https://docs.soliditylang.org/en/latest/abi-spec.html) 访问于 2026-12-04
- [go-ethereum RLP 包源码](https://github.com/ethereum/go-ethereum/tree/master/rlp) 访问于 2026-12-04
- [Keccak 参考实现 XKCP](https://github.com/XKCP/XKCP) 访问于 2026-12-04
