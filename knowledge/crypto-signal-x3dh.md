---
title: CTF Crypto - X3DH 与 Double Ratchet：prekey、棘轮与密钥泄露
categories:
  - crypto
topics:
  - X3DH 四重 DH 与 KDF
  - prekey bundle 与 SPK 签名
  - Double Ratchet 的 DH/对称棘轮
  - header、AD 与乱序消息键
  - 身份密钥与 KCI/MITM
  - OPK 缺失与重放
  - PQXDH 与群组扩展
signals:
  - X3DH / prekey bundle / signed prekey / one-time prekey
  - Double Ratchet / root key / chain key / message key
  - KDF_RK / KDF_CK
  - 0xFF 前缀 / HKDF salt
  - header(dh, pn, n)
  - 乱序解密 / skipped message keys
load_when: 题目给出 Signal 式会话初始消息、prekey bundle、棘轮状态或消息日志，需要恢复会话密钥、解密历史消息或利用密钥泄露。
---

# CTF Crypto - X3DH 与 Double Ratchet：prekey、棘轮与密钥泄露

> **适用版本**: Python 3.8+、cryptography 41+、PyNaCl 1.5+；libsignal 实现细节标注"需实测"
> **最后更新**: 2026-12-03
> **覆盖**: X3DH 密钥协商（DH1–DH4、KDF、AD）、Double Ratchet 的根/链/消息键推导、header 与乱序处理、prekey 生命周期、KCI/MITM 与密钥泄露攻击
> **参考**: Signal X3DH Spec (rev 1)、Double Ratchet Spec、eprint 2016/1013、eprint 2018/1037、RFC 7748、RFC 5869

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
- 出现 `IK`/`EK`/`SPK`/`OPK`、`prekey bundle`、`signed prekey`、`one-time prekey`、`X3DH`、`XEdDSA`。
- 出现棘轮术语：`root key`/`RK`、`chain key`/`CK`、`message key`/`mk`、`KDF_RK`、`KDF_CK`、`DHs`/`DHr`、`Ns`/`Nr`/`PN`。
- 消息头是三元组 `(dh, pn, n)`，或代码里有 `skip_message_keys`、`MAX_SKIP`、`MKSKIPPED`。
- 会话初始化只用一条消息（发送方离线可用），后续每条消息都带新的 DH 公钥（棘轮推进）。
- 常数痕迹：`0x01`/`0x02` 作为 HMAC 输入、`b'\xff'*32` 作为 HKDF IKM 前缀。

**5 分钟检查清单**
```bash
grep -nE "prekey|X3DH|ratchet|root_?key|chain_?key|KDF_RK|KDF_CK|skipped" chal.py session.py
grep -nE "x25519|X25519|hkdf|HKDF|hmac|0x01|0x02|\\\\xff" chal.py | head -25
```

**现象与推断**

| 观察 | 推断 | 首选攻击 |
| --- | --- | --- |
| 初始消息不带 OPK | 无一次性前向保密 | 重放初始消息得到同一 `SK` |
| 两条初始消息复用 `EK` 且同一 `OPK` | `DH2`/`DH3`/`DH4` 全同 | 两个会话 `SK` 相同 |
| 服务器把同一 `OPK` 发给两个 Alice | OPK 未一次性 | 前向保密失效，私钥泄漏即多会话沦陷 |
| 消息头 `dh` 字段被替换仍能解密 | header 未进 AD | 篡改 `pn`/`n` 打乱棘轮 |
| 同一个 `mk` 用于两条密文 | 消息键未删 | 密钥流复用可直接异或 |
| `SPK` 私钥泄漏且历史会话无 OPK | 无前向保密 | 反推历史 `SK` |

## 核心知识点

### 1. X3DH 的四重 DH

密钥：`IKA`/`EKA`（Alice 身份、临时）、`IKB`/`SPKB`/`OPKB`（Bob 身份、签名 prekey、一次性 prekey）。Alice 从服务器取 prekey bundle 并验证 `Sig(IKB, Encode(SPKB))`：

```
DH1 = DH(IKA, SPKB)     # Bob 的 SPK 与 Alice 的身份绑定 → 双向认证
DH2 = DH(EKA, IKB)      # 绑定双方身份
DH3 = DH(EKA, SPKB)     # 前向保密（一次性临时密钥）
DH4 = DH(EKA, OPKB)     # 更强的前向保密（可选）
SK  = KDF(DH1 ‖ DH2 ‖ DH3 [‖ DH4])
```
`DH1`/`DH2` 提供相互认证，`DH3`/`DH4` 提供前向保密；缺 `OPK` 时 `SK` 的前向保密只能靠 `SPK` 的轮换周期。

**KDF 细节**（X3DH spec §2.2）：`HKDF-IKM = F ‖ KM`，其中 `F = 32` 个 `0xFF` 字节（X25519）或 `57` 个（X448），`KM = DH1‖DH2‖DH3[‖DH4]`；`salt` 为哈希长度的全零串，`info` 为应用标识串。`F` 是给 XEdDSA 做的域分离——只在签名域与 DH 域复用同一密钥对时才有意义，**漏掉 `F` 是最常见的对拍失败原因**。

`AD = Encode(IKA) ‖ Encode(IKB)`，还可在其后追加用户名等；初始密文用 `SK`（或由 `SK` 派生的密钥）以 `AD` 为关联数据做 AEAD 加密。

### 2. 签名 prekey 为什么不能省

去掉 `Sig(IKB, Encode(SPKB))` 就出"弱前向保密"攻击：恶意服务器给 Alice 一个伪造的 bundle（自己生成的 `SPKB`），之后再窃取 Bob 的 `IKB` 私钥，即可算出 `SK`（因为 `DH1`/`DH2` 里的 `SPKB` 由攻击者掌控）。反过来，用身份密钥签名替代 `DH1`/`DH2` 会降低可否认性、增大消息、并放大临时密钥泄漏的影响。

### 3. Double Ratchet 的两层棘轮

- **DH 棘轮**（每隔一次往返）：`DHs` 新生成 → `KDF_RK(RK, DH(DHs, DHr))` 得到新 `RK` 与新 `CKr`。
- **对称棘轮**（每条消息）：`KDF_CK(CK)` 得 `(mk, CK')`，`mk` 用于本次 AEAD。

spec 给出的定义（应用可换哈希，但结构固定）：
```
KDF_RK(rk, dh_out) = HKDF(salt = rk, IKM = dh_out, info = 应用串) → (new_rk, new_ck)
KDF_CK(ck)         = (HMAC(ck, 0x01), HMAC(ck, 0x02))  → (mk, next_ck)
```
注意 `rk` 是 **salt** 不是 IKM，写反了整条链全错。`info` 由实现决定（libsignal 用 `WhisperRatchet`/`WhisperText` 一类标签，**需实测**）。

消息头 `header = (dh, pn, n)`：`dh` 是发送方当前棘轮公钥，`pn` 是上一条发送链长度，`n` 是本条在链中的序号。`AD` 通常取 `Encode(header) ‖ 额外认证数据`；**header 不进 AD 就等于允许攻击者改棘轮坐标**。

### 4. 乱序、跳键与删除时机

接收方按 `(dh, n)` 定位消息键；若 `n` 跳跃则先派生中间所有键存入 `MKSKIPPED`（上限 `MAX_SKIP`，实现通常取 1000–2000，按题库为准）。三件必须做对的事：用后即删 `mk`、限制 `MAX_SKIP`（否则可被 DoS 撑爆内存）、`pn` 用于跨链定位旧链的剩余消息。

### 5. 安全属性判定表

| 属性 | 依赖 | 破坏方式 |
| --- | --- | --- |
| 相互认证 | `DH1` + `DH2` + SPK 签名 | 伪造 bundle（缺签名）、无指纹比对 |
| 初始前向保密 | `DH4`（OPK） | 无 OPK；OPK 复用；OPK 私钥未删 |
| 持续前向保密 | 对称棘轮每消息推进 | `mk` 复用、旧 `CK` 未删 |
| post-compromise security | DH 棘轮换钥 | DH 私钥复用、棘轮停滞 |
| 可否认性 | 无签名于消息本身（只有 SPK 签名） | 换成消息级签名即丧失 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（X3DH 的四重 DH、KDF 的域分离、Double Ratchet 的键推导）｜L2 实现/库层（libsignal、`cryptography`、PyNaCl 的具体行为）｜L3 工具/环境层（Python 版本、HKDF 接口、题目给的会话日志）｜L4 题型/出题层（还考不考经典 X3DH、是否已换成 PQXDH 变体）。
- **L1｜X3DH 的四重 DH 与认证**：仍然成立。`DH1 = DH(IKA, SPKB)` 提供双向认证、`DH3/DH4` 提供前向保密的结构没变，X3DH 规范 rev 1（2016）仍是经典部分的对拍基准；2023-09-19 之后 Signal 用 PQXDH 在四重 DH 之上追加一次 KEM 封装，四重 DH 本身没有被替换。
- **L1｜`F = 0xFF…` 的域分离前缀**：仍然成立。KDF 的 IKM 必须以 32 个 `0xFF`（X25519）或 57 个（X448）开头，`salt` 取全零、`info` 取应用串；漏掉 `F` 是「本地算出来解不开密文」的第一原因，和库版本无关，X25519 的 `F` 长度也不会因为新版本变化。
- **L1｜SPK 签名不可省**：仍然成立。去掉 `Sig(IKB, Encode(SPKB))` 后恶意服务器可以塞自己生成的 `SPKB`，再配合窃取的 `IKB` 私钥算出 `SK`；2023 年后的题仍把这个缺口当「弱前向保密」考点，判据是 bundle 里有没有签名、客户端有没有验。
- **L1｜Double Ratchet 的 `KDF_RK`/`KDF_CK`**：仍然成立。`KDF_RK(rk, dh_out)` 里 `rk` 是 salt 不是 IKM、`KDF_CK` 用 `HMAC(ck,0x01)`/`0x02` 分出消息键与下一个链键，这两个细节 2023 年后没有改动；写反 salt/IKM 是整条链全错的最常见原因。
- **L1｜header 进 AD**：仍然成立。`(dh, pn, n)` 必须作为关联数据参与 AEAD，否则攻击者能改棘轮坐标打乱 `MKSKIPPED`；这是协议设计层的要求，任何库都不会替你补，题目里 `AD` 只取公钥拼接时就说明有洞。
- **L2｜libsignal 的迁移**：窗口收窄。旧的 `libsignal-protocol-java` 已停止更新（以仓库状态为准），主线迁到 Rust 的 `libsignal`，`KDF_RK` 的 `info` 标签（`WhisperRatchet`/`WhisperText` 一类）只在旧实现里严格一致；用 `cryptography` 手写时按规范字符串走，别照抄某个 client 的常量。
- **L2｜`cryptography` 的 HKDF 接口**：仍然成立。41（2023）之后的 `HKDF(hashes.SHA256(), length, salt, info).derive(ikm)` 签名未变，`X25519PrivateKey.exchange` 也保持「传入对方公钥返回 32 字节共享秘密」；它不做任何域分离，`0xFF` 前缀与 `info` 要自己拼。
- **L3｜题面给的会话日志**：条件可用。2023 年后的题更喜欢直接给 `session.json` 或一串 `(dh, pn, n)` 头，要求从中间某条消息反推 `SK`；先确认日志覆盖了几次 DH 棘轮，只有一次往返时 `pn` 基本用不上，判据是 `dh` 字段变了几次。
- **L4｜题型：仍以「少一个参数」为主**：仍然成立。X3DH 题的常见形态是漏 `0xFF`、漏 `AD`、漏 `DH4`、OPK 复用，改对一个常量就能解；2023 年后出现 PQXDH 变体（追加 KEM 共享秘密），识别信号是代码里多了一次 `encapsulate`/`decapsulate`。
- **L4｜SPQR 与后量子棘轮**：窗口收窄。Signal 公布的 SPQR（Sparse Post-Quantum Ratchet）把 ML-KEM-768 放进棘轮，CTF 里开始出现「后量子棘轮」变体题；遇到时先分清是 PQXDH（握手期）还是 SPQR（棘轮期），两者的密钥注入点完全不同。
- **验证**：用题目 bundle 复算 `ikm = 0xFF*32 || DH(IKA,SPKB) || DH(EKA,IKB) || DH(EKA,SPKB) [|| DH(EKA,OPKB)]`，再 `HKDF(SHA256, 32, salt=0x00*32, info)` 得 `SK`，能解开首条密文说明握手链路正确；随后按 `(dh,n)` 推进两条消息，若第 `n+1` 条解不开，问题必在 `KDF_CK` 的 `0x01`/`0x02` 分支上。

## 攻击链与解题流程

### Step 1：还原会话参数

把题目给的 bundle、初始消息、状态 dump 拆成字段；确认曲线（X25519/X448）、哈希（SHA-256/512）与 `info` 串。
```python
import re
src = open('chal.py', encoding='utf-8').read()
for k in ['IK', 'SPK', 'OPK', 'root', 'chain', 'DHs', 'DHr', 'MAX_SKIP', 'AD']:
    if k in src: print('found', k)
print('ff-prefix:', bool(re.search(r"\\xff\s*'\s*\*\s*32", src)))
```
失败分支：只有密文没有状态 → 转 Step 2 用私钥重构 `SK`，再看能否推进棘轮。

### Step 2：重建 SK

前提：持有 Alice 的 `IKA`/`EKA` 私钥、Bob 的 `IKB`/`SPKB`/`OPKB` 公钥（或反向持有 Bob 的私钥）。
```python
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

dhf = lambda priv, pub: priv.exchange(X25519PublicKey.from_public_bytes(pub))
ikm = b'\xff' * 32 + dhf(ika, spkb) + dhf(eka, ikb) + dhf(eka, spkb) + dhf(eka, opkb)
sk = HKDF(hashes.SHA256(), 32, b'\x00' * 32, b'MyProtocol').derive(ikm)
```
失败分支：`sk` 解不开初始密文 → 依次排查 `F` 前缀、`info` 串、DH 参数顺序、是否含 `DH4`、`AD` 内容。

### Step 3：推进 Double Ratchet

已知 `SK` 后先当作初始 `RK`+`CKs`（实现各异），再按消息头逐条推进：
```python
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def kdf_rk(rk, dh_out):                       # rk 是 salt
    out = HKDF(hashes.SHA256(), 64, rk, b'WhisperRatchet').derive(dh_out)
    return out[:32], out[32:]
def kdf_ck(ck):
    return (hmac.new(ck, b'\x01', 'sha256').digest(),
            hmac.new(ck, b'\x02', 'sha256').digest())

def recv(state, header, aead_open):
    dh, pn, n = header
    if dh != state['DHr']:                     # 新棘轮公钥 → DH 棘轮推进
        state['RK'], state['CKr'] = kdf_rk(state['RK'], dhf(state['DHs'], dh))
        state['DHr'], state['Nr'] = dh, 0
    while state['Nr'] < n:                     # 跳过的键要缓存
        mk, state['CKr'] = kdf_ck(state['CKr'])
        state['MKSKIPPED'][(dh, state['Nr'])] = mk; state['Nr'] += 1
    mk, state['CKr'] = kdf_ck(state['CKr']); state['Nr'] += 1
    return aead_open(mk, header)
```
失败分支：解密失败但 `SK` 已验证 → 检查 `AD` 是否含 header、`info` 串、是否要先做一次 DH 棘轮、`pn` 的语义。

### Step 4：无 OPK → 重放与键复用

无 `OPK` 时初始消息可原样重放，Bob 每次算出同一 `SK`。若 Bob 立刻用同一 `SK`（而非先做 DH 棘轮）回复，两个方向就共用密钥材料 → 流密码/计数器模式下可异或恢复明文（**需实测**，AEAD 下需先确定 nonce 是否也复用）。此外 `EK` 复用 + 同一 `OPK` 会让两个会话的 `SK` 完全相同。

### Step 5：私钥泄漏的边界

- `IKB` 私钥泄漏 → 可冒充 Bob 与任意 Alice 完成 X3DH（Alice 无指纹比对时无感知）；也是 KCI 的入口。
- `SPKB` + `IKB` 私钥泄漏，且历史会话**无** `OPK` → 可重算历史 `SK`（spec §4.6）。
- `OPK` 私钥未按约定删除 → 未来泄漏可解历史会话，前向保密失效。
- DH 棘轮私钥被两条不同棘轮步复用 → 当前与过去链可被关联，post-compromise security 失效。

### Step 6：MITM 与身份错绑

无带外指纹比对时，中间人可分别与双方各建一个会话（`IK` 各不同），全程转发；也可做"身份错绑"（Charlie 把 Bob 的指纹说成自己的）——对策是把更多身份信息塞进 `AD` 或指纹。CTF 里常见"给两条独立会话的密文要求证明是同一发送者"。

## 常见变体与绕过

| 变体 | 要点 |
| --- | --- |
| 无 OPK 的 bundle | 前向保密退化为 SPK 生命周期；初始消息可重放 |
| OPK 复用 | 服务器未删、或并发取件时同一 OPK 发两次 |
| PQXDH | 在 X3DH 上叠加 ML-KEM 封装，`SK` 输入多一项 `SS`；漏掉即不匹配 |
| Sender Keys / 群组 | 发送方链 + 每成员分发，成员变更需重发密钥 |
| Sealed Sender | 信封里不带发送者身份，靠证书认证；CTF 常考"元数据泄漏" |
| 只做单向棘轮 | 缺 DH 棘轮 → 无恢复性，长期密钥泄漏即全解 |
| 头字段未认证 | 改 `pn`/`n`/`dh` 造成拒绝服务或键错位 |
| 状态未删旧键 | `MKSKIPPED` 或旧 `CK` 残留 → 事后泄漏可解历史 |

## 工具与脚本模板

**X3DH 四 DH + HKDF 自检（与题目实现对拍）**
```python
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
ika, eka = X25519PrivateKey.generate(), X25519PrivateKey.generate()
ikb, spkb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
opkb = X25519PrivateKey.generate()
dh = lambda a, b: a.exchange(b.public_key())
a_side = dh(ika, spkb) + dh(eka, ikb) + dh(eka, spkb) + dh(eka, opkb)
b_side = dh(spkb, ika) + dh(ikb, eka) + dh(spkb, eka) + dh(opkb, eka)
assert a_side == b_side                      # 双方 IKM 必须逐字节相同
```
（`public_bytes_raw()` 需 cryptography 40+）

**棘轮链快进（给定 RK/CK 与目标序号批量出键）**
```python
def chain(ck, upto):
    keys = []
    for _ in range(upto):
        mk, ck = kdf_ck(ck); keys.append(mk)
    return keys, ck
_, ck_after = chain(ck, 10)                   # 取前 10 个消息键（kdf_ck 见 Step 3）
```

**需实测**：`KDF_RK` 的 `info` 串与输出切分（部分实现先 `CK` 后 `RK`）、初始 `SK` 到 `RK`/`CKs` 的映射、`AD` 的序列化（长度前缀 vs 裸拼接）。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 漏 `0xFF` 前缀 | `SK` 全错 | X25519 用 32 字节 `0xFF`，X448 用 57 |
| `rk` 与 `dh_out` 位置写反 | 首条能解、换棘轮即废 | `rk` 作 HKDF salt，`dh_out` 作 IKM |
| 混淆 `0x01`/`0x02` | `mk` 与下一条 `ck` 互换 | `0x01`→消息键，`0x02`→链键 |
| 忽略 `pn` | 跨链消息定位失败 | 用 `pn` 补旧链的剩余键 |
| `AD` 不含 header | 篡改后仍"解密成功" | 把 `Encode(header)` 放进 AD |
| X25519 公钥端序 | 交换结果错 | 线上是小端 u 坐标，`public_bytes_raw` 已统一 |
| 把 X25519 密钥当 Ed25519 用 | 验签失败 | 需 XEdDSA 的双向映射（birational map） |
| `MAX_SKIP` 无上限 | 内存爆/DoS | 限制跳键数并拒绝超限链 |
| 用后不删 `mk` | 重放或键复用 | 解密成功即刻清除 |

**如何确认假设**
1. 双方独立算出的 `IKM` 与 `SK` 必须逐字节相同；不等就是参数顺序或前缀错。
2. 用 `SK` 解开题目给的初始密文（`AD` 同题目），而不是自己重造的 AD。
3. 对称棘轮不可逆：只能从已知 `CK` 正向推出 `mk` 并验证解密，无法由 `mk` 反推 `CK`；DH 棘轮可双向验证同一 `RK`。

## 进阶方向

- PQXDH：`X25519 + ML-KEM-768` 混合，`SK` 输入含 KEM 共享密钥；关注"降级到纯 X3DH"的检测。
- 群组：Sender Keys 与 MLS（RFC 9420）的树形棘轮差异，成员移除时的前向保密。
- 形式化验证：Tamarin/ProVerif 对 X3DH 的 `reveal` 建模，eprint 2016/1013 的弱前向保密结论。

## 参考来源

- [The X3DH Key Agreement Protocol (Signal Spec, rev 1)](https://signal.org/docs/specifications/x3dh/) — 访问于 2026-12-03
- [The Double Ratchet Algorithm (Signal Spec)](https://signal.org/docs/specifications/doubleratchet/) — 访问于 2026-12-03
- [A Formal Security Analysis of the Signal Messaging Protocol (eprint 2016/1013)](https://eprint.iacr.org/2016/1013) — 访问于 2026-12-03
- [The Double Ratchet: Security Notions, Proofs, and Modularization (eprint 2018/1037)](https://eprint.iacr.org/2018/1037) — 访问于 2026-12-03
- [Automated Formal Analysis of Signal's Double Ratchet (eprint 2026/727)](https://eprint.iacr.org/2026/727) — 访问于 2026-12-03
- [RFC 7748: Elliptic Curves for Security (X25519/X448)](https://www.rfc-editor.org/rfc/rfc7748.html) — 访问于 2026-12-03
- [RFC 5869: HKDF: HMAC-based Extract-and-Expand KDF](https://www.rfc-editor.org/rfc/rfc5869.html) — 访问于 2026-12-03
- [libsignal（Signal 官方协议实现）](https://github.com/signalapp/libsignal) — 访问于 2026-12-03
