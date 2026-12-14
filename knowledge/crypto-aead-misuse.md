---
title: "CTF Crypto - AEAD 模式误用与降级攻击"
categories: ["crypto"]
topics:
  - "CCM/EAX/SIV/OCB 的 nonce 与计数器约束"
  - "AAD 未认证与字段绑定缺失"
  - "截断标签、验证顺序与失败 oracle"
  - "跨模式密钥复用与 nonce 空间耗尽"
  - "实现库默认参数差异与协议降级"
signals:
  - "接口同时支持 aes-128-gcm / chacha20-poly1305 / aes-256-ccm 并可协商"
  - "解密失败返回不同错误码（bad tag / bad length / padding error）"
  - "nonce 由会话 ID 或计数器生成，位数不足 96 位"
  - "tag 长度可变且服务端接受 4–8 字节的短标签"
  - "协议头字段（version、seq、type）未纳入 AAD"
  - "同一密钥同时用于加密与消息认证（encrypt-and-MAC）"
load_when: "目标出现多种 AEAD 模式、可协商算法、解密错误可区分或 AAD 覆盖不全时加载本文"
---

# CTF Crypto - AEAD 模式误用与降级攻击

> **适用版本**：通用协议/实现缺陷；实践覆盖 OpenSSL 1.1.1–3.4、BoringSSL、libsodium 1.0.16–1.0.20、pycryptodome 3.10–3.21、Java JCE 8–21
> **最后更新**：2026-12-13
> **覆盖**：CCM/EAX/SIV/OCB 约束差异、AAD 绑定缺失、截断标签与验证顺序、解密失败 oracle、跨模式复用、降级路径
> **参考**：NIST SP 800-38C、RFC 3610、RFC 5297、RFC 7253、RFC 5116、libsodium 文档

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

- 看到协议里有 `cipher_suite`、`alg`、`mode` 协商字段 → 降级攻击的第一入口，先看能否把强模式谈成弱模式或 `none`。
- 看到解密失败返回**不同**错误文本（`invalid tag` vs `invalid length` vs `bad padding`）→ 存在判定 oracle，可做逐字节/逐块恢复。
- 看到 `tag` 长度可配（4/8/12/16）且服务端接受短标签 → 伪造成本从 `2^128` 降到 `2^32`，优先爆破而非求逆。
- 看到 nonce 只有 8 字节或由自增计数器生成 → CCM 的 `L` 参数、GCM 的 `J0` 派生、ChaCha20 的 64 位计数器都会被牵动，先算计数器空间。
- 看到 AAD 只包含「消息体」而不含 `seq`、`type`、`version` 等头部 → 头部可被篡改而标签不变，这是「未认证字段」的典型。
- 看到协议允许「先解密后验签」或「先返回明文长度再校验」→ 验证顺序缺陷，可能形成 padding-oracle 式的长度泄漏。
- 看到同一 key 既用于 `AES-GCM` 又用于 `HMAC`，或用于两种不同 AEAD 模式 → 跨模式密钥复用，攻击面从「算法强度」转到「实现假设」。
- 看到实现用 `random` 而非 `secrets`/`os.urandom` 生成 nonce → 可预测 nonce，等价于 nonce 重用（详见 GHASH 一文）。
- 看到 SIV 模式被当作「普通 AEAD」用于在线协议 → SIV 的 nonce 重用安全性依赖「每条消息确定性」，若实现每次随机 nonce 会让标签失去确定性，反而破坏其设计前提。
- 看到 OCB 出现在 CTF 里 → 多为自实现或专利期旧库，重点查「nonce 长度与 tag 长度可选」带来的参数混淆。

按序补测（命中即止）：

1. 先做降级：把 `cipher_suite` 改成最弱或 `0x0000`，观察服务端是否仍返回成功。
2. 再查 AAD：抓包后修改一个未参与认证的头部字节，重放，看是否通过。
3. 量 tag 长度：若 < 16 字节，计算剩余安全位，决定爆破还是解方程。
4. 收集错误响应差异：连续发 20 个不同畸形请求，统计响应码/文本/耗时的分布。
5. 检查 nonce 生成：同一会话内请求 5 次，比较 nonce 是否单调、是否可预测。
6. 检查跨模式：同一 key 是否在别处被复用（配置文件、硬编码常量、会话派生）。

## 核心知识点

### 四种 AEAD 模式的参数约束差异

- GCM：nonce 建议 96 位，其它长度走 GHASH 派生 `J0`；计数器是 32 位，单条消息上限约 64 GiB。
- CCM：参数 `(nonce_len, tag_len, msg_len)` 必须显式给出，`L = 15 - nonce_len`，`L` 决定长度字段字节数，`msg_len < 2^{8L}`；nonce 越短能加密的消息越长，但重用风险越高。
- CCM 底层是 CTR + CBC-MAC，**先认证后加密**（MAC 覆盖明文），所以解密必须「先验 MAC 再解密」，实现顺序错会直接形成 oracle。
- EAX：`OMAC0(nonce) || OMAC1(AAD) || OMAC2(ciphertext)` 三段独立，nonce 任意长度，标签可截断；安全性依赖 OMAC 的 PRF 性质。
- SIV（RFC 5297）：`SIV = S2V(AAD..., plaintext)`，再把 `SIV` 当 nonce 做 CTR；**nonce 重用安全**，但同一 `(key, plaintext, AAD 集合)` 会得到相同密文（确定性加密），会泄露「消息是否重复」。
- OCB（RFC 7253）：nonce 长度 1–15 字节，tag 1–16 字节，单次密钥使用总块数有上限（约 `2^48` 块）；参数可选导致「同 key 不同 nonce 长度」的实现歧义。
- 四者的共同红线：**同一 key 下 nonce 不得重复**（SIV 除外）；区别在于违反后泄露什么：GCM 泄露 `H`，CCM 泄露 CBC-MAC 中间态，EAX 泄露 OMAC 掩码，OCB 泄露 offset 序列。
- 标签长度：GCM 允许 128/120/112/104/96/64/32；CCM 允许 4–16 的偶数；EAX/OCB 任意 1–16；截断每减少 8 位，伪造难度降一半。
- 参数混淆是最常见的 CTF 考点：`GCMParameterSpec(tagLen, nonce)` 的 `tagLen` 单位是**比特**，传 16 会被解释成 16 位而不是 16 字节。

| 模式 | nonce 长度 | 标签长度 | 违反 nonce 唯一性的后果 |
| --- | --- | --- | --- |
| GCM | 建议 96 位，其它派生 | 32–128 位 | 泄露 `H`，可任意伪造 |
| CCM | 7–13 字节 | 32–128 位偶数 | 泄露 CBC-MAC 中间态 |
| EAX | 任意 | 1–16 字节 | 泄露 OMAC 掩码 |
| SIV | 任意（内部派生） | 16 字节 | 仅泄露消息重复性 |
| OCB | 1–15 字节 | 1–16 字节 | 泄露 offset 序列 |

### AAD 未认证与字段绑定缺失

- AEAD 的 AAD 只影响标签，不影响密文；**AAD 之外的任何字段都不受保护**，改动后标签仍可能通过。
- 典型漏洞形态：协议头 `seq`、`type`、`version`、`recipient` 未纳入 AAD，攻击者改 `recipient` 即可让服务端把消息转给攻击者，标签依然合法。
- 另一种形态：AAD 只拼接了部分字段（如只拼 `user_id` 不拼 `role`），改 `role` 提权。
- 长度混淆：实现用 `aad = json.dumps(header)` 但校验时用 `header["user"]`，序列化顺序/空格差异导致两端算出不同 AAD，服务端可能放宽为「不算 AAD」。
- 空 AAD 陷阱：某些库（pycryptodome）默认 AAD 为空，若代码忘记传 `update(aad)`，标签只覆盖密文，头部完全裸奔。
- 跨协议复用：同一 key 下 GCM 的 AAD 语义与另一个协议的「明文前缀」不同，把一条协议的输出搬到另一协议可绕过绑定。
- 判据：修改未认证字段后重放，若返回 `ok` 或错误从 `bad tag` 变成其它类型，说明该字段未进 AAD。
- 修复视角：AAD 必须是「规范化后的完整头部」，包含长度前缀，避免拼接歧义（`a||b` 与 `a'||b'` 碰撞）。

### 截断标签、验证顺序与失败 oracle

- 截断标签的安全界是 `2^{-t}`（`t` 为保留位数），4 字节标签意味着平均 `2^31` 次请求可伪造一条，CTF 里通常直接可爆破。
- 验证顺序缺陷：先解密再验签，会把「解密是否产生合法结构」的信息泄漏出去；对 CCM 尤其致命，因为 CCM 的 MAC 覆盖明文。
- padding oracle 的 AEAD 变体：CBC 时代看 padding，AEAD 时代看「解密后 JSON 解析失败」与「tag 失败」的差异。
- 时序侧信道：`hmac.compare_digest` 与 `==` 的差异；标签比较用短路 `==` 时，逐字节匹配会带来纳秒级差异，CTF 里通常需要上万次采样。
- 长度泄漏：某些实现先检查 `len(ct)` 再验签，长度不同返回不同错误，可用于推断明文长度。
- 失败分支设计：正确做法是「任何失败都返回同一个错误、同一耗时」，CTF 中要看服务端是否做到了。
- 攻击转化：把 oracle 变成「明文恢复」需要构造 `C' = C ⊕ Δ` 并观察响应，逐块推进；每块 16 字节，256 次请求/字节是可接受成本。

```python
# 判定 oracle 的最小探针：统计不同畸形请求的响应差异
import requests, statistics
url = "http://target/api/decrypt"
base = bytes.fromhex("00"*12) + b"A"*16 + b"\x00"*16

def probe(payload, n=30):
    codes, times = [], []
    for _ in range(n):
        t0 = time.perf_counter()
        r = requests.post(url, data=payload, timeout=3)
        times.append(time.perf_counter() - t0)
        codes.append((r.status_code, r.text[:40]))
    return set(codes), statistics.median(times)

for name, p in [
    ("tag 全零", base),
    ("截断 tag", base[:-8]),
    ("长度错", base[:-1]),
]:
    print(name, probe(p))
```

### nonce 空间、计数器与跨会话重用

- 计数器型 nonce 的两个坑：位宽不足（32 位计数器在高频服务上几小时回绕）与「重启归零」（容器重启后从 0 开始）。
- 多进程/多实例部署：每个实例独立计数器，若没有实例 ID 前缀，跨实例必然碰撞。
- 会话派生 nonce：`nonce = HKDF(session_key, counter)`，若 `session_key` 复用则 nonce 复用。
- CCM 的 `L` 与 nonce 长度耦合：把 nonce 从 13 字节改成 7 字节，可加密消息上限从 256 字节涨到 `2^64`，但碰撞概率同步上升。
- ChaCha20-Poly1305（RFC 8439）用 96 位 nonce + 32 位计数器，单条消息上限 256 GiB，但 nonce 只有 96 位，随机生成时生日界约 `2^48` 条消息。
- 跨模式密钥复用：同一 key 在 GCM 下产生的 `E_K(0)` 与在 CBC 下的第一块加密结果相同，可把「GCM 的 H」直接当「CBC 的 E_K(0)」用，构造跨模式攻击。
- 降级路径：协议协商若允许 `AES-128-CBC` 回退，攻击者把 AEAD 套件改成 CBC 套件，服务端仍用同一 key 解密，padding oracle 复活。
- 检测方法：对同一 key 用两种模式各加密一次，比较第一块输出是否相同；相同即证明密钥复用。

### 实现库的默认值与行为差异

- pycryptodome `AES.MODE_GCM`：`nonce` 默认随机 16 字节（非 12！），`mac_len` 默认 16；忘记传 `nonce` 会得到 16 字节 nonce，服务端按 12 字节解析必然错位。
- Python `cryptography` `AESGCM`：强制 nonce 8–128 字节，标签固定 16 字节，空 AAD 需显式传 `None`。
- OpenSSL `EVP_EncryptInit_ex`：GCM 的 `tag` 必须在 `EVP_EncryptFinal_ex` 之后取，顺序错会得到全零标签。
- Java `GCMParameterSpec(tLen, nonce)`：`tLen` 单位是比特；`Cipher.getInstance("AES/GCM/NoPadding")` 不带参数时默认 128 位标签。
- libsodium `crypto_aead_xchacha20poly1305_ietf_encrypt`：nonce 固定 24 字节；`crypto_aead_chacha20poly1305_encrypt`（原版）nonce 8 字节，两者混用会直接报错或错位。
- Go `cipher.NewGCM`：nonce 长度由 `NonceSize()` 给出，默认 12；`NewGCMWithNonceSize` 可改，`NewGCMWithTagSize` 可截断（已标记 deprecated 风险）。
- Rust `aes-gcm` crate：`Aes256Gcm::new` 默认 12 字节 nonce、16 字节 tag，`AeadInPlace` 的 `encrypt_in_place_detached` 返回独立 tag。
- 判据：抓包看 nonce 长度是否为 12；不是则优先怀疑「库默认 16 字节 nonce + 服务端硬编码解析」。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（GCM/CCM/EAX/SIV/OCB 的模式约束是否仍成立）｜L2 实现/库层（OpenSSL、pycryptodome、Java JCE、libsodium 的具体版本行为）｜L3 工具/环境层（Python、JDK、默认 provider 与平台策略）｜L4 题型/出题层（CTF 里还是不是"协商降级 + 错误 oracle"）；越靠 L1 失效越慢，越靠 L3 越容易被一次运行时升级整体带走。
- **L1｜GCM 的 nonce 重用与 GHASH 密钥恢复**：仍然成立。这是 96 位 nonce 加 32 位计数器的代数结果，不随库版本变化；真正收窄的是真实协议——TLS 1.3（RFC 8446，2018-08）用 64 位序列号派生 nonce，浏览器不会给你复用机会，所以正文「四种 AEAD 模式的参数约束差异」里的 nonce 空间计算只在自实现服务上成立。
- **L1｜AAD 未认证与字段绑定缺失**：条件可用。AEAD 的 AAD 只影响标签，头部字段不进 AAD 就是裸奔，这条性质不变；但现代协议栈（TLS 1.3 记录层把 opaque_type、legacy_version、length 全算进 AAD）已经堵上，题面出现"只拼 user_id 不拼 role"才是正文 Step 2 的靶子。
- **L2｜Java JCE 的 `GCMParameterSpec(tagLen, nonce)`**：仍然成立。JDK 21（2023-09）里 `tagLen` 单位依然是比特，传 16 得到的是 16 位标签而不是 16 字节，这个参数混淆是正文里最稳的 L2 考点；JDK 24（2025-03）也没改语义，写 PoC 前先打 `getTLen()` 确认。
- **L2｜OpenSSL 3.x 的 AEAD 短标签**：窗口收窄。3.4（2024-10）仍允许 4–16 字节标签，但要在 EVP 层显式设 `EVP_CTRL_GCM_SET_TAG`；`openssl enc` 根本不支持 GCM，会直接报 AEAD ciphers not supported，想用命令行复现短标签爆破必须写 C 或 Python。
- **L2｜OCB 在主流库的缺席**：仅历史题。RFC 7253 的 OCB 在 OpenSSL 3.4 与 JDK 21 的算法表里都没有（以 `openssl list -cipher-algorithms` 的输出为准），所以 CTF 里出现的 OCB 一律是自实现，正文"nonce 1–15 字节、tag 1–16 字节"的参数混淆才对得上；换成库自带的 GCM/CCM 就不存在这条。
- **L3｜libsodium 1.0.20 的 8 字节 nonce 接口**：条件可用。`crypto_aead_chacha20poly1305`（原版 8 字节 nonce）在 1.0.20（2024）里仍在，但与 12 字节的 `_ietf` 变体不互通；正文"nonce 只有 8 字节就按原版计数器算"的推断，遇到 `_ietf` 调用点会直接错位。
- **L3｜pycryptodome 3.21 的 `update(aad)` 默认空**：仍然成立。3.21（2024-08）没有改 API，忘记 `cipher.update(aad)` 时标签只覆盖密文，正文"空 AAD 陷阱"的判据依旧有效；自检方式是同一密文改一个头部字节，看是否仍能验签通过。
- **L4｜出题形态迁移**：条件可用。2018–2021 的题多是"短标签直接爆破"，2023 年后转成"给一个可协商 cipher_suite 的服务端加源码"，考的是 AAD 覆盖与验证顺序；只做模式识别、不做错误分布统计的脚本打不动这类题。
- **验证**：`openssl version -a` 看是否为 3.x、`python -c "import Crypto; print(Crypto.__version__)"` 看 pycryptodome 版本，再取同一组 (key, nonce, aad) 分别走 pycryptodome 与 `cryptography` 的 AESGCM 各加密一次，密文与标签一致才说明两条实现路径等价。

## 攻击链与解题流程

### Step 1：枚举协议支持的 AEAD 套件与降级空间

**目的**：找出「能谈下来的最弱模式」，把攻击从密码学难度降为实现难度。

**命令**：

```bash
# TLS 场景：枚举套件
nmap --script ssl-enum-ciphers -p 443 target
# 自研协议：抓包后改 cipher_suite 字段重放
python -c "
import socket
p = bytes.fromhex('00000010') + b'\x00\x01' + b'\x13\x02'  # 改成弱套件
s = socket.create_connection(('target', 9000)); s.send(p); print(s.recv(64).hex())
"
```

**失败分支**：若服务端拒绝所有降级（返回 `handshake_failure`），转去检查「同一 key 是否在多处复用」——从配置文件、环境变量、镜像层里找硬编码 key；若完全无降级空间，直接进 Step 3 找 oracle。

### Step 2：定位未认证字段并构造重放

**目的**：找出「改了也不影响标签」的字段，这是最省力的越权路径。

**命令**：

```python
import requests, json
hdr = {"user":"alice","role":"user","seq":1,"ver":1}
body = bytes.fromhex("...")
r = requests.post("http://target/api/send", json={"hdr":hdr,"body":body.hex()})
# 逐个字段做 ±1 修改，观察响应
for k in hdr:
    h2 = dict(hdr); h2[k] = str(h2[k]) + "x"
    resp = requests.post("http://target/api/send", json={"hdr":h2,"body":body.hex()})
    print(k, resp.status_code, resp.text[:30])
```

**失败分支**：若所有字段改动都被拒，说明 AAD 覆盖完整；转而攻击「AAD 拼接歧义」（长度前缀缺失导致的 `a||b` 碰撞），构造两个不同头部产生相同 AAD 字节串。

### Step 3：用错误差异建立 oracle

**目的**：把「解密失败」变成「可区分的比特信息」，为逐块恢复铺路。

**命令**：

```python
# 记录 (响应码, 响应长度, 耗时) 三元组，寻找可区分维度
import requests, time
def probe(data):
    t = time.perf_counter()
    r = requests.post("http://target/dec", data=data, timeout=2)
    return r.status_code, len(r.content), round((time.perf_counter()-t)*1000, 2)
for delta in [b"\x00"*16, b"\x00"*15 + b"\x01", b"\x00"*16 + b"\x00"]:
    print(probe(delta))
```

**失败分支**：若三类响应完全一致（统一错误 + 恒定耗时），说明实现已做严格统一；改用「长度侧信道」（发送不同长度密文，观察连接关闭时间）或直接转 Step 4 的截断标签爆破。

### Step 4：针对截断标签做伪造/爆破

**目的**：在标签位数不足时，用统计学而非代数方法伪造合法消息。

**命令**：

```bash
# 4 字节标签：期望 2^31 次请求，CTF 中通常用并行 + 服务端无速率限制
seq 1 100000 | xargs -P 32 -I{} python forge_once.py --target http://target/dec | grep -m1 ok
```

**失败分支**：若服务端限速或锁账号，改为「解 H 后直接算标签」（GCM，见另一篇）；若是 CCM/EAX 截断标签，先恢复内部掩码再算，不能纯爆破。

### Step 5：跨模式复用密钥做终局利用

**目的**：当单模式攻击被堵死时，用「同一 key 在另一模式下的行为」打开缺口。

**命令**：

```python
from Crypto.Cipher import AES
key = bytes.fromhex("...")          # 从配置泄露或派生得到
# 验证密钥复用：GCM 的 H == CBC 下 E_K(0)
h = AES.new(key, AES.MODE_ECB).encrypt(b"\x00"*16)
print("E_K(0) =", h.hex())
# 若服务端 GCM 的 H 可从重用攻击恢复，比较两者是否相等
```

**失败分支**：若 `E_K(0)` 与服务端行为对不上，说明 key 经过了 KDF 或域分离（如 `HKDF(key, info="gcm")`），此时跨模式攻击失效，回到 Step 3 深挖 oracle 的时序维度。

## 常见变体与绕过

- **套件降级到 CBC**：协商层允许 `TLS_RSA_WITH_AES_128_CBC_SHA`；判据是握手后抓包看到 record 版本回退且无 AEAD 标签。
- **AAD 只覆盖正文**：头部 `seq`/`type` 裸奔；判据是改头部后服务端仍返回 `ok`。
- **AAD 拼接歧义**：`aad = user + role` 无长度前缀，`("ab","c")` 与 `("a","bc")` 同字节；判据是构造两组不同字段得到相同标签。
- **标签截断到 4 字节**：伪造成本 `2^32`；判据是响应里 tag 字段 8 个 hex 字符。
- **先解密后验签**：CCM 实现顺序错；判据是畸形密文返回「JSON 解析错误」而非「tag 错误」。
- **nonce 计数器回绕**：32 位计数器在高频服务上几小时复用；判据是大量请求后 nonce 重复出现。
- **重启归零**：容器重启后 nonce 从 0 开始；判据是两次连接的首条密文 nonce 相同。
- **跨模式密钥复用**：同 key 用于 GCM 与 HMAC；判据是 `HMAC(key, "")` 与 GCM 内部量存在可验证关系。
- **SIV 被当普通 AEAD 用**：随机 nonce 破坏确定性；判据是同一明文两次加密得到不同密文，且协议依赖「去重」语义。
- **参数单位混淆**：`tagLen` 传 16 被当 16 位；判据是服务端接受的标签长度异常短。
- **空 AAD 默认值**：库默认不传 AAD；判据是代码里没有 `update(aad)` 调用。
- **OCB 的 nonce 长度歧义**：同 key 下 15 字节 nonce 被截断成 12 字节；判据是不同长度 nonce 产生相同密文前缀。

## 工具与脚本模板

- `nmap --script ssl-enum-ciphers`：枚举 TLS 套件，定位降级空间。
- `testssl.sh`：`./testssl.sh --protocols --ciphers target`，比 nmap 更细的套件与降级报告。
- `openssl s_client -cipher 'AES128-SHA'`：强制弱套件握手，验证服务端是否接受。
- `pycryptodome`：`AES.new(key, AES.MODE_CCM, nonce=n, mac_len=t)`，CCM 参数最灵活。
- `cryptography`：`AESCCM(key, tag_length=16)`、`AESOCB`、`AESGCM`，对比三种实现行为。
- `libsodium`（`pynacl`）：`crypto_aead_xchacha20poly1305_ietf`，nonce 24 字节，用于跨库差异测试。
- `scapy`：构造自定义 AEAD 协议报文，`Raw(load=...)` 改字段最方便。
- `pwntools`：`remote()` + `p.recvrepeat()`，oracle 攻击的胶水层。
- `tlsfuzzer`：TLS 协议级模糊测试，专测降级与参数混淆。
- `Wireshark`：`tls.handshake.ciphersuite` 过滤器，快速看协商结果。
- `hyperfine`：对比两种实现（如 `==` vs `compare_digest`）的耗时分布。
- `z3-solver`：把「未知字段 + 标签约束」建模成位向量方程。

```python
# 最小 oracle 探测器：区分「tag 错」「长度错」「结构错」三类响应
import requests, time, statistics

URL = "http://target/api/decrypt"

def classify(nonce: bytes, ct: bytes, tag: bytes) -> dict:
    payload = nonce + len(ct).to_bytes(4, "big") + ct + tag
    t0 = time.perf_counter()
    r = requests.post(URL, data=payload, timeout=3)
    dt = (time.perf_counter() - t0) * 1000
    return {"code": r.status_code, "len": len(r.content),
            "head": r.text[:32], "ms": round(dt, 2)}

n12 = b"\x00" * 12
base = {"tag_ok":  classify(n12, b"A" * 16, b"\x00" * 16),
        "tag_short": classify(n12, b"A" * 16, b"\x00" * 4),
        "len_bad": classify(n12, b"A" * 15, b"\x00" * 16)}
for k, v in base.items():
    print(k, v)
# 若三者 (code,len) 有差异 → 存在判定 oracle，可进入逐块恢复
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 客户端加密、服务端解密总失败 | 两边 AAD 序列化顺序不同（JSON 键序） | 用规范化字节串（排序键 + 长度前缀）重算 |
| 标签长度对不上 | `tagLen` 单位是比特不是字节 | 传 `128` 而非 `16`，或按库文档换算 |
| CCM 解密报 `mac check failed` 但数据看着对 | CCM 的 MAC 覆盖明文，顺序必须先验后解 | 按 RFC 3610 顺序实现，别先解密 |
| 降级后被服务端拒绝 | 服务端有套件白名单 | 改试「同套件不同参数」（nonce/tag 长度） |
| 改头部后标签仍通过 | 该字段未进 AAD | 确认 AAD 构造代码，找漏拼字段 |
| nonce 看似随机但实际重复 | 随机源是 `random` 而非 `secrets` | 收集 1000 条 nonce 做碰撞/可预测性检验 |
| 跨模式密钥复用验证失败 | key 经过 HKDF 域分离 | 从代码里找 `info`/`salt` 参数，重建派生 |

- 验证：改动一个 AAD 字节后标签必须失效，否则该字节不在 AAD 内。
- 验证：同一 `(key, nonce, plaintext, aad)` 两次加密结果必须完全一致（确定性检查），否则实现有隐藏随机源。
- 验证：截断标签场景下，伪造成功率应接近 `2^{-t}`，用 1000 次试验统计验证。
- 验证：降级前后服务端使用的 key 相同（比较 `E_K(0)` 或首块密文），才能做跨模式攻击。
- 验证：oracle 探针的三类响应在 `(code, len, ms)` 上至少一维可区分，才算 oracle 成立。
- 验证：nonce 计数器在高并发下不回绕（压测 10 万次，检查重复率）。

## 进阶方向

- 研究「AAD 拼接歧义」的系统化构造：给定字段集合，枚举所有无长度前缀的拼接方式，找出能产生碰撞的组合。
- 实验 SIV 的确定性泄漏：在「消息重复」可观测的协议里，量化攻击者能从「相同密文」推断多少信息。
- 对比四种 AEAD 在 nonce 重用下的实际泄漏量：用固定 key 与 nonce，测量恢复内部状态所需的样本数与计算量。
- 探索「验证顺序」的时序可观测性：用 `hyperfine` 测 `==` 与 `compare_digest` 的分布差异，评估逐字节攻击的可行性。
- 研究跨模式密钥复用的通用判据：给定黑盒加密接口，能否用 chosen-plaintext 区分「同 key 不同模式」。
- 分析 TLS 1.3 的 AEAD 降级防护：`cipher_suite` 绑定到 `HKDF-Expand-Label` 的 `info`，验证域分离是否真的阻断了跨套件复用。
- 构造「参数混淆」测试集：对 8 种主流库分别传 `tagLen ∈ {16,128}`，记录实际行为差异，形成选型对照表。

## 参考来源

- NIST SP 800-38C: Recommendation for Block Cipher Modes of Operation: The CCM Mode for Authentication and Encryption — https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final （访问于 2026-12-13）
- RFC 3610: Counter with CBC-MAC (CCM) — https://www.rfc-editor.org/rfc/rfc3610 （访问于 2026-12-13）
- RFC 5297: Synthetic Initialization Vector (SIV) Authenticated Encryption Using AES — https://www.rfc-editor.org/rfc/rfc5297 （访问于 2026-12-13）
- RFC 7253: The OCB Authenticated-Encryption Algorithm — https://www.rfc-editor.org/rfc/rfc7253 （访问于 2026-12-13）
- RFC 5116: An Interface and Algorithms for Authenticated Encryption — https://www.rfc-editor.org/rfc/rfc5116 （访问于 2026-12-13）
- RFC 8439: ChaCha20 and Poly1305 for IETF Protocols — https://www.rfc-editor.org/rfc/rfc8439 （访问于 2026-12-13）
- libsodium 文档（AEAD 原语与 nonce 长度） — https://doc.libsodium.org/secret-key_cryptography/aead （访问于 2026-12-13）
- Python cryptography 文档（AEAD 类） — https://cryptography.io/en/latest/hazmat/primitives/aead/ （访问于 2026-12-13）
- pycryptodome 文档（CCM/EAX/OCB/GCM） — https://pycryptodome.readthedocs.io/en/latest/src/cipher/modern.html （访问于 2026-12-13）
