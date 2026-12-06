---
title: 前端加密与签名逆向
categories: ["web"]
topics: ["加密库指纹识别", "DevTools 断点定位", "AES 参数提取与复现", "RSA 公钥与 n/e 还原", "签名重放与去混淆"]
signals: ["CryptoJS", "JSEncrypt", "sign 参数", "timestamp 与 nonce", "encrypted 请求体"]
load_when: 请求体或参数出现密文、sign 签名、timestamp/nonce，或页面加载了 CryptoJS/jsencrypt/sm-crypto/forge 等库，需要还原算法以构造、篡改或重放请求时加载。
---

# 前端加密与签名逆向

> **适用版本**：任意前后端分离站点，不限框架；加密/签名发生在浏览器侧即成立，Node/Java/PHP/Go 后端同理
> **最后更新**：2026-12-06
> **覆盖**：库指纹、DevTools 断点与 hook 定位、AES 五要素与 Node/Python 双跑复现、RSA 公钥与 n/e 还原、sign/timestamp/nonce 重放窗口、obfuscator.io 去混淆、wasm 黑盒调用
> **边界**：wasm 二进制结构、指令栈机、Emscripten 胶水与 bytenode 见 `knowledge/reverse-wasm-js.md`，本文只讲业务链路上「怎么把请求重放出去」
> **参考**：见文末「参考来源」

## 识别与 Triage

**第一信号**：请求体里出现**不是明文业务字段**的值——一长串 base64 或 hex（键名常为 `data`、`encrypted`、`params`），或成组出现的 `sign` + `timestamp` + `nonce`；页面加载了 `crypto-js.js`、`jsencrypt.js`、`sm-crypto`、`forge`。

**探测命令（只读，不改目标状态）**：

```bash
# 1. 看请求体形态：明文 / 密文 / 密文+签名
curl -s -X POST https://t/api/login -H 'Content-Type: application/json' -d '{"username":"u","password":"p"}' -i
# 2. 列出页面加载的 JS 与 wasm
curl -s https://t/ | grep -oE '(src|href)="[^"]+\.(js|wasm)[^"]*"'
# 3. 单文件搜库指纹
curl -s https://t/static/app.js | grep -oE '(CryptoJS\.[A-Za-z.]+|JSEncrypt|sm2|sm3|sm4|forge\.[a-z]+|nacl\.[a-z]+)' | sort -u
# 4. 找 RSA 公钥
curl -s https://t/static/app.js | grep -oE 'BEGIN PUBLIC KEY[^"]{0,400}' | head -3
# 5. 找签名与随机数入口
curl -s https://t/static/app.js | grep -oE '(sign|signature|nonce|timestamp)[^,;{}]{0,80}' | head -20
# 6. 判断是否混淆（_0x 变量与字符串数组）
curl -s https://t/static/app.js | grep -cE '_0x[0-9a-f]{4,}'
# 7. 看是否有独立取 key 的接口
curl -s https://t/static/app.js | grep -oE '/[a-z/]*(key|publickey|secret)[a-z/]*' | sort -u | head
```

**现象 → 推断**：

| 现象 | 推断 |
| --- | --- |
| 单字段 base64，长度随明文线性增长且为 16 的倍数 | 分组对称加密（AES/DES/SM4），CBC/ECB + Pkcs7 |
| 密文每次不同、前 8 字节解出 `Salted__` | CryptoJS 字符串 key 走 EvpKDF，随机 salt |
| 长度固定 172/344 字符且分段重复 | RSA-1024/2048 分段加密（PKCS#1 上限 117/245 字节） |
| 只有 `sign`，没有密文 | 明文 + 摘要签名（MD5/HMAC-SHA256），改包即失效 |
| `timestamp` 是 13 位 | 毫秒时间戳，服务端通常校验 ±5 分钟窗口 |
| 引用 `crypto-js.min.js` | 默认 CBC + Pkcs7；key 多为硬编码或接口下发 |
| 引用 `sm-crypto` | 国密 SM2/SM3/SM4，政企/银行项目常见 |
| 有 `.wasm` 且 JS 侧只有 `exports.encrypt(ptr, len)` | 算法在 wasm 里，只能黑盒调用或静态逆 |

## 核心知识点

### 1. 常见库指纹

| 库 | 特征字符串 | 默认参数 | 备注 |
| --- | --- | --- | --- |
| CryptoJS（`crypto-js`） | `CryptoJS.enc.Base64.stringify`、`CryptoJS.AES.encrypt` | `AES.encrypt(msg, key)` 默认 **CBC + Pkcs7**；字符串 key 经 EvpKDF 生成 256-bit key + 8 字节 salt | 只有显式传 `{mode, padding, iv}` 才是看到的那套参数 |
| jsencrypt | `JSEncrypt`、`setPublicKey`、`-----BEGIN PUBLIC KEY-----` | RSA PKCS#1 v1.5，默认 1024 位 | 另有 `signSha256`/`encryptOAEP`；PEM 的 modulus 即 `n` |
| forge | `forge.pki`、`forge.cipher.createCipher` | AES-CBC 需显式传 iv，无隐式派生 | 体积大，老项目与国密封装常见 |
| sm-crypto | `sm2.doEncrypt`、`sm3`、`sm4.encrypt` | SM4 默认 ECB；SM2 默认 C1C3C2 | `cipherMode: 1` 可切 C1C2C3 |
| tweetnacl | `nacl.secretbox`、`nacl.box`、`nacl.sign` | XSalsa20-Poly1305，nonce 24 字节 | 前端少见，多用于 Web3 |

npm 包名是 `crypto-js`，全局变量名是 `CryptoJS`，搜源码时两个都要搜。

### 2. DevTools 里定位加密函数

- **XHR/fetch 断点**：Sources → XHR/fetch Breakpoints 加 URL 片段（如 `login`），命中的调用栈里从内向外找第一个业务命名的函数（`getSign`、`encryptData`），那才是参数汇聚点。
- **`debugger` 注入**：把候选 API 换成「先 `debugger` 再原函数」，谁调用谁被拦。
- **`Object.defineProperty` hook**：对可疑全局对象（`window.enc`、`window.utils`）的 getter 下钩子，读取即断。

```js
// 在 Sources → Snippets 里跑，或作为 DevTools 覆盖脚本注入
const _s = JSON.stringify;
JSON.stringify = function (...a) { debugger; return _s.apply(this, a); };
const _b = window.btoa;
window.btoa = function (...a) { debugger; return _b.apply(this, a); };
if (window.CryptoJS) {
  const _e = CryptoJS.enc.Base64.stringify;
  CryptoJS.enc.Base64.stringify = function (...a) { debugger; return _e.apply(this, a); };
}
```

- **`Function.prototype.apply` / `call` 断点**：混淆代码大量使用 `_0xabc.apply(...)`，在 `apply` 上下断能一网打尽，但噪音极大，建议配合条件断点（`arguments[0] && arguments[0].length > 20`）。
- **格式化后搜索常量**：S-box 首字节 `0x63`、`0x7c`，或 base64 字母表 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef`，能直接把加密实现定位到行。

### 3. AES 五要素提取与复现

离线复现必须凑齐：**算法**（AES/DES/SM4）、**key**、**iv**、**mode**、**padding**，再加**输出编码**（base64/hex）与 **key 的编码**（utf8/hex/base64）。少一项就复现不出来。

- key 的三种来源：硬编码字符串、接口下发（`/api/getKey` 后存 `window.key`）、由口令派生（EvpKDF/PBKDF2）。
- `CryptoJS.AES.encrypt(msg, "str")` 只传两个参数时，字符串被当 **passphrase** 而非 key：内部 `EvpKDF(passphrase, salt, {keySize: 256/32, iterations: 1})`，salt 每次随机 8 字节，输出 `"Salted__" + salt + ct` 的 base64——**同一明文两次密文必不同**。
- 判据：用同一明文在浏览器里加密两次。密文相同 → key/iv 固定，可离线复现；不同 → 有随机 salt 或随机 iv，需要从响应/固定常量里取。

```text
key = hex2bytes(js_key)      # 16/24/32 字节，决定 AES-128/192/256
iv  = hex2bytes(js_iv)       # 16 字节
ct  = AES-CBC-Pkcs7-Encrypt(key, iv, utf8(plaintext))
body = base64(ct)            # 或 hex(ct)
```

### 4. RSA 公钥与 n/e 还原

- 前端 RSA 的软肋：**公钥在前端，加密端永远可复现**。真正不可复现的只有需私钥的**签名**。
- PEM 提取：搜 `-----BEGIN PUBLIC KEY-----`（PKCS#8）或 `-----BEGIN RSA PUBLIC KEY-----`（PKCS#1），JS 字符串里换行常写成 `\n` 需还原。存盘后直接 `openssl pkeyutl -encrypt -pubin -inkey pub.pem -in pt.bin -out ct.bin` 验证。
- 从 `n`/`e` 还原：jsencrypt 实例的 `this.n` 是 `BigInteger`，`n.toString(16)` 即十六进制 modulus，`this.e` 通常为 `65537`；用 pycryptodome 的 `RSA.construct((n, e))` 造回公钥。
- 分段规则：PKCS#1 v1.5 单次上限 = 模长字节 − 11（2048 位 → 245 字节），前端按此切分再拼接，复现时必须同序同长度。

### 5. 签名参数与重放窗口

- 典型结构：`sign = H(排序后的参数串 + secret)`。`secret` 若硬编码在前端则完全可复现；若由服务端下发一次性 token，则需先取 token 再算。
- 还原四问：拼接顺序（字典序？URL 原序？）、是否 urlencode、是否含 body 哈希、哈希算法（MD5/SHA1/SHA256/HMAC）。
- 时间窗：`timestamp` 一般校验 ±300 秒；`nonce` 一般只做去重、不校验长度与格式。
- 重放窗口 = 时间窗内 且 nonce 未被消费。若服务端用 Redis 存 nonce 且 TTL 有限，TTL 过后同一 nonce 可再次通过——这是「签名重放」最常见的口子（**需实测**）。

### 6. obfuscator.io 的还原思路

- 特征：`_0x` 前缀标识符、文件顶部一个大字符串数组 + 旋转函数、`while (!![])` + `switch` 的控制流平坦化。
- 三步走：① `npx webcrack input.js -o out` 一键去混淆（能还原字符串数组、简化控制流、解 webpack/browserify 包）；② 字符串数组残留时，找到取值函数后在 Node 里 `eval` 批量替换，或用 Babel 做 AST 常量折叠；③ 控制流平坦化用 `deobfuscator`（s1r-J 版）或自写 Babel 遍历把 `switch` 还原成顺序语句。
- 只读不跑：还原产物不要直接 `eval`，可能带反调试与出网逻辑；静态读或用 Node `vm` 模块断网跑。

### 7. wasm 里的加密

- 判定：出现 `WebAssembly.instantiate` / `instantiateStreaming`，且业务函数只是 `exports.encrypt(ptr, len)` 的薄封装。
- 拿导出表：重写 `WebAssembly.instantiate`，在返回的 Promise 上打印 `instance.exports`；或在 console 里对已实例化的模块下手。

```js
const _i = WebAssembly.instantiate;
WebAssembly.instantiate = async function (buf, imp) {
  const r = await _i.call(this, buf, imp);
  const inst = r.instance || r;
  console.log('exports:', Object.keys(inst.exports));
  window.__wasm = inst;                 // 之后可 window.__wasm.exports.encrypt(...)
  return r;
};
```

- 静态读：`wasm2wat x.wasm -o x.wat`，看导入导出与常量表（AES 的 S-box、SM4 的 S 盒可直接定位算法）。
- **黑盒调用优先**：把 wasm 抠出来在 Node 里加载，喂明文拿密文，等价于一台本地加密机——业务链路重放通常只需要这个，不必读懂指令。

## 攻击链与解题流程

### Step 1 — 确认加密发生在哪一层

**目的**：区分「前端加密 + 后端解密校验」与「前端只做展示、后端收明文」，后者根本不用逆。
**命令**：抓一次正常请求，把密文字段换成明文原文直发；再试删字段、传空串、传 `null`。
**失败分支**：明文直发被拒（400/解密异常）→ 后端确实在解密，进 Step 2；明文直发成功 → 前端加密是装饰，直接改包，跳到 Step 5。

### Step 2 — 定位函数并读出五要素

**目的**：拿到算法、key、iv、mode、padding、编码六个值。
**命令**：Sources 里对目标 URL 下 XHR 断点，或注入第 2 节的 hook；断下后在 Console 里对可疑变量求值（`CryptoJS.enc.Hex.stringify(key)`、`iv.toString()`），并 `copy()` 出来。
**失败分支**：断点不命中 → 请求由 Service Worker 或 wasm 发出，去 Application → Service Workers 注销后重试；变量在闭包里取不到 → 改用 `apply` 断点回溯调用栈上层。

### Step 3 — Node 与 Python 双跑对齐

**目的**：确认复现结果与浏览器逐字节一致，排除编码与 padding 差异。
**命令**：用模板 1（Node）与模板 2（Python）对同一明文各加密一次，与浏览器抓到的密文比对；CBC 下只比首块即可定位 key/iv 是否正确。
**失败分支**：长度对但内容错 → iv 或 padding 错；长度不对 → key 编码错（utf8 与 hex 混用）或算法选错（AES-128 当 256）。

### Step 4 — 还原签名并测算重放窗口

**目的**：让改过的 body 仍能通过服务端校验。
**命令**：hook 到 `sign` 赋值处，打印参与拼接的原始串；用模板 3 复算并对比；再分别测试「只改 timestamp」「只改 nonce」「都不改」三种重放。
**失败分支**：复算不符 → 拼接顺序或 urlencode 不一致，逐字符 diff 前端拼接串；重放被拒 → 服务端做了 nonce 去重，需每次生成新 nonce 或找 TTL 窗口。

### Step 5 — 改包验证与收尾

**目的**：证明「改了业务字段且签名有效」确实被服务端接受，而不是被静默忽略。
**命令**：改一个可观测字段（如 `amount` 从 100 改 1、`role` 从 user 改 admin），重算签名后提交，检查响应体与后续状态（订单金额、权限页可访问性）。
**失败分支**：返回 200 但业务未变 → 服务端另有校验或该字段不参与业务，换字段重试；返回签名错误 → 签名覆盖范围比预想大（含 body 全量哈希），回到 Step 4。

## 常见变体与绕过

| 变体 | 触发条件 | 要点 |
| --- | --- | --- |
| CryptoJS 字符串 key（EvpKDF） | 密文前 8 字节为 `Salted__`，每次不同 | 用 `CryptoJS.AES.decrypt` 原样解，别自己拼 key |
| 固定 key + 随机 iv 前置 | 密文前 16 字节每次都变 | iv 随密文传输，切前 16 字节再解 |
| RSA 分段加密 | body 长，base64 长度是 344 的整数倍 | 按 245 字节切分，同序拼接 |
| 签名含全量 body 哈希 | 改任一字段即 401 | 必须整体重算，不能只改单字段 |
| 签名只覆盖部分字段 | 改未覆盖字段仍通过 | 逐字段替换定位覆盖范围（一次改一个） |
| nonce 服务端不去重 | 原包重放成功 | 直接重放，无需重算签名 |
| timestamp 不校验 | 改历史包仍成功 | 重放旧包，绕过时间窗 |
| 密钥接口下发且不绑 session | 换账号仍可用同一 key | 取一次 key 全局复用 |
| wasm 加密 + JS 只传指针 | 断点只能看到指针与长度 | 黑盒调用 `exports`，别硬逆指令 |
| 国密 SM2/SM4 | 引用 `sm-crypto` | SM4 默认 ECB；SM2 注意 C1C3C2 顺序 |
| 加密只在登录页 | 其他接口全是明文 | 只逆登录，其余接口直接打 |
| 双重 base64 | 解码一次仍是 base64 | 循环解码到可读为止 |
| 前端加密但后端不校验 | 传明文也能通过 | 先测明文直传，再决定是否逆 |

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| Node.js | 18+ | 内置 `crypto` 复现 AES/RSA/HMAC | `createCipheriv` 必须显式给 iv |
| Python | 3.9+ | 脚本胶水与批量重放 | |
| pycryptodome | 3.20+ | `Crypto.Cipher.AES`、`PKCS1_v1_5` | `pip install pycryptodome` |
| openssl | 3.x | `pkeyutl` 加解密、PEM 格式转换 | 读公钥加 `-pubin` |
| webcrack | 2.x | obfuscator.io 去混淆、解包 | `npx webcrack in.js -o out` |
| wabt | 1.0.3x | `wasm2wat` / `wat2wasm` | 看导入导出与常量表 |
| Chrome / Edge DevTools | 任意近期版 | 断点、hook、Local Overrides | |

### 模板 1：Node 复现 AES-CBC-Pkcs7

```js
// node aes_repro.mjs —— 与 CryptoJS.AES.encrypt(plain, key, {mode:CBC, padding:Pkcs7, iv}) 对齐
import crypto from 'node:crypto';
const key = Buffer.from(process.env.KEY, 'hex');   // 32B -> aes-256-cbc
const iv  = Buffer.from(process.env.IV,  'hex');   // 16B
const alg = `aes-${key.length * 8}-cbc`;
const enc = (s) => { const c = crypto.createCipheriv(alg, key, iv);
  return Buffer.concat([c.update(s, 'utf8'), c.final()]).toString('base64'); };
const dec = (b) => { const d = crypto.createDecipheriv(alg, key, iv);
  return Buffer.concat([d.update(Buffer.from(b, 'base64')), d.final()]).toString('utf8'); };
const ct = enc('{"username":"admin"}');
console.log(ct, '|', dec(ct));   // 与浏览器抓到的密文逐字节比对
```

### 模板 2：Python 等价实现 + RSA 公钥加密

```python
# pip install pycryptodome
from base64 import b64encode, b64decode
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

KEY, IV = bytes.fromhex(KEY_HEX), bytes.fromhex(IV_HEX)   # 32B / 16B
enc = lambda s: b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(s.encode(), 16))).decode()
dec = lambda b: unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(b64decode(b)), 16).decode()

pub = RSA.import_key(open('pub.pem', 'rb').read())          # -----BEGIN PUBLIC KEY-----
rsa_ct = b64encode(PKCS1_v1_5.new(pub).encrypt(b'{"u":"admin"}')).decode()
print(enc('{"username":"admin"}'), rsa_ct, dec(enc('x')))
```

### 模板 3：签名复算与重放

```python
import hashlib, hmac, time, requests
SECRET = b'hardcoded-from-js'
def sign(p, secret=SECRET):
    q = '&'.join(f'{k}={p[k]}' for k in sorted(p))        # 顺序按前端实现调整
    return hmac.new(secret, q.encode(), hashlib.sha256).hexdigest()

body = {'username': 'admin', 'amount': '1',
        'timestamp': str(int(time.time() * 1000)), 'nonce': 'abcd1234'}
body['sign'] = sign(body)
print(requests.post('https://t/api/order', json=body, timeout=10).text)
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把字符串 key 当固定 AES 密钥 | 复现密文每次不同、多 16 字节 | 看密文 base64 解码后前 8 字节是否 `Salted__` |
| 漏了 iv 的隐式派生 | 解密出乱码但长度正确 | 用同一 key 加密空串，比对首块是否与浏览器一致 |
| key 编码搞错（utf8 vs hex） | 密钥长度不对（32 字符 vs 16 字节） | 打印 `len(key)` 与分组长度对齐 |
| padding 选成 NoPadding | 明文长度非 16 倍数时末块解密报错 | 改成长度刚好的明文再试，能过就是 padding 问题 |
| RSA 用了 OAEP 而前端是 PKCS#1 v1.5 | 解密失败或填充错误 | 看前端是否调用 `encryptOAEP` |
| 分段长度按模长算（256 而非 245） | 第二段起全是乱码 | 2048 位 PKCS#1 单段上限 245 字节 |
| 签名串没 urlencode | 含中文或 `&` 时签名不符 | 抓前端是否调用 `encodeURIComponent` |
| 参数排序大小写敏感搞错 | 排序后拼接串仍不一致 | 打印前端排序结果，逐字符 diff |
| 改了 body 直接重放 | 401 / invalid sign | 用 hook 打印改包前后的 sign 对比 |
| 忽略 wasm 线性内存视图 | 传对指针却拿到垃圾 | `new Uint8Array(memory.buffer, ptr, len)` |
| 直接 `eval` 还原后的混淆代码 | 触网、死循环、反调试打断 | 静态读，或 Node `vm` 沙箱断网跑 |
| timestamp 单位混用 | 签名对但服务端拒绝 | 看前端用 `Date.now()` 还是 `Math.floor(Date.now()/1000)` |

## 进阶方向

- **AST 指纹扫描**：写脚本批量遍历 JS 的 AST，匹配 `createCipheriv`、`AES.encrypt`、`JSEncrypt`、`sm4.encrypt` 等调用点并输出实参，比人工翻快一个数量级。
- **mitmproxy 插件化**：把复现逻辑封成 addon，请求出站时自动重算 `sign`/重加密，改包即时生效，避免每次手改脚本。
- **密钥轮换识别**：若 key 随登录态变化，必须在会话建立后重新取一次；脚本里硬编码 key 会在第二次会话就失效。
- **wasm 加壳**：若 wasm 被自定义段或简单异或包裹，先看 `WebAssembly.compile` 的输入来源，多数只是 base64 加一层异或。
- **反调试对抗**：`debugger` 死循环、`console.log` 检测、`Function.prototype.toString` 检测；用 DevTools 的 Deactivate breakpoints 配合条件断点绕过。
- **国密签名复现**：`sm2.doSignature` 依赖随机数 k，需固定 k 才能逐字节复现（**需实测**）。

## 参考来源

1. CryptoJS 官方文档（AES 默认 mode/padding、EvpKDF 与 OpenSSL 格式）— https://cryptojs.gitbook.io/docs （访问于 2026-12-06）
2. Node.js `crypto` 模块文档（`createCipheriv`、`createDecipheriv`）— https://nodejs.org/api/crypto.html （访问于 2026-12-06）
3. PyCryptodome 文档（AES、PKCS1_v1_5、RSA.construct）— https://www.pycryptodome.org/ （访问于 2026-12-06）
4. jsencrypt 仓库（setPublicKey、signSha256、encryptOAEP、PEM 解析）— https://github.com/travist/jsencrypt （访问于 2026-12-06）
5. OpenSSL `pkeyutl` 手册（`-pubin`、`-encrypt`、`-pkeyopt`）— https://docs.openssl.org/master/man1/openssl-pkeyutl/ （访问于 2026-12-06）
6. webcrack 仓库（obfuscator.io 去混淆、解包）— https://github.com/j4k0xb/webcrack （访问于 2026-12-06）
7. obfuscator.io（控制流平坦化与字符串数组的生成端，用于对照特征）— https://obfuscator.io/ （访问于 2026-12-06）
8. wabt 工具集（`wasm2wat` / `wat2wasm`）— https://github.com/WebAssembly/wabt （访问于 2026-12-06）
9. MDN `WebAssembly.instantiate`（返回 `{module, instance}`，hook 导出表用）— https://developer.mozilla.org/en-US/docs/WebAssembly/Reference/JavaScript_interface/instantiate_static （访问于 2026-12-06）
