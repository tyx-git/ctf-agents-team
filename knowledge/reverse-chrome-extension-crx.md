---
title: Chrome / Edge 扩展逆向（CRX3 与 Manifest V3）
categories: ["reverse"]
topics:
  - CRX3 容器格式与签名头解析
  - Manifest V2/V3 关键字段差异
  - 扩展内 JS 混淆还原与消息链追踪
  - chrome.storage / IndexedDB / LevelDB 落盘取证
  - 扩展攻击面（externally_connectable、WAR、native messaging）
signals:
  - "cr24"
  - "manifest.json"
  - "service_worker"
  - "chrome.storage"
  - "web_accessible_resources"
  - "externally_connectable"
  - "crx_id"
load_when: 目标是 .crx 扩展包、已安装扩展目录或 MV2/MV3 扩展脚本，需要解包、还原混淆逻辑或从浏览器落盘数据里取 flag 时加载
---

# Chrome / Edge 扩展逆向（CRX3 与 Manifest V3）

> **适用版本**: Chrome 118+（MV2 已被逐步禁用）/ Edge 118+ / CRX3（version=3）/ Manifest V2 与 V3
> **最后更新**: 2026-12-04
> **覆盖**: CRX3 二进制头与 protobuf 结构、解包重打包、manifest v2→v3 字段映射、JS 混淆还原、storage/IndexedDB 落盘位置、扩展攻击面与调试
> **参考**: Chromium components/crx_file/crx3.proto、Chrome 扩展官方文档（storage / service worker / native messaging / externally_connectable）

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

### 第一信号

- 文件头 4 字节 `43 72 32 34`（`Cr24`）：CRX 包。紧跟 4 字节小端 version，再 4 字节小端 header 长度。
- 目录里出现 `manifest.json` + `_metadata/verified_contents.json` + `_locales/`：已解包的扩展（Chrome 加载后就是这样）。
- `manifest.json` 有 `manifest_version: 2` 与 `background.scripts`（数组）→ MV2；有 `background.service_worker`（字符串）→ MV3。
- 扩展 ID 是 32 位小写 `a`–`p` 字母串（如 `cjpalhdlnbpafiamejdnhcphjbkeiagm`）：由公钥 SHA-256 前 16 字节按 4 bit→1 字符映射而来。
- JS 里大量 `chrome.runtime.sendMessage` / `chrome.storage.local.get` / `atob(` / 长整数数组：扩展逻辑或 flag 藏点。
- `.crx` 里 ZIP 部分能被 `unzip -l` 直接列出但对不上偏移：头部长度没跳过。

### 5 分钟命令清单

```bash
# 1) 头 12 字节
xxd -l 12 target.crx        # 期望 43723234 03000000 <header_len LE>
# 2) 解包（跳过 12+header_len，用 Python 更稳）
python3 scripts/crx3.py unpack target.crx -o ext/
# 3) manifest 版本与关键权限
jq '{manifest_version,name,version,permissions,host_permissions,
     background,content_scripts,web_accessible_resources,
     externally_connectable}' ext/manifest.json
# 4) 列出所有 JS 体积（混淆文件通常最大）
find ext -name '*.js' -printf '%s\t%p\n' | sort -rn | head
# 5) 关键词搜
grep -rniE 'flag|ctf|secret|token|atob|fromCharCode|eval\(' ext --include=*.js | head -30
```

### 现象 → 推断

| 现象 | 推断 |
| --- | --- |
| `unzip -l` 报 `End-of-central-directory signature not found` | ZIP 前有 CRX 头，`unzip` 不支持偏移；需先剥头 |
| 目录里有 `_metadata/` 而 `manifest.json` 也在 | 是已安装/已解包目录，不是原始 .crx，签名信息在 `_metadata/verified_contents.json` |
| `manifest_version: 3` 却找不到常驻后台逻辑 | 逻辑在 `background.service_worker`，且随事件休眠，下断点要主动触发事件 |
| 扩展 ID 与公钥对不上 | 解包后签名被剥离，ID 需从 `SignedData.crx_id` 或安装目录名取 |
| JS 只有几个字符的变量名 + 巨大字符串数组 | obfuscator.io 类混淆，先跑反混淆再读逻辑 |
| `chrome.storage.local` 里数据在磁盘上找不到明文 | LevelDB 是 LSM 存储，值可能被 Snappy 压缩，需专用工具解 |

## 核心知识点

### CRX3 容器布局

```
[4 octets]  "Cr24"              // 0x43 0x72 0x32 0x34
[4 octets]  version = 3         // uint32 小端
[4 octets]  header_len = N      // uint32 小端，CrxFileHeader 的字节长度
[N octets]  CrxFileHeader       // protobuf
[M octets]  ZIP archive         // 标准 ZIP，从 12+N 开始
```

`CrxFileHeader` 的消息定义（字段号是解析关键）：

```proto
message AsymmetricKeyProof {
  optional bytes public_key = 1;   // DER 编码的 SubjectPublicKeyInfo 或 RSA 公钥
  optional bytes signature  = 2;
}
message CrxFileHeader {
  repeated AsymmetricKeyProof sha256_with_rsa   = 2;
  repeated AsymmetricKeyProof sha256_with_ecdsa = 3;
  optional bytes verified_contents   = 4;    // 压缩后的文件哈希树
  optional bytes signed_header_data  = 10000; // 一个序列化的 SignedData
}
message SignedData { optional bytes crx_id = 1; }  // 16 字节二进制
```

签名对象是：`"CRX3 SignedData\x00" + size(signed_header_data) 的小端 4 字节 + signed_header_data + 整个 ZIP`。也就是说校验覆盖了 ZIP 全部字节，改一个字节就得重签。**CTF 里没人会去重签，直接剥头当 ZIP 读即可**；但要知道这条，才明白为什么「改 JS 后重新打包成 crx 装不上」。

### crx_id 与扩展 ID 的换算

`crx_id` 是公钥 SHA-256 的**前 16 字节**（developer key 场景）。扩展 ID 是把这 16 字节按每 4 bit 映射到 `a`–`p`（`0→a, 1→b, …, 15→p`）得到的 32 字符串：

```python
h = hashlib.sha256(public_key_bytes).digest()[:16]
ext_id = ''.join('abcdefghijklmnop'[b >> 4] + 'abcdefghijklmnop'[b & 15] for b in h)
```

反算可行（32 字符 → 16 字节），但**为了拿扩展 ID 去爆破公钥不可行**，只能正向算。所以给一个公钥能算出 ID，给一个 ID 不能还原公钥——这点在「伪造扩展身份」题型里是硬约束。

### Manifest V2 → V3 关键差异

| 能力 | MV2 | MV3 |
| --- | --- | --- |
| 后台 | `"background": {"scripts": [...], "persistent": false}` | `"background": {"service_worker": "sw.js", "type": "module"}` |
| 工具栏按钮 | `browser_action` | `action` |
| 网络拦截 | `webRequestBlocking` + `*://*/*` | 改为 `declarativeNetRequest`（静态/动态规则） |
| 远程代码 | `eval` / 远程脚本可接受（宽松） | 禁止远程托管代码，`eval` 受 CSP 限制 |
| CSP | `content_security_policy` 为字符串 | `content_security_policy.extension_pages` 对象 |
| 权限 | 宽泛 `permissions` | `host_permissions` 与 `permissions` 分离，主机权限需单独声明 |
| WAR | `web_accessible_resources: ["a.js"]` | `[{"resources": [...], "matches": [...]}]` 对象数组 |
| 内容脚本 | `content_scripts` 基本一致 | 增加 `world: "MAIN"` 可直接注入页面上下文 |

MV3 的 service worker **不常驻**：空闲约 30 秒后被终止，状态要写进 `chrome.storage` 才能跨唤醒存活。逆向时常看到「只跑一次的初始化」被反复执行——那不是 bug，是 sw 被重启。

### 数据落盘位置

Linux 下（`~/.config/google-chrome/` 或 `~/.config/chromium/`，Edge 为 `~/.config/microsoft-edge/`）：

- `Default/Local Extension Settings/<扩展ID>/`：`chrome.storage.local` 的 LevelDB。
- `Default/Sync Extension Settings/<扩展ID>/`：`chrome.storage.sync`。
- `Default/IndexedDB/chrome-extension_<扩展ID>_0.indexeddb.leveldb/`：扩展的 IndexedDB。
- `Default/Local Storage/leveldb/`：内容脚本在页面域下用的 localStorage。

`Local Extension Settings` 是 LevelDB，值默认经 Snappy 压缩，`strings` 常捞不到，需要按 LevelDB 解析或对整个值做 Snappy 解压。

### 扩展攻击面速查

- `externally_connectable`：未声明时**网页无法**连接，但其他扩展可以；`ids: ["*"]` 则任意扩展可连。`matches` 放开后网页可 `chrome.runtime.sendMessage(extId, ...)`，是「网页 → 扩展」提权入口。
- `web_accessible_resources`：列出的资源可被任意网页加载与读取，是最常见的「flag 被外部页面直接 fetch 走」的原因。
- native messaging：host manifest 的 `allowed_origins` 只允许 `chrome-extension://<id>/` 形式、不支持通配符，突破需要写注册表/配置文件。
- 内容脚本的 `world: "MAIN"` 与页面共享上下文，页面可篡改其依赖的全局对象。

## 攻击链与解题流程

### Step 1 剥头并解包

```bash
xxd -l 12 challenge.crx
# 00000000: 4372 3234 0300 0000 9a01 0000   Cr24......（header_len=0x019a → ZIP 从 0x1a6 起）
python3 scripts/crx3.py unpack challenge.crx -o ext/
ls ext/ && jq .manifest_version ext/manifest.json
```

### Step 2 读 manifest 找入口

```bash
jq -r '.background // .content_scripts // .action // empty' ext/manifest.json
find ext -name '*.js' -printf '%s\t%p\n' | sort -rn | head -5
```

优先级：`background.service_worker` → `content_scripts[].js` → `action.default_popup` 的 html 及其 `<script>`。

### Step 3 还原混淆

```bash
npx js-beautify -r ext/service-worker.js
grep -oE "chrome\.(storage|runtime)\.[a-zA-Z]+" -r ext --include=*.js | sort | uniq -c | sort -rn
```

先摸清 `chrome.*` API 调用面，再顺消息链读逻辑，比逐行啃混淆快。

### Step 4 抓通信与存储键

```bash
grep -rnE "sendMessage|onMessage|storage\.(local|sync)\.(get|set)" ext --include=*.js | head -20
```

`onMessage` 的 `sender`/`message` 字段就是输入口；`storage.get` 的键名就是 flag 可能的存放处。

### Step 5 取数据并验证

```bash
# 已安装扩展：直接翻 LevelDB
python3 scripts/leveldb_dump.py ~/.config/google-chrome/Default/Local\ Extension\ Settings/<id>/
# 未安装：chrome://extensions 开开发者模式 → 加载已解压的扩展 → 触发逻辑 → DevTools Application 面板
# 验证：在页面 context 里重放扩展的变换函数，确认输出等于存储里的值
node -e "console.log(require('./ext/dec.js')('输入'))"
```

## 常见变体与绕过

- **CRX2 老包**：`version = 2`，头部是 `magic + version + pubkey_len + sig_len + public_key + signature`，没有 protobuf；长度字段的字节序与具体实现相关（需实测，Chromium 侧按小端读，部分第三方工具按大端读，先 xxd 看长度能否对上文件大小再定）。
- **Edge 的 .crx**：同样是 CRX3，但 Edge Addons 下载的包可能带 `_metadata/computed_hashes.json`，不影响剥头解包。
- **解包后无 manifest.json**：ZIP 内多一层目录，或文件名大小写异常（`Manifest.json`）。`unzip -l` 先看清层级。
- **JS 被拆成一堆 <1KB 的 chunk**：MV3 + 打包器（webpack/vite）产物，从 `service_worker` 的入口文件顺着 `import` 图走。
- **flag 不在扩展里，而在扩展生成的数据里**：转去查 LevelDB / IndexedDB / `Local Storage/leveldb`。
- **`eval` 被 CSP 拦住不执行**：MV3 默认 CSP 禁 `eval`，若看到 `eval(atob(...))` 说明是 MV2 或已放宽 CSP，注意它可能永远不会跑。
- **反调试**：`devtools` 检测（`chrome.devtools` API 或时间差）会让逻辑在 DevTools 打开时走假分支，先用 `--remote-debugging-port` 挂 CDP 或直接静态读。

## 工具与脚本模板

### CRX3 解析与解包（Python）

```python
#!/usr/bin/env python3
# 用法: crx3.py unpack a.crx -o out/   |   crx3.py info a.crx
import sys, io, struct, hashlib, zipfile

def read_varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s
        if not c & 0x80: return r, i
        s += 7

def parse_proto(b):
    """极简 protobuf 解码，返回 {字段号: [值,...]}"""
    out, i = {}, 0
    while i < len(b):
        key, i = read_varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 2:
            n, i = read_varint(b, i); v = b[i:i + n]; i += n
        elif wt == 0:
            v, i = read_varint(b, i)
        else:
            raise ValueError(f'wiretype {wt} 不支持')
        out.setdefault(f, []).append(v)
    return out

def ext_id(pubkey):
    h = hashlib.sha256(pubkey).digest()[:16]
    return ''.join('abcdefghijklmnop'[x >> 4] + 'abcdefghijklmnop'[x & 15] for x in h)

d = open(sys.argv[2], 'rb').read()
assert d[:4] == b'Cr24', '不是 CRX：magic 不是 Cr24'
ver, hlen = struct.unpack_from('<II', d, 4)
body, hdr = d[12 + hlen:], parse_proto(d[12:12 + hlen])
print(f'version={ver} header_len={hlen} zip_off={12 + hlen} zip_size={len(body)}')
print(f'rsa_proofs={len(hdr.get(2, []))} ecdsa_proofs={len(hdr.get(3, []))}')
if ver == 3 and 10000 in hdr:
    print(f"crx_id={parse_proto(hdr[10000][0]).get(1, [b''])[0].hex()}")
    for p in hdr.get(2, []):                     # 从 RSA proof 取公钥反算扩展 ID
        k = parse_proto(p)
        if 1 in k:
            print(f'pubkey_ext_id={ext_id(k[1][0])}')
if sys.argv[1] == 'unpack':
    zipfile.ZipFile(io.BytesIO(body)).extractall(sys.argv[sys.argv.index('-o') + 1])
```

### 重新打包成可加载的 .crx（bash）

```bash
# 签名覆盖整个 ZIP，Chrome 只信任自己签的包，所以重打包必须走官方 pack-extension
openssl genrsa -out key.pem 2048                     # 保存好，同 key 才能保持同一扩展 ID
google-chrome --pack-extension=./ext --pack-extension-key=key.pem   # 产物 ./ext.crx
```

### LevelDB 值提取（Python）

```bash
pip install plyvel
python3 - <<'PY'
import plyvel
db = plyvel.DB('/home/u/.config/google-chrome/Default/Local Extension Settings/<extid>/', create_if_missing=False)
for k, v in db: print(k, '=>', v[:400])
PY
# 值被 Snappy 压缩时用 python-snappy 解 v；或对整目录跑 strings 再人工拼接
```

## 易错点与验证

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `zipfile.BadZipFile` | 直接从文件头读，没跳过 `12+header_len` | 先读 version 与 header 长度，再切 ZIP |
| `crx_id` 长度不是 16 字节 | 读到的是 `sha256_with_rsa.public_key` 而非 `SignedData.crx_id` | 字段 10000 才是 SignedData，字段 2/3 是公钥+签名 |
| 自己重打包的 crx 装不上 | 签名覆盖整个 ZIP，改内容即签名失效 | 改用 `加载已解压的扩展`，或 `--pack-extension` 重签 |
| MV3 里 `webRequestBlocking` 报错 | MV3 不再支持阻塞式 webRequest | 找 `declarativeNetRequest` 规则，逻辑在 `rule_resources` 的 JSON 里 |
| `chrome.storage` 数据在磁盘上搜不到 | LevelDB + Snappy 压缩 | 用 plyvel 读，或先解 Snappy 再搜 |
| service worker 断点打不中 | sw 空闲被终止，或还没注册 | 打开扩展的 `检查视图` 空白页，或在 chrome://serviceworker-internals 里 start |
| `externally_connectable` 明明没声明却能连 | 其他扩展不受该键限制 | 该键只限制**网页**，扩展间通信不该拿它当门禁 |

## 进阶方向

- MV3 的 `declarativeNetRequest` 静态规则集（`rules/*.json`）是隐藏逻辑的重灾区，`redirect.url` 常指向内嵌资源。
- 扩展的 `_metadata/computed_hashes.json` 与 `verified_contents.json` 是内容哈希树，可用来验证「解包后的文件是否被改过」，也是做完整性题的现成数据。
- native messaging host 的 manifest 与可执行文件常放在 `/etc/opt/chrome/native-messaging-hosts/`，扩展只负责发 JSON——flag 可能在 host 二进制里。
- CRX3 的 `verified_contents` 与 `signed_header_data` 结合，可构造「签名合法但内容可疑」的对比练习；Chrome 的校验入口在 `components/crx_file/crx_verifier.h`。
- CDP（`--remote-debugging-port=9222`）可绕过页面反调试并直接 `Runtime.evaluate` 进扩展 context，比改代码省事。

## 参考来源

- [Chromium crx3.proto：CRX3 头字段的权威定义](https://raw.githubusercontent.com/chromium/chromium/main/components/crx_file/crx3.proto) — 访问于 2026-12-04
- [Chromium components/crx_file/README：CRX 是带前置头的 ZIP](https://raw.githubusercontent.com/chromium/chromium/main/components/crx_file/README.md) — 访问于 2026-12-04
- [Chrome 扩展：Extension Service Worker 基础知识（MV3 注册与 import）](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics) — 访问于 2026-12-04
- [Chrome 扩展 storage API：local/sync/session/managed 与配额](https://developer.chrome.com/docs/extensions/reference/api/storage) — 访问于 2026-12-04
- [Chrome 扩展：externally_connectable 清单键](https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable) — 访问于 2026-12-04
- [Chrome 扩展：原生消息传递（native messaging）协议与 host 路径](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) — 访问于 2026-12-04
- [crx3（Node.js）：CRX3 包生成与签名实现参考](https://github.com/ahwayakchih/crx3) — 访问于 2026-12-04