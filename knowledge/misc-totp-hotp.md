---
title: "CTF Misc - TOTP/HOTP 一次性口令分析"
categories: ["misc"]
topics:
  - "HOTP 的 HMAC 动态截断"
  - "TOTP 时间步长与漂移窗口"
  - "base32 密钥编码与 otpauth URI"
  - "校验侧重放与并发缺陷"
  - "从截图/日志/配置文件恢复密钥"
signals:
  - "附件或页面出现 otpauth://totp/ 开头的 URI"
  - "代码里出现 hmac.new + struct.pack('>Q', counter)"
  - "服务端提示 Invalid TOTP code 或 Invalid one-time password"
  - "附件是 .google_authenticator 文件，首行 16 位大写 base32"
  - "审计日志里成对出现 时间戳 + 6 位数字"
  - "题目给定一组时间戳，要求还原对应时刻的 6 位码"
  - "前端 JS 里出现 period/algorithm/digits 三个参数"
load_when: "题目出现 6 位动态验证码、otpauth URI、google_authenticator 文件、HOTP 计数器或时间步长参数时加载"
---

# CTF Misc - TOTP/HOTP 一次性口令分析

> **适用版本**：RFC 4226（HOTP）与 RFC 6238（TOTP）；Google Authenticator 2010 起、pyotp 2.x、oathtool 2.6+、FreeOTP/Aegis 行为差异点为 SHA-1 默认与 30 秒步长
> **最后更新**：2026-12-13
> **覆盖**：HOTP 截断算法、TOTP 时间派生、base32/hex 密钥恢复、otpauth URI 解析、校验窗口与重放缺陷、从日志与截图重建
> **参考**：RFC 4226、RFC 6238、RFC 4648、Google Authenticator Key Uri Format、pyotp 文档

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

### 判据

1. 看到页面每 30 秒刷新一次的 6 位数字输入框，说明这是 TOTP 而不是邮件验证码或短信码。
2. 看到 `otpauth://totp/Issuer:user?secret=...&period=30&digits=6&algorithm=SHA1` 这种 URI，说明题目已经把全部参数交给你，只差密钥有没有被截断。
3. 看到 `struct.pack(">Q", counter)` 或 `to_bytes(8, "big")`，说明是 RFC 4226 的标准大端计数器，注意别写成小端。
4. 看到 `hmac.new(key, msg, hashlib.sha1).digest()` 后面紧跟 `[-1] & 0x0f`，说明正在做动态截断（DT），偏移量取自摘要最后一字节低 4 位。
5. 看到附件叫 `.google_authenticator`，说明这是 Google PAM 模块的密钥文件，首行是 base32 密钥，后续行是 `" TOTP_AUTH"`、`"replayno=1"` 之类的选项。
6. 看到日志里出现成对的时间戳与 6 位数字（如 `2024-05-01T10:00:00Z 492183`），说明这是验证码审计表，顺序即"已用过的码"，可反推密钥或直接重放。
7. 看到挑战给了固定 `T=59`、`T=1111111109` 这类奇怪时间戳，说明测试向量来自 RFC 6238 附录 B，直接对照标准答案校验你的实现。
8. 看到代码里 `digits=8` 或字母表是 `23456789BCDFGHJKMNPQRTVWXY`，说明是非标准变体（8 位码 / Steam Guard），不要套 6 位模板。
9. 看到服务端报 `Invalid code, retry in 30s`，说明存在速率限制，重放或枚举窗口会撞墙，需要先降速。
10. 看到 `HISTFILE`、`authorized_keys`、`config.json` 里夹着 `"secret": "JBSWY3DPEHPK3PXP"`，说明密钥明文落在配置里，不需要逆向算法。

### 决策

- 看到 6 位数字 + 30 秒刷新 → 先确认 `digits/period/algorithm` 三参数，再找密钥；顺序错会得到"永远差一位"的假象。
- 拿到密钥但码对不上 → 优先怀疑密钥编码（base32 有 padding 无 padding、大小写、hex 与 ASCII 混淆），其次怀疑计数器是第几位。
- 拿到码但不知道密钥 → 用 RFC 4226 附录 D 的已知明文反推：给定 counter=0 的码 755224 与 19 字节密钥，可验证截断实现是否一致。
- 时间对不上 → 检查时间基准是 UTC 还是本地时区，以及镜像里 `date` 与实际时间差；用 `faketime` 锁死时间重跑。
- 只有一个码且不可重放 → 找并发窗口（同一 code 被两个请求同时通过），而不是破解算法。
- 拿到 `.google_authenticator` → 直接 `oathtool --totp -b <首行内容>`，不要先做 base32 解码再拼。

### 补测清单（按序执行，命中即止）

1. `file` + `xxd | head` 看附件真实类型（PNG 二维码 / 文本 / 二进制配置）。
2. `strings` 全量扫 `[A-Z2-7]{16,}` 与 `otpauth://`，两条正则覆盖 90% 的明文泄漏。
3. 对二维码图片跑 `zbarimg -q`，再对结果做 URL 解码。
4. 把候选密钥喂给 RFC 4226 附录 D 向量，验证算法而不是猜。
5. 用 `date -u +%s` 对照题目给出的时间戳，确认是否差 30 的整数倍。
6. 若都失败，检查是否有"时间戳列表 + 码列表"的成对样本可直接做暴力反查。

## 核心知识点

### 1. HOTP：HMAC 与动态截断

- 计数器是 8 字节大端整数，随每次验证递增，服务端必须保存"上次成功值"（RFC 4226 第 7.4 节）。
- 计算流程固定四步：`HS = HMAC-SHA1(K, C)` → `o = HS[19] & 0x0f` → `S = (HS[o]&0x7f)<<24 | HS[o+1]<<16 | HS[o+2]<<8 | HS[o+3]` → `code = S mod 10^digits`。
- 摘要 20 字节，但只有 4 字节参与取模，这是 31 位有效熵的来源，所以 6 位码存在设计上的碰撞概率。
- `& 0x7f` 是符号位屏蔽，漏掉它会得到负数，Python 里 `% 10**6` 会给出不同结果，是最高频的实现 bug。
- 取模用 `10 ** digits`，`digits` 通常 6，RFC 允许 6–8；`digits=6` 时有效熵 20 bit。
- 偏移量落在 0–15，因此永远读 `HS[o..o+3]`，不会越界（20 字节足够）。
- 计数器从 0 还是 1 开始没有规范强制，但测试向量从 0 开始；服务端从 0 或 1 起算会造成整体错位一位。
- 计数器是 64 位，超过 2^63 的计数器用有符号语言会溢出，CTF 里出现过把计数器当 int32 的靶场。
- 重放防护依赖"计数器必须严格递增"，只比较相等是错的——旧码仍可通过。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 标准 HOTP | 计数器 8 字节大端、SHA-1、6 位 | 直接套 RFC 4226 参考实现 |
| 计数器错位 | 全部码差一位 | 把 counter 加减 1 后重算，或做 look-ahead 窗口 |
| 摘要算法被换 | 代码里 `sha256` | 换成 32 字节密钥，否则结果不同 |
| 有已知样本 | 给了 (counter, code) 对 | 用样本反推密钥编码，不要盲目爆破 |

```python
import hmac, hashlib, struct

def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    msg = struct.pack(">Q", counter)
    hs = hmac.new(key, msg, hashlib.sha1).digest()
    o = hs[-1] & 0x0F
    s = (hs[o] & 0x7F) << 24 | hs[o+1] << 16 | hs[o+2] << 8 | hs[o+3]
    return str(s % (10 ** digits)).zfill(digits)

# RFC 4226 Appendix D: key=b"12345678901234567890"
print([hotp(b"12345678901234567890", c) for c in range(4)])
# ['755224', '287082', '359152', '969429']
```

### 2. TOTP：时间步长、T0 与计数器派生

- `T = floor((now - T0) / X)`，`T0=0`，`X`（period）默认 30 秒；`T` 就是 HOTP 的计数器。
- 时间基准是 Unix 秒（UTC），与本地时区无关；把 `datetime.now()` 直接转 int 会受时区影响。
- RFC 6238 附录 B 的向量用 8 位码，且 SHA-256 用 32 字节种子、SHA-512 用 64 字节种子，不要把 20 字节密钥直接喂给 SHA-512。
- 验证侧普遍接受 ±1 个步长（共 90 秒有效窗口），部分实现给 ±2；窗口越宽重放面越大。
- `period` 可被改成 60、10、1，CTF 里改 period 是常见"参数陷阱"。
- 同一 `(secret, T)` 结果确定，所以 TOTP 本质上仍是"可重放的 HOTP"，只是窗口极短。
- 时间回拨/伪造（改系统时间、LD_PRELOAD、拦 NTP）可以让过期码复活，见 NTP 篇。
- `T` 为 64 位整数，2038 问题不影响 TOTP，但 32 位 `time_t` 实现会溢出。

```python
import hmac, hashlib, struct, time

def totp(key: bytes, t: float = time.time(), step: int = 30, digits: int = 6) -> str:
    counter = int(t) // step
    return hotp(key, counter, digits)

# RFC 6238 Appendix B（8 位码，SHA-1，种子 ASCII "12345678901234567890"）
k = b"12345678901234567890"
print(totp(k, 59, 30, 8))        # 94287082
print(totp(k, 1111111109, 30, 8))  # 07081804
```

### 3. 密钥编码：base32 / hex / 原始字节

- `otpauth` URI 的 `secret` 参数是 base32（RFC 4648 字母表 `A-Z2-7`），不带 `=` 填充最常见。
- Python `base64.b32decode` 要求长度是 8 的倍数，缺填充要手动 `+ "=" * (-len(s) % 8)`。
- 16 个 base32 字符 = 80 bit = 10 字节，是 Google Authenticator 的默认密钥长度。
- 有些实现把 hex 当 base32 解，得到"看起来像密钥但永远算不对"的结果，症状是全码差一位以上。
- 密钥也可来自口令派生（PBKDF2/SHA1(secret)），此时原始字符串不是密钥，需要看代码。
- Steam Guard 的字母表是 `23456789BCDFGHJKMNPQRTVWXY`，5 位码，本质仍是 TOTP，只是字符集替换。
- `.google_authenticator` 文件首行是 base32 密钥，第二行开始是选项，`" HOTP_AUTH"` 表示 HOTP 模式。
- 密钥持久化在 `~/.config/<app>/` 或浏览器 localStorage 时，往往伴随明文 JSON。

```bash
# base32 手工补齐与解码
SEC=JBSWY3DPEHPK3PXP
python3 -c "
import base64,sys
s='$SEC'
s+='='*(-len(s)%8)
print(base64.b32decode(s).hex())
"
```

### 4. otpauth URI 与二维码恢复

- 标准形如 `otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30`。
- label 部分要 URL 解码，`%20` 与 `+` 的处理差异会让 issuer 名字错位。
- 缺省值：`algorithm=SHA1`、`digits=6`、`period=30`，缺失即用默认，不要以为缺失就是异常。
- QR 只是 URI 的载体，`zbarimg` 失败时先 `file` 确认不是 JPEG2000 或加密二维码。
- 二维码可能被裁边、反色、旋转，`zbarimg --raw -q` 加二值化预处理可救回一部分。
- 部分题目把 URI 放在 PNG 的 tEXt 块或 PDF 的注释里，`exiftool` 与 `binwalk` 各扫一遍。
- `issuer` 参数只是展示名，与密钥无关；只盯 `secret` 是正确做法。
- URI 里的 `image`/`color` 只是展示参数，但部分服务端把整串 URI 入库，`secret` 可能重复两次，解析时以第一次出现的值为准。

### 5. 校验侧的实现差异与容错窗口

- 窗口遍历通常写成 `for i in range(-1, 2): if hotp(k, T+i) == code`，命中后应立即把 `T+i` 记为已用。
- 只判"是否相等"不记录已用值 → 90 秒内同码可反复通过，是最常见的逻辑洞。
- 限速按 IP 计而不是按账号计时，多 IP 或 IPv6 轮换可绕过。
- 有的实现把 `code` 当 int 比较，前导 0 丢失导致 `012345` 与 `12345` 判等，反过来也可构造。
- 校验通过后返回 JWT，JWT 的 `exp` 才是真正的时间边界，TOTP 只是第一道门。
- 并发：两个请求同时读到同一 `last_used`，都通过，就是典型的 race（TOCTOU）。
- 部分库 `valid_window` 语义是"前后各 N"，不是"总窗口 N"，配置错会放大到 5 倍窗口。

### 6. 从日志/截图/配置恢复密钥

- 审计日志里"时间 + 码"成对出现时，可对候选密钥做离线重算，量大时反而比逆向快。
- 截图里若同时出现二维码与时间（如终端 `date` 输出），可直接定位 `T` 与码的对应关系。
- 屏幕录制/终端回放（asciinema）常带 `otpauth` 打印，`strings` 抓 `otpauth://` 最省事。
- 从二维码 PNG 的元数据拿原始 URI 比 OCR 稳，优先 `exiftool`/`strings`。
- 若只有一张"手机验证器"截图，密钥已不可恢复，只能走"重放当前码"路线。
- 配置备份（`.env`、`docker-compose.yml`、k8s Secret）里 `TOTP_SECRET` 经常明文。
- 日志轮转（`.gz`）与 journal 里都要搜，别只看当前文件。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（RFC 4226 的 HMAC 截断、RFC 6238 的时间步长派生是否仍成立）｜L2 实现/库层（pyotp 2.x、oathtool、FreeOTP/Aegis、`.google_authenticator` 的默认参数与容错窗口）｜L3 工具/环境层（Python 版本、系统时间与 `faketime`、容器时区、依赖库）｜L4 题型/出题层（CTF 仍以「给参数算码/给码反推」为主，真实产品在 2023 后大规模转向 passkey）；L1 不会变，L3 的时钟与编码才是失分点。
- **L1｜HOTP 的四步截断**：仍然成立。`HS = HMAC-SHA1(K, C)` → `o = HS[19] & 0x0f` → `S = (HS[o] & 0x7f) << 24 | …` → `code = S mod 10^digits`，计数器是 8 字节大端，RFC 4226（2005）定稿后未修订、2023 年后的实现仍照此，RFC 6238 只是把计数器换成 `floor((t - T0) / X)`；`& 0x7f` 漏写会得到负数、`<Q` 小端打包会得到完全无关的码，这两条仍是最高频的实现错误。
- **L1｜TOTP 的时间基准与窗口**：仍然成立。`T0=0`、默认 `X=30`、时间基准是 Unix 秒（UTC），与本地时区无关；验证侧普遍接受 ±1 步长（90 秒有效窗口），RFC 6238 附录 B 的向量用 8 位码且 SHA-256 要 32 字节种子、SHA-512 要 64 字节种子，这些在 2023 年后的实现里没有变化；本文「时间对不上先查时区」的判据依然成立，错位量通常是 28800/30=960 步的整数倍。
- **L2｜`valid_window` 与重放**：条件可用。pyotp 的 `TOTP.verify(code, valid_window=N)` 语义是「前后各 N 个步长」而不是「总窗口 N」，配错会把有效窗口放大数倍；更关键的是服务端若只比对不落库已用的 `(user, T)`，90 秒内同码可反复通过，这条逻辑洞在 2024 年后的题目里仍是最常见考点，判据是同一码重复提交仍返回 200。
- **L2｜pyotp 与 oathtool 的版本面**：仍然成立。pyotp 2.x（2.9，2023）保持 `TOTP(secret).at(t)`、`HOTP(secret).at(c)`、`verify(..., valid_window=1)` 的接口不变，纯标准库实现也不需要额外依赖；oathtool 2.6.x 的 `--totp -b`、`--now`、`--hotp --counter N`、`-w` 参数稳定，两个工具交叉比对是最省的排错手段，注意 `-b` 表示直接吃 base32 串而不是先解码。
- **L2｜`.google_authenticator` 的格式**：条件可用。首行是 base32 密钥、其后是 `" TOTP_AUTH"`、`replayno`、`rate_limit` 一类选项，Google PAM 模块的解析方式多年未变；但 2023-04 起 Google Authenticator 支持云同步，密钥可以离开设备，题目里「只有一张验证器截图」在这种情况下仍有恢复可能，取证时先确认设备是否开了同步再判定「不可恢复」。
- **L3｜base32 填充与编码混淆**：仍然成立。`base64.b32decode` 仍要求长度是 8 的倍数，缺填充必须手补 `"=" * (-len(s) % 8)`；16 个 base32 字符 = 80 bit = 10 字节仍是 Google Authenticator 的默认密钥长度。Python 3.12（2023-10）/3.13（2024-10）没有改变这条行为，但会因 padding 抛 `binascii.Error: Incorrect padding`，异常文本就是最快的判据。
- **L3｜`faketime` 与容器时钟**：条件可用，静态链接与 Go 二进制上已失效。用 libfaketime（Ubuntu 24.04 LTS，2024-04 发布，仍按 `LD_PRELOAD` 注入）改写 `time()` 重放历史时刻仍是标准做法，但它对静态链接的二进制与 Go 程序无效（走 vDSO 或直接系统调用），容器里更常见的问题是 `TZ` 只影响显示、不影响 `time.time()`；判据是脚本内 `int(time.time())` 与 `date -u +%s` 一致，不一致就说明有别的时钟源在起作用。
- **L4｜题型从「算码」转向「审计校验侧」**：仍然成立但重心变化。2019 年前后多是「给 secret 和时间算 6 位码」，2023 年后更多是「给日志里的时间+码样本，让你反推偏移或找并发窗口」，考的是 `valid_window`、限速粒度（按 IP 还是按账号）、前导零被 `int()` 吃掉这三类缺陷；真实世界同期在往 passkey/WebAuthn 迁移，TOTP 更多作为第二因子保留。
- **验证**：跑 RFC 4226 附录 D 的前四组向量，密钥 `b"12345678901234567890"`、`counter=0..3` 必须得到 `755224`/`287082`/`359152`/`969429`；再用 `totp(k, 59, 30, 8)` 必须得到 `94287082`（RFC 6238 附录 B，SHA-1、20 字节种子）；最后用 `oathtool --totp -b <secret>` 与自写脚本对同一时刻交叉比对，两者一致才说明你的实现没有端序或符号位偏差。

## 攻击链与解题流程

### Step 1

**目的**：确定这是 HOTP 还是 TOTP，并把 `digits/period/algorithm/编码` 四个参数钉死，避免后续所有计算都建立在错误假设上。

**命令**：
```bash
file challenge/* ; strings -a -n 6 challenge/* | grep -Ei 'otpauth://|totp|hotp|authenticator'
python3 - <<'PY'
import re,sys
d=open('challenge/src.py','rb').read().decode('utf-8','ignore')
print(re.findall(r'(digits|period|algorithm|secret)\s*=\s*[^,\n]+', d))
PY
```

**失败分支**：若源码不可见，则用响应差异判定——连续两次请求间隔 <30 秒，码不变为 TOTP，每次变则为 HOTP；若码在 30 秒边界跳变，可确认 `period=30`。

### Step 2

**目的**：拿到密钥字节。密钥可能来自 URI、`.google_authenticator`、配置、日志或二维码。

**命令**：
```bash
zbarimg -q --raw qr.png | tee uri.txt
python3 -c "import urllib.parse,sys;u=urllib.parse.urlparse(open('uri.txt').read().strip());print(dict(urllib.parse.parse_qsl(u.query))['secret'])"
head -c 128 .google_authenticator | head -1
grep -RnoE '[A-Z2-7]{16,64}' . --include='*.json' --include='*.env' --include='*.py'
```

**失败分支**：二维码解不出就走 `exiftool qr.png` 与 `binwalk -e qr.png`；仍无则回到 Step 1 的日志路径，用"时间+码"样本对候选密钥做批量重算。

### Step 3

**目的**：用标准向量把手写的实现校准到与题目一致，排除截断、符号位、取模、计数器端序四类错误。

**命令**：
```bash
python3 -c "
import hmac,hashlib,struct
def h(k,c,d=6):
    m=hmac.new(k,struct.pack('>Q',c),hashlib.sha1).digest()
    o=m[-1]&15; s=(m[o]&127)<<24|m[o+1]<<16|m[o+2]<<8|m[o+3]
    return str(s%(10**d)).zfill(d)
k=b'12345678901234567890'
print([h(k,c) for c in range(10)])
"
```

**失败分支**：若与 `755224 287082 359152 ...` 不一致，先查端序（`<Q` 是错的），再查是否漏了 `& 0x7f`，最后查是否用了 MD5 而非 SHA-1。

### Step 4

**目的**：确定"现在"的 `T`。题目常给一个假时间、一个偏移量或一条日志时间，直接照系统时间算必然错。

**命令**：
```bash
date -u +%s
faketime '2024-05-01 10:00:00' python3 solve.py
# 或直接在脚本里注入
python3 -c "import time;print(int(time.time())//30)"
```

**失败分支**：若允许 ±1 步长，把 `T-1,T,T+1` 三个码都算出来一起提交；若题目给的时间与码列表对应不上，用样本反解偏移：对每个候选 offset 重算全部样本，命中率 100% 的那个即真偏移。

### Step 5

**目的**：产出目标口令并通过校验，必要时处理限速与重放。

**命令**：
```bash
oathtool --totp -b "$SECRET"            # 6 位 SHA1 30 秒
oathtool --totp --now '2024-05-01 10:00:00 UTC' -b "$SECRET"
oathtool --hotp --counter 42 -b "$SECRET"
python3 -c "import pyotp,time;print(pyotp.TOTP('$SECRET').at(int(time.time())))"
```

**失败分支**：若返回 429/锁定，改用并发抢窗口（同一 `T` 的两个请求同时发）或改走 JWT 侧；若是"只能用一次"的业务，直接把已泄露的码做重放测试，验证服务端是否真的记录已用值。

## 常见变体与绕过

- **小端计数器**：实现把 `struct.pack(">Q")` 写成 `"<Q"`，机制是字节序反转；判据是同一密钥在 counter<256 时结果与标准实现完全无关，且自造样本能对上、标准向量对不上。
- **SHA-256/512 但密钥长度未调整**：RFC 6238 要求 SHA-256 用 32 字节、SHA-512 用 64 字节种子；判据是 8 位码只在高位段与标准向量不符。
- **8 位码**：`digits=8`；判据是输入框长度 8 或 URI 里 `digits=8`，用 6 位模板会截断。
- **非 30 秒步长**：`period=60/10/1`；判据是相邻两次成功验证的时间间隔恰为 period 的整数倍。
- **Steam Guard 字母表**：5 位、字符集 `23456789BCDFGHJKMNPQRTVWXY`、period=30；判据是验证码含 `B/C/D/F` 等字母且长度为 5。
- **计数器起始偏移**：服务端从 1 开始计数；判据是所有码都等于标准实现 `counter-1` 的结果。
- **look-ahead 窗口过大**：服务端接受 `T+100` 内的码；判据是未来 50 分钟的码全部可提交，可直接预生成。
- **重放未记录**：只比对不落库；判据是同一码在 60 秒内重复提交仍返回 200。
- **前导零被 int 化**：`int(code)` 比较；判据是 `012345` 与 `12345` 等价，可缩小爆破空间。
- **时间基准本地化**：用本地时区算 `T`；判据是错位量为时区偏移的整数倍（如 28800/30=960 步）。
- **base32 无填充**：`b32decode` 抛 `Incorrect padding`；判据是异常文本里出现 padding 关键字，补 `=` 即可。
- **密钥被 PBKDF2 加工**：代码里出现 `pbkdf2_hmac`；判据是直接用原始字符串算出的码恒不匹配，需要先派生。

## 工具与脚本模板

1. `oathtool --totp -b <secret>` — 生成当前 TOTP，`--now` 指定时间，`--hotp --counter N` 切 HOTP，`-w` 输出窗口内多个码。
2. `pyotp` — `pyotp.TOTP(s).at(t)`、`pyotp.HOTP(s).at(c)`、`TOTP(s).verify(code, valid_window=1)`；纯 Python，无外部依赖。
3. `zbarimg -q --raw qr.png` — 二维码解码为原始 URI，`--raw` 避免前缀污染。
4. `segno` / `qrcode` — 反向生成二维码，用于构造 PoC 或验证解码链路。
5. `base32 -d` 与 `base64.b32decode` — 密钥解码，注意补齐填充。
6. `openssl dgst -sha1 -mac HMAC -macopt hexkey:<hex>` — 不写代码直接用 OpenSSL 算 HMAC，适合手工验算。
7. `faketime`（libfaketime）— `LD_PRELOAD` 劫持 `time()`，用于重放历史时刻的 TOTP。
8. `strings -a -n 6 | grep -E '[A-Z2-7]{16,}'` — 从任意二进制/日志里捞 base32 候选。
9. `tshark -r x.pcap -Y 'http.request' -T fields -e http.request.uri` — 从流量里找 `otpauth` 提交或验证码参数。
10. `jq` — 解析 JSON 日志，按时间排序后与码列表对齐。
11. `qrencode -t ANSIUTF8 '<uri>'` — 终端直接渲染二维码，便于人工比对截图。

```python
#!/usr/bin/env python3
# 依赖: pip install pyotp  (或仅用标准库 hmac/hashlib)
import hmac, hashlib, struct, base64, sys

def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    hs = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = hs[-1] & 0x0F
    s = ((hs[o] & 0x7F) << 24) | (hs[o+1] << 16) | (hs[o+2] << 8) | hs[o+3]
    return str(s % (10 ** digits)).zfill(digits)

def totp(key: bytes, t: int, step: int = 30, digits: int = 6) -> str:
    return hotp(key, t // step, digits)

def b32(s: str) -> bytes:
    s = s.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))

if __name__ == "__main__":
    secret = sys.argv[1]
    key = b32(secret)
    # 若是 HOTP，改成: print(hotp(key, int(sys.argv[2])))
    import time
    now = int(time.time())
    for d in (-1, 0, 1):                      # ±1 步长窗口
        print(d, totp(key, now + d * 30))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 算出的码与标准向量全不匹配 | 漏掉 `& 0x7f` 或用了小端打包 | 先跑 RFC 4226 附录 D 十组向量，三行内可定位 |
| 与标准向量差一位数 | 计数器起始 0/1 混淆 | 同时输出 `counter` 与 `counter±1` 三组 |
| 结果恒定偏移一个大数 | 密钥 base32 解码错（十六进制被当 base32） | 打印 `key.hex()` 与长度，核对 10/20/32 字节 |
| 时间明明对却验证失败 | 用了本地时区或毫秒时间戳 | `date -u +%s` 与脚本内 `int(time.time())` 对比 |
| 二维码解不出 | 图片被压缩/反色/裁边 | `zbarimg --raw -q` + 二值化 + `exiftool` 兜底 |
| 提交后提示已使用 | 服务端记录了已用 `(user, T)` | 取 `T+1` 的未来码，或改抢并发窗口 |
| HOTP 永远差一位 | 服务端从 1 开始计数 | 依次试 `c-1/c/c+1`，用历史样本锁定 |
| 8 位码被截成 6 位 | `zfill` 方向搞反或模板写死 | 校验输出长度等于 `digits` |

### 验证

- 验证：用 RFC 4226 附录 D 的 `counter=0..9` 十组向量全部命中 755224/287082/359152/969429/338314/254676/287922/162583/399871/520489，才算实现正确。
- 验证：用 RFC 6238 附录 B 的 `T=59 → 94287082`（8 位、SHA-1、20 字节种子）命中，才算 TOTP 层正确。
- 验证：对题目给出的"时间+码"样本做全量重算，命中率必须 100%，99% 说明时间基准或窗口假设有错。
- 验证：提交前先用本地 `oathtool` 与自写脚本交叉比对，两者一致才算消除实现分歧。
- 验证：重放测试必须看到服务端明确拒绝（返回码变化或提示复用），否则不能宣称"服务端有重放防护"。

## 进阶方向

1. 用已知明文恢复 20 字节密钥：给定 10 组 `(counter, code)`，可行域约 2^20，可写穷举 + 剪枝脚本实测恢复时间。
2. 构造"仅凭 6 位码反推 HOTP 计数器"的实验：观察同一密钥在不同 counter 下码的分布，验证 31 位截断的碰撞率。
3. 研究 `valid_window` 与限速的组合：设计一个在 90 秒窗口内稳定并发通过的双请求 PoC，观察服务端 `last_used` 的写入时序。
4. 把 TOTP 校验放进 JWT 流程，测量 `exp` 与 `T` 不一致时的可利用窗口长度。
5. 分析 `.google_authenticator` 的 `replayno` 与 `rate_limit` 选项在真实 PAM 模块里的实现，验证"只写文件不生效"的常见误配。
6. 对比 FreeOTP/Aegis/1Password 对 `algorithm=SHA256` 的密钥长度处理，找出跨 App 不一致的边界样本。
7. 复现一次"系统时间被回拨后旧 TOTP 复活"的完整链路，量化 NTP 不可信时的攻击窗口。

## 参考来源

1. [RFC 4226 - HOTP: An HMAC-Based One-Time Password Algorithm](https://www.rfc-editor.org/rfc/rfc4226)（访问于 2026-12-13）
2. [RFC 6238 - TOTP: Time-Based One-Time Password Algorithm](https://www.rfc-editor.org/rfc/rfc6238)（访问于 2026-12-13）
3. [RFC 4648 - The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648)（访问于 2026-12-13）
4. [Google Authenticator - Key Uri Format (wiki)](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)（访问于 2026-12-13）
5. [pyotp 项目仓库](https://github.com/pyauth/pyotp)（访问于 2026-12-13）
6. [NIST SP 800-63B - Digital Identity Guidelines (Authentication)](https://pages.nist.gov/800-63-3/sp800-63b.html)（访问于 2026-12-13）
7. [Wikipedia - Time-based one-time password](https://en.wikipedia.org/wiki/Time-based_one-time_password)（访问于 2026-12-13）
8. [oathtool / oath-toolkit 项目](https://github.com/archiecobbs/oath-toolkit)（访问于 2026-12-13）
