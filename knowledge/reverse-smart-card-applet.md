---
title: 智能卡与 JavaCard Applet 逆向（APDU / CAP）
categories: ["reverse"]
topics:
  - ISO 7816-4 APDU 结构与 case 1-4 编码
  - T=0 / T=1 传输协议与 ATR 历史字节
  - JavaCard CAP 组件表与 CAP 字节码
  - GlobalPlatform SCP02 安全通道
  - jcdecoder / vsmartcard / apdutool 工具链
  - 从 CAP 或 APDU 抓包推 PIN 与密钥
signals:
  - apdu
  - javacard
  - cap
  - iso7816
  - atr
  - scp02
  - emv
  - smartcard
load_when: 拿到 CAP 文件、APDU 抓包，或需要从智能卡交互中推算 PIN/密钥时。
---

# 智能卡与 JavaCard Applet 逆向（APDU / CAP）

> **适用版本**: ISO/IEC 7816-4:2020、JavaCard 3.0.5 / 3.1、GlobalPlatform Card Spec 2.3
> **最后更新**: 2026-12-04
> **覆盖**: APDU 编解码、ATR 解析、CAP 组件结构、CAP 字节码、SCP02、推 PIN/密钥路径
> **参考**: ISO 7816、Oracle JavaCard 文档、GlobalPlatform 规范（见文末）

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

### 第一信号

- 抓包里出现 `00 A4 04 00`（SELECT by AID）、`00 B0 xx xx`（READ BINARY）、`80 50`（INITIALIZE UPDATE）、`84 82`（EXTERNAL AUTHENTICATE）。
- ZIP 结构且含 `Header.cap`、`Directory.cap`、`Applet.cap`、`Method.cap` → 未合并的 CAP。
- 单文件 CAP 以魔数 `DE CA FE ED`（JP CAP 格式）开头。
- ATR 首字节 `3B`/`3F` → ISO 7816 智能卡；USB 描述符 `bDeviceClass=0x0B` 或 `CCID` → 读卡器。

### 5 分钟检查清单

```bash
file card.cap trace.log
xxd -l 32 card.cap
unzip -l card.cap 2>/dev/null | head -20      # CAP 本质是 zip
head -5 trace.log                              # APDU 日志粗看
pcsc_scan 2>/dev/null | head -40               # 枚举读卡器与 ATR
```

### 现象→推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 首 ADPU 为 `00 A4 04 00 09 A0 00 00 00 03 10 10` | 选择 EMV 支付应用 | 按 AID 查应用规范 |
| `80 50` 后回 28 字节 | GP INITIALIZE UPDATE | 解析 div 数据 |
| ZIP 含 12 个 `.cap` | 未合并组件 | 按 `Directory.cap` 切分 |
| ATR 第三字节 `0x9F` | 有历史字节 + TCK | 按 TDi 迭代解析 |
| APDU 仅 4 字节头 | case 1 | 后续多为 case 2/4 读写 |

---

## 核心知识点

### ISO 7816-4 APDU 结构

命令 APDU（C-APDU）按 `Lc`/`Le` 是否出现分四种 case：

| Case | 结构 | 示例 |
|---|---|---|
| 1 | `CLA INS P1 P2` | `00 A4 04 00` |
| 2 | `CLA INS P1 P2 Le` | `00 CA 9F 7F 00` |
| 3 | `CLA INS P1 P2 Lc Data` | `00 A4 04 00 09 A0...` |
| 4 | `CLA INS P1 P2 Lc Data Le` | `84 82 01 00 10 11..33 00` |

- `CLA`：高 4 位分类别（`0x0` ISO、`0x8`/`0x9` 私有/GP），低 2 位 `b1b2` 表示命令链（`00` 最后、`10` 后续）。
- `INS`：`0x00`–`0x0F` ISO 保留，`0x10`+ 私有；GP 常用 `0x50`/`0x82`/`0xC0`。
- `P1/P2`：`P1=0x04,P2=0x00` 通常是 SELECT by name。
- `Lc`：1 字节（≤255）；扩展长度写作 `00 xx xx xx`。
- `Le`：`00` = 最多 256，`0000` = 最多 65536。
- 响应 `Data || SW1 SW2`：`9000` 成功、`61xx` 还有 `xx` 字节待 `GET RESPONSE`、`6Cxx` 要求以 `xx` 为 Le 重发。

```python
def decode_apdu(b):
    cla, ins, p1, p2 = b[:4]; rest = b[4:]
    if not rest: return dict(case=1)
    if len(rest) == 1: return dict(case=2, le=rest[0])
    lc = rest[0]
    if len(rest) == 1 + lc: return dict(case=3, lc=lc, data=rest[1:])
    return dict(case=4, lc=lc, data=rest[1:1+lc], le=rest[1+lc])
```

### T=0 / T=1 与 ATR

- **T=0**：异步字符传输；`61xx` 挂起数据靠 `GET RESPONSE`（`INS=0xC0`）取回，`0xC0`–`0xCF` 为 T=0 保留。
- **T=1**：块传输，`NAD PCB LEN INF EDC` 五字段；EDC 为 LRC 或 CRC16。
- **ATR**：`TS T0 TA(i) TB(i) TC(i) TD(i) [历史字节] TCK`。
  - `TS=0x3B` 正向约定、`0x3F` 反向；`T0` 高 4 位是历史字节数，低 4 位是 `Y1` 位图（`1`/`2`/`4`/`8` 对应 TA1/TB1/TC1/TD1）。
  - 规则：只要有 `TDi` 就继续解析下一组接口字节，`TDi` 高 4 位给出协议 `T=0`/`T=1`。
  - 历史字节常含厂商与卡型标识（如 `80 31 80 65 B0 ...`），是 CTF 里识别卡型的强线索。

### JavaCard CAP 组件表

CAP 是 ZIP（或组件顺序拼接的单文件），按字母序包含：

| 组件 | 作用 | 关键字段 |
|---|---|---|
| `Header.cap` | 魔数 + 版本 + 包 AID | `DE CA FE ED`，版本 major/minor，pkg AID |
| `Directory.cap` | 组件长度索引 | size 数组，用于切分单文件 CAP |
| `Applet.cap` | applet AID + 安装参数 | `applet_count`，每项 AID 长度+字节 |
| `Import.cap` | 外部包/类引用 | `package_count` + AID + 类名表 |
| `ConstantPool.cap` | 常量池 | 类引用 / 数值常量 / 字符串 |
| `Class.cap` | 类描述 | 类名、super、接口、flags、method_count |
| `Method.cap` | 方法体字节码 | `handler_count`、`code_length`、`bytecode[]` |
| `Export.cap` | 导出表（旧格式） | 静态字段/方法名 |
| `Descriptor.cap` | 类型描述符（新格式） | 类型签名表 |
| `Debug.cap` | 调试信息（常被剥离） | 行号、局部变量名 |

- JavaCard 2.2+ 用 `Descriptor.cap` 取代 `Export.cap`；`Directory.cap` 各 size 之和 + 组件头 = 文件总长，是最快的对齐校验。

### CAP 字节码与 JVM 差异

- 栈式机，但**无 `long`/`double`/`float`**；JavaCard 3.0 只有 `byte`/`short`/`int`（`int` 可选）。
- 1 字节 opcode + 最多 2 字节操作数：

| opcode | 助记符 | 说明 |
|---|---|---|
| `0x03` | `sload` | 压 short 局部变量 |
| `0x10` | `baload` | byte 数组取值 |
| `0x2D` / `0x2E` | `ifeq` / `ifne` | 2 字节相对跳转 |
| `0x3B` | `invokevirtual` | 2 字节方法引用 |
| `0x6A` | `return` | 返回 |

- 没有异常表：`try/catch` 靠 `exception` 指令 + `Method.cap` 的 handler 表匹配。
- `invokevirtual` 索引指向 `ConstantPool` 的 `Methodref`，再落到 `Import` 的外部类或本包 `Method.cap` 顺序 → **还原调用图必须同时解 Import 与 Method**。
- `Class.cap` 的 `method_count` 决定 `Method.cap` 按类内偏移的切分边界。

### GlobalPlatform SCP02

- 建链：`INITIALIZE UPDATE`（`80 50 00 00 08 <host_challenge> 00`）→ 卡回 `key_diversification_data || key_information || card_challenge || card_cryptogram`。
- 派生：`S-ENC/S-MAC/S-DEK` 由静态 key + diversification data 经 3DES 得出；`card_cryptogram = DES3(S-ENC, host_challenge || seq_counter)`。
- 认证：`EXTERNAL AUTHENTICATE`（`84 82 <sec_level> 00 10 <host_cryptogram><mac>`）；`sec_level` 位图 `0x01` C-MAC、`0x02` C-DECRYPTION、`0x04` R-MAC、`0x08` R-ENCRYPTION。
- SCP02 的 C-MAC 是 **DES-CBC 单遍**+末块 3DES；SCP03 换 AES-CMAC，混用必回 `0x6982`。
- CTF 常给固定 `host_challenge`/`card_challenge`，若已知 `S-ENC` 即可离线算 `card_cryptogram`，反推低熵静态 key。

### 从 CAP / 抓包推 PIN 与密钥

- CAP 侧：常量池里找全零附近的 short 常量（PIN 常硬编码）；找 4–8 个分支的 `ifeq`/`ifne` 比较链，逐位对应 PIN。
- 抓包侧：`VERIFY`（`00 20 00 80 08 <pin> `）返回 `63 Cx` 表示还剩 `x` 次，`6A 88` 表示已锁；`63 Cx` 递减可确认尝试路径。
- 若 PIN 参与 MAC：已知 key 时用 `MAC(known||pin)` 差分恢复。
- EMV 流程 `80 A8`→`00 B2`→`80 AE`，SDA/DDA 里含可验证签名数据。

---

## 攻击链与解题流程

### Step 1 判定输入类型

**前提**：拿到文件或日志。

```bash
file card.cap trace.log && xxd -l 8 card.cap
python3 -c "import zipfile;print(zipfile.ZipFile('card.cap').namelist())" 2>/dev/null
```

**失败分支**：非 ZIP 非文本 → 组件拼接的单文件 CAP 或加密 CAP，先 `binwalk` 找内嵌 ZIP。

### Step 2 解析 CAP 组件

```python
import zipfile
z = zipfile.ZipFile('card.cap')
for name in z.namelist():
    data = z.read(name)
    print(f'{name:20s} {len(data):5d}  {data[:8].hex()}')
hdr = z.read('Header.cap')
assert hdr[:4] == bytes.fromhex('DECAFED')
major, minor = hdr[4], hdr[5]
pkg_len = hdr[7] if major >= 2 else hdr[6]
print('CAP', major, minor, 'AID', hdr[8:8+pkg_len].hex())
```

**前提**：CAP 为 ZIP 容器。

**失败分支**：单文件 CAP 时按 `Directory.cap` 的 size 表切分——它紧跟在 `Header.cap` 后，按字母序列出各组件长度。

### Step 3 反汇编 Method.cap

```python
OPS = {0x03:'sload', 0x2d:'ifeq', 0x2e:'ifne', 0x3b:'invokevirtual', 0x6a:'return', 0x10:'baload'}
code = open('Method.cap','rb').read()
i = 6                                   # 跳过 handler_count 等头
while i < len(code):
    op = code[i]
    print(f'{i:04x}: {op:02x} {OPS.get(op,"?")}')
    i += 3 if op in (0x2d, 0x2e, 0x3b) else 1
```

**前提**：跳转/调用类指令操作数为 2 字节。

**失败分支**：未知 opcode = JavaCard 3.1 新指令或厂商扩展，核对 `javacard/vm/` 头文件。

### Step 4 重放 APDU 抓包

```bash
java -jar apdutool.jar -o trace.txt applet.cap     # vsmartcard 虚拟卡
python3 - <<'EOF'
for x in open('trace.log').read().replace(' ', '').split():
    a = bytes.fromhex(x); print('>', a.hex())
EOF
```

**前提**：有 `apdutool` 或能自实现卡端。

**失败分支**：`6A82`（文件未找到）= AID 不对，从 `Applet.cap` 取真实 AID 重试。

### Step 5 定 PIN / 密钥并验证

```python
import re
log = open('trace.log').read()
for m in re.finditer(r'00 ?20 ?00 ?80 ?08 ([0-9A-Fa-f ]{16})', log):
    print('VERIFY', m.group(1).replace(' ', ''))
print('remaining try counters:', sorted(set(re.findall(r'63 ?C([0-9A-Fa-f])', log))))
```

**前提**：抓包含完整 `VERIFY` 序列。

**失败分支**：日志截断 → 用 `pcsc_scan`/`scriptor` 重采；卡已锁（`6A88`）则只能静态分析 CAP。

---

## 常见变体与绕过

| 变体 | 表现 | 应对 |
|---|---|---|
| CAP 混淆 | 常量池全是 `A`/`B` 类名 | 按 Import 引用恢复语义（调用 `javacard.framework.APDU` 的必是入口） |
| Method.cap 加密 | 组件名正常但内容高熵 | 找 loader 解密（常见 3DES + 固定 key） |
| Descriptor 被剥离 | 只剩 Class/Method | 按 `method_count` 切分，类型靠操作数宽度推断 |
| T=1 分块 | APDU 被拆进 `I-Block` | 先做块重组再解 APDU |
| SCP03 而非 SCP02 | MAC 为 AES-CMAC | 换 `sec_level` 与算法，勿复用 SCP02 代码 |
| 防爆破限速 | VERIFY 前随机延迟 | 抓时间戳做差分或直接离线算 |

- JavaCard 无真正反调试，但常用 `setOutOfSession`/异常打断流程——把对应方法体改成 `return` 即可。
- 完整性校验：改 `Directory.cap` 的 size 时才被发现，patch 后须同步 size 表。

---

## 工具与脚本模板

### 模板 1：APDU 逐条解码

```python
import sys

def decode(b):
    cla, ins, p1, p2 = b[:4]; r = b[4:]
    if not r: return f'CASE1 CLA={cla:02X} INS={ins:02X} P1={p1:02X} P2={p2:02X}'
    if len(r) == 1: return f'CASE2 INS={ins:02X} Le={r[0]:02X}'
    lc = r[0]
    if lc == 0 and len(r) >= 4:                 # 扩展长度
        lc = int.from_bytes(r[1:4], 'big'); data = r[4:4+lc]
    else:
        data = r[1:1+lc]
    le = r[1+lc] if len(r) > 1+lc else None
    return f'CASE{3 if le is None else 4} INS={ins:02X} P1={p1:02X} P2={p2:02X} Lc={lc} Data={data.hex()} Le={le}'

for line in open(sys.argv[1]):
    s = line.strip().replace(' ', '')
    if len(s) >= 8 and len(s) % 2 == 0:
        try: print(decode(bytes.fromhex(s)))
        except Exception as e: print('ERR', e, s)
```

### 模板 2：pyscard 重放

```python
from smartcard.System import readers
from smartcard.util import toBytes

conn = readers()[0].createConnection(); conn.connect()
print('ATR:', conn.getATR())

def send(hexstr):
    data, sw1, sw2 = conn.transmit(toBytes(hexstr))
    print(f'> {hexstr}\n< {bytes(data).hex()} {sw1:02X}{sw2:02X}')

send('00 A4 04 00 09 A0 00 00 00 03 10 10 00')   # SELECT
send('00 CA 00 00 00')                            # GET DATA
conn.disconnect()
```

---

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| `6E00` 未知 CLA | applet 不支持该 CLA 类别 | 换 `0x80`/`0x84` 重试 |
| `6700` 长度错误 | Le/Lc 组合不被支持 | 去掉 Le 按 case 3 重发 |
| `6982` 安全条件不满足 | 未认证或 MAC 错误 | 重跑 SCP02 INITIALIZE UPDATE |
| `61xx` 后卡住 | 漏了 `GET RESPONSE` | 发 `00 C0 00 00 xx` |
| 方法体反汇编乱码 | 组件偏移算错 | 用 `Directory.cap` size 表校验起点 |
| PIN 一直 `63 Cx` 不减 | AID 或 P2 错 | 对比 `P2=80`（明文）/`88`（加密） |
| 仿真与真卡不符 | T=0 prologue/epilogue 差异 | 改用 T=1 重跑 |

---

## 进阶方向

- EMV `GENERATE AC` 与 SDA/DDA/CDA 签名链验证。
- SCP03 的 AES-CMAC 与 `i` 参数（key 版本、序列计数器）复用。
- CAP 字节码到 Java 源码的自动反编译（`jcdecoder` 的 IR 思路）。
- JavaCard 3.1 `javax.card` API 与弱类型 `Object` 的混淆面。

---

## 参考来源

- [Oracle JavaCard 官方文档](https://docs.oracle.com/javacard/)（访问于 2026-12-04）
- [JavaCard 规范下载页（Oracle）](https://www.oracle.com/java/technologies/javacard-specification.html)（访问于 2026-12-04）
- [jcdecoder：JavaCard CAP 反编译器](https://github.com/psmiraglia/jcdecoder)（访问于 2026-12-04）
- [vsmartcard 虚拟智能卡](https://github.com/frankmorgner/vsmartcard)（访问于 2026-12-04）
- [GlobalPlatform 规范库](https://globalplatform.org/specs-library/)（访问于 2026-12-04）
- [ISO/IEC 7816（维基百科）](https://en.wikipedia.org/wiki/ISO/IEC_7816)（访问于 2026-12-04）
- [Smart card（维基百科）](https://en.wikipedia.org/wiki/Smart_card)（访问于 2026-12-04）
