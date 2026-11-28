---
title: CTF Reverse - 密码算法识别与约束求解
categories:
  - reverse
topics:
  - crypto identification
  - TEA
  - RC4
  - AES
  - z3
  - angr
  - file format reversing
signals:
  - tea
  - xtea
  - rc4
  - aes
  - sbox
  - crc32
  - z3
  - angr
  - constraint solving
  - checksum
load_when: 校验函数由大量位运算、查表和循环组成，或样本自带加密数据与文件格式校验，需要识别算法、恢复密钥或用 Z3/angr 直接求解。
---

# CTF Reverse - 密码算法识别与约束求解

> **适用版本**: Python 3.10+, z3 4.13+, angr 9.x, pycryptodome 3.x, IDA Pro 9.x
> **最后更新**: 2026-11-28
> **覆盖**: 自定义加密识别、TEA/XTEA/XXTEA、RC4、AES、哈希与 CRC、Z3 建模、angr 符号执行、文件格式与协议逆向、patch 校验
> **参考**: ctf-wiki 加密识别与分组密码章节, Wikipedia TEA/RC4/AES, Z3, angr 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [常量与算法指纹](#常量与算法指纹)
  - [TEA 家族](#tea-家族)
  - [RC4 与流密码](#rc4-与流密码)
  - [AES 与分组模式](#aes-与分组模式)
  - [哈希与校验和](#哈希与校验和)
  - [自定义变体识别](#自定义变体识别)
  - [Z3 约束求解](#z3-约束求解)
  - [angr 符号执行](#angr-符号执行)
  - [文件格式与协议](#文件格式与协议)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：判定加密类型](#step-1判定加密类型)
  - [Step 2：定位密钥与数据流](#step-2定位密钥与数据流)
  - [Step 3：写等价实现](#step-3写等价实现)
  - [Step 4：约束求解或逆推](#step-4约束求解或逆推)
  - [Step 5：验证与 patch 校验](#step-5验证与-patch-校验)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

密码题的第一步是判断"这是标准算法、标准算法的魔改，还是纯手写变换"。三类题的处理成本差一个数量级，判断依据主要是常量、循环结构和数据宽度。

| 观察点 | 具体特征 | 判断 |
|--------|----------|------|
| 魔法常量 | `0x9E3779B9`、`0x67452301`、`0xEDB88320` | 标准算法或其变体 |
| 查表 | 256 字节表、`0x63 0x7C 0x77 0x7B` | AES S-box；倒序 `0x52 0x09 0x6A` 是逆 S-box |
| 循环次数 | 32 轮、64 轮、10/12/14 轮 | TEA/XTEA/AES |
| 数据宽度 | 32 位成对运算、128 位分组 | 分组密码 |
| 无表纯位运算 | `<<`/`>>`/`^`/`+` 混合 | 自定义变换，优先 Z3 |
| 比较方式 | 逐字节 `!=` 提前返回 | 可用 angr 逐字节爆破 |

```bash
strings -a ./chall | grep -iE "aes|tea|rc4|md5|sha|crc|base64"
python3 -c "d=open('./chall','rb').read(); print(len(d), d[:16].hex())"
rabin2 -zz ./chall | grep -iE "key|iv|salt"
```

如果函数里出现 256 次循环且内部有 `S[i]` 交换，先按 RC4 试；出现两个 32 位字互相加减、常量 `0x9E3779B9`，先按 TEA 家族试；出现 16 字节分组和 `xtime`（`(x<<1) ^ (0x1b if x&0x80 else 0)`），先按 AES 试。标准算法能直接调库，能省掉大量手写逆变换的时间。

## 核心知识点

### 常量与算法指纹

| 常量 | 算法 | 说明 |
|------|------|------|
| `0x9E3779B9` | TEA/XTEA/XXTEA | `floor(2^32/φ)`，也叫 delta |
| `0x67452301` `0xEFCDAB89` | MD5/SHA1 | 初始向量前两个字 |
| `0x98BADCFE` `0x10325476` | MD5/SHA1 | 初始向量后两个字 |
| `0xC3D2E1F0` | SHA1 | 第五个初始字 |
| `0x6A09E667` `0xBB67AE85` | SHA256 | 初始向量 |
| `0x428A2F98` `0x71374491` | SHA256 | 轮常量 K 的前两项 |
| `0xEDB88320` | CRC32 | 反射多项式，等价 `0x04C11DB7` |
| `0xC6A4A7935BD1E995` | MurmurHash64A | 64 位乘数 |
| `0x100000001B3` | FNV-1a 64 | 质数 |
| `0x63 0x7C 0x77 0x7B` | AES | S-box 前四字节 |
| `0x52 0x09 0x6A 0xD5` | AES | 逆 S-box 前四字节 |
| `0xA3B1BAC6` `0x56AA3350` | SM4 | 系统参数 FK |
| `0x7380166F` | SM3 | 初始向量 IV |
| `expand 32-byte k` | ChaCha20/Salsa20 | 状态常量，小端读作四个 32 位字 |

常量不一定原样出现：编译器可能把它拆成两条 `mov`，或写成 `delta = 0x9E3779B9` 后经寄存器传递。搜索时用"立即数 ± 一段窗口"的方式，别只匹配完整 32 位值。

### TEA 家族

TEA 对 64 位分组做 32 轮 Feistel 式运算，密钥 128 位：

```python
import struct

def tea_dec(v, k, rounds=32):
    v0, v1 = struct.unpack("<2I", v)
    k0, k1, k2, k3 = struct.unpack("<4I", k)
    s = (0x9E3779B9 * rounds) & 0xFFFFFFFF
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & 0xFFFFFFFF
        v0 = (v0 - (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & 0xFFFFFFFF
        s = (s - 0x9E3779B9) & 0xFFFFFFFF
    return struct.pack("<2I", v0, v1)

def tea_enc(v, k, rounds=32):
    v0, v1 = struct.unpack("<2I", v)
    k0, k1, k2, k3 = struct.unpack("<4I", k)
    s = 0
    for _ in range(rounds):
        s = (s + 0x9E3779B9) & 0xFFFFFFFF
        v0 = (v0 + (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & 0xFFFFFFFF
        v1 = (v1 + (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & 0xFFFFFFFF
    return struct.pack("<2I", v0, v1)
```

XTEA 把密钥索引与轮数绑定，密钥表用 `sum & 3` 和 `(sum >> 11) & 3` 选择；XXTEA 面向变长数据，轮数是 `6 + 52/n`。三者 delta 相同，识别时看轮函数结构：TEA 是"加常数再异或"，XTEA 多了 `k[(s>>11)&3]`，XXTEA 则对整块做 `MX` 混合。端序是最常见的坑：同一份密文按小端解出来是乱码时，换大端再试一次。

### RC4 与流密码

RC4 只有 KSA 与 PRGA 两段，代码短、特征强：

```python
def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)
```

识别特征：长度 256 的初始化表、两层循环、`i`/`j` 两个字节计数器、输出与密钥流异或。魔改方式包括：跳过前 N 字节密钥流、KSA 迭代次数改成 512、S 表初始值不是恒等排列、每字节后额外交换一次。遇到这些情况先按"标准 RC4 + 参数"枚举，参数空间通常很小。

流密码的通病是密钥重用：同一密钥加密两段明文，异或两段密文即可消掉密钥流。题目若给了多段密文，先试 `c1 ^ c2` 是否呈现出可读文本的统计特征。

### AES 与分组模式

AES 的特征是 128 位分组、10/12/14 轮、`SubBytes/ShiftRows/MixColumns/AddRoundKey` 四步。反编译里最显眼的是 256 字节 S-box 和 `xtime`：

```c
static uint8_t xtime(uint8_t x) { return (x << 1) ^ ((x >> 7) * 0x1b); }
```

T-table 实现会把 S-box、MixColumns 合成 4 张 256 项 32 位表（首项常见 `0xC66363A5`），此时看不到 `xtime`，但 4 张表的访问模式仍是每轮 16 次。密钥扩展的 `Rcon` 序列 `01 02 04 08 10 20 40 80 1B 36` 也是稳定指纹。

模式识别看分组间关系：ECB 下相同明文块产生相同密文块；CBC 第一块与 IV 异或，后续块与前一块密文异或；CTR 把块序号加密后异或，可并行、无填充。填充通常是 PKCS#7，末字节等于填充长度。

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

pt = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16)
print(pt)
```

题目若自己实现了 AES，先确认三件事：S-box 是否标准、轮数是否被改、末轮是否省略 MixColumns。改 S-box 的题通常会把新表放在 `.rodata`，把表 dump 出来替换即可。

### 哈希与校验和

哈希题分两类：一类是"求原像"，一类是"绕过比较"。

- 求原像：MD5/SHA 本身不可逆，但题目输入空间通常很小（4–8 字节、可打印字符集），直接爆破或用 angr 逐字节约束。注意加盐、迭代次数、截断长度。
- 绕过比较：`memcmp(hash(input), target, 16)` 这种，若前面有长度检查，可以 patch 或让 angr 只满足前缀。

CRC32 是可逆的线性校验，常用于文件格式与协议：

```python
def crc32(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1))
    return crc ^ 0xFFFFFFFF
```

变体包括：初值不是 `0xFFFFFFFF`、结果不取反、多项式反转、按字而非按字节、加上长度或盐。判断方法是用两组已知数据反推：先固定输入改一字节，看校验值差异是否符合线性。

### 自定义变体识别

自定义加密往往由"标准结构 + 改动参数"组成，识别策略是逐层剥离：

1. **看数据宽度**：32 位成对 → TEA 类；8 位流 → RC4/XOR 类；128 位 → AES 类。
2. **看轮常量**：delta、Rcon、初始向量是否被替换。
3. **看轮数**：把循环上界当参数，枚举 1–64 轮。
4. **看端序**：大端/小端各试一次。
5. **看编码层**：十六进制、Base64、URL 编码、压缩（`78 9C`、`1F 8B`）。

小参数空间直接暴力枚举比读汇编快：写一个"参数化 TEA"，把 delta、轮数、端序、密钥索引用法做笛卡尔积，用已知明文-密文对筛选。只要有一组已知对，通常几分钟就能定位变体。

### Z3 约束求解

Z3 适合"分支多、但每步都是位运算"的校验函数。建模要点：用 `BitVec` 表示寄存器/变量，用 `LShR` 表示逻辑右移，用 `Extract/Concat` 处理字节序，用 `If` 表示条件赋值。

```python
from z3 import BitVec, Solver, LShR, sat

x = BitVec("x", 32)
s = Solver()
s.add(((x << 3) ^ LShR(x, 5)) + 0x12345678 == 0xDEADBEEF)
s.add((x & 0xFF) == 0x41)             # 首字节必须是 'A'
if s.check() == sat:
    print(hex(s.model()[x].as_long()))
```

四字节输入的常见建模：

```python
from z3 import BitVec, Concat, Extract, Solver, sat

b = [BitVec(f"b{i}", 8) for i in range(4)]
v = Concat(b[0], b[1], b[2], b[3])
s = Solver()
for bi in b:
    s.add(bi >= 0x20, bi <= 0x7e)      # 可打印字符
s.add((v * 0x41C64E6D + 0x3039) & 0xFFFFFFFF == 0x1A2B3C4D)
if s.check() == sat:
    m = s.model()
    print(bytes(m[bi].as_long() for bi in b))
```

提速手段：用 `SolverFor("QF_BV")`；给 `timeout`；先 `simplify`；把查表改写成 `If` 链或数组 `Select`；避免在循环里重复构造表达式，先建一次再 `substitute`。求解不出来时，用 `s.unsat_core()` 或逐步放宽约束定位冲突，而不是盲目加时间。

### angr 符号执行

angr 适合"有明确成功/失败分支"的校验函数，不用关心中间算法：

```python
import angr

proj = angr.Project("./chall", auto_load_libs=False)
st = proj.factory.entry_state()
sm = proj.factory.simgr(st)
sm.explore(find=0x401500, avoid=0x401600)
if sm.found:
    print(sm.found[0].posix.dumps(0))
```

提速与稳定性技巧：

- `auto_load_libs=False`，避免把 libc 全加载进来。
- 用 `Veritesting` 合并分支，减少状态爆炸：`sm.use_technique(angr.exploration_techniques.Veritesting())`。
- 对已知无副作用的函数下 hook，直接返回符号值或常量：

```python
import angr, claripy

class FakeCheck(angr.SimProcedure):
    def run(self, a, b):
        return claripy.BVV(1, 32)

proj.hook(0x401300, FakeCheck(), length=5)
proj.hook_symbol("strcmp", FakeCheck())
```

- `find` 可以传函数：`lambda s: b"Correct" in s.posix.dumps(1)`，比硬编码地址稳。
- 输入长度未知时用 `state.posix.files[0]` 或 `BVS("input", 8*N)`，配合 `state.memory.store` 注入。
- 失败先看 `sm.errored` 与 `sm.deadended`，多数是缺少 hook 或遇到 `syscall`。

### 文件格式与协议

文件格式题的核心是字段边界与校验关系：

```bash
xxd -l 256 ./flag.bin
binwalk ./flag.bin
python3 -c "import struct; d=open('./flag.bin','rb').read(); print(struct.unpack('<4sII', d[:12]))"
```

分析顺序：magic → 版本 → 长度字段 → 数据区 → 校验和。长度字段决定后续解析，校验和决定能否 patch。TLV 结构先读 tag 与 length，再按 length 跳；协议题先用 `tcpdump`/`mitmproxy` 抓一轮完整交互，确认分帧方式（长度前缀、分隔符、固定长度）。

校验和的处理有两条路：重算（知道算法时最简单）或绕过（patch 比较分支）。重算时注意校验范围是否包含校验字段本身、是否含头部、初值与异或输出是否被改。

## 攻击链与解题流程

### Step 1：判定加密类型

- 查常量、查表、看循环次数与数据宽度，先匹配标准算法。
- 用已知明文-密文对做验证：标准算法能直接复现就不要再读汇编。
- 记录"疑似算法 + 参数"清单，按可能性排序。

### Step 2：定位密钥与数据流

- 密钥可能硬编码在 `.rodata`、由输入派生、或从文件读入。对密钥缓冲区下 `rwatch`。
- 找到加密函数的调用点，确认参数顺序（明文、长度、密钥、IV、输出）。
- 动态 dump 密钥与 IV，保存下来供 Python 复现。

### Step 3：写等价实现

- 先写加密方向，用程序自己的输出验证；再写解密方向。
- 端序、填充、轮数逐项对齐，任何一项不同都会导致全错。
- 把中间状态（每轮输出）与调试器对比，定位第一处不一致。

### Step 4：约束求解或逆推

- 校验是"逐字节比较"时优先爆破/angr，成本最低。
- 校验是"位运算混合"时用 Z3，按 32 位或 8 位变量建模。
- 校验是"标准算法 + 已知密文"时直接解密，不要符号执行。
- 约束无解时检查：是否漏了符号扩展、是否把算术右移当逻辑右移、输入字符集是否过窄。

### Step 5：验证与 patch 校验

- 用原始程序跑 solver 输出，确认打印成功。
- 若需 patch，记录地址与字节，重算文件校验和。
- 对带反篡改的样本，patch 后同步修正 CRC，或只改内存不落盘。

## 常见变体与绕过

- **TEA 改 delta/轮数**：枚举 delta 常见值（`0x9E3779B9`、`0x61C88647`、自定义常量）与轮数 1–64。
- **RC4 跳过字节**：先尝试 skip 0/256/768/3072，再看 KSA 迭代次数。
- **AES 改 S-box**：dump 表替换；若只改前 16 项，注意后续轮仍用标准表。
- **AES 少轮**：4 轮 AES 可用代数攻击或直接 Z3 建模。
- **XOR 滚动密钥**：`buf[i] ^= key[i % n] ^ i`，按索引项建立线性方程。
- **编码套娃**：Base64 自定义字母表、十六进制大小写混合、URL 编码，先剥编码层。
- **压缩后加密**：密文解出后以 `78 9C`/`1F 8B` 开头，先解压再解析。
- **校验和覆盖自身**：重算时先把校验字段置零，算完再写回。

## 工具与脚本模板

Z3 求解逐字节变换（输入 8 字节，输出等于目标）：

```python
from z3 import BitVec, SolverFor, sat

target = bytes.fromhex("3f2a91c4d7e05b18")
b = [BitVec(f"b{i}", 8) for i in range(8)]
s = SolverFor("QF_BV")
for i, bi in enumerate(b):
    s.add(bi >= 0x20, bi <= 0x7e)
    s.add(((bi << 3) ^ (bi >> 2)) + i * 17 == target[i])
if s.check() == sat:
    m = s.model()
    print(bytes(m[bi].as_long() for bi in b))
else:
    print("unsat: 检查移位/符号扩展/字符集")
```

angr 带 hook 的校验绕过：

```python
import angr, claripy

proj = angr.Project("./chall", auto_load_libs=False)

class AlwaysOk(angr.SimProcedure):
    def run(self, *args):
        return claripy.BVV(0, 32)

proj.hook(0x401230, AlwaysOk(), length=6)      # 跳过长度检查
st = proj.factory.entry_state()
sm = proj.factory.simgr(st)
sm.use_technique(angr.exploration_techniques.Veritesting())
sm.explore(find=lambda s: b"Correct" in s.posix.dumps(1),
           avoid=lambda s: b"Wrong" in s.posix.dumps(1))
print(sm.found[0].posix.dumps(0) if sm.found else "not found")
```

CRC32 重算与校验范围确认：

```python
import zlib

data = bytearray(open("./flag.bin", "rb").read())
stored = int.from_bytes(data[8:12], "little")
body = bytes(data[12:])
print("stored", hex(stored), "calc", hex(zlib.crc32(body) & 0xFFFFFFFF))
data[8:12] = (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little")
open("./flag.fixed", "wb").write(data)
```

AES 常见模式解密（自动去填充）：

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def dec(key, ct, iv=None, mode=AES.MODE_CBC):
    c = AES.new(key, mode, iv) if iv else AES.new(key, mode)
    return unpad(c.decrypt(ct), 16)

print(dec(bytes.fromhex("00" * 16), bytes.fromhex("11" * 32), bytes(16)))
```

协议/格式快速解码：

```bash
protoc --decode_raw < payload.bin | head -40
python3 -c "import zlib; print(zlib.decompress(open('blob','rb').read())[:64])"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| 解密结果全乱码 | 端序或密钥字节序错 | 大小端、密钥按 32 位重排各试一次 |
| 只对前 16 字节正确 | 分组模式/IV 用错 | 确认 CBC 的 IV 与链接方式 |
| 最后一组解密失败 | 填充未去除或填充方案不同 | 检查 PKCS#7，或手动截断 |
| TEA 解出来是逆序 | 轮函数顺序或 delta 符号 | 对照标准实现逐轮比对 |
| Z3 返回 unsat | 约束过严/移位语义错 | 放宽字符集，改用 `LShR` |
| angr 状态爆炸 | 循环次数多、无 hook | 加 Veritesting、hook 库函数 |
| CRC 校验仍失败 | 校验范围含头部或校验字段 | 用已知样本反推覆盖区间 |
| patch 后程序退出 | 反篡改 CRC/长度校验 | 同步修校验值或只改内存 |
| Base64 解不出 | 自定义字母表 | 按索引映射重建字母表 |

验证闭环：标准算法先用公开测试向量验证实现 → 再用题目数据验证 → 最后用原始程序确认 flag。三步都过才算完成，缺一步都可能是巧合。

## 进阶方向

- 白盒密码：T-box 表还原、BGE 攻击、内部编码分析。
- 代数攻击：少轮 AES/轻量级密码的方程组求解。
- 符号执行工程化：状态裁剪、函数摘要、混合执行（concolic）。
- 格式逆向：Kaitai Struct 描述文件、AFL 式格式 fuzz 定位解析边界。
- 协议状态机：从抓包序列还原状态迁移，构造合法的重放/绕过序列。
- 与动态分析配合：断点抓密钥与中间态，见 `knowledge/reverse-dynamic-analysis.md`。

## 参考来源

- [CTF Wiki - 识别加密算法](https://ctf-wiki.org/reverse/identify-encode-encryption/introduction/) — 访问于 2026-11-28
- [CTF Wiki - AES](https://ctf-wiki.org/crypto/blockcipher/aes/) — 访问于 2026-11-28
- [CTF Wiki - RC4](https://ctf-wiki.org/crypto/streamcipher/special/rc4/) — 访问于 2026-11-28
- [Wikipedia - Tiny Encryption Algorithm](https://en.wikipedia.org/wiki/Tiny_Encryption_Algorithm) — 访问于 2026-11-28
- [Wikipedia - RC4](https://en.wikipedia.org/wiki/RC4) — 访问于 2026-11-28
- [Wikipedia - Advanced Encryption Standard](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) — 访问于 2026-11-28
- [Wikipedia - Block cipher mode of operation](https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation) — 访问于 2026-11-28
- [Z3Prover/z3](https://github.com/Z3Prover/z3) — 访问于 2026-11-28
- [angr documentation - Path groups](https://docs.angr.io/en/latest/core-concepts/pathgroups.html) — 访问于 2026-11-28
- [Identifying crypto algorithms by their constants](https://haind03.github.io/posts/re-16-1-identifying-crypto-algorithms-by-their-constants/) — 访问于 2026-11-28
