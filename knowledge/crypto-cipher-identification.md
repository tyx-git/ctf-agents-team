---
title: CTF Crypto - 密码识别与经典密码
categories:
  - crypto
topics:
  - 古典密码
  - 频率分析
  - 编码识别
  - Vigenère
  - 换位
  - CyberChef
signals:
  - 密文字母
  - 编码串
  - base64
  - 频率
  - 无密钥
load_when: 拿到一段可疑字符串/密文，不知道用了什么密码或编码时。
---

# CTF Crypto - 密码识别与经典密码

> **适用版本**: 古典密码（Caesar/Vigenère/Playfair/Hill/换位）、现代编码（Base 系列/XX/URL）、CyberChef
> **最后更新**: 2026-11-29
> **覆盖**: 编码识别流程、频率与 IOC、Vigenère 破译、换位、Bacon/Morse、Base 家族、工具链
> **参考**: CyberChef、dcode.fr、Ciphey、picoCTF 自定义密码

## Table of Contents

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

- 只有密文字符串，没有密钥/代码。
- 字符集像 Base64（`A-Za-z0-9+/=`）或 Base32（`A-Z2-7=`）。
- 字母频率明显偏移。
- 有分隔符/斜杠/括号。

### 5 分钟检查清单

```bash
# 1. 看字符集
python3 -c "s=open('c.txt').read().strip(); print(set(s))"
# 2. 试 CyberChef Magic
# 3. 试 base64 -d / base32 -d
# 4. 统计频率
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `A-Za-z0-9+/=` | Base64 |
| `A-Z2-7=` | Base32 |
| 只有 0/1 | 二进制/培根 |
| `.`/`-`/空格 | Morse |
| 全大写字母，IOC≈0.066 | 单表替换/Caesar |
| IOC≈0.038–0.045 | Vigenère/多表 |
| 4 的倍数长度 | Base64/十六进制 |

## 核心知识点

### 1. 编码识别顺序

1. **Base64**：长度 4 的倍数，末尾 `=`。
2. **Base32**：`A-Z2-7`，长度 8 的倍数。
3. **Base58**：无 `0OIl+/`。
4. **Base85/Ascii85**：`<~ ~>` 或可打印字符多。
5. **Hex**：`0-9a-f`，偶数长度。
6. **URL 编码**：`%XX`。
7. **XXencode/UUencode**：特殊字符集。
8. **Quoted-printable**：`=XX`。
9. **Brainfuck/Ook/JSFuck**：符号集。
10. **压缩**：`1f 8b`（gzip）、`78 9c`（zlib）、`PK`（zip）。

### 2. 频率分析与 IOC

```python
from collections import Counter
s = "..." .upper()
c = Counter(ch for ch in s if ch.isalpha())
n = sum(c.values())
ioc = sum(v*(v-1) for v in c.values()) / (n*(n-1))
print(ioc)
```

- 英文 IOC ≈ 0.0667；单表替换保持；Vigenère 降低。
- 频率排序：ETAOIN SHRDLU。

### 3. Caesar / ROT

```python
def caesar(s, k):
    return "".join(chr((ord(c)-65+k) % 26 + 65) if c.isupper() else c for c in s)
```

爆破 26 个移位，找可读文本。ROT13/ROT47 同理。

### 4. Vigenère

- 求密钥长度：Kasiski（重复片段间距 GCD）、IOC 分组。
- 每组当 Caesar 破。
- 工具：`vigenere-solver`、dcode。

```python
def vig_dec(c, k):
    return "".join(chr((ord(x)-ord(k[i%len(k)])) % 26 + 65) for i, x in enumerate(c.upper()))
```

### 5. 单表替换

- 频率 + 双字母/三字母（TH/HE/ING）。
- 工具：`quipqiup`、`subbreaker`。

### 6. 换位密码

- 栅栏（Rail Fence）：按行读/按列读。
- 列换位：密钥决定列顺序；先猜列数，按长度分组。
- 检测：字母频率不变（IOC 仍高），但顺序乱。

### 7. 其他经典

- **Playfair**：5x5 矩阵，双字母。
- **Hill**：矩阵乘法，已知明文可解密钥。
- **Bacon**：A/B 两种字体/大小写编码。
- **Morse**：`.`/`-`/空格，注意分隔。
- **ADFGX/ADFGVX**：6x6 方格 + 换位。

### 8. 现代密码指纹

- 密文高熵、块大小 16 → AES/分组密码。
- 有 `n,e,c` → RSA；有曲线参数 → ECC。
- 工具：`hofill AES CTF tool` 识别模式/块大小。

## 攻击链与解题流程

### Step 1：规范化

去空白、统一大小写、保留分隔。

### Step 2：试自动工具

CyberChef Magic、Ciphey、`python-codext`。

### Step 3：分层解码

很多题是多层编码：Base64 → Hex → XOR → 压缩。

```bash
while ...; do base64 -d; done
```

### Step 4：古典密码

按 IOC 判断单表/多表，再破密钥。

### Step 5：验证

输出必须可读（flag 格式/英文）。

## 常见变体与绕过

- **多重 Base**：`base64(base32(...))`。
- **自定义字母表**：Base64 换表，先找表。
- **异或 + Base**：先 XOR 再解码。
- **大小写/Bacon**：用两种字体编码。
- **摩斯变体**：`.`/`-` 换成 `0/1`。
- **中文编码**：GBK/UTF-16 混淆。

## 工具与脚本模板

### Base 自动尝试

```python
import base64
s = b"..."
for name, fn in [("b64", base64.b64decode), ("b32", base64.b32decode), ("b16", base64.b16decode)]:
    try:
        print(name, fn(s))
    except Exception:
        pass
```

### 频率分析

```python
from collections import Counter
def freq(s):
    c = Counter(x for x in s.upper() if x.isalpha())
    return c.most_common(10)
```

### Vigenère 密钥长度（IOC）

```python
def ioc(s):
    from collections import Counter
    c = Counter(s); n = len(s)
    return sum(v*(v-1) for v in c.values())/(n*(n-1))

for k in range(1, 20):
    groups = [s[i::k] for i in range(k)]
    print(k, sum(ioc(g) for g in groups)/k)
```

### CyberChef 配方

```text
From Base64 → XOR Brute Force → From Hex → Gunzip
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 把编码当加密 | 解出乱码 | 先识别编码 |
| 忽略换表 Base | 标准解码失败 | 找自定义字母表 |
| IOC 判断错 | 破译失败 | 样本太短/混合语言 |
| 换位与替换混淆 | 方向错 | 看频率是否保持 |
| 二进制被当文本 | 乱码 | 用 `xxd`/`file` |
| 多层漏解 | 只解一层 | 循环到可读 |

## 进阶方向

- 自动求解器（Ciphey/LLM）。
- 古典密码 + 现代编码组合。
- 自定义密码的已知明文攻击。
- 语音/图像隐写中的编码。

## 参考来源

- [CyberChef](https://gchq.github.io/CyberChef/) — 访问于 2026-11-29
- [dCode 密码工具](https://www.dcode.fr/) — 访问于 2026-11-29
- [Ciphey](https://github.com/Ciphey/Ciphey) — 访问于 2026-11-29
- [pycodext (PyPI)](https://pypi.org/project/pycodext/) — 访问于 2026-11-29
- [picoCTF 自定义密码逆向](https://picoctfsolutions.com/posts/custom-cipher-reversing-ctf) — 访问于 2026-11-29
